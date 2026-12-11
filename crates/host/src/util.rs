//! Small shared host utilities used across multiple modules (hex encoding, RFC 3986 path
//! encoding, CSPRNG fills, directory fsync/walk, best-effort file removal, and mutex unpoisoning).

use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::io::Errno;
use rustix::rand::{GetRandomFlags, getrandom};

use crate::log;

/// Encodes `bytes` as lowercase hexadecimal.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

/// Strict RFC 3986 percent-encoding of one URL path segment or query parameter (uppercase hex).
pub fn uri_encode_segment(input: &str) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            if let (Some(&c1), Some(&c2)) = (HEX_UPPER.get(usize::from(byte >> 4)), HEX_UPPER.get(usize::from(byte & 0x0F))) {
                out.push(char::from(c1));
                out.push(char::from(c2));
            }
        }
    }
    out
}

/// Current Unix timestamp in seconds (0 if the host clock is before 1970).
pub fn unix_now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Fills `dest` using Linux `getrandom`, retrying `EINTR` up to a bounded count.
pub fn fill_random(dest: &mut [u8]) -> io::Result<()> {
    let mut filled: usize = 0;
    for _ in 0..8 {
        if filled >= dest.len() {
            return Ok(());
        }
        let Some(slice) = dest.get_mut(filled..) else {
            break;
        };
        let n = match getrandom(slice, GetRandomFlags::empty()) {
            Ok(n) => n,
            Err(Errno::INTR) => continue,
            Err(errno) => return Err(errno.into()),
        };
        filled = filled.saturating_add(n);
    }
    if filled == dest.len() {
        Ok(())
    } else {
        Err(io::Error::other("short getrandom read"))
    }
}

/// Opens and fsyncs a directory so renames/unlinks inside it survive power loss.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    let file = File::open(dir)?;
    file.sync_all()
}

/// Best-effort `fs::remove_file` that ignores `NotFound` and logs any other failure.
pub fn remove_file_if_exists(path: &Path, what: &str) {
    if let Err(error) = fs::remove_file(path)
        && error.kind() != io::ErrorKind::NotFound
    {
        log::err(format_args!("rask-host: warning: cannot remove {what} {}: {error}", path.display()));
    }
}

/// Iterates entries in `dir`, logging read errors instead of failing silently.
pub fn for_each_dir_entry(dir: &Path, ignore_missing: bool, mut visit: impl FnMut(fs::DirEntry)) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if ignore_missing && error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            log::err(format_args!("rask-host: warning: cannot read {}: {error}", dir.display()));
            return;
        }
    };
    for entry in entries {
        match entry {
            Ok(entry) => visit(entry),
            Err(error) => log::err(format_args!("rask-host: warning: cannot read entry in {}: {error}", dir.display())),
        }
    }
}

/// Acquires `mutex`, recovering the inner value if a previous holder panicked.
pub fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
pub mod test_support {
    use std::fs;
    use std::ops::Deref;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// RAII temporary directory removed automatically on drop (including on test failure).
    #[derive(Debug)]
    pub struct TestDir(PathBuf);

    impl TestDir {
        pub fn new(prefix: &str) -> Result<Self, String> {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("rask-{prefix}-{}-{n}", std::process::id()));
            drop(fs::remove_dir_all(&dir));
            fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            Ok(Self(dir))
        }
    }

    impl Deref for TestDir {
        type Target = Path;

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl AsRef<Path> for TestDir {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }
}
