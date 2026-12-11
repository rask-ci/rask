//! Single audited `unsafe` OS-boundary module for `rask-host`.
//!
//! This is the ONLY file in `crates/host` that permits `unsafe` code. It contains:
//! 1. Opening a pre-created TAP device (`tap0`) via `/dev/net/tun` + `ioctl(TUNSETIFF)`, either in
//!    the current network namespace (manual `--no-jailer` / static `tap0` runs) or inside a
//!    per-build network namespace on a short-lived helper thread so `setns(CLONE_NEWNET)` never
//!    mutates the calling worker thread.
//! 2. `CommandExt::pre_exec` hook executing strictly async-signal-safe raw `libc` syscalls (zero
//!    heap allocation, zero locks, zero formatting, bypassing glibc NPTL `setxid`) in exact order:
//!    - clear `FD_CLOEXEC` on `tap_fd` only so QEMU inherits it,
//!    - enter per-job network namespace (`setns`, while still root),
//!    - join per-job cgroup v2 (`write(cgroup.procs, "0\n")`, before `execve` with zero race window),
//!    - drop privileges via raw syscalls (`SYS_setgroups([kvm_gid])` -> `SYS_setgid` -> `SYS_setuid`),
//!    - unconditionally set `PR_SET_NO_NEW_PRIVS`,
//!    - enforce Landlock filesystem sandbox (`SYS_landlock_restrict_self`).
//! 3. Querying physical file extents via Linux `ioctl(FS_IOC_FIEMAP)` with mandatory
//!    `FIEMAP_FLAG_SYNC` so delta S3 sync diffs btrfs `FICLONE` images in milliseconds without
//!    scanning unchanged gigabytes.

#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::thread;

use rustix::fs::{Mode, OFlags};

/// Linux `<linux/if.h>` `struct ifreq` layout for `TUNSETIFF` on x86_64 (16-byte name + 24-byte
/// `ifr_ifru` union = 40 bytes, 8-byte aligned).
#[repr(C, align(8))]
struct TunIfReq {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

const _: () = assert!(std::mem::size_of::<TunIfReq>() == 40);

/// Linux `<linux/fiemap.h>` `FS_IOC_FIEMAP` = `_IOWR('f', 11, struct fiemap)`.
#[cfg(any(feature = "s3", test))]
const FS_IOC_FIEMAP: libc::Ioctl = 0xC020_660B_u32 as libc::Ioctl;

/// Mandatory request flag: flush dirty pages before mapping extents so returned extents reflect
/// all writes made to the file.
#[cfg(any(feature = "s3", test))]
const FIEMAP_FLAG_SYNC: u32 = 0x0000_0001;

/// Number of extents requested per `FS_IOC_FIEMAP` ioctl batch (~224 KiB heap buffer).
#[cfg(any(feature = "s3", test))]
const FIEMAP_BATCH_EXTENTS: usize = 4096;

/// Upper bounds for bounded TigerStyle `FIEMAP` paging loops (falls back to full scan if exceeded).
#[cfg(any(feature = "s3", test))]
const MAX_FIEMAP_CALLS: usize = 16_384;
#[cfg(any(feature = "s3", test))]
const MAX_FIEMAP_EXTENTS: usize = 2_000_000;

/// Linux `<linux/fiemap.h>` extent flags exposed to pure safe-Rust diff logic.
#[cfg(any(feature = "s3", test))]
pub mod fiemap_flags {
    pub const LAST: u32 = 0x0000_0001;
    #[cfg(test)]
    pub const UNKNOWN: u32 = 0x0000_0002;
    #[cfg(test)]
    pub const DELALLOC: u32 = 0x0000_0004;
    #[cfg(test)]
    pub const ENCODED: u32 = 0x0000_0008;
    #[cfg(test)]
    pub const DATA_ENCRYPTED: u32 = 0x0000_0080;
    #[cfg(test)]
    pub const NOT_ALIGNED: u32 = 0x0000_0100;
    #[cfg(test)]
    pub const DATA_INLINE: u32 = 0x0000_0200;
    #[cfg(test)]
    pub const DATA_TAIL: u32 = 0x0000_0400;
    pub const UNWRITTEN: u32 = 0x0000_0800;
    #[cfg(test)]
    pub const MERGED: u32 = 0x0000_1000;
    pub const SHARED: u32 = 0x0000_2000;

    /// Fail-closed allowlist of flags whose `fe_physical` offset is safe to compare across
    /// `FICLONE` parent and child extents. Any other flag (`NOT_ALIGNED`, `ENCODED`,
    /// `DATA_INLINE`, `DELALLOC`, `UNKNOWN`, `MERGED`, `DATA_ENCRYPTED`, `DATA_TAIL`, or any
    /// future kernel extent flag) forces the chunk to be treated as dirty and read/hashed.
    pub const TRUSTED_PHYSICAL_MASK: u32 = LAST | SHARED;

    /// Fail-closed allowlist of flags permitted alongside `UNWRITTEN` when treating a preallocated
    /// extent as all-zeros (for example `UNWRITTEN | DELALLOC` is rejected and read as dirty).
    pub const TRUSTED_UNWRITTEN_MASK: u32 = LAST | SHARED | UNWRITTEN;
}

/// Linux `<linux/fiemap.h>` `struct fiemap` header (32 bytes, 8-byte aligned).
#[cfg(any(feature = "s3", test))]
#[repr(C)]
#[derive(Clone, Copy)]
struct FiemapHeader {
    fm_start: u64,
    fm_length: u64,
    fm_flags: u32,
    fm_mapped_extents: u32,
    fm_extent_count: u32,
    fm_reserved: u32,
}

/// Linux `<linux/fiemap.h>` `struct fiemap_extent` (56 bytes, 8-byte aligned).
#[cfg(any(feature = "s3", test))]
#[repr(C)]
#[derive(Clone, Copy)]
struct FiemapExtentRaw {
    fe_logical: u64,
    fe_physical: u64,
    fe_length: u64,
    fe_reserved64: [u64; 2],
    fe_flags: u32,
    fe_reserved: [u32; 3],
}

/// Contiguous ioctl buffer combining `struct fiemap` and its trailing `fm_extents[]` array.
#[cfg(any(feature = "s3", test))]
#[repr(C)]
struct FiemapBatch {
    header: FiemapHeader,
    extents: [FiemapExtentRaw; FIEMAP_BATCH_EXTENTS],
}

#[cfg(any(feature = "s3", test))]
const _: () = assert!(std::mem::size_of::<FiemapHeader>() == 32);
#[cfg(any(feature = "s3", test))]
const _: () = assert!(std::mem::size_of::<FiemapExtentRaw>() == 56);
#[cfg(any(feature = "s3", test))]
const _: () = assert!(std::mem::offset_of!(FiemapBatch, extents) == 32);
#[cfg(any(feature = "s3", test))]
const FIEMAP_BATCH_U64S: usize = std::mem::size_of::<FiemapBatch>() / std::mem::size_of::<u64>();
#[cfg(any(feature = "s3", test))]
const _: () = assert!(std::mem::size_of::<FiemapBatch>() == 32 + FIEMAP_BATCH_EXTENTS * 56);
#[cfg(any(feature = "s3", test))]
const _: () = assert!(std::mem::align_of::<FiemapBatch>() <= std::mem::align_of::<u64>());
#[cfg(any(feature = "s3", test))]
const _: () = assert!(std::mem::size_of::<FiemapBatch>().is_multiple_of(std::mem::size_of::<u64>()));

/// One physical extent returned by `FS_IOC_FIEMAP`.
#[cfg(any(feature = "s3", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileExtent {
    pub logical: u64,
    pub physical: u64,
    pub length: u64,
    pub flags: u32,
}

/// Outcome of querying `FS_IOC_FIEMAP` on a file.
#[cfg(any(feature = "s3", test))]
#[derive(Debug, PartialEq, Eq)]
pub enum FiemapResult {
    /// Filesystem returned the complete extent map for `[0, file_size)`.
    Mapped(Vec<FileExtent>),
    /// Filesystem does not support `FIEMAP` (e.g. `tmpfs`) or hit safety bounds; caller falls back
    /// to scanning chunks directly.
    Unsupported,
}

/// Queries all physical extents in `[0, file_size)` for `fd` via `ioctl(FS_IOC_FIEMAP)` with
/// `FIEMAP_FLAG_SYNC` on the first batch. Returns `Ok(FiemapResult::Unsupported)` when the
/// underlying filesystem does not support `FIEMAP` (`EOPNOTSUPP`, `ENOTTY`, `ENOSYS`) or exceeds
/// bounded safety limits, so callers cleanly fall back to full chunk scanning.
#[cfg(any(feature = "s3", test))]
pub fn query_fiemap(fd: BorrowedFd<'_>, file_size: u64) -> io::Result<FiemapResult> {
    if file_size == 0 {
        return Ok(FiemapResult::Mapped(Vec::new()));
    }

    // Allocate the ~224 KiB ioctl buffer directly on the heap with 8-byte alignment so debug
    // builds never place `FiemapBatch` on the thread stack.
    let mut raw_buf = vec![0_u64; FIEMAP_BATCH_U64S];
    // SAFETY: `raw_buf` is zero-initialized, 8-byte aligned (`>= align_of::<FiemapBatch>()`), and
    // has the exact byte size of `FiemapBatch` (asserted at compile time). `FiemapBatch` is
    // `#[repr(C)]` plain integer fields valid for all-zeros.
    let batch: &mut FiemapBatch = unsafe { &mut *raw_buf.as_mut_ptr().cast::<FiemapBatch>() };

    let mut out = Vec::new();
    let mut start: u64 = 0;

    for _ in 0..MAX_FIEMAP_CALLS {
        let remaining = file_size.saturating_sub(start);
        if remaining == 0 {
            return Ok(FiemapResult::Mapped(out));
        }

        // Flush dirty pages once on the first batch; subsequent paging calls read the synced map.
        let fm_flags = if start == 0 { FIEMAP_FLAG_SYNC } else { 0 };
        batch.header = FiemapHeader {
            fm_start: start,
            fm_length: remaining,
            fm_flags,
            fm_mapped_extents: 0,
            fm_extent_count: FIEMAP_BATCH_EXTENTS as u32,
            fm_reserved: 0,
        };

        // SAFETY: `fd` is a valid open file descriptor and `batch` is a heap-allocated `#[repr(C)]`
        // `struct fiemap` followed contiguously by `FIEMAP_BATCH_EXTENTS` `struct fiemap_extent`
        // entries matching `fm_extent_count`.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), FS_IOC_FIEMAP, (batch as *mut FiemapBatch).cast::<libc::c_void>()) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::ENOSYS)) {
                return Ok(FiemapResult::Unsupported);
            }
            return Err(err);
        }

        let Ok(mapped) = usize::try_from(batch.header.fm_mapped_extents) else {
            return Ok(FiemapResult::Unsupported);
        };
        if mapped > FIEMAP_BATCH_EXTENTS {
            return Ok(FiemapResult::Unsupported);
        }
        if mapped == 0 {
            return Ok(FiemapResult::Mapped(out));
        }

        let Some(slice) = batch.extents.get(..mapped) else {
            return Ok(FiemapResult::Unsupported);
        };
        let mut saw_last = false;
        let mut max_end = start;
        for raw in slice {
            if (raw.fe_flags & fiemap_flags::LAST) != 0 {
                saw_last = true;
            }
            if raw.fe_length == 0 {
                continue;
            }
            if out.len() >= MAX_FIEMAP_EXTENTS {
                return Ok(FiemapResult::Unsupported);
            }
            out.push(FileExtent {
                logical: raw.fe_logical,
                physical: raw.fe_physical,
                length: raw.fe_length,
                flags: raw.fe_flags,
            });
            let end = raw.fe_logical.saturating_add(raw.fe_length);
            if end > max_end {
                max_end = end;
            }
        }

        if saw_last || max_end >= file_size {
            return Ok(FiemapResult::Mapped(out));
        }
        if max_end <= start {
            // Defensive guard: a misbehaving filesystem returned extents without advancing.
            return Ok(FiemapResult::Unsupported);
        }
        start = max_end;
    }

    Ok(FiemapResult::Unsupported)
}

/// Maximum `EINTR` retries for writing `"0\n"` to `cgroup.procs` in `pre_exec`.
const WRITE_EINTR_MAX_RETRIES: usize = 8;

/// Isolation resources applied in the forked QEMU child immediately before `execve`.
/// All descriptors stay `O_CLOEXEC` in the parent so concurrent slots never leak them across builds;
/// only `tap_fd` has `FD_CLOEXEC` cleared in `pre_exec` so QEMU inherits it via `-netdev tap,fd=...`.
pub struct QemuIsolation {
    pub tap_fd: OwnedFd,
    pub netns_fd: Option<OwnedFd>,
    pub cgroup_procs_fd: Option<OwnedFd>,
    /// `(uid, gid, kvm_gid)`: drops root while keeping `/dev/kvm` (`0660 root:kvm`) accessible.
    /// All three IDs must be non-zero.
    pub credentials: Option<(u32, u32, u32)>,
    pub landlock_fd: Option<OwnedFd>,
}

/// Opens an existing TAP device (`tap_name`) inside `netns_fd` on a short-lived scoped helper
/// thread so `setns(CLONE_NEWNET)` never alters the caller's network namespace and `netns_fd` is
/// opened only once in the parent. The returned fd keeps `O_CLOEXEC` and is guaranteed to be `>= 3`
/// (never colliding with stdin/stdout/stderr).
pub fn open_tap_in_netns(netns_fd: BorrowedFd<'_>, tap_name: &str) -> io::Result<OwnedFd> {
    validate_tap_name(tap_name)?;
    thread::scope(|scope| {
        let handle = thread::Builder::new().name(String::from("rask-tap-open")).spawn_scoped(scope, move || -> io::Result<OwnedFd> {
            // SAFETY: `netns_fd` is a valid borrowed network namespace fd for the lifetime of
            // this scope; calling `setns` on this dedicated short-lived thread cannot affect
            // any other thread in `rask-host`.
            let rc = unsafe { libc::setns(netns_fd.as_raw_fd(), libc::CLONE_NEWNET) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            open_tap_raw(tap_name)
        })?;

        match handle.join() {
            Ok(result) => result,
            Err(_) => Err(io::Error::other("rask-tap-open helper thread failed")),
        }
    })
}

/// Opens an existing TAP device (`tap_name`) in the current network namespace (manual `--no-jailer`
/// and static `tap0` runs). Keeps `O_CLOEXEC` and guarantees fd `>= 3`.
pub fn open_tap_current_netns(tap_name: &str) -> io::Result<OwnedFd> {
    validate_tap_name(tap_name)?;
    open_tap_raw(tap_name)
}

/// Spawns QEMU with an async-signal-safe `pre_exec` hook applying network namespace, cgroup v2,
/// unprivileged credentials (`uid`, `gid`, supplementary `kvm_gid`), unconditional
/// `PR_SET_NO_NEW_PRIVS`, and Landlock confinement.
pub fn spawn_qemu_isolated(cmd: &mut Command, isolation: QemuIsolation) -> io::Result<Child> {
    // Reject zero credentials before fork so QEMU can never drop to root or gid 0.
    if let Some((uid, gid, kvm_gid)) = isolation.credentials
        && (uid == 0 || gid == 0 || kvm_gid == 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing zero credential in QEMU privilege drop (uid={uid}, gid={gid}, kvm_gid={kvm_gid})"),
        ));
    }

    // Ensure every fd referenced inside `pre_exec` is >= 3 so `Command::spawn`'s stdio setup
    // (dup2 onto 0/1/2) can never overwrite any of them. `tap_fd` must already be >= 3 because
    // the caller already formatted its numeric fd into `-netdev tap,fd=...`.
    let tap_raw: RawFd = isolation.tap_fd.as_raw_fd();
    if tap_raw < 3 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("TAP fd {tap_raw} must be >= 3 before spawning QEMU")));
    }

    let netns_fd = match isolation.netns_fd {
        Some(fd) => Some(ensure_fd_at_least_3(fd)?),
        None => None,
    };
    let cgroup_procs_fd = match isolation.cgroup_procs_fd {
        Some(fd) => Some(ensure_fd_at_least_3(fd)?),
        None => None,
    };
    let landlock_fd = match isolation.landlock_fd {
        Some(fd) => Some(ensure_fd_at_least_3(fd)?),
        None => None,
    };
    let tap_fd = isolation.tap_fd;

    let netns_raw: Option<RawFd> = netns_fd.as_ref().map(AsRawFd::as_raw_fd);
    let cgroup_procs_raw: Option<RawFd> = cgroup_procs_fd.as_ref().map(AsRawFd::as_raw_fd);
    let credentials: Option<(u32, u32, u32)> = isolation.credentials;
    let landlock_raw: Option<RawFd> = landlock_fd.as_ref().map(AsRawFd::as_raw_fd);

    // SAFETY: The closure runs in the forked child before `execve` and invokes ONLY raw
    // async-signal-safe `libc` syscalls with stack-only values (zero heap allocation, zero locks,
    // zero formatting, bypassing glibc NPTL `setxid` via raw `libc::syscall`). All `OwnedFd`s
    // remain open in this stack frame until after `cmd.spawn()` returns.
    unsafe {
        cmd.pre_exec(move || {
            // 1. Clear FD_CLOEXEC on `tap_fd` ONLY so QEMU inherits it via `-netdev tap,fd=...`.
            if libc::fcntl(tap_raw, libc::F_SETFD, 0) != 0 {
                return Err(io::Error::last_os_error());
            }

            // 2. Enter per-job network namespace while still root (requires CAP_SYS_ADMIN).
            if let Some(ns_fd) = netns_raw
                && libc::setns(ns_fd, libc::CLONE_NEWNET) != 0
            {
                return Err(io::Error::last_os_error());
            }

            // 3. Move this process into the per-job cgroup v2 BEFORE `execve` (zero race window).
            if let Some(procs_fd) = cgroup_procs_raw {
                write_cgroup_self(procs_fd)?;
            }

            // 4. Drop root privileges via raw Linux syscalls (avoiding glibc NPTL `setxid` locks)
            //    while keeping supplementary `kvm` group for `/dev/kvm`.
            if let Some((uid, gid, kvm_gid)) = credentials {
                let groups: [libc::gid_t; 1] = [kvm_gid];
                if libc::syscall(libc::SYS_setgroups, groups.len() as libc::c_long, groups.as_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::syscall(libc::SYS_setgid, libc::c_long::from(gid)) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::syscall(libc::SYS_setuid, libc::c_long::from(uid)) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }

            // 5. Unconditionally lock out privilege escalation (also required by Landlock).
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }

            // 6. Enforce Landlock filesystem confinement when a ruleset fd is provided.
            if let Some(ll_fd) = landlock_raw {
                let rc = libc::syscall(libc::SYS_landlock_restrict_self, libc::c_long::from(ll_fd), 0 as libc::c_long);
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }

            Ok(())
        });
    }

    let result = cmd.spawn();
    // Explicitly drop all helper fds after `spawn()` so parent closes them immediately.
    drop(tap_fd);
    drop(netns_fd);
    drop(cgroup_procs_fd);
    drop(landlock_fd);
    result
}

/// Duplicates `fd` onto the lowest unused descriptor `>= 3` with `FD_CLOEXEC` if `fd < 3`.
fn ensure_fd_at_least_3(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() >= 3 {
        return Ok(fd);
    }
    let dup = rustix::io::fcntl_dupfd_cloexec(&fd, 3).map_err(io::Error::from)?;
    drop(fd);
    Ok(dup)
}

/// Writes `"0\n"` to `cgroup.procs` using raw async-signal-safe `libc::write` with bounded `EINTR`
/// retries (safe inside `pre_exec`).
fn write_cgroup_self(procs_fd: RawFd) -> io::Result<()> {
    let payload: [u8; 2] = *b"0\n";
    let mut written: usize = 0;

    for _ in 0..WRITE_EINTR_MAX_RETRIES {
        let Some(remaining) = payload.get(written..) else {
            break;
        };
        if remaining.is_empty() {
            return Ok(());
        }
        // SAFETY: `remaining` points to valid stack memory of `remaining.len()` bytes.
        let rc = unsafe { libc::write(procs_fd, remaining.as_ptr().cast::<libc::c_void>(), remaining.len()) };
        if rc > 0 {
            let step = usize::try_from(rc).unwrap_or(0);
            written = written.saturating_add(step);
            if written >= payload.len() {
                return Ok(());
            }
            continue;
        }
        if rc == 0 {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }

    Err(io::Error::from_raw_os_error(libc::EIO))
}

fn validate_tap_name(tap_name: &str) -> io::Result<()> {
    if tap_name.is_empty() || tap_name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TAP interface name '{tap_name}' must be 1..{} bytes", libc::IFNAMSIZ),
        ));
    }
    if tap_name.as_bytes().contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "TAP interface name contains a NUL byte"));
    }
    Ok(())
}

fn open_tap_raw(tap_name: &str) -> io::Result<OwnedFd> {
    let tun_fd = rustix::fs::open(c"/dev/net/tun", OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK, Mode::empty()).map_err(io::Error::from)?;

    let mut req = TunIfReq {
        ifr_name: [0u8; libc::IFNAMSIZ],
        ifr_flags: (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short,
        _pad: [0u8; 22],
    };
    for (idx, &byte) in tap_name.as_bytes().iter().enumerate() {
        if let Some(slot) = req.ifr_name.get_mut(idx) {
            *slot = byte;
        }
    }

    // SAFETY: `tun_fd` is a `/dev/net/tun` fd and `req` matches Linux's `struct ifreq` layout.
    let rc = unsafe { libc::ioctl(tun_fd.as_raw_fd(), libc::TUNSETIFF, &mut req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    ensure_fd_at_least_3(tun_fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::fd::AsFd;

    // TAP name validation accepts normal Linux interface names and rejects empty, >=16-byte, or NUL names.
    #[test]
    fn validate_tap_name_enforces_ifnamsiz_and_no_nul() {
        assert!(validate_tap_name("tap0").is_ok());
        assert!(validate_tap_name("123456789012345").is_ok());
        assert!(validate_tap_name("").is_err());
        assert!(validate_tap_name("1234567890123456").is_err());
        assert!(validate_tap_name("tap\0bad").is_err());
    }

    // `write_cgroup_self` writes exact bytes "0\n" to the given descriptor.
    #[test]
    fn write_cgroup_self_writes_zero_newline_to_pipe() -> Result<(), String> {
        let (mut reader, writer) = io::pipe().map_err(|e| e.to_string())?;

        write_cgroup_self(writer.as_raw_fd()).map_err(|e| e.to_string())?;
        drop(writer);

        let mut got = Vec::new();
        reader.read_to_end(&mut got).map_err(|e| e.to_string())?;
        assert_eq!(got, b"0\n");
        Ok(())
    }

    // `ensure_fd_at_least_3` preserves descriptors >= 3 with FD_CLOEXEC intact.
    #[test]
    fn ensure_fd_at_least_3_keeps_high_fd_valid() -> Result<(), String> {
        let dev_null = File::open("/dev/null").map_err(|e| e.to_string())?;
        let owned: OwnedFd = dev_null.into();
        let checked = ensure_fd_at_least_3(owned).map_err(|e| e.to_string())?;
        assert!(checked.as_raw_fd() >= 3);
        let flags = rustix::io::fcntl_getfd(&checked).map_err(|e| e.to_string())?;
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        Ok(())
    }

    // `spawn_qemu_isolated` rejects any zero uid, gid, or kvm_gid before forking.
    #[test]
    fn spawn_qemu_isolated_rejects_zero_credentials_before_fork() -> Result<(), String> {
        for creds in [(0, 1000, 993), (1000, 0, 993), (1000, 1000, 0)] {
            let tap_fd: OwnedFd = File::open("/dev/null").map_err(|e| e.to_string())?.into();
            let mut cmd = Command::new("/bin/true");
            let iso = QemuIsolation {
                tap_fd,
                netns_fd: None,
                cgroup_procs_fd: None,
                credentials: Some(creds),
                landlock_fd: None,
            };
            let err = match spawn_qemu_isolated(&mut cmd, iso) {
                Ok(_) => return Err(format!("expected zero credential {creds:?} to be rejected")),
                Err(error) => error,
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{creds:?}: {err}");
        }
        Ok(())
    }

    // `query_fiemap` handles zero-length files, sparse files with written blocks, and gracefully
    // returns `Mapped` (ext4/btrfs/xfs) or `Unsupported` (tmpfs).
    #[test]
    fn query_fiemap_maps_sparse_file_or_reports_unsupported() -> Result<(), String> {
        let path = std::env::temp_dir().join(format!("rask-os-sys-fiemap-{}", std::process::id()));
        if path.exists() {
            fs::remove_file(&path).map_err(|e| e.to_string())?;
        }
        let mut file = OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&path).map_err(|e| e.to_string())?;
        assert_eq!(query_fiemap(file.as_fd(), 0).map_err(|e| e.to_string())?, FiemapResult::Mapped(Vec::new()));

        let size: u64 = 16 * 1024 * 1024;
        file.set_len(size).map_err(|e| e.to_string())?;
        file.seek(SeekFrom::Start(8 * 1024 * 1024)).map_err(|e| e.to_string())?;
        file.write_all(&[0x5A_u8; 8192]).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;

        match query_fiemap(file.as_fd(), size).map_err(|e| e.to_string())? {
            FiemapResult::Mapped(extents) => {
                assert!(!extents.is_empty(), "expected at least one extent covering the 8 MiB write");
                let covers_write = extents
                    .iter()
                    .any(|e| e.logical <= 8 * 1024 * 1024 && e.logical.saturating_add(e.length) >= 8 * 1024 * 1024 + 8192);
                assert!(covers_write, "extents did not cover written range: {extents:?}");
            }
            FiemapResult::Unsupported => {}
        }

        drop(file);
        fs::remove_file(&path).map_err(|e| e.to_string())
    }

    // Fail-closed FIEMAP flag allowlists reject every untrusted or future flag while permitting `LAST` and `SHARED`.
    #[test]
    fn fiemap_trusted_masks_fail_closed_on_untrusted_flags() {
        let phys = fiemap_flags::TRUSTED_PHYSICAL_MASK;
        let unwritten = fiemap_flags::TRUSTED_UNWRITTEN_MASK;
        for untrusted in [
            fiemap_flags::UNKNOWN,
            fiemap_flags::DELALLOC,
            fiemap_flags::ENCODED,
            fiemap_flags::DATA_ENCRYPTED,
            fiemap_flags::NOT_ALIGNED,
            fiemap_flags::DATA_INLINE,
            fiemap_flags::DATA_TAIL,
            fiemap_flags::MERGED,
            0x8000_0000_u32, // hypothetical future kernel flag
        ] {
            assert_ne!(untrusted & !phys, 0, "expected {untrusted:#x} to be rejected by TRUSTED_PHYSICAL_MASK");
            assert_ne!(untrusted & !unwritten, 0, "expected {untrusted:#x} to be rejected by TRUSTED_UNWRITTEN_MASK");
        }
        assert_eq!((fiemap_flags::LAST | fiemap_flags::SHARED) & !phys, 0);
        assert_ne!(fiemap_flags::UNWRITTEN & !phys, 0);
        assert_eq!((fiemap_flags::LAST | fiemap_flags::SHARED | fiemap_flags::UNWRITTEN) & !unwritten, 0);
    }
}
