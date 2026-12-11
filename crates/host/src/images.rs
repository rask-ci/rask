//! Images on disk: `images/<os>/NAME/1.<ext>`, `2.<ext>`, and so on in the data
//! folder (`ext4` for Linux, `raw` for Windows). The folder is the only record: the newest version
//! is the highest number, and a file that is not digits plus the OS's extension (a `.lock`, a
//! leftover `.tmp`, or another OS's extension) is not a version. Only an `ImageName` that passed
//! its check builds a path.

use std::ffi::OsStr;
#[cfg(any(feature = "s3", test))]
use std::fs::TryLockError;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use rustix::fs::{CWD, Mode, OFlags, RenameFlags, renameat_with, statvfs};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::image_name::ImageName;
use crate::os::GuestOs;

/// Fixed chunk size (4 MiB) used for S3 chunk manifests and local sidecar metadata.
pub const CHUNK_SIZE_BYTES: u64 = 4 * 1024 * 1024;

/// Current on-disk sidecar and S3 manifest schema version.
pub const MANIFEST_FORMAT_VERSION: u32 = 1;

/// Upper bound on tiny `N.state.json` and `owner.json` sidecar size (64 KiB).
const MAX_STATE_BYTES: u64 = 64 * 1024;

/// Maximum byte length for each component (`repo`, `branch`) of an [`ImageOwner`].
const MAX_OWNER_FIELD_BYTES: usize = 512;

/// Binary `N.chunks` header magic (`8` bytes).
#[cfg(any(feature = "s3", test))]
const CHUNKS_MAGIC: &[u8; 8] = b"RASKCHK1";

/// Binary `N.chunks` header size: magic (8) + format_version (4) + chunk_size (8) + DiskIdentity (40) + count (4) = 64 bytes.
#[cfg(any(feature = "s3", test))]
const CHUNKS_HEADER_BYTES: usize = 64;

/// Binary `N.chunks` record size: index (8) + raw SHA-256 (32) = 40 bytes.
#[cfg(any(feature = "s3", test))]
const CHUNKS_RECORD_BYTES: usize = 40;

/// Maximum chunk records in one binary `N.chunks` file (4 TiB / 4 MiB = 1,048,576 chunks).
#[cfg(any(feature = "s3", test))]
const MAX_CHUNKS_RECORDS: u32 = 1_048_576;

/// Maximum allowed size of a binary `N.chunks` file (~42 MiB).
#[cfg(any(feature = "s3", test))]
const MAX_CHUNKS_FILE_BYTES: u64 = (CHUNKS_HEADER_BYTES as u64) + (MAX_CHUNKS_RECORDS as u64) * (CHUNKS_RECORD_BYTES as u64);

/// Minimum interval between `touch_last_used` rewrites of `N.state.json` (60 seconds).
const TOUCH_LAST_USED_MIN_INTERVAL_SECS: u64 = 60;

/// Opens `path` read-only with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` and verifies via `fstat`
/// that it is a regular file. Never falls back to following symlinks.
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let fd = rustix::fs::open(path, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK, Mode::empty()).map_err(io::Error::from)?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::other("path is not a regular file"));
    }
    Ok(file)
}

/// One saved version of an image.
#[derive(Debug)]
pub struct Version {
    pub number: u64,
    pub disk: PathBuf,
}

/// One saved version of an image pinned open via an `O_NOFOLLOW | O_CLOEXEC` file descriptor
/// while holding the image's shared `.lock`, so concurrent pruning (even with `image_versions_keep == 1`)
/// cannot unlink the inode before `FICLONE` runs.
#[derive(Debug)]
pub struct OpenedVersion {
    pub number: u64,
    pub disk: PathBuf,
    pub file: File,
}

/// One non-zero 4 MiB chunk reference stored in remote S3 JSON manifests.
#[cfg(feature = "s3")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRef {
    pub index: u64,
    pub sha256: String,
}

/// Exact disk file identity captured from `fstat` (`st_dev`, `st_ino`, `st_size`, `st_mtime`) so
/// local `N.state.json` and binary `N.chunks` sidecars are cryptographically/structurally bound to
/// the exact disk file they describe (detecting replaced/rewritten disks automatically).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskIdentity {
    pub dev: u64,
    pub ino: u64,
    pub size_bytes: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

/// GitHub `(repo, branch)` owner recorded for an image in `images/<os>/<name>/owner.json`
/// and in S3 version manifests (`manifests/<os>/<name>/<uuidv7>.json`).
///
/// Once an image is owned by `(repo, branch)`, only that exact `(repo, branch)` may save new
/// versions of it; other branches may still read `rask-from=<name>` and save to a new name.
/// `repo` (`org/repo`) compares ASCII case-insensitively matching GitHub repository naming;
/// `branch` compares case-sensitively.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageOwner {
    pub repo: String,
    pub branch: String,
}

impl PartialEq for ImageOwner {
    fn eq(&self, other: &Self) -> bool {
        self.repo.eq_ignore_ascii_case(&other.repo) && self.branch == other.branch
    }
}

impl ImageOwner {
    /// Validates that both `repo` and `branch` are non-empty, bounded, and contain no control characters.
    pub fn validate(&self) -> Result<(), String> {
        validate_owner_field("repo", &self.repo)?;
        validate_owner_field("branch", &self.branch)?;
        Ok(())
    }
}

impl std::fmt::Display for ImageOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.repo, self.branch)
    }
}

fn validate_owner_field(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("image owner {field} must not be empty"));
    }
    if value.len() > MAX_OWNER_FIELD_BYTES {
        return Err(format!("image owner {field} exceeds {MAX_OWNER_FIELD_BYTES} bytes"));
    }
    if value.chars().any(|ch| ch.is_control()) {
        return Err(format!("image owner {field} contains a control character"));
    }
    Ok(())
}

/// Ownership state of an image folder (or remote S3 image).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalImageOwnership {
    /// No image versions exist yet.
    NotPresent,
    /// Image versions exist without a recorded GitHub owner (for example seeded locally via CLI).
    Unowned,
    /// Image is owned by a specific GitHub `(repo, branch)`.
    Owned(ImageOwner),
}

/// Ownership policy enforced atomically under `images/<os>/<name>/.lock` during a GitHub save.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveOwnerGuard<'a> {
    pub owner: &'a ImageOwner,
    /// When `true` (default branch), allows claiming an existing CLI-seeded image that has no `owner.json` yet.
    pub allow_claim_unowned: bool,
}

/// Tiny human-readable local sidecar (`<N>.state.json`, ~200 B) next to `<N>.<ext>` (or
/// `<base>.state.json` next to a base disk) tracking remote version identity, sync status,
/// LRU recency, chunk size, and exact [`DiskIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageState {
    pub format_version: u32,
    pub version_id: String,
    pub synced: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub claim_unowned: bool,
    pub last_used: u64,
    pub chunk_size: u64,
    pub disk: DiskIdentity,
}

/// One sparse non-zero 4 MiB chunk entry stored in binary `<N>.chunks` (40 B on disk).
#[cfg(any(feature = "s3", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinaryChunkRecord {
    pub index: u64,
    pub sha256: [u8; 32],
}

/// Parsed immutable sparse binary `<N>.chunks` index bound to [`DiskIdentity`].
#[cfg(any(feature = "s3", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunksIndex {
    pub format_version: u32,
    pub chunk_size: u64,
    pub disk: DiskIdentity,
    pub records: Vec<BinaryChunkRecord>,
}

/// Outcome of atomically publishing a pulled remote image under the image folder's exclusive `.lock`.
#[cfg(any(feature = "s3", test))]
#[derive(Debug, PartialEq, Eq)]
pub enum PublishPulledOutcome {
    Published { version: u64 },
    AlreadyUpToDate { version_id: String, local_version: u64 },
    LocalUnsyncedNewer { local_version_id: String, local_version: u64 },
}

/// A failure while looking at or writing the images folder. Says what, where, and how to fix it.
#[derive(Debug, Error)]
pub enum ImagesError {
    #[error("ERROR: cannot {action} {}: {error}. To fix: check that the path exists, that this user may write there, and that the disk has free space.", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    /// The next version's file already exists although the lock is held: something else writes there.
    #[error("ERROR: {} already exists, so the next version of the image cannot be saved. To fix: look at what created it; only rask-host should write in the images folder.", .0.display())]
    Exists(PathBuf),
    /// The new image version was atomically renamed into place and is now visible on disk,
    /// but durability `fsync` on a parent directory failed afterwards.
    #[error("ERROR: image '{name}' version {version} was published at {} and left intact for inspection, but durability fsync failed on directory {}: {source}. To fix: check filesystem health and free space, then inspect {} before reusing it.", final_path.display(), dir_path.display(), final_path.display())]
    PublishedButUnsynced {
        name: String,
        version: u64,
        final_path: PathBuf,
        dir_path: PathBuf,
        source: io::Error,
    },
    #[error("ERROR: data folder {} does not exist or is not a directory. To fix: pass --data-dir DIR pointing to an existing Rask data folder.", .0.display())]
    DataDirMissing(PathBuf),
    #[error("{}", format_not_found(*os, name, *version, folder))]
    NotFound {
        os: GuestOs,
        name: String,
        version: Option<u64>,
        folder: PathBuf,
    },
    #[error("ERROR: invalid metadata sidecar {}: {reason}. To fix: inspect or delete {} and re-sync the image.", path.display(), path.display())]
    InvalidMeta { path: PathBuf, reason: String },
    #[error("ERROR: {os} image '{name}' is owned by '{owner}' and cannot be overwritten from '{caller}'. To fix: save to a new image name, or delete the existing image with `rask-host images delete {os}/{name}` first.")]
    OwnerMismatch {
        os: GuestOs,
        name: String,
        owner: String,
        caller: String,
    },
    #[error("ERROR: {os} image '{name}' has no GitHub branch owner yet (created locally via CLI) and cannot be claimed from '{caller}'. To fix: save to a new image name, or run the workflow from the repository's default branch.")]
    UnownedClaimDenied {
        os: GuestOs,
        name: String,
        caller: String,
    },
}

fn format_not_found(os: GuestOs, name: &str, version: Option<u64>, folder: &Path) -> String {
    match version {
        Some(v) => format!(
            "ERROR: {os} image '{name}' version {v} was not found in {}. To fix: run `rask-host images list` to see available images and versions.",
            folder.display()
        ),
        None => format!(
            "ERROR: {os} image '{name}' was not found in {}. To fix: run `rask-host images list` to see available images.",
            folder.display()
        ),
    }
}

/// The folder that holds all versions of `name` for `os`: `<data-dir>/images/<os>/<NAME>`.
pub fn image_folder(data_dir: &Path, os: GuestOs, name: &ImageName) -> PathBuf {
    data_dir.join("images").join(os.as_str()).join(name.as_str())
}

/// The number in a file name like `12.ext4` (Linux) or `12.raw` (Windows). Only the plain form
/// for `os` counts: `012.ext4`, `0.ext4`, and another OS's extension do not.
fn version_of(file_name: &OsStr, os: GuestOs) -> Option<u64> {
    let text = file_name.to_str()?;
    let without_ext = text.strip_suffix(os.disk_extension())?;
    let digits = without_ext.strip_suffix('.')?;
    let number: u64 = digits.parse().ok()?;
    if number >= 1 && number.to_string() == digits { Some(number) } else { None }
}

/// The newest version of an image for `os`, or `None` when it has none (or no folder at all).
pub fn latest(data_dir: &Path, os: GuestOs, name: &ImageName) -> Result<Option<Version>, ImagesError> {
    let folder = image_folder(data_dir, os, name);
    let io_error = |action, path: &Path| {
        let path = path.to_owned();
        move |error| ImagesError::Io { action, path, error }
    };
    let entries = match fs::read_dir(&folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error("list", &folder)(error)),
    };
    let mut newest: Option<u64> = None;
    for entry in entries {
        let entry = entry.map_err(io_error("list", &folder))?;
        if let Some(number) = version_of(&entry.file_name(), os) {
            newest = match newest {
                Some(current) if current >= number => Some(current),
                Some(_) | None => Some(number),
            };
        }
    }
    let Some(number) = newest else {
        return Ok(None);
    };
    Ok(Some(Version {
        number,
        disk: folder.join(format!("{number}.{}", os.disk_extension())),
    }))
}

/// Opens or creates an image folder's `.lock` file without following symlinks (`O_NOFOLLOW | O_CLOEXEC`, mode 0600).
fn open_lock_file(lock_path: &Path) -> io::Result<File> {
    let flags = OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::from_raw_mode(0o600);
    let fd = rustix::fs::open(lock_path, flags, mode).map_err(io::Error::from)?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::other("lock path is not a regular file"));
    }
    Ok(file)
}

/// Finds and opens the newest version of an image for `os` while holding a shared lock on `.lock`,
/// returning `Ok(None)` when the image has no versions yet.
/// Holding the open `File` descriptor until `FICLONE` finishes guarantees zero race with concurrent
/// `save_and_prune` even when `image_versions_keep == 1`.
pub fn open_latest(data_dir: &Path, os: GuestOs, name: &ImageName) -> Result<Option<OpenedVersion>, ImagesError> {
    let folder = image_folder(data_dir, os, name);
    let io_error = |action, path: &Path| {
        let path = path.to_owned();
        move |error| ImagesError::Io { action, path, error }
    };
    match fs::symlink_metadata(&folder) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error("inspect", &folder)(error)),
    }
    let lock_path = folder.join(".lock");
    let lock = open_lock_file(&lock_path).map_err(io_error("open", &lock_path))?;
    lock.lock_shared().map_err(io_error("lock", &lock_path))?;

    let Some(version) = latest(data_dir, os, name)? else {
        return Ok(None);
    };
    let file = open_regular_nofollow(&version.disk).map_err(io_error("open without following symlinks", &version.disk))?;
    Ok(Some(OpenedVersion {
        number: version.number,
        disk: version.disk,
        file,
    }))
}

/// Path to the per-image GitHub `(repo, branch)` owner metadata file inside `folder`: `owner.json`.
pub fn owner_path(folder: &Path) -> PathBuf {
    folder.join("owner.json")
}

/// Path to the tiny state sidecar file for image version `version` inside `folder`: `<N>.state.json`.
pub fn state_path(folder: &Path, version: u64) -> PathBuf {
    folder.join(format!("{version}.state.json"))
}

/// Path to the immutable sparse binary chunk index for image version `version` inside `folder`: `<N>.chunks`.
pub fn chunks_path(folder: &Path, version: u64) -> PathBuf {
    folder.join(format!("{version}.chunks"))
}

/// Path to a legacy `<N>.meta.json` sidecar (removed best-effort when cleaning up versions).
fn legacy_meta_path(folder: &Path, version: u64) -> PathBuf {
    folder.join(format!("{version}.meta.json"))
}

/// Path to the tiny state sidecar for a base disk inside `bases/<os>/`: `<base>.state.json`.
pub fn base_state_path(base_dir: &Path, base_name: &str) -> PathBuf {
    base_dir.join(format!("{base_name}.state.json"))
}

/// Path to the immutable binary chunk index for a base disk inside `bases/<os>/`: `<base>.chunks`.
pub fn base_chunks_path(base_dir: &Path, base_name: &str) -> PathBuf {
    base_dir.join(format!("{base_name}.chunks"))
}

/// Captures exact disk identity `(st_dev, st_ino, size_bytes, mtime_sec, mtime_nsec)` from `Metadata`.
pub fn disk_identity_from_meta(meta: &fs::Metadata) -> DiskIdentity {
    DiskIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
        size_bytes: meta.len(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
    }
}

/// Captures exact disk identity from an already-open regular `File` descriptor (`fstat`).
pub fn disk_identity_from_file(file: &File, path: &Path) -> Result<DiskIdentity, ImagesError> {
    let meta = file.metadata().map_err(|error| ImagesError::Io {
        action: "stat",
        path: path.to_owned(),
        error,
    })?;
    Ok(disk_identity_from_meta(&meta))
}

/// Opens `path` without following symlinks and returns its exact [`DiskIdentity`].
#[cfg(any(feature = "s3", test))]
pub fn disk_identity(path: &Path) -> Result<DiskIdentity, ImagesError> {
    let file = open_regular_nofollow(path).map_err(|error| ImagesError::Io {
        action: "open",
        path: path.to_owned(),
        error,
    })?;
    disk_identity_from_file(&file, path)
}

/// Parses a 64-character lowercase hex SHA-256 string into raw 32 bytes.
#[cfg(feature = "s3")]
pub fn sha256_hex_to_bytes(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0_u8; 32];
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi_pos = idx.saturating_mul(2);
        let lo_pos = hi_pos.saturating_add(1);
        let hi = hex_nibble(*bytes.get(hi_pos)?)?;
        let lo = hex_nibble(*bytes.get(lo_pos)?)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(feature = "s3")]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        _ => None,
    }
}

/// Formats raw 32-byte SHA-256 digest as 64 lowercase hex characters.
#[cfg(feature = "s3")]
pub fn bytes_to_sha256_hex(bytes: &[u8; 32]) -> String {
    crate::util::hex_lower(bytes)
}

/// Converts remote JSON [`ChunkRef`] entries into binary [`BinaryChunkRecord`]s.
#[cfg(feature = "s3")]
pub fn chunks_to_binary_records(chunks: &[ChunkRef], path: &Path) -> Result<Vec<BinaryChunkRecord>, ImagesError> {
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let Some(sha256) = sha256_hex_to_bytes(&chunk.sha256) else {
            return Err(ImagesError::InvalidMeta {
                path: path.to_owned(),
                reason: format!("chunk {} has invalid sha256 '{}'", chunk.index, chunk.sha256),
            });
        };
        out.push(BinaryChunkRecord { index: chunk.index, sha256 });
    }
    Ok(out)
}

/// Returns the current Unix timestamp in seconds (0 if the system clock is before 1970).
pub fn unix_now_secs() -> u64 {
    crate::util::unix_now_secs()
}

/// Reads and validates `owner.json` without following symlinks.
/// Returns `Ok(None)` when no `owner.json` exists (for example CLI-seeded images).
pub fn read_owner(path: &Path) -> Result<Option<ImageOwner>, ImagesError> {
    let Some(bytes) = read_owner_raw_bytes(path)? else {
        return Ok(None);
    };
    let parsed: ImageOwner = serde_json::from_slice(&bytes).map_err(|error| ImagesError::InvalidMeta {
        path: path.to_owned(),
        reason: error.to_string(),
    })?;
    if let Err(reason) = parsed.validate() {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason,
        });
    }
    Ok(Some(parsed))
}

/// Atomically writes and fsyncs `owner.json` (temp file + fsync + `rename`).
pub fn write_owner_atomic(path: &Path, owner: &ImageOwner) -> Result<(), ImagesError> {
    if let Err(reason) = owner.validate() {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason,
        });
    }
    let bytes = serde_json::to_vec(owner).map_err(|error| ImagesError::InvalidMeta {
        path: path.to_owned(),
        reason: error.to_string(),
    })?;
    write_bytes_atomic(path, &bytes)
}

/// Verifies that `folder` is either missing or a real directory (not a symlink or file).
pub fn ensure_real_dir_or_missing(folder: &Path) -> Result<bool, ImagesError> {
    match fs::symlink_metadata(folder) {
        Ok(meta) if meta.file_type().is_dir() => Ok(true),
        Ok(_) => Err(ImagesError::Io {
            action: "verify real directory at",
            path: folder.to_owned(),
            error: io::Error::other("path exists and is not a real directory (symlinks are not allowed)"),
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(ImagesError::Io {
            action: "inspect",
            path: folder.to_owned(),
            error,
        }),
    }
}

fn read_owner_raw_bytes(path: &Path) -> Result<Option<Vec<u8>>, ImagesError> {
    let file = match open_regular_nofollow(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ImagesError::Io {
                action: "open",
                path: path.to_owned(),
                error,
            });
        }
    };
    let meta = file.metadata().map_err(|error| ImagesError::Io {
        action: "stat",
        path: path.to_owned(),
        error,
    })?;
    if meta.len() > MAX_STATE_BYTES {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason: format!("owner metadata size {} bytes exceeds limit of {MAX_STATE_BYTES} bytes", meta.len()),
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| ImagesError::Io {
            action: "read",
            path: path.to_owned(),
            error,
        })?;
    Ok(Some(bytes))
}

/// Restores `owner.json` to its prior state if dropped before `.commit()` is called.
struct OwnerRollbackGuard<'a> {
    folder: &'a Path,
    prior_bytes: Option<Option<Vec<u8>>>,
}

impl<'a> OwnerRollbackGuard<'a> {
    fn new(folder: &'a Path, prior_bytes: Option<Option<Vec<u8>>>) -> Self {
        Self { folder, prior_bytes }
    }

    fn commit(&mut self) {
        self.prior_bytes = None;
    }
}

impl Drop for OwnerRollbackGuard<'_> {
    fn drop(&mut self) {
        let Some(prior) = self.prior_bytes.take() else {
            return;
        };
        let path = owner_path(self.folder);
        match prior {
            Some(bytes) => {
                if let Err(error) = write_bytes_atomic(&path, &bytes) {
                    crate::log::err(format_args!("rask-host: warning: cannot restore owner metadata {}: {error}", path.display()));
                }
            }
            None => remove_owner_best_effort(self.folder),
        }
    }
}

fn remove_owner_strict(folder: &Path) -> Result<(), ImagesError> {
    let path = owner_path(folder);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ImagesError::Io {
            action: "remove owner metadata",
            path,
            error,
        }),
    }
}

fn remove_owner_best_effort(folder: &Path) {
    if let Err(error) = remove_owner_strict(folder) {
        crate::log::err(format_args!("rask-host: warning: {error}"));
    }
}

/// Opens `images/<os>/<name>/.lock` if the folder exists as a real directory (rejecting symlinks).
fn open_locked_folder(data_dir: &Path, os: GuestOs, name: &ImageName, exclusive: bool) -> Result<Option<(PathBuf, File)>, ImagesError> {
    let folder = image_folder(data_dir, os, name);
    if !ensure_real_dir_or_missing(&folder)? {
        return Ok(None);
    }
    let lock_path = folder.join(".lock");
    let lock = open_lock_file(&lock_path).map_err(|error| ImagesError::Io {
        action: "open",
        path: lock_path.clone(),
        error,
    })?;
    let locked = if exclusive { lock.lock() } else { lock.lock_shared() };
    locked.map_err(|error| ImagesError::Io {
        action: "lock",
        path: lock_path,
        error,
    })?;
    Ok(Some((folder, lock)))
}

#[cfg(any(feature = "s3", test))]
fn list_folder_versions_locked(folder: &Path, os: GuestOs) -> Result<Vec<u64>, ImagesError> {
    let entries = fs::read_dir(folder).map_err(|error| ImagesError::Io {
        action: "list",
        path: folder.to_owned(),
        error,
    })?;
    let mut versions = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| ImagesError::Io {
            action: "list",
            path: folder.to_owned(),
            error,
        })?;
        if entry.file_type().is_ok_and(|ft| ft.is_file())
            && let Some(number) = version_of(&entry.file_name(), os)
        {
            versions.push(number);
        }
    }
    versions.sort_unstable();
    Ok(versions)
}

#[cfg(any(feature = "s3", test))]
fn folder_has_unsynced_versions_locked(folder: &Path, os: GuestOs) -> Result<bool, ImagesError> {
    for ver in list_folder_versions_locked(folder, os)? {
        let sidecar = state_path(folder, ver);
        match read_state(&sidecar)? {
            Some(state) if state.synced => {}
            // Missing `N.state.json` (local CLI-seeded) or `synced: false` (pending S3 upload):
            // not a disposable S3 cache copy.
            Some(_) | None => return Ok(true),
        }
    }
    Ok(false)
}

/// Returns `true` when `<os>/<name>` has any local version that is not a synced S3 cache copy
/// (either `synced: false` pending upload or a local-only CLI-seeded disk with no `N.state.json`).
#[cfg(feature = "s3")]
pub fn has_unsynced_versions(data_dir: &Path, os: GuestOs, name: &ImageName) -> Result<bool, ImagesError> {
    let Some((folder, _lock)) = open_locked_folder(data_dir, os, name, false)? else {
        return Ok(false);
    };
    folder_has_unsynced_versions_locked(&folder, os)
}

/// Reconciles local `owner.json` (and stale synced cached versions when S3 reports `NotPresent`)
/// on an S3-backed host against the authoritative remote S3 ownership under `folder/.lock`.
/// Refuses to modify local state if any local-only or `synced: false` version exists (returning
/// `Ok(false)` so the caller enforces local ownership instead).
#[cfg(feature = "s3")]
pub fn reconcile_synced_local_owner(
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    remote_owner: &LocalImageOwnership,
) -> Result<bool, ImagesError> {
    let Some((folder, _lock)) = open_locked_folder(data_dir, os, name, true)? else {
        return Ok(true);
    };
    if folder_has_unsynced_versions_locked(&folder, os)? {
        return Ok(false);
    }
    let o_path = owner_path(&folder);
    match remote_owner {
        LocalImageOwnership::Owned(owner) => write_owner_atomic(&o_path, owner)?,
        LocalImageOwnership::Unowned => remove_owner_strict(&folder)?,
        LocalImageOwnership::NotPresent => {
            // Remote S3 image was deleted: remove stale `synced: true` cached versions so a new
            // branch can recreate `<os>/<name>` cleanly without hitting `UnownedClaimDenied`.
            for ver in list_folder_versions_locked(&folder, os)? {
                let target_path = folder.join(format!("{ver}.{}", os.disk_extension()));
                match fs::remove_file(&target_path) {
                    Ok(()) => remove_sidecars_best_effort(&folder, ver),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => remove_sidecars_best_effort(&folder, ver),
                    Err(error) => {
                        return Err(ImagesError::Io {
                            action: "remove stale synced image version",
                            path: target_path,
                            error,
                        });
                    }
                }
            }
            remove_owner_strict(&folder)?;
        }
    }
    sync_dir(&folder).map_err(|error| ImagesError::Io {
        action: "sync",
        path: folder,
        error,
    })?;
    Ok(true)
}

/// Atomically verifies under the folder's shared `.lock` that `<version>.<ext>` exists as a
/// regular file and returns its exact [`DiskIdentity`] together with the folder's `owner.json`.
#[cfg(feature = "s3")]
pub fn read_disk_identity_and_owner_locked(
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    version: u64,
) -> Result<Option<(DiskIdentity, Option<ImageOwner>)>, ImagesError> {
    let Some((folder, _lock)) = open_locked_folder(data_dir, os, name, false)? else {
        return Ok(None);
    };
    let disk_path = folder.join(format!("{version}.{}", os.disk_extension()));
    let disk_file = match open_regular_nofollow(&disk_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ImagesError::Io {
                action: "open",
                path: disk_path,
                error,
            });
        }
    };
    let id = disk_identity_from_file(&disk_file, &disk_path)?;
    let owner = read_owner(&owner_path(&folder))?;
    Ok(Some((id, owner)))
}

/// Inspects local ownership of `<os>/<name>` under the folder's shared `.lock`.
/// Returns `NotPresent` when no image versions exist locally (even if an empty folder lingers).
pub fn local_owner(data_dir: &Path, os: GuestOs, name: &ImageName) -> Result<LocalImageOwnership, ImagesError> {
    let Some((folder, _lock)) = open_locked_folder(data_dir, os, name, false)? else {
        return Ok(LocalImageOwnership::NotPresent);
    };
    if latest(data_dir, os, name)?.is_none() {
        return Ok(LocalImageOwnership::NotPresent);
    }
    match read_owner(&owner_path(&folder))? {
        Some(owner) => Ok(LocalImageOwnership::Owned(owner)),
        None => Ok(LocalImageOwnership::Unowned),
    }
}

/// Reads and validates a tiny `<N>.state.json` sidecar without following symlinks.
/// Returns `Ok(None)` when the sidecar does not exist (for example local-only images).
pub fn read_state(path: &Path) -> Result<Option<ImageState>, ImagesError> {
    let file = match open_regular_nofollow(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ImagesError::Io {
                action: "open",
                path: path.to_owned(),
                error,
            });
        }
    };
    let meta = file.metadata().map_err(|error| ImagesError::Io {
        action: "stat",
        path: path.to_owned(),
        error,
    })?;
    if meta.len() > MAX_STATE_BYTES {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason: format!("state sidecar size {} bytes exceeds limit of {MAX_STATE_BYTES} bytes", meta.len()),
        });
    }
    let mut text = String::new();
    file.take(MAX_STATE_BYTES.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|error| ImagesError::Io {
            action: "read",
            path: path.to_owned(),
            error,
        })?;
    let parsed: ImageState = serde_json::from_str(&text).map_err(|error| ImagesError::InvalidMeta {
        path: path.to_owned(),
        reason: error.to_string(),
    })?;
    if parsed.format_version != MANIFEST_FORMAT_VERSION {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason: format!(
                "unsupported format_version {} (this rask-host supports format_version {MANIFEST_FORMAT_VERSION})",
                parsed.format_version
            ),
        });
    }
    if parsed.chunk_size == 0 {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason: String::from("chunk_size must be > 0"),
        });
    }
    Ok(Some(parsed))
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), ImagesError> {
    let io_error = |action, p: &Path| {
        let p = p.to_owned();
        move |error| ImagesError::Io { action, path: p, error }
    };
    let Some(parent) = path.parent() else {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason: String::from("metadata path has no parent directory"),
        });
    };
    let Some(file_name) = path.file_name().and_then(OsStr::to_str) else {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason: String::from("metadata filename is not valid UTF-8"),
        });
    };
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    if let Err(error) = fs::remove_file(&tmp_path)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(io_error("remove stale temp file", &tmp_path)(error));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(io_error("create temp sidecar file", &tmp_path))?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        if let Err(rm_err) = fs::remove_file(&tmp_path) {
            crate::log::err(format_args!("rask-host: warning: cannot remove temp sidecar {}: {rm_err}", tmp_path.display()));
        }
        return Err(io_error("write temp sidecar file", &tmp_path)(error));
    }
    drop(file);
    if let Err(error) = fs::rename(&tmp_path, path) {
        if let Err(rm_err) = fs::remove_file(&tmp_path) {
            crate::log::err(format_args!("rask-host: warning: cannot remove temp sidecar {}: {rm_err}", tmp_path.display()));
        }
        return Err(io_error("publish sidecar file", path)(error));
    }
    sync_dir(parent).map_err(io_error("sync directory", parent))
}

/// Atomically writes a tiny `N.state.json` sidecar (mode `0600`, `O_CREAT | O_EXCL | O_NOFOLLOW`
/// temp file, `fsync`, rename, and parent directory `fsync`).
pub fn write_state_atomic(path: &Path, state: &ImageState) -> Result<(), ImagesError> {
    let bytes = serde_json::to_vec(state).map_err(|error| ImagesError::InvalidMeta {
        path: path.to_owned(),
        reason: error.to_string(),
    })?;
    write_bytes_atomic(path, &bytes)
}

/// Reads and strictly validates a sparse binary `<N>.chunks` file without following symlinks.
/// Returns `Ok(None)` when the file does not exist; returns `Err(InvalidMeta)` on bad magic,
/// unsupported version, truncation, trailing garbage, or unsorted/out-of-range chunk indices.
#[cfg(any(feature = "s3", test))]
pub fn read_chunks(path: &Path) -> Result<Option<ChunksIndex>, ImagesError> {
    let file = match open_regular_nofollow(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ImagesError::Io {
                action: "open",
                path: path.to_owned(),
                error,
            });
        }
    };
    let meta = file.metadata().map_err(|error| ImagesError::Io {
        action: "stat",
        path: path.to_owned(),
        error,
    })?;
    let file_len = meta.len();
    if file_len > MAX_CHUNKS_FILE_BYTES {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason: format!("chunks file size {file_len} bytes exceeds limit of {MAX_CHUNKS_FILE_BYTES} bytes"),
        });
    }
    let cap = usize::try_from(file_len).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(MAX_CHUNKS_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|error| ImagesError::Io {
            action: "read",
            path: path.to_owned(),
            error,
        })?;
    if buf.len() < CHUNKS_HEADER_BYTES {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason: format!("chunks file truncated: {} bytes < {CHUNKS_HEADER_BYTES}-byte header", buf.len()),
        });
    }
    let bad = |reason: String| ImagesError::InvalidMeta { path: path.to_owned(), reason };
    let magic = buf.get(0..8).ok_or_else(|| bad(String::from("missing magic")))?;
    if magic != CHUNKS_MAGIC {
        return Err(bad(String::from("invalid chunks magic header (expected RASKCHK1)")));
    }
    let read_u32 = |off: usize| -> Result<u32, ImagesError> {
        let slice = buf.get(off..off.saturating_add(4)).ok_or_else(|| bad(String::from("truncated u32 header field")))?;
        let arr: [u8; 4] = slice.try_into().map_err(|_| bad(String::from("invalid u32 header slice")))?;
        Ok(u32::from_le_bytes(arr))
    };
    let read_u64 = |off: usize| -> Result<u64, ImagesError> {
        let slice = buf.get(off..off.saturating_add(8)).ok_or_else(|| bad(String::from("truncated u64 header field")))?;
        let arr: [u8; 8] = slice.try_into().map_err(|_| bad(String::from("invalid u64 header slice")))?;
        Ok(u64::from_le_bytes(arr))
    };
    let read_i64 = |off: usize| -> Result<i64, ImagesError> {
        let slice = buf.get(off..off.saturating_add(8)).ok_or_else(|| bad(String::from("truncated i64 header field")))?;
        let arr: [u8; 8] = slice.try_into().map_err(|_| bad(String::from("invalid i64 header slice")))?;
        Ok(i64::from_le_bytes(arr))
    };

    let format_version = read_u32(8)?;
    if format_version != MANIFEST_FORMAT_VERSION {
        return Err(bad(format!(
            "unsupported chunks format_version {format_version} (supported: {MANIFEST_FORMAT_VERSION})"
        )));
    }
    let chunk_size = read_u64(12)?;
    if chunk_size == 0 {
        return Err(bad(String::from("chunks header chunk_size must be > 0")));
    }
    let disk = DiskIdentity {
        dev: read_u64(20)?,
        ino: read_u64(28)?,
        size_bytes: read_u64(36)?,
        mtime_sec: read_i64(44)?,
        mtime_nsec: read_i64(52)?,
    };
    let count = read_u32(60)?;
    if count > MAX_CHUNKS_RECORDS {
        return Err(bad(format!("chunks count {count} exceeds maximum {MAX_CHUNKS_RECORDS}")));
    }
    let count_usize = usize::try_from(count).unwrap_or(0);
    let expected_len = CHUNKS_HEADER_BYTES.saturating_add(count_usize.saturating_mul(CHUNKS_RECORD_BYTES));
    if buf.len() != expected_len {
        return Err(bad(format!(
            "chunks file length {} does not match header count {count} (expected {expected_len} bytes)",
            buf.len()
        )));
    }

    let max_chunks = disk.size_bytes.div_ceil(chunk_size);
    let mut records = Vec::with_capacity(count_usize);
    let mut prev_index: Option<u64> = None;
    let body = buf.get(CHUNKS_HEADER_BYTES..).ok_or_else(|| bad(String::from("missing chunks body")))?;
    let (chunk_slices, remainder) = body.as_chunks::<CHUNKS_RECORD_BYTES>();
    if !remainder.is_empty() {
        return Err(bad(String::from("chunks body length is not a multiple of record size")));
    }
    for chunk_slice in chunk_slices {
        let idx_arr: [u8; 8] = chunk_slice
            .get(0..8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| bad(String::from("invalid chunk index bytes")))?;
        let index = u64::from_le_bytes(idx_arr);
        if index >= max_chunks {
            return Err(bad(format!("chunk index {index} out of range for disk size {}", disk.size_bytes)));
        }
        if let Some(prev) = prev_index
            && index <= prev
        {
            return Err(bad(format!("chunks records not strictly sorted ({index} after {prev})")));
        }
        prev_index = Some(index);
        let sha256: [u8; 32] = chunk_slice
            .get(8..40)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| bad(String::from("invalid chunk sha256 bytes")))?;
        records.push(BinaryChunkRecord { index, sha256 });
    }

    Ok(Some(ChunksIndex {
        format_version,
        chunk_size,
        disk,
        records,
    }))
}

/// Atomically writes an immutable sparse binary `<N>.chunks` file bound to `disk`.
#[cfg(any(feature = "s3", test))]
pub fn write_chunks_atomic(path: &Path, chunk_size: u64, disk: DiskIdentity, records: &[BinaryChunkRecord]) -> Result<(), ImagesError> {
    if chunk_size == 0 {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason: String::from("chunk_size must be > 0"),
        });
    }
    let count = u32::try_from(records.len()).map_err(|_| ImagesError::InvalidMeta {
        path: path.to_owned(),
        reason: format!("record count {} exceeds u32::MAX", records.len()),
    })?;
    if count > MAX_CHUNKS_RECORDS {
        return Err(ImagesError::InvalidMeta {
            path: path.to_owned(),
            reason: format!("record count {count} exceeds maximum {MAX_CHUNKS_RECORDS}"),
        });
    }
    let mut prev_index: Option<u64> = None;
    let total_bytes = CHUNKS_HEADER_BYTES.saturating_add(records.len().saturating_mul(CHUNKS_RECORD_BYTES));
    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(CHUNKS_MAGIC);
    out.extend_from_slice(&MANIFEST_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&chunk_size.to_le_bytes());
    out.extend_from_slice(&disk.dev.to_le_bytes());
    out.extend_from_slice(&disk.ino.to_le_bytes());
    out.extend_from_slice(&disk.size_bytes.to_le_bytes());
    out.extend_from_slice(&disk.mtime_sec.to_le_bytes());
    out.extend_from_slice(&disk.mtime_nsec.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for rec in records {
        if let Some(prev) = prev_index
            && rec.index <= prev
        {
            return Err(ImagesError::InvalidMeta {
                path: path.to_owned(),
                reason: format!("chunk records must be strictly sorted ({} after {prev})", rec.index),
            });
        }
        prev_index = Some(rec.index);
        out.extend_from_slice(&rec.index.to_le_bytes());
        out.extend_from_slice(&rec.sha256);
    }
    write_bytes_atomic(path, &out)
}

/// Reads `chunks_path` and verifies its embedded [`DiskIdentity`] matches the opened `disk_file`'s
/// `fstat`. Returns `Ok(None)` if the chunks file is missing or its identity does not match (safe
/// fallback to full scan / full download).
#[cfg(any(feature = "s3", test))]
pub fn read_chunks_verified_file(disk_file: &File, disk_path: &Path, chunks_path: &Path) -> Result<Option<ChunksIndex>, ImagesError> {
    let actual_id = disk_identity_from_file(disk_file, disk_path)?;
    let Some(index) = read_chunks(chunks_path)? else {
        return Ok(None);
    };
    if index.disk != actual_id {
        return Ok(None);
    }
    Ok(Some(index))
}

/// Opens `disk_path` (`O_NOFOLLOW`), reads `chunks_path`, and verifies its [`DiskIdentity`] matches
/// the disk's `fstat`. Returns `Ok(None)` on missing chunks file or any identity mismatch.
#[cfg(test)]
pub fn read_chunks_verified(disk_path: &Path, chunks_path: &Path) -> Result<Option<ChunksIndex>, ImagesError> {
    let disk_file = open_regular_nofollow(disk_path).map_err(|error| ImagesError::Io {
        action: "open",
        path: disk_path.to_owned(),
        error,
    })?;
    read_chunks_verified_file(&disk_file, disk_path, chunks_path)
}

/// Writes `images/<os>/<NAME>/<version>.state.json` (and optionally `<version>.chunks`) while
/// holding the folder's exclusive `.lock`, serializing against `touch_last_used`, `save_and_prune`,
/// and `evict_lru_synced_images`. Returns `Ok(false)` without writing if `<version>.<ext>` was
/// already pruned or replaced (disk identity mismatch), avoiding orphaned or mismatched sidecars.
#[cfg(any(feature = "s3", test))]
pub fn write_sidecars_locked(
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    version: u64,
    state: &ImageState,
    chunks: Option<&[BinaryChunkRecord]>,
) -> Result<bool, ImagesError> {
    let folder = image_folder(data_dir, os, name);
    let lock_path = folder.join(".lock");
    let lock = open_lock_file(&lock_path).map_err(|error| ImagesError::Io {
        action: "open lock file",
        path: lock_path.clone(),
        error,
    })?;
    lock.lock().map_err(|error| ImagesError::Io {
        action: "lock",
        path: lock_path,
        error,
    })?;
    let disk_path = folder.join(format!("{version}.{}", os.disk_extension()));
    let disk_file = match open_regular_nofollow(&disk_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(ImagesError::Io {
                action: "open",
                path: disk_path,
                error,
            });
        }
    };
    let actual_id = disk_identity_from_file(&disk_file, &disk_path)?;
    if actual_id != state.disk {
        return Ok(false);
    }
    if let Some(records) = chunks {
        let c_path = chunks_path(&folder, version);
        write_chunks_atomic(&c_path, state.chunk_size, actual_id, records)?;
    }
    let s_path = state_path(&folder, version);
    write_state_atomic(&s_path, state)?;
    Ok(true)
}

/// Atomically publishes a pulled remote disk (`tmp_disk -> N.<ext>`) + `N.chunks` + `N.state.json`
/// under a SINGLE acquisition of the folder's exclusive `.lock`:
/// 1. Re-checks `latest` and its `N.state.json` (aborting as `LocalUnsyncedNewer` or
///    `AlreadyUpToDate` if a newer local version arrived while downloading).
/// 2. `fsync`s `tmp_disk` and moves it atomically (`RENAME_NOREPLACE`) to `<next>.<ext>`.
/// 3. Captures `fstat` [`DiskIdentity`] on the published disk and writes `<next>.chunks` and
///    `<next>.state.json` bound to that exact identity.
/// 4. Syncs parent directories and prunes only older **synced** versions beyond `keep_versions`.
#[cfg(any(feature = "s3", test))]
#[allow(clippy::too_many_arguments)]
pub fn publish_pulled_if_newer(
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    tmp_disk: &Path,
    remote_version_id: &str,
    observed_local_version: Option<u64>,
    chunk_size: u64,
    chunks: &[BinaryChunkRecord],
    remote_owner: Option<&ImageOwner>,
    now_secs: u64,
    keep_versions: Option<u32>,
) -> Result<PublishPulledOutcome, ImagesError> {
    let folder = image_folder(data_dir, os, name);
    let io_error = |action, path: &Path| {
        let path = path.to_owned();
        move |error| ImagesError::Io { action, path, error }
    };
    let _ = ensure_real_dir_or_missing(&folder)?;
    DirBuilder::new().recursive(true).mode(0o700).create(&folder).map_err(io_error("create", &folder))?;
    let lock_path = folder.join(".lock");
    let lock = open_lock_file(&lock_path).map_err(io_error("open", &lock_path))?;
    lock.lock().map_err(io_error("lock", &lock_path))?;

    let latest_ver = latest(data_dir, os, name)?;
    if let Some(ref local_ver) = latest_ver {
        let s_path = state_path(&folder, local_ver.number);
        match read_state(&s_path).ok().flatten() {
            Some(mut state) => {
                if !state.synced && !state.version_id.is_empty() && state.version_id.as_str() >= remote_version_id {
                    touch_state_locked_if_stale(&s_path, &mut state, now_secs);
                    return Ok(PublishPulledOutcome::LocalUnsyncedNewer {
                        local_version_id: state.version_id,
                        local_version: local_ver.number,
                    });
                }
                if state.version_id.as_str() >= remote_version_id {
                    touch_state_locked_if_stale(&s_path, &mut state, now_secs);
                    return Ok(PublishPulledOutcome::AlreadyUpToDate {
                        version_id: state.version_id,
                        local_version: local_ver.number,
                    });
                }
            }
            None => {
                // A concurrent local save arrived while we were downloading and has not written
                // `N.state.json` yet — never regress `latest` past it or prune it.
                if local_ver.number > observed_local_version.unwrap_or(0) {
                    return Ok(PublishPulledOutcome::LocalUnsyncedNewer {
                        local_version_id: String::new(),
                        local_version: local_ver.number,
                    });
                }
            }
        }
    }

    // Refuse to overwrite `owner.json` if any local-only or `synced: false` version is pending upload
    // under a different owner (prevents `spawn_unsynced_retry` from misattributing that local disk).
    if let Some(ref local_ver) = latest_ver
        && folder_has_unsynced_versions_locked(&folder, os)?
    {
        let existing_owner = read_owner(&owner_path(&folder))?;
        if existing_owner.as_ref() != remote_owner {
            let local_vid = read_state(&state_path(&folder, local_ver.number))?
                .map(|s| s.version_id)
                .unwrap_or_default();
            return Ok(PublishPulledOutcome::LocalUnsyncedNewer {
                local_version_id: local_vid,
                local_version: local_ver.number,
            });
        }
    }

    let number = match latest_ver {
        Some(newest) => newest.number.saturating_add(1),
        None => 1,
    };
    let target = folder.join(format!("{number}.{}", os.disk_extension()));
    if target.exists() {
        return Err(ImagesError::Exists(target));
    }

    let disk_file = open_regular_nofollow(tmp_disk).map_err(io_error("open without following symlinks", tmp_disk))?;
    disk_file.sync_all().map_err(io_error("write to disk", tmp_disk))?;
    let published_id = disk_identity_from_file(&disk_file, tmp_disk)?;
    drop(disk_file);

    // Write-ahead sidecars BEFORE `RENAME_NOREPLACE` (mirroring `save_unsynced`): overwrites any
    // orphan `N.state.json` from a prior pre-rename crash so neither `list_unsynced_images` nor a
    // mid-publish crash can ever pair the newly pulled `N.<ext>` with a stale `synced: false` sidecar.
    let c_path = chunks_path(&folder, number);
    write_chunks_atomic(&c_path, chunk_size, published_id, chunks)?;
    let state = ImageState {
        format_version: MANIFEST_FORMAT_VERSION,
        version_id: remote_version_id.to_owned(),
        synced: true,
        claim_unowned: false,
        last_used: now_secs,
        chunk_size,
        disk: published_id,
    };
    let s_path = state_path(&folder, number);
    if let Err(error) = write_state_atomic(&s_path, &state) {
        remove_sidecars_best_effort(&folder, number);
        return Err(error);
    }

    // Snapshot prior `owner.json` bytes; guard restores it automatically if updating or renaming fails.
    let o_path = owner_path(&folder);
    let prior_owner_bytes = match read_owner_raw_bytes(&o_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            remove_sidecars_best_effort(&folder, number);
            return Err(error);
        }
    };
    let mut owner_guard = OwnerRollbackGuard::new(&folder, Some(prior_owner_bytes));
    let owner_update_res = match remote_owner {
        Some(owner) => write_owner_atomic(&o_path, owner),
        None => remove_owner_strict(&folder),
    };
    if let Err(error) = owner_update_res {
        remove_sidecars_best_effort(&folder, number);
        return Err(error);
    }

    match renameat_with(CWD, tmp_disk, CWD, &target, RenameFlags::NOREPLACE) {
        Ok(()) => owner_guard.commit(),
        Err(Errno::EXIST) => {
            remove_sidecars_best_effort(&folder, number);
            return Err(ImagesError::Exists(target));
        }
        Err(errno) => {
            remove_sidecars_best_effort(&folder, number);
            return Err(ImagesError::Io {
                action: "move the image into place at",
                path: target,
                error: errno.into(),
            });
        }
    }

    sync_image_dirs_after_publish(data_dir, os, name, number, &folder, &target, &mut sync_dir)?;
    if let Some(keep) = keep_versions {
        prune_folder_locked(&folder, os, name.as_str(), keep, &mut sync_dir);
    }
    Ok(PublishPulledOutcome::Published { version: number })
}

fn sync_image_dirs_after_publish(
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    version: u64,
    folder: &Path,
    target: &Path,
    sync_dir_fn: &mut impl FnMut(&Path) -> io::Result<()>,
) -> Result<(), ImagesError> {
    let images = data_dir.join("images");
    let os_dir = images.join(os.as_str());
    for dir in [folder, os_dir.as_path(), images.as_path(), data_dir] {
        if let Err(source) = sync_dir_fn(dir) {
            return Err(ImagesError::PublishedButUnsynced {
                name: name.as_str().to_owned(),
                version,
                final_path: target.to_owned(),
                dir_path: dir.to_owned(),
                source,
            });
        }
    }
    Ok(())
}

fn touch_state_locked_if_stale(sidecar: &Path, state: &mut ImageState, now_secs: u64) {
    if now_secs <= state.last_used || now_secs.saturating_sub(state.last_used) < TOUCH_LAST_USED_MIN_INTERVAL_SECS {
        return;
    }
    state.last_used = now_secs;
    if let Err(error) = write_state_atomic(sidecar, state) {
        crate::log::err(format_args!("rask-host: warning: cannot update last_used in {}: {error}", sidecar.display()));
    }
}

/// Prunes older versions of one `<os>/<name>` folder under its exclusive `.lock`, keeping the
/// newest `keep` versions. Never deletes any version marked `synced: false`.
#[cfg(feature = "s3")]
pub fn prune_image_versions(data_dir: &Path, os: GuestOs, name: &ImageName, keep: u32) {
    let Ok(Some((folder, _lock))) = open_locked_folder(data_dir, os, name, true) else {
        return;
    };
    prune_folder_locked(&folder, os, name.as_str(), keep, &mut sync_dir);
}

/// Best-effort updates `last_used` in `images/<os>/<NAME>/<version>.state.json` (~200 B) when the
/// sidecar exists, throttling rewrites to at most once every 60 seconds.
pub fn touch_last_used(data_dir: &Path, os: GuestOs, name: &ImageName, version: u64, now_secs: u64) {
    let Ok(Some((folder, _lock))) = open_locked_folder(data_dir, os, name, true) else {
        return;
    };
    let sidecar = state_path(&folder, version);
    let Ok(Some(mut state)) = read_state(&sidecar) else {
        return;
    };
    touch_state_locked_if_stale(&sidecar, &mut state, now_secs);
}

fn remove_chunks_and_legacy_best_effort(folder: &Path, version: u64) {
    for path in [chunks_path(folder, version), legacy_meta_path(folder, version)] {
        crate::util::remove_file_if_exists(&path, "sidecar");
    }
}

fn remove_sidecars_best_effort(folder: &Path, version: u64) {
    crate::util::remove_file_if_exists(&state_path(folder, version), "sidecar");
    remove_chunks_and_legacy_best_effort(folder, version);
}

/// Saves a finished image disk as the next version of `name` for `os` and returns the version number.
/// The disk is moved, not copied: it is a private clone in the run folder on the same filesystem, so
/// the move is atomic and a crash leaves either the whole version or nothing. The lock makes two
/// saves of one name pick two numbers: it is held while the number is chosen and the file is moved,
/// and released when `lock` is dropped.
#[cfg(test)]
pub fn save(data_dir: &Path, os: GuestOs, name: &ImageName, disk: &Path) -> Result<u64, ImagesError> {
    save_with_dir_sync(data_dir, os, name, disk, None, None, None, sync_dir)
}

/// Saves a finished image disk as the next version of `name` for `os`, then prunes older versions
/// beyond the newest `keep` (at least 1) while still holding the exclusive `.lock`.
#[cfg(test)]
pub fn save_and_prune(data_dir: &Path, os: GuestOs, name: &ImageName, disk: &Path, keep: u32) -> Result<u64, ImagesError> {
    save_with_dir_sync(data_dir, os, name, disk, Some(keep.max(1)), None, None, sync_dir)
}

/// Saves a finished image disk as the next version of `name` for `os` and durably writes its
/// `N.state.json` (`synced: false`, bound to `disk`'s inode identity and `version_id`) under the
/// same exclusive `.lock` **before** publishing `N.<ext>` via `RENAME_NOREPLACE`.
///
/// Write-ahead ordering eliminates the crash/concurrency window between publishing `N.<ext>` and
/// marking it `synced: false`: `N.<ext>` can never appear on disk without its `synced: false`
/// sidecar protecting it from pruning, LRU eviction, or stale S3 pulls.
#[cfg(test)]
pub fn save_unsynced(
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    disk: &Path,
    version_id: &str,
    keep: Option<u32>,
) -> Result<u64, ImagesError> {
    save_with_dir_sync(data_dir, os, name, disk, keep.map(|k| k.max(1)), Some(version_id), None, sync_dir)
}

/// Unified save entrypoint used by `LocalBtrfs::save_run_disk`, enforcing optional per-image
/// `(repo, branch)` ownership, optional write-ahead `synced: false` sidecar, and optional pruning
/// under a single acquisition of `images/<os>/<name>/.lock`.
pub fn save_with_options(
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    disk: &Path,
    keep: Option<u32>,
    unsynced_version_id: Option<&str>,
    owner_guard: Option<SaveOwnerGuard<'_>>,
) -> Result<u64, ImagesError> {
    save_with_dir_sync(data_dir, os, name, disk, keep.map(|k| k.max(1)), unsynced_version_id, owner_guard, sync_dir)
}

/// Iterates real (non-symlink) valid-name image folders across Linux and Windows.
fn for_each_image_folder(data_dir: &Path, context: &str, mut visit: impl FnMut(GuestOs, ImageName, PathBuf)) {
    for os in [GuestOs::Linux, GuestOs::Windows] {
        let os_dir = data_dir.join("images").join(os.as_str());
        let entries = match fs::read_dir(&os_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                crate::log::err(format_args!("rask-host: warning: cannot read {} for {context}: {error}", os_dir.display()));
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    crate::log::err(format_args!("rask-host: warning: cannot read entry in {}: {error}", os_dir.display()));
                    continue;
                }
            };
            let folder = entry.path();
            if !fs::symlink_metadata(&folder).is_ok_and(|m| m.file_type().is_dir()) {
                continue;
            }
            let Some(name_str) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(name) = ImageName::new(&name_str) else {
                continue;
            };
            visit(os, name, folder);
        }
    }
}

/// Prunes old versions across all existing Linux and Windows images under `<data-dir>/images/`,
/// keeping the newest `keep` (at least 1) versions per image. Never deletes the
/// newest or last version of any image, and skips symlinks.
pub fn prune_all(data_dir: &Path, keep: u32) {
    let keep = keep.max(1);
    for_each_image_folder(data_dir, "image pruning", |os, name, folder| {
        let lock_path = folder.join(".lock");
        let lock = match open_lock_file(&lock_path) {
            Ok(lock) => lock,
            Err(error) => {
                crate::log::err(format_args!("rask-host: warning: cannot open {} for image pruning: {error}", lock_path.display()));
                return;
            }
        };
        if let Err(error) = lock.lock() {
            crate::log::err(format_args!("rask-host: warning: cannot lock {} for image pruning: {error}", lock_path.display()));
            return;
        }
        prune_folder_locked(&folder, os, name.as_str(), keep, &mut sync_dir);
    });
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    crate::util::sync_dir(dir)
}

fn prune_folder_locked(folder: &Path, os: GuestOs, name: &str, keep: u32, sync_dir_fn: &mut impl FnMut(&Path) -> io::Result<()>) {
    let keep_count = usize::try_from(keep.max(1)).unwrap_or(1);
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) => {
            crate::log::err(format_args!("rask-host: warning: cannot list {} for image pruning: {error}", folder.display()));
            return;
        }
    };
    let mut versions = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => {
                if entry.file_type().is_ok_and(|ft| ft.is_file())
                    && let Some(number) = version_of(&entry.file_name(), os)
                {
                    versions.push(number);
                }
            }
            Err(error) => {
                crate::log::err(format_args!("rask-host: warning: cannot read entry in {}: {error}", folder.display()));
            }
        }
    }
    if versions.len() <= keep_count {
        return;
    }
    versions.sort_unstable();
    let remove_count = versions.len().saturating_sub(keep_count);
    let mut deleted: usize = 0;
    for &version in versions.iter().take(remove_count) {
        // Never prune any version whose `N.state.json` is marked `synced: false` (or unreadable,
        // failing closed so pending S3 uploads are never discarded).
        let s_path = state_path(folder, version);
        match read_state(&s_path) {
            Ok(Some(state)) if !state.synced => continue,
            Ok(Some(_) | None) => {}
            Err(error) => {
                crate::log::err(format_args!(
                    "rask-host: warning: skipping prune of {os} image '{name}' v{version} due to unreadable state sidecar {}: {error}",
                    s_path.display()
                ));
                continue;
            }
        }
        let path = folder.join(format!("{version}.{}", os.disk_extension()));
        match fs::remove_file(&path) {
            Ok(()) => {
                remove_sidecars_best_effort(folder, version);
                deleted = deleted.saturating_add(1);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                remove_sidecars_best_effort(folder, version);
            }
            Err(error) => {
                crate::log::err(format_args!("rask-host: warning: cannot prune old image version {}: {error}", path.display()));
            }
        }
    }
    if deleted > 0 {
        if let Err(error) = sync_dir_fn(folder) {
            crate::log::err(format_args!("rask-host: warning: cannot sync {} after image pruning: {error}", folder.display()));
        }
        crate::log::info(format_args!(
            "rask-host: pruned {deleted} old version(s) of {os} image '{name}' (keeping newest {keep_count})"
        ));
    }
}

/// Enforces per-image `(repo, branch)` ownership under `folder/.lock` and stages `owner.json`
/// changes, returning `Ok(Some(prior_bytes))` when `owner.json` was modified so any subsequent
/// failure before/during `RENAME_NOREPLACE` restores the exact prior state.
fn enforce_and_stage_owner(
    folder: &Path,
    os: GuestOs,
    name: &ImageName,
    has_existing_versions: bool,
    owner_guard: Option<SaveOwnerGuard<'_>>,
) -> Result<Option<Option<Vec<u8>>>, ImagesError> {
    let o_path = owner_path(folder);
    let Some(guard) = owner_guard else {
        if has_existing_versions {
            return Ok(None);
        }
        let prior = read_owner_raw_bytes(&o_path)?;
        if prior.is_none() {
            return Ok(None);
        }
        remove_owner_strict(folder)?;
        return Ok(Some(prior));
    };

    if has_existing_versions {
        match read_owner(&o_path)? {
            Some(existing) if existing == *guard.owner => return Ok(None),
            Some(existing) => {
                return Err(ImagesError::OwnerMismatch {
                    os,
                    name: name.as_str().to_owned(),
                    owner: existing.to_string(),
                    caller: guard.owner.to_string(),
                });
            }
            None if guard.allow_claim_unowned => {
                write_owner_atomic(&o_path, guard.owner)?;
                return Ok(Some(None));
            }
            None => {
                return Err(ImagesError::UnownedClaimDenied {
                    os,
                    name: name.as_str().to_owned(),
                    caller: guard.owner.to_string(),
                });
            }
        }
    }

    let prior = read_owner_raw_bytes(&o_path)?;
    write_owner_atomic(&o_path, guard.owner)?;
    Ok(Some(prior))
}

#[allow(clippy::too_many_arguments)]
fn save_with_dir_sync(
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    disk: &Path,
    keep_versions: Option<u32>,
    unsynced_version_id: Option<&str>,
    owner_guard: Option<SaveOwnerGuard<'_>>,
    mut sync_dir_fn: impl FnMut(&Path) -> io::Result<()>,
) -> Result<u64, ImagesError> {
    let folder = image_folder(data_dir, os, name);
    if let Some(version_id) = unsynced_version_id
        && version_id.is_empty()
    {
        return Err(ImagesError::InvalidMeta {
            path: folder,
            reason: String::from("unsynced version_id must not be empty"),
        });
    }
    if let Some(guard) = owner_guard
        && let Err(reason) = guard.owner.validate()
    {
        return Err(ImagesError::InvalidMeta {
            path: owner_path(&folder),
            reason,
        });
    }
    let io_error = |action, path: &Path| {
        let path = path.to_owned();
        move |error| ImagesError::Io { action, path, error }
    };
    let _ = ensure_real_dir_or_missing(&folder)?;
    DirBuilder::new().recursive(true).mode(0o700).create(&folder).map_err(io_error("create", &folder))?;
    let lock_path = folder.join(".lock");
    let lock = open_lock_file(&lock_path).map_err(io_error("open", &lock_path))?;
    lock.lock().map_err(io_error("lock", &lock_path))?;

    let existing_latest = latest(data_dir, os, name)?;
    let number = match existing_latest {
        Some(ref newest) => newest.number.saturating_add(1),
        None => 1,
    };
    let target = folder.join(format!("{number}.{}", os.disk_extension()));
    // `rename` replaces an existing file without a word, so check first (we hold the lock).
    if target.exists() {
        return Err(ImagesError::Exists(target));
    }

    // Enforce per-image `(repo, branch)` ownership atomically under `.lock` before publishing;
    // `owner_rollback` restores prior `owner.json` automatically if any step before rename fails.
    let mut owner_rollback = OwnerRollbackGuard::new(
        &folder,
        enforce_and_stage_owner(&folder, os, name, existing_latest.is_some(), owner_guard)?,
    );

    // Durable across a power loss: force data to disk before `RENAME_NOREPLACE` (Firecracker does
    // not flush host page cache), and open with O_NOFOLLOW | O_CLOEXEC to reject jail symlinks.
    let disk_file = open_regular_nofollow(disk).map_err(io_error("open without following symlinks", disk))?;
    disk_file.sync_all().map_err(io_error("write to disk", disk))?;
    let disk_id = disk_identity_from_file(&disk_file, disk)?;
    drop(disk_file);

    // Write-ahead sidecar for S3 mode: write and fsync `N.state.json` (`synced: false`) BEFORE
    // `RENAME_NOREPLACE` publishes `N.<ext>`, so `N.<ext>` never appears without `synced: false`.
    let sidecar_written = if let Some(version_id) = unsynced_version_id {
        remove_chunks_and_legacy_best_effort(&folder, number);
        let state = ImageState {
            format_version: MANIFEST_FORMAT_VERSION,
            version_id: version_id.to_owned(),
            synced: false,
            claim_unowned: owner_guard.is_some_and(|g| g.allow_claim_unowned),
            last_used: unix_now_secs(),
            chunk_size: CHUNK_SIZE_BYTES,
            disk: disk_id,
        };
        write_state_atomic(&state_path(&folder, number), &state)?;
        true
    } else {
        remove_sidecars_best_effort(&folder, number);
        false
    };

    match renameat_with(CWD, disk, CWD, &target, RenameFlags::NOREPLACE) {
        Ok(()) => owner_rollback.commit(),
        Err(Errno::EXIST) => {
            if sidecar_written {
                remove_sidecars_best_effort(&folder, number);
            }
            return Err(ImagesError::Exists(target));
        }
        Err(errno) => {
            if sidecar_written {
                remove_sidecars_best_effort(&folder, number);
            }
            return Err(ImagesError::Io {
                action: "move the image into place at",
                path: target,
                error: errno.into(),
            });
        }
    }
    // Rename succeeded: the new version is now visible on disk. Any directory fsync failure
    // afterwards is reported distinctly so callers and operators know the version was published.
    sync_image_dirs_after_publish(data_dir, os, name, number, &folder, &target, &mut sync_dir_fn)?;
    if let Some(keep) = keep_versions {
        prune_folder_locked(&folder, os, name.as_str(), keep, &mut sync_dir_fn);
    }
    Ok(number)
}

/// One base disk discovered under `bases/<os>/`.
#[derive(Debug, PartialEq, Eq)]
pub struct BaseEntry {
    pub os: GuestOs,
    pub name: String,
    pub active: bool,
    pub allocated_bytes: u64,
    pub modified_unix_secs: Option<u64>,
}

/// One saved image discovered under `images/<os>/<NAME>/`.
#[derive(Debug, PartialEq, Eq)]
pub struct ImageEntry {
    pub os: GuestOs,
    pub name: String,
    pub latest: u64,
    pub versions: Vec<u64>,
    pub latest_allocated_bytes: u64,
    pub latest_modified_unix_secs: Option<u64>,
    pub owner: Option<ImageOwner>,
    pub owner_corrupt: bool,
}

/// Filesystem capacity summary for `<data-dir>` from `statvfs`.
#[derive(Debug, PartialEq, Eq)]
pub struct SpaceSummary {
    pub free_bytes: u64,
    pub total_bytes: u64,
}

/// Complete inventory shown by `rask-host images list`.
#[derive(Debug, PartialEq, Eq)]
pub struct Inventory {
    pub bases: Vec<BaseEntry>,
    pub images: Vec<ImageEntry>,
    pub space: SpaceSummary,
}

/// Summary of what `rask-host images delete` removed.
#[derive(Debug, PartialEq, Eq)]
pub struct DeletedImage {
    pub os: GuestOs,
    pub name: String,
    pub deleted_versions: Vec<u64>,
}

/// Pure integer UTC calendar fields `(year, month, day, hour, minute, second)` from a Unix
/// timestamp in seconds, using Howard Hinnant's civil-from-days algorithm (zero external crates).
fn utc_parts(unix_secs: u64) -> (u64, u64, u64, u64, u64, u64) {
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days.saturating_add(719_468);
    let era = z / 146_097;
    let doe = z.saturating_sub(era.saturating_mul(146_097));
    let yoe = doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096)
        / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(yoe.saturating_mul(365).saturating_add(yoe / 4).saturating_sub(yoe / 100));
    let mp = doy.saturating_mul(5).saturating_add(2) / 153;
    let day = doy.saturating_sub(mp.saturating_mul(153).saturating_add(2) / 5).saturating_add(1);
    let month = if mp < 10 { mp.saturating_add(3) } else { mp.saturating_sub(9) };
    let year = if month <= 2 { y.saturating_add(1) } else { y };
    (year, month, day, hour, minute, second)
}

/// Formats a Unix timestamp in seconds as `YYYY-MM-DD HH:MM UTC`.
pub fn format_utc_timestamp(unix_secs: u64) -> String {
    let (year, month, day, hour, minute, _second) = utc_parts(unix_secs);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

/// Formats a Unix timestamp in seconds as compact UTC `YYYYMMDDTHHMMSSZ` for bare base filenames.
pub fn format_utc_compact(unix_secs: u64) -> String {
    let (year, month, day, hour, minute, second) = utc_parts(unix_secs);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// Formats a byte count in human-readable binary units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    const TIB: u64 = 1024 * 1024 * 1024 * 1024;

    if bytes < KIB {
        return format!("{bytes} B");
    }
    let (unit, suffix) = if bytes < MIB {
        (KIB, "KiB")
    } else if bytes < GIB {
        (MIB, "MiB")
    } else if bytes < TIB {
        (GIB, "GiB")
    } else {
        (TIB, "TiB")
    };
    let tenths = u128::from(bytes).saturating_mul(10).checked_div(u128::from(unit)).unwrap_or(0);
    let whole = tenths / 10;
    let frac = tenths % 10;
    format!("{whole}.{frac} {suffix}")
}

fn modified_unix_secs(meta: &fs::Metadata) -> Option<u64> {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs())
}

fn data_dir_space(data_dir: &Path) -> Result<SpaceSummary, ImagesError> {
    let stat = statvfs(data_dir).map_err(|errno| ImagesError::Io {
        action: "check disk space on",
        path: data_dir.to_owned(),
        error: io::Error::from(errno),
    })?;
    let block_size = if stat.f_frsize > 0 { stat.f_frsize } else { stat.f_bsize };
    let free = u128::from(stat.f_bavail).saturating_mul(u128::from(block_size));
    let total = u128::from(stat.f_blocks).saturating_mul(u128::from(block_size));
    Ok(SpaceSummary {
        free_bytes: u64::try_from(free).unwrap_or(u64::MAX),
        total_bytes: u64::try_from(total).unwrap_or(u64::MAX),
    })
}

/// Inspects `bases/<os>/`, `images/<os>/`, and `<data-dir>` free/total space for `rask-host images list`.
pub fn list_inventory(data_dir: &Path, filter_os: Option<GuestOs>) -> Result<Inventory, ImagesError> {
    if !fs::metadata(data_dir).is_ok_and(|m| m.is_dir()) {
        return Err(ImagesError::DataDirMissing(data_dir.to_owned()));
    }
    let os_list: &[GuestOs] = match filter_os {
        Some(GuestOs::Linux) => &[GuestOs::Linux],
        Some(GuestOs::Windows) => &[GuestOs::Windows],
        None => &[GuestOs::Linux, GuestOs::Windows],
    };

    let mut bases = Vec::new();
    let mut images = Vec::new();
    for &os in os_list {
        collect_bases_for_os(data_dir, os, &mut bases)?;
        collect_images_for_os(data_dir, os, &mut images)?;
    }
    bases.sort_unstable_by(|a, b| (a.os.as_str(), !a.active, &a.name).cmp(&(b.os.as_str(), !b.active, &b.name)));
    images.sort_unstable_by(|a, b| (a.os.as_str(), &a.name).cmp(&(b.os.as_str(), &b.name)));

    let space = data_dir_space(data_dir)?;
    Ok(Inventory { bases, images, space })
}

fn collect_bases_for_os(data_dir: &Path, os: GuestOs, out: &mut Vec<BaseEntry>) -> Result<(), ImagesError> {
    let bases_dir = data_dir.join("bases").join(os.as_str());
    let entries = match fs::read_dir(&bases_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ImagesError::Io {
                action: "list",
                path: bases_dir,
                error,
            });
        }
    };
    let active_name = fs::read_to_string(bases_dir.join("current")).ok().map(|s| s.trim().to_owned());
    let suffix = format!(".{}", os.disk_extension());
    for entry in entries {
        let entry = entry.map_err(|error| ImagesError::Io {
            action: "list",
            path: bases_dir.clone(),
            error,
        })?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(ImagesError::Io {
                    action: "inspect",
                    path,
                    error,
                });
            }
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(base_name) = file_name.strip_suffix(&suffix) else {
            continue;
        };
        if base_name.is_empty() {
            continue;
        }
        out.push(BaseEntry {
            os,
            name: base_name.to_owned(),
            active: active_name.as_deref() == Some(base_name),
            allocated_bytes: meta.blocks().saturating_mul(512),
            modified_unix_secs: modified_unix_secs(&meta),
        });
    }
    Ok(())
}

fn collect_images_for_os(data_dir: &Path, os: GuestOs, out: &mut Vec<ImageEntry>) -> Result<(), ImagesError> {
    let os_dir = data_dir.join("images").join(os.as_str());
    let entries = match fs::read_dir(&os_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ImagesError::Io {
                action: "list",
                path: os_dir,
                error,
            });
        }
    };
    for entry in entries {
        let entry = entry.map_err(|error| ImagesError::Io {
            action: "list",
            path: os_dir.clone(),
            error,
        })?;
        let folder = entry.path();
        let meta = match fs::symlink_metadata(&folder) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(ImagesError::Io {
                    action: "inspect",
                    path: folder,
                    error,
                });
            }
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let Some(name_str) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if ImageName::new(&name_str).is_err() {
            continue;
        }
        let mut found: Vec<(u64, u64, Option<u64>)> = Vec::new();
        let files = match fs::read_dir(&folder) {
            Ok(files) => files,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(ImagesError::Io {
                    action: "list",
                    path: folder,
                    error,
                });
            }
        };
        for file_entry in files {
            let file_entry = file_entry.map_err(|error| ImagesError::Io {
                action: "list",
                path: folder.clone(),
                error,
            })?;
            let Some(number) = version_of(&file_entry.file_name(), os) else {
                continue;
            };
            let file_path = file_entry.path();
            let file_meta = match fs::symlink_metadata(&file_path) {
                Ok(m) => m,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(ImagesError::Io {
                        action: "inspect",
                        path: file_path,
                        error,
                    });
                }
            };
            if !file_meta.file_type().is_file() {
                continue;
            }
            found.push((number, file_meta.blocks().saturating_mul(512), modified_unix_secs(&file_meta)));
        }
        if found.is_empty() {
            continue;
        }
        found.sort_unstable_by_key(|&(num, _, _)| num);
        let Some(&(latest, latest_allocated_bytes, latest_modified_unix_secs)) = found.last() else {
            continue;
        };
        let versions = found.into_iter().map(|(num, _, _)| num).collect();
        let (owner, owner_corrupt) = match read_owner(&owner_path(&folder)) {
            Ok(owner) => (owner, false),
            Err(error) => {
                crate::log::err(format_args!("rask-host: warning: cannot read owner metadata for {os}/{name_str}: {error}"));
                (None, true)
            }
        };
        out.push(ImageEntry {
            os,
            name: name_str,
            latest,
            versions,
            latest_allocated_bytes,
            latest_modified_unix_secs,
            owner,
            owner_corrupt,
        });
    }
    Ok(())
}

/// Formats an `Inventory` into the plain-text `BASES` / `IMAGES` report with free-space footer.
pub fn format_inventory(inv: &Inventory, data_dir: &Path) -> String {
    let mut out = String::from("BASES\n");
    if inv.bases.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let name_width = inv
            .bases
            .iter()
            .map(|b| b.os.as_str().len().saturating_add(1).saturating_add(b.name.len()))
            .max()
            .unwrap_or(0);
        for base in &inv.bases {
            let full_name = format!("{}/{}", base.os, base.name);
            let status = if base.active { "active  " } else { "inactive" };
            let size = format_bytes(base.allocated_bytes);
            let updated = match base.modified_unix_secs {
                Some(secs) => format_utc_timestamp(secs),
                None => String::from("unknown"),
            };
            out.push_str(&format!("  {full_name:<name_width$}  {status}  {size:>10}  {updated}\n"));
        }
    }

    out.push_str("\nIMAGES\n");
    if inv.images.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let rows: Vec<(String, String, String, String, String, String)> = inv
            .images
            .iter()
            .map(|img| {
                let full_name = format!("{}/{}", img.os, img.name);
                let latest = format!("v{}", img.latest);
                let versions = format_versions_list(&img.versions);
                let size = format_bytes(img.latest_allocated_bytes);
                let updated = match img.latest_modified_unix_secs {
                    Some(secs) => format_utc_timestamp(secs),
                    None => String::from("unknown"),
                };
                let owner = if img.owner_corrupt {
                    String::from("  owner:<corrupt>")
                } else {
                    match &img.owner {
                        Some(o) => format!("  owner:{o}"),
                        None => String::new(),
                    }
                };
                (full_name, latest, versions, size, updated, owner)
            })
            .collect();
        let name_width = rows.iter().map(|r| r.0.len()).max().unwrap_or(0);
        let latest_width = rows.iter().map(|r| r.1.len()).max().unwrap_or(0);
        let versions_width = rows.iter().map(|r| r.2.len()).max().unwrap_or(0);
        for (full_name, latest, versions, size, updated, owner) in rows {
            out.push_str(&format!(
                "  {full_name:<name_width$}  {latest:<latest_width$}  {versions:<versions_width$}  {size:>10}  {updated}{owner}\n"
            ));
        }
    }

    out.push_str(&format!(
        "\nData dir: {} ({} free of {}; latest-version allocated bytes shown — btrfs CoW clones share extents across bases and image versions)\n",
        data_dir.display(),
        format_bytes(inv.space.free_bytes),
        format_bytes(inv.space.total_bytes),
    ));
    out
}

fn format_versions_list(versions: &[u64]) -> String {
    let mut text = String::from("versions:[");
    for (idx, version) in versions.iter().enumerate() {
        if idx > 0 {
            text.push(',');
        }
        text.push_str(&format!("v{version}"));
    }
    text.push(']');
    text
}

/// Deletes either one version (`Some(v)`) or all versions (`None`) of `<os>/<name>` strictly under
/// `<data-dir>/images/<os>/<name>/` while holding its exclusive `.lock`.
/// Never touches `bases/`, and keeps the image folder and `.lock` intact so concurrent `save` and
/// `open_latest` callers always serialize on the same `.lock` inode.
pub fn delete(data_dir: &Path, os: GuestOs, name: &ImageName, version: Option<u64>) -> Result<DeletedImage, ImagesError> {
    if !fs::metadata(data_dir).is_ok_and(|m| m.is_dir()) {
        return Err(ImagesError::DataDirMissing(data_dir.to_owned()));
    }
    let folder = image_folder(data_dir, os, name);
    let io_error = |action, path: &Path| {
        let path = path.to_owned();
        move |error| ImagesError::Io { action, path, error }
    };
    match fs::symlink_metadata(&folder) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(ImagesError::NotFound {
                os,
                name: name.as_str().to_owned(),
                version,
                folder,
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ImagesError::NotFound {
                os,
                name: name.as_str().to_owned(),
                version,
                folder,
            });
        }
        Err(error) => return Err(io_error("inspect", &folder)(error)),
    }

    let lock_path = folder.join(".lock");
    let lock = open_lock_file(&lock_path).map_err(io_error("open", &lock_path))?;
    lock.lock().map_err(io_error("lock", &lock_path))?;

    let entries = fs::read_dir(&folder).map_err(io_error("list", &folder))?;
    let mut versions = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io_error("list", &folder))?;
        if entry.file_type().is_ok_and(|ft| ft.is_file())
            && let Some(number) = version_of(&entry.file_name(), os)
        {
            versions.push(number);
        }
    }
    versions.sort_unstable();

    let deleted_versions = match version {
        Some(target_ver) => {
            if !versions.contains(&target_ver) {
                return Err(ImagesError::NotFound {
                    os,
                    name: name.as_str().to_owned(),
                    version: Some(target_ver),
                    folder,
                });
            }
            let target_path = folder.join(format!("{target_ver}.{}", os.disk_extension()));
            fs::remove_file(&target_path).map_err(io_error("remove", &target_path))?;
            remove_sidecars_best_effort(&folder, target_ver);
            if versions.len() == 1 {
                remove_owner_strict(&folder)?;
            }
            vec![target_ver]
        }
        None => {
            if versions.is_empty() {
                return Err(ImagesError::NotFound {
                    os,
                    name: name.as_str().to_owned(),
                    version: None,
                    folder,
                });
            }
            for &ver in &versions {
                let target_path = folder.join(format!("{ver}.{}", os.disk_extension()));
                fs::remove_file(&target_path).map_err(io_error("remove", &target_path))?;
                remove_sidecars_best_effort(&folder, ver);
            }
            remove_owner_strict(&folder)?;
            versions
        }
    };
    sync_dir(&folder).map_err(io_error("sync", &folder))?;
    Ok(DeletedImage {
        os,
        name: name.as_str().to_owned(),
        deleted_versions,
    })
}

/// Summary returned by automatic LRU eviction of synced local images.
#[cfg(any(feature = "s3", test))]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EvictionReport {
    pub evicted: Vec<(GuestOs, String)>,
    pub reclaimed_bytes: u64,
}

#[cfg(any(feature = "s3", test))]
struct LruCandidate {
    os: GuestOs,
    name: ImageName,
    folder: PathBuf,
    last_used: u64,
}

/// Scans `images/<os>/<NAME>/` and returns EVERY local image version whose `N.state.json` is
/// marked `synced: false` (oldest version first per image), so `rask-host github` retries pushing
/// all pending versions after an S3 outage. Logs I/O errors instead of silently ignoring them.
#[cfg(any(feature = "s3", test))]
pub fn list_unsynced_images(data_dir: &Path) -> Vec<(GuestOs, ImageName, u64)> {
    let mut unsynced = Vec::new();
    for_each_image_folder(data_dir, "scanning unsynced images", |os, name, folder| {
        let (versions, _) = scan_folder_versions_and_bytes(&folder, os);
        for version in versions {
            let sidecar = state_path(&folder, version);
            match read_state(&sidecar) {
                Ok(Some(state)) if !state.synced => {
                    unsynced.push((os, name.clone(), version));
                }
                Ok(Some(_) | None) => {}
                Err(error) => {
                    crate::log::err(format_args!(
                        "rask-host: warning: cannot read state sidecar {} while scanning unsynced images: {error}",
                        sidecar.display()
                    ));
                }
            }
        }
    });
    unsynced.sort_unstable_by(|a, b| (a.0.as_str(), a.1.as_str(), a.2).cmp(&(b.0.as_str(), b.1.as_str(), b.2)));
    unsynced
}

/// Automatic LRU eviction for S3-backed hosts.
///
/// Deletes oldest fully-synced local images (ordered by `last_used` in `N.state.json`) when
/// available free space drops below `required_free_mib` (zero directory scan when healthy).
/// Strictly preserves:
/// - `bases/` (never touched),
/// - any image folder where ANY version lacks a valid `N.state.json` or has `synced == false`,
/// - any image reported as pinned/active by `is_pinned`,
/// - any image whose `.pull.lock` or `.lock` is currently held by another thread or process.
///
/// Calls `syncfs()` after each eviction so btrfs `delayed_refs` commit before re-checking free space.
#[cfg(any(feature = "s3", test))]
pub fn evict_lru_synced_images(
    data_dir: &Path,
    required_free_mib: u64,
    is_pinned: impl Fn(GuestOs, &ImageName) -> bool,
    mut available_mib: impl FnMut() -> io::Result<u64>,
) -> EvictionReport {
    let mut report = EvictionReport::default();

    // Fast path: skip scanning `images/` entirely when free space already meets the target.
    match available_mib() {
        Ok(free) if free >= required_free_mib => return report,
        Ok(_) => {}
        Err(_) => return report,
    }

    let mut candidates: Vec<LruCandidate> = Vec::new();
    for_each_image_folder(data_dir, "LRU eviction", |os, name, folder| {
        if is_pinned(os, &name) {
            return;
        }
        let (versions, _) = scan_folder_versions_and_bytes(&folder, os);
        if versions.is_empty() {
            return;
        }
        let Some(max_last_used) = all_versions_synced_last_used(&folder, &versions) else {
            return;
        };
        candidates.push(LruCandidate {
            os,
            name,
            folder,
            last_used: max_last_used,
        });
    });

    candidates.sort_unstable_by(|a, b| (a.last_used, a.os.as_str(), a.name.as_str()).cmp(&(b.last_used, b.os.as_str(), b.name.as_str())));

    let mut need_recheck = false;
    for cand in candidates {
        if need_recheck {
            let low_free = match available_mib() {
                Ok(free) => free < required_free_mib,
                Err(_) => false,
            };
            if !low_free {
                break;
            }
        }
        if is_pinned(cand.os, &cand.name) {
            continue;
        }
        // Always open/create `.pull.lock` and take `try_lock()` BEFORE `.lock` so eviction never
        // races with a first pull creating `.pull.lock`.
        let pull_lock_path = cand.folder.join(".pull.lock");
        let Ok(pull_lock) = open_lock_file(&pull_lock_path) else {
            continue;
        };
        match pull_lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock | TryLockError::Error(_)) => continue,
        }
        let lock_path = cand.folder.join(".lock");
        let Ok(lock) = open_lock_file(&lock_path) else {
            continue;
        };
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock | TryLockError::Error(_)) => continue,
        }
        // Re-verify under both locks that EVERY version in the folder has `synced: true`.
        let (versions, folder_bytes) = scan_folder_versions_and_bytes(&cand.folder, cand.os);
        if versions.is_empty() {
            continue;
        }
        if all_versions_synced_last_used(&cand.folder, &versions).is_none() {
            continue;
        }
        let mut all_removed = true;
        for &ver in &versions {
            let disk_path = cand.folder.join(format!("{ver}.{}", cand.os.disk_extension()));
            if let Err(error) = fs::remove_file(&disk_path)
                && error.kind() != io::ErrorKind::NotFound
            {
                crate::log::err(format_args!("rask-host: warning: LRU eviction failed removing {}: {error}", disk_path.display()));
                all_removed = false;
            } else {
                remove_sidecars_best_effort(&cand.folder, ver);
            }
        }
        if all_removed {
            remove_owner_best_effort(&cand.folder);
        }
        match File::open(&cand.folder) {
            Ok(dir_file) => {
                if let Err(error) = dir_file.sync_all() {
                    crate::log::err(format_args!("rask-host: warning: cannot sync {} after LRU eviction: {error}", cand.folder.display()));
                }
                // Force btrfs `delayed_refs` commit so the next `statvfs` check sees freed space
                // and avoids over-evicting warm images.
                if let Err(error) = rustix::fs::syncfs(&dir_file) {
                    crate::log::err(format_args!("rask-host: warning: syncfs failed on {} after LRU eviction: {error}", cand.folder.display()));
                }
            }
            Err(error) => {
                crate::log::err(format_args!("rask-host: warning: cannot open {} for sync after LRU eviction: {error}", cand.folder.display()));
            }
        }
        if all_removed {
            need_recheck = true;
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(folder_bytes);
            crate::log::info(format_args!(
                "rask-host: LRU evicted synced local image {}/{} (last_used={}, reclaimed logical ~{})",
                cand.os,
                cand.name.as_str(),
                cand.last_used,
                format_bytes(folder_bytes)
            ));
            report.evicted.push((cand.os, cand.name.as_str().to_owned()));
        }
    }

    report
}

/// Returns `Some(max_last_used)` iff EVERY version in `versions` has a valid `N.state.json`
/// with `synced == true`. Any missing, corrupt, or `synced == false` version returns `None`.
#[cfg(any(feature = "s3", test))]
fn all_versions_synced_last_used(folder: &Path, versions: &[u64]) -> Option<u64> {
    let mut max_last_used: u64 = 0;
    for &ver in versions {
        let sidecar = state_path(folder, ver);
        let state = read_state(&sidecar).ok()??;
        if !state.synced {
            return None;
        }
        if state.last_used > max_last_used {
            max_last_used = state.last_used;
        }
    }
    Some(max_last_used)
}

#[cfg(any(feature = "s3", test))]
fn scan_folder_versions_and_bytes(folder: &Path, os: GuestOs) -> (Vec<u64>, u64) {
    let mut versions = Vec::new();
    let mut total_bytes: u64 = 0;
    let Ok(entries) = fs::read_dir(folder) else {
        return (versions, total_bytes);
    };
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let Some(number) = version_of(&entry.file_name(), os) else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        versions.push(number);
        // Report allocated blocks only (`st_blocks == 0` -> 0 bytes; never charge apparent `st_size`).
        let alloc = meta.blocks().saturating_mul(512);
        total_bytes = total_bytes.saturating_add(alloc);
    }
    versions.sort_unstable();
    (versions, total_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_data_dir(test: &str) -> Result<crate::util::test_support::TestDir, String> {
        crate::util::test_support::TestDir::new(&format!("images-{test}"))
    }

    fn name(text: &str) -> Result<ImageName, String> {
        ImageName::new(text).map_err(|e| e.to_string())
    }

    // Only `1.<ext>`, `2.<ext>`, ... matching the OS are versions; wrong OS extensions, the lock,
    // leftover temp files, and odd names are not.
    #[test]
    fn only_plain_numbers_for_the_os_extension_are_versions() {
        for (file, os, want) in [
            ("1.ext4", GuestOs::Linux, Some(1)),
            ("12.ext4", GuestOs::Linux, Some(12)),
            ("1.raw", GuestOs::Linux, None),
            ("1.raw", GuestOs::Windows, Some(1)),
            ("12.raw", GuestOs::Windows, Some(12)),
            ("1.ext4", GuestOs::Windows, None),
            ("1.ntfs", GuestOs::Windows, None),
            ("0.ext4", GuestOs::Linux, None),
            ("0.raw", GuestOs::Windows, None),
            ("012.ext4", GuestOs::Linux, None),
            ("012.raw", GuestOs::Windows, None),
            ("-1.ext4", GuestOs::Linux, None),
            ("+1.ext4", GuestOs::Linux, None),
            ("1.ext4.tmp", GuestOs::Linux, None),
            ("1.raw.tmp", GuestOs::Windows, None),
            (".tmp-5", GuestOs::Linux, None),
            (".lock", GuestOs::Linux, None),
            ("x.ext4", GuestOs::Linux, None),
            ("1ext4", GuestOs::Linux, None),
            ("1raw", GuestOs::Windows, None),
            ("", GuestOs::Linux, None),
        ] {
            assert_eq!(version_of(OsStr::new(file), os), want, "{file} ({os})");
        }
    }

    // Linux and Windows images live under `images/linux/<NAME>/` and `images/windows/<NAME>/`
    // with separate version sequences and extensions (`.ext4` vs `.raw`).
    #[test]
    fn saves_count_up_and_latest_is_the_highest_per_os() -> Result<(), String> {
        let data = temp_data_dir("count")?;
        let image = name("client")?;
        assert!(latest(&data, GuestOs::Linux, &image).map_err(|e| e.to_string())?.is_none());
        assert!(latest(&data, GuestOs::Windows, &image).map_err(|e| e.to_string())?.is_none());
        for want in 1..=3_u64 {
            let disk = data.join("run-disk.ext4");
            fs::write(&disk, format!("linux version {want}")).map_err(|e| e.to_string())?;
            assert_eq!(save(&data, GuestOs::Linux, &image, &disk).map_err(|e| e.to_string())?, want);
            assert!(!disk.exists(), "the disk is moved");
        }
        for want in 1..=2_u64 {
            let disk = data.join("run-disk.raw");
            fs::write(&disk, format!("windows version {want}")).map_err(|e| e.to_string())?;
            assert_eq!(save(&data, GuestOs::Windows, &image, &disk).map_err(|e| e.to_string())?, want);
            assert!(!disk.exists(), "the disk is moved");
        }
        // Stray cross-OS files in an image folder must be ignored by `latest`.
        fs::write(data.join("images/linux/client/99.raw"), "stray").map_err(|e| e.to_string())?;
        fs::write(data.join("images/windows/client/99.ext4"), "stray").map_err(|e| e.to_string())?;

        let newest_linux = latest(&data, GuestOs::Linux, &image).map_err(|e| e.to_string())?.ok_or("no newest linux")?;
        assert_eq!(newest_linux.number, 3);
        assert_eq!(newest_linux.disk, data.join("images/linux/client/3.ext4"));
        assert_eq!(fs::read_to_string(&newest_linux.disk).map_err(|e| e.to_string())?, "linux version 3");
        assert_eq!(fs::read_to_string(data.join("images/linux/client/1.ext4")).map_err(|e| e.to_string())?, "linux version 1");

        let newest_windows = latest(&data, GuestOs::Windows, &image).map_err(|e| e.to_string())?.ok_or("no newest windows")?;
        assert_eq!(newest_windows.number, 2);
        assert_eq!(newest_windows.disk, data.join("images/windows/client/2.raw"));
        assert_eq!(fs::read_to_string(&newest_windows.disk).map_err(|e| e.to_string())?, "windows version 2");
        assert_eq!(fs::read_to_string(data.join("images/windows/client/1.raw")).map_err(|e| e.to_string())?, "windows version 1");
        Ok(())
    }

    // Eight saves of one name at the same moment get eight different numbers, and none is lost.
    #[test]
    fn racing_saves_each_get_their_own_number() -> Result<(), String> {
        let data = temp_data_dir("race")?;
        let image = name("racy")?;
        let mut workers = Vec::new();
        for worker in 0..8 {
            let (data, image) = (data.to_path_buf(), name("racy")?);
            let disk = data.join(format!("disk-{worker}"));
            fs::write(&disk, format!("worker {worker}")).map_err(|e| e.to_string())?;
            workers.push(std::thread::spawn(move || save(&data, GuestOs::Linux, &image, &disk).map_err(|e| e.to_string())));
        }
        let mut numbers = Vec::new();
        for worker in workers {
            numbers.push(worker.join().map_err(|_| String::from("a worker panicked"))??);
        }
        numbers.sort_unstable();
        assert_eq!(numbers, (1..=8).collect::<Vec<u64>>());
        let newest = latest(&data, GuestOs::Linux, &image).map_err(|e| e.to_string())?.ok_or("no newest")?;
        assert_eq!(newest.number, 8);
        Ok(())
    }

    // Save refuses a symlink so a compromised VM cannot swap an image disk for a host file.
    #[test]
    fn save_refuses_symlink() -> Result<(), String> {
        let data = temp_data_dir("symlink")?;
        let secret = data.join("secret.pem");
        fs::write(&secret, "top-secret").map_err(|e| e.to_string())?;
        let link = data.join("image.ext4");
        std::os::unix::fs::symlink(&secret, &link).map_err(|e| e.to_string())?;
        let image = name("symlinked")?;
        let err = match save(&data, GuestOs::Linux, &image, &link) {
            Ok(v) => return Err(format!("expected symlink save to fail, got version {v}")),
            Err(error) => error.to_string(),
        };
        assert!(err.contains("open without following symlinks"), "{err}");
        assert!(secret.exists(), "target file must remain untouched");
        Ok(())
    }

    // open_regular_nofollow sets FD_CLOEXEC, refuses symlinks, and refuses directories.
    #[test]
    fn open_regular_nofollow_sets_cloexec_and_rejects_non_regular_files() -> Result<(), String> {
        let data = temp_data_dir("open-nofollow")?;
        let regular = data.join("disk.ext4");
        fs::write(&regular, "ok").map_err(|e| e.to_string())?;
        let file = open_regular_nofollow(&regular).map_err(|e| e.to_string())?;
        let fd_flags = rustix::io::fcntl_getfd(&file).map_err(|e| e.to_string())?;
        assert!(fd_flags.contains(rustix::io::FdFlags::CLOEXEC), "expected FD_CLOEXEC on opened fd");
        drop(file);

        // Directory is not a regular file.
        let subdir = data.join("subdir");
        fs::create_dir(&subdir).map_err(|e| e.to_string())?;
        let dir_err = open_regular_nofollow(&subdir);
        assert!(dir_err.is_err(), "directory must be rejected");

        // Symlink is refused with ELOOP.
        let link = data.join("link.ext4");
        std::os::unix::fs::symlink(&regular, &link).map_err(|e| e.to_string())?;
        let link_err = open_regular_nofollow(&link);
        assert!(link_err.is_err(), "symlink must be rejected");
        Ok(())
    }

    // A pre-rename failure (missing or non-regular disk) leaves `latest` unchanged.
    #[test]
    fn save_pre_rename_failure_does_not_advance_latest() -> Result<(), String> {
        let data = temp_data_dir("pre-rename-fail")?;
        let image = name("client")?;
        let disk1 = data.join("disk1.ext4");
        fs::write(&disk1, "v1").map_err(|e| e.to_string())?;
        assert_eq!(save(&data, GuestOs::Linux, &image, &disk1).map_err(|e| e.to_string())?, 1);

        // Passing a directory fails before rename and must not advance latest past version 1.
        let bad_disk = data.join("not-a-file");
        fs::create_dir(&bad_disk).map_err(|e| e.to_string())?;
        let err = save(&data, GuestOs::Linux, &image, &bad_disk);
        assert!(matches!(err, Err(ImagesError::Io { .. })), "{err:?}");

        let newest = latest(&data, GuestOs::Linux, &image).map_err(|e| e.to_string())?.ok_or("expected v1 to remain latest")?;
        assert_eq!(newest.number, 1);
        assert!(!data.join("images/linux/client/2.ext4").exists());
        Ok(())
    }

    // A post-rename directory fsync failure returns PublishedButUnsynced naming the exact version,
    // published file, and unsynced directory, while `latest` sees the published version intact.
    #[test]
    fn save_post_rename_sync_failure_reports_published_version() -> Result<(), String> {
        let data = temp_data_dir("post-rename-sync-fail")?;
        let image = name("client")?;
        let disk = data.join("disk.ext4");
        fs::write(&disk, "published-bytes").map_err(|e| e.to_string())?;

        let fail_dir = data.join("images/linux");
        let result = save_with_dir_sync(&data, GuestOs::Linux, &image, &disk, None, None, None, |dir| {
            if dir == fail_dir { Err(io::Error::other("simulated EIO on dir fsync")) } else { sync_dir(dir) }
        });
        let expected_final = data.join("images/linux/client/1.ext4");
        match result {
            Err(ImagesError::PublishedButUnsynced {
                name: err_name,
                version,
                final_path,
                dir_path,
                source,
            }) => {
                assert_eq!(err_name, "client");
                assert_eq!(version, 1);
                assert_eq!(final_path, expected_final);
                assert_eq!(dir_path, fail_dir);
                assert!(source.to_string().contains("simulated EIO"));
                let msg = ImagesError::PublishedButUnsynced {
                    name: err_name,
                    version,
                    final_path,
                    dir_path,
                    source,
                }
                .to_string();
                assert!(msg.contains("was published at"), "{msg}");
                assert!(msg.contains("left intact for inspection"), "{msg}");
                assert!(msg.contains(&expected_final.display().to_string()), "{msg}");
                assert!(msg.contains(&fail_dir.display().to_string()), "{msg}");
            }
            other => {
                return Err(format!("expected PublishedButUnsynced error, got {other:?}"));
            }
        }

        // The version was already renamed into place and is visible to `latest`.
        assert!(!disk.exists(), "source disk was moved");
        assert_eq!(fs::read_to_string(&expected_final).map_err(|e| e.to_string())?, "published-bytes");
        let newest = latest(&data, GuestOs::Linux, &image)
            .map_err(|e| e.to_string())?
            .ok_or("expected published version to be visible in latest")?;
        assert_eq!(newest.number, 1);
        assert_eq!(newest.disk, expected_final);
        Ok(())
    }

    // Save_and_prune retains the newest K versions (including K=1 for a single version),
    // never deletes the newest version, and keeps version numbers monotonically increasing.
    #[test]
    fn save_and_prune_keeps_newest_k_including_single_version() -> Result<(), String> {
        let data = temp_data_dir("save-prune")?;
        let image = name("client")?;
        let folder = image_folder(&data, GuestOs::Linux, &image);

        for v in 1..=5_u64 {
            let disk = data.join(format!("run-{v}.ext4"));
            fs::write(&disk, format!("v{v}")).map_err(|e| e.to_string())?;
            assert_eq!(save_and_prune(&data, GuestOs::Linux, &image, &disk, 2).map_err(|e| e.to_string())?, v);
        }
        assert!(!folder.join("1.ext4").exists());
        assert!(!folder.join("2.ext4").exists());
        assert!(!folder.join("3.ext4").exists());
        assert!(folder.join("4.ext4").exists());
        assert!(folder.join("5.ext4").exists());

        // Setting keep=1 retains only the single newest version (6.ext4) and never resets numbering.
        let disk6 = data.join("run-6.ext4");
        fs::write(&disk6, "v6").map_err(|e| e.to_string())?;
        assert_eq!(save_and_prune(&data, GuestOs::Linux, &image, &disk6, 1).map_err(|e| e.to_string())?, 6);
        assert!(!folder.join("4.ext4").exists());
        assert!(!folder.join("5.ext4").exists());
        assert!(folder.join("6.ext4").exists());
        let newest = latest(&data, GuestOs::Linux, &image)
            .map_err(|e| e.to_string())?
            .ok_or("expected version 6")?;
        assert_eq!(newest.number, 6);
        Ok(())
    }

    // Open_latest holds an open fd to the inode so concurrent save_and_prune(keep=1)
    // unlinking the old file never breaks cloning from the opened version.
    #[test]
    fn open_latest_stays_readable_after_concurrent_prune_with_keep_one() -> Result<(), String> {
        use std::io::Read;

        let data = temp_data_dir("open-latest-race")?;
        let image = name("client")?;
        let disk1 = data.join("run-1.ext4");
        fs::write(&disk1, "v1-payload").map_err(|e| e.to_string())?;
        assert_eq!(save_and_prune(&data, GuestOs::Linux, &image, &disk1, 1).map_err(|e| e.to_string())?, 1);

        let mut opened = open_latest(&data, GuestOs::Linux, &image)
            .map_err(|e| e.to_string())?
            .ok_or("expected v1")?;
        assert_eq!(opened.disk, image_folder(&data, GuestOs::Linux, &image).join("1.ext4"));

        // Save v2 with keep=1 -> unlinks 1.ext4 from disk while `opened` still holds the fd.
        let disk2 = data.join("run-2.ext4");
        fs::write(&disk2, "v2-payload").map_err(|e| e.to_string())?;
        assert_eq!(save_and_prune(&data, GuestOs::Linux, &image, &disk2, 1).map_err(|e| e.to_string())?, 2);
        assert!(!opened.disk.exists(), "1.ext4 should be unlinked when keep=1");

        let mut content = String::new();
        opened.file.read_to_string(&mut content).map_err(|e| e.to_string())?;
        assert_eq!(content, "v1-payload");
        Ok(())
    }

    // Startup prune_all trims both Linux and Windows images and skips symlinks.
    #[test]
    fn prune_all_trims_both_os_images_and_skips_symlinks() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let data = temp_data_dir("prune-all")?;
        let lin = name("lin-app")?;
        let win = name("win-app")?;
        for v in 1..=4_u64 {
            let dl = data.join(format!("l-{v}.ext4"));
            fs::write(&dl, format!("l{v}")).map_err(|e| e.to_string())?;
            save(&data, GuestOs::Linux, &lin, &dl).map_err(|e| e.to_string())?;
            let dw = data.join(format!("w-{v}.raw"));
            fs::write(&dw, format!("w{v}")).map_err(|e| e.to_string())?;
            save(&data, GuestOs::Windows, &win, &dw).map_err(|e| e.to_string())?;
        }
        let outside = data.join("outside-img");
        fs::create_dir_all(&outside).map_err(|e| e.to_string())?;
        fs::write(outside.join("1.ext4"), "keep").map_err(|e| e.to_string())?;
        fs::write(outside.join("2.ext4"), "keep").map_err(|e| e.to_string())?;
        fs::write(outside.join("3.ext4"), "keep").map_err(|e| e.to_string())?;
        symlink(&outside, data.join("images/linux/linked-img")).map_err(|e| e.to_string())?;

        prune_all(&data, 2);

        let lin_dir = image_folder(&data, GuestOs::Linux, &lin);
        let win_dir = image_folder(&data, GuestOs::Windows, &win);
        assert!(!lin_dir.join("1.ext4").exists());
        assert!(!lin_dir.join("2.ext4").exists());
        assert!(lin_dir.join("3.ext4").exists());
        assert!(lin_dir.join("4.ext4").exists());
        assert!(!win_dir.join("1.raw").exists());
        assert!(!win_dir.join("2.raw").exists());
        assert!(win_dir.join("3.raw").exists());
        assert!(win_dir.join("4.raw").exists());
        assert!(outside.join("1.ext4").exists(), "symlink target must never be pruned");
        Ok(())
    }

    // Pure integer UTC timestamp formatting handles epoch, leap years (2000, 2024), and normal dates.
    #[test]
    fn format_utc_timestamp_formats_known_dates_accurately() {
        assert_eq!(format_utc_timestamp(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc_timestamp(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(format_utc_timestamp(1_709_164_800), "2024-02-29 00:00 UTC");
        assert_eq!(format_utc_timestamp(1_709_251_140), "2024-02-29 23:59 UTC");
        assert_eq!(format_utc_timestamp(1_709_251_200), "2024-03-01 00:00 UTC");
        assert_eq!(format_utc_timestamp(1_795_990_740), "2026-11-29 22:19 UTC");
    }

    // Binary size formatting covers B, KiB, MiB, GiB, and TiB cleanly without floats.
    #[test]
    fn format_bytes_formats_binary_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(10 * 1024 * 1024), "10.0 MiB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024 + 512 * 1024 * 1024), "3.5 GiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024 * 1024), "2.0 TiB");
    }

    // `list_inventory` and `format_inventory` report empty sections as `(none)`, mark active vs
    // inactive bases, list sorted image versions per OS, filter by `--os`, and include disk space.
    #[test]
    fn list_inventory_and_formatting_cover_empty_populated_and_filtered() -> Result<(), String> {
        let data = temp_data_dir("list-inv")?;

        // Empty data dir prints `(none)` under both BASES and IMAGES.
        let empty = list_inventory(&data, None).map_err(|e| e.to_string())?;
        assert!(empty.bases.is_empty());
        assert!(empty.images.is_empty());
        assert!(empty.space.total_bytes > 0);
        let empty_text = format_inventory(&empty, &data);
        assert!(empty_text.contains("BASES\n  (none)\n"), "{empty_text}");
        assert!(empty_text.contains("IMAGES\n  (none)\n"), "{empty_text}");
        assert!(empty_text.contains("btrfs CoW"), "{empty_text}");

        // Populate Linux + Windows bases (active + inactive) and images.
        let lin_bases = data.join("bases/linux");
        let win_bases = data.join("bases/windows");
        fs::create_dir_all(&lin_bases).map_err(|e| e.to_string())?;
        fs::create_dir_all(&win_bases).map_err(|e| e.to_string())?;
        fs::write(lin_bases.join("current"), "ubuntu-20261129\n").map_err(|e| e.to_string())?;
        fs::write(lin_bases.join("ubuntu-20261129.ext4"), "active").map_err(|e| e.to_string())?;
        fs::write(lin_bases.join("ubuntu-20261101.ext4"), "old").map_err(|e| e.to_string())?;
        fs::write(win_bases.join("current"), "win2025-1\n").map_err(|e| e.to_string())?;
        fs::write(win_bases.join("win2025-1.raw"), "win-base").map_err(|e| e.to_string())?;

        let lin_img = name("unity-6000")?;
        let win_img = name("win-client")?;
        for v in 1..=3_u64 {
            let d = data.join(format!("l-{v}.ext4"));
            fs::write(&d, format!("lin-{v}")).map_err(|e| e.to_string())?;
            save(&data, GuestOs::Linux, &lin_img, &d).map_err(|e| e.to_string())?;
        }
        let dw = data.join("w-1.raw");
        fs::write(&dw, "win-1").map_err(|e| e.to_string())?;
        save(&data, GuestOs::Windows, &win_img, &dw).map_err(|e| e.to_string())?;

        let full = list_inventory(&data, None).map_err(|e| e.to_string())?;
        assert_eq!(full.bases.len(), 3);
        assert!(full.bases.iter().any(|b| b.os == GuestOs::Linux && b.name == "ubuntu-20261129" && b.active));
        assert!(full.bases.iter().any(|b| b.os == GuestOs::Linux && b.name == "ubuntu-20261101" && !b.active));
        assert!(full.bases.iter().any(|b| b.os == GuestOs::Windows && b.name == "win2025-1" && b.active));
        assert_eq!(full.images.len(), 2);
        assert_eq!(full.images.first().map(|i| (i.os, i.name.as_str(), i.latest, i.versions.as_slice())), Some((GuestOs::Linux, "unity-6000", 3, &[1, 2, 3][..])));
        assert_eq!(full.images.get(1).map(|i| (i.os, i.name.as_str(), i.latest, i.versions.as_slice())), Some((GuestOs::Windows, "win-client", 1, &[1][..])));

        let formatted = format_inventory(&full, &data);
        assert!(formatted.contains("linux/ubuntu-20261129"), "{formatted}");
        assert!(formatted.contains("active"), "{formatted}");
        assert!(formatted.contains("inactive"), "{formatted}");
        assert!(formatted.contains("linux/unity-6000"), "{formatted}");
        assert!(formatted.contains("versions:[v1,v2,v3]"), "{formatted}");
        assert!(formatted.contains("windows/win-client"), "{formatted}");

        // `--os windows` filters strictly to Windows bases and images.
        let win_only = list_inventory(&data, Some(GuestOs::Windows)).map_err(|e| e.to_string())?;
        assert_eq!(win_only.bases.len(), 1);
        assert_eq!(win_only.images.len(), 1);
        assert!(win_only.bases.iter().all(|b| b.os == GuestOs::Windows));
        assert!(win_only.images.iter().all(|i| i.os == GuestOs::Windows));

        // Missing data dir returns DataDirMissing.
        assert!(matches!(list_inventory(&data.join("no-such-dir"), None), Err(ImagesError::DataDirMissing(_))));
        Ok(())
    }

    // `delete` removes a single version while keeping remaining versions, cleans up the folder
    // when the last version is removed, removes all versions on `None`, never touches `bases/`,
    // and fails clearly for missing images/versions or symlinked folders.
    #[test]
    fn delete_handles_single_version_full_image_and_error_cases() -> Result<(), String> {
        let data = temp_data_dir("delete-img")?;
        let base_file = data.join("bases/linux/ubuntu.ext4");
        fs::create_dir_all(data.join("bases/linux")).map_err(|e| e.to_string())?;
        fs::write(&base_file, "base").map_err(|e| e.to_string())?;

        let img = name("unity-6000")?;
        let folder = image_folder(&data, GuestOs::Linux, &img);

        // Missing image -> NotFound with actionable fix.
        let err = match delete(&data, GuestOs::Linux, &img, None) {
            Ok(_) => return Err(String::from("expected NotFound for missing image")),
            Err(error) => error.to_string(),
        };
        assert!(err.contains("linux image 'unity-6000' was not found"), "{err}");
        assert!(err.contains("rask-host images list"), "{err}");

        // Save versions 1 and 2.
        for v in 1..=2_u64 {
            let d = data.join(format!("d-{v}.ext4"));
            fs::write(&d, format!("v{v}")).map_err(|e| e.to_string())?;
            save(&data, GuestOs::Linux, &img, &d).map_err(|e| e.to_string())?;
        }

        // Deleting a non-existent version -> NotFound.
        let err = match delete(&data, GuestOs::Linux, &img, Some(99)) {
            Ok(_) => return Err(String::from("expected NotFound for missing version")),
            Err(error) => error.to_string(),
        };
        assert!(err.contains("version 99 was not found"), "{err}");

        // Delete version 1 only -> version 2 and folder stay intact.
        let del1 = delete(&data, GuestOs::Linux, &img, Some(1)).map_err(|e| e.to_string())?;
        assert_eq!(del1.deleted_versions, vec![1]);
        assert!(!folder.join("1.ext4").exists());
        assert!(folder.join("2.ext4").exists());
        assert!(folder.exists());

        // Delete last remaining version (2) -> keeps folder and `.lock` intact for flock safety,
        // while `latest`, `open_latest`, `list_inventory`, `prune_all`, and repeated `delete` all
        // treat the 0-version folder as absent.
        let del2 = delete(&data, GuestOs::Linux, &img, Some(2)).map_err(|e| e.to_string())?;
        assert_eq!(del2.deleted_versions, vec![2]);
        assert!(!folder.join("2.ext4").exists());
        assert!(folder.is_dir(), "image folder stays permanent for flock stability");
        assert!(folder.join(".lock").is_file(), ".lock stays permanent for flock stability");
        assert!(latest(&data, GuestOs::Linux, &img).map_err(|e| e.to_string())?.is_none());
        assert!(open_latest(&data, GuestOs::Linux, &img).map_err(|e| e.to_string())?.is_none());
        assert!(list_inventory(&data, Some(GuestOs::Linux)).map_err(|e| e.to_string())?.images.is_empty());
        prune_all(&data, 2);
        assert!(matches!(delete(&data, GuestOs::Linux, &img, None), Err(ImagesError::NotFound { .. })));

        // Saving again after deleting all versions cleanly starts at version 1.
        let fresh = data.join("d-fresh.ext4");
        fs::write(&fresh, "fresh").map_err(|e| e.to_string())?;
        assert_eq!(save(&data, GuestOs::Linux, &img, &fresh).map_err(|e| e.to_string())?, 1);

        // Save 3 Windows versions and delete entire image (`None`).
        let win_img = name("win-proj")?;
        let win_folder = image_folder(&data, GuestOs::Windows, &win_img);
        for v in 1..=3_u64 {
            let d = data.join(format!("w-{v}.raw"));
            fs::write(&d, format!("wv{v}")).map_err(|e| e.to_string())?;
            save(&data, GuestOs::Windows, &win_img, &d).map_err(|e| e.to_string())?;
        }
        let del_all = delete(&data, GuestOs::Windows, &win_img, None).map_err(|e| e.to_string())?;
        assert_eq!(del_all.deleted_versions, vec![1, 2, 3]);
        assert!(!win_folder.join("1.raw").exists());
        assert!(!win_folder.join("2.raw").exists());
        assert!(!win_folder.join("3.raw").exists());
        assert!(win_folder.is_dir());
        assert!(win_folder.join(".lock").is_file());
        assert!(latest(&data, GuestOs::Windows, &win_img).map_err(|e| e.to_string())?.is_none());
        assert!(list_inventory(&data, Some(GuestOs::Windows)).map_err(|e| e.to_string())?.images.is_empty());
        assert!(matches!(delete(&data, GuestOs::Windows, &win_img, None), Err(ImagesError::NotFound { .. })));

        // Symlinked image folder is refused and its target is never touched.
        let outside = data.join("outside-keep");
        fs::create_dir_all(&outside).map_err(|e| e.to_string())?;
        fs::write(outside.join("1.ext4"), "keep").map_err(|e| e.to_string())?;
        let linked = name("linked")?;
        std::os::unix::fs::symlink(&outside, image_folder(&data, GuestOs::Linux, &linked)).map_err(|e| e.to_string())?;
        assert!(matches!(delete(&data, GuestOs::Linux, &linked, None), Err(ImagesError::NotFound { .. })));
        assert!(outside.join("1.ext4").exists(), "symlink target must never be deleted");

        // Bases are never touched.
        assert!(base_file.exists());
        Ok(())
    }

    // Split sidecars (`N.state.json` + binary `N.chunks`) round-trip cleanly, reject corruption/
    // truncation, fall back on DiskIdentity mismatch, throttle `touch_last_used` (60 s), and are
    // cleaned up on version delete.
    #[test]
    fn sidecar_state_and_binary_chunks_round_trip_identity_and_touch_throttle() -> Result<(), String> {
        let data = temp_data_dir("sidecar")?;
        let img = name("unity-6000")?;
        let d1 = data.join("v1.ext4");
        fs::write(&d1, vec![0xAB_u8; 8192]).map_err(|e| e.to_string())?;
        let v1 = save(&data, GuestOs::Linux, &img, &d1).map_err(|e| e.to_string())?;
        let folder = image_folder(&data, GuestOs::Linux, &img);
        let disk1 = folder.join("1.ext4");
        let s1 = state_path(&folder, v1);
        let c1 = chunks_path(&folder, v1);
        let disk_id = disk_identity(&disk1).map_err(|e| e.to_string())?;

        // Missing sidecars -> Ok(None).
        assert_eq!(read_state(&s1).map_err(|e| e.to_string())?, None);
        assert_eq!(read_chunks(&c1).map_err(|e| e.to_string())?, None);
        assert_eq!(read_chunks_verified(&disk1, &c1).map_err(|e| e.to_string())?, None);

        let rec = BinaryChunkRecord {
            index: 0,
            sha256: [0xAA_u8; 32],
        };
        let state = ImageState {
            format_version: MANIFEST_FORMAT_VERSION,
            version_id: String::from("01930000-0000-7000-8000-000000000001"),
            synced: false,
            claim_unowned: false,
            last_used: 1000,
            chunk_size: CHUNK_SIZE_BYTES,
            disk: disk_id,
        };
        assert!(write_sidecars_locked(&data, GuestOs::Linux, &img, v1, &state, Some(&[rec])).map_err(|e| e.to_string())?);
        assert_eq!(read_state(&s1).map_err(|e| e.to_string())?, Some(state.clone()));
        let verified = read_chunks_verified(&disk1, &c1)
            .map_err(|e| e.to_string())?
            .ok_or("expected verified binary chunks")?;
        assert_eq!(verified.records, vec![rec]);
        assert_eq!(verified.disk, disk_id);
        assert_eq!(list_unsynced_images(&data), vec![(GuestOs::Linux, img.clone(), 1)]);

        // `touch_last_used` skips rewrites within 60 s and advances once >= 60 s elapsed.
        touch_last_used(&data, GuestOs::Linux, &img, 1, 1059);
        assert_eq!(read_state(&s1).map_err(|e| e.to_string())?.map(|s| s.last_used), Some(1000));
        touch_last_used(&data, GuestOs::Linux, &img, 1, 1060);
        assert_eq!(read_state(&s1).map_err(|e| e.to_string())?.map(|s| s.last_used), Some(1060));
        touch_last_used(&data, GuestOs::Linux, &img, 1, 900);
        assert_eq!(read_state(&s1).map_err(|e| e.to_string())?.map(|s| s.last_used), Some(1060));

        // Corrupt/truncated binary `N.chunks` is rejected cleanly by `read_chunks`.
        let raw_chunks = fs::read(&c1).map_err(|e| e.to_string())?;
        let trunc_path = folder.join("trunc.chunks");
        fs::write(&trunc_path, raw_chunks.get(..20).unwrap_or(&[])).map_err(|e| e.to_string())?;
        assert!(matches!(read_chunks(&trunc_path), Err(ImagesError::InvalidMeta { .. })));
        let bad_magic = folder.join("badmagic.chunks");
        let mut flipped = raw_chunks.clone();
        if let Some(first) = flipped.first_mut() {
            *first ^= 0xFF;
        }
        fs::write(&bad_magic, &flipped).map_err(|e| e.to_string())?;
        assert!(matches!(read_chunks(&bad_magic), Err(ImagesError::InvalidMeta { .. })));
        let extra_tail = folder.join("extra.chunks");
        let mut trailing = raw_chunks;
        trailing.push(0x00);
        fs::write(&extra_tail, &trailing).map_err(|e| e.to_string())?;
        assert!(matches!(read_chunks(&extra_tail), Err(ImagesError::InvalidMeta { .. })));

        // Replacing `1.ext4` with a different file (new inode/size) triggers `DiskIdentity` mismatch fallback (`Ok(None)`).
        let replacement = data.join("replacement.ext4");
        fs::write(&replacement, vec![0xCD_u8; 4096]).map_err(|e| e.to_string())?;
        fs::rename(&replacement, &disk1).map_err(|e| e.to_string())?;
        assert_eq!(read_chunks_verified(&disk1, &c1).map_err(|e| e.to_string())?, None);

        // Unsupported format_version in state.json is refused clearly.
        let mut bad_state = state;
        bad_state.format_version = 2;
        write_state_atomic(&s1, &bad_state).map_err(|e| e.to_string())?;
        let err = match read_state(&s1) {
            Ok(_) => return Err(String::from("expected format_version 2 to be refused")),
            Err(error) => error.to_string(),
        };
        assert!(err.contains("unsupported format_version 2"), "{err}");

        // Deleting version 1 removes `1.state.json`, `1.chunks`, and any legacy `1.meta.json`.
        let legacy = legacy_meta_path(&folder, 1);
        fs::write(&legacy, "{}").map_err(|e| e.to_string())?;
        delete(&data, GuestOs::Linux, &img, Some(1)).map_err(|e| e.to_string())?;
        assert!(!s1.exists());
        assert!(!c1.exists());
        assert!(!legacy.exists());
        Ok(())
    }

    // Atomic `publish_pulled_if_newer` prevents concurrent local saves from regressing `latest` or
    // getting pruned, and protects older unsynced versions across `prune_all`, `save_and_prune`,
    // `publish_pulled_if_newer`, and `evict_lru_synced_images`.
    #[test]
    fn unsynced_versions_are_protected_across_prune_publish_and_eviction() -> Result<(), String> {
        let data = temp_data_dir("unsynced-protect")?;
        let img = name("game-cache")?;
        let folder = image_folder(&data, GuestOs::Linux, &img);

        // Create v1 (`synced: false`) and v2 (`synced: true`) and v3 (`synced: true`).
        for (v, synced) in [(1_u64, false), (2_u64, true), (3_u64, true)] {
            let src = data.join(format!("src-{v}.ext4"));
            fs::write(&src, vec![u8::try_from(v).unwrap_or(1); 8192]).map_err(|e| e.to_string())?;
            let saved = save(&data, GuestOs::Linux, &img, &src).map_err(|e| e.to_string())?;
            assert_eq!(saved, v);
            let disk = folder.join(format!("{v}.ext4"));
            let id = disk_identity(&disk).map_err(|e| e.to_string())?;
            let state = ImageState {
                format_version: MANIFEST_FORMAT_VERSION,
                version_id: format!("01930000-0000-7000-8000-{v:012}"),
                synced,
                claim_unowned: false,
                last_used: 100 + v * 100,
                chunk_size: CHUNK_SIZE_BYTES,
                disk: id,
            };
            write_state_atomic(&state_path(&folder, v), &state).map_err(|e| e.to_string())?;
        }

        // `list_unsynced_images` finds older unsynced v1 even though v3 is latest!
        assert_eq!(list_unsynced_images(&data), vec![(GuestOs::Linux, img.clone(), 1)]);

        // `prune_all(keep=1)` prunes synced v2, keeps latest v3, and NEVER deletes unsynced v1.
        prune_all(&data, 1);
        assert!(folder.join("1.ext4").exists(), "older unsynced v1 must survive prune_all");
        assert!(!folder.join("2.ext4").exists(), "older synced v2 should be pruned");
        assert!(folder.join("3.ext4").exists(), "latest v3 must survive");

        // `evict_lru_synced_images` skips the folder because v1 is `synced: false` even though v3 is `synced: true`.
        let evict_rep = evict_lru_synced_images(&data, 10_240, |_, _| false, || Ok(1_000));
        assert!(evict_rep.evicted.is_empty(), "folder with any unsynced version must not be evicted");
        assert!(folder.join("1.ext4").exists());
        assert!(folder.join("3.ext4").exists());

        // `publish_pulled_if_newer` aborts as `LocalUnsyncedNewer` if a concurrent local save raced in.
        let racing_img = name("racing")?;
        let racing_folder = image_folder(&data, GuestOs::Linux, &racing_img);
        let src_v1 = data.join("race-v1.ext4");
        fs::write(&src_v1, vec![0x11_u8; 4096]).map_err(|e| e.to_string())?;
        let v1 = save(&data, GuestOs::Linux, &racing_img, &src_v1).map_err(|e| e.to_string())?;
        let v1_id = disk_identity(&racing_folder.join("1.ext4")).map_err(|e| e.to_string())?;
        write_state_atomic(
            &state_path(&racing_folder, v1),
            &ImageState {
                format_version: MANIFEST_FORMAT_VERSION,
                version_id: String::from("01930000-0000-7000-8000-000000000010"),
                synced: false,
                claim_unowned: false,
                last_used: 500,
                chunk_size: CHUNK_SIZE_BYTES,
                disk: v1_id,
            },
        )
        .map_err(|e| e.to_string())?;

        // Pull tries to publish older remote `...0005` -> aborts without advancing or pruning v1.
        let tmp_pull = racing_folder.join(".pull-old.tmp");
        fs::write(&tmp_pull, vec![0x22_u8; 4096]).map_err(|e| e.to_string())?;
        let out = publish_pulled_if_newer(
            &data,
            GuestOs::Linux,
            &racing_img,
            &tmp_pull,
            "01930000-0000-7000-8000-000000000005",
            None,
            CHUNK_SIZE_BYTES,
            &[],
            None,
            600,
            Some(1),
        )
        .map_err(|e| e.to_string())?;
        assert!(matches!(out, PublishPulledOutcome::LocalUnsyncedNewer { local_version: 1, .. }), "{out:?}");
        assert_eq!(latest(&data, GuestOs::Linux, &racing_img).map_err(|e| e.to_string())?.map(|v| v.number), Some(1));
        fs::remove_file(&tmp_pull).map_err(|e| e.to_string())?;

        // Concurrent unlabeled local save (v2) while pull observed v1 -> also aborts cleanly.
        let src_v2 = data.join("race-v2.ext4");
        fs::write(&src_v2, vec![0x33_u8; 4096]).map_err(|e| e.to_string())?;
        assert_eq!(save(&data, GuestOs::Linux, &racing_img, &src_v2).map_err(|e| e.to_string())?, 2);
        let tmp_pull2 = racing_folder.join(".pull-new.tmp");
        fs::write(&tmp_pull2, vec![0x44_u8; 4096]).map_err(|e| e.to_string())?;
        let out2 = publish_pulled_if_newer(
            &data,
            GuestOs::Linux,
            &racing_img,
            &tmp_pull2,
            "01930000-0000-7000-8000-000000000099",
            Some(1),
            CHUNK_SIZE_BYTES,
            &[],
            None,
            700,
            Some(1),
        )
        .map_err(|e| e.to_string())?;
        assert!(matches!(out2, PublishPulledOutcome::LocalUnsyncedNewer { local_version: 2, .. }), "{out2:?}");
        assert_eq!(latest(&data, GuestOs::Linux, &racing_img).map_err(|e| e.to_string())?.map(|v| v.number), Some(2));
        fs::remove_file(&tmp_pull2).map_err(|e| e.to_string())?;
        Ok(())
    }

    // LRU eviction skips directory scan when healthy, accounts `st_blocks == 0` as 0 bytes, creates
    // `.pull.lock` before `.lock`, deletes oldest fully-synced images first, and preserves `bases/`,
    // `synced: false`, local-only, pinned, and locked images.
    #[test]
    fn lru_eviction_respects_order_sparse_blocks_and_safety_invariants() -> Result<(), String> {
        let data = temp_data_dir("lru")?;
        let base_dir = data.join("bases/linux");
        fs::create_dir_all(&base_dir).map_err(|e| e.to_string())?;
        let base_file = base_dir.join("ubuntu-1.ext4");
        fs::write(&base_file, vec![0x11_u8; 4096]).map_err(|e| e.to_string())?;

        let make_img = |img_name: &str, synced: Option<bool>, last_used: u64| -> Result<ImageName, String> {
            let n = name(img_name)?;
            let src = data.join(format!("tmp-{img_name}.ext4"));
            fs::write(&src, vec![0xAB_u8; 8192]).map_err(|e| e.to_string())?;
            let ver = save(&data, GuestOs::Linux, &n, &src).map_err(|e| e.to_string())?;
            if let Some(is_synced) = synced {
                let folder = image_folder(&data, GuestOs::Linux, &n);
                let id = disk_identity(&folder.join(format!("{ver}.ext4"))).map_err(|e| e.to_string())?;
                let state = ImageState {
                    format_version: MANIFEST_FORMAT_VERSION,
                    version_id: format!("01930000-0000-7000-8000-{last_used:012}"),
                    synced: is_synced,
                    claim_unowned: false,
                    last_used,
                    chunk_size: CHUNK_SIZE_BYTES,
                    disk: id,
                };
                write_state_atomic(&state_path(&folder, ver), &state).map_err(|e| e.to_string())?;
            }
            Ok(n)
        };

        // Pure sparse file (`st_blocks == 0`) reports 0 allocated bytes, never apparent size.
        let sparse_img = name("sparse-only")?;
        let sparse_src = data.join("sparse-src.ext4");
        let sparse_f = File::create(&sparse_src).map_err(|e| e.to_string())?;
        sparse_f.set_len(64 * 1024 * 1024).map_err(|e| e.to_string())?;
        drop(sparse_f);
        let _sv = save(&data, GuestOs::Linux, &sparse_img, &sparse_src).map_err(|e| e.to_string())?;
        let (_, sparse_bytes) = scan_folder_versions_and_bytes(&image_folder(&data, GuestOs::Linux, &sparse_img), GuestOs::Linux);
        assert_eq!(sparse_bytes, 0, "sparse file with st_blocks == 0 must account as 0 bytes");

        let old_synced = make_img("old-synced", Some(true), 100)?;
        let mid_pinned = make_img("mid-pinned", Some(true), 200)?;
        let unsynced = make_img("unsynced", Some(false), 50)?;
        let local_only = make_img("local-only", None, 10)?;
        let locked_img = make_img("locked-img", Some(true), 150)?;
        let pull_locked_img = make_img("pull-locked-img", Some(true), 160)?;
        let new_synced = make_img("new-synced", Some(true), 300)?;

        // Healthy free space -> early return without creating `.pull.lock` or touching any folder.
        let healthy = evict_lru_synced_images(&data, 10_240, |_, _| false, || Ok(20_000));
        assert!(healthy.evicted.is_empty());
        assert!(!image_folder(&data, GuestOs::Linux, &old_synced).join(".pull.lock").exists());

        // Hold exclusive `.lock` on `locked-img` and `.pull.lock` on `pull-locked-img`.
        let lock_file = open_lock_file(&image_folder(&data, GuestOs::Linux, &locked_img).join(".lock")).map_err(|e| e.to_string())?;
        lock_file.lock().map_err(|e| e.to_string())?;
        let pull_lock_file = open_lock_file(&image_folder(&data, GuestOs::Linux, &pull_locked_img).join(".pull.lock")).map_err(|e| e.to_string())?;
        pull_lock_file.lock().map_err(|e| e.to_string())?;

        // Simulate free space recovering after 1 eviction (from 5000 MiB -> 15000 MiB).
        let mut free_calls = 0_u32;
        let report = evict_lru_synced_images(
            &data,
            10_240,
            |os, n| os == GuestOs::Linux && n == &mid_pinned,
            || {
                free_calls = free_calls.saturating_add(1);
                if free_calls == 1 { Ok(5_000) } else { Ok(15_000) }
            },
        );
        assert_eq!(report.evicted, vec![(GuestOs::Linux, String::from("old-synced"))]);
        assert!(latest(&data, GuestOs::Linux, &old_synced).map_err(|e| e.to_string())?.is_none());
        // Eviction created `.pull.lock` before taking `.lock` (eliminating first-pull race).
        assert!(image_folder(&data, GuestOs::Linux, &old_synced).join(".pull.lock").is_file());
        // Everything else remains intact.
        assert!(latest(&data, GuestOs::Linux, &mid_pinned).map_err(|e| e.to_string())?.is_some());
        assert!(latest(&data, GuestOs::Linux, &unsynced).map_err(|e| e.to_string())?.is_some());
        assert!(latest(&data, GuestOs::Linux, &local_only).map_err(|e| e.to_string())?.is_some());
        assert!(latest(&data, GuestOs::Linux, &locked_img).map_err(|e| e.to_string())?.is_some());
        assert!(latest(&data, GuestOs::Linux, &pull_locked_img).map_err(|e| e.to_string())?.is_some());
        assert!(latest(&data, GuestOs::Linux, &new_synced).map_err(|e| e.to_string())?.is_some());
        assert!(base_file.exists());

        // Second pass with persistent low free space evicts `new-synced`, skipping pinned, locked,
        // pull-locked, unsynced, and local-only images.
        let report2 = evict_lru_synced_images(&data, 10_240, |os, n| os == GuestOs::Linux && n == &mid_pinned, || Ok(1_000));
        assert_eq!(report2.evicted, vec![(GuestOs::Linux, String::from("new-synced"))]);
        assert!(latest(&data, GuestOs::Linux, &new_synced).map_err(|e| e.to_string())?.is_none());
        assert!(latest(&data, GuestOs::Linux, &mid_pinned).map_err(|e| e.to_string())?.is_some());
        assert!(latest(&data, GuestOs::Linux, &unsynced).map_err(|e| e.to_string())?.is_some());
        assert!(latest(&data, GuestOs::Linux, &local_only).map_err(|e| e.to_string())?.is_some());
        assert!(latest(&data, GuestOs::Linux, &locked_img).map_err(|e| e.to_string())?.is_some());
        assert!(latest(&data, GuestOs::Linux, &pull_locked_img).map_err(|e| e.to_string())?.is_some());
        assert!(base_file.exists());

        // `write_sidecars_locked` refuses to create an orphan sidecar for a pruned/missing version.
        let dummy_state = ImageState {
            format_version: MANIFEST_FORMAT_VERSION,
            version_id: String::from("01930000-0000-7000-8000-000000000999"),
            synced: true,
            claim_unowned: false,
            last_used: 999,
            chunk_size: CHUNK_SIZE_BYTES,
            disk: DiskIdentity {
                dev: 0,
                ino: 0,
                size_bytes: 8192,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        };
        assert!(!write_sidecars_locked(&data, GuestOs::Linux, &mid_pinned, 99, &dummy_state, None).map_err(|e| e.to_string())?);
        assert!(!state_path(&image_folder(&data, GuestOs::Linux, &mid_pinned), 99).exists());

        drop(pull_lock_file);
        drop(lock_file);
        Ok(())
    }

    // `save_unsynced` writes `N.state.json` (`synced: false`, matching `version_id` and exact post-rename
    // `DiskIdentity`) BEFORE `RENAME_NOREPLACE` publishes `N.<ext>`, closing the rename-to-sidecar crash
    // window: `list_unsynced_images` immediately finds it, post-rename dir-sync failure still leaves the
    // `synced: false` sidecar durable, and an orphan pre-rename sidecar is ignored and cleaned up cleanly.
    #[test]
    fn save_unsynced_closes_rename_to_sidecar_crash_window() -> Result<(), String> {
        let data = temp_data_dir("save-unsynced-atomic")?;
        let image = name("s3-game")?;
        let folder = image_folder(&data, GuestOs::Linux, &image);

        // 1. Simulate an interrupted prior save where `1.state.json` was written before a crash prior to
        //    `RENAME_NOREPLACE` (no `1.ext4` exists). `list_unsynced_images` must ignore the orphan.
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        let orphan_state = ImageState {
            format_version: MANIFEST_FORMAT_VERSION,
            version_id: String::from("01930000-0000-7000-8000-000000000000"),
            synced: false,
            claim_unowned: false,
            last_used: 100,
            chunk_size: CHUNK_SIZE_BYTES,
            disk: DiskIdentity {
                dev: 0,
                ino: 0,
                size_bytes: 1,
                mtime_sec: 0,
                mtime_nsec: 0,
            },
        };
        write_state_atomic(&state_path(&folder, 1), &orphan_state).map_err(|e| e.to_string())?;
        assert!(list_unsynced_images(&data).is_empty());

        // 2. Real `save_unsynced` overwrites the orphan `1.state.json` with v1's real `version_id` and
        //    inode identity, and publishes `1.ext4` atomically under `.lock`.
        let disk1 = data.join("run1.ext4");
        fs::write(&disk1, "v1-payload").map_err(|e| e.to_string())?;
        let vid1 = "01930000-0000-7000-8000-000000000101";
        let v1 = save_unsynced(&data, GuestOs::Linux, &image, &disk1, vid1, None).map_err(|e| e.to_string())?;
        assert_eq!(v1, 1);

        let target1 = folder.join("1.ext4");
        let actual_id1 = disk_identity(&target1).map_err(|e| e.to_string())?;
        let st1 = read_state(&state_path(&folder, 1))
            .map_err(|e| e.to_string())?
            .ok_or("missing 1.state.json immediately after save_unsynced")?;
        assert!(!st1.synced);
        assert_eq!(st1.version_id, vid1);
        assert_eq!(st1.chunk_size, CHUNK_SIZE_BYTES);
        assert_eq!(st1.disk, actual_id1);
        assert_eq!(list_unsynced_images(&data), vec![(GuestOs::Linux, image.clone(), 1)]);

        // 3. Even if post-rename directory fsync fails (simulating a crash right after rename),
        //    `2.state.json` (`synced: false`) is ALREADY durable alongside `2.ext4`.
        let disk2 = data.join("run2.ext4");
        fs::write(&disk2, "v2-payload").map_err(|e| e.to_string())?;
        let vid2 = "01930000-0000-7000-8000-000000000202";
        let fail_dir = data.join("images/linux");
        let err = save_with_dir_sync(&data, GuestOs::Linux, &image, &disk2, None, Some(vid2), None, |dir| {
            if dir == fail_dir { Err(io::Error::other("simulated crash after rename")) } else { sync_dir(dir) }
        });
        assert!(matches!(err, Err(ImagesError::PublishedButUnsynced { version: 2, .. })));
        let st2 = read_state(&state_path(&folder, 2))
            .map_err(|e| e.to_string())?
            .ok_or("missing 2.state.json after post-rename failure")?;
        assert!(!st2.synced);
        assert_eq!(st2.version_id, vid2);
        assert_eq!(st2.disk, disk_identity(&folder.join("2.ext4")).map_err(|e| e.to_string())?);
        assert_eq!(
            list_unsynced_images(&data),
            vec![(GuestOs::Linux, image.clone(), 1), (GuestOs::Linux, image.clone(), 2)]
        );

        // 4. `prune_all(keep=1)` protects unsynced v1 and v2; local-only `save` clears any orphan
        //    sidecar left in the next unused version slot (v3).
        prune_all(&data, 1);
        assert!(folder.join("1.ext4").exists());
        assert!(folder.join("2.ext4").exists());
        write_state_atomic(&state_path(&folder, 3), &orphan_state).map_err(|e| e.to_string())?;
        let disk3 = data.join("run3.ext4");
        fs::write(&disk3, "v3-local-only").map_err(|e| e.to_string())?;
        let v3 = save(&data, GuestOs::Linux, &image, &disk3).map_err(|e| e.to_string())?;
        assert_eq!(v3, 3);
        assert!(!state_path(&folder, 3).exists());

        // 5. `publish_pulled_if_newer` overwrites any orphan pre-rename `synced: false` sidecar in
        //    the next slot (v4) BEFORE publishing `4.ext4`, so `list_unsynced_images` never sees v4.
        write_state_atomic(&state_path(&folder, 4), &orphan_state).map_err(|e| e.to_string())?;
        let pulled_tmp = data.join("pulled-v4.ext4");
        fs::write(&pulled_tmp, "v4-pulled-from-s3").map_err(|e| e.to_string())?;
        let vid4 = "01930000-0000-7000-8000-000000000404";
        let outcome = publish_pulled_if_newer(&data, GuestOs::Linux, &image, &pulled_tmp, vid4, Some(3), CHUNK_SIZE_BYTES, &[], None, 500, None)
            .map_err(|e| e.to_string())?;
        assert_eq!(outcome, PublishPulledOutcome::Published { version: 4 });
        let st4 = read_state(&state_path(&folder, 4))
            .map_err(|e| e.to_string())?
            .ok_or("missing 4.state.json after publish_pulled_if_newer")?;
        assert!(st4.synced);
        assert_eq!(st4.version_id, vid4);
        assert_eq!(st4.disk, disk_identity(&folder.join("4.ext4")).map_err(|e| e.to_string())?);
        assert_eq!(
            list_unsynced_images(&data),
            vec![(GuestOs::Linux, image.clone(), 1), (GuestOs::Linux, image.clone(), 2)]
        );

        // 6. Empty `version_id` is rejected before touching disk.
        let disk5 = data.join("run5.ext4");
        fs::write(&disk5, "v5").map_err(|e| e.to_string())?;
        assert!(matches!(
            save_unsynced(&data, GuestOs::Linux, &image, &disk5, "", None),
            Err(ImagesError::InvalidMeta { .. })
        ));
        assert!(disk5.exists());
        Ok(())
    }

    fn save_owned(data: &Path, img: &ImageName, disk: &Path, owner: &ImageOwner, allow_claim_unowned: bool) -> Result<u64, ImagesError> {
        save_with_options(data, GuestOs::Linux, img, disk, None, None, Some(SaveOwnerGuard { owner, allow_claim_unowned }))
    }

    // Per-image `(repo, branch)` ownership is recorded atomically under `.lock`, enforced against
    // other branches/repos and CLI-seeded images, shown in inventory, and cleared on full delete.
    #[test]
    fn per_image_branch_ownership_lifecycle() -> Result<(), String> {
        let data = temp_data_dir("branch-owner")?;
        let game_main = ImageName::new("game-main").map_err(|e| e.to_string())?;
        let unity7_cache = ImageName::new("unity-7-cache").map_err(|e| e.to_string())?;
        let cli_seeded = ImageName::new("cli-seeded").map_err(|e| e.to_string())?;
        let main_owner = ImageOwner { repo: String::from("studio/game"), branch: String::from("main") };
        let unity7_owner = ImageOwner { repo: String::from("studio/game"), branch: String::from("feature/upgrade-unity-7") };

        assert_eq!(local_owner(&data, GuestOs::Linux, &game_main).map_err(|e| e.to_string())?, LocalImageOwnership::NotPresent);

        // 1. `main` creates `game-main` and becomes its recorded owner.
        let d1 = data.join("d1.ext4");
        fs::write(&d1, "main-v1").map_err(|e| e.to_string())?;
        assert_eq!(save_owned(&data, &game_main, &d1, &main_owner, true).map_err(|e| e.to_string())?, 1);
        assert_eq!(local_owner(&data, GuestOs::Linux, &game_main).map_err(|e| e.to_string())?, LocalImageOwnership::Owned(main_owner.clone()));

        // 2. `feature/upgrade-unity-7` is refused from overwriting `game-main` without touching disk.
        let d2 = data.join("d2.ext4");
        fs::write(&d2, "bad-overwrite").map_err(|e| e.to_string())?;
        assert!(matches!(save_owned(&data, &game_main, &d2, &unity7_owner, false), Err(ImagesError::OwnerMismatch { .. })));
        assert!(d2.exists());
        assert_eq!(latest(&data, GuestOs::Linux, &game_main).map_err(|e| e.to_string())?.map(|v| v.number), Some(1));

        // 3. `feature/upgrade-unity-7` CAN create its own brand-new image `unity-7-cache`.
        assert_eq!(save_owned(&data, &unity7_cache, &d2, &unity7_owner, false).map_err(|e| e.to_string())?, 1);
        assert_eq!(local_owner(&data, GuestOs::Linux, &unity7_cache).map_err(|e| e.to_string())?, LocalImageOwnership::Owned(unity7_owner.clone()));

        // 4. `main` can keep updating `game-main`.
        let d3 = data.join("d3.ext4");
        fs::write(&d3, "main-v2").map_err(|e| e.to_string())?;
        assert_eq!(save_owned(&data, &game_main, &d3, &main_owner, true).map_err(|e| e.to_string())?, 2);

        // 5. CLI-seeded image (`owner: None`) refuses non-default branch claim, allows default branch claim.
        let d4 = data.join("d4.ext4");
        fs::write(&d4, "cli-v1").map_err(|e| e.to_string())?;
        assert_eq!(save(&data, GuestOs::Linux, &cli_seeded, &d4).map_err(|e| e.to_string())?, 1);
        assert_eq!(local_owner(&data, GuestOs::Linux, &cli_seeded).map_err(|e| e.to_string())?, LocalImageOwnership::Unowned);

        let d5 = data.join("d5.ext4");
        fs::write(&d5, "feat-claim").map_err(|e| e.to_string())?;
        assert!(matches!(save_owned(&data, &cli_seeded, &d5, &unity7_owner, false), Err(ImagesError::UnownedClaimDenied { .. })));
        assert_eq!(save_owned(&data, &cli_seeded, &d5, &main_owner, true).map_err(|e| e.to_string())?, 2);
        assert_eq!(local_owner(&data, GuestOs::Linux, &cli_seeded).map_err(|e| e.to_string())?, LocalImageOwnership::Owned(main_owner));

        // 6. Inventory shows `owner:<repo>@<branch>` and deleting all versions clears ownership.
        let inv = list_inventory(&data, Some(GuestOs::Linux)).map_err(|e| e.to_string())?;
        let text = format_inventory(&inv, &data);
        assert!(text.contains("owner:studio/game@main"), "{text}");
        assert!(text.contains("owner:studio/game@feature/upgrade-unity-7"), "{text}");

        delete(&data, GuestOs::Linux, &unity7_cache, None).map_err(|e| e.to_string())?;
        assert_eq!(local_owner(&data, GuestOs::Linux, &unity7_cache).map_err(|e| e.to_string())?, LocalImageOwnership::NotPresent);
        assert!(!owner_path(&image_folder(&data, GuestOs::Linux, &unity7_cache)).exists());
        Ok(())
    }

    // Ownership checks reject symlinked image folders, surface corrupt `owner.json` in inventory
    // while failing closed on `local_owner`, and compare `repo` ASCII case-insensitively while
    // keeping `branch` case-sensitive.
    #[test]
    fn ownership_guards_reject_symlinks_and_surface_corrupt_owner() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let data = temp_data_dir("owner-hardening")?;
        let os_dir = data.join("images").join("linux");
        fs::create_dir_all(&os_dir).map_err(|e| e.to_string())?;

        // 1. Symlink at `images/linux/<name>` is rejected by `local_owner` and `save_with_options`.
        let decoy = data.join("decoy");
        fs::create_dir_all(&decoy).map_err(|e| e.to_string())?;
        let sym_name = ImageName::new("symlink-img").map_err(|e| e.to_string())?;
        symlink(&decoy, os_dir.join(sym_name.as_str())).map_err(|e| e.to_string())?;
        assert!(local_owner(&data, GuestOs::Linux, &sym_name).is_err());

        let stage = data.join("stage.ext4");
        fs::write(&stage, "data").map_err(|e| e.to_string())?;
        let owner = ImageOwner { repo: String::from("Studio/Game"), branch: String::from("main") };
        assert!(save_owned(&data, &sym_name, &stage, &owner, false).is_err());

        // 2. Repo comparison is ASCII case-insensitive; branch comparison is case-sensitive.
        assert_eq!(owner, ImageOwner { repo: String::from("studio/game"), branch: String::from("main") });
        assert_ne!(owner, ImageOwner { repo: String::from("studio/game"), branch: String::from("Main") });

        // 3. Corrupt `owner.json` fails closed on `local_owner` and shows `owner:<corrupt>` in inventory.
        let real_name = ImageName::new("corrupt-owner-img").map_err(|e| e.to_string())?;
        let _v1 = save(&data, GuestOs::Linux, &real_name, &stage).map_err(|e| e.to_string())?;
        fs::write(owner_path(&image_folder(&data, GuestOs::Linux, &real_name)), "{not-json").map_err(|e| e.to_string())?;
        assert!(local_owner(&data, GuestOs::Linux, &real_name).is_err());
        let inv = list_inventory(&data, Some(GuestOs::Linux)).map_err(|e| e.to_string())?;
        assert!(format_inventory(&inv, &data).contains("owner:<corrupt>"));
        Ok(())
    }
}
