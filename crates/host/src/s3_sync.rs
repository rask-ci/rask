//! 4 MiB zstd chunk sync, `FIEMAP` delta diffing, CoW-preserving pull, base sync,
//! remote inventory/deletion, and S3 `locks/` coordinated 24 h garbage collection.
//!
//! Layout inside S3 (with optional `<prefix>/`):
//! - `chunks/<2-hex>/<sha256>.zst`: immutable level-1 zstd-compressed 4 MiB non-zero chunks
//! - `manifests/<os>/<name>/<uuidv7>.json`: immutable image version manifests (`format_version: 1`)
//! - `bases/<os>/<name>.json`: bare OS base manifests (`format_version: 1`)
//!
//! 100% safe Rust (zero `unsafe`). Never mounts guest disks; works identically on Linux `.ext4`
//! and Windows `.raw`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use ring::digest::{SHA256, digest};
use rustix::fs::{FallocateFlags, Mode, OFlags, fallocate, ioctl_ficlone};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::base_build::{self, BaseBuildError};
use crate::image_name::ImageName;
use crate::images::{
    self, BinaryChunkRecord, CHUNK_SIZE_BYTES, ChunkRef, ChunksIndex, DiskIdentity, ImageOwner, ImageState, ImagesError, LocalImageOwnership,
    MANIFEST_FORMAT_VERSION, PublishPulledOutcome, bytes_to_sha256_hex, chunks_to_binary_records, disk_identity, disk_identity_from_meta, format_bytes,
    format_utc_timestamp, open_regular_nofollow, sha256_hex_to_bytes, unix_now_secs,
};
use crate::os::GuestOs;
use crate::os_sys::{self, FiemapResult, FileExtent, fiemap_flags};
use crate::run;
use crate::s3_auth::parse_iso8601_utc_secs;
use crate::s3_client::{S3Client, S3Error, S3ObjectInfo};
use crate::setup;
use crate::util::lock_unpoison;

/// Zstd compression level 1 (fast saturating NVMe/S3 bandwidth with strong sparse/build-cache ratio).
const ZSTD_LEVEL: i32 = 1;

/// Maximum accepted remote manifest JSON size (16 MiB), enforced symmetrically on both push and pull.
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

/// Maximum accepted disk image size in a remote manifest (4 TiB = 1,048,576 4 MiB chunks).
pub const MAX_DISK_SIZE_BYTES: u64 = 4 * 1024 * 1024 * 1024 * 1024;

/// Maximum accepted compressed 4 MiB chunk object size (5 MiB safety cap).
const MAX_COMPRESSED_CHUNK_BYTES: usize = 5 * 1024 * 1024;

/// Grace window (24 hours) for newly uploaded chunks and stale S3 `locks/` objects.
pub const GC_GRACE_SECS: u64 = 24 * 60 * 60;

/// Default settle wait after posting `locks/gc-<uuid>.json` so any concurrent push finishes its
/// Dekker double-check or posts its own `locks/push-<uuid>.json` before GC lists locks.
const GC_LOCK_SETTLE_SECS: u64 = 5;

/// Kind of object described by a remote S3 manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ManifestKind {
    Image,
    Base,
}

/// Immutable S3 manifest (`format_version: 1`) stored at
/// `<prefix>/manifests/<os>/<name>/<uuidv7>.json` or `<prefix>/bases/<os>/<name>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteManifest {
    pub format_version: u32,
    pub kind: ManifestKind,
    pub os: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<ImageOwner>,
    pub created_at: u64,
    pub size_bytes: u64,
    pub chunk_size: u64,
    pub chunks: Vec<ChunkRef>,
}

/// Optional local parent disk and split sidecars passed into `push_image` for fast `FIEMAP` delta diffing.
#[derive(Debug, Clone)]
pub struct ParentDiffHint {
    pub parent_disk: PathBuf,
    pub parent_state: PathBuf,
    pub parent_chunks: PathBuf,
}

/// Result of pushing an image or base to S3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushReport {
    pub version_id: String,
    pub local_version: Option<u64>,
    pub total_non_zero_chunks: usize,
    pub chunks_uploaded: usize,
    pub chunks_skipped: usize,
    pub bytes_uploaded: u64,
}

/// Outcome of pulling an image from S3 into local storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullOutcome {
    AlreadyUpToDate {
        version_id: String,
        local_version: u64,
    },
    /// A newer local version is pending S3 upload (`synced: false`); kept intact instead of
    /// clobbering it with an older remote manifest.
    LocalUnsyncedNewer {
        local_version_id: String,
        local_version: u64,
        remote_version_id: String,
    },
    Pulled(PullReport),
}

/// Metrics for a completed image or base pull from S3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullReport {
    pub version_id: String,
    pub local_version: Option<u64>,
    pub chunks_downloaded: usize,
    pub chunks_reused: usize,
    pub holes_punched: usize,
    pub bytes_downloaded: u64,
}

/// Summary of one remote base listed by `images list --remote`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteBaseEntry {
    pub os: GuestOs,
    pub name: String,
    pub last_modified: String,
}

/// Summary of one remote image listed by `images list --remote`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteImageEntry {
    pub os: GuestOs,
    pub name: String,
    pub latest_version_id: String,
    pub version_count: usize,
    pub latest_last_modified: String,
}

/// Full remote inventory returned by `images list --remote`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteInventory {
    pub bucket: String,
    pub prefix: String,
    pub bases: Vec<RemoteBaseEntry>,
    pub images: Vec<RemoteImageEntry>,
}

/// Summary of remote manifests deleted by `images delete --remote`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteDeleteReport {
    pub os: GuestOs,
    pub name: String,
    pub deleted_version_ids: Vec<String>,
}

/// Summary of one `images gc` pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcReport {
    pub dry_run: bool,
    pub manifests_inspected: usize,
    pub bases_inspected: usize,
    pub manifests_pruned: usize,
    pub live_chunks: usize,
    pub chunks_deleted: usize,
    pub chunks_protected_by_grace: usize,
    pub bytes_reclaimed: u64,
}

/// Errors returned by S3 chunk sync, base sync, remote inventory, and GC operations.
#[derive(Debug, Error)]
pub enum SyncError {
    #[error(transparent)]
    S3(#[from] S3Error),
    #[error(transparent)]
    Images(#[from] ImagesError),
    #[error(transparent)]
    BaseBuild(#[from] BaseBuildError),
    #[error("ERROR: remote {os} image '{name}' was not found in S3. To fix: push it with `rask-host images push {os}/{name}` or run a prime workflow first.")]
    RemoteImageNotFound { os: GuestOs, name: String },
    #[error("ERROR: remote {os} image '{name}' version '{version_id}' was not found in S3. To fix: run `rask-host images list --remote` to see available remote versions.")]
    RemoteVersionNotFound { os: GuestOs, name: String, version_id: String },
    #[error("ERROR: remote {os} base '{name}' was not found in S3. To fix: push it with `rask-host base push {os}/{name}` or inspect `rask-host images list --remote`.")]
    RemoteBaseNotFound { os: GuestOs, name: String },
    #[error("ERROR: local {os} base '{name}' was not found at {}. To fix: build it with `rask-host base build --os {os}` or inspect `rask-host images list`.", disk.display())]
    LocalBaseNotFound { os: GuestOs, name: String, disk: PathBuf },
    #[error("ERROR: invalid base name '{name}'. To fix: use ASCII letters, digits, '.', '_', and '-' without path separators or '..'.")]
    InvalidBaseName { name: String },
    #[error("ERROR: invalid remote manifest '{key}': {reason}. To fix: verify S3 object integrity or upgrade rask-host if format_version is newer.")]
    InvalidManifest { key: String, reason: String },
    #[error("ERROR: S3 chunk '{key}' failed integrity check ({reason}). To fix: repair from a healthy host with `rask-host images push <os>/<name> --force` (or `rask-host base push <os>/<name> --force`).")]
    CorruptChunk { key: String, reason: String },
    #[error("ERROR: S3 garbage collection is currently in progress (lock '{lock_key}'). To fix: wait for `rask-host images gc` to finish and retry the push.")]
    GcInProgress { lock_key: String },
    #[error("ERROR: aborting S3 GC because {count} active push/GC lock(s) exist (for example '{sample_key}'). To fix: wait for active uploads or concurrent GC runs to finish, then re-run `rask-host images gc`.")]
    ActivePushLocks { count: usize, sample_key: String },
    #[error("ERROR: refusing to push {os} image '{name}' to S3 because S3 already records owner '{remote_owner}' (local owner: {local_owner}). To fix: save to a new image name, or delete the remote image with `rask-host images delete --remote {os}/{name}` first.")]
    RemoteOwnerConflict {
        os: GuestOs,
        name: String,
        remote_owner: String,
        local_owner: String,
    },
    #[error("ERROR: local {os} image '{name}' version {version} was deleted or its owner changed while uploading to S3. To fix: re-run the push once concurrent deletes or pulls finish.")]
    LocalChangedDuringPush {
        os: GuestOs,
        name: String,
        version: u64,
    },
    #[error("ERROR: S3 push exceeded the {max_secs}s single-upload lease ({elapsed_secs}s elapsed) before publishing the manifest, so concurrent GC may have expired its lock. To fix: retry the push (already-uploaded chunks will be deduplicated automatically).")]
    PushLeaseExpired { elapsed_secs: u64, max_secs: u64 },
    #[error("ERROR: remote manifest for {os} image '{name}' vanished concurrently while pulling (manifest turnover). To fix: retry the pull.")]
    ManifestTurnover { os: GuestOs, name: String },
    #[error("ERROR: insufficient free disk space on {} to pull image (need {needed_mib} MiB plus reserve -> target {required_free_mib} MiB, available {available_mib} MiB after LRU eviction). To fix: free space on {}, lower min_free_mib, or expand the btrfs volume.", path.display(), path.display())]
    InsufficientSpace {
        path: PathBuf,
        needed_mib: u64,
        available_mib: u64,
        required_free_mib: u64,
    },
    #[error("ERROR: temporary disk space contention on {} from concurrent S3 pulls (this pull needs {needed_mib} MiB, combined in-flight target {required_free_mib} MiB, available {available_mib} MiB). Will retry after active pulls finish.", path.display())]
    ConcurrentSpaceContention {
        path: PathBuf,
        needed_mib: u64,
        available_mib: u64,
        required_free_mib: u64,
    },
    #[error("ERROR: cannot {action} {}: {error}. To fix: check permissions and free space on the data directory.", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: zstd {op} failed for chunk {chunk_index}: {error}. To fix: check disk/memory health and chunk integrity.")]
    Zstd {
        op: &'static str,
        chunk_index: u64,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: cannot generate UUIDv7 version ID: {0}.")]
    VersionId(String),
}

/// Chunk-level action produced by pure `FIEMAP` diffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkDiffAction {
    /// Identical physical extents to the local `FICLONE` parent: reuse parent hash with zero read.
    Unchanged,
    /// Sparse hole or `UNWRITTEN` range in child: all zeros, zero disk read.
    Hole,
    /// Modified or untrusted (`ENCODED`/`INLINE`/`DELALLOC`/`UNKNOWN`/`MERGED`) extent: must read and hash.
    Read,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NormSpanKind {
    Physical { physical: u64 },
    Dirty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NormSpan {
    start: u64,
    end: u64,
    kind: NormSpanKind,
}

/// Pure safe-Rust `FIEMAP` chunk classifier.
///
/// Treats `UNWRITTEN` extents as holes (zeros) and any extent with `UNTRUSTED_PHYSICAL_MASK`
/// (`ENCODED`, `DATA_INLINE`, `DELALLOC`, `UNKNOWN`, `MERGED`, `DATA_ENCRYPTED`, `DATA_TAIL`) as
/// dirty so btrfs compressed/inline/coalesced extents never produce false matches.
pub fn classify_chunks_with_fiemap(
    file_size: u64,
    chunk_size: u64,
    parent_extents: Option<&[FileExtent]>,
    child_extents: &[FileExtent],
) -> Vec<ChunkDiffAction> {
    if file_size == 0 || chunk_size == 0 {
        return Vec::new();
    }
    let total_chunks = usize::try_from(file_size.div_ceil(chunk_size)).unwrap_or(0);
    let child_spans = normalize_extents(child_extents, file_size);
    let parent_spans = parent_extents.map(|exts| normalize_extents(exts, file_size));

    let mut actions = Vec::with_capacity(total_chunks);
    let mut c_cursor: usize = 0;
    let mut p_cursor: usize = 0;

    for idx in 0..total_chunks {
        let c_start = u64::try_from(idx).unwrap_or(0).saturating_mul(chunk_size);
        let c_end = c_start.saturating_add(chunk_size).min(file_size);

        while let Some(span) = child_spans.get(c_cursor) {
            if span.end <= c_start {
                c_cursor = c_cursor.saturating_add(1);
            } else {
                break;
            }
        }
        let child_slice = overlapping_spans(&child_spans, c_cursor, c_end);
        if child_slice.is_empty() {
            actions.push(ChunkDiffAction::Hole);
            continue;
        }
        if child_slice.iter().any(|s| matches!(s.kind, NormSpanKind::Dirty)) {
            actions.push(ChunkDiffAction::Read);
            continue;
        }
        let Some(ref p_spans) = parent_spans else {
            actions.push(ChunkDiffAction::Read);
            continue;
        };
        while let Some(span) = p_spans.get(p_cursor) {
            if span.end <= c_start {
                p_cursor = p_cursor.saturating_add(1);
            } else {
                break;
            }
        }
        let parent_slice = overlapping_spans(p_spans, p_cursor, c_end);
        if spans_match_physically(c_start, c_end, parent_slice, child_slice) {
            actions.push(ChunkDiffAction::Unchanged);
        } else {
            actions.push(ChunkDiffAction::Read);
        }
    }

    actions
}

fn normalize_extents(extents: &[FileExtent], file_size: u64) -> Vec<NormSpan> {
    let mut spans = Vec::with_capacity(extents.len());
    for ext in extents {
        if ext.length == 0 || ext.logical >= file_size {
            continue;
        }
        let start = ext.logical;
        let end = ext.logical.saturating_add(ext.length).min(file_size);
        if end <= start {
            continue;
        }
        // Treat `UNWRITTEN` preallocated extents as holes ONLY when no untrusted flags are also set
        // (for example `UNWRITTEN | DELALLOC` or `UNWRITTEN | UNKNOWN` must fail closed to `Dirty`).
        if (ext.flags & fiemap_flags::UNWRITTEN) != 0 {
            if (ext.flags & !fiemap_flags::TRUSTED_UNWRITTEN_MASK) == 0 {
                continue;
            }
            spans.push(NormSpan {
                start,
                end,
                kind: NormSpanKind::Dirty,
            });
            continue;
        }
        // Fail closed on any flag outside `TRUSTED_PHYSICAL_MASK` (`LAST | SHARED`), including
        // `NOT_ALIGNED`, `ENCODED`, `DATA_INLINE`, `DELALLOC`, `UNKNOWN`, `MERGED`, and any future flags.
        let kind = if (ext.flags & !fiemap_flags::TRUSTED_PHYSICAL_MASK) != 0 {
            NormSpanKind::Dirty
        } else {
            NormSpanKind::Physical { physical: ext.physical }
        };
        spans.push(NormSpan { start, end, kind });
    }
    spans.sort_unstable_by_key(|a| (a.start, a.end));
    // Guard against overlapping extents returned by a buggy filesystem: mark any overlapping pair Dirty.
    for i in 1..spans.len() {
        let prev_end = spans.get(i.saturating_sub(1)).map_or(0, |s| s.end);
        let cur_start = spans.get(i).map_or(u64::MAX, |s| s.start);
        if cur_start < prev_end {
            if let Some(prev) = spans.get_mut(i.saturating_sub(1)) {
                prev.kind = NormSpanKind::Dirty;
            }
            if let Some(cur) = spans.get_mut(i) {
                cur.kind = NormSpanKind::Dirty;
            }
        }
    }
    spans
}

fn overlapping_spans(spans: &[NormSpan], start_idx: usize, range_end: u64) -> &[NormSpan] {
    let mut end_idx = start_idx;
    while let Some(span) = spans.get(end_idx) {
        if span.start < range_end {
            end_idx = end_idx.saturating_add(1);
        } else {
            break;
        }
    }
    spans.get(start_idx..end_idx).unwrap_or(&[])
}

/// Checks whether `parent` and `child` map every byte in `[range_start, range_end)` to either
/// both-hole or the exact same physical disk offset (allowing split/coalesced adjacent extents).
fn spans_match_physically(range_start: u64, range_end: u64, parent: &[NormSpan], child: &[NormSpan]) -> bool {
    if parent.iter().any(|s| matches!(s.kind, NormSpanKind::Dirty)) || child.iter().any(|s| matches!(s.kind, NormSpanKind::Dirty)) {
        return false;
    }
    let mut pos = range_start;
    let mut pi: usize = 0;
    let mut ci: usize = 0;

    // Bounded by 2 * (parent.len() + child.len() + 1) steps since `pos` strictly advances every step.
    let max_steps = parent.len().saturating_add(child.len()).saturating_add(2).saturating_mul(2);
    for _ in 0..max_steps {
        if pos >= range_end {
            return true;
        }
        while let Some(s) = parent.get(pi) {
            if s.end <= pos {
                pi = pi.saturating_add(1);
            } else {
                break;
            }
        }
        while let Some(s) = child.get(ci) {
            if s.end <= pos {
                ci = ci.saturating_add(1);
            } else {
                break;
            }
        }
        let p_active = parent.get(pi).filter(|s| s.start <= pos);
        let c_active = child.get(ci).filter(|s| s.start <= pos);

        match (p_active, c_active) {
            (None, None) => {
                let p_next = parent.get(pi).map_or(range_end, |s| s.start.min(range_end));
                let c_next = child.get(ci).map_or(range_end, |s| s.start.min(range_end));
                let next_pos = p_next.min(c_next);
                if next_pos <= pos {
                    return false;
                }
                pos = next_pos;
            }
            (Some(p), Some(c)) => {
                let (NormSpanKind::Physical { physical: p_phys }, NormSpanKind::Physical { physical: c_phys }) = (p.kind, c.kind) else {
                    return false;
                };
                let p_at_pos = p_phys.saturating_add(pos.saturating_sub(p.start));
                let c_at_pos = c_phys.saturating_add(pos.saturating_sub(c.start));
                if p_at_pos != c_at_pos {
                    return false;
                }
                let next_pos = p.end.min(c.end).min(range_end);
                if next_pos <= pos {
                    return false;
                }
                pos = next_pos;
            }
            (Some(_), None) | (None, Some(_)) => return false,
        }
    }
    false
}

/// Validates a parsed [`RemoteManifest`] against schema version, chunk size, bounds, ordering,
/// and 64-hex SHA-256 format.
pub fn validate_manifest(key: &str, manifest: &RemoteManifest) -> Result<(), SyncError> {
    if manifest.format_version != MANIFEST_FORMAT_VERSION {
        return Err(SyncError::InvalidManifest {
            key: key.to_owned(),
            reason: format!(
                "unsupported format_version {} (this rask-host supports format_version {MANIFEST_FORMAT_VERSION})",
                manifest.format_version
            ),
        });
    }
    if manifest.chunk_size != CHUNK_SIZE_BYTES {
        return Err(SyncError::InvalidManifest {
            key: key.to_owned(),
            reason: format!("unsupported chunk_size {} (expected {CHUNK_SIZE_BYTES})", manifest.chunk_size),
        });
    }
    if manifest.size_bytes == 0 || manifest.size_bytes > MAX_DISK_SIZE_BYTES {
        return Err(SyncError::InvalidManifest {
            key: key.to_owned(),
            reason: format!("size_bytes {} is out of range (must be 1..={MAX_DISK_SIZE_BYTES})", manifest.size_bytes),
        });
    }
    if GuestOs::parse(&manifest.os).is_none() {
        return Err(SyncError::InvalidManifest {
            key: key.to_owned(),
            reason: format!("unknown os '{}'", manifest.os),
        });
    }
    if let Some(ref owner) = manifest.owner
        && let Err(reason) = owner.validate()
    {
        return Err(SyncError::InvalidManifest {
            key: key.to_owned(),
            reason,
        });
    }
    let total_chunks = manifest.size_bytes.div_ceil(manifest.chunk_size);
    let mut prev_index: Option<u64> = None;
    for chunk in &manifest.chunks {
        if chunk.index >= total_chunks {
            return Err(SyncError::InvalidManifest {
                key: key.to_owned(),
                reason: format!("chunk index {} out of range (total_chunks={total_chunks})", chunk.index),
            });
        }
        if let Some(prev) = prev_index
            && chunk.index <= prev
        {
            return Err(SyncError::InvalidManifest {
                key: key.to_owned(),
                reason: format!("chunk index {} is not strictly increasing after {prev}", chunk.index),
            });
        }
        if !is_sha256_hex(&chunk.sha256) {
            return Err(SyncError::InvalidManifest {
                key: key.to_owned(),
                reason: format!("chunk {} has invalid sha256 '{}'", chunk.index, chunk.sha256),
            });
        }
        prev_index = Some(chunk.index);
    }
    Ok(())
}

/// Validates that a manifest matches the expected target kind, guest OS, and name.
fn validate_manifest_target(key: &str, manifest: &RemoteManifest, expected_kind: ManifestKind, expected_os: GuestOs, expected_name: &str) -> Result<(), SyncError> {
    if manifest.kind != expected_kind {
        return Err(SyncError::InvalidManifest {
            key: key.to_owned(),
            reason: format!("manifest kind {:?} does not match expected {:?}", manifest.kind, expected_kind),
        });
    }
    if manifest.os != expected_os.as_str() {
        return Err(SyncError::InvalidManifest {
            key: key.to_owned(),
            reason: format!("manifest os '{}' does not match expected '{}'", manifest.os, expected_os.as_str()),
        });
    }
    if manifest.name != expected_name {
        return Err(SyncError::InvalidManifest {
            key: key.to_owned(),
            reason: format!("manifest name '{}' does not match expected '{expected_name}'", manifest.name),
        });
    }
    Ok(())
}

fn validate_base_name(name: &str) -> Result<(), SyncError> {
    let valid = !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains("..")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(SyncError::InvalidBaseName { name: name.to_owned() })
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn chunk_key(client: &S3Client, sha256: &str) -> String {
    let shard = sha256.get(0..2).unwrap_or("00");
    client.full_key(&format!("chunks/{shard}/{sha256}.zst"))
}

fn image_manifest_prefix(client: &S3Client, os: GuestOs, name: &ImageName) -> String {
    client.full_key(&format!("manifests/{}/{}/", os.as_str(), name.as_str()))
}

fn image_manifest_key(client: &S3Client, os: GuestOs, name: &ImageName, version_id: &str) -> String {
    client.full_key(&format!("manifests/{}/{}/{version_id}.json", os.as_str(), name.as_str()))
}

fn base_manifest_key(client: &S3Client, os: GuestOs, base_name: &str) -> String {
    client.full_key(&format!("bases/{}/{base_name}.json", os.as_str()))
}

/// Marks a newly saved local image version as `synced: false` so automatic LRU eviction protects
/// it and periodic GitHub-loop retry pushes it once S3 recovers.
pub fn mark_local_unsynced(data_dir: &Path, os: GuestOs, name: &ImageName, local_version: u64) -> Result<(), SyncError> {
    let folder = images::image_folder(data_dir, os, name);
    let disk = folder.join(format!("{local_version}.{}", os.disk_extension()));
    let disk_id = disk_identity(&disk)?;
    let sidecar = images::state_path(&folder, local_version);
    let existing = images::read_state(&sidecar)?;
    let claim_unowned = existing.as_ref().is_some_and(|s| s.claim_unowned);
    let version_id = match existing.map(|s| s.version_id) {
        Some(id) if !id.is_empty() => id,
        _ => run::new_uuidv7(&folder).map_err(|e| SyncError::VersionId(e.to_string()))?,
    };
    let state = ImageState {
        format_version: MANIFEST_FORMAT_VERSION,
        version_id,
        synced: false,
        claim_unowned,
        last_used: unix_now_secs(),
        chunk_size: CHUNK_SIZE_BYTES,
        disk: disk_id,
    };
    let _written = images::write_sidecars_locked(data_dir, os, name, local_version, &state, None)?;
    Ok(())
}

#[derive(Serialize)]
struct S3LockPayload<'a> {
    lock_id: &'a str,
    kind: &'a str,
    created_at: u64,
}

/// Maximum wall/monotonic duration for a single S3 push before failing closed (4 hours before
/// `GC_GRACE_SECS` = 24 h so a push never publishes a manifest whose early chunks could be GC'd).
const MAX_PUSH_LEASE_SECS: u64 = 20 * 60 * 60;

/// RAII guard for an S3 coordination lock under `<prefix>/locks/push-<uuid>.json` or
/// `<prefix>/locks/gc-<uuid>.json`. Deletes the lock best-effort on drop so errors never leave
/// orphaned locks blocking other hosts or GC.
struct S3LockGuard<'a> {
    client: &'a S3Client,
    key: String,
    started_at: Instant,
    created_at_unix: u64,
    armed: bool,
}

impl<'a> S3LockGuard<'a> {
    fn key(&self) -> &str {
        &self.key
    }

    fn ensure_lease_valid(&self, max_secs: u64) -> Result<(), SyncError> {
        let mono_elapsed = self.started_at.elapsed().as_secs();
        let wall_elapsed = unix_now_secs().saturating_sub(self.created_at_unix);
        let elapsed_secs = mono_elapsed.max(wall_elapsed);
        if elapsed_secs >= max_secs {
            return Err(SyncError::PushLeaseExpired { elapsed_secs, max_secs });
        }
        Ok(())
    }
}

impl Drop for S3LockGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Err(error) = self.client.delete_object(&self.key) {
            crate::log::err(format_args!("rask-host: warning: cannot remove S3 lock '{}': {error}", self.key));
        }
    }
}

fn is_lock_object_active(obj: &S3ObjectInfo, now_secs: u64) -> Option<bool> {
    if (obj.size == 0 && obj.key.ends_with('/')) || !obj.key.ends_with(".json") {
        return None;
    }
    let Some(lm_secs) = parse_iso8601_utc_secs(&obj.last_modified) else {
        // Fail closed on unparseable lock timestamp.
        return Some(true);
    };
    Some(now_secs.saturating_sub(lm_secs) <= GC_GRACE_SECS)
}

fn find_active_gc_lock(client: &S3Client, now_secs: u64) -> Result<Option<String>, SyncError> {
    let gc_prefix = client.full_key("locks/gc-");
    let objs = client.list_objects_v2(&gc_prefix)?;
    for obj in objs {
        if is_lock_object_active(&obj, now_secs) == Some(true) {
            return Ok(Some(obj.key));
        }
    }
    Ok(None)
}

fn put_s3_lock<'a>(client: &'a S3Client, kind: &'static str, now_secs: u64) -> Result<S3LockGuard<'a>, SyncError> {
    let lock_id = run::new_uuidv7(Path::new(kind)).map_err(|e| SyncError::VersionId(e.to_string()))?;
    let key = client.full_key(&format!("locks/{kind}-{lock_id}.json"));
    let body = serde_json::to_vec(&S3LockPayload {
        lock_id: &lock_id,
        kind,
        created_at: now_secs,
    })
    .map_err(|error| SyncError::InvalidManifest {
        key: key.clone(),
        reason: error.to_string(),
    })?;
    client.put_object(&key, &body, "application/json")?;
    Ok(S3LockGuard {
        client,
        key,
        started_at: Instant::now(),
        created_at_unix: unix_now_secs(),
        armed: true,
    })
}

/// Acquires a push lock using the Restic-style S3 `locks/` Dekker protocol:
/// 1. List `locks/gc-`; if any non-stale GC lock exists, return retryable `SyncError::GcInProgress`.
/// 2. Write `locks/push-<uuidv7>.json` (guarded by RAII drop).
/// 3. Re-list `locks/gc-`; if a GC lock appeared concurrently, drop our lock and return `GcInProgress`.
fn acquire_push_lock(client: &S3Client, now_secs: u64) -> Result<S3LockGuard<'_>, SyncError> {
    if let Some(lock_key) = find_active_gc_lock(client, now_secs)? {
        return Err(SyncError::GcInProgress { lock_key });
    }
    let guard = put_s3_lock(client, "push", now_secs)?;
    if let Some(lock_key) = find_active_gc_lock(client, now_secs)? {
        drop(guard);
        return Err(SyncError::GcInProgress { lock_key });
    }
    Ok(guard)
}

/// Acquires an exclusive GC lock under `locks/gc-<uuidv7>.json`, waits `settle` so any concurrent
/// push finishes its Dekker check or posts its lock, and fails closed if any non-stale `push-*`
/// or other `gc-*` lock exists. Also returns stale (`> 24 h`) lock keys for cleanup during sweep.
fn acquire_gc_lock(client: &S3Client, now_secs: u64, settle: Duration) -> Result<(S3LockGuard<'_>, Vec<String>), SyncError> {
    let guard = put_s3_lock(client, "gc", now_secs)?;
    if !settle.is_zero() {
        thread::sleep(settle);
    }

    let push_objs = client.list_objects_v2(&client.full_key("locks/push-"))?;
    let gc_objs = client.list_objects_v2(&client.full_key("locks/gc-"))?;
    let mut active_count: usize = 0;
    let mut sample_key = String::new();
    let mut stale_locks = Vec::new();

    for obj in push_objs.into_iter().chain(gc_objs) {
        if obj.key == guard.key() {
            continue;
        }
        match is_lock_object_active(&obj, now_secs) {
            Some(true) => {
                if sample_key.is_empty() {
                    sample_key = obj.key;
                }
                active_count = active_count.saturating_add(1);
            }
            Some(false) => stale_locks.push(obj.key),
            None => {}
        }
    }

    if active_count > 0 {
        drop(guard);
        return Err(SyncError::ActivePushLocks {
            count: active_count,
            sample_key,
        });
    }
    Ok((guard, stale_locks))
}

fn serialize_and_check_manifest(key: &str, manifest: &RemoteManifest) -> Result<Vec<u8>, SyncError> {
    if manifest.size_bytes > MAX_DISK_SIZE_BYTES {
        return Err(SyncError::InvalidManifest {
            key: key.to_owned(),
            reason: format!("disk size {} exceeds maximum of {MAX_DISK_SIZE_BYTES} bytes", manifest.size_bytes),
        });
    }
    let bytes = serde_json::to_vec(manifest).map_err(|error| SyncError::InvalidManifest {
        key: key.to_owned(),
        reason: error.to_string(),
    })?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(SyncError::InvalidManifest {
            key: key.to_owned(),
            reason: format!("serialized manifest size {} exceeds maximum of {MAX_MANIFEST_BYTES} bytes", bytes.len()),
        });
    }
    Ok(bytes)
}

fn sha256_raw(data: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, data);
    let mut out = [0_u8; 32];
    for (dst, &src) in out.iter_mut().zip(d.as_ref().iter()) {
        *dst = src;
    }
    out
}

fn chunk_key_bytes(client: &S3Client, sha: &[u8; 32]) -> String {
    let hex = bytes_to_sha256_hex(sha);
    chunk_key(client, &hex)
}

/// Pushes a local image version (default: latest) to S3 using `FIEMAP` delta diffing when a local
/// parent disk + verified sidecars exist, uploading only missing 4 MiB zstd chunks and publishing
/// an immutable UUIDv7 manifest.
#[cfg(test)]
pub fn push_image(
    client: &S3Client,
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    local_version: Option<u64>,
    parent_hint: Option<&ParentDiffHint>,
) -> Result<PushReport, SyncError> {
    push_image_with_options(client, data_dir, os, name, local_version, parent_hint, false, false)
}

/// Pushes a local image version to S3 with optional `force` (skipping S3 `HEAD` deduplication and
/// overwriting every non-zero chunk to repair a corrupt remote chunk) and `allow_claim_unowned`
/// (whether an owned local branch image may claim an existing unowned/CLI-seeded S3 image).
#[allow(clippy::too_many_arguments)]
pub fn push_image_with_options(
    client: &S3Client,
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    local_version: Option<u64>,
    parent_hint: Option<&ParentDiffHint>,
    force: bool,
    allow_claim_unowned: bool,
) -> Result<PushReport, SyncError> {
    let folder = images::image_folder(data_dir, os, name);
    let version = match local_version {
        Some(v) => v,
        None => match images::latest(data_dir, os, name)? {
            Some(v) => v.number,
            None => {
                return Err(SyncError::Images(ImagesError::NotFound {
                    os,
                    name: name.as_str().to_owned(),
                    version: None,
                    folder,
                }));
            }
        },
    };
    let disk_path = folder.join(format!("{version}.{}", os.disk_extension()));
    let sidecar_path = images::state_path(&folder, version);

    // Atomically capture disk identity + `owner.json` under shared `.lock` BEFORE uploading chunks
    // so a concurrent delete/eviction/owner change cannot silently downgrade `owner` to `None`.
    let Some((initial_disk_id, initial_owner)) = images::read_disk_identity_and_owner_locked(data_dir, os, name, version)? else {
        return Err(SyncError::Images(ImagesError::NotFound {
            os,
            name: name.as_str().to_owned(),
            version: Some(version),
            folder,
        }));
    };

    // Acquire S3 push lock (Dekker check against concurrent GC) before touching chunks or manifests.
    let push_lock = acquire_push_lock(client, unix_now_secs())?;

    // Check remote S3 ownership BEFORE uploading chunks/manifest so a second host/branch racing to
    // create or retry-push an image can never overwrite an S3 image owned by another `(repo, branch)`
    // or claim an unowned CLI-seeded S3 image from a non-default branch.
    check_remote_owner_before_push(client, os, name, initial_owner.as_ref(), allow_claim_unowned)?;

    // Reuse an existing version_id when retrying a `synced: false` version, else mint a fresh UUIDv7.
    let existing_state = images::read_state(&sidecar_path).ok().flatten();
    let version_id = match existing_state {
        Some(state) if !state.synced && !state.version_id.is_empty() => state.version_id,
        _ => run::new_uuidv7(&folder).map_err(|e| SyncError::VersionId(e.to_string()))?,
    };

    // Determine best local parent for `FIEMAP` diffing (skipped on `--force`).
    let fallback_parent = if !force && parent_hint.is_none() {
        let prev_candidate = if version > 1 {
            let prev = version.saturating_sub(1);
            let prev_disk = folder.join(format!("{prev}.{}", os.disk_extension()));
            let prev_state = images::state_path(&folder, prev);
            let prev_chunks = images::chunks_path(&folder, prev);
            if prev_disk.is_file() && prev_chunks.is_file() && images::read_state(&prev_state).ok().flatten().is_some_and(|s| s.synced) {
                Some(ParentDiffHint {
                    parent_disk: prev_disk,
                    parent_state: prev_state,
                    parent_chunks: prev_chunks,
                })
            } else {
                None
            }
        } else {
            None
        };
        prev_candidate.or_else(|| {
            let base = setup::find_base(data_dir, os).ok()?;
            let base_dir = data_dir.join("bases").join(os.as_str());
            let base_state = images::base_state_path(&base_dir, &base.name);
            let base_chunks = images::base_chunks_path(&base_dir, &base.name);
            if base_chunks.is_file() && images::read_state(&base_state).ok().flatten().is_some_and(|s| s.synced) {
                Some(ParentDiffHint {
                    parent_disk: base.disk,
                    parent_state: base_state,
                    parent_chunks: base_chunks,
                })
            } else {
                None
            }
        })
    } else {
        None
    };
    let effective_parent = if force { None } else { parent_hint.or(fallback_parent.as_ref()) };

    let uploaded = push_disk_chunks(client, &disk_path, effective_parent, force)?;

    // Re-verify under shared `.lock` that `N.<ext>` and `owner.json` did not change mid-upload,
    // and re-check remote S3 ownership right before publishing the manifest.
    let Some((current_disk_id, current_owner)) = images::read_disk_identity_and_owner_locked(data_dir, os, name, version)? else {
        return Err(SyncError::LocalChangedDuringPush {
            os,
            name: name.as_str().to_owned(),
            version,
        });
    };
    if current_disk_id != initial_disk_id || current_disk_id != uploaded.disk_id || current_owner != initial_owner {
        return Err(SyncError::LocalChangedDuringPush {
            os,
            name: name.as_str().to_owned(),
            version,
        });
    }
    check_remote_owner_before_push(client, os, name, current_owner.as_ref(), allow_claim_unowned)?;
    push_lock.ensure_lease_valid(MAX_PUSH_LEASE_SECS)?;

    let now = unix_now_secs();
    let manifest = RemoteManifest {
        format_version: MANIFEST_FORMAT_VERSION,
        kind: ManifestKind::Image,
        os: os.as_str().to_owned(),
        name: name.as_str().to_owned(),
        version_id: Some(version_id.clone()),
        owner: current_owner,
        created_at: now,
        size_bytes: uploaded.disk_id.size_bytes,
        chunk_size: CHUNK_SIZE_BYTES,
        chunks: uploaded.chunks,
    };
    let m_key = image_manifest_key(client, os, name, &version_id);
    let manifest_bytes = serialize_and_check_manifest(&m_key, &manifest)?;
    client.put_object(&m_key, &manifest_bytes, "application/json")?;

    let state = ImageState {
        format_version: MANIFEST_FORMAT_VERSION,
        version_id: version_id.clone(),
        synced: true,
        claim_unowned: false,
        last_used: now,
        chunk_size: CHUNK_SIZE_BYTES,
        disk: uploaded.disk_id,
    };
    let _written = images::write_sidecars_locked(data_dir, os, name, version, &state, Some(&uploaded.binary_records))?;

    Ok(PushReport {
        version_id,
        local_version: Some(version),
        total_non_zero_chunks: uploaded.total_non_zero_chunks,
        chunks_uploaded: uploaded.chunks_uploaded,
        chunks_skipped: uploaded.chunks_skipped,
        bytes_uploaded: uploaded.bytes_uploaded,
    })
}

/// Pushes a local bare OS base (`<data-dir>/bases/<os>/<name>.<ext>`) to S3 as 4 MiB zstd chunks
/// plus `<prefix>/bases/<os>/<name>.json`, and writes `<name>.state.json` + `<name>.chunks`
/// locally so future image pulls can CoW-dedup against it.
#[cfg(test)]
pub fn push_base(client: &S3Client, data_dir: &Path, os: GuestOs, base_name: &str) -> Result<PushReport, SyncError> {
    push_base_with_options(client, data_dir, os, base_name, false)
}

/// Pushes a local bare OS base to S3 with optional `force` to overwrite corrupt remote chunks.
pub fn push_base_with_options(
    client: &S3Client,
    data_dir: &Path,
    os: GuestOs,
    base_name: &str,
    force: bool,
) -> Result<PushReport, SyncError> {
    validate_base_name(base_name)?;
    let base_dir = data_dir.join("bases").join(os.as_str());
    let disk_path = base_dir.join(format!("{base_name}.{}", os.disk_extension()));
    if !disk_path.is_file() {
        return Err(SyncError::LocalBaseNotFound {
            os,
            name: base_name.to_owned(),
            disk: disk_path,
        });
    }
    let push_lock = acquire_push_lock(client, unix_now_secs())?;
    let uploaded = push_disk_chunks(client, &disk_path, None, force)?;
    push_lock.ensure_lease_valid(MAX_PUSH_LEASE_SECS)?;
    let now = unix_now_secs();
    let manifest = RemoteManifest {
        format_version: MANIFEST_FORMAT_VERSION,
        kind: ManifestKind::Base,
        os: os.as_str().to_owned(),
        name: base_name.to_owned(),
        version_id: None,
        owner: None,
        created_at: now,
        size_bytes: uploaded.disk_id.size_bytes,
        chunk_size: CHUNK_SIZE_BYTES,
        chunks: uploaded.chunks,
    };
    let m_key = base_manifest_key(client, os, base_name);
    let manifest_bytes = serialize_and_check_manifest(&m_key, &manifest)?;
    client.put_object(&m_key, &manifest_bytes, "application/json")?;

    let chunks_file = images::base_chunks_path(&base_dir, base_name);
    images::write_chunks_atomic(&chunks_file, CHUNK_SIZE_BYTES, uploaded.disk_id, &uploaded.binary_records)?;
    let state_file = images::base_state_path(&base_dir, base_name);
    let state = ImageState {
        format_version: MANIFEST_FORMAT_VERSION,
        version_id: base_name.to_owned(),
        synced: true,
        claim_unowned: false,
        last_used: now,
        chunk_size: CHUNK_SIZE_BYTES,
        disk: uploaded.disk_id,
    };
    images::write_state_atomic(&state_file, &state)?;

    Ok(PushReport {
        version_id: base_name.to_owned(),
        local_version: None,
        total_non_zero_chunks: uploaded.total_non_zero_chunks,
        chunks_uploaded: uploaded.chunks_uploaded,
        chunks_skipped: uploaded.chunks_skipped,
        bytes_uploaded: uploaded.bytes_uploaded,
    })
}

struct UploadedDisk {
    disk_id: DiskIdentity,
    chunks: Vec<ChunkRef>,
    binary_records: Vec<BinaryChunkRecord>,
    total_non_zero_chunks: usize,
    chunks_uploaded: usize,
    chunks_skipped: usize,
    bytes_uploaded: u64,
}

enum PushWork {
    /// Unchanged chunk when parent manifest was not confirmed live in S3 (fallback `HEAD` + upload if 404).
    VerifyUnchanged { index: u64, sha256: [u8; 32] },
    /// Modified/new chunk: read once, check zeros, SHA-256 hash, deduplicate, `HEAD` (unless `--force`), compress, `PUT`.
    ReadChunk { index: u64 },
}

fn push_disk_chunks(
    client: &S3Client,
    disk_path: &Path,
    parent_hint: Option<&ParentDiffHint>,
    force: bool,
) -> Result<UploadedDisk, SyncError> {
    let file = open_regular_nofollow(disk_path).map_err(|error| SyncError::Io {
        action: "open disk for S3 push",
        path: disk_path.to_owned(),
        error,
    })?;
    let file_meta = file.metadata().map_err(|error| SyncError::Io {
        action: "stat disk for S3 push",
        path: disk_path.to_owned(),
        error,
    })?;
    let disk_id = disk_identity_from_meta(&file_meta);
    let size_bytes = disk_id.size_bytes;
    if size_bytes == 0 {
        return Err(SyncError::Io {
            action: "validate disk size",
            path: disk_path.to_owned(),
            error: io::Error::other("disk file is empty (0 bytes)"),
        });
    }
    if size_bytes > MAX_DISK_SIZE_BYTES {
        return Err(SyncError::InvalidManifest {
            key: disk_path.display().to_string(),
            reason: format!("disk size {size_bytes} exceeds maximum of {MAX_DISK_SIZE_BYTES} bytes"),
        });
    }

    let total_chunks = usize::try_from(size_bytes.div_ceil(CHUNK_SIZE_BYTES)).unwrap_or(0);
    let mut parent_hashes: HashMap<u64, [u8; 32]> = HashMap::new();
    let (actions, parent_manifest_key) = compute_push_actions(client, &file, size_bytes, parent_hint, &mut parent_hashes);

    // Under S3 `locks/` coordination, 1 `HEAD` on the parent's remote manifest proves all
    // `Unchanged` chunks are still live in S3 — skipping up to 15,000 per-chunk `HEAD` calls!
    let parent_manifest_live = if !force
        && let Some(ref p_key) = parent_manifest_key
    {
        client.head_object(p_key)?
    } else {
        false
    };

    let mut initial_collected: Vec<(u64, [u8; 32])> = Vec::new();
    let mut initial_seen: HashSet<[u8; 32]> = HashSet::new();
    let mut work: Vec<PushWork> = Vec::new();
    let mut skipped_unchanged: usize = 0;

    for idx in 0..total_chunks {
        let idx_u64 = u64::try_from(idx).unwrap_or(0);
        let action = actions.get(idx).copied().unwrap_or(ChunkDiffAction::Read);
        match action {
            ChunkDiffAction::Hole => {}
            ChunkDiffAction::Unchanged => {
                if let Some(&sha256) = parent_hashes.get(&idx_u64) {
                    initial_collected.push((idx_u64, sha256));
                    if parent_manifest_live {
                        initial_seen.insert(sha256);
                        skipped_unchanged = skipped_unchanged.saturating_add(1);
                    } else if initial_seen.insert(sha256) {
                        work.push(PushWork::VerifyUnchanged { index: idx_u64, sha256 });
                    } else {
                        skipped_unchanged = skipped_unchanged.saturating_add(1);
                    }
                }
            }
            ChunkDiffAction::Read => {
                work.push(PushWork::ReadChunk { index: idx_u64 });
            }
        }
    }

    let collected: Mutex<Vec<(u64, [u8; 32])>> = Mutex::new(initial_collected);
    let seen_hashes: Mutex<HashSet<[u8; 32]>> = Mutex::new(initial_seen);
    let chunks_uploaded = AtomicUsize::new(0);
    let chunks_skipped = AtomicUsize::new(skipped_unchanged);
    let bytes_uploaded = AtomicU64::new(0);

    if !work.is_empty() {
        let chunk_cap = usize::try_from(CHUNK_SIZE_BYTES).unwrap_or(4 * 1024 * 1024);
        let file_ref = &file;
        let collected_ref = &collected;
        let seen_ref = &seen_hashes;
        let up_count = &chunks_uploaded;
        let skip_count = &chunks_skipped;
        let bytes_ref = &bytes_uploaded;

        run_s3_workers(
            client,
            &work,
            "rask-s3-push",
            "spawn S3 push worker thread",
            disk_path,
            || {
                let compressor = zstd::bulk::Compressor::new(ZSTD_LEVEL).map_err(|error| SyncError::Zstd {
                    op: "init compressor",
                    chunk_index: 0,
                    error,
                })?;
                Ok((vec![0_u8; chunk_cap], Vec::with_capacity(MAX_COMPRESSED_CHUNK_BYTES), compressor))
            },
            |worker_client, (read_buf, comp_buf, compressor), item| match item {
                PushWork::VerifyUnchanged { index, sha256 } => {
                    let key = chunk_key_bytes(worker_client, sha256);
                    if !force && worker_client.head_object(&key)? {
                        skip_count.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    let slice = read_chunk_slice(file_ref, disk_path, *index, size_bytes, read_buf, "read chunk for upload")?;
                    compress_and_upload_chunk(worker_client, &key, *index, slice, comp_buf, compressor, up_count, bytes_ref)
                }
                PushWork::ReadChunk { index } => {
                    let slice = read_chunk_slice(file_ref, disk_path, *index, size_bytes, read_buf, "read chunk from")?;
                    if is_all_zero(slice) {
                        return Ok(());
                    }
                    let sha256 = sha256_raw(slice);
                    lock_unpoison(collected_ref).push((*index, sha256));
                    if !lock_unpoison(seen_ref).insert(sha256) {
                        skip_count.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    let key = chunk_key_bytes(worker_client, &sha256);
                    if !force && worker_client.head_object(&key)? {
                        skip_count.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    compress_and_upload_chunk(worker_client, &key, *index, slice, comp_buf, compressor, up_count, bytes_ref)
                }
            },
        )?;
    }

    let mut pairs = match collected.into_inner() {
        Ok(v) => v,
        Err(p) => p.into_inner(),
    };
    pairs.sort_unstable_by_key(|&(index, _)| index);
    let total_non_zero_chunks = pairs.len();
    let mut chunks = Vec::with_capacity(total_non_zero_chunks);
    let mut binary_records = Vec::with_capacity(total_non_zero_chunks);
    for (index, sha256) in pairs {
        chunks.push(ChunkRef {
            index,
            sha256: bytes_to_sha256_hex(&sha256),
        });
        binary_records.push(BinaryChunkRecord { index, sha256 });
    }

    Ok(UploadedDisk {
        disk_id,
        chunks,
        binary_records,
        total_non_zero_chunks,
        chunks_uploaded: chunks_uploaded.load(Ordering::Relaxed),
        chunks_skipped: chunks_skipped.load(Ordering::Relaxed),
        bytes_uploaded: bytes_uploaded.load(Ordering::Relaxed),
    })
}

fn derive_parent_manifest_key(client: &S3Client, parent_disk: &Path, version_id: &str) -> Option<String> {
    if version_id.is_empty() {
        return None;
    }
    let parent_dir = parent_disk.parent()?;
    let grand_dir = parent_dir.parent()?;
    let parent_dir_name = parent_dir.file_name()?.to_str()?;
    let grand_dir_name = grand_dir.file_name()?.to_str()?;

    // Base disk layout: `<data-dir>/bases/<os>/<base_name>.<ext>`.
    if grand_dir_name == "bases"
        && let Some(os) = GuestOs::parse(parent_dir_name)
    {
        return Some(base_manifest_key(client, os, version_id));
    }

    // Image disk layout: `<data-dir>/images/<os>/<image_name>/<N>.<ext>`.
    if let Some(great_grand) = grand_dir.parent()
        && great_grand.file_name().and_then(|s| s.to_str()) == Some("images")
        && let Some(os) = GuestOs::parse(grand_dir_name)
        && let Ok(img_name) = ImageName::new(parent_dir_name)
    {
        return Some(image_manifest_key(client, os, &img_name, version_id));
    }
    None
}

fn compute_push_actions(
    client: &S3Client,
    child_file: &File,
    size_bytes: u64,
    parent_hint: Option<&ParentDiffHint>,
    parent_hashes: &mut HashMap<u64, [u8; 32]>,
) -> (Vec<ChunkDiffAction>, Option<String>) {
    let total_chunks = usize::try_from(size_bytes.div_ceil(CHUNK_SIZE_BYTES)).unwrap_or(0);
    let Ok(FiemapResult::Mapped(child_extents)) = os_sys::query_fiemap(child_file.as_fd(), size_bytes) else {
        return (vec![ChunkDiffAction::Read; total_chunks], None);
    };
    let child_dev = child_file.metadata().ok().map(|m| m.dev());
    let mut parent_extents_opt: Option<Vec<FileExtent>> = None;
    let mut parent_manifest_key: Option<String> = None;
    if let Some(hint) = parent_hint
        && let Ok(Some(state)) = images::read_state(&hint.parent_state)
        && state.synced
        && state.chunk_size == CHUNK_SIZE_BYTES
        && let Ok(p_file) = open_regular_nofollow(&hint.parent_disk)
        && let Ok(p_meta) = p_file.metadata()
        && disk_identity_from_meta(&p_meta) == state.disk
        && p_meta.len() == size_bytes
        && child_dev == Some(p_meta.dev())
        && let Ok(Some(chunks_idx)) = images::read_chunks_verified_file(&p_file, &hint.parent_disk, &hint.parent_chunks)
        && chunks_idx.chunk_size == CHUNK_SIZE_BYTES
        && let Ok(FiemapResult::Mapped(p_exts)) = os_sys::query_fiemap(p_file.as_fd(), size_bytes)
    {
        for rec in chunks_idx.records {
            parent_hashes.insert(rec.index, rec.sha256);
        }
        parent_extents_opt = Some(p_exts);
        parent_manifest_key = derive_parent_manifest_key(client, &hint.parent_disk, &state.version_id);
    }
    (
        classify_chunks_with_fiemap(size_bytes, CHUNK_SIZE_BYTES, parent_extents_opt.as_deref(), &child_extents),
        parent_manifest_key,
    )
}

/// RAII byte reservation shared across concurrent S3 pull workers so multiple workers never
/// over-commit local btrfs space simultaneously. Releases bytes incrementally as blocks are
/// written to disk (avoiding double-counting with `statvfs`) and releases any remainder on drop.
pub struct PullByteReservation<'a> {
    counter: &'a AtomicU64,
    remaining: AtomicU64,
}

impl<'a> PullByteReservation<'a> {
    pub fn reserve(counter: &'a AtomicU64, bytes: u64) -> Self {
        if bytes > 0 {
            counter.fetch_add(bytes, Ordering::AcqRel);
        }
        Self {
            counter,
            remaining: AtomicU64::new(bytes),
        }
    }

    /// Releases up to `bytes` already written to disk so those blocks are not counted in both
    /// `statvfs` and `in_flight_pull_bytes`.
    pub fn release_written(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut cur = self.remaining.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                return;
            }
            let dec = bytes.min(cur);
            let next = cur.saturating_sub(dec);
            match self.remaining.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    self.counter.fetch_sub(dec, Ordering::AcqRel);
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for PullByteReservation<'_> {
    fn drop(&mut self) {
        let rem = self.remaining.swap(0, Ordering::AcqRel);
        if rem > 0 {
            self.counter.fetch_sub(rem, Ordering::AcqRel);
        }
    }
}

fn is_enospc_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::StorageFull || error.raw_os_error() == Some(libc::ENOSPC)
}

fn check_remote_owner_before_push(
    client: &S3Client,
    os: GuestOs,
    name: &ImageName,
    local_owner: Option<&ImageOwner>,
    allow_claim_unowned: bool,
) -> Result<(), SyncError> {
    let local_label = || match local_owner {
        Some(owner) => format!("'{owner}'"),
        None => String::from("none (CLI-seeded)"),
    };
    match inspect_remote_image_owner(client, os, name)? {
        LocalImageOwnership::Owned(remote_owner) if local_owner != Some(&remote_owner) => Err(SyncError::RemoteOwnerConflict {
            os,
            name: name.as_str().to_owned(),
            remote_owner: remote_owner.to_string(),
            local_owner: local_label(),
        }),
        LocalImageOwnership::Unowned if local_owner.is_some() && !allow_claim_unowned => Err(SyncError::RemoteOwnerConflict {
            os,
            name: name.as_str().to_owned(),
            remote_owner: String::from("none (CLI-seeded, default branch only)"),
            local_owner: local_label(),
        }),
        LocalImageOwnership::Owned(_) | LocalImageOwnership::Unowned | LocalImageOwnership::NotPresent => Ok(()),
    }
}

/// Checks the latest remote S3 manifest for `<os>/<name>` and returns its recorded ownership
/// (`NotPresent`, `Unowned`, or `Owned(ImageOwner)`). Fails closed on S3/validation errors so a
/// transient outage never lets the wrong branch overwrite an S3-owned image.
pub fn inspect_remote_image_owner(client: &S3Client, os: GuestOs, name: &ImageName) -> Result<LocalImageOwnership, SyncError> {
    let prefix = image_manifest_prefix(client, os, name);
    for list_attempt in 0..2_u8 {
        let listed = client.list_objects_v2(&prefix)?;
        let Some((_candidate_id, candidate_key)) = newest_remote_image_manifest(&listed, &prefix) else {
            return Ok(LocalImageOwnership::NotPresent);
        };
        match client.get_object(&candidate_key, MAX_MANIFEST_BYTES)? {
            Some(bytes) => {
                let manifest: RemoteManifest = serde_json::from_slice(&bytes).map_err(|error| SyncError::InvalidManifest {
                    key: candidate_key.clone(),
                    reason: error.to_string(),
                })?;
                validate_manifest(&candidate_key, &manifest)?;
                validate_manifest_target(&candidate_key, &manifest, ManifestKind::Image, os, name.as_str())?;
                return Ok(match manifest.owner {
                    Some(owner) => LocalImageOwnership::Owned(owner),
                    None => LocalImageOwnership::Unowned,
                });
            }
            None if list_attempt == 0 => continue,
            None => {
                return Err(SyncError::ManifestTurnover {
                    os,
                    name: name.as_str().to_owned(),
                });
            }
        }
    }
    Err(SyncError::ManifestTurnover {
        os,
        name: name.as_str().to_owned(),
    })
}

/// Pulls the latest remote version of `<os>/<name>` from S3 into `<data-dir>/images/<os>/<name>/`,
/// CoW-reflinking from the local newest version (or active base) when sizes match and verifying
/// every downloaded chunk's SHA-256 before atomically publishing under `.lock`.
#[cfg(test)]
pub fn pull_image(
    client: &S3Client,
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    keep_versions: Option<u32>,
) -> Result<PullOutcome, SyncError> {
    pull_image_with_admission(client, data_dir, os, name, keep_versions, |_| Ok(()), None)
}

/// Pulls the latest remote version of `<os>/<name>` with pre-pull write-budget admission and
/// optional shared `in_flight_pull_bytes` reservation across concurrent workers.
///
/// Right after fetching the manifest and choosing the local seed, computes exact peak new local
/// bytes, reserves them in `in_flight_pull_bytes` (RAII), and invokes `ensure_space(needed_bytes)`
/// before allocating disk blocks. Retries once on `ENOSPC` (evicting and re-checking space) before
/// failing closed cleanly.
pub fn pull_image_with_admission(
    client: &S3Client,
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    keep_versions: Option<u32>,
    mut ensure_space: impl FnMut(u64) -> Result<(), SyncError>,
    in_flight_pull_bytes: Option<&AtomicU64>,
) -> Result<PullOutcome, SyncError> {
    let folder = images::image_folder(data_dir, os, name);
    let _ = images::ensure_real_dir_or_missing(&folder)?;
    DirBuilder::new().recursive(true).mode(0o700).create(&folder).map_err(|error| SyncError::Io {
        action: "create image folder",
        path: folder.clone(),
        error,
    })?;

    // Per-image pull lock deduplicates concurrent cold pulls of the same image on one host.
    let pull_lock_path = folder.join(".pull.lock");
    let pull_lock = open_pull_lock(&pull_lock_path)?;
    pull_lock.lock().map_err(|error| SyncError::Io {
        action: "lock",
        path: pull_lock_path,
        error,
    })?;

    let prefix = image_manifest_prefix(client, os, name);
    let (latest_id, manifest_key, manifest_bytes, observed_local_version) = {
        let mut fetched = None;
        for list_attempt in 0..2_u8 {
            let listed = client.list_objects_v2(&prefix)?;
            let Some((candidate_id, candidate_key)) = newest_remote_image_manifest(&listed, &prefix) else {
                return Err(SyncError::RemoteImageNotFound {
                    os,
                    name: name.as_str().to_owned(),
                });
            };

            // Fast path: if newest local version already matches the newest remote UUIDv7, skip download.
            // Also protect a newer local `synced: false` version (saved during an S3 outage) from being
            // clobbered or pruned by an older remote version before background retry uploads it.
            let observed = if let Some(local_ver) = images::latest(data_dir, os, name)? {
                let sidecar = images::state_path(&folder, local_ver.number);
                if let Ok(Some(state)) = images::read_state(&sidecar) {
                    if !state.synced && !state.version_id.is_empty() && state.version_id.as_str() >= candidate_id.as_str() {
                        images::touch_last_used(data_dir, os, name, local_ver.number, unix_now_secs());
                        return Ok(PullOutcome::LocalUnsyncedNewer {
                            local_version_id: state.version_id,
                            local_version: local_ver.number,
                            remote_version_id: candidate_id,
                        });
                    }
                    if state.version_id.as_str() >= candidate_id.as_str() {
                        images::touch_last_used(data_dir, os, name, local_ver.number, unix_now_secs());
                        return Ok(PullOutcome::AlreadyUpToDate {
                            version_id: state.version_id,
                            local_version: local_ver.number,
                        });
                    }
                }
                Some(local_ver.number)
            } else {
                None
            };

            match client.get_object(&candidate_key, MAX_MANIFEST_BYTES)? {
                Some(bytes) => {
                    fetched = Some((candidate_id, candidate_key, bytes, observed));
                    break;
                }
                None if list_attempt == 0 => {
                    // Manifest vanished between `list_objects_v2` and `get_object` (concurrent GC or
                    // rotation): relist once to pick up a newer manifest or confirm true deletion.
                    continue;
                }
                None => {
                    return Err(SyncError::ManifestTurnover {
                        os,
                        name: name.as_str().to_owned(),
                    });
                }
            }
        }
        let Some(pair) = fetched else {
            return Err(SyncError::ManifestTurnover {
                os,
                name: name.as_str().to_owned(),
            });
        };
        pair
    };
    let manifest: RemoteManifest = serde_json::from_slice(&manifest_bytes).map_err(|error| SyncError::InvalidManifest {
        key: manifest_key.clone(),
        reason: error.to_string(),
    })?;
    validate_manifest(&manifest_key, &manifest)?;
    validate_manifest_target(&manifest_key, &manifest, ManifestKind::Image, os, name.as_str())?;

    // Choose best local CoW seed: verified synced latest local version of this image, or verified
    // synced active OS base. Retry once on `ENOSPC` after re-invoking space admission/eviction.
    let tmp_path = folder.join(format!(".pull-{latest_id}.tmp"));
    let mut pulled_opt = None;
    for space_attempt in 0..2_u8 {
        let seed = find_local_pull_seed(data_dir, os, name, manifest.size_bytes, manifest.chunk_size);
        match materialize_manifest_to_temp(client, &manifest, seed.as_ref(), &tmp_path, &mut ensure_space, in_flight_pull_bytes) {
            Ok(stats) => {
                pulled_opt = Some(stats);
                break;
            }
            Err(SyncError::Io { ref error, .. }) if space_attempt == 0 && is_enospc_error(error) => {
                crate::log::err(format_args!(
                    "rask-host: ENOSPC while pulling {os}/{}; syncing freed temp blocks and retrying once after LRU eviction",
                    name.as_str()
                ));
                if let Ok(dir_file) = File::open(&folder)
                    && let Err(sync_err) = rustix::fs::syncfs(&dir_file)
                {
                    crate::log::err(format_args!(
                        "rask-host: warning: syncfs failed on {} after ENOSPC cleanup: {sync_err}",
                        folder.display()
                    ));
                }
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    let Some(pulled) = pulled_opt else {
        return Err(SyncError::Io {
            action: "materialize pulled image",
            path: tmp_path,
            error: io::Error::from_raw_os_error(libc::ENOSPC),
        });
    };
    let records = chunks_to_binary_records(&manifest.chunks, &tmp_path)?;

    let publish_result = images::publish_pulled_if_newer(
        data_dir,
        os,
        name,
        &tmp_path,
        &latest_id,
        observed_local_version,
        manifest.chunk_size,
        &records,
        manifest.owner.as_ref(),
        unix_now_secs(),
        keep_versions,
    );
    match publish_result {
        Ok(PublishPulledOutcome::Published { version }) => Ok(PullOutcome::Pulled(PullReport {
            version_id: latest_id,
            local_version: Some(version),
            chunks_downloaded: pulled.chunks_downloaded,
            chunks_reused: pulled.chunks_reused,
            holes_punched: pulled.holes_punched,
            bytes_downloaded: pulled.bytes_downloaded,
        })),
        Ok(PublishPulledOutcome::AlreadyUpToDate { version_id, local_version }) => {
            let _rm = fs::remove_file(&tmp_path).is_ok();
            Ok(PullOutcome::AlreadyUpToDate { version_id, local_version })
        }
        Ok(PublishPulledOutcome::LocalUnsyncedNewer {
            local_version_id,
            local_version,
        }) => {
            let _rm = fs::remove_file(&tmp_path).is_ok();
            Ok(PullOutcome::LocalUnsyncedNewer {
                local_version_id,
                local_version,
                remote_version_id: latest_id,
            })
        }
        Err(error) => {
            let _rm = fs::remove_file(&tmp_path).is_ok();
            Err(SyncError::Images(error))
        }
    }
}

/// Pulls a remote bare OS base (`<prefix>/bases/<os>/<name>.json`) into `<data-dir>/bases/<os>/<name>.<ext>`,
/// writes `<name>.state.json` + `<name>.chunks`, and activates it as `current` unless `skip_activate` is true.
pub fn pull_base(
    client: &S3Client,
    data_dir: &Path,
    os: GuestOs,
    base_name: &str,
    skip_activate: bool,
) -> Result<(PullReport, bool), SyncError> {
    validate_base_name(base_name)?;
    let manifest_key = base_manifest_key(client, os, base_name);
    let Some(manifest_bytes) = client.get_object(&manifest_key, MAX_MANIFEST_BYTES)? else {
        return Err(SyncError::RemoteBaseNotFound {
            os,
            name: base_name.to_owned(),
        });
    };
    let manifest: RemoteManifest = serde_json::from_slice(&manifest_bytes).map_err(|error| SyncError::InvalidManifest {
        key: manifest_key.clone(),
        reason: error.to_string(),
    })?;
    validate_manifest(&manifest_key, &manifest)?;
    validate_manifest_target(&manifest_key, &manifest, ManifestKind::Base, os, base_name)?;

    let base_dir = data_dir.join("bases").join(os.as_str());
    DirBuilder::new().recursive(true).mode(0o755).create(&base_dir).map_err(|error| SyncError::Io {
        action: "create base folder",
        path: base_dir.clone(),
        error,
    })?;

    // Per-base pull lock serializes concurrent `base pull` invocations for the same base name.
    let base_lock_path = base_dir.join(format!(".pull-{base_name}.lock"));
    let base_lock = open_pull_lock(&base_lock_path)?;
    base_lock.lock().map_err(|error| SyncError::Io {
        action: "lock",
        path: base_lock_path,
        error,
    })?;

    let final_disk = base_dir.join(format!("{base_name}.{}", os.disk_extension()));
    let state_file = images::base_state_path(&base_dir, base_name);
    let chunks_file = images::base_chunks_path(&base_dir, base_name);
    let legacy_meta = base_dir.join(format!("{base_name}.meta.json"));
    let seed = try_verified_pull_seed(&final_disk, &state_file, &chunks_file, manifest.size_bytes, manifest.chunk_size);

    let tmp_path = base_dir.join(format!(".pull-{base_name}.{}.tmp", std::process::id()));
    let pulled = materialize_manifest_to_temp(client, &manifest, seed.as_ref(), &tmp_path, &mut |_| Ok(()), None)?;

    // Unlink any stale sidecars BEFORE renaming the new base disk into place so a crash mid-update
    // can never leave old chunk hashes paired with the new disk.
    for old_sidecar in [&state_file, &chunks_file, &legacy_meta] {
        if let Err(error) = fs::remove_file(old_sidecar)
            && error.kind() != io::ErrorKind::NotFound
        {
            crate::log::err(format_args!(
                "rask-host: warning: cannot remove stale base sidecar {}: {error}",
                old_sidecar.display()
            ));
        }
    }

    if let Err(error) = fs::rename(&tmp_path, &final_disk) {
        let _rm = fs::remove_file(&tmp_path).is_ok();
        return Err(SyncError::Io {
            action: "publish pulled base disk",
            path: final_disk,
            error,
        });
    }
    if let Ok(dir_file) = File::open(&base_dir)
        && let Err(error) = dir_file.sync_all()
    {
        return Err(SyncError::Io {
            action: "sync base directory",
            path: base_dir,
            error,
        });
    }

    let published_id = disk_identity(&final_disk)?;
    let records = chunks_to_binary_records(&manifest.chunks, &final_disk)?;
    images::write_chunks_atomic(&chunks_file, manifest.chunk_size, published_id, &records)?;
    let state = ImageState {
        format_version: MANIFEST_FORMAT_VERSION,
        version_id: base_name.to_owned(),
        synced: true,
        claim_unowned: false,
        last_used: unix_now_secs(),
        chunk_size: manifest.chunk_size,
        disk: published_id,
    };
    images::write_state_atomic(&state_file, &state)?;

    let activated = if !skip_activate {
        let _disk = base_build::activate(data_dir, os, base_name)?;
        true
    } else {
        false
    };

    Ok((
        PullReport {
            version_id: base_name.to_owned(),
            local_version: None,
            chunks_downloaded: pulled.chunks_downloaded,
            chunks_reused: pulled.chunks_reused,
            holes_punched: pulled.holes_punched,
            bytes_downloaded: pulled.bytes_downloaded,
        },
        activated,
    ))
}

struct PullSeed {
    disk: PathBuf,
    state: ImageState,
    chunks: ChunksIndex,
}

fn try_verified_pull_seed(
    disk_path: &Path,
    state_path: &Path,
    chunks_path: &Path,
    expected_size: u64,
    expected_chunk_size: u64,
) -> Option<PullSeed> {
    let file = open_regular_nofollow(disk_path).ok()?;
    let meta = file.metadata().ok()?;
    if meta.len() != expected_size {
        return None;
    }
    let disk_id = disk_identity_from_meta(&meta);
    let state = images::read_state(state_path).ok()??;
    if !state.synced || state.disk != disk_id || state.chunk_size != expected_chunk_size {
        return None;
    }
    let chunks = images::read_chunks_verified_file(&file, disk_path, chunks_path).ok()??;
    if chunks.chunk_size != expected_chunk_size {
        return None;
    }
    Some(PullSeed {
        disk: disk_path.to_owned(),
        state,
        chunks,
    })
}

fn find_local_pull_seed(
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    expected_size: u64,
    expected_chunk_size: u64,
) -> Option<PullSeed> {
    if let Ok(Some(ver)) = images::latest(data_dir, os, name) {
        let folder = images::image_folder(data_dir, os, name);
        if let Some(seed) = try_verified_pull_seed(
            &ver.disk,
            &images::state_path(&folder, ver.number),
            &images::chunks_path(&folder, ver.number),
            expected_size,
            expected_chunk_size,
        ) {
            return Some(seed);
        }
    }
    if let Ok(base) = setup::find_base(data_dir, os) {
        let base_dir = data_dir.join("bases").join(os.as_str());
        if let Some(seed) = try_verified_pull_seed(
            &base.disk,
            &images::base_state_path(&base_dir, &base.name),
            &images::base_chunks_path(&base_dir, &base.name),
            expected_size,
            expected_chunk_size,
        ) {
            return Some(seed);
        }
    }
    None
}

struct MaterializeStats {
    chunks_downloaded: usize,
    chunks_reused: usize,
    holes_punched: usize,
    bytes_downloaded: u64,
}

/// Removes the temp staging file automatically if materialization fails partway through.
struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _rm = fs::remove_file(&self.path).is_ok();
        }
    }
}

fn materialize_manifest_to_temp(
    client: &S3Client,
    manifest: &RemoteManifest,
    seed: Option<&PullSeed>,
    tmp_path: &Path,
    ensure_space: &mut impl FnMut(u64) -> Result<(), SyncError>,
    in_flight_pull_bytes: Option<&AtomicU64>,
) -> Result<MaterializeStats, SyncError> {
    if let Err(error) = fs::remove_file(tmp_path)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(SyncError::Io {
            action: "remove stale temp pull file",
            path: tmp_path.to_owned(),
            error,
        });
    }
    let mut guard = TempFileGuard {
        path: tmp_path.to_owned(),
        armed: true,
    };

    let mut dest_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(tmp_path)
        .map_err(|error| SyncError::Io {
            action: "create temp pull file",
            path: tmp_path.to_owned(),
            error,
        })?;

    // Check if verified seed can be btrfs `FICLONE`d (0 new blocks) or needs a non-reflink copy
    // (deferred until after `ensure_space` admission!).
    let mut seed_known_hashes: Option<HashMap<u64, [u8; 32]>> = None;
    let mut seeded_from_disk = false;
    let mut pending_seed_copy: Option<File> = None;
    let mut extra_copy_bytes: u64 = 0;
    if let Some(seed_info) = seed
        && let Ok(src) = open_regular_nofollow(&seed_info.disk)
        && let Ok(src_meta) = src.metadata()
        && src_meta.len() == manifest.size_bytes
    {
        let src_id = disk_identity_from_meta(&src_meta);
        let trusted_sidecar = seed_info.state.synced
            && seed_info.state.disk == src_id
            && seed_info.state.chunk_size == manifest.chunk_size
            && seed_info.chunks.disk == src_id
            && seed_info.chunks.chunk_size == manifest.chunk_size;
        if trusted_sidecar {
            match ioctl_ficlone(&dest_file, &src) {
                Ok(()) => {
                    seeded_from_disk = true;
                }
                Err(Errno::OPNOTSUPP | Errno::XDEV | Errno::INVAL) => {
                    seeded_from_disk = true;
                    extra_copy_bytes = manifest.size_bytes;
                    pending_seed_copy = Some(src);
                }
                Err(_) => {}
            }
            if seeded_from_disk {
                let mut map = HashMap::with_capacity(seed_info.chunks.records.len());
                for rec in &seed_info.chunks.records {
                    map.insert(rec.index, rec.sha256);
                }
                seed_known_hashes = Some(map);
            }
        }
    }

    // Build chunk work lists grouped by `(sha256_bytes, expected_len)` and compute exact peak new
    // local bytes before allocating blocks.
    let mut target_map: HashMap<u64, [u8; 32]> = HashMap::with_capacity(manifest.chunks.len());
    for c in &manifest.chunks {
        let Some(raw_sha) = sha256_hex_to_bytes(&c.sha256) else {
            return Err(SyncError::InvalidManifest {
                key: tmp_path.display().to_string(),
                reason: format!("chunk {} has invalid sha256 '{}'", c.index, c.sha256),
            });
        };
        target_map.insert(c.index, raw_sha);
    }

    let total_chunks = manifest.size_bytes.div_ceil(manifest.chunk_size);
    let mut grouped_downloads: BTreeMap<([u8; 32], usize), Vec<u64>> = BTreeMap::new();
    let mut holes_to_punch: Vec<u64> = Vec::new();
    let mut chunks_reused: usize = 0;
    let mut download_uncompressed_bytes: u64 = 0;

    let mut enqueue_download = |idx: u64, sha: [u8; 32]| {
        let offset = idx.saturating_mul(manifest.chunk_size);
        let expected_u64 = manifest.size_bytes.saturating_sub(offset).min(manifest.chunk_size);
        let expected_len = usize::try_from(expected_u64).unwrap_or(0);
        download_uncompressed_bytes = download_uncompressed_bytes.saturating_add(expected_u64);
        grouped_downloads.entry((sha, expected_len)).or_default().push(offset);
    };

    for idx in 0..total_chunks {
        let target_hash = target_map.get(&idx).copied();
        if !seeded_from_disk {
            if let Some(h) = target_hash {
                enqueue_download(idx, h);
            }
            continue;
        }
        match &seed_known_hashes {
            Some(seed_map) => {
                let seed_hash = seed_map.get(&idx).copied();
                if seed_hash == target_hash {
                    if target_hash.is_some() {
                        chunks_reused = chunks_reused.saturating_add(1);
                    }
                } else if let Some(h) = target_hash {
                    enqueue_download(idx, h);
                } else {
                    holes_to_punch.push(idx);
                }
            }
            None => {
                if let Some(h) = target_hash {
                    enqueue_download(idx, h);
                } else {
                    holes_to_punch.push(idx);
                }
            }
        }
    }

    // Reserve exact peak new bytes across concurrent workers and verify/evict local space BEFORE
    // copying seed bytes or writing downloaded chunks!
    let peak_new_bytes = download_uncompressed_bytes.saturating_add(extra_copy_bytes);
    let reservation = in_flight_pull_bytes.map(|counter| PullByteReservation::reserve(counter, peak_new_bytes));
    ensure_space(peak_new_bytes)?;

    if let Some(mut src) = pending_seed_copy {
        match io::copy(&mut src, &mut dest_file) {
            Ok(copied) if copied == manifest.size_bytes => {
                if let Some(ref res) = reservation {
                    res.release_written(copied);
                }
            }
            Ok(_) => {
                return Err(SyncError::Io {
                    action: "copy local seed disk to",
                    path: tmp_path.to_owned(),
                    error: io::Error::new(io::ErrorKind::UnexpectedEof, "short copy from local seed disk"),
                });
            }
            Err(error) => {
                return Err(SyncError::Io {
                    action: "copy local seed disk to",
                    path: tmp_path.to_owned(),
                    error,
                });
            }
        }
    }

    // Always set exact target size (guarantees EOF even if trailing chunks are holes).
    dest_file.set_len(manifest.size_bytes).map_err(|error| SyncError::Io {
        action: "size temp sparse disk",
        path: tmp_path.to_owned(),
        error,
    })?;

    // Punch holes for newly zeroed chunks.
    let mut holes_punched: usize = 0;
    let zero_buf_size = usize::try_from(manifest.chunk_size).unwrap_or(4 * 1024 * 1024);
    let mut lazy_zero_buf: Option<Vec<u8>> = None;
    for idx in holes_to_punch {
        let offset = idx.saturating_mul(manifest.chunk_size);
        let len = manifest.size_bytes.saturating_sub(offset).min(manifest.chunk_size);
        match fallocate(&dest_file, FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE, offset, len) {
            Ok(()) => holes_punched = holes_punched.saturating_add(1),
            Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL) => {
                let zeros = lazy_zero_buf.get_or_insert_with(|| vec![0_u8; zero_buf_size]);
                let len_usize = usize::try_from(len).unwrap_or(0);
                if let Some(slice) = zeros.get(..len_usize) {
                    dest_file.write_all_at(slice, offset).map_err(|error| SyncError::Io {
                        action: "zero chunk in",
                        path: tmp_path.to_owned(),
                        error,
                    })?;
                    holes_punched = holes_punched.saturating_add(1);
                }
            }
            Err(errno) => {
                return Err(SyncError::Io {
                    action: "punch hole in",
                    path: tmp_path.to_owned(),
                    error: errno.into(),
                });
            }
        }
    }

    // Download, zstd-decompress (with reusable worker Decompressor + 4 MiB output buffer),
    // SHA-256 verify, and `pwrite` each unique chunk to all its target offsets in parallel.
    struct DownloadGroup {
        sha256: [u8; 32],
        expected_len: usize,
        offsets: Vec<u64>,
    }
    let download_groups: Vec<DownloadGroup> = grouped_downloads
        .into_iter()
        .map(|((sha256, expected_len), offsets)| DownloadGroup {
            sha256,
            expected_len,
            offsets,
        })
        .collect();

    let chunks_downloaded = AtomicUsize::new(0);
    let bytes_downloaded = AtomicU64::new(0);

    if !download_groups.is_empty() {
        let chunk_cap = usize::try_from(manifest.chunk_size).unwrap_or(4 * 1024 * 1024);
        let dest_ref = &dest_file;
        let reservation_ref = reservation.as_ref();
        let dl_count = &chunks_downloaded;
        let bytes_ref = &bytes_downloaded;

        run_s3_workers(
            client,
            &download_groups,
            "rask-s3-pull",
            "spawn S3 pull worker thread",
            tmp_path,
            || {
                let decompressor = zstd::bulk::Decompressor::new().map_err(|error| SyncError::Zstd {
                    op: "init decompressor",
                    chunk_index: 0,
                    error,
                })?;
                Ok((decompressor, Vec::with_capacity(chunk_cap)))
            },
            |worker_client, (decompressor, raw_buf), group| {
                let expected_hex = bytes_to_sha256_hex(&group.sha256);
                let key = chunk_key(worker_client, &expected_hex);
                let Some(compressed) = worker_client.get_object(&key, MAX_COMPRESSED_CHUNK_BYTES)? else {
                    return Err(SyncError::CorruptChunk {
                        key,
                        reason: String::from("referenced chunk is missing (HTTP 404)"),
                    });
                };
                raw_buf.clear();
                if raw_buf.capacity() < group.expected_len {
                    raw_buf.reserve(group.expected_len);
                }
                decompressor.decompress_to_buffer(&compressed, raw_buf).map_err(|error| SyncError::CorruptChunk {
                    key: key.clone(),
                    reason: format!("zstd decompression failed: {error}"),
                })?;
                if raw_buf.len() != group.expected_len {
                    return Err(SyncError::CorruptChunk {
                        key,
                        reason: format!("decompressed length {} != expected {}", raw_buf.len(), group.expected_len),
                    });
                }
                let actual_sha = sha256_raw(raw_buf);
                if actual_sha != group.sha256 {
                    return Err(SyncError::CorruptChunk {
                        key,
                        reason: format!("SHA-256 mismatch (expected {expected_hex}, got {})", bytes_to_sha256_hex(&actual_sha)),
                    });
                }
                for &offset in &group.offsets {
                    dest_ref.write_all_at(raw_buf, offset).map_err(|error| SyncError::Io {
                        action: "write chunk to",
                        path: tmp_path.to_owned(),
                        error,
                    })?;
                    if let Some(res) = reservation_ref {
                        res.release_written(u64::try_from(raw_buf.len()).unwrap_or(0));
                    }
                }
                dl_count.fetch_add(1, Ordering::Relaxed);
                bytes_ref.fetch_add(u64::try_from(compressed.len()).unwrap_or(0), Ordering::Relaxed);
                Ok(())
            },
        )?;
    }

    dest_file.sync_all().map_err(|error| SyncError::Io {
        action: "fsync temp pull file",
        path: tmp_path.to_owned(),
        error,
    })?;
    drop(dest_file);
    guard.armed = false;

    Ok(MaterializeStats {
        chunks_downloaded: chunks_downloaded.load(Ordering::Relaxed),
        chunks_reused,
        holes_punched,
        bytes_downloaded: bytes_downloaded.load(Ordering::Relaxed),
    })
}

/// Lists remote bases and images in S3 without needing a local `data_dir`, KVM, or root.
pub fn list_remote_inventory(client: &S3Client, filter_os: Option<GuestOs>) -> Result<RemoteInventory, SyncError> {
    let bases_prefix = client.full_key("bases/");
    let manifests_prefix = client.full_key("manifests/");

    let base_objs = client.list_objects_v2(&bases_prefix)?;
    let mut bases = Vec::new();
    for obj in base_objs {
        let Some(rel) = obj.key.strip_prefix(&bases_prefix) else {
            continue;
        };
        let Some((os_str, rest)) = rel.split_once('/') else {
            continue;
        };
        let Some(os) = GuestOs::parse(os_str) else {
            continue;
        };
        if filter_os.is_some_and(|want| want != os) {
            continue;
        }
        let Some(name) = rest.strip_suffix(".json") else {
            continue;
        };
        if name.is_empty() || name.contains('/') {
            continue;
        }
        bases.push(RemoteBaseEntry {
            os,
            name: name.to_owned(),
            last_modified: obj.last_modified,
        });
    }
    bases.sort_unstable_by(|a, b| (a.os.as_str(), &a.name).cmp(&(b.os.as_str(), &b.name)));

    let manifest_objs = client.list_objects_v2(&manifests_prefix)?;
    let mut grouped: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    for obj in manifest_objs {
        let Some((os, name, ver_id)) = parse_manifest_rel_key(&obj.key, &manifests_prefix) else {
            continue;
        };
        if filter_os.is_some_and(|want| want != os) {
            continue;
        }
        grouped
            .entry((os.as_str().to_owned(), name))
            .or_default()
            .push((ver_id, obj.last_modified));
    }

    let mut images = Vec::new();
    for ((os_str, name), mut versions) in grouped {
        let Some(os) = GuestOs::parse(&os_str) else {
            continue;
        };
        versions.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let Some((latest_id, latest_lm)) = versions.last().cloned() else {
            continue;
        };
        images.push(RemoteImageEntry {
            os,
            name,
            latest_version_id: latest_id,
            version_count: versions.len(),
            latest_last_modified: latest_lm,
        });
    }

    Ok(RemoteInventory {
        bucket: client.config().bucket.clone(),
        prefix: client.config().prefix.clone(),
        bases,
        images,
    })
}

/// Formats a [`RemoteInventory`] for `rask-host images list --remote`.
pub fn format_remote_inventory(inv: &RemoteInventory) -> String {
    let mut out = String::from("REMOTE BASES\n");
    if inv.bases.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let width = inv
            .bases
            .iter()
            .map(|b| b.os.as_str().len().saturating_add(1).saturating_add(b.name.len()))
            .max()
            .unwrap_or(0);
        for base in &inv.bases {
            let full = format!("{}/{}", base.os, base.name);
            let ts = format_remote_ts(&base.last_modified);
            out.push_str(&format!("  {full:<width$}  {ts}\n"));
        }
    }

    out.push_str("\nREMOTE IMAGES\n");
    if inv.images.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let width = inv
            .images
            .iter()
            .map(|i| i.os.as_str().len().saturating_add(1).saturating_add(i.name.len()))
            .max()
            .unwrap_or(0);
        for img in &inv.images {
            let full = format!("{}/{}", img.os, img.name);
            let ts = format_remote_ts(&img.latest_last_modified);
            out.push_str(&format!(
                "  {full:<width$}  latest:{}  versions:{}  {ts}\n",
                img.latest_version_id, img.version_count
            ));
        }
    }

    let loc = if inv.prefix.is_empty() {
        format!("s3://{}", inv.bucket)
    } else {
        format!("s3://{}/{}", inv.bucket, inv.prefix)
    };
    out.push_str(&format!("\nRemote store: {loc}\n"));
    out
}

fn format_remote_ts(raw: &str) -> String {
    match parse_iso8601_utc_secs(raw) {
        Some(secs) => format_utc_timestamp(secs),
        None => raw.to_owned(),
    }
}

/// Deletes one remote image manifest (`version_id = Some(uuidv7)`) or all remote manifests for
/// `<os>/<name>` (`version_id = None`). Orphaned chunks are reclaimed after 24 h by `images gc`.
pub fn delete_remote_image(client: &S3Client, os: GuestOs, name: &ImageName, version_id: Option<&str>) -> Result<RemoteDeleteReport, SyncError> {
    match version_id {
        Some(vid) => {
            let key = image_manifest_key(client, os, name, vid);
            if !client.head_object(&key)? {
                return Err(SyncError::RemoteVersionNotFound {
                    os,
                    name: name.as_str().to_owned(),
                    version_id: vid.to_owned(),
                });
            }
            client.delete_object(&key)?;
            Ok(RemoteDeleteReport {
                os,
                name: name.as_str().to_owned(),
                deleted_version_ids: vec![vid.to_owned()],
            })
        }
        None => {
            let prefix = image_manifest_prefix(client, os, name);
            let objs = client.list_objects_v2(&prefix)?;
            let mut deleted = Vec::new();
            for obj in objs {
                if let Some((_, _, vid)) = parse_manifest_rel_key(&obj.key, &client.full_key("manifests/")) {
                    client.delete_object(&obj.key)?;
                    deleted.push(vid);
                }
            }
            if deleted.is_empty() {
                return Err(SyncError::RemoteImageNotFound {
                    os,
                    name: name.as_str().to_owned(),
                });
            }
            deleted.sort_unstable();
            Ok(RemoteDeleteReport {
                os,
                name: name.as_str().to_owned(),
                deleted_version_ids: deleted,
            })
        }
    }
}

/// Coordinated 24 h garbage collector (`rask-host images gc`), runnable standalone with no local
/// `data_dir`, KVM, or root.
///
/// Uses S3 `locks/` coordination (`locks/gc-<uuid>.json` vs `locks/push-<uuid>.json`), skips
/// lock creation on `--dry-run`, fails closed on active push/GC locks, listing errors, truncation,
/// or malformed manifests, inspects manifests and deletes objects in parallel, and enforces the
/// 24 h grace window on newly uploaded chunks while cleaning up stale expired locks.
pub fn gc_remote(client: &S3Client, keep_versions: Option<u32>, dry_run: bool, now_unix_secs: u64) -> Result<GcReport, SyncError> {
    gc_remote_with_settle(client, keep_versions, dry_run, now_unix_secs, Duration::from_secs(GC_LOCK_SETTLE_SECS))
}

fn gc_remote_with_settle(
    client: &S3Client,
    keep_versions: Option<u32>,
    dry_run: bool,
    now_unix_secs: u64,
    settle: Duration,
) -> Result<GcReport, SyncError> {
    // On real runs, acquire exclusive GC lock and wait `settle` before listing push locks.
    // On `--dry-run`, skip creating any lock object in S3.
    let (gc_lock, stale_lock_keys) = if dry_run {
        (None, Vec::new())
    } else {
        let (guard, stale) = acquire_gc_lock(client, now_unix_secs, settle)?;
        (Some(guard), stale)
    };

    let manifests_prefix = client.full_key("manifests/");
    let bases_prefix = client.full_key("bases/");
    let chunks_prefix = client.full_key("chunks/");

    // 1. List all image manifests, base manifests, and chunks BEFORE mutating anything
    //    (fail closed on any listing/truncation error).
    let manifest_objs = client.list_objects_v2(&manifests_prefix)?;
    let base_objs = client.list_objects_v2(&bases_prefix)?;
    let chunk_objs = client.list_objects_v2(&chunks_prefix)?;

    // 2. Partition image manifests into retained (`active_manifest_keys`) and excess older versions
    //    to prune (`manifests_to_delete`, keeping newest `keep_versions` UUIDv7s per image).
    //    Skip non-`.json` keys (e.g. S3 folder markers `size == 0 && key.ends_with('/')`).
    let mut active_manifest_keys: Vec<String> = Vec::new();
    let mut by_image: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    for obj in manifest_objs {
        if (obj.size == 0 && obj.key.ends_with('/')) || !obj.key.ends_with(".json") {
            continue;
        }
        if let Some((os, name, ver_id)) = parse_manifest_rel_key(&obj.key, &manifests_prefix) {
            by_image
                .entry((os.as_str().to_owned(), name))
                .or_default()
                .push((ver_id, obj.key));
        } else {
            // Preserve unexpected `.json` files under `manifests/` by inspecting them fail-closed.
            active_manifest_keys.push(obj.key);
        }
    }

    let mut manifests_to_delete: Vec<String> = Vec::new();
    for mut versions in by_image.into_values() {
        versions.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        if let Some(keep) = keep_versions {
            let keep_usize = usize::try_from(keep.max(1)).unwrap_or(1);
            if versions.len() > keep_usize {
                let prune_count = versions.len().saturating_sub(keep_usize);
                for (_, key) in versions.drain(..prune_count) {
                    manifests_to_delete.push(key);
                }
            }
        }
        for (_, key) in versions {
            active_manifest_keys.push(key);
        }
    }

    // 3. Read and validate EVERY active image manifest, EVERY pruned manifest (two-phase safety),
    //    and EVERY base manifest in parallel BEFORE deleting anything, keying `live_chunks` by
    //    compact `[u8; 32]` digests.
    #[derive(Clone, Copy)]
    enum InspectKind {
        ActiveImage,
        PrunedImage,
        Base,
    }
    let mut inspect_work: Vec<(String, InspectKind)> = Vec::new();
    for key in &active_manifest_keys {
        inspect_work.push((key.clone(), InspectKind::ActiveImage));
    }
    for key in &manifests_to_delete {
        inspect_work.push((key.clone(), InspectKind::PrunedImage));
    }
    for obj in &base_objs {
        if (obj.size == 0 && obj.key.ends_with('/')) || !obj.key.ends_with(".json") {
            continue;
        }
        inspect_work.push((obj.key.clone(), InspectKind::Base));
    }

    let live_chunks: Mutex<HashSet<[u8; 32]>> = Mutex::new(HashSet::new());
    let manifests_inspected = AtomicUsize::new(0);
    let bases_inspected = AtomicUsize::new(0);

    if !inspect_work.is_empty() {
        let live_ref = &live_chunks;
        let img_insp = &manifests_inspected;
        let base_insp = &bases_inspected;

        run_s3_workers(
            client,
            &inspect_work,
            "rask-s3-gc-get",
            "spawn S3 GC inspect worker thread",
            Path::new("s3-gc"),
            || Ok(Vec::<[u8; 32]>::new()),
            |worker_client, local_hashes, (key, kind)| {
                let Some(bytes) = worker_client.get_object(key, MAX_MANIFEST_BYTES)? else {
                    return Err(SyncError::InvalidManifest {
                        key: key.clone(),
                        reason: String::from("listed manifest disappeared during GC; aborting fail-closed"),
                    });
                };
                let manifest: RemoteManifest = serde_json::from_slice(&bytes).map_err(|error| SyncError::InvalidManifest {
                    key: key.clone(),
                    reason: error.to_string(),
                })?;
                validate_manifest(key, &manifest)?;
                local_hashes.clear();
                local_hashes.reserve(manifest.chunks.len());
                for c in &manifest.chunks {
                    let Some(raw) = sha256_hex_to_bytes(&c.sha256) else {
                        return Err(SyncError::InvalidManifest {
                            key: key.clone(),
                            reason: format!("invalid sha256 '{}' in chunk {}", c.sha256, c.index),
                        });
                    };
                    local_hashes.push(raw);
                }
                {
                    let mut guard = lock_unpoison(live_ref);
                    for raw in local_hashes.iter() {
                        guard.insert(*raw);
                    }
                }
                match kind {
                    InspectKind::ActiveImage => {
                        img_insp.fetch_add(1, Ordering::Relaxed);
                    }
                    InspectKind::PrunedImage => {}
                    InspectKind::Base => {
                        base_insp.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok(())
            },
        )?;
    }

    let live_chunks = match live_chunks.into_inner() {
        Ok(set) => set,
        Err(p) => p.into_inner(),
    };

    // 4. Select expired unreferenced chunks (strictly older than 24 h).
    let mut candidates: Vec<(String, u64)> = Vec::new();
    let mut chunks_protected_by_grace: usize = 0;

    for obj in chunk_objs {
        let Some(sha_hex) = parse_chunk_sha256(&obj.key, &chunks_prefix) else {
            continue;
        };
        let Some(sha_raw) = sha256_hex_to_bytes(sha_hex) else {
            continue;
        };
        if live_chunks.contains(&sha_raw) {
            continue;
        }
        let Some(lm_secs) = parse_iso8601_utc_secs(&obj.last_modified) else {
            // Fail closed on unparseable timestamp.
            chunks_protected_by_grace = chunks_protected_by_grace.saturating_add(1);
            continue;
        };
        if now_unix_secs.saturating_sub(lm_secs) <= GC_GRACE_SECS {
            chunks_protected_by_grace = chunks_protected_by_grace.saturating_add(1);
            continue;
        }
        candidates.push((obj.key, obj.size));
    }

    // 5. Only after all listings and manifest validations succeeded, prune old manifests, delete
    //    expired unreferenced chunks, and clean up stale expired lock files (`> 24 h`) in parallel.
    let manifests_pruned = manifests_to_delete.len();
    let bytes_reclaimed: u64 = candidates.iter().map(|(_, sz)| *sz).fold(0_u64, u64::saturating_add);
    let chunks_deleted = candidates.len();

    if !dry_run {
        let Some(ref lock_guard) = gc_lock else {
            return Err(SyncError::VersionId(String::from("missing GC lock before deletion")));
        };
        lock_guard.ensure_lease_valid(MAX_PUSH_LEASE_SECS)?;
        let mut keys_to_delete: Vec<String> = Vec::with_capacity(
            manifests_to_delete
                .len()
                .saturating_add(candidates.len())
                .saturating_add(stale_lock_keys.len()),
        );
        keys_to_delete.extend(manifests_to_delete);
        keys_to_delete.extend(candidates.into_iter().map(|(k, _)| k));
        keys_to_delete.extend(stale_lock_keys);
        delete_keys_parallel(client, lock_guard, &keys_to_delete)?;
    }

    Ok(GcReport {
        dry_run,
        manifests_inspected: manifests_inspected.load(Ordering::Relaxed),
        bases_inspected: bases_inspected.load(Ordering::Relaxed),
        manifests_pruned,
        live_chunks: live_chunks.len(),
        chunks_deleted,
        chunks_protected_by_grace,
        bytes_reclaimed,
    })
}

fn delete_keys_parallel(client: &S3Client, gc_lock: &S3LockGuard<'_>, keys: &[String]) -> Result<(), SyncError> {
    run_s3_workers(
        client,
        keys,
        "rask-s3-gc-del",
        "spawn S3 GC delete worker thread",
        Path::new("s3-gc"),
        || Ok(()),
        |worker_client, (), key| {
            gc_lock.ensure_lease_valid(MAX_PUSH_LEASE_SECS)?;
            worker_client.delete_object(key)?;
            Ok(())
        },
    )
}

/// Formats a human-readable summary of a [`GcReport`].
pub fn format_gc_report(report: &GcReport) -> String {
    let mode = if report.dry_run { "GC dry-run" } else { "GC complete" };
    let verb = if report.dry_run { "would delete" } else { "deleted" };
    format!(
        "{mode}: inspected {} image manifest(s) and {} base manifest(s); pruned {} old manifest(s); {} live chunk(s); {verb} {} expired unreferenced chunk(s) ({}); {} chunk(s) protected by 24h grace window.",
        report.manifests_inspected,
        report.bases_inspected,
        report.manifests_pruned,
        report.live_chunks,
        report.chunks_deleted,
        format_bytes(report.bytes_reclaimed),
        report.chunks_protected_by_grace
    )
}

fn parse_manifest_rel_key(full_key: &str, manifests_prefix: &str) -> Option<(GuestOs, String, String)> {
    let rel = full_key.strip_prefix(manifests_prefix)?;
    let mut parts = rel.split('/');
    let os_str = parts.next()?;
    let name = parts.next()?;
    let file = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let os = GuestOs::parse(os_str)?;
    let _valid_name = ImageName::new(name).ok()?;
    let ver_id = file.strip_suffix(".json")?;
    if ver_id.is_empty() {
        return None;
    }
    Some((os, name.to_owned(), ver_id.to_owned()))
}

fn parse_chunk_sha256<'a>(full_key: &'a str, chunks_prefix: &str) -> Option<&'a str> {
    let rel = full_key.strip_prefix(chunks_prefix)?;
    let (shard, file) = rel.split_once('/')?;
    if shard.len() != 2 || file.contains('/') {
        return None;
    }
    let sha = file.strip_suffix(".zst")?;
    if is_sha256_hex(sha) && sha.starts_with(shard) { Some(sha) } else { None }
}

fn newest_remote_image_manifest(objs: &[crate::s3_client::S3ObjectInfo], prefix: &str) -> Option<(String, String)> {
    let mut best: Option<(String, String)> = None;
    for obj in objs {
        let Some(file) = obj.key.strip_prefix(prefix) else {
            continue;
        };
        if file.contains('/') {
            continue;
        }
        let Some(ver_id) = file.strip_suffix(".json") else {
            continue;
        };
        if ver_id.is_empty() {
            continue;
        }
        match &best {
            Some((cur_id, _)) if cur_id.as_str() >= ver_id => {}
            Some(_) | None => best = Some((ver_id.to_owned(), obj.key.clone())),
        }
    }
    best
}

fn open_pull_lock(path: &Path) -> Result<File, SyncError> {
    let fd = rustix::fs::open(path, OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::from_raw_mode(0o600)).map_err(|errno| {
        SyncError::Io {
            action: "open pull lock",
            path: path.to_owned(),
            error: errno.into(),
        }
    })?;
    Ok(File::from(fd))
}

fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    const MAX_READ_STEPS: usize = 1024;
    for _ in 0..MAX_READ_STEPS {
        if buf.is_empty() {
            return Ok(());
        }
        let n = match file.read_at(buf, offset) {
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF reading disk chunk"));
        }
        let Some(rest) = buf.get_mut(n..) else {
            return Ok(());
        };
        buf = rest;
        offset = offset.saturating_add(u64::try_from(n).unwrap_or(0));
    }
    Err(io::Error::other("exceeded read_exact_at step bound"))
}

fn is_all_zero(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    for word in chunks {
        if *word != [0_u8; 8] {
            return false;
        }
    }
    rem.iter().all(|&b| b == 0)
}

fn read_chunk_slice<'a>(
    file: &File,
    disk_path: &Path,
    index: u64,
    size_bytes: u64,
    read_buf: &'a mut [u8],
    action: &'static str,
) -> Result<&'a [u8], SyncError> {
    let offset = index.saturating_mul(CHUNK_SIZE_BYTES);
    let len = usize::try_from(size_bytes.saturating_sub(offset).min(CHUNK_SIZE_BYTES)).unwrap_or(0);
    let Some(slice) = read_buf.get_mut(..len) else {
        return Ok(&[]);
    };
    read_exact_at(file, slice, offset).map_err(|error| SyncError::Io {
        action,
        path: disk_path.to_owned(),
        error,
    })?;
    Ok(slice)
}

#[allow(clippy::too_many_arguments)]
fn compress_and_upload_chunk(
    client: &S3Client,
    key: &str,
    index: u64,
    slice: &[u8],
    comp_buf: &mut Vec<u8>,
    compressor: &mut zstd::bulk::Compressor<'_>,
    up_count: &AtomicUsize,
    bytes_ref: &AtomicU64,
) -> Result<(), SyncError> {
    comp_buf.clear();
    compressor.compress_to_buffer(slice, comp_buf).map_err(|error| SyncError::Zstd {
        op: "compress",
        chunk_index: index,
        error,
    })?;
    client.put_object(key, comp_buf, "application/zstd")?;
    up_count.fetch_add(1, Ordering::Relaxed);
    bytes_ref.fetch_add(u64::try_from(comp_buf.len()).unwrap_or(0), Ordering::Relaxed);
    Ok(())
}

/// Runs a bounded scoped pool of S3 worker threads over `items`, aborting early on the first error.
fn run_s3_workers<T: Sync, S>(
    client: &S3Client,
    items: &[T],
    thread_prefix: &str,
    spawn_action: &'static str,
    err_path: &Path,
    init: impl Fn() -> Result<S, SyncError> + Sync,
    step: impl Fn(&S3Client, &mut S, &T) -> Result<(), SyncError> + Sync,
) -> Result<(), SyncError> {
    if items.is_empty() {
        return Ok(());
    }
    let worker_count = usize::try_from(client.config().concurrency.max(1))
        .unwrap_or(1)
        .min(items.len());
    let next_idx = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let first_error: Mutex<Option<SyncError>> = Mutex::new(None);
    let init_ref = &init;
    let step_ref = &step;

    thread::scope(|scope| {
        for worker_id in 0..worker_count {
            let worker_client = client.clone();
            let next_ref = &next_idx;
            let abort_ref = &abort;
            let err_slot = &first_error;
            let spawned = thread::Builder::new()
                .name(format!("{thread_prefix}-{worker_id}"))
                .spawn_scoped(scope, move || {
                    let mut state = match init_ref() {
                        Ok(s) => s,
                        Err(error) => {
                            record_first_error(err_slot, abort_ref, error);
                            return;
                        }
                    };
                    loop {
                        if abort_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        let pos = next_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(pos) else {
                            break;
                        };
                        if let Err(error) = step_ref(&worker_client, &mut state, item) {
                            record_first_error(err_slot, abort_ref, error);
                            break;
                        }
                    }
                });
            if let Err(error) = spawned {
                record_first_error(
                    err_slot,
                    abort_ref,
                    SyncError::Io {
                        action: spawn_action,
                        path: err_path.to_owned(),
                        error,
                    },
                );
                break;
            }
        }
    });

    if let Some(err) = lock_unpoison(&first_error).take() {
        return Err(err);
    }
    Ok(())
}

fn record_first_error(slot: &Mutex<Option<SyncError>>, abort: &AtomicBool, err: SyncError) {
    abort.store(true, Ordering::Relaxed);
    let mut guard = lock_unpoison(slot);
    if guard.is_none() {
        *guard = Some(err);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s3_client::mock_s3::{MockS3Server, StoredObject};

    fn temp_dir(name: &str) -> Result<crate::util::test_support::TestDir, String> {
        crate::util::test_support::TestDir::new(&format!("s3-sync-{name}"))
    }

    // Pure `FIEMAP` chunk classifier distinguishes unchanged shared extents, modified extents,
    // holes, `UNWRITTEN` extents, and untrusted flags (`ENCODED`, `DATA_INLINE`, `DELALLOC`,
    // `UNKNOWN`, `MERGED`).
    #[test]
    fn fiemap_chunk_classifier_handles_shared_dirty_unwritten_and_untrusted_flags() {
        let c = CHUNK_SIZE_BYTES;
        let file_size = 5 * c;
        let parent = vec![
            FileExtent { logical: 0, physical: 1000, length: c, flags: 0 },
            FileExtent { logical: c, physical: 2000, length: c, flags: 0 },
            FileExtent { logical: 2 * c, physical: 3000, length: c, flags: 0 },
            // Chunk 3 is a hole in parent.
            FileExtent { logical: 4 * c, physical: 5000, length: c, flags: 0 },
        ];
        let child = vec![
            // Chunk 0 split into two adjacent extents with identical physical layout -> Unchanged!
            FileExtent { logical: 0, physical: 1000, length: c / 2, flags: fiemap_flags::SHARED },
            FileExtent { logical: c / 2, physical: 1000 + c / 2, length: c / 2, flags: fiemap_flags::SHARED },
            // Chunk 1 has a different physical offset -> Read!
            FileExtent { logical: c, physical: 9999, length: c, flags: 0 },
            // Chunk 2 has ENCODED flag (compressed btrfs) -> Read even though physical matches!
            FileExtent { logical: 2 * c, physical: 3000, length: c, flags: fiemap_flags::ENCODED },
            // Chunk 3 is pure UNWRITTEN -> Hole!
            FileExtent { logical: 3 * c, physical: 4000, length: c, flags: fiemap_flags::UNWRITTEN },
            // Chunk 4 is DATA_INLINE -> Read!
            FileExtent { logical: 4 * c, physical: 5000, length: c, flags: fiemap_flags::DATA_INLINE },
        ];

        let actions = classify_chunks_with_fiemap(file_size, c, Some(&parent), &child);
        assert_eq!(
            actions,
            vec![
                ChunkDiffAction::Unchanged,
                ChunkDiffAction::Read,
                ChunkDiffAction::Read,
                ChunkDiffAction::Hole,
                ChunkDiffAction::Read,
            ]
        );

        // Fail-closed checks: NOT_ALIGNED, UNWRITTEN | DELALLOC, unknown future flag, and overlapping extents all force Read!
        let parent_fail = vec![
            FileExtent { logical: 0, physical: 1000, length: c, flags: 0 },
            FileExtent { logical: c, physical: 2000, length: c, flags: 0 },
            FileExtent { logical: 2 * c, physical: 3000, length: c, flags: 0 },
            FileExtent { logical: 3 * c, physical: 4000, length: c, flags: 0 },
        ];
        let child_fail = vec![
            FileExtent { logical: 0, physical: 1000, length: c, flags: fiemap_flags::NOT_ALIGNED },
            FileExtent { logical: c, physical: 2000, length: c, flags: fiemap_flags::UNWRITTEN | fiemap_flags::DELALLOC },
            FileExtent { logical: 2 * c, physical: 3000, length: c, flags: 0x4000_0000 },
            FileExtent { logical: 3 * c, physical: 4000, length: c, flags: 0 },
            FileExtent { logical: 3 * c + 4096, physical: 4000 + 4096, length: 4096, flags: 0 },
        ];
        assert_eq!(
            classify_chunks_with_fiemap(4 * c, c, Some(&parent_fail), &child_fail),
            vec![ChunkDiffAction::Read; 4]
        );
    }

    // End-to-end push -> delta push -> pull -> up-to-date skip -> CoW delta pull with hole punch.
    #[test]
    fn push_and_pull_image_round_trip_dedup_and_hole_punch() -> Result<(), String> {
        let server = MockS3Server::start("rask-sync-bucket")?;
        let client = server.client("prod")?;
        let host_a = temp_dir("host-a")?;
        let host_b = temp_dir("host-b")?;
        let img = ImageName::new("unity-6000").map_err(|e| e.to_string())?;

        // Build a 12 MiB (3 chunks) disk on host A: chunk 0 = 0xAA, chunk 1 = zeros (hole), chunk 2 = 0xBB.
        let disk_v1 = host_a.join("stage-v1.ext4");
        {
            let f = OpenOptions::new().create(true).truncate(true).write(true).open(&disk_v1).map_err(|e| e.to_string())?;
            f.set_len(3 * CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
            f.write_all_at(&vec![0xAA_u8; 4096], 0).map_err(|e| e.to_string())?;
            f.write_all_at(&vec![0xBB_u8; 4096], 2 * CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
        }
        let v1_bytes = fs::read(&disk_v1).map_err(|e| e.to_string())?;
        let v1_num = images::save(&host_a, GuestOs::Linux, &img, &disk_v1).map_err(|e| e.to_string())?;
        assert_eq!(v1_num, 1);

        // Push v1: 2 non-zero chunks uploaded (chunk 1 zero omitted).
        let push1 = push_image(&client, &host_a, GuestOs::Linux, &img, None, None).map_err(|e| e.to_string())?;
        assert_eq!(push1.total_non_zero_chunks, 2);
        assert_eq!(push1.chunks_uploaded, 2);
        assert_eq!(push1.chunks_skipped, 0);

        // Pull v1 onto cold host B -> downloads 2 chunks, byte-for-byte identical.
        let pull1 = pull_image(&client, &host_b, GuestOs::Linux, &img, None).map_err(|e| e.to_string())?;
        match pull1 {
            PullOutcome::Pulled(rep) => {
                assert_eq!(rep.version_id, push1.version_id);
                assert_eq!(rep.local_version, Some(1));
                assert_eq!(rep.chunks_downloaded, 2);
            }
            PullOutcome::AlreadyUpToDate { .. } | PullOutcome::LocalUnsyncedNewer { .. } => return Err(String::from("expected fresh pull")),
        }
        let pulled_v1 = fs::read(images::image_folder(&host_b, GuestOs::Linux, &img).join("1.ext4")).map_err(|e| e.to_string())?;
        assert_eq!(pulled_v1, v1_bytes);

        // Second pull on host B -> AlreadyUpToDate (0 downloads).
        assert!(matches!(
            pull_image(&client, &host_b, GuestOs::Linux, &img, None).map_err(|e| e.to_string())?,
            PullOutcome::AlreadyUpToDate { local_version: 1, .. }
        ));

        // Create v2 on host A: keep chunk 0 identical (0xAA), write chunk 1 = 0xCC, zero out chunk 2!
        let disk_v2 = host_a.join("stage-v2.ext4");
        {
            let f = OpenOptions::new().create(true).truncate(true).write(true).open(&disk_v2).map_err(|e| e.to_string())?;
            f.set_len(3 * CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
            f.write_all_at(&vec![0xAA_u8; 4096], 0).map_err(|e| e.to_string())?;
            f.write_all_at(&vec![0xCC_u8; 4096], CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
        }
        let v2_bytes = fs::read(&disk_v2).map_err(|e| e.to_string())?;
        let v2_num = images::save(&host_a, GuestOs::Linux, &img, &disk_v2).map_err(|e| e.to_string())?;
        assert_eq!(v2_num, 2);

        // Push v2: chunk 0 already exists in S3 (skipped), ONLY chunk 1 is uploaded!
        let push2 = push_image(&client, &host_a, GuestOs::Linux, &img, None, None).map_err(|e| e.to_string())?;
        assert_eq!(push2.chunks_uploaded, 1);
        assert_eq!(push2.chunks_skipped, 1);

        // Pull v2 onto warm host B: reuses chunk 0, downloads ONLY chunk 1, punches hole for chunk 2!
        let pull2 = pull_image(&client, &host_b, GuestOs::Linux, &img, Some(2)).map_err(|e| e.to_string())?;
        match pull2 {
            PullOutcome::Pulled(rep) => {
                assert_eq!(rep.local_version, Some(2));
                assert_eq!(rep.chunks_reused, 1);
                assert_eq!(rep.chunks_downloaded, 1);
                assert_eq!(rep.holes_punched, 1);
            }
            PullOutcome::AlreadyUpToDate { .. } | PullOutcome::LocalUnsyncedNewer { .. } => return Err(String::from("expected delta pull for v2")),
        }
        let pulled_v2 = fs::read(images::image_folder(&host_b, GuestOs::Linux, &img).join("2.ext4")).map_err(|e| e.to_string())?;
        assert_eq!(pulled_v2, v2_bytes);
        Ok(())
    }

    // Corrupt chunk bytes returned by S3 are rejected via SHA-256 verification and leave no temp file.
    #[test]
    fn pull_rejects_corrupt_chunk_and_cleans_temp_file() -> Result<(), String> {
        let server = MockS3Server::start("rask-corrupt-bucket")?;
        let client = server.client("rask")?;
        let host_a = temp_dir("corrupt-a")?;
        let host_b = temp_dir("corrupt-b")?;
        let img = ImageName::new("corrupt-test").map_err(|e| e.to_string())?;

        let disk = host_a.join("v1.ext4");
        fs::write(&disk, vec![0x42_u8; 4096]).map_err(|e| e.to_string())?;
        let _ = images::save(&host_a, GuestOs::Linux, &img, &disk).map_err(|e| e.to_string())?;
        let _ = push_image(&client, &host_a, GuestOs::Linux, &img, None, None).map_err(|e| e.to_string())?;

        // Corrupt the single stored chunk in mock S3.
        let chunk_s3_key = {
            let g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.objects
                .keys()
                .find(|k| k.contains("/chunks/"))
                .cloned()
                .ok_or("missing chunk in mock S3")?
        };
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.corrupt_get_key = Some(chunk_s3_key);
        }

        let err = pull_image(&client, &host_b, GuestOs::Linux, &img, None);
        assert!(matches!(err, Err(SyncError::CorruptChunk { .. })), "got {err:?}");
        let folder_b = images::image_folder(&host_b, GuestOs::Linux, &img);
        for entry in fs::read_dir(&folder_b).map_err(|e| e.to_string())? {
            let name = entry.map_err(|e| e.to_string())?.file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".tmp"), "leftover temp file after corrupt pull: {name}");
        }
        Ok(())
    }

    // Base push/pull, remote list/delete, and S3 `locks/` coordinated 24 h GC (grace window, `--keep-versions`,
    // `--dry-run`, base protection, and fail-closed on truncated listing).
    #[test]
    fn base_sync_remote_list_delete_and_gc_24h_grace_and_fail_closed() -> Result<(), String> {
        let server = MockS3Server::start("rask-gc-bucket")?;
        let client = server.client("rask")?;
        let host_a = temp_dir("gc-a")?;
        let host_b = temp_dir("gc-b")?;

        // Create and push a bare Linux base on host A.
        let base_dir_a = host_a.join("bases/linux");
        fs::create_dir_all(&base_dir_a).map_err(|e| e.to_string())?;
        fs::write(base_dir_a.join("ubuntu-24.04-20261204.ext4"), vec![0x77_u8; 8192]).map_err(|e| e.to_string())?;
        let base_push = push_base(&client, &host_a, GuestOs::Linux, "ubuntu-24.04-20261204").map_err(|e| e.to_string())?;
        assert_eq!(base_push.chunks_uploaded, 1);

        // Pull base onto host B and verify it activates `bases/linux/current`.
        let (base_pull, activated) = pull_base(&client, &host_b, GuestOs::Linux, "ubuntu-24.04-20261204", false).map_err(|e| e.to_string())?;
        assert!(activated);
        assert_eq!(base_pull.chunks_downloaded, 1);
        assert_eq!(
            fs::read_to_string(host_b.join("bases/linux/current")).map_err(|e| e.to_string())?.trim(),
            "ubuntu-24.04-20261204"
        );

        // Push 2 versions of an image with distinct chunk payloads.
        let img = ImageName::new("client").map_err(|e| e.to_string())?;
        let d1 = host_a.join("c1.ext4");
        fs::write(&d1, vec![0x11_u8; 8192]).map_err(|e| e.to_string())?;
        let _ = images::save(&host_a, GuestOs::Linux, &img, &d1).map_err(|e| e.to_string())?;
        let p1 = push_image(&client, &host_a, GuestOs::Linux, &img, None, None).map_err(|e| e.to_string())?;

        thread::sleep(std::time::Duration::from_millis(5));
        let d2 = host_a.join("c2.ext4");
        fs::write(&d2, vec![0x22_u8; 8192]).map_err(|e| e.to_string())?;
        let _ = images::save(&host_a, GuestOs::Linux, &img, &d2).map_err(|e| e.to_string())?;
        let p2 = push_image(&client, &host_a, GuestOs::Linux, &img, None, None).map_err(|e| e.to_string())?;

        // Remote inventory lists both the base and the 2-version image without any local data_dir.
        let inv = list_remote_inventory(&client, None).map_err(|e| e.to_string())?;
        assert_eq!(inv.bases.len(), 1);
        assert_eq!(inv.images.len(), 1);
        let img_entry = inv.images.first().ok_or("expected 1 remote image")?;
        assert_eq!(img_entry.version_count, 2);
        assert_eq!(img_entry.latest_version_id, p2.version_id);

        // Inject two unreferenced orphan chunks: one 2 hours old (protected), one 48 hours old (expired).
        let now_secs = parse_iso8601_utc_secs("2026-12-04T12:00:00Z").ok_or("ts")?;
        let young_sha = "1".repeat(64);
        let old_sha = "2".repeat(64);
        let young_key = chunk_key(&client, &young_sha);
        let old_key = chunk_key(&client, &old_sha);
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.objects.insert(
                young_key.clone(),
                StoredObject {
                    data: vec![0x99; 100],
                    last_modified: String::from("2026-12-04T10:00:00.000Z"),
                },
            );
            g.objects.insert(
                old_key.clone(),
                StoredObject {
                    data: vec![0x88; 200],
                    last_modified: String::from("2026-12-02T10:00:00.000Z"),
                },
            );
            // Make v1's chunk also 48h old so after `--keep-versions 1` prunes v1 it is eligible.
            for (k, v) in &mut g.objects {
                if k.contains("/chunks/") && k != &young_key {
                    v.last_modified = String::from("2026-12-02T10:00:00.000Z");
                }
            }
        }

        // Fail-closed: if S3 listing is truncated, GC errors and deletes NOTHING.
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.corrupt_truncation = true;
        }
        assert!(gc_remote_with_settle(&client, Some(1), false, now_secs, Duration::ZERO).is_err());
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.corrupt_truncation = false;
            assert!(g.objects.contains_key(&old_key), "GC must delete nothing on listing failure");
        }

        // Fail-closed: if an active manifest is corrupt, GC aborts BEFORE pruning old manifests!
        let p2_manifest_key = image_manifest_key(&client, GuestOs::Linux, &img, &p2.version_id);
        let p1_manifest_key = image_manifest_key(&client, GuestOs::Linux, &img, &p1.version_id);
        let saved_p2_manifest = {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            let orig = g.objects.get(&p2_manifest_key).cloned().ok_or("missing p2 manifest")?;
            g.objects.insert(
                p2_manifest_key.clone(),
                StoredObject {
                    data: b"{corrupt json".to_vec(),
                    last_modified: orig.last_modified.clone(),
                },
            );
            orig
        };
        assert!(matches!(
            gc_remote_with_settle(&client, Some(1), false, now_secs, Duration::ZERO),
            Err(SyncError::InvalidManifest { .. })
        ));
        assert!(client.head_object(&p1_manifest_key).map_err(|e| e.to_string())?, "GC must not prune p1 when p2 is corrupt");
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.objects.insert(p2_manifest_key, saved_p2_manifest);
        }

        // Dry-run reports 1 pruned manifest + 1 expired orphan chunk (old_key); p1's chunk is
        // protected during the pass that prunes p1 (two-phase GC) + 1 young protected, deleting nothing.
        let dry = gc_remote_with_settle(&client, Some(1), true, now_secs, Duration::ZERO).map_err(|e| e.to_string())?;
        assert_eq!(dry.manifests_pruned, 1);
        assert_eq!(dry.chunks_deleted, 1);
        assert_eq!(dry.chunks_protected_by_grace, 1);
        assert!(client.head_object(&old_key).map_err(|e| e.to_string())?);

        // Pass 1: prunes v1 manifest and deletes old_key while keeping v1's chunk intact for this pass.
        let pass1 = gc_remote_with_settle(&client, Some(1), false, now_secs, Duration::ZERO).map_err(|e| e.to_string())?;
        assert_eq!(pass1.manifests_pruned, 1);
        assert_eq!(pass1.chunks_deleted, 1);
        assert_eq!(pass1.chunks_protected_by_grace, 1);
        assert_eq!(pass1.live_chunks, 3); // v2 chunk + v1 chunk (protected during pruning pass) + base chunk
        assert!(!client.head_object(&old_key).map_err(|e| e.to_string())?);
        assert!(client.head_object(&young_key).map_err(|e| e.to_string())?);

        // Pass 2: v1 manifest is gone and its chunk is > 24 h old -> reclaimed cleanly!
        let pass2 = gc_remote_with_settle(&client, Some(1), false, now_secs, Duration::ZERO).map_err(|e| e.to_string())?;
        assert_eq!(pass2.manifests_pruned, 0);
        assert_eq!(pass2.chunks_deleted, 1);
        assert_eq!(pass2.chunks_protected_by_grace, 1);
        assert_eq!(pass2.live_chunks, 2); // v2 chunk + base chunk

        // Delete remaining remote version via `delete_remote_image`.
        assert!(matches!(
            delete_remote_image(&client, GuestOs::Linux, &img, Some(&p1.version_id)),
            Err(SyncError::RemoteVersionNotFound { .. })
        ));
        let del = delete_remote_image(&client, GuestOs::Linux, &img, Some(&p2.version_id)).map_err(|e| e.to_string())?;
        assert_eq!(del.deleted_version_ids, vec![p2.version_id]);

        // Verify `mark_local_unsynced` writes a `synced: false` sidecar recognized by `list_unsynced_images`.
        mark_local_unsynced(&host_a, GuestOs::Linux, &img, 2).map_err(|e| e.to_string())?;
        assert_eq!(images::list_unsynced_images(&host_a), vec![(GuestOs::Linux, img, 2)]);
        Ok(())
    }

    // Unsynced (`synced: false, chunks: []`) sidecars never cause silent corruption on push or pull,
    // newer local unsynced versions are never overwritten by older remote manifests, oversized or
    // mismatched manifests are rejected, and `pull_base` handles mismatched-size local seeds cleanly.
    #[test]
    fn unsynced_sidecar_safety_manifest_bounds_and_seed_size_mismatch() -> Result<(), String> {
        let server = MockS3Server::start("rask-safety-bucket")?;
        let client = server.client("ci")?;
        let host_a = temp_dir("safety-a")?;
        let host_b = temp_dir("safety-b")?;
        let img = ImageName::new("safe-img").map_err(|e| e.to_string())?;

        // 1. Push v1 to S3 (chunk 0 = 0x11, chunk 1 = zeros).
        let d1 = host_a.join("d1.ext4");
        {
            let f = OpenOptions::new().create(true).truncate(true).write(true).open(&d1).map_err(|e| e.to_string())?;
            f.set_len(2 * CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
            f.write_all_at(&vec![0x11_u8; 4096], 0).map_err(|e| e.to_string())?;
        }
        let v1_bytes = fs::read(&d1).map_err(|e| e.to_string())?;
        let v1_num = images::save(&host_a, GuestOs::Linux, &img, &d1).map_err(|e| e.to_string())?;
        let p1 = push_image(&client, &host_a, GuestOs::Linux, &img, Some(v1_num), None).map_err(|e| e.to_string())?;

        // 2. Save v2 locally (chunk 0 = 0x22, chunk 1 = 0x33) and mark `synced: false` (simulating S3 outage).
        thread::sleep(std::time::Duration::from_millis(5));
        let d2 = host_a.join("d2.ext4");
        {
            let f = OpenOptions::new().create(true).truncate(true).write(true).open(&d2).map_err(|e| e.to_string())?;
            f.set_len(2 * CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
            f.write_all_at(&vec![0x22_u8; 4096], 0).map_err(|e| e.to_string())?;
            f.write_all_at(&vec![0x33_u8; 4096], CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
        }
        let v2_bytes = fs::read(&d2).map_err(|e| e.to_string())?;
        let v2_num = images::save(&host_a, GuestOs::Linux, &img, &d2).map_err(|e| e.to_string())?;
        mark_local_unsynced(&host_a, GuestOs::Linux, &img, v2_num).map_err(|e| e.to_string())?;

        // 3. `pull_image` MUST NOT clobber newer local unsynced v2 with older remote p1!
        let pull_res = pull_image(&client, &host_a, GuestOs::Linux, &img, Some(1)).map_err(|e| e.to_string())?;
        assert!(
            matches!(pull_res, PullOutcome::LocalUnsyncedNewer { local_version: 2, ref remote_version_id, .. } if remote_version_id == &p1.version_id),
            "expected LocalUnsyncedNewer, got {pull_res:?}"
        );
        assert_eq!(fs::read(images::image_folder(&host_a, GuestOs::Linux, &img).join("2.ext4")).map_err(|e| e.to_string())?, v2_bytes);

        // 4. Pushing v3 using unsynced v2 (empty chunks sidecar) as `parent_hint` MUST NOT drop chunks!
        let d3 = host_a.join("d3.ext4");
        fs::write(&d3, &v2_bytes).map_err(|e| e.to_string())?;
        let v3_num = images::save(&host_a, GuestOs::Linux, &img, &d3).map_err(|e| e.to_string())?;
        let folder_a = images::image_folder(&host_a, GuestOs::Linux, &img);
        let hint = ParentDiffHint {
            parent_disk: folder_a.join("2.ext4"),
            parent_state: images::state_path(&folder_a, 2),
            parent_chunks: images::chunks_path(&folder_a, 2),
        };
        let p3 = push_image(&client, &host_a, GuestOs::Linux, &img, Some(v3_num), Some(&hint)).map_err(|e| e.to_string())?;
        assert_eq!(p3.total_non_zero_chunks, 2, "must not drop chunks when parent sidecar is synced: false");

        // 5. Pulling v1 onto host B that already has a local unsynced disk with non-zero chunk 1
        //    MUST ignore the unsynced seed and materialize exact v1 bytes (zero chunk 1).
        let folder_b = images::image_folder(&host_b, GuestOs::Linux, &img);
        fs::create_dir_all(&folder_b).map_err(|e| e.to_string())?;
        let seed_disk_b = host_b.join("seed-b.ext4");
        fs::write(&seed_disk_b, &v2_bytes).map_err(|e| e.to_string())?;
        let seed_id_b = disk_identity(&seed_disk_b).map_err(|e| e.to_string())?;
        let seed_state = ImageState {
            format_version: MANIFEST_FORMAT_VERSION,
            version_id: String::from("00000000-0000-7000-8000-000000000000"),
            synced: false,
            claim_unowned: false,
            last_used: 1,
            chunk_size: CHUNK_SIZE_BYTES,
            disk: seed_id_b,
        };
        let seed_chunks = ChunksIndex {
            format_version: MANIFEST_FORMAT_VERSION,
            chunk_size: CHUNK_SIZE_BYTES,
            disk: seed_id_b,
            records: Vec::new(),
        };
        // Materialize v1 manifest directly using the unsynced v2 disk as seed -> ignored cleanly.
        let p1_manifest_bytes = client
            .get_object(&image_manifest_key(&client, GuestOs::Linux, &img, &p1.version_id), MAX_MANIFEST_BYTES)
            .map_err(|e| e.to_string())?
            .ok_or("missing p1 manifest")?;
        let p1_manifest: RemoteManifest = serde_json::from_slice(&p1_manifest_bytes).map_err(|e| e.to_string())?;
        let out_tmp = host_b.join("materialized-v1.tmp");
        let _stats = materialize_manifest_to_temp(
            &client,
            &p1_manifest,
            Some(&PullSeed {
                disk: seed_disk_b,
                state: seed_state,
                chunks: seed_chunks,
            }),
            &out_tmp,
            &mut |_| Ok(()),
            None,
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(fs::read(&out_tmp).map_err(|e| e.to_string())?, v1_bytes);

        // 6. `validate_manifest` rejects `size_bytes > MAX_DISK_SIZE_BYTES`, `validate_manifest_target`
        //    rejects mismatched kind/os/name, and `push_base`/`pull_base` reject path traversal names.
        let mut bad_size = p1_manifest.clone();
        bad_size.size_bytes = MAX_DISK_SIZE_BYTES.saturating_add(1);
        assert!(matches!(validate_manifest("k", &bad_size), Err(SyncError::InvalidManifest { .. })));
        assert!(matches!(
            validate_manifest_target("k", &p1_manifest, ManifestKind::Base, GuestOs::Linux, "safe-img"),
            Err(SyncError::InvalidManifest { .. })
        ));
        assert!(matches!(
            validate_manifest_target("k", &p1_manifest, ManifestKind::Image, GuestOs::Windows, "safe-img"),
            Err(SyncError::InvalidManifest { .. })
        ));
        assert!(matches!(
            validate_manifest_target("k", &p1_manifest, ManifestKind::Image, GuestOs::Linux, "other"),
            Err(SyncError::InvalidManifest { .. })
        ));
        assert!(matches!(push_base(&client, &host_a, GuestOs::Linux, "../evil"), Err(SyncError::InvalidBaseName { .. })));
        assert!(matches!(pull_base(&client, &host_b, GuestOs::Linux, "../evil", true), Err(SyncError::InvalidBaseName { .. })));

        // 7. `pull_base` overwrites a mismatched-size local base cleanly to exact remote size.
        let base_dir_a = host_a.join("bases/linux");
        let base_dir_b = host_b.join("bases/linux");
        fs::create_dir_all(&base_dir_a).map_err(|e| e.to_string())?;
        fs::create_dir_all(&base_dir_b).map_err(|e| e.to_string())?;
        let base_bytes = vec![0x55_u8; 8192];
        fs::write(base_dir_a.join("b1.ext4"), &base_bytes).map_err(|e| e.to_string())?;
        let _ = push_base(&client, &host_a, GuestOs::Linux, "b1").map_err(|e| e.to_string())?;
        // Pre-populate host B with an oversized stale local base (32 KiB).
        fs::write(base_dir_b.join("b1.ext4"), vec![0xFF_u8; 32_768]).map_err(|e| e.to_string())?;
        let _ = pull_base(&client, &host_b, GuestOs::Linux, "b1", true).map_err(|e| e.to_string())?;
        assert_eq!(fs::read(base_dir_b.join("b1.ext4")).map_err(|e| e.to_string())?, base_bytes);
        Ok(())
    }

    // S3 `locks/` coordination: push aborts with `GcInProgress` when active `gc-*` lock exists;
    // GC aborts with `ActivePushLocks` without deleting when active `push-*` lock exists; stale
    // (> 24 h) locks are ignored and cleaned up during GC; RAII drop removes lock on error;
    // non-JSON folder markers under `manifests/` are ignored cleanly by GC.
    #[test]
    fn s3_locks_coordination_stale_lock_cleanup_and_folder_markers() -> Result<(), String> {
        let server = MockS3Server::start("rask-locks-bucket")?;
        let client = server.client("ci")?;
        let host = temp_dir("locks")?;
        let img = ImageName::new("locked-img").map_err(|e| e.to_string())?;

        let d1 = host.join("d1.ext4");
        fs::write(&d1, vec![0x33_u8; 8192]).map_err(|e| e.to_string())?;
        let _ = images::save(&host, GuestOs::Linux, &img, &d1).map_err(|e| e.to_string())?;

        let now_secs = parse_iso8601_utc_secs("2026-12-04T12:00:00Z").ok_or("ts")?;
        let active_gc_key = client.full_key("locks/gc-active.json");
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            // Mock server puts `last_modified = 2026-12-04T12:00:00.000Z`, which is within 24h of real clock?
            // Use `format_utc_compact`? No, parse_iso8601_utc_secs wants YYYY-MM-DDTHH:MM:SSZ.
            // Use far-future timestamp `2099-01-01T00:00:00.000Z` so `now.saturating_sub(lm) == 0 <= 24h`.
            g.objects.insert(
                active_gc_key.clone(),
                StoredObject {
                    data: br#"{"lock_id":"active","kind":"gc","created_at":0}"#.to_vec(),
                    last_modified: String::from("2099-01-01T00:00:00.000Z"),
                },
            );
        }

        // 1. Active GC lock -> push aborts cleanly with `GcInProgress` and leaves zero push locks.
        let push_err = push_image(&client, &host, GuestOs::Linux, &img, None, None);
        assert!(matches!(push_err, Err(SyncError::GcInProgress { .. })), "got {push_err:?}");
        {
            let g = server.state.lock().map_err(|_| String::from("lock"))?;
            assert!(
                !g.objects.keys().any(|k| k.contains("/locks/push-")),
                "push lock must not remain after GcInProgress"
            );
        }

        // 2. Make the GC lock stale (> 24 h old) -> push ignores it and succeeds, cleaning up its own push lock!
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            if let Some(obj) = g.objects.get_mut(&active_gc_key) {
                obj.last_modified = String::from("2020-01-01T00:00:00.000Z");
            }
        }
        let _p1 = push_image(&client, &host, GuestOs::Linux, &img, None, None).map_err(|e| e.to_string())?;
        {
            let g = server.state.lock().map_err(|_| String::from("lock"))?;
            assert!(!g.objects.keys().any(|k| k.contains("/locks/push-")), "RAII drop must remove push lock");
        }

        // 3. Inject an expired orphan chunk, a non-JSON folder marker under `manifests/`, an active
        //    push lock, and a stale push lock.
        let orphan_key = chunk_key(&client, &"9".repeat(64));
        let active_push_key = client.full_key("locks/push-active.json");
        let stale_push_key = client.full_key("locks/push-stale.json");
        let folder_marker_key = client.full_key("manifests/linux/locked-img/");
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.objects.insert(
                orphan_key.clone(),
                StoredObject {
                    data: vec![0x99; 64],
                    last_modified: String::from("2020-01-01T00:00:00.000Z"),
                },
            );
            g.objects.insert(
                folder_marker_key,
                StoredObject {
                    data: Vec::new(),
                    last_modified: String::from("2026-12-04T12:00:00.000Z"),
                },
            );
            g.objects.insert(
                active_push_key.clone(),
                StoredObject {
                    data: br#"{"lock_id":"p1","kind":"push","created_at":0}"#.to_vec(),
                    last_modified: String::from("2026-12-04T11:30:00.000Z"),
                },
            );
            g.objects.insert(
                stale_push_key.clone(),
                StoredObject {
                    data: br#"{"lock_id":"p0","kind":"push","created_at":0}"#.to_vec(),
                    last_modified: String::from("2020-01-01T00:00:00.000Z"),
                },
            );
        }

        // Active push lock -> GC aborts with `ActivePushLocks`, deletes NOTHING, and drops its own GC lock.
        let gc_err = gc_remote_with_settle(&client, None, false, now_secs, Duration::ZERO);
        assert!(matches!(gc_err, Err(SyncError::ActivePushLocks { count: 1, .. })), "got {gc_err:?}");
        {
            let g = server.state.lock().map_err(|_| String::from("lock"))?;
            assert!(g.objects.contains_key(&orphan_key), "GC must delete nothing when push lock is active");
            // Only the pre-existing stale `gc-active.json` remains; our new GC lock was dropped.
            let gc_locks: Vec<&String> = g.objects.keys().filter(|k| k.contains("/locks/gc-")).collect();
            assert_eq!(gc_locks, vec![&active_gc_key]);
        }

        // Remove active push lock -> GC succeeds, ignores the folder marker under `manifests/`,
        // deletes the expired orphan chunk, AND cleans up both stale locks!
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.objects.remove(&active_push_key);
        }
        let gc_ok = gc_remote_with_settle(&client, None, false, now_secs, Duration::ZERO).map_err(|e| e.to_string())?;
        assert_eq!(gc_ok.chunks_deleted, 1);
        assert_eq!(gc_ok.manifests_inspected, 1);
        {
            let g = server.state.lock().map_err(|_| String::from("lock"))?;
            assert!(!g.objects.contains_key(&orphan_key));
            assert!(!g.objects.contains_key(&stale_push_key), "stale push lock should be cleaned by GC");
            assert!(!g.objects.contains_key(&active_gc_key), "stale gc lock should be cleaned by GC");
        }

        // Dry-run GC creates zero lock objects in S3.
        let _dry = gc_remote_with_settle(&client, None, true, now_secs, Duration::ZERO).map_err(|e| e.to_string())?;
        {
            let g = server.state.lock().map_err(|_| String::from("lock"))?;
            assert!(!g.objects.keys().any(|k| k.contains("/locks/")), "dry-run must not write any lock");
        }
        Ok(())
    }

    // Parent-manifest 1-HEAD optimization skips per-chunk HEADs for unchanged chunks (falling back
    // when parent manifest is 404), `--force` repairs corrupt chunks in S3, pull deduplicates
    // identical chunk hashes into 1 GET, manifest turnover relists cleanly, and oversized
    // manifests are refused before upload.
    #[test]
    fn parent_manifest_head_opt_force_repair_pull_dedup_turnover_and_manifest_cap() -> Result<(), String> {
        let server = MockS3Server::start("rask-opt-bucket")?;
        let client = server.client("ci")?;
        let host_a = temp_dir("opt-a")?;
        let host_b = temp_dir("opt-b")?;
        let img = ImageName::new("opt-img").map_err(|e| e.to_string())?;

        // 1. Build a 16 MiB (4 chunks) disk where chunks 0, 1, 2 have IDENTICAL content (`0x5A`)
        //    and chunk 3 has `0x7B` (so 2 unique chunks across 4 chunk slots).
        let d1 = host_a.join("d1.ext4");
        {
            let f = OpenOptions::new().create(true).truncate(true).write(true).open(&d1).map_err(|e| e.to_string())?;
            f.set_len(4 * CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
            let pattern_a = vec![0x5A_u8; 4096];
            f.write_all_at(&pattern_a, 0).map_err(|e| e.to_string())?;
            f.write_all_at(&pattern_a, CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
            f.write_all_at(&pattern_a, 2 * CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
            f.write_all_at(&vec![0x7B_u8; 4096], 3 * CHUNK_SIZE_BYTES).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        let d1_bytes = fs::read(&d1).map_err(|e| e.to_string())?;
        let v1_num = images::save(&host_a, GuestOs::Linux, &img, &d1).map_err(|e| e.to_string())?;
        let p1 = push_image(&client, &host_a, GuestOs::Linux, &img, Some(v1_num), None).map_err(|e| e.to_string())?;
        assert_eq!(p1.total_non_zero_chunks, 4);
        assert_eq!(p1.chunks_uploaded, 2);
        assert_eq!(p1.chunks_skipped, 2);

        // 2. Pull onto cold host B: 3 chunks share the exact same hash -> grouped into ONLY 2 chunk GETs
        //    (plus 1 manifest GET = 3 total GETs)!
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.get_count = 0;
        }
        let pull1 = pull_image(&client, &host_b, GuestOs::Linux, &img, None).map_err(|e| e.to_string())?;
        match pull1 {
            PullOutcome::Pulled(rep) => assert_eq!(rep.chunks_downloaded, 2, "identical hashes must download once"),
            PullOutcome::AlreadyUpToDate { .. } | PullOutcome::LocalUnsyncedNewer { .. } => {
                return Err(String::from("expected fresh pull"));
            }
        }
        {
            let g = server.state.lock().map_err(|_| String::from("lock"))?;
            assert_eq!(g.get_count, 3, "expected 1 manifest GET + 2 unique chunk GETs for 4 chunks");
        }
        let pulled_v1 = fs::read(images::image_folder(&host_b, GuestOs::Linux, &img).join("1.ext4")).map_err(|e| e.to_string())?;
        assert_eq!(pulled_v1, d1_bytes);

        // 3. Parent-manifest 1-HEAD optimization: hardlink v1 -> v2 (same physical extents on any
        //    FIEMAP-capable FS) and verify delta push makes at most 1 HEAD (the parent manifest)
        //    when FIEMAP is supported, and falls back to per-chunk HEADs when parent manifest is 404.
        let folder_a = images::image_folder(&host_a, GuestOs::Linux, &img);
        let v1_disk = folder_a.join("1.ext4");
        let v2_stage = host_a.join("v2-hardlink.ext4");
        fs::hard_link(&v1_disk, &v2_stage).map_err(|e| e.to_string())?;
        let v2_num = images::save(&host_a, GuestOs::Linux, &img, &v2_stage).map_err(|e| e.to_string())?;
        let fiemap_supported = open_regular_nofollow(&v1_disk)
            .ok()
            .and_then(|f| os_sys::query_fiemap(f.as_fd(), 4 * CHUNK_SIZE_BYTES).ok())
            .is_some_and(|r| matches!(r, FiemapResult::Mapped(_)));

        let hint = ParentDiffHint {
            parent_disk: v1_disk.clone(),
            parent_state: images::state_path(&folder_a, 1),
            parent_chunks: images::chunks_path(&folder_a, 1),
        };
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.head_count = 0;
        }
        let p2 = push_image(&client, &host_a, GuestOs::Linux, &img, Some(v2_num), Some(&hint)).map_err(|e| e.to_string())?;
        assert_eq!(p2.chunks_uploaded, 0);
        if fiemap_supported {
            let g = server.state.lock().map_err(|_| String::from("lock"))?;
            assert_eq!(g.head_count, 1, "live parent manifest must use 1 parent HEAD and 0 per-chunk HEADs");
        }

        // Delete parent manifest (p1) -> fallback must issue per-chunk HEADs (> 1 HEAD total).
        let p1_key = image_manifest_key(&client, GuestOs::Linux, &img, &p1.version_id);
        client.delete_object(&p1_key).map_err(|e| e.to_string())?;
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.head_count = 0;
        }
        let _p2_fallback = push_image(&client, &host_a, GuestOs::Linux, &img, Some(v2_num), Some(&hint)).map_err(|e| e.to_string())?;
        if fiemap_supported {
            let g = server.state.lock().map_err(|_| String::from("lock"))?;
            assert!(g.head_count >= 3, "404 parent manifest must fall back to per-chunk HEADs, got {}", g.head_count);
        }

        // 4. Corrupt a chunk directly in mock S3 storage; normal pull fails with CorruptChunk;
        //    `images push --force` overwrites the corrupt chunk and subsequent pull succeeds!
        let chunk_s3_key = {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            let key = g.objects.keys().find(|k| k.contains("/chunks/")).cloned().ok_or("missing chunk")?;
            if let Some(obj) = g.objects.get_mut(&key) {
                obj.data = b"CORRUPTED_BYTES".to_vec();
            }
            key
        };
        let host_c = temp_dir("opt-c")?;
        let corrupt_err = pull_image(&client, &host_c, GuestOs::Linux, &img, None);
        match corrupt_err {
            Err(err @ SyncError::CorruptChunk { .. }) => {
                let msg = err.to_string();
                assert!(msg.contains(&chunk_s3_key), "{msg}");
                assert!(msg.contains("--force"), "{msg}");
            }
            other => return Err(format!("expected CorruptChunk, got {other:?}")),
        }
        let repaired = push_image_with_options(&client, &host_a, GuestOs::Linux, &img, Some(v1_num), None, true, false).map_err(|e| e.to_string())?;
        assert_eq!(repaired.chunks_uploaded, 2, "--force must overwrite every unique non-zero chunk");
        assert!(matches!(
            pull_image(&client, &host_c, GuestOs::Linux, &img, None).map_err(|e| e.to_string())?,
            PullOutcome::Pulled(_)
        ));
        assert_eq!(
            fs::read(images::image_folder(&host_c, GuestOs::Linux, &img).join("1.ext4")).map_err(|e| e.to_string())?,
            d1_bytes
        );

        // 5. Manifest turnover: latest manifest vanishes between `list_objects_v2` and `get_object`,
        //    replaced by a newer UUIDv7 manifest -> `pull_image` relists once and succeeds!
        let host_d = temp_dir("opt-d")?;
        let old_latest_key = image_manifest_key(&client, GuestOs::Linux, &img, &repaired.version_id);
        let newer_id = String::from("ffffffff-ffff-7fff-8fff-ffffffffffff");
        let newer_key = image_manifest_key(&client, GuestOs::Linux, &img, &newer_id);
        let mut newer_manifest: RemoteManifest = {
            let g = server.state.lock().map_err(|_| String::from("lock"))?;
            let raw = g.objects.get(&old_latest_key).ok_or("missing latest manifest")?;
            serde_json::from_slice(&raw.data).map_err(|e| e.to_string())?
        };
        newer_manifest.version_id = Some(newer_id.clone());
        let newer_bytes = serde_json::to_vec(&newer_manifest).map_err(|e| e.to_string())?;
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.inject_manifest_turnover = Some((old_latest_key, newer_key, newer_bytes));
        }
        let turned_over = pull_image(&client, &host_d, GuestOs::Linux, &img, None).map_err(|e| e.to_string())?;
        match turned_over {
            PullOutcome::Pulled(rep) => assert_eq!(rep.version_id, newer_id),
            PullOutcome::AlreadyUpToDate { .. } | PullOutcome::LocalUnsyncedNewer { .. } => {
                return Err(format!("expected successful pull after manifest turnover, got {turned_over:?}"));
            }
        }

        // 6. Writer refuses manifest exceeding `MAX_MANIFEST_BYTES` BEFORE upload.
        let fake_sha = "a".repeat(64);
        let huge_chunks: Vec<ChunkRef> = (0..220_000_u64)
            .map(|index| ChunkRef {
                index,
                sha256: fake_sha.clone(),
            })
            .collect();
        let huge_manifest = RemoteManifest {
            format_version: MANIFEST_FORMAT_VERSION,
            kind: ManifestKind::Image,
            os: String::from("linux"),
            name: String::from("huge"),
            version_id: Some(String::from("01930000-0000-7000-8000-000000000001")),
            owner: None,
            created_at: 1,
            size_bytes: 220_000 * CHUNK_SIZE_BYTES,
            chunk_size: CHUNK_SIZE_BYTES,
            chunks: huge_chunks,
        };
        assert!(matches!(
            serialize_and_check_manifest("huge", &huge_manifest),
            Err(SyncError::InvalidManifest { .. })
        ));
        Ok(())
    }

    fn save_owned_disk(host: &Path, img: &ImageName, byte: u8, unsynced_vid: Option<&str>, owner: &ImageOwner) -> Result<u64, String> {
        let disk = host.join(format!("stage-{byte:02x}.ext4"));
        fs::write(&disk, vec![byte; 4096]).map_err(|e| e.to_string())?;
        images::save_with_options(
            host,
            GuestOs::Linux,
            img,
            &disk,
            None,
            unsynced_vid,
            Some(images::SaveOwnerGuard { owner, allow_claim_unowned: false }),
        )
        .map_err(|e| e.to_string())
    }

    // Per-image `(repo, branch)` ownership travels in S3 manifests: Host A pushes an owned image,
    // `inspect_remote_image_owner` reports it before pull, and Host B records `owner.json` on pull.
    #[test]
    fn s3_sync_round_trips_image_owner_metadata() -> Result<(), String> {
        let server = MockS3Server::start("rask-owner-bucket")?;
        let client = server.client("rask")?;
        let host_a = temp_dir("owner-host-a")?;
        let host_b = temp_dir("owner-host-b")?;
        let img = ImageName::new("unity-7-cache").map_err(|e| e.to_string())?;
        let owner = ImageOwner { repo: String::from("studio/game"), branch: String::from("feature/upgrade-unity-7") };

        assert_eq!(inspect_remote_image_owner(&client, GuestOs::Linux, &img).map_err(|e| e.to_string())?, LocalImageOwnership::NotPresent);

        let ver = save_owned_disk(&host_a, &img, 0x5A, None, &owner)?;
        let _rep = push_image(&client, &host_a, GuestOs::Linux, &img, Some(ver), None).map_err(|e| e.to_string())?;
        assert_eq!(inspect_remote_image_owner(&client, GuestOs::Linux, &img).map_err(|e| e.to_string())?, LocalImageOwnership::Owned(owner.clone()));

        let pull_out = pull_image(&client, &host_b, GuestOs::Linux, &img, None).map_err(|e| e.to_string())?;
        assert!(matches!(pull_out, PullOutcome::Pulled(_)), "{pull_out:?}");
        assert_eq!(images::local_owner(&host_b, GuestOs::Linux, &img).map_err(|e| e.to_string())?, LocalImageOwnership::Owned(owner));
        Ok(())
    }

    // Multi-host S3 ownership race defense and stale local synced owner reconciliation:
    // - `push_image` refuses `SyncError::RemoteOwnerConflict` if S3 already belongs to another branch.
    // - `reconcile_synced_local_owner` preserves unsynced/local-only copies and clears stale synced cache on S3 NotPresent.
    // - Unowned (CLI-seeded) S3 images require `allow_claim_unowned = true` to claim, and pulling clears stale local `owner.json`.
    #[test]
    fn s3_push_blocks_remote_owner_conflict_and_reconciles_stale_owner() -> Result<(), String> {
        let server = MockS3Server::start("rask-owner-race-bucket")?;
        let client = server.client("rask")?;
        let host_a = temp_dir("owner-race-a")?;
        let host_b = temp_dir("owner-race-b")?;
        let host_c = temp_dir("owner-race-c")?;
        let host_d = temp_dir("owner-race-d")?;
        let img = ImageName::new("shared-cache").map_err(|e| e.to_string())?;
        let main_owner = ImageOwner { repo: String::from("studio/game"), branch: String::from("main") };
        let other_owner = ImageOwner { repo: String::from("studio/game"), branch: String::from("feature/other") };

        // 1. Host A claims `shared-cache` for `main` and pushes; Host B saves under `feature/other` and is blocked.
        let ver_a = save_owned_disk(&host_a, &img, 0x11, None, &main_owner)?;
        let _rep_a = push_image(&client, &host_a, GuestOs::Linux, &img, Some(ver_a), None).map_err(|e| e.to_string())?;
        let ver_b = save_owned_disk(&host_b, &img, 0x22, Some("01930000-0000-7000-8000-000000000099"), &other_owner)?;
        assert!(matches!(push_image(&client, &host_b, GuestOs::Linux, &img, Some(ver_b), None), Err(SyncError::RemoteOwnerConflict { .. })));
        assert_eq!(inspect_remote_image_owner(&client, GuestOs::Linux, &img).map_err(|e| e.to_string())?, LocalImageOwnership::Owned(main_owner.clone()));

        // 2. `reconcile_synced_local_owner` protects unsynced Host B, clears stale synced Host A on S3 NotPresent.
        assert!(!images::reconcile_synced_local_owner(&host_b, GuestOs::Linux, &img, &LocalImageOwnership::Owned(main_owner)).map_err(|e| e.to_string())?);
        assert_eq!(images::local_owner(&host_b, GuestOs::Linux, &img).map_err(|e| e.to_string())?, LocalImageOwnership::Owned(other_owner.clone()));
        assert!(images::reconcile_synced_local_owner(&host_a, GuestOs::Linux, &img, &LocalImageOwnership::NotPresent).map_err(|e| e.to_string())?);
        assert_eq!(images::local_owner(&host_a, GuestOs::Linux, &img).map_err(|e| e.to_string())?, LocalImageOwnership::NotPresent);
        assert_eq!(save_owned_disk(&host_a, &img, 0x2A, None, &other_owner)?, 1);

        // 3. Local-only CLI-seeded image counts as unsynced; once pushed, non-default branch cannot claim without `allow_claim_unowned`.
        let img_unowned = ImageName::new("cli-cache").map_err(|e| e.to_string())?;
        let d_u1 = host_a.join("u1.ext4");
        fs::write(&d_u1, vec![0x33_u8; 4096]).map_err(|e| e.to_string())?;
        let v_u1 = images::save(&host_a, GuestOs::Linux, &img_unowned, &d_u1).map_err(|e| e.to_string())?;
        assert!(images::has_unsynced_versions(&host_a, GuestOs::Linux, &img_unowned).map_err(|e| e.to_string())?);
        assert!(!images::reconcile_synced_local_owner(&host_a, GuestOs::Linux, &img_unowned, &LocalImageOwnership::NotPresent).map_err(|e| e.to_string())?);
        let _rep_u1 = push_image(&client, &host_a, GuestOs::Linux, &img_unowned, Some(v_u1), None).map_err(|e| e.to_string())?;

        let v_claim = save_owned_disk(&host_d, &img_unowned, 0x55, None, &other_owner)?;
        assert!(matches!(
            push_image_with_options(&client, &host_d, GuestOs::Linux, &img_unowned, Some(v_claim), None, false, false),
            Err(SyncError::RemoteOwnerConflict { .. })
        ));
        assert_eq!(inspect_remote_image_owner(&client, GuestOs::Linux, &img_unowned).map_err(|e| e.to_string())?, LocalImageOwnership::Unowned);

        // 4. Pulling a newer unowned S3 image removes stale local `owner.json`; default branch (`allow_claim_unowned = true`) can claim it.
        let _pull_c = pull_image(&client, &host_c, GuestOs::Linux, &img_unowned, None).map_err(|e| e.to_string())?;
        let stale_owner_path = images::owner_path(&images::image_folder(&host_c, GuestOs::Linux, &img_unowned));
        fs::write(&stale_owner_path, r#"{"repo":"studio/game","branch":"stale"}"#).map_err(|e| e.to_string())?;
        let d_u2 = host_a.join("u2.ext4");
        fs::write(&d_u2, vec![0x44_u8; 4096]).map_err(|e| e.to_string())?;
        let v_u2 = images::save(&host_a, GuestOs::Linux, &img_unowned, &d_u2).map_err(|e| e.to_string())?;
        let _rep_u2 = push_image(&client, &host_a, GuestOs::Linux, &img_unowned, Some(v_u2), None).map_err(|e| e.to_string())?;
        assert!(matches!(pull_image(&client, &host_c, GuestOs::Linux, &img_unowned, None).map_err(|e| e.to_string())?, PullOutcome::Pulled(_)));
        assert_eq!(images::local_owner(&host_c, GuestOs::Linux, &img_unowned).map_err(|e| e.to_string())?, LocalImageOwnership::Unowned);
        assert!(!stale_owner_path.exists());

        let _rep_claim = push_image_with_options(&client, &host_d, GuestOs::Linux, &img_unowned, Some(v_claim), None, false, true).map_err(|e| e.to_string())?;
        assert_eq!(inspect_remote_image_owner(&client, GuestOs::Linux, &img_unowned).map_err(|e| e.to_string())?, LocalImageOwnership::Owned(other_owner));
        Ok(())
    }

    // `S3LockGuard::ensure_lease_valid` passes within the lease window and rejects fail-closed once exceeded.
    #[test]
    fn s3_push_lock_guard_rejects_expired_lease() -> Result<(), String> {
        let server = MockS3Server::start("rask-lease-bucket")?;
        let client = server.client("rask")?;
        let mut guard = acquire_push_lock(&client, unix_now_secs()).map_err(|e| e.to_string())?;
        guard.ensure_lease_valid(MAX_PUSH_LEASE_SECS).map_err(|e| e.to_string())?;
        let err = guard.ensure_lease_valid(0).err().ok_or("expected 0s lease to expire")?;
        assert!(matches!(err, SyncError::PushLeaseExpired { max_secs: 0, .. }), "unexpected err: {err}");
        // Simulate host suspend advancing wall clock past MAX_PUSH_LEASE_SECS while Instant stayed fresh.
        guard.created_at_unix = unix_now_secs().saturating_sub(MAX_PUSH_LEASE_SECS);
        let wall_err = guard.ensure_lease_valid(MAX_PUSH_LEASE_SECS).err().ok_or("expected wall-clock lease to expire")?;
        assert!(matches!(wall_err, SyncError::PushLeaseExpired { max_secs: MAX_PUSH_LEASE_SECS, .. }), "unexpected err: {wall_err}");
        Ok(())
    }
}
