//! Per-build resource ranges and `resources.json` manifest validation.
//!
//! Each GitHub build uses a numeric UID/GID from a startup-verified unused high range (no
//! `/etc/passwd` entries), a `/30` subnet from `172.16.0.0/16` (excluding `172.16.0.0/30` used
//! by manual `tap0`), a strict ephemeral prefix (`rask-job-<8hex>`, `rj<8hex>h`/`g`), and a
//! cgroup v2 under `rask-jobs`. Non-secret identifiers are recorded in `runs/<run-id>/resources.json`
//! so normal teardown and post-crash recovery never touch unrelated host objects.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, open};
use rustix::io::Errno;
use rustix::process::geteuid;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{RunnerScope, is_github_slug};
use crate::log;
use crate::util;

/// Start of the numeric UID/GID block reserved for per-build Firecracker jails.
pub const UID_RANGE_START: u32 = 1_000_000;
/// Exclusive upper bound of the numeric UID/GID block (65,536 IDs).
pub const UID_RANGE_END_EXCLUSIVE: u32 = 1_065_536;

/// First `/30` subnet index in `172.16.0.0/16` (`172.16.0.4/30`). Index 0 is reserved for `tap0`.
pub const SUBNET_FIRST_INDEX: u16 = 1;
/// Last `/30` subnet index in `172.16.0.0/16` (`172.16.255.252/30`).
pub const SUBNET_LAST_INDEX: u16 = 16_383;

/// Narrow ephemeral prefix for per-build network namespaces (never matches static `rask-vm`).
pub const NETNS_PREFIX: &str = "rask-job-";
/// Leaf parent cgroup v2 directory holding per-run VM cgroups (`<parent>/<run-id>`).
pub const CGROUP_PARENT: &str = "rask-jobs";
/// Systemd `DelegateSubgroup=` name for `rask-host.service`.
pub const DELEGATE_SUBGROUP: &str = "host";
/// Filename of the per-run non-secret resource manifest inside `runs/<run-id>/`.
pub const MANIFEST_FILE: &str = "resources.json";
/// Current manifest schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum directory depth allowed for the systemd service prefix before `/rask-jobs`.
const MAX_CGROUP_PREFIX_SEGMENTS: usize = 8;
const PROC_SELF_CGROUP_PATH: &str = "/proc/self/cgroup";

/// Detects the relative cgroup v2 parent directory for per-run VM cgroups:
/// - Under systemd with `Delegate=yes` and `DelegateSubgroup=host` (for example
///   `0::/system.slice/rask-host.service/host`), returns `<service-cgroup>/rask-jobs`
///   (such as `system.slice/rask-host.service/rask-jobs`).
/// - Outside such a delegated service (for example a root shell), falls back to `rask-jobs`.
///   If running inside a systemd `.service` without `DelegateSubgroup=host`, logs a warning
///   explaining how to enable delegation before falling back.
pub fn detect_cgroup_parent() -> String {
    match fs::read_to_string(PROC_SELF_CGROUP_PATH) {
        Ok(raw) => {
            let (parent, warning) = cgroup_parent_from_proc_cgroup(&raw);
            if let Some(warning) = warning {
                log::err(format_args!("rask-host: warning: {warning}"));
            }
            parent
        }
        Err(error) => {
            log::err(format_args!(
                "rask-host: warning: cannot read {PROC_SELF_CGROUP_PATH} ({error}); falling back to cgroup parent '{CGROUP_PARENT}'"
            ));
            CGROUP_PARENT.to_owned()
        }
    }
}

/// Pure parser for `/proc/self/cgroup` used by `detect_cgroup_parent` and unit tests.
/// Returns `(cgroup_parent, optional_warning)` without heap-allocating on non-matching lines.
pub fn cgroup_parent_from_proc_cgroup(raw: &str) -> (String, Option<String>) {
    for line in raw.lines() {
        let Some(path) = line.strip_prefix("0::") else {
            continue;
        };
        let rel = path.trim_end_matches('\r').trim_start_matches('/');
        if let Some(service_cgroup) = rel.strip_suffix(DELEGATE_SUBGROUP).and_then(|s| s.strip_suffix('/')) {
            let candidate = format!("{service_cgroup}/{CGROUP_PARENT}");
            if is_valid_cgroup_parent(&candidate) {
                return (candidate, None);
            }
        }
        if let Some(last_segment) = rel.rsplit('/').next()
            && is_systemd_service_segment(last_segment)
        {
            let warning = format!(
                "running inside systemd cgroup '/{rel}' without DelegateSubgroup={DELEGATE_SUBGROUP}; falling back to '{CGROUP_PARENT}'. To fix: add Delegate=yes and DelegateSubgroup={DELEGATE_SUBGROUP} to rask-host.service (systemd 254+) or re-run vm/setup-host.sh"
            );
            return (CGROUP_PARENT.to_owned(), Some(warning));
        }
    }
    (CGROUP_PARENT.to_owned(), None)
}

/// Checks that `parent` is either standalone `rask-jobs` or `<systemd-service>/rask-jobs` where
/// every prefix segment is a safe systemd cgroup directory name and the service segment ends with
/// `.service`.
pub fn is_valid_cgroup_parent(parent: &str) -> bool {
    if parent == CGROUP_PARENT {
        return true;
    }
    let Some(prefix) = parent.strip_suffix(CGROUP_PARENT).and_then(|s| s.strip_suffix('/')) else {
        return false;
    };
    if prefix.is_empty() || prefix.starts_with('/') || prefix.ends_with('/') {
        return false;
    }
    let mut count: usize = 0;
    let mut last_segment = "";
    for segment in prefix.split('/') {
        if !is_safe_systemd_cgroup_segment(segment) {
            return false;
        }
        count = count.saturating_add(1);
        if count > MAX_CGROUP_PREFIX_SEGMENTS {
            return false;
        }
        last_segment = segment;
    }
    count > 0 && is_systemd_service_segment(last_segment)
}

/// Validates a single systemd cgroup directory segment: non-empty, not starting with `.`, and
/// consisting only of safe ASCII characters plus valid systemd `\xHH` lowercase hex escapes
/// (for example `system-rask\x2dhost.slice`).
fn is_safe_systemd_cgroup_segment(segment: &str) -> bool {
    if segment.is_empty() || segment.starts_with('.') {
        return false;
    }
    let bytes = segment.as_bytes();
    let mut i: usize = 0;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            return false;
        };
        if b == b'\\' {
            let Some(esc) = bytes.get(i.saturating_add(1)..i.saturating_add(4)) else {
                return false;
            };
            let is_hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
            if esc.first() != Some(&b'x') || !esc.get(1).copied().is_some_and(is_hex) || !esc.get(2).copied().is_some_and(is_hex) {
                return false;
            }
            i = i.saturating_add(4);
            continue;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b':')) {
            return false;
        }
        i = i.saturating_add(1);
    }
    true
}

fn is_systemd_service_segment(segment: &str) -> bool {
    is_safe_systemd_cgroup_segment(segment) && segment.ends_with(".service") && segment.len() > ".service".len()
}

/// Returns true iff `text` is a canonical lowercase hyphenated UUIDv7 string (used by manifest
/// validation and strict ephemeral cgroup sweeping).
pub fn is_canonical_uuid_v7(text: &str) -> bool {
    let Ok(parsed) = uuid::Uuid::parse_str(text) else {
        return false;
    };
    parsed.get_version_num() == 7 && parsed.hyphenated().to_string() == text
}

/// Safety cap when reading a `resources.json` manifest from disk.
const MANIFEST_MAX_BYTES: u64 = 16 * 1024;

/// Non-secret GitHub runner identifier stored in `resources.json` for post-crash cleanup retry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubRunnerRef {
    pub scope: RunnerScope,
    pub org: String,
    pub repo: String,
    pub runner_id: u64,
}

/// Non-secret host resources allocated for one GitHub VM build.
/// Never stores secrets (`jit_config`, licence XML, keys, or `machine-id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunResources {
    pub schema_version: u32,
    pub run_id: String,
    pub short_id: String,
    pub uid: u32,
    pub gid: u32,
    pub netns: String,
    pub veth_host: String,
    pub veth_guest: String,
    pub host_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
    pub cgroup: String,
    /// Unix timestamp (seconds) after which the separate `rask-host watch` command kills this VM.
    pub deadline_unix_secs: u64,
    pub github_runner: Option<GithubRunnerRef>,
    /// Set once local VM/network/cgroup teardown succeeded and only GitHub runner deletion remains.
    #[serde(default)]
    pub local_cleaned: bool,
}

#[derive(Debug, Error)]
pub enum ResourceError {
    #[error("ERROR: cannot {action} {}: {error}. To fix: check file permissions and ownership on the host.", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: host ID range conflict in {}: {detail} overlaps Rask's reserved UID/GID range {UID_RANGE_START}..{UID_RANGE_END_EXCLUSIVE}. To fix: move the conflicting host user, group, or subuid/subgid mapping outside {UID_RANGE_START}..{UID_RANGE_END_EXCLUSIVE}.", path.display())]
    UidRangeOverlap { path: PathBuf, detail: String },
    #[error("ERROR: cannot parse {} line {line}: {why}. To fix: repair the malformed entry in {}.", path.display(), path.display())]
    InvalidIdFile { path: PathBuf, line: usize, why: String },
    #[error("ERROR: invalid run_id '{run_id}': {why}. To fix: this is an internal Rask error; report it with the full log.")]
    InvalidRunId { run_id: String, why: String },
    #[error("ERROR: invalid resource manifest {}: {why}. To fix: inspect the run folder and remove any corrupt manifest after verifying no VM resources remain.", path.display())]
    InvalidManifest { path: PathBuf, why: String },
    #[error(
        "ERROR: no free {what} left in Rask's per-build pool ({in_use} in use, {quarantined} quarantined; UID range {UID_RANGE_START}..{UID_RANGE_END_EXCLUSIVE}, /30 subnet indices {SUBNET_FIRST_INDEX}..={SUBNET_LAST_INDEX}). To fix: inspect quarantined runs and restart rask-host."
    )]
    PoolExhausted { what: &'static str, in_use: usize, quarantined: usize },
}

/// Rotating allocator for per-build numeric UIDs/GIDs and `/30` subnets.
/// Rotates monotonically so consecutive builds do not immediately reuse the same UID or IP,
/// and supports quarantining any UID/subnet whose cgroup failed to reach zero processes.
pub struct ResourcePool {
    cgroup_parent: String,
    next_uid_offset: u32,
    next_subnet_index: u16,
    in_use_uids: HashSet<u32>,
    in_use_subnets: HashSet<u16>,
    in_use_short_ids: HashSet<String>,
    quarantined_uids: HashSet<u32>,
    quarantined_subnets: HashSet<u16>,
    quarantined_short_ids: HashSet<String>,
    quarantined_run_ids: HashSet<String>,
}

impl ResourcePool {
    pub fn new(cgroup_parent: String) -> Self {
        Self {
            cgroup_parent,
            next_uid_offset: 0,
            next_subnet_index: SUBNET_FIRST_INDEX,
            in_use_uids: HashSet::new(),
            in_use_subnets: HashSet::new(),
            in_use_short_ids: HashSet::new(),
            quarantined_uids: HashSet::new(),
            quarantined_subnets: HashSet::new(),
            quarantined_short_ids: HashSet::new(),
            quarantined_run_ids: HashSet::new(),
        }
    }

    pub fn cgroup_parent(&self) -> &str {
        &self.cgroup_parent
    }

    pub fn allocate(&mut self, run_id: &str, deadline_unix_secs: u64, github_runner: Option<GithubRunnerRef>) -> Result<RunResources, ResourceError> {
        let Some(short_tail) = short_id_from_run_id(run_id) else {
            return Err(ResourceError::InvalidRunId {
                run_id: run_id.to_owned(),
                why: String::from("cannot derive 8-hex short_id"),
            });
        };
        let short_id = short_tail.to_owned();
        if self.in_use_short_ids.contains(&short_id) || self.quarantined_short_ids.contains(&short_id) {
            return Err(ResourceError::PoolExhausted {
                what: "ephemeral short_id",
                in_use: self.in_use_short_ids.len(),
                quarantined: self.quarantined_short_ids.len(),
            });
        }

        let uid = self.next_free_uid()?;
        let subnet_index = self.next_free_subnet()?;
        let (host_ip, guest_ip) = ips_for_subnet(subnet_index);

        let resources = RunResources {
            schema_version: SCHEMA_VERSION,
            run_id: run_id.to_owned(),
            short_id: short_id.clone(),
            uid,
            gid: uid,
            netns: format!("{NETNS_PREFIX}{short_id}"),
            veth_host: format!("rj{short_id}h"),
            veth_guest: format!("rj{short_id}g"),
            host_ip,
            guest_ip,
            cgroup: format!("{}/{run_id}", self.cgroup_parent),
            deadline_unix_secs,
            github_runner,
            local_cleaned: false,
        };
        if let Err(ResourceError::InvalidManifest { why, .. }) = resources.validate(Path::new(MANIFEST_FILE)) {
            return Err(ResourceError::InvalidRunId { run_id: run_id.to_owned(), why });
        }

        self.in_use_uids.insert(uid);
        self.in_use_subnets.insert(subnet_index);
        self.in_use_short_ids.insert(short_id);
        Ok(resources)
    }

    pub fn release(&mut self, resources: &RunResources) {
        self.in_use_uids.remove(&resources.uid);
        if let Some(index) = subnet_index_of(resources.host_ip) {
            self.in_use_subnets.remove(&index);
        }
        self.in_use_short_ids.remove(&resources.short_id);
    }

    pub fn quarantine(&mut self, resources: &RunResources) {
        self.release(resources);
        self.quarantined_uids.insert(resources.uid);
        if let Some(index) = subnet_index_of(resources.host_ip) {
            self.quarantined_subnets.insert(index);
        }
        self.quarantined_short_ids.insert(resources.short_id.clone());
        self.quarantined_run_ids.insert(resources.run_id.clone());
    }

    pub fn has_quarantined(&self) -> bool {
        !self.quarantined_uids.is_empty() || !self.quarantined_subnets.is_empty() || !self.quarantined_short_ids.is_empty() || !self.quarantined_run_ids.is_empty()
    }

    pub fn quarantined_run_ids(&self) -> &HashSet<String> {
        &self.quarantined_run_ids
    }

    pub fn quarantined_short_ids(&self) -> &HashSet<String> {
        &self.quarantined_short_ids
    }

    fn next_free_uid(&mut self) -> Result<u32, ResourceError> {
        let count = UID_RANGE_END_EXCLUSIVE.saturating_sub(UID_RANGE_START);
        for _ in 0..count {
            let offset = self.next_uid_offset;
            let next = offset.saturating_add(1);
            self.next_uid_offset = if next >= count { 0 } else { next };
            let candidate = UID_RANGE_START.saturating_add(offset);
            if !self.in_use_uids.contains(&candidate) && !self.quarantined_uids.contains(&candidate) {
                return Ok(candidate);
            }
        }
        Err(ResourceError::PoolExhausted {
            what: "numeric UID/GID",
            in_use: self.in_use_uids.len(),
            quarantined: self.quarantined_uids.len(),
        })
    }

    fn next_free_subnet(&mut self) -> Result<u16, ResourceError> {
        let count = SUBNET_LAST_INDEX.saturating_sub(SUBNET_FIRST_INDEX).saturating_add(1);
        for _ in 0..count {
            let candidate = self.next_subnet_index;
            self.next_subnet_index = if candidate >= SUBNET_LAST_INDEX { SUBNET_FIRST_INDEX } else { candidate.saturating_add(1) };
            if !self.in_use_subnets.contains(&candidate) && !self.quarantined_subnets.contains(&candidate) {
                return Ok(candidate);
            }
        }
        Err(ResourceError::PoolExhausted {
            what: "/30 VM subnet",
            in_use: self.in_use_subnets.len(),
            quarantined: self.quarantined_subnets.len(),
        })
    }
}

fn ips_for_subnet(subnet_index: u16) -> (Ipv4Addr, Ipv4Addr) {
    let base = subnet_index.saturating_mul(4);
    let host = base.saturating_add(1);
    let guest = base.saturating_add(2);
    let [h2, h3] = host.to_be_bytes();
    let [g2, g3] = guest.to_be_bytes();
    (Ipv4Addr::new(172, 16, h2, h3), Ipv4Addr::new(172, 16, g2, g3))
}

fn subnet_index_of(host_ip: Ipv4Addr) -> Option<u16> {
    let [first, second, third, fourth] = host_ip.octets();
    if first != 172 || second != 16 {
        return None;
    }
    let host_offset = u16::from_be_bytes([third, fourth]);
    if (host_offset & 3) != 1 {
        return None;
    }
    Some(host_offset >> 2)
}

/// Verifies at startup that Rask's numeric UID/GID range (`1_000_000..1_065_536`) does not overlap
/// any existing host user, group, or subordinate ID range.
pub fn verify_host_id_range() -> Result<(), ResourceError> {
    verify_id_range_files(Path::new("/etc/passwd"), Path::new("/etc/group"), Path::new("/etc/subuid"), Path::new("/etc/subgid"))
}

fn verify_id_range_files(passwd_path: &Path, group_path: &Path, subuid_path: &Path, subgid_path: &Path) -> Result<(), ResourceError> {
    check_colon_id_file(passwd_path, &[2, 3], true)?;
    check_colon_id_file(group_path, &[2], true)?;
    check_subid_file(subuid_path)?;
    check_subid_file(subgid_path)?;
    Ok(())
}

/// Checks `/etc/passwd` or `/etc/group` lines for any numeric UID/GID inside Rask's range.
fn check_colon_id_file(path: &Path, columns: &[usize], required: bool) -> Result<(), ResourceError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if !required && error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ResourceError::Io {
                action: "read",
                path: path.to_owned(),
                error,
            });
        }
    };

    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = index.saturating_add(1);
        let mut entry_name = "<unknown>";
        for (col_idx, field) in line.split(':').enumerate() {
            if col_idx == 0 {
                entry_name = field;
            }
            if !columns.contains(&col_idx) {
                continue;
            }
            let id = match field.parse::<u32>() {
                Ok(id) => id,
                Err(error) => {
                    return Err(ResourceError::InvalidIdFile {
                        path: path.to_owned(),
                        line: line_no,
                        why: format!("column {} ('{field}') is not a valid ID: {error}", col_idx.saturating_add(1)),
                    });
                }
            };
            if (UID_RANGE_START..UID_RANGE_END_EXCLUSIVE).contains(&id) {
                return Err(ResourceError::UidRangeOverlap {
                    path: path.to_owned(),
                    detail: format!("line {line_no} ('{entry_name}', id {id})"),
                });
            }
        }
    }
    Ok(())
}

/// Checks `/etc/subuid` or `/etc/subgid` (`name:start:count`) for any overlap with Rask's range.
fn check_subid_file(path: &Path) -> Result<(), ResourceError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ResourceError::Io {
                action: "read",
                path: path.to_owned(),
                error,
            });
        }
    };

    let rask_start = u64::from(UID_RANGE_START);
    let rask_end = u64::from(UID_RANGE_END_EXCLUSIVE);

    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = index.saturating_add(1);
        let mut parts = line.split(':');
        let (Some(name), Some(start_str), Some(count_str)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(ResourceError::InvalidIdFile {
                path: path.to_owned(),
                line: line_no,
                why: String::from("expected 'name:start:count'"),
            });
        };
        let start = match start_str.parse::<u64>() {
            Ok(start) => start,
            Err(error) => {
                return Err(ResourceError::InvalidIdFile {
                    path: path.to_owned(),
                    line: line_no,
                    why: format!("start '{start_str}' is not a valid integer: {error}"),
                });
            }
        };
        let count = match count_str.parse::<u64>() {
            Ok(count) => count,
            Err(error) => {
                return Err(ResourceError::InvalidIdFile {
                    path: path.to_owned(),
                    line: line_no,
                    why: format!("count '{count_str}' is not a valid integer: {error}"),
                });
            }
        };
        if count == 0 {
            continue;
        }
        let end = start.saturating_add(count);
        if start < rask_end && end > rask_start {
            return Err(ResourceError::UidRangeOverlap {
                path: path.to_owned(),
                detail: format!("line {line_no} ('{name}', {start}..{end})"),
            });
        }
    }
    Ok(())
}

/// Atomically writes `runs/<run-id>/resources.json` (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0600,
/// `fsync`, rename, and parent-dir `fsync`) before creating OS resources.
pub fn write_manifest(run_dir: &Path, resources: &RunResources) -> Result<PathBuf, ResourceError> {
    let final_path = run_dir.join(MANIFEST_FILE);
    resources.validate(&final_path)?;
    let tmp_path = run_dir.join(format!("{MANIFEST_FILE}.tmp"));
    let json = match serde_json::to_string_pretty(resources) {
        Ok(json) => json,
        Err(error) => {
            return Err(ResourceError::InvalidManifest {
                path: final_path,
                why: format!("cannot serialize manifest: {error}"),
            });
        }
    };

    let fd = match open(&tmp_path, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::RUSR | Mode::WUSR) {
        Ok(fd) => fd,
        Err(error) => {
            return Err(ResourceError::Io {
                action: "create temporary manifest",
                path: tmp_path,
                error: io::Error::from_raw_os_error(error.raw_os_error()),
            });
        }
    };
    let mut file = File::from(fd);
    if let Err(error) = file.write_all(json.as_bytes()) {
        drop(file);
        remove_temp_manifest(&tmp_path);
        return Err(ResourceError::Io {
            action: "write temporary manifest",
            path: tmp_path,
            error,
        });
    }
    if let Err(error) = file.sync_all() {
        drop(file);
        remove_temp_manifest(&tmp_path);
        return Err(ResourceError::Io {
            action: "fsync temporary manifest",
            path: tmp_path,
            error,
        });
    }
    drop(file);

    if let Err(error) = fs::rename(&tmp_path, &final_path) {
        remove_temp_manifest(&tmp_path);
        return Err(ResourceError::Io {
            action: "rename manifest into place",
            path: final_path,
            error,
        });
    }
    sync_dir(run_dir)?;
    Ok(final_path)
}

fn remove_temp_manifest(tmp_path: &Path) {
    util::remove_file_if_exists(tmp_path, "temporary manifest");
}

/// Removes `runs/<run-id>/resources.json` after teardown succeeds and fsyncs the run folder.
pub fn remove_manifest(run_dir: &Path) -> Result<(), ResourceError> {
    let path = run_dir.join(MANIFEST_FILE);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ResourceError::Io {
                action: "remove manifest",
                path,
                error,
            });
        }
    }
    sync_dir(run_dir)
}

fn sync_dir(dir: &Path) -> Result<(), ResourceError> {
    util::sync_dir(dir).map_err(|error| ResourceError::Io {
        action: "fsync folder",
        path: dir.to_owned(),
        error,
    })
}

/// Reads and strictly validates `runs/<run-id>/resources.json` without following symlinks.
/// Returns `Ok(None)` when the run folder has no manifest.
pub fn read_manifest(run_dir: &Path) -> Result<Option<RunResources>, ResourceError> {
    let path = run_dir.join(MANIFEST_FILE);
    let fd = match open(&path, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(ResourceError::InvalidManifest {
                path,
                why: "manifest is a symbolic link".to_owned(),
            });
        }
        Err(error) => {
            return Err(ResourceError::Io {
                action: "open",
                path,
                error: io::Error::from_raw_os_error(error.raw_os_error()),
            });
        }
    };

    let file = File::from(fd);
    let metadata = file.metadata().map_err(|error| ResourceError::Io {
        action: "stat",
        path: path.clone(),
        error,
    })?;
    if !metadata.is_file() {
        return Err(ResourceError::InvalidManifest {
            path,
            why: "manifest is not a regular file".to_owned(),
        });
    }
    let expected_uid = geteuid().as_raw();
    if metadata.uid() != expected_uid {
        return Err(ResourceError::InvalidManifest {
            path,
            why: format!("manifest is owned by uid {}, expected uid {expected_uid}", metadata.uid()),
        });
    }
    if metadata.len() > MANIFEST_MAX_BYTES {
        return Err(ResourceError::InvalidManifest {
            path,
            why: format!("manifest size {} bytes exceeds {} byte limit", metadata.len(), MANIFEST_MAX_BYTES),
        });
    }

    let mut bytes = Vec::new();
    let max_read = MANIFEST_MAX_BYTES.saturating_add(1);
    if let Err(error) = file.take(max_read).read_to_end(&mut bytes) {
        return Err(ResourceError::Io { action: "read", path, error });
    }
    if bytes.len() as u64 > MANIFEST_MAX_BYTES {
        return Err(ResourceError::InvalidManifest {
            path,
            why: format!("manifest size exceeds {MANIFEST_MAX_BYTES} byte limit"),
        });
    }
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            return Err(ResourceError::InvalidManifest {
                path,
                why: format!("manifest is not valid UTF-8: {error}"),
            });
        }
    };
    let manifest: RunResources = match serde_json::from_str(&text) {
        Ok(manifest) => manifest,
        Err(error) => {
            return Err(ResourceError::InvalidManifest {
                path,
                why: format!("invalid JSON: {error}"),
            });
        }
    };
    manifest.validate(&path)?;
    if run_dir.file_name() != Some(OsStr::new(&manifest.run_id)) {
        return Err(ResourceError::InvalidManifest {
            path,
            why: format!("manifest run_id '{}' does not match run folder name '{}'", manifest.run_id, run_dir.display()),
        });
    }
    Ok(Some(manifest))
}

impl RunResources {
    /// Returns the validated parent cgroup directory portion of `self.cgroup` (before `/<run_id>`).
    pub fn cgroup_parent(&self) -> Option<&str> {
        self.cgroup.rsplit_once('/').map(|(parent, _)| parent).filter(|parent| is_valid_cgroup_parent(parent))
    }

    /// Checks that every identifier, range, and prefix in the manifest is valid before any
    /// teardown command (`ip`, `nft`, `conntrack`, `cgroup.kill`) touches the host.
    pub fn validate(&self, path: &Path) -> Result<(), ResourceError> {
        let invalid = |why: String| ResourceError::InvalidManifest { path: path.to_owned(), why };
        if self.schema_version != SCHEMA_VERSION {
            return Err(invalid(format!("unsupported schema_version {}, expected {SCHEMA_VERSION}", self.schema_version)));
        }
        let parsed_uuid = match uuid::Uuid::parse_str(&self.run_id) {
            Ok(parsed) => parsed,
            Err(error) => {
                return Err(invalid(format!("run_id '{}' is not a valid UUID: {error}", self.run_id)));
            }
        };
        if parsed_uuid.get_version_num() != 7 {
            return Err(invalid(format!("run_id '{}' is UUID version {}, expected 7", self.run_id, parsed_uuid.get_version_num())));
        }
        let canonical = parsed_uuid.hyphenated().to_string();
        if self.run_id != canonical {
            return Err(invalid(format!("run_id '{}' must be canonical lowercase hyphenated UUID '{canonical}'", self.run_id)));
        }

        let Some(expected_short) = short_id_from_run_id(&self.run_id) else {
            return Err(invalid(format!("cannot derive short_id from run_id '{}'", self.run_id)));
        };
        if self.short_id != expected_short {
            return Err(invalid(format!("short_id '{}' does not match run_id tail '{expected_short}'", self.short_id)));
        }

        if self.uid != self.gid {
            return Err(invalid(format!("uid {} does not match gid {}", self.uid, self.gid)));
        }
        if !(UID_RANGE_START..UID_RANGE_END_EXCLUSIVE).contains(&self.uid) {
            return Err(invalid(format!("uid {} is outside Rask's range {}..{}", self.uid, UID_RANGE_START, UID_RANGE_END_EXCLUSIVE)));
        }

        let expected_netns = format!("{NETNS_PREFIX}{}", self.short_id);
        if self.netns != expected_netns {
            return Err(invalid(format!("netns '{}' must be '{expected_netns}'", self.netns)));
        }
        let expected_veth_host = format!("rj{}h", self.short_id);
        if self.veth_host != expected_veth_host {
            return Err(invalid(format!("veth_host '{}' must be '{expected_veth_host}'", self.veth_host)));
        }
        let expected_veth_guest = format!("rj{}g", self.short_id);
        if self.veth_guest != expected_veth_guest {
            return Err(invalid(format!("veth_guest '{}' must be '{expected_veth_guest}'", self.veth_guest)));
        }

        let Some(subnet_index) = subnet_index_of(self.host_ip) else {
            return Err(invalid(format!("host_ip {} is not a .1 host address inside 172.16.0.0/16", self.host_ip)));
        };
        if !(SUBNET_FIRST_INDEX..=SUBNET_LAST_INDEX).contains(&subnet_index) {
            return Err(invalid(format!("host_ip {} is in reserved subnet index {subnet_index}", self.host_ip)));
        }
        let (_, expected_guest) = ips_for_subnet(subnet_index);
        if self.guest_ip != expected_guest {
            return Err(invalid(format!("guest_ip {} does not match host_ip {} (expected {expected_guest})", self.guest_ip, self.host_ip)));
        }

        let Some((cgroup_parent, cgroup_leaf)) = self.cgroup.rsplit_once('/') else {
            return Err(invalid(format!("cgroup '{}' must be '<parent>/{}'", self.cgroup, self.run_id)));
        };
        if cgroup_leaf != self.run_id || !is_valid_cgroup_parent(cgroup_parent) {
            return Err(invalid(format!(
                "cgroup '{}' must be '{CGROUP_PARENT}/{}' or '<systemd-service>/{CGROUP_PARENT}/{}'",
                self.cgroup, self.run_id, self.run_id
            )));
        }
        if self.deadline_unix_secs == 0 {
            return Err(invalid(String::from("deadline_unix_secs must be > 0")));
        }

        if let Some(runner) = &self.github_runner
            && (!is_github_slug(&runner.org) || !is_github_slug(&runner.repo) || runner.runner_id == 0)
        {
            return Err(invalid(String::from("github_runner must have valid org/repo slugs and runner_id > 0")));
        }
        Ok(())
    }
}

/// Extracts the last 8 lowercase hex characters of a UUIDv7 string (random tail, not timestamp).
fn short_id_from_run_id(run_id: &str) -> Option<&str> {
    let start = run_id.len().checked_sub(8)?;
    let tail = run_id.get(start..)?;
    if tail.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        Some(tail)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_dir(name: &str) -> Result<crate::util::test_support::TestDir, String> {
        crate::util::test_support::TestDir::new(&format!("resources-{name}"))
    }

    fn expect_error<T, E: std::fmt::Display>(result: Result<T, E>, label: &str) -> Result<String, String> {
        match result {
            Ok(_) => Err(format!("expected error ({label}), got Ok")),
            Err(error) => Ok(error.to_string()),
        }
    }

    fn sample_manifest() -> RunResources {
        RunResources {
            schema_version: SCHEMA_VERSION,
            run_id: "017f22e2-79b0-7cc3-98c4-dc0c0c07398f".to_owned(),
            short_id: "0c07398f".to_owned(),
            uid: UID_RANGE_START,
            gid: UID_RANGE_START,
            netns: "rask-job-0c07398f".to_owned(),
            veth_host: "rj0c07398fh".to_owned(),
            veth_guest: "rj0c07398fg".to_owned(),
            host_ip: Ipv4Addr::new(172, 16, 0, 5),
            guest_ip: Ipv4Addr::new(172, 16, 0, 6),
            cgroup: "rask-jobs/017f22e2-79b0-7cc3-98c4-dc0c0c07398f".to_owned(),
            deadline_unix_secs: 1_800_000_000,
            github_runner: Some(GithubRunnerRef {
                scope: RunnerScope::Repo,
                org: "studio".to_owned(),
                repo: "game".to_owned(),
                runner_id: 42,
            }),
            local_cleaned: false,
        }
    }

    // Startup ID range check passes on clean files and rejects any overlap or malformed entry.
    #[test]
    fn id_range_check_accepts_disjoint_and_rejects_overlap() -> Result<(), String> {
        let dir = temp_dir("id-range")?;
        let passwd = dir.join("passwd");
        let group = dir.join("group");
        let subuid = dir.join("subuid");
        let subgid = dir.join("subgid");

        fs::write(&passwd, "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n").map_err(|e| e.to_string())?;
        fs::write(&group, "root:x:0:\nalice:x:1000:\n").map_err(|e| e.to_string())?;
        fs::write(&subuid, "alice:100000:65536\n").map_err(|e| e.to_string())?;
        // Missing subgid is allowed on minimal hosts.
        verify_id_range_files(&passwd, &group, &subuid, &subgid).map_err(|e| e.to_string())?;

        // Overlapping subuid must fail.
        fs::write(&subuid, "other:999000:2000\n").map_err(|e| e.to_string())?;
        let err = expect_error(verify_id_range_files(&passwd, &group, &subuid, &subgid), "subuid overlap")?;
        assert!(err.contains("overlaps Rask's reserved UID/GID range"));

        // Restore subuid, inject conflicting passwd UID.
        fs::write(&subuid, "alice:100000:65536\n").map_err(|e| e.to_string())?;
        fs::write(&passwd, "conflict:x:1000005:1000::/:/bin/false\n").map_err(|e| e.to_string())?;
        let err = expect_error(verify_id_range_files(&passwd, &group, &subuid, &subgid), "passwd overlap")?;
        assert!(err.contains("conflict"));

        // Unparseable passwd UID must fail explicitly instead of being ignored.
        fs::write(&passwd, "broken:x:notanumber:1000::/:/bin/false\n").map_err(|e| e.to_string())?;
        let err = expect_error(verify_id_range_files(&passwd, &group, &subuid, &subgid), "malformed passwd id")?;
        assert!(err.contains("not a valid ID"));
        Ok(())
    }

    // Valid manifest round-trips cleanly; missing manifest returns Ok(None).
    #[test]
    fn read_manifest_accepts_valid_and_handles_missing() -> Result<(), String> {
        let root = temp_dir("valid-manifest")?;
        let expected = sample_manifest();
        let run_dir = root.join(&expected.run_id);
        fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        assert_eq!(read_manifest(&run_dir).map_err(|e| e.to_string())?, None);

        let json = serde_json::to_string_pretty(&expected).map_err(|e| e.to_string())?;
        assert!(json.contains(r#""scope": "repo""#), "{json}");
        fs::write(run_dir.join(MANIFEST_FILE), json).map_err(|e| e.to_string())?;

        let loaded = read_manifest(&run_dir).map_err(|e| e.to_string())?;
        assert_eq!(loaded, Some(expected));

        // Org scope also preserves its lowercase "org" JSON spelling.
        let mut org_manifest = sample_manifest();
        if let Some(runner) = &mut org_manifest.github_runner {
            runner.scope = RunnerScope::Org;
        }
        let org_json = serde_json::to_string_pretty(&org_manifest).map_err(|e| e.to_string())?;
        assert!(org_json.contains(r#""scope": "org""#), "{org_json}");
        fs::write(run_dir.join(MANIFEST_FILE), org_json).map_err(|e| e.to_string())?;
        assert_eq!(read_manifest(&run_dir).map_err(|e| e.to_string())?, Some(org_manifest));
        Ok(())
    }

    // Manifest reader refuses symlinks, folder/run_id mismatch, non-canonical UUID, bad slugs, and reserved subnets.
    #[test]
    fn read_manifest_rejects_symlink_and_tampered_fields() -> Result<(), String> {
        let root = temp_dir("bad-manifest")?;
        let sample = sample_manifest();
        let dir = root.join(&sample.run_id);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

        let target = dir.join("other.json");
        fs::write(&target, "{}").map_err(|e| e.to_string())?;
        symlink(&target, dir.join(MANIFEST_FILE)).map_err(|e| e.to_string())?;
        let err = expect_error(read_manifest(&dir), "symlink refusal")?;
        assert!(err.contains("symbolic link"));
        fs::remove_file(dir.join(MANIFEST_FILE)).map_err(|e| e.to_string())?;

        // Reserved tap0 subnet (172.16.0.1 / 172.16.0.2) must be rejected.
        let mut bad = sample_manifest();
        bad.host_ip = Ipv4Addr::new(172, 16, 0, 1);
        bad.guest_ip = Ipv4Addr::new(172, 16, 0, 2);
        fs::write(dir.join(MANIFEST_FILE), serde_json::to_string(&bad).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let err = expect_error(read_manifest(&dir), "reserved subnet rejection")?;
        assert!(err.contains("reserved subnet"));

        // Non-ephemeral netns name must be rejected.
        let mut bad_ns = sample_manifest();
        bad_ns.netns = "rask-vm".to_owned();
        fs::write(dir.join(MANIFEST_FILE), serde_json::to_string(&bad_ns).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let err = expect_error(read_manifest(&dir), "bad netns rejection")?;
        assert!(err.contains("netns"));

        // Non-canonical UUIDv7 (uppercase) must be rejected.
        let mut bad_uuid = sample_manifest();
        bad_uuid.run_id = bad_uuid.run_id.to_uppercase();
        fs::write(dir.join(MANIFEST_FILE), serde_json::to_string(&bad_uuid).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let err = expect_error(read_manifest(&dir), "uppercase uuid rejection")?;
        assert!(err.contains("canonical lowercase"));

        // Path traversal in github_runner.org must be rejected.
        let mut bad_slug = sample_manifest();
        if let Some(runner) = &mut bad_slug.github_runner {
            runner.org = "../evil".to_owned();
        }
        fs::write(dir.join(MANIFEST_FILE), serde_json::to_string(&bad_slug).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let err = expect_error(read_manifest(&dir), "bad github_runner slug")?;
        assert!(err.contains("valid org/repo slugs"));

        // Invalid github_runner.scope JSON spelling (unknown or wrong case) must be rejected.
        let valid_json = serde_json::to_string(&sample).map_err(|e| e.to_string())?;
        for bad_scope in [r#""scope":"enterprise""#, r#""scope":"Org""#] {
            let tampered = valid_json.replace(r#""scope":"repo""#, bad_scope);
            fs::write(dir.join(MANIFEST_FILE), tampered).map_err(|e| e.to_string())?;
            let err = expect_error(read_manifest(&dir), bad_scope)?;
            assert!(err.contains("invalid JSON"), "{err}");
        }

        // Folder name mismatch must be rejected.
        let wrong_dir = root.join("017f22e2-79b0-7cc3-98c4-dc0c0c000099");
        fs::create_dir_all(&wrong_dir).map_err(|e| e.to_string())?;
        fs::write(wrong_dir.join(MANIFEST_FILE), serde_json::to_string(&sample).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let err = expect_error(read_manifest(&wrong_dir), "run_dir mismatch")?;
        assert!(err.contains("does not match run folder name"));
        Ok(())
    }

    // Pool rotates UIDs and /30 subnets monotonically, respects quarantine, and write/remove_manifest round-trip.
    #[test]
    fn pool_rotates_and_manifest_writes_atomically() -> Result<(), String> {
        let mut pool = ResourcePool::new(CGROUP_PARENT.to_owned());
        let first = pool.allocate("017f22e2-79b0-7cc3-98c4-dc0c0c000001", 1_800_000_000, None).map_err(|e| e.to_string())?;
        let second = pool.allocate("017f22e2-79b0-7cc3-98c4-dc0c0c000002", 1_800_000_000, None).map_err(|e| e.to_string())?;
        assert_eq!(first.uid, UID_RANGE_START);
        assert_eq!(second.uid, UID_RANGE_START.saturating_add(1));
        assert_eq!(first.host_ip, Ipv4Addr::new(172, 16, 0, 5));
        assert_eq!(first.guest_ip, Ipv4Addr::new(172, 16, 0, 6));
        assert_eq!(second.host_ip, Ipv4Addr::new(172, 16, 0, 9));
        assert_eq!(second.guest_ip, Ipv4Addr::new(172, 16, 0, 10));

        pool.quarantine(&first);
        // Quarantined short_id must not be re-allocated.
        let err = expect_error(pool.allocate("017f22e2-79b0-7cc3-98c4-dc0c0c000001", 1_800_000_000, None), "quarantined short_id")?;
        assert!(err.contains("short_id"));

        pool.release(&second);
        let third = pool.allocate("017f22e2-79b0-7cc3-98c4-dc0c0c000003", 1_800_000_000, None).map_err(|e| e.to_string())?;
        assert_eq!(third.uid, UID_RANGE_START.saturating_add(2));
        assert_eq!(third.host_ip, Ipv4Addr::new(172, 16, 0, 13));

        let root = temp_dir("atomic-manifest")?;
        let dir = root.join(&third.run_id);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let written = write_manifest(&dir, &third).map_err(|e| e.to_string())?;
        assert_eq!(written, dir.join(MANIFEST_FILE));
        assert_eq!(read_manifest(&dir).map_err(|e| e.to_string())?, Some(third));
        remove_manifest(&dir).map_err(|e| e.to_string())?;
        assert_eq!(read_manifest(&dir).map_err(|e| e.to_string())?, None);
        Ok(())
    }

    // Detects delegated systemd service cgroup from /proc/self/cgroup (DelegateSubgroup=host),
    // supports systemd \xHH escaped slice names, warns when DelegateSubgroup is missing, and
    // falls back to standalone `rask-jobs` outside systemd.
    #[test]
    fn cgroup_parent_detection_and_validation() -> Result<(), String> {
        assert_eq!(
            cgroup_parent_from_proc_cgroup("0::/system.slice/rask-host.service/host\n"),
            (String::from("system.slice/rask-host.service/rask-jobs"), None)
        );
        assert_eq!(
            cgroup_parent_from_proc_cgroup("0::/system.slice/system-rask\\x2dhost.slice/rask-host@prod.service/host\r\n"),
            (String::from("system.slice/system-rask\\x2dhost.slice/rask-host@prod.service/rask-jobs"), None)
        );
        // Without DelegateSubgroup=host, falls back to standalone rask-jobs and emits a clear warning.
        let (fallback, warning) = cgroup_parent_from_proc_cgroup("0::/system.slice/rask-host.service\n");
        assert_eq!(fallback, CGROUP_PARENT);
        let warning = warning.ok_or("expected warning when DelegateSubgroup=host is missing")?;
        assert!(warning.contains("DelegateSubgroup=host"), "{warning}");

        assert_eq!(cgroup_parent_from_proc_cgroup("0::/user.slice/user-0.slice/session-1.scope\n"), (CGROUP_PARENT.to_owned(), None));
        assert_eq!(cgroup_parent_from_proc_cgroup("0::/../rask-host.service/host\n"), (CGROUP_PARENT.to_owned(), None));
        assert_eq!(cgroup_parent_from_proc_cgroup("0::/.service/host\n"), (CGROUP_PARENT.to_owned(), None));
        assert_eq!(cgroup_parent_from_proc_cgroup("0::/system.slice/..service/host\n"), (CGROUP_PARENT.to_owned(), None));
        assert_eq!(cgroup_parent_from_proc_cgroup(""), (CGROUP_PARENT.to_owned(), None));

        assert!(is_valid_cgroup_parent("rask-jobs"));
        assert!(is_valid_cgroup_parent("system.slice/rask-host.service/rask-jobs"));
        assert!(is_valid_cgroup_parent("system.slice/system-rask\\x2dhost.slice/rask-host@prod.service/rask-jobs"));
        assert!(!is_valid_cgroup_parent("system.slice/sshd.service"));
        assert!(!is_valid_cgroup_parent("system.slice/rask-host.service/host"));
        assert!(!is_valid_cgroup_parent("/system.slice/rask-host.service/rask-jobs"));
        assert!(!is_valid_cgroup_parent("system.slice/../rask-host.service/rask-jobs"));
        assert!(!is_valid_cgroup_parent("system.slice/..service/rask-jobs"));
        assert!(!is_valid_cgroup_parent("system.slice/.hidden.service/rask-jobs"));
        assert!(!is_valid_cgroup_parent("system.slice/bad\\escape.service/rask-jobs"));
        assert!(!is_valid_cgroup_parent("user.slice/session-1.scope/rask-jobs"));

        // Delegated systemd cgroup manifest validates and exposes its parent.
        let mut delegated = sample_manifest();
        delegated.cgroup = format!("system.slice/rask-host.service/rask-jobs/{}", delegated.run_id);
        delegated.validate(Path::new(MANIFEST_FILE)).map_err(|e| e.to_string())?;
        assert_eq!(delegated.cgroup_parent(), Some("system.slice/rask-host.service/rask-jobs"));

        // Arbitrary systemd service cgroup without `/rask-jobs/<run_id>` must be rejected.
        let mut evil = sample_manifest();
        evil.cgroup = format!("system.slice/sshd.service/{}", evil.run_id);
        let err = expect_error(evil.validate(Path::new(MANIFEST_FILE)), "non-rask-jobs cgroup")?;
        assert!(err.contains("cgroup"), "{err}");

        let mut wrong_leaf = sample_manifest();
        wrong_leaf.cgroup = String::from("system.slice/rask-host.service/rask-jobs/017f22e2-79b0-7cc3-98c4-dc0c0c000099");
        let err = expect_error(wrong_leaf.validate(Path::new(MANIFEST_FILE)), "mismatched run_id leaf")?;
        assert!(err.contains("cgroup"), "{err}");

        let mut pool = ResourcePool::new(String::from("system.slice/rask-host.service/rask-jobs"));
        let res = pool.allocate("017f22e2-79b0-7cc3-98c4-dc0c0c000077", 1_800_000_000, None).map_err(|e| e.to_string())?;
        assert_eq!(res.cgroup, "system.slice/rask-host.service/rask-jobs/017f22e2-79b0-7cc3-98c4-dc0c0c000077");
        Ok(())
    }
}
