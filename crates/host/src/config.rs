//! GitHub mode configuration (`host.json`).
//!
//! One plain JSON file holds everything `rask-host github` needs: the GitHub organization, the
//! repositories to poll, the GitHub App credentials (private key stays in its own mode-600 file),
//! and optional host paths/timings. Unknown or invalid fields fail on startup with a clear message.

use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default config file path when `--config` is omitted.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/rask/host.json";
/// Default GitHub REST API base URL when `github_api_base` is omitted.
pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";

const DEFAULT_DATA_DIR: &str = "/var/lib/rask";
const DEFAULT_POLL_SECONDS: u64 = 10;
const MIN_POLL_SECONDS: u64 = 1;
const MAX_POLL_SECONDS: u64 = 300;
const MAX_REPOS: usize = 64;

const DEFAULT_VM_VCPUS: u32 = 4;
const MIN_VM_VCPUS: u32 = 1;
const MAX_VM_VCPUS: u32 = 64;

const DEFAULT_VM_MEMORY_MIB: u32 = 12_288;
const MIN_VM_MEMORY_MIB: u32 = 512;
const MAX_VM_MEMORY_MIB: u32 = 262_144;

const DEFAULT_SLOTS: u32 = 1;
const DEFAULT_RUN_LOG_RETENTION_DAYS: u32 = 14;
const MIN_RUN_LOG_RETENTION_DAYS: u32 = 1;
const MAX_RUN_LOG_RETENTION_DAYS: u32 = 3_650;
const DEFAULT_RUN_LOG_MAX_MIB: u64 = 2_048;
const MIN_RUN_LOG_MAX_MIB: u64 = 64;
const MAX_RUN_LOG_MAX_MIB: u64 = 1_048_576;
const DEFAULT_IMAGE_VERSIONS_KEEP: u32 = 2;
const MIN_IMAGE_VERSIONS_KEEP: u32 = 1;
const MAX_IMAGE_VERSIONS_KEEP: u32 = 100;
const DEFAULT_MIN_FREE_MIB: u64 = 10_240;
const MIN_FREE_MIB_LOWER: u64 = 512;
const MIN_FREE_MIB_UPPER: u64 = 1_048_576;
const DEFAULT_S3_CONCURRENCY: u32 = 8;
const MIN_S3_CONCURRENCY: u32 = 1;
const MAX_S3_CONCURRENCY: u32 = 64;
const MAX_S3_PREFIX_LEN: usize = 256;
const MEMINFO_PATH: &str = "/proc/meminfo";
const HOST_RESERVE_MIB: u64 = 2048;
const MIN_VM_OVERHEAD_MIB: u64 = 128;

/// Whether JIT runners are registered at the organization level (default, narrow permission)
/// or repository level (works for personal GitHub accounts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunnerScope {
    Org,
    Repo,
}

/// One explicit TCP egress exception (`"<ipv4>:<port>"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressAllow {
    pub ip: Ipv4Addr,
    pub port: u16,
}

/// Authentication source for S3 storage. Inline secrets in `host.json` are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S3AuthConfig {
    /// Mode-`0600` JSON credentials file (`{ "access_key_id", "secret_access_key", "session_token"? }`).
    File { path: PathBuf },
    /// Opt-in AWS EC2 Instance Metadata Service v2 (`169.254.169.254`); never auto-probed.
    Ec2Imds,
}

/// Validated S3 chunk store configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub path_style: bool,
    pub auth: S3AuthConfig,
    pub concurrency: u32,
}

/// Pluggable remote storage configuration inside `host.json` (forward-compatible for non-S3 backends).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageConfig {
    S3(S3Config),
}

/// Validated settings for `rask-host github`.
#[derive(Debug, PartialEq, Eq)]
pub struct HostConfig {
    /// GitHub organization or personal account name.
    pub org: String,
    pub scope: RunnerScope,
    pub repos: Vec<String>,
    pub app_id: u64,
    pub installation_id: u64,
    pub private_key_path: PathBuf,
    /// GitHub REST API base URL (`https://...`, or `http://127.0.0.1:<port>` for local soak tests).
    pub github_api_base: String,
    pub data_dir: PathBuf,
    pub poll_seconds: u64,
    /// Explicit private-network TCP destinations allowed before the private-range drop.
    pub egress_allow: Vec<EgressAllow>,
    /// Number of vCPUs given to each Firecracker VM.
    pub vm_vcpus: u32,
    /// Memory in MiB given to each Firecracker VM.
    pub vm_memory_mib: u32,
    /// Maximum number of simultaneous VMs on this host.
    pub slots: u32,
    /// Days to keep finished run log folders under `runs/` before pruning.
    pub run_log_retention_days: u32,
    /// Maximum total size in MiB of finished run log folders under `runs/`.
    pub run_log_max_mib: u64,
    /// Number of newest versions to retain per image (`1` keeps only the latest).
    pub image_versions_keep: u32,
    /// Minimum free MiB required on `data_dir` before starting a new job.
    pub min_free_mib: u64,
    /// Optional remote storage provider (e.g. S3 chunk sync). `None` keeps 100% local btrfs mode.
    pub storage: Option<StorageConfig>,
}

/// Minimal validated storage config loaded by standalone CLI commands (`images push|pull|gc`,
/// `base push|pull`, `--remote` `images list|delete`) from either a full `host.json` or a
/// storage-only JSON file (no GitHub fields and no `/proc/meminfo` check).
#[cfg(any(feature = "s3", test))]
#[derive(Debug, PartialEq, Eq)]
pub struct StorageOnlyConfig {
    pub data_dir: PathBuf,
    pub storage: StorageConfig,
    pub image_versions_keep: u32,
    pub min_free_mib: u64,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RawS3AuthConfig {
    File { path: PathBuf },
    Ec2Imds {},
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RawStorageConfig {
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        prefix: Option<String>,
        path_style: Option<bool>,
        auth: RawS3AuthConfig,
        concurrency: Option<u32>,
    },
}

/// Raw JSON shape of a storage-only config file (no GitHub fields).
#[cfg(any(feature = "s3", test))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStorageOnlyConfig {
    data_dir: Option<PathBuf>,
    storage: RawStorageConfig,
    image_versions_keep: Option<u32>,
    min_free_mib: Option<u64>,
}

/// Raw JSON shape of `host.json`. `deny_unknown_fields` catches typos on startup.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHostConfig {
    org: String,
    scope: Option<String>,
    repos: Vec<String>,
    app_id: u64,
    installation_id: u64,
    private_key_path: PathBuf,
    github_api_base: Option<String>,
    data_dir: Option<PathBuf>,
    poll_seconds: Option<u64>,
    egress_allow: Option<Vec<String>>,
    vm_vcpus: Option<u32>,
    vm_memory_mib: Option<u32>,
    slots: Option<u32>,
    run_log_retention_days: Option<u32>,
    run_log_max_mib: Option<u64>,
    image_versions_keep: Option<u32>,
    min_free_mib: Option<u64>,
    storage: Option<RawStorageConfig>,
}

/// A configuration error. Every variant says what is wrong, in which file, and how to fix it.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("ERROR: cannot read config file {}: {error}. To fix: create {} or pass --config PATH.", path.display(), path.display())]
    Read {
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: invalid JSON in {}: {error}. To fix: check the syntax and field names in {}.", path.display(), path.display())]
    InvalidJson {
        path: PathBuf,
        #[source]
        error: serde_json::Error,
    },
    #[error("ERROR: invalid field '{field}' in {}: {reason}.", path.display())]
    InvalidField { path: PathBuf, field: &'static str, reason: String },
    #[error("ERROR: cannot determine usable RAM from {MEMINFO_PATH}: {reason}. To fix: mount procfs at /proc and verify that {MEMINFO_PATH} has a valid MemTotal line.")]
    HostMemory { reason: String },
}

/// Reads and validates `host.json` from `path`.
pub fn load(path: &Path) -> Result<HostConfig, ConfigError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => {
            return Err(ConfigError::Read { path: path.to_owned(), error });
        }
    };
    let cfg = parse(path, &text)?;
    let meminfo = match fs::read_to_string(MEMINFO_PATH) {
        Ok(meminfo) => meminfo,
        Err(error) => {
            return Err(ConfigError::HostMemory { reason: error.to_string() });
        }
    };
    let Some(host_mib) = mem_total_mib(&meminfo) else {
        return Err(ConfigError::HostMemory {
            reason: String::from("MemTotal is missing or invalid"),
        });
    };
    check_memory_budget(path, &cfg, host_mib)?;
    Ok(cfg)
}

fn mem_total_mib(meminfo: &str) -> Option<u64> {
    let mut total = None;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = Some(rest);
            break;
        }
    }
    let total = total?;
    let mut fields = total.split_whitespace();
    let raw_kib = fields.next()?;
    let Ok(kib) = raw_kib.parse::<u64>() else {
        return None;
    };
    if kib == 0 || fields.next() != Some("kB") || fields.next().is_some() {
        return None;
    }
    // Linux reports KiB here. Only count whole MiB of usable RAM.
    Some(kib / 1024)
}

fn check_memory_budget(path: &Path, cfg: &HostConfig, host_mib: u64) -> Result<(), ConfigError> {
    let guest_mib = u64::from(cfg.vm_memory_mib);
    let overhead_mib = MIN_VM_OVERHEAD_MIB.max(guest_mib.div_ceil(100));
    let per_slot_mib = guest_mib.saturating_add(overhead_mib);
    let all_slots_mib = u64::from(cfg.slots).saturating_mul(per_slot_mib);
    let required_mib = HOST_RESERVE_MIB.saturating_add(all_slots_mib);
    if required_mib > host_mib {
        return Err(invalid(
            path,
            "slots",
            format!(
                "{} slots at {guest_mib} MiB per VM require {required_mib} MiB including the host reserve and VM overhead, but the host has {host_mib} MiB usable RAM. To fix: lower slots or vm_memory_mib, or use a host with more RAM",
                cfg.slots
            ),
        ));
    }
    Ok(())
}

/// Parses and validates `host.json` from text (used by `load` and unit tests).
pub fn parse(path: &Path, text: &str) -> Result<HostConfig, ConfigError> {
    let raw: RawHostConfig = match serde_json::from_str(text) {
        Ok(raw) => raw,
        Err(error) => {
            return Err(ConfigError::InvalidJson { path: path.to_owned(), error });
        }
    };

    if !is_github_slug(&raw.org) {
        return Err(invalid(
            path,
            "org",
            format!("'{}' is not a plain GitHub organization or user name; use letters, digits, '.', '_' or '-' with no '/'", raw.org),
        ));
    }

    let scope = match raw.scope.as_deref() {
        None | Some("org") => RunnerScope::Org,
        Some("repo") => RunnerScope::Repo,
        Some(other) => {
            return Err(invalid(path, "scope", format!("'{other}' is not valid; use \"org\" (default) or \"repo\" (for personal accounts)")));
        }
    };

    if raw.repos.is_empty() {
        return Err(invalid(path, "repos", String::from("must list at least one repository name in the organization")));
    }
    if raw.repos.len() > MAX_REPOS {
        return Err(invalid(path, "repos", format!("lists {} repositories, maximum is {MAX_REPOS} (polling limit)", raw.repos.len())));
    }
    for (index, repo) in raw.repos.iter().enumerate() {
        if !is_github_slug(repo) {
            return Err(invalid(path, "repos", format!("'{repo}' is not a plain repository name (do not include the org prefix or '/')")));
        }
        for earlier in raw.repos.iter().take(index) {
            if earlier == repo {
                return Err(invalid(path, "repos", format!("'{repo}' is listed twice; list each repository once")));
            }
        }
    }

    if raw.app_id == 0 {
        return Err(invalid(path, "app_id", String::from("must be a positive GitHub App ID (from the App's settings page)")));
    }
    if raw.installation_id == 0 {
        return Err(invalid(path, "installation_id", String::from("must be a positive GitHub App installation ID")));
    }
    if raw.private_key_path.as_os_str().is_empty() {
        return Err(invalid(path, "private_key_path", String::from("must be the path to the GitHub App's .pem private key file")));
    }

    let data_dir = validate_data_dir(path, raw.data_dir)?;
    let poll_seconds = validate_range_or_default(path, "poll_seconds", raw.poll_seconds, MIN_POLL_SECONDS, MAX_POLL_SECONDS, DEFAULT_POLL_SECONDS, "seconds")?;
    let vm_vcpus = validate_range_or_default(path, "vm_vcpus", raw.vm_vcpus, MIN_VM_VCPUS, MAX_VM_VCPUS, DEFAULT_VM_VCPUS, "vCPUs")?;
    let vm_memory_mib = validate_range_or_default(path, "vm_memory_mib", raw.vm_memory_mib, MIN_VM_MEMORY_MIB, MAX_VM_MEMORY_MIB, DEFAULT_VM_MEMORY_MIB, "MiB")?;

    let slots = raw.slots.unwrap_or(DEFAULT_SLOTS);
    if slots == 0 {
        return Err(invalid(path, "slots", String::from("0 is out of range; set at least 1 or omit it to use 1")));
    }

    const MAX_EGRESS_ALLOW: usize = 64;
    let mut egress_allow = Vec::new();
    if let Some(entries) = raw.egress_allow {
        if entries.len() > MAX_EGRESS_ALLOW {
            return Err(invalid(
                path,
                "egress_allow",
                format!(
                    "{} entries exceeds the maximum of {MAX_EGRESS_ALLOW}. To fix: keep at most {MAX_EGRESS_ALLOW} explicit endpoints",
                    entries.len()
                ),
            ));
        }
        for entry in entries {
            egress_allow.push(parse_egress_allow(path, &entry)?);
        }
    }

    let github_api_base = match raw.github_api_base {
        Some(url) => parse_github_api_base(path, &url)?,
        None => DEFAULT_GITHUB_API_BASE.to_owned(),
    };

    let run_log_retention_days = validate_range_or_default(
        path,
        "run_log_retention_days",
        raw.run_log_retention_days,
        MIN_RUN_LOG_RETENTION_DAYS,
        MAX_RUN_LOG_RETENTION_DAYS,
        DEFAULT_RUN_LOG_RETENTION_DAYS,
        "days",
    )?;
    let run_log_max_mib = validate_range_or_default(
        path,
        "run_log_max_mib",
        raw.run_log_max_mib,
        MIN_RUN_LOG_MAX_MIB,
        MAX_RUN_LOG_MAX_MIB,
        DEFAULT_RUN_LOG_MAX_MIB,
        "MiB",
    )?;
    let image_versions_keep = validate_range_or_default(
        path,
        "image_versions_keep",
        raw.image_versions_keep,
        MIN_IMAGE_VERSIONS_KEEP,
        MAX_IMAGE_VERSIONS_KEEP,
        DEFAULT_IMAGE_VERSIONS_KEEP,
        "versions",
    )?;
    let min_free_mib = validate_range_or_default(
        path,
        "min_free_mib",
        raw.min_free_mib,
        MIN_FREE_MIB_LOWER,
        MIN_FREE_MIB_UPPER,
        DEFAULT_MIN_FREE_MIB,
        "MiB",
    )?;
    let storage = match raw.storage {
        Some(raw_storage) => Some(validate_storage(path, raw_storage)?),
        None => None,
    };

    Ok(HostConfig {
        org: raw.org,
        scope,
        repos: raw.repos,
        app_id: raw.app_id,
        installation_id: raw.installation_id,
        private_key_path: raw.private_key_path,
        github_api_base,
        data_dir,
        poll_seconds,
        egress_allow,
        vm_vcpus,
        vm_memory_mib,
        slots,
        run_log_retention_days,
        run_log_max_mib,
        image_versions_keep,
        min_free_mib,
        storage,
    })
}

/// Loads either a full `host.json` or a minimal storage-only JSON (`data_dir` + `storage`)
/// without checking `/proc/meminfo`, so standalone remote commands run cleanly on CI runners.
#[cfg(feature = "s3")]
pub fn load_storage_config(path: &Path) -> Result<StorageOnlyConfig, ConfigError> {
    let text = fs::read_to_string(path).map_err(|error| ConfigError::Read { path: path.to_owned(), error })?;
    parse_storage_config(path, &text)
}

/// Parses either a full `host.json` or a storage-only JSON and requires `"storage"` to be set.
#[cfg(any(feature = "s3", test))]
pub fn parse_storage_config(path: &Path, text: &str) -> Result<StorageOnlyConfig, ConfigError> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|error| ConfigError::InvalidJson { path: path.to_owned(), error })?;
    let has_github_fields = value.as_object().is_some_and(|obj| {
        obj.contains_key("org")
            || obj.contains_key("repos")
            || obj.contains_key("app_id")
            || obj.contains_key("installation_id")
            || obj.contains_key("private_key_path")
    });
    if has_github_fields {
        let cfg = parse(path, text)?;
        let Some(storage) = cfg.storage else {
            return Err(invalid(
                path,
                "storage",
                String::from("is missing; add a \"storage\": { \"type\": \"s3\", ... } section to use remote S3 commands"),
            ));
        };
        return Ok(StorageOnlyConfig {
            data_dir: cfg.data_dir,
            storage,
            image_versions_keep: cfg.image_versions_keep,
            min_free_mib: cfg.min_free_mib,
        });
    }
    let raw: RawStorageOnlyConfig = serde_json::from_str(text).map_err(|error| ConfigError::InvalidJson { path: path.to_owned(), error })?;
    let data_dir = validate_data_dir(path, raw.data_dir)?;
    let image_versions_keep = validate_range_or_default(
        path,
        "image_versions_keep",
        raw.image_versions_keep,
        MIN_IMAGE_VERSIONS_KEEP,
        MAX_IMAGE_VERSIONS_KEEP,
        DEFAULT_IMAGE_VERSIONS_KEEP,
        "versions",
    )?;
    let min_free_mib = validate_range_or_default(
        path,
        "min_free_mib",
        raw.min_free_mib,
        MIN_FREE_MIB_LOWER,
        MIN_FREE_MIB_UPPER,
        DEFAULT_MIN_FREE_MIB,
        "MiB",
    )?;
    let storage = validate_storage(path, raw.storage)?;
    Ok(StorageOnlyConfig {
        data_dir,
        storage,
        image_versions_keep,
        min_free_mib,
    })
}

fn validate_data_dir(path: &Path, raw: Option<PathBuf>) -> Result<PathBuf, ConfigError> {
    match raw {
        Some(dir) if !dir.as_os_str().is_empty() => Ok(dir),
        Some(_) => Err(invalid(path, "data_dir", String::from("must not be empty; omit it to use /var/lib/rask"))),
        None => Ok(PathBuf::from(DEFAULT_DATA_DIR)),
    }
}

fn validate_range_or_default<T: Copy + Ord + std::fmt::Display>(
    path: &Path,
    field: &'static str,
    raw: Option<T>,
    min: T,
    max: T,
    default: T,
    unit: &'static str,
) -> Result<T, ConfigError> {
    match raw {
        Some(val) if (min..=max).contains(&val) => Ok(val),
        Some(val) => Err(invalid(path, field, format!("{val} is out of range; use between {min} and {max} {unit}"))),
        None => Ok(default),
    }
}

/// Validates an S3 endpoint URL and rejects virtual-hosted style (`path_style: false`) on
/// plaintext loopback (`http://`) or IPv4 literal endpoints so requests can never leave loopback
/// over plaintext HTTP (`http://<bucket>.127.0.0.1:<port>`).
pub(crate) fn validate_s3_endpoint_and_style(endpoint: &str, path_style: bool) -> Result<(), String> {
    validate_github_api_base(endpoint)?;
    if !path_style {
        let safe_endpoint = redact_url_for_error(endpoint);
        if endpoint.starts_with("http://") {
            return Err(format!(
                "'{safe_endpoint}' cannot use path_style=false over plaintext http:// because prepending the bucket hostname would leave loopback. To fix: set path_style to true for local loopback endpoints or use https://"
            ));
        }
        if let Some(rest) = endpoint.strip_prefix("https://") {
            let authority = rest.split_once('/').map_or(rest, |(a, _)| a);
            let host = authority.split_once(':').map_or(authority, |(h, _)| h);
            if host.parse::<Ipv4Addr>().is_ok() {
                return Err(format!(
                    "'{safe_endpoint}' cannot use path_style=false with an IPv4 literal host '{host}'. To fix: set path_style to true or use a DNS hostname"
                ));
            }
        }
    }
    Ok(())
}

fn validate_storage(path: &Path, raw: RawStorageConfig) -> Result<StorageConfig, ConfigError> {
    match raw {
        RawStorageConfig::S3 {
            endpoint,
            region,
            bucket,
            prefix,
            path_style,
            auth,
            concurrency,
        } => {
            let path_style = path_style.unwrap_or(true);
            validate_s3_endpoint_and_style(&endpoint, path_style).map_err(|reason| invalid(path, "storage.endpoint", reason))?;
            if !is_valid_s3_region(&region) {
                return Err(invalid(
                    path,
                    "storage.region",
                    format!("'{region}' is not a valid region name; use 1..=64 ASCII letters, digits, and '-' (for example 'us-east-1', 'fsn1', or 'auto')"),
                ));
            }
            if !is_valid_s3_bucket(&bucket) {
                return Err(invalid(
                    path,
                    "storage.bucket",
                    format!("'{bucket}' is not a valid S3 bucket name; use 3..=63 lowercase letters, digits, '.', and '-' starting and ending with a letter or digit"),
                ));
            }
            let prefix = validate_s3_prefix(path, prefix.as_deref().unwrap_or(""))?;
            let auth = match auth {
                RawS3AuthConfig::File { path: cred_path } => {
                    if cred_path.as_os_str().is_empty() {
                        return Err(invalid(
                            path,
                            "storage.auth.path",
                            String::from("must be the path to a mode-0600 S3 credentials JSON file"),
                        ));
                    }
                    S3AuthConfig::File { path: cred_path }
                }
                RawS3AuthConfig::Ec2Imds {} => S3AuthConfig::Ec2Imds,
            };
            let concurrency = validate_range_or_default(
                path,
                "storage.concurrency",
                concurrency,
                MIN_S3_CONCURRENCY,
                MAX_S3_CONCURRENCY,
                DEFAULT_S3_CONCURRENCY,
                "workers",
            )?;
            Ok(StorageConfig::S3(S3Config {
                endpoint,
                region,
                bucket,
                prefix,
                path_style,
                auth,
                concurrency,
            }))
        }
    }
}

fn is_valid_s3_region(region: &str) -> bool {
    let bytes = region.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let Some(&first) = bytes.first() else {
        return false;
    };
    let Some(&last) = bytes.last() else {
        return false;
    };
    first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn is_valid_s3_bucket(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    if !(3..=63).contains(&bytes.len()) || bucket.contains("..") {
        return false;
    }
    let Some(&first) = bytes.first() else {
        return false;
    };
    let Some(&last) = bytes.last() else {
        return false;
    };
    let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    valid_edge(first) && valid_edge(last) && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'-'))
}

fn validate_s3_prefix(path: &Path, raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > MAX_S3_PREFIX_LEN {
        return Err(invalid(
            path,
            "storage.prefix",
            format!("prefix length {} exceeds maximum of {MAX_S3_PREFIX_LEN} bytes", trimmed.len()),
        ));
    }
    for seg in trimmed.split('/') {
        let safe = seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if seg.is_empty() || seg == "." || seg == ".." || !safe {
            return Err(invalid(
                path,
                "storage.prefix",
                format!("'{raw}' has an invalid segment '{seg}'; use plain ASCII path segments without empty, '.', or '..' segments"),
            ));
        }
    }
    Ok(trimmed.to_owned())
}

/// Redacts URL userinfo (`user:pass@host`) and query/fragment values before formatting a
/// rejected URL in config or client errors so accidental inline credentials never reach logs.
pub(crate) fn redact_url_for_error(raw: &str) -> String {
    let had_at = raw.contains('@');
    let without_query = match raw.find(['?', '#']) {
        Some(idx) => {
            let prefix = raw.get(..idx).unwrap_or("");
            format!("{prefix}<redacted>")
        }
        None => raw.to_owned(),
    };
    if !without_query.contains('@') {
        // Fail closed when `@` appeared after `?`/`#` (for example `https://user:sec?ret@host`).
        return if had_at { String::from("<redacted-url>") } else { without_query };
    }
    let (scheme_prefix, rest) = match without_query.split_once("://") {
        Some((scheme, after)) => (format!("{scheme}://"), after),
        None => (String::new(), without_query.as_str()),
    };
    let (authority, tail) = match rest.split_once('/') {
        Some((auth, path)) => (auth, format!("/{path}")),
        None => (rest, String::new()),
    };
    if tail.contains('@') {
        return String::from("<redacted-url>");
    }
    let Some((_, host)) = authority.rsplit_once('@') else {
        return String::from("<redacted-url>");
    };
    if host.contains('@') {
        return String::from("<redacted-url>");
    }
    format!("{scheme_prefix}<redacted>@{host}{tail}")
}

/// Validates `github_api_base`: allows `https://<host>[:<port>][/<prefix>]` or
/// loopback-only `http://127.0.0.1:<port>[/<prefix>]`, forbidding trailing `/`, userinfo (`@`),
/// query/fragment, control characters, non-RFC-3986 ports, unsafe path bytes, and plaintext HTTP
/// to non-loopback hosts. Shared with `GithubClient::new` so the invariant is enforced everywhere.
pub(crate) fn validate_github_api_base(raw: &str) -> Result<(), String> {
    let safe_raw = redact_url_for_error(raw);
    if raw.is_empty() || raw.ends_with('/') || raw.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '@' | '\\')) {
        return Err(format!(
            "'{safe_raw}' must be an https:// URL (or http://127.0.0.1:<port> for local tests) with no trailing '/', query, fragment, userinfo, or whitespace"
        ));
    }

    let (is_http_loopback, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (true, rest)
    } else {
        return Err(format!("'{safe_raw}' must start with 'https://' (or 'http://127.0.0.1:<port>' for local tests)"));
    };

    let (authority, path_prefix) = match rest.split_once('/') {
        Some((authority, prefix)) => (authority, Some(prefix)),
        None => (rest, None),
    };

    if is_http_loopback {
        let Some(port_str) = authority.strip_prefix("127.0.0.1:") else {
            return Err(format!(
                "'{safe_raw}' uses plaintext http:// for a non-loopback host; plaintext http:// is allowed only for 'http://127.0.0.1:<port>'"
            ));
        };
        validate_rfc3986_port(&safe_raw, port_str)?;
    } else {
        let (host, port_opt) = match authority.rsplit_once(':') {
            Some((host, port_str)) if !host.contains(':') => (host, Some(port_str)),
            _ => (authority, None),
        };
        if !is_valid_https_hostname(host) {
            return Err(format!(
                "'{safe_raw}' has an invalid HTTPS hostname '{host}'. To fix: use an ASCII hostname or IPv4 address such as 'https://api.github.com'"
            ));
        }
        if let Some(port_str) = port_opt {
            validate_rfc3986_port(&safe_raw, port_str)?;
        }
    }

    if let Some(prefix) = path_prefix {
        for segment in prefix.split('/') {
            let safe_bytes = segment.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'));
            if segment.is_empty() || segment == "." || segment == ".." || !safe_bytes {
                return Err(format!(
                    "'{safe_raw}' has an invalid path segment in '{prefix}'. To fix: use plain ASCII path segments without empty, '.', or '..' segments"
                ));
            }
        }
    }
    Ok(())
}

fn validate_rfc3986_port(raw: &str, port_str: &str) -> Result<(), String> {
    let valid_digits = !port_str.is_empty() && !port_str.starts_with('0') && port_str.bytes().all(|b| b.is_ascii_digit());
    if !valid_digits || port_str.parse::<u16>().is_err() {
        return Err(format!(
            "'{raw}' has an invalid TCP port '{port_str}'. To fix: use a canonical TCP port between 1 and 65535 (no leading '+' or '0')"
        ));
    }
    Ok(())
}

fn is_valid_https_hostname(host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
    }
    true
}

fn parse_github_api_base(path: &Path, raw: &str) -> Result<String, ConfigError> {
    validate_github_api_base(raw).map_err(|reason| invalid(path, "github_api_base", reason))?;
    Ok(raw.to_owned())
}

fn parse_egress_allow(path: &Path, entry: &str) -> Result<EgressAllow, ConfigError> {
    let Some((ip_str, port_str)) = entry.split_once(':') else {
        return Err(invalid(
            path,
            "egress_allow",
            format!("'{entry}' must be '<ipv4>:<tcp-port>'. To fix: use an IPv4 address and TCP port such as '10.0.1.5:8080'"),
        ));
    };
    let ip = match ip_str.parse::<Ipv4Addr>() {
        Ok(ip) => ip,
        Err(error) => {
            return Err(invalid(
                path,
                "egress_allow",
                format!("'{entry}' does not have a valid IPv4 address ({error}). To fix: use a dotted IPv4 address such as '10.0.1.5:8080'"),
            ));
        }
    };
    let port = match port_str.parse::<u16>() {
        Ok(port) => port,
        Err(error) => {
            return Err(invalid(
                path,
                "egress_allow",
                format!("'{entry}' does not have a valid TCP port ({error}). To fix: use a TCP port between 1 and 65535"),
            ));
        }
    };
    if port == 0 {
        return Err(invalid(path, "egress_allow", format!("'{entry}' has port 0. To fix: use a TCP port between 1 and 65535")));
    }
    let [first, second, _, _] = ip.octets();
    if first == 172 && second == 16 {
        return Err(invalid(
            path,
            "egress_allow",
            format!("'{entry}' overlaps Rask's VM subnet 172.16.0.0/16. To fix: use an endpoint outside 172.16.0.0/16"),
        ));
    }
    Ok(EgressAllow { ip, port })
}

fn invalid(path: &Path, field: &'static str, reason: String) -> ConfigError {
    ConfigError::InvalidField { path: path.to_owned(), field, reason }
}

/// Checks that a GitHub org or repo name is non-empty and safe to place in a URL path segment.
pub(crate) fn is_github_slug(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    for byte in name.bytes() {
        let ok = byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.';
        if !ok {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PATH: &str = "/etc/rask/host.json";

    // Minimal valid config fills in the defaults for data_dir and poll_seconds.
    #[test]
    fn minimal_config_uses_defaults() -> Result<(), String> {
        let json = r#"{
            "org": "my-studio",
            "repos": ["game-client"],
            "app_id": 12345,
            "installation_id": 67890,
            "private_key_path": "/etc/rask/app.pem"
        }"#;
        let cfg = parse(Path::new(SAMPLE_PATH), json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.org, "my-studio");
        assert_eq!(cfg.scope, RunnerScope::Org);
        assert_eq!(cfg.repos, vec![String::from("game-client")]);
        assert_eq!(cfg.app_id, 12345);
        assert_eq!(cfg.installation_id, 67890);
        assert_eq!(cfg.private_key_path, PathBuf::from("/etc/rask/app.pem"));
        assert_eq!(cfg.github_api_base, DEFAULT_GITHUB_API_BASE);
        assert_eq!(cfg.data_dir, PathBuf::from("/var/lib/rask"));
        assert_eq!(cfg.poll_seconds, 10);
        assert_eq!(cfg.vm_vcpus, 4);
        assert_eq!(cfg.vm_memory_mib, 12_288);
        assert_eq!(cfg.slots, 1);
        assert!(cfg.egress_allow.is_empty());
        assert_eq!(cfg.run_log_retention_days, 14);
        assert_eq!(cfg.run_log_max_mib, 2_048);
        assert_eq!(cfg.image_versions_keep, 2);
        assert_eq!(cfg.min_free_mib, 10_240);
        Ok(())
    }

    // Explicit optional fields override the defaults.
    #[test]
    fn full_config_overrides_defaults() -> Result<(), String> {
        let json = r#"{
            "org": "my-studio",
            "scope": "repo",
            "repos": ["game-client", "game-assets"],
            "app_id": 1,
            "installation_id": 2,
            "private_key_path": "/etc/rask/app.pem",
            "data_dir": "/srv/rask",
            "poll_seconds": 5,
            "egress_allow": ["10.0.1.5:8080", "100.64.1.10:443"],
            "vm_vcpus": 8,
            "vm_memory_mib": 16384,
            "slots": 3,
            "run_log_retention_days": 30,
            "run_log_max_mib": 8192,
            "image_versions_keep": 1,
            "min_free_mib": 20480
        }"#;
        let cfg = parse(Path::new(SAMPLE_PATH), json).map_err(|e| e.to_string())?;
        assert_eq!(cfg.scope, RunnerScope::Repo);
        assert_eq!(cfg.repos.len(), 2);
        assert_eq!(cfg.data_dir, PathBuf::from("/srv/rask"));
        assert_eq!(cfg.poll_seconds, 5);
        assert_eq!(
            cfg.egress_allow,
            vec![
                EgressAllow {
                    ip: Ipv4Addr::new(10, 0, 1, 5),
                    port: 8080,
                },
                EgressAllow {
                    ip: Ipv4Addr::new(100, 64, 1, 10),
                    port: 443,
                },
            ]
        );
        assert_eq!(cfg.vm_vcpus, 8);
        assert_eq!(cfg.vm_memory_mib, 16_384);
        assert_eq!(cfg.slots, 3);
        assert_eq!(cfg.run_log_retention_days, 30);
        assert_eq!(cfg.run_log_max_mib, 8_192);
        assert_eq!(cfg.image_versions_keep, 1);
        assert_eq!(cfg.min_free_mib, 20_480);
        Ok(())
    }

    // Bad JSON, unknown fields, and invalid field values each return a clear error.
    #[test]
    fn invalid_configs_are_refused() -> Result<(), String> {
        let cases: [(&str, &str); 21] = [
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "typo": 1 }"#,
                "unknown field `typo`",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "licence_dir": "/tmp/lic" }"#,
                "unknown field `licence_dir`",
            ),
            (
                r#"{ "org": "a/b", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k" }"#,
                "invalid field 'org'",
            ),
            (r#"{ "org": "a", "repos": [], "app_id": 1, "installation_id": 2, "private_key_path": "/k" }"#, "at least one repository"),
            (
                r#"{ "org": "a", "repos": ["a/r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k" }"#,
                "not a plain repository name",
            ),
            (r#"{ "org": "a", "repos": ["r", "r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k" }"#, "listed twice"),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 0, "installation_id": 2, "private_key_path": "/k" }"#,
                "invalid field 'app_id'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 0, "private_key_path": "/k" }"#,
                "invalid field 'installation_id'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "" }"#,
                "invalid field 'private_key_path'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "poll_seconds": 0 }"#,
                "out of range",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "vm_vcpus": 0 }"#,
                "invalid field 'vm_vcpus'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "vm_memory_mib": 128 }"#,
                "invalid field 'vm_memory_mib'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "slots": 0 }"#,
                "invalid field 'slots'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "run_log_retention_days": 0 }"#,
                "invalid field 'run_log_retention_days'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "run_log_retention_days": 3651 }"#,
                "invalid field 'run_log_retention_days'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "run_log_max_mib": 63 }"#,
                "invalid field 'run_log_max_mib'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "run_log_max_mib": 1048577 }"#,
                "invalid field 'run_log_max_mib'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "image_versions_keep": 0 }"#,
                "invalid field 'image_versions_keep'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "image_versions_keep": 101 }"#,
                "invalid field 'image_versions_keep'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "min_free_mib": 511 }"#,
                "invalid field 'min_free_mib'",
            ),
            (
                r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "min_free_mib": 1048577 }"#,
                "invalid field 'min_free_mib'",
            ),
        ];
        for (json, expected) in cases {
            let err = match parse(Path::new(SAMPLE_PATH), json) {
                Ok(cfg) => return Err(format!("expected error for {json}, got {cfg:?}")),
                Err(error) => error.to_string(),
            };
            assert!(err.starts_with("ERROR: "), "{err}");
            assert!(err.contains(expected), "expected '{expected}' in: {err}");
        }
        Ok(())
    }

    #[test]
    fn usable_ram_is_read_from_mem_total_in_whole_mib() {
        assert_eq!(mem_total_mib("MemTotal: 18416812 kB\nMemAvailable: 17441040 kB\n"), Some(17_985));
        assert_eq!(mem_total_mib("MemAvailable: 17441040 kB\n"), None);
        assert_eq!(mem_total_mib("MemTotal: 18416812 MB\n"), None);
        assert_eq!(mem_total_mib("MemTotal: 0 kB\n"), None);
    }

    #[test]
    fn slot_memory_budget_accepts_exact_fit_and_rejects_one_mib_short() -> Result<(), String> {
        let path = Path::new(SAMPLE_PATH);
        let json = r#"{
            "org": "a",
            "repos": ["r"],
            "app_id": 1,
            "installation_id": 2,
            "private_key_path": "/k"
        }"#;
        let mut cfg = parse(path, json).map_err(|error| error.to_string())?;
        for (slots, guest_mib, required_mib) in [(1, 12_288, 14_464), (3, 5_120, 17_792), (1, 12_800, 14_976), (1, 12_801, 14_978)] {
            cfg.slots = slots;
            cfg.vm_memory_mib = guest_mib;
            check_memory_budget(path, &cfg, required_mib).map_err(|error| error.to_string())?;
            let short_mib = required_mib - 1;
            let message = match check_memory_budget(path, &cfg, short_mib) {
                Ok(()) => return Err(format!("accepted {slots} slots with only {short_mib} MiB")),
                Err(error) => error.to_string(),
            };
            assert!(message.contains(SAMPLE_PATH), "{message}");
            assert!(message.contains(&format!("require {required_mib} MiB")), "{message}");
            assert!(message.contains(&format!("has {short_mib} MiB")), "{message}");
        }
        cfg.slots = u32::MAX;
        cfg.vm_memory_mib = MAX_VM_MEMORY_MIB;
        assert!(check_memory_budget(path, &cfg, 17_985).is_err());
        Ok(())
    }

    // Invalid egress_allow entries (bad format, port 0, or 172.16.0.0/16 overlap) are refused.
    #[test]
    fn invalid_egress_allow_entries_are_refused() -> Result<(), String> {
        let path = Path::new(SAMPLE_PATH);
        for (entry, expected) in [
            ("10.0.1.5", "must be '<ipv4>:<tcp-port>'"),
            ("not-an-ip:8080", "valid IPv4 address"),
            ("10.0.1.5:0", "port 0"),
            ("10.0.1.5:70000", "valid TCP port"),
            ("172.16.5.10:8080", "overlaps Rask's VM subnet"),
        ] {
            let json = format!(r#"{{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "egress_allow": ["{entry}"] }}"#);
            let message = match parse(path, &json) {
                Ok(_) => return Err(format!("accepted invalid egress_allow '{entry}'")),
                Err(error) => error.to_string(),
            };
            assert!(message.contains(expected), "for '{entry}', got '{message}', expected '{expected}'");
        }
        Ok(())
    }

    // `github_api_base` accepts https:// and loopback http://127.0.0.1:<port>, and refuses
    // remote plaintext http://, trailing slashes, userinfo, query/fragment, and traversal.
    #[test]
    fn github_api_base_validation_enforces_https_or_loopback() -> Result<(), String> {
        let path = Path::new(SAMPLE_PATH);
        for ok in [
            "https://api.github.com",
            "https://ghe.studio.example:8443/api/v3",
            "http://127.0.0.1:18080",
            "http://127.0.0.1:18080/api/v3",
        ] {
            let json = format!(r#"{{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "github_api_base": "{ok}" }}"#);
            let cfg = parse(path, &json).map_err(|e| format!("{ok}: {e}"))?;
            assert_eq!(cfg.github_api_base, ok);
        }
        for bad in [
            "",
            "https://api.github.com/",
            "http://api.github.com",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:+18080",
            "http://127.0.0.1:08080",
            "http://[::1]:18080",
            "http://127.0.0.1.evil.example:8080",
            "http://10.0.0.1:18080",
            "https://api.github.com:+443",
            "https://api.github.com:0443",
            "https://api..github.com",
            "https://-api.github.com",
            "https://api.github.com@evil.example",
            "https://api.github.com?x=1",
            "https://api.github.com#frag",
            "https://api.github.com\\evil",
            "https://api.github.com/api/%2e%2e",
            "https://api.github.com/api/<bad>",
            "https://api.github.com/api/ü",
            "https://api.github.com/../etc",
            "ftp://api.github.com",
        ] {
            let json = format!(r#"{{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k", "github_api_base": "{bad}" }}"#);
            assert!(parse(path, &json).is_err(), "accepted invalid github_api_base: {bad:?}");
        }
        Ok(())
    }

    // Optional `"storage"` parses cleanly in both full `host.json` and minimal storage-only JSON,
    // refuses inline credentials, enforces HTTPS-or-loopback endpoints, and validates fields.
    #[test]
    fn storage_config_parses_full_and_minimal_and_refuses_inline_secrets() -> Result<(), String> {
        let path = Path::new(SAMPLE_PATH);
        let full = r#"{
            "org": "studio",
            "repos": ["game"],
            "app_id": 1,
            "installation_id": 2,
            "private_key_path": "/etc/rask/app.pem",
            "storage": {
                "type": "s3",
                "endpoint": "https://s3.us-east-1.amazonaws.com",
                "region": "us-east-1",
                "bucket": "studio-rask-cache",
                "prefix": "/rask/prod/",
                "path_style": false,
                "auth": { "type": "file", "path": "/etc/rask/s3-creds.json" },
                "concurrency": 12
            }
        }"#;
        let cfg = parse(path, full).map_err(|e| e.to_string())?;
        assert_eq!(
            cfg.storage,
            Some(StorageConfig::S3(S3Config {
                endpoint: String::from("https://s3.us-east-1.amazonaws.com"),
                region: String::from("us-east-1"),
                bucket: String::from("studio-rask-cache"),
                prefix: String::from("rask/prod"),
                path_style: false,
                auth: S3AuthConfig::File {
                    path: PathBuf::from("/etc/rask/s3-creds.json"),
                },
                concurrency: 12,
            }))
        );

        let minimal = r#"{
            "storage": {
                "type": "s3",
                "endpoint": "http://127.0.0.1:7070",
                "region": "us-east-1",
                "bucket": "rask-dev",
                "auth": { "type": "ec2_imds" }
            }
        }"#;
        let only = parse_storage_config(path, minimal).map_err(|e| e.to_string())?;
        assert_eq!(only.data_dir, PathBuf::from("/var/lib/rask"));
        assert_eq!(
            only.storage,
            StorageConfig::S3(S3Config {
                endpoint: String::from("http://127.0.0.1:7070"),
                region: String::from("us-east-1"),
                bucket: String::from("rask-dev"),
                prefix: String::new(),
                path_style: true,
                auth: S3AuthConfig::Ec2Imds,
                concurrency: 8,
            })
        );

        // Full `host.json` also parses via `parse_storage_config`.
        let from_full = parse_storage_config(path, full).map_err(|e| e.to_string())?;
        assert_eq!(from_full.storage, cfg.storage.ok_or("expected storage")?);

        // Full `host.json` without `storage` fails clearly in `parse_storage_config`.
        let no_storage = r#"{ "org": "a", "repos": ["r"], "app_id": 1, "installation_id": 2, "private_key_path": "/k" }"#;
        assert!(parse_storage_config(path, no_storage).is_err());

        // Inline secrets, remote plaintext HTTP, bad bucket, traversal prefix, bad concurrency,
        // and removed `local_cache_max_mib` are all refused.
        for bad in [
            r#"{ "storage": { "type": "s3", "endpoint": "https://s3.example.com", "region": "us-east-1", "bucket": "ok-bucket", "access_key_id": "AKIA", "auth": { "type": "ec2_imds" } } }"#,
            r#"{ "storage": { "type": "s3", "endpoint": "https://s3.example.com", "region": "us-east-1", "bucket": "ok-bucket", "auth": { "type": "file", "path": "/etc/rask/s3.json", "secret_access_key": "secret" } } }"#,
            r#"{ "storage": { "type": "s3", "endpoint": "http://s3.example.com", "region": "us-east-1", "bucket": "ok-bucket", "auth": { "type": "ec2_imds" } } }"#,
            r#"{ "storage": { "type": "s3", "endpoint": "https://s3.example.com", "region": "us-east-1", "bucket": "BAD_BUCKET", "auth": { "type": "ec2_imds" } } }"#,
            r#"{ "storage": { "type": "s3", "endpoint": "https://s3.example.com", "region": "us-east-1", "bucket": "ok-bucket", "prefix": "a/../b", "auth": { "type": "ec2_imds" } } }"#,
            r#"{ "storage": { "type": "s3", "endpoint": "https://s3.example.com", "region": "us-east-1", "bucket": "ok-bucket", "concurrency": 0, "auth": { "type": "ec2_imds" } } }"#,
            r#"{ "storage": { "type": "s3", "endpoint": "https://s3.example.com", "region": "us-east-1", "bucket": "ok-bucket", "local_cache_max_mib": 1024, "auth": { "type": "ec2_imds" } } }"#,
            r#"{ "storage": { "type": "s3", "endpoint": "http://127.0.0.1:7070", "region": "us-east-1", "bucket": "ok-bucket", "path_style": false, "auth": { "type": "ec2_imds" } } }"#,
            r#"{ "storage": { "type": "s3", "endpoint": "https://10.0.0.5:9000", "region": "us-east-1", "bucket": "ok-bucket", "path_style": false, "auth": { "type": "ec2_imds" } } }"#,
        ] {
            assert!(parse_storage_config(path, bad).is_err(), "accepted invalid storage config: {bad}");
        }

        // Rejected endpoint URLs containing userinfo (`user:secret@host`), including passwords with
        // `?`, `#`, or extra `@` + `/`, never leak credentials in ConfigError.
        for (raw, secret) in [
            ("https://myuser:SUPERSECRET@s3.example.com", "SUPERSECRET"),
            ("https://myuser:sec?ret@s3.example.com", "myuser"),
            ("https://myuser:my#pass@s3.example.com", "myuser"),
            ("https://u:a@b/c@s3.example.com", "b/c"),
        ] {
            let cfg_json = format!(
                r#"{{ "storage": {{ "type": "s3", "endpoint": "{raw}", "region": "us-east-1", "bucket": "ok-bucket", "auth": {{ "type": "ec2_imds" }} }} }}"#
            );
            let err = match parse_storage_config(path, &cfg_json) {
                Ok(_) => return Err(format!("expected userinfo endpoint to be rejected: {raw}")),
                Err(error) => error.to_string(),
            };
            assert!(!err.contains(secret), "secret '{secret}' leaked in ConfigError for {raw}: {err}");
        }
        assert_eq!(redact_url_for_error("https://myuser:SUPERSECRET@s3.example.com"), "https://<redacted>@s3.example.com");
        assert_eq!(redact_url_for_error("https://myuser:sec?ret@s3.example.com"), "<redacted-url>");
        assert_eq!(redact_url_for_error("https://myuser:my#pass@s3.example.com"), "<redacted-url>");
        assert_eq!(redact_url_for_error("https://u:a@b/c@s3.example.com"), "<redacted-url>");
        Ok(())
    }
}
