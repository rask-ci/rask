//! Pure, platform-independent configuration parsing and formatting for `rask-init-windows`.
//!
//! Everything here runs and is unit-tested on Linux during `cargo test --workspace` as well as on
//! Windows inside the guest VM.

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::Deserialize;
use thiserror::Error;
use uuid::Uuid;

/// Everything that can fail while validating per-job inputs from `E:\`.
/// Every variant reports what failed, where (full path or value), and how to fix it.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("RASK-INIT: cannot parse network config {path}: {detail}. To fix: write valid JSON with only ip, prefix_len, gateway, and dns onto the RASK_JOB disk")]
    ParseNetJson { path: String, detail: String },
    #[error("RASK-INIT: invalid field '{field}' ({value:?}) in {path}: {reason}. To fix: write a valid IPv4 network configuration onto the RASK_JOB disk")]
    InvalidNetField { path: String, field: &'static str, value: String, reason: &'static str },
    #[error("RASK-INIT: invalid machine id in {path}: {reason}. To fix: write a 32-hex-digit id or canonical UUID (8-4-4-4-12) into machine-id on the RASK_JOB disk")]
    InvalidMachineId { path: String, reason: &'static str },
    #[error("RASK-INIT: cannot {action} {path}: {error}. To fix: attach a valid FAT32 RASK_JOB disk with machine-id, net.json, and jit_config or run.ps1")]
    ReadFile {
        action: &'static str,
        path: String,
        #[source]
        error: std::io::Error,
    },
    #[error("RASK-INIT: {path} is empty. To fix: write the GitHub runner JIT configuration into jit_config on the RASK_JOB disk")]
    EmptyJitConfig { path: String },
    #[error("RASK-INIT: {path} is invalid: {reason}. To fix: write a single-line GitHub runner JIT configuration without control characters")]
    InvalidJitConfig { path: String, reason: &'static str },
    #[error(
        "RASK-INIT: invalid environment entry in {path} on line {line_number}: {reason}. To fix: write one KEY=VALUE entry per line using ASCII letters, digits, and underscores for KEY"
    )]
    InvalidEnvLine { path: String, line_number: usize, reason: &'static str },
    #[error(
        "RASK-INIT: neither jit_config nor run.ps1 was found in {job_dir}. To fix: put jit_config (GitHub runner mode) or run.ps1 (manual script mode) at the top of the RASK_JOB disk"
    )]
    NoJobPayload { job_dir: String },
}

/// Raw JSON schema written by `rask-host` to `E:\net.json`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetConfig {
    ip: String,
    prefix_len: u8,
    gateway: String,
    dns: String,
}

/// Validated static IPv4 settings ready to pass safely to `netsh.exe`.
#[derive(Debug, PartialEq, Eq)]
pub struct NetConfig {
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub subnet_mask: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub dns: Ipv4Addr,
}

impl NetConfig {
    /// Parses and strictly validates `E:\net.json`. Rejects unknown fields, non-IPv4 strings,
    /// unspecified/broadcast addresses, and prefix lengths outside `1..=30`.
    pub fn parse(json_text: &str, path: &str) -> Result<NetConfig, ConfigError> {
        let raw: RawNetConfig = serde_json::from_str(json_text).map_err(|error| ConfigError::ParseNetJson {
            path: path.to_owned(),
            detail: error.to_string(),
        })?;

        let ip = parse_ipv4_field(path, "ip", &raw.ip)?;
        let gateway = parse_ipv4_field(path, "gateway", &raw.gateway)?;
        let dns = parse_ipv4_field(path, "dns", &raw.dns)?;

        if ip == gateway {
            return Err(ConfigError::InvalidNetField {
                path: path.to_owned(),
                field: "gateway",
                value: raw.gateway,
                reason: "gateway must not equal the guest ip address",
            });
        }

        let subnet_mask = match prefix_len_to_mask(raw.prefix_len) {
            Some(mask) => mask,
            None => {
                return Err(ConfigError::InvalidNetField {
                    path: path.to_owned(),
                    field: "prefix_len",
                    value: raw.prefix_len.to_string(),
                    reason: "prefix_len must be between 1 and 30 inclusive",
                });
            }
        };

        Ok(NetConfig {
            ip,
            prefix_len: raw.prefix_len,
            subnet_mask,
            gateway,
            dns,
        })
    }
}

/// Parses one strict IPv4 field for `NetConfig`. Rejecting anything that does not parse via
/// `Ipv4Addr::from_str` guarantees no whitespace or shell/netsh metacharacters can enter `netsh`.
fn parse_ipv4_field(path: &str, field: &'static str, raw: &str) -> Result<Ipv4Addr, ConfigError> {
    let addr = Ipv4Addr::from_str(raw).map_err(|_| ConfigError::InvalidNetField {
        path: path.to_owned(),
        field,
        value: raw.to_owned(),
        reason: "expected a dotted-decimal IPv4 address (for example 172.16.0.2)",
    })?;
    if addr.is_unspecified() {
        return Err(ConfigError::InvalidNetField {
            path: path.to_owned(),
            field,
            value: raw.to_owned(),
            reason: "0.0.0.0 is not a valid host, gateway, or DNS address",
        });
    }
    if addr.is_broadcast() {
        return Err(ConfigError::InvalidNetField {
            path: path.to_owned(),
            field,
            value: raw.to_owned(),
            reason: "255.255.255.255 is not a valid host, gateway, or DNS address",
        });
    }
    if addr.is_loopback() {
        return Err(ConfigError::InvalidNetField {
            path: path.to_owned(),
            field,
            value: raw.to_owned(),
            reason: "loopback address (127.0.0.0/8) is not a valid host, gateway, or DNS address",
        });
    }
    if addr.is_multicast() {
        return Err(ConfigError::InvalidNetField {
            path: path.to_owned(),
            field,
            value: raw.to_owned(),
            reason: "multicast address (224.0.0.0/4) is not a valid host, gateway, or DNS address",
        });
    }
    Ok(addr)
}

/// Converts a CIDR prefix length in `1..=30` to its dotted-decimal IPv4 subnet mask.
/// Returns `None` outside `1..=30` (Windows `netsh` requires at least a `/30` host+gateway subnet).
pub fn prefix_len_to_mask(prefix_len: u8) -> Option<Ipv4Addr> {
    if prefix_len == 0 || prefix_len > 30 {
        return None;
    }
    let shift = 32u32.checked_sub(u32::from(prefix_len))?;
    let bits = u32::MAX.checked_shl(shift)?;
    Some(Ipv4Addr::from(bits))
}

/// Validates and normalizes `E:\machine-id` into canonical lowercase UUID/GUID format (`8-4-4-4-12`)
/// for `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.
///
/// Accepts either a canonical `8-4-4-4-12` UUID/GUID or a 32-character hex string (case-insensitive).
/// Strictly rejects `{braced}` and `urn:uuid:` inputs via the length gate.
pub fn parse_machine_id(raw: &str, path: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidMachineId {
            path: path.to_owned(),
            reason: "file is empty",
        });
    }
    if !matches!(trimmed.len(), 32 | 36) {
        return Err(ConfigError::InvalidMachineId {
            path: path.to_owned(),
            reason: "expected 32 hex characters or a 36-character UUID (8-4-4-4-12)",
        });
    }
    let uuid = Uuid::try_parse(trimmed).map_err(|_| ConfigError::InvalidMachineId {
        path: path.to_owned(),
        reason: "expected 32 ASCII hex digits or a canonical UUID (8-4-4-4-12)",
    })?;
    Ok(uuid.hyphenated().to_string())
}

/// Maps a 32-bit Windows process exit code to the `0..=255` byte used by `RASK-EXIT`.
///
/// `0` maps to `0`. Any non-zero exit code whose low byte is `0` (for example NTSTATUS
/// `0xC0000100`) maps to `1`, so a crashed process is never falsely reported as passed (`0`).
pub fn exit_code_to_u8(raw: i32) -> u8 {
    if raw == 0 {
        return 0;
    }
    let low_byte = u8::try_from(raw & 0xFF).unwrap_or(1);
    if low_byte == 0 { 1 } else { low_byte }
}

/// Formats the final console result line read by `crates/host/src/result.rs`.
/// Starts with `\n` so a job that left an unterminated line cannot hide it.
pub fn format_exit_line(code: u8) -> String {
    format!("\nRASK-EXIT {code}\n")
}

/// Which job payload is present on the job disk (`E:\`).
#[derive(Debug, PartialEq, Eq)]
pub enum JobMode {
    /// GitHub Actions single-use JIT runner (`E:\jit_config`).
    Runner { jit_config: String },
    /// Manual local test script (`E:\run.ps1`).
    Script { path: PathBuf },
}

/// Selects the job mode from `job_dir`. `jit_config` takes precedence over `run.ps1`.
/// Rejects an empty or control-character-bearing `jit_config`, or a folder with neither file.
pub fn detect_job_mode(job_dir: &Path) -> Result<JobMode, ConfigError> {
    let jit_path = job_dir.join("jit_config");
    let jit_exists = std::fs::exists(&jit_path).map_err(|error| ConfigError::ReadFile {
        action: "inspect",
        path: jit_path.display().to_string(),
        error,
    })?;
    if jit_exists {
        let raw = std::fs::read_to_string(&jit_path).map_err(|error| ConfigError::ReadFile {
            action: "read",
            path: jit_path.display().to_string(),
            error,
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::EmptyJitConfig { path: jit_path.display().to_string() });
        }
        for ch in trimmed.chars() {
            if ch.is_control() || ch.is_whitespace() {
                return Err(ConfigError::InvalidJitConfig {
                    path: jit_path.display().to_string(),
                    reason: "jit_config must not contain internal whitespace or control characters",
                });
            }
        }
        return Ok(JobMode::Runner { jit_config: trimmed.to_owned() });
    }

    let script_path = job_dir.join("run.ps1");
    let script_exists = std::fs::exists(&script_path).map_err(|error| ConfigError::ReadFile {
        action: "inspect",
        path: script_path.display().to_string(),
        error,
    })?;
    if script_exists {
        return Ok(JobMode::Script { path: script_path });
    }

    Err(ConfigError::NoJobPayload {
        job_dir: job_dir.display().to_string(),
    })
}

/// Parses `netsh interface ipv4 show interfaces` output and returns the name of the first
/// connected non-loopback interface (for example `"Ethernet"` or `"Ethernet 2"`).
///
/// Expected table rows have 4 whitespace-separated columns (`Idx`, `Met`, `MTU`, `State`)
/// followed by the interface name (which may contain spaces).
pub fn parse_netsh_interface_name(output: &str) -> Option<String> {
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let Some((idx_str, rest)) = split_first_token(line) else {
            continue;
        };
        let Ok(idx) = idx_str.parse::<u32>() else {
            continue;
        };
        let Some((met_str, rest)) = split_first_token(rest) else {
            continue;
        };
        if met_str.parse::<u32>().is_err() {
            continue;
        }
        let Some((mtu_str, rest)) = split_first_token(rest) else {
            continue;
        };
        if mtu_str.parse::<u32>().is_err() {
            continue;
        }
        let Some((state, name_rest)) = split_first_token(rest) else {
            continue;
        };
        let name = name_rest.trim();
        if name.is_empty() {
            continue;
        }
        // Skip the loopback pseudo-interface (always index 1 on Windows, or named Loopback).
        if idx == 1 || name.to_ascii_lowercase().contains("loopback") {
            continue;
        }
        if state.eq_ignore_ascii_case("connected") {
            return Some(name.to_owned());
        }
    }
    None
}

/// Decodes a Win32 double-NUL-terminated UTF-16 multi-string buffer (such as the output of
/// `GetVolumePathNamesForVolumeNameW`) into a `Vec<String>`.
pub fn decode_utf16_multi_string(buf: &[u16]) -> Vec<String> {
    let mut result = Vec::new();
    for segment in buf.split(|&u| u == 0) {
        if segment.is_empty() {
            // Reached the empty string marking the double-NUL terminator.
            break;
        }
        result.push(String::from_utf16_lossy(segment));
    }
    result
}

/// Splits one leading ASCII-whitespace-delimited token from `input`, returning `(token, remainder)`.
fn split_first_token(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.split_once(|c: char| c.is_ascii_whitespace()).unwrap_or((trimmed, "")))
}

/// Parses `KEY=VALUE` lines from `E:\env`, ignoring blank lines.
/// Matches Linux `rask-init-linux` env parsing rules exactly.
pub fn parse_env_file(contents: &str, path: &str) -> Result<Vec<(String, String)>, ConfigError> {
    let mut entries = Vec::new();
    for (index, raw_line) in contents.lines().enumerate() {
        let line_number = index.saturating_add(1);
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(ConfigError::InvalidEnvLine {
                path: path.to_owned(),
                line_number,
                reason: "expected KEY=VALUE",
            });
        };
        if !is_valid_env_key(key) {
            return Err(ConfigError::InvalidEnvLine {
                path: path.to_owned(),
                line_number,
                reason: "key must start with an ASCII letter or '_' and contain only ASCII letters, digits, and '_'",
            });
        }
        if value.contains('\0') {
            return Err(ConfigError::InvalidEnvLine {
                path: path.to_owned(),
                line_number,
                reason: "value must not contain NUL bytes",
            });
        }
        entries.push((key.to_owned(), value.to_owned()));
    }
    Ok(entries)
}

/// Returns true if `key` is a valid environment variable name (`[A-Za-z_][A-Za-z0-9_]*`).
fn is_valid_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Loads and parses an optional `KEY=VALUE` env file (such as `E:\env`). Returns an empty list if missing.
pub fn load_optional_env_file(path: &Path) -> Result<Vec<(String, String)>, ConfigError> {
    let path_str = path.display().to_string();
    let contents = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(ConfigError::ReadFile {
                action: "read",
                path: path_str,
                error,
            });
        }
    };
    parse_env_file(&contents, &path_str)
}

/// Builds the deduplicated list of directories to scrub on Windows before shutdown:
/// `C:\Windows\Temp`, `%TEMP%` (when set and case-insensitively distinct), and `C:\actions-runner\_diag`.
pub fn collect_scrub_dirs(temp_env: Option<&str>) -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from(r"C:\Windows\Temp")];
    if let Some(raw_temp) = temp_env {
        let trimmed = raw_temp.trim();
        if !trimmed.is_empty() && !same_windows_path(trimmed, r"C:\Windows\Temp") && !same_windows_path(trimmed, r"C:\actions-runner\_diag") {
            dirs.push(PathBuf::from(trimmed));
        }
    }
    dirs.push(PathBuf::from(r"C:\actions-runner\_diag"));
    dirs
}

/// Case-insensitive Windows path comparison ignoring trailing path separators (`\` or `/`).
fn same_windows_path(a: &str, b: &str) -> bool {
    let norm_a = a.trim_end_matches(['\\', '/']);
    let norm_b = b.trim_end_matches(['\\', '/']);
    norm_a.eq_ignore_ascii_case(norm_b)
}

/// Returns `true` if a Windows junction/symlink target path points to `expected` (for example
/// `C:\work`), stripping optional Win32 verbatim (`\\?\`) or NT (`\??\`) prefixes and comparing
/// case-insensitively without trailing slashes.
pub fn junction_target_matches(target: &Path, expected: &str) -> bool {
    let Some(raw) = target.to_str() else {
        return false;
    };
    let stripped = raw.strip_prefix(r"\\?\").or_else(|| raw.strip_prefix(r"\??\")).unwrap_or(raw);
    same_windows_path(stripped, expected)
}

/// Removes a symlink, junction, or plain file without ever recursing into a directory target.
fn remove_link_or_file(path: &Path) -> std::io::Result<()> {
    std::fs::remove_file(path).or_else(|file_err| match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(_) => Err(file_err),
    })
}

/// Best-effort removal of all direct children inside `dir`, keeping `dir` itself.
/// Missing directories or already-vanished entries are ignored. Refuses to traverse if `dir`
/// itself is a symlink, junction, or non-directory (removing only the link/file itself), and
/// never follows child symlinks into external directories. Returns warning lines for any entry
/// that could not be removed.
pub fn scrub_dir_children(dir: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    let dir_meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return warnings,
        Err(error) => {
            warnings.push(format!("RASK-INIT: warning: cannot inspect {}: {error}", dir.display()));
            return warnings;
        }
    };
    let dir_is_reparse_link = dir_meta.file_type().is_symlink() || std::fs::read_link(dir).is_ok();
    if dir_is_reparse_link || !dir_meta.file_type().is_dir() {
        match remove_link_or_file(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                warnings.push(format!("RASK-INIT: warning: cannot remove non-directory/link {}: {error}", dir.display()));
            }
        }
        return warnings;
    }

    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return warnings,
        Err(error) => {
            warnings.push(format!("RASK-INIT: warning: cannot list {}: {error}", dir.display()));
            return warnings;
        }
    };

    for entry_result in entries {
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                warnings.push(format!("RASK-INIT: warning: cannot read entry in {}: {error}", dir.display()));
                continue;
            }
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                warnings.push(format!("RASK-INIT: warning: cannot inspect {}: {error}", path.display()));
                continue;
            }
        };
        let is_reparse_link = file_type.is_symlink() || std::fs::read_link(&path).is_ok();
        let remove_result = if is_reparse_link {
            remove_link_or_file(&path)
        } else if file_type.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match remove_result {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                warnings.push(format!("RASK-INIT: warning: cannot remove {}: {error}", path.display()));
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir_for_test(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("rask-init-windows-test-{}-{tag}", std::process::id()))
    }

    // Valid net.json parses cleanly and computes the exact subnet mask for /30.
    #[test]
    fn net_config_parses_valid_slash30() {
        let json = r#"{
            "ip": "172.16.0.2",
            "prefix_len": 30,
            "gateway": "172.16.0.1",
            "dns": "1.1.1.1"
        }"#;
        let parsed = NetConfig::parse(json, r"E:\net.json");
        assert_eq!(
            parsed.ok(),
            Some(NetConfig {
                ip: Ipv4Addr::new(172, 16, 0, 2),
                prefix_len: 30,
                subnet_mask: Ipv4Addr::new(255, 255, 255, 252),
                gateway: Ipv4Addr::new(172, 16, 0, 1),
                dns: Ipv4Addr::new(1, 1, 1, 1),
            })
        );
    }

    // Unknown fields in net.json are rejected so typos or extra keys fail loudly.
    #[test]
    fn net_config_rejects_unknown_fields() {
        let json = r#"{
            "ip": "172.16.0.2",
            "prefix_len": 30,
            "gateway": "172.16.0.1",
            "dns": "1.1.1.1",
            "extra": true
        }"#;
        let err = NetConfig::parse(json, r"E:\net.json").err().map(|e| e.to_string()).unwrap_or_default();
        assert!(err.starts_with("RASK-INIT: cannot parse network config E:\\net.json"));
        assert!(err.contains("unknown field"));
        assert!(err.contains("To fix:"));
    }

    // Non-IPv4 values, injection strings, unspecified/broadcast IPs, and invalid prefix lengths are rejected.
    #[test]
    fn net_config_rejects_invalid_fields_and_injection() {
        let cases = [
            (r#"{"ip":"172.16.0.2 & calc","prefix_len":30,"gateway":"172.16.0.1","dns":"1.1.1.1"}"#, "ip"),
            (r#"{"ip":" 172.16.0.2","prefix_len":30,"gateway":"172.16.0.1","dns":"1.1.1.1"}"#, "ip"),
            (r#"{"ip":"0.0.0.0","prefix_len":30,"gateway":"172.16.0.1","dns":"1.1.1.1"}"#, "ip"),
            (r#"{"ip":"172.16.0.2","prefix_len":30,"gateway":"255.255.255.255","dns":"1.1.1.1"}"#, "gateway"),
            (r#"{"ip":"172.16.0.2","prefix_len":30,"gateway":"172.16.0.1","dns":"2001:db8::1"}"#, "dns"),
            (r#"{"ip":"172.16.0.2","prefix_len":0,"gateway":"172.16.0.1","dns":"1.1.1.1"}"#, "prefix_len"),
            (r#"{"ip":"172.16.0.2","prefix_len":31,"gateway":"172.16.0.1","dns":"1.1.1.1"}"#, "prefix_len"),
            (r#"{"ip":"172.16.0.2","prefix_len":32,"gateway":"172.16.0.1","dns":"1.1.1.1"}"#, "prefix_len"),
            (r#"{"ip":"127.0.0.1","prefix_len":30,"gateway":"172.16.0.1","dns":"1.1.1.1"}"#, "ip"),
            (r#"{"ip":"172.16.0.2","prefix_len":30,"gateway":"224.0.0.1","dns":"1.1.1.1"}"#, "gateway"),
            (r#"{"ip":"172.16.0.2","prefix_len":30,"gateway":"172.16.0.1","dns":"127.0.0.53"}"#, "dns"),
            (r#"{"ip":"172.16.0.2","prefix_len":30,"gateway":"172.16.0.2","dns":"1.1.1.1"}"#, "gateway"),
        ];
        for (json, expected_field) in cases {
            let err = NetConfig::parse(json, r"E:\net.json").err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.contains(&format!("invalid field '{expected_field}'")), "unexpected error for {json}: {err}");
            assert!(err.contains("To fix:"));
        }
    }

    // Missing required fields in net.json are rejected loudly with the missing field name.
    #[test]
    fn net_config_rejects_missing_fields() {
        let cases = [
            (r#"{"prefix_len":30,"gateway":"172.16.0.1","dns":"1.1.1.1"}"#, "ip"),
            (r#"{"ip":"172.16.0.2","gateway":"172.16.0.1","dns":"1.1.1.1"}"#, "prefix_len"),
            (r#"{"ip":"172.16.0.2","prefix_len":30,"dns":"1.1.1.1"}"#, "gateway"),
            (r#"{"ip":"172.16.0.2","prefix_len":30,"gateway":"172.16.0.1"}"#, "dns"),
        ];
        for (json, missing_field) in cases {
            let err = NetConfig::parse(json, r"E:\net.json").err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.starts_with("RASK-INIT: cannot parse network config E:\\net.json"), "unexpected error for {json}: {err}");
            assert!(err.contains(missing_field), "missing field not named: {err}");
            assert!(err.contains("To fix:"));
        }
    }

    // Prefix length to subnet mask covers boundary values 1..=30 and rejects 0, 31, 32.
    #[test]
    fn prefix_len_to_mask_computes_exact_masks() {
        assert_eq!(prefix_len_to_mask(0), None);
        assert_eq!(prefix_len_to_mask(1), Some(Ipv4Addr::new(128, 0, 0, 0)));
        assert_eq!(prefix_len_to_mask(8), Some(Ipv4Addr::new(255, 0, 0, 0)));
        assert_eq!(prefix_len_to_mask(16), Some(Ipv4Addr::new(255, 255, 0, 0)));
        assert_eq!(prefix_len_to_mask(24), Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(prefix_len_to_mask(30), Some(Ipv4Addr::new(255, 255, 255, 252)));
        assert_eq!(prefix_len_to_mask(31), None);
        assert_eq!(prefix_len_to_mask(32), None);
        assert_eq!(prefix_len_to_mask(255), None);
    }

    // Machine id accepts canonical UUIDs (normalizing case) and 32-char hex strings.
    #[test]
    fn parse_machine_id_accepts_uuid_and_32_hex() {
        assert_eq!(
            parse_machine_id("  01234567-89ab-cdef-0123-456789abcdef\r\n", r"E:\machine-id").ok(),
            Some("01234567-89ab-cdef-0123-456789abcdef".to_owned())
        );
        assert_eq!(
            parse_machine_id("01234567-89AB-CDEF-0123-456789ABCDEF", r"E:\machine-id").ok(),
            Some("01234567-89ab-cdef-0123-456789abcdef".to_owned())
        );
        assert_eq!(
            parse_machine_id("0123456789ABCDEF0123456789abcdef\n", r"E:\machine-id").ok(),
            Some("01234567-89ab-cdef-0123-456789abcdef".to_owned())
        );
    }

    // Empty, short, non-hex, or mis-hyphenated machine ids are rejected with a clear fix.
    #[test]
    fn parse_machine_id_rejects_malformed_values() {
        let bad = [
            "",
            "   \r\n",
            "01234567",
            "0123456789abcdef0123456789abcdeg",
            "01234567_89ab-cdef-0123-456789abcdef",
            "01234567-89ab-cdef-0123-456789abcde",
            "01234567-89ab-cdef-0123-456789abcdef0",
            "{01234567-89ab-cdef-0123-456789abcdef}",
            "{0123456789abcdef0123456789abcdef}",
            "urn:uuid:01234567-89ab-cdef-0123-456789abcdef",
        ];
        for sample in bad {
            let err = parse_machine_id(sample, r"E:\machine-id").err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.starts_with("RASK-INIT: invalid machine id in E:\\machine-id"), "expected error for {sample:?}, got {err:?}");
            assert!(err.contains("To fix:"));
        }
    }

    // Non-zero Windows exit codes (including NTSTATUS codes with low byte 0) never map to 0.
    #[test]
    fn exit_code_to_u8_never_reports_nonzero_as_zero() {
        assert_eq!(exit_code_to_u8(0), 0);
        assert_eq!(exit_code_to_u8(1), 1);
        assert_eq!(exit_code_to_u8(42), 42);
        assert_eq!(exit_code_to_u8(255), 255);
        assert_eq!(exit_code_to_u8(256), 1);
        assert_eq!(exit_code_to_u8(-1), 255);
        assert_eq!(exit_code_to_u8(i32::MIN), 1);
        // NTSTATUS with low byte 0x00 must become 1, not 0.
        let ntstatus_low_zero = i32::from_ne_bytes(0xC000_0100_u32.to_ne_bytes());
        assert_eq!(exit_code_to_u8(ntstatus_low_zero), 1);
        // STATUS_ACCESS_VIOLATION (0xC0000005) preserves non-zero low byte 5.
        let ntstatus_av = i32::from_ne_bytes(0xC000_0005_u32.to_ne_bytes());
        assert_eq!(exit_code_to_u8(ntstatus_av), 5);
    }

    // Exit line starts and ends with a newline so crates/host/src/result.rs parses it reliably.
    #[test]
    fn format_exit_line_matches_host_protocol() {
        assert_eq!(format_exit_line(0), "\nRASK-EXIT 0\n");
        assert_eq!(format_exit_line(3), "\nRASK-EXIT 3\n");
        assert_eq!(format_exit_line(255), "\nRASK-EXIT 255\n");
    }

    // JobMode picks jit_config over run.ps1, handles script-only, and rejects empty or missing payloads.
    #[test]
    fn detect_job_mode_selects_runner_or_script_and_rejects_bad_inputs() {
        let dir = temp_dir_for_test("job-mode");
        std::fs::remove_dir_all(&dir).unwrap_or(());
        assert!(std::fs::create_dir_all(&dir).is_ok());

        // Neither present -> error.
        let none_err = detect_job_mode(&dir).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(none_err.contains("neither jit_config nor run.ps1"));

        // Script only -> Script mode.
        assert!(std::fs::write(dir.join("run.ps1"), "Write-Host ok\n").is_ok());
        assert_eq!(detect_job_mode(&dir).ok(), Some(JobMode::Script { path: dir.join("run.ps1") }));

        // Both jit_config and run.ps1 -> Runner mode takes precedence.
        assert!(std::fs::write(dir.join("jit_config"), "  eyJ0b2tlbiI6Inh5eiJ9\r\n").is_ok());
        assert_eq!(
            detect_job_mode(&dir).ok(),
            Some(JobMode::Runner {
                jit_config: "eyJ0b2tlbiI6Inh5eiJ9".to_owned()
            })
        );

        // Empty jit_config -> error (does not silently fall back to run.ps1).
        assert!(std::fs::write(dir.join("jit_config"), "   \n").is_ok());
        let empty_err = detect_job_mode(&dir).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(empty_err.contains("is empty"));

        // Internal newline, spaces, or control characters in jit_config -> error.
        for bad_jit in ["line1\nline2\n", "token with space", "token\0null", "tok\x07bell"] {
            assert!(std::fs::write(dir.join("jit_config"), bad_jit).is_ok());
            let invalid_err = detect_job_mode(&dir).err().map(|e| e.to_string()).unwrap_or_default();
            assert!(invalid_err.contains("must not contain internal whitespace"), "expected error for {bad_jit:?}, got {invalid_err:?}");
        }

        std::fs::remove_dir_all(&dir).unwrap_or(());
    }

    // Netsh interface parser finds the connected non-loopback Ethernet adapter, including spaces in names.
    #[test]
    fn parse_netsh_interface_name_handles_real_windows_tables() {
        let standard = "\r\n\
Idx     Met         MTU          State                Name\r\n\
---  ----------  ----------  ------------  ---------------------------\r\n\
  1          75  4294967295  connected     Loopback Pseudo-Interface 1\r\n\
  5          25        1500  connected     Ethernet\r\n";
        assert_eq!(parse_netsh_interface_name(standard), Some("Ethernet".to_owned()));

        let multi_word = "\n\
Idx     Met         MTU          State                Name\n\
---  ----------  ----------  ------------  ---------------------------\n\
  1          75  4294967295  connected     Loopback Pseudo-Interface 1\n\
  4          25        1500  disconnected  Ethernet\n\
  9          25        1500  connected     Ethernet Instance 0\n";
        assert_eq!(parse_netsh_interface_name(multi_word), Some("Ethernet Instance 0".to_owned()));

        let none_connected = "\n\
Idx     Met         MTU          State                Name\n\
---  ----------  ----------  ------------  ---------------------------\n\
  1          75  4294967295  connected     Loopback Pseudo-Interface 1\n\
  4          25        1500  disconnected  Ethernet\n";
        assert_eq!(parse_netsh_interface_name(none_connected), None);

        // Loopback on a non-1 index is still skipped by name match.
        let non_one_loopback = "\n\
Idx     Met         MTU          State                Name\n\
---  ----------  ----------  ------------  ---------------------------\n\
 12          75  4294967295  connected     Loopback Pseudo-Interface 2\n\
 15          25        1500  connected     VirtIO Ethernet\n";
        assert_eq!(parse_netsh_interface_name(non_one_loopback), Some("VirtIO Ethernet".to_owned()));
    }

    // Double-NUL UTF-16 multi-string decoder handles empty, single, multi, and trailing-data buffers.
    #[test]
    fn decode_utf16_multi_string_parses_win32_lists() {
        assert_eq!(decode_utf16_multi_string(&[]), Vec::<String>::new());
        assert_eq!(decode_utf16_multi_string(&[0, 0]), Vec::<String>::new());

        let mut single: Vec<u16> = r"D:\".encode_utf16().collect();
        single.push(0);
        single.push(0);
        assert_eq!(decode_utf16_multi_string(&single), vec![r"D:\".to_owned()]);

        let mut multi: Vec<u16> = r"D:\".encode_utf16().collect();
        multi.push(0);
        multi.extend(r"E:\".encode_utf16());
        multi.push(0);
        multi.push(0);
        // Anything after the double-NUL terminator must be ignored.
        multi.extend("IGNORED".encode_utf16());
        assert_eq!(decode_utf16_multi_string(&multi), vec![r"D:\".to_owned(), r"E:\".to_owned()]);

        // Buffer ending without double-NUL still decodes cleanly without panicking.
        let no_term: Vec<u16> = r"F:\".encode_utf16().collect();
        assert_eq!(decode_utf16_multi_string(&no_term), vec![r"F:\".to_owned()]);
    }

    // Valid env file parses KEY=VALUE lines with CRLF/blank lines and preserves '=' inside values.
    #[test]
    fn parse_env_file_accepts_valid_entries() {
        let input = "\r\n  \nRASK_IMAGE_FROM=base\r\nRASK_IMAGE_SAVE=win-unity\nEMPTY=\nEQ=a=b\n";
        let parsed = parse_env_file(input, r"E:\env").ok();
        assert_eq!(
            parsed,
            Some(vec![
                ("RASK_IMAGE_FROM".to_owned(), "base".to_owned()),
                ("RASK_IMAGE_SAVE".to_owned(), "win-unity".to_owned()),
                ("EMPTY".to_owned(), String::new()),
                ("EQ".to_owned(), "a=b".to_owned()),
            ])
        );
    }

    // Invalid env lines fail with path, line number, reason, and fix.
    #[test]
    fn parse_env_file_rejects_malformed_lines() {
        let cases = [
            ("NO_EQ", 1, "expected KEY=VALUE"),
            ("OK=1\n9BAD=2", 2, "key must start with"),
            ("=val", 1, "key must start with"),
            ("BAD-KEY=val", 1, "key must start with"),
            ("KEY=a\0b", 1, "NUL"),
        ];
        for (input, expected_line, expected_reason) in cases {
            let err = parse_env_file(input, r"E:\env").err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.contains(r"E:\env"), "missing path in {err}");
            assert!(err.contains(&format!("line {expected_line}")), "missing line in {err}");
            assert!(err.contains(expected_reason), "missing reason in {err}");
            assert!(err.contains("To fix:"), "missing fix in {err}");
        }
    }

    // Missing optional env file returns an empty list, and existing env file loads cleanly.
    #[test]
    fn load_optional_env_file_handles_missing_and_present() {
        let dir = temp_dir_for_test("env-file");
        std::fs::remove_dir_all(&dir).unwrap_or(());
        assert!(std::fs::create_dir_all(&dir).is_ok());

        let env_path = dir.join("env");
        assert_eq!(load_optional_env_file(&env_path).ok(), Some(Vec::new()));

        assert!(std::fs::write(&env_path, "RASK_IMAGE_FROM=base\r\nRASK_IMAGE_SAVE=proj\r\n").is_ok());
        assert_eq!(
            load_optional_env_file(&env_path).ok(),
            Some(vec![
                ("RASK_IMAGE_FROM".to_owned(), "base".to_owned()),
                ("RASK_IMAGE_SAVE".to_owned(), "proj".to_owned()),
            ])
        );

        std::fs::remove_dir_all(&dir).unwrap_or(());
    }

    // collect_scrub_dirs deduplicates %TEMP% case-insensitively against C:\Windows\Temp and _diag.
    #[test]
    fn collect_scrub_dirs_deduplicates_temp_case_insensitively() {
        assert_eq!(
            collect_scrub_dirs(None),
            vec![PathBuf::from(r"C:\Windows\Temp"), PathBuf::from(r"C:\actions-runner\_diag")]
        );
        assert_eq!(
            collect_scrub_dirs(Some(r"c:\windows\temp\")),
            vec![PathBuf::from(r"C:\Windows\Temp"), PathBuf::from(r"C:\actions-runner\_diag")]
        );
        assert_eq!(
            collect_scrub_dirs(Some(r"C:\Users\Administrator\AppData\Local\Temp")),
            vec![
                PathBuf::from(r"C:\Windows\Temp"),
                PathBuf::from(r"C:\Users\Administrator\AppData\Local\Temp"),
                PathBuf::from(r"C:\actions-runner\_diag"),
            ]
        );
    }

    // scrub_dir_children deletes files and nested subdirs while keeping the dir itself and ignoring missing dirs.
    #[test]
    fn scrub_dir_children_removes_children_and_ignores_missing() {
        let dir = temp_dir_for_test("scrub-children");
        std::fs::remove_dir_all(&dir).unwrap_or(());
        assert!(std::fs::create_dir_all(dir.join("sub/nested")).is_ok());
        assert!(std::fs::write(dir.join("a.tmp"), "hello").is_ok());
        assert!(std::fs::write(dir.join("sub/nested/b.tmp"), "world").is_ok());

        let warnings = scrub_dir_children(&dir);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert!(dir.is_dir());
        assert_eq!(std::fs::read_dir(&dir).ok().map(|rd| rd.count()), Some(0));

        // Missing dir produces no warnings.
        assert!(scrub_dir_children(&dir.join("missing")).is_empty());

        std::fs::remove_dir_all(&dir).unwrap_or(());
    }

    // Top-level symlinked scrub dir removes only the symlink and leaves its target untouched.
    #[cfg(unix)]
    #[test]
    fn scrub_dir_children_does_not_traverse_top_level_symlink() {
        let dir = temp_dir_for_test("scrub-top-link");
        let target = temp_dir_for_test("scrub-top-target");
        std::fs::remove_dir_all(&dir).unwrap_or(());
        std::fs::remove_dir_all(&target).unwrap_or(());
        assert!(std::fs::create_dir_all(&dir).is_ok());
        assert!(std::fs::create_dir_all(&target).is_ok());
        assert!(std::fs::write(target.join("keep.txt"), "precious").is_ok());

        let link = dir.join("_diag");
        assert!(std::os::unix::fs::symlink(&target, &link).is_ok());

        let warnings = scrub_dir_children(&link);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert!(std::fs::symlink_metadata(&link).is_err(), "top-level symlink must be removed");
        assert!(target.join("keep.txt").is_file(), "symlink target must remain intact");

        std::fs::remove_dir_all(&dir).unwrap_or(());
        std::fs::remove_dir_all(&target).unwrap_or(());
    }

    // Junction target normalization strips \\?\ and \??\ prefixes and matches case-insensitively.
    #[test]
    fn junction_target_matches_handles_prefixes_case_and_trailing_slashes() {
        for good in [r"C:\work", r"c:\work\", r"\\?\C:\work", r"\\?\c:\work\", r"\??\C:\work"] {
            assert!(junction_target_matches(Path::new(good), r"C:\work"), "expected match for {good:?}");
        }
        for bad in [r"D:\a", r"C:\work2", r"C:\actions-runner\_work", ""] {
            assert!(!junction_target_matches(Path::new(bad), r"C:\work"), "unexpected match for {bad:?}");
        }
    }
}
