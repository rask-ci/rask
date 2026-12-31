//! Isolated S3 credential provider (`file` mode-0600 JSON and opt-in AWS EC2 IMDSv2).
//!
//! All S3 secret loading lives strictly inside this module:
//! - `{ "type": "file", "path": "..." }` reads a mode-`0600` JSON file without following symlinks
//!   (works across office hosts, AWS static keys, Hetzner, Cloudflare R2, GCS HMAC, VersityGW).
//! - `{ "type": "ec2_imds" }` uses AWS EC2 IMDSv2 (`169.254.169.254`) ONLY when explicitly
//!   configured (never auto-probed) and refreshes cached credentials before expiration.
//! - Secret fields are redacted in `Debug` output so credentials never leak into logs.

use std::fmt;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::Deserialize;
use thiserror::Error;

use crate::config::S3AuthConfig;
use crate::images::open_regular_nofollow;
use crate::util::{lock_unpoison, unix_now_secs};

/// AWS EC2 IMDSv2 link-local endpoint (used only when `auth.type == "ec2_imds"`).
const EC2_IMDS_BASE_URL: &str = "http://169.254.169.254";

/// IMDSv2 HTTP timeout (link-local hop; fails fast if IMDS is disabled or unreachable).
const IMDS_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum size of a local S3 credentials JSON file (64 KiB).
const MAX_CRED_FILE_BYTES: u64 = 64 * 1024;

/// Maximum size of an IMDS HTTP response body (64 KiB).
const MAX_IMDS_BODY_BYTES: u64 = 64 * 1024;

/// Refresh cached IMDS credentials this many seconds before their reported `Expiration`.
const IMDS_REFRESH_MARGIN_SECS: u64 = 300;

/// S3 access credentials returned by [`S3AuthProvider`].
#[derive(Clone, PartialEq, Eq)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field("session_token", &self.session_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Errors loading or refreshing S3 credentials.
#[derive(Debug, Error)]
pub enum S3AuthError {
    #[error("ERROR: cannot open S3 credentials file {}: {error}. To fix: check storage.auth.path and ensure it is a regular mode-0600 file.", path.display())]
    ReadFile {
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: S3 credentials file {} has mode {mode:04o} (must be exact mode 0600). To fix: chmod 600 {}.", path.display(), path.display())]
    InsecurePermissions { path: PathBuf, mode: u32 },
    #[error("ERROR: invalid S3 credentials JSON in {}: {reason}. To fix: write {{\"access_key_id\": \"...\", \"secret_access_key\": \"...\"}} in {}.", path.display(), path.display())]
    BadFileJson { path: PathBuf, reason: String },
    #[error("ERROR: EC2 IMDSv2 request failed while trying to {step}: {detail}. To fix: verify this host runs on AWS EC2 with an attached IAM role and IMDSv2 enabled, or switch storage.auth to {{\"type\": \"file\", \"path\": \"...\"}}.")]
    Imds { step: &'static str, detail: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFileCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

#[derive(Deserialize)]
struct RawImdsCredentials {
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: String,
    #[serde(rename = "Token")]
    token: Option<String>,
    #[serde(rename = "Expiration")]
    expiration: String,
}

struct CachedImds {
    creds: S3Credentials,
    expires_at_unix: u64,
}

enum AuthInner {
    File {
        creds: S3Credentials,
    },
    Ec2Imds {
        base_url: String,
        agent: ureq::Agent,
        cached: Mutex<Option<CachedImds>>,
        /// Serializes IMDSv2 refreshes so concurrent S3 workers never stampede `169.254.169.254`.
        refresh_lock: Mutex<()>,
    },
}

/// Thread-safe S3 credential provider.
pub struct S3AuthProvider {
    inner: AuthInner,
}

impl S3AuthProvider {
    /// Constructs and validates the configured S3 auth provider.
    /// For `file`, reads and checks `0600` permissions immediately so misconfiguration fails on startup.
    /// For `ec2_imds`, constructs the HTTP client without probing until credentials are requested.
    pub fn new(config: &S3AuthConfig) -> Result<Self, S3AuthError> {
        match config {
            S3AuthConfig::File { path } => {
                let creds = load_credentials_file(path)?;
                Ok(Self {
                    inner: AuthInner::File { creds },
                })
            }
            S3AuthConfig::Ec2Imds => Ok(Self::new_ec2_imds_with_base(EC2_IMDS_BASE_URL)),
        }
    }

    pub(crate) fn new_ec2_imds_with_base(base_url: &str) -> Self {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(IMDS_TIMEOUT))
                .http_status_as_error(false)
                .max_redirects(0)
                .proxy(None)
                .build(),
        );
        Self {
            inner: AuthInner::Ec2Imds {
                base_url: base_url.to_owned(),
                agent,
                cached: Mutex::new(None),
                refresh_lock: Mutex::new(()),
            },
        }
    }

    /// Returns currently valid S3 credentials, refreshing EC2 IMDSv2 credentials if near expiration.
    pub fn credentials(&self) -> Result<S3Credentials, S3AuthError> {
        match &self.inner {
            AuthInner::File { creds } => Ok(creds.clone()),
            AuthInner::Ec2Imds {
                base_url,
                agent,
                cached,
                refresh_lock,
            } => {
                if let Some(creds) = read_fresh_cached_imds(cached) {
                    return Ok(creds);
                }
                // Single-flight refresh: serialize IMDS HTTP calls and re-check cache once acquired.
                let _refresh_guard = lock_unpoison(refresh_lock);
                if let Some(creds) = read_fresh_cached_imds(cached) {
                    return Ok(creds);
                }
                let fresh = fetch_imds_credentials(agent, base_url)?;
                let out = fresh.creds.clone();
                *lock_unpoison(cached) = Some(fresh);
                Ok(out)
            }
        }
    }

    /// Returns `true` when this provider fetches refreshable temporary credentials (EC2 IMDSv2).
    pub fn is_refreshable(&self) -> bool {
        matches!(self.inner, AuthInner::Ec2Imds { .. })
    }

    /// Clears cached temporary credentials only if they still match `stale`, avoiding double
    /// invalidation when parallel workers encounter the same rotated STS token.
    pub fn invalidate_if_matching(&self, stale: &S3Credentials) {
        if let AuthInner::Ec2Imds { cached, .. } = &self.inner {
            let mut guard = lock_unpoison(cached);
            if let Some(entry) = guard.as_ref()
                && entry.creds.access_key_id == stale.access_key_id
                && entry.creds.session_token == stale.session_token
            {
                *guard = None;
            }
        }
    }

    /// Clears cached temporary credentials unconditionally (tests).
    #[cfg(test)]
    pub fn invalidate(&self) {
        if let AuthInner::Ec2Imds { cached, .. } = &self.inner {
            *lock_unpoison(cached) = None;
        }
    }
}

fn read_fresh_cached_imds(cached: &Mutex<Option<CachedImds>>) -> Option<S3Credentials> {
    let now = unix_now_secs();
    let guard = lock_unpoison(cached);
    if let Some(entry) = guard.as_ref()
        && now.saturating_add(IMDS_REFRESH_MARGIN_SECS) < entry.expires_at_unix
    {
        return Some(entry.creds.clone());
    }
    None
}

fn load_credentials_file(path: &Path) -> Result<S3Credentials, S3AuthError> {
    let file = open_regular_nofollow(path).map_err(|error| S3AuthError::ReadFile { path: path.to_owned(), error })?;
    let meta = file.metadata().map_err(|error| S3AuthError::ReadFile { path: path.to_owned(), error })?;
    let mode = meta.permissions().mode() & 0o7777;
    if mode != 0o600 {
        return Err(S3AuthError::InsecurePermissions { path: path.to_owned(), mode });
    }
    if meta.len() > MAX_CRED_FILE_BYTES {
        return Err(S3AuthError::BadFileJson {
            path: path.to_owned(),
            reason: format!("file size {} exceeds maximum of {MAX_CRED_FILE_BYTES} bytes", meta.len()),
        });
    }
    let mut text = String::new();
    file.take(MAX_CRED_FILE_BYTES.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|error| S3AuthError::ReadFile { path: path.to_owned(), error })?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_CRED_FILE_BYTES {
        return Err(S3AuthError::BadFileJson {
            path: path.to_owned(),
            reason: format!("file content grew beyond maximum of {MAX_CRED_FILE_BYTES} bytes while reading"),
        });
    }
    let raw: RawFileCredentials = serde_json::from_str(&text).map_err(|error| S3AuthError::BadFileJson {
        path: path.to_owned(),
        reason: error.to_string(),
    })?;
    if raw.access_key_id.trim().is_empty() {
        return Err(S3AuthError::BadFileJson {
            path: path.to_owned(),
            reason: String::from("'access_key_id' must not be empty"),
        });
    }
    if raw.secret_access_key.trim().is_empty() {
        return Err(S3AuthError::BadFileJson {
            path: path.to_owned(),
            reason: String::from("'secret_access_key' must not be empty"),
        });
    }
    let session_token = raw.session_token.filter(|t| !t.trim().is_empty());
    Ok(S3Credentials {
        access_key_id: raw.access_key_id,
        secret_access_key: raw.secret_access_key,
        session_token,
    })
}

fn imds_read_ok(
    result: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    step: &'static str,
    read_step: &'static str,
) -> Result<String, S3AuthError> {
    let mut resp = result.map_err(|error| S3AuthError::Imds {
        step,
        detail: error.to_string(),
    })?;
    let status = resp.status().as_u16();
    if status != 200 {
        return Err(S3AuthError::Imds {
            step,
            detail: format!("HTTP {status}"),
        });
    }
    read_bounded_string(&mut resp, MAX_IMDS_BODY_BYTES, read_step)
}

fn fetch_imds_credentials(agent: &ureq::Agent, base_url: &str) -> Result<CachedImds, S3AuthError> {
    // 1. Obtain IMDSv2 session token.
    let token_url = format!("{base_url}/latest/api/token");
    let token = imds_read_ok(
        agent.put(&token_url).header("X-aws-ec2-metadata-token-ttl-seconds", "21600").send_empty(),
        "fetch IMDSv2 token",
        "read IMDSv2 token",
    )?;
    let token = token.trim().to_owned();
    if token.is_empty() {
        return Err(S3AuthError::Imds {
            step: "fetch IMDSv2 token",
            detail: String::from("empty token returned"),
        });
    }

    // 2. Discover attached IAM role name.
    let role_list_url = format!("{base_url}/latest/meta-data/iam/security-credentials/");
    let role_body = imds_read_ok(
        agent.get(&role_list_url).header("X-aws-ec2-metadata-token", &token).call(),
        "query IAM role name",
        "read IAM role name",
    )?;
    let Some(role_name) = role_body.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return Err(S3AuthError::Imds {
            step: "query IAM role name",
            detail: String::from("no IAM role attached to instance"),
        });
    };
    if !is_safe_imds_role_name(role_name) {
        return Err(S3AuthError::Imds {
            step: "validate IAM role name",
            detail: format!("unexpected characters in role name '{role_name}'"),
        });
    }

    // 3. Fetch temporary role credentials.
    let creds_url = format!("{base_url}/latest/meta-data/iam/security-credentials/{role_name}");
    let creds_body = imds_read_ok(
        agent.get(&creds_url).header("X-aws-ec2-metadata-token", &token).call(),
        "fetch IAM role credentials",
        "read IAM role credentials",
    )?;
    let raw: RawImdsCredentials = serde_json::from_str(&creds_body).map_err(|error| S3AuthError::Imds {
        step: "parse IAM role credentials JSON",
        detail: error.to_string(),
    })?;
    if raw.access_key_id.trim().is_empty() || raw.secret_access_key.trim().is_empty() {
        return Err(S3AuthError::Imds {
            step: "validate IAM role credentials",
            detail: String::from("AccessKeyId or SecretAccessKey is empty"),
        });
    }
    let Some(session_token) = raw.token.filter(|t| !t.trim().is_empty()) else {
        return Err(S3AuthError::Imds {
            step: "validate IAM role credentials",
            detail: String::from("IMDSv2 Token is missing or empty"),
        });
    };
    let Some(expires_at_unix) = parse_iso8601_utc_secs(&raw.expiration) else {
        return Err(S3AuthError::Imds {
            step: "parse IAM credential Expiration",
            detail: format!("unparseable timestamp '{}'", raw.expiration),
        });
    };
    let now = unix_now_secs();
    if expires_at_unix <= now {
        return Err(S3AuthError::Imds {
            step: "validate IAM credential Expiration",
            detail: format!("credential expiration '{}' is not in the future", raw.expiration),
        });
    }
    Ok(CachedImds {
        creds: S3Credentials {
            access_key_id: raw.access_key_id,
            secret_access_key: raw.secret_access_key,
            session_token: Some(session_token),
        },
        expires_at_unix,
    })
}

fn read_bounded_string(resp: &mut ureq::http::Response<ureq::Body>, max_bytes: u64, step: &'static str) -> Result<String, S3AuthError> {
    let mut buf = Vec::new();
    let reader = resp.body_mut().as_reader();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|error| S3AuthError::Imds {
            step,
            detail: error.to_string(),
        })?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(S3AuthError::Imds {
            step,
            detail: format!("response exceeded limit of {max_bytes} bytes"),
        });
    }
    String::from_utf8(buf).map_err(|error| S3AuthError::Imds {
        step,
        detail: error.to_string(),
    })
}

fn is_safe_imds_role_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'=' | b',' | b'.' | b'@' | b'_' | b'-'))
}

/// Parses an ISO-8601 / RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or
/// `YYYY-MM-DDTHH:MM:SS.fffZ`) into Unix epoch seconds using pure integer civil-to-days math.
pub fn parse_iso8601_utc_secs(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let without_z = trimmed.strip_suffix('Z')?;
    let main_part = match without_z.split_once('.') {
        Some((before, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            before
        }
        None => without_z,
    };
    if main_part.len() != 19 {
        return None;
    }
    let bytes = main_part.as_bytes();
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let year: i64 = main_part.get(0..4)?.parse().ok()?;
    let month: u32 = main_part.get(5..7)?.parse().ok()?;
    let day: u32 = main_part.get(8..10)?.parse().ok()?;
    let hour: u64 = main_part.get(11..13)?.parse().ok()?;
    let minute: u64 = main_part.get(14..16)?.parse().ok()?;
    let second: u64 = main_part.get(17..19)?.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day > max_day {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let day_secs = days.checked_mul(86_400)?;
    let time_secs = hour.checked_mul(3_600)?.checked_add(minute.checked_mul(60)?)?.checked_add(second)?;
    day_secs.checked_add(time_secs)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm: days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<u64> {
    let y = if month <= 2 { year.checked_sub(1)? } else { year };
    let era = y.div_euclid(400);
    let yoe = u64::try_from(y.rem_euclid(400)).ok()?;
    let m = u64::from(month);
    let d = u64::from(day);
    let mp = if m > 2 { m.checked_sub(3)? } else { m.checked_add(9)? };
    let doy = (mp.checked_mul(153)?.checked_add(2)? / 5).checked_add(d.checked_sub(1)?)?;
    let doe = yoe.checked_mul(365)?.checked_add(yoe / 4)?.checked_sub(yoe / 100)?.checked_add(doy)?;
    let total = era.checked_mul(146_097)?.checked_add(i64::try_from(doe).ok()?)?.checked_sub(719_468)?;
    u64::try_from(total).ok()
}

#[cfg(test)]
pub(crate) mod test_imds {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread;

    /// Spawns a bounded mock EC2 IMDSv2 HTTP server on `127.0.0.1:0` handling `requests` calls.
    pub(crate) fn spawn_mock_imds(
        requests: usize,
        mut handler: impl FnMut(&str, &[String]) -> (&'static str, String) + Send + 'static,
    ) -> Result<(String, thread::JoinHandle<()>), String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let handle = thread::spawn(move || {
            for _ in 0..requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let Ok(cloned) = stream.try_clone() else {
                    break;
                };
                let mut reader = BufReader::new(cloned);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    break;
                }
                let mut headers = Vec::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                        break;
                    }
                    headers.push(line);
                }
                let (status, body) = handler(&req_line, &headers);
                let resp = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                if stream.write_all(resp.as_bytes()).is_err() {
                    break;
                }
            }
        });
        Ok((format!("http://{addr}"), handle))
    }
}

#[cfg(test)]
mod tests {
    use super::test_imds::spawn_mock_imds;
    use super::*;
    use crate::util::test_support::TestDir;
    use std::fs::{self, Permissions};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    // File auth enforces mode 0600, rejects symlinks and bad JSON, and redacts secrets in Debug.
    #[test]
    fn file_auth_enforces_0600_nofollow_and_redacts_debug() -> Result<(), String> {
        let dir = TestDir::new("s3-auth-file")?;
        let cred_path = dir.join("s3-creds.json");
        fs::write(&cred_path, r#"{ "access_key_id": "AKIAEXAMPLE", "secret_access_key": "SUPERSECRET123", "session_token": "TOK456" }"#)
            .map_err(|e| e.to_string())?;

        // Non-0600 modes (0644, 0400, 0700, 04600) -> refused with chmod 600 hint.
        for bad_mode in [0o644_u32, 0o400, 0o700, 0o4600] {
            fs::set_permissions(&cred_path, Permissions::from_mode(bad_mode)).map_err(|e| e.to_string())?;
            let err = match S3AuthProvider::new(&S3AuthConfig::File { path: cred_path.clone() }) {
                Ok(_) => return Err(format!("expected mode {bad_mode:04o} to be refused")),
                Err(error) => error.to_string(),
            };
            assert!(err.contains("chmod 600"), "mode {bad_mode:04o}: {err}");
        }

        // Mode 0600 -> succeeds and redacts secrets in Debug.
        fs::set_permissions(&cred_path, Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        let provider = S3AuthProvider::new(&S3AuthConfig::File { path: cred_path.clone() }).map_err(|e| e.to_string())?;
        let creds = provider.credentials().map_err(|e| e.to_string())?;
        assert_eq!(creds.access_key_id, "AKIAEXAMPLE");
        assert_eq!(creds.secret_access_key, "SUPERSECRET123");
        assert_eq!(creds.session_token.as_deref(), Some("TOK456"));
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("AKIAEXAMPLE"), "{dbg}");
        assert!(!dbg.contains("SUPERSECRET123"), "secret leaked in Debug: {dbg}");
        assert!(!dbg.contains("TOK456"), "token leaked in Debug: {dbg}");

        // Symlink to valid mode-0600 file -> refused via O_NOFOLLOW.
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&cred_path, &link).map_err(|e| e.to_string())?;
        assert!(S3AuthProvider::new(&S3AuthConfig::File { path: link }).is_err());

        // Unknown field -> refused.
        fs::write(&cred_path, r#"{ "access_key_id": "A", "secret_access_key": "B", "extra": 1 }"#).map_err(|e| e.to_string())?;
        assert!(S3AuthProvider::new(&S3AuthConfig::File { path: cred_path }).is_err());
        Ok(())
    }

    // Opt-in EC2 IMDSv2 performs token -> role -> credentials, caches valid credentials, and
    // refreshes after `invalidate()`.
    #[test]
    fn ec2_imds_v2_fetches_caches_and_refreshes_credentials() -> Result<(), String> {
        let calls = Arc::new(AtomicUsize::new(0));
        let server_calls = Arc::clone(&calls);
        let (base_url, handle) = spawn_mock_imds(6, move |req_line, headers| {
            let count = server_calls.fetch_add(1, Ordering::SeqCst);
            if req_line.starts_with("PUT /latest/api/token ") {
                ("200 OK", String::from("imds-tok-123"))
            } else if req_line.starts_with("GET /latest/meta-data/iam/security-credentials/ ") {
                let has_tok = headers.iter().any(|h| h.to_ascii_lowercase().contains("x-aws-ec2-metadata-token: imds-tok-123"));
                if has_tok { ("200 OK", String::from("rask-host-role\n")) } else { ("401 Unauthorized", String::new()) }
            } else if req_line.starts_with("GET /latest/meta-data/iam/security-credentials/rask-host-role ") {
                let key_suffix = if count < 3 { "FIRST" } else { "SECOND" };
                (
                    "200 OK",
                    format!(r#"{{ "AccessKeyId": "ASIA{key_suffix}", "SecretAccessKey": "SEC{key_suffix}", "Token": "TOK{key_suffix}", "Expiration": "2099-01-01T00:00:00Z" }}"#),
                )
            } else {
                ("404 Not Found", String::new())
            }
        })?;

        let provider = S3AuthProvider::new_ec2_imds_with_base(&base_url);
        let c1 = provider.credentials().map_err(|e| e.to_string())?;
        assert_eq!(c1.access_key_id, "ASIAFIRST");
        assert_eq!(c1.session_token.as_deref(), Some("TOKFIRST"));
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        let c2 = provider.credentials().map_err(|e| e.to_string())?;
        assert_eq!(c2.access_key_id, "ASIAFIRST");
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        provider.invalidate();
        let c3 = provider.credentials().map_err(|e| e.to_string())?;
        assert_eq!(c3.access_key_id, "ASIASECOND");
        assert_eq!(calls.load(Ordering::SeqCst), 6);

        handle.join().map_err(|_| String::from("mock IMDS server thread panicked"))
    }

    // Concurrent IMDSv2 credential refreshes serialize behind one single-flight exchange (8 threads -> 3 HTTP calls),
    // and missing Token or expired timestamps are rejected.
    #[test]
    fn ec2_imds_single_flight_and_strict_token_expiration() -> Result<(), String> {
        use std::sync::Barrier;

        let calls = Arc::new(AtomicUsize::new(0));
        let server_calls = Arc::clone(&calls);
        let (base_url, server) = spawn_mock_imds(3, move |req_line, _| {
            server_calls.fetch_add(1, Ordering::SeqCst);
            let body = if req_line.starts_with("PUT /latest/api/token ") {
                thread::sleep(Duration::from_millis(20));
                String::from("sf-tok")
            } else if req_line.starts_with("GET /latest/meta-data/iam/security-credentials/ ") {
                String::from("sf-role")
            } else {
                String::from(r#"{ "AccessKeyId": "ASIASF", "SecretAccessKey": "SECSF", "Token": "TOKSF", "Expiration": "2099-01-01T00:00:00Z" }"#)
            };
            ("200 OK", body)
        })?;

        let provider = Arc::new(S3AuthProvider::new_ec2_imds_with_base(&base_url));
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (p, b) = (Arc::clone(&provider), Arc::clone(&barrier));
                thread::spawn(move || {
                    b.wait();
                    p.credentials()
                })
            })
            .collect();
        for h in handles {
            let creds = h.join().map_err(|_| String::from("worker panicked"))?.map_err(|e| e.to_string())?;
            assert_eq!(creds.access_key_id, "ASIASF");
            assert_eq!(creds.session_token.as_deref(), Some("TOKSF"));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3, "expected exactly 1 IMDS exchange across 8 parallel callers");
        server.join().map_err(|_| String::from("mock IMDS server panicked"))?;

        for bad_json in [
            r#"{ "AccessKeyId": "ASIA1", "SecretAccessKey": "SEC1", "Expiration": "2099-01-01T00:00:00Z" }"#,
            r#"{ "AccessKeyId": "ASIA1", "SecretAccessKey": "SEC1", "Token": "   ", "Expiration": "2099-01-01T00:00:00Z" }"#,
            r#"{ "AccessKeyId": "ASIA1", "SecretAccessKey": "SEC1", "Token": "TOK1", "Expiration": "2020-01-01T00:00:00Z" }"#,
        ] {
            let payload = bad_json.to_owned();
            let (bad_url, srv) = spawn_mock_imds(3, move |req_line, _| {
                let body = if req_line.starts_with("PUT /latest/api/token ") {
                    String::from("bad-tok")
                } else if req_line.starts_with("GET /latest/meta-data/iam/security-credentials/ ") {
                    String::from("bad-role")
                } else {
                    payload.clone()
                };
                ("200 OK", body)
            })?;
            assert!(S3AuthProvider::new_ec2_imds_with_base(&bad_url).credentials().is_err(), "expected rejection for {bad_json}");
            srv.join().map_err(|_| String::from("bad IMDS server panicked"))?;
        }
        Ok(())
    }

    // Pure integer ISO-8601 UTC timestamp parser matches known Unix epoch timestamps and rejects invalid inputs.
    #[test]
    fn parse_iso8601_utc_secs_handles_valid_and_invalid_dates() {
        assert_eq!(parse_iso8601_utc_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601_utc_secs("2024-02-29T12:34:56.789Z"), Some(1_709_210_096));
        assert_eq!(parse_iso8601_utc_secs("2026-12-04T00:00:00Z"), Some(1_796_342_400));
        assert_eq!(parse_iso8601_utc_secs("2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_iso8601_utc_secs("2026-13-01T00:00:00Z"), None);
        assert_eq!(parse_iso8601_utc_secs("not-a-date"), None);
    }
}
