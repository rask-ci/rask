//! Pure synchronous AWS Signature Version 4 S3 HTTP client (`ureq` 3 + `ring`).
//!
//! Zero async runtime (`tokio`-free), zero XML crate dependencies, zero redirects
//! (`.max_redirects(0)`), disabled automatic `Accept-Encoding` (`.accept_encoding(None)`),
//! real payload SHA-256 on every request, path-style URLs by default (configurable
//! virtual-hosted), single `DELETE` across keep-alive connections (avoids MD5 required by batch
//! `DeleteObjects` on Ceph/Hetzner), bounded transient retries, and fail-closed paginated
//! `ListObjectsV2`.

use std::io::Read;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ring::digest::{SHA256, digest};
use ring::hmac;
use thiserror::Error;
use ureq::config::AutoHeaderValue;

use crate::config::S3Config;
use crate::images::format_utc_compact;
use crate::s3_auth::{S3AuthError, S3AuthProvider, S3Credentials};
use crate::util::{hex_lower, unix_now_secs, uri_encode_segment};

/// Connect timeout for each S3 HTTP request.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// End-to-end timeout for a single S3 request (4 MiB compressed chunk or manifest).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum body size accepted for `ListObjectsV2` XML pages (8 MiB).
const MAX_LIST_XML_BYTES: usize = 8 * 1024 * 1024;

/// Maximum `ListObjectsV2` pages followed before failing closed (10,000 pages = up to 10M keys).
const MAX_LIST_PAGES: usize = 10_000;

/// Maximum attempts per request on transient transport/5xx/429/408 errors.
const MAX_RETRY_ATTEMPTS: u32 = 4;

/// Base backoff between transient retries (doubles each attempt: 100ms, 200ms, 400ms).
const BASE_RETRY_BACKOFF_MS: u64 = 100;

/// SHA-256 hex digest of an empty byte slice (`""`).
const EMPTY_PAYLOAD_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// One object entry parsed from S3 `ListObjectsV2` XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3ObjectInfo {
    pub key: String,
    pub last_modified: String,
    pub size: u64,
}

/// Errors returned by [`S3Client`].
#[derive(Debug, Error)]
pub enum S3Error {
    #[error(transparent)]
    Auth(#[from] S3AuthError),
    #[error("ERROR: invalid S3 endpoint '{endpoint}': {reason}. To fix: use https://<host>[:<port>] (or http://127.0.0.1:<port> with path_style=true for local tests).")]
    InvalidEndpoint { endpoint: String, reason: String },
    #[error("ERROR: S3 {method} '{key}' failed after {attempts} attempt(s): {detail}. To fix: check S3 endpoint reachability, credentials, bucket permissions, and network health.")]
    Request {
        method: &'static str,
        key: String,
        attempts: u32,
        detail: String,
    },
    #[error("ERROR: S3 {method} '{key}' returned HTTP {status}: {detail}. To fix: check bucket name, credentials, and IAM permissions.")]
    HttpStatus {
        method: &'static str,
        key: String,
        status: u16,
        detail: String,
    },
    #[error("ERROR: S3 object '{key}' exceeded maximum allowed size of {max_bytes} bytes. To fix: inspect the object in S3; it may be corrupt or unexpected.")]
    BodyTooLarge { key: String, max_bytes: usize },
    #[error("ERROR: S3 ListObjectsV2 for prefix '{prefix}' returned malformed XML: {reason}. To fix: check endpoint S3 compatibility.")]
    BadListXml { prefix: String, reason: String },
    #[error("ERROR: S3 ListObjectsV2 for prefix '{prefix}' was truncated without a usable continuation token (fail closed): {reason}. To fix: check S3 provider pagination or narrow prefix.")]
    ListTruncated { prefix: String, reason: &'static str },
}

/// Thread-safe, cloneable synchronous SigV4 S3 client sharing one `ureq::Agent` keep-alive pool
/// and one [`S3AuthProvider`].
#[derive(Clone)]
pub struct S3Client {
    config: S3Config,
    scheme: String,
    authority: String,
    endpoint_path: String,
    auth: Arc<S3AuthProvider>,
    agent: ureq::Agent,
    retry_base_ms: u64,
}

impl S3Client {
    /// Creates a new S3 client from validated [`S3Config`].
    pub fn new(config: S3Config) -> Result<Self, S3Error> {
        let auth = Arc::new(S3AuthProvider::new(&config.auth)?);
        Self::with_auth(config, auth, BASE_RETRY_BACKOFF_MS)
    }

    fn with_auth(config: S3Config, auth: Arc<S3AuthProvider>, retry_base_ms: u64) -> Result<Self, S3Error> {
        let safe_endpoint = crate::config::redact_url_for_error(&config.endpoint);
        crate::config::validate_s3_endpoint_and_style(&config.endpoint, config.path_style).map_err(|reason| S3Error::InvalidEndpoint {
            endpoint: safe_endpoint.clone(),
            reason,
        })?;
        let (scheme, rest) = if let Some(rest) = config.endpoint.strip_prefix("https://") {
            ("https", rest)
        } else if let Some(rest) = config.endpoint.strip_prefix("http://") {
            ("http", rest)
        } else {
            return Err(S3Error::InvalidEndpoint {
                endpoint: safe_endpoint,
                reason: String::from("endpoint must start with https:// or http://"),
            });
        };
        let (raw_authority, endpoint_path) = match rest.split_once('/') {
            Some((auth_part, path_part)) => {
                let trimmed = path_part.trim_matches('/');
                let clean_path = if trimmed.is_empty() {
                    String::new()
                } else {
                    format!("/{trimmed}")
                };
                (auth_part, clean_path)
            }
            None => (rest, String::new()),
        };
        // Normalize host to lowercase so our SigV4 canonical `host:` header always matches
        // the normalized `Host` header `ureq` emits on the wire.
        let authority = raw_authority.to_ascii_lowercase();
        if authority.is_empty() {
            return Err(S3Error::InvalidEndpoint {
                endpoint: safe_endpoint,
                reason: String::from("endpoint authority is empty"),
            });
        }
        let is_https = scheme == "https";
        let pool_cap = usize::try_from(config.concurrency).unwrap_or(8).saturating_mul(2).max(16);
        let mut builder = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(REQUEST_TIMEOUT))
            .http_status_as_error(false)
            .max_redirects(0)
            .accept_encoding(AutoHeaderValue::None)
            .https_only(is_https)
            .max_idle_connections(pool_cap)
            .max_idle_connections_per_host(pool_cap);
        if !is_https {
            builder = builder.proxy(None);
        }
        let agent = ureq::Agent::new_with_config(builder.build());
        Ok(Self {
            config,
            scheme: scheme.to_owned(),
            authority,
            endpoint_path,
            auth,
            agent,
            retry_base_ms,
        })
    }

    /// Verifies that credentials can be loaded/fetched once using this client's shared auth provider.
    pub fn verify_credentials(&self) -> Result<(), S3Error> {
        let _ = self.auth.credentials()?;
        Ok(())
    }

    /// Returns the validated [`S3Config`] backing this client.
    pub fn config(&self) -> &S3Config {
        &self.config
    }

    /// Joins the configured S3 prefix (if non-empty) with a relative key.
    pub fn full_key(&self, rel: &str) -> String {
        let clean = rel.trim_start_matches('/');
        if self.config.prefix.is_empty() {
            clean.to_owned()
        } else if clean.is_empty() {
            self.config.prefix.clone()
        } else {
            format!("{}/{clean}", self.config.prefix)
        }
    }

    /// Returns `Ok(true)` if `key` exists (HTTP 200), `Ok(false)` on HTTP 404.
    pub fn head_object(&self, key: &str) -> Result<bool, S3Error> {
        let resp = self.send_signed("HEAD", key, &[], &[], None)?;
        match resp.status {
            200 => Ok(true),
            404 => Ok(false),
            status => Err(S3Error::HttpStatus {
                method: "HEAD",
                key: key.to_owned(),
                status,
                detail: resp.error_snippet(),
            }),
        }
    }

    /// Downloads `key` up to `max_bytes`. Returns `Ok(None)` on HTTP 404.
    pub fn get_object(&self, key: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, S3Error> {
        let resp = self.send_signed_bounded("GET", key, &[], &[], None, max_bytes)?;
        match resp.status {
            200 => Ok(Some(resp.body)),
            404 => Ok(None),
            status => Err(S3Error::HttpStatus {
                method: "GET",
                key: key.to_owned(),
                status,
                detail: resp.error_snippet(),
            }),
        }
    }

    /// Uploads `body` to `key` with real payload SHA-256 signing.
    pub fn put_object(&self, key: &str, body: &[u8], content_type: &str) -> Result<(), S3Error> {
        let resp = self.send_signed("PUT", key, &[], body, Some(content_type))?;
        match resp.status {
            200 | 201 | 204 => Ok(()),
            status => Err(S3Error::HttpStatus {
                method: "PUT",
                key: key.to_owned(),
                status,
                detail: resp.error_snippet(),
            }),
        }
    }

    /// Deletes a single object `key` (treats 200, 204, and 404 as success).
    pub fn delete_object(&self, key: &str) -> Result<(), S3Error> {
        let resp = self.send_signed("DELETE", key, &[], &[], None)?;
        match resp.status {
            200 | 204 | 404 => Ok(()),
            status => Err(S3Error::HttpStatus {
                method: "DELETE",
                key: key.to_owned(),
                status,
                detail: resp.error_snippet(),
            }),
        }
    }

    /// Lists all objects under `prefix` using paginated `ListObjectsV2`.
    /// Fails closed if any page returns an error, malformed XML, or `IsTruncated=true` without
    /// a usable `NextContinuationToken` or beyond `MAX_LIST_PAGES`.
    pub fn list_objects_v2(&self, prefix: &str) -> Result<Vec<S3ObjectInfo>, S3Error> {
        let mut all = Vec::new();
        let mut continuation: Option<String> = None;

        for _ in 0..MAX_LIST_PAGES {
            let mut params: Vec<(&str, &str)> = vec![("list-type", "2")];
            if !prefix.is_empty() {
                params.push(("prefix", prefix));
            }
            if let Some(ref token) = continuation {
                params.push(("continuation-token", token.as_str()));
            }
            let resp = self.send_signed_bounded("GET", "", &params, &[], None, MAX_LIST_XML_BYTES)?;
            if resp.status != 200 {
                return Err(S3Error::HttpStatus {
                    method: "GET",
                    key: format!("?list-type=2&prefix={prefix}"),
                    status: resp.status,
                    detail: resp.error_snippet(),
                });
            }
            let xml = String::from_utf8(resp.body).map_err(|error| S3Error::BadListXml {
                prefix: prefix.to_owned(),
                reason: error.to_string(),
            })?;
            let page = parse_list_objects_v2_xml(&xml).map_err(|reason| S3Error::BadListXml {
                prefix: prefix.to_owned(),
                reason,
            })?;
            all.extend(page.objects);
            if !page.is_truncated {
                return Ok(all);
            }
            let Some(next_token) = page.next_continuation_token else {
                return Err(S3Error::ListTruncated {
                    prefix: prefix.to_owned(),
                    reason: "IsTruncated=true but NextContinuationToken is missing",
                });
            };
            if next_token.is_empty() || continuation.as_deref() == Some(next_token.as_str()) {
                return Err(S3Error::ListTruncated {
                    prefix: prefix.to_owned(),
                    reason: "NextContinuationToken did not advance",
                });
            }
            continuation = Some(next_token);
        }

        Err(S3Error::ListTruncated {
            prefix: prefix.to_owned(),
            reason: "exceeded maximum ListObjectsV2 page limit",
        })
    }

    fn send_signed(&self, method: &'static str, key: &str, query: &[(&str, &str)], body: &[u8], content_type: Option<&str>) -> Result<RawResponse, S3Error> {
        self.send_signed_bounded(method, key, query, body, content_type, 64 * 1024)
    }

    fn send_signed_bounded(
        &self,
        method: &'static str,
        key: &str,
        query: &[(&str, &str)],
        body: &[u8],
        content_type: Option<&str>,
        max_bytes: usize,
    ) -> Result<RawResponse, S3Error> {
        let payload_sha256 = if body.is_empty() {
            String::from(EMPTY_PAYLOAD_SHA256)
        } else {
            sha256_hex(body)
        };
        let (host_header, canonical_uri, url_base) = self.build_target(key);
        let canonical_query = build_canonical_query(query);
        let url = if canonical_query.is_empty() {
            url_base
        } else {
            format!("{url_base}?{canonical_query}")
        };

        let mut last_error = String::new();
        let mut auth_refreshed = false;
        for attempt in 1..=MAX_RETRY_ATTEMPTS {
            let creds = self.auth.credentials()?;
            let amz_date = format_utc_compact(unix_now_secs());
            let sig = sign_sigv4(
                &SigV4Input {
                    method,
                    canonical_uri: &canonical_uri,
                    canonical_query: &canonical_query,
                    host_header: &host_header,
                    payload_sha256: &payload_sha256,
                    amz_date: &amz_date,
                    region: &self.config.region,
                },
                &creds,
            );

            let apply_sigv4 = |mut req: ureq::RequestBuilder<ureq::typestate::WithoutBody>| {
                req = req
                    .header("x-amz-content-sha256", &payload_sha256)
                    .header("x-amz-date", &amz_date)
                    .header("Authorization", &sig.authorization);
                if let Some(tok) = &creds.session_token {
                    req = req.header("x-amz-security-token", tok);
                }
                req
            };
            let call_result = match method {
                "GET" => apply_sigv4(self.agent.get(&url)).call(),
                "HEAD" => apply_sigv4(self.agent.head(&url)).call(),
                "DELETE" => apply_sigv4(self.agent.delete(&url)).call(),
                "PUT" => {
                    let mut req = self
                        .agent
                        .put(&url)
                        .header("x-amz-content-sha256", &payload_sha256)
                        .header("x-amz-date", &amz_date)
                        .header("Authorization", &sig.authorization);
                    if let Some(tok) = &creds.session_token {
                        req = req.header("x-amz-security-token", tok);
                    }
                    if let Some(ct) = content_type {
                        req = req.header("Content-Type", ct);
                    }
                    req.send(body)
                }
                _ => {
                    return Err(S3Error::Request {
                        method,
                        key: key.to_owned(),
                        attempts: attempt,
                        detail: String::from("unsupported HTTP method"),
                    });
                }
            };

            match call_result {
                Ok(mut response) => {
                    let status = response.status().as_u16();
                    // HTTP HEAD carries no body, so AWS `400 ExpiredToken` on HEAD cannot be
                    // distinguished by XML `<Code>`; refresh IMDSv2 credentials once on HEAD 400
                    // alongside 401/403 (a genuine non-auth 400 still fails cleanly on retry).
                    if (matches!(status, 401 | 403) || (method == "HEAD" && status == 400))
                        && !auth_refreshed
                        && self.auth.is_refreshable()
                        && attempt < MAX_RETRY_ATTEMPTS
                    {
                        auth_refreshed = true;
                        self.auth.invalidate_if_matching(&creds);
                        continue;
                    }
                    if is_retryable_status(status) && attempt < MAX_RETRY_ATTEMPTS {
                        last_error = format!("transient HTTP {status}");
                        sleep_retry(self.retry_base_ms, attempt);
                        continue;
                    }
                    let resp_body = if method == "HEAD" {
                        Vec::new()
                    } else {
                        let read_cap = if status == 400 { max_bytes.max(64 * 1024) } else { max_bytes };
                        match read_bounded_body(&mut response, method, key, attempt, read_cap) {
                            Ok(bytes) => bytes,
                            Err(S3Error::Request { detail, .. }) if attempt < MAX_RETRY_ATTEMPTS => {
                                last_error = detail;
                                sleep_retry(self.retry_base_ms, attempt);
                                continue;
                            }
                            Err(err) => return Err(err),
                        }
                    };
                    if status == 400 {
                        let code = extract_allowlisted_s3_code(&resp_body);
                        if matches!(code, Some("ExpiredToken" | "InvalidToken" | "TokenRefreshRequired"))
                            && !auth_refreshed
                            && self.auth.is_refreshable()
                            && attempt < MAX_RETRY_ATTEMPTS
                        {
                            auth_refreshed = true;
                            self.auth.invalidate_if_matching(&creds);
                            continue;
                        }
                        if code == Some("RequestTimeout") && attempt < MAX_RETRY_ATTEMPTS {
                            last_error = String::from("transient HTTP 400 RequestTimeout");
                            sleep_retry(self.retry_base_ms, attempt);
                            continue;
                        }
                    }
                    return Ok(RawResponse { status, body: resp_body });
                }
                Err(error) => {
                    last_error = error.to_string();
                    if attempt < MAX_RETRY_ATTEMPTS {
                        sleep_retry(self.retry_base_ms, attempt);
                        continue;
                    }
                }
            }
        }

        Err(S3Error::Request {
            method,
            key: key.to_owned(),
            attempts: MAX_RETRY_ATTEMPTS,
            detail: last_error,
        })
    }

    fn build_target(&self, key: &str) -> (String, String, String) {
        let encoded_key = uri_encode_path(key.trim_start_matches('/'));
        if self.config.path_style {
            let host_header = strip_default_port(&self.scheme, &self.authority);
            let encoded_bucket = uri_encode_segment(&self.config.bucket);
            let canonical_uri = if encoded_key.is_empty() {
                format!("{}/{encoded_bucket}", self.endpoint_path)
            } else {
                format!("{}/{encoded_bucket}/{encoded_key}", self.endpoint_path)
            };
            let url_base = format!("{}://{host_header}{canonical_uri}", self.scheme);
            (host_header, canonical_uri, url_base)
        } else {
            let vhost_authority = format!("{}.{}", self.config.bucket, self.authority);
            let host_header = strip_default_port(&self.scheme, &vhost_authority);
            let canonical_uri = if encoded_key.is_empty() {
                if self.endpoint_path.is_empty() {
                    String::from("/")
                } else {
                    self.endpoint_path.clone()
                }
            } else {
                format!("{}/{encoded_key}", self.endpoint_path)
            };
            let url_base = format!("{}://{host_header}{canonical_uri}", self.scheme);
            (host_header, canonical_uri, url_base)
        }
    }
}

struct RawResponse {
    status: u16,
    body: Vec<u8>,
}

/// Allowlist of standard S3 XML `<Code>` values safe to surface in error logs.
const ALLOWED_S3_ERROR_CODES: &[&str] = &[
    "AccessDenied",
    "AccountProblem",
    "AllAccessDisabled",
    "AuthorizationHeaderMalformed",
    "BadDigest",
    "CredentialsNotSupported",
    "EntityTooLarge",
    "EntityTooSmall",
    "ExpiredToken",
    "IllegalLocationConstraintException",
    "IncompleteBody",
    "InternalError",
    "InvalidAccessKeyId",
    "InvalidArgument",
    "InvalidBucketName",
    "InvalidDigest",
    "InvalidPart",
    "InvalidRange",
    "InvalidRequest",
    "InvalidSecurity",
    "InvalidToken",
    "InvalidURI",
    "KeyTooLongError",
    "MalformedXML",
    "MaxMessageLengthExceeded",
    "MetadataTooLarge",
    "MethodNotAllowed",
    "MissingContentLength",
    "MissingSecurityHeader",
    "NoSuchBucket",
    "NoSuchKey",
    "NoSuchUpload",
    "NotImplemented",
    "OperationAborted",
    "PermanentRedirect",
    "PreconditionFailed",
    "RequestIsNotMultiPartContent",
    "RequestTimeout",
    "RequestTimeTooSkewed",
    "ServiceUnavailable",
    "SignatureDoesNotMatch",
    "SlowDown",
    "TemporaryRedirect",
    "TokenRefreshRequired",
    "TooManyBuckets",
    "XAmzContentSHA256Mismatch",
];

fn extract_allowlisted_s3_code(body: &[u8]) -> Option<&'static str> {
    let limit = body.len().min(8 * 1024);
    let text = std::str::from_utf8(body.get(..limit)?).ok()?;
    let raw_code = extract_xml_tag(text, "Code")?.trim();
    ALLOWED_S3_ERROR_CODES.iter().copied().find(|&allowed| allowed == raw_code)
}

fn extract_safe_request_id(body: &[u8]) -> Option<String> {
    let limit = body.len().min(8 * 1024);
    let text = std::str::from_utf8(body.get(..limit)?).ok()?;
    let raw_id = extract_xml_tag(text, "RequestId").or_else(|| extract_xml_tag(text, "RequestID"))?.trim();
    if raw_id.is_empty()
        || raw_id.len() > 64
        || !raw_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+' | b'/' | b'='))
    {
        return None;
    }
    Some(raw_id.to_owned())
}

impl RawResponse {
    /// Returns a redacted error summary containing only an allowlisted S3 `<Code>` and safe
    /// `<RequestId>`, never echoing raw HTTP response bodies (which may reflect signed headers
    /// such as `x-amz-security-token`).
    fn error_snippet(&self) -> String {
        if self.body.is_empty() {
            return String::from("(empty body)");
        }
        let code = extract_allowlisted_s3_code(&self.body);
        let req_id = extract_safe_request_id(&self.body);
        match (code, req_id) {
            (Some(c), Some(id)) => format!("Code={c}, RequestId={id}"),
            (Some(c), None) => format!("Code={c}"),
            (None, Some(id)) => format!("RequestId={id} (body redacted)"),
            (None, None) => String::from("(error body redacted)"),
        }
    }
}

fn read_bounded_body(
    response: &mut ureq::http::Response<ureq::Body>,
    method: &'static str,
    key: &str,
    attempt: u32,
    max_bytes: usize,
) -> Result<Vec<u8>, S3Error> {
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let prealloc = response
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map_or(0, |cl| cl.min(max_bytes));
    let mut buf = Vec::with_capacity(prealloc);
    response
        .body_mut()
        .as_reader()
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|error| S3Error::Request {
            method,
            key: key.to_owned(),
            attempts: attempt,
            detail: error.to_string(),
        })?;
    if buf.len() > max_bytes {
        return Err(S3Error::BodyTooLarge {
            key: key.to_owned(),
            max_bytes,
        });
    }
    Ok(buf)
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn sleep_retry(base_ms: u64, attempt: u32) {
    if base_ms == 0 {
        return;
    }
    let shift = attempt.saturating_sub(1).min(6);
    let factor = 1_u64.checked_shl(shift).unwrap_or(1);
    let wait_ms = base_ms.saturating_mul(factor).min(5_000);
    thread::sleep(Duration::from_millis(wait_ms));
}

fn strip_default_port(scheme: &str, authority: &str) -> String {
    if scheme == "https"
        && let Some(host) = authority.strip_suffix(":443")
    {
        return host.to_owned();
    }
    if scheme == "http"
        && let Some(host) = authority.strip_suffix(":80")
    {
        return host.to_owned();
    }
    authority.to_owned()
}

/// Output of SigV4 signing (split out so unit tests can assert against AWS official test vectors).
#[derive(Debug, PartialEq, Eq)]
struct SigV4Output {
    authorization: String,
    #[cfg(test)]
    signature_hex: String,
}

struct SigV4Input<'a> {
    method: &'a str,
    canonical_uri: &'a str,
    canonical_query: &'a str,
    host_header: &'a str,
    payload_sha256: &'a str,
    amz_date: &'a str,
    region: &'a str,
}

fn sign_sigv4(input: &SigV4Input<'_>, creds: &S3Credentials) -> SigV4Output {
    let date_stamp = input.amz_date.get(0..8).unwrap_or("19700101");
    let (canonical_headers, signed_headers) = match &creds.session_token {
        Some(token) => (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\nx-amz-security-token:{token}\n",
                input.host_header, input.payload_sha256, input.amz_date
            ),
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        ),
        None => (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
                input.host_header, input.payload_sha256, input.amz_date
            ),
            "host;x-amz-content-sha256;x-amz-date",
        ),
    };

    let canonical_request = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        input.method, input.canonical_uri, input.canonical_query, input.payload_sha256
    );
    let canonical_hash = sha256_hex(canonical_request.as_bytes());
    let scope = format!("{date_stamp}/{}/s3/aws4_request", input.region);
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{}\n{scope}\n{canonical_hash}", input.amz_date);

    let secret_key = format!("AWS4{}", creds.secret_access_key);
    let k_date = hmac_sha256(secret_key.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, input.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig_bytes = hmac_sha256(&k_signing, string_to_sign.as_bytes());
    let signature_hex = hex_lower(&sig_bytes);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature_hex}",
        creds.access_key_id
    );
    SigV4Output {
        authorization,
        #[cfg(test)]
        signature_hex,
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&signing_key, data);
    let mut out = [0_u8; 32];
    for (dst, &src) in out.iter_mut().zip(tag.as_ref().iter()) {
        *dst = src;
    }
    out
}

/// Computes lowercase hex SHA-256 digest of `data` using `ring`.
pub fn sha256_hex(data: &[u8]) -> String {
    let d = digest(&SHA256, data);
    hex_lower(d.as_ref())
}

/// Encodes each `/`-separated path segment while preserving `/` delimiters.
fn uri_encode_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(path.len());
    for (idx, seg) in path.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(&uri_encode_segment(seg));
    }
    out
}

fn build_canonical_query(params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params.iter().map(|&(k, v)| (uri_encode_segment(k), uri_encode_segment(v))).collect();
    encoded.sort_unstable();
    let mut out = String::new();
    for (idx, (k, v)) in encoded.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

struct ListPage {
    objects: Vec<S3ObjectInfo>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

/// Minimal fail-closed XML parser for S3 `ListObjectsV2` responses (zero extra crate dependencies).
fn parse_list_objects_v2_xml(xml: &str) -> Result<ListPage, String> {
    let Some(open_pos) = xml.find("<ListBucketResult") else {
        return Err(String::from("missing <ListBucketResult> root element"));
    };
    let Some(after_open_name) = xml.get(open_pos.saturating_add("<ListBucketResult".len())..) else {
        return Err(String::from("truncated <ListBucketResult> opening tag"));
    };
    let Some(open_gt) = after_open_name.find('>') else {
        return Err(String::from("unterminated <ListBucketResult> opening tag"));
    };
    let Some(after_root) = after_open_name.get(open_gt.saturating_add(1)..) else {
        return Err(String::from("truncated <ListBucketResult> body"));
    };
    let Some(close_pos) = after_root.find("</ListBucketResult>") else {
        return Err(String::from("missing closing </ListBucketResult> tag (truncated XML)"));
    };
    let Some(root_body) = after_root.get(..close_pos) else {
        return Err(String::from("invalid <ListBucketResult> body slice"));
    };

    let is_truncated = match extract_xml_tag(root_body, "IsTruncated").map(str::trim) {
        Some("true") => true,
        Some("false") => false,
        Some(other) => return Err(format!("unexpected <IsTruncated> value '{other}'")),
        None => return Err(String::from("missing required <IsTruncated> element")),
    };
    let next_continuation_token = extract_xml_tag(root_body, "NextContinuationToken").map(unescape_xml);
    let expected_key_count = match extract_xml_tag(root_body, "KeyCount").map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            let n: usize = raw.parse().map_err(|e| format!("invalid <KeyCount> '{raw}': {e}"))?;
            Some(n)
        }
        _ => None,
    };

    let mut objects = Vec::new();
    let mut cursor = root_body;
    const MAX_CONTENTS_PER_PAGE: usize = 10_000;
    for _ in 0..MAX_CONTENTS_PER_PAGE {
        let Some(start) = cursor.find("<Contents>") else {
            break;
        };
        let Some(after_open) = cursor.get(start.saturating_add("<Contents>".len())..) else {
            return Err(String::from("unexpected EOF after <Contents>"));
        };
        let Some(end) = after_open.find("</Contents>") else {
            return Err(String::from("unterminated <Contents> element"));
        };
        let Some(block) = after_open.get(..end) else {
            return Err(String::from("invalid <Contents> slice"));
        };
        let Some(raw_key) = extract_xml_tag(block, "Key") else {
            return Err(String::from("<Contents> missing <Key>"));
        };
        let Some(raw_lm) = extract_xml_tag(block, "LastModified") else {
            return Err(String::from("<Contents> missing <LastModified>"));
        };
        let size: u64 = match extract_xml_tag(block, "Size") {
            Some(s) => s.trim().parse().map_err(|e| format!("invalid <Size> '{s}': {e}"))?,
            None => 0,
        };
        objects.push(S3ObjectInfo {
            key: unescape_xml(raw_key),
            last_modified: unescape_xml(raw_lm),
            size,
        });
        cursor = after_open.get(end.saturating_add("</Contents>".len())..).unwrap_or("");
    }
    if cursor.contains("<Contents>") {
        return Err(format!("exceeded maximum of {MAX_CONTENTS_PER_PAGE} <Contents> entries in one ListObjectsV2 page"));
    }
    if let Some(key_count) = expected_key_count
        && key_count != objects.len()
    {
        return Err(format!(
            "<KeyCount> ({key_count}) does not match parsed <Contents> count ({})",
            objects.len()
        ));
    }

    Ok(ListPage {
        objects,
        is_truncated,
        next_continuation_token,
    })
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let rest = xml.get(start.saturating_add(open.len())..)?;
    let end = rest.find(&close)?;
    rest.get(..end)
}

/// Single-pass XML entity unescaping (named + numeric `&#...;` / `&#x...;`) so `&amp;lt;` decodes
/// to `&lt;` instead of `<`.
fn unescape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('&') {
        if let Some(prefix) = rest.get(..pos) {
            out.push_str(prefix);
        }
        let after = rest.get(pos..).unwrap_or("");
        if let Some(rem) = after.strip_prefix("&amp;") {
            out.push('&');
            rest = rem;
        } else if let Some(rem) = after.strip_prefix("&lt;") {
            out.push('<');
            rest = rem;
        } else if let Some(rem) = after.strip_prefix("&gt;") {
            out.push('>');
            rest = rem;
        } else if let Some(rem) = after.strip_prefix("&quot;") {
            out.push('"');
            rest = rem;
        } else if let Some(rem) = after.strip_prefix("&apos;") {
            out.push('\'');
            rest = rem;
        } else if let Some((decoded, rem)) = decode_numeric_xml_entity(after) {
            out.push(decoded);
            rest = rem;
        } else {
            out.push('&');
            rest = after.get(1..).unwrap_or("");
        }
    }
    out.push_str(rest);
    out
}

fn decode_numeric_xml_entity(after_amp: &str) -> Option<(char, &str)> {
    let body = after_amp.strip_prefix("&#")?;
    let semi = body.find(';')?;
    let digits = body.get(..semi)?;
    let rem = body.get(semi.saturating_add(1)..)?;
    let code = if let Some(hex) = digits.strip_prefix('x').or_else(|| digits.strip_prefix('X')) {
        if hex.is_empty() || hex.len() > 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()?
    } else {
        if digits.is_empty() || digits.len() > 7 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u32>().ok()?
    };
    if code == 0 {
        return None;
    }
    let ch = char::from_u32(code)?;
    Some((ch, rem))
}

#[cfg(test)]
pub(crate) mod mock_s3 {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};

    use crate::config::S3AuthConfig;

    #[derive(Clone)]
    pub struct StoredObject {
        pub data: Vec<u8>,
        pub last_modified: String,
    }

    pub struct MockS3State {
        pub bucket: String,
        pub region: String,
        pub creds: S3Credentials,
        pub objects: BTreeMap<String, StoredObject>,
        pub list_page_size: usize,
        /// If > 0, next N requests fail with HTTP 503 Service Unavailable.
        pub inject_503_remaining: usize,
        /// If > 0, next N requests fail with HTTP 400 RequestTimeout.
        pub inject_400_timeout_remaining: usize,
        /// If true, signature/credential mismatch returns AWS-style HTTP 400 `ExpiredToken`
        /// (echoing `x-amz-security-token` in the raw body to verify error log redaction).
        pub expired_token_as_400: bool,
        /// If > 0, next N GET responses advertise full Content-Length then close after 4 bytes.
        pub inject_truncated_get_remaining: usize,
        /// If true, every request fails with HTTP 500 Internal Server Error.
        pub force_500: bool,
        /// If true, `ListObjectsV2` emits `<IsTruncated>true</IsTruncated>` with no token.
        pub corrupt_truncation: bool,
        /// If set, corrupts the first byte returned on `GET` for this key.
        pub corrupt_get_key: Option<String>,
        /// If set `(vanish_key, replacement_key, replacement_data)`, the first `GET` for
        /// `vanish_key` deletes `vanish_key`, inserts `replacement_key`, and returns HTTP 404.
        pub inject_manifest_turnover: Option<(String, String, Vec<u8>)>,
        pub request_count: usize,
        pub head_count: usize,
        pub get_count: usize,
        pub verify_sigv4: bool,
    }

    pub struct MockS3Server {
        pub addr: SocketAddr,
        pub state: Arc<Mutex<MockS3State>>,
        shutdown: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockS3Server {
        pub fn start(bucket: &str) -> Result<Self, String> {
            let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let addr = listener.local_addr().map_err(|e| e.to_string())?;
            let state = Arc::new(Mutex::new(MockS3State {
                bucket: bucket.to_owned(),
                region: String::from("us-east-1"),
                creds: S3Credentials {
                    access_key_id: String::from("TESTKEY"),
                    secret_access_key: String::from("TESTSECRET"),
                    session_token: None,
                },
                objects: BTreeMap::new(),
                list_page_size: 1000,
                inject_503_remaining: 0,
                inject_400_timeout_remaining: 0,
                expired_token_as_400: false,
                inject_truncated_get_remaining: 0,
                force_500: false,
                corrupt_truncation: false,
                corrupt_get_key: None,
                inject_manifest_turnover: None,
                request_count: 0,
                head_count: 0,
                get_count: 0,
                verify_sigv4: true,
            }));
            let shutdown = Arc::new(AtomicBool::new(false));
            let s_state = Arc::clone(&state);
            let s_stop = Arc::clone(&shutdown);
            let active_conns = Arc::new(AtomicUsize::new(0));

            let handle = thread::spawn(move || {
                while !s_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let st = Arc::clone(&s_state);
                            let ac = Arc::clone(&active_conns);
                            ac.fetch_add(1, Ordering::SeqCst);
                            let _ = thread::spawn(move || {
                                handle_connection(stream, &st);
                                ac.fetch_sub(1, Ordering::SeqCst);
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Ok(Self {
                addr,
                state,
                shutdown,
                handle: Some(handle),
            })
        }

        pub fn endpoint(&self) -> String {
            format!("http://{}", self.addr)
        }

        pub fn client(&self, prefix: &str) -> Result<S3Client, String> {
            let (bucket, region, creds) = {
                let g = match self.state.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                (g.bucket.clone(), g.region.clone(), g.creds.clone())
            };
            let cfg = S3Config {
                endpoint: self.endpoint(),
                region,
                bucket,
                prefix: prefix.to_owned(),
                path_style: true,
                auth: S3AuthConfig::Ec2Imds,
                concurrency: 4,
            };
            // Build an in-memory file-like auth provider via a temp 0600 file.
            static CRED_SEQ: AtomicUsize = AtomicUsize::new(0);
            let seq = CRED_SEQ.fetch_add(1, Ordering::Relaxed);
            let cred_path = std::env::temp_dir().join(format!("rask-mock-s3-creds-{}-{seq}.json", std::process::id()));
            let json = format!(
                r#"{{"access_key_id":"{}","secret_access_key":"{}"}}"#,
                creds.access_key_id, creds.secret_access_key
            );
            std::fs::write(&cred_path, json).map_err(|e| e.to_string())?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
            let auth = Arc::new(S3AuthProvider::new(&S3AuthConfig::File { path: cred_path.clone() }).map_err(|e| e.to_string())?);
            std::fs::remove_file(&cred_path).map_err(|e| e.to_string())?;
            S3Client::with_auth(cfg, auth, 1).map_err(|e| e.to_string())
        }
    }

    impl Drop for MockS3Server {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::SeqCst);
            if let Some(h) = self.handle.take()
                && h.join().is_err()
            {
                // Ignore join error during test teardown.
            }
        }
    }

    fn handle_connection(mut stream: TcpStream, state: &Arc<Mutex<MockS3State>>) {
        if stream.set_nonblocking(false).is_err() || stream.set_read_timeout(Some(Duration::from_secs(5))).is_err() {
            return;
        }
        let Ok(reader_stream) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(reader_stream);

        // Handle one request per connection (Connection: close) for deterministic teardown.
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = req_line.split_whitespace();
        let Some(method) = parts.next() else {
            return;
        };
        let Some(target) = parts.next() else {
            return;
        };
        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let content_len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
        let mut body = vec![0_u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).is_err() {
            return;
        }

        let (status, resp_body) = process_request(method, target, &headers, body, state);
        let truncate_now = if method == "GET" && status.starts_with("200") && resp_body.len() > 8 {
            let mut g = match state.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if g.inject_truncated_get_remaining > 0 {
                g.inject_truncated_get_remaining = g.inject_truncated_get_remaining.saturating_sub(1);
                true
            } else {
                false
            }
        } else {
            false
        };
        let resp_head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        if stream.write_all(resp_head.as_bytes()).is_err() {
            return;
        }
        if method != "HEAD" {
            let slice = if truncate_now { resp_body.get(..4).unwrap_or(&[]) } else { &resp_body };
            let _written = stream.write_all(slice).is_ok();
        }
    }

    fn process_request(method: &str, target: &str, headers: &BTreeMap<String, String>, body: Vec<u8>, state: &Arc<Mutex<MockS3State>>) -> (&'static str, Vec<u8>) {
        let mut g = match state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.request_count = g.request_count.saturating_add(1);

        if g.force_500 {
            return ("500 Internal Server Error", b"<Error><Code>InternalError</Code></Error>".to_vec());
        }
        if g.inject_503_remaining > 0 {
            g.inject_503_remaining = g.inject_503_remaining.saturating_sub(1);
            return ("503 Service Unavailable", b"<Error><Code>SlowDown</Code><RequestId>REQ503</RequestId></Error>".to_vec());
        }
        if g.inject_400_timeout_remaining > 0 {
            g.inject_400_timeout_remaining = g.inject_400_timeout_remaining.saturating_sub(1);
            return ("400 Bad Request", b"<Error><Code>RequestTimeout</Code><RequestId>REQ400TO</RequestId></Error>".to_vec());
        }

        let (raw_path, raw_query) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target, ""),
        };

        if g.verify_sigv4 {
            let Some(got_auth) = headers.get("authorization") else {
                return ("403 Forbidden", b"missing Authorization".to_vec());
            };
            let Some(got_date) = headers.get("x-amz-date") else {
                return ("403 Forbidden", b"missing x-amz-date".to_vec());
            };
            let Some(got_sha) = headers.get("x-amz-content-sha256") else {
                return ("403 Forbidden", b"missing x-amz-content-sha256".to_vec());
            };
            let Some(got_host) = headers.get("host") else {
                return ("403 Forbidden", b"missing host".to_vec());
            };
            let actual_sha = sha256_hex(&body);
            if got_sha != &actual_sha {
                return ("400 Bad Request", b"XAmzContentSHA256Mismatch".to_vec());
            }
            let expected = sign_sigv4(
                &SigV4Input {
                    method,
                    canonical_uri: raw_path,
                    canonical_query: raw_query,
                    host_header: got_host,
                    payload_sha256: got_sha,
                    amz_date: got_date,
                    region: &g.region,
                },
                &g.creds,
            );
            if got_auth != &expected.authorization {
                if g.expired_token_as_400 {
                    let echoed_tok = headers.get("x-amz-security-token").map_or("", String::as_str);
                    let body = format!(
                        "<Error><Code>ExpiredToken</Code><Message>The provided token has expired: x-amz-security-token={echoed_tok}</Message><RequestId>REQ400EXP</RequestId></Error>"
                    );
                    return ("400 Bad Request", body.into_bytes());
                }
                return ("403 Forbidden", b"<Error><Code>SignatureDoesNotMatch</Code><RequestId>REQ403SIG</RequestId></Error>".to_vec());
            }
        }

        let bucket_prefix = format!("/{}", g.bucket);
        let Some(after_bucket) = raw_path.strip_prefix(&bucket_prefix) else {
            return ("404 Not Found", b"<Error><Code>NoSuchBucket</Code></Error>".to_vec());
        };
        let key = percent_decode(after_bucket.trim_start_matches('/'));

        match method {
            "PUT" => {
                g.objects.insert(
                    key,
                    StoredObject {
                        data: body,
                        last_modified: String::from("2026-12-04T12:00:00.000Z"),
                    },
                );
                ("200 OK", Vec::new())
            }
            "HEAD" => {
                g.head_count = g.head_count.saturating_add(1);
                if g.objects.contains_key(&key) {
                    ("200 OK", Vec::new())
                } else {
                    ("404 Not Found", Vec::new())
                }
            }
            "DELETE" => {
                g.objects.remove(&key);
                ("204 No Content", Vec::new())
            }
            "GET" if key.is_empty() && raw_query.contains("list-type=2") => {
                let mut prefix = String::new();
                let mut token_idx: usize = 0;
                for pair in raw_query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let dk = percent_decode(k);
                        let dv = percent_decode(v);
                        if dk == "prefix" {
                            prefix = dv;
                        } else if dk == "continuation-token" {
                            token_idx = dv.parse().unwrap_or(0);
                        }
                    }
                }
                let matching: Vec<(&String, &StoredObject)> = g.objects.iter().filter(|(k, _)| k.starts_with(&prefix)).collect();
                let page_size = g.list_page_size.max(1);
                let end = token_idx.saturating_add(page_size).min(matching.len());
                let page = matching.get(token_idx..end).unwrap_or(&[]);
                let truncated = g.corrupt_truncation || end < matching.len();
                let mut xml = String::from(r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>"#);
                xml.push_str(if truncated { "<IsTruncated>true</IsTruncated>" } else { "<IsTruncated>false</IsTruncated>" });
                xml.push_str(&format!("<KeyCount>{}</KeyCount>", page.len()));
                if truncated && !g.corrupt_truncation {
                    xml.push_str(&format!("<NextContinuationToken>{end}</NextContinuationToken>"));
                }
                for (k, obj) in page {
                    xml.push_str(&format!(
                        "<Contents><Key>{}</Key><LastModified>{}</LastModified><Size>{}</Size></Contents>",
                        escape_xml(k),
                        obj.last_modified,
                        obj.data.len()
                    ));
                }
                xml.push_str("</ListBucketResult>");
                ("200 OK", xml.into_bytes())
            }
            "GET" => {
                g.get_count = g.get_count.saturating_add(1);
                if let Some((ref vanish_key, _, _)) = g.inject_manifest_turnover
                    && vanish_key == &key
                    && let Some((vk, rk, rdata)) = g.inject_manifest_turnover.take()
                {
                    g.objects.remove(&vk);
                    g.objects.insert(
                        rk,
                        StoredObject {
                            data: rdata,
                            last_modified: String::from("2026-12-04T12:00:00.000Z"),
                        },
                    );
                    return ("404 Not Found", b"<Error><Code>NoSuchKey</Code></Error>".to_vec());
                }
                match g.objects.get(&key) {
                    Some(obj) => {
                        let mut out = obj.data.clone();
                        if g.corrupt_get_key.as_deref() == Some(key.as_str())
                            && let Some(first) = out.first_mut()
                        {
                            *first ^= 0xFF;
                        }
                        ("200 OK", out)
                    }
                    None => ("404 Not Found", b"<Error><Code>NoSuchKey</Code></Error>".to_vec()),
                }
            }
            _ => ("405 Method Not Allowed", Vec::new()),
        }
    }

    fn escape_xml(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    }

    fn percent_decode(s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            if b == b'%'
                && let (Some(&h1), Some(&h2)) = (bytes.get(i.saturating_add(1)), bytes.get(i.saturating_add(2)))
                && let (Some(v1), Some(v2)) = (hex_val(h1), hex_val(h2))
            {
                out.push((v1 << 4) | v2);
                i = i.saturating_add(3);
                continue;
            }
            out.push(b);
            i = i.saturating_add(1);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b.saturating_sub(b'0')),
            b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
            b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s3_client::mock_s3::MockS3Server;

    // Official AWS S3 Signature Version 4 test vector (GET Object with empty payload, us-east-1).
    #[test]
    fn sigv4_matches_aws_official_s3_test_vector() {
        let creds = S3Credentials {
            access_key_id: String::from("AKIAIOSFODNN7EXAMPLE"),
            secret_access_key: String::from("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            session_token: None,
        };
        // AWS official S3 SigV4 test vector 1: GET /?lifecycle (no Range header).
        let lifecycle_q = build_canonical_query(&[("lifecycle", "")]);
        let out_lifecycle = sign_sigv4(
            &SigV4Input {
                method: "GET",
                canonical_uri: "/",
                canonical_query: &lifecycle_q,
                host_header: "examplebucket.s3.amazonaws.com",
                payload_sha256: EMPTY_PAYLOAD_SHA256,
                amz_date: "20130524T000000Z",
                region: "us-east-1",
            },
            &creds,
        );
        assert_eq!(out_lifecycle.signature_hex, "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543");
        assert!(out_lifecycle.authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));

        // AWS official S3 SigV4 test vector 2: GET /?max-keys=2&prefix=J (sorted query params).
        let list_q = build_canonical_query(&[("prefix", "J"), ("max-keys", "2")]);
        let out_list = sign_sigv4(
            &SigV4Input {
                method: "GET",
                canonical_uri: "/",
                canonical_query: &list_q,
                host_header: "examplebucket.s3.amazonaws.com",
                payload_sha256: EMPTY_PAYLOAD_SHA256,
                amz_date: "20130524T000000Z",
                region: "us-east-1",
            },
            &creds,
        );
        assert_eq!(out_list.signature_hex, "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");

        // GET /test.txt without Range header.
        let out_get = sign_sigv4(
            &SigV4Input {
                method: "GET",
                canonical_uri: "/test.txt",
                canonical_query: "",
                host_header: "examplebucket.s3.amazonaws.com",
                payload_sha256: EMPTY_PAYLOAD_SHA256,
                amz_date: "20130524T000000Z",
                region: "us-east-1",
            },
            &creds,
        );
        assert_eq!(out_get.signature_hex, "df548e2ce037944d03f3e68682813b093763996d597cf890ca3d9037fd231eb4");
    }

    // Full PUT/HEAD/GET/ListObjectsV2 (multi-page)/DELETE round-trip against the SigV4-verifying
    // in-process mock S3 server, plus transient 503 retry and fail-closed truncated listing checks.
    #[test]
    fn mock_s3_put_head_get_paginated_list_retry_and_delete() -> Result<(), String> {
        let server = MockS3Server::start("rask-test-bucket")?;
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.list_page_size = 2;
        }
        let client = server.client("rask")?;

        // Missing key -> HEAD false, GET None.
        let k1 = client.full_key("chunks/ab/item1.zst");
        assert!(!client.head_object(&k1).map_err(|e| e.to_string())?);
        assert_eq!(client.get_object(&k1, 1024).map_err(|e| e.to_string())?, None);

        // Put 5 objects (forces 3 ListObjectsV2 pages with page_size=2).
        for i in 1..=5_u8 {
            let k = client.full_key(&format!("chunks/ab/item{i}.zst"));
            client.put_object(&k, &[i; 64], "application/zstd").map_err(|e| e.to_string())?;
        }
        assert!(client.head_object(&k1).map_err(|e| e.to_string())?);
        assert_eq!(client.get_object(&k1, 1024).map_err(|e| e.to_string())?, Some(vec![1_u8; 64]));

        // Body cap is enforced cleanly.
        assert!(matches!(client.get_object(&k1, 32), Err(S3Error::BodyTooLarge { .. })));

        // Paginated list returns all 5 objects.
        let listed = client.list_objects_v2(&client.full_key("chunks/")).map_err(|e| e.to_string())?;
        assert_eq!(listed.len(), 5);

        // Inject 2 transient 503s -> retry succeeds transparently.
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.inject_503_remaining = 2;
        }
        assert!(client.head_object(&k1).map_err(|e| e.to_string())?);

        // Truncated listing without continuation token fails closed.
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.corrupt_truncation = true;
        }
        assert!(matches!(client.list_objects_v2(&client.full_key("chunks/")), Err(S3Error::ListTruncated { .. })));
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.corrupt_truncation = false;
        }

        // Delete removes object and is idempotent on 404.
        client.delete_object(&k1).map_err(|e| e.to_string())?;
        assert!(!client.head_object(&k1).map_err(|e| e.to_string())?);
        client.delete_object(&k1).map_err(|e| e.to_string())?;

        Ok(())
    }

    // Virtual-hosted URL builder prepends `<bucket>.` to host and strips default ports.
    #[test]
    fn virtual_hosted_and_path_style_targets_format_correctly() -> Result<(), String> {
        let server = MockS3Server::start("my-bucket")?;
        let mut client = server.client("pref")?;
        assert_eq!(client.config().bucket, "my-bucket");
        // Verify `S3Client::new` constructs cleanly with `Ec2Imds` without probing.
        let imds_client = S3Client::new(client.config().clone()).map_err(|e| e.to_string())?;
        assert_eq!(imds_client.config().prefix, "pref");

        client.config.path_style = false;
        client.scheme = String::from("https");
        client.authority = String::from("s3.us-east-1.amazonaws.com:443");
        let (host, uri, url) = client.build_target("pref/chunks/aa/bb.zst");
        assert_eq!(host, "my-bucket.s3.us-east-1.amazonaws.com");
        assert_eq!(uri, "/pref/chunks/aa/bb.zst");
        assert_eq!(url, "https://my-bucket.s3.us-east-1.amazonaws.com/pref/chunks/aa/bb.zst");

        // `S3Client::new` rejects plaintext `http://` with `path_style: false` and lowercases uppercase hosts.
        let mut bad_cfg = client.config().clone();
        bad_cfg.endpoint = format!("http://{}", server.addr);
        bad_cfg.path_style = false;
        assert!(matches!(S3Client::new(bad_cfg), Err(S3Error::InvalidEndpoint { .. })));

        let mut upper_cfg = client.config().clone();
        upper_cfg.endpoint = String::from("https://S3.US-EAST-1.AMAZONAWS.COM");
        upper_cfg.path_style = false;
        let upper_client = S3Client::new(upper_cfg).map_err(|e| e.to_string())?;
        let (upper_host, _, upper_url) = upper_client.build_target("a/b");
        assert_eq!(upper_host, "my-bucket.s3.us-east-1.amazonaws.com");
        assert_eq!(upper_url, "https://my-bucket.s3.us-east-1.amazonaws.com/a/b");
        Ok(())
    }

    // Single-pass XML unescaping handles named and numeric references without double-unescaping,
    // and `parse_list_objects_v2_xml` fails closed on missing closing tag, missing `<IsTruncated>`,
    // mismatched `<KeyCount>`, and pages exceeding 10,000 `<Contents>` entries.
    #[test]
    fn xml_parser_single_pass_unescapes_and_fails_closed_on_malformed_pages() -> Result<(), String> {
        assert_eq!(
            unescape_xml("a&amp;lt;b&gt;&quot;&apos;&amp;amp;&#38;&#x2F;&#X2d;&amp;#38;&#0;"),
            "a&lt;b>\"'&amp;&/-&#38;&#0;"
        );

        // Missing closing `</ListBucketResult>` -> error.
        let truncated = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>a</Key><LastModified>2026-01-01T00:00:00Z</LastModified><Size>1</Size></Contents>";
        assert!(parse_list_objects_v2_xml(truncated).is_err());

        // Missing `<IsTruncated>` -> error.
        let no_trunc = "<ListBucketResult><Contents><Key>a</Key><LastModified>2026-01-01T00:00:00Z</LastModified><Size>1</Size></Contents></ListBucketResult>";
        assert!(parse_list_objects_v2_xml(no_trunc).is_err());

        // Mismatched `<KeyCount>` -> error; matching `<KeyCount>` -> ok.
        let bad_count = "<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>2</KeyCount><Contents><Key>a</Key><LastModified>2026-01-01T00:00:00Z</LastModified><Size>1</Size></Contents></ListBucketResult>";
        assert!(parse_list_objects_v2_xml(bad_count).is_err());

        let good_count = "<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>1</KeyCount><Contents><Key>a&#x2F;b</Key><LastModified>2026-01-01T00:00:00Z</LastModified><Size>1</Size></Contents></ListBucketResult>";
        let parsed = parse_list_objects_v2_xml(good_count)?;
        assert_eq!(parsed.objects.len(), 1);
        assert_eq!(parsed.objects.first().map(|o| o.key.as_str()), Some("a/b"));

        let mut huge = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
        for i in 0..10_001_usize {
            huge.push_str(&format!("<Contents><Key>k{i}</Key><LastModified>2026-01-01T00:00:00Z</LastModified><Size>1</Size></Contents>"));
        }
        huge.push_str("</ListBucketResult>");
        assert!(parse_list_objects_v2_xml(&huge).is_err());
        Ok(())
    }

    fn spawn_rotating_imds(
        first: (&'static str, &'static str, &'static str),
        second: (&'static str, &'static str, &'static str),
    ) -> Result<(String, Arc<std::sync::atomic::AtomicUsize>, thread::JoinHandle<()>), String> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cred_calls = Arc::new(AtomicUsize::new(0));
        let bg = Arc::clone(&cred_calls);
        let (url, handle) = crate::s3_auth::test_imds::spawn_mock_imds(6, move |req, _| {
            let body = if req.starts_with("PUT /latest/api/token") {
                String::from("tok-v2")
            } else if req.starts_with("GET /latest/meta-data/iam/security-credentials/ ") {
                String::from("rask-role")
            } else {
                let n = bg.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                let (ak, sk, st) = if n == 1 { first } else { second };
                format!(r#"{{"Code":"Success","AccessKeyId":"{ak}","SecretAccessKey":"{sk}","Token":"{st}","Expiration":"2099-01-01T00:00:00Z"}}"#)
            };
            ("200 OK", body)
        })?;
        Ok((url, cred_calls, handle))
    }

    // Mid-body EOF errors during GET are retried transparently, and EC2 IMDSv2 credentials are
    // invalidated and refreshed once on HTTP 403.
    #[test]
    fn s3_client_retries_mid_body_eof_and_refreshes_imds_on_403() -> Result<(), String> {
        use std::sync::atomic::Ordering;

        // Part 1: Mid-body EOF retry on GET.
        let server = MockS3Server::start("retry-bucket")?;
        let client = server.client("ci")?;
        let k = client.full_key("chunks/00/obj.zst");
        client.put_object(&k, &[0xAB_u8; 256], "application/zstd").map_err(|e| e.to_string())?;
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.inject_truncated_get_remaining = 1;
        }
        assert_eq!(client.get_object(&k, 1024).map_err(|e| e.to_string())?, Some(vec![0xAB_u8; 256]));

        // Part 2: EC2 IMDSv2 403 refresh + retry once.
        let (imds_url, cred_calls, imds_thread) =
            spawn_rotating_imds(("STALEKEY", "STALESECRET", "STALETOK"), ("FRESHKEY", "FRESHSECRET", "FRESHTOK"))?;
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.creds = S3Credentials {
                access_key_id: String::from("FRESHKEY"),
                secret_access_key: String::from("FRESHSECRET"),
                session_token: Some(String::from("FRESHTOK")),
            };
        }
        let auth = Arc::new(S3AuthProvider::new_ec2_imds_with_base(&imds_url));
        let cfg = S3Config {
            endpoint: format!("http://{}", server.addr),
            region: String::from("us-east-1"),
            bucket: String::from("retry-bucket"),
            prefix: String::from("ci"),
            path_style: true,
            auth: crate::config::S3AuthConfig::Ec2Imds,
            concurrency: 2,
        };
        let imds_s3 = S3Client::with_auth(cfg, auth, 1).map_err(|e| e.to_string())?;
        assert!(imds_s3.head_object(&k).map_err(|e| e.to_string())?);
        assert_eq!(cred_calls.load(Ordering::SeqCst), 2, "expected 403 to trigger exactly one IMDS credential refresh");
        let _joined = imds_thread.join().is_ok();
        Ok(())
    }

    // S3 error bodies never echo raw headers/secrets in `S3Error::to_string()`, AWS HTTP 400
    // `ExpiredToken` triggers IMDS refresh+retry, HTTP 400 `RequestTimeout` retries cleanly, and
    // final-attempt mid-body EOF reports real HTTP method and `MAX_RETRY_ATTEMPTS`.
    #[test]
    fn s3_client_redacts_error_bodies_handles_400_expired_token_and_timeout_and_eof_metadata() -> Result<(), String> {
        use std::sync::atomic::Ordering;

        let server = MockS3Server::start("sec-bucket")?;
        let client = server.client("ci")?;
        let k = client.full_key("chunks/01/obj.zst");
        client.put_object(&k, &[0xCD_u8; 128], "application/zstd").map_err(|e| e.to_string())?;

        // 1. Transient HTTP 400 RequestTimeout retries transparently.
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.inject_400_timeout_remaining = 1;
        }
        assert_eq!(client.get_object(&k, 1024).map_err(|e| e.to_string())?, Some(vec![0xCD_u8; 128]));

        // 2. Final-attempt mid-body EOF reports method="GET" and attempts=MAX_RETRY_ATTEMPTS.
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.inject_truncated_get_remaining = usize::try_from(MAX_RETRY_ATTEMPTS).unwrap_or(4);
        }
        let eof_err = match client.get_object(&k, 1024) {
            Ok(_) => return Err(String::from("expected final-attempt EOF to fail")),
            Err(error) => error,
        };
        let S3Error::Request { method, attempts, .. } = eof_err else {
            return Err(format!("expected S3Error::Request, got {eof_err}"));
        };
        assert_eq!(method, "GET");
        assert_eq!(attempts, MAX_RETRY_ATTEMPTS);

        // 3. Raw S3 error body echoing `x-amz-security-token` is redacted in S3Error::to_string().
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.expired_token_as_400 = true;
            g.creds = S3Credentials {
                access_key_id: String::from("OTHERKEY"),
                secret_access_key: String::from("OTHERSECRET"),
                session_token: None,
            };
        }
        let cred_dir = crate::util::test_support::TestDir::new("s3-redact")?;
        let cred_path = cred_dir.join("creds.json");
        std::fs::write(
            &cred_path,
            r#"{"access_key_id":"WRONG","secret_access_key":"WRONGSEC","session_token":"SECRET_STS_TOKEN_DO_NOT_LOG"}"#,
        )
        .map_err(|e| e.to_string())?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        let redact_cfg = S3Config {
            endpoint: server.endpoint(),
            region: String::from("us-east-1"),
            bucket: String::from("sec-bucket"),
            prefix: String::from("ci"),
            path_style: true,
            auth: crate::config::S3AuthConfig::File { path: cred_path },
            concurrency: 2,
        };
        let redact_client = S3Client::new(redact_cfg).map_err(|e| e.to_string())?;
        let err_msg = match redact_client.get_object(&k, 1024) {
            Ok(_) => return Err(String::from("expected 400 ExpiredToken error")),
            Err(error) => error.to_string(),
        };
        assert!(!err_msg.contains("SECRET_STS_TOKEN_DO_NOT_LOG"), "token leaked into S3Error: {err_msg}");
        assert!(err_msg.contains("Code=ExpiredToken"), "expected allowlisted Code in S3Error: {err_msg}");
        assert!(err_msg.contains("RequestId=REQ400EXP"), "expected RequestId in S3Error: {err_msg}");

        // 4. AWS HTTP 400 ExpiredToken triggers IMDSv2 refresh + retry once and succeeds.
        let (imds_url, cred_calls, imds_thread) =
            spawn_rotating_imds(("STALE400", "STALESEC400", "STALETOK400"), ("FRESH400", "FRESHSEC400", "FRESHTOK400"))?;
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.expired_token_as_400 = true;
            g.creds = S3Credentials {
                access_key_id: String::from("FRESH400"),
                secret_access_key: String::from("FRESHSEC400"),
                session_token: Some(String::from("FRESHTOK400")),
            };
        }
        let imds_auth = Arc::new(S3AuthProvider::new_ec2_imds_with_base(&imds_url));
        let imds_cfg = S3Config {
            endpoint: server.endpoint(),
            region: String::from("us-east-1"),
            bucket: String::from("sec-bucket"),
            prefix: String::from("ci"),
            path_style: true,
            auth: crate::config::S3AuthConfig::Ec2Imds,
            concurrency: 2,
        };
        let imds_client = S3Client::with_auth(imds_cfg.clone(), imds_auth, 1).map_err(|e| e.to_string())?;
        assert_eq!(imds_client.get_object(&k, 1024).map_err(|e| e.to_string())?, Some(vec![0xCD_u8; 128]));
        assert_eq!(cred_calls.load(Ordering::SeqCst), 2, "expected HTTP 400 ExpiredToken to trigger IMDS refresh");
        let _joined = imds_thread.join().is_ok();

        // 5. HEAD HTTP 400 (no response body) also triggers one IMDSv2 refresh and succeeds.
        let (head_url, head_cred_calls, head_imds_thread) =
            spawn_rotating_imds(("STALEHEAD", "STALEHEADSEC", "STALEHEADTOK"), ("FRESH400", "FRESHSEC400", "FRESHTOK400"))?;
        let head_auth = Arc::new(S3AuthProvider::new_ec2_imds_with_base(&head_url));
        let head_client = S3Client::with_auth(imds_cfg, head_auth, 1).map_err(|e| e.to_string())?;
        assert!(head_client.head_object(&k).map_err(|e| e.to_string())?, "HEAD 400 must refresh IMDSv2 creds and succeed");
        assert_eq!(head_cred_calls.load(Ordering::SeqCst), 2, "expected HEAD HTTP 400 to trigger IMDS refresh");
        let _joined = head_imds_thread.join().is_ok();
        Ok(())
    }
}
