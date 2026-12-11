//! GitHub REST API client for `rask-host github`.
//!
//! Purely synchronous (`ureq` 3 + `rustls`), explicit 30 s HTTP timeout, explicit error enum,
//! bounded retry loops. Authenticates as a GitHub App installation using short-lived RS256 JWTs.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{RunnerScope, validate_github_api_base};
use crate::util::{lock_unpoison, unix_now_secs, uri_encode_segment};

const GITHUB_API_VERSION: &str = "2022-11-28";
const USER_AGENT: &str = "rask-host";

/// Every HTTP call fails if it takes longer than this (TigerStyle explicit limit).
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// GitHub App installation tokens last 60 minutes; refresh after 50 minutes to avoid expiry mid-call.
const TOKEN_REFRESH_AFTER: Duration = Duration::from_secs(50 * 60);

/// Default organization runner group ID in GitHub Actions.
const DEFAULT_RUNNER_GROUP_ID: u64 = 1;

/// Bounded wait for GitHub to finalize a job's `conclusion` after the runner process exits.
const CONCLUSION_MAX_ATTEMPTS: u32 = 10;
const CONCLUSION_RETRY_DELAY: Duration = Duration::from_secs(2);

/// A queued GitHub Actions job discovered by polling a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedJob {
    pub repo: String,
    pub run_id: u64,
    pub job_id: u64,
    pub created_at: String,
    pub job_name: String,
    pub event: String,
    pub head_branch: String,
    pub head_sha: String,
    pub is_fork: bool,
    pub labels: Vec<String>,
}

/// One-use runner configuration returned by GitHub's JIT config API.
#[derive(Debug)]
pub struct JitConfig {
    pub runner_id: u64,
    pub encoded_jit_config: String,
}

/// State of the queued/running GitHub job our JIT runner was booted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobPickupState {
    /// Still queued or waiting for our VM to finish booting and connect.
    StillQueued,
    /// Our runner picked up the job and it is running (or finished with a non-cancelled conclusion).
    PickedUpByUs,
    /// Our runner picked up the job, and GitHub now reports `status == "completed"` + `conclusion == "cancelled"`.
    CancelledOnOurRunner,
    /// The job was cancelled before pickup, completed without us, or taken by another runner.
    Gone,
}

/// Pure classifier for `check_job_pickup_state` so all state transitions are unit-tested.
/// GitHub's jobs API represents "no runner assigned yet" as either `null` (`None`) or `0` (`Some(0)`).
/// Never classifies `success` or `failure` as cancelled so passing/failing VMs finish unmounting cleanly.
fn classify_job_pickup_state(status: &str, conclusion: Option<&str>, runner_id: Option<u64>, expected_runner_id: u64) -> JobPickupState {
    if runner_id == Some(expected_runner_id) {
        if status == "completed" && conclusion == Some("cancelled") {
            return JobPickupState::CancelledOnOurRunner;
        }
        return JobPickupState::PickedUpByUs;
    }
    if status == "completed" {
        return JobPickupState::Gone;
    }
    if let Some(other_id) = runner_id
        && other_id != 0
        && other_id != expected_runner_id
    {
        return JobPickupState::Gone;
    }
    JobPickupState::StillQueued
}

/// An error talking to GitHub or loading the App private key.
#[derive(Debug, Error)]
pub enum GithubError {
    #[error("ERROR: cannot read GitHub App private key {}: {error}. To fix: check private_key_path in host.json and file permissions.", path.display())]
    ReadKey {
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: GitHub App private key {} has mode {mode:04o} (readable by group or others). To fix: chmod 600 {}.", path.display(), path.display())]
    InsecureKeyPermissions { path: PathBuf, mode: u32 },
    #[error("ERROR: invalid RSA PEM private key in {}: {error}. To fix: download a fresh private key from the GitHub App settings page.", path.display())]
    BadKey { path: PathBuf, error: String },
    #[error("ERROR: cannot sign GitHub App JWT: {0}.")]
    JwtSign(String),
    #[error("ERROR: invalid GitHub API base URL: {0}.")]
    InvalidApiBase(String),
    #[error("ERROR: GitHub API request failed while trying to {action} ({url}): {error}.")]
    Http { action: &'static str, url: String, error: String },
    #[error("ERROR: unexpected JSON from GitHub while trying to {action}: {error}.")]
    BadJson { action: &'static str, error: String },
}

#[derive(Clone)]
struct CachedToken {
    value: String,
    obtained_at: Instant,
}

/// Maximum pages followed per paginated GitHub list endpoint (bounded loop).
const MAX_PAGES: usize = 10;
/// Minimum and maximum sleep when GitHub signals a rate limit.
const MIN_RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(5);
const MAX_RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(15 * 60);

/// Whether a single-use GitHub runner is currently running a job, still idle, or already gone (404).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerBusyState {
    Busy,
    Idle,
    Gone,
}

/// Blocking GitHub REST API client for one organization or personal account installation.
#[derive(Clone)]
pub struct GithubClient {
    org: String,
    scope: RunnerScope,
    api_base: String,
    app_id: u64,
    installation_id: u64,
    encoding_key: EncodingKey,
    agent: ureq::Agent,
    token: Arc<Mutex<Option<CachedToken>>>,
    rate_limited_until: Arc<Mutex<Option<Instant>>>,
}

impl GithubClient {
    /// Loads and validates the GitHub App RSA private key and API base URL so mistakes fail at startup.
    pub fn new(org: &str, scope: RunnerScope, api_base: &str, app_id: u64, installation_id: u64, private_key_path: &Path) -> Result<Self, GithubError> {
        validate_github_api_base(api_base).map_err(GithubError::InvalidApiBase)?;
        // Private key must be readable only by its owner (no group/other bits).
        let meta = match fs::metadata(private_key_path) {
            Ok(meta) => meta,
            Err(error) => {
                return Err(GithubError::ReadKey {
                    path: private_key_path.to_owned(),
                    error,
                });
            }
        };
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(GithubError::InsecureKeyPermissions {
                path: private_key_path.to_owned(),
                mode,
            });
        }
        let pem_bytes = match fs::read(private_key_path) {
            Ok(bytes) => bytes,
            Err(error) => {
                return Err(GithubError::ReadKey {
                    path: private_key_path.to_owned(),
                    error,
                });
            }
        };
        let encoding_key = match EncodingKey::from_rsa_pem(&pem_bytes) {
            Ok(key) => key,
            Err(error) => {
                return Err(GithubError::BadKey {
                    path: private_key_path.to_owned(),
                    error: error.to_string(),
                });
            }
        };
        let is_https = api_base.starts_with("https://");
        let mut config_builder = ureq::Agent::config_builder()
            .timeout_global(Some(HTTP_TIMEOUT))
            .http_status_as_error(false)
            .max_redirects(0)
            .https_only(is_https);
        if !is_https {
            // Plaintext loopback tests must never route Authorization headers through HTTP_PROXY/ALL_PROXY.
            config_builder = config_builder.proxy(None);
        }
        let agent = ureq::Agent::new_with_config(config_builder.build());

        Ok(Self {
            org: org.to_owned(),
            scope,
            api_base: api_base.to_owned(),
            app_id,
            installation_id,
            encoding_key,
            agent,
            token: Arc::new(Mutex::new(None)),
            rate_limited_until: Arc::new(Mutex::new(None)),
        })
    }

    /// Returns remaining wait duration if GitHub recently signaled a rate limit.
    pub fn rate_limit_wait(&self) -> Option<Duration> {
        let mut guard = lock_unpoison(&self.rate_limited_until);
        let until = (*guard)?;
        let now = Instant::now();
        if now >= until {
            *guard = None;
            return None;
        }
        Some(until.saturating_duration_since(now))
    }

    fn record_rate_limit(&self, response: &ureq::http::Response<ureq::Body>) {
        let status = response.status().as_u16();
        let retry_after = header_u64(response, "retry-after");
        let remaining = header_u64(response, "x-ratelimit-remaining");
        let reset_unix = header_u64(response, "x-ratelimit-reset");
        let Some(wait) = compute_rate_limit_backoff(status, retry_after, remaining, reset_unix, unix_now_secs()) else {
            return;
        };
        let Some(until) = Instant::now().checked_add(wait) else {
            return;
        };
        let mut guard = lock_unpoison(&self.rate_limited_until);
        match *guard {
            Some(existing) if existing >= until => {}
            _ => *guard = Some(until),
        }
    }

    fn walk_pages(&mut self, start_url: String, action: &'static str, mut on_page: impl FnMut(&str) -> Result<(), GithubError>) -> Result<(), GithubError> {
        let mut next_url = Some(start_url);
        for _ in 0..MAX_PAGES {
            if self.rate_limit_wait().is_some() {
                break;
            }
            let Some(url) = next_url.take() else {
                break;
            };
            let (body, link_next) = self.get_page(action, &url)?;
            on_page(&body)?;
            next_url = link_next;
        }
        Ok(())
    }

    /// Lists queued jobs in `repo` by querying both `queued` and `in_progress` workflow runs
    /// (multi-job `needs:` chains and matrix runs become `in_progress` once their first job starts)
    /// and filtering their jobs to `status == "queued"`.
    pub fn list_queued_jobs(&mut self, repo: &str) -> Result<Vec<QueuedJob>, GithubError> {
        let mut runs = Vec::new();
        let mut seen_run_ids = Vec::new();
        for status in ["queued", "in_progress"] {
            let url = format!("{}/repos/{}/{repo}/actions/runs?status={status}&per_page=100", self.api_base, self.org);
            self.walk_pages(url, "list active workflow runs", |runs_text| {
                for run in parse_runs_response(runs_text)? {
                    if !seen_run_ids.contains(&run.id) {
                        seen_run_ids.push(run.id);
                        runs.push(run);
                    }
                }
                Ok(())
            })?;
        }

        let mut queued = Vec::new();
        for run in runs {
            if self.rate_limit_wait().is_some() {
                break;
            }
            let mut jobs = Vec::new();
            let url = format!("{}/repos/{}/{repo}/actions/runs/{}/jobs?filter=latest&per_page=100", self.api_base, self.org, run.id);
            if let Err(error) = self.walk_pages(url, "list jobs for a workflow run", |jobs_text| {
                jobs.append(&mut parse_jobs_response(jobs_text)?);
                Ok(())
            }) {
                crate::log::err(format_args!("{error}"));
            }

            let head_branch = run.head_branch.unwrap_or_default();
            let head_repo_name = run.head_repository.as_ref().map(|r| r.full_name.as_str());
            let is_fork = is_fork_run(head_repo_name, &run.repository.full_name);

            for job in jobs {
                if job.status != "queued" {
                    continue;
                }
                queued.push(QueuedJob {
                    repo: repo.to_owned(),
                    run_id: run.id,
                    job_id: job.id,
                    created_at: job.created_at.unwrap_or_else(|| run.created_at.clone()),
                    job_name: job.name,
                    event: run.event.clone(),
                    head_branch: head_branch.clone(),
                    head_sha: run.head_sha.clone(),
                    is_fork,
                    labels: job.labels,
                });
            }
        }
        Ok(queued)
    }

    /// Returns the default branch name of `repo`.
    pub fn default_branch(&mut self, repo: &str) -> Result<String, GithubError> {
        let url = format!("{}/repos/{}/{repo}", self.api_base, self.org);
        let text = self.get_text("get repository default branch", &url)?;
        let parsed: ApiRepoInfo = parse_json(&text, "get repository default branch")?;
        Ok(parsed.default_branch)
    }

    /// Returns whether `sha` actually belongs to branch `refs/heads/<branch>` (prevents a tag
    /// push from passing the save check).
    /// Uses GitHub's compare API `compare/{sha}...heads/{branch}`: `status` is `"identical"` when
    /// `sha == branch_head`, or `"ahead"` when `branch_head` is ahead of `sha` (`sha` is an ancestor).
    /// HTTP 404 (no branch `refs/heads/<branch>`, e.g. a normal tag push `v1.0`) returns `Ok(false)`
    /// so tag runs reject immediately instead of retrying as transient errors.
    pub fn sha_is_on_branch(&mut self, repo: &str, branch: &str, sha: &str) -> Result<bool, GithubError> {
        let encoded_sha = encode_path_segment(sha);
        let encoded_branch = encode_path_segment(branch);
        let url = format!("{}/repos/{}/{repo}/compare/{encoded_sha}...heads/{encoded_branch}", self.api_base, self.org);
        let text = match self.get_text("verify commit belongs to branch", &url) {
            Ok(text) => text,
            Err(GithubError::Http { ref error, .. }) if error == "http status: 404" => return Ok(false),
            Err(error) => return Err(error),
        };
        let parsed: ApiCompare = parse_json(&text, "verify commit belongs to branch")?;
        Ok(compare_status_means_on_branch(&parsed.status))
    }

    /// Returns `true` when an exact Git tag `refs/tags/<name>` exists in `repo`.
    /// GitHub's `/git/ref/tags/<name>` may return either a single ref object or a JSON array of
    /// prefix-matching refs, so we match `refs/tags/<name>` exactly (HTTP 404 => `Ok(false)`).
    pub fn tag_exists(&mut self, repo: &str, name: &str) -> Result<bool, GithubError> {
        let encoded = encode_path_segment(name);
        let url = format!("{}/repos/{}/{repo}/git/ref/tags/{encoded}", self.api_base, self.org);
        let text = match self.get_text("check conflicting Git tag name", &url) {
            Ok(text) => text,
            Err(GithubError::Http { ref error, .. }) if error == "http status: 404" => return Ok(false),
            Err(error) => return Err(error),
        };
        tag_ref_json_matches_exact(&text, name)
    }

    /// Requests a one-use JIT runner configuration carrying `labels`.
    /// Uses the org endpoint when `scope == Org`, or the repo endpoint when `scope == Repo`.
    /// `work_folder` stays relative (`"_work"`) because GitHub's `generate-jitconfig` API rejects
    /// absolute paths; each guest links `_work` to its fixed workspace (`/home/runner/work` or `C:\work`).
    pub fn create_jit_config(&mut self, repo: &str, runner_name: &str, labels: &[String]) -> Result<JitConfig, GithubError> {
        let url = jit_config_url(&self.api_base, self.scope, &self.org, repo);
        let body = JitConfigRequest {
            name: runner_name,
            runner_group_id: DEFAULT_RUNNER_GROUP_ID,
            labels,
            work_folder: "_work",
        };
        let text = self.post_json("create JIT runner config", &url, &body)?;
        let parsed: ApiJitConfig = parse_json(&text, "create JIT runner config")?;
        Ok(JitConfig {
            runner_id: parsed.runner.id,
            encoded_jit_config: parsed.encoded_jit_config,
        })
    }

    /// Deletes a temporary GitHub self-hosted runner registration.
    /// Treats HTTP 404 as success (the single-use runner was already consumed or deleted).
    pub fn delete_runner(&mut self, scope: RunnerScope, org: &str, repo: &str, runner_id: u64) -> Result<(), GithubError> {
        let url = delete_runner_url(&self.api_base, scope, org, repo, runner_id);
        let response = self.call_with_token("delete temporary GitHub runner", &url, |token| with_headers(self.agent.delete(&url), token).call())?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) || status == 404 {
            return Ok(());
        }
        Err(http_status_err("delete temporary GitHub runner", &url, status))
    }

    /// Checks whether our single-use runner is currently busy, idle, or already gone (HTTP 404).
    /// Prevents multi-slot VMs from killing each other if GitHub swaps two identically-labeled jobs.
    pub fn check_runner_busy(&mut self, repo: &str, runner_id: u64) -> Result<RunnerBusyState, GithubError> {
        let url = delete_runner_url(&self.api_base, self.scope, &self.org, repo, runner_id);
        let response = self.call_with_token("check runner busy state", &url, |token| with_headers(self.agent.get(&url), token).call())?;
        if response.status().as_u16() == 404 {
            return Ok(RunnerBusyState::Gone);
        }
        let text = read_ok_body("check runner busy state", &url, response)?;
        let parsed: ApiRunnerState = parse_json(&text, "check runner busy state")?;
        if parsed.busy { Ok(RunnerBusyState::Busy) } else { Ok(RunnerBusyState::Idle) }
    }

    /// Rejects a job with invalid or forbidden labels: cancels the workflow run
    /// FIRST, and only posts the failed Check Run if cancel succeeded (prevents Check Run spam if
    /// cancel fails due to missing permissions or a 409 conflict).
    pub fn reject_job(&mut self, repo: &str, run_id: u64, head_sha: &str, reason: &str) -> Result<(), GithubError> {
        let cancel_url = format!("{}/repos/{}/{repo}/actions/runs/{run_id}/cancel", self.api_base, self.org);
        self.post_empty("cancel workflow run", &cancel_url)?;

        let check_url = format!("{}/repos/{}/{repo}/check-runs", self.api_base, self.org);
        let check_body = CheckRunRequest {
            name: "Rask",
            head_sha,
            status: "completed",
            conclusion: "failure",
            output: CheckRunOutput {
                title: "Rask job rejected",
                summary: reason,
            },
        };
        self.post_json("post failed check run", &check_url, &check_body)?;
        Ok(())
    }

    /// Checks once whether a job was picked up by our runner, cancelled mid-run on our runner,
    /// still queued, or gone (cancelled before pickup or taken by another runner).
    pub fn check_job_pickup_state(&mut self, repo: &str, job_id: u64, expected_runner_id: u64) -> Result<JobPickupState, GithubError> {
        let url = format!("{}/repos/{}/{repo}/actions/jobs/{job_id}", self.api_base, self.org);
        let text = self.get_text("check job pickup state", &url)?;
        let parsed: ApiJobStatus = parse_json(&text, "check job pickup state")?;
        Ok(classify_job_pickup_state(&parsed.status, parsed.conclusion.as_deref(), parsed.runner_id, expected_runner_id))
    }

    /// Waits (bounded) for GitHub to report a finished job's conclusion.
    /// Returns `Ok(true)` ONLY when `status == "completed"`, `conclusion == "success"`, AND
    /// `runner_id == Some(expected_runner_id)` so a hijacked/swapped runner can never poison an image.
    /// Transient HTTP errors are retried within the bounded loop so a brief GitHub hiccup does not
    /// discard a long prime.
    pub fn wait_job_succeeded(&mut self, repo: &str, job_id: u64, expected_runner_id: u64) -> Result<bool, GithubError> {
        let url = format!("{}/repos/{}/{repo}/actions/jobs/{job_id}", self.api_base, self.org);
        for attempt in 0..CONCLUSION_MAX_ATTEMPTS {
            let text = match self.get_text("read job conclusion", &url) {
                Ok(text) => text,
                Err(error) => {
                    crate::log::err(format_args!("{error}"));
                    if attempt.saturating_add(1) < CONCLUSION_MAX_ATTEMPTS {
                        thread::sleep(CONCLUSION_RETRY_DELAY);
                    }
                    continue;
                }
            };
            let parsed: ApiJobStatus = parse_json(&text, "read job conclusion")?;
            if parsed.status == "completed" {
                let right_runner = parsed.runner_id == Some(expected_runner_id);
                let succeeded = parsed.conclusion.as_deref() == Some("success");
                if succeeded && !right_runner {
                    crate::log::err(format_args!(
                        "rask-host: GitHub job {job_id} ran on runner {:?}, not our runner {expected_runner_id}; refusing to save image",
                        parsed.runner_id
                    ));
                }
                return Ok(succeeded && right_runner);
            }
            if attempt.saturating_add(1) < CONCLUSION_MAX_ATTEMPTS {
                thread::sleep(CONCLUSION_RETRY_DELAY);
            }
        }
        Ok(false)
    }

    fn cached_token(&self) -> Option<String> {
        let guard = lock_unpoison(&self.token);
        let cached = guard.as_ref()?;
        if cached.obtained_at.elapsed() < TOKEN_REFRESH_AFTER {
            Some(cached.value.clone())
        } else {
            None
        }
    }

    fn store_token(&self, value: String) {
        let mut guard = lock_unpoison(&self.token);
        *guard = Some(CachedToken {
            value,
            obtained_at: Instant::now(),
        });
    }

    /// Clears the shared cached token only if it still matches `stale_token`, so concurrent
    /// worker threads do not wipe a freshly minted replacement token.
    fn invalidate_token_if_matches(&self, stale_token: &str) {
        let mut guard = lock_unpoison(&self.token);
        if let Some(cached) = guard.as_ref()
            && cached.value == stale_token
        {
            *guard = None;
        }
    }

    /// Returns a valid installation access token, minting a fresh one if absent or older than 50 min.
    /// Calls `/access_tokens` with the App JWT directly (never retried via `call_with_token`).
    fn installation_token(&self) -> Result<String, GithubError> {
        if let Some(token) = self.cached_token() {
            return Ok(token);
        }

        let now_secs = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(since) => since.as_secs(),
            Err(error) => {
                return Err(GithubError::JwtSign(format!("system clock is before 1970: {error}")));
            }
        };
        let claims = build_jwt_claims(self.app_id, now_secs);
        let jwt = match jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &self.encoding_key) {
            Ok(jwt) => jwt,
            Err(error) => return Err(GithubError::JwtSign(error.to_string())),
        };

        let url = format!("{}/app/installations/{}/access_tokens", self.api_base, self.installation_id);
        let text = self.post_empty_with_body("create installation token", &url, &jwt)?;
        let parsed: ApiInstallationToken = parse_json(&text, "create installation token")?;
        self.store_token(parsed.token.clone());
        Ok(parsed.token)
    }

    /// Executes an installation-token API call, invalidating the cached token and retrying ONCE
    /// on HTTP 401. Never used for `/access_tokens`.
    fn call_with_token(
        &self,
        action: &'static str,
        url: &str,
        mut send: impl FnMut(&str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<ureq::http::Response<ureq::Body>, GithubError> {
        execute_with_401_retry(
            || self.installation_token(),
            |stale| {
                self.invalidate_token_if_matches(stale);
                crate::log::err(format_args!(
                    "rask-host: GitHub API returned 401 while trying to {action}; refreshing installation token and retrying once"
                ));
            },
            |token| self.finish_response(action, url, send(token)),
            |response| response.status().as_u16(),
        )
    }

    fn finish_response(&self, action: &'static str, url: &str, result: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<ureq::http::Response<ureq::Body>, GithubError> {
        let response = match result {
            Ok(resp) => resp,
            Err(error) => {
                return Err(GithubError::Http {
                    action,
                    url: url.to_owned(),
                    error: error.to_string(),
                });
            }
        };
        self.record_rate_limit(&response);
        Ok(response)
    }

    /// Fetches one page of a GitHub GET endpoint, tracking `Link` pagination and
    /// `Retry-After` / `X-RateLimit-*` backoff headers.
    fn get_page(&self, action: &'static str, url: &str) -> Result<(String, Option<String>), GithubError> {
        let response = self.call_with_token(action, url, |token| with_headers(self.agent.get(url), token).call())?;
        let next_url = response.headers().get("link").and_then(|v| v.to_str().ok()).and_then(|h| parse_next_link(h, &self.api_base));
        let text = read_ok_body(action, url, response)?;
        Ok((text, next_url))
    }

    fn get_text(&self, action: &'static str, url: &str) -> Result<String, GithubError> {
        let response = self.call_with_token(action, url, |token| with_headers(self.agent.get(url), token).call())?;
        read_ok_body(action, url, response)
    }

    fn post_json<T: Serialize>(&self, action: &'static str, url: &str, body: &T) -> Result<String, GithubError> {
        let response = self.call_with_token(action, url, |token| with_headers(self.agent.post(url), token).send_json(body))?;
        read_ok_body(action, url, response)
    }

    fn post_empty_with_body(&self, action: &'static str, url: &str, bearer: &str) -> Result<String, GithubError> {
        let response = self.finish_response(action, url, with_headers(self.agent.post(url), bearer).send_empty())?;
        read_ok_body(action, url, response)
    }

    fn post_empty(&self, action: &'static str, url: &str) -> Result<(), GithubError> {
        let response = self.call_with_token(action, url, |token| with_headers(self.agent.post(url), token).send_empty())?;
        read_ok_body(action, url, response)?;
        Ok(())
    }
}

/// Pure retry helper for HTTP 401 token invalidation: tries once with the current
/// token; if the response status is `401`, invalidates that token, acquires a fresh token, and
/// retries once. Never loops more than once.
fn execute_with_401_retry<R, E>(
    mut get_token: impl FnMut() -> Result<String, E>,
    mut on_401: impl FnMut(&str),
    mut send: impl FnMut(&str) -> Result<R, E>,
    status_of: impl Fn(&R) -> u16,
) -> Result<R, E> {
    let token = get_token()?;
    let response = send(&token)?;
    if status_of(&response) != 401 {
        return Ok(response);
    }
    on_401(&token);
    let fresh_token = get_token()?;
    send(&fresh_token)
}

fn with_headers<B>(req: ureq::RequestBuilder<B>, bearer: &str) -> ureq::RequestBuilder<B> {
    req.header("User-Agent", USER_AGENT)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
        .header("Authorization", &format!("Bearer {bearer}"))
}

fn http_status_err(action: &'static str, url: &str, status: u16) -> GithubError {
    GithubError::Http {
        action,
        url: url.to_owned(),
        error: format!("http status: {status}"),
    }
}

fn read_ok_body(action: &'static str, url: &str, mut response: ureq::http::Response<ureq::Body>) -> Result<String, GithubError> {
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(http_status_err(action, url, status));
    }
    match response.body_mut().read_to_string() {
        Ok(text) => Ok(text),
        Err(error) => Err(GithubError::Http {
            action,
            url: url.to_owned(),
            error: error.to_string(),
        }),
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct JwtClaims {
    iss: String,
    iat: u64,
    exp: u64,
}

fn header_u64(response: &ureq::http::Response<ureq::Body>, name: &str) -> Option<u64> {
    response.headers().get(name).and_then(|value| value.to_str().ok()).and_then(|text| text.trim().parse::<u64>().ok())
}

/// Parses the `rel="next"` URL from an HTTP `Link` header, refusing any host outside `api_base`,
/// unsafe characters, or path traversal segments (`..` / `%2e`).
fn parse_next_link(header: &str, api_base: &str) -> Option<String> {
    let prefix = format!("{api_base}/");
    for part in header.split(',') {
        let mut segments = part.split(';');
        let raw_url = segments.next()?.trim();
        let is_next = segments.any(|seg| seg.trim() == "rel=\"next\"");
        if !is_next {
            continue;
        }
        let url = raw_url.strip_prefix('<')?.strip_suffix('>')?;
        let Some(rest) = url.strip_prefix(&prefix) else {
            continue;
        };
        if rest.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '#' | '\\')) {
            continue;
        }
        let path_part = rest.split_once('?').map_or(rest, |(path, _)| path);
        let has_traversal = path_part
            .split('/')
            .any(|seg| seg == "." || seg == ".." || seg.eq_ignore_ascii_case("%2e") || seg.eq_ignore_ascii_case("%2e%2e"));
        if has_traversal {
            continue;
        }
        return Some(url.to_owned());
    }
    None
}

/// Computes rate-limit backoff duration from GitHub response status and headers.
fn compute_rate_limit_backoff(status: u16, retry_after: Option<u64>, remaining: Option<u64>, reset_unix: Option<u64>, now_unix: u64) -> Option<Duration> {
    let rate_limited = status == 429 || (status == 403 && (remaining == Some(0) || retry_after.is_some())) || ((200..300).contains(&status) && remaining == Some(0));
    if !rate_limited {
        return None;
    }
    let raw_secs = if let Some(secs) = retry_after {
        secs
    } else if let Some(reset) = reset_unix {
        reset.saturating_sub(now_unix).saturating_add(1)
    } else {
        MIN_RATE_LIMIT_BACKOFF.as_secs()
    };
    let wait = Duration::from_secs(raw_secs);
    Some(wait.clamp(MIN_RATE_LIMIT_BACKOFF, MAX_RATE_LIMIT_BACKOFF))
}

fn runner_scope_url(api_base: &str, scope: RunnerScope, owner: &str, repo: &str, suffix: &str) -> String {
    match scope {
        RunnerScope::Org => format!("{api_base}/orgs/{owner}/actions/runners/{suffix}"),
        RunnerScope::Repo => format!("{api_base}/repos/{owner}/{repo}/actions/runners/{suffix}"),
    }
}

fn jit_config_url(api_base: &str, scope: RunnerScope, owner: &str, repo: &str) -> String {
    runner_scope_url(api_base, scope, owner, repo, "generate-jitconfig")
}

fn delete_runner_url(api_base: &str, scope: RunnerScope, owner: &str, repo: &str, runner_id: u64) -> String {
    runner_scope_url(api_base, scope, owner, repo, &runner_id.to_string())
}

/// Builds GitHub App JWT claims: `iat` 60 s in the past (clock skew), `exp` 9 min in the future (max 10 min).
fn build_jwt_claims(app_id: u64, now_secs: u64) -> JwtClaims {
    JwtClaims {
        iss: app_id.to_string(),
        iat: now_secs.saturating_sub(60),
        exp: now_secs.saturating_add(9 * 60),
    }
}

/// Returns `true` if the workflow run's head repository is missing or differs from the base repository.
fn is_fork_run(head_repo_full_name: Option<&str>, base_repo_full_name: &str) -> bool {
    match head_repo_full_name {
        Some(head) => head != base_repo_full_name,
        None => true,
    }
}

/// Percent-encodes a single URL path segment (for branch names containing `/`, spaces, or symbols).
fn encode_path_segment(value: &str) -> String {
    uri_encode_segment(value)
}

#[derive(Debug, Deserialize)]
struct ApiInstallationToken {
    token: String,
}

#[derive(Debug, Deserialize)]
struct ApiRunnerState {
    busy: bool,
}

#[derive(Debug, Deserialize)]
struct ApiRunsResponse {
    workflow_runs: Vec<ApiWorkflowRun>,
}

#[derive(Debug, Deserialize)]
struct ApiWorkflowRun {
    id: u64,
    created_at: String,
    event: String,
    head_branch: Option<String>,
    head_sha: String,
    head_repository: Option<ApiRepoRef>,
    repository: ApiBaseRepo,
}

#[derive(Debug, Deserialize)]
struct ApiRepoRef {
    full_name: String,
}

#[derive(Debug, Deserialize)]
struct ApiBaseRepo {
    full_name: String,
}

#[derive(Debug, Deserialize)]
struct ApiRepoInfo {
    default_branch: String,
}

#[derive(Debug, Deserialize)]
struct ApiJobsResponse {
    jobs: Vec<ApiJob>,
}

#[derive(Debug, Deserialize)]
struct ApiJob {
    id: u64,
    created_at: Option<String>,
    name: String,
    status: String,
    labels: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ApiCompare {
    status: String,
}

#[derive(Debug, Deserialize)]
struct ApiGitRef {
    #[serde(rename = "ref")]
    git_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ApiGitRefResponse {
    Single(ApiGitRef),
    Many(Vec<ApiGitRef>),
}

fn tag_ref_json_matches_exact(text: &str, tag_name: &str) -> Result<bool, GithubError> {
    let expected = format!("refs/tags/{tag_name}");
    let parsed: ApiGitRefResponse = parse_json(text, "check conflicting Git tag name")?;
    Ok(match parsed {
        ApiGitRefResponse::Single(item) => item.git_ref == expected,
        ApiGitRefResponse::Many(items) => items.iter().any(|item| item.git_ref == expected),
    })
}

/// For `compare/{sha}...heads/{branch}`, `sha` is on or an ancestor of the branch iff `heads/{branch}`
/// is `"identical"` to or `"ahead"` of `sha` (verified live against GitHub's REST API).
fn compare_status_means_on_branch(status: &str) -> bool {
    status == "identical" || status == "ahead"
}

#[derive(Debug, Serialize)]
struct JitConfigRequest<'a> {
    name: &'a str,
    runner_group_id: u64,
    labels: &'a [String],
    work_folder: &'a str,
}

#[derive(Debug, Deserialize)]
struct ApiJitConfig {
    runner: ApiRunner,
    encoded_jit_config: String,
}

#[derive(Debug, Deserialize)]
struct ApiRunner {
    id: u64,
}

#[derive(Debug, Serialize)]
struct CheckRunRequest<'a> {
    name: &'a str,
    head_sha: &'a str,
    status: &'a str,
    conclusion: &'a str,
    output: CheckRunOutput<'a>,
}

#[derive(Debug, Serialize)]
struct CheckRunOutput<'a> {
    title: &'a str,
    summary: &'a str,
}

#[derive(Debug, Deserialize)]
struct ApiJobStatus {
    status: String,
    conclusion: Option<String>,
    runner_id: Option<u64>,
}

fn parse_json<T: DeserializeOwned>(body: &str, operation: &'static str) -> Result<T, GithubError> {
    serde_json::from_str(body).map_err(|error| GithubError::BadJson {
        action: operation,
        error: error.to_string(),
    })
}

fn parse_runs_response(text: &str) -> Result<Vec<ApiWorkflowRun>, GithubError> {
    let resp: ApiRunsResponse = parse_json(text, "list queued workflow runs")?;
    Ok(resp.workflow_runs)
}

fn parse_jobs_response(text: &str) -> Result<Vec<ApiJob>, GithubError> {
    let resp: ApiJobsResponse = parse_json(text, "list jobs for a workflow run")?;
    Ok(resp.jobs)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Org scope uses /orgs/{owner}/..., repo scope uses /repos/{owner}/{repo}/....
    #[test]
    fn jit_config_url_matches_scope() {
        let base = "https://api.github.com";
        assert_eq!(
            jit_config_url(base, RunnerScope::Org, "my-org", "my-repo"),
            "https://api.github.com/orgs/my-org/actions/runners/generate-jitconfig"
        );
        assert_eq!(
            jit_config_url(base, RunnerScope::Repo, "example-user", "example-repo"),
            "https://api.github.com/repos/example-user/example-repo/actions/runners/generate-jitconfig"
        );
        assert_eq!(
            delete_runner_url(base, RunnerScope::Org, "my-org", "my-repo", 77),
            "https://api.github.com/orgs/my-org/actions/runners/77"
        );
        assert_eq!(
            delete_runner_url(base, RunnerScope::Repo, "example-user", "example-repo", 77),
            "https://api.github.com/repos/example-user/example-repo/actions/runners/77"
        );
    }

    // JWT claims set iat 60 s back (clock skew) and exp 9 min forward (under GitHub's 10 min limit).
    #[test]
    fn jwt_claims_stay_within_github_window() {
        let claims = build_jwt_claims(42, 1_700_000_000);
        assert_eq!(claims.iss, "42");
        assert_eq!(claims.iat, 1_699_999_940);
        assert_eq!(claims.exp, 1_700_000_540);
        assert!(claims.exp - claims.iat <= 600);
    }

    // Fork detection treats matching full_name as non-fork, and differing or missing head_repo as fork.
    #[test]
    fn fork_detection_handles_same_diff_and_missing() {
        assert!(!is_fork_run(Some("org/repo"), "org/repo"));
        assert!(is_fork_run(Some("attacker/repo"), "org/repo"));
        assert!(is_fork_run(None, "org/repo"));
    }

    // Branch names with slashes are percent-encoded into one safe URL path segment.
    #[test]
    fn encode_path_segment_escapes_slashes_and_spaces() {
        assert_eq!(encode_path_segment("main"), "main");
        assert_eq!(encode_path_segment("release/1.0"), "release%2F1.0");
        assert_eq!(encode_path_segment("feat a+b"), "feat%20a%2Bb");
    }

    // GitHub workflow_runs and jobs JSON payloads parse into the expected fields.
    #[test]
    fn parses_github_runs_and_jobs_json() -> Result<(), String> {
        let runs_json = r#"{
            "total_count": 1,
            "workflow_runs": [{
                "id": 9001,
                "created_at": "2026-11-22T10:00:00Z",
                "event": "push",
                "head_branch": "main",
                "head_sha": "abc123",
                "head_repository": { "full_name": "my-studio/game" },
                "repository": { "full_name": "my-studio/game" }
            }]
        }"#;
        let runs = parse_runs_response(runs_json).map_err(|e| e.to_string())?;
        assert_eq!(runs.len(), 1);
        let run = match runs.first() {
            Some(run) => run,
            None => return Err(String::from("missing run")),
        };
        assert_eq!(run.id, 9001);
        assert_eq!(run.created_at, "2026-11-22T10:00:00Z");
        assert_eq!(run.event, "push");
        assert_eq!(run.head_branch.as_deref(), Some("main"));
        assert_eq!(run.repository.full_name, "my-studio/game");

        let jobs_json = r#"{
            "total_count": 2,
            "jobs": [{
                "id": 77,
                "created_at": "2026-11-22T10:01:00Z",
                "name": "Build Linux",
                "status": "queued",
                "labels": ["self-hosted", "rask", "rask-from=linux"]
            }, {
                "id": 78,
                "name": "Build content",
                "status": "queued",
                "labels": ["self-hosted", "rask", "rask-from=content"]
            }]
        }"#;
        let jobs = parse_jobs_response(jobs_json).map_err(|e| e.to_string())?;
        assert_eq!(jobs.len(), 2);
        let job = match jobs.first() {
            Some(job) => job,
            None => return Err(String::from("missing job")),
        };
        assert_eq!(job.id, 77);
        assert_eq!(job.created_at.as_deref(), Some("2026-11-22T10:01:00Z"));
        assert!(jobs.last().is_some_and(|job| job.created_at.is_none()));
        assert_eq!(job.status, "queued");
        assert_eq!(job.labels, vec!["self-hosted", "rask", "rask-from=linux"]);
        Ok(())
    }

    // A GitHub App private key readable by group or others is refused at startup.
    #[test]
    fn pem_permissions_must_be_owner_only() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("rask-pem-perm-test-{}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let key_path = dir.join("app.pem");
        fs::write(&key_path, "not-a-real-pem").map_err(|e| e.to_string())?;

        // Mode 0644 must be rejected with InsecureKeyPermissions.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
        let err = match GithubClient::new("org", RunnerScope::Org, "https://api.github.com", 1, 2, &key_path) {
            Ok(_) => return Err(String::from("expected mode 0644 key to be rejected")),
            Err(error) => error,
        };
        assert!(matches!(err, GithubError::InsecureKeyPermissions { .. }), "expected InsecureKeyPermissions, got: {err}");
        assert!(err.to_string().contains("chmod 600"), "{err}");

        // Mode 0600 passes the permission check and proceeds to PEM parsing (BadKey).
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        let err = match GithubClient::new("org", RunnerScope::Org, "https://api.github.com", 1, 2, &key_path) {
            Ok(_) => return Err(String::from("expected invalid PEM to be rejected")),
            Err(error) => error,
        };
        assert!(matches!(err, GithubError::BadKey { .. }), "expected BadKey after passing mode 0600 check, got: {err}");

        fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(())
    }

    // Job watch state distinguishes still-queued (including GitHub's runner_id=0 unassigned sentinel),
    // picked up by us (including non-cancelled completion), mid-run cancelled on our runner, and gone.
    #[test]
    fn job_pickup_state_classification() {
        assert_eq!(classify_job_pickup_state("queued", None, None, 42), JobPickupState::StillQueued);
        assert_eq!(classify_job_pickup_state("queued", None, Some(0), 42), JobPickupState::StillQueued);
        assert_eq!(classify_job_pickup_state("in_progress", None, None, 42), JobPickupState::StillQueued);
        assert_eq!(classify_job_pickup_state("in_progress", None, Some(0), 42), JobPickupState::StillQueued);
        assert_eq!(classify_job_pickup_state("in_progress", None, Some(42), 42), JobPickupState::PickedUpByUs);
        assert_eq!(classify_job_pickup_state("in_progress", Some("cancelled"), Some(42), 42), JobPickupState::PickedUpByUs);
        assert_eq!(classify_job_pickup_state("completed", Some("success"), Some(42), 42), JobPickupState::PickedUpByUs);
        assert_eq!(classify_job_pickup_state("completed", Some("failure"), Some(42), 42), JobPickupState::PickedUpByUs);
        assert_eq!(classify_job_pickup_state("completed", None, Some(42), 42), JobPickupState::PickedUpByUs);
        assert_eq!(classify_job_pickup_state("completed", Some("cancelled"), Some(42), 42), JobPickupState::CancelledOnOurRunner);
        assert_eq!(classify_job_pickup_state("completed", Some("cancelled"), None, 42), JobPickupState::Gone);
        assert_eq!(classify_job_pickup_state("completed", Some("cancelled"), Some(0), 42), JobPickupState::Gone);
        assert_eq!(classify_job_pickup_state("completed", Some("cancelled"), Some(99), 42), JobPickupState::Gone);
        assert_eq!(classify_job_pickup_state("in_progress", None, Some(99), 42), JobPickupState::Gone);
    }

    // compare/{sha}...heads/{branch} means sha is on the branch only for "identical" or "ahead".
    #[test]
    fn compare_status_checks_commit_ancestry() {
        assert!(compare_status_means_on_branch("identical"));
        assert!(compare_status_means_on_branch("ahead"));
        assert!(!compare_status_means_on_branch("behind"));
        assert!(!compare_status_means_on_branch("diverged"));
        assert!(!compare_status_means_on_branch(""));
    }

    // Link header parser extracts rel="next" and refuses non-matching API hosts.
    #[test]
    fn parse_next_link_extracts_github_next_url_only() {
        let base = "https://api.github.com";
        let header = r#"<https://api.github.com/repos/a/b/actions/runs?page=1>; rel="prev", <https://api.github.com/repos/a/b/actions/runs?page=3>; rel="next", <https://api.github.com/repos/a/b/actions/runs?page=5>; rel="last""#;
        assert_eq!(parse_next_link(header, base), Some(String::from("https://api.github.com/repos/a/b/actions/runs?page=3")));
        assert_eq!(parse_next_link(r#"<https://api.github.com/repos/a/b/actions/runs?page=1>; rel="prev""#, base), None);
        assert_eq!(parse_next_link(r#"<https://evil.example.com/runs?page=2>; rel="next""#, base), None);
        assert_eq!(parse_next_link(r#"<https://api.github.com.evil.example/runs?page=2>; rel="next""#, base), None);
        assert_eq!(parse_next_link(r#"<https://api.github.com@evil.example/runs?page=2>; rel="next""#, base), None);
        let local = "http://127.0.0.1:18080";
        assert_eq!(
            parse_next_link(r#"<http://127.0.0.1:18080/repos/a/b/actions/runs?page=2>; rel="next""#, local),
            Some(String::from("http://127.0.0.1:18080/repos/a/b/actions/runs?page=2"))
        );
        assert_eq!(parse_next_link(r#"<http://127.0.0.1:180800/repos/a/b/actions/runs?page=2>; rel="next""#, local), None);
        assert_eq!(parse_next_link(r#"<https://api.github.com/repos/a/b/actions/runs?page=2>; rel="next""#, local), None);
        let ghe = "https://ghe.studio.example/api/v3";
        assert_eq!(parse_next_link(r#"<https://ghe.studio.example/api/v30/repos/a/b/runs?page=2>; rel="next""#, ghe), None);
        assert_eq!(parse_next_link(r#"<https://ghe.studio.example/api/v3/../../admin/secret>; rel="next""#, ghe), None);
        assert_eq!(parse_next_link(r#"<https://ghe.studio.example/api/v3/%2e%2e/admin>; rel="next""#, ghe), None);
        assert_eq!(parse_next_link(r#"<https://ghe.studio.example/api/v3/repos/a/b#frag>; rel="next""#, ghe), None);
    }

    // Rate-limit backoff respects Retry-After, X-RateLimit-Reset, and 5s..15m bounds.
    #[test]
    fn rate_limit_backoff_handles_headers_and_bounds() {
        assert_eq!(compute_rate_limit_backoff(200, None, Some(4999), Some(2000), 1000), None);
        assert_eq!(compute_rate_limit_backoff(429, Some(45), None, None, 1000), Some(Duration::from_secs(45)));
        assert_eq!(compute_rate_limit_backoff(403, None, Some(0), Some(1120), 1000), Some(Duration::from_secs(121)));
        assert_eq!(compute_rate_limit_backoff(200, None, Some(0), Some(1030), 1000), Some(Duration::from_secs(31)));
        assert_eq!(compute_rate_limit_backoff(429, Some(99999), None, None, 1000), Some(MAX_RATE_LIMIT_BACKOFF));
        assert_eq!(compute_rate_limit_backoff(429, Some(1), None, None, 1000), Some(MIN_RATE_LIMIT_BACKOFF));
    }

    // HTTP 401 invalidates the stale token and retries once with a fresh token;
    // non-401 responses do not retry, and a second 401 returns immediately without looping.
    #[test]
    fn http_401_invalidates_token_and_retries_once() -> Result<(), String> {
        let cache = Mutex::new(Some(String::from("tok-1")));
        let mut minted = 1_u32;
        let mut invalidations = Vec::new();
        let mut seen_tokens = Vec::new();
        let status = execute_with_401_retry::<u16, String>(
            || {
                let mut guard = cache.lock().map_err(|e| e.to_string())?;
                if let Some(tok) = guard.as_ref() {
                    return Ok(tok.clone());
                }
                minted += 1;
                let fresh = format!("tok-{minted}");
                *guard = Some(fresh.clone());
                Ok(fresh)
            },
            |stale| {
                invalidations.push(stale.to_owned());
                if let Ok(mut guard) = cache.lock()
                    && guard.as_deref() == Some(stale)
                {
                    *guard = None;
                }
            },
            |tok| {
                seen_tokens.push(tok.to_owned());
                Ok(if tok == "tok-1" { 401 } else { 200 })
            },
            |status| *status,
        )?;
        assert_eq!(status, 200);
        assert_eq!(invalidations, vec!["tok-1"]);
        assert_eq!(seen_tokens, vec!["tok-1", "tok-2"]);

        // Persistent 401 stops after exactly one retry.
        let mut attempts = 0_u32;
        let mut persistent_minted = 0_u32;
        let status = execute_with_401_retry::<u16, String>(
            || {
                persistent_minted += 1;
                Ok(format!("bad-{persistent_minted}"))
            },
            |_| {},
            |_| {
                attempts += 1;
                Ok(401)
            },
            |status| *status,
        )?;
        assert_eq!(status, 401);
        assert_eq!(attempts, 2);

        // Non-401 (e.g. 503) does not invalidate or retry.
        let mut non401_attempts = 0_u32;
        let mut non401_invalidated = false;
        let status = execute_with_401_retry::<u16, String>(
            || Ok(String::from("tok-ok")),
            |_| non401_invalidated = true,
            |_| {
                non401_attempts += 1;
                Ok(503)
            },
            |status| *status,
        )?;
        assert_eq!(status, 503);
        assert_eq!(non401_attempts, 1);
        assert!(!non401_invalidated);
        Ok(())
    }

    // Shared token cache across cloned GithubClient handles clears only matching stale tokens.
    #[test]
    fn shared_token_cache_invalidates_only_matching_stale_token() {
        let shared = Arc::new(Mutex::new(Some(CachedToken {
            value: String::from("tok-old"),
            obtained_at: Instant::now(),
        })));
        let client_a = GithubClient {
            org: String::from("o"),
            scope: RunnerScope::Org,
            api_base: String::from("https://api.github.com"),
            app_id: 1,
            installation_id: 2,
            encoding_key: EncodingKey::from_secret(b"test"),
            agent: ureq::Agent::new_with_defaults(),
            token: Arc::clone(&shared),
            rate_limited_until: Arc::new(Mutex::new(None)),
        };
        let client_b = client_a.clone();
        assert_eq!(client_b.cached_token().as_deref(), Some("tok-old"));

        // Mismatched token does not wipe cache.
        client_b.invalidate_token_if_matches("tok-other");
        assert_eq!(client_a.cached_token().as_deref(), Some("tok-old"));

        // Matching stale token wipes cache for both clones.
        client_a.invalidate_token_if_matches("tok-old");
        assert_eq!(client_b.cached_token(), None);

        // Replacement stored by client_a is immediately visible to client_b and not wiped by client_b's old token.
        client_a.store_token(String::from("tok-new"));
        client_b.invalidate_token_if_matches("tok-old");
        assert_eq!(client_b.cached_token().as_deref(), Some("tok-new"));
    }

    // Tag-name collision helper matches exact `refs/tags/<name>` in both single-object and prefix-array responses.
    #[test]
    fn tag_ref_json_matches_exact_name_only() -> Result<(), String> {
        assert!(tag_ref_json_matches_exact(r#"{"ref":"refs/tags/main"}"#, "main").map_err(|e| e.to_string())?);
        assert!(!tag_ref_json_matches_exact(r#"[{"ref":"refs/tags/main-v1"},{"ref":"refs/tags/main-v2"}]"#, "main").map_err(|e| e.to_string())?);
        assert!(tag_ref_json_matches_exact(r#"[{"ref":"refs/tags/main-v1"},{"ref":"refs/tags/main"}]"#, "main").map_err(|e| e.to_string())?);
        Ok(())
    }
}
