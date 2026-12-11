//! GitHub polling loop for `rask-host github`.
//!
//! Runs up to `cfg.slots` concurrent builds: the main thread polls configured repos, validates
//! `rask-*` labels and save permissions, prepares per-build isolation, and spawns one scoped
//! worker thread per build. Each worker boots its isolated VM and runs local teardown; the main
//! thread completes GitHub runner cleanup, releases or quarantines the pool, and refills freed slots.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(feature = "s3")]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
#[cfg(feature = "s3")]
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::HostExit;
use crate::args::StartFrom;
use crate::config::{HostConfig, RunnerScope};
use crate::github::{GithubClient, QueuedJob};
use crate::image_name::ImageName;
use crate::images::{self, ImageOwner};
use crate::labels::{self, LabelParse};
use crate::log;
use crate::network::{NetworkManager, TeardownReport};
use crate::os::GuestOs;
use crate::resources::{self, GithubRunnerRef, ResourcePool, RunResources};
use crate::result::JobResult;
use crate::run::{self, PreparedJob, StateDiskSource, VmSize};
#[cfg(feature = "s3")]
use crate::s3_client::S3Client;
#[cfg(feature = "s3")]
use crate::s3_sync::{self, ParentDiffHint, PullOutcome, SyncError};
use crate::setup::{self, Base, HostSetup, SetupError};
use crate::slots::{ActiveJobs, order_jobs};

/// Grace period added to the run's timeout for the independent `rask-host watch` deadline so
/// `rask-host`'s own timer always fires first under normal operation.
const WATCHER_GRACE_SECS: u64 = 60;

/// Maximum rejected workflow `run_id`s remembered in memory so a slow or failing cancel never spams
/// Check Runs on every poll. This is a cache, not persistent state.
const MAX_REJECTED_RUNS: usize = 256;

/// How often `rask-host github` periodically prunes old finished run log folders.
const RUN_LOG_PRUNE_INTERVAL: Duration = Duration::from_secs(300);

/// How often `rask-host github` retries pushing local `synced: false` images after an S3 outage.
#[cfg(feature = "s3")]
const UNSYNCED_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// Short backoff applied after a transient S3 pull/check outage so the main loop does not churn
/// worker threads on every poll tick during an S3 outage.
#[cfg(feature = "s3")]
const S3_TRANSIENT_BACKOFF: Duration = Duration::from_secs(30);

struct RejectedRuns {
    order: VecDeque<u64>,
}

/// Bounded set of queued `job_id`s currently held for an active writer so we log the hold once
/// rather than spamming every poll tick.
struct HeldJobs {
    order: VecDeque<u64>,
}

impl HeldJobs {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(MAX_REJECTED_RUNS),
        }
    }

    /// Records `job_id` and returns `true` only the first time it is seen while held.
    fn record_first(&mut self, job_id: u64) -> bool {
        if self.order.contains(&job_id) {
            return false;
        }
        if self.order.len() >= MAX_REJECTED_RUNS {
            let _evicted = self.order.pop_front();
        }
        self.order.push_back(job_id);
        true
    }

    fn remove(&mut self, job_id: u64) {
        self.order.retain(|&id| id != job_id);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MissingImageAction {
    Hold,
    Reject(String),
}

/// Decides what to do when `rask-from=<name>` has no saved version on disk yet:
/// hold queued while an active running VM is saving `(os, name)`; otherwise reject immediately.
fn decide_missing_start_image(active_jobs: &ActiveJobs, os: GuestOs, name: &ImageName) -> MissingImageAction {
    if active_jobs.has_active_writer(os, name) {
        return MissingImageAction::Hold;
    }
    MissingImageAction::Reject(format!(
        "The {os} image '{}' does not exist yet. Run a prime workflow with 'rask-os={os}', 'rask-from=base', and 'rask-save={}' first.",
        name.as_str(),
        name.as_str()
    ))
}

enum PrepareStop {
    Skipped,
    Failed,
}

/// Non-secret bookkeeping retained by the main thread across `spawn_scoped` so a thread-creation
/// error (e.g. `EAGAIN`) tears down all allocated OS and GitHub resources cleanly without panicking.
struct WorkerCleanupRecord {
    job_id: u64,
    repo: String,
    run_folder: PathBuf,
    resources: RunResources,
    network_setup_done: bool,
}

/// Rejection request returned by a worker thread (for example confirmed S3 404 or persistent low
/// disk space after LRU eviction) so the main thread cancels the workflow and posts one Check Run.
#[cfg(feature = "s3")]
struct WorkerReject {
    repo: String,
    run_id: u64,
    job_id: u64,
    head_sha: String,
    reason: String,
}

struct WorkerFinished {
    job_id: u64,
    repo: String,
    run_folder: PathBuf,
    resources: RunResources,
    teardown: TeardownReport,
    local_cleanup: Result<(), String>,
    failed_in_rask: bool,
    #[cfg(feature = "s3")]
    post_reject: Option<WorkerReject>,
    #[cfg(feature = "s3")]
    transient_s3_skip: bool,
}

/// Prepared worker payload: either ready to boot immediately (local-only mode) or deferred to run
/// S3 auto-pull + LRU eviction + `create_jit_config` + synchronous S3 push inside the worker thread.
enum WorkerTask {
    Local(Box<PreparedJob>),
    #[cfg(feature = "s3")]
    S3Worker(Box<DeferredS3Job>),
}

#[cfg(feature = "s3")]
struct DeferredS3Job {
    job: QueuedJob,
    os: GuestOs,
    start_from: StartFrom,
    pre_resolved_base: Option<(String, PathBuf)>,
    save_as: Option<ImageName>,
    save_owner: Option<ImageOwner>,
    default_branch: String,
    timeout_minutes: Option<u32>,
    run_folder: PathBuf,
    resources: RunResources,
    machine_id: String,
}

#[cfg(feature = "s3")]
#[derive(Default)]
struct PinnedImagesState {
    jobs: HashMap<u64, (String, Vec<(GuestOs, ImageName)>)>,
    retry: Vec<(GuestOs, ImageName)>,
}

#[cfg(feature = "s3")]
type PinnedImagesMap = Arc<Mutex<PinnedImagesState>>;

impl RejectedRuns {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(MAX_REJECTED_RUNS),
        }
    }

    fn contains(&self, run_id: u64) -> bool {
        self.order.contains(&run_id)
    }

    fn record(&mut self, run_id: u64) {
        if self.contains(run_id) {
            return;
        }
        if self.order.len() >= MAX_REJECTED_RUNS {
            let _evicted = self.order.pop_front();
        }
        self.order.push_back(run_id);
    }
}

/// Runs forever, polling configured repos for queued Rask jobs and running up to `cfg.slots`
/// builds concurrently. Transient GitHub or per-job errors are logged and do not crash the host.
pub fn run_forever(
    cfg: &HostConfig,
    #[cfg(feature = "s3")] config_path: &Path,
    host: &HostSetup,
    client: &mut GithubClient,
    pool: &mut ResourcePool,
    network: &NetworkManager,
    #[cfg(feature = "s3")] s3_client: Option<S3Client>,
) -> HostExit {
    let slot_count = match usize::try_from(cfg.slots) {
        Ok(count) if count > 0 => count,
        _ => {
            log::err(format_args!("ERROR: invalid slot count {}. To fix: set slots >= 1 in host.json.", cfg.slots));
            return HostExit::HostFailed;
        }
    };
    let poll_interval = Duration::from_secs(cfg.poll_seconds);
    let mut rejected = RejectedRuns::new();
    let mut held_jobs = HeldJobs::new();
    let mut active_jobs = ActiveJobs::new(slot_count);
    let mut deferred_job = None;
    #[cfg(feature = "s3")]
    let pinned_images: PinnedImagesMap = Arc::new(Mutex::new(PinnedImagesState::default()));
    #[cfg(feature = "s3")]
    let in_flight_pull_bytes = Arc::new(AtomicU64::new(0));
    #[cfg(feature = "s3")]
    let mut s3_backoff_until: Option<Instant> = None;
    #[cfg(feature = "s3")]
    let retry_in_flight = Arc::new(AtomicBool::new(false));
    #[cfg(feature = "s3")]
    let mut last_unsynced_retry = Instant::now();
    run::prune_run_logs(&host.data_dir, cfg.run_log_retention_days, cfg.run_log_max_mib, |id| active_jobs.contains_run_id(id));
    images::prune_all(&host.data_dir, cfg.image_versions_keep);
    let mut last_log_prune = Instant::now();
    log::info(format_args!(
        "rask-host: polling {} repo(s) in org '{}' every {} s ({} slot(s))",
        cfg.repos.len(),
        cfg.org,
        cfg.poll_seconds,
        slot_count
    ));

    thread::scope(|scope| {
        let (tx, rx) = mpsc::channel::<WorkerFinished>();
        loop {
            // 1. Drain any workers that finished since the last iteration.
            while let Ok(done) = rx.try_recv() {
                #[cfg(feature = "s3")]
                {
                    unpin_job_images(&pinned_images, done.job_id);
                    if done.transient_s3_skip {
                        s3_backoff_until = Instant::now().checked_add(S3_TRANSIENT_BACKOFF);
                    }
                }
                if !complete_worker(done, client, pool, &mut active_jobs, &mut deferred_job, &mut rejected) {
                    return HostExit::HostFailed;
                }
            }

            // 2. Retry any leftover manifests from earlier transient GitHub cleanup failures
            //    (skipping runs currently active in a worker thread or quarantined), and
            //    periodically prune old finished run log folders and retry unsynced S3 images.
            recover_pending_manifests(&host.data_dir, client, network, pool, &active_jobs);
            if last_log_prune.elapsed() >= RUN_LOG_PRUNE_INTERVAL {
                run::prune_run_logs(&host.data_dir, cfg.run_log_retention_days, cfg.run_log_max_mib, |id| active_jobs.contains_run_id(id));
                last_log_prune = Instant::now();
            }
            #[cfg(feature = "s3")]
            if let Some(ref s3) = s3_client
                && last_unsynced_retry.elapsed() >= UNSYNCED_RETRY_INTERVAL
            {
                last_unsynced_retry = Instant::now();
                spawn_unsynced_retry(scope, s3, &host.data_dir, &active_jobs, &pinned_images, &retry_in_flight);
            }

            // 3. Only poll GitHub when at least one slot is free, not rate-limited, and not in S3 outage backoff.
            let mut wait_for = poll_interval;
            #[cfg(feature = "s3")]
            let s3_backoff_rem = s3_backoff_until.and_then(|until| until.checked_duration_since(Instant::now()));
            #[cfg(not(feature = "s3"))]
            let s3_backoff_rem: Option<Duration> = None;

            if let Some(backoff) = client.rate_limit_wait() {
                log::err(format_args!("rask-host: GitHub rate limit active; backing off for {} s", backoff.as_secs()));
                wait_for = wait_for.max(backoff);
            } else if let Some(backoff) = s3_backoff_rem {
                wait_for = wait_for.min(backoff.max(Duration::from_secs(1)));
            } else if active_jobs.has_free_slot() {
                let skip_job = deferred_job.take();
                let mut queued = Vec::new();
                let mut poll_incomplete = false;
                for repo in &cfg.repos {
                    if client.rate_limit_wait().is_some() {
                        poll_incomplete = true;
                        break;
                    }
                    match client.list_queued_jobs(repo) {
                        Ok(mut jobs) => queued.append(&mut jobs),
                        Err(error) => {
                            poll_incomplete = true;
                            log::err(format_args!("{error}"));
                        }
                    }
                }
                queued.retain(|job| Some(job.job_id) != skip_job);
                order_jobs(&mut queued);
                let fork_pause = detect_queued_fork_self_hosted(&queued, cfg.scope);
                let org_scan_incomplete = poll_incomplete && matches!(cfg.scope, RunnerScope::Org);
                if org_scan_incomplete {
                    log::err(format_args!(
                        "rask-host: skipping JIT runner registration on this poll because one or more watched repositories could not be polled under scope=\"org\""
                    ));
                }

                let services = LoopServices {
                    cfg,
                    host,
                    network,
                    #[cfg(feature = "s3")]
                    has_s3: s3_client.is_some(),
                };
                let mut jobs = queued.iter();
                while client.rate_limit_wait().is_none() {
                    let Some(job) = active_jobs.claim_next(&mut jobs) else {
                        break;
                    };
                    if !job.is_fork
                        && !matches!(labels::parse_job_labels(&job.labels), LabelParse::NotRask)
                        && (org_scan_incomplete || fork_pause.blocker_for(&job.repo).is_some())
                    {
                        if let Some((blocker_repo, blocker_job_id)) = fork_pause.blocker_for(&job.repo)
                            && held_jobs.record_first(blocker_job_id)
                        {
                            log::err(format_args!(
                                "rask-host: SECURITY WARNING: pausing JIT runner registration while queued fork job {blocker_job_id} in '{blocker_repo}' requests Rask/self-hosted labels (GitHub subset label matching could route that fork job onto a newly booted Rask VM). To fix: cancel fork job {blocker_job_id} and require maintainer approval for fork PR workflows in GitHub repo/org settings."
                            ));
                        }
                        if !active_jobs.release_preparing(job.job_id) {
                            log::err(format_args!(
                                "ERROR: active-job entry for GitHub job {} in '{}' changed while pausing JIT registration. To fix: restart rask-host.",
                                job.job_id, job.repo
                            ));
                            return HostExit::HostFailed;
                        }
                        continue;
                    }
                    match prepare_job(&services, client, pool, &active_jobs, &mut rejected, &mut held_jobs, job) {
                        Ok(task) => {
                            let (cleanup_record, start_from_target, save_as_target, thread_name) = match &task {
                                WorkerTask::Local(prepared) => (
                                    WorkerCleanupRecord {
                                        job_id: prepared.job_id,
                                        repo: prepared.repo.clone(),
                                        run_folder: prepared.run_folder.clone(),
                                        resources: prepared.resources.clone(),
                                        network_setup_done: true,
                                    },
                                    ImageName::new(&prepared.image_from).ok().map(|n| (prepared.os, n)),
                                    prepared.save_as.clone().map(|name| (prepared.os, name)),
                                    format!("rask-{}", prepared.resources.short_id),
                                ),
                                #[cfg(feature = "s3")]
                                WorkerTask::S3Worker(deferred) => (
                                    WorkerCleanupRecord {
                                        job_id: deferred.job.job_id,
                                        repo: deferred.job.repo.clone(),
                                        run_folder: deferred.run_folder.clone(),
                                        resources: deferred.resources.clone(),
                                        network_setup_done: false,
                                    },
                                    match &deferred.start_from {
                                        StartFrom::Base => None,
                                        StartFrom::Image(name) => Some((deferred.os, name.clone())),
                                    },
                                    deferred.save_as.clone().map(|name| (deferred.os, name)),
                                    format!("rask-{}", deferred.resources.short_id),
                                ),
                            };
                            #[cfg(not(feature = "s3"))]
                            let _ = &start_from_target;
                            #[cfg(feature = "s3")]
                            pin_job_images(
                                &pinned_images,
                                cleanup_record.job_id,
                                &cleanup_record.resources.run_id,
                                start_from_target.as_ref(),
                                save_as_target.as_ref(),
                            );

                            let mut worker_client = client.clone();
                            let worker_tx = tx.clone();
                            let vm_size = VmSize {
                                vcpus: cfg.vm_vcpus,
                                memory_mib: cfg.vm_memory_mib,
                            };
                            #[cfg(feature = "s3")]
                            let worker_s3 = s3_client.clone();
                            #[cfg(feature = "s3")]
                            let worker_pins = Arc::clone(&pinned_images);
                            #[cfg(feature = "s3")]
                            let worker_pull_bytes = Arc::clone(&in_flight_pull_bytes);
                            match thread::Builder::new().name(thread_name).spawn_scoped(scope, move || {
                                let finished = match task {
                                    WorkerTask::Local(prepared) => execute_prepared_job(*prepared, host, vm_size, &mut worker_client, network),
                                    #[cfg(feature = "s3")]
                                    WorkerTask::S3Worker(deferred) => {
                                        if let Some(s3) = worker_s3 {
                                            let env = S3WorkerEnv {
                                                cfg,
                                                config_path,
                                                host,
                                                vm_size,
                                                network,
                                                s3: &s3,
                                                pinned: &worker_pins,
                                                in_flight_pull_bytes: &worker_pull_bytes,
                                            };
                                            execute_deferred_s3_job(*deferred, &env, &mut worker_client)
                                        } else {
                                            WorkerFinished {
                                                job_id: deferred.job.job_id,
                                                repo: deferred.job.repo,
                                                run_folder: deferred.run_folder,
                                                resources: deferred.resources,
                                                teardown: TeardownReport {
                                                    processes_clear: true,
                                                    errors: Vec::new(),
                                                },
                                                local_cleanup: Ok(()),
                                                failed_in_rask: true,
                                                post_reject: None,
                                                transient_s3_skip: false,
                                            }
                                        }
                                    }
                                };
                                if let Err(error) = worker_tx.send(finished) {
                                    log::err(format_args!("rask-host: warning: cannot report finished worker: {error}"));
                                }
                            }) {
                                Ok(_handle) => {
                                    #[cfg(any(feature = "s3", test))]
                                    let marked = active_jobs.mark_running(cleanup_record.job_id, cleanup_record.resources.run_id, start_from_target, save_as_target);
                                    #[cfg(not(any(feature = "s3", test)))]
                                    let marked = active_jobs.mark_running(cleanup_record.job_id, cleanup_record.resources.run_id, save_as_target);
                                    if !marked {
                                        #[cfg(feature = "s3")]
                                        unpin_job_images(&pinned_images, cleanup_record.job_id);
                                        log::err(format_args!(
                                            "ERROR: active-job table rejected running transition for GitHub job {} in '{}'. To fix: restart rask-host.",
                                            cleanup_record.job_id, cleanup_record.repo
                                        ));
                                        return HostExit::HostFailed;
                                    }
                                }
                                Err(error) => {
                                    #[cfg(feature = "s3")]
                                    unpin_job_images(&pinned_images, cleanup_record.job_id);
                                    log::err(format_args!(
                                        "ERROR: cannot spawn worker thread for GitHub job {} (run {}): {error}. To fix: check host thread limits (TasksMax / ulimit -u / pids.max) and free memory; tearing down allocated resources.",
                                        cleanup_record.job_id, cleanup_record.resources.run_id
                                    ));
                                    let (report, local_cleanup) = if cleanup_record.network_setup_done {
                                        let report = network.teardown_job(&cleanup_record.resources);
                                        let local_cleanup = if report.processes_clear {
                                            run::cleanup_run_artifacts(&host.data_dir, &cleanup_record.run_folder, &cleanup_record.resources.run_id)
                                        } else {
                                            Ok(())
                                        };
                                        (report, local_cleanup)
                                    } else {
                                        (
                                            TeardownReport {
                                                processes_clear: true,
                                                errors: Vec::new(),
                                            },
                                            Ok(()),
                                        )
                                    };
                                    let run_id_for_log = cleanup_record.resources.run_id.clone();
                                    if !finish_spawn_failure_with(cleanup_record, report, local_cleanup, pool, &mut active_jobs, &mut deferred_job, |runner| {
                                        delete_runner_via_client(client, runner, &run_id_for_log)
                                    }) {
                                        return HostExit::HostFailed;
                                    }
                                }
                            }
                        }
                        Err(stop) => {
                            if !active_jobs.release_preparing(job.job_id) {
                                log::err(format_args!(
                                    "ERROR: active-job entry for GitHub job {} in '{}' changed during setup. To fix: restart rask-host.",
                                    job.job_id, job.repo
                                ));
                                return HostExit::HostFailed;
                            }
                            match stop {
                                PrepareStop::Failed => {
                                    deferred_job = Some(job.job_id);
                                }
                                PrepareStop::Skipped => {}
                            }
                        }
                    }
                }
                if let Some(backoff) = client.rate_limit_wait() {
                    wait_for = wait_for.max(backoff);
                }
            }

            // 4. Wait until either a worker finishes (instant refill) or wait_for elapses.
            match rx.recv_timeout(wait_for) {
                Ok(done) => {
                    #[cfg(feature = "s3")]
                    {
                        unpin_job_images(&pinned_images, done.job_id);
                        if done.transient_s3_skip {
                            s3_backoff_until = Instant::now().checked_add(S3_TRANSIENT_BACKOFF);
                        }
                    }
                    if !complete_worker(done, client, pool, &mut active_jobs, &mut deferred_job, &mut rejected) {
                        return HostExit::HostFailed;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return HostExit::HostFailed,
            }
        }
    })
}

fn complete_worker(
    done: WorkerFinished,
    client: &mut GithubClient,
    pool: &mut ResourcePool,
    active_jobs: &mut ActiveJobs,
    deferred_job: &mut Option<u64>,
    rejected: &mut RejectedRuns,
) -> bool {
    #[cfg(feature = "s3")]
    let post_reject = done.post_reject.as_ref().map(|r| (r.repo.clone(), r.run_id, r.job_id, r.head_sha.clone(), r.reason.clone()));
    let run_id = done.resources.run_id.clone();
    let ok = complete_worker_with(done, pool, active_jobs, deferred_job, |runner| {
        delete_runner_via_client(client, runner, &run_id)
    });
    if !ok {
        return false;
    }
    #[cfg(feature = "s3")]
    if let Some((repo, gh_run_id, job_id, head_sha, reason)) = post_reject
        && !rejected.contains(gh_run_id)
    {
        log::info(format_args!("rask-host: rejecting GitHub job {job_id} (run {gh_run_id} in '{repo}'): {reason}"));
        rejected.record(gh_run_id);
        if let Err(error) = client.reject_job(&repo, gh_run_id, &head_sha, &reason) {
            log::err(format_args!("{error}"));
        }
    }
    #[cfg(not(feature = "s3"))]
    let _ = rejected;
    true
}

fn complete_worker_with(done: WorkerFinished, pool: &mut ResourcePool, active_jobs: &mut ActiveJobs, deferred_job: &mut Option<u64>, delete_runner: impl FnMut(&GithubRunnerRef) -> bool) -> bool {
    // Validate BOTH `job_id` and `run_id` before running teardown or updating loop state so a
    // stale or mismatched completion can never touch an active run's resources or manifest.
    if !active_jobs.complete(done.job_id, &done.resources.run_id) {
        log::err(format_args!(
            "ERROR: unexpected or stale completion for GitHub job {} (run {}) in '{}'. To fix: restart rask-host before running another job.",
            done.job_id, done.resources.run_id, done.repo
        ));
        return false;
    }
    finish_worker_teardown_with(&done.run_folder, &done.resources, done.teardown, done.local_cleanup, pool, delete_runner);
    if done.failed_in_rask {
        *deferred_job = Some(done.job_id);
    }
    true
}

fn finish_spawn_failure_with(
    record: WorkerCleanupRecord,
    report: TeardownReport,
    local_cleanup: Result<(), String>,
    pool: &mut ResourcePool,
    active_jobs: &mut ActiveJobs,
    deferred_job: &mut Option<u64>,
    delete_runner: impl FnMut(&GithubRunnerRef) -> bool,
) -> bool {
    finish_worker_teardown_with(&record.run_folder, &record.resources, report, local_cleanup, pool, delete_runner);
    *deferred_job = Some(record.job_id);
    if !active_jobs.release_preparing(record.job_id) {
        log::err(format_args!(
            "ERROR: active-job entry for GitHub job {} in '{}' changed after worker spawn failure. To fix: restart rask-host before running another job.",
            record.job_id, record.repo
        ));
        return false;
    }
    true
}

fn execute_prepared_job(prepared: PreparedJob, host: &HostSetup, vm_size: VmSize, client: &mut GithubClient, network: &NetworkManager) -> WorkerFinished {
    execute_prepared_job_with(prepared, host, vm_size, client, network, |_| {})
}

fn execute_prepared_job_with(
    mut prepared: PreparedJob,
    host: &HostSetup,
    vm_size: VmSize,
    client: &mut GithubClient,
    network: &NetworkManager,
    on_saved: impl FnOnce(&run::Saved),
) -> WorkerFinished {
    let outcome = run::run_github_job(&mut prepared, host, vm_size, client);
    let failed_in_rask = match outcome.run {
        Ok(done) => {
            match done.result {
                JobResult::Passed => {
                    log::info(format_args!("rask-host: GitHub job {} VM ended cleanly; logs in {}", prepared.job_id, done.run_folder.display()));
                    if let Some(saved) = &done.saved {
                        log::info(format_args!("rask-host: saved image {} version {}", saved.name, saved.version));
                        on_saved(saved);
                    }
                }
                JobResult::Failed(status) => {
                    log::info(format_args!(
                        "rask-host: GitHub job {} exited with status {status}; nothing saved; logs in {}",
                        prepared.job_id,
                        done.run_folder.display()
                    ));
                }
            }
            false
        }
        Err(run::RunError::JobGone { job_id, .. }) => {
            log::info(format_args!("rask-host: GitHub job {job_id} was cancelled or taken elsewhere; slot freed"));
            false
        }
        Err(error) => {
            log::err(format_args!("rask-host: GitHub job {} failed in Rask: {error}", prepared.job_id));
            true
        }
    };

    let teardown = network.teardown_job(&prepared.resources);
    WorkerFinished {
        job_id: prepared.job_id,
        repo: prepared.repo,
        run_folder: prepared.run_folder,
        resources: prepared.resources,
        teardown,
        local_cleanup: outcome.local_cleanup,
        failed_in_rask,
        #[cfg(feature = "s3")]
        post_reject: None,
        #[cfg(feature = "s3")]
        transient_s3_skip: false,
    }
}

/// Computes `deadline_unix_secs = now_secs + effective_timeout + WATCHER_GRACE_SECS`.
fn compute_deadline_unix_secs(now_secs: u64, timeout_minutes: Option<u32>) -> u64 {
    let timeout_secs = u64::from(run::effective_timeout_minutes(timeout_minutes)).saturating_mul(60);
    now_secs.saturating_add(timeout_secs).saturating_add(WATCHER_GRACE_SECS)
}

#[cfg(feature = "s3")]
struct S3WorkerEnv<'a> {
    cfg: &'a HostConfig,
    config_path: &'a Path,
    host: &'a HostSetup,
    vm_size: VmSize,
    network: &'a NetworkManager,
    s3: &'a S3Client,
    pinned: &'a PinnedImagesMap,
    in_flight_pull_bytes: &'a AtomicU64,
}

#[cfg(feature = "s3")]
fn pin_job_images(
    pinned: &PinnedImagesMap,
    job_id: u64,
    run_id: &str,
    start_from: Option<&(GuestOs, ImageName)>,
    save_as: Option<&(GuestOs, ImageName)>,
) {
    let mut list = Vec::new();
    if let Some(s) = start_from {
        list.push(s.clone());
    }
    if let Some(s) = save_as {
        list.push(s.clone());
    }
    crate::util::lock_unpoison(pinned).jobs.insert(job_id, (run_id.to_owned(), list));
}

#[cfg(feature = "s3")]
fn unpin_job_images(pinned: &PinnedImagesMap, job_id: u64) {
    crate::util::lock_unpoison(pinned).jobs.remove(&job_id);
}

#[cfg(feature = "s3")]
fn set_retry_pins(pinned: &PinnedImagesMap, items: Vec<(GuestOs, ImageName)>) {
    crate::util::lock_unpoison(pinned).retry = items;
}

#[cfg(feature = "s3")]
fn clear_retry_pins(pinned: &PinnedImagesMap) {
    crate::util::lock_unpoison(pinned).retry.clear();
}

#[cfg(feature = "s3")]
struct RetryPinGuard {
    pinned: PinnedImagesMap,
    in_flight: Arc<AtomicBool>,
}

#[cfg(feature = "s3")]
impl Drop for RetryPinGuard {
    fn drop(&mut self) {
        clear_retry_pins(&self.pinned);
        self.in_flight.store(false, Ordering::Release);
    }
}

#[cfg(feature = "s3")]
fn is_image_pinned(pinned: &PinnedImagesMap, os: GuestOs, name: &ImageName) -> bool {
    let g = crate::util::lock_unpoison(pinned);
    if g.retry.iter().any(|(o, n)| *o == os && n == name) {
        return true;
    }
    g.jobs.values().any(|(_, items)| items.iter().any(|(o, n)| *o == os && n == name))
}

#[cfg(feature = "s3")]
fn is_run_id_pinned(pinned: &PinnedImagesMap, run_id: &str) -> bool {
    crate::util::lock_unpoison(pinned).jobs.values().any(|(id, _)| id == run_id)
}

/// Outcome of resolving `rask-from=<name>` inside an S3-backed worker thread before `create_jit_config`.
#[cfg(feature = "s3")]
enum S3StartImageOutcome {
    Ready(images::OpenedVersion),
    Reject(String),
    TransientSkip,
}

/// Checks and reclaims free disk space before an S3 pull allocates new local blocks.
///
/// Accounts for `min_free_mib` plus all concurrent in-flight pull reservations (`in_flight_pull_bytes`,
/// which already includes `needed_bytes` once `PullByteReservation::reserve` has run). If space is
/// tight, prunes old run logs and runs LRU eviction targeting the exact required MiB, then re-checks.
/// Distinguishes permanent solo shortage (`InsufficientSpace` -> workflow reject) from temporary
/// concurrent-pull contention (`ConcurrentSpaceContention` -> retryable transient skip).
#[cfg(feature = "s3")]
fn admit_pull_space_with<FAvail, FEvict>(
    data_dir: &Path,
    min_free_mib: u64,
    needed_bytes: u64,
    in_flight_pull_bytes: &AtomicU64,
    mut read_available_mib: FAvail,
    mut reclaim_to_mib: FEvict,
) -> Result<(), SyncError>
where
    FAvail: FnMut() -> io::Result<u64>,
    FEvict: FnMut(u64),
{
    let solo_mib = needed_bytes.div_ceil(1024 * 1024);
    let solo_required_mib = min_free_mib.saturating_add(solo_mib);
    let reserved_bytes = in_flight_pull_bytes.load(Ordering::Acquire).max(needed_bytes);
    let reserved_mib = reserved_bytes.div_ceil(1024 * 1024);
    let required_mib = min_free_mib.saturating_add(reserved_mib);

    let avail = read_available_mib().map_err(|error| SyncError::Io {
        action: "check free disk space on",
        path: data_dir.to_owned(),
        error,
    })?;
    if avail >= required_mib {
        return Ok(());
    }

    reclaim_to_mib(required_mib);

    let after = read_available_mib().map_err(|error| SyncError::Io {
        action: "check free disk space on",
        path: data_dir.to_owned(),
        error,
    })?;
    if after >= required_mib {
        return Ok(());
    }
    if reserved_bytes > needed_bytes && after >= solo_required_mib {
        return Err(SyncError::ConcurrentSpaceContention {
            path: data_dir.to_owned(),
            available_mib: after,
            needed_mib: solo_mib,
            required_free_mib: required_mib,
        });
    }
    Err(SyncError::InsufficientSpace {
        path: data_dir.to_owned(),
        available_mib: after,
        needed_mib: solo_mib,
        required_free_mib: solo_required_mib,
    })
}

/// Resolves `rask-from=<name>` against S3 (auto-pulling latest remote manifest into local btrfs)
/// with pre-pull write-budget admission and concurrent in-flight byte reservation:
/// - Confirmed S3 404 with no local `synced: false` save -> `Reject` (cancels workflow + Check Run).
/// - Confirmed S3 404 WITH a local `synced: false` save (from an earlier push outage) -> boots local.
/// - Persistent insufficient local disk space after LRU eviction -> `Reject`.
/// - Transient S3 5xx/timeout/network error -> fails closed as `TransientSkip` (no workflow cancel).
#[cfg(feature = "s3")]
fn resolve_s3_start_image_with(
    s3: &S3Client,
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    keep_versions: u32,
    ensure_space: impl FnMut(u64) -> Result<(), SyncError>,
    in_flight_pull_bytes: Option<&AtomicU64>,
) -> S3StartImageOutcome {
    match s3_sync::pull_image_with_admission(s3, data_dir, os, name, Some(keep_versions), ensure_space, in_flight_pull_bytes) {
        Ok(PullOutcome::AlreadyUpToDate { version_id, local_version }) => {
            log::info(format_args!(
                "rask-host: s3 image {os}/{} is up to date (local v{local_version}, remote {version_id})",
                name.as_str()
            ));
        }
        Ok(PullOutcome::LocalUnsyncedNewer {
            local_version_id,
            local_version,
            remote_version_id,
        }) => {
            log::info(format_args!(
                "rask-host: using newer local unsynced version v{local_version} ({local_version_id}) of {os}/{} instead of older remote {remote_version_id}",
                name.as_str()
            ));
        }
        Ok(PullOutcome::Pulled(rep)) => {
            log::info(format_args!(
                "rask-host: pulled s3 image {os}/{} (remote {} -> local v{}, {} downloaded, {} reused, {} holes, {})",
                name.as_str(),
                rep.version_id,
                rep.local_version.unwrap_or(0),
                rep.chunks_downloaded,
                rep.chunks_reused,
                rep.holes_punched,
                images::format_bytes(rep.bytes_downloaded)
            ));
        }
        Err(SyncError::RemoteImageNotFound { .. }) => {
            // Check if a local unsynced version exists from an earlier S3 push outage.
            if let Ok(Some(opened)) = images::open_latest(data_dir, os, name) {
                let folder = images::image_folder(data_dir, os, name);
                if let Ok(Some(state)) = images::read_state(&images::state_path(&folder, opened.number))
                    && !state.synced
                {
                    log::info(format_args!(
                        "rask-host: using local unsynced version v{} of {os}/{} while remote manifest is not yet uploaded",
                        opened.number,
                        name.as_str()
                    ));
                    return S3StartImageOutcome::Ready(opened);
                }
            }
            return S3StartImageOutcome::Reject(format!(
                "The {os} image '{}' does not exist in local storage or S3. Run a prime workflow with 'rask-os={os}', 'rask-from=base', and 'rask-save={}' first.",
                name.as_str(),
                name.as_str()
            ));
        }
        Err(error @ SyncError::InsufficientSpace { .. }) => {
            return S3StartImageOutcome::Reject(error.to_string());
        }
        Err(error) => {
            log::err(format_args!(
                "rask-host: transient S3 error checking/pulling {os}/{} (skipping poll, not canceling workflow): {error}",
                name.as_str()
            ));
            return S3StartImageOutcome::TransientSkip;
        }
    }

    match images::open_latest(data_dir, os, name) {
        Ok(Some(opened)) => S3StartImageOutcome::Ready(opened),
        Ok(None) => {
            log::err(format_args!(
                "rask-host: {os}/{} vanished locally immediately after S3 pull; skipping poll",
                name.as_str()
            ));
            S3StartImageOutcome::TransientSkip
        }
        Err(error) => {
            log::err(format_args!("{error}"));
            S3StartImageOutcome::TransientSkip
        }
    }
}

/// Discards a losing local image version when S3 rejects a push due to branch ownership conflict
/// (S3 is authoritative across hosts; leaving a rejected disk locally would poison reads/saves).
#[cfg(feature = "s3")]
fn discard_conflicting_local_version(data_dir: &Path, os: GuestOs, name: &ImageName, version: u64, context: &str, error: &SyncError) {
    match images::delete(data_dir, os, name, Some(version)) {
        Ok(_) => {
            log::err(format_args!(
                "rask-host: {context} rejected by branch ownership conflict for {os}/{} v{version}: {error}. S3 was not modified; discarded conflicting local version v{version}.",
                name.as_str()
            ));
        }
        Err(del_err) => {
            log::err(format_args!(
                "rask-host: {context} rejected by branch ownership conflict for {os}/{} v{version}: {error}, and failed to discard local copy ({del_err}). To fix: run `rask-host images delete {os}/{} --data-dir {}`.",
                name.as_str(),
                name.as_str(),
                data_dir.display()
            ));
        }
    }
}

/// Pushes a newly saved local image version to S3 synchronously before freeing the worker slot.
///
/// `images::save_with_options` already wrote `N.state.json` (`synced: false`) under `.lock` before
/// `N.<ext>` became visible; this function still ensures the sidecar exists when invoked
/// standalone (for example in unit tests) before starting the S3 push.
#[cfg(feature = "s3")]
fn run_s3_post_save_sync(
    s3: &S3Client,
    data_dir: &Path,
    os: GuestOs,
    name: &ImageName,
    saved: &run::Saved,
    allow_claim_unowned: bool,
    config_path: &Path,
) {
    let folder = images::image_folder(data_dir, os, name);
    let sidecar = images::state_path(&folder, saved.version);
    let already_unsynced = match images::read_state(&sidecar) {
        Ok(Some(state)) => !state.synced && !state.version_id.is_empty(),
        Ok(None) | Err(_) => false,
    };
    if !already_unsynced
        && let Err(mark_err) = s3_sync::mark_local_unsynced(data_dir, os, name, saved.version)
    {
        log::err(format_args!(
            "rask-host: warning: cannot write pre-push synced=false sidecar for {os}/{} v{}: {mark_err}",
            name.as_str(),
            saved.version
        ));
    }

    let parent_hint = match (&saved.parent_state, &saved.parent_chunks) {
        (Some(state), Some(chunks)) => Some(ParentDiffHint {
            parent_disk: saved.parent_disk.clone(),
            parent_state: state.clone(),
            parent_chunks: chunks.clone(),
        }),
        _ => None,
    };
    match s3_sync::push_image_with_options(s3, data_dir, os, name, Some(saved.version), parent_hint.as_ref(), false, allow_claim_unowned) {
        Ok(rep) => {
            log::info(format_args!(
                "rask-host: synced {os}/{} v{} to S3 (remote {}, {} uploaded, {} deduplicated, {})",
                name.as_str(),
                saved.version,
                rep.version_id,
                rep.chunks_uploaded,
                rep.chunks_skipped,
                images::format_bytes(rep.bytes_uploaded)
            ));
        }
        Err(error @ SyncError::RemoteOwnerConflict { .. }) => {
            discard_conflicting_local_version(data_dir, os, name, saved.version, "S3 push", &error);
        }
        Err(error) => {
            log::err(format_args!(
                "rask-host: S3 push failed for {os}/{} v{}: {error}. Keeping local version marked synced=false (protected from LRU; will auto-retry). Manual push command: rask-host images push {os}/{} --config {}",
                name.as_str(),
                saved.version,
                name.as_str(),
                config_path.display()
            ));
            if let Err(mark_err) = s3_sync::mark_local_unsynced(data_dir, os, name, saved.version) {
                log::err(format_args!(
                    "rask-host: warning: cannot write synced=false sidecar for {os}/{} v{}: {mark_err}",
                    name.as_str(),
                    saved.version
                ));
            }
        }
    }
}

#[cfg(feature = "s3")]
fn execute_deferred_s3_job(mut deferred: DeferredS3Job, env: &S3WorkerEnv<'_>, client: &mut GithubClient) -> WorkerFinished {
    let finish_early = |resources: RunResources,
                        run_folder: PathBuf,
                        network_setup_done: bool,
                        run_folder_created: bool,
                        failed_in_rask: bool,
                        post_reject: Option<WorkerReject>,
                        transient_s3_skip: bool|
     -> WorkerFinished {
        let teardown = if network_setup_done {
            env.network.teardown_job(&resources)
        } else {
            TeardownReport {
                processes_clear: true,
                errors: Vec::new(),
            }
        };
        let local_cleanup = if run_folder_created && teardown.processes_clear {
            run::cleanup_run_artifacts(&env.host.data_dir, &run_folder, &resources.run_id)
        } else {
            Ok(())
        };
        WorkerFinished {
            job_id: deferred.job.job_id,
            repo: deferred.job.repo.clone(),
            run_folder,
            resources,
            teardown,
            local_cleanup,
            failed_in_rask,
            post_reject,
            transient_s3_skip,
        }
    };

    let reclaim_to_mib = |target_mib: u64| {
        run::prune_run_logs(&env.host.data_dir, env.cfg.run_log_retention_days, env.cfg.run_log_max_mib, |id| {
            is_run_id_pinned(env.pinned, id)
        });
        let _evicted = images::evict_lru_synced_images(
            &env.host.data_dir,
            target_mib,
            |os, name| is_image_pinned(env.pinned, os, name),
            || run::available_mib(&env.host.data_dir),
        );
    };

    // 0. If this job intends to save an image, check remote S3 ownership BEFORE pulling anything,
    //    creating run directories, setting up netns/nft, or registering a JIT runner. Fails closed
    //    on transient S3 errors and reconciles stale synced local cache against authoritative S3.
    if let (Some(save_name), Some(caller)) = (deferred.save_as.as_ref(), deferred.save_owner.as_ref()) {
        let check_owner = |ownership: &images::LocalImageOwnership| -> Option<WorkerReject> {
            labels::check_save_allowed(
                &deferred.job.event,
                caller,
                deferred.job.is_fork,
                &deferred.default_branch,
                deferred.os,
                save_name.as_str(),
                ownership,
            )
            .err()
            .map(|denied| WorkerReject {
                repo: deferred.job.repo.clone(),
                run_id: deferred.job.run_id,
                job_id: deferred.job.job_id,
                head_sha: deferred.job.head_sha.clone(),
                reason: denied.to_string(),
            })
        };
        let remote_ownership = match s3_sync::inspect_remote_image_owner(env.s3, deferred.os, save_name) {
            Ok(ownership) => ownership,
            Err(error) => {
                log::err(format_args!(
                    "rask-host: transient S3 error checking owner of {}/{} before save (skipping poll, not canceling workflow): {error}",
                    deferred.os,
                    save_name.as_str()
                ));
                return finish_early(deferred.resources, deferred.run_folder, false, false, true, None, true);
            }
        };
        if let Some(rej) = check_owner(&remote_ownership) {
            return finish_early(deferred.resources, deferred.run_folder, false, false, false, Some(rej), false);
        }
        match images::reconcile_synced_local_owner(&env.host.data_dir, deferred.os, save_name, &remote_ownership) {
            Ok(true) => {}
            Ok(false) => match images::local_owner(&env.host.data_dir, deferred.os, save_name) {
                Ok(local_ownership) => {
                    if let Some(rej) = check_owner(&local_ownership) {
                        return finish_early(deferred.resources, deferred.run_folder, false, false, false, Some(rej), false);
                    }
                }
                Err(error) => {
                    log::err(format_args!("{error}"));
                    return finish_early(deferred.resources, deferred.run_folder, false, false, true, None, true);
                }
            },
            Err(error) => {
                log::err(format_args!("{error}"));
                return finish_early(deferred.resources, deferred.run_folder, false, false, true, None, true);
            }
        }
    }

    // 1. Resolve Disk 1 inside the worker thread BEFORE creating `runs/<run_id>/` or calling
    //    `network.setup_job` so S3 outages or missing images never churn netns/nft or leak empty
    //    run directories. Pre-pull admission checks `min_free_mib + in_flight_pull_bytes`.
    let (state_source, image_from, start_label) = match &deferred.start_from {
        StartFrom::Base => match deferred.pre_resolved_base.take() {
            Some((base_name, base_disk)) => (StateDiskSource::Base(base_disk), String::from("base"), format!("base {base_name}")),
            None => return finish_early(deferred.resources, deferred.run_folder, false, false, true, None, false),
        },
        StartFrom::Image(name) => match resolve_s3_start_image_with(
            env.s3,
            &env.host.data_dir,
            deferred.os,
            name,
            env.cfg.image_versions_keep,
            |needed_bytes| {
                admit_pull_space_with(
                    &env.host.data_dir,
                    env.cfg.min_free_mib,
                    needed_bytes,
                    env.in_flight_pull_bytes,
                    || run::available_mib(&env.host.data_dir),
                    &reclaim_to_mib,
                )
            },
            Some(env.in_flight_pull_bytes),
        ) {
            S3StartImageOutcome::Ready(opened) => (StateDiskSource::Image(opened), name.as_str().to_owned(), format!("image {}", name.as_str())),
            S3StartImageOutcome::Reject(reason) => {
                let rej = WorkerReject {
                    repo: deferred.job.repo.clone(),
                    run_id: deferred.job.run_id,
                    job_id: deferred.job.job_id,
                    head_sha: deferred.job.head_sha.clone(),
                    reason,
                };
                return finish_early(deferred.resources, deferred.run_folder, false, false, false, Some(rej), false);
            }
            S3StartImageOutcome::TransientSkip => {
                return finish_early(deferred.resources, deferred.run_folder, false, false, true, None, true);
            }
        },
    };

    // 2. Verify free space after pull (prune logs + LRU evict once if low).
    match check_free_space_with(
        &env.host.data_dir,
        env.cfg.min_free_mib,
        || run::available_mib(&env.host.data_dir),
        || reclaim_to_mib(env.cfg.min_free_mib),
    ) {
        FreeSpaceCheck::Ok => {}
        FreeSpaceCheck::LowSpace(reason) => {
            let rej = WorkerReject {
                repo: deferred.job.repo.clone(),
                run_id: deferred.job.run_id,
                job_id: deferred.job.job_id,
                head_sha: deferred.job.head_sha.clone(),
                reason,
            };
            return finish_early(deferred.resources, deferred.run_folder, false, false, false, Some(rej), false);
        }
        FreeSpaceCheck::StatError(error) => {
            log::err(format_args!(
                "ERROR: cannot check free disk space on {}: {error}. To fix: check mount health and permissions.",
                env.host.data_dir.display()
            ));
            return finish_early(deferred.resources, deferred.run_folder, false, false, true, None, false);
        }
    }

    // 3. Pull and free-space checks succeeded: refresh the watchdog deadline NOW so cold pulls
    //    never eat into the VM's `rask-timeout` budget, then create `runs/<run_id>/`, write
    //    `resources.json`, and set up the isolated network namespace.
    let now_secs = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(since) => since.as_secs(),
        Err(error) => {
            log::err(format_args!("ERROR: system clock is before 1970: {error}"));
            return finish_early(deferred.resources, deferred.run_folder, false, false, true, None, false);
        }
    };
    deferred.resources.deadline_unix_secs = compute_deadline_unix_secs(now_secs, deferred.timeout_minutes);
    if let Err(error) = run::create_run_folder_for_id(&env.host.data_dir, &deferred.resources.run_id) {
        log::err(format_args!("{error}"));
        return finish_early(deferred.resources, deferred.run_folder, false, false, true, None, false);
    }
    if let Err(error) = resources::write_manifest(&deferred.run_folder, &deferred.resources) {
        log::err(format_args!("{error}"));
        return finish_early(deferred.resources, deferred.run_folder, false, true, true, None, false);
    }
    if let Err(error) = env.network.setup_job(&deferred.resources, &env.cfg.egress_allow) {
        log::err(format_args!("{error}"));
        return finish_early(deferred.resources, deferred.run_folder, true, true, true, None, false);
    }

    // 4. Register single-use GitHub JIT runner AFTER S3 pull and network setup succeeded.
    let runner_name = format!("rask-{}", deferred.resources.run_id);
    let jit = match client.create_jit_config(&deferred.job.repo, &runner_name, &deferred.job.labels) {
        Ok(jit) => jit,
        Err(error) => {
            log::err(format_args!("{error}"));
            return finish_early(deferred.resources, deferred.run_folder, true, true, true, None, false);
        }
    };
    deferred.resources.github_runner = Some(GithubRunnerRef {
        scope: env.cfg.scope,
        org: env.cfg.org.clone(),
        repo: deferred.job.repo.clone(),
        runner_id: jit.runner_id,
    });
    if let Ok(since) = SystemTime::now().duration_since(UNIX_EPOCH) {
        deferred.resources.deadline_unix_secs = compute_deadline_unix_secs(since.as_secs(), deferred.timeout_minutes);
    }
    if let Err(error) = resources::write_manifest(&deferred.run_folder, &deferred.resources) {
        log::err(format_args!("{error}"));
        return finish_early(deferred.resources, deferred.run_folder, true, true, true, None, false);
    }

    log::info(format_args!(
        "rask-host: starting GitHub job {} ('{}' in repo '{}', os {}, runner id {}, netns {}, uid {}, from {start_label})",
        deferred.job.job_id,
        deferred.job.job_name,
        deferred.job.repo,
        deferred.os,
        jit.runner_id,
        deferred.resources.netns,
        deferred.resources.uid
    ));

    let save_as_clone = deferred.save_as.clone();
    let allow_claim_unowned_save = deferred
        .save_owner
        .as_ref()
        .is_some_and(|owner| !deferred.default_branch.is_empty() && owner.branch == deferred.default_branch);
    let os = deferred.os;
    let prepared = PreparedJob {
        os,
        run_folder: deferred.run_folder,
        resources: deferred.resources,
        state_source: Some(state_source),
        image_from,
        save_as: deferred.save_as,
        save_owner: deferred.save_owner,
        allow_claim_unowned_save,
        // Defer local pruning until after `run_s3_post_save_sync` so `(N-1)` stays available for
        // fast `FIEMAP` delta diffing even when `image_versions_keep == 1`.
        image_versions_keep: None,
        // Write `N.state.json` (`synced: false`) under `.lock` before `RENAME_NOREPLACE` publishes
        // `N.<ext>`, eliminating the rename-to-sidecar crash window.
        mark_unsynced_on_save: true,
        timeout_minutes: deferred.timeout_minutes,
        jit_config: jit.encoded_jit_config,
        machine_id: deferred.machine_id,
        repo: deferred.job.repo,
        job_id: deferred.job.job_id,
        expected_runner_id: jit.runner_id,
    };

    // 5. Boot and wait for the isolated VM, then push synchronously BEFORE releasing the slot
    //    (preserves ActiveJobs::has_active_writer hold) and apply local `image_versions_keep`.
    execute_prepared_job_with(prepared, env.host, env.vm_size, client, env.network, |saved| {
        if let Some(ref save_name) = save_as_clone {
            run_s3_post_save_sync(env.s3, &env.host.data_dir, os, save_name, saved, allow_claim_unowned_save, env.config_path);
            images::prune_image_versions(&env.host.data_dir, os, save_name, env.cfg.image_versions_keep);
        }
    })
}

/// Spawns at most one background retry thread to push local `synced: false` images back to S3
/// without stalling the main GitHub polling loop.
///
/// Checks `in_flight` BEFORE scanning disk, pins all retried `(os, name)` entries in `pinned_images`
/// for the retry thread's lifetime (RAII guard), and logs any thread-spawn error explicitly.
#[cfg(feature = "s3")]
fn spawn_unsynced_retry<'scope, 'env>(
    scope: &'scope thread::Scope<'scope, 'env>,
    s3: &S3Client,
    data_dir: &'env Path,
    active_jobs: &ActiveJobs,
    pinned_images: &PinnedImagesMap,
    in_flight: &Arc<AtomicBool>,
) {
    if in_flight.load(Ordering::Acquire) {
        return;
    }
    let pending: Vec<(GuestOs, ImageName, u64)> = images::list_unsynced_images(data_dir)
        .into_iter()
        .filter(|(os, name, _)| !active_jobs.is_image_active(*os, name))
        .collect();
    if pending.is_empty() {
        return;
    }
    if in_flight.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    let retry_targets: Vec<(GuestOs, ImageName)> = pending.iter().map(|(os, name, _)| (*os, name.clone())).collect();
    set_retry_pins(pinned_images, retry_targets);

    let retry_s3 = s3.clone();
    let guard = RetryPinGuard {
        pinned: Arc::clone(pinned_images),
        in_flight: Arc::clone(in_flight),
    };
    if let Err(error) = thread::Builder::new().name(String::from("rask-s3-retry")).spawn_scoped(scope, move || {
        let _guard = guard;
        for (os, name, version) in pending {
            let folder = images::image_folder(data_dir, os, &name);
            let claim_unowned = images::read_state(&images::state_path(&folder, version))
                .ok()
                .flatten()
                .is_some_and(|s| s.claim_unowned);
            match s3_sync::push_image_with_options(&retry_s3, data_dir, os, &name, Some(version), None, false, claim_unowned) {
                Ok(rep) => {
                    log::info(format_args!(
                        "rask-host: retry synced {os}/{} v{} to S3 (remote {}, {} uploaded, {} deduplicated)",
                        name.as_str(),
                        version,
                        rep.version_id,
                        rep.chunks_uploaded,
                        rep.chunks_skipped
                    ));
                }
                Err(error @ SyncError::RemoteOwnerConflict { .. }) => {
                    discard_conflicting_local_version(data_dir, os, &name, version, "S3 retry", &error);
                }
                Err(error) => {
                    log::err(format_args!(
                        "rask-host: warning: S3 retry failed for {os}/{} v{} (will retry later): {error}",
                        name.as_str(),
                        version
                    ));
                }
            }
        }
    }) {
        // `guard` was not moved into a running thread and drops here, clearing pins and `in_flight`.
        log::err(format_args!(
            "rask-host: warning: cannot spawn S3 unsynced-image retry thread: {error}. To fix: check host thread limits (TasksMax / ulimit -u)."
        ));
    }
}

/// Tracks queued non-Rask fork jobs requesting `self-hosted` so `rask-host` pauses JIT runner
/// registration while GitHub subset-label routing could hand that fork job a newly booted Rask VM.
struct ForkSelfHostedBlock {
    org_blocked: Option<(String, u64)>,
    blocked_repos: HashMap<String, u64>,
}

impl ForkSelfHostedBlock {
    fn blocker_for(&self, repo: &str) -> Option<(&str, u64)> {
        if let Some((ref blocker_repo, job_id)) = self.org_blocked {
            return Some((blocker_repo.as_str(), job_id));
        }
        self.blocked_repos.get_key_value(repo).map(|(k, &job_id)| (k.as_str(), job_id))
    }
}

fn detect_queued_fork_self_hosted(queued: &[QueuedJob], scope: RunnerScope) -> ForkSelfHostedBlock {
    let mut org_blocked = None;
    let mut blocked_repos = HashMap::new();
    for job in queued {
        if !job.is_fork {
            continue;
        }
        // GitHub matches runner labels case-insensitively and dispatches any subset of a JIT
        // runner's labels (`self-hosted`, `rask`, `rask-*`). Pause legitimate JIT registrations
        // whenever ANY queued fork job could match a Rask runner (Rask-labeled fork jobs still
        // enter `prepare_job` to be cancelled, while legitimate jobs wait until the fork leaves `queued`).
        let could_match_rask = job.labels.iter().any(|l| {
            l.eq_ignore_ascii_case("self-hosted")
                || l.eq_ignore_ascii_case("rask")
                || l.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("rask-"))
        });
        if !could_match_rask {
            continue;
        }
        match scope {
            RunnerScope::Org => {
                if org_blocked.is_none() {
                    org_blocked = Some((job.repo.clone(), job.job_id));
                }
            }
            RunnerScope::Repo => {
                blocked_repos.entry(job.repo.clone()).or_insert(job.job_id);
            }
        }
    }
    ForkSelfHostedBlock { org_blocked, blocked_repos }
}

/// Read-only host services borrowed while preparing a queued job on the main thread.
struct LoopServices<'a> {
    cfg: &'a HostConfig,
    host: &'a HostSetup,
    network: &'a NetworkManager,
    #[cfg(feature = "s3")]
    has_s3: bool,
}

/// Validates one queued job on the main thread, allocates per-build resources, writes
/// `resources.json`, and sets up its isolated network. In local-only mode, also opens Disk 1 and
/// registers the JIT runner immediately; in S3 mode, hands off auto-pull + JIT creation to the
/// worker thread so the main polling loop never stalls.
fn prepare_job(
    services: &LoopServices<'_>,
    client: &mut GithubClient,
    pool: &mut ResourcePool,
    active_jobs: &ActiveJobs,
    rejected: &mut RejectedRuns,
    held_jobs: &mut HeldJobs,
    job: &QueuedJob,
) -> Result<WorkerTask, PrepareStop> {
    let cfg = services.cfg;
    let host = services.host;
    let network = services.network;
    if rejected.contains(job.run_id) {
        return Err(PrepareStop::Skipped);
    }
    let spec = match labels::parse_job_labels(&job.labels) {
        LabelParse::NotRask => return Err(PrepareStop::Skipped),
        LabelParse::Rask(Ok(spec)) => spec,
        LabelParse::Rask(Err(error)) => {
            reject(client, rejected, job, &error.to_string());
            return Err(PrepareStop::Skipped);
        }
    };

    // Refuse all fork runs (neither reading images nor using this host's compute).
    if job.is_fork {
        reject(
            client,
            rejected,
            job,
            "Fork runs are not allowed on this host. To run Rask on a fork, run rask-host on your own machine against your fork.",
        );
        return Err(PrepareStop::Skipped);
    }

    // Verify this host is configured for the requested OS before making GitHub API calls or
    // creating run/netns/JIT resources so a job for an unconfigured OS is rejected cleanly.
    if !host.supports_os(spec.os) {
        let current_path = host.data_dir.join("bases").join(spec.os.as_str()).join("current");
        let reason = format!(
            "This host is not configured to run {} jobs (missing {} or {} host tools at startup). To fix: run on a host with a {} base, or build one with `rask-host base build --os {}` and restart rask-host.",
            spec.os,
            current_path.display(),
            spec.os,
            spec.os,
            spec.os
        );
        reject(client, rejected, job, &reason);
        return Err(PrepareStop::Skipped);
    }

    // Verify save permission and per-image `(repo, branch)` ownership before booting anything.
    let (save_owner, _default_branch, allow_claim_unowned_save) = if let Some(ref save_name) = spec.save_as {
        // Check trigger eligibility first so disallowed `pull_request` / fork runs reject immediately
        // instead of waiting behind an active writer.
        if let Err(denied) = labels::check_save_trigger(&job.event, &job.head_branch, job.is_fork) {
            reject(client, rejected, job, &denied.to_string());
            return Err(PrepareStop::Skipped);
        }
        let caller = ImageOwner {
            repo: format!("{}/{}", cfg.org, job.repo),
            branch: job.head_branch.clone(),
        };
        if let Err(reason) = caller.validate() {
            reject(client, rejected, job, &format!("Invalid repository or branch metadata for rask-save: {reason}"));
            return Err(PrepareStop::Skipped);
        }
        // Serialize concurrent writers to the same `(os, save_as)` so two branches cannot race to
        // claim a brand-new image name and same-branch saves stay strictly ordered.
        if active_jobs.has_active_writer(spec.os, save_name) {
            if held_jobs.record_first(job.job_id) {
                log::info(format_args!(
                    "rask-host: holding GitHub job {} (run {} in '{}') while an active build saves {} image '{}'",
                    job.job_id,
                    job.run_id,
                    job.repo,
                    spec.os,
                    save_name.as_str()
                ));
            }
            return Err(PrepareStop::Skipped);
        }
        let fetched_default_branch = match client.default_branch(&job.repo) {
            Ok(branch) => branch,
            Err(error) => {
                log::err(format_args!("{error}"));
                return Err(PrepareStop::Skipped);
            }
        };
        // In local-only mode, local `owner.json` is authoritative.
        // In S3 mode, only inspect/enforce local `owner.json` here if local-only or unsynced
        // (`synced: false`) versions exist; otherwise defer to `execute_deferred_s3_job` so S3 is
        // authoritative even after `images delete --remote` or a corrupt cached `owner.json`.
        let enforce_local_here = {
            #[cfg(feature = "s3")]
            {
                if services.has_s3 {
                    match images::has_unsynced_versions(&host.data_dir, spec.os, save_name) {
                        Ok(has_unsynced) => has_unsynced,
                        Err(error) => {
                            log::err(format_args!("{error}"));
                            return Err(PrepareStop::Skipped);
                        }
                    }
                } else {
                    true
                }
            }
            #[cfg(not(feature = "s3"))]
            {
                true
            }
        };
        if enforce_local_here {
            let local_ownership = match images::local_owner(&host.data_dir, spec.os, save_name) {
                Ok(ownership) => ownership,
                Err(error) => {
                    log::err(format_args!("{error}"));
                    return Err(PrepareStop::Skipped);
                }
            };
            if let Err(denied) = labels::check_save_allowed(
                &job.event,
                &caller,
                job.is_fork,
                &fetched_default_branch,
                spec.os,
                save_name.as_str(),
                &local_ownership,
            ) {
                reject(client, rejected, job, &denied.to_string());
                return Err(PrepareStop::Skipped);
            }
        }
        // Verify `head_sha` belongs to `refs/heads/<head_branch>` and no Git tag shares the exact
        // same short name (GitHub reports the same short `head_branch` for branches and tags).
        match client.sha_is_on_branch(&job.repo, &job.head_branch, &job.head_sha) {
            Ok(true) => {}
            Ok(false) => {
                reject(
                    client,
                    rejected,
                    job,
                    &format!(
                        "Commit {} is not on branch refs/heads/{} (tags cannot save images). Push or dispatch directly from the branch instead.",
                        job.head_sha, job.head_branch
                    ),
                );
                return Err(PrepareStop::Skipped);
            }
            Err(error) => {
                log::err(format_args!("{error}"));
                return Err(PrepareStop::Skipped);
            }
        }
        match client.tag_exists(&job.repo, &job.head_branch) {
            Ok(false) => {}
            Ok(true) => {
                reject(
                    client,
                    rejected,
                    job,
                    &format!(
                        "Refusing 'rask-save=' because a Git tag named '{}' also exists in '{}'. GitHub Actions reports the same short name for branches and tags, so Rask cannot distinguish them safely. To fix: delete or rename tag 'refs/tags/{}'.",
                        job.head_branch, job.repo, job.head_branch
                    ),
                );
                return Err(PrepareStop::Skipped);
            }
            Err(error) => {
                log::err(format_args!("{error}"));
                return Err(PrepareStop::Skipped);
            }
        }
        let allow_claim = !fetched_default_branch.is_empty() && caller.branch == fetched_default_branch;
        (Some(caller), fetched_default_branch, allow_claim)
    } else {
        (None, String::new(), false)
    };

    // In S3 mode, defer auto-pull, LRU eviction, and `create_jit_config` to the worker thread so
    // the main polling loop never stalls during S3 transfers. Still honor active-writer holds here.
    #[cfg(feature = "s3")]
    if services.has_s3 {
        let pre_resolved_base = match &spec.start_from {
            StartFrom::Base => match resolve_os_base(host, spec.os) {
                Ok(base) => Some((base.name, base.disk)),
                Err(OsBaseError::NotConfigured(reason)) => {
                    reject(client, rejected, job, &reason);
                    return Err(PrepareStop::Skipped);
                }
                Err(OsBaseError::HostError(message)) => {
                    log::err(format_args!("{message}"));
                    return Err(PrepareStop::Skipped);
                }
            },
            StartFrom::Image(name) => {
                if active_jobs.has_active_writer(spec.os, name) {
                    if held_jobs.record_first(job.job_id) {
                        log::info(format_args!(
                            "rask-host: holding GitHub job {} (run {} in '{}') while an active build saves {} image '{}'",
                            job.job_id,
                            job.run_id,
                            job.repo,
                            spec.os,
                            name.as_str()
                        ));
                    }
                    return Err(PrepareStop::Skipped);
                }
                held_jobs.remove(job.job_id);
                None
            }
        };

        let machine_id = match run::generate_machine_id(spec.os) {
            Ok(id) => id,
            Err(error) => {
                log::err(format_args!(
                    "ERROR: cannot generate random machine id via getrandom: {error}. To fix: check kernel getrandom/CSPRNG availability on the host."
                ));
                return Err(PrepareStop::Skipped);
            }
        };
        let run_id = match run::new_uuidv7(&host.data_dir) {
            Ok(id) => id,
            Err(error) => {
                log::err(format_args!("{error}"));
                return Err(PrepareStop::Failed);
            }
        };
        let run_folder = host.data_dir.join("runs").join(&run_id);
        let now_secs = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(since) => since.as_secs(),
            Err(error) => {
                log::err(format_args!("ERROR: system clock is before 1970: {error}"));
                return Err(PrepareStop::Failed);
            }
        };
        // Provisional deadline; `execute_deferred_s3_job` refreshes this right after S3 pull
        // succeeds and before creating `runs/<run_id>/`, `resources.json`, and `network.setup_job`.
        let deadline_unix_secs = compute_deadline_unix_secs(now_secs, spec.timeout_minutes);
        let run_resources = match pool.allocate(&run_id, deadline_unix_secs, None) {
            Ok(res) => res,
            Err(error) => {
                log::err(format_args!("{error}"));
                return Err(PrepareStop::Failed);
            }
        };
        return Ok(WorkerTask::S3Worker(Box::new(DeferredS3Job {
            job: job.clone(),
            os: spec.os,
            start_from: spec.start_from,
            pre_resolved_base,
            save_as: spec.save_as,
            save_owner,
            default_branch: _default_branch,
            timeout_minutes: spec.timeout_minutes,
            run_folder,
            resources: run_resources,
            machine_id,
        })));
    }

    // Resolve Disk 1 from either `bases/<os>/current` or
    // `images/<os>/<NAME>/<latest>`. `open_latest` pins the inode via an open fd under `.lock`
    // so concurrent pruning (even with `image_versions_keep == 1`) cannot unlink it before `FICLONE`.
    let (state_source, image_from, start_label) = match &spec.start_from {
        StartFrom::Base => match resolve_os_base(host, spec.os) {
            Ok(base) => (StateDiskSource::Base(base.disk), String::from("base"), format!("base {}", base.name)),
            Err(OsBaseError::NotConfigured(reason)) => {
                reject(client, rejected, job, &reason);
                return Err(PrepareStop::Skipped);
            }
            Err(OsBaseError::HostError(message)) => {
                log::err(format_args!("{message}"));
                return Err(PrepareStop::Skipped);
            }
        },
        StartFrom::Image(name) => match images::open_latest(&host.data_dir, spec.os, name) {
            Ok(Some(opened)) => {
                held_jobs.remove(job.job_id);
                (StateDiskSource::Image(opened), name.as_str().to_owned(), format!("image {}", name.as_str()))
            }
            Ok(None) => match decide_missing_start_image(active_jobs, spec.os, name) {
                MissingImageAction::Hold => {
                    if held_jobs.record_first(job.job_id) {
                        log::info(format_args!(
                            "rask-host: holding GitHub job {} (run {} in '{}') while an active build saves {} image '{}'",
                            job.job_id,
                            job.run_id,
                            job.repo,
                            spec.os,
                            name.as_str()
                        ));
                    }
                    return Err(PrepareStop::Skipped);
                }
                MissingImageAction::Reject(reason) => {
                    held_jobs.remove(job.job_id);
                    reject(client, rejected, job, &reason);
                    return Err(PrepareStop::Skipped);
                }
            },
            Err(error) => {
                log::err(format_args!("{error}"));
                return Err(PrepareStop::Skipped);
            }
        },
    };

    // Verify minimum free space on `data_dir` before allocating run/JIT resources.
    // If low, prune old run logs once and re-check; if still low, cancel and post a failed Check Run.
    match check_free_space_with(
        &host.data_dir,
        cfg.min_free_mib,
        || run::available_mib(&host.data_dir),
        || run::prune_run_logs(&host.data_dir, cfg.run_log_retention_days, cfg.run_log_max_mib, |id| active_jobs.contains_run_id(id)),
    ) {
        FreeSpaceCheck::Ok => {}
        FreeSpaceCheck::LowSpace(reason) => {
            reject(client, rejected, job, &reason);
            return Err(PrepareStop::Skipped);
        }
        FreeSpaceCheck::StatError(error) => {
            log::err(format_args!(
                "ERROR: cannot check free disk space on {}: {error}. To fix: check mount health and permissions.",
                host.data_dir.display()
            ));
            return Err(PrepareStop::Skipped);
        }
    }

    let machine_id = match run::generate_machine_id(spec.os) {
        Ok(id) => id,
        Err(error) => {
            log::err(format_args!(
                "ERROR: cannot generate random machine id via getrandom: {error}. To fix: check kernel getrandom/CSPRNG availability on the host."
            ));
            return Err(PrepareStop::Skipped);
        }
    };

    let (run_id, run_folder) = match run::make_run_folder(&host.data_dir) {
        Ok(created) => created,
        Err(error) => {
            log::err(format_args!("{error}"));
            return Err(PrepareStop::Failed);
        }
    };

    // Name each ephemeral runner after the unique UUIDv7 run_id so retries never hit GitHub 409.
    let runner_name = format!("rask-{run_id}");
    let jit = match client.create_jit_config(&job.repo, &runner_name, &job.labels) {
        Ok(jit) => jit,
        Err(error) => {
            log::err(format_args!("{error}"));
            return Err(PrepareStop::Skipped);
        }
    };

    let runner_ref = GithubRunnerRef {
        scope: cfg.scope,
        org: cfg.org.clone(),
        repo: job.repo.clone(),
        runner_id: jit.runner_id,
    };
    let now_secs = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(since) => since.as_secs(),
        Err(error) => {
            log::err(format_args!("ERROR: system clock is before 1970: {error}"));
            if let Err(del_err) = client.delete_runner(cfg.scope, &cfg.org, &job.repo, jit.runner_id) {
                log::err(format_args!("rask-host: warning: {del_err}"));
            }
            return Err(PrepareStop::Failed);
        }
    };
    let deadline_unix_secs = compute_deadline_unix_secs(now_secs, spec.timeout_minutes);
    let run_resources = match pool.allocate(&run_id, deadline_unix_secs, Some(runner_ref)) {
        Ok(res) => res,
        Err(error) => {
            log::err(format_args!("{error}"));
            if let Err(del_err) = client.delete_runner(cfg.scope, &cfg.org, &job.repo, jit.runner_id) {
                log::err(format_args!("rask-host: warning: {del_err}"));
            }
            return Err(PrepareStop::Failed);
        }
    };
    if let Err(error) = resources::write_manifest(&run_folder, &run_resources) {
        log::err(format_args!("{error}"));
        match run_folder.join(resources::MANIFEST_FILE).try_exists() {
            Ok(false) => pool.release(&run_resources),
            Ok(true) | Err(_) => pool.quarantine(&run_resources),
        }
        if let Err(del_err) = client.delete_runner(cfg.scope, &cfg.org, &job.repo, jit.runner_id) {
            log::err(format_args!("rask-host: warning: {del_err}"));
        }
        return Err(PrepareStop::Failed);
    }
    if let Err(error) = network.setup_job(&run_resources, &cfg.egress_allow) {
        log::err(format_args!("{error}"));
        let report = network.teardown_job(&run_resources);
        finish_worker_teardown(&run_folder, &run_resources, report, Ok(()), client, pool);
        return Err(PrepareStop::Failed);
    }

    log::info(format_args!(
        "rask-host: starting GitHub job {} ('{}' in repo '{}', os {}, runner id {}, netns {}, uid {}, from {start_label})",
        job.job_id, job.job_name, job.repo, spec.os, jit.runner_id, run_resources.netns, run_resources.uid
    ));

    Ok(WorkerTask::Local(Box::new(PreparedJob {
        os: spec.os,
        run_folder,
        resources: run_resources,
        state_source: Some(state_source),
        image_from,
        save_as: spec.save_as,
        save_owner,
        allow_claim_unowned_save,
        image_versions_keep: Some(cfg.image_versions_keep),
        mark_unsynced_on_save: false,
        timeout_minutes: spec.timeout_minutes,
        jit_config: jit.encoded_jit_config,
        machine_id,
        repo: job.repo.clone(),
        job_id: job.job_id,
        expected_runner_id: jit.runner_id,
    })))
}

fn delete_runner_via_client(client: &mut GithubClient, runner: &GithubRunnerRef, run_id: &str) -> bool {
    if client.rate_limit_wait().is_some() {
        return false;
    }
    match client.delete_runner(runner.scope, &runner.org, &runner.repo, runner.runner_id) {
        Ok(()) => true,
        Err(error) => {
            log::err(format_args!("rask-host: warning: cannot delete GitHub runner {} for {run_id} (will retry): {error}", runner.runner_id));
            false
        }
    }
}

fn finish_worker_teardown(run_folder: &Path, run_resources: &RunResources, report: TeardownReport, local_cleanup: Result<(), String>, client: &mut GithubClient, pool: &mut ResourcePool) {
    finish_worker_teardown_with(run_folder, run_resources, report, local_cleanup, pool, |runner| {
        delete_runner_via_client(client, runner, &run_resources.run_id)
    });
}

/// Completes worker teardown with strict manifest-before-release ordering:
/// 1. `local_ok` requires BOTH network/cgroup teardown AND explicit disk/jail/DAC cleanup to pass.
/// 2. If `local_ok` is false, quarantines the UID/subnet/short_id and keeps `resources.json`.
/// 3. If `local_ok` is true, durably removes `resources.json` (when GitHub runner deletion passed)
///    or writes `local_cleaned = true` (when GitHub runner deletion must retry) BEFORE calling
///    `pool.release(...)`. Any manifest persistence/removal failure quarantines the identity.
fn finish_worker_teardown_with(
    run_folder: &Path,
    run_resources: &RunResources,
    report: TeardownReport,
    local_cleanup: Result<(), String>,
    pool: &mut ResourcePool,
    mut delete_runner: impl FnMut(&GithubRunnerRef) -> bool,
) {
    for error in &report.errors {
        log::err(format_args!("rask-host: warning: teardown error for {}: {error}", run_resources.run_id));
    }
    let local_cleanup_ok = match &local_cleanup {
        Ok(()) => true,
        Err(error) => {
            log::err(format_args!("rask-host: warning: local cleanup error for {}: {error}", run_resources.run_id));
            false
        }
    };
    let local_ok = report.processes_clear && report.errors.is_empty() && local_cleanup_ok;
    let github_ok = match &run_resources.github_runner {
        Some(runner) => delete_runner(runner),
        None => true,
    };

    if !local_ok {
        log::err(format_args!(
            "rask-host: warning: incomplete local teardown for {} (processes_clear={}, network_errors={}, local_cleanup_ok={}); quarantining uid {}, subnet {}, and short_id {}",
            run_resources.run_id,
            report.processes_clear,
            report.errors.len(),
            local_cleanup_ok,
            run_resources.uid,
            run_resources.guest_ip,
            run_resources.short_id
        ));
        pool.quarantine(run_resources);
        return;
    }

    let manifest_recorded = if github_ok {
        match resources::remove_manifest(run_folder) {
            Ok(()) => true,
            Err(error) => {
                log::err(format_args!(
                    "rask-host: warning: cannot remove manifest for {}: {error}; quarantining uid {}, subnet {}, and short_id {}",
                    run_resources.run_id, run_resources.uid, run_resources.guest_ip, run_resources.short_id
                ));
                false
            }
        }
    } else if run_resources.local_cleaned {
        true
    } else {
        let mut updated = run_resources.clone();
        updated.local_cleaned = true;
        match resources::write_manifest(run_folder, &updated) {
            Ok(_) => true,
            Err(error) => {
                log::err(format_args!(
                    "rask-host: warning: cannot mark manifest local_cleaned for {}: {error}; quarantining uid {}, subnet {}, and short_id {}",
                    run_resources.run_id, run_resources.uid, run_resources.guest_ip, run_resources.short_id
                ));
                false
            }
        }
    };

    if manifest_recorded {
        pool.release(run_resources);
    } else {
        pool.quarantine(run_resources);
    }
}

/// Retries GitHub runner deletion for a manifest whose local resources are already cleaned, and
/// removes `resources.json` once deletion succeeds. Never touches network/cgroup or `pool`.
fn finish_runner_only_cleanup_with(run_folder: &Path, run_resources: &RunResources, mut delete_runner: impl FnMut(&GithubRunnerRef) -> bool) {
    let github_ok = match &run_resources.github_runner {
        Some(runner) => delete_runner(runner),
        None => true,
    };
    if github_ok && let Err(error) = resources::remove_manifest(run_folder) {
        log::err(format_args!("rask-host: warning: {error}"));
    }
}

/// Retries teardown for any leftover `runs/*/resources.json` manifests,
/// skipping any `run_id` currently active in a worker thread or already quarantined.
pub fn recover_pending_manifests(data_dir: &Path, client: &mut GithubClient, network: &NetworkManager, pool: &mut ResourcePool, active_jobs: &ActiveJobs) {
    recover_pending_manifests_with(
        data_dir,
        pool,
        active_jobs,
        |manifest| network.teardown_job(manifest),
        run::cleanup_run_artifacts,
        |runner, run_id| delete_runner_via_client(client, runner, run_id),
    );
}

fn recover_pending_manifests_with(
    data_dir: &Path,
    pool: &mut ResourcePool,
    active_jobs: &ActiveJobs,
    mut teardown_net: impl FnMut(&RunResources) -> TeardownReport,
    mut cleanup_artifacts: impl FnMut(&Path, &Path, &str) -> Result<(), String>,
    mut delete_runner: impl FnMut(&GithubRunnerRef, &str) -> bool,
) {
    let runs_dir = data_dir.join("runs");
    let entries = match fs::read_dir(&runs_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            log::err(format_args!("rask-host: warning: cannot read {} for manifest recovery: {error}", runs_dir.display()));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                log::err(format_args!("rask-host: warning: cannot read entry in {}: {error}", runs_dir.display()));
                continue;
            }
        };
        let run_dir = entry.path();
        if !run_dir.is_dir() {
            continue;
        }
        let manifest = match resources::read_manifest(&run_dir) {
            Ok(Some(manifest)) => manifest,
            Ok(None) => continue,
            Err(error) => {
                log::err(format_args!("rask-host: warning: skipping unreadable manifest: {error}"));
                continue;
            }
        };
        if active_jobs.contains_run_id(&manifest.run_id) || pool.quarantined_run_ids().contains(&manifest.run_id) {
            continue;
        }
        if manifest.local_cleaned {
            finish_runner_only_cleanup_with(&run_dir, &manifest, |runner| delete_runner(runner, &manifest.run_id));
        } else {
            let report = teardown_net(&manifest);
            let local_cleanup = if report.processes_clear {
                cleanup_artifacts(data_dir, &run_dir, &manifest.run_id)
            } else {
                Ok(())
            };
            finish_worker_teardown_with(&run_dir, &manifest, report, local_cleanup, pool, |runner| delete_runner(runner, &manifest.run_id));
        }
    }
}

enum OsBaseError {
    NotConfigured(String),
    HostError(String),
}

/// Resolves the active base for `os` on `host`. Returns `NotConfigured` when this host was not
/// started with runtime tools for `os` or `bases/<os>/current` is absent (caller rejects the job
/// in GitHub so it never loops). Re-reads `bases/<os>/current` per job so base updates apply
/// without restarting `rask-host`.
fn resolve_os_base(host: &HostSetup, os: GuestOs) -> Result<Base, OsBaseError> {
    let current_path = host.data_dir.join("bases").join(os.as_str()).join("current");
    if !host.supports_os(os) {
        return Err(OsBaseError::NotConfigured(format!(
            "This host is not configured to run {os} jobs (missing {} or {os} host tools at startup). To fix: run on a host with a {os} base, or configure {} and restart rask-host.",
            current_path.display(),
            current_path.display()
        )));
    }
    match setup::find_base(&host.data_dir, os) {
        Ok(base) => Ok(base),
        Err(SetupError::CurrentMissing { path, .. }) => Err(OsBaseError::NotConfigured(format!(
            "This host has no {os} base configured ({} not found). To fix: place a {os} base and write its name to {}.",
            path.display(),
            path.display()
        ))),
        Err(error) => Err(OsBaseError::HostError(error.to_string())),
    }
}

enum FreeSpaceCheck {
    Ok,
    LowSpace(String),
    StatError(io::Error),
}

/// Checks available disk space on `data_dir` against `min_free_mib`.
/// If below threshold, runs `prune` once and re-checks before returning `LowSpace`.
fn check_free_space_with(data_dir: &Path, min_free_mib: u64, mut available_mib: impl FnMut() -> io::Result<u64>, mut prune: impl FnMut()) -> FreeSpaceCheck {
    let free = match available_mib() {
        Ok(mib) => mib,
        Err(error) => return FreeSpaceCheck::StatError(error),
    };
    if free >= min_free_mib {
        return FreeSpaceCheck::Ok;
    }
    prune();
    let free_after = match available_mib() {
        Ok(mib) => mib,
        Err(error) => return FreeSpaceCheck::StatError(error),
    };
    if free_after >= min_free_mib {
        return FreeSpaceCheck::Ok;
    }
    FreeSpaceCheck::LowSpace(format!(
        "Host disk space on {} is low ({free_after} MiB free, minimum required is {min_free_mib} MiB). To fix: free space on {}, delete unused images, or adjust min_free_mib in host.json.",
        data_dir.display(),
        data_dir.display()
    ))
}

fn reject(client: &mut GithubClient, rejected: &mut RejectedRuns, job: &QueuedJob, reason: &str) {
    log::info(format_args!("rask-host: rejecting GitHub job {} (run {} in '{}'): {reason}", job.job_id, job.run_id, job.repo));
    rejected.record(job.run_id);
    if let Err(error) = client.reject_job(&job.repo, job.run_id, &job.head_sha, reason) {
        log::err(format_args!("{error}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RunnerScope;

    // The in-memory rejected run cache stays bounded and evicts the oldest entry first.
    #[test]
    fn rejected_runs_cache_is_bounded() {
        let mut cache = RejectedRuns::new();
        for id in 1..=u64::try_from(MAX_REJECTED_RUNS).unwrap_or(256) {
            cache.record(id);
        }
        assert!(cache.contains(1));
        assert_eq!(cache.order.len(), MAX_REJECTED_RUNS);
        // Recording a duplicate does not evict anything.
        cache.record(1);
        assert!(cache.contains(1));
        assert_eq!(cache.order.len(), MAX_REJECTED_RUNS);
        // Recording one more evicts the oldest entry (1).
        cache.record(999_999);
        assert!(!cache.contains(1));
        assert!(cache.contains(999_999));
        assert_eq!(cache.order.len(), MAX_REJECTED_RUNS);
    }

    // A Linux-only host rejects Windows jobs with a clear message, a Windows-only host rejects
    // Linux jobs, and a dual-OS host resolves both bases cleanly.
    #[test]
    fn resolve_os_base_rejects_unconfigured_os_cleanly() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-ghloop-os-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let linux_dir = root.join("bases/linux");
        let win_dir = root.join("bases/windows");
        fs::create_dir_all(&linux_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&win_dir).map_err(|e| e.to_string())?;
        fs::write(linux_dir.join("current"), "unity-1\n").map_err(|e| e.to_string())?;
        fs::write(linux_dir.join("unity-1.ext4"), "linux").map_err(|e| e.to_string())?;
        fs::write(win_dir.join("current"), "win2025-1\n").map_err(|e| e.to_string())?;
        fs::write(win_dir.join("win2025-1.raw"), "win").map_err(|e| e.to_string())?;

        let dummy_linux = setup::LinuxHostTools {
            firecracker: PathBuf::from("/bin/fc"),
            jailer_program: PathBuf::from("/bin/jailer"),
            kernel: PathBuf::from("/bin/vmlinux"),
        };
        let dummy_windows = setup::WindowsTools {
            qemu_bin: PathBuf::from("/usr/bin/qemu-system-x86_64"),
            ovmf_code: PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"),
            ovmf_vars: PathBuf::from("/usr/share/OVMF/OVMF_VARS_4M.fd"),
            mkfs_vfat: PathBuf::from("/usr/sbin/mkfs.vfat"),
            mcopy: PathBuf::from("/usr/bin/mcopy"),
        };

        // Linux-only host rejects Windows.
        let linux_host = HostSetup {
            data_dir: root.clone(),
            linux: Some(dummy_linux.clone()),
            windows: None,
        };
        assert!(resolve_os_base(&linux_host, GuestOs::Linux).is_ok());
        match resolve_os_base(&linux_host, GuestOs::Windows) {
            Err(OsBaseError::NotConfigured(msg)) => {
                assert!(msg.contains("windows"), "{msg}");
                assert!(msg.contains("bases/windows/current"), "{msg}");
            }
            _ => return Err(String::from("expected NotConfigured for Windows on Linux-only host")),
        }

        // Windows-only host rejects Linux.
        let win_host = HostSetup {
            data_dir: root.clone(),
            linux: None,
            windows: Some(dummy_windows.clone()),
        };
        assert!(resolve_os_base(&win_host, GuestOs::Windows).is_ok());
        match resolve_os_base(&win_host, GuestOs::Linux) {
            Err(OsBaseError::NotConfigured(msg)) => {
                assert!(msg.contains("linux"), "{msg}");
                assert!(msg.contains("bases/linux/current"), "{msg}");
            }
            _ => return Err(String::from("expected NotConfigured for Linux on Windows-only host")),
        }

        // Dual-OS host accepts both; removing `bases/windows/current` at runtime yields NotConfigured.
        let dual_host = HostSetup {
            data_dir: root.clone(),
            linux: Some(dummy_linux),
            windows: Some(dummy_windows),
        };
        assert!(resolve_os_base(&dual_host, GuestOs::Linux).is_ok());
        assert!(resolve_os_base(&dual_host, GuestOs::Windows).is_ok());
        fs::remove_file(win_dir.join("current")).map_err(|e| e.to_string())?;
        assert!(matches!(resolve_os_base(&dual_host, GuestOs::Windows), Err(OsBaseError::NotConfigured(_))));
        Ok(())
    }

    fn temp_loop_dir(name: &str) -> Result<crate::util::test_support::TestDir, String> {
        crate::util::test_support::TestDir::new(&format!("ghloop-{name}"))
    }

    fn allocate_and_write_manifest(data_dir: &Path, pool: &mut ResourcePool, run_id: &str, runner_id: u64) -> Result<(PathBuf, RunResources), String> {
        let run_dir = data_dir.join("runs").join(run_id);
        fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        let runner = GithubRunnerRef {
            scope: RunnerScope::Repo,
            org: String::from("studio"),
            repo: String::from("game"),
            runner_id,
        };
        let res = pool.allocate(run_id, 1_800_000_000, Some(runner)).map_err(|e| e.to_string())?;
        resources::write_manifest(&run_dir, &res).map_err(|e| e.to_string())?;
        Ok((run_dir, res))
    }

    fn clear_report() -> TeardownReport {
        TeardownReport {
            processes_clear: true,
            errors: Vec::new(),
        }
    }

    // B2 #2 (a): when both network/cgroup teardown and explicit disk/jail/DAC cleanup succeed
    // and GitHub runner deletion succeeds, resources.json is removed and the identity is released.
    #[test]
    fn teardown_success_removes_manifest_and_releases_pool() -> Result<(), String> {
        let data = temp_loop_dir("teardown-ok")?;
        let mut pool = ResourcePool::new(resources::CGROUP_PARENT.to_owned());
        let run_id = "017f22e2-79b0-7cc3-98c4-dc0c0c000101";
        let (run_dir, res) = allocate_and_write_manifest(&data, &mut pool, run_id, 101)?;

        let mut deleted_runners = Vec::new();
        finish_worker_teardown_with(&run_dir, &res, clear_report(), Ok(()), &mut pool, |runner| {
            deleted_runners.push(runner.runner_id);
            true
        });

        assert_eq!(deleted_runners, vec![101]);
        assert_eq!(
            resources::read_manifest(&run_dir).map_err(|e| e.to_string())?,
            None,
            "manifest must be deleted on full teardown success"
        );
        assert!(!pool.has_quarantined(), "identity must be released, not quarantined");
        // Re-allocating the same run_id/short_id succeeds because it was released.
        assert!(pool.allocate(run_id, 1_800_000_000, None).is_ok());
        Ok(())
    }

    // B2 #2 (b): if explicit local disk/jail/DAC cleanup fails (even when network teardown later
    // succeeded), the identity is quarantined and resources.json is retained with local_cleaned=false.
    #[test]
    fn teardown_local_cleanup_failure_quarantines_and_retains_manifest() -> Result<(), String> {
        let data = temp_loop_dir("teardown-local-fail")?;
        let mut pool = ResourcePool::new(resources::CGROUP_PARENT.to_owned());
        let run_id = "017f22e2-79b0-7cc3-98c4-dc0c0c000102";
        let (run_dir, res) = allocate_and_write_manifest(&data, &mut pool, run_id, 102)?;

        finish_worker_teardown_with(
            &run_dir,
            &res,
            clear_report(),
            Err(String::from("cgroup still has processes; skipped disk, jail, and DAC cleanup")),
            &mut pool,
            |_| true,
        );

        assert!(pool.has_quarantined(), "identity must be quarantined on local cleanup failure");
        assert!(pool.quarantined_run_ids().contains(run_id));
        assert!(pool.quarantined_short_ids().contains(&res.short_id));
        let manifest = resources::read_manifest(&run_dir)
            .map_err(|e| e.to_string())?
            .ok_or("manifest must be retained on local cleanup failure")?;
        assert!(!manifest.local_cleaned);
        Ok(())
    }

    // B2 #2 (c): when local cleanup succeeds but GitHub runner deletion fails, local_cleaned=true
    // is durably written to resources.json before releasing the identity.
    #[test]
    fn teardown_github_failure_persists_local_cleaned_before_release() -> Result<(), String> {
        let data = temp_loop_dir("teardown-gh-fail")?;
        let mut pool = ResourcePool::new(resources::CGROUP_PARENT.to_owned());
        let run_id = "017f22e2-79b0-7cc3-98c4-dc0c0c000103";
        let (run_dir, res) = allocate_and_write_manifest(&data, &mut pool, run_id, 103)?;

        finish_worker_teardown_with(&run_dir, &res, clear_report(), Ok(()), &mut pool, |_| false);

        assert!(!pool.has_quarantined(), "identity should be released after local_cleaned is persisted");
        let manifest = resources::read_manifest(&run_dir).map_err(|e| e.to_string())?.ok_or("manifest must stay for GitHub runner retry")?;
        assert!(manifest.local_cleaned, "manifest must record local_cleaned = true");
        // Identity was released so short_id can be allocated again.
        assert!(pool.allocate(run_id, 1_800_000_000, None).is_ok());
        Ok(())
    }

    // B2 #2 (d): if persisting local_cleaned=true or removing resources.json fails, the identity
    // must be quarantined so no reused UID/subnet can collide with an unrecorded manifest.
    #[test]
    fn teardown_manifest_write_or_remove_failure_quarantines_identity() -> Result<(), String> {
        let data = temp_loop_dir("teardown-manifest-fail")?;
        let mut pool = ResourcePool::new(resources::CGROUP_PARENT.to_owned());

        // Case 1: write_manifest fails because `resources.json.tmp` already exists (O_EXCL).
        let run1 = "017f22e2-79b0-7cc3-98c4-dc0c0c000104";
        let (run_dir1, res1) = allocate_and_write_manifest(&data, &mut pool, run1, 104)?;
        fs::write(run_dir1.join("resources.json.tmp"), "blocker").map_err(|e| e.to_string())?;
        finish_worker_teardown_with(&run_dir1, &res1, clear_report(), Ok(()), &mut pool, |_| false);
        assert!(pool.quarantined_run_ids().contains(run1), "write_manifest failure must quarantine the identity");
        let manifest1 = resources::read_manifest(&run_dir1).map_err(|e| e.to_string())?.ok_or("manifest1 must remain")?;
        assert!(!manifest1.local_cleaned);

        // Case 2: remove_manifest fails because `resources.json` is blocked by a directory (EISDIR).
        let run2 = "017f22e2-79b0-7cc3-98c4-dc0c0c000105";
        let (run_dir2, res2) = allocate_and_write_manifest(&data, &mut pool, run2, 105)?;
        fs::remove_file(run_dir2.join(resources::MANIFEST_FILE)).map_err(|e| e.to_string())?;
        fs::create_dir(run_dir2.join(resources::MANIFEST_FILE)).map_err(|e| e.to_string())?;
        finish_worker_teardown_with(&run_dir2, &res2, clear_report(), Ok(()), &mut pool, |_| true);
        assert!(pool.quarantined_run_ids().contains(run2), "remove_manifest failure must quarantine the identity");
        Ok(())
    }

    // B2 #2 (e): running recovery twice is safe: pass 1 cleans local resources once and marks
    // local_cleaned=true when GitHub deletion fails; pass 2 retries only GitHub deletion without
    // re-running network/artifact teardown and removes resources.json; pass 3 does nothing.
    #[test]
    fn recovery_runs_twice_safely_without_repeating_local_teardown() -> Result<(), String> {
        let data = temp_loop_dir("recover-twice")?;
        let mut pool = ResourcePool::new(resources::CGROUP_PARENT.to_owned());
        let run_id = "017f22e2-79b0-7cc3-98c4-dc0c0c000106";
        let (run_dir, _res) = allocate_and_write_manifest(&data, &mut pool, run_id, 106)?;
        let active = ActiveJobs::new(1);

        let mut net_calls = 0usize;
        let mut artifact_calls = 0usize;
        let mut gh_calls = 0usize;

        // Pass 1: local cleanup passes, GitHub runner delete fails -> local_cleaned=true persisted.
        recover_pending_manifests_with(
            &data,
            &mut pool,
            &active,
            |_| {
                net_calls = net_calls.saturating_add(1);
                clear_report()
            },
            |_, _, _| {
                artifact_calls = artifact_calls.saturating_add(1);
                Ok(())
            },
            |_, _| {
                gh_calls = gh_calls.saturating_add(1);
                false
            },
        );
        assert_eq!(net_calls, 1);
        assert_eq!(artifact_calls, 1);
        assert_eq!(gh_calls, 1);
        assert!(!pool.has_quarantined());
        let after_first = resources::read_manifest(&run_dir).map_err(|e| e.to_string())?.ok_or("manifest must stay after pass 1 GitHub failure")?;
        assert!(after_first.local_cleaned);

        // Pass 2: GitHub runner delete succeeds -> local teardown is NOT repeated, manifest deleted.
        recover_pending_manifests_with(
            &data,
            &mut pool,
            &active,
            |_| {
                net_calls = net_calls.saturating_add(1);
                clear_report()
            },
            |_, _, _| {
                artifact_calls = artifact_calls.saturating_add(1);
                Ok(())
            },
            |_, _| {
                gh_calls = gh_calls.saturating_add(1);
                true
            },
        );
        assert_eq!(net_calls, 1, "network teardown must not re-run after local_cleaned=true");
        assert_eq!(artifact_calls, 1, "artifact cleanup must not re-run after local_cleaned=true");
        assert_eq!(gh_calls, 2);
        assert_eq!(
            resources::read_manifest(&run_dir).map_err(|e| e.to_string())?,
            None,
            "manifest must be removed once GitHub delete succeeds"
        );

        // Pass 3: completely idempotent no-op.
        recover_pending_manifests_with(
            &data,
            &mut pool,
            &active,
            |_| {
                net_calls = net_calls.saturating_add(1);
                clear_report()
            },
            |_, _, _| {
                artifact_calls = artifact_calls.saturating_add(1);
                Ok(())
            },
            |_, _| {
                gh_calls = gh_calls.saturating_add(1);
                true
            },
        );
        assert_eq!(net_calls, 1);
        assert_eq!(artifact_calls, 1);
        assert_eq!(gh_calls, 2);
        Ok(())
    }

    // B2 #3: worker spawn failure (e.g. EAGAIN) runs normal teardown, defers the job, releases the
    // slot, and either releases or quarantines the pool identity based on teardown outcome.
    #[test]
    fn spawn_failure_tears_down_resources_and_releases_slot() -> Result<(), String> {
        let data = temp_loop_dir("spawn-fail")?;
        let jobs = [
            QueuedJob {
                repo: String::from("game"),
                run_id: 10,
                job_id: 501,
                created_at: String::from("2026-11-25T10:00:00Z"),
                job_name: String::from("Build 1"),
                event: String::from("push"),
                head_branch: String::from("main"),
                head_sha: String::from("abc"),
                is_fork: false,
                labels: vec![String::from("rask")],
            },
            QueuedJob {
                repo: String::from("game"),
                run_id: 11,
                job_id: 502,
                created_at: String::from("2026-11-25T10:01:00Z"),
                job_name: String::from("Build 2"),
                event: String::from("push"),
                head_branch: String::from("main"),
                head_sha: String::from("def"),
                is_fork: false,
                labels: vec![String::from("rask")],
            },
        ];

        let mut pool = ResourcePool::new(resources::CGROUP_PARENT.to_owned());
        let mut active = ActiveJobs::new(1);
        let mut deferred = None;

        // Case 1: spawn fails, cleanup succeeds -> manifest deleted, pool released, slot freed.
        let mut iter = jobs.iter();
        let first_job = active.claim_next(&mut iter).ok_or("expected slot 1")?;
        assert_eq!(first_job.job_id, 501);
        assert!(!active.has_free_slot());
        let run1 = "017f22e2-79b0-7cc3-98c4-dc0c0c000201";
        let (run_dir1, res1) = allocate_and_write_manifest(&data, &mut pool, run1, 201)?;
        let record1 = WorkerCleanupRecord {
            job_id: 501,
            repo: String::from("game"),
            run_folder: run_dir1.clone(),
            resources: res1,
            network_setup_done: true,
        };
        assert!(finish_spawn_failure_with(record1, clear_report(), Ok(()), &mut pool, &mut active, &mut deferred, |_| true,));
        assert!(active.has_free_slot(), "slot must be released after spawn failure");
        assert_eq!(deferred, Some(501));
        assert!(!pool.has_quarantined());
        assert_eq!(resources::read_manifest(&run_dir1).map_err(|e| e.to_string())?, None);

        // Case 2: spawn fails, local teardown fails -> manifest retained, pool quarantined, slot freed.
        let second_job = active.claim_next(&mut iter).ok_or("expected slot 2")?;
        assert_eq!(second_job.job_id, 502);
        assert!(!active.has_free_slot());
        let run2 = "017f22e2-79b0-7cc3-98c4-dc0c0c000202";
        let (run_dir2, res2) = allocate_and_write_manifest(&data, &mut pool, run2, 202)?;
        let record2 = WorkerCleanupRecord {
            job_id: 502,
            repo: String::from("game"),
            run_folder: run_dir2.clone(),
            resources: res2,
            network_setup_done: true,
        };
        let failed_report = TeardownReport {
            processes_clear: true,
            errors: vec![String::from("simulated ip netns del failure")],
        };
        assert!(finish_spawn_failure_with(record2, failed_report, Ok(()), &mut pool, &mut active, &mut deferred, |_| true,));
        assert!(active.has_free_slot(), "slot must still be released after failed spawn teardown");
        assert_eq!(deferred, Some(502));
        assert!(pool.quarantined_run_ids().contains(run2));
        let manifest2 = resources::read_manifest(&run_dir2)
            .map_err(|e| e.to_string())?
            .ok_or("manifest2 must be retained on teardown failure")?;
        assert!(!manifest2.local_cleaned);
        Ok(())
    }

    // B2 #13: complete_worker_with validates BOTH job_id and run_id BEFORE running teardown, so a
    // stale completion never deletes a live run's manifest, releases its pool entry, or frees its slot.
    #[test]
    fn complete_worker_rejects_stale_run_id_before_acting() -> Result<(), String> {
        let data = temp_loop_dir("stale-complete")?;
        let jobs = [QueuedJob {
            repo: String::from("game"),
            run_id: 10,
            job_id: 601,
            created_at: String::from("2026-11-25T10:00:00Z"),
            job_name: String::from("Build 1"),
            event: String::from("push"),
            head_branch: String::from("main"),
            head_sha: String::from("abc"),
            is_fork: false,
            labels: vec![String::from("rask")],
        }];

        let mut pool = ResourcePool::new(resources::CGROUP_PARENT.to_owned());
        let mut active = ActiveJobs::new(1);
        let mut deferred = None;

        let mut iter = jobs.iter();
        let claimed = active.claim_next(&mut iter).ok_or("expected job 601")?;
        let real_run_id = "017f22e2-79b0-7cc3-98c4-dc0c0c000301";
        let (real_dir, real_res) = allocate_and_write_manifest(&data, &mut pool, real_run_id, 301)?;
        assert!(active.mark_running(claimed.job_id, real_run_id.to_owned(), None, None));

        let stale_run_id = "017f22e2-79b0-7cc3-98c4-dc0c0c000302";
        let (stale_dir, stale_res) = allocate_and_write_manifest(&data, &mut pool, stale_run_id, 302)?;

        let mut delete_calls = 0usize;
        let ok = complete_worker_with(
            WorkerFinished {
                job_id: 601,
                repo: String::from("game"),
                run_folder: stale_dir.clone(),
                resources: stale_res,
                teardown: clear_report(),
                local_cleanup: Ok(()),
                failed_in_rask: true,
                #[cfg(feature = "s3")]
                post_reject: None,
                #[cfg(feature = "s3")]
                transient_s3_skip: false,
            },
            &mut pool,
            &mut active,
            &mut deferred,
            |_| {
                delete_calls = delete_calls.saturating_add(1);
                true
            },
        );
        assert!(!ok, "stale run_id completion must be rejected");
        assert_eq!(delete_calls, 0, "stale completion must not delete runner");
        assert_eq!(deferred, None, "stale completion must not defer job");
        assert!(!active.has_free_slot(), "active job must stay occupied");
        assert!(active.contains_run_id(real_run_id));
        assert!(resources::read_manifest(&stale_dir).map_err(|e| e.to_string())?.is_some(), "stale completion must not remove manifest");

        // Now complete the real (job_id, run_id) pair -> teardown runs and slot frees cleanly.
        let ok = complete_worker_with(
            WorkerFinished {
                job_id: 601,
                repo: String::from("game"),
                run_folder: real_dir.clone(),
                resources: real_res,
                teardown: clear_report(),
                local_cleanup: Ok(()),
                failed_in_rask: false,
                #[cfg(feature = "s3")]
                post_reject: None,
                #[cfg(feature = "s3")]
                transient_s3_skip: false,
            },
            &mut pool,
            &mut active,
            &mut deferred,
            |_| {
                delete_calls = delete_calls.saturating_add(1);
                true
            },
        );
        assert!(ok, "matching (job_id, run_id) must complete cleanly");
        assert_eq!(delete_calls, 1);
        assert!(active.has_free_slot());
        assert_eq!(resources::read_manifest(&real_dir).map_err(|e| e.to_string())?, None);
        Ok(())
    }

    // Free-space guard skips pruning when space is sufficient, recovers after one
    // prune when old logs freed enough space, and returns an actionable rejection message when still low.
    #[test]
    fn free_space_guard_prunes_once_before_rejecting() -> Result<(), String> {
        let dir = Path::new("/var/lib/rask");
        let mut prunes = 0_u32;
        assert!(matches!(
            check_free_space_with(dir, 10_240, || Ok(15_000), || prunes += 1),
            FreeSpaceCheck::Ok
        ));
        assert_eq!(prunes, 0);

        // Below threshold -> prunes once -> recovered.
        let mut readings = [9_000_u64, 11_000].into_iter();
        assert!(matches!(
            check_free_space_with(dir, 10_240, || Ok(readings.next().unwrap_or(0)), || prunes += 1),
            FreeSpaceCheck::Ok
        ));
        assert_eq!(prunes, 1);

        // Still below threshold after prune -> returns actionable LowSpace reason.
        let mut low_readings = [8_000_u64, 8_500].into_iter();
        match check_free_space_with(dir, 10_240, || Ok(low_readings.next().unwrap_or(0)), || prunes += 1) {
            FreeSpaceCheck::LowSpace(reason) => {
                assert!(reason.contains("/var/lib/rask"), "{reason}");
                assert!(reason.contains("8500 MiB"), "{reason}");
                assert!(reason.contains("10240 MiB"), "{reason}");
                assert!(reason.contains("min_free_mib"), "{reason}");
            }
            FreeSpaceCheck::Ok | FreeSpaceCheck::StatError(_) => return Err(String::from("expected LowSpace")),
        }
        assert_eq!(prunes, 2);

        // Transient statvfs error surfaces as StatError (does not reject the workflow).
        assert!(matches!(
            check_free_space_with(dir, 10_240, || Err(io::Error::other("io fail")), || prunes += 1),
            FreeSpaceCheck::StatError(_)
        ));
        assert_eq!(prunes, 2);
        Ok(())
    }

    // Active-writer hold keeps a queued job waiting only when a running job is saving
    // the exact (os, image_name); otherwise rejects immediately with an actionable reason.
    #[test]
    fn missing_start_image_holds_only_for_matching_active_writer() -> Result<(), String> {
        let unity = ImageName::new("unity-6000").map_err(|e| e.to_string())?;
        let other = ImageName::new("project-a").map_err(|e| e.to_string())?;
        let jobs = [QueuedJob {
            repo: String::from("game"),
            run_id: 1,
            job_id: 701,
            created_at: String::from("2026-11-29T10:00:00Z"),
            job_name: String::from("Prime Unity"),
            event: String::from("push"),
            head_branch: String::from("main"),
            head_sha: String::from("abc"),
            is_fork: false,
            labels: vec![String::from("rask")],
        }];

        // Case 1: no active writer -> reject immediately.
        let mut active = ActiveJobs::new(2);
        match decide_missing_start_image(&active, GuestOs::Linux, &unity) {
            MissingImageAction::Reject(reason) => {
                assert!(reason.contains("linux image 'unity-6000' does not exist yet"), "{reason}");
            }
            MissingImageAction::Hold => return Err(String::from("expected Reject when no active writer exists")),
        }

        // Case 2: active running job saving (Linux, "unity-6000") -> hold for (Linux, "unity-6000").
        let mut iter = jobs.iter();
        let claimed = active.claim_next(&mut iter).ok_or("expected job 701")?;
        assert!(active.mark_running(claimed.job_id, String::from("run-701"), None, Some((GuestOs::Linux, unity.clone()))));
        assert_eq!(decide_missing_start_image(&active, GuestOs::Linux, &unity), MissingImageAction::Hold);

        // Case 3a: active writer is Linux, queued job wants Windows same name -> reject immediately.
        assert!(matches!(
            decide_missing_start_image(&active, GuestOs::Windows, &unity),
            MissingImageAction::Reject(_)
        ));
        // Case 3b: active writer is saving "unity-6000", queued job wants "project-a" -> reject immediately.
        assert!(matches!(
            decide_missing_start_image(&active, GuestOs::Linux, &other),
            MissingImageAction::Reject(_)
        ));

        // Once the active writer finishes, missing image rejects instead of holding forever.
        assert!(active.complete(701, "run-701"));
        assert!(matches!(
            decide_missing_start_image(&active, GuestOs::Linux, &unity),
            MissingImageAction::Reject(_)
        ));

        // HeldJobs suppresses duplicate hold logs across poll ticks and clears on remove.
        let mut held = HeldJobs::new();
        assert!(held.record_first(800));
        assert!(!held.record_first(800));
        held.remove(800);
        assert!(held.record_first(800));
        Ok(())
    }

    // Worker-thread S3 pull rejects only on confirmed S3 404 (with no local unsynced save),
    // fails closed as transient skip on S3 500 outages, and post-save push marks `synced: false`
    // BEFORE push so crashes/outages leave it protected and retry recovers all unsynced versions.
    #[cfg(feature = "s3")]
    #[test]
    fn s3_worker_pull_outage_resilience_and_unsynced_retry() -> Result<(), String> {
        let server = crate::s3_client::mock_s3::MockS3Server::start("rask-gh-s3-bucket")?;
        let s3 = server.client("ci")?;
        let data = temp_loop_dir("s3-worker")?;
        let img = ImageName::new("unity-6000").map_err(|e| e.to_string())?;
        let pinned: PinnedImagesMap = Arc::new(Mutex::new(PinnedImagesState::default()));

        // 1. Confirmed S3 404 with no local image -> Reject.
        match resolve_s3_start_image_with(&s3, &data, GuestOs::Linux, &img, 2, |_| Ok(()), None) {
            S3StartImageOutcome::Reject(reason) => assert!(reason.contains("does not exist in local storage or S3"), "{reason}"),
            S3StartImageOutcome::Ready(_) | S3StartImageOutcome::TransientSkip => {
                return Err(String::from("expected Reject on confirmed S3 404"));
            }
        }

        // 2. Transient S3 500 -> fails closed as TransientSkip (never cancels workflow).
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.force_500 = true;
        }
        assert!(matches!(
            resolve_s3_start_image_with(&s3, &data, GuestOs::Linux, &img, 2, |_| Ok(()), None),
            S3StartImageOutcome::TransientSkip
        ));

        // 3. Post-save sync during S3 outage marks local v1 as `synced: false` BEFORE push
        //    (and a second save v2 during outage also stays unsynced so retry picks up BOTH).
        let stage1 = data.join("stage-v1.ext4");
        fs::write(&stage1, vec![0x55_u8; 4096]).map_err(|e| e.to_string())?;
        let ver1 = images::save(&data, GuestOs::Linux, &img, &stage1).map_err(|e| e.to_string())?;
        let saved1 = run::Saved {
            name: img.as_str().to_owned(),
            version: ver1,
            parent_disk: data.join("none"),
            parent_state: None,
            parent_chunks: None,
        };
        run_s3_post_save_sync(&s3, &data, GuestOs::Linux, &img, &saved1, false, Path::new("/etc/rask/host.json"));
        let folder = images::image_folder(&data, GuestOs::Linux, &img);
        let sidecar1 = images::state_path(&folder, ver1);
        let state1 = images::read_state(&sidecar1)
            .map_err(|e| e.to_string())?
            .ok_or("expected synced=false sidecar for v1")?;
        assert!(!state1.synced);

        // Simulate a crash-before-push on v2 by writing pre-push `synced: false` directly and
        // never running push yet; both v1 and v2 must be listed oldest-first for retry.
        let stage2 = data.join("stage-v2.ext4");
        fs::write(&stage2, vec![0x66_u8; 4096]).map_err(|e| e.to_string())?;
        let ver2 = images::save(&data, GuestOs::Linux, &img, &stage2).map_err(|e| e.to_string())?;
        s3_sync::mark_local_unsynced(&data, GuestOs::Linux, &img, ver2).map_err(|e| e.to_string())?;
        assert_eq!(
            images::list_unsynced_images(&data),
            vec![(GuestOs::Linux, img.clone(), ver1), (GuestOs::Linux, img.clone(), ver2)]
        );

        // 4. Even while remote manifest is still 404, a local `synced: false` version is usable.
        {
            let mut g = server.state.lock().map_err(|_| String::from("lock"))?;
            g.force_500 = false;
        }
        assert!(matches!(
            resolve_s3_start_image_with(&s3, &data, GuestOs::Linux, &img, 2, |_| Ok(()), None),
            S3StartImageOutcome::Ready(_)
        ));

        // 5. Retry pushes both unsynced versions, pins during execution, and clears pins + in_flight on exit.
        let active = ActiveJobs::new(1);
        let in_flight = Arc::new(AtomicBool::new(false));
        thread::scope(|scope| {
            spawn_unsynced_retry(scope, &s3, &data, &active, &pinned, &in_flight);
        });
        assert!(!in_flight.load(Ordering::Acquire));
        assert!(!is_image_pinned(&pinned, GuestOs::Linux, &img), "retry pins must clear on exit");
        assert!(images::list_unsynced_images(&data).is_empty());
        let state_after1 = images::read_state(&sidecar1)
            .map_err(|e| e.to_string())?
            .ok_or("expected synced=true sidecar for v1")?;
        let state_after2 = images::read_state(&images::state_path(&folder, ver2))
            .map_err(|e| e.to_string())?
            .ok_or("expected synced=true sidecar for v2")?;
        assert!(state_after1.synced);
        assert!(state_after2.synced);

        // 6. Now a cold second host pulls latest directly from S3!
        let cold_host = temp_loop_dir("s3-worker-cold")?;
        assert!(matches!(
            resolve_s3_start_image_with(&s3, &cold_host, GuestOs::Linux, &img, 2, |_| Ok(()), None),
            S3StartImageOutcome::Ready(_)
        ));
        Ok(())
    }

    // Pre-pull write-budget admission triggers LRU eviction when `free >= min_free_mib` but
    // `free < min_free_mib + pull_bytes`, accounts for concurrent `PullByteReservation`, and
    // rejects cleanly with `InsufficientSpace` when eviction still cannot meet the budget.
    #[cfg(feature = "s3")]
    #[test]
    fn pre_pull_admission_accounts_for_in_flight_bytes_and_triggers_eviction() -> Result<(), String> {
        let dir = Path::new("/var/lib/rask");
        let in_flight = AtomicU64::new(0);
        let mib = 1024_u64 * 1024;

        // Case 1: free (1200 MiB) >= min_free_mib (1000 MiB), but < 1000 + 300 MiB pull -> triggers reclaim targeting 1300 MiB.
        let mut reclaim_targets = Vec::new();
        {
            let _res1 = s3_sync::PullByteReservation::reserve(&in_flight, 300 * mib);
            let mut readings = [1200_u64, 1400_u64].into_iter();
            admit_pull_space_with(
                dir,
                1000,
                300 * mib,
                &in_flight,
                || Ok(readings.next().unwrap_or(0)),
                |target| reclaim_targets.push(target),
            )
            .map_err(|e| e.to_string())?;
        }
        assert_eq!(reclaim_targets, vec![1300]);
        assert_eq!(in_flight.load(Ordering::Acquire), 0, "RAII reservation must release on drop");

        // Case 2: concurrent workers reserve 300 MiB + 250 MiB = 550 MiB; free stays 1400 < 1550
        //         but >= solo target 1250 -> retryable ConcurrentSpaceContention (never cancels workflow).
        let res_a = s3_sync::PullByteReservation::reserve(&in_flight, 300 * mib);
        let res_b = s3_sync::PullByteReservation::reserve(&in_flight, 250 * mib);
        assert_eq!(in_flight.load(Ordering::Acquire), 550 * mib);
        let mut reclaim_targets_2 = Vec::new();
        let err = admit_pull_space_with(
            dir,
            1000,
            250 * mib,
            &in_flight,
            || Ok(1400),
            |target| reclaim_targets_2.push(target),
        );
        assert_eq!(reclaim_targets_2, vec![1550]);
        match err {
            Err(SyncError::ConcurrentSpaceContention {
                available_mib,
                needed_mib,
                required_free_mib,
                ..
            }) => {
                assert_eq!(available_mib, 1400);
                assert_eq!(needed_mib, 250);
                assert_eq!(required_free_mib, 1550);
            }
            Ok(()) | Err(_) => return Err(String::from("expected ConcurrentSpaceContention when concurrent pull budget exceeds free space")),
        }
        // Incremental release as Worker A writes 200 MiB frees its reservation before drop.
        res_a.release_written(200 * mib);
        assert_eq!(in_flight.load(Ordering::Acquire), 350 * mib);
        drop(res_a);
        drop(res_b);
        assert_eq!(in_flight.load(Ordering::Acquire), 0);

        // Case 3: solo shortage (free 1100 < 1000 + 250) -> permanent InsufficientSpace.
        let _res_solo = s3_sync::PullByteReservation::reserve(&in_flight, 250 * mib);
        let solo_err = admit_pull_space_with(dir, 1000, 250 * mib, &in_flight, || Ok(1100), |_| {});
        match solo_err {
            Err(SyncError::InsufficientSpace {
                available_mib,
                needed_mib,
                required_free_mib,
                ..
            }) => {
                assert_eq!(available_mib, 1100);
                assert_eq!(needed_mib, 250);
                assert_eq!(required_free_mib, 1250);
            }
            Ok(()) | Err(_) => return Err(String::from("expected InsufficientSpace on solo shortage")),
        }
        drop(_res_solo);
        assert_eq!(in_flight.load(Ordering::Acquire), 0);
        Ok(())
    }

    // Post-pull deadline refresh starts the full `effective_timeout + WATCHER_GRACE_SECS` budget
    // after pull finishes so a slow cold pull never eats into the VM's timeout.
    #[test]
    fn post_pull_deadline_refresh_grants_full_timeout_budget() {
        let before_pull = 1_700_000_000_u64;
        let after_pull = before_pull + 600; // 10-minute cold pull
        let d_before = compute_deadline_unix_secs(before_pull, Some(30));
        let d_after = compute_deadline_unix_secs(after_pull, Some(30));
        assert_eq!(d_before, before_pull + 30 * 60 + WATCHER_GRACE_SECS);
        assert_eq!(d_after, after_pull + 30 * 60 + WATCHER_GRACE_SECS);
        assert_eq!(d_after - d_before, 600);
    }

    // Retry thread checks `in_flight` BEFORE scanning disk and pins retried images so concurrent
    // LRU eviction cannot touch an image while retry is uploading it.
    #[cfg(feature = "s3")]
    #[test]
    fn retry_checks_in_flight_first_and_pins_retried_images() -> Result<(), String> {
        let server = crate::s3_client::mock_s3::MockS3Server::start("rask-gh-retry-pin")?;
        let s3 = server.client("ci")?;
        let data = temp_loop_dir("s3-retry-pin")?;
        let img = ImageName::new("pinned-retry").map_err(|e| e.to_string())?;
        let stage = data.join("stage.ext4");
        fs::write(&stage, vec![0x77_u8; 4096]).map_err(|e| e.to_string())?;
        let ver = images::save(&data, GuestOs::Linux, &img, &stage).map_err(|e| e.to_string())?;
        s3_sync::mark_local_unsynced(&data, GuestOs::Linux, &img, ver).map_err(|e| e.to_string())?;

        let pinned: PinnedImagesMap = Arc::new(Mutex::new(PinnedImagesState::default()));
        let active = ActiveJobs::new(1);

        // When `in_flight` is already true, `spawn_unsynced_retry` returns immediately without
        // touching `pinned` or uploading the unsynced version.
        let in_flight = Arc::new(AtomicBool::new(true));
        thread::scope(|scope| {
            spawn_unsynced_retry(scope, &s3, &data, &active, &pinned, &in_flight);
        });
        assert!(!is_image_pinned(&pinned, GuestOs::Linux, &img));
        assert_eq!(images::list_unsynced_images(&data).len(), 1);

        // Verify RetryPinGuard pins the image and automatically unpins + clears `in_flight` on drop.
        set_retry_pins(&pinned, vec![(GuestOs::Linux, img.clone())]);
        assert!(is_image_pinned(&pinned, GuestOs::Linux, &img));
        {
            let _guard = RetryPinGuard {
                pinned: Arc::clone(&pinned),
                in_flight: Arc::clone(&in_flight),
            };
            assert!(is_image_pinned(&pinned, GuestOs::Linux, &img));
        }
        assert!(!is_image_pinned(&pinned, GuestOs::Linux, &img));
        assert!(!in_flight.load(Ordering::Acquire));
        Ok(())
    }

    // Any queued fork job whose labels could subset-match a Rask JIT runner (`self-hosted`,
    // `rask`, or `rask-*`, case-insensitively) pauses JIT registration in that repo (or org-wide
    // under `scope: org`), while unrelated GitHub-hosted fork jobs do not block.
    #[test]
    fn detect_queued_fork_self_hosted_pauses_repo_or_org() {
        let mk_job = |id, repo: &str, is_fork, labels: &[&str]| QueuedJob {
            repo: repo.to_owned(),
            run_id: id,
            job_id: id,
            job_name: String::from("j"),
            event: String::from("pull_request"),
            head_branch: String::from("feat"),
            head_sha: String::from("deadbeef"),
            is_fork,
            created_at: String::from("2026-12-11T00:00:00Z"),
            labels: labels.iter().map(|s| (*s).to_owned()).collect(),
        };
        let jobs = vec![
            mk_job(1, "repo-hosted", true, &["ubuntu-latest"]),
            mk_job(2, "repo-a", true, &["self-hosted"]),
            mk_job(3, "repo-b", true, &["RASK"]),
            mk_job(4, "repo-c", true, &["rask-from=base"]),
            mk_job(5, "repo-d", true, &["self-hosted", "rask", "rask-os=linux", "rask-from=base"]),
            mk_job(6, "repo-clean", false, &["self-hosted", "rask", "rask-os=linux", "rask-from=base"]),
        ];
        let repo_block = detect_queued_fork_self_hosted(&jobs, RunnerScope::Repo);
        assert_eq!(repo_block.blocker_for("repo-hosted"), None);
        assert_eq!(repo_block.blocker_for("repo-a"), Some(("repo-a", 2)));
        assert_eq!(repo_block.blocker_for("repo-b"), Some(("repo-b", 3)));
        assert_eq!(repo_block.blocker_for("repo-c"), Some(("repo-c", 4)));
        assert_eq!(repo_block.blocker_for("repo-d"), Some(("repo-d", 5)));
        assert_eq!(repo_block.blocker_for("repo-clean"), None);

        let org_block = detect_queued_fork_self_hosted(&jobs, RunnerScope::Org);
        assert_eq!(org_block.blocker_for("repo-clean"), Some(("repo-a", 2)));
    }

    // Default-branch unsynced save (`claim_unowned: true`) survives a transient S3 outage and
    // claims an unowned CLI-seeded S3 image on retry instead of being discarded as a conflict.
    #[cfg(feature = "s3")]
    #[test]
    fn unsynced_retry_preserves_default_branch_claim_unowned_permission() -> Result<(), String> {
        let server = crate::s3_client::mock_s3::MockS3Server::start("rask-gh-retry-claim")?;
        let s3 = server.client("ci")?;
        let seed_host = temp_loop_dir("s3-claim-seed")?;
        let host = temp_loop_dir("s3-claim-host")?;
        let img = ImageName::new("cli-seeded").map_err(|e| e.to_string())?;

        // 1. Seed an unowned image in S3 (`owner: None`).
        let d0 = seed_host.join("seed.ext4");
        fs::write(&d0, vec![0x10_u8; 4096]).map_err(|e| e.to_string())?;
        let v0 = images::save(&seed_host, GuestOs::Linux, &img, &d0).map_err(|e| e.to_string())?;
        let _rep0 = s3_sync::push_image(&s3, &seed_host, GuestOs::Linux, &img, Some(v0), None).map_err(|e| e.to_string())?;

        // 2. Default branch saves unsynced locally with `allow_claim_unowned: true` during an S3 outage.
        let main_owner = ImageOwner { repo: String::from("studio/game"), branch: String::from("main") };
        let d1 = host.join("main.ext4");
        fs::write(&d1, vec![0x20_u8; 4096]).map_err(|e| e.to_string())?;
        let v1 = images::save_with_options(
            &host,
            GuestOs::Linux,
            &img,
            &d1,
            None,
            Some("01ff0000-0000-7000-8000-000000000123"),
            Some(images::SaveOwnerGuard { owner: &main_owner, allow_claim_unowned: true }),
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(v1, 1);

        // 3. Background retry must claim S3 cleanly (NOT delete v1).
        let pinned: PinnedImagesMap = Arc::new(Mutex::new(PinnedImagesState::default()));
        let active = ActiveJobs::new(1);
        let in_flight = Arc::new(AtomicBool::new(false));
        thread::scope(|scope| {
            spawn_unsynced_retry(scope, &s3, &host, &active, &pinned, &in_flight);
        });
        assert!(images::list_unsynced_images(&host).is_empty());
        assert_eq!(
            s3_sync::inspect_remote_image_owner(&s3, GuestOs::Linux, &img).map_err(|e| e.to_string())?,
            images::LocalImageOwnership::Owned(main_owner)
        );
        Ok(())
    }
}
