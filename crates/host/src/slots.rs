//! Bounded in-memory active-jobs table. Waiting jobs stay in GitHub.

use std::collections::HashMap;
use std::slice::Iter;

use crate::github::QueuedJob;
use crate::image_name::ImageName;
use crate::os::GuestOs;

#[derive(Debug, PartialEq, Eq)]
enum ActiveRun {
    Preparing,
    Running {
        run_id: String,
        #[cfg(any(feature = "s3", test))]
        start_from: Option<(GuestOs, ImageName)>,
        save_as: Option<(GuestOs, ImageName)>,
    },
}

/// Tracks up to `capacity` active GitHub jobs by `job_id`, mapping each running worker to its
/// `run_id` and optional `(GuestOs, ImageName)` save target so capacity, deduplication, live-run
/// recovery exclusion, active-writer hold, and completion validation share one source of truth.
pub struct ActiveJobs {
    capacity: usize,
    jobs: HashMap<u64, ActiveRun>,
}

impl ActiveJobs {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            jobs: HashMap::with_capacity(capacity),
        }
    }

    pub fn has_free_slot(&self) -> bool {
        self.jobs.len() < self.capacity
    }

    /// Claims the next unassigned job from the current poll, in the order given by `order_jobs`.
    /// A full host leaves the iterator untouched.
    pub fn claim_next<'a>(&mut self, jobs: &mut Iter<'a, QueuedJob>) -> Option<&'a QueuedJob> {
        if self.jobs.len() >= self.capacity {
            return None;
        }
        for job in jobs {
            if self.jobs.contains_key(&job.job_id) {
                continue;
            }
            self.jobs.insert(job.job_id, ActiveRun::Preparing);
            return Some(job);
        }
        None
    }

    /// Transitions a claimed job from `Preparing` to `Running` once its worker spawns.
    pub fn mark_running(
        &mut self,
        job_id: u64,
        run_id: String,
        #[cfg(any(feature = "s3", test))] start_from: Option<(GuestOs, ImageName)>,
        save_as: Option<(GuestOs, ImageName)>,
    ) -> bool {
        if self.contains_run_id(&run_id) {
            return false;
        }
        let Some(entry) = self.jobs.get_mut(&job_id) else {
            return false;
        };
        if *entry != ActiveRun::Preparing {
            return false;
        }
        *entry = ActiveRun::Running {
            run_id,
            #[cfg(any(feature = "s3", test))]
            start_from,
            save_as,
        };
        true
    }

    /// Releases a claimed job that failed or was skipped before its worker thread started.
    pub fn release_preparing(&mut self, job_id: u64) -> bool {
        if !matches!(self.jobs.get(&job_id), Some(ActiveRun::Preparing)) {
            return false;
        }
        self.jobs.remove(&job_id);
        true
    }

    /// Validates BOTH `job_id` and `run_id` against the active table and removes the entry only
    /// when they match. A stale or mismatched completion leaves the table untouched.
    pub fn complete(&mut self, job_id: u64, run_id: &str) -> bool {
        let matches_active = matches!(
            self.jobs.get(&job_id),
            Some(ActiveRun::Running { run_id: active, .. }) if active == run_id
        );
        if !matches_active {
            return false;
        }
        self.jobs.remove(&job_id);
        true
    }

    /// Returns `true` when `run_id` belongs to a live worker thread (excluded from recovery).
    pub fn contains_run_id(&self, run_id: &str) -> bool {
        self.jobs
            .values()
            .any(|state| matches!(state, ActiveRun::Running { run_id: active, .. } if active == run_id))
    }

    /// Returns `true` when any currently running VM is saving `(os, name)`.
    pub fn has_active_writer(&self, os: GuestOs, name: &ImageName) -> bool {
        self.jobs
            .values()
            .any(|state| matches!(state, ActiveRun::Running { save_as: Some((o, n)), .. } if *o == os && n == name))
    }

    /// Returns `true` when any currently running VM is starting from or saving `(os, name)`.
    #[cfg(any(feature = "s3", test))]
    pub fn is_image_active(&self, os: GuestOs, name: &ImageName) -> bool {
        self.jobs.values().any(|state| {
            matches!(
                state,
                ActiveRun::Running { start_from, save_as, .. }
                    if matches!(start_from, Some((o, n)) if *o == os && n == name)
                    || matches!(save_as, Some((o, n)) if *o == os && n == name)
            )
        })
    }
}

/// GitHub's UTC timestamps sort chronologically as text. Use the unique job ID for ties.
pub fn order_jobs(jobs: &mut [QueuedJob]) {
    jobs.sort_unstable_by(|a, b| (&a.created_at, a.job_id).cmp(&(&b.created_at, b.job_id)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(repo: &str, job_id: u64, created_at: &str) -> QueuedJob {
        QueuedJob {
            repo: repo.to_owned(),
            run_id: 1,
            job_id,
            created_at: created_at.to_owned(),
            job_name: String::from("Build Linux"),
            event: String::from("push"),
            head_branch: String::from("main"),
            head_sha: String::from("abc123"),
            is_fork: false,
            labels: vec![String::from("rask"), String::from("rask-from=base")],
        }
    }

    // Two slots claim the oldest jobs across repos, deduplicate repeated polls, track live run IDs
    // for recovery exclusion, and refill immediately once a job completes.
    #[test]
    fn two_slots_take_oldest_across_repos_and_refill_from_a_fresh_poll() -> Result<(), String> {
        let mut jobs = [
            job("game-a", 2, "2026-11-22T10:02:00Z"),
            job("game-a", 3, "2026-11-22T10:01:00Z"),
            job("game-b", 1, "2026-11-22T10:00:00Z"),
        ];
        order_jobs(&mut jobs);
        let mut snapshot = jobs.iter();
        let mut active = ActiveJobs::new(2);

        let oldest = active.claim_next(&mut snapshot).ok_or("expected an assignment for the oldest job")?;
        assert_eq!(oldest.repo, "game-b");
        assert_eq!(oldest.job_id, 1);
        assert!(active.mark_running(oldest.job_id, String::from("run-1"), None, None));
        assert!(active.contains_run_id("run-1"));

        let next = active.claim_next(&mut snapshot).ok_or("expected an assignment for the next job")?;
        assert_eq!(next.job_id, 3);
        assert!(active.mark_running(next.job_id, String::from("run-3"), None, None));
        assert!(active.contains_run_id("run-3"));
        assert!(!active.has_free_slot());

        // A full table leaves the poll iterator untouched.
        assert!(active.claim_next(&mut snapshot).is_none());
        assert_eq!(snapshot.len(), 1);

        let mut repeated_poll = jobs.iter();
        assert!(active.claim_next(&mut repeated_poll).is_none());

        assert!(active.complete(1, "run-1"));
        assert!(!active.contains_run_id("run-1"));
        assert!(active.contains_run_id("run-3"));
        assert!(active.has_free_slot());

        // GitHub still reports job 3 as queued. Its active entry must win (deduplication).
        let mut fresh_jobs = jobs.iter();
        assert_eq!(fresh_jobs.next().map(|job| job.job_id), Some(1));
        let waiting = active.claim_next(&mut fresh_jobs).ok_or("expected the waiting job to take the freed slot")?;
        assert_eq!(waiting.job_id, 2);
        assert!(active.mark_running(waiting.job_id, String::from("run-2"), None, None));

        assert!(active.complete(3, "run-3"));
        assert!(active.complete(2, "run-2"));
        assert!(active.has_free_slot());
        Ok(())
    }

    // Stale or mismatched completions (wrong run_id, unknown job_id, preparing job, or duplicate
    // completion) are rejected without disturbing active entries or capacity.
    #[test]
    fn stale_completion_is_rejected_without_freeing_active_job() -> Result<(), String> {
        let jobs = [job("game-a", 10, "2026-11-22T10:00:00Z"), job("game-a", 11, "2026-11-22T10:01:00Z")];
        let mut iter = jobs.iter();
        let mut active = ActiveJobs::new(2);

        let first = active.claim_next(&mut iter).ok_or("expected job 10")?;
        assert_eq!(first.job_id, 10);
        // Cannot complete a job that is still Preparing.
        assert!(!active.complete(10, "run-10"));
        assert!(active.mark_running(10, String::from("run-10"), None, None));

        // Wrong run_id for active job_id must be rejected and leave job 10 active.
        assert!(!active.complete(10, "stale-run-99"));
        assert!(active.contains_run_id("run-10"));

        // Unknown job_id with an active run_id must be rejected and leave job 10 active.
        assert!(!active.complete(999, "run-10"));
        assert!(active.contains_run_id("run-10"));

        // Repeated poll still skips job 10 because it was never freed.
        let mut repeated = jobs.iter();
        let second = active.claim_next(&mut repeated).ok_or("expected job 11")?;
        assert_eq!(second.job_id, 11);
        assert!(!active.has_free_slot());

        // Matching (job_id, run_id) completes cleanly, and a duplicate replay is rejected.
        assert!(active.complete(10, "run-10"));
        assert!(!active.complete(10, "run-10"));
        assert!(!active.contains_run_id("run-10"));
        assert!(active.release_preparing(11));
        Ok(())
    }

    // Releasing a failed launch frees capacity so the next job in the same poll can start at once.
    #[test]
    fn releasing_a_failed_launch_allows_the_next_job_in_the_same_poll() -> Result<(), String> {
        let first = job("game-a", 1, "2026-11-22T10:00:00Z");
        let second = job("game-b", 2, "2026-11-22T10:00:00Z");
        let mut jobs = [second, first];
        order_jobs(&mut jobs);
        let mut snapshot = jobs.iter();
        let mut active = ActiveJobs::new(1);

        let first = active.claim_next(&mut snapshot).ok_or("expected the first job at the tied timestamp")?;
        assert_eq!(first.job_id, 1);
        assert!(!active.has_free_slot());
        assert!(active.release_preparing(first.job_id));
        assert!(active.has_free_slot());

        let second = active.claim_next(&mut snapshot).ok_or("expected the second job after failed launch")?;
        assert_eq!(second.job_id, 2);
        let img = ImageName::new("unity").map_err(|e| e.to_string())?;
        assert!(active.mark_running(second.job_id, String::from("run-2"), Some((GuestOs::Linux, img.clone())), None));
        assert!(active.is_image_active(GuestOs::Linux, &img));
        assert!(active.complete(second.job_id, "run-2"));
        assert!(!active.is_image_active(GuestOs::Linux, &img));
        assert!(active.claim_next(&mut snapshot).is_none());
        Ok(())
    }
}
