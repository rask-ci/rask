//! GitHub runner label parsing and image-save permission checks.
//!
//! Pure functions with no I/O: given a queued job's `labels` array and workflow trigger metadata,
//! decide whether it is a Rask job, what image to start from and save to, and whether saving is allowed.

use thiserror::Error;

use crate::args::StartFrom;
use crate::image_name::{ImageName, ImageNameError};
use crate::images::{ImageOwner, LocalImageOwnership};
use crate::os::GuestOs;

/// Parsed Rask settings from a GitHub job's `runs-on` labels.
#[derive(Debug, PartialEq, Eq)]
pub struct JobSpec {
    pub os: GuestOs,
    pub start_from: StartFrom,
    pub save_as: Option<ImageName>,
    pub timeout_minutes: Option<u32>,
}

/// Outcome of inspecting a queued job's `runs-on` labels.
#[derive(Debug, PartialEq, Eq)]
pub enum LabelParse {
    /// The job does not carry the `rask` marker label; ignore it.
    NotRask,
    /// The job carries `rask`, and its `rask-*` labels were parsed (or rejected).
    Rask(Result<JobSpec, LabelError>),
}

/// Why a job's `rask-*` labels were rejected (shown to the developer in the failed Check Run).
#[derive(Debug, PartialEq, Eq, Error)]
pub enum LabelError {
    #[error("Missing required label 'rask-os=linux' or 'rask-os=windows'. Add it to runs-on (for example: runs-on: [self-hosted, rask, rask-os=linux, rask-from=base]).")]
    MissingOs,
    #[error("Invalid OS in label '{0}'. Use lowercase 'rask-os=linux' or 'rask-os=windows'.")]
    BadOs(String),
    #[error("Missing required label 'rask-from=base' or 'rask-from=NAME'. Add it to runs-on (for example: runs-on: [self-hosted, rask, rask-os=linux, rask-from=base]).")]
    MissingStartFrom,
    #[error("Label '{0}' was given more than once in runs-on. Keep only one.")]
    Repeated(&'static str),
    #[error("Invalid image name in label '{label}': {error}")]
    BadImageName {
        label: String,
        #[source]
        error: ImageNameError,
    },
    #[error("Invalid timeout in label '{0}'. Use a whole number of minutes from 1 up (for example: rask-timeout=60).")]
    BadTimeout(String),
    #[error("Unknown Rask label '{0}'. Allowed labels are: rask, rask-os=linux|windows, rask-from=base|NAME, rask-save=NAME, rask-timeout=MINUTES.")]
    UnknownRaskLabel(String),
}

/// Why a job that asked for `rask-save=NAME` is not allowed to save an image.
#[derive(Debug, PartialEq, Eq, Error)]
pub enum SaveDenied {
    #[error("Saving an image (rask-save=...) is not allowed on '{0}' runs. Only push, schedule, and workflow_dispatch runs may save images.")]
    DisallowedEvent(String),
    #[error("Saving an image (rask-save=...) is not allowed from a fork repository.")]
    Fork,
    #[error("Saving an image (rask-save=...) requires a branch ref (empty head_branch). Push or dispatch directly from a branch instead.")]
    MissingBranch,
    #[error(
        "Image '{os}/{image}' is owned by '{owner}' and cannot be overwritten from '{caller}'. To fix: save to a new image name (for example rask-save={image}-<feature>), or delete the existing image with 'rask-host images delete {os}/{image}' (and '--remote' if using S3) first."
    )]
    OwnedByOther {
        os: GuestOs,
        image: String,
        owner: ImageOwner,
        caller: ImageOwner,
    },
    #[error(
        "Image '{os}/{image}' was created locally without a GitHub branch owner and can only be claimed from default branch '{default_branch}' (not '{caller}'). To fix: save to a new image name, or run the workflow from '{default_branch}'."
    )]
    UnownedRequiresDefaultBranch {
        os: GuestOs,
        image: String,
        caller: ImageOwner,
        default_branch: String,
    },
}

/// Parses a GitHub job's `runs-on` labels into a `JobSpec`.
pub fn parse_job_labels(labels: &[String]) -> LabelParse {
    let mut is_rask = false;
    for label in labels {
        if label == "rask" {
            is_rask = true;
            break;
        }
    }
    if !is_rask {
        return LabelParse::NotRask;
    }

    let mut os: Option<GuestOs> = None;
    let mut start_from: Option<StartFrom> = None;
    let mut save_as: Option<ImageName> = None;
    let mut timeout_minutes: Option<u32> = None;

    for label in labels {
        if label == "rask" || !label.starts_with("rask-") {
            continue;
        }

        if let Some(value) = label.strip_prefix("rask-os=") {
            if os.is_some() {
                return LabelParse::Rask(Err(LabelError::Repeated("rask-os=")));
            }
            match GuestOs::parse(value) {
                Some(parsed) => os = Some(parsed),
                None => {
                    return LabelParse::Rask(Err(LabelError::BadOs(label.clone())));
                }
            }
            continue;
        }

        if let Some(value) = label.strip_prefix("rask-from=") {
            if start_from.is_some() {
                return LabelParse::Rask(Err(LabelError::Repeated("rask-from=")));
            }
            if value == "base" {
                start_from = Some(StartFrom::Base);
            } else {
                match ImageName::new(value) {
                    Ok(name) => start_from = Some(StartFrom::Image(name)),
                    Err(error) => {
                        return LabelParse::Rask(Err(LabelError::BadImageName { label: label.clone(), error }));
                    }
                }
            }
            continue;
        }

        if let Some(value) = label.strip_prefix("rask-save=") {
            if save_as.is_some() {
                return LabelParse::Rask(Err(LabelError::Repeated("rask-save=")));
            }
            match ImageName::new(value) {
                Ok(name) => save_as = Some(name),
                Err(error) => {
                    return LabelParse::Rask(Err(LabelError::BadImageName { label: label.clone(), error }));
                }
            }
            continue;
        }

        if let Some(value) = label.strip_prefix("rask-timeout=") {
            if timeout_minutes.is_some() {
                return LabelParse::Rask(Err(LabelError::Repeated("rask-timeout=")));
            }
            match value.parse::<u32>() {
                Ok(minutes) if minutes >= 1 => timeout_minutes = Some(minutes),
                Ok(_) | Err(_) => {
                    return LabelParse::Rask(Err(LabelError::BadTimeout(label.clone())));
                }
            }
            continue;
        }

        return LabelParse::Rask(Err(LabelError::UnknownRaskLabel(label.clone())));
    }

    let os = match os {
        Some(value) => value,
        None => return LabelParse::Rask(Err(LabelError::MissingOs)),
    };

    let start_from = match start_from {
        Some(value) => value,
        None => return LabelParse::Rask(Err(LabelError::MissingStartFrom)),
    };

    LabelParse::Rask(Ok(JobSpec {
        os,
        start_from,
        save_as,
        timeout_minutes,
    }))
}

/// Checks trigger-level save eligibility before consulting image ownership:
/// must be `push`, `schedule`, or `workflow_dispatch`, not a fork, and on a non-empty branch.
pub fn check_save_trigger(event: &str, branch: &str, is_fork: bool) -> Result<(), SaveDenied> {
    let event_ok = event == "push" || event == "schedule" || event == "workflow_dispatch";
    if !event_ok {
        return Err(SaveDenied::DisallowedEvent(event.to_owned()));
    }
    if is_fork {
        return Err(SaveDenied::Fork);
    }
    if branch.is_empty() {
        return Err(SaveDenied::MissingBranch);
    }
    Ok(())
}

/// Checks whether a workflow run on `caller` (`(org/repo, branch)`) may save `image_name` given
/// its current ownership state (`NotPresent`, `Unowned` from local CLI, or `Owned(owner)`).
///
/// Rules:
/// - Trigger must be non-fork `push`, `schedule`, or `workflow_dispatch` on a real branch.
/// - `NotPresent`: any allowed branch may create a brand-new image name and becomes its owner.
/// - `Owned(owner)`: only `caller == owner` may save new versions; any other branch is refused.
/// - `Unowned`: CLI-seeded images without a GitHub owner may only be claimed from `default_branch`.
pub fn check_save_allowed(
    event: &str,
    caller: &ImageOwner,
    is_fork: bool,
    default_branch: &str,
    os: GuestOs,
    image_name: &str,
    target_owner: &LocalImageOwnership,
) -> Result<(), SaveDenied> {
    check_save_trigger(event, &caller.branch, is_fork)?;
    match target_owner {
        LocalImageOwnership::NotPresent => Ok(()),
        LocalImageOwnership::Owned(owner) => {
            if owner == caller {
                Ok(())
            } else {
                Err(SaveDenied::OwnedByOther {
                    os,
                    image: image_name.to_owned(),
                    owner: owner.clone(),
                    caller: caller.clone(),
                })
            }
        }
        LocalImageOwnership::Unowned => {
            if caller.branch == default_branch {
                Ok(())
            } else {
                Err(SaveDenied::UnownedRequiresDefaultBranch {
                    os,
                    image: image_name.to_owned(),
                    caller: caller.clone(),
                    default_branch: default_branch.to_owned(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push((*item).to_owned());
        }
        out
    }

    // Jobs without the `rask` label are ignored.
    #[test]
    fn non_rask_jobs_are_ignored() {
        let labels = strings(&["ubuntu-latest"]);
        assert_eq!(parse_job_labels(&labels), LabelParse::NotRask);

        let labels = strings(&["self-hosted", "linux", "rask-from=base"]);
        assert_eq!(parse_job_labels(&labels), LabelParse::NotRask);
    }

    // Valid Rask label combinations parse cleanly for both Linux and Windows.
    #[test]
    fn valid_rask_labels_parse() -> Result<(), String> {
        let labels = strings(&["self-hosted", "rask", "rask-os=linux", "rask-from=linux-client", "rask-save=linux-client", "rask-timeout=90"]);
        let spec = match parse_job_labels(&labels) {
            LabelParse::Rask(Ok(spec)) => spec,
            LabelParse::NotRask => return Err(String::from("expected Rask, got NotRask")),
            LabelParse::Rask(Err(error)) => return Err(format!("unexpected error: {error}")),
        };
        let expected_name = ImageName::new("linux-client").map_err(|e| e.to_string())?;
        assert_eq!(spec.os, GuestOs::Linux);
        assert_eq!(spec.start_from, StartFrom::Image(expected_name.clone()));
        assert_eq!(spec.save_as, Some(expected_name));
        assert_eq!(spec.timeout_minutes, Some(90));

        let win_labels = strings(&["self-hosted", "rask", "rask-os=windows", "rask-from=base"]);
        let win_spec = match parse_job_labels(&win_labels) {
            LabelParse::Rask(Ok(spec)) => spec,
            LabelParse::NotRask => return Err(String::from("expected Rask, got NotRask")),
            LabelParse::Rask(Err(error)) => return Err(format!("unexpected error: {error}")),
        };
        assert_eq!(win_spec.os, GuestOs::Windows);
        assert_eq!(win_spec.start_from, StartFrom::Base);
        assert_eq!(win_spec.save_as, None);
        assert_eq!(win_spec.timeout_minutes, None);
        Ok(())
    }

    // Invalid, missing, repeated, or misspelled `rask-*` labels return clear errors.
    #[test]
    fn invalid_rask_labels_are_refused() -> Result<(), String> {
        let cases: [(&[&str], &str); 13] = [
            (&["self-hosted", "rask"], "Missing required label 'rask-os=linux'"),
            (&["self-hosted", "rask", "rask-from=base"], "Missing required label 'rask-os=linux'"),
            (&["self-hosted", "rask", "rask-os=linux"], "Missing required label 'rask-from=base'"),
            (&["rask", "rask-os=macos", "rask-from=base"], "Invalid OS in label 'rask-os=macos'"),
            (&["rask", "rask-os=Linux", "rask-from=base"], "Invalid OS in label 'rask-os=Linux'"),
            (&["rask", "rask-os=", "rask-from=base"], "Invalid OS in label 'rask-os='"),
            (&["rask", "rask-os=linux", "rask-os=windows", "rask-from=base"], "Label 'rask-os=' was given more than once"),
            (&["rask", "rask-os=linux", "rask-from=base", "rask-from=other"], "more than once"),
            (&["rask", "rask-os=linux", "rask-from=base", "rask-save=base"], "Invalid image name"),
            (&["rask", "rask-os=linux", "rask-from=../escape"], "Invalid image name"),
            (&["rask", "rask-os=linux", "rask-from=base", "rask-timeout=0"], "Invalid timeout"),
            (&["rask", "rask-os=linux", "rask-from=base", "rask-timeout=abc"], "Invalid timeout"),
            (&["rask", "rask-os=linux", "rask-from=base", "rask-sav=foo"], "Unknown Rask label 'rask-sav=foo'"),
        ];
        for (items, expected) in cases {
            let labels = strings(items);
            let message = match parse_job_labels(&labels) {
                LabelParse::Rask(Err(error)) => error.to_string(),
                LabelParse::NotRask => {
                    return Err(format!("expected error for {items:?}, got NotRask"));
                }
                LabelParse::Rask(Ok(spec)) => {
                    return Err(format!("expected error for {items:?}, got {spec:?}"));
                }
            };
            assert!(message.contains(expected), "{items:?}: expected '{expected}' in '{message}'");
        }
        Ok(())
    }

    // Save permission enforces allowed events, no forks, real branches, and per-image `(repo, branch)` ownership.
    #[test]
    fn save_permission_rules_enforce_per_image_branch_ownership() {
        let mk_owner = |repo: &str, branch: &str| ImageOwner {
            repo: repo.to_owned(),
            branch: branch.to_owned(),
        };
        let main_owner = mk_owner("studio/game", "main");
        let unity7_owner = mk_owner("studio/game", "feature/upgrade-unity-7");
        let other_repo_main = mk_owner("studio/other", "main");
        fn check(event: &str, caller: &ImageOwner, fork: bool, img: &str, ownership: &LocalImageOwnership) -> Result<(), SaveDenied> {
            check_save_allowed(event, caller, fork, "main", GuestOs::Linux, img, ownership)
        }

        // Any allowed non-fork branch may create a brand-new image name or update its own.
        assert_eq!(check("push", &main_owner, false, "game-main", &LocalImageOwnership::NotPresent), Ok(()));
        assert_eq!(check("push", &unity7_owner, false, "unity-7-cache", &LocalImageOwnership::NotPresent), Ok(()));
        assert_eq!(check("schedule", &unity7_owner, false, "unity-7-cache", &LocalImageOwnership::Owned(unity7_owner.clone())), Ok(()));
        assert_eq!(check("workflow_dispatch", &main_owner, false, "game-main", &LocalImageOwnership::Owned(main_owner.clone())), Ok(()));

        // Repo comparison is ASCII case-insensitive (matching GitHub); branch stays case-sensitive.
        let owned_main = LocalImageOwnership::Owned(main_owner.clone());
        assert_eq!(check("push", &mk_owner("Studio/Game", "main"), false, "game-main", &owned_main), Ok(()));
        assert!(matches!(check("push", &mk_owner("studio/game", "Main"), false, "game-main", &owned_main), Err(SaveDenied::OwnedByOther { .. })));

        // Existing owned image cannot be overwritten by a different branch or different repo.
        assert_eq!(
            check("push", &unity7_owner, false, "game-main", &owned_main),
            Err(SaveDenied::OwnedByOther {
                os: GuestOs::Linux,
                image: String::from("game-main"),
                owner: main_owner.clone(),
                caller: unity7_owner.clone(),
            })
        );
        assert_eq!(
            check("push", &other_repo_main, false, "game-main", &owned_main),
            Err(SaveDenied::OwnedByOther {
                os: GuestOs::Linux,
                image: String::from("game-main"),
                owner: main_owner.clone(),
                caller: other_repo_main,
            })
        );

        // Unowned (CLI-seeded) images may be claimed only by the default branch.
        assert_eq!(check("push", &main_owner, false, "seeded", &LocalImageOwnership::Unowned), Ok(()));
        assert_eq!(
            check("push", &unity7_owner, false, "seeded", &LocalImageOwnership::Unowned),
            Err(SaveDenied::UnownedRequiresDefaultBranch {
                os: GuestOs::Linux,
                image: String::from("seeded"),
                caller: unity7_owner,
                default_branch: String::from("main"),
            })
        );

        // PRs, forks, and empty branches are always refused.
        assert_eq!(check("pull_request", &main_owner, false, "game-main", &LocalImageOwnership::NotPresent), Err(SaveDenied::DisallowedEvent(String::from("pull_request"))));
        assert_eq!(check("push", &main_owner, true, "game-main", &LocalImageOwnership::NotPresent), Err(SaveDenied::Fork));
        assert_eq!(check("push", &mk_owner("studio/game", ""), false, "game-main", &LocalImageOwnership::NotPresent), Err(SaveDenied::MissingBranch));
    }
}
