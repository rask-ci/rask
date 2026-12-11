//! One run: a folder for the run, Disk 1 (`state.<ext>`, a CoW clone
//! of the base or an existing image), Disk 2 (`job.<ext>`, discarded ephemeral job disk), the
//! hypervisor, and the result read from the console log. A passing run with `--save-as` moves
//! its `state.<ext>` disk into the images folder. The run folder is `runs/<run-id>/` in the
//! data folder. Every run deletes its disks when it ends (pass, fail, timeout or crash) and keeps
//! its logs (`console.log`, `vm.json`, `qemu.log`).

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Gid, Mode, OFlags, Uid, chown, fchown};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, WaitOptions, geteuid, getpid, pidfd_open, waitpid};
use thiserror::Error;

use crate::args::StartFrom;
use crate::github::{GithubClient, JobPickupState, RunnerBusyState};
use crate::image_name::ImageName;
use crate::images::{self, ImageOwner, ImagesError, SaveOwnerGuard};
use crate::log;
use crate::network::{self, NetworkError};
use crate::os::GuestOs;
use crate::os_sys::{self, QemuIsolation};
use crate::qemu::{self, QemuError, QemuLandlockPaths, QemuLaunchConfig, WindowsJobInputs, WindowsJobPayload};
use crate::resources::{self, RunResources};
use crate::result::{JobResult, read_result};
use crate::setup::{HostSetup, JailerSetup, RunRuntime, Setup, StartDisk, VmCredentials, WindowsTools};
use crate::storage::{LocalBtrfs, PreparedDisk, SaveOptions, StorageError, StorageProvider};

/// The Linux ephemeral job disk is a sparse file holding `run.sh`, `machine-id`, `env`, optional
/// `files/`, and whatever logs the job writes under `/mnt/job`.
const JOB_DISK_BYTES: u64 = 256 * 1024 * 1024;

/// Bounds for copying optional `--files DIR` into the job disk staging area.
const MAX_FILES_DEPTH: u32 = 32;
const MAX_FILES_ENTRIES: usize = 10_000;
/// Cumulative byte caps for `--files DIR` leaving headroom for filesystem metadata and logs
/// inside the 256 MiB Linux ext4 job disk and 64 MiB Windows FAT32 job disk.
pub(crate) const MAX_LINUX_FILES_BYTES: u64 = 192 * 1024 * 1024;
pub(crate) const MAX_WINDOWS_FILES_BYTES: u64 = 48 * 1024 * 1024;

/// The time limit of a run, in minutes: the default, and the most a request can ask for.
const DEFAULT_TIMEOUT_MINUTES: u32 = 6 * 60;
const MAX_TIMEOUT_MINUTES: u32 = 24 * 60;

/// The most the VM's console may write to `console.log`. The job writes to the console, so without a limit one job
/// could fill the host's disk; past it the host kills the VM. The serial console is slow (measured: about 100 KB/s,
/// Firecracker's serial console writes at roughly 100 KB/s, so a 24 hour run writes about 9 GB at most; 4 GiB is far above a real job's
/// output and still bounds the harm.
const CONSOLE_MAX_MIB: u64 = 4096;
const CONSOLE_MAX_BYTES: u64 = CONSOLE_MAX_MIB * 1024 * 1024;

/// While it waits for Firecracker, the host looks at the size of `console.log` at least this often.
const CHECK_EVERY: Duration = Duration::from_secs(1);

/// In GitHub mode, how often the host checks whether a queued job was cancelled or taken elsewhere
/// before our JIT runner picked it up. Once our runner picks up the job, polling stops.
const GITHUB_JOB_CHECK_EVERY: Duration = Duration::from_secs(30);

/// Maximum time to wait for `jailer --new-pid-ns` to finish launching Firecracker and exit.
const JAILER_LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Concrete per-VM cgroup v2 `pids.max` cap (Firecracker uses ~1 thread per vCPU plus a handful of VMM threads).
const CGROUP_PIDS_MAX: &str = "pids.max=256";

/// Enables `PR_SET_CHILD_SUBREAPER` so orphaned Firecracker processes spawned by `jailer --new-pid-ns`
/// reparent directly to `rask-host`, preventing PID reuse before reaping and exposing their real exit status.
pub fn enable_child_subreaper() -> Result<(), String> {
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))
        .map_err(|error| format!("ERROR: cannot enable PR_SET_CHILD_SUBREAPER: {error}. To fix: check kernel support for prctl(PR_SET_CHILD_SUBREAPER)."))
}

/// CPU and RAM allocated to one Firecracker VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmSize {
    pub vcpus: u32,
    pub memory_mib: u32,
}

impl VmSize {
    /// Default VM size (12 GiB avoids the 8 GiB `il2cpp` OOM on cold Unity builds).
    pub const DEFAULT: Self = Self { vcpus: 4, memory_mib: 12_288 };
}

const DEFAULT_HOST_IP: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 1);
const DEFAULT_GUEST_IP: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 2);

/// Host paths for Firecracker's 2-disk `vm.json` (used directly when `--no-jailer` is set).
struct VmConfigPaths<'a> {
    kernel: &'a Path,
    state: &'a Path,
    job: &'a Path,
}

/// Renders Firecracker's 2-disk `vm.json` in one pass. Picks chroot-relative
/// paths when jailed or validated host paths otherwise; single-pass `format!` avoids sequential
/// `.replace(...)` placeholder collisions. `ip=...` gives the VM its `/30` address on `tap0`, and
/// `reboot=k` makes init's reboot end the VM.
fn render_vm_config(is_jailed: bool, paths: &VmConfigPaths<'_>, vm_size: VmSize, host_ip: Ipv4Addr, guest_ip: Ipv4Addr) -> Result<String, RunError> {
    let (kernel, state, job) = if is_jailed {
        ("/vmlinux", "/state.ext4", "/job.ext4")
    } else {
        (json_path(paths.kernel)?, json_path(paths.state)?, json_path(paths.job)?)
    };
    let guest_mac = guest_mac_for_ip(guest_ip);
    let vcpus = vm_size.vcpus;
    let memory = vm_size.memory_mib;
    Ok(format!(
        r#"{{ "boot-source": {{ "kernel_image_path": "{kernel}",
                   "boot_args": "console=ttyS0 reboot=k panic=1 ip={guest_ip}::{host_ip}:255.255.255.252::eth0:off" }},
  "drives": [ {{ "drive_id": "state", "path_on_host": "{state}", "is_root_device": true, "is_read_only": false }},
              {{ "drive_id": "job", "path_on_host": "{job}", "is_root_device": false, "is_read_only": false }} ],
  "machine-config": {{ "vcpu_count": {vcpus}, "mem_size_mib": {memory} }},
  "network-interfaces": [ {{ "iface_id": "eth0", "host_dev_name": "tap0", "guest_mac": "{guest_mac}" }} ] }}
"#
    ))
}

fn guest_mac_for_ip(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("06:00:{a:02X}:{b:02X}:{c:02X}:{d:02X}")
}

/// An image version that a run saved.
#[derive(Debug)]
pub struct Saved {
    pub name: String,
    pub version: u64,
    #[cfg(feature = "s3")]
    pub parent_disk: PathBuf,
    #[cfg(feature = "s3")]
    pub parent_state: Option<PathBuf>,
    #[cfg(feature = "s3")]
    pub parent_chunks: Option<PathBuf>,
}

/// A run that finished with a result from the job.
#[derive(Debug)]
pub struct Done {
    pub result: JobResult,
    pub run_folder: PathBuf,
    /// `None` when nothing was saved: no `--save-as`, or the job did not pass.
    pub saved: Option<Saved>,
}

/// Something went wrong in Rask's own part of the run (not the customer's job). Each variant says what is
/// wrong, where, and how to fix it.
/// Messages that send a person to `console.log` say `less`, never `cat`: the job wrote that file, and a terminal would
/// run any control codes in it (clear the screen, draw fake lines); `less` shows them as text.
#[derive(Debug, Error)]
pub enum RunError {
    #[error(transparent)]
    Images(#[from] ImagesError),
    #[error("ERROR: cannot allocate a run ID in {}: {why}. To fix: check the host clock and Linux random source, then retry the build.", path.display())]
    RunId { path: PathBuf, why: String },
    #[error("ERROR: cannot {action} {}: {error}. To fix: check that the path exists, that this user may write there, and that the disk has free space.", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: cannot clone {} to {}: {errno}. To fix: the data folder must be on btrfs, with no other filesystem mounted inside it, because every disk is cloned with a reflink; check with: findmnt -T {}", from.display(), to.display(), from.display())]
    Clone {
        from: PathBuf,
        to: PathBuf,
        #[source]
        errno: Errno,
    },
    #[error("ERROR: the path {} cannot go into Firecracker's configuration: it is not plain text, or it holds a quote, a backslash or a control character. To fix: use a data folder whose path has none of them.", .0.display())]
    UnsafePath(PathBuf),
    #[error("ERROR: mkfs.ext4 could not make the disk {}: {why}. To fix: install e2fsprogs (mkfs.ext4); if it is installed, put the folder that holds mkfs.ext4 (often /usr/sbin) on PATH; and check the free space of the data folder.", disk.display())]
    Mkfs { disk: PathBuf, why: String },
    #[error("ERROR: cannot start {}: {error}. To fix: check that the link {} points at a working firecracker program.", program.display(), program.display())]
    Firecracker {
        program: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: the VM wrote more than {max_mib} MiB to its console, so the host killed it: a job that prints without end would fill the host's disk. This is a Rask failure, not a result of the job. To fix: make the job print less, and send big logs to a file on the job disk (/mnt/job/out); look at the start of {} with `less`; the logs in the run folder are kept.", console_log.display())]
    ConsoleTooBig { max_mib: u64, console_log: PathBuf },
    #[error("ERROR: the VM ran longer than the time limit of {minutes} minutes, so the host killed it. This is a Rask failure, not a result of the job. To fix: if the job needs longer, pass --timeout MINUTES (at most {MAX_TIMEOUT_MINUTES}); read {} with `less` to see how far it got; the logs in the run folder are kept.", console_log.display())]
    TimedOut { minutes: u32, console_log: PathBuf },
    #[error("ERROR: GitHub job {job_id} was cancelled or taken by another runner before this VM picked it up, so the host stopped the VM to free the slot; logs in {}.", console_log.display())]
    JobGone { job_id: u64, console_log: PathBuf },
    #[error("ERROR: another rask-host process already holds {}. To fix: stop the other rask-host using this data folder before starting a new one.", path.display())]
    HostLocked { path: PathBuf },
    #[error("ERROR: the VM ended without a result: the hypervisor finished with {hypervisor}, or {} has no valid RASK-EXIT line. This is a Rask failure, not the job's. To fix: read {} with `less` and look for a RASK-INIT line from init or a hypervisor error (or qemu.log in the run folder); the logs in the run folder are kept.", console_log.display(), console_log.display())]
    NoResult { console_log: PathBuf, hypervisor: String },
    #[error(transparent)]
    Qemu(#[from] QemuError),
    #[error(transparent)]
    Network(#[from] NetworkError),
    #[error("ERROR: invalid cgroup path '{0}' in run resources. To fix: this is an internal Rask error; report it with the full log.")]
    InvalidCgroup(String),
    #[error("ERROR: this host has no {0} runtime configured. To fix: configure bases/{0}/current and the required {0} host tools, then restart rask-host.")]
    RuntimeMissing(GuestOs),
    #[error("ERROR: invalid machine id in {}: {reason}. To fix: write a non-empty 32-hex-digit id or canonical UUID in {}.", path.display(), path.display())]
    InvalidMachineId { path: PathBuf, reason: &'static str },
    #[error("ERROR: cannot stage --files entry {}: {reason}. To fix: keep only regular files and subdirectories (no symlinks) inside --files.", path.display())]
    InvalidFilesEntry { path: PathBuf, reason: String },
}

/// The `run.sh` placed on `job.ext4` for GitHub Actions jobs:
/// points the runner's `_work` folder at `/home/runner/work` and hands off to the single-use JIT runner.
const GITHUB_RUNNER_SCRIPT: &str = "\
#!/bin/sh
set -eu
ln -sfn /home/runner/work /opt/actions-runner/_work
JIT=$(cat /mnt/job/jit-config)
exec /opt/actions-runner/run.sh --jitconfig \"$JIT\"
";

/// Formats the per-job `env` file (`RASK_IMAGE_FROM` and optional `RASK_IMAGE_SAVE`).
pub fn format_job_env(image_from: &str, image_save: Option<&str>) -> String {
    match image_save {
        Some(save) => format!("RASK_IMAGE_FROM={image_from}\nRASK_IMAGE_SAVE={save}\n"),
        None => format!("RASK_IMAGE_FROM={image_from}\n"),
    }
}

/// Generates a fresh random per-job machine id via Linux `getrandom`: 32 lowercase hex chars for
/// Linux (`/etc/machine-id`) or canonical lowercase dashed UUID for Windows (`MachineGuid`).
pub fn generate_machine_id(os: GuestOs) -> io::Result<String> {
    let mut bytes = [0u8; 16];
    crate::util::fill_random(&mut bytes)?;
    let id = uuid::Uuid::from_bytes(bytes);
    match os {
        GuestOs::Linux => Ok(id.simple().to_string()),
        GuestOs::Windows => Ok(id.hyphenated().to_string()),
    }
}

/// Parses and normalizes a machine id for `os` (32-hex or canonical `8-4-4-4-12` UUID).
/// Emits 32 lowercase hex characters for Linux (`/etc/machine-id`) and a 36-character lowercase
/// dashed UUID for Windows (`MachineGuid`).
fn parse_local_machine_id(os: GuestOs, raw: &str, path: &Path) -> Result<String, RunError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RunError::InvalidMachineId {
            path: path.to_owned(),
            reason: "file is empty",
        });
    }
    if !matches!(trimmed.len(), 32 | 36) {
        return Err(RunError::InvalidMachineId {
            path: path.to_owned(),
            reason: "expected 32 hex characters or a 36-character UUID (8-4-4-4-12)",
        });
    }
    let parsed = uuid::Uuid::try_parse(trimmed).map_err(|_| RunError::InvalidMachineId {
        path: path.to_owned(),
        reason: "expected 32 hex characters or a 36-character UUID (8-4-4-4-12)",
    })?;
    match os {
        GuestOs::Linux => Ok(parsed.simple().to_string()),
        GuestOs::Windows => Ok(parsed.hyphenated().to_string()),
    }
}

/// Reads and validates a local `--machine-id FILE` override for `os`.
fn read_local_machine_id(os: GuestOs, path: &Path) -> Result<String, RunError> {
    let raw = fs::read_to_string(path).map_err(|error| RunError::Io {
        action: "read",
        path: path.to_owned(),
        error,
    })?;
    parse_local_machine_id(os, &raw, path)
}

/// What goes onto the ephemeral job disk: either a local manual script (+ optional `--files`),
/// or a GitHub single-use JIT runner configuration.
enum JobInput<'a> {
    Local {
        script: &'a Path,
        machine_id: &'a str,
        machine_id_source: &'a Path,
        env_text: &'a str,
        files_dir: Option<&'a Path>,
    },
    Github {
        jit_config: &'a str,
        machine_id: &'a str,
        env_text: &'a str,
    },
}

/// Extra jailer isolation flags used for GitHub mode.
#[derive(Clone, Copy)]
struct VmIsolation<'a> {
    netns_path: &'a Path,
    parent_cgroup: &'a str,
}

/// Hypervisor-specific runtime inputs for one VM run. Single source of truth for guest OS.
enum VmRuntime<'a> {
    Linux {
        firecracker: &'a Path,
        jailer: Option<&'a JailerSetup>,
        kernel: &'a Path,
    },
    Windows {
        tools: &'a WindowsTools,
        credentials: Option<VmCredentials>,
    },
}

impl VmRuntime<'_> {
    fn os(&self) -> GuestOs {
        match self {
            VmRuntime::Linux { .. } => GuestOs::Linux,
            VmRuntime::Windows { .. } => GuestOs::Windows,
        }
    }
}

/// Owned Disk 1 source for a prepared GitHub job: either a base disk path
/// (`StartFrom::Base`) or an already-opened image fd pinned under `.lock` (`StartFrom::Image`).
pub enum StateDiskSource {
    Base(PathBuf),
    Image(images::OpenedVersion),
}

/// Borrowed or pinned Disk 1 source cloned via btrfs `FICLONE` into `state.<ext>`.
enum VmStateSource<'a> {
    StartFrom(&'a StartFrom),
    Path(&'a Path),
    Opened(images::OpenedVersion),
}

/// Host paths and Disk 1 source for one 2-disk VM run.
struct VmTarget<'a> {
    data_dir: &'a Path,
    runtime: VmRuntime<'a>,
    isolation: Option<VmIsolation<'a>>,
    existing_run: Option<(&'a str, &'a Path)>,
    host_ip: Ipv4Addr,
    guest_ip: Ipv4Addr,
    state_source: Option<VmStateSource<'a>>,
    vm_size: VmSize,
}

/// Runs a manual local job once and returns its result. With `save_as`, a passing job's Disk 1
/// (`state.<ext>`) becomes the next version of that image; a job that did not
/// pass saves nothing.
pub fn run(setup: &Setup, save_as: Option<&ImageName>, timeout_minutes: Option<u32>) -> Result<Done, RunError> {
    let runtime = match &setup.runtime {
        RunRuntime::Linux { firecracker, jailer, kernel } => VmRuntime::Linux {
            firecracker,
            jailer: jailer.as_ref(),
            kernel,
        },
        RunRuntime::Windows { tools, credentials } => VmRuntime::Windows { tools, credentials: *credentials },
    };
    let (start_from, image_from) = match &setup.start_disk {
        StartDisk::Base(_) => (StartFrom::Base, "base"),
        StartDisk::Image(image) => (StartFrom::Image(image.name.clone()), image.name.as_str()),
    };
    let (machine_id, machine_id_source) = match &setup.machine_id {
        Some(path) => (read_local_machine_id(setup.os, path)?, path.as_path()),
        None => {
            let id = generate_machine_id(setup.os).map_err(|error| RunError::Io {
                action: "generate random machine id from",
                path: PathBuf::from("/dev/urandom"),
                error,
            })?;
            (id, Path::new("<generated-machine-id>"))
        }
    };
    let env_text = format_job_env(image_from, save_as.map(ImageName::as_str));

    let mut target = VmTarget {
        data_dir: &setup.data_dir,
        runtime,
        isolation: None,
        existing_run: None,
        host_ip: DEFAULT_HOST_IP,
        guest_ip: DEFAULT_GUEST_IP,
        state_source: Some(VmStateSource::StartFrom(&start_from)),
        vm_size: VmSize::DEFAULT,
    };
    let input = JobInput::Local {
        script: &setup.script,
        machine_id: &machine_id,
        machine_id_source,
        env_text: &env_text,
        files_dir: setup.files.as_deref(),
    };
    let outcome = run_vm(&mut target, &input, save_as, timeout_minutes, None);
    if let Err(error) = outcome.local_cleanup {
        log::err(format_args!("rask-host: warning: local disk/jail cleanup failed: {error}"));
    }
    outcome.run
}

/// Outcome of one VM run together with the explicit status of its local disk, jail, and DAC cleanup.
pub struct GithubJobOutcome {
    pub run: Result<Done, RunError>,
    pub local_cleanup: Result<(), String>,
}

/// One validated, prepared GitHub Actions job ready to boot in an isolated 2-disk VM.
pub struct PreparedJob {
    pub os: GuestOs,
    pub run_folder: PathBuf,
    pub resources: RunResources,
    pub state_source: Option<StateDiskSource>,
    pub image_from: String,
    pub save_as: Option<ImageName>,
    /// GitHub `(org/repo, branch)` owner recorded on save when `save_as` is `Some`.
    pub save_owner: Option<ImageOwner>,
    /// Whether this job runs on the repo's default branch (may claim a CLI-seeded image with no owner).
    pub allow_claim_unowned_save: bool,
    pub image_versions_keep: Option<u32>,
    /// When `true` (S3-backed host), write `N.state.json` (`synced: false`) under `.lock` before
    /// publishing `N.<ext>`, eliminating the rename-to-sidecar crash window.
    pub mark_unsynced_on_save: bool,
    pub timeout_minutes: Option<u32>,
    pub jit_config: String,
    pub machine_id: String,
    pub repo: String,
    pub job_id: u64,
    pub expected_runner_id: u64,
}

/// GitHub API context for monitoring job pickup, confirming job conclusion before save,
/// enforcing per-image branch ownership, and applying image version retention.
struct GithubJobContext<'a> {
    client: &'a mut GithubClient,
    repo: &'a str,
    job_id: u64,
    expected_runner_id: u64,
    image_versions_keep: Option<u32>,
    mark_unsynced_on_save: bool,
    save_owner: Option<&'a ImageOwner>,
    allow_claim_unowned_save: bool,
}

/// Runs one GitHub Actions job in an isolated 2-disk VM and saves Disk 1 only if BOTH the VM ended
/// cleanly (`RASK-EXIT 0`) AND GitHub reports the job's conclusion as `success` on our runner.
pub fn run_github_job(job: &mut PreparedJob, host: &HostSetup, vm_size: VmSize, client: &mut GithubClient) -> GithubJobOutcome {
    let jailer_owned: Option<JailerSetup>;
    let runtime = match job.os {
        GuestOs::Linux => {
            let Some(linux) = &host.linux else {
                return GithubJobOutcome {
                    run: Err(RunError::RuntimeMissing(GuestOs::Linux)),
                    local_cleanup: Ok(()),
                };
            };
            jailer_owned = Some(JailerSetup {
                program: linux.jailer_program.clone(),
                uid: job.resources.uid,
                gid: job.resources.gid,
            });
            VmRuntime::Linux {
                firecracker: &linux.firecracker,
                jailer: jailer_owned.as_ref(),
                kernel: &linux.kernel,
            }
        }
        GuestOs::Windows => {
            let Some(windows) = &host.windows else {
                return GithubJobOutcome {
                    run: Err(RunError::RuntimeMissing(GuestOs::Windows)),
                    local_cleanup: Ok(()),
                };
            };
            VmRuntime::Windows {
                tools: windows,
                credentials: Some(VmCredentials {
                    uid: job.resources.uid,
                    gid: job.resources.gid,
                }),
            }
        }
    };
    let Some(parent_cgroup) = job.resources.cgroup_parent() else {
        return GithubJobOutcome {
            run: Err(RunError::InvalidCgroup(job.resources.cgroup.clone())),
            local_cleanup: Ok(()),
        };
    };
    let state_base_path: PathBuf;
    let state_source = match job.state_source.take() {
        Some(StateDiskSource::Base(path)) => {
            state_base_path = path;
            VmStateSource::Path(&state_base_path)
        }
        Some(StateDiskSource::Image(opened)) => VmStateSource::Opened(opened),
        None => {
            return GithubJobOutcome {
                run: Err(RunError::Io {
                    action: "prepare state disk for",
                    path: job.run_folder.clone(),
                    error: io::Error::other("state disk source was already consumed"),
                }),
                local_cleanup: Ok(()),
            };
        }
    };
    let netns_path = network::netns_path(&job.resources);
    let env_text = format_job_env(&job.image_from, job.save_as.as_ref().map(ImageName::as_str));
    let mut target = VmTarget {
        data_dir: &host.data_dir,
        runtime,
        isolation: Some(VmIsolation {
            netns_path: &netns_path,
            parent_cgroup,
        }),
        existing_run: Some((&job.resources.run_id, &job.run_folder)),
        host_ip: job.resources.host_ip,
        guest_ip: job.resources.guest_ip,
        state_source: Some(state_source),
        vm_size,
    };
    let input = JobInput::Github {
        jit_config: &job.jit_config,
        machine_id: &job.machine_id,
        env_text: &env_text,
    };
    let mut github = GithubJobContext {
        client,
        repo: &job.repo,
        job_id: job.job_id,
        expected_runner_id: job.expected_runner_id,
        image_versions_keep: job.image_versions_keep,
        mark_unsynced_on_save: job.mark_unsynced_on_save,
        save_owner: job.save_owner.as_ref(),
        allow_claim_unowned_save: job.allow_claim_unowned_save,
    };
    run_vm(&mut target, &input, job.save_as.as_ref(), job.timeout_minutes, Some(&mut github))
}

struct RunInvocation<'a> {
    run_id: String,
    run_folder: PathBuf,
    input: &'a JobInput<'a>,
    save_as: Option<&'a ImageName>,
    timeout_minutes: Option<u32>,
}

struct FinishedVmRun<'a> {
    os: GuestOs,
    run_folder: PathBuf,
    console_log: PathBuf,
    state_clone: &'a Path,
    #[cfg(feature = "s3")]
    prepared_disk: PreparedDisk,
    run_cgroup: Option<&'a str>,
    is_jailed: bool,
    minutes: u32,
    ended: Ended,
}

fn run_vm(target: &mut VmTarget<'_>, input: &JobInput<'_>, save_as: Option<&ImageName>, timeout_minutes: Option<u32>, github: Option<&mut GithubJobContext<'_>>) -> GithubJobOutcome {
    let (run_id, run_folder) = match target.existing_run {
        Some((id, folder)) => (id.to_owned(), folder.to_owned()),
        None => match make_run_folder(target.data_dir) {
            Ok(created) => created,
            Err(error) => {
                return GithubJobOutcome {
                    run: Err(error),
                    local_cleanup: Ok(()),
                };
            }
        },
    };
    log::info(format_args!("rask-host: run folder {}", run_folder.display()));
    let invocation = RunInvocation {
        run_id,
        run_folder,
        input,
        save_as,
        timeout_minutes,
    };

    match target.runtime {
        VmRuntime::Linux { firecracker, jailer, kernel } => run_linux_vm(target, firecracker, jailer, kernel, invocation, github),
        VmRuntime::Windows { tools, credentials } => run_windows_vm(target, tools, credentials, invocation, github),
    }
}

fn prepare_state_disk(target: &mut VmTarget<'_>, state_clone: &Path) -> Result<(LocalBtrfs, PreparedDisk), RunError> {
    let Some(state_source) = target.state_source.take() else {
        return Err(RunError::Io {
            action: "prepare state disk for",
            path: state_clone.to_owned(),
            error: io::Error::other("missing state disk source"),
        });
    };
    let local_store = LocalBtrfs::new(target.data_dir.to_owned());
    let prepared_disk = clone_state_source(target.data_dir, target.runtime.os(), state_source, state_clone, &local_store)?;
    Ok((local_store, prepared_disk))
}

fn run_linux_vm(target: &mut VmTarget<'_>, firecracker: &Path, jailer: Option<&JailerSetup>, kernel: &Path, inv: RunInvocation<'_>, mut github: Option<&mut GithubJobContext<'_>>) -> GithubJobOutcome {
    let run_id = &inv.run_id;
    let run_folder = inv.run_folder;
    // Where the VM's disks live while it runs: inside the jailer's chroot when jailed,
    // or directly in `run_folder` with `--no-jailer`.
    let jail_base = target.data_dir.join("jail");
    let (work_dir, jail_instance) = match jailer {
        Some(_) => {
            let exec_name = match firecracker.file_name() {
                Some(name) => name,
                None => {
                    return GithubJobOutcome {
                        run: Err(RunError::UnsafePath(firecracker.to_owned())),
                        local_cleanup: Ok(()),
                    };
                }
            };
            let instance = jail_base.join(exec_name).join(run_id);
            let root = instance.join("root");
            if let Err(error) = fs::create_dir_all(&root) {
                return GithubJobOutcome {
                    run: Err(RunError::Io {
                        action: "create the jail root folder",
                        path: root,
                        error,
                    }),
                    local_cleanup: Ok(()),
                };
            }
            (root, Some(instance))
        }
        None => (run_folder.clone(), None),
    };

    // `cleanup` deletes both disks (and the jail folder, when jailed) on every exit path (pass,
    // fail, timeout, crash, or a setup error partway through), because Disk 1 can be 100 GiB and
    // the job disk holds per-job secrets/JIT config. A saved Disk 1 is already
    // moved into `images/`, so `NotFound` is expected there.
    let state_clone = work_dir.join("state.ext4");
    let job_disk = work_dir.join("job.ext4");
    let run_cgroup = target.isolation.map(|iso| format!("{}/{run_id}", iso.parent_cgroup));
    let cleanup = DiskCleanup::new(
        target.data_dir.to_owned(),
        vec![state_clone.clone(), job_disk.clone()],
        jail_instance,
        run_cgroup.clone(),
        None,
    );

    let run = (|| -> Result<Done, RunError> {
        let (local_store, prepared_disk) = prepare_state_disk(target, &state_clone)?;
        #[cfg(not(feature = "s3"))]
        let _ = prepared_disk;
        make_job_disk(inv.input, &run_folder, &job_disk)?;

        // Build `vm.json`. Inside a jailer chroot Firecracker sees `/` as `work_dir`, so paths are
        // chroot-relative (`/vmlinux`, `/state.ext4`, `/job.ext4`); we also keep a copy in `run_folder`.
        let config_paths = VmConfigPaths {
            kernel,
            state: &state_clone,
            job: &job_disk,
        };
        let config = render_vm_config(jailer.is_some(), &config_paths, target.vm_size, target.host_ip, target.guest_ip)?;
        let vm_json_for_vm = match jailer {
            Some(jailer) => {
                let kernel_in_jail = work_dir.join("vmlinux");
                clone_or_copy(kernel, &kernel_in_jail)?;
                let vm_json_in_jail = work_dir.join("vm.json");
                write_text(&vm_json_in_jail, &config)?;
                write_text(&run_folder.join("vm.json"), &config)?;
                // Keep `work_dir` (chroot root) owned by root so `rask-vm` cannot unlink or swap
                // `state.ext4` for a symlink inside the chroot; chown only the files Firecracker opens.
                chown_jail_files(jailer, &[&kernel_in_jail, &state_clone, &job_disk, &vm_json_in_jail])?;
                PathBuf::from("/vm.json")
            }
            None => {
                let vm_json = run_folder.join("vm.json");
                write_text(&vm_json, &config)?;
                vm_json
            }
        };

        let console_log = run_folder.join("console.log");
        log::info(format_args!("rask-host: booting; the VM's console goes to {}", console_log.display()));
        let (minutes, why) = time_limit(inv.timeout_minutes);
        log::info(format_args!("rask-host: time limit {minutes} minutes ({why})"));
        let limit = Duration::from_secs(u64::from(minutes).saturating_mul(60));
        if let Some(iso) = target.isolation {
            network::ensure_cgroup_parent_ready(iso.parent_cgroup)?;
        }
        let (program_path, mut command) = build_vm_command(firecracker, jailer, target.isolation, run_id, &jail_base, &vm_json_for_vm);
        let mut watch = WatchPhase::WaitingPickup;
        let ended = boot(&program_path, &mut command, run_cgroup.as_deref(), &console_log, limit, GITHUB_JOB_CHECK_EVERY, || {
            should_abort_github(github.as_deref_mut(), &mut watch)
        })?;
        finish_vm_run(
            FinishedVmRun {
                os: target.runtime.os(),
                run_folder,
                console_log,
                state_clone: &state_clone,
                #[cfg(feature = "s3")]
                prepared_disk,
                run_cgroup: run_cgroup.as_deref(),
                is_jailed: jailer.is_some(),
                minutes,
                ended,
            },
            inv.save_as,
            github,
            &local_store,
        )
    })();

    let local_cleanup = cleanup.finish();
    GithubJobOutcome { run, local_cleanup }
}

fn run_windows_vm(target: &mut VmTarget<'_>, tools: &WindowsTools, credentials: Option<VmCredentials>, inv: RunInvocation<'_>, mut github: Option<&mut GithubJobContext<'_>>) -> GithubJobOutcome {
    let run_id = &inv.run_id;
    let run_folder = inv.run_folder;
    let state_clone = run_folder.join("state.raw");
    let job_disk = run_folder.join("job.raw");
    let ovmf_vars = run_folder.join("ovmf-vars.fd");
    let console_log = run_folder.join("console.log");
    let qemu_log = run_folder.join("qemu.log");

    let run_cgroup = target.isolation.map(|iso| format!("{}/{run_id}", iso.parent_cgroup));
    let cleanup = DiskCleanup::new(
        target.data_dir.to_owned(),
        vec![state_clone.clone(), job_disk.clone(), ovmf_vars.clone()],
        None,
        run_cgroup.clone(),
        credentials.map(|_| run_folder.clone()),
    );

    let run = (|| -> Result<Done, RunError> {
        let (local_store, prepared_disk) = prepare_state_disk(target, &state_clone)?;
        #[cfg(not(feature = "s3"))]
        let _ = prepared_disk;

        let job_sig = qemu::random_disk_signature()?;
        let (machine_id_raw, machine_id_source, env_text, payload, files_dir) = match inv.input {
            JobInput::Local {
                script,
                machine_id,
                machine_id_source,
                env_text,
                files_dir,
            } => (*machine_id, *machine_id_source, *env_text, WindowsJobPayload::Script(script), *files_dir),
            JobInput::Github { jit_config, machine_id, env_text } => (
                *machine_id,
                Path::new("<generated-machine-id>"),
                *env_text,
                WindowsJobPayload::JitConfig(jit_config),
                None,
            ),
        };
        let win_inputs = WindowsJobInputs {
            guest_ip: target.guest_ip,
            host_ip: target.host_ip,
            machine_id_raw,
            machine_id_source,
            env_text,
            payload,
            files_dir,
        };
        qemu::make_windows_job_disk(&tools.mkfs_vfat, &tools.mcopy, &run_folder, &job_disk, &win_inputs, job_sig)?;

        fs::copy(&tools.ovmf_vars, &ovmf_vars).map_err(|error| RunError::Io {
            action: "copy OVMF variables template to",
            path: ovmf_vars.clone(),
            error,
        })?;
        fs::set_permissions(&ovmf_vars, Permissions::from_mode(0o600)).map_err(|error| RunError::Io {
            action: "set permissions on",
            path: ovmf_vars.clone(),
            error,
        })?;

        // Pre-create `console.log` (serial port output) so `wait_or_kill` can stat it immediately and
        // QEMU can open it without needing write permission on `run_folder`. Close parent fd at once.
        let console_file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&console_log).map_err(|error| RunError::Io {
            action: "create",
            path: console_log.clone(),
            error,
        })?;
        drop(console_file);
        let qemu_log_out = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&qemu_log).map_err(|error| RunError::Io {
            action: "create",
            path: qemu_log.clone(),
            error,
        })?;
        let qemu_log_err = qemu_log_out.try_clone().map_err(|error| RunError::Io {
            action: "clone handle for",
            path: qemu_log.clone(),
            error,
        })?;

        // When dropping privileges, allow unprivileged QEMU to traverse `runs/` (0711, no listing)
        // and `runs/<run-id>/` (0710 root:gid, no directory writes -> prevents symlink swaps),
        // and chown ONLY the 4 files QEMU opens. `resources.json` stays 0600 root:root.
        let creds_with_kvm = match credentials {
            Some(creds) => {
                let kvm_gid = qemu::lookup_kvm_gid()?;
                let runs_parent = target.data_dir.join("runs");
                fs::set_permissions(&runs_parent, Permissions::from_mode(0o711)).map_err(|error| RunError::Io {
                    action: "set traverse permissions on",
                    path: runs_parent,
                    error,
                })?;
                chown(&run_folder, None, Some(Gid::from_raw(creds.gid))).map_err(|errno| RunError::Io {
                    action: "set group owner of",
                    path: run_folder.clone(),
                    error: io::Error::from(errno),
                })?;
                fs::set_permissions(&run_folder, Permissions::from_mode(0o710)).map_err(|error| RunError::Io {
                    action: "set traverse permissions on",
                    path: run_folder.clone(),
                    error,
                })?;
                for path in [state_clone.as_path(), job_disk.as_path(), ovmf_vars.as_path(), console_log.as_path()] {
                    set_owner(path, creds.uid, creds.gid)?;
                }
                Some((creds.uid, creds.gid, kvm_gid))
            }
            None => None,
        };

        let (netns_fd, tap_fd): (Option<OwnedFd>, OwnedFd) = match target.isolation {
            Some(iso) => {
                let ns_fd = rustix::fs::open(iso.netns_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).map_err(|errno| RunError::Io {
                    action: "open network namespace",
                    path: iso.netns_path.to_owned(),
                    error: io::Error::from(errno),
                })?;
                let tap_fd = os_sys::open_tap_in_netns(ns_fd.as_fd(), "tap0").map_err(|error| QemuError::TapOpenInNetns {
                    tap_name: String::from("tap0"),
                    netns: iso.netns_path.to_owned(),
                    error,
                })?;
                (Some(ns_fd), tap_fd)
            }
            None => {
                let tap_fd = os_sys::open_tap_current_netns("tap0").map_err(|error| QemuError::TapOpen {
                    tap_name: String::from("tap0"),
                    error,
                })?;
                (None, tap_fd)
            }
        };

        let cgroup_procs_fd: Option<OwnedFd> = match &run_cgroup {
            Some(cgroup_rel) => Some(qemu::prepare_qemu_cgroup(cgroup_rel)?),
            None => None,
        };

        let run_files = [state_clone.as_path(), job_disk.as_path(), ovmf_vars.as_path(), console_log.as_path()];
        let landlock_paths = QemuLandlockPaths {
            qemu_bin: &tools.qemu_bin,
            ovmf_code: &tools.ovmf_code,
            run_files: &run_files,
        };
        let landlock_fd = qemu::build_qemu_landlock_ruleset(&landlock_paths)?;
        if credentials.is_some() && landlock_fd.is_none() {
            return Err(RunError::Qemu(QemuError::Landlock {
                reason: String::from("host kernel does not support or has disabled Landlock LSM, which is mandatory for jailed Windows VMs"),
            }));
        }

        let guest_mac = guest_mac_for_ip(target.guest_ip);
        let launch_cfg = QemuLaunchConfig {
            qemu_bin: &tools.qemu_bin,
            ovmf_code: &tools.ovmf_code,
            run_dir: &run_folder,
            vcpus: target.vm_size.vcpus,
            memory_mib: target.vm_size.memory_mib,
            tap_raw_fd: tap_fd.as_raw_fd(),
            guest_mac: &guest_mac,
        };
        let mut command = qemu::build_qemu_command(&launch_cfg)?;
        command.stdin(Stdio::null()).stdout(qemu_log_out).stderr(qemu_log_err);

        log::info(format_args!("rask-host: booting Windows VM; console goes to {}", console_log.display()));
        let (minutes, why) = time_limit(inv.timeout_minutes);
        log::info(format_args!("rask-host: time limit {minutes} minutes ({why})"));
        let limit = Duration::from_secs(u64::from(minutes).saturating_mul(60));

        let isolation = QemuIsolation {
            tap_fd,
            netns_fd,
            cgroup_procs_fd,
            credentials: creds_with_kvm,
            landlock_fd,
        };
        let mut child = os_sys::spawn_qemu_isolated(&mut command, isolation).map_err(|error| {
            RunError::Qemu(QemuError::Spawn {
                program: tools.qemu_bin.clone(),
                error,
            })
        })?;

        let mut watch = WatchPhase::WaitingPickup;
        let ended = wait_or_kill(&mut child, limit, &console_log, CONSOLE_MAX_BYTES, GITHUB_JOB_CHECK_EVERY, || {
            should_abort_github(github.as_deref_mut(), &mut watch)
        })
        .map_err(|error| RunError::Io {
            action: "wait for",
            path: tools.qemu_bin.clone(),
            error,
        })?;

        finish_vm_run(
            FinishedVmRun {
                os: target.runtime.os(),
                run_folder,
                console_log,
                state_clone: &state_clone,
                #[cfg(feature = "s3")]
                prepared_disk,
                run_cgroup: run_cgroup.as_deref(),
                is_jailed: credentials.is_some(),
                minutes,
                ended,
            },
            inv.save_as,
            github,
            &local_store,
        )
    })();

    let local_cleanup = cleanup.finish();
    GithubJobOutcome { run, local_cleanup }
}

/// Tracks the GitHub pickup and mid-run cancellation watchdog across 30 s checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchPhase {
    /// Waiting for our JIT runner to pick up the job; aborts immediately if gone and runner is idle.
    WaitingPickup,
    /// Running our job; counts consecutive `CancelledOnOurRunner` sightings (kills on 2nd = 30 s grace).
    Running { cancel_strikes: u8 },
    /// Our runner picked up a swapped sibling job on a multi-slot host; stop polling `job_id`.
    RunningSwapped,
}

/// Pure transition for one watchdog poll observation so every branch is unit-tested.
/// Returns `true` when the host should kill the VM (`Ended::JobGone`).
fn advance_watch_phase(phase: &mut WatchPhase, job_id: u64, state: JobPickupState, check_busy: impl FnOnce() -> Option<RunnerBusyState>) -> bool {
    match *phase {
        WatchPhase::RunningSwapped => false,
        WatchPhase::WaitingPickup => match state {
            JobPickupState::StillQueued => false,
            JobPickupState::PickedUpByUs => {
                *phase = WatchPhase::Running { cancel_strikes: 0 };
                false
            }
            JobPickupState::CancelledOnOurRunner => {
                log::info(format_args!(
                    "rask-host: GitHub job {job_id} was cancelled while running; allowing one 30 s grace window for clean VM exit"
                ));
                *phase = WatchPhase::Running { cancel_strikes: 1 };
                false
            }
            JobPickupState::Gone => {
                // Multi-slot race guard: if two concurrent VMs with identical labels swap jobs,
                // our runner may be busy with a sibling job (or already finished and removed).
                // Only abort this VM if our runner is still registered and idle.
                match check_busy() {
                    Some(RunnerBusyState::Idle) => true,
                    Some(RunnerBusyState::Busy | RunnerBusyState::Gone) => {
                        *phase = WatchPhase::RunningSwapped;
                        false
                    }
                    None => false,
                }
            }
        },
        WatchPhase::Running { cancel_strikes } => match state {
            JobPickupState::CancelledOnOurRunner => {
                let strikes = cancel_strikes.saturating_add(1);
                if strikes >= 2 {
                    log::info(format_args!(
                        "rask-host: GitHub job {job_id} is still running after cancellation grace window; killing VM"
                    ));
                    true
                } else {
                    log::info(format_args!(
                        "rask-host: GitHub job {job_id} was cancelled while running; allowing one 30 s grace window for clean VM exit"
                    ));
                    *phase = WatchPhase::Running { cancel_strikes: strikes };
                    false
                }
            }
            JobPickupState::PickedUpByUs | JobPickupState::StillQueued | JobPickupState::Gone => {
                *phase = WatchPhase::Running { cancel_strikes: 0 };
                false
            }
        },
    }
}

fn should_abort_github(github: Option<&mut GithubJobContext<'_>>, phase: &mut WatchPhase) -> bool {
    let Some(gh) = github else {
        return false;
    };
    if *phase == WatchPhase::RunningSwapped {
        return false;
    }
    if gh.client.rate_limit_wait().is_some() {
        return false;
    }
    let state = match gh.client.check_job_pickup_state(gh.repo, gh.job_id, gh.expected_runner_id) {
        Ok(state) => state,
        Err(error) => {
            log::err(format_args!("{error}"));
            return false;
        }
    };
    advance_watch_phase(phase, gh.job_id, state, || match gh.client.check_runner_busy(gh.repo, gh.expected_runner_id) {
        Ok(busy) => Some(busy),
        Err(error) => {
            log::err(format_args!("{error}"));
            None
        }
    })
}

fn finish_vm_run(
    run: FinishedVmRun<'_>,
    save_as: Option<&ImageName>,
    mut github: Option<&mut GithubJobContext<'_>>,
    store: &dyn StorageProvider,
) -> Result<Done, RunError> {
    let finished = match run.ended {
        Ended::Exited(status) => status,
        Ended::ExitedUnknownStatus { reason } => {
            return Err(RunError::NoResult {
                console_log: run.console_log,
                hypervisor: format!("unknown exit status ({reason})"),
            });
        }
        Ended::TimeUp => {
            return Err(RunError::TimedOut {
                minutes: run.minutes,
                console_log: run.console_log,
            });
        }
        Ended::ConsoleTooBig => {
            return Err(RunError::ConsoleTooBig {
                max_mib: CONSOLE_MAX_MIB,
                console_log: run.console_log,
            });
        }
        Ended::JobGone => {
            let job_id = github.as_ref().map_or(0, |gh| gh.job_id);
            return Err(RunError::JobGone { job_id, console_log: run.console_log });
        }
    };

    // The result counts only if the hypervisor also ended normally (exit 0).
    let no_result = || RunError::NoResult {
        console_log: run.console_log.clone(),
        hypervisor: finished.to_string(),
    };
    let found = read_result(&run.console_log).map_err(|error| RunError::Io {
        action: "read",
        path: run.console_log.clone(),
        error,
    })?;
    let result = match found {
        Some(result) if finished.success() => result,
        Some(_) | None => return Err(no_result()),
    };

    let mut saved = None;
    if result == JobResult::Passed
        && let Some(name) = save_as
    {
        let may_save = match github.as_deref_mut() {
            Some(gh) => match gh.client.wait_job_succeeded(gh.repo, gh.job_id, gh.expected_runner_id) {
                Ok(true) => true,
                Ok(false) => {
                    log::info(format_args!(
                        "rask-host: GitHub job {} did not conclude 'success' on runner {}; nothing saved",
                        gh.job_id, gh.expected_runner_id
                    ));
                    false
                }
                Err(error) => {
                    log::err(format_args!("{error}"));
                    log::err(format_args!("rask-host: cannot confirm GitHub job {} conclusion; nothing saved", gh.job_id));
                    false
                }
            },
            None => true,
        };
        if may_save {
            if let Some(cgroup_rel) = run.run_cgroup {
                match network::kill_and_drain_cgroup(cgroup_rel) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(RunError::Io {
                            action: "drain VM cgroup before saving image",
                            path: PathBuf::from("/sys/fs/cgroup").join(cgroup_rel),
                            error: io::Error::other("cgroup still has processes"),
                        });
                    }
                    Err(message) => {
                        return Err(RunError::Io {
                            action: "drain VM cgroup before saving image",
                            path: PathBuf::from("/sys/fs/cgroup").join(cgroup_rel),
                            error: io::Error::other(message),
                        });
                    }
                }
            }
            if run.is_jailed {
                // Reclaim ownership via O_NOFOLLOW + fstat + fchown + fchmod before saving.
                reclaim_jailed_image(run.state_clone)?;
            }
            let keep = github.as_ref().and_then(|gh| gh.image_versions_keep);
            let unsynced_id = if github.as_ref().is_some_and(|gh| gh.mark_unsynced_on_save) {
                Some(new_uuidv7(&run.run_folder)?)
            } else {
                None
            };
            let owner_guard = github.as_ref().and_then(|gh| {
                gh.save_owner.map(|owner| SaveOwnerGuard {
                    owner,
                    allow_claim_unowned: gh.allow_claim_unowned_save,
                })
            });
            let save_opts = SaveOptions {
                keep_versions: keep,
                unsynced_version_id: unsynced_id.as_deref(),
                owner_guard,
            };
            let saved_ver = store.save_run_disk(run.os, name, run.state_clone, save_opts).map_err(|error| match error {
                StorageError::Images(err) => RunError::Images(err),
                StorageError::Run(err) => err,
                other @ (StorageError::Setup(_) | StorageError::ImageMissing { .. } | StorageError::Io { .. }) => RunError::Io {
                    action: "save image",
                    path: run.state_clone.to_owned(),
                    error: io::Error::other(other.to_string()),
                },
            })?;
            saved = Some(Saved {
                name: name.as_str().to_owned(),
                version: saved_ver.version,
                #[cfg(feature = "s3")]
                parent_disk: run.prepared_disk.parent_disk,
                #[cfg(feature = "s3")]
                parent_state: run.prepared_disk.parent_state,
                #[cfg(feature = "s3")]
                parent_chunks: run.prepared_disk.parent_chunks,
            });
        }
    }
    Ok(Done {
        result,
        run_folder: run.run_folder,
        saved,
    })
}

/// Deletes a run's temporary disk files (and its jail folder, when jailed) and reclaims `run_dir`
/// / `console.log` DAC permissions. Callers invoke [`DiskCleanup::finish`]
/// on completion so failures are reported explicitly; `Drop` stays as an emergency fallback if a
/// caller returns early before `finish()`.
struct DiskCleanup {
    data_dir: PathBuf,
    disks: Vec<PathBuf>,
    jail_dir: Option<PathBuf>,
    cgroup: Option<String>,
    reset_run_dir: Option<PathBuf>,
    finished: bool,
}

impl DiskCleanup {
    fn new(data_dir: PathBuf, disks: Vec<PathBuf>, jail_dir: Option<PathBuf>, cgroup: Option<String>, reset_run_dir: Option<PathBuf>) -> Self {
        Self {
            data_dir,
            disks,
            jail_dir,
            cgroup,
            reset_run_dir,
            finished: false,
        }
    }

    fn finish(mut self) -> Result<(), String> {
        self.finished = true;
        self.run_cleanup()
    }

    fn run_cleanup(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        if let Some(cgroup_rel) = &self.cgroup {
            match network::kill_and_drain_cgroup(cgroup_rel) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(format!("cgroup /sys/fs/cgroup/{cgroup_rel} still has processes; skipped disk, jail, and DAC cleanup"));
                }
                Err(error) => {
                    return Err(format!("cannot drain cgroup /sys/fs/cgroup/{cgroup_rel} before disk cleanup: {error}"));
                }
            }
        }
        let store = LocalBtrfs::new(self.data_dir.clone());
        for disk in &self.disks {
            if let Err(error) = store.discard_run_disk(disk) {
                errors.push(format!("{error}"));
            }
        }
        if let Some(dir) = &self.jail_dir
            && let Err(error) = fs::remove_dir_all(dir)
            && error.kind() != io::ErrorKind::NotFound
        {
            errors.push(format!("cannot delete jail folder {}: {error}", dir.display()));
        }
        if let Some(run_dir) = &self.reset_run_dir {
            reclaim_run_dir_and_console(run_dir, geteuid().is_root(), &mut errors);
        }
        if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
    }
}

impl Drop for DiskCleanup {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if let Err(error) = self.run_cleanup() {
            log::err(format_args!("rask-host: warning: fallback disk cleanup failed: {error}"));
        }
    }
}

/// Restores `run_dir` to mode `0700` and reclaims `run_dir/console.log` (`O_NOFOLLOW` + regular
/// file check + `fchmod(0600)`, plus `fchown(0, 0)` / `chown(0, 0)` when running as root) so a
/// future build reusing a UID/GID or `rask-vm` can never read a previous run's console log.
fn reclaim_run_dir_and_console(run_dir: &Path, chown_to_root: bool, errors: &mut Vec<String>) {
    let console_log = run_dir.join("console.log");
    match reclaim_regular_file(&console_log, chown_to_root) {
        Ok(()) => {}
        Err(RunError::Io { error, .. }) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => errors.push(format!("cannot reclaim {}: {error}", console_log.display())),
    }
    if let Err(error) = fs::set_permissions(run_dir, Permissions::from_mode(0o700))
        && error.kind() != io::ErrorKind::NotFound
    {
        errors.push(format!("cannot restore 0700 mode on {}: {error}", run_dir.display()));
    }
    if chown_to_root
        && let Err(errno) = chown(run_dir, Some(Uid::ROOT), Some(Gid::ROOT))
        && errno != Errno::NOENT
    {
        errors.push(format!("cannot restore root ownership on {}: {errno}", run_dir.display()));
    }
}

/// Removes temporary jail chroots (`jail/<exec_name>/<run_id>`), staging folder, and temporary
/// disk files for `run_id` and reclaims `run_dir`/`console.log` DAC permissions while keeping
/// `console.log`, `vm.json`, `qemu.log`, and `resources.json` intact.
pub fn cleanup_run_artifacts(data_dir: &Path, run_dir: &Path, run_id: &str) -> Result<(), String> {
    let mut errors = Vec::new();
    let jail_base = data_dir.join("jail");
    match fs::read_dir(&jail_base) {
        Ok(entries) => {
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        errors.push(format!("cannot read jail folder {}: {error}", jail_base.display()));
                        continue;
                    }
                };
                let exec_dir = entry.path();
                if !exec_dir.is_dir() {
                    continue;
                }
                let jail_instance = exec_dir.join(run_id);
                if let Err(error) = fs::remove_dir_all(&jail_instance)
                    && error.kind() != io::ErrorKind::NotFound
                {
                    errors.push(format!("cannot delete jail folder {}: {error}", jail_instance.display()));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            errors.push(format!("cannot open jail folder {}: {error}", jail_base.display()));
        }
    }
    let stage = run_dir.join("stage");
    if let Err(error) = fs::remove_dir_all(&stage)
        && error.kind() != io::ErrorKind::NotFound
    {
        errors.push(format!("cannot delete stage folder {}: {error}", stage.display()));
    }
    for disk_name in [
        "state.ext4",
        "job.ext4",
        "state.raw",
        "job.raw",
        "job.raw.part",
        "ovmf-vars.fd",
        // Legacy disk filenames swept cleanly on upgraded hosts.
        "base.ext4",
        "image.ext4",
        "base.raw",
        "image.ntfs",
        "job.vfat",
        "image.ntfs.part",
        "job.vfat.part",
    ] {
        let disk = run_dir.join(disk_name);
        if let Err(error) = fs::remove_file(&disk)
            && error.kind() != io::ErrorKind::NotFound
        {
            errors.push(format!("cannot delete {}: {error}", disk.display()));
        }
    }
    reclaim_run_dir_and_console(run_dir, geteuid().is_root(), &mut errors);
    if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
}

/// Takes an exclusive lock on `<data-dir>/.host.lock` for the lifetime of the process.
pub fn acquire_host_lock(data_dir: &Path) -> Result<File, RunError> {
    let lock_path = data_dir.join(".host.lock");
    let lock = match OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
    {
        Ok(file) => file,
        Err(error) => {
            return Err(RunError::Io {
                action: "open host lock",
                path: lock_path,
                error,
            });
        }
    };
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(RunError::HostLocked { path: lock_path }),
        Err(TryLockError::Error(error)) => Err(RunError::Io {
            action: "lock",
            path: lock_path,
            error,
        }),
    }
}

/// Non-blocking check whether another `rask-host` process currently holds `<data-dir>/.host.lock`.
/// Uses a non-exclusive shared probe (`try_lock_shared`) with `O_NOFOLLOW` so it detects an
/// active daemon's exclusive lock without transiently blocking a starting daemon or following
/// symlinks.
#[cfg(any(feature = "s3", test))]
pub fn try_check_host_lock_held(data_dir: &Path) -> bool {
    let lock_path = data_dir.join(".host.lock");
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&lock_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    match file.try_lock_shared() {
        Ok(()) => false,
        Err(TryLockError::WouldBlock | TryLockError::Error(_)) => true,
    }
}

/// Takes `.host.lock` and sweeps all leftover jail chroots, stage folders, and run disks (for manual `run` mode).
pub fn acquire_host_lock_and_sweep(data_dir: &Path) -> Result<File, RunError> {
    let lock = acquire_host_lock(data_dir)?;
    let none = HashSet::new();
    sweep_leftovers_excluding(data_dir, &none);
    Ok(lock)
}

/// Returns available disk space in whole MiB on `path` via `statvfs`.
pub fn available_mib(path: &Path) -> io::Result<u64> {
    let stat = rustix::fs::statvfs(path).map_err(io::Error::from)?;
    let block_size = if stat.f_frsize > 0 { stat.f_frsize } else { stat.f_bsize };
    let avail_bytes = u128::from(stat.f_bavail).saturating_mul(u128::from(block_size));
    let mib = avail_bytes / (1024 * 1024);
    Ok(u64::try_from(mib).unwrap_or(u64::MAX))
}

/// Prunes old finished run log folders under `<data-dir>/runs/` that exceed `retention_days` or
/// `max_mib` total size, oldest first. Never touches active runs, folders containing
/// `resources.json` (or `resources.json.tmp`), or non-directory entries/symlinks.
pub fn prune_run_logs(data_dir: &Path, retention_days: u32, max_mib: u64, is_active: impl Fn(&str) -> bool) {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    let max_bytes = max_mib.saturating_mul(1024 * 1024);
    let (deleted, reclaimed_bytes) = prune_run_logs_at(data_dir, retention_days, max_bytes, now_ms, is_active);
    if deleted > 0 {
        log::info(format_args!(
            "rask-host: pruned {deleted} old run log folder(s) under {} (reclaimed ~{} MiB)",
            data_dir.join("runs").display(),
            reclaimed_bytes / (1024 * 1024)
        ));
    }
}

struct FinishedRunFolder {
    name: String,
    path: PathBuf,
    timestamp_ms: u64,
    bytes: u64,
}

fn prune_run_logs_at(data_dir: &Path, retention_days: u32, max_bytes: u64, now_ms: u64, is_active: impl Fn(&str) -> bool) -> (usize, u64) {
    let runs_root = data_dir.join("runs");
    let entries = match fs::read_dir(&runs_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return (0, 0),
        Err(error) => {
            log::err(format_args!("rask-host: warning: cannot read {} for log pruning: {error}", runs_root.display()));
            return (0, 0);
        }
    };

    let manifest_tmp = format!("{}.tmp", resources::MANIFEST_FILE);
    let mut candidates = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                log::err(format_args!("rask-host: warning: cannot read entry in {}: {error}", runs_root.display()));
                continue;
            }
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if is_active(&name) {
            continue;
        }
        // Fail closed: skip any run that still has a resources manifest (active, quarantined, or pending retry).
        if !path_absent(&path.join(resources::MANIFEST_FILE)) || !path_absent(&path.join(&manifest_tmp)) {
            continue;
        }
        let timestamp_ms = uuidv7_unix_ms(&name).unwrap_or_else(|| {
            meta.modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| u64::try_from(d.as_millis()).ok())
                .unwrap_or(0)
        });
        let bytes = dir_size_bytes(&path);
        candidates.push(FinishedRunFolder {
            name,
            path,
            timestamp_ms,
            bytes,
        });
    }

    candidates.sort_unstable_by(|a, b| (a.timestamp_ms, &a.name).cmp(&(b.timestamp_ms, &b.name)));

    let retention_ms = u64::from(retention_days).saturating_mul(86_400_000);
    let cutoff_ms = now_ms.saturating_sub(retention_ms);
    let mut deleted: usize = 0;
    let mut reclaimed: u64 = 0;
    let mut unremovable_bytes: u64 = 0;
    let mut kept = Vec::with_capacity(candidates.len());

    // Phase 1: remove folders older than `retention_days`.
    for folder in candidates {
        if now_ms > 0 && folder.timestamp_ms < cutoff_ms {
            if remove_pruned_run_dir(&folder.path) {
                deleted = deleted.saturating_add(1);
                reclaimed = reclaimed.saturating_add(folder.bytes);
            } else {
                // Keep its bytes in the Phase 2 budget without retrying the same failed delete twice.
                unremovable_bytes = unremovable_bytes.saturating_add(folder.bytes);
            }
        } else {
            kept.push(folder);
        }
    }

    // Phase 2: remove oldest remaining folders until total size <= `max_bytes`.
    let mut total_bytes: u64 = unremovable_bytes;
    for folder in &kept {
        total_bytes = total_bytes.saturating_add(folder.bytes);
    }
    for folder in kept {
        if total_bytes <= max_bytes {
            break;
        }
        if remove_pruned_run_dir(&folder.path) {
            deleted = deleted.saturating_add(1);
            reclaimed = reclaimed.saturating_add(folder.bytes);
            total_bytes = total_bytes.saturating_sub(folder.bytes);
        }
    }

    (deleted, reclaimed)
}

fn remove_pruned_run_dir(path: &Path) -> bool {
    match fs::remove_dir_all(path) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Err(error) => {
            log::err(format_args!("rask-host: warning: cannot prune old run folder {}: {error}", path.display()));
            false
        }
    }
}

fn path_absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

/// Extracts the 48-bit Unix millisecond timestamp embedded in a canonical UUIDv7 (RFC 9562 §5.7).
fn uuidv7_unix_ms(name: &str) -> Option<u64> {
    let parsed = uuid::Uuid::parse_str(name).ok()?;
    if parsed.get_version_num() != 7 {
        return None;
    }
    let &[b0, b1, b2, b3, b4, b5, ..] = parsed.as_bytes();
    let ms = (u64::from(b0) << 40)
        | (u64::from(b1) << 32)
        | (u64::from(b2) << 24)
        | (u64::from(b3) << 16)
        | (u64::from(b4) << 8)
        | u64::from(b5);
    Some(ms)
}

/// Computes apparent byte size of `root` iteratively up to `MAX_DEPTH` without following symlinks.
fn dir_size_bytes(root: &Path) -> u64 {
    const MAX_DEPTH: u8 = 3;
    const MAX_ENTRIES: usize = 1024;
    let mut total: u64 = 0;
    let mut visited: usize = 0;
    let mut stack = vec![(root.to_path_buf(), 0_u8)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries {
            if visited >= MAX_ENTRIES {
                return total;
            }
            visited = visited.saturating_add(1);
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                if depth < MAX_DEPTH {
                    stack.push((path, depth.saturating_add(1)));
                }
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Deletes leftover jail chroots (`jail/*/*`), `runs/*/stage`, and uncleaned run disks
/// from a prior crash or SIGKILL while keeping `console.log`, `vm.json`, and any quarantined runs.
pub fn sweep_leftovers_excluding(data_dir: &Path, skip_run_ids: &HashSet<String>) {
    let jail_base = data_dir.join("jail");
    for_each_dir_entry(&jail_base, |exec_entry| {
        let exec_dir = exec_entry.path();
        if !exec_dir.is_dir() {
            return;
        }
        for_each_dir_entry(&exec_dir, |entry| {
            if let Some(name) = entry.file_name().to_str()
                && skip_run_ids.contains(name)
            {
                return;
            }
            let path = entry.path();
            let removed = if path.is_dir() { fs::remove_dir_all(&path) } else { fs::remove_file(&path) };
            if let Err(error) = removed {
                log::err(format_args!("rask-host: warning: cannot sweep leftover jail entry {}: {error}", path.display()));
            }
        });
    });

    let runs_root = data_dir.join("runs");
    for_each_dir_entry(&runs_root, |entry| {
        let run_dir = entry.path();
        if !run_dir.is_dir() {
            return;
        }
        if let Some(name) = entry.file_name().to_str()
            && skip_run_ids.contains(name)
        {
            return;
        }
        let run_id = entry.file_name().to_string_lossy().into_owned();
        if let Err(error) = cleanup_run_artifacts(data_dir, &run_dir, &run_id) {
            log::err(format_args!("rask-host: warning: cannot sweep leftover run {}: {error}", run_dir.display()));
        }
    });
}

fn for_each_dir_entry(dir: &Path, visit: impl FnMut(fs::DirEntry)) {
    crate::util::for_each_dir_entry(dir, true, visit);
}

/// Reclaims a jailed VM's image disk safely: opens with `O_NOFOLLOW | O_CLOEXEC`, verifies it
/// is a regular file (`fstat`), and runs `fchown(0, 0)` + `fchmod(0600)` on the open file descriptor.
fn reclaim_jailed_image(path: &Path) -> Result<(), RunError> {
    reclaim_regular_file(path, true)
}

/// Opens `path` with `O_NOFOLLOW | O_CLOEXEC`, verifies it is a regular file (`fstat`), optionally
/// runs `fchown(0, 0)` when `chown_to_root` is true, and enforces mode `0600` on the open fd.
fn reclaim_regular_file(path: &Path, chown_to_root: bool) -> Result<(), RunError> {
    let file = match images::open_regular_nofollow(path) {
        Ok(file) => file,
        Err(error) => {
            return Err(RunError::Io {
                action: "open file without following symlinks",
                path: path.to_owned(),
                error,
            });
        }
    };
    if chown_to_root && let Err(errno) = fchown(&file, Some(Uid::ROOT), Some(Gid::ROOT)) {
        return Err(RunError::Io {
            action: "change owner of",
            path: path.to_owned(),
            error: errno.into(),
        });
    }
    if let Err(error) = file.set_permissions(Permissions::from_mode(0o600)) {
        return Err(RunError::Io {
            action: "set permissions on",
            path: path.to_owned(),
            error,
        });
    }
    Ok(())
}

/// Exclusively creates `<data-dir>/runs/<run_id>` (mode `0700`) for a pre-minted UUIDv7 `run_id`.
pub fn create_run_folder_for_id(data_dir: &Path, run_id: &str) -> Result<PathBuf, RunError> {
    let runs = data_dir.join("runs");
    let mut directories = DirBuilder::new();
    directories.mode(0o700).recursive(true);
    directories.create(&runs).map_err(|error| RunError::Io {
        action: "create the parent folder for runs",
        path: runs.clone(),
        error,
    })?;
    let folder = runs.join(run_id);
    directories.recursive(false);
    directories.create(&folder).map_err(|error| RunError::Io {
        action: "create the run folder",
        path: folder.clone(),
        error,
    })?;
    Ok(folder)
}

/// Creates a new run folder under `<data-dir>/runs/<uuidv7>` with mode `0700`.
pub fn make_run_folder(data_dir: &Path) -> Result<(String, PathBuf), RunError> {
    let run_id = new_uuidv7(&data_dir.join("runs"))?;
    let folder = create_run_folder_for_id(data_dir, &run_id)?;
    Ok((run_id, folder))
}

/// Generates a canonical RFC 9562 UUIDv7 using the system clock and Linux `getrandom`.
pub(crate) fn new_uuidv7(context_path: &Path) -> Result<String, RunError> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|error| RunError::RunId {
        path: context_path.to_owned(),
        why: format!("system clock is before 1970: {error}"),
    })?;
    let millis = elapsed.as_millis();
    // UUIDv7 has a 48-bit timestamp. Check it before converting to the builder's u64 input.
    if millis >= (1 << 48) {
        return Err(RunError::RunId {
            path: context_path.to_owned(),
            why: format!("system clock value {millis} ms since 1970 is too large for UUIDv7"),
        });
    }

    let mut random = [0_u8; 10];
    crate::util::fill_random(&mut random).map_err(|error| RunError::RunId {
        path: context_path.to_owned(),
        why: format!("Linux getrandom failed: {error}"),
    })?;
    let id = uuid::Builder::from_unix_timestamp_millis(millis as u64, &random).into_uuid();
    Ok(id.to_string())
}

fn write_text(path: &Path, text: &str) -> Result<(), RunError> {
    fs::write(path, text).map_err(|error| RunError::Io {
        action: "write",
        path: path.to_owned(),
        error,
    })
}

/// Reflinks `from` to `to` when on the same filesystem, or falls back to a plain copy (used for the
/// guest kernel inside a jail chroot, which may live on a different filesystem from `--data-dir`).
fn clone_or_copy(from: &Path, to: &Path) -> Result<(), RunError> {
    match clone_file(from, to) {
        Ok(()) => Ok(()),
        Err(RunError::Clone { errno: Errno::XDEV, .. }) => {
            fs::copy(from, to).map_err(|error| RunError::Io {
                action: "copy",
                path: to.to_owned(),
                error,
            })?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn set_owner(path: &Path, uid: u32, gid: u32) -> Result<(), RunError> {
    chown(path, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(|errno| RunError::Io {
        action: "set owner of",
        path: path.to_owned(),
        error: io::Error::from(errno),
    })
}

fn chown_jail_files(jailer: &JailerSetup, paths: &[&Path]) -> Result<(), RunError> {
    for path in paths {
        set_owner(path, jailer.uid, jailer.gid)?;
    }
    Ok(())
}

/// Builds the command that starts the VM: either `jailer ... -- --no-api --config-file /vm.json`
/// or `firecracker --no-api --config-file <path>` when `--no-jailer` is set.
fn build_vm_command(firecracker: &Path, jailer: Option<&JailerSetup>, isolation: Option<VmIsolation<'_>>, run_id: &str, jail_base: &Path, vm_json: &Path) -> (PathBuf, Command) {
    match jailer {
        Some(jailer) => {
            let mut command = Command::new(&jailer.program);
            command
                .arg("--id")
                .arg(run_id)
                .arg("--exec-file")
                .arg(firecracker)
                .arg("--uid")
                .arg(jailer.uid.to_string())
                .arg("--gid")
                .arg(jailer.gid.to_string())
                .arg("--chroot-base-dir")
                .arg(jail_base);
            if let Some(iso) = isolation {
                command
                    .arg("--netns")
                    .arg(iso.netns_path)
                    .arg("--new-pid-ns")
                    .args(["--cgroup-version", "2", "--parent-cgroup"])
                    .arg(iso.parent_cgroup)
                    .args(["--cgroup", CGROUP_PIDS_MAX]);
            }
            command.args(["--", "--no-api", "--config-file"]).arg(vm_json);
            (jailer.program.clone(), command)
        }
        None => {
            let mut command = Command::new(firecracker);
            command.args(["--no-api", "--config-file"]).arg(vm_json);
            (firecracker.to_owned(), command)
        }
    }
}

/// Clones a Disk 1 `VmStateSource` via `store` (or btrfs `FICLONE` for pre-opened/path sources)
/// and drops any pinned source fd immediately.
fn clone_state_source(
    data_dir: &Path,
    os: GuestOs,
    source: VmStateSource<'_>,
    to: &Path,
    store: &dyn StorageProvider,
) -> Result<PreparedDisk, RunError> {
    match source {
        VmStateSource::StartFrom(start_from) => store.prepare_run_disk(os, start_from, to).map_err(|error| match error {
            StorageError::Run(err) => err,
            StorageError::Images(err) => RunError::Images(err),
            other @ (StorageError::Setup(_) | StorageError::ImageMissing { .. } | StorageError::Io { .. }) => RunError::Io {
                action: "prepare state disk",
                path: to.to_owned(),
                error: io::Error::other(other.to_string()),
            },
        }),
        VmStateSource::Path(from) => {
            clone_file(from, to)?;
            let (parent_state, parent_chunks) = match (from.parent(), from.file_stem().and_then(OsStr::to_str)) {
                (Some(parent), Some(stem)) => {
                    let s = parent.join(format!("{stem}.state.json"));
                    let c = parent.join(format!("{stem}.chunks"));
                    (s.is_file().then_some(s), c.is_file().then_some(c))
                }
                _ => (None, None),
            };
            Ok(PreparedDisk {
                parent_disk: from.to_owned(),
                parent_state,
                parent_chunks,
            })
        }
        VmStateSource::Opened(opened) => {
            let parent_disk = opened.disk.clone();
            let number = opened.number;
            let result = clone_from_file(&opened.file, &opened.disk, to);
            drop(opened);
            result?;
            if let Some(folder) = parent_disk.parent()
                && let Some(name_str) = folder.file_name().and_then(OsStr::to_str)
                && let Ok(img_name) = ImageName::new(name_str)
            {
                images::touch_last_used(data_dir, os, &img_name, number, images::unix_now_secs());
            }
            let (parent_state, parent_chunks) = match parent_disk.parent() {
                Some(folder) => {
                    let s = images::state_path(folder, number);
                    let c = images::chunks_path(folder, number);
                    (s.is_file().then_some(s), c.is_file().then_some(c))
                }
                None => (None, None),
            };
            Ok(PreparedDisk {
                parent_disk,
                parent_state,
                parent_chunks,
            })
        }
    }
}

/// Copies a disk file with a reflink: instant, and the copy shares its blocks with the original.
pub(crate) fn clone_file(from: &Path, to: &Path) -> Result<(), RunError> {
    let source = File::open(from).map_err(|error| RunError::Io {
        action: "open",
        path: from.to_owned(),
        error,
    })?;
    clone_from_file(&source, from, to)
}

pub(crate) fn clone_from_file(source: &File, from: &Path, to: &Path) -> Result<(), RunError> {
    let target = OpenOptions::new().write(true).create_new(true).mode(0o600).open(to).map_err(|error| RunError::Io {
        action: "create",
        path: to.to_owned(),
        error,
    })?;
    rustix::fs::ioctl_ficlone(&target, source).map_err(|errno| RunError::Clone {
        from: from.to_owned(),
        to: to.to_owned(),
        errno,
    })
}

/// A new sparse file of the given size, readable by this user only. Nothing is written, so it takes no space.
fn make_sparse_file(path: &Path, bytes: u64) -> Result<(), RunError> {
    let io_error = |action| move |error| RunError::Io { action, path: path.to_owned(), error };
    let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(io_error("create"))?;
    file.set_len(bytes).map_err(io_error("size"))
}

/// Runs `mkfs.ext4` on a disk file with the given extra options. `-q` is quiet, `-F` is needed because the
/// target is a plain file, not a device.
fn mkfs(disk: &Path, options: &[&OsStr]) -> Result<(), RunError> {
    let failed = |why: String| RunError::Mkfs { disk: disk.to_owned(), why };
    match Command::new("mkfs.ext4").args(["-q", "-F"]).args(options).arg(disk).status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(failed(status.to_string())),
        Err(error) => Err(failed(error.to_string())),
    }
}

/// Copies a directory tree iteratively without recursion, refusing any symlink or non-regular file,
/// enforcing explicit `dir_mode`/`file_mode` regardless of process `umask`, and bounding total
/// copied bytes to `max_bytes` before `mkfs` runs. Regular files are opened
/// via `O_NOFOLLOW` so a swap cannot leak host files.
pub(crate) fn copy_dir_no_symlinks(src: &Path, dst: &Path, file_mode: u32, dir_mode: u32, max_bytes: u64) -> Result<(), (PathBuf, String)> {
    let root_meta = fs::symlink_metadata(src).map_err(|error| (src.to_owned(), format!("cannot inspect directory: {error}")))?;
    if root_meta.file_type().is_symlink() {
        return Err((src.to_owned(), String::from("symlinks are not allowed in --files")));
    }
    if !root_meta.file_type().is_dir() {
        return Err((src.to_owned(), String::from("expected a directory")));
    }
    DirBuilder::new()
        .mode(dir_mode)
        .create(dst)
        .map_err(|error| (dst.to_owned(), format!("cannot create staging directory: {error}")))?;
    fs::set_permissions(dst, Permissions::from_mode(dir_mode)).map_err(|error| (dst.to_owned(), format!("cannot set staging directory mode: {error}")))?;

    let mut stack: Vec<(PathBuf, PathBuf, u32)> = vec![(src.to_owned(), dst.to_owned(), 0)];
    let mut entry_count: usize = 0;
    let mut copied_bytes: u64 = 0;

    while let Some((cur_src, cur_dst, depth)) = stack.pop() {
        let entries = fs::read_dir(&cur_src).map_err(|error| (cur_src.clone(), format!("cannot read directory: {error}")))?;
        for entry_res in entries {
            entry_count = entry_count.saturating_add(1);
            if entry_count > MAX_FILES_ENTRIES {
                return Err((cur_src, format!("exceeds maximum of {MAX_FILES_ENTRIES} entries in --files")));
            }
            let entry = entry_res.map_err(|error| (cur_src.clone(), format!("cannot read directory entry: {error}")))?;
            let src_path = entry.path();
            let dst_path = cur_dst.join(entry.file_name());
            let meta = fs::symlink_metadata(&src_path).map_err(|error| (src_path.clone(), format!("cannot inspect entry: {error}")))?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err((src_path, String::from("symlinks are not allowed in --files")));
            }
            if ft.is_dir() {
                if depth >= MAX_FILES_DEPTH {
                    return Err((src_path, format!("directory depth exceeds maximum of {MAX_FILES_DEPTH}")));
                }
                DirBuilder::new()
                    .mode(dir_mode)
                    .create(&dst_path)
                    .map_err(|error| (dst_path.clone(), format!("cannot create staging directory: {error}")))?;
                fs::set_permissions(&dst_path, Permissions::from_mode(dir_mode))
                    .map_err(|error| (dst_path.clone(), format!("cannot set staging directory mode: {error}")))?;
                stack.push((src_path, dst_path, depth.saturating_add(1)));
            } else if ft.is_file() {
                let remaining = max_bytes.saturating_sub(copied_bytes);
                if meta.len() > remaining {
                    return Err((src_path, format!("total --files size exceeds maximum of {max_bytes} bytes")));
                }
                let reader = images::open_regular_nofollow(&src_path).map_err(|error| (src_path.clone(), format!("cannot open regular file without following symlinks: {error}")))?;
                let mut writer = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(file_mode)
                    .open(&dst_path)
                    .map_err(|error| (dst_path.clone(), format!("cannot create staged file: {error}")))?;
                let mut bounded_reader = reader.take(remaining.saturating_add(1));
                let written = io::copy(&mut bounded_reader, &mut writer).map_err(|error| (src_path.clone(), format!("cannot copy file contents: {error}")))?;
                if written > remaining {
                    return Err((src_path, format!("total --files size exceeds maximum of {max_bytes} bytes")));
                }
                copied_bytes = copied_bytes.saturating_add(written);
                fs::set_permissions(&dst_path, Permissions::from_mode(file_mode)).map_err(|error| (dst_path.clone(), format!("cannot set file mode: {error}")))?;
            } else {
                return Err((src_path, String::from("only regular files and directories are allowed in --files")));
            }
        }
    }
    Ok(())
}

/// Builds the Linux job disk: a folder with `run.sh`, `machine-id`, `env`,
/// and either optional `files/` (local mode) or `jit-config` (GitHub mode), turned into an ext4
/// disk by `mkfs.ext4 -d`. The staging folder holds secrets, so it is deleted again at once.
fn make_job_disk(input: &JobInput<'_>, run_folder: &Path, job_disk: &Path) -> Result<(), RunError> {
    let stage = run_folder.join("stage");
    let io_error = |action, path: &Path| {
        let path = path.to_owned();
        move |error| RunError::Io { action, path, error }
    };
    DirBuilder::new().mode(0o700).create(&stage).map_err(io_error("create", &stage))?;

    let built = fill_stage(input, &stage).and_then(|()| {
        make_sparse_file(job_disk, JOB_DISK_BYTES)?;
        mkfs(job_disk, &[OsStr::new("-d"), stage.as_os_str()])
    });
    let removed = fs::remove_dir_all(&stage).map_err(io_error("delete", &stage));
    built.and(removed)
}

/// Writes the per-job input files into `stage` with mode 0644 so the VM's `runner` user (id 1000)
/// can read them even when the host user has a different uid.
fn fill_stage(input: &JobInput<'_>, stage: &Path) -> Result<(), RunError> {
    match input {
        JobInput::Local {
            script,
            machine_id,
            machine_id_source: _,
            env_text,
            files_dir,
        } => {
            copy_readable(script, &stage.join("run.sh"))?;
            write_readable(&stage.join("machine-id"), &format!("{machine_id}\n"))?;
            write_readable(&stage.join("env"), env_text)?;
            if let Some(dir) = files_dir {
                copy_dir_no_symlinks(dir, &stage.join("files"), 0o644, 0o755, MAX_LINUX_FILES_BYTES)
                    .map_err(|(path, reason)| RunError::InvalidFilesEntry { path, reason })?;
            }
            Ok(())
        }
        JobInput::Github { jit_config, machine_id, env_text } => {
            write_readable(&stage.join("run.sh"), GITHUB_RUNNER_SCRIPT)?;
            write_readable(&stage.join("jit-config"), jit_config)?;
            write_readable(&stage.join("machine-id"), &format!("{machine_id}\n"))?;
            write_readable(&stage.join("env"), env_text)?;
            Ok(())
        }
    }
}

fn copy_readable(from: &Path, to: &Path) -> Result<(), RunError> {
    fs::copy(from, to).map_err(|error| RunError::Io {
        action: "copy",
        path: from.to_owned(),
        error,
    })?;
    fs::set_permissions(to, Permissions::from_mode(0o644)).map_err(|error| RunError::Io {
        action: "set the mode of",
        path: to.to_owned(),
        error,
    })
}

fn write_readable(to: &Path, text: &str) -> Result<(), RunError> {
    write_text(to, text)?;
    fs::set_permissions(to, Permissions::from_mode(0o644)).map_err(|error| RunError::Io {
        action: "set the mode of",
        path: to.to_owned(),
        error,
    })
}

/// A path as text that can sit between quotes in the JSON above without escaping.
fn json_path(path: &Path) -> Result<&str, RunError> {
    path.to_str()
        .filter(|text| !text.chars().any(|c| c == '"' || c == '\\' || c.is_control()))
        .ok_or_else(|| RunError::UnsafePath(path.to_owned()))
}

/// Effective time limit in minutes (default 6 h, capped at 24 h).
pub fn effective_timeout_minutes(requested: Option<u32>) -> u32 {
    time_limit(requested).0
}

/// The limit in minutes, and a few words for the log line that say where it came from. A request above the
/// maximum is cut down to it, not refused.
fn time_limit(requested: Option<u32>) -> (u32, String) {
    match requested {
        None => (DEFAULT_TIMEOUT_MINUTES, String::from("the default")),
        Some(minutes) if minutes > MAX_TIMEOUT_MINUTES => (MAX_TIMEOUT_MINUTES, format!("cut down from the {minutes} requested to the maximum")),
        Some(minutes) => (minutes, String::from("as requested")),
    }
}

/// Starts Firecracker (or its jailer) and waits for it to end, at most `limit`, and while its console stays
/// under the limit. Its output, which is the VM's console, goes to the log file; stdin is closed so the VM's
/// console reads nothing from the terminal.
fn boot(
    program: &Path,
    command: &mut Command,
    cgroup_rel: Option<&str>,
    console_log: &Path,
    limit: Duration,
    abort_check_every: Duration,
    should_abort: impl FnMut() -> bool,
) -> Result<Ended, RunError> {
    let log = match OpenOptions::new().write(true).create_new(true).mode(0o600).open(console_log) {
        Ok(file) => file,
        Err(error) => {
            return Err(RunError::Io {
                action: "create",
                path: console_log.to_owned(),
                error,
            });
        }
    };
    let log_for_errors = match log.try_clone() {
        Ok(file) => file,
        Err(error) => {
            return Err(RunError::Io {
                action: "create",
                path: console_log.to_owned(),
                error,
            });
        }
    };
    let mut child = match command.stdin(Stdio::null()).stdout(log).stderr(log_for_errors).spawn() {
        Ok(child) => child,
        Err(error) => {
            return Err(RunError::Firecracker { program: program.to_owned(), error });
        }
    };
    let result = match cgroup_rel {
        None => wait_or_kill(&mut child, limit, console_log, CONSOLE_MAX_BYTES, abort_check_every, should_abort),
        Some(cgroup) => wait_new_pid_ns_jailer(&mut child, cgroup, limit, console_log, CONSOLE_MAX_BYTES, abort_check_every, should_abort),
    };
    match result {
        Ok(ended) => Ok(ended),
        Err(error) => Err(RunError::Io {
            action: "wait for",
            path: program.to_owned(),
            error,
        }),
    }
}

/// With `--new-pid-ns`, Firecracker's jailer clones Firecracker into the new PID namespace and exits 0.
/// Because `rask-host github` enables `PR_SET_CHILD_SUBREAPER`, Firecracker reparents to `rask-host`.
/// We wait on `jailer` with a bounded timeout, read Firecracker's PID from root-owned `cgroup.procs`
/// (never the VM-owned chroot), wait via `pidfd_open`, reap its real exit status via `waitpid`, and
/// kill via `cgroup.kill` on timeout/oversize/abort.
fn wait_new_pid_ns_jailer(
    jailer_child: &mut Child,
    cgroup_rel: &str,
    limit: Duration,
    watched: &Path,
    max_bytes: u64,
    abort_check_every: Duration,
    should_abort: impl FnMut() -> bool,
) -> io::Result<Ended> {
    let launcher_status = wait_child_bounded(jailer_child, JAILER_LAUNCH_TIMEOUT)?;
    if !launcher_status.success() {
        return Ok(Ended::Exited(launcher_status));
    }

    let Some(fc_pid) = read_cgroup_first_pid(cgroup_rel)? else {
        // Firecracker exited before we could read cgroup.procs (zombies leave cgroup.procs but
        // still expose `/proc/<pid>/cgroup` and `State: Z`, `PPid == our pid`). Reap only zombies
        // belonging to this exact cgroup so repeated fast boot failures never accumulate zombies.
        reap_cgroup_zombies(cgroup_rel);
        return Ok(Ended::ExitedUnknownStatus {
            reason: format!("no Firecracker PID found in /sys/fs/cgroup/{cgroup_rel}/cgroup.procs after jailer exited"),
        });
    };

    let kill_cgroup_and_reap = || {
        match network::kill_and_drain_cgroup(cgroup_rel) {
            Ok(true) => {}
            Ok(false) => {
                log::err(format_args!("rask-host: warning: cgroup /sys/fs/cgroup/{cgroup_rel} still has processes after cgroup.kill"));
            }
            Err(error) => {
                log::err(format_args!("rask-host: warning: {error}"));
            }
        }
        if let Err(error) = reap_pid_nonblocking(fc_pid) {
            log::err(format_args!("rask-host: warning: failed to reap Firecracker process: {error}"));
        }
    };

    match wait_pidfd_loop(fc_pid, limit, watched, max_bytes, abort_check_every, should_abort, || reap_pid_nonblocking(fc_pid)) {
        Ok(Ended::Exited(status)) => Ok(Ended::Exited(status)),
        Ok(Ended::ExitedUnknownStatus { reason }) => {
            kill_cgroup_and_reap();
            Ok(Ended::ExitedUnknownStatus { reason })
        }
        Ok(reason @ (Ended::TimeUp | Ended::ConsoleTooBig | Ended::JobGone)) => {
            kill_cgroup_and_reap();
            Ok(reason)
        }
        Err(error) => {
            kill_cgroup_and_reap();
            Err(error)
        }
    }
}

fn wait_child_bounded(child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
    let pid = child_pid(child)?;
    let pidfd = pidfd_open(pid, PidfdFlags::empty())?;
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let now = Instant::now();
        if deadline.is_some_and(|deadline| now >= deadline) {
            kill_and_reap(child);
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("jailer did not finish launching within {} s", timeout.as_secs())));
        }
        let wait = match deadline {
            Some(deadline) => deadline.saturating_duration_since(now).min(CHECK_EVERY),
            None => CHECK_EVERY,
        };
        let ts = match Timespec::try_from(wait) {
            Ok(ts) => ts,
            Err(_) => {
                kill_and_reap(child);
                return Err(io::Error::other("a wait does not fit a timespec"));
            }
        };
        let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
        match poll(&mut fds, Some(&ts)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(errno) => {
                kill_and_reap(child);
                return Err(errno.into());
            }
        }
    }
}

fn proc_stat_is_zombie_child(stat_text: &str, our_pid: i32) -> bool {
    let Some((_, after_comm)) = stat_text.rsplit_once(')') else {
        return false;
    };
    let mut fields = after_comm.split_whitespace();
    let Some(state) = fields.next() else {
        return false;
    };
    let Some(ppid) = fields.next().and_then(|s| s.parse::<i32>().ok()) else {
        return false;
    };
    state == "Z" && ppid == our_pid
}

fn proc_cgroup_matches(cgroup_text: &str, cgroup_rel: &str) -> bool {
    let suffix = format!("/{cgroup_rel}");
    cgroup_text
        .lines()
        .any(|line| line.strip_prefix("0::").is_some_and(|path| path.trim() == suffix))
}

/// Reaps any zombie child reparented to this subreaper whose `/proc/<pid>/cgroup` matches `cgroup_rel`.
fn reap_cgroup_zombies(cgroup_rel: &str) {
    let our_pid = getpid().as_raw_nonzero().get();
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(raw_pid) = name.parse::<i32>() else {
            continue;
        };
        let Some(pid) = Pid::from_raw(raw_pid) else {
            continue;
        };
        let proc_dir = entry.path();
        let Ok(stat) = fs::read_to_string(proc_dir.join("stat")) else {
            continue;
        };
        if !proc_stat_is_zombie_child(&stat, our_pid) {
            continue;
        }
        let Ok(cg) = fs::read_to_string(proc_dir.join("cgroup")) else {
            continue;
        };
        if proc_cgroup_matches(&cg, cgroup_rel)
            && let Err(error) = reap_pid_nonblocking(pid)
        {
            log::err(format_args!("rask-host: warning: failed to reap exited Firecracker zombie {raw_pid}: {error}"));
        }
    }
}

fn read_cgroup_first_pid(cgroup_rel: &str) -> io::Result<Option<Pid>> {
    let procs_path = Path::new("/sys/fs/cgroup").join(cgroup_rel).join("cgroup.procs");
    let raw = match fs::read_to_string(&procs_path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let Some(first_line) = raw.lines().find(|line| !line.trim().is_empty()) else {
        return Ok(None);
    };
    let pid_num = first_line
        .trim()
        .parse::<i32>()
        .map_err(|error| io::Error::other(format!("invalid PID '{first_line}' in {}: {error}", procs_path.display())))?;
    let Some(pid) = Pid::from_raw(pid_num) else {
        return Err(io::Error::other(format!("invalid PID {pid_num} in {}", procs_path.display())));
    };
    Ok(Some(pid))
}

fn reap_pid_nonblocking(pid: Pid) -> io::Result<Option<ExitStatus>> {
    match waitpid(Some(pid), WaitOptions::NOHANG) {
        Ok(Some((_, status))) => Ok(Some(ExitStatus::from_raw(status.as_raw()))),
        Ok(None) => Ok(None),
        Err(Errno::CHILD) => {
            // Process was not our child (e.g. subreaper disabled in a unit test) or already reaped.
            Ok(None)
        }
        Err(errno) => Err(errno.into()),
    }
}

fn child_pid(child: &Child) -> io::Result<Pid> {
    let pid_raw = match i32::try_from(child.id()) {
        Ok(raw) => raw,
        Err(_) => return Err(io::Error::other("the process id does not fit a pid")),
    };
    match Pid::from_raw(pid_raw) {
        Some(pid) => Ok(pid),
        None => Err(io::Error::other("the process id does not fit a pid")),
    }
}

/// How a wait for the hypervisor ended.
#[derive(Debug)]
enum Ended {
    Exited(ExitStatus),
    /// The hypervisor exited, but its real wait status could not be confirmed. Never saves images.
    ExitedUnknownStatus {
        reason: String,
    },
    /// The host killed it: the time limit passed.
    TimeUp,
    /// The host killed it: `console.log` grew past `CONSOLE_MAX_BYTES`.
    ConsoleTooBig,
    /// The host killed it: the GitHub job was cancelled or taken by another runner.
    JobGone,
}

/// Kills `child` with SIGKILL and reaps it so a live VM never leaks across an error path.
fn kill_and_reap(child: &mut Child) {
    if let Err(error) = child.kill()
        && error.kind() != io::ErrorKind::InvalidInput
    {
        log::err(format_args!("rask-host: warning: failed to kill child process: {error}"));
    }
    if let Err(error) = child.wait() {
        log::err(format_args!("rask-host: warning: failed to reap child process: {error}"));
    }
}

/// Waits for a direct child process to end, killing and reaping it on timeout, oversized console,
/// external abort, unknown exit status, or ANY wait/stat error.
fn wait_or_kill(child: &mut Child, limit: Duration, watched: &Path, max_bytes: u64, abort_check_every: Duration, should_abort: impl FnMut() -> bool) -> io::Result<Ended> {
    let pid = match child_pid(child) {
        Ok(pid) => pid,
        Err(error) => {
            kill_and_reap(child);
            return Err(error);
        }
    };
    match wait_pidfd_loop(pid, limit, watched, max_bytes, abort_check_every, should_abort, || child.try_wait()) {
        Ok(Ended::Exited(status)) => Ok(Ended::Exited(status)),
        Ok(Ended::ExitedUnknownStatus { reason }) => {
            kill_and_reap(child);
            Ok(Ended::ExitedUnknownStatus { reason })
        }
        Ok(reason @ (Ended::TimeUp | Ended::ConsoleTooBig | Ended::JobGone)) => {
            kill_and_reap(child);
            Ok(reason)
        }
        Err(error) => {
            kill_and_reap(child);
            Err(error)
        }
    }
}

/// Shared `pidfd` wait loop: sleeps until `pid` exits, waking at most once per `CHECK_EVERY` to
/// enforce the time limit, `watched` console size cap, and periodic `should_abort` check.
fn wait_pidfd_loop(
    pid: Pid,
    limit: Duration,
    watched: &Path,
    max_bytes: u64,
    abort_check_every: Duration,
    mut should_abort: impl FnMut() -> bool,
    mut try_reap: impl FnMut() -> io::Result<Option<ExitStatus>>,
) -> io::Result<Ended> {
    let pidfd = match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(Errno::SRCH) => {
            if let Some(status) = try_reap()? {
                return Ok(Ended::Exited(status));
            }
            return Ok(Ended::ExitedUnknownStatus {
                reason: format!("hypervisor process {} exited before pidfd_open and could not be reaped", pid.as_raw_nonzero()),
            });
        }
        Err(errno) => return Err(errno.into()),
    };
    let deadline = Instant::now().checked_add(limit);
    let mut last_abort_check = Instant::now();
    loop {
        let now = Instant::now();
        let wait = match deadline {
            Some(deadline) => deadline.saturating_duration_since(now).min(CHECK_EVERY),
            None => CHECK_EVERY,
        };
        let timeout = match Timespec::try_from(wait) {
            Ok(ts) => ts,
            Err(_) => return Err(io::Error::other("a wait does not fit a timespec")),
        };
        let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
        let [poll_fd] = fds;
        if let Some(status) = try_reap()? {
            return Ok(Ended::Exited(status));
        }
        if poll_fd.revents().contains(PollFlags::IN) {
            // Process exited and could not be reaped as a child (should not happen with subreaper).
            return Ok(Ended::ExitedUnknownStatus {
                reason: format!("hypervisor process {} exited (pidfd readable) but could not be reaped", pid.as_raw_nonzero()),
            });
        }
        let now = Instant::now();
        let reason = if deadline.is_some_and(|deadline| now >= deadline) {
            Some(Ended::TimeUp)
        } else if fs::metadata(watched)?.len() > max_bytes {
            Some(Ended::ConsoleTooBig)
        } else if now.duration_since(last_abort_check) >= abort_check_every {
            last_abort_check = now;
            if should_abort() { Some(Ended::JobGone) } else { None }
        } else {
            None
        };
        if let Some(reason) = reason {
            return Ok(reason);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A path with a quote, a backslash or a control character is refused, because it would break the JSON.
    #[test]
    fn json_path_refuses_what_json_would_need_escaped() {
        assert!(json_path(Path::new("/data/runs/1-2/base.ext4")).is_ok());
        for bad in ["/da\"ta", "/da\\ta", "/da\nta", "/da\tta"] {
            assert!(json_path(Path::new(bad)).is_err(), "{bad:?}");
        }
    }

    // `render_vm_config` renders valid 2-disk JSON in one pass for both jailed and direct modes
    // without sequential placeholder collisions when host paths contain literal `@MEMORY@` tokens.
    #[test]
    fn render_vm_config_handles_literal_placeholder_tokens_in_jailed_and_direct_modes() -> Result<(), String> {
        let vm_size = VmSize { vcpus: 4, memory_mib: 8192 };
        let paths = VmConfigPaths {
            kernel: Path::new("/data/@MEMORY@/vmlinux"),
            state: Path::new("/data/@MEMORY@/state.ext4"),
            job: Path::new("/data/@VCPUS@/job.ext4"),
        };

        // Direct mode: host paths containing literal `@MEMORY@` must survive untouched in valid JSON.
        let direct_json = render_vm_config(false, &paths, vm_size, DEFAULT_HOST_IP, DEFAULT_GUEST_IP).map_err(|e| e.to_string())?;
        let direct: serde_json::Value = serde_json::from_str(&direct_json).map_err(|e| e.to_string())?;
        assert_eq!(direct.get("boot-source").and_then(|v| v.get("kernel_image_path")), Some(&serde_json::json!("/data/@MEMORY@/vmlinux")));
        let drives = direct.get("drives").and_then(|v| v.as_array()).ok_or("missing drives array")?;
        assert_eq!(drives.len(), 2);
        assert_eq!(drives.first().and_then(|d| d.get("drive_id")), Some(&serde_json::json!("state")));
        assert_eq!(drives.first().and_then(|d| d.get("path_on_host")), Some(&serde_json::json!("/data/@MEMORY@/state.ext4")));
        assert_eq!(drives.first().and_then(|d| d.get("is_root_device")), Some(&serde_json::json!(true)));
        assert_eq!(drives.get(1).and_then(|d| d.get("drive_id")), Some(&serde_json::json!("job")));
        assert_eq!(drives.get(1).and_then(|d| d.get("path_on_host")), Some(&serde_json::json!("/data/@VCPUS@/job.ext4")));
        assert_eq!(drives.get(1).and_then(|d| d.get("is_root_device")), Some(&serde_json::json!(false)));
        assert_eq!(direct.get("machine-config").and_then(|v| v.get("mem_size_mib")), Some(&serde_json::json!(8192)));
        assert_eq!(
            direct.get("network-interfaces").and_then(|v| v.as_array()).and_then(|arr| arr.first()).and_then(|n| n.get("guest_mac")),
            Some(&serde_json::json!("06:00:AC:10:00:02"))
        );

        // Jailed mode: chroot-relative paths render cleanly regardless of host path contents.
        let jailed_json = render_vm_config(true, &paths, vm_size, DEFAULT_HOST_IP, DEFAULT_GUEST_IP).map_err(|e| e.to_string())?;
        let jailed: serde_json::Value = serde_json::from_str(&jailed_json).map_err(|e| e.to_string())?;
        assert_eq!(jailed.get("boot-source").and_then(|v| v.get("kernel_image_path")), Some(&serde_json::json!("/vmlinux")));
        let jailed_drives = jailed.get("drives").and_then(|v| v.as_array()).ok_or("missing jailed drives array")?;
        assert_eq!(jailed_drives.len(), 2);
        assert_eq!(jailed_drives.first().and_then(|d| d.get("path_on_host")), Some(&serde_json::json!("/state.ext4")));
        assert_eq!(jailed_drives.get(1).and_then(|d| d.get("path_on_host")), Some(&serde_json::json!("/job.ext4")));
        assert_eq!(jailed.get("machine-config").and_then(|v| v.get("vcpu_count")), Some(&serde_json::json!(4)));
        Ok(())
    }

    #[test]
    fn concurrent_runs_get_distinct_private_uuid_v7_folders() -> Result<(), String> {
        let temp = std::env::temp_dir();
        let test_id = new_uuidv7(&temp).map_err(|error| error.to_string())?;
        let root = temp.join(format!("rask-host-test-{test_id}"));
        fs::create_dir(&root).map_err(|error| error.to_string())?;

        let ready = std::sync::Barrier::new(2);
        let (first, second) = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                ready.wait();
                make_run_folder(&root)
            });
            ready.wait();
            let second = make_run_folder(&root);
            (worker.join(), second)
        });
        let (first_id, first_folder) = first.map_err(|_| "run folder worker panicked")?.map_err(|error| error.to_string())?;
        let (second_id, second_folder) = second.map_err(|error| error.to_string())?;
        assert_ne!(first_id, second_id);
        for (id, folder) in [(first_id, first_folder), (second_id, second_folder)] {
            let parsed = uuid::Uuid::parse_str(&id).map_err(|error| error.to_string())?;
            assert_eq!(parsed.get_version_num(), 7);
            assert_eq!(folder, root.join("runs").join(id));
            let metadata = fs::metadata(&folder).map_err(|error| error.to_string())?;
            assert!(metadata.is_dir());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        }
        fs::remove_dir_all(&root).map_err(|error| error.to_string())
    }

    // A copy shares the original's content; copying onto an existing file is refused, never overwritten.
    // (This test needs a filesystem with reflinks, so it checks the refusal that works everywhere.)
    #[test]
    fn clone_refuses_to_overwrite() -> Result<(), String> {
        let folder = std::env::temp_dir().join(format!("rask-host-test-{}-clone", std::process::id()));
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        let (from, to) = (folder.join("a"), folder.join("b"));
        fs::write(&from, "disk").map_err(|e| e.to_string())?;
        fs::write(&to, "existing").map_err(|e| e.to_string())?;
        assert!(matches!(clone_file(&from, &to), Err(RunError::Io { action: "create", .. })));
        assert_eq!(fs::read_to_string(&to).map_err(|e| e.to_string())?, "existing");
        fs::remove_dir_all(&folder).map_err(|e| e.to_string())
    }

    // No request means the default; a larger request than the maximum is cut down, a smaller one is kept.
    #[test]
    fn time_limit_has_a_default_and_a_maximum() {
        assert_eq!(time_limit(None).0, 360);
        assert_eq!(time_limit(Some(900)).0, 900);
        assert_eq!(time_limit(Some(1440)).0, 1440);
        let (minutes, why) = time_limit(Some(5000));
        assert_eq!(minutes, 1440);
        assert!(why.contains("5000"), "{why}");
    }

    // The waiting host sees a process end at once, kills one that outlasts its limit, and kills one whose
    // watched file grows past its limit; nothing is left running.
    #[test]
    fn wait_or_kill_waits_and_kills() -> Result<(), String> {
        let watched = std::env::temp_dir().join(format!("rask-host-test-{}-watched", std::process::id()));
        fs::write(&watched, "0123456789").map_err(|e| e.to_string())?;
        let spawn = |program: &str, arg: &str| Command::new(program).arg(arg).spawn().map_err(|e| e.to_string());
        let wait = |child: &mut Child, limit: Duration, max_bytes: u64| wait_or_kill(child, limit, &watched, max_bytes, Duration::from_secs(60), || false).map_err(|e| e.to_string());

        let mut quick = spawn("true", "")?;
        let started = Instant::now();
        let ended = wait(&mut quick, Duration::from_secs(30), 1000)?;
        assert!(matches!(ended, Ended::Exited(status) if status.success()), "{ended:?}");
        assert!(started.elapsed() < Duration::from_secs(1), "the host did not wake up when the process ended");

        let mut slow = spawn("sleep", "30")?;
        let ended = wait(&mut slow, Duration::from_millis(300), 1000)?;
        assert!(matches!(ended, Ended::TimeUp), "{ended:?}");
        assert!(slow.try_wait().map_err(|e| e.to_string())?.is_some(), "it has been reaped");

        let mut chatty = spawn("sleep", "30")?;
        let ended = wait(&mut chatty, Duration::from_secs(30), 5)?;
        assert!(matches!(ended, Ended::ConsoleTooBig), "{ended:?}");
        assert!(chatty.try_wait().map_err(|e| e.to_string())?.is_some(), "it has been reaped");

        fs::remove_file(&watched).map_err(|e| e.to_string())
    }

    // When the abort check reports the GitHub job is gone, wait_or_kill kills and reaps the child.
    #[test]
    fn wait_or_kill_aborts_when_job_is_gone() -> Result<(), String> {
        let watched = std::env::temp_dir().join(format!("rask-host-test-{}-gone", std::process::id()));
        fs::write(&watched, "ok").map_err(|e| e.to_string())?;
        let mut child = Command::new("sleep").arg("30").spawn().map_err(|e| e.to_string())?;
        let ended = wait_or_kill(&mut child, Duration::from_secs(30), &watched, 1000, Duration::from_millis(10), || true).map_err(|e| e.to_string())?;
        assert!(matches!(ended, Ended::JobGone), "{ended:?}");
        assert!(child.try_wait().map_err(|e| e.to_string())?.is_some(), "child must be reaped after JobGone");
        fs::remove_file(&watched).map_err(|e| e.to_string())
    }

    // An I/O error while waiting (missing watched file) still kills and reaps the child process.
    #[test]
    fn wait_or_kill_reaps_child_on_error() -> Result<(), String> {
        let missing = std::env::temp_dir().join(format!("rask-host-test-{}-missing", std::process::id()));
        let mut child = Command::new("sleep").arg("30").spawn().map_err(|e| e.to_string())?;
        let result = wait_or_kill(&mut child, Duration::from_secs(30), &missing, 1000, Duration::from_secs(60), || false);
        assert!(result.is_err(), "expected error on missing watched file");
        assert!(child.try_wait().map_err(|e| e.to_string())?.is_some(), "child must be killed and reaped on wait_or_kill error");
        Ok(())
    }

    // The files that go onto the job disk are readable by everyone, whatever mode the host's copies had,
    // including env and optional --files trees, while refusing symlinks inside --files.
    #[test]
    fn job_disk_inputs_are_readable_by_the_job() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-stage", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let (files_dir, stage) = (root.join("files"), root.join("stage"));
        fs::create_dir_all(files_dir.join("sub")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&stage).map_err(|e| e.to_string())?;
        let script = root.join("job.sh");
        for (path, text) in [(&script, "exit 0"), (&files_dir.join("a.txt"), "alpha"), (&files_dir.join("sub/b.txt"), "beta")] {
            fs::write(path, text).map_err(|e| e.to_string())?;
            fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        }
        let env_text = format_job_env("base", Some("unity-6"));
        let input = JobInput::Local {
            script: &script,
            machine_id: "0123456789abcdef0123456789abcdef",
            machine_id_source: Path::new("<generated>"),
            env_text: &env_text,
            files_dir: Some(&files_dir),
        };
        fill_stage(&input, &stage).map_err(|e| e.to_string())?;
        for dir in ["files", "files/sub"] {
            let mode = fs::metadata(stage.join(dir)).map_err(|e| e.to_string())?.permissions().mode();
            assert_eq!(mode & 0o777, 0o755, "{dir}");
        }
        for file in ["run.sh", "machine-id", "env", "files/a.txt", "files/sub/b.txt"] {
            let mode = fs::metadata(stage.join(file)).map_err(|e| e.to_string())?.permissions().mode();
            assert_eq!(mode & 0o777, 0o644, "{file}");
        }
        assert_eq!(fs::read_to_string(stage.join("env")).map_err(|e| e.to_string())?, "RASK_IMAGE_FROM=base\nRASK_IMAGE_SAVE=unity-6\n");
        assert_eq!(fs::read_to_string(stage.join("files/sub/b.txt")).map_err(|e| e.to_string())?, "beta");

        // A symlink inside --files must be refused.
        let stage_bad = root.join("stage-bad");
        fs::create_dir_all(&stage_bad).map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(&script, files_dir.join("escape")).map_err(|e| e.to_string())?;
        let err = fill_stage(&input, &stage_bad);
        assert!(matches!(err, Err(RunError::InvalidFilesEntry { .. })), "expected InvalidFilesEntry, got {err:?}");

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // copy_dir_no_symlinks enforces the cumulative byte cap cleanly across multiple files.
    #[test]
    fn copy_dir_no_symlinks_enforces_cumulative_byte_cap() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-files-cap", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let src = root.join("src");
        fs::create_dir_all(&src).map_err(|e| e.to_string())?;
        fs::write(src.join("a.bin"), vec![b'a'; 60]).map_err(|e| e.to_string())?;
        fs::write(src.join("b.bin"), vec![b'b'; 60]).map_err(|e| e.to_string())?;

        // Exact cap (120 bytes) succeeds.
        let dst_ok = root.join("dst-ok");
        copy_dir_no_symlinks(&src, &dst_ok, 0o644, 0o755, 120).map_err(|(p, r)| format!("{}: {r}", p.display()))?;

        // Cap of 119 bytes fails with a clear message naming the limit.
        let dst_fail = root.join("dst-fail");
        let err = match copy_dir_no_symlinks(&src, &dst_fail, 0o644, 0o755, 119) {
            Ok(()) => return Err(String::from("expected byte cap error")),
            Err((path, reason)) => format!("{}: {reason}", path.display()),
        };
        assert!(err.contains("exceeds maximum of 119 bytes"), "{err}");

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // parse_local_machine_id strictly requires 32-hex or canonical UUID for both Linux and Windows,
    // normalizing to 32 lowercase hex on Linux and lowercase dashed UUID on Windows.
    #[test]
    fn parse_local_machine_id_validates_and_normalizes_for_both_oses() -> Result<(), String> {
        let src = Path::new("/tmp/machine-id");
        assert_eq!(
            parse_local_machine_id(GuestOs::Linux, "0123456789ABCDEF0123456789abcdef\n", src).map_err(|e| e.to_string())?,
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            parse_local_machine_id(GuestOs::Linux, "  01234567-89AB-CDEF-0123-456789ABCDEF\n", src).map_err(|e| e.to_string())?,
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            parse_local_machine_id(GuestOs::Windows, "0123456789ABCDEF0123456789abcdef\n", src).map_err(|e| e.to_string())?,
            "01234567-89ab-cdef-0123-456789abcdef"
        );
        for os in [GuestOs::Linux, GuestOs::Windows] {
            for bad in [
                "",
                "   \n",
                "not-a-uuid",
                "hello-world",
                "{01234567-89ab-cdef-0123-456789abcdef}",
                "urn:uuid:01234567-89ab-cdef-0123-456789abcdef",
                "0123456789abcdef0123456789abcdeg",
            ] {
                assert!(
                    matches!(parse_local_machine_id(os, bad, src), Err(RunError::InvalidMachineId { .. })),
                    "expected InvalidMachineId for {os} {bad:?}"
                );
            }
        }
        Ok(())
    }

    // GitHub jobs stage run.sh (with _work symlink and --jitconfig), jit-config, machine-id, and env with mode 0644.
    #[test]
    fn github_job_disk_writes_runner_script_jit_and_machine_id() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-ghstage", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let stage = root.join("stage");
        fs::create_dir_all(&stage).map_err(|e| e.to_string())?;
        let env_text = format_job_env("my-img", None);
        let input = JobInput::Github {
            jit_config: "BASE64JITCONFIG",
            machine_id: "0123456789abcdef0123456789abcdef",
            env_text: &env_text,
        };
        fill_stage(&input, &stage).map_err(|e| e.to_string())?;
        for file in ["run.sh", "jit-config", "machine-id", "env"] {
            let mode = fs::metadata(stage.join(file)).map_err(|e| e.to_string())?.permissions().mode();
            assert_eq!(mode & 0o777, 0o644, "{file}");
        }
        let run_sh = fs::read_to_string(stage.join("run.sh")).map_err(|e| e.to_string())?;
        assert!(run_sh.contains("/opt/actions-runner/run.sh --jitconfig"));
        assert!(run_sh.contains("/opt/actions-runner/_work"));
        assert!(!run_sh.contains("/mnt/job/licence"));
        assert_eq!(fs::read_to_string(stage.join("jit-config")).map_err(|e| e.to_string())?, "BASE64JITCONFIG");
        assert_eq!(fs::read_to_string(stage.join("machine-id")).map_err(|e| e.to_string())?, "0123456789abcdef0123456789abcdef\n");
        assert_eq!(fs::read_to_string(stage.join("env")).map_err(|e| e.to_string())?, "RASK_IMAGE_FROM=my-img\n");
        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // format_job_env emits RASK_IMAGE_FROM always and RASK_IMAGE_SAVE only when saving.
    #[test]
    fn format_job_env_emits_from_and_optional_save() {
        assert_eq!(format_job_env("base", None), "RASK_IMAGE_FROM=base\n");
        assert_eq!(format_job_env("unity-6", Some("project-a")), "RASK_IMAGE_FROM=unity-6\nRASK_IMAGE_SAVE=project-a\n");
    }

    // Random machine IDs are 32 lowercase hex chars for Linux and 36-char lowercase dashed UUIDs for Windows.
    #[test]
    fn generate_machine_id_matches_os_format() -> Result<(), String> {
        let linux_a = generate_machine_id(GuestOs::Linux).map_err(|e| e.to_string())?;
        let linux_b = generate_machine_id(GuestOs::Linux).map_err(|e| e.to_string())?;
        assert_eq!(linux_a.len(), 32);
        assert_eq!(linux_b.len(), 32);
        assert!(linux_a.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(linux_a, linux_b);

        let win_a = generate_machine_id(GuestOs::Windows).map_err(|e| e.to_string())?;
        let win_b = generate_machine_id(GuestOs::Windows).map_err(|e| e.to_string())?;
        assert_eq!(win_a.len(), 36);
        assert_eq!(win_b.len(), 36);
        assert_ne!(win_a, win_b);
        assert_eq!(qemu::format_windows_machine_id(&win_a, Path::new("gen")).map_err(|e| e.to_string())?, win_a);
        Ok(())
    }

    // DiskCleanup removes any existing disks and the jail folder on drop, ignores missing ones (for
    // example an image that was saved and moved away, or a disk never created), and leaves the run's logs untouched.
    #[test]
    fn disk_cleanup_deletes_disks_and_keeps_logs() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-cleanup", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let jail_dir = root.join("jail-instance");
        fs::create_dir_all(jail_dir.join("root")).map_err(|e| e.to_string())?;
        let base = jail_dir.join("root/base.ext4");
        let job = jail_dir.join("root/job.ext4");
        let image = jail_dir.join("root/image.ext4"); // intentionally not created (missing)
        let log = root.join("console.log");
        fs::write(&base, "b").map_err(|e| e.to_string())?;
        fs::write(&job, "j").map_err(|e| e.to_string())?;
        fs::write(&log, "log").map_err(|e| e.to_string())?;
        {
            let _cleanup = DiskCleanup::new(root.clone(), vec![base.clone(), job.clone(), image.clone()], Some(jail_dir.clone()), None, None);
        }
        assert!(!base.exists(), "base.ext4 must be deleted");
        assert!(!job.exists(), "job.ext4 must be deleted");
        assert!(!image.exists(), "image.ext4 stays absent");
        assert!(!jail_dir.exists(), "jail folder must be deleted");
        assert!(log.exists(), "console.log must be kept");
        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // Jailed runs invoke jailer with --id, --exec-file, --uid, --gid, --chroot-base-dir, optional
    // per-build isolation flags (--netns, --new-pid-ns, --cgroup-version 2, --parent-cgroup), and
    // Firecracker's --no-api --config-file /vm.json after `--`.
    #[test]
    fn build_vm_command_passes_expected_jailer_args() {
        let run_id = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
        let jailer = JailerSetup {
            program: PathBuf::from("/usr/local/bin/jailer"),
            uid: 998,
            gid: 997,
        };
        let (program, cmd) = build_vm_command(
            Path::new("/usr/local/bin/firecracker"),
            Some(&jailer),
            None,
            run_id,
            Path::new("/var/lib/rask/jail"),
            Path::new("/vm.json"),
        );
        assert_eq!(program, PathBuf::from("/usr/local/bin/jailer"));
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert_eq!(
            args,
            [
                "--id",
                run_id,
                "--exec-file",
                "/usr/local/bin/firecracker",
                "--uid",
                "998",
                "--gid",
                "997",
                "--chroot-base-dir",
                "/var/lib/rask/jail",
                "--",
                "--no-api",
                "--config-file",
                "/vm.json",
            ]
        );

        let iso = VmIsolation {
            netns_path: Path::new("/var/run/netns/rask-job-0c07398f"),
            parent_cgroup: "system.slice/rask-host.service/rask-jobs",
        };
        let (_, iso_cmd) = build_vm_command(
            Path::new("/usr/local/bin/firecracker"),
            Some(&jailer),
            Some(iso),
            run_id,
            Path::new("/var/lib/rask/jail"),
            Path::new("/vm.json"),
        );
        let iso_args: Vec<&OsStr> = iso_cmd.get_args().collect();
        assert_eq!(
            iso_args,
            [
                "--id",
                run_id,
                "--exec-file",
                "/usr/local/bin/firecracker",
                "--uid",
                "998",
                "--gid",
                "997",
                "--chroot-base-dir",
                "/var/lib/rask/jail",
                "--netns",
                "/var/run/netns/rask-job-0c07398f",
                "--new-pid-ns",
                "--cgroup-version",
                "2",
                "--parent-cgroup",
                "system.slice/rask-host.service/rask-jobs",
                "--cgroup",
                "pids.max=256",
                "--",
                "--no-api",
                "--config-file",
                "/vm.json",
            ]
        );
    }

    // .host.lock prevents two rask-host processes on the same data folder, and startup sweeps
    // leftover jail chroots, stage folders, and disks while keeping console.log and vm.json.
    #[test]
    fn host_lock_blocks_second_host_and_sweeps_leftovers() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-locksweep", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let old_run_id = "1795000000-42";
        let jail_instance = root.join("jail").join("firecracker").join(old_run_id);
        let jail_leftover = jail_instance.join("root");
        let run_dir = root.join("runs").join(old_run_id);
        let stage_dir = run_dir.join("stage");
        fs::create_dir_all(&jail_leftover).map_err(|e| e.to_string())?;
        fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;
        fs::write(jail_leftover.join("job.ext4"), "secret").map_err(|e| e.to_string())?;
        fs::write(stage_dir.join("jit-config"), "secret").map_err(|e| e.to_string())?;
        fs::write(run_dir.join("state.ext4"), "leftover").map_err(|e| e.to_string())?;
        fs::write(run_dir.join("image.ext4"), "legacy-leftover").map_err(|e| e.to_string())?;
        fs::write(run_dir.join("console.log"), "keep-log").map_err(|e| e.to_string())?;
        fs::write(run_dir.join("vm.json"), "{}").map_err(|e| e.to_string())?;

        let lock = acquire_host_lock_and_sweep(&root).map_err(|e| e.to_string())?;
        assert!(!jail_instance.exists());
        assert!(!stage_dir.exists());
        assert!(!run_dir.join("state.ext4").exists());
        assert!(!run_dir.join("image.ext4").exists());
        assert!(run_dir.join("console.log").exists());
        assert!(run_dir.join("vm.json").exists());

        // A second acquire while the first lock is held must fail with HostLocked.
        let second = acquire_host_lock_and_sweep(&root);
        assert!(matches!(second, Err(RunError::HostLocked { .. })), "expected HostLocked, got: {second:?}");

        drop(lock);
        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // reclaim_jailed_image refuses a symlink (O_NOFOLLOW) so a VM cannot redirect fchown/fchmod.
    #[test]
    fn reclaim_jailed_image_refuses_symlink() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-reclaim", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        fs::create_dir_all(&root).map_err(|e| e.to_string())?;
        let target = root.join("secret");
        let link = root.join("image.ext4");
        fs::write(&target, "secret").map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(&target, &link).map_err(|e| e.to_string())?;

        let err = match reclaim_jailed_image(&link) {
            Ok(()) => return Err(String::from("expected symlink reclaim to fail")),
            Err(error) => error.to_string(),
        };
        assert!(err.contains("without following symlinks"), "{err}");
        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // Startup leftover sweep removes 2-disk Windows files (`state.raw`, `job.raw`, `job.raw.part`,
    // `ovmf-vars.fd`) and legacy files while keeping `console.log` and `qemu.log`.
    #[test]
    fn sweep_leftovers_cleans_windows_disks_and_keeps_logs() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-win-sweep", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let run_dir = root.join("runs").join("017f22e2-79b0-7cc3-98c4-dc0c0c07398f");
        fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        for name in ["state.raw", "job.raw", "job.raw.part", "ovmf-vars.fd", "console.log", "qemu.log"] {
            fs::write(run_dir.join(name), "data").map_err(|e| e.to_string())?;
        }

        let none = HashSet::new();
        sweep_leftovers_excluding(&root, &none);

        for gone in ["state.raw", "job.raw", "job.raw.part", "ovmf-vars.fd"] {
            assert!(!run_dir.join(gone).exists(), "{gone} must be swept");
        }
        assert!(run_dir.join("console.log").exists(), "console.log must be kept");
        assert!(run_dir.join("qemu.log").exists(), "qemu.log must be kept");
        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // DiskCleanup and sweep_leftovers_excluding restore 0700 on run_dir and 0600 on console.log,
    // preventing cross-run DAC leaks after a jailed Windows run or crash.
    #[test]
    fn cleanup_and_sweep_restore_run_dir_and_console_permissions() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-perm-restore", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let run1 = root.join("runs/017f22e2-79b0-7cc3-98c4-dc0c0c07398f");
        let run2 = root.join("runs/017f22e2-79b0-7cc3-98c4-dc0c0c073990");
        fs::create_dir_all(&run1).map_err(|e| e.to_string())?;
        fs::create_dir_all(&run2).map_err(|e| e.to_string())?;
        let log1 = run1.join("console.log");
        let log2 = run2.join("console.log");
        fs::write(&log1, "log1").map_err(|e| e.to_string())?;
        fs::write(&log2, "log2").map_err(|e| e.to_string())?;
        fs::set_permissions(&run1, Permissions::from_mode(0o710)).map_err(|e| e.to_string())?;
        fs::set_permissions(&log1, Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
        fs::set_permissions(&run2, Permissions::from_mode(0o710)).map_err(|e| e.to_string())?;
        fs::set_permissions(&log2, Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;

        let cleanup = DiskCleanup::new(root.clone(), Vec::new(), None, None, Some(run1.clone()));
        cleanup.finish()?;
        assert_eq!(fs::metadata(&run1).map_err(|e| e.to_string())?.permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&log1).map_err(|e| e.to_string())?.permissions().mode() & 0o777, 0o600);

        let none = HashSet::new();
        sweep_leftovers_excluding(&root, &none);
        assert_eq!(fs::metadata(&run2).map_err(|e| e.to_string())?.permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&log2).map_err(|e| e.to_string())?.permissions().mode() & 0o777, 0o600);

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // DiskCleanup::finish returns Err explicitly when DAC reclaim fails (for example a symlinked
    // console.log), rather than silently logging a warning and letting the caller release the pool.
    #[test]
    fn disk_cleanup_finish_reports_reclaim_failure_explicitly() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-cleanup-err", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let run_dir = root.join("run");
        fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        let target = root.join("outside.txt");
        fs::write(&target, "secret").map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(&target, run_dir.join("console.log")).map_err(|e| e.to_string())?;

        let cleanup = DiskCleanup::new(root.clone(), Vec::new(), None, None, Some(run_dir.clone()));
        let err = match cleanup.finish() {
            Ok(()) => return Err(String::from("expected DiskCleanup::finish to fail on symlinked console.log")),
            Err(error) => error,
        };
        assert!(err.contains("cannot reclaim"), "{err}");
        assert!(err.contains("without following symlinks"), "{err}");
        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // Ended::ExitedUnknownStatus reports the reason explicitly and keeps the image-save gate
    // strictly closed even when console.log contains RASK-EXIT 0.
    #[test]
    fn ended_unknown_status_reports_reason_and_never_saves() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-unknown-status", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let run_dir = root.join("runs/017f22e2-79b0-7cc3-98c4-dc0c0c07398f");
        fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        let console_log = run_dir.join("console.log");
        let state_clone = run_dir.join("state.ext4");
        fs::write(&console_log, "RASK-EXIT 0\n").map_err(|e| e.to_string())?;
        fs::write(&state_clone, "state-bytes").map_err(|e| e.to_string())?;

        let save_name = ImageName::new("client").map_err(|e| e.to_string())?;
        let reason = "hypervisor process 12345 exited (pidfd readable) but could not be reaped";
        let local_store = LocalBtrfs::new(root.clone());
        let outcome = finish_vm_run(
            FinishedVmRun {
                os: GuestOs::Linux,
                run_folder: run_dir.clone(),
                console_log: console_log.clone(),
                state_clone: &state_clone,
                #[cfg(feature = "s3")]
                prepared_disk: PreparedDisk {
                    parent_disk: state_clone.clone(),
                    parent_state: None,
                    parent_chunks: None,
                },
                run_cgroup: None,
                is_jailed: false,
                minutes: 10,
                ended: Ended::ExitedUnknownStatus { reason: reason.to_owned() },
            },
            Some(&save_name),
            None,
            &local_store,
        );
        match outcome {
            Err(RunError::NoResult { hypervisor, .. }) => {
                assert!(hypervisor.contains("unknown exit status"), "{hypervisor}");
                assert!(hypervisor.contains(reason), "{hypervisor}");
            }
            other => {
                return Err(format!("expected RunError::NoResult for ExitedUnknownStatus, got {other:?}"));
            }
        }
        // Image-save gate must stay closed: no version saved and state_clone untouched.
        assert!(
            images::latest(&root, GuestOs::Linux, &save_name).map_err(|e| e.to_string())?.is_none(),
            "image must never be saved on unknown exit status"
        );
        assert!(state_clone.exists(), "state_clone must not be moved");
        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // Injected `&dyn StorageProvider` drives both `clone_state_source` (prepare) and `finish_vm_run` (save).
    #[test]
    fn mock_storage_provider_drives_prepare_and_finish_lifecycle() -> Result<(), String> {
        use std::collections::HashSet;
        use std::os::unix::process::ExitStatusExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use crate::images::{DeletedImage, Inventory, SpaceSummary};
        use crate::storage::SavedVersion;

        struct MockProvider {
            prepares: AtomicUsize,
            saves: AtomicUsize,
        }
        impl StorageProvider for MockProvider {
            fn has_base(&self, _os: GuestOs) -> Result<bool, StorageError> {
                Ok(true)
            }
            fn has_image(&self, _os: GuestOs, _name: &ImageName) -> Result<bool, StorageError> {
                Ok(true)
            }
            fn prepare_run_disk(&self, _os: GuestOs, _source: &StartFrom, dest: &Path) -> Result<PreparedDisk, StorageError> {
                self.prepares.fetch_add(1, Ordering::SeqCst);
                fs::write(dest, "prepared-by-mock").map_err(|error| StorageError::Io {
                    action: "write mock disk",
                    path: dest.to_owned(),
                    error,
                })?;
                Ok(PreparedDisk {
                    parent_disk: PathBuf::from("/mock/base.ext4"),
                    parent_state: None,
                    parent_chunks: None,
                })
            }
            fn save_run_disk(&self, _os: GuestOs, _name: &ImageName, _disk: &Path, _options: SaveOptions<'_>) -> Result<SavedVersion, StorageError> {
                self.saves.fetch_add(1, Ordering::SeqCst);
                Ok(SavedVersion { version: 7 })
            }
            fn discard_run_disk(&self, _disk: &Path) -> Result<(), StorageError> {
                Ok(())
            }
            fn sweep_stray(&self, _skip: &HashSet<String>) {}
            fn list_inventory(&self, _filter_os: Option<GuestOs>) -> Result<Inventory, StorageError> {
                Ok(Inventory {
                    bases: Vec::new(),
                    images: Vec::new(),
                    space: SpaceSummary { free_bytes: 0, total_bytes: 0 },
                })
            }
            fn delete_image(&self, os: GuestOs, name: &ImageName, _ver: Option<u64>) -> Result<DeletedImage, StorageError> {
                Ok(DeletedImage {
                    os,
                    name: name.as_str().to_owned(),
                    deleted_versions: Vec::new(),
                })
            }
        }

        let root = std::env::temp_dir().join(format!("rask-host-test-{}-mock-storage", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let run_dir = root.join("runs/017f22e2-79b0-7cc3-98c4-dc0c0c073999");
        fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        let state_clone = run_dir.join("state.ext4");
        let console_log = run_dir.join("console.log");
        fs::write(&console_log, "\nRASK-EXIT 0\n").map_err(|e| e.to_string())?;

        let provider = MockProvider {
            prepares: AtomicUsize::new(0),
            saves: AtomicUsize::new(0),
        };
        let prepared = clone_state_source(&root, GuestOs::Linux, VmStateSource::StartFrom(&StartFrom::Base), &state_clone, &provider)
            .map_err(|e| e.to_string())?;
        assert_eq!(provider.prepares.load(Ordering::SeqCst), 1);
        assert_eq!(prepared.parent_disk, Path::new("/mock/base.ext4"));
        assert_eq!(fs::read_to_string(&state_clone).map_err(|e| e.to_string())?, "prepared-by-mock");

        let save_name = ImageName::new("mock-saved").map_err(|e| e.to_string())?;
        let done = finish_vm_run(
            FinishedVmRun {
                os: GuestOs::Linux,
                run_folder: run_dir,
                console_log,
                state_clone: &state_clone,
                #[cfg(feature = "s3")]
                prepared_disk: prepared,
                run_cgroup: None,
                is_jailed: false,
                minutes: 10,
                ended: Ended::Exited(ExitStatus::from_raw(0)),
            },
            Some(&save_name),
            None,
            &provider,
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(provider.saves.load(Ordering::SeqCst), 1);
        let saved = done.saved.ok_or("expected saved image from mock provider")?;
        assert_eq!(saved.version, 7);
        assert_eq!(saved.name, "mock-saved");

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // wait_pidfd_loop returns Ended::ExitedUnknownStatus when pidfd signals exit but reaping yields None.
    #[test]
    fn wait_pidfd_loop_returns_unknown_status_when_unreapable() -> Result<(), String> {
        let watched = std::env::temp_dir().join(format!("rask-host-test-{}-unreapable", std::process::id()));
        fs::write(&watched, "ok").map_err(|e| e.to_string())?;
        let mut child = Command::new("true").spawn().map_err(|e| e.to_string())?;
        let pid = child_pid(&child).map_err(|e| e.to_string())?;
        let ended = wait_pidfd_loop(pid, Duration::from_secs(5), &watched, 1024, Duration::from_secs(60), || false, || Ok(None)).map_err(|e| e.to_string())?;
        // Always reap our test child so it does not stay a zombie.
        let _status = child.wait().map_err(|e| e.to_string())?;
        match ended {
            Ended::ExitedUnknownStatus { reason } => {
                assert!(reason.contains("could not be reaped"), "{reason}");
            }
            other @ (Ended::Exited(_) | Ended::TimeUp | Ended::ConsoleTooBig | Ended::JobGone) => {
                return Err(format!("expected Ended::ExitedUnknownStatus, got {other:?}"));
            }
        }
        fs::remove_file(&watched).map_err(|e| e.to_string())
    }

    // cleanup_run_artifacts and sweep_leftovers_excluding clean canonicalized/versioned jail exec dirs.
    #[test]
    fn cleanup_and_sweep_remove_versioned_firecracker_jail_dirs() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-versioned-jail", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let run_a = "run-versioned-a";
        let run_b = "run-versioned-b";
        let jail_a = root.join("jail").join("firecracker-v1.17.0-x86_64").join(run_a).join("root");
        let jail_b = root.join("jail").join("firecracker-v1.17.0-x86_64").join(run_b).join("root");
        let run_dir_a = root.join("runs").join(run_a);
        fs::create_dir_all(&jail_a).map_err(|e| e.to_string())?;
        fs::create_dir_all(&jail_b).map_err(|e| e.to_string())?;
        fs::create_dir_all(&run_dir_a).map_err(|e| e.to_string())?;
        fs::write(jail_a.join("job.ext4"), b"secret").map_err(|e| e.to_string())?;
        fs::write(jail_b.join("job.ext4"), b"secret").map_err(|e| e.to_string())?;

        cleanup_run_artifacts(&root, &run_dir_a, run_a)?;
        assert!(!root.join("jail/firecracker-v1.17.0-x86_64").join(run_a).exists());
        assert!(jail_b.exists(), "unrelated run jail must remain untouched");

        let skip = HashSet::new();
        sweep_leftovers_excluding(&root, &skip);
        assert!(!root.join("jail/firecracker-v1.17.0-x86_64").join(run_b).exists());
        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // Mid-run cancellation watchdog gives one 30 s grace window (kills on 2nd consecutive
    // CancelledOnOurRunner), never kills on PickedUpByUs, and preserves the multi-slot job-swap guard.
    #[test]
    fn mid_run_cancellation_watchdog_enforces_grace_window_and_swap_guard() {
        let mut unexpected_busy_checks = 0_u32;
        let mut no_busy = || {
            unexpected_busy_checks += 1;
            None
        };

        // Normal pickup -> running -> 1st cancel sighting (grace) -> 2nd cancel sighting (kill).
        let mut phase = WatchPhase::WaitingPickup;
        assert!(!advance_watch_phase(&mut phase, 10, JobPickupState::StillQueued, &mut no_busy));
        assert_eq!(phase, WatchPhase::WaitingPickup);
        assert!(!advance_watch_phase(&mut phase, 10, JobPickupState::PickedUpByUs, &mut no_busy));
        assert_eq!(phase, WatchPhase::Running { cancel_strikes: 0 });
        assert!(!advance_watch_phase(&mut phase, 10, JobPickupState::CancelledOnOurRunner, &mut no_busy));
        assert_eq!(phase, WatchPhase::Running { cancel_strikes: 1 });
        // A non-cancelled sighting resets strikes (only consecutive cancelled sightings trigger kill).
        assert!(!advance_watch_phase(&mut phase, 10, JobPickupState::PickedUpByUs, &mut no_busy));
        assert_eq!(phase, WatchPhase::Running { cancel_strikes: 0 });
        assert!(!advance_watch_phase(&mut phase, 10, JobPickupState::CancelledOnOurRunner, &mut no_busy));
        assert!(advance_watch_phase(&mut phase, 10, JobPickupState::CancelledOnOurRunner, &mut no_busy));

        // Cancelled right after pickup before first poll still gets one grace window.
        let mut fast = WatchPhase::WaitingPickup;
        assert!(!advance_watch_phase(&mut fast, 11, JobPickupState::CancelledOnOurRunner, &mut no_busy));
        assert_eq!(fast, WatchPhase::Running { cancel_strikes: 1 });
        assert!(advance_watch_phase(&mut fast, 11, JobPickupState::CancelledOnOurRunner, &mut no_busy));

        // Pre-pickup Gone + Idle aborts immediately; Gone + Busy transitions to RunningSwapped and never aborts.
        let mut pre_idle = WatchPhase::WaitingPickup;
        assert!(advance_watch_phase(&mut pre_idle, 12, JobPickupState::Gone, || Some(RunnerBusyState::Idle)));

        let mut swapped = WatchPhase::WaitingPickup;
        assert!(!advance_watch_phase(&mut swapped, 13, JobPickupState::Gone, || Some(RunnerBusyState::Busy)));
        assert_eq!(swapped, WatchPhase::RunningSwapped);
        assert!(!advance_watch_phase(&mut swapped, 13, JobPickupState::CancelledOnOurRunner, &mut no_busy));
        assert_eq!(unexpected_busy_checks, 0);
    }

    // Run log pruning removes expired and oversized finished folders oldest-first
    // while never touching active runs, folders with resources.json, or symlinks.
    #[test]
    fn prune_run_logs_respects_age_size_active_and_manifests() -> Result<(), String> {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("rask-host-test-{}-prune-logs", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let runs_dir = root.join("runs");
        fs::create_dir_all(&runs_dir).map_err(|e| e.to_string())?;

        let day_ms: u64 = 86_400_000;
        let now_ms: u64 = 1_800_000_000_000;
        let make_uuid = |ms: u64, tail: u8| -> String { uuid::Builder::from_unix_timestamp_millis(ms, &[tail; 10]).into_uuid().hyphenated().to_string() };

        let old_expired = make_uuid(now_ms - 20 * day_ms, 1);
        let old_active = make_uuid(now_ms - 20 * day_ms, 2);
        let old_manifest = make_uuid(now_ms - 20 * day_ms, 3);
        let recent_a = make_uuid(now_ms - 3 * day_ms, 4);
        let recent_b = make_uuid(now_ms - 2 * day_ms, 5);
        let recent_c = make_uuid(now_ms - day_ms, 6);

        for (id, size) in [
            (&old_expired, 1000_usize),
            (&old_active, 1000),
            (&old_manifest, 1000),
            (&recent_a, 1000),
            (&recent_b, 1000),
            (&recent_c, 1000),
        ] {
            let dir = runs_dir.join(id);
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            fs::write(dir.join("console.log"), vec![b'x'; size]).map_err(|e| e.to_string())?;
        }
        fs::write(runs_dir.join(&old_manifest).join(resources::MANIFEST_FILE), b"{}").map_err(|e| e.to_string())?;

        // Symlink inside runs/ must never be followed or deleted.
        let outside = root.join("outside-target");
        fs::create_dir_all(&outside).map_err(|e| e.to_string())?;
        fs::write(outside.join("keep.txt"), b"keep").map_err(|e| e.to_string())?;
        let link_path = runs_dir.join(make_uuid(now_ms - 30 * day_ms, 7));
        symlink(&outside, &link_path).map_err(|e| e.to_string())?;

        // Retention 14 days + max_bytes 2500: deletes old_expired (age) and recent_a (size),
        // keeping recent_b + recent_c (2000 B <= 2500 B), old_active, old_manifest, and outside.
        let (deleted, reclaimed) = prune_run_logs_at(&root, 14, 2500, now_ms, |id| id == old_active);
        assert_eq!(deleted, 2);
        assert_eq!(reclaimed, 2000);
        assert!(!runs_dir.join(&old_expired).exists());
        assert!(!runs_dir.join(&recent_a).exists());
        assert!(runs_dir.join(&old_active).exists());
        assert!(runs_dir.join(&old_manifest).exists());
        assert!(runs_dir.join(&recent_b).exists());
        assert!(runs_dir.join(&recent_c).exists());
        assert!(outside.join("keep.txt").exists());
        assert!(link_path.symlink_metadata().is_ok());

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // Available_mib reports positive free space via statvfs.
    #[test]
    fn available_mib_reports_positive_space_on_temp_dir() -> Result<(), String> {
        let free = available_mib(&std::env::temp_dir()).map_err(|e| e.to_string())?;
        assert!(free > 0, "expected positive free MiB on temp dir, got {free}");
        Ok(())
    }

    // Non-blocking host lock probe reports false when unlocked and true while `.host.lock` is held.
    #[test]
    fn try_check_host_lock_held_detects_active_daemon_lock() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-host-lock-probe-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        fs::create_dir_all(&root).map_err(|e| e.to_string())?;

        assert!(!try_check_host_lock_held(&root), "missing lock file must report false");
        let lock = acquire_host_lock(&root).map_err(|e| e.to_string())?;
        assert!(try_check_host_lock_held(&root), "held lock must report true");
        // Explicitly unlock before drop so a concurrent test thread mid-fork (before O_CLOEXEC
        // closes its inherited copy) cannot transiently keep the flock held during the probe.
        lock.unlock().map_err(|e| e.to_string())?;
        drop(lock);
        assert!(!try_check_host_lock_held(&root), "released lock must report false");

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // Fast-exit zombie detection parses `/proc/<pid>/stat` (including spaces/parens in comm) and matches exact cgroup v2 path.
    #[test]
    fn proc_zombie_and_cgroup_matchers_are_exact() {
        assert!(proc_stat_is_zombie_child("1234 (firecracker) Z 999 999 0", 999));
        assert!(proc_stat_is_zombie_child("1234 (weird (name)) Z 999 999 0", 999));
        assert!(!proc_stat_is_zombie_child("1234 (firecracker) S 999 999 0", 999));
        assert!(!proc_stat_is_zombie_child("1234 (firecracker) Z 888 888 0", 999));

        assert!(proc_cgroup_matches("0::/rask-jobs/abc123\n", "rask-jobs/abc123"));
        assert!(!proc_cgroup_matches("0::/rask-jobs/abc1234\n", "rask-jobs/abc123"));
        assert!(!proc_cgroup_matches("0::/other/rask-jobs/abc123\n", "rask-jobs/abc123"));
    }
}
