// The first and only program the kernel starts in a Rask VM.
// It must never return: when PID 1 exits, the kernel panics. Every path ends in `end_vm`.

use std::ffi::CStr;
use std::fmt;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::thread::sleep;
use std::time::Duration;

use rustix::fs::sync;
use rustix::io::Errno;
use rustix::mount::{MountFlags, UnmountFlags, mount, mount_remount, unmount};
use rustix::process::{Pid, Signal, kill_process_group};
use rustix::system::{RebootCommand, reboot};

/// Print one line on the console, which Firecracker shows on the host.
fn say(message: &str) {
    // If the console itself is broken there is nobody left to tell, so a write error is dropped on purpose.
    writeln!(std::io::stderr(), "{message}").unwrap_or(());
}

/// Switch the VM off. Firecracker has no power button: a reboot request ends the VM because the host boots
/// it with `reboot=k`. The loop is for a reboot that is not instant or that fails: the caller
/// must never continue or exit. `program` names the caller in the error line, for example `RASK-INIT`.
fn end_vm(program: &str) -> ! {
    if let Err(errno) = reboot(RebootCommand::Restart) {
        say(&format!(
            "{program}: cannot end the VM, reboot(2) failed: {errno}. To fix: use the Firecracker project's guest kernel, and boot it with reboot=k"
        ));
    }
    loop {
        sleep(Duration::from_secs(1));
    }
}

/// The id of the `runner` user, the only ordinary user in the base. The base script creates it
/// with this id; init uses the number so it does not have to read the user list.
const RUNNER_UID: u32 = 1000;

/// The group id of the `runner` user: the same number as the user id.
const RUNNER_GID: u32 = 1000;

/// The runner's home folder on the root state disk.
const RUNNER_HOME: &str = "/home/runner";

/// The runner's workspace folder on the root state disk.
const RUNNER_WORK_DIR: &str = "/home/runner/work";

/// The PATH the job gets: the folders where programs are found, in search order. The kernel starts init
/// with no PATH.
const JOB_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Optional per-job environment file (`KEY=VALUE` lines) placed by the host on the job disk.
const JOB_ENV_PATH: &str = "/mnt/job/env";

/// Directories on `/` whose direct children are scrubbed before remounting read-only.
const SCRUB_DIRS: [&str; 3] = ["/tmp", "/var/tmp", "/opt/actions-runner/_diag"];

/// A disk can stay busy for a moment after its last process is killed. Init retries unmount and
/// read-only remount this many times, this long apart: 5 seconds in all.
const UNMOUNT_TRIES: u32 = 100;
const UNMOUNT_WAIT: Duration = Duration::from_millis(50);

/// Everything that can go wrong in init's own setup. Each case says what failed, where and how to fix it.
enum InitError {
    Mount {
        fstype: &'static str,
        source: &'static str,
        target: &'static str,
        errno: Errno,
        fix: &'static str,
    },
    RemountReadOnly {
        target: &'static str,
        errno: Errno,
        fix: &'static str,
    },
    CreateFolder {
        path: &'static str,
        error: std::io::Error,
        fix: &'static str,
    },
    ChangeOwner {
        path: &'static str,
        uid: u32,
        error: std::io::Error,
        fix: &'static str,
    },
    /// `action` is "read", "write", "remove" or "inspect".
    File {
        action: &'static str,
        path: String,
        error: std::io::Error,
        fix: &'static str,
    },
    EmptyFile {
        path: String,
        fix: &'static str,
    },
    InvalidEnvLine {
        path: String,
        line_number: usize,
        reason: &'static str,
    },
    Unmount {
        target: &'static str,
        errno: Errno,
        fix: &'static str,
    },
    EndProcesses {
        errno: Errno,
        fix: &'static str,
    },
    WrongOwner {
        path: String,
        expected_uid: u32,
        actual_uid: u32,
        fix: &'static str,
    },
    /// The job script could not be started at all, which is not the same as a job that failed.
    StartJob {
        script: String,
        uid: u32,
        error: std::io::Error,
        fix: &'static str,
    },
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InitError::Unmount { target, errno, fix } => write!(f, "RASK-INIT: cannot unmount {target}: {errno}. To fix: {fix}"),
            InitError::RemountReadOnly { target, errno, fix } => write!(f, "RASK-INIT: cannot remount {target} read-only: {errno}. To fix: {fix}"),
            InitError::EndProcesses { errno, fix } => write!(f, "RASK-INIT: cannot end the processes the job left running: {errno}. To fix: {fix}"),
            InitError::WrongOwner { path, expected_uid, actual_uid, fix } => write!(f, "RASK-INIT: {path} is owned by user {actual_uid}, not user {expected_uid}. To fix: {fix}"),
            InitError::StartJob { script, uid, error, fix } => write!(f, "RASK-INIT: cannot start the job script {script} as user {uid}: {error}. To fix: {fix}"),
            InitError::File { action, path, error, fix } => write!(f, "RASK-INIT: cannot {action} the file {path}: {error}. To fix: {fix}"),
            InitError::EmptyFile { path, fix } => {
                write!(f, "RASK-INIT: the file {path} is empty. To fix: {fix}")
            }
            InitError::InvalidEnvLine { path, line_number, reason } => {
                write!(
                    f,
                    "RASK-INIT: invalid environment entry in {path} on line {line_number}: {reason}. To fix: write one KEY=VALUE entry per line using ASCII letters, digits, and underscores for KEY"
                )
            }
            InitError::ChangeOwner { path, uid, error, fix } => write!(f, "RASK-INIT: cannot make user {uid} the owner of {path}: {error}. To fix: {fix}"),
            InitError::CreateFolder { path, error, fix } => write!(f, "RASK-INIT: cannot create the folder {path}: {error}. To fix: {fix}"),
            InitError::Mount { fstype, source, target, errno, fix } => write!(f, "RASK-INIT: cannot mount {source} ({fstype}) at {target}: {errno}. To fix: {fix}"),
        }
    }
}

/// Mount a filesystem with no flags and no options.
fn mount_fs(source: &'static str, target: &'static str, fstype: &'static str, fix: &'static str) -> Result<(), InitError> {
    mount(source, target, fstype, MountFlags::empty(), None::<&CStr>).map_err(|errno| InitError::Mount { fstype, source, target, errno, fix })
}

fn retry_busy(mut op: impl FnMut() -> Result<(), Errno>) -> Result<(), Errno> {
    for _ in 0..UNMOUNT_TRIES {
        match op() {
            Ok(()) => return Ok(()),
            Err(errno) if errno == Errno::BUSY => sleep(UNMOUNT_WAIT),
            Err(errno) => return Err(errno),
        }
    }
    Err(Errno::BUSY)
}

/// Unmount a disk, so everything written to it is on the disk and it is left clean. A disk is busy while a
/// process still has a file open on it, and a process that was just killed may need a moment to go, so a
/// busy disk is tried again a few times before it is an error.
fn unmount_fs(target: &'static str, fix: &'static str) -> Result<(), InitError> {
    retry_busy(|| unmount(target, UnmountFlags::empty())).map_err(|errno| InitError::Unmount { target, errno, fix })
}

/// Remount a filesystem read-only (`MS_REMOUNT | MS_RDONLY`), retrying boundedly while exiting processes
/// release open writable file descriptors.
fn remount_read_only(target: &'static str, fix: &'static str) -> Result<(), InitError> {
    retry_busy(|| mount_remount(target, MountFlags::RDONLY, "")).map_err(|errno| InitError::RemountReadOnly { target, errno, fix })
}

/// Kill every process except init itself: whatever the job left running, such as a build server that
/// outlives its build. Such a process could keep writing to a disk after it was unmounted, or keep it
/// busy. This is `kill -9 -1`. Never call it in a test: it ends every process the user can signal.
fn end_leftover_processes() -> Result<(), InitError> {
    match kill_process_group(Pid::INIT, Signal::KILL) {
        Ok(()) => Ok(()),
        // Nothing to signal: no process was left.
        Err(errno) if errno == Errno::SRCH => Ok(()),
        Err(errno) => Err(InitError::EndProcesses {
            errno,
            fix: "run init as root (the kernel does that), as the only process that stays",
        }),
    }
}

/// Create a folder (and its parents). It is not an error if it already exists.
fn create_folder(path: &'static str, fix: &'static str) -> Result<(), InitError> {
    std::fs::create_dir_all(path).map_err(|error| InitError::CreateFolder { path, error, fix })
}

/// Make `uid` (and optional `gid`) the owner of a file or folder (non-recursive).
fn change_owner(path: &'static str, uid: u32, gid: Option<u32>, fix: &'static str) -> Result<(), InitError> {
    std::os::unix::fs::chown(path, Some(uid), gid).map_err(|error| InitError::ChangeOwner { path, uid, error, fix })
}

/// Copy the job's machine id (a file from the job disk) to `/etc/machine-id`. A missing or
/// empty id is an error: without it every VM would run without a unique per-job machine identity.
fn install_machine_id(from: &str, to: &str) -> Result<(), InitError> {
    let id = std::fs::read(from).map_err(|error| InitError::File {
        action: "read",
        path: from.to_owned(),
        error,
        fix: "the host must put a machine-id file at the top of the job disk",
    })?;
    if id.trim_ascii().is_empty() {
        return Err(InitError::EmptyFile {
            path: from.to_owned(),
            fix: "the host must write the machine id into the file",
        });
    }
    // Remove any pre-existing file or symlink first so a dangling or redirected `/etc/machine-id`
    // symlink is replaced rather than followed.
    remove_file_if_exists(Path::new(to), "make the root disk writable")?;
    std::fs::write(to, &id).map_err(|error| InitError::File {
        action: "write",
        path: to.to_owned(),
        error,
        fix: "make the root disk writable, and keep /etc in the base",
    })
}

/// The arguments the host booted the kernel with (Firecracker's `boot_args`).
fn read_kernel_command_line() -> Result<String, InitError> {
    std::fs::read_to_string("/proc/cmdline").map_err(|error| InitError::File {
        action: "read",
        path: "/proc/cmdline".to_owned(),
        error,
        fix: "mount /proc first (the kernel does not do it)",
    })
}

/// Remove a file if it exists, ignoring `NotFound`.
fn remove_file_if_exists(path: &Path, fix: &'static str) -> Result<(), InitError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(InitError::File {
            action: "remove",
            path: path.display().to_string(),
            error,
            fix,
        }),
    }
}

/// An `ip=` argument means the host gave this VM a network: the kernel has set the address, but not the DNS
/// server (the one that turns names into addresses), so write one. Without `ip=` there is no network and
/// the file stays as it is. The server is fixed for now; a setting for it is a long-term idea.
fn configure_dns(command_line: &str, resolv_conf: &str) -> Result<(), InitError> {
    if !command_line.split_ascii_whitespace().any(|argument| argument.starts_with("ip=")) {
        return Ok(());
    }
    // The file may be a link that points nowhere, and writing through it would fail, so remove it first.
    remove_file_if_exists(Path::new(resolv_conf), "make the root disk writable")?;
    std::fs::write(resolv_conf, "nameserver 1.1.1.1\n").map_err(|error| InitError::File {
        action: "write",
        path: resolv_conf.to_owned(),
        error,
        fix: "make the root disk writable, and keep /etc in the base",
    })
}

/// Check that `path` exists and belongs to `uid`. Used on the runner's home folder: if the base has no
/// `runner` user, caches and tools would fail later with confusing messages.
fn check_owner(path: &str, uid: u32, fix: &'static str) -> Result<(), InitError> {
    let metadata = std::fs::metadata(path).map_err(|error| InitError::File {
        action: "inspect",
        path: path.to_owned(),
        error,
        fix,
    })?;
    if metadata.uid() != uid {
        return Err(InitError::WrongOwner {
            path: path.to_owned(),
            expected_uid: uid,
            actual_uid: metadata.uid(),
            fix,
        });
    }
    Ok(())
}

/// Parse `KEY=VALUE` lines from a job `env` file (ignoring blank lines).
fn parse_env_file(contents: &str, path: &str) -> Result<Vec<(String, String)>, InitError> {
    let mut entries = Vec::new();
    for (index, raw_line) in contents.lines().enumerate() {
        let line_number = index.saturating_add(1);
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(InitError::InvalidEnvLine {
                path: path.to_owned(),
                line_number,
                reason: "expected KEY=VALUE",
            });
        };
        if !is_valid_env_key(key) {
            return Err(InitError::InvalidEnvLine {
                path: path.to_owned(),
                line_number,
                reason: "key must start with an ASCII letter or '_' and contain only ASCII letters, digits, and '_'",
            });
        }
        if value.contains('\0') {
            return Err(InitError::InvalidEnvLine {
                path: path.to_owned(),
                line_number,
                reason: "value must not contain NUL bytes",
            });
        }
        entries.push((key.to_owned(), value.to_owned()));
    }
    Ok(entries)
}

/// Returns true if `key` is a valid POSIX environment variable name (`[A-Za-z_][A-Za-z0-9_]*`).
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

/// Read and parse an optional `env` file (`KEY=VALUE` lines). A missing file returns an empty list.
fn load_optional_env_file(path: &str) -> Result<Vec<(String, String)>, InitError> {
    let contents = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(InitError::File {
                action: "read",
                path: path.to_owned(),
                error,
                fix: "ensure /mnt/job/env is valid UTF-8 and readable on the job disk",
            });
        }
    };
    parse_env_file(&contents, path)
}

/// Remove every direct child inside `dir`, keeping `dir` itself.
/// Missing directories or already-vanished entries are ignored. Refuses to traverse if `dir`
/// itself is a symlink or non-directory (removing only the link/file itself), and never follows
/// child symlinks into external directories.
fn clear_dir_children(dir: &Path) -> Result<(), InitError> {
    let fix = "make the root disk writable and stop all processes before scrubbing";
    let dir_meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(InitError::File {
                action: "inspect",
                path: dir.display().to_string(),
                error,
                fix,
            });
        }
    };
    if !dir_meta.file_type().is_dir() {
        return remove_file_if_exists(dir, fix);
    }

    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(InitError::File {
                action: "inspect",
                path: dir.display().to_string(),
                error,
                fix,
            });
        }
    };

    for entry_result in entries {
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(InitError::File {
                    action: "inspect",
                    path: dir.display().to_string(),
                    error,
                    fix,
                });
            }
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(InitError::File {
                    action: "inspect",
                    path: path.display().to_string(),
                    error,
                    fix,
                });
            }
        };
        let remove_result = if file_type.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match remove_result {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(InitError::File {
                    action: "remove",
                    path: path.display().to_string(),
                    error,
                    fix,
                });
            }
        }
    }
    Ok(())
}

/// Scrub per-job identity, resolver, temp files, and runner diagnostics on `/` before saving.
fn scrub_root_state() -> Result<(), InitError> {
    let fix = "make the root disk writable and stop all processes before scrubbing";
    remove_file_if_exists(Path::new("/etc/machine-id"), fix)?;
    remove_file_if_exists(Path::new("/etc/resolv.conf"), fix)?;
    for dir in SCRUB_DIRS {
        clear_dir_children(Path::new(dir))?;
    }
    Ok(())
}

/// How a job that ran ended. `number` turns it into the one number the host reads from
/// `RASK-EXIT` (and a copy in `exit-status` for a person): 0 means the job passed, any other number means the
/// customer's job failed.
#[derive(Debug, PartialEq)]
enum JobResult {
    /// The script ended with exit code 0.
    Passed,
    /// The script ended with a non-zero exit code.
    Failed(u8),
    /// A signal ended the script. Not only a kill (9, for example when the kernel ran out of memory): also a
    /// crash such as 11 (a bad memory access) or 6 (the program aborted itself).
    Killed(u8),
    /// The wait status holds neither an exit code nor a signal, or a number out of range. Linux does not
    /// do this; it is listed so the `match` in `number` covers every case.
    Unknown,
}

impl JobResult {
    fn from_status(status: ExitStatus) -> JobResult {
        if let Some(code) = status.code() {
            match u8::try_from(code) {
                Ok(0) => JobResult::Passed,
                Ok(code) => JobResult::Failed(code),
                Err(_) => JobResult::Unknown,
            }
        } else if let Some(signal) = status.signal() {
            match u8::try_from(signal) {
                Ok(signal) => JobResult::Killed(signal),
                Err(_) => JobResult::Unknown,
            }
        } else {
            JobResult::Unknown
        }
    }

    /// The line for the console. It starts with a newline, so that a job that left a half-written
    /// line cannot hide it: the host reads only lines that start with `RASK-EXIT`.
    fn console_line(&self) -> String {
        format!("\nRASK-EXIT {}", self.number())
    }

    /// The number for `exit-status`: the exit code, or 128 plus the signal number for a killed job (the
    /// shell's own convention), or 255 for `Unknown`. Always 0 to 255.
    fn number(&self) -> u8 {
        match self {
            JobResult::Passed => 0,
            JobResult::Failed(code) => *code,
            JobResult::Killed(signal) => signal.saturating_add(128),
            JobResult::Unknown => u8::MAX,
        }
    }
}

/// Run the job script with `sh`, as user `uid` and group `gid`, and wait for it to end.
/// An error means the job could not be started, which the host must not mistake for a job that failed:
/// a missing script, or a user or shell that is missing from the base.
fn run_job(script: &str, uid: u32, gid: u32, extra_env: &[(String, String)]) -> Result<JobResult, InitError> {
    let fix = "the host must put run.sh at the top of the job disk, and the base must hold /bin/sh and the runner user";
    std::fs::metadata(script).map_err(|error| InitError::File {
        action: "inspect",
        path: script.to_owned(),
        error,
        fix,
    })?;
    // shortcut: init waits only for this script, so orphaned processes stay as dead entries (the kernel's limit is about
    // 32,000 per job; `end_leftover_processes` does not collect them); upgrade by reaping with `waitpid(-1)` when a real build hits it.
    // env_clear: the job starts with only PATH, HOME, and any explicit entries from /mnt/job/env, not
    // whatever the boot arguments left in init's environment. Dropping to the runner user also drops root's groups.
    let mut cmd = Command::new("/bin/sh");
    cmd.arg(script).env_clear().env("PATH", JOB_PATH).env("HOME", RUNNER_HOME);
    for (key, value) in extra_env {
        cmd.env(key, value);
    }
    let status = cmd.uid(uid).gid(gid).status().map_err(|error| InitError::StartJob {
        script: script.to_owned(),
        uid,
        error,
        fix,
    })?;
    Ok(JobResult::from_status(status))
}

/// Init's setup, one step per line. The first failure stops it.
fn run() -> Result<(), InitError> {
    // /proc is how programs see kernel state. The kernel does not mount it.
    mount_fs("proc", "/proc", "proc", "build the guest kernel with proc filesystem support (the Firecracker project's kernel has it)")?;

    // /dev/shm is shared memory, a folder kept in RAM. Programs use it for locks and shared buffers. The
    // kernel's /dev has none, so create it and mount a memory filesystem (tmpfs) on it.
    create_folder("/dev/shm", "boot the guest kernel with /dev mounted by the kernel (the Firecracker project's kernel does that)")?;
    mount_fs("tmpfs", "/dev/shm", "tmpfs", "build the guest kernel with tmpfs support (the Firecracker project's kernel has it)")?;

    // Disk 2 (/dev/vdb) is the discarded ephemeral job disk holding the job script and inputs.
    // Without it there is no job: the error ends the VM and no `RASK-EXIT` is printed.
    create_folder("/mnt/job", "make the root disk writable, and keep /mnt in the base")?;
    mount_fs(
        "/dev/vdb",
        "/mnt/job",
        "ext4",
        "the host must attach the job disk, formatted ext4, as the second drive (after the root state disk)",
    )?;

    // The job runs as the `runner` user and must be able to create files, such as logs, at the
    // top of the job disk. Only that folder changes owner: the host's input files stay owned by root.
    change_owner("/mnt/job", RUNNER_UID, None, "the job disk must be a writable ext4 disk")?;

    // Install the host-chosen per-job machine id onto /etc/machine-id.
    install_machine_id("/mnt/job/machine-id", "/etc/machine-id")?;

    configure_dns(&read_kernel_command_line()?, "/etc/resolv.conf")?;

    // The job runs as `runner`, whose home must exist on the root disk and belong to it.
    check_owner(RUNNER_HOME, RUNNER_UID, "the base must hold the runner user (id 1000) with the home folder /home/runner")?;

    // Ensure the workspace folder exists on `/` and is owned by `runner` (1000:1000) without clobbering
    // existing contents from a saved image.
    create_folder(RUNNER_WORK_DIR, "make the root disk writable, and keep /home/runner in the base")?;
    change_owner(
        RUNNER_WORK_DIR,
        RUNNER_UID,
        Some(RUNNER_GID),
        "make the root disk writable, and keep /home/runner in the base",
    )?;

    let job_env = load_optional_env_file(JOB_ENV_PATH)?;
    let result = run_job("/mnt/job/run.sh", RUNNER_UID, RUNNER_GID, &job_env)?;

    // The ending, in this order:
    // 1. Kill every leftover child process so nothing keeps files open on `/` or `/mnt/job`.
    // 2. Write /mnt/job/exit-status for human debugging, sync, and unmount /mnt/job.
    // 3. Scrub per-job state on `/` (/etc/machine-id, /etc/resolv.conf, temp dirs, runner _diag).
    // 4. Sync and remount `/` read-only so a saved root disk is guaranteed clean on disk.
    // 5. Print `\nRASK-EXIT <n>` only after all steps succeed.
    end_leftover_processes()?;

    std::fs::write("/mnt/job/exit-status", result.number().to_string()).map_err(|error| InitError::File {
        action: "write",
        path: "/mnt/job/exit-status".to_owned(),
        error,
        fix: "the job disk must stay a writable ext4 disk",
    })?;

    sync();
    unmount_fs("/mnt/job", "a process still has a file open on the job disk, or the disk is damaged")?;

    scrub_root_state()?;

    sync();
    remount_read_only("/", "a process still has a writable file open on /, or the root disk is damaged")?;

    // Tell the host the result: the last thing init prints, so it appears only after the
    // job ended, /mnt/job is unmounted, and `/` is remounted read-only.
    say(&result.console_line());
    Ok(())
}

fn main() -> ! {
    if let Err(error) = run() {
        say(&error.to_string());
    }
    end_vm("RASK-INIT")
}

#[cfg(test)]
mod tests {
    use super::*;

    // A mount failure message names the source, the filesystem, the target, the cause and the fix.
    #[test]
    fn mount_error_message_says_what_where_and_how_to_fix() {
        let error = InitError::Mount {
            fstype: "ext4",
            source: "/dev/vdb",
            target: "/mnt/job",
            errno: Errno::NOENT,
            fix: "attach the job disk as the second drive",
        };
        let message = error.to_string();
        assert!(message.starts_with("RASK-INIT: "));
        assert!(message.contains("/dev/vdb (ext4)"));
        assert!(message.contains("/mnt/job"));
        assert!(message.contains("No such file or directory"));
        assert!(message.contains("To fix: attach the job disk as the second drive"));
    }

    // A remount-RO failure message names the target, the cause, and the fix.
    #[test]
    fn remount_ro_error_message_says_what_where_and_how_to_fix() {
        let error = InitError::RemountReadOnly {
            target: "/",
            errno: Errno::BUSY,
            fix: "stop all processes before remounting",
        };
        let message = error.to_string();
        assert!(message.starts_with("RASK-INIT: cannot remount / read-only: "));
        assert!(message.contains("To fix: stop all processes before remounting"));
    }

    // A create-folder failure message names the folder, the cause and the fix.
    #[test]
    fn create_folder_error_message_says_what_where_and_how_to_fix() {
        let error = InitError::CreateFolder {
            path: "/dev/shm",
            error: std::io::Error::from(ErrorKind::PermissionDenied),
            fix: "make the root disk writable",
        };
        let message = error.to_string();
        assert!(message.starts_with("RASK-INIT: "));
        assert!(message.contains("/dev/shm"));
        assert!(message.contains("permission denied"));
        assert!(message.contains("To fix: make the root disk writable"));
    }

    // Changing the owner of a path that does not exist fails with a message that names the path and the user.
    // The success case needs root, so the VM boot check covers it.
    #[test]
    fn change_owner_of_a_missing_path_says_what_where_and_how_to_fix() {
        let result = change_owner("/nonexistent/rask-test", RUNNER_UID, Some(RUNNER_GID), "create the folder first");
        let message = result.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(message.starts_with("RASK-INIT: "));
        assert!(message.contains("/nonexistent/rask-test"));
        assert!(message.contains("user 1000"));
        assert!(message.contains("To fix: create the folder first"));
    }

    /// A path in the temp folder that no other test uses.
    fn temp_path(name: &str) -> String {
        format!("{}/rask-init-linux-{}-{name}", std::env::temp_dir().display(), std::process::id())
    }

    // The machine id is copied to the target file unchanged, replacing any existing symlink rather
    // than writing through to the symlink's target.
    #[test]
    fn install_machine_id_copies_the_id() {
        let from = temp_path("copy-from");
        let to = temp_path("copy-to");
        let decoy = temp_path("copy-decoy");
        std::fs::remove_file(&to).unwrap_or(());
        std::fs::remove_file(&decoy).unwrap_or(());
        assert!(std::fs::write(&from, "0123abcd\n").is_ok());
        assert!(std::fs::write(&decoy, "untouched\n").is_ok());
        assert!(std::os::unix::fs::symlink(&decoy, &to).is_ok());

        assert!(install_machine_id(&from, &to).is_ok());
        assert!(std::fs::symlink_metadata(&to).is_ok_and(|m| m.file_type().is_file()));
        assert_eq!(std::fs::read_to_string(&to).ok().as_deref(), Some("0123abcd\n"));
        assert_eq!(std::fs::read_to_string(&decoy).ok().as_deref(), Some("untouched\n"));

        // Dangling symlink is also replaced cleanly.
        std::fs::remove_file(&to).unwrap_or(());
        assert!(std::os::unix::fs::symlink("/nonexistent/rask-dangling-mid", &to).is_ok());
        assert!(install_machine_id(&from, &to).is_ok());
        assert_eq!(std::fs::read_to_string(&to).ok().as_deref(), Some("0123abcd\n"));

        std::fs::remove_file(&from).unwrap_or(());
        std::fs::remove_file(&to).unwrap_or(());
        std::fs::remove_file(&decoy).unwrap_or(());
    }

    // A job disk without a machine-id file is an error that names the file: no job runs with a shared id.
    #[test]
    fn install_machine_id_refuses_a_missing_file() {
        let from = temp_path("missing-from");
        let message = install_machine_id(&from, &temp_path("missing-to")).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(message.starts_with("RASK-INIT: cannot read the file "));
        assert!(message.contains(&from));
        assert!(message.contains("To fix: the host must put a machine-id file"));
    }

    // A machine-id file with only blanks is an error.
    #[test]
    fn install_machine_id_refuses_an_empty_file() {
        let from = temp_path("empty-from");
        assert!(std::fs::write(&from, "  \n").is_ok());
        let message = install_machine_id(&from, &temp_path("empty-to")).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(message.contains(&format!("the file {from} is empty")));
        std::fs::remove_file(&from).unwrap_or(());
    }

    // With an ip= argument the DNS file is written, replacing whatever was there, even a link to nowhere.
    #[test]
    fn configure_dns_writes_the_server_when_the_boot_arguments_have_ip() {
        let file = temp_path("dns-with-ip");
        assert!(std::os::unix::fs::symlink("/nonexistent/rask-dangling", &file).is_ok());
        assert!(configure_dns("console=ttyS0 reboot=k ip=172.16.0.2::172.16.0.1:255.255.255.252::eth0:off", &file).is_ok());
        assert_eq!(std::fs::read_to_string(&file).ok().as_deref(), Some("nameserver 1.1.1.1\n"));
        std::fs::remove_file(&file).unwrap_or(());
    }

    // Without an ip= argument the VM has no network, so the DNS file is not touched (not even created).
    #[test]
    fn configure_dns_leaves_the_file_alone_without_ip() {
        let file = temp_path("dns-without-ip");
        assert!(configure_dns("console=ttyS0 reboot=k", &file).is_ok());
        assert!(!Path::new(&file).exists());
    }

    // Only a whole argument starting with ip= counts: a word that merely contains "ip=" does not.
    #[test]
    fn configure_dns_ignores_words_that_only_contain_ip() {
        let file = temp_path("dns-lookalike");
        assert!(configure_dns("console=ttyS0 skip=1 mytip=3", &file).is_ok());
        assert!(!Path::new(&file).exists());
    }

    /// The user id and group id that own `path`: the tests run a script "as" them, so no root is needed.
    fn owner_ids(path: &str) -> (u32, u32) {
        std::fs::metadata(path).map(|metadata| (metadata.uid(), metadata.gid())).unwrap_or((u32::MAX, u32::MAX))
    }

    // A wait status becomes the right job result: passed, failed with a code, or killed by a signal.
    #[test]
    fn job_result_from_status_tells_passed_failed_and_killed_apart() {
        assert_eq!(JobResult::from_status(ExitStatus::from_raw(0)), JobResult::Passed);
        // Exit code 3 is 3 << 8 in a wait status.
        assert_eq!(JobResult::from_status(ExitStatus::from_raw(768)), JobResult::Failed(3));
        assert_eq!(JobResult::from_status(ExitStatus::from_raw(9)), JobResult::Killed(9));
    }

    // The number for exit-status: 0 for passed, the code for failed, 128 plus the signal for killed, 255 for unknown.
    #[test]
    fn job_result_number_is_what_the_host_reads() {
        assert_eq!(JobResult::Passed.number(), 0);
        assert_eq!(JobResult::Failed(3).number(), 3);
        assert_eq!(JobResult::Killed(9).number(), 137);
        assert_eq!(JobResult::Unknown.number(), 255);
    }

    // The console line starts with a newline and holds the number: the host needs a line of its own.
    #[test]
    fn console_line_starts_a_new_line() {
        assert_eq!(JobResult::Failed(3).console_line(), "\nRASK-EXIT 3");
    }

    // The job's exit code is reported as its result.
    #[test]
    fn run_job_reports_the_exit_code() {
        let script = temp_path("job-exit3.sh");
        assert!(std::fs::write(&script, "exit 3\n").is_ok());
        let (uid, gid) = owner_ids(&script);
        assert!(matches!(run_job(&script, uid, gid, &[]), Ok(JobResult::Failed(3))));
        std::fs::remove_file(&script).unwrap_or(());
    }

    // A job killed by a signal is reported as killed, with the signal number.
    #[test]
    fn run_job_reports_a_killed_job() {
        let script = temp_path("job-killed.sh");
        assert!(std::fs::write(&script, "kill -9 $$\n").is_ok());
        let (uid, gid) = owner_ids(&script);
        assert!(matches!(run_job(&script, uid, gid, &[]), Ok(JobResult::Killed(9))));
        std::fs::remove_file(&script).unwrap_or(());
    }

    // The job gets HOME, PATH, and explicit extra_env entries, and nothing else from init's environment.
    #[test]
    fn run_job_gives_the_job_only_home_path_and_extra_env() {
        let script = temp_path("job-env.sh");
        let text = concat!(
            "[ \"$HOME\" = /home/runner ] && ",
            "[ -z \"$CARGO_PKG_NAME\" ] && ",
            "[ \"$RASK_IMAGE_FROM\" = base ] && ",
            "[ \"$RASK_IMAGE_SAVE\" = unity-6 ] && ",
            "command -v uname >/dev/null\n"
        );
        assert!(std::fs::write(&script, text).is_ok());
        let (uid, gid) = owner_ids(&script);
        let extra = vec![
            ("RASK_IMAGE_FROM".to_owned(), "base".to_owned()),
            ("RASK_IMAGE_SAVE".to_owned(), "unity-6".to_owned()),
        ];
        assert!(matches!(run_job(&script, uid, gid, &extra), Ok(JobResult::Passed)));
        std::fs::remove_file(&script).unwrap_or(());
    }

    // A missing job script is an error that names the file, not a job result.
    #[test]
    fn run_job_refuses_a_missing_script() {
        let script = temp_path("job-missing.sh");
        let message = run_job(&script, 1000, 1000, &[]).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(message.starts_with("RASK-INIT: cannot inspect the file "));
        assert!(message.contains(&script));
        assert!(message.contains("To fix: the host must put run.sh"));
    }

    // Valid env file ignores blank lines, handles CRLF and '=' inside values, and preserves empty values.
    #[test]
    fn parse_env_file_accepts_valid_entries() {
        let input = "\n  \nRASK_IMAGE_FROM=base\r\nRASK_IMAGE_SAVE=my-img_1\nEMPTY=\nWITH_EQ=a=b=c\n";
        let parsed = parse_env_file(input, "/mnt/job/env").ok();
        assert_eq!(
            parsed,
            Some(vec![
                ("RASK_IMAGE_FROM".to_owned(), "base".to_owned()),
                ("RASK_IMAGE_SAVE".to_owned(), "my-img_1".to_owned()),
                ("EMPTY".to_owned(), String::new()),
                ("WITH_EQ".to_owned(), "a=b=c".to_owned()),
            ])
        );
    }

    // Malformed lines, invalid keys, and NUL bytes in env files fail with path, line number, and fix.
    #[test]
    fn parse_env_file_rejects_invalid_lines() {
        let cases = [
            ("NO_EQUALS", 1, "expected KEY=VALUE"),
            ("GOOD=1\n1BAD=2", 2, "key must start with"),
            ("=missing_key", 1, "key must start with"),
            ("BAD-KEY=1", 1, "key must start with"),
            ("BAD_VAL=a\0b", 1, "NUL"),
        ];
        for (input, expected_line, expected_reason) in cases {
            let err = parse_env_file(input, "/mnt/job/env").err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.contains("/mnt/job/env"), "missing path in {err}");
            assert!(err.contains(&format!("line {expected_line}")), "missing line in {err}");
            assert!(err.contains(expected_reason), "missing reason in {err}");
            assert!(err.contains("To fix:"), "missing fix in {err}");
        }
    }

    // Missing optional env file returns an empty list rather than an error.
    #[test]
    fn load_optional_env_file_returns_empty_when_missing() {
        let path = temp_path("missing-env");
        assert_eq!(load_optional_env_file(&path).ok(), Some(Vec::new()));
    }

    // Directory scrubbing removes files, nested subdirectories, and symlinks without touching the parent dir or symlink target.
    #[test]
    fn clear_dir_children_removes_direct_entries_safely() {
        let root = std::path::PathBuf::from(temp_path("scrub-root"));
        let external = std::path::PathBuf::from(temp_path("scrub-external"));
        std::fs::remove_dir_all(&root).unwrap_or(());
        std::fs::remove_dir_all(&external).unwrap_or(());

        assert!(std::fs::create_dir_all(root.join("nested/deep")).is_ok());
        assert!(std::fs::create_dir_all(&external).is_ok());
        assert!(std::fs::write(root.join("file.txt"), "data").is_ok());
        assert!(std::fs::write(root.join("nested/deep/inner.txt"), "inner").is_ok());
        assert!(std::fs::write(external.join("keep.txt"), "keep").is_ok());
        assert!(std::os::unix::fs::symlink(&external, root.join("link-to-external")).is_ok());

        assert!(clear_dir_children(&root).is_ok());
        assert!(root.is_dir());
        let remaining = std::fs::read_dir(&root).ok().map(|rd| rd.count());
        assert_eq!(remaining, Some(0));
        // External symlink target and its file must remain intact.
        assert!(external.join("keep.txt").is_file());

        // Missing directory is ignored cleanly.
        assert!(clear_dir_children(&root.join("does-not-exist")).is_ok());

        // A top-level symlinked scrub directory removes only the symlink and leaves its target intact.
        let top_link = std::path::PathBuf::from(temp_path("scrub-top-link"));
        std::fs::remove_file(&top_link).unwrap_or(());
        assert!(std::os::unix::fs::symlink(&external, &top_link).is_ok());
        assert!(clear_dir_children(&top_link).is_ok());
        assert!(std::fs::symlink_metadata(&top_link).is_err(), "top-level symlink must be removed");
        assert!(external.join("keep.txt").is_file(), "top-level symlink target must remain intact");

        std::fs::remove_dir_all(&root).unwrap_or(());
        std::fs::remove_dir_all(&external).unwrap_or(());
    }

    // A path owned by the wrong user is an error that names the path and both users.
    #[test]
    fn check_owner_refuses_the_wrong_owner() {
        let file = temp_path("owner-check");
        assert!(std::fs::write(&file, "x").is_ok());
        let (uid, _) = owner_ids(&file);
        assert!(check_owner(&file, uid, "unused").is_ok());
        let other = uid.wrapping_add(1);
        let message = check_owner(&file, other, "fix it").err().map(|e| e.to_string()).unwrap_or_default();
        assert!(message.contains(&format!("is owned by user {uid}, not user {other}")));
        assert!(message.contains("To fix: fix it"));
        std::fs::remove_file(&file).unwrap_or(());
    }

    // Unmounting something that is not mounted fails at once (it does not wait for a busy disk) with a
    // message that names the folder and the fix. Unmounting a real disk needs root: the VM boot check covers it.
    #[test]
    fn unmount_of_a_folder_that_is_not_mounted_says_what_where_and_how_to_fix() {
        let message = unmount_fs("/nonexistent/rask-test", "check the folder").err().map(|e| e.to_string()).unwrap_or_default();
        assert!(message.starts_with("RASK-INIT: cannot unmount /nonexistent/rask-test: "));
        assert!(message.contains("To fix: check the folder"));
    }

    // The message for processes that could not be ended says what failed and how to fix it.
    #[test]
    fn end_processes_error_message_says_what_and_how_to_fix() {
        let error = InitError::EndProcesses {
            errno: Errno::PERM,
            fix: "run init as root",
        };
        let message = error.to_string();
        assert!(message.starts_with("RASK-INIT: cannot end the processes the job left running: "));
        assert!(message.contains("To fix: run init as root"));
    }

    // Creating a folder that already exists is not an error: /dev/shm may already be there.
    #[test]
    fn create_folder_accepts_an_existing_folder() {
        assert!(create_folder("/tmp", "unused").is_ok());
    }
}
