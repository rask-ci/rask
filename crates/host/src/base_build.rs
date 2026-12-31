//! Pure-Rust bare OS base builder (`rask-host base build --os linux|windows` and
//! `rask-host base activate <os>/<name>`).
//!
//! 100% safe Rust (zero `unsafe`). Never downloads OS media: users always supply their own local
//! Ubuntu minimal rootfs tarball (`--tarball`) or Windows Server 2025 ISO (`--iso`). Small
//! open-source helpers (GitHub Actions runner, `virtio-win` ISO, Git for Windows) auto-download
//! into `<data-dir>/cache/` with pinned SHA-256 verification via `ring::digest::SHA256`, or may be
//! supplied locally (`--runner`, `--virtio-iso`, `--git-installer`) for 100% offline builds.

use std::env;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::digest::{Context as Sha256Context, SHA256};
use rustix::fs::{CWD, Mode, OFlags, RenameFlags, renameat_with};
use rustix::process::{Pid, Signal, geteuid, kill_process};
use thiserror::Error;

use crate::args::{BaseBuildArgs, BaseBuildSource};
use crate::images;
use crate::log;
use crate::os::GuestOs;
use crate::qemu::{OVMF_CODE_PATH, OVMF_VARS_PATH};
use crate::setup::find_executable_in_path;
use crate::util;

/// Bare Linux base disk size (100 GiB sparse `.ext4`).
const LINUX_BASE_SIZE_BYTES: u64 = 100 * 1024 * 1024 * 1024;

/// Bare Windows base disk size (150 GiB sparse `.raw`).
const WINDOWS_BASE_SIZE_BYTES: u64 = 150 * 1024 * 1024 * 1024;

/// Maximum helper download size (2 GiB) so a misbehaving server cannot fill the host disk.
const MAX_HELPER_DOWNLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Streaming read buffer size (256 KiB) for SHA-256 verification and downloads.
const STREAM_BUF_BYTES: usize = 256 * 1024;

/// Minimal system packages installed on the Linux bare base.
const LINUX_BARE_PACKAGES: [&str; 5] = ["sudo", "ca-certificates", "curl", "git", "git-lfs"];

/// Pinned GitHub Actions runner version.
const RUNNER_VERSION: &str = "2.338.2";

/// Pinned VirtIO Windows driver ISO version (avoids buggy `0.1.285`).
const VIRTIO_VERSION: &str = "0.1.302";

/// Pinned Git for Windows version.
const GIT_VERSION: &str = "2.56.1";

/// VirtIO Windows Server 2025 driver families staged into `RASK_PROV`.
const VIRTIO_DRIVERS: [&str; 5] = ["viostor", "NetKVM", "vioserial", "Balloon", "viorng"];

/// Duration after QEMU start to tap Enter on the monitor socket to clear UEFI CD-ROM prompt.
const SENDKEY_WINDOW: Duration = Duration::from_secs(30);

/// Internal env vars used only when `base build --os linux` re-execs itself inside `unshare`.
const NS_ENV_KEY: &str = "RASK_BASE_BUILD_IN_NS";
const NS_RESULT_ENV_KEY: &str = "RASK_BASE_BUILD_RESULT_FILE";

/// Pinned helper artifact metadata (URL + expected lowercase SHA-256).
struct PinnedArtifact {
    label: &'static str,
    file_name: &'static str,
    url: &'static str,
    sha256: &'static str,
}

const LINUX_RUNNER_ARTIFACT: PinnedArtifact = PinnedArtifact {
    label: "Linux GitHub Actions runner",
    file_name: "actions-runner-linux-x64-2.338.2.tar.gz",
    url: "https://github.com/actions/runner/releases/download/v2.338.2/actions-runner-linux-x64-2.338.2.tar.gz",
    sha256: "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40",
};

const WINDOWS_RUNNER_ARTIFACT: PinnedArtifact = PinnedArtifact {
    label: "Windows GitHub Actions runner",
    file_name: "actions-runner-win-x64-2.338.2.zip",
    url: "https://github.com/actions/runner/releases/download/v2.338.2/actions-runner-win-x64-2.338.2.zip",
    sha256: "a1f17aa987fc8158bc7521d284912267a0d01b7c2c4684b33c86783b5e8221cc",
};

const VIRTIO_ISO_ARTIFACT: PinnedArtifact = PinnedArtifact {
    label: "virtio-win driver ISO",
    file_name: "virtio-win-0.1.302.iso",
    url: "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/virtio-win-0.1.302-1/virtio-win-0.1.302.iso",
    sha256: "303f7ae40dad495d6ae474fdc571df58958a4dbc5c37a522d80f9a203867949d",
};

const GIT_WIN_ARTIFACT: PinnedArtifact = PinnedArtifact {
    label: "Git for Windows installer",
    file_name: "Git-2.56.1-64-bit.exe",
    url: "https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/Git-2.56.1-64-bit.exe",
    sha256: "c330c72e10b408cc39994bfefdb63542b0d93d21699325c3e0bd874af8a5a559",
};

/// Result of a completed `rask-host base build` invocation.
#[derive(Debug)]
pub struct BaseBuildOutcome {
    pub os: GuestOs,
    pub name: String,
    pub disk: PathBuf,
    pub metadata_file: Option<PathBuf>,
    pub activated: bool,
}

/// Everything that can fail while building or activating a bare OS base.
#[derive(Debug, Error)]
pub enum BaseBuildError {
    #[error("ERROR: cannot {action} {}: {error}. To fix: check that the path exists, permissions allow access, and the disk has free space.", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: required host tool '{tool}' was not found on PATH. To fix: install '{package}' (for example: sudo apt-get install -y {package}) or add /usr/sbin to PATH.")]
    MissingTool { tool: &'static str, package: &'static str },
    #[error("ERROR: {what} {} does not exist or is not a readable regular file. To fix: {fix}", path.display())]
    MissingFile { what: &'static str, path: PathBuf, fix: String },
    #[error("ERROR: {what} {} is not an executable file. To fix: {fix}", path.display())]
    NotExecutable { what: &'static str, path: PathBuf, fix: String },
    #[error("ERROR: /dev/kvm is missing or not readable+writable by this user: {error}. To fix: enable KVM in BIOS/kernel and add your user to the 'kvm' group (or run as root).")]
    KvmUnavailable {
        #[source]
        error: io::Error,
    },
    #[error("ERROR: failed to download {label} from {url}: {reason}. To fix: check outbound HTTPS connectivity or pass the local file flag for an offline build.")]
    Download { label: &'static str, url: &'static str, reason: String },
    #[error("ERROR: {label} at {} failed SHA-256 verification (expected {expected}, got {actual}). To fix: delete {} and run again; if it still fails, the upstream file changed.", path.display(), path.display())]
    ChecksumMismatch {
        label: &'static str,
        path: PathBuf,
        expected: &'static str,
        actual: String,
    },
    #[error("ERROR: '{program}' failed while {step}: {detail}. To fix: inspect the command output above and check host tools and free disk space.")]
    CommandFailed { program: String, step: &'static str, detail: String },
    #[error("ERROR: invalid base name '{name}': {reason}. To fix: pass a plain base name from `rask-host images list` (no '/' and not starting with '.').")]
    BadBaseName { name: String, reason: &'static str },
    #[error("ERROR: {os} base '{name}' was not found at {}. To fix: run `rask-host images list` to see available bases, or build one with `rask-host base build --os {os}`.", disk.display())]
    BaseNotFound { os: GuestOs, name: String, disk: PathBuf },
    #[error("ERROR: UID/GID 1000 inside the Linux tarball is already taken by unexpected entry '{entry}' in {}. To fix: supply a clean official Ubuntu minimal base tarball.", passwd.display())]
    UnexpectedUid1000 { entry: String, passwd: PathBuf },
    #[error("ERROR: the path {} cannot be passed to QEMU: it is not valid UTF-8 or contains a comma, quote, backslash, or control character. To fix: place the file in a plain path without those characters.", .0.display())]
    UnsafeQemuPath(PathBuf),
    #[error("ERROR: VirtIO driver '{driver}' extracted from {} into {} is missing .inf or .sys files. To fix: verify the virtio-win ISO is intact.", iso.display(), dir.display())]
    IncompleteVirtioDriver { driver: &'static str, iso: PathBuf, dir: PathBuf },
    #[error("ERROR: Windows base build failed (timed_out={timed_out}, qemu_exit={qemu_exit}, ready_marker={has_ready}, failed_marker={has_failed}). To fix: inspect {} for the failing step.", failed_log.display())]
    WindowsBuildFailed {
        timed_out: bool,
        qemu_exit: String,
        has_ready: bool,
        has_failed: bool,
        failed_log: PathBuf,
    },
    #[error("ERROR: {0}")]
    Internal(String),
}

/// Returns `true` when this process is the internal `unshare` child of `base build --os linux`
/// whose final status is reported via its parent (suppressing duplicate `DONE:`/`ERROR:` output).
pub fn is_namespace_child() -> bool {
    env::var_os(NS_ENV_KEY).is_some() && env::var_os(NS_RESULT_ENV_KEY).is_some()
}

/// Entry point for `rask-host base build`.
pub fn build(args: &BaseBuildArgs) -> Result<BaseBuildOutcome, BaseBuildError> {
    match &args.source {
        BaseBuildSource::Linux { tarball, snapshot } => build_linux(args, tarball, snapshot.as_deref()),
        BaseBuildSource::Windows {
            iso,
            virtio_iso,
            git_installer,
            timeout_minutes,
        } => build_windows(args, iso, virtio_iso.as_deref(), git_installer.as_deref(), *timeout_minutes),
    }
}

/// Atomically switches `<data-dir>/bases/<os>/current` to an existing base `<name>`.
pub fn activate(data_dir: &Path, os: GuestOs, name: &str) -> Result<PathBuf, BaseBuildError> {
    validate_base_name(name)?;
    let bases_dir = data_dir.join("bases").join(os.as_str());
    let disk = bases_dir.join(format!("{name}.{}", os.disk_extension()));
    if !fs::symlink_metadata(&disk).is_ok_and(|m| m.is_file()) {
        return Err(BaseBuildError::BaseNotFound { os, name: name.to_owned(), disk });
    }
    write_current_atomic(&bases_dir, name)?;
    Ok(disk)
}

fn validate_base_name(name: &str) -> Result<(), BaseBuildError> {
    if name.is_empty() || name.len() > 128 {
        return Err(BaseBuildError::BadBaseName {
            name: name.to_owned(),
            reason: "must be 1 to 128 characters",
        });
    }
    if name.starts_with('.') {
        return Err(BaseBuildError::BadBaseName {
            name: name.to_owned(),
            reason: "must not start with '.'",
        });
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-') {
        return Err(BaseBuildError::BadBaseName {
            name: name.to_owned(),
            reason: "may contain only ASCII letters, digits, '.', '_', and '-'",
        });
    }
    Ok(())
}

/// Best-effort file removal used during cleanup paths where a missing file is already clean.
fn remove_file_best_effort(path: &Path) {
    fs::remove_file(path).unwrap_or(());
}

/// Atomically writes `<name>\n` into `<bases_dir>/current` via a temp file + `fsync` + rename.
fn write_current_atomic(bases_dir: &Path, name: &str) -> Result<(), BaseBuildError> {
    let tmp_path = bases_dir.join(format!(".current.tmp.{}", std::process::id()));
    remove_file_best_effort(&tmp_path);
    let fd = rustix::fs::open(
        &tmp_path,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .map_err(|errno| BaseBuildError::Io {
        action: "create temporary current file",
        path: tmp_path.clone(),
        error: io::Error::from(errno),
    })?;
    let mut file = File::from(fd);
    let write_res = writeln!(file, "{name}").and_then(|()| file.sync_all());
    if let Err(error) = write_res {
        remove_file_best_effort(&tmp_path);
        return Err(BaseBuildError::Io {
            action: "write temporary current file",
            path: tmp_path,
            error,
        });
    }
    drop(file);

    let current_path = bases_dir.join("current");
    if let Err(error) = fs::rename(&tmp_path, &current_path) {
        remove_file_best_effort(&tmp_path);
        return Err(BaseBuildError::Io {
            action: "replace current base pointer",
            path: current_path,
            error,
        });
    }
    fsync_dir(bases_dir)?;
    Ok(())
}

fn fsync_dir(dir: &Path) -> Result<(), BaseBuildError> {
    util::sync_dir(dir).map_err(|error| BaseBuildError::Io {
        action: "fsync directory",
        path: dir.to_owned(),
        error,
    })
}

fn now_utc_compact() -> Result<String, BaseBuildError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| BaseBuildError::Internal(format!("system clock is before 1970: {e}. To fix: check the host clock.")))?
        .as_secs();
    Ok(images::format_utc_compact(secs))
}

/// Returns a UTC timestamp with a 4-byte random hex suffix (`YYYYMMDDTHHMMSSZ-xxxxxxxx`) so
/// concurrent base builds started in the same second never collide on the same name.
fn unique_base_tag() -> Result<String, BaseBuildError> {
    let ts = now_utc_compact()?;
    let mut suffix = [0u8; 4];
    util::fill_random(&mut suffix)
        .map_err(|e| BaseBuildError::Internal(format!("getrandom failed for base name suffix: {e}")))?;
    Ok(format!("{ts}-{}", util::hex_lower(&suffix)))
}

/// Atomically renames `src` to `dst` using `RENAME_NOREPLACE`, refusing to overwrite an existing
/// published base or metadata file.
fn publish_file_noreplace(src: &Path, dst: &Path, action: &'static str) -> Result<(), BaseBuildError> {
    renameat_with(CWD, src, CWD, dst, RenameFlags::NOREPLACE).map_err(|errno| BaseBuildError::Io {
        action,
        path: dst.to_owned(),
        error: io::Error::from(errno),
    })
}

fn require_tool(tool: &'static str, package: &'static str) -> Result<PathBuf, BaseBuildError> {
    let path_env = env::var_os("PATH");
    find_executable_in_path(path_env.as_deref(), tool).ok_or(BaseBuildError::MissingTool { tool, package })
}

fn verify_readable_file(path: &Path, what: &'static str, fix: String) -> Result<PathBuf, BaseBuildError> {
    let meta = fs::metadata(path).map_err(|_| BaseBuildError::MissingFile {
        what,
        path: path.to_owned(),
        fix: fix.clone(),
    })?;
    if !meta.is_file() {
        return Err(BaseBuildError::MissingFile { what, path: path.to_owned(), fix });
    }
    File::open(path).map_err(|_| BaseBuildError::MissingFile { what, path: path.to_owned(), fix })?;
    fs::canonicalize(path).map_err(|error| BaseBuildError::Io {
        action: "resolve",
        path: path.to_owned(),
        error,
    })
}

fn verify_executable_file(path: &Path, what: &'static str, fix: String) -> Result<PathBuf, BaseBuildError> {
    let meta = fs::metadata(path).map_err(|_| BaseBuildError::NotExecutable {
        what,
        path: path.to_owned(),
        fix: fix.clone(),
    })?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(BaseBuildError::NotExecutable { what, path: path.to_owned(), fix });
    }
    fs::canonicalize(path).map_err(|error| BaseBuildError::Io {
        action: "resolve",
        path: path.to_owned(),
        error,
    })
}

fn ensure_dir(path: &Path, mode: u32) -> Result<(), BaseBuildError> {
    if fs::metadata(path).is_ok_and(|m| m.is_dir()) {
        return Ok(());
    }
    DirBuilder::new().recursive(true).mode(mode).create(path).map_err(|error| BaseBuildError::Io {
        action: "create directory",
        path: path.to_owned(),
        error,
    })
}

/// Computes lowercase hex SHA-256 of `path` in bounded 256 KiB chunks.
fn sha256_file(path: &Path) -> Result<String, BaseBuildError> {
    let mut file = File::open(path).map_err(|error| BaseBuildError::Io {
        action: "open for SHA-256 verification",
        path: path.to_owned(),
        error,
    })?;
    let mut ctx = Sha256Context::new(&SHA256);
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    loop {
        let n = file.read(&mut buf).map_err(|error| BaseBuildError::Io {
            action: "read for SHA-256 verification",
            path: path.to_owned(),
            error,
        })?;
        if n == 0 {
            break;
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(BaseBuildError::Internal(String::from(
                "short read slice out of bounds while hashing file. To fix: re-run and report this internal error.",
            )));
        };
        ctx.update(chunk);
    }
    Ok(util::hex_lower(ctx.finish().as_ref()))
}

/// Resolves a helper artifact: either uses the user's explicit local override path (computing its
/// SHA-256 for guest verification), or ensures the pinned version exists and matches its pinned
/// SHA-256 in `<data-dir>/cache/` (downloading over HTTPS if absent).
fn resolve_artifact(cache_dir: &Path, artifact: &PinnedArtifact, local_override: Option<&Path>, override_flag: &'static str) -> Result<(PathBuf, String), BaseBuildError> {
    if let Some(local) = local_override {
        let abs = verify_readable_file(local, artifact.label, format!("pass {override_flag} with an existing readable local file."))?;
        let digest = sha256_file(&abs)?;
        log::info(format_args!(
            "rask-host base build: using local {} {} (sha256 {}...)",
            artifact.label,
            abs.display(),
            digest.get(..16).unwrap_or(&digest)
        ));
        return Ok((abs, digest));
    }

    ensure_dir(cache_dir, 0o755)?;
    let cached = cache_dir.join(artifact.file_name);
    if fs::metadata(&cached).is_ok_and(|m| m.is_file()) {
        let actual = sha256_file(&cached)?;
        if actual != artifact.sha256 {
            return Err(BaseBuildError::ChecksumMismatch {
                label: artifact.label,
                path: cached,
                expected: artifact.sha256,
                actual,
            });
        }
        log::info(format_args!("rask-host base build: verified cached {} ({})", artifact.label, cached.display()));
        return Ok((cached, actual));
    }

    download_pinned_artifact(cache_dir, &cached, artifact)?;
    Ok((cached, artifact.sha256.to_owned()))
}

fn download_pinned_artifact(cache_dir: &Path, dest: &Path, artifact: &PinnedArtifact) -> Result<(), BaseBuildError> {
    if !artifact.url.starts_with("https://") {
        return Err(BaseBuildError::Download {
            label: artifact.label,
            url: artifact.url,
            reason: String::from("refusing non-HTTPS download URL"),
        });
    }
    log::info(format_args!("rask-host base build: downloading {} from {}", artifact.label, artifact.url));

    let config = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_global(Some(Duration::from_secs(1800)))
        .build();
    let agent: ureq::Agent = config.into();
    let mut response = agent.get(artifact.url).call().map_err(|e| BaseBuildError::Download {
        label: artifact.label,
        url: artifact.url,
        reason: e.to_string(),
    })?;

    let partial = cache_dir.join(format!("{}.partial.{}", artifact.file_name, std::process::id()));
    remove_file_best_effort(&partial);
    let fd = rustix::fs::open(
        &partial,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .map_err(|errno| BaseBuildError::Io {
        action: "create partial download file",
        path: partial.clone(),
        error: io::Error::from(errno),
    })?;
    let mut file = File::from(fd);

    let mut reader = response.body_mut().as_reader();
    let mut ctx = Sha256Context::new(&SHA256);
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut total_bytes: u64 = 0;

    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) => {
                remove_file_best_effort(&partial);
                return Err(BaseBuildError::Download {
                    label: artifact.label,
                    url: artifact.url,
                    reason: format!("read error: {error}"),
                });
            }
        };
        total_bytes = total_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total_bytes > MAX_HELPER_DOWNLOAD_BYTES {
            remove_file_best_effort(&partial);
            return Err(BaseBuildError::Download {
                label: artifact.label,
                url: artifact.url,
                reason: format!("download exceeded safety cap of {MAX_HELPER_DOWNLOAD_BYTES} bytes"),
            });
        }
        let Some(chunk) = buf.get(..n) else {
            remove_file_best_effort(&partial);
            return Err(BaseBuildError::Internal(String::from(
                "download read slice out of bounds. To fix: re-run and report this internal error.",
            )));
        };
        ctx.update(chunk);
        if let Err(error) = file.write_all(chunk) {
            remove_file_best_effort(&partial);
            return Err(BaseBuildError::Io {
                action: "write partial download file",
                path: partial,
                error,
            });
        }
    }

    if let Err(error) = file.sync_all() {
        remove_file_best_effort(&partial);
        return Err(BaseBuildError::Io {
            action: "fsync partial download file",
            path: partial,
            error,
        });
    }
    drop(file);

    let actual = util::hex_lower(ctx.finish().as_ref());
    if actual != artifact.sha256 {
        remove_file_best_effort(&partial);
        return Err(BaseBuildError::ChecksumMismatch {
            label: artifact.label,
            path: dest.to_owned(),
            expected: artifact.sha256,
            actual,
        });
    }

    if let Err(error) = fs::rename(&partial, dest) {
        remove_file_best_effort(&partial);
        return Err(BaseBuildError::Io {
            action: "publish downloaded helper",
            path: dest.to_owned(),
            error,
        });
    }
    fsync_dir(cache_dir)?;
    log::info(format_args!("rask-host base build: cached and verified {} ({} bytes)", dest.display(), total_bytes));
    Ok(())
}

/// Runs a host command, inheriting stdout/stderr or capturing output on error.
fn run_checked(mut cmd: Command, program: &str, step: &'static str) -> Result<(), BaseBuildError> {
    let status = cmd.status().map_err(|error| BaseBuildError::CommandFailed {
        program: program.to_owned(),
        step,
        detail: error.to_string(),
    })?;
    if !status.success() {
        return Err(BaseBuildError::CommandFailed {
            program: program.to_owned(),
            step,
            detail: format!("exited with {status}"),
        });
    }
    Ok(())
}

/// Runs a host command and captures its stdout (failing with stderr details if exit != 0).
fn run_capture(mut cmd: Command, program: &str, step: &'static str) -> Result<String, BaseBuildError> {
    let output = cmd.output().map_err(|error| BaseBuildError::CommandFailed {
        program: program.to_owned(),
        step,
        detail: error.to_string(),
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = if stderr.trim().is_empty() {
            format!("exited with {}", output.status)
        } else {
            format!("exited with {}: {}", output.status, stderr.trim())
        };
        return Err(BaseBuildError::CommandFailed {
            program: program.to_owned(),
            step,
            detail,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

// ============================================================================
// Linux bare OS base builder (`rask-host base build --os linux`)
// ============================================================================

/// RAII cleanup guard for a Linux base-build staging tree: unmounts `/dev/*` bind mounts FIRST
/// before deleting the tree (refusing to delete if an unmount fails so host `/dev` is never
/// touched), and deletes any unpublished `.ext4.partial` / `-packages.txt.partial`.
struct LinuxStageGuard {
    umount_bin: PathBuf,
    tree: PathBuf,
    mounted_devs: Vec<PathBuf>,
    partial_disk: Option<PathBuf>,
    partial_packages: Option<PathBuf>,
}

impl LinuxStageGuard {
    /// Attempts to unmount every active bind mount, retaining any mount point whose `umount`
    /// failed so `Drop` never deletes the staging tree over a live mount.
    fn unmount_all(&mut self) -> bool {
        let mut remaining = Vec::new();
        for mount_point in self.mounted_devs.drain(..) {
            let ok = Command::new(&self.umount_bin).arg(&mount_point).status().is_ok_and(|s| s.success());
            if !ok {
                remaining.push(mount_point);
            }
        }
        self.mounted_devs = remaining;
        self.mounted_devs.is_empty()
    }
}

impl Drop for LinuxStageGuard {
    fn drop(&mut self) {
        let unmounted = self.unmount_all();
        if unmounted && fs::symlink_metadata(&self.tree).is_ok() {
            fs::remove_dir_all(&self.tree).unwrap_or(());
        }
        if let Some(path) = self.partial_disk.take() {
            remove_file_best_effort(&path);
        }
        if let Some(path) = self.partial_packages.take() {
            remove_file_best_effort(&path);
        }
    }
}

fn build_linux(args: &BaseBuildArgs, tarball: &Path, snapshot: Option<&str>) -> Result<BaseBuildOutcome, BaseBuildError> {
    if is_namespace_child() {
        return build_linux_in_namespace(args, tarball, snapshot);
    }

    // Host-side preflight before entering the private mount (and user) namespace.
    let unshare_bin = require_tool("unshare", "util-linux")?;
    let _ = require_tool("tar", "tar")?;
    let _ = require_tool("chroot", "coreutils")?;
    let _ = require_tool("mount", "mount")?;
    let _ = require_tool("umount", "mount")?;
    let _ = require_tool("mkfs.ext4", "e2fsprogs")?;

    let tarball_abs = verify_readable_file(tarball, "Ubuntu base tarball", String::from("pass --tarball with a readable local Ubuntu minimal rootfs .tar.gz file."))?;

    ensure_dir(&args.data_dir, 0o755)?;
    let data_dir_abs = fs::canonicalize(&args.data_dir).map_err(|error| BaseBuildError::Io {
        action: "resolve data folder",
        path: args.data_dir.clone(),
        error,
    })?;
    let bases_dir = data_dir_abs.join("bases").join("linux");
    ensure_dir(&bases_dir, 0o755)?;

    let init_default = data_dir_abs.join("rask-init-linux");
    let init_path = args.init_bin.as_deref().unwrap_or(init_default.as_path());
    let init_abs = verify_executable_file(
        init_path,
        "Linux guest init binary (rask-init-linux)",
        format!(
            "build it (`cargo build --release --target x86_64-unknown-linux-musl -p rask-init-linux`) and copy it to {} or pass --init-bin PATH.",
            init_default.display()
        ),
    )?;

    let cache_dir = data_dir_abs.join("cache");
    let (runner_abs, _runner_sha) = resolve_artifact(&cache_dir, &LINUX_RUNNER_ARTIFACT, args.runner.as_deref(), "--runner")?;

    // Re-exec self inside a private mount namespace (plus user namespace when non-root) so
    // tar/chroot/apt work cleanly without root on laptops and bind mounts can never leak on crash.
    let self_exe = env::current_exe().map_err(|error| BaseBuildError::Io {
        action: "locate current rask-host executable",
        path: PathBuf::from("/proc/self/exe"),
        error,
    })?;

    let ts = now_utc_compact()?;
    let result_file = bases_dir.join(format!(".base-result-{ts}-{}.txt", std::process::id()));
    remove_file_best_effort(&result_file);

    let mut cmd = Command::new(&unshare_bin);
    if !geteuid().is_root() {
        cmd.args(["--map-auto", "--map-root-user"]);
    }
    cmd.args(["--mount", "--propagation", "private", "--"]);
    cmd.arg(&self_exe);
    cmd.args(["base", "build", "--os", "linux", "--tarball"]);
    cmd.arg(&tarball_abs);
    cmd.arg("--runner");
    cmd.arg(&runner_abs);
    cmd.arg("--init-bin");
    cmd.arg(&init_abs);
    cmd.arg("--data-dir");
    cmd.arg(&data_dir_abs);
    if let Some(snap) = snapshot {
        cmd.args(["--snapshot", snap]);
    }
    if args.skip_activate {
        cmd.arg("--skip-activate");
    }
    cmd.env(NS_ENV_KEY, "1");
    cmd.env(NS_RESULT_ENV_KEY, &result_file);

    let status = cmd.status().map_err(|error| BaseBuildError::CommandFailed {
        program: unshare_bin.display().to_string(),
        step: "entering private mount/user namespace",
        detail: error.to_string(),
    })?;

    let result_text = fs::read_to_string(&result_file).ok();
    remove_file_best_effort(&result_file);

    if !status.success() {
        if let Some(text) = result_text
            && let Some(err_msg) = text.strip_prefix("ERR\n")
        {
            return Err(BaseBuildError::Internal(err_msg.trim().to_owned()));
        }
        return Err(BaseBuildError::CommandFailed {
            program: unshare_bin.display().to_string(),
            step: "building Linux bare base inside namespace",
            detail: format!("exited with {status}"),
        });
    }

    let Some(text) = result_text else {
        return Err(BaseBuildError::Internal(format!(
            "Linux base build child exited 0 but did not write result file {}. To fix: re-run and inspect logs above.",
            result_file.display()
        )));
    };
    parse_ns_result(&text, &bases_dir)
}

fn parse_ns_result(text: &str, bases_dir: &Path) -> Result<BaseBuildOutcome, BaseBuildError> {
    let mut lines = text.lines();
    let status_line = lines.next().unwrap_or("");
    if status_line != "OK" {
        return Err(BaseBuildError::Internal(format!(
            "unexpected Linux base build result marker '{status_line}'. To fix: re-run `rask-host base build --os linux`."
        )));
    }
    let Some(name) = lines.next() else {
        return Err(BaseBuildError::Internal(String::from(
            "missing base name in namespace build result. To fix: re-run `rask-host base build --os linux`.",
        )));
    };
    let activated = lines.next() == Some("activated=1");
    Ok(BaseBuildOutcome {
        os: GuestOs::Linux,
        name: name.to_owned(),
        disk: bases_dir.join(format!("{name}.ext4")),
        metadata_file: Some(bases_dir.join(format!("{name}-packages.txt"))),
        activated,
    })
}

fn build_linux_in_namespace(args: &BaseBuildArgs, tarball: &Path, snapshot: Option<&str>) -> Result<BaseBuildOutcome, BaseBuildError> {
    let result_file = env::var_os(NS_RESULT_ENV_KEY).map(PathBuf::from);
    let outcome = build_linux_inner(args, tarball, snapshot);
    if let Some(path) = result_file {
        match &outcome {
            Ok(done) => {
                let flag = if done.activated { "1" } else { "0" };
                fs::write(&path, format!("OK\n{}\nactivated={flag}\n", done.name)).unwrap_or(());
            }
            Err(error) => {
                // Strip leading "ERROR: " so parent's BaseBuildError::Internal does not double it.
                let rendered = error.to_string();
                let body = rendered.strip_prefix("ERROR: ").unwrap_or(&rendered);
                fs::write(&path, format!("ERR\n{body}\n")).unwrap_or(());
            }
        }
    }
    outcome
}

fn build_linux_inner(args: &BaseBuildArgs, tarball: &Path, snapshot: Option<&str>) -> Result<BaseBuildOutcome, BaseBuildError> {
    if !geteuid().is_root() {
        return Err(BaseBuildError::Internal(String::from(
            "RASK_BASE_BUILD_IN_NS is set, but effective UID is not 0. To fix: do not set RASK_BASE_BUILD_IN_NS manually.",
        )));
    }

    let tar_bin = require_tool("tar", "tar")?;
    let chroot_bin = require_tool("chroot", "coreutils")?;
    let mount_bin = require_tool("mount", "mount")?;
    let umount_bin = require_tool("umount", "mount")?;
    let mkfs_ext4_bin = require_tool("mkfs.ext4", "e2fsprogs")?;

    let bases_dir = args.data_dir.join("bases").join("linux");
    ensure_dir(&bases_dir, 0o755)?;
    let runner_path = args
        .runner
        .as_deref()
        .ok_or_else(|| BaseBuildError::Internal(String::from("missing resolved --runner path inside namespace. To fix: do not set RASK_BASE_BUILD_IN_NS manually.")))?;
    let init_path = args
        .init_bin
        .as_deref()
        .ok_or_else(|| BaseBuildError::Internal(String::from("missing resolved --init-bin path inside namespace. To fix: do not set RASK_BASE_BUILD_IN_NS manually.")))?;

    let started = Instant::now();
    let tag = unique_base_tag()?;
    let tree = bases_dir.join(format!(".linux-stage-{tag}-{}", std::process::id()));
    ensure_dir(&tree, 0o755)?;

    let mut guard = LinuxStageGuard {
        umount_bin: umount_bin.clone(),
        tree: tree.clone(),
        mounted_devs: Vec::new(),
        partial_disk: None,
        partial_packages: None,
    };

    // 1. Unpack the user-supplied Ubuntu minimal tarball preserving numeric ownership.
    log::info(format_args!("rask-host base build: [0s] unpacking {}", tarball.display()));
    let mut tar_cmd = Command::new(&tar_bin);
    tar_cmd.args(["--numeric-owner", "-xpf"]);
    tar_cmd.arg(tarball);
    tar_cmd.arg("-C");
    tar_cmd.arg(&tree);
    run_checked(tar_cmd, "tar", "unpacking Ubuntu base tarball")?;

    let base_name = derive_linux_base_name(&tree, &tag);
    log::info(format_args!("rask-host base build: [{}s] building Linux bare base '{base_name}'", started.elapsed().as_secs()));

    // 2. Bind-mount /dev/{null,zero,urandom} and lend host /etc/resolv.conf (and host CA certs
    //    only when --snapshot is used, since snapshot.ubuntu.com is HTTPS-only).
    let dev_dir = tree.join("dev");
    ensure_dir(&dev_dir, 0o755)?;
    for dev_name in ["null", "zero", "urandom"] {
        let host_dev = Path::new("/dev").join(dev_name);
        let guest_dev = dev_dir.join(dev_name);
        if !guest_dev.exists() {
            File::create(&guest_dev).map_err(|error| BaseBuildError::Io {
                action: "create device mountpoint",
                path: guest_dev.clone(),
                error,
            })?;
        }
        let mut mount_cmd = Command::new(&mount_bin);
        mount_cmd.arg("--bind").arg(&host_dev).arg(&guest_dev);
        run_checked(mount_cmd, "mount", "bind-mounting host device into chroot")?;
        guard.mounted_devs.push(guest_dev);
    }

    let guest_resolv = tree.join("etc/resolv.conf");
    remove_file_best_effort(&guest_resolv);
    fs::copy("/etc/resolv.conf", &guest_resolv).map_err(|error| BaseBuildError::Io {
        action: "copy /etc/resolv.conf into chroot",
        path: guest_resolv.clone(),
        error,
    })?;
    fs::set_permissions(&guest_resolv, Permissions::from_mode(0o644)).map_err(|error| BaseBuildError::Io {
        action: "chmod chroot /etc/resolv.conf",
        path: guest_resolv.clone(),
        error,
    })?;

    if snapshot.is_some() {
        let guest_certs_dir = tree.join("etc/ssl/certs");
        ensure_dir(&guest_certs_dir, 0o755)?;
        fs::set_permissions(&guest_certs_dir, Permissions::from_mode(0o755)).map_err(|error| BaseBuildError::Io {
            action: "chmod chroot /etc/ssl/certs",
            path: guest_certs_dir.clone(),
            error,
        })?;
        let guest_ca = guest_certs_dir.join("ca-certificates.crt");
        remove_file_best_effort(&guest_ca);
        fs::copy("/etc/ssl/certs/ca-certificates.crt", &guest_ca).map_err(|error| BaseBuildError::Io {
            action: "copy host CA bundle into chroot for HTTPS snapshot.ubuntu.com",
            path: guest_ca.clone(),
            error,
        })?;
        fs::set_permissions(&guest_ca, Permissions::from_mode(0o644)).map_err(|error| BaseBuildError::Io {
            action: "chmod chroot CA bundle",
            path: guest_ca,
            error,
        })?;
    }

    // 3. Install the bare-base packages + distro-matching `libicu*` (required by GitHub Actions
    //    runner's .NET runtime) using the tarball's built-in ubuntu.sources (plus optional
    //    `-o APT::Snapshot=<TS>` so ubuntu.sources inside the built VM stays intact).
    let mut apt_update = Command::new(&chroot_bin);
    apt_update.arg(&tree).args(["apt-get", "update", "-q"]);
    if let Some(snap) = snapshot {
        apt_update.arg("-o").arg(format!("APT::Snapshot={snap}"));
    }
    apt_update.env("DEBIAN_FRONTEND", "noninteractive");
    run_checked(apt_update, "apt-get", "updating apt package lists in chroot")?;

    let mut apt_cache = Command::new(&chroot_bin);
    apt_cache.arg(&tree).args(["apt-cache", "pkgnames", "libicu"]);
    let icu_candidates = run_capture(apt_cache, "apt-cache", "detecting distro libicu package for GitHub Actions runner")?;
    let libicu_pkg = select_libicu_package(&icu_candidates).ok_or_else(|| {
        BaseBuildError::Internal(String::from(
            "could not find a libicu<N> runtime package in apt cache for GitHub Actions runner. To fix: supply an official Ubuntu LTS minimal tarball.",
        ))
    })?;

    let mut apt_install = Command::new(&chroot_bin);
    apt_install.arg(&tree).args(["apt-get", "install", "-y", "-q", "--no-install-recommends"]);
    if let Some(snap) = snapshot {
        apt_install.arg("-o").arg(format!("APT::Snapshot={snap}"));
    }
    apt_install.args(LINUX_BARE_PACKAGES);
    apt_install.arg(&libicu_pkg);
    apt_install.env("DEBIAN_FRONTEND", "noninteractive");
    run_checked(apt_install, "apt-get", "installing bare Linux packages in chroot")?;

    // Record exact installed package versions next to the base disk (durable before rename).
    let mut dpkg_cmd = Command::new(&chroot_bin);
    dpkg_cmd.arg(&tree).args(["dpkg-query", "-W", "-f=${Package} ${Version}\n"]);
    let packages_list = run_capture(dpkg_cmd, "dpkg-query", "recording installed package list")?;
    let pid = std::process::id();
    let partial_packages = bases_dir.join(format!("{base_name}-packages.txt.partial.{pid}"));
    remove_file_best_effort(&partial_packages);
    let mut pkg_file = File::create(&partial_packages).map_err(|error| BaseBuildError::Io {
        action: "create package manifest",
        path: partial_packages.clone(),
        error,
    })?;
    pkg_file.write_all(packages_list.as_bytes()).map_err(|error| BaseBuildError::Io {
        action: "write package manifest",
        path: partial_packages.clone(),
        error,
    })?;
    pkg_file.sync_all().map_err(|error| BaseBuildError::Io {
        action: "fsync package manifest",
        path: partial_packages.clone(),
        error,
    })?;
    drop(pkg_file);
    guard.partial_packages = Some(partial_packages.clone());

    // 4. Clean apt caches, resolv.conf, and unmount /dev/* bind mounts before packaging.
    let mut apt_clean = Command::new(&chroot_bin);
    apt_clean.arg(&tree).args(["apt-get", "clean"]);
    run_checked(apt_clean, "apt-get", "cleaning apt cache in chroot")?;

    let apt_lists_dir = tree.join("var/lib/apt/lists");
    if apt_lists_dir.is_dir() {
        remove_dir_children(&apt_lists_dir)?;
    }
    remove_file_best_effort(&guest_resolv);

    if !guard.unmount_all() {
        return Err(BaseBuildError::Internal(format!(
            "failed to unmount one or more /dev bind mounts under {}. To fix: inspect mount points and re-run.",
            tree.display()
        )));
    }
    for dev_name in ["null", "zero", "urandom"] {
        remove_file_best_effort(&dev_dir.join(dev_name));
    }

    log::info(format_args!(
        "rask-host base build: [{}s] installed bare packages ({}, {libicu_pkg})",
        started.elapsed().as_secs(),
        LINUX_BARE_PACKAGES.join(", ")
    ));

    // 5. Create `runner` user (UID 1000, GID 1000, passwordless sudo).
    ensure_uid_1000_free(&chroot_bin, &tree)?;

    let mut groupadd = Command::new(&chroot_bin);
    groupadd.arg(&tree).args(["groupadd", "--gid", "1000", "runner"]);
    run_checked(groupadd, "groupadd", "creating runner group (gid 1000)")?;

    let mut useradd = Command::new(&chroot_bin);
    useradd.arg(&tree).args([
        "useradd",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--create-home",
        "--home-dir",
        "/home/runner",
        "--shell",
        "/bin/bash",
        "runner",
    ]);
    run_checked(useradd, "useradd", "creating runner user (uid 1000)")?;

    let sudoers_file = tree.join("etc/sudoers.d/runner");
    fs::write(&sudoers_file, "runner ALL=(ALL) NOPASSWD:ALL\n").map_err(|error| BaseBuildError::Io {
        action: "write runner sudoers file",
        path: sudoers_file.clone(),
        error,
    })?;
    fs::set_permissions(&sudoers_file, Permissions::from_mode(0o440)).map_err(|error| BaseBuildError::Io {
        action: "chmod runner sudoers file",
        path: sudoers_file,
        error,
    })?;

    // 6. Install static `rask-init-linux` as `/sbin/init` (remove symlink first so we never write through it).
    let guest_init = tree.join("sbin/init");
    if guest_init.symlink_metadata().is_ok() {
        fs::remove_file(&guest_init).map_err(|error| BaseBuildError::Io {
            action: "remove existing /sbin/init link",
            path: guest_init.clone(),
            error,
        })?;
    }
    fs::copy(init_path, &guest_init).map_err(|error| BaseBuildError::Io {
        action: "install rask-init-linux into /sbin/init",
        path: guest_init.clone(),
        error,
    })?;
    fs::set_permissions(&guest_init, Permissions::from_mode(0o755)).map_err(|error| BaseBuildError::Io {
        action: "chmod /sbin/init",
        path: guest_init,
        error,
    })?;

    // 7. Unpack GitHub Actions runner into `/opt/actions-runner` owned by `runner` (1000:1000).
    let guest_runner_dir = tree.join("opt/actions-runner");
    ensure_dir(&guest_runner_dir, 0o755)?;
    let mut runner_tar = Command::new(&tar_bin);
    runner_tar.arg("-xzf").arg(runner_path).arg("-C").arg(&guest_runner_dir);
    run_checked(runner_tar, "tar", "unpacking GitHub Actions runner")?;

    let runner_sh = guest_runner_dir.join("run.sh");
    if !fs::metadata(&runner_sh).is_ok_and(|m| m.is_file()) {
        return Err(BaseBuildError::MissingFile {
            what: "unpacked GitHub Actions runner script",
            path: runner_sh,
            fix: format!("verify {} is a valid Linux x64 GitHub Actions runner archive.", runner_path.display()),
        });
    }

    let mut chown_cmd = Command::new(&chroot_bin);
    chown_cmd.arg(&tree).args(["chown", "-R", "1000:1000", "/opt/actions-runner"]);
    run_checked(chown_cmd, "chown", "setting ownership of /opt/actions-runner to 1000:1000")?;

    log::info(format_args!(
        "rask-host base build: [{}s] configured runner user, /sbin/init, and GitHub runner",
        started.elapsed().as_secs()
    ));

    // 8. Package staging tree into a 100 GiB sparse `.ext4` image via `mkfs.ext4 -d` (no mount).
    let partial_disk = bases_dir.join(format!("{base_name}.ext4.partial.{pid}"));
    remove_file_best_effort(&partial_disk);
    let file = File::create(&partial_disk).map_err(|error| BaseBuildError::Io {
        action: "create sparse Linux base disk",
        path: partial_disk.clone(),
        error,
    })?;
    file.set_len(LINUX_BASE_SIZE_BYTES).map_err(|error| BaseBuildError::Io {
        action: "size sparse Linux base disk to 100 GiB",
        path: partial_disk.clone(),
        error,
    })?;
    drop(file);
    guard.partial_disk = Some(partial_disk.clone());

    let mut mkfs = Command::new(&mkfs_ext4_bin);
    mkfs.args(["-q", "-F", "-d"]).arg(&tree).arg(&partial_disk);
    run_checked(mkfs, "mkfs.ext4", "formatting 100 GiB sparse ext4 base disk")?;

    // Sync disk and package manifest, then atomically publish both.
    let disk_handle = File::open(&partial_disk).map_err(|error| BaseBuildError::Io {
        action: "open Linux base disk for fsync",
        path: partial_disk.clone(),
        error,
    })?;
    disk_handle.sync_all().map_err(|error| BaseBuildError::Io {
        action: "fsync Linux base disk",
        path: partial_disk.clone(),
        error,
    })?;
    drop(disk_handle);

    let final_disk = bases_dir.join(format!("{base_name}.ext4"));
    let final_packages = bases_dir.join(format!("{base_name}-packages.txt"));
    publish_file_noreplace(&partial_packages, &final_packages, "publish Linux package manifest")?;
    guard.partial_packages = None;

    publish_file_noreplace(&partial_disk, &final_disk, "publish Linux base disk")?;
    guard.partial_disk = None;
    fsync_dir(&bases_dir)?;

    let activated = if args.skip_activate {
        false
    } else {
        write_current_atomic(&bases_dir, &base_name)?;
        true
    };

    log::info(format_args!("rask-host base build: [{}s] published {}", started.elapsed().as_secs(), final_disk.display()));

    Ok(BaseBuildOutcome {
        os: GuestOs::Linux,
        name: base_name,
        disk: final_disk,
        metadata_file: Some(final_packages),
        activated,
    })
}

/// Checks `<tree>/etc/passwd` for UID 1000: removes Ubuntu's default `ubuntu` user/group if
/// present, and fails clearly if some other unexpected account holds UID 1000.
fn ensure_uid_1000_free(chroot_bin: &Path, tree: &Path) -> Result<(), BaseBuildError> {
    let passwd_path = tree.join("etc/passwd");
    let passwd_text = fs::read_to_string(&passwd_path).map_err(|error| BaseBuildError::Io {
        action: "read chroot /etc/passwd",
        path: passwd_path.clone(),
        error,
    })?;
    match check_uid_1000_owner(&passwd_text) {
        Uid1000Owner::Free => {}
        Uid1000Owner::Ubuntu => {
            let mut del_user = Command::new(chroot_bin);
            del_user.arg(tree).args(["userdel", "-r", "ubuntu"]);
            run_checked(del_user, "userdel", "removing default ubuntu user (uid 1000)")?;
            let group_text = fs::read_to_string(tree.join("etc/group")).unwrap_or_default();
            if group_text.lines().any(|l| l.starts_with("ubuntu:")) {
                let mut del_group = Command::new(chroot_bin);
                del_group.arg(tree).args(["groupdel", "ubuntu"]);
                run_checked(del_group, "groupdel", "removing default ubuntu group (gid 1000)")?;
            }
        }
        Uid1000Owner::Other(entry) => {
            return Err(BaseBuildError::UnexpectedUid1000 { entry, passwd: passwd_path });
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Uid1000Owner {
    Free,
    Ubuntu,
    Other(String),
}

fn check_uid_1000_owner(passwd_text: &str) -> Uid1000Owner {
    for line in passwd_text.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else { continue };
        let _pw = fields.next();
        let Some(uid) = fields.next() else { continue };
        if uid == "1000" {
            return if name == "ubuntu" { Uid1000Owner::Ubuntu } else { Uid1000Owner::Other(line.to_owned()) };
        }
    }
    Uid1000Owner::Free
}

fn remove_dir_children(dir: &Path) -> Result<(), BaseBuildError> {
    let entries = fs::read_dir(dir).map_err(|error| BaseBuildError::Io {
        action: "list directory for cleanup",
        path: dir.to_owned(),
        error,
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| BaseBuildError::Io {
            action: "read directory entry for cleanup",
            path: dir.to_owned(),
            error,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|error| BaseBuildError::Io {
            action: "inspect cleanup entry",
            path: path.clone(),
            error,
        })?;
        if file_type.is_dir() {
            fs::remove_dir_all(&path).map_err(|error| BaseBuildError::Io {
                action: "remove directory",
                path,
                error,
            })?;
        } else {
            fs::remove_file(&path).map_err(|error| BaseBuildError::Io { action: "remove file", path, error })?;
        }
    }
    Ok(())
}

/// Picks the highest-numbered `libicu<N>` package (e.g. `libicu74` on Ubuntu 24.04, `libicu78`
/// on Ubuntu 26.04) from `apt-cache pkgnames libicu` output so GitHub Actions runner's .NET
/// runtime starts cleanly on any Ubuntu LTS release.
fn select_libicu_package(pkgnames_output: &str) -> Option<String> {
    let mut best: Option<(u32, &str)> = None;
    for line in pkgnames_output.lines() {
        let name = line.trim();
        let Some(suffix) = name.strip_prefix("libicu") else {
            continue;
        };
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(ver) = suffix.parse::<u32>() else {
            continue;
        };
        if best.is_none_or(|(best_ver, _)| ver > best_ver) {
            best = Some((ver, name));
        }
    }
    best.map(|(_, name)| name.to_owned())
}

/// Derives `<ID>-<VERSION_ID>-<utc_compact>` from `<tree>/usr/lib/os-release` (preferred) or
/// `<tree>/etc/os-release` without ever following an external symlink onto the host filesystem.
fn derive_linux_base_name(tree: &Path, utc_compact: &str) -> String {
    for rel in ["usr/lib/os-release", "etc/os-release"] {
        let candidate = tree.join(rel);
        if fs::symlink_metadata(&candidate).is_ok_and(|m| m.is_file())
            && let Ok(text) = fs::read_to_string(&candidate)
        {
            return derive_linux_base_name_from_text(&text, utc_compact);
        }
    }
    format!("linux-{utc_compact}")
}

fn derive_linux_base_name_from_text(os_release_text: &str, utc_compact: &str) -> String {
    let mut id: Option<&str> = None;
    let mut version_id: Option<&str> = None;
    for line in os_release_text.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("ID=") {
            id = Some(val.trim_matches('"').trim_matches('\''));
        } else if let Some(val) = trimmed.strip_prefix("VERSION_ID=") {
            version_id = Some(val.trim_matches('"').trim_matches('\''));
        }
    }
    let valid_token = |s: &str| !s.is_empty() && s.len() <= 32 && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    match (id, version_id) {
        (Some(distro), Some(ver)) if valid_token(distro) && valid_token(ver) => {
            format!("{distro}-{ver}-{utc_compact}")
        }
        _ => format!("linux-{utc_compact}"),
    }
}

// ============================================================================
// Windows bare OS base builder (`rask-host base build --os windows`)
// ============================================================================

/// RAII cleanup guard for a Windows base-build staging dir, monitor socket dir, partial disk, and QEMU child.
struct WinStageGuard {
    stage_dir: PathBuf,
    mon_dir: Option<PathBuf>,
    partial_disk: Option<PathBuf>,
    qemu_child: Option<Child>,
}

impl Drop for WinStageGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.qemu_child.take() {
            child.kill().unwrap_or(());
            drop(child.wait());
        }
        if let Some(dir) = self.mon_dir.take() {
            fs::remove_dir_all(&dir).unwrap_or(());
        }
        if fs::symlink_metadata(&self.stage_dir).is_ok() {
            make_tree_writable(&self.stage_dir);
            fs::remove_dir_all(&self.stage_dir).unwrap_or(());
        }
        if let Some(path) = self.partial_disk.take() {
            remove_file_best_effort(&path);
        }
    }
}

/// Ensures read-only files/directories extracted from an ISO can be removed cleanly without
/// ever following symlinks.
fn make_tree_writable(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap_or(());
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
            } else {
                fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap_or(());
            }
        }
    }
}

fn check_qemu_safe_path(path: &Path) -> Result<&str, BaseBuildError> {
    let Some(text) = path.to_str() else {
        return Err(BaseBuildError::UnsafeQemuPath(path.to_owned()));
    };
    if text.bytes().any(|b| matches!(b, b',' | b'"' | b'\'' | b'\\' | b'\n' | b'\r' | 0)) {
        return Err(BaseBuildError::UnsafeQemuPath(path.to_owned()));
    }
    Ok(text)
}

fn build_windows(args: &BaseBuildArgs, iso: &Path, virtio_override: Option<&Path>, git_override: Option<&Path>, timeout_minutes: u32) -> Result<BaseBuildOutcome, BaseBuildError> {
    let started = Instant::now();

    // 1. Preflight checks: /dev/kvm, QEMU, xorriso, OVMF, local Windows ISO, init binary.
    OpenOptions::new().read(true).write(true).open("/dev/kvm").map_err(|error| BaseBuildError::KvmUnavailable { error })?;

    let qemu_bin = require_tool("qemu-system-x86_64", "qemu-system-x86")?;
    let xorriso_bin = require_tool("xorriso", "xorriso")?;
    let ovmf_code = verify_readable_file(
        Path::new(OVMF_CODE_PATH),
        "OVMF UEFI firmware code",
        String::from("install the 'ovmf' package (sudo apt-get install -y ovmf)."),
    )?;
    let ovmf_vars = verify_readable_file(
        Path::new(OVMF_VARS_PATH),
        "OVMF UEFI firmware variables template",
        String::from("install the 'ovmf' package (sudo apt-get install -y ovmf)."),
    )?;

    let win_iso_abs = verify_readable_file(iso, "Windows Server 2025 ISO", String::from("pass --iso with a readable local Windows Server 2025 ISO file."))?;
    let _ = check_qemu_safe_path(&win_iso_abs)?;
    let _ = check_qemu_safe_path(&ovmf_code)?;

    ensure_dir(&args.data_dir, 0o755)?;
    let data_dir_abs = fs::canonicalize(&args.data_dir).map_err(|error| BaseBuildError::Io {
        action: "resolve data folder",
        path: args.data_dir.clone(),
        error,
    })?;
    let _ = check_qemu_safe_path(&data_dir_abs)?;

    let bases_dir = data_dir_abs.join("bases").join("windows");
    let cache_dir = data_dir_abs.join("cache");
    ensure_dir(&bases_dir, 0o755)?;

    let init_default = data_dir_abs.join("rask-init-windows.exe");
    let init_path = args.init_bin.as_deref().unwrap_or(init_default.as_path());
    let init_abs = verify_readable_file(
        init_path,
        "Windows guest init binary (rask-init-windows.exe)",
        format!(
            "build it (`cargo build --release --target x86_64-pc-windows-gnu -p rask-init-windows`) and copy it to {} or pass --init-bin PATH.",
            init_default.display()
        ),
    )?;
    let init_sha256 = sha256_file(&init_abs)?;

    // 2. Resolve & SHA-256 verify cached helpers (or local overrides for 100% offline builds).
    let (virtio_iso, _virtio_sha) = resolve_artifact(&cache_dir, &VIRTIO_ISO_ARTIFACT, virtio_override, "--virtio-iso")?;
    let (runner_zip, runner_sha256) = resolve_artifact(&cache_dir, &WINDOWS_RUNNER_ARTIFACT, args.runner.as_deref(), "--runner")?;
    let (git_exe, git_sha256) = resolve_artifact(&cache_dir, &GIT_WIN_ARTIFACT, git_override, "--git-installer")?;

    // 3. Stage offline RASK_PROV seed ISO (VirtIO drivers + autounattend.xml + provision.ps1 +
    //    rask-init-windows.exe + Git + GitHub Actions runner; zero network / HTTP server needed).
    let tag = unique_base_tag()?;
    let base_name = format!("win2025-{tag}");
    let stage_dir = bases_dir.join(format!(".win-stage-{tag}-{}", std::process::id()));
    ensure_dir(&stage_dir, 0o700)?;
    let _ = check_qemu_safe_path(&stage_dir)?;

    let mut guard = WinStageGuard {
        stage_dir: stage_dir.clone(),
        mon_dir: None,
        partial_disk: None,
        qemu_child: None,
    };

    let prov_dir = stage_dir.join("prov");
    let drivers_root = prov_dir.join("drivers");
    ensure_dir(&drivers_root, 0o755)?;

    log::info(format_args!(
        "rask-host base build: [{}s] extracting 2k25/amd64 VirtIO drivers from {}",
        started.elapsed().as_secs(),
        virtio_iso.display()
    ));
    extract_virtio_drivers(&xorriso_bin, &virtio_iso, &drivers_root)?;

    // Copy installers onto the seed ISO under fixed safe filenames so provision.ps1 runs offline.
    fs::copy(&init_abs, prov_dir.join("rask-init-windows.exe")).map_err(|error| BaseBuildError::Io {
        action: "stage rask-init-windows.exe",
        path: prov_dir.join("rask-init-windows.exe"),
        error,
    })?;
    fs::copy(&git_exe, prov_dir.join("git-installer.exe")).map_err(|error| BaseBuildError::Io {
        action: "stage Git installer",
        path: prov_dir.join("git-installer.exe"),
        error,
    })?;
    fs::copy(&runner_zip, prov_dir.join("actions-runner.zip")).map_err(|error| BaseBuildError::Io {
        action: "stage GitHub Actions runner zip",
        path: prov_dir.join("actions-runner.zip"),
        error,
    })?;

    let admin_password = generate_ephemeral_password()?;
    let autounattend_path = prov_dir.join("autounattend.xml");
    write_file_mode(&autounattend_path, &render_autounattend_xml(&admin_password), 0o600)?;

    let provision_path = prov_dir.join("provision.ps1");
    let provision_text = render_provision_ps1(&base_name, &git_sha256, &runner_sha256, &init_sha256);
    write_file_mode(&provision_path, &provision_text, 0o644)?;

    let prov_iso = stage_dir.join("prov.iso");
    let mut mkisofs = Command::new(&xorriso_bin);
    mkisofs.args([
        "-as",
        "mkisofs",
        "-iso-level",
        "3",
        "-full-iso9660-filenames",
        "-volid",
        "RASK_PROV",
        "-joliet",
        "-joliet-long",
        "-rock",
        "-output",
    ]);
    mkisofs.arg(&prov_iso).arg(&prov_dir);
    let _ = run_capture(mkisofs, "xorriso", "creating RASK_PROV offline seed ISO")?;
    if !fs::metadata(&prov_iso).is_ok_and(|m| m.is_file() && m.len() > 0) {
        return Err(BaseBuildError::Internal(format!(
            "xorriso produced an empty provisioning ISO at {}. To fix: check free space in {}.",
            prov_iso.display(),
            bases_dir.display()
        )));
    }
    log::info(format_args!(
        "rask-host base build: [{}s] offline RASK_PROV seed ISO ready ({})",
        started.elapsed().as_secs(),
        images::format_bytes(fs::metadata(&prov_iso).map_or(0, |m| m.len()))
    ));

    // 4. Create 150 GiB sparse target raw disk and copy OVMF variables.
    let pid = std::process::id();
    let partial_disk = bases_dir.join(format!("{base_name}.raw.partial.{pid}"));
    remove_file_best_effort(&partial_disk);
    let disk_file = File::create(&partial_disk).map_err(|error| BaseBuildError::Io {
        action: "create sparse Windows base disk",
        path: partial_disk.clone(),
        error,
    })?;
    disk_file.set_len(WINDOWS_BASE_SIZE_BYTES).map_err(|error| BaseBuildError::Io {
        action: "size sparse Windows base disk to 150 GiB",
        path: partial_disk.clone(),
        error,
    })?;
    drop(disk_file);
    guard.partial_disk = Some(partial_disk.clone());

    let ovmf_vars_copy = stage_dir.join("ovmf-vars.fd");
    fs::copy(&ovmf_vars, &ovmf_vars_copy).map_err(|error| BaseBuildError::Io {
        action: "copy OVMF variables template",
        path: ovmf_vars_copy.clone(),
        error,
    })?;

    let console_log = stage_dir.join("console.log");
    let qemu_stderr_path = stage_dir.join("qemu.stderr");
    // Keep the monitor Unix socket inside a fresh mode-0700 random directory under /tmp so it is
    // private to this user and always well below AF_UNIX's 107-byte sun_path limit.
    let mut mon_rand = [0u8; 4];
    util::fill_random(&mut mon_rand).map_err(|error| BaseBuildError::Io {
        action: "read random bytes for monitor socket dir",
        path: PathBuf::from("/dev/urandom"),
        error,
    })?;
    let mon_dir = env::temp_dir().join(format!("rask-mon-{pid}-{}", util::hex_lower(&mon_rand)));
    DirBuilder::new().mode(0o700).create(&mon_dir).map_err(|error| BaseBuildError::Io {
        action: "create private monitor socket directory",
        path: mon_dir.clone(),
        error,
    })?;
    guard.mon_dir = Some(mon_dir.clone());
    let mon_sock = mon_dir.join("m.sock");
    let _ = check_qemu_safe_path(&mon_sock)?;
    File::create(&console_log).map_err(|error| BaseBuildError::Io {
        action: "create console log",
        path: console_log.clone(),
        error,
    })?;
    let qemu_stderr_file = File::create(&qemu_stderr_path).map_err(|error| BaseBuildError::Io {
        action: "create QEMU stderr log",
        path: qemu_stderr_path.clone(),
        error,
    })?;

    // 5. Boot Windows Server 2025 unattended installer completely offline (`-nic none`).
    let timeout_secs = u64::from(timeout_minutes).saturating_mul(60);
    log::info(format_args!(
        "rask-host base build: [{}s] booting offline QEMU/KVM Windows Server 2025 builder for '{base_name}' (timeout {timeout_minutes}m)",
        started.elapsed().as_secs()
    ));

    let mut qemu = Command::new(&qemu_bin);
    qemu.args([
        "-nodefaults",
        "-nographic",
        "-nic",
        "none",
        "-machine",
        "q35,accel=kvm",
        "-cpu",
        "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer,hv_reset,hv_frequencies",
        "-smp",
        "4",
        "-m",
        "8192",
    ]);
    qemu.arg("-drive").arg(format!("if=pflash,format=raw,readonly=on,file={}", check_qemu_safe_path(&ovmf_code)?));
    qemu.arg("-drive").arg(format!("if=pflash,format=raw,file={}", check_qemu_safe_path(&ovmf_vars_copy)?));
    qemu.arg("-drive")
        .arg(format!("if=none,id=d0,file={},format=raw,cache=none,discard=unmap", check_qemu_safe_path(&partial_disk)?));
    qemu.args(["-device", "virtio-blk-pci,drive=d0,bootindex=1"]);
    qemu.arg("-drive")
        .arg(format!("if=none,id=cd0,file={},format=raw,media=cdrom,readonly=on", check_qemu_safe_path(&win_iso_abs)?));
    qemu.args(["-device", "ide-cd,bus=ide.0,drive=cd0,bootindex=2"]);
    qemu.arg("-drive")
        .arg(format!("if=none,id=cd1,file={},format=raw,media=cdrom,readonly=on", check_qemu_safe_path(&prov_iso)?));
    qemu.args(["-device", "ide-cd,bus=ide.1,drive=cd1"]);
    qemu.arg("-chardev").arg(format!("file,id=ser0,path={}", check_qemu_safe_path(&console_log)?));
    qemu.args(["-device", "isa-serial,chardev=ser0"]);
    qemu.arg("-monitor").arg(format!("unix:{},server,nowait", check_qemu_safe_path(&mon_sock)?));
    qemu.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::from(qemu_stderr_file));

    let child = qemu.spawn().map_err(|error| BaseBuildError::CommandFailed {
        program: qemu_bin.display().to_string(),
        step: "starting offline QEMU Windows base builder",
        detail: error.to_string(),
    })?;
    guard.qemu_child = Some(child);

    // 6. Monitor QEMU: keep a persistent HMP connection during the UEFI boot window to tap Enter
    //    (clearing "Press any key to boot from CD or DVD..."), stream COM1 console, and enforce timeout.
    let qemu_start = Instant::now();
    let deadline = qemu_start
        .checked_add(Duration::from_secs(timeout_secs))
        .ok_or_else(|| BaseBuildError::Internal(String::from("Windows base build timeout overflowed Instant. To fix: pass a smaller --timeout value.")))?;
    let mut mon_stream: Option<UnixStream> = None;
    let mut console_offset: u64 = 0;
    let mut timed_out = false;
    let exit_status = loop {
        if qemu_start.elapsed() < SENDKEY_WINDOW {
            send_qemu_enter(&mon_sock, &mut mon_stream);
        } else if mon_stream.is_some() {
            mon_stream = None;
        }
        stream_console_delta(&console_log, &mut console_offset);

        let child_opt = guard.qemu_child.as_mut();
        let Some(child) = child_opt else {
            return Err(BaseBuildError::Internal(String::from(
                "QEMU child handle missing during monitor loop. To fix: re-run and report this internal error.",
            )));
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                guard.qemu_child = None;
                break status;
            }
            Ok(None) => {}
            Err(error) => {
                return Err(BaseBuildError::CommandFailed {
                    program: qemu_bin.display().to_string(),
                    step: "waiting on QEMU Windows base builder",
                    detail: error.to_string(),
                });
            }
        }

        // Fail fast if UEFI dropped to the EFI Interactive Shell instead of booting the Windows ISO.
        if qemu_start.elapsed() >= Duration::from_secs(10)
            && qemu_start.elapsed() <= Duration::from_secs(90)
            && console_has_uefi_shell(&console_log)
        {
            log::err(format_args!(
                "ERROR: QEMU dropped into UEFI Interactive Shell instead of booting the Windows ISO; stopping QEMU..."
            ));
            let final_status = stop_qemu_gracefully(child, &qemu_bin)?;
            guard.qemu_child = None;
            break final_status;
        }

        if Instant::now() >= deadline {
            timed_out = true;
            log::err(format_args!("ERROR: Windows base build exceeded timeout of {timeout_minutes}m; stopping QEMU..."));
            let final_status = stop_qemu_gracefully(child, &qemu_bin)?;
            guard.qemu_child = None;
            break final_status;
        }
        let tick = if qemu_start.elapsed() < SENDKEY_WINDOW {
            Duration::from_millis(500)
        } else {
            Duration::from_secs(1)
        };
        sleep(tick);
    };
    stream_console_delta(&console_log, &mut console_offset);

    // 7. Verify clean QEMU exit and RASK-WIN-BASE-READY marker.
    let console_bytes = fs::read(&console_log).unwrap_or_default();
    let (has_ready, has_failed) = check_win_base_console(&console_bytes);
    if timed_out || !exit_status.success() || !has_ready || has_failed {
        let failed_log = bases_dir.join(format!("{base_name}-build-failed.log"));
        let stderr_text = fs::read_to_string(&qemu_stderr_path).unwrap_or_default();
        let console_clean = strip_cr_lossy(&console_bytes);
        let summary = format!(
            "=== Rask Windows base build failure summary ===\n\
             base_name={base_name}\n\
             timed_out={timed_out}\n\
             qemu_exit={exit_status}\n\
             has_ready={has_ready}\n\
             has_failed={has_failed}\n\
             === QEMU stderr ===\n\
             {stderr_text}\n\
             === Guest COM1 console ===\n\
             {console_clean}\n"
        );
        fs::write(&failed_log, summary).unwrap_or(());
        return Err(BaseBuildError::WindowsBuildFailed {
            timed_out,
            qemu_exit: exit_status.to_string(),
            has_ready,
            has_failed,
            failed_log,
        });
    }

    // 8. Sync and atomically publish finished disk + build log.
    let disk_handle = File::open(&partial_disk).map_err(|error| BaseBuildError::Io {
        action: "open Windows base disk for fsync",
        path: partial_disk.clone(),
        error,
    })?;
    disk_handle.sync_all().map_err(|error| BaseBuildError::Io {
        action: "fsync Windows base disk",
        path: partial_disk.clone(),
        error,
    })?;
    drop(disk_handle);

    let final_disk = bases_dir.join(format!("{base_name}.raw"));
    let final_log = bases_dir.join(format!("{base_name}-build.log"));
    let partial_log = bases_dir.join(format!("{base_name}-build.log.partial.{}", std::process::id()));
    fs::copy(&console_log, &partial_log).map_err(|error| BaseBuildError::Io {
        action: "stage Windows base build log",
        path: partial_log.clone(),
        error,
    })?;
    if let Err(err) = publish_file_noreplace(&partial_log, &final_log, "publish Windows base build log") {
        remove_file_best_effort(&partial_log);
        return Err(err);
    }
    publish_file_noreplace(&partial_disk, &final_disk, "publish Windows base disk")?;
    guard.partial_disk = None;
    fsync_dir(&bases_dir)?;

    let activated = if args.skip_activate {
        false
    } else {
        write_current_atomic(&bases_dir, &base_name)?;
        true
    };

    log::info(format_args!("rask-host base build: [{}s] published {}", started.elapsed().as_secs(), final_disk.display()));

    Ok(BaseBuildOutcome {
        os: GuestOs::Windows,
        name: base_name,
        disk: final_disk,
        metadata_file: Some(final_log),
        activated,
    })
}

/// Extracts all 5 VirtIO `2k25/amd64` drivers in a single `xorriso` invocation, restores writable
/// permissions so cleanup succeeds, strips large `.pdb` symbols, and verifies `.inf` + `.sys`.
fn extract_virtio_drivers(xorriso_bin: &Path, virtio_iso: &Path, drivers_root: &Path) -> Result<(), BaseBuildError> {
    let mut cmd = Command::new(xorriso_bin);
    cmd.args(["-osirrox", "on:auto_chmod_on", "-indev"]).arg(virtio_iso);
    for drv in VIRTIO_DRIVERS {
        cmd.arg("-extract").arg(format!("/{drv}/2k25/amd64")).arg(drivers_root.join(drv));
    }
    let _ = run_capture(cmd, "xorriso", "extracting 2k25/amd64 VirtIO drivers")?;

    for drv in VIRTIO_DRIVERS {
        let dir = drivers_root.join(drv);
        if !dir.is_dir() {
            return Err(BaseBuildError::IncompleteVirtioDriver {
                driver: drv,
                iso: virtio_iso.to_owned(),
                dir,
            });
        }
        // ISO9660 entries often extract read-only (`0555`/`0444`); make them writable so we can
        // strip `.pdb` debug symbols and clean up the staging tree afterwards.
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).map_err(|error| BaseBuildError::Io {
            action: "chmod extracted VirtIO driver folder",
            path: dir.clone(),
            error,
        })?;
        let mut inf_count: usize = 0;
        let mut sys_count: usize = 0;
        let entries = fs::read_dir(&dir).map_err(|error| BaseBuildError::Io {
            action: "list extracted VirtIO driver folder",
            path: dir.clone(),
            error,
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| BaseBuildError::Io {
                action: "read VirtIO driver entry",
                path: dir.clone(),
                error,
            })?;
            let path = entry.path();
            fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap_or(());
            let ext = path.extension().and_then(OsStr::to_str).map(str::to_ascii_lowercase);
            match ext.as_deref() {
                Some("pdb") => {
                    fs::remove_file(&path).map_err(|error| BaseBuildError::Io {
                        action: "remove VirtIO .pdb symbol file",
                        path,
                        error,
                    })?;
                }
                Some("inf") => inf_count = inf_count.saturating_add(1),
                Some("sys") => sys_count = sys_count.saturating_add(1),
                _ => {}
            }
        }
        if inf_count == 0 || sys_count == 0 {
            return Err(BaseBuildError::IncompleteVirtioDriver {
                driver: drv,
                iso: virtio_iso.to_owned(),
                dir,
            });
        }
    }
    Ok(())
}

fn write_file_mode(path: &Path, content: &str, mode: u32) -> Result<(), BaseBuildError> {
    let fd = rustix::fs::open(path, OFlags::CREATE | OFlags::TRUNC | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::from_raw_mode(mode)).map_err(|errno| BaseBuildError::Io {
        action: "create",
        path: path.to_owned(),
        error: io::Error::from(errno),
    })?;
    let mut file = File::from(fd);
    file.write_all(content.as_bytes()).map_err(|error| BaseBuildError::Io {
        action: "write",
        path: path.to_owned(),
        error,
    })?;
    fs::set_permissions(path, Permissions::from_mode(mode)).map_err(|error| BaseBuildError::Io {
        action: "chmod",
        path: path.to_owned(),
        error,
    })
}

fn stop_qemu_gracefully(child: &mut Child, qemu_bin: &Path) -> Result<std::process::ExitStatus, BaseBuildError> {
    let raw_pid = child.id();
    if let Ok(signed) = i32::try_from(raw_pid)
        && let Some(pid) = Pid::from_raw(signed)
    {
        kill_process(pid, Signal::TERM).unwrap_or(());
    }
    for _ in 0..10 {
        sleep(Duration::from_secs(1));
        if let Ok(Some(status)) = child.try_wait() {
            return Ok(status);
        }
    }
    child.kill().unwrap_or(());
    child.wait().map_err(|error| BaseBuildError::CommandFailed {
        program: qemu_bin.display().to_string(),
        step: "reaping stopped QEMU process",
        detail: error.to_string(),
    })
}

fn console_has_uefi_shell(console_log: &Path) -> bool {
    let Ok(bytes) = fs::read(console_log) else {
        return false;
    };
    let text = strip_cr_lossy(&bytes);
    text.contains("UEFI Interactive Shell")
}

/// Sends `sendkey ret` over a persistent QEMU HMP Unix socket and reads back the response so
/// QEMU dispatches the keystroke instead of dropping it on premature EOF.
fn send_qemu_enter(mon_sock: &Path, mon_stream: &mut Option<UnixStream>) {
    if mon_stream.is_none() {
        let Ok(mut stream) = UnixStream::connect(mon_sock) else {
            return;
        };
        stream.set_read_timeout(Some(Duration::from_millis(150))).unwrap_or(());
        stream.set_write_timeout(Some(Duration::from_millis(200))).unwrap_or(());
        // Drain QEMU's initial HMP banner (`QEMU ... monitor ... (qemu) `).
        let mut banner = [0u8; 512];
        drop(stream.read(&mut banner));
        *mon_stream = Some(stream);
    }
    let Some(stream) = mon_stream.as_mut() else {
        return;
    };
    if stream.write_all(b"sendkey ret\n").is_err() || stream.flush().is_err() {
        *mon_stream = None;
        return;
    }
    let mut reply = [0u8; 256];
    drop(stream.read(&mut reply));
}

fn stream_console_delta(console_log: &Path, offset: &mut u64) {
    let Ok(mut file) = File::open(console_log) else { return };
    let Ok(meta) = file.metadata() else { return };
    let len = meta.len();
    if len <= *offset {
        return;
    }
    if file.seek(SeekFrom::Start(*offset)).is_err() {
        return;
    }
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    // Drain up to 64 chunks (16 MiB) per tick so final tailing never truncates normal logs.
    for _ in 0..64 {
        let remaining = len.saturating_sub(*offset);
        if remaining == 0 {
            break;
        }
        let to_read = usize::try_from(remaining).unwrap_or(STREAM_BUF_BYTES).min(STREAM_BUF_BYTES);
        let Some(target) = buf.get_mut(..to_read) else {
            break;
        };
        match file.read(target) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                *offset = offset.saturating_add(u64::try_from(n).unwrap_or(0));
                if let Some(slice) = buf.get(..n) {
                    let text = strip_cr_lossy(slice);
                    io::stdout().write_all(text.as_bytes()).unwrap_or(());
                }
            }
        }
    }
    io::stdout().flush().unwrap_or(());
}

fn strip_cr_lossy(bytes: &[u8]) -> String {
    let filtered: Vec<u8> = bytes.iter().copied().filter(|&b| b != b'\r').collect();
    String::from_utf8_lossy(&filtered).into_owned()
}

/// Inspects guest COM1 console bytes for exact `RASK-WIN-BASE-READY` and any `RASK-WIN-BASE-FAILED`.
fn check_win_base_console(bytes: &[u8]) -> (bool, bool) {
    let text = strip_cr_lossy(bytes);
    let mut has_ready = false;
    let mut has_failed = false;
    for line in text.lines() {
        if line == "RASK-WIN-BASE-READY" {
            has_ready = true;
        }
        if line.contains("RASK-WIN-BASE-FAILED") {
            has_failed = true;
        }
    }
    (has_ready, has_failed)
}

/// Generates a random 20-char ephemeral Windows Administrator password via Linux `getrandom`:
/// guarantees >=2 uppercase, >=2 lowercase, and >=2 digits (Windows Server complexity), pure
/// XML/shell-safe ASCII alphanumeric, Fisher-Yates shuffled with unbiased rejection sampling.
fn generate_ephemeral_password() -> Result<String, BaseBuildError> {
    const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const DIGITS: &[u8] = b"0123456789";
    const ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    let mut chars = Vec::with_capacity(20);
    for pool in [UPPER, UPPER, LOWER, LOWER, DIGITS, DIGITS] {
        chars.push(random_choice(pool)?);
    }
    for _ in 0..14 {
        chars.push(random_choice(ALL)?);
    }
    // Fisher-Yates shuffle.
    for i in (1..chars.len()).rev() {
        let bound = i.saturating_add(1);
        let j = random_below(bound)?;
        chars.swap(i, j);
    }
    String::from_utf8(chars).map_err(|e| BaseBuildError::Internal(format!("ephemeral password was not UTF-8: {e}. To fix: report this internal error.")))
}

fn random_below(bound: usize) -> Result<usize, BaseBuildError> {
    let bound_u8 = u8::try_from(bound).map_err(|_| BaseBuildError::Internal(String::from("random_below bound exceeds u8. To fix: report this internal error.")))?;
    if bound_u8 == 0 {
        return Err(BaseBuildError::Internal(String::from("random_below called with 0. To fix: report this internal error.")));
    }
    let rem = u8::MAX
        .checked_rem(bound_u8)
        .ok_or_else(|| BaseBuildError::Internal(String::from("random_below called with 0. To fix: report this internal error.")))?;
    let limit = u8::MAX.saturating_sub(rem);
    let mut byte = [0u8; 1];
    // Bounded rejection loop: probability of >256 rejections is < (1/2)^256.
    for _ in 0..256 {
        util::fill_random(&mut byte).map_err(|error| BaseBuildError::Io {
            action: "read random bytes via getrandom",
            path: PathBuf::from("/dev/urandom"),
            error,
        })?;
        if let Some(&val) = byte.first()
            && val < limit
        {
            let picked = val
                .checked_rem(bound_u8)
                .ok_or_else(|| BaseBuildError::Internal(String::from("random_below called with 0. To fix: report this internal error.")))?;
            return Ok(usize::from(picked));
        }
    }
    Err(BaseBuildError::Internal(String::from(
        "getrandom rejection loop exhausted. To fix: check kernel CSPRNG availability and re-run.",
    )))
}

fn random_choice(pool: &[u8]) -> Result<u8, BaseBuildError> {
    let idx = random_below(pool.len())?;
    pool.get(idx)
        .copied()
        .ok_or_else(|| BaseBuildError::Internal(String::from("random_choice index out of bounds. To fix: report this internal error.")))
}

/// Generates `autounattend.xml` for headless UEFI GPT Windows Server 2025 Standard (Desktop
/// Experience, `/IMAGE/INDEX = 2`) with VirtIO drivers and FirstLogon `RASK_PROV\provision.ps1`.
fn render_autounattend_xml(admin_pass: &str) -> String {
    let mut driver_xml = String::new();
    let mut key: u32 = 1;
    for drv in VIRTIO_DRIVERS {
        for letter in ['C', 'D', 'E', 'F'] {
            driver_xml.push_str(&format!(
                "          <PathAndCredentials wcm:action=\"add\" wcm:keyValue=\"{key}\">\n\
                 \x20           <Path>{letter}:\\drivers\\{drv}</Path>\n\
                 \x20         </PathAndCredentials>\n"
            ));
            key = key.saturating_add(1);
        }
    }

    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend"
          xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"
          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SetupUILanguage>
        <UILanguage>en-US</UILanguage>
      </SetupUILanguage>
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>

    <component name="Microsoft-Windows-PnpCustomizationsWinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DriverPaths>
{driver_xml}      </DriverPaths>
    </component>

    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>Bypass TPM check during headless QEMU base build</Description>
          <Path>reg.exe add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>2</Order>
          <Description>Bypass Secure Boot check during headless QEMU base build</Description>
          <Path>reg.exe add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
      </RunSynchronous>

      <DiskConfiguration>
        <WillShowUI>OnError</WillShowUI>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add">
              <Order>1</Order>
              <Type>EFI</Type>
              <Size>100</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>2</Order>
              <Type>MSR</Type>
              <Size>16</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>3</Order>
              <Type>Primary</Type>
              <Extend>true</Extend>
            </CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add">
              <Order>1</Order>
              <PartitionID>1</PartitionID>
              <Label>System</Label>
              <Format>FAT32</Format>
            </ModifyPartition>
            <ModifyPartition wcm:action="add">
              <Order>2</Order>
              <PartitionID>3</PartitionID>
              <Label>OSDisk</Label>
              <Letter>C</Letter>
              <Format>NTFS</Format>
            </ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>

      <ImageInstall>
        <OSImage>
          <InstallFrom>
            <MetaData wcm:action="add">
              <Key>/IMAGE/INDEX</Key>
              <Value>2</Value>
            </MetaData>
          </InstallFrom>
          <InstallTo>
            <DiskID>0</DiskID>
            <PartitionID>3</PartitionID>
          </InstallTo>
          <WillShowUI>OnError</WillShowUI>
        </OSImage>
      </ImageInstall>

      <UserData>
        <AcceptEula>true</AcceptEula>
        <FullName>Rask</FullName>
        <Organization>Rask</Organization>
      </UserData>
    </component>
  </settings>

  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>rask-win-base</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
    <component name="Microsoft-Windows-ServerManager-SvrMgrNc" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DoNotOpenServerManagerAtLogon>true</DoNotOpenServerManagerAtLogon>
    </component>
    <component name="Microsoft-Windows-Security-SPP-UX" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SkipAutoActivation>true</SkipAutoActivation>
    </component>
  </settings>

  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>

    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <NetworkLocation>Work</NetworkLocation>
        <ProtectYourPC>1</ProtectYourPC>
      </OOBE>

      <UserAccounts>
        <AdministratorPassword>
          <Value>{admin_pass}</Value>
          <PlainText>true</PlainText>
        </AdministratorPassword>
      </UserAccounts>

      <AutoLogon>
        <Password>
          <Value>{admin_pass}</Value>
          <PlainText>true</PlainText>
        </Password>
        <Enabled>true</Enabled>
        <LogonCount>1</LogonCount>
        <Username>Administrator</Username>
      </AutoLogon>

      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>Locate RASK_PROV volume and run provision.ps1</Description>
          <CommandLine>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "for ($i = 0; $i -lt 15; $i++) {{ $d = [System.IO.DriveInfo]::GetDrives() | Where-Object {{ $_.IsReady -and $_.VolumeLabel -eq 'RASK_PROV' }} | Select-Object -First 1; if ($d) {{ &amp; ($d.Name + 'provision.ps1'); exit $LASTEXITCODE }}; Start-Sleep -Seconds 1 }}; try {{ $p = New-Object System.IO.Ports.SerialPort 'COM1',115200,'None',8,'One'; $p.Encoding = [Text.Encoding]::UTF8; $p.Open(); $p.Write([Environment]::NewLine + 'RASK-WIN-BASE-FAILED: RASK_PROV volume not found' + [Environment]::NewLine); $p.BaseStream.Flush(); $p.Close(); $p.Dispose() }} catch {{}}; C:\Windows\System32\shutdown.exe /s /t 0 /f"</CommandLine>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"#
    )
}

/// Generates offline `provision.ps1` (strictly Windows PowerShell 5.1 compatible) packed onto
/// `RASK_PROV` alongside VirtIO drivers, Git, GitHub Actions runner, and `rask-init-windows.exe`.
fn render_provision_ps1(base_name: &str, git_sha256: &str, runner_sha256: &str, init_win_sha256: &str) -> String {
    let header = format!(
        "# Generated by rask-host base build for {base_name}. Runs once offline at FirstLogon inside QEMU.\n\
         Set-StrictMode -Version Latest\n\
         $ErrorActionPreference = 'Stop'\n\
         \n\
         $BaseName           = '{base_name}'\n\
         $VirtioWinVersion   = '{VIRTIO_VERSION}'\n\
         $GitVersion         = '{GIT_VERSION}'\n\
         $RunnerVersion      = '{RUNNER_VERSION}'\n\
         $GitSha256          = '{git_sha256}'\n\
         $RunnerSha256       = '{runner_sha256}'\n\
         $InitWinSha256      = '{init_win_sha256}'\n"
    );

    const BODY: &str = r#"
$RaskDir     = 'C:\rask'
$TempDir     = 'C:\Windows\Temp\rask-install'
$LocalLog    = 'C:\rask\build-base.log'
$TarExe      = 'C:\Windows\System32\tar.exe'
$CmdExe      = 'C:\Windows\System32\cmd.exe'
$ScExe       = 'C:\Windows\System32\sc.exe'
$DiskpartExe = 'C:\Windows\System32\diskpart.exe'
$PowercfgExe = 'C:\Windows\System32\powercfg.exe'
$PnputilExe  = 'C:\Windows\System32\pnputil.exe'
$ShutdownExe = 'C:\Windows\System32\shutdown.exe'

$script:Com1Port = $null

function Open-Com1 {
    for ($i = 1; $i -le 10; $i++) {
        try {
            $port = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
            $port.Encoding = [System.Text.Encoding]::UTF8
            $port.Open()
            $script:Com1Port = $port
            return
        } catch {
            Start-Sleep -Milliseconds 200
        }
    }
    $script:Com1Port = $null
}

function Write-RawCom1 {
    param([string]$Text)
    if ($null -ne $script:Com1Port -and $script:Com1Port.IsOpen) {
        try {
            $script:Com1Port.Write($Text)
            $script:Com1Port.BaseStream.Flush()
        } catch {
        }
    }
}

function Close-Com1 {
    if ($null -ne $script:Com1Port) {
        try {
            if ($script:Com1Port.IsOpen) {
                $script:Com1Port.BaseStream.Flush()
                $script:Com1Port.Close()
            }
            $script:Com1Port.Dispose()
        } catch {
        }
        $script:Com1Port = $null
    }
}

function Write-Log {
    param([string]$Message)
    $ts = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $line = "[$ts] $Message"
    Write-RawCom1 ($line + "`r`n")
    try {
        if (Test-Path -LiteralPath $RaskDir) {
            [System.IO.File]::AppendAllText($LocalLog, $line + "`r`n", [System.Text.Encoding]::UTF8)
        }
    } catch {
    }
}

function Assert-FileSha256 {
    param(
        [string]$Path,
        [string]$ExpectedSha256
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Expected file missing at $Path"
    }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $expected = $ExpectedSha256.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for ${Path}: expected $expected, got $actual"
    }
}

New-Item -ItemType Directory -Path $RaskDir -Force | Out-Null
Open-Com1

$succeeded = $false
try {
    Write-Log "Starting offline Rask Windows bare base provisioning for $BaseName"

    # --- 1. Stage all 5 VirtIO 2k25 drivers into the OS DriverStore ---
    New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
    $driversGlob = Join-Path $PSScriptRoot 'drivers\*.inf'
    Write-Log "Staging VirtIO drivers from $driversGlob"
    & $PnputilExe /add-driver $driversGlob /subdirs /install | Out-Null
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 259 -and $LASTEXITCODE -ne 3010) {
        throw "pnputil.exe failed ($LASTEXITCODE) staging VirtIO drivers from $driversGlob"
    }
    Write-Log "VirtIO drivers staged (pnputil exit $LASTEXITCODE)"

    # --- 2. Windows headless settings ---
    Write-Log "Applying Windows headless settings"
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -Type DWord -Value 1

    $diskpartScript = Join-Path $TempDir 'san-policy.txt'
    [System.IO.File]::WriteAllText($diskpartScript, "san policy=onlineall`r`nexit`r`n", [System.Text.Encoding]::ASCII)
    & $DiskpartExe /s $diskpartScript | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "diskpart.exe failed ($LASTEXITCODE) setting SAN POLICY=OnlineAll"
    }

    $smTask = Get-ScheduledTask -TaskName 'ServerManager' -TaskPath '\Microsoft\Windows\Server Manager\' -ErrorAction SilentlyContinue
    if ($null -ne $smTask) {
        $smTask | Disable-ScheduledTask | Out-Null
    }

    & $PowercfgExe /h off
    if ($LASTEXITCODE -ne 0) {
        throw "powercfg.exe /h off failed ($LASTEXITCODE)"
    }

    foreach ($svcName in @('wuauserv', 'UsoSvc', 'WSearch')) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($null -ne $svc) {
            try {
                Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
                Set-Service -Name $svcName -StartupType Disabled -ErrorAction Stop
                Write-Log "Disabled service $svcName"
            } catch {
                Write-Log "WARN: could not disable service ${svcName}: $($_.Exception.Message)"
            }
        }
    }

    if (Get-Command Add-MpPreference -ErrorAction SilentlyContinue) {
        try {
            Add-MpPreference -ExclusionPath @('C:\work', 'C:\actions-runner', 'C:\rask', 'C:\Windows\Temp') -ErrorAction Stop
            Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
            Write-Log "Configured Windows Defender exclusions and disabled realtime monitoring"
        } catch {
            Write-Log "WARN: Windows Defender configuration skipped: $($_.Exception.Message)"
        }
    }

    # --- 3. Verify and install Git from offline RASK_PROV media ---
    $gitSrc = Join-Path $PSScriptRoot 'git-installer.exe'
    $gitExe = Join-Path $TempDir 'git-installer.exe'
    Copy-Item -LiteralPath $gitSrc -Destination $gitExe -Force
    Assert-FileSha256 -Path $gitExe -ExpectedSha256 $GitSha256
    Write-Log "Installing Git $GitVersion"
    $p = Start-Process -FilePath $gitExe -ArgumentList @('/VERYSILENT', '/NORESTART', '/NOCANCEL', '/SP-', '/COMPONENTS=gitlfs,assoc,assoc_sh') -Wait -PassThru
    if ($p.ExitCode -ne 0) {
        throw "Git installer exited with code $($p.ExitCode)"
    }
    Remove-Item -LiteralPath $gitExe -Force -ErrorAction SilentlyContinue

    $gitBin = 'C:\Program Files\Git\cmd\git.exe'
    if (-not (Test-Path -LiteralPath $gitBin)) {
        throw "Git executable missing after install: $gitBin"
    }
    & $gitBin config --system core.longpaths true
    if ($LASTEXITCODE -ne 0) {
        throw "git config --system core.longpaths true failed ($LASTEXITCODE)"
    }
    & $gitBin lfs install --system
    if ($LASTEXITCODE -ne 0) {
        throw "git lfs install --system failed ($LASTEXITCODE)"
    }
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $gitDir = 'C:\Program Files\Git\cmd'
    $pathParts = @()
    if (-not [string]::IsNullOrEmpty($machinePath)) {
        $pathParts = $machinePath.Split(';')
    }
    $hasGitDir = $false
    foreach ($entry in $pathParts) {
        if ($entry.TrimEnd('\') -ieq $gitDir) {
            $hasGitDir = $true
            break
        }
    }
    if (-not $hasGitDir) {
        $newPath = if ([string]::IsNullOrEmpty($machinePath)) { $gitDir } else { "$machinePath;$gitDir" }
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'Machine')
    }
    $gitVersionOut = ((& $gitBin --version) -join ' ').Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrEmpty($gitVersionOut)) {
        throw "git --version failed ($LASTEXITCODE)"
    }
    Write-Log "Git installed: $gitVersionOut"

    # --- 4. Verify and unpack GitHub Actions Runner + C:\work junction ---
    $runnerSrc = Join-Path $PSScriptRoot 'actions-runner.zip'
    Assert-FileSha256 -Path $runnerSrc -ExpectedSha256 $RunnerSha256
    Write-Log "Unpacking GitHub Actions Runner $RunnerVersion to C:\actions-runner"
    New-Item -ItemType Directory -Path 'C:\actions-runner' -Force | Out-Null
    New-Item -ItemType Directory -Path 'C:\work' -Force | Out-Null
    & $TarExe -xf $runnerSrc -C 'C:\actions-runner'
    if ($LASTEXITCODE -ne 0) {
        throw "tar.exe failed ($LASTEXITCODE) unpacking $runnerSrc"
    }

    $runnerListener = 'C:\actions-runner\bin\Runner.Listener.exe'
    if (-not (Test-Path -LiteralPath $runnerListener)) {
        throw "Runner.Listener.exe missing after unpack: $runnerListener"
    }

    $workJunction = 'C:\actions-runner\_work'
    if (Test-Path -LiteralPath $workJunction) {
        $existingWork = Get-Item -LiteralPath $workJunction -Force
        if ($existingWork.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            [System.IO.Directory]::Delete($workJunction, $false)
        } else {
            Remove-Item -LiteralPath $workJunction -Recurse -Force
        }
    }
    & $CmdExe /c mklink /J C:\actions-runner\_work C:\work | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "mklink /J C:\actions-runner\_work C:\work failed ($LASTEXITCODE)"
    }
    $junctionItem = Get-Item -LiteralPath $workJunction -Force
    if (-not ($junctionItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw "$workJunction was created but is not a directory junction reparse point"
    }
    Write-Log "GitHub Actions Runner unpacked and junction C:\actions-runner\_work -> C:\work verified"

    # --- 5. Copy and verify rask-init-windows.exe ---
    $provInitSrc = Join-Path $PSScriptRoot 'rask-init-windows.exe'
    $initDst = 'C:\rask\rask-init-windows.exe'
    Copy-Item -LiteralPath $provInitSrc -Destination $initDst -Force
    Assert-FileSha256 -Path $initDst -ExpectedSha256 $InitWinSha256
    Write-Log "Installed and verified $initDst"

    # --- 6. Write C:\rask\base-manifest.txt and echo to COM1 ---
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $winBuild = "$($cv.CurrentBuild).$($cv.UBR)"
    $manifestLines = @(
        "base_name=$BaseName",
        "built_utc=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))",
        "windows_product=$($cv.ProductName)",
        "windows_build=$winBuild",
        "virtio_win=$VirtioWinVersion",
        "git=$gitVersionOut",
        "actions_runner=$RunnerVersion",
        "rask_init_win_sha256=$InitWinSha256"
    )
    $manifestPath = 'C:\rask\base-manifest.txt'
    [System.IO.File]::WriteAllLines($manifestPath, $manifestLines, (New-Object System.Text.UTF8Encoding($false)))
    Write-Log "Base manifest written to ${manifestPath}:"
    foreach ($mLine in $manifestLines) {
        Write-Log "  $mLine"
    }

    # --- 7. Clean temp files, Winlogon AutoLogon credentials, Panther unattend files, TRIM ---
    Write-Log "Cleaning temporary files and provisioning credentials"
    Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue

    $winlogonKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty -Path $winlogonKey -Name 'AutoAdminLogon' -Type String -Value '0'
    Remove-ItemProperty -Path $winlogonKey -Name 'DefaultPassword' -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $winlogonKey -Name 'DefaultUserName' -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $winlogonKey -Name 'AutoLogonCount' -ErrorAction SilentlyContinue

    $winlogonAfter = Get-ItemProperty -Path $winlogonKey
    if ($null -ne $winlogonAfter.PSObject.Properties['DefaultPassword']) {
        throw "DefaultPassword still present in $winlogonKey after cleanup"
    }
    if ($winlogonAfter.AutoAdminLogon -ne '0') {
        throw "AutoAdminLogon is '$($winlogonAfter.AutoAdminLogon)' instead of '0' in $winlogonKey"
    }

    foreach ($unattendRoot in @(
        'C:\Windows\Panther',
        'C:\Windows\System32\Sysprep',
        'C:\Windows\System32\Sysprep\Panther'
    )) {
        if (Test-Path -LiteralPath $unattendRoot) {
            $unattendFiles = @(Get-ChildItem -LiteralPath $unattendRoot -Filter '*unattend*.xml' -File -Recurse -Force)
            foreach ($unattendFile in $unattendFiles) {
                Remove-Item -LiteralPath $unattendFile.FullName -Force
            }
            $remainingUnattend = @(Get-ChildItem -LiteralPath $unattendRoot -Filter '*unattend*.xml' -File -Recurse -Force)
            if ($remainingUnattend.Count -gt 0) {
                $remainingList = ($remainingUnattend | ForEach-Object { $_.FullName }) -join ', '
                throw "Cached unattend XML files remain under ${unattendRoot} after cleanup: $remainingList"
            }
        }
    }

    try {
        Write-Log "Running Optimize-Volume -DriveLetter C -ReTrim"
        Optimize-Volume -DriveLetter C -ReTrim -ErrorAction Stop
        Write-Log "ReTrim completed"
    } catch {
        Write-Log "WARN: Optimize-Volume -ReTrim skipped: $($_.Exception.Message)"
    }

    # --- 8. Register RaskInit service LAST so it starts only on subsequent job boots ---
    Write-Log "Registering RaskInit Windows service"
    & $ScExe create RaskInit binPath= 'C:\rask\rask-init-windows.exe' start= auto DisplayName= 'Rask Guest Init' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe create RaskInit failed ($LASTEXITCODE)"
    }
    & $ScExe qc RaskInit | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe qc RaskInit verification failed ($LASTEXITCODE)"
    }
    Write-Log "RaskInit service registered and verified"

    $succeeded = $true
} catch {
    $lineNo = $_.InvocationInfo.ScriptLineNumber
    Write-Log "RASK-WIN-BASE-FAILED: line ${lineNo}: $($_.Exception.Message)"
}

if ($succeeded) {
    Write-RawCom1 "`r`nRASK-WIN-BASE-READY`r`n"
    try {
        [System.IO.File]::AppendAllText($LocalLog, "`r`nRASK-WIN-BASE-READY`r`n", [System.Text.Encoding]::UTF8)
    } catch {
    }
}
Close-Com1
Start-Sleep -Seconds 2
& $ShutdownExe /s /t 0 /f
"#;

    let mut out = String::with_capacity(header.len().saturating_add(BODY.len()));
    out.push_str(&header);
    out.push_str(BODY);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> Result<crate::util::test_support::TestDir, String> {
        crate::util::test_support::TestDir::new(&format!("base-build-{name}"))
    }

    // Deriving Linux base names parses ID + VERSION_ID from /etc/os-release and falls back safely.
    #[test]
    fn derive_linux_base_name_parses_os_release_and_falls_back() {
        let ubuntu_2404 = "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n";
        assert_eq!(derive_linux_base_name_from_text(ubuntu_2404, "20261130T215000Z"), "ubuntu-24.04-20261130T215000Z");
        let ubuntu_2604 = "ID='ubuntu'\nVERSION_ID=26.04\n";
        assert_eq!(derive_linux_base_name_from_text(ubuntu_2604, "20261130T215000Z"), "ubuntu-26.04-20261130T215000Z");
        let missing = "NAME=\"Custom\"\n";
        assert_eq!(derive_linux_base_name_from_text(missing, "20261130T215000Z"), "linux-20261130T215000Z");
        let unsafe_chars = "ID=../evil\nVERSION_ID=24.04\n";
        assert_eq!(derive_linux_base_name_from_text(unsafe_chars, "20261130T215000Z"), "linux-20261130T215000Z");
    }

    // Streaming SHA-256 matches known test vectors and rejects corrupted cache files.
    #[test]
    fn sha256_and_resolve_artifact_verify_exact_hashes() -> Result<(), String> {
        let root = temp_root("sha256")?;
        let cache = root.join("cache");
        fs::create_dir_all(&cache).map_err(|e| e.to_string())?;

        // Verified SHA-256 of "hello rask\n" (`printf 'hello rask\n' | sha256sum`).
        const SAMPLE_SHA: &str = "ac7f8e26719c94cd58126f7a9f319def8b6781a1395746531044c6c8b8927da8";
        let sample = cache.join("sample.bin");
        fs::write(&sample, b"hello rask\n").map_err(|e| e.to_string())?;
        assert_eq!(sha256_file(&sample).map_err(|e| e.to_string())?, SAMPLE_SHA);

        let art = PinnedArtifact {
            label: "sample helper",
            file_name: "sample.bin",
            url: "https://example.invalid/sample.bin",
            sha256: SAMPLE_SHA,
        };
        let (found_path, found_hash) = resolve_artifact(&cache, &art, None, "--runner").map_err(|e| e.to_string())?;
        assert_eq!(found_path, sample);
        assert_eq!(found_hash, SAMPLE_SHA);

        // Corrupt the cached file -> must fail with ChecksumMismatch naming the file.
        fs::write(&sample, b"corrupted\n").map_err(|e| e.to_string())?;
        let err = resolve_artifact(&cache, &art, None, "--runner").err().ok_or_else(|| String::from("expected checksum mismatch"))?;
        let msg = err.to_string();
        assert!(msg.contains("failed SHA-256 verification"), "{msg}");
        assert!(msg.contains("sample.bin"), "{msg}");

        // Local override computes actual SHA-256 of user-supplied file.
        let local_override = root.join("custom-helper.bin");
        fs::write(&local_override, b"custom bytes").map_err(|e| e.to_string())?;
        let (override_path, override_hash) = resolve_artifact(&cache, &art, Some(&local_override), "--runner").map_err(|e| e.to_string())?;
        assert_eq!(override_path, fs::canonicalize(&local_override).map_err(|e| e.to_string())?);
        assert_eq!(override_hash.len(), 64);
        Ok(())
    }

    // `activate` atomically writes `bases/<os>/current` and rejects missing or malformed base names.
    #[test]
    fn activate_updates_current_atomically_and_rejects_missing_bases() -> Result<(), String> {
        let root = temp_root("activate")?;
        let linux_bases = root.join("bases/linux");
        let win_bases = root.join("bases/windows");
        fs::create_dir_all(&linux_bases).map_err(|e| e.to_string())?;
        fs::create_dir_all(&win_bases).map_err(|e| e.to_string())?;
        fs::write(linux_bases.join("ubuntu-24.04-20261130T215000Z.ext4"), b"").map_err(|e| e.to_string())?;
        fs::write(win_bases.join("win2025-20261130T215000Z.raw"), b"").map_err(|e| e.to_string())?;

        let disk = activate(&root, GuestOs::Linux, "ubuntu-24.04-20261130T215000Z").map_err(|e| e.to_string())?;
        assert_eq!(disk, linux_bases.join("ubuntu-24.04-20261130T215000Z.ext4"));
        assert_eq!(fs::read_to_string(linux_bases.join("current")).map_err(|e| e.to_string())?, "ubuntu-24.04-20261130T215000Z\n");

        let win_disk = activate(&root, GuestOs::Windows, "win2025-20261130T215000Z").map_err(|e| e.to_string())?;
        assert_eq!(win_disk, win_bases.join("win2025-20261130T215000Z.raw"));
        assert_eq!(fs::read_to_string(win_bases.join("current")).map_err(|e| e.to_string())?, "win2025-20261130T215000Z\n");

        let missing_err = activate(&root, GuestOs::Linux, "nonexistent").err().ok_or_else(|| String::from("expected BaseNotFound"))?;
        assert!(missing_err.to_string().contains("was not found"), "{missing_err}");

        let bad_err = activate(&root, GuestOs::Linux, "../evil").err().ok_or_else(|| String::from("expected BadBaseName"))?;
        assert!(bad_err.to_string().contains("invalid base name"), "{bad_err}");
        Ok(())
    }

    // Ephemeral Windows Administrator passwords meet Windows Server complexity and XML safety.
    #[test]
    fn generate_ephemeral_password_meets_complexity_and_randomness() -> Result<(), String> {
        let p1 = generate_ephemeral_password().map_err(|e| e.to_string())?;
        let p2 = generate_ephemeral_password().map_err(|e| e.to_string())?;
        assert_eq!(p1.len(), 20);
        assert_eq!(p2.len(), 20);
        assert_ne!(p1, p2);
        for p in [&p1, &p2] {
            assert!(p.bytes().all(|b| b.is_ascii_alphanumeric()), "{p}");
            assert!(p.bytes().filter(u8::is_ascii_uppercase).count() >= 2, "{p}");
            assert!(p.bytes().filter(u8::is_ascii_lowercase).count() >= 2, "{p}");
            assert!(p.bytes().filter(u8::is_ascii_digit).count() >= 2, "{p}");
        }
        Ok(())
    }

    // Generated `autounattend.xml` contains all 20 VirtIO driver paths, GPT layout, and injected password.
    #[test]
    fn render_autounattend_xml_contains_required_elements() {
        let xml = render_autounattend_xml("TestPass1234567890AB");
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>"));
        assert!(xml.contains("<Value>TestPass1234567890AB</Value>"));
        assert!(xml.contains("BypassTPMCheck"));
        assert!(xml.contains("BypassSecureBootCheck"));
        assert!(xml.contains("<Type>EFI</Type>"));
        assert!(xml.contains("<Type>MSR</Type>"));
        assert!(xml.contains("<Letter>C</Letter>"));
        assert!(xml.contains("<Key>/IMAGE/INDEX</Key>"));
        assert!(xml.contains("<Value>2</Value>"));
        assert!(xml.contains("RASK_PROV"));
        assert!(xml.contains("RASK-WIN-BASE-FAILED"));
        for drv in VIRTIO_DRIVERS {
            for letter in ['C', 'D', 'E', 'F'] {
                assert!(xml.contains(&format!("<Path>{letter}:\\drivers\\{drv}</Path>")), "missing {letter}:\\drivers\\{drv}");
            }
        }
    }

    // Generated offline `provision.ps1` has zero HTTP/Unity/VS/D:\ references and wires C:\work cleanly.
    #[test]
    fn render_provision_ps1_is_pure_offline_bare_base() {
        let ps1 = render_provision_ps1(
            "win2025-20261130T215000Z",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        );
        for required in [
            "Set-StrictMode -Version Latest",
            "$BaseName           = 'win2025-20261130T215000Z'",
            "pnputil.exe",
            "LongPathsEnabled",
            "san policy=onlineall",
            "git-installer.exe",
            "actions-runner.zip",
            "rask-init-windows.exe",
            "mklink /J C:\\actions-runner\\_work C:\\work",
            "C:\\rask\\base-manifest.txt",
            "DefaultPassword",
            "AutoAdminLogon",
            "C:\\Windows\\Panther",
            "Optimize-Volume -DriveLetter C -ReTrim",
            "sc.exe",
            "create RaskInit",
            "RASK-WIN-BASE-READY",
            "RASK-WIN-BASE-FAILED",
        ] {
            assert!(ps1.contains(required), "missing required text: {required}");
        }
        for forbidden in ["10.0.2.2", "curl.exe", "HostHttpBaseUrl", "UnitySetup", "C:\\Unity", "vs_buildtools", "BuildTools", "D:\\a", "D:\\"] {
            assert!(!ps1.contains(forbidden), "forbidden legacy text present: {forbidden}");
        }
    }

    // Console marker check handles CRLF/LF, rejects failures, and ignores partial matches.
    #[test]
    fn check_win_base_console_enforces_exact_markers() {
        assert_eq!(check_win_base_console(b"log\r\nRASK-WIN-BASE-READY\r\n"), (true, false));
        assert_eq!(check_win_base_console(b"log\nRASK-WIN-BASE-READY\n"), (true, false));
        assert_eq!(check_win_base_console(b"NOT-RASK-WIN-BASE-READY\n"), (false, false));
        assert_eq!(check_win_base_console(b"RASK-WIN-BASE-FAILED: boom\r\nRASK-WIN-BASE-READY\r\n"), (true, true));
    }

    // UID 1000 check distinguishes free, removable `ubuntu`, and unexpected conflicts.
    #[test]
    fn check_uid_1000_owner_detects_ubuntu_and_conflicts() {
        assert_eq!(
            check_uid_1000_owner("root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n"),
            Uid1000Owner::Free
        );
        assert_eq!(check_uid_1000_owner("ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"), Uid1000Owner::Ubuntu);
        assert_eq!(
            check_uid_1000_owner("alice:x:1000:1000::/home/alice:/bin/bash\n"),
            Uid1000Owner::Other(String::from("alice:x:1000:1000::/home/alice:/bin/bash"))
        );
    }

    // QEMU path guard accepts normal paths and rejects characters that break comma-separated QEMU options.
    #[test]
    fn check_qemu_safe_path_rejects_special_chars() {
        assert!(check_qemu_safe_path(Path::new("/var/lib/rask/bases/windows/win2025.raw")).is_ok());
        for bad in ["/tmp/a,b/win.iso", "/tmp/a\"b/win.iso", "/tmp/a'b/win.iso", "/tmp/a\\b/win.iso", "/tmp/a\nb/win.iso"] {
            assert!(check_qemu_safe_path(Path::new(bad)).is_err(), "{bad:?}");
        }
    }

    // `select_libicu_package` picks the highest numeric `libicu<N>` package and ignores `-dev`/java packages.
    #[test]
    fn select_libicu_package_picks_highest_runtime_version() {
        let ubuntu_2404 = "libicu4j-java\nlibicu-dev\nlibicu74\n";
        assert_eq!(select_libicu_package(ubuntu_2404).as_deref(), Some("libicu74"));

        let multi = "libicu74\nlibicu78\nlibicu-dev\nlibicu4j-4.4-java\n";
        assert_eq!(select_libicu_package(multi).as_deref(), Some("libicu78"));

        let none = "libicu-dev\nlibicu4j-java\n";
        assert_eq!(select_libicu_package(none), None);
    }

    // `derive_linux_base_name` prefers regular `usr/lib/os-release` and never follows external symlinks.
    #[test]
    fn derive_linux_base_name_refuses_symlinks_and_reads_usr_lib() -> Result<(), String> {
        let root = temp_root("os-release-symlink")?;
        let etc_dir = root.join("etc");
        fs::create_dir_all(&etc_dir).map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink("/etc/os-release", etc_dir.join("os-release")).map_err(|e| e.to_string())?;
        // Symlink alone must fall back to generic `linux-<ts>` instead of reading host `/etc/os-release`.
        assert_eq!(derive_linux_base_name(&root, "20261130T215000Z"), "linux-20261130T215000Z");

        let usr_lib = root.join("usr/lib");
        fs::create_dir_all(&usr_lib).map_err(|e| e.to_string())?;
        fs::write(usr_lib.join("os-release"), "ID=ubuntu\nVERSION_ID=\"24.04\"\n").map_err(|e| e.to_string())?;
        assert_eq!(derive_linux_base_name(&root, "20261130T215000Z"), "ubuntu-24.04-20261130T215000Z");
        Ok(())
    }

    // `publish_file_noreplace` succeeds on a new target and refuses to overwrite an existing base.
    #[test]
    fn publish_file_noreplace_refuses_overwrite_and_unique_tags_differ() -> Result<(), String> {
        let root = temp_root("publish-noreplace")?;
        let src1 = root.join("first.partial");
        let src2 = root.join("second.partial");
        let dst = root.join("published.ext4");
        fs::write(&src1, b"first").map_err(|e| e.to_string())?;
        fs::write(&src2, b"second").map_err(|e| e.to_string())?;

        publish_file_noreplace(&src1, &dst, "publish test").map_err(|e| e.to_string())?;
        assert_eq!(fs::read(&dst).map_err(|e| e.to_string())?, b"first");

        let err = publish_file_noreplace(&src2, &dst, "publish test").err().ok_or("expected overwrite to fail")?;
        assert!(matches!(err, BaseBuildError::Io { .. }), "expected Io error on existing dst, got {err}");
        assert_eq!(fs::read(&dst).map_err(|e| e.to_string())?, b"first");

        let t1 = unique_base_tag().map_err(|e| e.to_string())?;
        let t2 = unique_base_tag().map_err(|e| e.to_string())?;
        assert_ne!(t1, t2, "random hex suffixes must prevent same-second collisions");
        validate_base_name(&format!("win2025-{t1}")).map_err(|e| e.to_string())?;
        Ok(())
    }
}
