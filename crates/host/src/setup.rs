//! The checks before a run boots anything: the data folder, the OS-specific
//! hypervisor and tools (`firecracker`/`jailer`/`vmlinux` for Linux, `qemu-system-x86_64`/OVMF/
//! `mkfs.vfat`/`mcopy` for Windows), the job script, optional `--files`/`--machine-id`, and the
//! starting disk (`bases/<os>/current` or `images/<os>/<NAME>/<latest>`). Every failure names the
//! path and the command that fixes it.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use rustix::process::geteuid;
use thiserror::Error;

use crate::args::{RunArgs, StartFrom};
use crate::image_name::ImageName;
use crate::images::{self, ImagesError, Version};
use crate::os::GuestOs;
use crate::qemu::{OVMF_CODE_PATH, OVMF_VARS_PATH};
use crate::storage::{LocalBtrfs, StorageError, StorageProvider};

/// The unprivileged user VMs drop to in jailed `rask-host run`.
const DEFAULT_VM_USER: &str = "rask-vm";

/// Where the host lists local users and their numeric ids.
const PASSWD_PATH: &str = "/etc/passwd";

/// The jailer program and the unprivileged user it drops each Linux VM to.
#[derive(Debug)]
pub struct JailerSetup {
    pub program: PathBuf,
    pub uid: u32,
    pub gid: u32,
}

/// Unprivileged UID/GID that QEMU drops to in jailed `rask-host run --os windows`.
#[derive(Debug, Clone, Copy)]
pub struct VmCredentials {
    pub uid: u32,
    pub gid: u32,
}

/// Host files required for Linux Firecracker VMs in `rask-host github`.
#[derive(Debug, Clone)]
pub struct LinuxHostTools {
    pub firecracker: PathBuf,
    /// Path to Firecracker's jailer binary (UID/GID are allocated per build).
    pub jailer_program: PathBuf,
    pub kernel: PathBuf,
}

/// Host tools and OVMF firmware required for Windows QEMU/KVM VMs.
#[derive(Debug, Clone)]
pub struct WindowsTools {
    pub qemu_bin: PathBuf,
    pub ovmf_code: PathBuf,
    pub ovmf_vars: PathBuf,
    pub mkfs_vfat: PathBuf,
    pub mcopy: PathBuf,
}

/// Hypervisor and privilege-drop setup verified for one manual `rask-host run`.
#[derive(Debug)]
pub enum RunRuntime {
    Linux {
        firecracker: PathBuf,
        /// `Some` when running under Firecracker's jailer (default); `None` with `--no-jailer`.
        jailer: Option<JailerSetup>,
        kernel: PathBuf,
    },
    Windows {
        tools: WindowsTools,
        /// `Some` when dropping to `rask-vm` (default); `None` with `--no-jailer`.
        credentials: Option<VmCredentials>,
    },
}

/// The base a run boots: the one `current` names.
#[derive(Debug)]
pub struct Base {
    pub name: String,
    pub disk: PathBuf,
}

/// The image a run starts from: its newest version.
#[derive(Debug)]
pub struct ImageStart {
    pub name: ImageName,
    pub version: Version,
}

/// Disk 1 source for a manual `rask-host run`.
#[derive(Debug)]
pub enum StartDisk {
    Base(Base),
    Image(ImageStart),
}

/// Shared host setup for `rask-host github`.
#[derive(Debug)]
pub struct HostSetup {
    pub data_dir: PathBuf,
    /// Verified when `bases/linux/current` is present at startup.
    pub linux: Option<LinuxHostTools>,
    /// Verified when `bases/windows/current` is present at startup.
    pub windows: Option<WindowsTools>,
}

impl HostSetup {
    /// Returns `true` if this host verified the runtime tools for `os` at startup.
    pub fn supports_os(&self, os: GuestOs) -> bool {
        match os {
            GuestOs::Linux => self.linux.is_some(),
            GuestOs::Windows => self.windows.is_some(),
        }
    }
}

/// Everything the checks found for `rask-host run`, as absolute paths.
#[derive(Debug)]
pub struct Setup {
    pub os: GuestOs,
    pub data_dir: PathBuf,
    pub runtime: RunRuntime,
    pub script: PathBuf,
    /// Optional local directory whose files are copied into `/mnt/job/files` or `E:\files`.
    pub files: Option<PathBuf>,
    /// Optional local file overriding the fresh random per-run machine id.
    pub machine_id: Option<PathBuf>,
    pub start_disk: StartDisk,
}

/// A check that failed. Each variant says what is wrong, where, and how to fix it.
#[derive(Debug, Error)]
pub enum SetupError {
    #[error("ERROR: the data folder {} does not exist or is not a folder. To fix: pass --data-dir <the folder that holds the bases>, for example --data-dir build; without it the folder is /var/lib/rask.", .0.display())]
    DataDirMissing(PathBuf),
    #[error("ERROR: VM isolation requires root to set up isolation and drop privileges. To fix: run rask-host as root, or pass --no-jailer for rootless local tests.")]
    JailerNeedsRoot,
    #[error("ERROR: the unprivileged VM user '{user}' was not found with a non-zero uid and gid in {}. To fix: create it in a root shell with `useradd --system --no-create-home --shell /usr/sbin/nologin {user}` and run `vm/net-up.sh {user}`.", passwd.display())]
    VmUserMissing { user: &'static str, passwd: PathBuf },
    #[error("ERROR: the {what} {} is not an executable file. To fix: ln -s <path to the {what}> {}", path.display(), path.display())]
    NotExecutable { what: &'static str, path: PathBuf },
    #[error("ERROR: the {what} {} is not a file. To fix: {fix}", path.display())]
    NotAFile { what: &'static str, path: PathBuf, fix: &'static str },
    #[error("ERROR: the {what} {} does not exist or is not a directory. To fix: {fix}", path.display())]
    NotADir { what: &'static str, path: PathBuf, fix: &'static str },
    #[error("ERROR: required Windows host tool '{tool}' was not found on PATH. To fix: install '{package}' (for example: sudo apt-get install -y {package}) or add /usr/sbin to PATH.")]
    MissingHostTool { tool: &'static str, package: &'static str },
    /// A start-from image with no saved version.
    #[error("ERROR: the {os} image '{name}' has no saved version in {}. To fix: make it first with a run that starts from the base and saves it: --os {os} --start-from base --save-as {name}; or check existing images with `rask-host images list`.", folder.display())]
    ImageMissing { os: GuestOs, name: String, folder: PathBuf },
    #[error(transparent)]
    Images(#[from] ImagesError),
    #[error("ERROR: the network device {device} does not exist ({} not found). The VM needs it for outbound network access. To fix: run `vm/net-up.sh <user that runs rask-host>` in a root shell from the repo root.", path.display())]
    NoNetwork { device: &'static str, path: PathBuf },
    #[error("{}", format_current_missing(*os, path))]
    CurrentMissing { os: GuestOs, path: PathBuf },
    #[error("{}", format_current_names_no_base(*os, current, name, disk))]
    CurrentNamesNoBase { os: GuestOs, current: PathBuf, name: String, disk: PathBuf },
    #[error("ERROR: neither {} nor {} exists: no base is configured. To fix: build a bare OS base with `rask-host base build --os linux` or `rask-host base build --os windows`.", linux_current.display(), windows_current.display())]
    NoBaseConfigured { linux_current: PathBuf, windows_current: PathBuf },
    #[error("ERROR: cannot {action} {}: {error}. To fix: check that the path exists and that this user may read it.", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        error: io::Error,
    },
}

fn format_current_missing(os: GuestOs, path: &Path) -> String {
    format!(
        "ERROR: {} not found: no {os} base is configured. To fix: build a {os} bare base with `rask-host base build --os {os}`.",
        path.display()
    )
}

fn format_current_names_no_base(os: GuestOs, current: &Path, name: &str, disk: &Path) -> String {
    format!(
        "ERROR: {} names the {os} base '{name}', but {} is not a file. To fix: rebuild with `rask-host base build --os {os}` or update {} to name an existing {os} base.",
        current.display(),
        disk.display(),
        current.display()
    )
}

/// The network device attached in manual `rask-host run` mode.
const TAP_DEVICE: &str = "tap0";

/// Host environment inputs for `check_with` (overridable in unit tests).
struct CheckEnv<'a> {
    passwd_path: &'a Path,
    is_root: bool,
    path_env: Option<&'a OsStr>,
    ovmf_code: &'a Path,
    ovmf_vars: &'a Path,
}

/// Runs every check for manual `rask-host run`. `net_dir` is an argument so tests can pass a
/// temporary directory.
pub fn check(args: &RunArgs, net_dir: &Path) -> Result<Setup, SetupError> {
    let path_env = env::var_os("PATH");
    let env = CheckEnv {
        passwd_path: Path::new(PASSWD_PATH),
        is_root: geteuid().is_root(),
        path_env: path_env.as_deref(),
        ovmf_code: Path::new(OVMF_CODE_PATH),
        ovmf_vars: Path::new(OVMF_VARS_PATH),
    };
    check_with(args, net_dir, &env)
}

fn check_with(args: &RunArgs, net_dir: &Path, env: &CheckEnv<'_>) -> Result<Setup, SetupError> {
    let data_dir = absolute(&args.data_dir)?;
    if !fs::metadata(&data_dir).is_ok_and(|m| m.is_dir()) {
        return Err(SetupError::DataDirMissing(data_dir));
    }

    let runtime = match args.os {
        GuestOs::Linux => {
            let firecracker = check_executable_file(data_dir.join("firecracker"), "firecracker program")?;
            let jailer = if args.use_jailer {
                if !env.is_root {
                    return Err(SetupError::JailerNeedsRoot);
                }
                let program = check_executable_file(data_dir.join("jailer"), "jailer program")?;
                let (uid, gid) = lookup_user(env.passwd_path, DEFAULT_VM_USER)?;
                Some(JailerSetup { program, uid, gid })
            } else {
                None
            };
            let kernel = check_linux_kernel(&data_dir)?;
            RunRuntime::Linux { firecracker, jailer, kernel }
        }
        GuestOs::Windows => {
            let credentials = if args.use_jailer {
                if !env.is_root {
                    return Err(SetupError::JailerNeedsRoot);
                }
                let (uid, gid) = lookup_user(env.passwd_path, DEFAULT_VM_USER)?;
                Some(VmCredentials { uid, gid })
            } else {
                None
            };
            let tools = check_windows_tools_with(env.path_env, env.ovmf_code, env.ovmf_vars)?;
            RunRuntime::Windows { tools, credentials }
        }
    };

    let script = absolute(&args.script)?;
    if !is_file(&script) {
        return Err(SetupError::NotAFile {
            what: "job script",
            fix: "pass --script with the path of the script the VM should run.",
            path: script,
        });
    }

    let files = match &args.files {
        Some(dir) => {
            let abs = absolute(dir)?;
            if !fs::metadata(&abs).is_ok_and(|m| m.is_dir()) {
                return Err(SetupError::NotADir {
                    what: "--files directory",
                    path: abs,
                    fix: "pass --files with an existing directory whose contents should be copied onto the job disk.",
                });
            }
            Some(abs)
        }
        None => None,
    };

    let machine_id = match &args.machine_id {
        Some(file) => {
            let abs = absolute(file)?;
            if !is_file(&abs) {
                return Err(SetupError::NotAFile {
                    what: "machine id file",
                    path: abs,
                    fix: "pass --machine-id with an existing regular file containing a 32-hex-digit id or canonical UUID.",
                });
            }
            Some(abs)
        }
        None => None,
    };

    let device = net_dir.join(TAP_DEVICE);
    if !device.exists() {
        return Err(SetupError::NoNetwork { device: TAP_DEVICE, path: device });
    }

    // Disk 1 comes from `bases/<os>/current` (`StartFrom::Base`) or `images/<os>/<NAME>/<latest>`
    // (`StartFrom::Image`).
    let start_disk = match &args.start_from {
        StartFrom::Base => StartDisk::Base(find_base(&data_dir, args.os)?),
        StartFrom::Image(name) => {
            let store = LocalBtrfs::new(data_dir.clone());
            let has_img = match store.has_image(args.os, name) {
                Ok(present) => present,
                Err(StorageError::Images(error)) => return Err(SetupError::Images(error)),
                Err(StorageError::Setup(error)) => return Err(error),
                Err(other @ (StorageError::Run(_) | StorageError::ImageMissing { .. } | StorageError::Io { .. })) => {
                    return Err(SetupError::Io {
                        action: "inspect image",
                        path: images::image_folder(&data_dir, args.os, name),
                        error: io::Error::other(other.to_string()),
                    });
                }
            };
            let version = if has_img {
                match images::latest(&data_dir, args.os, name)? {
                    Some(version) => version,
                    None => {
                        return Err(SetupError::ImageMissing {
                            os: args.os,
                            name: name.as_str().to_owned(),
                            folder: images::image_folder(&data_dir, args.os, name),
                        });
                    }
                }
            } else {
                return Err(SetupError::ImageMissing {
                    os: args.os,
                    name: name.as_str().to_owned(),
                    folder: images::image_folder(&data_dir, args.os, name),
                });
            };
            StartDisk::Image(ImageStart { name: name.clone(), version })
        }
    };

    Ok(Setup {
        os: args.os,
        data_dir,
        runtime,
        script,
        files,
        machine_id,
        start_disk,
    })
}

/// Verifies Windows host tools (`qemu-system-x86_64`, `mkfs.vfat`, `mcopy`) on `PATH`
/// and OVMF UEFI firmware files.
fn check_windows_tools_with(path_env: Option<&OsStr>, ovmf_code: &Path, ovmf_vars: &Path) -> Result<WindowsTools, SetupError> {
    let qemu_bin = find_tool_on_path(path_env, "qemu-system-x86_64", "qemu-system-x86")?;
    let mkfs_vfat = find_tool_on_path(path_env, "mkfs.vfat", "dosfstools")?;
    let mcopy = find_tool_on_path(path_env, "mcopy", "mtools")?;

    if !is_file(ovmf_code) {
        return Err(SetupError::NotAFile {
            what: "OVMF UEFI firmware code",
            path: ovmf_code.to_owned(),
            fix: "install the 'ovmf' package (for example: sudo apt-get install -y ovmf).",
        });
    }
    if !is_file(ovmf_vars) {
        return Err(SetupError::NotAFile {
            what: "OVMF UEFI firmware variables template",
            path: ovmf_vars.to_owned(),
            fix: "install the 'ovmf' package (for example: sudo apt-get install -y ovmf).",
        });
    }

    Ok(WindowsTools {
        qemu_bin: canonical(&qemu_bin)?,
        ovmf_code: canonical(ovmf_code)?,
        ovmf_vars: canonical(ovmf_vars)?,
        mkfs_vfat,
        mcopy,
    })
}

/// Finds an executable file named `tool` in a `PATH`-formatted variable.
pub(crate) fn find_executable_in_path(path_env: Option<&OsStr>, tool: &str) -> Option<PathBuf> {
    let paths = path_env?;
    for dir in env::split_paths(paths) {
        let candidate = dir.join(tool);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn find_tool_on_path(path_env: Option<&OsStr>, tool: &'static str, package: &'static str) -> Result<PathBuf, SetupError> {
    find_executable_in_path(path_env, tool).ok_or(SetupError::MissingHostTool { tool, package })
}

fn check_executable_file(path: PathBuf, what: &'static str) -> Result<PathBuf, SetupError> {
    if !is_executable(&path) {
        return Err(SetupError::NotExecutable { what, path });
    }
    canonical(&path)
}

fn check_linux_kernel(data_dir: &Path) -> Result<PathBuf, SetupError> {
    let kernel = data_dir.join("vmlinux");
    if !is_file(&kernel) {
        return Err(SetupError::NotAFile {
            what: "guest kernel",
            fix: "ln -s <path to the guest kernel vmlinux file> <that path>",
            path: kernel,
        });
    }
    canonical(&kernel)
}

fn check_linux_host_tools(data_dir: &Path) -> Result<LinuxHostTools, SetupError> {
    let firecracker = check_executable_file(data_dir.join("firecracker"), "firecracker program")?;
    let jailer_program = check_executable_file(data_dir.join("jailer"), "jailer program")?;
    let kernel = check_linux_kernel(data_dir)?;
    Ok(LinuxHostTools { firecracker, jailer_program, kernel })
}

/// Finds `user` in `/etc/passwd` (`name:x:uid:gid:...`) and refuses uid 0 or gid 0 so isolation
/// never drops to root.
fn lookup_user(passwd: &Path, user: &'static str) -> Result<(u32, u32), SetupError> {
    let text = fs::read_to_string(passwd).map_err(|error| SetupError::Io {
        action: "read",
        path: passwd.to_owned(),
        error,
    })?;
    for line in text.lines() {
        let mut fields = line.split(':');
        let name = match fields.next() {
            Some(name) => name,
            None => continue,
        };
        if name != user {
            continue;
        }
        let _password = fields.next();
        let uid_text = match fields.next() {
            Some(text) => text,
            None => break,
        };
        let gid_text = match fields.next() {
            Some(text) => text,
            None => break,
        };
        let uid = match uid_text.parse::<u32>() {
            Ok(uid) if uid != 0 => uid,
            Ok(_) | Err(_) => break,
        };
        let gid = match gid_text.parse::<u32>() {
            Ok(gid) if gid != 0 => gid,
            Ok(_) | Err(_) => break,
        };
        return Ok((uid, gid));
    }
    Err(SetupError::VmUserMissing { user, passwd: passwd.to_owned() })
}

fn is_executable(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

/// Checks host prerequisites for `rask-host github`: root, data folder, at least one valid
/// `bases/<os>/current` base, and the matching OS runtime tools (Linux-only hosts without
/// `bases/windows/current` keep working without QEMU/OVMF/mtools).
pub fn check_github(data_dir: &Path) -> Result<HostSetup, SetupError> {
    let is_root = geteuid().is_root();
    let path_env = env::var_os("PATH");
    check_github_with(data_dir, is_root, path_env.as_deref(), Path::new(OVMF_CODE_PATH), Path::new(OVMF_VARS_PATH))
}

fn check_github_with(data_dir: &Path, is_root: bool, path_env: Option<&OsStr>, ovmf_code: &Path, ovmf_vars: &Path) -> Result<HostSetup, SetupError> {
    let data_dir = absolute(data_dir)?;
    if !fs::metadata(&data_dir).is_ok_and(|m| m.is_dir()) {
        return Err(SetupError::DataDirMissing(data_dir));
    }
    if !is_root {
        return Err(SetupError::JailerNeedsRoot);
    }

    // Verify at least one OS base (`bases/linux/current` or `bases/windows/current`) is valid at
    // startup so misconfiguration fails immediately; if either `current` exists and is broken, fail.
    let store = LocalBtrfs::new(data_dir.clone());
    let has_linux = match store.has_base(GuestOs::Linux) {
        Ok(present) => present,
        Err(StorageError::Setup(error)) => return Err(error),
        Err(StorageError::Images(error)) => return Err(SetupError::Images(error)),
        Err(other @ (StorageError::Run(_) | StorageError::ImageMissing { .. } | StorageError::Io { .. })) => {
            return Err(SetupError::Io {
                action: "check linux base",
                path: data_dir.join("bases/linux/current"),
                error: io::Error::other(other.to_string()),
            });
        }
    };
    let has_windows = match store.has_base(GuestOs::Windows) {
        Ok(present) => present,
        Err(StorageError::Setup(error)) => return Err(error),
        Err(StorageError::Images(error)) => return Err(SetupError::Images(error)),
        Err(other @ (StorageError::Run(_) | StorageError::ImageMissing { .. } | StorageError::Io { .. })) => {
            return Err(SetupError::Io {
                action: "check windows base",
                path: data_dir.join("bases/windows/current"),
                error: io::Error::other(other.to_string()),
            });
        }
    };
    if !has_linux && !has_windows {
        return Err(SetupError::NoBaseConfigured {
            linux_current: data_dir.join("bases").join("linux").join("current"),
            windows_current: data_dir.join("bases").join("windows").join("current"),
        });
    }

    let linux = if has_linux { Some(check_linux_host_tools(&data_dir)?) } else { None };

    let windows = if has_windows { Some(check_windows_tools_with(path_env, ovmf_code, ovmf_vars)?) } else { None };

    Ok(HostSetup { data_dir, linux, windows })
}

/// The base that `<data-dir>/bases/<os>/current` names, and its disk file (`<name>.ext4` for Linux,
/// `<name>.raw` for Windows).
pub fn find_base(data_dir: &Path, os: GuestOs) -> Result<Base, SetupError> {
    let bases_dir = data_dir.join("bases").join(os.as_str());
    let current = bases_dir.join("current");
    let text = match fs::read_to_string(&current) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(SetupError::CurrentMissing { os, path: current });
        }
        Err(error) => {
            return Err(SetupError::Io { action: "read", path: current, error });
        }
    };
    let name = text.trim().to_owned();
    // A name from a file is a name, never a path: `Path::file_name` is the name itself only if it has no `/`.
    let is_plain_name = Path::new(&name).file_name().is_some_and(|f| f == name.as_str());
    let disk = bases_dir.join(format!("{name}.{}", os.disk_extension()));
    if !is_plain_name || !is_file(&disk) {
        return Err(SetupError::CurrentNamesNoBase { os, current, name, disk });
    }
    Ok(Base { name, disk })
}

fn is_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file())
}

fn absolute(path: &Path) -> Result<PathBuf, SetupError> {
    std::path::absolute(path).map_err(|error| SetupError::Io {
        action: "make absolute",
        path: path.to_owned(),
        error,
    })
}

fn canonical(path: &Path) -> Result<PathBuf, SetupError> {
    fs::canonicalize(path).map_err(|error| SetupError::Io {
        action: "resolve",
        path: path.to_owned(),
        error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh data folder under the system's temporary folder, with the job script next to it, and a
    /// `RunArgs` that starts from the base. Each test passes its own name, so tests never share a folder.
    fn fixture(test: &str) -> Result<(PathBuf, RunArgs), String> {
        let root = std::env::temp_dir().join(format!("rask-host-test-{}-{test}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        fs::create_dir_all(root.join("data")).map_err(|e| e.to_string())?;
        fs::write(root.join("job.sh"), "exit 0\n").map_err(|e| e.to_string())?;
        let args = RunArgs {
            os: GuestOs::Linux,
            start_from: StartFrom::Base,
            script: root.join("job.sh"),
            save_as: None,
            timeout_minutes: None,
            files: None,
            machine_id: None,
            data_dir: root.join("data"),
            use_jailer: false,
        };
        Ok((root, args))
    }

    /// Adds the Linux host files and a Linux base under `bases/linux/`.
    fn fill(data: &Path, current: &str) -> Result<(), String> {
        let make = |path: &Path, text: &str, mode: u32| -> Result<(), String> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(path, text).map_err(|e| e.to_string())?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
        };
        make(&data.join("firecracker"), "#!/bin/sh\n", 0o755)?;
        make(&data.join("vmlinux"), "kernel", 0o644)?;
        let linux_bases = data.join("bases").join("linux");
        make(&linux_bases.join("current"), current, 0o644)?;
        make(&linux_bases.join("ubuntu-24.04-20261129.ext4"), "disk", 0o644)
    }

    /// Creates fake Windows host tools (`qemu-system-x86_64`, `mkfs.vfat`, `mcopy`) and fake OVMF
    /// firmware files under `root/wintools`.
    fn make_fake_windows_tools(root: &Path) -> Result<(PathBuf, PathBuf, PathBuf), String> {
        let bin_dir = root.join("wintools/bin");
        let ovmf_dir = root.join("wintools/ovmf");
        fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&ovmf_dir).map_err(|e| e.to_string())?;
        for tool in ["qemu-system-x86_64", "mkfs.vfat", "mcopy"] {
            let p = bin_dir.join(tool);
            fs::write(&p, "#!/bin/sh\n").map_err(|e| e.to_string())?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        }
        let code = ovmf_dir.join("OVMF_CODE_4M.fd");
        let vars = ovmf_dir.join("OVMF_VARS_4M.fd");
        fs::write(&code, "code").map_err(|e| e.to_string())?;
        fs::write(&vars, "vars").map_err(|e| e.to_string())?;
        Ok((bin_dir, code, vars))
    }

    /// A network folder with `tap0` in it, next to the data folder.
    fn net_with_tap0(root: &Path) -> Result<PathBuf, String> {
        let net = root.join("net");
        fs::create_dir_all(net.join("tap0")).map_err(|e| e.to_string())?;
        Ok(net)
    }

    fn message(result: Result<Setup, SetupError>) -> String {
        result.map_or_else(|e| e.to_string(), |_| String::from("passed"))
    }

    // A complete data folder passes for Linux without any Unity licence files, resolving
    // `bases/linux/current` and optional `--files` / `--machine-id`.
    #[test]
    fn a_complete_folder_passes() -> Result<(), String> {
        let (root, mut args) = fixture("complete")?;
        fill(&root.join("data"), "ubuntu-24.04-20261129\n")?;
        let net = net_with_tap0(&root)?;

        let setup = check(&args, &net).map_err(|e| e.to_string())?;
        assert_eq!(setup.os, GuestOs::Linux);
        assert!(setup.files.is_none());
        assert!(setup.machine_id.is_none());
        match setup.start_disk {
            StartDisk::Base(base) => {
                assert_eq!(base.name, "ubuntu-24.04-20261129");
                assert_eq!(base.disk, root.join("data/bases/linux/ubuntu-24.04-20261129.ext4"));
            }
            StartDisk::Image(_) => return Err(String::from("expected Base start disk")),
        }

        // Optional --files DIR and --machine-id FILE resolve cleanly when valid.
        let files_dir = root.join("inputs");
        let mid_file = root.join("machine-id");
        fs::create_dir(&files_dir).map_err(|e| e.to_string())?;
        fs::write(&mid_file, "0123456789abcdef0123456789abcdef\n").map_err(|e| e.to_string())?;
        args.files = Some(files_dir.clone());
        args.machine_id = Some(mid_file.clone());
        let with_opts = check(&args, &net).map_err(|e| e.to_string())?;
        assert_eq!(with_opts.files, Some(files_dir));
        assert_eq!(with_opts.machine_id, Some(mid_file));

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // Windows setup checks WindowsTools (without mkfs.ntfs), resolves `bases/windows/current` +
    // `<name>.raw` and `images/windows/<NAME>/N.raw`, and does not require firecracker or vmlinux.
    #[test]
    fn windows_base_and_image_resolution_uses_symmetric_paths() -> Result<(), String> {
        let (root, mut args) = fixture("windows-layout")?;
        let data = root.join("data");
        let net = net_with_tap0(&root)?;
        let (bin_dir, ovmf_code, ovmf_vars) = make_fake_windows_tools(&root)?;
        let passwd = root.join("passwd");
        fs::write(&passwd, "").map_err(|e| e.to_string())?;
        args.os = GuestOs::Windows;

        let check_win = |args: &RunArgs, path_env: Option<&OsStr>| {
            let env = CheckEnv {
                passwd_path: &passwd,
                is_root: false,
                path_env,
                ovmf_code: &ovmf_code,
                ovmf_vars: &ovmf_vars,
            };
            check_with(args, &net, &env)
        };

        // Missing Windows tools fails with package install hint.
        let err = message(check_win(&args, Some(OsStr::new(""))));
        assert!(err.contains("qemu-system-x86_64"), "{err}");
        assert!(err.contains("qemu-system-x86"), "{err}");

        // Missing `bases/windows/current` names the exact full path and `rask-host base build`.
        let err = message(check_win(&args, Some(bin_dir.as_os_str())));
        assert!(err.contains("bases/windows/current"), "{err}");
        assert!(err.contains("rask-host base build --os windows"), "{err}");

        // `.ext4` does not satisfy Windows (must be `.raw`).
        let win_bases = data.join("bases/windows");
        fs::create_dir_all(&win_bases).map_err(|e| e.to_string())?;
        fs::write(win_bases.join("current"), "win2025-1\n").map_err(|e| e.to_string())?;
        fs::write(win_bases.join("win2025-1.ext4"), "wrong-ext").map_err(|e| e.to_string())?;
        let err = message(check_win(&args, Some(bin_dir.as_os_str())));
        assert!(err.contains("bases/windows/win2025-1.raw"), "{err}");

        // Valid `.raw` base passes without firecracker, vmlinux, or mkfs.ntfs.
        fs::write(win_bases.join("win2025-1.raw"), "raw-disk").map_err(|e| e.to_string())?;
        let setup = check_win(&args, Some(bin_dir.as_os_str())).map_err(|e| e.to_string())?;
        assert_eq!(setup.os, GuestOs::Windows);
        match setup.start_disk {
            StartDisk::Base(base) => {
                assert_eq!(base.name, "win2025-1");
                assert_eq!(base.disk, win_bases.join("win2025-1.raw"));
            }
            StartDisk::Image(_) => return Err(String::from("expected Base start disk")),
        }

        // Missing Windows image names `images/windows/win-client` and `--os windows`.
        args.start_from = StartFrom::Image(ImageName::new("win-client").map_err(|e| e.to_string())?);
        let err = message(check_win(&args, Some(bin_dir.as_os_str())));
        assert!(err.contains("images/windows/win-client"), "{err}");
        assert!(err.contains("--os windows"), "{err}");

        // Saving a Windows `.raw` image makes setup resolve it (even without a base).
        let win_img_dir = data.join("images/windows/win-client");
        fs::create_dir_all(&win_img_dir).map_err(|e| e.to_string())?;
        fs::write(win_img_dir.join("1.raw"), "raw").map_err(|e| e.to_string())?;
        let setup = check_win(&args, Some(bin_dir.as_os_str())).map_err(|e| e.to_string())?;
        match setup.start_disk {
            StartDisk::Image(image) => {
                assert_eq!(image.version.number, 1);
                assert_eq!(image.version.disk, win_img_dir.join("1.raw"));
            }
            StartDisk::Base(_) => return Err(String::from("expected windows image")),
        }

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // Each missing piece gets a message that names the path and says how to fix it.
    #[test]
    fn each_missing_piece_says_where_and_how_to_fix() -> Result<(), String> {
        let (root, mut args) = fixture("missing")?;
        let data = root.join("data");
        let net = net_with_tap0(&root)?;
        let check = |args: &RunArgs| check(args, &net);

        args.data_dir = root.join("nowhere");
        assert!(message(check(&args)).contains("data folder"), "no data folder");
        args.data_dir = data.clone();

        assert!(message(check(&args)).contains("firecracker program"), "no firecracker");
        fill(&data, "ubuntu-24.04-20261129")?;
        fs::set_permissions(data.join("firecracker"), fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
        assert!(message(check(&args)).contains("is not an executable file"), "firecracker not executable");
        fs::set_permissions(data.join("firecracker"), fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;

        fs::remove_file(data.join("vmlinux")).map_err(|e| e.to_string())?;
        assert!(message(check(&args)).contains("guest kernel"), "no kernel");
        fill(&data, "ubuntu-24.04-20261129")?;

        let good_script = args.script.clone();
        args.script = root.join("no-such-job.sh");
        assert!(message(check(&args)).contains("job script"), "no script");
        args.script = good_script;

        // Invalid --files (missing or regular file) and --machine-id (missing or directory) fail clearly.
        args.files = Some(root.join("no-such-dir"));
        assert!(message(check(&args)).contains("--files directory"), "missing --files");
        args.files = Some(args.script.clone());
        assert!(message(check(&args)).contains("--files directory"), "--files is a file");
        args.files = None;

        args.machine_id = Some(root.join("no-such-mid"));
        assert!(message(check(&args)).contains("machine id file"), "missing --machine-id");
        args.machine_id = Some(data.clone());
        assert!(message(check(&args)).contains("machine id file"), "--machine-id is a dir");
        args.machine_id = None;

        fs::remove_dir(net.join("tap0")).map_err(|e| e.to_string())?;
        assert!(message(check(&args)).contains("network device tap0"), "no tap0");
        fs::create_dir(net.join("tap0")).map_err(|e| e.to_string())?;

        fs::remove_file(data.join("bases/linux/current")).map_err(|e| e.to_string())?;
        let no_current = message(check(&args));
        assert!(no_current.contains("bases/linux/current"), "no current path: {no_current}");
        assert!(no_current.contains("rask-host base build --os linux"), "no current: {no_current}");

        fill(&data, "ubuntu-2")?;
        let bad_base = message(check(&args));
        assert!(bad_base.contains("names the linux base 'ubuntu-2'"), "current names a missing base: {bad_base}");
        assert!(bad_base.contains("bases/linux/ubuntu-2.ext4"), "missing base path: {bad_base}");
        fill(&data, "../job.sh")?;
        assert!(message(check(&args)).contains("names the linux base '../job.sh'"), "current names a path");
        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // Jailer checks require root, an executable `jailer` binary, and a non-zero `rask-vm` entry in passwd.
    #[test]
    fn jailer_checks_root_binary_and_user() -> Result<(), String> {
        let (root, mut args) = fixture("jailer")?;
        args.use_jailer = true;
        let data = root.join("data");
        fill(&data, "ubuntu-24.04-20261129")?;
        let net = net_with_tap0(&root)?;
        let passwd = root.join("passwd");
        fs::write(&passwd, "root:x:0:0:root:/root:/bin/bash\n").map_err(|e| e.to_string())?;

        let run_check = |is_root: bool| {
            let env = CheckEnv {
                passwd_path: &passwd,
                is_root,
                path_env: None,
                ovmf_code: Path::new(OVMF_CODE_PATH),
                ovmf_vars: Path::new(OVMF_VARS_PATH),
            };
            check_with(&args, &net, &env)
        };

        // Not root -> refused.
        let err = message(run_check(false));
        assert!(err.contains("requires root"), "{err}");

        // Root, but no jailer binary -> refused.
        let err = message(run_check(true));
        assert!(err.contains("jailer program"), "{err}");

        // Executable jailer binary present, but no `rask-vm` user -> refused.
        let jailer_bin = data.join("jailer");
        fs::write(&jailer_bin, "#!/bin/sh\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&jailer_bin, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        let err = message(run_check(true));
        assert!(err.contains("rask-vm"), "{err}");

        // `rask-vm` with uid 0 -> refused (jailer must drop to non-root).
        fs::write(&passwd, "rask-vm:x:0:999::/nonexistent:/usr/sbin/nologin\n").map_err(|e| e.to_string())?;
        let err = message(run_check(true));
        assert!(err.contains("rask-vm"), "{err}");

        // Valid non-zero `rask-vm` -> passes and returns uid/gid.
        fs::write(&passwd, "root:x:0:0:root:/root:/bin/bash\nrask-vm:x:998:997::/nonexistent:/usr/sbin/nologin\n").map_err(|e| e.to_string())?;
        let setup = run_check(true).map_err(|e| e.to_string())?;
        match setup.runtime {
            RunRuntime::Linux { jailer: Some(j), .. } => {
                assert_eq!(j.uid, 998);
                assert_eq!(j.gid, 997);
            }
            RunRuntime::Linux { jailer: None, .. } | RunRuntime::Windows { .. } => {
                return Err(String::from("expected Linux runtime with jailer"));
            }
        }

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }

    // `check_github` accepts a Linux-only host without QEMU/OVMF/mtools, a Windows-only host
    // without Firecracker/vmlinux, or both; fails if neither exists or if either `current` is broken.
    #[test]
    fn github_setup_checks_symmetric_bases_and_os_tools() -> Result<(), String> {
        let (root, _) = fixture("github-bases")?;
        let data = root.join("data");
        let (bin_dir, ovmf_code, ovmf_vars) = make_fake_windows_tools(&root)?;
        fs::write(data.join("firecracker"), "#!/bin/sh\n").map_err(|e| e.to_string())?;
        fs::set_permissions(data.join("firecracker"), fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        fs::write(data.join("jailer"), "#!/bin/sh\n").map_err(|e| e.to_string())?;
        fs::set_permissions(data.join("jailer"), fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        fs::write(data.join("vmlinux"), "kernel").map_err(|e| e.to_string())?;

        // Neither OS base configured -> NoBaseConfigured naming both paths.
        let err = match check_github_with(&data, true, Some(OsStr::new("")), &ovmf_code, &ovmf_vars) {
            Ok(_) => return Err(String::from("expected NoBaseConfigured")),
            Err(error) => error.to_string(),
        };
        assert!(err.contains("bases/linux/current"), "{err}");
        assert!(err.contains("bases/windows/current"), "{err}");
        assert!(err.contains("rask-host base build"), "{err}");

        // Linux-only host passes even with EMPTY PATH (no QEMU/OVMF/mtools required!).
        let linux_bases = data.join("bases/linux");
        fs::create_dir_all(&linux_bases).map_err(|e| e.to_string())?;
        fs::write(linux_bases.join("current"), "ubuntu-1\n").map_err(|e| e.to_string())?;
        fs::write(linux_bases.join("ubuntu-1.ext4"), "disk").map_err(|e| e.to_string())?;
        let linux_only = check_github_with(&data, true, Some(OsStr::new("")), Path::new("/nonexistent/OVMF_CODE.fd"), Path::new("/nonexistent/OVMF_VARS.fd")).map_err(|e| e.to_string())?;
        assert!(linux_only.supports_os(GuestOs::Linux));
        assert!(!linux_only.supports_os(GuestOs::Windows));

        // Broken Windows `current` fails startup even when Linux is valid.
        let win_bases = data.join("bases/windows");
        fs::create_dir_all(&win_bases).map_err(|e| e.to_string())?;
        fs::write(win_bases.join("current"), "win-missing\n").map_err(|e| e.to_string())?;
        let err = match check_github_with(&data, true, Some(bin_dir.as_os_str()), &ovmf_code, &ovmf_vars) {
            Ok(_) => return Err(String::from("expected broken windows current to fail")),
            Err(error) => error.to_string(),
        };
        assert!(err.contains("bases/windows/win-missing.raw"), "{err}");

        // Windows-only host requires WindowsTools and passes once present (even without Firecracker).
        fs::remove_dir_all(&linux_bases).map_err(|e| e.to_string())?;
        fs::remove_file(data.join("firecracker")).map_err(|e| e.to_string())?;
        fs::write(win_bases.join("win-missing.raw"), "disk").map_err(|e| e.to_string())?;
        let err = match check_github_with(&data, true, Some(OsStr::new("")), &ovmf_code, &ovmf_vars) {
            Ok(_) => return Err(String::from("expected missing Windows tools to fail")),
            Err(error) => error.to_string(),
        };
        assert!(err.contains("qemu-system-x86_64"), "{err}");

        let win_only = check_github_with(&data, true, Some(bin_dir.as_os_str()), &ovmf_code, &ovmf_vars).map_err(|e| e.to_string())?;
        assert!(!win_only.supports_os(GuestOs::Linux));
        assert!(win_only.supports_os(GuestOs::Windows));

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }
}
