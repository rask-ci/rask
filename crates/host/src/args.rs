//! The command line of `rask-host` (`run`, `github`, `watch`, `images`, `base`, and `help`).
//! `lexopt` only splits the words into options and values; what each option means, which
//! are required, and every error message are written here.

use std::ffi::OsString;
use std::path::PathBuf;

use lexopt::Arg;
use thiserror::Error;

use crate::config::DEFAULT_CONFIG_PATH;
use crate::image_name::{ImageName, ImageNameError};
use crate::os::GuestOs;

/// Where the data folder is when `--data-dir` is not given.
const DEFAULT_DATA_DIR: &str = "/var/lib/rask";

/// Default timeout for offline Windows bare base builds (60 minutes, overridable via `--timeout`).
pub const DEFAULT_WIN_BASE_TIMEOUT_MINUTES: u32 = 60;

/// Shown in the errors that say how to fix a command line.
const USAGE_RUN: &str = "rask-host run --os linux|windows --start-from base|NAME --script PATH [--save-as NAME] [--timeout MINUTES] [--files DIR] [--machine-id FILE] [--data-dir DIR] [--no-jailer]";
const USAGE_GITHUB: &str = "rask-host github [--config PATH]";
const USAGE_WATCH: &str = "rask-host watch [--data-dir DIR]";
const USAGE_IMAGES: &str = "rask-host images list [--os linux|windows] [--data-dir DIR | --remote [--config PATH]] | rask-host images delete <os>/<name>[:<version>] [--data-dir DIR | --remote [--config PATH]] | rask-host images push|pull <os>/<name> [--config PATH] [--data-dir DIR] | rask-host images gc [--config PATH] [--dry-run] [--keep-versions N]";
const USAGE_BASE: &str = "rask-host base build --os linux --tarball PATH [--snapshot YYYYMMDDTHHMMSSZ] [--runner PATH] [--init-bin PATH] [--data-dir DIR] [--skip-activate] | rask-host base build --os windows --iso PATH [--runner PATH] [--virtio-iso PATH] [--git-installer PATH] [--init-bin PATH] [--timeout MINUTES] [--data-dir DIR] [--skip-activate] | rask-host base activate <os>/<name> [--data-dir DIR] | rask-host base push|pull <os>/<name> [--config PATH] [--data-dir DIR] [--skip-activate]";

/// Top-level help topic printed when `-h`, `--help`, or `help [COMMAND]` is requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelpTopic {
    TopLevel,
    Run,
    Github,
    Watch,
    Images,
    Base,
}

impl HelpTopic {
    /// Returns the human-readable usage and option summary for this topic.
    pub const fn text(self) -> &'static str {
        match self {
            HelpTopic::TopLevel => concat!(
                "rask-host ",
                env!("CARGO_PKG_VERSION"),
                "
Self-hosted CI/CD runner host with hardware-isolated Linux/Windows VMs and btrfs CoW images.

USAGE:
  rask-host <COMMAND> [OPTIONS]
  rask-host --help | --version

COMMANDS:
  base     Build, activate, push, or pull bare Linux/Windows OS base disks
  images   List, delete, push, pull, or garbage-collect full-VM images
  run      Run a local script inside a one-shot VM
  github   Poll GitHub Actions and execute queued Rask jobs
  watch    Kill overdue VM cgroups (run via systemd timer)
  help     Show help for a command (`rask-host help <command>`)

OPTIONS:
  -h, --help     Print help information
  -V, --version  Print version information

Run `rask-host <COMMAND> --help` for command-specific options."
            ),
            HelpTopic::Run => "\
Run a local script inside an isolated 2-disk VM.

USAGE:
  rask-host run --os linux|windows --start-from base|NAME --script PATH [OPTIONS]

REQUIRED:
  --os linux|windows       Guest OS (Firecracker for Linux, QEMU/KVM for Windows)
  --start-from base|NAME   Clone Disk 1 from active base or latest saved image version
  --script PATH            Local script copied as run.sh (Linux) or run.ps1 (Windows)

OPTIONS:
  --save-as NAME           Save Disk 1 as next immutable version of NAME on success
  --timeout MINUTES        Host-enforced VM kill limit (>= 1; default 360, cap 1440)
  --files DIR              Copy local directory onto ephemeral job disk (/mnt/job/files or E:\\files)
  --machine-id FILE        Override the fresh random per-run machine id
  --data-dir DIR           Rask btrfs data directory (default: /var/lib/rask)
  --no-jailer              Disable Firecracker jailer / QEMU privilege drop (local dev only)
  -h, --help               Print this help message",
            HelpTopic::Github => "\
Poll GitHub Actions repositories and run queued Rask jobs in isolated VMs.

USAGE:
  rask-host github [--config PATH]

OPTIONS:
  --config PATH            Path to host.json configuration (default: /etc/rask/host.json)
  -h, --help               Print this help message",
            HelpTopic::Watch => "\
Scan active run manifests and kill any VM cgroup past its deadline.

USAGE:
  rask-host watch [--data-dir DIR]

OPTIONS:
  --data-dir DIR           Rask btrfs data directory (default: /var/lib/rask)
  -h, --help               Print this help message",
            HelpTopic::Images => "\
List, delete, sync, or garbage-collect full-VM images (local NVMe or optional S3 chunk store).

USAGE:
  rask-host images list [--os linux|windows] [--data-dir DIR]
  rask-host images list --remote [--os linux|windows] [--config PATH]
  rask-host images delete <os>/<name>[:<version>] [--data-dir DIR]
  rask-host images delete --remote <os>/<name>[:<version-id>] [--config PATH]
  rask-host images push <os>/<name> [--config PATH] [--data-dir DIR] [--force]
  rask-host images pull <os>/<name> [--config PATH] [--data-dir DIR]
  rask-host images gc [--config PATH] [--dry-run] [--keep-versions N]

OPTIONS:
  --os linux|windows       Filter `list` output to one guest OS
  --remote                 Inspect or delete remote S3 manifests (no local data_dir needed)
  --config PATH            Path to host.json or storage-only JSON (default: /etc/rask/host.json)
  --data-dir DIR           Rask btrfs data directory (default: /var/lib/rask)
  --force                  Skip S3 HEAD deduplication and overwrite all non-zero chunks (repair)
  --dry-run                Preview GC deletions without deleting anything
  --keep-versions N        Prune older remote image manifests, keeping newest N (>= 1)
  -h, --help               Print this help message",
            HelpTopic::Base => "\
Build, activate, push, or pull bare Linux/Windows OS base disks under `<data-dir>/bases/`.

USAGE:
  rask-host base build --os linux --tarball PATH [OPTIONS]
  rask-host base build --os windows --iso PATH [OPTIONS]
  rask-host base activate <os>/<name> [--data-dir DIR]
  rask-host base push <os>/<name> [--config PATH] [--data-dir DIR] [--force]
  rask-host base pull <os>/<name> [--config PATH] [--data-dir DIR] [--skip-activate]

LINUX OPTIONS (`base build --os linux`):
  --tarball PATH           Official Ubuntu minimal rootfs tarball (required)
  --snapshot TIMESTAMP     Pin apt to snapshot.ubuntu.com UTC timestamp (YYYYMMDDTHHMMSSZ)

WINDOWS OPTIONS (`base build --os windows`):
  --iso PATH               Official Windows Server 2025 ISO (required)
  --virtio-iso PATH        Local virtio-win ISO (overrides cached download)
  --git-installer PATH     Local Git for Windows installer (overrides cached download)
  --timeout MINUTES        Offline QEMU install timeout (1..=1440; default: 60)

SHARED OPTIONS (`base build` / `push` / `pull`):
  --runner PATH            Local GitHub Actions runner archive (overrides cached download)
  --init-bin PATH          Path to rask-init-linux (Linux) or rask-init-windows.exe (Windows)
  --config PATH            Path to host.json or storage-only JSON (default: /etc/rask/host.json)
  --data-dir DIR           Rask btrfs data directory (default: /var/lib/rask)
  --force                  Skip S3 HEAD deduplication and overwrite all non-zero chunks (`base push`)
  --skip-activate          Build or pull base without switching bases/<os>/current
  -h, --help               Print this help message",
        }
    }
}

/// Formatted version line printed by `rask-host --version`.
pub const VERSION_LINE: &str = concat!("rask-host ", env!("CARGO_PKG_VERSION"));

/// Top-level command chosen on the command line.
#[derive(Debug)]
pub enum HostCommand {
    Run(RunArgs),
    Github(GithubArgs),
    Watch(WatchArgs),
    Images(ImagesArgs),
    Base(BaseArgs),
    Help(HelpTopic),
    Version,
}

/// Target for `rask-host base activate <os>/<name>`.
#[derive(Debug, PartialEq, Eq)]
pub struct BaseTarget {
    pub os: GuestOs,
    pub name: String,
}

/// OS-specific inputs for `rask-host base build`.
#[derive(Debug, PartialEq, Eq)]
pub enum BaseBuildSource {
    Linux {
        tarball: PathBuf,
        snapshot: Option<String>,
    },
    Windows {
        iso: PathBuf,
        virtio_iso: Option<PathBuf>,
        git_installer: Option<PathBuf>,
        timeout_minutes: u32,
    },
}

/// Everything `rask-host base build` was asked to do.
#[derive(Debug, PartialEq, Eq)]
pub struct BaseBuildArgs {
    pub os: GuestOs,
    pub source: BaseBuildSource,
    pub runner: Option<PathBuf>,
    pub init_bin: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub skip_activate: bool,
}

/// Everything `rask-host base` was asked to do.
#[derive(Debug, PartialEq, Eq)]
pub enum BaseArgs {
    Build(BaseBuildArgs),
    Activate { target: BaseTarget, data_dir: PathBuf },
    Push { target: BaseTarget, config: PathBuf, data_dir: Option<PathBuf>, force: bool },
    Pull { target: BaseTarget, config: PathBuf, data_dir: Option<PathBuf>, skip_activate: bool },
}

/// Target for `rask-host images delete <os>/<name>[:<version>]`.
#[derive(Debug, PartialEq, Eq)]
pub struct ImageTarget {
    pub os: GuestOs,
    pub name: ImageName,
    pub version: Option<u64>,
}

/// Target for `rask-host images delete --remote <os>/<name>[:<version-id>]`.
#[derive(Debug, PartialEq, Eq)]
pub struct RemoteImageTarget {
    pub os: GuestOs,
    pub name: ImageName,
    pub version_id: Option<String>,
}

/// Target for `rask-host images push|pull <os>/<name>`.
#[derive(Debug, PartialEq, Eq)]
pub struct ImageRefTarget {
    pub os: GuestOs,
    pub name: ImageName,
}

/// Everything `rask-host images` was asked to do.
#[derive(Debug, PartialEq, Eq)]
pub enum ImagesArgs {
    List { os: Option<GuestOs>, data_dir: PathBuf },
    ListRemote { os: Option<GuestOs>, config: PathBuf },
    Delete { target: ImageTarget, data_dir: PathBuf },
    DeleteRemote { target: RemoteImageTarget, config: PathBuf },
    Push { target: ImageRefTarget, config: PathBuf, data_dir: Option<PathBuf>, force: bool },
    Pull { target: ImageRefTarget, config: PathBuf, data_dir: Option<PathBuf> },
    Gc { config: PathBuf, dry_run: bool, keep_versions: Option<u32> },
}

/// Everything `rask-host watch` was asked to do.
#[derive(Debug, PartialEq, Eq)]
pub struct WatchArgs {
    pub data_dir: PathBuf,
}

/// Everything `rask-host github` was asked to do.
#[derive(Debug, PartialEq, Eq)]
pub struct GithubArgs {
    pub config: PathBuf,
}

/// What a run starts from.
#[derive(Debug, PartialEq, Eq)]
pub enum StartFrom {
    /// The base named in the `current` file.
    Base,
    /// The newest version of an image.
    Image(ImageName),
}

/// Everything `rask-host run` was asked to do.
#[derive(Debug)]
pub struct RunArgs {
    pub os: GuestOs,
    pub start_from: StartFrom,
    /// The file the VM runs as `run.sh` (Linux) or `run.ps1` (Windows).
    pub script: PathBuf,
    /// The image to save as; `None` saves nothing.
    pub save_as: Option<ImageName>,
    /// The time limit; `None` means the host's default (settled with the timer).
    pub timeout_minutes: Option<u32>,
    /// Optional local directory whose contents are copied to `/mnt/job/files` or `E:\files`.
    pub files: Option<PathBuf>,
    /// Optional local file overriding the default fresh random per-run machine id.
    pub machine_id: Option<PathBuf>,
    pub data_dir: PathBuf,
    /// `true` by default; `--no-jailer` turns it off for rootless local tests.
    pub use_jailer: bool,
}

/// A command line that cannot be used. Each variant says what is wrong, where, and how to fix it.
#[derive(Debug, Error)]
pub enum ArgError {
    #[error("ERROR: no command given. To fix: run `{USAGE_RUN}`, `{USAGE_GITHUB}`, `{USAGE_WATCH}`, `{USAGE_IMAGES}`, or `{USAGE_BASE}`.")]
    NoCommand,
    #[error("ERROR: unknown command '{0}'; valid commands are 'run', 'github', 'watch', 'images', 'base', and 'help'. To fix: run `rask-host --help`.")]
    UnknownCommand(String),
    #[error("ERROR: unknown images subcommand '{0}'; valid subcommands are 'list', 'delete', 'push', 'pull', and 'gc'. To fix: run `{USAGE_IMAGES}`.")]
    UnknownImagesSubcommand(String),
    #[error("ERROR: missing images subcommand; expected 'list', 'delete', 'push', 'pull', or 'gc'. To fix: run `{USAGE_IMAGES}`.")]
    MissingImagesSubcommand,
    #[error("ERROR: missing image target <os>/<name>[:<version>]. To fix: run `{USAGE_IMAGES}`.")]
    MissingImageTarget,
    #[error("ERROR: invalid image target '{raw}': {reason}. To fix: use `<os>/<name>` or `<os>/<name>:<version>` (for example `linux/unity-6000` or `windows/win-client:2`).")]
    BadImageTarget { raw: String, reason: &'static str },
    #[error("ERROR: unknown base subcommand '{0}'; valid subcommands are 'build', 'activate', 'push', and 'pull'. To fix: run `{USAGE_BASE}`.")]
    UnknownBaseSubcommand(String),
    #[error("ERROR: missing base subcommand; expected 'build', 'activate', 'push', or 'pull'. To fix: run `{USAGE_BASE}`.")]
    MissingBaseSubcommand,
    #[error("ERROR: missing base target <os>/<name>. To fix: run `{USAGE_BASE}`.")]
    MissingBaseTarget,
    #[error("ERROR: invalid base target '{raw}': {reason}. To fix: use `<os>/<name>` (for example `linux/ubuntu-24.04-20261130T215000Z` or `windows/win2025-20261130T215000Z`).")]
    BadBaseTarget { raw: String, reason: &'static str },
    #[error("ERROR: {0} is required for `rask-host base build`. To fix: run `{USAGE_BASE}`.")]
    BaseMissing(&'static str),
    #[error("ERROR: option {option} cannot be used with `--os {os}`. To fix: run `{USAGE_BASE}`.")]
    IncompatibleBaseOption { option: &'static str, os: GuestOs },
    #[error("ERROR: option {option} cannot be combined with {other}. To fix: {fix}")]
    IncompatibleOption { option: &'static str, other: &'static str, fix: &'static str },
    #[error("ERROR: --keep-versions '{0}' is not a whole number from 1 to 1000. To fix: for example --keep-versions 3.")]
    BadKeepVersions(String),
    #[error("ERROR: --snapshot '{0}' is malformed; expected UTC timestamp YYYYMMDDTHHMMSSZ (for example 20261130T000000Z). To fix: pass a valid UTC snapshot timestamp or omit --snapshot.")]
    BadSnapshot(String),
    #[error("ERROR: unknown option '{0}'. To fix: use only the options of `{USAGE_RUN}`, `{USAGE_GITHUB}`, `{USAGE_WATCH}`, `{USAGE_IMAGES}`, or `{USAGE_BASE}`.")]
    UnknownOption(String),
    #[error("ERROR: unexpected word '{0}'. To fix: every value follows its option, as in `--script PATH`: `{USAGE_RUN}`.")]
    UnexpectedArgument(String),
    #[error("ERROR: unexpected argument '{word}' after `{context}`. To fix: run `{usage}`.")]
    UnexpectedTrailing {
        word: String,
        context: &'static str,
        usage: &'static str,
    },
    /// An option that needs a value was the last word.
    #[error("ERROR: {0} needs a value. To fix: write `{0} VALUE`.")]
    MissingValue(String),
    /// An option was missing its value, and `lexopt` did not report which option.
    #[error("ERROR: an option is missing its value. To fix: `{USAGE_RUN}`, `{USAGE_GITHUB}`, `{USAGE_WATCH}`, `{USAGE_IMAGES}`, or `{USAGE_BASE}`.")]
    MissingOptionValue,
    /// A required option that was not given.
    #[error("ERROR: {0} is required. To fix: add it: `{USAGE_RUN}`.")]
    Missing(&'static str),
    #[error("ERROR: {0} is given twice. To fix: give it once.")]
    Repeated(&'static str),
    #[error("ERROR: the value of {option} is not text ({value}). To fix: use a name made of plain letters and digits.")]
    NotText { option: &'static str, value: String },
    #[error("ERROR: --os '{0}' is not valid; valid values are 'linux' or 'windows'. To fix: pass --os linux or --os windows.")]
    BadOs(String),
    #[error("ERROR: --timeout '{0}' is not a whole number of minutes from 1 up. To fix: for example --timeout 30.")]
    BadTimeout(String),
    #[error("ERROR: --timeout '{0}' is not a whole number of minutes from 1 to 1440. To fix: for example --timeout 60.")]
    BadBaseTimeout(String),
    #[error("ERROR: {0} must not be empty. To fix: pass a non-empty path after {0}.")]
    EmptyPath(&'static str),
    #[error(transparent)]
    BadImageName(#[from] ImageNameError),
    /// Anything else `lexopt` reported; its own text says what.
    #[error("ERROR: {0}. To fix: `{USAGE_RUN}` or `{USAGE_BASE}`.")]
    Other(String),
}

impl From<lexopt::Error> for ArgError {
    // Every variant is listed, so a new one in a later `lexopt` is a compile error here.
    fn from(error: lexopt::Error) -> ArgError {
        match error {
            lexopt::Error::MissingValue { option: Some(option) } => ArgError::MissingValue(option),
            lexopt::Error::MissingValue { option: None } => ArgError::MissingOptionValue,
            lexopt::Error::UnexpectedOption(option) => ArgError::UnknownOption(option),
            lexopt::Error::UnexpectedArgument(word) => ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()),
            lexopt::Error::UnexpectedValue { option, value } => ArgError::Other(format!("{option} takes the value {value:?} with '=', which is not a value it can have here")),
            lexopt::Error::ParsingFailed { .. } | lexopt::Error::NonUnicodeValue(_) | lexopt::Error::Custom(_) => ArgError::Other(error.to_string()),
        }
    }
}

/// Reads the words after the program name. The first must be a command, `--help`, or `--version`.
pub fn parse<I>(words: I) -> Result<HostCommand, ArgError>
where
    I: IntoIterator,
    I::Item: Into<OsString>,
{
    let mut parser = lexopt::Parser::from_args(words);
    match parser.next()? {
        Some(Arg::Value(command)) if command == "run" => parse_run(&mut parser),
        Some(Arg::Value(command)) if command == "github" => parse_github(&mut parser),
        Some(Arg::Value(command)) if command == "watch" => parse_watch(&mut parser),
        Some(Arg::Value(command)) if command == "images" => parse_images(&mut parser),
        Some(Arg::Value(command)) if command == "base" => parse_base(&mut parser),
        Some(Arg::Value(command)) if command == "help" => parse_help(&mut parser),
        Some(Arg::Value(command)) => Err(ArgError::UnknownCommand(command.to_string_lossy().into_owned())),
        Some(Arg::Long("help") | Arg::Short('h')) => Ok(HostCommand::Help(HelpTopic::TopLevel)),
        Some(Arg::Long("version") | Arg::Short('V')) => {
            expect_no_more_args(&mut parser, "--version", "rask-host --version")?;
            Ok(HostCommand::Version)
        }
        Some(Arg::Long(option)) => Err(ArgError::UnknownOption(format!("--{option}"))),
        Some(Arg::Short(option)) => Err(ArgError::UnknownOption(format!("-{option}"))),
        None => Err(ArgError::NoCommand),
    }
}

fn expect_no_more_args(parser: &mut lexopt::Parser, context: &'static str, usage: &'static str) -> Result<(), ArgError> {
    match parser.next()? {
        None => Ok(()),
        Some(Arg::Long(option)) => Err(ArgError::UnknownOption(format!("--{option}"))),
        Some(Arg::Short(option)) => Err(ArgError::UnknownOption(format!("-{option}"))),
        Some(Arg::Value(word)) => Err(ArgError::UnexpectedTrailing {
            word: word.to_string_lossy().into_owned(),
            context,
            usage,
        }),
    }
}

fn parse_help(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    let topic = match parser.next()? {
        None => HelpTopic::TopLevel,
        Some(Arg::Value(command)) if command == "run" => HelpTopic::Run,
        Some(Arg::Value(command)) if command == "github" => HelpTopic::Github,
        Some(Arg::Value(command)) if command == "watch" => HelpTopic::Watch,
        Some(Arg::Value(command)) if command == "images" => HelpTopic::Images,
        Some(Arg::Value(command)) if command == "base" => HelpTopic::Base,
        Some(Arg::Value(command)) if command == "help" => HelpTopic::TopLevel,
        Some(Arg::Value(command)) => return Err(ArgError::UnknownCommand(command.to_string_lossy().into_owned())),
        Some(Arg::Long("help") | Arg::Short('h')) => HelpTopic::TopLevel,
        Some(Arg::Long(option)) => return Err(ArgError::UnknownOption(format!("--{option}"))),
        Some(Arg::Short(option)) => return Err(ArgError::UnknownOption(format!("-{option}"))),
    };
    expect_no_more_args(parser, "help", "rask-host help [COMMAND]")?;
    Ok(HostCommand::Help(topic))
}

fn parse_base(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    match parser.next()? {
        Some(Arg::Value(sub)) if sub == "build" => parse_base_build(parser),
        Some(Arg::Value(sub)) if sub == "activate" => parse_base_activate(parser),
        Some(Arg::Value(sub)) if sub == "push" => parse_base_sync(parser, false),
        Some(Arg::Value(sub)) if sub == "pull" => parse_base_sync(parser, true),
        Some(Arg::Value(sub)) => Err(ArgError::UnknownBaseSubcommand(sub.to_string_lossy().into_owned())),
        Some(Arg::Long("help") | Arg::Short('h')) => Ok(HostCommand::Help(HelpTopic::Base)),
        Some(Arg::Long(option)) => Err(ArgError::UnknownOption(format!("--{option}"))),
        Some(Arg::Short(option)) => Err(ArgError::UnknownOption(format!("-{option}"))),
        None => Err(ArgError::MissingBaseSubcommand),
    }
}

fn parse_base_sync(parser: &mut lexopt::Parser, is_pull: bool) -> Result<HostCommand, ArgError> {
    let mut target = None;
    let mut config = None;
    let mut data_dir = None;
    let mut skip_activate = None;
    let mut force = None;
    while let Some(arg) = parser.next()? {
        match arg {
            Arg::Long("help") | Arg::Short('h') => return Ok(HostCommand::Help(HelpTopic::Base)),
            Arg::Long("config") => once(&mut config, "--config", path_value(parser, "--config")?)?,
            Arg::Long("data-dir") => once(&mut data_dir, "--data-dir", path_value(parser, "--data-dir")?)?,
            Arg::Long("skip-activate") if is_pull => once(&mut skip_activate, "--skip-activate", ())?,
            Arg::Long("force") if !is_pull => once(&mut force, "--force", ())?,
            Arg::Long(option) => return Err(ArgError::UnknownOption(format!("--{option}"))),
            Arg::Short(option) => return Err(ArgError::UnknownOption(format!("-{option}"))),
            Arg::Value(word) => {
                if target.is_some() {
                    return Err(ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()));
                }
                let text = word.into_string().map_err(|raw| ArgError::NotText {
                    option: "<os>/<name>",
                    value: raw.to_string_lossy().into_owned(),
                })?;
                target = Some(parse_base_target(&text)?);
            }
        }
    }
    let Some(target) = target else {
        return Err(ArgError::MissingBaseTarget);
    };
    let config = config.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
    if is_pull {
        Ok(HostCommand::Base(BaseArgs::Pull {
            target,
            config,
            data_dir,
            skip_activate: skip_activate.is_some(),
        }))
    } else {
        Ok(HostCommand::Base(BaseArgs::Push {
            target,
            config,
            data_dir,
            force: force.is_some(),
        }))
    }
}

fn parse_base_build(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    let mut os = None;
    let mut tarball = None;
    let mut snapshot = None;
    let mut iso = None;
    let mut virtio_iso = None;
    let mut git_installer = None;
    let mut runner = None;
    let mut init_bin = None;
    let mut timeout_minutes = None;
    let mut data_dir = None;
    let mut skip_activate = None;

    while let Some(arg) = parser.next()? {
        match arg {
            Arg::Long("help") | Arg::Short('h') => return Ok(HostCommand::Help(HelpTopic::Base)),
            Arg::Long("os") => once(&mut os, "--os", parse_os_flag(parser)?)?,
            Arg::Long("tarball") => once(&mut tarball, "--tarball", path_value(parser, "--tarball")?)?,
            Arg::Long("snapshot") => {
                let text = text_value(parser, "--snapshot")?;
                if !is_valid_snapshot_timestamp(&text) {
                    return Err(ArgError::BadSnapshot(text));
                }
                once(&mut snapshot, "--snapshot", text)?;
            }
            Arg::Long("iso") => once(&mut iso, "--iso", path_value(parser, "--iso")?)?,
            Arg::Long("virtio-iso") => once(&mut virtio_iso, "--virtio-iso", path_value(parser, "--virtio-iso")?)?,
            Arg::Long("git-installer") => once(&mut git_installer, "--git-installer", path_value(parser, "--git-installer")?)?,
            Arg::Long("runner") => once(&mut runner, "--runner", path_value(parser, "--runner")?)?,
            Arg::Long("init-bin") => once(&mut init_bin, "--init-bin", path_value(parser, "--init-bin")?)?,
            Arg::Long("timeout") => {
                let text = text_value(parser, "--timeout")?;
                match text.parse::<u32>() {
                    Ok(minutes) if (1..=1440).contains(&minutes) => once(&mut timeout_minutes, "--timeout", minutes)?,
                    Ok(_) | Err(_) => return Err(ArgError::BadBaseTimeout(text)),
                }
            }
            Arg::Long("data-dir") => once(&mut data_dir, "--data-dir", path_value(parser, "--data-dir")?)?,
            Arg::Long("skip-activate") => once(&mut skip_activate, "--skip-activate", ())?,
            Arg::Long(option) => return Err(ArgError::UnknownOption(format!("--{option}"))),
            Arg::Short(option) => return Err(ArgError::UnknownOption(format!("-{option}"))),
            Arg::Value(word) => {
                return Err(ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()));
            }
        }
    }

    let Some(os) = os else {
        return Err(ArgError::BaseMissing("--os"));
    };

    let source = match os {
        GuestOs::Linux => {
            if iso.is_some() {
                return Err(ArgError::IncompatibleBaseOption { option: "--iso", os });
            }
            if virtio_iso.is_some() {
                return Err(ArgError::IncompatibleBaseOption { option: "--virtio-iso", os });
            }
            if git_installer.is_some() {
                return Err(ArgError::IncompatibleBaseOption { option: "--git-installer", os });
            }
            if timeout_minutes.is_some() {
                return Err(ArgError::IncompatibleBaseOption { option: "--timeout", os });
            }
            let Some(tarball) = tarball else {
                return Err(ArgError::BaseMissing("--tarball"));
            };
            BaseBuildSource::Linux { tarball, snapshot }
        }
        GuestOs::Windows => {
            if tarball.is_some() {
                return Err(ArgError::IncompatibleBaseOption { option: "--tarball", os });
            }
            if snapshot.is_some() {
                return Err(ArgError::IncompatibleBaseOption { option: "--snapshot", os });
            }
            let Some(iso) = iso else {
                return Err(ArgError::BaseMissing("--iso"));
            };
            BaseBuildSource::Windows {
                iso,
                virtio_iso,
                git_installer,
                timeout_minutes: timeout_minutes.unwrap_or(DEFAULT_WIN_BASE_TIMEOUT_MINUTES),
            }
        }
    };

    let data_dir = data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
    Ok(HostCommand::Base(BaseArgs::Build(BaseBuildArgs {
        os,
        source,
        runner,
        init_bin,
        data_dir,
        skip_activate: skip_activate.is_some(),
    })))
}

fn parse_base_activate(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    let mut target = None;
    let mut data_dir = None;
    while let Some(arg) = parser.next()? {
        match arg {
            Arg::Long("help") | Arg::Short('h') => return Ok(HostCommand::Help(HelpTopic::Base)),
            Arg::Long("data-dir") => once(&mut data_dir, "--data-dir", path_value(parser, "--data-dir")?)?,
            Arg::Long(option) => return Err(ArgError::UnknownOption(format!("--{option}"))),
            Arg::Short(option) => return Err(ArgError::UnknownOption(format!("-{option}"))),
            Arg::Value(word) => {
                if target.is_some() {
                    return Err(ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()));
                }
                let text = word.into_string().map_err(|raw| ArgError::NotText {
                    option: "<os>/<name>",
                    value: raw.to_string_lossy().into_owned(),
                })?;
                target = Some(parse_base_target(&text)?);
            }
        }
    }
    let Some(target) = target else {
        return Err(ArgError::MissingBaseTarget);
    };
    let data_dir = data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
    Ok(HostCommand::Base(BaseArgs::Activate { target, data_dir }))
}

/// Strictly parses `<os>/<name>` for `rask-host base activate`:
/// exact lowercase `linux`/`windows` and a plain ASCII base filename stem (no `/`, not starting
/// with `.`, 1..=128 chars).
fn parse_base_target(raw: &str) -> Result<BaseTarget, ArgError> {
    let Some((os_str, name)) = raw.split_once('/') else {
        return Err(ArgError::BadBaseTarget {
            raw: raw.to_owned(),
            reason: "expected '<os>/<name>'",
        });
    };
    let Some(os) = GuestOs::parse(os_str) else {
        return Err(ArgError::BadBaseTarget {
            raw: raw.to_owned(),
            reason: "os must be exact lowercase 'linux' or 'windows'",
        });
    };
    if name.contains('/') {
        return Err(ArgError::BadBaseTarget {
            raw: raw.to_owned(),
            reason: "unexpected extra '/' in base target",
        });
    }
    if name.is_empty() || name.len() > 128 {
        return Err(ArgError::BadBaseTarget {
            raw: raw.to_owned(),
            reason: "base name must be 1 to 128 characters",
        });
    }
    if name.starts_with('.') {
        return Err(ArgError::BadBaseTarget {
            raw: raw.to_owned(),
            reason: "base name must not start with '.'",
        });
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-') {
        return Err(ArgError::BadBaseTarget {
            raw: raw.to_owned(),
            reason: "base name may contain only ASCII letters, digits, '.', '_', and '-'",
        });
    }
    Ok(BaseTarget { os, name: name.to_owned() })
}

/// Validates a UTC `snapshot.ubuntu.com` timestamp in exact `YYYYMMDDTHHMMSSZ` format.
fn is_valid_snapshot_timestamp(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 16 {
        return false;
    }
    if b.get(8) != Some(&b'T') || b.get(15) != Some(&b'Z') {
        return false;
    }
    let Some(date_part) = raw.get(0..8) else {
        return false;
    };
    let Some(time_part) = raw.get(9..15) else {
        return false;
    };
    if !date_part.bytes().all(|c| c.is_ascii_digit()) || !time_part.bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let (Some(month_s), Some(day_s), Some(hour_s), Some(min_s), Some(sec_s)) = (
        raw.get(4..6),
        raw.get(6..8),
        raw.get(9..11),
        raw.get(11..13),
        raw.get(13..15),
    ) else {
        return false;
    };
    let (Ok(month), Ok(day), Ok(hour), Ok(min), Ok(sec)) = (
        month_s.parse::<u8>(),
        day_s.parse::<u8>(),
        hour_s.parse::<u8>(),
        min_s.parse::<u8>(),
        sec_s.parse::<u8>(),
    ) else {
        return false;
    };
    (1..=12).contains(&month) && (1..=31).contains(&day) && hour <= 23 && min <= 59 && sec <= 59
}

fn parse_github(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    let mut config = None;
    while let Some(arg) = parser.next()? {
        match arg {
            Arg::Long("help") | Arg::Short('h') => return Ok(HostCommand::Help(HelpTopic::Github)),
            Arg::Long("config") => once(&mut config, "--config", PathBuf::from(parser.value()?))?,
            Arg::Long(option) => return Err(ArgError::UnknownOption(format!("--{option}"))),
            Arg::Short(option) => return Err(ArgError::UnknownOption(format!("-{option}"))),
            Arg::Value(word) => {
                return Err(ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()));
            }
        }
    }
    let config = match config {
        Some(path) => path,
        None => PathBuf::from(DEFAULT_CONFIG_PATH),
    };
    Ok(HostCommand::Github(GithubArgs { config }))
}

fn parse_watch(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    let mut data_dir = None;
    while let Some(arg) = parser.next()? {
        match arg {
            Arg::Long("help") | Arg::Short('h') => return Ok(HostCommand::Help(HelpTopic::Watch)),
            Arg::Long("data-dir") => once(&mut data_dir, "--data-dir", PathBuf::from(parser.value()?))?,
            Arg::Long(option) => return Err(ArgError::UnknownOption(format!("--{option}"))),
            Arg::Short(option) => return Err(ArgError::UnknownOption(format!("-{option}"))),
            Arg::Value(word) => {
                return Err(ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()));
            }
        }
    }
    let data_dir = match data_dir {
        Some(path) => path,
        None => PathBuf::from(DEFAULT_DATA_DIR),
    };
    Ok(HostCommand::Watch(WatchArgs { data_dir }))
}

fn parse_images(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    match parser.next()? {
        Some(Arg::Value(sub)) if sub == "list" => parse_images_list(parser),
        Some(Arg::Value(sub)) if sub == "delete" => parse_images_delete(parser),
        Some(Arg::Value(sub)) if sub == "push" => parse_images_sync(parser, false),
        Some(Arg::Value(sub)) if sub == "pull" => parse_images_sync(parser, true),
        Some(Arg::Value(sub)) if sub == "gc" => parse_images_gc(parser),
        Some(Arg::Value(sub)) => Err(ArgError::UnknownImagesSubcommand(sub.to_string_lossy().into_owned())),
        Some(Arg::Long("help") | Arg::Short('h')) => Ok(HostCommand::Help(HelpTopic::Images)),
        Some(Arg::Long(option)) => Err(ArgError::UnknownOption(format!("--{option}"))),
        Some(Arg::Short(option)) => Err(ArgError::UnknownOption(format!("-{option}"))),
        None => Err(ArgError::MissingImagesSubcommand),
    }
}

fn parse_images_list(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    let mut os = None;
    let mut data_dir = None;
    let mut remote = None;
    let mut config = None;
    while let Some(arg) = parser.next()? {
        match arg {
            Arg::Long("help") | Arg::Short('h') => return Ok(HostCommand::Help(HelpTopic::Images)),
            Arg::Long("os") => once(&mut os, "--os", parse_os_flag(parser)?)?,
            Arg::Long("data-dir") => once(&mut data_dir, "--data-dir", path_value(parser, "--data-dir")?)?,
            Arg::Long("remote") => once(&mut remote, "--remote", ())?,
            Arg::Long("config") => once(&mut config, "--config", path_value(parser, "--config")?)?,
            Arg::Long(option) => return Err(ArgError::UnknownOption(format!("--{option}"))),
            Arg::Short(option) => return Err(ArgError::UnknownOption(format!("-{option}"))),
            Arg::Value(word) => {
                return Err(ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()));
            }
        }
    }
    if remote.is_some() {
        if data_dir.is_some() {
            return Err(ArgError::IncompatibleOption {
                option: "--data-dir",
                other: "--remote",
                fix: "remove --data-dir when listing remote S3 images, or remove --remote to list local images.",
            });
        }
        let config = config.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
        return Ok(HostCommand::Images(ImagesArgs::ListRemote { os, config }));
    }
    if config.is_some() {
        return Err(ArgError::IncompatibleOption {
            option: "--config",
            other: "local `images list`",
            fix: "pass --remote alongside --config PATH to list remote S3 images.",
        });
    }
    let data_dir = data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
    Ok(HostCommand::Images(ImagesArgs::List { os, data_dir }))
}

fn parse_images_delete(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    let mut raw_target: Option<String> = None;
    let mut data_dir = None;
    let mut remote = None;
    let mut config = None;
    while let Some(arg) = parser.next()? {
        match arg {
            Arg::Long("help") | Arg::Short('h') => return Ok(HostCommand::Help(HelpTopic::Images)),
            Arg::Long("data-dir") => once(&mut data_dir, "--data-dir", path_value(parser, "--data-dir")?)?,
            Arg::Long("remote") => once(&mut remote, "--remote", ())?,
            Arg::Long("config") => once(&mut config, "--config", path_value(parser, "--config")?)?,
            Arg::Long(option) => return Err(ArgError::UnknownOption(format!("--{option}"))),
            Arg::Short(option) => return Err(ArgError::UnknownOption(format!("-{option}"))),
            Arg::Value(word) => {
                if raw_target.is_some() {
                    return Err(ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()));
                }
                let text = word.into_string().map_err(|raw| ArgError::NotText {
                    option: "<os>/<name>[:<version>]",
                    value: raw.to_string_lossy().into_owned(),
                })?;
                raw_target = Some(text);
            }
        }
    }
    let Some(raw_target) = raw_target else {
        return Err(ArgError::MissingImageTarget);
    };
    if remote.is_some() {
        if data_dir.is_some() {
            return Err(ArgError::IncompatibleOption {
                option: "--data-dir",
                other: "--remote",
                fix: "remove --data-dir when deleting remote S3 images, or remove --remote to delete local images.",
            });
        }
        let target = parse_remote_image_target(&raw_target)?;
        let config = config.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
        return Ok(HostCommand::Images(ImagesArgs::DeleteRemote { target, config }));
    }
    if config.is_some() {
        return Err(ArgError::IncompatibleOption {
            option: "--config",
            other: "local `images delete`",
            fix: "pass --remote alongside --config PATH to delete remote S3 manifests.",
        });
    }
    let target = parse_image_target(&raw_target)?;
    let data_dir = data_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
    Ok(HostCommand::Images(ImagesArgs::Delete { target, data_dir }))
}

fn parse_images_sync(parser: &mut lexopt::Parser, is_pull: bool) -> Result<HostCommand, ArgError> {
    let mut target = None;
    let mut config = None;
    let mut data_dir = None;
    let mut force = None;
    while let Some(arg) = parser.next()? {
        match arg {
            Arg::Long("help") | Arg::Short('h') => return Ok(HostCommand::Help(HelpTopic::Images)),
            Arg::Long("config") => once(&mut config, "--config", path_value(parser, "--config")?)?,
            Arg::Long("data-dir") => once(&mut data_dir, "--data-dir", path_value(parser, "--data-dir")?)?,
            Arg::Long("force") if !is_pull => once(&mut force, "--force", ())?,
            Arg::Long(option) => return Err(ArgError::UnknownOption(format!("--{option}"))),
            Arg::Short(option) => return Err(ArgError::UnknownOption(format!("-{option}"))),
            Arg::Value(word) => {
                if target.is_some() {
                    return Err(ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()));
                }
                let text = word.into_string().map_err(|raw| ArgError::NotText {
                    option: "<os>/<name>",
                    value: raw.to_string_lossy().into_owned(),
                })?;
                let parsed = parse_image_target(&text)?;
                if parsed.version.is_some() {
                    return Err(ArgError::BadImageTarget {
                        raw: text,
                        reason: "push and pull operate on `<os>/<name>` without a `:version` suffix",
                    });
                }
                target = Some(ImageRefTarget {
                    os: parsed.os,
                    name: parsed.name,
                });
            }
        }
    }
    let Some(target) = target else {
        return Err(ArgError::MissingImageTarget);
    };
    let config = config.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
    if is_pull {
        Ok(HostCommand::Images(ImagesArgs::Pull { target, config, data_dir }))
    } else {
        Ok(HostCommand::Images(ImagesArgs::Push {
            target,
            config,
            data_dir,
            force: force.is_some(),
        }))
    }
}

fn parse_images_gc(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    let mut config = None;
    let mut dry_run = None;
    let mut keep_versions = None;
    while let Some(arg) = parser.next()? {
        match arg {
            Arg::Long("help") | Arg::Short('h') => return Ok(HostCommand::Help(HelpTopic::Images)),
            Arg::Long("config") => once(&mut config, "--config", path_value(parser, "--config")?)?,
            Arg::Long("dry-run") => once(&mut dry_run, "--dry-run", ())?,
            Arg::Long("keep-versions") => {
                let text = text_value(parser, "--keep-versions")?;
                match text.parse::<u32>() {
                    Ok(n) if (1..=1000).contains(&n) => once(&mut keep_versions, "--keep-versions", n)?,
                    Ok(_) | Err(_) => return Err(ArgError::BadKeepVersions(text)),
                }
            }
            Arg::Long(option) => return Err(ArgError::UnknownOption(format!("--{option}"))),
            Arg::Short(option) => return Err(ArgError::UnknownOption(format!("-{option}"))),
            Arg::Value(word) => {
                return Err(ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()));
            }
        }
    }
    let config = config.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
    Ok(HostCommand::Images(ImagesArgs::Gc {
        config,
        dry_run: dry_run.is_some(),
        keep_versions,
    }))
}

fn parse_os_flag(parser: &mut lexopt::Parser) -> Result<GuestOs, ArgError> {
    let text = text_value(parser, "--os")?;
    GuestOs::parse(&text).ok_or(ArgError::BadOs(text))
}

fn split_os_and_rest<'a>(raw: &'a str, expected_fmt: &'static str) -> Result<(GuestOs, &'a str), ArgError> {
    let Some((os_str, rest)) = raw.split_once('/') else {
        return Err(ArgError::BadImageTarget {
            raw: raw.to_owned(),
            reason: expected_fmt,
        });
    };
    let Some(os) = GuestOs::parse(os_str) else {
        return Err(ArgError::BadImageTarget {
            raw: raw.to_owned(),
            reason: "os must be exact lowercase 'linux' or 'windows'",
        });
    };
    if rest.contains('/') {
        return Err(ArgError::BadImageTarget {
            raw: raw.to_owned(),
            reason: "unexpected extra '/' in image target",
        });
    }
    Ok((os, rest))
}

fn parse_remote_image_target(raw: &str) -> Result<RemoteImageTarget, ArgError> {
    let (os, rest) = split_os_and_rest(raw, "expected '<os>/<name>' or '<os>/<name>:<version-id>'")?;
    let (name_str, version_id) = match rest.split_once(':') {
        Some((name_part, ver_part)) => {
            let valid = !ver_part.is_empty()
                && ver_part.len() <= 64
                && ver_part != "."
                && ver_part != ".."
                && ver_part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            if !valid {
                return Err(ArgError::BadImageTarget {
                    raw: raw.to_owned(),
                    reason: "remote version id must be a non-empty UUIDv7 (ASCII letters, digits, '-', '_')",
                });
            }
            (name_part, Some(ver_part.to_owned()))
        }
        None => (rest, None),
    };
    let name = ImageName::new(name_str)?;
    Ok(RemoteImageTarget { os, name, version_id })
}

/// Strictly parses `<os>/<name>[:<version>]`:
/// exact lowercase `linux`/`windows`, valid `ImageName` (refusing `base`), and optional plain
/// positive integer version >= 1 (no leading zeros, no `+` sign).
fn parse_image_target(raw: &str) -> Result<ImageTarget, ArgError> {
    let (os, rest) = split_os_and_rest(raw, "expected '<os>/<name>' or '<os>/<name>:<version>'")?;
    let (name_str, version) = match rest.split_once(':') {
        Some((name_part, ver_part)) => {
            let valid_digits = !ver_part.is_empty() && !ver_part.starts_with('0') && ver_part.bytes().all(|b| b.is_ascii_digit());
            if !valid_digits {
                return Err(ArgError::BadImageTarget {
                    raw: raw.to_owned(),
                    reason: "version must be a plain positive integer from 1 up (no leading zeros or '+')",
                });
            }
            let parsed = match ver_part.parse::<u64>() {
                Ok(n) if n >= 1 => n,
                Ok(_) | Err(_) => {
                    return Err(ArgError::BadImageTarget {
                        raw: raw.to_owned(),
                        reason: "version must be a plain positive integer from 1 up",
                    });
                }
            };
            (name_part, Some(parsed))
        }
        None => (rest, None),
    };
    let name = ImageName::new(name_str)?;
    Ok(ImageTarget { os, name, version })
}

fn parse_run(parser: &mut lexopt::Parser) -> Result<HostCommand, ArgError> {
    let mut os = None;
    let mut start_from = None;
    let mut script = None;
    let mut save_as = None;
    let mut timeout_minutes = None;
    let mut files = None;
    let mut machine_id = None;
    let mut data_dir = None;
    let mut no_jailer = None;
    while let Some(arg) = parser.next()? {
        match arg {
            Arg::Long("help") | Arg::Short('h') => return Ok(HostCommand::Help(HelpTopic::Run)),
            Arg::Long("os") => once(&mut os, "--os", parse_os_flag(parser)?)?,
            Arg::Long("start-from") => {
                let text = text_value(parser, "--start-from")?;
                let value = if text == "base" { StartFrom::Base } else { StartFrom::Image(ImageName::new(&text)?) };
                once(&mut start_from, "--start-from", value)?;
            }
            Arg::Long("script") => once(&mut script, "--script", path_value(parser, "--script")?)?,
            Arg::Long("save-as") => {
                let text = text_value(parser, "--save-as")?;
                let name = ImageName::new(&text)?;
                once(&mut save_as, "--save-as", name)?;
            }
            Arg::Long("timeout") => {
                let text = text_value(parser, "--timeout")?;
                match text.parse::<u32>() {
                    Ok(minutes) if minutes >= 1 => once(&mut timeout_minutes, "--timeout", minutes)?,
                    Ok(_) | Err(_) => return Err(ArgError::BadTimeout(text)),
                }
            }
            Arg::Long("files") => once(&mut files, "--files", path_value(parser, "--files")?)?,
            Arg::Long("machine-id") => once(&mut machine_id, "--machine-id", path_value(parser, "--machine-id")?)?,
            Arg::Long("data-dir") => once(&mut data_dir, "--data-dir", path_value(parser, "--data-dir")?)?,
            Arg::Long("no-jailer") => once(&mut no_jailer, "--no-jailer", ())?,
            Arg::Long(option) => return Err(ArgError::UnknownOption(format!("--{option}"))),
            Arg::Short(option) => return Err(ArgError::UnknownOption(format!("-{option}"))),
            Arg::Value(word) => {
                return Err(ArgError::UnexpectedArgument(word.to_string_lossy().into_owned()));
            }
        }
    }

    let os = match os {
        Some(value) => value,
        None => return Err(ArgError::Missing("--os")),
    };
    let start_from = match start_from {
        Some(value) => value,
        None => return Err(ArgError::Missing("--start-from")),
    };
    let script = match script {
        Some(value) => value,
        None => return Err(ArgError::Missing("--script")),
    };
    let data_dir = match data_dir {
        Some(path) => path,
        None => PathBuf::from(DEFAULT_DATA_DIR),
    };

    Ok(HostCommand::Run(RunArgs {
        os,
        start_from,
        script,
        save_as,
        timeout_minutes,
        files,
        machine_id,
        data_dir,
        use_jailer: no_jailer.is_none(),
    }))
}

fn path_value(parser: &mut lexopt::Parser, option: &'static str) -> Result<PathBuf, ArgError> {
    let raw = parser.value()?;
    if raw.is_empty() {
        return Err(ArgError::EmptyPath(option));
    }
    Ok(PathBuf::from(raw))
}

/// The value after an option, as text. A value that is not valid text is an error that names the option.
fn text_value(parser: &mut lexopt::Parser, option: &'static str) -> Result<String, ArgError> {
    parser.value()?.into_string().map_err(|value| ArgError::NotText {
        option,
        value: value.to_string_lossy().into_owned(),
    })
}

/// Stores the value of an option; a second value for the same option is an error.
fn once<T>(slot: &mut Option<T>, option: &'static str, value: T) -> Result<(), ArgError> {
    if slot.is_some() {
        return Err(ArgError::Repeated(option));
    }
    *slot = Some(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message_of(words: &[&str]) -> String {
        parse(words.iter().copied()).map_or_else(|e| e.to_string(), |_| String::from("parsed"))
    }

    fn expect_run(words: &[&str]) -> Result<RunArgs, String> {
        let HostCommand::Run(args) = parse(words.iter().copied()).map_err(|e| e.to_string())? else {
            return Err(format!("expected Run for {words:?}"));
        };
        Ok(args)
    }

    fn expect_github(words: &[&str]) -> Result<GithubArgs, String> {
        let HostCommand::Github(args) = parse(words.iter().copied()).map_err(|e| e.to_string())? else {
            return Err(format!("expected Github for {words:?}"));
        };
        Ok(args)
    }

    fn expect_watch(words: &[&str]) -> Result<WatchArgs, String> {
        let HostCommand::Watch(args) = parse(words.iter().copied()).map_err(|e| e.to_string())? else {
            return Err(format!("expected Watch for {words:?}"));
        };
        Ok(args)
    }

    fn expect_images(words: &[&str]) -> Result<ImagesArgs, String> {
        let HostCommand::Images(args) = parse(words.iter().copied()).map_err(|e| e.to_string())? else {
            return Err(format!("expected Images for {words:?}"));
        };
        Ok(args)
    }

    fn expect_base(words: &[&str]) -> Result<BaseArgs, String> {
        let HostCommand::Base(args) = parse(words.iter().copied()).map_err(|e| e.to_string())? else {
            return Err(format!("expected Base for {words:?}"));
        };
        Ok(args)
    }

    // The least a run needs: OS, where to start from, and the script. Everything else has its default.
    #[test]
    fn minimal_command_uses_the_defaults() -> Result<(), String> {
        let args = expect_run(&["run", "--os", "linux", "--start-from", "base", "--script", "job.sh"])?;
        assert_eq!(args.os, GuestOs::Linux);
        assert_eq!(args.start_from, StartFrom::Base);
        assert_eq!(args.script, PathBuf::from("job.sh"));
        assert_eq!(args.save_as, None);
        assert_eq!(args.timeout_minutes, None);
        assert_eq!(args.files, None);
        assert_eq!(args.machine_id, None);
        assert_eq!(args.data_dir, PathBuf::from("/var/lib/rask"));
        assert!(args.use_jailer);
        Ok(())
    }

    // `github` uses /etc/rask/host.json by default and accepts --config PATH.
    #[test]
    fn github_command_parses_default_and_custom_config() -> Result<(), String> {
        assert_eq!(expect_github(&["github"])?.config, PathBuf::from("/etc/rask/host.json"));
        assert_eq!(expect_github(&["github", "--config", "local.json"])?.config, PathBuf::from("local.json"));
        Ok(())
    }

    // Every option together, with `--opt=value` for some of them, including `--os windows`.
    #[test]
    fn full_command_is_read_completely() -> Result<(), String> {
        let args = expect_run(&[
            "run", "--os=windows", "--start-from", "win-client", "--script=job.ps1", "--save-as", "win-client",
            "--timeout", "30", "--files", "fixtures/job", "--machine-id=custom.id", "--data-dir", "build", "--no-jailer",
        ])?;
        assert_eq!(args.os, GuestOs::Windows);
        assert_eq!(args.start_from, StartFrom::Image(ImageName::new("win-client").map_err(|e| e.to_string())?));
        assert_eq!(args.save_as, Some(ImageName::new("win-client").map_err(|e| e.to_string())?));
        assert_eq!(args.timeout_minutes, Some(30));
        assert_eq!(args.files, Some(PathBuf::from("fixtures/job")));
        assert_eq!(args.machine_id, Some(PathBuf::from("custom.id")));
        assert_eq!(args.data_dir, PathBuf::from("build"));
        assert!(!args.use_jailer);
        Ok(())
    }

    // Each wrong command line gets a message that names the option or word, and says how to fix it.
    #[test]
    fn wrong_command_lines_say_what_is_wrong() {
        let cases: [(&[&str], &str); 20] = [
            (&[], "no command given"),
            (&["build"], "unknown command 'build'"),
            (&["--unknown"], "unknown option '--unknown'"),
            (&["run", "--start-from", "base", "--script", "j.sh"], "--os is required"),
            (&["run", "--os"], "--os needs a value"),
            (&["run", "--os", "macos", "--start-from", "base", "--script", "j.sh"], "--os 'macos' is not valid"),
            (&["run", "--os", "Linux", "--start-from", "base", "--script", "j.sh"], "--os 'Linux' is not valid"),
            (&["run", "--os", "linux", "--os", "windows", "--start-from", "base", "--script", "j.sh"], "--os is given twice"),
            (&["run", "--os", "linux", "--script", "j.sh"], "--start-from is required"),
            (&["run", "--os", "linux", "--start-from", "base"], "--script is required"),
            (&["run", "--os", "linux", "--start-from"], "--start-from needs a value"),
            (&["run", "--os", "linux", "--start-from", "base", "--start-from", "base"], "--start-from is given twice"),
            (&["run", "--os", "linux", "--start-from", "base", "--script", "j.sh", "--timeout", "0"], "--timeout '0'"),
            (&["run", "--os", "linux", "--start-from", "base", "--script", "j.sh", "--timeout", "abc"], "--timeout 'abc'"),
            (&["run", "--os", "linux", "--start-from", "base", "--script", "j.sh", "--save-as", "base"], "'base' means the base"),
            (&["run", "--os", "linux", "--start-from", "base", "--script", "j.sh", "--files", ""], "--files must not be empty"),
            (&["run", "--os", "linux", "--start-from", "base", "--script", "j.sh", "--files", "a", "--files", "b"], "--files is given twice"),
            (&["run", "--os", "linux", "--start-from", "base", "--script", "j.sh", "--machine-id", ""], "--machine-id must not be empty"),
            (&["run", "--os", "linux", "--start-from", "base", "--script", "j.sh", "--machine-id", "a", "--machine-id", "b"], "--machine-id is given twice"),
            (&["run", "--os", "linux", "--start-from", "base", "--script", "j.sh", "--fast"], "unknown option '--fast'"),
        ];
        for (words, expected) in cases {
            let message = message_of(words);
            assert!(message.starts_with("ERROR: "), "{words:?}: {message}");
            assert!(message.contains(expected), "{words:?}: {message}");
        }
    }

    // An extra word with no option in front of it is refused, not ignored.
    #[test]
    fn a_stray_word_is_refused() {
        let message = message_of(&["run", "--os", "linux", "--start-from", "base", "--script", "j.sh", "extra"]);
        assert!(message.contains("unexpected word 'extra'"), "{message}");
    }

    // `watch` uses `/var/lib/rask` by default and accepts `--data-dir`.
    #[test]
    fn watch_command_parses_default_and_custom_data_dir() -> Result<(), String> {
        assert_eq!(expect_watch(&["watch"])?.data_dir, PathBuf::from(DEFAULT_DATA_DIR));
        assert_eq!(expect_watch(&["watch", "--data-dir", "/srv/rask"])?.data_dir, PathBuf::from("/srv/rask"));
        Ok(())
    }

    // `images list` and `images delete` parse valid options/targets and reject malformed ones strictly.
    #[test]
    fn images_command_parses_list_and_delete_and_rejects_bad_targets() -> Result<(), String> {
        assert_eq!(
            expect_images(&["images", "list"])?,
            ImagesArgs::List { os: None, data_dir: PathBuf::from(DEFAULT_DATA_DIR) }
        );
        assert_eq!(
            expect_images(&["images", "list", "--os", "windows", "--data-dir", "/srv/rask"])?,
            ImagesArgs::List { os: Some(GuestOs::Windows), data_dir: PathBuf::from("/srv/rask") }
        );
        assert_eq!(
            expect_images(&["images", "delete", "linux/unity-6000"])?,
            ImagesArgs::Delete {
                target: ImageTarget { os: GuestOs::Linux, name: ImageName::new("unity-6000").map_err(|e| e.to_string())?, version: None },
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            }
        );
        assert_eq!(
            expect_images(&["images", "delete", "--data-dir", "build", "windows/win-client:12"])?,
            ImagesArgs::Delete {
                target: ImageTarget { os: GuestOs::Windows, name: ImageName::new("win-client").map_err(|e| e.to_string())?, version: Some(12) },
                data_dir: PathBuf::from("build"),
            }
        );

        let bad_cases: [(&[&str], &str); 14] = [
            (&["images"], "missing images subcommand"),
            (&["images", "prune"], "unknown images subcommand 'prune'"),
            (&["images", "list", "--os", "macos"], "--os 'macos' is not valid"),
            (&["images", "list", "extra"], "unexpected word 'extra'"),
            (&["images", "delete"], "missing image target"),
            (&["images", "delete", "unity-6000"], "expected '<os>/<name>'"),
            (&["images", "delete", "Linux/unity-6000"], "exact lowercase 'linux' or 'windows'"),
            (&["images", "delete", "macos/unity-6000"], "exact lowercase 'linux' or 'windows'"),
            (&["images", "delete", "linux/base"], "'base' means the base"),
            (&["images", "delete", "linux/a/b"], "unexpected extra '/'"),
            (&["images", "delete", "linux/unity:0"], "plain positive integer"),
            (&["images", "delete", "linux/unity:01"], "plain positive integer"),
            (&["images", "delete", "linux/unity:+1"], "plain positive integer"),
            (&["images", "delete", "linux/unity:1", "extra"], "unexpected word 'extra'"),
        ];
        for (words, expected) in bad_cases {
            let msg = message_of(words);
            assert!(msg.starts_with("ERROR: "), "{words:?}: {msg}");
            assert!(msg.contains(expected), "{words:?}: expected '{expected}' in '{msg}'");
        }
        Ok(())
    }

    // `base build` and `base activate` parse Linux/Windows flags cleanly and reject cross-OS or malformed options.
    #[test]
    fn base_command_parses_build_and_activate_and_rejects_bad_inputs() -> Result<(), String> {
        assert_eq!(
            expect_base(&["base", "build", "--os", "linux", "--tarball", "ubuntu.tar.gz"])?,
            BaseArgs::Build(BaseBuildArgs {
                os: GuestOs::Linux,
                source: BaseBuildSource::Linux { tarball: PathBuf::from("ubuntu.tar.gz"), snapshot: None },
                runner: None,
                init_bin: None,
                data_dir: PathBuf::from(DEFAULT_DATA_DIR),
                skip_activate: false,
            })
        );
        assert_eq!(
            expect_base(&[
                "base", "build", "--os=linux", "--tarball=ubuntu.tar.gz", "--snapshot=20261130T000000Z",
                "--runner", "runner.tar.gz", "--init-bin", "rask-init-linux", "--data-dir", "build", "--skip-activate",
            ])?,
            BaseArgs::Build(BaseBuildArgs {
                os: GuestOs::Linux,
                source: BaseBuildSource::Linux { tarball: PathBuf::from("ubuntu.tar.gz"), snapshot: Some(String::from("20261130T000000Z")) },
                runner: Some(PathBuf::from("runner.tar.gz")),
                init_bin: Some(PathBuf::from("rask-init-linux")),
                data_dir: PathBuf::from("build"),
                skip_activate: true,
            })
        );
        assert_eq!(
            expect_base(&[
                "base", "build", "--os", "windows", "--iso", "win2025.iso", "--virtio-iso", "virtio.iso",
                "--git-installer", "git.exe", "--runner", "runner.zip", "--init-bin", "rask-init-windows.exe",
                "--timeout", "90", "--data-dir", "build", "--skip-activate",
            ])?,
            BaseArgs::Build(BaseBuildArgs {
                os: GuestOs::Windows,
                source: BaseBuildSource::Windows {
                    iso: PathBuf::from("win2025.iso"),
                    virtio_iso: Some(PathBuf::from("virtio.iso")),
                    git_installer: Some(PathBuf::from("git.exe")),
                    timeout_minutes: 90,
                },
                runner: Some(PathBuf::from("runner.zip")),
                init_bin: Some(PathBuf::from("rask-init-windows.exe")),
                data_dir: PathBuf::from("build"),
                skip_activate: true,
            })
        );
        assert_eq!(
            expect_base(&["base", "activate", "--data-dir", "build", "linux/ubuntu-24.04-20261130T215000Z"])?,
            BaseArgs::Activate {
                target: BaseTarget { os: GuestOs::Linux, name: String::from("ubuntu-24.04-20261130T215000Z") },
                data_dir: PathBuf::from("build"),
            }
        );

        let bad_cases: [(&[&str], &str); 21] = [
            (&["base"], "missing base subcommand"),
            (&["base", "delete"], "unknown base subcommand 'delete'"),
            (&["base", "build"], "--os is required"),
            (&["base", "build", "--os", "linux"], "--tarball is required"),
            (&["base", "build", "--os", "windows"], "--iso is required"),
            (&["base", "build", "--os", "linux", "--tarball", "u.tgz", "--iso", "w.iso"], "option --iso cannot be used with `--os linux`"),
            (&["base", "build", "--os", "linux", "--tarball", "u.tgz", "--virtio-iso", "v.iso"], "option --virtio-iso cannot be used with `--os linux`"),
            (&["base", "build", "--os", "linux", "--tarball", "u.tgz", "--git-installer", "g.exe"], "option --git-installer cannot be used with `--os linux`"),
            (&["base", "build", "--os", "linux", "--tarball", "u.tgz", "--timeout", "30"], "option --timeout cannot be used with `--os linux`"),
            (&["base", "build", "--os", "windows", "--iso", "w.iso", "--tarball", "u.tgz"], "option --tarball cannot be used with `--os windows`"),
            (&["base", "build", "--os", "windows", "--iso", "w.iso", "--snapshot", "20261130T000000Z"], "option --snapshot cannot be used with `--os windows`"),
            (&["base", "build", "--os", "linux", "--tarball", "u.tgz", "--snapshot", "2026-11-30"], "--snapshot '2026-11-30' is malformed"),
            (&["base", "build", "--os", "linux", "--tarball", "u.tgz", "--snapshot", "20261330T000000Z"], "--snapshot '20261330T000000Z' is malformed"),
            (&["base", "build", "--os", "windows", "--iso", "w.iso", "--timeout", "0"], "--timeout '0'"),
            (&["base", "build", "--os", "windows", "--iso", "w.iso", "--timeout", "1441"], "--timeout '1441'"),
            (&["base", "activate"], "missing base target"),
            (&["base", "activate", "ubuntu-24.04"], "expected '<os>/<name>'"),
            (&["base", "activate", "Linux/ubuntu-24.04"], "exact lowercase 'linux' or 'windows'"),
            (&["base", "activate", "linux/../evil"], "unexpected extra '/'"),
            (&["base", "activate", "linux/.hidden"], "must not start with '.'"),
            (&["base", "activate", "linux/bad name"], "ASCII letters, digits"),
        ];
        for (words, expected) in bad_cases {
            let msg = message_of(words);
            assert!(msg.starts_with("ERROR: "), "{words:?}: {msg}");
            assert!(msg.contains(expected), "{words:?}: expected '{expected}' in '{msg}'");
        }
        Ok(())
    }

    // `--help`, `-h`, `help <command>`, `<command> --help`, and `--version`/`-V` all work cleanly.
    #[test]
    fn help_and_version_flags_parse_across_commands() -> Result<(), String> {
        let help_cases: [(&[&str], HelpTopic); 20] = [
            (&["--help"], HelpTopic::TopLevel),
            (&["-h"], HelpTopic::TopLevel),
            (&["help"], HelpTopic::TopLevel),
            (&["help", "help"], HelpTopic::TopLevel),
            (&["help", "--help"], HelpTopic::TopLevel),
            (&["help", "run"], HelpTopic::Run),
            (&["help", "github"], HelpTopic::Github),
            (&["help", "watch"], HelpTopic::Watch),
            (&["help", "images"], HelpTopic::Images),
            (&["help", "base"], HelpTopic::Base),
            (&["run", "--help"], HelpTopic::Run),
            (&["run", "-h"], HelpTopic::Run),
            (&["github", "--help"], HelpTopic::Github),
            (&["watch", "--help"], HelpTopic::Watch),
            (&["images", "--help"], HelpTopic::Images),
            (&["images", "list", "--help"], HelpTopic::Images),
            (&["images", "delete", "--help"], HelpTopic::Images),
            (&["base", "--help"], HelpTopic::Base),
            (&["base", "build", "--help"], HelpTopic::Base),
            (&["base", "activate", "--help"], HelpTopic::Base),
        ];
        for (words, expected_topic) in help_cases {
            let HostCommand::Help(topic) = parse(words.iter().copied()).map_err(|e| format!("{words:?}: {e}"))? else {
                return Err(format!("expected Help for {words:?}"));
            };
            assert_eq!(topic, expected_topic, "{words:?}");
            assert!(!topic.text().is_empty(), "{words:?}");
        }

        for words in [&["--version"][..], &["-V"][..]] {
            let HostCommand::Version = parse(words.iter().copied()).map_err(|e| format!("{words:?}: {e}"))? else {
                return Err(format!("expected Version for {words:?}"));
            };
        }
        assert!(VERSION_LINE.starts_with("rask-host "));

        let bad_cases: [(&[&str], &str); 4] = [
            (&["--version", "extra"], "unexpected argument 'extra' after `--version`"),
            (&["-V", "--verbose"], "unknown option '--verbose'"),
            (&["help", "unknown"], "unknown command 'unknown'"),
            (&["help", "run", "extra"], "unexpected argument 'extra' after `help`"),
        ];
        for (words, expected) in bad_cases {
            let msg = message_of(words);
            assert!(msg.starts_with("ERROR: "), "{words:?}: {msg}");
            assert!(msg.contains(expected), "{words:?}: expected '{expected}' in '{msg}'");
        }
        Ok(())
    }

    // S3 remote CLI commands (`images list|delete --remote`, `images push|pull|gc`, `base push|pull`)
    // parse cleanly and reject incompatible option combinations.
    #[test]
    fn s3_remote_images_and_base_commands_parse_and_validate() -> Result<(), String> {
        assert_eq!(
            expect_images(&["images", "list", "--remote", "--os", "linux", "--config", "s3.json"])?,
            ImagesArgs::ListRemote {
                os: Some(GuestOs::Linux),
                config: PathBuf::from("s3.json"),
            }
        );
        assert_eq!(
            expect_images(&["images", "delete", "--remote", "--config", "s3.json", "linux/client:01930000-0000-7000-8000-000000000001"])?,
            ImagesArgs::DeleteRemote {
                target: RemoteImageTarget {
                    os: GuestOs::Linux,
                    name: ImageName::new("client").map_err(|e| e.to_string())?,
                    version_id: Some(String::from("01930000-0000-7000-8000-000000000001")),
                },
                config: PathBuf::from("s3.json"),
            }
        );
        assert_eq!(
            expect_images(&["images", "push", "linux/client", "--config", "s3.json", "--data-dir", "build", "--force"])?,
            ImagesArgs::Push {
                target: ImageRefTarget {
                    os: GuestOs::Linux,
                    name: ImageName::new("client").map_err(|e| e.to_string())?,
                },
                config: PathBuf::from("s3.json"),
                data_dir: Some(PathBuf::from("build")),
                force: true,
            }
        );
        assert_eq!(
            expect_images(&["images", "pull", "windows/win-client"])?,
            ImagesArgs::Pull {
                target: ImageRefTarget {
                    os: GuestOs::Windows,
                    name: ImageName::new("win-client").map_err(|e| e.to_string())?,
                },
                config: PathBuf::from(DEFAULT_CONFIG_PATH),
                data_dir: None,
            }
        );
        assert_eq!(
            expect_images(&["images", "gc", "--config", "s3.json", "--dry-run", "--keep-versions", "3"])?,
            ImagesArgs::Gc {
                config: PathBuf::from("s3.json"),
                dry_run: true,
                keep_versions: Some(3),
            }
        );
        assert_eq!(
            expect_base(&["base", "push", "linux/ubuntu-24.04-20261204", "--config", "s3.json", "--force"])?,
            BaseArgs::Push {
                target: BaseTarget {
                    os: GuestOs::Linux,
                    name: String::from("ubuntu-24.04-20261204"),
                },
                config: PathBuf::from("s3.json"),
                data_dir: None,
                force: true,
            }
        );
        assert_eq!(
            expect_base(&["base", "pull", "linux/ubuntu-24.04-20261204", "--skip-activate"])?,
            BaseArgs::Pull {
                target: BaseTarget {
                    os: GuestOs::Linux,
                    name: String::from("ubuntu-24.04-20261204"),
                },
                config: PathBuf::from(DEFAULT_CONFIG_PATH),
                data_dir: None,
                skip_activate: true,
            }
        );

        for (words, expected) in [
            (&["images", "list", "--remote", "--data-dir", "build"][..], "cannot be combined"),
            (&["images", "list", "--config", "s3.json"][..], "cannot be combined"),
            (&["images", "delete", "--remote", "--data-dir", "build", "linux/c"][..], "cannot be combined"),
            (&["images", "delete", "--config", "s3.json", "linux/c"][..], "cannot be combined"),
            (&["images", "push", "linux/c:1"][..], "without a `:version` suffix"),
            (&["images", "gc", "--keep-versions", "0"][..], "--keep-versions '0'"),
            (&["base", "push", "linux/u", "--skip-activate"][..], "unknown option '--skip-activate'"),
        ] {
            let msg = message_of(words);
            assert!(msg.starts_with("ERROR: "), "{words:?}: {msg}");
            assert!(msg.contains(expected), "{words:?}: expected '{expected}' in '{msg}'");
        }
        Ok(())
    }
}
