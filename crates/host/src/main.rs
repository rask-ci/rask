//! `rask-host`: the host program. Commands: `run` (manual local run),
//! `github` (GitHub polling mode), `watch` (stuck-VM watchdog),
//! `images` (`list` / `delete`), and `base` (`build` / `activate`).
//!
//! Exit codes: 0 the job passed, 1 the job failed (the customer's problem), 2 the command line is wrong,
//! 3 something in Rask or the machine is wrong (a check failed, or the VM gave no result).

mod args;
mod base_build;
mod config;
mod github;
mod github_loop;
mod image_name;
mod images;
mod labels;
mod log;
mod network;
mod os;
mod os_sys;
mod qemu;
mod resources;
mod result;
mod run;
#[cfg(feature = "s3")]
mod s3_auth;
#[cfg(feature = "s3")]
mod s3_client;
#[cfg(feature = "s3")]
mod s3_sync;
mod setup;
mod slots;
mod storage;
mod util;

use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use args::{BaseArgs, GithubArgs, HostCommand, ImagesArgs, RunArgs, WatchArgs};
use result::JobResult;

/// Where the kernel lists the network devices.
const NET_DIR: &str = "/sys/class/net";

/// Named CLI exit outcomes for `rask-host`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostExit {
    Success = 0,
    JobFailed = 1,
    Usage = 2,
    HostFailed = 3,
}

impl From<HostExit> for ExitCode {
    fn from(exit: HostExit) -> Self {
        ExitCode::from(exit as u8)
    }
}

fn main() -> ExitCode {
    let exit = match args::parse(std::env::args_os().skip(1)) {
        Ok(HostCommand::Run(run_args)) => run_local(&run_args),
        Ok(HostCommand::Github(github_args)) => run_github(&github_args),
        Ok(HostCommand::Watch(watch_args)) => run_watch(&watch_args),
        Ok(HostCommand::Images(images_args)) => run_images(&images_args),
        Ok(HostCommand::Base(base_args)) => run_base(&base_args),
        Ok(HostCommand::Help(topic)) => {
            log::info(format_args!("{}", topic.text()));
            HostExit::Success
        }
        Ok(HostCommand::Version) => {
            log::info(format_args!("{}", args::VERSION_LINE));
            HostExit::Success
        }
        Err(error) => {
            log::err(format_args!("{error}"));
            HostExit::Usage
        }
    };
    ExitCode::from(exit)
}

/// Builds or activates a bare OS base disk under `<data-dir>/bases/<os>/`.
fn run_base(base_args: &BaseArgs) -> HostExit {
    match base_args {
        BaseArgs::Build(build_args) => match base_build::build(build_args) {
            Ok(outcome) => {
                if !base_build::is_namespace_child() {
                    log::info(format_args!("DONE: {}", outcome.disk.display()));
                    if let Some(meta) = &outcome.metadata_file {
                        log::info(format_args!("Metadata: {}", meta.display()));
                    }
                    if outcome.activated {
                        log::info(format_args!("Activated {}/{} as current base.", outcome.os, outcome.name));
                    } else {
                        log::info(format_args!(
                            "Not activated (--skip-activate). To activate later:\n  rask-host base activate {}/{} --data-dir {}",
                            outcome.os,
                            outcome.name,
                            build_args.data_dir.display()
                        ));
                    }
                }
                HostExit::Success
            }
            Err(error) => {
                if !base_build::is_namespace_child() {
                    log::err(format_args!("{error}"));
                }
                HostExit::HostFailed
            }
        },
        BaseArgs::Activate { target, data_dir } => match base_build::activate(data_dir, target.os, &target.name) {
            Ok(disk) => {
                log::info(format_args!("Activated {}/{} ({})", target.os, target.name, disk.display()));
                HostExit::Success
            }
            Err(error) => {
                log::err(format_args!("{error}"));
                HostExit::HostFailed
            }
        },
        #[cfg(feature = "s3")]
        BaseArgs::Push { target, config, data_dir, force } => run_base_push(target, config, data_dir.as_deref(), *force),
        #[cfg(feature = "s3")]
        BaseArgs::Pull {
            target,
            config,
            data_dir,
            skip_activate,
        } => run_base_pull(target, config, data_dir.as_deref(), *skip_activate),
        #[cfg(not(feature = "s3"))]
        BaseArgs::Push { .. } | BaseArgs::Pull { .. } => s3_disabled_error(),
    }
}

#[cfg(not(feature = "s3"))]
fn s3_disabled_error() -> HostExit {
    log::err(format_args!(
        "ERROR: S3 storage support is not enabled in this rask-host build. To fix: rebuild with `cargo build --features s3` or download a release binary."
    ));
    HostExit::HostFailed
}

#[cfg(feature = "s3")]
fn build_s3_client_from_config(config_path: &Path) -> Result<(config::StorageOnlyConfig, s3_client::S3Client), HostExit> {
    let storage_cfg = match config::load_storage_config(config_path) {
        Ok(cfg) => cfg,
        Err(error) => {
            log::err(format_args!("{error}"));
            return Err(HostExit::HostFailed);
        }
    };
    let config::StorageConfig::S3(s3_cfg) = storage_cfg.storage.clone();
    let client = match s3_client::S3Client::new(s3_cfg) {
        Ok(client) => client,
        Err(error) => {
            log::err(format_args!("{error}"));
            return Err(HostExit::HostFailed);
        }
    };
    Ok((storage_cfg, client))
}

#[cfg(feature = "s3")]
fn run_base_push(target: &args::BaseTarget, config_path: &Path, data_dir_override: Option<&Path>, force: bool) -> HostExit {
    let Ok((cfg, client)) = build_s3_client_from_config(config_path) else {
        return HostExit::HostFailed;
    };
    let data_dir = data_dir_override.unwrap_or(cfg.data_dir.as_path());
    match s3_sync::push_base_with_options(&client, data_dir, target.os, &target.name, force) {
        Ok(rep) => {
            log::info(format_args!(
                "Pushed base {}/{} ({} non-zero chunks: {} uploaded, {} deduplicated, {} transferred)",
                target.os,
                target.name,
                rep.total_non_zero_chunks,
                rep.chunks_uploaded,
                rep.chunks_skipped,
                images::format_bytes(rep.bytes_uploaded)
            ));
            HostExit::Success
        }
        Err(error) => {
            log::err(format_args!("{error}"));
            HostExit::HostFailed
        }
    }
}

#[cfg(feature = "s3")]
fn run_base_pull(target: &args::BaseTarget, config_path: &Path, data_dir_override: Option<&Path>, skip_activate: bool) -> HostExit {
    let Ok((cfg, client)) = build_s3_client_from_config(config_path) else {
        return HostExit::HostFailed;
    };
    let data_dir = data_dir_override.unwrap_or(cfg.data_dir.as_path());
    match s3_sync::pull_base(&client, data_dir, target.os, &target.name, skip_activate) {
        Ok((rep, activated)) => {
            log::info(format_args!(
                "Pulled base {}/{} ({} chunks downloaded, {} reused, {} holes punched, {} transferred){}",
                target.os,
                target.name,
                rep.chunks_downloaded,
                rep.chunks_reused,
                rep.holes_punched,
                images::format_bytes(rep.bytes_downloaded),
                if activated { " — activated as current" } else { "" }
            ));
            HostExit::Success
        }
        Err(error) => {
            log::err(format_args!("{error}"));
            HostExit::HostFailed
        }
    }
}

/// Independent stuck-VM watcher: scans `runs/*/resources.json` without taking
/// `.host.lock` and kills any VM cgroup whose deadline has passed. Intended to run on a 1-minute
/// systemd timer or cron job so a frozen `rask-host` cannot leave a VM running forever.
fn run_watch(watch_args: &WatchArgs) -> HostExit {
    if !rustix::process::geteuid().is_root() {
        log::err(format_args!(
            "ERROR: `rask-host watch` must run as root to verify manifests and kill overdue cgroups. To fix: run `rask-host watch` from a root systemd timer or with sudo."
        ));
        return HostExit::HostFailed;
    }
    let now_secs = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(since) => since.as_secs(),
        Err(error) => {
            log::err(format_args!("ERROR: system clock is before 1970: {error}. To fix: check the host clock."));
            return HostExit::HostFailed;
        }
    };
    let runs_dir = watch_args.data_dir.join("runs");
    let entries = match fs::read_dir(&runs_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return HostExit::Success,
        Err(error) => {
            log::err(format_args!("ERROR: cannot read {}: {error}. To fix: check --data-dir and permissions.", runs_dir.display()));
            return HostExit::HostFailed;
        }
    };

    let mut had_error = false;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                log::err(format_args!(
                    "rask-host watch: ERROR: cannot read entry in {}: {error}. To fix: check filesystem health and permissions.",
                    runs_dir.display()
                ));
                had_error = true;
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
                log::err(format_args!("rask-host watch: ERROR: {error}"));
                had_error = true;
                continue;
            }
        };
        if manifest.local_cleaned || now_secs <= manifest.deadline_unix_secs {
            continue;
        }
        log::err(format_args!(
            "rask-host watch: run {} passed deadline {} (now {}); killing cgroup /sys/fs/cgroup/{}",
            manifest.run_id, manifest.deadline_unix_secs, now_secs, manifest.cgroup
        ));
        match network::kill_and_drain_cgroup(&manifest.cgroup) {
            Ok(true) => {}
            Ok(false) => {
                log::err(format_args!(
                    "rask-host watch: ERROR: cgroup /sys/fs/cgroup/{} still has processes after cgroup.kill. To fix: inspect /sys/fs/cgroup/{}/cgroup.procs and terminate the stuck process.",
                    manifest.cgroup, manifest.cgroup
                ));
                had_error = true;
            }
            Err(error) => {
                log::err(format_args!("rask-host watch: ERROR: {error}"));
                had_error = true;
            }
        }
    }
    if had_error { HostExit::HostFailed } else { HostExit::Success }
}

/// Lists or deletes saved images under `<data-dir>`.
fn run_images(images_args: &ImagesArgs) -> HostExit {
    use storage::StorageProvider;
    match images_args {
        ImagesArgs::List { os, data_dir } => {
            let store = storage::LocalBtrfs::new(data_dir.clone());
            match store.list_inventory(*os) {
                Ok(inv) => {
                    log::raw(&images::format_inventory(&inv, data_dir));
                    HostExit::Success
                }
                Err(error) => {
                    log::err(format_args!("{error}"));
                    HostExit::HostFailed
                }
            }
        }
        ImagesArgs::Delete { target, data_dir } => {
            let store = storage::LocalBtrfs::new(data_dir.clone());
            match store.delete_image(target.os, &target.name, target.version) {
                Ok(deleted) => {
                    if let Some(version) = target.version {
                        log::info(format_args!("Deleted {}/{} version v{version}", deleted.os, deleted.name));
                    } else {
                        log::info(format_args!(
                            "Deleted {}/{} ({} version(s) removed)",
                            deleted.os,
                            deleted.name,
                            deleted.deleted_versions.len()
                        ));
                    }
                    HostExit::Success
                }
                Err(error) => {
                    log::err(format_args!("{error}"));
                    HostExit::HostFailed
                }
            }
        }
        #[cfg(feature = "s3")]
        ImagesArgs::ListRemote { os, config } => run_images_list_remote(*os, config),
        #[cfg(feature = "s3")]
        ImagesArgs::DeleteRemote { target, config } => run_images_delete_remote(target, config),
        #[cfg(feature = "s3")]
        ImagesArgs::Push { target, config, data_dir, force } => run_images_push(target, config, data_dir.as_deref(), *force),
        #[cfg(feature = "s3")]
        ImagesArgs::Pull { target, config, data_dir } => run_images_pull(target, config, data_dir.as_deref()),
        #[cfg(feature = "s3")]
        ImagesArgs::Gc {
            config,
            dry_run,
            keep_versions,
        } => run_images_gc(config, *dry_run, *keep_versions),
        #[cfg(not(feature = "s3"))]
        ImagesArgs::ListRemote { .. }
        | ImagesArgs::DeleteRemote { .. }
        | ImagesArgs::Push { .. }
        | ImagesArgs::Pull { .. }
        | ImagesArgs::Gc { .. } => s3_disabled_error(),
    }
}

#[cfg(feature = "s3")]
fn run_images_list_remote(os: Option<os::GuestOs>, config_path: &Path) -> HostExit {
    let Ok((_cfg, client)) = build_s3_client_from_config(config_path) else {
        return HostExit::HostFailed;
    };
    match s3_sync::list_remote_inventory(&client, os) {
        Ok(inv) => {
            log::raw(&s3_sync::format_remote_inventory(&inv));
            HostExit::Success
        }
        Err(error) => {
            log::err(format_args!("{error}"));
            HostExit::HostFailed
        }
    }
}

#[cfg(feature = "s3")]
fn run_images_delete_remote(target: &args::RemoteImageTarget, config_path: &Path) -> HostExit {
    let Ok((_cfg, client)) = build_s3_client_from_config(config_path) else {
        return HostExit::HostFailed;
    };
    match s3_sync::delete_remote_image(&client, target.os, &target.name, target.version_id.as_deref()) {
        Ok(rep) => {
            log::info(format_args!(
                "Deleted remote {}/{} ({} manifest(s) removed; orphaned chunks will be reclaimed by `rask-host images gc` after 24h)",
                rep.os,
                rep.name,
                rep.deleted_version_ids.len()
            ));
            HostExit::Success
        }
        Err(error) => {
            log::err(format_args!("{error}"));
            HostExit::HostFailed
        }
    }
}

#[cfg(feature = "s3")]
fn run_images_push(target: &args::ImageRefTarget, config_path: &Path, data_dir_override: Option<&Path>, force: bool) -> HostExit {
    let Ok((cfg, client)) = build_s3_client_from_config(config_path) else {
        return HostExit::HostFailed;
    };
    let data_dir = data_dir_override.unwrap_or(cfg.data_dir.as_path());
    match s3_sync::push_image_with_options(&client, data_dir, target.os, &target.name, None, None, force, true) {
        Ok(rep) => {
            log::info(format_args!(
                "Pushed {}/{} (local v{}, remote {}, {} non-zero chunks: {} uploaded, {} deduplicated, {} transferred)",
                target.os,
                target.name.as_str(),
                rep.local_version.unwrap_or(0),
                rep.version_id,
                rep.total_non_zero_chunks,
                rep.chunks_uploaded,
                rep.chunks_skipped,
                images::format_bytes(rep.bytes_uploaded)
            ));
            HostExit::Success
        }
        Err(error) => {
            log::err(format_args!("{error}"));
            HostExit::HostFailed
        }
    }
}

#[cfg(feature = "s3")]
fn run_images_pull(target: &args::ImageRefTarget, config_path: &Path, data_dir_override: Option<&Path>) -> HostExit {
    let Ok((cfg, client)) = build_s3_client_from_config(config_path) else {
        return HostExit::HostFailed;
    };
    let data_dir = data_dir_override.unwrap_or(cfg.data_dir.as_path());
    let ensure_space = |needed_bytes: u64| -> Result<(), s3_sync::SyncError> {
        let needed_mib = needed_bytes.div_ceil(1024 * 1024);
        let required_free_mib = cfg.min_free_mib.saturating_add(needed_mib);
        // Re-check `.host.lock` right before eviction so a daemon started during manifest fetch
        // still protects its pinned images.
        if run::try_check_host_lock_held(data_dir) {
            if let Ok(free_mib) = run::available_mib(data_dir)
                && free_mib < required_free_mib
            {
                log::err(format_args!(
                    "rask-host: daemon holds .host.lock; skipping automatic CLI LRU eviction (available {free_mib} MiB < target {required_free_mib} MiB = min_free_mib {} + pull ~{needed_mib} MiB). To fix: free disk space or stop rask-host before pulling if space is tight.",
                    cfg.min_free_mib
                ));
            }
            return Ok(());
        }
        let _evicted = images::evict_lru_synced_images(
            data_dir,
            required_free_mib,
            |os, name| os == target.os && name == &target.name,
            || run::available_mib(data_dir),
        );
        if let Ok(free_mib) = run::available_mib(data_dir)
            && free_mib < required_free_mib
        {
            return Err(s3_sync::SyncError::InsufficientSpace {
                path: data_dir.to_owned(),
                needed_mib,
                available_mib: free_mib,
                required_free_mib,
            });
        }
        Ok(())
    };
    match s3_sync::pull_image_with_admission(&client, data_dir, target.os, &target.name, Some(cfg.image_versions_keep), ensure_space, None) {
        Ok(s3_sync::PullOutcome::AlreadyUpToDate { version_id, local_version }) => {
            log::info(format_args!(
                "Image {}/{} is already up to date (local v{local_version}, remote {version_id})",
                target.os,
                target.name.as_str()
            ));
            HostExit::Success
        }
        Ok(s3_sync::PullOutcome::LocalUnsyncedNewer {
            local_version_id,
            local_version,
            remote_version_id,
        }) => {
            log::info(format_args!(
                "Kept newer local unsynced {}/{} v{local_version} ({local_version_id}) instead of older remote {remote_version_id}; push it with `rask-host images push {}/{} --config {}`.",
                target.os,
                target.name.as_str(),
                target.os,
                target.name.as_str(),
                config_path.display()
            ));
            HostExit::Success
        }
        Ok(s3_sync::PullOutcome::Pulled(rep)) => {
            log::info(format_args!(
                "Pulled {}/{} (remote {} -> local v{}, {} chunks downloaded, {} reused, {} holes punched, {} transferred)",
                target.os,
                target.name.as_str(),
                rep.version_id,
                rep.local_version.unwrap_or(0),
                rep.chunks_downloaded,
                rep.chunks_reused,
                rep.holes_punched,
                images::format_bytes(rep.bytes_downloaded)
            ));
            HostExit::Success
        }
        Err(error) => {
            log::err(format_args!("{error}"));
            HostExit::HostFailed
        }
    }
}

#[cfg(feature = "s3")]
fn run_images_gc(config_path: &Path, dry_run: bool, keep_versions: Option<u32>) -> HostExit {
    let Ok((_cfg, client)) = build_s3_client_from_config(config_path) else {
        return HostExit::HostFailed;
    };
    match s3_sync::gc_remote(&client, keep_versions, dry_run, images::unix_now_secs()) {
        Ok(rep) => {
            log::info(format_args!("{}", s3_sync::format_gc_report(&rep)));
            HostExit::Success
        }
        Err(error) => {
            log::err(format_args!("{error}"));
            HostExit::HostFailed
        }
    }
}

fn run_github(github_args: &GithubArgs) -> HostExit {
    let cfg = match config::load(&github_args.config) {
        Ok(cfg) => cfg,
        Err(error) => {
            log::err(format_args!("{error}"));
            return HostExit::HostFailed;
        }
    };
    #[cfg(feature = "s3")]
    let mut s3_client_opt: Option<s3_client::S3Client> = None;
    if let Some(config::StorageConfig::S3(s3_cfg)) = &cfg.storage {
        #[cfg(not(feature = "s3"))]
        {
            log::err(format_args!(
                "ERROR: S3 storage (bucket '{}', endpoint '{}') is configured in {}, but this rask-host binary was built without S3 support. To fix: rebuild with `cargo build --features s3` or download a release binary.",
                s3_cfg.bucket,
                s3_cfg.endpoint,
                github_args.config.display()
            ));
            return HostExit::HostFailed;
        }
        #[cfg(feature = "s3")]
        {
            let s3_client = match s3_client::S3Client::new(s3_cfg.clone()) {
                Ok(c) => c,
                Err(error) => {
                    log::err(format_args!("{error}"));
                    return HostExit::HostFailed;
                }
            };
            if let Err(error) = s3_client.verify_credentials() {
                log::err(format_args!("{error}"));
                return HostExit::HostFailed;
            }
            log::info(format_args!(
                "rask-host: s3 storage bucket '{}' at {} (region '{}', prefix '{}', path_style={}, concurrency={})",
                s3_cfg.bucket, s3_cfg.endpoint, s3_cfg.region, s3_cfg.prefix, s3_cfg.path_style, s3_cfg.concurrency
            ));
            s3_client_opt = Some(s3_client);
        }
    }
    let host = match setup::check_github(&cfg.data_dir) {
        Ok(host) => host,
        Err(error) => {
            log::err(format_args!("{error}"));
            return HostExit::HostFailed;
        }
    };
    if let Err(error) = run::enable_child_subreaper() {
        log::err(format_args!("{error}"));
        return HostExit::HostFailed;
    }
    if let Err(error) = resources::verify_host_id_range() {
        log::err(format_args!("{error}"));
        return HostExit::HostFailed;
    }
    if let Err(error) = network::check_prerequisites() {
        log::err(format_args!("{error}"));
        return HostExit::HostFailed;
    }
    let _host_lock = match run::acquire_host_lock(&host.data_dir) {
        Ok(lock) => lock,
        Err(error) => {
            log::err(format_args!("{error}"));
            return HostExit::HostFailed;
        }
    };
    let cgroup_parent = resources::detect_cgroup_parent();
    if let Err(error) = network::ensure_cgroup_parent_ready(&cgroup_parent) {
        log::err(format_args!("{error}"));
        return HostExit::HostFailed;
    }
    let mut pool = resources::ResourcePool::new(cgroup_parent);
    let network = network::NetworkManager::new();
    let mut client = match github::GithubClient::new(&cfg.org, cfg.scope, &cfg.github_api_base, cfg.app_id, cfg.installation_id, &cfg.private_key_path) {
        Ok(client) => client,
        Err(error) => {
            log::err(format_args!("{error}"));
            return HostExit::HostFailed;
        }
    };
    // Startup recovery order under .host.lock:
    // 1. Atomically recreate default-deny `table inet rask_jobs` first so any surviving `rj*`
    //    interface is immediately blocked and manifest teardown always has a live table (even after reboot).
    // 2. Kill/drain pending manifests and quarantine any that fail to drain.
    // 3. Sweep any stray ephemeral cgroups/veths/netns (skipping quarantined runs).
    // 4. Sweep leftover jail chroots and disks last (skipping quarantined runs).
    if let Err(error) = network.reset_table() {
        log::err(format_args!("{error}"));
        return HostExit::HostFailed;
    }
    let no_active = slots::ActiveJobs::new(0);
    github_loop::recover_pending_manifests(&host.data_dir, &mut client, &network, &mut pool, &no_active);
    network.sweep_ephemeral_leftovers(pool.cgroup_parent(), pool.quarantined_run_ids(), pool.quarantined_short_ids());
    if pool.has_quarantined() {
        log::err(format_args!(
            "rask-host: warning: quarantined leftover run(s) remain; any surviving rj* interfaces remain blocked by default-deny table inet rask_jobs"
        ));
    }
    let local_store = storage::LocalBtrfs::new(host.data_dir.clone());
    storage::StorageProvider::sweep_stray(&local_store, pool.quarantined_run_ids());

    log::info(format_args!("rask-host: config {}", github_args.config.display()));
    log::info(format_args!("rask-host: data folder {}", host.data_dir.display()));
    log::info(format_args!("rask-host: cgroup parent /sys/fs/cgroup/{}", pool.cgroup_parent()));
    if let Some(linux) = &host.linux {
        log::info(format_args!("rask-host: linux firecracker {}", linux.firecracker.display()));
        log::info(format_args!("rask-host: linux jailer {}", linux.jailer_program.display()));
        log::info(format_args!("rask-host: linux kernel {}", linux.kernel.display()));
    }
    if let Some(windows) = &host.windows {
        log::info(format_args!("rask-host: windows qemu {}", windows.qemu_bin.display()));
        log::info(format_args!("rask-host: windows ovmf {}", windows.ovmf_code.display()));
    }
    log::info(format_args!("rask-host: org {}", cfg.org));
    log::info(format_args!("rask-host: github api {}", cfg.github_api_base));
    log::info(format_args!("rask-host: repos {}", cfg.repos.join(", ")));
    log::info(format_args!("rask-host: vm {} vCPUs, {} MiB RAM, {} slot(s)", cfg.vm_vcpus, cfg.vm_memory_mib, cfg.slots));
    github_loop::run_forever(
        &cfg,
        #[cfg(feature = "s3")]
        &github_args.config,
        &host,
        &mut client,
        &mut pool,
        &network,
        #[cfg(feature = "s3")]
        s3_client_opt,
    )
}

fn run_local(run_args: &RunArgs) -> HostExit {
    let found = match setup::check(run_args, Path::new(NET_DIR)) {
        Ok(found) => found,
        Err(error) => {
            log::err(format_args!("{error}"));
            return HostExit::HostFailed;
        }
    };

    let _host_lock = match run::acquire_host_lock_and_sweep(&found.data_dir) {
        Ok(lock) => lock,
        Err(error) => {
            log::err(format_args!("{error}"));
            return HostExit::HostFailed;
        }
    };

    log::info(format_args!("rask-host: data folder {}", found.data_dir.display()));
    log::info(format_args!("rask-host: guest os {}", found.os));
    match &found.runtime {
        setup::RunRuntime::Linux { firecracker, jailer, kernel } => {
            log::info(format_args!("rask-host: firecracker {}", firecracker.display()));
            match jailer {
                Some(jailer) => log::info(format_args!("rask-host: jailer {} (uid {}, gid {})", jailer.program.display(), jailer.uid, jailer.gid)),
                None => log::info(format_args!("rask-host: jailer disabled (--no-jailer)")),
            }
            log::info(format_args!("rask-host: kernel {}", kernel.display()));
        }
        setup::RunRuntime::Windows { tools, credentials } => {
            log::info(format_args!("rask-host: qemu {}", tools.qemu_bin.display()));
            log::info(format_args!("rask-host: ovmf {}", tools.ovmf_code.display()));
            match credentials {
                Some(creds) => log::info(format_args!("rask-host: qemu privilege drop (uid {}, gid {})", creds.uid, creds.gid)),
                None => log::info(format_args!("rask-host: privilege drop disabled (--no-jailer)")),
            }
        }
    }
    log::info(format_args!("rask-host: job script {}", found.script.display()));
    if let Some(files) = &found.files {
        log::info(format_args!("rask-host: job files {}", files.display()));
    }
    if let Some(mid) = &found.machine_id {
        log::info(format_args!("rask-host: machine-id file {}", mid.display()));
    }
    match &found.start_disk {
        setup::StartDisk::Base(base) => log::info(format_args!("rask-host: start from base {} ({})", base.name, base.disk.display())),
        setup::StartDisk::Image(image) => log::info(format_args!(
            "rask-host: start from image {} version {} ({})",
            image.name.as_str(),
            image.version.number,
            image.version.disk.display()
        )),
    }
    match &run_args.save_as {
        Some(name) => log::info(format_args!("rask-host: save as image {}", name.as_str())),
        None => log::info(format_args!("rask-host: save nothing")),
    }
    match run::run(&found, run_args.save_as.as_ref(), run_args.timeout_minutes) {
        Ok(done) => match done.result {
            JobResult::Passed => {
                log::info(format_args!("rask-host: the job passed; logs in {}", done.run_folder.display()));
                if let Some(saved) = &done.saved {
                    log::info(format_args!("rask-host: saved image {} version {}", saved.name, saved.version));
                }
                HostExit::Success
            }
            JobResult::Failed(status) => {
                log::info(format_args!(
                    "rask-host: the job failed with exit status {status}; nothing saved; logs kept in {}",
                    done.run_folder.display()
                ));
                HostExit::JobFailed
            }
        },
        Err(error) => {
            log::err(format_args!("{error}"));
            HostExit::HostFailed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Named host CLI exit outcomes map to exact documented process exit codes 0, 1, 2, 3.
    #[test]
    fn host_exit_codes_match_documented_values() {
        assert_eq!(HostExit::Success as u8, 0);
        assert_eq!(HostExit::JobFailed as u8, 1);
        assert_eq!(HostExit::Usage as u8, 2);
        assert_eq!(HostExit::HostFailed as u8, 3);
    }
}
