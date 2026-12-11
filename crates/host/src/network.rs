//! Per-build network isolation, `nftables` vmap firewall, and ordered teardown.
//!
//! Each GitHub build gets its own network namespace (`rask-job-<8hex>`), a `veth` pair
//! (`rj<8hex>h`/`rj<8hex>g`), a `tap0` inside the netns stitched to `rj<8hex>g` via `tc mirred`
//! (`ip` and `arp` only, no IPs or routes in the netns), and per-job chains in the shared
//! `table inet rask_jobs` vmap. Static `table inet rask` (manual `vm/net-up.sh`) is never touched.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::config::EgressAllow;
use crate::log;
use crate::resources::{self, CGROUP_PARENT, NETNS_PREFIX, RunResources};
use crate::setup;
use crate::util::for_each_dir_entry;

/// Shared nftables table owned exclusively by `rask-host github`.
const NFT_TABLE: &str = "rask_jobs";
/// Directory where `ip netns add` bind-mounts named network namespaces.
const NETNS_RUN_DIR: &str = "/var/run/netns";
/// Root of Linux cgroup v2 hierarchy.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// Maximum time teardown waits for `cgroup.kill` to drain `cgroup.procs`.
const CGROUP_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Interval between `cgroup.procs` checks while draining.
const CGROUP_POLL_EVERY: Duration = Duration::from_millis(50);

/// Atomic startup skeleton for `table inet rask_jobs`: recreates the table cleanly under `.host.lock`
/// without parsing `nft list tables` and without touching static `table inet rask`. `input`
/// unconditionally drops all `rj*` traffic, while `forward_in` and `forward_out` default-deny every
/// `rj*` interface until an active job installs its `goto` verdict, so resetting first at startup
/// immediately blocks any surviving quarantined VM.
const NFT_RESET_SKELETON: &str = "\
table inet rask_jobs {}
delete table inet rask_jobs

table inet rask_jobs {
    set private_ranges {
        type ipv4_addr
        flags interval
        elements = {
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
            169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16,
            198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4
        }
    }
    map job_forward_in {
        type ifname : verdict
    }
    map job_forward_out {
        type ifname : verdict
    }
    set job_nat_ips {
        type ipv4_addr
    }

    chain input {
        type filter hook input priority -10; policy accept;
        iifname \"rj*\" counter drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname \"rj*\" jump forward_in
        oifname \"rj*\" jump forward_out
    }
    chain forward_in {
        iifname vmap @job_forward_in
        counter drop
    }
    chain forward_out {
        oifname vmap @job_forward_out
        counter drop
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr @job_nat_ips masquerade
    }
}
";

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("ERROR: required host tool '{tool}' was not found on PATH. To fix: install '{package}' (for example: sudo apt-get install -y {package}) or add /usr/sbin to PATH.")]
    MissingTool { tool: &'static str, package: &'static str },
    #[error("ERROR: IPv4 forwarding is disabled ({} is '{value}'). To fix: run 'sudo sysctl -w net.ipv4.ip_forward=1' and persist it in /etc/sysctl.d/99-rask.conf.", path.display())]
    IpForwardDisabled { path: PathBuf, value: String },
    #[error("ERROR: cannot {action} {}: {error}. To fix: verify root privileges and host networking configuration.", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: '{program} {args}' failed: {detail}. To fix: check kernel modules (sch_ingress, cls_matchall, act_mirred, nf_tables, nf_conntrack) and host permissions.")]
    Command { program: &'static str, args: String, detail: String },
    #[error("ERROR: cannot configure cgroup v2 at {}: {detail}. To fix: verify cgroup v2 is mounted at /sys/fs/cgroup with the pids controller enabled, rask-host runs as root, and Delegate=yes + DelegateSubgroup=host are set under systemd.", path.display())]
    Cgroup { path: PathBuf, detail: String },
    #[error("ERROR: internal nftables lock was poisoned. To fix: restart rask-host.")]
    LockPoisoned,
}

/// Outcome of ordered per-build teardown.
#[derive(Debug)]
pub struct TeardownReport {
    /// `true` only when the run's cgroup has zero remaining processes. When `false`, the caller
    /// must quarantine the run's UID and `/30` subnet so they are never reused.
    pub processes_clear: bool,
    /// Non-empty when any teardown step failed (caller keeps `resources.json` for later retry).
    pub errors: Vec<String>,
}

/// Verifies host networking tools and IPv4 forwarding at `rask-host github` startup.
pub fn check_prerequisites() -> Result<(), NetworkError> {
    let path_env = env::var_os("PATH");
    for (tool, package) in [("ip", "iproute2"), ("tc", "iproute2"), ("nft", "nftables"), ("conntrack", "conntrack")] {
        if setup::find_executable_in_path(path_env.as_deref(), tool).is_none() {
            return Err(NetworkError::MissingTool { tool, package });
        }
    }
    check_ip_forward(Path::new("/proc/sys/net/ipv4/ip_forward"))
}

fn check_ip_forward(path: &Path) -> Result<(), NetworkError> {
    let raw = fs::read_to_string(path).map_err(|error| NetworkError::Io {
        action: "read",
        path: path.to_owned(),
        error,
    })?;
    let trimmed = raw.trim();
    if trimmed != "1" {
        return Err(NetworkError::IpForwardDisabled {
            path: path.to_owned(),
            value: trimmed.to_owned(),
        });
    }
    Ok(())
}

/// Path to the bind-mounted network namespace passed to `jailer --netns`.
pub fn netns_path(resources: &RunResources) -> PathBuf {
    Path::new(NETNS_RUN_DIR).join(&resources.netns)
}

/// Serializes host `nftables` transactions and manages per-build network setup and teardown.
pub struct NetworkManager {
    nft_lock: Mutex<()>,
}

impl NetworkManager {
    pub fn new() -> Self {
        Self { nft_lock: Mutex::new(()) }
    }

    /// Recreates `table inet rask_jobs` cleanly at startup under `.host.lock`.
    pub fn reset_table(&self) -> Result<(), NetworkError> {
        let _guard = self.nft_lock.lock().map_err(|_| NetworkError::LockPoisoned)?;
        run_nft_script(NFT_RESET_SKELETON)
    }

    /// Creates the per-build netns, veth pair, `tap0`, `tc mirred` redirect, host sysctls, and
    /// atomic `nftables` vmap rules.
    pub fn setup_job(&self, res: &RunResources, egress_allow: &[EgressAllow]) -> Result<(), NetworkError> {
        let uid = res.uid.to_string();
        let gid = res.gid.to_string();
        let host_cidr = format!("{}/30", res.host_ip);

        run_cmd("ip", &["netns", "add", &res.netns])?;
        // Disable IPv6 inside the netns before creating interfaces so no link-local addresses or RS packets appear.
        run_cmd(
            "ip",
            &[
                "netns",
                "exec",
                &res.netns,
                "sysctl",
                "-q",
                "-e",
                "-w",
                "net.ipv6.conf.all.disable_ipv6=1",
                "net.ipv6.conf.default.disable_ipv6=1",
            ],
        )?;
        run_cmd("ip", &["link", "add", &res.veth_host, "type", "veth", "peer", "name", &res.veth_guest, "netns", &res.netns])?;

        // Inside the netns: tap0 + veth_guest have NO IPs and NO routes; tc mirred forwards only IPv4 + ARP.
        run_cmd("ip", &["netns", "exec", &res.netns, "ip", "tuntap", "add", "dev", "tap0", "mode", "tap", "user", &uid, "group", &gid])?;
        run_cmd("ip", &["netns", "exec", &res.netns, "ip", "link", "set", "dev", "tap0", "up"])?;
        run_cmd("ip", &["netns", "exec", &res.netns, "ip", "link", "set", "dev", &res.veth_guest, "up"])?;
        run_cmd("ip", &["netns", "exec", &res.netns, "tc", "qdisc", "add", "dev", "tap0", "ingress"])?;
        run_cmd("ip", &["netns", "exec", &res.netns, "tc", "qdisc", "add", "dev", &res.veth_guest, "ingress"])?;
        for (src, dst) in [("tap0", res.veth_guest.as_str()), (res.veth_guest.as_str(), "tap0")] {
            for (proto, prio) in [("ip", "1"), ("arp", "2")] {
                run_cmd(
                    "ip",
                    &[
                        "netns", "exec", &res.netns, "tc", "filter", "add", "dev", src, "ingress", "protocol", proto, "prio", prio, "matchall", "action", "mirred", "egress", "redirect", "dev", dst,
                    ],
                )?;
            }
        }

        // Harden host-side veth BEFORE bringing it up so no IPv6 link-local or forged RA is processed.
        write_sysctl_optional(&format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", res.veth_host), "1")?;
        write_sysctl_required(&format!("/proc/sys/net/ipv4/conf/{}/rp_filter", res.veth_host), "1")?;
        write_sysctl_required(&format!("/proc/sys/net/ipv4/conf/{}/arp_accept", res.veth_host), "0")?;

        run_cmd("ip", &["addr", "add", &host_cidr, "dev", &res.veth_host])?;
        run_cmd("ip", &["link", "set", "dev", &res.veth_host, "up"])?;

        let nft_script = build_job_nft_add(res, egress_allow);
        let _guard = self.nft_lock.lock().map_err(|_| NetworkError::LockPoisoned)?;
        run_nft_script(&nft_script)
    }

    /// Runs ordered local teardown for a build:
    /// 1. Kill cgroup (`cgroup.kill`) and verify 0 processes remain.
    /// 2. Remove per-job `nftables` vmap/NAT entries and chains unconditionally (idempotent `destroy`)
    ///    so any surviving `veth_host` immediately falls back to default-deny `drop`.
    /// 3. Delete host `veth` and `netns`.
    /// 4. Flush and verify `conntrack` entries for `guest_ip`.
    pub fn teardown_job(&self, res: &RunResources) -> TeardownReport {
        let mut errors = Vec::new();

        // 1. Kill cgroup and wait for 0 processes.
        let processes_clear = match kill_and_drain_cgroup(&res.cgroup) {
            Ok(clear) => clear,
            Err(message) => {
                errors.push(message);
                false
            }
        };

        // 2. Unconditionally remove per-job nftables entries and chains so any surviving veth
        //    immediately hits default-deny `drop` in `table inet rask_jobs`.
        let nft_script = build_job_nft_delete(res);
        match self.nft_lock.lock() {
            Ok(_guard) => {
                if let Err(error) = run_nft_script(&nft_script) {
                    errors.push(error.to_string());
                }
            }
            Err(_) => errors.push(NetworkError::LockPoisoned.to_string()),
        }

        // 3. Delete host veth (destroys peer inside netns) and netns.
        let mut link_del_ok = true;
        if let Err(error) = run_cmd("ip", &["link", "del", &res.veth_host]) {
            let msg = error.to_string();
            if !msg.contains("Cannot find device") {
                link_del_ok = false;
                errors.push(msg);
            }
        }
        if link_del_ok && Path::new("/sys/class/net").join(&res.veth_host).exists() {
            errors.push(format!(
                "ERROR: host veth '{}' still exists at /sys/class/net/{} after ip link del. To fix: remove it with `ip link del {}`.",
                res.veth_host, res.veth_host, res.veth_host
            ));
        }
        if let Err(error) = run_cmd("ip", &["netns", "del", &res.netns]) {
            let msg = error.to_string();
            if !msg.contains("No such file or directory") {
                errors.push(msg);
            }
        }

        // 4. Flush conntrack for guest_ip in original and reply directions, then verify empty.
        let guest_ip = res.guest_ip.to_string();
        for flag in ["-s", "-d", "-r", "-q"] {
            if let Err(message) = flush_conntrack(flag, &guest_ip) {
                errors.push(message);
            }
        }
        for flag in ["-s", "-d"] {
            if let Err(message) = verify_conntrack_empty(flag, &guest_ip) {
                errors.push(message);
            }
        }

        TeardownReport { processes_clear, errors }
    }

    /// Startup safety-net sweep under `.host.lock`: kills and removes any stray
    /// cgroups under `<cgroup_parent>/*` (plus fallback `rask-jobs/*` when running under systemd
    /// delegation), host veth interfaces matching `rj<8hex>h`, and network namespaces matching
    /// `rask-job-<8hex>`, skipping any quarantined runs. Static host objects (`rask-vm`, `tap0`,
    /// `table inet rask`) never match these strict patterns.
    pub fn sweep_ephemeral_leftovers(&self, cgroup_parent: &str, skip_run_ids: &HashSet<String>, skip_short_ids: &HashSet<String>) {
        sweep_cgroup_parent(cgroup_parent, skip_run_ids);
        if cgroup_parent != CGROUP_PARENT {
            sweep_cgroup_parent(CGROUP_PARENT, skip_run_ids);
        }

        for_each_dir_entry(Path::new("/sys/class/net"), false, |entry| {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return;
            };
            let Some(short_id) = ephemeral_veth_short_id(&name) else {
                return;
            };
            if !skip_short_ids.contains(short_id)
                && let Err(error) = run_cmd("ip", &["link", "del", &name])
            {
                log::err(format_args!("rask-host: warning: cannot sweep leftover veth {name}: {error}"));
            }
        });

        for_each_dir_entry(Path::new(NETNS_RUN_DIR), true, |entry| {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return;
            };
            let Some(short_id) = ephemeral_netns_short_id(&name) else {
                return;
            };
            if !skip_short_ids.contains(short_id)
                && let Err(error) = run_cmd("ip", &["netns", "del", &name])
            {
                log::err(format_args!("rask-host: warning: cannot sweep leftover netns {name}: {error}"));
            }
        });
    }
}

fn sweep_cgroup_parent(cgroup_parent: &str, skip_run_ids: &HashSet<String>) {
    if !resources::is_valid_cgroup_parent(cgroup_parent) {
        log::err(format_args!("rask-host: warning: skipping sweep of invalid cgroup parent '{cgroup_parent}'"));
        return;
    }
    let parent_path = Path::new(CGROUP_ROOT).join(cgroup_parent);
    for_each_dir_entry(&parent_path, true, |entry| {
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            return;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return;
        };
        if !resources::is_canonical_uuid_v7(&name) || skip_run_ids.contains(&name) {
            return;
        }
        let rel = format!("{cgroup_parent}/{name}");
        match kill_and_drain_cgroup(&rel) {
            Ok(true) => {}
            Ok(false) => log::err(format_args!("rask-host: warning: leftover cgroup {CGROUP_ROOT}/{rel} still has processes")),
            Err(error) => log::err(format_args!("rask-host: warning: cannot sweep leftover cgroup {CGROUP_ROOT}/{rel}: {error}")),
        }
    });
}

/// Ensures `/sys/fs/cgroup/<parent_rel>` exists and that every cgroup from the cgroup v2 root
/// down through `<parent_rel>` has the `pids` controller enabled in `cgroup.subtree_control`.
/// Ancestors where `pids` is already present (such as `/sys/fs/cgroup` and `system.slice` under
/// systemd) are read-only checked and never written to.
pub fn ensure_cgroup_parent_ready(parent_rel: &str) -> Result<(), NetworkError> {
    ensure_pids_enabled_chain(Path::new(CGROUP_ROOT), parent_rel).map_err(|(path, detail)| NetworkError::Cgroup { path, detail })
}

/// Shared implementation for `ensure_cgroup_parent_ready` and `qemu::prepare_qemu_cgroup`.
pub fn ensure_pids_enabled_chain(cgroup_root: &Path, parent_rel: &str) -> Result<(), (PathBuf, String)> {
    if !resources::is_valid_cgroup_parent(parent_rel) {
        return Err((
            cgroup_root.join(parent_rel),
            format!("cgroup parent '{parent_rel}' must be '{CGROUP_PARENT}' or '<systemd-service>/{CGROUP_PARENT}'"),
        ));
    }
    let parent_dir = cgroup_root.join(parent_rel);
    fs::create_dir_all(&parent_dir).map_err(|error| (parent_dir.clone(), format!("cannot create parent cgroup: {error}")))?;

    let mut current_dir = cgroup_root.to_path_buf();
    ensure_pids_subtree_control(&current_dir)?;
    for segment in parent_rel.split('/') {
        current_dir.push(segment);
        ensure_pids_subtree_control(&current_dir)?;
    }
    Ok(())
}

fn ensure_pids_subtree_control(dir: &Path) -> Result<(), (PathBuf, String)> {
    let subtree_path = dir.join("cgroup.subtree_control");
    let current = fs::read_to_string(&subtree_path).map_err(|error| (subtree_path.clone(), format!("cannot read cgroup.subtree_control: {error}")))?;
    if current.split_whitespace().any(|controller| controller == "pids") {
        return Ok(());
    }
    fs::write(&subtree_path, b"+pids\n").map_err(|error| (subtree_path, format!("cannot enable +pids in cgroup.subtree_control: {error}")))
}

fn is_lower_hex_8(text: &str) -> bool {
    text.len() == 8 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn ephemeral_netns_short_id(name: &str) -> Option<&str> {
    let rest = name.strip_prefix(NETNS_PREFIX)?;
    if is_lower_hex_8(rest) { Some(rest) } else { None }
}

fn ephemeral_veth_short_id(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("rj")?.strip_suffix('h')?;
    if is_lower_hex_8(rest) { Some(rest) } else { None }
}

/// Builds the atomic `nft -f -` script that adds per-job chains and vmap entries.
pub fn build_job_nft_add(res: &RunResources, egress_allow: &[EgressAllow]) -> String {
    let fwd_in = format!("fwd_in_{}", res.short_id);
    let fwd_out = format!("fwd_out_{}", res.short_id);
    let mut out = String::new();
    out.push_str(&format!("add chain inet {NFT_TABLE} {fwd_in}\n"));
    out.push_str(&format!("add rule  inet {NFT_TABLE} {fwd_in} meta nfproto ipv6 counter drop\n"));
    out.push_str(&format!("add rule  inet {NFT_TABLE} {fwd_in} ip saddr != {} counter drop\n", res.guest_ip));
    for allow in egress_allow {
        out.push_str(&format!("add rule  inet {NFT_TABLE} {fwd_in} ip daddr {} tcp dport {} counter return\n", allow.ip, allow.port));
    }
    out.push_str(&format!("add rule  inet {NFT_TABLE} {fwd_in} ip daddr @private_ranges counter drop\n"));

    out.push_str(&format!("add chain inet {NFT_TABLE} {fwd_out}\n"));
    out.push_str(&format!("add rule  inet {NFT_TABLE} {fwd_out} ct state != {{ established, related }} counter drop\n"));

    out.push_str(&format!("add element inet {NFT_TABLE} job_forward_in  {{ \"{}\" : goto {fwd_in} }}\n", res.veth_host));
    out.push_str(&format!("add element inet {NFT_TABLE} job_forward_out {{ \"{}\" : goto {fwd_out} }}\n", res.veth_host));
    out.push_str(&format!("add element inet {NFT_TABLE} job_nat_ips     {{ {} }}\n", res.guest_ip));
    out
}

/// Builds the idempotent `nft -f -` script (`destroy`, nftables >= 1.0.7) that unlinks vmap
/// references before destroying per-job chains without rolling back on missing items.
pub fn build_job_nft_delete(res: &RunResources) -> String {
    let fwd_in = format!("fwd_in_{}", res.short_id);
    let fwd_out = format!("fwd_out_{}", res.short_id);
    format!(
        "\
destroy element inet {NFT_TABLE} job_forward_in  {{ \"{}\" }}
destroy element inet {NFT_TABLE} job_forward_out {{ \"{}\" }}
destroy element inet {NFT_TABLE} job_nat_ips     {{ {} }}
destroy chain   inet {NFT_TABLE} {fwd_in}
destroy chain   inet {NFT_TABLE} {fwd_out}
",
        res.veth_host, res.veth_host, res.guest_ip
    )
}

/// Kills all processes in a run's cgroup v2 (`cgroup.kill`), waits for 0 processes and
/// `populated 0`, and removes the empty cgroup directory (retrying transient `EBUSY`).
/// Enforces a strict `<valid-rask-parent>/<plain-leaf>` check before touching any cgroup file.
pub fn kill_and_drain_cgroup(cgroup_rel: &str) -> Result<bool, String> {
    let Some((parent, leaf)) = cgroup_rel.rsplit_once('/') else {
        return Err(format!(
            "ERROR: refusing to kill invalid cgroup path '{cgroup_rel}'. To fix: this is an internal Rask error; report it with the full log."
        ));
    };
    if !resources::is_valid_cgroup_parent(parent) || leaf.is_empty() || leaf == "." || leaf == ".." || leaf.contains('/') || leaf.contains('\0') {
        return Err(format!(
            "ERROR: refusing to kill cgroup path '{cgroup_rel}' outside Rask's cgroup parent. To fix: this is an internal Rask error; report it with the full log."
        ));
    }
    let dir = Path::new(CGROUP_ROOT).join(cgroup_rel);
    if !dir.exists() {
        return Ok(true);
    }
    let kill_file = dir.join("cgroup.kill");
    if let Err(error) = fs::write(&kill_file, b"1\n")
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(format!("ERROR: cannot write {}: {error}. To fix: check root privileges and cgroup v2 support.", kill_file.display()));
    }
    if !kill_file.exists() && dir.exists() {
        return Err(format!(
            "ERROR: {} is missing (kernel lacks cgroup.kill). To fix: use Linux 5.14+ with cgroup v2 enabled.",
            kill_file.display()
        ));
    }

    let procs_file = dir.join("cgroup.procs");
    let events_file = dir.join("cgroup.events");
    let started = Instant::now();
    loop {
        let procs_empty = match fs::read_to_string(&procs_file) {
            Ok(text) => text.trim().is_empty(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) => {
                return Err(format!("ERROR: cannot read {}: {error}. To fix: check cgroup v2 permissions.", procs_file.display()));
            }
        };
        let unpopulated = match fs::read_to_string(&events_file) {
            Ok(text) => text.lines().any(|line| line.trim() == "populated 0"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => true,
            Err(error) => {
                return Err(format!("ERROR: cannot read {}: {error}. To fix: check cgroup v2 permissions.", events_file.display()));
            }
        };
        if procs_empty && unpopulated {
            break;
        }
        if started.elapsed() >= CGROUP_DRAIN_TIMEOUT {
            return Ok(false);
        }
        thread::sleep(CGROUP_POLL_EVERY);
    }

    loop {
        match fs::remove_dir(&dir) {
            Ok(()) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) if error.raw_os_error() == Some(rustix::io::Errno::BUSY.raw_os_error()) && started.elapsed() < CGROUP_DRAIN_TIMEOUT => {
                thread::sleep(CGROUP_POLL_EVERY);
            }
            Err(error) => {
                return Err(format!(
                    "ERROR: cannot remove cgroup {}: {error}. To fix: inspect processes in {} and remove it manually.",
                    dir.display(),
                    dir.display()
                ));
            }
        }
    }
}

fn flush_conntrack(direction_flag: &str, guest_ip: &str) -> Result<(), String> {
    let output = Command::new("conntrack")
        .args(["-D", direction_flag, guest_ip])
        .output()
        .map_err(|error| format!("ERROR: cannot run `conntrack -D {direction_flag} {guest_ip}`: {error}. To fix: ensure conntrack is installed and runnable as root."))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("0 flow entries have been deleted") {
        return Ok(());
    }
    Err(format!(
        "ERROR: `conntrack -D {direction_flag} {guest_ip}` failed: {}. To fix: check nf_conntrack kernel support and root permissions.",
        stderr.trim()
    ))
}

fn verify_conntrack_empty(direction_flag: &str, guest_ip: &str) -> Result<(), String> {
    let output = Command::new("conntrack")
        .args(["-L", direction_flag, guest_ip])
        .output()
        .map_err(|error| format!("ERROR: cannot run `conntrack -L {direction_flag} {guest_ip}`: {error}. To fix: ensure conntrack is installed and runnable as root."))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "ERROR: `conntrack -L {direction_flag} {guest_ip}` failed: {}. To fix: check nf_conntrack kernel support and root permissions.",
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !stdout.trim().is_empty() {
        return Err(format!(
            "ERROR: conntrack still has entries for {guest_ip} ({direction_flag}). To fix: run `conntrack -D {direction_flag} {guest_ip}` and check for lingering processes."
        ));
    }
    Ok(())
}

fn write_sysctl_required(path: &str, value: &str) -> Result<(), NetworkError> {
    fs::write(path, value).map_err(|error| NetworkError::Io {
        action: "write sysctl",
        path: PathBuf::from(path),
        error,
    })
}

fn write_sysctl_optional(path: &str, value: &str) -> Result<(), NetworkError> {
    match fs::write(path, value) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(NetworkError::Io {
            action: "write sysctl",
            path: PathBuf::from(path),
            error,
        }),
    }
}

fn run_cmd(program: &'static str, args: &[&str]) -> Result<(), NetworkError> {
    let output = Command::new(program).args(args).output().map_err(|error| NetworkError::Command {
        program,
        args: args.join(" "),
        detail: error.to_string(),
    })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Err(NetworkError::Command {
        program,
        args: args.join(" "),
        detail: if stderr.is_empty() { format!("exited with {}", output.status) } else { stderr },
    })
}

fn run_nft_script(script: &str) -> Result<(), NetworkError> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| NetworkError::Command {
            program: "nft",
            args: String::from("-f -"),
            detail: error.to_string(),
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).map_err(|error| NetworkError::Command {
            program: "nft",
            args: String::from("-f -"),
            detail: error.to_string(),
        })?;
    }
    let output = child.wait_with_output().map_err(|error| NetworkError::Command {
        program: "nft",
        args: String::from("-f -"),
        detail: error.to_string(),
    })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Err(NetworkError::Command {
        program: "nft",
        args: String::from("-f -"),
        detail: if stderr.is_empty() { format!("exited with {}", output.status) } else { stderr },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use crate::resources::{CGROUP_PARENT, SCHEMA_VERSION, UID_RANGE_START};

    fn sample_resources() -> RunResources {
        RunResources {
            schema_version: SCHEMA_VERSION,
            run_id: "017f22e2-79b0-7cc3-98c4-dc0c0c07398f".to_owned(),
            short_id: "0c07398f".to_owned(),
            uid: UID_RANGE_START,
            gid: UID_RANGE_START,
            netns: "rask-job-0c07398f".to_owned(),
            veth_host: "rj0c07398fh".to_owned(),
            veth_guest: "rj0c07398fg".to_owned(),
            host_ip: Ipv4Addr::new(172, 16, 0, 5),
            guest_ip: Ipv4Addr::new(172, 16, 0, 6),
            cgroup: format!("{CGROUP_PARENT}/017f22e2-79b0-7cc3-98c4-dc0c0c07398f"),
            deadline_unix_secs: 1_800_000_000,
            github_runner: None,
            local_cleaned: false,
        }
    }

    // Base nft reset skeleton atomically recreates table inet rask_jobs with default-deny for all
    // rj* interfaces while leaving non-rj* host traffic on policy accept.
    #[test]
    fn nft_reset_skeleton_is_default_deny_for_ephemeral_interfaces() {
        assert!(NFT_RESET_SKELETON.starts_with("table inet rask_jobs {}\ndelete table inet rask_jobs\n"));
        assert!(NFT_RESET_SKELETON.contains("type filter hook input priority -10; policy accept;"));
        assert!(NFT_RESET_SKELETON.contains("type filter hook forward priority -10; policy accept;"));
        assert!(NFT_RESET_SKELETON.contains("type nat hook postrouting priority srcnat; policy accept;"));
        assert!(NFT_RESET_SKELETON.contains("iifname \"rj*\" counter drop"));
        assert!(NFT_RESET_SKELETON.contains("iifname \"rj*\" jump forward_in"));
        assert!(NFT_RESET_SKELETON.contains("oifname \"rj*\" jump forward_out"));
        assert!(NFT_RESET_SKELETON.contains("chain forward_in {\n        iifname vmap @job_forward_in\n        counter drop\n    }"));
        assert!(NFT_RESET_SKELETON.contains("chain forward_out {\n        oifname vmap @job_forward_out\n        counter drop\n    }"));
        assert!(!NFT_RESET_SKELETON.contains("job_input"));
    }

    // Per-job nft add script places egress_allow before @private_ranges and dispatches via goto from default-deny vmaps.
    #[test]
    fn nft_add_script_orders_egress_allow_and_uses_set_ct_state() -> Result<(), String> {
        let res = sample_resources();
        let allow = [EgressAllow {
            ip: Ipv4Addr::new(10, 0, 1, 5),
            port: 8080,
        }];
        let script = build_job_nft_add(&res, &allow);

        let allow_pos = script.find("ip daddr 10.0.1.5 tcp dport 8080 counter return").ok_or("missing egress_allow rule")?;
        let drop_pos = script.find("ip daddr @private_ranges counter drop").ok_or("missing private_ranges drop rule")?;
        assert!(allow_pos < drop_pos, "egress_allow must precede private_ranges drop");
        assert!(script.contains("ct state != { established, related } counter drop"));
        assert!(script.contains("ip saddr != 172.16.0.6 counter drop"));
        assert!(script.contains("\"rj0c07398fh\" : goto fwd_in_0c07398f"));
        assert!(script.contains("\"rj0c07398fh\" : goto fwd_out_0c07398f"));
        assert!(script.contains("job_nat_ips     { 172.16.0.6 }"));
        assert!(!script.contains("job_input"));
        Ok(())
    }

    // Per-job nft delete script uses idempotent destroy and unlinks vmap elements before chains.
    #[test]
    fn nft_delete_script_unlinks_vmaps_before_deleting_chains() -> Result<(), String> {
        let res = sample_resources();
        let script = build_job_nft_delete(&res);

        let unlink_in = script.find("destroy element inet rask_jobs job_forward_in").ok_or("missing job_forward_in destroy")?;
        let unlink_out = script.find("destroy element inet rask_jobs job_forward_out").ok_or("missing job_forward_out destroy")?;
        let unlink_nat = script.find("destroy element inet rask_jobs job_nat_ips").ok_or("missing job_nat_ips destroy")?;
        let chain_in = script.find("destroy chain   inet rask_jobs fwd_in_0c07398f").ok_or("missing fwd_in destroy")?;
        let chain_out = script.find("destroy chain   inet rask_jobs fwd_out_0c07398f").ok_or("missing fwd_out destroy")?;
        assert!(unlink_in < chain_in);
        assert!(unlink_out < chain_out);
        assert!(unlink_nat < chain_in);
        assert!(!script.contains("job_input"));
        Ok(())
    }

    // ip_forward check accepts "1" and rejects "0" with the sysctl fix command.
    #[test]
    fn ip_forward_check_validates_value() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("rask-net-test-{}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let file = dir.join("ip_forward");

        fs::write(&file, "1\n").map_err(|e| e.to_string())?;
        check_ip_forward(&file).map_err(|e| e.to_string())?;

        fs::write(&file, "0\n").map_err(|e| e.to_string())?;
        let message = match check_ip_forward(&file) {
            Ok(()) => return Err(String::from("accepted ip_forward=0")),
            Err(error) => error.to_string(),
        };
        assert!(message.contains("sysctl -w net.ipv4.ip_forward=1"));
        fs::remove_dir_all(&dir).map_err(|e| e.to_string())
    }

    // Strict ephemeral prefix matchers never match static host names like tap0, rask-vm, or rask-host.
    #[test]
    fn ephemeral_sweep_matchers_are_strict() {
        assert_eq!(ephemeral_netns_short_id("rask-job-0c07398f"), Some("0c07398f"));
        assert_eq!(ephemeral_netns_short_id("rask-vm"), None);
        assert_eq!(ephemeral_netns_short_id("rask-job-0C07398F"), None);
        assert_eq!(ephemeral_netns_short_id("rask-job-123"), None);
        assert_eq!(ephemeral_netns_short_id("rask-host"), None);

        assert_eq!(ephemeral_veth_short_id("rj0c07398fh"), Some("0c07398f"));
        assert_eq!(ephemeral_veth_short_id("rj0c07398fg"), None);
        assert_eq!(ephemeral_veth_short_id("tap0"), None);
        assert_eq!(ephemeral_veth_short_id("eth0"), None);
        assert_eq!(ephemeral_veth_short_id("rj0C07398Fh"), None);
    }

    // ensure_pids_enabled_chain skips writing already-enabled ancestors (respecting systemd's
    // single-writer ownership of root/system.slice), enables +pids on the delegated service and
    // rask-jobs directories, and rejects invalid parent paths.
    #[test]
    fn ensure_pids_enabled_chain_walks_delegated_ancestors() -> Result<(), String> {
        let root = std::env::temp_dir().join(format!("rask-cgroup-chain-test-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).map_err(|e| e.to_string())?;
        }
        let service_dir = root.join("system.slice").join("rask-host.service");
        let jobs_dir = service_dir.join("rask-jobs");
        fs::create_dir_all(&jobs_dir).map_err(|e| e.to_string())?;

        // Ancestors owned by systemd already have `pids` enabled; keep them unchanged.
        fs::write(root.join("cgroup.subtree_control"), "cpu memory pids\n").map_err(|e| e.to_string())?;
        fs::write(root.join("system.slice").join("cgroup.subtree_control"), "memory pids\n").map_err(|e| e.to_string())?;
        // Delegated service and rask-jobs start without `pids`.
        fs::write(service_dir.join("cgroup.subtree_control"), "").map_err(|e| e.to_string())?;
        fs::write(jobs_dir.join("cgroup.subtree_control"), "").map_err(|e| e.to_string())?;

        ensure_pids_enabled_chain(&root, "system.slice/rask-host.service/rask-jobs").map_err(|(p, d)| format!("{}: {d}", p.display()))?;

        assert_eq!(fs::read_to_string(root.join("cgroup.subtree_control")).map_err(|e| e.to_string())?, "cpu memory pids\n");
        assert_eq!(
            fs::read_to_string(root.join("system.slice").join("cgroup.subtree_control")).map_err(|e| e.to_string())?,
            "memory pids\n"
        );
        assert_eq!(fs::read_to_string(service_dir.join("cgroup.subtree_control")).map_err(|e| e.to_string())?, "+pids\n");
        assert_eq!(fs::read_to_string(jobs_dir.join("cgroup.subtree_control")).map_err(|e| e.to_string())?, "+pids\n");

        // Invalid parent must be rejected before touching the filesystem.
        assert!(ensure_pids_enabled_chain(&root, "system.slice/sshd.service").is_err());

        // Defense-in-depth: kill_and_drain_cgroup refuses paths outside Rask's cgroup parent.
        for bad in ["", "system.slice/sshd.service", "/rask-jobs/run1", "rask-jobs/..", "system.slice/rask-host.service/host/run1"] {
            assert!(kill_and_drain_cgroup(bad).is_err(), "{bad:?}");
        }

        fs::remove_dir_all(&root).map_err(|e| e.to_string())
    }
}
