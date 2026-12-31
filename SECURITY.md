# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Private Vulnerability Reporting** on this repository (`Security` -> `Advisories` -> `Report a vulnerability`).

You may also report vulnerabilities directly by email at `security@raskci.com`.

Please include:
- A clear description of the vulnerability and its security impact (e.g., VM escape, host filesystem access, network firewall bypass, cross-job state leakage, or unauthorized image save).
- Steps to reproduce or a minimal proof of concept.
- Affected version or commit SHA and host OS/kernel details.

## Security Model Overview

In GitHub Actions daemon mode (`rask-host github`), Rask runs CI builds with hardware and OS-level isolation on Linux x86_64 hosts (local `rask-host run` is an operator offline test command without per-job network namespaces or cgroups):

- **Hardware virtualization:** Every job runs inside a fresh KVM virtual machine — Firecracker microVMs for Linux (`rask-os=linux`) and hardened QEMU/KVM for Windows (`rask-os=windows`).
- **Process & filesystem confinement:** Linux VMs run under Firecracker's `jailer` with per-job numeric UID/GID, `--new-pid-ns`, chroot, and cgroup v2. Windows VMs run as unprivileged per-job numeric UID/GID with `-nodefaults`, QEMU seccomp (`-sandbox on,...`), Landlock (up to ABI V5, best-effort fallback on older host kernels, allowlisting read-only QEMU system paths plus the 4 pre-created run files), and cgroup v2 (`pids.max=256`).
- **Host never mounts guest disks:** Disk images written by VMs are never mounted on the host. Ephemeral job disks are generated host-side (`mkfs.ext4 -d` / `mkfs.vfat` + `mcopy`) and discarded after every run.
- **Per-job network isolation:** Each GitHub job gets a fresh network namespace, `veth` pair, `tc mirred` IP/ARP-only TAP bridge, rotating `/30` subnet, and default-deny `nftables` rules blocking access to host services and RFC1918/link-local/metadata ranges (with explicit opt-in `egress_allow` TCP exceptions).
- **Private repositories & fork PR routing:** Rask is designed for **private repositories only** — do not attach Rask hosts to public repositories. GitHub always adds the `self-hosted` label to every JIT runner and can dispatch any queued job whose `runs-on` labels are a subset (including a fork PR requesting only `runs-on: self-hosted`) onto a runner booted for a legitimate job. Always configure GitHub's **Actions → Fork pull request workflows** setting to require maintainer approval (or disable fork workflows). As defense in depth, `rask-host` also pauses new JIT runner registration whenever it detects a queued fork job requesting `self-hosted` (per-repository under `"scope": "repo"`, organization-wide under `"scope": "org"`).
- **Per-image branch ownership:** `rask-save=<name>` is enforced host-side and refused on `pull_request` events, forks, tags (including tags sharing a branch name), and any branch other than the snapshot's recorded `(repo, branch)` owner (while allowing non-owning branches to read `rask-from=<name>` or create a separate snapshot name).
- **Organization runner-group scoping (`scope: "org"`):** GitHub registers org-level JIT runners in the organization's Default runner group (`runner_group_id: 1`). While `"repos"` in `host.json` limits which repositories `rask-host` polls, GitHub Actions itself can dispatch jobs matching a subset of a runner's labels from any repository permitted in that runner group. Operators using `"scope": "org"` should restrict the organization's **Default runner group** (`Organization Settings -> Actions -> Runner groups -> Default -> Repository access`) to **Selected repositories** matching `"repos"` in `host.json`.
- **Isolated S3 credentials & sync limits:** Optional S3 chunk sync refuses inline secrets in `host.json`; credentials must live in a separate mode-`0600` file (`"type": "file"`) or use opt-in AWS EC2 IMDSv2 (`"type": "ec2_imds"`, never auto-probed). All S3 traffic requires HTTPS (except loopback `127.0.0.1` for local testing) with full SHA-256 payload signing and chunk integrity verification on pull. Known `v0.1.0` S3 limitations: (1) S3 sync is strictly provider-agnostic (no conditional-put extension required), so two separate hosts sharing a bucket must not simultaneously create or claim the exact same brand-new or CLI-seeded snapshot name; (2) individual image/base uploads and GC sweeps must complete within the 20-hour lease window (4 hours inside the 24-hour GC grace period) or publication/deletion is aborted fail-closed so GC can never orphan referenced chunks.
- **No `unsafe` Rust by default:** Workspace-wide `unsafe_code = "deny"` and panic-free Clippy lints (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects` denied), with raw OS syscalls isolated to two small boundary modules (`crates/host/src/os_sys.rs` and `crates/init-windows/src/win32.rs`).
