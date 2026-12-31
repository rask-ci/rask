# Changelog

All notable changes to Rask are documented in this file.

## [0.1.0] - 2026-12-14

Initial source-available release of Rask under the Elastic License 2.0.

### Added
- **2-disk full-VM copy-on-write images on `btrfs` (`FICLONE`):** Disk 1 holds the bootable OS, toolchains, and workspace (`100 GiB` sparse `.ext4` for Linux, `150 GiB` sparse `.raw` UEFI GPT + NTFS for Windows); Disk 2 is a discarded ephemeral job disk carrying per-job config and credentials.
- **Linux guest execution (`rask-os=linux`):** Firecracker microVMs confined under `jailer` with per-job numeric UID/GID, PID namespace, chroot, cgroup v2, and `rask-init-linux` PID 1 with pre-save scrubbing and read-only `/` remount.
- **Windows guest execution (`rask-os=windows`):** Hardened QEMU/KVM Windows Server 2025 VMs with OVMF UEFI, `-nodefaults`, QEMU seccomp, Landlock ABI V5 filesystem confinement, cgroup v2, and `rask-init-windows.exe` Windows service with Job Object cleanup and clean shutdown.
- **Per-job network isolation:** Fresh network namespace, `veth` pair, `tc mirred` IP/ARP-only TAP bridge, rotating `/30` subnet, and default-deny `nftables` rules blocking host and RFC1918/link-local/metadata egress with explicit `egress_allow` TCP exceptions.
- **Outbound-only GitHub Actions host daemon (`rask-host github`):** GitHub App polling, single-use JIT runners, `rask-os=`/`rask-from=`/`rask-save=`/`rask-timeout=` label validation, per-image `(repo, branch)` save ownership, active-writer hold for `needs:` chains, mid-run cancellation watchdog, and automated log/image retention and free-space guards.
- **Pluggable `StorageProvider` & optional S3 4 MiB `zstd` chunk sync:** Zero-config local NVMe `btrfs` default plus optional S3-compatible backend (AWS S3, Hetzner Object Storage, Cloudflare R2, GCS HMAC, VersityGW) with pure-sync SigV4, `FIEMAP` extent-diff delta pushes, CoW-preserving pulls, crash-safe write-ahead `synced: false` sidecars, automatic LRU eviction of synced local images, S3-`locks/` coordinated garbage collection (`rask-host images gc` with 24 h grace window), `rask-host base push|pull`, `rask-host images push|pull`, and `--remote` list/delete.
- **Pure-Rust bare OS base builder & image CLI:** `rask-host base build --os linux|windows`, `rask-host base activate`, `rask-host images list`, `rask-host images delete`, `rask-host run`, and `rask-host watch` overdue-VM watchdog.
- **Packaging, installer & documentation:** Verified one-line `install.sh` (checks `SHA256SUMS.txt` before unpacking), `vm/setup-host.sh` auto-installing `rask-host`, `rask-init-linux`, and `rask-init-windows.exe`, `THIRD_PARTY_LICENSES.txt` in release archives, `docs/setup.md`, `docs/scenarios.md`, `llms.txt`, and 7 example workflows (`hello-world`, Unity Linux WebGL/IL2CPP, Unity Windows IL2CPP, multi-repo, central CI, and S3 GC).
