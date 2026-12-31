# Rask Emulated GitHub Soak & Chaos Harness

Stresses the unmodified static `rask-host` binary, real Firecracker VMs, `btrfs` reflinks, `nftables` (`egress_allow` + `rj*` default-deny), delegated `systemd` cgroups, and startup crash recovery against a local emulated GitHub Actions REST API (`mock-github.py`) without touching GitHub.com or production `/var/lib/rask/{bases,images}`.

## Build the soak bases

```bash
# 1. Linux Firecracker soak base (unprivileged, ~3 s)
vm/soak/build-soak-base.sh

# 2. Optional: Windows QEMU stub runner (cross-compiled locally, < 1 s) + soak base (as root on the Linux host, ~45 s, 0 extra shared btrfs space)
rustc --target x86_64-pc-windows-gnu -C linker=x86_64-w64-mingw32-gcc -O vm/soak/win-stub-runner.rs -o build/win-stub-runner.exe
# (copy build/win-stub-runner.exe to the Linux host, then:)
sudo vm/soak/build-win-soak-base.sh /tmp/win-stub-runner.exe /var/lib/rask/soak-base-win.raw
```

## Run on a configured Linux host (as root)

Copy `build/soak-base-linux.ext4` and `vm/soak/` to the Linux host, then run:

```bash
# Quick 3-5 minute Linux smoke validation (4 slots, ~35 jobs, all chaos scenarios)
sudo vm/soak/run-soak.sh --profile smoke --base /tmp/soak-base-linux.ext4

# Mixed Linux Firecracker + Windows QEMU on ONE rask-host (3 slots, 4 GiB/slot, all 5 cancel timings)
sudo vm/soak/run-soak.sh --profile mixed --base /tmp/soak-base-linux.ext4 --win-base /var/lib/rask/soak-base-win.raw

# ~1 week of studio CI compressed into ~8-15 minutes (6 slots, ~257 jobs)
sudo vm/soak/run-soak.sh --profile week --base /tmp/soak-base-linux.ext4

# ~1 month of studio CI compressed into ~30-40 minutes (8 slots, ~900 jobs)
sudo vm/soak/run-soak.sh --profile month --base /tmp/soak-base-linux.ext4
```

## What is verified

- Multi-repo bursts + `Link: rel="next"` pagination (`page_size=5`)
- Prime + incremental cache marker persistence (`ext4` + `raw`) + failed build with `rask-save=` must not save
- Rejections: fork, PR trying save, unprotected branch trying save, bad image name, missing `--os`/`rask-from=` (cancel + Check Run, 0 VM boots)
- All 5 cancellation timings: queued, mid-boot before pickup (`runner_id: 0` and `null`), mid-run clean cancel, mid-run stuck cancel (`cancel_stuck`, killed by the 30 s + 30 s watchdog well before its 3-minute timeout), and cancelled right at save time (`cancel_at_save` — must not save!)
- GitHub API chaos: `429` (`Retry-After`), `403` (`X-RateLimit-Reset`), `401` token revocation & refresh (old token stays permanently revoked in `mock-github.py` so retry must mint a fresh token), `503` on GET and on `DELETE runner` (`local_cleaned = true` retry)
- Unattended reliability guards: startup expired run log pruning, `image_versions_keep: 2` retention across 50–300+ saves, and `min_free_mib` low-space Check Run rejection
- Fault injection: hung/stuck VM kill and `SIGKILL` of `rask-host` main PID mid-burst (while both Linux Firecracker and Windows QEMU VMs are live in `mixed` mode) followed by systemd restart recovery
- Continuous telemetry (RSS, open FDs, threads, disk MiB) + strict zero-leak assertion (`netns`, `veth`, `nftables`, cgroups, `resources.json`, jails, temp disks, mock runners)
