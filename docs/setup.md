# Rask Host Setup Guide

This guide walks through setting up an Ubuntu 24.04 or 26.04 x86\_64 Linux machine as a self-hosted Rask runner host for Linux (Firecracker) and Windows (QEMU/KVM) GitHub Actions jobs.

## Prerequisites

- **Hardware / VM:** x86\_64 Linux host with hardware virtualization (`/dev/kvm` present — bare metal or a VM with nested KVM enabled).
- **OS:** Ubuntu 24.04 LTS or Ubuntu 26.04 LTS (`systemd` with cgroup v2).
- **RAM:** At least `2 GiB` reserved for the host plus `(vm_memory_mib + max(128, ceil(1%)))` per concurrent slot. For example, 1 slot with 12 GiB guest RAM requires ~14.2 GiB usable host RAM; 4 GiB smoke/lightweight slots require ~6.2 GiB.
- **Storage:** A `btrfs` filesystem mounted at `/var/lib/rask` (NVMe SSD strongly recommended for production).
- **Network:** Outbound HTTPS only. No inbound ports, public IP, or webhooks are required.

Verify KVM before starting:

```bash
uname -m          # must print x86_64
ls -l /dev/kvm    # must exist as a character device
```

---

## 1. Prepare `btrfs` at `/var/lib/rask`

Rask uses `btrfs` copy-on-write reflinks (`FICLONE`) to clone 100–150 GiB full-VM disks in milliseconds and deduplicate unchanged blocks across concurrent VMs and saved image versions. `setup-host.sh` refuses to format disks automatically, so create and mount `/var/lib/rask` first.

### Option A (Production): Dedicated partition or NVMe drive

Replace `/dev/nvme1n1` with your spare drive or partition (**double-check with `lsblk` — `mkfs.btrfs` erases the target device**):

```bash
sudo apt-get update && sudo apt-get install -y btrfs-progs
lsblk -f                                         # confirm the unused device!
sudo mkfs.btrfs -L rask-data /dev/nvme1n1
sudo mkdir -p /var/lib/rask
sudo mount -o noatime /dev/nvme1n1 /var/lib/rask

# Persist across reboots:
UUID="$(sudo blkid -s UUID -o value /dev/nvme1n1)"
echo "UUID=${UUID} /var/lib/rask btrfs noatime 0 0" | sudo tee -a /etc/fstab
```

### Option B (Quick evaluation / single-disk server): Sparse loopback `btrfs` file

If you do not have a spare partition yet, you can evaluate Rask on a sparse `btrfs` file (adjust `100G` to fit your disk):

```bash
sudo apt-get update && sudo apt-get install -y btrfs-progs
sudo truncate -s 100G /var/lib/rask.btrfs.img
sudo mkfs.btrfs -L rask-data /var/lib/rask.btrfs.img
sudo mkdir -p /var/lib/rask
sudo mount -o loop,noatime /var/lib/rask.btrfs.img /var/lib/rask

# Persist across reboots:
echo "/var/lib/rask.btrfs.img /var/lib/rask btrfs loop,noatime 0 0" | sudo tee -a /etc/fstab
```

Confirm `/var/lib/rask` is mounted as `btrfs`:

```bash
stat -f -c %T /var/lib/rask   # must print: btrfs
```

---

## 2. Install Rask & Host Dependencies

### Option A: Verified one-line installer

Downloads the release tarball and `SHA256SUMS.txt` over HTTPS, verifies the SHA-256 checksum before unpacking, and runs `setup-host.sh`:

```bash
curl -fsSL https://github.com/rask-ci/rask/releases/latest/download/install.sh | sudo bash
```

To pin a specific release tag (or custom paths):

```bash
curl -fsSL https://github.com/rask-ci/rask/releases/download/v0.1.0/install.sh \
  | sudo bash -s -- --version v0.1.0
```

### Option B: Manual verified `.tar.gz` install

```bash
VERSION="v0.1.0"
BASE_URL="https://github.com/rask-ci/rask/releases/download/${VERSION}"
curl -fsSLO "${BASE_URL}/rask-${VERSION}-linux-x86_64.tar.gz"
curl -fsSLO "${BASE_URL}/SHA256SUMS.txt"
sha256sum -c SHA256SUMS.txt \
  && tar -xzf "rask-${VERSION}-linux-x86_64.tar.gz" \
  && (cd "rask-${VERSION}-linux-x86_64" && sudo ./setup-host.sh --binary ./rask-host)
```

What `setup-host.sh` installs (idempotent — safe to re-run):
- Ubuntu packages: `e2fsprogs`, `nftables`, `iproute2`, `conntrack`, `curl`, `ca-certificates`, `btrfs-progs`, `qemu-system-x86`, `ovmf`, `dosfstools`, `mtools`, `xorriso`.
- SHA-256-verified Firecracker `v1.17.0` (`firecracker`, `jailer`) and guest kernel `vmlinux-6.1.188` in `/var/lib/rask/`.
- `/usr/local/bin/rask-host`, `/var/lib/rask/rask-init-linux`, and `/var/lib/rask/rask-init-windows.exe`.
- `/etc/sysctl.d/99-rask.conf` (`net.ipv4.ip_forward = 1`).
- `/etc/rask/` (`0700`) and systemd units: `rask-host.service` (with cgroup v2 `Delegate=yes` + `DelegateSubgroup=host`), `rask-watch.service`, and `rask-watch.timer`.

Verify the installation:

```bash
rask-host --version
ls -la /var/lib/rask/firecracker /var/lib/rask/jailer /var/lib/rask/vmlinux /var/lib/rask/rask-init-linux /var/lib/rask/rask-init-windows.exe
```

---

## 3. Build Bare OS Bases

Rask never downloads operating system images automatically. You supply official Ubuntu and/or Windows media locally; `rask-host base build` caches small open-source helpers (GitHub Actions runner, `virtio-win`, Git for Windows) under `/var/lib/rask/cache/` with pinned SHA-256 verification.

### Linux bare base (Ubuntu 24.04, ~45 s)

Download and verify the official Ubuntu 24.04 minimal rootfs tarball:

```bash
mkdir -p /tmp/rask-media && cd /tmp/rask-media
curl -fsSLO https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz
curl -fsSLO https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/SHA256SUMS
grep "ubuntu-base-24.04.5-base-amd64.tar.gz" SHA256SUMS | sha256sum -c - \
  && sudo rask-host base build \
    --os linux \
    --tarball /tmp/rask-media/ubuntu-base-24.04.5-base-amd64.tar.gz
```

This creates a `100 GiB` sparse `.ext4` base (~1.3 GiB allocated) under `/var/lib/rask/bases/linux/` containing Ubuntu 24.04, `sudo`, `ca-certificates`, `curl`, `git`, `git-lfs`, `libicu`, user `runner` (UID 1000), `rask-init-linux`, and the GitHub Actions runner, and atomically activates `/var/lib/rask/bases/linux/current`.

### Windows bare base (Windows Server 2025, optional)

Download an official **Windows Server 2025 Standard (Desktop Experience)** x64 ISO (from your Microsoft Volume Licensing / M365 portal, or the official 180-day Microsoft Evaluation Center ISO for testing) and run:

```bash
sudo rask-host base build \
  --os windows \
  --iso /path/to/win2025.iso
```

This runs a completely offline unattended QEMU installation (`-nic none`) producing a `150 GiB` sparse `.raw` UEFI GPT + NTFS disk (~10 GiB allocated) with VirtIO drivers, Git for Windows, `LongPathsEnabled=1`, `rask-init-windows.exe` service, and the GitHub Actions runner. Expect ~10–15 minutes on bare metal (or ~35–40 minutes under nested KVM).

### Verify locally without GitHub (optional smoke test)

`rask-host github` creates per-job isolated network namespaces and numeric UIDs automatically. To run a quick offline manual smoke test with `rask-host run` before configuring GitHub, create a temporary `tap0` device, boot a test VM, and remove `tap0` afterwards:

```bash
sudo ip tuntap add dev tap0 mode tap
sudo ip link set tap0 up

cat <<'EOF' > /tmp/rask-smoke.sh
#!/bin/sh
set -eu
echo "Hello from Rask VM! user=$(id -un) kernel=$(uname -r)"
EOF

sudo rask-host run --os linux --start-from base --script /tmp/rask-smoke.sh --no-jailer
sudo rask-host images list
sudo ip link del tap0
```

### Offline & multi-base options

- On Windows, pass `--runner PATH`, `--virtio-iso PATH`, and `--git-installer PATH` for a 100% air-gapped base build. On Linux, `--runner PATH` avoids downloading the GitHub Actions runner binary, while `base build` still runs `apt-get` inside the unpacked rootfs to install `sudo`, `ca-certificates`, `curl`, `git`, `git-lfs`, and `libicu` (requiring either outbound Ubuntu repository access or a local apt mirror/cache configured in the rootfs).
- Pass `--skip-activate` to build a new base without switching `current`; switch later with `sudo rask-host base activate <os>/<name>`.

---

## 4. Create a GitHub App & Configure `/etc/rask/host.json`

### Step 4.1: Create the GitHub App

In GitHub, open **Organization Settings → Developer settings → GitHub Apps → New GitHub App** (or **Personal Settings → Developer settings → GitHub Apps** for a personal account):

1. **GitHub App name:** e.g. `rask-ci-host` (must be globally unique on GitHub).
2. **Homepage URL:** e.g. `https://github.com/rask-ci/rask`.
3. **Webhook:** uncheck **Active** (Rask polls outbound; no webhook URL needed).
4. **Repository permissions:**
   - **Actions:** Read and write
   - **Checks:** Read and write
   - **Contents:** Read-only (used to verify commit ancestry on `refs/heads/<branch>` for `rask-save=`)
   - **Administration:** Read and write *(only required if using `"scope": "repo"` on a personal account; not needed for `"scope": "org"`)*
5. **Organization permissions** *(required for `"scope": "org"`, recommended for organizations)*:
   - **Self-hosted runners:** Read and write
6. **Where can this GitHub App be installed?** Select **Only on this account**.
7. Click **Create GitHub App**.
8. Note the **App ID** shown at the top of the app page (`app_id`).
9. Scroll down to **Private keys** → **Generate a private key** → save the downloaded `.pem` file.
10. Click **Install App** (left sidebar) → install it on your organization/account and select the exact repositories you want Rask to watch.
11. Look at the browser URL after installing: `https://github.com/organizations/<org>/settings/installations/<INSTALLATION_ID>` (or `/settings/installations/<INSTALLATION_ID>` for personal accounts). That trailing integer is your `installation_id`.

### Step 4.2: Private repositories, fork PR approval & Default runner group (`scope: "org"`)

> **Private repositories only:** Do not connect Rask hosts to public repositories. Because GitHub always attaches `self-hosted` to every JIT runner and dispatches any queued job whose `runs-on` labels are a subset (including a fork PR requesting `runs-on: self-hosted`), require maintainer approval for fork pull request workflows in your repository/organization **Actions** settings (or disable fork workflows). As defense in depth, `rask-host` pauses new JIT runner registration whenever a queued fork job requesting `self-hosted` is detected.
>
> **Organizations using `"scope": "org"`:** GitHub registers org-level JIT runners in the organization's **Default** runner group (`runner_group_id: 1`). To prevent unconfigured repositories in the same organization from claiming your Rask runners, go to **Organization Settings → Actions → Runner groups → Default → Repository access**, choose **Selected repositories**, and select the exact same repositories listed in `host.json` (`"repos"`).

### Step 4.3: Install the `.pem` key and write `/etc/rask/host.json`

Copy your private key with strict `0600` permissions (Rask refuses to start if the key is group- or world-readable):

```bash
sudo install -m 0600 /path/to/your-app.private-key.pem /etc/rask/github-app.pem
```

Create `/etc/rask/host.json` (`0600`):

```bash
sudo tee /etc/rask/host.json > /dev/null <<'EOF'
{
  "org": "your-org",
  "scope": "org",
  "repos": ["your-game"],
  "app_id": 123456,
  "installation_id": 78901234,
  "private_key_path": "/etc/rask/github-app.pem",
  "data_dir": "/var/lib/rask",
  "poll_seconds": 5,
  "vm_vcpus": 4,
  "vm_memory_mib": 12288,
  "slots": 1
}
EOF
sudo chmod 0600 /etc/rask/host.json
```

*(For a personal account repository, set `"org": "your-username"` and `"scope": "repo"`.)*

> **One `rask-host` per watched repository:** Do not list the same repository in `"repos"` on two simultaneously running `rask-host` daemons (they would race on queued jobs, `needs:` chains, and host-local rejections). Scale concurrency on one machine with `"slots"`, or run multiple hosts watching **non-overlapping** `"repos"` (which may share one S3 bucket for bases and image backup/migration).

### Optional `host.json` fields

| Field | Default | Range / Notes |
|---|---|---|
| `scope` | `"org"` | `"org"` (organization runners) or `"repo"` (personal account / repo runners) |
| `github_api_base` | `"https://api.github.com"` | HTTPS URL (e.g. GitHub Enterprise Server) |
| `data_dir` | `"/var/lib/rask"` | Must be on `btrfs` |
| `poll_seconds` | `10` | `1..=300` seconds between GitHub API polls |
| `vm_vcpus` | `4` | `1..=64` vCPUs per VM |
| `vm_memory_mib` | `12288` | `512..=262144` MiB RAM per VM |
| `slots` | `1` | Max concurrent VMs; startup checks host RAM fits `2 GiB + slots * (vm_memory_mib + max(128, ceil(1%)))` |
| `egress_allow` | `[]` | Array of `"<ipv4>:<tcp-port>"` exceptions allowed through the RFC1918/host firewall drop (e.g. an internal floating licence server) |
| `run_log_retention_days` | `14` | `1..=3650` days before pruning old run logs under `<data-dir>/runs/` |
| `run_log_max_mib` | `2048` | `64..=1048576` MiB total run-log cap |
| `image_versions_keep` | `2` | `1..=100` versions retained per image on local disk |
| `min_free_mib` | `10240` | `512..=1048576` MiB minimum free space before rejecting new jobs |
| `storage` | omitted | Optional S3 chunk-sync configuration (see below) |

---

## 5. Start & Monitor `rask-host`

```bash
sudo systemctl start rask-host.service rask-watch.timer
sudo systemctl status rask-host.service rask-watch.timer --no-pager
sudo journalctl -u rask-host.service -f
```

Next, follow [docs/scenarios.md](scenarios.md) starting with the 1-minute [Hello World smoke test](../examples/hello-world.yml).

---

## 6. Optional: S3 Chunk Sync (Backup, DR, or Multi-Host Image Sharing)

By default, Rask stores everything on local NVMe `btrfs` with zero cloud dependencies. To back up saved images to any S3-compatible bucket (AWS S3, Hetzner Object Storage, Cloudflare R2, GCS HMAC, or self-hosted VersityGW) and delta-sync across hosts:

1. Create a mode-`0600` credentials file `/etc/rask/s3-creds.json` (inline secrets inside `host.json` are refused):

```bash
sudo install -m 0600 /dev/null /etc/rask/s3-creds.json
sudo tee /etc/rask/s3-creds.json > /dev/null <<'EOF'
{
  "access_key_id": "YOUR_ACCESS_KEY",
  "secret_access_key": "YOUR_SECRET_KEY"
}
EOF
```

*(On AWS EC2 with an instance IAM role, use `{ "type": "ec2_imds" }` instead of a credentials file.)*

2. Add `"storage"` to `/etc/rask/host.json`:

```json
  "storage": {
    "type": "s3",
    "endpoint": "https://s3.us-east-1.amazonaws.com",
    "region": "us-east-1",
    "bucket": "my-studio-rask-images",
    "prefix": "rask",
    "path_style": true,
    "concurrency": 8,
    "auth": {
      "type": "file",
      "path": "/etc/rask/s3-creds.json"
    }
  }
```

3. Push your bare base(s) once so other hosts can pull bases and CoW-dedup against them:

```bash
sudo rask-host base push linux/<base-name> --config /etc/rask/host.json
```

When `storage` is configured, `rask-host github` automatically delta-pushes saved images (`FIEMAP` extent diff -> 4 MiB `zstd` chunks), automatically delta-pulls missing/newer images on demand, protects unsynced versions across crashes/outages, and LRU-evicts old synced local images if disk space drops below `min_free_mib`. See [docs/scenarios.md](scenarios.md#5-optional-s3-sync--scheduled-garbage-collection) and [examples/s3-gc.yml](../examples/s3-gc.yml) for scheduled bucket garbage collection.
