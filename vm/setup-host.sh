#!/usr/bin/env bash
# Sets up a Linux machine as a Rask host.
# Run as root on Ubuntu 24.04 or 26.04 (idempotent: safe to re-run).
# Usage: sudo vm/setup-host.sh [--binary PATH] [--init-linux PATH] [--init-windows PATH] [--data-dir DIR] [--config PATH]
#
# What it does:
#   1. Verifies x86_64, /dev/kvm, and btrfs on DATA_DIR (never formats disks).
#   2. Installs required host packages (e2fsprogs, nftables, iproute2, conntrack, curl, ca-certificates, btrfs-progs, qemu-system-x86, ovmf, dosfstools, mtools, xorriso).
#   3. Downloads and SHA-256 verifies Firecracker v1.17.0 (firecracker, jailer) and guest kernel vmlinux-6.1.188 into DATA_DIR.
#   4. Enables net.ipv4.ip_forward = 1 via /etc/sysctl.d/99-rask.conf.
#   5. Creates /etc/rask (0700) and installs rask-host.service, rask-watch.service, and rask-watch.timer (1-minute interval).
#   6. Installs rask-host (when --binary PATH is given) plus sibling or explicitly specified rask-init-linux and rask-init-windows.exe into DATA_DIR.
set -euo pipefail

# --- Pinned versions and SHA-256 checksums ---
FIRECRACKER_VERSION="v1.17.0"
FIRECRACKER_URL="https://github.com/firecracker-microvm/firecracker/releases/download/${FIRECRACKER_VERSION}/firecracker-${FIRECRACKER_VERSION}-x86_64.tgz"
FIRECRACKER_TGZ_SHA256="06094a1108ae9e82aa4c23a775aa92758f53f1175d422270d9d6162cb9ade558"
FIRECRACKER_BIN_SHA256="99ad0f5cd0514a88aad0e9ae8cfdb3cc3b4ab9d190e1194602406c786b5de7a5"
JAILER_BIN_SHA256="65ef226e96f0ceda55ba643f445801ef2cc0ea667ef67cad8ac4f406c9c8434f"

KERNEL_URL="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261105-6ea6634994fa-0/x86_64/vmlinux-6.1.188"
KERNEL_SHA256="31fe88d6c72b93d5c9c63cca599ccadec49fd35673bbfd04850d6c00ff27f032"

# --- Defaults ---
DATA_DIR="/var/lib/rask"
CONFIG_PATH="/etc/rask/host.json"
RASK_HOST_BIN="/usr/local/bin/rask-host"
BINARY_SOURCE=""
INIT_LINUX_SOURCE=""
INIT_WINDOWS_SOURCE=""
SYSCTL_FILE="/etc/sysctl.d/99-rask.conf"
SYSTEMD_DIR="/etc/systemd/system"

usage() {
    echo "Usage: sudo $0 [--binary PATH] [--init-linux PATH] [--init-windows PATH] [--data-dir DIR] [--config PATH]" >&2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --binary)
            [ "$#" -ge 2 ] || { echo "ERROR: --binary requires a path. To fix: pass --binary /path/to/rask-host." >&2; exit 2; }
            BINARY_SOURCE="$2"
            shift 2
            ;;
        --init-linux)
            [ "$#" -ge 2 ] || { echo "ERROR: --init-linux requires a path. To fix: pass --init-linux /path/to/rask-init-linux." >&2; exit 2; }
            INIT_LINUX_SOURCE="$2"
            shift 2
            ;;
        --init-windows)
            [ "$#" -ge 2 ] || { echo "ERROR: --init-windows requires a path. To fix: pass --init-windows /path/to/rask-init-windows.exe." >&2; exit 2; }
            INIT_WINDOWS_SOURCE="$2"
            shift 2
            ;;
        --data-dir)
            [ "$#" -ge 2 ] || { echo "ERROR: --data-dir requires a path. To fix: pass --data-dir /var/lib/rask." >&2; exit 2; }
            DATA_DIR="$2"
            shift 2
            ;;
        --config)
            [ "$#" -ge 2 ] || { echo "ERROR: --config requires a path. To fix: pass --config /etc/rask/host.json." >&2; exit 2; }
            CONFIG_PATH="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument '$1'. To fix: check allowed options below." >&2
            usage
            exit 2
            ;;
    esac
done

validate_path_arg() {
    local flag="$1"
    local val="$2"
    if [ -z "$val" ]; then
        echo "ERROR: $flag must not be empty. To fix: pass a non-empty filesystem path." >&2
        exit 2
    fi
    case "$val" in
        *$'\n'*|*$'\r'*)
            echo "ERROR: $flag path must not contain newlines. To fix: pass a single-line filesystem path." >&2
            exit 2
            ;;
    esac
}

# Quote one argument for a systemd ExecStart= line: double-quoted with \, ", %, and $ escaped.
systemd_quote() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//%/%%}"
    s="${s//\$/\$\$}"
    printf '"%s"' "$s"
}

validate_path_arg --data-dir "$DATA_DIR"
validate_path_arg --config "$CONFIG_PATH"

# --- 1. Root, architecture, KVM, and btrfs checks ---
if [ "$(id -u)" != "0" ]; then
    echo "ERROR: $0 must run as root. To fix: re-run with sudo $0." >&2
    exit 1
fi

ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ]; then
    echo "ERROR: unsupported architecture '$ARCH' (Rask Firecracker hosts require x86_64). To fix: run on an x86_64 Linux host." >&2
    exit 1
fi

if [ ! -c /dev/kvm ]; then
    echo "ERROR: /dev/kvm is missing. To fix: enable hardware virtualization (VT-x/AMD-V) in BIOS/hypervisor and load kvm_intel or kvm_amd." >&2
    exit 1
fi

if [ -n "$BINARY_SOURCE" ] && [ ! -f "$BINARY_SOURCE" ]; then
    echo "ERROR: --binary path '$BINARY_SOURCE' does not exist or is not a file. To fix: build static rask-host (cargo build --release -p rask-host --features s3 --target x86_64-unknown-linux-musl) and pass its path." >&2
    exit 1
fi
if [ -n "$INIT_LINUX_SOURCE" ] && [ ! -f "$INIT_LINUX_SOURCE" ]; then
    echo "ERROR: --init-linux path '$INIT_LINUX_SOURCE' does not exist or is not a file. To fix: build static rask-init-linux (cargo build --release -p rask-init-linux --target x86_64-unknown-linux-musl) and pass its path." >&2
    exit 1
fi
if [ -n "$INIT_WINDOWS_SOURCE" ] && [ ! -f "$INIT_WINDOWS_SOURCE" ]; then
    echo "ERROR: --init-windows path '$INIT_WINDOWS_SOURCE' does not exist or is not a file. To fix: build rask-init-windows.exe (cargo build --release -p rask-init-windows --target x86_64-pc-windows-gnu) and pass its path." >&2
    exit 1
fi

# Verify DATA_DIR (or its nearest existing parent) is on btrfs; never format a disk automatically.
CHECK_PATH="$DATA_DIR"
while [ ! -e "$CHECK_PATH" ] && [ "$CHECK_PATH" != "/" ]; do
    CHECK_PATH="$(dirname "$CHECK_PATH")"
done
FS_TYPE="$(stat -f -c %T "$CHECK_PATH")"
if [ "$FS_TYPE" != "btrfs" ]; then
    echo "ERROR: $DATA_DIR is on '$FS_TYPE', not btrfs (checked at $CHECK_PATH). To fix: mount a dedicated btrfs partition at $DATA_DIR and re-run." >&2
    exit 1
fi

# --- 2. Host packages ---
REQUIRED_PACKAGES=(
    e2fsprogs nftables iproute2 conntrack curl ca-certificates btrfs-progs
    qemu-system-x86 ovmf dosfstools mtools xorriso
)
MISSING_PACKAGES=()
if command -v dpkg-query >/dev/null 2>&1; then
    for pkg in "${REQUIRED_PACKAGES[@]}"; do
        if ! dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
            MISSING_PACKAGES+=("$pkg")
        fi
    done
    if [ "${#MISSING_PACKAGES[@]}" -gt 0 ]; then
        echo "Installing missing host packages: ${MISSING_PACKAGES[*]}"
        DEBIAN_FRONTEND=noninteractive apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${MISSING_PACKAGES[@]}"
    else
        echo "Host packages already installed."
    fi
else
    echo "ERROR: dpkg-query/apt-get not found; automatic package installation only supports Ubuntu/Debian. To fix: install ${REQUIRED_PACKAGES[*]} with your distribution's package manager." >&2
    exit 1
fi

for cmd in mkfs.ext4 nft ip tc conntrack curl btrfs qemu-system-x86_64 mkfs.vfat mcopy xorriso; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "ERROR: required command '$cmd' is not on PATH after package install. To fix: add its directory (often /usr/sbin) to PATH." >&2
        exit 1
    fi
done

for ovmf_file in /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_VARS_4M.fd; do
    if [ ! -f "$ovmf_file" ]; then
        echo "ERROR: required OVMF UEFI firmware file '$ovmf_file' is missing after package install. To fix: reinstall the 'ovmf' package." >&2
        exit 1
    fi
done

# --- 3. Directories ---
install -d -m 0755 "$DATA_DIR" "$DATA_DIR/bases" "$DATA_DIR/bases/linux" "$DATA_DIR/bases/windows"
install -d -m 0700 "$DATA_DIR/images" "$DATA_DIR/images/linux" "$DATA_DIR/images/windows" "$DATA_DIR/jail"
install -d -m 0711 "$DATA_DIR/runs"
# Only create a dedicated config directory with mode 0700 when it does not already exist;
# never chmod an existing shared parent directory such as /etc.
CONFIG_DIR="$(dirname "$CONFIG_PATH")"
if [ ! -d "$CONFIG_DIR" ]; then
    install -d -m 0700 "$CONFIG_DIR"
fi

# --- 4. Firecracker, jailer, and guest kernel (SHA-256 verified, idempotent) ---
file_matches_sha256() {
    local file="$1"
    local expected="$2"
    [ -f "$file" ] && printf '%s  %s\n' "$expected" "$file" | sha256sum -c --quiet -
}

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

if file_matches_sha256 "$DATA_DIR/firecracker" "$FIRECRACKER_BIN_SHA256" \
    && file_matches_sha256 "$DATA_DIR/jailer" "$JAILER_BIN_SHA256"; then
    echo "Firecracker $FIRECRACKER_VERSION and jailer already installed and verified in $DATA_DIR."
else
    echo "Downloading Firecracker $FIRECRACKER_VERSION..."
    TGZ="$STAGE/firecracker.tgz"
    curl -fsSL -o "$TGZ" "$FIRECRACKER_URL"
    if ! printf '%s  %s\n' "$FIRECRACKER_TGZ_SHA256" "$TGZ" | sha256sum -c --quiet -; then
        echo "ERROR: downloaded $FIRECRACKER_URL failed SHA-256 verification. To fix: check network/URL and pinned checksum." >&2
        exit 1
    fi
    tar -xzf "$TGZ" -C "$STAGE"
    FC_SRC="$STAGE/release-${FIRECRACKER_VERSION}-x86_64/firecracker-${FIRECRACKER_VERSION}-x86_64"
    JAILER_SRC="$STAGE/release-${FIRECRACKER_VERSION}-x86_64/jailer-${FIRECRACKER_VERSION}-x86_64"
    if ! file_matches_sha256 "$FC_SRC" "$FIRECRACKER_BIN_SHA256"; then
        echo "ERROR: extracted firecracker binary failed SHA-256 verification." >&2
        exit 1
    fi
    if ! file_matches_sha256 "$JAILER_SRC" "$JAILER_BIN_SHA256"; then
        echo "ERROR: extracted jailer binary failed SHA-256 verification." >&2
        exit 1
    fi
    install -m 0755 "$FC_SRC" "$DATA_DIR/firecracker"
    install -m 0755 "$JAILER_SRC" "$DATA_DIR/jailer"
    echo "Installed verified firecracker and jailer into $DATA_DIR."
fi

if file_matches_sha256 "$DATA_DIR/vmlinux" "$KERNEL_SHA256"; then
    echo "Guest kernel vmlinux-6.1.188 already installed and verified in $DATA_DIR."
else
    echo "Downloading guest kernel vmlinux-6.1.188..."
    KERNEL_SRC="$STAGE/vmlinux"
    curl -fsSL -o "$KERNEL_SRC" "$KERNEL_URL"
    if ! file_matches_sha256 "$KERNEL_SRC" "$KERNEL_SHA256"; then
        echo "ERROR: downloaded $KERNEL_URL failed SHA-256 verification. To fix: check network/URL and pinned checksum." >&2
        exit 1
    fi
    install -m 0644 "$KERNEL_SRC" "$DATA_DIR/vmlinux"
    echo "Installed verified vmlinux into $DATA_DIR."
fi

# --- 5. Optional rask-host and guest init binary install ---
if [ -n "$BINARY_SOURCE" ]; then
    install -m 0755 "$BINARY_SOURCE" "$RASK_HOST_BIN"
    echo "Installed rask-host to $RASK_HOST_BIN."
    BINARY_DIR="$(dirname "$BINARY_SOURCE")"
    if [ -z "$INIT_LINUX_SOURCE" ] && [ -f "$BINARY_DIR/rask-init-linux" ] && [ ! -L "$BINARY_DIR/rask-init-linux" ]; then
        INIT_LINUX_SOURCE="$BINARY_DIR/rask-init-linux"
    fi
    if [ -z "$INIT_WINDOWS_SOURCE" ] && [ -f "$BINARY_DIR/rask-init-windows.exe" ] && [ ! -L "$BINARY_DIR/rask-init-windows.exe" ]; then
        INIT_WINDOWS_SOURCE="$BINARY_DIR/rask-init-windows.exe"
    fi
fi
if [ -n "$INIT_LINUX_SOURCE" ]; then
    install -m 0755 "$INIT_LINUX_SOURCE" "$DATA_DIR/rask-init-linux"
    echo "Installed rask-init-linux to $DATA_DIR/rask-init-linux."
fi
if [ -n "$INIT_WINDOWS_SOURCE" ]; then
    install -m 0644 "$INIT_WINDOWS_SOURCE" "$DATA_DIR/rask-init-windows.exe"
    echo "Installed rask-init-windows.exe to $DATA_DIR/rask-init-windows.exe."
fi

# --- 6. sysctl (IPv4 forwarding for VM egress) ---
cat > "$SYSCTL_FILE" <<'EOF'
# Required by rask-host github for per-VM veth/netns egress.
net.ipv4.ip_forward = 1
EOF
chmod 0644 "$SYSCTL_FILE"
sysctl --quiet -p "$SYSCTL_FILE"
if [ "$(cat /proc/sys/net/ipv4/ip_forward)" != "1" ]; then
    echo "ERROR: /proc/sys/net/ipv4/ip_forward is not 1 after applying $SYSCTL_FILE. To fix: inspect sysctl settings and kernel permissions." >&2
    exit 1
fi
echo "Enabled net.ipv4.ip_forward = 1 ($SYSCTL_FILE)."

# --- 7. Systemd units ---
QUOTED_BIN="$(systemd_quote "$RASK_HOST_BIN")"
QUOTED_CONFIG="$(systemd_quote "$CONFIG_PATH")"
QUOTED_DATA_DIR="$(systemd_quote "$DATA_DIR")"

cat > "$SYSTEMD_DIR/rask-host.service" <<EOF
[Unit]
Description=Rask CI host
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${QUOTED_BIN} github --config ${QUOTED_CONFIG}
# Delegate this service's cgroup subtree to rask-host: systemd places rask-host in
# <service>/host so per-VM cgroups live in <service>/rask-jobs/<run-id>. Default KillMode=control-group
# stops running VMs on systemctl stop; raise TasksMax= if running many concurrent slots.
Delegate=yes
DelegateSubgroup=host
Restart=on-failure
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
EOF

cat > "$SYSTEMD_DIR/rask-watch.service" <<EOF
[Unit]
Description=Rask overdue VM watcher

[Service]
Type=oneshot
ExecStart=${QUOTED_BIN} watch --data-dir ${QUOTED_DATA_DIR}
EOF

cat > "$SYSTEMD_DIR/rask-watch.timer" <<'EOF'
[Unit]
Description=Run Rask overdue VM watcher every minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=5s
Unit=rask-watch.service

[Install]
WantedBy=timers.target
EOF

chmod 0644 "$SYSTEMD_DIR/rask-host.service" "$SYSTEMD_DIR/rask-watch.service" "$SYSTEMD_DIR/rask-watch.timer"
systemctl daemon-reload
systemctl enable --quiet rask-host.service
if [ -x "$RASK_HOST_BIN" ]; then
    systemctl enable --now --quiet rask-watch.timer
    echo "Enabled and started rask-watch.timer."
else
    systemctl enable --quiet rask-watch.timer
    echo "Enabled rask-watch.timer (start it with 'systemctl start rask-watch.timer' once $RASK_HOST_BIN is installed)."
fi

# --- 8. Summary and next steps ---
echo ""
echo "Rask host setup complete."
MISSING_STEPS=0
if [ ! -x "$RASK_HOST_BIN" ]; then
    echo "  Next: install the rask-host binary to $RASK_HOST_BIN (or re-run with --binary PATH)."
    MISSING_STEPS=1
fi
if [ ! -x "$DATA_DIR/rask-init-linux" ] && [ ! -f "$DATA_DIR/rask-init-windows.exe" ]; then
    echo "  Next: install rask-init-linux / rask-init-windows.exe into $DATA_DIR (or re-run with --binary /path/to/release-bundle/rask-host)."
    MISSING_STEPS=1
fi
if [ ! -f "$DATA_DIR/bases/linux/current" ] && [ ! -f "$DATA_DIR/bases/windows/current" ]; then
    echo "  Next: build a bare OS base with: rask-host base build --os linux --tarball <ubuntu-base.tar.gz> (or --os windows --iso <win2025.iso>)."
    MISSING_STEPS=1
fi
if [ ! -f "$CONFIG_PATH" ]; then
    echo "  Next: create $CONFIG_PATH and your mode-600 GitHub App .pem under $(dirname "$CONFIG_PATH")/."
    MISSING_STEPS=1
fi
if [ "$MISSING_STEPS" = "0" ]; then
    echo "  All host files are present. Start the host with: systemctl start rask-host.service"
else
    echo "  Once the items above are in place, start the host with: systemctl start rask-host.service"
fi
