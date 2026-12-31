#!/usr/bin/env bash
# Verified one-line installer for a Rask Linux x86_64 host.
#
# Usage:
#   curl -fsSL https://github.com/rask-ci/rask/releases/latest/download/install.sh | sudo bash
#   curl -fsSL https://github.com/rask-ci/rask/releases/download/v0.1.0/install.sh | sudo bash -s -- --version v0.1.0
#
# What it does:
#   1. Resolves the requested release tag (or latest GitHub Release).
#   2. Downloads rask-<tag>-linux-x86_64.tar.gz and SHA256SUMS.txt over HTTPS.
#   3. Verifies the archive SHA-256 checksum before unpacking anything.
#   4. Runs the verified bundle's setup-host.sh to install host packages, Firecracker,
#      guest kernel, systemd units, rask-host, rask-init-linux, and rask-init-windows.exe.
set -euo pipefail

usage() {
    cat >&2 <<'EOF'
Usage: sudo install.sh [--version vX.Y.Z] [--data-dir DIR] [--config PATH] [--base-url URL]

Options:
  --version TAG     Release tag to install (e.g. v0.1.0; default: latest GitHub Release)
  --data-dir DIR    Rask btrfs data directory forwarded to setup-host.sh (default: /var/lib/rask)
  --config PATH     Path to host.json forwarded to setup-host.sh (default: /etc/rask/host.json)
  --base-url URL    Override release download directory (https:// or loopback http://127.0.0.1:<port>)
  -h, --help        Show this help message
EOF
}

# Wrapped in main() so a truncated `curl | sudo bash` download never executes partially.
main() {
    local REPO_URL="https://github.com/rask-ci/rask"
    local VERSION="${RASK_VERSION:-}"
    local BASE_URL=""
    local DATA_DIR=""
    local CONFIG_PATH=""

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version)
                [ "$#" -ge 2 ] || { echo "ERROR: --version requires a tag (e.g. v0.1.0). To fix: pass --version v0.1.0." >&2; exit 2; }
                VERSION="$2"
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
            --base-url)
                [ "$#" -ge 2 ] || { echo "ERROR: --base-url requires a URL. To fix: pass an https:// release base URL." >&2; exit 2; }
                BASE_URL="${2%/}"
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

    # --- 1. Root, architecture, and tool checks ---
    if [ "$(id -u)" != "0" ]; then
        echo "ERROR: install.sh must run as root. To fix: re-run with 'sudo bash'." >&2
        exit 1
    fi

    local ARCH
    ARCH="$(uname -m)"
    if [ "$ARCH" != "x86_64" ]; then
        echo "ERROR: unsupported architecture '$ARCH' (Rask Linux hosts require x86_64). To fix: run on an x86_64 Linux host." >&2
        exit 1
    fi

    local cmd
    for cmd in curl tar sha256sum grep; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            echo "ERROR: required command '$cmd' is not installed. To fix: install '$cmd' (e.g. apt-get install -y curl tar coreutils grep) and re-run." >&2
            exit 1
        fi
    done

    # Validate optional --base-url protocol (HTTPS only, or loopback HTTP for local testing).
    local CURL_PROTO_ARGS=(--proto '=https' --tlsv1.2)
    if [ -n "$BASE_URL" ]; then
        if [[ "$BASE_URL" =~ ^https:// ]]; then
            :
        elif [[ "$BASE_URL" =~ ^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/.*)?$ ]]; then
            CURL_PROTO_ARGS=(--proto '=http,https')
        else
            echo "ERROR: --base-url '$BASE_URL' must use https:// (or loopback http://127.0.0.1:<port> for local testing). To fix: use an https:// URL." >&2
            exit 2
        fi
        if [ -z "$VERSION" ]; then
            echo "ERROR: --base-url requires --version TAG. To fix: pass --version v0.1.0 alongside --base-url." >&2
            exit 2
        fi
    fi

    # --- 2. Resolve release tag ---
    if [ -z "$VERSION" ]; then
        echo "Resolving latest Rask release tag from ${REPO_URL}/releases/latest..."
        local EFFECTIVE_URL
        EFFECTIVE_URL="$(curl --proto '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' "${REPO_URL}/releases/latest")"
        VERSION="${EFFECTIVE_URL##*/}"
    fi

    if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
        echo "ERROR: invalid release tag '${VERSION}'; expected semantic version starting with 'v' (e.g. v0.1.0). To fix: pass --version v0.1.0 explicitly." >&2
        exit 1
    fi

    if [ -z "$BASE_URL" ]; then
        BASE_URL="${REPO_URL}/releases/download/${VERSION}"
    fi

    local BUNDLE="rask-${VERSION}-linux-x86_64"
    local TARBALL="${BUNDLE}.tar.gz"

    # --- 3. Download and SHA-256 verify release bundle ---
    STAGE="$(mktemp -d)"
    chmod 0700 "$STAGE"
    trap 'rm -rf "$STAGE"' EXIT

    echo "Downloading ${TARBALL} and SHA256SUMS.txt from ${BASE_URL}..."
    curl "${CURL_PROTO_ARGS[@]}" -fsSL -o "${STAGE}/${TARBALL}" "${BASE_URL}/${TARBALL}"
    curl "${CURL_PROTO_ARGS[@]}" -fsSL -o "${STAGE}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt"

    local MATCH_COUNT
    MATCH_COUNT="$(grep -Ec "^[0-9a-f]{64}  ${TARBALL//./\\.}$" "${STAGE}/SHA256SUMS.txt" || true)"
    if [ "$MATCH_COUNT" != "1" ]; then
        echo "ERROR: SHA256SUMS.txt from ${BASE_URL} does not contain a unique SHA-256 entry for ${TARBALL}. To fix: check the release tag and SHA256SUMS.txt." >&2
        exit 1
    fi
    grep -E "^[0-9a-f]{64}  ${TARBALL//./\\.}$" "${STAGE}/SHA256SUMS.txt" > "${STAGE}/expected.sha256"

    if ! (cd "$STAGE" && sha256sum -c --quiet expected.sha256); then
        echo "ERROR: ${TARBALL} failed SHA-256 verification against SHA256SUMS.txt. Refusing to unpack." >&2
        exit 1
    fi
    echo "Verified ${TARBALL} SHA-256 checksum."

    # --- 4. Unpack and run verified setup-host.sh ---
    tar --no-same-owner -xzf "${STAGE}/${TARBALL}" -C "$STAGE"

    local rel_file full_path
    for rel_file in setup-host.sh rask-host rask-init-linux rask-init-windows.exe; do
        full_path="${STAGE}/${BUNDLE}/${rel_file}"
        if [ ! -f "$full_path" ] || [ -L "$full_path" ]; then
            echo "ERROR: verified bundle is missing regular file ${BUNDLE}/${rel_file}. To fix: check the release archive." >&2
            exit 1
        fi
    done

    local SETUP_ARGS=(--binary "${STAGE}/${BUNDLE}/rask-host")
    if [ -n "$DATA_DIR" ]; then
        SETUP_ARGS+=(--data-dir "$DATA_DIR")
    fi
    if [ -n "$CONFIG_PATH" ]; then
        SETUP_ARGS+=(--config "$CONFIG_PATH")
    fi

    bash "${STAGE}/${BUNDLE}/setup-host.sh" "${SETUP_ARGS[@]}"
}

main "$@"
