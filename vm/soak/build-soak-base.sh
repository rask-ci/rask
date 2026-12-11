#!/usr/bin/env bash
# Builds a tiny (~100 MiB) Linux Firecracker base disk for local emulated GitHub soak tests.
# Uses the cached Ubuntu minimal rootfs tarball + static rask-init-linux + a pure-bash stub runner
# (zero apt installs, zero network access, runs unprivileged in a user namespace).
# Usage: vm/soak/build-soak-base.sh [output-path]
set -euo pipefail

TARBALL="build/ubuntu-base-24.04.5-base-amd64.tar.gz"
TARBALL_SHA256="e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86"
INIT_BINARY="target/x86_64-unknown-linux-musl/release/rask-init-linux"
OUT_PATH="${1:-build/soak-base-linux.ext4}"
BASE_SIZE="${SOAK_BASE_SIZE:-256M}"

if [ -z "${IN_NAMESPACE:-}" ]; then
    [ "$(id -u)" != 0 ] || { echo "ERROR: run $0 as your normal user, not root. To fix: leave the root shell and re-run." >&2; exit 1; }
    cargo build -q --release --target x86_64-unknown-linux-musl -p rask-init-linux
    exec env IN_NAMESPACE=1 unshare --map-auto --map-root-user --mount -- "$0" "$@"
fi

[ -f "$TARBALL" ] || { echo "ERROR: $TARBALL not found. To fix: download ubuntu-base-24.04.5-base-amd64.tar.gz into build/." >&2; exit 1; }
echo "$TARBALL_SHA256  $TARBALL" | sha256sum -c --quiet - || { echo "ERROR: $TARBALL checksum mismatch. To fix: re-download ubuntu-base-24.04.5-base-amd64.tar.gz." >&2; exit 1; }
[ -x "$INIT_BINARY" ] || { echo "ERROR: $INIT_BINARY not found. To fix: run cargo build --release --target x86_64-unknown-linux-musl -p rask-init-linux." >&2; exit 1; }

TREE="$(mktemp -d "${TMPDIR:-/tmp}/rask-soak-base.XXXXXX")"
trap 'rm -rf "$TREE"' EXIT

tar --numeric-owner -xpf "$TARBALL" -C "$TREE"

# Ensure UID/GID 1000 belongs to `runner` (matching production Linux bases).
chroot "$TREE" userdel -r ubuntu 2>/dev/null || true
chroot "$TREE" groupdel ubuntu 2>/dev/null || true
chroot "$TREE" groupadd --gid 1000 runner
chroot "$TREE" useradd --uid 1000 --gid 1000 --create-home --home-dir /home/runner --shell /bin/bash runner

install -m 0755 "$INIT_BINARY" "$TREE/sbin/init"
mkdir -p "$TREE/opt/actions-runner"

cat > "$TREE/opt/actions-runner/run.sh" <<'RUNNER_EOF'
#!/usr/bin/env bash
# Lightweight stub GitHub Actions runner for Rask soak/chaos testing.
# Speaks plain HTTP/1.0 over bash /dev/tcp to vm/soak/mock-github.py (zero external tools).
set -euo pipefail

JIT=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --jitconfig)
            JIT="${2:-}"
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done

[ -n "$JIT" ] || { echo "SOAK-RUNNER: ERROR missing --jitconfig" >&2; exit 2; }

MOCK_HOST=""
MOCK_PORT=""
RUNNER_ID=""
DECODED_JIT="$(printf '%s' "$JIT" | base64 -d)"
while IFS='=' read -r k v; do
    case "$k" in
        MOCK_HOST) MOCK_HOST="$v" ;;
        MOCK_PORT) MOCK_PORT="$v" ;;
        RUNNER_ID) RUNNER_ID="$v" ;;
    esac
done <<< "$DECODED_JIT"

[ -n "$MOCK_HOST" ] && [ -n "$MOCK_PORT" ] && [ -n "$RUNNER_ID" ] || {
    echo "SOAK-RUNNER: ERROR malformed decoded jitconfig" >&2
    exit 2
}

http_req() {
    local method="$1"
    local path="$2"
    local resp=""
    exec 3<>"/dev/tcp/${MOCK_HOST}/${MOCK_PORT}"
    printf '%s %s HTTP/1.0\r\nHost: %s:%s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n' \
        "$method" "$path" "$MOCK_HOST" "$MOCK_PORT" >&3
    resp="$(cat <&3 || true)"
    exec 3>&-
    # Strip HTTP headers (everything up to the first blank line).
    printf '%s\n' "$resp" | sed -e '1,/^\r*$/d' | tr -d '\r'
}

BODY=""
for attempt in 1 2 3 4 5; do
    if BODY="$(http_req POST "/_mock/runner/pickup?runner_id=${RUNNER_ID}" 2>/dev/null)" && [ -n "$BODY" ]; then
        break
    fi
    sleep 1
done

STATUS=""
JOB_ID=""
ACTION="success"
DURATION_S="2"
WRITE_MIB="0"
EXPECT_MARKER=""
WRITE_MARKER=""
WAIT_IF_GONE_S="0"

while IFS='=' read -r k v; do
    case "$k" in
        STATUS) STATUS="$v" ;;
        JOB_ID) JOB_ID="$v" ;;
        ACTION) ACTION="$v" ;;
        DURATION_S) DURATION_S="$v" ;;
        WRITE_MIB) WRITE_MIB="$v" ;;
        EXPECT_MARKER) EXPECT_MARKER="$v" ;;
        WRITE_MARKER) WRITE_MARKER="$v" ;;
        WAIT_IF_GONE_S) WAIT_IF_GONE_S="$v" ;;
    esac
done <<< "$BODY"

echo "SOAK-RUNNER: runner=$RUNNER_ID status=$STATUS job=$JOB_ID action=$ACTION duration=${DURATION_S}s write_mib=$WRITE_MIB"

if [ "$STATUS" != "ok" ]; then
    if [ "$WAIT_IF_GONE_S" -gt 0 ] 2>/dev/null; then
        echo "SOAK-RUNNER: job gone before pickup; idling ${WAIT_IF_GONE_S}s to exercise host abort"
        sleep "$WAIT_IF_GONE_S"
    fi
    exit 0
fi

W="/home/runner/work"
mkdir -p "$W"

if [ -n "$EXPECT_MARKER" ]; then
    if [ ! -f "$W/$EXPECT_MARKER" ]; then
        echo "SOAK-RUNNER: ERROR expected cache marker '$W/$EXPECT_MARKER' is missing" >&2
        http_req POST "/_mock/runner/complete?runner_id=${RUNNER_ID}&job_id=${JOB_ID}&conclusion=failure&cache_ok=0" >/dev/null || true
        exit 1
    fi
    echo "SOAK-RUNNER: verified cache marker $EXPECT_MARKER"
fi

if [ "$WRITE_MIB" -gt 0 ] 2>/dev/null; then
    dd if=/dev/zero of="$W/soak-payload-${JOB_ID}.bin" bs=1M count="$WRITE_MIB" status=none
    printf 'job=%s runner=%s\n' "$JOB_ID" "$RUNNER_ID" >> "$W/soak-payload-${JOB_ID}.bin"
fi

if [ -n "$WRITE_MARKER" ]; then
    printf '%s\n' "$JOB_ID" > "$W/$WRITE_MARKER"
fi

if [ "$ACTION" = "hang" ]; then
    echo "SOAK-RUNNER: hanging intentionally until host timeout or watcher kills VM"
    sleep 3600
fi

if [ "$ACTION" = "console_spam" ]; then
    echo "SOAK-RUNNER: spamming console briefly"
    yes "soak-console-line-0123456789" | head -n 2000 || true
fi

i=0
while [ "$i" -lt "$DURATION_S" ]; do
    sleep 1
    i=$((i + 1))
    CANCEL_RESP="$(http_req GET "/_mock/runner/job/${JOB_ID}/cancelled" 2>/dev/null || true)"
    if printf '%s\n' "$CANCEL_RESP" | grep -q '^CANCELLED=1$' && [ "$ACTION" != "cancel_stuck" ] && [ "$ACTION" != "cancel_at_save" ]; then
        echo "SOAK-RUNNER: job $JOB_ID cancelled mid-run; exiting cleanly"
        http_req POST "/_mock/runner/complete?runner_id=${RUNNER_ID}&job_id=${JOB_ID}&conclusion=cancelled&cache_ok=1" >/dev/null || true
        exit 1
    fi
done

if [ "$ACTION" = "cancel_stuck" ]; then
    echo "SOAK-RUNNER: ignoring mid-run cancel and hanging until host kills VM"
    sleep 3600
fi

if [ "$ACTION" = "cancel_at_save" ]; then
    echo "SOAK-RUNNER: job $JOB_ID cancelled right at save boundary; exiting 0 so host checks GitHub conclusion"
    http_req POST "/_mock/runner/complete?runner_id=${RUNNER_ID}&job_id=${JOB_ID}&conclusion=cancelled&cache_ok=1" >/dev/null || true
    exit 0
fi

if [ "$ACTION" = "fail" ]; then
    echo "SOAK-RUNNER: job $JOB_ID failing intentionally"
    http_req POST "/_mock/runner/complete?runner_id=${RUNNER_ID}&job_id=${JOB_ID}&conclusion=failure&cache_ok=1" >/dev/null || true
    exit 1
fi

http_req POST "/_mock/runner/complete?runner_id=${RUNNER_ID}&job_id=${JOB_ID}&conclusion=success&cache_ok=1" >/dev/null || true
echo "SOAK-RUNNER: job $JOB_ID succeeded"
exit 0
RUNNER_EOF

chmod 0755 "$TREE/opt/actions-runner/run.sh"
chown -R 1000:1000 "$TREE/opt/actions-runner"

mkdir -p "$(dirname "$OUT_PATH")"
rm -f "${OUT_PATH}.partial"
truncate -s "$BASE_SIZE" "${OUT_PATH}.partial"
mkfs.ext4 -q -F -d "$TREE" "${OUT_PATH}.partial"
mv "${OUT_PATH}.partial" "$OUT_PATH"
echo "DONE: $OUT_PATH ($(du -h "$OUT_PATH" | cut -f1) allocated, $BASE_SIZE sparse)"
