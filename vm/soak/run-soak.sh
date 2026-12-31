#!/usr/bin/env bash
# Runs an emulated GitHub Actions soak/chaos test against the real `rask-host` binary and real
# Firecracker VMs inside an isolated `/var/lib/rask/soak-data` folder (never touches real bases/images).
#
# Run as root on any configured Rask Linux host:
#   sudo vm/soak/run-soak.sh --profile smoke|week|month [--base PATH] [--rask-host PATH]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MOCK_PY="${SCRIPT_DIR}/mock-github.py"

PROFILE="smoke"
SOAK_BASE="/tmp/soak-base-linux.ext4"
WIN_SOAK_BASE=""
RASK_HOST_BIN="/usr/local/bin/rask-host"
PROD_DATA_DIR="/var/lib/rask"
SOAK_DATA_DIR="/var/lib/rask/soak-data"
SOAK_WORK="/tmp/rask-soak"
MOCK_NETNS="rask-mock-gh"
MOCK_VETH_HOST="rmockh"
MOCK_VETH_GUEST="rmockg"
MOCK_HOST_IP="10.200.0.1"
MOCK_GUEST_IP="10.200.0.2"
MOCK_PORT="18080"
UNIT_NAME="rask-soak-host"

usage() {
    echo "Usage: sudo $0 [--profile smoke|week|month|mixed] [--base PATH] [--win-base PATH] [--rask-host PATH]" >&2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --profile) PROFILE="${2:-}"; shift 2 ;;
        --base) SOAK_BASE="${2:-}"; shift 2 ;;
        --win-base) WIN_SOAK_BASE="${2:-}"; shift 2 ;;
        --rask-host) RASK_HOST_BIN="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown argument '$1'" >&2; usage; exit 2 ;;
    esac
done

[ "$(id -u)" = "0" ] || { echo "ERROR: $0 must run as root. To fix: re-run with sudo." >&2; exit 1; }
[ -x "$RASK_HOST_BIN" ] || { echo "ERROR: $RASK_HOST_BIN not found or not executable." >&2; exit 1; }
[ -f "$SOAK_BASE" ] || { echo "ERROR: soak base '$SOAK_BASE' not found. To fix: build it with vm/soak/build-soak-base.sh and pass --base PATH." >&2; exit 1; }
[ -f "$MOCK_PY" ] || { echo "ERROR: $MOCK_PY not found." >&2; exit 1; }

VM_VCPUS=1
VM_MEMORY_MIB=512
case "$PROFILE" in
    smoke)
        SLOTS=4
        BURST_JOBS=18
        BURST_WAVES=1
        JOB_MIN_S=3
        JOB_MAX_S=8
        SIGKILL_CYCLES=1
        ;;
    week)
        SLOTS=6
        BURST_JOBS=80
        BURST_WAVES=3
        JOB_MIN_S=4
        JOB_MAX_S=14
        SIGKILL_CYCLES=2
        ;;
    month)
        SLOTS=8
        BURST_JOBS=150
        BURST_WAVES=6
        JOB_MIN_S=4
        JOB_MAX_S=16
        SIGKILL_CYCLES=3
        ;;
    mixed)
        SLOTS=3
        VM_VCPUS=2
        VM_MEMORY_MIB=4096
        BURST_JOBS=18
        BURST_WAVES=1
        JOB_MIN_S=4
        JOB_MAX_S=10
        SIGKILL_CYCLES=1
        [ -n "$WIN_SOAK_BASE" ] || WIN_SOAK_BASE="/var/lib/rask/soak-base-win.raw"
        [ -f "$WIN_SOAK_BASE" ] || { echo "ERROR: Windows soak base '$WIN_SOAK_BASE' not found. To fix: build it with vm/soak/build-win-soak-base.sh and pass --win-base PATH." >&2; exit 1; }
        ;;
    *)
        echo "ERROR: unknown profile '$PROFILE' (use smoke, week, month, or mixed)." >&2
        exit 2
        ;;
esac

MOCK_PID=""
FWD_PID=""
SAMPLER_PID=""

cleanup() {
    set +e
    [ -n "$SAMPLER_PID" ] && kill "$SAMPLER_PID" 2>/dev/null || true
    systemctl stop "${UNIT_NAME}.service" 2>/dev/null || true
    systemctl reset-failed "${UNIT_NAME}.service" 2>/dev/null || true
    [ -n "$FWD_PID" ] && kill "$FWD_PID" 2>/dev/null || true
    [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null || true
    ip link del "$MOCK_VETH_HOST" 2>/dev/null || true
    ip netns del "$MOCK_NETNS" 2>/dev/null || true
}
trap cleanup EXIT

# Refuse to run if production rask-host.service is active (shared nftables table / netns).
if systemctl is-active --quiet rask-host.service 2>/dev/null; then
    echo "ERROR: rask-host.service is currently active. To fix: systemctl stop rask-host.service before running soak tests." >&2
    exit 1
fi

echo "=== Rask soak test: profile=${PROFILE} slots=${SLOTS} waves=${BURST_WAVES}x${BURST_JOBS} ==="

# 1. Prepare isolated btrfs soak data dir (never touches real /var/lib/rask/{bases,images}).
rm -rf "$SOAK_WORK" "$SOAK_DATA_DIR"
mkdir -p "$SOAK_WORK" "$SOAK_DATA_DIR/bases/linux" "$SOAK_DATA_DIR/images/linux" "$SOAK_DATA_DIR/runs" "$SOAK_DATA_DIR/jail"
ln -s "${PROD_DATA_DIR}/firecracker" "${SOAK_DATA_DIR}/firecracker"
ln -s "${PROD_DATA_DIR}/jailer" "${SOAK_DATA_DIR}/jailer"
ln -s "${PROD_DATA_DIR}/vmlinux" "${SOAK_DATA_DIR}/vmlinux"
cp --sparse=always "$SOAK_BASE" "${SOAK_DATA_DIR}/bases/linux/soak-base.ext4"
printf 'soak-base\n' > "${SOAK_DATA_DIR}/bases/linux/current"
if [ -n "$WIN_SOAK_BASE" ]; then
    mkdir -p "$SOAK_DATA_DIR/bases/windows" "$SOAK_DATA_DIR/images/windows"
    cp --reflink=always "$WIN_SOAK_BASE" "${SOAK_DATA_DIR}/bases/windows/soak-base-win.raw"
    printf 'soak-base-win\n' > "${SOAK_DATA_DIR}/bases/windows/current"
fi

# Throwaway RSA-2048 private key (mode 0600) for GitHub App JWT signing.
openssl genrsa -out "${SOAK_WORK}/app.pem" 2048 2>/dev/null
chmod 0600 "${SOAK_WORK}/app.pem"

cat > "${SOAK_WORK}/host.json" <<EOF
{
  "org": "soak-studio",
  "scope": "org",
  "repos": ["game-main", "game-dlc", "game-tools"],
  "app_id": 99999,
  "installation_id": 88888,
  "private_key_path": "${SOAK_WORK}/app.pem",
  "github_api_base": "http://127.0.0.1:${MOCK_PORT}",
  "data_dir": "${SOAK_DATA_DIR}",
  "poll_seconds": 1,
  "egress_allow": ["${MOCK_GUEST_IP}:${MOCK_PORT}"],
  "vm_vcpus": ${VM_VCPUS},
  "vm_memory_mib": ${VM_MEMORY_MIB},
  "slots": ${SLOTS},
  "run_log_retention_days": 14,
  "run_log_max_mib": 64,
  "image_versions_keep": 2,
  "min_free_mib": 1024
}
EOF

# Seed one expired finished run folder (UUIDv7 from 2022) to verify startup run log pruning.
EXPIRED_RUN_DIR="${SOAK_DATA_DIR}/runs/01800000-0000-7000-8000-000000000001"
mkdir -p "$EXPIRED_RUN_DIR"
printf 'expired soak log\n' > "${EXPIRED_RUN_DIR}/console.log"

# 2. Set up isolated netns for mock-github.py so guest VMs reach it via real egress_allow (FORWARD).
ip link del "$MOCK_VETH_HOST" 2>/dev/null || true
ip netns del "$MOCK_NETNS" 2>/dev/null || true
ip netns add "$MOCK_NETNS"
ip link add "$MOCK_VETH_HOST" type veth peer name "$MOCK_VETH_GUEST"
ip link set "$MOCK_VETH_GUEST" netns "$MOCK_NETNS"
ip addr add "${MOCK_HOST_IP}/30" dev "$MOCK_VETH_HOST"
ip link set "$MOCK_VETH_HOST" up
ip -n "$MOCK_NETNS" link set lo up
ip -n "$MOCK_NETNS" addr add "${MOCK_GUEST_IP}/30" dev "$MOCK_VETH_GUEST"
ip -n "$MOCK_NETNS" link set "$MOCK_VETH_GUEST" up
ip -n "$MOCK_NETNS" route add default via "$MOCK_HOST_IP"

ip netns exec "$MOCK_NETNS" python3 "$MOCK_PY" \
    --bind "$MOCK_GUEST_IP" --port "$MOCK_PORT" \
    --org "soak-studio" \
    --public-base "http://127.0.0.1:${MOCK_PORT}" \
    --guest-host "$MOCK_GUEST_IP" --guest-port "$MOCK_PORT" \
    --page-size 5 > "${SOAK_WORK}/mock-github.log" 2>&1 &
MOCK_PID=$!

python3 "$MOCK_PY" \
    --forward-from "127.0.0.1:${MOCK_PORT}" \
    --forward-to "${MOCK_GUEST_IP}:${MOCK_PORT}" > "${SOAK_WORK}/forwarder.log" 2>&1 &
FWD_PID=$!

for _ in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:${MOCK_PORT}/_mock/control/health" >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done
curl -fsS "http://127.0.0.1:${MOCK_PORT}/_mock/control/health" >/dev/null

# 3. Launch real rask-host under a transient delegated systemd service (exercises cgroup v2 delegation too!).
start_rask_host() {
    systemctl stop "${UNIT_NAME}.service" 2>/dev/null || true
    systemctl reset-failed "${UNIT_NAME}.service" 2>/dev/null || true
    systemd-run --quiet \
        --unit="${UNIT_NAME}" \
        --description="Rask soak test host" \
        -p Type=simple \
        -p Delegate=yes \
        -p DelegateSubgroup=host \
        -p KillSignal=SIGTERM \
        -p TimeoutStopSec=30 \
        "${RASK_HOST_BIN}" github --config "${SOAK_WORK}/host.json"
    sleep 2
    systemctl is-active --quiet "${UNIT_NAME}.service"
}

start_rask_host

if [ -d "$EXPIRED_RUN_DIR" ]; then
    echo "FAIL: startup run log pruning did not remove expired folder ${EXPIRED_RUN_DIR}" >&2
    exit 1
fi
echo "PASS: startup run log pruning removed expired run folder"

# 4. Telemetry sampler (every 5 s): RSS, open FDs, threads, disk MiB, active job cgroups/netns.
TELEMETRY_CSV="${SOAK_WORK}/telemetry.csv"
echo "ts_s,pid,rss_kib,fds,threads,soak_mib,cgroups,netns" > "$TELEMETRY_CSV"
START_EPOCH="$(date +%s)"
(
    while true; do
        NOW="$(date +%s)"
        ELAPSED=$((NOW - START_EPOCH))
        PID="$(systemctl show -p MainPID --value "${UNIT_NAME}.service" 2>/dev/null || echo 0)"
        if [ "$PID" -gt 1 ] 2>/dev/null && [ -d "/proc/$PID" ]; then
            RSS="$(awk '/VmRSS:/ {print $2}' "/proc/$PID/status" 2>/dev/null || echo 0)"
            FDS="$(ls "/proc/$PID/fd" 2>/dev/null | wc -l || echo 0)"
            THR="$(awk '/Threads:/ {print $2}' "/proc/$PID/status" 2>/dev/null || echo 0)"
        else
            RSS=0; FDS=0; THR=0
        fi
        DISK_MIB="$(du -sm "$SOAK_DATA_DIR" 2>/dev/null | awk '{print $1}' || echo 0)"
        CG_CNT="$(ls "/sys/fs/cgroup/system.slice/${UNIT_NAME}.service/rask-jobs" 2>/dev/null | grep -cE '^[0-9a-f]{8}-' || true)"
        NS_CNT="$(ip netns list 2>/dev/null | grep -c '^rask-job-' || true)"
        echo "${ELAPSED},${PID},${RSS},${FDS},${THR},${DISK_MIB},${CG_CNT},${NS_CNT}" >> "$TELEMETRY_CSV"
        sleep 5
    done
) &
SAMPLER_PID=$!

# Helper API functions.
enqueue() {
    curl -fsS -X POST "http://127.0.0.1:${MOCK_PORT}/_mock/control/enqueue" \
        -H "Content-Type: application/json" -d "$1"
}
cancel_job() {
    local force="${2:-false}"
    curl -fsS -X POST "http://127.0.0.1:${MOCK_PORT}/_mock/control/cancel_job" \
        -H "Content-Type: application/json" -d "{\"job_id\": $1, \"force\": ${force}}" >/dev/null
}
inject_chaos() {
    curl -fsS -X POST "http://127.0.0.1:${MOCK_PORT}/_mock/control/chaos" \
        -H "Content-Type: application/json" -d "$1" >/dev/null
}
wait_drained() {
    local max_s="${1:-300}"
    local deadline=$(( $(date +%s) + max_s ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        local summary
        summary="$(curl -fsS "http://127.0.0.1:${MOCK_PORT}/_mock/control/summary")"
        local pending
        pending="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1]); bs=s["by_status"]; print(bs.get("queued",0)+bs.get("in_progress",0))' "$summary")"
        local live_cg
        live_cg="$(ls "/sys/fs/cgroup/system.slice/${UNIT_NAME}.service/rask-jobs" 2>/dev/null | grep -cE '^[0-9a-f]{8}-' || true)"
        local live_manifests
        live_manifests="$(find "${SOAK_DATA_DIR}/runs" -name resources.json 2>/dev/null | wc -l || true)"
        if [ "$pending" = "0" ] && [ "$live_cg" = "0" ] && [ "$live_manifests" = "0" ]; then
            return 0
        fi
        sleep 2
    done
    echo "ERROR: queue/teardown did not drain within ${max_s}s (pending=${pending:-?} live_cg=${live_cg:-?} live_manifests=${live_manifests:-?})" >&2
    curl -fsS "http://127.0.0.1:${MOCK_PORT}/_mock/control/summary" >&2
    return 1
}

echo "[Wave 1] Prime images, verify cache persistence, fail-no-save, and cancel-at-save..."
enqueue '{"repo":"game-main","name":"prime-a","labels":["self-hosted","rask","rask-os=linux","rask-from=base","rask-save=soak-a"],"duration_s":3,"write_mib":8,"write_marker":"marker-a.txt","expected_outcome":"success"}' >/dev/null
enqueue '{"repo":"game-dlc","name":"prime-b","labels":["self-hosted","rask","rask-os=linux","rask-from=base","rask-save=soak-b"],"duration_s":3,"write_mib":8,"write_marker":"marker-b.txt","expected_outcome":"success"}' >/dev/null
if [ "$PROFILE" = "mixed" ]; then
    enqueue '{"repo":"game-tools","name":"prime-win","labels":["self-hosted","rask","rask-os=windows","rask-from=base","rask-save=soak-win"],"duration_s":3,"write_mib":8,"write_marker":"marker-win.txt","expected_outcome":"success"}' >/dev/null
fi
wait_drained 240

[ -f "${SOAK_DATA_DIR}/images/linux/soak-a/1.ext4" ] || { echo "FAIL: soak-a/1.ext4 was not saved" >&2; exit 1; }
[ -f "${SOAK_DATA_DIR}/images/linux/soak-b/1.ext4" ] || { echo "FAIL: soak-b/1.ext4 was not saved" >&2; exit 1; }
if [ "$PROFILE" = "mixed" ]; then
    [ -f "${SOAK_DATA_DIR}/images/windows/soak-win/1.raw" ] || { echo "FAIL: soak-win/1.raw was not saved" >&2; exit 1; }
fi

# Failed build AND cancel-at-save (exits 0 with RASK-EXIT 0, but GitHub conclusion=cancelled) must NOT save v2.
enqueue '{"repo":"game-main","name":"fail-no-save","labels":["self-hosted","rask","rask-os=linux","rask-from=soak-a","rask-save=soak-a"],"action":"fail","duration_s":2,"expect_marker":"marker-a.txt","write_marker":"poison.txt","expected_outcome":"failure"}' >/dev/null
enqueue '{"repo":"game-main","name":"cancel-at-save-lin","labels":["self-hosted","rask","rask-os=linux","rask-from=soak-a","rask-save=soak-a"],"action":"cancel_at_save","duration_s":2,"expect_marker":"marker-a.txt","write_marker":"poison-cancel.txt","expected_outcome":"cancelled"}' >/dev/null
enqueue '{"repo":"game-dlc","name":"cached-b","labels":["self-hosted","rask","rask-os=linux","rask-from=soak-b"],"duration_s":2,"expect_marker":"marker-b.txt","expected_outcome":"success"}' >/dev/null
if [ "$PROFILE" = "mixed" ]; then
    enqueue '{"repo":"game-tools","name":"fail-no-save-win","labels":["self-hosted","rask","rask-os=windows","rask-from=soak-win","rask-save=soak-win"],"action":"fail","duration_s":2,"expect_marker":"marker-win.txt","write_marker":"poison.txt","expected_outcome":"failure"}' >/dev/null
    enqueue '{"repo":"game-tools","name":"cancel-at-save-win","labels":["self-hosted","rask","rask-os=windows","rask-from=soak-win","rask-save=soak-win"],"action":"cancel_at_save","duration_s":2,"expect_marker":"marker-win.txt","write_marker":"poison-cancel.txt","expected_outcome":"cancelled"}' >/dev/null
    enqueue '{"repo":"game-tools","name":"cached-win","labels":["self-hosted","rask","rask-os=windows","rask-from=soak-win"],"duration_s":2,"expect_marker":"marker-win.txt","expected_outcome":"success"}' >/dev/null
fi
wait_drained 300
[ ! -f "${SOAK_DATA_DIR}/images/linux/soak-a/2.ext4" ] || { echo "FAIL: failed or cancel-at-save build saved soak-a/2.ext4!" >&2; exit 1; }
if [ "$PROFILE" = "mixed" ]; then
    [ ! -f "${SOAK_DATA_DIR}/images/windows/soak-win/2.raw" ] || { echo "FAIL: failed or cancel-at-save build saved soak-win/2.raw!" >&2; exit 1; }
fi

echo "[Wave 2] Forbidden & malformed jobs (forks, PR saves, non-owner branch/repo saves, bad labels)..."
enqueue '{"repo":"game-main","name":"reject-fork","is_fork":true,"labels":["self-hosted","rask","rask-os=linux","rask-from=soak-a"],"expected_outcome":"cancelled"}' >/dev/null
enqueue '{"repo":"game-main","name":"reject-pr-save","event":"pull_request","branch":"main","labels":["self-hosted","rask","rask-os=linux","rask-from=soak-a","rask-save=soak-a"],"expected_outcome":"cancelled"}' >/dev/null
enqueue '{"repo":"game-main","name":"reject-non-owner-branch-save","event":"push","branch":"feature/x","labels":["self-hosted","rask","rask-os=linux","rask-from=soak-a","rask-save=soak-a"],"expected_outcome":"cancelled"}' >/dev/null
enqueue '{"repo":"game-dlc","name":"reject-cross-repo-save","event":"push","branch":"main","labels":["self-hosted","rask","rask-os=linux","rask-from=soak-a","rask-save=soak-a"],"expected_outcome":"cancelled"}' >/dev/null
enqueue '{"repo":"game-dlc","name":"reject-bad-name","labels":["self-hosted","rask","rask-os=linux","rask-from=../evil"],"expected_outcome":"cancelled"}' >/dev/null
enqueue '{"repo":"game-tools","name":"reject-missing-os","labels":["self-hosted","rask","rask-from=base"],"expected_outcome":"cancelled"}' >/dev/null
enqueue '{"repo":"game-tools","name":"reject-missing-image","labels":["self-hosted","rask","rask-os=linux","rask-from=does-not-exist"],"expected_outcome":"cancelled"}' >/dev/null
wait_drained 60

echo "[Wave 3] Multi-repo bursts, pagination, cancellations (queued/pre-pickup/mid-run/stuck), concurrent saves, and API chaos..."
REPOS=("game-main" "game-dlc" "game-tools")
for wave in $(seq 1 "$BURST_WAVES"); do
    echo "  -- Burst wave ${wave}/${BURST_WAVES} (${BURST_JOBS} jobs) --"
    QUEUED_CANCEL_IDS=()
    MIDRUN_CANCEL_IDS=()
    STUCK_CANCEL_IDS=()
    for idx in $(seq 1 "$BURST_JOBS"); do
        repo="${REPOS[$(( (idx + wave) % 3 ))]}"
        dur=$(( JOB_MIN_S + (idx * 7 + wave * 3) % (JOB_MAX_S - JOB_MIN_S + 1) ))
        mod=$(( idx % 10 ))
        if [ "$PROFILE" = "mixed" ] && [ $(( idx % 3 )) = "0" ]; then
            # 1/3 of burst jobs are real Windows QEMU VMs running concurrently alongside Linux Firecracker.
            if [ "$mod" = "6" ]; then
                # Saves must come from the image's owning repo (game-tools owns soak-win).
                enqueue "{\"repo\":\"game-tools\",\"name\":\"w${wave}-win-save-${idx}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=windows\",\"rask-from=soak-win\",\"rask-save=soak-win\"],\"duration_s\":${dur},\"write_mib\":5,\"expect_marker\":\"marker-win.txt\",\"write_marker\":\"marker-win.txt\",\"expected_outcome\":\"success\"}" >/dev/null
            elif [ "$mod" = "3" ]; then
                res="$(enqueue "{\"repo\":\"${repo}\",\"name\":\"w${wave}-win-cancel-q-${idx}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=windows\",\"rask-from=soak-win\"],\"duration_s\":10,\"wait_if_gone_s\":45,\"expected_outcome\":\"cancelled\"}")"
                QUEUED_CANCEL_IDS+=("$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["job_id"])' "$res")")
            elif [ "$mod" = "9" ]; then
                res="$(enqueue "{\"repo\":\"${repo}\",\"name\":\"w${wave}-win-cancel-run-${idx}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=windows\",\"rask-from=soak-win\"],\"duration_s\":20,\"expect_marker\":\"marker-win.txt\",\"expected_outcome\":\"cancelled\"}")"
                MIDRUN_CANCEL_IDS+=("$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["job_id"])' "$res")")
            else
                enqueue "{\"repo\":\"${repo}\",\"name\":\"w${wave}-win-build-${idx}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=windows\",\"rask-from=soak-win\"],\"duration_s\":${dur},\"expect_marker\":\"marker-win.txt\",\"expected_outcome\":\"success\"}" >/dev/null
            fi
        elif [ "$mod" = "1" ] || [ "$mod" = "6" ]; then
            # Concurrent saves to soak-a with real disk writes (game-main owns soak-a).
            enqueue "{\"repo\":\"game-main\",\"name\":\"w${wave}-save-${idx}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=linux\",\"rask-from=soak-a\",\"rask-save=soak-a\"],\"duration_s\":${dur},\"write_mib\":5,\"expect_marker\":\"marker-a.txt\",\"write_marker\":\"marker-a.txt\",\"expected_outcome\":\"success\"}" >/dev/null
        elif [ "$mod" = "2" ]; then
            # Intentional failure with save requested by owner (game-dlc owns soak-b; must boot, fail, and never save).
            enqueue "{\"repo\":\"game-dlc\",\"name\":\"w${wave}-fail-${idx}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=linux\",\"rask-from=soak-b\",\"rask-save=soak-b\"],\"action\":\"fail\",\"duration_s\":2,\"expect_marker\":\"marker-b.txt\",\"expected_outcome\":\"failure\"}" >/dev/null
        elif [ "$mod" = "3" ]; then
            # Will be cancelled while sitting in queue (or mid-boot before pickup).
            res="$(enqueue "{\"repo\":\"${repo}\",\"name\":\"w${wave}-cancel-q-${idx}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=linux\",\"rask-from=soak-a\"],\"duration_s\":10,\"wait_if_gone_s\":40,\"expected_outcome\":\"cancelled\"}")"
            QUEUED_CANCEL_IDS+=("$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["job_id"])' "$res")")
        elif [ "$mod" = "4" ]; then
            # Will be cancelled mid-run (clean runner cancel).
            res="$(enqueue "{\"repo\":\"${repo}\",\"name\":\"w${wave}-cancel-run-${idx}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=linux\",\"rask-from=soak-b\"],\"duration_s\":15,\"expect_marker\":\"marker-b.txt\",\"expected_outcome\":\"cancelled\"}")"
            MIDRUN_CANCEL_IDS+=("$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["job_id"])' "$res")")
        else
            # Normal cached incremental read-only build.
            enqueue "{\"repo\":\"${repo}\",\"name\":\"w${wave}-build-${idx}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=linux\",\"rask-from=soak-a\"],\"duration_s\":${dur},\"expect_marker\":\"marker-a.txt\",\"expected_outcome\":\"success\"}" >/dev/null
        fi
    done

    # Cancel queued jobs immediately, inject GitHub 429/403/401/503 chaos, then cancel mid-run jobs.
    sleep 1
    for jid in "${QUEUED_CANCEL_IDS[@]}"; do
        cancel_job "$jid"
    done
    inject_chaos '{"rate_limit_429":1,"retry_after":5,"fail_401":1,"fail_get_503":2,"fail_delete_503":2}'
    sleep 10
    for jid in "${MIDRUN_CANCEL_IDS[@]}"; do
        cancel_job "$jid"
    done
    inject_chaos '{"rate_limit_403":1,"fail_401":1}'

    wait_drained 900
done

echo "[Wave 4] Fault injection: deterministic mid-run cancel (Windows) + cancel-stuck + SIGKILL crash recovery..."
if [ "$PROFILE" = "mixed" ]; then
    # Deterministic Windows mid-run clean cancel: wait until Windows stub runner actually picks up
    # (status == in_progress), then cancel on GitHub so the Windows VM stops mid-build cleanly.
    WIN_MID_RES="$(enqueue '{"repo":"game-tools","name":"win-cancel-midrun","labels":["self-hosted","rask","rask-os=windows","rask-from=soak-win"],"duration_s":25,"expect_marker":"marker-win.txt","expected_outcome":"cancelled"}')"
    WIN_MID_JID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["job_id"])' "$WIN_MID_RES")"
    for _ in $(seq 1 90); do
        ST="$(curl -fsS "http://127.0.0.1:${MOCK_PORT}/repos/soak-studio/game-tools/actions/jobs/${WIN_MID_JID}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
        if [ "$ST" = "in_progress" ]; then
            echo "  -- win-cancel-midrun picked up (in_progress); cancelling mid-run on GitHub --"
            cancel_job "$WIN_MID_JID"
            break
        fi
        sleep 1
    done
    wait_drained 180
fi

# Case 4: Job cancelled on GitHub mid-run while guest ignores cancel.
# Set rask-timeout=3 (180 s) so we prove the mid-run cancel watchdog (30 s poll + 30 s grace)
# kills the hung VM well before the 3-minute timeout.
STUCK_START="$(date +%s)"
STUCK_RES="$(enqueue '{"repo":"game-main","name":"cancel-stuck-lin","labels":["self-hosted","rask","rask-os=linux","rask-from=soak-a","rask-timeout=3"],"action":"cancel_stuck","duration_s":3,"expected_outcome":"cancelled"}')"
STUCK_JID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["job_id"])' "$STUCK_RES")"
sleep 6
cancel_job "$STUCK_JID" true
# Measure how long until the host actually terminates the stuck VM's cgroup!
while true; do
    CG_LIVE="$(ls "/sys/fs/cgroup/system.slice/${UNIT_NAME}.service/rask-jobs" 2>/dev/null | grep -cE '^[0-9a-f]{8}-' || true)"
    if [ "$CG_LIVE" = "0" ] && [ $(( $(date +%s) - STUCK_START )) -ge 10 ]; then
        break
    fi
    if [ $(( $(date +%s) - STUCK_START )) -ge 110 ]; then
        echo "FAIL: cancel-stuck VM did not exit within 110s (watchdog failed to beat 180s timeout)" >&2
        exit 1
    fi
    sleep 2
done
STUCK_ELAPSED=$(( $(date +%s) - STUCK_START ))
echo "  -- cancel-stuck Linux VM terminated by mid-run cancel watchdog after ${STUCK_ELAPSED}s (timeout was 180s) --"

# SIGKILL rask-host main process while VMs are live (both Linux Firecracker AND Windows QEMU in mixed mode!).
for cycle in $(seq 1 "$SIGKILL_CYCLES"); do
    echo "  -- SIGKILL crash recovery cycle ${cycle}/${SIGKILL_CYCLES} --"
    CRASH_IDS=()
    if [ "$PROFILE" = "mixed" ]; then
        res="$(enqueue "{\"repo\":\"game-tools\",\"name\":\"crash-win-${cycle}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=windows\",\"rask-from=soak-win\"],\"duration_s\":30,\"expected_outcome\":\"any\"}")"
        CRASH_IDS+=("$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["job_id"])' "$res")")
    fi
    for k in 1 2; do
        res="$(enqueue "{\"repo\":\"game-main\",\"name\":\"crash-lin-${cycle}-${k}\",\"labels\":[\"self-hosted\",\"rask\",\"rask-os=linux\",\"rask-from=soak-a\"],\"duration_s\":30,\"expected_outcome\":\"any\"}")"
        CRASH_IDS+=("$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["job_id"])' "$res")")
    done
    sleep 12
    # Kill ONLY rask-host main PID so live Firecracker + QEMU VMs remain in rask-jobs/* for startup recovery.
    systemctl kill -s SIGKILL --kill-who=main "${UNIT_NAME}.service" || true
    sleep 2
    start_rask_host
    sleep 5
    for jid in "${CRASH_IDS[@]}"; do
        cancel_job "$jid" true
    done
    wait_drained 180
done

# Verify min_free_mib low-space rejection end-to-end (cancel + failed Check Run).
echo "  -- Verifying min_free_mib low-space guard --"
python3 - "${SOAK_WORK}/host.json" <<'PYEOF'
import json, sys
p = sys.argv[1]
cfg = json.load(open(p))
cfg["min_free_mib"] = 1048576
json.dump(cfg, open(p, "w"), indent=2)
PYEOF
start_rask_host
enqueue '{"repo":"game-main","name":"reject-low-space","labels":["self-hosted","rask","rask-os=linux","rask-from=soak-a"],"expected_outcome":"cancelled"}' >/dev/null
wait_drained 60

# Give final worker teardowns a moment to finish cleanly, then stop rask-host.
sleep 5
kill "$SAMPLER_PID" 2>/dev/null || true
SAMPLER_PID=""
systemctl stop "${UNIT_NAME}.service"
sleep 2

echo ""
echo "=== Final Soak Invariant Verification ==="
SUMMARY_JSON="$(curl -fsS "http://127.0.0.1:${MOCK_PORT}/_mock/control/summary")"
echo "$SUMMARY_JSON" | python3 -m json.tool

FAILURES=0

# 1. Mock GitHub accounting + unattended reliability invariants.
python3 - "$SUMMARY_JSON" "$BURST_WAVES" "$SOAK_DATA_DIR" "$PROFILE" <<'PYEOF' || FAILURES=$((FAILURES + 1))
import glob, json, os, sys
s = json.loads(sys.argv[1])
burst_waves = int(sys.argv[2])
soak_data = sys.argv[3]
profile = sys.argv[4]
errs = []
if s["mismatches"]:
    errs.append(f"job outcome mismatches ({len(s['mismatches'])}): {s['mismatches'][:5]}")
if s["active_runners"] != 0:
    errs.append(f"orphaned mock runners still registered: {s['active_runner_ids']}")
if s["cache_checks_failed"] != 0:
    errs.append(f"cache persistence checks failed: {s['cache_checks_failed']}")
if s["check_runs"] < 8:
    errs.append(f"expected >= 8 rejection check runs (7 bad/forbidden + 1 low-space), got {s['check_runs']}")
if not any("min_free_mib" in msg and "Host disk space on" in msg for msg in s.get("check_run_summaries", [])):
    errs.append("missing min_free_mib low-space Check Run")
if s["pagination_pages_served"] == 0:
    errs.append("pagination Link: rel=next was never exercised")
if s["chaos_injected"].get("401", 0) < burst_waves:
    errs.append(f"expected >= {burst_waves} injected 401s, got {s['chaos_injected'].get('401', 0)}")
if s.get("tokens_minted", 0) < 1 + burst_waves:
    errs.append(f"expected >= {1 + burst_waves} minted installation tokens after 401 refresh, got {s.get('tokens_minted', 0)}")

soak_a_vers = glob.glob(os.path.join(soak_data, "images/linux/soak-a/*.ext4"))
if not (1 <= len(soak_a_vers) <= 2):
    errs.append(f"expected 1..2 retained soak-a versions (image_versions_keep=2), found {len(soak_a_vers)}: {soak_a_vers}")
if profile == "mixed":
    soak_win_vers = glob.glob(os.path.join(soak_data, "images/windows/soak-win/*.raw"))
    if not (1 <= len(soak_win_vers) <= 2):
        errs.append(f"expected 1..2 retained soak-win versions (image_versions_keep=2), found {len(soak_win_vers)}: {soak_win_vers}")

if errs:
    for e in errs:
        print(f"FAIL: {e}", file=sys.stderr)
    sys.exit(1)
print(f"PASS: mock GitHub + unattended reliability invariants all green (tokens_minted={s['tokens_minted']}, soak-a versions={len(soak_a_vers)})")
PYEOF

# 2. Zero leaked host OS resources.
LEAK_NS="$(ip netns list | grep -E '^rask-job-' || true)"
LEAK_VETH="$(ip link show | grep -E 'rj[0-9a-f]{8}h' || true)"
LEAK_CG_DEL="$(ls "/sys/fs/cgroup/system.slice/${UNIT_NAME}.service/rask-jobs" 2>/dev/null | grep -E '^[0-9a-f]{8}-' || true)"
LEAK_CG_FLAT="$(ls /sys/fs/cgroup/rask-jobs 2>/dev/null | grep -E '^[0-9a-f]{8}-' || true)"
LEAK_MANIFESTS="$(find "${SOAK_DATA_DIR}/runs" -name resources.json -print || true)"
LEAK_JAILS="$(find "${SOAK_DATA_DIR}/jail" -mindepth 2 -maxdepth 2 -print 2>/dev/null || true)"
LEAK_DISKS="$(find "${SOAK_DATA_DIR}/runs" \( -name '*.ext4' -o -name '*.ntfs' -o -name '*.vfat' -o -name '*.raw' \) -print || true)"
LEAK_NFT="$(nft list table inet rask_jobs 2>/dev/null | grep -E 'fwd_in_|fwd_out_|rj[0-9a-f]{8}h' || true)"

for pair in \
    "netns:${LEAK_NS}" \
    "veth:${LEAK_VETH}" \
    "delegated_cgroups:${LEAK_CG_DEL}" \
    "flat_cgroups:${LEAK_CG_FLAT}" \
    "resources.json:${LEAK_MANIFESTS}" \
    "jails:${LEAK_JAILS}" \
    "temp_disks:${LEAK_DISKS}" \
    "nft_rask_jobs:${LEAK_NFT}"; do
    name="${pair%%:*}"
    val="${pair#*:}"
    if [ -n "$val" ]; then
        echo "FAIL: leaked ${name}: ${val}" >&2
        FAILURES=$((FAILURES + 1))
    fi
done

# 3. Telemetry summary (RSS, FDs, disk).
python3 - "$TELEMETRY_CSV" <<'PYEOF'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
alive = [r for r in rows if int(r["pid"]) > 1 and int(r["rss_kib"]) > 0]
if alive:
    rss = [int(r["rss_kib"]) for r in alive]
    fds = [int(r["fds"]) for r in alive]
    disk = [int(r["soak_mib"]) for r in alive]
    dur = int(rows[-1]["ts_s"])
    print(f"Telemetry ({dur}s, {len(alive)} samples): RSS min/max/end={min(rss)}/{max(rss)}/{rss[-1]} KiB, FDs min/max/end={min(fds)}/{max(fds)}/{fds[-1]}, soak-data disk min/max/end={min(disk)}/{max(disk)}/{disk[-1]} MiB")
PYEOF

if [ "$FAILURES" -gt 0 ]; then
    echo "SOAK TEST FAILED (${FAILURES} invariant failure(s)). Logs in ${SOAK_WORK}/ and journalctl -u ${UNIT_NAME}.service" >&2
    exit 1
fi

echo "SOAK TEST PASSED (0 leaks, all invariants green)."
