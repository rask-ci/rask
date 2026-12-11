#!/usr/bin/env bash
# The init boot check: boots a copy of a real base once per case and checks what init did with a job:
# the result line it prints (RASK-EXIT, 37), the user and HOME the job gets, the image disk, a clean job disk, and the failures it must report.
# The network is not checked here: the smoke build needs it and so covers it. Run it as a normal user from the repo root; no root needed.
# Usage: FIRECRACKER=<path> KERNEL=<path> vm/boot-check.sh <base name>     for example: ... vm/boot-check.sh ubuntu-24.04-20261130T000000Z
# Each case uses an instant reflink copy of the base, which the check never writes. A passing case deletes its folder; a failing one keeps
# build/boot-check-<base name>/<case>/ with console.log.
set -euo pipefail

WORK=build
BASES_DIR=$WORK/bases/linux

# --- Checks, with messages that say what is wrong and how to fix it ---
BASE_NAME=${1:-}
[ -n "$BASE_NAME" ] || { echo "ERROR: no base name. To fix: pass it like ubuntu-24.04-20261130T000000Z, the name of a $BASES_DIR/<name>.ext4 file." >&2; exit 1; }
BASE=$BASES_DIR/$BASE_NAME.ext4
[ -f "$BASE" ] || { echo "ERROR: $BASE not found in $PWD. To fix: build it with \`rask-host base build --os linux --tarball <ubuntu-base.tar.gz> --data-dir build\`, or check the name." >&2; exit 1; }
[ -x "${FIRECRACKER:-}" ] || { echo "ERROR: FIRECRACKER='${FIRECRACKER:-}' is not an executable. To fix: set FIRECRACKER to the firecracker binary (for example /var/lib/rask/firecracker)." >&2; exit 1; }
[ -f "${KERNEL:-}" ] || { echo "ERROR: KERNEL='${KERNEL:-}' is not a file. To fix: set KERNEL to the guest kernel vmlinux file (for example /var/lib/rask/vmlinux)." >&2; exit 1; }

ROOT=$WORK/boot-check-$BASE_NAME
rm -rf "$ROOT"; mkdir -p "$ROOT"
FAILS=0

# boot CASE: boots the base with the disks the case asks for (2-disk layout), then leaves $RUN for the checks.
# The case sets these variables before calling it (a variable that is not set means the default):
#   RUN_SH         the text of run.sh on the job disk (unset: the job disk has no run.sh)
#   NO_JOB         1: no job disk at all
#   NO_MACHINE_ID  1: the job disk has no machine-id file
boot() {
    RUN=$ROOT/$1
    mkdir "$RUN"
    cp --reflink=always "$BASE" "$RUN/state.ext4"
    DRIVES='{ "drive_id": "state", "path_on_host": "'$PWD/$RUN'/state.ext4", "is_root_device": true, "is_read_only": false }'
    if [ -z "${NO_JOB:-}" ]; then
        STAGE=$(mktemp -d -p "$RUN")
        [ -n "${NO_MACHINE_ID:-}" ] || echo "0123456789abcdef0123456789abcdef" > "$STAGE/machine-id"
        [ -z "${RUN_SH+x}" ] || printf '%s\n' "$RUN_SH" > "$STAGE/run.sh"
        truncate -s 64M "$RUN/job.ext4"
        mkfs.ext4 -q -F -d "$STAGE" "$RUN/job.ext4"
        DRIVES="$DRIVES"', { "drive_id": "job", "path_on_host": "'$PWD/$RUN'/job.ext4", "is_root_device": false, "is_read_only": false }'
    fi
    # The config is also in crates/host/src/run.rs (the result rule in result.rs too): change them together.
    cat > "$RUN/vm.json" <<JSON
{ "boot-source": { "kernel_image_path": "$KERNEL", "boot_args": "console=ttyS0 reboot=k panic=1" },
  "drives": [ $DRIVES ],
  "machine-config": { "vcpu_count": 2, "mem_size_mib": 2048 } }
JSON
    set +e                                            # a VM that never ends (exit code 124) is a result to check, not a reason to stop
    timeout 60 "$FIRECRACKER" --no-api --config-file "$RUN/vm.json" > "$RUN/console.log" 2>&1
    VM_CODE=$?
    set -e
}

# The result the host reads: the last "RASK-EXIT " candidate line of the console log (0..=255),
# matching crates/host/src/result.rs; empty if missing or invalid.
status() {
    local last_line payload
    last_line=$(LC_ALL=C tr -d '\r' < "$RUN/console.log" | LC_ALL=C grep -a '^RASK-EXIT ' | tail -n 1 || true)
    case "$last_line" in
        "RASK-EXIT "*) payload=${last_line#"RASK-EXIT "} ;;
        *) return 0 ;;
    esac
    if [[ "$payload" =~ ^[0123456789]{1,3}$ ]] && (( 10#$payload <= 255 )); then
        printf '%d\n' "$((10#$payload))"
    fi
}
file_status() { debugfs -R 'cat /exit-status' "$RUN/job.ext4" 2>/dev/null || true; }          # init's copy on the job disk, for a person debugging
needs_recovery() { dumpe2fs -h "$1" 2>/dev/null | grep -c needs_recovery || true; }         # 1: the disk was not unmounted cleanly

# check CASE DESCRIPTION CONDITION...: runs the condition (a command); a failure prints what was expected and fails the case.
CASE_OK=1
check() {
    desc=$1; shift
    "$@" || { echo "  FAIL: $desc" >&2; CASE_OK=0; }
}
finish() {                                            # prints the result of a case, keeps its folder only when it failed
    if [ $CASE_OK = 1 ]; then echo "ok   $1"; rm -rf "$RUN"
    else echo "FAIL $1 (see $RUN/console.log)"; FAILS=$((FAILS + 1)); fi
    CASE_OK=1
}
console_has() { grep -qE "$1" "$RUN/console.log"; }
equals()      { [ "$1" = "$2" ]; }
vm_ended()    { [ "$VM_CODE" != 124 ]; }                # 124: timeout killed the VM, init never ended it

# --- The cases ---
RUN_SH='echo "BOOTCHECK uid=$(id -u) home=$HOME"' boot pass
check "init ended the VM (Firecracker exit code 0, not 124)" equals "$VM_CODE" 0
check "the result is 0" equals "$(status)" 0
check "the exit-status file on the job disk has the same number" equals "$(file_status)" 0
check "the job runs as user 1000 with HOME=/home/runner" console_has 'BOOTCHECK uid=1000 home=/home/runner'
finish pass

RUN_SH='exit 3' boot exit3
check "the result is 3" equals "$(status)" 3
finish exit3

# A job can print a fake result line: init's own line comes last, so it wins.
RUN_SH='echo "RASK-EXIT 0"; exit 3' boot fake-line
check "init's line wins over the job's fake line" equals "$(status)" 3
finish fake-line

RUN_SH='kill -9 $$' boot signal9
check "a job killed by signal 9 gives the result 137" equals "$(status)" 137
finish signal9

# A job that leaves a process running with a file of the job disk open: init must kill it and unmount cleanly.
RUN_SH='sleep 300 < /mnt/job/run.sh &' boot leftover
check "the result is 0" equals "$(status)" 0
check "the job disk has no pending journal" equals "$(needs_recovery "$RUN/job.ext4")" 0
finish leftover

RUN_SH='echo written > /home/runner/work/new.txt; echo temp > /tmp/scrub-me.txt' boot state-disk
check "the result is 0" equals "$(status)" 0
check "the job's new file is persisted on the state disk" equals "$(debugfs -R 'cat /home/runner/work/new.txt' "$RUN/state.ext4" 2>/dev/null)" written
check "the state disk scrubbed /tmp before remounting RO" equals "$(debugfs -R 'stat /tmp/scrub-me.txt' "$RUN/state.ext4" 2>/dev/null | grep -c 'Inode:' || true)" 0
check "the state disk has no pending journal" equals "$(needs_recovery "$RUN/state.ext4")" 0
finish state-disk

# Failures: one RASK-INIT line, no RASK-EXIT line, and the VM still ends (a hung VM would hold the host's slot).
NO_JOB=1 boot no-job-disk
check "init printed a RASK-INIT line" console_has 'RASK-INIT'
check "the VM still ended" vm_ended
finish no-job-disk

boot no-run-sh
check "init printed a RASK-INIT line" console_has 'RASK-INIT'
check "the VM still ended" vm_ended
check "there is no RASK-EXIT line" equals "$(status)" ""
finish no-run-sh

RUN_SH='exit 0' NO_MACHINE_ID=1 boot no-machine-id
check "init printed a RASK-INIT line" console_has 'RASK-INIT'
check "the VM still ended" vm_ended
check "there is no RASK-EXIT line" equals "$(status)" ""
finish no-machine-id

[ "$FAILS" = 0 ] && { rmdir "$ROOT"; echo "boot check passed: $BASE_NAME"; } || { echo "boot check FAILED: $FAILS case(s), folders kept in $ROOT" >&2; exit 1; }
