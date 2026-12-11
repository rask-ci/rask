#!/usr/bin/env bash
# The host check: runs `rask-host run` against a real base with small scripts and checks its exit code, what it
# prints, and what it leaves in the run folder. Run it as a normal user from the repo root; no root needed. It needs a data folder
# set up in DATA_DIR (default: build): firecracker, vmlinux, bases/linux/current, a base, and tap0 up.
# Usage: vm/run-check.sh          (cargo build -p rask-host first; RASK_HOST=<program> and DATA_DIR=<folder> override the defaults)
# A case that passes deletes its run folder; a failing one keeps it, and the script exits 1. The test images are named check-<process id>-...,
# so a real image of yours is never touched.
set -euo pipefail

HOST=${RASK_HOST:-target/debug/rask-host}
DATA=${DATA_DIR:-build}
[ -x "$HOST" ] || { echo "ERROR: $HOST is not an executable. To fix: run cargo build -p rask-host, or set RASK_HOST." >&2; exit 1; }
FAILS=0
WORK=$(mktemp -d)
# The outputs are the evidence of a failed case, so they are deleted only when every case passed.
trap '[ "$FAILS" = 0 ] && rm -rf "$WORK"' EXIT
FOLDERS=()

# run_case NAME SCRIPT EXIT_CODE TEXT [OPTIONS]: runs a job whose script is SCRIPT with --os linux --start-from base plus OPTIONS (words, for example
# "--save-as check-$$-a"); expects the host to exit with EXIT_CODE and print TEXT.
run_case() {
    name=$1; script=$2; want=$3; text=$4; options=${5---start-from base}
    printf '%s\n' "$script" > "$WORK/$name.sh"
    set +e
    "$HOST" run --os linux $options --no-jailer --script "$WORK/$name.sh" --data-dir "$DATA" > "$WORK/$name.out" 2> "$WORK/$name.err"
    code=$?
    set -e
    folder=$(sed -n 's/^rask-host: run folder //p' "$WORK/$name.out")
    [ -z "$folder" ] || FOLDERS+=("$folder")
    ok=1
    [ "$code" = "$want" ] || { echo "  FAIL: exit code $code, wanted $want" >&2; ok=0; }
    cat "$WORK/$name.out" "$WORK/$name.err" | grep -qF -- "$text" || { echo "  FAIL: no '$text' in the output" >&2; ok=0; }
    echo "$ok" > "$WORK/$name.ok"
    LAST_FOLDER=$folder
    LAST_OK=$ok
}
verdict() {
    if [ "$LAST_OK" = 1 ]; then echo "ok   $1"; else echo "FAIL $1 (output: $WORK/$1.out, run folder: $LAST_FOLDER)"; FAILS=$((FAILS + 1)); fi
}

run_case pass 'echo "HELLO uid=$(id -u) home=$HOME"' 0 "the job passed"
grep -qF 'HELLO uid=1000 home=/home/runner' "$LAST_FOLDER/console.log" || { echo "  FAIL: the job did not run as 1000 in /home/runner" >&2; LAST_OK=0; }
[ ! -e "$LAST_FOLDER/state.ext4" ] && [ ! -e "$LAST_FOLDER/job.ext4" ] || { echo "  FAIL: a passing run left its disks" >&2; LAST_OK=0; }
[ -s "$LAST_FOLDER/console.log" ] || { echo "  FAIL: the console log is missing" >&2; LAST_OK=0; }
verdict pass

run_case failing 'exit 3' 1 "the job failed with exit status 3"
[ ! -e "$LAST_FOLDER/state.ext4" ] && [ ! -e "$LAST_FOLDER/job.ext4" ] || { echo "  FAIL: a failed run left its disks" >&2; LAST_OK=0; }
[ -s "$LAST_FOLDER/console.log" ] || { echo "  FAIL: the console log is missing" >&2; LAST_OK=0; }
verdict failing

# A job that prints a fake pass line does not fool the host: init's own line comes last.
run_case fake-line 'echo "RASK-EXIT 0"; exit 3' 1 "exit status 3"
verdict fake-line

# A job that reboots the VM itself ends it without a result line: a Rask failure, not the job's.
run_case no-result 'sudo reboot -f' 3 "ended without a result"
[ ! -e "$LAST_FOLDER/state.ext4" ] && [ ! -e "$LAST_FOLDER/job.ext4" ] || { echo "  FAIL: a crashed run left its disks" >&2; LAST_OK=0; }
[ -s "$LAST_FOLDER/console.log" ] || { echo "  FAIL: the console log is missing" >&2; LAST_OK=0; }
verdict no-result

# A job that outlasts the time limit is killed by the host: a Rask failure, its disks are deleted and its logs are kept. This case takes a minute.
run_case timeout 'sleep 3600' 3 "ran longer than the time limit of 1 minutes" "--start-from base --timeout 1"
[ ! -e "$LAST_FOLDER/state.ext4" ] && [ ! -e "$LAST_FOLDER/job.ext4" ] || { echo "  FAIL: a timed-out run left its disks" >&2; LAST_OK=0; }
[ -e "$LAST_FOLDER/console.log" ] || { echo "  FAIL: the console log must be kept" >&2; LAST_OK=0; }
verdict timeout

# Images: a prime run saves version 1, a run that starts from it sees its files and saves version 2.
run_case prime 'echo from-version-1 > /home/runner/work/seed.txt; touch /home/runner/work/owned-by-runner' 0 "saved image check-$$-a version 1" "--start-from base --save-as check-$$-a"
[ -f "$DATA/images/linux/check-$$-a/1.ext4" ] || { echo "  FAIL: images/linux/check-$$-a/1.ext4 is missing" >&2; LAST_OK=0; }
verdict prime
run_case update 'cat /home/runner/work/seed.txt; echo more >> /home/runner/work/seed.txt' 0 "saved image check-$$-a version 2" "--start-from check-$$-a --save-as check-$$-a"
grep -aqF 'from-version-1' "$LAST_FOLDER/console.log" || { echo "  FAIL: version 2 did not start from version 1's files" >&2; LAST_OK=0; }
[ -f "$DATA/images/linux/check-$$-a/1.ext4" ] && [ -f "$DATA/images/linux/check-$$-a/2.ext4" ] || { echo "  FAIL: versions 1 and 2 must both exist" >&2; LAST_OK=0; }
verdict update
# Starting from an image and saving nothing leaves the images folder as it was.
run_case no-save 'cat /home/runner/work/seed.txt' 0 "the job passed" "--start-from check-$$-a"
[ ! -e "$DATA/images/linux/check-$$-a/3.ext4" ] || { echo "  FAIL: a run without --save-as saved an image" >&2; LAST_OK=0; }
verdict no-save
# A job that fails saves nothing, and the image name is not even created.
run_case failed-save 'exit 3' 1 "nothing saved" "--start-from base --save-as check-$$-b"
[ ! -e "$DATA/images/linux/check-$$-b/1.ext4" ] || { echo "  FAIL: a failed job saved an image" >&2; LAST_OK=0; }
verdict failed-save
# Starting from an image that does not exist fails before any VM starts.
printf 'exit 0\n' > "$WORK/x.sh"
set +e; "$HOST" run --os linux --start-from check-$$-none --no-jailer --script "$WORK/x.sh" --data-dir "$DATA" > /dev/null 2> "$WORK/missing.err"; code=$?; set -e
[ "$code" = 3 ] && grep -q "check-$$-none' has no saved version" "$WORK/missing.err" && echo "ok   missing-image" || { echo "FAIL missing-image (exit $code)"; FAILS=$((FAILS + 1)); }

# Wrong command lines and wrong setups fail before any VM starts.
set +e; "$HOST" > /dev/null 2> "$WORK/usage.err"; code=$?; set -e
[ "$code" = 2 ] && grep -q "no command given" "$WORK/usage.err" && echo "ok   usage" || { echo "FAIL usage (exit $code)"; FAILS=$((FAILS + 1)); }
set +e; "$HOST" run --start-from base --no-jailer --script "$WORK/x.sh" --data-dir "$DATA" > /dev/null 2> "$WORK/missing-os.err"; code=$?; set -e
[ "$code" = 2 ] && grep -q -- "--os is required" "$WORK/missing-os.err" && echo "ok   missing-os" || { echo "FAIL missing-os (exit $code)"; FAILS=$((FAILS + 1)); }
set +e; "$HOST" run --os linux --start-from base --no-jailer --script "$WORK/x.sh" --data-dir /nonexistent > /dev/null 2> "$WORK/setup.err"; code=$?; set -e
[ "$code" = 3 ] && grep -q "data folder /nonexistent" "$WORK/setup.err" && echo "ok   setup" || { echo "FAIL setup (exit $code)"; FAILS=$((FAILS + 1)); }

if [ "$FAILS" = 0 ]; then
    for folder in "${FOLDERS[@]}"; do rm -rf "$folder"; done
    rm -rf "$DATA"/images/linux/check-$$-*
    echo "host check passed"
else
    echo "host check FAILED: $FAILS case(s); run folders kept" >&2; exit 1
fi
