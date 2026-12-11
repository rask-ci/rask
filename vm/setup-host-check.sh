#!/usr/bin/env bash
# Checks vm/setup-host.sh and install.sh syntax, CLI argument validation, and guards without mutating the host.
set -euo pipefail

SCRIPT="./vm/setup-host.sh"
INSTALLER="./install.sh"
[ -x "$SCRIPT" ] || { echo "ERROR: $SCRIPT is missing or not executable. To fix: run from repo root after chmod +x $SCRIPT." >&2; exit 1; }
[ -x "$INSTALLER" ] || { echo "ERROR: $INSTALLER is missing or not executable. To fix: run from repo root after chmod +x $INSTALLER." >&2; exit 1; }

# 1. Bash syntax checks.
bash -n "$SCRIPT"
bash -n "$INSTALLER"

# 2. --help exits 0 and prints usage for both scripts.
for s in "$SCRIPT" "$INSTALLER"; do
    OUT="$("$s" --help 2>&1)"
    echo "$OUT" | grep -q "Usage:" || { echo "FAIL: $s --help did not print Usage: $OUT" >&2; exit 1; }
done

# 3. Unknown flag exits 2 and names the flag for both scripts.
for s in "$SCRIPT" "$INSTALLER"; do
    set +e
    OUT="$("$s" --bogus 2>&1)"
    CODE=$?
    set -e
    [ "$CODE" -eq 2 ] || { echo "FAIL: $s --bogus exited $CODE, expected 2" >&2; exit 1; }
    echo "$OUT" | grep -q -- "--bogus" || { echo "FAIL: $s --bogus error did not name flag: $OUT" >&2; exit 1; }
done

# 4. Missing option values exit 2 and say how to fix.
for flag in --binary --init-linux --init-windows --data-dir --config; do
    set +e
    OUT="$("$SCRIPT" "$flag" 2>&1)"
    CODE=$?
    set -e
    [ "$CODE" -eq 2 ] || { echo "FAIL: $SCRIPT $flag without value exited $CODE, expected 2" >&2; exit 1; }
    echo "$OUT" | grep -q "To fix:" || { echo "FAIL: $SCRIPT $flag error missing 'To fix:': $OUT" >&2; exit 1; }
done

for flag in --version --data-dir --config --base-url; do
    set +e
    OUT="$("$INSTALLER" "$flag" 2>&1)"
    CODE=$?
    set -e
    [ "$CODE" -eq 2 ] || { echo "FAIL: $INSTALLER $flag without value exited $CODE, expected 2" >&2; exit 1; }
    echo "$OUT" | grep -q "To fix:" || { echo "FAIL: $INSTALLER $flag error missing 'To fix:': $OUT" >&2; exit 1; }
done

# 5. Non-root invocation exits 1 with a clear sudo fix (skipped only if run as root).
if [ "$(id -u)" != "0" ]; then
    for s in "$SCRIPT" "$INSTALLER"; do
        set +e
        OUT="$("$s" 2>&1)"
        CODE=$?
        set -e
        [ "$CODE" -eq 1 ] || { echo "FAIL: $s non-root run exited $CODE, expected 1" >&2; exit 1; }
        echo "$OUT" | grep -q "must run as root" || { echo "FAIL: $s non-root error unexpected: $OUT" >&2; exit 1; }
    done
fi

# 6. Verify systemd cgroup delegation, guest-init auto-install, config dir guard, quoting, and host packages/tools.
for item in \
    Delegate=yes DelegateSubgroup=host \
    rask-init-linux rask-init-windows.exe \
    'if [ ! -d "$CONFIG_DIR" ]; then' \
    'systemd_quote()' \
    'ExecStart=${QUOTED_BIN} github --config ${QUOTED_CONFIG}' \
    'ExecStart=${QUOTED_BIN} watch --data-dir ${QUOTED_DATA_DIR}' \
    qemu-system-x86 ovmf dosfstools mtools xorriso \
    qemu-system-x86_64 mkfs.vfat mcopy xorriso \
    /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_VARS_4M.fd; do
    grep -qF -- "$item" "$SCRIPT" || { echo "FAIL: $SCRIPT is missing required entry '$item'" >&2; exit 1; }
done

# 6b. Verify empty or newline paths are rejected before touching the host.
for flag in --data-dir --config; do
    set +e
    OUT="$("$SCRIPT" "$flag" "" 2>&1)"
    CODE=$?
    set -e
    [ "$CODE" -eq 2 ] || { echo "FAIL: $SCRIPT $flag '' exited $CODE, expected 2" >&2; exit 1; }
    set +e
    OUT="$("$SCRIPT" "$flag" $'/tmp/a\nb' 2>&1)"
    CODE=$?
    set -e
    [ "$CODE" -eq 2 ] || { echo "FAIL: $SCRIPT $flag newline exited $CODE, expected 2" >&2; exit 1; }
done

# 7. Verify install.sh checks SHA256SUMS.txt before unpacking.
for item in SHA256SUMS.txt "sha256sum -c" "--no-same-owner" "--binary"; do
    grep -qF -- "$item" "$INSTALLER" || { echo "FAIL: $INSTALLER is missing required entry '$item'" >&2; exit 1; }
done

echo "setup-host-check: PASS"
