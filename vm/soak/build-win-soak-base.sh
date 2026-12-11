#!/usr/bin/env bash
# Builds a Windows soak base on a configured Linux Rask host by btrfs-reflinking the existing Windows base
# (zero extra space for shared blocks) and replacing `C:\actions-runner\bin\Runner.Listener.exe`
# with our standalone cross-compiled `win-stub-runner.exe` via one clean QEMU boot (~45 s).
#
# Run as root on the Linux host:
#   sudo vm/soak/build-win-soak-base.sh <win-stub-runner.exe> [output-raw]
set -euo pipefail

STUB_EXE="${1:-}"
OUT_RAW="${2:-/var/lib/rask/soak-base-win.raw}"
PROD_WIN_DIR="/var/lib/rask/bases/windows"
OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS="/usr/share/OVMF/OVMF_VARS_4M.fd"

[ "$(id -u)" = "0" ] || { echo "ERROR: run $0 as root." >&2; exit 1; }
[ -f "$STUB_EXE" ] || { echo "Usage: sudo $0 <path-to-win-stub-runner.exe> [output-raw]" >&2; exit 2; }
[ -f "$PROD_WIN_DIR/current" ] || { echo "ERROR: $PROD_WIN_DIR/current not found." >&2; exit 1; }

CUR_BASE="$(tr -d '[:space:]' < "$PROD_WIN_DIR/current")"
SRC_RAW="${PROD_WIN_DIR}/${CUR_BASE}.raw"
[ -f "$SRC_RAW" ] || { echo "ERROR: Windows base $SRC_RAW not found." >&2; exit 1; }

WORK="$(mktemp -d /tmp/rask-win-soak-base.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

echo "Reflinking $SRC_RAW -> ${OUT_RAW}.partial (btrfs FICLONE)..."
rm -f "${OUT_RAW}.partial"
cp --reflink=always "$SRC_RAW" "${OUT_RAW}.partial"
cp "$OVMF_VARS" "$WORK/ovmf-vars.fd"

# Build a 64 MiB MBR-partitioned FAT32 E:\ job disk carrying run.ps1 + win-stub-runner.exe (2-disk layout).
cat > "$WORK/run.ps1" <<'PSEOF'
$ErrorActionPreference = 'Stop'
$dst = 'C:\actions-runner\bin\Runner.Listener.exe'
Copy-Item -Force 'E:\win-stub-runner.exe' $dst
Write-Output "SOAK-WIN-BASE: installed stub runner at $dst ($((Get-Item $dst).Length) bytes)"
exit 0
PSEOF

cat > "$WORK/net.json" <<'NETEOF'
{"ip":"172.16.0.2","prefix_len":30,"gateway":"172.16.0.1","dns":"1.1.1.1"}
NETEOF
printf '3686f779-4206-4069-8433-a6e007b0c618\n' > "$WORK/machine-id"

# Build MBR-partitioned FAT32 job disk (1 MiB offset, 63 MiB partition).
python3 - "$WORK" "$STUB_EXE" <<'PYEOF'
import os, struct, subprocess, sys

work, stub_exe = sys.argv[1], sys.argv[2]

def make_mbr_disk(disk_path: str, part_path: str, ptype: int, sig: int) -> None:
    total_bytes = 64 * 1024 * 1024
    offset = 1024 * 1024
    part_sectors = (total_bytes - offset) // 512
    mbr = bytearray(512)
    struct.pack_into("<I", mbr, 440, sig)
    struct.pack_into("<BBBBBBBBII", mbr, 446, 0x00, 0xFE, 0xFF, 0xFF, ptype, 0xFE, 0xFF, 0xFF, 2048, part_sectors)
    mbr[510] = 0x55
    mbr[511] = 0xAA
    with open(disk_path, "wb") as out:
        out.truncate(total_bytes)
        out.seek(0)
        out.write(mbr)
        out.seek(offset)
        with open(part_path, "rb") as src:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                if any(chunk):
                    out.write(chunk)
                else:
                    out.seek(len(chunk), os.SEEK_CUR)

# FAT32 job disk
fat_part = os.path.join(work, "job.part")
open(fat_part, "wb").truncate(63 * 1024 * 1024)
subprocess.run(["mkfs.vfat", "-F", "32", "-n", "RASK_JOB", fat_part], check=True, stdout=subprocess.DEVNULL)
for name, src in [
    ("run.ps1", os.path.join(work, "run.ps1")),
    ("net.json", os.path.join(work, "net.json")),
    ("machine-id", os.path.join(work, "machine-id")),
    ("win-stub-runner.exe", stub_exe),
]:
    subprocess.run(["mcopy", "-i", fat_part, src, f"::{name}"], check=True)
make_mbr_disk(os.path.join(work, "job.vfat"), fat_part, 0x0C, 0x52534B02)
PYEOF

echo "Booting Windows copy once to install stub Runner.Listener.exe..."
qemu-system-x86_64 \
    -nodefaults -nographic \
    -machine q35,accel=kvm \
    -cpu host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer \
    -smp 2 -m 4096 \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/ovmf-vars.fd" \
    -drive "if=none,id=d0,file=${OUT_RAW}.partial,format=raw,cache=none,aio=native" \
    -device virtio-blk-pci,drive=d0,serial=RASK_BASE,bootindex=1 \
    -drive "if=none,id=d1,file=${WORK}/job.vfat,format=raw,cache=none,aio=native" \
    -device virtio-blk-pci,drive=d1,serial=RASK_JOB \
    -netdev user,id=net0 \
    -device virtio-net-pci,netdev=net0,mac=06:00:AC:10:00:02 \
    -chardev "file,id=ser0,path=${WORK}/console.log" \
    -device isa-serial,chardev=ser0

grep -q '^RASK-EXIT 0$' "$WORK/console.log" || {
    echo "ERROR: Windows soak base install did not exit cleanly:" >&2
    cat "$WORK/console.log" >&2
    rm -f "${OUT_RAW}.partial"
    exit 1
}

mv "${OUT_RAW}.partial" "$OUT_RAW"
echo "DONE: $OUT_RAW (reflinked from $SRC_RAW; installed stub Runner.Listener.exe)"
