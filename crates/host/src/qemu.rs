//! Hardened QEMU/KVM launcher and host-side Windows disk creation.
//!
//! 100% safe Rust (zero `unsafe`). Raw `setns` / `TUNSETIFF` / `pre_exec` syscalls live exclusively
//! in the sibling audited `os_sys` module.
//!
//! Key security properties:
//! - Host NEVER mounts any Windows disk: `job.raw` (64 MiB sparse FAT32) is built
//!   with `mkfs.vfat` + `mcopy` and embedded at a 1 MiB offset behind a pure-Rust 1-partition MBR
//!   with a non-zero 4-byte disk signature.
//! - Each Windows VM gets 2 disks (`state.raw` as `d0` / `C:\`, `job.raw` as `d1` / `E:\`), a
//!   hardened QEMU command (`-nodefaults -nographic`, seccomp `-sandbox on,...`, `readonly=on` OVMF
//!   code, explicit `format=raw,cache=none,aio=native`, `vhost=off` pre-opened TAP fd), Landlock
//!   ABI V5 (`BestEffort`) filesystem confinement allowing RW ONLY on the 4 pre-created run files,
//!   cgroup v2 `pids.max=256`, and privilege drop to `(uid, gid)` + supplementary `kvm` group.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::fd::{OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use landlock::{ABI, Access, AccessFs, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd, PathFdError, Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, make_bitflags};
use rustix::fs::SeekFrom as RustixSeekFrom;
use rustix::io::Errno;
use thiserror::Error;

use crate::util;

/// Standard Ubuntu/Debian OVMF 4M UEFI firmware code and variables template paths.
pub const OVMF_CODE_PATH: &str = "/usr/share/OVMF/OVMF_CODE_4M.fd";
pub const OVMF_VARS_PATH: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";

/// Size of an ephemeral Windows FAT32 job disk (`E:\`): 64 MiB sparse.
pub const WINDOWS_JOB_DISK_BYTES: u64 = 64 * 1024 * 1024;

/// 1 MiB partition alignment (LBA 2048 at 512 bytes/sector), matching Windows Disk Management.
const MBR_PARTITION_OFFSET_BYTES: u64 = 1024 * 1024;
const MBR_PARTITION_START_LBA: u32 = 2048;
const SECTOR_SIZE: u64 = 512;
const MBR_SIZE: usize = 512;
const MBR_TYPE_FAT32_LBA: u8 = 0x0C;

/// Fixed chunk size (1 MiB) when copying non-zero extents into a sparse MBR disk image.
const SPARSE_COPY_CHUNK_BYTES: usize = 1024 * 1024;

/// Guest static IPv4 settings written to `E:\net.json` (matches Linux init DNS & `/30` subnet).
const WINDOWS_NET_PREFIX_LEN: u8 = 30;
const WINDOWS_DNS_SERVER: &str = "1.1.1.1";

/// Per-VM cgroup v2 `pids.max` limit (matches Firecracker's `pids.max=256`).
const QEMU_CGROUP_PIDS_MAX: &str = "256\n";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const GROUP_FILE_PATH: &str = "/etc/group";
const KVM_GROUP_NAME: &str = "kvm";

/// Everything that can fail while building Windows disks or launching hardened QEMU.
/// Every variant names what failed, where (full path or value), and how to fix it.
#[derive(Debug, Error)]
pub enum QemuError {
    #[error("ERROR: cannot {action} {}: {error}. To fix: check that the path exists, permissions allow access, and the data folder has free space.", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: invalid Windows MBR disk layout for {}: {reason}. To fix: this is an internal Rask disk sizing error; report it with the full log.", path.display())]
    InvalidDiskLayout { path: PathBuf, reason: String },
    #[error("ERROR: '{tool}' failed while preparing {}: {detail}. To fix: verify dosfstools and mtools are installed and the data folder has free space.", target.display())]
    ToolFailed { tool: String, target: PathBuf, detail: String },
    #[error("ERROR: invalid Windows machine id from {}: {reason}. To fix: put a 32-hex-digit id or canonical UUID (8-4-4-4-12) in {}.", path.display(), path.display())]
    InvalidMachineId { path: PathBuf, reason: &'static str },
    #[error("ERROR: cannot stage --files entry {}: {reason}. To fix: keep only regular files and subdirectories (no symlinks) inside --files.", path.display())]
    InvalidFilesEntry { path: PathBuf, reason: String },
    #[error("ERROR: the path {} cannot be passed in QEMU options: it is not valid UTF-8 or contains a comma, quote, backslash, or control character. To fix: use a data folder path without those characters.", .0.display())]
    UnsafePath(PathBuf),
    #[error("ERROR: group '{group}' was not found with a non-zero gid in {}. To fix: install qemu-system-x86/kvm or create the '{group}' group so QEMU can access /dev/kvm after dropping root.", path.display())]
    GroupMissing { group: &'static str, path: PathBuf },
    #[error("ERROR: cannot build Landlock sandbox ruleset for QEMU: {reason}. To fix: check kernel Landlock support and permissions on the run folder and system libraries.")]
    Landlock { reason: String },
    #[error("ERROR: cannot configure QEMU cgroup v2 at {}: {detail}. To fix: verify cgroup v2 is mounted at /sys/fs/cgroup with the pids controller enabled, rask-host runs as root, and Delegate=yes + DelegateSubgroup=host are set under systemd.", path.display())]
    Cgroup { path: PathBuf, detail: String },
    #[error("ERROR: cannot open TAP device '{tap_name}' inside network namespace {}: {error}. To fix: verify /dev/net/tun exists and the per-build netns/tap setup succeeded.", netns.display())]
    TapOpenInNetns {
        tap_name: String,
        netns: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error(
        "ERROR: cannot open TAP device '{tap_name}' in the current network namespace: {error}. To fix: run `vm/net-up.sh <user>` so '{tap_name}' exists and is owned by the user running rask-host."
    )]
    TapOpen {
        tap_name: String,
        #[source]
        error: io::Error,
    },
    #[error("ERROR: cannot start QEMU at {}: {error}. To fix: verify qemu-system-x86_64, /dev/kvm, OVMF firmware, and isolation permissions.", program.display())]
    Spawn {
        program: PathBuf,
        #[source]
        error: io::Error,
    },
}

/// Payload written to `E:\` on the ephemeral FAT32 Windows job disk.
pub enum WindowsJobPayload<'a> {
    /// GitHub Actions single-use JIT runner configuration (`E:\jit_config`).
    JitConfig(&'a str),
    /// Manual local PowerShell script (`E:\run.ps1`).
    Script(&'a Path),
}

/// All per-job inputs placed onto `job.raw` (`E:\`).
pub struct WindowsJobInputs<'a> {
    pub guest_ip: Ipv4Addr,
    pub host_ip: Ipv4Addr,
    pub machine_id_raw: &'a str,
    pub machine_id_source: &'a Path,
    pub env_text: &'a str,
    pub payload: WindowsJobPayload<'a>,
    pub files_dir: Option<&'a Path>,
}

/// Parameters for constructing the hardened QEMU command line.
pub struct QemuLaunchConfig<'a> {
    pub qemu_bin: &'a Path,
    pub ovmf_code: &'a Path,
    pub run_dir: &'a Path,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub tap_raw_fd: RawFd,
    pub guest_mac: &'a str,
}

/// Exact files allowed by the QEMU Landlock sandbox.
pub struct QemuLandlockPaths<'a> {
    pub qemu_bin: &'a Path,
    pub ovmf_code: &'a Path,
    pub run_files: &'a [&'a Path],
}

/// Looks up the numeric GID of the `kvm` group in `/etc/group` so QEMU keeps `/dev/kvm`
/// (`0660 root:kvm`) access after dropping root privileges.
pub fn lookup_kvm_gid() -> Result<u32, QemuError> {
    lookup_group_gid(Path::new(GROUP_FILE_PATH), KVM_GROUP_NAME)
}

/// Parses an `/etc/group`-format file (`name:password:gid:members`) and returns the non-zero GID
/// for `group_name`.
pub fn lookup_group_gid(group_path: &Path, group_name: &'static str) -> Result<u32, QemuError> {
    let text = fs::read_to_string(group_path).map_err(|error| QemuError::Io {
        action: "read",
        path: group_path.to_owned(),
        error,
    })?;
    for line in text.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        if name != group_name {
            continue;
        }
        let _password = fields.next();
        let Some(gid_text) = fields.next() else {
            break;
        };
        match gid_text.parse::<u32>() {
            Ok(gid) if gid != 0 => return Ok(gid),
            Ok(_) | Err(_) => break,
        }
    }
    Err(QemuError::GroupMissing {
        group: group_name,
        path: group_path.to_owned(),
    })
}

/// Generates a random non-zero 4-byte MBR disk signature via Linux `getrandom`.
pub fn random_disk_signature() -> Result<[u8; 4], QemuError> {
    let mut bytes = [0u8; 4];
    fill_random(&mut bytes)?;
    if bytes == [0, 0, 0, 0] {
        bytes = [0x52, 0x41, 0x53, 0x4B];
    }
    Ok(bytes)
}

/// Validates and normalizes a raw machine id (32 hex chars or 36-char `8-4-4-4-12` UUID) into a
/// canonical lowercase dashed UUID matching `crates/init-windows/src/config.rs::parse_machine_id`.
pub fn format_windows_machine_id(raw: &str, source: &Path) -> Result<String, QemuError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(QemuError::InvalidMachineId {
            path: source.to_owned(),
            reason: "machine id is empty",
        });
    }
    if !matches!(trimmed.len(), 32 | 36) {
        return Err(QemuError::InvalidMachineId {
            path: source.to_owned(),
            reason: "expected 32 hex characters or a 36-character UUID (8-4-4-4-12)",
        });
    }
    let parsed = uuid::Uuid::try_parse(trimmed).map_err(|_| QemuError::InvalidMachineId {
        path: source.to_owned(),
        reason: "expected 32 hex characters or a 36-character UUID (8-4-4-4-12)",
    })?;
    Ok(parsed.hyphenated().to_string())
}

/// Writes a 1-partition MBR at offset 0 of `file` with a non-zero 4-byte disk signature at
/// `440..444`, partition 1 starting at LBA 2048 (1 MiB) covering `(total_bytes / 512) - 2048`
/// sectors with partition type `part_type`, and boot signature `0x55, 0xAA` at `510..512`.
pub fn write_single_mbr_partition(file: &mut File, disk_path: &Path, total_bytes: u64, part_type: u8, disk_signature: [u8; 4]) -> Result<(), QemuError> {
    if disk_signature == [0, 0, 0, 0] {
        return Err(QemuError::InvalidDiskLayout {
            path: disk_path.to_owned(),
            reason: String::from("MBR disk signature must be non-zero"),
        });
    }
    if total_bytes <= MBR_PARTITION_OFFSET_BYTES {
        return Err(QemuError::InvalidDiskLayout {
            path: disk_path.to_owned(),
            reason: format!("disk size {total_bytes} bytes must exceed the {MBR_PARTITION_OFFSET_BYTES}-byte 1 MiB alignment offset"),
        });
    }
    if !total_bytes.is_multiple_of(SECTOR_SIZE) {
        return Err(QemuError::InvalidDiskLayout {
            path: disk_path.to_owned(),
            reason: format!("disk size {total_bytes} bytes is not a multiple of {SECTOR_SIZE}-byte sectors"),
        });
    }
    let total_sectors = total_bytes / SECTOR_SIZE;
    let Some(part_sectors_u64) = total_sectors.checked_sub(u64::from(MBR_PARTITION_START_LBA)) else {
        return Err(QemuError::InvalidDiskLayout {
            path: disk_path.to_owned(),
            reason: String::from("disk has fewer than 2048 sectors"),
        });
    };
    let lba_count = match u32::try_from(part_sectors_u64) {
        Ok(count) if count > 0 => count,
        Ok(_) | Err(_) => {
            return Err(QemuError::InvalidDiskLayout {
                path: disk_path.to_owned(),
                reason: format!("partition sector count {part_sectors_u64} does not fit MBR u32"),
            });
        }
    };

    let mut mbr = [0u8; MBR_SIZE];
    if let Some(sig_slice) = mbr.get_mut(440..444) {
        sig_slice.copy_from_slice(&disk_signature);
    }

    // Partition entry 1 (16 bytes at offset 446..462): non-bootable data partition at LBA 2048.
    let mut entry = [0u8; 16];
    let start_bytes = MBR_PARTITION_START_LBA.to_le_bytes();
    let count_bytes = lba_count.to_le_bytes();
    if let Some(slot) = entry.get_mut(0) {
        *slot = 0x00;
    }
    // Start CHS for LBA 2048 (head 32, sector 33, cylinder 0) and LBA-overflow end CHS.
    if let Some(chs_start) = entry.get_mut(1..4) {
        chs_start.copy_from_slice(&[0x20, 0x21, 0x00]);
    }
    if let Some(slot) = entry.get_mut(4) {
        *slot = part_type;
    }
    if let Some(chs_end) = entry.get_mut(5..8) {
        chs_end.copy_from_slice(&[0xFE, 0xFF, 0xFF]);
    }
    if let Some(lba_start_dst) = entry.get_mut(8..12) {
        lba_start_dst.copy_from_slice(&start_bytes);
    }
    if let Some(lba_count_dst) = entry.get_mut(12..16) {
        lba_count_dst.copy_from_slice(&count_bytes);
    }
    if let Some(part1_slice) = mbr.get_mut(446..462) {
        part1_slice.copy_from_slice(&entry);
    }
    if let Some(boot_sig) = mbr.get_mut(510..512) {
        boot_sig.copy_from_slice(&[0x55, 0xAA]);
    }

    file.write_all_at(&mbr, 0).map_err(|error| QemuError::Io {
        action: "write MBR to",
        path: disk_path.to_owned(),
        error,
    })
}

/// Embeds a formatted partition file (`part_path`) at the 1 MiB offset inside a freshly created
/// sparse MBR disk image (`disk_path`) of exact size `total_bytes`, writing only non-zero extents,
/// `fsync`ing `disk_path`, and removing `part_path`.
pub fn embed_partition_sparse(part_path: &Path, disk_path: &Path, total_bytes: u64, part_type: u8, disk_signature: [u8; 4]) -> Result<(), QemuError> {
    let Some(expected_part_bytes) = total_bytes.checked_sub(MBR_PARTITION_OFFSET_BYTES) else {
        return Err(QemuError::InvalidDiskLayout {
            path: disk_path.to_owned(),
            reason: format!("disk size {total_bytes} bytes is smaller than the {MBR_PARTITION_OFFSET_BYTES}-byte partition offset"),
        });
    };

    let part_file = File::open(part_path).map_err(|error| QemuError::Io {
        action: "open partition image",
        path: part_path.to_owned(),
        error,
    })?;
    let actual_part_bytes = part_file
        .metadata()
        .map_err(|error| QemuError::Io {
            action: "stat partition image",
            path: part_path.to_owned(),
            error,
        })?
        .len();
    if actual_part_bytes != expected_part_bytes {
        return Err(QemuError::InvalidDiskLayout {
            path: part_path.to_owned(),
            reason: format!("partition size {actual_part_bytes} bytes does not equal expected {expected_part_bytes} bytes (total {total_bytes} - 1 MiB)"),
        });
    }

    let mut disk_file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(disk_path).map_err(|error| QemuError::Io {
        action: "create sparse Windows disk",
        path: disk_path.to_owned(),
        error,
    })?;
    disk_file.set_len(total_bytes).map_err(|error| QemuError::Io {
        action: "size sparse Windows disk",
        path: disk_path.to_owned(),
        error,
    })?;

    write_single_mbr_partition(&mut disk_file, disk_path, total_bytes, part_type, disk_signature)?;

    copy_sparse_extents(&part_file, part_path, &disk_file, disk_path, expected_part_bytes)?;

    disk_file.sync_all().map_err(|error| QemuError::Io {
        action: "fsync Windows disk",
        path: disk_path.to_owned(),
        error,
    })?;
    drop(part_file);
    drop(disk_file);

    fs::remove_file(part_path).map_err(|error| QemuError::Io {
        action: "remove temporary partition file",
        path: part_path.to_owned(),
        error,
    })
}

/// Copies only non-zero regions from `part_file` into `disk_file` at `1 MiB + offset`.
/// Uses `SEEK_DATA`/`SEEK_HOLE` to skip sparse holes in O(1) kernel metadata lookups, falling back
/// to a linear 1 MiB scan on filesystems that do not support `SEEK_DATA`.
fn copy_sparse_extents(part_file: &File, part_path: &Path, disk_file: &File, disk_path: &Path, part_bytes: u64) -> Result<(), QemuError> {
    let mut buf = vec![0u8; SPARSE_COPY_CHUNK_BYTES];
    let mut pos: u64 = 0;

    while pos < part_bytes {
        let Some((range_start, range_end)) = next_data_extent(part_file, pos, part_bytes).map_err(|error| QemuError::Io {
            action: "locate data extents in",
            path: part_path.to_owned(),
            error: io::Error::new(error.kind(), format!("at byte offset {pos}: {error}")),
        })?
        else {
            break;
        };
        if range_end <= pos {
            break;
        }

        let mut cursor = range_start;
        while cursor < range_end {
            let remaining = range_end.saturating_sub(cursor);
            let chunk_len = usize::try_from(remaining).map_or(SPARSE_COPY_CHUNK_BYTES, |r| r.min(SPARSE_COPY_CHUNK_BYTES));
            let Some(slice) = buf.get_mut(..chunk_len) else {
                break;
            };
            part_file.read_exact_at(slice, cursor).map_err(|error| QemuError::Io {
                action: "read partition image",
                path: part_path.to_owned(),
                error: io::Error::new(error.kind(), format!("at byte offset {cursor}: {error}")),
            })?;

            if !slice.iter().all(|&b| b == 0) {
                let Some(dest_offset) = MBR_PARTITION_OFFSET_BYTES.checked_add(cursor) else {
                    return Err(QemuError::InvalidDiskLayout {
                        path: disk_path.to_owned(),
                        reason: String::from("partition write offset overflowed u64"),
                    });
                };
                disk_file.write_all_at(slice, dest_offset).map_err(|error| QemuError::Io {
                    action: "write partition data to",
                    path: disk_path.to_owned(),
                    error: io::Error::new(error.kind(), format!("at byte offset {dest_offset}: {error}")),
                })?;
            }

            cursor = cursor.saturating_add(chunk_len as u64);
        }
        pos = range_end;
    }

    Ok(())
}

fn next_data_extent(file: &File, from: u64, total_len: u64) -> io::Result<Option<(u64, u64)>> {
    let data_start = match rustix::fs::seek(file, RustixSeekFrom::Data(from)) {
        Ok(offset) => offset,
        Err(Errno::NXIO) => return Ok(None),
        Err(Errno::INVAL | Errno::OPNOTSUPP) => return Ok(Some((from, total_len))),
        Err(errno) => return Err(errno.into()),
    };
    if data_start >= total_len {
        return Ok(None);
    }
    let hole_start = match rustix::fs::seek(file, RustixSeekFrom::Hole(data_start)) {
        Ok(offset) => offset.min(total_len),
        Err(Errno::INVAL | Errno::OPNOTSUPP) => total_len,
        Err(errno) => return Err(errno.into()),
    };
    if hole_start <= data_start {
        return Ok(Some((data_start, total_len)));
    }
    Ok(Some((data_start, hole_start)))
}

/// Creates a 64 MiB sparse FAT32 ephemeral job disk (`E:\`) wrapped in a
/// 1-partition MBR starting at 1 MiB (type `0x0C`, label `RASK_JOB`) containing `net.json`,
/// `machine-id`, `env`, `jit_config` or `run.ps1`, and optional `files/`.
/// Never mounts anything; deletes staging files and the temporary partition file on every exit path.
pub fn make_windows_job_disk(mkfs_vfat: &Path, mcopy: &Path, run_dir: &Path, path: &Path, inputs: &WindowsJobInputs<'_>, disk_signature: [u8; 4]) -> Result<(), QemuError> {
    let stage = run_dir.join("stage");
    let part_path = temp_part_path(path);
    let Some(part_bytes) = WINDOWS_JOB_DISK_BYTES.checked_sub(MBR_PARTITION_OFFSET_BYTES) else {
        return Err(QemuError::InvalidDiskLayout {
            path: path.to_owned(),
            reason: String::from("WINDOWS_JOB_DISK_BYTES underflow"),
        });
    };

    DirBuilder::new().mode(0o700).create(&stage).map_err(|error| QemuError::Io {
        action: "create Windows job staging folder",
        path: stage.clone(),
        error,
    })?;

    let result = (|| -> Result<(), QemuError> {
        let machine_id = format_windows_machine_id(inputs.machine_id_raw, inputs.machine_id_source)?;
        let net_json = format!(
            "{{\"ip\":\"{}\",\"prefix_len\":{},\"gateway\":\"{}\",\"dns\":\"{}\"}}\n",
            inputs.guest_ip, WINDOWS_NET_PREFIX_LEN, inputs.host_ip, WINDOWS_DNS_SERVER
        );

        let net_path = stage.join("net.json");
        let mid_path = stage.join("machine-id");
        let env_path = stage.join("env");
        write_private_file(&net_path, net_json.as_bytes())?;
        write_private_file(&mid_path, format!("{machine_id}\n").as_bytes())?;
        write_private_file(&env_path, inputs.env_text.as_bytes())?;

        let mut copies: Vec<(PathBuf, &'static str, bool)> = vec![
            (net_path, "::/net.json", false),
            (mid_path, "::/machine-id", false),
            (env_path, "::/env", false),
        ];

        match inputs.payload {
            WindowsJobPayload::JitConfig(jit) => {
                let jit_path = stage.join("jit_config");
                write_private_file(&jit_path, jit.as_bytes())?;
                copies.push((jit_path, "::/jit_config", false));
            }
            WindowsJobPayload::Script(script_src) => {
                let script_dst = stage.join("run.ps1");
                fs::copy(script_src, &script_dst).map_err(|error| QemuError::Io {
                    action: "copy Windows job script",
                    path: script_src.to_owned(),
                    error,
                })?;
                fs::set_permissions(&script_dst, Permissions::from_mode(0o600)).map_err(|error| QemuError::Io {
                    action: "set permissions on staged script",
                    path: script_dst.clone(),
                    error,
                })?;
                copies.push((script_dst, "::/run.ps1", false));
            }
        }

        if let Some(files_src) = inputs.files_dir {
            let files_dst = stage.join("files");
            crate::run::copy_dir_no_symlinks(files_src, &files_dst, 0o600, 0o700, crate::run::MAX_WINDOWS_FILES_BYTES)
                .map_err(|(bad_path, reason)| QemuError::InvalidFilesEntry { path: bad_path, reason })?;
            copies.push((files_dst, "::/files", true));
        }

        create_sparse_file(&part_path, part_bytes)?;
        run_disk_tool(mkfs_vfat, &["-F", "32", "-n", "RASK_JOB"], &part_path)?;

        for (src, dst, recursive) in &copies {
            run_mcopy(mcopy, &part_path, src, dst, *recursive)?;
        }

        embed_partition_sparse(&part_path, path, WINDOWS_JOB_DISK_BYTES, MBR_TYPE_FAT32_LBA, disk_signature)
    })();

    // Always delete staging secrets and any temporary partition file.
    if let Err(error) = fs::remove_dir_all(&stage)
        && error.kind() != io::ErrorKind::NotFound
    {
        crate::log::err(format_args!("rask-host: warning: cannot delete Windows staging folder {}: {error}", stage.display()));
    }
    if result.is_err() {
        remove_if_exists(&part_path);
        remove_if_exists(path);
    }
    result
}

/// Builds the tightened Landlock LSM ruleset in the parent process before spawning QEMU.
///
/// Uses `ABI::V5` with `CompatLevel::BestEffort` so Ubuntu 24.04 (kernel 6.8, ABI 4) and Ubuntu
/// 26.04 (kernel 7.0, ABI 5+) both enforce the strictest ruleset the kernel supports:
/// - Never opens `/proc/self` (which would resolve to `rask-host`'s own `/proc/<pid>`).
/// - Never grants blanket directory write/create/unlink on `run_dir` (symlink-swap defense;
///   keeps `resources.json` and `qemu.log` unreachable even if DAC were misconfigured).
/// - Grants `ReadFile | WriteFile | Truncate` ONLY on the exact 4 pre-created run files.
pub fn build_qemu_landlock_ruleset(paths: &QemuLandlockPaths<'_>) -> Result<Option<OwnedFd>, QemuError> {
    let abi = ABI::V5;
    let mut ruleset: RulesetCreated = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|error| QemuError::Landlock {
            reason: format!("handle_access failed: {error}"),
        })?
        .create()
        .map_err(|error| QemuError::Landlock {
            reason: format!("create ruleset failed: {error}"),
        })?;

    let exec_dir_rights = make_bitflags!(AccessFs::{Execute | ReadFile | ReadDir});
    let exec_file_rights = make_bitflags!(AccessFs::{Execute | ReadFile});
    let ro_dir_rights = make_bitflags!(AccessFs::{ReadFile | ReadDir});
    let ro_file_rights = make_bitflags!(AccessFs::{ReadFile});
    let kvm_rights = make_bitflags!(AccessFs::{ReadFile | WriteFile | IoctlDev});
    let dev_null_rights = make_bitflags!(AccessFs::{ReadFile | WriteFile | Truncate});
    let run_file_rights = make_bitflags!(AccessFs::{ReadFile | WriteFile | Truncate});

    // QEMU binary itself (must exist).
    ruleset = add_landlock_path(ruleset, paths.qemu_bin, exec_file_rights, true)?;

    // Shared library trees (read + execute + traverse).
    for exec_dir in ["/lib", "/lib64", "/usr/lib"] {
        ruleset = add_landlock_path(ruleset, Path::new(exec_dir), exec_dir_rights, false)?;
    }

    // Read-only firmware, TLS config, and CPU/NUMA topology directories.
    let ro_dirs = [
        "/etc/ld.so.conf.d",
        "/etc/gnutls",
        "/usr/share/OVMF",
        "/usr/share/qemu",
        "/usr/share/seabios",
        "/usr/lib/ipxe",
        "/sys/devices/system/cpu",
        "/sys/devices/system/node",
        "/sys/bus/nd/devices",
    ];
    for ro_dir in ro_dirs {
        ruleset = add_landlock_path(ruleset, Path::new(ro_dir), ro_dir_rights, false)?;
    }

    // Explicit read-only OVMF firmware code file + individual system metadata files.
    ruleset = add_landlock_path(ruleset, paths.ovmf_code, ro_file_rights, true)?;
    let ro_files = ["/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/localtime", "/proc/filesystems", "/proc/sys/vm/max_map_count"];
    for ro_file in ro_files {
        ruleset = add_landlock_path(ruleset, Path::new(ro_file), ro_file_rights, false)?;
    }

    // Minimal device nodes required by QEMU/KVM.
    ruleset = add_landlock_path(ruleset, Path::new("/dev/kvm"), kvm_rights, false)?;
    ruleset = add_landlock_path(ruleset, Path::new("/dev/null"), dev_null_rights, true)?;
    ruleset = add_landlock_path(ruleset, Path::new("/dev/zero"), ro_file_rights, true)?;
    ruleset = add_landlock_path(ruleset, Path::new("/dev/urandom"), ro_file_rights, true)?;

    // Exact per-run files ONLY (`state.raw`, `job.raw`, `ovmf-vars.fd`, `console.log`).
    for run_file in paths.run_files {
        ruleset = add_landlock_path(ruleset, run_file, run_file_rights, true)?;
    }

    let fd: Option<OwnedFd> = ruleset.into();
    Ok(fd)
}

fn add_landlock_path(ruleset: RulesetCreated, path: &Path, access: BitFlags<AccessFs>, required: bool) -> Result<RulesetCreated, QemuError> {
    let path_fd = match PathFd::new(path) {
        Ok(fd) => fd,
        Err(PathFdError::OpenCall { source, .. }) if !required && source.kind() == io::ErrorKind::NotFound => {
            return Ok(ruleset);
        }
        Err(error) => {
            return Err(QemuError::Landlock {
                reason: format!("cannot open {} for Landlock rule: {error}", path.display()),
            });
        }
    };
    ruleset.add_rule(PathBeneath::new(path_fd, access)).map_err(|error| QemuError::Landlock {
        reason: format!("cannot add Landlock rule for {}: {error}", path.display()),
    })
}

/// Builds the hardened 2-disk QEMU command line for one Windows guest VM.
/// Every path embedded into QEMU's comma-separated options is validated first.
pub fn build_qemu_command(cfg: &QemuLaunchConfig<'_>) -> Result<Command, QemuError> {
    let ovmf_code_str = qemu_opt_path(cfg.ovmf_code)?;
    let ovmf_vars_path = cfg.run_dir.join("ovmf-vars.fd");
    let state_path = cfg.run_dir.join("state.raw");
    let job_path = cfg.run_dir.join("job.raw");
    let console_path = cfg.run_dir.join("console.log");

    let ovmf_vars_str = qemu_opt_path(&ovmf_vars_path)?;
    let state_str = qemu_opt_path(&state_path)?;
    let job_str = qemu_opt_path(&job_path)?;
    let console_str = qemu_opt_path(&console_path)?;

    let mut cmd = Command::new(cfg.qemu_bin);
    cmd.current_dir(cfg.run_dir);
    cmd.arg("-nodefaults");
    cmd.arg("-nographic");
    cmd.args(["-machine", "q35,accel=kvm"]);
    cmd.args(["-cpu", "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer,hv_reset,hv_frequencies"]);
    cmd.arg("-smp").arg(cfg.vcpus.to_string());
    cmd.arg("-m").arg(cfg.memory_mib.to_string());
    cmd.args(["-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]);
    cmd.arg("-drive").arg(format!("if=pflash,format=raw,readonly=on,file={ovmf_code_str}"));
    cmd.arg("-drive").arg(format!("if=pflash,format=raw,file={ovmf_vars_str}"));
    cmd.arg("-drive").arg(format!("if=none,id=d0,file={state_str},format=raw,cache=none,aio=native"));
    cmd.args(["-device", "virtio-blk-pci,drive=d0,serial=RASK_STATE,bootindex=1"]);
    cmd.arg("-drive").arg(format!("if=none,id=d1,file={job_str},format=raw,cache=none,aio=native"));
    cmd.args(["-device", "virtio-blk-pci,drive=d1,serial=RASK_JOB"]);
    let guest_mac = qemu_opt_path(Path::new(cfg.guest_mac))?;
    cmd.arg("-netdev").arg(format!("tap,id=net0,fd={},vhost=off", cfg.tap_raw_fd));
    cmd.arg("-device").arg(format!("virtio-net-pci,netdev=net0,mac={guest_mac}"));
    cmd.arg("-chardev").arg(format!("file,id=ser0,path={console_str}"));
    cmd.args(["-device", "isa-serial,chardev=ser0"]);
    Ok(cmd)
}

/// Validates a relative cgroup path (`<parent>/<run-id>`): rejects empty strings, leading/trailing
/// or repeated `/`, `.` / `..` segments, NUL bytes, or paths with fewer than 2 segments.
fn validate_cgroup_rel(cgroup_rel: &str) -> Result<(), QemuError> {
    let rel_path = Path::new(cgroup_rel);
    if cgroup_rel.is_empty() || cgroup_rel.starts_with('/') || cgroup_rel.ends_with('/') {
        return Err(QemuError::Cgroup {
            path: rel_path.to_owned(),
            detail: String::from("cgroup path must be a non-empty relative path without leading or trailing '/'"),
        });
    }
    let mut segment_count: usize = 0;
    for segment in cgroup_rel.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains('\0') {
            return Err(QemuError::Cgroup {
                path: rel_path.to_owned(),
                detail: String::from("cgroup path must contain only plain directory names without empty, '.', or '..' segments"),
            });
        }
        segment_count = segment_count.saturating_add(1);
    }
    if segment_count < 2 {
        return Err(QemuError::Cgroup {
            path: rel_path.to_owned(),
            detail: String::from("cgroup path must have a parent and per-run leaf name"),
        });
    }
    Ok(())
}

/// Creates `/sys/fs/cgroup/<cgroup_rel>` (for example `system.slice/rask-host.service/rask-jobs/<run-id>`
/// or `rask-jobs/<run-id>`), enables the `pids` controller down to the parent cgroup if needed, writes
/// `pids.max = 256`, and returns an open `O_WRONLY | O_CLOEXEC` descriptor for `cgroup.procs`
/// to pass to `pre_exec`. Fails if `<cgroup_rel>` already exists or contains path traversal components.
pub fn prepare_qemu_cgroup(cgroup_rel: &str) -> Result<OwnedFd, QemuError> {
    validate_cgroup_rel(cgroup_rel)?;
    let Some((parent_rel, _)) = cgroup_rel.rsplit_once('/') else {
        return Err(QemuError::Cgroup {
            path: PathBuf::from(cgroup_rel),
            detail: String::from("cgroup path has no parent directory"),
        });
    };
    crate::network::ensure_pids_enabled_chain(Path::new(CGROUP_ROOT), parent_rel).map_err(|(path, detail)| QemuError::Cgroup { path, detail })?;

    let cgroup_dir = Path::new(CGROUP_ROOT).join(cgroup_rel);
    fs::create_dir(&cgroup_dir).map_err(|error| QemuError::Cgroup {
        path: cgroup_dir.clone(),
        detail: format!("cannot create exclusive run cgroup: {error}"),
    })?;

    let pids_max_path = cgroup_dir.join("pids.max");
    fs::write(&pids_max_path, QEMU_CGROUP_PIDS_MAX).map_err(|error| QemuError::Cgroup {
        path: pids_max_path,
        detail: format!("cannot write pids.max=256: {error}"),
    })?;

    let procs_path = cgroup_dir.join("cgroup.procs");
    let procs_file = OpenOptions::new().write(true).open(&procs_path).map_err(|error| QemuError::Cgroup {
        path: procs_path,
        detail: format!("cannot open cgroup.procs: {error}"),
    })?;
    Ok(procs_file.into())
}

/// Validates a path before placing it inside QEMU's comma-separated `-drive` / `-chardev` options.
fn qemu_opt_path(path: &Path) -> Result<&str, QemuError> {
    let Some(text) = path.to_str() else {
        return Err(QemuError::UnsafePath(path.to_owned()));
    };
    if text.is_empty() {
        return Err(QemuError::UnsafePath(path.to_owned()));
    }
    for ch in text.chars() {
        if ch == ',' || ch == '"' || ch == '\'' || ch == '\\' || ch.is_control() {
            return Err(QemuError::UnsafePath(path.to_owned()));
        }
    }
    Ok(text)
}

fn temp_part_path(disk_path: &Path) -> PathBuf {
    let mut os = disk_path.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

fn create_sparse_file(path: &Path, bytes: u64) -> Result<(), QemuError> {
    let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|error| QemuError::Io {
        action: "create sparse partition file",
        path: path.to_owned(),
        error,
    })?;
    file.set_len(bytes).map_err(|error| QemuError::Io {
        action: "size sparse partition file",
        path: path.to_owned(),
        error,
    })
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), QemuError> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|error| QemuError::Io {
        action: "create staging file",
        path: path.to_owned(),
        error,
    })?;
    file.write_all(bytes).map_err(|error| QemuError::Io {
        action: "write staging file",
        path: path.to_owned(),
        error,
    })
}

fn run_disk_tool(tool: &Path, args: &[&str], target: &Path) -> Result<(), QemuError> {
    let output = Command::new(tool).args(args).arg(target).output().map_err(|error| QemuError::ToolFailed {
        tool: tool.display().to_string(),
        target: target.to_owned(),
        detail: error.to_string(),
    })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("exited with {}", output.status)
    };
    Err(QemuError::ToolFailed {
        tool: tool.display().to_string(),
        target: target.to_owned(),
        detail,
    })
}

fn run_mcopy(mcopy: &Path, part_path: &Path, src: &Path, dst: &str, recursive: bool) -> Result<(), QemuError> {
    let mut cmd = Command::new(mcopy);
    cmd.env("MTOOLS_SKIP_CHECK", "1");
    if recursive {
        cmd.arg("-s");
    }
    let output = cmd
        .arg("-i")
        .arg(part_path)
        .arg(src)
        .arg(dst)
        .output()
        .map_err(|error| QemuError::ToolFailed {
            tool: mcopy.display().to_string(),
            target: part_path.to_owned(),
            detail: error.to_string(),
        })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Err(QemuError::ToolFailed {
        tool: mcopy.display().to_string(),
        target: part_path.to_owned(),
        detail: if stderr.is_empty() {
            format!("exited with {} while copying {} -> {dst}", output.status, src.display())
        } else {
            stderr
        },
    })
}

fn fill_random(dest: &mut [u8]) -> Result<(), QemuError> {
    util::fill_random(dest).map_err(|error| QemuError::Io {
        action: "read random bytes via getrandom",
        path: PathBuf::from("/dev/urandom"),
        error,
    })
}

fn remove_if_exists(path: &Path) {
    util::remove_file_if_exists(path, "temporary file");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;

    fn temp_dir(name: &str) -> Result<crate::util::test_support::TestDir, String> {
        crate::util::test_support::TestDir::new(&format!("qemu-{name}"))
    }

    fn find_tool(name: &str) -> Option<PathBuf> {
        let paths = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        for sbin in ["/usr/sbin", "/sbin"] {
            let candidate = Path::new(sbin).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    // MBR writer places a non-zero disk signature at 440..444, partition 1 at LBA 2048 covering the
    // remainder of the disk, and 0x55AA at 510..512; rejects zero disk signatures and bad sizes.
    #[test]
    fn mbr_layout_writes_exact_partition_and_rejects_zero_signature() -> Result<(), String> {
        let dir = temp_dir("mbr")?;
        let disk_path = dir.join("disk.img");
        let total = 64 * 1024 * 1024_u64;
        let mut file = OpenOptions::new().read(true).write(true).create_new(true).open(&disk_path).map_err(|e| e.to_string())?;
        file.set_len(total).map_err(|e| e.to_string())?;

        // Zero signature must be rejected.
        let err = write_single_mbr_partition(&mut file, &disk_path, total, MBR_TYPE_FAT32_LBA, [0; 4]);
        assert!(err.is_err(), "zero MBR disk signature must fail");

        // Valid signature writes exact MBR bytes.
        let sig = [0x12, 0x34, 0x56, 0x78];
        write_single_mbr_partition(&mut file, &disk_path, total, MBR_TYPE_FAT32_LBA, sig).map_err(|e| e.to_string())?;
        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let mut mbr = [0u8; 512];
        file.read_exact(&mut mbr).map_err(|e| e.to_string())?;

        assert_eq!(mbr.get(440..444), Some(sig.as_slice()));
        assert_eq!(mbr.get(446), Some(&0x00));
        assert_eq!(mbr.get(450), Some(&MBR_TYPE_FAT32_LBA));
        assert_eq!(mbr.get(454..458), Some(2048_u32.to_le_bytes().as_slice()));
        let expected_sectors: u32 = (64 * 1024 * 1024 / 512) - 2048;
        assert_eq!(mbr.get(458..462), Some(expected_sectors.to_le_bytes().as_slice()));
        assert_eq!(mbr.get(510..512), Some([0x55_u8, 0xAA_u8].as_slice()));
        Ok(())
    }

    // Sparse embedding places partition bytes at exact 1 MiB offset, preserves sparsity, and
    // deletes the temporary partition file.
    #[test]
    fn sparse_embed_preserves_offsets_and_sparsity() -> Result<(), String> {
        let dir = temp_dir("sparse-embed")?;
        let part_path = dir.join("disk.raw.part");
        let disk_path = dir.join("disk.raw");
        let total: u64 = 128 * 1024 * 1024;
        let part_len: u64 = total - MBR_PARTITION_OFFSET_BYTES;

        let mut part = OpenOptions::new().write(true).create_new(true).open(&part_path).map_err(|e| e.to_string())?;
        part.set_len(part_len).map_err(|e| e.to_string())?;
        part.seek(SeekFrom::Start(4096)).map_err(|e| e.to_string())?;
        part.write_all(b"RASK-START-MARKER").map_err(|e| e.to_string())?;
        let tail_offset = part_len - 4096;
        part.seek(SeekFrom::Start(tail_offset)).map_err(|e| e.to_string())?;
        part.write_all(b"RASK-END-MARKER").map_err(|e| e.to_string())?;
        drop(part);

        embed_partition_sparse(&part_path, &disk_path, total, MBR_TYPE_FAT32_LBA, [1, 2, 3, 4]).map_err(|e| e.to_string())?;

        assert!(!part_path.exists(), "part file must be removed after embed");
        let meta = fs::metadata(&disk_path).map_err(|e| e.to_string())?;
        assert_eq!(meta.len(), total);
        let allocated_bytes = meta.blocks().saturating_mul(512);
        assert!(allocated_bytes < 8 * 1024 * 1024, "128 MiB sparse disk allocated too many bytes: {allocated_bytes}");

        let mut disk = File::open(&disk_path).map_err(|e| e.to_string())?;
        let mut start_buf = [0u8; 17];
        disk.seek(SeekFrom::Start(MBR_PARTITION_OFFSET_BYTES + 4096)).map_err(|e| e.to_string())?;
        disk.read_exact(&mut start_buf).map_err(|e| e.to_string())?;
        assert_eq!(&start_buf, b"RASK-START-MARKER");

        let mut end_buf = [0u8; 15];
        disk.seek(SeekFrom::Start(MBR_PARTITION_OFFSET_BYTES + tail_offset)).map_err(|e| e.to_string())?;
        disk.read_exact(&mut end_buf).map_err(|e| e.to_string())?;
        assert_eq!(&end_buf, b"RASK-END-MARKER");
        Ok(())
    }

    // `make_windows_job_disk` builds a 64 MiB MBR FAT32 disk with net.json, dashed machine-id,
    // env, run.ps1, and optional files/, verifiable at offset 1 MiB via `mdir` and `mtype`.
    #[test]
    fn make_windows_job_disk_embeds_fat32_and_verifies_with_mdir() -> Result<(), String> {
        let (Some(mkfs_vfat), Some(mcopy), Some(mdir)) = (find_tool("mkfs.vfat"), find_tool("mcopy"), find_tool("mdir")) else {
            return Ok(());
        };
        let dir = temp_dir("job-raw")?;
        let script = dir.join("job.ps1");
        let files_dir = dir.join("extra-files");
        fs::create_dir_all(files_dir.join("sub")).map_err(|e| e.to_string())?;
        fs::write(&script, "Write-Host 'hello'\n").map_err(|e| e.to_string())?;
        fs::write(files_dir.join("hello.txt"), "hi\n").map_err(|e| e.to_string())?;
        fs::write(files_dir.join("sub/nested.txt"), "nested\n").map_err(|e| e.to_string())?;

        let disk = dir.join("job.raw");
        let inputs = WindowsJobInputs {
            guest_ip: Ipv4Addr::new(172, 16, 0, 6),
            host_ip: Ipv4Addr::new(172, 16, 0, 5),
            machine_id_raw: "0123456789ABCDEF0123456789abcdef\n",
            machine_id_source: Path::new("/smoke/machine-id"),
            env_text: "RASK_IMAGE_FROM=base\nRASK_IMAGE_SAVE=win-unity\n",
            payload: WindowsJobPayload::Script(&script),
            files_dir: Some(&files_dir),
        };
        make_windows_job_disk(&mkfs_vfat, &mcopy, &dir, &disk, &inputs, [0xAA, 0xBB, 0xCC, 0xDD]).map_err(|e| e.to_string())?;

        assert!(!dir.join("stage").exists(), "staging dir must be deleted");
        assert_eq!(fs::metadata(&disk).map_err(|e| e.to_string())?.len(), WINDOWS_JOB_DISK_BYTES);

        let image_spec = format!("{}@@1M", disk.display());
        let listing = Command::new(&mdir).args(["-/", "-i", &image_spec, "::/"]).output().map_err(|e| e.to_string())?;
        assert!(listing.status.success(), "mdir failed: {}", String::from_utf8_lossy(&listing.stderr));
        let stdout = String::from_utf8_lossy(&listing.stdout);
        assert!(stdout.contains("RASK_JOB"), "{stdout}");
        assert!(stdout.contains("net.json"), "{stdout}");
        assert!(stdout.contains("machine-id"), "{stdout}");
        assert!(stdout.contains("env"), "{stdout}");
        assert!(stdout.contains("run") && stdout.contains("ps1"), "{stdout}");
        assert!(stdout.contains("files"), "{stdout}");
        assert!(stdout.contains("hello") && stdout.contains("txt"), "{stdout}");
        assert!(stdout.contains("nested") && stdout.contains("txt"), "{stdout}");

        // Read back net.json, machine-id, env, and nested file via mtype if present.
        if let Some(mtype) = find_tool("mtype") {
            let net_out = Command::new(&mtype).args(["-i", &image_spec, "::/net.json"]).output().map_err(|e| e.to_string())?;
            assert!(net_out.status.success());
            let net_text = String::from_utf8_lossy(&net_out.stdout);
            assert_eq!(net_text.trim(), r#"{"ip":"172.16.0.6","prefix_len":30,"gateway":"172.16.0.5","dns":"1.1.1.1"}"#);

            let mid_out = Command::new(&mtype).args(["-i", &image_spec, "::/machine-id"]).output().map_err(|e| e.to_string())?;
            assert!(mid_out.status.success());
            assert_eq!(String::from_utf8_lossy(&mid_out.stdout).trim(), "01234567-89ab-cdef-0123-456789abcdef");

            let env_out = Command::new(&mtype).args(["-i", &image_spec, "::/env"]).output().map_err(|e| e.to_string())?;
            assert!(env_out.status.success());
            assert_eq!(String::from_utf8_lossy(&env_out.stdout), "RASK_IMAGE_FROM=base\nRASK_IMAGE_SAVE=win-unity\n");

            let nested_out = Command::new(&mtype).args(["-i", &image_spec, "::/files/sub/nested.txt"]).output().map_err(|e| e.to_string())?;
            assert!(nested_out.status.success());
            assert_eq!(String::from_utf8_lossy(&nested_out.stdout), "nested\n");
        }

        // Symlink inside --files must be refused cleanly.
        std::os::unix::fs::symlink(&script, files_dir.join("bad-link")).map_err(|e| e.to_string())?;
        let bad_disk = dir.join("job-bad.raw");
        let err = make_windows_job_disk(&mkfs_vfat, &mcopy, &dir, &bad_disk, &inputs, [0xAA, 0xBB, 0xCC, 0xDD]);
        assert!(matches!(err, Err(QemuError::InvalidFilesEntry { .. })), "expected InvalidFilesEntry, got {err:?}");
        assert!(!bad_disk.exists());
        Ok(())
    }

    // `build_qemu_command` emits the exact hardened 2-disk QEMU flags, forbids default devices,
    // enforces readonly OVMF code, format=raw/cache=none/aio=native, seccomp sandbox, vhost=off,
    // deterministic MAC, and rejects paths containing commas or quotes.
    #[test]
    fn build_qemu_command_emits_exact_hardened_flags() -> Result<(), String> {
        let cfg = QemuLaunchConfig {
            qemu_bin: Path::new("/usr/bin/qemu-system-x86_64"),
            ovmf_code: Path::new(OVMF_CODE_PATH),
            run_dir: Path::new("/var/lib/rask/runs/017f22e2-79b0-7cc3-98c4-dc0c0c07398f"),
            vcpus: 4,
            memory_mib: 12_288,
            tap_raw_fd: 7,
            guest_mac: "06:00:AC:10:00:02",
        };
        let cmd = build_qemu_command(&cfg).map_err(|e| e.to_string())?;
        assert_eq!(cmd.get_program(), OsStr::new("/usr/bin/qemu-system-x86_64"));
        assert_eq!(cmd.get_current_dir(), Some(cfg.run_dir));

        let args: Vec<&str> = cmd.get_args().map(|a| a.to_str().unwrap_or("<non-utf8>")).collect();
        let expected = [
            "-nodefaults",
            "-nographic",
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer,hv_reset,hv_frequencies",
            "-smp",
            "4",
            "-m",
            "12288",
            "-sandbox",
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-drive",
            "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
            "-drive",
            "if=pflash,format=raw,file=/var/lib/rask/runs/017f22e2-79b0-7cc3-98c4-dc0c0c07398f/ovmf-vars.fd",
            "-drive",
            "if=none,id=d0,file=/var/lib/rask/runs/017f22e2-79b0-7cc3-98c4-dc0c0c07398f/state.raw,format=raw,cache=none,aio=native",
            "-device",
            "virtio-blk-pci,drive=d0,serial=RASK_STATE,bootindex=1",
            "-drive",
            "if=none,id=d1,file=/var/lib/rask/runs/017f22e2-79b0-7cc3-98c4-dc0c0c07398f/job.raw,format=raw,cache=none,aio=native",
            "-device",
            "virtio-blk-pci,drive=d1,serial=RASK_JOB",
            "-netdev",
            "tap,id=net0,fd=7,vhost=off",
            "-device",
            "virtio-net-pci,netdev=net0,mac=06:00:AC:10:00:02",
            "-chardev",
            "file,id=ser0,path=/var/lib/rask/runs/017f22e2-79b0-7cc3-98c4-dc0c0c07398f/console.log",
            "-device",
            "isa-serial,chardev=ser0",
        ];
        assert_eq!(args, expected);

        // Comma in run_dir would inject QEMU options and must be refused.
        let bad_cfg = QemuLaunchConfig {
            run_dir: Path::new("/var/lib/rask/runs/bad,inject=1"),
            ..cfg
        };
        assert!(matches!(build_qemu_command(&bad_cfg), Err(QemuError::UnsafePath(_))));
        Ok(())
    }

    // `lookup_group_gid` parses /etc/group entries and refuses missing or gid-0 entries.
    #[test]
    fn lookup_group_gid_parses_kvm_and_rejects_zero_or_missing() -> Result<(), String> {
        let dir = temp_dir("group")?;
        let group_file = dir.join("group");
        fs::write(&group_file, "root:x:0:\nkvm:x:993:alice\n").map_err(|e| e.to_string())?;
        assert_eq!(lookup_group_gid(&group_file, "kvm").map_err(|e| e.to_string())?, 993);
        assert!(lookup_group_gid(&group_file, "missing").is_err());

        fs::write(&group_file, "kvm:x:0:\n").map_err(|e| e.to_string())?;
        assert!(lookup_group_gid(&group_file, "kvm").is_err());
        Ok(())
    }

    // Tightened Landlock ruleset construction succeeds using only explicit run files and ovmf_code.
    #[test]
    fn landlock_ruleset_constructs_cleanly() -> Result<(), String> {
        let dir = temp_dir("landlock")?;
        let fake_qemu = dir.join("qemu-system-x86_64");
        let fake_ovmf = dir.join("OVMF_CODE_4M.fd");
        fs::write(&fake_qemu, "#!/bin/sh\n").map_err(|e| e.to_string())?;
        fs::write(&fake_ovmf, "ovmf").map_err(|e| e.to_string())?;
        let run_dir = dir.join("run");
        fs::create_dir(&run_dir).map_err(|e| e.to_string())?;
        let mut run_files = Vec::new();
        for name in ["state.raw", "job.raw", "ovmf-vars.fd", "console.log"] {
            let p = run_dir.join(name);
            fs::write(&p, "").map_err(|e| e.to_string())?;
            run_files.push(p);
        }
        let refs: Vec<&Path> = run_files.iter().map(PathBuf::as_path).collect();
        let paths = QemuLandlockPaths {
            qemu_bin: &fake_qemu,
            ovmf_code: &fake_ovmf,
            run_files: &refs,
        };

        let fd = build_qemu_landlock_ruleset(&paths).map_err(|e| e.to_string())?;
        drop(fd);
        Ok(())
    }

    // `validate_cgroup_rel` accepts standalone and delegated paths and rejects empty, absolute,
    // traversal, trailing/repeated slash, NUL, and single-component paths.
    #[test]
    fn validate_cgroup_rel_rejects_traversal_and_absolute_paths() {
        assert!(validate_cgroup_rel("rask-jobs/017f22e2-79b0-7cc3-98c4-dc0c0c07398f").is_ok());
        assert!(validate_cgroup_rel("system.slice/rask-host.service/rask-jobs/017f22e2-79b0-7cc3-98c4-dc0c0c07398f").is_ok());
        for bad in [
            "",
            "/rask-jobs/run1",
            "rask-jobs",
            "rask-jobs/../other",
            "../rask-jobs/run1",
            "rask-jobs/./run1",
            "rask-jobs/run1/",
            "rask-jobs//run1",
            "rask-jobs/run\x001",
        ] {
            assert!(validate_cgroup_rel(bad).is_err(), "{bad:?}");
        }
    }

    // `format_windows_machine_id` normalizes 32-hex and 36-char dashed UUIDs to lowercase dashed
    // form and rejects braced UUIDs, `urn:uuid:`, wrong lengths, and non-hex characters.
    #[test]
    fn format_windows_machine_id_accepts_32_hex_or_dashed_and_rejects_other_forms() -> Result<(), String> {
        let src = Path::new("/smoke/machine-id");
        assert_eq!(
            format_windows_machine_id("0123456789ABCDEF0123456789abcdef\n", src).map_err(|e| e.to_string())?,
            "01234567-89ab-cdef-0123-456789abcdef"
        );
        assert_eq!(
            format_windows_machine_id("  01234567-89AB-CDEF-0123-456789ABCDEF  ", src).map_err(|e| e.to_string())?,
            "01234567-89ab-cdef-0123-456789abcdef"
        );
        for bad in [
            "",
            "   ",
            "{01234567-89ab-cdef-0123-456789abcdef}",
            "urn:uuid:01234567-89ab-cdef-0123-456789abcdef",
            "0123456789abcdef0123456789abcde",
            "01234567-89ab-cdef-0123-456789abcdeg",
            "01234567_89ab_cdef_0123_456789abcdef",
        ] {
            assert!(
                matches!(format_windows_machine_id(bad, src), Err(QemuError::InvalidMachineId { .. })),
                "expected InvalidMachineId for {bad:?}"
            );
        }
        Ok(())
    }
}
