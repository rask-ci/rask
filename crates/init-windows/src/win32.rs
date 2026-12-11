//! Audited Win32 system boundary for `rask-init-windows`.
//!
//! This is the ONLY file in `crates/init-windows` that permits `unsafe` code. Every raw Win32 handle
//! is immediately wrapped in an RAII guard (`OwnedHandle` or `VolumeFindHandle`) so early returns
//! never leak kernel handles.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::io::{ErrorKind, Read, Write, pipe};
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::{ChildExt, CommandExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::ptr::{null, null_mut};
use std::thread;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DeleteVolumeMountPointW, FILE_SHARE_READ, FILE_SHARE_WRITE, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetVolumeInformationW,
    GetVolumeNameForVolumeMountPointW, GetVolumePathNamesForVolumeNameW, OPEN_EXISTING, SetVolumeMountPointW,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    DISK_ATTRIBUTE_OFFLINE, DISK_ATTRIBUTE_READ_ONLY, GET_DISK_ATTRIBUTES, IOCTL_DISK_GET_DISK_ATTRIBUTES, IOCTL_DISK_SET_DISK_ATTRIBUTES,
    IOCTL_DISK_UPDATE_PROPERTIES, IOCTL_STORAGE_GET_DEVICE_NUMBER, SET_DISK_ATTRIBUTES, STORAGE_DEVICE_NUMBER,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED, ResumeThread};

use rask_init_windows::config;

/// Upper bound on physical disks scanned when bringing offline VirtIO-blk disks online.
const MAX_PHYSICAL_DRIVES: u32 = 16;

/// Upper bound on volumes inspected during `FindFirstVolumeW` / `FindNextVolumeW`.
const MAX_VOLUMES: u32 = 256;

/// Upper bound on UTF-16 code units allocated for `GetVolumePathNamesForVolumeNameW`.
const MAX_MOUNT_LIST_CHARS: usize = 65_536;

/// Chunk size for piping child stdout/stderr to `COM1`.
const PIPE_BUFFER_BYTES: usize = 4096;

/// RAII wrapper for a Win32 kernel `HANDLE` closed via `CloseHandle`.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        Some(Self(handle))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: `OwnedHandle` exclusively owns a valid non-null kernel handle.
        let _closed = unsafe { CloseHandle(self.0) };
    }
}

/// RAII wrapper for a volume search handle closed via `FindVolumeClose`.
struct VolumeFindHandle(HANDLE);

impl VolumeFindHandle {
    fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        Some(Self(handle))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for VolumeFindHandle {
    fn drop(&mut self) {
        // SAFETY: `VolumeFindHandle` exclusively owns a valid search handle from `FindFirstVolumeW`.
        let _closed = unsafe { FindVolumeClose(self.0) };
    }
}

/// Encodes a Rust string as a NUL-terminated UTF-16 vector for Win32 `*W` APIs.
/// Omits the string contents from error messages so secrets (such as `jit_config`) never leak.
fn to_wide_null(text: &str) -> Result<Vec<u16>, String> {
    if text.contains('\0') {
        return Err("RASK-INIT: Win32 string parameter contains an embedded NUL byte. To fix: remove NUL characters from paths and arguments".to_owned());
    }
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Decodes a NUL-terminated UTF-16 slice into a Rust `String`.
fn from_wide_null(buf: &[u16]) -> String {
    let prefix = buf.split(|&u| u == 0).next().unwrap_or(buf);
    String::from_utf16_lossy(prefix)
}

/// Returns the thread-local Win32 error code.
fn last_win32_error() -> u32 {
    // SAFETY: `GetLastError` has no preconditions and reads thread-local state.
    unsafe { GetLastError() }
}

/// Opens a Win32 device or volume path with the requested access mask and shared read/write mode.
fn open_device(device_path: &str, desired_access: u32) -> Result<OwnedHandle, (u32, String)> {
    let wide = to_wide_null(device_path).map_err(|msg| (0, msg))?;
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path; null security/template pointers are allowed.
    let raw = unsafe { CreateFileW(wide.as_ptr(), desired_access, FILE_SHARE_READ | FILE_SHARE_WRITE, null(), OPEN_EXISTING, 0, null_mut()) };
    match OwnedHandle::from_raw(raw) {
        Some(handle) => Ok(handle),
        None => {
            let err = last_win32_error();
            Err((
                err,
                format!("RASK-INIT: cannot open Win32 device {device_path} (Win32 error {err}). To fix: run rask-init-windows as LocalSystem with the VirtIO block disk attached"),
            ))
        }
    }
}

/// Opens a Win32 device or volume path with read/write access and shared read/write mode.
fn open_device_rw(device_path: &str) -> Result<OwnedHandle, (u32, String)> {
    open_device(device_path, GENERIC_READ | GENERIC_WRITE)
}

/// Issues a payload-less Win32 `DeviceIoControl` request, returning `Err(GetLastError())`
/// immediately on failure.
fn ioctl_none(handle: &OwnedHandle, code: u32) -> Result<(), u32> {
    let mut returned: u32 = 0;
    // SAFETY: `handle` is a valid open kernel handle and `code` takes no input/output buffers.
    let ok = unsafe { DeviceIoControl(handle.raw(), code, null(), 0, null_mut(), 0, &raw mut returned, null_mut()) };
    if ok == 0 {
        return Err(last_win32_error());
    }
    Ok(())
}

/// Applies `IOCTL_DISK_SET_DISK_ATTRIBUTES` with `Persist: false` hardcoded so GPT/MBR disk
/// metadata is never marked persistently offline or modified across VM boots.
fn set_disk_attributes_nonpersistent(handle: &OwnedHandle, attributes: u64, mask: u64) -> Result<(), u32> {
    let Ok(set_size) = u32::try_from(size_of::<SET_DISK_ATTRIBUTES>()) else {
        return Err(0);
    };
    let set_attrs = SET_DISK_ATTRIBUTES {
        Version: set_size,
        // CRITICAL: MUST always be `false` so GPT/MBR metadata is never mutated persistently.
        Persist: false,
        Reserved1: [0; 3],
        Attributes: attributes,
        AttributesMask: mask,
        Reserved2: [0; 4],
    };
    let mut returned: u32 = 0;
    // SAFETY: `handle` is a valid physical disk handle and `set_attrs` matches `set_size`.
    let ok = unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_DISK_SET_DISK_ATTRIBUTES,
            (&raw const set_attrs).cast::<c_void>(),
            set_size,
            null_mut(),
            0,
            &raw mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_win32_error());
    }
    Ok(())
}

/// Queries the underlying `PhysicalDriveN` device number for an open volume handle.
fn query_disk_number(handle: &OwnedHandle, device_path: &str) -> Result<u32, String> {
    let mut dev_num = STORAGE_DEVICE_NUMBER {
        DeviceType: 0,
        DeviceNumber: 0,
        PartitionNumber: 0,
    };
    let dev_num_size = u32::try_from(size_of::<STORAGE_DEVICE_NUMBER>()).map_err(|_| "RASK-INIT: STORAGE_DEVICE_NUMBER size overflow".to_owned())?;
    let mut dev_returned: u32 = 0;
    // SAFETY: `handle` is a valid volume handle and `dev_num` matches `dev_num_size`.
    let got_dev = unsafe {
        DeviceIoControl(
            handle.raw(),
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            null(),
            0,
            (&raw mut dev_num).cast::<c_void>(),
            dev_num_size,
            &raw mut dev_returned,
            null_mut(),
        )
    };
    if got_dev == 0 {
        let err = last_win32_error();
        return Err(format!(
            "RASK-INIT: IOCTL_STORAGE_GET_DEVICE_NUMBER failed on {device_path} (Win32 error {err}). To fix: attach disks as standard VirtIO block devices"
        ));
    }
    Ok(dev_num.DeviceNumber)
}

/// Resolves the physical disk number backing the Windows system volume `C:` so no disk operation
/// can accidentally modify or offline the OS drive (even when VirtIO enumeration reorders drives).
fn system_disk_number() -> Result<u32, String> {
    let c_handle = open_device(r"\\.\C:", 0).map_err(|(_, msg)| msg)?;
    query_disk_number(&c_handle, r"\\.\C:")
}

/// Scans `\\.\PhysicalDrive0..16` (skipping the system disk backing `C:`) and brings any offline
/// or read-only disks online without persisting attributes to disk metadata (`Persist = false`).
pub fn online_all_offline_disks() -> Result<(), String> {
    let sys_disk = system_disk_number()?;
    let get_size = u32::try_from(size_of::<GET_DISK_ATTRIBUTES>()).map_err(|_| "RASK-INIT: GET_DISK_ATTRIBUTES size overflow".to_owned())?;

    for drive_index in 0..MAX_PHYSICAL_DRIVES {
        if drive_index == sys_disk {
            continue;
        }
        let device_path = format!(r"\\.\PhysicalDrive{drive_index}");
        let handle = match open_device_rw(&device_path) {
            Ok(h) => h,
            Err((code, _)) if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND => {
                continue;
            }
            Err((_, msg)) => return Err(msg),
        };

        let mut current = GET_DISK_ATTRIBUTES {
            Version: get_size,
            Reserved1: 0,
            Attributes: 0,
        };
        let mut returned: u32 = 0;
        // SAFETY: `current` is a valid mutable `GET_DISK_ATTRIBUTES` matching `get_size`.
        let queried = unsafe {
            DeviceIoControl(
                handle.raw(),
                IOCTL_DISK_GET_DISK_ATTRIBUTES,
                null(),
                0,
                (&raw mut current).cast::<c_void>(),
                get_size,
                &raw mut returned,
                null_mut(),
            )
        };
        if queried == 0 {
            continue;
        }

        let mask = DISK_ATTRIBUTE_OFFLINE | DISK_ATTRIBUTE_READ_ONLY;
        if (current.Attributes & mask) == 0 {
            continue;
        }

        if let Err(err) = set_disk_attributes_nonpersistent(&handle, 0, mask) {
            return Err(format!(
                "RASK-INIT: cannot bring {device_path} online via IOCTL_DISK_SET_DISK_ATTRIBUTES (Win32 error {err}). To fix: attach a writable raw VirtIO block disk"
            ));
        }

        // Ask the Volume Manager to rescan partitions on the newly online disk.
        if let Err(err) = ioctl_none(&handle, IOCTL_DISK_UPDATE_PROPERTIES) {
            return Err(format!(
                "RASK-INIT: IOCTL_DISK_UPDATE_PROPERTIES failed on {device_path} (Win32 error {err}). To fix: verify the VirtIO block disk partition table is valid"
            ));
        }
    }

    Ok(())
}

/// Enumerates mounted/discovered Windows volumes and returns the `\\?\Volume{...}\` GUID path
/// whose volume label matches `expected_label` (case-insensitive), or `Ok(None)` if not yet visible.
pub fn find_volume_by_label(expected_label: &str) -> Result<Option<String>, String> {
    let mut vol_buf = [0u16; 260];
    let vol_buf_len = u32::try_from(vol_buf.len()).map_err(|_| "RASK-INIT: volume buffer length overflow".to_owned())?;

    // SAFETY: `vol_buf` is a writable UTF-16 buffer of `vol_buf_len` code units.
    let raw_find = unsafe { FindFirstVolumeW(vol_buf.as_mut_ptr(), vol_buf_len) };
    let Some(find_handle) = VolumeFindHandle::from_raw(raw_find) else {
        let err = last_win32_error();
        if err == ERROR_NO_MORE_FILES {
            return Ok(None);
        }
        return Err(format!(
            "RASK-INIT: FindFirstVolumeW failed while searching for volume label {expected_label} (Win32 error {err}). To fix: verify the Windows Volume Manager service is running"
        ));
    };

    for _ in 0..MAX_VOLUMES {
        let mut label_buf = [0u16; 260];
        let label_buf_len = u32::try_from(label_buf.len()).map_err(|_| "RASK-INIT: label buffer length overflow".to_owned())?;
        // SAFETY: `vol_buf` is NUL-terminated by `FindFirstVolumeW`/`FindNextVolumeW`, and
        // `label_buf` is writable for `label_buf_len` UTF-16 code units.
        let info_ok = unsafe { GetVolumeInformationW(vol_buf.as_ptr(), label_buf.as_mut_ptr(), label_buf_len, null_mut(), null_mut(), null_mut(), null_mut(), 0) };
        if info_ok != 0 {
            let label = from_wide_null(&label_buf);
            if label.eq_ignore_ascii_case(expected_label) {
                return Ok(Some(from_wide_null(&vol_buf)));
            }
        }

        // SAFETY: `find_handle` is a valid handle from `FindFirstVolumeW` and `vol_buf` is writable.
        let next_ok = unsafe { FindNextVolumeW(find_handle.raw(), vol_buf.as_mut_ptr(), vol_buf_len) };
        if next_ok == 0 {
            let err = last_win32_error();
            if err == ERROR_NO_MORE_FILES {
                return Ok(None);
            }
            return Err(format!(
                "RASK-INIT: FindNextVolumeW failed while searching for volume label {expected_label} (Win32 error {err}). To fix: check attached VirtIO disks"
            ));
        }
    }

    Ok(None)
}

/// Returns all current mount points (for example `["D:\\"]`) of `volume_guid_path`.
fn volume_mount_points(volume_guid_path: &str) -> Result<Vec<String>, String> {
    let vol_wide = to_wide_null(volume_guid_path)?;
    let mut capacity: usize = 512;

    for _ in 0..4 {
        let mut buf = vec![0u16; capacity];
        let buf_len = u32::try_from(buf.len()).map_err(|_| "RASK-INIT: mount point buffer length overflow".to_owned())?;
        let mut needed: u32 = 0;

        // SAFETY: `vol_wide` is NUL-terminated and `buf` is writable for `buf_len` UTF-16 units.
        let ok = unsafe { GetVolumePathNamesForVolumeNameW(vol_wide.as_ptr(), buf.as_mut_ptr(), buf_len, &raw mut needed) };
        if ok != 0 {
            return Ok(config::decode_utf16_multi_string(&buf));
        }

        let err = last_win32_error();
        if err == ERROR_MORE_DATA {
            let requested = usize::try_from(needed).map_err(|_| "RASK-INIT: returned mount point length overflow".to_owned())?;
            if requested == 0 || requested > MAX_MOUNT_LIST_CHARS {
                return Err(format!(
                    "RASK-INIT: mount point list for {volume_guid_path} exceeded safe size limit ({requested} UTF-16 units). To fix: attach clean disks with a single drive letter"
                ));
            }
            capacity = requested;
            continue;
        }

        return Err(format!(
            "RASK-INIT: GetVolumePathNamesForVolumeNameW failed for {volume_guid_path} (Win32 error {err}). To fix: ensure the volume is online"
        ));
    }

    Err(format!(
        "RASK-INIT: GetVolumePathNamesForVolumeNameW did not stabilize for {volume_guid_path}. To fix: check guest disk mount points"
    ))
}

/// Ensures `volume_guid_path` is mounted exclusively at `<drive_letter>:\`.
///
/// Refuses to modify or detach `C:\`. If another volume currently occupies `<drive_letter>:\`,
/// vacates it first so Windows PnP auto-assignment cannot displace `E:\`.
pub fn bind_volume_to_drive(volume_guid_path: &str, drive_letter: char) -> Result<(), String> {
    if !drive_letter.is_ascii_alphabetic() {
        return Err(format!("RASK-INIT: invalid drive letter {drive_letter:?}. To fix: use an ASCII drive letter such as E"));
    }
    let upper = drive_letter.to_ascii_uppercase();
    if upper == 'C' {
        return Err("RASK-INIT: refusing to rebind system drive C:\\. To fix: bind RASK_JOB to E:\\".to_owned());
    }

    let target_mount = format!("{upper}:\\");
    let current_mounts = volume_mount_points(volume_guid_path)?;

    // Never detach C:\ even if the system volume were accidentally labeled RASK_JOB.
    for mount in &current_mounts {
        if mount.eq_ignore_ascii_case(r"C:\") {
            return Err(format!(
                "RASK-INIT: refusing to detach system drive C:\\ from {volume_guid_path}. To fix: ensure the RASK_JOB label is only on the attached job disk"
            ));
        }
    }

    if current_mounts.len() == 1
        && let Some(existing) = current_mounts.first()
        && existing.eq_ignore_ascii_case(&target_mount)
    {
        return Ok(());
    }

    // Remove any previous drive letters assigned to this volume.
    for old_mount in &current_mounts {
        let old_wide = to_wide_null(old_mount)?;
        // SAFETY: `old_wide` is a valid NUL-terminated UTF-16 mount point string.
        let deleted = unsafe { DeleteVolumeMountPointW(old_wide.as_ptr()) };
        if deleted == 0 {
            let err = last_win32_error();
            return Err(format!(
                "RASK-INIT: cannot remove old mount point {old_mount} for {volume_guid_path} (Win32 error {err}). To fix: ensure no process holds files open on {old_mount}"
            ));
        }
    }

    // If another volume currently holds the target drive letter, vacate it before binding.
    let target_wide = to_wide_null(&target_mount)?;
    let mut occupant_buf = [0u16; 260];
    let occupant_len = u32::try_from(occupant_buf.len()).map_err(|_| "RASK-INIT: occupant buffer length overflow".to_owned())?;
    // SAFETY: `target_wide` is NUL-terminated and `occupant_buf` is writable for `occupant_len`.
    let has_occupant = unsafe { GetVolumeNameForVolumeMountPointW(target_wide.as_ptr(), occupant_buf.as_mut_ptr(), occupant_len) };
    if has_occupant != 0 {
        let occupant = from_wide_null(&occupant_buf);
        if !occupant.eq_ignore_ascii_case(volume_guid_path) {
            // SAFETY: `target_wide` is a valid NUL-terminated UTF-16 mount point string.
            let vacated = unsafe { DeleteVolumeMountPointW(target_wide.as_ptr()) };
            if vacated == 0 {
                let err = last_win32_error();
                return Err(format!(
                    "RASK-INIT: cannot vacate existing mount {target_mount} (held by {occupant}, Win32 error {err}). To fix: ensure {target_mount} is not in use before rask-init-windows starts"
                ));
            }
        }
    }

    let vol_wide = to_wide_null(volume_guid_path)?;
    // SAFETY: both `target_wide` and `vol_wide` are valid NUL-terminated UTF-16 strings.
    let bound = unsafe { SetVolumeMountPointW(target_wide.as_ptr(), vol_wide.as_ptr()) };
    if bound == 0 {
        let err = last_win32_error();
        return Err(format!(
            "RASK-INIT: cannot mount {volume_guid_path} at {target_mount} (Win32 error {err}). To fix: check that the volume is formatted NTFS/FAT32 and {target_mount} is free"
        ));
    }

    Ok(())
}

/// Best-effort cleanup used only when an error aborts `run_in_job_object` before the reader
/// thread starts: terminates the Job Object (falling back to `child.kill()`) and reaps `child`.
fn terminate_job_and_reap(job: &OwnedHandle, child: &mut Child) {
    // SAFETY: `job` is a valid Job Object containing `child`.
    let killed_job = unsafe { TerminateJobObject(job.raw(), 1) } != 0;
    if killed_job || child.kill().is_ok() {
        let _waited = child.wait();
    }
}

/// Spawns `exe` with `args` inside a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`),
/// streams combined stdout/stderr to `com1_log`, waits for the primary child to exit, then
/// terminates the Job Object so no stray build daemons remain holding files open before shutdown.
pub fn run_in_job_object(exe: &Path, args: &[&str], work_dir: &Path, env_overrides: &[(String, String)], com1_log: &mut File) -> Result<u8, String> {
    // 1. Create a private non-inheritable Job Object that kills all descendants on close.
    // SAFETY: null attributes and name create a private anonymous non-inheritable job object.
    let raw_job = unsafe { CreateJobObjectW(null(), null()) };
    let job = OwnedHandle::from_raw(raw_job).ok_or_else(|| {
        let err = last_win32_error();
        format!("RASK-INIT: CreateJobObjectW failed (Win32 error {err}). To fix: run rask-init-windows as a Windows service with LocalSystem privileges")
    })?;

    // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C POD struct; zero-init is valid.
    let mut job_info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    job_info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let job_info_size = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).map_err(|_| "RASK-INIT: JOBOBJECT_EXTENDED_LIMIT_INFORMATION size overflow".to_owned())?;
    // SAFETY: `job` is a valid job object handle and `job_info` matches `job_info_size`.
    let configured = unsafe { SetInformationJobObject(job.raw(), JobObjectExtendedLimitInformation, (&raw const job_info).cast::<c_void>(), job_info_size) };
    if configured == 0 {
        let err = last_win32_error();
        return Err(format!(
            "RASK-INIT: SetInformationJobObject(KILL_ON_JOB_CLOSE) failed (Win32 error {err}). To fix: check Windows service privileges"
        ));
    }

    // 2. Create one anonymous pipe for combined child stdout and stderr.
    let (mut reader, writer) = pipe().map_err(|error| format!("RASK-INIT: cannot create pipe for job output: {error}. To fix: check guest memory and handle limits"))?;
    let stdout_writer = writer
        .try_clone()
        .map_err(|error| format!("RASK-INIT: cannot duplicate pipe write handle for job stdout: {error}. To fix: check guest handle limits"))?;

    // 3. Spawn the child suspended so it is assigned to the Job Object before executing an instruction.
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .current_dir(work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_writer))
        .stderr(Stdio::from(writer))
        .creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
    for (key, value) in env_overrides {
        cmd.env(key, value);
    }

    let mut child = cmd.spawn().map_err(|error| {
        format!(
            "RASK-INIT: cannot start {} in {}: {error}. To fix: verify the executable exists in the Windows base image",
            exe.display(),
            work_dir.display()
        )
    })?;
    // CRITICAL: drop `cmd` immediately so its stored stdout/stderr `Stdio` write handles close in
    // the parent; otherwise the pipe never hits EOF and `reader_thread.join()` deadlocks.
    drop(cmd);

    // 4. Assign to the Job Object BEFORE resuming the primary thread.
    // SAFETY: `job` and `child` are valid open Win32 handles.
    let assigned = unsafe { AssignProcessToJobObject(job.raw(), child.as_raw_handle()) };
    if assigned == 0 {
        let err = last_win32_error();
        // Terminate and reap the suspended child so it is not left orphaned.
        if child.kill().is_ok() {
            let _waited = child.wait();
        }
        return Err(format!(
            "RASK-INIT: AssignProcessToJobObject failed for {} (Win32 error {err}). To fix: ensure rask-init-windows runs in a Windows environment permitting nested or new Job Objects",
            exe.display()
        ));
    }

    // SAFETY: `child` was spawned suspended; its main thread handle is valid while `child` is alive.
    let resume_rc = unsafe { ResumeThread(child.main_thread_handle().as_raw_handle()) };
    if resume_rc == u32::MAX {
        let err = last_win32_error();
        terminate_job_and_reap(&job, &mut child);
        return Err(format!(
            "RASK-INIT: ResumeThread failed for {} (Win32 error {err}). To fix: check Windows service privileges",
            exe.display()
        ));
    }

    // 5. Stream child stdout/stderr to COM1 on a dedicated reader thread so the pipe never fills
    // and deadlocks the child, and keep draining to EOF even if COM1 writes fail.
    let mut com1_writer = com1_log.try_clone().map_err(|error| {
        terminate_job_and_reap(&job, &mut child);
        format!("RASK-INIT: cannot duplicate COM1 handle for job output streaming: {error}. To fix: ensure \\\\.\\COM1 is open with read/write access")
    })?;
    let reader_thread = thread::Builder::new()
        .name("com1-pipe-reader".to_owned())
        .spawn(move || {
            let mut buf = [0u8; PIPE_BUFFER_BYTES];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(count) => {
                        if let Some(chunk) = buf.get(..count) {
                            // Best effort: keep draining the pipe even if COM1 errors so the child
                            // never blocks on a full pipe buffer.
                            com1_writer.write_all(chunk).unwrap_or(());
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .map_err(|error| {
            terminate_job_and_reap(&job, &mut child);
            format!("RASK-INIT: cannot spawn COM1 output reader thread: {error}. To fix: check guest memory and thread limits")
        })?;

    // 6. Wait for the primary job process to exit, then terminate all descendants in the Job
    // Object so every inherited pipe and file handle closes.
    let status = match child.wait() {
        Ok(status) => status,
        Err(error) => {
            // SAFETY: ensure all job processes are terminated before joining the reader thread.
            let _killed = unsafe { TerminateJobObject(job.raw(), 1) };
            drop(job);
            drop(child);
            let _joined = reader_thread.join();
            return Err(format!("RASK-INIT: waiting for {} failed: {error}. To fix: check guest process health", exe.display()));
        }
    };

    // Kill any leftover child processes and close the Job Object handle. Once every process in the
    // job exits, the reader thread sees pipe EOF and finishes cleanly.
    // SAFETY: `job` is a valid job object handle.
    let terminated = unsafe { TerminateJobObject(job.raw(), 1) };
    let terminate_err = if terminated == 0 { Some(last_win32_error()) } else { None };
    drop(job);
    drop(child);

    let join_result = reader_thread.join();
    if let Some(err) = terminate_err {
        return Err(format!(
            "RASK-INIT: TerminateJobObject failed after {} exited (Win32 error {err}). To fix: run rask-init-windows as LocalSystem with permission to terminate child job objects",
            exe.display()
        ));
    }
    if join_result.is_err() {
        return Err("RASK-INIT: output streaming thread panicked while reading child stdout/stderr. To fix: inspect COM1 and guest memory".to_owned());
    }
    com1_log.flush().unwrap_or(());

    Ok(config::exit_code_to_u8(status.code().unwrap_or(1)))
}
