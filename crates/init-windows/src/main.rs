//! Windows guest init service (`rask-init-windows.exe`).
//!
//! Runs inside each Windows Server 2025 guest VM as a LocalSystem Windows service (or directly in
//! fallback mode for manual testing):
//! 1. Opens `\\.\COM1` (which QEMU captures to `console.log`).
//! 2. Brings offline VirtIO-blk disks online and binds `RASK_JOB` -> `E:\`.
//! 3. Sets `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` from `E:\machine-id`.
//! 4. Configures the VirtIO Ethernet adapter from `E:\net.json` via `netsh.exe`.
//! 5. Ensures `C:\work` exists, loads optional `E:\env`, and runs either `Runner.Listener.exe`
//!    (`E:\jit_config`) or `powershell.exe` (`E:\run.ps1`) inside a Win32 Job Object
//!    (`KILL_ON_JOB_CLOSE`), streaming output to `COM1`.
//! 6. Scrubs per-job temp files and runner `_diag` logs (best-effort, logging warnings to `COM1`).
//! 7. Emits `\nRASK-EXIT <code>\n` to `COM1` only if setup and execution succeeded.
//! 8. Powers Windows off cleanly via `shutdown.exe /s /t 0 /f` so `C:\` flushes and dismounts cleanly.

#[cfg(windows)]
mod win32;

#[cfg(windows)]
mod guest {
    use std::fs::{File, OpenOptions};
    use std::io::{ErrorKind, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use std::process::{Command, ExitCode};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle, sleep};
    use std::time::Duration;

    use rask_init_windows::config::{self, JobMode, NetConfig};
    use windows_registry::LOCAL_MACHINE;
    use windows_services::{Command as ServiceCommand, Service};

    use crate::win32;

    const COM1_PATH: &str = r"\\.\COM1";
    const JOB_VOLUME_LABEL: &str = "RASK_JOB";
    const JOB_DRIVE: char = 'E';
    const JOB_DIR: &str = r"E:\";
    const RUNNER_WORK_DIR: &str = r"C:\work";
    const MACHINE_ID_PATH: &str = r"E:\machine-id";
    const NET_JSON_PATH: &str = r"E:\net.json";
    const JOB_ENV_PATH: &str = r"E:\env";

    const RUNNER_EXE: &str = r"C:\actions-runner\bin\Runner.Listener.exe";
    const RUNNER_CWD: &str = r"C:\actions-runner";
    const RUNNER_WORK_JUNCTION: &str = r"C:\actions-runner\_work";
    const CMD_EXE: &str = r"C:\Windows\System32\cmd.exe";
    const POWERSHELL_EXE: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    const NETSH_EXE: &str = r"C:\Windows\System32\netsh.exe";
    const SHUTDOWN_EXE: &str = r"C:\Windows\System32\shutdown.exe";

    const CRYPTO_REG_KEY: &str = r"SOFTWARE\Microsoft\Cryptography";
    const MACHINE_GUID_VALUE: &str = "MachineGuid";

    /// Bounded retry budget for opening `\\.\COM1` at boot (20 * 100 ms = 2 s max).
    const COM1_OPEN_TRIES: u32 = 20;
    const COM1_OPEN_WAIT: Duration = Duration::from_millis(100);

    /// Bounded retry budget for discovering `RASK_JOB` (120 * 250 ms = 30 s max).
    const DISK_POLL_TRIES: u32 = 120;
    const DISK_POLL_WAIT: Duration = Duration::from_millis(250);

    /// Bounded retry budget for waiting on the VirtIO Ethernet adapter (60 * 500 ms = 30 s max).
    const NIC_POLL_TRIES: u32 = 60;
    const NIC_POLL_WAIT: Duration = Duration::from_millis(500);

    /// Entry point for the Windows service. Immediately spawns `run_once` on a worker thread when
    /// SCM delivers `Command::Start` so the service transitions to `State::Running` without hitting
    /// SCM's 30-second startup timeout.
    pub fn main() -> ExitCode {
        let worker: Arc<Mutex<Option<JoinHandle<()>>>> = Arc::new(Mutex::new(None));
        let worker_for_start = Arc::clone(&worker);
        let worker_for_fallback = Arc::clone(&worker);

        let mut service = Service::new();
        service.can_stop();
        // When launched interactively outside SCM, `windows-services` invokes `Command::Start`
        // first and then this fallback closure; join the worker thread so `run_once` executes once.
        service.can_fallback(move |_service| {
            let handle = match worker_for_fallback.lock() {
                Ok(mut guard) => guard.take(),
                Err(_) => None,
            };
            if let Some(join_handle) = handle {
                // Worker handles its own error reporting and power-off; ignore join errors here.
                join_handle.join().unwrap_or(());
            }
        });

        let result = service.run(move |_service, command| match command {
            ServiceCommand::Start => {
                if let Ok(mut guard) = worker_for_start.lock()
                    && guard.is_none()
                {
                    let spawned = thread::Builder::new().name("rask-init-worker".to_owned()).spawn(run_once);
                    match spawned {
                        Ok(handle) => *guard = Some(handle),
                        Err(error) => {
                            let mut com1 = open_com1();
                            if let Some(file) = com1.as_mut() {
                                log_line(
                                    file,
                                    &format!("RASK-INIT: cannot spawn worker thread: {error}. To fix: check guest memory and Windows service thread limits"),
                                );
                                file.sync_all().unwrap_or(());
                            }
                            power_off(com1.as_mut());
                        }
                    }
                }
            }
            ServiceCommand::Stop | ServiceCommand::Pause | ServiceCommand::Resume | ServiceCommand::Extended(_) => {}
        });

        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        }
    }

    /// Writes one diagnostic line to `COM1` and flushes it. If the serial port itself fails there
    /// is no other channel back to the host, so write errors are ignored on purpose.
    fn log_line(com1: &mut File, message: &str) {
        writeln!(com1, "{message}").unwrap_or(());
        com1.flush().unwrap_or(());
    }

    /// Opens `\\.\COM1` exclusively for serial logging with a short bounded retry at boot.
    fn open_com1() -> Option<File> {
        for attempt in 0..COM1_OPEN_TRIES {
            let opened = OpenOptions::new().read(true).write(true).share_mode(0).open(COM1_PATH);
            if let Ok(file) = opened {
                return Some(file);
            }
            if attempt.saturating_add(1) < COM1_OPEN_TRIES {
                sleep(COM1_OPEN_WAIT);
            }
        }
        None
    }

    /// Brings offline disks online and polls up to 30 s until `RASK_JOB` appears, then binds it to `E:\`.
    fn mount_job_volume() -> Result<(), String> {
        let mut job_vol: Option<String> = None;
        let mut last_online_err: Option<String> = None;

        for attempt in 0..DISK_POLL_TRIES {
            match win32::online_all_offline_disks() {
                Ok(()) => last_online_err = None,
                Err(err) => last_online_err = Some(err),
            }
            if job_vol.is_none() {
                job_vol = win32::find_volume_by_label(JOB_VOLUME_LABEL)?;
            }
            if job_vol.is_some() {
                break;
            }
            if attempt.saturating_add(1) < DISK_POLL_TRIES {
                sleep(DISK_POLL_WAIT);
            }
        }

        let online_detail = match &last_online_err {
            Some(err) => format!(" (last disk online error: {err})"),
            None => String::new(),
        };

        let job_guid = job_vol.ok_or_else(|| {
            format!(
                "RASK-INIT: timed out after 30 s waiting for volume label {JOB_VOLUME_LABEL}{online_detail}. To fix: attach the FAT32 job disk formatted with label {JOB_VOLUME_LABEL}"
            )
        })?;

        win32::bind_volume_to_drive(&job_guid, JOB_DRIVE)?;
        Ok(())
    }

    /// Reads `E:\machine-id`, validates it as a canonical UUID/GUID, and writes it to
    /// `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.
    fn install_machine_guid() -> Result<(), String> {
        let raw =
            std::fs::read_to_string(MACHINE_ID_PATH).map_err(|error| format!("RASK-INIT: cannot read {MACHINE_ID_PATH}: {error}. To fix: write machine-id onto the RASK_JOB disk"))?;
        let guid = config::parse_machine_id(&raw, MACHINE_ID_PATH).map_err(|e| e.to_string())?;

        let key = LOCAL_MACHINE
            .create(CRYPTO_REG_KEY)
            .map_err(|error| format!("RASK-INIT: cannot open HKLM\\{CRYPTO_REG_KEY} for writing: {error}. To fix: run rask-init-windows as LocalSystem"))?;
        key.set_string(MACHINE_GUID_VALUE, &guid)
            .map_err(|error| format!("RASK-INIT: cannot set HKLM\\{CRYPTO_REG_KEY}\\{MACHINE_GUID_VALUE}: {error}. To fix: verify LocalSystem has write permission on the Cryptography key"))?;
        Ok(())
    }

    /// Runs `netsh.exe` directly (never through a shell) and returns its stdout on exit 0.
    fn run_netsh(args: &[&str]) -> Result<String, String> {
        let output = Command::new(NETSH_EXE)
            .args(args)
            .output()
            .map_err(|error| format!("RASK-INIT: cannot run {NETSH_EXE}: {error}. To fix: verify Windows networking tools are present in the base image"))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        if output.status.success() {
            return Ok(stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "RASK-INIT: {NETSH_EXE} {:?} failed ({}): stdout={:?} stderr={:?}. To fix: check E:\\net.json and the VirtIO NetKVM adapter",
            args,
            output.status,
            stdout.trim(),
            stderr.trim()
        ))
    }

    /// Reads `E:\net.json`, waits up to 30 s for a connected non-loopback Ethernet adapter, and
    /// applies the static IPv4 address, subnet mask, gateway, and DNS server via `netsh.exe`.
    fn configure_network() -> Result<(String, NetConfig), String> {
        let raw = std::fs::read_to_string(NET_JSON_PATH).map_err(|error| format!("RASK-INIT: cannot read {NET_JSON_PATH}: {error}. To fix: write net.json onto the RASK_JOB disk"))?;
        let net = NetConfig::parse(&raw, NET_JSON_PATH).map_err(|e| e.to_string())?;

        let show_args = ["interface", "ipv4", "show", "interfaces"];

        let mut adapter_name: Option<String> = None;
        for attempt in 0..NIC_POLL_TRIES {
            let output = run_netsh(&show_args)?;
            if let Some(found) = config::parse_netsh_interface_name(&output) {
                adapter_name = Some(found);
                break;
            }
            if attempt.saturating_add(1) < NIC_POLL_TRIES {
                sleep(NIC_POLL_WAIT);
            }
        }

        let iface = adapter_name.ok_or_else(|| {
            "RASK-INIT: timed out after 30 s waiting for a connected Ethernet adapter in netsh interface ipv4 show interfaces. To fix: install the virtio-win NetKVM driver in the Windows base image and attach a VirtIO NIC"
                .to_owned()
        })?;

        let name_arg = format!("name={iface}");
        let addr_arg = format!("address={}", net.ip);
        let mask_arg = format!("mask={}", net.subnet_mask);
        let gw_arg = format!("gateway={}", net.gateway);
        let set_addr_args = [
            "interface",
            "ipv4",
            "set",
            "address",
            name_arg.as_str(),
            "source=static",
            addr_arg.as_str(),
            mask_arg.as_str(),
            gw_arg.as_str(),
        ];
        let _addr_out = run_netsh(&set_addr_args)?;

        let dns_arg = format!("address={}", net.dns);
        let set_dns_args = ["interface", "ipv4", "set", "dnsservers", name_arg.as_str(), "source=static", dns_arg.as_str(), "validate=no"];
        let _dns_out = run_netsh(&set_dns_args)?;

        Ok((iface, net))
    }

    /// Creates the NTFS directory junction `C:\actions-runner\_work` -> `C:\work` via `cmd.exe /C mklink /J`.
    fn create_runner_work_junction() -> Result<(), String> {
        let output = Command::new(CMD_EXE)
            .args(["/C", "mklink", "/J", RUNNER_WORK_JUNCTION, RUNNER_WORK_DIR])
            .output()
            .map_err(|error| {
                format!(
                    "RASK-INIT: cannot run {CMD_EXE} to create junction {RUNNER_WORK_JUNCTION} -> {RUNNER_WORK_DIR}: {error}. To fix: verify Windows system binaries are intact in the base image"
                )
            })?;
        if output.status.success() {
            return Ok(());
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "RASK-INIT: mklink /J {RUNNER_WORK_JUNCTION} {RUNNER_WORK_DIR} failed ({}): stdout={:?} stderr={:?}. To fix: verify C:\\actions-runner and C:\\work exist and are writable",
            output.status,
            stdout.trim(),
            stderr.trim()
        ))
    }

    /// Ensures `C:\actions-runner\_work` is an NTFS junction pointing to `C:\work`.
    /// Replaces stale junctions/symlinks (for example an older `D:\a` junction), and fails loudly if
    /// `C:\actions-runner\_work` is a plain non-junction directory so no files are silently lost.
    fn ensure_runner_work_junction(com1: &mut File) -> Result<(), String> {
        let junction = Path::new(RUNNER_WORK_JUNCTION);
        let meta = match std::fs::symlink_metadata(junction) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                create_runner_work_junction()?;
                log_line(com1, "RASK-INIT: created C:\\actions-runner\\_work junction -> C:\\work");
                return Ok(());
            }
            Err(error) => {
                return Err(format!(
                    "RASK-INIT: cannot inspect {RUNNER_WORK_JUNCTION}: {error}. To fix: verify C:\\actions-runner exists in the Windows base image"
                ));
            }
        };

        let stale_reason = match std::fs::read_link(junction) {
            Ok(target) if config::junction_target_matches(&target, RUNNER_WORK_DIR) => return Ok(()),
            Ok(target) => Some(format!("stale junction (was {})", target.display())),
            Err(_) if meta.file_type().is_symlink() => Some(String::from("unreadable symlink")),
            Err(_) => None,
        };
        if let Some(reason) = stale_reason {
            // Stale junction or unreadable symlink: remove only the link (never remove_dir_all).
            std::fs::remove_dir(junction)
                .or_else(|dir_err| std::fs::remove_file(junction).map_err(|_| dir_err))
                .map_err(|error| {
                    format!("RASK-INIT: cannot remove {reason} {RUNNER_WORK_JUNCTION}: {error}. To fix: ensure no process holds C:\\actions-runner\\_work open")
                })?;
            create_runner_work_junction()?;
            log_line(com1, &format!("RASK-INIT: replaced {reason} at C:\\actions-runner\\_work -> C:\\work"));
            return Ok(());
        }

        Err(format!(
            "RASK-INIT: {RUNNER_WORK_JUNCTION} exists and is not a junction to {RUNNER_WORK_DIR}. To fix: move any needed files out of {RUNNER_WORK_JUNCTION} and remove it so rask-init-windows can link it to {RUNNER_WORK_DIR}"
        ))
    }

    /// Best-effort cleanup of temp folders and runner `_diag` logs before shutdown.
    fn scrub_guest_temp(com1: &mut File) {
        let temp_env = std::env::var("TEMP").ok();
        let dirs = config::collect_scrub_dirs(temp_env.as_deref());
        for dir in dirs {
            for warning in config::scrub_dir_children(&dir) {
                log_line(com1, &warning);
            }
        }
    }

    /// Executes one full guest lifecycle from `RASK_JOB` discovery through temp scrubbing.
    /// Any `Err` skips `RASK-EXIT` so the host reports a Rask failure and never saves `C:\`.
    fn run_job_sequence(com1: &mut File) -> Result<u8, String> {
        mount_job_volume()?;
        log_line(com1, "RASK-INIT: bound RASK_JOB to E:\\");

        install_machine_guid()?;
        log_line(com1, "RASK-INIT: installed MachineGuid");

        let (iface, net) = configure_network()?;
        log_line(
            com1,
            &format!("RASK-INIT: configured network on {iface} ({}/{}, gw {}, dns {})", net.ip, net.prefix_len, net.gateway, net.dns),
        );

        std::fs::create_dir_all(RUNNER_WORK_DIR).map_err(|error| format!("RASK-INIT: cannot create {RUNNER_WORK_DIR}: {error}. To fix: ensure C:\\ is writable"))?;

        let mut job_env = config::load_optional_env_file(Path::new(JOB_ENV_PATH)).map_err(|e| e.to_string())?;
        let mode = config::detect_job_mode(Path::new(JOB_DIR)).map_err(|e| e.to_string())?;
        let exit_code = match mode {
            JobMode::Runner { jit_config } => {
                ensure_runner_work_junction(com1)?;
                log_line(com1, "RASK-INIT: starting GitHub Actions runner");
                let args = ["run", "--jitconfig", jit_config.as_str()];
                win32::run_in_job_object(Path::new(RUNNER_EXE), &args, Path::new(RUNNER_CWD), &job_env, com1)?
            }
            JobMode::Script { path } => {
                let script_str = path
                    .to_str()
                    .ok_or_else(|| format!("RASK-INIT: script path {} is not valid UTF-8. To fix: use E:\\run.ps1", path.display()))?;
                log_line(com1, &format!("RASK-INIT: starting script {script_str}"));
                let args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script_str];
                job_env.push(("RASK_JOB_DIR".to_owned(), JOB_DIR.to_owned()));
                job_env.push(("RASK_WORK_DIR".to_owned(), RUNNER_WORK_DIR.to_owned()));
                win32::run_in_job_object(Path::new(POWERSHELL_EXE), &args, Path::new(RUNNER_WORK_DIR), &job_env, com1)?
            }
        };

        log_line(com1, "RASK-INIT: scrubbing temp and runner diagnostic directories");
        scrub_guest_temp(com1);

        Ok(exit_code)
    }

    /// Powers the Windows guest VM off cleanly via `shutdown.exe /s /t 0 /f`.
    fn power_off(com1: Option<&mut File>) {
        let status = Command::new(SHUTDOWN_EXE).args(["/s", "/t", "0", "/f"]).status();
        match status {
            Ok(s) if s.success() => {}
            Ok(s) => {
                if let Some(file) = com1 {
                    log_line(
                        file,
                        &format!("RASK-INIT: {SHUTDOWN_EXE} /s /t 0 /f exited with {s}. To fix: run rask-init-windows as LocalSystem with SeShutdownPrivilege"),
                    );
                    file.sync_all().unwrap_or(());
                }
            }
            Err(error) => {
                if let Some(file) = com1 {
                    log_line(
                        file,
                        &format!("RASK-INIT: cannot run {SHUTDOWN_EXE}: {error}. To fix: verify Windows system binaries are intact in the base image"),
                    );
                    file.sync_all().unwrap_or(());
                }
            }
        }
    }

    /// Top-level single-run worker executed once per ephemeral Windows VM boot.
    fn run_once() {
        let Some(mut com1) = open_com1() else {
            power_off(None);
            return;
        };

        log_line(&mut com1, "RASK-INIT: starting");

        match run_job_sequence(&mut com1) {
            Ok(exit_code) => {
                let exit_line = config::format_exit_line(exit_code);
                com1.write_all(exit_line.as_bytes()).unwrap_or(());
                com1.flush().unwrap_or(());
                com1.sync_all().unwrap_or(());
            }
            Err(message) => {
                // Do NOT emit RASK-EXIT: the host treats its absence as a Rask failure.
                log_line(&mut com1, &message);
                com1.sync_all().unwrap_or(());
            }
        }

        power_off(Some(&mut com1));
    }
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    guest::main()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("rask-init-windows targets Windows guest VMs only. Build with: cargo build --target x86_64-pc-windows-gnu -p rask-init-windows");
    std::process::ExitCode::FAILURE
}
