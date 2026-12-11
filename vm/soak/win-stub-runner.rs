//! Standalone Windows stub GitHub Actions runner (`Runner.Listener.exe`) for Rask soak/chaos tests.
//! Compiled with `rustc --target x86_64-pc-windows-gnu -C linker=x86_64-w64-mingw32-gcc -O`
//! (zero external crates, pure `std`). Implements the exact same `/_mock/runner/*` protocol as the
//! Linux soak stub, operating on `C:\work`.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

fn decode_base64(input: &str) -> Result<String, String> {
    let mut bytes = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 byte {b}")),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    String::from_utf8(bytes).map_err(|e| format!("decoded jitconfig not UTF-8: {e}"))
}

fn http_req(host: &str, port: u16, method: &str, path: &str) -> Result<String, String> {
    let addr = format!("{host}:{port}");
    let mut stream = TcpStream::connect(&addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let req = format!("{method} {path} HTTP/1.0\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| format!("write {path}: {e}"))?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).map_err(|e| format!("read {path}: {e}"))?;
    if let Some((_, body)) = resp.split_once("\r\n\r\n") {
        Ok(body.replace('\r', ""))
    } else if let Some((_, body)) = resp.split_once("\n\n") {
        Ok(body.replace('\r', ""))
    } else {
        Ok(String::new())
    }
}

fn run() -> Result<u8, String> {
    let args: Vec<String> = env::args().collect();
    let mut jit = String::new();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--jitconfig" && i + 1 < args.len() {
            jit = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    if jit.is_empty() {
        return Err(String::from("missing --jitconfig"));
    }

    let decoded = decode_base64(&jit)?;
    let mut mock_host = String::new();
    let mut mock_port: u16 = 0;
    let mut runner_id = String::new();
    for line in decoded.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "MOCK_HOST" => mock_host = v.to_owned(),
                "MOCK_PORT" => mock_port = v.parse().unwrap_or(0),
                "RUNNER_ID" => runner_id = v.to_owned(),
                _ => {}
            }
        }
    }
    if mock_host.is_empty() || mock_port == 0 || runner_id.is_empty() {
        return Err(String::from("malformed decoded jitconfig"));
    }

    let mut body = String::new();
    for _ in 0..8 {
        match http_req(&mock_host, mock_port, "POST", &format!("/_mock/runner/pickup?runner_id={runner_id}")) {
            Ok(resp) if !resp.is_empty() => {
                body = resp;
                break;
            }
            _ => thread::sleep(Duration::from_secs(1)),
        }
    }

    let mut status = String::new();
    let mut job_id = String::new();
    let mut action = String::from("success");
    let mut duration_s: u64 = 2;
    let mut write_mib: u64 = 0;
    let mut expect_marker = String::new();
    let mut write_marker = String::new();
    let mut wait_if_gone_s: u64 = 0;

    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "STATUS" => status = v.to_owned(),
                "JOB_ID" => job_id = v.to_owned(),
                "ACTION" => action = v.to_owned(),
                "DURATION_S" => duration_s = v.parse().unwrap_or(2),
                "WRITE_MIB" => write_mib = v.parse().unwrap_or(0),
                "EXPECT_MARKER" => expect_marker = v.to_owned(),
                "WRITE_MARKER" => write_marker = v.to_owned(),
                "WAIT_IF_GONE_S" => wait_if_gone_s = v.parse().unwrap_or(0),
                _ => {}
            }
        }
    }

    println!("SOAK-WIN-RUNNER: runner={runner_id} status={status} job={job_id} action={action} duration={duration_s}s write_mib={write_mib}");

    if status != "ok" {
        if wait_if_gone_s > 0 {
            println!("SOAK-WIN-RUNNER: job gone before pickup; idling {wait_if_gone_s}s to exercise host abort");
            thread::sleep(Duration::from_secs(wait_if_gone_s));
        }
        return Ok(0);
    }

    let work_dir = Path::new(r"C:\work");
    fs::create_dir_all(work_dir).map_err(|e| format!("create C:\\work: {e}"))?;

    if !expect_marker.is_empty() {
        let marker_path = work_dir.join(&expect_marker);
        if !marker_path.exists() {
            eprintln!("SOAK-WIN-RUNNER: ERROR missing expected cache marker {}", marker_path.display());
            let _ = http_req(
                &mock_host,
                mock_port,
                "POST",
                &format!("/_mock/runner/complete?runner_id={runner_id}&job_id={job_id}&conclusion=failure&cache_ok=0"),
            );
            return Ok(1);
        }
        println!("SOAK-WIN-RUNNER: verified cache marker {expect_marker}");
    }

    if write_mib > 0 {
        let payload_path = work_dir.join(format!("soak-payload-{job_id}.bin"));
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&payload_path)
            .map_err(|e| format!("create payload {}: {e}", payload_path.display()))?;
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..write_mib {
            f.write_all(&chunk).map_err(|e| format!("write payload: {e}"))?;
        }
        let footer = format!("job={job_id} runner={runner_id}\n");
        f.write_all(footer.as_bytes()).map_err(|e| format!("write payload footer: {e}"))?;
    }

    if !write_marker.is_empty() {
        fs::write(work_dir.join(&write_marker), format!("{job_id}\n")).map_err(|e| format!("write marker: {e}"))?;
    }

    if action == "hang" {
        println!("SOAK-WIN-RUNNER: hanging intentionally until host timeout kills VM");
        thread::sleep(Duration::from_secs(3600));
    }

    for _ in 0..duration_s {
        thread::sleep(Duration::from_secs(1));
        if let Ok(resp) = http_req(&mock_host, mock_port, "GET", &format!("/_mock/runner/job/{job_id}/cancelled"))
            && resp.lines().any(|l| l == "CANCELLED=1")
            && action != "cancel_stuck"
            && action != "cancel_at_save"
        {
            println!("SOAK-WIN-RUNNER: job {job_id} cancelled mid-run; exiting cleanly");
            let _ = http_req(
                &mock_host,
                mock_port,
                "POST",
                &format!("/_mock/runner/complete?runner_id={runner_id}&job_id={job_id}&conclusion=cancelled&cache_ok=1"),
            );
            return Ok(1);
        }
    }

    if action == "cancel_stuck" {
        println!("SOAK-WIN-RUNNER: ignoring mid-run cancel and hanging until host kills VM");
        thread::sleep(Duration::from_secs(3600));
    }

    if action == "cancel_at_save" {
        println!("SOAK-WIN-RUNNER: job {job_id} cancelled right at save boundary; exiting 0 so host checks GitHub conclusion");
        let _ = http_req(
            &mock_host,
            mock_port,
            "POST",
            &format!("/_mock/runner/complete?runner_id={runner_id}&job_id={job_id}&conclusion=cancelled&cache_ok=1"),
        );
        return Ok(0);
    }

    if action == "fail" {
        println!("SOAK-WIN-RUNNER: job {job_id} failing intentionally");
        let _ = http_req(
            &mock_host,
            mock_port,
            "POST",
            &format!("/_mock/runner/complete?runner_id={runner_id}&job_id={job_id}&conclusion=failure&cache_ok=1"),
        );
        return Ok(1);
    }

    let _ = http_req(
        &mock_host,
        mock_port,
        "POST",
        &format!("/_mock/runner/complete?runner_id={runner_id}&job_id={job_id}&conclusion=success&cache_ok=1"),
    );
    println!("SOAK-WIN-RUNNER: job {job_id} succeeded");
    Ok(0)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("SOAK-WIN-RUNNER: ERROR {err}");
            ExitCode::from(2)
        }
    }
}
