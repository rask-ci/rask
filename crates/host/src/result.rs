//! The result of a job: the last `RASK-EXIT <n>` line of the console log. The log can be
//! any size and every line of it may have been written by the job, so only its last few kilobytes are read,
//! and a line that is not exactly `RASK-EXIT` and one to three digits (0 to 255) counts as no result.
//! `vm/boot-check.sh` reads the same line in shell: a change to this rule changes both.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// How much of the end of the console log is read. Init prints the result line last, followed only by the
/// kernel's few lines about restarting, so the line is always inside this.
const TAIL_BYTES: u64 = 64 * 1024;

/// The start of the line init prints.
const PREFIX: &str = "RASK-EXIT ";

/// What the job did, as init reported it.
#[derive(Debug, PartialEq, Eq)]
pub enum JobResult {
    /// Exit status 0.
    Passed,
    /// Any other exit status (the customer's job failed).
    Failed(u8),
}

/// The result in a piece of console text, or `None` when there is no valid result line. The last line that
/// starts with the prefix decides: an invalid last line is no result, not a reason to look further back.
fn find_result(text: &str) -> Option<JobResult> {
    let line = text.lines().rev().find(|line| line.starts_with(PREFIX))?;
    let digits = line.strip_prefix(PREFIX)?;
    if digits.is_empty() || digits.len() > 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // At most three digits, so this fails only above 255.
    match digits.parse::<u8>().ok()? {
        0 => Some(JobResult::Passed),
        number => Some(JobResult::Failed(number)),
    }
}

/// Reads the result from the end of the console log file. `Ok(None)` means the log has no valid result line.
pub fn read_result(console_log: &Path) -> io::Result<Option<JobResult>> {
    let mut file = File::open(console_log)?;
    let length = file.metadata()?.len();
    file.seek(SeekFrom::Start(length.saturating_sub(TAIL_BYTES)))?;
    let mut bytes = Vec::new();
    // `take` stops at the cap even if the file grows while it is read.
    file.take(TAIL_BYTES).read_to_end(&mut bytes)?;
    // Console output may hold bytes that are not text, and the cut may fall inside a character.
    Ok(find_result(&String::from_utf8_lossy(&bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The job's own words come before init's line, and the kernel's lines come after it.
    #[test]
    fn finds_the_line_among_other_console_text() {
        let console = "job output\r\nRASK-EXIT 3\r\n[  9.1] reboot: Restarting system\r\n";
        assert_eq!(find_result(console), Some(JobResult::Failed(3)));
        assert_eq!(find_result("RASK-EXIT 0\n"), Some(JobResult::Passed));
        assert_eq!(find_result("RASK-EXIT 255"), Some(JobResult::Failed(255)));
    }

    // A job can print a fake line, but init's comes last, so the last line wins.
    #[test]
    fn the_last_line_wins() {
        assert_eq!(find_result("RASK-EXIT 0\nRASK-EXIT 3\n"), Some(JobResult::Failed(3)));
    }

    // Anything that is not one to three digits up to 255 is no result, and an invalid last line does not
    // fall back to an earlier valid one.
    #[test]
    fn invalid_lines_are_no_result() {
        for console in [
            "",
            "no result here",
            "RASK-EXIT",
            "RASK-EXIT ",
            "RASK-EXIT 256",
            "RASK-EXIT 1000",
            "RASK-EXIT -1",
            "RASK-EXIT +1",
            "RASK-EXIT 1 ",
            "RASK-EXIT 0x1",
            "RASK-EXIT 0\nRASK-EXIT abc\n",
            " RASK-EXIT 0",
        ] {
            assert_eq!(find_result(console), None, "{console:?}");
        }
    }

    // Only the end of a huge log is read: a result line far from the end is not found (so a log of any size
    // cannot make the host read it all), one near the end is; a missing file is an error.
    #[test]
    fn reads_only_the_tail_of_a_file() -> Result<(), String> {
        let path = std::env::temp_dir().join(format!("rask-host-test-{}-console.log", std::process::id()));
        let filler = "x".repeat(200_000);
        let read = |text: String| -> Result<Option<JobResult>, String> {
            std::fs::write(&path, text).map_err(|e| e.to_string())?;
            read_result(&path).map_err(|e| e.to_string())
        };
        assert_eq!(read(format!("RASK-EXIT 0\n{filler}\n"))?, None);
        assert_eq!(read(format!("{filler}\nRASK-EXIT 0\n"))?, Some(JobResult::Passed));
        std::fs::remove_file(&path).map_err(|e| e.to_string())?;
        assert!(read_result(&path).is_err());
        Ok(())
    }
}
