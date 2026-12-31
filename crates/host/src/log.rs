//! Fallible host logging: writes lines to stdout/stderr without panicking if the
//! output pipe is closed (`EPIPE`).

use std::fmt;
use std::io::{self, Write};

fn write_line_fallible(writer: &mut dyn Write, args: fmt::Arguments<'_>) {
    if writeln!(writer, "{args}").is_err() {
        // A closed stdout/stderr pipe (EPIPE) must never panic the host daemon or a worker thread.
    }
}

/// Writes one informational line to stdout, ignoring broken-pipe or other I/O write errors.
pub fn info(args: fmt::Arguments<'_>) {
    let mut out = io::stdout().lock();
    write_line_fallible(&mut out, args);
}

/// Writes pre-formatted text to stdout without adding a newline, ignoring broken-pipe errors.
pub fn raw(text: &str) {
    let mut out = io::stdout().lock();
    if out.write_all(text.as_bytes()).is_err() {
        // A closed stdout pipe (EPIPE) must never panic CLI commands such as `images list | head`.
    }
}

/// Writes one warning or error line to stderr, ignoring broken-pipe or other I/O write errors.
pub fn err(args: fmt::Arguments<'_>) {
    let mut err = io::stderr().lock();
    write_line_fallible(&mut err, args);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenPipeWriter;

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    // Broken stdout/stderr pipes must never panic host logging.
    #[test]
    fn write_line_fallible_ignores_broken_pipe_without_panicking() {
        let mut writer = BrokenPipeWriter;
        write_line_fallible(&mut writer, format_args!("rask-host: test line {}", 42));
    }

    // Normal writers receive the formatted line terminated by a newline.
    #[test]
    fn write_line_fallible_writes_formatted_line() {
        let mut buf = Vec::new();
        write_line_fallible(&mut buf, format_args!("rask-host: ok {}", 7));
        assert_eq!(buf, b"rask-host: ok 7\n");
    }
}
