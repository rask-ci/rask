//! Guest operating system selection.
//!
//! Every manual run (`--os`) and GitHub workflow (`rask-os=`) must choose an OS explicitly with no
//! default. Bases live in `bases/<os>/` and images live in `images/<os>/<NAME>/`, sharing one
//! disk extension per OS (`.ext4` for Linux, `.raw` for Windows).

use std::fmt;

/// The guest operating system a VM runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestOs {
    Linux,
    Windows,
}

impl GuestOs {
    /// Parses an exact lowercase OS name (`"linux"` or `"windows"`).
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "linux" => Some(Self::Linux),
            "windows" => Some(Self::Windows),
            _ => None,
        }
    }

    /// Lowercase name used in CLI flags, GitHub labels, and storage directory names.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }

    /// File extension of both base disks (`bases/<os>/`) and versioned image disks
    /// (`images/<os>/<NAME>/`).
    pub fn disk_extension(self) -> &'static str {
        match self {
            Self::Linux => "ext4",
            Self::Windows => "raw",
        }
    }
}

impl fmt::Display for GuestOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exact lowercase "linux" and "windows" parse; anything else (including uppercase) is refused.
    #[test]
    fn parse_accepts_only_exact_lowercase_os_names() {
        assert_eq!(GuestOs::parse("linux"), Some(GuestOs::Linux));
        assert_eq!(GuestOs::parse("windows"), Some(GuestOs::Windows));
        for bad in ["", "Linux", "WINDOWS", "Windows", "macos", "linux ", " linux"] {
            assert_eq!(GuestOs::parse(bad), None, "{bad:?}");
        }
    }

    // Names and disk extensions match the 2-disk Linux (.ext4) and Windows (.raw) layout.
    #[test]
    fn names_and_extensions_match_storage_layout() {
        assert_eq!(GuestOs::Linux.as_str(), "linux");
        assert_eq!(GuestOs::Linux.disk_extension(), "ext4");
        assert_eq!(GuestOs::Linux.to_string(), "linux");

        assert_eq!(GuestOs::Windows.as_str(), "windows");
        assert_eq!(GuestOs::Windows.disk_extension(), "raw");
        assert_eq!(GuestOs::Windows.to_string(), "windows");
    }
}
