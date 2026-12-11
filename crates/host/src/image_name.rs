//! The name of an image. An image is the folder `images/<os>/NAME/` in the data folder, so the name
//! must never be able to leave it: no `/`, no `..`, no leading `-` or `.`. `ImageName::new` is the only way
//! to make one, so every function that builds a path from a name can trust it.

use thiserror::Error;

/// The longest name allowed, in characters.
const MAX_LENGTH: usize = 64;

/// The reserved name: `--start-from base` means the base, not an image.
const RESERVED: &str = "base";

/// A name that passed the check below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageName(String);

impl ImageName {
    /// Lowercase letters (`a-z`), digits (`0-9`), `.`, `_` and `-`, 1 to 64 characters, the first a
    /// lowercase letter or digit, and not `base`.
    pub fn new(text: &str) -> Result<ImageName, ImageNameError> {
        let fail = |problem| ImageNameError { name: text.to_owned(), problem };
        if text == RESERVED {
            return Err(fail(Problem::Reserved));
        }
        let Some(first) = text.chars().next() else {
            return Err(fail(Problem::Length(0)));
        };
        let length = text.chars().count();
        if length > MAX_LENGTH {
            return Err(fail(Problem::Length(length)));
        }
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(fail(Problem::FirstCharacter(first)));
        }
        for c in text.chars() {
            let ok = c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-');
            if !ok {
                return Err(fail(Problem::Character(c)));
            }
        }
        Ok(ImageName(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What is wrong with a name.
#[derive(Debug, PartialEq, Eq, Error)]
enum Problem {
    #[error("'{RESERVED}' means the base, not an image")]
    Reserved,
    #[error("it has {0} characters, and a name has 1 to {MAX_LENGTH}")]
    Length(usize),
    #[error("it starts with '{0}', and a name starts with a lowercase letter or a digit")]
    FirstCharacter(char),
    #[error("it contains '{0}'")]
    Character(char),
}

/// A name that failed the check: the name as given, and why.
#[derive(Debug, PartialEq, Eq, Error)]
#[error(
    "ERROR: the image name '{name}' is not allowed: {problem}. To fix: use only lowercase letters (a-z), digits (0-9), '.', '_' and '-' (1 to {MAX_LENGTH} characters, starting with a lowercase letter or a digit), and not '{RESERVED}'."
)]
pub struct ImageNameError {
    name: String,
    problem: Problem,
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ordinary lowercase names pass, including dots, dashes, underscores and digits first.
    #[test]
    fn good_names_pass() {
        for text in ["linux-client", "addressables_linux.v2", "7", "a"] {
            assert_eq!(ImageName::new(text).map(|n| n.0), Ok(text.to_owned()), "{text}");
        }
    }

    // Names that could leave the images folder, or use uppercase (GitHub labels are case-insensitive), are refused.
    #[test]
    fn names_that_could_escape_are_refused() {
        for text in ["", "..", ".", "../x", "a/b", "-rf", ".tmp-1", "a b", "é", "a\0b", "Linux", "linux-V2"] {
            assert!(ImageName::new(text).is_err(), "{text:?}");
        }
    }

    // `base` is reserved, and the length limit is 64.
    #[test]
    fn base_is_reserved_and_length_is_limited() {
        assert!(ImageName::new("base").is_err());
        assert!(ImageName::new(&"a".repeat(64)).is_ok());
        assert!(ImageName::new(&"a".repeat(65)).is_err());
    }

    // The message names the bad name and the bad character, and says how to fix it.
    #[test]
    fn message_says_what_where_and_how_to_fix() {
        let message = ImageName::new("a/b").map_or_else(|e| e.to_string(), |_| String::new());
        assert!(message.starts_with("ERROR: the image name 'a/b' is not allowed"));
        assert!(message.contains("it contains '/'"));
        assert!(message.contains("To fix: use only lowercase letters"));
    }
}
