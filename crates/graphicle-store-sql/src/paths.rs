//! Path canonicalization for store files: `fs::canonicalize` without
//! Windows' verbatim prefix, so a store path can be compared and opened the
//! same on every platform. The runtime's `platform` module re-exports these.
use std::path::{Path, PathBuf};

/// `fs::canonicalize` without Windows' verbatim prefix (see [`simplified`]),
/// so the path can go to Git, into client entries, hooks and folder keys.
pub trait CanonicalExt {
    fn canonical(&self) -> std::io::Result<PathBuf>;
}

impl CanonicalExt for Path {
    fn canonical(&self) -> std::io::Result<PathBuf> {
        std::fs::canonicalize(self).map(simplified)
    }
}

/// `path` unchanged on macOS and Linux. On Windows a verbatim path
/// (`\\?\C:\x`, `\\?\UNC\server\share\x`) becomes its plain form (`C:\x`,
/// `\\server\share\x`) when that names the same file, as the `dunce` crate
/// decides: every component a valid, non-reserved name and the whole at most
/// 260 characters; otherwise the verbatim path is kept.
#[cfg(not(windows))]
pub fn simplified(path: PathBuf) -> PathBuf {
    path
}

#[cfg(windows)]
pub fn simplified(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(strip_verbatim) {
        Some(plain) => PathBuf::from(plain),
        None => path,
    }
}

/// [`simplified`]'s rule on a string: the plain form of a verbatim path, or
/// `None` when `path` is not verbatim or the plain form would differ.
#[cfg(any(windows, test))]
fn strip_verbatim(path: &str) -> Option<String> {
    let (plain, names) = if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        let mut parts = rest.splitn(3, '\\');
        let (server, share) = (parts.next()?, parts.next()?);
        if !valid_name(server) || !valid_name(share) {
            return None;
        }
        (format!(r"\\{rest}"), parts.next().unwrap_or(""))
    } else {
        let rest = path.strip_prefix(r"\\?\")?;
        let bytes = rest.as_bytes();
        if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
            return None;
        }
        let tail = &rest[2..];
        if !tail.is_empty() && !tail.starts_with('\\') {
            return None;
        }
        (rest.to_string(), tail.strip_prefix('\\').unwrap_or(tail))
    };
    let mut components: Vec<&str> = names.split('\\').collect();
    if components.last() == Some(&"") {
        components.pop();
    }
    if plain.len() > 260
        || components
            .iter()
            .any(|name| !valid_name(name) || reserved_name(name))
    {
        return None;
    }
    Some(plain)
}

/// A name Windows accepts outside a verbatim path ("." and ".." are taken
/// literally in a verbatim path, so they are not).
#[cfg(any(windows, test))]
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.encode_utf16().count() <= 255
        && !name.bytes().any(|c| {
            matches!(
                c,
                0..=31 | b'<' | b'>' | b':' | b'"' | b'/' | b'\\' | b'|' | b'?' | b'*'
            )
        })
        && !name.ends_with([' ', '.'])
}

/// A DOS device name (`con`, `NUL.txt`, `com1 .log`).
#[cfg(any(windows, test))]
fn reserved_name(name: &str) -> bool {
    const RESERVED: [&str; 22] = [
        "AUX", "NUL", "PRN", "CON", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.']);
    stem.len() <= 4 && RESERVED.iter().any(|r| stem.eq_ignore_ascii_case(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbatim_paths_lose_their_prefix_when_safe() {
        assert_eq!(
            strip_verbatim(r"\\?\C:\Users\me\repo").as_deref(),
            Some(r"C:\Users\me\repo")
        );
        assert_eq!(strip_verbatim(r"\\?\C:\").as_deref(), Some(r"C:\"));
        assert_eq!(
            strip_verbatim(r"\\?\UNC\server\share\repo").as_deref(),
            Some(r"\\server\share\repo")
        );
        assert_eq!(
            strip_verbatim(r"\\?\UNC\wsl.localhost\Ubuntu\home").as_deref(),
            Some(r"\\wsl.localhost\Ubuntu\home")
        );
        assert_eq!(strip_verbatim(r"C:\Users\me"), None);
        assert_eq!(strip_verbatim("/home/me/repo"), None);
        assert_eq!(strip_verbatim(r"\\?\C:\repo\con.txt"), None);
        assert_eq!(strip_verbatim(r"\\?\C:\repo\name."), None);
        assert_eq!(strip_verbatim(r"\\?\C:\repo\..\x"), None);
        assert_eq!(strip_verbatim(r"\\?\C:\a:b"), None);
        assert_eq!(strip_verbatim(r"\\?\GLOBALROOT\Device"), None);
        assert_eq!(strip_verbatim(r"\\?\Volume{1234}\x"), None);
        assert_eq!(strip_verbatim(r"\\?\UNC\server"), None);
        let long = format!(r"\\?\C:\{}", "a\\".repeat(140));
        assert_eq!(strip_verbatim(&long), None);
    }

    #[test]
    fn reserved_names_follow_dos() {
        assert!(reserved_name("CON"));
        assert!(reserved_name("nul.txt"));
        assert!(reserved_name("com1 .log"));
        assert!(!reserved_name("console"));
        assert!(!reserved_name(".con"));
    }
}
