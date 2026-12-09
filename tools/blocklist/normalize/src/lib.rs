//! Blocklist builder, step 1 (SPEC §12.3, S29, D-082): OpaqueString normalization.
//!
//! Turns a public common-password list (one entry per line) into the `pw_bytes` of SPEC §5,
//! using [`unsaid_core::normalize_password`], the same function as the client and the server.
//! Step 2 (`tools/blocklist/src`, TypeScript) hashes, sorts and builds the Merkle tree.
//!
//! The entries are **public** blocklist data, not user passwords. They are still never logged:
//! the tool writes them to its output file only, and reports counts.

use std::fmt::Write as _;

/// Why the list could not be read at all.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ListError {
    /// The input is not valid UTF-8. The tool refuses the whole file rather than guess.
    #[error("input is not valid UTF-8")]
    NotUtf8,
}

/// Counts for one run. Each input line lands in exactly one bucket besides `lines`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    /// Lines in the input (a final newline does not start an extra line).
    pub lines: usize,
    /// Entries that normalized (duplicates included; step 2 deduplicates by hash).
    pub accepted: usize,
    /// Empty lines.
    pub empty: usize,
    /// Entries whose normalized form is over 256 bytes (or whose input is over 1024 bytes).
    pub too_long: usize,
    /// Entries OpaqueString rejects (control characters, unassigned code points, …).
    pub rejected: usize,
}

/// Normalizes every line of `input`.
///
/// Lines are separated by `\n`; one trailing `\r` per line is dropped (CRLF files). Nothing else
/// is trimmed: a leading or trailing space is part of a password. Entries that cannot be a
/// password under SPEC §5 are counted and skipped, since no user can register them anyway.
///
/// # Errors
/// [`ListError::NotUtf8`] if `input` is not UTF-8.
pub fn normalize_list(input: &[u8]) -> Result<(Vec<Vec<u8>>, Stats), ListError> {
    let text = std::str::from_utf8(input).map_err(|_| ListError::NotUtf8)?;
    let mut stats = Stats::default();
    let mut out = Vec::new();
    if text.is_empty() {
        return Ok((out, stats));
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    for line in body.split('\n') {
        stats.lines += 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        match unsaid_core::normalize_password(line) {
            Ok(pw) => {
                stats.accepted += 1;
                // Public data: copying out of the zeroizing buffer is fine here.
                out.push(pw.as_bytes().to_vec());
            }
            Err(unsaid_core::Error::EmptyString) => stats.empty += 1,
            Err(unsaid_core::Error::TooLong) => stats.too_long += 1,
            Err(_) => stats.rejected += 1,
        }
    }
    Ok((out, stats))
}

/// Encodes entries as lowercase hex, one per line, each line ending in `\n`.
pub fn to_hex_lines(entries: &[Vec<u8>]) -> String {
    let mut text = String::with_capacity(entries.iter().map(|e| e.len() * 2 + 1).sum());
    for e in entries {
        for b in e {
            // Writing to a String cannot fail.
            let _ = write!(text, "{b:02x}");
        }
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &str) -> (Vec<Vec<u8>>, Stats) {
        normalize_list(input.as_bytes()).unwrap()
    }

    #[test]
    fn ascii_entries_pass_through_in_order() {
        let (out, stats) = run("123456\npassword\nqwerty\n");
        assert_eq!(
            out,
            vec![b"123456".to_vec(), b"password".to_vec(), b"qwerty".to_vec()]
        );
        assert_eq!(stats.lines, 3);
        assert_eq!(stats.accepted, 3);
    }

    #[test]
    fn no_final_newline_and_crlf() {
        let (out, stats) = run("a1\r\nb2\r\nc3");
        assert_eq!(out, vec![b"a1".to_vec(), b"b2".to_vec(), b"c3".to_vec()]);
        assert_eq!(stats.lines, 3);
    }

    #[test]
    fn spaces_are_kept() {
        let (out, _) = run(" pw \n");
        assert_eq!(out, vec![b" pw ".to_vec()]);
    }

    #[test]
    fn opaque_string_is_applied() {
        // NFD -> NFC; ideographic space -> U+0020 (SPEC §5).
        let (out, _) = run("cafe\u{0301}\na\u{3000}b\n");
        assert_eq!(
            out,
            vec!["caf\u{00E9}".as_bytes().to_vec(), b"a b".to_vec()]
        );
    }

    #[test]
    fn bad_entries_are_counted_and_skipped() {
        let long = "a".repeat(257);
        let input = format!("ok\n\npass\u{0007}word\n{long}\nfine\n");
        let (out, stats) = run(&input);
        assert_eq!(out, vec![b"ok".to_vec(), b"fine".to_vec()]);
        assert_eq!(
            stats,
            Stats {
                lines: 5,
                accepted: 2,
                empty: 1,
                too_long: 1,
                rejected: 1
            }
        );
    }

    #[test]
    fn empty_input() {
        assert_eq!(run(""), (vec![], Stats::default()));
        let (out, stats) = run("\n");
        assert!(out.is_empty());
        assert_eq!(
            stats,
            Stats {
                lines: 1,
                empty: 1,
                ..Stats::default()
            }
        );
    }

    #[test]
    fn invalid_utf8_rejected() {
        assert_eq!(normalize_list(b"ok\n\xff\n"), Err(ListError::NotUtf8));
    }

    #[test]
    fn hex_lines() {
        assert_eq!(
            to_hex_lines(&[b"ab".to_vec(), vec![0xff, 0x01]]),
            "6162\nff01\n"
        );
    }
}
