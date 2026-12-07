//! Password and username normalization (SPEC §5, §7.1; RFC 8265).
//!
//! Both functions apply an RFC 8265 profile through the `precis-profiles` crate (D-034).
//! Client and server must produce byte-identical output (the username enters the transcript and
//! the KDF salt), so every caller goes through this module and nowhere else.
//!
//! Order of checks, for both functions:
//! 1. reject the empty string ([`Error::EmptyString`]);
//! 2. reject inputs over [`MAX_INPUT_LEN`] bytes before any Unicode work ([`Error::TooLong`]);
//! 3. enforce the PRECIS profile (width/additional mapping, case mapping, NFC, bidi rule);
//! 4. reject outputs over [`MAX_NORMALIZED_LEN`] bytes ([`Error::TooLong`]);
//! 5. re-check the string class on the output, which RFC 8264 §7 puts last in the rule order.

use std::fmt;

use precis_core::profile::PrecisFastInvocation;
use precis_profiles::{OpaqueString, UsernameCaseMapped};
use zeroize::Zeroizing;

use crate::Error;

/// Maximum length, in UTF-8 bytes, of a normalized password or username (SPEC §5).
pub const MAX_NORMALIZED_LEN: usize = 256;

/// Maximum length, in UTF-8 bytes, of the raw input to the normalization functions.
///
/// Normalization shrinks a string by at most a factor of 3 (U+3000 → U+0020; an NFD sequence
/// such as U+03B9 U+0308 U+0301 → U+0390), so no input above `4 × MAX_NORMALIZED_LEN` can
/// normalize to an accepted length. Rejecting it first bounds the work done on untrusted input.
pub const MAX_INPUT_LEN: usize = 4 * MAX_NORMALIZED_LEN;

/// A password after RFC 8265 OpaqueString normalization: the `pw_bytes` of SPEC §5.
///
/// The bytes are the UTF-8 encoding of the normalized string, 1 to [`MAX_NORMALIZED_LEN`] bytes
/// long. They are zeroized on drop. The type has no `Clone`, no serde support, and its `Debug`
/// output is redacted (CLAUDE.md rule 3).
pub struct NormalizedPassword(Zeroizing<Vec<u8>>);

impl NormalizedPassword {
    /// The normalized password bytes, for the KDF. Do not copy them into unzeroized memory.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for NormalizedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NormalizedPassword(<redacted>)")
    }
}

/// A username after RFC 8265 UsernameCaseMapped normalization: the `username_norm` of SPEC §7.1.
///
/// Only [`normalize_username`] builds one, so its value is always normalized and 1 to
/// [`MAX_NORMALIZED_LEN`] bytes long. It enters the KDF salt (SPEC §6) and the transcript
/// (SPEC §8.1), which take this type rather than raw bytes, so an un-normalized request username
/// cannot reach them (R1 M3, D-039). A username is public, so `Debug` is derived.
///
/// To rebuild one from a stored `username_norm`, normalize it again: normalization is idempotent.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NormalizedUsername(String);

impl NormalizedUsername {
    /// The normalized username.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Its UTF-8 bytes, as they enter the KDF salt and the transcript.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// Normalizes a password with the RFC 8265 OpaqueString profile (SPEC §5).
///
/// Non-ASCII spaces become U+0020, the string is put in NFC, and code points that the PRECIS
/// FreeformClass disallows (control characters, unassigned code points, …) are rejected.
///
/// # Errors
/// [`Error::EmptyString`], [`Error::TooLong`] (input over [`MAX_INPUT_LEN`] bytes or output over
/// [`MAX_NORMALIZED_LEN`] bytes), [`Error::DisallowedCodePoint`], or [`Error::InvalidString`].
/// The error never contains the password or the offending code point.
///
/// Not for `schnorr-bcrypt-wrap-v1`, which hashes the raw password bytes (SPEC §9.6).
pub fn normalize_password(password: &str) -> Result<NormalizedPassword, Error> {
    check_input(password)?;
    let enforced = OpaqueString::enforce(password).map_err(map_precis_error)?;
    // Move the result into zeroizing storage at once (no copy when it is already owned).
    let mut normalized = Zeroizing::new(enforced.into_owned());
    check_output_len(&normalized)?;
    // OpaqueString preparation only checks (it never maps), so its output can be discarded.
    OpaqueString::prepare(normalized.as_str()).map_err(map_precis_error)?;
    let bytes = std::mem::take(&mut *normalized).into_bytes();
    Ok(NormalizedPassword(Zeroizing::new(bytes)))
}

/// Normalizes a username with the RFC 8265 UsernameCaseMapped profile (SPEC §7.1).
///
/// Full-width and half-width forms are mapped to their decompositions, the string is lowercased
/// and put in NFC, the bidi rule applies, and code points that the PRECIS IdentifierClass
/// disallows (spaces, symbols, control characters, …) are rejected. The result is
/// `username_norm`, as a [`NormalizedUsername`].
///
/// # Errors
/// [`Error::EmptyString`], [`Error::TooLong`] (input over [`MAX_INPUT_LEN`] bytes or output over
/// [`MAX_NORMALIZED_LEN`] bytes), [`Error::DisallowedCodePoint`], or [`Error::InvalidString`]
/// (for example, a bidi rule failure).
pub fn normalize_username(username: &str) -> Result<NormalizedUsername, Error> {
    check_input(username)?;
    let normalized = UsernameCaseMapped::enforce(username)
        .map_err(map_precis_error)?
        .into_owned();
    check_output_len(&normalized)?;
    // UsernameCaseMapped preparation also applies width mapping. On enforced output it must be a
    // no-op; anything else means the profile is not idempotent here, so reject the input.
    let rechecked = UsernameCaseMapped::prepare(normalized.as_str()).map_err(map_precis_error)?;
    if rechecked != normalized.as_str() {
        return Err(Error::InvalidString);
    }
    Ok(NormalizedUsername(normalized))
}

/// Rejects the empty string and over-long raw input before any Unicode processing.
fn check_input(input: &str) -> Result<(), Error> {
    if input.is_empty() {
        return Err(Error::EmptyString);
    }
    if input.len() > MAX_INPUT_LEN {
        return Err(Error::TooLong);
    }
    Ok(())
}

/// Applies the SPEC §5 length limit to normalized output.
fn check_output_len(normalized: &str) -> Result<(), Error> {
    if normalized.len() > MAX_NORMALIZED_LEN {
        return Err(Error::TooLong);
    }
    Ok(())
}

/// Maps a PRECIS error to ours, dropping its payload (it names the offending code point and its
/// position, which would leak password content into logs).
fn map_precis_error(err: precis_core::Error) -> Error {
    match err {
        precis_core::Error::BadCodepoint(_) => Error::DisallowedCodePoint,
        _ => Error::InvalidString,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(s: &str) -> Result<Vec<u8>, Error> {
        normalize_password(s).map(|p| p.as_bytes().to_vec())
    }

    // ---- passwords: card S03 "Done when" ----

    #[test]
    fn nfc_and_nfd_give_identical_bytes() {
        // é precomposed vs e + combining acute.
        assert_eq!(pw("caf\u{00E9}").unwrap(), pw("cafe\u{0301}").unwrap());
        assert_eq!(pw("caf\u{00E9}").unwrap(), "caf\u{00E9}".as_bytes());
        // Å: precomposed vs A + combining ring vs the Angstrom sign (a singleton decomposition).
        assert_eq!(pw("\u{00C5}").unwrap(), pw("A\u{030A}").unwrap());
        assert_eq!(pw("\u{00C5}").unwrap(), pw("\u{212B}").unwrap());
        // Greek iota with dialytika and tonos: NFD sequence vs precomposed.
        assert_eq!(
            pw("\u{0390}").unwrap(),
            pw("\u{03B9}\u{0308}\u{0301}").unwrap()
        );
    }

    #[test]
    fn non_ascii_spaces_map_to_u0020() {
        assert_eq!(pw("a\u{00A0}b").unwrap(), b"a b");
        assert_eq!(pw("a\u{3000}b").unwrap(), b"a b");
        assert_eq!(pw("\u{2003}x\u{202F}").unwrap(), b" x ");
        assert_eq!(pw("\u{3000}").unwrap(), b" ");
    }

    #[test]
    fn control_characters_rejected() {
        for c in [
            '\u{0000}', '\u{0007}', '\t', '\n', '\r', '\u{001B}', '\u{007F}', '\u{0085}',
            '\u{009F}',
        ] {
            let s = format!("pass{c}word");
            assert_eq!(
                pw(&s),
                Err(Error::DisallowedCodePoint),
                "U+{:04X}",
                c as u32
            );
        }
    }

    #[test]
    fn unassigned_code_point_rejected() {
        assert_eq!(pw("a\u{0378}b"), Err(Error::DisallowedCodePoint));
    }

    #[test]
    fn conjoining_hangul_jamo_rejected() {
        // RFC 8264 §9.10 (OldHangulJamo, via RFC 5892) disallows U+1100–U+11FF, so Hangul in
        // NFD form is rejected rather than composed. Precomposed syllables are fine.
        assert_eq!(
            pw("\u{1112}\u{1161}\u{11AB}"),
            Err(Error::DisallowedCodePoint)
        );
        assert_eq!(pw("\u{D55C}").unwrap(), "\u{D55C}".as_bytes());
    }

    #[test]
    fn empty_rejected() {
        assert_eq!(pw(""), Err(Error::EmptyString));
    }

    #[test]
    fn sixty_four_devanagari_chars_accepted() {
        let letters = "कखगघङचछजझञटठडढणतथदधनपफबभमयरलवशषसहािीुूेैोौं";
        let s: String = letters.chars().cycle().take(64).collect();
        assert_eq!(s.chars().count(), 64);
        let out = pw(&s).unwrap();
        assert_eq!(out, s.as_bytes());
        assert_eq!(out.len(), 192);
    }

    #[test]
    fn length_limit_is_256_bytes() {
        assert_eq!(pw(&"a".repeat(256)).unwrap().len(), 256);
        assert_eq!(pw(&"a".repeat(257)), Err(Error::TooLong));
        // 257 bytes made of multi-byte characters: 128 × 'é' (2 bytes) + 'a'.
        let s = format!("{}a", "\u{00E9}".repeat(128));
        assert_eq!(s.len(), 257);
        assert_eq!(pw(&s), Err(Error::TooLong));
    }

    #[test]
    fn length_limit_applies_after_normalization() {
        // 384 bytes of NFD input normalize to 256 bytes of NFC: accepted.
        let s = "e\u{0301}".repeat(128);
        assert_eq!(s.len(), 384);
        assert_eq!(pw(&s).unwrap().len(), 256);
        // 768 bytes of U+3000 normalize to 256 spaces: accepted.
        let s = "\u{3000}".repeat(256);
        assert_eq!(pw(&s).unwrap(), vec![b' '; 256]);
    }

    #[test]
    fn raw_input_over_cap_rejected_before_normalization() {
        assert_eq!(pw(&"a".repeat(MAX_INPUT_LEN + 1)), Err(Error::TooLong));
        assert_eq!(pw(&"\u{3000}".repeat(342)), Err(Error::TooLong)); // 1026 bytes
    }

    // ---- passwords: extra properties ----

    #[test]
    fn password_is_case_and_width_preserving() {
        assert_eq!(pw("PassWord").unwrap(), b"PassWord");
        // OpaqueString has no width mapping: full-width A stays full-width.
        assert_eq!(pw("\u{FF21}").unwrap(), "\u{FF21}".as_bytes());
    }

    #[test]
    fn password_normalization_is_idempotent() {
        for s in [
            "cafe\u{0301}",
            "a\u{3000}b",
            "\u{03B9}\u{0308}\u{0301}",
            "\u{212B}",
            "Ünïcödé 🔑",
        ] {
            let once = pw(s).unwrap();
            let twice = pw(std::str::from_utf8(&once).unwrap()).unwrap();
            assert_eq!(once, twice);
        }
    }

    #[test]
    fn password_debug_is_redacted() {
        let p = normalize_password("hunter2").unwrap();
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("hunter2"));
        assert!(!dbg.contains("104")); // 'h' as a byte
        assert_eq!(dbg, "NormalizedPassword(<redacted>)");
    }

    #[test]
    fn errors_carry_no_input() {
        let err = normalize_password("secret\u{0007}").unwrap_err();
        assert!(!format!("{err} {err:?}").contains("secret"));
        assert!(!format!("{err:?}").contains('7'));
    }

    // ---- usernames ----

    #[test]
    fn username_is_case_mapped() {
        assert_eq!(normalize_username("Alice").unwrap().as_str(), "alice");
        assert_eq!(normalize_username("ÅSA").unwrap().as_str(), "åsa");
    }

    #[test]
    fn username_width_mapped() {
        assert_eq!(
            normalize_username("\u{FF21}lice").unwrap().as_str(),
            "alice"
        );
    }

    #[test]
    fn username_nfc_and_nfd_identical() {
        assert_eq!(
            normalize_username("Jose\u{0301}").unwrap(),
            normalize_username("Jos\u{00C9}").unwrap()
        );
        assert_eq!(
            normalize_username("Jos\u{00C9}").unwrap().as_str(),
            "jos\u{00E9}"
        );
    }

    #[test]
    fn username_rejects_spaces_controls_symbols() {
        assert_eq!(normalize_username("a b"), Err(Error::DisallowedCodePoint));
        assert_eq!(
            normalize_username("a\u{00A0}b"),
            Err(Error::DisallowedCodePoint)
        );
        assert_eq!(normalize_username("a\nb"), Err(Error::DisallowedCodePoint));
        assert_eq!(
            normalize_username("a\u{0000}"),
            Err(Error::DisallowedCodePoint)
        );
        assert_eq!(
            normalize_username("a\u{2665}"),
            Err(Error::DisallowedCodePoint)
        );
    }

    #[test]
    fn username_rejects_bidi_rule_violation() {
        // LTR label (starts with L) containing an R character.
        assert_eq!(normalize_username("a\u{05D0}"), Err(Error::InvalidString));
        // A pure Hebrew label is fine.
        assert!(normalize_username("\u{05D0}\u{05D1}").is_ok());
    }

    #[test]
    fn username_empty_and_length() {
        assert_eq!(normalize_username(""), Err(Error::EmptyString));
        assert_eq!(
            normalize_username(&"a".repeat(256))
                .unwrap()
                .as_bytes()
                .len(),
            256
        );
        assert_eq!(normalize_username(&"a".repeat(257)), Err(Error::TooLong));
        // 257 uppercase bytes lowercase to 257 bytes: still too long.
        assert_eq!(normalize_username(&"A".repeat(257)), Err(Error::TooLong));
    }

    /// D-034 (c), R1 M2: `UsernameCaseMapped` lowercases with std's `char::to_lowercase`, while the
    /// PRECIS tables come from the pinned `precis-profiles`. If a toolchain or crate bump makes
    /// the two Unicode versions drift, a client and a server can normalize a newly assigned case
    /// pair differently. Fail loudly instead.
    #[test]
    fn std_and_precis_unicode_versions_match() {
        assert_eq!(
            core::char::UNICODE_VERSION,
            precis_profiles::UNICODE_VERSION,
            "std and precis-profiles disagree on the Unicode version (D-034 (c))"
        );
    }

    #[test]
    fn username_normalization_is_idempotent() {
        for s in ["Alice", "\u{FF21}lice", "Jose\u{0301}", "\u{05D0}\u{05D1}"] {
            let once = normalize_username(s).unwrap();
            assert_eq!(normalize_username(once.as_str()).unwrap(), once);
        }
    }
}
