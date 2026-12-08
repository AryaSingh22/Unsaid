//! The lazy bcrypt migration (SPEC §9.6 "lazy path", D-024, D-054): stored legacy hashes, the
//! one-time password check of `POST /legacy/login`, and the upgrade token it hands out.
//!
//! **bcrypt** is `unsaid_core::bcrypt_digest` (the `bcrypt` crate's raw EksBlowfish function
//! with the NUL terminator and 72-byte truncation, D-054; in core since S18, D-055, because the
//! client needs the same function for wrap mode). Parsing the modular-crypt string and the
//! constant-time comparison are done here.
//!
//! **Equal work (SPEC §9.6 step 2, §10.2).** [`verify_legacy_login`] always runs exactly one
//! bcrypt: against the record's `legacy_hash` for an existing `legacy-bcrypt` record, otherwise
//! against a dummy hash of the configured cost ([`crate::ServerConfig::legacy_dummy_cost`]) whose
//! salt is the username's fake salt. Whether the record is active is folded in with `subtle`
//! after the computation. A `legacy-bcrypt` record's own cost may differ from the dummy cost;
//! that reveals only what `login/start` already says (that the account is not migrated, §2.4).

use core::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use subtle::{Choice, ConstantTimeEq};
use unsaid_core::{BCRYPT_MAX_COST, BCRYPT_MIN_COST, NormalizedUsername, bcrypt_digest};
use zeroize::{Zeroize, Zeroizing};

use crate::config::ServerConfig;
use crate::error::{AuthFault, ServerError};
use crate::messages::LegacyLoginRequest;
use crate::record::{RecordMode, UserId, UserRecord};
use crate::secret::ServerSecret;
use crate::serde_util::string_enum;

/// Lowest bcrypt cost accepted in a stored hash or as the dummy cost (bcrypt's own minimum).
pub const LEGACY_BCRYPT_MIN_COST: u32 = BCRYPT_MIN_COST;

/// Highest bcrypt cost accepted in a stored hash or as the dummy cost: the bound SPEC §6 sets
/// for wrap mode (D-021), so one `legacy/login` can never cost more than a wrap login (D-054).
pub const LEGACY_BCRYPT_MAX_COST: u32 = BCRYPT_MAX_COST;

/// The dummy cost unless configured (D-054): bcrypt's common default. Set it to the cost of the
/// imported hashes (SPEC §9.6 step 2: "a dummy hash (same cost)").
pub const DEFAULT_LEGACY_DUMMY_COST: u32 = 12;

/// How long an upgrade token lives (SPEC §9.6 step 3: 15 min, long enough to cover a second
/// factor before the token form of `/upgrade` is used; R3 I3, D-058).
pub const UPGRADE_TOKEN_TTL_SECS: u64 = 15 * 60;

string_enum! {
    /// The modular-crypt prefix of a bcrypt hash (`$2a$`, `$2b$`, `$2y$`). All three compute
    /// the same function for passwords under 256 bytes (bcrypt reads at most 72). `$2x$` (the
    /// crypt_blowfish sign-extension bug) and the original `$2$` are refused (D-054).
    pub enum BcryptVariant {
        /// `$2a$`.
        TwoA = "2a",
        /// `$2b$`.
        TwoB = "2b",
        /// `$2y$`.
        TwoY = "2y",
    }
}

/// bcrypt's base64 alphabet (not RFC 4648's): `./A-Za-z0-9`, no padding.
///
/// The value of one character, or `-1`, without a branch or table lookup on the character
/// (the salt and digest of a stored hash pass through here, CLAUDE.md rule 4).
fn b64_value(c: u8) -> i32 {
    let c = i32::from(c);
    // All ones when `lo <= c <= hi`, else zero.
    let within = |lo: i32, hi: i32| ((lo - 1 - c) & (c - hi - 1)) >> 31;
    let mut v = -1;
    v += within(46, 47) & (c - 46 + 1); // '.' '/' → 0, 1
    v += within(65, 90) & (c - 65 + 2 + 1); // 'A'..'Z' → 2..27
    v += within(97, 122) & (c - 97 + 28 + 1); // 'a'..'z' → 28..53
    v += within(48, 57) & (c - 48 + 54 + 1); // '0'..'9' → 54..63
    v
}

/// The character of a 6-bit value, without a branch on the value.
fn b64_char(v: u8) -> u8 {
    let v = i32::from(v & 63);
    let mut c = v + 46;
    c += ((1 - v) >> 31) & (65 - 2 - 46);
    c += ((27 - v) >> 31) & (97 - 28 - (65 - 2));
    c += ((53 - v) >> 31) & (48 - 54 - (97 - 28));
    // `c` is in `46..=122` for every 6-bit `v`.
    u8::try_from(c).unwrap_or(b'.')
}

/// Strict decode of `N` bytes from exactly `ceil(8N / 6)` characters; the unused low bits of
/// the last character must be zero (one encoding per value).
fn b64_decode<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    if s.len() != (N * 8).div_ceil(6) {
        return None;
    }
    let mut out = [0u8; N];
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut bad = 0i32;
    let mut i = 0usize;
    for &c in s {
        let v = b64_value(c);
        bad |= v;
        acc = (acc << 6) | (v.cast_unsigned() & 63);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if let Some(o) = out.get_mut(i) {
                *o = (acc >> bits) as u8;
            }
            i += 1;
        }
    }
    let leftover = acc & ((1u32 << bits) - 1);
    acc.zeroize();
    if bad < 0 || leftover != 0 || i != N {
        out.zeroize();
        return None;
    }
    Some(out)
}

/// Encodes `bytes` in bcrypt's alphabet, no padding.
fn b64_encode(bytes: &[u8], out: &mut String) {
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(char::from(b64_char((acc >> bits) as u8)));
        }
    }
    if bits > 0 {
        out.push(char::from(b64_char((acc << (6 - bits)) as u8)));
    }
    acc.zeroize();
}

/// A stored legacy bcrypt hash (SPEC §7 `legacy_hash`): the 60-character modular-crypt string
/// `$2b$12$<22 salt chars><31 digest chars>`, decoded strictly.
///
/// Accepted: prefix `2a`, `2b` or `2y`; a two-digit cost in
/// [`LEGACY_BCRYPT_MIN_COST`]`..=`[`LEGACY_BCRYPT_MAX_COST`]; canonical salt (16 bytes) and digest
/// (23 bytes). It re-encodes to the same string. Not login-equivalent (it must be cracked), but
/// offline-attackable, so `Debug` is redacted and equality is constant-time.
#[derive(Clone)]
pub struct LegacyHash {
    variant: BcryptVariant,
    cost: u32,
    salt: [u8; 16],
    digest: [u8; 23],
}

impl LegacyHash {
    /// Length of the modular-crypt string.
    pub const LEN: usize = 60;

    /// Parses a modular-crypt bcrypt string strictly (see the type docs).
    ///
    /// # Errors
    /// `None` for anything else. (No reason: a stored value that fails is a broken record.)
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != Self::LEN {
            return None;
        }
        let variant = match b.get(..4)? {
            b"$2a$" => BcryptVariant::TwoA,
            b"$2b$" => BcryptVariant::TwoB,
            b"$2y$" => BcryptVariant::TwoY,
            _ => return None,
        };
        let (d1, d2, sep) = (*b.get(4)?, *b.get(5)?, *b.get(6)?);
        if !d1.is_ascii_digit() || !d2.is_ascii_digit() || sep != b'$' {
            return None;
        }
        let cost = u32::from(d1 - b'0') * 10 + u32::from(d2 - b'0');
        if !(LEGACY_BCRYPT_MIN_COST..=LEGACY_BCRYPT_MAX_COST).contains(&cost) {
            return None;
        }
        let salt = b64_decode::<16>(b.get(7..29)?)?;
        let digest = b64_decode::<23>(b.get(29..)?)?;
        Some(Self {
            variant,
            cost,
            salt,
            digest,
        })
    }

    /// The modular-crypt string (the stored form).
    pub fn to_mcf(&self) -> String {
        let mut s = String::with_capacity(Self::LEN);
        s.push('$');
        s.push_str(self.variant.as_str());
        s.push('$');
        s.push(char::from(b'0' + (self.cost / 10) as u8));
        s.push(char::from(b'0' + (self.cost % 10) as u8));
        s.push('$');
        b64_encode(&self.salt, &mut s);
        b64_encode(&self.digest, &mut s);
        s
    }

    /// The prefix.
    pub const fn variant(&self) -> BcryptVariant {
        self.variant
    }

    /// The cost (log2 of the rounds).
    pub const fn cost(&self) -> u32 {
        self.cost
    }

    /// The 16 raw salt bytes.
    pub const fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    /// The 23 raw digest bytes.
    pub const fn digest(&self) -> &[u8; 23] {
        &self.digest
    }

    /// The hash an unknown or non-legacy user is checked against: `cost`, `salt`, and an
    /// all-zero digest (never compared as a success: the result is masked, module docs).
    fn dummy(cost: u32, salt: [u8; 16]) -> Self {
        Self {
            variant: BcryptVariant::TwoB,
            cost,
            salt,
            digest: [0; 23],
        }
    }

    /// Whether `password` (the raw bytes as typed) matches, in constant time over the digest.
    /// bcrypt reads the bytes plus a NUL terminator, truncated to 72 bytes.
    fn matches(&self, password: &[u8]) -> Choice {
        // The cost is in `4..=16` (bounded at parse and in the config), so this cannot fail.
        bcrypt_digest(password, self.cost, &self.salt)
            .map_or(Choice::from(0), |h| h.ct_eq_bytes(&self.digest))
    }
}

impl Drop for LegacyHash {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.digest.zeroize();
    }
}

impl PartialEq for LegacyHash {
    fn eq(&self, other: &Self) -> bool {
        let same = self.salt.ct_eq(&other.salt)
            & self.digest.ct_eq(&other.digest)
            & self.cost.ct_eq(&other.cost);
        bool::from(same) && self.variant == other.variant
    }
}

impl Eq for LegacyHash {}

impl fmt::Debug for LegacyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LegacyHash(${}${:02}$<redacted>)",
            self.variant.as_str(),
            self.cost
        )
    }
}

impl Serialize for LegacyHash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mcf = Zeroizing::new(self.to_mcf());
        s.serialize_str(&mcf)
    }
}

impl<'de> Deserialize<'de> for LegacyHash {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;

        impl Visitor<'_> for V {
            type Value = LegacyHash;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bcrypt modular-crypt string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<LegacyHash, E> {
                LegacyHash::parse(v).ok_or_else(|| E::custom("invalid legacy bcrypt hash"))
            }
        }

        d.deserialize_str(V)
    }
}

/// The password check of `POST /legacy/login` (SPEC §9.6 step 2): one bcrypt of the request's
/// password (raw bytes as typed, no normalization) against `record`'s `legacy_hash`, or against
/// the dummy hash when `record` is `None`, is not `legacy-bcrypt`, or has no hash; then
/// `digest_ok & is_legacy & active`, combined with `subtle` (module docs). Returns the user on
/// success. Shared by [`crate::Server::legacy_login`] and the WASM helpers (D-042).
///
/// # Errors
/// The uniform `401` ([`AuthFault::LegacyRejected`]) for a wrong password, an unknown user, a
/// record that is not `legacy-bcrypt` or not active; `500` if the fake salt cannot be computed.
pub fn verify_legacy_login(
    config: &ServerConfig,
    secret: &ServerSecret,
    username: &NormalizedUsername,
    req: &LegacyLoginRequest,
    record: Option<&UserRecord>,
) -> Result<UserId, ServerError> {
    let dummy = LegacyHash::dummy(
        config.legacy_dummy_cost(),
        *secret.fake_salt(username)?.as_bytes(),
    );
    let (hash, is_legacy, active) = match record {
        Some(r) => match (&r.mode, &r.legacy_hash) {
            (RecordMode::LegacyBcrypt, Some(h)) => (h, Choice::from(1), r.status.is_active()),
            _ => (&dummy, Choice::from(0), r.status.is_active()),
        },
        None => (&dummy, Choice::from(0), Choice::from(0)),
    };
    let accepted = hash.matches(req.password.as_bytes()) & is_legacy & active;
    match record {
        Some(r) if bool::from(accepted) => Ok(r.user_id),
        _ => Err(AuthFault::LegacyRejected.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// OpenBSD / bcrypt-crate test vector: "correctbatteryhorsestapler" at cost 4.
    const VECTOR: &str = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";

    #[test]
    fn parse_round_trips_and_is_strict() {
        let h = LegacyHash::parse(VECTOR).unwrap();
        assert_eq!(h.to_mcf(), VECTOR);
        assert_eq!(h.cost(), 4);
        assert_eq!(h.variant(), BcryptVariant::TwoB);
        for v in ["2a", "2y"] {
            let s = VECTOR.replacen("2b", v, 1);
            assert_eq!(LegacyHash::parse(&s).unwrap().to_mcf(), s);
        }
        let mut bad = vec![
            VECTOR.replacen("2b", "2x", 1),
            VECTOR.replacen("$2b$", "$2$a", 1),
            VECTOR.replacen("$04$", "$03$", 1),
            VECTOR.replacen("$04$", "$17$", 1),
            VECTOR.replacen("$04$", "$4a$", 1),
            VECTOR[..59].to_owned(),
            format!("{VECTOR}a"),
            VECTOR.replacen('E', "+", 1),
            VECTOR.replacen('E', "é", 1),
            String::new(),
        ];
        // Non-canonical trailing bits: the digest's last char carries 2 unused bits ('e' = 32
        // has them clear, 'f' = 33 does not); the salt's last char carries 4 ('O' = 16 vs 'P').
        let mut b = VECTOR.as_bytes().to_vec();
        b[59] = b'f';
        bad.push(String::from_utf8(b).unwrap());
        let mut b = VECTOR.as_bytes().to_vec();
        b[28] = b'P';
        bad.push(String::from_utf8(b).unwrap());
        for s in &bad {
            assert!(LegacyHash::parse(s).is_none(), "{s:?}");
        }
    }

    #[test]
    fn alphabet_round_trips() {
        for v in 0u8..64 {
            assert_eq!(b64_value(b64_char(v)), i32::from(v));
        }
        let valid: Vec<u8> = (0u8..=255).filter(|&c| b64_value(c) >= 0).collect();
        assert_eq!(
            valid,
            b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        );
    }

    #[test]
    fn matches_the_vector_and_nothing_else() {
        let h = LegacyHash::parse(VECTOR).unwrap();
        assert!(bool::from(h.matches(b"correctbatteryhorsestapler")));
        assert!(!bool::from(h.matches(b"correctbatteryhorsestaple")));
        assert!(!bool::from(h.matches(b"")));
        // Two more published vectors ($2a$ from an online tool and from Node).
        let a = LegacyHash::parse("$2a$04$UuTkLRZZ6QofpDOlMz32MuuxEHA43WOemOYHPz6.SjsVsyO1tDU96");
        assert!(bool::from(a.unwrap().matches(b"password")));
        let n = LegacyHash::parse("$2a$04$n4Uy0eSnMfvnESYL.bLwuuj0U/ETSsoTpRT9GVk5bektyVVa5xnIi");
        assert!(bool::from(
            n.unwrap().matches(b"correctbatteryhorsestapler")
        ));
    }

    #[test]
    fn truncates_at_72_bytes() {
        // Same as the crate: a password longer than 72 bytes is cut, without its NUL.
        let long = [b'a'; 100];
        let h = LegacyHash::dummy(4, [7; 16]);
        let mut full = LegacyHash::dummy(4, [7; 16]);
        let out = bcrypt::bcrypt(4, [7; 16], &long[..72]);
        full.digest.copy_from_slice(&out[..23]);
        assert!(bool::from(full.matches(&long)));
        assert!(bool::from(full.matches(&long[..72])));
        assert!(!bool::from(full.matches(&long[..71])));
        assert!(!bool::from(h.matches(&long)));
    }

    #[test]
    fn digest_is_what_the_client_recomputes() {
        // SPEC §9.6: `h_bytes` (the stored digest) = bcrypt of the password as typed, so a
        // wrapped key derived from either is the same.
        let h = LegacyHash::parse(VECTOR).unwrap();
        let client = bcrypt_digest(b"correctbatteryhorsestapler", h.cost(), h.salt()).unwrap();
        assert!(bool::from(client.ct_eq_bytes(h.digest())));
        // Same for the $2a$ vectors.
        let a = LegacyHash::parse("$2a$04$UuTkLRZZ6QofpDOlMz32MuuxEHA43WOemOYHPz6.SjsVsyO1tDU96")
            .unwrap();
        assert!(bool::from(
            bcrypt_digest(b"password", 4, a.salt())
                .unwrap()
                .ct_eq_bytes(a.digest())
        ));
    }

    #[test]
    fn debug_is_redacted() {
        let h = LegacyHash::parse(VECTOR).unwrap();
        let d = format!("{h:?}");
        assert_eq!(d, "LegacyHash($2b$04$<redacted>)");
        assert!(!d.contains("EGdr"));
    }
}
