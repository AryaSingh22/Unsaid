//! KDF parameters and the accepted parameter window (SPEC §6, D-022).

use std::borrow::Cow;
use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::Error;

/// The password KDF. v1 accepts only Argon2id: only the JSON string `"argon2id"` deserializes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum KdfAlgorithm {
    /// Argon2id, RFC 9106 (SPEC §4).
    #[serde(rename = "argon2id")]
    Argon2id,
}

// Hand-written so that only a string is accepted: serde's derive would also take the externally
// tagged map form of a unit variant (`{"argon2id":null}`), a second encoding of the same value
// (R1 I2; D-033 (2): `alg` must be `"argon2id"`).
impl<'de> Deserialize<'de> for KdfAlgorithm {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        const VARIANTS: &[&str] = &["argon2id"];

        struct AlgVisitor;

        impl Visitor<'_> for AlgVisitor {
            type Value = KdfAlgorithm;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("the string \"argon2id\"")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<KdfAlgorithm, E> {
                match v {
                    "argon2id" => Ok(KdfAlgorithm::Argon2id),
                    other => Err(E::unknown_variant(other, VARIANTS)),
                }
            }
        }

        deserializer.deserialize_str(AlgVisitor)
    }
}

/// The `kdf` object stored per record and sent in `login/start` and `new` payloads (SPEC §7):
/// `{"alg":"argon2id","m_kib":19456,"t":2,"p":1}`.
///
/// Deserialization is strict about shape (only a JSON object; unknown, missing or duplicate
/// fields and non-`u32` numbers are errors) but does **not** check the window: every receiver
/// must call [`KdfWindow::check`] before using the parameters (SPEC §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct KdfParams {
    /// Algorithm; always [`KdfAlgorithm::Argon2id`] in v1.
    pub alg: KdfAlgorithm,
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Time cost (passes).
    pub t: u32,
    /// Parallelism (lanes).
    pub p: u32,
}

impl KdfParams {
    /// `kdf_v1`, the OWASP baseline: 19 MiB, 2 passes, 1 lane (SPEC §6).
    pub const V1: Self = Self {
        alg: KdfAlgorithm::Argon2id,
        m_kib: 19456,
        t: 2,
        p: 1,
    };

    /// Each cost is ≥ the matching cost of `other`. The server uses it to decide whether a
    /// record's parameters are older than its current default (SPEC §9.5, D-053).
    pub const fn all_at_least(&self, other: &Self) -> bool {
        self.m_kib >= other.m_kib && self.t >= other.t && self.p >= other.p
    }
}

// Hand-written so that only a map is accepted: serde's derive would also take a sequence
// (`["argon2id",19456,2,1]`), a wrong type under SPEC §8.5.
impl<'de> Deserialize<'de> for KdfParams {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        const FIELDS: &[&str] = &["alg", "m_kib", "t", "p"];

        struct ParamsVisitor;

        impl<'de> Visitor<'de> for ParamsVisitor {
            type Value = KdfParams;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a kdf object {alg, m_kib, t, p}")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<KdfParams, A::Error> {
                fn set<T, E: de::Error>(
                    slot: &mut Option<T>,
                    v: T,
                    name: &'static str,
                ) -> Result<(), E> {
                    if slot.replace(v).is_some() {
                        return Err(E::duplicate_field(name));
                    }
                    Ok(())
                }
                let (mut alg, mut m_kib, mut t, mut p) = (None, None, None, None);
                while let Some(key) = map.next_key::<Cow<'_, str>>()? {
                    match key.as_ref() {
                        "alg" => set(&mut alg, map.next_value()?, "alg")?,
                        "m_kib" => set(&mut m_kib, map.next_value()?, "m_kib")?,
                        "t" => set(&mut t, map.next_value()?, "t")?,
                        "p" => set(&mut p, map.next_value()?, "p")?,
                        other => return Err(de::Error::unknown_field(other, FIELDS)),
                    }
                }
                Ok(KdfParams {
                    alg: alg.ok_or_else(|| de::Error::missing_field("alg"))?,
                    m_kib: m_kib.ok_or_else(|| de::Error::missing_field("m_kib"))?,
                    t: t.ok_or_else(|| de::Error::missing_field("t"))?,
                    p: p.ok_or_else(|| de::Error::missing_field("p"))?,
                })
            }
        }

        deserializer.deserialize_map(ParamsVisitor)
    }
}

/// `kdf_v1`, the default parameters for new records: [`KdfParams::V1`] (SPEC §6).
///
/// New defaults are added as new functions (`kdf_v2`, …) and reach existing records only through
/// the upgrade flow (SPEC §9.5); the parameters of every record are stored with it.
pub const fn kdf_v1() -> KdfParams {
    KdfParams::V1
}

impl Default for KdfParams {
    /// [`kdf_v1`].
    fn default() -> Self {
        kdf_v1()
    }
}

/// The accepted KDF parameter window (SPEC §6, D-022).
///
/// The client checks every `kdf` it receives (login/start, change/start, upgrade offers) and the
/// server checks every `new` payload. Outside the window the client aborts without deriving or
/// sending anything, and the server answers `400 invalid_request`.
///
/// The floor is built in ([`KdfWindow::FLOOR`]); the ceiling is build-time configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfWindow {
    ceiling: KdfParams,
}

impl KdfWindow {
    /// `kdf_floor`: `m_kib ≥ 19456, t ≥ 2, p ≥ 1`. Stays at the oldest still-accepted
    /// parameters when the default is raised, so old records can still log in and upgrade.
    pub const FLOOR: KdfParams = KdfParams::V1;

    /// Default `kdf_ceiling`: `m_kib ≤ 262144` (256 MiB), `t ≤ 10`, `p ≤ 4`.
    pub const DEFAULT_CEILING: KdfParams = KdfParams {
        alg: KdfAlgorithm::Argon2id,
        m_kib: 262_144,
        t: 10,
        p: 4,
    };

    /// The window with the default ceiling.
    pub const DEFAULT: Self = Self {
        ceiling: Self::DEFAULT_CEILING,
    };

    /// Argon2's largest parallelism, `2²⁴ − 1` lanes (RFC 9106 §3.1).
    pub const MAX_P: u32 = (1 << 24) - 1;

    /// A window with a configured ceiling. Fails if any ceiling cost is below the floor, or if
    /// the ceiling's `p` is above Argon2's maximum ([`Self::MAX_P`]) (R1 M4).
    pub const fn with_ceiling(ceiling: KdfParams) -> Result<Self, Error> {
        if !ceiling.all_at_least(&Self::FLOOR) || ceiling.p > Self::MAX_P {
            return Err(Error::InvalidKdfWindow);
        }
        Ok(Self { ceiling })
    }

    /// The configured ceiling.
    pub const fn ceiling(&self) -> &KdfParams {
        &self.ceiling
    }

    /// Accepts `params` iff `alg` is Argon2id, every cost lies within `[FLOOR, ceiling]`, and
    /// Argon2 can run them: `m_kib ≥ 8·p` (RFC 9106 §3.1; R1 M4). Without the last rule a
    /// configured ceiling with a large `p` would admit records that fail every later login.
    pub const fn check(&self, params: &KdfParams) -> Result<(), Error> {
        // `alg` has one variant today; the match keeps this check honest when one is added.
        match params.alg {
            KdfAlgorithm::Argon2id => {}
        }
        // In u64, so `8·p` cannot overflow.
        let runnable = params.m_kib as u64 >= 8 * params.p as u64;
        if runnable && params.all_at_least(&Self::FLOOR) && self.ceiling.all_at_least(params) {
            Ok(())
        } else {
            Err(Error::KdfParamsOutOfWindow)
        }
    }
}

impl Default for KdfWindow {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(m_kib: u32, t: u32, p: u32) -> KdfParams {
        KdfParams {
            alg: KdfAlgorithm::Argon2id,
            m_kib,
            t,
            p,
        }
    }

    #[test]
    fn window_edges() {
        let w = KdfWindow::DEFAULT;
        assert_eq!(w.check(&KdfParams::V1), Ok(()));
        assert_eq!(w.check(&KdfWindow::DEFAULT_CEILING), Ok(()));
        assert_eq!(w.check(&params(65_536, 3, 4)), Ok(()));
        for bad in [
            params(19_455, 2, 1),
            params(19_456, 1, 1),
            params(19_456, 2, 0),
            params(262_145, 2, 1),
            params(19_456, 11, 1),
            params(19_456, 2, 5),
            params(0, 0, 0),
            params(u32::MAX, u32::MAX, u32::MAX),
        ] {
            assert_eq!(w.check(&bad), Err(Error::KdfParamsOutOfWindow), "{bad:?}");
        }
    }

    #[test]
    fn configured_ceiling() {
        let w = KdfWindow::with_ceiling(params(65_536, 3, 2)).unwrap();
        assert_eq!(w.check(&params(65_536, 3, 2)), Ok(()));
        assert_eq!(
            w.check(&params(65_537, 3, 2)),
            Err(Error::KdfParamsOutOfWindow)
        );
        assert_eq!(
            KdfWindow::with_ceiling(KdfParams::V1)
                .unwrap()
                .check(&KdfParams::V1),
            Ok(())
        );
        for bad in [
            params(19_455, 10, 4),
            params(262_144, 1, 4),
            params(262_144, 10, 0),
        ] {
            assert_eq!(KdfWindow::with_ceiling(bad), Err(Error::InvalidKdfWindow));
        }
    }

    // R1 M4: Argon2 needs m_kib ≥ 8·p, and p ≤ 2²⁴ − 1.
    #[test]
    fn window_rejects_parameters_argon2_cannot_run() {
        let max_p = KdfWindow::MAX_P;
        assert_eq!(max_p, 16_777_215);
        let wide = KdfWindow::with_ceiling(params(u32::MAX, 10, max_p)).unwrap();
        // 8 · 2432 = 19456: the edge.
        assert_eq!(wide.check(&params(19_456, 2, 2_432)), Ok(()));
        assert_eq!(
            wide.check(&params(19_456, 2, 2_433)),
            Err(Error::KdfParamsOutOfWindow)
        );
        assert_eq!(
            wide.check(&params(19_456, 2, 4_096)),
            Err(Error::KdfParamsOutOfWindow)
        );
        let m = 8 * max_p;
        assert_eq!(wide.check(&params(m, 2, max_p)), Ok(()));
        assert_eq!(
            wide.check(&params(m - 1, 2, max_p)),
            Err(Error::KdfParamsOutOfWindow)
        );
        assert_eq!(
            wide.check(&params(u32::MAX, 2, max_p)),
            Ok(()),
            "u32::MAX ≥ 8·(2²⁴ − 1), computed without overflow"
        );
        // The ceiling's p is capped at Argon2's maximum.
        assert_eq!(
            KdfWindow::with_ceiling(params(u32::MAX, 10, max_p + 1)),
            Err(Error::InvalidKdfWindow)
        );
        assert_eq!(
            KdfWindow::with_ceiling(params(u32::MAX, 10, u32::MAX)),
            Err(Error::InvalidKdfWindow)
        );
    }

    #[test]
    fn kdf_v1_is_the_default_and_the_floor() {
        assert_eq!(kdf_v1(), KdfParams::V1);
        assert_eq!(KdfParams::default(), kdf_v1());
        assert_eq!(kdf_v1(), params(19_456, 2, 1));
        assert_eq!(KdfWindow::FLOOR, kdf_v1());
        assert_eq!(KdfWindow::DEFAULT.check(&kdf_v1()), Ok(()));
    }

    #[test]
    fn json_shape() {
        let json = r#"{"alg":"argon2id","m_kib":19456,"t":2,"p":1}"#;
        assert_eq!(
            serde_json::from_str::<KdfParams>(json).unwrap(),
            KdfParams::V1
        );
        assert_eq!(serde_json::to_string(&KdfParams::V1).unwrap(), json);
    }

    #[test]
    fn alg_accepts_only_the_string() {
        assert_eq!(
            serde_json::from_str::<KdfAlgorithm>(r#""argon2id""#).unwrap(),
            KdfAlgorithm::Argon2id
        );
        assert_eq!(
            serde_json::to_string(&KdfAlgorithm::Argon2id).unwrap(),
            r#""argon2id""#
        );
        for bad in [r#"{"argon2id":null}"#, r#""argon2i""#, r#"0"#, r#"null"#] {
            assert!(serde_json::from_str::<KdfAlgorithm>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn json_rejects_bad_shapes() {
        for bad in [
            r#"{"alg":"argon2i","m_kib":19456,"t":2,"p":1}"#,
            r#"{"alg":"Argon2id","m_kib":19456,"t":2,"p":1}"#,
            // serde's derived enum decoder also took the map form of a unit variant (R1 I2).
            r#"{"alg":{"argon2id":null},"m_kib":19456,"t":2,"p":1}"#,
            r#"{"alg":{"argon2id":[]},"m_kib":19456,"t":2,"p":1}"#,
            r#"{"alg":["argon2id"],"m_kib":19456,"t":2,"p":1}"#,
            r#"{"alg":null,"m_kib":19456,"t":2,"p":1}"#,
            r#"{"alg":0,"m_kib":19456,"t":2,"p":1}"#,
            r#"{"alg":"argon2id","m_kib":19456,"t":2}"#,
            r#"{"alg":"argon2id","m_kib":19456,"t":2,"p":1,"x":0}"#,
            r#"{"alg":"argon2id","m_kib":19456,"t":2,"p":1,"p":4}"#,
            r#"{"alg":"argon2id","m_kib":-1,"t":2,"p":1}"#,
            r#"{"alg":"argon2id","m_kib":19456.5,"t":2,"p":1}"#,
            r#"{"alg":"argon2id","m_kib":4294967296,"t":2,"p":1}"#,
            r#"{"alg":"argon2id","m_kib":"19456","t":2,"p":1}"#,
            r#"[]"#,
            r#"["argon2id",19456,2,1]"#,
            r#"null"#,
        ] {
            assert!(serde_json::from_str::<KdfParams>(bad).is_err(), "{bad}");
        }
    }
}
