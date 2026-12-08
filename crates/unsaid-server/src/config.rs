//! Deployment configuration (SPEC §6, §8.1, §8.4, §13.3).

use unsaid_core::{KdfParams, KdfWindow, WEB_UNBOUND, kdf_v1};

use crate::legacy::{DEFAULT_LEGACY_DUMMY_COST, LEGACY_BCRYPT_MAX_COST, LEGACY_BCRYPT_MIN_COST};
use crate::wrap::DEFAULT_WRAP_MAX_AGE_SECS;

/// Challenge lifetime: 60 seconds (SPEC §8.4).
pub const DEFAULT_CHALLENGE_TTL_SECS: u64 = 60;

/// Prefix of an origin binding: `b"origin:" || origin` (SPEC §13.3).
const ORIGIN_PREFIX: &str = "origin:";

/// A configuration value is invalid. Data-free, like every error of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// `realm` is empty or does not fit a `u32` length (SPEC §8.1).
    #[error("invalid realm")]
    InvalidRealm,
    /// `expected_origin` is not an ASCII-serialized origin `scheme://host[:port]` in lowercase
    /// without a trailing slash (SPEC §13.3).
    #[error("invalid expected origin")]
    InvalidOrigin,
    /// The default `kdf` for new records and the fake template is outside the KDF window
    /// (SPEC §6, §10.2).
    #[error("default kdf outside the window")]
    DefaultKdfOutsideWindow,
    /// The challenge TTL is zero.
    #[error("invalid challenge ttl")]
    InvalidChallengeTtl,
    /// A per-IP rate has a zero capacity or period (SPEC §10.4).
    #[error("invalid per-ip rate")]
    InvalidIpRate,
    /// The legacy dummy bcrypt cost is outside `4..=16` (SPEC §9.6, D-054).
    #[error("invalid legacy bcrypt cost")]
    InvalidLegacyCost,
    /// The wrap upgrade period is zero (SPEC §9.6, D-055).
    #[error("invalid wrap max age")]
    InvalidWrapMaxAge,
}

/// Server configuration.
///
/// Built with [`ServerConfig::new`] and adjusted with the `with_*` methods, each of which checks
/// its value, so a `ServerConfig` is always valid.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    realm: Vec<u8>,
    origin_binding: Vec<u8>,
    require_origin_binding: bool,
    kdf_window: KdfWindow,
    default_kdf: KdfParams,
    challenge_ttl_secs: u64,
    legacy_dummy_cost: u32,
    wrap_max_age_secs: u64,
}

impl ServerConfig {
    /// A configuration for `realm` (the deployment's permanent `REALM`, SPEC §8.1) and
    /// `expected_origin` (SPEC §13.3, e.g. `https://example.com`).
    ///
    /// Defaults: `require_origin_binding = false`, [`KdfWindow::DEFAULT`], default `kdf` =
    /// [`kdf_v1`], challenge TTL [`DEFAULT_CHALLENGE_TTL_SECS`], legacy dummy cost
    /// [`DEFAULT_LEGACY_DUMMY_COST`], wrap upgrade period [`DEFAULT_WRAP_MAX_AGE_SECS`].
    ///
    /// # Errors
    /// [`ConfigError::InvalidRealm`], [`ConfigError::InvalidOrigin`].
    pub fn new(realm: &[u8], expected_origin: &str) -> Result<Self, ConfigError> {
        if realm.is_empty() || u32::try_from(realm.len()).is_err() {
            return Err(ConfigError::InvalidRealm);
        }
        if !is_serialized_origin(expected_origin) {
            return Err(ConfigError::InvalidOrigin);
        }
        let mut origin_binding = Vec::with_capacity(ORIGIN_PREFIX.len() + expected_origin.len());
        origin_binding.extend_from_slice(ORIGIN_PREFIX.as_bytes());
        origin_binding.extend_from_slice(expected_origin.as_bytes());
        Ok(Self {
            realm: realm.to_vec(),
            origin_binding,
            require_origin_binding: false,
            kdf_window: KdfWindow::DEFAULT,
            default_kdf: kdf_v1(),
            challenge_ttl_secs: DEFAULT_CHALLENGE_TTL_SECS,
            legacy_dummy_cost: DEFAULT_LEGACY_DUMMY_COST,
            wrap_max_age_secs: DEFAULT_WRAP_MAX_AGE_SECS,
        })
    }

    /// Sets `require_origin_binding` (SPEC §13.3): when true, only `origin:<expected_origin>`
    /// is accepted; an absent binding or `web-unbound` is the uniform 401.
    #[must_use]
    pub const fn with_require_origin_binding(mut self, require: bool) -> Self {
        self.require_origin_binding = require;
        self
    }

    /// Sets the KDF window that `register` (and later change/upgrade) applies to `new.kdf`.
    ///
    /// # Errors
    /// [`ConfigError::DefaultKdfOutsideWindow`] if the current default `kdf` falls outside it.
    pub fn with_kdf_window(mut self, window: KdfWindow) -> Result<Self, ConfigError> {
        window
            .check(&self.default_kdf)
            .map_err(|_| ConfigError::DefaultKdfOutsideWindow)?;
        self.kdf_window = window;
        Ok(self)
    }

    /// Sets the current default `kdf`, which the fake template of unknown users shows
    /// (SPEC §10.2).
    ///
    /// # Errors
    /// [`ConfigError::DefaultKdfOutsideWindow`].
    pub fn with_default_kdf(mut self, kdf: KdfParams) -> Result<Self, ConfigError> {
        self.kdf_window
            .check(&kdf)
            .map_err(|_| ConfigError::DefaultKdfOutsideWindow)?;
        self.default_kdf = kdf;
        Ok(self)
    }

    /// Sets the challenge lifetime in seconds (SPEC §8.4: 60).
    ///
    /// # Errors
    /// [`ConfigError::InvalidChallengeTtl`] if `secs` is zero.
    pub fn with_challenge_ttl_secs(mut self, secs: u64) -> Result<Self, ConfigError> {
        if secs == 0 {
            return Err(ConfigError::InvalidChallengeTtl);
        }
        self.challenge_ttl_secs = secs;
        Ok(self)
    }

    /// Sets the bcrypt cost of the dummy hash that `legacy/login` checks unknown and
    /// non-legacy usernames against (SPEC §9.6 step 2: "same cost"). Set it to the cost of the
    /// imported legacy hashes.
    ///
    /// # Errors
    /// [`ConfigError::InvalidLegacyCost`] outside `4..=16` (D-054).
    pub fn with_legacy_dummy_cost(mut self, cost: u32) -> Result<Self, ConfigError> {
        if !(LEGACY_BCRYPT_MIN_COST..=LEGACY_BCRYPT_MAX_COST).contains(&cost) {
            return Err(ConfigError::InvalidLegacyCost);
        }
        self.legacy_dummy_cost = cost;
        Ok(self)
    }

    /// The bcrypt cost of the `legacy/login` dummy hash.
    pub const fn legacy_dummy_cost(&self) -> u32 {
        self.legacy_dummy_cost
    }

    /// Sets how long a `schnorr-bcrypt-wrap-v1` record may wait for its upgrade to `schnorr-v1`,
    /// counted from when `tools/migrate-bcrypt` wrapped it (SPEC §9.6: "configurable period
    /// (default 180 days)"). Past it the record fails every proof and its owner must reset.
    ///
    /// # Errors
    /// [`ConfigError::InvalidWrapMaxAge`] if `secs` is zero.
    pub fn with_wrap_max_age_secs(mut self, secs: u64) -> Result<Self, ConfigError> {
        if secs == 0 {
            return Err(ConfigError::InvalidWrapMaxAge);
        }
        self.wrap_max_age_secs = secs;
        Ok(self)
    }

    /// The wrap upgrade period in seconds.
    pub const fn wrap_max_age_secs(&self) -> u64 {
        self.wrap_max_age_secs
    }

    /// The realm.
    pub fn realm(&self) -> &[u8] {
        &self.realm
    }

    /// `b"origin:" || expected_origin`, the only origin binding accepted (SPEC §13.3).
    pub fn origin_binding(&self) -> &[u8] {
        &self.origin_binding
    }

    /// Whether an origin binding is required.
    pub const fn require_origin_binding(&self) -> bool {
        self.require_origin_binding
    }

    /// The KDF window.
    pub const fn kdf_window(&self) -> &KdfWindow {
        &self.kdf_window
    }

    /// The current default `kdf`.
    pub const fn default_kdf(&self) -> &KdfParams {
        &self.default_kdf
    }

    /// The challenge lifetime in seconds.
    pub const fn challenge_ttl_secs(&self) -> u64 {
        self.challenge_ttl_secs
    }

    /// The client binding to put in the transcript for a request's `client_binding` field, or
    /// `None` if it is not in the accepted set (SPEC §13.3, D-021).
    ///
    /// Accepted: exactly `origin:<expected_origin>`; or absent / `web-unbound` when
    /// `require_origin_binding` is false. The returned bytes are always the server's own copy,
    /// never the request's, so a request-supplied value never reaches the transcript unchecked.
    pub fn accept_client_binding(&self, given: Option<&str>) -> Option<&[u8]> {
        match given {
            Some(b) if b.as_bytes() == self.origin_binding.as_slice() => Some(&self.origin_binding),
            None if !self.require_origin_binding => Some(WEB_UNBOUND),
            Some(b) if b.as_bytes() == WEB_UNBOUND && !self.require_origin_binding => {
                Some(WEB_UNBOUND)
            }
            _ => None,
        }
    }
}

/// `scheme://host[:port]` as the HTML Standard serializes it: ASCII, lowercase, no path, no
/// trailing slash, no userinfo, no whitespace (SPEC §13.3). A structural check only; the operator
/// supplies the value.
fn is_serialized_origin(origin: &str) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    let scheme_ok = scheme
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b));
    let authority_ok = !authority.is_empty()
        && authority
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase() && !b"/?#@\\".contains(&b));
    scheme_ok && authority_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ServerConfig {
        ServerConfig::new(b"example.com", "https://example.com").unwrap()
    }

    #[test]
    fn origins() {
        for good in [
            "https://example.com",
            "http://localhost:3000",
            "https://[::1]:8443",
            "chrome-extension://abcdef",
        ] {
            assert!(ServerConfig::new(b"r", good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "example.com",
            "https://",
            "https://example.com/",
            "https://Example.com",
            "HTTPS://example.com",
            "https://example.com/path",
            "https://user@example.com",
            "https://exa mple.com",
            "https://example.com?x",
            "://example.com",
        ] {
            assert_eq!(
                ServerConfig::new(b"r", bad).unwrap_err(),
                ConfigError::InvalidOrigin,
                "{bad}"
            );
        }
        assert_eq!(
            ServerConfig::new(b"", "https://example.com").unwrap_err(),
            ConfigError::InvalidRealm
        );
    }

    #[test]
    fn binding_accept_set() {
        let open = cfg();
        assert_eq!(open.accept_client_binding(None), Some(WEB_UNBOUND));
        assert_eq!(
            open.accept_client_binding(Some("web-unbound")),
            Some(WEB_UNBOUND)
        );
        assert_eq!(
            open.accept_client_binding(Some("origin:https://example.com")),
            Some(&b"origin:https://example.com"[..])
        );
        let strict = cfg().with_require_origin_binding(true);
        assert_eq!(strict.accept_client_binding(None), None);
        assert_eq!(strict.accept_client_binding(Some("web-unbound")), None);
        assert_eq!(
            strict.accept_client_binding(Some("origin:https://example.com")),
            Some(&b"origin:https://example.com"[..])
        );
        // Another origin, or a near miss, is never accepted, whatever the flag says.
        for c in [&open, &strict] {
            for bad in [
                "origin:https://evil.example",
                "origin:https://example.com/",
                "origin:https://EXAMPLE.com",
                "origin:http://example.com",
                "https://example.com",
                "",
                "web-unbound ",
                "Web-Unbound",
            ] {
                assert_eq!(c.accept_client_binding(Some(bad)), None, "{bad}");
            }
        }
    }

    #[test]
    fn kdf_settings_stay_inside_the_window() {
        let mut low = kdf_v1();
        low.t = 1;
        assert_eq!(
            cfg().with_default_kdf(low).unwrap_err(),
            ConfigError::DefaultKdfOutsideWindow
        );
        let mut high = kdf_v1();
        high.t = 3;
        let c = cfg().with_default_kdf(high).unwrap();
        assert_eq!(c.default_kdf(), &high);
        let narrow = KdfWindow::with_ceiling(kdf_v1()).unwrap();
        assert_eq!(
            c.with_kdf_window(narrow).unwrap_err(),
            ConfigError::DefaultKdfOutsideWindow
        );
        assert_eq!(
            cfg().with_challenge_ttl_secs(0).unwrap_err(),
            ConfigError::InvalidChallengeTtl
        );
        assert_eq!(cfg().wrap_max_age_secs(), 180 * 86_400);
        assert_eq!(
            cfg().with_wrap_max_age_secs(0).unwrap_err(),
            ConfigError::InvalidWrapMaxAge
        );
        assert_eq!(
            cfg()
                .with_wrap_max_age_secs(60)
                .unwrap()
                .wrap_max_age_secs(),
            60
        );
    }
}
