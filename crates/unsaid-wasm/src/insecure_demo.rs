//! **Attack lab only** (feature `insecure-demo`, SPEC §14 panel 4, D-072).
//!
//! In this build every [`crate::prove`] uses one fixed nonce (`unsaid_core::insecure_demo`), and
//! two exports exist that a release build must never have:
//!
//! - [`insecure_demo_warning`] (`insecureDemoWarning`): the banner text. The lab shows it whenever
//!   this build is loaded; its marker [`INSECURE_DEMO_MARKER`] is also what
//!   `tools/check-release-wasm.mjs` looks for in release artifacts.
//! - [`insecure_demo_recover_key`] (`insecureDemoRecoverKey`): `x` from two logins that reused
//!   the nonce, as a [`KeyPair`] handle. `x` stays in WASM like any derived key; only `X` has a
//!   getter, so the lab shows that the recovered key matches the victim's `X` without showing
//!   `x` (CLAUDE.md rule 3).
//!
//! The build is made by `scripts/build-insecure-demo.sh` (dev profile with debug assertions, the
//! `--cfg unsaid_insecure_demo` opt-in) into `pkg/insecure-demo`, which only the demo loads.

use serde::Deserialize;
use unsaid_core::{
    ChallengeId, Commitment, Nonce, ProofContext, PublicKey, Purpose, Response, WEB_UNBOUND,
};
use wasm_bindgen::prelude::wasm_bindgen;

use crate::client::{KeyPair, parse_mode};
use crate::error::WasmError;

/// The marker in [`insecure_demo_warning`]'s text. A release artifact containing it, or any
/// export named `insecure…`, fails CI (`tools/check-release-wasm.mjs`).
pub const INSECURE_DEMO_MARKER: &str = "UNSAID-INSECURE-DEMO-BUILD";

/// The banner text of an `insecure-demo` build.
const WARNING: &str = "UNSAID-INSECURE-DEMO-BUILD: this WebAssembly build reuses one fixed Schnorr \
nonce for every proof, so any two logins reveal the secret key. For the attack lab only; never \
deploy it.";

/// The warning the lab shows whenever this build is loaded. It starts with
/// [`INSECURE_DEMO_MARKER`].
#[wasm_bindgen(js_name = insecureDemoWarning)]
pub fn insecure_demo_warning() -> String {
    WARNING.to_owned()
}

/// One captured login: the `login/start` answer's `challenge_id` and `nonce`, and the
/// `login/finish` body's `commitment` and `response` (SPEC §8.4). All public.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    challenge_id: ChallengeId,
    nonce: Nonce,
    commitment: Commitment,
    response: Response,
}

/// Parses a capture strictly: a JSON object with exactly the four fields, each through its core
/// decoder.
fn parse_capture(json: &str) -> Result<Capture, WasmError> {
    if !json.trim_start().starts_with('{') {
        return Err(WasmError::invalid_argument("capture is not a JSON object"));
    }
    serde_json::from_str(json)
        .map_err(|_| WasmError::invalid_argument("capture is not a strict capture object"))
}

/// Recovers the key of `username` from two of its plain-web logins that reused a nonce
/// (`x = (s₁ − s₂) / (c₁ − c₂)`, SPEC §14 panel 4).
///
/// - `realm`, `username`, `mode`: the logins' public statement, as for [`crate::prove`].
/// - `first`, `second`: JSON `{"challenge_id","nonce","commitment","response"}`, base64url.
/// - `public_key`: the victim's `X` (base64url), which the challenges are computed over.
///
/// Returns a [`KeyPair`] that [`crate::prove`] accepts: the attacker logs in with it.
///
/// Throws `UnsaidError`: `invalid_proof` (the commitments differ, the logins are the same, or the
/// result is not `X`'s key), `invalid_argument`, `invalid_encoding`, or a username code.
#[wasm_bindgen(js_name = insecureDemoRecoverKey)]
pub fn insecure_demo_recover_key(
    realm: &str,
    username: &str,
    mode: &str,
    first: &str,
    second: &str,
    public_key: &str,
) -> Result<KeyPair, WasmError> {
    let username = unsaid_core::normalize_username(username)?;
    let mode = parse_mode(mode)?;
    let pk = PublicKey::from_base64(public_key)?;
    let (a, b) = (parse_capture(first)?, parse_capture(second)?);
    let ctx = |c: &Capture| {
        ProofContext::new(
            Purpose::Login,
            realm.as_bytes(),
            &username,
            mode,
            WEB_UNBOUND,
            c.challenge_id,
            c.nonce,
        )
    };
    let (ctx_a, ctx_b) = (ctx(&a)?, ctx(&b)?);
    let proof_a = unsaid_core::Proof::new(a.commitment, a.response);
    let proof_b = unsaid_core::Proof::new(b.commitment, b.response);
    let sk = unsaid_core::insecure_demo::recover_secret_key(
        (&ctx_a, &proof_a),
        (&ctx_b, &proof_b),
        &pk,
    )?;
    Ok(KeyPair::from_parts(sk, pk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{derive_keypair, normalize_password, prove};

    const REALM: &str = "example.com";
    const KDF: &str = r#"{"alg":"argon2id","m_kib":19456,"t":2,"p":1}"#;
    const SALT: &str = "AQIDBAUGBwgJCgsMDQ4PEA";
    const CID1: &str = "ICEiIyQlJicoKSorLC0uLw";
    const CID2: &str = "MDEyMzQ1Njc4OTo7PD0-Pw";
    const CID3: &str = "QEFCQ0RFRkdISUpLTE1OTw";
    const NONCE: &str = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8";

    fn capture(key: &KeyPair, cid: &str) -> String {
        let p = prove(
            key,
            "login",
            None,
            REALM,
            "Alice",
            "schnorr-v1",
            None,
            cid,
            NONCE,
        )
        .unwrap();
        format!(
            r#"{{"challenge_id":"{cid}","nonce":"{NONCE}","commitment":"{}","response":"{}"}}"#,
            p.commitment(),
            p.response()
        )
    }

    #[test]
    fn the_warning_carries_the_marker() {
        assert!(insecure_demo_warning().starts_with(INSECURE_DEMO_MARKER));
    }

    #[test]
    fn two_logins_give_the_victims_key() {
        let pw = normalize_password("a long random password nobody guesses".to_owned()).unwrap();
        let victim = derive_keypair(&pw, REALM, "Alice", SALT, KDF, None).unwrap();
        let (a, b) = (capture(&victim, CID1), capture(&victim, CID2));
        let stolen =
            insecure_demo_recover_key(REALM, "alice", "schnorr-v1", &a, &b, &victim.public_key())
                .unwrap();
        assert_eq!(stolen.public_key(), victim.public_key());
        // A proof from the stolen key is the victim's proof: same bytes for the same login.
        let fresh = prove(
            &stolen,
            "login",
            None,
            REALM,
            "alice",
            "schnorr-v1",
            None,
            CID3,
            NONCE,
        )
        .unwrap();
        let real = prove(
            &victim,
            "login",
            None,
            REALM,
            "alice",
            "schnorr-v1",
            None,
            CID3,
            NONCE,
        )
        .unwrap();
        assert_eq!(fresh.response(), real.response());
    }

    #[test]
    fn captures_are_decoded_strictly() {
        let pw = normalize_password("pw-pw-pw-pw".to_owned()).unwrap();
        let victim = derive_keypair(&pw, REALM, "Alice", SALT, KDF, None).unwrap();
        let a = capture(&victim, CID1);
        let extra = a.replacen('{', r#"{"x":1,"#, 1);
        for bad in ["[]", "{}", extra.as_str()] {
            let e = insecure_demo_recover_key(
                REALM,
                "alice",
                "schnorr-v1",
                bad,
                &a,
                &victim.public_key(),
            );
            assert!(e.is_err());
        }
        // The same login twice: nothing to divide by.
        let e =
            insecure_demo_recover_key(REALM, "alice", "schnorr-v1", &a, &a, &victim.public_key());
        assert!(e.is_err());
    }
}
