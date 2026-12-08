//! §8.4 message bodies (SPEC §8.4, §8.5, §16; D-037 (a)): `register`, `verify`, `login/start`,
//! `login/finish`, `password/change`, `password/reset/request`, `password/reset/complete` and
//! `legacy/login` requests, both forms of `upgrade` (R3 M9), the four OPAQUE requests (SPEC §11,
//! S20a), and the `login/start` response, decoded with `decode_request` exactly as the server does. The two-form `upgrade`
//! body (`UpgradeBody`) is checked for no-panic and 400-only.
//!
//! Oracles for each type: decoding never panics; a rejection is always `400 invalid_request`;
//! anything accepted is the canonical JSON of its value (`to_value(decoded)` equals the input as
//! a plain `Value`, so no second shape such as a JSON array or `"client_binding":null` gets in)
//! and round-trips. Accepted `login/finish` bodies then go through a real `Server::login_finish`,
//! which must answer without panicking and never with success (no challenge was issued).
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use unsaid_core::Timestamp;
use unsaid_server::{
    InMemoryChallengeStore, InMemoryRateLimiter, InMemoryUserStore, LegacyLoginRequest,
    LoginFinishRequest, LoginStartRequest, LoginStartResponse, ManualClock,
    OpaqueLoginFinishRequest, OpaqueLoginStartRequest, OpaquePasswordChangeRequest,
    OpaquePasswordChangeStartRequest, OpaqueRegisterFinishRequest, OpaqueRegisterStartRequest,
    OpaqueResetCompleteRequest, OpaqueResetStartRequest, PasswordChangeRequest,
    PasswordResetCompleteRequest, PasswordResetRequest, RegisterRequest, Server, ServerConfig,
    ServerSecret, UpgradeBody, UpgradeRequest, UpgradeTokenRequest, VerifyRequest, decode_request,
};

type FuzzServer =
    Server<InMemoryUserStore, InMemoryChallengeStore, ManualClock, InMemoryRateLimiter>;

static SERVER: LazyLock<FuzzServer> = LazyLock::new(|| {
    Server::new(
        ServerConfig::new(b"example.com", "https://example.com").expect("config"),
        ServerSecret::from_bytes([0x5E; 32]),
        InMemoryUserStore::new(),
        InMemoryChallengeStore::new(),
        ManualClock::new(Timestamp::from_unix_seconds(1_800_000_000).expect("time")),
        // No challenge is ever issued, so `login/finish` fails at `consume` and never reaches
        // the limiter: the 400/401 oracle holds with the real one.
        InMemoryRateLimiter::default(),
    )
});

fn check<T>(data: &[u8], as_value: Option<&Value>) -> Option<T>
where
    T: Serialize + DeserializeOwned + PartialEq + core::fmt::Debug,
{
    match decode_request::<T>(data) {
        Ok(msg) => {
            assert_eq!(
                Some(&serde_json::to_value(&msg).expect("to value")),
                as_value,
                "a message was accepted in a non-canonical shape"
            );
            let json = serde_json::to_vec(&msg).expect("serializes");
            assert_eq!(decode_request::<T>(&json).expect("re-decodes"), msg);
            Some(msg)
        }
        Err(e) => {
            assert_eq!(e.status(), 400, "decode failures are 400");
            None
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let as_value = serde_json::from_slice::<Value>(data).ok();
    let _ = check::<RegisterRequest>(data, as_value.as_ref());
    let _ = check::<LoginStartRequest>(data, as_value.as_ref());
    let _ = check::<LoginStartResponse>(data, as_value.as_ref());
    let _ = check::<LegacyLoginRequest>(data, as_value.as_ref());
    let _ = check::<UpgradeTokenRequest>(data, as_value.as_ref());
    let _ = check::<VerifyRequest>(data, as_value.as_ref());
    let _ = check::<PasswordChangeRequest>(data, as_value.as_ref());
    let _ = check::<PasswordResetRequest>(data, as_value.as_ref());
    let _ = check::<PasswordResetCompleteRequest>(data, as_value.as_ref());
    let _ = check::<UpgradeRequest>(data, as_value.as_ref());
    let _ = check::<OpaqueRegisterStartRequest>(data, as_value.as_ref());
    let _ = check::<OpaqueRegisterFinishRequest>(data, as_value.as_ref());
    let _ = check::<OpaqueLoginStartRequest>(data, as_value.as_ref());
    let _ = check::<OpaqueLoginFinishRequest>(data, as_value.as_ref());
    let _ = check::<OpaquePasswordChangeStartRequest>(data, as_value.as_ref());
    let _ = check::<OpaquePasswordChangeRequest>(data, as_value.as_ref());
    let _ = check::<OpaqueResetCompleteRequest>(data, as_value.as_ref());
    let _ = check::<OpaqueResetStartRequest>(data, as_value.as_ref());
    if let Err(e) = decode_request::<UpgradeBody>(data) {
        assert_eq!(e.status(), 400, "decode failures are 400");
    }
    if let Some(finish) = check::<LoginFinishRequest>(data, as_value.as_ref()) {
        match SERVER.login_finish(&finish) {
            Ok(_) => panic!("login succeeded without an issued challenge"),
            Err(e) => assert!(matches!(e.status(), 400 | 401), "{e:?}"),
        }
    }
});
