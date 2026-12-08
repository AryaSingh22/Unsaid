//! OPAQUE byte decoders (SPEC §11, §16 "opaque messages"; R4 I2, D-068): every opaque-ke message,
//! record, state and setup that `unsaid-opaque` decodes from untrusted or stored bytes, plus the
//! sealed login state of `unsaid-server` (R4 I1, D-067).
//!
//! The first input byte selects the decoder, the rest is its input:
//!
//! | sel | decoder | accepted length |
//! |---|---|---|
//! | 0 | `OpaqueServer::register_start` (`RegistrationRequest`), account and fake key | 32 → 64 |
//! | 1 | `OpaqueServer::register_finish` (`RegistrationUpload` → record) | 192 |
//! | 2 | `OpaqueServer::login_start` (`CredentialRequest`), real record and dummy | 96 → 320 |
//! | 3 | `OpaqueServer::login_finish` (`CredentialFinalization`) on a fresh state | 64 |
//! | 4 | `ServerLoginState::from_bytes` | `STATE_LEN` |
//! | 5 | `OpaqueRecord::from_bytes` | 192 |
//! | 6 | `OpaqueServerSetup::from_bytes` | 128 |
//! | 7 | client `RegistrationResponse` (decode-only, `cfg(fuzzing)`) | 64 |
//! | 8 | client `CredentialResponse` (decode-only, `cfg(fuzzing)`) | 320 |
//! | 9 | `ServerSecret::open_opaque_state` / seal round trip | — |
//!
//! Oracles: no decoder panics; `Ok` implies the fixed length and that the value re-encodes to
//! exactly the input (opaque-ke's own `deserialize` reads a prefix and ignores trailing bytes,
//! D-062 (8)); the only error a decoder returns is `Malformed`; a fuzzed finalization never
//! verifies; a fuzzed sealed state never opens, and any state sealed here opens to itself.
//!
//! The server setup is a fixed constant generated once, offline, with `generateOpaqueServerSetup()`
//! for this target only (never the `deterministic-rng` feature, CLAUDE.md rule 7). The record and
//! the honest `CredentialRequest` are made once per process; that runs one Argon2id.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rand_core::OsRng;
use unsaid_opaque::{
    CryptoRng, OpaqueError, OpaqueRecord, OpaqueServer, OpaqueServerSetup, RegistrationKey,
    RngCore, ServerLoginState, client_login_start, client_register_finish, client_register_start,
    fuzzing,
};
use unsaid_server::{AuthFault, SEALED_STATE_OVERHEAD, ServerError, ServerSecret};

const REALM: &str = "example.com";
const USER: &str = "alice";
const PASSWORD: &[u8] = b"correct horse battery staple";

/// Fuzz-only server setup (128 bytes), generated once offline. Not used anywhere else.
const SETUP_HEX: &str = "76380b687ccd408455b649d6305e3b337893dd3eb39016cae7b660d7c92364e2d5be8546817fa4e204d6a13883af5157d802d56fc1f9b05010377011852184b793b4731cb7c0e174e661cef218b80485a1dafce49200f6e9335347881f3b2b0e10d430031fc4b308243c7100ee928223922ebb3f4b0f22f198a1ff503299617e";

const REG_REQUEST_LEN: usize = 32;
const REG_RESPONSE_LEN: usize = 64;
const RECORD_LEN: usize = 192;
const CRED_REQUEST_LEN: usize = 96;
const CRED_RESPONSE_LEN: usize = 320;
const FINALIZATION_LEN: usize = 64;
const SETUP_LEN: usize = 128;

struct Fixture {
    server: OpaqueServer,
    record: Vec<u8>,
    credential_request: Vec<u8>,
    state_len: usize,
    secret: ServerSecret,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let setup = hex(SETUP_HEX);
    let decoded = OpaqueServerSetup::from_bytes(&setup).expect("setup");
    assert_eq!(decoded.to_bytes().as_slice(), setup.as_slice());
    let server = OpaqueServer::new(decoded, REALM).expect("server");
    let reg = client_register_start(&mut OsRng, PASSWORD).expect("register start");
    let response = server
        .register_start(USER, RegistrationKey::Account, &reg.message)
        .expect("register start (server)");
    let upload = client_register_finish(&mut OsRng, reg.state, PASSWORD, REALM, USER, &response)
        .expect("register finish");
    let record = server.register_finish(&upload).expect("record").to_bytes();
    let credential_request = client_login_start(&mut OsRng, PASSWORD)
        .expect("login start")
        .message;
    let state_len = server
        .login_start(
            &mut OsRng,
            USER,
            Some(&OpaqueRecord::from_bytes(&record).expect("record decodes")),
            &credential_request,
        )
        .expect("login start (server)")
        .state
        .to_bytes()
        .len();
    Fixture {
        server,
        record,
        credential_request,
        state_len,
        secret: ServerSecret::from_bytes([0x5E; 32]),
    }
});

/// A deterministic RNG for the per-input calls, so a crash reproduces from its input. Test-only:
/// it only fills masking nonces and ephemeral keys of runs that are thrown away.
struct FuzzRng(u64);

impl RngCore for FuzzRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FuzzRng {}

fn malformed(e: OpaqueError, what: &str) {
    assert_eq!(e, OpaqueError::Malformed, "{what}: unexpected error");
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, input)) = data.split_first() else {
        return;
    };
    let f = &*FIXTURE;
    let mut rng = FuzzRng(0x9E37_79B9_7F4A_7C15);
    match sel % 10 {
        0 => {
            let fake_id = [7u8; 32];
            let account = f
                .server
                .register_start(USER, RegistrationKey::Account, input);
            let fake = f
                .server
                .register_start(USER, RegistrationKey::Fake(&fake_id), input);
            match (account, fake) {
                (Ok(a), Ok(b)) => {
                    assert_eq!(input.len(), REG_REQUEST_LEN);
                    assert_eq!((a.len(), b.len()), (REG_RESPONSE_LEN, REG_RESPONSE_LEN));
                    // Same server public key; only the evaluation depends on the key choice.
                    assert_eq!(a[32..], b[32..]);
                }
                (Err(a), Err(b)) => {
                    malformed(a, "register_start");
                    assert_eq!(a, b, "the key choice must not change decoding");
                }
                _ => panic!("account and fake key decode differently"),
            }
        }
        1 => match f.server.register_finish(input) {
            Ok(record) => {
                assert_eq!(input.len(), RECORD_LEN);
                assert_eq!(record.to_bytes(), input, "upload must re-encode exactly");
            }
            Err(e) => malformed(e, "register_finish"),
        },
        2 => {
            let record = OpaqueRecord::from_bytes(&f.record).expect("fixture record");
            for rec in [Some(&record), None] {
                match f.server.login_start(&mut rng, USER, rec, input) {
                    Ok(s) => {
                        assert_eq!(input.len(), CRED_REQUEST_LEN);
                        assert_eq!(s.message.len(), CRED_RESPONSE_LEN);
                        assert_eq!(s.state.to_bytes().len(), f.state_len);
                    }
                    Err(e) => malformed(e, "login_start"),
                }
            }
        }
        3 => {
            let record = OpaqueRecord::from_bytes(&f.record).expect("fixture record");
            let started = f
                .server
                .login_start(&mut rng, USER, Some(&record), &f.credential_request)
                .expect("honest login start");
            match f.server.login_finish(started.state, USER, input) {
                Ok(_) => panic!("a fuzzed finalization verified"),
                Err(e) if input.len() == FINALIZATION_LEN => {
                    assert_eq!(e, OpaqueError::AuthFailed, "a 64-byte MAC always decodes")
                }
                Err(e) => malformed(e, "login_finish"),
            }
        }
        4 => match ServerLoginState::from_bytes(input) {
            Ok(s) => {
                assert_eq!(input.len(), f.state_len);
                assert_eq!(s.to_bytes().as_slice(), input);
            }
            Err(e) => malformed(e, "ServerLoginState"),
        },
        5 => match OpaqueRecord::from_bytes(input) {
            Ok(r) => {
                assert_eq!(input.len(), RECORD_LEN);
                assert_eq!(r.to_bytes(), input);
            }
            Err(e) => malformed(e, "OpaqueRecord"),
        },
        6 => match OpaqueServerSetup::from_bytes(input) {
            Ok(s) => {
                assert_eq!(input.len(), SETUP_LEN);
                assert_eq!(s.to_bytes().as_slice(), input);
            }
            Err(e) => malformed(e, "OpaqueServerSetup"),
        },
        7 => match fuzzing::decode_registration_response(input) {
            Ok(again) => {
                assert_eq!(input.len(), REG_RESPONSE_LEN);
                assert_eq!(again, input);
            }
            Err(e) => malformed(e, "RegistrationResponse"),
        },
        8 => match fuzzing::decode_credential_response(input) {
            Ok(again) => {
                assert_eq!(input.len(), CRED_RESPONSE_LEN);
                assert_eq!(again, input);
            }
            Err(e) => malformed(e, "CredentialResponse"),
        },
        _ => {
            let (aad, body) = input.split_at(input.len().min(16));
            // Nothing the fuzzer makes opens under a secret it does not know.
            assert_eq!(
                f.secret.open_opaque_state(aad, body).unwrap_err(),
                ServerError::from(AuthFault::OpaqueStateRejected)
            );
            // Whatever is sealed opens to itself, under its own aad only.
            let sealed = f
                .secret
                .seal_opaque_state(&mut rng, aad, body)
                .expect("seal");
            assert_eq!(sealed.len(), body.len() + SEALED_STATE_OVERHEAD);
            assert_eq!(
                f.secret
                    .open_opaque_state(aad, &sealed)
                    .expect("open")
                    .as_slice(),
                body
            );
            let mut other = aad.to_vec();
            other.push(0);
            assert!(f.secret.open_opaque_state(&other, &sealed).is_err());
        }
    }
});
