//! Writes `test-vectors/v1.json` (SPEC §16, D-037).
//!
//! ```text
//! RUSTFLAGS="--cfg unsaid_test_vectors" cargo run -p unsaid-core --example gen_vectors --features deterministic-rng
//! ```
//!
//! Every output is computed with the production code path. The only test-only parts are the fixed
//! outer RNG of the hedged nonce and reading `x` back out. `tests/vectors.rs` recomputes each step
//! from the inputs and compares.

#[path = "../tests/common/vector_schema.rs"]
mod vector_schema;

use std::path::PathBuf;

use unsaid_core::deterministic::{expose_secret_key_bytes, prove_with_seed};
use unsaid_core::encoding::encode;
use unsaid_core::{
    ChallengeId, KdfAlgorithm, KdfParams, KdfWindow, Mode, NewRecord, Nonce, ProofContext,
    PublicKey, Purpose, Salt, WEB_UNBOUND, derive_keypair, kdf_salt_input, normalize_password,
    normalize_username,
};
use vector_schema::{NewRecordJson, Vector, VectorFile};

/// `[start, start+1, …]` (wrapping): readable, distinct fixed inputs.
fn seq<const N: usize>(start: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = start.wrapping_add(i as u8);
    }
    out
}

/// Inputs of one vector. `new_key_from` names an earlier vector whose public key becomes the
/// `new` record's key (any valid point works; this keeps every key a real derived one).
struct Input {
    name: &'static str,
    password: &'static str,
    username: &'static str,
    realm: &'static str,
    salt: u8,
    kdf: KdfParams,
    purpose: &'static str,
    new_record: Option<(u8, KdfParams, usize)>,
    mode: Mode,
    client_binding: &'static str,
    challenge_id: u8,
    nonce: u8,
    rng_seed: u8,
}

const fn params(m_kib: u32, t: u32, p: u32) -> KdfParams {
    KdfParams {
        alg: KdfAlgorithm::Argon2id,
        m_kib,
        t,
        p,
    }
}

fn inputs() -> Vec<Input> {
    let web = match std::str::from_utf8(WEB_UNBOUND) {
        Ok(s) => s,
        Err(_) => unreachable!("WEB_UNBOUND is ASCII"),
    };
    vec![
        Input {
            name: "login-ascii",
            password: "correct horse battery staple",
            username: "alice",
            realm: "example.com",
            salt: 0x01,
            kdf: KdfParams::V1,
            purpose: "login",
            new_record: None,
            mode: Mode::SchnorrV1,
            client_binding: web,
            challenge_id: 0x20,
            nonce: 0x40,
            rng_seed: 0x80,
        },
        Input {
            // Decomposed "e" + U+0301 composes to "é" (NFC); U+3000 maps to U+0020.
            name: "login-unicode-nfc-and-space-mapping",
            password: "Cafe\u{0301}\u{3000}cr\u{00E8}me br\u{00FB}l\u{00E9}e",
            username: "Bob",
            realm: "example.com",
            salt: 0x11,
            kdf: KdfParams::V1,
            purpose: "login",
            new_record: None,
            mode: Mode::SchnorrV1,
            client_binding: web,
            challenge_id: 0x30,
            nonce: 0x50,
            rng_seed: 0x90,
        },
        Input {
            // Non-Latin scripts and an emoji; Unicode username lowercased; t = 3.
            name: "login-non-latin-unicode",
            password: "пароль 密码 パスワード 🔑",
            username: "Zoë",
            realm: "auth.example.org",
            salt: 0x21,
            kdf: params(19_456, 3, 1),
            purpose: "login",
            new_record: None,
            mode: Mode::SchnorrV1,
            client_binding: web,
            challenge_id: 0x60,
            nonce: 0x70,
            rng_seed: 0xA0,
        },
        Input {
            name: "change-password-with-binding",
            password: "Tr0ub4dor&3",
            username: "Charlie",
            realm: "example.com",
            salt: 0x31,
            kdf: KdfParams::V1,
            purpose: "change-password",
            new_record: Some((0xC1, KdfParams::V1, 0)),
            mode: Mode::SchnorrV1,
            client_binding: "test-client-binding",
            challenge_id: 0x61,
            nonce: 0x71,
            rng_seed: 0xA1,
        },
        Input {
            // Upgrade to stronger parameters (they enter only the action, not this derivation).
            name: "upgrade-to-stronger-kdf",
            password: "ünïcödé pässwörd",
            username: "Ölaf",
            realm: "example.com",
            salt: 0x41,
            kdf: KdfParams::V1,
            purpose: "upgrade",
            new_record: Some((0xD1, params(65_536, 3, 1), 1)),
            mode: Mode::SchnorrV1,
            client_binding: web,
            challenge_id: 0x62,
            nonce: 0x72,
            rng_seed: 0xA2,
        },
        Input {
            // The longest accepted password: 256 bytes after normalization (SPEC §5).
            name: "login-256-byte-password",
            password: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
                       0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
                       0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
                       0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            username: "eve",
            realm: "example.com",
            salt: 0x51,
            kdf: KdfParams::V1,
            purpose: "login",
            new_record: None,
            mode: Mode::SchnorrV1,
            client_binding: web,
            challenge_id: 0x63,
            nonce: 0x73,
            rng_seed: 0xA3,
        },
    ]
}

fn build(input: &Input, earlier: &[PublicKey]) -> Result<Vector, Box<dyn std::error::Error>> {
    let pw = normalize_password(input.password)?;
    let username_norm = normalize_username(input.username)?;
    let salt = Salt::from_bytes(seq(input.salt));
    let salt_in = kdf_salt_input(input.realm.as_bytes(), &username_norm, &salt)?;
    let (sk, pk) = derive_keypair(
        &pw,
        input.realm.as_bytes(),
        &username_norm,
        &salt,
        &input.kdf,
        &KdfWindow::DEFAULT,
    )?;

    let new_record = match input.new_record {
        None => None,
        Some((salt_start, kdf, key_index)) => Some(NewRecord {
            salt: Salt::from_bytes(seq(salt_start)),
            kdf,
            public_key: *earlier.get(key_index).ok_or("new_key_from out of range")?,
        }),
    };
    let purpose = match (input.purpose, new_record) {
        ("login", None) => Purpose::Login,
        ("change-password", Some(new)) => Purpose::ChangePassword(new),
        ("upgrade", Some(new)) => Purpose::Upgrade(new),
        _ => return Err("purpose / new_record mismatch".into()),
    };
    assert_eq!(purpose.as_bytes(), input.purpose.as_bytes());

    let challenge_id = ChallengeId::from_bytes(seq(input.challenge_id));
    let nonce = Nonce::from_bytes(seq(input.nonce));
    let rng_seed: [u8; 32] = seq(input.rng_seed);
    let ctx = ProofContext::new(
        purpose,
        input.realm.as_bytes(),
        &username_norm,
        input.mode,
        input.client_binding.as_bytes(),
        challenge_id,
        nonce,
    )?;
    let proof = prove_with_seed(&ctx, &sk, &pk, &rng_seed);
    unsaid_core::verify(&ctx, &pk, &proof)?;

    let mode = std::str::from_utf8(input.mode.as_bytes())?.to_owned();
    Ok(Vector {
        name: input.name.to_owned(),
        password: input.password.to_owned(),
        password_utf8: encode(input.password.as_bytes()),
        username: input.username.to_owned(),
        realm: input.realm.to_owned(),
        salt,
        kdf: input.kdf,
        purpose: input.purpose.to_owned(),
        new_record: new_record.map(|n| NewRecordJson {
            salt: n.salt,
            kdf: n.kdf,
            public_key: n.public_key,
        }),
        mode,
        client_binding: input.client_binding.to_owned(),
        challenge_id,
        nonce,
        rng_seed: encode(&rng_seed),
        normalized_password: encode(pw.as_bytes()),
        username_norm: username_norm.as_str().to_owned(),
        salt_in: encode(&salt_in),
        x: encode(&*expose_secret_key_bytes(&sk)),
        public_key: pk,
        action: encode(purpose.action().as_ref().map_or(&[][..], |a| a.as_slice())),
        commitment: *proof.commitment(),
        response: proof.response().clone(),
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut vectors = Vec::new();
    let mut keys = Vec::new();
    for input in &inputs() {
        let v = build(input, &keys)?;
        keys.push(v.public_key);
        vectors.push(v);
    }
    let file = VectorFile {
        protocol: "unsaid/v1/schnorr".to_owned(),
        description: [
            "Unsaid v1 test vectors (SPEC §16). Generated by crates/unsaid-core/examples/gen_vectors.rs;",
            "checked by crates/unsaid-core/tests/vectors.rs. Bytes are base64url without padding.",
            "Steps: password -> normalized_password (RFC 8265 OpaqueString, SPEC §5);",
            "username -> username_norm (UsernameCaseMapped, SPEC §7.1);",
            "salt_in = 'unsaid/v1/salt' || u32_le(len realm) || realm || u32_le(len username_norm) || username_norm || salt (SPEC §6);",
            "x = wide_reduce(Argon2id v0x13(normalized_password, salt_in, kdf, 64 bytes)); public_key = x*G (SPEC §6);",
            "action = '' (login) or NEW_RECORD(new_record) (SPEC §8.1);",
            "proof (commitment R, response s) over the SPEC §8.1 transcript with the hedged nonce of SPEC §8.2,",
            "where the outer RNG passed to TranscriptRngBuilder::finalize returns the 32 bytes of rng_seed",
            "(test-only feature deterministic-rng; production uses the OS RNG).",
            "x is included only because these passwords are public test data.",
        ]
        .map(str::to_owned)
        .to_vec(),
        vectors,
    };

    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1.json");
    let mut json = serde_json::to_string_pretty(&file)?;
    json.push('\n');
    std::fs::write(&path, json)?;
    println!("wrote {} vectors to {}", file.vectors.len(), path.display());
    Ok(())
}
