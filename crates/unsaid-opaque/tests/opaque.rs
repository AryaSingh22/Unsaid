//! S19 "Done when": register/login; wrong password; unknown user indistinguishable in message
//! shape; serialized messages round-trip. Plus strict decoding and mutual-auth sanity checks.

use opaque_ke::{
    CredentialFinalization, CredentialRequest, CredentialResponse, RegistrationRequest,
    RegistrationResponse, RegistrationUpload,
};
use rand_core::{OsRng, RngCore};
use unsaid_opaque::{
    OpaqueError, OpaqueRecord, OpaqueServer, OpaqueServerSetup, RegistrationKey, ServerLoginState,
    UnsaidOpaqueV1, client_login_finish, client_login_start, client_register_finish,
    client_register_start,
};

const REALM: &str = "unsaid.test";
const USER: &str = "alice";
const PW: &[u8] = b"correct horse battery staple";

// Wire lengths for UnsaidOpaqueV1 (Ristretto255 = 32-byte elements, SHA-512 = 64, nonces 32).
const REG_REQUEST_LEN: usize = 32;
const REG_RESPONSE_LEN: usize = 64;
const REG_UPLOAD_LEN: usize = 192;
const LOGIN_REQUEST_LEN: usize = 96;
const LOGIN_RESPONSE_LEN: usize = 320;
const LOGIN_FINAL_LEN: usize = 64;

fn server() -> OpaqueServer {
    OpaqueServer::new(OpaqueServerSetup::generate(&mut OsRng), REALM).unwrap()
}

/// Full registration; returns the record bytes as the DB would hold them.
fn register(server: &OpaqueServer, user: &str, pw: &[u8]) -> Vec<u8> {
    let start = client_register_start(&mut OsRng, pw).unwrap();
    let response = server
        .register_start(user, RegistrationKey::Account, &start.message)
        .unwrap();
    let upload =
        client_register_finish(&mut OsRng, start.state, pw, REALM, user, &response).unwrap();
    server.register_finish(&upload).unwrap().to_bytes()
}

fn record(bytes: &[u8]) -> OpaqueRecord {
    OpaqueRecord::from_bytes(bytes).unwrap()
}

#[test]
fn register_then_login_succeeds_and_session_keys_match() {
    let server = server();
    let rec = register(&server, USER, PW);
    assert_eq!(rec.len(), OpaqueRecord::LEN);

    let start = client_login_start(&mut OsRng, PW).unwrap();
    let s = server
        .login_start(&mut OsRng, USER, Some(&record(&rec)), &start.message)
        .unwrap();
    let fin = client_login_finish(&mut OsRng, start.state, PW, REALM, USER, &s.message).unwrap();
    let server_key = server.login_finish(s.state, USER, &fin.message).unwrap();

    assert!(fin.session_key.ct_eq(&server_key));
    assert_eq!(server_key.as_bytes().len(), 64);
}

#[test]
fn server_login_state_survives_the_challenge_store() {
    let server = server();
    let rec = register(&server, USER, PW);
    let start = client_login_start(&mut OsRng, PW).unwrap();
    let s = server
        .login_start(&mut OsRng, USER, Some(&record(&rec)), &start.message)
        .unwrap();
    let stored = s.state.to_bytes();
    let restored = ServerLoginState::from_bytes(&stored).unwrap();
    let fin = client_login_finish(&mut OsRng, start.state, PW, REALM, USER, &s.message).unwrap();
    let key = server.login_finish(restored, USER, &fin.message).unwrap();
    assert!(fin.session_key.ct_eq(&key));
}

#[test]
fn wrong_password_fails() {
    let server = server();
    let rec = register(&server, USER, PW);

    let start = client_login_start(&mut OsRng, b"wrong password").unwrap();
    let s = server
        .login_start(&mut OsRng, USER, Some(&record(&rec)), &start.message)
        .unwrap();
    // The client cannot open the envelope, so it has no finalization to send.
    let err = client_login_finish(
        &mut OsRng,
        start.state,
        b"wrong password",
        REALM,
        USER,
        &s.message,
    )
    .unwrap_err();
    assert_eq!(err, OpaqueError::AuthFailed);

    // And the server rejects any well-formed finalization that is not the right MAC.
    let mut forged = [0u8; LOGIN_FINAL_LEN];
    OsRng.fill_bytes(&mut forged);
    assert_eq!(
        server.login_finish(s.state, USER, &forged).unwrap_err(),
        OpaqueError::AuthFailed
    );
}

#[test]
fn unknown_user_is_indistinguishable_in_message_shape() {
    let server = server();
    let rec = register(&server, USER, PW);

    // Same client request to a real and to an unknown user.
    let real_start = client_login_start(&mut OsRng, PW).unwrap();
    let real = server
        .login_start(&mut OsRng, USER, Some(&record(&rec)), &real_start.message)
        .unwrap();
    let ghost_start = client_login_start(&mut OsRng, PW).unwrap();
    let ghost = server
        .login_start(&mut OsRng, "mallory", None, &ghost_start.message)
        .unwrap();

    // Same length, both decode as a CredentialResponse, same server state size.
    assert_eq!(real.message.len(), LOGIN_RESPONSE_LEN);
    assert_eq!(ghost.message.len(), LOGIN_RESPONSE_LEN);
    CredentialResponse::<UnsaidOpaqueV1>::deserialize(&real.message).unwrap();
    CredentialResponse::<UnsaidOpaqueV1>::deserialize(&ghost.message).unwrap();
    assert_eq!(real.state.to_bytes().len(), ghost.state.to_bytes().len());

    // The client sees exactly the error it sees for a wrong password.
    let err = client_login_finish(
        &mut OsRng,
        ghost_start.state,
        PW,
        REALM,
        "mallory",
        &ghost.message,
    )
    .unwrap_err();
    assert_eq!(err, OpaqueError::AuthFailed);

    // Repeating a request: the OPRF evaluation (first 32 bytes) is stable per username and the
    // rest is fresh, for real and unknown users alike. An unknown user does not look "random
    // every time" where a real one looks stable.
    for (user, rec) in [(USER, Some(record(&rec))), ("mallory", None)] {
        let req = client_login_start(&mut OsRng, PW).unwrap().message;
        let a = server
            .login_start(&mut OsRng, user, rec.as_ref(), &req)
            .unwrap()
            .message;
        let b = server
            .login_start(&mut OsRng, user, rec.as_ref(), &req)
            .unwrap()
            .message;
        assert_eq!(
            a[..32],
            b[..32],
            "{user}: evaluation element must be deterministic"
        );
        assert_ne!(
            a[32..],
            b[32..],
            "{user}: masked response / KE2 must be fresh"
        );
    }
}

/// R4 C1 (D-066): `register_start` under the account key evaluates exactly what `login_start`
/// evaluates (that is the oracle), and under a fake key never does, for the same blinded element.
#[test]
fn fake_registration_key_is_not_the_login_key() {
    let server = server();
    let rec = register(&server, USER, PW);
    let fake_id = [0x5A; 32];
    for guess in [PW, b"wrong guess".as_slice()] {
        // One blinded element `α`, sent both as a RegistrationRequest and inside a CredentialRequest.
        let alpha = client_register_start(&mut OsRng, guess).unwrap().message;
        let ke1 = client_login_start(&mut OsRng, guess).unwrap().message;
        let mut credential_request = alpha.clone();
        credential_request.extend_from_slice(&ke1[32..]);

        let login = server
            .login_start(&mut OsRng, USER, Some(&record(&rec)), &credential_request)
            .unwrap();
        let account = server
            .register_start(USER, RegistrationKey::Account, &alpha)
            .unwrap();
        let fake = server
            .register_start(USER, RegistrationKey::Fake(&fake_id), &alpha)
            .unwrap();
        let fake_again = server
            .register_start(USER, RegistrationKey::Fake(&fake_id), &alpha)
            .unwrap();

        assert_eq!(
            account[..32],
            login.message[..32],
            "account key = login key"
        );
        assert_ne!(fake[..32], login.message[..32], "fake key ≠ login key");
        assert_eq!(fake, fake_again, "the fake key is stable per name");
        assert_eq!(fake.len(), account.len(), "same shape");
        // Another name's fake value selects another key.
        let other = server
            .register_start(USER, RegistrationKey::Fake(&[0x5B; 32]), &alpha)
            .unwrap();
        assert_ne!(other[..32], fake[..32]);
    }
}

#[test]
fn serialized_messages_round_trip() {
    let server = server();

    // Registration.
    let start = client_register_start(&mut OsRng, PW).unwrap();
    let m1 = start.message.clone();
    let m2 = server
        .register_start(USER, RegistrationKey::Account, &m1)
        .unwrap();
    let m3 = client_register_finish(&mut OsRng, start.state, PW, REALM, USER, &m2).unwrap();
    let rec = server.register_finish(&m3).unwrap().to_bytes();

    // Login.
    let lstart = client_login_start(&mut OsRng, PW).unwrap();
    let m4 = lstart.message.clone();
    let s = server
        .login_start(&mut OsRng, USER, Some(&record(&rec)), &m4)
        .unwrap();
    let m5 = s.message.clone();
    let fin = client_login_finish(&mut OsRng, lstart.state, PW, REALM, USER, &m5).unwrap();
    let m6 = fin.message.clone();
    server.login_finish(s.state, USER, &m6).unwrap();

    // Lengths are fixed.
    assert_eq!(
        [m1.len(), m2.len(), m3.len(), m4.len(), m5.len(), m6.len()],
        [
            REG_REQUEST_LEN,
            REG_RESPONSE_LEN,
            REG_UPLOAD_LEN,
            LOGIN_REQUEST_LEN,
            LOGIN_RESPONSE_LEN,
            LOGIN_FINAL_LEN
        ]
    );

    // decode(encode(m)) == m with opaque-ke's own types.
    type Cs = UnsaidOpaqueV1;
    assert_eq!(
        RegistrationRequest::<Cs>::deserialize(&m1)
            .unwrap()
            .serialize()
            .as_slice(),
        m1
    );
    assert_eq!(
        RegistrationResponse::<Cs>::deserialize(&m2)
            .unwrap()
            .serialize()
            .as_slice(),
        m2
    );
    assert_eq!(
        RegistrationUpload::<Cs>::deserialize(&m3)
            .unwrap()
            .serialize()
            .as_slice(),
        m3
    );
    assert_eq!(
        CredentialRequest::<Cs>::deserialize(&m4)
            .unwrap()
            .serialize()
            .as_slice(),
        m4
    );
    assert_eq!(
        CredentialResponse::<Cs>::deserialize(&m5)
            .unwrap()
            .serialize()
            .as_slice(),
        m5
    );
    assert_eq!(
        CredentialFinalization::<Cs>::deserialize(&m6)
            .unwrap()
            .serialize()
            .as_slice(),
        m6
    );

    // Record and server setup round-trip through our wrappers.
    assert_eq!(record(&rec).to_bytes(), rec);
    let setup = OpaqueServerSetup::generate(&mut OsRng);
    let bytes = setup.to_bytes();
    assert_eq!(bytes.len(), OpaqueServerSetup::LEN);
    assert_eq!(
        *OpaqueServerSetup::from_bytes(&bytes).unwrap().to_bytes(),
        *bytes
    );
}

#[test]
fn loaded_server_setup_keeps_working_for_existing_records() {
    let setup = OpaqueServerSetup::generate(&mut OsRng);
    let secret = setup.to_bytes();
    let first = OpaqueServer::new(setup, REALM).unwrap();
    let rec = register(&first, USER, PW);

    // "Restart": load the setup from the secret store.
    let second = OpaqueServer::new(OpaqueServerSetup::from_bytes(&secret).unwrap(), REALM).unwrap();
    let start = client_login_start(&mut OsRng, PW).unwrap();
    let s = second
        .login_start(&mut OsRng, USER, Some(&record(&rec)), &start.message)
        .unwrap();
    let fin = client_login_finish(&mut OsRng, start.state, PW, REALM, USER, &s.message).unwrap();
    second.login_finish(s.state, USER, &fin.message).unwrap();
}

#[test]
fn wrong_server_setup_or_realm_fails_client_side() {
    let server = server();
    let rec = register(&server, USER, PW);

    // A different ServerSetup (e.g. an impostor holding a stolen record): client aborts.
    let impostor = OpaqueServer::new(OpaqueServerSetup::generate(&mut OsRng), REALM).unwrap();
    let start = client_login_start(&mut OsRng, PW).unwrap();
    let s = impostor
        .login_start(&mut OsRng, USER, Some(&record(&rec)), &start.message)
        .unwrap();
    assert_eq!(
        client_login_finish(&mut OsRng, start.state, PW, REALM, USER, &s.message).unwrap_err(),
        OpaqueError::AuthFailed
    );

    // Same setup, but the client expects another realm (server identity): client aborts.
    let start = client_login_start(&mut OsRng, PW).unwrap();
    let s = server
        .login_start(&mut OsRng, USER, Some(&record(&rec)), &start.message)
        .unwrap();
    assert_eq!(
        client_login_finish(&mut OsRng, start.state, PW, "other.realm", USER, &s.message)
            .unwrap_err(),
        OpaqueError::AuthFailed
    );
}

// Byte layout of the 320-byte `CredentialResponse` (opaque-ke 4.x, UnsaidOpaqueV1): the OPRF
// part (evaluated element, masking nonce, masked envelope + server key) comes first, then the
// server's key-exchange message KE2 = server nonce || server ephemeral key || server MAC.
const KE2_NONCE: core::ops::Range<usize> = 192..224;
const KE2_MAC: core::ops::Range<usize> = 256..320;

/// Starts a client login and answers it with the real server: (client state, response).
fn honest_response(
    server: &OpaqueServer,
    rec: &[u8],
) -> (unsaid_opaque::ClientLoginState, Vec<u8>) {
    let start = client_login_start(&mut OsRng, PW).unwrap();
    let s = server
        .login_start(&mut OsRng, USER, Some(&record(rec)), &start.message)
        .unwrap();
    assert_eq!(s.message.len(), LOGIN_RESPONSE_LEN);
    (start.state, s.message)
}

/// S21 (SPEC §11 "the client checks the server's key-exchange message; a mismatch aborts the
/// login"). A wrong `ServerSetup` also changes the OPRF key, so the test above fails at the
/// envelope already. Here the OPRF part and the envelope are the honest server's, untouched;
/// only KE2 is altered (a man in the middle, or a server without the right key-exchange key).
/// The password is right, so only the server-authentication check can reject.
#[test]
fn client_rejects_a_tampered_server_key_exchange_message() {
    let server = server();
    let rec = register(&server, USER, PW);

    // Control: the honest response is accepted.
    let (state, response) = honest_response(&server, &rec);
    client_login_finish(&mut OsRng, state, PW, REALM, USER, &response).unwrap();

    // One flipped bit anywhere in the server MAC, or in the server nonce it covers.
    for i in [
        KE2_MAC.start,
        KE2_MAC.start + 31,
        KE2_MAC.end - 1,
        KE2_NONCE.start,
        KE2_NONCE.end - 1,
    ] {
        let (state, mut response) = honest_response(&server, &rec);
        response[i] ^= 0x01;
        assert_eq!(
            client_login_finish(&mut OsRng, state, PW, REALM, USER, &response).unwrap_err(),
            OpaqueError::AuthFailed,
            "byte {i}"
        );
    }

    // KE2 of another, genuine run spliced onto this run's OPRF part: a valid server MAC, but
    // over another transcript.
    let (state, mut response) = honest_response(&server, &rec);
    let (_, other) = honest_response(&server, &rec);
    response[KE2_NONCE.start..].copy_from_slice(&other[KE2_NONCE.start..]);
    assert_eq!(
        client_login_finish(&mut OsRng, state, PW, REALM, USER, &response).unwrap_err(),
        OpaqueError::AuthFailed
    );

    // A whole genuine response replayed to a later login (its OPRF answer and MAC belong to
    // the earlier client message).
    let (_, earlier) = honest_response(&server, &rec);
    let (state, _) = honest_response(&server, &rec);
    assert_eq!(
        client_login_finish(&mut OsRng, state, PW, REALM, USER, &earlier).unwrap_err(),
        OpaqueError::AuthFailed
    );
}

#[test]
fn strict_decoding_rejects_trailing_truncated_and_garbage_input() {
    let server = server();
    let rec = register(&server, USER, PW);
    let req = client_login_start(&mut OsRng, PW).unwrap().message;
    let reg_req = client_register_start(&mut OsRng, PW).unwrap().message;

    let variants = |m: &[u8]| -> Vec<Vec<u8>> {
        let mut long = m.to_vec();
        long.push(0);
        vec![
            long,
            m[..m.len() - 1].to_vec(),
            Vec::new(),
            vec![0xFF; m.len()],
        ]
    };

    for bad in variants(&reg_req) {
        assert_eq!(
            server
                .register_start(USER, RegistrationKey::Account, &bad)
                .unwrap_err(),
            OpaqueError::Malformed
        );
    }
    for bad in variants(&req) {
        assert_eq!(
            server
                .login_start(&mut OsRng, USER, None, &bad)
                .unwrap_err(),
            OpaqueError::Malformed
        );
    }
    for bad in variants(&rec) {
        assert_eq!(
            OpaqueRecord::from_bytes(&bad).unwrap_err(),
            OpaqueError::Malformed
        );
        assert_eq!(
            server.register_finish(&bad).unwrap_err(),
            OpaqueError::Malformed
        );
    }
    let setup = OpaqueServerSetup::generate(&mut OsRng).to_bytes();
    for bad in variants(&setup) {
        assert_eq!(
            OpaqueServerSetup::from_bytes(&bad).unwrap_err(),
            OpaqueError::Malformed
        );
    }

    // Client side: a response with a trailing byte is rejected before any KSF work.
    let start = client_login_start(&mut OsRng, PW).unwrap();
    let s = server
        .login_start(&mut OsRng, USER, Some(&record(&rec)), &start.message)
        .unwrap();
    let mut long = s.message.clone();
    long.push(0);
    assert_eq!(
        client_login_finish(&mut OsRng, start.state, PW, REALM, USER, &long).unwrap_err(),
        OpaqueError::Malformed
    );
    let fin = vec![0u8; LOGIN_FINAL_LEN + 1];
    assert_eq!(
        server.login_finish(s.state, USER, &fin).unwrap_err(),
        OpaqueError::Malformed
    );

    // Random bytes of every length up to the largest message never panic.
    for len in 0..=LOGIN_RESPONSE_LEN + 1 {
        let mut junk = vec![0u8; len];
        OsRng.fill_bytes(&mut junk);
        let _ = server.register_start(USER, RegistrationKey::Account, &junk);
        let _ = server.register_finish(&junk);
        let _ = server.login_start(&mut OsRng, USER, None, &junk);
        let _ = OpaqueRecord::from_bytes(&junk);
        let _ = OpaqueServerSetup::from_bytes(&junk);
        let _ = ServerLoginState::from_bytes(&junk);
    }
}

#[test]
fn input_windows_and_redacted_debug() {
    assert_eq!(
        client_register_start(&mut OsRng, b"").unwrap_err(),
        OpaqueError::InvalidInput
    );
    assert_eq!(
        client_login_start(&mut OsRng, &[b'a'; 257]).unwrap_err(),
        OpaqueError::InvalidInput
    );
    assert_eq!(
        OpaqueServer::new(OpaqueServerSetup::generate(&mut OsRng), "").unwrap_err(),
        OpaqueError::InvalidInput
    );
    let server = server();
    let req = client_register_start(&mut OsRng, PW).unwrap().message;
    assert_eq!(
        server
            .register_start("", RegistrationKey::Account, &req)
            .unwrap_err(),
        OpaqueError::InvalidInput
    );

    // Secrets never show up in Debug output (CLAUDE.md rule 3).
    let setup = OpaqueServerSetup::generate(&mut OsRng);
    assert_eq!(format!("{setup:?}"), "OpaqueServerSetup(<redacted>)");
    assert_eq!(
        format!("{server:?}"),
        "OpaqueServer { setup: OpaqueServerSetup(<redacted>), realm: \"unsaid.test\" }"
    );
    let rec = register(&server, USER, PW);
    assert_eq!(format!("{:?}", record(&rec)), "OpaqueRecord(<redacted>)");
    let start = client_login_start(&mut OsRng, PW).unwrap();
    assert_eq!(format!("{:?}", start.state), "ClientLoginState(<redacted>)");
    let s = server
        .login_start(&mut OsRng, USER, None, &start.message)
        .unwrap();
    assert_eq!(format!("{:?}", s.state), "ServerLoginState(<redacted>)");
}
