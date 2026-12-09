//! Shared helpers for the unsaid-server integration tests: an in-memory server on a manual
//! clock, and a client that derives real keys (Argon2id, kdf_v1) and proves like the SDK will.
#![allow(dead_code)] // Each test binary uses a different subset.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use unsaid_core::{
    KdfParams, KdfWindow, Mode, NewRecord, NormalizedUsername, ProofContext, PublicKey, Purpose,
    Salt, SecretKey, Timestamp, WEB_UNBOUND, derive_keypair, kdf_v1, normalize_password,
    normalize_username, prove,
};
use unsaid_server::{
    Admission, Attempt, BackendError, InMemoryChallengeStore, InMemoryUserStore, IpEndpoint, IpKey,
    LoginFinishRequest, LoginStartRequest, LoginStartResponse, ManualClock, NewRecordPayload,
    NormalizedEmail, PasswordChangeRequest, RateLimiter, RegisterRequest, RegistrationMail, Server,
    ServerConfig, ServerSecret, VerifyRequest,
};

pub const REALM: &[u8] = b"example.com";
pub const ORIGIN: &str = "https://example.com";
pub const T0: u64 = 1_800_000_000;
/// The client address used by tests that do not care about it (TEST-NET-1).
pub const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// A limiter that never limits, for the S07 tests that are not about rate limiting. Not part
/// of the crate's API, so a deployment cannot pick it by mistake.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRateLimit;

impl RateLimiter for NoRateLimit {
    fn begin_attempt(&self, _: &NormalizedUsername, _: Timestamp) -> Result<Attempt, BackendError> {
        Ok(Attempt::Verify {
            lock_if_rejected: false,
        })
    }

    fn record_success(&self, _: &NormalizedUsername) -> Result<(), BackendError> {
        Ok(())
    }

    fn record_registration(&self, _: &NormalizedUsername, _: bool) -> Result<(), BackendError> {
        Ok(())
    }

    fn take_registration_mail(
        &self,
        _: &NormalizedEmail,
        _: Timestamp,
    ) -> Result<bool, BackendError> {
        Ok(true)
    }

    fn take_ip_token(
        &self,
        _: IpEndpoint,
        _: IpKey,
        _: Timestamp,
    ) -> Result<Admission, BackendError> {
        Ok(Admission::Proceed)
    }
}

pub type TestServer<L = NoRateLimit> =
    Server<InMemoryUserStore, InMemoryChallengeStore, ManualClock, L>;

pub fn config() -> ServerConfig {
    ServerConfig::new(REALM, ORIGIN).unwrap()
}

pub fn server() -> TestServer {
    server_with(config(), NoRateLimit)
}

pub fn server_with<L: RateLimiter>(config: ServerConfig, limiter: L) -> TestServer<L> {
    Server::new(
        config,
        ServerSecret::from_bytes([0x42; 32]),
        InMemoryUserStore::new(),
        InMemoryChallengeStore::new(),
        ManualClock::new(Timestamp::from_unix_seconds(T0).unwrap()),
        limiter,
    )
}

/// A user's client-side state: the key derived from the password with the record's salt.
pub struct Client {
    pub typed_username: &'static str,
    pub username: NormalizedUsername,
    pub email: &'static str,
    pub salt: Salt,
    pub kdf: KdfParams,
    pub sk: SecretKey,
    pub pk: PublicKey,
}

pub fn client(typed: &'static str, email: &'static str, password: &str, salt: u8) -> Client {
    let username = normalize_username(typed).unwrap();
    let salt = Salt::from_bytes([salt; 16]);
    let kdf = kdf_v1();
    let pw = normalize_password(password).unwrap();
    let (sk, pk) = derive_keypair(&pw, REALM, &username, &salt, &kdf, &KdfWindow::DEFAULT).unwrap();
    Client {
        typed_username: typed,
        username,
        email,
        salt,
        kdf,
        sk,
        pk,
    }
}

/// Alice; the typed username differs from the normalized one on purpose.
pub static ALICE: LazyLock<Client> = LazyLock::new(|| {
    client(
        "Alice",
        "alice@example.com",
        "correct horse battery staple",
        1,
    )
});
pub static BOB: LazyLock<Client> =
    LazyLock::new(|| client("bob", "bob@example.com", "hunter2 but longer", 2));
/// Alice's username with a wrong password.
pub static ALICE_WRONG_PASSWORD: LazyLock<Client> = LazyLock::new(|| {
    client(
        "Alice",
        "alice@example.com",
        "correct horse battery stapler",
        1,
    )
});

impl Client {
    pub fn register_request(&self) -> RegisterRequest {
        RegisterRequest {
            username: self.typed_username.to_owned(),
            email: self.email.to_owned(),
            salt: self.salt,
            kdf: self.kdf,
            public_key: self.pk,
            policy_proof: None,
        }
    }

    pub fn start_request(&self) -> LoginStartRequest {
        LoginStartRequest {
            username: self.typed_username.to_owned(),
        }
    }

    /// A login proof for `start` with `binding` (`None` = absent = web-unbound).
    pub fn finish_request(
        &self,
        start: &LoginStartResponse,
        binding: Option<&str>,
    ) -> LoginFinishRequest {
        let transcript_binding = binding.map_or(WEB_UNBOUND, str::as_bytes);
        let ctx = ProofContext::new(
            Purpose::Login,
            REALM,
            &self.username,
            start.mode.proof_mode().unwrap_or(Mode::SchnorrV1),
            transcript_binding,
            start.challenge_id,
            start.nonce,
        )
        .unwrap();
        let proof = prove(&ctx, &self.sk, &self.pk);
        LoginFinishRequest {
            challenge_id: start.challenge_id.to_base64(),
            username: self.typed_username.to_owned(),
            commitment: proof.commitment().to_base64(),
            response: proof.response().to_base64(),
            client_binding: binding.map(str::to_owned),
        }
    }
}

impl Client {
    /// The `new` payload for this client's record (salt, kdf, `X`).
    pub fn new_payload(&self) -> NewRecordPayload {
        NewRecordPayload {
            salt: self.salt,
            kdf: self.kdf,
            public_key: self.pk,
        }
    }

    /// A `password/change` request proving with this client's key over `start` (a
    /// `password/change/start` answer) for `purpose`, carrying `new` on the wire.
    pub fn change_request_with(
        &self,
        start: &LoginStartResponse,
        purpose: Purpose,
        new: NewRecordPayload,
        binding: Option<&str>,
    ) -> PasswordChangeRequest {
        let ctx = ProofContext::new(
            purpose,
            REALM,
            &self.username,
            start.mode.proof_mode().unwrap_or(Mode::SchnorrV1),
            binding.map_or(WEB_UNBOUND, str::as_bytes),
            start.challenge_id,
            start.nonce,
        )
        .unwrap();
        let proof = prove(&ctx, &self.sk, &self.pk);
        PasswordChangeRequest {
            challenge_id: start.challenge_id.to_base64(),
            commitment: proof.commitment().to_base64(),
            response: proof.response().to_base64(),
            client_binding: binding.map(str::to_owned),
            new,
        }
    }

    /// A correct `password/change` request from this (old) key to `next`'s record.
    pub fn change_request(
        &self,
        start: &LoginStartResponse,
        next: &Client,
    ) -> PasswordChangeRequest {
        let new = next.new_payload();
        let purpose = Purpose::ChangePassword(NewRecord {
            salt: new.salt,
            kdf: new.kdf,
            public_key: new.public_key,
        });
        self.change_request_with(start, purpose, new, None)
    }
}

/// Registers `client` and activates the record through `verify` with the mailed token.
pub fn register_active<L: RateLimiter>(server: &TestServer<L>, client: &Client) {
    let reg = server.register(IP, &client.register_request()).unwrap();
    assert!(reg.created.is_some(), "username was free");
    let verified = server.verify(&verify_request(&reg.mail)).unwrap();
    assert_eq!(Some(verified.user_id), reg.created);
}

/// The `POST /verify` body for a verification mail's token.
pub fn verify_request(mail: &Option<RegistrationMail>) -> VerifyRequest {
    match mail {
        Some(RegistrationMail::Verify { token, .. }) => VerifyRequest {
            token: token.to_base64().to_string(),
        },
        other => panic!("expected a verification mail, got {other:?}"),
    }
}

/// A proof for an unknown username, made with a random key (an attacker guessing a password
/// would derive some key from the fake salt; any key is equivalent).
pub fn unknown_finish_request(typed: &str, start: &LoginStartResponse) -> LoginFinishRequest {
    let username = normalize_username(typed).unwrap();
    let sk = SecretKey::from_scalar(curve25519_dalek::Scalar::from(0xC0FFEE_u64)).unwrap();
    let pk = sk.public_key();
    let ctx = ProofContext::new(
        Purpose::Login,
        REALM,
        &username,
        start.mode.proof_mode().unwrap(),
        WEB_UNBOUND,
        start.challenge_id,
        start.nonce,
    )
    .unwrap();
    let proof = prove(&ctx, &sk, &pk);
    LoginFinishRequest {
        challenge_id: start.challenge_id.to_base64(),
        username: typed.to_owned(),
        commitment: proof.commitment().to_base64(),
        response: proof.response().to_base64(),
        client_binding: None,
    }
}
