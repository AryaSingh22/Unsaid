//! The server state machine: `register`, `verify`, `login/start`, `login/finish`,
//! `password/change/start`, `password/change`, `password/reset/request`,
//! `password/reset/complete`, `upgrade` (both forms), `legacy/login` (SPEC §8.3, §8.4, §9.1,
//! §9.3, §9.4, §9.5, §9.6, §10).

use std::net::IpAddr;

use curve25519_dalek::ristretto::RistrettoPoint;
use rand_core::{OsRng, RngCore};
use subtle::{Choice, ConditionallySelectable};
use unsaid_core::{
    ChallengeId, Commitment, NewRecord, Nonce, NormalizedUsername, Proof, ProofContext, PublicKey,
    Purpose, Response, Timestamp, normalize_username, verify,
};

use crate::config::ServerConfig;
use crate::error::{AuthFault, InternalFault, RequestFault, ServerError};
use crate::legacy::{UPGRADE_TOKEN_TTL_SECS, verify_legacy_login};
use crate::limit::{IpEndpoint, IpKey};
use crate::messages::{
    LegacyLoginRequest, LegacyLoginResponse, LegacyUpgradeOffer, LoginFinishRequest,
    LoginFinishResponse, LoginStartRequest, LoginStartResponse, NewRecordPayload,
    PasswordChangeRequest, PasswordChangeStartRequest, PasswordResetCompleteRequest,
    PasswordResetRequest, RegisterRequest, StatusBody, UpgradeOffer, UpgradeRequest,
    UpgradeTokenRequest, VerifyRequest,
};
use crate::record::{NormalizedEmail, RecordMode, Status, UserId, UserRecord};
use crate::reset::{RESET_TTL_SECS, ResetMail};
use crate::secret::ServerSecret;
use crate::store::{
    Admission, Attempt, BackendError, Challenge, ChallengePurpose, ChallengeStore, Clock,
    PendingReset, PendingUpgrade, PendingVerification, RateLimiter, RegisterOutcome, ResetIssue,
    UnlockEntry, UserStore,
};
use crate::verify::{PENDING_TTL_SECS, RegistrationMail, VerificationToken, VerificationTokenHash};
use crate::wrap::BcryptStart;
use zeroize::Zeroize;

/// Result of [`Server::register`].
///
/// The wire answer is always `202 {"status":"check_email"}` ([`Registration::response`]).
/// [`Registration::created`] and [`Registration::mail`] are for the transport's mail queue only
/// and must never change the response, its headers, its timing or the log (SPEC §10.3). Queue
/// the mail; never send it inside the request.
#[derive(Debug)]
pub struct Registration {
    /// The new record's id, or `None` if nothing was stored.
    pub created: Option<UserId>,
    /// The one mail to queue, always to the request's email (D-050), or `None` when the address
    /// already had [`crate::REGISTRATION_MAILS_PER_WINDOW`] registration mails this hour
    /// (D-059): queue nothing.
    pub mail: Option<RegistrationMail>,
}

/// Result of a successful [`Server::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// The activated user. No session is created (SPEC §9.1).
    pub user_id: UserId,
}

impl Verified {
    /// `200 {"status":"ok"}`.
    pub const fn response(&self) -> StatusBody {
        StatusBody::OK
    }
}

impl Registration {
    /// `202 {"status":"check_email"}`, for both outcomes.
    pub const fn response(&self) -> StatusBody {
        StatusBody::CHECK_EMAIL
    }
}

/// Result of a successful [`Server::login_finish`]. The transport creates the session (S11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginSuccess {
    /// The authenticated user.
    pub user_id: UserId,
    /// The upgrade offer, when the record is older than the server's defaults (SPEC §9.5). Its
    /// `upgrade` challenge is already stored.
    pub upgrade: Option<UpgradeOffer>,
}

impl LoginSuccess {
    /// `200 {"status":"ok"}`, plus `upgrade` when one is offered (SPEC §8.4, §9.5).
    pub const fn response(&self) -> LoginFinishResponse {
        LoginFinishResponse {
            status: "ok",
            upgrade: self.upgrade,
        }
    }
}

/// Result of [`Server::login_finish_mail`] (SPEC §8.3, §10.2, D-093).
///
/// [`LoginFinished::unlock_mail`] is for the transport's mail queue only and never changes the
/// answer (the uniform `401`), its headers, its timing or the log line.
///
/// Its `Debug` redacts [`LoginFinished::unlock_mail`]: `Some` next to a `401` says the proof was
/// correct for a locked account, a password oracle (D-093), as [`LoginVerdict`]'s `Debug` does.
pub struct LoginFinished {
    /// What to answer.
    pub result: Result<LoginSuccess, ServerError>,
    /// The unlock (reset) mail to queue: only when the proof was correct for a `locked`
    /// Schnorr record and its address was under the reset mail cap (SPEC §10.2, §10.4).
    pub unlock_mail: Option<ResetMail>,
}

impl core::fmt::Debug for LoginFinished {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoginFinished")
            .field("result", &self.result)
            .field("unlock_mail", &"<redacted>")
            .finish()
    }
}

/// Result of a successful [`Server::legacy_login`] (SPEC §9.6 step 3). The transport creates the
/// session, as for `login/finish`, and answers [`LegacyLoginSuccess::response`]. The upgrade
/// token's hash is already stored on the record.
#[derive(Debug)]
pub struct LegacyLoginSuccess {
    /// The authenticated user.
    pub user_id: UserId,
    /// The token-authorized upgrade offer (always present: a `legacy-bcrypt` record is always
    /// due).
    pub upgrade: LegacyUpgradeOffer,
}

impl LegacyLoginSuccess {
    /// `200 {"status":"ok", upgrade}` (SPEC §8.4).
    pub const fn response(&self) -> LegacyLoginResponse<'_> {
        LegacyLoginResponse {
            status: "ok",
            upgrade: &self.upgrade,
        }
    }
}

/// Result of a successful [`Server::upgrade`] (SPEC §9.5).
///
/// The record is already swapped. Sessions are left as they are: the password did not change,
/// only how its key is derived and stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upgraded {
    /// The upgraded user.
    pub user_id: UserId,
}

impl Upgraded {
    /// `200 {"status":"ok"}`.
    pub const fn response(&self) -> StatusBody {
        StatusBody::OK
    }
}

/// Result of a successful [`Server::password_change`] (SPEC §9.3).
///
/// The record is already swapped. The transport must now revoke **every** session of
/// [`PasswordChanged::user_id`], the current one included, and give the current browser a new
/// session token (new cookie, old token hash deleted, M8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordChanged {
    /// The user whose password changed.
    pub user_id: UserId,
}

impl PasswordChanged {
    /// `200 {"status":"ok"}`.
    pub const fn response(&self) -> StatusBody {
        StatusBody::OK
    }
}

/// Result of [`Server::reset_request`] (SPEC §9.4).
///
/// The wire answer is always `202 {"status":"check_email"}` ([`ResetRequested::response`]).
/// [`ResetRequested::mail`] is for the transport's mail queue only and must never change the
/// response, its headers, its timing or the log (SPEC §10.3).
#[derive(Debug)]
pub struct ResetRequested {
    /// The mail to queue, or `None` (unknown address, or the address's mail cap is reached).
    pub mail: Option<ResetMail>,
}

impl ResetRequested {
    /// `202 {"status":"check_email"}`, for every outcome.
    pub const fn response(&self) -> StatusBody {
        StatusBody::CHECK_EMAIL
    }
}

/// Result of a successful [`Server::reset_complete`] (SPEC §9.4).
///
/// The record is already replaced and `active`. The transport must now revoke **every** session
/// of [`PasswordReset::user_id`]; it creates none (OQ-22: a reset does not log the user in).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordReset {
    /// The user whose credentials were replaced.
    pub user_id: UserId,
}

impl PasswordReset {
    /// `200 {"status":"ok"}`.
    pub const fn response(&self) -> StatusBody {
        StatusBody::OK
    }
}

/// What [`verify_change_proof`] and [`verify_upgrade_proof`] read from the record they verified
/// against: the swap's compare-and-swap key (SPEC §9.3, §9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeVerified {
    /// The record's user.
    pub user_id: UserId,
    /// The record's `record_rev` when the proof was verified.
    pub record_rev: u64,
}

/// The Unsaid server: configuration, `server_secret`, stores, clock and rate limiter.
#[derive(Debug)]
pub struct Server<U, C, K, L> {
    config: ServerConfig,
    secret: ServerSecret,
    users: U,
    challenges: C,
    clock: K,
    limiter: L,
}

impl<U, C, K, L> Server<U, C, K, L>
where
    U: UserStore,
    C: ChallengeStore,
    K: Clock,
    L: RateLimiter,
{
    /// Assembles a server.
    pub const fn new(
        config: ServerConfig,
        secret: ServerSecret,
        users: U,
        challenges: C,
        clock: K,
        limiter: L,
    ) -> Self {
        Self {
            config,
            secret,
            users,
            challenges,
            clock,
            limiter,
        }
    }

    /// The configuration.
    pub const fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// The user store.
    pub const fn users(&self) -> &U {
        &self.users
    }

    /// The challenge store.
    pub const fn challenges(&self) -> &C {
        &self.challenges
    }

    /// The clock.
    pub const fn clock(&self) -> &K {
        &self.clock
    }

    /// The rate limiter.
    pub const fn limiter(&self) -> &L {
        &self.limiter
    }

    /// `POST /register` (SPEC §8.4, §9.1, §10.3, §10.4).
    ///
    /// Takes a token from `client`'s `register` bucket first. Then validates the request
    /// (username and email normalization, KDF window; `salt` and `public_key` were strictly
    /// decoded with the body), draws a verification token and reserves a mail slot.
    /// A capped request leaves pending records intact. The response stays uniform.
    /// Only requests with a slot can write a pending record and queue mail
    /// (D-050): the verification link if the record was stored, otherwise "account exists" or
    /// "username taken", always to the request's email.
    ///
    /// # Errors
    /// `429` ([`ServerError::RateLimited`]) when `client`'s bucket is empty; `400`
    /// ([`ServerError::InvalidRequest`]) for an invalid request; `500` for a backend failure.
    pub fn register(
        &self,
        client: IpAddr,
        req: &RegisterRequest,
    ) -> Result<Registration, ServerError> {
        self.admit_ip(IpEndpoint::Register, client)?;
        let username = normalize_username(&req.username).map_err(RequestFault::Username)?;
        let email = NormalizedEmail::parse(&req.email).ok_or(RequestFault::Email)?;
        self.config
            .kdf_window()
            .check(&req.kdf)
            .map_err(|_| RequestFault::KdfOutOfWindow)?;
        let now = self.clock.now()?;
        let user_id = UserId::from_bytes(random_bytes()?);
        // Drawn and hashed on every path (equal work); dropped (wiped) unless it is mailed.
        let token = {
            let mut bytes = random_bytes::<{ VerificationToken::LEN }>()?;
            let token = VerificationToken::from_bytes(bytes);
            bytes.zeroize();
            token
        };
        let pending = PendingVerification {
            token_hash: token.hash(),
            expires_at: now
                .unix_seconds()
                .checked_add(PENDING_TTL_SECS)
                .and_then(|t| Timestamp::from_unix_seconds(t).ok())
                .ok_or(ServerError::Internal(InternalFault::Invariant))?,
        };
        let record = UserRecord {
            record_version: UserRecord::VERSION,
            mode: RecordMode::SchnorrV1,
            username: username.clone(),
            user_id,
            salt: Some(req.salt),
            kdf: Some(req.kdf),
            public_key: Some(req.public_key),
            legacy_hash: None,
            bcrypt: None,
            opaque_record: None,
            email: email.clone(),
            status: Status::PendingVerification,
            record_rev: 0,
            created_at: now,
            updated_at: now,
        };
        // A capped retry must not replace the pending record behind the last mailed link.
        if !self.limiter.take_registration_mail(&email, now)? {
            self.users.find_by_username(&username)?;
            self.limiter.record_registration(&username, false)?;
            return Ok(Registration {
                created: None,
                mail: None,
            });
        }
        let outcome = self.users.register_pending(record, pending, now)?;
        let created = (outcome == RegisterOutcome::Created).then_some(user_id);
        // A new record starts with a clean counter (SPEC §10.4 M14); a taken name resets nothing.
        self.limiter
            .record_registration(&username, created.is_some())?;
        let mail = Some(match outcome {
            RegisterOutcome::Created => RegistrationMail::Verify {
                to: email,
                username,
                token,
            },
            RegisterOutcome::EmailTaken => RegistrationMail::AccountExists { to: email },
            RegisterOutcome::UsernameTaken => RegistrationMail::UsernameTaken {
                to: email,
                username,
            },
        });
        Ok(Registration { created, mail })
    }

    /// `POST /verify` (SPEC §8.4, §9.1): [`decode_verify_token`], then one
    /// [`UserStore::activate`]. Success makes the record `active`; no session is created.
    ///
    /// # Errors
    /// `400` for a malformed body; the uniform `401` for a malformed, unknown, used, replaced or
    /// expired token; `500` for a backend failure.
    pub fn verify(&self, req: &VerifyRequest) -> Result<Verified, ServerError> {
        let token_hash = decode_verify_token(req)?;
        let now = self.clock.now()?;
        let user_id = self
            .users
            .activate(&token_hash, now)?
            .ok_or(AuthFault::UnknownToken)?;
        Ok(Verified { user_id })
    }

    /// `POST /login/start` (SPEC §8.4, §10.2, §10.4).
    ///
    /// Takes a token from `client`'s `login/start` bucket first. Per-account backoff does not
    /// apply here: challenges keep being issued during backoff, and the limit is enforced at
    /// finish (SPEC §10.4). Always computes the fake salt, then answers with the record's salt, `kdf` and mode, or
    /// for an unknown username with the fake template (fake salt, current default `kdf`,
    /// `schnorr-v1`). Pending and locked records answer like active ones (OQ-16). A
    /// `legacy-bcrypt` record answers its mode with the template's salt and `kdf` (it has
    /// neither, SPEC §9.6 step 1); a wrapped record adds its `bcrypt` cost and salt (SPEC §8.4).
    /// Either way a real challenge is stored.
    ///
    /// # Errors
    /// `429` ([`ServerError::RateLimited`]) when `client`'s bucket is empty; `400` if the
    /// username fails normalization; `500` for a backend failure.
    pub fn login_start(
        &self,
        client: IpAddr,
        req: &LoginStartRequest,
    ) -> Result<LoginStartResponse, ServerError> {
        self.admit_ip(IpEndpoint::LoginStart, client)?;
        let username = normalize_username(&req.username).map_err(RequestFault::Username)?;
        // Equal work (SPEC §10.2 M4): every start computes the fake salt.
        let fake_salt = self.secret.fake_salt(&username)?;
        let record = self.users.find_by_username(&username)?;
        let params = start_params(&self.config, fake_salt, record.as_ref());
        let challenge = self.issue_challenge(username, ChallengePurpose::Login)?;
        Ok(params.response(&challenge))
    }

    /// `POST /login/finish` (SPEC §8.3), without the unlock mail: [`Server::login_finish_mail`]
    /// with its [`LoginFinished::unlock_mail`] dropped. The store work is the same; use this
    /// only where no mail is sent (tests, fuzzing).
    ///
    /// # Errors
    /// As [`Server::login_finish_mail`]'s [`LoginFinished::result`].
    pub fn login_finish(&self, req: &LoginFinishRequest) -> Result<LoginSuccess, ServerError> {
        self.login_finish_mail(req).result
    }

    /// `POST /login/finish` (SPEC §8.3, §10.2, §10.4).
    ///
    /// Order: normalize the username (`400` on failure); decode `challenge_id`; **consume** the
    /// challenge atomically; check expiry, username and purpose; ask the rate limiter, which
    /// refuses during backoff and otherwise counts the attempt before anything is verified
    /// (SPEC §10.4); read the record; check the client binding (SPEC §13.3); decode `R` and `s`
    /// strictly; verify with equal work for known and unknown users ([`verify_login_attempt`]).
    /// A success clears the counter and, if the record is older than the defaults
    /// ([`upgrade_due`]), stores an `upgrade` challenge and offers it (SPEC §9.5).
    ///
    /// Every **counted** rejection (the uniform `401` after the attempt was counted) then makes
    /// one [`UserStore::issue_unlock`] call with a freshly drawn reset token (D-093): on the
    /// record's address entry, issuing only when the proof was correct for a `locked` record
    /// ([`LoginVerdict::unlock`]) and the address is under the reset mail cap; on an entry of
    /// the username's own when there is no record. A rejection that reaches the lock threshold
    /// then calls [`UserStore::lock`], for known and unknown usernames alike; a locked record
    /// rejects even a correct proof.
    pub fn login_finish_mail(&self, req: &LoginFinishRequest) -> LoginFinished {
        let mut unlock_mail = None;
        let result = self.login_finish_inner(req, &mut unlock_mail);
        LoginFinished {
            result,
            unlock_mail,
        }
    }

    fn login_finish_inner(
        &self,
        req: &LoginFinishRequest,
        unlock_mail: &mut Option<ResetMail>,
    ) -> Result<LoginSuccess, ServerError> {
        let username = normalize_username(&req.username).map_err(RequestFault::Username)?;
        let challenge_id = ChallengeId::from_base64(&req.challenge_id)
            .map_err(|_| AuthFault::MalformedChallengeId)?;
        let now = self.clock.now()?;
        let challenge = self
            .challenges
            .consume(&challenge_id)?
            .ok_or(AuthFault::UnknownChallenge)?;
        check_challenge(&challenge, &username, ChallengePurpose::Login, now)?;
        let lock_if_rejected = match self.limiter.begin_attempt(&username, now)? {
            Attempt::Verify { lock_if_rejected } => lock_if_rejected,
            Attempt::Limited { retry_after_secs } => {
                return Err(ServerError::RateLimited { retry_after_secs });
            }
        };
        // The record first, then the proof fields (the router's order).
        let record = self.users.find_by_username(&username)?;
        let verdict = decode_login_proof(&self.config, req).and_then(|proof| {
            verify_login_attempt(
                &self.config,
                &self.secret,
                &username,
                &challenge,
                &proof,
                record.as_ref(),
                now,
            )
        });
        // A proof that does not even decode is never correct.
        let unlock = verdict
            .as_ref()
            .map_or(Choice::from(0), LoginVerdict::unlock);
        let result = verdict.and_then(LoginVerdict::into_result);
        match &result {
            Ok(_) => self.limiter.record_success(&username)?,
            Err(ServerError::InvalidCredentials(_)) => {
                *unlock_mail = self.unlock_step(&username, record.as_ref(), unlock, now)?;
                if lock_if_rejected {
                    self.users.lock(&username, now)?;
                }
            }
            Err(_) => {}
        }
        let user_id = result?;
        // Only reached for a real, active record whose proof verified.
        let due = record
            .as_ref()
            .is_some_and(|r| upgrade_due(&self.config, r));
        let upgrade = if due {
            let c = self.issue_challenge(username, ChallengePurpose::Upgrade)?;
            Some(UpgradeOffer {
                kdf: *self.config.default_kdf(),
                mode: RecordMode::SchnorrV1,
                challenge_id: c.id,
                nonce: c.nonce,
                expires_at: c.expires_at,
            })
        } else {
            None
        };
        Ok(LoginSuccess { user_id, upgrade })
    }

    /// The unlock step of a counted `login/finish` rejection (SPEC §10.2, D-093): a reset token
    /// drawn on every path, one [`UserStore::issue_unlock`], and the unlock mail when a token
    /// was issued.
    fn unlock_step(
        &self,
        username: &NormalizedUsername,
        record: Option<&UserRecord>,
        unlock: Choice,
        now: Timestamp,
    ) -> Result<Option<ResetMail>, ServerError> {
        let token = fresh_token()?;
        let pending = PendingReset {
            token_hash: token.hash(),
            expires_at: reset_deadline(now)?,
        };
        let entry = match record {
            Some(r) => UnlockEntry::Account {
                email: &r.email,
                issue_for: bool::from(unlock).then_some(r.user_id),
            },
            None => UnlockEntry::Unknown(username),
        };
        let issued = self.users.issue_unlock(entry, pending, now)?;
        Ok(match record {
            Some(r) if issued => Some(ResetMail {
                to: r.email.clone(),
                username: r.username.clone(),
                token,
            }),
            _ => None,
        })
    }

    /// `POST /password/change/start` `{}` (SPEC §9.3, OQ-8) for the session's user.
    ///
    /// The transport authenticates the session and passes its user's normalized username; the
    /// body (already decoded, so it is exactly `{}`) names nobody. Answers in the `login/start`
    /// shape with the record's salt, `kdf` and mode and a fresh `change-password` challenge.
    /// Challenges keep being issued during backoff; the limit is enforced at `password/change`
    /// (SPEC §10.4). No per-IP bucket: a session is required.
    ///
    /// # Errors
    /// The uniform `401` ([`AuthFault::UnknownSessionUser`]) if the user has no record; `500` for
    /// a backend failure.
    pub fn password_change_start(
        &self,
        session_user: &NormalizedUsername,
        _req: &PasswordChangeStartRequest,
    ) -> Result<LoginStartResponse, ServerError> {
        let record = self
            .users
            .find_by_username(session_user)?
            .ok_or(AuthFault::UnknownSessionUser)?;
        let fake_salt = self.secret.fake_salt(session_user)?;
        let params = start_params(&self.config, fake_salt, Some(&record));
        let challenge =
            self.issue_challenge(session_user.clone(), ChallengePurpose::ChangePassword)?;
        Ok(params.response(&challenge))
    }

    /// `POST /password/change` (SPEC §9.3) for the session's user (see
    /// [`Server::password_change_start`]).
    ///
    /// Order: the `new` payload first ([`check_new_record`], `400` without touching the
    /// challenge, SPEC §8.5); decode `challenge_id`; **consume** the challenge; expiry, username
    /// (the session's) and purpose `change-password`; count the attempt (SPEC §10.4: every proof
    /// verification counts, so a stolen session gets no free guesses); binding and strict `R`,
    /// `s`; read the record and verify with `purpose = change-password` and `ACTION` = the new
    /// record ([`verify_change_proof`]); lock at the threshold or clear the counter, as in
    /// `login/finish`; then one compare-and-swap on the `record_rev` read for verification
    /// ([`UserStore::swap_credentials`]). The transport then revokes every session of the user
    /// and issues a new one ([`PasswordChanged`]).
    ///
    /// # Errors
    /// `400` for an invalid `new`; the uniform `401` for every authentication failure; `409`
    /// ([`ServerError::Conflict`]) if the record changed after verification; `429` during
    /// backoff; `500` for a backend failure.
    pub fn password_change(
        &self,
        session_user: &NormalizedUsername,
        req: &PasswordChangeRequest,
    ) -> Result<PasswordChanged, ServerError> {
        let new = check_new_record(&self.config, &req.new)?;
        let user_id = self.proven_swap(
            session_user,
            &req.challenge_id,
            ChallengePurpose::ChangePassword,
            &new,
            |config| decode_change_proof(config, req),
        )?;
        Ok(PasswordChanged { user_id })
    }

    /// `POST /upgrade` (SPEC §9.5, OQ-10, OQ-17) for the session's user, with the proof form
    /// (the token form is [`Server::upgrade_with_token`]; a transport decodes
    /// [`crate::UpgradeBody`] and calls the one that matches).
    ///
    /// The order of [`Server::password_change`]: the `new` payload first
    /// ([`check_upgrade_record`]: the KDF window, and costs at least the current default; `400`
    /// without touching the challenge); then consume the challenge; expiry, username (the
    /// session's) and purpose `upgrade`; count the attempt; binding and strict `R`, `s`; verify
    /// the *old* key with `purpose = upgrade` and `ACTION` = the new record
    /// ([`verify_upgrade_proof`]); lock at the threshold or clear the counter; one
    /// compare-and-swap on the `record_rev` read for verification. Sessions stay as they are
    /// ([`Upgraded`]).
    ///
    /// # Errors
    /// `400` for an invalid `new`; the uniform `401` for every authentication failure; `409` if
    /// the record changed after verification; `429` during backoff; `500` for a backend failure.
    pub fn upgrade(
        &self,
        session_user: &NormalizedUsername,
        req: &UpgradeRequest,
    ) -> Result<Upgraded, ServerError> {
        let new = check_upgrade_record(&self.config, &req.new)?;
        let user_id = self.proven_swap(
            session_user,
            &req.challenge_id,
            ChallengePurpose::Upgrade,
            &new,
            |config| decode_upgrade_proof(config, req),
        )?;
        Ok(Upgraded { user_id })
    }

    /// `POST /upgrade` with the token form `{upgrade_token, new}` (SPEC §9.5, §9.6 step 4,
    /// D-024) for the session's user, whose `legacy-bcrypt` record has no key to prove.
    ///
    /// Order: the `new` payload first ([`check_upgrade_record`], `400` without touching the
    /// token, SPEC §8.5); the token, strictly decoded and hashed ([`decode_upgrade_token`],
    /// `401`); then **one atomic** [`UserStore::upgrade_legacy`] on the session user's record:
    /// consume the token, swap to `schnorr-v1`, delete `legacy_hash` (`401` if the token is
    /// unknown, used, expired, or not this user's). Not a proof verification, so the account
    /// counter is untouched (a 256-bit token cannot be guessed). Sessions are kept.
    ///
    /// # Errors
    /// `400` for an invalid `new`; the uniform `401` for a bad or dead token; `500` for a
    /// backend failure.
    pub fn upgrade_with_token(
        &self,
        session_user: &NormalizedUsername,
        req: &UpgradeTokenRequest,
    ) -> Result<Upgraded, ServerError> {
        let new = check_upgrade_record(&self.config, &req.new)?;
        let token_hash = decode_upgrade_token(req)?;
        let now = self.clock.now()?;
        let user_id = self
            .users
            .upgrade_legacy(session_user, &token_hash, &new, now)?
            .ok_or(AuthFault::UnknownUpgradeToken)?;
        Ok(Upgraded { user_id })
    }

    /// `POST /legacy/login` (SPEC §9.6 lazy path, D-024, D-054).
    ///
    /// Order: take a token from `client`'s `legacy/login` bucket (`429`); normalize the username
    /// (`400`); count the attempt exactly as `login/finish` does (`429` during backoff, SPEC
    /// §10.4); read the record and check the password with one bcrypt and equal work
    /// ([`verify_legacy_login`]: unknown and non-legacy users against a dummy hash; `401`); lock
    /// at the threshold or clear the counter; draw a 32-byte upgrade token and store its SHA-256
    /// on the record ([`UserStore::set_upgrade_token`], 15 min; `409` if the record changed
    /// meanwhile). The transport then creates the session and answers
    /// [`LegacyLoginSuccess::response`].
    ///
    /// # Errors
    /// `429` when `client`'s bucket is empty or during backoff; `400` for a bad username; the
    /// uniform `401` for every authentication failure; `409` if the record changed after the
    /// check; `500` for a backend failure.
    pub fn legacy_login(
        &self,
        client: IpAddr,
        req: &LegacyLoginRequest,
    ) -> Result<LegacyLoginSuccess, ServerError> {
        self.admit_ip(IpEndpoint::LegacyLogin, client)?;
        let username = normalize_username(&req.username).map_err(RequestFault::Username)?;
        let now = self.clock.now()?;
        let lock_if_rejected = match self.limiter.begin_attempt(&username, now)? {
            Attempt::Verify { lock_if_rejected } => lock_if_rejected,
            Attempt::Limited { retry_after_secs } => {
                return Err(ServerError::RateLimited { retry_after_secs });
            }
        };
        let result = self
            .users
            .find_by_username(&username)
            .map_err(ServerError::from)
            .and_then(|record| {
                verify_legacy_login(&self.config, &self.secret, &username, req, record.as_ref())
            });
        match &result {
            Ok(_) => self.limiter.record_success(&username)?,
            Err(ServerError::InvalidCredentials(_)) if lock_if_rejected => {
                self.users.lock(&username, now)?;
            }
            Err(_) => {}
        }
        let user_id = result?;
        let token = {
            let mut bytes = random_bytes::<{ VerificationToken::LEN }>()?;
            let token = VerificationToken::from_bytes(bytes);
            bytes.zeroize();
            token
        };
        let expires_at = now
            .unix_seconds()
            .checked_add(UPGRADE_TOKEN_TTL_SECS)
            .and_then(|t| Timestamp::from_unix_seconds(t).ok())
            .ok_or(ServerError::Internal(InternalFault::Invariant))?;
        let pending = PendingUpgrade {
            token_hash: token.hash(),
            expires_at,
        };
        if !self.users.set_upgrade_token(&username, pending, now)? {
            return Err(ServerError::Conflict);
        }
        Ok(LegacyLoginSuccess {
            user_id,
            upgrade: LegacyUpgradeOffer {
                kdf: *self.config.default_kdf(),
                upgrade_token: token,
                expires_at,
                mode: RecordMode::SchnorrV1,
            },
        })
    }

    /// The shared body of `password/change` and `upgrade` after `new` was validated: decode
    /// `challenge_id`; **consume** the challenge; expiry, username and `purpose`; count the
    /// attempt (SPEC §10.4: every proof verification counts, so a stolen session gets no free
    /// guesses); `decode` the binding and `R`, `s`; read the record and verify with `purpose`
    /// and `ACTION` = `new`; lock at the threshold or clear the counter, as in `login/finish`;
    /// then one compare-and-swap on the `record_rev` read for verification.
    fn proven_swap<'c>(
        &'c self,
        session_user: &NormalizedUsername,
        challenge_id: &str,
        purpose: ChallengePurpose,
        new: &NewRecord,
        decode: impl FnOnce(&'c ServerConfig) -> Result<LoginProof<'c>, ServerError>,
    ) -> Result<UserId, ServerError> {
        let challenge_id =
            ChallengeId::from_base64(challenge_id).map_err(|_| AuthFault::MalformedChallengeId)?;
        let now = self.clock.now()?;
        let challenge = self
            .challenges
            .consume(&challenge_id)?
            .ok_or(AuthFault::UnknownChallenge)?;
        check_challenge(&challenge, session_user, purpose, now)?;
        let lock_if_rejected = match self.limiter.begin_attempt(session_user, now)? {
            Attempt::Verify { lock_if_rejected } => lock_if_rejected,
            Attempt::Limited { retry_after_secs } => {
                return Err(ServerError::RateLimited { retry_after_secs });
            }
        };
        let result = decode(&self.config).and_then(|proof| {
            let record = self.users.find_by_username(session_user)?;
            verify_swap_proof(
                &self.config,
                &self.secret,
                session_user,
                &challenge,
                swap_purpose(purpose, *new)?,
                &proof,
                record.as_ref(),
                now,
            )
        });
        match &result {
            Ok(_) => self.limiter.record_success(session_user)?,
            Err(ServerError::InvalidCredentials(_)) if lock_if_rejected => {
                self.users.lock(session_user, now)?;
            }
            Err(_) => {}
        }
        let verified = result?;
        if !self
            .users
            .swap_credentials(session_user, verified.record_rev, new, now)?
        {
            return Err(ServerError::Conflict);
        }
        Ok(verified.user_id)
    }

    /// `POST /password/reset/request` (SPEC §8.4, §9.4, §10.3, §10.4, D-052).
    ///
    /// Takes a token from `client`'s `password/reset/request` bucket first. Then normalizes the
    /// email (`400`), draws a reset token, and makes **one** [`UserStore::issue_reset`] call, on
    /// every path. Every path returns `Ok` with the same response; a mail is queued only when a
    /// token was issued (a present account of any status, under the mail cap).
    ///
    /// # Errors
    /// `429` when `client`'s bucket is empty; `400` for an invalid request; `500` for a backend
    /// failure.
    pub fn reset_request(
        &self,
        client: IpAddr,
        req: &PasswordResetRequest,
    ) -> Result<ResetRequested, ServerError> {
        self.admit_ip(IpEndpoint::ResetRequest, client)?;
        let email = NormalizedEmail::parse(&req.email).ok_or(RequestFault::Email)?;
        let now = self.clock.now()?;
        // Drawn and hashed on every path (equal work); dropped (wiped) unless it is mailed.
        let token = fresh_token()?;
        let pending = PendingReset {
            token_hash: token.hash(),
            expires_at: reset_deadline(now)?,
        };
        let mail = match self.users.issue_reset(&email, pending, now)? {
            ResetIssue::Issued { username, .. } => Some(ResetMail {
                to: email,
                username,
                token,
            }),
            ResetIssue::Capped | ResetIssue::Unknown => None,
        };
        Ok(ResetRequested { mail })
    }

    /// `POST /password/reset/complete` (SPEC §8.4, §9.4, OQ-21, OQ-22, D-052).
    ///
    /// Order: the `new` payload first ([`check_new_record`], `400` without touching the token,
    /// SPEC §8.5); the token, strictly decoded and hashed ([`decode_reset_token`], `401`);
    /// **consume** it ([`UserStore::consume_reset`], `401` if unknown, used or expired); read the
    /// account by the token's `user_id` (`401` if it is gone); one compare-and-swap on that
    /// read's `record_rev` ([`UserStore::reset_credentials`]: new credentials, `status = active`;
    /// `409` if lost, the token stays consumed); clear the account's failure counter. The
    /// transport then revokes every session of the user and creates none ([`PasswordReset`]).
    ///
    /// # Errors
    /// `400` for an invalid `new`; the uniform `401` for a bad, unknown, used or expired token;
    /// `409` ([`ServerError::Conflict`]) if the record changed between the read and the swap;
    /// `500` for a backend failure.
    pub fn reset_complete(
        &self,
        req: &PasswordResetCompleteRequest,
    ) -> Result<PasswordReset, ServerError> {
        let new = check_new_record(&self.config, &req.new)?;
        let token_hash = decode_reset_token(req)?;
        let now = self.clock.now()?;
        let user_id = self
            .users
            .consume_reset(&token_hash, now)?
            .ok_or(AuthFault::UnknownResetToken)?;
        let record = self
            .users
            .find_by_user_id(&user_id)?
            .ok_or(AuthFault::ResetAccountGone)?;
        // This native flow only creates Schnorr credentials.
        if record.mode == RecordMode::OpaqueV1 {
            return Err(ServerError::Conflict);
        }
        if !self
            .users
            .reset_credentials(&user_id, record.record_rev, &new, now)?
        {
            return Err(ServerError::Conflict);
        }
        // Reset is the email flow that unlocks the account (SPEC §10.4).
        self.limiter.record_success(&record.username)?;
        Ok(PasswordReset { user_id })
    }

    /// Takes one token from `client`'s bucket for `endpoint` (SPEC §10.4). Runs before anything
    /// that depends on the username, so a `429` here is identical for known and unknown names.
    fn admit_ip(&self, endpoint: IpEndpoint, client: IpAddr) -> Result<(), ServerError> {
        let now = self.clock.now()?;
        match self
            .limiter
            .take_ip_token(endpoint, IpKey::new(client), now)?
        {
            Admission::Proceed => Ok(()),
            Admission::Limited { retry_after_secs } => {
                Err(ServerError::RateLimited { retry_after_secs })
            }
        }
    }

    /// Creates and stores a fresh challenge for `username` and `purpose` (SPEC §8.4).
    fn issue_challenge(
        &self,
        username: NormalizedUsername,
        purpose: ChallengePurpose,
    ) -> Result<Challenge, ServerError> {
        let now = self.clock.now()?;
        let expires_at = now
            .unix_seconds()
            .checked_add(self.config.challenge_ttl_secs())
            .and_then(|t| Timestamp::from_unix_seconds(t).ok())
            .ok_or(ServerError::Internal(InternalFault::Invariant))?;
        let challenge = Challenge {
            id: ChallengeId::from_bytes(random_bytes()?),
            nonce: Nonce::from_bytes(random_bytes()?),
            username,
            purpose,
            expires_at,
        };
        self.challenges.put(challenge.clone())?;
        Ok(challenge)
    }
}

/// The challenge checks of SPEC §8.3, in order: not expired (valid while `now < expires_at`),
/// issued for `username`, issued for `purpose`. Run after the challenge was consumed and before
/// the attempt is counted by the rate limiter, so a stale or misdirected challenge never counts.
///
/// Shared by [`Server::login_finish`] and the transports that keep challenges themselves (the
/// TypeScript server through WASM, D-042).
///
/// # Errors
/// The uniform `401` ([`ServerError::InvalidCredentials`]) with [`AuthFault::ExpiredChallenge`],
/// [`AuthFault::UsernameMismatch`] or [`AuthFault::PurposeMismatch`].
pub fn check_challenge(
    challenge: &Challenge,
    username: &NormalizedUsername,
    purpose: ChallengePurpose,
    now: Timestamp,
) -> Result<(), ServerError> {
    if now >= challenge.expires_at {
        return Err(AuthFault::ExpiredChallenge.into());
    }
    if challenge.username != *username {
        return Err(AuthFault::UsernameMismatch.into());
    }
    if challenge.purpose != purpose {
        return Err(AuthFault::PurposeMismatch.into());
    }
    Ok(())
}

/// The stored lookup key of a `POST /verify` request: its token, strictly decoded (32 bytes of
/// base64url), hashed with SHA-256 (SPEC §9.1, D-028). The token bytes are wiped before this
/// returns. Shared by [`Server::verify`] and the WASM helpers (D-042).
///
/// # Errors
/// The uniform `401` with [`AuthFault::MalformedToken`]: a bad token in a well-formed body is
/// an authentication failure, like an unknown one (D-050).
pub fn decode_verify_token(req: &VerifyRequest) -> Result<VerificationTokenHash, ServerError> {
    let token =
        VerificationToken::from_base64(&req.token).map_err(|_| AuthFault::MalformedToken)?;
    Ok(token.hash())
}

/// The stored lookup key of a `password/reset/complete` request: its token, strictly decoded
/// (32 bytes of base64url), hashed with SHA-256 (SPEC §9.4). The token bytes are wiped before
/// this returns. Run after [`check_new_record`] (SPEC §8.5). Shared by
/// [`Server::reset_complete`] and the WASM helpers (D-042).
///
/// # Errors
/// The uniform `401` with [`AuthFault::MalformedResetToken`].
pub fn decode_reset_token(
    req: &PasswordResetCompleteRequest,
) -> Result<VerificationTokenHash, ServerError> {
    let token =
        VerificationToken::from_base64(&req.token).map_err(|_| AuthFault::MalformedResetToken)?;
    Ok(token.hash())
}

/// The stored lookup key of an `upgrade` token request: its token, strictly decoded (32 bytes of
/// base64url), hashed with SHA-256 (SPEC §9.6 step 4). The token bytes are wiped before this
/// returns. Run after [`check_upgrade_record`] (SPEC §8.5). Shared by
/// [`Server::upgrade_with_token`] and the WASM helpers (D-042).
///
/// # Errors
/// The uniform `401` with [`AuthFault::MalformedUpgradeToken`].
pub fn decode_upgrade_token(
    req: &UpgradeTokenRequest,
) -> Result<VerificationTokenHash, ServerError> {
    let token = VerificationToken::from_base64(&req.upgrade_token)
        .map_err(|_| AuthFault::MalformedUpgradeToken)?;
    Ok(token.hash())
}

/// What `login/start` and `password/change/start` answer besides the challenge (SPEC §8.4):
/// see [`start_params`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartParams {
    /// The record's salt, or the fake salt.
    pub salt: unsaid_core::Salt,
    /// The record's `kdf`, or the current default.
    pub kdf: unsaid_core::KdfParams,
    /// The record's mode, or `schnorr-v1`.
    pub mode: RecordMode,
    /// A wrapped record's bcrypt cost and salt (SPEC §9.6); `None` for every other answer.
    pub bcrypt: Option<BcryptStart>,
}

impl StartParams {
    /// The `login/start`-shaped answer with `challenge`.
    pub const fn response(&self, challenge: &Challenge) -> LoginStartResponse {
        LoginStartResponse {
            challenge_id: challenge.id,
            nonce: challenge.nonce,
            salt: self.salt,
            kdf: self.kdf,
            mode: self.mode,
            expires_at: challenge.expires_at,
            bcrypt: self.bcrypt,
        }
    }
}

/// The `salt`, `kdf`, mode and `bcrypt` that `login/start` and `password/change/start` answer
/// (SPEC §8.4, §10.2): a Schnorr record's own (a wrapped one with its `bcrypt` cost and salt,
/// SPEC §9.6); for an unknown username the fake template (fake salt, default `kdf`,
/// `schnorr-v1`, no `bcrypt`); for a `legacy-bcrypt` or `opaque-v1` record, which has neither
/// salt nor `kdf`, the template's salt and `kdf` with its own mode (SPEC §9.6 step 1; for
/// `opaque-v1` the client then runs `/opaque/login/*`, D-063).
pub fn start_params(
    config: &ServerConfig,
    fake_salt: unsaid_core::Salt,
    record: Option<&UserRecord>,
) -> StartParams {
    let template = StartParams {
        salt: fake_salt,
        kdf: *config.default_kdf(),
        mode: RecordMode::SchnorrV1,
        bcrypt: None,
    };
    match record {
        Some(r) => match r.schnorr() {
            Some((salt, kdf, _)) => StartParams {
                salt,
                kdf,
                mode: r.mode,
                bcrypt: r.bcrypt.as_ref().map(crate::wrap::WrapParams::start),
            },
            None => StartParams {
                mode: r.mode,
                ..template
            },
        },
        None => template,
    }
}

/// The proof fields of a `login/finish`, `password/change` or `upgrade` request after the
/// client-binding check (SPEC §13.3) and strict decoding of `R` and `s`. Only
/// [`decode_login_proof`], [`decode_change_proof`] and [`decode_upgrade_proof`] build one, so verification never sees a binding outside the accepted
/// set.
#[derive(Clone, Debug)]
pub struct LoginProof<'c> {
    /// The server's own copy of the accepted binding (borrowed from the [`ServerConfig`]).
    binding: &'c [u8],
    proof: Proof,
}

/// Checks a `login/finish` request's `client_binding` against the accept set
/// ([`ServerConfig::accept_client_binding`]) and strictly decodes `commitment` and `response`
/// (SPEC §8.3). Run after the attempt was counted: every failure here is a counted failure.
///
/// # Errors
/// The uniform `401` with [`AuthFault::ClientBindingRejected`],
/// [`AuthFault::MalformedCommitment`] or [`AuthFault::MalformedResponse`].
pub fn decode_login_proof<'c>(
    config: &'c ServerConfig,
    req: &LoginFinishRequest,
) -> Result<LoginProof<'c>, ServerError> {
    decode_proof_fields(
        config,
        req.client_binding.as_deref(),
        &req.commitment,
        &req.response,
    )
}

/// [`decode_login_proof`] for an `upgrade` request (SPEC §9.5, OQ-19: the binding rules are
/// those of login).
///
/// # Errors
/// As [`decode_login_proof`].
pub fn decode_upgrade_proof<'c>(
    config: &'c ServerConfig,
    req: &UpgradeRequest,
) -> Result<LoginProof<'c>, ServerError> {
    decode_proof_fields(
        config,
        req.client_binding.as_deref(),
        &req.commitment,
        &req.response,
    )
}

/// [`decode_login_proof`] for a `password/change` request (SPEC §9.3, OQ-19: the binding rules
/// are those of login).
///
/// # Errors
/// As [`decode_login_proof`].
pub fn decode_change_proof<'c>(
    config: &'c ServerConfig,
    req: &PasswordChangeRequest,
) -> Result<LoginProof<'c>, ServerError> {
    decode_proof_fields(
        config,
        req.client_binding.as_deref(),
        &req.commitment,
        &req.response,
    )
}

fn decode_proof_fields<'c>(
    config: &'c ServerConfig,
    client_binding: Option<&str>,
    commitment: &str,
    response: &str,
) -> Result<LoginProof<'c>, ServerError> {
    let binding = config
        .accept_client_binding(client_binding)
        .ok_or(AuthFault::ClientBindingRejected)?;
    let commitment =
        Commitment::from_base64(commitment).map_err(|_| AuthFault::MalformedCommitment)?;
    let response = Response::from_base64(response).map_err(|_| AuthFault::MalformedResponse)?;
    Ok(LoginProof {
        binding,
        proof: Proof::new(commitment, response),
    })
}

/// Validates a strictly decoded `new` payload (SPEC §8.5): its `kdf` must lie inside the
/// accepted window (`salt` and the non-identity `public_key` were checked by the decoder).
/// Run **first** on every endpoint that carries `new`, so an invalid one is `400` without
/// consuming the challenge or token.
///
/// # Errors
/// `400` ([`RequestFault::KdfOutOfWindow`]).
pub fn check_new_record(
    config: &ServerConfig,
    new: &NewRecordPayload,
) -> Result<NewRecord, ServerError> {
    config
        .kdf_window()
        .check(&new.kdf)
        .map_err(|_| RequestFault::KdfOutOfWindow)?;
    Ok(NewRecord {
        salt: new.salt,
        kdf: new.kdf,
        public_key: new.public_key,
    })
}

/// Whether `record` is older than the server's current defaults and is offered an upgrade at
/// login (SPEC §9.5): its `record_version` is below [`UserRecord::VERSION`], its mode is not
/// `schnorr-v1`, or any of its KDF costs is below the matching cost of the current default
/// `kdf` (D-053). A record whose costs all reach the default is never offered one, even if they
/// differ from it. An `opaque-v1` record is never offered one (D-063): it has no Schnorr key to
/// prove with, it logs in only through `/opaque/login/*`, and moving it to `schnorr-v1` would
/// lose OPAQUE's breach resistance.
pub fn upgrade_due(config: &ServerConfig, record: &UserRecord) -> bool {
    if record.mode == RecordMode::OpaqueV1 {
        return false;
    }
    record.record_version < UserRecord::VERSION
        || record.mode != RecordMode::SchnorrV1
        || !record
            .kdf
            .is_some_and(|kdf| kdf.all_at_least(config.default_kdf()))
}

/// Validates an `upgrade`'s `new` payload (SPEC §8.5, §9.5): [`check_new_record`], and every
/// KDF cost at least the current default's, so the upgraded record is not due again (D-053).
/// Run **first**, as for every endpoint that carries `new`.
///
/// # Errors
/// `400` ([`RequestFault::KdfOutOfWindow`], [`RequestFault::KdfBelowDefault`]).
pub fn check_upgrade_record(
    config: &ServerConfig,
    new: &NewRecordPayload,
) -> Result<NewRecord, ServerError> {
    let checked = check_new_record(config, new)?;
    if !checked.kdf.all_at_least(config.default_kdf()) {
        return Err(RequestFault::KdfBelowDefault.into());
    }
    Ok(checked)
}

/// The verification step of `upgrade` (SPEC §9.5): as [`verify_change_proof`], with
/// `purpose = upgrade`, so a login or change-password proof never verifies here. `challenge`
/// must have passed [`check_challenge`] for `username` and [`ChallengePurpose::Upgrade`].
///
/// # Errors
/// As [`verify_change_proof`].
#[allow(clippy::too_many_arguments)]
pub fn verify_upgrade_proof(
    config: &ServerConfig,
    secret: &ServerSecret,
    username: &NormalizedUsername,
    challenge: &Challenge,
    new: &NewRecord,
    proof: &LoginProof<'_>,
    record: Option<&UserRecord>,
    now: Timestamp,
) -> Result<ChangeVerified, ServerError> {
    verify_swap_proof(
        config,
        secret,
        username,
        challenge,
        Purpose::Upgrade(*new),
        proof,
        record,
        now,
    )
}

/// The verification step of `password/change` (SPEC §9.3): as [`verify_login_proof`], with
/// `purpose = change-password` and `ACTION` = `new` (SPEC §8.1), so a login proof, or a change
/// proof for another `new` record, never verifies. Returns the record's user id and the
/// `record_rev` it had, the compare-and-swap key of the swap.
///
/// `challenge` must have passed [`check_challenge`] for `username` and
/// [`ChallengePurpose::ChangePassword`]. Equal work for a missing record, as for login.
///
/// # Errors
/// The uniform `401` ([`AuthFault::ProofRejected`]) for a wrong proof, a missing record or a
/// record that is not active (or a wrapped record past its upgrade period at `now`, SPEC §9.6);
/// `500` if an internal invariant fails.
#[allow(clippy::too_many_arguments)]
pub fn verify_change_proof(
    config: &ServerConfig,
    secret: &ServerSecret,
    username: &NormalizedUsername,
    challenge: &Challenge,
    new: &NewRecord,
    proof: &LoginProof<'_>,
    record: Option<&UserRecord>,
    now: Timestamp,
) -> Result<ChangeVerified, ServerError> {
    verify_swap_proof(
        config,
        secret,
        username,
        challenge,
        Purpose::ChangePassword(*new),
        proof,
        record,
        now,
    )
}

/// The transcript purpose of a swapping endpoint's challenge purpose, carrying `new`.
fn swap_purpose(purpose: ChallengePurpose, new: NewRecord) -> Result<Purpose, ServerError> {
    match purpose {
        ChallengePurpose::ChangePassword => Ok(Purpose::ChangePassword(new)),
        ChallengePurpose::Upgrade => Ok(Purpose::Upgrade(new)),
        ChallengePurpose::Login => Err(ServerError::Internal(InternalFault::Invariant)),
    }
}

/// Shared by [`verify_change_proof`] and [`verify_upgrade_proof`]: the equal-work verification
/// with `purpose`, returning the record's user and `record_rev` on success.
#[allow(clippy::too_many_arguments)]
fn verify_swap_proof(
    config: &ServerConfig,
    secret: &ServerSecret,
    username: &NormalizedUsername,
    challenge: &Challenge,
    purpose: Purpose,
    proof: &LoginProof<'_>,
    record: Option<&UserRecord>,
    now: Timestamp,
) -> Result<ChangeVerified, ServerError> {
    // The unlock bit is login-only (SPEC §10.2): change and upgrade need a session, which a
    // locked account cannot have.
    let (accepted, _) = verify_proof(
        config,
        secret,
        username,
        record,
        purpose,
        proof.binding,
        challenge,
        &proof.proof,
        now,
    )?;
    match record {
        Some(r) if bool::from(accepted) => Ok(ChangeVerified {
            user_id: r.user_id,
            record_rev: r.record_rev,
        }),
        _ => Err(AuthFault::ProofRejected.into()),
    }
}

/// The last step of `login/finish` (SPEC §8.3, §10.2): verifies a login proof against `record`
/// (`None` for an unknown username) with equal work for known and unknown users, and returns the
/// user id on success.
///
/// `challenge` must be the consumed challenge that passed [`check_challenge`] for `username`
/// and [`ChallengePurpose::Login`]; its id and nonce enter the transcript. The work is the same
/// whether or not `record` exists or is active (D-040 (7)); see the module-private
/// `verify_proof`. Shared by [`Server::login_finish`] and the WASM helpers (D-042).
///
/// A `schnorr-bcrypt-wrap-v1` record past its upgrade period at `now`
/// ([`ServerConfig::wrap_max_age_secs`], SPEC §9.6) counts as not active: its owner must reset.
///
/// # Errors
/// The uniform `401` with [`AuthFault::ProofRejected`] for a wrong proof, an unknown username or
/// a record that is not active; `500` ([`InternalFault::Invariant`]) if an internal invariant
/// fails.
pub fn verify_login_proof(
    config: &ServerConfig,
    secret: &ServerSecret,
    username: &NormalizedUsername,
    challenge: &Challenge,
    proof: &LoginProof<'_>,
    record: Option<&UserRecord>,
    now: Timestamp,
) -> Result<UserId, ServerError> {
    verify_login_attempt(config, secret, username, challenge, proof, record, now)?.into_result()
}

/// What [`verify_login_attempt`] decided about a login proof (SPEC §8.3, §10.2, D-093).
///
/// Its `Debug` hides the unlock bit: it tells whether a password was right for a locked
/// account, so it is never logged.
#[derive(Clone, Copy)]
pub struct LoginVerdict {
    user_id: Option<UserId>,
    unlock: Choice,
}

impl LoginVerdict {
    /// The user, when the proof was accepted (a real, active record whose proof verified).
    pub const fn user_id(&self) -> Option<UserId> {
        self.user_id
    }

    /// Set when the proof was **correct** for a real Schnorr record that is `locked` (the
    /// answer is still the uniform `401`): `login/finish` then queues the unlock (reset) mail
    /// (SPEC §10.2). Computed with `subtle` on every path, with no early return. Never set
    /// together with [`LoginVerdict::user_id`]; never set for an unknown username, a pending
    /// record, or a record without a Schnorr key (`legacy-bcrypt`, `opaque-v1`).
    pub const fn unlock(&self) -> Choice {
        self.unlock
    }

    /// The user id, or the uniform `401` ([`AuthFault::ProofRejected`]).
    ///
    /// # Errors
    /// The uniform `401` when the proof was not accepted.
    pub fn into_result(self) -> Result<UserId, ServerError> {
        self.user_id.ok_or_else(|| AuthFault::ProofRejected.into())
    }
}

impl core::fmt::Debug for LoginVerdict {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoginVerdict")
            .field("user_id", &self.user_id)
            .field("unlock", &"<redacted>")
            .finish()
    }
}

/// [`verify_login_proof`] that also returns the unlock bit (SPEC §10.2, D-093): the same
/// equal-work verification, the same arguments, and a [`LoginVerdict`] instead of a `401`.
/// Shared by [`Server::login_finish`] and the WASM helpers (D-042).
///
/// # Errors
/// `500` ([`InternalFault::Invariant`]) if an internal invariant fails. A rejected proof is
/// not an error here: the verdict has no user.
pub fn verify_login_attempt(
    config: &ServerConfig,
    secret: &ServerSecret,
    username: &NormalizedUsername,
    challenge: &Challenge,
    proof: &LoginProof<'_>,
    record: Option<&UserRecord>,
    now: Timestamp,
) -> Result<LoginVerdict, ServerError> {
    let (accepted, unlock) = verify_proof(
        config,
        secret,
        username,
        record,
        Purpose::Login,
        proof.binding,
        challenge,
        &proof.proof,
        now,
    )?;
    let user_id = match record {
        Some(r) if bool::from(accepted) => Some(r.user_id),
        _ => None,
    };
    Ok(LoginVerdict { user_id, unlock })
}

/// The equation step of SPEC §8.3 with the equal-work rule of §10.2, shared by every
/// proof-carrying endpoint (login, change-password, upgrade).
///
/// Both paths compute `X_dummy`, compress it, and decode one 32-byte key: the stored `X`
/// when a record with a key exists, otherwise `X_dummy`'s own encoding. The key used is chosen
/// with `ConditionallySelectable`, and the result is `equation_ok & is_real_and_active`,
/// combined with `subtle` and with no early return (D-023), so an unknown user never succeeds.
/// A record without a key (`legacy-bcrypt`) takes the unknown user's path: the dummy key in the
/// `schnorr-v1` transcript, never accepted. A wrapped record is verified in the
/// `schnorr-bcrypt-wrap-v1` transcript (SPEC §8.1) and counts as active only until its upgrade
/// period ends at `now` (SPEC §9.6, D-055).
///
/// Returns `(accepted, unlock)`. `unlock` is `equation_ok & use_stored & locked`, computed on
/// every path with the same operations (SPEC §10.2, D-093): the proof is correct for a real
/// Schnorr record whose status is `locked`. It ignores a wrapped record's upgrade period, so a
/// locked wrap record past it (`tools/force-reset`, D-090) still counts as correct. `accepted`
/// and `unlock` are never both set (a record is active or locked, not both).
#[allow(clippy::too_many_arguments)]
fn verify_proof(
    config: &ServerConfig,
    secret: &ServerSecret,
    username: &NormalizedUsername,
    record: Option<&UserRecord>,
    purpose: Purpose,
    binding: &[u8],
    challenge: &Challenge,
    proof: &Proof,
    now: Timestamp,
) -> Result<(Choice, Choice), ServerError> {
    let dummy = secret.dummy_key(username)?;
    let dummy_bytes = dummy.compress().to_bytes();
    let keyed = record.and_then(|r| {
        let mode = r.mode.proof_mode()?;
        let pk = r.public_key?;
        let expired = r
            .bcrypt
            .is_some_and(|w| w.expired(config.wrap_max_age_secs(), now));
        let usable = r.status.is_active() & Choice::from(u8::from(!expired));
        Some((*pk.as_bytes(), usable, r.status.is_locked(), mode))
    });
    let (stored_bytes, exists, active, locked, mode) = match keyed {
        Some((bytes, active, locked, mode)) => (bytes, Choice::from(1), active, locked, mode),
        None => (
            dummy_bytes,
            Choice::from(0),
            Choice::from(0),
            Choice::from(0),
            unsaid_core::Mode::SchnorrV1,
        ),
    };
    // A stored key that no longer decodes (a corrupted record) can only fail.
    let (decoded, decoded_ok) = match PublicKey::from_bytes(&stored_bytes) {
        Ok(pk) => (*pk.as_point(), Choice::from(1)),
        Err(_) => (dummy, Choice::from(0)),
    };
    let use_stored = exists & decoded_ok;
    let key_point = RistrettoPoint::conditional_select(&dummy, &decoded, use_stored);
    // Neither candidate is the identity (`dummy_key` and the decoder exclude it).
    let key = PublicKey::from_point(key_point)
        .map_err(|_| ServerError::Internal(InternalFault::Invariant))?;
    let ctx = ProofContext::new(
        purpose,
        config.realm(),
        username,
        mode,
        binding,
        challenge.id,
        challenge.nonce,
    )
    .map_err(|_| ServerError::Internal(InternalFault::Invariant))?;
    let equation_ok = Choice::from(u8::from(verify(&ctx, &key, proof).is_ok()));
    let correct = equation_ok & use_stored;
    Ok((correct & active, correct & locked))
}

/// A fresh 32-byte token (verification, reset, unlock), the raw bytes wiped.
fn fresh_token() -> Result<VerificationToken, BackendError> {
    let mut bytes = random_bytes::<{ VerificationToken::LEN }>()?;
    let token = VerificationToken::from_bytes(bytes);
    bytes.zeroize();
    Ok(token)
}

/// When a reset token drawn at `now` dies ([`RESET_TTL_SECS`] later).
fn reset_deadline(now: Timestamp) -> Result<Timestamp, ServerError> {
    now.unix_seconds()
        .checked_add(RESET_TTL_SECS)
        .and_then(|t| Timestamp::from_unix_seconds(t).ok())
        .ok_or(ServerError::Internal(InternalFault::Invariant))
}

/// `N` bytes from the operating system RNG.
fn random_bytes<const N: usize>() -> Result<[u8; N], BackendError> {
    let mut out = [0u8; N];
    OsRng
        .try_fill_bytes(&mut out)
        .map_err(|_| BackendError::Rng)?;
    Ok(out)
}
