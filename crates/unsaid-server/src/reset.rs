//! Password reset (SPEC §9.4, §10.3, §10.4, D-052): the constants and the one mail a
//! `password/reset/request` may queue.
//!
//! A reset token has the same construction as an email-verification token (32 bytes from the OS
//! RNG, only its SHA-256 stored, zeroized on drop, redacted `Debug`), so it reuses
//! [`VerificationToken`] and [`crate::VerificationTokenHash`].

use unsaid_core::NormalizedUsername;

use crate::record::NormalizedEmail;
use crate::verify::VerificationToken;

/// How long a reset token lives (SPEC §9.4: 15 min).
pub const RESET_TTL_SECS: u64 = 15 * 60;

/// At most this many reset mails per recipient address per window (SPEC §10.4: 3 per hour).
pub const RESET_MAILS_PER_WINDOW: u32 = 3;

/// The reset mail window (SPEC §10.4: one hour). A window starts at the first request for an
/// address after the previous window ended.
pub const RESET_MAIL_WINDOW_SECS: u64 = 60 * 60;

/// The mail a `password/reset/request` queues when a token was issued (D-052). Sent only to the
/// account's own address; whether it exists must never change the response, its headers, its
/// timing or the log line.
#[derive(Debug)]
pub struct ResetMail {
    /// The account's address (the request's, normalized).
    pub to: NormalizedEmail,
    /// The account's normalized username. It rides in the link fragment next to the token
    /// (`https://app/reset#t=<token>&u=<username>`), because the client needs it to derive the
    /// new key (SPEC §6) and no reset response carries it (D-052).
    pub username: NormalizedUsername,
    /// The token for the link fragment.
    pub token: VerificationToken,
}
