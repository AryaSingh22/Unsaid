//! Password and username normalization (SPEC §5, §7.1, §16; R1 M5).
//!
//! `normalize_username` runs on every request body that carries a username, through the
//! third-party `precis-*` crates, so it gets a coverage-guided target. Oracles, for both
//! functions: anything accepted is 1–256 bytes and normalizing it again returns the same bytes.
//! For usernames, the output also passes `UsernameCaseMapped::prepare` unchanged (the property
//! `normalize_username` itself relies on, D-034 (4)).
#![no_main]

use libfuzzer_sys::fuzz_target;
use precis_core::profile::PrecisFastInvocation;
use precis_profiles::UsernameCaseMapped;
use unsaid_core::{MAX_NORMALIZED_LEN, normalize_password, normalize_username};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };

    if let Ok(pw) = normalize_password(text) {
        let bytes = pw.as_bytes();
        assert!(
            !bytes.is_empty() && bytes.len() <= MAX_NORMALIZED_LEN,
            "password length"
        );
        let once = core::str::from_utf8(bytes).expect("normalized password is UTF-8");
        let twice = normalize_password(once).expect("normalized password normalizes again");
        assert_eq!(
            twice.as_bytes(),
            bytes,
            "password normalization is idempotent"
        );
    }

    if let Ok(user) = normalize_username(text) {
        let bytes = user.as_bytes();
        assert!(
            !bytes.is_empty() && bytes.len() <= MAX_NORMALIZED_LEN,
            "username length"
        );
        assert_eq!(user.as_str().as_bytes(), bytes, "as_str and as_bytes agree");
        let twice =
            normalize_username(user.as_str()).expect("normalized username normalizes again");
        assert_eq!(twice, user, "username normalization is idempotent");
        let prepared = UsernameCaseMapped::prepare(user.as_str()).expect("output prepares");
        assert_eq!(
            prepared,
            user.as_str(),
            "prepare leaves the output unchanged"
        );
    }
});
