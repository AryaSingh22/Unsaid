//! Unsaid password-policy circuit (SPEC §12.3), S28 part: length, padding and `reg_binding`.
//!
//! Proves "the client knows a password of at least `min_len` bytes" for the registration
//! named by `reg_binding`. The blocklist non-membership part (§12.3 constraints 2-3, public
//! input `blocklist_root`) is added in S30.
//!
//! Limitation (SPEC §12.4): this proves knowledge of *a* password that meets the policy,
//! not that it is the password behind `X`. A modified client can lie; the proof catches
//! honest-client bugs and makes the policy auditable, it does not make it tamper-proof.

/// Size of the padded password input, in bytes (SPEC §12.3).
pub global MAX_PW_LEN: u32 = 256;

/// Entry point.
///
/// Private: `pw` (the OpaqueString-normalized password, UTF-8, zero-padded to 256 bytes) and
/// `len` (its length in bytes). Public: `min_len` and `reg_binding`, in that order.
fn main(pw: [u8; MAX_PW_LEN], len: u32, min_len: pub u32, reg_binding: pub Field) {
    check_length(pw, len, min_len);
    check_binding(reg_binding);
}

/// SPEC §12.3 constraint 1: `len <= 256`, `len >= min_len`, every byte after `len` is zero.
///
/// Also (D-081): every byte before `len` is non-zero. OpaqueString output never contains
/// U+0000, and without this a short password could claim a larger `len` by counting its
/// zero padding.
pub fn check_length(pw: [u8; MAX_PW_LEN], len: u32, min_len: u32) {
    assert(len <= MAX_PW_LEN, "len is greater than 256");
    assert(len >= min_len, "password is shorter than min_len");
    for i in 0..MAX_PW_LEN {
        let inside = i < len;
        let is_zero = pw[i] == 0;
        assert(inside | is_zero, "padding byte after len is not zero");
        assert(!inside | !is_zero, "zero byte inside the password");
    }
}

/// SPEC §12.3 constraint 4: `reg_binding` takes part in a constraint, so the compiler cannot
/// drop it and a proof is tied to one registration payload.
pub fn check_binding(reg_binding: Field) {
    assert(reg_binding != 0, "reg_binding is zero");
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

/// A non-zero `reg_binding` for the tests.
global TEST_BINDING: Field = 0x0123456789abcdef;

/// Copies `s` into a zero-padded 256-byte array.
fn pad<let N: u32>(s: str<N>) -> [u8; MAX_PW_LEN] {
    let bytes = s.as_bytes();
    let mut out = [0; MAX_PW_LEN];
    for i in 0..N {
        out[i] = bytes[i];
    }
    out
}

#[test]
fn valid_password() {
    main(pad("correct horse battery staple"), 28, 8, TEST_BINDING);
}

#[test]
fn valid_at_exact_min_len() {
    main(pad("abcdefgh"), 8, 8, TEST_BINDING);
}

#[test]
fn valid_multibyte_utf8() {
    // "pässwörd" is 8 characters, 10 bytes; `len` counts bytes.
    main(pad("pässwörd"), 10, 10, TEST_BINDING);
}

#[test]
fn valid_full_256_bytes() {
    main([0x61; MAX_PW_LEN], 256, 8, TEST_BINDING);
}

#[test(should_fail_with = "password is shorter than min_len")]
fn short_password() {
    main(pad("abcdefg"), 7, 8, TEST_BINDING);
}

#[test(should_fail_with = "padding byte after len is not zero")]
fn padding_cheat_nonzero_after_len() {
    // 9 real bytes, but the prover claims len = 8: byte 8 ('i') sits in the padding.
    main(pad("abcdefghi"), 8, 8, TEST_BINDING);
}

#[test(should_fail_with = "padding byte after len is not zero")]
fn padding_cheat_hidden_byte_far_after_len() {
    let mut pw = pad("abcdefgh");
    pw[255] = 1;
    main(pw, 8, 8, TEST_BINDING);
}

#[test(should_fail_with = "zero byte inside the password")]
fn padding_cheat_len_counts_zero_padding() {
    // A 3-byte password claiming len = 8 by counting five padding zeros.
    main(pad("abc"), 8, 8, TEST_BINDING);
}

#[test(should_fail_with = "len is greater than 256")]
fn len_over_256() {
    main([0x61; MAX_PW_LEN], 257, 8, TEST_BINDING);
}

#[test(should_fail_with = "len is greater than 256")]
fn len_far_over_256() {
    main([0x61; MAX_PW_LEN], 0xffffffff, 8, TEST_BINDING);
}

#[test(should_fail_with = "reg_binding is zero")]
fn zero_reg_binding() {
    main(pad("correct horse battery staple"), 28, 8, 0);
}
