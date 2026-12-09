//! Unsaid password-policy circuit (SPEC §12.3): length, blocklist non-membership, `reg_binding`.
//!
//! Proves "the client knows a password of at least `min_len` characters whose hash lies strictly
//! between two adjacent leaves of the blocklist tree `blocklist_root`" for the registration
//! named by `reg_binding`. Packing and hashing come from `blocklist_hash`, the library the
//! blocklist builder is checked against (D-082), so circuit and builder share one definition.
//!
//! Limitation (SPEC §12.4): this proves knowledge of *a* password that meets the policy,
//! not that it is the password behind `X`. A modified client can lie; the proof catches
//! honest-client bugs and makes the policy auditable, it does not make it tamper-proof.

use blocklist_hash::{MAX_PW_LEN, node_hash, password_hash};

/// Depth of the blocklist Merkle tree (SPEC §12.3, `tools/blocklist/root.json`).
pub global TREE_DEPTH: u32 = 17;

/// Leaf slots in the tree: `2^TREE_DEPTH`.
pub global LEAF_SLOTS: u32 = 131072;

/// Entry point.
///
/// Private: `pw` (the OpaqueString-normalized password, UTF-8, zero-padded to 256 bytes), `len`
/// (its length in bytes), the neighbour leaves `low` (at `low_index`) and `high` (at
/// `low_index + 1`) and their Merkle paths (sibling at each level, leaf level first).
/// Public, in this order: `min_len`, `blocklist_root`, `reg_binding`.
fn main(
    pw: [u8; MAX_PW_LEN],
    len: u32,
    low: Field,
    high: Field,
    low_index: u32,
    low_path: [Field; TREE_DEPTH],
    high_path: [Field; TREE_DEPTH],
    min_len: pub u32,
    blocklist_root: pub Field,
    reg_binding: pub Field,
) {
    check_length(pw, len, min_len);
    check_not_blocklisted(
        pw,
        len,
        low,
        high,
        low_index,
        low_path,
        high_path,
        blocklist_root,
    );
    check_binding(reg_binding);
}

/// SPEC §12.3 constraint 1: `len <= 256`, every byte after `len` is zero, and the password has
/// at least `min_len` characters.
///
/// Characters are Unicode code points, as NIST SP 800-63B counts them (D-083): the bytes before
/// `len` that are not UTF-8 continuation bytes (`10xxxxxx`). `len` itself stays in bytes, for
/// the padding and the packing.
///
/// Also (D-081): every byte before `len` is non-zero. OpaqueString output never contains
/// U+0000, and without this a short password could claim a larger `len` by counting its
/// zero padding.
pub fn check_length(pw: [u8; MAX_PW_LEN], len: u32, min_len: u32) {
    assert(len <= MAX_PW_LEN, "len is greater than 256");
    let mut chars: u32 = 0;
    for i in 0..MAX_PW_LEN {
        let inside = i < len;
        let is_zero = pw[i] == 0;
        assert(inside | is_zero, "padding byte after len is not zero");
        assert(!inside | !is_zero, "zero byte inside the password");
        let starts_char = (pw[i] & 0xc0) != 0x80;
        chars += (inside & starts_char) as u32;
    }
    assert(chars >= min_len, "password is shorter than min_len");
}

/// SPEC §12.3 constraints 2-3: `h = Poseidon2(pack(pw, len))`, `low < h < high`, and `low`,
/// `high` are the leaves at `low_index` and `low_index + 1` under `blocklist_root`.
///
/// The leaves are sorted, with sentinels `0` and `p - 1`, so a hash strictly between two
/// adjacent leaves is not a leaf: the password is not on the list. `Field::lt` compares the
/// canonical integer values, so the order is the builder's order.
pub fn check_not_blocklisted(
    pw: [u8; MAX_PW_LEN],
    len: u32,
    low: Field,
    high: Field,
    low_index: u32,
    low_path: [Field; TREE_DEPTH],
    high_path: [Field; TREE_DEPTH],
    blocklist_root: Field,
) {
    let h = password_hash(pw, len);
    assert(low.lt(h), "password hash is not above low");
    assert(h.lt(high), "password hash is not below high");
    // `low_index + 1` must still be a slot (and cannot overflow).
    assert(low_index < LEAF_SLOTS - 1, "low_index is out of range");
    assert(
        merkle_root(low, low_index, low_path) == blocklist_root,
        "low is not a leaf under blocklist_root",
    );
    assert(
        merkle_root(high, low_index + 1, high_path) == blocklist_root,
        "high is not the leaf after low",
    );
}

/// The root reached from `leaf` at `index` with the siblings `path` (leaf level first). Bit `d`
/// of `index` says whether the node at level `d` is a right child. `to_le_bits` constrains
/// `index < 2^TREE_DEPTH`.
pub fn merkle_root(leaf: Field, index: u32, path: [Field; TREE_DEPTH]) -> Field {
    let bits: [bool; TREE_DEPTH] = (index as Field).to_le_bits();
    let mut node = leaf;
    for d in 0..TREE_DEPTH {
        node = if bits[d] {
            node_hash(path[d], node)
        } else {
            node_hash(node, path[d])
        };
    }
    node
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

// Constraint 1 (length and padding).

#[test]
fn length_valid_password() {
    check_length(pad("correct horse battery staple"), 28, 15);
}

#[test]
fn length_valid_at_exact_min_len() {
    check_length(pad("abcdefgh"), 8, 8);
}

#[test]
fn length_counts_code_points_not_bytes() {
    // "pässwörd" is 8 code points in 10 bytes; `len` counts bytes, `min_len` code points.
    check_length(pad("pässwörd"), 10, 8);
}

#[test(should_fail_with = "password is shorter than min_len")]
fn length_multibyte_bytes_do_not_count_as_characters() {
    check_length(pad("pässwörd"), 10, 9);
}

#[test(should_fail_with = "password is shorter than min_len")]
fn length_four_byte_characters() {
    // Five 4-byte characters (20 bytes) are 5 characters, not 20.
    check_length(pad("🔑🔑🔑🔑🔑"), 20, 6);
}

#[test]
fn length_valid_full_256_bytes() {
    check_length([0x61; MAX_PW_LEN], 256, 15);
}

#[test(should_fail_with = "password is shorter than min_len")]
fn length_short_password() {
    check_length(pad("abcdefg"), 7, 8);
}

#[test(should_fail_with = "padding byte after len is not zero")]
fn length_padding_cheat_nonzero_after_len() {
    // 9 real bytes, but the prover claims len = 8: byte 8 ('i') sits in the padding.
    check_length(pad("abcdefghi"), 8, 8);
}

#[test(should_fail_with = "padding byte after len is not zero")]
fn length_padding_cheat_hidden_byte_far_after_len() {
    let mut pw = pad("abcdefgh");
    pw[255] = 1;
    check_length(pw, 8, 8);
}

#[test(should_fail_with = "zero byte inside the password")]
fn length_padding_cheat_len_counts_zero_padding() {
    // A 3-byte password claiming len = 8 by counting five padding zeros.
    check_length(pad("abc"), 8, 8);
}

#[test(should_fail_with = "len is greater than 256")]
fn length_len_over_256() {
    check_length([0x61; MAX_PW_LEN], 257, 8);
}

#[test(should_fail_with = "len is greater than 256")]
fn length_len_far_over_256() {
    check_length([0x61; MAX_PW_LEN], 0xffffffff, 8);
}

// Constraint 4 (binding).

#[test(should_fail_with = "reg_binding is zero")]
fn zero_reg_binding() {
    check_binding(0);
}

// Constraints 2-3 against the real blocklist (vectors generated from tools/blocklist output).

#[test]
fn valid_password_passes() {
    main(
        pad(VALID_PW),
        VALID_LEN,
        VALID_LOW,
        VALID_HIGH,
        VALID_INDEX,
        VALID_LOW_PATH,
        VALID_HIGH_PATH,
        15,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "password is shorter than min_len")]
fn valid_password_fails_a_stricter_min_len() {
    main(
        pad(VALID_PW),
        VALID_LEN,
        VALID_LOW,
        VALID_HIGH,
        VALID_INDEX,
        VALID_LOW_PATH,
        VALID_HIGH_PATH,
        29,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "reg_binding is zero")]
fn valid_password_with_zero_binding() {
    main(
        pad(VALID_PW),
        VALID_LEN,
        VALID_LOW,
        VALID_HIGH,
        VALID_INDEX,
        VALID_LOW_PATH,
        VALID_HIGH_PATH,
        15,
        BLOCKLIST_ROOT,
        0,
    );
}

#[test(should_fail_with = "low is not a leaf under blocklist_root")]
fn valid_password_against_another_root() {
    main(
        pad(VALID_PW),
        VALID_LEN,
        VALID_LOW,
        VALID_HIGH,
        VALID_INDEX,
        VALID_LOW_PATH,
        VALID_HIGH_PATH,
        15,
        BLOCKLIST_ROOT + 1,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "low is not a leaf under blocklist_root")]
fn tampered_low_path() {
    let mut path = VALID_LOW_PATH;
    path[5] += 1;
    main(
        pad(VALID_PW),
        VALID_LEN,
        VALID_LOW,
        VALID_HIGH,
        VALID_INDEX,
        path,
        VALID_HIGH_PATH,
        15,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "high is not the leaf after low")]
fn tampered_high_path() {
    let mut path = VALID_HIGH_PATH;
    path[16] += 1;
    main(
        pad(VALID_PW),
        VALID_LEN,
        VALID_LOW,
        VALID_HIGH,
        VALID_INDEX,
        VALID_LOW_PATH,
        path,
        15,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "high is not the leaf after low")]
fn non_adjacent_leaves_rejected() {
    // leaf[i-1] < h < leaf[i+1] holds, both are real leaves with valid paths, but they are two
    // slots apart: the gap they span contains leaf[i].
    main(
        pad(VALID_PW),
        VALID_LEN,
        VALID_PREV_LEAF,
        VALID_NEXT_LEAF,
        VALID_INDEX - 1,
        VALID_PREV_PATH,
        VALID_NEXT_PATH,
        15,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "high is not the leaf after low")]
fn non_adjacent_leaves_with_shifted_index_rejected() {
    // The same pair, claiming `high` sits right after `low`: its path is for slot i+1, not i.
    main(
        pad(VALID_PW),
        VALID_LEN,
        VALID_PREV_LEAF,
        VALID_NEXT_LEAF,
        VALID_INDEX - 1,
        VALID_PREV_PATH,
        VALID_HIGH_PATH,
        15,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "low_index is out of range")]
fn last_slot_cannot_be_low() {
    main(
        pad(VALID_PW),
        VALID_LEN,
        VALID_LOW,
        VALID_HIGH,
        LEAF_SLOTS - 1,
        VALID_LOW_PATH,
        VALID_HIGH_PATH,
        15,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "password hash is not below high")]
fn blocklisted_password_gap_below_its_leaf() {
    // h == leaf[k]: the gap (leaf[k-1], leaf[k]) does not contain h.
    main(
        pad(BLOCKED_PW),
        BLOCKED_LEN,
        BLOCKED_PREV_LEAF,
        BLOCKED_LEAF,
        BLOCKED_INDEX - 1,
        BLOCKED_PREV_PATH,
        BLOCKED_PATH,
        8,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "password hash is not above low")]
fn blocklisted_password_gap_above_its_leaf() {
    // h == leaf[k]: the gap (leaf[k], leaf[k+1]) does not contain h either.
    main(
        pad(BLOCKED_PW),
        BLOCKED_LEN,
        BLOCKED_LEAF,
        BLOCKED_NEXT_LEAF,
        BLOCKED_INDEX,
        BLOCKED_PATH,
        BLOCKED_NEXT_PATH,
        8,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "high is not the leaf after low")]
fn blocklisted_password_skipping_its_leaf() {
    // leaf[k-1] < h < leaf[k+1], but the two are not adjacent.
    main(
        pad(BLOCKED_PW),
        BLOCKED_LEN,
        BLOCKED_PREV_LEAF,
        BLOCKED_NEXT_LEAF,
        BLOCKED_INDEX - 1,
        BLOCKED_PREV_PATH,
        BLOCKED_NEXT_PATH,
        8,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

#[test(should_fail_with = "high is not the leaf after low")]
fn blocklisted_password_with_a_forged_high() {
    // A made-up `high` just above h at slot k: not the leaf stored there.
    main(
        pad(BLOCKED_PW),
        BLOCKED_LEN,
        BLOCKED_PREV_LEAF,
        BLOCKED_LEAF + 1,
        BLOCKED_INDEX - 1,
        BLOCKED_PREV_PATH,
        BLOCKED_PATH,
        8,
        BLOCKLIST_ROOT,
        TEST_BINDING,
    );
}

//VECTORS-BEGIN (generated by `pnpm --filter @unsaid/policy-circuit vectors`; do not edit)

global BLOCKLIST_ROOT: Field = 0x0ae78f30e198419334fdaf612a71287f4ea56dbb810d4f602d3bf5f7150c25e7;

global VALID_PW: str<28> = "correct horse battery staple";
global VALID_LEN: u32 = 28;
global VALID_INDEX: u32 = 12979;
global VALID_LOW: Field = 0x0653a23553c8a9312dfae6bd978a6475030b99ae11bfb0397f52f89fced4d3f7;
global VALID_HIGH: Field = 0x0654090f90831ed24f0fd88841d65f970ccf4a3959fe8283db4735e5831f3e6f;
global VALID_LOW_PATH: [Field; 17] = [
    0x065398834972857118be59a4b168a12df8fb7b915e3cd9d454372f281ba514b5,
    0x15295a193b6e3896459f106232b5e208b0799cd1e909440829b3a2741f484eb7,
    0x254756d78dca1644b01255f7c2eb7e20cba189de26eebda7cc1c8446b45f3850,
    0x1ce88a2f631c712a16a1a78326a522d43c2b70e04f300f314cce74e584927def,
    0x16d987ac8b9930793f497e146a41a4d9e3547784d4e53d9344a16f6b510f2ac8,
    0x01aa29721fec0e55676396ca53e91b0fa5bc05064e331c09a87faf57851adf06,
    0x05f599befabc5c7028aec8fa13d2d65ed31984112876c85d9edc5df3b8d13d7c,
    0x1df0ad2f34692f6379582f44b260b627d4c5441ebf88878dfcbfb8f5036d5e2c,
    0x0bcdb4fc870294e50685b523774630d5400d16f719fbdc936e100ba069ef1b86,
    0x2c4154ab6c2340bbb30facc78686e99e7a330757849566d2bee4c24652c76601,
    0x22657ed2f4b760808a58e8fb9b7ab94ef48c14019c0fed8126fc4ce9253bd1ed,
    0x00eddc7411436f1dc864e702cf2018bab789847057e99c38feeb673df2cb9605,
    0x1c3c7ccca0d31ecff1fb0d1d6319ec2807049a5393c5b01c444db0ceac626f9d,
    0x1241696ca8e395adf768ecb9a0f4eedfeafcb8d86b118e1448f07325a88adeab,
    0x2e4a28bfa8a1d1a1eaa8bdbe74e3487e7eefe6d1048fb52d25cd0c17758af46f,
    0x019b598fc3bcc517b62a7f396bdd16c8184df5c0dbbf6ced5cbcf28efa0e57ee,
    0x1b54cf7b87e1df42e661e1b1c89b9b1fdc1d3fa359d2abcf00377b6ee1066d2c,
];
global VALID_HIGH_PATH: [Field; 17] = [
    0x065411e3eda2eee9f6bdb202e5c737b97e2796da0e1dae1cebe31f8a5acbecbb,
    0x0f11c88db694977cb9b8d93ba4a379c8b81bcbcbb1e0e02a90c10830400af01a,
    0x0bd70c3b89eea40a2961e452f9e9300a4a9723af407a1010759a9057edbd0cfc,
    0x1ce88a2f631c712a16a1a78326a522d43c2b70e04f300f314cce74e584927def,
    0x16d987ac8b9930793f497e146a41a4d9e3547784d4e53d9344a16f6b510f2ac8,
    0x01aa29721fec0e55676396ca53e91b0fa5bc05064e331c09a87faf57851adf06,
    0x05f599befabc5c7028aec8fa13d2d65ed31984112876c85d9edc5df3b8d13d7c,
    0x1df0ad2f34692f6379582f44b260b627d4c5441ebf88878dfcbfb8f5036d5e2c,
    0x0bcdb4fc870294e50685b523774630d5400d16f719fbdc936e100ba069ef1b86,
    0x2c4154ab6c2340bbb30facc78686e99e7a330757849566d2bee4c24652c76601,
    0x22657ed2f4b760808a58e8fb9b7ab94ef48c14019c0fed8126fc4ce9253bd1ed,
    0x00eddc7411436f1dc864e702cf2018bab789847057e99c38feeb673df2cb9605,
    0x1c3c7ccca0d31ecff1fb0d1d6319ec2807049a5393c5b01c444db0ceac626f9d,
    0x1241696ca8e395adf768ecb9a0f4eedfeafcb8d86b118e1448f07325a88adeab,
    0x2e4a28bfa8a1d1a1eaa8bdbe74e3487e7eefe6d1048fb52d25cd0c17758af46f,
    0x019b598fc3bcc517b62a7f396bdd16c8184df5c0dbbf6ced5cbcf28efa0e57ee,
    0x1b54cf7b87e1df42e661e1b1c89b9b1fdc1d3fa359d2abcf00377b6ee1066d2c,
];
global VALID_PREV_LEAF: Field = 0x065398834972857118be59a4b168a12df8fb7b915e3cd9d454372f281ba514b5;
global VALID_PREV_PATH: [Field; 17] = [
    0x0653a23553c8a9312dfae6bd978a6475030b99ae11bfb0397f52f89fced4d3f7,
    0x15295a193b6e3896459f106232b5e208b0799cd1e909440829b3a2741f484eb7,
    0x254756d78dca1644b01255f7c2eb7e20cba189de26eebda7cc1c8446b45f3850,
    0x1ce88a2f631c712a16a1a78326a522d43c2b70e04f300f314cce74e584927def,
    0x16d987ac8b9930793f497e146a41a4d9e3547784d4e53d9344a16f6b510f2ac8,
    0x01aa29721fec0e55676396ca53e91b0fa5bc05064e331c09a87faf57851adf06,
    0x05f599befabc5c7028aec8fa13d2d65ed31984112876c85d9edc5df3b8d13d7c,
    0x1df0ad2f34692f6379582f44b260b627d4c5441ebf88878dfcbfb8f5036d5e2c,
    0x0bcdb4fc870294e50685b523774630d5400d16f719fbdc936e100ba069ef1b86,
    0x2c4154ab6c2340bbb30facc78686e99e7a330757849566d2bee4c24652c76601,
    0x22657ed2f4b760808a58e8fb9b7ab94ef48c14019c0fed8126fc4ce9253bd1ed,
    0x00eddc7411436f1dc864e702cf2018bab789847057e99c38feeb673df2cb9605,
    0x1c3c7ccca0d31ecff1fb0d1d6319ec2807049a5393c5b01c444db0ceac626f9d,
    0x1241696ca8e395adf768ecb9a0f4eedfeafcb8d86b118e1448f07325a88adeab,
    0x2e4a28bfa8a1d1a1eaa8bdbe74e3487e7eefe6d1048fb52d25cd0c17758af46f,
    0x019b598fc3bcc517b62a7f396bdd16c8184df5c0dbbf6ced5cbcf28efa0e57ee,
    0x1b54cf7b87e1df42e661e1b1c89b9b1fdc1d3fa359d2abcf00377b6ee1066d2c,
];
global VALID_NEXT_LEAF: Field = 0x065411e3eda2eee9f6bdb202e5c737b97e2796da0e1dae1cebe31f8a5acbecbb;
global VALID_NEXT_PATH: [Field; 17] = [
    0x0654090f90831ed24f0fd88841d65f970ccf4a3959fe8283db4735e5831f3e6f,
    0x0f11c88db694977cb9b8d93ba4a379c8b81bcbcbb1e0e02a90c10830400af01a,
    0x0bd70c3b89eea40a2961e452f9e9300a4a9723af407a1010759a9057edbd0cfc,
    0x1ce88a2f631c712a16a1a78326a522d43c2b70e04f300f314cce74e584927def,
    0x16d987ac8b9930793f497e146a41a4d9e3547784d4e53d9344a16f6b510f2ac8,
    0x01aa29721fec0e55676396ca53e91b0fa5bc05064e331c09a87faf57851adf06,
    0x05f599befabc5c7028aec8fa13d2d65ed31984112876c85d9edc5df3b8d13d7c,
    0x1df0ad2f34692f6379582f44b260b627d4c5441ebf88878dfcbfb8f5036d5e2c,
    0x0bcdb4fc870294e50685b523774630d5400d16f719fbdc936e100ba069ef1b86,
    0x2c4154ab6c2340bbb30facc78686e99e7a330757849566d2bee4c24652c76601,
    0x22657ed2f4b760808a58e8fb9b7ab94ef48c14019c0fed8126fc4ce9253bd1ed,
    0x00eddc7411436f1dc864e702cf2018bab789847057e99c38feeb673df2cb9605,
    0x1c3c7ccca0d31ecff1fb0d1d6319ec2807049a5393c5b01c444db0ceac626f9d,
    0x1241696ca8e395adf768ecb9a0f4eedfeafcb8d86b118e1448f07325a88adeab,
    0x2e4a28bfa8a1d1a1eaa8bdbe74e3487e7eefe6d1048fb52d25cd0c17758af46f,
    0x019b598fc3bcc517b62a7f396bdd16c8184df5c0dbbf6ced5cbcf28efa0e57ee,
    0x1b54cf7b87e1df42e661e1b1c89b9b1fdc1d3fa359d2abcf00377b6ee1066d2c,
];

global BLOCKED_PW: str<8> = "password";
global BLOCKED_LEN: u32 = 8;
global BLOCKED_INDEX: u32 = 57094;
global BLOCKED_LEAF: Field = 0x1b9d4aeacaf4103dc76cdf490f51f7d6747fc811b059c1bde939e54f16e2452e;
global BLOCKED_PATH: [Field; 17] = [
    0x1b9d57ffb764c38719c6d86a6a679ac644eadae12e4d23c037a520b2dc47e7c8,
    0x04e0524c01a3094a431b084d70a54577c4166b32a60bd5f8f949ef09756ee393,
    0x27c7c8759ebca0d38889d8280cc8bbe0ce99c9ccb798f0eac0f7b87141aafc81,
    0x262fcdb084397ee2bd1f57c384acb82fb04f72832ea859f959e754b2c8992b7e,
    0x0765a98ddbf152fac702b1d33d983f7bdf5deb264091a842dd3c34b62176927d,
    0x291d1ce4e9b647a3fb31d45e05824899e3ecce1d4762e1c7a97920c74bc0f1cd,
    0x1319d66141036040022848ef4db0c735ef3f077ec40e9837eac4dc49ea58cf48,
    0x0ef47a420f759fddbb5e02110e68ef32f1c1eb48dd2a97c25d543596509ca9a6,
    0x0ce0e63ebf9678371ba84cdb9a8425f44088d930403cc2fb881bb91295397557,
    0x14c610ec3a250b2ffd7ef89e89e6f2ced889f30049b8172aa768dd1cf33b2155,
    0x1067844309e2426bf35a75e583e055ec3c957b9ef684ef6d9f7d9871d5636017,
    0x03eb944ef95485464df265234840aae46702b96f77027c253b0b6a066ec65f40,
    0x2c09e60af3abbee4c1c9315f1bf7f248407f42387190e466a497d9bbc968afa5,
    0x226cf83dd6c81ba28a29cc32ac3d6f430f4c5daf8c3484e6afb3d3a9f49d47d3,
    0x055c9bbb1679d6ec1070c482c18d566bc0466434ff80cea7820cfc67f18a38ed,
    0x00403d9ab7710bafc764fcad351c086a1142ebdbc04fada0437bdb8dab533d16,
    0x1b54cf7b87e1df42e661e1b1c89b9b1fdc1d3fa359d2abcf00377b6ee1066d2c,
];
global BLOCKED_PREV_LEAF: Field =
    0x1b9d18a364321c88b4f83b20e3a156738a759f18ffc100645b0a7d82f5212b17;
global BLOCKED_PREV_PATH: [Field; 17] = [
    0x1b9d0f52c2c0723ea713038a564f82dbcf0bddfd27db4cf509fc821fb5718645,
    0x17a619d1f358d0da6c94a9352dca01dbb89e52bafa2f080bf2475e9f60e17a57,
    0x27c7c8759ebca0d38889d8280cc8bbe0ce99c9ccb798f0eac0f7b87141aafc81,
    0x262fcdb084397ee2bd1f57c384acb82fb04f72832ea859f959e754b2c8992b7e,
    0x0765a98ddbf152fac702b1d33d983f7bdf5deb264091a842dd3c34b62176927d,
    0x291d1ce4e9b647a3fb31d45e05824899e3ecce1d4762e1c7a97920c74bc0f1cd,
    0x1319d66141036040022848ef4db0c735ef3f077ec40e9837eac4dc49ea58cf48,
    0x0ef47a420f759fddbb5e02110e68ef32f1c1eb48dd2a97c25d543596509ca9a6,
    0x0ce0e63ebf9678371ba84cdb9a8425f44088d930403cc2fb881bb91295397557,
    0x14c610ec3a250b2ffd7ef89e89e6f2ced889f30049b8172aa768dd1cf33b2155,
    0x1067844309e2426bf35a75e583e055ec3c957b9ef684ef6d9f7d9871d5636017,
    0x03eb944ef95485464df265234840aae46702b96f77027c253b0b6a066ec65f40,
    0x2c09e60af3abbee4c1c9315f1bf7f248407f42387190e466a497d9bbc968afa5,
    0x226cf83dd6c81ba28a29cc32ac3d6f430f4c5daf8c3484e6afb3d3a9f49d47d3,
    0x055c9bbb1679d6ec1070c482c18d566bc0466434ff80cea7820cfc67f18a38ed,
    0x00403d9ab7710bafc764fcad351c086a1142ebdbc04fada0437bdb8dab533d16,
    0x1b54cf7b87e1df42e661e1b1c89b9b1fdc1d3fa359d2abcf00377b6ee1066d2c,
];
global BLOCKED_NEXT_LEAF: Field =
    0x1b9d57ffb764c38719c6d86a6a679ac644eadae12e4d23c037a520b2dc47e7c8;
global BLOCKED_NEXT_PATH: [Field; 17] = [
    0x1b9d4aeacaf4103dc76cdf490f51f7d6747fc811b059c1bde939e54f16e2452e,
    0x04e0524c01a3094a431b084d70a54577c4166b32a60bd5f8f949ef09756ee393,
    0x27c7c8759ebca0d38889d8280cc8bbe0ce99c9ccb798f0eac0f7b87141aafc81,
    0x262fcdb084397ee2bd1f57c384acb82fb04f72832ea859f959e754b2c8992b7e,
    0x0765a98ddbf152fac702b1d33d983f7bdf5deb264091a842dd3c34b62176927d,
    0x291d1ce4e9b647a3fb31d45e05824899e3ecce1d4762e1c7a97920c74bc0f1cd,
    0x1319d66141036040022848ef4db0c735ef3f077ec40e9837eac4dc49ea58cf48,
    0x0ef47a420f759fddbb5e02110e68ef32f1c1eb48dd2a97c25d543596509ca9a6,
    0x0ce0e63ebf9678371ba84cdb9a8425f44088d930403cc2fb881bb91295397557,
    0x14c610ec3a250b2ffd7ef89e89e6f2ced889f30049b8172aa768dd1cf33b2155,
    0x1067844309e2426bf35a75e583e055ec3c957b9ef684ef6d9f7d9871d5636017,
    0x03eb944ef95485464df265234840aae46702b96f77027c253b0b6a066ec65f40,
    0x2c09e60af3abbee4c1c9315f1bf7f248407f42387190e466a497d9bbc968afa5,
    0x226cf83dd6c81ba28a29cc32ac3d6f430f4c5daf8c3484e6afb3d3a9f49d47d3,
    0x055c9bbb1679d6ec1070c482c18d566bc0466434ff80cea7820cfc67f18a38ed,
    0x00403d9ab7710bafc764fcad351c086a1142ebdbc04fada0437bdb8dab533d16,
    0x1b54cf7b87e1df42e661e1b1c89b9b1fdc1d3fa359d2abcf00377b6ee1066d2c,
];
//VECTORS-END
