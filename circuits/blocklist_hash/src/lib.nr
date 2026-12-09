//! Password packing and hashing for the blocklist (SPEC §12.3 constraint 2, S29, D-082).
//!
//! `tools/blocklist` hashes every blocklist entry with exactly these functions (TypeScript
//! twin: `tools/blocklist/src/hash.ts`, Poseidon2 from bb.js). `circuits/policy` imports this
//! library in S30, so the circuit and the builder share one definition. A cross-check test runs
//! both on the same samples (`tools/blocklist/test/crosscheck.test.ts`).
//!
//! **pack v1.** `pw` is the OpaqueString-normalized password, UTF-8, zero-padded to 256 bytes.
//! It is cut into 9 chunks of 31 bytes (bytes past 255 count as zero, so chunk 8 holds bytes
//! 248..255 followed by 23 zeros). Each chunk is read as a big-endian integer, which is below
//! 2^248 and so a canonical field element. `len` is appended as a 10th element.
//!
//! **Hash.** `poseidon2_hash` is the Poseidon2 sponge Barretenberg uses (`poseidon2Hash` in
//! bb.js): BN254, width 4, rate 3, the capacity element starts as `N * 2^64`, absorb in blocks
//! of 3, then one permutation and output `state[0]`. It is built on the compiler's
//! `std::hash::poseidon2_permutation` black box, Noir 1.0.0 having no sponge in its stdlib.
//!
//! These functions do not constrain `len`: the caller does (`circuits/policy` `check_length`).

/// Size of the padded password input, in bytes (SPEC §12.3).
pub global MAX_PW_LEN: u32 = 256;

/// Bytes per packed chunk: 31 bytes always fit below the BN254 modulus.
pub global CHUNK_BYTES: u32 = 31;

/// Number of chunks: ceil(256 / 31).
pub global CHUNKS: u32 = 9;

/// Field elements in `pack`: the chunks, then `len`.
pub global PACKED_LEN: u32 = CHUNKS + 1;

/// 2^64, the factor of the sponge's initial capacity element.
global TWO_POW_64: Field = 18446744073709551616;

/// Poseidon2 sponge hash of `N` field elements, equal to Barretenberg's `poseidon2Hash`.
pub fn poseidon2_hash<let N: u32>(input: [Field; N]) -> Field {
    let mut state: [Field; 4] = [0, 0, 0, (N as Field) * TWO_POW_64];
    let mut cache: [Field; 3] = [0; 3];
    for i in 0..N {
        let slot = i % 3;
        if (slot == 0) & (i != 0) {
            for j in 0..3 {
                state[j] += cache[j];
            }
            state = std::hash::poseidon2_permutation(state);
            cache = [0; 3];
        }
        cache[slot] = input[i];
    }
    for j in 0..3 {
        state[j] += cache[j];
    }
    state = std::hash::poseidon2_permutation(state);
    state[0]
}

/// pack v1 (see the module doc): 9 big-endian 31-byte chunks of `pw`, then `len`.
pub fn pack(pw: [u8; MAX_PW_LEN], len: u32) -> [Field; PACKED_LEN] {
    let mut out: [Field; PACKED_LEN] = [0; PACKED_LEN];
    for k in 0..CHUNKS {
        let mut acc: Field = 0;
        for j in 0..CHUNK_BYTES {
            let idx = k * CHUNK_BYTES + j;
            let byte: Field = if idx < MAX_PW_LEN {
                pw[idx] as Field
            } else {
                0
            };
            acc = acc * 256 + byte;
        }
        out[k] = acc;
    }
    out[CHUNKS] = len as Field;
    out
}

/// The blocklist leaf value of a password: `Poseidon2(pack(pw, len))` (SPEC §12.3 constraint 2).
pub fn password_hash(pw: [u8; MAX_PW_LEN], len: u32) -> Field {
    poseidon2_hash(pack(pw, len))
}

/// Merkle tree inner node: `Poseidon2([left, right])`.
pub fn node_hash(left: Field, right: Field) -> Field {
    poseidon2_hash([left, right])
}

// ---------------------------------------------------------------------------------------
// Tests. Expected values come from bb.js `poseidon2Hash` via `tools/blocklist`
// (`pnpm --filter @unsaid/blocklist vectors`); they are the Noir side of the cross-check.
// ---------------------------------------------------------------------------------------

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
fn sponge_matches_barretenberg_two_inputs() {
    assert_eq(
        poseidon2_hash([1, 2]),
        0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383,
    );
}

#[test]
fn sponge_matches_barretenberg_ten_inputs() {
    assert_eq(
        poseidon2_hash([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
        0x1cf91a7e72341f2804e3a5dd7c7e2b05cb27beb864104a26a4c6c39738b52947,
    );
}

#[test]
fn pack_layout() {
    let mut pw = [0; MAX_PW_LEN];
    pw[0] = 0x01;
    pw[30] = 0x02;
    pw[31] = 0x03;
    pw[255] = 0x04;
    let p = pack(pw, 256);
    let two: Field = 2;
    // Chunk 0: byte 0 is the most significant of 31 (shift 8 * 30), byte 30 the least.
    assert_eq(p[0], 0x01 * two.pow_32(240) + 0x02);
    // Chunk 1 starts at byte 31.
    assert_eq(p[1], 0x03 * two.pow_32(240));
    for k in 2..8 {
        assert_eq(p[k], 0);
    }
    // Chunk 8: bytes 248..255, then 23 zero bytes; byte 255 is at position 7 (shift 8 * 23).
    assert_eq(p[8], 0x04 * two.pow_32(184));
    assert_eq(p[9], 256);
}

//VECTORS-BEGIN (generated by `pnpm --filter @unsaid/blocklist vectors`; do not edit)

#[test]
fn vector_password_0() {
    assert_eq(
        password_hash(pad("password"), 8),
        0x1b9d4aeacaf4103dc76cdf490f51f7d6747fc811b059c1bde939e54f16e2452e,
    );
}

#[test]
fn vector_password_1() {
    assert_eq(
        password_hash(pad("123456"), 6),
        0x20c7343794ef5fbf110cbb43a319cc6d47ba43ae899f06f73529912186a7fd92,
    );
}

#[test]
fn vector_password_2() {
    assert_eq(
        password_hash(pad("correct horse battery staple"), 28),
        0x0653c10f76d4a98e2cd01123b4e72f9ba6ddeef848869d6ddb32766c9f483b35,
    );
}

#[test]
fn vector_password_3() {
    assert_eq(
        password_hash(pad("pässwörd"), 10),
        0x120567ad269f5abe37f09d8dae5f8745bc0c6c8ad2cb3407b2ed886d5bbcc19d,
    );
}

#[test]
fn vector_password_4() {
    assert_eq(
        password_hash(pad("ключ 🔑 鍵"), 17),
        0x2e1edc15759ee1e67353681c9d1e346737c93716acda401161cdf7dc1a1ce958,
    );
}

#[test]
fn vector_password_5() {
    assert_eq(
        password_hash(pad("a"), 1),
        0x21010edaa7c8086f3de280f763ea172df0a909658d8f1d73f22e7ba0f4e1af1b,
    );
}

#[test]
fn vector_password_6() {
    assert_eq(
        password_hash(pad("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), 31),
        0x1a66680feec68e22bc45824bd48da6b65694007a9436cff0570b72c9fbe78610,
    );
}

#[test]
fn vector_password_7() {
    assert_eq(
        password_hash(pad("cccccccccccccccccccccccccccccccc"), 32),
        0x27329f3ddef3a62a6deb45c4f2e992e1fbb8d96b1748675b5163bff631915342,
    );
}

#[test]
fn vector_password_8() {
    assert_eq(
        password_hash(
            pad(
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            ),
            248,
        ),
        0x266f580319285889d257276fce981ddf0fe3cd85502966badb3af264ccbe04cd,
    );
}

#[test]
fn vector_password_9() {
    assert_eq(
        password_hash(
            pad(
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            ),
            249,
        ),
        0x1191245a2f16d111e7ad75ea1d5c624873925d919a8be9a74b98c432963398db,
    );
}

#[test]
fn vector_password_10() {
    assert_eq(
        password_hash(
            pad(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            256,
        ),
        0x0e4daf40038559948322648e15ad2c25b0318aa697147f59bd41637a95502b96,
    );
}

#[test]
fn vector_password_11() {
    assert_eq(
        password_hash(
            pad(
                "éééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééé",
            ),
            256,
        ),
        0x0d4af1e502d08a32664983665aebc58226fc5fc073bcd1fc011f284d0b797e86,
    );
}

#[test]
fn vector_node_0() {
    assert_eq(
        node_hash(
            0x0000000000000000000000000000000000000000000000000000000000000000,
            0x0000000000000000000000000000000000000000000000000000000000000000,
        ),
        0x0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1,
    );
}

#[test]
fn vector_node_1() {
    assert_eq(
        node_hash(
            0x0000000000000000000000000000000000000000000000000000000000000000,
            0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000,
        ),
        0x19090a50ceffe239be38eaa84bdd8e7aef1db55e3dd693c0ca1724d3776b02ba,
    );
}

#[test]
fn vector_node_2() {
    assert_eq(
        node_hash(
            0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000,
            0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000,
        ),
        0x16ab2bdbff8e66f191cd6d39f6ad3af51d8a7e41f4c59942dd21713e4aebcc2d,
    );
}

#[test]
fn vector_node_3() {
    assert_eq(
        node_hash(
            0x0000000000000000000000000000000000000000000000000000000000000001,
            0x0000000000000000000000000000000000000000000000000000000000000002,
        ),
        0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383,
    );
}

#[test]
fn vector_node_4() {
    assert_eq(
        node_hash(
            0x0000000000000000000000000000000000000000000000000123456789abcdef,
            0x000000000000000000000000000000000000000000000000fedcba9876543210,
        ),
        0x152fac63546f1f6d275feb56a0585cbc43b2c83e89665727c9ba4130931575db,
    );
}
//VECTORS-END
