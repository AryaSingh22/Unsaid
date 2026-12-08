//! Strict decoding. opaque-ke's `deserialize` reads a prefix and ignores trailing bytes, so every
//! decode here re-encodes the value and requires it to equal the input exactly (CLAUDE.md rule 5).

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::OpaqueError;

/// Decodes `bytes` with `decode`, then requires `encode(value) == bytes` (exact length and
/// canonical form). The re-encoding is zeroized; the comparison is constant-time because some
/// inputs (server setup, login state) are secret.
pub(crate) fn decode_exact<T, E>(
    bytes: &[u8],
    decode: impl FnOnce(&[u8]) -> Result<T, E>,
    encode: impl FnOnce(&T) -> Zeroizing<Vec<u8>>,
) -> Result<T, OpaqueError> {
    let value = decode(bytes).map_err(|_| OpaqueError::Malformed)?;
    let again = encode(&value);
    // Lengths are public; ct_eq on slices of different length returns false without leaking more.
    if bool::from(again.as_slice().ct_eq(bytes)) {
        Ok(value)
    } else {
        Err(OpaqueError::Malformed)
    }
}

/// Copies a serialized value into a zeroizing buffer and wipes the source array.
pub(crate) fn zeroizing_copy(mut bytes: impl AsMut<[u8]>) -> Zeroizing<Vec<u8>> {
    use zeroize::Zeroize;
    let out = Zeroizing::new(bytes.as_mut().to_vec());
    bytes.as_mut().zeroize();
    out
}
