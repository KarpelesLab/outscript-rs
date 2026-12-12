//! The zero-knowledge plumbing Sui zkLogin and Aptos keyless share: the
//! Poseidon hash over the BN254 scalar field with the circomlib parameters
//! ([`poseidon`]), Groth16 verification on BN254 ([`groth16`]), the
//! circom (decimal, Jacobian) and arkworks (compressed, little-endian)
//! point encodings, and field-element conversions.
//!
//! Built on purecrypto's `bn254` pairing; no heap.

pub(crate) mod groth16;
pub(crate) mod poseidon;
#[cfg(feature = "alloc")]
mod rsa_jwk;

pub use purecrypto::bn254::Fr;
#[cfg(feature = "alloc")]
pub use rsa_jwk::RsaJwk;
#[cfg(all(feature = "alloc", feature = "sui"))]
pub(crate) use rsa_jwk::b64url_decode;
#[cfg(feature = "alloc")]
pub(crate) use rsa_jwk::b64url_encode;

#[cfg(any(feature = "sui", test))]
use crate::Error;

/// A big-endian integer of at most 64 bytes, reduced modulo the group
/// order.
#[cfg(feature = "sui")]
pub(crate) fn fr_from_be_bytes_mod(bytes: &[u8]) -> Fr {
    assert!(bytes.len() <= 64, "at most 64 bytes");
    let mut wide = [0u8; 64];
    wide[64 - bytes.len()..].copy_from_slice(bytes);
    Fr::from_bytes_wide(&wide)
}

/// A little-endian integer of at most 64 bytes, reduced modulo the group
/// order (arkworks' `from_le_bytes_mod_order`).
#[cfg(feature = "aptos")]
pub(crate) fn fr_from_le_bytes_mod(bytes: &[u8]) -> Fr {
    assert!(bytes.len() <= 64, "at most 64 bytes");
    let mut wide = [0u8; 64];
    for (i, &b) in bytes.iter().enumerate() {
        wide[63 - i] = b;
    }
    Fr::from_bytes_wide(&wide)
}

/// Parses a decimal number below 2^256 into 32 big-endian bytes; fails
/// with [`Error::InvalidData`] for an empty string, a non-digit, a leading
/// zero (other than `"0"` itself) or a value of 2^256 or more.
#[cfg(any(feature = "sui", test))]
pub(crate) fn decimal_to_be32(s: &str) -> Result<[u8; 32], Error> {
    if s.is_empty() || s.len() > 78 || (s.len() > 1 && s.starts_with('0')) {
        return Err(Error::InvalidData);
    }
    let mut out = [0u8; 32];
    for c in s.bytes() {
        if !c.is_ascii_digit() {
            return Err(Error::InvalidData);
        }
        let mut carry = u32::from(c - b'0');
        for b in out.iter_mut().rev() {
            let v = u32::from(*b) * 10 + carry;
            *b = v as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return Err(Error::InvalidData);
        }
    }
    Ok(out)
}

/// A canonical decimal scalar (below the group order).
#[cfg(any(feature = "sui", test))]
pub(crate) fn fr_from_decimal(s: &str) -> Result<Fr, Error> {
    Fr::from_bytes(&decimal_to_be32(s)?).ok_or(Error::InvalidData)
}

/// The decimal digits of a 32-byte big-endian integer, written into `out`
/// (at least 78 bytes); returns the used tail.
pub(crate) fn be32_to_decimal(bytes: &[u8; 32], out: &mut [u8; 78]) -> usize {
    let mut n = *bytes;
    let mut i = out.len();
    loop {
        let mut rem = 0u32;
        for b in n.iter_mut() {
            let v = (rem << 8) | u32::from(*b);
            *b = (v / 10) as u8;
            rem = v % 10;
        }
        i -= 1;
        out[i] = b'0' + rem as u8;
        if n.iter().all(|&b| b == 0) {
            break;
        }
    }
    let len = out.len() - i;
    out.copy_within(i.., 0);
    len
}

/// The decimal form of a scalar, as circom and the SDKs write it.
#[cfg(feature = "alloc")]
pub(crate) fn fr_to_decimal(f: &Fr) -> crate::prelude::String {
    let mut buf = [0u8; 78];
    let n = be32_to_decimal(&f.to_bytes(), &mut buf);
    core::str::from_utf8(&buf[..n]).expect("digits").into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals() {
        assert_eq!(decimal_to_be32("0").unwrap(), [0; 32]);
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(decimal_to_be32("1").unwrap(), one);
        for bad in ["", "01", "1a", "-1", &"9".repeat(79)] {
            assert_eq!(decimal_to_be32(bad), Err(Error::InvalidData), "{bad}");
        }
        // 2^256 - 1 and 2^256
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(decimal_to_be32(max).unwrap(), [0xff; 32]);
        let over = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
        assert_eq!(decimal_to_be32(over), Err(Error::InvalidData));
        let mut buf = [0u8; 78];
        let n = be32_to_decimal(&[0xff; 32], &mut buf);
        assert_eq!(&buf[..n], max.as_bytes());
        let n = be32_to_decimal(&[0; 32], &mut buf);
        assert_eq!(&buf[..n], b"0");
        // the group order is not canonical, one below it is
        let r = "21888242871839275222246405745257275088548364400416034343698204186575808495617";
        assert_eq!(fr_from_decimal(r).unwrap_err(), Error::InvalidData);
        let r1 = "21888242871839275222246405745257275088548364400416034343698204186575808495616";
        assert_eq!(fr_from_decimal(r1).unwrap(), Fr::ONE.neg());
        // reductions
        #[cfg(feature = "sui")]
        assert_eq!(fr_from_be_bytes_mod(&decimal_to_be32(r).unwrap()), Fr::ZERO);
        #[cfg(feature = "aptos")]
        {
            let mut le = decimal_to_be32(r).unwrap();
            le.reverse();
            assert_eq!(fr_from_le_bytes_mod(&le), Fr::ZERO);
            assert_eq!(fr_from_le_bytes_mod(&[5, 1]), Fr::from_u64(261));
        }
    }
}
