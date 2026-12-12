//! Secp256r1 (P-256) keys as Sui uses them: compressed public keys, and
//! ECDSA over the SHA-256 of the message with a low `s`.

use purecrypto::bignum::{MontModulus, Uint};
use purecrypto::ec::ecdsa::{EcdsaPrivateKey, EcdsaPublicKey, Signature};
use purecrypto::hash::Sha256;

use crate::Error;

const P: Uint<4> = Uint::from_be_bytes(&[
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
]);

const B: Uint<4> = Uint::from_be_bytes(&[
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
]);

/// `(p + 1) / 4`: `p = 3 mod 4`, so `a^((p+1)/4)` is a square root of a
/// square `a`.
const SQRT_EXP: Uint<4> = Uint::from_be_bytes(&[
    0x3f, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

/// Half the group order, rounded down.
const HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

fn be(u: &Uint<4>) -> [u8; 32] {
    let mut out = [0u8; 32];
    u.write_be_bytes(&mut out);
    out
}

/// The uncompressed form (`0x04 || x || y`) of a compressed or uncompressed
/// SEC1 key; fails with [`Error::InvalidKey`] off the curve.
pub(crate) fn decompress(public_key: &[u8]) -> Result<[u8; 65], Error> {
    let mut out = [0u8; 65];
    match public_key.len() {
        65 => out.copy_from_slice(public_key),
        33 if matches!(public_key[0], 2 | 3) => {
            let x_bytes: [u8; 32] = public_key[1..].try_into().expect("32");
            if x_bytes >= be(&P) {
                return Err(Error::InvalidKey);
            }
            let x = Uint::<4>::from_be_bytes(&x_bytes);
            let m = MontModulus::new(P);
            // y^2 = x^3 - 3x + b
            let x3 = m.mul_mod(&m.mul_mod(&x, &x), &x);
            let three_x = m.add_mod(&m.add_mod(&x, &x), &x);
            let rhs = m.add_mod(&m.sub_mod(&x3, &three_x), &B);
            let y = m.pow_public(&rhs, &SQRT_EXP);
            if be(&m.mul_mod(&y, &y)) != be(&rhs) {
                return Err(Error::InvalidKey);
            }
            let mut y = be(&y);
            if (y[31] & 1) != (public_key[0] & 1) {
                y = be(&m.sub_mod(&Uint::from_u64(0), &Uint::from_be_bytes(&y)));
            }
            out[0] = 4;
            out[1..33].copy_from_slice(&x_bytes);
            out[33..].copy_from_slice(&y);
        }
        _ => return Err(Error::InvalidKey),
    }
    // the point check
    EcdsaPublicKey::from_sec1(&out).map_err(|_| Error::InvalidKey)?;
    Ok(out)
}

/// The compressed form of an uncompressed key.
fn compress(uncompressed: &[u8; 65]) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = 2 | (uncompressed[64] & 1);
    out[1..].copy_from_slice(&uncompressed[1..33]);
    out
}

/// The compressed public key of a secret scalar; fails with
/// [`Error::InvalidKey`] for zero or a scalar past the order.
pub(crate) fn public_key(secret: &[u8; 32]) -> Result<[u8; 33], Error> {
    let k = EcdsaPrivateKey::from_bytes(secret).map_err(|_| Error::InvalidKey)?;
    Ok(compress(&k.public_key().to_sec1()))
}

/// The ECDSA signature (`r || s`, low `s`, RFC 6979 nonce) of the SHA-256 of
/// `message`.
pub(crate) fn sign(secret: &[u8; 32], message: &[u8]) -> Result<[u8; 64], Error> {
    let k = EcdsaPrivateKey::from_bytes(secret).map_err(|_| Error::InvalidKey)?;
    let sig = k
        .sign::<Sha256>(message)
        .map_err(|_| Error::InvalidKey)?
        .to_low_s();
    Ok(sig.to_bytes())
}

/// Whether `signature` (`r || s`, low `s`) is the ECDSA signature of the
/// SHA-256 of `message` by a compressed or uncompressed key.
pub(crate) fn verify(public_key: &[u8], message: &[u8], signature: &[u8; 64]) -> bool {
    if signature[32..] > HALF_N[..] {
        return false;
    }
    let Ok(pk) = decompress(public_key) else {
        return false;
    };
    let Ok(pk) = EcdsaPublicKey::from_sec1(&pk) else {
        return false;
    };
    pk.verify::<Sha256>(message, &Signature::from_bytes(signature))
        .is_ok()
}
