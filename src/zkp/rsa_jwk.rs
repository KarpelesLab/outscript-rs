//! The OpenID providers' RSA keys (JWKs) that zkLogin and keyless
//! signatures are checked against.

use crate::Error;
use crate::prelude::*;

/// An OpenID provider's RSA public key (a JSON Web Key), with the issuer
/// (`iss`) it signs for.
///
/// zkLogin and keyless proofs commit to the modulus of the key that signed
/// the token: the verifier looks up the key by issuer and key id (`kid`,
/// from the token header), as the chains do from their on-chain JWK sets.
/// The keys are caller input (fetched from the provider or the chain).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct RsaJwk {
    /// The issuer, such as `https://accounts.google.com`.
    pub iss: String,
    /// The key id.
    pub kid: String,
    /// The algorithm, `RS256` for the providers in use.
    pub alg: String,
    /// The modulus, big-endian without leading zeros.
    pub n: Vec<u8>,
    /// The public exponent, big-endian.
    pub e: Vec<u8>,
}

impl RsaJwk {
    /// A key from its JWK fields: `n` and `e` are unpadded base64url, as
    /// JWKs write them. Fails with [`Error::InvalidData`] for bad
    /// base64url or an empty modulus.
    pub fn new(iss: &str, kid: &str, alg: &str, n: &str, e: &str) -> Result<Self, Error> {
        let mut n = b64url_decode(n)?;
        let skip = n.iter().take_while(|&&b| b == 0).count();
        n.drain(..skip);
        if n.is_empty() {
            return Err(Error::InvalidData);
        }
        Ok(RsaJwk {
            iss: iss.into(),
            kid: kid.into(),
            alg: alg.into(),
            n,
            e: b64url_decode(e)?,
        })
    }

    /// The key for an issuer and key id among `jwks`.
    pub fn find<'a>(jwks: &'a [RsaJwk], iss: &str, kid: &str) -> Option<&'a RsaJwk> {
        jwks.iter().find(|j| j.iss == iss && j.kid == kid)
    }

    /// Verifies an RS256 (RSASSA-PKCS1-v1_5 with SHA-256) signature of
    /// `message`, for a 2048-bit key. Fails with [`Error::InvalidKey`] for
    /// another size or a bad exponent, and [`Error::InvalidSignature`].
    #[cfg(feature = "aptos")]
    pub fn verify_rs256(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        use purecrypto::bignum::Uint;
        use purecrypto::hash::Sha256;
        use purecrypto::rsa::RsaPublicKey;
        if self.n.len() != 256
            || self.n[255] & 1 == 0
            || self.e.is_empty()
            || self.e.len() > 32
            || self.e[self.e.len() - 1] & 1 == 0
            || self.e.iter().all(|&b| b == 0)
            || (self.e.len() == 1 && self.e[0] == 1)
        {
            return Err(Error::InvalidKey);
        }
        let key =
            RsaPublicKey::<32>::new(Uint::from_be_bytes(&self.n), Uint::from_be_bytes(&self.e));
        key.verify_pkcs1v15_noalloc::<Sha256>(message, signature)
            .map_err(|_| Error::InvalidSignature)
    }
}

/// The value of a 6-bit base64url character.
pub(crate) fn b64url_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodes unpadded base64url (a trailing `=` padding is tolerated), whose
/// last character's spare bits must be zero.
pub(crate) fn b64url_decode(s: &str) -> Result<Vec<u8>, Error> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        acc = (acc << 6) | u32::from(b64url_value(c).ok_or(Error::InvalidData)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if bits >= 6 || acc != 0 {
        return Err(Error::InvalidData);
    }
    Ok(out)
}

/// Encodes as unpadded base64url.
pub(crate) fn b64url_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let v = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, &b)| a | (u32::from(b) << (16 - 8 * i)));
        for i in 0..chunk.len() + 1 {
            out.push(A[(v >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"\xfb\xff"] {
            let s = b64url_encode(data);
            assert!(!s.contains('='));
            assert_eq!(b64url_decode(&s).unwrap(), data);
        }
        assert_eq!(b64url_encode(b"\xfb\xff"), "-_8");
        assert_eq!(b64url_decode("Zg=="), Ok(b"f".to_vec()));
        // spare bits set, a lone character, a bad character
        assert!(b64url_decode("Zh").is_err());
        assert!(b64url_decode("Z").is_err());
        assert!(b64url_decode("Z+").is_err());
    }
}
