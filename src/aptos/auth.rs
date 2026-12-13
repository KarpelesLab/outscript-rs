//! Aptos authenticators: the keys and signatures a signed transaction
//! carries, as `aptos-core`'s `types/src/transaction/authenticator.rs`
//! defines them (at commit `eb7a1a5cad402d63595cbab7b8713a93530baaef`).
//!
//! A [`TransactionAuthenticator`] is a single ed25519 or multi-ed25519
//! signature of the sender, a [`SingleSender`] account authenticator, or a
//! multi-agent or fee-payer set of them ([`MultiAgent`], [`FeePayer`]).
//! An [`AccountAuthenticator`] is an ed25519 or multi-ed25519 signature, a
//! [`SingleKey`] one ([`AnyPublicKey`] and [`AnySignature`]), a
//! [`MultiKey`] k-of-n, no signature (for simulation) or an abstract
//! (Move-verified) authenticator.
//!
//! Ed25519 signatures verify everywhere; secp256k1 ones (ECDSA over the
//! SHA3-256 of the signing message, low-S only) when the `secp256k1`
//! feature is on; WebAuthn (passkey) assertions with a secp256r1 key and
//! SLH-DSA-SHA2-128s signatures (FIPS 205, empty context) always. Keyless
//! (OpenID) signatures and public keys are kept as their BCS bytes,
//! checked for their structure; they verify against the chain's keyless
//! state (see [`keyless`](super::keyless)) through the `verify_keyless`
//! methods, and otherwise fail with [`Error::UnsupportedScheme`].
//!
//! [`SingleSender`]: TransactionAuthenticator::SingleSender
//! [`MultiAgent`]: TransactionAuthenticator::MultiAgent
//! [`FeePayer`]: TransactionAuthenticator::FeePayer
//! [`SingleKey`]: AccountAuthenticator::SingleKey
//! [`MultiKey`]: AccountAuthenticator::MultiKey

use purecrypto::hash::{Digest as _, Sha3_256, Sha256};

use crate::bcs::{Bcs, Encoder, Reader};
use crate::crypto::ed25519;
use crate::prelude::*;

use super::AccountAddress;
use super::keyless::KeylessVerifier;
pub use crate::Error;

/// Maximum signatures from the sender and all secondary signers combined.
/// Aptos Core checks the fee payer separately.
pub const MAX_TRANSACTION_SIGNATURES: usize = 32;
/// The most keys in a multi-ed25519 or multi-key account.
pub const MAX_MULTI_KEYS: usize = MAX_TRANSACTION_SIGNATURES;

// aptos_bitvec::BitVec addresses bits by u16. Padded bitmaps are accepted
// by Aptos Core up to this size, even when a key set is much smaller.
const MAX_BITMAP_BYTES: usize = 65536 / 8;

/// The authentication key scheme of a multi-ed25519 account.
pub const MULTI_ED25519_SCHEME: u8 = 1;
/// The authentication key scheme of a `MultiKey` account.
pub const MULTI_KEY_SCHEME: u8 = 3;

fn auth_key(parts: &[&[u8]], scheme: u8) -> AccountAddress {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update(p);
    }
    h.update(&[scheme]);
    AccountAddress(h.finalize())
}

/// A byte vector of exactly `N` bytes.
fn read_sized<const N: usize>(r: &mut Reader<'_>) -> Result<[u8; N], Error> {
    r.bytes()?.try_into().map_err(|_| Error::InvalidLength)
}

/// The bytes `f` reads.
fn span<'a>(
    r: &mut Reader<'a>,
    f: impl FnOnce(&mut Reader<'a>) -> Result<(), Error>,
) -> Result<&'a [u8], Error> {
    let start = r.remaining();
    f(r)?;
    Ok(&start[..start.len() - r.remaining().len()])
}

fn skip_str_option(r: &mut Reader<'_>) -> Result<(), Error> {
    r.option(|r| r.str().map(drop)).map(drop)
}

// --- ECDSA checks ---

/// Whether a big-endian `s` is at most half the group order `n`.
fn is_low_s(s: &[u8], half_n: &[u8; 32]) -> bool {
    s <= &half_n[..]
}

/// Half the secp256k1 group order, rounded down.
#[cfg(feature = "secp256k1")]
const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Half the P-256 group order, rounded down.
const P256_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// Verifies an SLH-DSA-SHA2-128s signature (FIPS 205, empty context, as
/// aptos-crypto's `slh_dsa_sha2_128s` verifies with the `slh-dsa` crate).
fn verify_slh_dsa(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    use purecrypto::slhdsa::{ParamSet, PublicKey};
    let pk =
        PublicKey::from_bytes(ParamSet::Sha2_128s, public_key).map_err(|_| Error::InvalidKey)?;
    check(pk.verify(signature, message, b""))
}

fn check(ok: bool) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

/// Verifies an Aptos secp256k1 signature: ECDSA over the SHA3-256 of the
/// message, with a low `s`.
#[cfg(feature = "secp256k1")]
fn verify_secp256k1(
    public_key: &[u8; 65],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), Error> {
    let pk = crate::crypto::secp256k1::SecpPublicKey::from_sec1(public_key)
        .map_err(|_| Error::InvalidKey)?;
    let (r, s) = signature.split_at(32);
    if !is_low_s(s, &SECP256K1_HALF_N) {
        return Err(Error::InvalidSignature);
    }
    let digest: [u8; 32] = Sha3_256::digest(message);
    check(pk.verify(
        &digest,
        r.try_into().expect("32"),
        s.try_into().expect("32"),
    ))
}

#[cfg(not(feature = "secp256k1"))]
fn verify_secp256k1(_: &[u8; 65], _: &[u8], _: &[u8; 64]) -> Result<(), Error> {
    Err(Error::UnsupportedScheme)
}

/// Verifies a P-256 ECDSA signature over the SHA-256 of `data`, with a low
/// `s`.
pub(crate) fn verify_p256(
    public_key: &[u8; 65],
    data: &[u8],
    signature: &[u8; 64],
) -> Result<(), Error> {
    use purecrypto::ec::ecdsa::{EcdsaPublicKey, Signature};
    let pk = EcdsaPublicKey::from_sec1(public_key).map_err(|_| Error::InvalidKey)?;
    if !is_low_s(&signature[32..], &P256_HALF_N) {
        return Err(Error::InvalidSignature);
    }
    pk.verify::<Sha256>(data, &Signature::from_bytes(signature))
        .map_err(|_| Error::InvalidSignature)
}

// --- WebAuthn ---

/// A WebAuthn (passkey) assertion, `PartialAuthenticatorAssertionResponse`:
/// a secp256r1 signature of `authenticator_data || SHA-256(client_data_json)`,
/// whose client data's `challenge` is the base64url of the SHA3-256 of the
/// signing message.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct WebAuthnSignature {
    /// The secp256r1 signature (`r || s`, low `s`).
    pub signature: [u8; 64],
    /// The authenticator data.
    pub authenticator_data: Vec<u8>,
    /// The client data JSON.
    pub client_data_json: Vec<u8>,
}

impl WebAuthnSignature {
    /// An assertion.
    pub fn new(
        signature: [u8; 64],
        authenticator_data: Vec<u8>,
        client_data_json: Vec<u8>,
    ) -> Self {
        WebAuthnSignature {
            signature,
            authenticator_data,
            client_data_json,
        }
    }

    /// The `challenge` string of the client data, if it has one.
    pub fn challenge(&self) -> Option<&str> {
        json_string_field(&self.client_data_json, b"challenge")
    }

    /// Verifies the assertion for a signing message under an uncompressed
    /// secp256r1 key: the challenge must be the unpadded base64url of
    /// SHA3-256 of `message`.
    pub fn verify(&self, public_key: &[u8; 65], message: &[u8]) -> Result<(), Error> {
        let expected: [u8; 32] = Sha3_256::digest(message);
        let mut buf = [0u8; 44];
        let n =
            crate::base64::encode_to_slice(&expected, &mut buf).map_err(|_| Error::InvalidData)?;
        let want = buf[..n].iter().filter(|&&c| c != b'=').map(|&c| match c {
            b'+' => b'-',
            b'/' => b'_',
            c => c,
        });
        let got = self.challenge().ok_or(Error::InvalidSignature)?;
        if !want.eq(got.bytes()) {
            return Err(Error::InvalidSignature);
        }
        let mut data = self.authenticator_data.clone();
        data.extend_from_slice(&Sha256::digest(&self.client_data_json));
        verify_p256(public_key, &data, &self.signature)
    }
}

impl Bcs for WebAuthnSignature {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put_variant(0); // AssertionSignature::Secp256r1Ecdsa
        e.put_bytes(&self.signature);
        e.put_bytes(&self.authenticator_data);
        e.put_bytes(&self.client_data_json);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        if r.variant()? != 0 {
            return Err(Error::UnsupportedKeyType);
        }
        Ok(WebAuthnSignature {
            signature: read_sized(r)?,
            authenticator_data: r.bytes()?.to_vec(),
            client_data_json: r.bytes()?.to_vec(),
        })
    }
}

/// The string value of a top-level `"key": "..."` member of a JSON object,
/// without escapes (a challenge is base64url).
pub(crate) fn json_string_field<'a>(json: &'a [u8], key: &[u8]) -> Option<&'a str> {
    let mut i = 0;
    while i < json.len() {
        if json[i] == b'"' {
            let start = i + 1;
            let end = start
                + json[start..]
                    .iter()
                    .position(|&c| c == b'"' || c == b'\\')?;
            if json[end] == b'\\' {
                // skip an escaped string
                let mut j = end;
                while j < json.len() {
                    match json[j] {
                        b'\\' => j += 2,
                        b'"' => break,
                        _ => j += 1,
                    }
                }
                i = j + 1;
                continue;
            }
            let mut j = end + 1;
            while j < json.len() && json[j].is_ascii_whitespace() {
                j += 1;
            }
            if &json[start..end] == key && json.get(j) == Some(&b':') {
                j += 1;
                while j < json.len() && json[j].is_ascii_whitespace() {
                    j += 1;
                }
                if json.get(j) != Some(&b'"') {
                    return None;
                }
                let v = j + 1;
                let e = v + json[v..].iter().position(|&c| c == b'"' || c == b'\\')?;
                if json[e] != b'"' {
                    return None;
                }
                return core::str::from_utf8(&json[v..e]).ok();
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    None
}

// --- keyless (opaque) ---

fn skip_ephemeral_public_key(r: &mut Reader<'_>) -> Result<(), Error> {
    match r.variant()? {
        0 => read_sized::<32>(r).map(drop),
        1 => read_sized::<65>(r).map(drop),
        _ => Err(Error::UnsupportedKeyType),
    }
}

fn skip_ephemeral_signature(r: &mut Reader<'_>) -> Result<(), Error> {
    match r.variant()? {
        0 => read_sized::<64>(r).map(drop),
        1 => WebAuthnSignature::decode(r).map(drop),
        _ => Err(Error::UnsupportedKeyType),
    }
}

/// Reads a `KeylessSignature`: an ephemeral certificate (a Groth16
/// zero-knowledge proof or an OpenID signature), the JWT header, the
/// expiry, and the ephemeral key and its signature.
fn skip_keyless_signature(r: &mut Reader<'_>) -> Result<(), Error> {
    match r.variant()? {
        // ZeroKnowledgeSig
        0 => {
            if r.variant()? != 0 {
                return Err(Error::UnsupportedField); // a ZKP other than Groth16
            }
            r.take(32 + 64 + 32)?; // a, b, c
            r.u64()?; // exp_horizon_secs
            skip_str_option(r)?; // extra_field
            skip_str_option(r)?; // override_aud_val
            r.option(skip_ephemeral_signature)?; // training_wheels_signature
        }
        // OpenIdSig
        1 => {
            r.bytes()?; // jwt_sig
            r.str()?; // jwt_payload_json
            r.str()?; // uid_key
            r.bytes()?; // epk_blinder
            r.take(31)?; // pepper
            skip_str_option(r)?; // idc_aud_val
        }
        _ => return Err(Error::UnsupportedField),
    }
    r.str()?; // jwt_header_json
    r.u64()?; // exp_date_secs
    skip_ephemeral_public_key(r)?;
    skip_ephemeral_signature(r)
}

/// Reads a `KeylessPublicKey`: the issuer and the identity commitment.
fn skip_keyless_public_key(r: &mut Reader<'_>) -> Result<(), Error> {
    r.str()?;
    r.bytes().map(drop)
}

// --- any key, any signature ---

/// A public key of a `SingleKey` or `MultiKey` account.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum AnyPublicKey {
    /// An ed25519 key (variant 0).
    Ed25519([u8; 32]),
    /// A secp256k1 key, uncompressed SEC1 (variant 1).
    Secp256k1Ecdsa([u8; 65]),
    /// A secp256r1 key, uncompressed SEC1 (variant 2), for WebAuthn.
    Secp256r1Ecdsa([u8; 65]),
    /// A keyless (OpenID) key (variant 3): the BCS of its
    /// `KeylessPublicKey` (issuer and identity commitment).
    Keyless(Vec<u8>),
    /// A federated keyless key (variant 4): the BCS of its
    /// `FederatedKeylessPublicKey` (JWK address and keyless key).
    FederatedKeyless(Vec<u8>),
    /// An SLH-DSA-SHA2-128s key (variant 5), 32 bytes.
    SlhDsaSha2_128s(Vec<u8>),
}

impl AnyPublicKey {
    /// The address of a `SingleKey` account with this key: SHA3-256 of its
    /// BCS and `0x02`.
    pub fn single_key_address(&self) -> AccountAddress {
        auth_key(&[&self.to_bcs()], super::SINGLE_KEY_SCHEME)
    }

    /// Verifies a signature of `message` (a signing message). Fails with
    /// [`Error::InvalidSignature`] if it does not verify, with
    /// [`Error::UnsupportedKeyType`] for a signature of another kind than
    /// the key, and with [`Error::UnsupportedScheme`] for keyless
    /// signatures (see [`verify_keyless`](Self::verify_keyless)), and
    /// secp256k1 ones without the `secp256k1` feature.
    pub fn verify(&self, message: &[u8], signature: &AnySignature) -> Result<(), Error> {
        self.verify_ctx(message, signature, None)
    }

    /// [`verify`](Self::verify), with keyless signatures verified against
    /// the chain's keyless state (see [`KeylessSignature::verify`]).
    ///
    /// [`KeylessSignature::verify`]: super::keyless::KeylessSignature::verify
    pub fn verify_keyless(
        &self,
        message: &[u8],
        signature: &AnySignature,
        keyless: &KeylessVerifier<'_>,
    ) -> Result<(), Error> {
        self.verify_ctx(message, signature, Some(keyless))
    }

    pub(crate) fn verify_ctx(
        &self,
        message: &[u8],
        signature: &AnySignature,
        keyless: Option<&KeylessVerifier<'_>>,
    ) -> Result<(), Error> {
        match (self, signature) {
            (AnyPublicKey::Ed25519(pk), AnySignature::Ed25519(sig)) => {
                check(ed25519::verify(pk, message, sig))
            }
            (AnyPublicKey::Secp256k1Ecdsa(pk), AnySignature::Secp256k1Ecdsa(sig)) => {
                verify_secp256k1(pk, message, sig)
            }
            (AnyPublicKey::Secp256r1Ecdsa(pk), AnySignature::WebAuthn(w)) => w.verify(pk, message),
            (
                AnyPublicKey::Keyless(_) | AnyPublicKey::FederatedKeyless(_),
                AnySignature::Keyless(sig),
            ) => match keyless {
                Some(v) => super::keyless::verify_any(self, sig, message, v),
                None => Err(Error::UnsupportedScheme),
            },
            (AnyPublicKey::SlhDsaSha2_128s(pk), AnySignature::SlhDsaSha2_128s(sig)) => {
                verify_slh_dsa(pk, message, sig)
            }
            _ => Err(Error::UnsupportedKeyType),
        }
    }
}

impl Bcs for AnyPublicKey {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            AnyPublicKey::Ed25519(pk) => {
                e.put_variant(0);
                e.put_bytes(pk);
            }
            AnyPublicKey::Secp256k1Ecdsa(pk) => {
                e.put_variant(1);
                e.put_bytes(pk);
            }
            AnyPublicKey::Secp256r1Ecdsa(pk) => {
                e.put_variant(2);
                e.put_bytes(pk);
            }
            AnyPublicKey::Keyless(raw) => {
                e.put_variant(3);
                e.put(raw);
            }
            AnyPublicKey::FederatedKeyless(raw) => {
                e.put_variant(4);
                e.put(raw);
            }
            AnyPublicKey::SlhDsaSha2_128s(pk) => {
                e.put_variant(5);
                e.put_bytes(pk);
            }
        }
    }

    /// Fails with [`Error::UnsupportedKeyType`] for an unknown variant.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => AnyPublicKey::Ed25519(read_sized(r)?),
            1 => AnyPublicKey::Secp256k1Ecdsa(read_sized(r)?),
            2 => AnyPublicKey::Secp256r1Ecdsa(read_sized(r)?),
            3 => AnyPublicKey::Keyless(span(r, skip_keyless_public_key)?.to_vec()),
            4 => AnyPublicKey::FederatedKeyless(
                span(r, |r| {
                    r.take(32)?;
                    skip_keyless_public_key(r)
                })?
                .to_vec(),
            ),
            5 => AnyPublicKey::SlhDsaSha2_128s(read_sized::<32>(r)?.to_vec()),
            _ => return Err(Error::UnsupportedKeyType),
        })
    }
}

/// A signature of a `SingleKey` or `MultiKey` account.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum AnySignature {
    /// An ed25519 signature (variant 0).
    Ed25519([u8; 64]),
    /// A secp256k1 signature, `r || s` with a low `s` (variant 1).
    Secp256k1Ecdsa([u8; 64]),
    /// A WebAuthn assertion with a secp256r1 signature (variant 2).
    WebAuthn(WebAuthnSignature),
    /// A keyless signature (variant 3): the BCS of its `KeylessSignature`
    /// (ephemeral certificate, JWT header, expiry, ephemeral key and
    /// signature).
    Keyless(Vec<u8>),
    /// An SLH-DSA-SHA2-128s signature (variant 4), 7856 bytes.
    SlhDsaSha2_128s(Vec<u8>),
}

impl Bcs for AnySignature {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            AnySignature::Ed25519(sig) => {
                e.put_variant(0);
                e.put_bytes(sig);
            }
            AnySignature::Secp256k1Ecdsa(sig) => {
                e.put_variant(1);
                e.put_bytes(sig);
            }
            AnySignature::WebAuthn(w) => {
                e.put_variant(2);
                w.encode(e);
            }
            AnySignature::Keyless(raw) => {
                e.put_variant(3);
                e.put(raw);
            }
            AnySignature::SlhDsaSha2_128s(sig) => {
                e.put_variant(4);
                e.put_bytes(sig);
            }
        }
    }

    /// Fails with [`Error::UnsupportedKeyType`] for an unknown variant.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => AnySignature::Ed25519(read_sized(r)?),
            1 => AnySignature::Secp256k1Ecdsa(read_sized(r)?),
            2 => AnySignature::WebAuthn(WebAuthnSignature::decode(r)?),
            3 => AnySignature::Keyless(span(r, skip_keyless_signature)?.to_vec()),
            4 => {
                let sig = r.bytes()?;
                if sig.len() != purecrypto::slhdsa::ParamSet::Sha2_128s.signature_size() {
                    return Err(Error::InvalidLength);
                }
                AnySignature::SlhDsaSha2_128s(sig.to_vec())
            }
            _ => return Err(Error::UnsupportedKeyType),
        })
    }
}

// --- multi-ed25519 ---

/// Whether bit `i` of a most-significant-bit-first bitmap is set.
fn bit(bitmap: &[u8], i: usize) -> bool {
    bitmap
        .get(i / 8)
        .is_some_and(|b| b & (0x80 >> (i % 8)) != 0)
}

/// A k-of-n multi-ed25519 public key; its BCS is a byte vector of the keys
/// and the threshold byte.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct MultiEd25519PublicKey {
    public_keys: Vec<[u8; 32]>,
    threshold: u8,
}

impl MultiEd25519PublicKey {
    /// A k-of-n key; fails with [`Error::InvalidData`] for no key, more
    /// than [`MAX_MULTI_KEYS`], or a threshold of 0 or above the key count.
    pub fn new(public_keys: Vec<[u8; 32]>, threshold: u8) -> Result<Self, Error> {
        if public_keys.is_empty()
            || public_keys.len() > MAX_MULTI_KEYS
            || threshold == 0
            || usize::from(threshold) > public_keys.len()
        {
            return Err(Error::InvalidData);
        }
        Ok(MultiEd25519PublicKey {
            public_keys,
            threshold,
        })
    }

    /// The keys.
    pub fn public_keys(&self) -> &[[u8; 32]] {
        &self.public_keys
    }

    /// The number of signatures required.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The bytes: the keys, then the threshold.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.public_keys.concat();
        v.push(self.threshold);
        v
    }

    /// Parses the bytes (see [`new`](Self::new) for the errors, and
    /// [`Error::InvalidLength`]).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (&threshold, keys) = bytes.split_last().ok_or(Error::InvalidLength)?;
        if keys.len() % 32 != 0 {
            return Err(Error::InvalidLength);
        }
        let keys = keys.as_chunks::<32>().0.to_vec();
        Self::new(keys, threshold)
    }

    /// The address of the account: SHA3-256 of the bytes and `0x01`.
    pub fn address(&self) -> AccountAddress {
        auth_key(&[&self.to_bytes()], MULTI_ED25519_SCHEME)
    }

    /// Verifies a signature of `message`: at least [`threshold`] valid
    /// signatures, by the keys its bitmap names.
    ///
    /// [`threshold`]: Self::threshold
    pub fn verify(&self, message: &[u8], signature: &MultiEd25519Signature) -> Result<(), Error> {
        let mut sigs = signature.signatures.iter();
        let mut count = 0usize;
        for i in 0..32 {
            if !bit(&signature.bitmap, i) {
                continue;
            }
            let pk = self.public_keys.get(i).ok_or(Error::InvalidSignature)?;
            let sig = sigs.next().ok_or(Error::InvalidSignature)?;
            check(ed25519::verify(pk, message, sig))?;
            count += 1;
        }
        check(sigs.next().is_none() && count >= usize::from(self.threshold))
    }
}

impl Bcs for MultiEd25519PublicKey {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put_bytes(&self.to_bytes());
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Self::from_bytes(r.bytes()?)
    }
}

/// A multi-ed25519 signature: the signatures, in key order, and a 4-byte
/// bitmap of the keys that signed (most significant bit first); its BCS
/// is a byte vector of the signatures and the bitmap.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct MultiEd25519Signature {
    signatures: Vec<[u8; 64]>,
    bitmap: [u8; 4],
}

impl MultiEd25519Signature {
    /// The signatures of the keys at `indices` (each signature with its
    /// key index, in any order). Fails with [`Error::InvalidData`] for no
    /// signatures, an index of 32 or more, or a repeated index.
    pub fn new(mut signatures: Vec<(u8, [u8; 64])>) -> Result<Self, Error> {
        if signatures.is_empty() || signatures.len() > MAX_MULTI_KEYS {
            return Err(Error::InvalidData);
        }
        signatures.sort_by_key(|(i, _)| *i);
        let mut bitmap = [0u8; 4];
        for (i, _) in &signatures {
            let i = usize::from(*i);
            if i >= 32 || bit(&bitmap, i) {
                return Err(Error::InvalidData);
            }
            bitmap[i / 8] |= 0x80 >> (i % 8);
        }
        Ok(MultiEd25519Signature {
            signatures: signatures.into_iter().map(|(_, s)| s).collect(),
            bitmap,
        })
    }

    /// The signatures, in key order.
    pub fn signatures(&self) -> &[[u8; 64]] {
        &self.signatures
    }

    /// The bitmap.
    pub fn bitmap(&self) -> [u8; 4] {
        self.bitmap
    }

    /// The bytes: the signatures, then the bitmap.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.signatures.concat();
        v.extend_from_slice(&self.bitmap);
        v
    }

    /// Parses 1 to 32 signatures and a four-byte bitmap. Fails with
    /// [`Error::InvalidLength`] for a wrong length and [`Error::InvalidData`]
    /// unless the bitmap has a bit per signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if !(68..=4 + 64 * MAX_MULTI_KEYS).contains(&bytes.len())
            || !(bytes.len() - 4).is_multiple_of(64)
        {
            return Err(Error::InvalidLength);
        }
        let (sigs, bitmap) = bytes.split_at(bytes.len() - 4);
        let bitmap: [u8; 4] = bitmap.try_into().expect("4");
        let signatures: Vec<[u8; 64]> = sigs.as_chunks::<64>().0.to_vec();
        let ones: u32 = bitmap.iter().map(|b| b.count_ones()).sum();
        if ones as usize != signatures.len() {
            return Err(Error::InvalidData);
        }
        Ok(MultiEd25519Signature { signatures, bitmap })
    }
}

impl Bcs for MultiEd25519Signature {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put_bytes(&self.to_bytes());
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Self::from_bytes(r.bytes()?)
    }
}

// --- multi-key ---

/// A k-of-n set of [`AnyPublicKey`]s.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct MultiKey {
    public_keys: Vec<AnyPublicKey>,
    signatures_required: u8,
}

impl MultiKey {
    /// A k-of-n key set; fails with [`Error::InvalidData`] for no key, more
    /// than [`MAX_MULTI_KEYS`], or a requirement of 0 or above the key
    /// count.
    pub fn new(public_keys: Vec<AnyPublicKey>, signatures_required: u8) -> Result<Self, Error> {
        if public_keys.is_empty()
            || public_keys.len() > MAX_MULTI_KEYS
            || signatures_required == 0
            || usize::from(signatures_required) > public_keys.len()
        {
            return Err(Error::InvalidData);
        }
        Ok(MultiKey {
            public_keys,
            signatures_required,
        })
    }

    /// The keys.
    pub fn public_keys(&self) -> &[AnyPublicKey] {
        &self.public_keys
    }

    /// The number of signatures required.
    pub fn signatures_required(&self) -> u8 {
        self.signatures_required
    }

    /// The address of the account: SHA3-256 of the BCS and `0x03`.
    pub fn address(&self) -> AccountAddress {
        auth_key(&[&self.to_bcs()], MULTI_KEY_SCHEME)
    }
}

impl Bcs for MultiKey {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.public_keys.encode(e);
        e.put_u8(self.signatures_required);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let public_keys = Vec::decode(r)?;
        Self::new(public_keys, r.u8()?)
    }
}

/// The signatures of a [`MultiKey`] account: its keys, the signatures in
/// key order, and a bitmap (most significant bit first, a byte per 8 keys)
/// of the keys that signed.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct MultiKeyAuthenticator {
    public_keys: MultiKey,
    signatures: Vec<AnySignature>,
    bitmap: Vec<u8>,
}

impl MultiKeyAuthenticator {
    /// The signatures of the keys at the given indices (in any order);
    /// fails with [`Error::InvalidData`] for an index past the keys, or a
    /// repeated one.
    pub fn new(
        public_keys: MultiKey,
        mut signatures: Vec<(u8, AnySignature)>,
    ) -> Result<Self, Error> {
        signatures.sort_by_key(|(i, _)| *i);
        let mut bitmap = vec![0u8; public_keys.public_keys.len().div_ceil(8)];
        for (i, _) in &signatures {
            let i = usize::from(*i);
            if i >= public_keys.public_keys.len() || bit(&bitmap, i) {
                return Err(Error::InvalidData);
            }
            bitmap[i / 8] |= 0x80 >> (i % 8);
        }
        Ok(MultiKeyAuthenticator {
            public_keys,
            signatures: signatures.into_iter().map(|(_, s)| s).collect(),
            bitmap,
        })
    }

    /// The key set.
    pub fn public_keys(&self) -> &MultiKey {
        &self.public_keys
    }

    /// The signatures, in key order.
    pub fn signatures(&self) -> &[AnySignature] {
        &self.signatures
    }

    /// The bitmap.
    pub fn bitmap(&self) -> &[u8] {
        &self.bitmap
    }

    /// The key index of each signature.
    pub fn signer_indices(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.bitmap.len() * 8).filter(|&i| bit(&self.bitmap, i))
    }

    /// Verifies the signatures of `message`: each must verify under its
    /// key, and there must be at least the required number.
    pub fn verify(&self, message: &[u8]) -> Result<(), Error> {
        self.verify_ctx(message, None)
    }

    /// [`verify`](Self::verify), with keyless signatures verified against
    /// the chain's keyless state.
    pub fn verify_keyless(
        &self,
        message: &[u8],
        keyless: &KeylessVerifier<'_>,
    ) -> Result<(), Error> {
        self.verify_ctx(message, Some(keyless))
    }

    fn verify_ctx(
        &self,
        message: &[u8],
        keyless: Option<&KeylessVerifier<'_>>,
    ) -> Result<(), Error> {
        let mut n = 0usize;
        for (i, sig) in self.signer_indices().zip(&self.signatures) {
            let pk = self
                .public_keys
                .public_keys
                .get(i)
                .ok_or(Error::InvalidSignature)?;
            pk.verify_ctx(message, sig, keyless)?;
            n += 1;
        }
        check(
            n == self.signatures.len()
                && self.signer_indices().count() == n
                && n >= usize::from(self.public_keys.signatures_required),
        )
    }
}

impl Bcs for MultiKeyAuthenticator {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.public_keys.encode(e);
        self.signatures.encode(e);
        e.put_bytes(&self.bitmap);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let public_keys = MultiKey::decode(r)?;
        let signatures = Vec::decode(r)?;
        let bitmap = r.bytes()?;
        if bitmap.len() > MAX_BITMAP_BYTES {
            return Err(Error::InvalidLength);
        }
        Ok(MultiKeyAuthenticator {
            public_keys,
            signatures,
            bitmap: bitmap.to_vec(),
        })
    }
}

// --- account abstraction ---

/// The data an abstract authenticator hands to its Move function.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum AbstractAuthenticationData {
    /// Variant 0.
    V1 {
        /// The digest of the signing message.
        signing_message_digest: Vec<u8>,
        /// The signature, in the function's own format.
        abstract_signature: Vec<u8>,
    },
    /// Variant 1, for derivable abstract accounts.
    DerivableV1 {
        /// The digest of the signing message.
        signing_message_digest: Vec<u8>,
        /// The signature, in the function's own format.
        abstract_signature: Vec<u8>,
        /// The public key, in the function's own format.
        abstract_public_key: Vec<u8>,
    },
}

/// An account-abstraction authenticator: a Move function and its data.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct AbstractAuthenticator {
    /// The address of the module of the authentication function.
    pub module_address: AccountAddress,
    /// Its module name.
    pub module_name: String,
    /// Its function name.
    pub function_name: String,
    /// The data passed to it.
    pub auth_data: AbstractAuthenticationData,
}

impl Bcs for AbstractAuthenticator {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.module_address.encode(e);
        e.put_str(&self.module_name);
        e.put_str(&self.function_name);
        match &self.auth_data {
            AbstractAuthenticationData::V1 {
                signing_message_digest,
                abstract_signature,
            } => {
                e.put_variant(0);
                e.put_bytes(signing_message_digest);
                e.put_bytes(abstract_signature);
            }
            AbstractAuthenticationData::DerivableV1 {
                signing_message_digest,
                abstract_signature,
                abstract_public_key,
            } => {
                e.put_variant(1);
                e.put_bytes(signing_message_digest);
                e.put_bytes(abstract_signature);
                e.put_bytes(abstract_public_key);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let module_address = AccountAddress::decode(r)?;
        let module_name = r.str()?.into();
        let function_name = r.str()?.into();
        let auth_data = match r.variant()? {
            0 => AbstractAuthenticationData::V1 {
                signing_message_digest: r.bytes()?.to_vec(),
                abstract_signature: r.bytes()?.to_vec(),
            },
            1 => AbstractAuthenticationData::DerivableV1 {
                signing_message_digest: r.bytes()?.to_vec(),
                abstract_signature: r.bytes()?.to_vec(),
                abstract_public_key: r.bytes()?.to_vec(),
            },
            _ => return Err(Error::UnsupportedField),
        };
        Ok(AbstractAuthenticator {
            module_address,
            module_name,
            function_name,
            auth_data,
        })
    }
}

// --- account authenticators ---

/// The authenticator of one account's signature.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum AccountAuthenticator {
    /// A legacy ed25519 account (variant 0).
    Ed25519 {
        /// The public key.
        public_key: [u8; 32],
        /// The signature.
        signature: [u8; 64],
    },
    /// A legacy multi-ed25519 account (variant 1).
    MultiEd25519 {
        /// The public key.
        public_key: MultiEd25519PublicKey,
        /// The signature.
        signature: MultiEd25519Signature,
    },
    /// A `SingleKey` account (variant 2).
    SingleKey {
        /// The public key.
        public_key: AnyPublicKey,
        /// The signature.
        signature: AnySignature,
    },
    /// A `MultiKey` account (variant 3).
    MultiKey(MultiKeyAuthenticator),
    /// No signature (variant 4), for simulation.
    NoAccountAuthenticator,
    /// An account-abstraction authenticator (variant 5).
    Abstract(AbstractAuthenticator),
}

impl AccountAuthenticator {
    /// The authentication key of the signer: its address, absent key
    /// rotation. `None` without a key (no authenticator, account
    /// abstraction).
    pub fn authentication_key(&self) -> Option<AccountAddress> {
        Some(match self {
            AccountAuthenticator::Ed25519 { public_key, .. } => {
                AccountAddress::from_ed25519(public_key)
            }
            AccountAuthenticator::MultiEd25519 { public_key, .. } => public_key.address(),
            AccountAuthenticator::SingleKey { public_key, .. } => public_key.single_key_address(),
            AccountAuthenticator::MultiKey(m) => m.public_keys.address(),
            AccountAuthenticator::NoAccountAuthenticator | AccountAuthenticator::Abstract(_) => {
                return None;
            }
        })
    }

    /// Verifies the signature of `message` (a signing message: see
    /// [`AnyPublicKey::verify`] for the errors). Fails with
    /// [`Error::NoSignature`] for no authenticator and
    /// [`Error::UnsupportedScheme`] for account abstraction, which Move
    /// code checks.
    pub fn verify(&self, message: &[u8]) -> Result<(), Error> {
        self.verify_ctx(message, None)
    }

    /// [`verify`](Self::verify), with keyless signatures verified against
    /// the chain's keyless state.
    pub fn verify_keyless(
        &self,
        message: &[u8],
        keyless: &KeylessVerifier<'_>,
    ) -> Result<(), Error> {
        self.verify_ctx(message, Some(keyless))
    }

    fn signature_count(&self) -> usize {
        match self {
            Self::Ed25519 { .. } | Self::SingleKey { .. } => 1,
            Self::MultiEd25519 { signature, .. } => signature.signatures.len(),
            Self::MultiKey(m) => m.signatures.len(),
            Self::NoAccountAuthenticator | Self::Abstract(_) => 0,
        }
    }

    /// The number of keyless signatures.
    pub(crate) fn keyless_count(&self) -> usize {
        let is = |s: &AnySignature| matches!(s, AnySignature::Keyless(_));
        match self {
            AccountAuthenticator::SingleKey { signature, .. } => usize::from(is(signature)),
            AccountAuthenticator::MultiKey(m) => m.signatures.iter().filter(|s| is(s)).count(),
            _ => 0,
        }
    }

    pub(crate) fn verify_ctx(
        &self,
        message: &[u8],
        keyless: Option<&KeylessVerifier<'_>>,
    ) -> Result<(), Error> {
        match self {
            AccountAuthenticator::Ed25519 {
                public_key,
                signature,
            } => check(ed25519::verify(public_key, message, signature)),
            AccountAuthenticator::MultiEd25519 {
                public_key,
                signature,
            } => public_key.verify(message, signature),
            AccountAuthenticator::SingleKey {
                public_key,
                signature,
            } => public_key.verify_ctx(message, signature, keyless),
            AccountAuthenticator::MultiKey(m) => m.verify_ctx(message, keyless),
            AccountAuthenticator::NoAccountAuthenticator => Err(Error::NoSignature),
            AccountAuthenticator::Abstract(_) => Err(Error::UnsupportedScheme),
        }
    }
}

impl Bcs for AccountAuthenticator {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            AccountAuthenticator::Ed25519 {
                public_key,
                signature,
            } => {
                e.put_variant(0);
                e.put_bytes(public_key);
                e.put_bytes(signature);
            }
            AccountAuthenticator::MultiEd25519 {
                public_key,
                signature,
            } => {
                e.put_variant(1);
                public_key.encode(e);
                signature.encode(e);
            }
            AccountAuthenticator::SingleKey {
                public_key,
                signature,
            } => {
                e.put_variant(2);
                public_key.encode(e);
                signature.encode(e);
            }
            AccountAuthenticator::MultiKey(m) => {
                e.put_variant(3);
                m.encode(e);
            }
            AccountAuthenticator::NoAccountAuthenticator => e.put_variant(4),
            AccountAuthenticator::Abstract(a) => {
                e.put_variant(5);
                a.encode(e);
            }
        }
    }

    /// Fails with [`Error::UnsupportedField`] for an unknown variant.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => AccountAuthenticator::Ed25519 {
                public_key: read_sized(r)?,
                signature: read_sized(r)?,
            },
            1 => AccountAuthenticator::MultiEd25519 {
                public_key: MultiEd25519PublicKey::decode(r)?,
                signature: MultiEd25519Signature::decode(r)?,
            },
            2 => AccountAuthenticator::SingleKey {
                public_key: AnyPublicKey::decode(r)?,
                signature: AnySignature::decode(r)?,
            },
            3 => AccountAuthenticator::MultiKey(MultiKeyAuthenticator::decode(r)?),
            4 => AccountAuthenticator::NoAccountAuthenticator,
            5 => AccountAuthenticator::Abstract(AbstractAuthenticator::decode(r)?),
            _ => return Err(Error::UnsupportedField),
        })
    }
}

// --- transaction authenticators ---

/// The authenticator of a transaction.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
#[allow(clippy::large_enum_variant)] // as aptos-core lays it out
pub enum TransactionAuthenticator {
    /// An ed25519 signature of the sender (variant 0).
    Ed25519 {
        /// The public key.
        public_key: [u8; 32],
        /// The signature.
        signature: [u8; 64],
    },
    /// A multi-ed25519 signature of the sender (variant 1).
    MultiEd25519 {
        /// The public key.
        public_key: MultiEd25519PublicKey,
        /// The signature.
        signature: MultiEd25519Signature,
    },
    /// A multi-agent transaction (variant 2): the sender and secondary
    /// signers sign the `RawTransactionWithData::MultiAgent`.
    MultiAgent {
        /// The sender.
        sender: AccountAuthenticator,
        /// The secondary signers' addresses.
        secondary_signer_addresses: Vec<AccountAddress>,
        /// Their authenticators, in the same order.
        secondary_signers: Vec<AccountAuthenticator>,
    },
    /// A fee-payer (sponsored) transaction (variant 3): every signer signs
    /// the `RawTransactionWithData::MultiAgentWithFeePayer`; the sender and
    /// secondary signers may sign it with a zero fee-payer address.
    FeePayer {
        /// The sender.
        sender: AccountAuthenticator,
        /// The secondary signers' addresses.
        secondary_signer_addresses: Vec<AccountAddress>,
        /// Their authenticators, in the same order.
        secondary_signers: Vec<AccountAuthenticator>,
        /// The fee payer.
        fee_payer_address: AccountAddress,
        /// Its authenticator.
        fee_payer_signer: AccountAuthenticator,
    },
    /// The sender's account authenticator (variant 4), as the SDKs write
    /// it for `SingleKey` and `MultiKey` accounts.
    SingleSender(AccountAuthenticator),
}

impl TransactionAuthenticator {
    /// The sender's authenticator.
    pub fn sender(&self) -> AccountAuthenticator {
        match self {
            TransactionAuthenticator::Ed25519 {
                public_key,
                signature,
            } => AccountAuthenticator::Ed25519 {
                public_key: *public_key,
                signature: *signature,
            },
            TransactionAuthenticator::MultiEd25519 {
                public_key,
                signature,
            } => AccountAuthenticator::MultiEd25519 {
                public_key: public_key.clone(),
                signature: signature.clone(),
            },
            TransactionAuthenticator::MultiAgent { sender, .. }
            | TransactionAuthenticator::FeePayer { sender, .. }
            | TransactionAuthenticator::SingleSender(sender) => sender.clone(),
        }
    }

    /// The count checked against [`MAX_TRANSACTION_SIGNATURES`]. Every
    /// signature of a multi-key signer counts, including those above its
    /// threshold. The fee payer is excluded.
    pub fn signature_count(&self) -> usize {
        match self {
            Self::Ed25519 { .. } => 1,
            Self::MultiEd25519 { signature, .. } => signature.signatures.len(),
            Self::SingleSender(sender) => sender.signature_count(),
            Self::MultiAgent {
                sender,
                secondary_signers,
                ..
            }
            | Self::FeePayer {
                sender,
                secondary_signers,
                ..
            } => core::iter::once(sender)
                .chain(secondary_signers)
                .map(AccountAuthenticator::signature_count)
                .sum(),
        }
    }

    /// The number of keyless signatures, of every signer.
    pub(crate) fn keyless_count(&self) -> usize {
        match self {
            TransactionAuthenticator::Ed25519 { .. }
            | TransactionAuthenticator::MultiEd25519 { .. } => 0,
            TransactionAuthenticator::SingleSender(s) => s.keyless_count(),
            TransactionAuthenticator::MultiAgent {
                sender,
                secondary_signers,
                ..
            } => {
                sender.keyless_count()
                    + secondary_signers
                        .iter()
                        .map(|s| s.keyless_count())
                        .sum::<usize>()
            }
            TransactionAuthenticator::FeePayer {
                sender,
                secondary_signers,
                fee_payer_signer,
                ..
            } => {
                sender.keyless_count()
                    + fee_payer_signer.keyless_count()
                    + secondary_signers
                        .iter()
                        .map(|s| s.keyless_count())
                        .sum::<usize>()
            }
        }
    }

    /// The secondary signers' addresses (empty unless multi-agent or fee
    /// payer).
    pub fn secondary_signer_addresses(&self) -> &[AccountAddress] {
        match self {
            TransactionAuthenticator::MultiAgent {
                secondary_signer_addresses,
                ..
            }
            | TransactionAuthenticator::FeePayer {
                secondary_signer_addresses,
                ..
            } => secondary_signer_addresses,
            _ => &[],
        }
    }

    /// The fee payer's address, for a fee-payer transaction.
    pub fn fee_payer_address(&self) -> Option<AccountAddress> {
        match self {
            TransactionAuthenticator::FeePayer {
                fee_payer_address, ..
            } => Some(*fee_payer_address),
            _ => None,
        }
    }
}

impl Bcs for TransactionAuthenticator {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            TransactionAuthenticator::Ed25519 {
                public_key,
                signature,
            } => {
                e.put_variant(0);
                e.put_bytes(public_key);
                e.put_bytes(signature);
            }
            TransactionAuthenticator::MultiEd25519 {
                public_key,
                signature,
            } => {
                e.put_variant(1);
                public_key.encode(e);
                signature.encode(e);
            }
            TransactionAuthenticator::MultiAgent {
                sender,
                secondary_signer_addresses,
                secondary_signers,
            } => {
                e.put_variant(2);
                sender.encode(e);
                secondary_signer_addresses.encode(e);
                secondary_signers.encode(e);
            }
            TransactionAuthenticator::FeePayer {
                sender,
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_address,
                fee_payer_signer,
            } => {
                e.put_variant(3);
                sender.encode(e);
                secondary_signer_addresses.encode(e);
                secondary_signers.encode(e);
                fee_payer_address.encode(e);
                fee_payer_signer.encode(e);
            }
            TransactionAuthenticator::SingleSender(a) => {
                e.put_variant(4);
                a.encode(e);
            }
        }
    }

    /// Fails with [`Error::UnsupportedField`] for an unknown variant.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => TransactionAuthenticator::Ed25519 {
                public_key: read_sized(r)?,
                signature: read_sized(r)?,
            },
            1 => TransactionAuthenticator::MultiEd25519 {
                public_key: MultiEd25519PublicKey::decode(r)?,
                signature: MultiEd25519Signature::decode(r)?,
            },
            2 => TransactionAuthenticator::MultiAgent {
                sender: AccountAuthenticator::decode(r)?,
                secondary_signer_addresses: Vec::decode(r)?,
                secondary_signers: Vec::decode(r)?,
            },
            3 => TransactionAuthenticator::FeePayer {
                sender: AccountAuthenticator::decode(r)?,
                secondary_signer_addresses: Vec::decode(r)?,
                secondary_signers: Vec::decode(r)?,
                fee_payer_address: AccountAddress::decode(r)?,
                fee_payer_signer: AccountAuthenticator::decode(r)?,
            },
            4 => TransactionAuthenticator::SingleSender(AccountAuthenticator::decode(r)?),
            _ => return Err(Error::UnsupportedField),
        })
    }
}
