//! Keyless (OpenID) accounts: their keys and signatures, and their
//! verification, as aptos-core defines them at commit
//! `eb7a1a5cad402d63595cbab7b8713a93530baaef` (`types/src/keyless/`,
//! `crates/aptos-crypto/src/poseidon_bn254/` and
//! `aptos-move/aptos-keyless-validation/src/lib.rs`).
//!
//! A [`KeylessPublicKey`] is an issuer and an identity commitment (the
//! Poseidon hash of the pepper, the `aud`, the user-id claim and its
//! name). A [`KeylessSignature`] is an ephemeral key's signature of the
//! transaction, with a certificate binding that key to the account:
//!
//! - a [`ZeroKnowledgeSig`], a Groth16 proof whose one public input
//!   ([`public_inputs_hash`]) is the Poseidon hash of the ephemeral key
//!   and its expiry, the identity commitment, the issuer, the JWT header,
//!   the provider's RSA key and the optional extra field and override
//!   `aud`, checked against the chain's [`Groth16VerificationKey`] (and,
//!   while the chain sets one, the training-wheels key's signature of the
//!   proof and input);
//! - or an [`OpenIdSig`], the JWT itself: its RS256 signature under the
//!   provider's key, its claims (issuer, nonce committing to the ephemeral
//!   key, identity commitment) and expiry horizon.
//!
//! The ephemeral key signs `TransactionAndProof`: the signing message
//! with the salt `APTOS::TransactionAndProof` and the proof appended.
//!
//! The chain state is caller input ([`KeylessVerifier`]): the providers'
//! keys ([`RsaJwk`]), the verifying key, the [`Configuration`] and the
//! current time.

use purecrypto::bn254::Fr;
use purecrypto::hash::{Digest as _, Sha3_256};

use super::auth::{AnyPublicKey, WebAuthnSignature};
pub use crate::Error;
use crate::bcs::{Bcs, Encoder, Reader};
use crate::crypto::ed25519;
use crate::prelude::*;
pub use crate::zkp::RsaJwk;
use crate::zkp::groth16::{self, Proof, VerifyingKey};
use crate::zkp::poseidon::poseidon;
use crate::zkp::{b64url_encode, fr_from_le_bytes_mod};

/// The bytes packed into one field element.
const BYTES_PER_SCALAR: usize = 31;
/// The most `aud` bytes the circuit takes.
pub const MAX_AUD_VAL_BYTES: usize = 120;
/// The most user-id claim name bytes.
pub const MAX_UID_KEY_BYTES: usize = 30;
/// The most user-id claim value bytes.
pub const MAX_UID_VAL_BYTES: usize = 330;
/// The RSA modulus size the circuit takes, in bytes.
pub const RSA_MODULUS_BYTES: usize = 256;
/// The mainnet training-wheels ed25519 public key: the
/// `training_wheels_pubkey` of `0x1::keyless_account::Configuration` at
/// `0x1` (`https://api.mainnet.aptoslabs.com/v1/accounts/0x1/resource/
/// 0x1::keyless_account::Configuration`, fetched 2026-12-13).
pub const MAINNET_TRAINING_WHEELS_PUBKEY: [u8; 32] = [
    0x13, 0x88, 0xde, 0x35, 0x8c, 0xf4, 0x70, 0x16, 0x96, 0xbd, 0x58, 0xed, 0x4b, 0x96, 0xe9, 0xd6,
    0x70, 0xcb, 0xbb, 0x91, 0x4b, 0x88, 0x8b, 0xe1, 0xce, 0xda, 0x63, 0x74, 0xa3, 0x09, 0x8e, 0xd4,
];

fn salt_hash(salt: &[u8]) -> [u8; 32] {
    Sha3_256::digest(salt)
}

// --- Poseidon packing (aptos-crypto `poseidon_bn254::keyless`) ---

/// `pad_and_pack_bytes_to_scalars_with_len`: `bytes` zero-padded to
/// `max_bytes`, packed 31 bytes per little-endian scalar, then the length.
fn pack_with_len(bytes: &[u8], max_bytes: usize, out: &mut Vec<Fr>) -> Result<(), Error> {
    if bytes.len() > max_bytes || max_bytes > 16 * BYTES_PER_SCALAR {
        return Err(Error::TooLarge);
    }
    let mut padded = bytes.to_vec();
    padded.resize(max_bytes, 0);
    for chunk in padded.chunks(BYTES_PER_SCALAR) {
        out.push(fr_from_le_bytes_mod(chunk));
    }
    out.push(fr_from_le_bytes_mod(&(bytes.len() as u64).to_le_bytes()));
    Ok(())
}

/// `pad_and_hash_string`: the Poseidon hash of the packed string and its
/// length.
fn hash_string(s: &str, max_bytes: usize) -> Result<Fr, Error> {
    let mut v = Vec::new();
    pack_with_len(s.as_bytes(), max_bytes, &mut v)?;
    poseidon(&v)
}

/// The Poseidon hash of an RSA key, as the circuit takes it: the modulus
/// (2048 bits) reversed into little-endian, 24 bytes (three 64-bit limbs)
/// per scalar, then its byte length.
fn jwk_hash(jwk: &RsaJwk) -> Result<Fr, Error> {
    if jwk.n.len() != RSA_MODULUS_BYTES {
        return Err(Error::InvalidKey);
    }
    let mut le = jwk.n.clone();
    le.reverse();
    let mut v: Vec<Fr> = le.chunks(24).map(fr_from_le_bytes_mod).collect();
    v.push(Fr::from_u64(RSA_MODULUS_BYTES as u64));
    poseidon(&v)
}

/// A scalar's 32 little-endian bytes.
fn fr_to_le(f: &Fr) -> [u8; 32] {
    f.to_bytes_le()
}

// --- keys ---

/// A keyless public key: the issuer (`iss`) and the 32-byte identity
/// commitment.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct KeylessPublicKey {
    /// The issuer.
    pub iss_val: String,
    /// The identity commitment.
    pub idc: Vec<u8>,
}

impl KeylessPublicKey {
    /// A key.
    pub fn new(iss_val: &str, idc: Vec<u8>) -> Self {
        KeylessPublicKey {
            iss_val: iss_val.into(),
            idc,
        }
    }

    /// The key of an account from its preimage: the identity commitment
    /// is `poseidon(pepper, H(aud), H(uid_val), H(uid_key))` (aptos-core's
    /// `IdCommitment::new_from_preimage`), written little-endian. Fails
    /// with [`Error::TooLarge`] for a field longer than the circuit takes.
    pub fn from_preimage(
        iss: &str,
        pepper: &[u8; 31],
        aud: &str,
        uid_key: &str,
        uid_val: &str,
    ) -> Result<Self, Error> {
        let idc = poseidon(&[
            fr_from_le_bytes_mod(pepper),
            hash_string(aud, MAX_AUD_VAL_BYTES)?,
            hash_string(uid_val, MAX_UID_VAL_BYTES)?,
            hash_string(uid_key, MAX_UID_KEY_BYTES)?,
        ])?;
        Ok(Self::new(iss, fr_to_le(&idc).to_vec()))
    }

    /// The account address of the key (a `SingleKey` account).
    pub fn address(&self) -> super::AccountAddress {
        AnyPublicKey::Keyless(self.to_bcs()).single_key_address()
    }
}

impl Bcs for KeylessPublicKey {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put_str(&self.iss_val);
        e.put_bytes(&self.idc);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(KeylessPublicKey {
            iss_val: r.str()?.into(),
            idc: r.bytes()?.to_vec(),
        })
    }
}

/// A federated keyless public key: the address holding the provider's
/// keys, and the keyless key.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct FederatedKeylessPublicKey {
    /// The account whose `0x1::jwks::FederatedJWKs` hold the keys.
    pub jwk_addr: super::AccountAddress,
    /// The keyless key.
    pub pk: KeylessPublicKey,
}

impl Bcs for FederatedKeylessPublicKey {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put(&self.jwk_addr.0);
        self.pk.encode(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(FederatedKeylessPublicKey {
            jwk_addr: super::AccountAddress(r.fixed()?),
            pk: KeylessPublicKey::decode(r)?,
        })
    }
}

/// An ephemeral public key.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum EphemeralPublicKey {
    /// An ed25519 key (variant 0).
    Ed25519([u8; 32]),
    /// An uncompressed secp256r1 key (variant 1), for passkeys.
    Secp256r1Ecdsa([u8; 65]),
}

impl Bcs for EphemeralPublicKey {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            EphemeralPublicKey::Ed25519(k) => {
                e.put_variant(0);
                e.put_bytes(k);
            }
            EphemeralPublicKey::Secp256r1Ecdsa(k) => {
                e.put_variant(1);
                e.put_bytes(k);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let sized = |b: &[u8]| -> Result<Vec<u8>, Error> { Ok(b.to_vec()) };
        Ok(match r.variant()? {
            0 => EphemeralPublicKey::Ed25519(
                sized(r.bytes()?)?
                    .try_into()
                    .map_err(|_| Error::InvalidLength)?,
            ),
            1 => EphemeralPublicKey::Secp256r1Ecdsa(
                sized(r.bytes()?)?
                    .try_into()
                    .map_err(|_| Error::InvalidLength)?,
            ),
            _ => return Err(Error::UnsupportedKeyType),
        })
    }
}

/// An ephemeral signature.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum EphemeralSignature {
    /// An ed25519 signature (variant 0).
    Ed25519([u8; 64]),
    /// A WebAuthn assertion (variant 1).
    WebAuthn(WebAuthnSignature),
}

impl EphemeralSignature {
    /// Verifies the signature of a signing message under `key`.
    fn verify(&self, key: &EphemeralPublicKey, message: &[u8]) -> Result<(), Error> {
        match (key, self) {
            (EphemeralPublicKey::Ed25519(pk), EphemeralSignature::Ed25519(sig)) => {
                if ed25519::verify(pk, message, sig) {
                    Ok(())
                } else {
                    Err(Error::InvalidSignature)
                }
            }
            (EphemeralPublicKey::Secp256r1Ecdsa(pk), EphemeralSignature::WebAuthn(w)) => {
                w.verify(pk, message)
            }
            _ => Err(Error::InvalidSignature),
        }
    }
}

impl Bcs for EphemeralSignature {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            EphemeralSignature::Ed25519(s) => {
                e.put_variant(0);
                e.put_bytes(s);
            }
            EphemeralSignature::WebAuthn(w) => {
                e.put_variant(1);
                w.encode(e);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => EphemeralSignature::Ed25519(
                r.bytes()?.try_into().map_err(|_| Error::InvalidLength)?,
            ),
            1 => EphemeralSignature::WebAuthn(WebAuthnSignature::decode(r)?),
            _ => return Err(Error::UnsupportedKeyType),
        })
    }
}

// --- signatures ---

/// A Groth16 proof, its points in arkworks' compressed form.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Groth16Proof {
    /// `a`, in G1.
    pub a: [u8; 32],
    /// `b`, in G2.
    pub b: [u8; 64],
    /// `c`, in G1.
    pub c: [u8; 32],
}

impl Groth16Proof {
    /// A proof.
    pub fn new(a: [u8; 32], b: [u8; 64], c: [u8; 32]) -> Self {
        Groth16Proof { a, b, c }
    }

    fn points(&self) -> Result<Proof, Error> {
        Ok(Proof {
            a: groth16::g1_from_arkworks(&self.a)?,
            b: groth16::g2_from_arkworks(&self.b)?,
            c: groth16::g1_from_arkworks(&self.c)?,
        })
    }
}

impl Bcs for Groth16Proof {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put(&self.a);
        e.put(&self.b);
        e.put(&self.c);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Groth16Proof {
            a: r.fixed()?,
            b: r.fixed()?,
            c: r.fixed()?,
        })
    }
}

/// A zero-knowledge certificate: a Groth16 proof (the `ZKP::Groth16`
/// variant, the only one), the ephemeral key's lifespan, the optional
/// revealed extra field and override `aud`, and the training-wheels
/// signature.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct ZeroKnowledgeSig {
    /// The proof.
    pub proof: Groth16Proof,
    /// The most seconds the ephemeral key may outlive the JWT's `iat`.
    pub exp_horizon_secs: u64,
    /// A revealed JWT field, `"name":"value",`.
    pub extra_field: Option<String>,
    /// The `aud` the identity commitment was made with, for recovery.
    pub override_aud_val: Option<String>,
    /// The training-wheels key's signature of the proof and input.
    pub training_wheels_signature: Option<EphemeralSignature>,
}

/// A zkless certificate: the JWT, and the preimage of the identity
/// commitment and nonce.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct OpenIdSig {
    /// The JWT's RS256 signature.
    pub jwt_sig: Vec<u8>,
    /// The JWT payload, as JSON.
    pub jwt_payload_json: String,
    /// The user-id claim's name (`sub` or `email`).
    pub uid_key: String,
    /// The blinder of the nonce (31 bytes).
    pub epk_blinder: Vec<u8>,
    /// The pepper.
    pub pepper: [u8; 31],
    /// The `aud` the identity commitment was made with, if the JWT's is an
    /// override.
    pub idc_aud_val: Option<String>,
}

/// The certificate of a keyless signature.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum EphemeralCertificate {
    /// A zero-knowledge proof (variant 0).
    ZeroKnowledgeSig(ZeroKnowledgeSig),
    /// The JWT itself (variant 1).
    OpenIdSig(OpenIdSig),
}

/// A keyless signature: the certificate, the JWT header, the ephemeral
/// key's expiry, the ephemeral key and its signature.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct KeylessSignature {
    /// The certificate.
    pub cert: EphemeralCertificate,
    /// The JWT header, as JSON.
    pub jwt_header_json: String,
    /// When the ephemeral key expires (UNIX seconds).
    pub exp_date_secs: u64,
    /// The ephemeral key.
    pub ephemeral_pubkey: EphemeralPublicKey,
    /// The ephemeral key's signature of the transaction and proof.
    pub ephemeral_signature: EphemeralSignature,
}

fn str_option(r: &mut Reader<'_>) -> Result<Option<String>, Error> {
    r.option(|r| Ok(r.str()?.into()))
}

fn put_str_option<E: Encoder + ?Sized>(e: &mut E, s: &Option<String>) {
    match s {
        Some(s) => {
            e.put_u8(1);
            e.put_str(s);
        }
        None => e.put_u8(0),
    }
}

impl Bcs for KeylessSignature {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match &self.cert {
            EphemeralCertificate::ZeroKnowledgeSig(z) => {
                e.put_variant(0);
                e.put_variant(0); // ZKP::Groth16
                z.proof.encode(e);
                e.put_u64(z.exp_horizon_secs);
                put_str_option(e, &z.extra_field);
                put_str_option(e, &z.override_aud_val);
                z.training_wheels_signature.encode(e);
            }
            EphemeralCertificate::OpenIdSig(o) => {
                e.put_variant(1);
                e.put_bytes(&o.jwt_sig);
                e.put_str(&o.jwt_payload_json);
                e.put_str(&o.uid_key);
                e.put_bytes(&o.epk_blinder);
                e.put(&o.pepper);
                put_str_option(e, &o.idc_aud_val);
            }
        }
        e.put_str(&self.jwt_header_json);
        e.put_u64(self.exp_date_secs);
        self.ephemeral_pubkey.encode(e);
        self.ephemeral_signature.encode(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let cert = match r.variant()? {
            0 => {
                if r.variant()? != 0 {
                    return Err(Error::UnsupportedField);
                }
                EphemeralCertificate::ZeroKnowledgeSig(ZeroKnowledgeSig {
                    proof: Groth16Proof::decode(r)?,
                    exp_horizon_secs: r.u64()?,
                    extra_field: str_option(r)?,
                    override_aud_val: str_option(r)?,
                    training_wheels_signature: Option::decode(r)?,
                })
            }
            1 => EphemeralCertificate::OpenIdSig(OpenIdSig {
                jwt_sig: r.bytes()?.to_vec(),
                jwt_payload_json: r.str()?.into(),
                uid_key: r.str()?.into(),
                epk_blinder: r.bytes()?.to_vec(),
                pepper: r.fixed()?,
                idc_aud_val: str_option(r)?,
            }),
            _ => return Err(Error::UnsupportedField),
        };
        Ok(KeylessSignature {
            cert,
            jwt_header_json: r.str()?.into(),
            exp_date_secs: r.u64()?,
            ephemeral_pubkey: EphemeralPublicKey::decode(r)?,
            ephemeral_signature: EphemeralSignature::decode(r)?,
        })
    }
}

// --- chain state ---

/// The chain's keyless configuration (`0x1::keyless_account::
/// Configuration`), in its on-chain field order.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Configuration {
    /// The `aud` values recovery may override with.
    pub override_aud_vals: Vec<String>,
    /// The most keyless signatures in a transaction.
    pub max_signatures_per_txn: u16,
    /// The longest ephemeral key lifespan, in seconds.
    pub max_exp_horizon_secs: u64,
    /// The training-wheels ed25519 key, if proofs must be co-signed.
    pub training_wheels_pubkey: Option<Vec<u8>>,
    /// The most ephemeral key bytes committed to.
    pub max_commited_epk_bytes: u16,
    /// The most issuer bytes.
    pub max_iss_val_bytes: u16,
    /// The most extra-field bytes.
    pub max_extra_field_bytes: u16,
    /// The most base64 JWT header bytes.
    pub max_jwt_header_b64_bytes: u32,
}

impl Configuration {
    /// aptos-core's `Configuration::new_for_devnet` (no training wheels,
    /// the circuit's limits, `test.recovery.aud` allowed as an override).
    pub fn new_for_devnet() -> Self {
        Configuration {
            override_aud_vals: vec!["test.recovery.aud".into()],
            max_signatures_per_txn: 3,
            max_exp_horizon_secs: 10_000_000,
            training_wheels_pubkey: None,
            max_commited_epk_bytes: 3 * BYTES_PER_SCALAR as u16,
            max_iss_val_bytes: 120,
            max_extra_field_bytes: 350,
            max_jwt_header_b64_bytes: 300,
        }
    }

    /// The mainnet configuration, as `0x1::keyless_account::Configuration`
    /// held it on 2026-12-13: no override `aud`, the circuit's limits and
    /// the training-wheels key [`MAINNET_TRAINING_WHEELS_PUBKEY`]. The chain
    /// may change it by governance.
    pub fn mainnet() -> Self {
        Configuration {
            override_aud_vals: Vec::new(),
            max_signatures_per_txn: 3,
            max_exp_horizon_secs: 10_000_000,
            training_wheels_pubkey: Some(MAINNET_TRAINING_WHEELS_PUBKEY.to_vec()),
            max_commited_epk_bytes: 3 * BYTES_PER_SCALAR as u16,
            max_iss_val_bytes: 120,
            max_extra_field_bytes: 350,
            max_jwt_header_b64_bytes: 300,
        }
    }
}

impl Bcs for Configuration {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.override_aud_vals.encode(e);
        e.put_u16(self.max_signatures_per_txn);
        e.put_u64(self.max_exp_horizon_secs);
        match &self.training_wheels_pubkey {
            Some(k) => {
                e.put_u8(1);
                e.put_bytes(k);
            }
            None => e.put_u8(0),
        }
        e.put_u16(self.max_commited_epk_bytes);
        e.put_u16(self.max_iss_val_bytes);
        e.put_u16(self.max_extra_field_bytes);
        e.put_u32(self.max_jwt_header_b64_bytes);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Configuration {
            override_aud_vals: Vec::decode(r)?,
            max_signatures_per_txn: r.u16()?,
            max_exp_horizon_secs: r.u64()?,
            training_wheels_pubkey: r.option(|r| Ok(r.bytes()?.to_vec()))?,
            max_commited_epk_bytes: r.u16()?,
            max_iss_val_bytes: r.u16()?,
            max_extra_field_bytes: r.u16()?,
            max_jwt_header_b64_bytes: r.u32()?,
        })
    }
}

/// A Groth16 verifying key in its on-chain form
/// (`0x1::keyless_account::Groth16VerificationKey`): each point in
/// arkworks' compressed form.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Groth16VerificationKey {
    /// `alpha`, in G1 (32 bytes).
    pub alpha_g1: Vec<u8>,
    /// `beta`, in G2 (64 bytes).
    pub beta_g2: Vec<u8>,
    /// `gamma`, in G2.
    pub gamma_g2: Vec<u8>,
    /// `delta`, in G2.
    pub delta_g2: Vec<u8>,
    /// The two input commitments, in G1.
    pub gamma_abc_g1: Vec<Vec<u8>>,
}

fn hexv(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(core::str::from_utf8(c).expect("ascii"), 16).expect("hex"))
        .collect()
}

impl Groth16VerificationKey {
    /// A key from its points.
    pub fn new(
        alpha_g1: Vec<u8>,
        beta_g2: Vec<u8>,
        gamma_g2: Vec<u8>,
        delta_g2: Vec<u8>,
        gamma_abc_g1: Vec<Vec<u8>>,
    ) -> Self {
        Groth16VerificationKey {
            alpha_g1,
            beta_g2,
            gamma_g2,
            delta_g2,
            gamma_abc_g1,
        }
    }

    /// The development key of aptos-core's tests and devnet
    /// (`types/src/keyless/circuit_constants.rs` `prepared_vk_for_testing`,
    /// aptos-labs/devnet-groth16-keys at
    /// `02e5675f46ce97f8b61a4638e7a0aaeaa4351f76`), compressed.
    pub fn devnet() -> Self {
        Self::new(
            hexv("e2f26dbea299f5223b646cb1fb33eadb059d9407559d7441dfd902e3a79a4d2d"),
            hexv(
                "abb73dc17fbc13021e2471e0c08bd67d8401f52b73d6d07483794cad4778180e0c06f33bbc4c79a9cadef253a68084d382f17788f885c9afd176f7cb2f036789",
            ),
            hexv(
                "edf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e19",
            ),
            hexv(
                "6176de7d77e614e09ef5e8e19cbf785ffed405d6531cee13cd71a46e2b4ef30deb18f6976c172bdcd7ea8ab2b509991bb5ce34f9fbb42486b78aac62a894a480",
            ),
            vec![
                hexv("7e92d0c6818f2e51248cd1e8e82eb14521d990b0bb155ab0e3cf99b888bc5387"),
                hexv("be1ad9f5fec081770956f846e1d0ea97219a3f6499acc33e1a67aef6d6e16898"),
            ],
        )
    }

    /// The key of the January 2025 trusted setup
    /// (aptos-labs/aptos-keyless-trusted-setup-contributions-jan-2025 at
    /// `76667da2cd03bef89e1eb8d23f416132a2fef37e`, `verification_key.json`),
    /// compressed: the one aptos-core's pepper service documents as the
    /// on-chain key (`keyless/pepper/service/src/external_resources/
    /// groth16_vk.rs`), under which the mainnet keyless transactions of
    /// this crate's tests verify.
    pub fn mainnet() -> Self {
        Self::new(
            hexv("e2f26dbea299f5223b646cb1fb33eadb059d9407559d7441dfd902e3a79a4d2d"),
            hexv(
                "abb73dc17fbc13021e2471e0c08bd67d8401f52b73d6d07483794cad4778180e0c06f33bbc4c79a9cadef253a68084d382f17788f885c9afd176f7cb2f036789",
            ),
            hexv(
                "edf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e19",
            ),
            hexv(
                "b106619932d0ef372c46909a2492e246d5de739aa140e27f2c71c0470662f125219049cfe15e4d140d7e4bb911284aad1cad19880efb86f2d9dd4b1bb344ef8f",
            ),
            vec![
                hexv("6123b6fea40de2a7e3595f9c35210da8a45a7e8c2f7da9eb4548e9210cfea81a"),
                hexv("32a9b8347c512483812ee922dc75952842f8f3083edb6fe8d5c3c07e1340b683"),
            ],
        )
    }

    fn prepared(&self) -> Result<VerifyingKey, Error> {
        let g1 = |b: &[u8]| -> Result<_, Error> {
            groth16::g1_from_arkworks(b.try_into().map_err(|_| Error::InvalidLength)?)
        };
        let g2 = |b: &[u8]| -> Result<_, Error> {
            groth16::g2_from_arkworks(b.try_into().map_err(|_| Error::InvalidLength)?)
        };
        let [ic0, ic1] = &self.gamma_abc_g1[..] else {
            return Err(Error::InvalidLength);
        };
        Ok(VerifyingKey {
            alpha: g1(&self.alpha_g1)?,
            beta: g2(&self.beta_g2)?,
            gamma: g2(&self.gamma_g2)?,
            delta: g2(&self.delta_g2)?,
            ic: [g1(ic0)?, g1(ic1)?],
        })
    }
}

impl Bcs for Groth16VerificationKey {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put_bytes(&self.alpha_g1);
        e.put_bytes(&self.beta_g2);
        e.put_bytes(&self.gamma_g2);
        e.put_bytes(&self.delta_g2);
        e.put_len(self.gamma_abc_g1.len());
        for p in &self.gamma_abc_g1 {
            e.put_bytes(p);
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Groth16VerificationKey {
            alpha_g1: r.bytes()?.to_vec(),
            beta_g2: r.bytes()?.to_vec(),
            gamma_g2: r.bytes()?.to_vec(),
            delta_g2: r.bytes()?.to_vec(),
            gamma_abc_g1: r.vec(|r| Ok(r.bytes()?.to_vec()))?,
        })
    }
}

/// The chain state keyless signatures are verified against: the providers'
/// keys (the `0x1::jwks::PatchedJWKs`, and a federated key's
/// `FederatedJWKs`), the verifying key, the configuration and the current
/// time (the block timestamp, in microseconds).
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct KeylessVerifier<'a> {
    /// The providers' keys.
    pub jwks: &'a [RsaJwk],
    /// The Groth16 verifying key.
    pub vk: &'a Groth16VerificationKey,
    /// The configuration.
    pub config: &'a Configuration,
    /// The current time, in microseconds since the UNIX epoch.
    pub now_micros: u64,
}

impl<'a> KeylessVerifier<'a> {
    /// A verifier.
    pub fn new(
        jwks: &'a [RsaJwk],
        vk: &'a Groth16VerificationKey,
        config: &'a Configuration,
        now_micros: u64,
    ) -> Self {
        KeylessVerifier {
            jwks,
            vk,
            config,
            now_micros,
        }
    }
}

// --- verification ---

/// The public input of a zero-knowledge keyless signature (aptos-core's
/// `get_public_inputs_hash`), 32 bytes little-endian: the Poseidon hash of
/// the packed ephemeral key, the identity commitment, the expiry and
/// horizon, `H(iss)`, the extra field flag and hash, `H(header_b64 ||
/// ".")`, the RSA key's hash and the override `aud` hash and flag. Fails
/// with [`Error::UnsupportedField`] for an OpenID certificate,
/// [`Error::TooLarge`] for a field longer than `config` allows and
/// [`Error::InvalidKey`] for an RSA key of another size than 2048 bits.
pub fn public_inputs_hash(
    sig: &KeylessSignature,
    pk: &KeylessPublicKey,
    jwk: &RsaJwk,
    config: &Configuration,
) -> Result<[u8; 32], Error> {
    Ok(fr_to_le(&inputs_hash(sig, pk, jwk, config)?))
}

fn inputs_hash(
    sig: &KeylessSignature,
    pk: &KeylessPublicKey,
    jwk: &RsaJwk,
    config: &Configuration,
) -> Result<Fr, Error> {
    let EphemeralCertificate::ZeroKnowledgeSig(z) = &sig.cert else {
        return Err(Error::UnsupportedField);
    };
    let (has_extra, extra_hash) = match &z.extra_field {
        None => (
            Fr::ZERO,
            hash_string(" ", usize::from(config.max_extra_field_bytes))?,
        ),
        Some(f) => (
            Fr::ONE,
            hash_string(f, usize::from(config.max_extra_field_bytes))?,
        ),
    };
    let (aud_hash, use_aud) = match &z.override_aud_val {
        Some(a) => (hash_string(a, MAX_AUD_VAL_BYTES)?, Fr::ONE),
        None => (hash_string("", MAX_AUD_VAL_BYTES)?, Fr::ZERO),
    };
    let mut header = b64url_encode(sig.jwt_header_json.as_bytes());
    header.push('.');
    let header_hash = hash_string(&header, config.max_jwt_header_b64_bytes as usize)?;
    let mut frs = Vec::with_capacity(16);
    pack_with_len(
        &sig.ephemeral_pubkey.to_bcs(),
        usize::from(config.max_commited_epk_bytes),
        &mut frs,
    )?;
    frs.extend_from_slice(&[
        fr_from_le_bytes_mod(&pk.idc),
        Fr::from_u64(sig.exp_date_secs),
        Fr::from_u64(z.exp_horizon_secs),
        hash_string(&pk.iss_val, usize::from(config.max_iss_val_bytes))?,
        has_extra,
        extra_hash,
        header_hash,
        jwk_hash(jwk)?,
        aud_hash,
        use_aud,
    ]);
    poseidon(&frs)
}

/// The OAuth nonce an ephemeral key commits to (aptos-core's
/// `OpenIdSig::reconstruct_oauth_nonce`), as a decimal number.
pub fn oauth_nonce(
    epk_blinder: &[u8],
    exp_date_secs: u64,
    ephemeral_pubkey: &EphemeralPublicKey,
    config: &Configuration,
) -> Result<String, Error> {
    if epk_blinder.len() > BYTES_PER_SCALAR {
        return Err(Error::InvalidLength);
    }
    let mut frs = Vec::with_capacity(6);
    pack_with_len(
        &ephemeral_pubkey.to_bcs(),
        usize::from(config.max_commited_epk_bytes),
        &mut frs,
    )?;
    frs.push(Fr::from_u64(exp_date_secs));
    frs.push(fr_from_le_bytes_mod(epk_blinder));
    Ok(crate::zkp::fr_to_decimal(&poseidon(&frs)?))
}

/// The `kid` and `alg` of a JWT header.
fn header_kid_alg(header_json: &str) -> Result<(String, String), Error> {
    let obj = json::parse_object(header_json)?;
    let get = |k: &str| match json::get(&obj, k) {
        Some(json::Value::Str(s)) => Ok(s.clone()),
        _ => Err(Error::InvalidData),
    };
    Ok((get("kid")?, get("alg")?))
}

/// The signing message of `TransactionAndProof`: the salt
/// `APTOS::TransactionAndProof`, the BCS of the signed data (a signing
/// message without its 32-byte salt) and the optional proof.
fn transaction_and_proof_message(
    message: &[u8],
    proof: Option<&Groth16Proof>,
) -> Result<Vec<u8>, Error> {
    let body = message.get(32..).ok_or(Error::InvalidLength)?;
    let mut m = salt_hash(b"APTOS::TransactionAndProof").to_vec();
    m.extend_from_slice(body);
    match proof {
        Some(p) => {
            m.extend_from_slice(&[1, 0]);
            p.encode(&mut m);
        }
        None => m.push(0),
    }
    Ok(m)
}

impl KeylessSignature {
    /// Verifies the signature of a signing message (`SHA3-256(salt) ||
    /// bcs`, as [`AnyPublicKey::verify`] takes it) under a keyless key, as
    /// the chain does: the expiry, the provider key named by the header's
    /// `kid` for the key's issuer (and its `alg`), the certificate (the
    /// Groth16 proof and training-wheels signature, or the JWT and its
    /// claims) and the ephemeral signature of the transaction and proof.
    ///
    /// Fails with [`Error::MissingKey`] if `verifier` has no such provider
    /// key and [`Error::InvalidSignature`] for anything that does not
    /// check out (an expired key included).
    pub fn verify(
        &self,
        pk: &KeylessPublicKey,
        message: &[u8],
        verifier: &KeylessVerifier<'_>,
    ) -> Result<(), Error> {
        let config = verifier.config;
        if u128::from(verifier.now_micros) > u128::from(self.exp_date_secs) * 1_000_000 {
            return Err(Error::InvalidSignature);
        }
        let (kid, alg) = header_kid_alg(&self.jwt_header_json)?;
        let jwk = RsaJwk::find(verifier.jwks, &pk.iss_val, &kid).ok_or(Error::MissingKey)?;
        if jwk.alg != alg {
            return Err(Error::InvalidSignature);
        }
        let proof = match &self.cert {
            EphemeralCertificate::ZeroKnowledgeSig(z) => {
                if z.exp_horizon_secs > config.max_exp_horizon_secs {
                    return Err(Error::InvalidSignature);
                }
                if let Some(aud) = &z.override_aud_val
                    && !config.override_aud_vals.contains(aud)
                {
                    return Err(Error::InvalidSignature);
                }
                let input = inputs_hash(self, pk, jwk, config)?;
                if let Some(tw) = &config.training_wheels_pubkey {
                    let tw: [u8; 32] = tw.as_slice().try_into().map_err(|_| Error::InvalidKey)?;
                    let sig = z
                        .training_wheels_signature
                        .as_ref()
                        .ok_or(Error::InvalidSignature)?;
                    let mut m = salt_hash(b"APTOS::Groth16ProofAndStatement").to_vec();
                    z.proof.encode(&mut m);
                    m.extend_from_slice(&fr_to_le(&input));
                    sig.verify(&EphemeralPublicKey::Ed25519(tw), &m)?;
                }
                let vk = verifier.vk.prepared()?;
                if !groth16::verify(&vk, &z.proof.points()?, &input) {
                    return Err(Error::InvalidSignature);
                }
                Some(&z.proof)
            }
            EphemeralCertificate::OpenIdSig(o) => {
                o.verify_claims(self, pk, config)?;
                let jwt = [
                    b64url_encode(self.jwt_header_json.as_bytes()),
                    b64url_encode(o.jwt_payload_json.as_bytes()),
                ]
                .join(".");
                jwk.verify_rs256(jwt.as_bytes(), &o.jwt_sig)?;
                None
            }
        };
        let m = transaction_and_proof_message(message, proof)?;
        self.ephemeral_signature.verify(&self.ephemeral_pubkey, &m)
    }
}

impl OpenIdSig {
    /// aptos-core's `verify_jwt_claims`: the ephemeral key's expiry within
    /// the horizon of the JWT's `iat`, the issuer, the identity commitment
    /// and the nonce.
    fn verify_claims(
        &self,
        sig: &KeylessSignature,
        pk: &KeylessPublicKey,
        config: &Configuration,
    ) -> Result<(), Error> {
        let bad = || Error::InvalidSignature;
        let claims = json::parse_object(&self.jwt_payload_json)?;
        let s = |k: &str| match json::get(&claims, k) {
            Some(json::Value::Str(v)) => Ok(v.as_str()),
            _ => Err(Error::InvalidData),
        };
        let iat = match json::get(&claims, "iat") {
            Some(json::Value::Num(n)) => *n,
            _ => return Err(Error::InvalidData),
        };
        // `exp` must be a number too, and `sub` and `nonce` strings
        if !matches!(json::get(&claims, "exp"), Some(json::Value::Num(_))) {
            return Err(Error::InvalidData);
        }
        let (iss, aud, nonce) = (s("iss")?, s("aud")?, s("nonce")?);
        s("sub")?;
        let max = iat
            .checked_add(config.max_exp_horizon_secs)
            .ok_or_else(bad)?;
        if sig.exp_date_secs >= max || iss != pk.iss_val {
            return Err(bad());
        }
        let idc_aud = match &self.idc_aud_val {
            None => aud,
            Some(a) => {
                if !config.override_aud_vals.iter().any(|v| v == aud) {
                    return Err(bad());
                }
                a.as_str()
            }
        };
        let uid_val = match self.uid_key.as_str() {
            "email" => {
                let verified = match json::get(&claims, "email_verified") {
                    Some(json::Value::Bool(b)) => *b,
                    Some(json::Value::Str(v)) => v == "true",
                    _ => false,
                };
                if !verified {
                    return Err(bad());
                }
                s("email")?
            }
            k => s(k)?,
        };
        let pepper: [u8; 31] = self.pepper;
        let idc =
            KeylessPublicKey::from_preimage(&pk.iss_val, &pepper, idc_aud, &self.uid_key, uid_val)?;
        if idc.idc != pk.idc {
            return Err(bad());
        }
        let expected = oauth_nonce(
            &self.epk_blinder,
            sig.exp_date_secs,
            &sig.ephemeral_pubkey,
            config,
        )?;
        if expected != nonce {
            return Err(bad());
        }
        Ok(())
    }
}

// --- the JSON the claims need ---

mod json {
    //! A strict reader of one JSON object's top-level members: strings
    //! (with their escapes), unsigned integers, booleans and null; nested
    //! objects, arrays and other numbers are skipped as opaque values.

    use crate::Error;
    use crate::prelude::*;

    #[derive(Clone, PartialEq, Debug)]
    pub(super) enum Value {
        Str(String),
        Num(u64),
        Bool(bool),
        Other,
    }

    pub(super) fn get<'a>(members: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
        members.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    struct P<'a> {
        b: &'a [u8],
        i: usize,
    }

    impl P<'_> {
        fn ws(&mut self) {
            while self
                .b
                .get(self.i)
                .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
            {
                self.i += 1;
            }
        }

        fn peek(&mut self) -> Option<u8> {
            self.ws();
            self.b.get(self.i).copied()
        }

        fn eat(&mut self, c: u8) -> Result<(), Error> {
            if self.peek() == Some(c) {
                self.i += 1;
                Ok(())
            } else {
                Err(Error::InvalidData)
            }
        }

        fn hex4(&mut self) -> Result<u32, Error> {
            let h = self.b.get(self.i..self.i + 4).ok_or(Error::InvalidData)?;
            self.i += 4;
            let s = core::str::from_utf8(h).map_err(|_| Error::InvalidData)?;
            u32::from_str_radix(s, 16).map_err(|_| Error::InvalidData)
        }

        fn string(&mut self) -> Result<String, Error> {
            self.eat(b'"')?;
            let mut out = Vec::new();
            loop {
                let c = *self.b.get(self.i).ok_or(Error::InvalidData)?;
                self.i += 1;
                match c {
                    b'"' => break,
                    b'\\' => {
                        let e = *self.b.get(self.i).ok_or(Error::InvalidData)?;
                        self.i += 1;
                        let ch = match e {
                            b'"' => '"',
                            b'\\' => '\\',
                            b'/' => '/',
                            b'b' => '\u{8}',
                            b'f' => '\u{c}',
                            b'n' => '\n',
                            b'r' => '\r',
                            b't' => '\t',
                            b'u' => {
                                let mut u = self.hex4()?;
                                if (0xd800..0xdc00).contains(&u) {
                                    if self.b.get(self.i..self.i + 2) != Some(b"\\u") {
                                        return Err(Error::InvalidData);
                                    }
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xdc00..0xe000).contains(&lo) {
                                        return Err(Error::InvalidData);
                                    }
                                    u = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
                                }
                                char::from_u32(u).ok_or(Error::InvalidData)?
                            }
                            _ => return Err(Error::InvalidData),
                        };
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    0..0x20 => return Err(Error::InvalidData),
                    _ => out.push(c),
                }
            }
            String::from_utf8(out).map_err(|_| Error::InvalidData)
        }

        fn number(&mut self) -> Result<Value, Error> {
            let start = self.i;
            while self
                .b
                .get(self.i)
                .is_some_and(|c| matches!(c, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
            {
                self.i += 1;
            }
            let s = core::str::from_utf8(&self.b[start..self.i]).map_err(|_| Error::InvalidData)?;
            if s.is_empty() {
                return Err(Error::InvalidData);
            }
            match s.parse::<u64>() {
                Ok(n) if !(s.len() > 1 && s.starts_with('0')) => Ok(Value::Num(n)),
                _ => Ok(Value::Other),
            }
        }

        fn literal(&mut self, word: &[u8], v: Value) -> Result<Value, Error> {
            if self.b.get(self.i..self.i + word.len()) == Some(word) {
                self.i += word.len();
                Ok(v)
            } else {
                Err(Error::InvalidData)
            }
        }

        fn value(&mut self, depth: usize) -> Result<Value, Error> {
            if depth > 32 {
                return Err(Error::TooLarge);
            }
            match self.peek().ok_or(Error::InvalidData)? {
                b'"' => Ok(Value::Str(self.string()?)),
                b't' => self.literal(b"true", Value::Bool(true)),
                b'f' => self.literal(b"false", Value::Bool(false)),
                b'n' => self.literal(b"null", Value::Other),
                b'{' => {
                    self.members(depth + 1)?;
                    Ok(Value::Other)
                }
                b'[' => {
                    self.i += 1;
                    if self.peek() == Some(b']') {
                        self.i += 1;
                        return Ok(Value::Other);
                    }
                    loop {
                        self.value(depth + 1)?;
                        if self.peek() == Some(b',') {
                            self.i += 1;
                        } else {
                            self.eat(b']')?;
                            return Ok(Value::Other);
                        }
                    }
                }
                _ => self.number(),
            }
        }

        fn members(&mut self, depth: usize) -> Result<Vec<(String, Value)>, Error> {
            self.eat(b'{')?;
            let mut out: Vec<(String, Value)> = Vec::new();
            if self.peek() == Some(b'}') {
                self.i += 1;
                return Ok(out);
            }
            loop {
                let k = self.string()?;
                self.eat(b':')?;
                let v = self.value(depth)?;
                if out.iter().any(|(x, _)| *x == k) {
                    return Err(Error::InvalidData);
                }
                out.push((k, v));
                if self.peek() == Some(b',') {
                    self.i += 1;
                } else {
                    self.eat(b'}')?;
                    return Ok(out);
                }
            }
        }
    }

    /// The members of a JSON object; fails with [`Error::InvalidData`]
    /// for anything else, malformed JSON or a repeated key.
    pub(super) fn parse_object(s: &str) -> Result<Vec<(String, Value)>, Error> {
        let mut p = P {
            b: s.as_bytes(),
            i: 0,
        };
        let m = p.members(0)?;
        if p.peek().is_some() {
            return Err(Error::InvalidData);
        }
        Ok(m)
    }
}

/// Verifies a keyless signature (the BCS of `AnySignature::Keyless`'s
/// payload) under a keyless or federated keyless key (the BCS of their
/// payloads).
pub(crate) fn verify_any(
    key: &AnyPublicKey,
    sig: &[u8],
    message: &[u8],
    verifier: &KeylessVerifier<'_>,
) -> Result<(), Error> {
    let pk = match key {
        AnyPublicKey::Keyless(raw) => KeylessPublicKey::from_bcs(raw)?,
        AnyPublicKey::FederatedKeyless(raw) => FederatedKeylessPublicKey::from_bcs(raw)?.pk,
        _ => return Err(Error::UnsupportedKeyType),
    };
    KeylessSignature::from_bcs(sig)?.verify(&pk, message, verifier)
}

#[cfg(test)]
mod tests;
