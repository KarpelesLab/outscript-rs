//! sr25519: schnorrkel's Schnorr signatures over ristretto255, with
//! Merlin transcripts, as Substrate uses them for account keys.
//!
//! - [`MiniSecretKey`]: the 32-byte seed (`subkey`'s "secret seed"),
//!   expanded the Ed25519 way (`ExpansionMode::Ed25519`, as Substrate
//!   does) into a [`Sr25519Keypair`].
//! - Signing and verification under a signing context (Substrate signs
//!   under [`SIGNING_CONTEXT`], `b"substrate"`), with the schnorrkel marker
//!   bit in the signature.
//! - Hard and soft derivation (`//hard`, `/soft`), as `sp-core` does it
//!   (see [`DeriveJunction`](super::DeriveJunction)).
//!
//! Signing is deterministic here: schnorrkel mixes 32 random bytes into its
//! nonce, which [`Sr25519Keypair::sign_with_randomness`] takes from the
//! caller and [`Sr25519Keypair::sign`] leaves at zero. The nonce is still
//! bound to the secret nonce seed, the key, the context and the message,
//! so either way the signature is safe and verifies anywhere.

use purecrypto::ec::ristretto255::{CompressedRistretto, RistrettoPoint, Scalar};
use purecrypto::hash::{Digest, Sha512};

use super::merlin::Transcript;
use crate::Error;
use crate::crypto::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The signing context of Substrate's sr25519 signatures.
pub const SIGNING_CONTEXT: &[u8] = b"substrate";

/// A 32-byte sr25519 seed (schnorrkel's `MiniSecretKey`), wiped when
/// dropped.
#[derive(Clone)]
pub struct MiniSecretKey([u8; 32]);

impl Zeroize for MiniSecretKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for MiniSecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MiniSecretKey {}

/// Shows nothing of the key.
impl core::fmt::Debug for MiniSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MiniSecretKey(..)")
    }
}

impl MiniSecretKey {
    /// The seed `bytes`.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        MiniSecretKey(*bytes)
    }

    /// The seed bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The seed of BIP-39 entropy the Substrate way (`substrate-bip39`):
    /// PBKDF2-HMAC-SHA512 of the *entropy* (not of the mnemonic), salted
    /// with `"mnemonic" + password`, over 2048 rounds; the first 32 bytes.
    /// Fails with [`Error::InvalidLength`] unless the entropy is 16 to 32
    /// bytes, a multiple of 4 (12 to 24 words).
    pub fn from_entropy(entropy: &[u8], password: &str) -> Result<Self, Error> {
        if entropy.len() < 16 || entropy.len() > 32 || !entropy.len().is_multiple_of(4) {
            return Err(Error::InvalidLength);
        }
        let seed = super::derive::pbkdf2_sha512_block1(entropy, password.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&seed[..32]);
        Ok(MiniSecretKey(out))
    }

    /// The seed of an English BIP-39 mnemonic the Substrate way: its
    /// entropy through [`from_entropy`](Self::from_entropy). Fails with
    /// [`Error::InvalidData`] if the mnemonic is not valid BIP-39.
    #[cfg(feature = "bip39")]
    pub fn from_phrase(phrase: &str, password: &str) -> Result<Self, Error> {
        let entropy = crate::bip39::mnemonic_to_entropy(crate::bip39::Language::English, phrase)
            .map_err(|_| Error::InvalidData)?;
        Self::from_entropy(entropy.as_bytes(), password)
    }

    /// The keypair of this seed, expanded as Ed25519 expands its seeds
    /// (schnorrkel's `ExpansionMode::Ed25519`, Substrate's choice): SHA-512
    /// of the seed, the clamped first half divided by the cofactor as the
    /// secret scalar, the second half as the nonce seed.
    pub fn expand(&self) -> Sr25519Keypair {
        let mut h = Zeroizing::new(Sha512::digest(&self.0));
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&h[..32]);
        key[0] &= 248;
        key[31] &= 63;
        key[31] |= 64;
        divide_by_cofactor(&mut key);
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&h[32..]);
        h.zeroize();
        Sr25519Keypair::from_parts(scalar_reduce(&key), nonce)
    }
}

/// Shifts a little-endian 256-bit value right by 3 bits.
fn divide_by_cofactor(s: &mut [u8; 32]) {
    let mut low = 0u8;
    for b in s.iter_mut().rev() {
        let r = *b & 0b111;
        *b = (*b >> 3) | low;
        low = r << 5;
    }
}

/// Shifts a little-endian 256-bit value left by 3 bits.
fn multiply_by_cofactor(s: &mut [u8; 32]) {
    let mut high = 0u8;
    for b in s.iter_mut() {
        let r = *b >> 5;
        *b = (*b << 3) | high;
        high = r;
    }
}

/// A 32-byte little-endian integer reduced modulo the group order.
fn scalar_reduce(bytes: &[u8; 32]) -> Scalar {
    let mut wide = Zeroizing::new([0u8; 64]);
    wide[..32].copy_from_slice(bytes);
    Scalar::from_bytes_mod_order(&wide)
}

/// A 64-byte challenge reduced modulo the group order.
fn challenge_scalar(t: &mut Transcript, label: &[u8]) -> Scalar {
    let mut buf = Zeroizing::new([0u8; 64]);
    t.challenge_bytes(label, &mut buf[..]);
    Scalar::from_bytes_mod_order(&buf)
}

/// The transcript of a message under a signing context
/// (`signing_context(ctx).bytes(msg)`).
fn signing_transcript(ctx: &[u8], msg: &[u8]) -> Transcript {
    let mut t = Transcript::new(b"SigningContext");
    t.append_message(b"", ctx);
    t.append_message(b"sign-bytes", msg);
    t
}

/// The HDKD transcript of schnorrkel's `derived_key_simple` with an
/// empty extra input.
fn hdkd_transcript() -> Transcript {
    let mut t = Transcript::new(b"SchnorrRistrettoHDKD");
    t.append_message(b"sign-bytes", b"");
    t
}

/// The scalar and chain code of a soft derivation from `public`.
fn soft_scalar(t: &mut Transcript, public: &[u8; 32], cc: &[u8; 32]) -> (Scalar, [u8; 32]) {
    t.append_message(b"chain-code", cc);
    t.append_message(b"public-key", public);
    let scalar = challenge_scalar(t, b"HDKD-scalar");
    let mut chain = [0u8; 32];
    t.challenge_bytes(b"HDKD-chaincode", &mut chain);
    (scalar, chain)
}

/// An sr25519 public key: a canonical ristretto255 point encoding. Its
/// bytes are the Substrate account id.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Sr25519PublicKey([u8; 32]);

impl Sr25519PublicKey {
    /// The key of a 32-byte encoding; fails with [`Error::InvalidKey`] if
    /// it is not a canonical ristretto255 point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Error> {
        CompressedRistretto::from_slice(bytes)
            .decompress()
            .ok_or(Error::InvalidKey)?;
        Ok(Sr25519PublicKey(*bytes))
    }

    /// The 32-byte encoding.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// The 32-byte encoding.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn point(&self) -> RistrettoPoint {
        CompressedRistretto::from_slice(&self.0)
            .decompress()
            .expect("checked when constructed")
    }

    /// Whether `signature` is this key's signature of `msg` under
    /// Substrate's [`SIGNING_CONTEXT`].
    pub fn verify(&self, msg: &[u8], signature: &[u8; 64]) -> bool {
        self.verify_with_context(SIGNING_CONTEXT, msg, signature)
    }

    /// Whether `signature` is this key's signature of `msg` under the
    /// signing context `ctx`. The signature must carry schnorrkel's marker
    /// bit (the top bit of its last byte) and a canonical scalar; the
    /// pre-audit signatures without the marker are refused, as Substrate
    /// refuses them.
    pub fn verify_with_context(&self, ctx: &[u8], msg: &[u8], signature: &[u8; 64]) -> bool {
        if signature[63] & 0x80 == 0 {
            return false;
        }
        let mut s_bytes = [0u8; 32];
        s_bytes.copy_from_slice(&signature[32..]);
        s_bytes[31] &= 0x7f;
        let Some(s) = Scalar::from_bytes_canonical(&s_bytes) else {
            return false;
        };
        let mut r_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&signature[..32]);
        let mut t = signing_transcript(ctx, msg);
        t.append_message(b"proto-name", b"Schnorr-sig");
        t.append_message(b"sign:pk", &self.0);
        t.append_message(b"sign:R", &r_bytes);
        let k = challenge_scalar(&mut t, b"sign:c");
        // R = s·B − k·A
        let r = RistrettoPoint::mul_base(&s).sub(&self.point().mul(&k));
        r.compress().to_bytes() == r_bytes
    }

    /// Soft derivation of the public key (`/junction`): the public key of
    /// [`Sr25519Keypair::derive_soft`] of the matching keypair.
    pub fn derive_soft(&self, chain_code: &[u8; 32]) -> Self {
        self.derive_soft_with_chain_code(chain_code).0
    }

    /// Soft derivation, with the derived chain code.
    pub fn derive_soft_with_chain_code(&self, chain_code: &[u8; 32]) -> (Self, [u8; 32]) {
        let mut t = hdkd_transcript();
        let (scalar, chain) = soft_scalar(&mut t, &self.0, chain_code);
        let point = self.point().add(&RistrettoPoint::mul_base(&scalar));
        (Sr25519PublicKey(point.compress().to_bytes()), chain)
    }

    /// Derives along a path of junctions; fails with
    /// [`Error::HardenedFromPublic`] at a hard junction.
    pub fn derive<'a, I>(&self, path: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = &'a super::DeriveJunction>,
    {
        let mut key = *self;
        for j in path {
            match j {
                super::DeriveJunction::Soft(cc) => key = key.derive_soft(cc),
                super::DeriveJunction::Hard(_) => return Err(Error::HardenedFromPublic),
            }
        }
        Ok(key)
    }
}

/// An sr25519 keypair: the secret scalar, the nonce seed and the public
/// key. The secret parts are wiped when dropped.
#[derive(Clone)]
pub struct Sr25519Keypair {
    key: Scalar,
    nonce: [u8; 32],
    public: Sr25519PublicKey,
}

impl Zeroize for Sr25519Keypair {
    fn zeroize(&mut self) {
        self.key = Scalar::ZERO;
        self.nonce.zeroize();
    }
}

impl Drop for Sr25519Keypair {
    fn drop(&mut self) {
        self.nonce.zeroize();
    }
}

impl ZeroizeOnDrop for Sr25519Keypair {}

/// Shows the public key only.
impl core::fmt::Debug for Sr25519Keypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sr25519Keypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl Sr25519Keypair {
    fn from_parts(key: Scalar, nonce: [u8; 32]) -> Self {
        let public = Sr25519PublicKey(RistrettoPoint::mul_base(&key).compress().to_bytes());
        Sr25519Keypair { key, nonce, public }
    }

    /// The keypair of a seed: [`MiniSecretKey::expand`].
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        MiniSecretKey::from_bytes(seed).expand()
    }

    /// The keypair of schnorrkel's 64-byte `SecretKey` encoding: the
    /// canonical secret scalar, then the nonce seed. Fails with
    /// [`Error::InvalidKey`] if the scalar is not canonical.
    pub fn from_secret_bytes(bytes: &[u8; 64]) -> Result<Self, Error> {
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&bytes[..32]);
        let key = Scalar::from_bytes_canonical(&k).ok_or(Error::InvalidKey)?;
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&bytes[32..]);
        Ok(Self::from_parts(key, nonce))
    }

    /// The keypair of the 64-byte Ed25519-style encoding of a secret key
    /// (schnorrkel's `SecretKey::from_ed25519_bytes`, the form polkadot-js
    /// keeps): the scalar times the cofactor, then the nonce seed.
    pub fn from_ed25519_bytes(bytes: &[u8; 64]) -> Self {
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&bytes[..32]);
        divide_by_cofactor(&mut k);
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&bytes[32..]);
        Self::from_parts(scalar_reduce(&k), nonce)
    }

    /// schnorrkel's 64-byte `SecretKey` encoding: the secret scalar, then
    /// the nonce seed.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        let mut k = Zeroizing::new(self.key.to_bytes());
        out[..32].copy_from_slice(&k[..]);
        out[32..].copy_from_slice(&self.nonce);
        k.zeroize();
        out
    }

    /// The Ed25519-style 64-byte encoding (see
    /// [`from_ed25519_bytes`](Self::from_ed25519_bytes)).
    pub fn to_ed25519_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = self.secret_bytes();
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&out[..32]);
        multiply_by_cofactor(&mut k);
        out[..32].copy_from_slice(&k[..]);
        out
    }

    /// The public key.
    pub fn public_key(&self) -> Sr25519PublicKey {
        self.public
    }

    /// Signs `msg` under Substrate's [`SIGNING_CONTEXT`].
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.sign_with_randomness(SIGNING_CONTEXT, msg, &[0u8; 32])
    }

    /// Signs `msg` under the signing context `ctx`, with 32 bytes of
    /// randomness mixed into the nonce (schnorrkel's transcript RNG).
    pub fn sign_with_randomness(&self, ctx: &[u8], msg: &[u8], randomness: &[u8; 32]) -> [u8; 64] {
        let mut t = signing_transcript(ctx, msg);
        t.append_message(b"proto-name", b"Schnorr-sig");
        t.append_message(b"sign:pk", &self.public.0);
        let mut wide = Zeroizing::new([0u8; 64]);
        t.witness_bytes(b"signing", &mut wide[..], &[&self.nonce], randomness);
        let r = Scalar::from_bytes_mod_order(&wide);
        let big_r = RistrettoPoint::mul_base(&r).compress().to_bytes();
        t.append_message(b"sign:R", &big_r);
        let k = challenge_scalar(&mut t, b"sign:c");
        let s = k.mul(&self.key).add(&r);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&big_r);
        sig[32..].copy_from_slice(&s.to_bytes());
        sig[63] |= 0x80;
        sig
    }

    /// Hard derivation (`//junction`), as Substrate does it: schnorrkel's
    /// `hard_derive_mini_secret_key` of the secret scalar and the chain
    /// code, expanded the Ed25519 way. Returns the derived seed, from which
    /// [`MiniSecretKey::expand`] gives the keypair.
    pub fn derive_hard_seed(&self, chain_code: &[u8; 32]) -> MiniSecretKey {
        let mut t = hdkd_transcript();
        t.append_message(b"chain-code", chain_code);
        let k = Zeroizing::new(self.key.to_bytes());
        t.append_message(b"secret-key", &k[..]);
        let mut msk = [0u8; 32];
        t.challenge_bytes(b"HDKD-hard", &mut msk);
        MiniSecretKey(msk)
    }

    /// Hard derivation (`//junction`): the keypair of
    /// [`derive_hard_seed`](Self::derive_hard_seed).
    pub fn derive_hard(&self, chain_code: &[u8; 32]) -> Self {
        self.derive_hard_seed(chain_code).expand()
    }

    /// Soft derivation (`/junction`): the secret scalar plus the HDKD
    /// scalar of the public key and chain code, so that the public key is
    /// [`Sr25519PublicKey::derive_soft`] of this one. The new nonce seed
    /// is drawn from the transcript, the old nonce seed and the key
    /// (schnorrkel draws it at random: it only protects signatures, so
    /// derived keypairs sign alike either way).
    pub fn derive_soft(&self, chain_code: &[u8; 32]) -> Self {
        let mut t = hdkd_transcript();
        let (scalar, _) = soft_scalar(&mut t, &self.public.0, chain_code);
        let mut nonce = [0u8; 32];
        let k = Zeroizing::new(self.key.to_bytes());
        t.witness_bytes(
            b"HDKD-nonce",
            &mut nonce,
            &[&self.nonce, &k[..]],
            &[0u8; 32],
        );
        Self::from_parts(self.key.add(&scalar), nonce)
    }

    /// Derives along a path of junctions.
    pub fn derive<'a, I>(&self, path: I) -> Self
    where
        I: IntoIterator<Item = &'a super::DeriveJunction>,
    {
        let mut key = self.clone();
        for j in path {
            key = match j {
                super::DeriveJunction::Soft(cc) => key.derive_soft(cc),
                super::DeriveJunction::Hard(cc) => key.derive_hard(cc),
            };
        }
        key
    }
}
