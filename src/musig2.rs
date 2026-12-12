//! MuSig2 multi-signatures (BIP-327) for taproot, without allocating.
//!
//! MuSig2 lets `n` signers produce one BIP-340 Schnorr signature for an
//! aggregate public key, in two rounds:
//!
//! 1. **Key aggregation** (no interaction): [`KeyAggContext::new`] combines
//!    the signers' compressed public keys, in an agreed order (BIP-327's
//!    [`key_sort`] gives a canonical one), into an aggregate key. Tweaks
//!    ([`Tweak`]) derive from it: plain tweaks for BIP-32 derivation (BIP-328,
//!    [`KeyAggContext::derive_bip328`]) and x-only tweaks for the BIP-341
//!    taproot commitment ([`Tweak::taproot`]).
//! 2. **Nonces**: each signer runs [`nonce_gen`] with fresh randomness,
//!    keeps the [`SecNonce`] and sends the 66-byte public nonce. Anyone can
//!    sum them with [`nonce_agg`].
//! 3. **Partial signatures**: with the aggregate nonce, the keys, the tweaks
//!    and the message, each signer builds a [`SessionContext`] and calls
//!    [`SessionContext::sign`], which consumes the secret nonce.
//!    [`SessionContext::verify_partial_sig`] checks a partial signature and
//!    [`SessionContext::partial_sig_agg`] sums them into the final signature,
//!    which verifies with
//!    [`bip340_verify`](crate::crypto::secp256k1::bip340_verify) against the
//!    (tweaked) aggregate x-only key.
//!
//! [`deterministic_sign`] (BIP-327's *DeterministicSign*) lets the last
//! signer skip the nonce round: it derives its nonce from its key, the other
//! signers' aggregate nonce and the message.
//!
//! # Nonces
//!
//! **Reusing a secret nonce for two different signatures reveals the secret
//! key.** [`SecNonce`] is neither `Clone` nor `Copy`, [`SessionContext::sign`]
//! takes it by value, and it is wiped when dropped. [`nonce_gen`] needs 32
//! bytes of fresh uniform randomness for every call (this crate has no random
//! number generator): never pass the same `rand` twice, and never derive it
//! from the message alone. Passing the secret key, the aggregate key and the
//! message as well (all optional) hardens the nonce against a weak random
//! source.
//!
//! Errors name the participant to blame where BIP-327 does
//! ([`Error::InvalidPubkey`], [`Error::InvalidPubNonce`],
//! [`Error::InvalidPartialSig`]).
//!
//! The PSBT side (BIP-373) is in [`psbt`](crate::psbt), and `musig()`
//! descriptor keys (BIP-390) in `descriptor`.
//!
//! # Example
//!
//! ```
//! use outscript::crypto::secp256k1::{SecpPrivateKey, bip340_verify};
//! use outscript::musig2::{KeyAggContext, SessionContext, Tweak, nonce_agg, nonce_gen};
//!
//! let sk1 = [0x11u8; 32];
//! let sk2 = [0x22u8; 32];
//! let pk1 = SecpPrivateKey::from_bytes(&sk1).unwrap().public_key().serialize_compressed();
//! let pk2 = SecpPrivateKey::from_bytes(&sk2).unwrap().public_key().serialize_compressed();
//! let pubkeys = [pk1, pk2];
//!
//! // key-path-only taproot output (BIP-86 style): one x-only tweak
//! let agg = KeyAggContext::new(&pubkeys).unwrap();
//! let tweaks = [Tweak::taproot(&agg.xonly_pubkey(), None)];
//! let output_key = agg.clone().with_tweak(&tweaks[0]).unwrap().xonly_pubkey();
//!
//! let msg = [0x42u8; 32]; // the sighash
//! // round 1; `rand` must be fresh randomness, a constant only for the example
//! let (sec1, pub1) = nonce_gen(&[1; 32], Some(&sk1), &pk1, None, Some(&msg), None).unwrap();
//! let (sec2, pub2) = nonce_gen(&[2; 32], Some(&sk2), &pk2, None, Some(&msg), None).unwrap();
//! let aggnonce = nonce_agg(&[pub1, pub2]).unwrap();
//!
//! // round 2
//! let session = SessionContext::new(&aggnonce, &pubkeys, &tweaks, &msg).unwrap();
//! let psig1 = session.sign(sec1, &sk1).unwrap();
//! let psig2 = session.sign(sec2, &sk2).unwrap();
//! session.verify_partial_sig(&psig2, &pub2, &pk2).unwrap();
//! let sig = session.partial_sig_agg(&[psig1, psig2]).unwrap();
//! assert!(bip340_verify(&output_key, &msg, &sig));
//! ```

use core::fmt;

use purecrypto::ec::secp256k1::{AffinePoint, ProjectivePoint, Scalar};
use purecrypto::hash::{Digest, HmacSha512, Sha256, sha256};
use purecrypto::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::secp256k1::tagged_hash;

#[cfg(test)]
mod tests;

/// Why a MuSig2 operation failed. Where BIP-327 blames a participant, the
/// variant carries its index in the list given to the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The individual public key at this index is not a valid compressed
    /// point.
    InvalidPubkey(usize),
    /// The public nonce at this index is invalid.
    InvalidPubNonce(usize),
    /// The aggregate nonce (or, for [`deterministic_sign`], the other
    /// signers' aggregate nonce) is invalid: blame the nonce aggregator.
    InvalidAggNonce,
    /// The partial signature at this index is out of range or does not
    /// verify.
    InvalidPartialSig(usize),
    /// No keys, nonces or partial signatures were given.
    Empty,
    /// A tweak is not below the group order.
    TweakOutOfRange,
    /// Key aggregation or a tweak produced the point at infinity.
    Infinity,
    /// The secret key is zero or not below the group order.
    InvalidSecretKey,
    /// The secret nonce is out of range: it was most likely used already.
    InvalidSecNonce,
    /// The secret nonce was generated for another public key than the
    /// signing key's.
    SecNonceKeyMismatch,
    /// The signer's public key is not among the session's keys.
    NotParticipant,
    /// The key aggregation context was built from other keys than the
    /// session's.
    KeyAggMismatch,
    /// The public nonces and public keys differ in number, or the signer
    /// index is beyond them.
    CountMismatch,
    /// A hardened BIP-32 step from an aggregate key (BIP-328 derives
    /// unhardened children only).
    HardenedDerivation,
    /// An input longer than BIP-327 allows (more than 2^32-1 bytes of extra
    /// input).
    TooLong,
    /// The public nonce of the participant at this index is missing (from a
    /// PSBT).
    MissingNonce(usize),
    /// The secret nonce is not the one behind the participant's public nonce
    /// in the session (from a PSBT).
    NonceMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidPubkey(i) => write!(f, "invalid public key from signer {i}"),
            Error::InvalidPubNonce(i) => write!(f, "invalid public nonce from signer {i}"),
            Error::InvalidAggNonce => f.write_str("invalid aggregate nonce"),
            Error::InvalidPartialSig(i) => write!(f, "invalid partial signature from signer {i}"),
            Error::Empty => f.write_str("no keys, nonces or signatures"),
            Error::TweakOutOfRange => f.write_str("the tweak must be less than n"),
            Error::Infinity => f.write_str("the result is the point at infinity"),
            Error::InvalidSecretKey => f.write_str("invalid secret key"),
            Error::InvalidSecNonce => f.write_str("secret nonce out of range (already used?)"),
            Error::SecNonceKeyMismatch => {
                f.write_str("the secret nonce was generated for another public key")
            }
            Error::NotParticipant => f.write_str("the signer's key is not in the session"),
            Error::KeyAggMismatch => f.write_str("key aggregation context for other keys"),
            Error::CountMismatch => f.write_str("mismatched number of nonces, keys or index"),
            Error::HardenedDerivation => f.write_str("hardened derivation from an aggregate key"),
            Error::TooLong => f.write_str("input too long"),
            Error::MissingNonce(i) => write!(f, "missing public nonce of signer {i}"),
            Error::NonceMismatch => f.write_str("the secret nonce does not match the public nonce"),
        }
    }
}

impl core::error::Error for Error {}

/// The chain code of BIP-328 synthetic xpubs: SHA-256 of `MuSig2MuSig2MuSig2`.
pub const BIP328_CHAIN_CODE: [u8; 32] = [
    0x86, 0x80, 0x87, 0xca, 0x02, 0xa6, 0xf9, 0x74, 0xc4, 0x59, 0x89, 0x24, 0xc3, 0x6b, 0x57, 0x76,
    0x2d, 0x32, 0xcb, 0x45, 0x71, 0x71, 0x67, 0xe3, 0x00, 0x62, 0x2c, 0x71, 0x67, 0xe3, 0x89, 0x65,
];

// ---------------------------------------------------------------------------
// Point and hash helpers
// ---------------------------------------------------------------------------

/// `cpoint`: a compressed point with a 0x02/0x03 prefix.
fn cpoint(b: &[u8]) -> Option<AffinePoint> {
    match b.first() {
        Some(0x02 | 0x03) if b.len() == 33 => AffinePoint::from_sec1(b).ok(),
        _ => None,
    }
}

/// `cpoint_ext`: as [`cpoint`], with 33 zero bytes for infinity. `None` if
/// invalid.
fn cpoint_ext(b: &[u8]) -> Option<ProjectivePoint> {
    if b.len() == 33 && b.iter().all(|&x| x == 0) {
        return Some(ProjectivePoint::identity());
    }
    cpoint(b).map(|p| p.to_projective())
}

fn has_even_y(p: &AffinePoint) -> bool {
    p.y_bytes()[31] & 1 == 0
}

/// `cbytes_ext`: 33 zero bytes for infinity.
fn cbytes_ext(p: &ProjectivePoint) -> [u8; 33] {
    p.to_affine().map_or([0; 33], |a| a.to_sec1_compressed())
}

/// A SHA-256 state primed with a BIP-340 tag.
fn tagged(tag: &str) -> Sha256 {
    let th = sha256(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(&th);
    h.update(&th);
    h
}

fn scalar_mod_n(h: &[u8; 32]) -> Scalar {
    Scalar::from_bytes_be_reduce(h)
}

/// A valid non-zero scalar.
fn nonzero_scalar(b: &[u8; 32]) -> Option<Scalar> {
    let s = Scalar::from_bytes_be(b).ok()?;
    (!bool::from(s.is_zero())).then_some(s)
}

fn arr32(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    out
}

/// `IndividualPubkey`: the compressed public key of a secret key.
pub fn individual_pubkey(sk: &[u8; 32]) -> Result<[u8; 33], Error> {
    let d = nonzero_scalar(sk).ok_or(Error::InvalidSecretKey)?;
    let p = ProjectivePoint::mul_generator(&d)
        .to_affine()
        .ok_or(Error::InvalidSecretKey)?;
    Ok(p.to_sec1_compressed())
}

// ---------------------------------------------------------------------------
// Key sorting and aggregation
// ---------------------------------------------------------------------------

/// `KeySort`: sorts compressed public keys in lexicographical order, in
/// place.
pub fn key_sort(pubkeys: &mut [[u8; 33]]) {
    pubkeys.sort_unstable();
}

/// `GetSecondKey`: the first key that differs from the first one, or 33
/// zero bytes.
fn second_key(pubkeys: &[[u8; 33]]) -> [u8; 33] {
    pubkeys
        .iter()
        .find(|pk| **pk != pubkeys[0])
        .copied()
        .unwrap_or([0; 33])
}

/// `HashKeys`.
fn hash_keys(pubkeys: &[[u8; 33]]) -> [u8; 32] {
    let mut h = tagged("KeyAgg list");
    for pk in pubkeys {
        h.update(pk);
    }
    h.finalize()
}

/// `KeyAggCoeffInternal`.
fn key_agg_coeff(keys_hash: &[u8; 32], pk: &[u8; 33], second: &[u8; 33]) -> Scalar {
    if pk == second {
        return Scalar::ONE;
    }
    scalar_mod_n(&tagged_hash(
        "KeyAgg coefficient",
        &[&keys_hash[..], &pk[..]],
    ))
}

/// A tweak of the aggregate public key: plain (`P + t*G`, as BIP-32
/// derivation does) or x-only (`with_even_y(P) + t*G`, as the BIP-341
/// taproot tweak does).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tweak {
    tweak: [u8; 32],
    xonly: bool,
}

impl Tweak {
    /// A plain tweak.
    pub const fn plain(tweak: [u8; 32]) -> Tweak {
        Tweak {
            tweak,
            xonly: false,
        }
    }

    /// An x-only tweak.
    pub const fn xonly(tweak: [u8; 32]) -> Tweak {
        Tweak { tweak, xonly: true }
    }

    /// The BIP-341 taproot tweak of an x-only internal key:
    /// `tagged_hash("TapTweak", internal_key || merkle_root)`, x-only, with
    /// no merkle root for a key-path-only output.
    pub fn taproot(internal_key: &[u8; 32], merkle_root: Option<&[u8; 32]>) -> Tweak {
        let t = match merkle_root {
            Some(root) => tagged_hash("TapTweak", &[internal_key, root]),
            None => tagged_hash("TapTweak", &[internal_key]),
        };
        Tweak::xonly(t)
    }

    /// The 32-byte tweak.
    pub fn bytes(&self) -> &[u8; 32] {
        &self.tweak
    }

    /// Whether the tweak is x-only.
    pub fn is_xonly(&self) -> bool {
        self.xonly
    }
}

/// BIP-327's *KeyAgg Context*: the (tweaked) aggregate public key with its
/// accumulated tweak and sign, plus the hash of the participants' key list
/// that key aggregation coefficients need.
#[derive(Clone)]
pub struct KeyAggContext {
    q: AffinePoint,
    /// `gacc = -1` (otherwise 1).
    gacc_neg: bool,
    tacc: Scalar,
    keys_hash: [u8; 32],
    second_key: [u8; 33],
}

impl fmt::Debug for KeyAggContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyAggContext(")?;
        for b in self.plain_pubkey() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

impl KeyAggContext {
    /// `KeyAgg`: aggregates compressed public keys, in the given order
    /// (sort them with [`key_sort`] first if the protocol asks for it).
    /// Keys may repeat.
    ///
    /// Fails with [`Error::InvalidPubkey`] naming the first invalid key, and
    /// with [`Error::Empty`] for no keys.
    pub fn new(pubkeys: &[[u8; 33]]) -> Result<KeyAggContext, Error> {
        if pubkeys.is_empty() {
            return Err(Error::Empty);
        }
        let second = second_key(pubkeys);
        let keys_hash = hash_keys(pubkeys);
        let mut q = ProjectivePoint::identity();
        for (i, pk) in pubkeys.iter().enumerate() {
            let p = cpoint(pk).ok_or(Error::InvalidPubkey(i))?;
            let a = key_agg_coeff(&keys_hash, pk, &second);
            q = q.add(&p.to_projective().mul(&a));
        }
        Ok(KeyAggContext {
            q: q.to_affine().ok_or(Error::Infinity)?,
            gacc_neg: false,
            tacc: Scalar::ZERO,
            keys_hash,
            second_key: second,
        })
    }

    /// `ApplyTweak`: tweaks the aggregate key in place. On failure
    /// ([`Error::TweakOutOfRange`], [`Error::Infinity`]) the context is
    /// unchanged.
    pub fn apply_tweak(&mut self, tweak: &Tweak) -> Result<(), Error> {
        let neg = tweak.xonly && !has_even_y(&self.q);
        let t = Scalar::from_bytes_be(&tweak.tweak).map_err(|_| Error::TweakOutOfRange)?;
        let q = if neg {
            self.q.to_projective().negate()
        } else {
            self.q.to_projective()
        };
        let q = q
            .add(&ProjectivePoint::mul_generator(&t))
            .to_affine()
            .ok_or(Error::Infinity)?;
        let tacc = if neg {
            self.tacc.negate()
        } else {
            self.tacc.clone()
        };
        self.q = q;
        self.gacc_neg ^= neg;
        self.tacc = t.add(&tacc);
        Ok(())
    }

    /// [`apply_tweak`](Self::apply_tweak), by value.
    pub fn with_tweak(mut self, tweak: &Tweak) -> Result<KeyAggContext, Error> {
        self.apply_tweak(tweak)?;
        Ok(self)
    }

    /// `GetXonlyPubkey`: the 32-byte x-only (tweaked) aggregate key.
    pub fn xonly_pubkey(&self) -> [u8; 32] {
        self.q.x_bytes()
    }

    /// `GetPlainPubkey`: the 33-byte compressed (tweaked) aggregate key.
    pub fn plain_pubkey(&self) -> [u8; 33] {
        self.q.to_sec1_compressed()
    }

    /// Whether the context was aggregated from exactly these keys (in this
    /// order).
    pub fn is_for_keys(&self, pubkeys: &[[u8; 33]]) -> bool {
        !pubkeys.is_empty() && hash_keys(pubkeys) == self.keys_hash
    }

    /// The BIP-328 synthetic xpub of the current aggregate key, as its
    /// 78-byte BIP-32 serialization (mainnet `xpub` version, depth 0, no
    /// parent, child 0, chain code [`BIP328_CHAIN_CODE`]); base58check it
    /// for the text form.
    pub fn bip328_xpub(&self) -> [u8; 78] {
        let mut out = [0u8; 78];
        out[..4].copy_from_slice(&0x0488_b21eu32.to_be_bytes());
        out[13..45].copy_from_slice(&BIP328_CHAIN_CODE);
        out[45..].copy_from_slice(&self.plain_pubkey());
        out
    }

    /// Derives along `path` from the BIP-328 synthetic xpub of the current
    /// aggregate key: each BIP-32 public derivation step becomes a plain
    /// tweak, which signing applies. Fails with
    /// [`Error::HardenedDerivation`] for a hardened step, and with
    /// [`Error::TweakOutOfRange`] or [`Error::Infinity`] in BIP-32's (rare)
    /// invalid-child cases.
    pub fn derive_bip328<I: IntoIterator<Item = u32>>(
        &self,
        path: I,
    ) -> Result<KeyAggContext, Error> {
        let mut ctx = self.clone();
        let mut chain = BIP328_CHAIN_CODE;
        for index in path {
            if index >= 0x8000_0000 {
                return Err(Error::HardenedDerivation);
            }
            let mut mac = HmacSha512::new(&chain);
            mac.update(&ctx.plain_pubkey());
            mac.update(&index.to_be_bytes());
            let i = mac.finalize();
            ctx.apply_tweak(&Tweak::plain(arr32(&i[..32])))?;
            chain = arr32(&i[32..]);
        }
        Ok(ctx)
    }
}

/// `KeyAgg` followed by `ApplyTweak` for each tweak in order.
pub fn key_agg_and_tweak(pubkeys: &[[u8; 33]], tweaks: &[Tweak]) -> Result<KeyAggContext, Error> {
    let mut ctx = KeyAggContext::new(pubkeys)?;
    for t in tweaks {
        ctx.apply_tweak(t)?;
    }
    Ok(ctx)
}

// ---------------------------------------------------------------------------
// Nonces
// ---------------------------------------------------------------------------

/// A signer's secret nonce: `k1 || k2 || pk` (BIP-327's 97-byte form).
///
/// It is consumed by [`SessionContext::sign`], cannot be cloned or copied,
/// and is wiped when dropped. Signing twice with one secret nonce reveals
/// the secret key.
pub struct SecNonce {
    bytes: [u8; 97],
}

impl SecNonce {
    /// Builds a secret nonce from its 97-byte form.
    ///
    /// # Security
    ///
    /// This exists to restore a nonce that left memory (for a signer that
    /// cannot keep state between rounds) and for test vectors. A restored
    /// nonce must never be signed with twice: whoever stores it must make
    /// sure it is deleted before the partial signature it produces leaves.
    pub fn dangerous_from_bytes(bytes: &[u8; 97]) -> SecNonce {
        SecNonce { bytes: *bytes }
    }

    /// The 97-byte form, consuming the nonce (see
    /// [`dangerous_from_bytes`](Self::dangerous_from_bytes)).
    pub fn dangerous_into_bytes(self) -> Zeroizing<[u8; 97]> {
        Zeroizing::new(self.bytes)
    }

    /// The signer's public key the nonce was generated for.
    pub fn public_key(&self) -> [u8; 33] {
        let mut pk = [0u8; 33];
        pk.copy_from_slice(&self.bytes[64..]);
        pk
    }

    /// The 66-byte public nonce of this secret nonce. Fails with
    /// [`Error::InvalidSecNonce`] if it is out of range (such as zeroized).
    pub fn public_nonce(&self) -> Result<[u8; 66], Error> {
        let k1 = nonzero_scalar(&arr32(&self.bytes[..32])).ok_or(Error::InvalidSecNonce)?;
        let k2 = nonzero_scalar(&arr32(&self.bytes[32..64])).ok_or(Error::InvalidSecNonce)?;
        pubnonce_of(&k1, &k2)
    }

    fn from_parts(k1: &Scalar, k2: &Scalar, pk: &[u8; 33]) -> SecNonce {
        let mut bytes = [0u8; 97];
        bytes[..32].copy_from_slice(&Zeroizing::new(k1.to_bytes_be())[..]);
        bytes[32..64].copy_from_slice(&Zeroizing::new(k2.to_bytes_be())[..]);
        bytes[64..].copy_from_slice(pk);
        SecNonce { bytes }
    }
}

impl fmt::Debug for SecNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecNonce(..)")
    }
}

impl Zeroize for SecNonce {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for SecNonce {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SecNonce {}

/// The public nonces of the two secret scalars.
fn pubnonce_of(k1: &Scalar, k2: &Scalar) -> Result<[u8; 66], Error> {
    let r1 = ProjectivePoint::mul_generator(k1)
        .to_affine()
        .ok_or(Error::InvalidSecNonce)?;
    let r2 = ProjectivePoint::mul_generator(k2)
        .to_affine()
        .ok_or(Error::InvalidSecNonce)?;
    let mut out = [0u8; 66];
    out[..33].copy_from_slice(&r1.to_sec1_compressed());
    out[33..].copy_from_slice(&r2.to_sec1_compressed());
    Ok(out)
}

/// `NonceGen`: a secret nonce and its 66-byte public nonce.
///
/// `rand` must be 32 bytes of fresh uniform randomness, never used before
/// (see the [module](self) documentation). `pk` is the signer's compressed
/// public key; `sk` (its secret key), `aggpk` (the x-only aggregate key the
/// nonce is for), `msg` (the message to sign) and `extra_in` are optional
/// and, when known, make the nonce safer if `rand` turns out to be weak.
pub fn nonce_gen(
    rand: &[u8; 32],
    sk: Option<&[u8; 32]>,
    pk: &[u8; 33],
    aggpk: Option<&[u8; 32]>,
    msg: Option<&[u8]>,
    extra_in: Option<&[u8]>,
) -> Result<(SecNonce, [u8; 66]), Error> {
    let mut seed = Zeroizing::new(*rand);
    if let Some(sk) = sk {
        let aux = tagged_hash("MuSig/aux", &[rand]);
        for (s, (k, a)) in seed.iter_mut().zip(sk.iter().zip(aux)) {
            *s = k ^ a;
        }
    }
    let aggpk: &[u8] = aggpk.map_or(&[], |a| &a[..]);
    let extra = extra_in.unwrap_or(&[]);
    let extra_len = u32::try_from(extra.len()).map_err(|_| Error::TooLong)?;
    let k = |i: u8| {
        let mut h = tagged("MuSig/nonce");
        h.update(&seed[..]);
        h.update(&[pk.len() as u8]);
        h.update(pk);
        h.update(&[aggpk.len() as u8]);
        h.update(aggpk);
        match msg {
            None => h.update(&[0]),
            Some(m) => {
                h.update(&[1]);
                h.update(&(m.len() as u64).to_be_bytes());
                h.update(m);
            }
        }
        h.update(&extra_len.to_be_bytes());
        h.update(extra);
        h.update(&[i]);
        scalar_mod_n(&Zeroizing::new(h.finalize()))
    };
    let (k1, k2) = (k(0), k(1));
    if bool::from(k1.is_zero()) || bool::from(k2.is_zero()) {
        return Err(Error::InvalidSecNonce);
    }
    let pubnonce = pubnonce_of(&k1, &k2)?;
    Ok((SecNonce::from_parts(&k1, &k2, pk), pubnonce))
}

/// `NonceAgg`: sums the public nonces into the 66-byte aggregate nonce
/// (each half may be the point at infinity, encoded as 33 zero bytes).
///
/// Fails with [`Error::InvalidPubNonce`] naming the first invalid nonce, and
/// with [`Error::Empty`] for no nonces.
pub fn nonce_agg(pubnonces: &[[u8; 66]]) -> Result<[u8; 66], Error> {
    nonce_agg_with(pubnonces.len(), |i| pubnonces[i])
}

/// [`nonce_agg`] over `count` nonces read through `nonce(i)`.
pub(crate) fn nonce_agg_with(
    count: usize,
    nonce: impl Fn(usize) -> [u8; 66],
) -> Result<[u8; 66], Error> {
    if count == 0 {
        return Err(Error::Empty);
    }
    let mut out = [0u8; 66];
    for j in 0..2 {
        let mut r = ProjectivePoint::identity();
        for i in 0..count {
            let p = cpoint(&nonce(i)[j * 33..(j + 1) * 33]).ok_or(Error::InvalidPubNonce(i))?;
            r = r.add(&p.to_projective());
        }
        out[j * 33..(j + 1) * 33].copy_from_slice(&cbytes_ext(&r));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// BIP-327's *Session Context*, with the values `GetSessionValues` derives
/// from it: the aggregate nonce, the participants' keys, the tweaked
/// aggregate key and the message.
#[derive(Clone)]
pub struct SessionContext<'a> {
    pubkeys: &'a [[u8; 33]],
    keyagg: KeyAggContext,
    b: Scalar,
    r: AffinePoint,
    e: Scalar,
}

impl fmt::Debug for SessionContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionContext")
            .field("pubkeys", &self.pubkeys.len())
            .field("keyagg", &self.keyagg)
            .finish_non_exhaustive()
    }
}

impl<'a> SessionContext<'a> {
    /// A session for `msg` (any length; usually a 32-byte sighash) under the
    /// aggregate of `pubkeys` tweaked by `tweaks` in order, with the
    /// aggregate nonce `aggnonce`.
    ///
    /// Fails as [`KeyAggContext::new`] and [`KeyAggContext::apply_tweak`]
    /// do, or with [`Error::InvalidAggNonce`].
    pub fn new(
        aggnonce: &[u8; 66],
        pubkeys: &'a [[u8; 33]],
        tweaks: &[Tweak],
        msg: &[u8],
    ) -> Result<SessionContext<'a>, Error> {
        let keyagg = key_agg_and_tweak(pubkeys, tweaks)?;
        Self::build(aggnonce, pubkeys, keyagg, msg)
    }

    /// A session with an already aggregated (and tweaked) context, which
    /// must come from exactly `pubkeys` ([`Error::KeyAggMismatch`]
    /// otherwise).
    pub fn with_key_agg(
        aggnonce: &[u8; 66],
        pubkeys: &'a [[u8; 33]],
        keyagg: &KeyAggContext,
        msg: &[u8],
    ) -> Result<SessionContext<'a>, Error> {
        if !keyagg.is_for_keys(pubkeys) {
            return Err(Error::KeyAggMismatch);
        }
        Self::build(aggnonce, pubkeys, keyagg.clone(), msg)
    }

    fn build(
        aggnonce: &[u8; 66],
        pubkeys: &'a [[u8; 33]],
        keyagg: KeyAggContext,
        msg: &[u8],
    ) -> Result<SessionContext<'a>, Error> {
        let qx = keyagg.xonly_pubkey();
        let b = scalar_mod_n(&tagged_hash(
            "MuSig/noncecoef",
            &[&aggnonce[..], &qx[..], msg],
        ));
        let r1 = cpoint_ext(&aggnonce[..33]).ok_or(Error::InvalidAggNonce)?;
        let r2 = cpoint_ext(&aggnonce[33..]).ok_or(Error::InvalidAggNonce)?;
        let r = r1
            .add(&r2.mul(&b))
            .to_affine()
            .unwrap_or_else(AffinePoint::generator);
        let e = scalar_mod_n(&tagged_hash("BIP0340/challenge", &[&r.x_bytes(), &qx, msg]));
        Ok(SessionContext {
            pubkeys,
            keyagg,
            b,
            r,
            e,
        })
    }

    /// The participants' keys.
    pub fn pubkeys(&self) -> &'a [[u8; 33]] {
        self.pubkeys
    }

    /// The tweaked aggregate key context.
    pub fn key_agg(&self) -> &KeyAggContext {
        &self.keyagg
    }

    /// The x-only key the final signature verifies under.
    pub fn xonly_pubkey(&self) -> [u8; 32] {
        self.keyagg.xonly_pubkey()
    }

    /// `GetSessionKeyAggCoeff`, with the index of the key for blame.
    fn coeff(&self, pk: &[u8; 33]) -> Result<(usize, Scalar), Error> {
        let i = self
            .pubkeys
            .iter()
            .position(|k| k == pk)
            .ok_or(Error::NotParticipant)?;
        Ok((
            i,
            key_agg_coeff(&self.keyagg.keys_hash, pk, &self.keyagg.second_key),
        ))
    }

    /// `g * gacc` is -1.
    fn negate_key(&self) -> bool {
        !has_even_y(&self.keyagg.q) ^ self.keyagg.gacc_neg
    }

    /// `Sign`: the partial signature of the holder of `sk`, consuming its
    /// secret nonce (which is wiped whatever the outcome).
    ///
    /// Fails with [`Error::InvalidSecNonce`] (a nonce out of range, such as
    /// one already used), [`Error::InvalidSecretKey`],
    /// [`Error::SecNonceKeyMismatch`] (the nonce is another key's) or
    /// [`Error::NotParticipant`]. The partial signature is verified before
    /// it is returned.
    pub fn sign(&self, secnonce: SecNonce, sk: &[u8; 32]) -> Result<[u8; 32], Error> {
        let k1p = nonzero_scalar(&arr32(&secnonce.bytes[..32])).ok_or(Error::InvalidSecNonce)?;
        let k2p = nonzero_scalar(&arr32(&secnonce.bytes[32..64])).ok_or(Error::InvalidSecNonce)?;
        let (k1, k2) = if has_even_y(&self.r) {
            (k1p.clone(), k2p.clone())
        } else {
            (k1p.negate(), k2p.negate())
        };
        let dp = nonzero_scalar(sk).ok_or(Error::InvalidSecretKey)?;
        let pk = ProjectivePoint::mul_generator(&dp)
            .to_affine()
            .ok_or(Error::InvalidSecretKey)?
            .to_sec1_compressed();
        if secnonce.bytes[64..] != pk {
            return Err(Error::SecNonceKeyMismatch);
        }
        let (index, a) = self.coeff(&pk)?;
        let d = if self.negate_key() { dp.negate() } else { dp };
        let s = k1.add(&self.b.mul(&k2)).add(&self.e.mul(&a).mul(&d));
        let psig = s.to_bytes_be();
        drop(secnonce);
        let pubnonce = pubnonce_of(&k1p, &k2p)?;
        self.verify_internal(&psig, &pubnonce, &pk, index)?;
        Ok(psig)
    }

    /// `PartialSigVerifyInternal`: checks the partial signature of the
    /// participant with key `pk` and public nonce `pubnonce`.
    ///
    /// Fails with [`Error::InvalidPartialSig`], [`Error::InvalidPubNonce`] or
    /// [`Error::InvalidPubkey`] naming the participant's index in the
    /// session's keys, or with [`Error::NotParticipant`].
    pub fn verify_partial_sig(
        &self,
        psig: &[u8; 32],
        pubnonce: &[u8; 66],
        pk: &[u8; 33],
    ) -> Result<(), Error> {
        let index = self.coeff(pk)?.0;
        self.verify_internal(psig, pubnonce, pk, index)
    }

    fn verify_internal(
        &self,
        psig: &[u8; 32],
        pubnonce: &[u8; 66],
        pk: &[u8; 33],
        index: usize,
    ) -> Result<(), Error> {
        let s = Scalar::from_bytes_be(psig).map_err(|_| Error::InvalidPartialSig(index))?;
        let r1 = cpoint(&pubnonce[..33]).ok_or(Error::InvalidPubNonce(index))?;
        let r2 = cpoint(&pubnonce[33..]).ok_or(Error::InvalidPubNonce(index))?;
        let re = r1.to_projective().add(&r2.to_projective().mul(&self.b));
        let re = if has_even_y(&self.r) { re } else { re.negate() };
        let p = cpoint(pk).ok_or(Error::InvalidPubkey(index))?;
        let (_, a) = self.coeff(pk)?;
        let mut ea = self.e.mul(&a);
        if self.negate_key() {
            ea = ea.negate();
        }
        let rhs = re.add(&p.to_projective().mul(&ea));
        if bool::from(ProjectivePoint::mul_generator(&s).ct_eq(&rhs)) {
            Ok(())
        } else {
            Err(Error::InvalidPartialSig(index))
        }
    }

    /// `PartialSigAgg`: the 64-byte BIP-340 signature from every
    /// participant's partial signature (in any order).
    ///
    /// Fails with [`Error::InvalidPartialSig`] for a value out of range (it
    /// does not verify them: see
    /// [`verify_partial_sig`](Self::verify_partial_sig)), and with
    /// [`Error::Empty`].
    pub fn partial_sig_agg(&self, psigs: &[[u8; 32]]) -> Result<[u8; 64], Error> {
        self.partial_sig_agg_with(psigs.len(), |i| psigs[i])
    }

    /// [`partial_sig_agg`](Self::partial_sig_agg) over `count` partial
    /// signatures read through `psig(i)`.
    pub(crate) fn partial_sig_agg_with(
        &self,
        count: usize,
        psig: impl Fn(usize) -> [u8; 32],
    ) -> Result<[u8; 64], Error> {
        if count == 0 {
            return Err(Error::Empty);
        }
        let mut s = Scalar::ZERO;
        for i in 0..count {
            let si = Scalar::from_bytes_be(&psig(i)).map_err(|_| Error::InvalidPartialSig(i))?;
            s = s.add(&si);
        }
        let mut et = self.e.mul(&self.keyagg.tacc);
        if !has_even_y(&self.keyagg.q) {
            et = et.negate();
        }
        let s = s.add(&et);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&self.r.x_bytes());
        sig[32..].copy_from_slice(&s.to_bytes_be());
        Ok(sig)
    }
}

/// `PartialSigVerify`: checks the partial signature of participant `index`
/// from the public nonces, keys and tweaks of the session (the nonces and
/// keys in the same order).
///
/// Fails with [`Error::CountMismatch`] if the nonces and keys differ in
/// number or `index` is beyond them, and otherwise as [`nonce_agg`],
/// [`SessionContext::new`] and [`SessionContext::verify_partial_sig`] do.
pub fn partial_sig_verify(
    psig: &[u8; 32],
    pubnonces: &[[u8; 66]],
    pubkeys: &[[u8; 33]],
    tweaks: &[Tweak],
    msg: &[u8],
    index: usize,
) -> Result<(), Error> {
    if pubnonces.len() != pubkeys.len() || index >= pubkeys.len() {
        return Err(Error::CountMismatch);
    }
    let aggnonce = nonce_agg(pubnonces)?;
    let session = SessionContext::new(&aggnonce, pubkeys, tweaks, msg)?;
    session.verify_internal(psig, &pubnonces[index], &pubkeys[index], index)
}

/// `DeterministicSign`: the public nonce and partial signature of the holder
/// of `sk`, signing last, once every other participant's public nonce is
/// known and summed into `aggothernonce` (with [`nonce_agg`]).
///
/// The nonce derives from the secret key, `aggothernonce`, the tweaked
/// aggregate key and the message, so there is no state to keep; `rand`
/// (optional) adds randomness. Only the last signer may use it: the others
/// must use [`nonce_gen`].
///
/// Fails as [`key_agg_and_tweak`] and [`SessionContext::sign`] do, and with
/// [`Error::InvalidAggNonce`] for an invalid `aggothernonce`.
pub fn deterministic_sign(
    sk: &[u8; 32],
    aggothernonce: &[u8; 66],
    pubkeys: &[[u8; 33]],
    tweaks: &[Tweak],
    msg: &[u8],
    rand: Option<&[u8; 32]>,
) -> Result<([u8; 66], [u8; 32]), Error> {
    let mut skp = Zeroizing::new(*sk);
    if let Some(rand) = rand {
        let aux = tagged_hash("MuSig/aux", &[rand]);
        for (s, a) in skp.iter_mut().zip(aux) {
            *s ^= a;
        }
    }
    let keyagg = key_agg_and_tweak(pubkeys, tweaks)?;
    let aggpk = keyagg.xonly_pubkey();
    let k = |i: u8| {
        let mut h = tagged("MuSig/deterministic/nonce");
        h.update(&skp[..]);
        h.update(aggothernonce);
        h.update(&aggpk);
        h.update(&(msg.len() as u64).to_be_bytes());
        h.update(msg);
        h.update(&[i]);
        scalar_mod_n(&Zeroizing::new(h.finalize()))
    };
    let (k1, k2) = (k(0), k(1));
    if bool::from(k1.is_zero()) || bool::from(k2.is_zero()) {
        return Err(Error::InvalidSecNonce);
    }
    let pubnonce = pubnonce_of(&k1, &k2)?;
    let pk = individual_pubkey(sk)?;
    let secnonce = SecNonce::from_parts(&k1, &k2, &pk);
    let aggnonce = nonce_agg(&[pubnonce, *aggothernonce]).map_err(|_| Error::InvalidAggNonce)?;
    let session = SessionContext::build(&aggnonce, pubkeys, keyagg, msg)?;
    let psig = session.sign(secnonce, sk)?;
    Ok((pubnonce, psig))
}
