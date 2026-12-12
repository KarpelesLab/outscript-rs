//! SLIP-10 hierarchical deterministic keys on Ed25519, curve25519 and NIST
//! P-256.
//!
//! SLIP-10 carries BIP-32 over to other curves. For Ed25519 the master key is
//! `I = HMAC-SHA512("ed25519 seed", seed)`, with `I_L` the private key (an
//! RFC 8032 seed) and `I_R` the chain code, and a child is
//! `I = HMAC-SHA512(chain code, 0x00 || key || ser32(i))`. Only hardened
//! children exist: a normal index fails with [`Error::InvalidPath`], and no
//! public derivation is possible.
//!
//! This is the derivation of Solana (`m/44'/501'/account'/0'`, see
//! [`bip44::solana_path`](crate::bip44::solana_path)), Stellar, Sui, Aptos
//! and NEAR wallets; the [`private_key`](Ed25519ExtendedKey::private_key)
//! signs with [`crypto::ed25519::sign`](crate::crypto::ed25519::sign) and
//! the [`public_key`](Ed25519ExtendedKey::public_key) is the account address.
//! SLIP-10 on secp256k1 is BIP-32 itself (see `bip32`).
//!
//! [`Curve25519ExtendedKey`] is the same hardened-only scheme for X25519
//! keys (master key from `"curve25519 seed"`, public key `X25519(k, 9)`),
//! and [`P256ExtendedKey`] the BIP-32 scheme on NIST P-256 (master key from
//! `"Nist256p1 seed"`), with normal and hardened children and SLIP-10's
//! retries in place of BIP-32's skipped indices. Only private derivation is
//! provided on P-256: deriving from an extended public key is not.
//!
//! Spec and test vectors:
//! <https://github.com/satoshilabs/slips/blob/a00312491693714d9bc1b6e4cb5b2e356e6c511e/slip-0010.md>.
//!
//! Derivation needs no heap; keys and chain codes are wiped when dropped.
//!
//! ```
//! use outscript::slip10::Ed25519ExtendedKey;
//! use outscript::crypto::ed25519;
//!
//! let seed = [7u8; 64]; // a BIP-39 seed
//! let path = outscript::bip44::solana_path(0).unwrap();
//! let key = Ed25519ExtendedKey::from_seed(&seed).unwrap().derive_path(path).unwrap();
//! let sig = ed25519::sign(key.private_key(), b"hello");
//! assert!(ed25519::verify(&key.public_key(), b"hello", &sig));
//! ```

use core::fmt;

use purecrypto::hash::HmacSha512;
use purecrypto::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use crate::Error;
use crate::crypto::ed25519;
use crate::hash::hash160;

/// The hardened-index offset (2^31).
const HARDENED: u32 = 0x8000_0000;

/// The HMAC key of the Ed25519 master key.
const ED25519_CURVE: &[u8] = b"ed25519 seed";
/// The HMAC key of the curve25519 master key.
const CURVE25519_CURVE: &[u8] = b"curve25519 seed";
/// The HMAC key of the NIST P-256 master key.
const NIST256P1_CURVE: &[u8] = b"Nist256p1 seed";

/// A SLIP-10 extended Ed25519 private key: a 32-byte RFC 8032 private key
/// (seed) with its chain code and place in the tree.
///
/// The private key and chain code are wiped when the key is dropped; the
/// [`Debug`](fmt::Debug) output shows neither.
#[derive(Clone)]
pub struct Ed25519ExtendedKey {
    key: [u8; 32],
    public: [u8; 32], // cached: fingerprints need it
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

impl Zeroize for Ed25519ExtendedKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.chain_code.zeroize();
    }
}

impl Drop for Ed25519ExtendedKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Ed25519ExtendedKey {}

impl fmt::Debug for Ed25519ExtendedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ed25519ExtendedKey {{ depth: {}, parent_fingerprint: ",
            self.depth
        )?;
        self.parent_fingerprint
            .iter()
            .try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, ", child_number: {:#x}, public_key: ", self.child_number)?;
        self.public.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(", .. }")
    }
}

/// HMAC-SHA512 of the concatenation of `parts`, in a buffer wiped on drop.
fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut mac = HmacSha512::new(key);
    for p in parts {
        mac.update(p);
    }
    Zeroizing::new(mac.finalize())
}

impl Ed25519ExtendedKey {
    /// Derives the master key from a seed of 16 to 64 bytes (usually the
    /// 64-byte BIP-39 seed). Fails with [`Error::InvalidLength`] for a seed
    /// of another length.
    pub fn from_seed(seed: &[u8]) -> Result<Ed25519ExtendedKey, Error> {
        if !(16..=64).contains(&seed.len()) {
            return Err(Error::InvalidLength);
        }
        let i = hmac_sha512(ED25519_CURVE, &[seed]);
        Ok(Self::from_i(&i, 0, [0; 4], 0))
    }

    /// Builds an extended key from its parts. Fails with
    /// [`Error::InvalidData`] if `depth` is 0 but `parent_fingerprint` or
    /// `child_number` is not.
    pub fn new(
        private_key: [u8; 32],
        chain_code: [u8; 32],
        depth: u8,
        parent_fingerprint: [u8; 4],
        child_number: u32,
    ) -> Result<Ed25519ExtendedKey, Error> {
        if depth == 0 && (parent_fingerprint != [0; 4] || child_number != 0) {
            return Err(Error::InvalidData);
        }
        Ok(Ed25519ExtendedKey {
            public: ed25519::public_from_seed(&private_key),
            key: private_key,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        })
    }

    fn from_i(
        i: &[u8; 64],
        depth: u8,
        parent_fingerprint: [u8; 4],
        child_number: u32,
    ) -> Ed25519ExtendedKey {
        let mut key = [0u8; 32];
        key.copy_from_slice(&i[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&i[32..]);
        Ed25519ExtendedKey {
            public: ed25519::public_from_seed(&key),
            key,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        }
    }

    /// The 32-byte Ed25519 private key (the RFC 8032 seed), for
    /// [`crypto::ed25519::sign`](crate::crypto::ed25519::sign) or as a
    /// Solana signing seed.
    pub fn private_key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The 32-byte Ed25519 public key (a Solana address, for one).
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// The 32-byte chain code.
    pub fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    /// The depth: 0 for the master key.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// The parent's fingerprint (zero for the master key).
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// The index this key was derived with (zero for the master key).
    pub fn child_number(&self) -> u32 {
        self.child_number
    }

    /// The key's fingerprint: the first 4 bytes of HASH160 of SLIP-10's
    /// `serP`, `0x00 || public key`.
    pub fn fingerprint(&self) -> [u8; 4] {
        let mut ser = [0u8; 33];
        ser[1..].copy_from_slice(&self.public);
        let h = hash160(&ser);
        [h[0], h[1], h[2], h[3]]
    }

    /// Derives the hardened child `index` (which must have the hardened bit,
    /// 2^31, set, as `bip32::harden` does). Fails with [`Error::InvalidPath`]
    /// for a normal index, which Ed25519 does not have, and with
    /// [`Error::Overflow`] past depth 255.
    pub fn derive_child(&self, index: u32) -> Result<Ed25519ExtendedKey, Error> {
        if index < HARDENED {
            return Err(Error::InvalidPath);
        }
        let depth = self.depth.checked_add(1).ok_or(Error::Overflow)?;
        let i = hmac_sha512(
            &self.chain_code,
            &[&[0x00], &self.key, &index.to_be_bytes()],
        );
        Ok(Self::from_i(&i, depth, self.fingerprint(), index))
    }

    /// Derives the descendant along `path`: any iterator of indices, such as
    /// a `[u32; N]`, a [`Bip44Path`](crate::bip44::Bip44Path)'s
    /// [`hardened_indices`](crate::bip44::Bip44Path::hardened_indices) or
    /// (with `bip32`) a `bip32::DerivationPath`. Every index must be
    /// hardened.
    pub fn derive_path<I: IntoIterator<Item = u32>>(
        &self,
        path: I,
    ) -> Result<Ed25519ExtendedKey, Error> {
        let mut key = self.clone();
        for index in path {
            key = key.derive_child(index)?;
        }
        Ok(key)
    }
}

/// The first 4 bytes of HASH160 of a 33-byte `serP`.
fn fingerprint_of(ser: &[u8; 33]) -> [u8; 4] {
    let h = hash160(ser);
    [h[0], h[1], h[2], h[3]]
}

/// Splits `I` into a 32-byte key and chain code.
fn split_i(i: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut key = [0u8; 32];
    key.copy_from_slice(&i[..32]);
    let mut chain_code = [0u8; 32];
    chain_code.copy_from_slice(&i[32..]);
    (key, chain_code)
}

/// Checks a seed is 16 to 64 bytes long.
fn check_seed(seed: &[u8]) -> Result<(), Error> {
    if !(16..=64).contains(&seed.len()) {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// Writes the common `Debug` form of an extended key, without its secrets.
fn debug_key(
    f: &mut fmt::Formatter<'_>,
    name: &str,
    depth: u8,
    parent_fingerprint: &[u8; 4],
    child_number: u32,
    public: &[u8],
) -> fmt::Result {
    write!(f, "{name} {{ depth: {depth}, parent_fingerprint: ")?;
    parent_fingerprint
        .iter()
        .try_for_each(|b| write!(f, "{b:02x}"))?;
    write!(f, ", child_number: {child_number:#x}, public_key: ")?;
    public.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
    f.write_str(", .. }")
}

/// The X25519 public key of a 32-byte private key (clamped as RFC 7748
/// does).
fn x25519_public(key: &[u8; 32]) -> [u8; 32] {
    purecrypto::ec::x25519::X25519PrivateKey::from_bytes(*key).public_key()
}

/// A SLIP-10 extended curve25519 private key: a 32-byte X25519 private key
/// with its chain code and place in the tree. As on Ed25519, only hardened
/// children exist.
///
/// The private key and chain code are wiped when the key is dropped; the
/// [`Debug`](fmt::Debug) output shows neither.
#[derive(Clone)]
pub struct Curve25519ExtendedKey {
    key: [u8; 32],
    public: [u8; 32],
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

impl Zeroize for Curve25519ExtendedKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.chain_code.zeroize();
    }
}

impl Drop for Curve25519ExtendedKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Curve25519ExtendedKey {}

impl fmt::Debug for Curve25519ExtendedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_key(
            f,
            "Curve25519ExtendedKey",
            self.depth,
            &self.parent_fingerprint,
            self.child_number,
            &self.public,
        )
    }
}

impl Curve25519ExtendedKey {
    /// Derives the master key from a seed of 16 to 64 bytes. Fails with
    /// [`Error::InvalidLength`] for a seed of another length.
    pub fn from_seed(seed: &[u8]) -> Result<Curve25519ExtendedKey, Error> {
        check_seed(seed)?;
        let i = hmac_sha512(CURVE25519_CURVE, &[seed]);
        Ok(Self::from_i(&i, 0, [0; 4], 0))
    }

    /// Builds an extended key from its parts. Fails with
    /// [`Error::InvalidData`] if `depth` is 0 but `parent_fingerprint` or
    /// `child_number` is not.
    pub fn new(
        private_key: [u8; 32],
        chain_code: [u8; 32],
        depth: u8,
        parent_fingerprint: [u8; 4],
        child_number: u32,
    ) -> Result<Curve25519ExtendedKey, Error> {
        if depth == 0 && (parent_fingerprint != [0; 4] || child_number != 0) {
            return Err(Error::InvalidData);
        }
        Ok(Curve25519ExtendedKey {
            public: x25519_public(&private_key),
            key: private_key,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        })
    }

    fn from_i(
        i: &[u8; 64],
        depth: u8,
        parent_fingerprint: [u8; 4],
        child_number: u32,
    ) -> Curve25519ExtendedKey {
        let (key, chain_code) = split_i(i);
        Curve25519ExtendedKey {
            public: x25519_public(&key),
            key,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        }
    }

    /// The 32-byte X25519 private key (unclamped, as derived).
    pub fn private_key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The 32-byte X25519 public key, the u-coordinate of `X25519(k, 9)`.
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// The 32-byte chain code.
    pub fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    /// The depth: 0 for the master key.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// The parent's fingerprint (zero for the master key).
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// The index this key was derived with (zero for the master key).
    pub fn child_number(&self) -> u32 {
        self.child_number
    }

    /// The key's fingerprint: the first 4 bytes of HASH160 of SLIP-10's
    /// `serP`, `0x00 || public key`.
    pub fn fingerprint(&self) -> [u8; 4] {
        let mut ser = [0u8; 33];
        ser[1..].copy_from_slice(&self.public);
        fingerprint_of(&ser)
    }

    /// Derives the hardened child `index` (which must have the hardened bit,
    /// 2^31, set). Fails with [`Error::InvalidPath`] for a normal index and
    /// with [`Error::Overflow`] past depth 255.
    pub fn derive_child(&self, index: u32) -> Result<Curve25519ExtendedKey, Error> {
        if index < HARDENED {
            return Err(Error::InvalidPath);
        }
        let depth = self.depth.checked_add(1).ok_or(Error::Overflow)?;
        let i = hmac_sha512(
            &self.chain_code,
            &[&[0x00], &self.key, &index.to_be_bytes()],
        );
        Ok(Self::from_i(&i, depth, self.fingerprint(), index))
    }

    /// Derives the descendant along `path`, any iterator of indices, every
    /// one hardened.
    pub fn derive_path<I: IntoIterator<Item = u32>>(
        &self,
        path: I,
    ) -> Result<Curve25519ExtendedKey, Error> {
        let mut key = self.clone();
        for index in path {
            key = key.derive_child(index)?;
        }
        Ok(key)
    }
}

/// The order `n` of the NIST P-256 group, as big-endian 64-bit limbs.
const P256_N: [u64; 4] = [
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0xbce6_faad_a717_9e84,
    0xf3b9_cac2_fc63_2551,
];

/// A 32-byte big-endian integer as big-endian 64-bit limbs.
fn limbs(b: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (o, c) in out.iter_mut().zip(b.as_chunks::<8>().0) {
        *o = u64::from_be_bytes(*c);
    }
    out
}

/// `a - b` and the final borrow (1 if `a < b`), on big-endian limbs.
fn sub_limbs(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for k in (0..4).rev() {
        let (d, b1) = a[k].overflowing_sub(b[k]);
        let (d, b2) = d.overflowing_sub(borrow);
        out[k] = d;
        borrow = (b1 | b2) as u64;
    }
    (out, borrow)
}

/// Whether a 32-byte big-endian integer is below the P-256 order.
fn below_n(b: &[u8; 32]) -> bool {
    sub_limbs(&limbs(b), &P256_N).1 == 1
}

/// `(a + b) mod n` for `a, b < n`, as 32 big-endian bytes.
fn add_mod_n(a: &[u8; 32], b: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let (a, b) = (Zeroizing::new(limbs(a)), Zeroizing::new(limbs(b)));
    let mut sum = Zeroizing::new([0u64; 4]);
    let mut carry = 0u64;
    for k in (0..4).rev() {
        let (s, c1) = a[k].overflowing_add(b[k]);
        let (s, c2) = s.overflowing_add(carry);
        sum[k] = s;
        carry = (c1 | c2) as u64;
    }
    let (reduced, borrow) = sub_limbs(&sum, &P256_N);
    let reduced = Zeroizing::new(reduced);
    // keep the reduced sum when the addition carried or did not borrow
    let keep = (carry | (borrow ^ 1)).wrapping_neg();
    let mut out = Zeroizing::new([0u8; 32]);
    for k in 0..4 {
        let v = (reduced[k] & keep) | (sum[k] & !keep);
        out[k * 8..k * 8 + 8].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// The compressed SEC1 public key of a valid P-256 private key.
fn p256_public(key: &[u8; 32]) -> Result<[u8; 33], Error> {
    let sk = purecrypto::ec::ecdsa::EcdsaPrivateKey::from_bytes(key)
        .map_err(|_| Error::InvalidDerivedKey)?;
    let sec1 = sk.public_key().to_sec1();
    let mut out = [0u8; 33];
    out[0] = 0x02 | (sec1[64] & 1);
    out[1..].copy_from_slice(&sec1[1..33]);
    Ok(out)
}

/// A SLIP-10 extended NIST P-256 private key: a 32-byte big-endian scalar
/// in `[1, n)` with its chain code and place in the tree. Normal and
/// hardened children both exist.
///
/// The private key and chain code are wiped when the key is dropped; the
/// [`Debug`](fmt::Debug) output shows neither.
#[derive(Clone)]
pub struct P256ExtendedKey {
    key: [u8; 32],
    public: [u8; 33],
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

impl Zeroize for P256ExtendedKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.chain_code.zeroize();
    }
}

impl Drop for P256ExtendedKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for P256ExtendedKey {}

impl fmt::Debug for P256ExtendedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_key(
            f,
            "P256ExtendedKey",
            self.depth,
            &self.parent_fingerprint,
            self.child_number,
            &self.public,
        )
    }
}

impl P256ExtendedKey {
    /// Derives the master key from a seed of 16 to 64 bytes, hashing again
    /// while `I_L` is not a valid key, as SLIP-10 does. Fails with
    /// [`Error::InvalidLength`] for a seed of another length.
    pub fn from_seed(seed: &[u8]) -> Result<P256ExtendedKey, Error> {
        check_seed(seed)?;
        let mut i = hmac_sha512(NIST256P1_CURVE, &[seed]);
        loop {
            let (mut key, mut chain_code) = split_i(&i);
            if key != [0; 32] && below_n(&key) {
                let k = Self::new(key, chain_code, 0, [0; 4], 0);
                key.zeroize();
                chain_code.zeroize();
                return k;
            }
            i = hmac_sha512(NIST256P1_CURVE, &[&i[..]]);
        }
    }

    /// Builds an extended key from its parts. Fails with
    /// [`Error::InvalidDerivedKey`] if the key is 0 or `>= n`, and with
    /// [`Error::InvalidData`] if `depth` is 0 but `parent_fingerprint` or
    /// `child_number` is not.
    pub fn new(
        private_key: [u8; 32],
        chain_code: [u8; 32],
        depth: u8,
        parent_fingerprint: [u8; 4],
        child_number: u32,
    ) -> Result<P256ExtendedKey, Error> {
        if depth == 0 && (parent_fingerprint != [0; 4] || child_number != 0) {
            return Err(Error::InvalidData);
        }
        Ok(P256ExtendedKey {
            public: p256_public(&private_key)?,
            key: private_key,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        })
    }

    /// The 32-byte big-endian private scalar.
    pub fn private_key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The 33-byte compressed SEC1 public key.
    pub fn public_key(&self) -> [u8; 33] {
        self.public
    }

    /// The 32-byte chain code.
    pub fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    /// The depth: 0 for the master key.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// The parent's fingerprint (zero for the master key).
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// The index this key was derived with (zero for the master key).
    pub fn child_number(&self) -> u32 {
        self.child_number
    }

    /// The key's fingerprint: the first 4 bytes of HASH160 of the
    /// compressed public key.
    pub fn fingerprint(&self) -> [u8; 4] {
        fingerprint_of(&self.public)
    }

    /// Derives the child `index`: hardened at 2^31 and above, normal below.
    /// When `I_L` is `>= n` or the child key would be 0, SLIP-10 hashes
    /// `0x01 || I_R || index` again instead of skipping the index. Fails
    /// with [`Error::Overflow`] past depth 255.
    pub fn derive_child(&self, index: u32) -> Result<P256ExtendedKey, Error> {
        let depth = self.depth.checked_add(1).ok_or(Error::Overflow)?;
        let ser = index.to_be_bytes();
        let mut i = if index >= HARDENED {
            hmac_sha512(&self.chain_code, &[&[0x00], &self.key, &ser])
        } else {
            hmac_sha512(&self.chain_code, &[&self.public, &ser])
        };
        loop {
            let (mut il, mut chain_code) = split_i(&i);
            if below_n(&il) {
                let key = add_mod_n(&il, &self.key);
                if *key != [0; 32] {
                    let child = Self::new(*key, chain_code, depth, self.fingerprint(), index);
                    il.zeroize();
                    chain_code.zeroize();
                    return child;
                }
            }
            il.zeroize();
            i = hmac_sha512(&self.chain_code, &[&[0x01], &chain_code, &ser]);
            chain_code.zeroize();
        }
    }

    /// Derives the descendant along `path`: any iterator of indices, such
    /// as a `[u32; N]` or (with `bip32`) a `bip32::DerivationPath`.
    pub fn derive_path<I: IntoIterator<Item = u32>>(
        &self,
        path: I,
    ) -> Result<P256ExtendedKey, Error> {
        let mut key = self.clone();
        for index in path {
            key = key.derive_child(index)?;
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// One row of a SLIP-10 vector: index, fingerprint (of the parent),
    /// chain code, private key, public key (with its 0x00 prefix).
    type Row = (u32, &'static str, &'static str, &'static str, &'static str);

    fn check(seed: &str, rows: &[Row]) {
        let seed = hex::decode(seed).unwrap();
        let mut key = Ed25519ExtendedKey::from_seed(&seed).unwrap();
        for (depth, &(index, fp, cc, private, public)) in rows.iter().enumerate() {
            if depth > 0 {
                key = key.derive_child(index | HARDENED).unwrap();
                assert_eq!(key.child_number(), index | HARDENED);
            }
            assert_eq!(key.depth() as usize, depth);
            assert_eq!(hex::encode(key.parent_fingerprint()), fp);
            assert_eq!(key.chain_code(), hex32(cc));
            assert_eq!(key.private_key(), &hex32(private));
            assert_eq!(&public[..2], "00");
            assert_eq!(key.public_key(), hex32(&public[2..]));
        }
    }

    // SLIP-0010, "Test vector 1 for ed25519" (slips commit a003124).
    #[test]
    fn slip10_vector1() {
        check(
            "000102030405060708090a0b0c0d0e0f",
            &[
                (
                    0,
                    "00000000",
                    "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb",
                    "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7",
                    "00a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed",
                ),
                (
                    0,
                    "ddebc675",
                    "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69",
                    "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3",
                    "008c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c",
                ),
                (
                    1,
                    "13dab143",
                    "a320425f77d1b5c2505a6b1b27382b37368ee640e3557c315416801243552f14",
                    "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2",
                    "001932a5270f335bed617d5b935c80aedb1a35bd9fc1e31acafd5372c30f5c1187",
                ),
                (
                    2,
                    "ebe4cb29",
                    "2e69929e00b5ab250f49c3fb1c12f252de4fed2c1db88387094a0f8c4c9ccd6c",
                    "92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9",
                    "00ae98736566d30ed0e9d2f4486a64bc95740d89c7db33f52121f8ea8f76ff0fc1",
                ),
                (
                    2,
                    "316ec1c6",
                    "8f6d87f93d750e0efccda017d662a1b31a266e4a6f5993b15f5c1f07f74dd5cc",
                    "30d1dc7e5fc04c31219ab25a27ae00b50f6fd66622f6e9c913253d6511d1e662",
                    "008abae2d66361c879b900d204ad2cc4984fa2aa344dd7ddc46007329ac76c429c",
                ),
                (
                    1000000000,
                    "d6322ccd",
                    "68789923a0cac2cd5a29172a475fe9e0fb14cd6adb5ad98a3fa70333e7afa230",
                    "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793",
                    "003c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a",
                ),
            ],
        );
    }

    // SLIP-0010, "Test vector 2 for ed25519" (slips commit a003124).
    #[test]
    fn slip10_vector2() {
        check(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
            &[
                (
                    0,
                    "00000000",
                    "ef70a74db9c3a5af931b5fe73ed8e1a53464133654fd55e7a66f8570b8e33c3b",
                    "171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012",
                    "008fe9693f8fa62a4305a140b9764c5ee01e455963744fe18204b4fb948249308a",
                ),
                (
                    0,
                    "31981b50",
                    "0b78a3226f915c082bf118f83618a618ab6dec793752624cbeb622acb562862d",
                    "1559eb2bbec5790b0c65d8693e4d0875b1747f4970ae8b650486ed7470845635",
                    "0086fab68dcb57aa196c77c5f264f215a112c22a912c10d123b0d03c3c28ef1037",
                ),
                (
                    2147483647,
                    "1e9411b1",
                    "138f0b2551bcafeca6ff2aa88ba8ed0ed8de070841f0c4ef0165df8181eaad7f",
                    "ea4f5bfe8694d8bb74b7b59404632fd5968b774ed545e810de9c32a4fb4192f4",
                    "005ba3b9ac6e90e83effcd25ac4e58a1365a9e35a3d3ae5eb07b9e4d90bcf7506d",
                ),
                (
                    1,
                    "fcadf38c",
                    "73bd9fff1cfbde33a1b846c27085f711c0fe2d66fd32e139d3ebc28e5a4a6b90",
                    "3757c7577170179c7868353ada796c839135b3d30554bbb74a4b1e4a5a58505c",
                    "002e66aa57069c86cc18249aecf5cb5a9cebbfd6fadeab056254763874a9352b45",
                ),
                (
                    2147483646,
                    "aca70953",
                    "0902fe8a29f9140480a00ef244bd183e8a13288e4412d8389d140aac1794825a",
                    "5837736c89570de861ebc173b1086da4f505d4adb387c6a1b1342d5e4ac9ec72",
                    "00e33c0f7d81d843c572275f287498e8d408654fdf0d1e065b84e2e6f157aab09b",
                ),
                (
                    2,
                    "422c654b",
                    "5d70af781f3a37b829f0d060924d5e960bdc02e85423494afc0b1a41bbe196d4",
                    "551d333177df541ad876a60ea71f00447931c0a9da16f227c11ea080d7391b8d",
                    "0047150c75db263559a70d5778bf36abbab30fb061ad69f69ece61a72b0cfa4fc0",
                ),
            ],
        );
    }

    #[test]
    fn normal_index_and_seed_length() {
        let key = Ed25519ExtendedKey::from_seed(&[1u8; 32]).unwrap();
        assert_eq!(key.derive_child(0).unwrap_err(), Error::InvalidPath);
        assert_eq!(
            key.derive_path([HARDENED, 5]).unwrap_err(),
            Error::InvalidPath
        );
        assert_eq!(
            Ed25519ExtendedKey::from_seed(&[0u8; 15]).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            Ed25519ExtendedKey::from_seed(&[0u8; 65]).unwrap_err(),
            Error::InvalidLength
        );
        // new() round-trips the parts
        let child = key.derive_child(HARDENED | 3).unwrap();
        let rebuilt = Ed25519ExtendedKey::new(
            *child.private_key(),
            child.chain_code(),
            child.depth(),
            child.parent_fingerprint(),
            child.child_number(),
        )
        .unwrap();
        assert_eq!(rebuilt.public_key(), child.public_key());
        assert_eq!(
            Ed25519ExtendedKey::new([0; 32], [0; 32], 0, [0; 4], 1).unwrap_err(),
            Error::InvalidData
        );
    }

    // The Solana wallet of the BIP-39 test mnemonic "abandon ×11 about" at
    // m/44'/501'/0'/0', as Phantom and Solflare derive it. Expected address
    // from the Solana Foundation's txtx test suite,
    // addons/svm/core/src/signers/secret_key.rs at commit 4d675f8
    // (test_mnemonic_to_solana_keypair: "Public key should match expected
    // value from Solana wallet").
    #[cfg(all(feature = "bip39", feature = "solana"))]
    #[test]
    fn solana_wallet_abandon_about() {
        let seed = crate::bip39::mnemonic_to_seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        );
        let key = Ed25519ExtendedKey::from_seed(&seed[..])
            .unwrap()
            .derive_path(crate::bip44::solana_path(0).unwrap())
            .unwrap();
        let addr = crate::solana::SolanaKey(key.public_key());
        assert_eq!(
            addr.to_string(),
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
        );
        assert_eq!(key.depth(), 4);
    }

    /// One row of a curve25519 or P-256 vector: the full index, the
    /// parent fingerprint, chain code, private key and serialized public key.
    type FullRow = (u32, &'static str, &'static str, &'static str, &'static str);

    fn check_curve25519(seed: &str, rows: &[FullRow]) {
        let seed = hex::decode(seed).unwrap();
        let mut key = Curve25519ExtendedKey::from_seed(&seed).unwrap();
        for (depth, &(index, fp, cc, private, public)) in rows.iter().enumerate() {
            if depth > 0 {
                key = key.derive_child(index).unwrap();
                assert_eq!(key.child_number(), index);
            }
            assert_eq!(key.depth() as usize, depth);
            assert_eq!(hex::encode(key.parent_fingerprint()), fp);
            assert_eq!(key.chain_code(), hex32(cc));
            assert_eq!(key.private_key(), &hex32(private));
            assert_eq!(&public[..2], "00");
            assert_eq!(key.public_key(), hex32(&public[2..]));
        }
    }

    fn check_p256(seed: &str, rows: &[FullRow]) {
        let seed = hex::decode(seed).unwrap();
        let mut key = P256ExtendedKey::from_seed(&seed).unwrap();
        for (depth, &(index, fp, cc, private, public)) in rows.iter().enumerate() {
            if depth > 0 {
                key = key.derive_child(index).unwrap();
                assert_eq!(key.child_number(), index);
            }
            assert_eq!(key.depth() as usize, depth);
            assert_eq!(hex::encode(key.parent_fingerprint()), fp);
            assert_eq!(key.chain_code(), hex32(cc));
            assert_eq!(key.private_key(), &hex32(private));
            assert_eq!(hex::encode(key.public_key()), public);
        }
    }

    // SLIP-0010, "Test vector 1 for curve25519" (slips commit a003124).
    #[test]
    fn curve25519_vector1() {
        check_curve25519(
            "000102030405060708090a0b0c0d0e0f",
            &[
                (
                    0,
                    "00000000",
                    "77997ca3588a1a34f3589279ea2962247abfe5277d52770a44c706378c710768",
                    "d70a59c2e68b836cc4bbe8bcae425169b9e2384f3905091e3d60b890e90cd92c",
                    "005c7289dc9f7f3ea1c8c2de7323b9fb0781f69c9ecd6de4f095ac89a02dc80577",
                ),
                (
                    HARDENED,
                    "6f5a9c0d",
                    "349a3973aad771c628bf1f1b4d5e071f18eff2e492e4aa7972a7e43895d6597f",
                    "cd7630d7513cbe80515f7317cdb9a47ad4a56b63c3f1dc29583ab8d4cc25a9b2",
                    "00cb8be6b256ce509008b43ae0dccd69960ad4f7ff2e2868c1fbc9e19ec3ad544b",
                ),
                (
                    1 | HARDENED,
                    "fde474d7",
                    "2ee5ba14faf2fe9d7ab532451c2be3a0a5375c5e8c44fb31d9ad7edc25cda000",
                    "a95f97cfc1a61dd833b882c89d36a78a030ea6b2fbe3ae2a70e4f1fc9008d6b1",
                    "00e9506455dce2526df42e5e4eb5585eaef712e5f9c6a28bf9fb175d96595ea872",
                ),
                (
                    2 | HARDENED,
                    "6569dde7",
                    "e1897d5a96459ce2a3d294cb2a6a59050ee61255818c50e03ac4263ef17af084",
                    "3d6cce04a9175929da907a90b02176077b9ae050dcef9b959fed978bb2200cdc",
                    "0018f008fcbc6d1cd8b4fe7a9eba00f6570a9da02a9b0005028cb2731b12ee4118",
                ),
                (
                    2 | HARDENED,
                    "1b7cce71",
                    "1cccc84e2737cfe81b51fbe4c97bbdb000f6a76eddffb9ed03108fbff3ff7e4f",
                    "7ae7437efe0a3018999e6f00d72e810ebc50578dbf6728bfa1c7fe73501081a7",
                    "00512e288a8ef4d869620dc4b06bb06ad2524b350dee5a39fcfeb708dbac65c25c",
                ),
                (
                    1000000000 | HARDENED,
                    "de5dcb65",
                    "8ccf15d55b1dda246b0c1bf3e979a471a82524c1bd0c1eaecccf00dde72168bb",
                    "7a59954d387abde3bc703f531f67d659ec2b8a12597ae82824547d7e27991e26",
                    "00a077fcf5af53d210257d44a86eb2031233ac7237da220434ac01a0bebccc1919",
                ),
            ],
        );
    }

    // SLIP-0010, "Test vector 2 for curve25519" (slips commit a003124).
    #[test]
    fn curve25519_vector2() {
        check_curve25519(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
            &[
                (
                    0,
                    "00000000",
                    "b62c0c81a80a0ee16b977abb3677eb47549d0eef090f7a6c2b2010e739875e34",
                    "088491f5b4dfafbe956de471f3db10e02d784bc76050ee3b7c3f11b9706d3730",
                    "0060cc3b40567729af08757e1efe62536dc864a57ec582f98b96f484201a260c7a",
                ),
                (
                    HARDENED,
                    "75edaf13",
                    "341f386e571229e8adc52b82e824532817a31a35ba49ae334424e7228d020eed",
                    "8e73218a1ba5c7b95e94b6e7cf7b37fb6240fb3b2ecd801402a4439da7067ee2",
                    "007992b3f270ef15f266785fffb73246ad7f40d1fe8679b737fed0970d92cc5f39",
                ),
                (
                    2147483647 | HARDENED,
                    "5b26da66",
                    "942cbec088b4ae92e8db9336025e9185fec0985a3da89d7a408bc2a4e18a8134",
                    "29262b215c961bae20274588b33955c36f265c1f626df9feebb51034ce63c19d",
                    "002372feac417c38b833e1aba75f2420278122d698605b995cafc2fed7bb453d41",
                ),
                (
                    1 | HARDENED,
                    "f701c832",
                    "fe02397ae2ca71efe455f470fb23928baf026360a9e9090e21958f6fba9efc30",
                    "a4d2474bd98c5e9ff416f536697b89949627d6d2c384b81a86d29f1136f4c2d1",
                    "00eca4fd0458d3f729b6218eda871b350fa8870a744caf6d30cd84dad2b9dd9c2d",
                ),
                (
                    2147483646 | HARDENED,
                    "6063347b",
                    "b3b49d550e732ee629f4aeb4bf7213c3ae0f239fd10add513253cddbb8efb868",
                    "d3500d9b30529c51d92497eded1d68d29f60c630c45c61a481c185e574c6e5cf",
                    "00edaa3d381a2b02f40a80d69b2ce7ba7c3c4a9421744808857cd48c50d29b5868",
                ),
                (
                    2 | HARDENED,
                    "86bf4fed",
                    "f6ded904046e9758b9388dbf95ea5db837ab98b03b00e4db7009a8e3ac077685",
                    "e20fecd59312b63b37eee27714465aae1caa1c87840abd0d685ea88b3d598fdf",
                    "00aa705de68066e9534a238af35ea77c48016462a8aff358d22eaa6c7d5b034354",
                ),
            ],
        );
    }

    // SLIP-0010, "Test vector 1 for nist256p1" (slips commit a003124).
    #[test]
    fn nist256p1_vector1() {
        check_p256(
            "000102030405060708090a0b0c0d0e0f",
            &[
                (
                    0,
                    "00000000",
                    "beeb672fe4621673f722f38529c07392fecaa61015c80c34f29ce8b41b3cb6ea",
                    "612091aaa12e22dd2abef664f8a01a82cae99ad7441b7ef8110424915c268bc2",
                    "0266874dc6ade47b3ecd096745ca09bcd29638dd52c2c12117b11ed3e458cfa9e8",
                ),
                (
                    HARDENED,
                    "be6105b5",
                    "3460cea53e6a6bb5fb391eeef3237ffd8724bf0a40e94943c98b83825342ee11",
                    "6939694369114c67917a182c59ddb8cafc3004e63ca5d3b84403ba8613debc0c",
                    "0384610f5ecffe8fda089363a41f56a5c7ffc1d81b59a612d0d649b2d22355590c",
                ),
                (
                    1,
                    "9b02312f",
                    "4187afff1aafa8445010097fb99d23aee9f599450c7bd140b6826ac22ba21d0c",
                    "284e9d38d07d21e4e281b645089a94f4cf5a5a81369acf151a1c3a57f18b2129",
                    "03526c63f8d0b4bbbf9c80df553fe66742df4676b241dabefdef67733e070f6844",
                ),
                (
                    2 | HARDENED,
                    "b98005c1",
                    "98c7514f562e64e74170cc3cf304ee1ce54d6b6da4f880f313e8204c2a185318",
                    "694596e8a54f252c960eb771a3c41e7e32496d03b954aeb90f61635b8e092aa7",
                    "0359cf160040778a4b14c5f4d7b76e327ccc8c4a6086dd9451b7482b5a4972dda0",
                ),
                (
                    2,
                    "0e9f3274",
                    "ba96f776a5c3907d7fd48bde5620ee374d4acfd540378476019eab70790c63a0",
                    "5996c37fd3dd2679039b23ed6f70b506c6b56b3cb5e424681fb0fa64caf82aaa",
                    "029f871f4cb9e1c97f9f4de9ccd0d4a2f2a171110c61178f84430062230833ff20",
                ),
                (
                    1000000000,
                    "8b2b5c4b",
                    "b9b7b82d326bb9cb5b5b121066feea4eb93d5241103c9e7a18aad40f1dde8059",
                    "21c4f269ef0a5fd1badf47eeacebeeaa3de22eb8e5b0adcd0f27dd99d34d0119",
                    "02216cd26d31147f72427a453c443ed2cde8a1e53c9cc44e5ddf739725413fe3f4",
                ),
            ],
        );
    }

    // SLIP-0010, "Test vector 2 for nist256p1" (slips commit a003124).
    #[test]
    fn nist256p1_vector2() {
        check_p256(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
            &[
                (
                    0,
                    "00000000",
                    "96cd4465a9644e31528eda3592aa35eb39a9527769ce1855beafc1b81055e75d",
                    "eaa31c2e46ca2962227cf21d73a7ef0ce8b31c756897521eb6c7b39796633357",
                    "02c9e16154474b3ed5b38218bb0463e008f89ee03e62d22fdcc8014beab25b48fa",
                ),
                (
                    0,
                    "607f628f",
                    "84e9c258bb8557a40e0d041115b376dd55eda99c0042ce29e81ebe4efed9b86a",
                    "d7d065f63a62624888500cdb4f88b6d59c2927fee9e6d0cdff9cad555884df6e",
                    "039b6df4bece7b6c81e2adfeea4bcf5c8c8a6e40ea7ffa3cf6e8494c61a1fc82cc",
                ),
                (
                    2147483647 | HARDENED,
                    "946d2a54",
                    "f235b2bc5c04606ca9c30027a84f353acf4e4683edbd11f635d0dcc1cd106ea6",
                    "96d2ec9316746a75e7793684ed01e3d51194d81a42a3276858a5b7376d4b94b9",
                    "02f89c5deb1cae4fedc9905f98ae6cbf6cbab120d8cb85d5bd9a91a72f4c068c76",
                ),
                (
                    1,
                    "218182d8",
                    "7c0b833106235e452eba79d2bdd58d4086e663bc8cc55e9773d2b5eeda313f3b",
                    "974f9096ea6873a915910e82b29d7c338542ccde39d2064d1cc228f371542bbc",
                    "03abe0ad54c97c1d654c1852dfdc32d6d3e487e75fa16f0fd6304b9ceae4220c64",
                ),
                (
                    2147483646 | HARDENED,
                    "931223e4",
                    "5794e616eadaf33413aa309318a26ee0fd5163b70466de7a4512fd4b1a5c9e6a",
                    "da29649bbfaff095cd43819eda9a7be74236539a29094cd8336b07ed8d4eff63",
                    "03cb8cb067d248691808cd6b5a5a06b48e34ebac4d965cba33e6dc46fe13d9b933",
                ),
                (
                    2,
                    "956c4629",
                    "3bfb29ee8ac4484f09db09c2079b520ea5616df7820f071a20320366fbe226a7",
                    "bb0a77ba01cc31d77205d51d08bd313b979a71ef4de9b062f8958297e746bd67",
                    "020ee02e18967237cf62672983b253ee62fa4dd431f8243bfeccdf39dbe181387f",
                ),
            ],
        );
    }

    // SLIP-0010, "Test derivation retry for nist256p1" (slips commit a003124).
    #[test]
    fn nist256p1_derivation_retry() {
        check_p256(
            "000102030405060708090a0b0c0d0e0f",
            &[
                (
                    0,
                    "00000000",
                    "beeb672fe4621673f722f38529c07392fecaa61015c80c34f29ce8b41b3cb6ea",
                    "612091aaa12e22dd2abef664f8a01a82cae99ad7441b7ef8110424915c268bc2",
                    "0266874dc6ade47b3ecd096745ca09bcd29638dd52c2c12117b11ed3e458cfa9e8",
                ),
                (
                    28578 | HARDENED,
                    "be6105b5",
                    "e94c8ebe30c2250a14713212f6449b20f3329105ea15b652ca5bdfc68f6c65c2",
                    "06f0db126f023755d0b8d86d4591718a5210dd8d024e3e14b6159d63f53aa669",
                    "02519b5554a4872e8c9c1c847115363051ec43e93400e030ba3c36b52a3e70a5b7",
                ),
                (
                    33941,
                    "3e2b7bc6",
                    "9e87fe95031f14736774cd82f25fd885065cb7c358c1edf813c72af535e83071",
                    "092154eed4af83e078ff9b84322015aefe5769e31270f62c3f66c33888335f3a",
                    "0235bfee614c0d5b2cae260000bb1d0d84b270099ad790022c1ae0b2e782efe120",
                ),
            ],
        );
    }

    // SLIP-0010, "Test seed retry for nist256p1" (slips commit a003124).
    #[test]
    fn nist256p1_seed_retry() {
        check_p256(
            "a7305bc8df8d0951f0cb224c0e95d7707cbdf2c6ce7e8d481fec69c7ff5e9446",
            &[(
                0,
                "00000000",
                "7762f9729fed06121fd13f326884c82f59aa95c57ac492ce8c9654e60efd130c",
                "3b8c18469a4634517d6d0b65448f8e6c62091b45540a1743c5846be55d47d88f",
                "0383619fadcde31063d8c5cb00dbfe1713f3e6fa169d8541a798752a1c1ca0cb20",
            )],
        );
    }

    #[test]
    fn curve25519_and_p256_errors() {
        let key = Curve25519ExtendedKey::from_seed(&[1u8; 32]).unwrap();
        assert_eq!(key.derive_child(0).unwrap_err(), Error::InvalidPath);
        assert_eq!(
            Curve25519ExtendedKey::from_seed(&[0u8; 15]).unwrap_err(),
            Error::InvalidLength
        );
        let child = key.derive_child(HARDENED | 3).unwrap();
        let rebuilt = Curve25519ExtendedKey::new(
            *child.private_key(),
            child.chain_code(),
            child.depth(),
            child.parent_fingerprint(),
            child.child_number(),
        )
        .unwrap();
        assert_eq!(rebuilt.public_key(), child.public_key());

        assert_eq!(
            P256ExtendedKey::from_seed(&[0u8; 65]).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            P256ExtendedKey::new([0; 32], [0; 32], 1, [0; 4], 1).unwrap_err(),
            Error::InvalidDerivedKey
        );
        assert_eq!(
            P256ExtendedKey::new([0xff; 32], [0; 32], 1, [0; 4], 1).unwrap_err(),
            Error::InvalidDerivedKey
        );
        let key = P256ExtendedKey::from_seed(&[1u8; 32]).unwrap();
        let path = key.derive_path([HARDENED | 1, 2]).unwrap();
        assert_eq!(
            path.public_key(),
            key.derive_child(HARDENED | 1)
                .unwrap()
                .derive_child(2)
                .unwrap()
                .public_key()
        );
    }

    #[test]
    fn p256_scalar_addition() {
        let n_minus_1 = hex32("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550");
        let mut one = [0u8; 32];
        one[31] = 1;
        let mut two = [0u8; 32];
        two[31] = 2;
        assert_eq!(*add_mod_n(&n_minus_1, &one), [0u8; 32]);
        assert_eq!(*add_mod_n(&n_minus_1, &two), one);
        assert_eq!(*add_mod_n(&n_minus_1, &n_minus_1), {
            let mut v = n_minus_1;
            v[31] -= 1;
            v
        });
        assert!(below_n(&n_minus_1));
        let mut n = n_minus_1;
        n[31] += 1;
        assert!(!below_n(&n));
    }
}
