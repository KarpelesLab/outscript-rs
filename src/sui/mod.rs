//! Sui: addresses, `suiprivkey` keys, intent signing and (with `alloc`)
//! BCS transactions.
//!
//! - [`Address`]: BLAKE2b-256 of a signature-scheme flag and a public key
//!   (flag 0 for ed25519, 1 for secp256k1, 2 for secp256r1), written as
//!   `0x` and 64 hex digits. No heap.
//! - [`PrivateKey`]: the SIP-15 `suiprivkey1...` bech32 form of a private
//!   key (flag and 32 secret bytes), and [`derive_ed25519_key`], the
//!   SLIP-10 wallet key at `m/44'/784'/account'/0'/0'`. No heap.
//! - Signing, without a heap: a transaction is signed by the BLAKE2b-256
//!   of the intent `[0, 0, 0]` and its BCS ([`transaction_signing_digest`]),
//!   a personal message by that of the intent `[3, 0, 0]` and the message
//!   as a BCS byte vector ([`personal_message_signing_digest`]); the
//!   [`Signature`] is serialized as `flag || signature || public key`. The
//!   transaction [`Digest`] (its id) is the BLAKE2b-256 of
//!   `"TransactionData::" || bcs`, written in base58.
//! - With `alloc`, `multisig`: multisig signatures (their addresses,
//!   combining and verifying, in the current and the legacy format),
//!   zkLogin, passkey and ML-DSA-65 signatures, all verified, in a
//!   `GenericSignature` of any user signature; and `zklogin`: zkLogin
//!   addresses from OpenID claims, and the proofs' verification against
//!   the providers' RSA keys, which the caller supplies.
//! - With `alloc`, `tx`: `TransactionData` V1, a programmable transaction
//!   (pure and object inputs; `SplitCoins`, `TransferObjects`,
//!   `MergeCoins`, `MoveCall`, `Publish`, `MakeMoveVec` and `Upgrade`),
//!   with its gas data and expiration, encoded and decoded byte for byte.
//!
//! Ed25519 keys sign with [`crypto::ed25519`](crate::crypto::ed25519).
//! Secp256r1 keys sign and verify too (ECDSA over the SHA-256 of the
//! digest, low-S), and secp256k1 ones when the `secp256k1` feature is on
//! (`bitcoin`, `evm`, `tron`, `xrp` and `zcash` enable it); with `bip32`,
//! `derive_ecdsa_key` derives them at `m/54'/784'/account'/0/0` and
//! `m/74'/784'/account'/0/0`.
//!
#![cfg_attr(feature = "alloc", doc = "```")]
#![cfg_attr(not(feature = "alloc"), doc = "```ignore")]
//! use outscript::sui::{self, Address, PrivateKey};
//!
//! // a test vector of the Sui TypeScript SDK
//! let key: PrivateKey = "suiprivkey1qrwsjvr6gwaxmsvxk4cfun99ra8uwxg3c9pl0nhle7xxpe4s80y05ctazer"
//!     .parse()
//!     .unwrap();
//! let address = key.address().unwrap();
//! assert_eq!(
//!     address.to_string(),
//!     "0xa2d14fad60c56049ecf75246a481934691214ce413e6a8ae2fe6834c173a6133"
//! );
//!
//! let tx_bcs = [0u8; 8]; // the BCS of a `TransactionData`
//! let sig = key.sign_transaction(&tx_bcs).unwrap();
//! assert!(sig.verify_transaction(&tx_bcs));
//! assert_eq!(sig.address(), address);
//! let digest = sui::transaction_digest(&tx_bcs);
//! assert_eq!(digest.to_string().parse::<sui::Digest>().unwrap(), digest);
//! ```

use core::fmt;
use core::str::FromStr;

use purecrypto::hash::{Blake2b256, Digest as _};
use purecrypto::zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::Error;
use crate::InlineBytes;
use crate::bcs::{Bcs, Encoder, HashEncoder, Reader};
use crate::crypto::ed25519;
use crate::slip10::Ed25519ExtendedKey;

#[cfg(feature = "alloc")]
pub mod multisig;
mod p256;
#[cfg(feature = "alloc")]
pub mod tx;
#[cfg(feature = "alloc")]
pub mod zklogin;

#[cfg(test)]
mod tests;

/// The SLIP-44 coin type of Sui.
pub const COIN_TYPE: u32 = 784;

/// The bech32 human-readable part of SIP-15 private keys.
pub const PRIVATE_KEY_HRP: &str = "suiprivkey";

/// The length of a `suiprivkey1...` string.
pub const PRIVATE_KEY_STR_LEN: usize = 70;

/// The intent of a transaction signature: scope `TransactionData` (0),
/// version 0, app id Sui (0).
pub const INTENT_TRANSACTION_DATA: [u8; 3] = [0, 0, 0];

/// The intent of a personal message signature: scope `PersonalMessage`
/// (3), version 0, app id Sui (0).
pub const INTENT_PERSONAL_MESSAGE: [u8; 3] = [3, 0, 0];

const HARDENED: u32 = 1 << 31;

// --- addresses ---

/// A Sui address (or object id): 32 bytes, written `0x` and 64 lowercase
/// hex digits.
///
/// Parsing takes 1 to 64 hex digits, with or without `0x`, left-padded
/// with zeros (`0x2` is the Sui framework), as the Sui SDKs normalize
/// addresses.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Address(pub [u8; 32]);

impl Address {
    /// The zero address.
    pub const ZERO: Address = Address([0; 32]);

    /// The address of a small number, such as `0x2` for the Sui framework.
    pub const fn from_u8(n: u8) -> Address {
        let mut a = [0u8; 32];
        a[31] = n;
        Address(a)
    }

    /// The address of a public key: BLAKE2b-256 of `flag || public_key`.
    /// The key must be 32 bytes for ed25519 and 33 (SEC1 compressed) for
    /// secp256k1 and secp256r1, else [`Error::InvalidLength`]; it is not
    /// otherwise checked.
    pub fn from_public_key(scheme: SignatureScheme, public_key: &[u8]) -> Result<Address, Error> {
        if public_key.len() != scheme.public_key_len() {
            return Err(Error::InvalidLength);
        }
        let mut h = Blake2b256::new();
        h.update(&[scheme.flag()]);
        h.update(public_key);
        Ok(Address(h.finalize()))
    }

    /// The address of an ed25519 public key.
    pub fn from_ed25519(public_key: &[u8; 32]) -> Address {
        Self::from_public_key(SignatureScheme::Ed25519, public_key).expect("32 bytes")
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::bcs::fmt_hex_long(f, &self.0)
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({self})")
    }
}

impl FromStr for Address {
    type Err = Error;

    /// 1 to 64 hex digits, with or without `0x`; fails with
    /// [`Error::InvalidAddress`] otherwise.
    fn from_str(s: &str) -> Result<Address, Error> {
        let digits = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s);
        crate::bcs::parse_hex_address_digits(digits).map(Address)
    }
}

impl Bcs for Address {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put(&self.0);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.fixed().map(Address)
    }
}

// --- digests ---

/// A 32-byte digest (a transaction digest or an object digest), written in
/// base58. Its BCS form is a byte vector, so it carries a length byte
/// (`0x20`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// Writes the base58 form into `out` (44 bytes always suffice),
    /// returning its length.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        crate::base58::encode_to_slice(&self.0, out).map_err(|_| Error::BufferTooSmall)
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 44];
        let n = self.encode_to_slice(&mut buf).map_err(|_| fmt::Error)?;
        f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({self})")
    }
}

impl FromStr for Digest {
    type Err = Error;

    /// Base58 of exactly 32 bytes.
    fn from_str(s: &str) -> Result<Digest, Error> {
        let mut buf = [0u8; 64];
        if s.len() > 64 {
            return Err(Error::InvalidLength);
        }
        let n = crate::base58::decode_to_slice(s, &mut buf)?;
        <[u8; 32]>::try_from(&buf[..n])
            .map(Digest)
            .map_err(|_| Error::InvalidLength)
    }
}

impl Bcs for Digest {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put_bytes(&self.0);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        <[u8; 32]>::try_from(r.bytes()?)
            .map(Digest)
            .map_err(|_| Error::InvalidLength)
    }
}

// --- hashing ---

/// The BLAKE2b-256 of `intent || bcs`: what a signature signs.
pub fn intent_digest(intent: [u8; 3], bcs: &[u8]) -> [u8; 32] {
    let mut h = Blake2b256::new();
    h.update(&intent);
    h.update(bcs);
    h.finalize()
}

/// The digest a transaction signature signs: [`intent_digest`] of
/// [`INTENT_TRANSACTION_DATA`] and the BCS of the `TransactionData`.
pub fn transaction_signing_digest(tx_bcs: &[u8]) -> [u8; 32] {
    intent_digest(INTENT_TRANSACTION_DATA, tx_bcs)
}

/// The digest a personal message signature signs: [`intent_digest`] of
/// [`INTENT_PERSONAL_MESSAGE`] and the message as a BCS `vector<u8>`
/// (its ULEB128 length, then the bytes).
pub fn personal_message_signing_digest(message: &[u8]) -> [u8; 32] {
    let mut e = HashEncoder(Blake2b256::new());
    e.put(&INTENT_PERSONAL_MESSAGE);
    e.put_bytes(message);
    e.0.finalize()
}

/// The digest of a transaction, its id: BLAKE2b-256 of
/// `"TransactionData::" || bcs`.
pub fn transaction_digest(tx_bcs: &[u8]) -> Digest {
    let mut h = Blake2b256::new();
    h.update(b"TransactionData::");
    h.update(tx_bcs);
    Digest(h.finalize())
}

// --- keys and signatures ---

/// A signature scheme, with its flag byte.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum SignatureScheme {
    /// Ed25519 (flag 0).
    Ed25519,
    /// ECDSA on secp256k1 (flag 1).
    Secp256k1,
    /// ECDSA on secp256r1 (flag 2).
    Secp256r1,
}

impl SignatureScheme {
    /// The flag byte.
    pub fn flag(self) -> u8 {
        match self {
            SignatureScheme::Ed25519 => 0,
            SignatureScheme::Secp256k1 => 1,
            SignatureScheme::Secp256r1 => 2,
        }
    }

    /// The scheme of a flag byte, or [`Error::UnsupportedKeyType`].
    pub fn from_flag(flag: u8) -> Result<Self, Error> {
        match flag {
            0 => Ok(SignatureScheme::Ed25519),
            1 => Ok(SignatureScheme::Secp256k1),
            2 => Ok(SignatureScheme::Secp256r1),
            _ => Err(Error::UnsupportedKeyType),
        }
    }

    /// The length of a public key: 32 for ed25519, 33 (compressed) for
    /// the ECDSA curves.
    pub fn public_key_len(self) -> usize {
        match self {
            SignatureScheme::Ed25519 => 32,
            SignatureScheme::Secp256k1 | SignatureScheme::Secp256r1 => 33,
        }
    }
}

/// A private key: its scheme and 32 secret bytes (an ed25519 seed or an
/// ECDSA scalar). Its text form is SIP-15's bech32 `suiprivkey1...`, of
/// `flag || secret`.
///
/// The key is wiped when dropped. [`Debug`](fmt::Debug) hides it, but
/// [`Display`](fmt::Display) writes it out.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKey {
    scheme: SignatureScheme,
    secret: [u8; 32],
}

impl Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.secret.zeroize();
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PrivateKey {}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrivateKey({:?}, ..)", self.scheme)
    }
}

impl PrivateKey {
    /// A private key of `scheme`.
    pub fn new(scheme: SignatureScheme, secret: [u8; 32]) -> PrivateKey {
        PrivateKey { scheme, secret }
    }

    /// An ed25519 private key (seed).
    pub fn ed25519(seed: [u8; 32]) -> PrivateKey {
        Self::new(SignatureScheme::Ed25519, seed)
    }

    /// The scheme.
    pub fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// The secret bytes.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// The public key: 32 bytes for ed25519, 33 (compressed) for
    /// secp256k1 and secp256r1. Fails with [`Error::UnsupportedKeyType`]
    /// for secp256k1 without the `secp256k1` feature, and with
    /// [`Error::InvalidKey`] for an invalid ECDSA scalar.
    pub fn public_key(&self) -> Result<InlineBytes<33>, Error> {
        match self.scheme {
            SignatureScheme::Ed25519 => Ok(InlineBytes::from_slice(&ed25519::public_from_seed(
                &self.secret,
            ))
            .expect("32 bytes")),
            #[cfg(feature = "secp256k1")]
            SignatureScheme::Secp256k1 => {
                let k = crate::crypto::secp256k1::SecpPrivateKey::from_bytes(&self.secret)
                    .map_err(|_| Error::InvalidKey)?;
                Ok(InlineBytes::from_slice(&k.public_key().serialize_compressed()).expect("33"))
            }
            SignatureScheme::Secp256r1 => {
                Ok(InlineBytes::from_slice(&p256::public_key(&self.secret)?).expect("33"))
            }
            #[allow(unreachable_patterns)]
            _ => Err(Error::UnsupportedKeyType),
        }
    }

    /// The address of the key (see [`PrivateKey::public_key`] for the
    /// errors).
    pub fn address(&self) -> Result<Address, Error> {
        Address::from_public_key(self.scheme, &self.public_key()?)
    }

    /// Signs a 32-byte intent digest (see [`intent_digest`]).
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<Signature, Error> {
        let public_key = self.public_key()?;
        let signature = match self.scheme {
            SignatureScheme::Ed25519 => ed25519::sign(&self.secret, digest),
            #[cfg(feature = "secp256k1")]
            SignatureScheme::Secp256k1 => {
                let k = crate::crypto::secp256k1::SecpPrivateKey::from_bytes(&self.secret)
                    .map_err(|_| Error::InvalidKey)?;
                let (r, s, _) = k.sign_recoverable(&crate::hash::sha256_once(digest));
                let mut sig = [0u8; 64];
                sig[..32].copy_from_slice(&r);
                sig[32..].copy_from_slice(&s);
                sig
            }
            SignatureScheme::Secp256r1 => p256::sign(&self.secret, digest)?,
            #[allow(unreachable_patterns)]
            _ => return Err(Error::UnsupportedKeyType),
        };
        Signature::new(self.scheme, signature, &public_key)
    }

    /// Signs a transaction, given the BCS of its `TransactionData`.
    pub fn sign_transaction(&self, tx_bcs: &[u8]) -> Result<Signature, Error> {
        self.sign_digest(&transaction_signing_digest(tx_bcs))
    }

    /// Signs a personal message.
    pub fn sign_personal_message(&self, message: &[u8]) -> Result<Signature, Error> {
        self.sign_digest(&personal_message_signing_digest(message))
    }

    /// Writes the `suiprivkey1...` form into `out` (of at least
    /// [`PRIVATE_KEY_STR_LEN`] bytes), returning its length.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut data = [0u8; 33];
        data[0] = self.scheme.flag();
        data[1..].copy_from_slice(&self.secret);
        let r = crate::bech32::encode_to_slice(
            PRIVATE_KEY_HRP,
            &data,
            crate::bech32::Variant::Bech32,
            out,
        );
        data.zeroize();
        Ok(r?)
    }

    /// Decodes a `suiprivkey1...` string: fails with [`Error::InvalidKey`]
    /// for another prefix or a bech32m checksum, with
    /// [`Error::InvalidLength`] unless it holds 33 bytes and with
    /// [`Error::UnsupportedKeyType`] for an unknown flag.
    pub fn decode(s: &str) -> Result<PrivateKey, Error> {
        let mut data = [0u8; 64];
        let r = Self::decode_inner(s, &mut data);
        data.zeroize();
        r
    }

    fn decode_inner(s: &str, data: &mut [u8; 64]) -> Result<PrivateKey, Error> {
        if s.len() > 90 {
            return Err(Error::InvalidLength);
        }
        let (hrp, n, variant) = crate::bech32::decode_to_slice(s, data)?;
        if !hrp.eq_ignore_ascii_case(PRIVATE_KEY_HRP) || variant != crate::bech32::Variant::Bech32 {
            return Err(Error::InvalidKey);
        }
        if n != 33 {
            return Err(Error::InvalidLength);
        }
        let scheme = SignatureScheme::from_flag(data[0])?;
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&data[1..33]);
        Ok(PrivateKey { scheme, secret })
    }
}

impl fmt::Display for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; PRIVATE_KEY_STR_LEN];
        let r = self.encode_to_slice(&mut buf).map_err(|_| fmt::Error);
        let out =
            r.and_then(|n| f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?));
        buf.zeroize();
        out
    }
}

impl FromStr for PrivateKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<PrivateKey, Error> {
        PrivateKey::decode(s)
    }
}

/// Half the secp256k1 group order, rounded down: the largest low `s`.
#[cfg(feature = "secp256k1")]
const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// The wallet derivation path of ECDSA keys: `m/54'/784'/account'/0/0`
/// for secp256k1 and `m/74'/784'/account'/0/0` for secp256r1 (BIP-32, the
/// last two levels not hardened). Fails with [`Error::Overflow`] if
/// `account` is 2^31 or more and with [`Error::UnsupportedKeyType`] for
/// ed25519 (see [`ed25519_derivation_path`]).
pub fn ecdsa_derivation_path(scheme: SignatureScheme, account: u32) -> Result<[u32; 5], Error> {
    let purpose = match scheme {
        SignatureScheme::Secp256k1 => 54,
        SignatureScheme::Secp256r1 => 74,
        _ => return Err(Error::UnsupportedKeyType),
    };
    if account >= HARDENED {
        return Err(Error::Overflow);
    }
    Ok([
        purpose | HARDENED,
        COIN_TYPE | HARDENED,
        account | HARDENED,
        0,
        0,
    ])
}

/// The secp256k1 or secp256r1 wallet key of `account`, as `sui keytool`
/// and the Sui SDKs derive it: BIP-32 (over secp256k1, for both schemes)
/// of [`ecdsa_derivation_path`] from a BIP-39 seed, the derived secret
/// used as the key's scalar. Fails with [`Error::InvalidKey`] in the
/// negligible case of a secp256k1 scalar that is no P-256 one.
#[cfg(feature = "bip32")]
pub fn derive_ecdsa_key(
    bip39_seed: &[u8],
    scheme: SignatureScheme,
    account: u32,
) -> Result<PrivateKey, Error> {
    let path = ecdsa_derivation_path(scheme, account)?;
    let xprv = crate::bip32::ExtendedPrivKey::from_seed(bip39_seed)?.derive_path(path)?;
    let key = PrivateKey::new(scheme, *xprv.private_key().secret_bytes());
    key.public_key()?;
    Ok(key)
}

/// The wallet derivation path `m/44'/784'/account'/0'/0'` of ed25519 keys,
/// every level hardened. Fails with [`Error::Overflow`] if `account` is
/// 2^31 or more.
pub fn ed25519_derivation_path(account: u32) -> Result<[u32; 5], Error> {
    if account >= HARDENED {
        return Err(Error::Overflow);
    }
    Ok([
        44 | HARDENED,
        COIN_TYPE | HARDENED,
        account | HARDENED,
        HARDENED,
        HARDENED,
    ])
}

/// The ed25519 wallet key of `account`: SLIP-10 derivation of
/// `m/44'/784'/account'/0'/0'` from a BIP-39 seed, as the Sui wallets and
/// `sui keytool` derive it. Its
/// [`private_key`](Ed25519ExtendedKey::private_key) goes into
/// [`PrivateKey::ed25519`]. Fails with [`Error::Overflow`] if `account` is
/// 2^31 or more, and with [`Error::InvalidLength`] for a seed of under 16
/// or over 64 bytes.
pub fn derive_ed25519_key(bip39_seed: &[u8], account: u32) -> Result<Ed25519ExtendedKey, Error> {
    let path = ed25519_derivation_path(account)?;
    Ed25519ExtendedKey::from_seed(bip39_seed)?.derive_path(path)
}

/// A serialized user signature: `flag || signature (64 bytes) ||
/// public key`, 97 bytes for ed25519 and 98 for the ECDSA schemes. Its
/// text form (as the Sui RPCs take it) is base64.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Signature {
    scheme: SignatureScheme,
    signature: [u8; 64],
    public_key: InlineBytes<33>,
}

/// The longest serialized [`Signature`].
pub const MAX_SIGNATURE_LEN: usize = 98;

impl Signature {
    /// A signature; fails with [`Error::InvalidLength`] if the public key
    /// does not have the scheme's length.
    pub fn new(
        scheme: SignatureScheme,
        signature: [u8; 64],
        public_key: &[u8],
    ) -> Result<Signature, Error> {
        if public_key.len() != scheme.public_key_len() {
            return Err(Error::InvalidLength);
        }
        Ok(Signature {
            scheme,
            signature,
            public_key: InlineBytes::from_slice(public_key).ok_or(Error::InvalidLength)?,
        })
    }

    /// The scheme.
    pub fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// The 64-byte signature (`r || s` for ECDSA).
    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// The public key.
    pub fn public_key(&self) -> &[u8] {
        self.public_key.as_bytes()
    }

    /// The address of the signing key.
    pub fn address(&self) -> Address {
        Address::from_public_key(self.scheme, self.public_key()).expect("length checked")
    }

    /// The serialized form, `flag || signature || public key`.
    pub fn to_bytes(&self) -> InlineBytes<MAX_SIGNATURE_LEN> {
        let mut out = InlineBytes::new();
        out.push(self.scheme.flag()).expect("fits");
        out.extend_from_slice(&self.signature).expect("fits");
        out.extend_from_slice(self.public_key()).expect("fits");
        out
    }

    /// Parses the serialized form; fails with
    /// [`Error::UnsupportedKeyType`] for another flag (multisig, zkLogin,
    /// passkey) and with [`Error::InvalidLength`] for the wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Signature, Error> {
        let (&flag, rest) = bytes.split_first().ok_or(Error::InvalidLength)?;
        let scheme = SignatureScheme::from_flag(flag)?;
        if rest.len() != 64 + scheme.public_key_len() {
            return Err(Error::InvalidLength);
        }
        let (sig, pk) = rest.split_at(64);
        Signature::new(scheme, sig.try_into().expect("64"), pk)
    }

    /// Whether this verifies for a 32-byte intent digest (ECDSA signatures
    /// sign its SHA-256, and must have a low `s`). Always `false` for
    /// secp256k1 without the `secp256k1` feature.
    pub fn verify_digest(&self, digest: &[u8; 32]) -> bool {
        match self.scheme {
            SignatureScheme::Ed25519 => {
                let pk: &[u8; 32] = self.public_key().try_into().expect("32");
                ed25519::verify(pk, digest, &self.signature)
            }
            #[cfg(feature = "secp256k1")]
            SignatureScheme::Secp256k1 => {
                let Ok(pk) = crate::crypto::secp256k1::SecpPublicKey::from_sec1(self.public_key())
                else {
                    return false;
                };
                let r: &[u8; 32] = self.signature[..32].try_into().expect("32");
                let s: &[u8; 32] = self.signature[32..].try_into().expect("32");
                s <= &SECP256K1_HALF_N && pk.verify(&crate::hash::sha256_once(digest), r, s)
            }
            SignatureScheme::Secp256r1 => p256::verify(self.public_key(), digest, &self.signature),
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// Whether this is a signature of the transaction whose
    /// `TransactionData` BCS is `tx_bcs`.
    pub fn verify_transaction(&self, tx_bcs: &[u8]) -> bool {
        self.verify_digest(&transaction_signing_digest(tx_bcs))
    }

    /// Whether this is a signature of the personal message.
    pub fn verify_personal_message(&self, message: &[u8]) -> bool {
        self.verify_digest(&personal_message_signing_digest(message))
    }
}

impl fmt::Display for Signature {
    /// The base64 of the serialized form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; crate::base64::encoded_len(MAX_SIGNATURE_LEN)];
        let n = crate::base64::encode_to_slice(self.to_bytes().as_bytes(), &mut buf)
            .map_err(|_| fmt::Error)?;
        f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?)
    }
}

impl FromStr for Signature {
    type Err = Error;

    /// The base64 of the serialized form.
    fn from_str(s: &str) -> Result<Signature, Error> {
        if s.len() > crate::base64::encoded_len(MAX_SIGNATURE_LEN) {
            return Err(Error::InvalidLength);
        }
        let mut buf = [0u8; MAX_SIGNATURE_LEN];
        let n = crate::base64::decode_to_slice(s, &mut buf)?;
        Signature::from_bytes(&buf[..n])
    }
}
