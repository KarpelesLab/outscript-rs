//! Ethereum and Tron signed messages: EIP-191 (`personal_sign`), EIP-712
//! typed data (`eth_signTypedData_v4`), and Tron's TIP-191
//! (`signMessageV2`) and TIP-712 (`_signTypedData`).
//!
//! # Signed messages (EIP-191, TIP-191)
//!
//! A message is signed by an ECDSA key over the keccak-256 of
//! `"\x19Ethereum Signed Message:\n" || len(message) || message`
//! ([`message_hash`]), the length written in decimal ASCII. This is EIP-191
//! version `0x45`, what `personal_sign`, ethers' `signMessage` and web3's
//! `accounts.sign` do. Tron uses `"\x19TRON Signed Message:\n"` in the same
//! way ([`tron_message_hash`]), as TronWeb's `signMessageV2` and TronLink do.
//! EIP-191 version `0x00`, data for an intended validator, is
//! [`validator_data_hash`]; TronWeb's legacy `trx.sign` of a hex string is
//! [`tron_message_hash_v1`].
//!
//! The signature is 65 bytes, `r || s || v` ([`MessageSignature`]), with
//! `v = 27 + recovery id`, usually shown as `0x`-prefixed hex. Signing uses
//! RFC 6979 nonces and low `s`, so it is deterministic, and gives the
//! signatures ethers, web3, eth-account and TronWeb give.
//!
//! The verifier recovers the signer's address and compares it with the one
//! expected ([`verify_message`], [`verify_tron_message`]). On input, `v` may
//! be 27 or 28 or the bare recovery id (0 or 1), as geth's
//! `personal_ecRecover` and ethers accept them (and 29, 30, 2 or 3 for the
//! recovery ids that RFC 6979 essentially never produces). Like geth's
//! `ecrecover` and ethers' `verifyMessage`, the verifier accepts a high `s`
//! (only transactions need a low one, since EIP-2):
//! [`MessageSignature::is_low_s`] tells, for callers who want to refuse
//! malleable signatures. EIP-2098 compact signatures (64 bytes, the `v`
//! folded into `s`) are read and written by
//! [`MessageSignature::from_compact`] and [`MessageSignature::to_compact`].
//!
//! # Typed data (EIP-712, TIP-712)
//!
//! The digest of typed data is `keccak256(0x19 0x01 || domainSeparator ||
//! hashStruct(message))` ([`typed_data_hash`]). Without a heap, the domain
//! separator comes from an [`Eip712Domain`], and the struct hashes are built
//! field by field with a [`StructHasher`]; the caller writes the type's
//! encoded form (`Mail(Person from,Person to,string contents)Person(...)`).
//!
//! With `serde`, [`TypedData`] reads the JSON form `eth_signTypedData_v4`
//! takes (`types`, `primaryType`, `domain`, `message`) and does the whole
//! encoding: dependent types, arrays, nested structs, every atomic type. Its
//! [`Dialect::Tip712`] reads Tron's form: `T...` (or `41...` hex) addresses
//! and the `trcToken` type.
//!
//! Everything but [`TypedData`] works without allocating; messages are
//! hashed as a stream, so their length is not limited.
//!
#![cfg_attr(feature = "evm", doc = "```")]
#![cfg_attr(not(feature = "evm"), doc = "```ignore")]
//! # use outscript::evmmessage::{sign_message, verify_message};
//! # use outscript::crypto::secp256k1::SecpPrivateKey;
//! let mut secret = [0u8; 32];
//! secret[31] = 1;
//! let key = SecpPrivateKey::from_bytes(&secret).unwrap();
//! let sig = sign_message(&key, b"hello world");
//! let mut hex = [0u8; 132];
//! let n = sig.to_hex_slice(&mut hex).unwrap();
//! let hex = core::str::from_utf8(&hex[..n]).unwrap();
//! let addr = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
//! assert!(verify_message(addr, hex, b"hello world").unwrap());
//! assert!(!verify_message(addr, hex, b"something else").unwrap());
//! ```
//!
//! The module comes with the `evm` feature (Ethereum) or the `tron` feature
//! (Tron); each chain's functions come with its own feature.

use core::fmt;

use purecrypto::hash::{Digest, Keccak256};

#[cfg(feature = "alloc")]
use crate::prelude::*;

use crate::crypto::secp256k1::{SecpPrivateKey, SecpPublicKey, recover_public_key};
use crate::hash::{ether_hash, keccak256_once};
use crate::u256::{I256, U256};

pub use crate::error::Error;

type Result<T> = core::result::Result<T, Error>;

#[cfg(feature = "serde")]
mod typed;
#[cfg(feature = "serde")]
pub use typed::{Dialect, TypedData};

/// The prefix of Ethereum signed messages (EIP-191 version `0x45`).
pub const ETHEREUM_PREFIX: &str = "\x19Ethereum Signed Message:\n";
/// The prefix of Tron signed messages (TIP-191, TronWeb's `signMessageV2`).
pub const TRON_PREFIX: &str = "\x19TRON Signed Message:\n";
/// The fixed header of TronWeb's legacy message signatures (`trx.sign` of a
/// hex string): the TIP-191 prefix with the length always `32`.
pub const TRON_V1_HEADER: &str = "\x19TRON Signed Message:\n32";

/// The digest of a message signed under `prefix`: the keccak-256 of
/// `prefix || len(message) || message`, the length in decimal ASCII.
pub fn message_hash_with_prefix(prefix: &[u8], message: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(prefix);
    let mut digits = [0u8; 20];
    h.update(decimal(message.len() as u64, &mut digits));
    h.update(message);
    h.finalize()
}

/// The decimal digits of `n`, written at the end of `buf`.
fn decimal(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[pos..];
        }
    }
}

/// The digest an Ethereum signed message signs (`personal_sign`):
/// [`message_hash_with_prefix`] with [`ETHEREUM_PREFIX`].
#[cfg(feature = "evm")]
pub fn message_hash(message: &[u8]) -> [u8; 32] {
    message_hash_with_prefix(ETHEREUM_PREFIX.as_bytes(), message)
}

/// The digest a Tron signed message signs (TronWeb's `signMessageV2`):
/// [`message_hash_with_prefix`] with [`TRON_PREFIX`].
#[cfg(feature = "tron")]
pub fn tron_message_hash(message: &[u8]) -> [u8; 32] {
    message_hash_with_prefix(TRON_PREFIX.as_bytes(), message)
}

/// The digest of TronWeb's legacy message signatures (`trx.sign` and
/// `trx.verifyMessage` of a hex string, deprecated for
/// [`tron_message_hash`]): the keccak-256 of [`TRON_V1_HEADER`] and the
/// message, whatever its length. `message` is the decoded bytes of the hex
/// string TronWeb takes.
#[cfg(feature = "tron")]
pub fn tron_message_hash_v1(message: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(TRON_V1_HEADER.as_bytes());
    h.update(message);
    h.finalize()
}

/// The digest of EIP-191 version `0x00`, data with an intended validator:
/// the keccak-256 of `0x19 0x00 || validator || data`.
pub fn validator_data_hash(validator: &[u8; 20], data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(&[0x19, 0x00]);
    h.update(validator);
    h.update(data);
    h.finalize()
}

/// The digest of EIP-712 (and TIP-712) typed data: the keccak-256 of
/// `0x19 0x01 || domain_separator || struct_hash`, the domain separator from
/// [`Eip712Domain::separator`] and the struct hash from a [`StructHasher`].
pub fn typed_data_hash(domain_separator: &[u8; 32], struct_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(&[0x19, 0x01]);
    h.update(domain_separator);
    h.update(struct_hash);
    h.finalize()
}

/// The Ethereum address of a public key: the last 20 bytes of the keccak-256
/// of its uncompressed form. A Tron address is the same bytes behind `0x41`.
pub fn address_of(public_key: &SecpPublicKey) -> [u8; 20] {
    ether_hash(&public_key.serialize_uncompressed())
}

/// Half the order of secp256k1, the largest low `s`.
const HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// A 65-byte message signature: `r`, `s` and `v`.
///
/// `Display` writes it in `0x`-prefixed lowercase hex, as `personal_sign`
/// and `eth_signTypedData_v4` return it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageSignature {
    r: [u8; 32],
    s: [u8; 32],
    recid: u8,
}

impl MessageSignature {
    /// The length of the raw signature.
    pub const LEN: usize = 65;
    /// The length of its hex form, `0x` included.
    pub const HEX_LEN: usize = 2 + 2 * Self::LEN;

    /// Assembles a signature from `r`, `s` and the recovery id, or `None` if
    /// `recid` is above 3.
    pub fn new(r: [u8; 32], s: [u8; 32], recid: u8) -> Option<Self> {
        (recid <= 3).then_some(MessageSignature { r, s, recid })
    }

    /// Signs a digest (from [`message_hash`], [`typed_data_hash`] or any
    /// other) with RFC 6979 and low `s`.
    pub fn sign_hash(key: &SecpPrivateKey, hash: &[u8; 32]) -> Self {
        let (r, s, recid) = key.sign_recoverable(hash);
        MessageSignature { r, s, recid }
    }

    /// Parses the raw 65 bytes `r || s || v`, with `v` 27 or 28 or the bare
    /// recovery id 0 or 1 (or 29, 30, 2, 3). A slice of another length fails
    /// with [`Error::InvalidLength`], another `v` with [`Error::InvalidV`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; 65] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        let recid = match bytes[64] {
            v @ 0..=3 => v,
            v @ 27..=30 => v - 27,
            _ => return Err(Error::InvalidV),
        };
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..64]);
        Ok(MessageSignature { r, s, recid })
    }

    /// Parses the hex form, with or without `0x`, in either case. Text that
    /// is not hex fails with [`Error::InvalidData`], hex of another length
    /// than 65 bytes with [`Error::InvalidLength`].
    pub fn from_hex(text: &str) -> Result<Self> {
        let digits = text.strip_prefix("0x").unwrap_or(text).as_bytes();
        if digits.len() != 2 * Self::LEN {
            return Err(Error::InvalidLength);
        }
        let mut bytes = [0u8; Self::LEN];
        decode_hex(digits, &mut bytes)?;
        Self::from_bytes(&bytes)
    }

    /// Parses an EIP-2098 compact signature: `r`, then `s` with the recovery
    /// id (0 or 1) in its top bit.
    pub fn from_compact(compact: &[u8; 64]) -> Self {
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&compact[..32]);
        s.copy_from_slice(&compact[32..]);
        let recid = s[0] >> 7;
        s[0] &= 0x7f;
        MessageSignature { r, s, recid }
    }

    /// The EIP-2098 compact form, or `None` if it cannot hold the signature:
    /// a high `s`, or a recovery id above 1.
    pub fn to_compact(&self) -> Option<[u8; 64]> {
        if !self.is_low_s() || self.recid > 1 {
            return None;
        }
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.r);
        out[32..].copy_from_slice(&self.s);
        out[32] |= self.recid << 7;
        Some(out)
    }

    /// The raw 65 bytes `r || s || v`, with `v` = 27 + the recovery id.
    pub fn to_bytes(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[..32].copy_from_slice(&self.r);
        out[32..64].copy_from_slice(&self.s);
        out[64] = self.v();
        out
    }

    /// Writes the `0x`-prefixed lowercase hex form ([`HEX_LEN`](Self::HEX_LEN)
    /// ASCII bytes) into `out`, returning its length, or
    /// [`Error::BufferTooSmall`].
    pub fn to_hex_slice(&self, out: &mut [u8]) -> Result<usize> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let out = out.get_mut(..Self::HEX_LEN).ok_or(Error::BufferTooSmall)?;
        out[..2].copy_from_slice(b"0x");
        for (i, b) in self.to_bytes().iter().enumerate() {
            out[2 + 2 * i] = HEX[usize::from(b >> 4)];
            out[3 + 2 * i] = HEX[usize::from(b & 15)];
        }
        Ok(Self::HEX_LEN)
    }

    /// The `0x`-prefixed lowercase hex form.
    #[cfg(feature = "alloc")]
    pub fn to_hex(&self) -> String {
        self.to_string()
    }

    /// `r`, big-endian.
    pub fn r(&self) -> &[u8; 32] {
        &self.r
    }

    /// `s`, big-endian.
    pub fn s(&self) -> &[u8; 32] {
        &self.s
    }

    /// The recovery id, 0..=3 (0 or 1 but for odds of about 2^-127).
    pub fn recid(&self) -> u8 {
        self.recid
    }

    /// `v`: 27 + the recovery id.
    pub fn v(&self) -> u8 {
        27 + self.recid
    }

    /// Whether `s` is in the lower half of the curve order, as signing makes
    /// it and EIP-2 requires of transactions. Verification does not require
    /// it.
    pub fn is_low_s(&self) -> bool {
        self.s <= HALF_ORDER
    }

    /// Recovers the signing key from a digest. Fails with
    /// [`Error::Recovery`] if no key produces this signature (an `r` or `s`
    /// of zero or out of range, or an `r` that is no curve point's x
    /// coordinate).
    pub fn recover_hash(&self, hash: &[u8; 32]) -> Result<SecpPublicKey> {
        recover_public_key(&self.r, &self.s, self.recid, hash).map_err(|_| Error::Recovery)
    }

    /// Recovers the 20-byte address of the signer of a digest.
    pub fn recover_address_hash(&self, hash: &[u8; 32]) -> Result<[u8; 20]> {
        self.recover_hash(hash).map(|key| address_of(&key))
    }

    /// Recovers the address of the signer of an Ethereum signed message.
    #[cfg(feature = "evm")]
    pub fn recover_address(&self, message: &[u8]) -> Result<[u8; 20]> {
        self.recover_address_hash(&message_hash(message))
    }

    /// Recovers the raw (`0x41`-prefixed) address of the signer of a Tron
    /// signed message.
    #[cfg(feature = "tron")]
    pub fn recover_tron_address(&self, message: &[u8]) -> Result<crate::tron::TronAddress> {
        let key = self.recover_hash(&tron_message_hash(message))?;
        Ok(crate::tron::address_from_pubkey(&key))
    }
}

impl fmt::Display for MessageSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; Self::HEX_LEN];
        let n = self.to_hex_slice(&mut buf).map_err(|_| fmt::Error)?;
        f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for MessageSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageSignature({self})")
    }
}

/// Decodes hex digits (either case) into `out`, which is exactly half their
/// length.
fn decode_hex(digits: &[u8], out: &mut [u8]) -> Result<()> {
    debug_assert_eq!(digits.len(), 2 * out.len());
    for (o, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        let (hi, lo) = hex_nibble(pair[0])
            .zip(hex_nibble(pair[1]))
            .ok_or(Error::InvalidData)?;
        *o = (hi << 4) | lo;
    }
    Ok(())
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parses `0x` and 40 hex digits; with `checksum`, mixed case must be a
/// valid EIP-55 checksum ([`Error::BadChecksum`] otherwise). Anything else
/// is an [`Error::InvalidAddress`]. Shared with the typed-data encoder, so
/// it does not depend on the `evm` feature's address codecs.
#[cfg(any(feature = "evm", feature = "serde"))]
fn parse_hex_address(address: &str, checksum: bool) -> Result<[u8; 20]> {
    let digits = address
        .strip_prefix("0x")
        .filter(|d| d.len() == 40)
        .ok_or(Error::InvalidAddress)?
        .as_bytes();
    let mut addr = [0u8; 20];
    decode_hex(digits, &mut addr).map_err(|_| Error::InvalidAddress)?;
    let upper = digits.iter().any(u8::is_ascii_uppercase);
    let lower = digits.iter().any(u8::is_ascii_lowercase);
    if checksum && upper && lower {
        // EIP-55: a letter is upper case where the nibble of the keccak of
        // the lower-case hex is 8 or more
        let mut lower_hex = [0u8; 40];
        for (l, d) in lower_hex.iter_mut().zip(digits) {
            *l = d.to_ascii_lowercase();
        }
        let hash = keccak256_once(&lower_hex);
        for (i, d) in digits.iter().enumerate() {
            let nibble = (hash[i / 2] >> (4 * (1 - i % 2))) & 0xf;
            if d.is_ascii_alphabetic() && d.is_ascii_uppercase() != (nibble >= 8) {
                return Err(Error::BadChecksum);
            }
        }
    }
    Ok(addr)
}

/// Signs an Ethereum message (`personal_sign`).
#[cfg(feature = "evm")]
pub fn sign_message(key: &SecpPrivateKey, message: &[u8]) -> MessageSignature {
    MessageSignature::sign_hash(key, &message_hash(message))
}

/// Verifies a hex Ethereum signed message against a `0x` address, as
/// ethers' `verifyMessage` or geth's `personal_ecRecover` followed by a
/// comparison.
///
/// The address may be all lower case, all upper case or EIP-55 mixed case
/// (whose checksum must hold). Returns `Ok(true)` if the address recovered
/// from the signature is `address`, and `Ok(false)` if another key signed or
/// the message differs. Fails with [`Error::InvalidAddress`] or
/// [`Error::BadChecksum`] for a malformed address, [`Error::InvalidData`],
/// [`Error::InvalidLength`] or [`Error::InvalidV`] for a malformed
/// signature, and [`Error::Recovery`] if no key can be recovered from it.
#[cfg(feature = "evm")]
pub fn verify_message(address: &str, signature: &str, message: &[u8]) -> Result<bool> {
    let signature = MessageSignature::from_hex(signature)?;
    verify_hash(address, &signature, &message_hash(message))
}

/// Verifies a signature of any digest (an Ethereum message's, typed
/// data's...) against a `0x` address. Results and errors are those of
/// [`verify_message`].
#[cfg(feature = "evm")]
pub fn verify_hash(address: &str, signature: &MessageSignature, hash: &[u8; 32]) -> Result<bool> {
    let address = parse_hex_address(address, true)?;
    Ok(signature.recover_address_hash(hash)? == address)
}

/// Signs a Tron message (TronWeb's `signMessageV2`).
#[cfg(feature = "tron")]
pub fn sign_tron_message(key: &SecpPrivateKey, message: &[u8]) -> MessageSignature {
    MessageSignature::sign_hash(key, &tron_message_hash(message))
}

/// Verifies a hex Tron signed message (`signMessageV2`) against a `T...`
/// address, as TronWeb's `verifyMessageV2` followed by a comparison.
///
/// Errors are those of [`verify_message`], with the address errors of
/// [`tron::address_from_str`](crate::tron::address_from_str).
#[cfg(feature = "tron")]
pub fn verify_tron_message(address: &str, signature: &str, message: &[u8]) -> Result<bool> {
    let signature = MessageSignature::from_hex(signature)?;
    verify_tron_hash(address, &signature, &tron_message_hash(message))
}

/// Verifies a signature of any digest against a `T...` address.
#[cfg(feature = "tron")]
pub fn verify_tron_hash(
    address: &str,
    signature: &MessageSignature,
    hash: &[u8; 32],
) -> Result<bool> {
    let address = crate::tron::address_from_str(address)?;
    Ok(signature.recover_address_hash(hash)? == address[1..])
}

/// An EIP-712 domain: the fields of the `EIP712Domain` struct, each
/// optional. Only the fields that are set are part of the type, in the
/// order of the standard: `name`, `version`, `chainId`,
/// `verifyingContract`, `salt`.
///
/// ```
/// # use outscript::evmmessage::Eip712Domain;
/// # use outscript::U256;
/// let domain = Eip712Domain::new()
///     .with_name("Ether Mail")
///     .with_version("1")
///     .with_chain_id(U256::ONE)
///     .with_verifying_contract([0xcc; 20]);
/// let mut buf = [0u8; 128];
/// let n = domain.encode_type(&mut buf).unwrap();
/// assert_eq!(
///     &buf[..n],
///     b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
/// );
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Eip712Domain<'a> {
    /// The name of the signing domain (the dapp or protocol).
    pub name: Option<&'a str>,
    /// The version of the signing domain.
    pub version: Option<&'a str>,
    /// The chain id (for Tron, `block.chainid & 0xffffffff`: 728126428 on
    /// mainnet).
    pub chain_id: Option<U256>,
    /// The address of the contract that verifies the signature.
    pub verifying_contract: Option<[u8; 20]>,
    /// A disambiguating salt.
    pub salt: Option<[u8; 32]>,
}

impl<'a> Eip712Domain<'a> {
    /// The longest encoded type: every field set.
    pub const MAX_TYPE_LEN: usize =
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
            .len();

    /// A domain with no field set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the name.
    pub fn with_name(mut self, name: &'a str) -> Self {
        self.name = Some(name);
        self
    }

    /// Sets the version.
    pub fn with_version(mut self, version: &'a str) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets the chain id.
    pub fn with_chain_id(mut self, chain_id: U256) -> Self {
        self.chain_id = Some(chain_id);
        self
    }

    /// Sets the verifying contract.
    pub fn with_verifying_contract(mut self, address: [u8; 20]) -> Self {
        self.verifying_contract = Some(address);
        self
    }

    /// Sets the salt.
    pub fn with_salt(mut self, salt: [u8; 32]) -> Self {
        self.salt = Some(salt);
        self
    }

    /// The type's members that are set, as `(type, name)` pairs.
    fn members(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        [
            (self.name.is_some(), "string", "name"),
            (self.version.is_some(), "string", "version"),
            (self.chain_id.is_some(), "uint256", "chainId"),
            (
                self.verifying_contract.is_some(),
                "address",
                "verifyingContract",
            ),
            (self.salt.is_some(), "bytes32", "salt"),
        ]
        .into_iter()
        .filter(|m| m.0)
        .map(|(_, ty, name)| (ty, name))
    }

    /// Writes the encoded type, `EIP712Domain(string name,...)`, into `out`
    /// ([`MAX_TYPE_LEN`](Self::MAX_TYPE_LEN) bytes suffice), returning its
    /// length, or [`Error::BufferTooSmall`].
    pub fn encode_type(&self, out: &mut [u8]) -> Result<usize> {
        let mut n = 0;
        let mut put = |s: &str| -> Result<()> {
            let dst = out.get_mut(n..n + s.len()).ok_or(Error::BufferTooSmall)?;
            dst.copy_from_slice(s.as_bytes());
            n += s.len();
            Ok(())
        };
        put("EIP712Domain(")?;
        for (i, (ty, name)) in self.members().enumerate() {
            if i > 0 {
                put(",")?;
            }
            put(ty)?;
            put(" ")?;
            put(name)?;
        }
        put(")")?;
        Ok(n)
    }

    /// The domain separator: the struct hash of the domain.
    pub fn separator(&self) -> [u8; 32] {
        let mut buf = [0u8; Self::MAX_TYPE_LEN];
        let n = self
            .encode_type(&mut buf)
            .expect("MAX_TYPE_LEN fits every domain type");
        let mut h = StructHasher::from_type_hash(&keccak256_once(&buf[..n]));
        if let Some(name) = self.name {
            h.string(name);
        }
        if let Some(version) = self.version {
            h.string(version);
        }
        if let Some(chain_id) = self.chain_id {
            h.uint(chain_id);
        }
        if let Some(address) = self.verifying_contract {
            h.address(&address);
        }
        if let Some(salt) = self.salt {
            h.word(&salt);
        }
        h.finish()
    }
}

/// Builds an EIP-712 struct hash, `keccak256(typeHash || encodeData)`, one
/// member at a time, without a heap; or (from [`StructHasher::array`]) the
/// hash of an array, the keccak-256 of its encoded members.
///
/// Each member is a 32-byte word: atomic values are encoded in place,
/// `bytes` and `string` are hashed, nested structs and arrays are their
/// hashes (from another `StructHasher`) given to [`word`](Self::word).
///
/// ```
/// # use outscript::evmmessage::{Eip712Domain, StructHasher, typed_data_hash};
/// # use outscript::U256;
/// // the Mail example of EIP-712
/// const PERSON: &str = "Person(string name,address wallet)";
/// let person = |name: &str, wallet: [u8; 20]| {
///     let mut h = StructHasher::new(PERSON);
///     h.string(name).address(&wallet);
///     h.finish()
/// };
/// let cow = [0xCD, 0x2a, 0x3d, 0x9F, 0x93, 0x8E, 0x13, 0xCD, 0x94, 0x7E,
///            0xc0, 0x5A, 0xbC, 0x7F, 0xE7, 0x34, 0xDf, 0x8D, 0xD8, 0x26];
/// let mut mail = StructHasher::new(
///     "Mail(Person from,Person to,string contents)Person(string name,address wallet)",
/// );
/// mail.word(&person("Cow", cow))
///     .word(&person("Bob", [0xbb; 20]))
///     .string("Hello, Bob!");
/// let domain = Eip712Domain::new()
///     .with_name("Ether Mail")
///     .with_version("1")
///     .with_chain_id(U256::ONE)
///     .with_verifying_contract([0xcc; 20]);
/// let digest = typed_data_hash(&domain.separator(), &mail.finish());
/// assert_eq!(digest[..4], [0xbe, 0x60, 0x9a, 0xee]);
/// ```
#[derive(Clone)]
pub struct StructHasher {
    h: Keccak256,
}

impl StructHasher {
    /// A struct of the given encoded type (`Name(type member,...)` followed
    /// by the referenced struct types, sorted by name).
    pub fn new(encoded_type: &str) -> Self {
        Self::from_type_hash(&keccak256_once(encoded_type.as_bytes()))
    }

    /// A struct whose type hash, the keccak-256 of its encoded type, is
    /// already known.
    pub fn from_type_hash(type_hash: &[u8; 32]) -> Self {
        let mut h = Keccak256::new();
        h.update(type_hash);
        StructHasher { h }
    }

    /// An array: the words of its members, without a type hash.
    pub fn array() -> Self {
        StructHasher {
            h: Keccak256::new(),
        }
    }

    /// An encoded word as is: a nested struct's or an array's hash, or any
    /// 32-byte value already encoded.
    pub fn word(&mut self, word: &[u8; 32]) -> &mut Self {
        self.h.update(word);
        self
    }

    /// A `uint<N>` (the caller checks that it fits `N` bits).
    pub fn uint(&mut self, value: U256) -> &mut Self {
        self.word(&value.to_be_bytes())
    }

    /// An `int<N>`, in two's complement (the caller checks that it fits `N`
    /// bits).
    pub fn int(&mut self, value: I256) -> &mut Self {
        self.word(&value.to_be_bytes())
    }

    /// An `address`, left-padded with zeros.
    pub fn address(&mut self, address: &[u8; 20]) -> &mut Self {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(address);
        self.word(&w)
    }

    /// A `bool`: 1 or 0.
    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.uint(U256::from(value))
    }

    /// A `bytes<N>`, right-padded with zeros. `N` must be 1 to 32.
    pub fn fixed_bytes<const N: usize>(&mut self, value: &[u8; N]) -> &mut Self {
        const { assert!(N >= 1 && N <= 32, "bytesN has 1 to 32 bytes") };
        let mut w = [0u8; 32];
        w[..N].copy_from_slice(value);
        self.word(&w)
    }

    /// A dynamic `bytes`: its keccak-256.
    pub fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.word(&keccak256_once(value))
    }

    /// A `string`: the keccak-256 of its UTF-8 bytes.
    pub fn string(&mut self, value: &str) -> &mut Self {
        self.bytes(value.as_bytes())
    }

    /// The struct (or array) hash.
    pub fn finish(self) -> [u8; 32] {
        self.h.finalize()
    }
}

impl fmt::Debug for StructHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StructHasher { .. }")
    }
}

#[cfg(test)]
mod tests;
