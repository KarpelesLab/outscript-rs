//! XRP Ledger: addresses, keys, amounts and (with `alloc`) transactions.
//!
//! - Accounts are the RIPEMD-160 of the SHA-256 of a 33-byte public key: a
//!   compressed secp256k1 key, or an Ed25519 key behind an `0xED` byte
//!   ([`account_id`]). Classic `r...` addresses are base58check over the
//!   XRPL alphabet ([`ALPHABET`]) with version byte 0
//!   ([`address_to_slice`], [`address_from_str`]); X-addresses (XLS-5d)
//!   fold a destination tag and the network kind into the address
//!   ([`XAddress`]).
//! - Family seeds (`s...` and `sEd...`, [`XrpSeed`]) derive keys the way
//!   rippled and `ripple-keypairs` do ([`XrpPrivateKey::from_seed`]): for
//!   secp256k1, the root key of the "family generator" and the key of
//!   account 0 under it; for Ed25519, the SHA-512Half of the seed.
//! - [`XrpPrivateKey::sign`] and [`verify`] are `ripple-keypairs`' `sign`
//!   and `verify`: secp256k1 signs the SHA-512Half of the message (DER,
//!   low-S), Ed25519 signs the message itself.
//! - Amounts ([`XrpAmount`]): XRP drops, issued currencies (the 64-bit
//!   mantissa/exponent encoding, [`IouValue`]; 3-letter and 160-bit
//!   [`Currency`] codes) and MPT amounts.
//! - With `alloc`, `XrpTx`: transactions in rippled's canonical binary
//!   form, with their signing data and hashes, single and multi-signing,
//!   and (with `serde`) their `tx_json` form (where X-addresses are read in
//!   `Account` and `Destination`, their tags moved to `SourceTag` and
//!   `DestinationTag` as ripple-binary-codec does). The types: payments
//!   (`Payment`, checks, escrows, payment channels), the DEX (`OfferCreate`,
//!   `OfferCancel`), account setup (`AccountSet`, `TrustSet`,
//!   `SetRegularKey`, `SignerListSet`, `AccountDelete`, `TicketCreate`,
//!   `DepositPreauth`), NFTs, AMMs, MPTs and the cross-chain bridge
//!   (XLS-38 `XChain*`) types; each refuses fields its type does not have.
//!
//! None of this needs a heap but the transactions.
//!
//! ```
//! use outscript::xrp::{XrpPrivateKey, XrpSeed, address_to_slice};
//!
//! let seed: XrpSeed = "sp5fghtJtpUorTwvof1NpDXAzNwf5".parse()?;
//! let key = XrpPrivateKey::from_seed(&seed)?;
//! let mut buf = [0u8; outscript::xrp::ADDRESS_MAX_LEN];
//! let n = address_to_slice(&key.account_id(), &mut buf)?;
//! assert_eq!(&buf[..n], b"rU6K7V3Po4snVhBBaU29sesqs2qTQJWDw1");
//! # Ok::<(), outscript::Error>(())
//! ```

use core::fmt;
use core::str::FromStr;

use purecrypto::ec::secp256k1::Scalar;
use purecrypto::hash::{Digest, Sha512};
use purecrypto::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;
use crate::base58;
use crate::crypto::ed25519;
use crate::crypto::secp256k1::{
    SecpPrivateKey, SecpPublicKey, is_over_half_order, parse_der_signature,
};
use crate::hash::{dsha256, hash160};

mod amount;
#[cfg(feature = "alloc")]
mod body;
#[cfg(feature = "serde")]
mod json;
#[cfg(test)]
mod tests;
#[cfg(feature = "alloc")]
mod tx;

pub use amount::{Currency, IouValue, IssuedAmount, MAX_DROPS, MptAmount, XrpAmount, XrpIssue};
#[cfg(feature = "alloc")]
pub use body::{
    XrpAccountDelete, XrpAccountSet, XrpAmmBid, XrpAmmCreate, XrpAmmDeposit, XrpAmmVote,
    XrpAmmWithdraw, XrpCheckCancel, XrpCheckCash, XrpCheckCreate, XrpCredential, XrpDepositPreauth,
    XrpEscrowCancel, XrpEscrowCreate, XrpEscrowFinish, XrpMpTokenAuthorize,
    XrpMpTokenIssuanceCreate, XrpMpTokenIssuanceDestroy, XrpMpTokenIssuanceSet,
    XrpNfTokenAcceptOffer, XrpNfTokenBurn, XrpNfTokenCancelOffer, XrpNfTokenCreateOffer,
    XrpNfTokenMint, XrpOfferCancel, XrpOfferCreate, XrpPayment, XrpPaymentChannelClaim,
    XrpPaymentChannelCreate, XrpPaymentChannelFund, XrpSetRegularKey, XrpSignerEntry,
    XrpSignerListSet, XrpTicketCreate, XrpTrustSet, XrpTxBody, XrpXChainAccountCreateCommit,
    XrpXChainAddAccountCreateAttestation, XrpXChainAddClaimAttestation, XrpXChainBridge,
    XrpXChainClaim, XrpXChainCommit, XrpXChainCreateBridge, XrpXChainCreateClaimId,
    XrpXChainModifyBridge,
};
#[cfg(feature = "alloc")]
pub use tx::{XrpMemo, XrpPathStep, XrpSigner, XrpTx};

/// The XRPL base58 alphabet.
pub const ALPHABET: &[u8; 58] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
const BTC_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// A 20-byte account ID: the RIPEMD-160 of the SHA-256 of a public key.
pub type AccountId = [u8; 20];

/// The longest classic (`r...`) address: [`address_to_slice`] never writes
/// more.
pub const ADDRESS_MAX_LEN: usize = 35;
/// The length of an X-address.
pub const X_ADDRESS_LEN: usize = 47;
/// The longest seed text (`sEd...` seeds are 31 characters, `s...` ones 29).
pub const SEED_MAX_LEN: usize = 31;

/// The prefix of the data a single signature covers (`STX\0`).
pub const PREFIX_TX_SIGN: [u8; 4] = *b"STX\0";
/// The prefix of the data a multi-signature covers (`SMT\0`); the signer's
/// account ID follows the transaction.
pub const PREFIX_TX_MULTISIGN: [u8; 4] = *b"SMT\0";
/// The prefix of a transaction ID (`TXN\0`).
pub const PREFIX_TX_ID: [u8; 4] = *b"TXN\0";

/// The longest base58check payload read here (an X-address).
const MAX_PAYLOAD: usize = 31;
/// The longest base58 text read here.
const MAX_TEXT: usize = 64;

/// The first half (32 bytes) of the SHA-512 of the concatenated `parts`, the
/// XRPL's hash.
pub fn sha512_half(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    let full = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// Base58check over the XRPL alphabet: `parts` (at most [`MAX_PAYLOAD`]
/// bytes in all) and a 4-byte double-SHA-256 checksum.
fn encode_check(parts: &[&[u8]], out: &mut [u8]) -> Result<usize, Error> {
    let mut buf = [0u8; MAX_PAYLOAD + 4];
    let mut n = 0;
    for p in parts {
        buf[n..n + p.len()].copy_from_slice(p);
        n += p.len();
    }
    let sum = dsha256(&buf[..n]);
    buf[n..n + 4].copy_from_slice(&sum[..4]);
    n += 4;
    let len = base58::encode_to_slice(&buf[..n], out).map_err(|_| Error::BufferTooSmall)?;
    for c in &mut out[..len] {
        let i = BTC_ALPHABET
            .iter()
            .position(|b| b == c)
            .expect("base58 output");
        *c = ALPHABET[i];
    }
    Ok(len)
}

/// Decodes XRPL base58check text into `out`, checking the checksum, and
/// returns the payload length.
fn decode_check(s: &str, out: &mut [u8; MAX_PAYLOAD]) -> Result<usize, Error> {
    let s = s.as_bytes();
    if s.len() > MAX_TEXT {
        return Err(Error::InvalidLength);
    }
    let mut text = [0u8; MAX_TEXT];
    for (t, c) in text.iter_mut().zip(s) {
        let i = ALPHABET
            .iter()
            .position(|a| a == c)
            .ok_or(Error::InvalidAddress)?;
        *t = BTC_ALPHABET[i];
    }
    let text = core::str::from_utf8(&text[..s.len()]).expect("ASCII");
    let mut buf = [0u8; MAX_PAYLOAD + 4];
    let n = base58::decode_to_slice(text, &mut buf).map_err(|e| match e {
        base58::Error::BufferTooSmall => Error::InvalidLength,
        _ => Error::InvalidAddress,
    })?;
    if n < 5 {
        return Err(Error::InvalidLength);
    }
    let (payload, sum) = buf[..n].split_at(n - 4);
    if dsha256(payload)[..4] != *sum {
        return Err(Error::BadChecksum);
    }
    out[..n - 4].copy_from_slice(payload);
    Ok(n - 4)
}

/// The account ID of a public key (33 bytes: compressed secp256k1, or
/// `0xED` and an Ed25519 key). The key is hashed as given.
pub fn account_id(public_key: &[u8]) -> AccountId {
    hash160(public_key)
}

/// Writes the classic `r...` address of an account into `out`
/// ([`ADDRESS_MAX_LEN`] bytes suffice), returning its length.
pub fn address_to_slice(account: &AccountId, out: &mut [u8]) -> Result<usize, Error> {
    encode_check(&[&[0], account], out)
}

/// The classic `r...` address of an account.
#[cfg(feature = "alloc")]
pub fn address_to_string(account: &AccountId) -> crate::prelude::String {
    let mut buf = [0u8; ADDRESS_MAX_LEN];
    let n = address_to_slice(account, &mut buf).expect("buffer sized for an address");
    crate::prelude::String::from_utf8(buf[..n].to_vec()).expect("base58 is ASCII")
}

/// Decodes a classic `r...` address into its account ID.
pub fn address_from_str(address: &str) -> Result<AccountId, Error> {
    let mut buf = [0u8; MAX_PAYLOAD];
    let n = decode_check(address, &mut buf)?;
    if n != 21 {
        return Err(Error::InvalidLength);
    }
    if buf[0] != 0 {
        return Err(Error::UnsupportedAddressVersion(buf[0]));
    }
    Ok(buf[1..21].try_into().expect("20 bytes"))
}

/// An X-address (XLS-5d): an account, an optional destination tag and
/// whether it is for a test network. The text form starts with `X` on the
/// main network and `T` on test networks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct XAddress {
    /// The account.
    pub account: AccountId,
    /// The destination tag, if any.
    pub tag: Option<u32>,
    /// A test-network address (`T...`) rather than a main-network one.
    pub test: bool,
}

const X_PREFIX_MAIN: [u8; 2] = [0x05, 0x44];
const X_PREFIX_TEST: [u8; 2] = [0x04, 0x93];

impl XAddress {
    /// An X-address.
    pub fn new(account: AccountId, tag: Option<u32>, test: bool) -> Self {
        XAddress { account, tag, test }
    }

    /// Writes the address into `out` ([`X_ADDRESS_LEN`] bytes suffice),
    /// returning its length.
    pub fn to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        let prefix = if self.test {
            X_PREFIX_TEST
        } else {
            X_PREFIX_MAIN
        };
        let mut tail = [0u8; 9];
        if let Some(tag) = self.tag {
            tail[0] = 1;
            tail[1..5].copy_from_slice(&tag.to_le_bytes());
        }
        encode_check(&[&prefix, &self.account, &tail], out)
    }
}

impl FromStr for XAddress {
    type Err = Error;

    /// Decodes an X-address. 64-bit tags (flag 2) are refused, as are
    /// non-zero bytes where no tag is.
    fn from_str(s: &str) -> Result<Self, Error> {
        let mut buf = [0u8; MAX_PAYLOAD];
        let n = decode_check(s, &mut buf)?;
        if n != 31 {
            return Err(Error::InvalidLength);
        }
        let test = match [buf[0], buf[1]] {
            X_PREFIX_MAIN => false,
            X_PREFIX_TEST => true,
            _ => return Err(Error::UnsupportedAddressVersion(buf[0])),
        };
        let account: AccountId = buf[2..22].try_into().expect("20 bytes");
        let tag = match buf[22] {
            0 if buf[23..31].iter().all(|&b| b == 0) => None,
            1 if buf[27..31].iter().all(|&b| b == 0) => {
                Some(u32::from_le_bytes(buf[23..27].try_into().expect("4 bytes")))
            }
            _ => return Err(Error::InvalidAddress),
        };
        Ok(XAddress { account, tag, test })
    }
}

impl fmt::Display for XAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; X_ADDRESS_LEN + 2];
        let n = self.to_slice(&mut buf).map_err(|_| fmt::Error)?;
        f.write_str(core::str::from_utf8(&buf[..n]).expect("ASCII"))
    }
}

/// The signature scheme of a seed or key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyType {
    /// ECDSA on secp256k1.
    Secp256k1,
    /// Ed25519.
    Ed25519,
}

const SEED_PREFIX_SECP: [u8; 1] = [0x21];
const SEED_PREFIX_ED25519: [u8; 3] = [0x01, 0xe1, 0x4b];

/// A family seed: 16 bytes of entropy and the key type it derives. Its text
/// form starts with `s` (secp256k1) or `sEd` (Ed25519). The entropy is wiped
/// when the seed is dropped.
#[derive(Clone)]
pub struct XrpSeed {
    entropy: [u8; 16],
    key_type: KeyType,
}

impl Zeroize for XrpSeed {
    fn zeroize(&mut self) {
        self.entropy.zeroize();
    }
}

impl Drop for XrpSeed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for XrpSeed {}

impl fmt::Debug for XrpSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XrpSeed")
            .field("key_type", &self.key_type)
            .finish_non_exhaustive()
    }
}

impl XrpSeed {
    /// A seed from its entropy.
    pub fn new(entropy: &[u8; 16], key_type: KeyType) -> Self {
        XrpSeed {
            entropy: *entropy,
            key_type,
        }
    }

    /// The 16 bytes of entropy.
    pub fn entropy(&self) -> &[u8; 16] {
        &self.entropy
    }

    /// The key type the seed derives.
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// Writes the text form into `out` ([`SEED_MAX_LEN`] bytes suffice),
    /// returning its length.
    pub fn to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        match self.key_type {
            KeyType::Secp256k1 => encode_check(&[&SEED_PREFIX_SECP, &self.entropy], out),
            KeyType::Ed25519 => encode_check(&[&SEED_PREFIX_ED25519, &self.entropy], out),
        }
    }
}

impl FromStr for XrpSeed {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let mut buf = Zeroizing::new([0u8; MAX_PAYLOAD]);
        let n = decode_check(s, &mut buf)?;
        let (key_type, entropy) = match n {
            17 if buf[0] == SEED_PREFIX_SECP[0] => (KeyType::Secp256k1, &buf[1..17]),
            19 if buf[..3] == SEED_PREFIX_ED25519 => (KeyType::Ed25519, &buf[3..19]),
            17 | 19 => return Err(Error::UnsupportedAddressVersion(buf[0])),
            _ => return Err(Error::InvalidLength),
        };
        Ok(XrpSeed::new(
            entropy.try_into().expect("16 bytes"),
            key_type,
        ))
    }
}

/// The first SHA-512Half of `bytes || [discriminator] || i` (big-endian
/// u32s) that is a valid secp256k1 secret, for `i = 0, 1, ...`: rippled's
/// `deriveScalar`.
fn derive_scalar(bytes: &[u8], discriminator: Option<u32>) -> Scalar {
    for i in 0u32..=u32::MAX {
        let mut h = Sha512::new();
        h.update(bytes);
        if let Some(d) = discriminator {
            h.update(&d.to_be_bytes());
        }
        h.update(&i.to_be_bytes());
        let mut full = h.finalize();
        let mut half = Zeroizing::new([0u8; 32]);
        half.copy_from_slice(&full[..32]);
        full.zeroize();
        if let Ok(s) = Scalar::from_bytes_be(&half)
            && !bool::from(s.is_zero())
        {
            return s;
        }
    }
    unreachable!("2^32 SHA-512 outputs all out of range")
}

/// The secp256k1 secret of a seed: the root ("validator") key, or the key
/// of account `index` under the family generator.
fn derive_secp256k1(entropy: &[u8; 16], account: Option<u32>) -> Zeroizing<[u8; 32]> {
    let mut root = derive_scalar(entropy, None);
    let secret = match account {
        None => root.to_bytes_be(),
        Some(index) => {
            let root_key = SecpPrivateKey::from_bytes(&root.to_bytes_be()).expect("valid scalar");
            let generator = root_key.public_key().serialize_compressed();
            let mut tweak = derive_scalar(&generator, Some(index));
            let mut sum = root.add(&tweak);
            let out = sum.to_bytes_be();
            tweak.zeroize();
            sum.zeroize();
            out
        }
    };
    root.zeroize();
    Zeroizing::new(secret)
}

#[derive(Clone)]
enum KeyInner {
    Secp256k1 {
        key: SecpPrivateKey,
        secret: Zeroizing<[u8; 32]>,
    },
    Ed25519 {
        seed: Zeroizing<[u8; 32]>,
        public: [u8; 32],
    },
}

/// An XRPL private key, secp256k1 or Ed25519. It wipes itself when dropped.
#[derive(Clone)]
pub struct XrpPrivateKey(KeyInner);

impl fmt::Debug for XrpPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XrpPrivateKey")
            .field("key_type", &self.key_type())
            .finish_non_exhaustive()
    }
}

impl XrpPrivateKey {
    /// The key of a seed, as wallets use it: for secp256k1, account 0 under
    /// the seed's family generator; for Ed25519, the SHA-512Half of the
    /// entropy. This is `ripple-keypairs`' `deriveKeypair(seed)` and
    /// rippled's `wallet_propose`.
    pub fn from_seed(seed: &XrpSeed) -> Result<Self, Error> {
        Self::from_seed_inner(seed, Some(0))
    }

    /// The root key of a seed: for secp256k1, the family generator's own
    /// key (what validators sign with, `deriveKeypair(seed, {validator:
    /// true})`); for Ed25519, the same key as [`from_seed`](Self::from_seed).
    pub fn from_seed_root(seed: &XrpSeed) -> Result<Self, Error> {
        Self::from_seed_inner(seed, None)
    }

    fn from_seed_inner(seed: &XrpSeed, account: Option<u32>) -> Result<Self, Error> {
        match seed.key_type {
            KeyType::Secp256k1 => Self::from_secp256k1(&derive_secp256k1(&seed.entropy, account)),
            KeyType::Ed25519 => Ok(Self::from_ed25519(&Zeroizing::new(sha512_half(&[
                &seed.entropy
            ])))),
        }
    }

    /// A secp256k1 key from its 32-byte secret.
    pub fn from_secp256k1(secret: &[u8; 32]) -> Result<Self, Error> {
        let key = SecpPrivateKey::from_bytes(secret).map_err(|_| Error::InvalidKey)?;
        Ok(XrpPrivateKey(KeyInner::Secp256k1 {
            key,
            secret: Zeroizing::new(*secret),
        }))
    }

    /// An Ed25519 key from its 32-byte secret seed.
    pub fn from_ed25519(seed: &[u8; 32]) -> Self {
        XrpPrivateKey(KeyInner::Ed25519 {
            seed: Zeroizing::new(*seed),
            public: ed25519::public_from_seed(seed),
        })
    }

    /// A key from the 33-byte form of `ripple-keypairs`: `0x00` and a
    /// secp256k1 secret, or `0xED` and an Ed25519 seed.
    pub fn from_bytes(bytes: &[u8; 33]) -> Result<Self, Error> {
        let secret: &[u8; 32] = bytes[1..].try_into().expect("32 bytes");
        match bytes[0] {
            0x00 => Self::from_secp256k1(secret),
            0xed => Ok(Self::from_ed25519(secret)),
            _ => Err(Error::InvalidKey),
        }
    }

    /// The 33-byte form of [`from_bytes`](Self::from_bytes).
    pub fn to_bytes(&self) -> Zeroizing<[u8; 33]> {
        let mut out = Zeroizing::new([0u8; 33]);
        match &self.0 {
            KeyInner::Secp256k1 { secret, .. } => out[1..].copy_from_slice(&secret[..]),
            KeyInner::Ed25519 { seed, .. } => {
                out[0] = 0xed;
                out[1..].copy_from_slice(&seed[..]);
            }
        }
        out
    }

    /// The key type.
    pub fn key_type(&self) -> KeyType {
        match self.0 {
            KeyInner::Secp256k1 { .. } => KeyType::Secp256k1,
            KeyInner::Ed25519 { .. } => KeyType::Ed25519,
        }
    }

    /// The 33-byte public key: compressed secp256k1, or `0xED` and the
    /// Ed25519 key.
    pub fn public_key(&self) -> [u8; 33] {
        match &self.0 {
            KeyInner::Secp256k1 { key, .. } => key.public_key().serialize_compressed(),
            KeyInner::Ed25519 { public, .. } => {
                let mut out = [0xed; 33];
                out[1..].copy_from_slice(public);
                out
            }
        }
    }

    /// The account ID of the key.
    pub fn account_id(&self) -> AccountId {
        account_id(&self.public_key())
    }

    /// Signs `message`: secp256k1 signs its SHA-512Half (RFC 6979, low-S,
    /// DER), Ed25519 the message itself.
    pub fn sign(&self, message: &[u8]) -> XrpSignature {
        let mut sig = XrpSignature {
            bytes: [0; 72],
            len: 0,
        };
        match &self.0 {
            KeyInner::Secp256k1 { key, .. } => {
                let der = key.sign_der(&sha512_half(&[message]));
                sig.bytes[..der.len()].copy_from_slice(&der);
                sig.len = der.len() as u8;
            }
            KeyInner::Ed25519 { seed, .. } => {
                sig.bytes[..64].copy_from_slice(&ed25519::sign(seed, message));
                sig.len = 64;
            }
        }
        sig
    }
}

/// A signature: DER for secp256k1 (at most 72 bytes), 64 bytes for Ed25519.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct XrpSignature {
    bytes: [u8; 72],
    len: u8,
}

impl XrpSignature {
    /// The signature bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl core::ops::Deref for XrpSignature {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for XrpSignature {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for XrpSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XrpSignature(")?;
        for b in self.as_bytes() {
            write!(f, "{b:02X}")?;
        }
        f.write_str(")")
    }
}

/// Verifies a signature made by [`XrpPrivateKey::sign`] (or rippled) over
/// `message`. A secp256k1 signature must be strict DER with a low S, as the
/// ledger requires.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != 33 {
        return false;
    }
    if public_key[0] == 0xed {
        let (Ok(pk), Ok(sig)) = (
            <&[u8; 32]>::try_from(&public_key[1..]),
            <&[u8; 64]>::try_from(signature),
        ) else {
            return false;
        };
        return ed25519::verify(pk, message, sig);
    }
    if public_key[0] != 0x02 && public_key[0] != 0x03 {
        return false;
    }
    let Ok(pk) = SecpPublicKey::from_sec1(public_key) else {
        return false;
    };
    let Ok((r, s)) = parse_der_signature(signature) else {
        return false;
    };
    !is_over_half_order(&s) && pk.verify(&sha512_half(&[message]), &r, &s)
}
