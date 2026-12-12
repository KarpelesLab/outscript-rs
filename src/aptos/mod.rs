//! Aptos: AIP-40 addresses, ed25519 keys, transaction signing messages and
//! hashes, and (with `alloc`) BCS transactions.
//!
//! - [`AccountAddress`]: 32 bytes, written as AIP-40 asks: `0x` and 64 hex
//!   digits, or the short form (`0x1`) for the special addresses `0x0` to
//!   `0xf`. An ed25519 account's address is its authentication key,
//!   SHA3-256 of `public key || 0x00` ([`AccountAddress::from_ed25519`]),
//!   or of the `SingleKey` form of the key with scheme `0x02`
//!   ([`AccountAddress::from_single_key_ed25519`]). No heap.
//! - [`PrivateKey`]: an ed25519 key, in the AIP-80 text form
//!   `ed25519-priv-0x...`, and [`derive_ed25519_key`], the SLIP-10 wallet
//!   key at `m/44'/637'/account'/0'/0'`. No heap. With the `secp256k1`
//!   feature, `Secp256k1PrivateKey` (`secp256k1-priv-0x...`, a `SingleKey`
//!   account's key; ECDSA over the SHA3-256 of the message), and with
//!   `bip32`, `derive_secp256k1_key` at `m/44'/637'/account'/0/0`.
//! - Signing: a raw transaction is signed over its signing message,
//!   `SHA3-256("APTOS::RawTransaction") || bcs(raw transaction)`
//!   ([`signing_message_to_slice`], no heap); a signed transaction's hash
//!   is `SHA3-256(SHA3-256("APTOS::Transaction") || 0x00 || bcs(signed))`
//!   ([`transaction_hash`], no heap). Multi-agent and fee-payer signers
//!   sign `SHA3-256("APTOS::RawTransactionWithData") || bcs(...)`
//!   ([`raw_transaction_with_data_prefix`]).
//! - With `alloc`, `tx`: `RawTransaction` with entry-function, script,
//!   multisig and versioned (orderless, with a replay-protection nonce)
//!   payloads (and helpers for `0x1::aptos_account::transfer`,
//!   `0x1::primary_fungible_store::transfer` and `0x1::coin::transfer`),
//!   its multi-agent and fee-payer `RawTransactionWithData`, and
//!   `SignedTransaction`, encoded and decoded byte for byte; and `auth`:
//!   every transaction and account authenticator (ed25519, multi-ed25519,
//!   single-key, multi-key, multi-agent, fee payer, account abstraction),
//!   verified as the chain does for ed25519, secp256k1, WebAuthn and
//!   SLH-DSA-SHA2-128s keys; and `keyless`: keyless (OpenID) keys and
//!   signatures, verified against the chain's keyless state (the
//!   providers' RSA keys, the Groth16 verifying key, the configuration),
//!   which the caller supplies.
//!
#![cfg_attr(feature = "alloc", doc = "```")]
#![cfg_attr(not(feature = "alloc"), doc = "```ignore")]
//! use outscript::aptos::{AccountAddress, PrivateKey};
//!
//! // a test vector of the Aptos TypeScript SDK
//! let key: PrivateKey =
//!     "ed25519-priv-0xc5338cd251c22daa8c9c9cc94f498cc8a5c7e1d2e75287a5dda91096fe64efa5"
//!         .parse()
//!         .unwrap();
//! assert_eq!(
//!     key.address().to_string(),
//!     "0x978c213990c4833df71548df7ce49d54c759d6b6d932de22b24d56060b7af2aa"
//! );
//! assert_eq!(AccountAddress::from_u8(1).to_string(), "0x1");
//! ```

use core::fmt;
use core::str::FromStr;

use purecrypto::hash::{Digest as _, Sha3_256};
use purecrypto::zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::Error;
use crate::bcs::{Bcs, Encoder, Reader};
use crate::crypto::ed25519;
use crate::slip10::Ed25519ExtendedKey;

#[cfg(feature = "alloc")]
pub mod auth;
#[cfg(feature = "alloc")]
pub mod keyless;
#[cfg(feature = "alloc")]
pub mod tx;

#[cfg(test)]
mod tests;

/// The SLIP-44 coin type of Aptos.
pub const COIN_TYPE: u32 = 637;

/// The chain id of mainnet.
pub const MAINNET_CHAIN_ID: u8 = 1;
/// The chain id of testnet.
pub const TESTNET_CHAIN_ID: u8 = 2;

/// The salt of a raw transaction's signing message.
pub const RAW_TRANSACTION_SALT: &[u8] = b"APTOS::RawTransaction";
/// The salt of a multi-agent or fee-payer transaction's signing message.
pub const RAW_TRANSACTION_WITH_DATA_SALT: &[u8] = b"APTOS::RawTransactionWithData";
/// The salt of a transaction's hash.
pub const TRANSACTION_SALT: &[u8] = b"APTOS::Transaction";

/// The AIP-80 prefix of ed25519 private keys.
pub const ED25519_PRIVATE_KEY_PREFIX: &str = "ed25519-priv-";
/// The AIP-80 prefix of secp256k1 private keys.
pub const SECP256K1_PRIVATE_KEY_PREFIX: &str = "secp256k1-priv-";

/// The authentication key scheme of a single ed25519 key.
pub const ED25519_SCHEME: u8 = 0;
/// The authentication key scheme of a `SingleKey` (any one key).
pub const SINGLE_KEY_SCHEME: u8 = 2;

const HARDENED: u32 = 1 << 31;

// --- addresses ---

/// An Aptos account address: 32 bytes.
///
/// [`Display`](fmt::Display) follows AIP-40: the special addresses `0x0`
/// to `0xf` in their short form, every other one as `0x` and 64 lowercase
/// hex digits ([`AccountAddress::long`] always writes the long form).
/// [`FromStr`] is relaxed, like the SDKs' `fromString`: 1 to 64 hex digits,
/// with or without `0x`, left-padded with zeros; [`from_str_strict`]
/// takes only the AIP-40 forms.
///
/// [`from_str_strict`]: AccountAddress::from_str_strict
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct AccountAddress(pub [u8; 32]);

impl AccountAddress {
    /// The zero address.
    pub const ZERO: AccountAddress = AccountAddress([0; 32]);
    /// `0x1`, the Aptos framework.
    pub const ONE: AccountAddress = Self::from_u8(1);

    /// The address of a small number.
    pub const fn from_u8(n: u8) -> AccountAddress {
        let mut a = [0u8; 32];
        a[31] = n;
        AccountAddress(a)
    }

    /// Whether this is a special address (`0x0` to `0xf`), shown in short
    /// form.
    pub fn is_special(&self) -> bool {
        self.0[..31].iter().all(|&b| b == 0) && self.0[31] < 0x10
    }

    /// The address of an ed25519 key: its authentication key,
    /// SHA3-256 of `public_key || 0x00`.
    pub fn from_ed25519(public_key: &[u8; 32]) -> AccountAddress {
        let mut h = Sha3_256::new();
        h.update(public_key);
        h.update(&[ED25519_SCHEME]);
        AccountAddress(h.finalize())
    }

    /// The address of an ed25519 key used as a `SingleKey`: SHA3-256 of the
    /// BCS of `AnyPublicKey::Ed25519` (`0x00`, `0x20`, the key) and
    /// `0x02`.
    pub fn from_single_key_ed25519(public_key: &[u8; 32]) -> AccountAddress {
        let mut h = Sha3_256::new();
        h.update(&[0, 32]);
        h.update(public_key);
        h.update(&[SINGLE_KEY_SCHEME]);
        AccountAddress(h.finalize())
    }

    /// The long form (`0x` and 64 hex digits), even for a special address.
    pub fn long(&self) -> impl fmt::Display + '_ {
        struct Long<'a>(&'a [u8; 32]);
        impl fmt::Display for Long<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                crate::bcs::fmt_hex_long(f, self.0)
            }
        }
        Long(&self.0)
    }

    /// Parses an AIP-40 address strictly: `0x` and 64 hex digits, or `0x`
    /// and one hex digit for a special address; fails with
    /// [`Error::InvalidAddress`] otherwise (`0x01`, `0x10` or no `0x`).
    pub fn from_str_strict(s: &str) -> Result<AccountAddress, Error> {
        let digits = s.strip_prefix("0x").ok_or(Error::InvalidAddress)?;
        if digits.len() != 64 && digits.len() != 1 {
            return Err(Error::InvalidAddress);
        }
        crate::bcs::parse_hex_address_digits(digits).map(AccountAddress)
    }
}

impl fmt::Display for AccountAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_special() {
            write!(f, "0x{:x}", self.0[31])
        } else {
            crate::bcs::fmt_hex_long(f, &self.0)
        }
    }
}

impl fmt::Debug for AccountAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountAddress({self})")
    }
}

impl FromStr for AccountAddress {
    type Err = Error;

    /// 1 to 64 hex digits, with or without `0x`.
    fn from_str(s: &str) -> Result<AccountAddress, Error> {
        let digits = s.strip_prefix("0x").unwrap_or(s);
        crate::bcs::parse_hex_address_digits(digits).map(AccountAddress)
    }
}

impl Bcs for AccountAddress {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put(&self.0);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.fixed().map(AccountAddress)
    }
}

// --- keys ---

/// An ed25519 private key (seed), with the AIP-80 text form
/// `ed25519-priv-0x` and 64 hex digits.
///
/// The key is wiped when dropped. [`Debug`](fmt::Debug) hides it, but
/// [`Display`](fmt::Display) writes it out.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKey([u8; 32]);

impl Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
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
        f.write_str("PrivateKey(..)")
    }
}

impl PrivateKey {
    /// A private key.
    pub fn new(seed: [u8; 32]) -> PrivateKey {
        PrivateKey(seed)
    }

    /// The secret bytes.
    pub fn secret(&self) -> &[u8; 32] {
        &self.0
    }

    /// The public key.
    pub fn public_key(&self) -> [u8; 32] {
        ed25519::public_from_seed(&self.0)
    }

    /// The address of the key as an ed25519 account
    /// ([`AccountAddress::from_ed25519`]).
    pub fn address(&self) -> AccountAddress {
        AccountAddress::from_ed25519(&self.public_key())
    }

    /// Signs a message (for a transaction, its signing message).
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        ed25519::sign(&self.0, message)
    }

    /// Signs a raw transaction, given its BCS: the signature of
    /// `SHA3-256("APTOS::RawTransaction") || raw_bcs`.
    #[cfg(feature = "alloc")]
    pub fn sign_raw_transaction(&self, raw_bcs: &[u8]) -> [u8; 64] {
        self.sign(&signing_message(raw_bcs))
    }
}

impl fmt::Display for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(ED25519_PRIVATE_KEY_PREFIX)?;
        f.write_str("0x")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for PrivateKey {
    type Err = Error;

    /// The AIP-80 form `ed25519-priv-0x...`, or the legacy bare
    /// `0x...`, with 64 hex digits; fails with [`Error::InvalidKey`]
    /// otherwise.
    fn from_str(s: &str) -> Result<PrivateKey, Error> {
        let s = s.strip_prefix(ED25519_PRIVATE_KEY_PREFIX).unwrap_or(s);
        let digits = s.strip_prefix("0x").ok_or(Error::InvalidKey)?;
        if digits.len() != 64 {
            return Err(Error::InvalidKey);
        }
        crate::bcs::parse_hex_address_digits(digits)
            .map(PrivateKey)
            .map_err(|_| Error::InvalidKey)
    }
}

/// A secp256k1 private key of a `SingleKey` account, with the AIP-80 text
/// form `secp256k1-priv-0x` and 64 hex digits. Its signatures are ECDSA
/// over the SHA3-256 of the message, with a low `s`; its public key is
/// uncompressed (65 bytes).
///
/// The key is wiped when dropped. [`Debug`](fmt::Debug) hides it, but
/// [`Display`](fmt::Display) writes it out.
#[cfg(feature = "secp256k1")]
#[derive(Clone)]
pub struct Secp256k1PrivateKey {
    key: crate::crypto::secp256k1::SecpPrivateKey,
    secret: purecrypto::zeroize::Zeroizing<[u8; 32]>,
}

#[cfg(feature = "secp256k1")]
impl fmt::Debug for Secp256k1PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secp256k1PrivateKey(..)")
    }
}

#[cfg(feature = "secp256k1")]
impl PartialEq for Secp256k1PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.secret() == other.secret()
    }
}

#[cfg(feature = "secp256k1")]
impl Eq for Secp256k1PrivateKey {}

#[cfg(feature = "secp256k1")]
impl Secp256k1PrivateKey {
    /// A private key; fails with [`Error::InvalidKey`] for zero or a
    /// scalar past the group order.
    pub fn new(secret: &[u8; 32]) -> Result<Self, Error> {
        let key = crate::crypto::secp256k1::SecpPrivateKey::from_bytes(secret)
            .map_err(|_| Error::InvalidKey)?;
        Ok(Secp256k1PrivateKey {
            key,
            secret: purecrypto::zeroize::Zeroizing::new(*secret),
        })
    }

    /// The secret bytes.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// The uncompressed public key.
    pub fn public_key(&self) -> [u8; 65] {
        self.key.public_key().serialize_uncompressed()
    }

    /// The address of the key as a `SingleKey` account: SHA3-256 of
    /// `0x01 0x41 || public key || 0x02`.
    pub fn address(&self) -> AccountAddress {
        let mut h = Sha3_256::new();
        h.update(&[1, 65]);
        h.update(&self.public_key());
        h.update(&[SINGLE_KEY_SCHEME]);
        AccountAddress(h.finalize())
    }

    /// Signs a message (for a transaction, its signing message): `r || s`
    /// of the ECDSA signature of its SHA3-256, with a low `s`.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let digest: [u8; 32] = Sha3_256::digest(message);
        let (r, s, _) = self.key.sign_recoverable(&digest);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r);
        sig[32..].copy_from_slice(&s);
        sig
    }

    /// A `SingleKey` account authenticator: the signature of `message`
    /// with the public key.
    #[cfg(feature = "alloc")]
    pub fn authenticator(&self, message: &[u8]) -> tx::AccountAuthenticator {
        tx::AccountAuthenticator::SingleKey {
            public_key: tx::AnyPublicKey::Secp256k1Ecdsa(self.public_key()),
            signature: tx::AnySignature::Secp256k1Ecdsa(self.sign(message)),
        }
    }
}

#[cfg(feature = "secp256k1")]
impl fmt::Display for Secp256k1PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(SECP256K1_PRIVATE_KEY_PREFIX)?;
        f.write_str("0x")?;
        for b in self.secret() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

#[cfg(feature = "secp256k1")]
impl FromStr for Secp256k1PrivateKey {
    type Err = Error;

    /// The AIP-80 form `secp256k1-priv-0x...` with 64 hex digits; fails
    /// with [`Error::InvalidKey`] otherwise.
    fn from_str(s: &str) -> Result<Self, Error> {
        let digits = s
            .strip_prefix(SECP256K1_PRIVATE_KEY_PREFIX)
            .and_then(|s| s.strip_prefix("0x"))
            .ok_or(Error::InvalidKey)?;
        if digits.len() != 64 {
            return Err(Error::InvalidKey);
        }
        let secret = purecrypto::zeroize::Zeroizing::new(
            crate::bcs::parse_hex_address_digits(digits).map_err(|_| Error::InvalidKey)?,
        );
        Self::new(&secret)
    }
}

/// The wallet derivation path `m/44'/637'/account'/0/0` of secp256k1
/// keys (BIP-32, the last two levels not hardened). Fails with
/// [`Error::Overflow`] if `account` is 2^31 or more.
pub fn secp256k1_derivation_path(account: u32) -> Result<[u32; 5], Error> {
    if account >= HARDENED {
        return Err(Error::Overflow);
    }
    Ok([
        44 | HARDENED,
        COIN_TYPE | HARDENED,
        account | HARDENED,
        0,
        0,
    ])
}

/// The secp256k1 wallet key of `account`: BIP-32 derivation of
/// `m/44'/637'/account'/0/0` from a BIP-39 seed, as the Aptos SDKs derive
/// it. Fails with [`Error::Overflow`] if `account` is 2^31 or more.
#[cfg(feature = "bip32")]
pub fn derive_secp256k1_key(bip39_seed: &[u8], account: u32) -> Result<Secp256k1PrivateKey, Error> {
    let path = secp256k1_derivation_path(account)?;
    let xprv = crate::bip32::ExtendedPrivKey::from_seed(bip39_seed)?.derive_path(path)?;
    Secp256k1PrivateKey::new(&xprv.private_key().secret_bytes())
}

/// The wallet derivation path `m/44'/637'/account'/0'/0'` of ed25519 keys,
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
/// `m/44'/637'/account'/0'/0'` from a BIP-39 seed, as Petra and the Aptos
/// SDKs derive it. Its [`private_key`](Ed25519ExtendedKey::private_key)
/// goes into [`PrivateKey::new`]. Fails with [`Error::Overflow`] if
/// `account` is 2^31 or more, and with [`Error::InvalidLength`] for a seed
/// of under 16 or over 64 bytes.
pub fn derive_ed25519_key(bip39_seed: &[u8], account: u32) -> Result<Ed25519ExtendedKey, Error> {
    let path = ed25519_derivation_path(account)?;
    Ed25519ExtendedKey::from_seed(bip39_seed)?.derive_path(path)
}

// --- signing and hashing ---

/// SHA3-256 of a salt.
fn salt_hash(salt: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(salt);
    h.finalize()
}

/// The prefix of a raw transaction's signing message:
/// SHA3-256 of [`RAW_TRANSACTION_SALT`].
pub fn raw_transaction_prefix() -> [u8; 32] {
    salt_hash(RAW_TRANSACTION_SALT)
}

/// The prefix of a multi-agent or fee-payer transaction's signing
/// message: SHA3-256 of [`RAW_TRANSACTION_WITH_DATA_SALT`].
pub fn raw_transaction_with_data_prefix() -> [u8; 32] {
    salt_hash(RAW_TRANSACTION_WITH_DATA_SALT)
}

/// Writes the signing message of a raw transaction, `SHA3-256(
/// "APTOS::RawTransaction") || raw_bcs`, into `out` (of at least
/// `32 + raw_bcs.len()` bytes), returning its length.
pub fn signing_message_to_slice(raw_bcs: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let n = 32 + raw_bcs.len();
    let out = out.get_mut(..n).ok_or(Error::BufferTooSmall)?;
    out[..32].copy_from_slice(&raw_transaction_prefix());
    out[32..].copy_from_slice(raw_bcs);
    Ok(n)
}

/// The signing message of a raw transaction, given its BCS.
#[cfg(feature = "alloc")]
pub fn signing_message(raw_bcs: &[u8]) -> crate::prelude::Vec<u8> {
    let mut m = crate::prelude::Vec::with_capacity(32 + raw_bcs.len());
    m.extend_from_slice(&raw_transaction_prefix());
    m.extend_from_slice(raw_bcs);
    m
}

/// Whether `signature` is `public_key`'s signature of the raw transaction
/// whose BCS is `raw_bcs`.
#[cfg(feature = "alloc")]
pub fn verify_raw_transaction(public_key: &[u8; 32], raw_bcs: &[u8], signature: &[u8; 64]) -> bool {
    ed25519::verify(public_key, &signing_message(raw_bcs), signature)
}

/// The hash of a signed transaction (its id), given the BCS of the
/// `SignedTransaction`: SHA3-256 of `SHA3-256("APTOS::Transaction")`,
/// `0x00` (the `UserTransaction` variant) and the BCS.
pub fn transaction_hash(signed_bcs: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(&salt_hash(TRANSACTION_SALT));
    h.update(&[0]);
    h.update(signed_bcs);
    h.finalize()
}
