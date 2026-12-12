//! Stellar: SEP-23 strkeys, SEP-5 keys, and XDR transactions with their
//! hashes and ed25519 signatures.
//!
//! - [`strkey`]: `G...` account ids, `S...` seeds, `M...` muxed accounts,
//!   `T...`, `X...`, `P...`, `C...`, `L...`, `B...` and `W...` keys, with
//!   SEP-23's strict decoding. No heap.
//! - [`sep5_key`]: the SEP-5 wallet key `m/44'/148'/account'` of a BIP-39
//!   seed (SLIP-10 Ed25519). No heap.
//! - Signing, without a heap: the [`network_id`] of a passphrase, the
//!   [`transaction_hash`] of a transaction's XDR (the SHA-256 of the
//!   signature base `network id || envelope type || tx`), and
//!   [`DecoratedSignature`]s with their 4-byte hints, including those of
//!   signed-payload signers ([`sign_payload`], [`signed_payload_hint`]).
//! - With `alloc`, `xdr`: `TransactionEnvelope` (`ENVELOPE_TYPE_TX`,
//!   `ENVELOPE_TYPE_TX_FEE_BUMP` and the legacy `ENVELOPE_TYPE_TX_V0`)
//!   with its transaction, preconditions, memo, every operation (classic
//!   and Soroban: contract calls with their `SCVal` arguments and
//!   authorization entries, uploads, deployments, TTL extension and
//!   restoration) and the Soroban resources, encoded and decoded byte for
//!   byte, in binary or base64.
//!
//! A Stellar account is an ed25519 key: an `S...` seed is the RFC 8032
//! private key of [`crypto::ed25519`](crate::crypto::ed25519), and its
//! public key is the `G...` account id.
//!
#![cfg_attr(feature = "alloc", doc = "```")]
#![cfg_attr(not(feature = "alloc"), doc = "```ignore")]
//! use outscript::stellar::{self, StrKey};
//! use outscript::crypto::ed25519;
//!
//! let seed = [7u8; 32];
//! let account = StrKey::AccountId(ed25519::public_from_seed(&seed));
//! let g = account.to_string();
//! assert!(g.starts_with('G') && g.len() == 56);
//! assert_eq!(g.parse::<StrKey>().unwrap(), account);
//!
//! let tx_xdr = [0u8; 8]; // the XDR of a `Transaction`
//! let net = stellar::network_id(stellar::TESTNET_PASSPHRASE);
//! let hash = stellar::transaction_hash(&net, stellar::ENVELOPE_TYPE_TX, &tx_xdr);
//! let sig = stellar::sign_hash(&seed, &hash);
//! assert!(sig.verify(&ed25519::public_from_seed(&seed), &hash));
//! ```

use purecrypto::hash::{Digest, Sha256};

pub use crate::Error;
use crate::InlineBytes;
use crate::crypto::ed25519;
use crate::slip10::Ed25519ExtendedKey;

pub mod strkey;
#[cfg(feature = "alloc")]
pub mod xdr;

#[cfg(test)]
mod tests;

pub use strkey::{SignedPayload, StrKey, decode_account_id, encode_account_id_to_slice};

/// The passphrase of the public network (mainnet).
pub const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";
/// The passphrase of the SDF test network.
pub const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

/// `ENVELOPE_TYPE_TX_V0`: the tag of a legacy (pre-protocol 13)
/// transaction envelope. Its transactions are signed as v1 ones.
pub const ENVELOPE_TYPE_TX_V0: u32 = 0;
/// `ENVELOPE_TYPE_TX`: the tag of a (v1) transaction's signature base.
pub const ENVELOPE_TYPE_TX: u32 = 2;
/// `ENVELOPE_TYPE_TX_FEE_BUMP`: the tag of a fee-bump transaction's
/// signature base.
pub const ENVELOPE_TYPE_TX_FEE_BUMP: u32 = 5;

/// The network id: SHA-256 of the network passphrase.
pub fn network_id(passphrase: &str) -> [u8; 32] {
    crate::hash::sha256_once(passphrase.as_bytes())
}

/// The hash a transaction is identified and signed by: SHA-256 of the
/// signature base, `network_id || envelope_type (4 bytes, big-endian) ||
/// tx_xdr`, where `tx_xdr` is the XDR of the `Transaction` (with
/// [`ENVELOPE_TYPE_TX`]) or of the `FeeBumpTransaction` (with
/// [`ENVELOPE_TYPE_TX_FEE_BUMP`]), not of the envelope.
pub fn transaction_hash(network_id: &[u8; 32], envelope_type: u32, tx_xdr: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(network_id);
    h.update(&envelope_type.to_be_bytes());
    h.update(tx_xdr);
    h.finalize()
}

/// The signature hint of an ed25519 key: its last 4 bytes.
pub fn signature_hint(pubkey: &[u8; 32]) -> [u8; 4] {
    [pubkey[28], pubkey[29], pubkey[30], pubkey[31]]
}

/// A `DecoratedSignature`: a 4-byte hint naming the signer and a signature
/// of up to 64 bytes (an ed25519 signature, or a hash-x preimage).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct DecoratedSignature {
    /// The hint: for an ed25519 signer, the last 4 bytes of its key.
    pub hint: [u8; 4],
    signature: InlineBytes<64>,
}

impl DecoratedSignature {
    /// A decorated signature; fails with [`Error::InvalidLength`] if
    /// `signature` is longer than 64 bytes.
    pub fn new(hint: [u8; 4], signature: &[u8]) -> Result<Self, Error> {
        let signature = InlineBytes::from_slice(signature).ok_or(Error::InvalidLength)?;
        Ok(DecoratedSignature { hint, signature })
    }

    /// The signature bytes.
    pub fn signature(&self) -> &[u8] {
        self.signature.as_bytes()
    }

    /// Whether this is `pubkey`'s ed25519 signature of `hash`: the hint
    /// must match the key and the signature verify.
    pub fn verify(&self, pubkey: &[u8; 32], hash: &[u8; 32]) -> bool {
        let Ok(sig) = <&[u8; 64]>::try_from(self.signature()) else {
            return false;
        };
        self.hint == signature_hint(pubkey) && ed25519::verify(pubkey, hash, sig)
    }
}

impl DecoratedSignature {
    /// Whether this satisfies a signed-payload signer (CAP-40): the hint
    /// must be [`signed_payload_hint`] and the signature the key's ed25519
    /// signature of the payload itself (not of a transaction hash).
    pub fn verify_payload(&self, signer: &SignedPayload) -> bool {
        let Ok(sig) = <&[u8; 64]>::try_from(self.signature()) else {
            return false;
        };
        self.hint == signed_payload_hint(signer)
            && ed25519::verify(&signer.ed25519, signer.payload(), sig)
    }
}

/// The hint of a signature for a signed-payload signer (CAP-40): the last 4
/// bytes of its key XOR the last 4 bytes of its payload. A payload of under
/// 4 bytes is taken whole and zero padded at the end, as stellar-core's
/// `getHint` (`src/transactions/SignatureUtils.cpp`, commit
/// `56c259d231cfbde10e1101f0303ca1be3bb27007`) and js-stellar-base's
/// `Keypair.signPayloadDecorated` (`src/keypair.js`, commit
/// `6ad55f781139898ade2bbb54987c268af0d6ecb6`) both do: the payload `01 02`
/// gives `01 02 00 00`.
pub fn signed_payload_hint(signer: &SignedPayload) -> [u8; 4] {
    let p = signer.payload();
    let tail = &p[p.len().saturating_sub(4)..];
    let mut hint = signature_hint(&signer.ed25519);
    for (h, b) in hint.iter_mut().zip(tail) {
        *h ^= b;
    }
    hint
}

/// Signs the payload of a signed-payload signer (CAP-40) with its ed25519
/// seed, with the [`signed_payload_hint`]. The payload is signed as is; the
/// signature goes on a transaction with that signer (or an extra-signers
/// precondition) beside the usual ones.
pub fn sign_payload(seed: &[u8; 32], payload: &[u8]) -> Result<DecoratedSignature, Error> {
    let signer = SignedPayload::new(ed25519::public_from_seed(seed), payload)?;
    let sig = ed25519::sign(seed, payload);
    DecoratedSignature::new(signed_payload_hint(&signer), &sig)
}

/// Signs a transaction hash (see [`transaction_hash`]) with an ed25519
/// seed (the key of an `S...` strkey).
pub fn sign_hash(seed: &[u8; 32], hash: &[u8; 32]) -> DecoratedSignature {
    let public = ed25519::public_from_seed(seed);
    let sig = ed25519::sign(seed, hash);
    DecoratedSignature::new(signature_hint(&public), &sig).expect("64 bytes")
}

/// The SEP-5 key of `account`: SLIP-10 Ed25519 derivation of
/// `m/44'/148'/account'` from a BIP-39 seed. Its
/// [`private_key`](Ed25519ExtendedKey::private_key) is the `S...` seed and
/// its [`public_key`](Ed25519ExtendedKey::public_key) the `G...` account.
/// Fails with [`Error::Overflow`] if `account` is 2^31 or more, and with
/// [`Error::InvalidLength`] for a seed of under 16 or over 64 bytes.
pub fn sep5_key(bip39_seed: &[u8], account: u32) -> Result<Ed25519ExtendedKey, Error> {
    let path = crate::bip44::stellar_path(account)?;
    Ed25519ExtendedKey::from_seed(bip39_seed)?.derive_path(path)
}
