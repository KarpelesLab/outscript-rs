//! Cosmos SDK chains: bech32 accounts and validator addresses, secp256k1
//! and Ethermint keys, and (with `alloc`) protobuf transactions with their
//! `SIGN_MODE_DIRECT` and `SIGN_MODE_LEGACY_AMINO_JSON` signatures.
//!
//! - [`Address`]: an account (`cosmos1...`, `osmo1...`, `noble1...`,
//!   `inj1...`) or validator (`cosmosvaloper1...`) address, the bech32 of
//!   the account bytes under any human-readable prefix. No heap.
//! - [`KeyType`]: how a secp256k1 key makes an account and signs. A Cosmos
//!   key (`/cosmos.crypto.secp256k1.PubKey`) is the RIPEMD-160 of the
//!   SHA-256 of the compressed key, and signs the SHA-256 of the sign bytes;
//!   an Ethermint key (`/ethermint.crypto.v1.ethsecp256k1.PubKey`, and
//!   Injective's `/injective.crypto.v1beta1.ethsecp256k1.PubKey`) is the
//!   EVM address (the last 20 bytes of the Keccak-256 of the uncompressed
//!   key) and signs the Keccak-256 of the sign bytes.
//! - Signing without a heap: [`sign_doc_digest`] streams a `SignDoc`
//!   (body bytes, auth info bytes, chain id, account number) into the hash,
//!   [`sign`] makes the 64-byte `r || s` low-S signature the chains expect,
//!   [`verify`] checks one, and [`tx_hash`] is the SHA-256 of a `TxRaw`,
//!   whose upper-case hex is the hash explorers and nodes show.
//! - With `alloc`: `Tx`, `TxBody`, `AuthInfo`, `SignDoc` and `TxRaw`, with
//!   `MsgSend`, `MsgDelegate`/`MsgUndelegate`,
//!   `MsgWithdrawDelegatorReward` and IBC's `MsgTransfer` typed (any other
//!   message is kept as its `Any`), encoded and parsed byte for byte, signed
//!   and verified in either sign mode; threshold multisig signers
//!   (`LegacyAminoPubKey`, `ModeInfo.Multi`, `MultiSignature`) built and
//!   verified too, and Injective's EIP-712 transactions
//!   (`ExtensionOptionsWeb3Tx`; with `evm` and `serde`, the typed data of
//!   either form, signed and verified).
//!
//! Accounts are derived on the path `m/44'/118'/0'/0/i` ([`COIN_TYPE`]) for
//! Cosmos keys, and `m/44'/60'/0'/0/i` for Ethermint ones.
//!
//! Field numbers come from the protos of cosmos-sdk v0.53.4 (commit
//! `908df9d4e2e07c2cd923d7b35f18b1e008c5106c`: `cosmos/tx/v1beta1/tx.proto`,
//! `cosmos/base/v1beta1/coin.proto`, `cosmos/bank/v1beta1/tx.proto`,
//! `cosmos/staking/v1beta1/tx.proto`, `cosmos/distribution/v1beta1/tx.proto`,
//! `cosmos/crypto/secp256k1/keys.proto`) and ibc-go v10.3.0 (commit
//! `25edeeb471aca16a0d335a5baab0f3ae7398fac4`:
//! `ibc/applications/transfer/v1/tx.proto`, `ibc/core/client/v1/client.proto`).
//!
//! ```
//! use outscript::cosmos::{Address, KeyType};
//! use outscript::crypto::secp256k1::SecpPrivateKey;
//!
//! let key = SecpPrivateKey::from_bytes(&[7u8; 32]).unwrap();
//! let addr = Address::from_public_key("cosmos", KeyType::Secp256k1, &key.public_key())?;
//! let text = addr.to_string();
//! assert!(text.starts_with("cosmos1"));
//! let back: Address = text.parse()?;
//! assert_eq!(back, addr);
//! assert_eq!(back.with_hrp("osmo")?.hrp(), "osmo");
//! assert!(addr.to_valoper()?.to_string().starts_with("cosmosvaloper1"));
//! # Ok::<(), outscript::Error>(())
//! ```

use core::fmt;
use core::str::FromStr;

use purecrypto::hash::{Digest, Keccak256, Sha256};

pub use crate::Error;
use crate::InlineBytes;
use crate::bech32;
use crate::crypto::secp256k1::{SecpPrivateKey, SecpPublicKey, is_over_half_order};
use crate::hash::{hash160, keccak256_once, sha256_once};

#[cfg(feature = "alloc")]
mod amino;
#[cfg(feature = "alloc")]
mod eip712;
#[cfg(all(test, feature = "alloc"))]
mod eip712_tests;
#[cfg(feature = "alloc")]
mod multisig;
#[cfg(all(test, feature = "alloc"))]
mod multisig_tests;
mod proto;
#[cfg(test)]
mod tests;
#[cfg(feature = "alloc")]
mod tx;

#[cfg(feature = "alloc")]
pub use eip712::{ExtensionOptionsWeb3Tx, SIGN_MODE_EIP712_V2, WEB3_EXTENSION_TYPE_URL};
#[cfg(feature = "alloc")]
pub use multisig::{LegacyAminoPubKey, MULTISIG_TYPE_URL, MultiModeInfo, MultiSignature};
#[cfg(feature = "alloc")]
pub use tx::{
    Any, AuthInfo, Coin, Fee, Height, ModeInfo, Msg, MsgDelegate, MsgSend, MsgTransfer,
    MsgUndelegate, MsgWithdrawDelegatorReward, PublicKey, SIGN_MODE_DIRECT,
    SIGN_MODE_LEGACY_AMINO_JSON, SignDoc, SignerInfo, Timestamp, Tx, TxBody, TxRaw,
};

/// The SLIP-44 coin type of Cosmos keys (`m/44'/118'/...`).
pub const COIN_TYPE: u32 = 118;

/// The longest human-readable prefix bech32 allows.
pub const MAX_HRP_LEN: usize = 83;
/// The most account bytes an [`Address`] holds (accounts are 20 bytes,
/// module, contract and interchain accounts 32).
pub const MAX_ADDRESS_BYTES: usize = 64;
/// The longest address text: [`Address::encode_to_slice`] never writes more.
pub const ADDRESS_MAX_LEN: usize = MAX_HRP_LEN + 1 + (MAX_ADDRESS_BYTES * 8).div_ceil(5) + 6;

/// The suffix of a validator operator prefix (`cosmos` → `cosmosvaloper`).
pub const VALOPER_SUFFIX: &str = "valoper";

/// The type URL of a Cosmos secp256k1 public key.
pub const SECP256K1_TYPE_URL: &str = "/cosmos.crypto.secp256k1.PubKey";
/// The type URL of an Ethermint secp256k1 public key (Evmos, Cronos,
/// Dymension and other Ethermint chains).
pub const ETHERMINT_TYPE_URL: &str = "/ethermint.crypto.v1.ethsecp256k1.PubKey";
/// The type URL of an Injective secp256k1 public key.
pub const INJECTIVE_TYPE_URL: &str = "/injective.crypto.v1beta1.ethsecp256k1.PubKey";

/// A bech32 account or validator address: a human-readable prefix (stored
/// in lower case) and up to [`MAX_ADDRESS_BYTES`] account bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Address {
    hrp: InlineBytes<MAX_HRP_LEN>,
    bytes: InlineBytes<MAX_ADDRESS_BYTES>,
}

fn check_hrp(hrp: &str) -> Result<InlineBytes<MAX_HRP_LEN>, Error> {
    if hrp.is_empty() || !hrp.bytes().all(|c| (33..=126).contains(&c)) {
        return Err(Error::InvalidAddress);
    }
    let mut out = InlineBytes::from_slice(hrp.as_bytes()).ok_or(Error::InvalidAddress)?;
    out.as_mut_bytes().make_ascii_lowercase();
    Ok(out)
}

impl Address {
    /// An address of `bytes` under `hrp`. Fails with
    /// [`Error::InvalidAddress`] for an empty or over-long prefix, a prefix
    /// with characters bech32 does not allow, or no bytes or more than
    /// [`MAX_ADDRESS_BYTES`].
    pub fn new(hrp: &str, bytes: &[u8]) -> Result<Self, Error> {
        let hrp = check_hrp(hrp)?;
        if bytes.is_empty() {
            return Err(Error::InvalidAddress);
        }
        let bytes = InlineBytes::from_slice(bytes).ok_or(Error::InvalidAddress)?;
        Ok(Address { hrp, bytes })
    }

    /// The account address of `key` under `hrp`, as `key_type` derives it.
    pub fn from_public_key(
        hrp: &str,
        key_type: KeyType,
        key: &SecpPublicKey,
    ) -> Result<Self, Error> {
        Self::new(hrp, &key_type.address_bytes(key))
    }

    /// Decodes a bech32 address (not bech32m), in either case.
    pub fn decode(s: &str) -> Result<Self, Error> {
        let mut buf = [0u8; MAX_ADDRESS_BYTES];
        let (hrp, n, variant) = bech32::decode_to_slice(s, &mut buf).map_err(|e| match e {
            bech32::Error::BufferTooSmall => Error::InvalidAddress,
            e => Error::from(e),
        })?;
        if variant != bech32::Variant::Bech32 {
            return Err(Error::InvalidAddress);
        }
        Self::new(hrp, &buf[..n])
    }

    /// Decodes a bech32 address and checks its prefix (ignoring case);
    /// fails with [`Error::NetworkMismatch`] if it is another one.
    pub fn decode_with_hrp(s: &str, hrp: &str) -> Result<Self, Error> {
        let a = Self::decode(s)?;
        if !a.hrp().eq_ignore_ascii_case(hrp) {
            return Err(Error::NetworkMismatch);
        }
        Ok(a)
    }

    /// The human-readable prefix, in lower case.
    pub fn hrp(&self) -> &str {
        core::str::from_utf8(self.hrp.as_bytes()).expect("ASCII")
    }

    /// The account bytes.
    pub fn bytes(&self) -> &[u8] {
        self.bytes.as_bytes()
    }

    /// The same bytes under another prefix (`cosmos1...` → `osmo1...`).
    pub fn with_hrp(&self, hrp: &str) -> Result<Self, Error> {
        Self::new(hrp, self.bytes())
    }

    /// Whether the prefix is a validator operator one (ends in `valoper`).
    pub fn is_valoper(&self) -> bool {
        self.hrp().len() > VALOPER_SUFFIX.len() && self.hrp().ends_with(VALOPER_SUFFIX)
    }

    /// The validator operator address of this account
    /// (`cosmos1...` → `cosmosvaloper1...`). Fails with
    /// [`Error::InvalidAddress`] if it already is one.
    pub fn to_valoper(&self) -> Result<Self, Error> {
        if self.is_valoper() {
            return Err(Error::InvalidAddress);
        }
        let mut hrp = self.hrp;
        hrp.extend_from_slice(VALOPER_SUFFIX.as_bytes())
            .ok_or(Error::InvalidAddress)?;
        Ok(Address {
            hrp,
            bytes: self.bytes,
        })
    }

    /// The account address of a validator operator
    /// (`cosmosvaloper1...` → `cosmos1...`). Fails with
    /// [`Error::InvalidAddress`] if this is not a validator address.
    pub fn to_account(&self) -> Result<Self, Error> {
        if !self.is_valoper() {
            return Err(Error::InvalidAddress);
        }
        let hrp = &self.hrp()[..self.hrp().len() - VALOPER_SUFFIX.len()];
        Self::new(hrp, self.bytes())
    }

    /// Writes the bech32 text into `out` and returns its length
    /// ([`ADDRESS_MAX_LEN`] bytes always suffice).
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        Ok(bech32::encode_to_slice(
            self.hrp(),
            self.bytes(),
            bech32::Variant::Bech32,
            out,
        )?)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; ADDRESS_MAX_LEN];
        let n = self.encode_to_slice(&mut buf).map_err(|_| fmt::Error)?;
        f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({self})")
    }
}

impl FromStr for Address {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        Self::decode(s)
    }
}

/// How a secp256k1 key makes an account address and what it signs.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum KeyType {
    /// `/cosmos.crypto.secp256k1.PubKey`: the account is the RIPEMD-160 of
    /// the SHA-256 of the compressed key; signatures cover the SHA-256 of
    /// the sign bytes.
    Secp256k1,
    /// `/ethermint.crypto.v1.ethsecp256k1.PubKey`: the account is the EVM
    /// address of the key; signatures cover the Keccak-256 of the sign
    /// bytes.
    EthermintSecp256k1,
    /// `/injective.crypto.v1beta1.ethsecp256k1.PubKey`: as Ethermint's.
    InjectiveSecp256k1,
}

impl KeyType {
    /// The type URL of the public key's `Any`.
    pub const fn type_url(self) -> &'static str {
        match self {
            KeyType::Secp256k1 => SECP256K1_TYPE_URL,
            KeyType::EthermintSecp256k1 => ETHERMINT_TYPE_URL,
            KeyType::InjectiveSecp256k1 => INJECTIVE_TYPE_URL,
        }
    }

    /// The key type of a type URL, if it is one of these.
    pub fn from_type_url(url: &str) -> Option<Self> {
        [
            KeyType::Secp256k1,
            KeyType::EthermintSecp256k1,
            KeyType::InjectiveSecp256k1,
        ]
        .into_iter()
        .find(|k| k.type_url() == url)
    }

    /// Whether accounts are EVM addresses and signatures cover Keccak-256.
    pub const fn is_ethereum(self) -> bool {
        !matches!(self, KeyType::Secp256k1)
    }

    /// The 20 account bytes of `key`.
    pub fn address_bytes(self, key: &SecpPublicKey) -> [u8; 20] {
        if self.is_ethereum() {
            let h = keccak256_once(&key.serialize_uncompressed()[1..]);
            let mut out = [0u8; 20];
            out.copy_from_slice(&h[12..]);
            out
        } else {
            hash160(&key.serialize_compressed())
        }
    }

    /// The digest a signature over `sign_bytes` covers.
    pub fn digest(self, sign_bytes: &[u8]) -> [u8; 32] {
        if self.is_ethereum() {
            keccak256_once(sign_bytes)
        } else {
            sha256_once(sign_bytes)
        }
    }
}

/// A secp256k1 signature: `r`, `s` (low-S) and the recovery id.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Signature {
    /// `r`, big-endian.
    pub r: [u8; 32],
    /// `s`, big-endian.
    pub s: [u8; 32],
    /// The recovery id (0 or 1), which the 64-byte form leaves out.
    pub recovery_id: u8,
}

impl Signature {
    /// `r || s`: the 64 bytes a transaction carries.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.r);
        out[32..].copy_from_slice(&self.s);
        out
    }

    /// `r || s || v`, with `v` the recovery id: the 65-byte form
    /// Ethermint's own keyring produces (the chains accept either).
    pub fn to_bytes65(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&self.to_bytes());
        out[64] = self.recovery_id;
        out
    }
}

/// Signs `digest` (see [`KeyType::digest`] and [`sign_doc_digest`]) with
/// RFC 6979 deterministic ECDSA, low-S.
pub fn sign_digest(key: &SecpPrivateKey, digest: &[u8; 32]) -> Signature {
    let (r, s, recovery_id) = key.sign_recoverable(digest);
    Signature { r, s, recovery_id }
}

/// Signs `sign_bytes` (a `SignDoc`'s encoding, or the amino JSON sign doc)
/// as `key_type` does: hashes them and signs the digest.
pub fn sign(key: &SecpPrivateKey, key_type: KeyType, sign_bytes: &[u8]) -> Signature {
    sign_digest(key, &key_type.digest(sign_bytes))
}

/// Whether `sig` is `key`'s signature of `digest`, as the chain checks it:
/// 64 bytes `r || s` with a low `s`; for the Ethermint key types a 65th
/// byte (the recovery id) is allowed and ignored.
pub fn verify_digest(
    key_type: KeyType,
    key: &SecpPublicKey,
    digest: &[u8; 32],
    sig: &[u8],
) -> bool {
    let sig = match sig.len() {
        64 => sig,
        65 if key_type.is_ethereum() => &sig[..64],
        _ => return false,
    };
    let (r, s) = sig.split_at(32);
    let r: &[u8; 32] = r.try_into().expect("32 bytes");
    let s: &[u8; 32] = s.try_into().expect("32 bytes");
    !is_over_half_order(s) && key.verify(digest, r, s)
}

/// Whether `sig` is `key`'s signature of `sign_bytes` (see
/// [`verify_digest`]).
pub fn verify(key_type: KeyType, key: &SecpPublicKey, sign_bytes: &[u8], sig: &[u8]) -> bool {
    verify_digest(key_type, key, &key_type.digest(sign_bytes), sig)
}

/// Writes the protobuf encoding of a `SignDoc`.
fn write_sign_doc(
    o: &mut dyn proto::Out,
    body_bytes: &[u8],
    auth_info_bytes: &[u8],
    chain_id: &str,
    account_number: u64,
) {
    proto::put_bytes(o, 1, body_bytes);
    proto::put_bytes(o, 2, auth_info_bytes);
    proto::put_bytes(o, 3, chain_id.as_bytes());
    proto::put_uint(o, 4, account_number);
}

/// The digest a `SIGN_MODE_DIRECT` signature covers: the hash (as
/// `key_type` hashes) of the `SignDoc` of these body bytes, auth info
/// bytes, chain id and account number, streamed without a buffer.
pub fn sign_doc_digest(
    key_type: KeyType,
    body_bytes: &[u8],
    auth_info_bytes: &[u8],
    chain_id: &str,
    account_number: u64,
) -> [u8; 32] {
    if key_type.is_ethereum() {
        let mut h = proto::Hashing(Keccak256::new());
        write_sign_doc(
            &mut h,
            body_bytes,
            auth_info_bytes,
            chain_id,
            account_number,
        );
        h.0.finalize()
    } else {
        let mut h = proto::Hashing(Sha256::new());
        write_sign_doc(
            &mut h,
            body_bytes,
            auth_info_bytes,
            chain_id,
            account_number,
        );
        h.0.finalize()
    }
}

/// The transaction hash: the SHA-256 of the `TxRaw` bytes broadcast.
pub fn tx_hash(tx_raw: &[u8]) -> [u8; 32] {
    sha256_once(tx_raw)
}

/// The transaction hash as nodes and explorers show it: 64 upper-case hex
/// digits (ASCII).
pub fn tx_hash_hex(tx_raw: &[u8]) -> [u8; 64] {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let h = tx_hash(tx_raw);
    let mut out = [0u8; 64];
    for (i, b) in h.iter().enumerate() {
        out[2 * i] = DIGITS[usize::from(b >> 4)];
        out[2 * i + 1] = DIGITS[usize::from(b & 15)];
    }
    out
}
