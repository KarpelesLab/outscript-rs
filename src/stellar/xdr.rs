//! Stellar transactions in XDR (RFC 4506), as defined by stellar-xdr
//! (`Stellar-transaction.x`, `Stellar-ledger-entries.x`, `Stellar-types.x`).
//!
//! [`TransactionEnvelope`] covers `ENVELOPE_TYPE_TX` (a [`Transaction`]
//! with its signatures), `ENVELOPE_TYPE_TX_FEE_BUMP` (a
//! [`FeeBumpTransaction`] wrapping one) and the legacy
//! `ENVELOPE_TYPE_TX_V0` ([`TransactionV0`]). A transaction holds its
//! source ([`MuxedAccount`]), fee, sequence number, [`Preconditions`]
//! (none, time bounds or V2), [`Memo`], [`Operation`]s and, for Soroban,
//! its [`SorobanTransactionData`] (footprint, resources and resource fee).
//! [`OperationBody`] has every operation type: the classic ones and
//! Soroban's [`InvokeHostFunctionOp`] (contract calls with [`ScVal`]
//! arguments and [`SorobanAuthorizationEntry`]s, Wasm uploads and contract
//! creation), `ExtendFootprintTtl` and `RestoreFootprint`.
//!
//! The types follow the stellar-xdr `.x` files at commit
//! `579a90b2654e3811e8b672e128a5e094c7325b27` (branch `curr`).
//!
//! Decoding is strict, so a decoded value re-encodes to the same bytes:
//! padding must be zero, booleans 0 or 1, enums and union arms known,
//! every length within its bound and no byte may follow the value.
//! Recursive values (`SCVal`s, claim predicates, invocation trees) nest at
//! most 128 deep.
//!
//! ```
//! use outscript::crypto::ed25519;
//! use outscript::stellar::{self, xdr::*};
//!
//! let seed = [1u8; 32];
//! let source = ed25519::public_from_seed(&seed);
//! let mut tx = Transaction::new(MuxedAccount::Ed25519(source), 100, 1234);
//! tx.memo = Memo::text("hello").unwrap();
//! tx.operations.push(Operation::new(OperationBody::Payment {
//!     destination: MuxedAccount::Ed25519([2; 32]),
//!     asset: Asset::Native,
//!     amount: 10_000_000, // 1 XLM, in stroops
//! }));
//!
//! let net = stellar::network_id(stellar::TESTNET_PASSPHRASE);
//! let mut env = TransactionEnvelope::Tx(TransactionV1Envelope::new(tx));
//! env.sign(&net, &seed).unwrap();
//! let b64 = env.to_base64().unwrap();
//! let back = TransactionEnvelope::from_base64(&b64).unwrap();
//! assert_eq!(back, env);
//! assert!(back.signatures()[0].verify(&source, &back.hash(&net).unwrap()));
//! ```

use crate::prelude::*;

use super::{
    DecoratedSignature, ENVELOPE_TYPE_TX, ENVELOPE_TYPE_TX_FEE_BUMP, ENVELOPE_TYPE_TX_V0, StrKey,
};
pub use crate::Error;

const MAX_OPERATIONS: usize = 100;
const MAX_PATH: usize = 5;
const MAX_SIGNATURES: usize = 20;
const MAX_EXTRA_SIGNERS: usize = 2;
const MAX_MEMO_TEXT: usize = 28;

// --- the XDR primitives ---

/// How deeply recursive values (`SCVal`, claim predicates, authorized
/// invocations) may nest when decoding.
const MAX_DEPTH: u32 = 128;

struct Reader<'a> {
    data: &'a [u8],
    depth: u32,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.data.len() < n {
            return Err(Error::UnexpectedEof);
        }
        let (a, b) = self.data.split_at(n);
        self.data = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn i32(&mut self) -> Result<i32, Error> {
        Ok(i32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn i64(&mut self) -> Result<i64, Error> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    fn bool(&mut self) -> Result<bool, Error> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::InvalidData),
        }
    }

    /// A variable-length opaque (or string) of at most `max` bytes.
    fn var_opaque(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(Error::TooLarge);
        }
        let data = self.take(len)?;
        let pad = self.take((4 - len % 4) % 4)?;
        if pad.iter().any(|&b| b != 0) {
            return Err(Error::NonCanonical);
        }
        Ok(data)
    }

    /// The length of a variable-length array of at most `max` elements.
    /// Every element takes at least 4 bytes, so a length the remaining data
    /// cannot hold fails before anything is allocated for it.
    fn array_len(&mut self, max: usize) -> Result<usize, Error> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(Error::TooLarge);
        }
        if len > self.data.len() / 4 {
            return Err(Error::UnexpectedEof);
        }
        Ok(len)
    }

    /// Reads a value one level deeper, refusing more than [`MAX_DEPTH`]
    /// levels ([`Error::TooLarge`]).
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, Error>) -> Result<T, Error> {
        if self.depth >= MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        self.depth += 1;
        let v = f(self);
        self.depth -= 1;
        v
    }

    fn vec<T>(
        &mut self,
        max: usize,
        f: impl Fn(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let len = self.array_len(max)?;
        (0..len).map(|_| f(self)).collect()
    }

    fn option<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        if self.bool()? {
            Ok(Some(f(self)?))
        } else {
            Ok(None)
        }
    }

    fn finish(self) -> Result<(), Error> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }
}

fn put_u32(w: &mut Vec<u8>, v: u32) {
    w.extend_from_slice(&v.to_be_bytes());
}

fn put_i32(w: &mut Vec<u8>, v: i32) {
    w.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(w: &mut Vec<u8>, v: u64) {
    w.extend_from_slice(&v.to_be_bytes());
}

fn put_i64(w: &mut Vec<u8>, v: i64) {
    w.extend_from_slice(&v.to_be_bytes());
}

fn put_var_opaque(w: &mut Vec<u8>, data: &[u8]) {
    put_u32(w, data.len() as u32);
    w.extend_from_slice(data);
    w.extend_from_slice(&[0u8; 3][..(4 - data.len() % 4) % 4]);
}

fn put_option<T>(
    w: &mut Vec<u8>,
    v: &Option<T>,
    f: impl FnOnce(&mut Vec<u8>, &T) -> Result<(), Error>,
) -> Result<(), Error> {
    match v {
        Some(v) => {
            put_u32(w, 1);
            f(w, v)
        }
        None => {
            put_u32(w, 0);
            Ok(())
        }
    }
}

/// Fails with [`Error::TooLarge`] if a list exceeds its XDR bound (the
/// encoders check before writing, so they never produce what the decoder
/// would refuse).
fn check_len(len: usize, max: usize) -> Result<(), Error> {
    if len > max {
        Err(Error::TooLarge)
    } else {
        Ok(())
    }
}

/// An XDR-encodable type: written to and read from a byte string.
trait Xdr: Sized {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error>;
    fn read(r: &mut Reader<'_>) -> Result<Self, Error>;
}

fn to_xdr<T: Xdr>(v: &T) -> Result<Vec<u8>, Error> {
    let mut w = Vec::new();
    v.write(&mut w)?;
    Ok(w)
}

fn from_xdr<T: Xdr>(data: &[u8]) -> Result<T, Error> {
    let mut r = Reader { data, depth: 0 };
    let v = T::read(&mut r)?;
    r.finish()?;
    Ok(v)
}

/// Adds `to_xdr`, `from_xdr`, `to_base64` and `from_base64` to a type.
macro_rules! xdr_methods {
    ($t:ty, $what:literal) => {
        impl $t {
            #[doc = concat!("The XDR encoding of the ", $what, ". Fails with [`Error::TooLarge`] if a list exceeds its XDR bound.")]
            pub fn to_xdr(&self) -> Result<Vec<u8>, Error> {
                to_xdr(self)
            }

            #[doc = concat!("Decodes the XDR of a ", $what, "; the whole input must be consumed.")]
            pub fn from_xdr(data: &[u8]) -> Result<Self, Error> {
                from_xdr(data)
            }

            #[doc = concat!("The base64 of [`to_xdr`](Self::to_xdr).")]
            pub fn to_base64(&self) -> Result<String, Error> {
                Ok(crate::base64::encode(&self.to_xdr()?))
            }

            #[doc = concat!("Decodes the base64 XDR of a ", $what, ".")]
            pub fn from_base64(text: &str) -> Result<Self, Error> {
                Self::from_xdr(&crate::base64::decode(text.trim())?)
            }
        }
    };
}

mod ledger;
mod soroban;

pub use ledger::{
    AssetCode, ClaimPredicate, Claimant, ContractDataDurability, LedgerKey, RevokeSponsorship,
    SetOptionsOp, Signer, TrustLineAsset,
};
pub use soroban::{
    ContractExecutable, ContractIdPreimage, CreateContractArgs, CreateContractArgsV2, HostFunction,
    InvokeContractArgs, InvokeHostFunctionOp, LedgerFootprint, SC_SYMBOL_LIMIT, ScAddress,
    ScContractInstance, ScError, ScMapEntry, ScVal, SorobanAddressCredentials,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, SorobanDelegateSignature, SorobanResources, SorobanTransactionData,
};

// --- accounts and assets ---

fn read_account_id(r: &mut Reader<'_>) -> Result<[u8; 32], Error> {
    // PublicKey: PUBLIC_KEY_TYPE_ED25519 is the only arm
    match r.u32()? {
        0 => r.array(),
        _ => Err(Error::UnsupportedKeyType),
    }
}

fn write_account_id(w: &mut Vec<u8>, key: &[u8; 32]) {
    put_u32(w, 0);
    w.extend_from_slice(key);
}

/// A `ClaimableBalanceID`: `CLAIMABLE_BALANCE_ID_TYPE_V0` and its hash.
fn read_balance_id(r: &mut Reader<'_>) -> Result<[u8; 32], Error> {
    match r.u32()? {
        0 => r.array(),
        _ => Err(Error::InvalidData),
    }
}

fn write_balance_id(w: &mut Vec<u8>, id: &[u8; 32]) {
    put_u32(w, 0);
    w.extend_from_slice(id);
}

/// A `MuxedAccount`: an ed25519 account, optionally with a 64-bit id
/// (`M...` strkeys).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum MuxedAccount {
    /// `KEY_TYPE_ED25519`: a `G...` account.
    Ed25519([u8; 32]),
    /// `KEY_TYPE_MUXED_ED25519`: an `M...` account.
    Muxed {
        /// The id.
        id: u64,
        /// The account's ed25519 key.
        ed25519: [u8; 32],
    },
}

impl MuxedAccount {
    /// The account's ed25519 public key (the `G...` account, without the id).
    pub fn ed25519(&self) -> [u8; 32] {
        match *self {
            MuxedAccount::Ed25519(k) | MuxedAccount::Muxed { ed25519: k, .. } => k,
        }
    }

    /// The `G...` or `M...` strkey.
    pub fn to_strkey(&self) -> StrKey {
        match *self {
            MuxedAccount::Ed25519(k) => StrKey::AccountId(k),
            MuxedAccount::Muxed { id, ed25519 } => StrKey::MuxedAccount { ed25519, id },
        }
    }
}

impl TryFrom<StrKey> for MuxedAccount {
    type Error = Error;
    /// A `G...` or `M...` strkey; others fail with [`Error::UnsupportedKeyType`].
    fn try_from(k: StrKey) -> Result<Self, Error> {
        match k {
            StrKey::AccountId(k) => Ok(MuxedAccount::Ed25519(k)),
            StrKey::MuxedAccount { ed25519, id } => Ok(MuxedAccount::Muxed { id, ed25519 }),
            _ => Err(Error::UnsupportedKeyType),
        }
    }
}

impl core::str::FromStr for MuxedAccount {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        StrKey::decode(s)?.try_into()
    }
}

impl Xdr for MuxedAccount {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            MuxedAccount::Ed25519(k) => {
                put_u32(w, 0);
                w.extend_from_slice(k);
            }
            MuxedAccount::Muxed { id, ed25519 } => {
                put_u32(w, 0x100);
                put_u64(w, *id);
                w.extend_from_slice(ed25519);
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.u32()? {
            0 => Ok(MuxedAccount::Ed25519(r.array()?)),
            0x100 => Ok(MuxedAccount::Muxed {
                id: r.u64()?,
                ed25519: r.array()?,
            }),
            _ => Err(Error::UnsupportedKeyType),
        }
    }
}

/// An `Asset`: lumens, or a credit asset named by a code and its issuer.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Asset {
    /// `ASSET_TYPE_NATIVE`: lumens (XLM).
    Native,
    /// `ASSET_TYPE_CREDIT_ALPHANUM4`: a code of 1 to 4 characters, padded
    /// with zero bytes.
    CreditAlphanum4 {
        /// The code, zero padded.
        code: [u8; 4],
        /// The issuer's account.
        issuer: [u8; 32],
    },
    /// `ASSET_TYPE_CREDIT_ALPHANUM12`: a code of 5 to 12 characters, padded
    /// with zero bytes.
    CreditAlphanum12 {
        /// The code, zero padded.
        code: [u8; 12],
        /// The issuer's account.
        issuer: [u8; 32],
    },
}

impl Asset {
    /// A credit asset: alphanum4 for a code of 1 to 4 characters,
    /// alphanum12 for 5 to 12. Fails with [`Error::InvalidData`] for
    /// another length or a character outside `[A-Za-z0-9]`.
    pub fn credit(code: &str, issuer: [u8; 32]) -> Result<Asset, Error> {
        let c = code.as_bytes();
        if !c.iter().all(u8::is_ascii_alphanumeric) {
            return Err(Error::InvalidData);
        }
        match c.len() {
            1..=4 => {
                let mut code = [0u8; 4];
                code[..c.len()].copy_from_slice(c);
                Ok(Asset::CreditAlphanum4 { code, issuer })
            }
            5..=12 => {
                let mut code = [0u8; 12];
                code[..c.len()].copy_from_slice(c);
                Ok(Asset::CreditAlphanum12 { code, issuer })
            }
            _ => Err(Error::InvalidData),
        }
    }

    /// The asset code without its zero padding (`None` for lumens, or a
    /// code that is not UTF-8).
    pub fn code(&self) -> Option<&str> {
        let c: &[u8] = match self {
            Asset::Native => return None,
            Asset::CreditAlphanum4 { code, .. } => code,
            Asset::CreditAlphanum12 { code, .. } => code,
        };
        let end = c.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        core::str::from_utf8(&c[..end]).ok()
    }

    /// The issuer's account (`None` for lumens).
    pub fn issuer(&self) -> Option<[u8; 32]> {
        match *self {
            Asset::Native => None,
            Asset::CreditAlphanum4 { issuer, .. } | Asset::CreditAlphanum12 { issuer, .. } => {
                Some(issuer)
            }
        }
    }

    /// Reads the asset of an `AssetType` already read.
    fn read_arm(r: &mut Reader<'_>, ty: u32) -> Result<Self, Error> {
        match ty {
            0 => Ok(Asset::Native),
            1 => Ok(Asset::CreditAlphanum4 {
                code: r.array()?,
                issuer: read_account_id(r)?,
            }),
            2 => Ok(Asset::CreditAlphanum12 {
                code: r.array()?,
                issuer: read_account_id(r)?,
            }),
            _ => Err(Error::UnsupportedField),
        }
    }
}

impl Xdr for Asset {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Asset::Native => put_u32(w, 0),
            Asset::CreditAlphanum4 { code, issuer } => {
                put_u32(w, 1);
                w.extend_from_slice(code);
                write_account_id(w, issuer);
            }
            Asset::CreditAlphanum12 { code, issuer } => {
                put_u32(w, 2);
                w.extend_from_slice(code);
                write_account_id(w, issuer);
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let ty = r.u32()?;
        Asset::read_arm(r, ty)
    }
}

/// A `ChangeTrustAsset`: an asset, or the shares of a constant-product
/// liquidity pool.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ChangeTrustAsset {
    /// A plain asset (native, alphanum4 or alphanum12).
    Asset(Asset),
    /// `ASSET_TYPE_POOL_SHARE` with `LIQUIDITY_POOL_CONSTANT_PRODUCT`
    /// parameters.
    PoolShare {
        /// The first asset (the lesser of the two).
        asset_a: Asset,
        /// The second asset.
        asset_b: Asset,
        /// The fee, in basis points.
        fee: i32,
    },
}

impl Xdr for ChangeTrustAsset {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            ChangeTrustAsset::Asset(a) => a.write(w),
            ChangeTrustAsset::PoolShare {
                asset_a,
                asset_b,
                fee,
            } => {
                put_u32(w, 3);
                put_u32(w, 0); // LIQUIDITY_POOL_CONSTANT_PRODUCT
                asset_a.write(w)?;
                asset_b.write(w)?;
                put_i32(w, *fee);
                Ok(())
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.u32()? {
            3 => {
                if r.u32()? != 0 {
                    return Err(Error::UnsupportedField);
                }
                Ok(ChangeTrustAsset::PoolShare {
                    asset_a: Asset::read(r)?,
                    asset_b: Asset::read(r)?,
                    fee: r.i32()?,
                })
            }
            ty => Ok(ChangeTrustAsset::Asset(Asset::read_arm(r, ty)?)),
        }
    }
}

/// A `Price`: the fraction `n / d`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Price {
    /// The numerator.
    pub n: i32,
    /// The denominator.
    pub d: i32,
}

impl Xdr for Price {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        put_i32(w, self.n);
        put_i32(w, self.d);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Price {
            n: r.i32()?,
            d: r.i32()?,
        })
    }
}

// --- memo and preconditions ---

/// A transaction `Memo`.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub enum Memo {
    /// `MEMO_NONE`.
    #[default]
    None,
    /// `MEMO_TEXT`: up to 28 bytes (usually, but not necessarily, UTF-8).
    Text(Vec<u8>),
    /// `MEMO_ID`.
    Id(u64),
    /// `MEMO_HASH`.
    Hash([u8; 32]),
    /// `MEMO_RETURN`: the hash of a transaction being refunded.
    Return([u8; 32]),
}

impl Memo {
    /// A text memo; fails with [`Error::TooLarge`] over 28 bytes.
    pub fn text(text: &str) -> Result<Memo, Error> {
        check_len(text.len(), MAX_MEMO_TEXT)?;
        Ok(Memo::Text(text.as_bytes().to_vec()))
    }
}

impl Xdr for Memo {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Memo::None => put_u32(w, 0),
            Memo::Text(t) => {
                check_len(t.len(), MAX_MEMO_TEXT)?;
                put_u32(w, 1);
                put_var_opaque(w, t);
            }
            Memo::Id(id) => {
                put_u32(w, 2);
                put_u64(w, *id);
            }
            Memo::Hash(h) => {
                put_u32(w, 3);
                w.extend_from_slice(h);
            }
            Memo::Return(h) => {
                put_u32(w, 4);
                w.extend_from_slice(h);
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => Memo::None,
            1 => Memo::Text(r.var_opaque(MAX_MEMO_TEXT)?.to_vec()),
            2 => Memo::Id(r.u64()?),
            3 => Memo::Hash(r.array()?),
            4 => Memo::Return(r.array()?),
            _ => return Err(Error::InvalidData),
        })
    }
}

/// `TimeBounds`: the UNIX times (seconds) a transaction is valid between;
/// a `max_time` of 0 means no upper bound.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TimeBounds {
    /// The earliest close time.
    pub min_time: u64,
    /// The latest close time (0: none).
    pub max_time: u64,
}

impl Xdr for TimeBounds {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        put_u64(w, self.min_time);
        put_u64(w, self.max_time);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(TimeBounds {
            min_time: r.u64()?,
            max_time: r.u64()?,
        })
    }
}

/// `LedgerBounds`: the ledgers a transaction is valid between; a
/// `max_ledger` of 0 means no upper bound.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct LedgerBounds {
    /// The first ledger.
    pub min_ledger: u32,
    /// The ledger the transaction must be included before (0: none).
    pub max_ledger: u32,
}

impl Xdr for LedgerBounds {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        put_u32(w, self.min_ledger);
        put_u32(w, self.max_ledger);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(LedgerBounds {
            min_ledger: r.u32()?,
            max_ledger: r.u32()?,
        })
    }
}

/// A `SignerKey`, as in a V2 precondition's extra signers.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum SignerKey {
    /// `SIGNER_KEY_TYPE_ED25519`.
    Ed25519([u8; 32]),
    /// `SIGNER_KEY_TYPE_PRE_AUTH_TX`.
    PreAuthTx([u8; 32]),
    /// `SIGNER_KEY_TYPE_HASH_X`.
    HashX([u8; 32]),
    /// `SIGNER_KEY_TYPE_ED25519_SIGNED_PAYLOAD` (an empty payload fails to
    /// decode with [`Error::InvalidLength`]).
    Ed25519SignedPayload(super::SignedPayload),
}

impl Xdr for SignerKey {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            SignerKey::Ed25519(k) => {
                put_u32(w, 0);
                w.extend_from_slice(k);
            }
            SignerKey::PreAuthTx(k) => {
                put_u32(w, 1);
                w.extend_from_slice(k);
            }
            SignerKey::HashX(k) => {
                put_u32(w, 2);
                w.extend_from_slice(k);
            }
            SignerKey::Ed25519SignedPayload(sp) => {
                put_u32(w, 3);
                w.extend_from_slice(&sp.ed25519);
                put_var_opaque(w, sp.payload());
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => SignerKey::Ed25519(r.array()?),
            1 => SignerKey::PreAuthTx(r.array()?),
            2 => SignerKey::HashX(r.array()?),
            3 => {
                let k = r.array()?;
                SignerKey::Ed25519SignedPayload(super::SignedPayload::new(k, r.var_opaque(64)?)?)
            }
            _ => return Err(Error::UnsupportedKeyType),
        })
    }
}

/// `PreconditionsV2` (CAP-21).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct PreconditionsV2 {
    /// The time bounds.
    pub time_bounds: Option<TimeBounds>,
    /// The ledger bounds.
    pub ledger_bounds: Option<LedgerBounds>,
    /// The lowest source-account sequence number the transaction is valid
    /// at (by default, its own `seq_num - 1`).
    pub min_seq_num: Option<i64>,
    /// The minimum age, in seconds, of the source account's sequence number.
    pub min_seq_age: u64,
    /// The minimum number of ledgers since the source account's sequence
    /// number changed.
    pub min_seq_ledger_gap: u32,
    /// Up to two signers whose signatures are also required.
    pub extra_signers: Vec<SignerKey>,
}

impl PreconditionsV2 {
    /// Preconditions that constrain nothing (fill in the fields).
    pub fn new() -> Self {
        Self::default()
    }
}

impl Xdr for PreconditionsV2 {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        check_len(self.extra_signers.len(), MAX_EXTRA_SIGNERS)?;
        put_option(w, &self.time_bounds, |w, t| t.write(w))?;
        put_option(w, &self.ledger_bounds, |w, l| l.write(w))?;
        put_option(w, &self.min_seq_num, |w, s| {
            put_i64(w, *s);
            Ok(())
        })?;
        put_u64(w, self.min_seq_age);
        put_u32(w, self.min_seq_ledger_gap);
        put_u32(w, self.extra_signers.len() as u32);
        for s in &self.extra_signers {
            s.write(w)?;
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(PreconditionsV2 {
            time_bounds: r.option(TimeBounds::read)?,
            ledger_bounds: r.option(LedgerBounds::read)?,
            min_seq_num: r.option(Reader::i64)?,
            min_seq_age: r.u64()?,
            min_seq_ledger_gap: r.u32()?,
            extra_signers: r.vec(MAX_EXTRA_SIGNERS, SignerKey::read)?,
        })
    }
}

/// A transaction's `Preconditions`.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub enum Preconditions {
    /// `PRECOND_NONE`.
    #[default]
    None,
    /// `PRECOND_TIME`: time bounds only.
    Time(TimeBounds),
    /// `PRECOND_V2`.
    V2(PreconditionsV2),
}

impl Xdr for Preconditions {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Preconditions::None => put_u32(w, 0),
            Preconditions::Time(t) => {
                put_u32(w, 1);
                t.write(w)?;
            }
            Preconditions::V2(v) => {
                put_u32(w, 2);
                v.write(w)?;
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => Preconditions::None,
            1 => Preconditions::Time(TimeBounds::read(r)?),
            2 => Preconditions::V2(PreconditionsV2::read(r)?),
            _ => return Err(Error::InvalidData),
        })
    }
}

// --- operations ---

/// The body of an [`Operation`]: the operation types modelled here.
/// Amounts are in stroops (10^-7 units); any other operation type fails to
/// decode with [`Error::UnsupportedField`].
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum OperationBody {
    /// `CREATE_ACCOUNT` (0).
    CreateAccount {
        /// The new account.
        destination: [u8; 32],
        /// Its starting balance, in stroops.
        starting_balance: i64,
    },
    /// `PAYMENT` (1).
    Payment {
        /// The recipient.
        destination: MuxedAccount,
        /// The asset sent.
        asset: Asset,
        /// The amount, in stroops.
        amount: i64,
    },
    /// `PATH_PAYMENT_STRICT_RECEIVE` (2).
    PathPaymentStrictReceive {
        /// The asset debited from the source.
        send_asset: Asset,
        /// The most `send_asset` to debit.
        send_max: i64,
        /// The recipient.
        destination: MuxedAccount,
        /// The asset the recipient receives.
        dest_asset: Asset,
        /// The exact amount of `dest_asset` received.
        dest_amount: i64,
        /// Up to 5 intermediate assets.
        path: Vec<Asset>,
    },
    /// `MANAGE_SELL_OFFER` (3).
    ManageSellOffer {
        /// The asset sold.
        selling: Asset,
        /// The asset bought.
        buying: Asset,
        /// The amount of `selling` (0 deletes the offer).
        amount: i64,
        /// The price of 1 unit of `selling` in `buying`.
        price: Price,
        /// The offer to update, or 0 for a new one.
        offer_id: i64,
    },
    /// `CREATE_PASSIVE_SELL_OFFER` (4).
    CreatePassiveSellOffer {
        /// The asset sold.
        selling: Asset,
        /// The asset bought.
        buying: Asset,
        /// The amount of `selling`.
        amount: i64,
        /// The price of 1 unit of `selling` in `buying`.
        price: Price,
    },
    /// `CHANGE_TRUST` (6).
    ChangeTrust {
        /// The asset or pool to trust.
        line: ChangeTrustAsset,
        /// The limit (0 removes the trust line).
        limit: i64,
    },
    /// `ACCOUNT_MERGE` (8).
    AccountMerge {
        /// The account receiving the lumens.
        destination: MuxedAccount,
    },
    /// `MANAGE_BUY_OFFER` (12).
    ManageBuyOffer {
        /// The asset sold.
        selling: Asset,
        /// The asset bought.
        buying: Asset,
        /// The amount of `buying` (0 deletes the offer).
        buy_amount: i64,
        /// The price of 1 unit of `buying` in `selling`.
        price: Price,
        /// The offer to update, or 0 for a new one.
        offer_id: i64,
    },
    /// `PATH_PAYMENT_STRICT_SEND` (13).
    PathPaymentStrictSend {
        /// The asset debited from the source.
        send_asset: Asset,
        /// The exact amount of `send_asset` debited.
        send_amount: i64,
        /// The recipient.
        destination: MuxedAccount,
        /// The asset the recipient receives.
        dest_asset: Asset,
        /// The least amount of `dest_asset` to receive.
        dest_min: i64,
        /// Up to 5 intermediate assets.
        path: Vec<Asset>,
    },
    /// `BUMP_SEQUENCE` (11).
    BumpSequence {
        /// The new sequence number.
        bump_to: i64,
    },
    /// `BEGIN_SPONSORING_FUTURE_RESERVES` (16).
    BeginSponsoringFutureReserves {
        /// The sponsored account.
        sponsored_id: [u8; 32],
    },
    /// `END_SPONSORING_FUTURE_RESERVES` (17).
    EndSponsoringFutureReserves,
    /// `SET_OPTIONS` (5).
    SetOptions(SetOptionsOp),
    /// `ALLOW_TRUST` (7), superseded by `SetTrustLineFlags`.
    AllowTrust {
        /// The account holding the trust line.
        trustor: [u8; 32],
        /// The asset (issued by the source account).
        asset: AssetCode,
        /// The new authorization flags.
        authorize: u32,
    },
    /// `INFLATION` (9), disabled since protocol 12.
    Inflation,
    /// `MANAGE_DATA` (10).
    ManageData {
        /// The entry's name (up to 64 bytes).
        data_name: Vec<u8>,
        /// Its value (up to 64 bytes), or `None` to delete it.
        data_value: Option<Vec<u8>>,
    },
    /// `CREATE_CLAIMABLE_BALANCE` (14).
    CreateClaimableBalance {
        /// The asset.
        asset: Asset,
        /// The amount, in stroops.
        amount: i64,
        /// Who may claim it, and when (1 to 10).
        claimants: Vec<Claimant>,
    },
    /// `CLAIM_CLAIMABLE_BALANCE` (15).
    ClaimClaimableBalance {
        /// The balance (its V0 hash).
        balance_id: [u8; 32],
    },
    /// `REVOKE_SPONSORSHIP` (18).
    RevokeSponsorship(RevokeSponsorship),
    /// `CLAWBACK` (19).
    Clawback {
        /// The asset (issued by the source account).
        asset: Asset,
        /// The account clawed back from.
        from: MuxedAccount,
        /// The amount, in stroops.
        amount: i64,
    },
    /// `CLAWBACK_CLAIMABLE_BALANCE` (20).
    ClawbackClaimableBalance {
        /// The balance (its V0 hash).
        balance_id: [u8; 32],
    },
    /// `SET_TRUST_LINE_FLAGS` (21).
    SetTrustLineFlags {
        /// The account holding the trust line.
        trustor: [u8; 32],
        /// The asset (issued by the source account).
        asset: Asset,
        /// Flags to clear.
        clear_flags: u32,
        /// Flags to set.
        set_flags: u32,
    },
    /// `LIQUIDITY_POOL_DEPOSIT` (22).
    LiquidityPoolDeposit {
        /// The pool.
        liquidity_pool_id: [u8; 32],
        /// The most of the first asset to deposit.
        max_amount_a: i64,
        /// The most of the second asset to deposit.
        max_amount_b: i64,
        /// The least deposit price (A per B).
        min_price: Price,
        /// The most deposit price (A per B).
        max_price: Price,
    },
    /// `LIQUIDITY_POOL_WITHDRAW` (23).
    LiquidityPoolWithdraw {
        /// The pool.
        liquidity_pool_id: [u8; 32],
        /// The pool shares to redeem.
        amount: i64,
        /// The least of the first asset to receive.
        min_amount_a: i64,
        /// The least of the second asset to receive.
        min_amount_b: i64,
    },
    /// `INVOKE_HOST_FUNCTION` (24): a Soroban call, upload or deployment.
    InvokeHostFunction(InvokeHostFunctionOp),
    /// `EXTEND_FOOTPRINT_TTL` (25): extends the TTL of the footprint's
    /// read-only entries.
    ExtendFootprintTtl {
        /// The ledgers from the current one they will live at least.
        extend_to: u32,
    },
    /// `RESTORE_FOOTPRINT` (26): restores the footprint's archived
    /// read-write entries.
    RestoreFootprint,
}

/// An `ExtensionPoint`, whose only arm is v0.
fn read_ext_v0(r: &mut Reader<'_>) -> Result<(), Error> {
    match r.u32()? {
        0 => Ok(()),
        _ => Err(Error::InvalidData),
    }
}

fn write_path(w: &mut Vec<u8>, path: &[Asset]) -> Result<(), Error> {
    check_len(path.len(), MAX_PATH)?;
    put_u32(w, path.len() as u32);
    path.iter().try_for_each(|a| a.write(w))
}

impl Xdr for OperationBody {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            OperationBody::CreateAccount {
                destination,
                starting_balance,
            } => {
                put_u32(w, 0);
                write_account_id(w, destination);
                put_i64(w, *starting_balance);
            }
            OperationBody::Payment {
                destination,
                asset,
                amount,
            } => {
                put_u32(w, 1);
                destination.write(w)?;
                asset.write(w)?;
                put_i64(w, *amount);
            }
            OperationBody::PathPaymentStrictReceive {
                send_asset,
                send_max,
                destination,
                dest_asset,
                dest_amount,
                path,
            } => {
                put_u32(w, 2);
                send_asset.write(w)?;
                put_i64(w, *send_max);
                destination.write(w)?;
                dest_asset.write(w)?;
                put_i64(w, *dest_amount);
                write_path(w, path)?;
            }
            OperationBody::ManageSellOffer {
                selling,
                buying,
                amount,
                price,
                offer_id,
            } => {
                put_u32(w, 3);
                selling.write(w)?;
                buying.write(w)?;
                put_i64(w, *amount);
                price.write(w)?;
                put_i64(w, *offer_id);
            }
            OperationBody::CreatePassiveSellOffer {
                selling,
                buying,
                amount,
                price,
            } => {
                put_u32(w, 4);
                selling.write(w)?;
                buying.write(w)?;
                put_i64(w, *amount);
                price.write(w)?;
            }
            OperationBody::ChangeTrust { line, limit } => {
                put_u32(w, 6);
                line.write(w)?;
                put_i64(w, *limit);
            }
            OperationBody::AccountMerge { destination } => {
                put_u32(w, 8);
                destination.write(w)?;
            }
            OperationBody::BumpSequence { bump_to } => {
                put_u32(w, 11);
                put_i64(w, *bump_to);
            }
            OperationBody::ManageBuyOffer {
                selling,
                buying,
                buy_amount,
                price,
                offer_id,
            } => {
                put_u32(w, 12);
                selling.write(w)?;
                buying.write(w)?;
                put_i64(w, *buy_amount);
                price.write(w)?;
                put_i64(w, *offer_id);
            }
            OperationBody::PathPaymentStrictSend {
                send_asset,
                send_amount,
                destination,
                dest_asset,
                dest_min,
                path,
            } => {
                put_u32(w, 13);
                send_asset.write(w)?;
                put_i64(w, *send_amount);
                destination.write(w)?;
                dest_asset.write(w)?;
                put_i64(w, *dest_min);
                write_path(w, path)?;
            }
            OperationBody::BeginSponsoringFutureReserves { sponsored_id } => {
                put_u32(w, 16);
                write_account_id(w, sponsored_id);
            }
            OperationBody::EndSponsoringFutureReserves => put_u32(w, 17),
            OperationBody::SetOptions(o) => {
                put_u32(w, 5);
                o.write(w)?;
            }
            OperationBody::AllowTrust {
                trustor,
                asset,
                authorize,
            } => {
                put_u32(w, 7);
                write_account_id(w, trustor);
                asset.write(w)?;
                put_u32(w, *authorize);
            }
            OperationBody::Inflation => put_u32(w, 9),
            OperationBody::ManageData {
                data_name,
                data_value,
            } => {
                check_len(data_name.len(), ledger::MAX_STRING64)?;
                put_u32(w, 10);
                put_var_opaque(w, data_name);
                put_option(w, data_value, |w, v| {
                    check_len(v.len(), ledger::MAX_STRING64)?;
                    put_var_opaque(w, v);
                    Ok(())
                })?;
            }
            OperationBody::CreateClaimableBalance {
                asset,
                amount,
                claimants,
            } => {
                put_u32(w, 14);
                asset.write(w)?;
                put_i64(w, *amount);
                ledger::write_claimants(w, claimants)?;
            }
            OperationBody::ClaimClaimableBalance { balance_id } => {
                put_u32(w, 15);
                write_balance_id(w, balance_id);
            }
            OperationBody::RevokeSponsorship(r) => {
                put_u32(w, 18);
                r.write(w)?;
            }
            OperationBody::Clawback {
                asset,
                from,
                amount,
            } => {
                put_u32(w, 19);
                asset.write(w)?;
                from.write(w)?;
                put_i64(w, *amount);
            }
            OperationBody::ClawbackClaimableBalance { balance_id } => {
                put_u32(w, 20);
                write_balance_id(w, balance_id);
            }
            OperationBody::SetTrustLineFlags {
                trustor,
                asset,
                clear_flags,
                set_flags,
            } => {
                put_u32(w, 21);
                write_account_id(w, trustor);
                asset.write(w)?;
                put_u32(w, *clear_flags);
                put_u32(w, *set_flags);
            }
            OperationBody::LiquidityPoolDeposit {
                liquidity_pool_id,
                max_amount_a,
                max_amount_b,
                min_price,
                max_price,
            } => {
                put_u32(w, 22);
                w.extend_from_slice(liquidity_pool_id);
                put_i64(w, *max_amount_a);
                put_i64(w, *max_amount_b);
                min_price.write(w)?;
                max_price.write(w)?;
            }
            OperationBody::LiquidityPoolWithdraw {
                liquidity_pool_id,
                amount,
                min_amount_a,
                min_amount_b,
            } => {
                put_u32(w, 23);
                w.extend_from_slice(liquidity_pool_id);
                put_i64(w, *amount);
                put_i64(w, *min_amount_a);
                put_i64(w, *min_amount_b);
            }
            OperationBody::InvokeHostFunction(op) => {
                put_u32(w, 24);
                op.write(w)?;
            }
            OperationBody::ExtendFootprintTtl { extend_to } => {
                put_u32(w, 25);
                put_u32(w, 0); // ext: v0
                put_u32(w, *extend_to);
            }
            OperationBody::RestoreFootprint => {
                put_u32(w, 26);
                put_u32(w, 0); // ext: v0
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => OperationBody::CreateAccount {
                destination: read_account_id(r)?,
                starting_balance: r.i64()?,
            },
            1 => OperationBody::Payment {
                destination: MuxedAccount::read(r)?,
                asset: Asset::read(r)?,
                amount: r.i64()?,
            },
            2 => OperationBody::PathPaymentStrictReceive {
                send_asset: Asset::read(r)?,
                send_max: r.i64()?,
                destination: MuxedAccount::read(r)?,
                dest_asset: Asset::read(r)?,
                dest_amount: r.i64()?,
                path: r.vec(MAX_PATH, Asset::read)?,
            },
            3 => OperationBody::ManageSellOffer {
                selling: Asset::read(r)?,
                buying: Asset::read(r)?,
                amount: r.i64()?,
                price: Price::read(r)?,
                offer_id: r.i64()?,
            },
            4 => OperationBody::CreatePassiveSellOffer {
                selling: Asset::read(r)?,
                buying: Asset::read(r)?,
                amount: r.i64()?,
                price: Price::read(r)?,
            },
            6 => OperationBody::ChangeTrust {
                line: ChangeTrustAsset::read(r)?,
                limit: r.i64()?,
            },
            8 => OperationBody::AccountMerge {
                destination: MuxedAccount::read(r)?,
            },
            11 => OperationBody::BumpSequence { bump_to: r.i64()? },
            12 => OperationBody::ManageBuyOffer {
                selling: Asset::read(r)?,
                buying: Asset::read(r)?,
                buy_amount: r.i64()?,
                price: Price::read(r)?,
                offer_id: r.i64()?,
            },
            13 => OperationBody::PathPaymentStrictSend {
                send_asset: Asset::read(r)?,
                send_amount: r.i64()?,
                destination: MuxedAccount::read(r)?,
                dest_asset: Asset::read(r)?,
                dest_min: r.i64()?,
                path: r.vec(MAX_PATH, Asset::read)?,
            },
            16 => OperationBody::BeginSponsoringFutureReserves {
                sponsored_id: read_account_id(r)?,
            },
            17 => OperationBody::EndSponsoringFutureReserves,
            5 => OperationBody::SetOptions(SetOptionsOp::read(r)?),
            7 => OperationBody::AllowTrust {
                trustor: read_account_id(r)?,
                asset: AssetCode::read(r)?,
                authorize: r.u32()?,
            },
            9 => OperationBody::Inflation,
            10 => OperationBody::ManageData {
                data_name: r.var_opaque(ledger::MAX_STRING64)?.to_vec(),
                data_value: r.option(|r| Ok(r.var_opaque(ledger::MAX_STRING64)?.to_vec()))?,
            },
            14 => OperationBody::CreateClaimableBalance {
                asset: Asset::read(r)?,
                amount: r.i64()?,
                claimants: ledger::read_claimants(r)?,
            },
            15 => OperationBody::ClaimClaimableBalance {
                balance_id: read_balance_id(r)?,
            },
            18 => OperationBody::RevokeSponsorship(RevokeSponsorship::read(r)?),
            19 => OperationBody::Clawback {
                asset: Asset::read(r)?,
                from: MuxedAccount::read(r)?,
                amount: r.i64()?,
            },
            20 => OperationBody::ClawbackClaimableBalance {
                balance_id: read_balance_id(r)?,
            },
            21 => OperationBody::SetTrustLineFlags {
                trustor: read_account_id(r)?,
                asset: Asset::read(r)?,
                clear_flags: r.u32()?,
                set_flags: r.u32()?,
            },
            22 => OperationBody::LiquidityPoolDeposit {
                liquidity_pool_id: r.array()?,
                max_amount_a: r.i64()?,
                max_amount_b: r.i64()?,
                min_price: Price::read(r)?,
                max_price: Price::read(r)?,
            },
            23 => OperationBody::LiquidityPoolWithdraw {
                liquidity_pool_id: r.array()?,
                amount: r.i64()?,
                min_amount_a: r.i64()?,
                min_amount_b: r.i64()?,
            },
            24 => OperationBody::InvokeHostFunction(InvokeHostFunctionOp::read(r)?),
            25 => {
                read_ext_v0(r)?;
                OperationBody::ExtendFootprintTtl {
                    extend_to: r.u32()?,
                }
            }
            26 => {
                read_ext_v0(r)?;
                OperationBody::RestoreFootprint
            }
            _ => return Err(Error::UnsupportedField),
        })
    }
}

/// An `Operation`: a body and, optionally, its own source account (by
/// default the transaction's).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Operation {
    /// The operation's source account, if not the transaction's.
    pub source_account: Option<MuxedAccount>,
    /// What the operation does.
    pub body: OperationBody,
}

impl Operation {
    /// An operation on the transaction's source account.
    pub fn new(body: OperationBody) -> Self {
        Operation {
            source_account: None,
            body,
        }
    }

    /// The operation with `source` as its source account.
    pub fn with_source(mut self, source: MuxedAccount) -> Self {
        self.source_account = Some(source);
        self
    }
}

impl Xdr for Operation {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        put_option(w, &self.source_account, |w, s| s.write(w))?;
        self.body.write(w)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Operation {
            source_account: r.option(MuxedAccount::read)?,
            body: OperationBody::read(r)?,
        })
    }
}

// --- transactions and envelopes ---

/// A (v1) `Transaction`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Transaction {
    /// The source account, which pays the fee and whose sequence number
    /// is used.
    pub source_account: MuxedAccount,
    /// The total fee, in stroops (at least the base fee times the number
    /// of operations).
    pub fee: u32,
    /// The sequence number: the source account's current one plus one.
    pub seq_num: i64,
    /// When the transaction is valid.
    pub cond: Preconditions,
    /// The memo.
    pub memo: Memo,
    /// The operations (1 to 100).
    pub operations: Vec<Operation>,
    /// A Soroban transaction's resources and resource fee (`ext` v1).
    pub soroban_data: Option<SorobanTransactionData>,
}

impl Transaction {
    /// A transaction with no preconditions, no memo and no operations yet.
    pub fn new(source_account: MuxedAccount, fee: u32, seq_num: i64) -> Self {
        Transaction {
            source_account,
            fee,
            seq_num,
            cond: Preconditions::None,
            memo: Memo::None,
            operations: Vec::new(),
            soroban_data: None,
        }
    }

    /// The transaction hash on the network of `network_id` (see
    /// [`network_id`](super::network_id)): what its signers sign, and its id.
    pub fn hash(&self, network_id: &[u8; 32]) -> Result<[u8; 32], Error> {
        Ok(super::transaction_hash(
            network_id,
            ENVELOPE_TYPE_TX,
            &self.to_xdr()?,
        ))
    }
}

impl Xdr for Transaction {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        check_len(self.operations.len(), MAX_OPERATIONS)?;
        self.source_account.write(w)?;
        put_u32(w, self.fee);
        put_i64(w, self.seq_num);
        self.cond.write(w)?;
        self.memo.write(w)?;
        put_u32(w, self.operations.len() as u32);
        for op in &self.operations {
            op.write(w)?;
        }
        match &self.soroban_data {
            None => put_u32(w, 0),
            Some(d) => {
                put_u32(w, 1);
                d.write(w)?;
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Transaction {
            source_account: MuxedAccount::read(r)?,
            fee: r.u32()?,
            seq_num: r.i64()?,
            cond: Preconditions::read(r)?,
            memo: Memo::read(r)?,
            operations: r.vec(MAX_OPERATIONS, Operation::read)?,
            soroban_data: match r.u32()? {
                0 => None,
                1 => Some(SorobanTransactionData::read(r)?),
                _ => return Err(Error::InvalidData),
            },
        })
    }
}

xdr_methods!(Transaction, "transaction");

fn write_signatures(w: &mut Vec<u8>, sigs: &[DecoratedSignature]) -> Result<(), Error> {
    check_len(sigs.len(), MAX_SIGNATURES)?;
    put_u32(w, sigs.len() as u32);
    for s in sigs {
        w.extend_from_slice(&s.hint);
        put_var_opaque(w, s.signature());
    }
    Ok(())
}

fn read_signatures(r: &mut Reader<'_>) -> Result<Vec<DecoratedSignature>, Error> {
    r.vec(MAX_SIGNATURES, |r| {
        let hint = r.array()?;
        DecoratedSignature::new(hint, r.var_opaque(64)?)
    })
}

/// A `TransactionV1Envelope`: a transaction and its signatures.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct TransactionV1Envelope {
    /// The transaction.
    pub tx: Transaction,
    /// Its signatures (up to 20).
    pub signatures: Vec<DecoratedSignature>,
}

impl TransactionV1Envelope {
    /// An unsigned envelope.
    pub fn new(tx: Transaction) -> Self {
        TransactionV1Envelope {
            tx,
            signatures: Vec::new(),
        }
    }

    /// Signs the transaction with an ed25519 seed and appends the
    /// signature.
    pub fn sign(&mut self, network_id: &[u8; 32], seed: &[u8; 32]) -> Result<(), Error> {
        let hash = self.tx.hash(network_id)?;
        check_len(self.signatures.len() + 1, MAX_SIGNATURES)?;
        self.signatures.push(super::sign_hash(seed, &hash));
        Ok(())
    }
}

impl Xdr for TransactionV1Envelope {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.tx.write(w)?;
        write_signatures(w, &self.signatures)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(TransactionV1Envelope {
            tx: Transaction::read(r)?,
            signatures: read_signatures(r)?,
        })
    }
}

/// A legacy `TransactionV0` (before protocol 13): an ed25519 source, and
/// time bounds as the only precondition.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct TransactionV0 {
    /// The source account's ed25519 key.
    pub source_account_ed25519: [u8; 32],
    /// The total fee, in stroops.
    pub fee: u32,
    /// The sequence number.
    pub seq_num: i64,
    /// The time bounds.
    pub time_bounds: Option<TimeBounds>,
    /// The memo.
    pub memo: Memo,
    /// The operations (1 to 100).
    pub operations: Vec<Operation>,
}

impl TransactionV0 {
    /// The same transaction in the v1 form: a `KEY_TYPE_ED25519` source
    /// and `PRECOND_NONE` or `PRECOND_TIME`.
    pub fn to_v1(&self) -> Transaction {
        Transaction {
            source_account: MuxedAccount::Ed25519(self.source_account_ed25519),
            fee: self.fee,
            seq_num: self.seq_num,
            cond: self
                .time_bounds
                .map_or(Preconditions::None, Preconditions::Time),
            memo: self.memo.clone(),
            operations: self.operations.clone(),
            soroban_data: None,
        }
    }

    /// The transaction hash on the network of `network_id`. As in
    /// stellar-core (`TransactionFrame::getContentsHash`), it is the hash
    /// of the v1 form ([`to_v1`](Self::to_v1)): the signature base is
    /// `network_id || ENVELOPE_TYPE_TX || KEY_TYPE_ED25519 (0) || tx_v0`,
    /// whose bytes are those of the v1 transaction.
    pub fn hash(&self, network_id: &[u8; 32]) -> Result<[u8; 32], Error> {
        self.to_v1().hash(network_id)
    }
}

impl Xdr for TransactionV0 {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        check_len(self.operations.len(), MAX_OPERATIONS)?;
        w.extend_from_slice(&self.source_account_ed25519);
        put_u32(w, self.fee);
        put_i64(w, self.seq_num);
        put_option(w, &self.time_bounds, |w, t| t.write(w))?;
        self.memo.write(w)?;
        put_u32(w, self.operations.len() as u32);
        for op in &self.operations {
            op.write(w)?;
        }
        put_u32(w, 0); // ext: v0
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let tx = TransactionV0 {
            source_account_ed25519: r.array()?,
            fee: r.u32()?,
            seq_num: r.i64()?,
            time_bounds: r.option(TimeBounds::read)?,
            memo: Memo::read(r)?,
            operations: r.vec(MAX_OPERATIONS, Operation::read)?,
        };
        read_ext_v0(r)?;
        Ok(tx)
    }
}

xdr_methods!(TransactionV0, "legacy v0 transaction");

/// A `TransactionV0Envelope`: a legacy transaction and its signatures.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct TransactionV0Envelope {
    /// The transaction.
    pub tx: TransactionV0,
    /// Its signatures (up to 20).
    pub signatures: Vec<DecoratedSignature>,
}

impl TransactionV0Envelope {
    /// An unsigned envelope.
    pub fn new(tx: TransactionV0) -> Self {
        TransactionV0Envelope {
            tx,
            signatures: Vec::new(),
        }
    }

    /// The same envelope in the v1 form, with the same signatures (which
    /// stay valid: the hash is the same).
    pub fn to_v1(&self) -> TransactionV1Envelope {
        TransactionV1Envelope {
            tx: self.tx.to_v1(),
            signatures: self.signatures.clone(),
        }
    }
}

impl Xdr for TransactionV0Envelope {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.tx.write(w)?;
        write_signatures(w, &self.signatures)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(TransactionV0Envelope {
            tx: TransactionV0::read(r)?,
            signatures: read_signatures(r)?,
        })
    }
}

/// A `FeeBumpTransaction`: a fee source paying a new, higher fee for a
/// signed inner transaction.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct FeeBumpTransaction {
    /// The account paying the fee.
    pub fee_source: MuxedAccount,
    /// The total fee, in stroops, inner transaction included.
    pub fee: i64,
    /// The signed inner transaction.
    pub inner_tx: TransactionV1Envelope,
}

impl FeeBumpTransaction {
    /// A fee bump of `inner_tx`.
    pub fn new(fee_source: MuxedAccount, fee: i64, inner_tx: TransactionV1Envelope) -> Self {
        FeeBumpTransaction {
            fee_source,
            fee,
            inner_tx,
        }
    }

    /// The fee-bump hash on the network of `network_id`: what the fee
    /// source signs, and the id of the whole transaction.
    pub fn hash(&self, network_id: &[u8; 32]) -> Result<[u8; 32], Error> {
        Ok(super::transaction_hash(
            network_id,
            ENVELOPE_TYPE_TX_FEE_BUMP,
            &self.to_xdr()?,
        ))
    }
}

impl Xdr for FeeBumpTransaction {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.fee_source.write(w)?;
        put_i64(w, self.fee);
        put_u32(w, ENVELOPE_TYPE_TX);
        self.inner_tx.write(w)?;
        put_u32(w, 0); // ext: v0
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let fee_source = MuxedAccount::read(r)?;
        let fee = r.i64()?;
        if r.u32()? != ENVELOPE_TYPE_TX {
            return Err(Error::UnsupportedTxType);
        }
        let inner_tx = TransactionV1Envelope::read(r)?;
        if r.u32()? != 0 {
            return Err(Error::UnsupportedField);
        }
        Ok(FeeBumpTransaction {
            fee_source,
            fee,
            inner_tx,
        })
    }
}

xdr_methods!(FeeBumpTransaction, "fee-bump transaction");

/// A `FeeBumpTransactionEnvelope`: a fee bump and the fee source's
/// signatures.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct FeeBumpTransactionEnvelope {
    /// The fee bump.
    pub tx: FeeBumpTransaction,
    /// Its signatures (up to 20).
    pub signatures: Vec<DecoratedSignature>,
}

impl FeeBumpTransactionEnvelope {
    /// An unsigned envelope.
    pub fn new(tx: FeeBumpTransaction) -> Self {
        FeeBumpTransactionEnvelope {
            tx,
            signatures: Vec::new(),
        }
    }

    /// Signs the fee bump with an ed25519 seed and appends the signature.
    pub fn sign(&mut self, network_id: &[u8; 32], seed: &[u8; 32]) -> Result<(), Error> {
        let hash = self.tx.hash(network_id)?;
        check_len(self.signatures.len() + 1, MAX_SIGNATURES)?;
        self.signatures.push(super::sign_hash(seed, &hash));
        Ok(())
    }
}

impl Xdr for FeeBumpTransactionEnvelope {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.tx.write(w)?;
        write_signatures(w, &self.signatures)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(FeeBumpTransactionEnvelope {
            tx: FeeBumpTransaction::read(r)?,
            signatures: read_signatures(r)?,
        })
    }
}

/// A `TransactionEnvelope`: what is submitted to the network (Horizon's
/// `envelope_xdr`, in base64).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum TransactionEnvelope {
    /// `ENVELOPE_TYPE_TX`.
    Tx(TransactionV1Envelope),
    /// `ENVELOPE_TYPE_TX_FEE_BUMP`.
    FeeBump(FeeBumpTransactionEnvelope),
    /// `ENVELOPE_TYPE_TX_V0`: a legacy transaction.
    TxV0(TransactionV0Envelope),
}

impl TransactionEnvelope {
    /// The transaction's id on the network of `network_id`: the hash of
    /// the transaction, or of the fee bump.
    pub fn hash(&self, network_id: &[u8; 32]) -> Result<[u8; 32], Error> {
        match self {
            TransactionEnvelope::Tx(e) => e.tx.hash(network_id),
            TransactionEnvelope::FeeBump(e) => e.tx.hash(network_id),
            TransactionEnvelope::TxV0(e) => e.tx.hash(network_id),
        }
    }

    /// The envelope's own signatures (for a fee bump, the fee source's;
    /// the inner transaction's are in its `inner_tx`).
    pub fn signatures(&self) -> &[DecoratedSignature] {
        match self {
            TransactionEnvelope::Tx(e) => &e.signatures,
            TransactionEnvelope::FeeBump(e) => &e.signatures,
            TransactionEnvelope::TxV0(e) => &e.signatures,
        }
    }

    /// Signs the envelope's [`hash`](Self::hash) with an ed25519 seed and
    /// appends the signature.
    pub fn sign(&mut self, network_id: &[u8; 32], seed: &[u8; 32]) -> Result<(), Error> {
        match self {
            TransactionEnvelope::Tx(e) => e.sign(network_id, seed),
            TransactionEnvelope::FeeBump(e) => e.sign(network_id, seed),
            TransactionEnvelope::TxV0(e) => {
                let hash = e.tx.hash(network_id)?;
                check_len(e.signatures.len() + 1, MAX_SIGNATURES)?;
                e.signatures.push(super::sign_hash(seed, &hash));
                Ok(())
            }
        }
    }
}

impl Xdr for TransactionEnvelope {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            TransactionEnvelope::Tx(e) => {
                put_u32(w, ENVELOPE_TYPE_TX);
                e.write(w)
            }
            TransactionEnvelope::FeeBump(e) => {
                put_u32(w, ENVELOPE_TYPE_TX_FEE_BUMP);
                e.write(w)
            }
            TransactionEnvelope::TxV0(e) => {
                put_u32(w, ENVELOPE_TYPE_TX_V0);
                e.write(w)
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.u32()? {
            ENVELOPE_TYPE_TX => Ok(TransactionEnvelope::Tx(TransactionV1Envelope::read(r)?)),
            ENVELOPE_TYPE_TX_FEE_BUMP => Ok(TransactionEnvelope::FeeBump(
                FeeBumpTransactionEnvelope::read(r)?,
            )),
            ENVELOPE_TYPE_TX_V0 => Ok(TransactionEnvelope::TxV0(TransactionV0Envelope::read(r)?)),
            _ => Err(Error::UnsupportedTxType),
        }
    }
}

xdr_methods!(TransactionEnvelope, "transaction envelope");
