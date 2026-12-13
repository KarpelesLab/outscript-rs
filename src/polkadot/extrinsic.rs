//! Signed extrinsics (format version 4) in SCALE: calls, the signed
//! extensions, the signing payload, signing, encoding, decoding and the
//! extrinsic hash. No heap (with `alloc`, `Vec` conveniences too).
//!
//! An extrinsic is `compact(length) || 0x84 || address || signature ||
//! extra || call`, where `extra` holds the explicit data of the signed
//! extensions. Format 5 adds general transactions ([`GeneralExtrinsic`],
//! `0x45 || extension version || extra || call`), which carry no signature
//! of their own (a transaction extension authorizes them), and bare
//! extrinsics of either format ([`BareExtrinsic`], `0x04` or `0x05 ||
//! call`); [`Extrinsic`] reads any of them. This is `sp_runtime`'s
//! `generic::UncheckedExtrinsic` (polkadot-sdk commit
//! `c1fffe5c5d4e81bd0611a2ef428f6a09f18b24e2`). The current Polkadot, Kusama and Asset Hub runtimes (spec
//! version 2007001) carry, in order: `AuthorizeCall`, `CheckNonZeroSender`,
//! `CheckSpecVersion`, `CheckTxVersion`, `CheckGenesis`, `CheckMortality`,
//! `CheckNonce`, `CheckWeight`, `ChargeTransactionPayment` (relay chains)
//! or `ChargeAssetTxPayment` (Asset Hub), `PrevalidateAttests` (Polkadot
//! and Asset Hub), `CheckMetadataHash`, and on Asset Hub `EthSetOrigin`
//! and `StorageWeightReclaim`. Only the mortality, nonce, payment and
//! metadata-hash extensions put bytes in `extra` ([`Extra`]); the spec and
//! transaction versions, the genesis hash, the mortality checkpoint and the
//! metadata hash are signed without being sent ([`Additional`]).
//!
//! Pallet and call indices differ per runtime, so calls take a
//! [`CallIndex`]; the constants here are those of the runtimes named, read
//! from their metadata (`state_getMetadata`, spec version 2007001,
//! December 2026).

use purecrypto::hash::Blake2bMac;

use super::scale::{Reader, compact};
use super::sr25519::Sr25519Keypair;
use super::ss58::AccountId32;
use crate::Error;
use crate::InlineBytes;
#[cfg(feature = "alloc")]
use crate::prelude::*;

/// The version byte of a signed extrinsic of format 4.
pub const SIGNED_V4: u8 = 0x84;
/// The version byte of a bare extrinsic (an inherent or unsigned
/// transaction) of format 4.
pub const BARE_V4: u8 = 0x04;
/// The version byte of a bare extrinsic of format 5.
pub const BARE_V5: u8 = 0x05;
/// The version byte of a general transaction of format 5.
pub const GENERAL_V5: u8 = 0x45;
/// The transaction extension version whose explicit data is [`Extra`]:
/// version 0, the only one current runtimes accept.
pub const EXTENSION_V0: u8 = 0;

/// The longest [`MultiAddress::Raw`] address: what still fits the 64-byte
/// transfer calls ([`balances_transfer`], [`assets_transfer`]).
pub const MAX_RAW_ADDRESS_LEN: usize = 38;

/// A pallet and call index pair, the first two bytes of a call.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CallIndex {
    /// The pallet index.
    pub pallet: u8,
    /// The call index within the pallet.
    pub call: u8,
}

impl CallIndex {
    /// The pair `(pallet, call)`.
    pub const fn new(pallet: u8, call: u8) -> Self {
        CallIndex { pallet, call }
    }
}

/// Polkadot relay chain: `Balances.transfer_allow_death` (pallet 5).
pub const POLKADOT_TRANSFER_ALLOW_DEATH: CallIndex = CallIndex::new(5, 0);
/// Polkadot relay chain: `Balances.transfer_keep_alive`.
pub const POLKADOT_TRANSFER_KEEP_ALIVE: CallIndex = CallIndex::new(5, 3);
/// Kusama relay chain: `Balances.transfer_allow_death` (pallet 4).
pub const KUSAMA_TRANSFER_ALLOW_DEATH: CallIndex = CallIndex::new(4, 0);
/// Kusama relay chain: `Balances.transfer_keep_alive`.
pub const KUSAMA_TRANSFER_KEEP_ALIVE: CallIndex = CallIndex::new(4, 3);
/// Polkadot and Kusama Asset Hub: `Balances.transfer_allow_death` (pallet
/// 10).
pub const ASSET_HUB_TRANSFER_ALLOW_DEATH: CallIndex = CallIndex::new(10, 0);
/// Polkadot and Kusama Asset Hub: `Balances.transfer_keep_alive`.
pub const ASSET_HUB_TRANSFER_KEEP_ALIVE: CallIndex = CallIndex::new(10, 3);
/// Polkadot and Kusama Asset Hub: `Assets.transfer` (pallet 50).
pub const ASSET_HUB_ASSETS_TRANSFER: CallIndex = CallIndex::new(50, 8);
/// Polkadot and Kusama Asset Hub: `Assets.transfer_keep_alive`.
pub const ASSET_HUB_ASSETS_TRANSFER_KEEP_ALIVE: CallIndex = CallIndex::new(50, 9);
/// The index of the `Assets` pallet on Polkadot and Kusama Asset Hub.
pub const ASSET_HUB_ASSETS_PALLET: u8 = 50;

/// The id of Tether USD (USDT) in Polkadot Asset Hub's `Assets` pallet.
pub const USDT_ASSET_ID: u32 = 1984;
/// The id of USD Coin (USDC) in Polkadot Asset Hub's `Assets` pallet.
pub const USDC_ASSET_ID: u32 = 1337;

/// The genesis hash of Polkadot.
pub const POLKADOT_GENESIS: [u8; 32] =
    hex32("91b171bb158e2d3848fa23a9f1c25182fb8e20313b2c1eb49219da7a70ce90c3");
/// The genesis hash of Kusama.
pub const KUSAMA_GENESIS: [u8; 32] =
    hex32("b0a8d493285c2df73290dfb7e61f870f17b41801197a149ca93654499ea3dafe");
/// The genesis hash of Polkadot Asset Hub.
pub const POLKADOT_ASSET_HUB_GENESIS: [u8; 32] =
    hex32("68d56f15f85d3136970ec16946040bc1752654e906147f7e43e9d539d7c3de2f");
/// The genesis hash of Kusama Asset Hub.
pub const KUSAMA_ASSET_HUB_GENESIS: [u8; 32] =
    hex32("48239ef607d7928874027a43a67689209727dfb3d3dc5e5b03a39bdc2eda771a");

const fn hex32(s: &str) -> [u8; 32] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex"),
        }
    }
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// A destination or signer address (`sp_runtime::MultiAddress`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum MultiAddress {
    /// An account id (variant 0), the usual form.
    Id(AccountId32),
    /// An account index (variant 1).
    Index(u32),
    /// Raw address bytes of any length (variant 2), up to
    /// [`MAX_RAW_ADDRESS_LEN`] here.
    Raw(InlineBytes<MAX_RAW_ADDRESS_LEN>),
    /// A 32-byte raw address (variant 3).
    Address32([u8; 32]),
    /// A 20-byte raw address (variant 4).
    Address20([u8; 20]),
}

impl From<AccountId32> for MultiAddress {
    fn from(a: AccountId32) -> Self {
        MultiAddress::Id(a)
    }
}

impl MultiAddress {
    fn encode(&self, out: &mut dyn Out) {
        match self {
            MultiAddress::Id(a) => {
                out.put(&[0]);
                out.put(&a.0);
            }
            MultiAddress::Index(i) => {
                out.put(&[1]);
                out.put(compact(u128::from(*i)).as_bytes());
            }
            MultiAddress::Raw(a) => {
                out.put(&[2]);
                out.put(compact(a.len() as u128).as_bytes());
                out.put(a);
            }
            MultiAddress::Address32(a) => {
                out.put(&[3]);
                out.put(a);
            }
            MultiAddress::Address20(a) => {
                out.put(&[4]);
                out.put(a);
            }
        }
    }

    /// A raw address, or `None` if longer than [`MAX_RAW_ADDRESS_LEN`].
    pub fn raw(bytes: &[u8]) -> Option<Self> {
        InlineBytes::from_slice(bytes).map(MultiAddress::Raw)
    }

    /// Reads a `MultiAddress`; a `Raw` address longer than
    /// [`MAX_RAW_ADDRESS_LEN`] fails with [`Error::TooLarge`].
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u8()? {
            0 => MultiAddress::Id(AccountId32(r.array()?)),
            1 => MultiAddress::Index(r.compact_u32()?),
            2 => {
                let len = usize::try_from(r.compact()?).map_err(|_| Error::TooLarge)?;
                if len > MAX_RAW_ADDRESS_LEN {
                    return Err(Error::TooLarge);
                }
                MultiAddress::Raw(InlineBytes::from_slice(r.take(len)?).expect("checked length"))
            }
            3 => MultiAddress::Address32(r.array()?),
            4 => MultiAddress::Address20(r.array()?),
            _ => return Err(Error::InvalidData),
        })
    }
}

/// A signature of one of the three key types (`sp_runtime::MultiSignature`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum MultiSignature {
    /// An ed25519 signature (variant 0).
    Ed25519([u8; 64]),
    /// An sr25519 signature (variant 1).
    Sr25519([u8; 64]),
    /// A secp256k1 ECDSA signature `r || s || recovery id` of the
    /// BLAKE2b-256 of the message (variant 2).
    Ecdsa([u8; 65]),
}

impl MultiSignature {
    fn encode(&self, out: &mut dyn Out) {
        match self {
            MultiSignature::Ed25519(s) => {
                out.put(&[0]);
                out.put(s);
            }
            MultiSignature::Sr25519(s) => {
                out.put(&[1]);
                out.put(s);
            }
            MultiSignature::Ecdsa(s) => {
                out.put(&[2]);
                out.put(s);
            }
        }
    }

    /// Reads a `MultiSignature`.
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u8()? {
            0 => MultiSignature::Ed25519(r.array()?),
            1 => MultiSignature::Sr25519(r.array()?),
            2 => MultiSignature::Ecdsa(r.array()?),
            _ => return Err(Error::InvalidData),
        })
    }

    /// Whether this is `account`'s signature of `msg`: for sr25519 and
    /// ed25519 the account is the public key, for ECDSA the key recovered
    /// from the signature must hash to it.
    pub fn verify(&self, msg: &[u8], account: &AccountId32) -> bool {
        match self {
            MultiSignature::Sr25519(sig) => {
                super::sr25519::Sr25519PublicKey::from_bytes(&account.0)
                    .is_ok_and(|pk| pk.verify(msg, sig))
            }
            MultiSignature::Ed25519(sig) => crate::crypto::ed25519::verify(&account.0, msg, sig),
            MultiSignature::Ecdsa(sig) => {
                let hash = purecrypto::hash::blake2b256(msg);
                let mut r = [0u8; 32];
                let mut s = [0u8; 32];
                r.copy_from_slice(&sig[..32]);
                s.copy_from_slice(&sig[32..64]);
                crate::crypto::secp256k1::recover_public_key(&r, &s, sig[64], &hash).is_ok_and(
                    |pk| AccountId32::from_ecdsa_public(&pk.serialize_compressed()) == *account,
                )
            }
        }
    }
}

/// A transaction's mortality (`sp_runtime::generic::Era`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Era {
    /// Valid forever (checkpoint: the genesis hash).
    Immortal,
    /// Valid for `period` blocks from the block at `phase` modulo `period`
    /// (checkpoint: that block's hash).
    Mortal {
        /// The length of the validity window: a power of two, 4 to 65536.
        period: u64,
        /// The window's start, modulo `period`.
        phase: u64,
    },
}

impl Era {
    /// The era of a transaction valid for about `period` blocks from block
    /// `current`, as `Era::mortal` makes it: the period rounded up to a
    /// power of two within 4..=65536, the phase quantized.
    pub fn mortal(period: u64, current: u64) -> Self {
        let period = period
            .checked_next_power_of_two()
            .unwrap_or(1 << 16)
            .clamp(4, 1 << 16);
        let phase = current % period;
        let q = (period >> 12).max(1);
        Era::Mortal {
            period,
            phase: phase / q * q,
        }
    }

    /// Whether this era can be represented exactly in SCALE, including the
    /// phase quantization for periods longer than 4096 blocks. Eras created
    /// with [`Self::mortal`] or [`Self::decode`] are always valid.
    pub fn is_valid(&self) -> bool {
        match *self {
            Era::Immortal => true,
            Era::Mortal { period, phase } => *self == Self::mortal(period, phase),
        }
    }

    /// The first block of the window that `current` belongs to: the block
    /// whose hash the transaction signs (0, genesis, when immortal).
    /// A manually constructed zero period gives an empty window at `phase`.
    pub fn birth(&self, current: u64) -> u64 {
        match *self {
            Era::Immortal => 0,
            Era::Mortal { period: 0, phase } => phase,
            Era::Mortal { period, phase } => (current.max(phase) - phase) / period * period + phase,
        }
    }

    /// The first block at which the transaction is no longer valid,
    /// saturating at `u64::MAX`.
    pub fn death(&self, current: u64) -> u64 {
        match *self {
            Era::Immortal => u64::MAX,
            Era::Mortal { period, .. } => self.birth(current).saturating_add(period),
        }
    }

    /// The encoding: one zero byte when immortal, else two bytes.
    /// For a manually constructed era, check [`Self::is_valid`] first.
    pub fn encode(&self) -> InlineBytes<2> {
        let mut out = InlineBytes::new();
        match *self {
            Era::Immortal => {
                out.push(0);
            }
            Era::Mortal { period, phase } => {
                let q = (period >> 12).max(1);
                let enc = (period.trailing_zeros().saturating_sub(1).clamp(1, 15) as u16)
                    | (((phase / q) << 4) as u16);
                out.extend_from_slice(&enc.to_le_bytes());
            }
        }
        out
    }

    /// Reads an era; fails with [`Error::InvalidData`] for an impossible
    /// period and phase.
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let first = r.u8()?;
        if first == 0 {
            return Ok(Era::Immortal);
        }
        let enc = u64::from(first) | (u64::from(r.u8()?) << 8);
        let period = 2u64 << (enc % 16);
        let q = (period >> 12).max(1);
        let phase = (enc >> 4) * q;
        if period >= 4 && phase < period {
            Ok(Era::Mortal { period, phase })
        } else {
            Err(Error::InvalidData)
        }
    }
}

/// The asset fees are paid in under `ChargeAssetTxPayment`: an encoded
/// XCM (v5) `Location`, relative to Asset Hub.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FeeAsset(InlineBytes<96>);

impl FeeAsset {
    /// The location of an asset of Asset Hub's `Assets` pallet,
    /// `{ parents: 0, interior: X2(PalletInstance(50), GeneralIndex(id)) }`
    /// (USDT is [`USDT_ASSET_ID`], USDC [`USDC_ASSET_ID`]).
    pub fn asset_hub_asset(asset_id: u32) -> Self {
        let mut b = InlineBytes::new();
        b.extend_from_slice(&[0, 2, 4, ASSET_HUB_ASSETS_PALLET, 5]);
        b.extend_from_slice(compact(u128::from(asset_id)).as_bytes());
        FeeAsset(b)
    }

    /// Parses exactly one SCALE-encoded XCM v5 `Location` of at most 96
    /// bytes. A compact integer wider than its declared type returns
    /// [`Error::Overflow`].
    pub fn from_encoded(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        skip_location(&mut r)?;
        if !r.remaining().is_empty() {
            return Err(Error::TrailingData);
        }
        Ok(FeeAsset(
            InlineBytes::from_slice(bytes).ok_or(Error::TooLarge)?,
        ))
    }

    /// The encoded location.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The `Assets` pallet id of an [`asset_hub_asset`](Self::asset_hub_asset)
    /// location, or `None` for any other location.
    pub fn asset_hub_asset_id(&self) -> Option<u32> {
        let b = self.0.as_bytes();
        if b.len() < 6 || b[..5] != [0, 2, 4, ASSET_HUB_ASSETS_PALLET, 5] {
            return None;
        }
        let mut r = Reader::new(&b[5..]);
        let id = r.compact_u32().ok()?;
        r.remaining().is_empty().then_some(id)
    }
}

fn skip_network_id(r: &mut Reader<'_>) -> Result<(), Error> {
    match r.u8()? {
        0 => {
            r.take(32)?;
        }
        1 => {
            r.take(8 + 32)?;
        }
        2 | 3 | 8 | 9 | 10 => {}
        7 => {
            r.compact_u64()?; // Ethereum chain_id
        }
        _ => return Err(Error::InvalidData),
    }
    Ok(())
}

fn skip_option_network_id(r: &mut Reader<'_>) -> Result<(), Error> {
    match r.u8()? {
        0 => Ok(()),
        1 => skip_network_id(r),
        _ => Err(Error::InvalidData),
    }
}

/// Skips an XCM v5 `Location`.
fn skip_location(r: &mut Reader<'_>) -> Result<(), Error> {
    r.u8()?; // parents
    let n = r.u8()?;
    if n > 8 {
        return Err(Error::InvalidData);
    }
    for _ in 0..n {
        match r.u8()? {
            0 => {
                r.compact_u32()?; // Parachain
            }
            1 => {
                skip_option_network_id(r)?;
                r.take(32)?;
            }
            2 => {
                skip_option_network_id(r)?;
                r.compact_u64()?; // AccountIndex64
            }
            3 => {
                skip_option_network_id(r)?;
                r.take(20)?;
            }
            4 => {
                r.u8()?;
            }
            5 => {
                r.compact()?;
            }
            6 => {
                r.take(1 + 32)?;
            }
            7 => {}
            8 => {
                match r.u8()? {
                    0 | 3..=9 => {}
                    1 => {
                        r.take(4)?;
                    }
                    2 => {
                        r.compact_u32()?; // BodyId::Index
                    }
                    _ => return Err(Error::InvalidData),
                }
                match r.u8()? {
                    0 => {}
                    1 => {
                        r.compact_u32()?; // Members
                    }
                    2..=4 => {
                        r.compact_u32()?; // numerator
                        r.compact_u32()?; // denominator
                    }
                    _ => return Err(Error::InvalidData),
                }
            }
            9 => skip_network_id(r)?,
            _ => return Err(Error::InvalidData),
        }
    }
    Ok(())
}

/// The transaction-payment extension of a runtime, which decides the
/// layout of [`Extra`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum PaymentKind {
    /// `ChargeTransactionPayment`: a compact tip (relay chains).
    Native,
    /// `ChargeAssetTxPayment`: a compact tip and an optional fee asset
    /// (Asset Hub).
    Asset,
}

/// The payment extension's data.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Payment {
    /// `ChargeTransactionPayment` (relay chains).
    Native,
    /// `ChargeAssetTxPayment` (Asset Hub), paying fees in the native token
    /// (`None`) or in an asset.
    Asset(Option<FeeAsset>),
}

impl Payment {
    /// The layout of this payment extension.
    pub fn kind(&self) -> PaymentKind {
        match self {
            Payment::Native => PaymentKind::Native,
            Payment::Asset(_) => PaymentKind::Asset,
        }
    }
}

/// The explicit data of the signed extensions, sent in the extrinsic:
/// mortality, nonce, tip (with the fee asset on Asset Hub) and the
/// metadata-hash mode.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Extra {
    /// `CheckMortality`.
    pub era: Era,
    /// `CheckNonce`: the sender's account nonce.
    pub nonce: u64,
    /// The tip, in the native token's smallest unit.
    pub tip: u128,
    /// `ChargeTransactionPayment` or `ChargeAssetTxPayment`.
    pub payment: Payment,
    /// `CheckMetadataHash`: whether the metadata hash is signed (mode
    /// `Enabled`, which needs [`Additional::metadata_hash`]).
    pub metadata_hash: bool,
}

impl Extra {
    /// The extra data of a transaction with `era` and `nonce`, no tip,
    /// paid with `payment`, the metadata hash disabled.
    pub fn new(era: Era, nonce: u64, payment: Payment) -> Self {
        Extra {
            era,
            nonce,
            tip: 0,
            payment,
            metadata_hash: false,
        }
    }

    /// With a tip.
    pub fn with_tip(mut self, tip: u128) -> Self {
        self.tip = tip;
        self
    }

    /// With the metadata-hash mode enabled.
    pub fn with_metadata_hash(mut self) -> Self {
        self.metadata_hash = true;
        self
    }

    fn encode(&self, out: &mut dyn Out) {
        out.put(self.era.encode().as_bytes());
        out.put(compact(u128::from(self.nonce)).as_bytes());
        out.put(compact(self.tip).as_bytes());
        if let Payment::Asset(asset) = &self.payment {
            match asset {
                None => out.put(&[0]),
                Some(a) => {
                    out.put(&[1]);
                    out.put(a.as_bytes());
                }
            }
        }
        out.put(&[u8::from(self.metadata_hash)]);
    }

    /// Reads the extra data of a runtime with the `kind` payment
    /// extension.
    pub fn decode(r: &mut Reader<'_>, kind: PaymentKind) -> Result<Self, Error> {
        let era = Era::decode(r)?;
        let nonce = r.compact_u64()?;
        let tip = r.compact()?;
        let payment = match kind {
            PaymentKind::Native => Payment::Native,
            PaymentKind::Asset => match r.u8()? {
                0 => Payment::Asset(None),
                1 => {
                    let start = r.remaining();
                    skip_location(r)?;
                    let len = start.len() - r.remaining().len();
                    Payment::Asset(Some(FeeAsset(
                        InlineBytes::from_slice(&start[..len]).ok_or(Error::TooLarge)?,
                    )))
                }
                _ => return Err(Error::InvalidData),
            },
        };
        let metadata_hash = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::InvalidData),
        };
        Ok(Extra {
            era,
            nonce,
            tip,
            payment,
            metadata_hash,
        })
    }
}

/// The implicit data of the signed extensions: signed, never sent.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Additional {
    /// `CheckSpecVersion`: the runtime's spec version.
    pub spec_version: u32,
    /// `CheckTxVersion`: the runtime's transaction version.
    pub transaction_version: u32,
    /// `CheckGenesis`: the chain's genesis hash.
    pub genesis_hash: [u8; 32],
    /// `CheckMortality`: the hash of the era's birth block
    /// ([`Era::birth`]), or the genesis hash for an immortal transaction.
    pub checkpoint: [u8; 32],
    /// `CheckMetadataHash`: the metadata hash (RFC-78), signed when
    /// [`Extra::metadata_hash`] is set.
    pub metadata_hash: Option<[u8; 32]>,
}

impl Additional {
    /// The implicit data without a metadata hash.
    pub fn new(
        spec_version: u32,
        transaction_version: u32,
        genesis_hash: [u8; 32],
        checkpoint: [u8; 32],
    ) -> Self {
        Additional {
            spec_version,
            transaction_version,
            genesis_hash,
            checkpoint,
            metadata_hash: None,
        }
    }

    /// With the metadata hash.
    pub fn with_metadata_hash(mut self, hash: [u8; 32]) -> Self {
        self.metadata_hash = Some(hash);
        self
    }

    fn encode(&self, extra: &Extra, out: &mut dyn Out) -> Result<(), Error> {
        out.put(&self.spec_version.to_le_bytes());
        out.put(&self.transaction_version.to_le_bytes());
        out.put(&self.genesis_hash);
        out.put(&self.checkpoint);
        if extra.metadata_hash {
            out.put(&[1]);
            out.put(&self.metadata_hash.ok_or(Error::InvalidData)?);
        } else {
            out.put(&[0]);
        }
        Ok(())
    }
}

/// A byte sink.
trait Out {
    fn put(&mut self, data: &[u8]);
}

struct Count(usize);

impl Out for Count {
    fn put(&mut self, data: &[u8]) {
        self.0 += data.len();
    }
}

struct Slice<'a> {
    out: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl Out for Slice<'_> {
    fn put(&mut self, data: &[u8]) {
        match self.out.get_mut(self.pos..self.pos + data.len()) {
            Some(dst) if !self.overflow => {
                dst.copy_from_slice(data);
                self.pos += data.len();
            }
            _ => self.overflow = true,
        }
    }
}

struct Hash(Blake2bMac);

impl Out for Hash {
    fn put(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

/// A `Balances.transfer_allow_death` or `Balances.transfer_keep_alive`
/// call (`dest`, compact `value`), by the call index of the runtime.
pub fn balances_transfer(index: CallIndex, dest: &MultiAddress, value: u128) -> InlineBytes<64> {
    let mut s = Slice {
        out: &mut [0u8; 64],
        pos: 0,
        overflow: false,
    };
    s.put(&[index.pallet, index.call]);
    dest.encode(&mut s);
    s.put(compact(value).as_bytes());
    InlineBytes::from_slice(&s.out[..s.pos]).expect("at most 59 bytes")
}

/// An `Assets.transfer` or `Assets.transfer_keep_alive` call (compact
/// asset `id`, `target`, compact `amount`), by the call index of the
/// runtime.
pub fn assets_transfer(
    index: CallIndex,
    asset_id: u32,
    target: &MultiAddress,
    amount: u128,
) -> InlineBytes<64> {
    let mut s = Slice {
        out: &mut [0u8; 64],
        pos: 0,
        overflow: false,
    };
    s.put(&[index.pallet, index.call]);
    s.put(compact(u128::from(asset_id)).as_bytes());
    target.encode(&mut s);
    s.put(compact(amount).as_bytes());
    InlineBytes::from_slice(&s.out[..s.pos]).expect("at most 64 bytes")
}

/// The bytes a transaction's signer signs: `call || extra || additional`,
/// or its BLAKE2b-256 when that is longer than 256 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SigningPayload {
    bytes: [u8; 256],
    // Exactly 256 bytes are signed verbatim, so the length must fit 256.
    len: u16,
}

impl SigningPayload {
    /// The payload of `call` with the signed extensions' data. Requires a
    /// pallet and call index, a [valid era](Era::is_valid), the genesis
    /// hash as checkpoint for immortal transactions, and a metadata hash
    /// when metadata-hash mode is enabled.
    pub fn new(call: &[u8], extra: &Extra, additional: &Additional) -> Result<Self, Error> {
        if call.len() < 2 {
            return Err(Error::InvalidLength);
        }
        if !extra.era.is_valid()
            || (extra.era == Era::Immortal && additional.checkpoint != additional.genesis_hash)
        {
            return Err(Error::InvalidData);
        }
        let mut c = Count(call.len());
        extra.encode(&mut c);
        additional.encode(extra, &mut c)?;
        let mut bytes = [0u8; 256];
        if c.0 > 256 {
            let mut h = Hash(Blake2bMac::new_unkeyed(32));
            h.put(call);
            extra.encode(&mut h);
            additional.encode(extra, &mut h)?;
            h.0.finalize_into(&mut bytes[..32]);
            return Ok(SigningPayload { bytes, len: 32 });
        }
        let mut s = Slice {
            out: &mut bytes,
            pos: 0,
            overflow: false,
        };
        s.put(call);
        extra.encode(&mut s);
        additional.encode(extra, &mut s)?;
        let len = s.pos as u16;
        Ok(SigningPayload { bytes, len })
    }

    /// The bytes to sign.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// A key that signs transactions.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum Signer<'a> {
    /// An sr25519 keypair (the default account type).
    Sr25519(&'a Sr25519Keypair),
    /// An ed25519 seed (RFC 8032 private key).
    Ed25519(&'a [u8; 32]),
    /// A secp256k1 key.
    Ecdsa(&'a crate::crypto::secp256k1::SecpPrivateKey),
}

/// Shows the account only.
impl core::fmt::Debug for Signer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signer")
            .field("account", &self.account())
            .finish_non_exhaustive()
    }
}

impl Signer<'_> {
    /// The signer's account id.
    pub fn account(&self) -> AccountId32 {
        match self {
            Signer::Sr25519(k) => AccountId32(k.public_key().to_bytes()),
            Signer::Ed25519(seed) => AccountId32(crate::crypto::ed25519::public_from_seed(seed)),
            Signer::Ecdsa(k) => {
                AccountId32::from_ecdsa_public(&k.public_key().serialize_compressed())
            }
        }
    }

    /// Signs `msg` as Substrate does for this key type: sr25519 under the
    /// `substrate` context, ed25519 plainly, ECDSA over BLAKE2b-256 of
    /// `msg` with the recovery id.
    pub fn sign(&self, msg: &[u8]) -> MultiSignature {
        match self {
            Signer::Sr25519(k) => MultiSignature::Sr25519(k.sign(msg)),
            Signer::Ed25519(seed) => {
                MultiSignature::Ed25519(crate::crypto::ed25519::sign(seed, msg))
            }
            Signer::Ecdsa(k) => {
                let (r, s, v) = k.sign_recoverable(&purecrypto::hash::blake2b256(msg));
                let mut sig = [0u8; 65];
                sig[..32].copy_from_slice(&r);
                sig[32..64].copy_from_slice(&s);
                sig[64] = v;
                MultiSignature::Ecdsa(sig)
            }
        }
    }
}

/// A signed extrinsic (format 4), borrowing its call.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct SignedExtrinsic<'a> {
    /// The signer.
    pub address: MultiAddress,
    /// The signature of the [`SigningPayload`].
    pub signature: MultiSignature,
    /// The signed extensions' explicit data.
    pub extra: Extra,
    /// The encoded call.
    pub call: &'a [u8],
}

impl<'a> SignedExtrinsic<'a> {
    /// An extrinsic from its parts, as an external signer (a hardware
    /// wallet, say) returns a signature of the [`SigningPayload`].
    pub fn new(
        address: MultiAddress,
        signature: MultiSignature,
        extra: Extra,
        call: &'a [u8],
    ) -> Self {
        SignedExtrinsic {
            address,
            signature,
            extra,
            call,
        }
    }

    /// Signs `call` with `signer` after checking the call and signed
    /// extensions as in [`SigningPayload::new`].
    pub fn sign(
        call: &'a [u8],
        extra: Extra,
        additional: &Additional,
        signer: &Signer<'_>,
    ) -> Result<Self, Error> {
        let payload = SigningPayload::new(call, &extra, additional)?;
        Ok(SignedExtrinsic {
            address: MultiAddress::Id(signer.account()),
            signature: signer.sign(payload.as_bytes()),
            extra,
            call,
        })
    }

    /// Whether the signature verifies for the address (which must be an
    /// account id) over the payload with `additional`.
    pub fn verify(&self, additional: &Additional) -> bool {
        let MultiAddress::Id(account) = self.address else {
            return false;
        };
        SigningPayload::new(self.call, &self.extra, additional)
            .is_ok_and(|p| self.signature.verify(p.as_bytes(), &account))
    }

    fn encode_body(&self, out: &mut dyn Out) {
        out.put(&[SIGNED_V4]);
        self.address.encode(out);
        self.signature.encode(out);
        self.extra.encode(out);
        out.put(self.call);
    }

    /// The encoded length, the compact length prefix included.
    pub fn encoded_len(&self) -> usize {
        framed_len(|o| self.encode_body(o))
    }

    /// Writes the extrinsic (length-prefixed, as `author_submitExtrinsic`
    /// takes it and blocks hold it) into `out`, returning the length.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        framed_to_slice(|o| self.encode_body(o), out)
    }

    /// The encoded extrinsic.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Vec<u8> {
        framed_vec(|o| self.encode_body(o))
    }

    /// The extrinsic hash (as block explorers show it): BLAKE2b-256 of
    /// the encoding, length prefix included.
    pub fn hash(&self) -> [u8; 32] {
        framed_hash(|o| self.encode_body(o))
    }

    /// Decodes a length-prefixed signed extrinsic of a runtime with the
    /// `kind` payment extension. Everything after the extensions is the
    /// call. Fails with [`Error::UnsupportedTxType`] for an unsigned or
    /// other-version extrinsic.
    pub fn decode(bytes: &'a [u8], kind: PaymentKind) -> Result<Self, Error> {
        let mut r = read_frame(bytes)?;
        if r.u8()? != SIGNED_V4 {
            return Err(Error::UnsupportedTxType);
        }
        Self::decode_after_version(&mut r, kind)
    }

    fn decode_after_version(r: &mut Reader<'a>, kind: PaymentKind) -> Result<Self, Error> {
        let address = MultiAddress::decode(r)?;
        let signature = MultiSignature::decode(r)?;
        let extra = Extra::decode(r, kind)?;
        Ok(SignedExtrinsic {
            address,
            signature,
            extra,
            call: read_call(r)?,
        })
    }
}

/// The length of `body` with its compact length prefix.
fn framed_len(body: impl Fn(&mut dyn Out)) -> usize {
    let mut c = Count(0);
    body(&mut c);
    compact(c.0 as u128).as_bytes().len() + c.0
}

/// Writes `body` with its compact length prefix into `out`.
fn framed_to_slice(body: impl Fn(&mut dyn Out), out: &mut [u8]) -> Result<usize, Error> {
    let mut c = Count(0);
    body(&mut c);
    let mut s = Slice {
        out,
        pos: 0,
        overflow: false,
    };
    s.put(compact(c.0 as u128).as_bytes());
    body(&mut s);
    if s.overflow {
        return Err(Error::BufferTooSmall);
    }
    Ok(s.pos)
}

/// `body` with its compact length prefix.
#[cfg(feature = "alloc")]
fn framed_vec(body: impl Fn(&mut dyn Out)) -> Vec<u8> {
    let mut v = vec![0u8; framed_len(&body)];
    let n = framed_to_slice(body, &mut v).expect("sized");
    v.truncate(n);
    v
}

/// The BLAKE2b-256 of `body` with its compact length prefix.
fn framed_hash(body: impl Fn(&mut dyn Out)) -> [u8; 32] {
    let mut c = Count(0);
    body(&mut c);
    let mut h = Hash(Blake2bMac::new_unkeyed(32));
    h.put(compact(c.0 as u128).as_bytes());
    body(&mut h);
    let mut d = [0u8; 32];
    h.0.finalize_into(&mut d);
    d
}

/// Checks the compact length prefix, returning a reader of what follows.
fn read_frame(bytes: &[u8]) -> Result<Reader<'_>, Error> {
    let mut r = Reader::new(bytes);
    let len = usize::try_from(r.compact()?).map_err(|_| Error::Overflow)?;
    if r.remaining().len() != len {
        return Err(if r.remaining().len() < len {
            Error::UnexpectedEof
        } else {
            Error::TrailingData
        });
    }
    Ok(r)
}

/// The call: the rest, at least its pallet and call indices.
fn read_call<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], Error> {
    let call = r.remaining();
    if call.len() < 2 {
        return Err(Error::UnexpectedEof);
    }
    Ok(call)
}

/// A general transaction (format 5), borrowing its call: no address or
/// signature, only the transaction extensions' explicit data under an
/// extension version. The extensions authorize it (on runtimes with an
/// extension that checks a signature, that signature is part of their
/// data, which [`Extra`] does not model).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct GeneralExtrinsic<'a> {
    /// The transaction extension version ([`EXTENSION_V0`]).
    pub extension_version: u8,
    /// The transaction extensions' explicit data.
    pub extra: Extra,
    /// The encoded call.
    pub call: &'a [u8],
}

impl<'a> GeneralExtrinsic<'a> {
    /// A general transaction of extension version 0.
    pub fn new(extra: Extra, call: &'a [u8]) -> Self {
        GeneralExtrinsic {
            extension_version: EXTENSION_V0,
            extra,
            call,
        }
    }

    fn encode_body(&self, out: &mut dyn Out) {
        out.put(&[GENERAL_V5, self.extension_version]);
        self.extra.encode(out);
        out.put(self.call);
    }

    /// The encoded length, the compact length prefix included.
    pub fn encoded_len(&self) -> usize {
        framed_len(|o| self.encode_body(o))
    }

    /// Writes the length-prefixed extrinsic into `out`, returning the
    /// length.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        framed_to_slice(|o| self.encode_body(o), out)
    }

    /// The encoded extrinsic.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Vec<u8> {
        framed_vec(|o| self.encode_body(o))
    }

    /// The extrinsic hash: BLAKE2b-256 of the encoding, length prefix
    /// included.
    pub fn hash(&self) -> [u8; 32] {
        framed_hash(|o| self.encode_body(o))
    }

    /// Decodes a length-prefixed general transaction of a runtime with the
    /// `kind` payment extension. Fails with [`Error::UnsupportedTxType`]
    /// for another kind of extrinsic or an extension version other than
    /// [`EXTENSION_V0`], whose data this does not know.
    pub fn decode(bytes: &'a [u8], kind: PaymentKind) -> Result<Self, Error> {
        let mut r = read_frame(bytes)?;
        if r.u8()? != GENERAL_V5 {
            return Err(Error::UnsupportedTxType);
        }
        Self::decode_after_version(&mut r, kind)
    }

    fn decode_after_version(r: &mut Reader<'a>, kind: PaymentKind) -> Result<Self, Error> {
        let extension_version = r.u8()?;
        if extension_version != EXTENSION_V0 {
            return Err(Error::UnsupportedTxType);
        }
        let extra = Extra::decode(r, kind)?;
        Ok(GeneralExtrinsic {
            extension_version,
            extra,
            call: read_call(r)?,
        })
    }
}

/// A bare extrinsic, borrowing its call: an inherent or an unsigned
/// transaction, of format 4 or 5, with neither signature nor extensions.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct BareExtrinsic<'a> {
    /// The version byte: [`BARE_V4`] or [`BARE_V5`].
    pub version: u8,
    /// The encoded call.
    pub call: &'a [u8],
}

impl<'a> BareExtrinsic<'a> {
    /// A bare extrinsic of format 5.
    pub fn new(call: &'a [u8]) -> Self {
        BareExtrinsic {
            version: BARE_V5,
            call,
        }
    }

    /// A bare extrinsic of format 4.
    pub fn new_v4(call: &'a [u8]) -> Self {
        BareExtrinsic {
            version: BARE_V4,
            call,
        }
    }

    fn encode_body(&self, out: &mut dyn Out) {
        out.put(&[self.version]);
        out.put(self.call);
    }

    /// The encoded length, the compact length prefix included.
    pub fn encoded_len(&self) -> usize {
        framed_len(|o| self.encode_body(o))
    }

    /// Writes the length-prefixed extrinsic into `out`, returning the
    /// length.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        framed_to_slice(|o| self.encode_body(o), out)
    }

    /// The encoded extrinsic.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Vec<u8> {
        framed_vec(|o| self.encode_body(o))
    }

    /// The extrinsic hash: BLAKE2b-256 of the encoding, length prefix
    /// included.
    pub fn hash(&self) -> [u8; 32] {
        framed_hash(|o| self.encode_body(o))
    }

    /// Decodes a length-prefixed bare extrinsic of format 4 or 5. Fails
    /// with [`Error::UnsupportedTxType`] for another kind of extrinsic.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut r = read_frame(bytes)?;
        let version = r.u8()?;
        if version != BARE_V4 && version != BARE_V5 {
            return Err(Error::UnsupportedTxType);
        }
        Ok(BareExtrinsic {
            version,
            call: read_call(&mut r)?,
        })
    }
}

/// An extrinsic of any kind, as a block holds them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Extrinsic<'a> {
    /// A signed transaction (format 4).
    Signed(SignedExtrinsic<'a>),
    /// A general transaction (format 5).
    General(GeneralExtrinsic<'a>),
    /// An inherent or unsigned transaction (format 4 or 5).
    Bare(BareExtrinsic<'a>),
}

impl<'a> Extrinsic<'a> {
    /// The encoded call.
    pub fn call(&self) -> &'a [u8] {
        match self {
            Extrinsic::Signed(x) => x.call,
            Extrinsic::General(x) => x.call,
            Extrinsic::Bare(x) => x.call,
        }
    }

    fn encode_body(&self, out: &mut dyn Out) {
        match self {
            Extrinsic::Signed(x) => x.encode_body(out),
            Extrinsic::General(x) => x.encode_body(out),
            Extrinsic::Bare(x) => x.encode_body(out),
        }
    }

    /// The encoded length, the compact length prefix included.
    pub fn encoded_len(&self) -> usize {
        framed_len(|o| self.encode_body(o))
    }

    /// Writes the length-prefixed extrinsic into `out`, returning the
    /// length.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        framed_to_slice(|o| self.encode_body(o), out)
    }

    /// The encoded extrinsic.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Vec<u8> {
        framed_vec(|o| self.encode_body(o))
    }

    /// The extrinsic hash: BLAKE2b-256 of the encoding, length prefix
    /// included.
    pub fn hash(&self) -> [u8; 32] {
        framed_hash(|o| self.encode_body(o))
    }

    /// Decodes a length-prefixed extrinsic of a runtime with the `kind`
    /// payment extension, by its version byte: `0x84` signed, `0x45`
    /// general, `0x04` and `0x05` bare. Fails with
    /// [`Error::UnsupportedTxType`] for any other version byte (a signed
    /// extrinsic of format 5, a general one of format 4, another format)
    /// and for a general transaction of an extension version other than
    /// [`EXTENSION_V0`].
    pub fn decode(bytes: &'a [u8], kind: PaymentKind) -> Result<Self, Error> {
        let mut r = read_frame(bytes)?;
        Ok(match r.u8()? {
            SIGNED_V4 => Extrinsic::Signed(SignedExtrinsic::decode_after_version(&mut r, kind)?),
            GENERAL_V5 => Extrinsic::General(GeneralExtrinsic::decode_after_version(&mut r, kind)?),
            version @ (BARE_V4 | BARE_V5) => Extrinsic::Bare(BareExtrinsic {
                version,
                call: read_call(&mut r)?,
            }),
            _ => return Err(Error::UnsupportedTxType),
        })
    }
}

impl<'a> From<SignedExtrinsic<'a>> for Extrinsic<'a> {
    fn from(x: SignedExtrinsic<'a>) -> Self {
        Extrinsic::Signed(x)
    }
}

impl<'a> From<GeneralExtrinsic<'a>> for Extrinsic<'a> {
    fn from(x: GeneralExtrinsic<'a>) -> Self {
        Extrinsic::General(x)
    }
}

impl<'a> From<BareExtrinsic<'a>> for Extrinsic<'a> {
    fn from(x: BareExtrinsic<'a>) -> Self {
        Extrinsic::Bare(x)
    }
}

/// The extrinsic hash of encoded extrinsic bytes (length prefix
/// included): their BLAKE2b-256.
pub fn extrinsic_hash(encoded: &[u8]) -> [u8; 32] {
    purecrypto::hash::blake2b256(encoded)
}
