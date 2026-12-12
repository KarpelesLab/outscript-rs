//! Ledger keys and the other types of the classic operations
//! (`Stellar-ledger-entries.x`, `Stellar-transaction.x`).

use super::soroban::{ScAddress, ScVal};
use super::{
    Asset, Error, Reader, SignerKey, Xdr, check_len, from_xdr, put_i64, put_option, put_u32,
    put_var_opaque, read_account_id, read_balance_id, to_xdr, write_account_id, write_balance_id,
};
use crate::prelude::*;

/// The longest `string32` (a home domain).
pub(super) const MAX_STRING32: usize = 32;
/// The longest `string64` (a data entry's name) and `DataValue`.
pub(super) const MAX_STRING64: usize = 64;
/// The highest `ConfigSettingID` at the stellar-xdr commit this follows.
const MAX_CONFIG_SETTING_ID: u32 = 20;
const MAX_CLAIMANTS: usize = 10;

/// An `AssetCode`: the code of a credit asset, without its issuer (as in
/// `AllowTrust`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum AssetCode {
    /// `ASSET_TYPE_CREDIT_ALPHANUM4`, zero padded.
    Alphanum4([u8; 4]),
    /// `ASSET_TYPE_CREDIT_ALPHANUM12`, zero padded.
    Alphanum12([u8; 12]),
}

impl Xdr for AssetCode {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            AssetCode::Alphanum4(c) => {
                put_u32(w, 1);
                w.extend_from_slice(c);
            }
            AssetCode::Alphanum12(c) => {
                put_u32(w, 2);
                w.extend_from_slice(c);
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            1 => AssetCode::Alphanum4(r.array()?),
            2 => AssetCode::Alphanum12(r.array()?),
            _ => return Err(Error::InvalidData),
        })
    }
}

/// A `TrustLineAsset`: what a trust line holds, an asset or pool shares.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum TrustLineAsset {
    /// A plain asset.
    Asset(Asset),
    /// `ASSET_TYPE_POOL_SHARE`: the shares of a liquidity pool, by id.
    PoolShare([u8; 32]),
}

impl Xdr for TrustLineAsset {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            TrustLineAsset::Asset(a) => a.write(w),
            TrustLineAsset::PoolShare(id) => {
                put_u32(w, 3);
                w.extend_from_slice(id);
                Ok(())
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.u32()? {
            3 => Ok(TrustLineAsset::PoolShare(r.array()?)),
            ty => Ok(TrustLineAsset::Asset(Asset::read_arm(r, ty)?)),
        }
    }
}

/// `ContractDataDurability`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ContractDataDurability {
    /// `TEMPORARY`.
    Temporary,
    /// `PERSISTENT`.
    Persistent,
}

/// A `LedgerKey`: names a ledger entry (in Soroban footprints and
/// `RevokeSponsorship`).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum LedgerKey {
    /// `ACCOUNT`.
    Account {
        /// The account.
        account_id: [u8; 32],
    },
    /// `TRUSTLINE`.
    TrustLine {
        /// The account holding the trust line.
        account_id: [u8; 32],
        /// What it holds.
        asset: TrustLineAsset,
    },
    /// `OFFER`.
    Offer {
        /// The account that made the offer.
        seller_id: [u8; 32],
        /// The offer's id.
        offer_id: i64,
    },
    /// `DATA`.
    Data {
        /// The account.
        account_id: [u8; 32],
        /// The entry's name (up to 64 bytes).
        data_name: Vec<u8>,
    },
    /// `CLAIMABLE_BALANCE` (its V0 hash).
    ClaimableBalance {
        /// The balance.
        balance_id: [u8; 32],
    },
    /// `LIQUIDITY_POOL`.
    LiquidityPool {
        /// The pool.
        liquidity_pool_id: [u8; 32],
    },
    /// `CONTRACT_DATA`.
    ContractData {
        /// The contract.
        contract: ScAddress,
        /// The key.
        key: ScVal,
        /// Its durability.
        durability: ContractDataDurability,
    },
    /// `CONTRACT_CODE`.
    ContractCode {
        /// The Wasm's hash.
        hash: [u8; 32],
    },
    /// `CONFIG_SETTING`.
    ConfigSetting {
        /// The `ConfigSettingID`.
        config_setting_id: u32,
    },
    /// `TTL`.
    Ttl {
        /// The hash of the entry's key.
        key_hash: [u8; 32],
    },
}

impl Xdr for LedgerKey {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            LedgerKey::Account { account_id } => {
                put_u32(w, 0);
                write_account_id(w, account_id);
            }
            LedgerKey::TrustLine { account_id, asset } => {
                put_u32(w, 1);
                write_account_id(w, account_id);
                asset.write(w)?;
            }
            LedgerKey::Offer {
                seller_id,
                offer_id,
            } => {
                put_u32(w, 2);
                write_account_id(w, seller_id);
                put_i64(w, *offer_id);
            }
            LedgerKey::Data {
                account_id,
                data_name,
            } => {
                put_u32(w, 3);
                write_account_id(w, account_id);
                check_len(data_name.len(), MAX_STRING64)?;
                put_var_opaque(w, data_name);
            }
            LedgerKey::ClaimableBalance { balance_id } => {
                put_u32(w, 4);
                write_balance_id(w, balance_id);
            }
            LedgerKey::LiquidityPool { liquidity_pool_id } => {
                put_u32(w, 5);
                w.extend_from_slice(liquidity_pool_id);
            }
            LedgerKey::ContractData {
                contract,
                key,
                durability,
            } => {
                put_u32(w, 6);
                contract.write(w)?;
                key.write(w)?;
                put_u32(w, *durability as u32);
            }
            LedgerKey::ContractCode { hash } => {
                put_u32(w, 7);
                w.extend_from_slice(hash);
            }
            LedgerKey::ConfigSetting { config_setting_id } => {
                if *config_setting_id > MAX_CONFIG_SETTING_ID {
                    return Err(Error::InvalidData);
                }
                put_u32(w, 8);
                put_u32(w, *config_setting_id);
            }
            LedgerKey::Ttl { key_hash } => {
                put_u32(w, 9);
                w.extend_from_slice(key_hash);
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => LedgerKey::Account {
                account_id: read_account_id(r)?,
            },
            1 => LedgerKey::TrustLine {
                account_id: read_account_id(r)?,
                asset: TrustLineAsset::read(r)?,
            },
            2 => LedgerKey::Offer {
                seller_id: read_account_id(r)?,
                offer_id: r.i64()?,
            },
            3 => LedgerKey::Data {
                account_id: read_account_id(r)?,
                data_name: r.var_opaque(MAX_STRING64)?.to_vec(),
            },
            4 => LedgerKey::ClaimableBalance {
                balance_id: read_balance_id(r)?,
            },
            5 => LedgerKey::LiquidityPool {
                liquidity_pool_id: r.array()?,
            },
            6 => LedgerKey::ContractData {
                contract: ScAddress::read(r)?,
                key: ScVal::read(r)?,
                durability: match r.u32()? {
                    0 => ContractDataDurability::Temporary,
                    1 => ContractDataDurability::Persistent,
                    _ => return Err(Error::InvalidData),
                },
            },
            7 => LedgerKey::ContractCode { hash: r.array()? },
            8 => match r.u32()? {
                id @ 0..=MAX_CONFIG_SETTING_ID => LedgerKey::ConfigSetting {
                    config_setting_id: id,
                },
                _ => return Err(Error::InvalidData),
            },
            9 => LedgerKey::Ttl {
                key_hash: r.array()?,
            },
            _ => return Err(Error::InvalidData),
        })
    }
}

xdr_methods!(LedgerKey, "ledger key");

/// A `ClaimPredicate`: when a claimant may claim a balance.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ClaimPredicate {
    /// `CLAIM_PREDICATE_UNCONDITIONAL`.
    Unconditional,
    /// `CLAIM_PREDICATE_AND` (at most 2).
    And(Vec<ClaimPredicate>),
    /// `CLAIM_PREDICATE_OR` (at most 2).
    Or(Vec<ClaimPredicate>),
    /// `CLAIM_PREDICATE_NOT` (the predicate is optional in XDR).
    Not(Option<Box<ClaimPredicate>>),
    /// `CLAIM_PREDICATE_BEFORE_ABSOLUTE_TIME`: before this UNIX time.
    BeforeAbsoluteTime(i64),
    /// `CLAIM_PREDICATE_BEFORE_RELATIVE_TIME`: within this many seconds of
    /// the balance's creation.
    BeforeRelativeTime(i64),
}

const MAX_PREDICATES: usize = 2;

impl Xdr for ClaimPredicate {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            ClaimPredicate::Unconditional => put_u32(w, 0),
            ClaimPredicate::And(ps) | ClaimPredicate::Or(ps) => {
                check_len(ps.len(), MAX_PREDICATES)?;
                put_u32(
                    w,
                    if matches!(self, ClaimPredicate::And(_)) {
                        1
                    } else {
                        2
                    },
                );
                put_u32(w, ps.len() as u32);
                for p in ps {
                    p.write(w)?;
                }
            }
            ClaimPredicate::Not(p) => {
                put_u32(w, 3);
                put_option(w, p, |w, p| p.write(w))?;
            }
            ClaimPredicate::BeforeAbsoluteTime(t) => {
                put_u32(w, 4);
                put_i64(w, *t);
            }
            ClaimPredicate::BeforeRelativeTime(t) => {
                put_u32(w, 5);
                put_i64(w, *t);
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.nested(|r| {
            Ok(match r.u32()? {
                0 => ClaimPredicate::Unconditional,
                1 => ClaimPredicate::And(r.vec(MAX_PREDICATES, ClaimPredicate::read)?),
                2 => ClaimPredicate::Or(r.vec(MAX_PREDICATES, ClaimPredicate::read)?),
                3 => ClaimPredicate::Not(r.option(|r| Ok(Box::new(ClaimPredicate::read(r)?)))?),
                4 => ClaimPredicate::BeforeAbsoluteTime(r.i64()?),
                5 => ClaimPredicate::BeforeRelativeTime(r.i64()?),
                _ => return Err(Error::InvalidData),
            })
        })
    }
}

/// A `Claimant` (`CLAIMANT_TYPE_V0`): an account and its predicate.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Claimant {
    /// The account that may claim.
    pub destination: [u8; 32],
    /// When.
    pub predicate: ClaimPredicate,
}

impl Claimant {
    /// A claimant.
    pub fn new(destination: [u8; 32], predicate: ClaimPredicate) -> Self {
        Claimant {
            destination,
            predicate,
        }
    }
}

impl Xdr for Claimant {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        put_u32(w, 0);
        write_account_id(w, &self.destination);
        self.predicate.write(w)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        if r.u32()? != 0 {
            return Err(Error::InvalidData);
        }
        Ok(Claimant {
            destination: read_account_id(r)?,
            predicate: ClaimPredicate::read(r)?,
        })
    }
}

pub(super) fn write_claimants(w: &mut Vec<u8>, cs: &[Claimant]) -> Result<(), Error> {
    check_len(cs.len(), MAX_CLAIMANTS)?;
    put_u32(w, cs.len() as u32);
    cs.iter().try_for_each(|c| c.write(w))
}

pub(super) fn read_claimants(r: &mut Reader<'_>) -> Result<Vec<Claimant>, Error> {
    r.vec(MAX_CLAIMANTS, Claimant::read)
}

/// A `Signer`: a key and its weight.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Signer {
    /// The key.
    pub key: SignerKey,
    /// Its weight (0 removes it).
    pub weight: u32,
}

impl Signer {
    /// A signer.
    pub fn new(key: SignerKey, weight: u32) -> Self {
        Signer { key, weight }
    }
}

impl Xdr for Signer {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.key.write(w)?;
        put_u32(w, self.weight);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Signer {
            key: SignerKey::read(r)?,
            weight: r.u32()?,
        })
    }
}

/// A `SetOptionsOp`: each field set changes that account setting.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct SetOptionsOp {
    /// The inflation destination.
    pub inflation_dest: Option<[u8; 32]>,
    /// Account flags to clear.
    pub clear_flags: Option<u32>,
    /// Account flags to set.
    pub set_flags: Option<u32>,
    /// The master key's weight.
    pub master_weight: Option<u32>,
    /// The low threshold.
    pub low_threshold: Option<u32>,
    /// The medium threshold.
    pub med_threshold: Option<u32>,
    /// The high threshold.
    pub high_threshold: Option<u32>,
    /// The home domain (up to 32 bytes).
    pub home_domain: Option<Vec<u8>>,
    /// A signer to add, update or (weight 0) remove.
    pub signer: Option<Signer>,
}

impl SetOptionsOp {
    /// Options that change nothing (fill in the fields).
    pub fn new() -> Self {
        Self::default()
    }
}

fn put_opt_u32(w: &mut Vec<u8>, v: &Option<u32>) -> Result<(), Error> {
    put_option(w, v, |w, v| {
        put_u32(w, *v);
        Ok(())
    })
}

impl Xdr for SetOptionsOp {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        put_option(w, &self.inflation_dest, |w, k| {
            write_account_id(w, k);
            Ok(())
        })?;
        put_opt_u32(w, &self.clear_flags)?;
        put_opt_u32(w, &self.set_flags)?;
        put_opt_u32(w, &self.master_weight)?;
        put_opt_u32(w, &self.low_threshold)?;
        put_opt_u32(w, &self.med_threshold)?;
        put_opt_u32(w, &self.high_threshold)?;
        put_option(w, &self.home_domain, |w, d| {
            check_len(d.len(), MAX_STRING32)?;
            put_var_opaque(w, d);
            Ok(())
        })?;
        put_option(w, &self.signer, |w, s| s.write(w))
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(SetOptionsOp {
            inflation_dest: r.option(read_account_id)?,
            clear_flags: r.option(Reader::u32)?,
            set_flags: r.option(Reader::u32)?,
            master_weight: r.option(Reader::u32)?,
            low_threshold: r.option(Reader::u32)?,
            med_threshold: r.option(Reader::u32)?,
            high_threshold: r.option(Reader::u32)?,
            home_domain: r.option(|r| Ok(r.var_opaque(MAX_STRING32)?.to_vec()))?,
            signer: r.option(Signer::read)?,
        })
    }
}

/// A `RevokeSponsorshipOp`: a ledger entry or a signer whose sponsorship
/// to revoke (or transfer).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum RevokeSponsorship {
    /// `REVOKE_SPONSORSHIP_LEDGER_ENTRY`.
    LedgerEntry(LedgerKey),
    /// `REVOKE_SPONSORSHIP_SIGNER`.
    Signer {
        /// The account with the signer.
        account_id: [u8; 32],
        /// The signer.
        signer_key: SignerKey,
    },
}

impl Xdr for RevokeSponsorship {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            RevokeSponsorship::LedgerEntry(k) => {
                put_u32(w, 0);
                k.write(w)
            }
            RevokeSponsorship::Signer {
                account_id,
                signer_key,
            } => {
                put_u32(w, 1);
                write_account_id(w, account_id);
                signer_key.write(w)
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => RevokeSponsorship::LedgerEntry(LedgerKey::read(r)?),
            1 => RevokeSponsorship::Signer {
                account_id: read_account_id(r)?,
                signer_key: SignerKey::read(r)?,
            },
            _ => return Err(Error::InvalidData),
        })
    }
}
