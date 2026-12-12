//! The transaction fields beyond inputs, outputs, fee and ttl: certificates,
//! withdrawals, mint, metadata and native scripts, as the Conway CDDL
//! (`cardano-ledger`, `eras/conway/impl/cddl-files/conway.cddl`) defines
//! them.

use crate::prelude::*;

use super::Error;
use crate::cbor::Cbor;
use crate::hash::blake2b224;

/// A stake credential (also a DRep's or a committee member's): the hash of
/// an Ed25519 key or of a script.
///
/// For a wallet's stake key, `KeyHash(cardano_key_hash(&stake_pub))` (see
/// [`cardano_key_hash`](crate::cardano_key_hash)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CardanoCredential {
    /// blake2b-224 of an Ed25519 public key.
    KeyHash([u8; 28]),
    /// blake2b-224 of a script (see [`CardanoNativeScript::hash`]).
    ScriptHash([u8; 28]),
}

impl CardanoCredential {
    pub(super) fn to_cbor(self) -> Cbor {
        let (kind, hash) = match self {
            CardanoCredential::KeyHash(h) => (0, h),
            CardanoCredential::ScriptHash(h) => (1, h),
        };
        Cbor::Array(vec![Cbor::Uint(kind), Cbor::Bytes(hash.to_vec())])
    }

    pub(super) fn from_cbor(c: &Cbor) -> Option<Self> {
        match c.as_array()? {
            [kind, hash] => {
                let hash = hash28(hash)?;
                match kind.as_uint()? {
                    0 => Some(CardanoCredential::KeyHash(hash)),
                    1 => Some(CardanoCredential::ScriptHash(hash)),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// Where a stake credential delegates its voting power (CIP-1694): a
/// registered DRep, or one of the two predefined options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CardanoDrep {
    /// A DRep identified by the hash of its key.
    KeyHash([u8; 28]),
    /// A DRep identified by the hash of its script.
    ScriptHash([u8; 28]),
    /// Abstain from every vote (the stake does not count towards the
    /// active voting stake).
    AlwaysAbstain,
    /// Vote no confidence on every proposal.
    AlwaysNoConfidence,
}

impl CardanoDrep {
    fn to_cbor(self) -> Cbor {
        match self {
            CardanoDrep::KeyHash(h) => Cbor::Array(vec![Cbor::Uint(0), Cbor::Bytes(h.to_vec())]),
            CardanoDrep::ScriptHash(h) => Cbor::Array(vec![Cbor::Uint(1), Cbor::Bytes(h.to_vec())]),
            CardanoDrep::AlwaysAbstain => Cbor::Array(vec![Cbor::Uint(2)]),
            CardanoDrep::AlwaysNoConfidence => Cbor::Array(vec![Cbor::Uint(3)]),
        }
    }

    fn from_cbor(c: &Cbor) -> Option<Self> {
        match c.as_array()? {
            [kind, hash] => {
                let hash = hash28(hash)?;
                match kind.as_uint()? {
                    0 => Some(CardanoDrep::KeyHash(hash)),
                    1 => Some(CardanoDrep::ScriptHash(hash)),
                    _ => None,
                }
            }
            [kind] => match kind.as_uint()? {
                2 => Some(CardanoDrep::AlwaysAbstain),
                3 => Some(CardanoDrep::AlwaysNoConfidence),
                _ => None,
            },
            _ => None,
        }
    }
}

/// A link to off-chain metadata (a DRep's or a resigning committee member's):
/// its URL and the blake2b-256 hash of what it points to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CardanoAnchor {
    /// The URL, at most 128 bytes.
    pub url: String,
    /// blake2b-256 of the document.
    pub data_hash: [u8; 32],
}

impl CardanoAnchor {
    /// The anchor at `url` for a document hashing to `data_hash`.
    pub fn new(url: impl Into<String>, data_hash: [u8; 32]) -> CardanoAnchor {
        CardanoAnchor {
            url: url.into(),
            data_hash,
        }
    }

    pub(super) fn to_cbor(&self) -> Result<Cbor, Error> {
        if self.url.len() > 128 {
            return Err(Error::InvalidLength);
        }
        Ok(Cbor::Array(vec![
            Cbor::Text(self.url.clone()),
            Cbor::Bytes(self.data_hash.to_vec()),
        ]))
    }

    pub(super) fn from_cbor(c: &Cbor) -> Option<Self> {
        match c.as_array()? {
            [url, hash] => Some(CardanoAnchor {
                url: url.as_text()?.into(),
                data_hash: hash.as_bytes()?.try_into().ok()?,
            }),
            _ => None,
        }
    }
}

pub(super) fn anchor_to_cbor(anchor: &Option<CardanoAnchor>) -> Result<Cbor, Error> {
    match anchor {
        Some(anchor) => anchor.to_cbor(),
        None => Ok(Cbor::Null),
    }
}

pub(super) fn anchor_from_cbor(c: &Cbor) -> Option<Option<CardanoAnchor>> {
    match c {
        Cbor::Null => Some(None),
        c => Some(Some(CardanoAnchor::from_cbor(c)?)),
    }
}

pub(super) fn hash28(c: &Cbor) -> Option<[u8; 28]> {
    c.as_bytes()?.try_into().ok()
}

/// A certificate (body key 4), in the Conway era's numbering.
///
/// Stake pools' registration (3) is not modelled: a transaction that carries
/// one is parsed with its certificates left in the body as they are (key 4
/// is then listed by [`CardanoParsed::extra_body_keys`](super::CardanoParsed::extra_body_keys)).
///
/// A wallet registers and delegates its stake key with [`Registration`](Self::Registration)
/// (or the legacy [`StakeRegistration`](Self::StakeRegistration), whose
/// deposit is implicit), [`StakeDelegation`](Self::StakeDelegation) and
/// [`VoteDelegation`](Self::VoteDelegation), or with one of the combined
/// forms; every certificate but the two registrations without delegation
/// must be witnessed by the stake key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CardanoCertificate {
    /// `[0, credential]`: registers a stake credential, for the deposit of
    /// the protocol parameters (the legacy form, without the amount).
    StakeRegistration(CardanoCredential),
    /// `[1, credential]`: deregisters a stake credential, refunding the
    /// deposit (legacy form).
    StakeDeregistration(CardanoCredential),
    /// `[2, credential, pool]`: delegates the stake to a pool.
    StakeDelegation {
        /// The stake credential.
        credential: CardanoCredential,
        /// The pool's id: the hash of its cold key.
        pool: [u8; 28],
    },
    /// `[4, pool, epoch]`: retires a stake pool at an epoch.
    PoolRetirement {
        /// The pool's id.
        pool: [u8; 28],
        /// The epoch at the start of which the pool retires.
        epoch: u64,
    },
    /// `[7, credential, deposit]`: registers a stake credential, stating the
    /// deposit (Conway).
    Registration {
        /// The stake credential.
        credential: CardanoCredential,
        /// The deposit, in lovelace: the `key_deposit` protocol parameter.
        deposit: u64,
    },
    /// `[8, credential, refund]`: deregisters a stake credential, stating the
    /// refund (Conway).
    Unregistration {
        /// The stake credential.
        credential: CardanoCredential,
        /// The deposit refunded, in lovelace.
        refund: u64,
    },
    /// `[9, credential, drep]`: delegates the voting power (Conway).
    VoteDelegation {
        /// The stake credential.
        credential: CardanoCredential,
        /// The DRep, or always abstain / always no confidence.
        drep: CardanoDrep,
    },
    /// `[10, credential, pool, drep]`: delegates both the stake and the
    /// voting power.
    StakeVoteDelegation {
        /// The stake credential.
        credential: CardanoCredential,
        /// The pool's id.
        pool: [u8; 28],
        /// The DRep.
        drep: CardanoDrep,
    },
    /// `[11, credential, pool, deposit]`: registers and delegates the stake.
    StakeRegistrationDelegation {
        /// The stake credential.
        credential: CardanoCredential,
        /// The pool's id.
        pool: [u8; 28],
        /// The deposit, in lovelace.
        deposit: u64,
    },
    /// `[12, credential, drep, deposit]`: registers and delegates the
    /// voting power.
    VoteRegistrationDelegation {
        /// The stake credential.
        credential: CardanoCredential,
        /// The DRep.
        drep: CardanoDrep,
        /// The deposit, in lovelace.
        deposit: u64,
    },
    /// `[13, credential, pool, drep, deposit]`: registers, and delegates
    /// both the stake and the voting power.
    StakeVoteRegistrationDelegation {
        /// The stake credential.
        credential: CardanoCredential,
        /// The pool's id.
        pool: [u8; 28],
        /// The DRep.
        drep: CardanoDrep,
        /// The deposit, in lovelace.
        deposit: u64,
    },
    /// `[14, cold, hot]`: authorizes a constitutional committee member's
    /// hot credential.
    AuthCommitteeHot {
        /// The member's cold credential.
        cold: CardanoCredential,
        /// The hot credential it authorizes.
        hot: CardanoCredential,
    },
    /// `[15, cold, anchor / null]`: a constitutional committee member
    /// resigns.
    ResignCommitteeCold {
        /// The member's cold credential.
        cold: CardanoCredential,
        /// The reasons, if any.
        anchor: Option<CardanoAnchor>,
    },
    /// `[16, credential, deposit, anchor / null]`: registers a DRep.
    DrepRegistration {
        /// The DRep's credential.
        credential: CardanoCredential,
        /// The deposit, in lovelace: the `drep_deposit` protocol parameter.
        deposit: u64,
        /// The DRep's metadata, if any.
        anchor: Option<CardanoAnchor>,
    },
    /// `[17, credential, refund]`: retires a DRep.
    DrepUnregistration {
        /// The DRep's credential.
        credential: CardanoCredential,
        /// The deposit refunded, in lovelace.
        refund: u64,
    },
    /// `[18, credential, anchor / null]`: updates a DRep's metadata.
    DrepUpdate {
        /// The DRep's credential.
        credential: CardanoCredential,
        /// The new metadata, if any.
        anchor: Option<CardanoAnchor>,
    },
}

impl CardanoCertificate {
    pub(super) fn to_cbor(&self) -> Result<Cbor, Error> {
        use CardanoCertificate as C;
        let pool = |p: &[u8; 28]| Cbor::Bytes(p.to_vec());
        let items = match self {
            C::StakeRegistration(c) => vec![Cbor::Uint(0), c.to_cbor()],
            C::StakeDeregistration(c) => vec![Cbor::Uint(1), c.to_cbor()],
            C::StakeDelegation {
                credential,
                pool: p,
            } => {
                vec![Cbor::Uint(2), credential.to_cbor(), pool(p)]
            }
            C::PoolRetirement { pool: p, epoch } => {
                vec![Cbor::Uint(4), pool(p), Cbor::Uint(*epoch)]
            }
            C::Registration {
                credential,
                deposit,
            } => vec![Cbor::Uint(7), credential.to_cbor(), Cbor::Uint(*deposit)],
            C::Unregistration { credential, refund } => {
                vec![Cbor::Uint(8), credential.to_cbor(), Cbor::Uint(*refund)]
            }
            C::VoteDelegation { credential, drep } => {
                vec![Cbor::Uint(9), credential.to_cbor(), drep.to_cbor()]
            }
            C::StakeVoteDelegation {
                credential,
                pool: p,
                drep,
            } => vec![
                Cbor::Uint(10),
                credential.to_cbor(),
                pool(p),
                drep.to_cbor(),
            ],
            C::StakeRegistrationDelegation {
                credential,
                pool: p,
                deposit,
            } => vec![
                Cbor::Uint(11),
                credential.to_cbor(),
                pool(p),
                Cbor::Uint(*deposit),
            ],
            C::VoteRegistrationDelegation {
                credential,
                drep,
                deposit,
            } => vec![
                Cbor::Uint(12),
                credential.to_cbor(),
                drep.to_cbor(),
                Cbor::Uint(*deposit),
            ],
            C::StakeVoteRegistrationDelegation {
                credential,
                pool: p,
                drep,
                deposit,
            } => vec![
                Cbor::Uint(13),
                credential.to_cbor(),
                pool(p),
                drep.to_cbor(),
                Cbor::Uint(*deposit),
            ],
            C::AuthCommitteeHot { cold, hot } => {
                vec![Cbor::Uint(14), cold.to_cbor(), hot.to_cbor()]
            }
            C::ResignCommitteeCold { cold, anchor } => {
                vec![Cbor::Uint(15), cold.to_cbor(), anchor_to_cbor(anchor)?]
            }
            C::DrepRegistration {
                credential,
                deposit,
                anchor,
            } => vec![
                Cbor::Uint(16),
                credential.to_cbor(),
                Cbor::Uint(*deposit),
                anchor_to_cbor(anchor)?,
            ],
            C::DrepUnregistration { credential, refund } => {
                vec![Cbor::Uint(17), credential.to_cbor(), Cbor::Uint(*refund)]
            }
            C::DrepUpdate { credential, anchor } => vec![
                Cbor::Uint(18),
                credential.to_cbor(),
                anchor_to_cbor(anchor)?,
            ],
        };
        Ok(Cbor::Array(items))
    }

    /// Decodes a certificate, `None` for one of a kind this crate does not
    /// model or one that does not follow the CDDL.
    pub(super) fn from_cbor(c: &Cbor) -> Option<Self> {
        use CardanoCertificate as C;
        let items = c.as_array()?;
        let (kind, args) = items.split_first()?;
        let cred = CardanoCredential::from_cbor;
        let coin = Cbor::as_uint;
        Some(match (kind.as_uint()?, args) {
            (0, [c]) => C::StakeRegistration(cred(c)?),
            (1, [c]) => C::StakeDeregistration(cred(c)?),
            (2, [c, p]) => C::StakeDelegation {
                credential: cred(c)?,
                pool: hash28(p)?,
            },
            (4, [p, e]) => C::PoolRetirement {
                pool: hash28(p)?,
                epoch: e.as_uint()?,
            },
            (7, [c, d]) => C::Registration {
                credential: cred(c)?,
                deposit: coin(d)?,
            },
            (8, [c, d]) => C::Unregistration {
                credential: cred(c)?,
                refund: coin(d)?,
            },
            (9, [c, d]) => C::VoteDelegation {
                credential: cred(c)?,
                drep: CardanoDrep::from_cbor(d)?,
            },
            (10, [c, p, d]) => C::StakeVoteDelegation {
                credential: cred(c)?,
                pool: hash28(p)?,
                drep: CardanoDrep::from_cbor(d)?,
            },
            (11, [c, p, d]) => C::StakeRegistrationDelegation {
                credential: cred(c)?,
                pool: hash28(p)?,
                deposit: coin(d)?,
            },
            (12, [c, r, d]) => C::VoteRegistrationDelegation {
                credential: cred(c)?,
                drep: CardanoDrep::from_cbor(r)?,
                deposit: coin(d)?,
            },
            (13, [c, p, r, d]) => C::StakeVoteRegistrationDelegation {
                credential: cred(c)?,
                pool: hash28(p)?,
                drep: CardanoDrep::from_cbor(r)?,
                deposit: coin(d)?,
            },
            (14, [c, h]) => C::AuthCommitteeHot {
                cold: cred(c)?,
                hot: cred(h)?,
            },
            (15, [c, a]) => C::ResignCommitteeCold {
                cold: cred(c)?,
                anchor: anchor_from_cbor(a)?,
            },
            (16, [c, d, a]) => C::DrepRegistration {
                credential: cred(c)?,
                deposit: coin(d)?,
                anchor: anchor_from_cbor(a)?,
            },
            (17, [c, d]) => C::DrepUnregistration {
                credential: cred(c)?,
                refund: coin(d)?,
            },
            (18, [c, a]) => C::DrepUpdate {
                credential: cred(c)?,
                anchor: anchor_from_cbor(a)?,
            },
            _ => return None,
        })
    }
}

/// A withdrawal of staking rewards (body key 5): the whole balance of a
/// reward account.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CardanoWithdrawal {
    /// The raw reward address (header `0xe0`/`0xe1` for a key, `0xf0`/`0xf1`
    /// for a script, then the 28-byte credential), as
    /// [`parse_cardano_address`](crate::parse_cardano_address) returns a
    /// `stake1...` address.
    pub reward_address: Vec<u8>,
    /// The amount withdrawn, in lovelace: the account's whole balance.
    pub amount: u64,
}

impl CardanoWithdrawal {
    /// Withdraws `amount` lovelace from the reward account `reward_address`.
    pub fn new(reward_address: impl Into<Vec<u8>>, amount: u64) -> CardanoWithdrawal {
        CardanoWithdrawal {
            reward_address: reward_address.into(),
            amount,
        }
    }
}

/// Tokens minted (positive) or burned (negative) under a policy (body key 9).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CardanoMint {
    /// The 28-byte policy id: the hash of the minting script.
    pub policy_id: Vec<u8>,
    /// The asset name, at most 32 bytes.
    pub asset_name: Vec<u8>,
    /// How many are minted (positive) or burned (negative); not 0.
    pub amount: i64,
}

impl CardanoMint {
    /// Mints (or, negative, burns) `amount` of `asset_name` under `policy_id`.
    pub fn new(
        policy_id: impl Into<Vec<u8>>,
        asset_name: impl Into<Vec<u8>>,
        amount: i64,
    ) -> CardanoMint {
        CardanoMint {
            policy_id: policy_id.into(),
            asset_name: asset_name.into(),
            amount,
        }
    }
}

/// Builds the mint map `{policy_id => {asset_name => amount}}`, summing
/// duplicates.
pub(super) fn mint_map(mint: &[CardanoMint]) -> Result<Cbor, Error> {
    type Policy<'a> = (&'a [u8], Vec<(&'a [u8], i64)>);
    let mut policies: Vec<Policy<'_>> = Vec::new();
    for m in mint {
        if m.policy_id.len() != 28 || m.asset_name.len() > 32 {
            return Err(Error::InvalidLength);
        }
        let at = match policies.iter().position(|(p, _)| *p == m.policy_id) {
            Some(at) => at,
            None => {
                policies.push((&m.policy_id, Vec::new()));
                policies.len() - 1
            }
        };
        let names = &mut policies[at].1;
        match names.iter_mut().find(|(n, _)| *n == m.asset_name) {
            Some((_, amount)) => *amount = amount.checked_add(m.amount).ok_or(Error::Overflow)?,
            None => names.push((&m.asset_name, m.amount)),
        }
    }
    let mut entries = Vec::with_capacity(policies.len());
    for (policy, names) in policies {
        let mut inner = Vec::with_capacity(names.len());
        for (name, amount) in names {
            if amount == 0 {
                return Err(Error::InvalidAmount);
            }
            inner.push((Cbor::Bytes(name.to_vec()), int_cbor(i128::from(amount))?));
        }
        entries.push((Cbor::Bytes(policy.to_vec()), Cbor::Map(inner)));
    }
    Ok(Cbor::Map(entries))
}

/// Decodes a mint map, `None` if it is not one.
pub(super) fn mint_from_cbor(c: &Cbor) -> Option<Vec<CardanoMint>> {
    let mut mint = Vec::new();
    for (policy, names) in c.as_map()? {
        let policy_id = policy.as_bytes()?;
        for (name, amount) in names.as_map()? {
            mint.push(CardanoMint {
                policy_id: policy_id.to_vec(),
                asset_name: name.as_bytes()?.to_vec(),
                amount: i64::try_from(int_from_cbor(amount)?).ok()?,
            });
        }
    }
    Some(mint)
}

/// A CBOR integer: from `-2^64` to `2^64 - 1`.
pub(super) fn int_cbor(v: i128) -> Result<Cbor, Error> {
    if v >= 0 {
        u64::try_from(v).map(Cbor::Uint)
    } else {
        u64::try_from(-1 - v).map(Cbor::NegInt)
    }
    .map_err(|_| Error::Overflow)
}

pub(super) fn int_from_cbor(c: &Cbor) -> Option<i128> {
    match c {
        Cbor::Uint(v) => Some(i128::from(*v)),
        Cbor::NegInt(v) => Some(-1 - i128::from(*v)),
        _ => None,
    }
}

/// A transaction metadata value (CIP-10): what goes under a label of the
/// auxiliary data.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CardanoMetadatum {
    /// An integer, from `-2^64` to `2^64 - 1`.
    Int(i128),
    /// A byte string, at most 64 bytes.
    Bytes(Vec<u8>),
    /// A text string, at most 64 bytes of UTF-8.
    Text(String),
    /// A list.
    List(Vec<CardanoMetadatum>),
    /// A map, in the order given (it is encoded in canonical order).
    Map(Vec<(CardanoMetadatum, CardanoMetadatum)>),
}

impl CardanoMetadatum {
    /// A text value.
    pub fn text(s: impl Into<String>) -> CardanoMetadatum {
        CardanoMetadatum::Text(s.into())
    }

    fn to_cbor(&self) -> Result<Cbor, Error> {
        Ok(match self {
            CardanoMetadatum::Int(v) => int_cbor(*v)?,
            CardanoMetadatum::Bytes(b) if b.len() <= 64 => Cbor::Bytes(b.clone()),
            CardanoMetadatum::Text(t) if t.len() <= 64 => Cbor::Text(t.clone()),
            CardanoMetadatum::Bytes(_) | CardanoMetadatum::Text(_) => {
                return Err(Error::InvalidLength);
            }
            CardanoMetadatum::List(items) => Cbor::Array(
                items
                    .iter()
                    .map(CardanoMetadatum::to_cbor)
                    .collect::<Result<_, _>>()?,
            ),
            CardanoMetadatum::Map(entries) => {
                let mut out = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    out.push((k.to_cbor()?, v.to_cbor()?));
                }
                check_unique_keys(&out)?;
                Cbor::Map(out)
            }
        })
    }

    fn from_cbor(c: &Cbor) -> Option<Self> {
        Some(match c {
            Cbor::Uint(_) | Cbor::NegInt(_) => CardanoMetadatum::Int(int_from_cbor(c)?),
            Cbor::Bytes(b) => CardanoMetadatum::Bytes(b.clone()),
            Cbor::Text(t) => CardanoMetadatum::Text(t.clone()),
            Cbor::Array(items) => CardanoMetadatum::List(
                items
                    .iter()
                    .map(CardanoMetadatum::from_cbor)
                    .collect::<Option<_>>()?,
            ),
            Cbor::Map(entries) => CardanoMetadatum::Map(
                entries
                    .iter()
                    .map(|(k, v)| Some((Self::from_cbor(k)?, Self::from_cbor(v)?)))
                    .collect::<Option<_>>()?,
            ),
            _ => return None,
        })
    }
}

/// A map must not have a key twice.
pub(super) fn check_unique_keys(entries: &[(Cbor, Cbor)]) -> Result<(), Error> {
    let mut keys: Vec<Vec<u8>> = entries.iter().map(|(k, _)| k.encode()).collect();
    keys.sort();
    if keys.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::DuplicateKey);
    }
    Ok(())
}

/// The transaction metadata `{label => metadatum}` as a CBOR map.
pub(super) fn metadata_cbor(metadata: &[(u64, CardanoMetadatum)]) -> Result<Cbor, Error> {
    let mut entries = Vec::with_capacity(metadata.len());
    for (label, value) in metadata {
        entries.push((Cbor::Uint(*label), value.to_cbor()?));
    }
    check_unique_keys(&entries)?;
    Ok(Cbor::Map(entries))
}

/// The metadata of auxiliary data that holds nothing else, in any of its
/// three forms: the metadata map (Shelley), `[metadata, []]` (Allegra and
/// Mary, without scripts) and `#6.259({0: metadata})` (Alonzo, without
/// scripts). `None` for anything else.
pub(super) fn metadata_from_aux(c: &Cbor) -> Option<Vec<(u64, CardanoMetadatum)>> {
    let metadata = match c {
        Cbor::Map(_) => c,
        Cbor::Array(items) => match &items[..] {
            [metadata, Cbor::Array(scripts)] if scripts.is_empty() => metadata,
            _ => return None,
        },
        Cbor::Tag(259, inner) => match inner.as_map()? {
            [] => return Some(Vec::new()),
            [(Cbor::Uint(0), metadata)] => metadata,
            _ => return None,
        },
        _ => return None,
    };
    metadata
        .as_map()?
        .iter()
        .map(|(label, value)| Some((label.as_uint()?, CardanoMetadatum::from_cbor(value)?)))
        .collect()
}

/// A native (multi-signature and timelock) script, as a witness (key 1 of
/// the witness set) and as a minting policy or script credential, which is
/// its [`hash`](Self::hash).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CardanoNativeScript {
    /// `[0, key_hash]`: signed by the key with this hash.
    PubKey([u8; 28]),
    /// `[1, [scripts]]`: all of the scripts are satisfied.
    All(Vec<CardanoNativeScript>),
    /// `[2, [scripts]]`: any of the scripts is.
    Any(Vec<CardanoNativeScript>),
    /// `[3, n, [scripts]]`: at least `required` of the scripts are.
    AtLeast {
        /// How many must be satisfied.
        required: u64,
        /// The scripts.
        scripts: Vec<CardanoNativeScript>,
    },
    /// `[4, slot]`: the transaction's validity interval starts at or after
    /// this slot ([`CardanoTx::validity_start`](super::CardanoTx::validity_start)).
    InvalidBefore(u64),
    /// `[5, slot]`: the transaction's validity interval ends at or before
    /// this slot ([`CardanoTx::ttl`](super::CardanoTx::ttl)).
    InvalidHereafter(u64),
}

impl CardanoNativeScript {
    /// The script's CBOR encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_cbor().encode()
    }

    /// The script hash: blake2b-224 of a zero byte (the native script tag)
    /// followed by [`to_bytes`](Self::to_bytes). This is the policy id of
    /// tokens it mints and the hash of a script credential.
    ///
    /// For a script parsed from a transaction, this is the hash of its
    /// canonical encoding, which is that of the bytes in the transaction
    /// when they were written canonically (as wallets do).
    pub fn hash(&self) -> [u8; 28] {
        let mut data = vec![0u8];
        data.extend_from_slice(&self.to_bytes());
        blake2b224(&data)
    }

    pub(super) fn to_cbor(&self) -> Cbor {
        let list = |scripts: &[CardanoNativeScript]| {
            Cbor::Array(scripts.iter().map(CardanoNativeScript::to_cbor).collect())
        };
        Cbor::Array(match self {
            CardanoNativeScript::PubKey(h) => vec![Cbor::Uint(0), Cbor::Bytes(h.to_vec())],
            CardanoNativeScript::All(s) => vec![Cbor::Uint(1), list(s)],
            CardanoNativeScript::Any(s) => vec![Cbor::Uint(2), list(s)],
            CardanoNativeScript::AtLeast { required, scripts } => {
                vec![Cbor::Uint(3), Cbor::Uint(*required), list(scripts)]
            }
            CardanoNativeScript::InvalidBefore(slot) => vec![Cbor::Uint(4), Cbor::Uint(*slot)],
            CardanoNativeScript::InvalidHereafter(slot) => vec![Cbor::Uint(5), Cbor::Uint(*slot)],
        })
    }

    pub(super) fn from_cbor(c: &Cbor) -> Option<Self> {
        let list = |c: &Cbor| -> Option<Vec<CardanoNativeScript>> {
            c.as_array()?.iter().map(Self::from_cbor).collect()
        };
        let items = c.as_array()?;
        let (kind, args) = items.split_first()?;
        Some(match (kind.as_uint()?, args) {
            (0, [h]) => CardanoNativeScript::PubKey(hash28(h)?),
            (1, [s]) => CardanoNativeScript::All(list(s)?),
            (2, [s]) => CardanoNativeScript::Any(list(s)?),
            (3, [n, s]) => CardanoNativeScript::AtLeast {
                required: n.as_uint()?,
                scripts: list(s)?,
            },
            (4, [slot]) => CardanoNativeScript::InvalidBefore(slot.as_uint()?),
            (5, [slot]) => CardanoNativeScript::InvalidHereafter(slot.as_uint()?),
            _ => return None,
        })
    }
}
