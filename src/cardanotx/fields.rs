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

/// The CBOR tag of a set (#6.258).
const SET_TAG: u64 = 258;

/// The CBOR tag of a rational (#6.30), the unit interval of a pool's margin.
const RATIONAL: u64 = 30;

/// A stake pool relay: how the pool's node is reached.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CardanoRelay {
    /// `[0, port / null, ipv4 / null, ipv6 / null]`: an IP address.
    SingleHostAddr {
        /// The port, if any.
        port: Option<u16>,
        /// The IPv4 address, if any.
        ipv4: Option<[u8; 4]>,
        /// The IPv6 address, if any, its 16 bytes as the ledger writes them.
        ipv6: Option<[u8; 16]>,
    },
    /// `[1, port / null, dns_name]`: a host name (an A or AAAA record).
    SingleHostName {
        /// The port, if any.
        port: Option<u16>,
        /// The host name, at most 128 bytes.
        dns_name: String,
    },
    /// `[2, dns_name]`: a name with SRV records.
    MultiHostName {
        /// The name, at most 128 bytes.
        dns_name: String,
    },
}

impl CardanoRelay {
    fn to_cbor(&self) -> Result<Cbor, Error> {
        let port = |p: &Option<u16>| p.map_or(Cbor::Null, |p| Cbor::Uint(p.into()));
        let name = |n: &String| {
            if n.len() > 128 {
                return Err(Error::InvalidLength);
            }
            Ok(Cbor::Text(n.clone()))
        };
        let bytes = |b: Option<&[u8]>| b.map_or(Cbor::Null, |b| Cbor::Bytes(b.to_vec()));
        Ok(Cbor::Array(match self {
            CardanoRelay::SingleHostAddr {
                port: p,
                ipv4,
                ipv6,
            } => vec![
                Cbor::Uint(0),
                port(p),
                bytes(ipv4.as_ref().map(|a| &a[..])),
                bytes(ipv6.as_ref().map(|a| &a[..])),
            ],
            CardanoRelay::SingleHostName { port: p, dns_name } => {
                vec![Cbor::Uint(1), port(p), name(dns_name)?]
            }
            CardanoRelay::MultiHostName { dns_name } => vec![Cbor::Uint(2), name(dns_name)?],
        }))
    }

    fn from_cbor(c: &Cbor) -> Option<Self> {
        fn nullable<T>(c: &Cbor, f: impl FnOnce(&Cbor) -> Option<T>) -> Option<Option<T>> {
            match c {
                Cbor::Null => Some(None),
                c => f(c).map(Some),
            }
        }
        let port = |c: &Cbor| nullable(c, |c| c.as_uint()?.try_into().ok());
        let name = |c: &Cbor| Some(String::from(c.as_text().filter(|n| n.len() <= 128)?));
        let items = c.as_array()?;
        let (kind, args) = items.split_first()?;
        Some(match (kind.as_uint()?, args) {
            (0, [p, v4, v6]) => CardanoRelay::SingleHostAddr {
                port: port(p)?,
                ipv4: nullable(v4, |c| c.as_bytes()?.try_into().ok())?,
                ipv6: nullable(v6, |c| c.as_bytes()?.try_into().ok())?,
            },
            (1, [p, n]) => CardanoRelay::SingleHostName {
                port: port(p)?,
                dns_name: name(n)?,
            },
            (2, [n]) => CardanoRelay::MultiHostName { dns_name: name(n)? },
            _ => return None,
        })
    }
}

/// Where a stake pool's metadata is: its URL and the hash of the document
/// (`pool_metadata` in the CDDL).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CardanoPoolMetadata {
    /// The URL, at most 128 bytes.
    pub url: String,
    /// The blake2b-256 hash of the document: 32 bytes as wallets write it,
    /// though the ledger takes any length (and its CDDL golden data has 2).
    pub hash: Vec<u8>,
}

impl CardanoPoolMetadata {
    /// The metadata at `url`, of the document hashing to `hash`.
    pub fn new(url: impl Into<String>, hash: impl Into<Vec<u8>>) -> CardanoPoolMetadata {
        CardanoPoolMetadata {
            url: url.into(),
            hash: hash.into(),
        }
    }

    fn to_cbor(metadata: &Option<Self>) -> Result<Cbor, Error> {
        match metadata {
            None => Ok(Cbor::Null),
            Some(m) if m.url.len() > 128 => Err(Error::InvalidLength),
            Some(m) => Ok(Cbor::Array(vec![
                Cbor::Text(m.url.clone()),
                Cbor::Bytes(m.hash.clone()),
            ])),
        }
    }

    fn from_cbor(c: &Cbor) -> Option<Option<Self>> {
        match c {
            Cbor::Null => Some(None),
            c => match c.as_array()? {
                [url, hash] => Some(Some(CardanoPoolMetadata {
                    url: url.as_text().filter(|u| u.len() <= 128)?.into(),
                    hash: hash.as_bytes()?.to_vec(),
                })),
                _ => None,
            },
        }
    }
}

/// The parameters of a stake pool, as its registration certificate states
/// them (`pool_params` in the CDDL).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CardanoPoolParams {
    /// The pool's id: the hash of its cold key (the operator).
    pub operator: [u8; 28],
    /// The hash of the pool's VRF verification key.
    pub vrf_key_hash: [u8; 32],
    /// The stake the owners pledge, in lovelace.
    pub pledge: u64,
    /// The fixed cost per epoch, in lovelace.
    pub cost: u64,
    /// The margin, a fraction of at most 1: numerator and denominator.
    pub margin: (u64, u64),
    /// The raw reward account (29 bytes: header `0xe0`/`0xe1`/`0xf0`/`0xf1`
    /// then the credential).
    pub reward_account: Vec<u8>,
    /// The hashes of the owners' stake keys, which must witness the
    /// registration.
    pub owners: Vec<[u8; 28]>,
    /// Whether the owners are written with the set tag (#6.258), as Conway
    /// tools do.
    pub owners_tagged: bool,
    /// The relays.
    pub relays: Vec<CardanoRelay>,
    /// The pool's metadata, if any.
    pub metadata: Option<CardanoPoolMetadata>,
}

impl CardanoPoolParams {
    /// The parameters of the pool `operator`, without owners, relays or
    /// metadata.
    pub fn new(
        operator: [u8; 28],
        vrf_key_hash: [u8; 32],
        pledge: u64,
        cost: u64,
        margin: (u64, u64),
        reward_account: impl Into<Vec<u8>>,
    ) -> CardanoPoolParams {
        CardanoPoolParams {
            operator,
            vrf_key_hash,
            pledge,
            cost,
            margin,
            reward_account: reward_account.into(),
            owners: Vec::new(),
            owners_tagged: false,
            relays: Vec::new(),
            metadata: None,
        }
    }

    /// Appends an owner, by the hash of its stake key.
    #[must_use]
    pub fn with_owner(mut self, key_hash: [u8; 28]) -> CardanoPoolParams {
        self.owners.push(key_hash);
        self
    }

    /// Appends a relay.
    #[must_use]
    pub fn with_relay(mut self, relay: CardanoRelay) -> CardanoPoolParams {
        self.relays.push(relay);
        self
    }

    /// Sets the metadata.
    #[must_use]
    pub fn with_metadata(mut self, metadata: CardanoPoolMetadata) -> CardanoPoolParams {
        self.metadata = Some(metadata);
        self
    }

    /// The certificate's items after its kind.
    fn to_cbor_items(&self) -> Result<Vec<Cbor>, Error> {
        let (num, den) = self.margin;
        if den == 0 || num > den {
            return Err(Error::InvalidData);
        }
        if self.reward_account.len() != 29 {
            return Err(Error::InvalidLength);
        }
        let mut owners = Cbor::Array(
            self.owners
                .iter()
                .map(|h| Cbor::Bytes(h.to_vec()))
                .collect(),
        );
        if self.owners_tagged {
            owners = Cbor::Tag(SET_TAG, Box::new(owners));
        }
        Ok(vec![
            Cbor::Bytes(self.operator.to_vec()),
            Cbor::Bytes(self.vrf_key_hash.to_vec()),
            Cbor::Uint(self.pledge),
            Cbor::Uint(self.cost),
            Cbor::Tag(
                RATIONAL,
                Box::new(Cbor::Array(vec![Cbor::Uint(num), Cbor::Uint(den)])),
            ),
            Cbor::Bytes(self.reward_account.clone()),
            owners,
            Cbor::Array(
                self.relays
                    .iter()
                    .map(CardanoRelay::to_cbor)
                    .collect::<Result<_, _>>()?,
            ),
            CardanoPoolMetadata::to_cbor(&self.metadata)?,
        ])
    }

    fn from_cbor_items(items: &[Cbor]) -> Option<Self> {
        let [
            op,
            vrf,
            pledge,
            cost,
            margin,
            reward,
            owners,
            relays,
            metadata,
        ] = items
        else {
            return None;
        };
        let margin = match margin {
            Cbor::Tag(RATIONAL, m) => match m.as_array()? {
                [num, den] => (num.as_uint()?, den.as_uint()?),
                _ => return None,
            },
            _ => return None,
        };
        if margin.1 == 0 || margin.0 > margin.1 {
            return None;
        }
        let (owners_tagged, owners) = match owners {
            Cbor::Tag(SET_TAG, owners) => (true, &**owners),
            owners => (false, owners),
        };
        let reward_account = reward.as_bytes()?.to_vec();
        if reward_account.len() != 29 {
            return None;
        }
        Some(CardanoPoolParams {
            operator: hash28(op)?,
            vrf_key_hash: vrf.as_bytes()?.try_into().ok()?,
            pledge: pledge.as_uint()?,
            cost: cost.as_uint()?,
            margin,
            reward_account,
            owners: owners
                .as_array()?
                .iter()
                .map(hash28)
                .collect::<Option<_>>()?,
            owners_tagged,
            relays: relays
                .as_array()?
                .iter()
                .map(CardanoRelay::from_cbor)
                .collect::<Option<_>>()?,
            metadata: CardanoPoolMetadata::from_cbor(metadata)?,
        })
    }
}

/// A certificate (body key 4), in the Conway era's numbering.
///
/// A wallet registers and delegates its stake key with [`Registration`](Self::Registration)
/// (or the legacy [`StakeRegistration`](Self::StakeRegistration), whose
/// deposit is implicit), [`StakeDelegation`](Self::StakeDelegation) and
/// [`VoteDelegation`](Self::VoteDelegation), or with one of the combined
/// forms; every certificate but the two registrations without delegation
/// must be witnessed by the stake key. A stake pool is registered (or its
/// parameters updated) with [`PoolRegistration`](Self::PoolRegistration),
/// witnessed by its cold key and its owners' stake keys.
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
    /// `[3, operator, vrf_key_hash, pledge, cost, margin, reward_account,
    /// owners, relays, metadata / null]`: registers a stake pool, or updates
    /// the parameters of a registered one. The operator (the pool's cold key)
    /// and every owner must witness it.
    PoolRegistration(Box<CardanoPoolParams>),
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
            C::PoolRegistration(params) => {
                let mut items = vec![Cbor::Uint(3)];
                items.extend(params.to_cbor_items()?);
                items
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

    /// Decodes a certificate, `None` for one that does not follow the CDDL.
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
            (3, params) => {
                C::PoolRegistration(Box::new(CardanoPoolParams::from_cbor_items(params)?))
            }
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
    let policies = c.as_map()?;
    check_unique_keys(policies).ok()?;
    let mut mint = Vec::new();
    for (policy, names) in policies {
        let policy_id = policy.as_bytes()?;
        let names = names.as_map()?;
        if policy_id.len() != 28 || names.is_empty() {
            return None;
        }
        check_unique_keys(names).ok()?;
        for (name, amount) in names {
            let asset_name = name.as_bytes()?;
            let amount = i64::try_from(int_from_cbor(amount)?).ok()?;
            if asset_name.len() > 32 || amount == 0 {
                return None;
            }
            mint.push(CardanoMint {
                policy_id: policy_id.to_vec(),
                asset_name: asset_name.to_vec(),
                amount,
            });
        }
    }
    (!mint.is_empty()).then_some(mint)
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
