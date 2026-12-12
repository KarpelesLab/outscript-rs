//! Conway governance in the transaction body: votes (key 19) and proposals
//! (key 20), as the Conway CDDL defines them.

use crate::prelude::*;

use super::Error;
use super::fields::{
    CardanoAnchor, CardanoCredential, anchor_from_cbor, anchor_to_cbor, check_unique_keys, hash28,
};
use crate::cbor::Cbor;

/// The set tag (#6.258), optional around sets.
fn untag(c: &Cbor) -> &Cbor {
    match c {
        Cbor::Tag(258, inner) => inner,
        c => c,
    }
}

/// A governance action: the transaction that proposed it and the index of
/// the proposal in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CardanoGovActionId {
    /// The id of the proposing transaction.
    pub txid: [u8; 32],
    /// The index of the proposal within it.
    pub index: u16,
}

impl CardanoGovActionId {
    /// The proposal `index` of transaction `txid`.
    pub fn new(txid: [u8; 32], index: u16) -> CardanoGovActionId {
        CardanoGovActionId { txid, index }
    }

    fn to_cbor(self) -> Cbor {
        Cbor::Array(vec![
            Cbor::Bytes(self.txid.to_vec()),
            Cbor::Uint(self.index.into()),
        ])
    }

    fn from_cbor(c: &Cbor) -> Option<Self> {
        match c.as_array()? {
            [txid, index] => Some(CardanoGovActionId::new(
                txid.as_bytes()?.try_into().ok()?,
                index.as_uint()?.try_into().ok()?,
            )),
            _ => None,
        }
    }
}

fn optional_id(id: &Option<CardanoGovActionId>) -> Cbor {
    id.map_or(Cbor::Null, CardanoGovActionId::to_cbor)
}

fn optional_id_from(c: &Cbor) -> Option<Option<CardanoGovActionId>> {
    match c {
        Cbor::Null => Some(None),
        c => Some(Some(CardanoGovActionId::from_cbor(c)?)),
    }
}

fn optional_hash(h: &Option<[u8; 28]>) -> Cbor {
    h.map_or(Cbor::Null, |h| Cbor::Bytes(h.to_vec()))
}

fn optional_hash_from(c: &Cbor) -> Option<Option<[u8; 28]>> {
    match c {
        Cbor::Null => Some(None),
        c => Some(Some(hash28(c)?)),
    }
}

/// Who votes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum CardanoVoter {
    /// A constitutional committee member, by the hash of its hot key.
    CommitteeHotKey([u8; 28]),
    /// A constitutional committee member, by the hash of its hot script.
    CommitteeHotScript([u8; 28]),
    /// A DRep, by the hash of its key.
    DrepKey([u8; 28]),
    /// A DRep, by the hash of its script.
    DrepScript([u8; 28]),
    /// A stake pool operator, by the hash of its cold key.
    StakePool([u8; 28]),
}

impl CardanoVoter {
    fn to_cbor(self) -> Cbor {
        let (kind, h) = match self {
            CardanoVoter::CommitteeHotKey(h) => (0, h),
            CardanoVoter::CommitteeHotScript(h) => (1, h),
            CardanoVoter::DrepKey(h) => (2, h),
            CardanoVoter::DrepScript(h) => (3, h),
            CardanoVoter::StakePool(h) => (4, h),
        };
        Cbor::Array(vec![Cbor::Uint(kind), Cbor::Bytes(h.to_vec())])
    }

    fn from_cbor(c: &Cbor) -> Option<Self> {
        match c.as_array()? {
            [kind, h] => {
                let h = hash28(h)?;
                Some(match kind.as_uint()? {
                    0 => CardanoVoter::CommitteeHotKey(h),
                    1 => CardanoVoter::CommitteeHotScript(h),
                    2 => CardanoVoter::DrepKey(h),
                    3 => CardanoVoter::DrepScript(h),
                    4 => CardanoVoter::StakePool(h),
                    _ => return None,
                })
            }
            _ => None,
        }
    }
}

/// A vote's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CardanoVoteChoice {
    /// 0.
    No,
    /// 1.
    Yes,
    /// 2.
    Abstain,
}

/// A vote (an entry of the voting procedures, body key 19): who votes, on
/// what, how, and an optional anchor to the rationale.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CardanoVote {
    /// The voter.
    pub voter: CardanoVoter,
    /// The governance action voted on.
    pub action: CardanoGovActionId,
    /// The choice.
    pub choice: CardanoVoteChoice,
    /// The rationale.
    pub anchor: Option<CardanoAnchor>,
}

impl CardanoVote {
    /// `voter`'s `choice` on `action`, without an anchor.
    pub fn new(
        voter: CardanoVoter,
        action: CardanoGovActionId,
        choice: CardanoVoteChoice,
    ) -> CardanoVote {
        CardanoVote {
            voter,
            action,
            choice,
            anchor: None,
        }
    }
}

/// The voting procedures `{voter => {action => [vote, anchor / nil]}}`, the
/// votes grouped by voter. A voter may not vote twice on an action.
pub(super) fn votes_cbor(votes: &[CardanoVote]) -> Result<Cbor, Error> {
    let mut voters: Vec<(CardanoVoter, Vec<(Cbor, Cbor)>)> = Vec::new();
    for vote in votes {
        let procedure = Cbor::Array(vec![
            Cbor::Uint(match vote.choice {
                CardanoVoteChoice::No => 0,
                CardanoVoteChoice::Yes => 1,
                CardanoVoteChoice::Abstain => 2,
            }),
            anchor_to_cbor(&vote.anchor)?,
        ]);
        let entry = (vote.action.to_cbor(), procedure);
        match voters.iter_mut().find(|(v, _)| *v == vote.voter) {
            Some((_, actions)) => actions.push(entry),
            None => voters.push((vote.voter, vec![entry])),
        }
    }
    let mut entries = Vec::with_capacity(voters.len());
    for (voter, actions) in voters {
        check_unique_keys(&actions)?;
        entries.push((voter.to_cbor(), Cbor::Map(actions)));
    }
    Ok(Cbor::Map(entries))
}

pub(super) fn votes_from_cbor(c: &Cbor) -> Option<Vec<CardanoVote>> {
    let mut votes = Vec::new();
    for (voter, actions) in c.as_map()? {
        let voter = CardanoVoter::from_cbor(voter)?;
        for (action, procedure) in actions.as_map()? {
            let [choice, anchor] = procedure.as_array()? else {
                return None;
            };
            votes.push(CardanoVote {
                voter,
                action: CardanoGovActionId::from_cbor(action)?,
                choice: match choice.as_uint()? {
                    0 => CardanoVoteChoice::No,
                    1 => CardanoVoteChoice::Yes,
                    2 => CardanoVoteChoice::Abstain,
                    _ => return None,
                },
                anchor: anchor_from_cbor(anchor)?,
            });
        }
    }
    Some(votes)
}

/// A governance action proposed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CardanoGovAction {
    /// Changes protocol parameters.
    ParameterChange {
        /// The last enacted action of its kind.
        previous: Option<CardanoGovActionId>,
        /// The `protocol_param_update` map, as CBOR.
        update: Cbor,
        /// The hash of the guardrails script.
        policy_hash: Option<[u8; 28]>,
    },
    /// Moves to a new major protocol version.
    HardForkInitiation {
        /// The last enacted action of its kind.
        previous: Option<CardanoGovActionId>,
        /// The protocol version: major and minor.
        version: (u64, u64),
    },
    /// Withdraws from the treasury.
    TreasuryWithdrawals {
        /// The reward accounts (raw address bytes) and amounts.
        withdrawals: Vec<(Vec<u8>, u64)>,
        /// The hash of the guardrails script.
        policy_hash: Option<[u8; 28]>,
    },
    /// A motion of no confidence in the committee.
    NoConfidence {
        /// The last enacted action of its kind.
        previous: Option<CardanoGovActionId>,
    },
    /// Changes the committee.
    UpdateCommittee {
        /// The last enacted action of its kind.
        previous: Option<CardanoGovActionId>,
        /// The members removed, by cold credential.
        remove: Vec<CardanoCredential>,
        /// The members added, by cold credential, with the epoch their term
        /// ends.
        add: Vec<(CardanoCredential, u64)>,
        /// The quorum, as a fraction: numerator and denominator.
        quorum: (u64, u64),
    },
    /// Replaces the constitution.
    NewConstitution {
        /// The last enacted action of its kind.
        previous: Option<CardanoGovActionId>,
        /// The constitution's document.
        anchor: CardanoAnchor,
        /// The hash of the guardrails script.
        policy_hash: Option<[u8; 28]>,
    },
    /// An info action, which changes nothing.
    Info,
}

/// The CBOR tag of a rational (#6.30).
const RATIONAL: u64 = 30;

impl CardanoGovAction {
    fn to_cbor(&self) -> Result<Cbor, Error> {
        use CardanoGovAction as A;
        Ok(Cbor::Array(match self {
            A::ParameterChange {
                previous,
                update,
                policy_hash,
            } => vec![
                Cbor::Uint(0),
                optional_id(previous),
                update.clone(),
                optional_hash(policy_hash),
            ],
            A::HardForkInitiation { previous, version } => vec![
                Cbor::Uint(1),
                optional_id(previous),
                Cbor::Array(vec![Cbor::Uint(version.0), Cbor::Uint(version.1)]),
            ],
            A::TreasuryWithdrawals {
                withdrawals,
                policy_hash,
            } => {
                let entries: Vec<(Cbor, Cbor)> = withdrawals
                    .iter()
                    .map(|(account, amount)| (Cbor::Bytes(account.clone()), Cbor::Uint(*amount)))
                    .collect();
                check_unique_keys(&entries)?;
                vec![
                    Cbor::Uint(2),
                    Cbor::Map(entries),
                    optional_hash(policy_hash),
                ]
            }
            A::NoConfidence { previous } => vec![Cbor::Uint(3), optional_id(previous)],
            A::UpdateCommittee {
                previous,
                remove,
                add,
                quorum,
            } => {
                let added: Vec<(Cbor, Cbor)> = add
                    .iter()
                    .map(|(c, epoch)| (c.to_cbor(), Cbor::Uint(*epoch)))
                    .collect();
                check_unique_keys(&added)?;
                vec![
                    Cbor::Uint(4),
                    optional_id(previous),
                    Cbor::Array(remove.iter().map(|c| c.to_cbor()).collect()),
                    Cbor::Map(added),
                    Cbor::Tag(
                        RATIONAL,
                        Box::new(Cbor::Array(vec![
                            Cbor::Uint(quorum.0),
                            Cbor::Uint(quorum.1),
                        ])),
                    ),
                ]
            }
            A::NewConstitution {
                previous,
                anchor,
                policy_hash,
            } => vec![
                Cbor::Uint(5),
                optional_id(previous),
                Cbor::Array(vec![anchor.to_cbor()?, optional_hash(policy_hash)]),
            ],
            A::Info => vec![Cbor::Uint(6)],
        }))
    }

    fn from_cbor(c: &Cbor) -> Option<Self> {
        use CardanoGovAction as A;
        let (kind, args) = c.as_array()?.split_first()?;
        let pair = |c: &Cbor| -> Option<(u64, u64)> {
            match c.as_array()? {
                [a, b] => Some((a.as_uint()?, b.as_uint()?)),
                _ => None,
            }
        };
        Some(match (kind.as_uint()?, args) {
            (0, [previous, update, policy]) => A::ParameterChange {
                previous: optional_id_from(previous)?,
                update: {
                    update.as_map()?;
                    update.clone()
                },
                policy_hash: optional_hash_from(policy)?,
            },
            (1, [previous, version]) => A::HardForkInitiation {
                previous: optional_id_from(previous)?,
                version: pair(version)?,
            },
            (2, [withdrawals, policy]) => A::TreasuryWithdrawals {
                withdrawals: withdrawals
                    .as_map()?
                    .iter()
                    .map(|(a, v)| Some((a.as_bytes()?.to_vec(), v.as_uint()?)))
                    .collect::<Option<_>>()?,
                policy_hash: optional_hash_from(policy)?,
            },
            (3, [previous]) => A::NoConfidence {
                previous: optional_id_from(previous)?,
            },
            (4, [previous, remove, add, Cbor::Tag(RATIONAL, quorum)]) => A::UpdateCommittee {
                previous: optional_id_from(previous)?,
                remove: untag(remove)
                    .as_array()?
                    .iter()
                    .map(CardanoCredential::from_cbor)
                    .collect::<Option<_>>()?,
                add: add
                    .as_map()?
                    .iter()
                    .map(|(c, e)| Some((CardanoCredential::from_cbor(c)?, e.as_uint()?)))
                    .collect::<Option<_>>()?,
                quorum: pair(quorum)?,
            },
            (5, [previous, constitution]) => {
                let [anchor, policy] = constitution.as_array()? else {
                    return None;
                };
                A::NewConstitution {
                    previous: optional_id_from(previous)?,
                    anchor: CardanoAnchor::from_cbor(anchor)?,
                    policy_hash: optional_hash_from(policy)?,
                }
            }
            (6, []) => A::Info,
            _ => return None,
        })
    }
}

/// A proposal (an entry of the proposal procedures, body key 20).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CardanoProposal {
    /// The deposit, refunded to `reward_account`.
    pub deposit: u64,
    /// The reward account (raw address bytes) the deposit returns to.
    pub reward_account: Vec<u8>,
    /// The action proposed.
    pub action: CardanoGovAction,
    /// The rationale.
    pub anchor: CardanoAnchor,
}

impl CardanoProposal {
    /// The proposal of `action`, for `deposit` returned to `reward_account`,
    /// with its rationale at `anchor`.
    pub fn new(
        deposit: u64,
        reward_account: impl Into<Vec<u8>>,
        action: CardanoGovAction,
        anchor: CardanoAnchor,
    ) -> CardanoProposal {
        CardanoProposal {
            deposit,
            reward_account: reward_account.into(),
            action,
            anchor,
        }
    }

    pub(super) fn to_cbor(&self) -> Result<Cbor, Error> {
        if self.reward_account.is_empty() {
            return Err(Error::EmptyAddress);
        }
        Ok(Cbor::Array(vec![
            Cbor::Uint(self.deposit),
            Cbor::Bytes(self.reward_account.clone()),
            self.action.to_cbor()?,
            self.anchor.to_cbor()?,
        ]))
    }

    pub(super) fn from_cbor(c: &Cbor) -> Option<Self> {
        match c.as_array()? {
            [deposit, account, action, anchor] => Some(CardanoProposal {
                deposit: deposit.as_uint()?,
                reward_account: account.as_bytes()?.to_vec(),
                action: CardanoGovAction::from_cbor(action)?,
                anchor: CardanoAnchor::from_cbor(anchor)?,
            }),
            _ => None,
        }
    }
}
