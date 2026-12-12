//! Resource and staking contracts: Stake 2.0 (freezing TRX for bandwidth or
//! energy, unfreezing, withdrawing, delegating resources), votes for super
//! representatives and the withdrawal of their rewards.
//!
//! Field numbers and type URLs are those of java-tron's
//! `protocol/src/main/protos/core/contract/balance_contract.proto` and
//! `witness_contract.proto`, and the contract types those of
//! `protocol/src/main/protos/core/Tron.proto`, at commit
//! `4e8389f159d0782f1ebcd9dab2fd88388c0e6fe9`.

use super::{Error, I64_MAX, Reader, Sink, TronAddress, put_bytes, put_delimited, put_uint};

/// The resource a stake buys (`ResourceCode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum TronResource {
    /// Bandwidth, which pays for the bytes of transactions (0, the default).
    #[default]
    Bandwidth,
    /// Energy, which pays for smart-contract execution (1).
    Energy,
    /// Tron power, votes for super representatives (2). Freezing for
    /// bandwidth or energy grants it too; it cannot be delegated.
    TronPower,
}

impl TronResource {
    /// The `ResourceCode` value.
    pub fn code(self) -> u64 {
        match self {
            TronResource::Bandwidth => 0,
            TronResource::Energy => 1,
            TronResource::TronPower => 2,
        }
    }

    /// The resource of a `ResourceCode` value.
    pub fn from_code(code: u64) -> Option<TronResource> {
        match code {
            0 => Some(TronResource::Bandwidth),
            1 => Some(TronResource::Energy),
            2 => Some(TronResource::TronPower),
            _ => None,
        }
    }
}

/// Freezes TRX for a resource (`FreezeBalanceV2Contract`, Stake 2.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TronFreezeBalanceV2 {
    /// The account freezing, who signs.
    pub owner: TronAddress,
    /// The amount frozen, in sun.
    pub frozen_balance: u64,
    /// The resource it buys.
    pub resource: TronResource,
}

impl TronFreezeBalanceV2 {
    /// The `Transaction.Contract.type` value.
    pub const CONTRACT_TYPE: u32 = 54;
    /// The `google.protobuf.Any` type URL.
    pub const TYPE_URL: &'static str = "type.googleapis.com/protocol.FreezeBalanceV2Contract";
}

/// Starts unfreezing TRX (`UnfreezeBalanceV2Contract`): it can be withdrawn
/// after the unfreezing period (14 days on mainnet) with
/// [`TronWithdrawExpireUnfreeze`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TronUnfreezeBalanceV2 {
    /// The account unfreezing, who signs.
    pub owner: TronAddress,
    /// The amount unfrozen, in sun.
    pub unfreeze_balance: u64,
    /// The resource it was frozen for.
    pub resource: TronResource,
}

impl TronUnfreezeBalanceV2 {
    /// The `Transaction.Contract.type` value.
    pub const CONTRACT_TYPE: u32 = 55;
    /// The `google.protobuf.Any` type URL.
    pub const TYPE_URL: &'static str = "type.googleapis.com/protocol.UnfreezeBalanceV2Contract";
}

/// Withdraws the TRX whose unfreezing period is over
/// (`WithdrawExpireUnfreezeContract`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TronWithdrawExpireUnfreeze {
    /// The account, who signs.
    pub owner: TronAddress,
}

impl TronWithdrawExpireUnfreeze {
    /// The `Transaction.Contract.type` value.
    pub const CONTRACT_TYPE: u32 = 56;
    /// The `google.protobuf.Any` type URL.
    pub const TYPE_URL: &'static str =
        "type.googleapis.com/protocol.WithdrawExpireUnfreezeContract";
}

/// Delegates the resource of frozen TRX to another account
/// (`DelegateResourceContract`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TronDelegateResource {
    /// The account delegating, who signs.
    pub owner: TronAddress,
    /// The resource delegated: bandwidth or energy.
    pub resource: TronResource,
    /// The amount of frozen TRX whose resource is delegated, in sun.
    pub balance: u64,
    /// The account receiving the resource.
    pub receiver: TronAddress,
    /// Whether the delegation is locked: it cannot be undelegated before
    /// `lock_period` has passed.
    pub lock: bool,
    /// With `lock`, how long the delegation is locked, in blocks (3
    /// seconds each); 0 for the default of 3 days.
    pub lock_period: u64,
}

impl TronDelegateResource {
    /// The `Transaction.Contract.type` value.
    pub const CONTRACT_TYPE: u32 = 57;
    /// The `google.protobuf.Any` type URL.
    pub const TYPE_URL: &'static str = "type.googleapis.com/protocol.DelegateResourceContract";
}

/// Takes back a delegated resource (`UnDelegateResourceContract`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TronUnDelegateResource {
    /// The account that delegated, who signs.
    pub owner: TronAddress,
    /// The resource delegated.
    pub resource: TronResource,
    /// The amount of frozen TRX whose resource is taken back, in sun.
    pub balance: u64,
    /// The account the resource was delegated to.
    pub receiver: TronAddress,
}

impl TronUnDelegateResource {
    /// The `Transaction.Contract.type` value.
    pub const CONTRACT_TYPE: u32 = 58;
    /// The `google.protobuf.Any` type URL.
    pub const TYPE_URL: &'static str = "type.googleapis.com/protocol.UnDelegateResourceContract";
}

/// Cancels every pending unfreezing, refreezing what has not expired and
/// withdrawing what has (`CancelAllUnfreezeV2Contract`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TronCancelAllUnfreezeV2 {
    /// The account, who signs.
    pub owner: TronAddress,
}

impl TronCancelAllUnfreezeV2 {
    /// The `Transaction.Contract.type` value.
    pub const CONTRACT_TYPE: u32 = 59;
    /// The `google.protobuf.Any` type URL.
    pub const TYPE_URL: &'static str = "type.googleapis.com/protocol.CancelAllUnfreezeV2Contract";
}

/// Withdraws a super representative's (or its voters') rewards to the
/// balance (`WithdrawBalanceContract`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TronWithdrawBalance {
    /// The account, who signs.
    pub owner: TronAddress,
}

impl TronWithdrawBalance {
    /// The `Transaction.Contract.type` value.
    pub const CONTRACT_TYPE: u32 = 13;
    /// The `google.protobuf.Any` type URL.
    pub const TYPE_URL: &'static str = "type.googleapis.com/protocol.WithdrawBalanceContract";
}

/// A vote for a super representative candidate (`VoteWitnessContract.Vote`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TronVote {
    /// The candidate.
    pub address: TronAddress,
    /// The number of votes, each a TRX of tron power.
    pub count: u64,
}

/// The votes of a [`TronVoteWitness`]: a slice of [`TronVote`] for one that
/// is built, the encoded votes for one that was parsed. Compare and iterate
/// them the same way either way.
#[derive(Clone, Copy)]
pub struct TronVotes<'a>(VotesRepr<'a>);

#[derive(Clone, Copy)]
enum VotesRepr<'a> {
    List(&'a [TronVote]),
    /// A `VoteWitnessContract` message whose votes were checked.
    Encoded(&'a [u8]),
}

impl<'a> TronVotes<'a> {
    /// These votes.
    pub fn new(votes: &'a [TronVote]) -> Self {
        TronVotes(VotesRepr::List(votes))
    }

    /// The votes, in order.
    pub fn iter(&self) -> impl Iterator<Item = TronVote> + 'a {
        let (list, encoded) = match self.0 {
            VotesRepr::List(list) => (list, &[][..]),
            VotesRepr::Encoded(data) => (&[][..], data),
        };
        let mut r = Reader(encoded);
        list.iter().copied().chain(core::iter::from_fn(move || {
            // checked when parsed: anything else is skipped, not trusted
            while let Ok(Some((field, wire))) = r.tag() {
                if field != 2 {
                    r.skip(wire).ok()?;
                    continue;
                }
                return parse_vote(r.bytes(wire).ok()?).ok();
            }
            None
        }))
    }

    /// The number of votes.
    pub fn len(&self) -> usize {
        match self.0 {
            VotesRepr::List(list) => list.len(),
            VotesRepr::Encoded(_) => self.iter().count(),
        }
    }

    /// Whether there are no votes.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
}

impl PartialEq for TronVotes<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for TronVotes<'_> {}

impl core::fmt::Debug for TronVotes<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// Votes for super representative candidates with the account's tron power
/// (`VoteWitnessContract`). A new vote replaces the previous ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TronVoteWitness<'a> {
    /// The voter, who signs.
    pub owner: TronAddress,
    /// The votes (at most 30).
    pub votes: TronVotes<'a>,
}

impl TronVoteWitness<'_> {
    /// The `Transaction.Contract.type` value.
    pub const CONTRACT_TYPE: u32 = 4;
    /// The `google.protobuf.Any` type URL.
    pub const TYPE_URL: &'static str = "type.googleapis.com/protocol.VoteWitnessContract";
}

/// Writes a vote message's fields.
fn write_vote(s: &mut dyn Sink, vote: &TronVote) {
    put_bytes(s, 1, &vote.address);
    put_uint(s, 2, vote.count);
}

/// Writes the parameter of a [`TronVoteWitness`].
pub(super) fn write_vote_witness(s: &mut dyn Sink, c: &TronVoteWitness<'_>) {
    put_bytes(s, 1, &c.owner);
    for vote in c.votes.iter() {
        put_delimited(s, 2, false, |s| write_vote(s, &vote));
    }
}

/// Whether the integers of a [`TronVoteWitness`] are in range.
pub(super) fn votes_fit(c: &TronVoteWitness<'_>) -> bool {
    c.votes.iter().all(|v| v.count <= I64_MAX)
}

fn parse_vote(data: &[u8]) -> Result<TronVote, Error> {
    let mut r = Reader(data);
    let (mut address, mut count) = (None, 0);
    while let Some((field, wire)) = r.tag()? {
        match field {
            1 => address = Some(r.address(wire)?),
            2 => count = r.int(wire, I64_MAX)?,
            _ => return Err(Error::UnsupportedField),
        }
    }
    Ok(TronVote {
        address: address.ok_or(Error::InvalidData)?,
        count,
    })
}

/// Parses the parameter of a [`TronVoteWitness`].
pub(super) fn parse_vote_witness(parameter: &[u8]) -> Result<TronVoteWitness<'_>, Error> {
    let mut r = Reader(parameter);
    let mut owner = None;
    while let Some((field, wire)) = r.tag()? {
        match field {
            1 => owner = Some(r.address(wire)?),
            2 => {
                parse_vote(r.bytes(wire)?)?;
            }
            // `support`, which java-tron does not read
            _ => return Err(Error::UnsupportedField),
        }
    }
    Ok(TronVoteWitness {
        owner: owner.ok_or(Error::InvalidData)?,
        votes: TronVotes(VotesRepr::Encoded(parameter)),
    })
}

/// The fields of the other contracts of this module: an owner (field 1, in
/// all of them), a receiver, and integers.
#[derive(Default)]
pub(super) struct Fields {
    pub owner: Option<TronAddress>,
    pub receiver: Option<TronAddress>,
    /// The amount, the resource, the lock and the lock period.
    pub ints: [u64; 4],
}

impl Fields {
    pub fn owner(&self) -> Result<TronAddress, Error> {
        self.owner.ok_or(Error::InvalidData)
    }

    pub fn receiver(&self) -> Result<TronAddress, Error> {
        self.receiver.ok_or(Error::InvalidData)
    }

    pub fn resource(&self) -> TronResource {
        TronResource::from_code(self.ints[1]).expect("checked when parsed")
    }
}

/// Where a field of a contract goes in [`Fields`].
enum Slot {
    Owner,
    Receiver,
    /// The index in `ints`, and the largest value.
    Int(usize, u64),
}

/// The resource codes there are.
const RESOURCE_MAX: u64 = 2;

fn slot(contract_type: u32, field: u32) -> Option<Slot> {
    Some(match (contract_type, field) {
        (_, 1) => Slot::Owner,
        (54 | 55, 2) | (57 | 58, 3) => Slot::Int(0, I64_MAX),
        (54 | 55, 3) | (57 | 58, 2) => Slot::Int(1, RESOURCE_MAX),
        (57 | 58, 4) => Slot::Receiver,
        (57, 5) => Slot::Int(2, 1),
        (57, 6) => Slot::Int(3, I64_MAX),
        _ => return None,
    })
}

/// Reads the parameter of one of the contracts of this module other than
/// [`TronVoteWitness`].
pub(super) fn parse_fields(contract_type: u32, parameter: &[u8]) -> Result<Fields, Error> {
    let mut r = Reader(parameter);
    let mut fields = Fields::default();
    while let Some((field, wire)) = r.tag()? {
        match slot(contract_type, field).ok_or(Error::UnsupportedField)? {
            Slot::Owner => fields.owner = Some(r.address(wire)?),
            Slot::Receiver => fields.receiver = Some(r.address(wire)?),
            Slot::Int(at, max) => fields.ints[at] = r.int(wire, max)?,
        }
    }
    Ok(fields)
}
