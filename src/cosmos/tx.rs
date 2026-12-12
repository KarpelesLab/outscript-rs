//! Cosmos SDK transactions: `TxBody`, `AuthInfo`, `SignDoc` and `TxRaw` in
//! their protobuf encoding, with the bank, staking, distribution and IBC
//! transfer messages.

use super::multisig::{LegacyAminoPubKey, MULTISIG_TYPE_URL, MultiModeInfo, MultiSignature};
use super::proto::{
    Message, Out, Reader, WIRE_LEN, put_bytes, put_len, put_msg, put_tag, put_uint, put_varint,
};
use super::{KeyType, Signature, sign_digest, sign_doc_digest, verify, verify_digest};
use crate::Error;
use crate::crypto::secp256k1::{SecpPrivateKey, SecpPublicKey};
use crate::prelude::*;

/// `SIGN_MODE_DIRECT`: the signature covers the protobuf `SignDoc`.
pub const SIGN_MODE_DIRECT: i32 = 1;
/// `SIGN_MODE_LEGACY_AMINO_JSON`: the signature covers the sorted amino
/// JSON `StdSignDoc` (what Ledger devices sign).
pub const SIGN_MODE_LEGACY_AMINO_JSON: i32 = 127;

const MSG_SEND: &str = "/cosmos.bank.v1beta1.MsgSend";
const MSG_DELEGATE: &str = "/cosmos.staking.v1beta1.MsgDelegate";
const MSG_UNDELEGATE: &str = "/cosmos.staking.v1beta1.MsgUndelegate";
const MSG_WITHDRAW_REWARD: &str = "/cosmos.distribution.v1beta1.MsgWithdrawDelegatorReward";
const MSG_TRANSFER: &str = "/ibc.applications.transfer.v1.MsgTransfer";

/// Fails with [`Error::UnsupportedField`]: the data sets a field this
/// module does not model.
fn unknown<T>() -> Result<T, Error> {
    Err(Error::UnsupportedField)
}

// --- basic types ---

/// `cosmos.base.v1beta1.Coin`: an amount (a decimal integer of any size)
/// of a denomination.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Coin {
    /// The denomination (`uatom`, `uusdc`, `ibc/...`).
    pub denom: String,
    /// The amount, in decimal.
    pub amount: String,
}

impl Coin {
    /// `amount` of `denom`.
    pub fn new(amount: u128, denom: &str) -> Self {
        Coin {
            denom: denom.into(),
            amount: amount.to_string(),
        }
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut c = Coin::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => c.denom = r.string(w)?,
                2 => c.amount = r.string(w)?,
                _ => return unknown(),
            }
        }
        Ok(c)
    }
}

impl Message for Coin {
    fn write(&self, o: &mut dyn Out) {
        put_bytes(o, 1, self.denom.as_bytes());
        put_bytes(o, 2, self.amount.as_bytes());
    }
}

/// `google.protobuf.Any`: a message and its type URL.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Any {
    /// The type URL (`/cosmos.bank.v1beta1.MsgSend`).
    pub type_url: String,
    /// The message's protobuf encoding.
    pub value: Vec<u8>,
}

impl Any {
    /// A message of `type_url` encoded as `value`.
    pub fn new(type_url: &str, value: Vec<u8>) -> Self {
        Any {
            type_url: type_url.into(),
            value,
        }
    }

    pub(super) fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut a = Any::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => a.type_url = r.string(w)?,
                2 => a.value = r.bytes(w)?.to_vec(),
                _ => return unknown(),
            }
        }
        Ok(a)
    }
}

impl Message for Any {
    fn write(&self, o: &mut dyn Out) {
        put_bytes(o, 1, self.type_url.as_bytes());
        put_bytes(o, 2, &self.value);
    }
}

/// `ibc.core.client.v1.Height`: a block height on a revision of a chain.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Height {
    /// The revision (the number after the last `-` of the chain id).
    pub revision_number: u64,
    /// The block height in that revision.
    pub revision_height: u64,
}

impl Height {
    fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut h = Height::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => h.revision_number = r.uint(w)?,
                2 => h.revision_height = r.uint(w)?,
                _ => return unknown(),
            }
        }
        Ok(h)
    }
}

impl Message for Height {
    fn write(&self, o: &mut dyn Out) {
        put_uint(o, 1, self.revision_number);
        put_uint(o, 2, self.revision_height);
    }
}

/// `google.protobuf.Timestamp`: seconds and nanoseconds since the Unix
/// epoch.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Timestamp {
    /// Seconds since 1970-01-01T00:00:00Z.
    pub seconds: i64,
    /// Nanoseconds, 0 to 999,999,999.
    pub nanos: i32,
}

impl Timestamp {
    fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut t = Timestamp::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => t.seconds = r.uint(w)? as i64,
                2 => t.nanos = r.uint(w)? as i64 as i32,
                _ => return unknown(),
            }
        }
        Ok(t)
    }
}

impl Message for Timestamp {
    fn write(&self, o: &mut dyn Out) {
        put_uint(o, 1, self.seconds as u64);
        put_uint(o, 2, i64::from(self.nanos) as u64);
    }
}

// --- messages ---

/// `cosmos.bank.v1beta1.MsgSend`: a transfer of coins between accounts.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct MsgSend {
    /// The sender, who signs.
    pub from_address: String,
    /// The recipient.
    pub to_address: String,
    /// The coins sent.
    pub amount: Vec<Coin>,
}

impl MsgSend {
    /// A transfer of `amount` from `from` to `to`.
    pub fn new(from: &str, to: &str, amount: Vec<Coin>) -> Self {
        MsgSend {
            from_address: from.into(),
            to_address: to.into(),
            amount,
        }
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut m = MsgSend::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => m.from_address = r.string(w)?,
                2 => m.to_address = r.string(w)?,
                3 => m.amount.push(Coin::decode(r.bytes(w)?)?),
                _ => return unknown(),
            }
        }
        Ok(m)
    }
}

impl Message for MsgSend {
    fn write(&self, o: &mut dyn Out) {
        put_bytes(o, 1, self.from_address.as_bytes());
        put_bytes(o, 2, self.to_address.as_bytes());
        for c in &self.amount {
            put_msg(o, 3, c);
        }
    }
}

/// `cosmos.staking.v1beta1.MsgDelegate` (and `MsgUndelegate`, which has
/// the same fields): a delegation of tokens to a validator, or its end.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct MsgDelegate {
    /// The delegator, who signs.
    pub delegator_address: String,
    /// The validator operator address (`cosmosvaloper1...`).
    pub validator_address: String,
    /// The amount (un)delegated.
    pub amount: Coin,
}

/// `cosmos.staking.v1beta1.MsgUndelegate`: the fields of [`MsgDelegate`].
pub type MsgUndelegate = MsgDelegate;

impl MsgDelegate {
    /// A (un)delegation of `amount` from `delegator` to `validator`.
    pub fn new(delegator: &str, validator: &str, amount: Coin) -> Self {
        MsgDelegate {
            delegator_address: delegator.into(),
            validator_address: validator.into(),
            amount,
        }
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut m = MsgDelegate::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => m.delegator_address = r.string(w)?,
                2 => m.validator_address = r.string(w)?,
                3 => m.amount = Coin::decode(r.bytes(w)?)?,
                _ => return unknown(),
            }
        }
        Ok(m)
    }
}

impl Message for MsgDelegate {
    fn write(&self, o: &mut dyn Out) {
        put_bytes(o, 1, self.delegator_address.as_bytes());
        put_bytes(o, 2, self.validator_address.as_bytes());
        put_msg(o, 3, &self.amount);
    }
}

/// `cosmos.distribution.v1beta1.MsgWithdrawDelegatorReward`: a claim of
/// the staking rewards of one delegation.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct MsgWithdrawDelegatorReward {
    /// The delegator, who signs.
    pub delegator_address: String,
    /// The validator operator address.
    pub validator_address: String,
}

impl MsgWithdrawDelegatorReward {
    /// A claim of `delegator`'s rewards from `validator`.
    pub fn new(delegator: &str, validator: &str) -> Self {
        MsgWithdrawDelegatorReward {
            delegator_address: delegator.into(),
            validator_address: validator.into(),
        }
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut m = MsgWithdrawDelegatorReward::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => m.delegator_address = r.string(w)?,
                2 => m.validator_address = r.string(w)?,
                _ => return unknown(),
            }
        }
        Ok(m)
    }
}

impl Message for MsgWithdrawDelegatorReward {
    fn write(&self, o: &mut dyn Out) {
        put_bytes(o, 1, self.delegator_address.as_bytes());
        put_bytes(o, 2, self.validator_address.as_bytes());
    }
}

/// `ibc.applications.transfer.v1.MsgTransfer`: an ICS-20 transfer of
/// tokens to another chain. At least one of the timeouts must be set.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct MsgTransfer {
    /// The source port, normally `transfer`.
    pub source_port: String,
    /// The source channel (`channel-0`).
    pub source_channel: String,
    /// The tokens sent.
    pub token: Coin,
    /// The sender on this chain, who signs.
    pub sender: String,
    /// The recipient on the destination chain.
    pub receiver: String,
    /// The destination chain height after which the packet times out
    /// (zero: none).
    pub timeout_height: Height,
    /// The destination chain time, in nanoseconds since the Unix epoch,
    /// after which the packet times out (zero: none).
    pub timeout_timestamp: u64,
    /// The packet memo (packet-forwarding and wasm hooks read it).
    pub memo: String,
    /// The packet data encoding (ibc-go v9 and later; empty for the
    /// default).
    pub encoding: String,
}

impl MsgTransfer {
    /// A transfer of `token` from `sender` to `receiver` over
    /// `source_channel` of the `transfer` port, with no timeout yet (set
    /// one with [`with_timeout_timestamp`](Self::with_timeout_timestamp)
    /// or [`with_timeout_height`](Self::with_timeout_height)).
    pub fn new(source_channel: &str, token: Coin, sender: &str, receiver: &str) -> Self {
        MsgTransfer {
            source_port: "transfer".into(),
            source_channel: source_channel.into(),
            token,
            sender: sender.into(),
            receiver: receiver.into(),
            ..Default::default()
        }
    }

    /// Sets the timeout time, in nanoseconds since the Unix epoch.
    pub fn with_timeout_timestamp(mut self, nanos: u64) -> Self {
        self.timeout_timestamp = nanos;
        self
    }

    /// Sets the timeout height on the destination chain.
    pub fn with_timeout_height(mut self, revision_number: u64, revision_height: u64) -> Self {
        self.timeout_height = Height {
            revision_number,
            revision_height,
        };
        self
    }

    /// Sets the memo.
    pub fn with_memo(mut self, memo: &str) -> Self {
        self.memo = memo.into();
        self
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut m = MsgTransfer::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => m.source_port = r.string(w)?,
                2 => m.source_channel = r.string(w)?,
                3 => m.token = Coin::decode(r.bytes(w)?)?,
                4 => m.sender = r.string(w)?,
                5 => m.receiver = r.string(w)?,
                6 => m.timeout_height = Height::decode(r.bytes(w)?)?,
                7 => m.timeout_timestamp = r.uint(w)?,
                8 => m.memo = r.string(w)?,
                9 => m.encoding = r.string(w)?,
                _ => return unknown(),
            }
        }
        Ok(m)
    }
}

impl Message for MsgTransfer {
    fn write(&self, o: &mut dyn Out) {
        put_bytes(o, 1, self.source_port.as_bytes());
        put_bytes(o, 2, self.source_channel.as_bytes());
        put_msg(o, 3, &self.token);
        put_bytes(o, 4, self.sender.as_bytes());
        put_bytes(o, 5, self.receiver.as_bytes());
        put_msg(o, 6, &self.timeout_height);
        put_uint(o, 7, self.timeout_timestamp);
        put_bytes(o, 8, self.memo.as_bytes());
        put_bytes(o, 9, self.encoding.as_bytes());
    }
}

/// A transaction message: one of the typed ones, or any other as its
/// `Any`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Msg {
    /// `/cosmos.bank.v1beta1.MsgSend`.
    Send(MsgSend),
    /// `/cosmos.staking.v1beta1.MsgDelegate`.
    Delegate(MsgDelegate),
    /// `/cosmos.staking.v1beta1.MsgUndelegate`.
    Undelegate(MsgUndelegate),
    /// `/cosmos.distribution.v1beta1.MsgWithdrawDelegatorReward`.
    WithdrawDelegatorReward(MsgWithdrawDelegatorReward),
    /// `/ibc.applications.transfer.v1.MsgTransfer`.
    Transfer(MsgTransfer),
    /// Any other message, or a typed one whose encoding the typed form
    /// would not reproduce byte for byte (a field it does not know, or a
    /// non-canonical encoding).
    Other(Any),
}

impl Msg {
    /// The type URL.
    pub fn type_url(&self) -> &str {
        match self {
            Msg::Send(_) => MSG_SEND,
            Msg::Delegate(_) => MSG_DELEGATE,
            Msg::Undelegate(_) => MSG_UNDELEGATE,
            Msg::WithdrawDelegatorReward(_) => MSG_WITHDRAW_REWARD,
            Msg::Transfer(_) => MSG_TRANSFER,
            Msg::Other(a) => &a.type_url,
        }
    }

    fn inner(&self) -> &dyn Message {
        match self {
            Msg::Send(m) => m,
            Msg::Delegate(m) | Msg::Undelegate(m) => m,
            Msg::WithdrawDelegatorReward(m) => m,
            Msg::Transfer(m) => m,
            Msg::Other(_) => unreachable!("handled by the callers"),
        }
    }

    /// The message as an `Any`.
    pub fn to_any(&self) -> Any {
        match self {
            Msg::Other(a) => a.clone(),
            m => Any::new(m.type_url(), m.inner().to_bytes()),
        }
    }

    /// The typed message of `any` if its type is one of these and its
    /// encoding is exactly the one the typed form writes; otherwise
    /// [`Msg::Other`].
    pub fn from_any(any: Any) -> Msg {
        fn typed<M: Message>(any: &Any, decode: fn(&[u8]) -> Result<M, Error>) -> Option<M> {
            let m = decode(&any.value).ok()?;
            (m.to_bytes() == any.value).then_some(m)
        }
        let m = match any.type_url.as_str() {
            MSG_SEND => typed(&any, MsgSend::decode).map(Msg::Send),
            MSG_DELEGATE => typed(&any, MsgDelegate::decode).map(Msg::Delegate),
            MSG_UNDELEGATE => typed(&any, MsgDelegate::decode).map(Msg::Undelegate),
            MSG_WITHDRAW_REWARD => {
                typed(&any, MsgWithdrawDelegatorReward::decode).map(Msg::WithdrawDelegatorReward)
            }
            MSG_TRANSFER => typed(&any, MsgTransfer::decode).map(Msg::Transfer),
            _ => None,
        };
        m.unwrap_or(Msg::Other(any))
    }
}

impl Message for Msg {
    fn write(&self, o: &mut dyn Out) {
        match self {
            Msg::Other(a) => a.write(o),
            m => {
                put_bytes(o, 1, m.type_url().as_bytes());
                let inner = m.inner();
                let len = inner.encoded_len();
                if len > 0 {
                    put_tag(o, 2, WIRE_LEN);
                    put_varint(o, len as u64);
                    inner.write(o);
                }
            }
        }
    }
}

// --- body ---

/// `cosmos.tx.v1beta1.TxBody`: the messages and the memo, timeouts and
/// extension options.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct TxBody {
    /// The messages, executed in order.
    pub messages: Vec<Msg>,
    /// The memo (exchanges read deposit tags from it).
    pub memo: String,
    /// The block height after which the transaction is no longer valid
    /// (zero: none).
    pub timeout_height: u64,
    /// Unordered transactions (cosmos-sdk 0.53): no sequence check, a
    /// `timeout_timestamp` instead.
    pub unordered: bool,
    /// The block time after which the transaction is no longer valid
    /// (cosmos-sdk 0.53).
    pub timeout_timestamp: Option<Timestamp>,
    /// Extension options the chain must understand.
    pub extension_options: Vec<Any>,
    /// Extension options the chain may ignore.
    pub non_critical_extension_options: Vec<Any>,
}

impl TxBody {
    /// A body of `messages`, without a memo or timeout.
    pub fn new(messages: Vec<Msg>) -> Self {
        TxBody {
            messages,
            ..Default::default()
        }
    }

    /// Sets the memo.
    pub fn with_memo(mut self, memo: &str) -> Self {
        self.memo = memo.into();
        self
    }

    /// Sets the timeout height.
    pub fn with_timeout_height(mut self, height: u64) -> Self {
        self.timeout_height = height;
        self
    }

    /// The protobuf encoding (the `body_bytes` signed and broadcast).
    pub fn encode(&self) -> Vec<u8> {
        self.to_bytes()
    }

    /// Parses `body_bytes`. Fails with [`Error::UnsupportedField`] on a
    /// field this type does not model, and with [`Error::NonCanonical`] if
    /// [`encode`](Self::encode) would not give back the same bytes.
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut t = TxBody::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => t.messages.push(Msg::from_any(Any::decode(r.bytes(w)?)?)),
                2 => t.memo = r.string(w)?,
                3 => t.timeout_height = r.uint(w)?,
                4 => t.unordered = r.uint(w)? != 0,
                5 => t.timeout_timestamp = Some(Timestamp::decode(r.bytes(w)?)?),
                1023 => t.extension_options.push(Any::decode(r.bytes(w)?)?),
                2047 => t
                    .non_critical_extension_options
                    .push(Any::decode(r.bytes(w)?)?),
                _ => return unknown(),
            }
        }
        canonical(t, b)
    }
}

/// `t` if it encodes back to `b`.
fn canonical<M: Message>(t: M, b: &[u8]) -> Result<M, Error> {
    if t.to_bytes() == b {
        Ok(t)
    } else {
        Err(Error::NonCanonical)
    }
}

impl Message for TxBody {
    fn write(&self, o: &mut dyn Out) {
        for m in &self.messages {
            put_msg(o, 1, m);
        }
        put_bytes(o, 2, self.memo.as_bytes());
        put_uint(o, 3, self.timeout_height);
        put_uint(o, 4, u64::from(self.unordered));
        if let Some(t) = &self.timeout_timestamp {
            put_msg(o, 5, t);
        }
        for a in &self.extension_options {
            put_msg(o, 1023, a);
        }
        for a in &self.non_critical_extension_options {
            put_msg(o, 2047, a);
        }
    }
}

// --- auth info ---

/// A signer's public key: a secp256k1 key of one of the [`KeyType`]s, a
/// threshold multisig of keys, or any other key (ed25519, ...) as its
/// `Any`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum PublicKey {
    /// A compressed secp256k1 key.
    Secp256k1(KeyType, [u8; 33]),
    /// Any other key.
    Other(Any),
    /// A threshold multisig (`/cosmos.crypto.multisig.LegacyAminoPubKey`).
    Multisig(LegacyAminoPubKey),
}

impl PublicKey {
    /// The key of `key_type` for `key`.
    pub fn new(key_type: KeyType, key: &SecpPublicKey) -> Self {
        PublicKey::Secp256k1(key_type, key.serialize_compressed())
    }

    /// The key's `Any`.
    pub fn to_any(&self) -> Any {
        match self {
            PublicKey::Secp256k1(t, k) => {
                let mut v = Vec::with_capacity(35);
                put_len(&mut v, 1, k);
                Any::new(t.type_url(), v)
            }
            PublicKey::Other(a) => a.clone(),
            PublicKey::Multisig(m) => m.to_any(),
        }
    }

    /// The key of an `Any`: typed if it is one of the typed kinds and
    /// encodes back the same, [`PublicKey::Other`] otherwise.
    pub fn from_any(a: Any) -> Self {
        if a.type_url == MULTISIG_TYPE_URL
            && let Ok(m) = LegacyAminoPubKey::from_any(&a)
        {
            return PublicKey::Multisig(m);
        }
        if let Some(t) = KeyType::from_type_url(&a.type_url)
            && a.value.len() == 35
            && a.value[..2] == [0x0a, 33]
        {
            let mut k = [0u8; 33];
            k.copy_from_slice(&a.value[2..]);
            return PublicKey::Secp256k1(t, k);
        }
        PublicKey::Other(a)
    }
}

/// `cosmos.tx.v1beta1.ModeInfo`: how a signer signed.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ModeInfo {
    /// One key in a sign mode ([`SIGN_MODE_DIRECT`],
    /// [`SIGN_MODE_LEGACY_AMINO_JSON`], ...).
    Single(i32),
    /// A multisig: the protobuf encoding of its `ModeInfo.Multi` (see
    /// [`MultiModeInfo`], [`ModeInfo::multi`] and [`ModeInfo::to_multi`]).
    Multi(Vec<u8>),
}

impl ModeInfo {
    /// The mode info of a multisig signer.
    pub fn multi(m: &MultiModeInfo) -> Self {
        ModeInfo::Multi(m.encode())
    }

    /// The parsed `ModeInfo.Multi` of a multisig signer: `None` for a
    /// single one.
    pub fn to_multi(&self) -> Option<Result<MultiModeInfo, Error>> {
        match self {
            ModeInfo::Multi(b) => Some(MultiModeInfo::decode(b)),
            ModeInfo::Single(_) => None,
        }
    }

    pub(super) fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut m = None;
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            m = Some(match f {
                1 => {
                    let mut mode = 0;
                    let mut s = Reader::new(r.bytes(w)?);
                    while let Some((f, w)) = s.tag()? {
                        match f {
                            1 => mode = s.uint(w)? as i64 as i32,
                            _ => return unknown(),
                        }
                    }
                    ModeInfo::Single(mode)
                }
                2 => ModeInfo::Multi(r.bytes(w)?.to_vec()),
                _ => return unknown(),
            });
        }
        m.ok_or(Error::InvalidData)
    }
}

impl Message for ModeInfo {
    fn write(&self, o: &mut dyn Out) {
        match self {
            ModeInfo::Single(mode) => {
                let mut v = Vec::new();
                put_uint(&mut v, 1, i64::from(*mode) as u64);
                put_len(o, 1, &v);
            }
            ModeInfo::Multi(b) => put_len(o, 2, b),
        }
    }
}

/// `cosmos.tx.v1beta1.SignerInfo`: a signer's key, sign mode and
/// sequence.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct SignerInfo {
    /// The public key; accounts that have signed before may leave it out.
    pub public_key: Option<PublicKey>,
    /// The sign mode.
    pub mode_info: ModeInfo,
    /// The account sequence (its nonce).
    pub sequence: u64,
}

impl SignerInfo {
    /// A `SIGN_MODE_DIRECT` signer with `key` at `sequence`.
    pub fn new(key_type: KeyType, key: &SecpPublicKey, sequence: u64) -> Self {
        SignerInfo {
            public_key: Some(PublicKey::new(key_type, key)),
            mode_info: ModeInfo::Single(SIGN_MODE_DIRECT),
            sequence,
        }
    }

    /// A threshold multisig signer at `sequence`, with no signature yet:
    /// its mode info lists none until
    /// [`Tx::set_multisig_signatures`] sets them.
    pub fn multisig(key: LegacyAminoPubKey, sequence: u64) -> Self {
        let n = key.public_keys.len();
        SignerInfo {
            public_key: Some(PublicKey::Multisig(key)),
            mode_info: ModeInfo::multi(&MultiModeInfo::new(vec![false; n], Vec::new())),
            sequence,
        }
    }

    /// Sets the sign mode of a single signer
    /// ([`SIGN_MODE_LEGACY_AMINO_JSON`] for a Ledger).
    pub fn with_mode(mut self, mode: i32) -> Self {
        self.mode_info = ModeInfo::Single(mode);
        self
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut s = SignerInfo {
            public_key: None,
            mode_info: ModeInfo::Single(0),
            sequence: 0,
        };
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => s.public_key = Some(PublicKey::from_any(Any::decode(r.bytes(w)?)?)),
                2 => s.mode_info = ModeInfo::decode(r.bytes(w)?)?,
                3 => s.sequence = r.uint(w)?,
                _ => return unknown(),
            }
        }
        Ok(s)
    }
}

impl Message for SignerInfo {
    fn write(&self, o: &mut dyn Out) {
        if let Some(k) = &self.public_key {
            put_msg(o, 1, &k.to_any());
        }
        put_msg(o, 2, &self.mode_info);
        put_uint(o, 3, self.sequence);
    }
}

/// `cosmos.tx.v1beta1.Fee`: the fee, the gas limit, and who pays.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct Fee {
    /// The fee coins.
    pub amount: Vec<Coin>,
    /// The gas limit.
    pub gas_limit: u64,
    /// The fee payer, if not the first signer (who must then sign too).
    pub payer: String,
    /// The fee granter (`x/feegrant`), if any.
    pub granter: String,
}

impl Fee {
    /// A fee of `amount` for up to `gas_limit` gas.
    pub fn new(amount: Vec<Coin>, gas_limit: u64) -> Self {
        Fee {
            amount,
            gas_limit,
            ..Default::default()
        }
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut fee = Fee::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => fee.amount.push(Coin::decode(r.bytes(w)?)?),
                2 => fee.gas_limit = r.uint(w)?,
                3 => fee.payer = r.string(w)?,
                4 => fee.granter = r.string(w)?,
                _ => return unknown(),
            }
        }
        Ok(fee)
    }
}

impl Message for Fee {
    fn write(&self, o: &mut dyn Out) {
        for c in &self.amount {
            put_msg(o, 1, c);
        }
        put_uint(o, 2, self.gas_limit);
        put_bytes(o, 3, self.payer.as_bytes());
        put_bytes(o, 4, self.granter.as_bytes());
    }
}

/// `cosmos.tx.v1beta1.AuthInfo`: the signers and the fee.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct AuthInfo {
    /// The signers, in the order of the messages' signers.
    pub signer_infos: Vec<SignerInfo>,
    /// The fee.
    pub fee: Fee,
}

impl AuthInfo {
    /// The auth info of `signer_infos` paying `fee`.
    pub fn new(signer_infos: Vec<SignerInfo>, fee: Fee) -> Self {
        AuthInfo { signer_infos, fee }
    }

    /// The protobuf encoding (the `auth_info_bytes`).
    pub fn encode(&self) -> Vec<u8> {
        self.to_bytes()
    }

    /// Parses `auth_info_bytes`, as strictly as [`TxBody::decode`] (the
    /// deprecated tip is not supported).
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut a = AuthInfo::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => a.signer_infos.push(SignerInfo::decode(r.bytes(w)?)?),
                2 => a.fee = Fee::decode(r.bytes(w)?)?,
                _ => return unknown(),
            }
        }
        canonical(a, b)
    }
}

impl Message for AuthInfo {
    fn write(&self, o: &mut dyn Out) {
        for s in &self.signer_infos {
            put_msg(o, 1, s);
        }
        put_msg(o, 2, &self.fee);
    }
}

// --- sign doc and raw transaction ---

/// `cosmos.tx.v1beta1.SignDoc`: what a `SIGN_MODE_DIRECT` signature
/// covers.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct SignDoc {
    /// The encoded [`TxBody`].
    pub body_bytes: Vec<u8>,
    /// The encoded [`AuthInfo`].
    pub auth_info_bytes: Vec<u8>,
    /// The chain id (`cosmoshub-4`).
    pub chain_id: String,
    /// The signer's account number.
    pub account_number: u64,
}

impl SignDoc {
    /// The protobuf encoding: the sign bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        super::write_sign_doc(
            &mut v,
            &self.body_bytes,
            &self.auth_info_bytes,
            &self.chain_id,
            self.account_number,
        );
        v
    }

    /// The digest a signature by a `key_type` key covers.
    pub fn digest(&self, key_type: KeyType) -> [u8; 32] {
        sign_doc_digest(
            key_type,
            &self.body_bytes,
            &self.auth_info_bytes,
            &self.chain_id,
            self.account_number,
        )
    }

    /// Signs the sign doc.
    pub fn sign(&self, key: &SecpPrivateKey, key_type: KeyType) -> Signature {
        sign_digest(key, &self.digest(key_type))
    }
}

/// `cosmos.tx.v1beta1.TxRaw`: the body and auth info as they were signed,
/// and the signatures; its encoding is what is broadcast.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct TxRaw {
    /// The encoded [`TxBody`].
    pub body_bytes: Vec<u8>,
    /// The encoded [`AuthInfo`].
    pub auth_info_bytes: Vec<u8>,
    /// One signature per signer.
    pub signatures: Vec<Vec<u8>>,
}

impl TxRaw {
    /// The protobuf encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        put_bytes(&mut v, 1, &self.body_bytes);
        put_bytes(&mut v, 2, &self.auth_info_bytes);
        for s in &self.signatures {
            put_len(&mut v, 3, s);
        }
        v
    }

    /// Parses a `TxRaw`. Fails with [`Error::NonCanonical`] if
    /// [`encode`](Self::encode) would not give back the same bytes.
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut t = TxRaw::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => t.body_bytes = r.bytes(w)?.to_vec(),
                2 => t.auth_info_bytes = r.bytes(w)?.to_vec(),
                3 => t.signatures.push(r.bytes(w)?.to_vec()),
                _ => {
                    r.skip(w)?;
                    return unknown();
                }
            }
        }
        if t.encode() != b {
            return Err(Error::NonCanonical);
        }
        Ok(t)
    }

    /// The transaction hash (see [`tx_hash`](super::tx_hash)).
    pub fn hash(&self) -> [u8; 32] {
        super::tx_hash(&self.encode())
    }
}

/// A transaction: its [`TxBody`], [`AuthInfo`] and signatures.
///
/// [`Tx::decode`] parses only what [`Tx::encode`] reproduces byte for byte
/// (messages it does not model are kept as [`Msg::Other`]), so the parsed
/// form signs, verifies and hashes as the original.
///
/// ```
/// use outscript::cosmos::{
///     Address, AuthInfo, Coin, Fee, KeyType, Msg, MsgSend, SignerInfo, Tx, TxBody,
/// };
/// use outscript::crypto::secp256k1::SecpPrivateKey;
///
/// let key = SecpPrivateKey::from_bytes(&[7u8; 32]).unwrap();
/// let me = Address::from_public_key("cosmos", KeyType::Secp256k1, &key.public_key())?;
/// let send = MsgSend::new(
///     &me.to_string(),
///     "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6",
///     vec![Coin::new(1_000_000, "uatom")],
/// );
/// let mut tx = Tx::new(
///     TxBody::new(vec![Msg::Send(send)]).with_memo("invoice 42"),
///     AuthInfo::new(
///         vec![SignerInfo::new(KeyType::Secp256k1, &key.public_key(), 5)],
///         Fee::new(vec![Coin::new(5_000, "uatom")], 200_000),
///     ),
/// );
/// tx.sign(&key, "cosmoshub-4", 12345)?; // the chain id and account number
/// tx.verify(0, "cosmoshub-4", 12345)?;
/// let raw = tx.encode(); // broadcast these
/// assert_eq!(Tx::decode(&raw)?, tx);
/// assert_eq!(tx.hash_hex().len(), 64);
/// # Ok::<(), outscript::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct Tx {
    /// The body.
    pub body: TxBody,
    /// The signers and fee.
    pub auth_info: AuthInfo,
    /// One signature per signer, in the order of
    /// [`AuthInfo::signer_infos`] (empty until signed).
    pub signatures: Vec<Vec<u8>>,
}

impl Tx {
    /// An unsigned transaction.
    pub fn new(body: TxBody, auth_info: AuthInfo) -> Self {
        Tx {
            body,
            auth_info,
            signatures: Vec::new(),
        }
    }

    /// The `TxRaw` of this transaction.
    pub fn to_raw(&self) -> TxRaw {
        TxRaw {
            body_bytes: self.body.encode(),
            auth_info_bytes: self.auth_info.encode(),
            signatures: self.signatures.clone(),
        }
    }

    /// The `TxRaw` encoding, the bytes broadcast.
    pub fn encode(&self) -> Vec<u8> {
        self.to_raw().encode()
    }

    /// Parses the bytes of a `TxRaw` (`tx_bytes`, or the base64 `tx` an
    /// LCD's `/cosmos/tx/v1beta1/txs/{hash}` returns, once decoded).
    /// Fails with [`Error::UnsupportedField`] or [`Error::NonCanonical`] if
    /// the body or auth info would not encode back to the same bytes.
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let raw = TxRaw::decode(b)?;
        Ok(Tx {
            body: TxBody::decode(&raw.body_bytes)?,
            auth_info: AuthInfo::decode(&raw.auth_info_bytes)?,
            signatures: raw.signatures,
        })
    }

    /// The transaction hash: the SHA-256 of [`encode`](Self::encode).
    pub fn hash(&self) -> [u8; 32] {
        super::tx_hash(&self.encode())
    }

    /// The transaction hash in upper-case hex, as explorers show it.
    pub fn hash_hex(&self) -> String {
        let h = super::tx_hash_hex(&self.encode());
        String::from_utf8(h.to_vec()).expect("ASCII")
    }

    /// The `SIGN_MODE_DIRECT` sign doc for `chain_id` and the signer's
    /// account number (every direct signer signs the same body and auth
    /// info; only the account number differs).
    pub fn sign_doc(&self, chain_id: &str, account_number: u64) -> SignDoc {
        SignDoc {
            body_bytes: self.body.encode(),
            auth_info_bytes: self.auth_info.encode(),
            chain_id: chain_id.into(),
            account_number,
        }
    }

    fn signer(&self, index: usize) -> Result<&SignerInfo, Error> {
        self.auth_info
            .signer_infos
            .get(index)
            .ok_or(Error::IndexOutOfRange)
    }

    /// The bytes signer `index` signs, in its sign mode: the `SignDoc` for
    /// [`SIGN_MODE_DIRECT`], the amino JSON `StdSignDoc` for
    /// [`SIGN_MODE_LEGACY_AMINO_JSON`] (which only the typed messages
    /// have; [`Error::UnsupportedField`] otherwise). Other modes fail with
    /// [`Error::UnsupportedSighash`].
    pub fn sign_bytes(
        &self,
        index: usize,
        chain_id: &str,
        account_number: u64,
    ) -> Result<Vec<u8>, Error> {
        let signer = self.signer(index)?;
        match signer.mode_info {
            ModeInfo::Single(SIGN_MODE_DIRECT) => {
                Ok(self.sign_doc(chain_id, account_number).encode())
            }
            ModeInfo::Single(SIGN_MODE_LEGACY_AMINO_JSON) => super::amino::std_sign_doc(
                &self.body,
                &self.auth_info.fee,
                chain_id,
                account_number,
                signer.sequence,
            ),
            _ => Err(Error::UnsupportedSighash),
        }
    }

    /// Signs for the signer whose public key is `key`'s, in its sign mode,
    /// and stores the 64-byte signature in its place in
    /// [`signatures`](Self::signatures). Fails with
    /// [`Error::NotRequiredSigner`] if no signer info carries that key.
    ///
    /// With `evm` and `serde`, a signer of Injective EIP-712 typed data
    /// (`SIGN_MODE_EIP712_V2`, or `SIGN_MODE_LEGACY_AMINO_JSON` with an
    /// `ExtensionOptionsWeb3Tx` in the body) signs the typed data's digest
    /// instead (`Tx::eip712_digest`), into 65 bytes `r || s || v` with
    /// `v = 27 +` the recovery id, as an Ethereum wallet does.
    pub fn sign(
        &mut self,
        key: &SecpPrivateKey,
        chain_id: &str,
        account_number: u64,
    ) -> Result<(), Error> {
        let compressed = key.public_key().serialize_compressed();
        let (index, key_type) = self
            .auth_info
            .signer_infos
            .iter()
            .enumerate()
            .find_map(|(i, s)| match &s.public_key {
                Some(PublicKey::Secp256k1(t, k)) if *k == compressed => Some((i, *t)),
                _ => None,
            })
            .ok_or(Error::NotRequiredSigner)?;
        #[cfg(all(feature = "evm", feature = "serde"))]
        if self.signs_eip712(index) {
            let digest = self.eip712_digest(index, chain_id, account_number)?;
            let sig = sign_digest(key, &digest);
            // r || s || v, v = 27 + the recovery id, as Ethereum wallets
            let mut bytes = sig.to_bytes().to_vec();
            bytes.push(27 + sig.recovery_id);
            if self.signatures.len() <= index {
                self.signatures.resize(index + 1, Vec::new());
            }
            self.signatures[index] = bytes;
            return Ok(());
        }
        let bytes = self.sign_bytes(index, chain_id, account_number)?;
        let sig = super::sign(key, key_type, &bytes);
        if self.signatures.len() <= index {
            self.signatures.resize(index + 1, Vec::new());
        }
        self.signatures[index] = sig.to_bytes().to_vec();
        Ok(())
    }

    /// The multisig key of signer `index` ([`Error::UnsupportedKeyType`]
    /// if it is not a multisig, [`Error::MissingKey`] without a key).
    fn multisig_key(&self, index: usize) -> Result<&LegacyAminoPubKey, Error> {
        match &self.signer(index)?.public_key {
            Some(PublicKey::Multisig(m)) => Ok(m),
            Some(_) => Err(Error::UnsupportedKeyType),
            None => Err(Error::MissingKey),
        }
    }

    /// The bytes a key of the multisig signer `index` signs in `mode`:
    /// the `SignDoc` (with the auth info as it is now, the multisig's mode
    /// info included) for [`SIGN_MODE_DIRECT`], the amino JSON
    /// `StdSignDoc` of the multisig account for
    /// [`SIGN_MODE_LEGACY_AMINO_JSON`].
    fn multisig_sign_bytes(
        &self,
        index: usize,
        mode: i32,
        chain_id: &str,
        account_number: u64,
    ) -> Result<Vec<u8>, Error> {
        match mode {
            SIGN_MODE_DIRECT => Ok(self.sign_doc(chain_id, account_number).encode()),
            SIGN_MODE_LEGACY_AMINO_JSON => super::amino::std_sign_doc(
                &self.body,
                &self.auth_info.fee,
                chain_id,
                account_number,
                self.signer(index)?.sequence,
            ),
            _ => Err(Error::UnsupportedSighash),
        }
    }

    /// Signs as `key`, one of the keys of the multisig signer `index`, in
    /// `SIGN_MODE_LEGACY_AMINO_JSON` (what the SDK's `multisign` and
    /// cosmjs use: its sign bytes do not depend on which keys sign), for
    /// the multisig account's `account_number`. Returns the key's position
    /// in the multisig and its 64-byte signature, for
    /// [`set_multisig_signatures`](Self::set_multisig_signatures).
    ///
    /// Fails with [`Error::UnsupportedKeyType`] if signer `index` is not a
    /// multisig, and [`Error::KeyNotInvolved`] if `key` is not one of its
    /// keys.
    pub fn sign_multisig(
        &self,
        index: usize,
        key: &SecpPrivateKey,
        chain_id: &str,
        account_number: u64,
    ) -> Result<(usize, Vec<u8>), Error> {
        let multisig = self.multisig_key(index)?;
        let compressed = key.public_key().serialize_compressed();
        let position = multisig
            .position(&compressed)
            .ok_or(Error::KeyNotInvolved)?;
        let PublicKey::Secp256k1(key_type, _) = multisig.public_keys[position] else {
            unreachable!("found as a secp256k1 key")
        };
        let bytes =
            self.multisig_sign_bytes(index, SIGN_MODE_LEGACY_AMINO_JSON, chain_id, account_number)?;
        let sig = super::sign(key, key_type, &bytes);
        Ok((position, sig.to_bytes().to_vec()))
    }

    /// Sets the signature of the multisig signer `index` from its keys'
    /// `signatures` (each the key's position and signature, as
    /// [`sign_multisig`](Self::sign_multisig) returns them, in
    /// `SIGN_MODE_LEGACY_AMINO_JSON`): the signer bits and mode infos of
    /// its signer info, and the `MultiSignature` in
    /// [`signatures`](Self::signatures). This changes the auth info: the
    /// `SIGN_MODE_DIRECT` signers must sign after.
    ///
    /// Fails with [`Error::UnsupportedKeyType`] if signer `index` is not a
    /// multisig, [`Error::IndexOutOfRange`] for a position past its keys,
    /// [`Error::DuplicateKey`] for a position given twice, and
    /// [`Error::MissingSignatures`] for fewer signatures than its
    /// threshold.
    pub fn set_multisig_signatures(
        &mut self,
        index: usize,
        signatures: &[(usize, Vec<u8>)],
    ) -> Result<(), Error> {
        let multisig = self.multisig_key(index)?;
        let n = multisig.public_keys.len();
        let mut signers = vec![false; n];
        for &(position, _) in signatures {
            let slot = signers.get_mut(position).ok_or(Error::IndexOutOfRange)?;
            if core::mem::replace(slot, true) {
                return Err(Error::DuplicateKey);
            }
        }
        if signatures.len() < multisig.threshold as usize {
            return Err(Error::MissingSignatures);
        }
        let mut sorted: Vec<&(usize, Vec<u8>)> = signatures.iter().collect();
        sorted.sort_by_key(|(p, _)| *p);
        let modes = vec![ModeInfo::Single(SIGN_MODE_LEGACY_AMINO_JSON); sorted.len()];
        let sig = MultiSignature::new(sorted.into_iter().map(|(_, s)| s.clone()).collect());
        self.auth_info.signer_infos[index].mode_info =
            ModeInfo::multi(&MultiModeInfo::new(signers, modes));
        if self.signatures.len() <= index {
            self.signatures.resize(index + 1, Vec::new());
        }
        self.signatures[index] = sig.encode();
        Ok(())
    }

    /// Checks the signature of the multisig signer `index`: at least
    /// threshold signatures, each by the key its bit names and valid in
    /// its own sign mode.
    fn verify_multisig(
        &self,
        index: usize,
        multisig: &LegacyAminoPubKey,
        chain_id: &str,
        account_number: u64,
    ) -> Result<(), Error> {
        let fail = Err(Error::SignatureVerification(index));
        let Some(Ok(mode)) = self.signer(index)?.mode_info.to_multi() else {
            return fail;
        };
        let sig = self.signatures.get(index).ok_or(Error::MissingSignatures)?;
        let Ok(sig) = MultiSignature::decode(sig) else {
            return fail;
        };
        let signed: Vec<usize> = (0..mode.signers.len())
            .filter(|&i| mode.signers[i])
            .collect();
        if mode.signers.len() != multisig.public_keys.len()
            || signed.len() != sig.signatures.len()
            || signed.len() != mode.mode_infos.len()
            || signed.len() < multisig.threshold as usize
        {
            return fail;
        }
        for ((&i, s), m) in signed.iter().zip(&sig.signatures).zip(&mode.mode_infos) {
            let (PublicKey::Secp256k1(key_type, k), ModeInfo::Single(m)) =
                (&multisig.public_keys[i], m)
            else {
                return Err(Error::UnsupportedKeyType);
            };
            let key = SecpPublicKey::from_sec1(k)?;
            let bytes = self.multisig_sign_bytes(index, *m, chain_id, account_number)?;
            if !verify(*key_type, &key, &bytes, s) {
                return fail;
            }
        }
        Ok(())
    }

    /// Checks signer `index`'s signature with the public key of its signer
    /// info: a secp256k1 key, or a threshold multisig of them (at least
    /// threshold signatures, each in its own sign mode, by the keys the
    /// signer bits name). Fails with [`Error::MissingKey`] if the signer
    /// info has no key, [`Error::UnsupportedKeyType`] if it is neither,
    /// [`Error::MissingSignatures`] if there is no signature, and
    /// [`Error::SignatureVerification`] if it does not verify. An EIP-712
    /// signer (see [`sign`](Self::sign)) is checked against the typed
    /// data's digest with `evm` and `serde`, and fails with
    /// [`Error::UnsupportedSighash`] or [`Error::UnsupportedField`]
    /// without them.
    pub fn verify(&self, index: usize, chain_id: &str, account_number: u64) -> Result<(), Error> {
        let (key_type, key) = match &self.signer(index)?.public_key {
            Some(PublicKey::Secp256k1(t, k)) => (*t, SecpPublicKey::from_sec1(k)?),
            Some(PublicKey::Multisig(m)) => {
                return self.verify_multisig(index, m, chain_id, account_number);
            }
            Some(_) => return Err(Error::UnsupportedKeyType),
            None => return Err(Error::MissingKey),
        };
        let sig = self.signatures.get(index).ok_or(Error::MissingSignatures)?;
        #[cfg(all(feature = "evm", feature = "serde"))]
        if self.signs_eip712(index) {
            let digest = self.eip712_digest(index, chain_id, account_number)?;
            // the chain wants the 65 bytes, and checks r || s
            return if sig.len() == 65 && verify_digest(key_type, &key, &digest, sig) {
                Ok(())
            } else {
                Err(Error::SignatureVerification(index))
            };
        }
        let ok = match self.signer(index)?.mode_info {
            ModeInfo::Single(SIGN_MODE_DIRECT) => {
                let d = sign_doc_digest(
                    key_type,
                    &self.body.encode(),
                    &self.auth_info.encode(),
                    chain_id,
                    account_number,
                );
                verify_digest(key_type, &key, &d, sig)
            }
            _ => verify(
                key_type,
                &key,
                &self.sign_bytes(index, chain_id, account_number)?,
                sig,
            ),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::SignatureVerification(index))
        }
    }
}
