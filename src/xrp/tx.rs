//! XRPL transactions in rippled's canonical binary form.

use super::amount::{Currency, IssuedAmount, XrpAmount, XrpIssue};
use super::body::{XrpAccountSet, XrpPayment, XrpTrustSet, XrpTxBody, XrpXChainBridge};
use super::{
    AccountId, PREFIX_TX_ID, PREFIX_TX_MULTISIGN, PREFIX_TX_SIGN, XrpPrivateKey, sha512_half,
    verify,
};
use crate::Error;
use crate::prelude::*;

// Type codes (`definitions.json` TYPES).
pub(super) const T_UINT16: u8 = 1;
pub(super) const T_UINT32: u8 = 2;
pub(super) const T_UINT64: u8 = 3;
pub(super) const T_HASH128: u8 = 4;
pub(super) const T_HASH256: u8 = 5;
pub(super) const T_AMOUNT: u8 = 6;
pub(super) const T_BLOB: u8 = 7;
pub(super) const T_ACCOUNT: u8 = 8;
pub(super) const T_OBJECT: u8 = 14;
pub(super) const T_ARRAY: u8 = 15;
pub(super) const T_UINT8: u8 = 16;
pub(super) const T_HASH160: u8 = 17;
pub(super) const T_PATHSET: u8 = 18;
pub(super) const T_VECTOR256: u8 = 19;
pub(super) const T_HASH192: u8 = 21;
pub(super) const T_ISSUE: u8 = 24;
pub(super) const T_XCHAIN_BRIDGE: u8 = 25;

/// The fields this module knows, with their JSON names, type codes and
/// field codes: `definitions.json` FIELDS of ripple-binary-codec at xrpl.js
/// commit `0797aa3586968121e34aa7dd20dec3607c44645c`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum F {
    TransactionType,
    SignerWeight,
    TransferFee,
    TradingFee,
    NetworkId,
    Flags,
    SourceTag,
    Sequence,
    Expiration,
    TransferRate,
    WalletSize,
    DestinationTag,
    QualityIn,
    QualityOut,
    OfferSequence,
    LastLedgerSequence,
    SetFlag,
    ClearFlag,
    SignerQuorum,
    CancelAfter,
    FinishAfter,
    SettleDelay,
    TicketCount,
    TicketSequence,
    NfTokenTaxon,
    MaximumAmount,
    XChainClaimId,
    XChainAccountCreateCount,
    EmailHash,
    WalletLocator,
    AccountTxnId,
    NfTokenId,
    InvoiceId,
    Channel,
    CheckId,
    NfTokenBuyOffer,
    NfTokenSellOffer,
    DomainId,
    Amount,
    Balance,
    LimitAmount,
    TakerPays,
    TakerGets,
    Fee,
    SendMax,
    DeliverMin,
    Amount2,
    BidMin,
    BidMax,
    NfTokenBrokerFee,
    LpTokenOut,
    LpTokenIn,
    EPrice,
    SignatureReward,
    MinAccountCreateAmount,
    PublicKey,
    MessageKey,
    SigningPubKey,
    TxnSignature,
    Uri,
    Signature,
    Domain,
    MemoType,
    MemoData,
    MemoFormat,
    Fulfillment,
    Condition,
    MpTokenMetadata,
    CredentialType,
    Account,
    Owner,
    Destination,
    Issuer,
    Authorize,
    Unauthorize,
    RegularKey,
    NfTokenMinter,
    Holder,
    OtherChainSource,
    OtherChainDestination,
    AttestationSignerAccount,
    AttestationRewardAccount,
    Memo,
    SignerEntry,
    Signer,
    AuthAccount,
    Credential,
    Signers,
    SignerEntries,
    Memos,
    AuthAccounts,
    AuthorizeCredentials,
    UnauthorizeCredentials,
    AssetScale,
    TickSize,
    WasLockingChainSend,
    TakerPaysCurrency,
    TakerPaysIssuer,
    TakerGetsCurrency,
    TakerGetsIssuer,
    Paths,
    NfTokenOffers,
    CredentialIds,
    MpTokenIssuanceId,
    Asset,
    Asset2,
    XChainBridge,
}

pub(super) const FIELDS: &[(F, &str, u8, u8)] = &[
    (F::TransactionType, "TransactionType", T_UINT16, 2),
    (F::SignerWeight, "SignerWeight", T_UINT16, 3),
    (F::TransferFee, "TransferFee", T_UINT16, 4),
    (F::TradingFee, "TradingFee", T_UINT16, 5),
    (F::NetworkId, "NetworkID", T_UINT32, 1),
    (F::Flags, "Flags", T_UINT32, 2),
    (F::SourceTag, "SourceTag", T_UINT32, 3),
    (F::Sequence, "Sequence", T_UINT32, 4),
    (F::Expiration, "Expiration", T_UINT32, 10),
    (F::TransferRate, "TransferRate", T_UINT32, 11),
    (F::WalletSize, "WalletSize", T_UINT32, 12),
    (F::DestinationTag, "DestinationTag", T_UINT32, 14),
    (F::QualityIn, "QualityIn", T_UINT32, 20),
    (F::QualityOut, "QualityOut", T_UINT32, 21),
    (F::OfferSequence, "OfferSequence", T_UINT32, 25),
    (F::LastLedgerSequence, "LastLedgerSequence", T_UINT32, 27),
    (F::SetFlag, "SetFlag", T_UINT32, 33),
    (F::ClearFlag, "ClearFlag", T_UINT32, 34),
    (F::SignerQuorum, "SignerQuorum", T_UINT32, 35),
    (F::CancelAfter, "CancelAfter", T_UINT32, 36),
    (F::FinishAfter, "FinishAfter", T_UINT32, 37),
    (F::SettleDelay, "SettleDelay", T_UINT32, 39),
    (F::TicketCount, "TicketCount", T_UINT32, 40),
    (F::TicketSequence, "TicketSequence", T_UINT32, 41),
    (F::NfTokenTaxon, "NFTokenTaxon", T_UINT32, 42),
    (F::MaximumAmount, "MaximumAmount", T_UINT64, 24),
    (F::XChainClaimId, "XChainClaimID", T_UINT64, 20),
    (
        F::XChainAccountCreateCount,
        "XChainAccountCreateCount",
        T_UINT64,
        21,
    ),
    (F::EmailHash, "EmailHash", T_HASH128, 1),
    (F::WalletLocator, "WalletLocator", T_HASH256, 7),
    (F::AccountTxnId, "AccountTxnID", T_HASH256, 9),
    (F::NfTokenId, "NFTokenID", T_HASH256, 10),
    (F::InvoiceId, "InvoiceID", T_HASH256, 17),
    (F::Channel, "Channel", T_HASH256, 22),
    (F::CheckId, "CheckID", T_HASH256, 24),
    (F::NfTokenBuyOffer, "NFTokenBuyOffer", T_HASH256, 28),
    (F::NfTokenSellOffer, "NFTokenSellOffer", T_HASH256, 29),
    (F::DomainId, "DomainID", T_HASH256, 34),
    (F::Amount, "Amount", T_AMOUNT, 1),
    (F::Balance, "Balance", T_AMOUNT, 2),
    (F::LimitAmount, "LimitAmount", T_AMOUNT, 3),
    (F::TakerPays, "TakerPays", T_AMOUNT, 4),
    (F::TakerGets, "TakerGets", T_AMOUNT, 5),
    (F::Fee, "Fee", T_AMOUNT, 8),
    (F::SendMax, "SendMax", T_AMOUNT, 9),
    (F::DeliverMin, "DeliverMin", T_AMOUNT, 10),
    (F::Amount2, "Amount2", T_AMOUNT, 11),
    (F::BidMin, "BidMin", T_AMOUNT, 12),
    (F::BidMax, "BidMax", T_AMOUNT, 13),
    (F::NfTokenBrokerFee, "NFTokenBrokerFee", T_AMOUNT, 19),
    (F::LpTokenOut, "LPTokenOut", T_AMOUNT, 25),
    (F::LpTokenIn, "LPTokenIn", T_AMOUNT, 26),
    (F::EPrice, "EPrice", T_AMOUNT, 27),
    (F::SignatureReward, "SignatureReward", T_AMOUNT, 29),
    (
        F::MinAccountCreateAmount,
        "MinAccountCreateAmount",
        T_AMOUNT,
        30,
    ),
    (F::PublicKey, "PublicKey", T_BLOB, 1),
    (F::MessageKey, "MessageKey", T_BLOB, 2),
    (F::SigningPubKey, "SigningPubKey", T_BLOB, 3),
    (F::TxnSignature, "TxnSignature", T_BLOB, 4),
    (F::Uri, "URI", T_BLOB, 5),
    (F::Signature, "Signature", T_BLOB, 6),
    (F::Domain, "Domain", T_BLOB, 7),
    (F::MemoType, "MemoType", T_BLOB, 12),
    (F::MemoData, "MemoData", T_BLOB, 13),
    (F::MemoFormat, "MemoFormat", T_BLOB, 14),
    (F::Fulfillment, "Fulfillment", T_BLOB, 16),
    (F::Condition, "Condition", T_BLOB, 17),
    (F::MpTokenMetadata, "MPTokenMetadata", T_BLOB, 30),
    (F::CredentialType, "CredentialType", T_BLOB, 31),
    (F::Account, "Account", T_ACCOUNT, 1),
    (F::Owner, "Owner", T_ACCOUNT, 2),
    (F::Destination, "Destination", T_ACCOUNT, 3),
    (F::Issuer, "Issuer", T_ACCOUNT, 4),
    (F::Authorize, "Authorize", T_ACCOUNT, 5),
    (F::Unauthorize, "Unauthorize", T_ACCOUNT, 6),
    (F::RegularKey, "RegularKey", T_ACCOUNT, 8),
    (F::NfTokenMinter, "NFTokenMinter", T_ACCOUNT, 9),
    (F::Holder, "Holder", T_ACCOUNT, 11),
    (F::OtherChainSource, "OtherChainSource", T_ACCOUNT, 18),
    (
        F::OtherChainDestination,
        "OtherChainDestination",
        T_ACCOUNT,
        19,
    ),
    (
        F::AttestationSignerAccount,
        "AttestationSignerAccount",
        T_ACCOUNT,
        20,
    ),
    (
        F::AttestationRewardAccount,
        "AttestationRewardAccount",
        T_ACCOUNT,
        21,
    ),
    (F::Memo, "Memo", T_OBJECT, 10),
    (F::SignerEntry, "SignerEntry", T_OBJECT, 11),
    (F::Signer, "Signer", T_OBJECT, 16),
    (F::AuthAccount, "AuthAccount", T_OBJECT, 27),
    (F::Credential, "Credential", T_OBJECT, 33),
    (F::Signers, "Signers", T_ARRAY, 3),
    (F::SignerEntries, "SignerEntries", T_ARRAY, 4),
    (F::Memos, "Memos", T_ARRAY, 9),
    (F::AuthAccounts, "AuthAccounts", T_ARRAY, 25),
    (F::AuthorizeCredentials, "AuthorizeCredentials", T_ARRAY, 26),
    (
        F::UnauthorizeCredentials,
        "UnauthorizeCredentials",
        T_ARRAY,
        27,
    ),
    (F::AssetScale, "AssetScale", T_UINT8, 5),
    (F::TickSize, "TickSize", T_UINT8, 16),
    (F::WasLockingChainSend, "WasLockingChainSend", T_UINT8, 19),
    (F::TakerPaysCurrency, "TakerPaysCurrency", T_HASH160, 1),
    (F::TakerPaysIssuer, "TakerPaysIssuer", T_HASH160, 2),
    (F::TakerGetsCurrency, "TakerGetsCurrency", T_HASH160, 3),
    (F::TakerGetsIssuer, "TakerGetsIssuer", T_HASH160, 4),
    (F::Paths, "Paths", T_PATHSET, 1),
    (F::NfTokenOffers, "NFTokenOffers", T_VECTOR256, 4),
    (F::CredentialIds, "CredentialIDs", T_VECTOR256, 5),
    (F::MpTokenIssuanceId, "MPTokenIssuanceID", T_HASH192, 1),
    (F::Asset, "Asset", T_ISSUE, 3),
    (F::Asset2, "Asset2", T_ISSUE, 4),
    (F::XChainBridge, "XChainBridge", T_XCHAIN_BRIDGE, 1),
];

impl F {
    fn entry(self) -> &'static (F, &'static str, u8, u8) {
        FIELDS
            .iter()
            .find(|e| e.0 == self)
            .expect("every field is listed")
    }

    #[cfg(feature = "serde")]
    pub(super) fn name(self) -> &'static str {
        self.entry().1
    }

    pub(super) fn type_code(self) -> u8 {
        self.entry().2
    }

    /// The sort key: type code, then field code.
    fn code(self) -> u32 {
        let e = self.entry();
        (u32::from(e.2) << 16) | u32::from(e.3)
    }

    fn from_code(type_code: u8, nth: u8) -> Option<F> {
        FIELDS
            .iter()
            .find(|e| e.2 == type_code && e.3 == nth)
            .map(|e| e.0)
    }

    #[cfg(feature = "serde")]
    pub(super) fn from_name(name: &str) -> Option<F> {
        FIELDS.iter().find(|e| e.1 == name).map(|e| e.0)
    }

    /// Whether signatures cover the field.
    fn is_signing(self) -> bool {
        !matches!(self, F::TxnSignature | F::Signers | F::Signature)
    }
}

/// A field value.
#[derive(Clone, PartialEq, Debug)]
pub(super) enum V {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    H128([u8; 16]),
    H160([u8; 20]),
    H192([u8; 24]),
    H256([u8; 32]),
    Amount(XrpAmount),
    Blob(Vec<u8>),
    Account(AccountId),
    /// The fields of an object (inside an array).
    Object(Vec<(F, V)>),
    /// The objects of an array, each wrapped in its field.
    Array(Vec<(F, Vec<(F, V)>)>),
    PathSet(Vec<Vec<XrpPathStep>>),
    Vector256(Vec<[u8; 32]>),
    Issue(XrpIssue),
    Bridge(XrpXChainBridge),
}

/// A step of a payment path: an account to ripple through, or a currency
/// and/or issuer to convert into.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct XrpPathStep {
    /// An account.
    pub account: Option<AccountId>,
    /// A currency.
    pub currency: Option<Currency>,
    /// An issuer.
    pub issuer: Option<AccountId>,
}

impl XrpPathStep {
    /// A step through an account.
    pub fn account(account: AccountId) -> Self {
        XrpPathStep {
            account: Some(account),
            ..Self::default()
        }
    }

    /// A step to a currency, optionally of a given issuer.
    pub fn currency(currency: Currency, issuer: Option<AccountId>) -> Self {
        XrpPathStep {
            currency: Some(currency),
            issuer,
            ..Self::default()
        }
    }
}

/// A memo. Each part is arbitrary bytes (conventionally `MemoType` and
/// `MemoFormat` are text).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct XrpMemo {
    /// `MemoType`.
    pub memo_type: Option<Vec<u8>>,
    /// `MemoData`.
    pub memo_data: Option<Vec<u8>>,
    /// `MemoFormat`.
    pub memo_format: Option<Vec<u8>>,
}

impl XrpMemo {
    /// A memo with only data.
    pub fn data(data: impl Into<Vec<u8>>) -> Self {
        XrpMemo {
            memo_data: Some(data.into()),
            ..Self::default()
        }
    }
}

/// A multi-signature: the signing account, its public key and its signature.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct XrpSigner {
    /// The account signing (a member of the signer list).
    pub account: AccountId,
    /// The public key signing for it.
    pub signing_pub_key: Vec<u8>,
    /// The signature.
    pub txn_signature: Vec<u8>,
}

impl XrpSigner {
    /// A multi-signature.
    pub fn new(account: AccountId, signing_pub_key: Vec<u8>, txn_signature: Vec<u8>) -> Self {
        XrpSigner {
            account,
            signing_pub_key,
            txn_signature,
        }
    }
}

/// An XRPL transaction: the common fields and an [`XrpTxBody`].
///
/// [`encode`](Self::encode) and [`decode`](Self::decode) use rippled's
/// canonical binary form (fields sorted by type and field code); a blob with
/// a field this type does not model, or one out of order, is refused
/// ([`Error::UnsupportedField`], [`Error::NonCanonical`]).
///
#[cfg_attr(feature = "alloc", doc = "```")]
#[cfg_attr(not(feature = "alloc"), doc = "```ignore")]
/// use outscript::xrp::{XrpAmount, XrpPrivateKey, XrpSeed, XrpTx, address_from_str};
///
/// let key = XrpPrivateKey::from_seed(&"sEdSKaCy2JT7JaM7v95H9SxkhP9wS2r".parse::<XrpSeed>()?)?;
/// let to = address_from_str("rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN")?;
/// let mut tx = XrpTx::payment(key.account_id(), to, XrpAmount::Drops(1_000_000), 12, 7);
/// tx.last_ledger_sequence = Some(90_000_000);
/// tx.sign(&key)?;
/// tx.verify()?;
/// let blob = tx.encode()?;
/// assert_eq!(XrpTx::decode(&blob)?, tx);
/// let id = tx.hash()?;
/// # let _ = id;
/// # Ok::<(), outscript::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct XrpTx {
    /// The sending account.
    pub account: AccountId,
    /// The fee, in drops.
    pub fee: u64,
    /// The account sequence (0 when a ticket is used).
    pub sequence: u32,
    /// `Flags` (absent and 0 encode differently).
    pub flags: Option<u32>,
    /// The last ledger the transaction may be included in.
    pub last_ledger_sequence: Option<u32>,
    /// The source tag.
    pub source_tag: Option<u32>,
    /// The ticket used instead of a sequence number.
    pub ticket_sequence: Option<u32>,
    /// The network ID (required on networks with an ID above 1024).
    pub network_id: Option<u32>,
    /// Only valid if this is the account's previous transaction.
    pub account_txn_id: Option<[u8; 32]>,
    /// Memos.
    pub memos: Vec<XrpMemo>,
    /// The signing public key: empty when multi-signed, absent before
    /// signing.
    pub signing_pub_key: Option<Vec<u8>>,
    /// The single signature.
    pub txn_signature: Option<Vec<u8>>,
    /// The multi-signatures, sorted by account.
    pub signers: Vec<XrpSigner>,
    /// The transaction type and its fields.
    pub body: XrpTxBody,
}

impl XrpTx {
    /// A transaction with only the required common fields.
    pub fn new(account: AccountId, fee: u64, sequence: u32, body: XrpTxBody) -> Self {
        XrpTx {
            account,
            fee,
            sequence,
            flags: None,
            last_ledger_sequence: None,
            source_tag: None,
            ticket_sequence: None,
            network_id: None,
            account_txn_id: None,
            memos: Vec::new(),
            signing_pub_key: None,
            txn_signature: None,
            signers: Vec::new(),
            body,
        }
    }

    /// A payment of `amount` from `account` to `destination`.
    pub fn payment(
        account: AccountId,
        destination: AccountId,
        amount: XrpAmount,
        fee: u64,
        sequence: u32,
    ) -> Self {
        Self::new(
            account,
            fee,
            sequence,
            XrpTxBody::Payment(XrpPayment::new(destination, amount)),
        )
    }

    /// A trust line from `account` up to `limit`.
    pub fn trust_set(account: AccountId, limit: IssuedAmount, fee: u64, sequence: u32) -> Self {
        Self::new(
            account,
            fee,
            sequence,
            XrpTxBody::TrustSet(XrpTrustSet::new(limit)),
        )
    }

    /// An `AccountSet` with no settings yet.
    pub fn account_set(account: AccountId, fee: u64, sequence: u32) -> Self {
        Self::new(
            account,
            fee,
            sequence,
            XrpTxBody::AccountSet(XrpAccountSet::default()),
        )
    }

    /// The `TransactionType` code.
    pub fn tx_type(&self) -> u16 {
        self.body.tx_type()
    }

    /// The `TransactionType` name.
    pub fn tx_type_name(&self) -> &'static str {
        self.body.tx_type_name()
    }

    /// The fields, unsorted.
    pub(super) fn to_fields(&self) -> Vec<(F, V)> {
        let mut f = vec![
            (F::TransactionType, V::U16(self.tx_type())),
            (F::Account, V::Account(self.account)),
            (F::Fee, V::Amount(XrpAmount::Drops(self.fee))),
            (F::Sequence, V::U32(self.sequence)),
        ];
        let opt_u32 = |f: &mut Vec<(F, V)>, k, v: Option<u32>| {
            if let Some(v) = v {
                f.push((k, V::U32(v)));
            }
        };
        opt_u32(&mut f, F::Flags, self.flags);
        opt_u32(&mut f, F::LastLedgerSequence, self.last_ledger_sequence);
        opt_u32(&mut f, F::SourceTag, self.source_tag);
        opt_u32(&mut f, F::TicketSequence, self.ticket_sequence);
        opt_u32(&mut f, F::NetworkId, self.network_id);
        if let Some(h) = self.account_txn_id {
            f.push((F::AccountTxnId, V::H256(h)));
        }
        if !self.memos.is_empty() {
            let memos = self
                .memos
                .iter()
                .map(|m| {
                    let mut o = Vec::new();
                    for (k, v) in [
                        (F::MemoType, &m.memo_type),
                        (F::MemoData, &m.memo_data),
                        (F::MemoFormat, &m.memo_format),
                    ] {
                        if let Some(v) = v {
                            o.push((k, V::Blob(v.clone())));
                        }
                    }
                    (F::Memo, o)
                })
                .collect();
            f.push((F::Memos, V::Array(memos)));
        }
        if let Some(k) = &self.signing_pub_key {
            f.push((F::SigningPubKey, V::Blob(k.clone())));
        }
        if let Some(s) = &self.txn_signature {
            f.push((F::TxnSignature, V::Blob(s.clone())));
        }
        if !self.signers.is_empty() {
            let signers = self
                .signers
                .iter()
                .map(|s| {
                    (
                        F::Signer,
                        vec![
                            (F::Account, V::Account(s.account)),
                            (F::SigningPubKey, V::Blob(s.signing_pub_key.clone())),
                            (F::TxnSignature, V::Blob(s.txn_signature.clone())),
                        ],
                    )
                })
                .collect();
            f.push((F::Signers, V::Array(signers)));
        }
        self.body.push_fields(&mut f);
        f
    }

    /// Builds a transaction from its fields, refusing the ones its type does
    /// not have.
    pub(super) fn from_fields(fields: Vec<(F, V)>) -> Result<Self, Error> {
        let tt = fields
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (F::TransactionType, V::U16(t)) => Some(*t),
                _ => None,
            })
            .ok_or(Error::InvalidData)?;
        let (common, body) = split_common(fields);
        let body = XrpTxBody::from_fields(tt, body)?;
        let mut tx = XrpTx::new([0; 20], 0, 0, body);
        let (mut account, mut fee, mut sequence) = (None, None, None);
        for (k, v) in common {
            match (k, v) {
                (F::TransactionType, _) => {}
                (F::Account, V::Account(a)) => account = Some(a),
                (F::Fee, V::Amount(XrpAmount::Drops(d))) => fee = Some(d),
                (F::Fee, V::Amount(_)) => return Err(Error::InvalidAmount),
                (F::Sequence, V::U32(s)) => sequence = Some(s),
                (F::Flags, V::U32(x)) => tx.flags = Some(x),
                (F::LastLedgerSequence, V::U32(x)) => tx.last_ledger_sequence = Some(x),
                (F::SourceTag, V::U32(x)) => tx.source_tag = Some(x),
                (F::TicketSequence, V::U32(x)) => tx.ticket_sequence = Some(x),
                (F::NetworkId, V::U32(x)) => tx.network_id = Some(x),
                (F::AccountTxnId, V::H256(h)) => tx.account_txn_id = Some(h),
                (F::SigningPubKey, V::Blob(b)) => tx.signing_pub_key = Some(b),
                (F::TxnSignature, V::Blob(b)) => tx.txn_signature = Some(b),
                (F::Memos, V::Array(items)) => {
                    for (wrap, obj) in items {
                        if wrap != F::Memo {
                            return Err(Error::UnsupportedField);
                        }
                        let mut m = XrpMemo::default();
                        for (k, v) in obj {
                            match (k, v) {
                                (F::MemoType, V::Blob(b)) => m.memo_type = Some(b),
                                (F::MemoData, V::Blob(b)) => m.memo_data = Some(b),
                                (F::MemoFormat, V::Blob(b)) => m.memo_format = Some(b),
                                _ => return Err(Error::UnsupportedField),
                            }
                        }
                        tx.memos.push(m);
                    }
                }
                (F::Signers, V::Array(items)) => {
                    for (wrap, obj) in items {
                        if wrap != F::Signer {
                            return Err(Error::UnsupportedField);
                        }
                        let (mut a, mut k, mut s) = (None, None, None);
                        for (f, v) in obj {
                            match (f, v) {
                                (F::Account, V::Account(x)) => a = Some(x),
                                (F::SigningPubKey, V::Blob(x)) => k = Some(x),
                                (F::TxnSignature, V::Blob(x)) => s = Some(x),
                                _ => return Err(Error::UnsupportedField),
                            }
                        }
                        match (a, k, s) {
                            (Some(a), Some(k), Some(s)) => tx.signers.push(XrpSigner::new(a, k, s)),
                            _ => return Err(Error::InvalidData),
                        }
                    }
                }
                _ => return Err(Error::InvalidData),
            }
        }
        tx.account = account.ok_or(Error::InvalidData)?;
        tx.fee = fee.ok_or(Error::InvalidData)?;
        tx.sequence = sequence.ok_or(Error::InvalidData)?;
        Ok(tx)
    }

    /// The binary form (the `tx_blob`), signatures included.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        write_object(&mut out, self.to_fields(), false)?;
        Ok(out)
    }

    /// The fields signatures cover (all but `TxnSignature` and `Signers`),
    /// without a prefix.
    pub fn encode_for_signing(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        write_object(&mut out, self.to_fields(), true)?;
        Ok(out)
    }

    /// What a single signature signs: `STX\0` and
    /// [`encode_for_signing`](Self::encode_for_signing). Ed25519 signs these
    /// bytes, secp256k1 their [`signing_hash`](Self::signing_hash).
    pub fn signing_data(&self) -> Result<Vec<u8>, Error> {
        let mut out = PREFIX_TX_SIGN.to_vec();
        write_object(&mut out, self.to_fields(), true)?;
        Ok(out)
    }

    /// The SHA-512Half of [`signing_data`](Self::signing_data).
    pub fn signing_hash(&self) -> Result<[u8; 32], Error> {
        Ok(sha512_half(&[&self.signing_data()?]))
    }

    /// What `signer`'s multi-signature signs: `SMT\0`, the signing fields
    /// with an empty `SigningPubKey`, and the signer's account ID.
    pub fn multisigning_data(&self, signer: &AccountId) -> Result<Vec<u8>, Error> {
        let mut fields = self.to_fields();
        fields.retain(|(k, _)| *k != F::SigningPubKey);
        fields.push((F::SigningPubKey, V::Blob(Vec::new())));
        let mut out = PREFIX_TX_MULTISIGN.to_vec();
        write_object(&mut out, fields, true)?;
        out.extend_from_slice(signer);
        Ok(out)
    }

    /// The transaction ID: the SHA-512Half of `TXN\0` and the binary form.
    /// It identifies the transaction once signed.
    pub fn hash(&self) -> Result<[u8; 32], Error> {
        Ok(sha512_half(&[&PREFIX_TX_ID, &self.encode()?]))
    }

    /// Decodes a binary transaction.
    pub fn decode(blob: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { data: blob, pos: 0 };
        let fields = read_object(&mut r, 0)?;
        Self::from_fields(fields)
    }

    /// Signs with `key`: sets `SigningPubKey` and `TxnSignature` (and drops
    /// any multi-signatures).
    pub fn sign(&mut self, key: &XrpPrivateKey) -> Result<(), Error> {
        self.signers.clear();
        self.txn_signature = None;
        self.signing_pub_key = Some(key.public_key().to_vec());
        let sig = key.sign(&self.signing_data()?);
        self.txn_signature = Some(sig.to_vec());
        Ok(())
    }

    /// A multi-signature by `key` for its own account; add it with
    /// [`add_signer`](Self::add_signer).
    pub fn multisign(&self, key: &XrpPrivateKey) -> Result<XrpSigner, Error> {
        self.multisign_for(key.account_id(), key)
    }

    /// A multi-signature for `account` (a signer-list member) made by `key`,
    /// which may be that account's regular key.
    pub fn multisign_for(
        &self,
        account: AccountId,
        key: &XrpPrivateKey,
    ) -> Result<XrpSigner, Error> {
        let sig = key.sign(&self.multisigning_data(&account)?);
        Ok(XrpSigner::new(
            account,
            key.public_key().to_vec(),
            sig.to_vec(),
        ))
    }

    /// Adds (or replaces, for the same account) a multi-signature, keeping
    /// `Signers` sorted by account, and makes the transaction a
    /// multi-signed one: an empty `SigningPubKey` and no `TxnSignature`.
    pub fn add_signer(&mut self, signer: XrpSigner) {
        self.signing_pub_key = Some(Vec::new());
        self.txn_signature = None;
        match self
            .signers
            .binary_search_by(|s| s.account.cmp(&signer.account))
        {
            Ok(i) => self.signers[i] = signer,
            Err(i) => self.signers.insert(i, signer),
        }
    }

    /// Checks the signatures against the public keys they carry: the single
    /// signature, or every multi-signature (sorted by account, without
    /// duplicates). Whether those keys may sign for their accounts is the
    /// ledger's business. [`Error::NotSigned`] without any signature,
    /// [`Error::InvalidSignature`] when one does not verify.
    pub fn verify(&self) -> Result<(), Error> {
        if self.signers.is_empty() {
            let (Some(pk), Some(sig)) = (&self.signing_pub_key, &self.txn_signature) else {
                return Err(Error::NotSigned);
            };
            if !verify(pk, &self.signing_data()?, sig) {
                return Err(Error::InvalidSignature);
            }
            return Ok(());
        }
        if self.txn_signature.is_some()
            || self.signing_pub_key.as_ref().is_some_and(|k| !k.is_empty())
        {
            return Err(Error::InvalidSignature);
        }
        if self
            .signers
            .windows(2)
            .any(|w| w[0].account >= w[1].account)
        {
            return Err(Error::NonCanonical);
        }
        for s in &self.signers {
            let data = self.multisigning_data(&s.account)?;
            if !verify(&s.signing_pub_key, &data, &s.txn_signature) {
                return Err(Error::InvalidSignature);
            }
        }
        Ok(())
    }
}

/// Whether a field is one of the common fields [`XrpTx`] models itself.
fn is_common(f: F) -> bool {
    matches!(
        f,
        F::TransactionType
            | F::Account
            | F::Fee
            | F::Sequence
            | F::Flags
            | F::LastLedgerSequence
            | F::SourceTag
            | F::TicketSequence
            | F::NetworkId
            | F::AccountTxnId
            | F::SigningPubKey
            | F::TxnSignature
            | F::Memos
            | F::Signers
    )
}

/// Splits a transaction's fields into the common ones and its type's.
#[allow(clippy::type_complexity)]
pub(super) fn split_common(fields: Vec<(F, V)>) -> (Vec<(F, V)>, Vec<(F, V)>) {
    fields.into_iter().partition(|(k, _)| is_common(*k))
}

/// A transaction's fields, decoded without the requirements of [`XrpTx`]
/// (fixtures that lack common fields): the fields, and the body they hold.
#[cfg(test)]
pub(super) fn decode_partial(blob: &[u8]) -> Result<(Vec<(F, V)>, XrpTxBody), Error> {
    let mut r = Reader { data: blob, pos: 0 };
    let fields = read_object(&mut r, 0)?;
    let tt = match fields.first() {
        Some((F::TransactionType, V::U16(t))) => *t,
        _ => return Err(Error::InvalidData),
    };
    let body = XrpTxBody::from_fields(tt, split_common(fields.clone()).1)?;
    Ok((fields, body))
}

/// The binary form of some fields.
#[cfg(test)]
pub(super) fn encode_fields(fields: Vec<(F, V)>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    write_object(&mut out, fields, false)?;
    Ok(out)
}

// --- binary writing ---

fn write_header(out: &mut Vec<u8>, type_code: u8, nth: u8) {
    match (type_code < 16, nth < 16) {
        (true, true) => out.push((type_code << 4) | nth),
        (true, false) => out.extend_from_slice(&[type_code << 4, nth]),
        (false, true) => out.extend_from_slice(&[nth, type_code]),
        (false, false) => out.extend_from_slice(&[0, type_code, nth]),
    }
}

fn write_field_header(out: &mut Vec<u8>, f: F) {
    let e = f.entry();
    write_header(out, e.2, e.3);
}

fn write_vl(out: &mut Vec<u8>, data: &[u8]) -> Result<(), Error> {
    let n = data.len();
    if n <= 192 {
        out.push(n as u8);
    } else if n <= 12480 {
        let n = n - 193;
        out.extend_from_slice(&[193 + (n >> 8) as u8, n as u8]);
    } else if n <= 918744 {
        let n = n - 12481;
        out.extend_from_slice(&[241 + (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    } else {
        return Err(Error::TooLarge);
    }
    out.extend_from_slice(data);
    Ok(())
}

const OBJECT_END: u8 = 0xe1;
const ARRAY_END: u8 = 0xf1;
const PATH_SEPARATOR: u8 = 0xff;
const PATHSET_END: u8 = 0x00;
const STEP_ACCOUNT: u8 = 0x01;
const STEP_CURRENCY: u8 = 0x10;
const STEP_ISSUER: u8 = 0x20;

/// Writes the fields in canonical order (refusing duplicates), only the
/// signing ones if `signing`.
fn write_object(out: &mut Vec<u8>, mut fields: Vec<(F, V)>, signing: bool) -> Result<(), Error> {
    if signing {
        fields.retain(|(k, _)| k.is_signing());
    }
    fields.sort_by_key(|(k, _)| k.code());
    if fields.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(Error::DuplicateKey);
    }
    for (k, v) in fields {
        write_field_header(out, k);
        write_value(out, v, signing)?;
    }
    Ok(())
}

fn write_value(out: &mut Vec<u8>, v: V, signing: bool) -> Result<(), Error> {
    match v {
        V::U8(x) => out.push(x),
        V::U16(x) => out.extend_from_slice(&x.to_be_bytes()),
        V::U32(x) => out.extend_from_slice(&x.to_be_bytes()),
        V::U64(x) => out.extend_from_slice(&x.to_be_bytes()),
        V::H128(h) => out.extend_from_slice(&h),
        V::H160(h) => out.extend_from_slice(&h),
        V::H192(h) => out.extend_from_slice(&h),
        V::H256(h) => out.extend_from_slice(&h),
        V::Vector256(hs) => write_vl(out, &hs.concat())?,
        V::Issue(i) => write_issue(out, &i)?,
        V::Bridge(b) => {
            // each door is an `AccountID` with its length prefix
            for (door, issue) in [
                (b.locking_chain_door, b.locking_chain_issue),
                (b.issuing_chain_door, b.issuing_chain_issue),
            ] {
                write_vl(out, &door)?;
                write_issue(out, &issue)?;
            }
        }
        V::Amount(a) => {
            let mut buf = [0u8; 48];
            let n = a.to_slice(&mut buf)?;
            out.extend_from_slice(&buf[..n]);
        }
        V::Blob(b) => write_vl(out, &b)?,
        V::Account(a) => write_vl(out, &a)?,
        V::Object(fields) => {
            write_object(out, fields, signing)?;
            out.push(OBJECT_END);
        }
        V::Array(items) => {
            for (k, fields) in items {
                write_field_header(out, k);
                write_object(out, fields, signing)?;
                out.push(OBJECT_END);
            }
            out.push(ARRAY_END);
        }
        V::PathSet(paths) => {
            for (i, path) in paths.iter().enumerate() {
                if path.is_empty() {
                    return Err(Error::InvalidData);
                }
                if i > 0 {
                    out.push(PATH_SEPARATOR);
                }
                for step in path {
                    let mut t = 0;
                    if step.account.is_some() {
                        t |= STEP_ACCOUNT;
                    }
                    if step.currency.is_some() {
                        t |= STEP_CURRENCY;
                    }
                    if step.issuer.is_some() {
                        t |= STEP_ISSUER;
                    }
                    if t == 0 {
                        return Err(Error::InvalidData);
                    }
                    out.push(t);
                    if let Some(a) = step.account {
                        out.extend_from_slice(&a);
                    }
                    if let Some(c) = step.currency {
                        out.extend_from_slice(c.as_bytes());
                    }
                    if let Some(a) = step.issuer {
                        out.extend_from_slice(&a);
                    }
                }
            }
            out.push(PATHSET_END);
        }
    }
    Ok(())
}

fn write_issue(out: &mut Vec<u8>, i: &XrpIssue) -> Result<(), Error> {
    let mut buf = [0u8; 44];
    let n = i.to_slice(&mut buf)?;
    out.extend_from_slice(&buf[..n]);
    Ok(())
}

// --- binary reading ---

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn done(&self) -> bool {
        self.pos == self.data.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let b = self
            .data
            .get(self.pos..self.pos + n)
            .ok_or(Error::UnexpectedEof)?;
        self.pos += n;
        Ok(b)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    /// A field header, which must use its shortest form.
    fn header(&mut self) -> Result<(u8, u8), Error> {
        let b = self.byte()?;
        let (mut t, mut n) = (b >> 4, b & 0x0f);
        if t == 0 {
            t = self.byte()?;
            if t < 16 {
                return Err(Error::NonCanonical);
            }
        }
        if n == 0 {
            n = self.byte()?;
            if n < 16 {
                return Err(Error::NonCanonical);
            }
        }
        Ok((t, n))
    }

    fn vl(&mut self) -> Result<&'a [u8], Error> {
        let b1 = usize::from(self.byte()?);
        let n = match b1 {
            0..=192 => b1,
            193..=240 => 193 + ((b1 - 193) << 8) + usize::from(self.byte()?),
            241..=254 => {
                let b2 = usize::from(self.byte()?);
                let b3 = usize::from(self.byte()?);
                12481 + ((b1 - 241) << 16) + (b2 << 8) + b3
            }
            _ => return Err(Error::InvalidData),
        };
        self.take(n)
    }
}

/// Nesting allowed below the transaction: an array, its objects and a level
/// of slack.
const MAX_DEPTH: u32 = 4;

/// Reads an object's fields: up to the end of the data at the top level,
/// up to the end marker below it.
fn read_object(r: &mut Reader<'_>, depth: u32) -> Result<Vec<(F, V)>, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::TooLarge);
    }
    let mut fields: Vec<(F, V)> = Vec::new();
    loop {
        if depth == 0 && r.done() {
            break;
        }
        let (t, n) = r.header()?;
        if (t, n) == (T_OBJECT, 1) && depth > 0 {
            break;
        }
        let f = F::from_code(t, n).ok_or(Error::UnsupportedField)?;
        if let Some((last, _)) = fields.last()
            && last.code() >= f.code()
        {
            return Err(Error::NonCanonical);
        }
        let v = read_value(r, f, depth)?;
        fields.push((f, v));
    }
    Ok(fields)
}

fn read_value(r: &mut Reader<'_>, f: F, depth: u32) -> Result<V, Error> {
    Ok(match f.type_code() {
        T_UINT8 => V::U8(r.byte()?),
        T_UINT16 => V::U16(u16::from_be_bytes(r.array()?)),
        T_UINT32 => V::U32(u32::from_be_bytes(r.array()?)),
        T_UINT64 => V::U64(u64::from_be_bytes(r.array()?)),
        T_HASH128 => V::H128(r.array()?),
        T_HASH160 => V::H160(r.array()?),
        T_HASH192 => V::H192(r.array()?),
        T_HASH256 => V::H256(r.array()?),
        T_VECTOR256 => {
            let (hs, rest) = r.vl()?.as_chunks::<32>();
            if !rest.is_empty() {
                return Err(Error::InvalidLength);
            }
            V::Vector256(hs.to_vec())
        }
        T_ISSUE => V::Issue(read_issue(r)?),
        T_XCHAIN_BRIDGE => {
            let locking_chain_door = read_door(r)?;
            let locking_chain_issue = read_issue(r)?;
            let issuing_chain_door = read_door(r)?;
            let issuing_chain_issue = read_issue(r)?;
            V::Bridge(XrpXChainBridge::new(
                locking_chain_door,
                locking_chain_issue,
                issuing_chain_door,
                issuing_chain_issue,
            ))
        }
        T_AMOUNT => {
            let (a, n) = XrpAmount::from_slice(&r.data[r.pos..])?;
            r.pos += n;
            V::Amount(a)
        }
        T_BLOB => V::Blob(r.vl()?.to_vec()),
        T_ACCOUNT => V::Account(r.vl()?.try_into().map_err(|_| Error::InvalidLength)?),
        T_OBJECT => V::Object(read_object(r, depth + 1)?),
        T_ARRAY => {
            let mut items = Vec::new();
            loop {
                let (t, n) = r.header()?;
                if (t, n) == (T_ARRAY, 1) {
                    break;
                }
                let k = F::from_code(t, n).ok_or(Error::UnsupportedField)?;
                if k.type_code() != T_OBJECT {
                    return Err(Error::InvalidData);
                }
                items.push((k, read_object(r, depth + 1)?));
            }
            V::Array(items)
        }
        T_PATHSET => {
            let mut paths = vec![Vec::new()];
            loop {
                let t = r.byte()?;
                match t {
                    PATHSET_END | PATH_SEPARATOR => {
                        if paths.last().is_some_and(Vec::is_empty) {
                            return Err(Error::InvalidData);
                        }
                        if t == PATHSET_END {
                            break;
                        }
                        paths.push(Vec::new());
                    }
                    _ if t & !(STEP_ACCOUNT | STEP_CURRENCY | STEP_ISSUER) != 0 => {
                        return Err(Error::InvalidData);
                    }
                    _ => {
                        let mut s = XrpPathStep::default();
                        if t & STEP_ACCOUNT != 0 {
                            s.account = Some(r.array()?);
                        }
                        if t & STEP_CURRENCY != 0 {
                            s.currency = Some(Currency::from_bytes(r.array()?));
                        }
                        if t & STEP_ISSUER != 0 {
                            s.issuer = Some(r.array()?);
                        }
                        paths.last_mut().expect("non-empty").push(s);
                    }
                }
            }
            V::PathSet(paths)
        }
        _ => unreachable!("every listed type is handled"),
    })
}

/// A bridge door: an `AccountID` with its length prefix, always 20.
fn read_door(r: &mut Reader<'_>) -> Result<AccountId, Error> {
    if r.byte()? != 20 {
        return Err(Error::InvalidLength);
    }
    r.array()
}

fn read_issue(r: &mut Reader<'_>) -> Result<XrpIssue, Error> {
    let (i, n) = XrpIssue::from_slice(&r.data[r.pos..])?;
    r.pos += n;
    Ok(i)
}
