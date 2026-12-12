//! The transaction types: their fields, per `TRANSACTION_FORMATS` in
//! ripple-binary-codec's `definitions.json` (xrpl.js commit
//! `0797aa3586968121e34aa7dd20dec3607c44645c`).

use super::AccountId;
use super::amount::{IssuedAmount, XrpAmount, XrpIssue};
use super::tx::{F, V, XrpPathStep};
use crate::Error;
use crate::prelude::*;

/// A Rust type a field holds, and its codec value.
trait FieldValue: Sized {
    fn to_v(&self) -> V;
    fn from_v(v: V) -> Result<Self, Error>;
}

macro_rules! simple_value {
    ($($t:ty => $v:ident),* $(,)?) => {$(
        impl FieldValue for $t {
            #[allow(clippy::clone_on_copy)]
            fn to_v(&self) -> V {
                V::$v(self.clone())
            }
            fn from_v(v: V) -> Result<Self, Error> {
                match v {
                    V::$v(x) => Ok(x),
                    _ => Err(Error::InvalidData),
                }
            }
        }
    )*};
}

simple_value! {
    u8 => U8,
    u16 => U16,
    u32 => U32,
    u64 => U64,
    [u8; 16] => H128,
    [u8; 24] => H192,
    [u8; 32] => H256,
    AccountId => Account,
    XrpAmount => Amount,
    XrpIssue => Issue,
    Vec<u8> => Blob,
    Vec<[u8; 32]> => Vector256,
    Vec<Vec<XrpPathStep>> => PathSet,
}

impl FieldValue for IssuedAmount {
    fn to_v(&self) -> V {
        V::Amount(XrpAmount::Issued(*self))
    }
    fn from_v(v: V) -> Result<Self, Error> {
        match v {
            V::Amount(XrpAmount::Issued(a)) => Ok(a),
            V::Amount(_) => Err(Error::InvalidAmount),
            _ => Err(Error::InvalidData),
        }
    }
}

/// The objects of an array field, each wrapped in `wrap`.
fn array_items(v: V, wrap: F) -> Result<Vec<Vec<(F, V)>>, Error> {
    let V::Array(items) = v else {
        return Err(Error::InvalidData);
    };
    items
        .into_iter()
        .map(|(k, o)| {
            if k == wrap {
                Ok(o)
            } else {
                Err(Error::UnsupportedField)
            }
        })
        .collect()
}

/// A cross-chain bridge (XLS-38, the `XChainBridge` type): the door
/// account and asset on the locking chain and on the issuing chain.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct XrpXChainBridge {
    /// The door account on the locking chain.
    pub locking_chain_door: AccountId,
    /// The asset locked on the locking chain.
    pub locking_chain_issue: XrpIssue,
    /// The door account on the issuing chain.
    pub issuing_chain_door: AccountId,
    /// The asset issued on the issuing chain.
    pub issuing_chain_issue: XrpIssue,
}

impl XrpXChainBridge {
    /// A bridge.
    pub fn new(
        locking_chain_door: AccountId,
        locking_chain_issue: XrpIssue,
        issuing_chain_door: AccountId,
        issuing_chain_issue: XrpIssue,
    ) -> Self {
        XrpXChainBridge {
            locking_chain_door,
            locking_chain_issue,
            issuing_chain_door,
            issuing_chain_issue,
        }
    }
}

impl FieldValue for XrpXChainBridge {
    fn to_v(&self) -> V {
        V::Bridge(*self)
    }
    fn from_v(v: V) -> Result<Self, Error> {
        match v {
            V::Bridge(b) => Ok(b),
            _ => Err(Error::InvalidData),
        }
    }
}

/// A member of a signer list (`SignerEntry`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct XrpSignerEntry {
    /// The member account.
    pub account: AccountId,
    /// Its weight towards the quorum.
    pub signer_weight: u16,
    /// Arbitrary data (`WalletLocator`).
    pub wallet_locator: Option<[u8; 32]>,
}

impl XrpSignerEntry {
    /// A signer-list member.
    pub fn new(account: AccountId, signer_weight: u16) -> Self {
        XrpSignerEntry {
            account,
            signer_weight,
            wallet_locator: None,
        }
    }
}

impl FieldValue for Vec<XrpSignerEntry> {
    fn to_v(&self) -> V {
        V::Array(
            self.iter()
                .map(|e| {
                    let mut o = vec![
                        (F::Account, V::Account(e.account)),
                        (F::SignerWeight, V::U16(e.signer_weight)),
                    ];
                    if let Some(w) = e.wallet_locator {
                        o.push((F::WalletLocator, V::H256(w)));
                    }
                    (F::SignerEntry, o)
                })
                .collect(),
        )
    }
    fn from_v(v: V) -> Result<Self, Error> {
        array_items(v, F::SignerEntry)?
            .into_iter()
            .map(|o| {
                let (mut a, mut w, mut l) = (None, None, None);
                for (k, v) in o {
                    match (k, v) {
                        (F::Account, V::Account(x)) => a = Some(x),
                        (F::SignerWeight, V::U16(x)) => w = Some(x),
                        (F::WalletLocator, V::H256(x)) => l = Some(x),
                        _ => return Err(Error::UnsupportedField),
                    }
                }
                Ok(XrpSignerEntry {
                    account: a.ok_or(Error::InvalidData)?,
                    signer_weight: w.ok_or(Error::InvalidData)?,
                    wallet_locator: l,
                })
            })
            .collect()
    }
}

/// A credential (XLS-70): its issuer and type.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct XrpCredential {
    /// The credential's issuer.
    pub issuer: AccountId,
    /// The credential type (arbitrary bytes).
    pub credential_type: Vec<u8>,
}

impl XrpCredential {
    /// A credential.
    pub fn new(issuer: AccountId, credential_type: impl Into<Vec<u8>>) -> Self {
        XrpCredential {
            issuer,
            credential_type: credential_type.into(),
        }
    }
}

impl FieldValue for Vec<XrpCredential> {
    fn to_v(&self) -> V {
        V::Array(
            self.iter()
                .map(|c| {
                    (
                        F::Credential,
                        vec![
                            (F::Issuer, V::Account(c.issuer)),
                            (F::CredentialType, V::Blob(c.credential_type.clone())),
                        ],
                    )
                })
                .collect(),
        )
    }
    fn from_v(v: V) -> Result<Self, Error> {
        array_items(v, F::Credential)?
            .into_iter()
            .map(|o| {
                let (mut i, mut t) = (None, None);
                for (k, v) in o {
                    match (k, v) {
                        (F::Issuer, V::Account(x)) => i = Some(x),
                        (F::CredentialType, V::Blob(x)) => t = Some(x),
                        _ => return Err(Error::UnsupportedField),
                    }
                }
                Ok(XrpCredential {
                    issuer: i.ok_or(Error::InvalidData)?,
                    credential_type: t.ok_or(Error::InvalidData)?,
                })
            })
            .collect()
    }
}

/// `AuthAccounts`: each account in an `AuthAccount` object.
impl FieldValue for Vec<AccountId> {
    fn to_v(&self) -> V {
        V::Array(
            self.iter()
                .map(|a| (F::AuthAccount, vec![(F::Account, V::Account(*a))]))
                .collect(),
        )
    }
    fn from_v(v: V) -> Result<Self, Error> {
        array_items(v, F::AuthAccount)?
            .into_iter()
            .map(|o| match <[(F, V); 1]>::try_from(o) {
                Ok([(F::Account, V::Account(a))]) => Ok(a),
                Ok(_) => Err(Error::UnsupportedField),
                Err(_) => Err(Error::InvalidData),
            })
            .collect()
    }
}

/// Defines the body structs and [`XrpTxBody`]. `req` fields are required,
/// `opt` ones `Option`s, and `list` ones lists that are absent when empty
/// (and refused when present but empty, which would not round-trip).
macro_rules! tx_bodies {
    ($(
        $(#[$m:meta])*
        $variant:ident($ty:ident) = $code:literal, $name:literal {
            req { $( $(#[$rm:meta])* $r:ident: $rt:ty = $rf:ident, )* }
            opt { $( $(#[$om:meta])* $o:ident: $ot:ty = $of:ident, )* }
            list { $( $(#[$lm:meta])* $l:ident: $lt:ty = $lf:ident, )* }
        }
    )*) => {
        $(
            $(#[$m])*
            #[derive(Clone, PartialEq, Eq, Debug)]
            #[non_exhaustive]
            pub struct $ty {
                $( $(#[$rm])* pub $r: $rt, )*
                $( $(#[$om])* pub $o: Option<$ot>, )*
                $( $(#[$lm])* pub $l: $lt, )*
            }

            impl $ty {
                #[doc = concat!("A `", $name, "` with its required fields and no optional ones.")]
                #[allow(clippy::new_without_default, clippy::too_many_arguments)]
                pub fn new($($r: $rt),*) -> Self {
                    $ty {
                        $($r,)*
                        $($o: None,)*
                        $($l: Default::default(),)*
                    }
                }

                fn push_fields(&self, out: &mut Vec<(F, V)>) {
                    $( out.push((F::$rf, self.$r.to_v())); )*
                    $( if let Some(x) = &self.$o { out.push((F::$of, x.to_v())); } )*
                    $( if !self.$l.is_empty() { out.push((F::$lf, self.$l.to_v())); } )*
                }

                fn from_fields(fields: Vec<(F, V)>) -> Result<Self, Error> {
                    $( let mut $r: Option<$rt> = None; )*
                    $( let mut $o: Option<$ot> = None; )*
                    $( let mut $l: $lt = Default::default(); )*
                    for (k, v) in fields {
                        match k {
                            $( F::$rf => $r = Some(FieldValue::from_v(v)?), )*
                            $( F::$of => $o = Some(FieldValue::from_v(v)?), )*
                            $( F::$lf => {
                                $l = FieldValue::from_v(v)?;
                                if $l.is_empty() {
                                    return Err(Error::NonCanonical);
                                }
                            } )*
                            _ => return Err(Error::UnsupportedField),
                        }
                    }
                    Ok($ty {
                        $($r: $r.ok_or(Error::InvalidData)?,)*
                        $($o,)*
                        $($l,)*
                    })
                }
            }

            impl From<$ty> for XrpTxBody {
                fn from(b: $ty) -> Self {
                    XrpTxBody::$variant(b)
                }
            }
        )*

        /// What a transaction does, with the fields of its type.
        #[derive(Clone, PartialEq, Eq, Debug)]
        #[non_exhaustive]
        pub enum XrpTxBody {
            $(
                #[doc = concat!("`", $name, "`.")]
                $variant($ty),
            )*
        }

        /// The supported transaction types, codes and names.
        #[cfg(feature = "serde")]
        pub(super) const TX_TYPES: &[(u16, &str)] = &[$(($code, $name),)*];

        impl XrpTxBody {
            /// The `TransactionType` code.
            pub fn tx_type(&self) -> u16 {
                match self {
                    $(XrpTxBody::$variant(_) => $code,)*
                }
            }

            /// The `TransactionType` name.
            pub fn tx_type_name(&self) -> &'static str {
                match self {
                    $(XrpTxBody::$variant(_) => $name,)*
                }
            }

            pub(super) fn push_fields(&self, out: &mut Vec<(F, V)>) {
                match self {
                    $(XrpTxBody::$variant(b) => b.push_fields(out),)*
                }
            }

            /// The body of a transaction of type `tt` from its own fields.
            pub(super) fn from_fields(tt: u16, fields: Vec<(F, V)>) -> Result<Self, Error> {
                match tt {
                    $($code => Ok(XrpTxBody::$variant($ty::from_fields(fields)?)),)*
                    _ => Err(Error::UnsupportedTxType),
                }
            }
        }
    };
}

tx_bodies! {
    /// The fields of a `Payment`.
    Payment(XrpPayment) = 0, "Payment" {
        req {
            /// The receiving account.
            destination: AccountId = Destination,
            /// The amount to deliver (`Amount`; `DeliverMax` in API v2 JSON).
            amount: XrpAmount = Amount,
        }
        opt {
            /// The destination tag.
            destination_tag: u32 = DestinationTag,
            /// The most the sender spends (cross-currency payments).
            send_max: XrpAmount = SendMax,
            /// The least to deliver (partial payments).
            deliver_min: XrpAmount = DeliverMin,
            /// An arbitrary 256-bit invoice ID.
            invoice_id: [u8; 32] = InvoiceId,
            /// The permissioned domain the payment's paths go through.
            domain_id: [u8; 32] = DomainId,
        }
        list {
            /// The payment paths.
            paths: Vec<Vec<XrpPathStep>> = Paths,
            /// Credentials authorizing the payment (`CredentialIDs`).
            credential_ids: Vec<[u8; 32]> = CredentialIds,
        }
    }

    /// The fields of an `EscrowCreate`.
    EscrowCreate(XrpEscrowCreate) = 1, "EscrowCreate" {
        req {
            /// The account to receive the escrowed amount.
            destination: AccountId = Destination,
            /// The amount escrowed.
            amount: XrpAmount = Amount,
        }
        opt {
            /// A PREIMAGE-SHA-256 crypto-condition (DER).
            condition: Vec<u8> = Condition,
            /// When the escrow expires (seconds since the Ripple epoch).
            cancel_after: u32 = CancelAfter,
            /// When the escrow may be finished (seconds since the Ripple epoch).
            finish_after: u32 = FinishAfter,
            /// The destination tag.
            destination_tag: u32 = DestinationTag,
        }
        list {}
    }

    /// The fields of an `EscrowFinish`.
    EscrowFinish(XrpEscrowFinish) = 2, "EscrowFinish" {
        req {
            /// The account that created the escrow.
            owner: AccountId = Owner,
            /// The sequence of the `EscrowCreate`.
            offer_sequence: u32 = OfferSequence,
        }
        opt {
            /// The crypto-condition's fulfillment (DER).
            fulfillment: Vec<u8> = Fulfillment,
            /// The escrow's crypto-condition (DER).
            condition: Vec<u8> = Condition,
        }
        list {
            /// Credentials (`CredentialIDs`).
            credential_ids: Vec<[u8; 32]> = CredentialIds,
        }
    }

    /// The fields of an `AccountSet`.
    #[derive(Default)]
    AccountSet(XrpAccountSet) = 3, "AccountSet" {
        req {}
        opt {
            /// An `asf` flag to set.
            set_flag: u32 = SetFlag,
            /// An `asf` flag to clear.
            clear_flag: u32 = ClearFlag,
            /// The domain (ASCII, lowercase), or empty to clear it.
            domain: Vec<u8> = Domain,
            /// `EmailHash`.
            email_hash: [u8; 16] = EmailHash,
            /// `MessageKey`.
            message_key: Vec<u8> = MessageKey,
            /// `TransferRate`.
            transfer_rate: u32 = TransferRate,
            /// `TickSize`.
            tick_size: u8 = TickSize,
            /// `WalletLocator`.
            wallet_locator: [u8; 32] = WalletLocator,
            /// `WalletSize` (unused by the ledger).
            wallet_size: u32 = WalletSize,
            /// `NFTokenMinter`.
            nftoken_minter: AccountId = NfTokenMinter,
        }
        list {}
    }

    /// The fields of an `EscrowCancel`.
    EscrowCancel(XrpEscrowCancel) = 4, "EscrowCancel" {
        req {
            /// The account that created the escrow.
            owner: AccountId = Owner,
            /// The sequence of the `EscrowCreate`.
            offer_sequence: u32 = OfferSequence,
        }
        opt {}
        list {}
    }

    /// The fields of a `SetRegularKey`.
    #[derive(Default)]
    SetRegularKey(XrpSetRegularKey) = 5, "SetRegularKey" {
        req {}
        opt {
            /// The new regular key's account, or none to remove it.
            regular_key: AccountId = RegularKey,
        }
        list {}
    }

    /// The fields of an `OfferCreate`.
    OfferCreate(XrpOfferCreate) = 7, "OfferCreate" {
        req {
            /// What the offer's creator receives.
            taker_pays: XrpAmount = TakerPays,
            /// What the offer's creator gives.
            taker_gets: XrpAmount = TakerGets,
        }
        opt {
            /// When the offer expires (seconds since the Ripple epoch).
            expiration: u32 = Expiration,
            /// An offer to cancel first, by sequence.
            offer_sequence: u32 = OfferSequence,
            /// The permissioned DEX domain.
            domain_id: [u8; 32] = DomainId,
        }
        list {}
    }

    /// The fields of an `OfferCancel`.
    OfferCancel(XrpOfferCancel) = 8, "OfferCancel" {
        req {
            /// The sequence of the offer to cancel.
            offer_sequence: u32 = OfferSequence,
        }
        opt {}
        list {}
    }

    /// The fields of a `TicketCreate`.
    TicketCreate(XrpTicketCreate) = 10, "TicketCreate" {
        req {
            /// How many tickets to create.
            ticket_count: u32 = TicketCount,
        }
        opt {}
        list {}
    }

    /// The fields of a `SignerListSet`.
    SignerListSet(XrpSignerListSet) = 12, "SignerListSet" {
        req {
            /// The total weight needed (0 with no entries deletes the list).
            signer_quorum: u32 = SignerQuorum,
        }
        opt {}
        list {
            /// The members.
            signer_entries: Vec<XrpSignerEntry> = SignerEntries,
        }
    }

    /// The fields of a `PaymentChannelCreate`.
    PaymentChannelCreate(XrpPaymentChannelCreate) = 13, "PaymentChannelCreate" {
        req {
            /// The account receiving claims.
            destination: AccountId = Destination,
            /// The XRP set aside.
            amount: XrpAmount = Amount,
            /// Seconds the source must wait to close a channel with XRP left.
            settle_delay: u32 = SettleDelay,
            /// The 33-byte key that signs claims.
            public_key: Vec<u8> = PublicKey,
        }
        opt {
            /// When the channel expires (seconds since the Ripple epoch).
            cancel_after: u32 = CancelAfter,
            /// The destination tag.
            destination_tag: u32 = DestinationTag,
        }
        list {}
    }

    /// The fields of a `PaymentChannelFund`.
    PaymentChannelFund(XrpPaymentChannelFund) = 14, "PaymentChannelFund" {
        req {
            /// The channel ID.
            channel: [u8; 32] = Channel,
            /// The XRP to add.
            amount: XrpAmount = Amount,
        }
        opt {
            /// A new expiration (seconds since the Ripple epoch).
            expiration: u32 = Expiration,
        }
        list {}
    }

    /// The fields of a `PaymentChannelClaim`. Its `Signature` (the claim's)
    /// is not covered by the transaction's signatures.
    PaymentChannelClaim(XrpPaymentChannelClaim) = 15, "PaymentChannelClaim" {
        req {
            /// The channel ID.
            channel: [u8; 32] = Channel,
        }
        opt {
            /// The amount the claim authorizes.
            amount: XrpAmount = Amount,
            /// The total delivered by the channel after this claim.
            balance: XrpAmount = Balance,
            /// The claim's signature.
            signature: Vec<u8> = Signature,
            /// The key that signed the claim.
            public_key: Vec<u8> = PublicKey,
        }
        list {
            /// Credentials (`CredentialIDs`).
            credential_ids: Vec<[u8; 32]> = CredentialIds,
        }
    }

    /// The fields of a `CheckCreate`.
    CheckCreate(XrpCheckCreate) = 16, "CheckCreate" {
        req {
            /// The account that may cash the check.
            destination: AccountId = Destination,
            /// The most the check may debit, fee included for XRP.
            send_max: XrpAmount = SendMax,
        }
        opt {
            /// When the check expires (seconds since the Ripple epoch).
            expiration: u32 = Expiration,
            /// The destination tag.
            destination_tag: u32 = DestinationTag,
            /// An arbitrary 256-bit invoice ID.
            invoice_id: [u8; 32] = InvoiceId,
        }
        list {}
    }

    /// The fields of a `CheckCash`.
    CheckCash(XrpCheckCash) = 17, "CheckCash" {
        req {
            /// The check's ID.
            check_id: [u8; 32] = CheckId,
        }
        opt {
            /// The exact amount to receive.
            amount: XrpAmount = Amount,
            /// The least amount to receive.
            deliver_min: XrpAmount = DeliverMin,
        }
        list {}
    }

    /// The fields of a `CheckCancel`.
    CheckCancel(XrpCheckCancel) = 18, "CheckCancel" {
        req {
            /// The check's ID.
            check_id: [u8; 32] = CheckId,
        }
        opt {}
        list {}
    }

    /// The fields of a `DepositPreauth`: one of them is set.
    #[derive(Default)]
    DepositPreauth(XrpDepositPreauth) = 19, "DepositPreauth" {
        req {}
        opt {
            /// An account to preauthorize.
            authorize: AccountId = Authorize,
            /// An account to stop preauthorizing.
            unauthorize: AccountId = Unauthorize,
        }
        list {
            /// Credentials to preauthorize.
            authorize_credentials: Vec<XrpCredential> = AuthorizeCredentials,
            /// Credentials to stop preauthorizing.
            unauthorize_credentials: Vec<XrpCredential> = UnauthorizeCredentials,
        }
    }

    /// The fields of a `TrustSet`.
    TrustSet(XrpTrustSet) = 20, "TrustSet" {
        req {
            /// The trust line's limit, currency and counterparty.
            limit_amount: IssuedAmount = LimitAmount,
        }
        opt {
            /// `QualityIn`.
            quality_in: u32 = QualityIn,
            /// `QualityOut`.
            quality_out: u32 = QualityOut,
        }
        list {}
    }

    /// The fields of an `AccountDelete`.
    AccountDelete(XrpAccountDelete) = 21, "AccountDelete" {
        req {
            /// The account to receive the remaining XRP.
            destination: AccountId = Destination,
        }
        opt {
            /// The destination tag.
            destination_tag: u32 = DestinationTag,
        }
        list {
            /// Credentials (`CredentialIDs`).
            credential_ids: Vec<[u8; 32]> = CredentialIds,
        }
    }

    /// The fields of an `NFTokenMint`.
    NfTokenMint(XrpNfTokenMint) = 25, "NFTokenMint" {
        req {
            /// The taxon.
            nftoken_taxon: u32 = NfTokenTaxon,
        }
        opt {
            /// The secondary-sale fee, in 1/100000 units (0..=50000).
            transfer_fee: u16 = TransferFee,
            /// The issuer, when minting for another account.
            issuer: AccountId = Issuer,
            /// The URI (arbitrary bytes).
            uri: Vec<u8> = Uri,
            /// The price of a sell offer created with the token.
            amount: XrpAmount = Amount,
            /// The only account that may buy it from that offer.
            destination: AccountId = Destination,
            /// That offer's expiration (seconds since the Ripple epoch).
            expiration: u32 = Expiration,
        }
        list {}
    }

    /// The fields of an `NFTokenBurn`.
    NfTokenBurn(XrpNfTokenBurn) = 26, "NFTokenBurn" {
        req {
            /// The token.
            nftoken_id: [u8; 32] = NfTokenId,
        }
        opt {
            /// The token's owner, if not the sender.
            owner: AccountId = Owner,
        }
        list {}
    }

    /// The fields of an `NFTokenCreateOffer`.
    NfTokenCreateOffer(XrpNfTokenCreateOffer) = 27, "NFTokenCreateOffer" {
        req {
            /// The token.
            nftoken_id: [u8; 32] = NfTokenId,
            /// The price.
            amount: XrpAmount = Amount,
        }
        opt {
            /// The only account that may accept a sell offer.
            destination: AccountId = Destination,
            /// The token's owner (buy offers).
            owner: AccountId = Owner,
            /// When the offer expires (seconds since the Ripple epoch).
            expiration: u32 = Expiration,
        }
        list {}
    }

    /// The fields of an `NFTokenCancelOffer`.
    NfTokenCancelOffer(XrpNfTokenCancelOffer) = 28, "NFTokenCancelOffer" {
        req {
            /// The offers to cancel.
            nftoken_offers: Vec<[u8; 32]> = NfTokenOffers,
        }
        opt {}
        list {}
    }

    /// The fields of an `NFTokenAcceptOffer`.
    #[derive(Default)]
    NfTokenAcceptOffer(XrpNfTokenAcceptOffer) = 29, "NFTokenAcceptOffer" {
        req {}
        opt {
            /// A buy offer to accept.
            nftoken_buy_offer: [u8; 32] = NfTokenBuyOffer,
            /// A sell offer to accept.
            nftoken_sell_offer: [u8; 32] = NfTokenSellOffer,
            /// The broker's cut, when matching both.
            nftoken_broker_fee: XrpAmount = NfTokenBrokerFee,
        }
        list {}
    }

    /// The fields of an `AMMCreate`.
    AmmCreate(XrpAmmCreate) = 35, "AMMCreate" {
        req {
            /// The first asset deposited.
            amount: XrpAmount = Amount,
            /// The second asset deposited.
            amount2: XrpAmount = Amount2,
            /// The trading fee, in 1/100000 units (at most 1000).
            trading_fee: u16 = TradingFee,
        }
        opt {}
        list {}
    }

    /// The fields of an `AMMDeposit`.
    AmmDeposit(XrpAmmDeposit) = 36, "AMMDeposit" {
        req {
            /// The pool's first asset.
            asset: XrpIssue = Asset,
            /// The pool's second asset.
            asset2: XrpIssue = Asset2,
        }
        opt {
            /// The amount of one asset to deposit.
            amount: XrpAmount = Amount,
            /// The amount of the other asset to deposit.
            amount2: XrpAmount = Amount2,
            /// The most to pay per LP token.
            e_price: XrpAmount = EPrice,
            /// The LP tokens to receive.
            lp_token_out: XrpAmount = LpTokenOut,
            /// The trading fee, for a deposit into an empty pool.
            trading_fee: u16 = TradingFee,
        }
        list {}
    }

    /// The fields of an `AMMWithdraw`.
    AmmWithdraw(XrpAmmWithdraw) = 37, "AMMWithdraw" {
        req {
            /// The pool's first asset.
            asset: XrpIssue = Asset,
            /// The pool's second asset.
            asset2: XrpIssue = Asset2,
        }
        opt {
            /// The amount of one asset to withdraw.
            amount: XrpAmount = Amount,
            /// The amount of the other asset to withdraw.
            amount2: XrpAmount = Amount2,
            /// The least to receive per LP token.
            e_price: XrpAmount = EPrice,
            /// The LP tokens to return.
            lp_token_in: XrpAmount = LpTokenIn,
        }
        list {}
    }

    /// The fields of an `AMMVote`.
    AmmVote(XrpAmmVote) = 38, "AMMVote" {
        req {
            /// The pool's first asset.
            asset: XrpIssue = Asset,
            /// The pool's second asset.
            asset2: XrpIssue = Asset2,
            /// The proposed trading fee, in 1/100000 units.
            trading_fee: u16 = TradingFee,
        }
        opt {}
        list {}
    }

    /// The fields of an `AMMBid`.
    AmmBid(XrpAmmBid) = 39, "AMMBid" {
        req {
            /// The pool's first asset.
            asset: XrpIssue = Asset,
            /// The pool's second asset.
            asset2: XrpIssue = Asset2,
        }
        opt {
            /// The least to bid, in LP tokens.
            bid_min: XrpAmount = BidMin,
            /// The most to bid, in LP tokens.
            bid_max: XrpAmount = BidMax,
        }
        list {
            /// Other accounts that trade at the discounted fee (at most 4).
            auth_accounts: Vec<AccountId> = AuthAccounts,
        }
    }

    /// The fields of an `XChainCreateClaimID`: reserves a claim ID on the
    /// destination chain of a transfer.
    XChainCreateClaimId(XrpXChainCreateClaimId) = 41, "XChainCreateClaimID" {
        req {
            /// The bridge.
            xchain_bridge: XrpXChainBridge = XChainBridge,
            /// The reward paid to the witnesses.
            signature_reward: XrpAmount = SignatureReward,
            /// The account that will commit on the source chain.
            other_chain_source: AccountId = OtherChainSource,
        }
        opt {}
        list {}
    }

    /// The fields of an `XChainCommit`: locks or burns an amount on the
    /// source chain for a claim ID.
    XChainCommit(XrpXChainCommit) = 42, "XChainCommit" {
        req {
            /// The bridge.
            xchain_bridge: XrpXChainBridge = XChainBridge,
            /// The claim ID on the destination chain.
            xchain_claim_id: u64 = XChainClaimId,
            /// The amount to transfer.
            amount: XrpAmount = Amount,
        }
        opt {
            /// The account to receive the funds on the destination chain.
            other_chain_destination: AccountId = OtherChainDestination,
        }
        list {}
    }

    /// The fields of an `XChainClaim`: claims a committed transfer on the
    /// destination chain.
    XChainClaim(XrpXChainClaim) = 43, "XChainClaim" {
        req {
            /// The bridge.
            xchain_bridge: XrpXChainBridge = XChainBridge,
            /// The claim ID.
            xchain_claim_id: u64 = XChainClaimId,
            /// The account to receive the funds.
            destination: AccountId = Destination,
            /// The amount committed on the source chain.
            amount: XrpAmount = Amount,
        }
        opt {
            /// The destination tag.
            destination_tag: u32 = DestinationTag,
        }
        list {}
    }

    /// The fields of an `XChainAccountCreateCommit`: funds a new account on
    /// the destination chain.
    XChainAccountCreateCommit(XrpXChainAccountCreateCommit) = 44, "XChainAccountCreateCommit" {
        req {
            /// The bridge.
            xchain_bridge: XrpXChainBridge = XChainBridge,
            /// The account to create on the destination chain.
            destination: AccountId = Destination,
            /// The amount to transfer.
            amount: XrpAmount = Amount,
            /// The reward paid to the witnesses.
            signature_reward: XrpAmount = SignatureReward,
        }
        opt {}
        list {}
    }

    /// The fields of an `XChainAddClaimAttestation`: a witness's
    /// attestation of an `XChainCommit`. Its `Signature` (the witness's) is
    /// not covered by the transaction's signatures.
    XChainAddClaimAttestation(XrpXChainAddClaimAttestation) = 45, "XChainAddClaimAttestation" {
        req {
            /// The bridge.
            xchain_bridge: XrpXChainBridge = XChainBridge,
            /// The witness's signing account.
            attestation_signer_account: AccountId = AttestationSignerAccount,
            /// The witness's public key.
            public_key: Vec<u8> = PublicKey,
            /// The witness's signature of the attestation.
            signature: Vec<u8> = Signature,
            /// The account that committed on the source chain.
            other_chain_source: AccountId = OtherChainSource,
            /// The amount committed.
            amount: XrpAmount = Amount,
            /// The account to receive the witness's reward.
            attestation_reward_account: AccountId = AttestationRewardAccount,
            /// 1 if the commit was on the locking chain, else 0.
            was_locking_chain_send: u8 = WasLockingChainSend,
            /// The claim ID.
            xchain_claim_id: u64 = XChainClaimId,
        }
        opt {
            /// The account to receive the funds.
            destination: AccountId = Destination,
        }
        list {}
    }

    /// The fields of an `XChainAddAccountCreateAttestation`: a witness's
    /// attestation of an `XChainAccountCreateCommit`. Its `Signature` (the
    /// witness's) is not covered by the transaction's signatures.
    XChainAddAccountCreateAttestation(XrpXChainAddAccountCreateAttestation) = 46, "XChainAddAccountCreateAttestation" {
        req {
            /// The bridge.
            xchain_bridge: XrpXChainBridge = XChainBridge,
            /// The witness's signing account.
            attestation_signer_account: AccountId = AttestationSignerAccount,
            /// The witness's public key.
            public_key: Vec<u8> = PublicKey,
            /// The witness's signature of the attestation.
            signature: Vec<u8> = Signature,
            /// The account that committed on the source chain.
            other_chain_source: AccountId = OtherChainSource,
            /// The amount committed.
            amount: XrpAmount = Amount,
            /// The account to receive the witness's reward.
            attestation_reward_account: AccountId = AttestationRewardAccount,
            /// 1 if the commit was on the locking chain, else 0.
            was_locking_chain_send: u8 = WasLockingChainSend,
            /// The counter of account creations on the bridge.
            xchain_account_create_count: u64 = XChainAccountCreateCount,
            /// The account to create.
            destination: AccountId = Destination,
            /// The reward paid to the witnesses.
            signature_reward: XrpAmount = SignatureReward,
        }
        opt {}
        list {}
    }

    /// The fields of an `XChainModifyBridge`.
    XChainModifyBridge(XrpXChainModifyBridge) = 47, "XChainModifyBridge" {
        req {
            /// The bridge.
            xchain_bridge: XrpXChainBridge = XChainBridge,
        }
        opt {
            /// The new reward paid to the witnesses.
            signature_reward: XrpAmount = SignatureReward,
            /// The new least amount of an account creation.
            min_account_create_amount: XrpAmount = MinAccountCreateAmount,
        }
        list {}
    }

    /// The fields of an `XChainCreateBridge`.
    XChainCreateBridge(XrpXChainCreateBridge) = 48, "XChainCreateBridge" {
        req {
            /// The bridge.
            xchain_bridge: XrpXChainBridge = XChainBridge,
            /// The reward paid to the witnesses.
            signature_reward: XrpAmount = SignatureReward,
        }
        opt {
            /// The least amount of an account creation (none disables them).
            min_account_create_amount: XrpAmount = MinAccountCreateAmount,
        }
        list {}
    }

    /// The fields of an `MPTokenIssuanceCreate`.
    #[derive(Default)]
    MpTokenIssuanceCreate(XrpMpTokenIssuanceCreate) = 54, "MPTokenIssuanceCreate" {
        req {}
        opt {
            /// The power of ten of the display unit.
            asset_scale: u8 = AssetScale,
            /// The secondary-sale fee, in 1/100000 units.
            transfer_fee: u16 = TransferFee,
            /// The most there may ever be.
            maximum_amount: u64 = MaximumAmount,
            /// Arbitrary metadata.
            mptoken_metadata: Vec<u8> = MpTokenMetadata,
            /// The permissioned domain of holders.
            domain_id: [u8; 32] = DomainId,
        }
        list {}
    }

    /// The fields of an `MPTokenIssuanceDestroy`.
    MpTokenIssuanceDestroy(XrpMpTokenIssuanceDestroy) = 55, "MPTokenIssuanceDestroy" {
        req {
            /// The issuance.
            mptoken_issuance_id: [u8; 24] = MpTokenIssuanceId,
        }
        opt {}
        list {}
    }

    /// The fields of an `MPTokenIssuanceSet`.
    MpTokenIssuanceSet(XrpMpTokenIssuanceSet) = 56, "MPTokenIssuanceSet" {
        req {
            /// The issuance.
            mptoken_issuance_id: [u8; 24] = MpTokenIssuanceId,
        }
        opt {
            /// The holder to lock or unlock, if not all.
            holder: AccountId = Holder,
            /// The permissioned domain of holders.
            domain_id: [u8; 32] = DomainId,
            /// New metadata (mutable issuances).
            mptoken_metadata: Vec<u8> = MpTokenMetadata,
            /// A new transfer fee (mutable issuances).
            transfer_fee: u16 = TransferFee,
        }
        list {}
    }

    /// The fields of an `MPTokenAuthorize`.
    MpTokenAuthorize(XrpMpTokenAuthorize) = 57, "MPTokenAuthorize" {
        req {
            /// The issuance.
            mptoken_issuance_id: [u8; 24] = MpTokenIssuanceId,
        }
        opt {
            /// The holder (when the issuer authorizes one).
            holder: AccountId = Holder,
        }
        list {}
    }
}
