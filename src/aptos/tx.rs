//! Aptos transactions in BCS: `RawTransaction`, its multi-agent and
//! fee-payer forms, and `SignedTransaction`, as `aptos-core` defines them in
//! `types/src/transaction/` (at commit
//! `eb7a1a5cad402d63595cbab7b8713a93530baaef`).
//!
//! A [`RawTransaction`] holds the sender, its sequence number, the
//! [`TransactionPayload`], the gas limit and price, an expiration time and
//! the chain id. The payload is an [`EntryFunction`] (a module, a function,
//! type arguments and BCS-encoded arguments), a [`Script`], a [`Multisig`]
//! account execution, or a versioned [`TransactionPayloadInner`] that also
//! carries the replay-protection nonce of orderless transactions
//! ([`TransactionPayload::orderless`]). [`EntryFunction::apt_transfer`],
//! [`EntryFunction::fungible_asset_transfer`] and
//! [`EntryFunction::coin_transfer`] build the usual transfers.
//!
//! Signing it alone gives a [`SignedTransaction`] with an ed25519
//! [`TransactionAuthenticator`], whose [`hash`](SignedTransaction::hash)
//! is the transaction hash. Multi-agent and fee-payer (sponsored)
//! transactions are signed through their [`RawTransactionWithData`]
//! ([`RawTransaction::multi_agent`], [`RawTransaction::fee_payer`]), each
//! signer giving an [`AccountAuthenticator`];
//! [`SignedTransaction::verify`] checks every signature as the chain does.
//!
//! Module bundles and encrypted payloads fail to decode with
//! [`Error::UnsupportedTxType`]. Decoding is strict (see
//! [`bcs`](crate::bcs)), so a decoded transaction re-encodes to the same
//! bytes.
//!
//! ```
//! use outscript::aptos::{AccountAddress, MAINNET_CHAIN_ID, PrivateKey, tx::*};
//!
//! let key = PrivateKey::new([5; 32]);
//! let to: AccountAddress = "0x3c5109e7507a425092d068249e80a666a26e854938c55b12ea7f518f5b224daf"
//!     .parse()
//!     .unwrap();
//! // 0.01 APT (10^6 octas)
//! let payload = EntryFunction::apt_transfer(to, 1_000_000);
//! let raw = RawTransaction::new(key.address(), 0, payload.into(), 2000, 100, 1_900_000_000, MAINNET_CHAIN_ID);
//! let signed = raw.sign(&key);
//! assert!(signed.verify().is_ok());
//! let bytes = signed.to_bcs();
//! assert_eq!(SignedTransaction::from_bcs(&bytes).unwrap(), signed);
//! println!("0x{}", hex_of(&signed.hash()));
//!
//! // a sponsored transfer: the sender signs with a zero fee payer, the fee
//! // payer with its address
//! let fee_payer = PrivateKey::new([6; 32]);
//! let raw = RawTransaction::new(key.address(), 1, EntryFunction::apt_transfer(to, 5).into(), 2000, 100, 1_900_000_000, MAINNET_CHAIN_ID);
//! let sender = key.authenticator(&raw.clone().fee_payer(vec![], AccountAddress::ZERO).signing_message());
//! let fee_payer_signer = fee_payer.authenticator(&raw.clone().fee_payer(vec![], fee_payer.address()).signing_message());
//! let signed = SignedTransaction::new(raw, TransactionAuthenticator::FeePayer {
//!     sender,
//!     secondary_signer_addresses: vec![],
//!     secondary_signers: vec![],
//!     fee_payer_address: fee_payer.address(),
//!     fee_payer_signer,
//! });
//! assert!(signed.verify().is_ok());
//! # fn hex_of(b: &[u8]) -> String { b.iter().map(|b| format!("{b:02x}")).collect() }
//! ```

/// The BCS codec trait, for `to_bcs` and `from_bcs`.
pub use crate::bcs::{Bcs, TypeTag};
use crate::bcs::{Encoder, Reader, StructTag, decode_identifier, is_valid_identifier};
use crate::prelude::*;

pub use super::auth::{
    AbstractAuthenticationData, AbstractAuthenticator, AccountAuthenticator, AnyPublicKey,
    AnySignature, MultiEd25519PublicKey, MultiEd25519Signature, MultiKey, MultiKeyAuthenticator,
    TransactionAuthenticator, WebAuthnSignature,
};
use super::{AccountAddress, PrivateKey};
pub use crate::Error;

/// A module: its account address and name.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct ModuleId {
    /// The account publishing the module.
    pub address: AccountAddress,
    /// The module name.
    pub name: String,
}

impl ModuleId {
    /// A module id; fails with [`Error::InvalidData`] unless `name` is a
    /// Move identifier.
    pub fn new(address: AccountAddress, name: &str) -> Result<Self, Error> {
        if !is_valid_identifier(name) {
            return Err(Error::InvalidData);
        }
        Ok(ModuleId {
            address,
            name: name.into(),
        })
    }
}

impl Bcs for ModuleId {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.address.encode(e);
        e.put_str(&self.name);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(ModuleId {
            address: AccountAddress::decode(r)?,
            name: decode_identifier(r)?,
        })
    }
}

/// A call to an entry function.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct EntryFunction {
    /// The module.
    pub module: ModuleId,
    /// The function name.
    pub function: String,
    /// The type arguments.
    pub ty_args: Vec<TypeTag>,
    /// The arguments, each the BCS of its value (an `address` is its 32
    /// bytes, a `u64` its 8 little-endian bytes, an `Object<T>` its
    /// address).
    pub args: Vec<Vec<u8>>,
}

impl EntryFunction {
    /// An entry function call; fails with [`Error::InvalidData`] unless
    /// `module` and `function` are Move identifiers.
    pub fn new(
        address: AccountAddress,
        module: &str,
        function: &str,
        ty_args: Vec<TypeTag>,
        args: Vec<Vec<u8>>,
    ) -> Result<Self, Error> {
        if !is_valid_identifier(function) {
            return Err(Error::InvalidData);
        }
        Ok(EntryFunction {
            module: ModuleId::new(address, module)?,
            function: function.into(),
            ty_args,
            args,
        })
    }

    fn framework(module: &str, function: &str, ty_args: Vec<TypeTag>, args: Vec<Vec<u8>>) -> Self {
        Self::new(AccountAddress::ONE, module, function, ty_args, args).expect("valid identifiers")
    }

    /// `0x1::aptos_account::transfer(to, amount)`: sends `amount` octas of
    /// APT, creating the recipient's account if needed.
    pub fn apt_transfer(to: AccountAddress, amount: u64) -> Self {
        Self::framework(
            "aptos_account",
            "transfer",
            vec![],
            vec![to.to_bcs(), amount.to_bcs()],
        )
    }

    /// `0x1::primary_fungible_store::transfer<0x1::fungible_asset::Metadata>(
    /// metadata, to, amount)`: sends a fungible asset (USDC and the other
    /// FA tokens), named by the address of its metadata object, between
    /// primary stores.
    pub fn fungible_asset_transfer(
        metadata: AccountAddress,
        to: AccountAddress,
        amount: u64,
    ) -> Self {
        let metadata_type =
            StructTag::new(AccountAddress::ONE.0, "fungible_asset", "Metadata", vec![])
                .expect("valid identifiers");
        Self::framework(
            "primary_fungible_store",
            "transfer",
            vec![metadata_type.into()],
            vec![metadata.to_bcs(), to.to_bcs(), amount.to_bcs()],
        )
    }

    /// `0x1::coin::transfer<CoinType>(to, amount)`: sends a legacy coin
    /// (such as `0x1::aptos_coin::AptosCoin`) to an existing account.
    pub fn coin_transfer(coin_type: TypeTag, to: AccountAddress, amount: u64) -> Self {
        Self::framework(
            "coin",
            "transfer",
            vec![coin_type],
            vec![to.to_bcs(), amount.to_bcs()],
        )
    }

    /// `0x1::aptos_account::transfer_coins<CoinType>(to, amount)`: like
    /// [`coin_transfer`](Self::coin_transfer), creating the recipient's
    /// account if needed.
    pub fn transfer_coins(coin_type: TypeTag, to: AccountAddress, amount: u64) -> Self {
        Self::framework(
            "aptos_account",
            "transfer_coins",
            vec![coin_type],
            vec![to.to_bcs(), amount.to_bcs()],
        )
    }
}

impl Bcs for EntryFunction {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.module.encode(e);
        e.put_str(&self.function);
        self.ty_args.encode(e);
        e.put_len(self.args.len());
        for a in &self.args {
            e.put_bytes(a);
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(EntryFunction {
            module: ModuleId::decode(r)?,
            function: decode_identifier(r)?,
            ty_args: Vec::decode(r)?,
            args: r.vec(|r| Ok(r.bytes()?.to_vec()))?,
        })
    }
}

/// An argument of a script.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum TransactionArgument {
    /// A `u8` (variant 0).
    U8(u8),
    /// A `u64` (variant 1).
    U64(u64),
    /// A `u128` (variant 2).
    U128(u128),
    /// An `address` (variant 3).
    Address(AccountAddress),
    /// A `vector<u8>` (variant 4).
    U8Vector(Vec<u8>),
    /// A `bool` (variant 5).
    Bool(bool),
    /// A `u16` (variant 6).
    U16(u16),
    /// A `u32` (variant 7).
    U32(u32),
    /// A `u256`, as its 32 little-endian bytes (variant 8).
    U256([u8; 32]),
    /// Any value, as its BCS (variant 9).
    Serialized(Vec<u8>),
    /// An `i8` (variant 10).
    I8(i8),
    /// An `i16` (variant 11).
    I16(i16),
    /// An `i32` (variant 12).
    I32(i32),
    /// An `i64` (variant 13).
    I64(i64),
    /// An `i128` (variant 14).
    I128(i128),
    /// An `i256`, as its 32 little-endian two's-complement bytes (variant
    /// 15).
    I256([u8; 32]),
}

impl Bcs for TransactionArgument {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        use TransactionArgument::*;
        match self {
            U8(v) => {
                e.put_variant(0);
                e.put_u8(*v);
            }
            U64(v) => {
                e.put_variant(1);
                e.put_u64(*v);
            }
            U128(v) => {
                e.put_variant(2);
                e.put_u128(*v);
            }
            Address(a) => {
                e.put_variant(3);
                a.encode(e);
            }
            U8Vector(v) => {
                e.put_variant(4);
                e.put_bytes(v);
            }
            Bool(v) => {
                e.put_variant(5);
                e.put_bool(*v);
            }
            U16(v) => {
                e.put_variant(6);
                e.put_u16(*v);
            }
            U32(v) => {
                e.put_variant(7);
                e.put_u32(*v);
            }
            U256(v) => {
                e.put_variant(8);
                e.put(v);
            }
            Serialized(v) => {
                e.put_variant(9);
                e.put_bytes(v);
            }
            I8(v) => {
                e.put_variant(10);
                e.put(&v.to_le_bytes());
            }
            I16(v) => {
                e.put_variant(11);
                e.put(&v.to_le_bytes());
            }
            I32(v) => {
                e.put_variant(12);
                e.put(&v.to_le_bytes());
            }
            I64(v) => {
                e.put_variant(13);
                e.put(&v.to_le_bytes());
            }
            I128(v) => {
                e.put_variant(14);
                e.put(&v.to_le_bytes());
            }
            I256(v) => {
                e.put_variant(15);
                e.put(v);
            }
        }
    }

    /// Fails with [`Error::UnsupportedField`] for an unknown variant.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        use TransactionArgument::*;
        Ok(match r.variant()? {
            0 => U8(r.u8()?),
            1 => U64(r.u64()?),
            2 => U128(r.u128()?),
            3 => Address(AccountAddress::decode(r)?),
            4 => U8Vector(r.bytes()?.to_vec()),
            5 => Bool(r.bool()?),
            6 => U16(r.u16()?),
            7 => U32(r.u32()?),
            8 => U256(r.fixed()?),
            9 => Serialized(r.bytes()?.to_vec()),
            10 => I8(i8::from_le_bytes(r.fixed()?)),
            11 => I16(i16::from_le_bytes(r.fixed()?)),
            12 => I32(i32::from_le_bytes(r.fixed()?)),
            13 => I64(i64::from_le_bytes(r.fixed()?)),
            14 => I128(i128::from_le_bytes(r.fixed()?)),
            15 => I256(r.fixed()?),
            _ => return Err(Error::UnsupportedField),
        })
    }
}

/// A Move script: its bytecode, type arguments and arguments.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Script {
    /// The compiled script.
    pub code: Vec<u8>,
    /// The type arguments.
    pub ty_args: Vec<TypeTag>,
    /// The arguments.
    pub args: Vec<TransactionArgument>,
}

impl Script {
    /// A script.
    pub fn new(code: Vec<u8>, ty_args: Vec<TypeTag>, args: Vec<TransactionArgument>) -> Self {
        Script {
            code,
            ty_args,
            args,
        }
    }
}

impl Bcs for Script {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put_bytes(&self.code);
        self.ty_args.encode(e);
        self.args.encode(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Script {
            code: r.bytes()?.to_vec(),
            ty_args: Vec::decode(r)?,
            args: Vec::decode(r)?,
        })
    }
}

/// What a multisig-account transaction runs.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum MultisigTransactionPayload {
    /// An entry function call (variant 0).
    EntryFunction(EntryFunction),
    /// A script (variant 1).
    Script(Script),
}

impl Bcs for MultisigTransactionPayload {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            MultisigTransactionPayload::EntryFunction(f) => {
                e.put_variant(0);
                f.encode(e);
            }
            MultisigTransactionPayload::Script(s) => {
                e.put_variant(1);
                s.encode(e);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.variant()? {
            0 => Ok(MultisigTransactionPayload::EntryFunction(
                EntryFunction::decode(r)?,
            )),
            1 => Ok(MultisigTransactionPayload::Script(Script::decode(r)?)),
            _ => Err(Error::UnsupportedTxType),
        }
    }
}

/// The execution of a transaction of an on-chain multisig account (the
/// `0x1::multisig_account` module); its owner sends it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Multisig {
    /// The multisig account.
    pub multisig_address: AccountAddress,
    /// What it runs, unless already stored on chain (only its hash then).
    pub transaction_payload: Option<MultisigTransactionPayload>,
}

impl Multisig {
    /// A multisig execution.
    pub fn new(
        multisig_address: AccountAddress,
        transaction_payload: Option<MultisigTransactionPayload>,
    ) -> Self {
        Multisig {
            multisig_address,
            transaction_payload,
        }
    }
}

impl Bcs for Multisig {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.multisig_address.encode(e);
        self.transaction_payload.encode(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Multisig {
            multisig_address: AccountAddress::decode(r)?,
            transaction_payload: Option::decode(r)?,
        })
    }
}

/// What a versioned payload executes.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TransactionExecutable {
    /// A script (variant 0).
    Script(Script),
    /// An entry function call (variant 1).
    EntryFunction(EntryFunction),
    /// Nothing (variant 2): a multisig vote on a payload stored on chain.
    Empty,
    /// An encrypted payload (variant 3), whose ciphertext the transaction
    /// carries elsewhere.
    Encrypted,
}

impl Bcs for TransactionExecutable {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            TransactionExecutable::Script(s) => {
                e.put_variant(0);
                s.encode(e);
            }
            TransactionExecutable::EntryFunction(f) => {
                e.put_variant(1);
                f.encode(e);
            }
            TransactionExecutable::Empty => e.put_variant(2),
            TransactionExecutable::Encrypted => e.put_variant(3),
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => TransactionExecutable::Script(Script::decode(r)?),
            1 => TransactionExecutable::EntryFunction(EntryFunction::decode(r)?),
            2 => TransactionExecutable::Empty,
            3 => TransactionExecutable::Encrypted,
            _ => return Err(Error::UnsupportedTxType),
        })
    }
}

/// The gas-limit multipliers a staking fee payer asks for.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum RequestedMultipliers {
    /// Variant 0.
    V1 {
        /// The execution limit multiplier, in percent.
        execution_multiplier_percent: u64,
        /// The I/O limit multiplier, in percent.
        io_multiplier_percent: u64,
    },
}

impl Bcs for RequestedMultipliers {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            RequestedMultipliers::V1 {
                execution_multiplier_percent,
                io_multiplier_percent,
            } => {
                e.put_variant(0);
                e.put_u64(*execution_multiplier_percent);
                e.put_u64(*io_multiplier_percent);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.variant()? {
            0 => Ok(RequestedMultipliers::V1 {
                execution_multiplier_percent: r.u64()?,
                io_multiplier_percent: r.u64()?,
            }),
            _ => Err(Error::UnsupportedField),
        }
    }
}

/// A request for higher transaction limits, backed by the fee payer's
/// stake.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum UserTxnLimitsRequest {
    /// The fee payer owns a stake pool (variant 0).
    StakePoolOwner {
        /// The multipliers.
        multipliers: RequestedMultipliers,
    },
    /// The fee payer is the delegated voter of a stake pool (variant 1).
    DelegatedVoter {
        /// The pool.
        pool_address: AccountAddress,
        /// The multipliers.
        multipliers: RequestedMultipliers,
    },
    /// The fee payer delegates to a delegation pool (variant 2).
    DelegationPoolDelegator {
        /// The pool.
        pool_address: AccountAddress,
        /// The multipliers.
        multipliers: RequestedMultipliers,
    },
}

impl Bcs for UserTxnLimitsRequest {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            UserTxnLimitsRequest::StakePoolOwner { multipliers } => {
                e.put_variant(0);
                multipliers.encode(e);
            }
            UserTxnLimitsRequest::DelegatedVoter {
                pool_address,
                multipliers,
            } => {
                e.put_variant(1);
                pool_address.encode(e);
                multipliers.encode(e);
            }
            UserTxnLimitsRequest::DelegationPoolDelegator {
                pool_address,
                multipliers,
            } => {
                e.put_variant(2);
                pool_address.encode(e);
                multipliers.encode(e);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => UserTxnLimitsRequest::StakePoolOwner {
                multipliers: RequestedMultipliers::decode(r)?,
            },
            1 => UserTxnLimitsRequest::DelegatedVoter {
                pool_address: AccountAddress::decode(r)?,
                multipliers: RequestedMultipliers::decode(r)?,
            },
            2 => UserTxnLimitsRequest::DelegationPoolDelegator {
                pool_address: AccountAddress::decode(r)?,
                multipliers: RequestedMultipliers::decode(r)?,
            },
            _ => return Err(Error::UnsupportedField),
        })
    }
}

/// The options of a versioned payload.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum TransactionExtraConfig {
    /// Variant 0.
    V1 {
        /// The multisig account executing the payload, if any.
        multisig_address: Option<AccountAddress>,
        /// The nonce of an orderless transaction (replay protection without
        /// the sequence number), or `None` for a sequenced one.
        replay_protection_nonce: Option<u64>,
    },
    /// Variant 1.
    V2 {
        /// The multisig account executing the payload, if any.
        multisig_address: Option<AccountAddress>,
        /// The nonce of an orderless transaction, or `None`.
        replay_protection_nonce: Option<u64>,
        /// A request for higher limits, backed by the fee payer's stake.
        txn_limits_request: Option<UserTxnLimitsRequest>,
    },
}

impl TransactionExtraConfig {
    /// The multisig account, if any.
    pub fn multisig_address(&self) -> Option<AccountAddress> {
        match self {
            TransactionExtraConfig::V1 {
                multisig_address, ..
            }
            | TransactionExtraConfig::V2 {
                multisig_address, ..
            } => *multisig_address,
        }
    }

    /// The replay-protection nonce of an orderless transaction.
    pub fn replay_protection_nonce(&self) -> Option<u64> {
        match self {
            TransactionExtraConfig::V1 {
                replay_protection_nonce,
                ..
            }
            | TransactionExtraConfig::V2 {
                replay_protection_nonce,
                ..
            } => *replay_protection_nonce,
        }
    }
}

impl Bcs for TransactionExtraConfig {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            TransactionExtraConfig::V1 {
                multisig_address,
                replay_protection_nonce,
            } => {
                e.put_variant(0);
                multisig_address.encode(e);
                replay_protection_nonce.encode(e);
            }
            TransactionExtraConfig::V2 {
                multisig_address,
                replay_protection_nonce,
                txn_limits_request,
            } => {
                e.put_variant(1);
                multisig_address.encode(e);
                replay_protection_nonce.encode(e);
                txn_limits_request.encode(e);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => TransactionExtraConfig::V1 {
                multisig_address: Option::decode(r)?,
                replay_protection_nonce: Option::decode(r)?,
            },
            1 => TransactionExtraConfig::V2 {
                multisig_address: Option::decode(r)?,
                replay_protection_nonce: Option::decode(r)?,
                txn_limits_request: Option::decode(r)?,
            },
            _ => return Err(Error::UnsupportedField),
        })
    }
}

/// A versioned payload (`TransactionPayloadInner`).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TransactionPayloadInner {
    /// Variant 0.
    V1 {
        /// What it runs.
        executable: TransactionExecutable,
        /// Its options (multisig account, orderless nonce).
        extra_config: TransactionExtraConfig,
    },
}

/// What a transaction runs.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TransactionPayload {
    /// A script (variant 0).
    Script(Script),
    /// An entry function call (variant 2).
    EntryFunction(EntryFunction),
    /// The execution of a multisig account's transaction (variant 3).
    Multisig(Multisig),
    /// A versioned payload (variant 4), as orderless transactions use.
    Payload(TransactionPayloadInner),
}

impl TransactionPayload {
    /// An orderless payload: a versioned payload whose replay protection
    /// is `nonce` (unique per sender until the transaction expires)
    /// instead of the sender's sequence number, which the chain then
    /// ignores.
    pub fn orderless(executable: TransactionExecutable, nonce: u64) -> Self {
        TransactionPayload::Payload(TransactionPayloadInner::V1 {
            executable,
            extra_config: TransactionExtraConfig::V1 {
                multisig_address: None,
                replay_protection_nonce: Some(nonce),
            },
        })
    }

    /// The replay-protection nonce, for an orderless transaction.
    pub fn replay_protection_nonce(&self) -> Option<u64> {
        match self {
            TransactionPayload::Payload(TransactionPayloadInner::V1 { extra_config, .. }) => {
                extra_config.replay_protection_nonce()
            }
            _ => None,
        }
    }
}

impl From<EntryFunction> for TransactionPayload {
    fn from(f: EntryFunction) -> Self {
        TransactionPayload::EntryFunction(f)
    }
}

impl From<Script> for TransactionPayload {
    fn from(s: Script) -> Self {
        TransactionPayload::Script(s)
    }
}

impl From<Multisig> for TransactionPayload {
    fn from(m: Multisig) -> Self {
        TransactionPayload::Multisig(m)
    }
}

impl Bcs for TransactionPayload {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            TransactionPayload::Script(s) => {
                e.put_variant(0);
                s.encode(e);
            }
            TransactionPayload::EntryFunction(f) => {
                e.put_variant(2);
                f.encode(e);
            }
            TransactionPayload::Multisig(m) => {
                e.put_variant(3);
                m.encode(e);
            }
            TransactionPayload::Payload(TransactionPayloadInner::V1 {
                executable,
                extra_config,
            }) => {
                e.put_variant(4);
                e.put_variant(0);
                executable.encode(e);
                extra_config.encode(e);
            }
        }
    }

    /// Fails with [`Error::UnsupportedTxType`] for a module bundle
    /// (deprecated), an encrypted payload or an unknown variant.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => TransactionPayload::Script(Script::decode(r)?),
            2 => TransactionPayload::EntryFunction(EntryFunction::decode(r)?),
            3 => TransactionPayload::Multisig(Multisig::decode(r)?),
            4 => match r.variant()? {
                0 => TransactionPayload::Payload(TransactionPayloadInner::V1 {
                    executable: TransactionExecutable::decode(r)?,
                    extra_config: TransactionExtraConfig::decode(r)?,
                }),
                _ => return Err(Error::UnsupportedTxType),
            },
            _ => return Err(Error::UnsupportedTxType),
        })
    }
}

/// A transaction to sign.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct RawTransaction {
    /// The sender.
    pub sender: AccountAddress,
    /// The sender's sequence number.
    pub sequence_number: u64,
    /// What the transaction runs.
    pub payload: TransactionPayload,
    /// The most gas units it may use.
    pub max_gas_amount: u64,
    /// The price of a gas unit, in octas.
    pub gas_unit_price: u64,
    /// When it expires, in seconds since the Unix epoch.
    pub expiration_timestamp_secs: u64,
    /// The chain id ([`MAINNET_CHAIN_ID`](super::MAINNET_CHAIN_ID) is 1).
    pub chain_id: u8,
}

impl RawTransaction {
    /// A raw transaction.
    pub fn new(
        sender: AccountAddress,
        sequence_number: u64,
        payload: TransactionPayload,
        max_gas_amount: u64,
        gas_unit_price: u64,
        expiration_timestamp_secs: u64,
        chain_id: u8,
    ) -> Self {
        RawTransaction {
            sender,
            sequence_number,
            payload,
            max_gas_amount,
            gas_unit_price,
            expiration_timestamp_secs,
            chain_id,
        }
    }

    /// The signing message: `SHA3-256("APTOS::RawTransaction") || bcs`.
    pub fn signing_message(&self) -> Vec<u8> {
        super::signing_message(&self.to_bcs())
    }

    /// The multi-agent form, for the sender and secondary signers to sign
    /// (then [`TransactionAuthenticator::MultiAgent`]).
    pub fn multi_agent(
        self,
        secondary_signer_addresses: Vec<AccountAddress>,
    ) -> RawTransactionWithData {
        RawTransactionWithData::MultiAgent {
            raw_txn: self,
            secondary_signer_addresses,
        }
    }

    /// The fee-payer form, for every signer to sign (then
    /// [`TransactionAuthenticator::FeePayer`]). The sender and secondary
    /// signers may sign it with [`AccountAddress::ZERO`] as the fee payer,
    /// before one is chosen; the fee payer signs it with its own address.
    pub fn fee_payer(
        self,
        secondary_signer_addresses: Vec<AccountAddress>,
        fee_payer_address: AccountAddress,
    ) -> RawTransactionWithData {
        RawTransactionWithData::MultiAgentWithFeePayer {
            raw_txn: self,
            secondary_signer_addresses,
            fee_payer_address,
        }
    }

    /// Signs the transaction with an ed25519 key.
    pub fn sign(self, key: &PrivateKey) -> SignedTransaction {
        let signature = key.sign(&self.signing_message());
        SignedTransaction::new(
            self,
            TransactionAuthenticator::Ed25519 {
                public_key: key.public_key(),
                signature,
            },
        )
    }
}

impl Bcs for RawTransaction {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.sender.encode(e);
        e.put_u64(self.sequence_number);
        self.payload.encode(e);
        e.put_u64(self.max_gas_amount);
        e.put_u64(self.gas_unit_price);
        e.put_u64(self.expiration_timestamp_secs);
        e.put_u8(self.chain_id);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(RawTransaction {
            sender: AccountAddress::decode(r)?,
            sequence_number: r.u64()?,
            payload: TransactionPayload::decode(r)?,
            max_gas_amount: r.u64()?,
            gas_unit_price: r.u64()?,
            expiration_timestamp_secs: r.u64()?,
            chain_id: r.u8()?,
        })
    }
}

impl PrivateKey {
    /// An ed25519 account authenticator: the signature of `message` (a
    /// signing message) with the public key.
    pub fn authenticator(&self, message: &[u8]) -> AccountAuthenticator {
        AccountAuthenticator::Ed25519 {
            public_key: self.public_key(),
            signature: self.sign(message),
        }
    }

    /// A `SingleKey` account authenticator, for an account whose address
    /// is [`AccountAddress::from_single_key_ed25519`].
    pub fn single_key_authenticator(&self, message: &[u8]) -> AccountAuthenticator {
        AccountAuthenticator::SingleKey {
            public_key: AnyPublicKey::Ed25519(self.public_key()),
            signature: AnySignature::Ed25519(self.sign(message)),
        }
    }
}

/// A transaction with its other signers, as multi-agent and fee-payer
/// signers sign it: the signing message is
/// `SHA3-256("APTOS::RawTransactionWithData") || bcs`.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum RawTransactionWithData {
    /// A multi-agent transaction (variant 0).
    MultiAgent {
        /// The transaction.
        raw_txn: RawTransaction,
        /// The secondary signers' addresses.
        secondary_signer_addresses: Vec<AccountAddress>,
    },
    /// A fee-payer transaction (variant 1).
    MultiAgentWithFeePayer {
        /// The transaction.
        raw_txn: RawTransaction,
        /// The secondary signers' addresses.
        secondary_signer_addresses: Vec<AccountAddress>,
        /// The fee payer, or [`AccountAddress::ZERO`] when the sender and
        /// secondary signers sign before the fee payer is known.
        fee_payer_address: AccountAddress,
    },
}

impl RawTransactionWithData {
    /// The signing message: `SHA3-256("APTOS::RawTransactionWithData") ||
    /// bcs`.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut m = super::raw_transaction_with_data_prefix().to_vec();
        self.encode(&mut m);
        m
    }
}

impl Bcs for RawTransactionWithData {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            RawTransactionWithData::MultiAgent {
                raw_txn,
                secondary_signer_addresses,
            } => {
                e.put_variant(0);
                raw_txn.encode(e);
                secondary_signer_addresses.encode(e);
            }
            RawTransactionWithData::MultiAgentWithFeePayer {
                raw_txn,
                secondary_signer_addresses,
                fee_payer_address,
            } => {
                e.put_variant(1);
                raw_txn.encode(e);
                secondary_signer_addresses.encode(e);
                fee_payer_address.encode(e);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => RawTransactionWithData::MultiAgent {
                raw_txn: RawTransaction::decode(r)?,
                secondary_signer_addresses: Vec::decode(r)?,
            },
            1 => RawTransactionWithData::MultiAgentWithFeePayer {
                raw_txn: RawTransaction::decode(r)?,
                secondary_signer_addresses: Vec::decode(r)?,
                fee_payer_address: AccountAddress::decode(r)?,
            },
            _ => return Err(Error::UnsupportedTxType),
        })
    }
}

/// A signed transaction, as `POST /v1/transactions` takes it in BCS
/// (`Content-Type: application/x.aptos.signed_transaction+bcs`).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct SignedTransaction {
    /// The transaction.
    pub raw_txn: RawTransaction,
    /// Its authenticator.
    pub authenticator: TransactionAuthenticator,
}

impl SignedTransaction {
    /// A signed transaction.
    pub fn new(raw_txn: RawTransaction, authenticator: TransactionAuthenticator) -> Self {
        SignedTransaction {
            raw_txn,
            authenticator,
        }
    }

    /// The transaction hash.
    pub fn hash(&self) -> [u8; 32] {
        super::transaction_hash(&self.to_bcs())
    }

    /// Verifies every signature as the chain does: over the raw
    /// transaction's signing message for a single signer, and over the
    /// `RawTransactionWithData` for multi-agent and fee-payer transactions
    /// (where the sender and secondary signers may have signed with a zero
    /// fee-payer address). The keys are not checked against the accounts,
    /// whose keys may have been rotated.
    ///
    /// Fails with [`Error::TooLarge`] if the sender and secondary signers
    /// exceed [`MAX_TRANSACTION_SIGNATURES`](super::auth::MAX_TRANSACTION_SIGNATURES),
    /// with [`Error::InvalidSignature`] for a bad signature, with
    /// [`Error::InvalidData`] if the secondary signers and their addresses
    /// differ in number, and otherwise as [`AccountAuthenticator::verify`]
    /// does (keyless signatures need the chain's keyless state:
    /// [`verify_keyless`](Self::verify_keyless)).
    pub fn verify(&self) -> Result<(), Error> {
        self.verify_ctx(None)
    }

    /// [`verify`](Self::verify), with keyless signatures verified against
    /// the chain's keyless state (see
    /// [`KeylessSignature::verify`](super::keyless::KeylessSignature::verify)),
    /// and no more of them than the configuration allows
    /// ([`Error::InvalidSignature`] otherwise).
    pub fn verify_keyless(
        &self,
        keyless: &super::keyless::KeylessVerifier<'_>,
    ) -> Result<(), Error> {
        let count = self.authenticator.keyless_count();
        if count > usize::from(keyless.config.max_signatures_per_txn) {
            return Err(Error::InvalidSignature);
        }
        self.verify_ctx(Some(keyless))
    }

    fn verify_ctx(
        &self,
        keyless: Option<&super::keyless::KeylessVerifier<'_>>,
    ) -> Result<(), Error> {
        if self.authenticator.signature_count() > super::auth::MAX_TRANSACTION_SIGNATURES {
            return Err(Error::TooLarge);
        }
        let raw = &self.raw_txn;
        match &self.authenticator {
            TransactionAuthenticator::Ed25519 { .. }
            | TransactionAuthenticator::MultiEd25519 { .. }
            | TransactionAuthenticator::SingleSender(_) => self
                .authenticator
                .sender()
                .verify_ctx(&raw.signing_message(), keyless),
            TransactionAuthenticator::MultiAgent {
                sender,
                secondary_signer_addresses,
                secondary_signers,
            } => {
                if secondary_signers.len() != secondary_signer_addresses.len() {
                    return Err(Error::InvalidData);
                }
                let message = RawTransactionWithData::MultiAgent {
                    raw_txn: raw.clone(),
                    secondary_signer_addresses: secondary_signer_addresses.clone(),
                }
                .signing_message();
                sender.verify_ctx(&message, keyless)?;
                secondary_signers
                    .iter()
                    .try_for_each(|s| s.verify_ctx(&message, keyless))
            }
            TransactionAuthenticator::FeePayer {
                sender,
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_address,
                fee_payer_signer,
            } => {
                if secondary_signers.len() != secondary_signer_addresses.len() {
                    return Err(Error::InvalidData);
                }
                let message = |fee_payer_address| {
                    RawTransactionWithData::MultiAgentWithFeePayer {
                        raw_txn: raw.clone(),
                        secondary_signer_addresses: secondary_signer_addresses.clone(),
                        fee_payer_address,
                    }
                    .signing_message()
                };
                let with_zero = message(AccountAddress::ZERO);
                let with_fee_payer = message(*fee_payer_address);
                for s in core::iter::once(sender).chain(secondary_signers) {
                    if s.verify_ctx(&with_zero, keyless).is_err() {
                        s.verify_ctx(&with_fee_payer, keyless)?;
                    }
                }
                fee_payer_signer.verify_ctx(&with_fee_payer, keyless)
            }
        }
    }
}

impl Bcs for SignedTransaction {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.raw_txn.encode(e);
        self.authenticator.encode(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(SignedTransaction {
            raw_txn: RawTransaction::decode(r)?,
            authenticator: TransactionAuthenticator::decode(r)?,
        })
    }
}
