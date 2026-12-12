//! Aptos transactions in BCS: `RawTransaction` with an entry-function
//! payload, and `SignedTransaction`.
//!
//! A [`RawTransaction`] holds the sender, its sequence number, the
//! [`TransactionPayload`] (an [`EntryFunction`]: a module, a function, type
//! arguments and BCS-encoded arguments), the gas limit and price, an
//! expiration time and the chain id. [`EntryFunction::apt_transfer`],
//! [`EntryFunction::fungible_asset_transfer`] and
//! [`EntryFunction::coin_transfer`] build the usual transfers. Signing it
//! gives a [`SignedTransaction`] with an ed25519
//! [`TransactionAuthenticator`], whose [`hash`](SignedTransaction::hash)
//! is the transaction hash.
//!
//! Scripts, multisig payloads, orderless (nonce) payloads and the other
//! authenticators (multi-agent, fee payer, multi-key, keyless) fail to
//! decode with [`Error::UnsupportedTxType`] or [`Error::UnsupportedField`].
//! Decoding is strict (see [`bcs`](crate::bcs)), so a decoded transaction
//! re-encodes to the same bytes.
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
//! assert!(signed.verify());
//! let bytes = signed.to_bcs();
//! assert_eq!(SignedTransaction::from_bcs(&bytes).unwrap(), signed);
//! println!("0x{}", hex_of(&signed.hash()));
//! # fn hex_of(b: &[u8]) -> String { b.iter().map(|b| format!("{b:02x}")).collect() }
//! ```

/// The BCS codec trait, for `to_bcs` and `from_bcs`.
pub use crate::bcs::{Bcs, TypeTag};
use crate::bcs::{Encoder, Reader, StructTag, decode_identifier, is_valid_identifier};
use crate::prelude::*;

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

/// What a transaction runs.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TransactionPayload {
    /// An entry function call (variant 2).
    EntryFunction(EntryFunction),
}

impl From<EntryFunction> for TransactionPayload {
    fn from(f: EntryFunction) -> Self {
        TransactionPayload::EntryFunction(f)
    }
}

impl Bcs for TransactionPayload {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            TransactionPayload::EntryFunction(f) => {
                e.put_variant(2);
                f.encode(e);
            }
        }
    }

    /// Fails with [`Error::UnsupportedTxType`] for a script, multisig or
    /// versioned payload.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.variant()? {
            2 => Ok(TransactionPayload::EntryFunction(EntryFunction::decode(r)?)),
            _ => Err(Error::UnsupportedTxType),
        }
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

/// An ed25519 public key, as a BCS byte vector of 32 bytes.
fn put_ed25519<E: Encoder + ?Sized>(e: &mut E, public_key: &[u8; 32], signature: &[u8; 64]) {
    e.put_bytes(public_key);
    e.put_bytes(signature);
}

fn read_ed25519(r: &mut Reader<'_>) -> Result<([u8; 32], [u8; 64]), Error> {
    let pk = r.bytes()?.try_into().map_err(|_| Error::InvalidLength)?;
    let sig = r.bytes()?.try_into().map_err(|_| Error::InvalidLength)?;
    Ok((pk, sig))
}

/// The authenticator of an account's signature.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum AccountAuthenticator {
    /// A legacy ed25519 account (variant 0).
    Ed25519 {
        /// The public key.
        public_key: [u8; 32],
        /// The signature.
        signature: [u8; 64],
    },
    /// A `SingleKey` account with an ed25519 key (variant 2, with
    /// `AnyPublicKey::Ed25519` and `AnySignature::Ed25519`).
    SingleKeyEd25519 {
        /// The public key.
        public_key: [u8; 32],
        /// The signature.
        signature: [u8; 64],
    },
}

impl AccountAuthenticator {
    /// The public key and signature.
    pub fn ed25519_parts(&self) -> (&[u8; 32], &[u8; 64]) {
        match self {
            AccountAuthenticator::Ed25519 {
                public_key,
                signature,
            }
            | AccountAuthenticator::SingleKeyEd25519 {
                public_key,
                signature,
            } => (public_key, signature),
        }
    }

    /// The address the key authenticates (absent key rotation).
    pub fn address(&self) -> AccountAddress {
        match self {
            AccountAuthenticator::Ed25519 { public_key, .. } => {
                AccountAddress::from_ed25519(public_key)
            }
            AccountAuthenticator::SingleKeyEd25519 { public_key, .. } => {
                AccountAddress::from_single_key_ed25519(public_key)
            }
        }
    }
}

impl Bcs for AccountAuthenticator {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            AccountAuthenticator::Ed25519 {
                public_key,
                signature,
            } => {
                e.put_variant(0);
                put_ed25519(e, public_key, signature);
            }
            AccountAuthenticator::SingleKeyEd25519 {
                public_key,
                signature,
            } => {
                e.put_variant(2);
                e.put_variant(0);
                e.put_bytes(public_key);
                e.put_variant(0);
                e.put_bytes(signature);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.variant()? {
            0 => {
                let (public_key, signature) = read_ed25519(r)?;
                Ok(AccountAuthenticator::Ed25519 {
                    public_key,
                    signature,
                })
            }
            2 => {
                if r.variant()? != 0 {
                    return Err(Error::UnsupportedKeyType);
                }
                let public_key = r.bytes()?.try_into().map_err(|_| Error::InvalidLength)?;
                if r.variant()? != 0 {
                    return Err(Error::UnsupportedKeyType);
                }
                let signature = r.bytes()?.try_into().map_err(|_| Error::InvalidLength)?;
                Ok(AccountAuthenticator::SingleKeyEd25519 {
                    public_key,
                    signature,
                })
            }
            _ => Err(Error::UnsupportedField),
        }
    }
}

/// The authenticator of a transaction.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum TransactionAuthenticator {
    /// An ed25519 signature of the sender (variant 0).
    Ed25519 {
        /// The public key.
        public_key: [u8; 32],
        /// The signature.
        signature: [u8; 64],
    },
    /// The sender's account authenticator (variant 4), as the SDKs write
    /// it for `SingleKey` accounts.
    SingleSender(AccountAuthenticator),
}

impl TransactionAuthenticator {
    /// The sender's public key and signature.
    pub fn ed25519_parts(&self) -> (&[u8; 32], &[u8; 64]) {
        match self {
            TransactionAuthenticator::Ed25519 {
                public_key,
                signature,
            } => (public_key, signature),
            TransactionAuthenticator::SingleSender(a) => a.ed25519_parts(),
        }
    }
}

impl Bcs for TransactionAuthenticator {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            TransactionAuthenticator::Ed25519 {
                public_key,
                signature,
            } => {
                e.put_variant(0);
                put_ed25519(e, public_key, signature);
            }
            TransactionAuthenticator::SingleSender(a) => {
                e.put_variant(4);
                a.encode(e);
            }
        }
    }

    /// Fails with [`Error::UnsupportedField`] for multi-ed25519,
    /// multi-agent and fee-payer authenticators.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.variant()? {
            0 => {
                let (public_key, signature) = read_ed25519(r)?;
                Ok(TransactionAuthenticator::Ed25519 {
                    public_key,
                    signature,
                })
            }
            4 => Ok(TransactionAuthenticator::SingleSender(
                AccountAuthenticator::decode(r)?,
            )),
            _ => Err(Error::UnsupportedField),
        }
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

    /// Whether the signature verifies for the raw transaction (the key is
    /// not checked against the sender, whose key may have been rotated).
    pub fn verify(&self) -> bool {
        let (pk, sig) = self.authenticator.ed25519_parts();
        super::verify_raw_transaction(pk, &self.raw_txn.to_bcs(), sig)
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
