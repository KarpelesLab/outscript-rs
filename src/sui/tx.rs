//! Sui transactions in BCS: `TransactionData` V1 with a programmable
//! transaction.
//!
//! [`TransactionData`] holds the sender, the [`GasData`] (the gas coins,
//! their owner, the gas price and budget), the [`TransactionExpiration`]
//! and a [`ProgrammableTransaction`]: its [`Input`]s (pure values, owned,
//! shared and receiving objects, funds withdrawals) and its [`Command`]s
//! (`MoveCall`, `TransferObjects`, `SplitCoins`, `MergeCoins`, `Publish`,
//! `MakeMoveVec`, `Upgrade`), which refer to inputs and to earlier results
//! through [`Argument`]s. System transactions (other transaction kinds)
//! fail to decode with [`Error::UnsupportedTxType`].
//!
//! Decoding is strict (see [`bcs`](crate::bcs)), so a decoded transaction
//! re-encodes to the same bytes and keeps its digest. Check a programmable
//! transaction's argument references with [`TransactionData::validate`].
//! [`TransactionData::sign`] performs this check before signing.
//!
//! ```
//! use outscript::sui::{Address, Digest, PrivateKey, tx::*};
//!
//! let key = PrivateKey::ed25519([7; 32]);
//! let sender = key.address().unwrap();
//! let recipient: Address = "0xbad".parse().unwrap();
//!
//! // send 1 SUI (10^9 MIST) out of the gas coin
//! let ptb = ProgrammableTransaction::transfer_sui(recipient, 1_000_000_000);
//! let gas_coin = ObjectRef::new("0x5".parse().unwrap(), 42, Digest([9; 32]));
//! let gas = GasData::new(vec![gas_coin], sender, 1000, 5_000_000);
//! let tx = TransactionData::new(sender, ptb, gas);
//!
//! let bytes = tx.to_bcs();
//! assert_eq!(TransactionData::from_bcs(&bytes).unwrap(), tx);
//! let sig = tx.sign(&key).unwrap();
//! assert!(sig.verify_transaction(&bytes));
//! println!("{} signed by {sig}", tx.digest());
//! ```

/// The BCS codec trait, for `to_bcs` and `from_bcs`.
pub use crate::bcs::{Bcs, TypeTag};
use crate::bcs::{Encoder, Reader, decode_identifier, is_valid_identifier};
use crate::prelude::*;

use super::{Address, Digest, PrivateKey, Signature};
pub use crate::Error;

// The shared Move codec also knows Aptos function and signed integer
// types, which have no Sui wire representation.
fn validate_type_tag(tag: &TypeTag, depth: usize) -> Result<(), Error> {
    if depth > 64 {
        // match the BCS TypeTag decoder's depth limit
        return Err(Error::TooLarge);
    }
    match tag {
        TypeTag::Vector(element) => validate_type_tag(element, depth + 1),
        TypeTag::Struct(s) => {
            if !is_valid_identifier(&s.module) || !is_valid_identifier(&s.name) {
                return Err(Error::InvalidData);
            }
            s.type_params
                .iter()
                .try_for_each(|t| validate_type_tag(t, depth + 2))
        }
        TypeTag::Bool
        | TypeTag::Address
        | TypeTag::Signer
        | TypeTag::U8
        | TypeTag::U16
        | TypeTag::U32
        | TypeTag::U64
        | TypeTag::U128
        | TypeTag::U256 => Ok(()),
        _ => Err(Error::UnsupportedField),
    }
}

fn decode_type_tag(r: &mut Reader<'_>) -> Result<TypeTag, Error> {
    let tag = TypeTag::decode(r)?;
    validate_type_tag(&tag, 0)?;
    Ok(tag)
}

/// A reference to an object at a version: its id, version and digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct ObjectRef {
    /// The object id.
    pub object_id: Address,
    /// The version (sequence number).
    pub version: u64,
    /// The object digest.
    pub digest: Digest,
}

impl ObjectRef {
    /// An object reference.
    pub fn new(object_id: Address, version: u64, digest: Digest) -> Self {
        ObjectRef {
            object_id,
            version,
            digest,
        }
    }
}

impl Bcs for ObjectRef {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.object_id.encode(e);
        e.put_u64(self.version);
        self.digest.encode(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(ObjectRef {
            object_id: Address::decode(r)?,
            version: r.u64()?,
            digest: Digest::decode(r)?,
        })
    }
}

/// How a transaction uses a shared object.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum SharedObjectMutability {
    /// Read only (encoded as `false`).
    Immutable,
    /// Read and write (encoded as `true`).
    Mutable,
    /// Non-exclusive writes (settlement transactions).
    NonExclusiveWrite,
}

impl Bcs for SharedObjectMutability {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put_variant(match self {
            SharedObjectMutability::Immutable => 0,
            SharedObjectMutability::Mutable => 1,
            SharedObjectMutability::NonExclusiveWrite => 2,
        });
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.variant()? {
            0 => Ok(SharedObjectMutability::Immutable),
            1 => Ok(SharedObjectMutability::Mutable),
            2 => Ok(SharedObjectMutability::NonExclusiveWrite),
            _ => Err(Error::InvalidData),
        }
    }
}

/// Where a funds withdrawal takes its funds from.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum WithdrawFrom {
    /// The sender's balance.
    Sender,
    /// The sponsor's (gas owner's) balance.
    Sponsor,
    /// `funder`'s balance, under an allowance granted to the sender.
    SenderAllowance {
        /// The address whose balance is debited.
        funder: Address,
        /// The allowance object.
        allowance: Address,
    },
    /// A frozen address's balance, under a seize authorization.
    FrozenAddress {
        /// The frozen address.
        seized_from: Address,
        /// The seize authorization object.
        seize_auth: Address,
    },
}

impl Bcs for WithdrawFrom {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            WithdrawFrom::Sender => e.put_variant(0),
            WithdrawFrom::Sponsor => e.put_variant(1),
            WithdrawFrom::SenderAllowance { funder, allowance } => {
                e.put_variant(2);
                funder.encode(e);
                allowance.encode(e);
            }
            WithdrawFrom::FrozenAddress {
                seized_from,
                seize_auth,
            } => {
                e.put_variant(3);
                seized_from.encode(e);
                seize_auth.encode(e);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => WithdrawFrom::Sender,
            1 => WithdrawFrom::Sponsor,
            2 => WithdrawFrom::SenderAllowance {
                funder: Address::decode(r)?,
                allowance: Address::decode(r)?,
            },
            3 => WithdrawFrom::FrozenAddress {
                seized_from: Address::decode(r)?,
                seize_auth: Address::decode(r)?,
            },
            _ => return Err(Error::UnsupportedField),
        })
    }
}

/// An input of a programmable transaction (a `CallArg`).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Input {
    /// A pure value, as its BCS (`CallArg::Pure`, variant 0).
    Pure(Vec<u8>),
    /// An owned or immutable object (`ObjectArg::ImmOrOwnedObject`).
    ImmOrOwnedObject(ObjectRef),
    /// A shared object (`ObjectArg::SharedObject`).
    SharedObject {
        /// The object id.
        object_id: Address,
        /// The version at which it became shared.
        initial_shared_version: u64,
        /// How it is used.
        mutability: SharedObjectMutability,
    },
    /// An object sent to an object input, to receive it
    /// (`ObjectArg::Receiving`).
    Receiving(ObjectRef),
    /// A withdrawal from an address balance (`CallArg::FundsWithdrawal`,
    /// variant 2): an amount of `Balance<coin_type>`.
    FundsWithdrawal {
        /// The amount reserved.
        amount: u64,
        /// The coin type, such as `0x2::sui::SUI`.
        coin_type: TypeTag,
        /// Whose balance.
        source: WithdrawFrom,
    },
}

impl Input {
    /// A pure input holding the BCS of `value`.
    pub fn pure<T: Bcs>(value: &T) -> Input {
        Input::Pure(value.to_bcs())
    }
}

impl Bcs for Input {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            Input::Pure(bytes) => {
                e.put_variant(0);
                e.put_bytes(bytes);
            }
            Input::ImmOrOwnedObject(r) => {
                e.put_variant(1);
                e.put_variant(0);
                r.encode(e);
            }
            Input::SharedObject {
                object_id,
                initial_shared_version,
                mutability,
            } => {
                e.put_variant(1);
                e.put_variant(1);
                object_id.encode(e);
                e.put_u64(*initial_shared_version);
                mutability.encode(e);
            }
            Input::Receiving(r) => {
                e.put_variant(1);
                e.put_variant(2);
                r.encode(e);
            }
            Input::FundsWithdrawal {
                amount,
                coin_type,
                source,
            } => {
                e.put_variant(2);
                // Reservation::Amount, WithdrawalType::Balance
                e.put_variant(0);
                e.put_u64(*amount);
                e.put_variant(0);
                coin_type.encode(e);
                source.encode(e);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => Input::Pure(r.bytes()?.to_vec()),
            1 => match r.variant()? {
                0 => Input::ImmOrOwnedObject(ObjectRef::decode(r)?),
                1 => Input::SharedObject {
                    object_id: Address::decode(r)?,
                    initial_shared_version: r.u64()?,
                    mutability: SharedObjectMutability::decode(r)?,
                },
                2 => Input::Receiving(ObjectRef::decode(r)?),
                _ => return Err(Error::UnsupportedField),
            },
            2 => {
                if r.variant()? != 0 {
                    return Err(Error::UnsupportedField);
                }
                let amount = r.u64()?;
                if r.variant()? != 0 {
                    return Err(Error::UnsupportedField);
                }
                Input::FundsWithdrawal {
                    amount,
                    coin_type: decode_type_tag(r)?,
                    source: WithdrawFrom::decode(r)?,
                }
            }
            _ => return Err(Error::UnsupportedField),
        })
    }
}

/// An argument of a command.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Argument {
    /// The gas coin.
    GasCoin,
    /// The input at this index.
    Input(u16),
    /// The result of the command at this index.
    Result(u16),
    /// One value of a command's results: `(command, value)`.
    NestedResult(u16, u16),
}

impl Argument {
    fn validate(self, inputs: usize, previous: &[Command]) -> Result<(), Error> {
        let (index, result) = match self {
            Argument::GasCoin => return Ok(()),
            Argument::Input(i) if usize::from(i) < inputs => return Ok(()),
            Argument::Input(_) => return Err(Error::IndexOutOfRange),
            Argument::Result(i) => (i, None),
            Argument::NestedResult(i, j) => (i, Some(j)),
        };
        let count = match previous
            .get(usize::from(index))
            .ok_or(Error::IndexOutOfRange)?
        {
            Command::MoveCall(_) => return Ok(()), // depends on the Move function
            Command::TransferObjects { .. } | Command::MergeCoins { .. } => 0,
            Command::SplitCoins { amounts, .. } => amounts.len(),
            Command::Publish { .. } | Command::MakeMoveVec { .. } | Command::Upgrade { .. } => 1,
        };
        match result {
            None if count == 1 => Ok(()),
            Some(j) if usize::from(j) < count => Ok(()),
            _ => Err(Error::IndexOutOfRange),
        }
    }
}

impl Bcs for Argument {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match *self {
            Argument::GasCoin => e.put_variant(0),
            Argument::Input(i) => {
                e.put_variant(1);
                e.put_u16(i);
            }
            Argument::Result(i) => {
                e.put_variant(2);
                e.put_u16(i);
            }
            Argument::NestedResult(i, j) => {
                e.put_variant(3);
                e.put_u16(i);
                e.put_u16(j);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => Argument::GasCoin,
            1 => Argument::Input(r.u16()?),
            2 => Argument::Result(r.u16()?),
            3 => Argument::NestedResult(r.u16()?, r.u16()?),
            _ => return Err(Error::InvalidData),
        })
    }
}

/// A call to a Move function.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct MoveCall {
    /// The package.
    pub package: Address,
    /// The module name.
    pub module: String,
    /// The function name.
    pub function: String,
    /// The type arguments.
    pub type_arguments: Vec<TypeTag>,
    /// The arguments.
    pub arguments: Vec<Argument>,
}

impl MoveCall {
    /// A Move call; fails with [`Error::InvalidData`] unless `module` and
    /// `function` are Move identifiers. Aptos-only type arguments give
    /// [`Error::UnsupportedField`].
    pub fn new(
        package: Address,
        module: &str,
        function: &str,
        type_arguments: Vec<TypeTag>,
        arguments: Vec<Argument>,
    ) -> Result<Self, Error> {
        if !is_valid_identifier(module) || !is_valid_identifier(function) {
            return Err(Error::InvalidData);
        }
        type_arguments
            .iter()
            .try_for_each(|t| validate_type_tag(t, 0))?;
        Ok(MoveCall {
            package,
            module: module.into(),
            function: function.into(),
            type_arguments,
            arguments,
        })
    }
}

impl Bcs for MoveCall {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.package.encode(e);
        e.put_str(&self.module);
        e.put_str(&self.function);
        self.type_arguments.encode(e);
        self.arguments.encode(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(MoveCall {
            package: Address::decode(r)?,
            module: decode_identifier(r)?,
            function: decode_identifier(r)?,
            type_arguments: r.vec(decode_type_tag)?,
            arguments: Vec::decode(r)?,
        })
    }
}

/// A command of a programmable transaction.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Command {
    /// Calls a Move function (variant 0).
    MoveCall(MoveCall),
    /// Sends objects to an address (variant 1).
    TransferObjects {
        /// The objects.
        objects: Vec<Argument>,
        /// The recipient (an `address` value).
        address: Argument,
    },
    /// Splits coins off a coin, one per amount (variant 2).
    SplitCoins {
        /// The coin to split.
        coin: Argument,
        /// The amounts (`u64` values).
        amounts: Vec<Argument>,
    },
    /// Merges coins into the first one (variant 3).
    MergeCoins {
        /// The coin merged into.
        destination: Argument,
        /// The coins merged.
        sources: Vec<Argument>,
    },
    /// Publishes a package (variant 4).
    Publish {
        /// The compiled modules.
        modules: Vec<Vec<u8>>,
        /// The packages depended on.
        dependencies: Vec<Address>,
    },
    /// Makes a Move vector of the elements (variant 5).
    MakeMoveVec {
        /// The element type, needed when it is not an object type.
        type_tag: Option<TypeTag>,
        /// The elements.
        elements: Vec<Argument>,
    },
    /// Upgrades a package (variant 6).
    Upgrade {
        /// The compiled modules.
        modules: Vec<Vec<u8>>,
        /// The packages depended on.
        dependencies: Vec<Address>,
        /// The package upgraded.
        package: Address,
        /// The upgrade ticket.
        ticket: Argument,
    },
}

impl Bcs for Command {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            Command::MoveCall(c) => {
                e.put_variant(0);
                c.encode(e);
            }
            Command::TransferObjects { objects, address } => {
                e.put_variant(1);
                objects.encode(e);
                address.encode(e);
            }
            Command::SplitCoins { coin, amounts } => {
                e.put_variant(2);
                coin.encode(e);
                amounts.encode(e);
            }
            Command::MergeCoins {
                destination,
                sources,
            } => {
                e.put_variant(3);
                destination.encode(e);
                sources.encode(e);
            }
            Command::Publish {
                modules,
                dependencies,
            } => {
                e.put_variant(4);
                modules.encode(e);
                dependencies.encode(e);
            }
            Command::MakeMoveVec { type_tag, elements } => {
                e.put_variant(5);
                type_tag.encode(e);
                elements.encode(e);
            }
            Command::Upgrade {
                modules,
                dependencies,
                package,
                ticket,
            } => {
                e.put_variant(6);
                modules.encode(e);
                dependencies.encode(e);
                package.encode(e);
                ticket.encode(e);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => Command::MoveCall(MoveCall::decode(r)?),
            1 => Command::TransferObjects {
                objects: Vec::decode(r)?,
                address: Argument::decode(r)?,
            },
            2 => Command::SplitCoins {
                coin: Argument::decode(r)?,
                amounts: Vec::decode(r)?,
            },
            3 => Command::MergeCoins {
                destination: Argument::decode(r)?,
                sources: Vec::decode(r)?,
            },
            4 => Command::Publish {
                modules: Vec::decode(r)?,
                dependencies: Vec::decode(r)?,
            },
            5 => Command::MakeMoveVec {
                type_tag: r.option(decode_type_tag)?,
                elements: Vec::decode(r)?,
            },
            6 => Command::Upgrade {
                modules: Vec::decode(r)?,
                dependencies: Vec::decode(r)?,
                package: Address::decode(r)?,
                ticket: Argument::decode(r)?,
            },
            _ => return Err(Error::UnsupportedField),
        })
    }
}

/// A programmable transaction: inputs and the commands using them.
///
/// [`input`](Self::input), [`pure`](Self::pure) and
/// [`command`](Self::command) append and return the [`Argument`] naming
/// what they added.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct ProgrammableTransaction {
    /// The inputs.
    pub inputs: Vec<Input>,
    /// The commands.
    pub commands: Vec<Command>,
}

impl ProgrammableTransaction {
    /// An empty programmable transaction.
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks type tags, command shapes and references to inputs and earlier commands.
    /// Move call result types and counts depend on the package and are not
    /// checked here.
    pub fn validate(&self) -> Result<(), Error> {
        if self.inputs.len() > 65536 || self.commands.len() > 65536 {
            return Err(Error::TooLarge);
        }
        for input in &self.inputs {
            if let Input::FundsWithdrawal { coin_type, .. } = input {
                validate_type_tag(coin_type, 0)?;
            }
        }
        for (i, command) in self.commands.iter().enumerate() {
            let check = |arg: &Argument| arg.validate(self.inputs.len(), &self.commands[..i]);
            let arguments = match command {
                Command::MoveCall(call) => {
                    if !is_valid_identifier(&call.module) || !is_valid_identifier(&call.function) {
                        return Err(Error::InvalidData);
                    }
                    call.type_arguments
                        .iter()
                        .try_for_each(|t| validate_type_tag(t, 0))?;
                    &call.arguments
                }
                Command::TransferObjects { objects, address }
                | Command::SplitCoins {
                    amounts: objects,
                    coin: address,
                }
                | Command::MergeCoins {
                    sources: objects,
                    destination: address,
                } => {
                    if objects.is_empty() {
                        return Err(Error::InvalidData);
                    }
                    check(address)?;
                    objects
                }
                Command::MakeMoveVec { type_tag, elements } => {
                    if let Some(tag) = type_tag {
                        validate_type_tag(tag, 0)?;
                    } else if elements.is_empty() {
                        return Err(Error::InvalidData);
                    }
                    elements
                }
                Command::Publish { modules, .. } | Command::Upgrade { modules, .. } => {
                    if modules.is_empty() {
                        return Err(Error::InvalidData);
                    }
                    if let Command::Upgrade { ticket, .. } = command {
                        check(ticket)?;
                    }
                    continue;
                }
            };
            arguments.iter().try_for_each(check)?;
        }
        Ok(())
    }

    /// Adds an input, returning [`Error::TooLarge`] if its index would exceed
    /// `u16::MAX`. The transaction is unchanged on error.
    pub fn try_input(&mut self, input: Input) -> Result<Argument, Error> {
        let i = u16::try_from(self.inputs.len()).map_err(|_| Error::TooLarge)?;
        self.inputs.push(input);
        Ok(Argument::Input(i))
    }

    /// Adds an input, returning its argument. Panics past 65536 inputs.
    /// Use [`Self::try_input`] to handle the error.
    pub fn input(&mut self, input: Input) -> Argument {
        self.try_input(input).expect("at most 65536 inputs")
    }

    /// Adds a pure input with the index check of [`Self::try_input`].
    pub fn try_pure<T: Bcs>(&mut self, value: &T) -> Result<Argument, Error> {
        self.try_input(Input::pure(value))
    }

    /// Adds a pure input holding the BCS of `value`. Panics past 65536 inputs.
    /// Use [`Self::try_pure`] to handle the error.
    pub fn pure<T: Bcs>(&mut self, value: &T) -> Argument {
        self.input(Input::pure(value))
    }

    /// Adds a command, returning [`Error::TooLarge`] if its index would exceed
    /// `u16::MAX`. The transaction is unchanged on error.
    pub fn try_command(&mut self, command: Command) -> Result<Argument, Error> {
        let i = u16::try_from(self.commands.len()).map_err(|_| Error::TooLarge)?;
        self.commands.push(command);
        Ok(Argument::Result(i))
    }

    /// Adds a command, returning its result. Panics past 65536 commands.
    /// Use [`Self::try_command`] to handle the error.
    pub fn command(&mut self, command: Command) -> Argument {
        self.try_command(command).expect("at most 65536 commands")
    }

    /// Sends `amount` MIST of SUI out of the gas coin, as the Sui wallets
    /// do: `SplitCoins(GasCoin, [amount])` then `TransferObjects` of the
    /// new coin to `recipient` (inputs: the amount, then the recipient).
    pub fn transfer_sui(recipient: Address, amount: u64) -> Self {
        Self::pay_sui(&[(recipient, amount)])
    }

    /// [`Self::pay_sui`] with a checked payment count. Each payment consumes
    /// two input indices. Empty lists give [`Error::InvalidData`] and more
    /// than 32768 payments give [`Error::TooLarge`]. Network limits can be lower.
    pub fn try_pay_sui(payments: &[(Address, u64)]) -> Result<Self, Error> {
        if payments.is_empty() {
            return Err(Error::InvalidData);
        }
        if payments.len() > 32768 {
            return Err(Error::TooLarge);
        }
        Ok(Self::pay_sui(payments))
    }

    /// Sends SUI to several recipients out of the gas coin: one
    /// `SplitCoins` with every amount, then a `TransferObjects` per
    /// recipient. Supply at least one payment or use [`Self::try_pay_sui`].
    ///
    /// # Panics
    /// More than 32768 payments would overflow the two input indices per payment.
    pub fn pay_sui(payments: &[(Address, u64)]) -> Self {
        let mut ptb = Self::new();
        let amounts = payments.iter().map(|(_, a)| ptb.pure(a)).collect();
        let Argument::Result(split) = ptb.command(Command::SplitCoins {
            coin: Argument::GasCoin,
            amounts,
        }) else {
            unreachable!()
        };
        for (i, (recipient, _)) in payments.iter().enumerate() {
            let address = ptb.pure(recipient);
            let coin = u16::try_from(i).expect("at most 65536 payments");
            ptb.command(Command::TransferObjects {
                objects: vec![Argument::NestedResult(split, coin)],
                address,
            });
        }
        ptb
    }

    /// [`Self::transfer_objects`] with a checked object count. Empty lists
    /// give [`Error::InvalidData`] and more than 65535 objects give
    /// [`Error::TooLarge`]. Network limits can be lower.
    pub fn try_transfer_objects(objects: &[ObjectRef], recipient: Address) -> Result<Self, Error> {
        if objects.is_empty() {
            return Err(Error::InvalidData);
        }
        if objects.len() > usize::from(u16::MAX) {
            return Err(Error::TooLarge);
        }
        Ok(Self::transfer_objects(objects, recipient))
    }

    /// Sends owned objects (whole coins, or any object with `store`) to
    /// `recipient`: one `TransferObjects`. Supply at least one object or use
    /// [`Self::try_transfer_objects`].
    ///
    /// # Panics
    /// More than 65535 objects leave no input index for the recipient.
    pub fn transfer_objects(objects: &[ObjectRef], recipient: Address) -> Self {
        let mut ptb = Self::new();
        let objects = objects
            .iter()
            .map(|o| ptb.input(Input::ImmOrOwnedObject(*o)))
            .collect();
        let address = ptb.pure(&recipient);
        ptb.command(Command::TransferObjects { objects, address });
        ptb
    }
}

impl Bcs for ProgrammableTransaction {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.inputs.encode(e);
        self.commands.encode(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(ProgrammableTransaction {
            inputs: Vec::decode(r)?,
            commands: Vec::decode(r)?,
        })
    }
}

/// The gas of a transaction.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct GasData {
    /// The gas coins (merged into the first one, the gas coin).
    pub payment: Vec<ObjectRef>,
    /// Who pays: the sender, or a sponsor.
    pub owner: Address,
    /// The gas price, in MIST per unit (at least the reference gas price).
    pub price: u64,
    /// The gas budget, in MIST.
    pub budget: u64,
}

impl GasData {
    /// Gas data.
    pub fn new(payment: Vec<ObjectRef>, owner: Address, price: u64, budget: u64) -> Self {
        GasData {
            payment,
            owner,
            price,
            budget,
        }
    }
}

impl Bcs for GasData {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.payment.encode(e);
        self.owner.encode(e);
        e.put_u64(self.price);
        e.put_u64(self.budget);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(GasData {
            payment: Vec::decode(r)?,
            owner: Address::decode(r)?,
            price: r.u64()?,
            budget: r.u64()?,
        })
    }
}

/// The validity window of a `ValidDuring` or `Validity` expiration, for
/// transactions paying gas from an address balance.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct ValidityWindow {
    /// Invalid before this epoch.
    pub min_epoch: Option<u64>,
    /// Expires after this epoch.
    pub max_epoch: Option<u64>,
    /// Invalid before this time (milliseconds; not yet enforced).
    pub min_timestamp: Option<u64>,
    /// Expires after this time (milliseconds; not yet enforced).
    pub max_timestamp: Option<u64>,
    /// The chain identifier (genesis checkpoint digest), against replay on
    /// another network.
    pub chain: Digest,
    /// A nonce telling otherwise identical transactions apart.
    pub nonce: u32,
}

impl ValidityWindow {
    /// A window of epochs on `chain`.
    pub fn new(min_epoch: Option<u64>, max_epoch: Option<u64>, chain: Digest, nonce: u32) -> Self {
        ValidityWindow {
            min_epoch,
            max_epoch,
            min_timestamp: None,
            max_timestamp: None,
            chain,
            nonce,
        }
    }
}

impl Bcs for ValidityWindow {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.min_epoch.encode(e);
        self.max_epoch.encode(e);
        self.min_timestamp.encode(e);
        self.max_timestamp.encode(e);
        self.chain.encode(e);
        e.put_u32(self.nonce);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(ValidityWindow {
            min_epoch: Option::decode(r)?,
            max_epoch: Option::decode(r)?,
            min_timestamp: Option::decode(r)?,
            max_timestamp: Option::decode(r)?,
            chain: Digest::decode(r)?,
            nonce: r.u32()?,
        })
    }
}

/// When a transaction expires.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum TransactionExpiration {
    /// Never (variant 0).
    #[default]
    None,
    /// After this epoch (variant 1).
    Epoch(u64),
    /// Outside a window (variant 2).
    ValidDuring(ValidityWindow),
    /// Outside a window, and when proposed by a validator not listed
    /// (variant 3).
    Validity {
        /// The window.
        window: ValidityWindow,
        /// The epoch the proposer indices refer to, and the committee
        /// indices (strictly increasing, not empty) of the validators
        /// allowed to propose the transaction.
        allowed_proposers: Option<(u64, Vec<u32>)>,
    },
}

impl TransactionExpiration {
    fn validate(&self) -> Result<(), Error> {
        if let Self::Validity {
            allowed_proposers: Some((_, indices)),
            ..
        } = self
            && (indices.is_empty() || !indices.is_sorted_by(|a, b| a < b))
        {
            return Err(Error::InvalidData);
        }
        Ok(())
    }
}

impl Bcs for TransactionExpiration {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            TransactionExpiration::None => e.put_variant(0),
            TransactionExpiration::Epoch(n) => {
                e.put_variant(1);
                e.put_u64(*n);
            }
            TransactionExpiration::ValidDuring(w) => {
                e.put_variant(2);
                w.encode(e);
            }
            TransactionExpiration::Validity {
                window,
                allowed_proposers,
            } => {
                e.put_variant(3);
                window.encode(e);
                allowed_proposers.encode(e);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => TransactionExpiration::None,
            1 => TransactionExpiration::Epoch(r.u64()?),
            2 => TransactionExpiration::ValidDuring(ValidityWindow::decode(r)?),
            3 => {
                let window = ValidityWindow::decode(r)?;
                let allowed_proposers = Option::<(u64, Vec<u32>)>::decode(r)?;
                let expiration = TransactionExpiration::Validity {
                    window,
                    allowed_proposers,
                };
                expiration.validate()?;
                expiration
            }
            _ => return Err(Error::UnsupportedField),
        })
    }
}

/// A transaction to sign: `TransactionData::V1` with a programmable
/// transaction.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct TransactionData {
    /// The programmable transaction (`TransactionKind`, variant 0).
    pub kind: ProgrammableTransaction,
    /// The sender.
    pub sender: Address,
    /// The gas.
    pub gas_data: GasData,
    /// The expiration.
    pub expiration: TransactionExpiration,
}

impl TransactionData {
    /// A transaction that does not expire.
    pub fn new(sender: Address, kind: ProgrammableTransaction, gas_data: GasData) -> Self {
        TransactionData {
            kind,
            sender,
            gas_data,
            expiration: TransactionExpiration::None,
        }
    }

    /// Decodes the base64 of the BCS, as the Sui RPCs show it.
    pub fn from_base64(s: &str) -> Result<Self, Error> {
        Self::from_bcs(&crate::base64::decode(s)?)
    }

    /// The base64 of the BCS, as `sui_executeTransactionBlock` takes it.
    pub fn to_base64(&self) -> String {
        crate::base64::encode(&self.to_bcs())
    }

    /// The transaction digest (its id).
    pub fn digest(&self) -> Digest {
        super::transaction_digest(&self.to_bcs())
    }

    /// The digest a signature signs.
    pub fn signing_digest(&self) -> [u8; 32] {
        super::transaction_signing_digest(&self.to_bcs())
    }

    /// Checks command shapes, argument references and the ordering of the
    /// allowed proposers. Network limits, epoch, committee membership,
    /// object ownership and Move types require chain state.
    pub fn validate(&self) -> Result<(), Error> {
        self.expiration.validate()?;
        self.kind.validate()
    }

    /// Checks [`Self::validate`] and signs the transaction. The caller chooses
    /// the sender's, sponsor's or a multisig member's key.
    pub fn sign(&self, key: &PrivateKey) -> Result<Signature, Error> {
        self.validate()?;
        key.sign_digest(&self.signing_digest())
    }
}

impl Bcs for TransactionData {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        // V1, ProgrammableTransaction
        e.put_variant(0);
        e.put_variant(0);
        self.kind.encode(e);
        self.sender.encode(e);
        self.gas_data.encode(e);
        self.expiration.encode(e);
    }

    /// Fails with [`Error::UnsupportedTxType`] for a version other than V1
    /// or a transaction kind other than programmable.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        if r.variant()? != 0 || r.variant()? != 0 {
            return Err(Error::UnsupportedTxType);
        }
        Ok(TransactionData {
            kind: ProgrammableTransaction::decode(r)?,
            sender: Address::decode(r)?,
            gas_data: GasData::decode(r)?,
            expiration: TransactionExpiration::decode(r)?,
        })
    }
}
