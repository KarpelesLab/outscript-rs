//! Soroban: contract values (`SCVal`, `SCAddress`), host functions, their
//! authorization entries and the transaction's `SorobanTransactionData`
//! (`Stellar-contract.x` and `Stellar-transaction.x`).

use super::{
    Asset, Error, LedgerKey, Reader, Xdr, from_xdr, put_i32, put_i64, put_u32, put_u64,
    put_var_opaque, read_account_id, to_xdr, write_account_id,
};
use crate::prelude::*;

/// The longest `SCSymbol`.
pub const SC_SYMBOL_LIMIT: usize = 32;

/// Unbounded XDR lengths (`<>`) are still capped by the 32-bit length.
const UNBOUNDED: usize = u32::MAX as usize;

fn put_len(w: &mut Vec<u8>, len: usize) -> Result<(), Error> {
    put_u32(w, u32::try_from(len).map_err(|_| Error::TooLarge)?);
    Ok(())
}

fn put_vec<T: Xdr>(w: &mut Vec<u8>, items: &[T]) -> Result<(), Error> {
    put_len(w, items.len())?;
    items.iter().try_for_each(|i| i.write(w))
}

fn put_opaque(w: &mut Vec<u8>, data: &[u8], max: usize) -> Result<(), Error> {
    if data.len() > max || u32::try_from(data.len()).is_err() {
        return Err(Error::TooLarge);
    }
    put_var_opaque(w, data);
    Ok(())
}

/// An `SCAddress`: who a contract call or an authorization is for.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ScAddress {
    /// `SC_ADDRESS_TYPE_ACCOUNT`: a `G...` account.
    Account([u8; 32]),
    /// `SC_ADDRESS_TYPE_CONTRACT`: a `C...` contract.
    Contract([u8; 32]),
    /// `SC_ADDRESS_TYPE_MUXED_ACCOUNT`: an `M...` account.
    MuxedAccount {
        /// The id.
        id: u64,
        /// The account's ed25519 key.
        ed25519: [u8; 32],
    },
    /// `SC_ADDRESS_TYPE_CLAIMABLE_BALANCE`: a `B...` balance (its V0 hash).
    ClaimableBalance([u8; 32]),
    /// `SC_ADDRESS_TYPE_LIQUIDITY_POOL`: an `L...` pool.
    LiquidityPool([u8; 32]),
    /// `SC_ADDRESS_TYPE_MUXED_CONTRACT`: a contract with a 64-bit id.
    MuxedContract {
        /// The id.
        id: u64,
        /// The contract.
        contract_id: [u8; 32],
    },
}

impl Xdr for ScAddress {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            ScAddress::Account(k) => {
                put_u32(w, 0);
                write_account_id(w, k);
            }
            ScAddress::Contract(c) => {
                put_u32(w, 1);
                w.extend_from_slice(c);
            }
            ScAddress::MuxedAccount { id, ed25519 } => {
                put_u32(w, 2);
                put_u64(w, *id);
                w.extend_from_slice(ed25519);
            }
            ScAddress::ClaimableBalance(b) => {
                put_u32(w, 3);
                put_u32(w, 0); // CLAIMABLE_BALANCE_ID_TYPE_V0
                w.extend_from_slice(b);
            }
            ScAddress::LiquidityPool(p) => {
                put_u32(w, 4);
                w.extend_from_slice(p);
            }
            ScAddress::MuxedContract { id, contract_id } => {
                put_u32(w, 5);
                put_u64(w, *id);
                w.extend_from_slice(contract_id);
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => ScAddress::Account(read_account_id(r)?),
            1 => ScAddress::Contract(r.array()?),
            2 => ScAddress::MuxedAccount {
                id: r.u64()?,
                ed25519: r.array()?,
            },
            3 => ScAddress::ClaimableBalance(super::read_balance_id(r)?),
            4 => ScAddress::LiquidityPool(r.array()?),
            5 => ScAddress::MuxedContract {
                id: r.u64()?,
                contract_id: r.array()?,
            },
            _ => return Err(Error::InvalidData),
        })
    }
}

/// An `SCError`: a contract's own error code, or a host error (an
/// `SCErrorType` of 1 to 9 and an `SCErrorCode` of 0 to 9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ScError {
    /// `SCE_CONTRACT`: a contract-defined code.
    Contract(u32),
    /// Another `SCErrorType` and its `SCErrorCode`.
    Host {
        /// The `SCErrorType` (1 to 9).
        error_type: u32,
        /// The `SCErrorCode` (0 to 9).
        code: u32,
    },
}

impl Xdr for ScError {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match *self {
            ScError::Contract(c) => {
                put_u32(w, 0);
                put_u32(w, c);
            }
            ScError::Host { error_type, code } => {
                if !(1..=9).contains(&error_type) || code > 9 {
                    return Err(Error::InvalidData);
                }
                put_u32(w, error_type);
                put_u32(w, code);
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.u32()? {
            0 => Ok(ScError::Contract(r.u32()?)),
            t @ 1..=9 => match r.u32()? {
                code @ 0..=9 => Ok(ScError::Host {
                    error_type: t,
                    code,
                }),
                _ => Err(Error::InvalidData),
            },
            _ => Err(Error::InvalidData),
        }
    }
}

/// A `ContractExecutable`: what runs a contract.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ContractExecutable {
    /// `CONTRACT_EXECUTABLE_WASM`: uploaded Wasm, by hash.
    Wasm([u8; 32]),
    /// `CONTRACT_EXECUTABLE_STELLAR_ASSET`: the built-in Stellar Asset
    /// Contract.
    StellarAsset,
    /// `CONTRACT_EXECUTABLE_EXTERNAL_REF`.
    ExternalRef {
        /// The executable's owner.
        executable_owner: ScAddress,
        /// Its tag.
        tag: Vec<u8>,
    },
}

impl Xdr for ContractExecutable {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            ContractExecutable::Wasm(h) => {
                put_u32(w, 0);
                w.extend_from_slice(h);
            }
            ContractExecutable::StellarAsset => put_u32(w, 1),
            ContractExecutable::ExternalRef {
                executable_owner,
                tag,
            } => {
                put_u32(w, 2);
                executable_owner.write(w)?;
                put_opaque(w, tag, UNBOUNDED)?;
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => ContractExecutable::Wasm(r.array()?),
            1 => ContractExecutable::StellarAsset,
            2 => ContractExecutable::ExternalRef {
                executable_owner: ScAddress::read(r)?,
                tag: r.var_opaque(UNBOUNDED)?.to_vec(),
            },
            _ => return Err(Error::InvalidData),
        })
    }
}

/// An `SCContractInstance`: a contract's executable and instance storage.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct ScContractInstance {
    /// The executable.
    pub executable: ContractExecutable,
    /// The instance storage, if any.
    pub storage: Option<Vec<ScMapEntry>>,
}

impl ScContractInstance {
    /// An instance without storage.
    pub fn new(executable: ContractExecutable) -> Self {
        ScContractInstance {
            executable,
            storage: None,
        }
    }
}

/// An `SCMapEntry`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct ScMapEntry {
    /// The key.
    pub key: ScVal,
    /// The value.
    pub val: ScVal,
}

impl ScMapEntry {
    /// A map entry.
    pub fn new(key: ScVal, val: ScVal) -> Self {
        ScMapEntry { key, val }
    }
}

impl Xdr for ScMapEntry {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.key.write(w)?;
        self.val.write(w)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(ScMapEntry {
            key: ScVal::read(r)?,
            val: ScVal::read(r)?,
        })
    }
}

/// An `SCVal`: a Soroban value. 128-bit integers are held as Rust's (their
/// XDR is the high then the low 64 bits, i.e. big-endian); 256-bit ones as
/// 32 big-endian bytes. Symbols and strings are bytes (symbols are at most
/// [`SC_SYMBOL_LIMIT`] of `[A-Za-z0-9_]`, which the host checks).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ScVal {
    /// `SCV_BOOL`.
    Bool(bool),
    /// `SCV_VOID`.
    Void,
    /// `SCV_ERROR`.
    Error(ScError),
    /// `SCV_U32`.
    U32(u32),
    /// `SCV_I32`.
    I32(i32),
    /// `SCV_U64`.
    U64(u64),
    /// `SCV_I64`.
    I64(i64),
    /// `SCV_TIMEPOINT`: seconds since the UNIX epoch.
    Timepoint(u64),
    /// `SCV_DURATION`: seconds.
    Duration(u64),
    /// `SCV_U128`.
    U128(u128),
    /// `SCV_I128` (token amounts).
    I128(i128),
    /// `SCV_U256`, big-endian.
    U256([u8; 32]),
    /// `SCV_I256`, big-endian two's complement.
    I256([u8; 32]),
    /// `SCV_BYTES`.
    Bytes(Vec<u8>),
    /// `SCV_STRING`.
    String(Vec<u8>),
    /// `SCV_SYMBOL`.
    Symbol(Vec<u8>),
    /// `SCV_VEC` (`None`: the absent vector).
    Vec(Option<Vec<ScVal>>),
    /// `SCV_MAP` (`None`: the absent map).
    Map(Option<Vec<ScMapEntry>>),
    /// `SCV_ADDRESS`.
    Address(ScAddress),
    /// `SCV_CONTRACT_INSTANCE`.
    ContractInstance(ScContractInstance),
    /// `SCV_LEDGER_KEY_CONTRACT_INSTANCE`.
    LedgerKeyContractInstance,
    /// `SCV_LEDGER_KEY_NONCE`.
    LedgerKeyNonce(i64),
    /// `SCV_EXECUTABLE_TAG`.
    ExecutableTag(Vec<u8>),
}

impl ScVal {
    /// A symbol; fails with [`Error::InvalidData`] over
    /// [`SC_SYMBOL_LIMIT`] bytes or for a character outside `[A-Za-z0-9_]`.
    pub fn symbol(s: &str) -> Result<ScVal, Error> {
        if s.len() > SC_SYMBOL_LIMIT || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            return Err(Error::InvalidData);
        }
        Ok(ScVal::Symbol(s.as_bytes().to_vec()))
    }

    /// A vector of values.
    pub fn vec(items: Vec<ScVal>) -> ScVal {
        ScVal::Vec(Some(items))
    }
}

fn put_u256(w: &mut Vec<u8>, v: &[u8; 32]) {
    w.extend_from_slice(v);
}

impl Xdr for ScVal {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            ScVal::Bool(b) => {
                put_u32(w, 0);
                put_u32(w, u32::from(*b));
            }
            ScVal::Void => put_u32(w, 1),
            ScVal::Error(e) => {
                put_u32(w, 2);
                e.write(w)?;
            }
            ScVal::U32(x) => {
                put_u32(w, 3);
                put_u32(w, *x);
            }
            ScVal::I32(x) => {
                put_u32(w, 4);
                put_i32(w, *x);
            }
            ScVal::U64(x) => {
                put_u32(w, 5);
                put_u64(w, *x);
            }
            ScVal::I64(x) => {
                put_u32(w, 6);
                put_i64(w, *x);
            }
            ScVal::Timepoint(x) => {
                put_u32(w, 7);
                put_u64(w, *x);
            }
            ScVal::Duration(x) => {
                put_u32(w, 8);
                put_u64(w, *x);
            }
            ScVal::U128(x) => {
                put_u32(w, 9);
                w.extend_from_slice(&x.to_be_bytes());
            }
            ScVal::I128(x) => {
                put_u32(w, 10);
                w.extend_from_slice(&x.to_be_bytes());
            }
            ScVal::U256(x) => {
                put_u32(w, 11);
                put_u256(w, x);
            }
            ScVal::I256(x) => {
                put_u32(w, 12);
                put_u256(w, x);
            }
            ScVal::Bytes(b) => {
                put_u32(w, 13);
                put_opaque(w, b, UNBOUNDED)?;
            }
            ScVal::String(s) => {
                put_u32(w, 14);
                put_opaque(w, s, UNBOUNDED)?;
            }
            ScVal::Symbol(s) => {
                put_u32(w, 15);
                put_opaque(w, s, SC_SYMBOL_LIMIT)?;
            }
            ScVal::Vec(v) => {
                put_u32(w, 16);
                super::put_option(w, v, |w, v| put_vec(w, v))?;
            }
            ScVal::Map(m) => {
                put_u32(w, 17);
                super::put_option(w, m, |w, m| put_vec(w, m))?;
            }
            ScVal::Address(a) => {
                put_u32(w, 18);
                a.write(w)?;
            }
            ScVal::ContractInstance(i) => {
                put_u32(w, 19);
                i.executable.write(w)?;
                super::put_option(w, &i.storage, |w, m| put_vec(w, m))?;
            }
            ScVal::LedgerKeyContractInstance => put_u32(w, 20),
            ScVal::LedgerKeyNonce(n) => {
                put_u32(w, 21);
                put_i64(w, *n);
            }
            ScVal::ExecutableTag(t) => {
                put_u32(w, 22);
                put_opaque(w, t, UNBOUNDED)?;
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.nested(|r| {
            Ok(match r.u32()? {
                0 => ScVal::Bool(r.bool()?),
                1 => ScVal::Void,
                2 => ScVal::Error(ScError::read(r)?),
                3 => ScVal::U32(r.u32()?),
                4 => ScVal::I32(r.i32()?),
                5 => ScVal::U64(r.u64()?),
                6 => ScVal::I64(r.i64()?),
                7 => ScVal::Timepoint(r.u64()?),
                8 => ScVal::Duration(r.u64()?),
                9 => ScVal::U128(u128::from_be_bytes(r.array()?)),
                10 => ScVal::I128(i128::from_be_bytes(r.array()?)),
                11 => ScVal::U256(r.array()?),
                12 => ScVal::I256(r.array()?),
                13 => ScVal::Bytes(r.var_opaque(UNBOUNDED)?.to_vec()),
                14 => ScVal::String(r.var_opaque(UNBOUNDED)?.to_vec()),
                15 => ScVal::Symbol(r.var_opaque(SC_SYMBOL_LIMIT)?.to_vec()),
                16 => ScVal::Vec(r.option(|r| r.vec(UNBOUNDED, ScVal::read))?),
                17 => ScVal::Map(r.option(|r| r.vec(UNBOUNDED, ScMapEntry::read))?),
                18 => ScVal::Address(ScAddress::read(r)?),
                19 => ScVal::ContractInstance(ScContractInstance {
                    executable: ContractExecutable::read(r)?,
                    storage: r.option(|r| r.vec(UNBOUNDED, ScMapEntry::read))?,
                }),
                20 => ScVal::LedgerKeyContractInstance,
                21 => ScVal::LedgerKeyNonce(r.i64()?),
                22 => ScVal::ExecutableTag(r.var_opaque(UNBOUNDED)?.to_vec()),
                _ => return Err(Error::InvalidData),
            })
        })
    }
}

xdr_methods!(ScVal, "contract value");

/// A `ContractIDPreimage`: what a new contract's id derives from.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ContractIdPreimage {
    /// `CONTRACT_ID_PREIMAGE_FROM_ADDRESS`: a deployer and a salt.
    FromAddress {
        /// The deployer.
        address: ScAddress,
        /// The salt.
        salt: [u8; 32],
    },
    /// `CONTRACT_ID_PREIMAGE_FROM_ASSET`: a classic asset's Stellar Asset
    /// Contract.
    FromAsset(Asset),
}

impl Xdr for ContractIdPreimage {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            ContractIdPreimage::FromAddress { address, salt } => {
                put_u32(w, 0);
                address.write(w)?;
                w.extend_from_slice(salt);
            }
            ContractIdPreimage::FromAsset(a) => {
                put_u32(w, 1);
                a.write(w)?;
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => ContractIdPreimage::FromAddress {
                address: ScAddress::read(r)?,
                salt: r.array()?,
            },
            1 => ContractIdPreimage::FromAsset(Asset::read(r)?),
            _ => return Err(Error::InvalidData),
        })
    }
}

/// `CreateContractArgs`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct CreateContractArgs {
    /// What the contract's id derives from.
    pub contract_id_preimage: ContractIdPreimage,
    /// Its executable.
    pub executable: ContractExecutable,
}

impl CreateContractArgs {
    /// Arguments to create a contract.
    pub fn new(contract_id_preimage: ContractIdPreimage, executable: ContractExecutable) -> Self {
        CreateContractArgs {
            contract_id_preimage,
            executable,
        }
    }
}

impl Xdr for CreateContractArgs {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.contract_id_preimage.write(w)?;
        self.executable.write(w)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(CreateContractArgs {
            contract_id_preimage: ContractIdPreimage::read(r)?,
            executable: ContractExecutable::read(r)?,
        })
    }
}

/// `CreateContractArgsV2`: with constructor arguments.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct CreateContractArgsV2 {
    /// What the contract's id derives from.
    pub contract_id_preimage: ContractIdPreimage,
    /// Its executable.
    pub executable: ContractExecutable,
    /// The constructor's arguments.
    pub constructor_args: Vec<ScVal>,
}

impl CreateContractArgsV2 {
    /// Arguments to create a contract and run its constructor.
    pub fn new(
        contract_id_preimage: ContractIdPreimage,
        executable: ContractExecutable,
        constructor_args: Vec<ScVal>,
    ) -> Self {
        CreateContractArgsV2 {
            contract_id_preimage,
            executable,
            constructor_args,
        }
    }
}

impl Xdr for CreateContractArgsV2 {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.contract_id_preimage.write(w)?;
        self.executable.write(w)?;
        put_vec(w, &self.constructor_args)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(CreateContractArgsV2 {
            contract_id_preimage: ContractIdPreimage::read(r)?,
            executable: ContractExecutable::read(r)?,
            constructor_args: r.vec(UNBOUNDED, ScVal::read)?,
        })
    }
}

/// `InvokeContractArgs`: a contract, a function and its arguments.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct InvokeContractArgs {
    /// The contract.
    pub contract_address: ScAddress,
    /// The function (an `SCSymbol`).
    pub function_name: Vec<u8>,
    /// The arguments.
    pub args: Vec<ScVal>,
}

impl InvokeContractArgs {
    /// A call of `function_name` (see [`ScVal::symbol`] for the rules).
    pub fn new(
        contract_address: ScAddress,
        function_name: &str,
        args: Vec<ScVal>,
    ) -> Result<Self, Error> {
        let ScVal::Symbol(function_name) = ScVal::symbol(function_name)? else {
            unreachable!("a symbol")
        };
        Ok(InvokeContractArgs {
            contract_address,
            function_name,
            args,
        })
    }
}

impl Xdr for InvokeContractArgs {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.contract_address.write(w)?;
        put_opaque(w, &self.function_name, SC_SYMBOL_LIMIT)?;
        put_vec(w, &self.args)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(InvokeContractArgs {
            contract_address: ScAddress::read(r)?,
            function_name: r.var_opaque(SC_SYMBOL_LIMIT)?.to_vec(),
            args: r.vec(UNBOUNDED, ScVal::read)?,
        })
    }
}

/// A `HostFunction`: what an `InvokeHostFunction` operation runs.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum HostFunction {
    /// `HOST_FUNCTION_TYPE_INVOKE_CONTRACT`.
    InvokeContract(InvokeContractArgs),
    /// `HOST_FUNCTION_TYPE_CREATE_CONTRACT`.
    CreateContract(CreateContractArgs),
    /// `HOST_FUNCTION_TYPE_UPLOAD_CONTRACT_WASM`: the Wasm code.
    UploadContractWasm(Vec<u8>),
    /// `HOST_FUNCTION_TYPE_CREATE_CONTRACT_V2`.
    CreateContractV2(CreateContractArgsV2),
}

impl Xdr for HostFunction {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            HostFunction::InvokeContract(a) => {
                put_u32(w, 0);
                a.write(w)
            }
            HostFunction::CreateContract(a) => {
                put_u32(w, 1);
                a.write(w)
            }
            HostFunction::UploadContractWasm(wasm) => {
                put_u32(w, 2);
                put_opaque(w, wasm, UNBOUNDED)
            }
            HostFunction::CreateContractV2(a) => {
                put_u32(w, 3);
                a.write(w)
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => HostFunction::InvokeContract(InvokeContractArgs::read(r)?),
            1 => HostFunction::CreateContract(CreateContractArgs::read(r)?),
            2 => HostFunction::UploadContractWasm(r.var_opaque(UNBOUNDED)?.to_vec()),
            3 => HostFunction::CreateContractV2(CreateContractArgsV2::read(r)?),
            _ => return Err(Error::InvalidData),
        })
    }
}

/// A `SorobanAuthorizedFunction`: a call an authorization entry covers.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum SorobanAuthorizedFunction {
    /// `SOROBAN_AUTHORIZED_FUNCTION_TYPE_CONTRACT_FN`.
    ContractFn(InvokeContractArgs),
    /// `SOROBAN_AUTHORIZED_FUNCTION_TYPE_CREATE_CONTRACT_HOST_FN`.
    CreateContractHostFn(CreateContractArgs),
    /// `SOROBAN_AUTHORIZED_FUNCTION_TYPE_CREATE_CONTRACT_V2_HOST_FN`.
    CreateContractV2HostFn(CreateContractArgsV2),
}

impl Xdr for SorobanAuthorizedFunction {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            SorobanAuthorizedFunction::ContractFn(a) => {
                put_u32(w, 0);
                a.write(w)
            }
            SorobanAuthorizedFunction::CreateContractHostFn(a) => {
                put_u32(w, 1);
                a.write(w)
            }
            SorobanAuthorizedFunction::CreateContractV2HostFn(a) => {
                put_u32(w, 2);
                a.write(w)
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => SorobanAuthorizedFunction::ContractFn(InvokeContractArgs::read(r)?),
            1 => SorobanAuthorizedFunction::CreateContractHostFn(CreateContractArgs::read(r)?),
            2 => SorobanAuthorizedFunction::CreateContractV2HostFn(CreateContractArgsV2::read(r)?),
            _ => return Err(Error::InvalidData),
        })
    }
}

/// A `SorobanAuthorizedInvocation`: a call and the calls it makes that the
/// same authorization covers.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct SorobanAuthorizedInvocation {
    /// The call.
    pub function: SorobanAuthorizedFunction,
    /// The authorized calls it makes.
    pub sub_invocations: Vec<SorobanAuthorizedInvocation>,
}

impl SorobanAuthorizedInvocation {
    /// An invocation without sub-invocations.
    pub fn new(function: SorobanAuthorizedFunction) -> Self {
        SorobanAuthorizedInvocation {
            function,
            sub_invocations: Vec::new(),
        }
    }
}

impl Xdr for SorobanAuthorizedInvocation {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.function.write(w)?;
        put_vec(w, &self.sub_invocations)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.nested(|r| {
            Ok(SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::read(r)?,
                sub_invocations: r.vec(UNBOUNDED, SorobanAuthorizedInvocation::read)?,
            })
        })
    }
}

/// `SorobanAddressCredentials`: an address's signature over an
/// invocation.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct SorobanAddressCredentials {
    /// The authorizing address.
    pub address: ScAddress,
    /// The nonce.
    pub nonce: i64,
    /// The last ledger the signature is valid in.
    pub signature_expiration_ledger: u32,
    /// The signature (for an account, a vector of maps of `public_key` and
    /// `signature`).
    pub signature: ScVal,
}

impl SorobanAddressCredentials {
    /// Credentials, with their signature yet to fill in ([`ScVal::Void`]).
    pub fn new(address: ScAddress, nonce: i64, signature_expiration_ledger: u32) -> Self {
        SorobanAddressCredentials {
            address,
            nonce,
            signature_expiration_ledger,
            signature: ScVal::Void,
        }
    }
}

impl Xdr for SorobanAddressCredentials {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.address.write(w)?;
        put_i64(w, self.nonce);
        put_u32(w, self.signature_expiration_ledger);
        self.signature.write(w)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(SorobanAddressCredentials {
            address: ScAddress::read(r)?,
            nonce: r.i64()?,
            signature_expiration_ledger: r.u32()?,
            signature: ScVal::read(r)?,
        })
    }
}

/// A `SorobanDelegateSignature`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct SorobanDelegateSignature {
    /// The delegate.
    pub address: ScAddress,
    /// Its signature.
    pub signature: ScVal,
    /// Its own delegates.
    pub nested_delegates: Vec<SorobanDelegateSignature>,
}

impl SorobanDelegateSignature {
    /// A delegate's signature, without nested delegates.
    pub fn new(address: ScAddress, signature: ScVal) -> Self {
        SorobanDelegateSignature {
            address,
            signature,
            nested_delegates: Vec::new(),
        }
    }
}

impl Xdr for SorobanDelegateSignature {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.address.write(w)?;
        self.signature.write(w)?;
        put_vec(w, &self.nested_delegates)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.nested(|r| {
            Ok(SorobanDelegateSignature {
                address: ScAddress::read(r)?,
                signature: ScVal::read(r)?,
                nested_delegates: r.vec(UNBOUNDED, SorobanDelegateSignature::read)?,
            })
        })
    }
}

/// `SorobanCredentials`: who authorizes an invocation.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum SorobanCredentials {
    /// `SOROBAN_CREDENTIALS_SOURCE_ACCOUNT`: the transaction's (or the
    /// operation's) source account, by its signature on the transaction.
    SourceAccount,
    /// `SOROBAN_CREDENTIALS_ADDRESS`.
    Address(SorobanAddressCredentials),
    /// `SOROBAN_CREDENTIALS_ADDRESS_V2`.
    AddressV2(SorobanAddressCredentials),
    /// `SOROBAN_CREDENTIALS_ADDRESS_WITH_DELEGATES`.
    AddressWithDelegates {
        /// The address's credentials.
        address_credentials: SorobanAddressCredentials,
        /// The delegates' signatures.
        delegates: Vec<SorobanDelegateSignature>,
    },
}

impl Xdr for SorobanCredentials {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            SorobanCredentials::SourceAccount => {
                put_u32(w, 0);
                Ok(())
            }
            SorobanCredentials::Address(a) => {
                put_u32(w, 1);
                a.write(w)
            }
            SorobanCredentials::AddressV2(a) => {
                put_u32(w, 2);
                a.write(w)
            }
            SorobanCredentials::AddressWithDelegates {
                address_credentials,
                delegates,
            } => {
                put_u32(w, 3);
                address_credentials.write(w)?;
                put_vec(w, delegates)
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u32()? {
            0 => SorobanCredentials::SourceAccount,
            1 => SorobanCredentials::Address(SorobanAddressCredentials::read(r)?),
            2 => SorobanCredentials::AddressV2(SorobanAddressCredentials::read(r)?),
            3 => SorobanCredentials::AddressWithDelegates {
                address_credentials: SorobanAddressCredentials::read(r)?,
                delegates: r.vec(UNBOUNDED, SorobanDelegateSignature::read)?,
            },
            _ => return Err(Error::InvalidData),
        })
    }
}

/// A `SorobanAuthorizationEntry`: credentials and the invocation tree they
/// authorize.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct SorobanAuthorizationEntry {
    /// Who authorizes.
    pub credentials: SorobanCredentials,
    /// What.
    pub root_invocation: SorobanAuthorizedInvocation,
}

impl SorobanAuthorizationEntry {
    /// An authorization entry.
    pub fn new(
        credentials: SorobanCredentials,
        root_invocation: SorobanAuthorizedInvocation,
    ) -> Self {
        SorobanAuthorizationEntry {
            credentials,
            root_invocation,
        }
    }
}

impl Xdr for SorobanAuthorizationEntry {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.credentials.write(w)?;
        self.root_invocation.write(w)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(SorobanAuthorizationEntry {
            credentials: SorobanCredentials::read(r)?,
            root_invocation: SorobanAuthorizedInvocation::read(r)?,
        })
    }
}

xdr_methods!(SorobanAuthorizationEntry, "Soroban authorization entry");

/// An `InvokeHostFunctionOp`: a host function and its authorizations.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct InvokeHostFunctionOp {
    /// The function.
    pub host_function: HostFunction,
    /// The authorizations it needs beyond the source account's.
    pub auth: Vec<SorobanAuthorizationEntry>,
}

impl InvokeHostFunctionOp {
    /// An invocation without authorization entries.
    pub fn new(host_function: HostFunction) -> Self {
        InvokeHostFunctionOp {
            host_function,
            auth: Vec::new(),
        }
    }
}

impl Xdr for InvokeHostFunctionOp {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.host_function.write(w)?;
        put_vec(w, &self.auth)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(InvokeHostFunctionOp {
            host_function: HostFunction::read(r)?,
            auth: r.vec(UNBOUNDED, SorobanAuthorizationEntry::read)?,
        })
    }
}

/// A `LedgerFootprint`: the ledger entries a Soroban transaction reads and
/// writes.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct LedgerFootprint {
    /// Entries only read.
    pub read_only: Vec<LedgerKey>,
    /// Entries read and written.
    pub read_write: Vec<LedgerKey>,
}

impl LedgerFootprint {
    /// An empty footprint.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Xdr for LedgerFootprint {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        put_vec(w, &self.read_only)?;
        put_vec(w, &self.read_write)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(LedgerFootprint {
            read_only: r.vec(UNBOUNDED, LedgerKey::read)?,
            read_write: r.vec(UNBOUNDED, LedgerKey::read)?,
        })
    }
}

/// `SorobanResources`: the footprint and the resources a transaction may
/// use.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct SorobanResources {
    /// The footprint.
    pub footprint: LedgerFootprint,
    /// CPU instructions.
    pub instructions: u32,
    /// Bytes read from disk.
    pub disk_read_bytes: u32,
    /// Bytes written.
    pub write_bytes: u32,
}

impl SorobanResources {
    /// No footprint and no resources (fill in the fields).
    pub fn new() -> Self {
        Self::default()
    }
}

impl Xdr for SorobanResources {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        self.footprint.write(w)?;
        put_u32(w, self.instructions);
        put_u32(w, self.disk_read_bytes);
        put_u32(w, self.write_bytes);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(SorobanResources {
            footprint: LedgerFootprint::read(r)?,
            instructions: r.u32()?,
            disk_read_bytes: r.u32()?,
            write_bytes: r.u32()?,
        })
    }
}

/// `SorobanTransactionData`: a Soroban transaction's extension (`ext` v1 of
/// [`Transaction`](super::Transaction)).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct SorobanTransactionData {
    /// The `SorobanResourcesExtV0` (`ext` v1): indices into the footprint's
    /// read-write entries of the archived entries to restore; `None` is
    /// `ext` v0.
    pub archived_soroban_entries: Option<Vec<u32>>,
    /// The resources.
    pub resources: SorobanResources,
    /// The fee for them, in stroops (part of the transaction's fee).
    pub resource_fee: i64,
}

impl SorobanTransactionData {
    /// Transaction data for `resources` and `resource_fee`.
    pub fn new(resources: SorobanResources, resource_fee: i64) -> Self {
        SorobanTransactionData {
            archived_soroban_entries: None,
            resources,
            resource_fee,
        }
    }
}

impl Xdr for SorobanTransactionData {
    fn write(&self, w: &mut Vec<u8>) -> Result<(), Error> {
        match &self.archived_soroban_entries {
            None => put_u32(w, 0),
            Some(v) => {
                put_u32(w, 1);
                put_len(w, v.len())?;
                v.iter().for_each(|i| put_u32(w, *i));
            }
        }
        self.resources.write(w)?;
        put_i64(w, self.resource_fee);
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let archived_soroban_entries = match r.u32()? {
            0 => None,
            1 => Some(r.vec(UNBOUNDED, Reader::u32)?),
            _ => return Err(Error::InvalidData),
        };
        Ok(SorobanTransactionData {
            archived_soroban_entries,
            resources: SorobanResources::read(r)?,
            resource_fee: r.i64()?,
        })
    }
}

xdr_methods!(SorobanTransactionData, "Soroban transaction data");
