//! Bitcoin Cash script verification: the Bitcoin Cash VM ("CashVM") as of
//! the May 15, 2026 upgrade, a port of Bitcoin Cash Node's interpreter
//! (`src/script/interpreter.cpp` at commit
//! `30f467a6c3d27d1c1034db583e17515bda284ccf`, after v29.2.0).
//!
//! It verifies an input against the output it spends, with:
//!
//! - `SIGHASH_FORKID` signature hashes (the BIP-143-style preimage of
//!   [`RawTx::bch_sighash`](crate::btcraw::RawTx::bch_sighash), with the
//!   spent output's CashTokens prefix and `SIGHASH_UTXOS`);
//! - ECDSA and 64-byte Schnorr signatures ([`verify_bch_schnorr`]) in
//!   `OP_CHECKSIG`, `OP_CHECKDATASIG` and `OP_CHECKMULTISIG`, whose dummy
//!   element selects the Schnorr bitfield mode;
//! - the re-enabled and added opcodes (`OP_CAT`, `OP_SPLIT`, `OP_NUM2BIN`,
//!   `OP_BIN2NUM`, `OP_AND`/`OR`/`XOR`, `OP_MUL`/`DIV`/`MOD`,
//!   `OP_REVERSEBYTES`), native introspection (`OP_INPUTINDEX` through
//!   `OP_OUTPUTTOKENAMOUNT`), P2SH and P2SH32;
//! - the May 2025 VM limits (CHIP-2021-05-vm-limits: an operation cost and a
//!   hash iteration budget proportional to the input's size, 10 000-byte
//!   stack elements) and arbitrary-precision arithmetic (CHIP-2024-07-BigInt,
//!   numbers up to 79 999 bits), behind [`SCRIPT_ENABLE_MAY2025`];
//! - the May 2026 upgrade behind [`SCRIPT_ENABLE_MAY2026`]: loops
//!   (CHIP-2021-05-loops, `OP_BEGIN`/`OP_UNTIL`), functions
//!   (CHIP-2025-05-functions, `OP_DEFINE`/`OP_INVOKE`), and the bitwise
//!   operations (CHIP-2025-05-bitwise: `OP_INVERT`, `OP_LSHIFTNUM`,
//!   `OP_RSHIFTNUM`, `OP_LSHIFTBIN`, `OP_RSHIFTBIN`). Pay-to-Script
//!   (CHIP-2024-12-P2S) changes relay policy and the token commitment length
//!   only, outside the VM.
//!
//! The rules from the May 2023 upgrade (CashTokens, P2SH32) on are modelled;
//! [`SCRIPT_ENABLE_MAY2025`] and [`SCRIPT_ENABLE_MAY2026`] select the 2023,
//! 2025 or 2026 VM. `SIGHASH_FORKID`, `STRICTENC`, Schnorr multisig, token
//! introspection and P2SH32 are always enabled, as on the chain since then.
//!
//! [`BCH_BLOCK_SCRIPT_VERIFY_FLAGS`] are the consensus rules,
//! [`BCH_STANDARD_SCRIPT_VERIFY_FLAGS`] Bitcoin Cash Node's relay policy.
//! Transaction-level rules (token amounts, sizes, values, the standardness of
//! outputs) are not checked here, except the per-transaction SigChecks limit
//! of [`verify_bch_tx`].
//!
//! It is tested against libauth's VMB test suite, the cross-implementation
//! vectors Bitcoin Cash Node also runs (see the tests for the counts).
//!
//! # Example
//!
//! ```
//! use outscript::btcraw::{PrevOut, RawTx, RawTxIn, RawTxOut};
//! use outscript::btcscript::bch::{BCH_STANDARD_SCRIPT_VERIFY_FLAGS, verify_bch_input};
//!
//! // OP_2 OP_3 OP_MUL OP_6 OP_EQUAL: OP_MUL is enabled on Bitcoin Cash
//! let spk = [0x52, 0x53, 0x95, 0x56, 0x87];
//! let prevouts = [PrevOut { amount: 10_000, script: &spk }];
//! let inputs = [RawTxIn { txid: [0x11; 32], vout: 0, script_sig: &[], sequence: 0, witness: &[] }];
//! let outputs = [RawTxOut { amount: 9_000, script: &[0x6a] }];
//! let tx = RawTx { version: 2, inputs: &inputs, outputs: &outputs, locktime: 0 };
//!
//! let metrics = verify_bch_input(&tx, 0, &prevouts, BCH_STANDARD_SCRIPT_VERIFY_FLAGS)?;
//! assert_eq!(metrics.sig_checks(), 0);
//! # Ok::<(), outscript::Error>(())
//! ```

use purecrypto::bignum::{MontModulus, Uint};
use purecrypto::ec::secp256k1::{AffinePoint, ProjectivePoint, Scalar};

use crate::Error;
use crate::btcraw::{PrevOut, RawTx, SegwitV0Midstate};
use crate::cashtoken::{TokenData, split_token_prefix};
use crate::hash::sha256_once;
use crate::prelude::*;

use super::bch_eval::eval;
use super::checker::{parse_der_lax, parse_pubkey};
use super::interpreter::{
    LOCKTIME_THRESHOLD, SEQUENCE_LOCKTIME_DISABLE_FLAG, SEQUENCE_LOCKTIME_MASK,
    SEQUENCE_LOCKTIME_TYPE_FLAG, cast_to_bool,
};
use super::{is_push_only, witness_program};

pub use super::flags::{
    SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY, SCRIPT_VERIFY_CHECKSEQUENCEVERIFY, SCRIPT_VERIFY_CLEANSTACK,
    SCRIPT_VERIFY_DERSIG, SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS, SCRIPT_VERIFY_LOW_S,
    SCRIPT_VERIFY_MINIMALDATA, SCRIPT_VERIFY_MINIMALIF, SCRIPT_VERIFY_NONE, SCRIPT_VERIFY_NULLFAIL,
    SCRIPT_VERIFY_P2SH, SCRIPT_VERIFY_SIGPUSHONLY, SCRIPT_VERIFY_STRICTENC,
};

/// The exception for coins sent to P2SH-wrapped segwit programs (which a
/// bare redeem script could spend) is not allowed (policy).
pub const SCRIPT_DISALLOW_SEGWIT_RECOVERY: u32 = 1 << 20;
/// An input's SigChecks must stay within its scriptSig's density bound
/// (policy, `INPUT_SIGCHECKS`).
pub const SCRIPT_VERIFY_INPUT_SIGCHECKS: u32 = 1 << 22;
/// [`verify_bch_tx`] enforces the per-transaction limit of
/// [`MAX_TX_SIGCHECKS`] SigChecks.
pub const SCRIPT_ENFORCE_SIGCHECKS: u32 = 1 << 23;
/// The May 2025 upgrade: the VM limits (operation cost and hash iteration
/// budgets, 10 000-byte elements, no operation count) and arbitrary-precision
/// integers.
pub const SCRIPT_ENABLE_MAY2025: u32 = 1 << 26;
/// With [`SCRIPT_ENABLE_MAY2025`], the relay costing: hashing costs three
/// times as much and the hash iteration budget is a seventh (policy).
pub const SCRIPT_VM_LIMITS_STANDARD: u32 = 1 << 27;
/// The May 2026 upgrade: loops, functions and the bitwise operations.
pub const SCRIPT_ENABLE_MAY2026: u32 = 1 << 28;

/// The consensus rules of the chain since May 15, 2026, which every block's
/// transactions satisfy (Bitcoin Cash Node's `GetNextBlockScriptFlags`).
pub const BCH_BLOCK_SCRIPT_VERIFY_FLAGS: u32 = SCRIPT_VERIFY_P2SH
    | SCRIPT_VERIFY_DERSIG
    | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY
    | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY
    | SCRIPT_VERIFY_STRICTENC
    | SCRIPT_VERIFY_LOW_S
    | SCRIPT_VERIFY_NULLFAIL
    | SCRIPT_VERIFY_SIGPUSHONLY
    | SCRIPT_VERIFY_CLEANSTACK
    | SCRIPT_VERIFY_MINIMALDATA
    | SCRIPT_ENFORCE_SIGCHECKS
    | SCRIPT_ENABLE_MAY2025
    | SCRIPT_ENABLE_MAY2026;

/// The relay policy of Bitcoin Cash Node since May 15, 2026: the consensus
/// rules and the standardness ones (`GetMemPoolScriptFlags`).
pub const BCH_STANDARD_SCRIPT_VERIFY_FLAGS: u32 = BCH_BLOCK_SCRIPT_VERIFY_FLAGS
    | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS
    | SCRIPT_DISALLOW_SEGWIT_RECOVERY
    | SCRIPT_VERIFY_INPUT_SIGCHECKS
    | SCRIPT_VM_LIMITS_STANDARD;

/// The most SigChecks a transaction may have (`MAX_TX_SIGCHECKS`).
pub const MAX_TX_SIGCHECKS: u32 = 3000;

pub mod opcodes {
    //! The opcodes Bitcoin Cash defines differently from Bitcoin, with Bitcoin
    //! Cash Node's names; the others are in
    //! [`btcscript::opcodes`](crate::btcscript::opcodes).
    #![allow(missing_docs)]

    pub const OP_BEGIN: u8 = 0x65;
    pub const OP_UNTIL: u8 = 0x66;
    pub const OP_SPLIT: u8 = 0x7f;
    pub const OP_NUM2BIN: u8 = 0x80;
    pub const OP_BIN2NUM: u8 = 0x81;
    pub const OP_DEFINE: u8 = 0x89;
    pub const OP_INVOKE: u8 = 0x8a;
    pub const OP_LSHIFTNUM: u8 = 0x8d;
    pub const OP_RSHIFTNUM: u8 = 0x8e;
    pub const OP_LSHIFTBIN: u8 = 0x98;
    pub const OP_RSHIFTBIN: u8 = 0x99;
    pub const OP_CHECKDATASIG: u8 = 0xba;
    pub const OP_CHECKDATASIGVERIFY: u8 = 0xbb;
    pub const OP_REVERSEBYTES: u8 = 0xbc;
    pub const OP_INPUTINDEX: u8 = 0xc0;
    pub const OP_ACTIVEBYTECODE: u8 = 0xc1;
    pub const OP_TXVERSION: u8 = 0xc2;
    pub const OP_TXINPUTCOUNT: u8 = 0xc3;
    pub const OP_TXOUTPUTCOUNT: u8 = 0xc4;
    pub const OP_TXLOCKTIME: u8 = 0xc5;
    pub const OP_UTXOVALUE: u8 = 0xc6;
    pub const OP_UTXOBYTECODE: u8 = 0xc7;
    pub const OP_OUTPOINTTXHASH: u8 = 0xc8;
    pub const OP_OUTPOINTINDEX: u8 = 0xc9;
    pub const OP_INPUTBYTECODE: u8 = 0xca;
    pub const OP_INPUTSEQUENCENUMBER: u8 = 0xcb;
    pub const OP_OUTPUTVALUE: u8 = 0xcc;
    pub const OP_OUTPUTBYTECODE: u8 = 0xcd;
    pub const OP_UTXOTOKENCATEGORY: u8 = 0xce;
    pub const OP_UTXOTOKENCOMMITMENT: u8 = 0xcf;
    pub const OP_UTXOTOKENAMOUNT: u8 = 0xd0;
    pub const OP_OUTPUTTOKENCATEGORY: u8 = 0xd1;
    pub const OP_OUTPUTTOKENCOMMITMENT: u8 = 0xd2;
    pub const OP_OUTPUTTOKENAMOUNT: u8 = 0xd3;
}

macro_rules! bch_errors {
    ($($(#[$doc:meta])* $variant:ident => $name:literal, $msg:literal;)*) => {
        /// A Bitcoin Cash script verification failure: one variant per error
        /// of Bitcoin Cash Node's `script_error.h`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum BchScriptError {
            $($(#[$doc])* $variant,)*
        }

        impl BchScriptError {
            /// The name of the error in Bitcoin Cash Node's `ScriptError`
            /// enumeration (`"EVAL_FALSE"`, `"OP_COST"`, ...).
            pub const fn name(self) -> &'static str {
                match self {
                    $(BchScriptError::$variant => $name,)*
                }
            }

            /// Bitcoin Cash Node's description of the error
            /// (`ScriptErrorString`).
            pub const fn message(self) -> &'static str {
                match self {
                    $(BchScriptError::$variant => $msg,)*
                }
            }
        }
    };
}

bch_errors! {
    /// An error with no more specific cause.
    Unknown => "UNKNOWN", "unknown error";
    /// The script finished with a false or empty top stack element.
    EvalFalse => "EVAL_FALSE",
        "Script evaluated without error but finished with a false/empty top stack element";
    /// `OP_RETURN` was executed.
    OpReturn => "OP_RETURN", "OP_RETURN was encountered";
    /// A script is over 10 000 bytes.
    ScriptSize => "SCRIPT_SIZE", "Script is too big";
    /// A push or stack element is over the size limit.
    PushSize => "PUSH_SIZE", "Push value size limit exceeded";
    /// Over 201 operations (before the May 2025 upgrade).
    OpCount => "OP_COUNT", "Operation limit exceeded";
    /// Over 1 000 stack, altstack and function table entries.
    StackSize => "STACK_SIZE", "Stack size limit exceeded";
    /// A multisig signature count is negative or over the key count.
    SigCount => "SIG_COUNT", "Signature count negative or greater than pubkey count";
    /// A multisig key count is negative or over 20.
    PubkeyCount => "PUBKEY_COUNT", "Pubkey count negative or limit exceeded";
    /// The input has more SigChecks than its size allows (policy).
    InputSigchecks => "INPUT_SIGCHECKS", "Input SigChecks limit exceeded";
    /// The operands of a bitwise operation differ in size.
    InvalidOperandSize => "INVALID_OPERAND_SIZE", "Invalid operand size";
    /// A number is outside the 32-bit range.
    InvalidNumberRange32Bit => "INVALID_NUMBER_RANGE_32_BIT",
        "Given operand is not a number within the valid range [-2^31 + 1, 2^31 - 1]";
    /// `OP_NUM2BIN` cannot fit the number in the size asked.
    ImpossibleEncoding => "IMPOSSIBLE_ENCODING", "The requested encoding is impossible to satisfy";
    /// The `OP_SPLIT` position is outside the element.
    InvalidSplitRange => "INVALID_SPLIT_RANGE", "Invalid OP_SPLIT range";
    /// The Schnorr multisig bitfield does not select as many keys as there are
    /// signatures.
    InvalidBitCount => "INVALID_BIT_COUNT", "Invalid number of bit set in OP_CHECKMULTISIG";
    /// `OP_VERIFY` failed.
    Verify => "VERIFY", "Script failed an OP_VERIFY operation";
    /// `OP_EQUALVERIFY` failed.
    EqualVerify => "EQUALVERIFY", "Script failed an OP_EQUALVERIFY operation";
    /// `OP_CHECKMULTISIGVERIFY` failed.
    CheckMultisigVerify => "CHECKMULTISIGVERIFY", "Script failed an OP_CHECKMULTISIGVERIFY operation";
    /// `OP_CHECKSIGVERIFY` failed.
    CheckSigVerify => "CHECKSIGVERIFY", "Script failed an OP_CHECKSIGVERIFY operation";
    /// `OP_CHECKDATASIGVERIFY` failed.
    CheckDataSigVerify => "CHECKDATASIGVERIFY", "Script failed an OP_CHECKDATASIGVERIFY operation";
    /// `OP_NUMEQUALVERIFY` failed.
    NumEqualVerify => "NUMEQUALVERIFY", "Script failed an OP_NUMEQUALVERIFY operation";
    /// An opcode is missing (truncated push) or not understood.
    BadOpcode => "BAD_OPCODE", "Opcode missing or not understood";
    /// A disabled opcode appears.
    DisabledOpcode => "DISABLED_OPCODE", "Attempted to use a disabled opcode";
    /// An operation needs more stack elements.
    InvalidStackOperation => "INVALID_STACK_OPERATION", "Operation not valid with the current stack size";
    /// An operation needs more altstack elements.
    InvalidAltstackOperation => "INVALID_ALTSTACK_OPERATION",
        "Operation not valid with the current altstack size";
    /// `OP_IF`/`OP_ELSE`/`OP_ENDIF` are unbalanced.
    UnbalancedConditional => "UNBALANCED_CONDITIONAL", "Invalid OP_IF construction";
    /// Conditionals and loops are improperly nested.
    UnbalancedControlFlow => "UNBALANCED_CONTROL_FLOW", "Invalid control flow construction";
    /// `OP_DIV` by zero.
    DivByZero => "DIV_BY_ZERO", "Division by zero error";
    /// `OP_MOD` by zero.
    ModByZero => "MOD_BY_ZERO", "Modulo by zero error";
    /// The Schnorr multisig bitfield has the wrong size.
    InvalidBitfieldSize => "INVALID_BITFIELD_SIZE", "Bitfield of unexpected size error";
    /// The Schnorr multisig bitfield selects a key that does not exist.
    InvalidBitRange => "INVALID_BIT_RANGE", "Bitfield's bit out of the expected range";
    /// A negative lock time.
    NegativeLocktime => "NEGATIVE_LOCKTIME", "Negative locktime";
    /// The lock time requirement is not met.
    UnsatisfiedLocktime => "UNSATISFIED_LOCKTIME", "Locktime requirement not satisfied";
    /// The signature hash type is undefined or not allowed.
    SigHashtype => "SIG_HASHTYPE", "Signature hash type missing or not understood";
    /// The signature is not strict DER.
    SigDer => "SIG_DER", "Non-canonical DER signature";
    /// A push is not minimal.
    MinimalData => "MINIMALDATA", "Data push larger than necessary";
    /// The scriptSig contains a non-push operation.
    SigPushOnly => "SIG_PUSHONLY", "Only push operators allowed in signatures";
    /// The signature's S is above half the group order.
    SigHighS => "SIG_HIGH_S", "Non-canonical signature: S value is unnecessarily high";
    /// The public key is neither compressed nor uncompressed.
    PubkeyType => "PUBKEYTYPE", "Public key is neither compressed or uncompressed";
    /// More than one element remains on the stack.
    CleanStack => "CLEANSTACK", "Extra items left on stack after execution";
    /// The `OP_IF`/`OP_NOTIF` argument is not minimal.
    MinimalIf => "MINIMALIF", "OP_IF/NOTIF argument must be minimal";
    /// A failed signature check has a non-empty signature.
    SigNullFail => "NULLFAIL", "Signature must be zero for failed CHECK(MULTI)SIG operation";
    /// A number is not minimally encoded.
    MinimalNum => "MINIMALNUM", "Number encoding must be minimal";
    /// A 64-byte (Schnorr) signature in legacy `OP_CHECKMULTISIG`.
    SigBadLength => "SIG_BADLENGTH", "Signature cannot be 65 bytes in CHECKMULTISIG";
    /// A non-Schnorr signature in Schnorr multisig.
    SigNonSchnorr => "SIG_NONSCHNORR", "Only Schnorr signatures allowed in this operation";
    /// An upgradable NOP was executed.
    DiscourageUpgradableNops => "DISCOURAGE_UPGRADABLE_NOPS", "NOPx reserved for soft-fork upgrades";
    /// The signature uses `SIGHASH_FORKID` where it is not enabled.
    IllegalForkId => "ILLEGAL_FORKID", "Illegal use of SIGHASH_FORKID";
    /// The signature does not use `SIGHASH_FORKID`.
    MustUseForkId => "MUST_USE_FORKID", "Signature must use SIGHASH_FORKID";
    /// The transaction has more than [`MAX_TX_SIGCHECKS`] SigChecks.
    SigchecksLimitExceeded => "SIGCHECKS_LIMIT_EXCEEDED", "Validation resources exceeded (SigChecks)";
    /// A number is outside the 64-bit range.
    InvalidNumberRange64Bit => "INVALID_NUMBER_RANGE_64_BIT",
        "Given operand is not a number within the valid range [-2^63 + 1, 2^63 - 1]";
    /// An introspection or signature opcode without a transaction.
    ContextNotPresent => "CONTEXT_NOT_PRESENT", "Script execution context lacks introspection data";
    /// An introspection input index out of range.
    InvalidTxInputIndex => "INVALID_TX_INPUT_INDEX", "The specified transaction input index is out of range";
    /// An introspection output index out of range.
    InvalidTxOutputIndex => "INVALID_TX_OUTPUT_INDEX",
        "The specified transaction output index is out of range";
    /// The operation cost budget is exhausted.
    OpCost => "OP_COST", "VM cost limit exceeded";
    /// The hash iteration budget is exhausted.
    TooManyHashIters => "TOO_MANY_HASH_ITERS", "Hash iteration limit exceeded";
    /// Over 100 nested conditionals (the May 2025 rule).
    ConditionalStackDepth => "CONDITIONAL_STACK_DEPTH", "Conditional depth limit exceeded";
    /// A number is outside the range of 79 999 bits.
    InvalidNumberRangeBigInt => "INVALID_NUMBER_RANGE_BIG_INT",
        "Given operand is not a number within the valid range [-2^79,999 + 1, 2^79,999 - 1]";
    /// Over 100 nested conditionals, loops and function calls.
    ControlStackDepth => "CONTROL_STACK_DEPTH", "Control stack depth limit exceeded";
    /// A function identifier over 7 bytes.
    InvalidFunctionIdentifier => "INVALID_FUNCTION_IDENTIFIER",
        "Function identifier is not within the valid range [0, 999]";
    /// `OP_DEFINE` of an identifier already defined.
    FunctionOverwriteDisallowed => "FUNCTION_OVERWRITE_DISALLOWED",
        "Redefinition of an existing function with the same identifier is disallowed";
    /// `OP_INVOKE` of an undefined identifier.
    InvokedUndefinedFunction => "INVOKED_UNDEFINED_FUNCTION", "Attempted to invoke an undefined function";
    /// A negative bit shift.
    InvalidBitShift => "INVALID_BIT_SHIFT", "Given bit shift amount is negative";
}

impl core::fmt::Display for BchScriptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for BchScriptError {}

/// The constant credited to every input's scriptSig size for the VM limit
/// budgets (`INPUT_SCRIPT_SIZE_FIXED_CREDIT`).
const INPUT_SCRIPT_SIZE_FIXED_CREDIT: u64 = 41;
/// The operation cost budget per byte (`OP_COST_BUDGET_PER_INPUT_BYTE`).
const OP_COST_BUDGET_PER_INPUT_BYTE: u64 = 800;
/// The operation cost of a signature check (`SIG_CHECK_COST_FACTOR`).
const SIG_CHECK_COST_FACTOR: i64 = 26_000;
/// The operation cost of every opcode (`OPCODE_COST`).
pub(crate) const OPCODE_COST: i64 = 100;

/// What evaluating an input's scripts cost (Bitcoin Cash Node's
/// `ScriptExecutionMetrics`): its SigChecks, operation cost and hash digest
/// iterations, and the budgets they are held to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BchScriptMetrics {
    pub(crate) sig_checks: u32,
    pub(crate) op_cost: i64,
    pub(crate) hash_iters: i64,
    /// The operation cost and hash iteration budgets, once known.
    pub(crate) limits: Option<(i64, i64)>,
}

impl BchScriptMetrics {
    /// No cost yet, held to the budgets of an input whose scriptSig is
    /// `script_sig_len` bytes under `flags` (which set the relay budgets with
    /// [`SCRIPT_VM_LIMITS_STANDARD`]).
    pub fn with_limits(flags: u32, script_sig_len: usize) -> Self {
        let size = script_sig_len as u64 + INPUT_SCRIPT_SIZE_FIXED_CREDIT;
        let factor = if flags & SCRIPT_VM_LIMITS_STANDARD != 0 {
            1
        } else {
            7
        };
        BchScriptMetrics {
            limits: Some((
                (size * OP_COST_BUDGET_PER_INPUT_BYTE) as i64,
                (size * factor / 2) as i64,
            )),
            ..Default::default()
        }
    }

    /// The SigChecks: one per non-empty signature checked, and for a legacy
    /// multisig with any signature, its key count.
    pub fn sig_checks(&self) -> u32 {
        self.sig_checks
    }

    /// The base operation cost: 100 per opcode, the bytes pushed, and the
    /// operation-specific costs.
    pub fn base_op_cost(&self) -> i64 {
        self.op_cost
    }

    /// The hash digest iterations: 64-byte blocks hashed, signature hashes
    /// included.
    pub fn hash_digest_iterations(&self) -> i64 {
        self.hash_iters
    }

    /// The operation cost the budget is compared with: the base cost, 192
    /// per hash iteration under [`SCRIPT_VM_LIMITS_STANDARD`] (64 otherwise),
    /// and 26 000 per SigCheck (`GetCompositeOpCost`).
    pub fn composite_op_cost(&self, flags: u32) -> i64 {
        let hash_factor = if flags & SCRIPT_VM_LIMITS_STANDARD != 0 {
            192
        } else {
            64
        };
        self.op_cost
            + self.hash_iters * hash_factor
            + self.sig_checks as i64 * SIG_CHECK_COST_FACTOR
    }

    /// The operation cost budget, if set.
    pub fn op_cost_limit(&self) -> Option<i64> {
        self.limits.map(|l| l.0)
    }

    /// The hash digest iteration budget, if set.
    pub fn hash_iterations_limit(&self) -> Option<i64> {
        self.limits.map(|l| l.1)
    }

    pub(crate) fn tally_hash(&mut self, len: usize, two_rounds: bool) {
        self.hash_iters += two_rounds as i64 + 1 + ((len as i64 + 8) / 64);
    }
}

/// An output as the VM sees it: its tokens and its locking bytecode. A field
/// starting with the token prefix byte but not a valid prefix stays whole,
/// without tokens, as Bitcoin Cash Node keeps it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VmOutput<'a> {
    pub(crate) token: Option<TokenData<'a>>,
    pub(crate) bytecode: &'a [u8],
}

impl<'a> VmOutput<'a> {
    fn new(field: &'a [u8]) -> Self {
        match split_token_prefix(field) {
            Ok((token, bytecode)) => VmOutput { token, bytecode },
            Err(_) => VmOutput {
                token: None,
                bytecode: field,
            },
        }
    }
}

/// A transaction with the outputs its inputs spend, and what the signature
/// checks and introspection of its inputs share, computed once (Bitcoin Cash
/// Node's `ScriptExecutionContext` and `PrecomputedTransactionData`).
///
/// Output scripts are whole fields: a CashTokens prefix is followed by the
/// locking bytecode.
#[derive(Debug)]
pub struct BchPrecomputedTx<'a> {
    tx: &'a RawTx<'a>,
    prevouts: &'a [PrevOut<'a>],
    midstate: SegwitV0Midstate,
    pub(crate) spent: Vec<VmOutput<'a>>,
    pub(crate) outputs: Vec<VmOutput<'a>>,
}

impl<'a> BchPrecomputedTx<'a> {
    /// Wraps `tx` and the outputs its inputs spend, one per input in order.
    /// Fails with [`Error::PrevOutCount`] if they do not match the inputs.
    pub fn new(tx: &'a RawTx<'a>, prevouts: &'a [PrevOut<'a>]) -> Result<Self, Error> {
        if prevouts.len() != tx.inputs.len() {
            return Err(Error::PrevOutCount);
        }
        Ok(BchPrecomputedTx {
            tx,
            prevouts,
            midstate: tx.segwit_v0_midstate(),
            spent: prevouts.iter().map(|p| VmOutput::new(p.script)).collect(),
            outputs: tx.outputs.iter().map(|o| VmOutput::new(o.script)).collect(),
        })
    }

    /// The transaction.
    pub fn tx(&self) -> &'a RawTx<'a> {
        self.tx
    }

    /// The outputs spent by the inputs.
    pub fn prevouts(&self) -> &'a [PrevOut<'a>] {
        self.prevouts
    }

    /// The checker of input `index`. Fails with [`Error::InputIndex`] if
    /// there is no such input.
    pub fn checker(&self, index: usize) -> Result<BchTxChecker<'_>, Error> {
        if index >= self.tx.inputs.len() {
            return Err(Error::InputIndex);
        }
        Ok(BchTxChecker { pre: self, index })
    }

    /// Verifies input `index` against the output it spends under `flags`,
    /// returning what it cost.
    ///
    /// Fails with [`Error::InputIndex`] for an index out of range and with
    /// [`Error::BchScript`] when the scripts do not verify.
    pub fn verify_input(&self, index: usize, flags: u32) -> Result<BchScriptMetrics, Error> {
        let checker = self.checker(index)?;
        let script_sig = self.tx.inputs[index].script_sig;
        let script_pubkey = self.spent[index].bytecode;
        verify_bch_script(script_sig, script_pubkey, flags, Some(&checker))
            .map_err(Error::BchScript)
    }

    /// Verifies every input under `flags`, stopping at the first that fails
    /// and returning its index with the error. With
    /// [`SCRIPT_ENFORCE_SIGCHECKS`], the transaction's SigChecks are limited
    /// to [`MAX_TX_SIGCHECKS`] ([`BchScriptError::SigchecksLimitExceeded`],
    /// reported at the input that crosses it).
    pub fn verify_all(&self, flags: u32) -> Result<(), (usize, Error)> {
        let mut sig_checks = 0u32;
        for i in 0..self.tx.inputs.len() {
            let metrics = self.verify_input(i, flags).map_err(|e| (i, e))?;
            sig_checks = sig_checks.saturating_add(metrics.sig_checks);
            if flags & SCRIPT_ENFORCE_SIGCHECKS != 0 && sig_checks > MAX_TX_SIGCHECKS {
                return Err((i, Error::BchScript(BchScriptError::SigchecksLimitExceeded)));
            }
        }
        Ok(())
    }
}

/// The checker of one input of a transaction: `SIGHASH_FORKID` signature
/// hashes, ECDSA and Schnorr signatures, lock times, and the introspection
/// data (Bitcoin Cash Node's `TransactionSignatureChecker` with its
/// `ScriptExecutionContext`).
///
/// Made by [`BchPrecomputedTx::checker`].
#[derive(Debug, Clone, Copy)]
pub struct BchTxChecker<'p> {
    pub(crate) pre: &'p BchPrecomputedTx<'p>,
    pub(crate) index: usize,
}

impl BchTxChecker<'_> {
    /// The index of the input being checked.
    pub fn index(&self) -> usize {
        self.index
    }

    /// The input's scriptSig.
    pub fn script_sig(&self) -> &[u8] {
        self.pre.tx.inputs[self.index].script_sig
    }

    /// Checks a transaction signature (with its hash type byte) against
    /// `pubkey` over `script_code`, returning whether it is valid and how
    /// many bytes the signature hash took (`CheckSig`). Encodings are
    /// checked by the caller.
    pub(crate) fn check_sig(&self, sig: &[u8], pubkey: &[u8], script_code: &[u8]) -> (bool, usize) {
        if parse_pubkey(pubkey).is_none() {
            return (false, 0);
        }
        let Some((&hash_type, sig)) = sig.split_last() else {
            return (false, 0);
        };
        let pre = self.pre;
        let spent = &pre.spent[self.index];
        // the token prefix signed is the parsed one; an invalid prefix stays
        // part of the bytecode and is not signed separately
        let utxo = PrevOut {
            amount: pre.prevouts[self.index].amount,
            script: if spent.token.is_some() {
                pre.prevouts[self.index].script
            } else {
                &[]
            },
        };
        let Ok(sighash) = pre.midstate.bch_sighash(
            pre.tx,
            self.index,
            script_code,
            utxo,
            hash_type as u32,
            pre.prevouts,
        ) else {
            return (false, 0);
        };
        let mut hashed =
            156 + crate::btcvarint::BtcVarInt(script_code.len() as u64).len() + script_code.len();
        if hash_type as u32 & crate::btcraw::BCH_SIGHASH_UTXOS != 0 {
            hashed += 32;
        }
        if let Some(token) = &spent.token {
            hashed += token.encoded_len();
        }
        (verify_signature(sig, pubkey, &sighash), hashed)
    }

    /// `CheckLockTime`: a non-negative operand of at most five bytes.
    pub(crate) fn check_lock_time(&self, lock_time: i64) -> bool {
        let tx = self.pre.tx;
        let tx_lock_time = tx.locktime as i64;
        let threshold = LOCKTIME_THRESHOLD as i64;
        if (tx_lock_time < threshold) != (lock_time < threshold) {
            return false;
        }
        if lock_time > tx_lock_time {
            return false;
        }
        tx.inputs[self.index].sequence != 0xffff_ffff
    }

    /// `CheckSequence`: a non-negative operand of at most five bytes, disable
    /// flag clear.
    pub(crate) fn check_sequence(&self, sequence: i64) -> bool {
        let tx = self.pre.tx;
        let tx_sequence = tx.inputs[self.index].sequence as i64;
        if tx.version < 2 {
            return false;
        }
        if tx_sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
            return false;
        }
        let mask = SEQUENCE_LOCKTIME_TYPE_FLAG | SEQUENCE_LOCKTIME_MASK;
        let tx_masked = tx_sequence & mask;
        let masked = sequence & mask;
        if (tx_masked < SEQUENCE_LOCKTIME_TYPE_FLAG) != (masked < SEQUENCE_LOCKTIME_TYPE_FLAG) {
            return false;
        }
        masked <= tx_masked
    }
}

/// secp256k1's field prime p.
const FIELD_PRIME: Uint<4> = Uint::from_be_bytes(&[
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
]);

/// (p - 1) / 2, the exponent of Euler's criterion.
const HALF_FIELD_PRIME: Uint<4> = Uint::from_be_bytes(&[
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xfe, 0x17,
]);

/// Verifies a Bitcoin Cash Schnorr signature (the scheme of the May 2019
/// upgrade, not BIP-340) of the 32-byte `hash` by `pubkey` (a compressed or
/// uncompressed key): with `sig = r || s`, `e = SHA256(r || compressed(P) ||
/// hash) mod n`, the point `R = sG - eP` must not be infinity, its y must be
/// a quadratic residue, and its x must be r (r below p, s below n).
pub fn verify_bch_schnorr(pubkey: &[u8], hash: &[u8; 32], sig: &[u8; 64]) -> bool {
    let Some(pk) = parse_pubkey(pubkey) else {
        return false;
    };
    let compressed = pk.serialize_compressed();
    let Ok(point) = AffinePoint::from_sec1(&compressed) else {
        return false;
    };
    let r: [u8; 32] = sig[..32].try_into().expect("32 bytes");
    let s: [u8; 32] = sig[32..].try_into().expect("32 bytes");
    let mut p_bytes = [0u8; 32];
    FIELD_PRIME.write_be_bytes(&mut p_bytes);
    if r >= p_bytes {
        return false;
    }
    let Ok(s) = Scalar::from_bytes_be(&s) else {
        return false;
    };
    let mut preimage = [0u8; 97];
    preimage[..32].copy_from_slice(&r);
    preimage[32..65].copy_from_slice(&compressed);
    preimage[65..].copy_from_slice(hash);
    let e = Scalar::from_bytes_be_reduce(&sha256_once(&preimage));
    let big_r = ProjectivePoint::mul_generator(&s).add(&point.to_projective().mul(&e.negate()));
    let Some(big_r) = big_r.to_affine() else {
        return false;
    };
    if big_r.x_bytes() != r {
        return false;
    }
    // Euler's criterion: y^((p-1)/2) is 1 for a quadratic residue
    let y = Uint::<4>::from_be_bytes(&big_r.y_bytes());
    let modulus = MontModulus::new(FIELD_PRIME);
    modulus.pow_public(&y, &HALF_FIELD_PRIME) == Uint::ONE
}

/// Verifies an ECDSA (lax DER, as consensus parses it) or, when 64 bytes, a
/// Schnorr signature without hash type over `hash` (`VerifySignature`).
pub(crate) fn verify_signature(sig: &[u8], pubkey: &[u8], hash: &[u8; 32]) -> bool {
    if let Ok(sig) = <&[u8; 64]>::try_from(sig) {
        return verify_bch_schnorr(pubkey, hash, sig);
    }
    let (Some(pk), Some((r, s))) = (parse_pubkey(pubkey), parse_der_lax(sig)) else {
        return false;
    };
    pk.verify(hash, &r, &s)
}

/// Reports whether `script` is P2SH (`OP_HASH160 <20> OP_EQUAL`) or P2SH32
/// (`OP_HASH256 <32> OP_EQUAL`), and which.
fn p2sh_kind(script: &[u8]) -> Option<bool> {
    if super::is_p2sh(script) {
        Some(false)
    } else if script.len() == 35 && script[0] == 0xaa && script[1] == 0x20 && script[34] == 0x87 {
        Some(true)
    } else {
        None
    }
}

/// Runs `script` on `stack` under `flags` (Bitcoin Cash Node's
/// `EvalScript`), with the transaction of `checker` for signature checks and
/// introspection, accumulating the cost in `metrics`.
///
/// Without a checker, signature checks fail and introspection fails with
/// [`BchScriptError::ContextNotPresent`]. The VM limit budgets are those of
/// `metrics` ([`BchScriptMetrics::with_limits`]); with the default metrics,
/// or without [`SCRIPT_ENABLE_MAY2025`], there are none.
pub fn eval_bch_script(
    stack: &mut Vec<Vec<u8>>,
    script: &[u8],
    flags: u32,
    checker: Option<&BchTxChecker<'_>>,
    metrics: &mut BchScriptMetrics,
) -> Result<(), BchScriptError> {
    eval(stack, script, flags, checker, metrics)
}

/// Verifies that `script_sig` satisfies `script_pubkey` (the locking bytecode,
/// without token prefix) under `flags` (Bitcoin Cash Node's `VerifyScript`),
/// with the transaction of `checker`, and returns what it cost.
///
/// [`SCRIPT_VERIFY_CLEANSTACK`] is only meaningful with
/// [`SCRIPT_VERIFY_P2SH`], as in Bitcoin Cash Node.
pub fn verify_bch_script(
    script_sig: &[u8],
    script_pubkey: &[u8],
    flags: u32,
    checker: Option<&BchTxChecker<'_>>,
) -> Result<BchScriptMetrics, BchScriptError> {
    // FORKID is always enabled, which implies strict encodings
    let flags = flags | SCRIPT_VERIFY_STRICTENC;
    if flags & SCRIPT_VERIFY_SIGPUSHONLY != 0 && !is_push_only(script_sig) {
        return Err(BchScriptError::SigPushOnly);
    }
    let mut metrics = if flags & SCRIPT_ENABLE_MAY2025 != 0 {
        BchScriptMetrics::with_limits(flags, script_sig.len())
    } else {
        BchScriptMetrics::default()
    };
    let mut stack = Vec::new();
    eval(&mut stack, script_sig, flags, checker, &mut metrics)?;
    let p2sh = if flags & SCRIPT_VERIFY_P2SH != 0 {
        p2sh_kind(script_pubkey)
    } else {
        None
    };
    let stack_copy = if p2sh.is_some() {
        stack.clone()
    } else {
        Vec::new()
    };
    eval(&mut stack, script_pubkey, flags, checker, &mut metrics)?;
    if !stack.last().is_some_and(|top| cast_to_bool(top)) {
        return Err(BchScriptError::EvalFalse);
    }

    if let Some(p2sh_32) = p2sh {
        if !is_push_only(script_sig) {
            return Err(BchScriptError::SigPushOnly);
        }
        stack = stack_copy;
        let redeem_script = stack.pop().ok_or(BchScriptError::Unknown)?;
        // coins sent to P2SH-wrapped segwit programs can be recovered by
        // pushing the bare program (consensus only, never for P2SH32)
        if flags & SCRIPT_DISALLOW_SEGWIT_RECOVERY == 0
            && !p2sh_32
            && stack.is_empty()
            && witness_program(&redeem_script).is_some()
        {
            return Ok(metrics);
        }
        eval(&mut stack, &redeem_script, flags, checker, &mut metrics)?;
        if !stack.last().is_some_and(|top| cast_to_bool(top)) {
            return Err(BchScriptError::EvalFalse);
        }
    }

    if flags & SCRIPT_VERIFY_CLEANSTACK != 0 && stack.len() != 1 {
        return Err(BchScriptError::CleanStack);
    }

    if flags & SCRIPT_VERIFY_INPUT_SIGCHECKS != 0
        && (script_sig.len() as i64) < metrics.sig_checks as i64 * 43 - 60
    {
        return Err(BchScriptError::InputSigchecks);
    }
    Ok(metrics)
}

/// Verifies input `index` of `tx` against the output it spends under `flags`
/// ([`BCH_STANDARD_SCRIPT_VERIFY_FLAGS`] for relay policy,
/// [`BCH_BLOCK_SCRIPT_VERIFY_FLAGS`] for consensus), returning what it cost.
///
/// `prevouts` are the outputs spent by every input, in order: introspection
/// and `SIGHASH_UTXOS` see all of them. Their scripts are whole fields, with
/// any CashTokens prefix. Fails with [`Error::PrevOutCount`] if they do not
/// match the inputs, [`Error::InputIndex`] if `index` is out of range, and
/// [`Error::BchScript`] when the scripts do not verify.
pub fn verify_bch_input(
    tx: &RawTx<'_>,
    index: usize,
    prevouts: &[PrevOut<'_>],
    flags: u32,
) -> Result<BchScriptMetrics, Error> {
    BchPrecomputedTx::new(tx, prevouts)?.verify_input(index, flags)
}

/// Verifies every input of `tx` against the outputs they spend (`prevouts`,
/// one per input in order) under `flags`, and with
/// [`SCRIPT_ENFORCE_SIGCHECKS`] the transaction's SigChecks limit.
///
/// Fails with the first failing input's error;
/// [`BchPrecomputedTx::verify_all`] also says which input that is.
pub fn verify_bch_tx(tx: &RawTx<'_>, prevouts: &[PrevOut<'_>], flags: u32) -> Result<(), Error> {
    BchPrecomputedTx::new(tx, prevouts)?
        .verify_all(flags)
        .map_err(|(_, e)| e)
}

#[cfg(test)]
#[path = "bch_tests.rs"]
mod tests;
