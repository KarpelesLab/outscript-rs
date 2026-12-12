//! Bitcoin script verification: checks that an input's scriptSig and witness
//! validly spend the output it references, exactly as Bitcoin Core's
//! interpreter (`src/script/interpreter.cpp`) does.
//!
//! This is a faithful port of Core's `EvalScript` and `VerifyScript`:
//!
//! - every opcode, the disabled ones, and the limits (10 000-byte scripts,
//!   520-byte elements, 201 operations, 1 000 stack and altstack elements, 20
//!   keys per multisig), minimal pushes and numbers, `OP_IF` argument rules;
//! - `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY` against the
//!   transaction;
//! - `OP_CHECKSIG(VERIFY)` and `OP_CHECKMULTISIG(VERIFY)` with lax-DER ECDSA
//!   as consensus parses it (high S included), `FindAndDelete`,
//!   `OP_CODESEPARATOR`, the legacy sighash of every hash type (and its
//!   `SIGHASH_SINGLE` bug), `NULLDUMMY` and `NULLFAIL`;
//! - P2SH, segwit v0 (P2WPKH, P2WSH, nested in P2SH, malleation rules),
//!   pay-to-anchor, and taproot: key path, script path, BIP-342 tapscript
//!   (`OP_CHECKSIGADD`, `OP_SUCCESSx`, the validation-weight budget, the
//!   annex, minimal `OP_IF` as consensus, empty-signature semantics) and
//!   unknown leaf versions;
//! - every verification flag ([`SCRIPT_VERIFY_P2SH`] and the rest), with the
//!   consensus set [`MANDATORY_SCRIPT_VERIFY_FLAGS`] and the relay policy set
//!   [`STANDARD_SCRIPT_VERIFY_FLAGS`];
//! - [`ScriptError`], one variant per error of Core's `script_error.h`.
//!
//! It is tested against Core's `script_tests.json`, `tx_valid.json`,
//! `tx_invalid.json` and `sighash.json`, all of whose entries pass.
//!
//! Signature hashes come from [`btcraw`](crate::btcraw); signatures are
//! checked through the [`SignatureChecker`] trait, whose transaction-backed
//! implementation is [`TxSignatureChecker`]. [`PrecomputedTx`] computes the
//! midstates shared by a transaction's inputs once.
//!
//! Bitcoin Cash's VM, with its `SIGHASH_FORKID` signature hashes, Schnorr
//! signatures, re-enabled opcodes, introspection, big integers, VM limits,
//! loops and functions, is the separate [`bch`] module. Other dialects, such
//! as BSV's, are out of scope.
//!
//! # Example
//!
//! ```
//! use outscript::btcraw::{PrevOut, RawTx, RawTxIn, RawTxOut};
//! use outscript::btcscript::{STANDARD_SCRIPT_VERIFY_FLAGS, verify_input};
//!
//! // An output anyone can spend with the preimage of a hash:
//! // OP_SHA256 <sha256("secret")> OP_EQUAL
//! let mut spk = vec![0xa8, 0x20];
//! spk.extend_from_slice(&outscript::hash::sha256_once(b"secret"));
//! spk.push(0x87);
//! let prevouts = [PrevOut { amount: 10_000, script: &spk }];
//!
//! let inputs = [RawTxIn {
//!     txid: [0x11; 32],
//!     vout: 0,
//!     script_sig: b"\x06secret", // push "secret"
//!     sequence: 0xffff_ffff,
//!     witness: &[],
//! }];
//! let outputs = [RawTxOut { amount: 9_000, script: &[0x51] }];
//! let tx = RawTx { version: 2, inputs: &inputs, outputs: &outputs, locktime: 0 };
//!
//! verify_input(&tx, 0, &prevouts, STANDARD_SCRIPT_VERIFY_FLAGS)?;
//! # Ok::<(), outscript::Error>(())
//! ```

pub mod bch;
mod bch_eval;
mod bch_num;
mod checker;
mod interpreter;

pub use crate::Error;
use crate::btcraw::{PrevOut, RawTx, get_script_op};
use crate::btcvarint::BtcVarInt;
use crate::crypto::secp256k1::taproot_tweak_with_root;
use crate::hash::sha256_once;
use crate::prelude::*;
use crate::taproot::{merkle_root_from_path, tapleaf_hash};

pub use checker::{NoSignatureChecker, PrecomputedTx, SignatureChecker, TxSignatureChecker};
pub use flags::*;
pub use interpreter::{
    LOCKTIME_THRESHOLD, MAX_OPS_PER_SCRIPT, MAX_PUBKEYS_PER_MULTISIG, MAX_SCRIPT_ELEMENT_SIZE,
    MAX_SCRIPT_SIZE, MAX_STACK_SIZE, VALIDATION_WEIGHT_OFFSET, VALIDATION_WEIGHT_PER_SIGOP_PASSED,
    cast_to_bool, check_signature_encoding, decode_script_num, encode_script_num,
};

use interpreter::{eval_script_with, push_data};
use opcodes::*;

mod flags {
    //! The verification flags, with Bitcoin Core's names and bit values.

    /// No flags: the rules of the original Bitcoin release.
    pub const SCRIPT_VERIFY_NONE: u32 = 0;
    /// Evaluate P2SH subscripts (BIP-16).
    pub const SCRIPT_VERIFY_P2SH: u32 = 1 << 0;
    /// Signatures must be strict DER with a defined hash type, and public keys
    /// compressed or uncompressed (policy only).
    pub const SCRIPT_VERIFY_STRICTENC: u32 = 1 << 1;
    /// Signatures must be strict DER (BIP-66).
    pub const SCRIPT_VERIFY_DERSIG: u32 = 1 << 2;
    /// Signatures must be strict DER with S at most half the group order
    /// (BIP-62 rule 5).
    pub const SCRIPT_VERIFY_LOW_S: u32 = 1 << 3;
    /// The extra element `OP_CHECKMULTISIG` consumes must be empty (BIP-147).
    pub const SCRIPT_VERIFY_NULLDUMMY: u32 = 1 << 4;
    /// The scriptSig may contain only pushes (BIP-62 rule 2).
    pub const SCRIPT_VERIFY_SIGPUSHONLY: u32 = 1 << 5;
    /// Pushes and numbers must be minimally encoded (BIP-62 rules 3 and 4).
    pub const SCRIPT_VERIFY_MINIMALDATA: u32 = 1 << 6;
    /// Executing `OP_NOP1` or `OP_NOP4`..`OP_NOP10` fails (policy).
    pub const SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS: u32 = 1 << 7;
    /// Exactly one element must remain on the stack (BIP-62 rule 6). Only
    /// meaningful with [`SCRIPT_VERIFY_P2SH`] and [`SCRIPT_VERIFY_WITNESS`].
    pub const SCRIPT_VERIFY_CLEANSTACK: u32 = 1 << 8;
    /// `OP_CHECKLOCKTIMEVERIFY` (BIP-65).
    pub const SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY: u32 = 1 << 9;
    /// `OP_CHECKSEQUENCEVERIFY` (BIP-112).
    pub const SCRIPT_VERIFY_CHECKSEQUENCEVERIFY: u32 = 1 << 10;
    /// Segregated witness (BIP-141, BIP-143). Only meaningful with
    /// [`SCRIPT_VERIFY_P2SH`].
    pub const SCRIPT_VERIFY_WITNESS: u32 = 1 << 11;
    /// Witness versions and program sizes reserved for upgrades fail (policy).
    pub const SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM: u32 = 1 << 12;
    /// The argument of `OP_IF`/`OP_NOTIF` in segwit v0 scripts must be empty
    /// or `0x01` (policy; consensus in tapscript).
    pub const SCRIPT_VERIFY_MINIMALIF: u32 = 1 << 13;
    /// A failed signature check requires empty signatures (BIP-146).
    pub const SCRIPT_VERIFY_NULLFAIL: u32 = 1 << 14;
    /// Public keys in segwit v0 scripts must be compressed (policy).
    pub const SCRIPT_VERIFY_WITNESS_PUBKEYTYPE: u32 = 1 << 15;
    /// `OP_CODESEPARATOR` and a signature found by `FindAndDelete` fail
    /// non-segwit scripts (policy).
    pub const SCRIPT_VERIFY_CONST_SCRIPTCODE: u32 = 1 << 16;
    /// Taproot and tapscript (BIP-341, BIP-342).
    pub const SCRIPT_VERIFY_TAPROOT: u32 = 1 << 17;
    /// Unknown taproot leaf versions fail (policy).
    pub const SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION: u32 = 1 << 18;
    /// `OP_SUCCESSx` opcodes fail (policy).
    pub const SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS: u32 = 1 << 19;
    /// Tapscript public keys of unknown types (not 32 bytes) fail (policy).
    pub const SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE: u32 = 1 << 20;

    /// The consensus rules of the current chain: every script soft fork
    /// (Core's `MANDATORY_SCRIPT_VERIFY_FLAGS`).
    pub const MANDATORY_SCRIPT_VERIFY_FLAGS: u32 = SCRIPT_VERIFY_P2SH
        | SCRIPT_VERIFY_DERSIG
        | SCRIPT_VERIFY_NULLDUMMY
        | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY
        | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY
        | SCRIPT_VERIFY_WITNESS
        | SCRIPT_VERIFY_TAPROOT;

    /// The relay policy of Bitcoin Core: the consensus rules and the
    /// standardness ones (Core's `STANDARD_SCRIPT_VERIFY_FLAGS`).
    pub const STANDARD_SCRIPT_VERIFY_FLAGS: u32 = MANDATORY_SCRIPT_VERIFY_FLAGS
        | SCRIPT_VERIFY_STRICTENC
        | SCRIPT_VERIFY_MINIMALDATA
        | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS
        | SCRIPT_VERIFY_CLEANSTACK
        | SCRIPT_VERIFY_MINIMALIF
        | SCRIPT_VERIFY_NULLFAIL
        | SCRIPT_VERIFY_LOW_S
        | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM
        | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE
        | SCRIPT_VERIFY_CONST_SCRIPTCODE
        | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION
        | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS
        | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE;

    /// Each flag by its name without the `SCRIPT_VERIFY_` prefix, as Core's
    /// test data and `GetScriptFlagNames` spell them.
    pub const SCRIPT_VERIFY_FLAG_NAMES: [(&str, u32); 21] = [
        ("P2SH", SCRIPT_VERIFY_P2SH),
        ("STRICTENC", SCRIPT_VERIFY_STRICTENC),
        ("DERSIG", SCRIPT_VERIFY_DERSIG),
        ("LOW_S", SCRIPT_VERIFY_LOW_S),
        ("SIGPUSHONLY", SCRIPT_VERIFY_SIGPUSHONLY),
        ("MINIMALDATA", SCRIPT_VERIFY_MINIMALDATA),
        ("NULLDUMMY", SCRIPT_VERIFY_NULLDUMMY),
        (
            "DISCOURAGE_UPGRADABLE_NOPS",
            SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS,
        ),
        ("CLEANSTACK", SCRIPT_VERIFY_CLEANSTACK),
        ("MINIMALIF", SCRIPT_VERIFY_MINIMALIF),
        ("NULLFAIL", SCRIPT_VERIFY_NULLFAIL),
        ("CHECKLOCKTIMEVERIFY", SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY),
        ("CHECKSEQUENCEVERIFY", SCRIPT_VERIFY_CHECKSEQUENCEVERIFY),
        ("WITNESS", SCRIPT_VERIFY_WITNESS),
        (
            "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM",
            SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM,
        ),
        ("WITNESS_PUBKEYTYPE", SCRIPT_VERIFY_WITNESS_PUBKEYTYPE),
        ("CONST_SCRIPTCODE", SCRIPT_VERIFY_CONST_SCRIPTCODE),
        ("TAPROOT", SCRIPT_VERIFY_TAPROOT),
        (
            "DISCOURAGE_UPGRADABLE_PUBKEYTYPE",
            SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE,
        ),
        ("DISCOURAGE_OP_SUCCESS", SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS),
        (
            "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION",
            SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION,
        ),
    ];
}

/// Parses a comma-separated list of flag names (see
/// [`SCRIPT_VERIFY_FLAG_NAMES`]), as in Core's test data: `""` and `"NONE"`
/// are no flags. Returns `None` for an unknown name.
pub fn parse_flags(names: &str) -> Option<u32> {
    if names.is_empty() || names == "NONE" {
        return Some(SCRIPT_VERIFY_NONE);
    }
    names.split(',').try_fold(0, |acc, name| {
        SCRIPT_VERIFY_FLAG_NAMES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, f)| acc | f)
    })
}

pub mod opcodes {
    //! Script opcodes, with Bitcoin Core's names.
    #![allow(missing_docs)]

    pub const OP_0: u8 = 0x00;
    pub const OP_FALSE: u8 = OP_0;
    pub const OP_PUSHDATA1: u8 = 0x4c;
    pub const OP_PUSHDATA2: u8 = 0x4d;
    pub const OP_PUSHDATA4: u8 = 0x4e;
    pub const OP_1NEGATE: u8 = 0x4f;
    pub const OP_RESERVED: u8 = 0x50;
    pub const OP_1: u8 = 0x51;
    pub const OP_TRUE: u8 = OP_1;
    pub const OP_2: u8 = 0x52;
    pub const OP_3: u8 = 0x53;
    pub const OP_4: u8 = 0x54;
    pub const OP_5: u8 = 0x55;
    pub const OP_6: u8 = 0x56;
    pub const OP_7: u8 = 0x57;
    pub const OP_8: u8 = 0x58;
    pub const OP_9: u8 = 0x59;
    pub const OP_10: u8 = 0x5a;
    pub const OP_11: u8 = 0x5b;
    pub const OP_12: u8 = 0x5c;
    pub const OP_13: u8 = 0x5d;
    pub const OP_14: u8 = 0x5e;
    pub const OP_15: u8 = 0x5f;
    pub const OP_16: u8 = 0x60;
    pub const OP_NOP: u8 = 0x61;
    pub const OP_VER: u8 = 0x62;
    pub const OP_IF: u8 = 0x63;
    pub const OP_NOTIF: u8 = 0x64;
    pub const OP_VERIF: u8 = 0x65;
    pub const OP_VERNOTIF: u8 = 0x66;
    pub const OP_ELSE: u8 = 0x67;
    pub const OP_ENDIF: u8 = 0x68;
    pub const OP_VERIFY: u8 = 0x69;
    pub const OP_RETURN: u8 = 0x6a;
    pub const OP_TOALTSTACK: u8 = 0x6b;
    pub const OP_FROMALTSTACK: u8 = 0x6c;
    pub const OP_2DROP: u8 = 0x6d;
    pub const OP_2DUP: u8 = 0x6e;
    pub const OP_3DUP: u8 = 0x6f;
    pub const OP_2OVER: u8 = 0x70;
    pub const OP_2ROT: u8 = 0x71;
    pub const OP_2SWAP: u8 = 0x72;
    pub const OP_IFDUP: u8 = 0x73;
    pub const OP_DEPTH: u8 = 0x74;
    pub const OP_DROP: u8 = 0x75;
    pub const OP_DUP: u8 = 0x76;
    pub const OP_NIP: u8 = 0x77;
    pub const OP_OVER: u8 = 0x78;
    pub const OP_PICK: u8 = 0x79;
    pub const OP_ROLL: u8 = 0x7a;
    pub const OP_ROT: u8 = 0x7b;
    pub const OP_SWAP: u8 = 0x7c;
    pub const OP_TUCK: u8 = 0x7d;
    pub const OP_CAT: u8 = 0x7e;
    pub const OP_SUBSTR: u8 = 0x7f;
    pub const OP_LEFT: u8 = 0x80;
    pub const OP_RIGHT: u8 = 0x81;
    pub const OP_SIZE: u8 = 0x82;
    pub const OP_INVERT: u8 = 0x83;
    pub const OP_AND: u8 = 0x84;
    pub const OP_OR: u8 = 0x85;
    pub const OP_XOR: u8 = 0x86;
    pub const OP_EQUAL: u8 = 0x87;
    pub const OP_EQUALVERIFY: u8 = 0x88;
    pub const OP_RESERVED1: u8 = 0x89;
    pub const OP_RESERVED2: u8 = 0x8a;
    pub const OP_1ADD: u8 = 0x8b;
    pub const OP_1SUB: u8 = 0x8c;
    pub const OP_2MUL: u8 = 0x8d;
    pub const OP_2DIV: u8 = 0x8e;
    pub const OP_NEGATE: u8 = 0x8f;
    pub const OP_ABS: u8 = 0x90;
    pub const OP_NOT: u8 = 0x91;
    pub const OP_0NOTEQUAL: u8 = 0x92;
    pub const OP_ADD: u8 = 0x93;
    pub const OP_SUB: u8 = 0x94;
    pub const OP_MUL: u8 = 0x95;
    pub const OP_DIV: u8 = 0x96;
    pub const OP_MOD: u8 = 0x97;
    pub const OP_LSHIFT: u8 = 0x98;
    pub const OP_RSHIFT: u8 = 0x99;
    pub const OP_BOOLAND: u8 = 0x9a;
    pub const OP_BOOLOR: u8 = 0x9b;
    pub const OP_NUMEQUAL: u8 = 0x9c;
    pub const OP_NUMEQUALVERIFY: u8 = 0x9d;
    pub const OP_NUMNOTEQUAL: u8 = 0x9e;
    pub const OP_LESSTHAN: u8 = 0x9f;
    pub const OP_GREATERTHAN: u8 = 0xa0;
    pub const OP_LESSTHANOREQUAL: u8 = 0xa1;
    pub const OP_GREATERTHANOREQUAL: u8 = 0xa2;
    pub const OP_MIN: u8 = 0xa3;
    pub const OP_MAX: u8 = 0xa4;
    pub const OP_WITHIN: u8 = 0xa5;
    pub const OP_RIPEMD160: u8 = 0xa6;
    pub const OP_SHA1: u8 = 0xa7;
    pub const OP_SHA256: u8 = 0xa8;
    pub const OP_HASH160: u8 = 0xa9;
    pub const OP_HASH256: u8 = 0xaa;
    pub const OP_CODESEPARATOR: u8 = 0xab;
    pub const OP_CHECKSIG: u8 = 0xac;
    pub const OP_CHECKSIGVERIFY: u8 = 0xad;
    pub const OP_CHECKMULTISIG: u8 = 0xae;
    pub const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
    pub const OP_NOP1: u8 = 0xb0;
    pub const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;
    pub const OP_NOP2: u8 = OP_CHECKLOCKTIMEVERIFY;
    pub const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
    pub const OP_NOP3: u8 = OP_CHECKSEQUENCEVERIFY;
    pub const OP_NOP4: u8 = 0xb3;
    pub const OP_NOP5: u8 = 0xb4;
    pub const OP_NOP6: u8 = 0xb5;
    pub const OP_NOP7: u8 = 0xb6;
    pub const OP_NOP8: u8 = 0xb7;
    pub const OP_NOP9: u8 = 0xb8;
    pub const OP_NOP10: u8 = 0xb9;
    pub const OP_CHECKSIGADD: u8 = 0xba;
    pub const OP_INVALIDOPCODE: u8 = 0xff;

    /// Reports whether `opcode` is an `OP_SUCCESSx` of tapscript (BIP-342),
    /// which makes a tapscript succeed unconditionally.
    pub const fn is_op_success(opcode: u8) -> bool {
        matches!(
            opcode,
            80 | 98 | 126..=129 | 131..=134 | 137..=138 | 141..=142 | 149..=153 | 187..=254
        )
    }
}

/// A script verification failure: one variant per error of Bitcoin Core's
/// `script_error.h` (success, `SCRIPT_ERR_OK`, is `Ok(())`).
///
/// [`name`](Self::name) gives the name Core's test data uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ScriptError {
    /// An error with no more specific cause.
    UnknownError,
    /// The script finished with a false or empty top stack element.
    EvalFalse,
    /// `OP_RETURN` was executed.
    OpReturn,
    /// A script number overflowed or is not minimally encoded.
    ScriptNum,

    // --- max sizes ---
    /// The script is over 10 000 bytes.
    ScriptSize,
    /// A push or witness element is over 520 bytes.
    PushSize,
    /// Over 201 non-push operations.
    OpCount,
    /// Over 1 000 stack and altstack elements.
    StackSize,
    /// A multisig signature count is negative or over the key count.
    SigCount,
    /// A multisig key count is negative or over 20.
    PubkeyCount,

    // --- failed verify operations ---
    /// `OP_VERIFY` failed.
    Verify,
    /// `OP_EQUALVERIFY` failed.
    EqualVerify,
    /// `OP_CHECKMULTISIGVERIFY` failed.
    CheckMultisigVerify,
    /// `OP_CHECKSIGVERIFY` failed.
    CheckSigVerify,
    /// `OP_NUMEQUALVERIFY` failed.
    NumEqualVerify,

    // --- logical, format and canonical errors ---
    /// An opcode is missing (truncated push) or not understood.
    BadOpcode,
    /// A disabled opcode appears.
    DisabledOpcode,
    /// An operation needs more stack elements.
    InvalidStackOperation,
    /// An operation needs more altstack elements.
    InvalidAltstackOperation,
    /// `OP_IF`/`OP_ELSE`/`OP_ENDIF` are unbalanced.
    UnbalancedConditional,

    // --- CHECKLOCKTIMEVERIFY and CHECKSEQUENCEVERIFY ---
    /// A negative lock time.
    NegativeLocktime,
    /// The lock time requirement is not met.
    UnsatisfiedLocktime,

    // --- malleability ---
    /// The signature hash type is missing or undefined.
    SigHashtype,
    /// The signature is not strict DER.
    SigDer,
    /// A push or number is not minimal.
    MinimalData,
    /// The scriptSig contains a non-push operation.
    SigPushOnly,
    /// The signature's S is above half the group order.
    SigHighS,
    /// The extra `OP_CHECKMULTISIG` element is not empty.
    SigNullDummy,
    /// The public key is neither compressed nor uncompressed.
    PubkeyType,
    /// More than one element remains on the stack.
    CleanStack,
    /// The `OP_IF`/`OP_NOTIF` argument is not minimal.
    MinimalIf,
    /// A failed signature check has a non-empty signature.
    SigNullFail,

    // --- soft fork safeness ---
    /// An upgradable NOP was executed.
    DiscourageUpgradableNops,
    /// A witness version reserved for upgrades.
    DiscourageUpgradableWitnessProgram,
    /// A taproot leaf version reserved for upgrades.
    DiscourageUpgradableTaprootVersion,
    /// An `OP_SUCCESSx` reserved for upgrades.
    DiscourageOpSuccess,
    /// A tapscript public key type reserved for upgrades.
    DiscourageUpgradablePubkeyType,

    // --- segregated witness ---
    /// A segwit v0 program is neither 20 nor 32 bytes.
    WitnessProgramWrongLength,
    /// A witness program was given an empty witness.
    WitnessProgramWitnessEmpty,
    /// The witness does not match the program.
    WitnessProgramMismatch,
    /// A native witness spend has a non-empty scriptSig.
    WitnessMalleated,
    /// A P2SH-wrapped witness spend's scriptSig is not just the redeem script.
    WitnessMalleatedP2sh,
    /// A witness was given to a non-witness spend.
    WitnessUnexpected,
    /// A segwit v0 public key is not compressed.
    WitnessPubkeyType,

    // --- taproot ---
    /// A Schnorr signature is neither 64 nor 65 bytes.
    SchnorrSigSize,
    /// A Schnorr signature hash type is invalid.
    SchnorrSigHashtype,
    /// A Schnorr signature does not verify.
    SchnorrSig,
    /// A control block has an invalid size.
    TaprootWrongControlSize,
    /// Too many signature checks for the witness size.
    TapscriptValidationWeight,
    /// `OP_CHECKMULTISIG(VERIFY)` in tapscript.
    TapscriptCheckMultisig,
    /// The `OP_IF`/`OP_NOTIF` argument in tapscript is not minimal.
    TapscriptMinimalIf,
    /// An empty public key in tapscript.
    TapscriptEmptyPubkey,

    // --- constant scriptCode ---
    /// `OP_CODESEPARATOR` in a non-segwit script.
    OpCodeSeparator,
    /// A signature was found in the scriptCode.
    SigFindAndDelete,
}

impl ScriptError {
    /// Every error, in the order of Core's `script_error.h`.
    pub const ALL: [ScriptError; 54] = [
        ScriptError::UnknownError,
        ScriptError::EvalFalse,
        ScriptError::OpReturn,
        ScriptError::ScriptNum,
        ScriptError::ScriptSize,
        ScriptError::PushSize,
        ScriptError::OpCount,
        ScriptError::StackSize,
        ScriptError::SigCount,
        ScriptError::PubkeyCount,
        ScriptError::Verify,
        ScriptError::EqualVerify,
        ScriptError::CheckMultisigVerify,
        ScriptError::CheckSigVerify,
        ScriptError::NumEqualVerify,
        ScriptError::BadOpcode,
        ScriptError::DisabledOpcode,
        ScriptError::InvalidStackOperation,
        ScriptError::InvalidAltstackOperation,
        ScriptError::UnbalancedConditional,
        ScriptError::NegativeLocktime,
        ScriptError::UnsatisfiedLocktime,
        ScriptError::SigHashtype,
        ScriptError::SigDer,
        ScriptError::MinimalData,
        ScriptError::SigPushOnly,
        ScriptError::SigHighS,
        ScriptError::SigNullDummy,
        ScriptError::PubkeyType,
        ScriptError::CleanStack,
        ScriptError::MinimalIf,
        ScriptError::SigNullFail,
        ScriptError::DiscourageUpgradableNops,
        ScriptError::DiscourageUpgradableWitnessProgram,
        ScriptError::DiscourageUpgradableTaprootVersion,
        ScriptError::DiscourageOpSuccess,
        ScriptError::DiscourageUpgradablePubkeyType,
        ScriptError::WitnessProgramWrongLength,
        ScriptError::WitnessProgramWitnessEmpty,
        ScriptError::WitnessProgramMismatch,
        ScriptError::WitnessMalleated,
        ScriptError::WitnessMalleatedP2sh,
        ScriptError::WitnessUnexpected,
        ScriptError::WitnessPubkeyType,
        ScriptError::SchnorrSigSize,
        ScriptError::SchnorrSigHashtype,
        ScriptError::SchnorrSig,
        ScriptError::TaprootWrongControlSize,
        ScriptError::TapscriptValidationWeight,
        ScriptError::TapscriptCheckMultisig,
        ScriptError::TapscriptMinimalIf,
        ScriptError::TapscriptEmptyPubkey,
        ScriptError::OpCodeSeparator,
        ScriptError::SigFindAndDelete,
    ];

    /// The name of the error in Core's `script_tests.json` (`"EVAL_FALSE"`,
    /// `"NULLFAIL"`, ...); errors the test data never names get their
    /// `SCRIPT_ERR_` name without the prefix (`"SCHNORR_SIG"`, ...).
    pub const fn name(self) -> &'static str {
        match self {
            ScriptError::UnknownError => "UNKNOWN_ERROR",
            ScriptError::EvalFalse => "EVAL_FALSE",
            ScriptError::OpReturn => "OP_RETURN",
            ScriptError::ScriptNum => "SCRIPTNUM",
            ScriptError::ScriptSize => "SCRIPT_SIZE",
            ScriptError::PushSize => "PUSH_SIZE",
            ScriptError::OpCount => "OP_COUNT",
            ScriptError::StackSize => "STACK_SIZE",
            ScriptError::SigCount => "SIG_COUNT",
            ScriptError::PubkeyCount => "PUBKEY_COUNT",
            ScriptError::Verify => "VERIFY",
            ScriptError::EqualVerify => "EQUALVERIFY",
            ScriptError::CheckMultisigVerify => "CHECKMULTISIGVERIFY",
            ScriptError::CheckSigVerify => "CHECKSIGVERIFY",
            ScriptError::NumEqualVerify => "NUMEQUALVERIFY",
            ScriptError::BadOpcode => "BAD_OPCODE",
            ScriptError::DisabledOpcode => "DISABLED_OPCODE",
            ScriptError::InvalidStackOperation => "INVALID_STACK_OPERATION",
            ScriptError::InvalidAltstackOperation => "INVALID_ALTSTACK_OPERATION",
            ScriptError::UnbalancedConditional => "UNBALANCED_CONDITIONAL",
            ScriptError::NegativeLocktime => "NEGATIVE_LOCKTIME",
            ScriptError::UnsatisfiedLocktime => "UNSATISFIED_LOCKTIME",
            ScriptError::SigHashtype => "SIG_HASHTYPE",
            ScriptError::SigDer => "SIG_DER",
            ScriptError::MinimalData => "MINIMALDATA",
            ScriptError::SigPushOnly => "SIG_PUSHONLY",
            ScriptError::SigHighS => "SIG_HIGH_S",
            ScriptError::SigNullDummy => "SIG_NULLDUMMY",
            ScriptError::PubkeyType => "PUBKEYTYPE",
            ScriptError::CleanStack => "CLEANSTACK",
            ScriptError::MinimalIf => "MINIMALIF",
            ScriptError::SigNullFail => "NULLFAIL",
            ScriptError::DiscourageUpgradableNops => "DISCOURAGE_UPGRADABLE_NOPS",
            ScriptError::DiscourageUpgradableWitnessProgram => {
                "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"
            }
            ScriptError::DiscourageUpgradableTaprootVersion => {
                "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION"
            }
            ScriptError::DiscourageOpSuccess => "DISCOURAGE_OP_SUCCESS",
            ScriptError::DiscourageUpgradablePubkeyType => "DISCOURAGE_UPGRADABLE_PUBKEYTYPE",
            ScriptError::WitnessProgramWrongLength => "WITNESS_PROGRAM_WRONG_LENGTH",
            ScriptError::WitnessProgramWitnessEmpty => "WITNESS_PROGRAM_WITNESS_EMPTY",
            ScriptError::WitnessProgramMismatch => "WITNESS_PROGRAM_MISMATCH",
            ScriptError::WitnessMalleated => "WITNESS_MALLEATED",
            ScriptError::WitnessMalleatedP2sh => "WITNESS_MALLEATED_P2SH",
            ScriptError::WitnessUnexpected => "WITNESS_UNEXPECTED",
            ScriptError::WitnessPubkeyType => "WITNESS_PUBKEYTYPE",
            ScriptError::SchnorrSigSize => "SCHNORR_SIG_SIZE",
            ScriptError::SchnorrSigHashtype => "SCHNORR_SIG_HASHTYPE",
            ScriptError::SchnorrSig => "SCHNORR_SIG",
            ScriptError::TaprootWrongControlSize => "TAPROOT_WRONG_CONTROL_SIZE",
            ScriptError::TapscriptValidationWeight => "TAPSCRIPT_VALIDATION_WEIGHT",
            ScriptError::TapscriptCheckMultisig => "TAPSCRIPT_CHECKMULTISIG",
            ScriptError::TapscriptMinimalIf => "TAPSCRIPT_MINIMALIF",
            ScriptError::TapscriptEmptyPubkey => "TAPSCRIPT_EMPTY_PUBKEY",
            ScriptError::OpCodeSeparator => "OP_CODESEPARATOR",
            ScriptError::SigFindAndDelete => "SIG_FINDANDDELETE",
        }
    }

    /// The error with this [`name`](Self::name).
    pub fn from_name(name: &str) -> Option<ScriptError> {
        ScriptError::ALL.into_iter().find(|e| e.name() == name)
    }

    /// Core's description of the error (`ScriptErrorString`).
    pub const fn message(self) -> &'static str {
        match self {
            ScriptError::UnknownError => "unknown error",
            ScriptError::EvalFalse => {
                "Script evaluated without error but finished with a false/empty top stack element"
            }
            ScriptError::OpReturn => "OP_RETURN was encountered",
            ScriptError::ScriptNum => "Script number overflowed or is non-minimally encoded",
            ScriptError::ScriptSize => "Script is too big",
            ScriptError::PushSize => "Push value size limit exceeded",
            ScriptError::OpCount => "Operation limit exceeded",
            ScriptError::StackSize => "Stack size limit exceeded",
            ScriptError::SigCount => "Signature count negative or greater than pubkey count",
            ScriptError::PubkeyCount => "Pubkey count negative or limit exceeded",
            ScriptError::Verify => "Script failed an OP_VERIFY operation",
            ScriptError::EqualVerify => "Script failed an OP_EQUALVERIFY operation",
            ScriptError::CheckMultisigVerify => "Script failed an OP_CHECKMULTISIGVERIFY operation",
            ScriptError::CheckSigVerify => "Script failed an OP_CHECKSIGVERIFY operation",
            ScriptError::NumEqualVerify => "Script failed an OP_NUMEQUALVERIFY operation",
            ScriptError::BadOpcode => "Opcode missing or not understood",
            ScriptError::DisabledOpcode => "Attempted to use a disabled opcode",
            ScriptError::InvalidStackOperation => "Operation not valid with the current stack size",
            ScriptError::InvalidAltstackOperation => {
                "Operation not valid with the current altstack size"
            }
            ScriptError::UnbalancedConditional => "Invalid OP_IF construction",
            ScriptError::NegativeLocktime => "Negative locktime",
            ScriptError::UnsatisfiedLocktime => "Locktime requirement not satisfied",
            ScriptError::SigHashtype => "Signature hash type missing or not understood",
            ScriptError::SigDer => "Non-canonical DER signature",
            ScriptError::MinimalData => "Data push larger than necessary",
            ScriptError::SigPushOnly => "Only push operators allowed in signatures",
            ScriptError::SigHighS => "Non-canonical signature: S value is unnecessarily high",
            ScriptError::SigNullDummy => "Dummy CHECKMULTISIG argument must be zero",
            ScriptError::PubkeyType => "Public key is neither compressed or uncompressed",
            ScriptError::CleanStack => "Stack size must be exactly one after execution",
            ScriptError::MinimalIf => "OP_IF/NOTIF argument must be minimal",
            ScriptError::SigNullFail => {
                "Signature must be zero for failed CHECK(MULTI)SIG operation"
            }
            ScriptError::DiscourageUpgradableNops => "NOPx reserved for soft-fork upgrades",
            ScriptError::DiscourageUpgradableWitnessProgram => {
                "Witness version reserved for soft-fork upgrades"
            }
            ScriptError::DiscourageUpgradableTaprootVersion => {
                "Taproot version reserved for soft-fork upgrades"
            }
            ScriptError::DiscourageOpSuccess => "OP_SUCCESSx reserved for soft-fork upgrades",
            ScriptError::DiscourageUpgradablePubkeyType => {
                "Public key version reserved for soft-fork upgrades"
            }
            ScriptError::WitnessProgramWrongLength => "Witness program has incorrect length",
            ScriptError::WitnessProgramWitnessEmpty => {
                "Witness program was passed an empty witness"
            }
            ScriptError::WitnessProgramMismatch => "Witness program hash mismatch",
            ScriptError::WitnessMalleated => "Witness requires empty scriptSig",
            ScriptError::WitnessMalleatedP2sh => "Witness requires only-redeemscript scriptSig",
            ScriptError::WitnessUnexpected => "Witness provided for non-witness script",
            ScriptError::WitnessPubkeyType => "Using non-compressed keys in segwit",
            ScriptError::SchnorrSigSize => "Invalid Schnorr signature size",
            ScriptError::SchnorrSigHashtype => "Invalid Schnorr signature hash type",
            ScriptError::SchnorrSig => "Invalid Schnorr signature",
            ScriptError::TaprootWrongControlSize => "Invalid Taproot control block size",
            ScriptError::TapscriptValidationWeight => {
                "Too much signature validation relative to witness weight"
            }
            ScriptError::TapscriptCheckMultisig => {
                "OP_CHECKMULTISIG(VERIFY) is not available in tapscript"
            }
            ScriptError::TapscriptMinimalIf => "OP_IF/NOTIF argument must be minimal in tapscript",
            ScriptError::TapscriptEmptyPubkey => "Empty public key in tapscript",
            ScriptError::OpCodeSeparator => "Using OP_CODESEPARATOR in non-witness script",
            ScriptError::SigFindAndDelete => "Signature is found in scriptCode",
        }
    }
}

impl core::fmt::Display for ScriptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ScriptError {}

/// Which rules a script runs under (Core's `SigVersion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigVersion {
    /// Bare and P2SH scripts.
    Base,
    /// Segwit v0 scripts (P2WPKH's implied script, P2WSH witness scripts).
    WitnessV0,
    /// A taproot key-path spend, which runs no script.
    Taproot,
    /// A tapscript (leaf version 0xc0).
    Tapscript,
}

/// What a witness spend's signature checks commit to besides the transaction
/// (Core's `ScriptExecutionData`): the executed leaf, the last executed
/// `OP_CODESEPARATOR`, the annex, and tapscript's validation-weight budget.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptExecutionData {
    pub(crate) tapleaf_hash: Option<[u8; 32]>,
    pub(crate) codeseparator_pos: u32,
    pub(crate) annex_hash: Option<[u8; 32]>,
    pub(crate) validation_weight_left: Option<i64>,
}

impl ScriptExecutionData {
    /// The `TapLeaf` hash of the executed tapscript, if any.
    pub fn tapleaf_hash(&self) -> Option<[u8; 32]> {
        self.tapleaf_hash
    }

    /// The opcode position of the last executed `OP_CODESEPARATOR`, or
    /// `0xffff_ffff`.
    pub fn codeseparator_pos(&self) -> u32 {
        self.codeseparator_pos
    }

    /// The SHA-256 of the annex (with its compact-size length), if the
    /// witness has one.
    pub fn annex_hash(&self) -> Option<[u8; 32]> {
        self.annex_hash
    }

    /// The validation weight a tapscript has left, if it has a budget.
    pub fn validation_weight_left(&self) -> Option<i64> {
        self.validation_weight_left
    }
}

/// Runs `script` on `stack` under `flags` (Bitcoin Core's `EvalScript`),
/// checking signatures with `checker`.
///
/// For tooling: transaction verification goes through [`verify_script`] or
/// [`verify_input`], which also apply the P2SH, witness and clean-stack rules.
/// A [`SigVersion::Tapscript`] script evaluated here has no
/// validation-weight budget (nor an executed leaf for its signature hashes);
/// [`SigVersion::Taproot`] runs no script and fails.
pub fn eval_script(
    stack: &mut Vec<Vec<u8>>,
    script: &[u8],
    flags: u32,
    checker: &dyn SignatureChecker,
    sigversion: SigVersion,
) -> Result<(), ScriptError> {
    let mut execdata = ScriptExecutionData::default();
    eval_script_with(stack, script, flags, checker, sigversion, &mut execdata)
}

/// Reports whether `script` is only pushes (`OP_RESERVED` and `OP_1NEGATE`
/// through `OP_16` included) and parses to its end (`CScript::IsPushOnly`).
pub fn is_push_only(script: &[u8]) -> bool {
    let mut pc = 0;
    while pc < script.len() {
        match get_script_op(script, &mut pc) {
            Some((op, _)) if op <= OP_16 => {}
            _ => return false,
        }
    }
    true
}

/// Reports whether `script` is P2SH: `OP_HASH160 <20 bytes> OP_EQUAL`.
pub fn is_p2sh(script: &[u8]) -> bool {
    script.len() == 23 && script[0] == OP_HASH160 && script[1] == 0x14 && script[22] == OP_EQUAL
}

/// The witness version and program of a witness output script (a version
/// opcode, then one direct push of 2 to 40 bytes), if it is one.
pub fn witness_program(script: &[u8]) -> Option<(u8, &[u8])> {
    if !(4..=42).contains(&script.len()) {
        return None;
    }
    let version = match script[0] {
        OP_0 => 0,
        op @ OP_1..=OP_16 => op - OP_1 + 1,
        _ => return None,
    };
    (script[1] as usize + 2 == script.len()).then(|| (version, &script[2..]))
}

/// The witness serialization size of a stack: its item count and each item
/// with its length, as compact sizes.
fn witness_serialized_size(witness: &[&[u8]]) -> usize {
    witness
        .iter()
        .fold(BtcVarInt(witness.len() as u64).len(), |n, item| {
            n + BtcVarInt(item.len() as u64).len() + item.len()
        })
}

/// Runs a segwit v0 script or a tapscript on its witness stack and applies
/// the implied clean-stack rule (Core's `ExecuteWitnessScript`).
fn execute_witness_script(
    items: &[&[u8]],
    script: &[u8],
    flags: u32,
    sigversion: SigVersion,
    checker: &dyn SignatureChecker,
    execdata: &mut ScriptExecutionData,
) -> Result<(), ScriptError> {
    if sigversion == SigVersion::Tapscript {
        // OP_SUCCESSx overrides everything, including the element size limit
        let mut pc = 0;
        while pc < script.len() {
            let (op, _) = get_script_op(script, &mut pc).ok_or(ScriptError::BadOpcode)?;
            if opcodes::is_op_success(op) {
                if flags & SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS != 0 {
                    return Err(ScriptError::DiscourageOpSuccess);
                }
                return Ok(());
            }
        }
        // the initial stack is limited too (the altstack is empty)
        if items.len() > MAX_STACK_SIZE {
            return Err(ScriptError::StackSize);
        }
    }
    if items.iter().any(|e| e.len() > MAX_SCRIPT_ELEMENT_SIZE) {
        return Err(ScriptError::PushSize);
    }
    let mut stack: Vec<Vec<u8>> = items.iter().map(|e| e.to_vec()).collect();
    eval_script_with(&mut stack, script, flags, checker, sigversion, execdata)?;
    // witness scripts require a clean stack
    if stack.len() != 1 {
        return Err(ScriptError::CleanStack);
    }
    if !cast_to_bool(&stack[0]) {
        return Err(ScriptError::EvalFalse);
    }
    Ok(())
}

/// The smallest and largest taproot control blocks, and the node size.
const TAPROOT_CONTROL_BASE_SIZE: usize = 33;
const TAPROOT_CONTROL_NODE_SIZE: usize = 32;
const TAPROOT_CONTROL_MAX_SIZE: usize = 33 + 32 * 128;
/// The leaf version of tapscript.
const TAPROOT_LEAF_TAPSCRIPT: u8 = 0xc0;
/// The first byte of an annex.
const ANNEX_TAG: u8 = 0x50;

/// Checks that the control block commits the leaf to the output key
/// `program` (Core's `VerifyTaprootCommitment`).
fn verify_taproot_commitment(control: &[u8], program: &[u8], leaf_hash: &[u8; 32]) -> bool {
    let internal: &[u8; 32] = control[1..33].try_into().expect("checked size");
    let Ok(root) = merkle_root_from_path(leaf_hash, &control[33..]) else {
        return false;
    };
    taproot_tweak_with_root(internal, Some(&root))
        .is_ok_and(|(key, parity)| key[..] == *program && parity == control[0] & 1)
}

/// Verifies a witness program spend (Core's `VerifyWitnessProgram`).
fn verify_witness_program(
    witness: &[&[u8]],
    version: u8,
    program: &[u8],
    flags: u32,
    checker: &dyn SignatureChecker,
    is_p2sh: bool,
) -> Result<(), ScriptError> {
    let mut execdata = ScriptExecutionData::default();
    if version == 0 {
        if program.len() == 32 {
            // P2WSH: the last item is the script, which hashes to the program
            let (script, stack) = witness
                .split_last()
                .ok_or(ScriptError::WitnessProgramWitnessEmpty)?;
            if sha256_once(script)[..] != *program {
                return Err(ScriptError::WitnessProgramMismatch);
            }
            execute_witness_script(
                stack,
                script,
                flags,
                SigVersion::WitnessV0,
                checker,
                &mut execdata,
            )
        } else if program.len() == 20 {
            // P2WPKH: a signature and a key for the implied P2PKH script
            if witness.len() != 2 {
                return Err(ScriptError::WitnessProgramMismatch);
            }
            let script = crate::btcraw::p2pkh_script_code(program.try_into().expect("20 bytes"));
            execute_witness_script(
                witness,
                &script,
                flags,
                SigVersion::WitnessV0,
                checker,
                &mut execdata,
            )
        } else {
            Err(ScriptError::WitnessProgramWrongLength)
        }
    } else if version == 1 && program.len() == 32 && !is_p2sh {
        // taproot
        if flags & SCRIPT_VERIFY_TAPROOT == 0 {
            return Ok(());
        }
        let mut stack = witness;
        if stack.is_empty() {
            return Err(ScriptError::WitnessProgramWitnessEmpty);
        }
        if let [rest @ .., annex] = stack
            && !rest.is_empty()
            && annex.first() == Some(&ANNEX_TAG)
        {
            let mut serialized = BtcVarInt(annex.len() as u64).bytes();
            serialized.extend_from_slice(annex);
            execdata.annex_hash = Some(sha256_once(&serialized));
            stack = rest;
        }
        if let [sig] = stack {
            // key path
            return checker.check_schnorr_signature(sig, program, SigVersion::Taproot, &execdata);
        }
        // script path
        let [stack @ .., script, control] = stack else {
            unreachable!("at least two items")
        };
        if control.len() < TAPROOT_CONTROL_BASE_SIZE
            || control.len() > TAPROOT_CONTROL_MAX_SIZE
            || !(control.len() - TAPROOT_CONTROL_BASE_SIZE)
                .is_multiple_of(TAPROOT_CONTROL_NODE_SIZE)
        {
            return Err(ScriptError::TaprootWrongControlSize);
        }
        let leaf_version = control[0] & 0xfe;
        let leaf_hash = tapleaf_hash(leaf_version, script);
        if !verify_taproot_commitment(control, program, &leaf_hash) {
            return Err(ScriptError::WitnessProgramMismatch);
        }
        execdata.tapleaf_hash = Some(leaf_hash);
        if leaf_version == TAPROOT_LEAF_TAPSCRIPT {
            execdata.validation_weight_left =
                Some(witness_serialized_size(witness) as i64 + VALIDATION_WEIGHT_OFFSET);
            return execute_witness_script(
                stack,
                script,
                flags,
                SigVersion::Tapscript,
                checker,
                &mut execdata,
            );
        }
        if flags & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION != 0 {
            return Err(ScriptError::DiscourageUpgradableTaprootVersion);
        }
        Ok(())
    } else if !is_p2sh && version == 1 && program == [0x4e, 0x73] {
        // pay-to-anchor
        Ok(())
    } else {
        if flags & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM != 0 {
            return Err(ScriptError::DiscourageUpgradableWitnessProgram);
        }
        // other versions and sizes are left to future soft forks
        Ok(())
    }
}

/// Verifies that `script_sig` and `witness` satisfy `script_pubkey` under
/// `flags` (Bitcoin Core's `VerifyScript`), checking signatures with
/// `checker`.
///
/// As in Core, [`SCRIPT_VERIFY_CLEANSTACK`] is only meaningful together with
/// [`SCRIPT_VERIFY_P2SH`] and [`SCRIPT_VERIFY_WITNESS`], and
/// [`SCRIPT_VERIFY_WITNESS`] with [`SCRIPT_VERIFY_P2SH`] (Core asserts it;
/// here other combinations run, but are not soft forks of each other).
pub fn verify_script(
    script_sig: &[u8],
    script_pubkey: &[u8],
    witness: &[&[u8]],
    flags: u32,
    checker: &dyn SignatureChecker,
) -> Result<(), ScriptError> {
    if flags & SCRIPT_VERIFY_SIGPUSHONLY != 0 && !is_push_only(script_sig) {
        return Err(ScriptError::SigPushOnly);
    }

    // scriptSig and scriptPubKey run one after the other on the same stack
    // rather than concatenated (CVE-2010-5141)
    let mut stack = Vec::new();
    eval_script(&mut stack, script_sig, flags, checker, SigVersion::Base)?;
    let stack_copy = if flags & SCRIPT_VERIFY_P2SH != 0 {
        stack.clone()
    } else {
        Vec::new()
    };
    eval_script(&mut stack, script_pubkey, flags, checker, SigVersion::Base)?;
    if !stack.last().is_some_and(|top| cast_to_bool(top)) {
        return Err(ScriptError::EvalFalse);
    }

    // bare witness programs
    let mut had_witness = false;
    if flags & SCRIPT_VERIFY_WITNESS != 0
        && let Some((version, program)) = witness_program(script_pubkey)
    {
        had_witness = true;
        // the scriptSig must be exactly empty, or it could be malleated
        if !script_sig.is_empty() {
            return Err(ScriptError::WitnessMalleated);
        }
        verify_witness_program(witness, version, program, flags, checker, false)?;
        // the stack of a witness spend is not clean; skip that check
        stack.truncate(1);
    }

    // P2SH
    if flags & SCRIPT_VERIFY_P2SH != 0 && is_p2sh(script_pubkey) {
        // the scriptSig must be pushes only
        if !is_push_only(script_sig) {
            return Err(ScriptError::SigPushOnly);
        }
        stack = stack_copy;
        // never empty: the P2SH script itself would have failed
        let redeem_script = stack.pop().ok_or(ScriptError::UnknownError)?;
        eval_script(&mut stack, &redeem_script, flags, checker, SigVersion::Base)?;
        if !stack.last().is_some_and(|top| cast_to_bool(top)) {
            return Err(ScriptError::EvalFalse);
        }

        // P2SH-wrapped witness programs
        if flags & SCRIPT_VERIFY_WITNESS != 0
            && let Some((version, program)) = witness_program(&redeem_script)
        {
            had_witness = true;
            // the scriptSig must be exactly one push of the redeem script
            if script_sig != push_data(&redeem_script) {
                return Err(ScriptError::WitnessMalleatedP2sh);
            }
            verify_witness_program(witness, version, program, flags, checker, true)?;
            stack.truncate(1);
        }
    }

    // only after P2SH, whose inputs remain on the stack otherwise
    if flags & SCRIPT_VERIFY_CLEANSTACK != 0 && stack.len() != 1 {
        return Err(ScriptError::CleanStack);
    }

    if flags & SCRIPT_VERIFY_WITNESS != 0 && !had_witness && !witness.is_empty() {
        return Err(ScriptError::WitnessUnexpected);
    }
    Ok(())
}

impl PrecomputedTx<'_> {
    /// Verifies input `index` against the output it spends under `flags`.
    ///
    /// Fails with [`Error::InputIndex`] for an index out of range and with
    /// [`Error::Script`] when the scripts do not verify.
    pub fn verify_input(&self, index: usize, flags: u32) -> Result<(), Error> {
        let checker = self.checker(index)?;
        let input = &self.tx().inputs[index];
        let prevout = &self.prevouts()[index];
        verify_script(
            input.script_sig,
            prevout.script,
            input.witness,
            flags,
            &checker,
        )
        .map_err(Error::Script)
    }

    /// Verifies every input under `flags`, stopping at the first that fails
    /// and returning its index with the error.
    pub fn verify_all(&self, flags: u32) -> Result<(), (usize, Error)> {
        (0..self.tx().inputs.len())
            .try_for_each(|i| self.verify_input(i, flags).map_err(|e| (i, e)))
    }
}

/// Verifies input `index` of `tx` against the output it spends under `flags`
/// ([`STANDARD_SCRIPT_VERIFY_FLAGS`] for relay policy,
/// [`MANDATORY_SCRIPT_VERIFY_FLAGS`] for consensus).
///
/// `prevouts` are the outputs spent by every input, in order: taproot
/// signatures commit to all of them. Fails with [`Error::PrevOutCount`] if
/// they do not match the inputs, [`Error::InputIndex`] if `index` is out of
/// range, and [`Error::Script`] when the scripts do not verify.
///
/// To verify several inputs, [`PrecomputedTx`] shares the signature-hash
/// midstates between them.
pub fn verify_input(
    tx: &RawTx<'_>,
    index: usize,
    prevouts: &[PrevOut<'_>],
    flags: u32,
) -> Result<(), Error> {
    PrecomputedTx::new(tx, prevouts)?.verify_input(index, flags)
}

/// Verifies every input of `tx` against the outputs they spend (`prevouts`,
/// one per input in order) under `flags`.
///
/// Fails with the first failing input's error; [`PrecomputedTx::verify_all`]
/// also says which input that is.
pub fn verify_tx(tx: &RawTx<'_>, prevouts: &[PrevOut<'_>], flags: u32) -> Result<(), Error> {
    PrecomputedTx::new(tx, prevouts)?
        .verify_all(flags)
        .map_err(|(_, e)| e)
}

/// Counts the signature operations of `script` (`CScript::GetSigOpCount`):
/// one per `OP_CHECKSIG(VERIFY)`, and per `OP_CHECKMULTISIG(VERIFY)` 20, or
/// with `accurate` the key count when an `OP_1`..`OP_16` precedes it.
pub fn sig_op_count(script: &[u8], accurate: bool) -> u32 {
    let mut n = 0;
    let mut pc = 0;
    let mut last = OP_INVALIDOPCODE;
    while pc < script.len() {
        let Some((op, _)) = get_script_op(script, &mut pc) else {
            break;
        };
        match op {
            OP_CHECKSIG | OP_CHECKSIGVERIFY => n += 1,
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                n += if accurate && (OP_1..=OP_16).contains(&last) {
                    (last - OP_1 + 1) as u32
                } else {
                    MAX_PUBKEYS_PER_MULTISIG as u32
                }
            }
            _ => {}
        }
        last = op;
    }
    n
}

/// Counts the signature operations of a spend of `script_pubkey` by
/// `script_sig` (`CScript::GetSigOpCount(scriptSig)`): for P2SH those of the
/// redeem script (the scriptSig's last push), counted accurately; otherwise
/// those of `script_pubkey`, counted accurately.
pub fn p2sh_sig_op_count(script_pubkey: &[u8], script_sig: &[u8]) -> u32 {
    if !is_p2sh(script_pubkey) {
        return sig_op_count(script_pubkey, true);
    }
    let mut pc = 0;
    let mut data: &[u8] = &[];
    while pc < script_sig.len() {
        match get_script_op(script_sig, &mut pc) {
            Some((op, push)) if op <= OP_16 => data = push,
            _ => return 0,
        }
    }
    sig_op_count(data, true)
}

fn witness_sig_ops(version: u8, program: &[u8], witness: &[&[u8]]) -> u32 {
    match (version, program.len(), witness.last()) {
        (0, 20, _) => 1,
        (0, 32, Some(script)) => sig_op_count(script, true),
        _ => 0,
    }
}

/// Counts the signature operations of a segwit v0 spend
/// (`CountWitnessSigOps`): 1 for P2WPKH, the witness script's for P2WSH,
/// native or P2SH-wrapped; 0 without [`SCRIPT_VERIFY_WITNESS`] and for other
/// spends.
pub fn witness_sig_op_count(
    script_sig: &[u8],
    script_pubkey: &[u8],
    witness: &[&[u8]],
    flags: u32,
) -> u32 {
    if flags & SCRIPT_VERIFY_WITNESS == 0 {
        return 0;
    }
    if let Some((version, program)) = witness_program(script_pubkey) {
        return witness_sig_ops(version, program, witness);
    }
    if is_p2sh(script_pubkey) && is_push_only(script_sig) {
        let mut pc = 0;
        let mut data: &[u8] = &[];
        while pc < script_sig.len() {
            if let Some((_, push)) = get_script_op(script_sig, &mut pc) {
                data = push;
            }
        }
        if let Some((version, program)) = witness_program(data) {
            return witness_sig_ops(version, program, witness);
        }
    }
    0
}

#[cfg(test)]
mod tests;
