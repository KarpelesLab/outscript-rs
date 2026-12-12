//! The script engine: rusty-kaspa's `TxScriptEngine` (`crypto/txscript`,
//! commit `eb30fc43b56c33662c45cd3d1ee69c35fc652690`: `lib.rs`,
//! `opcodes/mod.rs`, `data_stack.rs`, `runtime_resource_meter.rs` and
//! `covenants.rs`).
//!
//! Stack elements borrow the scripts and the transaction where they can (a
//! push, a substring of a borrowed element, a signature script substring)
//! and keep up to 40 computed bytes inline (numbers, hashes, standard
//! script public keys). Larger computed elements (`OP_CAT` results, long
//! script public keys) take the heap with `alloc`; without it they fail
//! with [`ScriptError::Unsupported`], as do the zero-knowledge proofs of
//! `OP_ZKPRECOMPILE`.

use core::fmt;

use purecrypto::hash::{Blake2bMac, Blake3};

use crate::crypto::secp256k1::{SecpPublicKey, bip340_verify, is_over_half_order};
use crate::hash::{blake2b_256, blake3_256, sha256_once};

use super::super::tx::{
    Hash, Outpoint, SigHashReusedValues, SigHashType, SpentOutput, TxOutputRef, TxRef,
};
use super::opcodes::*;

// ---------------------------------------------------------------------------
// Limits and prices
// ---------------------------------------------------------------------------

/// The highest script public key version the engine runs; outputs of a
/// higher version are spendable by anything (`MAX_SCRIPT_PUBLIC_KEY_VERSION`).
pub const MAX_SCRIPT_PUBLIC_KEY_VERSION: u16 = 0;
/// The most elements on the data and alternate stacks together.
pub const MAX_STACK_SIZE: usize = 244;
/// The longest signature script or script public key.
pub const MAX_SCRIPTS_SIZE: usize = 1_000_000;
/// The longest stack element.
pub const MAX_SCRIPT_ELEMENT_SIZE: usize = 1_000_000;
/// The most non-push opcodes in one script.
pub const MAX_OPS_PER_SCRIPT: i32 = 1_000_000;
/// Lock times below this are DAA scores, from it on times in milliseconds.
pub const LOCK_TIME_THRESHOLD: u64 = 500_000_000_000;
/// A sequence with this bit set has no relative lock time.
pub const SEQUENCE_LOCK_TIME_DISABLED: u64 = 1 << 63;
/// The bits of a sequence `OP_CHECKSEQUENCEVERIFY` compares.
pub const SEQUENCE_LOCK_TIME_MASK: u64 = 0x0000_0000_ffff_ffff;
/// Script units per gram of mass (`SCRIPT_UNITS_PER_GRAM`).
pub const SCRIPT_UNITS_PER_GRAM: u64 = 100;
/// Script units a version 0 input buys per committed signature operation
/// (`SCRIPT_UNITS_PER_SIGOP_COUNT_UNIT`).
pub const SCRIPT_UNITS_PER_SIGOP_COUNT_UNIT: u64 = 1000 * SCRIPT_UNITS_PER_GRAM;
/// Script units a version 1 input buys per compute budget unit
/// (`SCRIPT_UNITS_PER_COMPUTE_BUDGET_UNIT`).
pub const SCRIPT_UNITS_PER_COMPUTE_BUDGET_UNIT: u64 = 100 * SCRIPT_UNITS_PER_GRAM;
/// The script units every input may use beyond what it commits to
/// (`free_script_units_per_input`).
pub const FREE_SCRIPT_UNITS_PER_INPUT: u64 = SCRIPT_UNITS_PER_COMPUTE_BUDGET_UNIT - 1;
/// What a signature check costs on every network: the 1000 grams of
/// `mass_per_sig_op`, in script units.
pub const DEFAULT_SIGOP_SCRIPT_UNITS: u64 = 1000 * SCRIPT_UNITS_PER_GRAM;

/// rusty-kaspa's `MAX_PUB_KEYS_PER_MUTLTISIG`.
const MAX_PUB_KEYS: usize = 20;
/// Script public keys up to this length are not charged for their size.
const STANDARD_SCRIPT_PUB_KEY_MAX_SIZE: usize = 35;
/// The cost of the `OP_ZKPRECOMPILE` tags (`ZkTag::cost`).
const ZK_GROTH16_COST: u64 = 1000 * 140 * SCRIPT_UNITS_PER_GRAM;
const ZK_R0_SUCCINCT_COST: u64 = 1000 * 250 * SCRIPT_UNITS_PER_GRAM;

/// The script units an input may use: what it commits to (signature
/// operations for version 0, compute budget from version 1) plus
/// [`FREE_SCRIPT_UNITS_PER_INPUT`] (`ComputeCommit::allowed_script_units`).
pub fn allowed_script_units(tx_version: u16, sig_op_count: u8, compute_budget: u16) -> u64 {
    let committed = if tx_version >= 1 {
        u64::from(compute_budget) * SCRIPT_UNITS_PER_COMPUTE_BUDGET_UNIT
    } else {
        u64::from(sig_op_count) * SCRIPT_UNITS_PER_SIGOP_COUNT_UNIT
    };
    committed.saturating_add(FREE_SCRIPT_UNITS_PER_INPUT)
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a script failed: rusty-kaspa's `TxScriptError`, without its texts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptError {
    /// A push's length bytes run past the end of the script.
    MalformedPushSize,
    /// A push's data runs past the end of the script.
    MalformedPush {
        /// The bytes the push needs.
        expected: usize,
        /// The bytes left.
        actual: usize,
    },
    /// An input index out of range.
    InvalidInputIndex(i64),
    /// An output index out of range.
    InvalidOutputIndex(i64),
    /// More than [`MAX_STACK_SIZE`] elements.
    StackSizeExceeded(usize),
    /// An undefined opcode was run.
    InvalidOpcode(u8),
    /// A reserved opcode was run (or appeared, for `OP_VERIF` and
    /// `OP_VERNOTIF`).
    OpcodeReserved(u8),
    /// A disabled opcode appeared.
    OpcodeDisabled(u8),
    /// An element was taken from an empty stack.
    EmptyStack,
    /// More than one element left at the end.
    CleanStack(usize),
    /// The script ended on false.
    EvalFalse,
    /// `OP_RETURN` ran.
    EarlyReturn,
    /// A `VERIFY` opcode found false.
    VerifyError,
    /// An opcode found the stack in a state it refuses.
    InvalidState(&'static str),
    /// A public key that does not parse.
    InvalidPubkey,
    /// A signature that does not parse.
    InvalidSignature,
    /// More than [`MAX_OPS_PER_SCRIPT`] opcodes.
    TooManyOperations,
    /// An element longer than [`MAX_SCRIPT_ELEMENT_SIZE`] (or a hash key
    /// that is too long).
    ElementTooBig(usize),
    /// A number longer than 8 bytes, or an `OP_NUM2BIN` size above 8.
    NotMinimalData,
    /// A lock time or sequence condition does not hold.
    UnsatisfiedLockTime,
    /// A number too large for its use.
    NumberTooBig,
    /// A failed multisig with a non-empty signature.
    NullFail,
    /// A multisig signature count out of range.
    InvalidSignatureCount,
    /// A multisig key count out of range.
    InvalidPubKeyCount,
    /// An unknown signature hash type.
    InvalidSigHashType(u8),
    /// An ECDSA public key that is not 33 bytes.
    PubKeyFormat,
    /// A signature script with an opcode other than a push.
    SignatureScriptNotPushOnly,
    /// A script ended inside an `OP_IF`.
    UnbalancedConditional,
    /// An opcode needs more elements than the stack has.
    InvalidStackOperation {
        /// The elements needed.
        needed: usize,
        /// The elements there.
        available: usize,
    },
    /// A script longer than [`MAX_SCRIPTS_SIZE`].
    ScriptSize(usize),
    /// A number that does not fit the size asked for
    /// (`SerializationError::NumberTooLong`).
    NumberTooLong,
    /// The script used more script units than the input allows.
    ExceededCommittedScriptUnits {
        /// The units it would have used.
        used: u64,
        /// The units allowed.
        limit: u64,
    },
    /// A malformed `OP_ZKPRECOMPILE` tag.
    ZkIntegrity,
    /// A substring out of the element's bounds.
    OutOfBoundsSubstring {
        /// Its start.
        start: usize,
        /// Its end.
        end: usize,
        /// The element's length.
        len: usize,
    },
    /// A negative index.
    InvalidIndex(i32),
    /// A range that ends before it starts.
    InvalidRange {
        /// Its start.
        start: usize,
        /// Its end.
        end: usize,
    },
    /// A block hash (or covenant id) that is not 32 bytes.
    InvalidLengthOfBlockHash(usize),
    /// `OP_CHAINBLOCKSEQCOMMIT`: the block is not a selected chain block.
    BlockNotSelected,
    /// `OP_CHAINBLOCKSEQCOMMIT`: the block was pruned.
    BlockAlreadyPruned,
    /// `OP_CHAINBLOCKSEQCOMMIT`: the block is too deep.
    BlockIsTooDeep,
    /// A covenant rule failed.
    Covenants(CovenantError),
    /// Something this implementation cannot decide: a zero-knowledge proof,
    /// a computed element too large to keep without `alloc`, or (through
    /// `TxRef::verify_input`) an introspection of the outputs spent by
    /// other inputs.
    Unsupported(&'static str),
}

/// A covenant rule that failed (rusty-kaspa's `CovenantsError`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CovenantError {
    /// The outputs an input creates a covenant for do not hash to its id.
    WrongGenesisCovenantId {
        /// The authorizing input.
        input: usize,
    },
    /// An output's authorizing input does not exist.
    AuthInputOutOfBounds {
        /// The output.
        output: usize,
        /// Its authorizing input.
        input: u16,
    },
    /// A covenant input index out of range.
    InvalidCovInIndex(usize),
    /// A covenant output index out of range.
    InvalidCovOutIndex(usize),
    /// An authorized output index out of range.
    InvalidAuthCovOutIndex {
        /// The index asked for.
        k: usize,
        /// The authorizing input.
        input: usize,
        /// The outputs it authorizes.
        count: usize,
    },
}

impl fmt::Display for ScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ScriptError::*;
        match self {
            MalformedPushSize => write!(f, "invalid opcode length"),
            MalformedPush { expected, actual } => write!(
                f,
                "opcode requires {expected} bytes, but script only has {actual} remaining"
            ),
            InvalidInputIndex(i) => write!(f, "transaction input {i} is out of bounds"),
            InvalidOutputIndex(i) => write!(f, "transaction output {i} is out of bounds"),
            StackSizeExceeded(n) => {
                write!(f, "combined stack size {n} > max allowed {MAX_STACK_SIZE}")
            }
            InvalidOpcode(op) => {
                write!(f, "attempt to execute invalid opcode {}", opcode_name(*op))
            }
            OpcodeReserved(op) => {
                write!(f, "attempt to execute reserved opcode {}", opcode_name(*op))
            }
            OpcodeDisabled(op) => {
                write!(f, "attempt to execute disabled opcode {}", opcode_name(*op))
            }
            EmptyStack => write!(f, "attempt to read from empty stack"),
            CleanStack(n) => write!(f, "stack contains {n} unexpected items"),
            EvalFalse => write!(f, "false stack entry at end of script execution"),
            EarlyReturn => write!(f, "script returned early"),
            VerifyError => write!(f, "script ran, but verification failed"),
            InvalidState(s) => write!(f, "encountered invalid state while running script: {s}"),
            InvalidPubkey => write!(f, "pubkey invalid"),
            InvalidSignature => write!(f, "signature invalid"),
            TooManyOperations => write!(f, "exceeded max operation limit of {MAX_OPS_PER_SCRIPT}"),
            ElementTooBig(n) => write!(f, "element size {n} exceeds max allowed size"),
            NotMinimalData => write!(f, "number is too long"),
            UnsatisfiedLockTime => write!(f, "unsatisfied lock time"),
            NumberTooBig => write!(f, "number too big"),
            NullFail => write!(f, "not all signatures empty on failed checkmultisig"),
            InvalidSignatureCount => write!(f, "invalid signature count"),
            InvalidPubKeyCount => write!(f, "invalid pubkey count"),
            InvalidSigHashType(t) => write!(f, "invalid hash type {t:#04x}"),
            PubKeyFormat => write!(f, "unsupported public key type"),
            SignatureScriptNotPushOnly => write!(f, "signature script is not push only"),
            UnbalancedConditional => write!(f, "end of script reached in conditional execution"),
            InvalidStackOperation { needed, available } => {
                write!(
                    f,
                    "opcode requires at least {needed} but stack has only {available}"
                )
            }
            ScriptSize(n) => write!(f, "script of size {n} exceeded maximum allowed size"),
            NumberTooLong => write!(f, "number exceeds the size asked for"),
            ExceededCommittedScriptUnits { used, limit } => write!(
                f,
                "script units exceeded the amount committed in the input: used={used}, limit={limit}"
            ),
            ZkIntegrity => write!(f, "invalid zk precompile tag"),
            OutOfBoundsSubstring { start, end, len } => write!(
                f,
                "substring [{start}:{end}] is out of bounds for string of length {len}"
            ),
            InvalidIndex(i) => write!(f, "{i} cannot be used as an array index"),
            InvalidRange { start, end } => write!(f, "{start}..{end} is not a valid range"),
            InvalidLengthOfBlockHash(n) => {
                write!(
                    f,
                    "blockhash must be exactly 32 bytes long, got {n} bytes instead"
                )
            }
            BlockNotSelected => write!(f, "block not selected"),
            BlockAlreadyPruned => write!(f, "block already pruned"),
            BlockIsTooDeep => write!(f, "block is too deep"),
            Covenants(e) => write!(f, "covenants error: {e:?}"),
            Unsupported(what) => write!(f, "not supported: {what}"),
        }
    }
}

impl core::error::Error for ScriptError {}

impl From<CovenantError> for ScriptError {
    fn from(e: CovenantError) -> Self {
        ScriptError::Covenants(e)
    }
}

type Run<T> = Result<T, ScriptError>;

// ---------------------------------------------------------------------------
// Options and results
// ---------------------------------------------------------------------------

/// Chain state `OP_CHAINBLOCKSEQCOMMIT` reads (rusty-kaspa's
/// `SeqCommitAccessor`): the node answers from its view of the selected
/// chain.
pub trait SeqCommitAccessor {
    /// Whether `block_hash` is a selected chain block from the point of view
    /// of the block being validated; `None` if it is unknown (pruned).
    fn is_chain_ancestor_from_pov(&self, block_hash: &Hash) -> Option<bool>;
    /// The sequencing commitment of `block_hash`, if within the allowed
    /// depth.
    fn seq_commitment_within_depth(&self, block_hash: &Hash) -> Option<Hash>;
}

/// How the engine runs an input: rusty-kaspa's `EngineFlags`, the input's
/// script unit limit and its engine context. [`EngineOptions::new`] is what
/// the node uses, except for the chain state `OP_CHAINBLOCKSEQCOMMIT` needs
/// ([`EngineOptions::with_seq_commit_accessor`]; without it, the opcode is
/// invalid).
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct EngineOptions<'c> {
    /// What one signature check costs, in script units
    /// ([`DEFAULT_SIGOP_SCRIPT_UNITS`]).
    pub sigop_script_units: u64,
    /// The script units the input may use; `None` for what it commits to
    /// ([`allowed_script_units`]), as the node does.
    pub script_units_limit: Option<u64>,
    /// The chain state of `OP_CHAINBLOCKSEQCOMMIT`.
    pub seq_commit_accessor: Option<&'c dyn SeqCommitAccessor>,
}

impl fmt::Debug for EngineOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineOptions")
            .field("sigop_script_units", &self.sigop_script_units)
            .field("script_units_limit", &self.script_units_limit)
            .field("seq_commit_accessor", &self.seq_commit_accessor.is_some())
            .finish()
    }
}

impl Default for EngineOptions<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'c> EngineOptions<'c> {
    /// The node's options: signature checks at [`DEFAULT_SIGOP_SCRIPT_UNITS`],
    /// the limit each input commits to, no chain state.
    pub const fn new() -> Self {
        EngineOptions {
            sigop_script_units: DEFAULT_SIGOP_SCRIPT_UNITS,
            script_units_limit: None,
            seq_commit_accessor: None,
        }
    }

    /// Prices a signature check at `grams` of mass (a network's
    /// `mass_per_sig_op`).
    pub const fn with_mass_per_sig_op(mut self, grams: u64) -> Self {
        self.sigop_script_units = grams.saturating_mul(SCRIPT_UNITS_PER_GRAM);
        self
    }

    /// Runs with a fixed script unit limit (`u64::MAX` for none) instead of
    /// the input's commitment.
    pub const fn with_script_units_limit(mut self, limit: u64) -> Self {
        self.script_units_limit = Some(limit);
        self
    }

    /// Answers `OP_CHAINBLOCKSEQCOMMIT` from `accessor`.
    pub const fn with_seq_commit_accessor(mut self, accessor: &'c dyn SeqCommitAccessor) -> Self {
        self.seq_commit_accessor = Some(accessor);
        self
    }
}

/// What a successful run used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScriptRun {
    /// The signature checks that ran (rusty-kaspa's `get_sig_op_count`).
    pub used_sig_ops: u16,
    /// The script units used.
    pub used_script_units: u64,
}

// ---------------------------------------------------------------------------
// Stack elements
// ---------------------------------------------------------------------------

const INLINE: usize = 40;

#[derive(Clone)]
enum Entry<'a> {
    Slice(&'a [u8]),
    Inline(u8, [u8; INLINE]),
    #[cfg(feature = "alloc")]
    Heap(crate::prelude::Vec<u8>),
}

const EMPTY: Entry<'static> = Entry::Slice(&[]);
const SMALL: [u8; 17] = [0x81, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

impl<'a> Entry<'a> {
    fn bytes(&self) -> &[u8] {
        match self {
            Entry::Slice(s) => s,
            Entry::Inline(n, b) => &b[..usize::from(*n)],
            #[cfg(feature = "alloc")]
            Entry::Heap(v) => v,
        }
    }

    fn len(&self) -> usize {
        self.bytes().len()
    }

    /// An element of `len` bytes written by `fill`.
    fn build(len: usize, fill: impl FnOnce(&mut [u8])) -> Run<Entry<'a>> {
        if len <= INLINE {
            let mut b = [0u8; INLINE];
            fill(&mut b[..len]);
            return Ok(Entry::Inline(len as u8, b));
        }
        #[cfg(feature = "alloc")]
        {
            let mut v = crate::prelude::vec![0u8; len];
            fill(&mut v);
            Ok(Entry::Heap(v))
        }
        #[cfg(not(feature = "alloc"))]
        {
            let _ = fill;
            Err(ScriptError::Unsupported(
                "a computed stack element over 40 bytes (needs alloc)",
            ))
        }
    }

    fn copy(b: &[u8]) -> Run<Entry<'a>> {
        Entry::build(b.len(), |o| o.copy_from_slice(b))
    }

    fn bool(v: bool) -> Entry<'static> {
        Entry::Slice(if v { &SMALL[1..2] } else { &[] })
    }

    /// `serialize_i64` without a size: the minimal encoding, at most 8
    /// bytes (`SizedEncodeInt<8>`).
    fn num(n: i64) -> Run<Entry<'a>> {
        let (b, len) = serialize_num(n, None)?;
        if len > 8 {
            return Err(ScriptError::NumberTooLong);
        }
        Entry::copy(&b[..len])
    }

    /// The `SizedEncodeInt<8>` reading of a number.
    fn to_i64(&self) -> Run<i64> {
        let v = self.bytes();
        if v.len() > 8 {
            return Err(ScriptError::NumberTooBig);
        }
        Ok(deserialize_num(v))
    }

    fn to_i32(&self) -> Run<i32> {
        i32::try_from(self.to_i64()?).map_err(|_| ScriptError::NumberTooBig)
    }

    fn to_bool(&self) -> bool {
        as_bool(self.bytes())
    }

    fn to_hash(&self) -> Run<Hash> {
        self.bytes()
            .try_into()
            .map_err(|_| ScriptError::InvalidLengthOfBlockHash(self.len()))
    }
}

/// A stack element as a boolean: false if all zero, negative zero included.
fn as_bool(v: &[u8]) -> bool {
    match v.split_last() {
        None => false,
        Some((&last, rest)) => last & 0x7f != 0 || rest.iter().any(|&b| b != 0),
    }
}

/// rusty-kaspa's `deserialize_i64` of at most 8 bytes: little-endian
/// sign-magnitude, not necessarily minimal.
fn deserialize_num(v: &[u8]) -> i64 {
    let Some((&msb, rest)) = v.split_last() else {
        return 0;
    };
    let mut n = i64::from(msb & 0x7f);
    for &b in rest.iter().rev() {
        n = (n << 8) + i64::from(b);
    }
    if msb & 0x80 != 0 { -n } else { n }
}

/// rusty-kaspa's `serialize_i64`: the minimal little-endian sign-magnitude
/// encoding (up to 9 bytes), zero-padded to `size` if given.
fn serialize_num(n: i64, size: Option<usize>) -> Run<([u8; 9], usize)> {
    let mut b = [0u8; 9];
    let mut len = 0;
    let mut m = n.unsigned_abs();
    while m != 0 {
        b[len] = m as u8;
        len += 1;
        m >>= 8;
    }
    if len > 0 && b[len - 1] & 0x80 != 0 {
        len += 1;
    }
    if let Some(size) = size {
        if len > size {
            return Err(ScriptError::NumberTooLong);
        }
        len = size;
    }
    if n < 0 {
        b[len - 1] |= 0x80;
    }
    Ok((b, len))
}

// ---------------------------------------------------------------------------
// The stacks
// ---------------------------------------------------------------------------

/// Room for both stacks: [`MAX_STACK_SIZE`] once an opcode is done, and the
/// few elements one opcode may push beyond it before the check.
const CAP: usize = MAX_STACK_SIZE + 12;

/// The data stack grows from the bottom of `items`, the alternate stack
/// from the top.
struct Stacks<'a> {
    items: [Entry<'a>; CAP],
    d: usize,
    a: usize,
    /// Bytes pushed by the running opcode, charged once it is done.
    pushed: u64,
}

impl<'a> Stacks<'a> {
    fn new() -> Self {
        Stacks {
            items: core::array::from_fn(|_| EMPTY),
            d: 0,
            a: 0,
            pushed: 0,
        }
    }

    fn data(&self) -> &[Entry<'a>] {
        &self.items[..self.d]
    }

    fn push_raw(&mut self, e: Entry<'a>) -> Run<()> {
        if self.d + self.a >= CAP {
            return Err(ScriptError::StackSizeExceeded(self.d + self.a + 1));
        }
        self.items[self.d] = e;
        self.d += 1;
        Ok(())
    }

    /// A push of a computed element: size-checked and charged.
    fn push(&mut self, e: Entry<'a>) -> Run<()> {
        if e.len() > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(ScriptError::ElementTooBig(e.len()));
        }
        self.pushed += e.len() as u64;
        self.push_raw(e)
    }

    /// A push of script data or a move: size-checked, not charged.
    fn push_unmetered(&mut self, e: Entry<'a>) -> Run<()> {
        if e.len() > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(ScriptError::ElementTooBig(e.len()));
        }
        self.push_raw(e)
    }

    /// `push_item`: a number, boolean or hash, charged.
    fn push_item(&mut self, e: Entry<'a>) -> Run<()> {
        self.pushed += e.len() as u64;
        self.push_raw(e)
    }

    fn push_num(&mut self, n: i64) -> Run<()> {
        self.push_item(Entry::num(n)?)
    }

    fn push_bool(&mut self, v: bool) -> Run<()> {
        self.push_item(Entry::bool(v))
    }

    /// `Stack::pop`.
    fn pop(&mut self) -> Run<Entry<'a>> {
        if self.d == 0 {
            return Err(ScriptError::EmptyStack);
        }
        self.d -= 1;
        Ok(core::mem::replace(&mut self.items[self.d], EMPTY))
    }

    fn need(&self, n: usize) -> Run<()> {
        if self.d < n {
            return Err(ScriptError::InvalidStackOperation {
                needed: n,
                available: self.d,
            });
        }
        Ok(())
    }

    /// `pop_raw`: the top `N` elements, deepest first.
    fn pop_n<const N: usize>(&mut self) -> Run<[Entry<'a>; N]> {
        self.need(N)?;
        let base = self.d - N;
        self.d = base;
        Ok(core::array::from_fn(|i| {
            core::mem::replace(&mut self.items[base + i], EMPTY)
        }))
    }

    /// `pop_items::<N, i64>`.
    fn pop_i64<const N: usize>(&mut self) -> Run<[i64; N]> {
        let e = self.pop_n::<N>()?;
        let mut out = [0i64; N];
        for (o, e) in out.iter_mut().zip(&e) {
            *o = e.to_i64()?;
        }
        Ok(out)
    }

    /// `pop_items::<N, i32>`.
    fn pop_i32<const N: usize>(&mut self) -> Run<[i32; N]> {
        let e = self.pop_n::<N>()?;
        let mut out = [0i32; N];
        for (o, e) in out.iter_mut().zip(&e) {
            *o = e.to_i32()?;
        }
        Ok(out)
    }

    /// `i32s_to_usizes(pop_items::<N, i32>)`.
    fn pop_usize<const N: usize>(&mut self) -> Run<[usize; N]> {
        let v = self.pop_i32::<N>()?;
        let mut out = [0usize; N];
        for (o, &i) in out.iter_mut().zip(&v) {
            *o = usize::try_from(i).map_err(|_| ScriptError::InvalidIndex(i))?;
        }
        Ok(out)
    }

    fn pop_bool(&mut self) -> Run<bool> {
        let [v] = self.pop_n::<1>()?;
        Ok(v.to_bool())
    }

    fn pop_hash(&mut self) -> Run<Hash> {
        let [v] = self.pop_n::<1>()?;
        v.to_hash()
    }

    fn drop_n(&mut self, n: usize) -> Run<()> {
        self.need(n)?;
        for _ in 0..n {
            self.pop()?;
        }
        Ok(())
    }

    /// Pushes copies of `n` elements starting `from` the bottom, charged.
    fn copy_up(&mut self, from: usize, n: usize) -> Run<()> {
        for i in from..from + n {
            let e = self.items[i].clone();
            self.pushed += e.len() as u64;
            self.push_raw(e)?;
        }
        Ok(())
    }

    fn rotate_top(&mut self, n: usize, by: usize) {
        let d = self.d;
        self.items[d - n..d].rotate_left(by);
    }

    fn apush(&mut self, e: Entry<'a>) -> Run<()> {
        if e.len() > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(ScriptError::ElementTooBig(e.len()));
        }
        if self.d + self.a >= CAP {
            return Err(ScriptError::StackSizeExceeded(self.d + self.a + 1));
        }
        self.items[CAP - 1 - self.a] = e;
        self.a += 1;
        Ok(())
    }

    fn apop(&mut self) -> Run<Entry<'a>> {
        if self.a == 0 {
            return Err(ScriptError::EmptyStack);
        }
        self.a -= 1;
        Ok(core::mem::replace(&mut self.items[CAP - 1 - self.a], EMPTY))
    }

    fn aclear(&mut self) {
        while self.a > 0 {
            self.a -= 1;
            self.items[CAP - 1 - self.a] = EMPTY;
        }
    }
}

// ---------------------------------------------------------------------------
// The condition stack and the meter
// ---------------------------------------------------------------------------

/// The `OP_IF` nesting: rusty-kaspa keeps a stack of true, false and skip;
/// only its size and the depth of its first non-true entry matter (the
/// entries above that one are all skips).
struct Cond {
    size: usize,
    first_false: Option<usize>,
}

impl Cond {
    fn executing(&self) -> bool {
        self.first_false.is_none()
    }

    fn push(&mut self, v: bool) {
        if !v && self.first_false.is_none() {
            self.first_false = Some(self.size);
        }
        self.size += 1;
    }

    fn negate_top(&mut self) -> Run<()> {
        if self.size == 0 {
            return Err(ScriptError::InvalidState("condition stack empty"));
        }
        match self.first_false {
            None => self.first_false = Some(self.size - 1),
            Some(f) if f == self.size - 1 => self.first_false = None,
            Some(_) => {}
        }
        Ok(())
    }

    fn pop(&mut self) -> Run<()> {
        if self.size == 0 {
            return Err(ScriptError::InvalidState("condition stack empty"));
        }
        self.size -= 1;
        if self.first_false == Some(self.size) {
            self.first_false = None;
        }
        Ok(())
    }
}

/// `RuntimeResourceMeter`.
struct Meter {
    used_sig_ops: u16,
    sigop_units: u64,
    limit: u64,
    remaining: u64,
}

impl Meter {
    fn consume(&mut self, units: u64) -> Run<()> {
        match self.remaining.checked_sub(units) {
            Some(r) => {
                self.remaining = r;
                Ok(())
            }
            None => Err(ScriptError::ExceededCommittedScriptUnits {
                used: self.limit.saturating_add(units - self.remaining),
                limit: self.limit,
            }),
        }
    }

    fn sig_op(&mut self) -> Run<()> {
        self.consume(self.sigop_units)?;
        self.used_sig_ops = self.used_sig_ops.saturating_add(1);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// The next opcode of `script` at `*pc` and its push data
/// (`deserialize_next_opcode`).
fn next_op<'s>(script: &'s [u8], pc: &mut usize) -> Run<(u8, &'s [u8])> {
    let op = script[*pc];
    *pc += 1;
    let rest = &script[*pc..];
    let len = match op {
        OP_DATA_1..=OP_DATA_75 => {
            let n = usize::from(op);
            if rest.len() < n {
                return Err(ScriptError::MalformedPush {
                    expected: n,
                    actual: rest.len(),
                });
            }
            n
        }
        OP_PUSHDATA1 | OP_PUSHDATA2 | OP_PUSHDATA4 => {
            let w = match op {
                OP_PUSHDATA1 => 1,
                OP_PUSHDATA2 => 2,
                _ => 4,
            };
            let Some(b) = rest.get(..w) else {
                return Err(ScriptError::MalformedPushSize);
            };
            let mut l = [0u8; 4];
            l[..w].copy_from_slice(b);
            *pc += w;
            let n = u32::from_le_bytes(l) as usize;
            let avail = rest.len() - w;
            if avail < n {
                return Err(ScriptError::MalformedPush {
                    expected: n,
                    actual: avail,
                });
            }
            n
        }
        _ => 0,
    };
    let data = &script[*pc..*pc + len];
    *pc += len;
    Ok((op, data))
}

/// The opcodes of a script, until the first malformed one (`parse_script`).
fn ops(script: &[u8]) -> impl Iterator<Item = Run<(u8, &[u8])>> + '_ {
    let mut pc = 0;
    let mut failed = false;
    core::iter::from_fn(move || {
        if failed || pc >= script.len() {
            return None;
        }
        let r = next_op(script, &mut pc);
        failed = r.is_err();
        Some(r)
    })
}

fn is_disabled(op: u8) -> bool {
    matches!(
        op,
        OP_LEFT | OP_RIGHT | OP_2MUL | OP_2DIV | OP_LSHIFT | OP_RSHIFT
    )
}

/// The opcodes counted against [`MAX_OPS_PER_SCRIPT`] (`OP_RESERVED`
/// counts as a push).
fn is_push(op: u8) -> bool {
    op <= OP_16
}

/// Whether a script public key is pay-to-script-hash
/// (`ScriptClass::is_pay_to_script_hash`).
fn is_p2sh(spk: &[u8]) -> bool {
    spk.len() == 35 && spk[0] == OP_BLAKE2B && spk[1] == OP_DATA_32 && spk[34] == OP_EQUAL
}

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

/// The outputs the inputs spend: all of them, or only the one of the input
/// being verified.
#[derive(Clone, Copy)]
pub(in crate::kaspa) enum Utxos<'e, 'a> {
    One(usize, &'e SpentOutput<'a>),
    All(&'e [SpentOutput<'a>]),
}

const NEED_UTXOS: ScriptError =
    ScriptError::Unsupported("introspection of the outputs other inputs spend");

impl<'e, 'a> Utxos<'e, 'a> {
    /// `tx.utxo(i)`: `None` past the inputs.
    fn get(&self, inputs: usize, i: usize) -> Run<Option<&'e SpentOutput<'a>>> {
        if i >= inputs {
            return Ok(None);
        }
        match *self {
            Utxos::One(idx, s) if idx == i => Ok(Some(s)),
            Utxos::One(..) => Err(NEED_UTXOS),
            Utxos::All(u) => Ok(u.get(i)),
        }
    }
}

/// What a signature is checked against.
enum Msg {
    SigHash(SigHashType),
    Given(Hash),
}

struct Engine<'e, 'a> {
    st: Stacks<'a>,
    cond: Cond,
    num_ops: i32,
    meter: Meter,
    tx: &'e TxRef<'a>,
    index: usize,
    utxos: Utxos<'e, 'a>,
    reused: &'e mut SigHashReusedValues,
    seq: Option<&'e dyn SeqCommitAccessor>,
}

/// secp256k1's group order, big-endian.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// A parsed public key and signature, ready to verify.
enum Parsed {
    Schnorr([u8; 32], [u8; 64]),
    Ecdsa(SecpPublicKey, [u8; 32], [u8; 32]),
}

impl Parsed {
    /// Parses as `secp256k1` does: `XOnlyPublicKey::from_slice` and
    /// `schnorr::Signature::from_slice`, or `PublicKey::from_slice` (of a
    /// 33-byte key) and `ecdsa::Signature::from_compact`.
    fn new(key: &[u8], sig: &[u8], ecdsa: bool) -> Run<Parsed> {
        if ecdsa {
            if key.len() != 33 {
                return Err(ScriptError::PubKeyFormat);
            }
            let pk = SecpPublicKey::from_sec1(key).map_err(|_| ScriptError::InvalidPubkey)?;
            if sig.len() != 64 || sig[..32] >= ORDER[..] || sig[32..] >= ORDER[..] {
                return Err(ScriptError::InvalidSignature);
            }
            let r = sig[..32].try_into().expect("32 bytes");
            let s = sig[32..].try_into().expect("32 bytes");
            Ok(Parsed::Ecdsa(pk, r, s))
        } else {
            let x: [u8; 32] = key.try_into().map_err(|_| ScriptError::InvalidPubkey)?;
            let mut sec = [0x02u8; 33];
            sec[1..].copy_from_slice(&x);
            SecpPublicKey::from_sec1(&sec).map_err(|_| ScriptError::InvalidPubkey)?;
            let sig = sig.try_into().map_err(|_| ScriptError::InvalidSignature)?;
            Ok(Parsed::Schnorr(x, sig))
        }
    }

    /// Verifies; libsecp256k1 takes only low-S ECDSA signatures.
    fn verify(&self, msg: &Hash) -> bool {
        match self {
            Parsed::Schnorr(x, sig) => bip340_verify(x, msg, sig),
            Parsed::Ecdsa(pk, r, s) => !is_over_half_order(s) && pk.verify(msg, r, s),
        }
    }
}

/// Checks a signature (without its hash type byte) as the signature opcodes
/// do, without charging for it.
pub(super) fn check_signature(key: &[u8], sig: &[u8], msg: &Hash, ecdsa: bool) -> Run<bool> {
    Ok(Parsed::new(key, sig, ecdsa)?.verify(msg))
}

fn substring(data: &[u8], start: usize, end: usize) -> Run<&[u8]> {
    let diff = end
        .checked_sub(start)
        .ok_or(ScriptError::InvalidRange { start, end })?;
    if diff > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(ScriptError::ElementTooBig(diff));
    }
    data.get(start..end)
        .ok_or(ScriptError::OutOfBoundsSubstring {
            start,
            end,
            len: data.len(),
        })
}

/// A script public key as the introspection opcodes see it: the version,
/// big-endian, then the script.
fn spk_entry<'a>(version: u16, script: &[u8]) -> Run<Entry<'a>> {
    Entry::build(2 + script.len(), |o| {
        o[..2].copy_from_slice(&version.to_be_bytes());
        o[2..].copy_from_slice(script);
    })
}

/// A part of a script public key's introspection form, borrowing the
/// script when the range stays inside it.
fn spk_substr<'a>(version: u16, script: &'a [u8], start: usize, end: usize) -> Run<Entry<'a>> {
    let len = 2 + script.len();
    let diff = end
        .checked_sub(start)
        .ok_or(ScriptError::InvalidRange { start, end })?;
    if diff > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(ScriptError::ElementTooBig(diff));
    }
    if end > len {
        return Err(ScriptError::OutOfBoundsSubstring { start, end, len });
    }
    if start >= 2 {
        return Ok(Entry::Slice(&script[start - 2..end - 2]));
    }
    let v = version.to_be_bytes();
    Entry::build(diff, |o| {
        for (i, b) in o.iter_mut().enumerate() {
            let p = start + i;
            *b = if p < 2 { v[p] } else { script[p - 2] };
        }
    })
}

impl<'e, 'a> Engine<'e, 'a> {
    fn inputs(&self) -> usize {
        self.tx.inputs.len()
    }

    fn utxo(&self, i: usize) -> Run<Option<&'e SpentOutput<'a>>> {
        self.utxos.get(self.inputs(), i)
    }

    fn input_utxo(&self, i: usize) -> Run<&'e SpentOutput<'a>> {
        self.utxo(i)?
            .ok_or(ScriptError::InvalidInputIndex(i as i64))
    }

    fn output(&self, i: usize) -> Run<&'a TxOutputRef<'a>> {
        self.tx
            .outputs
            .get(i)
            .ok_or(ScriptError::InvalidOutputIndex(i as i64))
    }

    fn sighash(&mut self, t: SigHashType, ecdsa: bool) -> Run<Hash> {
        let spent = self.input_utxo(self.index)?;
        let r = if ecdsa {
            self.tx
                .ecdsa_signature_hash(self.index, spent, t, self.reused)
        } else {
            self.tx.signature_hash(self.index, spent, t, self.reused)
        };
        r.map_err(|_| ScriptError::InvalidInputIndex(self.index as i64))
    }

    /// `check_schnorr_signature_with_msg_hash` /
    /// `check_ecdsa_signature_with_msg_hash`: charges a signature
    /// operation, then parses and verifies.
    fn check(&mut self, key: &[u8], sig: &[u8], msg: Msg, ecdsa: bool) -> Run<bool> {
        self.meter.sig_op()?;
        let parsed = Parsed::new(key, sig, ecdsa)?;
        let h = match msg {
            Msg::SigHash(t) => self.sighash(t, ecdsa)?,
            Msg::Given(h) => h,
        };
        Ok(parsed.verify(&h))
    }

    /// `OP_CHECKSIG` / `OP_CHECKSIGECDSA`.
    fn op_checksig(&mut self, ecdsa: bool) -> Run<()> {
        let [sig, key] = self.st.pop_n::<2>()?;
        let Some((&typ, sig)) = sig.bytes().split_last() else {
            return self.st.push_bool(false);
        };
        let t = SigHashType::from_u8(typ).map_err(|_| ScriptError::InvalidSigHashType(typ))?;
        let ok = self.check(key.bytes(), sig, Msg::SigHash(t), ecdsa)?;
        self.st.push_bool(ok)
    }

    /// `op_check_multisig_schnorr_or_ecdsa`.
    fn op_checkmultisig(&mut self, ecdsa: bool) -> Run<()> {
        let [num_keys] = self.st.pop_i32::<1>()?;
        if num_keys < 0 || num_keys > MAX_PUB_KEYS as i32 {
            return Err(ScriptError::InvalidPubKeyCount);
        }
        let nk = num_keys as usize;
        self.num_ops += num_keys;
        if self.num_ops > MAX_OPS_PER_SCRIPT {
            return Err(ScriptError::TooManyOperations);
        }
        self.st.need(nk)?;
        let mut keys: [Entry<'a>; MAX_PUB_KEYS] = core::array::from_fn(|_| EMPTY);
        for k in keys[..nk].iter_mut().rev() {
            *k = self.st.pop()?;
        }
        let [num_sigs] = self.st.pop_i32::<1>()?;
        if num_sigs < 0 || num_sigs > num_keys {
            return Err(ScriptError::InvalidSignatureCount);
        }
        let ns = num_sigs as usize;
        self.st.need(ns)?;
        let mut sigs: [Entry<'a>; MAX_PUB_KEYS] = core::array::from_fn(|_| EMPTY);
        for s in sigs[..ns].iter_mut().rev() {
            *s = self.st.pop()?;
        }
        let mut failed = false;
        let mut key_i = 0;
        'outer: for (sig_idx, sig) in sigs[..ns].iter().enumerate() {
            let Some((&typ, sig)) = sig.bytes().split_last() else {
                failed = true;
                break;
            };
            let t = SigHashType::from_u8(typ).map_err(|_| ScriptError::InvalidSigHashType(typ))?;
            loop {
                if nk - key_i < ns - sig_idx {
                    failed = true;
                    break 'outer;
                }
                let key = &keys[key_i];
                key_i += 1;
                if self.check(key.bytes(), sig, Msg::SigHash(t), ecdsa)? {
                    break;
                }
            }
        }
        if failed && sigs[..ns].iter().any(|s| s.len() != 0) {
            return Err(ScriptError::NullFail);
        }
        self.st.push_bool(!failed)
    }

    fn verify_top(&mut self) -> Run<()> {
        if self.st.pop_bool()? {
            Ok(())
        } else {
            Err(ScriptError::VerifyError)
        }
    }

    // -- covenants (`CovenantsContext`, by scanning) --

    fn utxo_covenant(&self, i: usize) -> Run<Option<Hash>> {
        Ok(self.utxo(i)?.and_then(|u| u.covenant_id))
    }

    /// Whether output `o` continues a covenant of its authorizing input.
    fn continues(&self, out: usize, o: &TxOutputRef<'_>) -> Run<Option<(usize, Hash)>> {
        let Some(b) = o.covenant else {
            return Ok(None);
        };
        let input = usize::from(b.authorizing_input);
        if input >= self.inputs() {
            return Err(CovenantError::AuthInputOutOfBounds {
                output: out,
                input: b.authorizing_input,
            }
            .into());
        }
        Ok((self.utxo_covenant(input)? == Some(b.covenant_id)).then_some((input, b.covenant_id)))
    }

    /// The outputs input `input` authorizes, in order.
    fn auth_outputs(&self, input: usize, k: Option<usize>) -> Run<(usize, Option<usize>)> {
        let mut count = 0;
        for (j, o) in self.tx.outputs.iter().enumerate() {
            if o.covenant.map(|b| usize::from(b.authorizing_input)) != Some(input) {
                continue;
            }
            if self.continues(j, o)?.is_some() {
                if k == Some(count) {
                    return Ok((count, Some(j)));
                }
                count += 1;
            }
        }
        Ok((count, None))
    }

    fn covenant_inputs(&self, id: &Hash, k: Option<usize>) -> Run<(usize, Option<usize>)> {
        let mut count = 0;
        for i in 0..self.inputs() {
            if self.utxo_covenant(i)?.as_ref() == Some(id) {
                if k == Some(count) {
                    return Ok((count, Some(i)));
                }
                count += 1;
            }
        }
        Ok((count, None))
    }

    fn covenant_outputs(&self, id: &Hash, k: Option<usize>) -> Run<(usize, Option<usize>)> {
        let mut count = 0;
        for (j, o) in self.tx.outputs.iter().enumerate() {
            if o.covenant.map(|b| b.covenant_id).as_ref() != Some(id) {
                continue;
            }
            if self.continues(j, o)?.is_some() {
                if k == Some(count) {
                    return Ok((count, Some(j)));
                }
                count += 1;
            }
        }
        Ok((count, None))
    }

    // -- running --

    fn execute_opcode(&mut self, op: u8, data: &'a [u8]) -> Run<()> {
        if !is_push(op) {
            self.num_ops += 1;
            if self.num_ops > MAX_OPS_PER_SCRIPT {
                return Err(ScriptError::TooManyOperations);
            }
        } else if data.len() > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(ScriptError::ElementTooBig(data.len()));
        }
        if self.cond.executing() || (OP_IF..=OP_ENDIF).contains(&op) {
            self.exec(op, data)?;
            let pushed = core::mem::take(&mut self.st.pushed);
            self.meter.consume(pushed)?;
        }
        Ok(())
    }

    fn execute_script(&mut self, script: &'a [u8], verify_only_push: bool) -> Run<()> {
        let mut pc = 0;
        let mut run = || -> Run<()> {
            while pc < script.len() {
                let (op, data) = next_op(script, &mut pc)?;
                if is_disabled(op) {
                    return Err(ScriptError::OpcodeDisabled(op));
                }
                if op == OP_VERIF || op == OP_VERNOTIF {
                    return Err(ScriptError::OpcodeReserved(op));
                }
                if verify_only_push && !is_push(op) {
                    return Err(ScriptError::SignatureScriptNotPushOnly);
                }
                self.execute_opcode(op, data)?;
                let n = self.st.d + self.st.a;
                if n > MAX_STACK_SIZE {
                    return Err(ScriptError::StackSizeExceeded(n));
                }
            }
            Ok(())
        };
        let mut r = run();
        if r.is_ok() && self.cond.size != 0 {
            r = Err(ScriptError::UnbalancedConditional);
        }
        self.st.aclear();
        self.num_ops = 0;
        r
    }

    /// `check_error_condition`.
    fn check_error_condition(&mut self, final_script: bool) -> Run<()> {
        if final_script {
            if self.st.d > 1 {
                return Err(ScriptError::CleanStack(self.st.d - 1));
            } else if self.st.d == 0 {
                return Err(ScriptError::EmptyStack);
            }
        }
        if self.st.pop_bool()? {
            Ok(())
        } else {
            Err(ScriptError::EvalFalse)
        }
    }

    /// `execute`: the signature script, the script public key and, for
    /// pay-to-script-hash, the redeem script.
    fn execute(&mut self) -> Run<()> {
        let utxo = self.input_utxo(self.index)?;
        if utxo.script_version > MAX_SCRIPT_PUBLIC_KEY_VERSION {
            return Ok(());
        }
        let spk: &'a [u8] = utxo.script;
        let sig: &'a [u8] = self.tx.inputs[self.index].signature_script;
        let excess = spk.len().saturating_sub(STANDARD_SCRIPT_PUB_KEY_MAX_SIZE) as u64;
        self.meter.consume(excess * SCRIPT_UNITS_PER_GRAM)?;
        if sig.is_empty() && spk.is_empty() {
            return Err(ScriptError::EvalFalse);
        }
        for s in [sig, spk] {
            if s.len() > MAX_SCRIPTS_SIZE {
                return Err(ScriptError::ScriptSize(s.len()));
            }
        }
        let p2sh = is_p2sh(spk);
        if !sig.is_empty() {
            self.execute_script(sig, true)?;
        }
        // the script public key of a P2SH output only reads the top element
        // (the redeem script), so it is all there is to keep
        let redeem = match self.st.data().last() {
            Some(Entry::Slice(s)) if p2sh => Some(*s),
            _ => None,
        };
        if !spk.is_empty() {
            self.execute_script(spk, false)?;
        }
        if p2sh {
            self.check_error_condition(false)?;
            // the redeem script is popped from the stack as it was before
            // the script public key ran: the rest of it is still there
            let script = redeem.ok_or(ScriptError::EmptyStack)?;
            self.execute_script(script, false)?;
        }
        self.check_error_condition(true)
    }

    #[allow(clippy::too_many_lines)]
    fn exec(&mut self, op: u8, data: &'a [u8]) -> Run<()> {
        use ScriptError as E;
        let st = &mut self.st;
        match op {
            // pushes: literal data is paid for by the script size
            OP_FALSE..=OP_PUSHDATA4 => st.push_unmetered(Entry::Slice(data)),
            OP_1NEGATE => st.push_unmetered(Entry::Slice(&SMALL[..1])),
            OP_RESERVED | OP_VER | OP_VERIF | OP_VERNOTIF | OP_RESERVED1 | OP_RESERVED2 => {
                Err(E::OpcodeReserved(op))
            }
            OP_TRUE..=OP_16 => {
                let i = usize::from(op - OP_TRUE) + 1;
                st.push_unmetered(Entry::Slice(&SMALL[i..=i]))
            }

            // control
            OP_NOP => Ok(()),
            OP_IF | OP_NOTIF => {
                if self.cond.executing() {
                    let v = st.pop_bool()?;
                    self.cond.push(v == (op == OP_IF));
                } else {
                    self.cond.push(false);
                }
                Ok(())
            }
            OP_ELSE => self.cond.negate_top(),
            OP_ENDIF => self.cond.pop(),
            OP_VERIFY => self.verify_top(),
            OP_RETURN => Err(E::EarlyReturn),

            // stack
            OP_TOALTSTACK => {
                let [v] = st.pop_n::<1>()?;
                st.apush(v)
            }
            OP_FROMALTSTACK => {
                let v = st.apop()?;
                st.push_unmetered(v)
            }
            OP_2DROP => st.drop_n(2),
            OP_2DUP => {
                st.need(2)?;
                st.copy_up(st.d - 2, 2)
            }
            OP_3DUP => {
                st.need(3)?;
                st.copy_up(st.d - 3, 3)
            }
            OP_2OVER => {
                st.need(4)?;
                st.copy_up(st.d - 4, 2)
            }
            OP_2ROT => {
                st.need(6)?;
                st.rotate_top(6, 2);
                Ok(())
            }
            OP_2SWAP => {
                st.need(4)?;
                st.rotate_top(4, 2);
                Ok(())
            }
            OP_IFDUP => {
                st.need(1)?;
                if st.items[st.d - 1].to_bool() {
                    let e = st.items[st.d - 1].clone();
                    st.push(e)?;
                }
                Ok(())
            }
            OP_DEPTH => st.push_num(st.d as i64),
            OP_DROP => st.drop_n(1),
            OP_DUP => {
                st.need(1)?;
                st.copy_up(st.d - 1, 1)
            }
            OP_NIP => {
                st.need(2)?;
                st.rotate_top(2, 1);
                st.pop().map(drop)
            }
            OP_OVER => {
                st.need(2)?;
                st.copy_up(st.d - 2, 1)
            }
            OP_PICK | OP_ROLL => {
                let [loc] = st.pop_i32::<1>()?;
                if loc < 0 || loc as usize >= st.d {
                    return Err(E::InvalidState(if op == OP_PICK {
                        "pick at an invalid location"
                    } else {
                        "roll at an invalid location"
                    }));
                }
                let loc = loc as usize;
                if op == OP_PICK {
                    let e = st.items[st.d - loc - 1].clone();
                    st.push(e)
                } else {
                    st.rotate_top(loc + 1, 1);
                    Ok(())
                }
            }
            OP_ROT => {
                st.need(3)?;
                st.rotate_top(3, 1);
                Ok(())
            }
            OP_SWAP => {
                st.need(2)?;
                st.rotate_top(2, 1);
                Ok(())
            }
            OP_TUCK => {
                st.need(2)?;
                let e = st.items[st.d - 1].clone();
                if e.len() > MAX_SCRIPT_ELEMENT_SIZE {
                    return Err(E::ElementTooBig(e.len()));
                }
                st.pushed += e.len() as u64;
                st.push_raw(e)?;
                let d = st.d;
                st.items[d - 3..d].rotate_right(1);
                Ok(())
            }

            // splice
            OP_CAT => {
                let b = st.pop()?;
                let a = st.pop()?;
                let r = if b.len() == 0 {
                    a
                } else if a.len() == 0 {
                    b
                } else {
                    let (a, b) = (a.bytes(), b.bytes());
                    Entry::build(a.len() + b.len(), |o| {
                        o[..a.len()].copy_from_slice(a);
                        o[a.len()..].copy_from_slice(b);
                    })?
                };
                st.push(r)
            }
            OP_SUBSTR => {
                let [start, end] = st.pop_i32::<2>()?;
                let v = st.pop()?;
                let start = usize::try_from(start).map_err(|_| E::InvalidIndex(start))?;
                let end = usize::try_from(end).map_err(|_| E::InvalidIndex(end))?;
                let r = match v {
                    Entry::Slice(s) => Entry::Slice(substring(s, start, end)?),
                    ref other => Entry::copy(substring(other.bytes(), start, end)?)?,
                };
                st.push(r)
            }
            OP_SIZE => {
                if st.d == 0 {
                    return Err(E::InvalidStackOperation {
                        needed: 1,
                        available: 0,
                    });
                }
                let n = st.items[st.d - 1].len() as i64;
                st.push_num(n)
            }

            // bitwise
            OP_INVERT => {
                let v = st.pop()?;
                let v = v.bytes();
                let r = Entry::build(v.len(), |o| {
                    for (o, b) in o.iter_mut().zip(v) {
                        *o = !b;
                    }
                })?;
                st.push(r)
            }
            OP_AND | OP_OR | OP_XOR => {
                let b = st.pop()?;
                let a = st.pop()?;
                let (a, b) = (a.bytes(), b.bytes());
                if a.len() != b.len() {
                    return Err(E::InvalidState(match op {
                        OP_AND => "AND operands must be of equal length",
                        OP_OR => "OR operands must be of equal length",
                        _ => "XOR operands must be of equal length",
                    }));
                }
                let r = Entry::build(a.len(), |o| {
                    for ((o, x), y) in o.iter_mut().zip(a).zip(b) {
                        *o = match op {
                            OP_AND => x & y,
                            OP_OR => x | y,
                            _ => x ^ y,
                        };
                    }
                })?;
                st.push(r)
            }
            OP_EQUAL | OP_EQUALVERIFY => {
                let [a, b] = st.pop_n::<2>()?;
                let eq = a.bytes() == b.bytes();
                if op == OP_EQUAL {
                    st.push(Entry::bool(eq))
                } else if eq {
                    Ok(())
                } else {
                    Err(E::VerifyError)
                }
            }

            // arithmetic
            OP_1ADD | OP_1SUB | OP_NEGATE | OP_ABS | OP_NOT | OP_0NOTEQUAL => {
                let [v] = st.pop_i64::<1>()?;
                let r = match op {
                    OP_1ADD => v.checked_add(1),
                    OP_1SUB => v.checked_sub(1),
                    OP_NEGATE => v.checked_neg(),
                    OP_ABS => v.checked_abs(),
                    OP_NOT => Some(i64::from(v == 0)),
                    _ => Some(i64::from(v != 0)),
                }
                .ok_or(E::NumberTooBig)?;
                st.push_num(r)
            }
            OP_ADD
            | OP_SUB
            | OP_MUL
            | OP_DIV
            | OP_MOD
            | OP_BOOLAND
            | OP_BOOLOR
            | OP_NUMEQUAL
            | OP_NUMNOTEQUAL
            | OP_LESSTHAN
            | OP_GREATERTHAN
            | OP_LESSTHANOREQUAL
            | OP_GREATERTHANOREQUAL
            | OP_MIN
            | OP_MAX => {
                let [a, b] = st.pop_i64::<2>()?;
                let r = match op {
                    OP_ADD => a.checked_add(b).ok_or(E::NumberTooBig)?,
                    OP_SUB => a.checked_sub(b).ok_or(E::NumberTooBig)?,
                    OP_MUL => a.checked_mul(b).ok_or(E::NumberTooBig)?,
                    OP_DIV => a.checked_div(b).ok_or(E::InvalidState(
                        "Quotient exceeds 64-bit signed integer range, or there was a division by zero",
                    ))?,
                    OP_MOD => a
                        .checked_rem(b)
                        .ok_or(E::InvalidState("Illegal modulo by zero"))?,
                    OP_BOOLAND => i64::from(a != 0 && b != 0),
                    OP_BOOLOR => i64::from(a != 0 || b != 0),
                    OP_NUMEQUAL => i64::from(a == b),
                    OP_NUMNOTEQUAL => i64::from(a != b),
                    OP_LESSTHAN => i64::from(a < b),
                    OP_GREATERTHAN => i64::from(a > b),
                    OP_LESSTHANOREQUAL => i64::from(a <= b),
                    OP_GREATERTHANOREQUAL => i64::from(a >= b),
                    OP_MIN => a.min(b),
                    _ => a.max(b),
                };
                st.push_num(r)
            }
            OP_NUMEQUALVERIFY => {
                let [a, b] = st.pop_i64::<2>()?;
                if a == b { Ok(()) } else { Err(E::VerifyError) }
            }
            OP_WITHIN => {
                let [x, l, u] = st.pop_i64::<3>()?;
                st.push_num(i64::from(x >= l && x < u))
            }

            OP_ZKPRECOMPILE => {
                let tag = st.pop()?;
                let cost = match tag.bytes() {
                    [0x20] => ZK_GROTH16_COST,
                    [0x21] => ZK_R0_SUCCINCT_COST,
                    _ => return Err(E::ZkIntegrity),
                };
                self.meter.consume(cost)?;
                Err(E::Unsupported("zero-knowledge proof verification"))
            }

            // crypto
            OP_BLAKE2BWITHKEY => {
                let [data, key] = st.pop_n::<2>()?;
                let key = key.bytes();
                if key.len() > 64 {
                    return Err(E::ElementTooBig(key.len()));
                }
                let data = data.bytes();
                self.meter.consume((data.len() as u64).saturating_mul(2))?;
                let h = if key.is_empty() {
                    blake2b_256(data)
                } else {
                    let mut m = Blake2bMac::new(key, 32);
                    m.update(data);
                    let mut h = [0u8; 32];
                    m.finalize_into(&mut h);
                    h
                };
                st.push(Entry::copy(&h)?)
            }
            OP_SHA256 | OP_BLAKE2B | OP_BLAKE3 => {
                let [data] = st.pop_n::<1>()?;
                let data = data.bytes();
                let per_byte = if op == OP_BLAKE2B { 2 } else { 1 };
                self.meter
                    .consume((data.len() as u64).saturating_mul(per_byte))?;
                let h = match op {
                    OP_SHA256 => sha256_once(data),
                    OP_BLAKE2B => blake2b_256(data),
                    _ => blake3_256(data),
                };
                st.push(Entry::copy(&h)?)
            }
            OP_BLAKE3WITHKEY => {
                let [data, key] = st.pop_n::<2>()?;
                let key: &[u8; 32] = key.bytes().try_into().map_err(|_| E::MalformedPush {
                    expected: 32,
                    actual: key.len(),
                })?;
                let data = data.bytes();
                self.meter.consume(data.len() as u64)?;
                let mut m = Blake3::new_keyed(key);
                m.update(data);
                let h = m.finalize();
                st.push(Entry::copy(&h)?)
            }
            OP_CHECKSIG | OP_CHECKSIGECDSA => self.op_checksig(op == OP_CHECKSIGECDSA),
            OP_CHECKSIGVERIFY => {
                self.op_checksig(false)?;
                self.verify_top()
            }
            OP_CHECKMULTISIG | OP_CHECKMULTISIGECDSA => {
                self.op_checkmultisig(op == OP_CHECKMULTISIGECDSA)
            }
            OP_CHECKMULTISIGVERIFY => {
                self.op_checkmultisig(false)?;
                self.verify_top()
            }
            OP_CHECKSIGFROMSTACK | OP_CHECKSIGFROMSTACKECDSA => {
                let [sig, msg, key] = st.pop_n::<3>()?;
                let msg: Hash = msg
                    .bytes()
                    .try_into()
                    .map_err(|_| E::InvalidState("message hash must be 32 bytes"))?;
                let ok = self.check(
                    key.bytes(),
                    sig.bytes(),
                    Msg::Given(msg),
                    op == OP_CHECKSIGFROMSTACKECDSA,
                )?;
                self.st.push_bool(ok)
            }

            // lock times
            OP_CHECKLOCKTIMEVERIFY => {
                let [v] = st.pop_n::<1>()?;
                let v = le_u64(v.bytes())?;
                let lock_time = self.tx.lock_time;
                if (lock_time < LOCK_TIME_THRESHOLD) != (v < LOCK_TIME_THRESHOLD)
                    || v > lock_time
                    || self.tx.inputs[self.index].sequence == u64::MAX
                {
                    return Err(E::UnsatisfiedLockTime);
                }
                Ok(())
            }
            OP_CHECKSEQUENCEVERIFY => {
                let [v] = st.pop_n::<1>()?;
                let v = le_u64(v.bytes())?;
                if v & SEQUENCE_LOCK_TIME_DISABLED != 0 {
                    return Ok(());
                }
                let seq = self.tx.inputs[self.index].sequence;
                if seq & SEQUENCE_LOCK_TIME_DISABLED != 0
                    || v & SEQUENCE_LOCK_TIME_MASK > seq & SEQUENCE_LOCK_TIME_MASK
                {
                    return Err(E::UnsatisfiedLockTime);
                }
                Ok(())
            }

            // introspection: the transaction
            OP_TXVERSION => st.push_num(i64::from(self.tx.version)),
            OP_TXINPUTCOUNT => st.push_num(self.tx.inputs.len() as i64),
            OP_TXOUTPUTCOUNT => st.push_num(self.tx.outputs.len() as i64),
            OP_TXLOCKTIME => st.push_num(self.tx.lock_time as i64),
            OP_TXSUBNETID => st.push(Entry::copy(&self.tx.subnetwork_id)?),
            OP_TXGAS => st.push_num(self.tx.gas as i64),
            OP_TXPAYLOADSUBSTR => {
                let [start, end] = st.pop_usize::<2>()?;
                let s = substring(self.tx.payload, start, end)?;
                st.push(Entry::Slice(s))
            }
            OP_TXPAYLOADLEN => st.push_num(self.tx.payload.len() as i64),

            // introspection: the inputs
            OP_TXINPUTINDEX => st.push_num(self.index as i64),
            OP_OUTPOINTTXID | OP_OUTPOINTINDEX | OP_TXINPUTSEQ | OP_TXINPUTSCRIPTSIGLEN => {
                let [i] = st.pop_usize::<1>()?;
                let inputs: &'a [_] = self.tx.inputs;
                let input = inputs.get(i).ok_or(E::InvalidInputIndex(i as i64))?;
                match op {
                    OP_OUTPOINTTXID => {
                        st.push(Entry::Slice(&input.previous_outpoint.transaction_id))
                    }
                    OP_OUTPOINTINDEX => st.push_num(i64::from(input.previous_outpoint.index)),
                    OP_TXINPUTSEQ => st.push(Entry::copy(&input.sequence.to_le_bytes())?),
                    _ => st.push_num(input.signature_script.len() as i64),
                }
            }
            OP_TXINPUTSCRIPTSIGSUBSTR => {
                let [i, start, end] = st.pop_usize::<3>()?;
                let inputs: &'a [_] = self.tx.inputs;
                let input = inputs.get(i).ok_or(E::InvalidInputIndex(i as i64))?;
                let s = substring(input.signature_script, start, end)?;
                st.push(Entry::Slice(s))
            }

            // introspection: the spent outputs
            OP_TXINPUTAMOUNT | OP_TXINPUTSPK => {
                // these two take any index: a negative one is out of range
                let [i] = st.pop_i32::<1>()?;
                let n = self.inputs();
                let u = match usize::try_from(i) {
                    Ok(i) => self.utxos.get(n, i)?,
                    Err(_) => None,
                }
                .ok_or(E::InvalidInputIndex(i64::from(i)))?;
                let e = if op == OP_TXINPUTAMOUNT {
                    Entry::num(i64::try_from(u.amount).map_err(|_| E::NumberTooBig)?)?
                } else {
                    spk_entry(u.script_version, u.script)?
                };
                self.st.push(e)
            }
            OP_TXINPUTDAASCORE | OP_TXINPUTISCOINBASE | OP_TXINPUTSPKLEN | OP_INPUTCOVENANTID => {
                let [i] = st.pop_usize::<1>()?;
                let u = self.input_utxo(i)?;
                let e = match op {
                    OP_TXINPUTDAASCORE => Entry::num(u.block_daa_score as i64)?,
                    OP_TXINPUTISCOINBASE => Entry::num(i64::from(u.is_coinbase))?,
                    OP_TXINPUTSPKLEN => Entry::num(2 + u.script.len() as i64)?,
                    _ => Entry::copy(&u.covenant_id.unwrap_or([0; 32]))?,
                };
                self.st.push(e)
            }
            OP_TXINPUTSPKSUBSTR => {
                let [i, start, end] = st.pop_usize::<3>()?;
                let u = self.input_utxo(i)?;
                let e = spk_substr(u.script_version, u.script, start, end)?;
                self.st.push(e)
            }

            // introspection: the outputs
            OP_TXOUTPUTAMOUNT | OP_TXOUTPUTSPK => {
                let [i] = st.pop_i32::<1>()?;
                let o = usize::try_from(i)
                    .ok()
                    .and_then(|i| self.tx.outputs.get(i))
                    .ok_or(E::InvalidOutputIndex(i64::from(i)))?;
                let e = if op == OP_TXOUTPUTAMOUNT {
                    Entry::num(i64::try_from(o.value).map_err(|_| E::NumberTooBig)?)?
                } else {
                    spk_entry(o.script_version, o.script)?
                };
                self.st.push(e)
            }
            OP_TXOUTPUTSPKLEN | OP_OUTPUTCOVENANTID | OP_OUTPUTAUTHORIZINGINPUT => {
                let [i] = st.pop_usize::<1>()?;
                let o = self.output(i)?;
                let e = match op {
                    OP_TXOUTPUTSPKLEN => Entry::num(2 + o.script.len() as i64)?,
                    OP_OUTPUTCOVENANTID => {
                        Entry::copy(&o.covenant.map_or([0; 32], |c| c.covenant_id))?
                    }
                    _ => Entry::num(o.covenant.map_or(-1, |c| i64::from(c.authorizing_input)))?,
                };
                self.st.push(e)
            }
            OP_TXOUTPUTSPKSUBSTR => {
                let [i, start, end] = st.pop_usize::<3>()?;
                let o = self.output(i)?;
                let e = spk_substr(o.script_version, o.script, start, end)?;
                self.st.push(e)
            }

            // covenants
            OP_AUTHOUTPUTCOUNT => {
                let [i] = st.pop_usize::<1>()?;
                if i >= self.inputs() {
                    return Err(E::InvalidInputIndex(i as i64));
                }
                let (count, _) = self.auth_outputs(i, None)?;
                self.st.push_num(count as i64)
            }
            OP_AUTHOUTPUTIDX => {
                let [i, k] = st.pop_usize::<2>()?;
                if i >= self.inputs() {
                    return Err(E::InvalidInputIndex(i as i64));
                }
                let (count, found) = self.auth_outputs(i, Some(k))?;
                let j =
                    found.ok_or(CovenantError::InvalidAuthCovOutIndex { k, input: i, count })?;
                self.st.push_num(j as i64)
            }
            OP_COVINPUTCOUNT | OP_COVOUTPUTCOUNT => {
                let id = st.pop_hash()?;
                let (count, _) = if op == OP_COVINPUTCOUNT {
                    self.covenant_inputs(&id, None)?
                } else {
                    self.covenant_outputs(&id, None)?
                };
                self.st.push_num(count as i64)
            }
            OP_COVINPUTIDX | OP_COVOUTPUTIDX => {
                let [k] = st.pop_usize::<1>()?;
                let id = st.pop_hash()?;
                let found = if op == OP_COVINPUTIDX {
                    self.covenant_inputs(&id, Some(k))?
                        .1
                        .ok_or(CovenantError::InvalidCovInIndex(k))?
                } else {
                    self.covenant_outputs(&id, Some(k))?
                        .1
                        .ok_or(CovenantError::InvalidCovOutIndex(k))?
                };
                self.st.push_num(found as i64)
            }
            OP_CHAINBLOCKSEQCOMMIT => {
                let Some(acc) = self.seq else {
                    return Err(E::InvalidOpcode(op));
                };
                let block = st.pop_hash()?;
                match acc.is_chain_ancestor_from_pov(&block) {
                    None => return Err(E::BlockAlreadyPruned),
                    Some(false) => return Err(E::BlockNotSelected),
                    Some(true) => {}
                }
                let c = acc
                    .seq_commitment_within_depth(&block)
                    .ok_or(E::BlockIsTooDeep)?;
                st.push_item(Entry::copy(&c)?)
            }

            // numbers
            OP_NUM2BIN => {
                let [size] = st.pop_usize::<1>()?;
                if size > 8 {
                    return Err(E::NotMinimalData);
                }
                let [n] = st.pop_i64::<1>()?;
                let (b, len) = serialize_num(n, Some(size))?;
                st.push(Entry::copy(&b[..len])?)
            }
            OP_BIN2NUM => {
                let [n] = st.pop_i64::<1>()?;
                st.push_num(n)
            }

            OP_LEFT | OP_RIGHT | OP_2MUL | OP_2DIV | OP_LSHIFT | OP_RSHIFT => {
                Err(E::OpcodeDisabled(op))
            }
            _ => Err(E::InvalidOpcode(op)),
        }
    }
}

/// A lock time or sequence operand: at most 8 bytes, little-endian,
/// zero-padded.
fn le_u64(b: &[u8]) -> Run<u64> {
    if b.len() > 8 {
        return Err(ScriptError::NumberTooBig);
    }
    let mut v = [0u8; 8];
    v[..b.len()].copy_from_slice(b);
    Ok(u64::from_le_bytes(v))
}

/// Runs input `index` of `tx` (rusty-kaspa's
/// `TxScriptEngine::from_transaction_input_with_script_units_limit` then
/// `execute`).
pub(in crate::kaspa) fn run_input<'a>(
    tx: &TxRef<'a>,
    index: usize,
    utxos: Utxos<'_, 'a>,
    options: &EngineOptions<'_>,
    reused: &mut SigHashReusedValues,
) -> Result<ScriptRun, ScriptError> {
    let input = tx
        .inputs
        .get(index)
        .ok_or(ScriptError::InvalidInputIndex(index as i64))?;
    let limit = options.script_units_limit.unwrap_or_else(|| {
        allowed_script_units(tx.version, input.sig_op_count, input.compute_budget)
    });
    let mut engine = Engine {
        st: Stacks::new(),
        cond: Cond {
            size: 0,
            first_false: None,
        },
        num_ops: 0,
        meter: Meter {
            used_sig_ops: 0,
            sigop_units: options.sigop_script_units,
            limit,
            remaining: limit,
        },
        tx,
        index,
        utxos,
        reused,
        seq: options.seq_commit_accessor,
    };
    engine.execute()?;
    Ok(ScriptRun {
        used_sig_ops: engine.meter.used_sig_ops,
        used_script_units: limit - engine.meter.remaining,
    })
}

// ---------------------------------------------------------------------------
// Covenant ids
// ---------------------------------------------------------------------------

/// The id of a covenant created by the input spending `outpoint` for
/// `outputs` (each with its index in the transaction): the BLAKE2b-256
/// keyed with `CovenantID` of the outpoint, the output count, and each
/// output's index, value and script public key
/// (`consensus/core/src/hashing/covenant_id.rs`).
pub fn covenant_id<'o>(
    outpoint: &Outpoint,
    outputs: impl ExactSizeIterator<Item = (u32, &'o TxOutputRef<'o>)>,
) -> Hash {
    let mut h = Blake2bMac::new(b"CovenantID", 32);
    h.update(&outpoint.transaction_id);
    h.update(&outpoint.index.to_le_bytes());
    h.update(&(outputs.len() as u64).to_le_bytes());
    for (i, o) in outputs {
        h.update(&i.to_le_bytes());
        h.update(&o.value.to_le_bytes());
        h.update(&o.script_version.to_le_bytes());
        h.update(&(o.script.len() as u64).to_le_bytes());
        h.update(o.script);
    }
    let mut out = [0u8; 32];
    h.finalize_into(&mut out);
    out
}

/// `CovenantsContext::from_tx`'s checks: every covenant output's
/// authorizing input exists, and the outputs an input binds to a covenant
/// its own spent output does not carry (a genesis) hash to that covenant's
/// id ([`covenant_id`]). `utxos` are the outputs the inputs spend.
pub(in crate::kaspa) fn check_covenants(
    tx: &TxRef<'_>,
    utxos: &[SpentOutput<'_>],
) -> Result<(), CovenantError> {
    let utxo_cov = |i: usize| utxos.get(i).and_then(|u| u.covenant_id);
    let genesis = |j: usize| -> Option<(u16, Hash)> {
        let b = tx.outputs[j].covenant?;
        (utxo_cov(usize::from(b.authorizing_input)) != Some(b.covenant_id))
            .then_some((b.authorizing_input, b.covenant_id))
    };
    for (j, o) in tx.outputs.iter().enumerate() {
        if let Some(b) = o.covenant
            && (usize::from(b.authorizing_input) >= tx.inputs.len()
                || usize::from(b.authorizing_input) >= utxos.len())
        {
            return Err(CovenantError::AuthInputOutOfBounds {
                output: j,
                input: b.authorizing_input,
            });
        }
    }
    for j in 0..tx.outputs.len() {
        let Some(g) = genesis(j) else { continue };
        // each group once, at its first output
        if (0..j).any(|p| genesis(p) == Some(g)) {
            continue;
        }
        let group = || {
            (j..tx.outputs.len())
                .filter(move |&p| genesis(p) == Some(g))
                .map(|p| (p as u32, &tx.outputs[p]))
        };
        let input = usize::from(g.0);
        let id = covenant_id(
            &tx.inputs[input].previous_outpoint,
            ExactLen(group(), group().count()),
        );
        if id != g.1 {
            return Err(CovenantError::WrongGenesisCovenantId { input });
        }
    }
    Ok(())
}

/// An iterator with a known length.
struct ExactLen<I>(I, usize);

impl<I: Iterator> Iterator for ExactLen<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<I::Item> {
        let v = self.0.next()?;
        self.1 -= 1;
        Some(v)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.1, Some(self.1))
    }
}

impl<I: Iterator> ExactSizeIterator for ExactLen<I> {}

// ---------------------------------------------------------------------------
// Static analysis
// ---------------------------------------------------------------------------

/// The data of the last opcode of a push-only signature script: the redeem
/// script of a P2SH spend (empty for a non-push opcode).
fn last_push(signature_script: &[u8]) -> Option<&[u8]> {
    let mut last = None;
    for op in ops(signature_script) {
        last = Some(op.ok()?.1);
    }
    last
}

/// Signature operations in `script`, counted from its opcodes alone
/// (`get_sig_op_count_by_opcodes`): a multisig counts its key count when a
/// small number precedes it, 20 otherwise. Counting stops at a malformed
/// opcode.
fn count_sig_ops(script: &[u8]) -> u64 {
    let mut n = 0;
    let mut prev: Option<u8> = None;
    for op in ops(script) {
        let Ok((op, _)) = op else { break };
        match op {
            OP_CHECKSIG | OP_CHECKSIGVERIFY | OP_CHECKSIGECDSA => n += 1,
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY | OP_CHECKMULTISIGECDSA => {
                n += match prev {
                    Some(p @ OP_TRUE..=OP_16) => u64::from(p - OP_TRUE + 1),
                    _ => MAX_PUB_KEYS as u64,
                };
            }
            _ => {}
        }
        prev = Some(op);
    }
    n
}

/// An upper bound of the signature operations an input runs, from the
/// scripts alone (rusty-kaspa's `get_sig_op_count_upper_bound`): those of
/// the script public key, or of the redeem script for a P2SH one (0 if the
/// signature script is empty or malformed).
pub fn sig_op_count_upper_bound(signature_script: &[u8], script_public_key: &[u8]) -> u64 {
    if !is_p2sh(script_public_key) {
        return count_sig_ops(script_public_key);
    }
    last_push(signature_script).map_or(0, count_sig_ops)
}

/// The signature operations of a P2SH redeem script (rusty-kaspa's
/// `p2sh_sig_scanner`): from-stack signature checks count too, and a
/// multisig counts the number pushed before it (a small-integer opcode or a
/// data push of 1 to 20), 20 otherwise. Anything malformed, or a script
/// public key that is not P2SH, counts 0.
pub fn p2sh_sig_op_count(signature_script: &[u8], script_public_key: &[u8]) -> u64 {
    if !is_p2sh(script_public_key) {
        return 0;
    }
    let Some(redeem) = last_push(signature_script) else {
        return 0;
    };
    let mut n = 0u64;
    let mut prev_count: Option<u64> = None;
    for op in ops(redeem) {
        let Ok((op, data)) = op else { return 0 };
        let count = prev_count.take();
        match op {
            OP_CHECKSIG
            | OP_CHECKSIGVERIFY
            | OP_CHECKSIGECDSA
            | OP_CHECKSIGFROMSTACK
            | OP_CHECKSIGFROMSTACKECDSA => n = n.saturating_add(1),
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY | OP_CHECKMULTISIGECDSA => {
                n = n.saturating_add(count.unwrap_or(MAX_PUB_KEYS as u64));
            }
            OP_TRUE..=OP_16 => prev_count = Some(u64::from(op - OP_TRUE + 1)),
            OP_FALSE..=OP_PUSHDATA4 => {
                prev_count = (data.len() <= 8)
                    .then(|| deserialize_num(data))
                    .filter(|c| (1..=MAX_PUB_KEYS as i64).contains(c))
                    .map(|c| c as u64);
            }
            _ => {}
        }
    }
    n
}

/// Whether a script public key can never be spent (rusty-kaspa's
/// `is_unspendable`): it is malformed, or starts with `OP_RETURN`.
pub fn is_unspendable(script: &[u8]) -> bool {
    ops(script)
        .enumerate()
        .any(|(i, op)| op.map_or(true, |(op, _)| i == 0 && op == OP_RETURN))
}
