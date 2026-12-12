//! `EvalScript` of the Bitcoin Cash VM, a port of Bitcoin Cash Node's
//! `EvalScriptImpl` (`src/script/interpreter.cpp`): evaluation frames for
//! `OP_INVOKE`, a control stack for loops and conditionals, and the cost
//! accounting of the May 2025 VM limits.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;

use crate::btcraw::get_script_op;
use crate::prelude::*;

use super::bch::opcodes::*;
use super::bch::{
    BchScriptError as E, BchScriptMetrics, BchTxChecker, OPCODE_COST, SCRIPT_ENABLE_MAY2025,
    SCRIPT_ENABLE_MAY2026, SCRIPT_VM_LIMITS_STANDARD, verify_signature,
};
use super::bch_num::{Num, is_minimally_encoded, minimally_encode};
use super::checker::is_low_s;
use super::flags::*;
use super::interpreter::{
    MAX_PUBKEYS_PER_MULTISIG, MAX_SCRIPT_SIZE, MAX_STACK_SIZE, SEQUENCE_LOCKTIME_DISABLE_FLAG,
    cast_to_bool, check_minimal_push, is_valid_signature_encoding,
};
use super::opcodes::*;

/// The largest element before the May 2025 upgrade.
const MAX_SCRIPT_ELEMENT_SIZE_LEGACY: usize = 520;
/// The most operations before the May 2025 upgrade.
const MAX_OPS_PER_SCRIPT_LEGACY: usize = 201;
/// The deepest nesting of conditionals (May 2025) and of conditionals, loops
/// and function calls (May 2026).
const MAX_CONTROL_STACK_DEPTH: usize = 100;
/// The longest function identifier.
const MAX_FUNCTION_IDENTIFIER_SIZE: usize = 7;

/// `SIGHASH_FORKID`, `SIGHASH_UTXOS` and `SIGHASH_ANYONECANPAY`.
const SIGHASH_FORKID: u8 = 0x40;
const SIGHASH_UTXOS: u8 = 0x20;
const SIGHASH_ANYONECANPAY: u8 = 0x80;

/// The nesting of `OP_IF`s, as the size of an implied boolean stack and the
/// position of its first false value.
#[derive(Default)]
struct ConditionStack {
    size: usize,
    first_false: Option<usize>,
}

impl ConditionStack {
    fn all_true(&self) -> bool {
        self.first_false.is_none()
    }
    fn push(&mut self, v: bool) {
        if self.first_false.is_none() && !v {
            self.first_false = Some(self.size);
        }
        self.size += 1;
    }
    fn pop(&mut self) {
        self.size -= 1;
        if self.first_false == Some(self.size) {
            self.first_false = None;
        }
    }
    fn toggle_top(&mut self) {
        match self.first_false {
            None => self.first_false = Some(self.size - 1),
            Some(p) if p == self.size - 1 => self.first_false = None,
            Some(_) => {}
        }
    }
}

/// The bytecode a frame runs: the script passed in, or a function body.
#[derive(Clone)]
enum Code<'s> {
    Outer(&'s [u8]),
    Function(Rc<[u8]>),
}

impl Code<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Code::Outer(s) => s,
            Code::Function(f) => f,
        }
    }
}

/// An evaluation frame (`EvalFrame`): the script, its position, its
/// conditionals and its control stack (`None` for an `OP_IF`, the position
/// after `OP_BEGIN` for a loop).
struct Frame<'s> {
    /// The conditionals and loops open in the frames below this one.
    cumulative: usize,
    code: Code<'s>,
    pc: usize,
    begin_code_hash: usize,
    exec: ConditionStack,
    control: Vec<Option<usize>>,
    loop_depth: usize,
}

impl<'s> Frame<'s> {
    fn new(cumulative: usize, code: Code<'s>) -> Self {
        Frame {
            cumulative,
            code,
            pc: 0,
            begin_code_hash: 0,
            exec: ConditionStack::default(),
            control: Vec::new(),
            loop_depth: 0,
        }
    }

    /// The nesting this frame adds to those below it.
    fn depth(&self) -> usize {
        self.cumulative + self.exec.size + self.loop_depth
    }

    fn control_top(&self) -> Option<usize> {
        self.control.last().copied().flatten()
    }
}

fn need(stack: &[Vec<u8>], n: usize) -> Result<(), E> {
    if stack.len() < n {
        Err(E::InvalidStackOperation)
    } else {
        Ok(())
    }
}

/// The element `i` positions from the top (1 is the top).
macro_rules! top {
    ($stack:expr, $i:expr) => {
        $stack[$stack.len() - $i]
    };
}

fn bool_elem(v: bool) -> Vec<u8> {
    if v { vec![1] } else { Vec::new() }
}

/// Pushes `v`, costing its size.
fn push(stack: &mut Vec<Vec<u8>>, metrics: &mut BchScriptMetrics, v: Vec<u8>) {
    metrics.op_cost += v.len() as i64;
    stack.push(v);
}

/// A legacy (at most 8-byte) number as an `i64` (`CScriptNum::getint64`).
fn small_num(v: &[u8], require_minimal: bool, max_size: usize) -> Result<i64, E> {
    Ok(Num::decode(v, require_minimal, max_size)?
        .to_i64()
        .expect("at most 8 bytes"))
}

/// The public key encodings `STRICTENC` allows.
fn check_pubkey_encoding(pk: &[u8], flags: u32) -> Result<(), E> {
    let ok = match pk.first() {
        Some(0x02 | 0x03) => pk.len() == 33,
        Some(0x04) => pk.len() == 65,
        _ => false,
    };
    if flags & SCRIPT_VERIFY_STRICTENC != 0 && !ok {
        return Err(E::PubkeyType);
    }
    Ok(())
}

/// The ECDSA encoding rules (`CheckRawECDSASignatureEncoding`): never 64
/// bytes, strict DER and low S as the flags ask.
fn check_raw_ecdsa_encoding(sig: &[u8], flags: u32) -> Result<(), E> {
    if sig.len() == 64 {
        return Err(E::SigBadLength);
    }
    if flags & (SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S | SCRIPT_VERIFY_STRICTENC) != 0
        && !is_valid_der(sig)
    {
        return Err(E::SigDer);
    }
    if flags & SCRIPT_VERIFY_LOW_S != 0 && !is_low_s(sig) {
        return Err(E::SigHighS);
    }
    Ok(())
}

/// Strict DER without hash type (`IsValidDERSignatureEncoding`).
fn is_valid_der(sig: &[u8]) -> bool {
    // the Bitcoin check takes the hash type byte too: give it a dummy one
    let mut with_type = Vec::with_capacity(sig.len() + 1);
    with_type.extend_from_slice(sig);
    with_type.push(0);
    is_valid_signature_encoding(&with_type)
}

fn check_raw_encoding(sig: &[u8], flags: u32) -> Result<(), E> {
    if sig.len() == 64 {
        return Ok(());
    }
    check_raw_ecdsa_encoding(sig, flags)
}

/// The hash type rules (`CheckSighashEncoding`) for a non-empty signature.
fn check_sighash_encoding(sig: &[u8], flags: u32) -> Result<(), E> {
    if flags & SCRIPT_VERIFY_STRICTENC != 0 {
        let hash_type = *sig.last().expect("not empty");
        let base = hash_type & !(SIGHASH_FORKID | SIGHASH_ANYONECANPAY | SIGHASH_UTXOS);
        if !(1..=3).contains(&base) {
            return Err(E::SigHashtype);
        }
        if hash_type & SIGHASH_FORKID == 0 {
            return Err(E::MustUseForkId);
        }
        if hash_type & SIGHASH_UTXOS != 0 && hash_type & SIGHASH_ANYONECANPAY != 0 {
            return Err(E::SigHashtype);
        }
    }
    Ok(())
}

/// Which raw signature encodings a transaction signature check accepts.
#[derive(Clone, Copy)]
enum SigKind {
    Any,
    Ecdsa,
    Schnorr,
}

/// `CheckTransaction*SignatureEncoding`.
fn check_tx_sig_encoding(sig: &[u8], flags: u32, kind: SigKind) -> Result<(), E> {
    let Some((_, raw)) = sig.split_last() else {
        return Ok(());
    };
    match kind {
        SigKind::Any => check_raw_encoding(raw, flags)?,
        SigKind::Ecdsa => check_raw_ecdsa_encoding(raw, flags)?,
        SigKind::Schnorr => {
            if raw.len() != 64 {
                return Err(E::SigNonSchnorr);
            }
        }
    }
    check_sighash_encoding(sig, flags)
}

/// Shifts a byte string as one big-endian unsigned word (`bitShiftBlob`).
fn shift_blob(data: &mut [u8], bits: usize, right: bool) {
    let len = data.len();
    if bits >= len * 8 {
        data.fill(0);
        return;
    }
    let bytes = bits / 8;
    let rem = (bits % 8) as u32;
    if right {
        data.copy_within(..len - bytes, bytes);
        data[..bytes].fill(0);
        if rem != 0 {
            for i in (0..len).rev() {
                let carry = if i > 0 { data[i - 1] << (8 - rem) } else { 0 };
                data[i] = (data[i] >> rem) | carry;
            }
        }
    } else {
        data.copy_within(bytes.., 0);
        data[len - bytes..].fill(0);
        if rem != 0 {
            for i in 0..len {
                let carry = if i + 1 < len {
                    data[i + 1] >> (8 - rem)
                } else {
                    0
                };
                data[i] = (data[i] << rem) | carry;
            }
        }
    }
}

/// The token category push of an output: the category in prefix byte order,
/// then the capability for a mutable or minting NFT.
fn token_category(token: &crate::cashtoken::TokenData<'_>) -> Vec<u8> {
    let mut v = token.category.to_vec();
    v.reverse();
    if let Some(nft) = &token.nft {
        let cap = nft.capability.to_u8();
        if cap != 0 {
            v.push(cap);
        }
    }
    v
}

/// Runs `script` on `stack` (`EvalScriptImpl`).
pub(crate) fn eval(
    stack: &mut Vec<Vec<u8>>,
    script: &[u8],
    flags: u32,
    checker: Option<&BchTxChecker<'_>>,
    metrics: &mut BchScriptMetrics,
) -> Result<(), E> {
    if script.len() > MAX_SCRIPT_SIZE {
        return Err(E::ScriptSize);
    }
    let may2025 = flags & SCRIPT_ENABLE_MAY2025 != 0;
    let may2026 = flags & SCRIPT_ENABLE_MAY2026 != 0;
    let require_minimal = flags & SCRIPT_VERIFY_MINIMALDATA != 0;
    let max_element = if may2025 {
        MAX_SCRIPT_SIZE
    } else {
        MAX_SCRIPT_ELEMENT_SIZE_LEGACY
    };
    let max_int_size = if may2025 { MAX_SCRIPT_SIZE } else { 8 };
    let max_bits = max_int_size * 8 - 1;
    let range_error = if may2025 {
        E::InvalidNumberRangeBigInt
    } else {
        E::InvalidNumberRange64Bit
    };
    let num = |v: &[u8]| Num::decode(v, require_minimal, max_int_size);
    let checked = |n: Num| {
        if n.fits(max_bits) {
            Ok(n)
        } else {
            Err(range_error)
        }
    };

    let mut functions: BTreeMap<Vec<u8>, Rc<[u8]>> = BTreeMap::new();
    let mut altstack: Vec<Vec<u8>> = Vec::new();
    let mut op_count = 0usize;
    let mut frames = vec![Frame::new(0, Code::Outer(script))];

    while let Some(fi) = frames.len().checked_sub(1) {
        let code = frames[fi].code.clone();
        let script = code.bytes();
        if frames[fi].pc >= script.len() {
            // the end of the script or of an invoked function: everything it
            // opened must be closed
            let frame = &frames[fi];
            if frame.exec.size != 0 {
                return Err(E::UnbalancedConditional);
            }
            if !frame.control.is_empty() {
                return Err(E::UnbalancedControlFlow);
            }
            frames.pop();
            continue;
        }
        let f_exec = frames[fi].exec.all_true();
        let mut pc = frames[fi].pc;
        let (opcode, push_data) = get_script_op(script, &mut pc).ok_or(E::BadOpcode)?;
        frames[fi].pc = pc;
        if push_data.len() > max_element {
            return Err(E::PushSize);
        }

        metrics.op_cost += OPCODE_COST;
        if !may2025 && opcode > OP_16 {
            op_count += 1;
            if op_count > MAX_OPS_PER_SCRIPT_LEGACY {
                return Err(E::OpCount);
            }
        }

        // the bitwise operations of May 2026 reuse disabled opcodes, which
        // fail even in an unexecuted branch before
        if !may2026
            && matches!(
                opcode,
                OP_INVERT | OP_LSHIFTNUM | OP_RSHIFTNUM | OP_LSHIFTBIN | OP_RSHIFTBIN
            )
        {
            return Err(E::DisabledOpcode);
        }

        if f_exec && opcode <= OP_PUSHDATA4 {
            if require_minimal && !check_minimal_push(push_data, opcode) {
                return Err(E::MinimalData);
            }
            push(stack, metrics, push_data.to_vec());
        } else if f_exec || (OP_IF..=OP_ENDIF).contains(&opcode) {
            match opcode {
                OP_1NEGATE | OP_1..=OP_16 => {
                    let v = opcode as i64 - (OP_1 as i64 - 1);
                    push(stack, metrics, Num::from_i64(v).encode());
                }

                OP_NOP => {}

                OP_CHECKLOCKTIMEVERIFY => {
                    if flags & SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY != 0 {
                        need(stack, 1)?;
                        let lock_time = small_num(&top!(stack, 1), require_minimal, 5)?;
                        if lock_time < 0 {
                            return Err(E::NegativeLocktime);
                        }
                        if !checker.is_some_and(|c| c.check_lock_time(lock_time)) {
                            return Err(E::UnsatisfiedLocktime);
                        }
                    }
                }

                OP_CHECKSEQUENCEVERIFY => {
                    if flags & SCRIPT_VERIFY_CHECKSEQUENCEVERIFY != 0 {
                        need(stack, 1)?;
                        let sequence = small_num(&top!(stack, 1), require_minimal, 5)?;
                        if sequence < 0 {
                            return Err(E::NegativeLocktime);
                        }
                        if sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG == 0
                            && !checker.is_some_and(|c| c.check_sequence(sequence))
                        {
                            return Err(E::UnsatisfiedLocktime);
                        }
                    }
                }

                OP_NOP1 | OP_NOP4..=OP_NOP10 => {
                    if flags & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS != 0 {
                        return Err(E::DiscourageUpgradableNops);
                    }
                }

                OP_DEFINE => {
                    if !may2026 {
                        return Err(E::BadOpcode);
                    }
                    need(stack, 2)?;
                    if top!(stack, 1).len() > MAX_FUNCTION_IDENTIFIER_SIZE {
                        return Err(E::InvalidFunctionIdentifier);
                    }
                    if top!(stack, 2).len() > MAX_SCRIPT_SIZE {
                        return Err(E::ScriptSize);
                    }
                    let id = stack.pop().expect("checked");
                    let body = stack.pop().expect("checked");
                    if functions.contains_key(&id) {
                        return Err(E::FunctionOverwriteDisallowed);
                    }
                    metrics.op_cost += body.len() as i64;
                    functions.insert(id, body.into());
                }

                OP_INVOKE => {
                    if !may2026 {
                        return Err(E::BadOpcode);
                    }
                    need(stack, 1)?;
                    if top!(stack, 1).len() > MAX_FUNCTION_IDENTIFIER_SIZE {
                        return Err(E::InvalidFunctionIdentifier);
                    }
                    let body = functions
                        .get(&top!(stack, 1))
                        .ok_or(E::InvokedUndefinedFunction)?
                        .clone();
                    stack.pop();
                    if body.len() > MAX_SCRIPT_SIZE {
                        return Err(E::ScriptSize);
                    }
                    let cumulative = frames[fi].depth();
                    frames.push(Frame::new(cumulative, Code::Function(body)));
                }

                OP_IF | OP_NOTIF => {
                    let mut value = false;
                    if f_exec {
                        if stack.is_empty() {
                            return Err(E::UnbalancedConditional);
                        }
                        let v = &top!(stack, 1);
                        if flags & SCRIPT_VERIFY_MINIMALIF != 0
                            && (v.len() > 1 || (v.len() == 1 && v[0] != 1))
                        {
                            return Err(E::MinimalIf);
                        }
                        value = cast_to_bool(v) != (opcode == OP_NOTIF);
                        stack.pop();
                    }
                    let frame = &mut frames[fi];
                    frame.exec.push(value);
                    frame.control.push(None);
                }

                OP_BEGIN => {
                    if !may2026 {
                        return Err(E::BadOpcode);
                    }
                    // pushed even when not executing, to keep the structure
                    let frame = &mut frames[fi];
                    frame.control.push(Some(frame.pc));
                    frame.loop_depth += 1;
                }

                OP_UNTIL => {
                    if !may2026 {
                        return Err(E::BadOpcode);
                    }
                    let Some(begin) = frames[fi].control_top() else {
                        return Err(E::UnbalancedControlFlow);
                    };
                    let mut value = true;
                    if f_exec {
                        let v = stack.pop().ok_or(E::InvalidStackOperation)?;
                        value = cast_to_bool(&v);
                    }
                    let frame = &mut frames[fi];
                    if value {
                        frame.control.pop();
                        frame.loop_depth -= 1;
                    } else {
                        frame.pc = begin;
                    }
                }

                OP_ELSE | OP_ENDIF => {
                    let frame = &mut frames[fi];
                    if frame.exec.size == 0 {
                        return Err(E::UnbalancedConditional);
                    }
                    if frame.control_top().is_some() {
                        return Err(E::UnbalancedControlFlow);
                    }
                    if opcode == OP_ELSE {
                        frame.exec.toggle_top();
                    } else {
                        frame.control.pop();
                        frame.exec.pop();
                    }
                }

                OP_VERIFY => {
                    need(stack, 1)?;
                    if !cast_to_bool(&top!(stack, 1)) {
                        return Err(E::Verify);
                    }
                    stack.pop();
                }

                OP_RETURN => return Err(E::OpReturn),

                OP_TOALTSTACK => {
                    need(stack, 1)?;
                    altstack.push(stack.pop().expect("checked"));
                }

                OP_FROMALTSTACK => {
                    let v = altstack.pop().ok_or(E::InvalidAltstackOperation)?;
                    push(stack, metrics, v);
                }

                OP_2DROP => {
                    need(stack, 2)?;
                    stack.truncate(stack.len() - 2);
                }

                OP_2DUP | OP_3DUP | OP_2OVER => {
                    let (n, from) = match opcode {
                        OP_2DUP => (2, 2),
                        OP_3DUP => (3, 3),
                        _ => (2, 4),
                    };
                    need(stack, from)?;
                    for _ in 0..n {
                        let v = top!(stack, from).clone();
                        push(stack, metrics, v);
                    }
                }

                OP_2ROT => {
                    need(stack, 6)?;
                    let n = stack.len();
                    let moved: Vec<Vec<u8>> = stack.drain(n - 6..n - 4).collect();
                    for v in moved {
                        push(stack, metrics, v);
                    }
                }

                OP_2SWAP => {
                    need(stack, 4)?;
                    let n = stack.len();
                    stack.swap(n - 4, n - 2);
                    stack.swap(n - 3, n - 1);
                }

                OP_IFDUP => {
                    need(stack, 1)?;
                    if cast_to_bool(&top!(stack, 1)) {
                        let v = top!(stack, 1).clone();
                        push(stack, metrics, v);
                    }
                }

                OP_DEPTH => {
                    let n = stack.len() as i64;
                    push(stack, metrics, Num::from_i64(n).encode());
                }

                OP_DROP => {
                    need(stack, 1)?;
                    stack.pop();
                }

                OP_DUP | OP_OVER => {
                    let i = if opcode == OP_DUP { 1 } else { 2 };
                    need(stack, i)?;
                    let v = top!(stack, i).clone();
                    push(stack, metrics, v);
                }

                OP_NIP => {
                    need(stack, 2)?;
                    let n = stack.len();
                    stack.remove(n - 2);
                }

                OP_PICK | OP_ROLL => {
                    need(stack, 2)?;
                    let n = small_num(&top!(stack, 1), require_minimal, 8)?;
                    stack.pop();
                    if n < 0 || n as u64 >= stack.len() as u64 {
                        return Err(E::InvalidStackOperation);
                    }
                    let idx = stack.len() - 1 - n as usize;
                    let v = if opcode == OP_ROLL {
                        // erasing in the middle is linear in n
                        metrics.op_cost += n;
                        stack.remove(idx)
                    } else {
                        stack[idx].clone()
                    };
                    push(stack, metrics, v);
                }

                OP_ROT => {
                    need(stack, 3)?;
                    let n = stack.len();
                    stack.swap(n - 3, n - 2);
                    stack.swap(n - 2, n - 1);
                }

                OP_SWAP => {
                    need(stack, 2)?;
                    let n = stack.len();
                    stack.swap(n - 2, n - 1);
                }

                OP_TUCK => {
                    need(stack, 2)?;
                    let v = top!(stack, 1).clone();
                    metrics.op_cost += v.len() as i64;
                    let n = stack.len();
                    stack.insert(n - 2, v);
                }

                OP_SIZE => {
                    need(stack, 1)?;
                    let n = top!(stack, 1).len() as i64;
                    push(stack, metrics, Num::from_i64(n).encode());
                }

                OP_AND | OP_OR | OP_XOR => {
                    need(stack, 2)?;
                    let b = stack.pop().expect("checked");
                    let a = stack.last_mut().expect("checked");
                    if a.len() != b.len() {
                        return Err(E::InvalidOperandSize);
                    }
                    for (x, y) in a.iter_mut().zip(&b) {
                        match opcode {
                            OP_AND => *x &= y,
                            OP_OR => *x |= y,
                            _ => *x ^= y,
                        }
                    }
                    metrics.op_cost += a.len() as i64;
                }

                OP_INVERT => {
                    need(stack, 1)?;
                    let v = stack.last_mut().expect("checked");
                    v.iter_mut().for_each(|b| *b = !*b);
                    metrics.op_cost += v.len() as i64;
                }

                OP_EQUAL | OP_EQUALVERIFY => {
                    need(stack, 2)?;
                    let equal = top!(stack, 2) == top!(stack, 1);
                    stack.truncate(stack.len() - 2);
                    push(stack, metrics, bool_elem(equal));
                    if opcode == OP_EQUALVERIFY {
                        if !equal {
                            return Err(E::EqualVerify);
                        }
                        stack.pop();
                    }
                }

                OP_1ADD | OP_1SUB | OP_NEGATE | OP_ABS | OP_NOT | OP_0NOTEQUAL => {
                    need(stack, 1)?;
                    let mut n = num(&top!(stack, 1))?;
                    let mut factor = 2;
                    match opcode {
                        OP_1ADD => n = checked(n.add(&Num::from_i64(1)))?,
                        OP_1SUB => n = checked(n.sub(&Num::from_i64(1)))?,
                        OP_NEGATE => n.negate(),
                        OP_ABS => n.abs(),
                        OP_NOT => {
                            n = Num::from_i64(n.is_zero() as i64);
                            factor = 1;
                        }
                        _ => {
                            n = Num::from_i64(!n.is_zero() as i64);
                            factor = 1;
                        }
                    }
                    stack.pop();
                    let v = n.encode();
                    metrics.op_cost += v.len() as i64 * factor;
                    stack.push(v);
                }

                OP_ADD
                | OP_SUB
                | OP_MUL
                | OP_DIV
                | OP_MOD
                | OP_BOOLAND
                | OP_BOOLOR
                | OP_NUMEQUAL
                | OP_NUMEQUALVERIFY
                | OP_NUMNOTEQUAL
                | OP_LESSTHAN
                | OP_GREATERTHAN
                | OP_LESSTHANOREQUAL
                | OP_GREATERTHANOREQUAL
                | OP_MIN
                | OP_MAX => {
                    need(stack, 2)?;
                    let (len_a, len_b) = (top!(stack, 2).len(), top!(stack, 1).len());
                    let a = num(&top!(stack, 2))?;
                    let b = num(&top!(stack, 1))?;
                    let flag = |v: bool| Num::from_i64(v as i64);
                    let mut factor = 1;
                    let r = match opcode {
                        OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_MOD | OP_MIN | OP_MAX => {
                            factor = 2;
                            match opcode {
                                OP_ADD => checked(a.add(&b))?,
                                OP_SUB => checked(a.sub(&b))?,
                                OP_MUL => {
                                    let r = checked(a.mul(&b))?;
                                    metrics.op_cost += (len_a * len_b) as i64;
                                    r
                                }
                                OP_DIV | OP_MOD => {
                                    if b.is_zero() {
                                        return Err(if opcode == OP_DIV {
                                            E::DivByZero
                                        } else {
                                            E::ModByZero
                                        });
                                    }
                                    metrics.op_cost += (len_a * len_b) as i64;
                                    let (q, r) = a.div_rem(&b);
                                    if opcode == OP_DIV { q } else { r }
                                }
                                OP_MIN => a.min(b),
                                _ => a.max(b),
                            }
                        }
                        OP_BOOLAND => flag(!a.is_zero() && !b.is_zero()),
                        OP_BOOLOR => flag(!a.is_zero() || !b.is_zero()),
                        OP_NUMEQUAL | OP_NUMEQUALVERIFY => flag(a == b),
                        OP_NUMNOTEQUAL => flag(a != b),
                        OP_LESSTHAN => flag(a < b),
                        OP_GREATERTHAN => flag(a > b),
                        OP_LESSTHANOREQUAL => flag(a <= b),
                        _ => flag(a >= b),
                    };
                    stack.truncate(stack.len() - 2);
                    let v = r.encode();
                    if v.len() > max_element {
                        return Err(range_error);
                    }
                    metrics.op_cost += v.len() as i64 * factor;
                    stack.push(v);
                    if opcode == OP_NUMEQUALVERIFY {
                        if !cast_to_bool(&top!(stack, 1)) {
                            return Err(E::NumEqualVerify);
                        }
                        stack.pop();
                    }
                }

                OP_LSHIFTNUM | OP_RSHIFTNUM => {
                    need(stack, 2)?;
                    if !may2025 {
                        return Err(E::Unknown);
                    }
                    let bits = num(&top!(stack, 1))?.clamp_i32();
                    if bits < 0 {
                        return Err(E::InvalidBitShift);
                    }
                    stack.pop();
                    let n = num(&top!(stack, 1))?;
                    if bits != 0 {
                        let bits = bits as usize;
                        let r = if n.is_zero() {
                            n
                        } else if opcode == OP_LSHIFTNUM {
                            if bits + n.abs_bits() > max_bits {
                                return Err(range_error);
                            }
                            n.shl(bits)
                        } else {
                            n.shr_floor(bits)
                        };
                        stack.pop();
                        stack.push(r.encode());
                    }
                    metrics.op_cost += top!(stack, 1).len() as i64;
                }

                OP_WITHIN => {
                    need(stack, 3)?;
                    let x = num(&top!(stack, 3))?;
                    let min = num(&top!(stack, 2))?;
                    let max = num(&top!(stack, 1))?;
                    stack.truncate(stack.len() - 3);
                    push(stack, metrics, bool_elem(min <= x && x < max));
                }

                OP_RIPEMD160 | OP_SHA1 | OP_SHA256 | OP_HASH160 | OP_HASH256 => {
                    need(stack, 1)?;
                    let v = stack.pop().expect("checked");
                    let h = match opcode {
                        OP_RIPEMD160 => purecrypto::hash::ripemd160(&v).to_vec(),
                        OP_SHA1 => purecrypto::hash::sha1(&v).to_vec(),
                        OP_SHA256 => crate::hash::sha256_once(&v).to_vec(),
                        OP_HASH160 => crate::hash::hash160(&v).to_vec(),
                        _ => crate::hash::dsha256(&v).to_vec(),
                    };
                    metrics.tally_hash(v.len(), matches!(opcode, OP_HASH160 | OP_HASH256));
                    push(stack, metrics, h);
                }

                OP_CODESEPARATOR => {
                    frames[fi].begin_code_hash = frames[fi].pc;
                }

                OP_CHECKSIG | OP_CHECKSIGVERIFY => {
                    need(stack, 2)?;
                    let (sig, pubkey) = (&top!(stack, 2), &top!(stack, 1));
                    check_tx_sig_encoding(sig, flags, SigKind::Any)?;
                    check_pubkey_encoding(pubkey, flags)?;
                    let mut ok = false;
                    if !sig.is_empty() {
                        // SIGHASH_FORKID signatures never have the signature
                        // removed from the scriptCode
                        let code = &script[frames[fi].begin_code_hash..];
                        let (valid, hashed) =
                            checker.map_or((false, 0), |c| c.check_sig(sig, pubkey, code));
                        ok = valid;
                        metrics.sig_checks += 1;
                        if hashed > 0 {
                            metrics.tally_hash(hashed, true);
                        }
                        if !ok && flags & SCRIPT_VERIFY_NULLFAIL != 0 {
                            return Err(E::SigNullFail);
                        }
                    }
                    stack.truncate(stack.len() - 2);
                    push(stack, metrics, bool_elem(ok));
                    if opcode == OP_CHECKSIGVERIFY {
                        if !ok {
                            return Err(E::CheckSigVerify);
                        }
                        stack.pop();
                    }
                }

                OP_CHECKDATASIG | OP_CHECKDATASIGVERIFY => {
                    need(stack, 3)?;
                    let (sig, msg, pubkey) = (&top!(stack, 3), &top!(stack, 2), &top!(stack, 1));
                    if !sig.is_empty() {
                        check_raw_encoding(sig, flags)?;
                    }
                    check_pubkey_encoding(pubkey, flags)?;
                    let mut ok = false;
                    if !sig.is_empty() {
                        let hash = crate::hash::sha256_once(msg);
                        ok = verify_signature(sig, pubkey, &hash);
                        metrics.sig_checks += 1;
                        metrics.tally_hash(msg.len(), false);
                        if !ok && flags & SCRIPT_VERIFY_NULLFAIL != 0 {
                            return Err(E::SigNullFail);
                        }
                    }
                    stack.truncate(stack.len() - 3);
                    push(stack, metrics, bool_elem(ok));
                    if opcode == OP_CHECKDATASIGVERIFY {
                        if !ok {
                            return Err(E::CheckDataSigVerify);
                        }
                        stack.pop();
                    }
                }

                OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                    let code = &script[frames[fi].begin_code_hash..];
                    let mut ctx = MultisigCtx {
                        stack,
                        flags,
                        checker,
                        metrics,
                        require_minimal,
                    };
                    let ok = ctx.check_multisig(code, may2025, &mut op_count)?;
                    push(stack, metrics, bool_elem(ok));
                    if opcode == OP_CHECKMULTISIGVERIFY {
                        if !ok {
                            return Err(E::CheckMultisigVerify);
                        }
                        stack.pop();
                    }
                }

                OP_CAT => {
                    need(stack, 2)?;
                    if top!(stack, 2).len() + top!(stack, 1).len() > max_element {
                        return Err(E::PushSize);
                    }
                    let b = stack.pop().expect("checked");
                    let a = stack.last_mut().expect("checked");
                    a.extend_from_slice(&b);
                    metrics.op_cost += a.len() as i64;
                }

                OP_SPLIT => {
                    need(stack, 2)?;
                    let position = small_num(&top!(stack, 1), require_minimal, 8)?;
                    let data_len = top!(stack, 2).len();
                    if position < 0 || position as u64 > data_len as u64 {
                        return Err(E::InvalidSplitRange);
                    }
                    stack.pop();
                    let a = stack.last_mut().expect("checked");
                    let b = a.split_off(position as usize);
                    stack.push(b);
                    metrics.op_cost += data_len as i64;
                }

                OP_REVERSEBYTES => {
                    need(stack, 1)?;
                    let v = stack.last_mut().expect("checked");
                    v.reverse();
                    metrics.op_cost += v.len() as i64;
                }

                OP_NUM2BIN => {
                    need(stack, 2)?;
                    let size = small_num(&top!(stack, 1), require_minimal, 8)? as u64;
                    if size > max_element as u64 {
                        return Err(E::PushSize);
                    }
                    let size = size as usize;
                    stack.pop();
                    let v = stack.last_mut().expect("checked");
                    minimally_encode(v);
                    if v.len() > size {
                        return Err(E::ImpossibleEncoding);
                    }
                    if v.len() < size {
                        let sign = match v.last_mut() {
                            Some(last) => {
                                let s = *last & 0x80;
                                *last &= 0x7f;
                                s
                            }
                            None => 0,
                        };
                        v.resize(size - 1, 0);
                        v.push(sign);
                    }
                    metrics.op_cost += v.len() as i64;
                }

                OP_BIN2NUM => {
                    need(stack, 1)?;
                    let v = stack.last_mut().expect("checked");
                    minimally_encode(v);
                    metrics.op_cost += v.len() as i64;
                    if !is_minimally_encoded(v, max_int_size) {
                        return Err(range_error);
                    }
                }

                OP_LSHIFTBIN | OP_RSHIFTBIN => {
                    need(stack, 2)?;
                    let bits = num(&top!(stack, 1))?.clamp_i32();
                    if bits < 0 {
                        return Err(E::InvalidBitShift);
                    }
                    stack.pop();
                    let v = stack.last_mut().expect("checked");
                    shift_blob(v, bits as usize, opcode == OP_RSHIFTBIN);
                    metrics.op_cost += v.len() as i64;
                }

                OP_INPUTINDEX | OP_ACTIVEBYTECODE | OP_TXVERSION | OP_TXINPUTCOUNT
                | OP_TXOUTPUTCOUNT | OP_TXLOCKTIME => {
                    let c = checker.ok_or(E::ContextNotPresent)?;
                    let tx = c.pre.tx();
                    let v = match opcode {
                        OP_INPUTINDEX => Num::from_i64(c.index as i64).encode(),
                        OP_ACTIVEBYTECODE => {
                            let code = &script[frames[fi].begin_code_hash..];
                            if code.len() > max_element {
                                return Err(E::PushSize);
                            }
                            code.to_vec()
                        }
                        OP_TXVERSION => Num::from_i64(tx.version as i32 as i64).encode(),
                        OP_TXINPUTCOUNT => Num::from_i64(tx.inputs.len() as i64).encode(),
                        OP_TXOUTPUTCOUNT => Num::from_i64(tx.outputs.len() as i64).encode(),
                        _ => Num::from_i64(tx.locktime as i64).encode(),
                    };
                    push(stack, metrics, v);
                }

                OP_UTXOVALUE..=OP_OUTPUTTOKENAMOUNT => {
                    let c = checker.ok_or(E::ContextNotPresent)?;
                    need(stack, 1)?;
                    let index = small_num(&top!(stack, 1), require_minimal, 8)?;
                    stack.pop();
                    let pre = c.pre;
                    let tx = pre.tx();
                    let is_output = matches!(
                        opcode,
                        OP_OUTPUTVALUE
                            | OP_OUTPUTBYTECODE
                            | OP_OUTPUTTOKENCATEGORY
                            | OP_OUTPUTTOKENCOMMITMENT
                            | OP_OUTPUTTOKENAMOUNT
                    );
                    let count = if is_output {
                        tx.outputs.len()
                    } else {
                        tx.inputs.len()
                    };
                    if index < 0 || index as u64 >= count as u64 {
                        return Err(if is_output {
                            E::InvalidTxOutputIndex
                        } else {
                            E::InvalidTxInputIndex
                        });
                    }
                    let i = index as usize;
                    let vm_out = if is_output {
                        pre.outputs[i]
                    } else {
                        pre.spent[i]
                    };
                    let v = match opcode {
                        OP_UTXOVALUE => Num::from_i64(pre.prevouts()[i].amount as i64).encode(),
                        OP_OUTPUTVALUE => Num::from_i64(tx.outputs[i].amount as i64).encode(),
                        OP_UTXOBYTECODE | OP_OUTPUTBYTECODE => vm_out.bytecode.to_vec(),
                        OP_OUTPOINTTXHASH => {
                            let mut txid = tx.inputs[i].txid;
                            txid.reverse();
                            txid.to_vec()
                        }
                        OP_OUTPOINTINDEX => Num::from_i64(tx.inputs[i].vout as i64).encode(),
                        OP_INPUTBYTECODE => tx.inputs[i].script_sig.to_vec(),
                        OP_INPUTSEQUENCENUMBER => {
                            Num::from_i64(tx.inputs[i].sequence as i64).encode()
                        }
                        OP_UTXOTOKENCATEGORY | OP_OUTPUTTOKENCATEGORY => vm_out
                            .token
                            .as_ref()
                            .map(token_category)
                            .unwrap_or_default(),
                        OP_UTXOTOKENCOMMITMENT | OP_OUTPUTTOKENCOMMITMENT => vm_out
                            .token
                            .and_then(|t| t.nft)
                            .map(|n| n.commitment.to_vec())
                            .unwrap_or_default(),
                        _ => Num::from_i64(vm_out.token.map_or(0, |t| t.amount as i64)).encode(),
                    };
                    if v.len() > max_element {
                        return Err(E::PushSize);
                    }
                    push(stack, metrics, v);
                }

                _ => return Err(E::BadOpcode),
            }
        }

        if stack.len() + altstack.len() + functions.len() > MAX_STACK_SIZE {
            return Err(E::StackSize);
        }
        if may2025 {
            if let Some((op_limit, hash_limit)) = metrics.limits {
                if metrics.composite_op_cost(flags & SCRIPT_VM_LIMITS_STANDARD) > op_limit {
                    return Err(E::OpCost);
                }
                if metrics.hash_iters > hash_limit {
                    return Err(E::TooManyHashIters);
                }
            }
            if !may2026 && frames[fi].exec.size > MAX_CONTROL_STACK_DEPTH {
                return Err(E::ConditionalStackDepth);
            }
        }
        if may2026 {
            let top = frames.last().expect("a frame");
            if top.depth() + frames.len() - 1 > MAX_CONTROL_STACK_DEPTH {
                return Err(E::ControlStackDepth);
            }
        }
    }
    Ok(())
}

/// The arguments of an `OP_CHECKMULTISIG`.
struct MultisigCtx<'a, 'c> {
    stack: &'a mut Vec<Vec<u8>>,
    flags: u32,
    checker: Option<&'a BchTxChecker<'c>>,
    metrics: &'a mut BchScriptMetrics,
    require_minimal: bool,
}

impl MultisigCtx<'_, '_> {
    /// `([dummy] [sig ...] num_of_signatures [pubkey ...] num_of_pubkeys --
    /// bool)`, leaving the arguments popped and returning the result.
    fn check_multisig(
        &mut self,
        script_code: &[u8],
        may2025: bool,
        op_count: &mut usize,
    ) -> Result<bool, E> {
        let stack = &mut *self.stack;
        let flags = self.flags;
        need(stack, 1)?;
        let keys = small_num(&top!(stack, 1), self.require_minimal, 8)?;
        if keys < 0 || keys > MAX_PUBKEYS_PER_MULTISIG as i64 {
            return Err(E::PubkeyCount);
        }
        let keys = keys as usize;
        if !may2025 {
            *op_count += keys;
            if *op_count > MAX_OPS_PER_SCRIPT_LEGACY {
                return Err(E::OpCount);
            }
        }
        let idx_top_key = 2;
        let idx_sig_count = idx_top_key + keys;
        need(stack, idx_sig_count)?;
        let sigs = small_num(&top!(stack, idx_sig_count), self.require_minimal, 8)?;
        if sigs < 0 || sigs as usize > keys {
            return Err(E::SigCount);
        }
        let sigs = sigs as usize;
        let idx_top_sig = idx_sig_count + 1;
        let idx_dummy = idx_top_sig + sigs;
        need(stack, idx_dummy)?;

        let mut success = true;
        if !top!(stack, idx_dummy).is_empty() {
            // Schnorr multisig: the dummy is a bitfield of the keys checked
            let dummy = &top!(stack, idx_dummy);
            if dummy.len() != keys.div_ceil(8) {
                return Err(E::InvalidBitfieldSize);
            }
            let mut bits = 0u32;
            for (i, &b) in dummy.iter().enumerate() {
                bits |= (b as u32) << (8 * i);
            }
            if bits & ((1u64 << keys) - 1) as u32 != bits {
                return Err(E::InvalidBitRange);
            }
            if bits.count_ones() as usize != sigs {
                return Err(E::InvalidBitCount);
            }
            let idx_bottom_key = idx_top_key + keys - 1;
            let idx_bottom_sig = idx_top_sig + sigs - 1;
            let mut key = 0;
            for s in 0..sigs {
                while (bits >> key) & 1 == 0 {
                    key += 1;
                }
                let sig = &stack[stack.len() - idx_bottom_sig + s];
                let pubkey = &stack[stack.len() - idx_bottom_key + key];
                check_tx_sig_encoding(sig, flags, SigKind::Schnorr)?;
                check_pubkey_encoding(pubkey, flags)?;
                let (ok, hashed) = self
                    .checker
                    .map_or((false, 0), |c| c.check_sig(sig, pubkey, script_code));
                if !ok {
                    return Err(E::SigNullFail);
                }
                self.metrics.sig_checks += 1;
                if hashed > 0 {
                    self.metrics.tally_hash(hashed, true);
                }
                key += 1;
            }
        } else {
            // legacy multisig, ECDSA or null signatures
            let mut sigs_left = sigs;
            let mut keys_left = keys;
            while success && sigs_left > 0 {
                let sig = &top!(stack, idx_top_sig + (sigs - sigs_left));
                let pubkey = &top!(stack, idx_top_key + (keys - keys_left));
                check_tx_sig_encoding(sig, flags, SigKind::Ecdsa)?;
                check_pubkey_encoding(pubkey, flags)?;
                let (ok, hashed) = match self.checker {
                    Some(c) if !sig.is_empty() => c.check_sig(sig, pubkey, script_code),
                    _ => (false, 0),
                };
                if hashed > 0 {
                    self.metrics.tally_hash(hashed, true);
                }
                if ok {
                    sigs_left -= 1;
                }
                keys_left -= 1;
                if sigs_left > keys_left {
                    success = false;
                }
            }
            let all_null = (0..sigs).all(|i| top!(stack, idx_top_sig + i).is_empty());
            if !success && flags & SCRIPT_VERIFY_NULLFAIL != 0 && !all_null {
                return Err(E::SigNullFail);
            }
            if !all_null {
                self.metrics.sig_checks += keys as u32;
            }
        }
        stack.truncate(stack.len() - idx_dummy);
        Ok(success)
    }
}
