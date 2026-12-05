//! `EvalScript`: the script machine, a port of Bitcoin Core's
//! `src/script/interpreter.cpp`.

use crate::btcraw::get_script_op;
use crate::prelude::*;

use super::{ScriptError, ScriptExecutionData, SigVersion, SignatureChecker, flags::*, opcodes::*};

/// A stack element.
pub(crate) type Element = Vec<u8>;

/// The largest stack element (and push) in bytes.
pub const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;
/// The most non-push operations a pre-tapscript script may contain.
pub const MAX_OPS_PER_SCRIPT: usize = 201;
/// The most public keys an `OP_CHECKMULTISIG` takes.
pub const MAX_PUBKEYS_PER_MULTISIG: usize = 20;
/// The largest pre-tapscript script in bytes.
pub const MAX_SCRIPT_SIZE: usize = 10_000;
/// The most elements the stack and altstack may hold together.
pub const MAX_STACK_SIZE: usize = 1000;
/// Lock times below this are block heights, at or above it Unix times.
pub const LOCKTIME_THRESHOLD: u32 = 500_000_000;
/// The validation weight a tapscript signature check consumes (BIP-342).
pub const VALIDATION_WEIGHT_PER_SIGOP_PASSED: i64 = 50;
/// The validation weight budget a tapscript gets on top of its witness size.
pub const VALIDATION_WEIGHT_OFFSET: i64 = 50;

/// Sequence bit 31: relative lock time disabled.
pub(crate) const SEQUENCE_LOCKTIME_DISABLE_FLAG: i64 = 1 << 31;
/// Sequence bit 22: relative lock time in units of 512 seconds.
pub(crate) const SEQUENCE_LOCKTIME_TYPE_FLAG: i64 = 1 << 22;
/// The relative lock time value bits.
pub(crate) const SEQUENCE_LOCKTIME_MASK: i64 = 0xffff;

/// Interprets a stack element as a boolean: false is any encoding of zero,
/// including negative zero (`0x80` as the last byte).
pub fn cast_to_bool(v: &[u8]) -> bool {
    for (i, &b) in v.iter().enumerate() {
        if b != 0 {
            // negative zero
            return !(i == v.len() - 1 && b == 0x80);
        }
    }
    false
}

/// Decodes a script number (`CScriptNum`): little-endian, sign bit in the
/// most significant byte, at most `max_size` bytes, and with
/// `require_minimal` no superfluous bytes.
pub fn decode_script_num(
    v: &[u8],
    require_minimal: bool,
    max_size: usize,
) -> Result<i64, ScriptError> {
    if v.len() > max_size {
        return Err(ScriptError::ScriptNum);
    }
    if require_minimal
        && let Some(&last) = v.last()
        && last & 0x7f == 0
        // the one exception: the byte below needs the sign bit to itself
        && (v.len() <= 1 || v[v.len() - 2] & 0x80 == 0)
    {
        return Err(ScriptError::ScriptNum);
    }
    if v.is_empty() {
        return Ok(0);
    }
    let mut result: i64 = 0;
    for (i, &b) in v.iter().enumerate() {
        result |= (b as i64) << (8 * i);
    }
    let last = v.len() - 1;
    if v[last] & 0x80 != 0 {
        Ok(-(result & !(0x80i64 << (8 * last))))
    } else {
        Ok(result)
    }
}

/// Encodes a script number minimally (`CScriptNum::serialize`).
pub fn encode_script_num(value: i64) -> Vec<u8> {
    let mut out = Vec::new();
    if value == 0 {
        return out;
    }
    let neg = value < 0;
    let mut abs = value.unsigned_abs();
    while abs != 0 {
        out.push(abs as u8);
        abs >>= 8;
    }
    let last = out.len() - 1;
    if out[last] & 0x80 != 0 {
        out.push(if neg { 0x80 } else { 0 });
    } else if neg {
        out[last] |= 0x80;
    }
    out
}

/// `CScriptNum::getint`: the value clamped to the `i32` range.
fn clamp_i32(v: i64) -> i64 {
    v.clamp(i32::MIN as i64, i32::MAX as i64)
}

/// Reports whether `data` was pushed with the smallest push for it
/// (`CheckMinimalPush`); `opcode` is a push opcode (0x00 through 0x4e).
pub(crate) fn check_minimal_push(data: &[u8], opcode: u8) -> bool {
    match data {
        // OP_0
        [] => opcode == OP_0,
        // OP_1..OP_16 and OP_1NEGATE
        [1..=16 | 0x81] => false,
        _ if data.len() <= 75 => opcode as usize == data.len(),
        _ if data.len() <= 255 => opcode == OP_PUSHDATA1,
        _ if data.len() <= 65535 => opcode == OP_PUSHDATA2,
        _ => true,
    }
}

/// `CScript() << data`: the push of `data` Bitcoin Core builds (direct up to
/// 75 bytes, then `OP_PUSHDATA1/2/4`; never `OP_0` or `OP_1`..`OP_16`, so an
/// empty push is the single byte `0x00`).
pub(crate) fn push_data(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5);
    let n = data.len();
    if n < OP_PUSHDATA1 as usize {
        out.push(n as u8);
    } else if n <= 0xff {
        out.extend_from_slice(&[OP_PUSHDATA1, n as u8]);
    } else if n <= 0xffff {
        out.push(OP_PUSHDATA2);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        out.push(OP_PUSHDATA4);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

/// Removes every occurrence of `needle` that starts at an opcode boundary of
/// `script` (`FindAndDelete`), returning how many were removed.
pub(crate) fn find_and_delete(script: &mut Vec<u8>, needle: &[u8]) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut found = 0;
    let mut result = Vec::new();
    let (mut pc, mut pc2) = (0usize, 0usize);
    loop {
        result.extend_from_slice(&script[pc2..pc]);
        while script.len() - pc >= needle.len() && script[pc..].starts_with(needle) {
            pc += needle.len();
            found += 1;
        }
        pc2 = pc;
        if get_script_op(script, &mut pc).is_none() {
            break;
        }
    }
    if found > 0 {
        result.extend_from_slice(&script[pc2..]);
        *script = result;
    }
    found
}

/// The nesting of `OP_IF`s, as the size of an implied boolean stack and the
/// position of its first false value (Core's `ConditionStack`).
struct ConditionStack {
    size: u32,
    first_false: Option<u32>,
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

/// The public key encodings `SCRIPT_VERIFY_STRICTENC` allows.
fn is_compressed_or_uncompressed_pubkey(pk: &[u8]) -> bool {
    match pk.first() {
        Some(0x04) => pk.len() == 65,
        Some(0x02 | 0x03) => pk.len() == 33,
        _ => false,
    }
}

fn is_compressed_pubkey(pk: &[u8]) -> bool {
    pk.len() == 33 && matches!(pk[0], 0x02 | 0x03)
}

/// Strict DER plus the hash type byte (BIP-66, `IsValidSignatureEncoding`).
pub(crate) fn is_valid_signature_encoding(sig: &[u8]) -> bool {
    let n = sig.len();
    if !(9..=73).contains(&n) || sig[0] != 0x30 || sig[1] as usize != n - 3 {
        return false;
    }
    let len_r = sig[3] as usize;
    if 5 + len_r >= n {
        return false;
    }
    let len_s = sig[5 + len_r] as usize;
    if len_r + len_s + 7 != n {
        return false;
    }
    if sig[2] != 0x02 || len_r == 0 || sig[4] & 0x80 != 0 {
        return false;
    }
    if len_r > 1 && sig[4] == 0 && sig[5] & 0x80 == 0 {
        return false;
    }
    if sig[len_r + 4] != 0x02 || len_s == 0 || sig[len_r + 6] & 0x80 != 0 {
        return false;
    }
    !(len_s > 1 && sig[len_r + 6] == 0 && sig[len_r + 7] & 0x80 == 0)
}

fn is_defined_hashtype_signature(sig: &[u8]) -> bool {
    match sig.last() {
        Some(&b) => matches!(b & !0x80, 1..=3),
        None => false,
    }
}

/// `CheckSignatureEncoding`: the signature rules the flags enable.
pub fn check_signature_encoding(sig: &[u8], flags: u32) -> Result<(), ScriptError> {
    // an empty signature is the compact way to fail a CHECK(MULTI)SIG
    if sig.is_empty() {
        return Ok(());
    }
    if flags & (SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S | SCRIPT_VERIFY_STRICTENC) != 0
        && !is_valid_signature_encoding(sig)
    {
        return Err(ScriptError::SigDer);
    }
    if flags & SCRIPT_VERIFY_LOW_S != 0 {
        // IsLowDERSignature: the encoding is strict DER at this point
        if !super::checker::is_low_s(&sig[..sig.len() - 1]) {
            return Err(ScriptError::SigHighS);
        }
    }
    if flags & SCRIPT_VERIFY_STRICTENC != 0 && !is_defined_hashtype_signature(sig) {
        return Err(ScriptError::SigHashtype);
    }
    Ok(())
}

fn check_pubkey_encoding(pk: &[u8], flags: u32, sigversion: SigVersion) -> Result<(), ScriptError> {
    if flags & SCRIPT_VERIFY_STRICTENC != 0 && !is_compressed_or_uncompressed_pubkey(pk) {
        return Err(ScriptError::PubkeyType);
    }
    if flags & SCRIPT_VERIFY_WITNESS_PUBKEYTYPE != 0
        && sigversion == SigVersion::WitnessV0
        && !is_compressed_pubkey(pk)
    {
        return Err(ScriptError::WitnessPubkeyType);
    }
    Ok(())
}

/// The scriptCode of a pre-tapscript signature check: the script from the
/// last executed `OP_CODESEPARATOR`.
fn checksig_pre_tapscript(
    sig: &[u8],
    pubkey: &[u8],
    script_code: &[u8],
    flags: u32,
    checker: &dyn SignatureChecker,
    sigversion: SigVersion,
) -> Result<bool, ScriptError> {
    let mut code = script_code.to_vec();
    // the signature is dropped from pre-segwit scriptCodes only
    if sigversion == SigVersion::Base {
        let found = find_and_delete(&mut code, &push_data(sig));
        if found > 0 && flags & SCRIPT_VERIFY_CONST_SCRIPTCODE != 0 {
            return Err(ScriptError::SigFindAndDelete);
        }
    }
    check_signature_encoding(sig, flags)?;
    check_pubkey_encoding(pubkey, flags, sigversion)?;
    let ok = checker.check_ecdsa_signature(sig, pubkey, &code, sigversion);
    if !ok && flags & SCRIPT_VERIFY_NULLFAIL != 0 && !sig.is_empty() {
        return Err(ScriptError::SigNullFail);
    }
    Ok(ok)
}

fn checksig_tapscript(
    sig: &[u8],
    pubkey: &[u8],
    execdata: &mut ScriptExecutionData,
    flags: u32,
    checker: &dyn SignatureChecker,
) -> Result<bool, ScriptError> {
    // the order of these rules is consensus critical: upgradable key types
    // come first, an empty signature with an invalid key fails, and so does a
    // non-empty invalid signature
    let success = !sig.is_empty();
    if success && let Some(left) = execdata.validation_weight_left.as_mut() {
        *left -= VALIDATION_WEIGHT_PER_SIGOP_PASSED;
        if *left < 0 {
            return Err(ScriptError::TapscriptValidationWeight);
        }
    }
    match pubkey.len() {
        0 => return Err(ScriptError::TapscriptEmptyPubkey),
        32 => {
            if success {
                checker.check_schnorr_signature(sig, pubkey, SigVersion::Tapscript, execdata)?;
            }
        }
        _ => {
            if flags & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE != 0 {
                return Err(ScriptError::DiscourageUpgradablePubkeyType);
            }
        }
    }
    Ok(success)
}

fn checksig(
    sig: &[u8],
    pubkey: &[u8],
    script_code: &[u8],
    execdata: &mut ScriptExecutionData,
    flags: u32,
    checker: &dyn SignatureChecker,
    sigversion: SigVersion,
) -> Result<bool, ScriptError> {
    match sigversion {
        SigVersion::Base | SigVersion::WitnessV0 => {
            checksig_pre_tapscript(sig, pubkey, script_code, flags, checker, sigversion)
        }
        SigVersion::Tapscript => checksig_tapscript(sig, pubkey, execdata, flags, checker),
        // a key-path spend runs no script
        SigVersion::Taproot => Err(ScriptError::UnknownError),
    }
}

/// The element `i` positions from the top (1 is the top).
macro_rules! top {
    ($stack:expr, $i:expr) => {
        $stack[$stack.len() - $i]
    };
}

fn need(stack: &[Element], n: usize) -> Result<(), ScriptError> {
    if stack.len() < n {
        Err(ScriptError::InvalidStackOperation)
    } else {
        Ok(())
    }
}

const FALSE: Element = Vec::new();

fn bool_elem(v: bool) -> Element {
    if v { vec![1] } else { FALSE }
}

/// Runs `script` on `stack` (Bitcoin Core's `EvalScript`), with the
/// execution data of a witness spend.
pub(crate) fn eval_script_with(
    stack: &mut Vec<Element>,
    script: &[u8],
    flags: u32,
    checker: &dyn SignatureChecker,
    sigversion: SigVersion,
    execdata: &mut ScriptExecutionData,
) -> Result<(), ScriptError> {
    let pre_tapscript = matches!(sigversion, SigVersion::Base | SigVersion::WitnessV0);
    if sigversion == SigVersion::Taproot {
        // a key-path spend admits no script execution
        return Err(ScriptError::UnknownError);
    }
    if pre_tapscript && script.len() > MAX_SCRIPT_SIZE {
        return Err(ScriptError::ScriptSize);
    }
    let require_minimal = flags & SCRIPT_VERIFY_MINIMALDATA != 0;
    let mut pc = 0usize;
    let mut begin_code_hash = 0usize;
    let mut exec = ConditionStack {
        size: 0,
        first_false: None,
    };
    let mut altstack: Vec<Element> = Vec::new();
    let mut op_count = 0usize;
    let mut opcode_pos: u32 = 0;
    execdata.codeseparator_pos = 0xffff_ffff;

    let num = |v: &[u8]| decode_script_num(v, require_minimal, 4);

    while pc < script.len() {
        let f_exec = exec.all_true();

        let (opcode, push) = get_script_op(script, &mut pc).ok_or(ScriptError::BadOpcode)?;
        if push.len() > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(ScriptError::PushSize);
        }

        // OP_RESERVED does not count towards the limit
        if pre_tapscript && opcode > OP_16 {
            op_count += 1;
            if op_count > MAX_OPS_PER_SCRIPT {
                return Err(ScriptError::OpCount);
            }
        }

        // disabled opcodes (CVE-2010-5137) fail even in an unexecuted branch
        if matches!(
            opcode,
            OP_CAT
                | OP_SUBSTR
                | OP_LEFT
                | OP_RIGHT
                | OP_INVERT
                | OP_AND
                | OP_OR
                | OP_XOR
                | OP_2MUL
                | OP_2DIV
                | OP_MUL
                | OP_DIV
                | OP_MOD
                | OP_LSHIFT
                | OP_RSHIFT
        ) {
            return Err(ScriptError::DisabledOpcode);
        }

        // with CONST_SCRIPTCODE, so does OP_CODESEPARATOR in a non-segwit script
        if opcode == OP_CODESEPARATOR
            && sigversion == SigVersion::Base
            && flags & SCRIPT_VERIFY_CONST_SCRIPTCODE != 0
        {
            return Err(ScriptError::OpCodeSeparator);
        }

        if f_exec && opcode <= OP_PUSHDATA4 {
            if require_minimal && !check_minimal_push(push, opcode) {
                return Err(ScriptError::MinimalData);
            }
            stack.push(push.to_vec());
        } else if f_exec || (OP_IF..=OP_ENDIF).contains(&opcode) {
            match opcode {
                // push value
                OP_1NEGATE | OP_1..=OP_16 => {
                    stack.push(encode_script_num(opcode as i64 - (OP_1 as i64 - 1)));
                }

                // control
                OP_NOP => {}

                OP_CHECKLOCKTIMEVERIFY => {
                    // without the flag, a plain NOP2 (not an upgradable NOP)
                    if flags & SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY != 0 {
                        need(stack, 1)?;
                        // five-byte operands, good until 2^39-1, past the
                        // range of nLockTime itself
                        let lock_time = decode_script_num(&top!(stack, 1), require_minimal, 5)?;
                        if lock_time < 0 {
                            return Err(ScriptError::NegativeLocktime);
                        }
                        if !checker.check_lock_time(lock_time) {
                            return Err(ScriptError::UnsatisfiedLocktime);
                        }
                    }
                }

                OP_CHECKSEQUENCEVERIFY => {
                    // without the flag, a plain NOP3
                    if flags & SCRIPT_VERIFY_CHECKSEQUENCEVERIFY != 0 {
                        need(stack, 1)?;
                        let sequence = decode_script_num(&top!(stack, 1), require_minimal, 5)?;
                        if sequence < 0 {
                            return Err(ScriptError::NegativeLocktime);
                        }
                        // the disable flag keeps CSV a NOP, for future soft forks
                        if sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG == 0
                            && !checker.check_sequence(sequence)
                        {
                            return Err(ScriptError::UnsatisfiedLocktime);
                        }
                    }
                }

                OP_NOP1 | OP_NOP4..=OP_NOP10 => {
                    if flags & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS != 0 {
                        return Err(ScriptError::DiscourageUpgradableNops);
                    }
                }

                OP_IF | OP_NOTIF => {
                    let mut value = false;
                    if f_exec {
                        need(stack, 1)?;
                        let v = &top!(stack, 1);
                        let minimal = v.is_empty() || (v.len() == 1 && v[0] == 1);
                        // consensus in tapscript
                        if sigversion == SigVersion::Tapscript && !minimal {
                            return Err(ScriptError::TapscriptMinimalIf);
                        }
                        // policy in witness v0
                        if sigversion == SigVersion::WitnessV0
                            && flags & SCRIPT_VERIFY_MINIMALIF != 0
                            && !minimal
                        {
                            return Err(ScriptError::MinimalIf);
                        }
                        value = cast_to_bool(v);
                        if opcode == OP_NOTIF {
                            value = !value;
                        }
                        stack.pop();
                    }
                    exec.push(value);
                }

                OP_ELSE => {
                    if exec.size == 0 {
                        return Err(ScriptError::UnbalancedConditional);
                    }
                    exec.toggle_top();
                }

                OP_ENDIF => {
                    if exec.size == 0 {
                        return Err(ScriptError::UnbalancedConditional);
                    }
                    exec.pop();
                }

                OP_VERIFY => {
                    need(stack, 1)?;
                    if !cast_to_bool(&top!(stack, 1)) {
                        return Err(ScriptError::Verify);
                    }
                    stack.pop();
                }

                OP_RETURN => return Err(ScriptError::OpReturn),

                // stack operations
                OP_TOALTSTACK => {
                    need(stack, 1)?;
                    altstack.push(stack.pop().expect("checked"));
                }

                OP_FROMALTSTACK => {
                    let v = altstack
                        .pop()
                        .ok_or(ScriptError::InvalidAltstackOperation)?;
                    stack.push(v);
                }

                OP_2DROP => {
                    need(stack, 2)?;
                    stack.truncate(stack.len() - 2);
                }

                OP_2DUP => {
                    need(stack, 2)?;
                    let (a, b) = (top!(stack, 2).clone(), top!(stack, 1).clone());
                    stack.push(a);
                    stack.push(b);
                }

                OP_3DUP => {
                    need(stack, 3)?;
                    let n = stack.len();
                    stack.extend_from_within(n - 3..);
                }

                OP_2OVER => {
                    need(stack, 4)?;
                    let n = stack.len();
                    stack.extend_from_within(n - 4..n - 2);
                }

                OP_2ROT => {
                    need(stack, 6)?;
                    let n = stack.len();
                    let moved: Vec<Element> = stack.drain(n - 6..n - 4).collect();
                    stack.extend(moved);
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
                        stack.push(v);
                    }
                }

                OP_DEPTH => {
                    let n = stack.len() as i64;
                    stack.push(encode_script_num(n));
                }

                OP_DROP => {
                    need(stack, 1)?;
                    stack.pop();
                }

                OP_DUP => {
                    need(stack, 1)?;
                    let v = top!(stack, 1).clone();
                    stack.push(v);
                }

                OP_NIP => {
                    need(stack, 2)?;
                    let n = stack.len();
                    stack.remove(n - 2);
                }

                OP_OVER => {
                    need(stack, 2)?;
                    let v = top!(stack, 2).clone();
                    stack.push(v);
                }

                OP_PICK | OP_ROLL => {
                    need(stack, 2)?;
                    let n = clamp_i32(num(&top!(stack, 1))?);
                    stack.pop();
                    if n < 0 || n >= stack.len() as i64 {
                        return Err(ScriptError::InvalidStackOperation);
                    }
                    let idx = stack.len() - 1 - n as usize;
                    let v = if opcode == OP_ROLL {
                        stack.remove(idx)
                    } else {
                        stack[idx].clone()
                    };
                    stack.push(v);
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
                    let n = stack.len();
                    stack.insert(n - 2, v);
                }

                OP_SIZE => {
                    need(stack, 1)?;
                    let n = top!(stack, 1).len() as i64;
                    stack.push(encode_script_num(n));
                }

                // bitwise logic
                OP_EQUAL | OP_EQUALVERIFY => {
                    need(stack, 2)?;
                    let equal = top!(stack, 2) == top!(stack, 1);
                    stack.truncate(stack.len() - 2);
                    stack.push(bool_elem(equal));
                    if opcode == OP_EQUALVERIFY {
                        if !equal {
                            return Err(ScriptError::EqualVerify);
                        }
                        stack.pop();
                    }
                }

                // numeric
                OP_1ADD | OP_1SUB | OP_NEGATE | OP_ABS | OP_NOT | OP_0NOTEQUAL => {
                    need(stack, 1)?;
                    let a = num(&top!(stack, 1))?;
                    let r = match opcode {
                        OP_1ADD => a + 1,
                        OP_1SUB => a - 1,
                        OP_NEGATE => -a,
                        OP_ABS => a.abs(),
                        OP_NOT => (a == 0) as i64,
                        _ => (a != 0) as i64,
                    };
                    stack.pop();
                    stack.push(encode_script_num(r));
                }

                OP_ADD
                | OP_SUB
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
                    let a = num(&top!(stack, 2))?;
                    let b = num(&top!(stack, 1))?;
                    let r = match opcode {
                        OP_ADD => a + b,
                        OP_SUB => a - b,
                        OP_BOOLAND => (a != 0 && b != 0) as i64,
                        OP_BOOLOR => (a != 0 || b != 0) as i64,
                        OP_NUMEQUAL | OP_NUMEQUALVERIFY => (a == b) as i64,
                        OP_NUMNOTEQUAL => (a != b) as i64,
                        OP_LESSTHAN => (a < b) as i64,
                        OP_GREATERTHAN => (a > b) as i64,
                        OP_LESSTHANOREQUAL => (a <= b) as i64,
                        OP_GREATERTHANOREQUAL => (a >= b) as i64,
                        OP_MIN => a.min(b),
                        _ => a.max(b),
                    };
                    stack.truncate(stack.len() - 2);
                    stack.push(encode_script_num(r));
                    if opcode == OP_NUMEQUALVERIFY {
                        if r == 0 {
                            return Err(ScriptError::NumEqualVerify);
                        }
                        stack.pop();
                    }
                }

                OP_WITHIN => {
                    need(stack, 3)?;
                    let x = num(&top!(stack, 3))?;
                    let min = num(&top!(stack, 2))?;
                    let max = num(&top!(stack, 1))?;
                    stack.truncate(stack.len() - 3);
                    stack.push(bool_elem(min <= x && x < max));
                }

                // crypto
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
                    stack.push(h);
                }

                OP_CODESEPARATOR => {
                    // the hashed code starts after the separator
                    begin_code_hash = pc;
                    execdata.codeseparator_pos = opcode_pos;
                }

                OP_CHECKSIG | OP_CHECKSIGVERIFY => {
                    need(stack, 2)?;
                    let ok = checksig(
                        &top!(stack, 2),
                        &top!(stack, 1),
                        &script[begin_code_hash..],
                        execdata,
                        flags,
                        checker,
                        sigversion,
                    )?;
                    stack.truncate(stack.len() - 2);
                    stack.push(bool_elem(ok));
                    if opcode == OP_CHECKSIGVERIFY {
                        if !ok {
                            return Err(ScriptError::CheckSigVerify);
                        }
                        stack.pop();
                    }
                }

                OP_CHECKSIGADD => {
                    // tapscript only
                    if pre_tapscript {
                        return Err(ScriptError::BadOpcode);
                    }
                    need(stack, 3)?;
                    let n = num(&top!(stack, 2))?;
                    let ok = checksig(
                        &top!(stack, 3),
                        &top!(stack, 1),
                        &script[begin_code_hash..],
                        execdata,
                        flags,
                        checker,
                        sigversion,
                    )?;
                    stack.truncate(stack.len() - 3);
                    stack.push(encode_script_num(n + ok as i64));
                }

                OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                    if sigversion == SigVersion::Tapscript {
                        return Err(ScriptError::TapscriptCheckMultisig);
                    }
                    check_multisig(
                        stack,
                        &script[begin_code_hash..],
                        flags,
                        checker,
                        sigversion,
                        require_minimal,
                        &mut op_count,
                        opcode == OP_CHECKMULTISIGVERIFY,
                    )?;
                }

                _ => return Err(ScriptError::BadOpcode),
            }
        }

        if stack.len() + altstack.len() > MAX_STACK_SIZE {
            return Err(ScriptError::StackSize);
        }
        opcode_pos = opcode_pos.wrapping_add(1);
    }

    if exec.size != 0 {
        return Err(ScriptError::UnbalancedConditional);
    }
    Ok(())
}

/// `OP_CHECKMULTISIG(VERIFY)`:
/// `([sig ...] num_of_signatures [pubkey ...] num_of_pubkeys -- bool)`.
#[allow(clippy::too_many_arguments)]
fn check_multisig(
    stack: &mut Vec<Element>,
    script_code: &[u8],
    flags: u32,
    checker: &dyn SignatureChecker,
    sigversion: SigVersion,
    require_minimal: bool,
    op_count: &mut usize,
    verify: bool,
) -> Result<(), ScriptError> {
    let num = |v: &[u8]| decode_script_num(v, require_minimal, 4).map(clamp_i32);

    let mut i = 1usize;
    need(stack, i)?;
    let mut keys_count = num(&top!(stack, i))?;
    if keys_count < 0 || keys_count > MAX_PUBKEYS_PER_MULTISIG as i64 {
        return Err(ScriptError::PubkeyCount);
    }
    *op_count += keys_count as usize;
    if *op_count > MAX_OPS_PER_SCRIPT {
        return Err(ScriptError::OpCount);
    }
    i += 1;
    let mut ikey = i;
    // position of the last non-signature item (top is 1), for the NULLFAIL
    // clean-up
    let mut ikey2 = keys_count as usize + 2;
    i += keys_count as usize;
    need(stack, i)?;
    let mut sigs_count = num(&top!(stack, i))?;
    if sigs_count < 0 || sigs_count > keys_count {
        return Err(ScriptError::SigCount);
    }
    i += 1;
    let mut isig = i;
    i += sigs_count as usize;
    need(stack, i)?;

    let mut code = script_code.to_vec();
    // the signatures are dropped from pre-segwit scriptCodes only
    if sigversion == SigVersion::Base {
        for k in 0..sigs_count as usize {
            let found = find_and_delete(&mut code, &push_data(&top!(stack, isig + k)));
            if found > 0 && flags & SCRIPT_VERIFY_CONST_SCRIPTCODE != 0 {
                return Err(ScriptError::SigFindAndDelete);
            }
        }
    }

    let mut success = true;
    while success && sigs_count > 0 {
        let sig = &top!(stack, isig);
        let pubkey = &top!(stack, ikey);
        // with STRICTENC this makes the order of evaluation observable
        check_signature_encoding(sig, flags)?;
        check_pubkey_encoding(pubkey, flags, sigversion)?;
        if checker.check_ecdsa_signature(sig, pubkey, &code, sigversion) {
            isig += 1;
            sigs_count -= 1;
        }
        ikey += 1;
        keys_count -= 1;
        // more signatures left than keys: too many have failed
        if sigs_count > keys_count {
            success = false;
        }
    }

    // pop the arguments; with NULLFAIL a failure requires empty signatures
    while i > 1 {
        i -= 1;
        if !success
            && flags & SCRIPT_VERIFY_NULLFAIL != 0
            && ikey2 == 0
            && !top!(stack, 1).is_empty()
        {
            return Err(ScriptError::SigNullFail);
        }
        ikey2 = ikey2.saturating_sub(1);
        stack.pop();
    }

    // a bug consumes one more, unchecked element; NULLDUMMY requires it empty
    need(stack, 1)?;
    if flags & SCRIPT_VERIFY_NULLDUMMY != 0 && !top!(stack, 1).is_empty() {
        return Err(ScriptError::SigNullDummy);
    }
    stack.pop();
    stack.push(bool_elem(success));
    if verify {
        if !success {
            return Err(ScriptError::CheckMultisigVerify);
        }
        stack.pop();
    }
    Ok(())
}
