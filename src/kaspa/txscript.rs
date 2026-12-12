//! Pay-to-script-hash spends and standard multisig: the part of
//! rusty-kaspa's `crypto/txscript` (commit
//! `eb30fc43b56c33662c45cd3d1ee69c35fc652690`) they need.
//!
//! - Redeem scripts: `multisig_redeem_script` and
//!   `multisig_redeem_script_ecdsa` of `standard/multisig.rs`
//!   ([`multisig_redeem_script_to_slice`],
//!   [`multisig_ecdsa_redeem_script_to_slice`]), read back by
//!   [`MultisigScript`].
//! - Signature scripts: `pay_to_script_hash_signature_script` of
//!   `standard.rs` ([`p2sh_signature_script_to_slice`]): the signature
//!   pushes, then a push of the redeem script.
//! - Verification: the script engine's P2SH execution (`lib.rs`): the
//!   signature script (push-only) runs, its last push must hash (BLAKE2b-256)
//!   to the output's script hash, and the redeem script then runs on the
//!   rest of the stack, which must end as a single true element. Of the
//!   opcodes, only the pushes, `OP_VERIFY` and the signature checks
//!   (`OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, `OP_CHECKSIGECDSA`,
//!   `OP_CHECKMULTISIG`, `OP_CHECKMULTISIGVERIFY`, `OP_CHECKMULTISIGECDSA`,
//!   `opcodes/mod.rs`) are implemented: a redeem script with any other
//!   opcode fails with [`Error::UnsupportedScript`]. This is not a full
//!   script engine.
//!
//! Kaspa's `OP_CHECKMULTISIG` takes no dummy element: the signatures are
//! pushed in the order of their keys, each a 64-byte signature (Schnorr,
//! or compact ECDSA for `OP_CHECKMULTISIGECDSA`) followed by its hash type
//! byte, as [`TxRef::sign_multisig_input`] makes them.

use crate::Error;
use crate::crypto::secp256k1::{SecpPrivateKey, SecpPublicKey, bip340_verify, is_over_half_order};
use crate::hash::blake2b_256;

use super::address::{
    KaspaAddress, OP_BLAKE2B, OP_CHECKSIG, OP_CHECKSIGECDSA, OP_DATA_32, OP_DATA_33, OP_EQUAL,
    Prefix,
};
use super::tx::{
    Hash, SigHashReusedValues, SigHashType, SpentOutput, TxRef, ecdsa_signature_script,
    schnorr_signature_script,
};

/// `OP_CHECKMULTISIG`: Schnorr multisig.
pub const OP_CHECKMULTISIG: u8 = 0xae;
/// `OP_CHECKMULTISIGECDSA`: ECDSA multisig.
pub const OP_CHECKMULTISIGECDSA: u8 = 0xa9;
/// The most keys `OP_CHECKMULTISIG` takes (rusty-kaspa's
/// `MAX_PUB_KEYS_PER_MUTLTISIG`).
pub const MAX_MULTISIG_KEYS: usize = 20;

const OP_0: u8 = 0x00;
const OP_DATA_1: u8 = 0x01;
const OP_DATA_75: u8 = 0x4b;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_1NEGATE: u8 = 0x4f;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_VERIFY: u8 = 0x69;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;

/// rusty-kaspa's `MAX_STACK_SIZE`.
const MAX_STACK_SIZE: usize = 244;

// ---------------------------------------------------------------------------
// Building
// ---------------------------------------------------------------------------

/// The length of `ScriptBuilder::add_i64(n)` for `n` in 1..=20.
fn small_int_len(n: usize) -> usize {
    if n <= 16 { 1 } else { 2 }
}

fn put_small_int(out: &mut [u8], n: usize) -> usize {
    if n <= 16 {
        out[0] = OP_1 - 1 + n as u8;
        1
    } else {
        out[0] = OP_DATA_1;
        out[1] = n as u8;
        2
    }
}

/// The length of the multisig redeem script of `count` keys of `key_len`
/// bytes with threshold `required`.
pub fn multisig_redeem_script_len(required: usize, count: usize, key_len: usize) -> usize {
    small_int_len(required) + count * (1 + key_len) + small_int_len(count) + 1
}

fn multisig_script<const N: usize>(
    required: usize,
    keys: &[[u8; N]],
    op: u8,
    out: &mut [u8],
) -> Result<usize, Error> {
    if keys.is_empty() || required == 0 || required > keys.len() {
        return Err(Error::InvalidData);
    }
    if keys.len() > MAX_MULTISIG_KEYS {
        return Err(Error::TooLarge);
    }
    let len = multisig_redeem_script_len(required, keys.len(), N);
    let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
    let mut pos = put_small_int(out, required);
    for k in keys {
        out[pos] = N as u8; // OP_DATA_32 or OP_DATA_33
        out[pos + 1..pos + 1 + N].copy_from_slice(k);
        pos += 1 + N;
    }
    pos += put_small_int(&mut out[pos..], keys.len());
    out[pos] = op;
    Ok(pos + 1)
}

/// Writes the `required`-of-`n` Schnorr multisig redeem script of x-only
/// keys (rusty-kaspa's `multisig_redeem_script`): `required`, the keys,
/// their count and `OP_CHECKMULTISIG` ([`multisig_redeem_script_len`] gives
/// its length). Fails with [`Error::InvalidData`] without keys or for a
/// threshold of 0 or above the key count, and with [`Error::TooLarge`]
/// above [`MAX_MULTISIG_KEYS`] keys (which the script engine refuses).
pub fn multisig_redeem_script_to_slice(
    required: usize,
    xonly_keys: &[[u8; 32]],
    out: &mut [u8],
) -> Result<usize, Error> {
    multisig_script(required, xonly_keys, OP_CHECKMULTISIG, out)
}

/// Writes the `required`-of-`n` ECDSA multisig redeem script of compressed
/// keys (rusty-kaspa's `multisig_redeem_script_ecdsa`), ending with
/// `OP_CHECKMULTISIGECDSA`; see [`multisig_redeem_script_to_slice`].
pub fn multisig_ecdsa_redeem_script_to_slice(
    required: usize,
    keys: &[[u8; 33]],
    out: &mut [u8],
) -> Result<usize, Error> {
    multisig_script(required, keys, OP_CHECKMULTISIGECDSA, out)
}

/// The length of the canonical push of `data` (rusty-kaspa's
/// `ScriptBuilder::add_data`).
fn push_len(data: &[u8]) -> usize {
    match data {
        [] | [1..=16] | [0x81] => 1,
        _ => {
            data.len()
                + match data.len() {
                    0..=75 => 1,
                    76..=255 => 2,
                    256..=65535 => 3,
                    _ => 5,
                }
        }
    }
}

/// Writes the canonical push of `data` (`ScriptBuilder::add_data`).
fn put_push(out: &mut [u8], data: &[u8]) -> usize {
    match data {
        [] => {
            out[0] = OP_0;
            return 1;
        }
        [n @ 1..=16] => {
            out[0] = OP_1 - 1 + n;
            return 1;
        }
        [0x81] => {
            out[0] = OP_1NEGATE;
            return 1;
        }
        _ => {}
    }
    let n = data.len();
    let head = match n {
        0..=75 => {
            out[0] = n as u8;
            1
        }
        76..=255 => {
            out[..2].copy_from_slice(&[OP_PUSHDATA1, n as u8]);
            2
        }
        256..=65535 => {
            out[0] = OP_PUSHDATA2;
            out[1..3].copy_from_slice(&(n as u16).to_le_bytes());
            3
        }
        _ => {
            out[0] = OP_PUSHDATA4;
            out[1..5].copy_from_slice(&(n as u32).to_le_bytes());
            5
        }
    };
    out[head..head + n].copy_from_slice(data);
    head + n
}

/// The length of the P2SH signature script of `signature_len` bytes of
/// signature pushes and `redeem_script`.
pub fn p2sh_signature_script_len(signature_len: usize, redeem_script: &[u8]) -> usize {
    signature_len + push_len(redeem_script)
}

/// Writes the signature script of a P2SH input (rusty-kaspa's
/// `pay_to_script_hash_signature_script`): `signature`, the script that
/// satisfies the redeem script (for a multisig, the 66-byte signature
/// pushes in key order), followed by a push of `redeem_script`. Returns the
/// length written.
pub fn p2sh_signature_script_to_slice(
    signature: &[u8],
    redeem_script: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let len = p2sh_signature_script_len(signature.len(), redeem_script);
    if out.len() < len {
        return Err(Error::BufferTooSmall);
    }
    out[..signature.len()].copy_from_slice(signature);
    Ok(signature.len() + put_push(&mut out[signature.len()..], redeem_script))
}

/// [`p2sh_signature_script_to_slice`] into a new vector.
#[cfg(feature = "alloc")]
pub fn p2sh_signature_script(
    signature: &[u8],
    redeem_script: &[u8],
) -> Result<crate::prelude::Vec<u8>, Error> {
    use crate::prelude::*;
    let mut v = vec![0u8; p2sh_signature_script_len(signature.len(), redeem_script)];
    let n = p2sh_signature_script_to_slice(signature, redeem_script, &mut v)?;
    v.truncate(n);
    Ok(v)
}

/// The P2SH script hash of a script public key `OP_BLAKE2B OP_DATA_32
/// <hash> OP_EQUAL`, if it is one.
pub(super) fn p2sh_hash<'s>(spent: &SpentOutput<'s>) -> Option<&'s [u8]> {
    match spent.script {
        [OP_BLAKE2B, OP_DATA_32, hash @ .., OP_EQUAL]
            if hash.len() == 32 && spent.script_version == 0 =>
        {
            Some(hash)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Multisig redeem scripts
// ---------------------------------------------------------------------------

/// A standard multisig redeem script, as rusty-kaspa's builders write it:
/// the threshold, 1 to 20 keys (all x-only, or all compressed), their count
/// and `OP_CHECKMULTISIG` (x-only keys) or `OP_CHECKMULTISIGECDSA`
/// (compressed keys). Numbers are `OP_1`..`OP_16`, or a one-byte push
/// above 16.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultisigScript<'a> {
    script: &'a [u8],
    required: usize,
    count: usize,
    ecdsa: bool,
}

/// A number as `add_i64` writes it, for 1..=20.
fn read_small_int(s: &[u8]) -> Option<(usize, usize)> {
    match s {
        [op @ OP_1..=OP_16, ..] => Some((usize::from(op - OP_1 + 1), 1)),
        [OP_DATA_1, n @ 17..=20, ..] => Some((usize::from(*n), 2)),
        _ => None,
    }
}

impl<'a> MultisigScript<'a> {
    /// Reads a standard multisig redeem script; anything else fails with
    /// [`Error::UnsupportedScript`].
    pub fn parse(script: &'a [u8]) -> Result<Self, Error> {
        let bad = Error::UnsupportedScript;
        let (required, mut pos) = read_small_int(script).ok_or(Error::UnsupportedScript)?;
        let key_len = match script.get(pos) {
            Some(&OP_DATA_32) => 32,
            Some(&OP_DATA_33) => 33,
            _ => return Err(bad),
        };
        let mut count = 0;
        while script.get(pos) == Some(&(key_len as u8)) {
            if script.len() < pos + 1 + key_len {
                return Err(bad);
            }
            pos += 1 + key_len;
            count += 1;
        }
        let (n, l) = read_small_int(&script[pos..]).ok_or(Error::UnsupportedScript)?;
        pos += l;
        let ecdsa = key_len == 33;
        let op = if ecdsa {
            OP_CHECKMULTISIGECDSA
        } else {
            OP_CHECKMULTISIG
        };
        if n != count || required > count || script.get(pos..) != Some(&[op][..]) {
            return Err(bad);
        }
        Ok(MultisigScript {
            script,
            required,
            count,
            ecdsa,
        })
    }

    /// The redeem script.
    pub fn script(&self) -> &'a [u8] {
        self.script
    }

    /// The number of signatures needed.
    pub fn required(&self) -> usize {
        self.required
    }

    /// The number of keys.
    pub fn key_count(&self) -> usize {
        self.count
    }

    /// Whether the keys are compressed ECDSA keys (`OP_CHECKMULTISIGECDSA`)
    /// rather than x-only Schnorr keys.
    pub fn is_ecdsa(&self) -> bool {
        self.ecdsa
    }

    /// The keys, in script order: 32 bytes x-only, or 33 bytes compressed.
    pub fn keys(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let key_len = if self.ecdsa { 33 } else { 32 };
        let start = small_int_len(self.required);
        self.script[start..start + self.count * (1 + key_len)]
            .chunks_exact(1 + key_len)
            .map(|c| &c[1..])
    }

    /// The position of the key of `key` among the keys, if there.
    pub fn key_position(&self, key: &SecpPrivateKey) -> Option<usize> {
        let (c, x) = (
            key.public_key().serialize_compressed(),
            key.xonly_public_key(),
        );
        let want: &[u8] = if self.ecdsa { &c } else { &x };
        self.keys().position(|k| k == want)
    }

    /// The signature operation count a version 0 input spending it commits
    /// to: the key count (as rusty-kaspa's `p2sh_sig_scanner` counts an
    /// `OP_CHECKMULTISIG` after a number).
    pub fn sig_op_count(&self) -> u8 {
        self.count as u8
    }

    /// The P2SH address paying it.
    pub fn address(&self, prefix: Prefix) -> KaspaAddress {
        KaspaAddress::p2sh_from_redeem_script(prefix, self.script)
    }
}

// ---------------------------------------------------------------------------
// The script engine subset
// ---------------------------------------------------------------------------

/// Why a script failed.
enum Fail {
    /// An opcode outside this subset.
    Unsupported,
    /// The script fails.
    Script,
}

type Run<T> = Result<T, Fail>;

const TRUE: &[u8] = &[1];
const FALSE: &[u8] = &[];
const NUMBERS: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const MINUS_ONE: &[u8] = &[0x81];

struct Stack<'a> {
    items: [&'a [u8]; MAX_STACK_SIZE],
    len: usize,
}

impl<'a> Stack<'a> {
    fn push(&mut self, item: &'a [u8]) -> Run<()> {
        if self.len == MAX_STACK_SIZE {
            return Err(Fail::Script);
        }
        self.items[self.len] = item;
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Run<&'a [u8]> {
        if self.len == 0 {
            return Err(Fail::Script);
        }
        self.len -= 1;
        Ok(self.items[self.len])
    }

    fn pop_bool(&mut self) -> Run<bool> {
        Ok(as_bool(self.pop()?))
    }

    /// A number (rusty-kaspa's `deserialize_i64`, then a 32-bit one).
    fn pop_i32(&mut self) -> Run<i32> {
        let v = self.pop()?;
        if v.len() > 8 {
            return Err(Fail::Script);
        }
        let Some((&msb, rest)) = v.split_last() else {
            return Ok(0);
        };
        let mut n = i64::from(msb & 0x7f);
        for &b in rest.iter().rev() {
            n = (n << 8) + i64::from(b);
        }
        if msb & 0x80 != 0 {
            n = -n;
        }
        i32::try_from(n).map_err(|_| Fail::Script)
    }
}

/// A stack element as a boolean: false if all zero (negative zero
/// included).
fn as_bool(v: &[u8]) -> bool {
    match v.split_last() {
        None => false,
        Some((&last, rest)) => last & 0x7f != 0 || rest.iter().any(|&b| b != 0),
    }
}

/// One opcode of `script` at `*pc`: the opcode and its push data.
fn next_op<'a>(script: &'a [u8], pc: &mut usize) -> Run<(u8, &'a [u8])> {
    let op = script[*pc];
    *pc += 1;
    let len = match op {
        OP_DATA_1..=OP_DATA_75 => usize::from(op),
        OP_PUSHDATA1 | OP_PUSHDATA2 | OP_PUSHDATA4 => {
            let w = match op {
                OP_PUSHDATA1 => 1,
                OP_PUSHDATA2 => 2,
                _ => 4,
            };
            let b = script.get(*pc..*pc + w).ok_or(Fail::Script)?;
            *pc += w;
            let mut l = [0u8; 4];
            l[..w].copy_from_slice(b);
            u32::from_le_bytes(l) as usize
        }
        _ => return Ok((op, &[])),
    };
    let data = script
        .get(*pc..pc.checked_add(len).ok_or(Fail::Script)?)
        .ok_or(Fail::Script)?;
    *pc += len;
    Ok((op, data))
}

/// The element a push opcode pushes, or `None` for another opcode.
fn push_value(op: u8, data: &[u8]) -> Option<&[u8]> {
    match op {
        OP_0 => Some(FALSE),
        OP_DATA_1..=OP_PUSHDATA4 => Some(data),
        OP_1NEGATE => Some(MINUS_ONE),
        OP_1..=OP_16 => {
            let i = usize::from(op - OP_1);
            Some(&NUMBERS[i..=i])
        }
        _ => None,
    }
}

struct Engine<'t, 'a, 'r> {
    tx: &'t TxRef<'a>,
    index: usize,
    spent: &'t SpentOutput<'t>,
    reused: &'r mut SigHashReusedValues,
}

impl Engine<'_, '_, '_> {
    fn sighash(&mut self, hash_type: SigHashType, ecdsa: bool) -> Run<Hash> {
        let r = if ecdsa {
            self.tx
                .ecdsa_signature_hash(self.index, self.spent, hash_type, self.reused)
        } else {
            self.tx
                .signature_hash(self.index, self.spent, hash_type, self.reused)
        };
        r.map_err(|_| Fail::Script)
    }

    /// Checks `sig` (with its hash type byte, not empty) against `key`
    /// (rusty-kaspa's `check_schnorr_signature` / `check_ecdsa_signature`):
    /// a malformed key or signature, or an unknown hash type, fails the
    /// script; a wrong signature is false.
    fn check(&mut self, sig: &[u8], key: &[u8], ecdsa: bool) -> Run<bool> {
        let (&typ, sig) = sig.split_last().ok_or(Fail::Script)?;
        let hash_type = SigHashType::from_u8(typ).map_err(|_| Fail::Script)?;
        let sig: &[u8; 64] = sig.try_into().map_err(|_| Fail::Script)?;
        if ecdsa {
            if key.len() != 33 {
                return Err(Fail::Script);
            }
            let pk = SecpPublicKey::from_sec1(key).map_err(|_| Fail::Script)?;
            let h = self.sighash(hash_type, true)?;
            let r: [u8; 32] = sig[..32].try_into().expect("32 bytes");
            let s: [u8; 32] = sig[32..].try_into().expect("32 bytes");
            // libsecp256k1 accepts only low-S signatures
            Ok(!is_over_half_order(&s) && pk.verify(&h, &r, &s))
        } else {
            let x: &[u8; 32] = key.try_into().map_err(|_| Fail::Script)?;
            let mut sec = [0x02u8; 33];
            sec[1..].copy_from_slice(x);
            SecpPublicKey::from_sec1(&sec).map_err(|_| Fail::Script)?;
            let h = self.sighash(hash_type, false)?;
            Ok(bip340_verify(x, &h, sig))
        }
    }

    /// `OP_CHECKSIG` / `OP_CHECKSIGECDSA`.
    fn checksig<'s>(&mut self, st: &mut Stack<'s>, ecdsa: bool) -> Run<()> {
        let key = st.pop()?;
        let sig = st.pop()?;
        let ok = !sig.is_empty() && self.check(sig, key, ecdsa)?;
        st.push(if ok { TRUE } else { FALSE })
    }

    /// `op_check_multisig_schnorr_or_ecdsa`.
    fn checkmultisig<'s>(&mut self, st: &mut Stack<'s>, ecdsa: bool) -> Run<()> {
        let num_keys = st.pop_i32()?;
        if !(0..=MAX_MULTISIG_KEYS as i32).contains(&num_keys) {
            return Err(Fail::Script);
        }
        let nk = num_keys as usize;
        if st.len < nk {
            return Err(Fail::Script);
        }
        let keys_at = st.len - nk;
        st.len = keys_at;
        let num_sigs = st.pop_i32()?;
        if num_sigs < 0 || num_sigs > num_keys {
            return Err(Fail::Script);
        }
        let ns = num_sigs as usize;
        if st.len < ns {
            return Err(Fail::Script);
        }
        let sigs_at = st.len - ns;
        st.len = sigs_at;
        // the popped keys and signatures stay in the array until pushed over
        let (keys, sigs): ([&[u8]; MAX_MULTISIG_KEYS], [&[u8]; MAX_MULTISIG_KEYS]) = {
            let mut k = [FALSE; MAX_MULTISIG_KEYS];
            let mut s = [FALSE; MAX_MULTISIG_KEYS];
            k[..nk].copy_from_slice(&st.items[keys_at..keys_at + nk]);
            s[..ns].copy_from_slice(&st.items[sigs_at..sigs_at + ns]);
            (k, s)
        };
        let mut failed = false;
        let mut key_i = 0;
        'sigs: for (sig_idx, sig) in sigs[..ns].iter().enumerate() {
            if sig.is_empty() {
                failed = true;
                break;
            }
            loop {
                if nk - key_i < ns - sig_idx {
                    failed = true;
                    break 'sigs;
                }
                let key = keys[key_i];
                key_i += 1;
                if self.check(sig, key, ecdsa)? {
                    break;
                }
            }
        }
        // NULLFAIL: a failed check leaves every signature empty
        if failed && sigs[..ns].iter().any(|s| !s.is_empty()) {
            return Err(Fail::Script);
        }
        st.push(if failed { FALSE } else { TRUE })
    }

    /// Runs the redeem script on `st`.
    fn run<'s>(&mut self, script: &'s [u8], st: &mut Stack<'s>) -> Run<()> {
        let mut pc = 0;
        while pc < script.len() {
            let (op, data) = next_op(script, &mut pc)?;
            if let Some(v) = push_value(op, data) {
                st.push(v)?;
                continue;
            }
            match op {
                OP_VERIFY => {
                    if !st.pop_bool()? {
                        return Err(Fail::Script);
                    }
                }
                OP_CHECKSIG | OP_CHECKSIGECDSA => self.checksig(st, op == OP_CHECKSIGECDSA)?,
                OP_CHECKSIGVERIFY => {
                    self.checksig(st, false)?;
                    if !st.pop_bool()? {
                        return Err(Fail::Script);
                    }
                }
                OP_CHECKMULTISIG | OP_CHECKMULTISIGECDSA => {
                    self.checkmultisig(st, op == OP_CHECKMULTISIGECDSA)?
                }
                OP_CHECKMULTISIGVERIFY => {
                    self.checkmultisig(st, false)?;
                    if !st.pop_bool()? {
                        return Err(Fail::Script);
                    }
                }
                _ => return Err(Fail::Unsupported),
            }
        }
        Ok(())
    }
}

/// Verifies input `index` of `tx` spending the P2SH output `spent` with
/// the hash `hash` (see the module documentation).
pub(super) fn verify_p2sh(
    tx: &TxRef<'_>,
    index: usize,
    spent: &SpentOutput<'_>,
    hash: &[u8],
    reused: &mut SigHashReusedValues,
) -> Result<(), Error> {
    let input = tx.inputs.get(index).ok_or(Error::InputIndex)?;
    let sig_script = input.signature_script;
    if sig_script.is_empty() {
        return Err(Error::NotSigned);
    }
    let mut st = Stack {
        items: [FALSE; MAX_STACK_SIZE],
        len: 0,
    };
    let mut engine = Engine {
        tx,
        index,
        spent,
        reused,
    };
    let fail = Error::SignatureVerification(index);
    let result = (|| -> Run<()> {
        // the signature script: pushes only
        let mut pc = 0;
        while pc < sig_script.len() {
            let (op, data) = next_op(sig_script, &mut pc)?;
            st.push(push_value(op, data).ok_or(Fail::Script)?)?;
        }
        // the output: OP_BLAKE2B <hash> OP_EQUAL on the redeem script
        let redeem = st.pop()?;
        if blake2b_256(redeem) != hash {
            return Err(Fail::Script);
        }
        // the redeem script, on the rest of the stack, which ends clean
        engine.run(redeem, &mut st)?;
        if st.len != 1 || !st.pop_bool()? {
            return Err(Fail::Script);
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(()),
        Err(Fail::Unsupported) => Err(Error::UnsupportedScript),
        Err(Fail::Script) => Err(fail),
    }
}

impl TxRef<'_> {
    /// Signs input `input_index`, which spends the P2SH output `spent` of
    /// the multisig `redeem_script` ([`MultisigScript`]), with `key`, one
    /// of its keys: returns the signature's push (`OP_DATA_65 <sig> <hash
    /// type>`), Schnorr or ECDSA as the script asks. The signature script
    /// is the pushes of `required` signatures in key order followed by the
    /// redeem script ([`TxRef::multisig_signature_script_to_slice`] puts
    /// them in order).
    ///
    /// Fails with [`Error::RedeemScriptMismatch`] if `spent` does not pay
    /// the redeem script, [`Error::UnsupportedScript`] for a redeem script
    /// that is not a standard multisig, and [`Error::KeyNotInvolved`] for a
    /// key that is not one of its keys.
    pub fn sign_multisig_input(
        &self,
        input_index: usize,
        spent: &SpentOutput<'_>,
        redeem_script: &[u8],
        key: &SecpPrivateKey,
        hash_type: SigHashType,
        reused: &mut SigHashReusedValues,
    ) -> Result<[u8; 66], Error> {
        if p2sh_hash(spent) != Some(&blake2b_256(redeem_script)[..]) {
            return Err(Error::RedeemScriptMismatch);
        }
        let ms = MultisigScript::parse(redeem_script)?;
        ms.key_position(key).ok_or(Error::KeyNotInvolved)?;
        if ms.is_ecdsa() {
            let h = self.ecdsa_signature_hash(input_index, spent, hash_type, reused)?;
            Ok(ecdsa_signature_script(key, &h, hash_type))
        } else {
            let h = self.signature_hash(input_index, spent, hash_type, reused)?;
            schnorr_signature_script(key, &h, hash_type)
        }
    }

    /// Writes the signature script of input `input_index`, which spends the
    /// P2SH output `spent` of the multisig `redeem_script`, from signature
    /// pushes (as [`TxRef::sign_multisig_input`] returns them) given in any
    /// order: each is matched to the key it is valid for, and the first
    /// `required` in key order are written, followed by the redeem script.
    /// Returns the length written.
    ///
    /// Fails with [`Error::MissingSignatures`] if fewer than `required` of
    /// `signatures` are valid for distinct keys, and as
    /// [`TxRef::sign_multisig_input`] for the redeem script.
    pub fn multisig_signature_script_to_slice(
        &self,
        input_index: usize,
        spent: &SpentOutput<'_>,
        redeem_script: &[u8],
        signatures: &[[u8; 66]],
        reused: &mut SigHashReusedValues,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        self.inputs.get(input_index).ok_or(Error::InputIndex)?;
        if p2sh_hash(spent) != Some(&blake2b_256(redeem_script)[..]) {
            return Err(Error::RedeemScriptMismatch);
        }
        let ms = MultisigScript::parse(redeem_script)?;
        let mut engine = Engine {
            tx: self,
            index: input_index,
            spent,
            reused,
        };
        // the signature for each key, if any
        let mut chosen: [Option<&[u8; 66]>; MAX_MULTISIG_KEYS] = [None; MAX_MULTISIG_KEYS];
        for (i, key) in ms.keys().enumerate() {
            chosen[i] = signatures.iter().find(|s| {
                s[0] == 65 && matches!(engine.check(&s[1..], key, ms.is_ecdsa()), Ok(true))
            });
        }
        let picked = chosen[..ms.key_count()]
            .iter()
            .flatten()
            .take(ms.required());
        if picked.clone().count() < ms.required() {
            return Err(Error::MissingSignatures);
        }
        let sig_len = 66 * ms.required();
        let len = p2sh_signature_script_len(sig_len, redeem_script);
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        for (i, s) in picked.enumerate() {
            out[66 * i..66 * (i + 1)].copy_from_slice(&s[..]);
        }
        let n = put_push(&mut out[sig_len..], redeem_script);
        Ok(sig_len + n)
    }
}
