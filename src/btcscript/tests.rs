//! Bitcoin Core's script and transaction test vectors, and unit tests.
//!
//! `testdata/script_tests.json`, `tx_valid.json`, `tx_invalid.json` and
//! `sighash.json` are copied unchanged from Bitcoin Core's
//! `src/test/data/` (MIT license, like this crate) at commit
//! ceff6771b8f410bebceb7e48c31f60b43a4cc2df. The harnesses below follow
//! Core's `script_tests.cpp` (`script_json_test`), `transaction_tests.cpp`
//! (`tx_valid`, `tx_invalid`) and `sighash_tests.cpp` (`sighash_from_data`),
//! and run every entry: there are no exclusions.

use super::*;
use crate::btcraw::{RawTxIn, RawTxOut};
use crate::crypto::secp256k1::SecpPrivateKey;
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};

const SCRIPT_TESTS: &str = include_str!("../../testdata/script_tests.json");
const TX_VALID: &str = include_str!("../../testdata/tx_valid.json");
const TX_INVALID: &str = include_str!("../../testdata/tx_invalid.json");
const SIGHASH: &str = include_str!("../../testdata/sighash.json");
const BIP341: &str = include_str!("../../testdata/bip341_wallet_vectors.json");

/// Every flag Core's tests know (`ScriptFlagNamesToEnum`).
const ALL_FLAGS: u32 = (1 << 21) - 1;

/// A deterministic stand-in for Core's test RNG.
struct Rng(u64);

impl Rng {
    fn bits(&mut self, n: u32) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 & ((1u64 << n) - 1)) as u32
    }
}

// --- Core's ParseScript (core_io.cpp) ---

/// The names `GetOpName` gives 0x61 (`OP_NOP`) through 0xba
/// (`OP_CHECKSIGADD`), without the `OP_` prefix.
const OP_NAMES: [&str; 90] = [
    "NOP",
    "VER",
    "IF",
    "NOTIF",
    "VERIF",
    "VERNOTIF",
    "ELSE",
    "ENDIF",
    "VERIFY",
    "RETURN",
    "TOALTSTACK",
    "FROMALTSTACK",
    "2DROP",
    "2DUP",
    "3DUP",
    "2OVER",
    "2ROT",
    "2SWAP",
    "IFDUP",
    "DEPTH",
    "DROP",
    "DUP",
    "NIP",
    "OVER",
    "PICK",
    "ROLL",
    "ROT",
    "SWAP",
    "TUCK",
    "CAT",
    "SUBSTR",
    "LEFT",
    "RIGHT",
    "SIZE",
    "INVERT",
    "AND",
    "OR",
    "XOR",
    "EQUAL",
    "EQUALVERIFY",
    "RESERVED1",
    "RESERVED2",
    "1ADD",
    "1SUB",
    "2MUL",
    "2DIV",
    "NEGATE",
    "ABS",
    "NOT",
    "0NOTEQUAL",
    "ADD",
    "SUB",
    "MUL",
    "DIV",
    "MOD",
    "LSHIFT",
    "RSHIFT",
    "BOOLAND",
    "BOOLOR",
    "NUMEQUAL",
    "NUMEQUALVERIFY",
    "NUMNOTEQUAL",
    "LESSTHAN",
    "GREATERTHAN",
    "LESSTHANOREQUAL",
    "GREATERTHANOREQUAL",
    "MIN",
    "MAX",
    "WITHIN",
    "RIPEMD160",
    "SHA1",
    "SHA256",
    "HASH160",
    "HASH256",
    "CODESEPARATOR",
    "CHECKSIG",
    "CHECKSIGVERIFY",
    "CHECKMULTISIG",
    "CHECKMULTISIGVERIFY",
    "NOP1",
    "CHECKLOCKTIMEVERIFY",
    "CHECKSEQUENCEVERIFY",
    "NOP4",
    "NOP5",
    "NOP6",
    "NOP7",
    "NOP8",
    "NOP9",
    "NOP10",
    "CHECKSIGADD",
];

fn opcode_by_name(word: &str) -> Option<u8> {
    let name = word.strip_prefix("OP_").unwrap_or(word);
    if name == "RESERVED" {
        return Some(OP_RESERVED);
    }
    OP_NAMES
        .iter()
        .position(|n| *n == name)
        .map(|i| OP_NOP + i as u8)
}

/// `CScript << int64`.
fn push_int(out: &mut Vec<u8>, n: i64) {
    match n {
        0 => out.push(OP_0),
        -1 | 1..=16 => out.push((n + (OP_1 as i64 - 1)) as u8),
        _ => out.extend_from_slice(&push_data(&encode_script_num(n))),
    }
}

/// Core's `ParseScript`: decimal numbers, `0x` raw bytes, `'strings'` and
/// opcode names (with or without `OP_`), separated by spaces, tabs or
/// newlines.
fn parse_script(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for w in s.split([' ', '\t', '\n']).filter(|w| !w.is_empty()) {
        let digits = |d: &str| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit());
        if digits(w) || (w.starts_with('-') && digits(&w[1..])) {
            let n: i64 = w.parse().expect("decimal");
            assert!(
                (-0xffff_ffff..=0xffff_ffff).contains(&n),
                "number out of range: {w}"
            );
            push_int(&mut out, n);
        } else if let Some(h) = w.strip_prefix("0x")
            && !h.is_empty()
            && h.len() % 2 == 0
            && h.bytes().all(|b| b.is_ascii_hexdigit())
        {
            out.extend_from_slice(&hex::decode(h).unwrap());
        } else if w.len() >= 2 && w.starts_with('\'') && w.ends_with('\'') {
            out.extend_from_slice(&push_data(&w.as_bytes()[1..w.len() - 1]));
        } else {
            out.push(opcode_by_name(w).unwrap_or_else(|| panic!("unknown opcode {w}")));
        }
    }
    out
}

/// `TrimFlags`: drops the flags whose prerequisites are missing.
fn trim_flags(mut flags: u32) -> u32 {
    if flags & SCRIPT_VERIFY_P2SH == 0 {
        flags &= !SCRIPT_VERIFY_WITNESS;
    }
    if flags & SCRIPT_VERIFY_WITNESS == 0 {
        flags &= !SCRIPT_VERIFY_CLEANSTACK;
    }
    flags
}

/// `FillFlags`: adds the prerequisites of the flags.
fn fill_flags(mut flags: u32) -> u32 {
    if flags & SCRIPT_VERIFY_CLEANSTACK != 0 {
        flags |= SCRIPT_VERIFY_WITNESS;
    }
    if flags & SCRIPT_VERIFY_WITNESS != 0 {
        flags |= SCRIPT_VERIFY_P2SH;
    }
    flags
}

fn is_valid_flag_combination(flags: u32) -> bool {
    !(flags & SCRIPT_VERIFY_CLEANSTACK != 0
        && flags & (SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS)
            != SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS)
        && !(flags & SCRIPT_VERIFY_WITNESS != 0 && flags & SCRIPT_VERIFY_P2SH == 0)
}

// --- script_tests.json ---

/// The internal key of the auto-generated taproot outputs: Core's `key0`,
/// the secret key 1.
fn key0_xonly() -> [u8; 32] {
    let mut secret = [0u8; 32];
    secret[31] = 1;
    SecpPrivateKey::from_bytes(&secret)
        .unwrap()
        .xonly_public_key()
}

/// One script test, built as Core's `BuildCreditingTransaction` and
/// `BuildSpendingTransaction` do, verified under `flags`.
fn run_script_test(
    script_sig: &[u8],
    script_pubkey: &[u8],
    witness: &[Vec<u8>],
    amount: u64,
    flags: u32,
) -> Result<(), ScriptError> {
    let credit_in = [RawTxIn {
        txid: [0; 32],
        vout: 0xffff_ffff,
        script_sig: &[0x00, 0x00],
        sequence: 0xffff_ffff,
        witness: &[],
    }];
    let credit_out = [RawTxOut {
        amount,
        script: script_pubkey,
    }];
    let credit = RawTx {
        version: 1,
        inputs: &credit_in,
        outputs: &credit_out,
        locktime: 0,
    };
    let witness: Vec<&[u8]> = witness.iter().map(|w| &w[..]).collect();
    let spend_in = [RawTxIn {
        txid: credit.txid(),
        vout: 0,
        script_sig,
        sequence: 0xffff_ffff,
        witness: &witness,
    }];
    let spend_out = [RawTxOut {
        amount,
        script: &[],
    }];
    let spend = RawTx {
        version: 1,
        inputs: &spend_in,
        outputs: &spend_out,
        locktime: 0,
    };
    let pre = PrecomputedTx::new(&spend, &credit_out).unwrap();
    let checker = pre.checker(0).unwrap();
    verify_script(script_sig, script_pubkey, &witness, flags, &checker)
}

#[test]
fn script_tests_json() {
    let tests: Vec<Value> = serde_json::from_str(SCRIPT_TESTS).unwrap();
    let key0 = key0_xonly();
    let mut rng = Rng(0x5eed_5c71_7e57_0001);
    let (mut run, mut failures) = (0, Vec::new());
    for test in &tests {
        let t = test.as_array().unwrap();
        let mut pos = 0;
        let mut witness: Vec<Vec<u8>> = Vec::new();
        let mut amount = 0u64;
        let mut taproot_output = None;
        if let Some(w) = t.first().and_then(Value::as_array) {
            let (value, elements) = w.split_last().unwrap();
            for e in elements {
                let e = e.as_str().unwrap();
                if let Some(asm) = e.strip_prefix("#SCRIPT#") {
                    witness.push(parse_script(asm));
                } else if e == "#CONTROLBLOCK#" {
                    // a one-leaf tree under key0, the leaf being the script
                    let leaf = crate::taproot::tapleaf_hash(0xc0, witness.last().unwrap());
                    let (key, parity) = taproot_tweak_with_root(&key0, Some(&leaf)).unwrap();
                    let mut control = vec![0xc0 | parity];
                    control.extend_from_slice(&key0);
                    witness.push(control);
                    taproot_output = Some(key);
                } else {
                    witness.push(hex::decode(e).expect("hex witness"));
                }
            }
            amount = (value.as_f64().unwrap() * 1e8).round() as u64;
            pos += 1;
        }
        if t.len() < 4 + pos {
            assert_eq!(t.len(), 1, "bad test: {test}");
            continue;
        }
        let script_sig = parse_script(t[pos].as_str().unwrap());
        let spk_str = t[pos + 1].as_str().unwrap();
        let script_pubkey = if spk_str == "0x51 0x20 #TAPROOTOUTPUT#" {
            let mut s = vec![0x51, 0x20];
            s.extend_from_slice(&taproot_output.expect("taproot output"));
            s
        } else {
            parse_script(spk_str)
        };
        let mut flags = parse_flags(t[pos + 2].as_str().unwrap()).expect("flags");
        let expected = t[pos + 3].as_str().unwrap();
        assert!(
            expected == "OK" || ScriptError::from_name(expected).is_some(),
            "unknown error {expected}"
        );
        if flags & SCRIPT_VERIFY_CLEANSTACK != 0 {
            flags |= SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
        }
        run += 1;
        let result = run_script_test(&script_sig, &script_pubkey, &witness, amount, flags);
        let got = result.err().map_or("OK", ScriptError::name);
        if got != expected {
            failures.push(format!("{test}: got {got}"));
            continue;
        }
        // removing flags from a passing test, or adding flags to a failing
        // one, keeps the outcome (Core tries 256 random sets; 64 here)
        let expect_ok = expected == "OK";
        for _ in 0..64 {
            let extra = rng.bits(21);
            let combined = if expect_ok {
                flags & !extra
            } else {
                flags | extra
            };
            if !is_valid_flag_combination(combined) {
                continue;
            }
            let ok =
                run_script_test(&script_sig, &script_pubkey, &witness, amount, combined).is_ok();
            if ok != expect_ok {
                failures.push(format!("{test}: outcome changes with flags {combined:#x}"));
                break;
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
    // every non-comment entry ran
    assert_eq!(run, 1222, "script tests run");
}

// --- tx_valid.json / tx_invalid.json ---

/// An input: (txid in display order, vout, scriptSig, sequence, witness).
type OwnedIn = ([u8; 32], u32, Vec<u8>, u32, Vec<Vec<u8>>);

/// A transaction deserialized as Core does (`UnserializeTransaction`, witness
/// allowed), with signed output amounts for `CheckTransaction`.
struct OwnedTx {
    version: u32,
    inputs: Vec<OwnedIn>,
    outputs: Vec<(i64, Vec<u8>)>,
    locktime: u32,
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn bytes(&mut self, n: usize) -> &[u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn u8(&mut self) -> u8 {
        self.bytes(1)[0]
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.bytes(4).try_into().unwrap())
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.bytes(8).try_into().unwrap())
    }
    fn compact(&mut self) -> usize {
        let (v, min) = match self.u8() {
            0xfd => (
                u16::from_le_bytes(self.bytes(2).try_into().unwrap()) as u64,
                0xfd,
            ),
            0xfe => (self.u32() as u64, 0x1_0000),
            0xff => (self.u64(), 0x1_0000_0000),
            n => (n as u64, 0),
        };
        assert!(v >= min, "non-canonical compact size");
        assert!(v <= 0x0200_0000, "compact size too large");
        v as usize
    }
    fn var_bytes(&mut self) -> Vec<u8> {
        let n = self.compact();
        self.bytes(n).to_vec()
    }
    fn inputs(&mut self) -> Vec<OwnedIn> {
        (0..self.compact())
            .map(|_| {
                let mut txid: [u8; 32] = self.bytes(32).try_into().unwrap();
                txid.reverse();
                let vout = self.u32();
                let script_sig = self.var_bytes();
                (txid, vout, script_sig, self.u32(), Vec::new())
            })
            .collect()
    }
    fn outputs(&mut self) -> Vec<(i64, Vec<u8>)> {
        (0..self.compact())
            .map(|_| (self.u64() as i64, self.var_bytes()))
            .collect()
    }
}

fn parse_tx(raw: &[u8]) -> OwnedTx {
    let mut r = Reader(raw);
    let version = r.u32();
    let mut inputs = r.inputs();
    let mut flags = 0;
    let outputs;
    if inputs.is_empty() {
        flags = r.u8();
        if flags != 0 {
            inputs = r.inputs();
            outputs = r.outputs();
        } else {
            outputs = Vec::new();
        }
    } else {
        outputs = r.outputs();
    }
    if flags & 1 != 0 {
        flags ^= 1;
        for input in &mut inputs {
            input.4 = (0..r.compact()).map(|_| r.var_bytes()).collect();
        }
        assert!(
            inputs.iter().any(|i| !i.4.is_empty()),
            "superfluous witness record"
        );
    }
    assert_eq!(flags, 0, "unknown transaction optional data");
    let locktime = r.u32();
    OwnedTx {
        version,
        inputs,
        outputs,
        locktime,
    }
}

/// Core's `CheckTransaction`: the context-free consensus checks.
fn check_transaction(tx: &OwnedTx) -> bool {
    const MAX_MONEY: i64 = 21_000_000 * 100_000_000;
    if tx.inputs.is_empty() || tx.outputs.is_empty() {
        return false;
    }
    let size = 4
        + BtcVarInt(tx.inputs.len() as u64).len()
        + tx.inputs
            .iter()
            .map(|i| 40 + BtcVarInt(i.2.len() as u64).len() + i.2.len())
            .sum::<usize>()
        + BtcVarInt(tx.outputs.len() as u64).len()
        + tx.outputs
            .iter()
            .map(|o| 8 + BtcVarInt(o.1.len() as u64).len() + o.1.len())
            .sum::<usize>()
        + 4;
    if size * 4 > 4_000_000 {
        return false;
    }
    let mut total = 0i64;
    for (value, _) in &tx.outputs {
        if *value < 0 || *value > MAX_MONEY {
            return false;
        }
        total += value;
        if !(0..=MAX_MONEY).contains(&total) {
            return false;
        }
    }
    let mut seen = HashSet::new();
    if !tx.inputs.iter().all(|i| seen.insert((i.0, i.1))) {
        return false;
    }
    let is_null = |i: &OwnedIn| i.0 == [0; 32] && i.1 == u32::MAX;
    if tx.inputs.len() == 1 && is_null(&tx.inputs[0]) {
        (2..=100).contains(&tx.inputs[0].2.len())
    } else {
        !tx.inputs.iter().any(is_null)
    }
}

/// A tx_valid/tx_invalid entry, ready to verify under any flags.
struct TxCase {
    tx: OwnedTx,
    prevouts: Vec<(Vec<u8>, u64)>,
}

impl TxCase {
    fn parse(test: &[Value]) -> TxCase {
        let mut map = std::collections::HashMap::new();
        for input in test[0].as_array().unwrap() {
            let input = input.as_array().unwrap();
            assert!((3..=4).contains(&input.len()), "bad test");
            let txid: [u8; 32] = hex::decode(input[0].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let vout = input[1].as_i64().unwrap() as u32;
            let script = parse_script(input[2].as_str().unwrap());
            let amount = input.get(3).map_or(0, |a| a.as_i64().unwrap() as u64);
            map.insert((txid, vout), (script, amount));
        }
        let tx = parse_tx(&hex::decode(test[1].as_str().unwrap()).unwrap());
        let prevouts = tx
            .inputs
            .iter()
            .map(|i| {
                map.get(&(i.0, i.1))
                    .expect("prevout of every input")
                    .clone()
            })
            .collect();
        TxCase { tx, prevouts }
    }

    /// Core's `CheckTxScripts`: whether every input verifies.
    fn valid(&self, flags: u32) -> bool {
        let witnesses: Vec<Vec<&[u8]>> = self
            .tx
            .inputs
            .iter()
            .map(|i| i.4.iter().map(|w| &w[..]).collect())
            .collect();
        let inputs: Vec<RawTxIn> = self
            .tx
            .inputs
            .iter()
            .zip(&witnesses)
            .map(|(i, w)| RawTxIn {
                txid: i.0,
                vout: i.1,
                script_sig: &i.2,
                sequence: i.3,
                witness: w,
            })
            .collect();
        let outputs: Vec<RawTxOut> = self
            .tx
            .outputs
            .iter()
            .map(|o| RawTxOut {
                amount: o.0 as u64,
                script: &o.1,
            })
            .collect();
        let tx = RawTx {
            version: self.tx.version,
            inputs: &inputs,
            outputs: &outputs,
            locktime: self.tx.locktime,
        };
        let prevouts: Vec<PrevOut> = self
            .prevouts
            .iter()
            .map(|(script, amount)| PrevOut {
                amount: *amount,
                script,
            })
            .collect();
        verify_tx(&tx, &prevouts, flags).is_ok()
    }
}

/// `ExcludeIndividualFlags`: `flags` without each one of its flags, made
/// valid, without duplicates.
fn exclude_individual_flags(flags: u32) -> BTreeSet<u32> {
    SCRIPT_VERIFY_FLAG_NAMES
        .iter()
        .map(|(_, f)| trim_flags(flags & !f))
        .filter(|&f| f != flags)
        .collect()
}

#[test]
fn tx_valid_json() {
    let tests: Vec<Value> = serde_json::from_str(TX_VALID).unwrap();
    let mut rng = Rng(0x7a11_d000_0000_0001);
    let (mut run, mut failures) = (0, Vec::new());
    for test in &tests {
        let t = test.as_array().unwrap();
        if !t[0].is_array() {
            continue;
        }
        assert_eq!(t.len(), 3, "bad test: {test}");
        let case = TxCase::parse(t);
        assert!(check_transaction(&case.tx), "CheckTransaction: {test}");
        // the flags listed are the ones the transaction does NOT satisfy
        let excluded = parse_flags(t[2].as_str().unwrap()).expect("flags");
        assert_eq!(
            !excluded & ALL_FLAGS,
            fill_flags(!excluded & ALL_FLAGS),
            "bad test flags: {test}"
        );
        run += 1;
        if !case.valid(!excluded) {
            failures.push(format!("{test}: unexpectedly fails"));
            continue;
        }
        // removing flags keeps a valid transaction valid
        for (name, flag) in SCRIPT_VERIFY_FLAG_NAMES {
            if !case.valid(trim_flags(!(excluded | flag))) {
                failures.push(format!("{test}: fails with {name} unset"));
            }
            let random = trim_flags(!(excluded | rng.bits(21)));
            if !case.valid(random) {
                failures.push(format!("{test}: fails with flags {random:#x}"));
            }
        }
        // the excluded flags are minimal: setting any of them fails it
        for flags in exclude_individual_flags(excluded) {
            if case.valid(!flags) {
                failures.push(format!("{test}: passes with flags {:#x}", !flags));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(run, 121, "tx_valid tests run");
}

#[test]
fn tx_invalid_json() {
    let tests: Vec<Value> = serde_json::from_str(TX_INVALID).unwrap();
    let mut rng = Rng(0x1a7a_11d0_0000_0001);
    let (mut run, mut bad_tx, mut failures) = (0, 0, Vec::new());
    for test in &tests {
        let t = test.as_array().unwrap();
        if !t[0].is_array() {
            continue;
        }
        assert_eq!(t.len(), 3, "bad test: {test}");
        let case = TxCase::parse(t);
        if !check_transaction(&case.tx) {
            assert_eq!(t[2].as_str().unwrap(), "BADTX", "{test}");
            bad_tx += 1;
            continue;
        }
        let flags = parse_flags(t[2].as_str().unwrap()).expect("flags");
        assert_eq!(flags, fill_flags(flags), "bad test flags: {test}");
        run += 1;
        if case.valid(flags) {
            failures.push(format!("{test}: unexpectedly passes"));
            continue;
        }
        // adding flags keeps an invalid transaction invalid
        for (name, flag) in SCRIPT_VERIFY_FLAG_NAMES {
            if case.valid(fill_flags(flags | flag)) {
                failures.push(format!("{test}: passes with {name} set"));
            }
            let random = fill_flags(flags | rng.bits(21));
            if case.valid(random) {
                failures.push(format!("{test}: passes with flags {random:#x}"));
            }
        }
        // the flags are minimal: unsetting any of them makes it valid
        for fewer in exclude_individual_flags(flags) {
            if !case.valid(fewer) {
                failures.push(format!("{test}: still fails with flags {fewer:#x}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!((run, bad_tx), (84, 9), "tx_invalid tests run");
}

// --- sighash.json ---

#[test]
fn sighash_json() {
    let tests: Vec<Value> = serde_json::from_str(SIGHASH).unwrap();
    let mut run = 0;
    for test in &tests {
        let t = test.as_array().unwrap();
        if t.len() == 1 {
            continue;
        }
        let owned = parse_tx(&hex::decode(t[0].as_str().unwrap()).unwrap());
        assert!(check_transaction(&owned), "{test}");
        let script = hex::decode(t[1].as_str().unwrap()).unwrap();
        let index = t[2].as_u64().unwrap() as usize;
        let hash_type = t[3].as_i64().unwrap() as i32 as u32;
        let mut want: [u8; 32] = hex::decode(t[4].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        want.reverse();
        let inputs: Vec<RawTxIn> = owned
            .inputs
            .iter()
            .map(|i| RawTxIn {
                txid: i.0,
                vout: i.1,
                script_sig: &i.2,
                sequence: i.3,
                witness: &[],
            })
            .collect();
        let outputs: Vec<RawTxOut> = owned
            .outputs
            .iter()
            .map(|o| RawTxOut {
                amount: o.0 as u64,
                script: &o.1,
            })
            .collect();
        let tx = RawTx {
            version: owned.version,
            inputs: &inputs,
            outputs: &outputs,
            locktime: owned.locktime,
        };
        let got = tx
            .legacy_sighash_any_type(index, &script, hash_type)
            .unwrap();
        assert_eq!(got, want, "{test}");
        run += 1;
    }
    assert_eq!(run, 500);
}

// --- BIP-341 wallet vectors: fully signed key-path spends ---

#[test]
fn bip341_key_path_spends_verify() {
    let v: Value = serde_json::from_str(BIP341).unwrap();
    for case in v["keyPathSpending"].as_array().unwrap() {
        let utxos: Vec<(Vec<u8>, u64)> = case["given"]["utxosSpent"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| {
                (
                    hex::decode(u["scriptPubKey"].as_str().unwrap()).unwrap(),
                    u["amountSats"].as_u64().unwrap(),
                )
            })
            .collect();
        let signed = hex::decode(case["auxiliary"]["fullySignedTx"].as_str().unwrap()).unwrap();
        let case_tx = TxCase {
            tx: parse_tx(&signed),
            prevouts: utxos,
        };
        let witnesses: Vec<Vec<&[u8]>> = case_tx
            .tx
            .inputs
            .iter()
            .map(|i| i.4.iter().map(|w| &w[..]).collect())
            .collect();
        let inputs: Vec<RawTxIn> = case_tx
            .tx
            .inputs
            .iter()
            .zip(&witnesses)
            .map(|(i, w)| RawTxIn {
                txid: i.0,
                vout: i.1,
                script_sig: &i.2,
                sequence: i.3,
                witness: w,
            })
            .collect();
        let outputs: Vec<RawTxOut> = case_tx
            .tx
            .outputs
            .iter()
            .map(|o| RawTxOut {
                amount: o.0 as u64,
                script: &o.1,
            })
            .collect();
        let tx = RawTx {
            version: case_tx.tx.version,
            inputs: &inputs,
            outputs: &outputs,
            locktime: case_tx.tx.locktime,
        };
        let prevouts: Vec<PrevOut> = case_tx
            .prevouts
            .iter()
            .map(|(s, a)| PrevOut {
                amount: *a,
                script: s,
            })
            .collect();
        let pre = PrecomputedTx::new(&tx, &prevouts).unwrap();
        for spend in case["inputSpending"].as_array().unwrap() {
            let index = spend["given"]["txinIndex"].as_u64().unwrap() as usize;
            pre.verify_input(index, STANDARD_SCRIPT_VERIFY_FLAGS)
                .unwrap_or_else(|e| panic!("input {index}: {e}"));
            // a flipped signature bit fails
            let mut sig = witnesses[index][0].to_vec();
            sig[10] ^= 1;
            let bad_witness = [&sig[..]];
            let checker = pre.checker(index).unwrap();
            assert_eq!(
                verify_script(
                    &[],
                    prevouts[index].script,
                    &bad_witness,
                    STANDARD_SCRIPT_VERIFY_FLAGS,
                    &checker
                ),
                Err(ScriptError::SchnorrSig)
            );
        }
    }
}

// --- unit tests ---

/// Evaluates `asm` on an empty stack without a transaction.
fn eval(asm: &str, flags: u32) -> Result<Vec<Vec<u8>>, ScriptError> {
    let mut stack = Vec::new();
    eval_script(
        &mut stack,
        &parse_script(asm),
        flags,
        &NoSignatureChecker,
        SigVersion::Base,
    )?;
    Ok(stack)
}

#[test]
fn script_numbers() {
    for (n, enc) in [
        (0i64, &[][..]),
        (1, &[1]),
        (-1, &[0x81]),
        (127, &[0x7f]),
        (128, &[0x80, 0x00]),
        (-128, &[0x80, 0x80]),
        (255, &[0xff, 0x00]),
        (-255, &[0xff, 0x80]),
        (256, &[0x00, 0x01]),
        (0x7fff_ffff, &[0xff, 0xff, 0xff, 0x7f]),
        (-0x7fff_ffff, &[0xff, 0xff, 0xff, 0xff]),
    ] {
        assert_eq!(encode_script_num(n), enc, "{n}");
        assert_eq!(decode_script_num(enc, true, 4), Ok(n), "{n}");
    }
    // negative zero and padding are not minimal, but decode leniently
    for v in [&[0x80][..], &[0x00], &[0x01, 0x00], &[0xff, 0x00, 0x00]] {
        assert_eq!(decode_script_num(v, true, 4), Err(ScriptError::ScriptNum));
        assert!(decode_script_num(v, false, 4).is_ok());
    }
    assert_eq!(decode_script_num(&[0x80], false, 4), Ok(0));
    // five bytes only where allowed (CLTV/CSV operands)
    assert_eq!(
        decode_script_num(&[1, 2, 3, 4, 5], false, 4),
        Err(ScriptError::ScriptNum)
    );
    assert_eq!(
        decode_script_num(&[0xff, 0xff, 0xff, 0xff, 0x00], true, 5),
        Ok(0xffff_ffff)
    );
}

#[test]
fn arithmetic_overflow_results_are_kept() {
    // results may exceed four bytes, but not be used as operands again
    let stack = eval("0x04 0xffffff7f 1ADD", 0).unwrap();
    assert_eq!(stack, [vec![0x00, 0x00, 0x00, 0x80, 0x00]]);
    assert_eq!(
        eval("0x04 0xffffff7f 1ADD 1ADD", 0),
        Err(ScriptError::ScriptNum)
    );
    assert_eq!(eval("0x04 0xffffff7f DUP ADD SIZE", 0).unwrap()[1], [5]);
}

#[test]
fn pick_roll_and_stack_ops() {
    assert_eq!(
        eval("1 2 3 2 PICK", 0).unwrap(),
        [vec![1], vec![2], vec![3], vec![1]]
    );
    assert_eq!(
        eval("1 2 3 2 ROLL", 0).unwrap(),
        [vec![2], vec![3], vec![1]]
    );
    assert_eq!(
        eval("1 2 3 3 PICK", 0),
        Err(ScriptError::InvalidStackOperation)
    );
    assert_eq!(
        eval("1 2 3 -1 ROLL", 0),
        Err(ScriptError::InvalidStackOperation)
    );
    assert_eq!(
        eval("1 2 3 4 5 6 2ROT", 0).unwrap(),
        [vec![3], vec![4], vec![5], vec![6], vec![1], vec![2]]
    );
    assert_eq!(eval("1 2 TUCK", 0).unwrap(), [vec![2], vec![1], vec![2]]);
    assert_eq!(
        eval("FROMALTSTACK", 0),
        Err(ScriptError::InvalidAltstackOperation)
    );
}

#[test]
fn conditionals() {
    assert_eq!(eval("0 IF 2 ELSE 3 ENDIF", 0).unwrap(), [vec![3]]);
    assert_eq!(
        eval("1 IF 2 ELSE 3 ELSE 4 ENDIF", 0).unwrap(),
        [vec![2], vec![4]]
    );
    assert_eq!(
        eval("0 IF 1 IF RETURN ENDIF ENDIF 5", 0).unwrap(),
        [vec![5]]
    );
    assert_eq!(eval("1 IF", 0), Err(ScriptError::UnbalancedConditional));
    assert_eq!(eval("ENDIF", 0), Err(ScriptError::UnbalancedConditional));
    // VERIF is bad even unexecuted; VER only when executed
    assert_eq!(eval("0 IF VERIF ENDIF 1", 0), Err(ScriptError::BadOpcode));
    assert_eq!(eval("0 IF VER ENDIF 1", 0).unwrap(), [vec![1]]);
    // disabled opcodes fail anywhere
    assert_eq!(
        eval("0 IF CAT ENDIF 1", 0),
        Err(ScriptError::DisabledOpcode)
    );
}

#[test]
fn limits() {
    let big = format!("0x4d 0x0902 0x{}", "00".repeat(521));
    assert_eq!(eval(&big, 0), Err(ScriptError::PushSize));
    let ops = "NOP ".repeat(202);
    assert_eq!(eval(&ops, 0), Err(ScriptError::OpCount));
    assert!(eval(&"NOP ".repeat(201), 0).is_ok());
    let deep = "1 ".repeat(1001);
    assert_eq!(eval(&deep, 0), Err(ScriptError::StackSize));
    let mut stack = Vec::new();
    assert_eq!(
        eval_script(
            &mut stack,
            &vec![OP_NOP; MAX_SCRIPT_SIZE + 1],
            0,
            &NoSignatureChecker,
            SigVersion::Base
        ),
        Err(ScriptError::ScriptSize)
    );
}

#[test]
fn find_and_delete_matches_core() {
    // Core's script_FindAndDelete cases: (script, needle, result, count)
    let cases: [(&str, &str, &str, usize); 16] = [
        ("5152", "", "5152", 0),
        ("515253", "52", "5153", 1),
        ("535153535453", "53", "5154", 4),
        ("0302ff03", "0302ff03", "", 1),
        ("0302ff030302ff03", "0302ff03", "", 2),
        ("0302ff030302ff03", "02", "0302ff030302ff03", 0),
        ("0302ff030302ff03", "ff", "0302ff030302ff03", 0),
        // stripping the push-three prefix leaves push-two pushes
        ("0302ff030302ff03", "03", "02ff0302ff03", 2),
        ("02feed5169", "feed51", "02feed5169", 0),
        ("02feed5169", "02feed51", "69", 1),
        ("516902feed5169", "feed51", "516902feed5169", 0),
        ("516902feed5169", "02feed51", "516969", 1),
        // single pass
        ("00005151", "0051", "0051", 1),
        ("000051005151", "0051", "0051", 2),
        // a truncated push at the end
        ("0003feed", "03feed", "00", 1),
        ("0003feed", "00", "03feed", 1),
    ];
    for (script, needle, want, n) in cases {
        let mut s = hex::decode(script).unwrap();
        let needle = hex::decode(needle).unwrap();
        assert_eq!(find_and_delete_count(&mut s, &needle), n, "{script}");
        assert_eq!(hex::encode(&s), want, "{script}");
    }
}

fn find_and_delete_count(script: &mut Vec<u8>, needle: &[u8]) -> usize {
    super::interpreter::find_and_delete(script, needle)
}

#[test]
fn lax_der() {
    use super::checker::parse_der_lax;
    // padded integers and long-form lengths parse loosely
    let sig = hex::decode("3081060281020001020101").unwrap();
    assert_eq!(
        parse_der_lax(&sig).map(|(r, s)| (r[31], s[31])),
        Some((1, 1))
    );
    // an r over 32 bytes parses as the zero signature
    let mut long = vec![0x30, 0x26, 0x02, 0x21];
    long.extend_from_slice(&[0x01; 33]);
    long.extend_from_slice(&[0x02, 0x01, 0x01]);
    assert_eq!(parse_der_lax(&long), Some(([0; 32], [0; 32])));
    // a wrong tag does not parse
    assert_eq!(parse_der_lax(&[0x31, 0x00]), None);
    assert_eq!(parse_der_lax(&[]), None);
}

#[test]
fn flags_and_errors() {
    assert_eq!(
        parse_flags("P2SH,WITNESS"),
        Some(SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS)
    );
    assert_eq!(parse_flags("NONE"), Some(0));
    assert_eq!(parse_flags("P2SH,BOGUS"), None);
    let all = SCRIPT_VERIFY_FLAG_NAMES.iter().fold(0, |a, (_, f)| a | f);
    assert_eq!(all, ALL_FLAGS);
    assert_eq!(
        STANDARD_SCRIPT_VERIFY_FLAGS & MANDATORY_SCRIPT_VERIFY_FLAGS,
        MANDATORY_SCRIPT_VERIFY_FLAGS
    );
    assert_eq!(STANDARD_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_SIGPUSHONLY, 0);
    let names: HashSet<&str> = ScriptError::ALL.iter().map(|e| e.name()).collect();
    assert_eq!(names.len(), ScriptError::ALL.len());
    for e in ScriptError::ALL {
        assert_eq!(ScriptError::from_name(e.name()), Some(e));
    }
    assert_eq!(ScriptError::SigNullFail.name(), "NULLFAIL");
    let err: Error = ScriptError::EvalFalse.into();
    assert_eq!(err, Error::Script(ScriptError::EvalFalse));
}

#[test]
fn sig_op_counting() {
    let multisig = parse_script("2 3 CHECKMULTISIG");
    assert_eq!(sig_op_count(&multisig, false), 20);
    assert_eq!(sig_op_count(&parse_script("1 2 CHECKMULTISIG"), true), 2);
    assert_eq!(
        sig_op_count(&parse_script("CHECKSIG CHECKSIGVERIFY"), true),
        2
    );
    let redeem = parse_script(
        "1 0x21 0x020000000000000000000000000000000000000000000000000000000000000000 1 CHECKMULTISIG",
    );
    let p2sh = {
        let mut s = vec![OP_HASH160, 0x14];
        s.extend_from_slice(&crate::hash::hash160(&redeem));
        s.push(OP_EQUAL);
        s
    };
    let script_sig = [&[OP_0][..], &push_data(&redeem)].concat();
    assert_eq!(p2sh_sig_op_count(&p2sh, &script_sig), 1);
    let p2wsh = [&[OP_0, 0x20][..], &crate::hash::sha256_once(&redeem)].concat();
    assert_eq!(
        witness_sig_op_count(&[], &p2wsh, &[&redeem], MANDATORY_SCRIPT_VERIFY_FLAGS),
        1
    );
    let p2wpkh = [&[OP_0, 0x14][..], &[0u8; 20]].concat();
    assert_eq!(
        witness_sig_op_count(&[], &p2wpkh, &[], MANDATORY_SCRIPT_VERIFY_FLAGS),
        1
    );
    assert_eq!(witness_sig_op_count(&[], &p2wpkh, &[], 0), 0);
}

#[test]
fn verify_input_argument_errors() {
    let inputs = [RawTxIn::default()];
    let outputs = [RawTxOut::default()];
    let tx = RawTx {
        version: 2,
        inputs: &inputs,
        outputs: &outputs,
        locktime: 0,
    };
    let prevouts = [PrevOut {
        amount: 1,
        script: &[OP_1],
    }];
    assert_eq!(verify_input(&tx, 0, &[], 0), Err(Error::PrevOutCount));
    assert_eq!(verify_input(&tx, 1, &prevouts, 0), Err(Error::InputIndex));
    assert_eq!(
        verify_input(&tx, 0, &prevouts, MANDATORY_SCRIPT_VERIFY_FLAGS),
        Ok(())
    );
    // an empty scriptSig on an OP_0 output fails
    let prevouts = [PrevOut {
        amount: 1,
        script: &[OP_0],
    }];
    assert_eq!(
        verify_tx(&tx, &prevouts, MANDATORY_SCRIPT_VERIFY_FLAGS),
        Err(Error::Script(ScriptError::EvalFalse))
    );
    let pre = PrecomputedTx::new(&tx, &prevouts).unwrap();
    assert_eq!(
        pre.verify_all(0),
        Err((0, Error::Script(ScriptError::EvalFalse)))
    );
}

/// A signed P2WPKH spend, a P2SH-P2WPKH spend and a tapscript spend with
/// `OP_CHECKSIGADD`, built with this crate's signers.
#[test]
fn signed_segwit_and_tapscript_spends() {
    let key = SecpPrivateKey::from_bytes(&[0x42; 32]).unwrap();
    let pk = key.public_key().serialize_compressed();
    let pkh = crate::hash::hash160(&pk);
    let p2wpkh = [&[OP_0, 0x14][..], &pkh].concat();
    let p2sh_redeem = p2wpkh.clone();
    let p2sh = [
        &[OP_HASH160, 0x14][..],
        &crate::hash::hash160(&p2sh_redeem),
        &[OP_EQUAL],
    ]
    .concat();

    // a 2-of-2 tapscript with CHECKSIGADD under an unspendable-looking key
    let key2 = SecpPrivateKey::from_bytes(&[0x43; 32]).unwrap();
    let leaf = [
        &[0x20][..],
        &key.xonly_public_key(),
        &[OP_CHECKSIG, 0x20],
        &key2.xonly_public_key(),
        &[OP_CHECKSIGADD, OP_2, OP_NUMEQUAL],
    ]
    .concat();
    let internal = key0_xonly();
    let leaf_hash = crate::taproot::tapleaf_hash(0xc0, &leaf);
    let (output_key, parity) = taproot_tweak_with_root(&internal, Some(&leaf_hash)).unwrap();
    let p2tr = [&[OP_1, 0x20][..], &output_key].concat();
    let control = [&[0xc0 | parity][..], &internal].concat();

    let prevout_scripts = [p2wpkh.clone(), p2sh.clone(), p2tr.clone()];
    let prevouts: Vec<PrevOut> = prevout_scripts
        .iter()
        .enumerate()
        .map(|(i, s)| PrevOut {
            amount: 10_000 * (i as u64 + 1),
            script: s,
        })
        .collect();
    let unsigned_inputs: Vec<RawTxIn> = (0..3)
        .map(|i| RawTxIn {
            txid: [i as u8 + 1; 32],
            vout: i,
            sequence: 0xffff_fffd,
            ..Default::default()
        })
        .collect();
    let outputs = [RawTxOut {
        amount: 50_000,
        script: &[OP_1],
    }];
    let unsigned = RawTx {
        version: 2,
        inputs: &unsigned_inputs,
        outputs: &outputs,
        locktime: 0,
    };

    // ECDSA signatures over BIP-143 with SIGHASH_ALL
    let code = crate::btcraw::p2pkh_script_code(&pkh);
    let sig_for = |i: usize, hash_type: u8| {
        let h = unsigned
            .segwit_v0_sighash_any_type(i, &code, prevouts[i].amount, hash_type as u32)
            .unwrap();
        let mut s = key.sign_der(&h).to_vec();
        s.push(hash_type);
        s
    };
    let sig0 = sig_for(0, 0x01);
    let sig1 = sig_for(1, 0x83); // SINGLE|ANYONECANPAY, an output at index 1 missing

    // tapscript signatures, SIGHASH_DEFAULT
    let mid = unsigned.taproot_midstate(&prevouts).unwrap();
    let tap_opts = crate::btcraw::TapSighash::new(0)
        .with_script_path(crate::btcraw::TapScriptPath::new(leaf_hash));
    let tap_hash = unsigned
        .taproot_sighash(&mid, &prevouts, 2, &tap_opts)
        .unwrap();
    let tsig1 = key.sign_schnorr(&tap_hash).unwrap();
    let tsig2 = key2.sign_schnorr(&tap_hash).unwrap();

    let w0: [&[u8]; 2] = [&sig0, &pk];
    let w1: [&[u8]; 2] = [&sig1, &pk];
    let w2: [&[u8]; 4] = [&tsig2, &tsig1, &leaf, &control];
    let p2sh_sig = push_data(&p2sh_redeem);
    let mut inputs = unsigned_inputs.clone();
    inputs[0].witness = &w0;
    inputs[1].witness = &w1;
    inputs[1].script_sig = &p2sh_sig;
    inputs[2].witness = &w2;
    let tx = RawTx {
        inputs: &inputs,
        ..unsigned
    };
    verify_tx(&tx, &prevouts, STANDARD_SCRIPT_VERIFY_FLAGS).unwrap();

    // one tapscript signature empty: the sum is 1, so NUMEQUAL fails
    let w2b: [&[u8]; 4] = [&[], &tsig1, &leaf, &control];
    inputs[2].witness = &w2b;
    let tx = RawTx {
        inputs: &inputs,
        ..unsigned
    };
    assert_eq!(
        verify_input(&tx, 2, &prevouts, STANDARD_SCRIPT_VERIFY_FLAGS),
        Err(Error::Script(ScriptError::EvalFalse))
    );
    // a wrong non-empty signature aborts the script
    let mut bad = tsig2;
    bad[0] ^= 1;
    let w2c: [&[u8]; 4] = [&bad, &tsig1, &leaf, &control];
    inputs[2].witness = &w2c;
    let tx = RawTx {
        inputs: &inputs,
        ..unsigned
    };
    assert_eq!(
        verify_input(&tx, 2, &prevouts, STANDARD_SCRIPT_VERIFY_FLAGS),
        Err(Error::Script(ScriptError::SchnorrSig))
    );

    // a scriptSig on the native P2WPKH spend is malleation
    inputs[2].witness = &w2;
    inputs[0].script_sig = &[OP_0];
    let tx = RawTx {
        inputs: &inputs,
        ..unsigned
    };
    assert_eq!(
        verify_input(&tx, 0, &prevouts, MANDATORY_SCRIPT_VERIFY_FLAGS),
        Err(Error::Script(ScriptError::WitnessMalleated))
    );
}

#[test]
fn tapscript_op_success_and_minimal_if() {
    let internal = key0_xonly();
    let run = |leaf: &[u8], stack: &[&[u8]], flags: u32| {
        let leaf_hash = crate::taproot::tapleaf_hash(0xc0, leaf);
        let (key, parity) = taproot_tweak_with_root(&internal, Some(&leaf_hash)).unwrap();
        let spk = [&[OP_1, 0x20][..], &key].concat();
        let control = [&[0xc0 | parity][..], &internal].concat();
        let mut witness: Vec<Vec<u8>> = stack.iter().map(|s| s.to_vec()).collect();
        witness.push(leaf.to_vec());
        witness.push(control);
        run_script_test(&[], &spk, &witness, 1, flags)
    };
    let consensus = MANDATORY_SCRIPT_VERIFY_FLAGS;
    // OP_SUCCESS80 succeeds even after a push too big to execute
    let leaf = [&[OP_PUSHDATA2, 0x09, 0x02][..], &[0u8; 521], &[0x50]].concat();
    assert_eq!(run(&leaf, &[], consensus), Ok(()));
    assert_eq!(
        run(&leaf, &[], STANDARD_SCRIPT_VERIFY_FLAGS),
        Err(ScriptError::DiscourageOpSuccess)
    );
    // minimal IF is consensus in tapscript
    let leaf = [OP_IF, OP_1, OP_ENDIF];
    assert_eq!(run(&leaf, &[&[1]], consensus), Ok(()));
    assert_eq!(
        run(&leaf, &[&[2]], consensus),
        Err(ScriptError::TapscriptMinimalIf)
    );
    // CHECKMULTISIG is gone
    assert_eq!(
        run(&[OP_0, OP_0, OP_CHECKMULTISIG], &[], consensus),
        Err(ScriptError::TapscriptCheckMultisig)
    );
    // an unknown leaf version is anyone-can-spend unless discouraged
    let leaf = [OP_RETURN];
    let leaf_hash = crate::taproot::tapleaf_hash(0xc2, &leaf);
    let (key, parity) = taproot_tweak_with_root(&internal, Some(&leaf_hash)).unwrap();
    let spk = [&[OP_1, 0x20][..], &key].concat();
    let witness = vec![leaf.to_vec(), [&[0xc2 | parity][..], &internal].concat()];
    assert_eq!(run_script_test(&[], &spk, &witness, 1, consensus), Ok(()));
    assert_eq!(
        run_script_test(&[], &spk, &witness, 1, STANDARD_SCRIPT_VERIFY_FLAGS),
        Err(ScriptError::DiscourageUpgradableTaprootVersion)
    );
    // pay-to-anchor is spendable with an empty witness
    assert_eq!(
        run_script_test(
            &[],
            &[OP_1, 0x02, 0x4e, 0x73],
            &[],
            1,
            STANDARD_SCRIPT_VERIFY_FLAGS
        ),
        Ok(())
    );
}
