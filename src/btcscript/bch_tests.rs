//! Bitcoin Cash VM tests: libauth's VMB ("virtual machine bytecode") test
//! vectors, the cross-implementation suite Bitcoin Cash Node also runs.
//!
//! The vectors come from libauth's `src/lib/vmb-tests/generated/` at commit
//! 0534f9bb063c438ffac0880bc5413feae6f66b77 (branch `next`, the 2026
//! upgrade); Bitcoin Cash Node's copies in `src/test/data/vmb_tests/` at
//! commit 30f467a6c3d27d1c1034db583e17515bda284ccf are the same files. Each
//! test is a transaction, the outputs it spends and an expected outcome: the
//! `standard` files must pass in standard and non-standard mode, the
//! `nonstandard` ones only in non-standard mode, the `invalid` ones in
//! neither.
//!
//! The full suite is hundreds of megabytes, run by the ignored
//! [`vmb_full_suite`] from a local checkout. `testdata/bch_vmb/` holds a
//! sample of it, entries unchanged: for the 2026 VM, 16 evenly spaced tests
//! (of those whose transaction and spent outputs are at most 700 bytes) from
//! each of `chip.bitwise`, `chip.flow-control`, `chip.functions`,
//! `chip.loops`, `chip.p2s`, `core.bigint-basics`, `core.bigint.mul`,
//! `core.bigint.div`, `core.limits`, `core.cashtokens`, `core.inspection`,
//! `core.data-signatures`, `core.signature-checking.multisig.m-of-3`,
//! `core.disabled` and `core.conditionals`, in each mode; for the 2025 VM, 12
//! from the `chip.*` files and `core.limits`.
//!
//! `testdata/bch_vmb/metrics.json` holds the entries of Bitcoin Cash Node's
//! `src/test/data/libauth_expected_test_metrics.json` (same commit) for the
//! sampled tests: the SigChecks, operation cost and hash digest iterations
//! of each input of each run expected to pass, which must match exactly.
//!
//! A VMB test verifies the whole transaction, as libauth's `verify` does:
//! besides the scripts of every input, transaction rules outside the VM
//! (sizes, values, CashTokens validation, and in standard mode the output,
//! dust and unlocking bytecode policies). The harness implements those rules
//! after libauth, and reports how many rejections came from them rather than
//! from the VM.

use super::*;
use crate::btcraw::{RawTxIn, RawTxOut};
use crate::btcscript::opcodes::*;
use serde_json::Value;

/// A decoded transaction, owning its bytes.
struct OwnedTx {
    version: u32,
    inputs: Vec<([u8; 32], u32, Vec<u8>, u32)>,
    outputs: Vec<(u64, Vec<u8>)>,
    locktime: u32,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take(8).try_into().unwrap())
    }
    fn varint(&mut self) -> usize {
        let (v, n) = crate::btcvarint::BtcVarInt::decode(self.0).unwrap();
        self.take(n);
        v.0 as usize
    }
    fn bytes(&mut self) -> Vec<u8> {
        let n = self.varint();
        self.take(n).to_vec()
    }
    fn outputs(&mut self) -> Vec<(u64, Vec<u8>)> {
        let n = self.varint();
        (0..n).map(|_| (self.u64(), self.bytes())).collect()
    }
}

fn parse_tx(b: &[u8]) -> OwnedTx {
    let mut r = Reader(b);
    let version = r.u32();
    let n = r.varint();
    let inputs = (0..n)
        .map(|_| {
            let mut txid: [u8; 32] = r.take(32).try_into().unwrap();
            txid.reverse();
            (txid, r.u32(), r.bytes(), r.u32())
        })
        .collect();
    let outputs = r.outputs();
    let locktime = r.u32();
    assert!(r.0.is_empty());
    OwnedTx {
        version,
        inputs,
        outputs,
        locktime,
    }
}

/// Runs `f` on the borrowed view of a transaction and its spent outputs.
fn with_tx<R>(
    tx: &OwnedTx,
    utxos: &[(u64, Vec<u8>)],
    f: impl FnOnce(&RawTx<'_>, &[PrevOut<'_>]) -> R,
) -> R {
    let inputs: Vec<RawTxIn<'_>> = tx
        .inputs
        .iter()
        .map(|(txid, vout, script_sig, sequence)| RawTxIn {
            txid: *txid,
            vout: *vout,
            script_sig,
            sequence: *sequence,
            witness: &[],
        })
        .collect();
    let outputs: Vec<RawTxOut<'_>> = tx
        .outputs
        .iter()
        .map(|(amount, script)| RawTxOut {
            amount: *amount,
            script,
        })
        .collect();
    let prevouts: Vec<PrevOut<'_>> = utxos
        .iter()
        .map(|(amount, script)| PrevOut {
            amount: *amount,
            script,
        })
        .collect();
    let raw = RawTx {
        version: tx.version,
        inputs: &inputs,
        outputs: &outputs,
        locktime: tx.locktime,
    };
    f(&raw, &prevouts)
}

/// The VM a test pack targets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Vm {
    Bch2023,
    Bch2025,
    Bch2026,
}

impl Vm {
    fn flags(self, standard: bool) -> u32 {
        let mut f = if standard {
            BCH_STANDARD_SCRIPT_VERIFY_FLAGS
        } else {
            BCH_BLOCK_SCRIPT_VERIFY_FLAGS
        };
        match self {
            // the relay costing only exists with the VM limits
            Vm::Bch2023 => {
                f &= !(SCRIPT_ENABLE_MAY2025 | SCRIPT_VM_LIMITS_STANDARD | SCRIPT_ENABLE_MAY2026)
            }
            Vm::Bch2025 => f &= !SCRIPT_ENABLE_MAY2026,
            Vm::Bch2026 => {}
        }
        f
    }
}

// --- the transaction-level rules of libauth's `verify`, which the VMB
// tests also exercise (bch-2023-instruction-set.ts, bch-2023-tokens.ts and
// instruction-sets-utils.ts at libauth commit
// 0534f9bb063c438ffac0880bc5413feae6f66b77); they are outside the VM ---

/// libauth's `isPushOnly`: a truncated push still counts as a push.
fn libauth_is_push_only(script: &[u8]) -> bool {
    let mut pc = 0;
    while pc < script.len() {
        let op = script[pc];
        if op > OP_16 {
            return false;
        }
        if crate::btcraw::get_script_op(script, &mut pc).is_none() {
            return true;
        }
    }
    true
}

fn is_arbitrary_data(script: &[u8]) -> bool {
    script.first() == Some(&OP_RETURN) && libauth_is_push_only(&script[1..])
}

/// libauth's `isSimpleMultisig`.
fn is_simple_multisig(script: &[u8]) -> bool {
    let mut ops = Vec::new();
    let mut pc = 0;
    while pc < script.len() {
        match crate::btcraw::get_script_op(script, &mut pc) {
            Some(op) => ops.push(op),
            None => return false,
        }
    }
    let small = |op: u8| op == OP_0 || op == OP_1NEGATE || (OP_1..=OP_16).contains(&op);
    if ops.len() < 4 || ops[ops.len() - 1].0 != OP_CHECKMULTISIG {
        return false;
    }
    if !small(ops[0].0) || !small(ops[ops.len() - 2].0) {
        return false;
    }
    ops[1..ops.len() - 2].iter().all(|(op, key)| {
        *op <= OP_16
            && match key.len() {
                33 => matches!(key[0], 2 | 3),
                65 => matches!(key[0], 4 | 6 | 7),
                _ => false,
            }
    })
}

/// libauth's `isStandardMultisig`: 1 to 3 keys.
fn is_standard_multisig(script: &[u8]) -> bool {
    if !is_simple_multisig(script) {
        return false;
    }
    let num = |op: u8| match op {
        OP_0 => 0,
        OP_1NEGATE => -1,
        _ => op as i32 - OP_RESERVED as i32,
    };
    let m = num(script[0]);
    let n = num(script[script.len() - 2]);
    (1..=3).contains(&n) && m >= 1 && m <= n
}

fn is_p2pk(s: &[u8]) -> bool {
    (s.len() == 35 && s[0] == 0x21 && s[34] == OP_CHECKSIG)
        || (s.len() == 67 && s[0] == 0x41 && s[66] == OP_CHECKSIG)
}

fn is_p2pkh(s: &[u8]) -> bool {
    s.len() == 25
        && s[..3] == [OP_DUP, OP_HASH160, 0x14]
        && s[23] == OP_EQUALVERIFY
        && s[24] == OP_CHECKSIG
}

fn is_p2sh32(s: &[u8]) -> bool {
    s.len() == 35 && s[0] == OP_HASH256 && s[1] == 0x20 && s[34] == OP_EQUAL
}

/// libauth's `verifyTransactionTokens`.
fn verify_tokens(
    tx: &RawTx<'_>,
    prevouts: &[PrevOut<'_>],
    max_commitment: usize,
) -> Result<(), String> {
    use crate::cashtoken::NftCapability;
    use std::collections::BTreeMap;
    fn tokens<'a>(outs: impl Iterator<Item = &'a [u8]>) -> Result<Vec<TokenData<'a>>, String> {
        let mut v = Vec::new();
        for s in outs {
            let (t, _) = split_token_prefix(s).map_err(|e| format!("token prefix: {e}"))?;
            v.extend(t);
        }
        Ok(v)
    }
    let inputs = tokens(prevouts.iter().map(|p| p.script))?;
    let outputs = tokens(tx.outputs.iter().map(|o| o.script))?;
    if inputs
        .iter()
        .chain(&outputs)
        .any(|t| t.nft.is_some_and(|n| n.commitment.len() > max_commitment))
    {
        return Err("excessive token commitment".into());
    }
    let genesis: Vec<[u8; 32]> = tx
        .inputs
        .iter()
        .filter(|i| i.vout == 0)
        .map(|i| i.txid)
        .collect();
    let mut minting = genesis.clone();
    let mut available_sums: BTreeMap<[u8; 32], u128> = BTreeMap::new();
    let mut available_mutable: BTreeMap<[u8; 32], i64> = BTreeMap::new();
    let mut available_immutable: Vec<([u8; 32], &[u8])> = Vec::new();
    for t in &inputs {
        *available_sums.entry(t.category).or_default() += t.amount as u128;
        match t.nft.map(|n| n.capability) {
            Some(NftCapability::Minting) => minting.push(t.category),
            Some(NftCapability::Mutable) => *available_mutable.entry(t.category).or_default() += 1,
            Some(_) => available_immutable.push((t.category, t.nft.unwrap().commitment)),
            None => {}
        }
    }
    let mut output_sums: BTreeMap<[u8; 32], u128> = BTreeMap::new();
    let mut output_mutable: BTreeMap<[u8; 32], i64> = BTreeMap::new();
    let mut output_immutable = Vec::new();
    for t in &outputs {
        *output_sums.entry(t.category).or_default() += t.amount as u128;
        match t.nft.map(|n| n.capability) {
            Some(NftCapability::Minting) => {
                if !minting.contains(&t.category) {
                    return Err("invalid minting token".into());
                }
            }
            Some(NftCapability::Mutable) => *output_mutable.entry(t.category).or_default() += 1,
            Some(_) => output_immutable.push((t.category, t.nft.unwrap().commitment)),
            None => {}
        }
    }
    for (cat, sum) in &output_sums {
        if *sum > i64::MAX as u128 {
            return Err("excessive token amount".into());
        }
        match available_sums.get(cat) {
            None if *sum > 0 && !genesis.contains(cat) => return Err("fungible mint".into()),
            Some(avail) if sum > avail => return Err("token outputs exceed inputs".into()),
            _ => {}
        }
    }
    let mut remaining = available_mutable;
    for (cat, n) in &output_mutable {
        if !minting.contains(cat) {
            *remaining.entry(*cat).or_default() -= n;
        }
    }
    if remaining.values().any(|&n| n < 0) {
        return Err("excessive mutable tokens".into());
    }
    let mut required: BTreeMap<[u8; 32], i64> = BTreeMap::new();
    for (cat, commitment) in output_immutable {
        if minting.contains(&cat) {
            continue;
        }
        match available_immutable
            .iter()
            .position(|(c, m)| *c == cat && *m == commitment)
        {
            Some(i) => {
                available_immutable.remove(i);
            }
            None => *required.entry(cat).or_default() += 1,
        }
    }
    for (cat, n) in required {
        if remaining.get(&cat).copied().unwrap_or(0) < n {
            return Err("excessive immutable tokens".into());
        }
    }
    Ok(())
}

/// libauth's transaction checks before the inputs are evaluated.
fn verify_tx_rules(
    vm: Vm,
    raw: &RawTx<'_>,
    prevouts: &[PrevOut<'_>],
    tx_len: usize,
    standard: bool,
) -> Result<(), String> {
    const MAX_MONEY: u128 = 21_000_000 * 100_000_000;
    if raw.inputs.is_empty() || raw.outputs.is_empty() {
        return Err("no inputs or outputs".into());
    }
    if !(65..=1_000_000).contains(&tx_len) {
        return Err("transaction length".into());
    }
    let input_value: u128 = prevouts.iter().map(|p| p.amount as u128).sum();
    let output_value: u128 = raw.outputs.iter().map(|o| o.amount as u128).sum();
    if input_value > MAX_MONEY || output_value > MAX_MONEY || output_value > input_value {
        return Err("values".into());
    }
    for (i, a) in raw.inputs.iter().enumerate() {
        if raw.inputs[..i]
            .iter()
            .any(|b| a.txid == b.txid && a.vout == b.vout)
        {
            return Err("duplicate outpoint".into());
        }
    }
    if !(1..=2).contains(&raw.version) {
        return Err("version".into());
    }
    let bytecode = |field: &[u8]| -> Result<Vec<u8>, String> {
        split_token_prefix(field)
            .map(|(_, b)| b.to_vec())
            .map_err(|e| format!("token prefix: {e}"))
    };
    if standard {
        if tx_len > 100_000 {
            return Err("standard: transaction length".into());
        }
        let p2s = vm == Vm::Bch2026;
        for p in prevouts {
            let b = bytecode(p.script)?;
            let ok = if p2s {
                b.len() <= 201 || is_simple_multisig(&b)
            } else {
                is_p2pkh(&b)
                    || crate::btcscript::is_p2sh(&b)
                    || is_p2pk(&b)
                    || is_arbitrary_data(&b)
                    || is_simple_multisig(&b)
                    || is_p2sh32(&b)
            };
            if !ok {
                return Err("standard: source output".into());
            }
        }
        let mut data_bytes = 0;
        for o in raw.outputs {
            let b = bytecode(o.script)?;
            let data = is_arbitrary_data(&b);
            if data {
                data_bytes += b.len() + 1;
            }
            let ok = if p2s {
                b.len() <= 201 || data
            } else {
                is_p2pkh(&b)
                    || crate::btcscript::is_p2sh(&b)
                    || is_p2pk(&b)
                    || data
                    || is_standard_multisig(&b)
                    || is_p2sh32(&b)
            };
            if !ok {
                return Err("standard: output".into());
            }
            if !data {
                let encoded =
                    8 + crate::btcvarint::BtcVarInt(o.script.len() as u64).len() + o.script.len();
                if (o.amount as u128) < 3 * (encoded as u128 + 148) {
                    return Err("standard: dust".into());
                }
            }
        }
        if data_bytes > 223 {
            return Err("standard: data carrier bytes".into());
        }
        let max_unlocking = if p2s { 10_000 } else { 1650 };
        for i in raw.inputs {
            if i.script_sig.len() > max_unlocking || !libauth_is_push_only(i.script_sig) {
                return Err("standard: unlocking bytecode".into());
            }
        }
    }
    let max_commitment = if vm == Vm::Bch2026 { 128 } else { 40 };
    verify_tokens(raw, prevouts, max_commitment)
}

/// Verifies a VMB test's transaction in standard or non-standard mode: the
/// transaction rules, then every input in the VM.
///
/// Returns each input's metrics as Bitcoin Cash Node's test data records
/// them: `[input, composite operation cost, its limit, hash digest
/// iterations, their limit, SigChecks, their limit]`, limits `null` when not
/// enforced.
fn verify_vmb(vm: Vm, tx_hex: &str, utxos_hex: &str, standard: bool) -> Result<Value, String> {
    let tx_bytes = hex::decode(tx_hex).unwrap();
    let tx = parse_tx(&tx_bytes);
    let utxos = Reader(&hex::decode(utxos_hex).unwrap()).outputs();
    with_tx(&tx, &utxos, |raw, prevouts| {
        verify_tx_rules(vm, raw, prevouts, tx_bytes.len(), standard)
            .map_err(|e| format!("tx rules: {e}"))?;
        let flags = vm.flags(standard);
        verify_bch_tx(raw, prevouts, flags).map_err(|e| e.to_string())?;
        let pre = BchPrecomputedTx::new(raw, prevouts).unwrap();
        let metrics = (0..raw.inputs.len())
            .map(|i| {
                let m = pre.verify_input(i, flags).unwrap();
                let sig_limit = (flags & SCRIPT_VERIFY_INPUT_SIGCHECKS != 0)
                    .then(|| (raw.inputs[i].script_sig.len() + 60) / 43);
                serde_json::json!([
                    i,
                    m.composite_op_cost(flags),
                    m.op_cost_limit(),
                    m.hash_digest_iterations(),
                    m.hash_iterations_limit(),
                    m.sig_checks(),
                    sig_limit
                ])
            })
            .collect();
        Ok(Value::Array(metrics))
    })
}

/// The expected outcome of a VMB test file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Expect {
    Standard,
    Nonstandard,
    Invalid,
}

#[derive(Default, Debug)]
struct Tally {
    total: usize,
    passed: usize,
    /// Rejections (in either mode) by the transaction rules rather than the
    /// VM.
    tx_rule_rejections: usize,
    /// Rejections by the VM.
    vm_rejections: usize,
    /// Accepted runs whose metrics matched Bitcoin Cash Node's.
    metrics_checked: usize,
    failures: Vec<String>,
}

/// Runs every test of a VMB file, checking the expected outcome in both
/// modes.
///
/// With `metrics` (Bitcoin Cash Node's expected metrics, keyed by pack, test
/// id and the two modes), the metrics of every accepted run are checked too.
fn run_vmb_file(
    vm: Vm,
    expect: Expect,
    json: &str,
    tally: &mut Tally,
    metrics: Option<&std::collections::HashMap<String, Value>>,
) {
    let tests: Value = serde_json::from_str(json).unwrap();
    let pack = match vm {
        Vm::Bch2023 => "2023",
        Vm::Bch2025 => "2025",
        Vm::Bch2026 => "2026",
    };
    let test_std = match expect {
        Expect::Standard => "S",
        Expect::Nonstandard => "N",
        Expect::Invalid => "I",
    };
    for t in tests.as_array().unwrap() {
        let t = t.as_array().unwrap();
        let id = t[0].as_str().unwrap();
        let desc = t[1].as_str().unwrap();
        let (tx, utxos) = (t[4].as_str().unwrap(), t[5].as_str().unwrap());
        let std = verify_vmb(vm, tx, utxos, true);
        let nonstd = verify_vmb(vm, tx, utxos, false);
        let ok = match expect {
            Expect::Standard => std.is_ok() && nonstd.is_ok(),
            Expect::Nonstandard => std.is_err() && nonstd.is_ok(),
            Expect::Invalid => std.is_err() && nonstd.is_err(),
        };
        tally.total += 1;
        let mut ok = ok;
        for (r, mode) in [(&std, "S"), (&nonstd, "N")] {
            match r {
                Err(e) if e.starts_with("tx rules") => tally.tx_rule_rejections += 1,
                Err(_) => tally.vm_rejections += 1,
                Ok(got) => {
                    let Some(metrics) = metrics else { continue };
                    let key = format!("{pack}/{id}/{test_std}/{mode}");
                    // only the runs expected to pass are recorded, and for
                    // the tests Bitcoin Cash Node runs script-only, only the
                    // input under test
                    let matches = |want: &Value| {
                        want.as_array().unwrap().iter().all(|w| {
                            let i = w[0].as_u64().unwrap() as usize;
                            got.as_array().unwrap().get(i) == Some(w)
                        })
                    };
                    match metrics.get(&key) {
                        None => {}
                        Some(want) if matches(want) => tally.metrics_checked += 1,
                        Some(want) => {
                            ok = false;
                            tally
                                .failures
                                .push(format!("{id}: {mode} metrics {got}, expected {want}"));
                        }
                    }
                }
            }
        }
        if ok {
            tally.passed += 1;
        } else {
            tally.failures.push(format!(
                "{id} ({desc}): standard {std:?}, nonstandard {nonstd:?}"
            ));
        }
    }
}

/// Every VMB file of `dir` (libauth's `src/lib/vmb-tests/generated/`
/// layout), with its VM and expected outcome.
fn vmb_files(dir: &std::path::Path) -> Vec<(Vm, Expect, std::path::PathBuf)> {
    let mut out = Vec::new();
    for (sub, vm, expect) in [
        ("bch_2023_standard", Vm::Bch2023, Expect::Standard),
        ("bch_2023_nonstandard", Vm::Bch2023, Expect::Nonstandard),
        ("bch_2023_invalid", Vm::Bch2023, Expect::Invalid),
        ("bch_2025_standard", Vm::Bch2025, Expect::Standard),
        ("bch_2025_nonstandard", Vm::Bch2025, Expect::Nonstandard),
        ("bch_2025_invalid", Vm::Bch2025, Expect::Invalid),
        ("bch_2026_standard", Vm::Bch2026, Expect::Standard),
        ("bch_2026_nonstandard", Vm::Bch2026, Expect::Nonstandard),
        ("bch_2026_invalid", Vm::Bch2026, Expect::Invalid),
    ] {
        let Ok(entries) = std::fs::read_dir(dir.join(sub)) else {
            continue;
        };
        let mut files: Vec<_> = entries
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_str().unwrap().ends_with(".vmb_tests.json"))
            .collect();
        files.sort();
        out.extend(files.into_iter().map(|p| (vm, expect, p)));
    }
    out
}

/// Bitcoin Cash Node's expected metrics, keyed `pack/id/test mode/run mode`.
fn load_metrics(json: &str) -> std::collections::HashMap<String, Value> {
    let all: Value = serde_json::from_str(json).unwrap();
    all.as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let key = (0..4)
                .map(|i| e[i].as_str().unwrap())
                .collect::<Vec<_>>()
                .join("/");
            (key, e[4].clone())
        })
        .collect()
}

/// The full VMB suite, from a checkout of libauth's generated test vectors
/// (too large for this repository: hundreds of megabytes). Set
/// `BCH_VMB_DIR` to the `generated` directory, optionally `BCH_VMB_FILTER`
/// to a substring of the paths to run, and `BCH_VMB_METRICS` to Bitcoin Cash
/// Node's `src/test/data/libauth_expected_test_metrics.json` (at commit
/// 30f467a6c3d27d1c1034db583e17515bda284ccf) to check the SigChecks,
/// operation cost and hash iterations of every accepted run against it.
#[test]
#[ignore = "needs BCH_VMB_DIR, the full libauth VMB test suite"]
fn vmb_full_suite() {
    let dir =
        std::env::var("BCH_VMB_DIR").expect("set BCH_VMB_DIR to libauth's generated directory");
    let filter = std::env::var("BCH_VMB_FILTER").unwrap_or_default();
    let metrics = std::env::var("BCH_VMB_METRICS")
        .ok()
        .map(|path| load_metrics(&std::fs::read_to_string(path).unwrap()));
    let mut grand = Tally::default();
    let mut per_dir: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
    for (vm, expect, path) in vmb_files(std::path::Path::new(&dir)) {
        if !path.to_str().unwrap().contains(&filter) {
            continue;
        }
        let json = std::fs::read_to_string(&path).unwrap();
        let mut tally = Tally::default();
        run_vmb_file(vm, expect, &json, &mut tally, metrics.as_ref());
        let sub = path
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let e = per_dir.entry(sub).or_default();
        e.0 += tally.passed;
        e.1 += tally.total;
        println!("{}: {}/{}", path.display(), tally.passed, tally.total);
        for f in &tally.failures {
            println!("  FAIL {f}");
        }
        grand.total += tally.total;
        grand.passed += tally.passed;
        grand.tx_rule_rejections += tally.tx_rule_rejections;
        grand.vm_rejections += tally.vm_rejections;
        grand.metrics_checked += tally.metrics_checked;
    }
    println!(
        "metrics matching Bitcoin Cash Node's: {}",
        grand.metrics_checked
    );
    println!(
        "rejections: {} by the VM, {} by the transaction rules",
        grand.vm_rejections, grand.tx_rule_rejections
    );
    for (sub, (p, t)) in &per_dir {
        println!("{sub}: {p}/{t}");
    }
    println!("total: {}/{}", grand.passed, grand.total);
    assert!(grand.total > 0, "no BCH cases matched in {dir}");
    assert_eq!(grand.passed, grand.total);
}

/// The sample of the VMB suite in `testdata/bch_vmb/`.
#[test]
fn vmb_sample() {
    let files: [(Vm, Expect, &str); 6] = [
        (
            Vm::Bch2025,
            Expect::Standard,
            include_str!("../../testdata/bch_vmb/bch_2025_standard.json"),
        ),
        (
            Vm::Bch2025,
            Expect::Nonstandard,
            include_str!("../../testdata/bch_vmb/bch_2025_nonstandard.json"),
        ),
        (
            Vm::Bch2025,
            Expect::Invalid,
            include_str!("../../testdata/bch_vmb/bch_2025_invalid.json"),
        ),
        (
            Vm::Bch2026,
            Expect::Standard,
            include_str!("../../testdata/bch_vmb/bch_2026_standard.json"),
        ),
        (
            Vm::Bch2026,
            Expect::Nonstandard,
            include_str!("../../testdata/bch_vmb/bch_2026_nonstandard.json"),
        ),
        (
            Vm::Bch2026,
            Expect::Invalid,
            include_str!("../../testdata/bch_vmb/bch_2026_invalid.json"),
        ),
    ];
    let metrics = load_metrics(include_str!("../../testdata/bch_vmb/metrics.json"));
    let mut tally = Tally::default();
    for (vm, expect, json) in files {
        run_vmb_file(vm, expect, json, &mut tally, Some(&metrics));
    }
    assert_eq!(tally.total, 521);
    assert_eq!(tally.metrics_checked, 286);
    assert!(tally.failures.is_empty(), "{:#?}", tally.failures);
    // most rejections are the VM's
    assert!(
        tally.vm_rejections > 2 * tally.tx_rule_rejections,
        "{tally:?}"
    );
}

/// The Schnorr test vectors of Bitcoin Cash Node's libsecp256k1
/// (`src/secp256k1/src/modules/schnorr/tests_impl.h`,
/// `run_schnorr_compact_test`, at commit
/// 30f467a6c3d27d1c1034db583e17515bda284ccf): public key, message, signature
/// and whether it verifies. The VMB suite has no signature whose R has a
/// non-residue y (vector 6).
const SCHNORR_VECTORS: [(&str, &str, &str, bool); 13] = [
    // 1
    (
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "787a848e71043d280c50470e8e1532b2dd5d20ee912a45dbdd2bd1dfbf187ef67031a98831859dc34dffeedda86831842ccd0079e1f92af177f7f22cc1dced05",
        true,
    ),
    // 2
    (
        "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        "2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
        true,
    ),
    // 3
    (
        "03fac2114c2fbb091527eb7c64ecb11f8021cb45e8e7809d3c0938e4b8c0e5f84b",
        "5e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
        "00da9b08172a9b6f0466a2defd817f2d7ab437e0d253cb5395a963866b3574be00880371d01766935b92d2ab4cd5c8a2a5837ec57fed7660773a05f0de142380",
        true,
    ),
    // 4
    (
        "03defdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34",
        "4df3c3f68fcc83b27e9d42c90431a72499f17875c81a599b566c9889b9696703",
        "00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c6302a8dc32e64e86a333f20ef56eac9ba30b7246d6d25e22adb8c6be1aeb08d49d",
        true,
    ),
    // 4b
    (
        "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "52818579aca59767e3291d91b76b637bef062083284992f2d95f564ca6cb4e3530b1da849c8e8304adc0cfe870660334b3cfc18e825ef1db34cfae3dfc5d8187",
        true,
    ),
    // 6: R.y is not a quadratic residue
    (
        "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        "2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1dfa16aee06609280a19b67a24e1977e4697712b5fd2943914ecd5f730901b4ab7",
        false,
    ),
    // 7: negated message hash, R.x mismatch
    (
        "03fac2114c2fbb091527eb7c64ecb11f8021cb45e8e7809d3c0938e4b8c0e5f84b",
        "5e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
        "00da9b08172a9b6f0466a2defd817f2d7ab437e0d253cb5395a963866b3574bed092f9d860f1776a1f7412ad8a1eb50daccc222bc8c0e26b2056df2f273efdec",
        false,
    ),
    // 8: negated s, R.x mismatch
    (
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "787a848e71043d280c50470e8e1532b2dd5d20ee912a45dbdd2bd1dfbf187ef68fce5677ce7a623cb20011225797ce7a8de1dc6ccd4f754a47da6c600e59543c",
        false,
    ),
    // 9: negated P, R.x mismatch
    (
        "03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        "2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
        false,
    ),
    // 10: s * G = e * P, R = 0
    (
        "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        "2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d8c3428869a663ed1e954705b020cbb3e7bb6ac31965b9ea4c73e227b17c5af5a",
        false,
    ),
    // 11: R.x not on the curve, R.x mismatch
    (
        "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        "4a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
        false,
    ),
    // 12: r = p
    (
        "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc2f1e51a22ccec35599b8f266912281f8365ffc2d035a230434a1a64dc59f7013fd",
        false,
    ),
    // 13: s = n
    (
        "02dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
        "2a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1dfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        false,
    ),
];

#[test]
fn schnorr_vectors() {
    for (i, (pk, msg, sig, valid)) in SCHNORR_VECTORS.iter().enumerate() {
        let pk = hex::decode(pk).unwrap();
        let msg: [u8; 32] = hex::decode(msg).unwrap().try_into().unwrap();
        let sig: [u8; 64] = hex::decode(sig).unwrap().try_into().unwrap();
        assert_eq!(verify_bch_schnorr(&pk, &msg, &sig), *valid, "vector {i}");
    }
}
