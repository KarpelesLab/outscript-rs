//! The script engine against rusty-kaspa's script vectors:
//! `crypto/txscript/test-data/script_tests.json` (commit
//! `eb30fc43b56c33662c45cd3d1ee69c35fc652690`, fetched raw from GitHub into
//! `testdata/kaspa_script_tests.json`; derived from Bitcoin Core's, MIT),
//! run as its `bitcoind_tests::test_bitcoind_tests` runs them in
//! `crypto/txscript/src/lib.rs`; and the mainnet transactions of
//! `testdata/kaspa_mainnet*.json` through the full engine.

use super::txscript::opcodes::{self, opcode_name};
use super::txscript::{
    EngineOptions, MAX_SCRIPT_ELEMENT_SIZE, MAX_SCRIPTS_SIZE, ScriptError, SeqCommitAccessor,
};
use super::*;
use std::vec::Vec;

/// `ScriptBuilder` failures the runner tells apart.
#[derive(Debug)]
enum BuildError {
    ElementTooBig,
    Other,
}

/// `ScriptBuilder::add_data`: the canonical push of `data`.
fn add_data(script: &mut Vec<u8>, data: &[u8]) -> Result<(), BuildError> {
    let n = data.len();
    let size = match data {
        [] | [1..=16] | [0x81] => 1,
        _ => {
            n + match n {
                0..=75 => 1,
                76..=255 => 2,
                256..=65535 => 3,
                _ => 5,
            }
        }
    };
    if script.len() + size > MAX_SCRIPTS_SIZE {
        return Err(BuildError::Other);
    }
    if n > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(BuildError::ElementTooBig);
    }
    match data {
        [] => script.push(opcodes::OP_0),
        [v @ 1..=16] => script.push(opcodes::OP_1 - 1 + v),
        [0x81] => script.push(opcodes::OP_1NEGATE),
        _ => {
            match n {
                0..=75 => script.push(n as u8),
                76..=255 => script.extend_from_slice(&[opcodes::OP_PUSHDATA1, n as u8]),
                256..=65535 => {
                    script.push(opcodes::OP_PUSHDATA2);
                    script.extend_from_slice(&(n as u16).to_le_bytes());
                }
                _ => {
                    script.push(opcodes::OP_PUSHDATA4);
                    script.extend_from_slice(&(n as u32).to_le_bytes());
                }
            }
            script.extend_from_slice(data);
        }
    }
    Ok(())
}

/// `serialize_i64` without a size limit (`ScriptBuilder::add_i64` and
/// `add_i64_min`).
fn num_bytes(v: i64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut m = v.unsigned_abs();
    while m != 0 {
        out.push(m as u8);
        m >>= 8;
    }
    if out.last().is_some_and(|b| b & 0x80 != 0) {
        out.push(0);
    }
    if v < 0 {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

/// `opcodes::parse_short_form`: numbers, `0x` raw hex, `'text'` pushes and
/// opcode names (with or without `OP_`).
fn parse_short_form(s: &str) -> Result<Vec<u8>, BuildError> {
    let mut script = Vec::new();
    for line in s.lines() {
        let line = line.split('#').next().unwrap_or_default();
        for token in line.split_whitespace() {
            if let Ok(v) = token.parse::<i64>() {
                match v {
                    0 => script.push(opcodes::OP_0),
                    -1 | 1..=16 => script.push((i64::from(opcodes::OP_1) - 1 + v) as u8),
                    _ => add_data(&mut script, &num_bytes(v))?,
                }
            } else if let Some(Ok(raw)) = token.strip_prefix("0x").map(hex::decode) {
                script.extend_from_slice(&raw);
            } else if token.len() >= 2 && token.starts_with('\'') && token.ends_with('\'') {
                add_data(&mut script, &token.as_bytes()[1..token.len() - 1])?;
            } else {
                let t = token.replace('_', "").to_uppercase();
                let op = (0..=255u8)
                    .find(|&op| {
                        let name = opcode_name(op);
                        let short = name == "OpFalse"
                            || name == "OpTrue"
                            || (op != 0 && !(opcodes::OP_1..=opcodes::OP_16).contains(&op));
                        t == name.to_uppercase() || (short && t == name[2..].to_uppercase())
                    })
                    .unwrap_or_else(|| panic!("cannot parse {token}"));
                script.push(op);
            }
        }
    }
    Ok(script)
}

/// The names `bitcoind_tests::result_name` gives a result.
fn result_names(r: &Result<(), Result<ScriptError, BuildError>>) -> &'static [&'static str] {
    use ScriptError::*;
    match r {
        Ok(()) => &["OK"],
        Err(Err(BuildError::ElementTooBig)) => &["PUSH_SIZE"],
        Err(Err(BuildError::Other)) => &[],
        Err(Ok(e)) => match e {
            NumberTooBig | NumberTooLong => &["UNKNOWN_ERROR"],
            PubKeyFormat => &["PUBKEYFORMAT"],
            EvalFalse => &["EVAL_FALSE"],
            EmptyStack => &[
                "EMPTY_STACK",
                "EVAL_FALSE",
                "UNBALANCED_CONDITIONAL",
                "INVALID_ALTSTACK_OPERATION",
            ],
            NullFail => &["NULLFAIL"],
            InvalidSigHashType(_) => &["SIG_HASHTYPE"],
            SignatureScriptNotPushOnly => &["SIG_PUSHONLY"],
            CleanStack(_) => &["CLEANSTACK"],
            OpcodeReserved(_) | MalformedPush { .. } | InvalidOpcode(_) => &["BAD_OPCODE"],
            UnbalancedConditional | InvalidState("condition stack empty") => {
                &["UNBALANCED_CONDITIONAL"]
            }
            EarlyReturn => &["OP_RETURN"],
            VerifyError => &["VERIFY", "EQUALVERIFY"],
            InvalidStackOperation { .. } => {
                &["INVALID_STACK_OPERATION", "INVALID_ALTSTACK_OPERATION"]
            }
            InvalidState("pick at an invalid location" | "roll at an invalid location") => {
                &["INVALID_STACK_OPERATION"]
            }
            OutOfBoundsSubstring { .. } | InvalidIndex(_) => &["UNKNOWN_ERROR"],
            OpcodeDisabled(_) => &["DISABLED_OPCODE"],
            ElementTooBig(_) => &["PUSH_SIZE"],
            TooManyOperations => &["OP_COUNT"],
            StackSizeExceeded(_) => &["STACK_SIZE"],
            InvalidPubKeyCount => &["PUBKEY_COUNT"],
            InvalidSignatureCount => &["SIG_COUNT"],
            NotMinimalData => &["MINIMALDATA", "UNKNOWN_ERROR"],
            UnsatisfiedLockTime => &["UNSATISFIED_LOCKTIME"],
            InvalidState("expected boolean") => &["MINIMALIF"],
            InvalidState(_) => &["UNKNOWN_ERROR"],
            ScriptSize(_) => &["SCRIPT_SIZE"],
            Covenants(_) => &["UNKNOWN_ERROR"],
            InvalidSignature => &["INVALID_SIG"],
            InvalidPubkey => &["PUBKEYFORMAT"],
            _ => &[],
        },
    }
}

/// The test's `MockSeqCommitAccessor`: the block `input_block` padded with
/// `f` is a chain ancestor committing to `output_root_hash` padded alike.
struct MockSeqCommit;

fn padded(s: &[u8]) -> [u8; 32] {
    let mut b = [b'f'; 32];
    b[..s.len()].copy_from_slice(s);
    b
}

impl SeqCommitAccessor for MockSeqCommit {
    fn is_chain_ancestor_from_pov(&self, block_hash: &Hash) -> Option<bool> {
        (*block_hash == padded(b"input_block")).then_some(true)
    }
    fn seq_commitment_within_depth(&self, block_hash: &Hash) -> Option<Hash> {
        (*block_hash == padded(b"input_block")).then(|| padded(b"output_root_hash"))
    }
}

/// `run_test`: a version 1 coinbase-like transaction pays the script public
/// key, and a version 1 transaction spends it with the signature script.
fn run_row(sig: &str, spk: &str) -> Result<(), Result<ScriptError, BuildError>> {
    let sig = parse_short_form(sig).map_err(Err)?;
    let spk = parse_short_form(spk).map_err(Err)?;
    let coinbase_in = [TxInputRef::new(
        Outpoint::new([0; 32], 0xffff_ffff),
        &[0, 0],
        MAX_SEQUENCE,
        20,
    )];
    let coinbase_out = [TxOutputRef::new(0, 0, &spk)];
    let coinbase = TxRef::new(1, &coinbase_in, &coinbase_out);
    let inputs = [TxInputRef::new(
        Outpoint::new(coinbase.id(), 0),
        &sig,
        MAX_SEQUENCE,
        20,
    )];
    let outputs = [TxOutputRef::new(0, 0, &[])];
    let tx = TxRef::new(1, &inputs, &outputs);
    let utxos = [SpentOutput::new(0, 0, &spk).with_coinbase(true)];
    let options = EngineOptions::new()
        .with_script_units_limit(u64::MAX)
        .with_seq_commit_accessor(&MockSeqCommit);
    tx.execute_input(0, &utxos, &options, &mut SigHashReusedValues::new())
        .map(|_| ())
        .map_err(Ok)
}

/// Every row of `script_tests.json` (rusty-kaspa's
/// `test_bitcoind_tests`): the result must be one the expected name stands
/// for.
#[test]
fn rusty_kaspa_script_tests() {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../testdata/kaspa_script_tests.json")).unwrap();
    let (mut pass, mut unsupported, mut fail) = (0, 0, Vec::new());
    for row in &rows {
        let row: Vec<&str> = row
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        if row.len() < 4 {
            continue; // a comment
        }
        let r = run_row(row[0], row[1]);
        if result_names(&r).contains(&row[3]) {
            pass += 1;
        } else if !cfg!(feature = "alloc") && matches!(r, Err(Ok(ScriptError::Unsupported(_)))) {
            // a large computed element, which needs the heap
            unsupported += 1;
        } else {
            fail.push(std::format!("{row:?}: {r:?}"));
        }
    }
    std::println!(
        "script_tests.json: {pass} passed, {unsupported} unsupported, {} failed",
        fail.len()
    );
    assert!(
        fail.is_empty(),
        "{} failures:\n{}",
        fail.len(),
        fail.join("\n")
    );
    assert_eq!(pass + unsupported, 955);
    // without alloc, only the one row building a 1 MB element by OP_CAT
    assert_eq!(unsupported, if cfg!(feature = "alloc") { 0 } else { 1 });
}

/// Every input of the mainnet transactions (P2PK and P2SH 2-of-4
/// multisig) through the full engine with all spent outputs, under the
/// script units each input commits to.
#[test]
fn mainnet_through_engine() {
    let z = |v: &serde_json::Value| v.as_u64().unwrap_or(0);
    let h = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    let mut checked = 0;
    for file in [
        include_str!("../../testdata/kaspa_mainnet.json"),
        include_str!("../../testdata/kaspa_mainnet_p2sh.json"),
    ] {
        let v: serde_json::Value = serde_json::from_str(file).unwrap();
        for t in v["transactions"].as_array().unwrap() {
            let r = &t["rpc"];
            let ins = r["inputs"].as_array().unwrap();
            let sigs: Vec<Vec<u8>> = ins.iter().map(|i| h(&i["signatureScript"])).collect();
            let inputs: Vec<TxInputRef<'_>> = ins
                .iter()
                .zip(&sigs)
                .map(|(i, s)| {
                    let op = &i["previousOutpoint"];
                    let txid: [u8; 32] = h(&op["transactionId"]).try_into().unwrap();
                    TxInputRef::new(
                        Outpoint::new(txid, z(&op["index"]) as u32),
                        s,
                        z(&i["sequence"]),
                        z(&i["sigOpCount"]) as u8,
                    )
                    .with_compute_budget(z(&i["computeBudget"]) as u16)
                })
                .collect();
            let outs: Vec<(u64, u16, Vec<u8>)> = r["outputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| {
                    let spk = &o["scriptPublicKey"];
                    (
                        z(&o["amount"]),
                        z(&spk["version"]) as u16,
                        h(&spk["scriptPublicKey"]),
                    )
                })
                .collect();
            let outputs: Vec<TxOutputRef<'_>> = outs
                .iter()
                .map(|(a, ver, s)| TxOutputRef::new(*a, *ver, s))
                .collect();
            let mut tx = TxRef::new(z(&r["version"]) as u16, &inputs, &outputs);
            tx.lock_time = z(&r["lockTime"]);
            tx.subnetwork_id = h(&r["subnetworkId"]).try_into().unwrap();
            tx.gas = z(&r["gas"]);
            let payload = r["payload"].as_str().map(|p| hex::decode(p).unwrap());
            tx.payload = payload.as_deref().unwrap_or_default();
            assert_eq!(
                hex::encode(tx.id()),
                r["verboseData"]["transactionId"].as_str().unwrap()
            );
            let spks: Vec<(u64, Vec<u8>)> = t["utxos"]
                .as_array()
                .unwrap()
                .iter()
                .map(|u| (z(&u["amount"]), h(&u["script_public_key"])))
                .collect();
            let utxos: Vec<SpentOutput<'_>> = spks
                .iter()
                .map(|(a, s)| SpentOutput::new(*a, 0, s))
                .collect();
            let options = EngineOptions::new();
            let mut reused = SigHashReusedValues::new();
            for i in 0..inputs.len() {
                let run = tx.execute_input(i, &utxos, &options, &mut reused).unwrap();
                // P2PK checks one signature; the 2-of-4 multisigs check
                // until two keys have matched
                assert!(run.used_sig_ops >= 1, "{i}");
                assert!(
                    run.used_script_units
                        <= txscript::allowed_script_units(
                            tx.version,
                            inputs[i].sig_op_count,
                            inputs[i].compute_budget
                        )
                );
                // a changed amount breaks the signature
                let mut wrong = utxos.clone();
                wrong[i].amount += 1;
                let e = tx
                    .execute_input(i, &wrong, &options, &mut SigHashReusedValues::new())
                    .unwrap_err();
                assert!(
                    matches!(e, ScriptError::EvalFalse | ScriptError::NullFail),
                    "{e:?}"
                );
                checked += 1;
            }
            tx.verify_inputs(&utxos, &options).unwrap();
        }
    }
    std::println!("mainnet inputs through the engine: {checked}");
    assert_eq!(checked, 31 + 3);
}

// ---------------------------------------------------------------------------
// rusty-kaspa's opcode and engine unit tests (same commit):
// `crypto/txscript/src/opcodes/mod.rs` (`covenants` and `kip10` tests) and
// `crypto/txscript/src/lib.rs`
// ---------------------------------------------------------------------------

/// A `ScriptBuilder`.
#[derive(Default)]
struct Sb(Vec<u8>);

impl Sb {
    fn op(mut self, op: u8) -> Self {
        self.0.push(op);
        self
    }
    fn i(mut self, v: i64) -> Self {
        match v {
            0 => self.0.push(opcodes::OP_0),
            -1 | 1..=16 => self.0.push((i64::from(opcodes::OP_1) - 1 + v) as u8),
            _ => add_data(&mut self.0, &num_bytes(v)).unwrap(),
        }
        self
    }
    fn data(mut self, d: &[u8]) -> Self {
        add_data(&mut self.0, d).unwrap();
        self
    }
}

/// `script`: an `OP_DROP` (of the signature script's push) then `f`.
fn script(f: impl FnOnce(Sb) -> Sb) -> Vec<u8> {
    f(Sb::default().op(opcodes::OP_DROP)).0
}

/// The `Hash::from_u64_word` of the tests.
fn word(w: u64) -> Hash {
    let mut h = [0; 32];
    h[24..].copy_from_slice(&w.to_le_bytes());
    h
}

/// Amount, script, DAA score, coinbase, covenant id.
type TestUtxo = (u64, Vec<u8>, u64, bool, Option<Hash>);

struct TestTx {
    version: u16,
    lock_time: u64,
    subnetwork_id: SubnetworkId,
    gas: u64,
    payload: Vec<u8>,
    inputs: Vec<(Outpoint, Vec<u8>, u64)>,
    outputs: Vec<(u64, Vec<u8>, Option<CovenantBinding>)>,
    utxos: Vec<TestUtxo>,
}

impl TestTx {
    /// `run_script`: input `idx` spends `spk` (under no script unit limit).
    fn run(&self, idx: usize, spk: &[u8]) -> Result<ScriptRun, ScriptError> {
        let inputs: Vec<TxInputRef<'_>> = self
            .inputs
            .iter()
            .map(|(o, s, q)| TxInputRef::new(*o, s, *q, 0))
            .collect();
        let outputs: Vec<TxOutputRef<'_>> = self
            .outputs
            .iter()
            .map(|(v, s, c)| {
                let o = TxOutputRef::new(*v, 0, s);
                match c {
                    Some(c) => o.with_covenant(*c),
                    None => o,
                }
            })
            .collect();
        let mut tx = TxRef::new(self.version, &inputs, &outputs);
        tx.lock_time = self.lock_time;
        tx.subnetwork_id = self.subnetwork_id;
        tx.gas = self.gas;
        tx.payload = &self.payload;
        let utxos: Vec<SpentOutput<'_>> = self
            .utxos
            .iter()
            .enumerate()
            .map(|(i, (a, s, daa, cb, cov))| {
                let s = SpentOutput::new(*a, 0, if i == idx { spk } else { s })
                    .with_block_daa_score(*daa)
                    .with_coinbase(*cb);
                match cov {
                    Some(c) => s.with_covenant_id(*c),
                    None => s,
                }
            })
            .collect();
        let options = EngineOptions::new().with_script_units_limit(u64::MAX);
        tx.execute_input(idx, &utxos, &options, &mut SigHashReusedValues::new())
    }
}

use super::txscript::ScriptRun;

/// `base_transaction`.
fn base_transaction(payload_len: usize) -> TestTx {
    TestTx {
        version: 5,
        lock_time: 123,
        subnetwork_id: [9; 20],
        gas: 777,
        payload: (0..payload_len).map(|i| i as u8).collect(),
        inputs: std::vec![
            (
                Outpoint::new([0; 32], 0),
                Sb::default().data(&[0xaa, 0xbb, 0xcc]).0,
                0x1122334455667788
            ),
            (
                Outpoint::new([0; 32], 1),
                Sb::default().data(&[0x11]).0,
                0x0fedcba987654321
            ),
        ],
        outputs: std::vec![
            (11, std::vec![0x51, 0x52, 0x53], None),
            (22, std::vec![0x54, 0x55], None)
        ],
        utxos: std::vec![
            (1000, std::vec![0x51, 0x51], 0, true, None),
            (2000, std::vec![0x52, 0x53], 0, false, None),
        ],
    }
}

/// `create_transaction_with_covenant`.
fn transaction_with_covenant() -> TestTx {
    let b = |input, w| Some(CovenantBinding::new(input, word(w)));
    TestTx {
        version: 5,
        lock_time: 0,
        subnetwork_id: [9; 20],
        gas: 0,
        payload: std::vec![],
        inputs: (0..5)
            .map(|i| (Outpoint::new([0; 32], i), std::vec![0x51], 0))
            .collect(),
        outputs: std::vec![
            (11, std::vec![0x51], b(0, 1)),
            (22, std::vec![0x51], b(3, 1)),
            (33, std::vec![0x51], b(1, 2)),
            (44, std::vec![0x51], None),
            (55, std::vec![0x51], b(3, 1)),
            (66, std::vec![0x51], b(4, 2)),
        ],
        utxos: [1, 2, 1, 1, 2]
            .iter()
            .map(|&w| (1000, std::vec![0x51], 0, false, Some(word(w))))
            .collect(),
    }
}

#[test]
fn rusty_kaspa_tx_level_introspection() {
    use opcodes::*;
    let tx = base_transaction(100);
    let large = base_transaction(600);
    let ok = |s: Vec<u8>| tx.run(0, &s).unwrap();
    ok(script(|s| s.op(OP_TXVERSION).i(5).op(OP_EQUAL)));
    ok(script(|s| s.op(OP_TXLOCKTIME).i(123).op(OP_EQUAL)));
    ok(script(|s| s.op(OP_TXSUBNETID).data(&[9; 20]).op(OP_EQUAL)));
    ok(script(|s| s.op(OP_TXGAS).i(777).op(OP_EQUAL)));
    ok(script(|s| s.op(OP_TXPAYLOADLEN).i(100).op(OP_EQUAL)));
    let p = tx.payload.clone();
    ok(script(|s| {
        s.i(0)
            .op(OP_TXPAYLOADLEN)
            .op(OP_TXPAYLOADSUBSTR)
            .data(&p)
            .op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(1)
            .i(4)
            .op(OP_TXPAYLOADSUBSTR)
            .data(&p[1..4])
            .op(OP_EQUAL)
    }));
    let e = large.run(0, &script(|s| s.i(1000).i(1002).op(OP_TXPAYLOADSUBSTR)));
    assert!(
        matches!(e, Err(ScriptError::OutOfBoundsSubstring { .. })),
        "{e:?}"
    );
    let big = MAX_SCRIPT_ELEMENT_SIZE as i64 + 1;
    let e = large.run(0, &script(|s| s.i(0).i(big).op(OP_TXPAYLOADSUBSTR)));
    assert!(matches!(e, Err(ScriptError::ElementTooBig(_))), "{e:?}");
}

#[test]
fn rusty_kaspa_input_output_introspection() {
    use opcodes::*;
    let tx = base_transaction(40);
    let ok = |s: Vec<u8>| tx.run(0, &s).unwrap();
    // the introspection form of a script public key: version (big-endian)
    // then script
    let in_spk_1 = [0, 0, 0x52, 0x53];
    let out_spk_0 = [0, 0, 0x51, 0x52, 0x53];
    let sig0 = tx.inputs[0].1.clone();
    ok(script(|s| s.i(1).op(OP_TXINPUTSPKLEN).i(4).op(OP_EQUAL)));
    ok(script(|s| {
        s.i(1)
            .i(0)
            .i(1)
            .op(OP_TXINPUTSPKLEN)
            .op(OP_TXINPUTSPKSUBSTR)
            .data(&in_spk_1)
            .op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(1)
            .i(1)
            .i(1)
            .op(OP_TXINPUTSPKLEN)
            .op(OP_TXINPUTSPKSUBSTR)
            .data(&in_spk_1[1..])
            .op(OP_EQUAL)
    }));
    let e = tx.run(0, &script(|s| s.i(1).i(100).i(101).op(OP_TXINPUTSPKSUBSTR)));
    assert!(
        matches!(e, Err(ScriptError::OutOfBoundsSubstring { .. })),
        "{e:?}"
    );
    ok(script(|s| s.i(0).op(OP_TXOUTPUTSPKLEN).i(5).op(OP_EQUAL)));
    ok(script(|s| {
        s.i(0)
            .i(0)
            .i(0)
            .op(OP_TXOUTPUTSPKLEN)
            .op(OP_TXOUTPUTSPKSUBSTR)
            .data(&out_spk_0)
            .op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(0)
            .i(1)
            .i(3)
            .op(OP_TXOUTPUTSPKSUBSTR)
            .data(&out_spk_0[1..3])
            .op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(0)
            .op(OP_TXINPUTSCRIPTSIGLEN)
            .i(sig0.len() as i64)
            .op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(0)
            .i(0)
            .i(0)
            .op(OP_TXINPUTSCRIPTSIGLEN)
            .op(OP_TXINPUTSCRIPTSIGSUBSTR)
            .data(&sig0)
            .op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(0)
            .i(1)
            .i(3)
            .op(OP_TXINPUTSCRIPTSIGSUBSTR)
            .data(&sig0[1..3])
            .op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(1).op(OP_OUTPOINTTXID).data(&[0; 32]).op(OP_EQUAL)
    }));
    ok(script(|s| s.i(1).op(OP_OUTPOINTINDEX).i(1).op(OP_EQUAL)));
    let seq = 0x1122334455667788u64.to_le_bytes();
    ok(script(|s| s.i(0).op(OP_TXINPUTSEQ).data(&seq).op(OP_EQUAL)));
    ok(script(|s| {
        s.i(0).op(OP_TXINPUTISCOINBASE).i(1).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(1).op(OP_TXINPUTISCOINBASE).i(0).op(OP_EQUAL)
    }));
    // the full spent and created script public keys, and amounts
    ok(script(|s| {
        s.i(1).op(OP_TXINPUTSPK).data(&in_spk_1).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(0).op(OP_TXOUTPUTSPK).data(&out_spk_0).op(OP_EQUAL)
    }));
    ok(script(|s| s.i(1).op(OP_TXINPUTAMOUNT).i(2000).op(OP_EQUAL)));
    ok(script(|s| s.i(1).op(OP_TXOUTPUTAMOUNT).i(22).op(OP_EQUAL)));
    ok(script(|s| s.op(OP_TXINPUTCOUNT).i(2).op(OP_EQUAL)));
    ok(script(|s| s.op(OP_TXOUTPUTCOUNT).i(2).op(OP_EQUAL)));
    ok(script(|s| s.op(OP_TXINPUTINDEX).i(0).op(OP_EQUAL)));
    // `error_paths_for_indices_and_sizes`
    let tx = base_transaction(600);
    let e = tx.run(0, &script(|s| s.i(5).op(OP_TXINPUTSPKLEN)));
    assert!(matches!(e, Err(ScriptError::InvalidInputIndex(5))), "{e:?}");
    let e = tx.run(0, &script(|s| s.i(9).op(OP_TXOUTPUTSPKLEN)));
    assert!(
        matches!(e, Err(ScriptError::InvalidOutputIndex(9))),
        "{e:?}"
    );
    let e = tx.run(0, &script(|s| s.i(-1).op(OP_TXINPUTAMOUNT)));
    assert!(
        matches!(e, Err(ScriptError::InvalidInputIndex(-1))),
        "{e:?}"
    );
}

#[test]
fn rusty_kaspa_covenant_opcodes() {
    use opcodes::*;
    let tx = transaction_with_covenant();
    let ok = |s: Vec<u8>| tx.run(0, &s).unwrap();
    // `cov_output_count`
    for (input, count) in [(0, 1), (1, 1), (2, 0), (3, 2), (4, 1)] {
        ok(script(|s| {
            s.i(input).op(OP_AUTHOUTPUTCOUNT).i(count).op(OP_EQUAL)
        }));
    }
    let e = tx.run(0, &script(|s| s.i(7).op(OP_AUTHOUTPUTCOUNT)));
    assert_eq!(e, Err(ScriptError::InvalidInputIndex(7)));
    // `auth_output_idx`
    for (input, k, out) in [(0, 0, 0), (1, 0, 2), (3, 0, 1), (3, 1, 4), (4, 0, 5)] {
        ok(script(|s| {
            s.i(input).i(k).op(OP_AUTHOUTPUTIDX).i(out).op(OP_EQUAL)
        }));
    }
    let e = tx.run(0, &script(|s| s.i(0).i(2).op(OP_AUTHOUTPUTIDX)));
    assert_eq!(
        e,
        Err(ScriptError::Covenants(
            txscript::CovenantError::InvalidAuthCovOutIndex {
                k: 2,
                input: 0,
                count: 1
            }
        ))
    );
    // `covenant_id_opcodes`
    let (c1, c2, c3) = (word(1), word(2), word(3));
    ok(script(|s| {
        s.i(0).op(OP_INPUTCOVENANTID).data(&c1).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(1).op(OP_INPUTCOVENANTID).data(&c2).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(3).op(OP_INPUTCOVENANTID).data(&c1).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(0).op(OP_OUTPUTCOVENANTID).data(&c1).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(2).op(OP_OUTPUTCOVENANTID).data(&c2).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(0).op(OP_OUTPUTAUTHORIZINGINPUT).i(0).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.i(1).op(OP_OUTPUTAUTHORIZINGINPUT).i(3).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.data(&c1).op(OP_COVINPUTCOUNT).i(3).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.data(&c2).op(OP_COVINPUTCOUNT).i(2).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.data(&c3).op(OP_COVINPUTCOUNT).i(0).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.data(&c1).i(0).op(OP_COVINPUTIDX).i(0).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.data(&c1).i(2).op(OP_COVINPUTIDX).i(3).op(OP_EQUAL)
    }));
    let e = tx.run(0, &script(|s| s.data(&c1).i(3).op(OP_COVINPUTIDX)));
    assert!(
        matches!(
            e,
            Err(ScriptError::Covenants(
                txscript::CovenantError::InvalidCovInIndex(_)
            ))
        ),
        "{e:?}"
    );
    ok(script(|s| {
        s.data(&c1).op(OP_COVOUTPUTCOUNT).i(3).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.data(&c2).op(OP_COVOUTPUTCOUNT).i(2).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.data(&c3).op(OP_COVOUTPUTCOUNT).i(0).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.data(&c1).i(0).op(OP_COVOUTPUTIDX).i(0).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.data(&c1).i(2).op(OP_COVOUTPUTIDX).i(4).op(OP_EQUAL)
    }));
    ok(script(|s| {
        s.data(&c2).i(1).op(OP_COVOUTPUTIDX).i(5).op(OP_EQUAL)
    }));
    let e = tx.run(0, &script(|s| s.data(&c1).i(3).op(OP_COVOUTPUTIDX)));
    assert!(
        matches!(
            e,
            Err(ScriptError::Covenants(
                txscript::CovenantError::InvalidCovOutIndex(_)
            ))
        ),
        "{e:?}"
    );
    let e = tx.run(0, &script(|s| s.i(6).op(OP_OUTPUTCOVENANTID)));
    assert_eq!(e, Err(ScriptError::InvalidOutputIndex(6)));
    let e = tx.run(0, &script(|s| s.i(6).op(OP_OUTPUTAUTHORIZINGINPUT)));
    assert_eq!(e, Err(ScriptError::InvalidOutputIndex(6)));
    let tx = base_transaction(0);
    tx.run(
        0,
        &script(|s| s.i(0).op(OP_INPUTCOVENANTID).data(&[0; 32]).op(OP_EQUAL)),
    )
    .unwrap();
    tx.run(
        0,
        &script(|s| s.i(0).op(OP_OUTPUTCOVENANTID).data(&[0; 32]).op(OP_EQUAL)),
    )
    .unwrap();
    tx.run(
        0,
        &script(|s| s.i(0).op(OP_OUTPUTAUTHORIZINGINPUT).i(-1).op(OP_EQUAL)),
    )
    .unwrap();
    let e = tx.run(0, &script(|s| s.i(5).op(OP_INPUTCOVENANTID)));
    assert_eq!(e, Err(ScriptError::InvalidInputIndex(5)));
}

/// `test_op_tx_input_daa_score`: a P2SH redeem script reading the DAA
/// scores of the spent outputs.
#[test]
fn rusty_kaspa_input_daa_score() {
    use opcodes::*;
    for (input, daa, expect) in [
        (0, 12345, Ok(())),
        (1, 67890, Ok(())),
        (2, 99999, Ok(())),
        (-1, 0, Err(ScriptError::InvalidIndex(-1))),
        (3, 0, Err(ScriptError::InvalidInputIndex(3))),
    ] {
        let redeem = if daa == 0 {
            Sb::default().i(input).op(OP_TXINPUTDAASCORE).0
        } else {
            Sb::default()
                .i(input)
                .op(OP_TXINPUTDAASCORE)
                .i(daa)
                .op(OP_EQUAL)
                .0
        };
        let spk = KaspaAddress::p2sh_from_redeem_script(Prefix::Mainnet, &redeem).script();
        let tx = TestTx {
            version: 1,
            lock_time: 0,
            subnetwork_id: [0; 20],
            gas: 0,
            payload: std::vec![],
            inputs: (0..3)
                .map(|i| (Outpoint::new([0; 32], i), std::vec![], 0))
                .collect(),
            outputs: std::vec![(100, std::vec![0x51], None)],
            utxos: [12345, 67890, 99999]
                .iter()
                .map(|&d| (1000, std::vec![0x51], d, false, None))
                .collect(),
        };
        let mut tx = tx;
        tx.inputs[0].1 = Sb::default().data(&redeem).0;
        assert_eq!(tx.run(0, &spk).map(|_| ()), expect, "{input}");
    }
}

/// `test_non_standard_utxo_script_pub_key_size_counts_toward_used_script_units`
/// and `test_hash_opcodes_charge_hashed_data_bytes` (whose standalone
/// scripts run here as script public keys, with their size charge added).
#[test]
fn rusty_kaspa_script_units() {
    use opcodes::*;
    let tx = TestTx {
        version: 0,
        lock_time: 0,
        subnetwork_id: [0; 20],
        gas: 0,
        payload: std::vec![],
        inputs: std::vec![(Outpoint::new([1; 32], 0), std::vec![], 0)],
        outputs: std::vec![(1, std::vec![0x51], None)],
        utxos: std::vec![(1, std::vec![], 0, false, None)],
    };
    for (pushed, len, units) in [
        (10, 11, 0),
        (33, 34, 0),
        (34, 35, 0),
        (35, 36, 100),
        (100, 102, 6_700),
    ] {
        let spk = Sb::default().data(&std::vec![1u8; pushed]).0;
        assert_eq!(spk.len(), len);
        assert_eq!(tx.run(0, &spk).unwrap().used_script_units, units);
    }
    let data = [42u8; 11];
    for (spk, units) in [
        (Sb::default().data(&data).op(OP_BLAKE2B), 11 * 2 + 32),
        (
            Sb::default()
                .data(&data)
                .data(&[24; 64])
                .op(OP_BLAKE2BWITHKEY),
            11 * 2 + 32,
        ),
        (Sb::default().data(&data).op(OP_BLAKE3), 11 + 32),
        (
            Sb::default()
                .data(&data)
                .data(&[36; 32])
                .op(OP_BLAKE3WITHKEY),
            11 + 32,
        ),
        (Sb::default().data(&data).op(OP_SHA256), 11 + 32),
    ] {
        let spk = spk.0;
        let units = units + 100 * spk.len().saturating_sub(35) as u64;
        assert_eq!(tx.run(0, &spk).unwrap().used_script_units, units);
    }
    // `test_push_units_budget_enforced`: a pushed copy is charged, a
    // literal push is not
    let spk = Sb::default().data(&[1, 2, 3]).op(OP_DUP).op(OP_DROP).0;
    assert_eq!(tx.run(0, &spk).unwrap().used_script_units, 3);
    assert_eq!(tx.run(0, &[0x51]).unwrap().used_script_units, 0);
}

/// `test_get_sig_op_count`, `test_p2sh_sig_scanner` and
/// `test_is_unspendable`.
#[test]
fn rusty_kaspa_static_sig_op_counts() {
    use opcodes::*;
    use txscript::{is_unspendable, p2sh_sig_op_count, sig_op_count_upper_bound};
    let h = |s: &str| hex::decode(s).unwrap();
    let mut short_p2sh = std::vec![OP_BLAKE2B, OP_DATA_32];
    short_p2sh.extend(h("433ec2ac1ffa1b7b7d027f564529c57197f9ae88"));
    short_p2sh.push(OP_EQUAL);
    for (sig, spk, n) in [
        (std::vec![OP_PUSHDATA1, 0x02], short_p2sh.clone(), 0),
        (std::vec![OP_TRUE, OP_DUP], short_p2sh.clone(), 0),
        (std::vec![], short_p2sh.clone(), 0),
        (std::vec![OP_TRUE, OP_TRUE], short_p2sh.clone(), 0),
        (std::vec![0x02, OP_PUSHDATA1, 0x02], short_p2sh, 0),
        (
            h(
                "41eb577889fa28283709201ef5b056745c6cf0546dd31666cecd41c40a581b256e885d941b86b14d44efacec12d614e7fcabf7b341660f95bab16b71d766ab010501411c0eeef117ca485d34e4bc0cf6d5b578aa250c5d13ebff0882a7e2eeea1f31e8ecb6755696d194b1b0fcb853afab28b61f3f7cec487bd611df7e57252802f535014c875220ab64c7691713a32ea6dfced9155c5c26e8186426f0697af0db7a4b1340f992d12041ae738d66fe3d21105483e5851778ad73c5cddf0819c5e8fd8a589260d967e72065120722c36d3fac19646258481dd3661fa767da151304af514cb30af5cb5692203cd7690ecb67cbbe6cafad00a7c9133da535298ab164549e0cce2658f7b3032754ae",
            ),
            h("aa20f38031f61ca23d70844f63a477d07f0b2c2decab907c2e096e548b0e08721c7987"),
            4,
        ),
        (
            std::vec![],
            std::vec![OP_CHECKSIG, OP_CHECKSIG, OP_DATA_1],
            2,
        ),
        (
            h(
                "416db0c0ce824a6d076c8e73aae9987416933df768e07760829cb0685dc0a2bbb11e2c0ced0cab806e111a11cbda19784098fd25db176b6a9d7c93e5747674d32301",
            ),
            h("208a457ca74ade0492c44c440da1cab5b008d8449150fe2794f0d8f4cce7e8aa27ac"),
            1,
        ),
    ] {
        assert_eq!(
            sig_op_count_upper_bound(&sig, &spk),
            n,
            "{}",
            hex::encode(&sig)
        );
    }

    let malformed = [OP_PUSHDATA1, 2, 1];
    let mut tests: Vec<(Vec<u8>, Vec<u8>, u64)> = std::vec![
        (
            std::vec![OP_CHECKSIGFROMSTACK, OP_CHECKSIGFROMSTACKECDSA],
            std::vec![],
            2
        ),
        (std::vec![OP_2, OP_CHECKMULTISIG], std::vec![], 2),
        (std::vec![OP_CHECKMULTISIG], std::vec![], 20),
        (std::vec![OP_CHECKSIG], std::vec![OP_TRUE], 1),
        (
            [OP_CHECKSIG].into_iter().chain(malformed).collect(),
            std::vec![],
            0
        ),
    ];
    for count in 1u8..=21 {
        let n = u64::from(count).min(20);
        tests.push((
            Sb::default().data(&[count]).op(OP_CHECKMULTISIG).0,
            std::vec![],
            n,
        ));
        tests.push((
            std::vec![OP_DATA_1, count, OP_CHECKMULTISIG],
            std::vec![],
            n,
        ));
    }
    for (redeem, prefix, n) in tests {
        let spk = KaspaAddress::p2sh_from_redeem_script(Prefix::Mainnet, &redeem).script();
        let mut sig = prefix;
        add_data(&mut sig, &redeem).unwrap();
        assert_eq!(p2sh_sig_op_count(&sig, &spk), n, "{}", hex::encode(&redeem));
    }
    assert_eq!(p2sh_sig_op_count(&[], &[OP_TRUE]), 0);
    let spk = KaspaAddress::p2sh_from_redeem_script(Prefix::Mainnet, &[OP_CHECKSIG]).script();
    assert_eq!(p2sh_sig_op_count(&malformed, &spk), 0);

    assert!(is_unspendable(&[0x6a, 0x04, 0x74, 0x65, 0x73, 0x74]));
    assert!(!is_unspendable(&h(
        "76a9142995a0fe6843fa9b954597f0dca7a44df6fa0b5c88ac"
    )));
}
