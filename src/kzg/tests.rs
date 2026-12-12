//! The consensus-spec-tests KZG vectors (`general/deneb/kzg`,
//! `general/fulu/kzg`), as c-kzg-4844 copies them in its `tests/`
//! directory (commit `a751e2d92abcd63b01d1400789789f5ea289a8b0`).
//!
//! A representative subset is in `testdata/kzg_vectors.json` (made from the
//! `data.yaml` files by keeping their structure, with the blobs named and
//! kept once in `testdata/kzg_blob_*.bin`, and the long outputs, the cells,
//! replaced by the SHA-256 of their concatenation). The whole suite runs
//! with `KZG_VECTORS_DIR` set to a directory holding the `data.yaml` files
//! (c-kzg-4844's `tests/`, or the `general` directory of a
//! consensus-spec-tests release).

use std::path::Path;
use std::sync::OnceLock;

use super::*;
use crate::hash::sha256_once;

/// A YAML (or JSON) value of the vectors.
#[derive(Clone, Debug, PartialEq)]
enum Y {
    Null,
    Bool(bool),
    Int(u64),
    Str(String),
    List(Vec<Y>),
    Map(Vec<(String, Y)>),
}

impl Y {
    fn get(&self, key: &str) -> &Y {
        match self {
            Y::Map(m) => m
                .iter()
                .find(|(k, _)| k == key)
                .map_or(&Y::Null, |(_, v)| v),
            _ => &Y::Null,
        }
    }

    fn list(&self) -> &[Y] {
        match self {
            Y::List(l) => l,
            _ => panic!("not a list: {self:?}"),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        match self {
            Y::Str(s) => hex::decode(s.strip_prefix("0x").unwrap_or(s)).expect("hex"),
            _ => panic!("not a string: {self:?}"),
        }
    }

    /// Fixed-size bytes; `None` for the wrong length (an invalid input).
    fn array<const N: usize>(&self) -> Option<[u8; N]> {
        self.bytes().try_into().ok()
    }

    fn arrays<const N: usize>(&self) -> Option<Vec<[u8; N]>> {
        self.list().iter().map(Y::array).collect()
    }

    fn u64s(&self) -> Vec<u64> {
        self.list()
            .iter()
            .map(|v| match v {
                Y::Int(i) => *i,
                _ => panic!("not an integer: {v:?}"),
            })
            .collect()
    }
}

/// A minimal parser for the block YAML of the vectors: mappings, block and
/// flow sequences, quoted strings, integers, booleans and null.
fn parse_yaml(text: &str) -> Y {
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    let mut pos = 0;
    let v = parse_block(&mut lines, &mut pos, 0);
    assert_eq!(pos, lines.len(), "unparsed YAML");
    v
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn parse_block(lines: &mut [String], pos: &mut usize, indent: usize) -> Y {
    let first = lines[*pos].trim_start();
    if first == "-" || first.starts_with("- ") {
        let mut items = Vec::new();
        while *pos < lines.len() && indent_of(&lines[*pos]) == indent {
            let rest = lines[*pos].trim_start();
            if !(rest == "-" || rest.starts_with("- ")) {
                break;
            }
            let content = rest[1..].trim_start().to_string();
            if content.is_empty() {
                *pos += 1;
                let inner = indent_of(&lines[*pos]);
                items.push(parse_block(lines, pos, inner));
            } else if content.starts_with("- ") || content.contains(": ") {
                // a nested block starting on this line: re-indent it
                lines[*pos] = format!("{}{}", " ".repeat(indent + 2), content);
                items.push(parse_block(lines, pos, indent + 2));
            } else {
                items.push(parse_inline(lines, pos, content));
            }
        }
        return Y::List(items);
    }
    let mut map = Vec::new();
    while *pos < lines.len() && indent_of(&lines[*pos]) == indent {
        let line = lines[*pos].trim_start().to_string();
        if line.starts_with("- ") {
            break;
        }
        let (key, rest) = line.split_once(':').expect("a mapping key");
        let (key, rest) = (key.trim().to_string(), rest.trim().to_string());
        let value = if rest.is_empty() {
            *pos += 1;
            match lines.get(*pos) {
                Some(next)
                    if indent_of(next) > indent
                        || (indent_of(next) == indent && next.trim_start().starts_with('-')) =>
                {
                    let inner = indent_of(next);
                    parse_block(lines, pos, inner)
                }
                _ => Y::Null,
            }
        } else {
            parse_inline(lines, pos, rest)
        };
        map.push((key, value));
    }
    Y::Map(map)
}

/// A value on one line, or a flow sequence over several; advances `pos`
/// past it.
fn parse_inline(lines: &[String], pos: &mut usize, mut text: String) -> Y {
    *pos += 1;
    if text.starts_with('[') {
        while !text.trim_end().ends_with(']') {
            text.push(' ');
            text.push_str(lines[*pos].trim());
            *pos += 1;
        }
        let inner = text.trim()[1..text.trim().len() - 1].trim();
        if inner.is_empty() {
            return Y::List(Vec::new());
        }
        return Y::List(inner.split(',').map(|s| scalar(s.trim())).collect());
    }
    scalar(&text)
}

fn scalar(s: &str) -> Y {
    if let Some(q) = s.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Y::Str(q.to_string());
    }
    if let Some(q) = s.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Y::Str(q.to_string());
    }
    match s {
        "null" | "~" => Y::Null,
        "true" => Y::Bool(true),
        "false" => Y::Bool(false),
        _ => s.parse().map_or_else(|_| Y::Str(s.to_string()), Y::Int),
    }
}

pub(super) fn settings() -> &'static KzgSettings {
    static S: OnceLock<KzgSettings> = OnceLock::new();
    S.get_or_init(KzgSettings::ethereum)
}

/// Compares a list of byte strings with the expected one, or with the
/// SHA-256 of their concatenation (`"sha256:<hex>"`).
fn same_list<T: AsRef<[u8]>>(want: &Y, got: &[T]) -> bool {
    if let Y::Str(s) = want
        && let Some(digest) = s.strip_prefix("sha256:")
    {
        let all: Vec<u8> = got.iter().flat_map(|x| x.as_ref().to_vec()).collect();
        return hex::encode(sha256_once(&all)) == digest;
    }
    let want = want.list();
    want.len() == got.len() && want.iter().zip(got).all(|(w, g)| w.bytes() == g.as_ref())
}

/// Runs one vector of `handler`; `Ok(false)` for a handler not covered.
fn run_case(handler: &str, case: &Y) -> Result<bool, String> {
    let s = settings();
    let input = case.get("input");
    let output = case.get("output");
    let fail = |what: &str| Err(format!("{handler}: {what}"));
    // an input of the wrong size is an error, like a malformed one
    macro_rules! arg {
        ($e:expr) => {
            match $e {
                Some(v) => v,
                None => return if *output == Y::Null { Ok(true) } else { fail("bad input size") },
            }
        };
    }
    let check_bool = |got: Result<bool, Error>| match (got, output) {
        (Ok(b), Y::Bool(w)) if b == *w => Ok(true),
        (Err(_), Y::Null) => Ok(true),
        (got, _) => fail(&format!("got {got:?}, want {output:?}")),
    };
    match handler {
        "blob_to_kzg_commitment" => {
            let got = s.blob_to_kzg_commitment(&input.get("blob").bytes());
            match (got, output) {
                (Ok(c), Y::Str(_)) if c.to_vec() == output.bytes() => Ok(true),
                (Err(_), Y::Null) => Ok(true),
                (got, _) => fail(&format!("got {got:?}")),
            }
        }
        "compute_kzg_proof" => {
            let z = arg!(input.get("z").array::<32>());
            let got = s.compute_kzg_proof(&input.get("blob").bytes(), &z);
            match (got, output) {
                (Ok((p, y)), Y::List(w))
                    if w[0].bytes() == p.to_vec() && w[1].bytes() == y.to_vec() =>
                {
                    Ok(true)
                }
                (Err(_), Y::Null) => Ok(true),
                (got, _) => fail(&format!("got {got:?}")),
            }
        }
        "compute_blob_kzg_proof" => {
            let c = arg!(input.get("commitment").array::<48>());
            let got = s.compute_blob_kzg_proof(&input.get("blob").bytes(), &c);
            match (got, output) {
                (Ok(p), Y::Str(_)) if p.to_vec() == output.bytes() => Ok(true),
                (Err(_), Y::Null) => Ok(true),
                (got, _) => fail(&format!("got {got:?}")),
            }
        }
        "compute_challenge" => {
            let c = arg!(input.get("commitment").array::<48>());
            let blob = input.get("blob").bytes();
            if blob.len() != BYTES_PER_BLOB {
                return if *output == Y::Null {
                    Ok(true)
                } else {
                    fail("blob size")
                };
            }
            let got = compute_challenge(&blob, &c);
            if got.to_bytes().to_vec() == output.bytes() {
                Ok(true)
            } else {
                fail("challenge")
            }
        }
        "verify_kzg_proof" => {
            let c = arg!(input.get("commitment").array::<48>());
            let z = arg!(input.get("z").array::<32>());
            let y = arg!(input.get("y").array::<32>());
            let p = arg!(input.get("proof").array::<48>());
            check_bool(s.verify_kzg_proof(&c, &z, &y, &p))
        }
        "verify_blob_kzg_proof" => {
            let c = arg!(input.get("commitment").array::<48>());
            let p = arg!(input.get("proof").array::<48>());
            check_bool(s.verify_blob_kzg_proof(&input.get("blob").bytes(), &c, &p))
        }
        "verify_blob_kzg_proof_batch" => {
            let blobs: Vec<Vec<u8>> = input.get("blobs").list().iter().map(Y::bytes).collect();
            let cs = arg!(input.get("commitments").arrays::<48>());
            let ps = arg!(input.get("proofs").arrays::<48>());
            check_bool(s.verify_blob_kzg_proof_batch(&blobs, &cs, &ps))
        }
        "compute_cells" => {
            let got = s.compute_cells(&input.get("blob").bytes());
            match (got, output) {
                (Ok(cells), Y::Null) => fail(&format!("got {} cells", cells.len())),
                (Ok(cells), want) if same_list(want, &cells) => Ok(true),
                (Err(_), Y::Null) => Ok(true),
                (got, _) => fail(&format!("got {:?}", got.map(|c| c.len()))),
            }
        }
        "compute_cells_and_kzg_proofs" => {
            let got = s.compute_cells_and_kzg_proofs(&input.get("blob").bytes());
            check_cells_and_proofs(got, output).map_err(|e| format!("{handler}: {e}"))
        }
        "recover_cells_and_kzg_proofs" => {
            let cells = arg!(input.get("cells").arrays::<BYTES_PER_CELL>());
            let got = s.recover_cells_and_kzg_proofs(&input.get("cell_indices").u64s(), &cells);
            check_cells_and_proofs(got, output).map_err(|e| format!("{handler}: {e}"))
        }
        "verify_cell_kzg_proof_batch" => {
            let cs = arg!(input.get("commitments").arrays::<48>());
            let cells = arg!(input.get("cells").arrays::<BYTES_PER_CELL>());
            let ps = arg!(input.get("proofs").arrays::<48>());
            let idx = input.get("cell_indices").u64s();
            check_bool(s.verify_cell_kzg_proof_batch(&cs, &idx, &cells, &ps))
        }
        "compute_verify_cell_kzg_proof_batch_challenge" => {
            let cs = arg!(input.get("commitments").arrays::<48>());
            let ps = arg!(input.get("proofs").arrays::<48>());
            let usizes =
                |v: Vec<u64>| -> Vec<usize> { v.into_iter().map(|i| i as usize).collect() };
            let ci = usizes(input.get("commitment_indices").u64s());
            let idx = usizes(input.get("cell_indices").u64s());
            let evals: Vec<Vec<u8>> = input
                .get("cosets_evals")
                .list()
                .iter()
                .map(|e| e.list().iter().flat_map(Y::bytes).collect())
                .collect();
            let got = cells::cell_batch_challenge(&cs, &ci, &idx, &evals, &ps);
            if got.to_bytes().to_vec() == output.bytes() {
                Ok(true)
            } else {
                fail("challenge")
            }
        }
        _ => Ok(false),
    }
}

fn check_cells_and_proofs(got: Result<CellsAndProofs, Error>, output: &Y) -> Result<bool, String> {
    match (got, output) {
        (Err(_), Y::Null) => Ok(true),
        (Ok((cells, proofs)), Y::List(w))
            if w.len() == 2 && same_list(&w[0], &cells) && same_list(&w[1], &proofs) =>
        {
            Ok(true)
        }
        (got, _) => Err(format!(
            "got {:?}",
            got.map(|(c, p)| (c.len(), p.first().map(hex::encode)))
        )),
    }
}

/// Every `data.yaml` under `dir`, with its handler (the directory two
/// levels up: `<handler>/kzg-mainnet/<case>/data.yaml`).
fn yaml_cases(dir: &Path, out: &mut Vec<(String, std::path::PathBuf)>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            yaml_cases(&p, out);
        } else if p.file_name().is_some_and(|n| n == "data.yaml") {
            let handler = p
                .ancestors()
                .nth(3)
                .and_then(|h| h.file_name())
                .unwrap()
                .to_string_lossy()
                .into_owned();
            out.push((handler, p));
        }
    }
}

/// The whole suite, from `KZG_VECTORS_DIR`.
#[test]
#[ignore = "needs KZG_VECTORS_DIR, the consensus-spec-tests KZG vectors"]
fn kzg_vectors_full() {
    // CI runs the ignored tests too: without the vectors there is nothing to run
    let Ok(dir) = std::env::var("KZG_VECTORS_DIR") else {
        return;
    };
    let filter = std::env::var("KZG_VECTORS_FILTER").unwrap_or_default();
    let mut cases = Vec::new();
    yaml_cases(Path::new(&dir), &mut cases);
    let (mut passed, mut skipped, mut failed) = (0, 0, Vec::new());
    for (handler, path) in &cases {
        if !path.to_string_lossy().contains(&filter) {
            continue;
        }
        let case = parse_yaml(&std::fs::read_to_string(path).unwrap());
        match run_case(handler, &case) {
            Ok(true) => passed += 1,
            Ok(false) => skipped += 1,
            Err(e) => failed.push(format!("{}: {e}", path.display())),
        }
    }
    eprintln!(
        "KZG vectors: {passed} passed, {skipped} skipped, {} failed",
        failed.len()
    );
    assert!(failed.is_empty(), "{failed:#?}");
    assert!(passed > 0, "no vectors in {dir}");
}

#[test]
fn yaml_parser() {
    let y = parse_yaml(
        "input:\n  blobs:\n  - '0x01'\n  - '0x02'\n  idx: [1, 2,\n    3]\n  e: []\n  nested:\n  - - 'a'\n    - 'b'\n  - - 'c'\noutput:\n- true\n- null\n",
    );
    let input = y.get("input");
    assert_eq!(input.get("blobs").list().len(), 2);
    assert_eq!(input.get("idx").u64s(), [1, 2, 3]);
    assert_eq!(input.get("e"), &Y::List(vec![]));
    assert_eq!(
        input.get("nested"),
        &Y::List(vec![
            Y::List(vec![Y::Str("a".into()), Y::Str("b".into())]),
            Y::List(vec![Y::Str("c".into())]),
        ])
    );
    assert_eq!(y.get("output"), &Y::List(vec![Y::Bool(true), Y::Null]));
    assert_eq!(parse_yaml("output: null\n").get("output"), &Y::Null);
}

/// The blobs `testdata/kzg_vectors.json` names: the vectors' patterned
/// blobs, rebuilt, and their random one, kept in binary.
fn named_blob(name: &str) -> Vec<u8> {
    const R: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
    const R_MINUS_1: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000";
    let fe = |hex32: &str| hex::decode(hex32).unwrap();
    let mut two = [0u8; 32];
    two[31] = 2;
    let single = |at: usize, v: &[u8]| {
        let mut b = vec![0u8; BYTES_PER_BLOB];
        b[at * 32..at * 32 + 32].copy_from_slice(v);
        b
    };
    match name {
        "zero" => vec![0; BYTES_PER_BLOB],
        "twos" => two.repeat(FIELD_ELEMENTS_PER_BLOB),
        "r_minus_1" => fe(R_MINUS_1).repeat(FIELD_ELEMENTS_PER_BLOB),
        "one_at_3211" => single(3211, &{
            let mut one = [0u8; 32];
            one[31] = 1;
            one
        }),
        "all_ff" => vec![0xff; BYTES_PER_BLOB],
        "r_at_2111" => single(2111, &fe(R)),
        "random" => include_bytes!("../../testdata/kzg_blob_random.bin").to_vec(),
        _ => panic!("unknown blob {name}"),
    }
}

/// A value of the JSON subset, its `blob:` and `cell:` references resolved.
fn from_json(v: &serde_json::Value) -> Y {
    use serde_json::Value;
    match v {
        Value::Null => Y::Null,
        Value::Bool(b) => Y::Bool(*b),
        Value::Number(n) => Y::Int(n.as_u64().unwrap()),
        Value::String(s) => {
            if let Some(name) = s.strip_prefix("blob:") {
                Y::Str(hex::encode(named_blob(name)))
            } else if let Some(r) = s.strip_prefix("cell:") {
                // a cell of a named blob, as compute_cells gives it (which
                // the compute_cells vectors check)
                let (name, i) = r.split_once(':').unwrap();
                let cells = settings().compute_cells(&named_blob(name)).unwrap();
                Y::Str(hex::encode(cells[i.parse::<usize>().unwrap()]))
            } else {
                Y::Str(s.clone())
            }
        }
        Value::Array(a) => Y::List(a.iter().map(from_json).collect()),
        Value::Object(o) => Y::Map(o.iter().map(|(k, v)| (k.clone(), from_json(v))).collect()),
    }
}

/// The committed subset of the vectors.
#[test]
fn kzg_vectors_subset() {
    let all: serde_json::Value =
        serde_json::from_str(include_str!("../../testdata/kzg_vectors.json")).unwrap();
    let mut count = 0;
    for (handler, cases) in all.as_object().unwrap() {
        for case in cases.as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let y = from_json(case);
            assert_eq!(run_case(handler, &y), Ok(true), "{name}");
            count += 1;
        }
    }
    assert_eq!(count, 173);
}

/// The embedded setup is c-kzg-4844's `trusted_setup.txt` byte for byte
/// once written back as text (SHA-256 of the published file), and its
/// points are in their groups.
#[test]
fn trusted_setup_is_the_ceremony_output() {
    let mut text = format!("{FIELD_ELEMENTS_PER_BLOB}\n{NUM_G2_POINTS}\n");
    for i in 0..FIELD_ELEMENTS_PER_BLOB {
        text += &hex::encode(setup_g1_lagrange(i));
        text.push('\n');
    }
    for i in 0..NUM_G2_POINTS {
        text += &hex::encode(setup_g2_monomial(i));
        text.push('\n');
    }
    for i in 0..FIELD_ELEMENTS_PER_BLOB {
        text += &hex::encode(setup_g1_monomial(i));
        text.push('\n');
    }
    assert_eq!(
        hex::encode(sha256_once(text.as_bytes())),
        "d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7"
    );
    assert_eq!(TRUSTED_SETUP.len(), 399_456);
    // subgroup membership, on a sample (the decoding the settings use only
    // checks the curve equation)
    for i in (0..FIELD_ELEMENTS_PER_BLOB).step_by(97) {
        G1::from_compressed(setup_g1_lagrange(i)).unwrap();
        G1::from_compressed(setup_g1_monomial(i)).unwrap();
    }
    for i in 0..NUM_G2_POINTS {
        G2::from_compressed(setup_g2_monomial(i)).unwrap();
    }
    // [tau^0] is the generator in both groups
    assert_eq!(*setup_g1_monomial(0), G1::generator().to_compressed());
    assert_eq!(*setup_g2_monomial(0), G2::generator().to_compressed());
    // the Lagrange points are not the monomial ones (c-kzg-4844's check)
    let s = settings();
    let g1_lagrange_0 = s.g1_lagrange_brp[0].to_g1().unwrap();
    let g1_lagrange_1 = s.g1_lagrange_brp[1].to_g1().unwrap();
    assert!(!pairing_check(
        &g1_lagrange_1,
        &G2::generator(),
        &g1_lagrange_0.neg(),
        &s.g2_monomial_1
    ));
}
