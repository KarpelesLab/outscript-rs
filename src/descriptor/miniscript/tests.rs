//! Test vectors.
//!
//! `CORE_FIXED` holds the `Test()` cases of Bitcoin Core's
//! `src/test/miniscript_tests.cpp` (`fixed_tests`) at commit
//! 65800c81b1aa85d1e5f4b0a9d515891d38cc1d15 (line numbers given); the
//! generated cases of that test are rebuilt below from the same loops. The
//! `bip379_*` tests read the BIP's own vector files (bitcoin/bips
//! `bip-0379/` at commit a7f91321f25b5be8d93e901775621c21519e80b7): the
//! hand-written `edge_cases.txt`, `limits[_tap].txt` and `redeem.json` whole, and every
//! 25th line of the generated corpora (`testdata/bip379/`, see
//! `bip379_full` to run the whole files).

use super::*;
use crate::crypto::secp256k1::SecpPrivateKey;

const VALID: u32 = 1;
const NONMAL: u32 = 2;
const NEEDSIG: u32 = 4;
const TIMELOCKMIX: u32 = 8;
const P2WSH_INVALID: u32 = 16;
const TAPSCRIPT_INVALID: u32 = 32;

/// A `Test()` case: the miniscript, its P2WSH and tapscript scripts (`?`:
/// unchecked, `=`: as P2WSH), the `TESTMODE_*` flags, then the op count and
/// stack size (-1: unchecked), the P2WSH and tapscript witness sizes and the
/// execution stack size.
struct V {
    ms: &'static str,
    wsh: &'static str,
    tap: &'static str,
    mode: u32,
    ops: i32,
    stack: i32,
    wit: Option<u32>,
    tap_wit: Option<u32>,
    exec: Option<u32>,
}

/// Bitcoin Core's `Test()`, in one context.
fn check(v: &V, ctx: MiniscriptContext) {
    let tap = ctx == MiniscriptContext::Tapscript;
    let invalid = v.mode == 0
        || (v.mode & P2WSH_INVALID != 0 && !tap)
        || (v.mode & TAPSCRIPT_INVALID != 0 && tap);
    let r = Miniscript::parse(v.ms, ctx);
    if invalid {
        assert!(r.is_err(), "unexpectedly valid in {ctx:?}: {}", v.ms);
        return;
    }
    let m = r.unwrap_or_else(|e| panic!("{ctx:?} {}: {e}", v.ms));
    assert!(m.is_valid_top_level(), "{}", v.ms);
    let script = m.script(0, 0).unwrap();
    assert_eq!(script.len(), m.script_size(), "{}", v.ms);
    let want = match (tap, v.tap) {
        (true, "=") | (false, _) => v.wsh,
        (true, t) => t,
    };
    if want != "?" {
        assert_eq!(hexstr::encode(&script), want, "{ctx:?} {}", v.ms);
    }
    assert_eq!(m.is_non_malleable(), v.mode & NONMAL != 0, "{}", v.ms);
    assert_eq!(m.needs_signature(), v.mode & NEEDSIG != 0, "{}", v.ms);
    assert_eq!(
        m.has_mixed_timelocks(),
        v.mode & TIMELOCKMIX != 0,
        "{}",
        v.ms
    );
    if v.ops != -1 {
        assert_eq!(m.ops(), Some(v.ops as u32), "ops {}", v.ms);
    }
    if v.stack != -1 {
        assert_eq!(m.stack_size(), Some(v.stack as u32), "stack {}", v.ms);
    }
    let wit = if tap { v.tap_wit } else { v.wit };
    if wit.is_some() {
        assert_eq!(m.max_witness_size(), wit, "witness {}", v.ms);
    }
    if v.exec.is_some() {
        assert_eq!(m.exec_stack_size(), v.exec, "exec {}", v.ms);
    }
    // the script decodes back to a miniscript with the same script
    // (`FromScript` in `Test()`), and the same canonical form
    let decoded = from_script(&m, &script);
    assert_eq!(decoded.script(0, 0).unwrap(), script, "{}", v.ms);
    assert!(decoded.is_valid_top_level(), "{}", v.ms);
    assert_eq!(decoded.type_string(), m.type_string(), "{}", v.ms);
    // the canonical form parses back to the same script and form
    let text = m.to_string();
    let again = Miniscript::parse(&text, ctx).unwrap_or_else(|e| panic!("{text}: {e}"));
    assert_eq!(again.to_string(), text);
    assert_eq!(again.script(0, 0).unwrap(), script, "{text}");
}

/// `Miniscript::from_script` of `script`, with the keys of `m` for its
/// `pk_h()`s.
fn from_script(m: &Miniscript, script: &[u8]) -> Miniscript {
    let mut keys = Vec::new();
    m.node
        .for_each_key(&mut |k| keys.push(k.script_bytes(0, 0).unwrap()));
    let refs: Vec<&[u8]> = keys.iter().map(|k| &k[..]).collect();
    Miniscript::from_script(script, m.context(), &refs)
        .unwrap_or_else(|e| panic!("{m}: cannot decode {}: {e}", hexstr::encode(script)))
}

fn check_both(v: &V) {
    check(v, MiniscriptContext::P2wsh);
    check(v, MiniscriptContext::Tapscript);
}

/// The compressed public key of secret key `i` (Bitcoin Core's
/// `g_testdata->pubkeys[i - 1]`), as hex.
fn pubkey(i: u8) -> String {
    let mut sk = [0u8; 32];
    sk[31] = i;
    hexstr::encode(
        SecpPrivateKey::from_bytes(&sk)
            .unwrap()
            .public_key()
            .serialize_compressed(),
    )
}

#[test]
fn core_fixed_tests() {
    for v in CORE_FIXED {
        check_both(v);
    }
}

#[test]
fn core_generated_tests() {
    // miniscript_tests.cpp line 612: multi_a takes more than 20 keys
    let keys: Vec<String> = (1..=21).map(pubkey).collect();
    let ms = format!("multi_a(1,{})", keys.join(","));
    check_both(&V {
        ms: Box::leak(ms.into_boxed_str()),
        wsh: "?",
        tap: "2079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac20c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ba20f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ba20e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13ba202f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4ba20fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556ba205cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bcba202f01e5e15cca351daff3843fb70f3c2f0a1bdd05e5af888a67784ef3e10a2a01ba20acd484e2f0c7f65309ad178a9f559abde09796974c57e714c35f110dfc27ccbeba20a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7ba20774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cbba20d01115d548e7561b15c38f004d734633687cf4419620095bc5b0f47070afe85aba20f28773c2d975288bc7d1d205c3748651b075fbc6610e58cddeeddf8f19405aa8ba20499fdf9e895e719cfd64e67f07d38e3226aa7b63678949e6e49b241a60e823e4ba20d7924d4f7d43ea965a465ae3095ff41131e5946f3c85f79e44adbcf8e27e080eba20e60fce93b59e9ec53011aabc21c23e97b2a31369b87a5ae9c44ee89e2a6dec0aba20defdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34ba205601570cb47f238d2b0286db4a990fa0f3ba28d1a319f5e7cf55c2a2444da7ccba202b4ea0a797a443d293ef5cff444f4979f06acfebd7e86d277475656138385b6cba204ce119c96e2fa357200b559b2f7dd5a5f02d5290aff74b03f3e471b273211c97ba20352bbf4a4cdd12564f93fa332ce333301d9ad40271f8107181340aef25be59d5ba519c",
        mode: VALID | NONMAL | NEEDSIG | P2WSH_INVALID,
        ops: 22,
        stack: 21,
        wit: None,
        tap_wit: None,
        exec: Some(22),
    });
    // line 623: more than 201 ops, a stack over 100, a script over 3600
    // bytes, all of which only tapscript allows
    for n in [99u32, 110, 200] {
        let mut ms = String::new();
        for i in 0..n - 1 {
            ms += &format!("and_b(pk({}),a:", pubkey(i as u8 + 1));
        }
        ms += &format!("pk({})", pubkey(n as u8));
        ms.extend(core::iter::repeat_n(')', n as usize - 1));
        check_both(&V {
            ms: Box::leak(ms.into_boxed_str()),
            wsh: "?",
            tap: "?",
            mode: VALID | NONMAL | NEEDSIG | P2WSH_INVALID,
            ops: (n + (n - 1) * 3) as i32,
            stack: n as i32,
            wit: None,
            tap_wit: None,
            exec: Some(n + 1),
        });
    }
    // line 633: a stack of 1000 elements during execution is the limit
    for (count, ok) in [(998u32, true), (999, false)] {
        let mut ms = String::new();
        for _ in 0..count {
            ms += "and_b(older(1),a:";
        }
        ms += &format!("pk({})", pubkey(1));
        ms.extend(core::iter::repeat_n(')', count as usize));
        let tap = Miniscript::parse(&ms, MiniscriptContext::Tapscript).unwrap();
        assert_eq!(tap.node.check_stack_size(), ok);
        assert_eq!(tap.is_sane(), ok);
        check_both(&V {
            ms: Box::leak(ms.into_boxed_str()),
            wsh: "?",
            tap: "?",
            mode: VALID | NONMAL | NEEDSIG | P2WSH_INVALID,
            ops: (4 * count + 1) as i32,
            stack: 1,
            wit: None,
            tap_wit: None,
            exec: Some(1 + count + 1),
        });
    }
}

#[test]
fn core_misc_tests() {
    let wsh = |s: &str| Miniscript::parse(s, MiniscriptContext::P2wsh);
    // line 672: CHECKMULTISIG costs one op per key, but takes one stack
    // element per signature (plus the dummy)
    let m = wsh("multi(1,03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65,03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)").unwrap();
    assert_eq!(m.ops(), Some(4));
    assert_eq!(m.stack_size(), Some(2));
    // line 683: d: is not u under P2WSH, so it cannot be in a thresh()
    assert!(wsh("thresh(3,c:pk_k(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),sc:pk_k(03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556),sc:pk_k(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798),sdv:older(32))").is_err());
    // lines 687 to 708: duplicate keys make a miniscript insane
    for dup in [
        "and_v(v:pk(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),pk(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65))",
        "or_b(c:pk_k(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),ac:pk_h(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65))",
        "or_i(and_b(pk(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),s:pk(03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556)),and_b(older(1),s:pk(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65)))",
        "thresh(2,pkh(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),s:pk(03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556),a:and_b(dv:older(1),s:pk(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65)))",
    ] {
        let m = wsh(dup).unwrap();
        assert!(m.has_duplicate_keys(), "{dup}");
        assert!(!m.is_sane(), "{dup}");
    }
    let m = wsh("pk(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65)").unwrap();
    assert!(!m.has_duplicate_keys());
    assert!(m.is_sane());
    // line 716: valid, but insane (no signature needed, timelock mix)
    let m = wsh("or_i(and_b(after(1),a:after(1000000000)),pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204))").unwrap();
    assert!(m.is_valid_top_level());
    assert!(!m.is_sane());
    // lines 725 to 728: numbers take no sign
    for s in [
        "after(-1)",
        "after(+1)",
        "thresh(-1,pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204))",
        "multi(+1,03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204)",
    ] {
        assert!(wsh(s).is_err(), "{s}");
    }
}

#[test]
fn core_from_script() {
    let dec = |h: &str, ctx| Miniscript::from_script(&hex::decode(h).unwrap(), ctx, &[]);
    let (wsh, tap) = (MiniscriptContext::P2wsh, MiniscriptContext::Tapscript);
    // miniscript_tests.cpp lines 603 to 608: a multi_a() without a key,
    // without a key before a CHECKSIGADD, and without one before the
    // CHECKSIG
    for h in [
        "ac519c",
        "ba20c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ba519c",
        "ac2079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac20c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ba519c",
    ] {
        assert!(dec(h, tap).is_err(), "{h}");
    }
    // lines 653 to 662: a non-minimal push, and a non-minimal VERIFY
    // (`<key> CHECKSIG VERIFY 1`)
    for h in [
        "0000210232780000feff00ffffffffffff21ff005f00ae21ae00000000060602060406564c2102320000060900fe00005f00ae21ae00100000060606060606000000000000000000000000000000000000000000000000000000000000000000",
        "2103a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7ac6951",
    ] {
        assert!(dec(h, wsh).is_err(), "{h}");
        assert!(dec(h, tap).is_err(), "{h}");
    }
    // the same with CHECKSIGVERIFY is a miniscript
    let h = "2103a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7ad51";
    let m = dec(h, wsh).unwrap();
    assert_eq!(hexstr::encode(m.script(0, 0).unwrap()), h);
    // a pk_h() needs its key
    let k = pubkey(1);
    let m = Miniscript::parse(&format!("pkh({k})"), wsh).unwrap();
    let script = m.script(0, 0).unwrap();
    assert!(Miniscript::from_script(&script, wsh, &[]).is_err());
    assert_eq!(from_script(&m, &script).to_string(), format!("pkh({k})"));
    // a deep nesting decodes without overflowing the stack
    let deep = format!("{}pk({k}){}", "and_v(v:1,".repeat(50000), ")".repeat(50000));
    let m = Miniscript::parse(&deep, tap).unwrap();
    let script = m.script(0, 0).unwrap();
    assert_eq!(from_script(&m, &script).script(0, 0).unwrap(), script);
}

#[test]
fn syntax() {
    let k = "03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65";
    let wsh = |s: &str| Miniscript::parse(s, MiniscriptContext::P2wsh);
    let tap = |s: &str| Miniscript::parse(s, MiniscriptContext::Tapscript);
    for bad in [
        "",
        "pk()",
        "and_v(v:pk(K),pk(K)",
        "and_v(v:pk(K),pk(K)))",
        "and_v(v:pk(K))",
        "vv:pk(K)",
        "x:pk(K)",
        "foo(K)",
        "older(0)",
        "older(2147483648)",
        "sha256(00)",
        "thresh(1)",
        "thresh(0,pk(K))",
        "pk(K)x",
        "multi_a(1,K)",
    ] {
        let s = bad.replace('K', k);
        assert!(wsh(&s).is_err(), "{s}");
    }
    assert_eq!(
        tap(&format!("multi(1,{k})")).unwrap_err(),
        Error::Descriptor(DescriptorError::Context)
    );
    // a deep nesting does not overflow the stack
    let deep = format!("{}pk({k}){}", "and_v(v:1,".repeat(50000), ")".repeat(50000));
    let m = tap(&deep).unwrap();
    assert_eq!(
        Miniscript::parse(&m.to_string(), MiniscriptContext::Tapscript)
            .unwrap()
            .script(0, 0)
            .unwrap(),
        m.script(0, 0).unwrap()
    );
    drop(m.clone());
    // the sugars are written back
    let m = wsh(&format!("and_v(vc:pk_k({k}),or_i(0,after(1)))")).unwrap();
    assert_eq!(m.to_string(), format!("and_v(v:pk({k}),l:after(1))"));
    let m = wsh(&format!("andor(pk({k}),1,0)")).unwrap();
    assert_eq!(m.to_string(), format!("and_n(pk({k}),1)"));
}

// ---------------------------------------------------------------------------
// BIP-379 vector files
// ---------------------------------------------------------------------------

/// Replaces the key letters `A`..`Z` (secret keys 1 to 26) and `K1`... (the
/// secret key in decimal) by hex public keys.
fn expand_keys(expr: &str) -> String {
    let b = expr.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let arg_start = i > 0 && matches!(b[i - 1], b'(' | b',');
        if c.is_ascii_uppercase() && arg_start {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if j < b.len() && matches!(b[j], b')' | b',') {
                let secret = if j > i + 1 {
                    expr[i + 1..j].parse::<u8>().unwrap()
                } else {
                    c - b'A' + 1
                };
                out.push_str(&pubkey(secret));
                i = j;
                continue;
            }
        }
        out.push(char::from(c));
        i += 1;
    }
    out
}

fn bip379_ctx(file: &str) -> MiniscriptContext {
    if file.contains("_tap") {
        MiniscriptContext::Tapscript
    } else {
        MiniscriptContext::P2wsh
    }
}

/// The properties of a type string among `props`, sorted.
fn sorted_type(t: &str, props: &str) -> Vec<char> {
    let mut v: Vec<char> = t.chars().filter(|c| props.contains(*c)).collect();
    v.sort();
    v
}

/// Checks one line of a BIP-379 vector file.
fn bip379_line(file: &str, line: &str) {
    let ctx = bip379_ctx(file);
    let base = file.rsplit('/').next().unwrap();
    let fields: Vec<&str> = if base.ends_with(".tsv") {
        line.split('\t').collect()
    } else {
        line.split(' ').collect()
    };
    let expr = expand_keys(fields[0]);
    let parsed = Miniscript::parse(&expr, ctx);
    // The malleability properties `s`, `f`, `e` of a malleable expression
    // are false in the BIP's vectors (as the BIP recommends), but computed
    // regardless by Bitcoin Core's type system, which this module follows
    // (Core's own vectors depend on it): compare them only for
    // non-malleable expressions.
    let typed = |m: &Miniscript, t: &str| {
        let props = if m.is_non_malleable() {
            "BVKWzondumsfe"
        } else {
            assert!(!t.contains('m'), "{line}");
            "BVKWzondu"
        };
        assert_eq!(
            sorted_type(&m.type_string(), props),
            sorted_type(t, props),
            "{line}"
        );
    };
    if base.starts_with("valid") {
        let m = parsed.unwrap_or_else(|e| panic!("{line}: {e}"));
        assert!(m.is_valid_top_level(), "{line}");
        typed(&m, fields[1]);
    } else if base.starts_with("malleable") {
        let m = parsed.unwrap_or_else(|e| panic!("{line}: {e}"));
        typed(&m, fields[1]);
        assert!(!m.is_non_malleable() && !m.is_sane(), "{line}");
    } else if base.starts_with("conflict") || base.starts_with("opcodes") {
        let m = parsed.unwrap_or_else(|e| panic!("{line}: {e}"));
        typed(&m, fields[1]);
    } else if base.starts_with("edge_cases") {
        let m = parsed.unwrap_or_else(|e| panic!("{line}: {e}"));
        assert!(m.is_valid_top_level(), "{line}");
    } else if base.starts_with("invalid") {
        assert!(
            parsed.is_err() || !parsed.unwrap().is_valid_top_level(),
            "{line}"
        );
    } else if base.starts_with("limits") {
        let sane = parsed.is_ok_and(|m| m.is_sane());
        assert_eq!(sane, fields[2] == "within", "{line}");
    } else if base.starts_with("scripts") {
        match (parsed, fields[1]) {
            (Err(_), "ERR") => {}
            (Ok(m), hex) => {
                let script = m.script(0, 0).unwrap();
                assert_eq!(hexstr::encode(&script), hex, "{line}");
                // a valid miniscript decodes back to the same script
                if m.is_valid_top_level() {
                    assert_eq!(from_script(&m, &script).script(0, 0).unwrap(), script);
                }
            }
            (Err(e), _) => panic!("{line}: {e}"),
        }
    } else if base.starts_with("props") {
        if fields.len() == 2 {
            assert!(parsed.is_err(), "{line}");
            return;
        }
        let m = parsed.unwrap_or_else(|e| panic!("{line}: {e}"));
        assert_eq!(m.script_size().to_string(), fields[1], "{line}");
        assert_eq!(m.has_mixed_timelocks().to_string(), fields[5], "{line}");
        assert_eq!(m.is_non_malleable().to_string(), fields[6], "{line}");
        if m.is_non_malleable() {
            assert_eq!(m.needs_signature().to_string(), fields[7], "{line}");
        }
    } else {
        panic!("unknown vector file {file}");
    }
}

fn bip379_file(file: &str, text: &str) {
    for line in text.lines() {
        if line.is_empty() || line.starts_with("expr\t") {
            continue;
        }
        bip379_line(file, line);
    }
}

macro_rules! bip379_files {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../testdata/bip379/", $name)))),*]
    };
}

const BIP379_FILES: &[(&str, &str)] = bip379_files!(
    "edge_cases.txt",
    "limits.txt",
    "limits_tap.txt",
    "valid_from_alloy.txt",
    "valid_8f1e8_from_alloy.txt",
    "malleable_from_alloy.txt",
    "conflict_from_alloy.txt",
    "invalid.txt",
    "opcodes.txt",
    "scripts_from_rust.tsv",
    "scripts_from_rust_tap.tsv",
    "props_from_rust.tsv",
    "props_from_rust_tap.tsv",
);

#[test]
fn bip379_vectors() {
    for (file, text) in BIP379_FILES {
        bip379_file(file, text);
    }
}

/// Runs the whole BIP-379 vector files from the directory in
/// `BIP379_VECTORS` (a checkout of bitcoin/bips `bip-0379/`).
#[test]
#[ignore = "needs BIP379_VECTORS, the full BIP-379 vector directory"]
fn bip379_full() {
    let dir = std::env::var("BIP379_VECTORS").expect("set BIP379_VECTORS to bips/bip-0379");
    for (file, _) in BIP379_FILES {
        let path = format!("{dir}/{file}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.trim().is_empty(), "empty vector file {path}");
        bip379_file(&path, &text);
    }
    check_bip379_redeem(&std::fs::read_to_string(format!("{dir}/redeem.json")).unwrap());
}

const CORE_FIXED: &[V] = &[
    // line 508
    V {
        ms: "l:older(1)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 509
    V {
        ms: "l:older(0)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 510
    V {
        ms: "l:older(2147483647)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 511
    V {
        ms: "l:older(2147483648)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 512
    V {
        ms: "u:after(1)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 513
    V {
        ms: "u:after(0)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 514
    V {
        ms: "u:after(2147483647)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 515
    V {
        ms: "u:after(2147483648)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 516
    V {
        ms: "andor(0,1,1)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 517
    V {
        ms: "andor(a:0,1,1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 518
    V {
        ms: "andor(0,a:1,a:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 519
    V {
        ms: "andor(1,1,1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 520
    V {
        ms: "andor(n:or_i(0,after(1)),1,1)",
        wsh: "?",
        tap: "?",
        mode: 1,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 521
    V {
        ms: "andor(or_i(0,after(1)),1,1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 522
    V {
        ms: "c:andor(0,pk_k(03a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7),pk_k(036d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a00))",
        wsh: "?",
        tap: "?",
        mode: 7,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 523
    V {
        ms: "t:andor(0,v:1,v:1)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 524
    V {
        ms: "and_v(v:1,1)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 525
    V {
        ms: "t:and_v(v:1,v:1)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 526
    V {
        ms: "c:and_v(v:1,pk_k(036d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a00))",
        wsh: "?",
        tap: "?",
        mode: 7,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 527
    V {
        ms: "and_v(1,1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 528
    V {
        ms: "and_v(pk_k(02352bbf4a4cdd12564f93fa332ce333301d9ad40271f8107181340aef25be59d5),1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 529
    V {
        ms: "and_v(v:1,a:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 530
    V {
        ms: "and_b(1,a:1)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 531
    V {
        ms: "and_b(1,1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 532
    V {
        ms: "and_b(v:1,a:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 533
    V {
        ms: "and_b(a:1,a:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 534
    V {
        ms: "and_b(pk_k(025601570cb47f238d2b0286db4a990fa0f3ba28d1a319f5e7cf55c2a2444da7cc),a:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 535
    V {
        ms: "or_b(0,a:0)",
        wsh: "?",
        tap: "?",
        mode: 7,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 536
    V {
        ms: "or_b(1,a:0)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 537
    V {
        ms: "or_b(0,a:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 538
    V {
        ms: "or_b(0,0)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 539
    V {
        ms: "or_b(v:0,a:0)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 540
    V {
        ms: "or_b(a:0,a:0)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 541
    V {
        ms: "or_b(pk_k(025601570cb47f238d2b0286db4a990fa0f3ba28d1a319f5e7cf55c2a2444da7cc),a:0)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 542
    V {
        ms: "t:or_c(0,v:1)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 543
    V {
        ms: "t:or_c(a:0,v:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 544
    V {
        ms: "t:or_c(1,v:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 545
    V {
        ms: "t:or_c(n:or_i(0,after(1)),v:1)",
        wsh: "?",
        tap: "?",
        mode: 1,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 546
    V {
        ms: "t:or_c(or_i(0,after(1)),v:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 547
    V {
        ms: "t:or_c(0,1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 548
    V {
        ms: "or_d(0,1)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 549
    V {
        ms: "or_d(a:0,1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 550
    V {
        ms: "or_d(1,1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 551
    V {
        ms: "or_d(n:or_i(0,after(1)),1)",
        wsh: "?",
        tap: "?",
        mode: 1,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 552
    V {
        ms: "or_d(or_i(0,after(1)),1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 553
    V {
        ms: "or_d(0,v:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 554
    V {
        ms: "or_i(1,1)",
        wsh: "?",
        tap: "?",
        mode: 1,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 555
    V {
        ms: "t:or_i(v:1,v:1)",
        wsh: "?",
        tap: "?",
        mode: 1,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 556
    V {
        ms: "c:or_i(pk_k(03a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7),pk_k(036d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a00))",
        wsh: "?",
        tap: "?",
        mode: 7,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 557
    V {
        ms: "or_i(a:1,a:1)",
        wsh: "?",
        tap: "?",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 558
    V {
        ms: "or_b(l:after(100),al:after(1000000000))",
        wsh: "?",
        tap: "?",
        mode: 1,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 559
    V {
        ms: "and_b(after(100),a:after(1000000000))",
        wsh: "?",
        tap: "?",
        mode: 11,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 560
    V {
        ms: "pk(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65)",
        wsh: "2103d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac",
        tap: "20d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac",
        mode: 7,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 561
    V {
        ms: "pkh(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65)",
        wsh: "76a914fcd35ddacad9f2d5be5e464639441c6065e6955d88ac",
        tap: "76a914fd1690c37fa3b0f04395ddc9415b220ab1ccc59588ac",
        mode: 7,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 564
    V {
        ms: "lltvln:after(1231488000)",
        wsh: "6300676300676300670400046749b1926869516868",
        tap: "=",
        mode: 3,
        ops: 12,
        stack: 3,
        wit: Some(3),
        tap_wit: Some(3),
        exec: Some(3),
    },
    // line 565
    V {
        ms: "uuj:and_v(v:multi(2,03d01115d548e7561b15c38f004d734633687cf4419620095bc5b0f47070afe85a,025601570cb47f238d2b0286db4a990fa0f3ba28d1a319f5e7cf55c2a2444da7cc),after(1231488000))",
        wsh: "6363829263522103d01115d548e7561b15c38f004d734633687cf4419620095bc5b0f47070afe85a21025601570cb47f238d2b0286db4a990fa0f3ba28d1a319f5e7cf55c2a2444da7cc52af0400046749b168670068670068",
        tap: "?",
        mode: 39,
        ops: 14,
        stack: 5,
        wit: Some(151),
        tap_wit: Some(0),
        exec: Some(7),
    },
    // line 566
    V {
        ms: "or_b(un:multi(2,03daed4f2be3a8bf278e70132fb0beb7522f570e144bf615c07e996d443dee8729,024ce119c96e2fa357200b559b2f7dd5a5f02d5290aff74b03f3e471b273211c97),al:older(16))",
        wsh: "63522103daed4f2be3a8bf278e70132fb0beb7522f570e144bf615c07e996d443dee872921024ce119c96e2fa357200b559b2f7dd5a5f02d5290aff74b03f3e471b273211c9752ae926700686b63006760b2686c9b",
        tap: "?",
        mode: 33,
        ops: 14,
        stack: 5,
        wit: Some(151),
        tap_wit: Some(0),
        exec: Some(8),
    },
    // line 567
    V {
        ms: "j:and_v(vdv:after(1567547623),older(2016))",
        wsh: "829263766304e7e06e5db169686902e007b268",
        tap: "=",
        mode: 3,
        ops: 11,
        stack: 1,
        wit: Some(2),
        tap_wit: Some(2),
        exec: Some(2),
    },
    // line 568
    V {
        ms: "t:and_v(vu:hash256(131772552c01444cd81360818376a040b7c3b2b7b0a53550ee3edde216cec61b),v:sha256(ec4916dd28fc4c10d78e287ca5d9cc51ee1ae73cbfde08c6b37324cbfaac8bc5))",
        wsh: "6382012088aa20131772552c01444cd81360818376a040b7c3b2b7b0a53550ee3edde216cec61b876700686982012088a820ec4916dd28fc4c10d78e287ca5d9cc51ee1ae73cbfde08c6b37324cbfaac8bc58851",
        tap: "6382012088aa20131772552c01444cd81360818376a040b7c3b2b7b0a53550ee3edde216cec61b876700686982012088a820ec4916dd28fc4c10d78e287ca5d9cc51ee1ae73cbfde08c6b37324cbfaac8bc58851",
        mode: 3,
        ops: 12,
        stack: 3,
        wit: Some(68),
        tap_wit: Some(68),
        exec: Some(4),
    },
    // line 569
    V {
        ms: "t:andor(multi(3,02d7924d4f7d43ea965a465ae3095ff41131e5946f3c85f79e44adbcf8e27e080e,03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556,02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13),v:older(4194305),v:sha256(9267d3dbed802941483f1afa2a6bc68de5f653128aca9bf1461c5d0a3ad36ed2))",
        wsh: "532102d7924d4f7d43ea965a465ae3095ff41131e5946f3c85f79e44adbcf8e27e080e2103fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a14602975562102e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd1353ae6482012088a8209267d3dbed802941483f1afa2a6bc68de5f653128aca9bf1461c5d0a3ad36ed2886703010040b2696851",
        tap: "?",
        mode: 35,
        ops: 13,
        stack: 5,
        wit: Some(220),
        tap_wit: Some(0),
        exec: Some(10),
    },
    // line 570
    V {
        ms: "or_d(multi(1,02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9),or_b(multi(3,022f01e5e15cca351daff3843fb70f3c2f0a1bdd05e5af888a67784ef3e10a2a01,032fa2104d6b38d11b0230010559879124e42ab8dfeff5ff29dc9cdadd4ecacc3f,03d01115d548e7561b15c38f004d734633687cf4419620095bc5b0f47070afe85a),su:after(500000)))",
        wsh: "512102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f951ae73645321022f01e5e15cca351daff3843fb70f3c2f0a1bdd05e5af888a67784ef3e10a2a0121032fa2104d6b38d11b0230010559879124e42ab8dfeff5ff29dc9cdadd4ecacc3f2103d01115d548e7561b15c38f004d734633687cf4419620095bc5b0f47070afe85a53ae7c630320a107b16700689b68",
        tap: "?",
        mode: 35,
        ops: 15,
        stack: 7,
        wit: Some(223),
        tap_wit: Some(0),
        exec: Some(10),
    },
    // line 571
    V {
        ms: "or_d(sha256(38df1c1f64a24a77b23393bca50dff872e31edc4f3b5aa3b90ad0b82f4f089b6),and_n(un:after(499999999),older(4194305)))",
        wsh: "82012088a82038df1c1f64a24a77b23393bca50dff872e31edc4f3b5aa3b90ad0b82f4f089b68773646304ff64cd1db19267006864006703010040b26868",
        tap: "82012088a82038df1c1f64a24a77b23393bca50dff872e31edc4f3b5aa3b90ad0b82f4f089b68773646304ff64cd1db19267006864006703010040b26868",
        mode: 1,
        ops: 16,
        stack: 1,
        wit: Some(33),
        tap_wit: Some(33),
        exec: Some(3),
    },
    // line 572
    V {
        ms: "and_v(or_i(v:multi(2,02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5,03774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb),v:multi(2,03e60fce93b59e9ec53011aabc21c23e97b2a31369b87a5ae9c44ee89e2a6dec0a,025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc)),sha256(d1ec675902ef1633427ca360b290b0b3045a0d9058ddb5e648b4c3c3224c5c68))",
        wsh: "63522102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee52103774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb52af67522103e60fce93b59e9ec53011aabc21c23e97b2a31369b87a5ae9c44ee89e2a6dec0a21025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc52af6882012088a820d1ec675902ef1633427ca360b290b0b3045a0d9058ddb5e648b4c3c3224c5c6887",
        tap: "?",
        mode: 39,
        ops: 11,
        stack: 5,
        wit: Some(182),
        tap_wit: Some(0),
        exec: Some(8),
    },
    // line 573
    V {
        ms: "j:and_b(multi(2,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,024ce119c96e2fa357200b559b2f7dd5a5f02d5290aff74b03f3e471b273211c97),s:or_i(older(1),older(4252898)))",
        wsh: "82926352210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179821024ce119c96e2fa357200b559b2f7dd5a5f02d5290aff74b03f3e471b273211c9752ae7c6351b26703e2e440b2689a68",
        tap: "?",
        mode: 37,
        ops: 14,
        stack: 4,
        wit: Some(149),
        tap_wit: Some(0),
        exec: Some(8),
    },
    // line 574
    V {
        ms: "and_b(older(16),s:or_d(sha256(e38990d0c7fc009880a9c07c23842e886c6bbdc964ce6bdd5817ad357335ee6f),n:after(1567547623)))",
        wsh: "60b27c82012088a820e38990d0c7fc009880a9c07c23842e886c6bbdc964ce6bdd5817ad357335ee6f87736404e7e06e5db192689a",
        tap: "=",
        mode: 1,
        ops: 12,
        stack: 1,
        wit: Some(33),
        tap_wit: Some(33),
        exec: Some(4),
    },
    // line 575
    V {
        ms: "j:and_v(v:hash160(20195b5a3d650c17f0f29f91c33f8f6335193d07),or_d(sha256(96de8fc8c256fa1e1556d41af431cace7dca68707c78dd88c3acab8b17164c47),older(16)))",
        wsh: "82926382012088a91420195b5a3d650c17f0f29f91c33f8f6335193d078882012088a82096de8fc8c256fa1e1556d41af431cace7dca68707c78dd88c3acab8b17164c4787736460b26868",
        tap: "=",
        mode: 1,
        ops: 16,
        stack: 2,
        wit: Some(66),
        tap_wit: Some(66),
        exec: Some(4),
    },
    // line 576
    V {
        ms: "and_b(hash256(32ba476771d01e37807990ead8719f08af494723de1d228f2c2c07cc0aa40bac),a:and_b(hash256(131772552c01444cd81360818376a040b7c3b2b7b0a53550ee3edde216cec61b),a:older(1)))",
        wsh: "82012088aa2032ba476771d01e37807990ead8719f08af494723de1d228f2c2c07cc0aa40bac876b82012088aa20131772552c01444cd81360818376a040b7c3b2b7b0a53550ee3edde216cec61b876b51b26c9a6c9a",
        tap: "=",
        mode: 3,
        ops: 15,
        stack: 2,
        wit: Some(66),
        tap_wit: Some(66),
        exec: Some(4),
    },
    // line 577
    V {
        ms: "thresh(2,multi(2,03a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7,036d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a00),a:multi(1,036d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a00),ac:pk_k(022f01e5e15cca351daff3843fb70f3c2f0a1bdd05e5af888a67784ef3e10a2a01))",
        wsh: "522103a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c721036d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a0052ae6b5121036d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a0051ae6c936b21022f01e5e15cca351daff3843fb70f3c2f0a1bdd05e5af888a67784ef3e10a2a01ac6c935287",
        tap: "?",
        mode: 39,
        ops: 13,
        stack: 6,
        wit: Some(222),
        tap_wit: Some(0),
        exec: Some(10),
    },
    // line 578
    V {
        ms: "and_n(sha256(d1ec675902ef1633427ca360b290b0b3045a0d9058ddb5e648b4c3c3224c5c68),t:or_i(v:older(4252898),v:older(144)))",
        wsh: "82012088a820d1ec675902ef1633427ca360b290b0b3045a0d9058ddb5e648b4c3c3224c5c68876400676303e2e440b26967029000b269685168",
        tap: "=",
        mode: 1,
        ops: 14,
        stack: 2,
        wit: Some(35),
        tap_wit: Some(35),
        exec: Some(4),
    },
    // line 579
    V {
        ms: "or_d(nd:and_v(v:older(4252898),v:older(4252898)),sha256(38df1c1f64a24a77b23393bca50dff872e31edc4f3b5aa3b90ad0b82f4f089b6))",
        wsh: "766303e2e440b26903e2e440b2696892736482012088a82038df1c1f64a24a77b23393bca50dff872e31edc4f3b5aa3b90ad0b82f4f089b68768",
        tap: "=",
        mode: 1,
        ops: 15,
        stack: 2,
        wit: Some(34),
        tap_wit: Some(34),
        exec: Some(3),
    },
    // line 580
    V {
        ms: "c:and_v(or_c(sha256(9267d3dbed802941483f1afa2a6bc68de5f653128aca9bf1461c5d0a3ad36ed2),v:multi(1,02c44d12c7065d812e8acf28d7cbb19f9011ecd9e9fdf281b0e6a3b5e87d22e7db)),pk_k(03acd484e2f0c7f65309ad178a9f559abde09796974c57e714c35f110dfc27ccbe))",
        wsh: "82012088a8209267d3dbed802941483f1afa2a6bc68de5f653128aca9bf1461c5d0a3ad36ed28764512102c44d12c7065d812e8acf28d7cbb19f9011ecd9e9fdf281b0e6a3b5e87d22e7db51af682103acd484e2f0c7f65309ad178a9f559abde09796974c57e714c35f110dfc27ccbeac",
        tap: "?",
        mode: 37,
        ops: 8,
        stack: 2,
        wit: Some(106),
        tap_wit: Some(0),
        exec: Some(4),
    },
    // line 581
    V {
        ms: "c:and_v(or_c(multi(2,036d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a00,02352bbf4a4cdd12564f93fa332ce333301d9ad40271f8107181340aef25be59d5),v:ripemd160(1b0f3c404d12075c68c938f9f60ebea4f74941a0)),pk_k(03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556))",
        wsh: "5221036d2b085e9e382ed10b69fc311a03f8641ccfff21574de0927513a49d9a688a002102352bbf4a4cdd12564f93fa332ce333301d9ad40271f8107181340aef25be59d552ae6482012088a6141b0f3c404d12075c68c938f9f60ebea4f74941a088682103fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556ac",
        tap: "?",
        mode: 39,
        ops: 10,
        stack: 5,
        wit: Some(220),
        tap_wit: Some(0),
        exec: Some(9),
    },
    // line 582
    V {
        ms: "and_v(andor(hash256(8a35d9ca92a48eaade6f53a64985e9e2afeb74dcf8acb4c3721e0dc7e4294b25),v:hash256(939894f70e6c3a25da75da0cc2071b4076d9b006563cf635986ada2e93c0d735),v:older(50000)),after(499999999))",
        wsh: "82012088aa208a35d9ca92a48eaade6f53a64985e9e2afeb74dcf8acb4c3721e0dc7e4294b2587640350c300b2696782012088aa20939894f70e6c3a25da75da0cc2071b4076d9b006563cf635986ada2e93c0d735886804ff64cd1db1",
        tap: "=",
        mode: 1,
        ops: 14,
        stack: 2,
        wit: Some(66),
        tap_wit: Some(66),
        exec: Some(4),
    },
    // line 583
    V {
        ms: "andor(hash256(5f8d30e655a7ba0d7596bb3ddfb1d2d20390d23b1845000e1e118b3be1b3f040),j:and_v(v:hash160(3a2bff0da9d96868e66abc4427bea4691cf61ccd),older(4194305)),ripemd160(44d90e2d3714c8663b632fcf0f9d5f22192cc4c8))",
        wsh: "82012088aa205f8d30e655a7ba0d7596bb3ddfb1d2d20390d23b1845000e1e118b3be1b3f040876482012088a61444d90e2d3714c8663b632fcf0f9d5f22192cc4c8876782926382012088a9143a2bff0da9d96868e66abc4427bea4691cf61ccd8803010040b26868",
        tap: "=",
        mode: 1,
        ops: 20,
        stack: 2,
        wit: Some(66),
        tap_wit: Some(66),
        exec: Some(4),
    },
    // line 584
    V {
        ms: "or_i(c:and_v(v:after(500000),pk_k(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)),sha256(d9147961436944f43cd99d28b2bbddbf452ef872b30c8279e255e7daafc7f946))",
        wsh: "630320a107b1692102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac6782012088a820d9147961436944f43cd99d28b2bbddbf452ef872b30c8279e255e7daafc7f9468768",
        tap: "630320a107b16920c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac6782012088a820d9147961436944f43cd99d28b2bbddbf452ef872b30c8279e255e7daafc7f9468768",
        mode: 3,
        ops: 10,
        stack: 2,
        wit: Some(75),
        tap_wit: Some(68),
        exec: Some(3),
    },
    // line 585
    V {
        ms: "thresh(2,c:pk_h(025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc),s:sha256(e38990d0c7fc009880a9c07c23842e886c6bbdc964ce6bdd5817ad357335ee6f),a:hash160(dd69735817e0e3f6f826a9238dc2e291184f0131))",
        wsh: "76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac7c82012088a820e38990d0c7fc009880a9c07c23842e886c6bbdc964ce6bdd5817ad357335ee6f87936b82012088a914dd69735817e0e3f6f826a9238dc2e291184f0131876c935287",
        tap: "76a9141a7ac36cfa8431ab2395d701b0050045ae4a37d188ac7c82012088a820e38990d0c7fc009880a9c07c23842e886c6bbdc964ce6bdd5817ad357335ee6f87936b82012088a914dd69735817e0e3f6f826a9238dc2e291184f0131876c935287",
        mode: 1,
        ops: 18,
        stack: 4,
        wit: Some(101),
        tap_wit: Some(100),
        exec: Some(6),
    },
    // line 586
    V {
        ms: "and_n(sha256(9267d3dbed802941483f1afa2a6bc68de5f653128aca9bf1461c5d0a3ad36ed2),uc:and_v(v:older(144),pk_k(03fe72c435413d33d48ac09c9161ba8b09683215439d62b7940502bda8b202e6ce)))",
        wsh: "82012088a8209267d3dbed802941483f1afa2a6bc68de5f653128aca9bf1461c5d0a3ad36ed28764006763029000b2692103fe72c435413d33d48ac09c9161ba8b09683215439d62b7940502bda8b202e6ceac67006868",
        tap: "82012088a8209267d3dbed802941483f1afa2a6bc68de5f653128aca9bf1461c5d0a3ad36ed28764006763029000b26920fe72c435413d33d48ac09c9161ba8b09683215439d62b7940502bda8b202e6ceac67006868",
        mode: 5,
        ops: 13,
        stack: 3,
        wit: Some(108),
        tap_wit: Some(101),
        exec: Some(5),
    },
    // line 587
    V {
        ms: "and_n(c:pk_k(03daed4f2be3a8bf278e70132fb0beb7522f570e144bf615c07e996d443dee8729),and_b(l:older(4252898),a:older(16)))",
        wsh: "2103daed4f2be3a8bf278e70132fb0beb7522f570e144bf615c07e996d443dee8729ac64006763006703e2e440b2686b60b26c9a68",
        tap: "20daed4f2be3a8bf278e70132fb0beb7522f570e144bf615c07e996d443dee8729ac64006763006703e2e440b2686b60b26c9a68",
        mode: 15,
        ops: 12,
        stack: 2,
        wit: Some(74),
        tap_wit: Some(67),
        exec: Some(3),
    },
    // line 588
    V {
        ms: "c:or_i(and_v(v:older(16),pk_h(02d7924d4f7d43ea965a465ae3095ff41131e5946f3c85f79e44adbcf8e27e080e)),pk_h(026a245bf6dc698504c89a20cfded60853152b695336c28063b61c65cbd269e6b4))",
        wsh: "6360b26976a9149fc5dbe5efdce10374a4dd4053c93af540211718886776a9142fbd32c8dd59ee7c17e66cb6ebea7e9846c3040f8868ac",
        tap: "6360b26976a9144d4421361c3289bdad06441ffaee8be8e786f1ad886776a91460d4a7bcbd08f58e58bd208d1069837d7adb16ae8868ac",
        mode: 7,
        ops: 12,
        stack: 3,
        wit: Some(109),
        tap_wit: Some(101),
        exec: Some(4),
    },
    // line 589
    V {
        ms: "or_d(c:pk_h(02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13),andor(c:pk_k(024ce119c96e2fa357200b559b2f7dd5a5f02d5290aff74b03f3e471b273211c97),older(2016),after(1567547623)))",
        wsh: "76a914c42e7ef92fdb603af844d064faad95db9bcdfd3d88ac736421024ce119c96e2fa357200b559b2f7dd5a5f02d5290aff74b03f3e471b273211c97ac6404e7e06e5db16702e007b26868",
        tap: "76a91421ab1a140d0d305b8ff62bdb887d9fef82c9899e88ac7364204ce119c96e2fa357200b559b2f7dd5a5f02d5290aff74b03f3e471b273211c97ac6404e7e06e5db16702e007b26868",
        mode: 3,
        ops: 13,
        stack: 3,
        wit: Some(108),
        tap_wit: Some(100),
        exec: Some(5),
    },
    // line 590
    V {
        ms: "c:andor(ripemd160(6ad07d21fd5dfc646f0b30577045ce201616b9ba),pk_h(02d7924d4f7d43ea965a465ae3095ff41131e5946f3c85f79e44adbcf8e27e080e),and_v(v:hash256(8a35d9ca92a48eaade6f53a64985e9e2afeb74dcf8acb4c3721e0dc7e4294b25),pk_h(03d01115d548e7561b15c38f004d734633687cf4419620095bc5b0f47070afe85a)))",
        wsh: "82012088a6146ad07d21fd5dfc646f0b30577045ce201616b9ba876482012088aa208a35d9ca92a48eaade6f53a64985e9e2afeb74dcf8acb4c3721e0dc7e4294b258876a914dd100be7d9aea5721158ebde6d6a1fd8fff93bb1886776a9149fc5dbe5efdce10374a4dd4053c93af5402117188868ac",
        tap: "82012088a6146ad07d21fd5dfc646f0b30577045ce201616b9ba876482012088aa208a35d9ca92a48eaade6f53a64985e9e2afeb74dcf8acb4c3721e0dc7e4294b258876a914a63d1e4d2ed109246c600ec8c19cce546b65b1cc886776a9144d4421361c3289bdad06441ffaee8be8e786f1ad8868ac",
        mode: 5,
        ops: 18,
        stack: 3,
        wit: Some(140),
        tap_wit: Some(132),
        exec: Some(5),
    },
    // line 591
    V {
        ms: "c:andor(u:ripemd160(6ad07d21fd5dfc646f0b30577045ce201616b9ba),pk_h(03daed4f2be3a8bf278e70132fb0beb7522f570e144bf615c07e996d443dee8729),or_i(pk_h(022f01e5e15cca351daff3843fb70f3c2f0a1bdd05e5af888a67784ef3e10a2a01),pk_h(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)))",
        wsh: "6382012088a6146ad07d21fd5dfc646f0b30577045ce201616b9ba87670068646376a9149652d86bedf43ad264362e6e6eba6eb764508127886776a914751e76e8199196d454941c45d1b3a323f1433bd688686776a91420d637c1a6404d2227f3561fdbaff5a680dba6488868ac",
        tap: "6382012088a6146ad07d21fd5dfc646f0b30577045ce201616b9ba87670068646376a914ceedcb44b38bdbcb614d872223964fd3dca8a434886776a914f678d9b79045452c8c64e9309d0f0046056e26c588686776a914a2a75e1819afa208f6c89ae0da43021116dfcb0c8868ac",
        mode: 5,
        ops: 23,
        stack: 4,
        wit: Some(142),
        tap_wit: Some(134),
        exec: Some(5),
    },
    // line 592
    V {
        ms: "c:or_i(andor(c:pk_h(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),pk_h(022f01e5e15cca351daff3843fb70f3c2f0a1bdd05e5af888a67784ef3e10a2a01),pk_h(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)),pk_k(02d7924d4f7d43ea965a465ae3095ff41131e5946f3c85f79e44adbcf8e27e080e))",
        wsh: "6376a914fcd35ddacad9f2d5be5e464639441c6065e6955d88ac6476a91406afd46bcdfd22ef94ac122aa11f241244a37ecc886776a9149652d86bedf43ad264362e6e6eba6eb7645081278868672102d7924d4f7d43ea965a465ae3095ff41131e5946f3c85f79e44adbcf8e27e080e68ac",
        tap: "6376a914fd1690c37fa3b0f04395ddc9415b220ab1ccc59588ac6476a9149b652a14674a506079f574d20ca7daef6f9a66bb886776a914ceedcb44b38bdbcb614d872223964fd3dca8a43488686720d7924d4f7d43ea965a465ae3095ff41131e5946f3c85f79e44adbcf8e27e080e68ac",
        mode: 7,
        ops: 17,
        stack: 5,
        wit: Some(216),
        tap_wit: Some(200),
        exec: Some(6),
    },
    // line 593
    V {
        ms: "thresh(1,c:pk_k(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),altv:after(1000000000),altv:after(100))",
        wsh: "2103d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac6b6300670400ca9a3bb16951686c936b6300670164b16951686c935187",
        tap: "20d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac6b6300670400ca9a3bb16951686c936b6300670164b16951686c935187",
        mode: 1,
        ops: 18,
        stack: 3,
        wit: Some(77),
        tap_wit: Some(70),
        exec: Some(4),
    },
    // line 594
    V {
        ms: "thresh(2,c:pk_k(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),ac:pk_k(03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556),altv:after(1000000000),altv:after(100))",
        wsh: "2103d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac6b2103fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556ac6c936b6300670400ca9a3bb16951686c936b6300670164b16951686c935287",
        tap: "20d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac6b20fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556ac6c936b6300670400ca9a3bb16951686c936b6300670164b16951686c935287",
        mode: 11,
        ops: 22,
        stack: 4,
        wit: Some(150),
        tap_wit: Some(136),
        exec: Some(5),
    },
    // line 610
    V {
        ms: "and_v(v:multi_a(2,03d01115d548e7561b15c38f004d734633687cf4419620095bc5b0f47070afe85a,025601570cb47f238d2b0286db4a990fa0f3ba28d1a319f5e7cf55c2a2444da7cc),after(1231488000))",
        wsh: "?",
        tap: "20d01115d548e7561b15c38f004d734633687cf4419620095bc5b0f47070afe85aac205601570cb47f238d2b0286db4a990fa0f3ba28d1a319f5e7cf55c2a2444da7ccba529d0400046749b1",
        mode: 23,
        ops: 4,
        stack: 2,
        wit: None,
        tap_wit: None,
        exec: Some(3),
    },
    // line 620
    V {
        ms: "thresh(2,dv:older(42),s:pk(025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc),s:pk(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65))",
        wsh: "?",
        tap: "7663012ab269687c205cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bcac937c20d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac935287",
        mode: 23,
        ops: 12,
        stack: 3,
        wit: None,
        tap_wit: None,
        exec: Some(4),
    },
    // line 664
    V {
        ms: "thresh(2,c:pk_k(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),altv:after(100))",
        wsh: "2103d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac6b6300670164b16951686c935287",
        tap: "20d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac6b6300670164b16951686c935287",
        mode: 7,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 666
    V {
        ms: "thresh(1,c:pk_k(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),sc:pk_k(03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556))",
        wsh: "2103d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac7c2103fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556ac935187",
        tap: "20d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac7c20fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556ac935187",
        mode: 7,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 668
    V {
        ms: "thresh(3,c:pk_k(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),sc:pk_k(03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556))",
        wsh: "2103d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac7c2103fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556ac935187",
        tap: "=",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 670
    V {
        ms: "thresh(0,c:pk_k(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),sc:pk_k(03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556))",
        wsh: "2103d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65ac7c2103fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556ac935187",
        tap: "=",
        mode: 0,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 731
    V {
        ms: "after(100)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 732
    V {
        ms: "after(1000000000)",
        wsh: "?",
        tap: "?",
        mode: 3,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 733
    V {
        ms: "or_b(l:after(100),al:after(1000000000))",
        wsh: "?",
        tap: "?",
        mode: 1,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 734
    V {
        ms: "and_b(after(100),a:after(1000000000))",
        wsh: "?",
        tap: "?",
        mode: 11,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 739
    V {
        ms: "thresh(2,ltv:after(1000000000),altv:after(100),a:pk(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65))",
        wsh: "?",
        tap: "?",
        mode: 11,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
    // line 741
    V {
        ms: "thresh(1,c:pk_k(03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65),altv:after(1000000000),altv:after(100))",
        wsh: "?",
        tap: "?",
        mode: 1,
        ops: -1,
        stack: -1,
        wit: None,
        tap_wit: None,
        exec: None,
    },
];

/// A satisfier for the BIP-379 `redeem.json` cases: dummy signatures for
/// the keys that can sign, the preimage if available, and the sequence.
struct RedeemSatisfier {
    signers: Vec<Vec<u8>>,
    preimage: Option<[u8; 32]>,
    sequence: Option<u32>,
}

impl Satisfier for RedeemSatisfier {
    fn signature(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.signers.iter().any(|k| k == key).then(|| {
            let mut sig = vec![0x30; 71];
            sig.push(1);
            sig
        })
    }
    fn preimage(&self, kind: HashKind, hash: &[u8]) -> Option<[u8; 32]> {
        let p = self.preimage?;
        let h = match kind {
            HashKind::Sha256 => crate::hash::sha256_once(&p).to_vec(),
            HashKind::Hash256 => crate::hash::dsha256(&p).to_vec(),
            HashKind::Hash160 => hash160(&p).to_vec(),
            HashKind::Ripemd160 => crate::hash::ripemd160_vec(&p),
        };
        (h == hash).then_some(p)
    }
    fn check_older(&self, n: u32) -> bool {
        self.sequence.is_some_and(|s| n <= s)
    }
}

/// BIP-379's `redeem.json` (bips commit a7f91321): whether a satisfaction
/// exists, given the keys that sign, the preimage and the sequence (P2WSH).
#[test]
fn bip379_redeem() {
    check_bip379_redeem(include_str!("../testdata/bip379/redeem.json"));
}

fn check_bip379_redeem(text: &str) {
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let ids = v["identifiers"].as_object().unwrap();
    let mut names: Vec<&String> = ids.keys().collect();
    names.sort_by_key(|n| core::cmp::Reverse(n.len()));
    let id = |n: &str| ids[n].as_str().unwrap().to_string();
    let mut checked = 0;
    for case in v["test_cases"].as_array().unwrap() {
        let mut ms = case["miniscript"].as_str().unwrap().to_string();
        for n in &names {
            ms = ms.replace(n.as_str(), &id(n));
        }
        let valid = case["valid"].as_bool().unwrap();
        // cases naming keys the file does not define cannot be satisfied
        let Ok(m) = Miniscript::parse(&ms, MiniscriptContext::P2wsh) else {
            assert!(!valid, "{ms}");
            continue;
        };
        let sat = RedeemSatisfier {
            signers: (1..=3)
                .filter(|i| case[format!("can_sign_{i}")].as_bool() == Some(true))
                .map(|i| hexstr::decode(&id(&format!("key_{i}"))).unwrap())
                .collect(),
            preimage: (case["has_preimage"].as_bool() == Some(true)).then(|| {
                hexstr::decode(&id("preimage_1"))
                    .unwrap()
                    .try_into()
                    .unwrap()
            }),
            sequence: case["sequence"].as_u64().map(|s| s as u32),
        };
        let r = m.satisfy(&sat, 0, 0);
        assert_eq!(
            r.is_ok(),
            valid,
            "{} {}",
            case["miniscript"],
            case["comment"]
        );
        checked += 1;
    }
    assert!(checked > 30);
}
