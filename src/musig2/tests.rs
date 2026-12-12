//! The BIP-327 test vectors: every JSON file of bitcoin/bips
//! `bip-0327/vectors/` at commit c1adae92e056679a24d0849d46a9909e5f3cbf93
//! (BIP-327 version 1.0.5), copied unmodified into `testdata/bip327/`. Each
//! test mirrors the matching `test_*_vectors` function of the BIP's
//! `reference.py` at the same commit, with every valid and every error case.
//! The BIP-328 vectors are from bip-0328.mediawiki at the same commit.

use super::*;
use crate::crypto::secp256k1::bip340_verify;
use serde_json::Value;

fn load(name: &str) -> Value {
    let text = match name {
        "key_sort" => include_str!("../../testdata/bip327/key_sort_vectors.json"),
        "key_agg" => include_str!("../../testdata/bip327/key_agg_vectors.json"),
        "nonce_gen" => include_str!("../../testdata/bip327/nonce_gen_vectors.json"),
        "nonce_agg" => include_str!("../../testdata/bip327/nonce_agg_vectors.json"),
        "sign_verify" => include_str!("../../testdata/bip327/sign_verify_vectors.json"),
        "tweak" => include_str!("../../testdata/bip327/tweak_vectors.json"),
        "det_sign" => include_str!("../../testdata/bip327/det_sign_vectors.json"),
        "sig_agg" => include_str!("../../testdata/bip327/sig_agg_vectors.json"),
        _ => unreachable!(),
    };
    serde_json::from_str(text).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn fixed<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}

/// A list of hex strings of any length (the vectors include malformed keys
/// and nonces), kept as byte vectors.
fn list(v: &Value) -> Vec<Vec<u8>> {
    v.as_array().unwrap().iter().map(bytes).collect()
}

fn indices(v: &Value) -> Vec<usize> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|i| i.as_u64().unwrap() as usize)
        .collect()
}

/// Picks entries of a list by index, as fixed-size arrays. The vectors'
/// malformed keys are 33 bytes too, so this never truncates.
fn pick<const N: usize>(all: &[Vec<u8>], idx: &Value) -> Vec<[u8; N]> {
    indices(idx)
        .into_iter()
        .map(|i| all[i].clone().try_into().unwrap())
        .collect()
}

fn tweaks_of(all: &[Vec<u8>], idx: &[usize], xonly: &Value) -> Vec<Tweak> {
    let flags: Vec<bool> = xonly
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_bool().unwrap())
        .collect();
    assert_eq!(idx.len(), flags.len());
    idx.iter()
        .zip(flags)
        .map(|(&i, x)| {
            let t: [u8; 32] = all[i].clone().try_into().unwrap();
            if x { Tweak::xonly(t) } else { Tweak::plain(t) }
        })
        .collect()
}

/// The error a vector's `error` object names, as this module reports it.
/// Messages map to variants one to one; `signer` is the blamed index.
fn expected_error(err: &Value) -> Error {
    match err["type"].as_str().unwrap() {
        "invalid_contribution" => {
            let signer = err["signer"].as_u64().map(|s| s as usize);
            match (err["contrib"].as_str().unwrap(), signer) {
                ("pubkey", Some(i)) => Error::InvalidPubkey(i),
                ("pubnonce", Some(i)) => Error::InvalidPubNonce(i),
                ("psig", Some(i)) => Error::InvalidPartialSig(i),
                ("aggnonce" | "aggothernonce", None) => Error::InvalidAggNonce,
                other => panic!("unexpected contribution {other:?}"),
            }
        }
        "value" => match err["message"].as_str().unwrap() {
            "The tweak must be less than n." => Error::TweakOutOfRange,
            "The result of tweaking cannot be infinity." => Error::Infinity,
            "The signer's pubkey must be included in the list of pubkeys." => Error::NotParticipant,
            "first secnonce value is out of range." | "second secnonce value is out of range." => {
                Error::InvalidSecNonce
            }
            "Public key does not match nonce_gen argument" => Error::SecNonceKeyMismatch,
            m => panic!("unexpected message {m}"),
        },
        t => panic!("unexpected error type {t}"),
    }
}

#[test]
fn key_sort_vectors() {
    let v = load("key_sort");
    let mut keys = pick::<33>(&list(&v["pubkeys"]), &serde_json::json!([0, 1, 2, 3, 4, 5]));
    let sorted = pick::<33>(
        &list(&v["sorted_pubkeys"]),
        &serde_json::json!([0, 1, 2, 3, 4, 5]),
    );
    key_sort(&mut keys);
    assert_eq!(keys, sorted);
}

#[test]
fn key_agg_vectors() {
    let v = load("key_agg");
    let x = list(&v["pubkeys"]);
    let t = list(&v["tweaks"]);
    let valid = v["valid_test_cases"].as_array().unwrap();
    assert_eq!(valid.len(), 5);
    for case in valid {
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let want: [u8; 32] = fixed(&case["expected"]);
        assert_eq!(KeyAggContext::new(&pubkeys).unwrap().xonly_pubkey(), want);
    }
    let errors = v["error_test_cases"].as_array().unwrap();
    assert_eq!(errors.len(), 5);
    for case in errors {
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let tweaks = tweaks_of(&t, &indices(&case["tweak_indices"]), &case["is_xonly"]);
        assert_eq!(
            key_agg_and_tweak(&pubkeys, &tweaks).unwrap_err(),
            expected_error(&case["error"]),
            "{}",
            case["comment"]
        );
    }
}

#[test]
fn nonce_gen_vectors() {
    let v = load("nonce_gen");
    let cases = v["test_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for case in cases {
        let opt = |k: &str| (!case[k].is_null()).then(|| bytes(&case[k]));
        let rand: [u8; 32] = fixed(&case["rand_"]);
        let sk: Option<[u8; 32]> = opt("sk").map(|b| b.try_into().unwrap());
        let pk: [u8; 33] = fixed(&case["pk"]);
        let aggpk: Option<[u8; 32]> = opt("aggpk").map(|b| b.try_into().unwrap());
        let msg = opt("msg");
        let extra = opt("extra_in");
        let (sec, pubnonce) = nonce_gen(
            &rand,
            sk.as_ref(),
            &pk,
            aggpk.as_ref(),
            msg.as_deref(),
            extra.as_deref(),
        )
        .unwrap();
        assert_eq!(sec.bytes.to_vec(), bytes(&case["expected_secnonce"]));
        assert_eq!(pubnonce.to_vec(), bytes(&case["expected_pubnonce"]));
        assert_eq!(sec.public_key(), pk);
    }
}

#[test]
fn nonce_agg_vectors() {
    let v = load("nonce_agg");
    let p = list(&v["pnonces"]);
    let valid = v["valid_test_cases"].as_array().unwrap();
    assert_eq!(valid.len(), 2);
    for case in valid {
        let nonces = pick::<66>(&p, &case["pnonce_indices"]);
        assert_eq!(
            nonce_agg(&nonces).unwrap().to_vec(),
            bytes(&case["expected"])
        );
    }
    let errors = v["error_test_cases"].as_array().unwrap();
    assert_eq!(errors.len(), 3);
    for case in errors {
        let nonces = pick::<66>(&p, &case["pnonce_indices"]);
        assert_eq!(
            nonce_agg(&nonces).unwrap_err(),
            expected_error(&case["error"]),
            "{}",
            case["comment"]
        );
    }
}

#[test]
fn sign_verify_vectors() {
    let v = load("sign_verify");
    let sk: [u8; 32] = fixed(&v["sk"]);
    let x = list(&v["pubkeys"]);
    assert_eq!(individual_pubkey(&sk).unwrap().to_vec(), x[0]);
    let secnonces = list(&v["secnonces"]);
    let pn = list(&v["pnonces"]);
    let first: [u8; 97] = secnonces[0].clone().try_into().unwrap();
    let k1 = nonzero_scalar(&arr32(&first[..32])).unwrap();
    let k2 = nonzero_scalar(&arr32(&first[32..64])).unwrap();
    assert_eq!(pubnonce_of(&k1, &k2).unwrap().to_vec(), pn[0]);
    let aggnonces = list(&v["aggnonces"]);
    let agg = |idx: &[usize]| {
        let n: Vec<[u8; 66]> = idx
            .iter()
            .map(|&i| pn[i].clone().try_into().unwrap())
            .collect();
        nonce_agg(&n).unwrap().to_vec()
    };
    assert_eq!(aggnonces[0], agg(&[0, 1, 2]));
    assert_eq!(aggnonces[1], agg(&[0, 3]));
    assert_eq!(aggnonces[1], [0u8; 66]);
    let msgs = list(&v["msgs"]);

    let valid = v["valid_test_cases"].as_array().unwrap();
    assert_eq!(valid.len(), 7);
    for case in valid {
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let nonces = pick::<66>(&pn, &case["nonce_indices"]);
        let aggnonce: [u8; 66] = aggnonces[case["aggnonce_index"].as_u64().unwrap() as usize]
            .clone()
            .try_into()
            .unwrap();
        assert_eq!(nonce_agg(&nonces).unwrap(), aggnonce);
        let msg = &msgs[case["msg_index"].as_u64().unwrap() as usize];
        let signer = case["signer_index"].as_u64().unwrap() as usize;
        let want: [u8; 32] = fixed(&case["expected"]);

        let session = SessionContext::new(&aggnonce, &pubkeys, &[], msg).unwrap();
        let secnonce = SecNonce::dangerous_from_bytes(&first);
        assert_eq!(session.sign(secnonce, &sk).unwrap(), want);
        partial_sig_verify(&want, &nonces, &pubkeys, &[], msg, signer).unwrap();
        session
            .verify_partial_sig(&want, &nonces[signer], &pubkeys[signer])
            .unwrap();
    }

    let sign_errors = v["sign_error_test_cases"].as_array().unwrap();
    assert_eq!(sign_errors.len(), 11);
    for case in sign_errors {
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let aggnonce: [u8; 66] = aggnonces[case["aggnonce_index"].as_u64().unwrap() as usize]
            .clone()
            .try_into()
            .unwrap();
        let msg = &msgs[case["msg_index"].as_u64().unwrap() as usize];
        let sn: [u8; 97] = secnonces[case["secnonce_index"].as_u64().unwrap() as usize]
            .clone()
            .try_into()
            .unwrap();
        // the session values are computed first, as GetSessionValues is
        // Sign's first step
        let got = SessionContext::new(&aggnonce, &pubkeys, &[], msg)
            .and_then(|s| s.sign(SecNonce::dangerous_from_bytes(&sn), &sk));
        assert_eq!(
            got.unwrap_err(),
            expected_error(&case["error"]),
            "{}",
            case["comment"]
        );
    }

    let fails = v["verify_fail_test_cases"].as_array().unwrap();
    assert_eq!(fails.len(), 3);
    for case in fails {
        let sig: [u8; 32] = fixed(&case["sig"]);
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let nonces = pick::<66>(&pn, &case["nonce_indices"]);
        let msg = &msgs[case["msg_index"].as_u64().unwrap() as usize];
        let signer = case["signer_index"].as_u64().unwrap() as usize;
        assert_eq!(
            partial_sig_verify(&sig, &nonces, &pubkeys, &[], msg, signer),
            Err(Error::InvalidPartialSig(signer)),
            "{}",
            case["comment"]
        );
    }

    let verify_errors = v["verify_error_test_cases"].as_array().unwrap();
    assert_eq!(verify_errors.len(), 2);
    for case in verify_errors {
        let sig: [u8; 32] = fixed(&case["sig"]);
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let nonces = pick::<66>(&pn, &case["nonce_indices"]);
        let msg = &msgs[case["msg_index"].as_u64().unwrap() as usize];
        let signer = case["signer_index"].as_u64().unwrap() as usize;
        assert_eq!(
            partial_sig_verify(&sig, &nonces, &pubkeys, &[], msg, signer).unwrap_err(),
            expected_error(&case["error"]),
            "{}",
            case["comment"]
        );
    }
}

#[test]
fn tweak_vectors() {
    let v = load("tweak");
    let sk: [u8; 32] = fixed(&v["sk"]);
    let x = list(&v["pubkeys"]);
    assert_eq!(individual_pubkey(&sk).unwrap().to_vec(), x[0]);
    let secnonce: [u8; 97] = fixed(&v["secnonce"]);
    let pn = list(&v["pnonces"]);
    let k1 = nonzero_scalar(&arr32(&secnonce[..32])).unwrap();
    let k2 = nonzero_scalar(&arr32(&secnonce[32..64])).unwrap();
    assert_eq!(pubnonce_of(&k1, &k2).unwrap().to_vec(), pn[0]);
    let aggnonce: [u8; 66] = fixed(&v["aggnonce"]);
    let three: Vec<[u8; 66]> = pn[..3]
        .iter()
        .map(|n| n.clone().try_into().unwrap())
        .collect();
    assert_eq!(nonce_agg(&three).unwrap(), aggnonce);
    let t = list(&v["tweaks"]);
    let msg = bytes(&v["msg"]);

    let valid = v["valid_test_cases"].as_array().unwrap();
    assert_eq!(valid.len(), 6);
    for case in valid {
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let nonces = pick::<66>(&pn, &case["nonce_indices"]);
        let tweaks = tweaks_of(&t, &indices(&case["tweak_indices"]), &case["is_xonly"]);
        let signer = case["signer_index"].as_u64().unwrap() as usize;
        let want: [u8; 32] = fixed(&case["expected"]);
        let session = SessionContext::new(&aggnonce, &pubkeys, &tweaks, &msg).unwrap();
        let got = session
            .sign(SecNonce::dangerous_from_bytes(&secnonce), &sk)
            .unwrap();
        assert_eq!(got, want, "{}", case["comment"]);
        partial_sig_verify(&want, &nonces, &pubkeys, &tweaks, &msg, signer).unwrap();
    }

    let errors = v["error_test_cases"].as_array().unwrap();
    assert_eq!(errors.len(), 1);
    for case in errors {
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let tweaks = tweaks_of(&t, &indices(&case["tweak_indices"]), &case["is_xonly"]);
        let got = SessionContext::new(&aggnonce, &pubkeys, &tweaks, &msg)
            .and_then(|s| s.sign(SecNonce::dangerous_from_bytes(&secnonce), &sk));
        assert_eq!(
            got.unwrap_err(),
            expected_error(&case["error"]),
            "{}",
            case["comment"]
        );
    }
}

#[test]
fn det_sign_vectors() {
    let v = load("det_sign");
    let sk: [u8; 32] = fixed(&v["sk"]);
    let x = list(&v["pubkeys"]);
    assert_eq!(individual_pubkey(&sk).unwrap().to_vec(), x[0]);
    let msgs = list(&v["msgs"]);
    let case_inputs = |case: &Value| {
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let other: [u8; 66] = fixed(&case["aggothernonce"]);
        let t = list(&case["tweaks"]);
        let tweaks = tweaks_of(&t, &(0..t.len()).collect::<Vec<_>>(), &case["is_xonly"]);
        let msg = msgs[case["msg_index"].as_u64().unwrap() as usize].clone();
        let rand: Option<[u8; 32]> = (!case["rand"].is_null()).then(|| fixed(&case["rand"]));
        (pubkeys, other, tweaks, msg, rand)
    };

    let valid = v["valid_test_cases"].as_array().unwrap();
    assert_eq!(valid.len(), 6);
    for case in valid {
        let (pubkeys, other, tweaks, msg, rand) = case_inputs(case);
        let signer = case["signer_index"].as_u64().unwrap() as usize;
        let want = list(&case["expected"]);
        let (pubnonce, psig) =
            deterministic_sign(&sk, &other, &pubkeys, &tweaks, &msg, rand.as_ref()).unwrap();
        assert_eq!(pubnonce.to_vec(), want[0], "{}", case["comment"]);
        assert_eq!(psig.to_vec(), want[1], "{}", case["comment"]);
        let aggnonce = nonce_agg(&[other, pubnonce]).unwrap();
        let session = SessionContext::new(&aggnonce, &pubkeys, &tweaks, &msg).unwrap();
        session
            .verify_partial_sig(&psig, &pubnonce, &pubkeys[signer])
            .unwrap();
    }

    let errors = v["error_test_cases"].as_array().unwrap();
    assert_eq!(errors.len(), 5);
    for case in errors {
        let (pubkeys, other, tweaks, msg, rand) = case_inputs(case);
        assert_eq!(
            deterministic_sign(&sk, &other, &pubkeys, &tweaks, &msg, rand.as_ref()).unwrap_err(),
            expected_error(&case["error"]),
            "{}",
            case["comment"]
        );
    }
}

#[test]
fn sig_agg_vectors() {
    let v = load("sig_agg");
    let x = list(&v["pubkeys"]);
    let pn = list(&v["pnonces"]);
    let t = list(&v["tweaks"]);
    let ps = list(&v["psigs"]);
    let msg = bytes(&v["msg"]);

    let valid = v["valid_test_cases"].as_array().unwrap();
    assert_eq!(valid.len(), 6);
    for case in valid {
        let nonces = pick::<66>(&pn, &case["nonce_indices"]);
        let aggnonce: [u8; 66] = fixed(&case["aggnonce"]);
        assert_eq!(nonce_agg(&nonces).unwrap(), aggnonce);
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let tweaks = tweaks_of(&t, &indices(&case["tweak_indices"]), &case["is_xonly"]);
        let psigs = pick::<32>(&ps, &case["psig_indices"]);
        let want: [u8; 64] = fixed(&case["expected"]);
        let session = SessionContext::new(&aggnonce, &pubkeys, &tweaks, &msg).unwrap();
        let sig = session.partial_sig_agg(&psigs).unwrap();
        assert_eq!(sig, want, "{}", case["comment"]);
        let aggpk = key_agg_and_tweak(&pubkeys, &tweaks).unwrap().xonly_pubkey();
        assert!(bip340_verify(&aggpk, msg[..].try_into().unwrap(), &sig));
    }

    let errors = v["error_test_cases"].as_array().unwrap();
    assert_eq!(errors.len(), 1);
    for case in errors {
        let nonces = pick::<66>(&pn, &case["nonce_indices"]);
        let aggnonce = nonce_agg(&nonces).unwrap();
        let pubkeys = pick::<33>(&x, &case["key_indices"]);
        let tweaks = tweaks_of(&t, &indices(&case["tweak_indices"]), &case["is_xonly"]);
        let psigs = pick::<32>(&ps, &case["psig_indices"]);
        let session = SessionContext::new(&aggnonce, &pubkeys, &tweaks, &msg).unwrap();
        assert_eq!(
            session.partial_sig_agg(&psigs).unwrap_err(),
            expected_error(&case["error"]),
            "{}",
            case["comment"]
        );
    }
}

/// BIP-328's test vectors: the aggregate of the listed keys (in the listed
/// order) and its synthetic xpub.
#[test]
fn bip328_synthetic_xpubs() {
    const VECTORS: &[(&str, &str, &[&str])] = &[
        (
            "0354240c76b8f2999143301a99c7f721ee57eee0bce401df3afeaa9ae218c70f23",
            "xpub661MyMwAqRbcFt6tk3uaczE1y6EvM1TqXvawXcYmFEWijEM4PDBnuCXwwXEKGEouzXE6QLLRxjatMcLLzJ5LV5Nib1BN7vJg6yp45yHHRbm",
            &[
                "03935F972DA013F80AE011890FA89B67A27B7BE6CCB24D3274D18B2D4067F261A9",
                "02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
            ],
        ),
        (
            "0290539eede565f5d054f32cc0c220126889ed1e5d193baf15aef344fe59d4610c",
            "xpub661MyMwAqRbcFt6tk3uaczE1y6EvM1TqXvawXcYmFEWijEM4PDBnuCXwwVk5TFJk8Tw5WAdV3DhrGfbFA216sE9BsQQiSFTdudkETnKdg8k",
            &[
                "02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
                "03DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
                "023590A94E768F8E1815C2F24B4D80A8E3149316C3518CE7B7AD338368D038CA66",
            ],
        ),
        (
            "022479f134cdb266141dab1a023cbba30a870f8995b95a91fc8464e56a7d41f8ea",
            "xpub661MyMwAqRbcFt6tk3uaczE1y6EvM1TqXvawXcYmFEWijEM4PDBnuCXwwUvaZYpysLX4wN59tjwU5pBuDjNrPEJbfxjLwn7ruzbXTcUTHkZ",
            &[
                "02DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
                "023590A94E768F8E1815C2F24B4D80A8E3149316C3518CE7B7AD338368D038CA66",
                "02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
                "03935F972DA013F80AE011890FA89B67A27B7BE6CCB24D3274D18B2D4067F261A9",
            ],
        ),
    ];
    for (agg, xpub, keys) in VECTORS {
        let keys: Vec<[u8; 33]> = keys
            .iter()
            .map(|k| hex::decode(k).unwrap().try_into().unwrap())
            .collect();
        let ctx = KeyAggContext::new(&keys).unwrap();
        assert_eq!(hex::encode(ctx.plain_pubkey()), *agg);
        let payload = ctx.bip328_xpub();
        let mut full = [0u8; 82];
        full[..78].copy_from_slice(&payload);
        full[78..].copy_from_slice(&crate::hash::dsha256(&payload)[..4]);
        let mut text = [0u8; 120];
        let n = crate::base58::encode_to_slice(&full, &mut text).unwrap();
        assert_eq!(core::str::from_utf8(&text[..n]).unwrap(), *xpub);
    }
}

/// BIP-328 derivation agrees with BIP-32's own CKDpub on the synthetic xpub.
#[cfg(feature = "bip32")]
#[test]
fn bip328_derivation_matches_bip32() {
    use crate::bip32::ExtendedPubKey;
    use crate::crypto::secp256k1::SecpPublicKey;
    let keys: [[u8; 33]; 2] = [
        hex::decode("03935F972DA013F80AE011890FA89B67A27B7BE6CCB24D3274D18B2D4067F261A9")
            .unwrap()
            .try_into()
            .unwrap(),
        hex::decode("02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
            .unwrap()
            .try_into()
            .unwrap(),
    ];
    let ctx = KeyAggContext::new(&keys).unwrap();
    let xpub = ExtendedPubKey::new(
        SecpPublicKey::from_sec1(&ctx.plain_pubkey()).unwrap(),
        BIP328_CHAIN_CODE,
        0,
        [0; 4],
        0,
    )
    .unwrap();
    let path = [1u32, 2, 0x7fff_ffff];
    let child = xpub.derive_path(path).unwrap();
    let derived = ctx.derive_bip328(path).unwrap();
    assert_eq!(
        derived.plain_pubkey(),
        child.public_key().serialize_compressed()
    );
    assert_eq!(
        ctx.derive_bip328([0x8000_0000]).unwrap_err(),
        Error::HardenedDerivation
    );
}

/// A full session with derivation and the taproot tweak, ending in a
/// signature the crate's BIP-340 verifier accepts; and the nonce cannot be
/// replayed.
#[test]
fn session_end_to_end() {
    let sks = [[0x31u8; 32], [0x32; 32], [0x33; 32]];
    let mut pubkeys = sks.map(|sk| individual_pubkey(&sk).unwrap());
    key_sort(&mut pubkeys);
    let agg = KeyAggContext::new(&pubkeys).unwrap();
    let child = agg.derive_bip328([0, 7]).unwrap();
    let internal = child.xonly_pubkey();
    let root = [0x55u8; 32];
    let output = child
        .clone()
        .with_tweak(&Tweak::taproot(&internal, Some(&root)))
        .unwrap();
    // the x-only taproot tweak gives BIP-341's output key
    let (want, _) =
        crate::crypto::secp256k1::taproot_tweak_with_root(&internal, Some(&root)).unwrap();
    assert_eq!(output.xonly_pubkey(), want);

    let msg = [0xabu8; 32];
    let mut secs = Vec::new();
    let mut pubs = Vec::new();
    for (i, sk) in sks.iter().enumerate() {
        let pk = individual_pubkey(sk).unwrap();
        let (s, p) = nonce_gen(
            &[i as u8; 32],
            Some(sk),
            &pk,
            Some(&output.xonly_pubkey()),
            Some(&msg),
            None,
        )
        .unwrap();
        secs.push(s);
        pubs.push(p);
    }
    let aggnonce = nonce_agg(&pubs).unwrap();
    let session = SessionContext::with_key_agg(&aggnonce, &pubkeys, &output, &msg).unwrap();
    let mut psigs = Vec::new();
    for ((sk, sec), pn) in sks.iter().zip(secs).zip(&pubs) {
        let psig = session.sign(sec, sk).unwrap();
        session
            .verify_partial_sig(&psig, pn, &individual_pubkey(sk).unwrap())
            .unwrap();
        psigs.push(psig);
    }
    let sig = session.partial_sig_agg(&psigs).unwrap();
    assert!(bip340_verify(&output.xonly_pubkey(), &msg, &sig));

    // another key list does not match the context
    assert_eq!(
        SessionContext::with_key_agg(&aggnonce, &pubkeys[..2], &output, &msg).unwrap_err(),
        Error::KeyAggMismatch
    );
    // a zeroed nonce (as Zeroize leaves it) is refused
    let mut sec = nonce_gen(&[9; 32], None, &pubkeys[0], None, None, None)
        .unwrap()
        .0;
    sec.zeroize();
    assert_eq!(
        session.sign(sec, &sks[0]).unwrap_err(),
        Error::InvalidSecNonce
    );
}

#[test]
fn secnonce_is_not_clone_and_wipes() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SecNonce>();
    let (sec, _) = nonce_gen(&[7; 32], None, &[2; 33], None, None, None).unwrap();
    assert_eq!(format!("{sec:?}"), "SecNonce(..)");
    let bytes = sec.dangerous_into_bytes();
    assert_ne!(bytes[..64], [0u8; 64]);
}
