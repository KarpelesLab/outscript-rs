//! Plutus, governance and the Conway body fields, against published
//! vectors:
//!
//! - `testdata/cardano/pallas/`: mainnet transactions from Pallas
//!   (`txpipe/pallas`, commit 77b6e37bba66f054011cedd2a838c374154a1943,
//!   `test_data/*.tx`), and the cost models its script data hash test
//!   (`pallas-primitives/src/conway/script_data.rs`) checks five of them
//!   with against the hash in their body;
//! - `testdata/cardano/cml_18565ab3.hex`: mainnet transaction
//!   18565ab3c960c000531e5b359432397907d663c0ac5f5dbae80e1bf88d25c8a0 and the
//!   Alonzo V1 cost model, from `dcSpark/cardano-multiplatform-lib` (commit
//!   69b8664c84931cd6632e0d951c2795019597527f,
//!   `chain/rust/src/crypto/hash.rs` and `chain/rust/src/genesis/network_info.rs`);
//! - `testdata/cardano/csl_plutus_script.hex`: the Plutus V1 script of
//!   `Emurgo/cardano-serialization-lib` (commit
//!   6b4253814f1831fee06cda2718fd47174960ace1, `rust/src/tests/plutus.rs`),
//!   with the address its hash is the credential of; the Plutus data
//!   vectors are from the same file, from CML's `chain/rust/src/utils.rs`,
//!   and from Pallas' `pallas-primitives/src/alonzo/model.rs` and
//!   `src/plutus_data.rs` (encodings `plutus-core` writes);
//! - `testdata/cardano/ledger/`: the golden transactions of
//!   `IntersectMBO/cardano-ledger` (commit
//!   16908edd31ac7e9d64a73da433ed7f9ba663170c,
//!   `eras/{alonzo,babbage,conway}/impl/golden/tx.cbor`, as hex), and the
//!   language view examples of its `conway.cddl`;
//! - `testdata/cardano/koios_epoch_params_639.json`: the mainnet protocol
//!   parameters (cost models) of the epoch of
//!   `testdata/cardano_mainnet_tx.hex`, from Koios.

use super::*;
use crate::cbor::split_array_items;
use alloc::collections::BTreeMap;

// Cost models, as Pallas' script data hash test has them.
const PALLAS_V1: [i64; 166] = [
    100788, 420, 1, 1, 1000, 173, 0, 1, 1000, 59957, 4, 1, 11183, 32, 201305, 8356, 4, 16000, 100,
    16000, 100, 16000, 100, 16000, 100, 16000, 100, 16000, 100, 100, 100, 16000, 100, 94375, 32,
    132994, 32, 61462, 4, 72010, 178, 0, 1, 22151, 32, 91189, 769, 4, 2, 85848, 228465, 122, 0, 1,
    1, 1000, 42921, 4, 2, 24548, 29498, 38, 1, 898148, 27279, 1, 51775, 558, 1, 39184, 1000, 60594,
    1, 141895, 32, 83150, 32, 15299, 32, 76049, 1, 13169, 4, 22100, 10, 28999, 74, 1, 28999, 74, 1,
    43285, 552, 1, 44749, 541, 1, 33852, 32, 68246, 32, 72362, 32, 7243, 32, 7391, 32, 11546, 32,
    85848, 228465, 122, 0, 1, 1, 90434, 519, 0, 1, 74433, 32, 85848, 228465, 122, 0, 1, 1, 85848,
    228465, 122, 0, 1, 1, 270652, 22588, 4, 1457325, 64566, 4, 20467, 1, 4, 0, 141992, 32, 100788,
    420, 1, 1, 81663, 32, 59498, 32, 20142, 32, 24588, 32, 20744, 32, 25933, 32, 24623, 32,
    53384111, 14333, 10,
];
const PALLAS_V2: [i64; 175] = [
    100788, 420, 1, 1, 1000, 173, 0, 1, 1000, 59957, 4, 1, 11183, 32, 201305, 8356, 4, 16000, 100,
    16000, 100, 16000, 100, 16000, 100, 16000, 100, 16000, 100, 100, 100, 16000, 100, 94375, 32,
    132994, 32, 61462, 4, 72010, 178, 0, 1, 22151, 32, 91189, 769, 4, 2, 85848, 228465, 122, 0, 1,
    1, 1000, 42921, 4, 2, 24548, 29498, 38, 1, 898148, 27279, 1, 51775, 558, 1, 39184, 1000, 60594,
    1, 141895, 32, 83150, 32, 15299, 32, 76049, 1, 13169, 4, 22100, 10, 28999, 74, 1, 28999, 74, 1,
    43285, 552, 1, 44749, 541, 1, 33852, 32, 68246, 32, 72362, 32, 7243, 32, 7391, 32, 11546, 32,
    85848, 228465, 122, 0, 1, 1, 90434, 519, 0, 1, 74433, 32, 85848, 228465, 122, 0, 1, 1, 85848,
    228465, 122, 0, 1, 1, 955506, 213312, 0, 2, 270652, 22588, 4, 1457325, 64566, 4, 20467, 1, 4,
    0, 141992, 32, 100788, 420, 1, 1, 81663, 32, 59498, 32, 20142, 32, 24588, 32, 20744, 32, 25933,
    32, 24623, 32, 43053543, 10, 53384111, 14333, 10, 43574283, 26308, 10,
];
const PALLAS_V3: [i64; 297] = [
    100788, 420, 1, 1, 1000, 173, 0, 1, 1000, 59957, 4, 1, 11183, 32, 201305, 8356, 4, 16000, 100,
    16000, 100, 16000, 100, 16000, 100, 16000, 100, 16000, 100, 100, 100, 16000, 100, 94375, 32,
    132994, 32, 61462, 4, 72010, 178, 0, 1, 22151, 32, 91189, 769, 4, 2, 85848, 123203, 7305, -900,
    1716, 549, 57, 85848, 0, 1, 1, 1000, 42921, 4, 2, 24548, 29498, 38, 1, 898148, 27279, 1, 51775,
    558, 1, 39184, 1000, 60594, 1, 141895, 32, 83150, 32, 15299, 32, 76049, 1, 13169, 4, 22100, 10,
    28999, 74, 1, 28999, 74, 1, 43285, 552, 1, 44749, 541, 1, 33852, 32, 68246, 32, 72362, 32,
    7243, 32, 7391, 32, 11546, 32, 85848, 123203, 7305, -900, 1716, 549, 57, 85848, 0, 1, 90434,
    519, 0, 1, 74433, 32, 85848, 123203, 7305, -900, 1716, 549, 57, 85848, 0, 1, 1, 85848, 123203,
    7305, -900, 1716, 549, 57, 85848, 0, 1, 955506, 213312, 0, 2, 270652, 22588, 4, 1457325, 64566,
    4, 20467, 1, 4, 0, 141992, 32, 100788, 420, 1, 1, 81663, 32, 59498, 32, 20142, 32, 24588, 32,
    20744, 32, 25933, 32, 24623, 32, 43053543, 10, 53384111, 14333, 10, 43574283, 26308, 10, 16000,
    100, 16000, 100, 962335, 18, 2780678, 6, 442008, 1, 52538055, 3756, 18, 267929, 18, 76433006,
    8868, 18, 52948122, 18, 1995836, 36, 3227919, 12, 901022, 1, 166917843, 4307, 36, 284546, 36,
    158221314, 26549, 36, 74698472, 36, 333849714, 1, 254006273, 72, 2174038, 72, 2261318, 64571,
    4, 207616, 8310, 4, 1293828, 28716, 63, 0, 1, 1006041, 43623, 251, 0, 1, 100181, 726, 719, 0,
    1, 100181, 726, 719, 0, 1, 100181, 726, 719, 0, 1, 107878, 680, 0, 1, 95336, 1, 281145, 18848,
    0, 1, 180194, 159, 1, 1, 158519, 8942, 0, 1, 159378, 8813, 0, 1, 107490, 3298, 1, 106057, 655,
    1, 1964219, 24520, 3,
];
// The Alonzo genesis V1 cost model, as CML has it.
const CML_ALONZO_V1: [i64; 166] = [
    197209, 0, 1, 1, 396231, 621, 0, 1, 150000, 1000, 0, 1, 150000, 32, 2477736, 29175, 4, 29773,
    100, 29773, 100, 29773, 100, 29773, 100, 29773, 100, 29773, 100, 100, 100, 29773, 100, 150000,
    32, 150000, 32, 150000, 32, 150000, 1000, 0, 1, 150000, 32, 150000, 1000, 0, 8, 148000, 425507,
    118, 0, 1, 1, 150000, 1000, 0, 8, 150000, 112536, 247, 1, 150000, 10000, 1, 136542, 1326, 1,
    1000, 150000, 1000, 1, 150000, 32, 150000, 32, 150000, 32, 1, 1, 150000, 1, 150000, 4, 103599,
    248, 1, 103599, 248, 1, 145276, 1366, 1, 179690, 497, 1, 150000, 32, 150000, 32, 150000, 32,
    150000, 32, 150000, 32, 150000, 32, 148000, 425507, 118, 0, 1, 1, 61516, 11218, 0, 1, 150000,
    32, 148000, 425507, 118, 0, 1, 1, 148000, 425507, 118, 0, 1, 1, 2477736, 29175, 4, 0, 82363, 4,
    150000, 5000, 0, 1, 150000, 32, 197209, 0, 1, 1, 150000, 32, 150000, 32, 150000, 32, 150000,
    32, 150000, 32, 150000, 32, 150000, 32, 3345831, 1, 1,
];

fn pallas(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/testdata/cardano/pallas/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap()
}

const PALLAS_TXS: [&str; 25] = [
    "alonzo1.tx",
    "alonzo2.tx",
    "alonzo3.tx",
    "alonzo4.tx",
    "babbage1.tx",
    "babbage2.tx",
    "babbage3.tx",
    "babbage4.tx",
    "babbage5.tx",
    "babbage6.tx",
    "babbage7.tx",
    "babbage11.tx",
    "babbage12.tx",
    "babbage13.tx",
    "conway1.tx",
    "conway2.tx",
    "conway3.tx",
    "conway4.tx",
    "conway5.tx",
    "conway6.tx",
    "conway7.tx",
    "conway9.tx",
    "datum-only.tx",
    "hydra-init.tx",
    "scriptwit.tx",
];

/// Removes the set tags (#6.258), which this crate does not write, and
/// writes a value without tokens (`[coin, {}]`) as the coin alone, as this
/// crate does.
fn untag(c: Cbor) -> Cbor {
    match c {
        Cbor::Array(items) if matches!(&items[..], [Cbor::Uint(_), Cbor::Map(m)] if m.is_empty()) => {
            items.into_iter().next().unwrap()
        }
        Cbor::Tag(258, inner) => untag(*inner),
        Cbor::Tag(tag, inner) => Cbor::Tag(tag, Box::new(untag(*inner))),
        Cbor::Array(items) => Cbor::Array(items.into_iter().map(untag).collect()),
        Cbor::Map(entries) => Cbor::Map(
            entries
                .into_iter()
                .map(|(k, v)| (untag(k), untag(v)))
                .collect(),
        ),
        c => c,
    }
}

/// The entries of a body, canonically re-encoded but for the set tags.
fn canonical_entries(body: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let (c, _) = Cbor::decode_indefinite(body).unwrap();
    untag(c)
        .as_map()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.as_uint().unwrap(), v.encode()))
        .collect()
}

/// Every mainnet transaction parses with all of its fields shown, keeps
/// its id, its witnesses and every byte, and is written anew from its
/// fields, but for the set tags and the encodings of the canonical form.
#[test]
fn pallas_transactions() {
    for name in PALLAS_TXS {
        let raw = pallas(name);
        let tx = CardanoTx::from_bytes(&raw).unwrap();
        let parsed = tx.parsed.as_ref().unwrap();
        assert_eq!(parsed.extra_body_keys(), &[] as &[u64], "{name}");
        assert_eq!(parsed.undecoded_witness_keys(), &[] as &[u64], "{name}");
        tx.verify().unwrap();
        assert_eq!(tx.to_bytes().unwrap(), raw, "{name}");

        let rebuilt = CardanoTx {
            parsed: None,
            ..tx.clone()
        };
        // empty sets are not written, and the auxiliary data is written
        // canonically, which some of it was not
        let mut want = canonical_entries(parsed.body());
        want.retain(|(k, v)| v != &[0x80] && *k != 7);
        want.sort();
        let mut got = canonical_entries(&rebuilt.body_bytes().unwrap());
        got.retain(|(k, _)| *k != 7);
        got.sort();
        assert_eq!(got, want, "{name}");
    }
}

/// The script data hash of the redeemers and datums as written and the
/// cost models of the languages used is the one in the body.
#[test]
fn pallas_script_data_hash() {
    let v1: &[i64] = &PALLAS_V1;
    let v2: &[i64] = &PALLAS_V2;
    let v3: &[i64] = &PALLAS_V3;
    use CardanoPlutusVersion::{V1, V2, V3};
    type CostModels<'a> = &'a [(CardanoPlutusVersion, &'a [i64])];
    let vectors: [(&str, CostModels); 5] = [
        ("conway1.tx", &[(V2, v2)]),
        ("conway2.tx", &[(V1, v1)]),
        ("hydra-init.tx", &[(V2, v2)]),
        ("datum-only.tx", &[]),
        ("conway9.tx", &[(V1, v1), (V2, v2), (V3, v3)]),
    ];
    for (name, cost_models) in vectors {
        let tx = CardanoTx::from_bytes(&pallas(name)).unwrap();
        let want = tx.script_data_hash.unwrap();
        assert_eq!(
            tx.compute_script_data_hash(cost_models).unwrap(),
            Some(want),
            "{name}"
        );
        // and from the fields, as the redeemers and datums are kept as
        // they were written, but for the set tag, which this crate does not
        // write
        if tx
            .parsed
            .as_ref()
            .unwrap()
            .datums()
            .is_some_and(|d| d[0] == 0xd9)
        {
            continue;
        }
        let mut rebuilt = CardanoTx {
            parsed: None,
            script_data_hash: None,
            ..tx.clone()
        };
        rebuilt.set_script_data_hash(cost_models).unwrap();
        assert_eq!(rebuilt.script_data_hash, Some(want), "{name}");
    }
    // the order the cost models are given in does not matter
    let tx = CardanoTx::from_bytes(&pallas("conway9.tx")).unwrap();
    assert_eq!(
        tx.compute_script_data_hash(&[(V3, v3), (V1, v1), (V2, v2)])
            .unwrap(),
        tx.script_data_hash
    );
    assert_eq!(
        tx.compute_script_data_hash(&[(V1, v1), (V1, v1)]),
        Err(Error::DuplicateKey)
    );
}

/// An Alonzo transaction, with the Alonzo V1 cost model.
#[test]
fn cml_script_data_hash() {
    let raw = hex::decode(include_str!("../../testdata/cardano/cml_18565ab3.hex").trim()).unwrap();
    let tx = CardanoTx::from_bytes(&raw).unwrap();
    assert_eq!(
        hex::encode(tx.hash().unwrap()),
        "18565ab3c960c000531e5b359432397907d663c0ac5f5dbae80e1bf88d25c8a0"
    );
    tx.verify().unwrap();
    assert_eq!(tx.to_bytes().unwrap(), raw);
    assert_eq!(tx.redeemer_format, CardanoRedeemerFormat::Array);
    assert_eq!(
        tx.compute_script_data_hash(&[(CardanoPlutusVersion::V1, &CML_ALONZO_V1)])
            .unwrap(),
        tx.script_data_hash
    );
    assert!(tx.script_data_hash.is_some());
}

/// The script hashes of the witness set's Plutus scripts are those of the
/// script credentials and policies the transactions use.
#[test]
fn plutus_script_hashes() {
    let mut checked = 0;
    for name in PALLAS_TXS {
        let tx = CardanoTx::from_bytes(&pallas(name)).unwrap();
        let mut used: Vec<Vec<u8>> = tx.mint.iter().map(|m| m.policy_id.to_vec()).collect();
        for out in tx.outputs.iter().chain(&tx.collateral_return) {
            // a script payment credential
            if out.address[0] & 0x10 != 0 && out.address[0] >> 4 < 8 {
                used.push(out.address[1..29].to_vec());
            }
        }
        for script in &tx.plutus_scripts {
            if used.contains(&script.hash().to_vec()) {
                checked += 1;
            }
        }
    }
    assert!(checked >= 3, "{checked}");

    // cardano-serialization-lib's script, and the address it locks
    let outer =
        hex::decode(include_str!("../../testdata/cardano/csl_plutus_script.hex").trim()).unwrap();
    let (bytes, _) = Cbor::decode(&outer).unwrap();
    let script = CardanoPlutusScript::new(CardanoPlutusVersion::V1, bytes.as_bytes().unwrap());
    let mut address = [0u8; 29];
    let (hrp, len, _) = crate::bech32::decode_to_slice(
        "addr1w896t6qnpsjs32xhw8jl3kw34pqz69kgd72l8hqw83w0k3qahx2sv",
        &mut address,
    )
    .unwrap();
    // a mainnet enterprise address with a script payment credential
    assert_eq!((hrp, len, address[0]), ("addr", 29, 0x71));
    assert_eq!(address[1..], script.hash());
    assert_eq!(CardanoScript::Plutus(script.clone()).hash(), script.hash());
    // the same bytes as another version are another script
    let v2 = CardanoPlutusScript::new(CardanoPlutusVersion::V2, script.bytes.clone());
    assert_ne!(v2.hash(), script.hash());
}

/// Signing a parsed Plutus transaction anew changes the vkey witnesses
/// alone: the body, scripts, datums and redeemers keep their bytes.
#[test]
fn signing_keeps_script_data() {
    for name in ["conway2.tx", "conway9.tx", "babbage5.tx", "alonzo2.tx"] {
        let raw = pallas(name);
        let mut tx = CardanoTx::from_bytes(&raw).unwrap();
        let before = tx.parsed.clone().unwrap();
        tx.sign(&[[9u8; 32]]).unwrap();
        tx.verify().unwrap();
        assert!(tx.witnesses.len() >= 2, "{name}");
        let signed = tx.to_bytes().unwrap();
        let again = CardanoTx::from_bytes(&signed).unwrap();
        again.verify().unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let after = again.parsed.as_ref().unwrap();
        assert_eq!(after.body(), before.body(), "{name}");
        assert_eq!(after.datums(), before.datums(), "{name}");
        assert_eq!(after.redeemers(), before.redeemers(), "{name}");
        assert_eq!(after.extra_witnesses, before.extra_witnesses, "{name}");
        assert_eq!(again.plutus_scripts, tx.plutus_scripts);
        assert_eq!(again.redeemers, tx.redeemers);
        assert_eq!(again.datums, tx.datums);

        // the witness fields may not change
        let mut changed = tx.clone();
        changed.redeemers[0].ex_units.mem += 1;
        assert_eq!(changed.to_bytes(), Err(Error::UnsupportedField));
        assert_eq!(
            changed.compute_script_data_hash(&[]),
            Err(Error::UnsupportedField)
        );
        let mut changed = tx.clone();
        changed.datums.clear();
        changed.plutus_scripts.clear();
        assert_eq!(changed.to_bytes(), Err(Error::UnsupportedField));
        // nor the body fields
        let mut changed = tx.clone();
        changed.collateral.clear();
        assert_eq!(changed.to_bytes(), Err(Error::UnsupportedField));
        let mut changed = tx.clone();
        changed.script_data_hash = Some([0; 32]);
        assert_eq!(changed.hash(), Err(Error::UnsupportedField));
        let mut changed = tx.clone();
        changed
            .output_extras
            .push(CardanoOutputExtra::default().in_map_form());
        changed
            .output_extras
            .resize(changed.outputs.len() + 1, CardanoOutputExtra::default());
        assert_eq!(changed.hash(), Err(Error::UnsupportedField));
    }
}

/// The CDDL golden transactions of cardano-ledger: every field the CDDL
/// generator put in them, including votes and proposals.
#[test]
fn ledger_golden_transactions() {
    for (era, extra_keys, votes, proposals) in [
        ("alonzo", &[4, 6, 7][..], 0, 0),
        ("babbage", &[4, 6, 7], 0, 0),
        ("conway", &[7], 3, 7),
    ] {
        let raw = hex::decode(
            std::fs::read_to_string(format!(
                "{}/testdata/cardano/ledger/{era}.hex",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
            .trim(),
        )
        .unwrap();
        let tx = CardanoTx::from_bytes(&raw).unwrap();
        let parsed = tx.parsed.as_ref().unwrap();
        // genesis delegation and MIR certificates before Conway (4),
        // auxiliary data with scripts (7), protocol parameter updates (6)
        assert_eq!(parsed.extra_body_keys(), extra_keys, "{era}");
        assert_eq!(parsed.undecoded_witness_keys(), &[] as &[u64], "{era}");
        assert_eq!(tx.to_bytes().unwrap(), raw, "{era}");
        assert_eq!(tx.votes.len(), votes);
        assert_eq!(tx.proposals.len(), proposals);
        assert!(!tx.redeemers.is_empty());
        assert!(!tx.bootstrap_witnesses.is_empty() || era != "conway");

        // the fields shown are written anew as they were
        let rebuilt = CardanoTx {
            parsed: None,
            certificates: if extra_keys.contains(&4) {
                Vec::new()
            } else {
                tx.certificates.clone()
            },
            metadata: Vec::new(),
            ..tx.clone()
        };
        let want = canonical_entries(parsed.body());
        let got: BTreeMap<u64, Vec<u8>> = canonical_entries(&rebuilt.body_bytes().unwrap())
            .into_iter()
            .collect();
        for (key, value) in want {
            if !extra_keys.contains(&key) {
                assert_eq!(got.get(&key), Some(&value), "{era} key {key}");
            }
        }
    }
}

/// Plutus data as `plutus-core` writes it decodes and encodes back to the
/// same bytes.
#[test]
fn plutus_data_canonical_encodings() {
    for hex in [
        // Pallas, alonzo/model.rs
        "d87980",
        "a201d87980029f000102ff",
        "9f000102ff",
        "d87e9fa201d87980029f000102ffd87e9fa3a201d87980029f000102ffd87a809f000102ffa201d87980029f000102ff809f01ffd87980d8799f0001ffffff",
        "d87e9f809f01ffa0a201d8798002d87b9f02ffff",
        "58206969696969696969696969696969696969696969696969696969696969696969",
        "5f58406969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696943696969ff",
        "40",
        // Pallas, plutus_data.rs: a constructor past 127
        "d86682188080",
        // CSL, plutus.rs: cardano-cli's encoding
        "d8799f4100d8799fd8799fd8799f581cffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd8799fd8799fd8799f581cffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd87a80ff1a002625a0d8799fd879801a000f4240d87a80ffff",
        // CML, utils.rs: integers at the bounds of 64 bits
        "00",
        "1bffffffffffffffff",
        "c249010000000000000000",
        "3bffffffffffffffff",
        "20",
        "c349010000000000000000",
    ] {
        let bytes = hex::decode(hex).unwrap();
        let data = CardanoPlutusData::from_bytes(&bytes).unwrap();
        assert_eq!(hex::encode(data.to_bytes()), hex);
    }

    // the values
    let int = |hex: &str| match CardanoPlutusData::from_bytes(&hex::decode(hex).unwrap()) {
        Ok(CardanoPlutusData::Integer(i)) => i,
        other => panic!("{other:?}"),
    };
    assert_eq!(int("1bffffffffffffffff").to_i128(), Some(u64::MAX.into()));
    assert_eq!(int("c249010000000000000000").to_i128(), Some(1 << 64));
    assert_eq!(int("3bffffffffffffffff").to_i128(), Some(-(1 << 64)));
    assert_eq!(int("20").to_i128(), Some(-1));
    assert_eq!(
        int("c349010000000000000000").to_i128(),
        Some(-(1 << 64) - 1)
    );
    assert_eq!(
        int("c349010000000000000000"),
        CardanoBigInt::from(-(1i128 << 64) - 1)
    );
    assert_eq!(
        CardanoPlutusData::from_bytes(&hex::decode("5f58406969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696969696943696969ff").unwrap()).unwrap(),
        CardanoPlutusData::Bytes(vec![105; 67])
    );
    let constr = |hex: &str| CardanoPlutusData::from_bytes(&hex::decode(hex).unwrap());
    assert_eq!(
        constr("d86682188080"),
        Ok(CardanoPlutusData::Constr(128, vec![]))
    );
    assert_eq!(
        constr("d8669f18808101ff"),
        Ok(CardanoPlutusData::Constr(
            128,
            vec![CardanoPlutusData::int(1u64)]
        ))
    );
    // Pallas, plutus_data.rs: malformed tag 102
    for hex in [
        "d8669f188080",
        "d8669f18808001ff",
        "d86680",
        "d866811880",
        "d8668318808001",
    ] {
        assert!(constr(hex).is_err(), "{hex}");
    }
    // a constructor from each range
    assert_eq!(
        CardanoPlutusData::Constr(7, vec![]).to_bytes(),
        hex::decode("d9050080").unwrap()
    );
    assert_eq!(
        CardanoPlutusData::Constr(127, vec![]).to_bytes(),
        hex::decode("d9057880").unwrap()
    );
    assert_eq!(
        constr("d9057880"),
        Ok(CardanoPlutusData::Constr(127, vec![]))
    );

    // CSL, plutus.rs: hashes
    assert_eq!(
        hex::encode(CardanoPlutusData::Constr(0, vec![]).hash()),
        "923918e403bf43c34b4ef6b48eb2ee04babed17320d8d1b9ff9ad086e86f44ec"
    );
    assert_eq!(
        hex::encode(CardanoPlutusData::List(vec![CardanoPlutusData::int(1u64)]).to_bytes()),
        "9f01ff"
    );
    assert_eq!(
        hex::encode(CardanoPlutusData::List(vec![]).to_bytes()),
        "80"
    );
    let indefinite = hex::decode("d8799fd8799f581ca183bf86925f66c579a3745c9517744399679b090927b8f6e2f2e1bb4f616461706541696c656e416d61746fffd8799f581c9a4e855293a0b9af5e50935a331d83e7982ab5b738ea0e6fc0f9e6564e4652414d455f36353030335f4c30ff581cbea1c521df58f4eeef60c647e5ebd88c6039915409f9fd6454a476b9ff").unwrap();
    let definite = hex::decode("d87983d87982581ca183bf86925f66c579a3745c9517744399679b090927b8f6e2f2e1bb4f616461706541696c656e416d61746fd87982581c9a4e855293a0b9af5e50935a331d83e7982ab5b738ea0e6fc0f9e6564e4652414d455f36353030335f4c30581cbea1c521df58f4eeef60c647e5ebd88c6039915409f9fd6454a476b9").unwrap();
    let data = CardanoPlutusData::from_bytes(&indefinite).unwrap();
    assert_eq!(
        hex::encode(data.hash()),
        "ec3028f46325b983a470893a8bdc1b4a100695b635fb1237d301c3490b23e89b"
    );
    // the same value, written otherwise, hashes otherwise: datums are kept
    // as written
    assert_eq!(CardanoPlutusData::from_bytes(&definite).unwrap(), data);
    assert_eq!(
        hex::encode(CardanoDatum::Inline(definite).hash()),
        "816cdf6d4d8cba3ad0188ca643db95ddf0e03cdfc0e75a9550a72a82cb146222"
    );

    // byte strings of more than 64 bytes are chunked, and must be
    let long = CardanoPlutusData::Bytes(vec![1; 129]);
    let bytes = long.to_bytes();
    assert_eq!(&bytes[..3], &[0x5f, 0x58, 0x40]);
    assert_eq!(bytes.len(), 1 + 2 * (2 + 64) + 2 + 1);
    assert_eq!(CardanoPlutusData::from_bytes(&bytes), Ok(long));
    let mut unchunked = vec![0x58, 65];
    unchunked.extend_from_slice(&[1; 65]);
    assert_eq!(
        CardanoPlutusData::from_bytes(&unchunked),
        Err(Error::InvalidData)
    );
    // so are big numbers
    let big = CardanoPlutusData::Integer(CardanoBigInt::from_be_bytes(true, &[0xff; 70]));
    let bytes = big.to_bytes();
    assert_eq!(&bytes[..4], &[0xc3, 0x5f, 0x58, 0x40]);
    assert_eq!(CardanoPlutusData::from_bytes(&bytes), Ok(big));
    // and nothing else is Plutus data
    for hex in ["f6", "f5", "6161", "c440", "d87a", "01ff", "d8798001"] {
        assert!(constr(hex).is_err(), "{hex}");
    }
}

/// The language views of the all-zero cost models, as `conway.cddl`
/// writes them.
#[test]
fn language_views() {
    let v1 = cardano_language_views(&[(CardanoPlutusVersion::V1, &[0; 166])]).unwrap();
    let want = format!("a1410058a89f{}ff", "00".repeat(166));
    assert_eq!(hex::encode(v1), want);
    let v2 = cardano_language_views(&[(CardanoPlutusVersion::V2, &[0; 175])]).unwrap();
    assert_eq!(hex::encode(v2), format!("a10198af{}", "00".repeat(175)));
    // V1 last, as its key is the longest
    let both = cardano_language_views(&[
        (CardanoPlutusVersion::V1, &[0; 166]),
        (CardanoPlutusVersion::V3, &[-1, 1]),
    ])
    .unwrap();
    assert_eq!(hex::encode(both), format!("a2028220014100{}", &want[6..]));
    // no redeemers: an empty map for them and the views
    let datums = hex::decode("81d87980").unwrap();
    let mut data = vec![0xa0];
    data.extend_from_slice(&datums);
    data.push(0xa0);
    assert_eq!(
        cardano_script_data_hash(None, Some(&datums), &[0xa1, 0x01, 0x80]),
        Some(crate::hash::blake2b_256(&data))
    );
    assert_eq!(cardano_script_data_hash(None, None, &[]), None);
}

/// A transaction built with every Plutus and governance field parses back
/// to the same fields.
#[test]
fn builds_and_parses_back() {
    let script = CardanoPlutusScript::new(CardanoPlutusVersion::V2, vec![0x4d, 0x01, 0x00, 0x00]);
    let datum = CardanoPlutusData::Map(vec![(
        CardanoPlutusData::Bytes(b"k".to_vec()),
        CardanoPlutusData::List(vec![
            CardanoPlutusData::int(-5i64),
            CardanoPlutusData::Integer(CardanoBigInt::from(u128::MAX)),
        ]),
    )]);
    let anchor = CardanoAnchor::new("https://example.com/r", [7; 32]);
    let action = CardanoGovActionId::new([8; 32], 3);
    let mut vote = CardanoVote::new(
        CardanoVoter::DrepKey([1; 28]),
        action,
        CardanoVoteChoice::Yes,
    );
    vote.anchor = Some(anchor.clone());
    let reward = {
        let mut r = vec![0xe1];
        r.extend_from_slice(&[2; 28]);
        r
    };
    let proposals = vec![
        CardanoProposal::new(
            100_000_000_000,
            reward.clone(),
            CardanoGovAction::Info,
            anchor.clone(),
        ),
        CardanoProposal::new(
            100_000_000_000,
            reward.clone(),
            CardanoGovAction::TreasuryWithdrawals {
                withdrawals: vec![(reward.clone(), 5)],
                policy_hash: Some([3; 28]),
            },
            anchor.clone(),
        ),
        CardanoProposal::new(
            1,
            reward.clone(),
            CardanoGovAction::UpdateCommittee {
                previous: Some(action),
                remove: vec![CardanoCredential::KeyHash([4; 28])],
                add: vec![(CardanoCredential::ScriptHash([5; 28]), 600)],
                quorum: (2, 3),
            },
            anchor.clone(),
        ),
        CardanoProposal::new(
            1,
            reward.clone(),
            CardanoGovAction::ParameterChange {
                previous: None,
                update: Cbor::Map(vec![(Cbor::Uint(0), Cbor::Uint(44))]),
                policy_hash: None,
            },
            anchor.clone(),
        ),
        CardanoProposal::new(
            1,
            reward.clone(),
            CardanoGovAction::NewConstitution {
                previous: None,
                anchor: anchor.clone(),
                policy_hash: None,
            },
            anchor.clone(),
        ),
        CardanoProposal::new(
            1,
            reward.clone(),
            CardanoGovAction::HardForkInitiation {
                previous: None,
                version: (11, 0),
            },
            anchor.clone(),
        ),
        CardanoProposal::new(
            1,
            reward,
            CardanoGovAction::NoConfidence { previous: None },
            anchor,
        ),
    ];
    let mut tx = CardanoTx::new(
        vec![CardanoInput::new([1; 32], 0)],
        vec![
            CardanoOutput::new(vec![0x71; 29], 2_000_000),
            CardanoOutput::new(vec![0x61; 29], 3_000_000),
            CardanoOutput::new(vec![0x61; 29], 4_000_000),
        ],
        500_000,
    )
    .with_output_extra(
        0,
        CardanoOutputExtra::with_datum(CardanoDatum::inline(&datum))
            .and_script_ref(CardanoScript::Plutus(script.clone()))
            .in_map_form(),
    )
    .with_output_extra(
        2,
        CardanoOutputExtra::with_datum(CardanoDatum::Hash(datum.hash())),
    )
    .with_collateral(CardanoInput::new([2; 32], 1))
    .with_collateral_return(CardanoOutput::new(vec![0x61; 29], 4_000_000), 1_000_000)
    .with_reference_input(CardanoInput::new([3; 32], 2))
    .with_plutus_script(script)
    .with_plutus_script(CardanoPlutusScript::new(
        CardanoPlutusVersion::V1,
        vec![0x41, 0x00],
    ))
    .with_datum(&datum)
    .with_redeemer(CardanoRedeemer::new(
        CardanoRedeemerTag::Spend,
        0,
        &CardanoPlutusData::Constr(1, vec![]),
        CardanoExUnits::new(1000, 2000),
    ))
    .with_redeemer(CardanoRedeemer::new(
        CardanoRedeemerTag::Voting,
        0,
        &CardanoPlutusData::Bytes(vec![]),
        CardanoExUnits::new(3, 4),
    ))
    .with_vote(vote)
    .with_donation(1_000, Some(9_000_000))
    .with_native_script(CardanoNativeScript::InvalidBefore(5));
    tx.proposals = proposals;
    tx.bootstrap_witnesses.push(CardanoBootstrapWitness::new(
        [1; 32],
        [2; 64],
        [3; 32],
        [0xa0],
    ));
    let cost_models: &[(CardanoPlutusVersion, &[i64])] = &[
        (CardanoPlutusVersion::V1, &PALLAS_V1),
        (CardanoPlutusVersion::V2, &PALLAS_V2),
    ];
    tx.set_script_data_hash(cost_models).unwrap();
    tx.sign(&[[5; 32]]).unwrap();
    // the bootstrap witness, made up, does not verify: it comes after the
    // vkey witness
    assert_eq!(tx.verify(), Err(Error::SignatureVerification(1)));

    for format in [CardanoRedeemerFormat::Map, CardanoRedeemerFormat::Array] {
        let mut tx = tx.clone();
        tx.redeemer_format = format;
        let bytes = tx.to_bytes().unwrap();
        let back = CardanoTx::from_bytes(&bytes).unwrap();
        let parsed = back.parsed.as_ref().unwrap();
        assert_eq!(parsed.extra_body_keys(), &[] as &[u64]);
        assert_eq!(parsed.undecoded_witness_keys(), &[] as &[u64]);
        assert_eq!(back.redeemer_format, format);
        assert_eq!(back.output_extras, tx.output_extras);
        assert_eq!(back.output_extras.len(), 3);
        assert_eq!(back.votes, tx.votes);
        assert_eq!(back.proposals, tx.proposals);
        assert_eq!(back.collateral, tx.collateral);
        assert_eq!(back.collateral_return, tx.collateral_return);
        assert_eq!(back.total_collateral, Some(1_000_000));
        assert_eq!(back.reference_inputs, tx.reference_inputs);
        assert_eq!(back.donation, Some(1_000));
        assert_eq!(back.current_treasury_value, Some(9_000_000));
        assert_eq!(back.bootstrap_witnesses, tx.bootstrap_witnesses);
        assert_eq!(back.native_scripts, tx.native_scripts);
        assert_eq!(back.redeemers, tx.redeemers);
        assert_eq!(back.datums, tx.datums);
        // by version, in the witness set
        assert_eq!(back.plutus_scripts[0].version, CardanoPlutusVersion::V1);
        assert_eq!(back.plutus_scripts.len(), 2);
        assert_eq!(back.hash(), tx.hash());
        assert_eq!(back.to_bytes().unwrap(), bytes);
        assert_eq!(back.verify(), Err(Error::SignatureVerification(1)));
        // the hash depends on the redeemers' form, which the parsed
        // transaction hashes as written
        assert_eq!(
            back.compute_script_data_hash(cost_models).unwrap(),
            tx.compute_script_data_hash(cost_models).unwrap()
        );
        let decoded = back.redeemers[0].plutus_data().unwrap();
        assert_eq!(decoded, CardanoPlutusData::Constr(1, vec![]));
    }
    // the output with an inline datum and a script reference is in the map
    // form, the one with a datum hash in the array form
    let body = tx.body_bytes().unwrap();
    let (body, _) = Cbor::decode(&body).unwrap();
    let outputs = body.as_map().unwrap()[1].1.as_array().unwrap();
    assert!(outputs[0].as_map().is_some());
    assert_eq!(outputs[1].as_array().unwrap().len(), 2);
    assert_eq!(outputs[2].as_array().unwrap().len(), 3);

    // what cannot be written
    let mut bad = tx.clone();
    bad.output_extras.resize(4, CardanoOutputExtra::default());
    assert_eq!(bad.body_bytes(), Err(Error::InvalidData));
    let mut bad = tx.clone();
    bad.donation = Some(0);
    assert_eq!(bad.body_bytes(), Err(Error::InvalidData));
    let mut bad = tx.clone();
    let dup = bad.redeemers[0].clone();
    bad.redeemers.push(dup);
    assert_eq!(bad.to_bytes(), Err(Error::DuplicateKey));
    bad.redeemer_format = CardanoRedeemerFormat::Array;
    assert!(bad.to_bytes().is_ok());
    let mut bad = tx.clone();
    bad.datums.push(vec![0x01, 0x02]);
    assert_eq!(bad.to_bytes(), Err(Error::TrailingData));
    let mut bad = tx.clone();
    let dup = bad.votes[0].clone();
    bad.votes.push(dup);
    assert_eq!(bad.body_bytes(), Err(Error::DuplicateKey));
}

/// The real mainnet transaction already in the repository: its outputs'
/// datum hashes, its collateral and reference inputs are shown.
#[test]
fn repository_mainnet_tx() {
    let raw = hex::decode(include_str!("../../testdata/cardano_mainnet_tx.hex").trim()).unwrap();
    let tx = CardanoTx::from_bytes(&raw).unwrap();
    assert_eq!(tx.collateral.len(), 1);
    assert_eq!(tx.reference_inputs.len(), 3);
    assert_eq!(tx.total_collateral, Some(5_000_000));
    assert_eq!(tx.datums.len(), 5);
    assert!(matches!(
        tx.output_extras[0].datum,
        Some(CardanoDatum::Hash(_))
    ));
    // each datum the outputs refer to by hash is in the witness set
    for extra in &tx.output_extras {
        if let Some(datum) = &extra.datum {
            let hash = datum.hash();
            assert!(
                tx.datums
                    .iter()
                    .any(|d| crate::hash::blake2b_256(d) == hash)
            );
        }
    }
    let _ = split_array_items(&raw).unwrap();
}

/// The script data hash of that transaction (block
/// 217218c63b30410ff2e0173fea534e24efb86e10321c8be44376f57ef92d97f9,
/// epoch 639 as `tx_info` gives it) is that of its two redeemers and five
/// datums with the Plutus V1 cost model of that epoch, and not with the
/// cost models of the other languages: the protocol parameters of the epoch
/// are `testdata/cardano/koios_epoch_params_639.json`, fetched 2026-12-13
/// from https://api.koios.rest/api/v1/epoch_params?_epoch_no=639 as written.
#[test]
fn repository_mainnet_tx_script_data_hash() {
    let raw = hex::decode(include_str!("../../testdata/cardano_mainnet_tx.hex").trim()).unwrap();
    let tx = CardanoTx::from_bytes(&raw).unwrap();
    let params: serde_json::Value = serde_json::from_str(include_str!(
        "../../testdata/cardano/koios_epoch_params_639.json"
    ))
    .unwrap();
    assert_eq!(params[0]["epoch_no"], 639);
    let cost_model = |name: &str| -> Vec<i64> {
        params[0]["cost_models"][name]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_i64().unwrap())
            .collect()
    };
    let (v1, v2, v3) = (
        cost_model("PlutusV1"),
        cost_model("PlutusV2"),
        cost_model("PlutusV3"),
    );
    use CardanoPlutusVersion::{V1, V2, V3};
    assert_eq!(tx.redeemers.len(), 2);
    let want = tx.script_data_hash.unwrap();
    assert_eq!(
        hex::encode(want),
        "8fbc51dfe858ea411e0e72daa04c18696cc880d7a18a303cbaea6e90505b8460"
    );
    assert_eq!(
        tx.compute_script_data_hash(&[(V1, &v1)]).unwrap(),
        Some(want)
    );
    for other in [
        &[(V2, &v2[..])][..],
        &[(V3, &v3[..])],
        &[(V1, &v1[..]), (V2, &v2[..])],
        &[],
    ] {
        assert_ne!(tx.compute_script_data_hash(other).unwrap(), Some(want));
    }
    // nor with another epoch's V1 cost model
    assert_ne!(
        tx.compute_script_data_hash(&[(V1, &PALLAS_V1)]).unwrap(),
        Some(want)
    );
    // the hash covers the datums as written, an indefinite-length array
    // here: rebuilt from the fields, they are written with a definite
    // length, and the hash differs
    let datums = tx.parsed.as_ref().unwrap().datums().unwrap();
    assert_eq!(datums[0], 0x9f);
    let mut rebuilt = CardanoTx {
        parsed: None,
        script_data_hash: None,
        ..tx.clone()
    };
    rebuilt.set_script_data_hash(&[(V1, &v1)]).unwrap();
    assert_ne!(rebuilt.script_data_hash, Some(want));
}
