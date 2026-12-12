//! Pool registration certificates and bootstrap witnesses, against
//! published vectors:
//!
//! - `testdata/cardano/pallas/`: mainnet blocks and transactions from
//!   Pallas (`txpipe/pallas`, commit
//!   77b6e37bba66f054011cedd2a838c374154a1943, `test_data/`): pool
//!   registrations in `mary2.tx`, `alonzo2.block` (its seventh
//!   transaction) and `babbage10.block` (its first); bootstrap witnesses in
//!   `allegra1.block`, `alonzo13.block` and `alonzo17.block`, one of which
//!   (the twelfth transaction of `alonzo13.block`) sends its change back to
//!   the Byron address it spends from;
//! - `testdata/cardano/koios_icarus_bootstrap.json`: mainnet transactions
//!   spending from Icarus addresses, with the addresses they spend, from
//!   Koios (see its `_source`);
//! - the Daedalus addresses and extended public keys of
//!   `dcSpark/cardano-multiplatform-lib` (commit
//!   69b8664c84931cd6632e0d951c2795019597527f,
//!   `chain/rust/src/byron/utils.rs`, `test_vector_1` to `test_vector_10`);
//! - the CDDL golden transactions of `IntersectMBO/cardano-ledger`
//!   (`testdata/cardano/ledger/`, see `tests_plutus.rs`), whose pool
//!   registration has every kind of relay.

use super::*;
use crate::cardano_key_hash;
use crate::cbor::split_array_items;

fn pallas(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/testdata/cardano/pallas/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap()
}

/// The transactions of a Shelley-family block (`[era, [header, bodies,
/// witness sets, auxiliary data, ...]]`), each as `[body, witness_set]`.
fn block_txs(name: &str) -> Vec<Vec<u8>> {
    let raw = pallas(name);
    let block = split_array_items(&split_array_items(&raw).unwrap()[1]).unwrap();
    let bodies = split_array_items(&block[1]).unwrap();
    let witnesses = split_array_items(&block[2]).unwrap();
    assert_eq!(bodies.len(), witnesses.len());
    bodies
        .iter()
        .zip(&witnesses)
        .map(|(body, witness_set)| {
            let mut tx = vec![0x82];
            tx.extend_from_slice(body);
            tx.extend_from_slice(witness_set);
            tx
        })
        .collect()
}

/// The certificates of a body, as they are written.
fn raw_certificates(body: &[u8]) -> Vec<Vec<u8>> {
    let (_, _, value) = split_uint_map(body)
        .unwrap()
        .into_iter()
        .find(|(key, _, _)| *key == 4)
        .unwrap();
    split_array_items(strip_set_tag(value).1).unwrap()
}

fn pool_registrations() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("mary2.tx", pallas("mary2.tx")),
        ("alonzo2.block", block_txs("alonzo2.block").swap_remove(6)),
        (
            "babbage10.block",
            block_txs("babbage10.block").swap_remove(0),
        ),
    ]
}

/// The mainnet pool registrations parse into their parameters, which encode
/// back to the very bytes of the certificate, and the transactions verify.
#[test]
fn mainnet_pool_registrations() {
    for (name, raw) in pool_registrations() {
        let tx = CardanoTx::from_bytes(&raw).unwrap();
        let parsed = tx.parsed.as_ref().unwrap();
        assert!(!parsed.extra_body_keys().contains(&4), "{name}");
        tx.verify().unwrap();
        assert_eq!(tx.to_bytes().unwrap(), raw, "{name}");

        let raw_certs = raw_certificates(parsed.body());
        assert_eq!(raw_certs.len(), tx.certificates.len(), "{name}");
        let mut pools = 0;
        for (cert, raw_cert) in tx.certificates.iter().zip(&raw_certs) {
            assert_eq!(&cert.to_cbor().unwrap().encode(), raw_cert, "{name}");
            if let CardanoCertificate::PoolRegistration(params) = cert {
                pools += 1;
                // the operator is the bytes after `[3, h'...` (8a 03 58 1c)
                assert_eq!(params.operator[..], raw_cert[4..32], "{name}");
                assert_eq!(params.reward_account.len(), 29);
                assert!(!params.owners.is_empty());
                assert!(params.margin.0 <= params.margin.1);
                // and the pool's cold key witnesses it
                let operator_signed = tx
                    .witnesses
                    .iter()
                    .any(|w| cardano_key_hash(&w.vkey) == params.operator);
                assert!(operator_signed, "{name}");
            }
        }
        assert_eq!(pools, 1, "{name}");

        // written anew from the fields, the certificates are as they were
        let rebuilt = CardanoTx {
            parsed: None,
            ..tx.clone()
        };
        let body = rebuilt.body_bytes().unwrap();
        assert_eq!(raw_certificates(&body), raw_certs, "{name}");
    }
}

/// The golden (Conway) pool registration of cardano-ledger, with every kind of
/// relay, a tagged owner set and a two-byte metadata hash.
#[test]
fn ledger_golden_pool_registration() {
    let raw = hex::decode(
        std::fs::read_to_string(format!(
            "{}/testdata/cardano/ledger/conway.hex",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
        .trim(),
    )
    .unwrap();
    let tx = CardanoTx::from_bytes(&raw).unwrap();
    let raw_certs = raw_certificates(tx.parsed.as_ref().unwrap().body());
    let CardanoCertificate::PoolRegistration(params) = &tx.certificates[0] else {
        panic!("not a pool registration");
    };
    assert_eq!(tx.certificates[0].to_cbor().unwrap().encode(), raw_certs[0]);
    assert!(params.owners_tagged);
    assert_eq!(params.margin, (1, 10));
    assert!(matches!(
        &params.relays[..],
        [
            CardanoRelay::SingleHostAddr {
                port: Some(3000),
                ipv4: Some([127, 0, 0, 1]),
                ipv6: Some(_),
            },
            CardanoRelay::SingleHostName {
                port: Some(3001),
                ..
            },
            CardanoRelay::MultiHostName { .. },
        ]
    ));
    let metadata = params.metadata.as_ref().unwrap();
    assert_eq!(metadata.url, "consensus.pool");
    assert_eq!(metadata.hash, b"{}");
}

/// A pool registration is built, signed and parsed back.
#[test]
fn build_pool_registration() {
    let (cold, owner) = ([5u8; 32], [6u8; 32]);
    let operator = cardano_key_hash(&ed25519::public_from_seed(&cold));
    let owner_hash = cardano_key_hash(&ed25519::public_from_seed(&owner));
    let mut reward_account = vec![0xe1];
    reward_account.extend_from_slice(&owner_hash);
    let params = CardanoPoolParams::new(
        operator,
        [7; 32],
        100_000_000_000,
        340_000_000,
        (3, 100),
        reward_account,
    )
    .with_owner(owner_hash)
    .with_relay(CardanoRelay::SingleHostName {
        port: Some(3001),
        dns_name: "relay.example".into(),
    })
    .with_metadata(CardanoPoolMetadata::new("https://example/p.json", [8; 32]));
    let mut tx = CardanoTx::new(
        vec![CardanoInput::new([0x11; 32], 0)],
        vec![CardanoOutput::new(vec![0x61; 29], 1_000_000)],
        200_000,
    )
    .with_certificate(CardanoCertificate::PoolRegistration(Box::new(
        params.clone(),
    )));
    tx.sign(&[[9; 32], cold, owner]).unwrap();
    tx.verify().unwrap();
    let back = CardanoTx::from_bytes(&tx.to_bytes().unwrap()).unwrap();
    assert_eq!(back.certificates, tx.certificates);
    assert_eq!(
        back.parsed.as_ref().unwrap().extra_body_keys(),
        &[] as &[u64]
    );

    // the margin is a fraction of at most 1, the reward account 29 bytes
    for bad in [
        CardanoPoolParams {
            margin: (2, 1),
            ..params.clone()
        },
        CardanoPoolParams {
            margin: (0, 0),
            ..params.clone()
        },
    ] {
        let cert = CardanoCertificate::PoolRegistration(Box::new(bad));
        assert_eq!(cert.to_cbor(), Err(Error::InvalidData));
    }
    let cert = CardanoCertificate::PoolRegistration(Box::new(CardanoPoolParams {
        reward_account: vec![0xe1; 28],
        ..params
    }));
    assert_eq!(cert.to_cbor(), Err(Error::InvalidLength));
}

fn bootstrap_txs() -> Vec<(String, Vec<u8>)> {
    let mut txs = Vec::new();
    for block in ["allegra1.block", "alonzo13.block", "alonzo17.block"] {
        for (i, tx) in block_txs(block).into_iter().enumerate() {
            txs.push((format!("{block} #{i}"), tx));
        }
    }
    txs
}

/// Every bootstrap witness of the mainnet blocks verifies, and one with a
/// signature changed does not.
#[test]
fn mainnet_bootstrap_signatures() {
    let mut count = 0;
    for (name, raw) in bootstrap_txs() {
        let tx = CardanoTx::from_bytes(&raw).unwrap();
        assert_eq!(
            tx.parsed.as_ref().unwrap().undecoded_witness_keys(),
            &[] as &[u64],
            "{name}"
        );
        tx.verify().unwrap();
        let digest = tx.sign_bytes().unwrap();
        for (i, w) in tx.bootstrap_witnesses.iter().enumerate() {
            count += 1;
            w.verify(&digest).unwrap();
            w.address_root().unwrap();
            let mut bad = w.clone();
            bad.signature[10] ^= 1;
            assert_eq!(bad.verify(&digest), Err(Error::SignatureVerification(0)));
            // in the transaction, it is numbered after the vkey witnesses
            let mut changed_parsed = tx.clone();
            changed_parsed.bootstrap_witnesses[i].signature[10] ^= 1;
            assert_eq!(
                changed_parsed.verify(),
                Err(Error::SignatureVerification(tx.witnesses.len() + i)),
                "{name}"
            );
        }
    }
    assert_eq!(count, 15);
}

/// The bootstrap witness of a mainnet transaction that sends its change
/// back to the Byron address it spends from is for that address, and not
/// for another.
#[test]
fn mainnet_bootstrap_address() {
    let tx = CardanoTx::from_bytes(&block_txs("alonzo13.block")[11]).unwrap();
    let [witness] = &tx.bootstrap_witnesses[..] else {
        panic!("one bootstrap witness");
    };
    let byron: Vec<&CardanoOutput> = tx
        .outputs
        .iter()
        .filter(|o| byron::byron_address(&o.address).is_ok())
        .collect();
    let [change] = &byron[..] else {
        panic!("one Byron output");
    };
    witness.check_byron_address(&change.address).unwrap();
    let address = byron::byron_address(&change.address).unwrap();
    assert_eq!(address.root, witness.address_root().unwrap());
    assert_eq!(address.attributes, &witness.attributes[..]);
    assert_eq!(address.kind, 0);

    // another witness of the same block is for another address
    let other = CardanoTx::from_bytes(&block_txs("alonzo13.block")[5]).unwrap();
    assert_eq!(
        other.bootstrap_witnesses[0].check_byron_address(&change.address),
        Err(Error::KeyNotInvolved)
    );
    // nor do other attributes make the same root
    let mut changed = witness.clone();
    changed.attributes = vec![0xa0];
    assert_eq!(
        changed.check_byron_address(&change.address),
        Err(Error::KeyNotInvolved)
    );
    // a corrupted address fails its checksum
    let mut corrupted = change.address.clone();
    corrupted[10] ^= 1;
    assert_eq!(
        witness.check_byron_address(&corrupted),
        Err(Error::BadChecksum)
    );
    // and a Shelley address is not a Byron one
    assert_eq!(
        witness.check_byron_address(&[0x61; 29]),
        Err(Error::InvalidAddress)
    );
}

/// Mainnet transactions spending from Icarus (`Ae2...`) addresses
/// (`testdata/cardano/koios_icarus_bootstrap.json`): each bootstrap
/// witness signs the body and is for one of the addresses spent, with no
/// attributes, and every address spent has its witness.
#[test]
fn mainnet_icarus_bootstrap() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../testdata/cardano/koios_icarus_bootstrap.json"
    ))
    .unwrap();
    let mut count = 0;
    for t in v["transactions"].as_array().unwrap() {
        let name = t["tx_hash"].as_str().unwrap();
        let raw = hex::decode(t["cbor"].as_str().unwrap()).unwrap();
        let tx = CardanoTx::from_bytes(&raw).unwrap();
        assert_eq!(hex::encode(tx.hash().unwrap()), name);
        assert_eq!(tx.to_bytes().unwrap(), raw, "{name}");
        tx.verify().unwrap();
        assert!(tx.witnesses.is_empty(), "{name}");
        let inputs = t["inputs"].as_array().unwrap();
        assert_eq!(tx.inputs.len(), inputs.len());
        let spent: Vec<Vec<u8>> = inputs
            .iter()
            .map(|i| {
                let address = i["address"].as_str().unwrap();
                assert!(address.starts_with("Ae2"));
                crate::base58::decode(address).unwrap()
            })
            .collect();
        for address in &spent {
            let byron = byron::byron_address(address).unwrap();
            // Icarus addresses carry no attributes
            assert_eq!(byron.attributes, &[0xa0]);
            assert_eq!(byron.kind, 0);
        }
        for w in &tx.bootstrap_witnesses {
            count += 1;
            assert_eq!(w.attributes, [0xa0]);
            let mine: Vec<&Vec<u8>> = spent
                .iter()
                .filter(|a| match w.check_byron_address(a) {
                    Ok(()) => true,
                    Err(e) => {
                        assert_eq!(e, Error::KeyNotInvolved);
                        false
                    }
                })
                .collect();
            assert!(!mine.is_empty(), "{name}");
            // and not with attributes (a 30-byte Daedalus-style payload)
            let mut other = w.clone();
            other.attributes = [&[0xa1, 0x01, 0x58, 0x1e][..], &[0; 30]].concat();
            assert_eq!(
                other.check_byron_address(mine[0]),
                Err(Error::KeyNotInvolved)
            );
        }
        // every address spent has a witness
        for address in &spent {
            assert!(
                tx.bootstrap_witnesses
                    .iter()
                    .any(|w| w.check_byron_address(address).is_ok()),
                "{name}"
            );
        }
    }
    assert_eq!(count, 8);
}

/// The extended public keys of CML's Daedalus vectors, with the attributes
/// of their address, are the roots of those addresses.
#[test]
fn daedalus_address_roots() {
    let vectors = [
        (
            "DdzFFzCqrhsrcTVhLygT24QwTnNqQqQ8mZrq5jykUzMveU26sxaH529kMpo7VhPrt5pwW3dXeB2k3EEvKcNBRmzCfcQ7dTkyGzTs658C",
            "6a509689c653175865985ad1e0eb5ff9ada6997aa403e648614b3b78fcba9c27308228d9872af8b65b987ff23e1a20cd90d8346c31f0edb8998952dc67665580",
        ),
        (
            "DdzFFzCqrht4it4GYgBp4J39FNnKBsPFejSppARXHCf2gGiTJcwXzpRvgDmxPvKQ8aZZmVqcLUz5L66a8Ja46pfKVtFRaKyn9eKdvpaC",
            "ff7bf1299df3d71798aefdc4aea7db2f8db76046569441eae58b7223b68b44048215cbac94bcb7f2cf336c6c18bc3e713ffd8267594ff6349332ce4f9804a7ff",
        ),
        (
            "DdzFFzCqrhsvNQtyViTvEdGxfdc5T1E5RorzFWjYodqjhFDy8fQxfDPccmTc4ePbvkiwvRkR8dtqQ1SHpH53fDSoxD17fo9f6WkRjjAA",
            "5c3651e0eb9d6dc96407137ccc1f377a87946177a52ca3772c6b4beb723950dc50224668218b8b366202fe5b7d556f501c5c4e2d58e05467e1abc044c6c1bf8e",
        ),
        (
            "DdzFFzCqrhsn7ZAhKy8mxkzW6G3wryM7K6bH38VAjE2FesJMxia3UviivMvGz146TP1FpDharxTE6nUgCCnZx2fmtKpmxAosg9Tf5b8y",
            "cd842e010d81a6be1e169fd63521dbb95f4241fc823f45b1cf1a1cb4c58957271d4d142a2294ea5fa316a4adbfcd597a7c896a52a9a3a9ce49644a102d007199",
        ),
        (
            "DdzFFzCqrhssTCJf4sv664bdQURovAwzx1hNKkMkNLwMNyaxZFuPSDdZTTRMcoDyXHuCiZhbD4umvMJcWGkvFMMzBoBUW5UBdBbDqXGX",
            "5aac2dd0a8dc5d610a4b6fdf3f5ef1b64acb76b1e81f6a357031fa19d5e6569dcc37b7ae6f391582fb054b72bada90ab146cdd01420e4b4018f1a0552982d231",
        ),
        (
            "DdzFFzCqrhsfi5fFjJUHYPSnfTYrnMohzh3PrrtrVQgwua33HWPKUdTJXo3o77pSGCmDNrjYaAiZmJddaPW9iHyUDatvU2WhX7MgnNMy",
            "2a6ad1510996ff2d1089cb8ed5f5c061f6ad0afbb53d9540a0fc89efc0a263b96dac00bd0d7bda7d163a08db20ba64b6334dca34eac82cf7b491c35f5caec7b0",
        ),
        (
            "DdzFFzCqrhsy2zYMDQRCF4Nw34C3P7aT5B7JwHFQ6gLAeoHgVXurCLPCm3AeV1nTa1Nd46uDoNt16cnsPFkb4fpLi1J17AmvphCtGFz2",
            "0cd21554a0f9b8259c4688dd00fc0188435079764fa550fb57382bff43e2d8d827274e2a129f86c3808834374dfe3fdaa6284830b8f6e40d2993dea2fb0abe82",
        ),
        (
            "DdzFFzCqrht8ygB5pLM4uVbS2x4ek2NTDx6R3DJqP7fUaWEkx8RA9UFR8CHitp2R74XLDP876Pe3KLUByHnrWrKWnffpqPpm14rPCxeP",
            "1f0ab833fdb1fa4958ce740481845b3a266efaab2d65d16bdd3dfe7fcbe44630259ed1919893039dfd40024a7203455b03d6d00d0a5cd6ee82de2ece738aa1bf",
        ),
        (
            "DdzFFzCqrhssTywqjv3dw3EakpEydWQcc3phQzR3YF9NPgQN9Ftkx68FfLLnpJ4vhWo9mAjx5EcpM1wNvorSySrpARZGfk5QugHkVs58",
            "16f7d255326d776ec1b5edd25f75d3e3ebe0b9d49cddb246d80cf41b252464b62450a24ef5987b4bd65e0d252343aba8ef77933479dea8dde29eec56cc6ac069",
        ),
        (
            "DdzFFzCqrhsqTG4t3uq5UBqFrxhxGVM6bvF4q1QcZXqUpizFddEEip7dx5rbife2s9o2fRU3hVKhRp4higog7As8z42s4AMw6Pcu8vL4",
            "97b86c69d12af164dc87f271268f33bc4deeb0dfd373c3fd3bacd44753a31de78f10e555037cd400436ccfd5380dbbcd4d7c280aef9ec7574ae0acac0cf79e89",
        ),
    ];
    let xpubs: Vec<Vec<u8>> = vectors
        .iter()
        .map(|(_, x)| hex::decode(x).unwrap())
        .collect();
    for (i, (address, _)) in vectors.iter().enumerate() {
        let address = crate::base58::decode(address).unwrap();
        let attributes = byron::byron_address(&address).unwrap().attributes.to_vec();
        for (j, xpub) in xpubs.iter().enumerate() {
            let witness =
                CardanoBootstrapWitness::new(&xpub[..32], [0; 64], &xpub[32..], attributes.clone());
            let result = witness.check_byron_address(&address);
            if i == j {
                result.unwrap();
            } else {
                assert_eq!(result, Err(Error::KeyNotInvolved));
            }
        }
    }
}
