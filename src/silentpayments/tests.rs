//! BIP-352 test vectors: `send_and_receive_test_vectors.json` from
//! bitcoin/bips, commit f2e3928d6b67712c05f50b615e020e9f67cce71f
//! (`bip-0352/send_and_receive_test_vectors.json`), run the way the BIP's
//! `reference.py` at that commit runs them.

use super::*;
use crate::crypto::secp256k1::{bip340_sign, bip340_verify};
use purecrypto::hash::sha256;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::string::String;
use std::vec::Vec;

const VECTORS: &str = include_str!("../../testdata/bip352_send_and_receive.json");

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn h32(v: &Value) -> [u8; 32] {
    h(v).try_into().unwrap()
}

fn h33(v: &Value) -> [u8; 33] {
    h(v).try_into().unwrap()
}

/// Parses a serialized witness (count, then length-prefixed items).
fn parse_witness(data: &[u8]) -> Vec<Vec<u8>> {
    fn varint(d: &[u8], pos: &mut usize) -> usize {
        let b = d[*pos];
        *pos += 1;
        let n = match b {
            0xfd => 2,
            0xfe => 4,
            0xff => 8,
            _ => return b as usize,
        };
        let mut v = 0usize;
        for i in 0..n {
            v |= (d[*pos + i] as usize) << (8 * i);
        }
        *pos += n;
        v
    }
    if data.is_empty() {
        return Vec::new();
    }
    let mut pos = 0;
    let count = varint(data, &mut pos);
    let mut items = Vec::new();
    for _ in 0..count {
        let len = varint(data, &mut pos);
        items.push(data[pos..pos + len].to_vec());
        pos += len;
    }
    assert_eq!(pos, data.len());
    items
}

struct Vin {
    outpoint: OutPoint,
    script_sig: Vec<u8>,
    witness: Vec<Vec<u8>>,
    prevout: Vec<u8>,
    private_key: Option<[u8; 32]>,
}

impl Vin {
    fn parse(v: &Value) -> Vin {
        let mut txid = h32(&v["txid"]);
        txid.reverse();
        Vin {
            outpoint: OutPoint {
                txid,
                vout: v["vout"].as_u64().unwrap() as u32,
            },
            script_sig: h(&v["scriptSig"]),
            witness: parse_witness(&h(&v["txinwitness"])),
            prevout: h(&v["prevout"]["scriptPubKey"]["hex"]),
            private_key: v.get("private_key").map(h32),
        }
    }

    fn public_key(&self) -> Option<[u8; 33]> {
        let w: Vec<&[u8]> = self.witness.iter().map(Vec::as_slice).collect();
        input_public_key(&self.prevout, &self.script_sig, &w)
    }
}

fn hexes(keys: &[[u8; 33]]) -> Vec<String> {
    keys.iter().map(hex::encode).collect()
}

fn run_sending(case: &Value) {
    for t in case["sending"].as_array().unwrap() {
        let given = &t["given"];
        let expected = &t["expected"];
        let vins: Vec<Vin> = given["vin"]
            .as_array()
            .unwrap()
            .iter()
            .map(Vin::parse)
            .collect();

        let mut pubs = Vec::new();
        let mut secrets = Vec::new();
        for vin in &vins {
            if let Some(pk) = vin.public_key() {
                pubs.push(pk);
                secrets.push((vin.private_key.unwrap(), is_p2tr(&vin.prevout).is_some()));
            }
        }
        let want_pubs: Vec<String> = expected["input_pub_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().into())
            .collect();
        assert_eq!(hexes(&pubs), want_pubs);

        let keys: Vec<SenderKey<'_>> = secrets
            .iter()
            .map(|(s, t)| SenderKey {
                secret: s,
                is_taproot: *t,
            })
            .collect();
        let outpoints: Vec<OutPoint> = vins.iter().map(|v| v.outpoint).collect();
        let mut recipients = Vec::new();
        let mut recipient_entries = Vec::new();
        for r in given["recipients"].as_array().unwrap() {
            let addr = SilentPaymentAddress::decode_with_hrp("sp", r["address"].as_str().unwrap())
                .unwrap();
            assert_eq!(addr.version, 0);
            assert_eq!(addr.scan_key, h33(&r["scan_pub_key"]));
            assert_eq!(addr.spend_key, h33(&r["spend_pub_key"]));
            // and the address encodes back to itself
            assert_eq!(addr.encode("sp").unwrap(), r["address"].as_str().unwrap());
            for _ in 0..r.get("count").and_then(Value::as_u64).unwrap_or(1) {
                recipients.push(addr);
                recipient_entries.push(r);
            }
        }

        let expected_sets: Vec<BTreeSet<String>> = expected["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|set| {
                set.as_array()
                    .unwrap()
                    .iter()
                    .map(|o| o.as_str().unwrap().into())
                    .collect()
            })
            .collect();

        if keys.is_empty() {
            assert_eq!(
                create_outputs(&keys, &outpoints, &recipients),
                Err(Error::NoInputs)
            );
            assert_eq!(expected_sets, [BTreeSet::new()]);
            continue;
        }

        let result = create_outputs(&keys, &outpoints, &recipients);
        let sum = sum_private_keys(&keys);
        if let Some(want) = expected
            .get("input_private_key_sum")
            .and_then(Value::as_str)
        {
            let want = hex::decode(want).unwrap();
            if want.iter().all(|&b| b == 0) {
                assert_eq!(sum.as_ref().err(), Some(&Error::InvalidKey));
            } else {
                assert_eq!(&sum.as_ref().unwrap()[..], &want[..]);
            }
        }
        let outputs = match result {
            Ok(o) => o,
            Err(e) => {
                // the sum is zero, or a group is over K_max: no outputs
                assert!(matches!(e, Error::InvalidKey | Error::TooLarge), "{e:?}");
                assert_eq!(expected_sets, [BTreeSet::new()]);
                if e == Error::TooLarge {
                    assert!(recipients.len() > K_MAX as usize);
                }
                continue;
            }
        };

        // the intermediate shared secrets, per recipient
        let a = sum.unwrap();
        let a_point = sum_public_keys(&pubs).unwrap().unwrap();
        let hash = input_hash(&outpoints, &a_point).unwrap();
        if let Some(secrets) = expected.get("shared_secrets").and_then(Value::as_array) {
            for (i, want) in secrets.iter().enumerate() {
                let Some(want) = want.as_str() else { continue };
                let scan = h33(&given["recipients"][i]["scan_pub_key"]);
                let ss = sender_shared_secret(&a, &hash, &scan).unwrap();
                assert_eq!(hex::encode(ss), want);
            }
        }

        let got: BTreeSet<String> = outputs.iter().map(hex::encode).collect();
        assert_eq!(got.len(), outputs.len(), "duplicate outputs");
        assert!(
            expected_sets.contains(&got),
            "{}: {got:?} not in {expected_sets:?}",
            case["comment"]
        );

        // the no-alloc entry point agrees
        let mut buf = vec![[0u8; 32]; recipients.len()];
        create_outputs_to_slice(&keys, &outpoints, &recipients, &mut buf).unwrap();
        assert_eq!(buf, outputs);
    }
}

/// A map-backed label set, to exercise the lookup path of the scanner.
struct LabelMap(BTreeMap<[u8; 33], Label>);

impl LabelLookup for LabelMap {
    fn lookup(&self, point: &[u8; 33]) -> Option<Label> {
        self.0.get(point).copied()
    }
}

fn run_receiving(case: &Value) {
    let msg = sha256(b"message");
    let aux = sha256(b"random auxiliary data");
    for t in case["receiving"].as_array().unwrap() {
        let given = &t["given"];
        let expected = &t["expected"];
        let vins: Vec<Vin> = given["vin"]
            .as_array()
            .unwrap()
            .iter()
            .map(Vin::parse)
            .collect();
        let outputs: Vec<[u8; 32]> = given["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(h32)
            .collect();
        let keys = SilentPaymentKeys::from_secrets(
            &h32(&given["key_material"]["scan_priv_key"]),
            &h32(&given["key_material"]["spend_priv_key"]),
        )
        .unwrap();
        let ms: Vec<u32> = given["labels"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_u64().unwrap() as u32)
            .collect();

        // the addresses: unlabeled, then each label
        let mut addresses = vec![keys.address(None).unwrap().encode("sp").unwrap()];
        for &m in &ms {
            addresses.push(keys.address(Some(m)).unwrap().encode("sp").unwrap());
        }
        let want: Vec<String> = expected["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().into())
            .collect();
        assert_eq!(addresses, want);

        let pubs: Vec<[u8; 33]> = vins.iter().filter_map(Vin::public_key).collect();
        let witnesses: Vec<Vec<&[u8]>> = vins
            .iter()
            .map(|v| v.witness.iter().map(Vec::as_slice).collect())
            .collect();
        let inputs: Vec<TxInput<'_>> = vins
            .iter()
            .zip(&witnesses)
            .map(|(v, w)| TxInput {
                outpoint: v.outpoint,
                script_sig: &v.script_sig,
                witness: w,
                prev_script_pubkey: &v.prevout,
            })
            .collect();
        let tx_tweak = tx_tweak_data(&inputs).unwrap();

        let expect_outputs = |found: &[FoundOutput]| {
            if let Some(list) = expected.get("outputs").and_then(Value::as_array) {
                let want: BTreeSet<(String, String)> = list
                    .iter()
                    .map(|o| {
                        (
                            o["pub_key"].as_str().unwrap().into(),
                            o["priv_key_tweak"].as_str().unwrap().into(),
                        )
                    })
                    .collect();
                let got: BTreeSet<(String, String)> = found
                    .iter()
                    .map(|f| (hex::encode(f.output_key), hex::encode(f.tweak)))
                    .collect();
                assert_eq!(got, want, "{}", case["comment"]);
                assert_eq!(got.len(), found.len());
            } else {
                let n = expected["n_outputs"].as_u64().unwrap() as usize;
                assert_eq!(found.len(), n, "{}", case["comment"]);
            }
        };

        let Some(a_sum) = sum_public_keys(&pubs).unwrap() else {
            // no eligible input, or the keys sum to infinity: skipped
            assert_eq!(tx_tweak, None);
            expect_outputs(&[]);
            continue;
        };
        assert_eq!(
            hex::encode(a_sum),
            expected["input_pub_key_sum"].as_str().unwrap()
        );
        let outpoints: Vec<OutPoint> = vins.iter().map(|v| v.outpoint).collect();
        let tweak = tweak_data(&outpoints, &a_sum).unwrap();
        assert_eq!(hex::encode(tweak), expected["tweak"].as_str().unwrap());
        assert_eq!(tx_tweak, Some(tweak));
        let ss = receiver_shared_secret(keys.scan_secret(), &tweak).unwrap();
        assert_eq!(hex::encode(ss), expected["shared_secret"].as_str().unwrap());

        let labels: Vec<Label> = ms.iter().map(|&m| keys.label(m).unwrap()).collect();
        let found = scan_outputs(
            keys.scan_secret(),
            &keys.spend_key(),
            &tweak,
            &outputs,
            &labels[..],
        )
        .unwrap();
        expect_outputs(&found);

        // the map-backed lookup finds the same (it subtracts per output, so
        // the K_max case is left to the slice path)
        if outputs.len() < 100 {
            let map = LabelMap(labels.iter().map(|l| (l.point, *l)).collect());
            let found2 = scan_outputs(
                keys.scan_secret(),
                &keys.spend_key(),
                &tweak,
                &outputs,
                &map,
            )
            .unwrap();
            assert_eq!(found2, found);
        }

        // each found output is spendable: sign and verify, and match the
        // vectors' BIP-340 signature
        for f in &found {
            assert_eq!(f.output_key, outputs[f.output_index]);
            let d = keys.output_secret(f).unwrap();
            let sig = bip340_sign(&d, &msg, &aux).unwrap();
            assert!(bip340_verify(&f.output_key, &msg, &sig));
            if let Some(list) = expected.get("outputs").and_then(Value::as_array) {
                let entry = list
                    .iter()
                    .find(|o| o["pub_key"].as_str().unwrap() == hex::encode(f.output_key))
                    .unwrap();
                assert_eq!(hex::encode(sig), entry["signature"].as_str().unwrap());
            }
            // a labeled match reports its label, which reproduces the key
            if let Some(m) = f.label {
                let b_m = labeled_spend_key(keys.scan_secret(), &keys.spend_key(), m).unwrap();
                let k = found.iter().position(|x| x == f).unwrap() as u32;
                assert_eq!(output_key(&ss, &b_m, k).unwrap(), f.output_key);
            }
        }
    }
}

#[test]
fn bip352_vectors() {
    let json: Value = serde_json::from_str(VECTORS).unwrap();
    let cases = json.as_array().unwrap();
    assert_eq!(cases.len(), 31);
    for case in cases {
        run_sending(case);
        run_receiving(case);
    }
}

#[test]
fn address_codec() {
    let addr = "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv";
    let (hrp, a) = SilentPaymentAddress::decode(addr).unwrap();
    assert_eq!(hrp, "sp");
    assert_eq!(a.encode("sp").unwrap(), addr);
    assert_eq!(addr.len(), 116);
    let t = a.encode("tsp").unwrap();
    assert_eq!(t.len(), V0_ADDRESS_MAX_LEN);
    assert!(t.starts_with("tsp1q"));
    assert_eq!(SilentPaymentAddress::decode_with_hrp("tsp", &t).unwrap(), a);
    assert_eq!(
        SilentPaymentAddress::decode_with_hrp("sp", &t),
        Err(Error::NetworkMismatch)
    );

    // upper case is fine, mixed case is not
    let upper = addr.to_ascii_uppercase();
    assert_eq!(
        SilentPaymentAddress::decode_with_hrp("sp", &upper).unwrap(),
        a
    );
    let mut mixed = String::from(addr);
    mixed.replace_range(5..6, &addr[5..6].to_ascii_uppercase());
    assert_eq!(
        SilentPaymentAddress::decode(&mixed),
        Err(Error::InvalidAddress)
    );

    // a flipped character breaks the checksum
    let mut bad = String::from(addr);
    bad.replace_range(10..11, if &addr[10..11] == "q" { "p" } else { "q" });
    assert_eq!(SilentPaymentAddress::decode(&bad), Err(Error::BadChecksum));

    // bech32 (not bech32m) is rejected
    let mut data = [0u8; 66];
    data[..33].copy_from_slice(&a.scan_key);
    data[33..].copy_from_slice(&a.spend_key);
    let mut five = vec![0u8]; // version 0
    let regroup = |bytes: &[u8], five: &mut Vec<u8>| {
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in bytes {
            acc = (acc << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                five.push(((acc >> bits) & 31) as u8);
            }
        }
        if bits > 0 {
            five.push(((acc << (5 - bits)) & 31) as u8);
        }
    };
    regroup(&data, &mut five);
    let encode = |hrp: &str, five: &[u8], constant: u32| -> String {
        let mut chk = hrp_polymod(hrp.as_bytes());
        let mut s = String::from(hrp);
        s.push('1');
        for &v in five {
            chk = polymod_step(chk, v);
            s.push(CHARSET[v as usize] as char);
        }
        for _ in 0..6 {
            chk = polymod_step(chk, 0);
        }
        chk ^= constant;
        for i in 0..6 {
            s.push(CHARSET[((chk >> (5 * (5 - i))) & 31) as usize] as char);
        }
        s
    };
    assert_eq!(encode("sp", &five, BECH32M_CONST), addr);
    assert_eq!(
        SilentPaymentAddress::decode(&encode("sp", &five, 1)),
        Err(Error::BadChecksum)
    );

    // version 31 fails; version 1 with extra data keeps the first 66 bytes
    let mut v31 = five.clone();
    v31[0] = 31;
    assert_eq!(
        SilentPaymentAddress::decode(&encode("sp", &v31, BECH32M_CONST)),
        Err(Error::UnsupportedAddressVersion(31))
    );
    let mut longer = data.to_vec();
    longer.extend_from_slice(&[0xab; 34]);
    let mut v1 = vec![1u8];
    regroup(&longer, &mut v1);
    let (_, d1) = SilentPaymentAddress::decode(&encode("sp", &v1, BECH32M_CONST)).unwrap();
    assert_eq!(d1.version, 1);
    assert_eq!((d1.scan_key, d1.spend_key), (a.scan_key, a.spend_key));
    // ... but version 0 must be exactly 66 bytes
    let mut v0_long = v1.clone();
    v0_long[0] = 0;
    assert_eq!(
        SilentPaymentAddress::decode(&encode("sp", &v0_long, BECH32M_CONST)),
        Err(Error::InvalidLength)
    );
    let mut short = vec![1u8];
    regroup(&data[..65], &mut short);
    assert_eq!(
        SilentPaymentAddress::decode(&encode("sp", &short, BECH32M_CONST)),
        Err(Error::InvalidLength)
    );
    // the 1023-character limit
    let mut huge = vec![1u8];
    let mut big = data.to_vec();
    big.resize(630, 0);
    regroup(&big, &mut huge);
    let s = encode("sp", &huge, BECH32M_CONST);
    assert!(s.len() <= MAX_ADDRESS_LEN);
    assert!(SilentPaymentAddress::decode(&s).is_ok());
    big.resize(640, 0);
    let mut huge = vec![1u8];
    regroup(&big, &mut huge);
    let s = encode("sp", &huge, BECH32M_CONST);
    assert!(s.len() > MAX_ADDRESS_LEN);
    assert_eq!(SilentPaymentAddress::decode(&s), Err(Error::TooLarge));

    // a key that is not a point
    let mut bad_key = data;
    bad_key[0] = 0x04;
    let mut five = vec![0u8];
    regroup(&bad_key, &mut five);
    assert_eq!(
        SilentPaymentAddress::decode(&encode("sp", &five, BECH32M_CONST)),
        Err(Error::InvalidKey)
    );

    // encoding needs room and a lower-case hrp
    let mut small = [0u8; 115];
    assert_eq!(
        a.encode_to_slice("sp", &mut small),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(a.encode("SP"), Err(Error::InvalidAddress));
}

#[test]
fn future_segwit_and_eligibility() {
    assert!(is_future_segwit(&[0x52, 0x02, 0xaa, 0xbb]));
    assert!(is_future_segwit(
        &[0x60, 0x20]
            .iter()
            .copied()
            .chain([0; 32])
            .collect::<Vec<_>>()
    ));
    assert!(!is_future_segwit(&[0x51, 0x02, 0xaa, 0xbb]));
    assert!(!is_future_segwit(&[0x00, 0x02, 0xaa, 0xbb]));
    assert!(!is_future_segwit(&[0x52, 0x01, 0xaa]));

    let key = crate::crypto::secp256k1::SecpPrivateKey::from_bytes(&[7u8; 32])
        .unwrap()
        .public_key()
        .serialize_compressed();
    let ss: [u8; 2] = [0x52, 0x02];
    let inputs = [
        TxInput {
            outpoint: OutPoint::default(),
            script_sig: &[],
            witness: &[&[0u8; 72], &key],
            prev_script_pubkey: &[
                0x00, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        },
        TxInput {
            outpoint: OutPoint::default(),
            script_sig: &[],
            witness: &[],
            prev_script_pubkey: &[ss[0], ss[1], 1, 2],
        },
    ];
    assert!(tx_tweak_data(&inputs[..1]).unwrap().is_some());
    assert_eq!(tx_tweak_data(&inputs).unwrap(), None);
    assert_eq!(tx_tweak_data(&[]).unwrap(), None);
}

#[cfg(feature = "bip32")]
#[test]
fn bip32_derivation_paths() {
    use crate::bip32::{ExtendedPrivKey, harden};
    let master = ExtendedPrivKey::from_seed(&[0x42u8; 32]).unwrap();
    let keys = SilentPaymentKeys::from_bip32(&master, 0, 0).unwrap();
    let scan = master
        .derive_path([harden(352), harden(0), harden(0), harden(1), 0])
        .unwrap();
    let spend = master
        .derive_path([harden(352), harden(0), harden(0), harden(0), 0])
        .unwrap();
    assert_eq!(keys.scan_key(), scan.public_key().serialize_compressed());
    assert_eq!(keys.spend_key(), spend.public_key().serialize_compressed());
    let testnet = SilentPaymentKeys::from_bip32(&master, 1, 0).unwrap();
    assert_ne!(testnet.scan_key(), keys.scan_key());
    assert_eq!(
        SilentPaymentKeys::from_bip32(&master, harden(0), 0).err(),
        Some(Error::InvalidPath)
    );
}

#[test]
fn scan_buffer_and_errors() {
    let keys = SilentPaymentKeys::from_secrets(&[1u8; 32], &[2u8; 32]).unwrap();
    let addr = keys.address(None).unwrap();
    let secret = [3u8; 32];
    let op = OutPoint {
        txid: [9; 32],
        vout: 0,
    };
    let sk = [SenderKey {
        secret: &secret,
        is_taproot: true,
    }];
    let outs = create_outputs(&sk, &[op], &[addr, addr]).unwrap();
    assert_ne!(outs[0], outs[1]);

    let a = sum_public_keys(&[
        crate::crypto::secp256k1::SecpPrivateKey::from_bytes(&secret)
            .unwrap()
            .public_key()
            .serialize_compressed(),
    ])
    .unwrap()
    .unwrap();
    // a taproot key is used with even y
    let mut even = a;
    even[0] = 0x02;
    let tweak = tweak_data(&[op], &even).unwrap();
    let mut one = [FoundOutput::default(); 1];
    let no_labels: &[Label] = &[];
    assert_eq!(
        scan_outputs_to_slice(
            keys.scan_secret(),
            &keys.spend_key(),
            &tweak,
            &outs,
            no_labels,
            &mut one
        ),
        Err(Error::BufferTooSmall)
    );
    let found = scan_outputs(
        keys.scan_secret(),
        &keys.spend_key(),
        &tweak,
        &outs,
        no_labels,
    )
    .unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].output_index, 0);
    assert_eq!(found[1].output_index, 1);

    // sender failures
    assert_eq!(create_outputs(&[], &[op], &[addr]), Err(Error::NoInputs));
    assert_eq!(create_outputs(&sk, &[], &[addr]), Err(Error::NoInputs));
    let mut short = [[0u8; 32]; 1];
    assert_eq!(
        create_outputs_to_slice(&sk, &[op], &[addr, addr], &mut short),
        Err(Error::BufferTooSmall)
    );
    let zero = [0u8; 32];
    assert_eq!(
        sum_private_keys(&[SenderKey {
            secret: &zero,
            is_taproot: false
        }])
        .err(),
        Some(Error::InvalidKey)
    );
}
