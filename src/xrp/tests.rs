//! Vectors from xrpl.js (ripple-keypairs, ripple-address-codec and
//! ripple-binary-codec fixtures) and XRPL mainnet transactions; see
//! `testdata/xrp_vectors.json` (`_source`) for where each comes from.

use super::*;

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../../testdata/xrp_vectors.json")).unwrap()
}

fn h(s: &str) -> std::vec::Vec<u8> {
    hex::decode(s).unwrap()
}

fn s(v: &serde_json::Value) -> &str {
    v.as_str().unwrap()
}

fn addr(id: &AccountId) -> std::string::String {
    let mut buf = [0u8; ADDRESS_MAX_LEN];
    let n = address_to_slice(id, &mut buf).unwrap();
    std::string::String::from_utf8(buf[..n].to_vec()).unwrap()
}

#[test]
fn account_id_codec() {
    for v in vectors()["account_ids"].as_array().unwrap() {
        let id = address_from_str(s(&v["address"])).unwrap();
        assert_eq!(id[..], h(s(&v["account_id"]))[..]);
        assert_eq!(addr(&id), s(&v["address"]));
    }
    // a changed character breaks the checksum
    assert_eq!(
        address_from_str("rU6K7V3Po4snVhBBaU29sesqs2qTQJWDw2"),
        Err(Error::BadChecksum)
    );
    assert!(address_from_str("").is_err());
    assert!(address_from_str("0U6K7V3Po4snVhBBaU29sesqs2qTQJWDw1").is_err());
}

#[test]
fn seeds() {
    for v in vectors()["seeds"].as_array().unwrap() {
        let seed: XrpSeed = s(&v["seed"]).parse().unwrap();
        assert_eq!(seed.entropy()[..], h(s(&v["entropy"]))[..]);
        let kt = match s(&v["type"]) {
            "secp256k1" => KeyType::Secp256k1,
            _ => KeyType::Ed25519,
        };
        assert_eq!(seed.key_type(), kt);
        let mut buf = [0u8; SEED_MAX_LEN];
        let n = seed.to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], s(&v["seed"]).as_bytes());
    }
    // an account address is not a seed
    assert!(
        "rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN"
            .parse::<XrpSeed>()
            .is_err()
    );
}

#[test]
fn keypairs() {
    let v = vectors();
    for kind in ["secp256k1", "ed25519"] {
        let f = &v["keypairs"][kind];
        let seed: XrpSeed = s(&f["seed"]).parse().unwrap();
        let key = XrpPrivateKey::from_seed(&seed).unwrap();
        assert_eq!(key.to_bytes()[..], h(s(&f["keypair"]["privateKey"]))[..]);
        assert_eq!(key.public_key()[..], h(s(&f["keypair"]["publicKey"]))[..]);
        assert_eq!(addr(&key.account_id()), s(&f["address"]));

        let root = XrpPrivateKey::from_seed_root(&seed).unwrap();
        assert_eq!(
            root.to_bytes()[..],
            h(s(&f["validatorKeypair"]["privateKey"]))[..]
        );
        assert_eq!(
            root.public_key()[..],
            h(s(&f["validatorKeypair"]["publicKey"]))[..]
        );

        // the same signature as ripple-keypairs (RFC 6979 / Ed25519 are
        // deterministic)
        let msg = s(&f["message"]).as_bytes();
        let sig = key.sign(msg);
        assert_eq!(sig.as_bytes(), &h(s(&f["signature"]))[..]);
        assert!(verify(&key.public_key(), msg, &sig));
        assert!(!verify(&key.public_key(), b"other message", &sig));

        let back = XrpPrivateKey::from_bytes(&key.to_bytes()).unwrap();
        assert_eq!(back.public_key(), key.public_key());
    }
}

#[test]
fn x_addresses() {
    let v = vectors();
    let cases = v["x_addresses"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for c in cases {
        let account = address_from_str(s(&c["classic"])).unwrap();
        let tag = c["tag"].as_u64().map(|t| t as u32);
        for (test, key) in [(false, "main"), (true, "test")] {
            let x = XAddress::new(account, tag, test);
            assert_eq!(x.to_string(), s(&c[key]));
            let back: XAddress = s(&c[key]).parse().unwrap();
            assert_eq!(back, x);
        }
    }
    // a classic address is not an X-address
    assert!(
        "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf"
            .parse::<XAddress>()
            .is_err()
    );
}

#[test]
fn iou_values() {
    // ripple-binary-codec's `values_tests`: the 8-byte value of every valid
    // issued amount, and the rejections
    for v in vectors()["amounts"].as_array().unwrap() {
        let j = &v["test_json"];
        let Some(value) = j.get("value").and_then(|x| x.as_str()) else {
            continue;
        };
        if j.get("currency").is_none() || j.get("mpt_issuance_id").is_some() {
            continue;
        }
        match v["expected_hex"].as_str() {
            Some(want) => {
                let parsed: IouValue = value.parse().unwrap();
                let want = h(want);
                assert_eq!(parsed.to_bytes()[..], want[..8], "{value}");
                let back = IouValue::from_bytes(want[..8].try_into().unwrap()).unwrap();
                assert_eq!(back, parsed);
                // the plain decimal form reads back the same
                assert_eq!(back.to_string().parse::<IouValue>().unwrap(), back);
            }
            None => assert!(value.parse::<IouValue>().is_err(), "{value}"),
        }
    }
    let v = |s: &str| s.parse::<IouValue>().unwrap().to_string();
    assert_eq!(v("1000000000000000e-1"), "100000000000000");
    assert_eq!(v("0.04"), "0.04");
    assert_eq!(v("1150.848"), "1150.848");
    assert_eq!(v("-1.0"), "-1");
    assert_eq!(v("0.0"), "0");
    assert_eq!(v("1e2"), "100");
    for bad in ["", "-", ".", "1.2.3", "1e", "1e+", "abc", "1,5", "--1"] {
        assert!(bad.parse::<IouValue>().is_err(), "{bad:?}");
    }
}

#[test]
fn amounts_binary() {
    for v in vectors()["amounts"].as_array().unwrap() {
        let j = &v["test_json"];
        let want = v["expected_hex"].as_str().map(h);
        let parsed: Result<XrpAmount, Error> = match j {
            serde_json::Value::String(d) => amount::parse_drops(d).map(XrpAmount::Drops),
            _ if j.get("mpt_issuance_id").is_some() => {
                let id = j["mpt_issuance_id"].as_str().unwrap();
                let mut buf = [0u8; 24];
                if j.as_object().unwrap().len() != 2 || !amount::hex_to_slice(id, &mut buf) {
                    Err(Error::InvalidData)
                } else {
                    amount::parse_mpt_value(s(&j["value"]))
                        .and_then(|x| MptAmount::new(x, buf))
                        .map(XrpAmount::Mpt)
                }
            }
            _ => s(&j["value"]).parse::<IouValue>().map(|val| {
                XrpAmount::Issued(IssuedAmount::new(
                    val,
                    s(&j["currency"]).parse().unwrap(),
                    address_from_str(s(&j["issuer"])).unwrap(),
                ))
            }),
        };
        match want {
            Some(want) => {
                let a = parsed.unwrap();
                let mut buf = [0u8; 48];
                let n = a.to_slice(&mut buf).unwrap();
                assert_eq!(&buf[..n], &want[..], "{j}");
                assert_eq!(XrpAmount::from_slice(&want).unwrap(), (a, n));
            }
            None => assert!(parsed.is_err(), "{j}"),
        }
    }
}

#[test]
fn currencies() {
    let usd: Currency = "USD".parse().unwrap();
    assert_eq!(usd.iso_code(), Some("USD"));
    assert_eq!(usd.to_string(), "USD");
    assert_eq!("XRP".parse::<Currency>().unwrap(), Currency::XRP);
    let hex = "53432B3133464100000000000000000000000000";
    let c: Currency = hex.parse().unwrap();
    assert_eq!(c.iso_code(), None);
    assert_eq!(c.to_string(), hex);
    assert!("US".parse::<Currency>().is_err());
    assert!("U D".parse::<Currency>().is_err());
}

#[test]
fn signature_rules() {
    let seed: XrpSeed = "sp5fghtJtpUorTwvof1NpDXAzNwf5".parse().unwrap();
    let key = XrpPrivateKey::from_seed(&seed).unwrap();
    let pk = key.public_key();
    let sig = key.sign(b"m");
    // high-S twin of a valid signature is refused
    let (r, s_) = crate::crypto::secp256k1::parse_der_signature(&sig).unwrap();
    let n = purecrypto::ec::secp256k1::Scalar::from_bytes_be(&s_).unwrap();
    let high =
        crate::crypto::secp256k1::DerSignature::from_rs(&r, &n.negate().to_bytes_be()).unwrap();
    assert!(!verify(&pk, b"m", &high));
    assert!(verify(&pk, b"m", &sig));
    assert!(!verify(&pk[..32], b"m", &sig));
    assert!(XrpPrivateKey::from_bytes(&[0x01; 33]).is_err());
}

#[cfg(feature = "alloc")]
mod txs {
    use super::*;
    use crate::prelude::*;

    #[cfg(feature = "serde")]
    fn from_json(j: &serde_json::Value) -> XrpTx {
        XrpTx::from_json(j).unwrap()
    }

    /// ripple-binary-codec's codec fixture and whole objects: the blob
    /// decodes to the fixture's JSON and re-encodes byte for byte.
    #[test]
    fn codec_fixtures() {
        let v = vectors();
        for c in v["codec_payment"].as_array().unwrap() {
            let blob = h(s(&c["binary"]));
            let tx = XrpTx::decode(&blob).unwrap();
            assert_eq!(tx.encode().unwrap(), blob);
            #[cfg(feature = "serde")]
            {
                assert_eq!(tx.to_json(), c["json"]);
                assert_eq!(from_json(&c["json"]), tx);
            }
        }
        let whole = v["whole_objects"].as_array().unwrap();
        assert_eq!(whole.len(), 11);
        for w in whole {
            let blob = h(s(&w["blob_with_no_signing"]));
            let tx = XrpTx::decode(&blob).unwrap();
            assert_eq!(tx.encode().unwrap(), blob);
            assert_eq!(tx.encode_for_signing().unwrap(), blob);
            #[cfg(feature = "serde")]
            {
                assert_eq!(tx.to_json(), w["tx_json"]);
                assert_eq!(from_json(&w["tx_json"]), tx);
            }
        }
    }

    /// Real mainnet transactions: the blob round-trips, hashes to the
    /// transaction id, and its signature verifies.
    #[test]
    fn mainnet() {
        let v = vectors();
        let txs = v["mainnet"].as_array().unwrap();
        assert_eq!(txs.len(), 3);
        for m in txs {
            let blob = h(s(&m["tx_blob"]));
            let tx = XrpTx::decode(&blob).unwrap();
            assert_eq!(tx.encode().unwrap(), blob);
            assert_eq!(tx.hash().unwrap()[..], h(s(&m["hash"]))[..]);
            tx.verify().unwrap();
            let mut bad = tx.clone();
            bad.sequence += 1;
            assert_eq!(bad.verify(), Err(Error::InvalidSignature));
            #[cfg(feature = "serde")]
            {
                // the node's JSON (with its `DeliverMax` alias) reads to the
                // same transaction
                let parsed = from_json(&m["tx_json"]);
                assert_eq!(parsed, tx);
                let mut j = m["tx_json"].clone();
                j.as_object_mut().unwrap().remove("DeliverMax");
                // rippled writes `1000000000000000e-1`; ripple-binary-codec
                // the plain decimal
                if let Some(l) = j.get_mut("LimitAmount") {
                    l["value"] = "100000000000000".into();
                }
                assert_eq!(tx.to_json(), j);
            }
        }
    }

    #[test]
    fn sign_and_verify() {
        let v = vectors();
        for kind in ["secp256k1", "ed25519"] {
            let seed: XrpSeed = s(&v["keypairs"][kind]["seed"]).parse().unwrap();
            let key = XrpPrivateKey::from_seed(&seed).unwrap();
            let dest = address_from_str("rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN").unwrap();
            let usd = IssuedAmount::new("12.5".parse().unwrap(), "USD".parse().unwrap(), dest);
            let mut tx = XrpTx::payment(key.account_id(), dest, XrpAmount::Issued(usd), 12, 5);
            tx.flags = Some(0);
            tx.network_id = Some(21338);
            tx.memos.push(XrpMemo::data(b"hello".to_vec()));
            if let XrpTxBody::Payment(p) = &mut tx.body {
                p.destination_tag = Some(42);
                p.send_max = Some(XrpAmount::Drops(20_000_000));
                p.paths = vec![vec![XrpPathStep::currency(
                    "USD".parse().unwrap(),
                    Some(dest),
                )]];
            }
            assert_eq!(tx.verify(), Err(Error::NotSigned));
            tx.sign(&key).unwrap();
            tx.verify().unwrap();
            let blob = tx.encode().unwrap();
            let back = XrpTx::decode(&blob).unwrap();
            assert_eq!(back, tx);
            back.verify().unwrap();
            // the signature covers the signing data, as the scheme says
            let data = tx.signing_data().unwrap();
            assert_eq!(&data[..4], b"STX\0");
            assert!(verify(
                &key.public_key(),
                &data,
                tx.txn_signature.as_ref().unwrap()
            ));
            #[cfg(feature = "serde")]
            {
                let j = serde_json::to_value(&tx).unwrap();
                assert_eq!(j["TransactionType"], "Payment");
                assert_eq!(j["NetworkID"], 21338);
                assert_eq!(serde_json::from_value::<XrpTx>(j).unwrap(), tx);
            }
        }
    }

    #[test]
    fn multisign() {
        let v = vectors();
        let k1 = XrpPrivateKey::from_seed(&s(&v["keypairs"]["secp256k1"]["seed"]).parse().unwrap())
            .unwrap();
        let k2 = XrpPrivateKey::from_seed(&s(&v["keypairs"]["ed25519"]["seed"]).parse().unwrap())
            .unwrap();
        let owner = address_from_str("rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN").unwrap();
        let mut tx = XrpTx::account_set(owner, 30, 9);
        if let XrpTxBody::AccountSet(a) = &mut tx.body {
            a.set_flag = Some(8);
            a.domain = Some(b"example.com".to_vec());
        }
        let s1 = tx.multisign(&k1).unwrap();
        let s2 = tx.multisign(&k2).unwrap();
        tx.add_signer(s2.clone());
        tx.add_signer(s1.clone());
        assert!(tx.signers[0].account < tx.signers[1].account);
        assert_eq!(tx.signing_pub_key, Some(Vec::new()));
        tx.verify().unwrap();
        let blob = tx.encode().unwrap();
        let back = XrpTx::decode(&blob).unwrap();
        assert_eq!(back, tx);
        back.verify().unwrap();
        // the multi-signing data ends with the signer's account
        let data = tx.multisigning_data(&k1.account_id()).unwrap();
        assert_eq!(&data[..4], b"SMT\0");
        assert_eq!(data[data.len() - 20..], k1.account_id());
        // Signers are not signed: adding one leaves the others valid, while
        // a swapped signature fails
        let mut bad = tx.clone();
        bad.signers[0].txn_signature = bad.signers[1].txn_signature.clone();
        assert_eq!(bad.verify(), Err(Error::InvalidSignature));
    }

    #[test]
    fn rejects() {
        let v = vectors();
        let blob = h(s(&v["codec_payment"][0]["binary"]));
        // a field this crate does not know (UInt32 200)
        let mut with_unknown = vec![blob[0], blob[1], blob[2]];
        with_unknown.extend_from_slice(&[0x20, 0xc8, 0, 0, 0, 1]);
        assert_eq!(XrpTx::decode(&with_unknown), Err(Error::UnsupportedField));
        // a known field the type does not have (OfferSequence, UInt32 25)
        let (mut fields, _) = crate::xrp::tx::decode_partial(&blob).unwrap();
        fields.push((crate::xrp::tx::F::OfferSequence, crate::xrp::tx::V::U32(1)));
        let with_unknown = crate::xrp::tx::encode_fields(fields).unwrap();
        assert_eq!(XrpTx::decode(&with_unknown), Err(Error::UnsupportedField));
        // fields out of order: Flags (22...) before TransactionType (12...)
        let mut swapped = blob[3..8].to_vec();
        swapped.extend_from_slice(&blob[..3]);
        swapped.extend_from_slice(&blob[8..]);
        assert_eq!(XrpTx::decode(&swapped), Err(Error::NonCanonical));
        // truncated and with trailing bytes
        assert!(XrpTx::decode(&blob[..blob.len() - 1]).is_err());
        let mut long = blob.clone();
        long.push(0);
        assert!(XrpTx::decode(&long).is_err());
        // an unsupported transaction type (DIDSet)
        let mut did = blob.clone();
        did[2] = 49;
        assert_eq!(XrpTx::decode(&did), Err(Error::UnsupportedTxType));
        // a Payment field in a TrustSet
        let mut trust = blob.clone();
        trust[2] = 20;
        assert_eq!(XrpTx::decode(&trust), Err(Error::UnsupportedField));
        #[cfg(feature = "serde")]
        {
            let mut j = v["codec_payment"][0]["json"].clone();
            j["OfferSequence"] = 5.into();
            assert_eq!(XrpTx::from_json(&j), Err(Error::UnsupportedField));
            let mut j = v["codec_payment"][0]["json"].clone();
            j["DeliverMax"] = "1".into();
            assert_eq!(XrpTx::from_json(&j), Err(Error::InvalidData));
        }
    }
}

#[cfg(feature = "alloc")]
mod types {
    use super::*;
    use crate::prelude::*;
    use crate::xrp::tx::{decode_partial, encode_fields};

    /// Every transaction of a supported type in ripple-binary-codec's
    /// `codec-fixtures.json`: decodes, re-encodes byte for byte, and its
    /// JSON matches.
    #[test]
    fn codec_transactions() {
        let v = vectors();
        let txs = v["codec_transactions"].as_array().unwrap();
        assert_eq!(txs.len(), 22);
        for c in txs {
            let blob = h(s(&c["binary"]));
            let tx = XrpTx::decode(&blob).unwrap();
            assert_eq!(tx.encode().unwrap(), blob);
            assert_eq!(tx.tx_type_name(), s(&c["json"]["TransactionType"]));
            #[cfg(feature = "serde")]
            {
                assert_eq!(tx.to_json(), c["json"]);
                assert_eq!(XrpTx::from_json(&c["json"]).unwrap(), tx);
            }
        }
    }

    /// A real mainnet transaction of each type (and two multi-signed ones):
    /// the blob round-trips, hashes to the transaction id, its signatures
    /// verify, and the node's JSON reads to the same transaction and is
    /// what it writes.
    #[test]
    fn mainnet_types() {
        let v = vectors();
        let txs = v["mainnet_types"].as_array().unwrap();
        let (mut multisigned, mut claims) = (0, 0);
        for m in txs {
            let blob = h(s(&m["tx_blob"]));
            let tx = XrpTx::decode(&blob).unwrap_or_else(|e| panic!("{}: {e:?}", m["type"]));
            assert_eq!(tx.tx_type_name(), s(&m["type"]));
            assert_eq!(tx.encode().unwrap(), blob);
            assert_eq!(tx.hash().unwrap()[..], h(s(&m["hash"]))[..]);
            tx.verify().unwrap();
            let mut bad = tx.clone();
            bad.fee += 1;
            assert_eq!(bad.verify(), Err(Error::InvalidSignature));
            if !tx.signers.is_empty() {
                // multi-signed: no single signature, and each signer's own
                // signature counts
                multisigned += 1;
                assert_eq!(tx.signing_pub_key, Some(Vec::new()));
                assert!(tx.txn_signature.is_none());
                assert!(tx.signers.windows(2).all(|w| w[0].account < w[1].account));
                let mut bad = tx.clone();
                bad.signers[0].txn_signature = bad.signers[1].txn_signature.clone();
                assert_eq!(bad.verify(), Err(Error::InvalidSignature));
            }
            if let XrpTxBody::PaymentChannelClaim(c) = &tx.body {
                // the claim's own signature: `CLM\0`, the channel, the
                // balance in drops (rippled's serializePayChanAuthorization)
                let Some(XrpAmount::Drops(drops)) = c.balance else {
                    panic!("claim balance")
                };
                let mut claim = b"CLM\0".to_vec();
                claim.extend_from_slice(&c.channel);
                claim.extend_from_slice(&drops.to_be_bytes());
                let key = c.public_key.as_ref().unwrap();
                let sig = c.signature.as_ref().unwrap();
                assert!(verify(key, &claim, sig));
                claim.push(0);
                assert!(!verify(key, &claim, sig));
                claims += 1;
            }
            #[cfg(feature = "serde")]
            {
                assert_eq!(
                    XrpTx::from_json(&m["tx_json"])
                        .unwrap_or_else(|e| panic!("{}: {e:?}", m["type"])),
                    tx
                );
                // and the JSON written is the node's, less what the node
                // adds about the ledger (and with `Amount`, not the API v2
                // alias `DeliverMax`)
                let mut j = m["tx_json"].clone();
                let o = j.as_object_mut().unwrap();
                for k in ["ledger_index", "ctid", "date"] {
                    o.remove(k);
                }
                if let Some(a) = o.remove("DeliverMax") {
                    o.insert("Amount".into(), a);
                }
                assert_eq!(tx.to_json(), j, "{}", m["hash"]);
            }
        }
        assert_eq!((multisigned, claims), (2, 1));
    }

    /// ripple-binary-codec's per-type fixtures. Some lack `Fee` or
    /// `Sequence` and are checked at the field level (and against their
    /// type's fields); the others decode as transactions, and the real ones
    /// (with a `hash`) hash to it and verify.
    #[test]
    fn fixture_txs() {
        let v = vectors();
        let txs = v["fixture_txs"].as_array().unwrap();
        assert_eq!(txs.len(), 15);
        for c in txs {
            let blob = h(s(&c["binary"]));
            let (fields, body) = decode_partial(&blob).unwrap();
            assert_eq!(encode_fields(fields.clone()).unwrap(), blob);
            assert_eq!(body.tx_type_name(), s(&c["json"]["TransactionType"]));
            #[cfg(feature = "serde")]
            {
                let mut j = c["json"].clone();
                // rippled's informational path-step types
                if let Some(paths) = j.get_mut("Paths") {
                    for p in paths.as_array_mut().unwrap() {
                        for step in p.as_array_mut().unwrap() {
                            let m = step.as_object_mut().unwrap();
                            m.remove("type");
                            m.remove("type_hex");
                        }
                    }
                }
                assert_eq!(crate::xrp::json::fields_to_json(&fields), j);
                let back = crate::xrp::json::fields_from_json(&c["json"]).unwrap();
                assert_eq!(encode_fields(back).unwrap(), blob);
            }
            let full = c["json"].get("Fee").is_some() && c["json"].get("Sequence").is_some();
            if full {
                let tx = XrpTx::decode(&blob).unwrap();
                assert_eq!(tx.body, body);
                assert_eq!(tx.encode().unwrap(), blob);
                if let Some(hash) = c.get("hash") {
                    assert_eq!(tx.hash().unwrap()[..], h(s(hash))[..]);
                    tx.verify().unwrap();
                }
            } else {
                assert_eq!(XrpTx::decode(&blob), Err(Error::InvalidData));
            }
        }
    }

    /// `x-codec-fixtures.json`: X-addresses in `Account` and `Destination`
    /// read as the classic address and a `SourceTag` / `DestinationTag`.
    #[cfg(feature = "serde")]
    #[test]
    fn x_address_json() {
        let v = vectors();
        let txs = v["x_codec"].as_array().unwrap();
        assert_eq!(txs.len(), 7);
        for c in txs {
            let r = XrpTx::from_json(&c["rjson"]).unwrap();
            let x = XrpTx::from_json(&c["xjson"]).unwrap();
            assert_eq!(x, r);
            assert_eq!(x.to_json(), c["rjson"]);
        }
        // an X-address with a tag and the tag field both
        let x0 = &txs[0]["xjson"];
        let mut j = x0.clone();
        j["SourceTag"] = 1.into();
        assert_eq!(XrpTx::from_json(&j), Err(Error::InvalidData));
        let mut j = x0.clone();
        j["DestinationTag"] = 1.into();
        assert_eq!(XrpTx::from_json(&j), Err(Error::InvalidData));
    }

    fn sign_round_trip(body: XrpTxBody) {
        let v = vectors();
        let key = XrpPrivateKey::from_seed(&s(&v["keypairs"]["ed25519"]["seed"]).parse().unwrap())
            .unwrap();
        let mut tx = XrpTx::new(key.account_id(), 12, 3, body);
        tx.sign(&key).unwrap();
        tx.verify().unwrap();
        let blob = tx.encode().unwrap();
        let back = XrpTx::decode(&blob).unwrap();
        assert_eq!(back, tx);
        back.verify().unwrap();
        #[cfg(feature = "serde")]
        assert_eq!(XrpTx::from_json(&tx.to_json()).unwrap(), tx);
    }

    /// Every type, built from its constructor with some optional fields,
    /// signs, round-trips and verifies.
    #[test]
    fn build_each_type() {
        let a = address_from_str("rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN").unwrap();
        let usd = IssuedAmount::new("1.5".parse().unwrap(), "USD".parse().unwrap(), a);
        let xrp = XrpAmount::Drops(1000);
        let id = [7u8; 32];
        let mpt = [9u8; 24];
        let usd_issue = XrpIssue::Issued {
            currency: "USD".parse().unwrap(),
            issuer: a,
        };
        let mut offer = XrpOfferCreate::new(xrp, XrpAmount::Issued(usd));
        offer.expiration = Some(800_000_000);
        let mut fin = XrpEscrowFinish::new(a, 5);
        fin.credential_ids = vec![id, [8; 32]];
        let mut claim = XrpPaymentChannelClaim::new(id);
        claim.signature = Some(vec![1, 2, 3]);
        claim.balance = Some(xrp);
        let mut sl = XrpSignerListSet::new(2);
        sl.signer_entries = vec![XrpSignerEntry::new(a, 1), {
            let mut e = XrpSignerEntry::new([1; 20], 1);
            e.wallet_locator = Some(id);
            e
        }];
        let mut dp = XrpDepositPreauth::new();
        dp.authorize_credentials = vec![XrpCredential::new(a, b"KYC".to_vec())];
        let mut mint = XrpNfTokenMint::new(3);
        mint.uri = Some(b"ipfs://x".to_vec());
        mint.transfer_fee = Some(500);
        let mut bid = XrpAmmBid::new(XrpIssue::Xrp, usd_issue);
        bid.auth_accounts = vec![a, [2; 20]];
        let mut wd = XrpAmmWithdraw::new(XrpIssue::Mpt(mpt), usd_issue);
        wd.lp_token_in = Some(XrpAmount::Issued(usd));
        let mut mic = XrpMpTokenIssuanceCreate::new();
        mic.maximum_amount = Some(u64::MAX >> 1);
        mic.asset_scale = Some(2);
        let mut ms = XrpMpTokenIssuanceSet::new(mpt);
        ms.holder = Some(a);
        let bridge = XrpXChainBridge::new(a, XrpIssue::Xrp, [2; 20], XrpIssue::Xrp);
        let iou_bridge = XrpXChainBridge::new(a, usd_issue, [2; 20], usd_issue);
        let mut create_bridge = XrpXChainCreateBridge::new(bridge, xrp);
        create_bridge.min_account_create_amount = Some(xrp);
        let mut modify = XrpXChainModifyBridge::new(iou_bridge);
        modify.signature_reward = Some(xrp);
        let mut commit = XrpXChainCommit::new(bridge, 7, xrp);
        commit.other_chain_destination = Some(a);
        let mut xclaim = XrpXChainClaim::new(bridge, 7, a, xrp);
        xclaim.destination_tag = Some(9);
        let mut claim_att = XrpXChainAddClaimAttestation::new(
            bridge,
            a,
            vec![0xed; 33],
            vec![1; 64],
            a,
            xrp,
            a,
            1,
            7,
        );
        claim_att.destination = Some([2; 20]);
        let bodies: Vec<XrpTxBody> = vec![
            offer.into(),
            XrpOfferCancel::new(4).into(),
            XrpEscrowCreate::new(a, xrp).into(),
            fin.into(),
            XrpEscrowCancel::new(a, 5).into(),
            XrpCheckCreate::new(a, xrp).into(),
            XrpCheckCash::new(id).into(),
            XrpCheckCancel::new(id).into(),
            XrpPaymentChannelCreate::new(a, xrp, 60, vec![0xed; 33]).into(),
            XrpPaymentChannelFund::new(id, xrp).into(),
            claim.into(),
            XrpSetRegularKey::default().into(),
            sl.into(),
            XrpAccountDelete::new(a).into(),
            XrpTicketCreate::new(10).into(),
            dp.into(),
            mint.into(),
            XrpNfTokenCreateOffer::new(id, xrp).into(),
            XrpNfTokenAcceptOffer::default().into(),
            XrpNfTokenCancelOffer::new(vec![id]).into(),
            XrpNfTokenBurn::new(id).into(),
            XrpAmmDeposit::new(XrpIssue::Xrp, usd_issue).into(),
            wd.into(),
            XrpAmmCreate::new(xrp, XrpAmount::Issued(usd), 500).into(),
            XrpAmmVote::new(XrpIssue::Xrp, usd_issue, 600).into(),
            bid.into(),
            XrpMpTokenAuthorize::new(mpt).into(),
            mic.into(),
            XrpMpTokenIssuanceDestroy::new(mpt).into(),
            ms.into(),
            create_bridge.into(),
            modify.into(),
            XrpXChainCreateClaimId::new(bridge, xrp, a).into(),
            commit.into(),
            xclaim.into(),
            XrpXChainAccountCreateCommit::new(bridge, a, xrp, xrp).into(),
            claim_att.into(),
            XrpXChainAddAccountCreateAttestation::new(
                iou_bridge,
                a,
                vec![0xed; 33],
                vec![1; 64],
                a,
                xrp,
                a,
                0,
                3,
                [2; 20],
                xrp,
            )
            .into(),
        ];
        for b in bodies {
            sign_round_trip(b);
        }
    }

    /// A claim's `Signature` is not signed: changing it leaves the
    /// transaction's signature valid.
    #[test]
    fn claim_signature_not_signed() {
        let v = vectors();
        let key =
            XrpPrivateKey::from_seed(&s(&v["keypairs"]["secp256k1"]["seed"]).parse().unwrap())
                .unwrap();
        let mut claim = XrpPaymentChannelClaim::new([3; 32]);
        claim.signature = Some(vec![1; 64]);
        let mut tx = XrpTx::new(key.account_id(), 12, 3, claim.into());
        tx.sign(&key).unwrap();
        if let XrpTxBody::PaymentChannelClaim(c) = &mut tx.body {
            c.signature = Some(vec![2; 64]);
        }
        tx.verify().unwrap();
    }

    /// The Hash160 field headers of data-driven-tests.json's `fields_tests`;
    /// a Hash160 value is its 20 bytes.
    #[test]
    fn hash160_fields() {
        use crate::xrp::tx::{F, V};
        let v = vectors();
        let hs = v["field_headers"].as_array().unwrap();
        assert_eq!(hs.len(), 4);
        for (c, f) in hs.iter().zip([
            F::TakerPaysCurrency,
            F::TakerPaysIssuer,
            F::TakerGetsCurrency,
            F::TakerGetsIssuer,
        ]) {
            let value = [0xab; 20];
            let blob = encode_fields(vec![(f, V::H160(value))]).unwrap();
            let mut want = h(s(&c["expected_hex"]));
            want.extend_from_slice(&value);
            assert_eq!(blob, want, "{}", c["name"]);
            #[cfg(feature = "serde")]
            {
                let j = crate::xrp::json::fields_to_json(&[(f, V::H160(value))]);
                assert_eq!(j[s(&c["name"])], "AB".repeat(20));
                let back = crate::xrp::json::fields_from_json(&j).unwrap();
                assert_eq!(back, vec![(f, V::H160(value))]);
            }
        }
    }

    /// A bridge's doors must carry the 20-byte length prefix.
    #[test]
    fn xchain_bridge_strict() {
        let v = vectors();
        let c = v["codec_transactions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["json"]["TransactionType"] == "XChainModifyBridge")
            .unwrap();
        let blob = h(s(&c["binary"]));
        let tx = XrpTx::decode(&blob).unwrap();
        let XrpTxBody::XChainModifyBridge(b) = &tx.body else {
            panic!("not a bridge modification");
        };
        assert_eq!(b.xchain_bridge.locking_chain_issue, XrpIssue::Xrp);
        // the XChainBridge field (0x0119) and the first door's prefix
        let at = blob
            .windows(3)
            .position(|w| w == [0x01, 0x19, 0x14])
            .unwrap();
        let mut bad = blob.clone();
        bad[at + 2] = 0x13;
        assert_eq!(XrpTx::decode(&bad), Err(Error::InvalidLength));
    }

    #[test]
    fn issue_codec() {
        let a = address_from_str("rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN").unwrap();
        let mut buf = [0u8; 44];
        // XRP: 20 zero bytes
        assert_eq!(XrpIssue::Xrp.to_slice(&mut buf), Ok(20));
        assert_eq!(XrpIssue::from_slice(&[0; 20]), Ok((XrpIssue::Xrp, 20)));
        // an issued currency that would read back as something else
        let bad = XrpIssue::Issued {
            currency: Currency::XRP,
            issuer: a,
        };
        assert_eq!(bad.to_slice(&mut buf), Err(Error::InvalidData));
        // MPT: issuer, 0x00..01, sequence little-endian
        let mut id = [0u8; 24];
        id[..4].copy_from_slice(&[0, 0, 1, 2]);
        id[4..].copy_from_slice(&a);
        let m = XrpIssue::Mpt(id);
        assert_eq!(m.to_slice(&mut buf), Ok(44));
        assert_eq!(buf[..20], a);
        assert_eq!(buf[39], 1);
        assert_eq!(buf[40..], [2, 1, 0, 0]);
        assert_eq!(XrpIssue::from_slice(&buf), Ok((m, 44)));
        assert_eq!(XrpIssue::from_slice(&buf[..30]), Err(Error::UnexpectedEof));
    }

    #[test]
    fn strictness() {
        let a = address_from_str("rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN").unwrap();
        let tx = XrpTx::new(a, 12, 1, XrpTicketCreate::new(2).into());
        let blob = tx.encode().unwrap();
        // a required field missing: drop TicketCount (2028...)
        let i = blob.windows(2).position(|w| w == [0x20, 0x28]).unwrap();
        let mut missing = blob[..i].to_vec();
        missing.extend_from_slice(&blob[i + 6..]);
        assert_eq!(XrpTx::decode(&missing), Err(Error::InvalidData));
        // an empty list field present: a SignerListSet with `SignerEntries`
        // and no entry
        let sl = XrpTx::new(a, 12, 1, XrpSignerListSet::new(0).into());
        let mut blob = sl.encode().unwrap();
        blob.extend_from_slice(&[0xf4, 0xf1]);
        assert_eq!(XrpTx::decode(&blob), Err(Error::NonCanonical));
        // a Vector256 that is not whole hashes
        let c = XrpTx::new(a, 12, 1, XrpNfTokenCancelOffer::new(vec![[1; 32]]).into());
        let mut blob = c.encode().unwrap();
        let i = blob
            .windows(3)
            .position(|w| w == [0x04, 0x13, 0x20])
            .unwrap();
        blob[i + 2] = 0x1f;
        blob.remove(i + 3);
        assert_eq!(XrpTx::decode(&blob), Err(Error::InvalidLength));
    }
}

/// The generic layer (`generate_script`, `encode_address_to_slice`,
/// `decode_xrp_address`) against the module's own vectors.
mod generic {
    use super::*;
    use crate::PubKey;
    use crate::address::{MAX_ADDRESS_LEN, decode_xrp_address, encode_address_to_slice};
    use crate::crypto::secp256k1::SecpPublicKey;
    use crate::script::{formats_per_network, generate_script};

    fn render(format: &str, script: &[u8], network: &str) -> std::string::String {
        let mut buf = [0u8; MAX_ADDRESS_LEN];
        let n = encode_address_to_slice(format, script, network, &mut buf).unwrap();
        std::string::String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    fn pubkey(xrpl: &[u8]) -> PubKey {
        match xrpl {
            [0xed, key @ ..] => PubKey::Ed25519(key.try_into().unwrap()),
            _ => PubKey::Secp256k1(SecpPublicKey::from_sec1(xrpl).unwrap()),
        }
    }

    /// ripple-keypairs' secp256k1 and Ed25519 key pairs: the `xrp` format
    /// of either kind of key is its account, rendered as its address.
    #[test]
    fn keypair_addresses() {
        let v = vectors();
        for kind in ["secp256k1", "ed25519"] {
            let f = &v["keypairs"][kind];
            let xrpl = h(s(&f["keypair"]["publicKey"]));
            let pk = pubkey(&xrpl);
            assert_eq!(generate_script(&pk, "pubkey:xrp").unwrap()[..], xrpl[..]);
            let script = generate_script(&pk, "xrp").unwrap();
            assert_eq!(script[..], account_id(&xrpl)[..], "{kind}");
            for net in ["xrp", "xrp-testnet", ""] {
                assert_eq!(render("xrp", &script, net), s(&f["address"]), "{kind}");
            }
            let d = decode_xrp_address("auto", s(&f["address"])).unwrap();
            assert_eq!((d.format, &d.script[..]), ("xrp", &script[..]));
            assert_eq!(d.networks, ["xrp", "xrp-testnet"]);
        }
        assert_eq!(formats_per_network("xrp"), Some(&["xrp"][..]));
        assert_eq!(formats_per_network("xrp-testnet"), Some(&["xrp"][..]));
    }

    /// ripple-address-codec's X-address cases: each decodes to its account
    /// (and tag, if any) on its network and renders back.
    #[test]
    fn x_addresses_round_trip() {
        let v = vectors();
        for c in v["x_addresses"].as_array().unwrap() {
            let account = address_from_str(s(&c["classic"])).unwrap();
            let tag = c["tag"].as_u64().map(|t| t as u32);
            for (net, key) in [("xrp", "main"), ("xrp-testnet", "test")] {
                let x = s(&c[key]);
                let d = decode_xrp_address("auto", x).unwrap();
                assert_eq!(d.networks, [net], "{x}");
                assert_eq!(decode_xrp_address(net, x), Ok(d), "{x}");
                let other = if net == "xrp" { "xrp-testnet" } else { "xrp" };
                assert_eq!(decode_xrp_address(other, x), Err(Error::NetworkMismatch));
                match tag {
                    None => {
                        assert_eq!((d.format, &d.script[..]), ("xrp", &account[..]));
                        assert_eq!(render(d.format, &d.script, net), s(&c["classic"]));
                    }
                    Some(t) => {
                        assert_eq!(d.format, "xrp_tag");
                        assert_eq!(d.script[..20], account[..]);
                        assert_eq!(d.script[20..], t.to_be_bytes());
                        assert_eq!(render(d.format, &d.script, net), x);
                    }
                }
            }
            // the classic address, on one network or on any
            let classic = s(&c["classic"]);
            let d = decode_xrp_address("xrp-testnet", classic).unwrap();
            assert_eq!((d.format, d.networks), ("xrp", &["xrp-testnet"][..]));
        }
    }

    #[test]
    fn rejects() {
        let classic = "rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN";
        assert_eq!(
            decode_xrp_address("bitcoin", classic),
            Err(Error::UnsupportedNetwork)
        );
        assert_eq!(
            decode_xrp_address("auto", "rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErM"),
            Err(Error::BadChecksum)
        );
        // other base58 chains: Bitcoin (its alphabet, its checksum), Tron
        // (`T...`, like a test X-address) and Solana
        for other in [
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
            "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T",
            "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ",
            "",
        ] {
            assert!(decode_xrp_address("auto", other).is_err(), "{other}");
        }
        // the scripts must have the right length, and X-addresses a network
        let mut buf = [0u8; MAX_ADDRESS_LEN];
        for (format, len) in [("xrp", 19), ("xrp", 21), ("xrp_tag", 20), ("xrp_tag", 25)] {
            assert_eq!(
                encode_address_to_slice(format, &[1u8; 25][..len], "xrp", &mut buf),
                Err(Error::InvalidScript)
            );
        }
        assert_eq!(
            encode_address_to_slice("xrp_tag", &[1u8; 24], "", &mut buf),
            Err(Error::UnsupportedNetwork)
        );
    }

    /// An XRP address is no address of the other chains.
    #[test]
    #[cfg_attr(
        not(any(
            feature = "bitcoin",
            feature = "tron",
            feature = "solana",
            feature = "stellar"
        )),
        allow(unused_variables)
    )]
    fn not_other_chains() {
        let classic = "rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN";
        let x = "T719a5UwUCnEs54UsxG9CJYYDhwmFCqkr7wxCcNcfZ6p5GZ";
        for a in [classic, x] {
            #[cfg(feature = "bitcoin")]
            assert!(crate::decode_bitcoin_based_address("auto", a).is_err());
            #[cfg(feature = "tron")]
            assert!(crate::decode_tron_address(a).is_err());
            #[cfg(feature = "solana")]
            assert!(crate::decode_solana_address(a).is_err());
            #[cfg(feature = "stellar")]
            assert!(crate::decode_stellar_address(a).is_err());
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn script_and_out() {
        use crate::{Script, get_outs, parse_xrp_address};
        let v = vectors();
        for kind in ["secp256k1", "ed25519"] {
            let f = &v["keypairs"][kind];
            let xrpl = h(s(&f["keypair"]["publicKey"]));
            let sc = Script::new(pubkey(&xrpl));
            assert_eq!(sc.address("xrp", &["xrp"]).unwrap(), s(&f["address"]));
            assert_eq!(sc.address("xrp", &[]).unwrap(), s(&f["address"]));
            assert_eq!(sc.pubkey().bytes_for("pubkey:xrp").unwrap(), xrpl, "{kind}");
            let outs = get_outs(pubkey(&xrpl));
            let out = outs.iter().find(|o| o.name == "xrp").unwrap();
            assert_eq!(out.hash().unwrap()[..], account_id(&xrpl)[..]);
            let parsed = parse_xrp_address("auto", s(&f["address"])).unwrap();
            assert_eq!(parsed.bytes(), out.bytes());
            assert_eq!(parsed.address(&[]).unwrap(), s(&f["address"]));
        }
        // a tagged X-address round-trips through `Out`
        let x = "X7AcgcsBL6XDcUb289X4mJ8djcdyKaGZMhc9YTE92ehJ2Fu";
        let out = parse_xrp_address("auto", x).unwrap();
        assert_eq!(out.name, "xrp_tag");
        assert_eq!(out.address(&[]).unwrap(), x);
        assert_eq!(out.hash().unwrap().len(), 20);
    }
}
