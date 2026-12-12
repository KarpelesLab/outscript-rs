//! Sui test vectors.
//!
//! - Sui TypeScript SDK, MystenLabs/ts-sdks at
//!   18f19bcc04a7cc4a1647a689064c72fd657109fe,
//!   `packages/sui/test/unit/cryptography/{ed25519-keypair,
//!   secp256k1-keypair,keypair}.test.ts`: keys, addresses and signatures.
//! - sui-rust-sdk, MystenLabs/sui-rust-sdk at
//!   e0130f12015041c2ae15cd57443fbee141d789e9,
//!   `crates/sui-sdk-types/src/transaction/serialization.rs` and
//!   `fixtures/wormhole-pyth-transaction`: transactions that must round-trip.
//! - Sui mainnet: transactions fetched from the public GraphQL endpoint
//!   (`https://graphql.mainnet.sui.io/graphql`, `transactionBcs` and
//!   `signatures`; the JSON-RPC `sui_getTransactionBlock` is retired on the
//!   public full nodes).

use super::*;

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

#[test]
fn ed25519_public_keys() {
    // ed25519-keypair.test.ts: VALID_SECRET_KEY and a seed of eights
    let k = PrivateKey::ed25519(hex32(
        "99da9559e15e913ee9ab2e53e3dfad575da33b49be1125bb922e33494f498828",
    ));
    assert_eq!(
        k.public_key().unwrap().as_bytes(),
        hex::decode("1b2f49096e3e5dbd0fcfa9c0c0cd92d9ab3b21544b34d5dd4a65d98b878b9922").unwrap()
    );
    let k = PrivateKey::ed25519([8; 32]);
    assert_eq!(
        k.public_key().unwrap().as_bytes(),
        hex::decode("1398f62c6d1a457c51ba6a4b5f3dbd2f69fca93216218dc8997e416bd17d93ca").unwrap()
    );
}

/// ed25519-keypair.test.ts TEST_CASES: mnemonic, `suiprivkey`, address.
const ED25519_CASES: [(&str, &str, &str); 3] = [
    (
        "film crazy soon outside stand loop subway crumble thrive popular green nuclear struggle pistol arm wife phrase warfare march wheat nephew ask sunny firm",
        "suiprivkey1qrwsjvr6gwaxmsvxk4cfun99ra8uwxg3c9pl0nhle7xxpe4s80y05ctazer",
        "0xa2d14fad60c56049ecf75246a481934691214ce413e6a8ae2fe6834c173a6133",
    ),
    (
        "require decline left thought grid priority false tiny gasp angle royal system attack beef setup reward aunt skill wasp tray vital bounce inflict level",
        "suiprivkey1qzdvpa77ct272ultqcy20dkw78dysnfyg90fhcxkdm60el0qht9mvzlsh4j",
        "0x1ada6e6f3f3e4055096f606c746690f1108fcc2ca479055cc434a3e1d3f758aa",
    ),
    (
        "organ crash swim stick traffic remember army arctic mesh slice swear summer police vast chaos cradle squirrel hood useless evidence pet hub soap lake",
        "suiprivkey1qqqscjyyr64jea849dfv9cukurqj2swx0m3rr4hr7sw955jy07tzgcde5ut",
        "0xe69e896ca10f5a77732769803cc2b5707f0ab9d4407afb5e4b4464b89769af14",
    ),
];

/// secp256k1-keypair.test.ts TEST_CASES: mnemonic, `suiprivkey`, address.
const SECP256K1_CASES: [(&str, &str, &str); 3] = [
    (
        "film crazy soon outside stand loop subway crumble thrive popular green nuclear struggle pistol arm wife phrase warfare march wheat nephew ask sunny firm",
        "suiprivkey1qyqr6yvxdqkh32ep4pk9caqvphmk9epn6rhkczcrhaeermsyvwsg783y9am",
        "0x9e8f732575cc5386f8df3c784cd3ed1b53ce538da79926b2ad54dcc1197d2532",
    ),
    (
        "require decline left thought grid priority false tiny gasp angle royal system attack beef setup reward aunt skill wasp tray vital bounce inflict level",
        "suiprivkey1q8hexn5m2u36tx39ln5e22hfseadknp7d2qlkhe30ejy7fc6am5aqkqpqsj",
        "0x9fd5a804ed6b46d36949ff7434247f0fd594673973ece24aede6b86a7b5dae01",
    ),
    (
        "organ crash swim stick traffic remember army arctic mesh slice swear summer police vast chaos cradle squirrel hood useless evidence pet hub soap lake",
        "suiprivkey1qxx6yf53jgxvsmccst8cuwnj0rx4k4uzvn9aalvag7ns0xf0g8j2x246jst",
        "0x60287d7c38dee783c2ab1077216124011774be6b0764d62bd05f32c88979d5c5",
    ),
];

#[test]
fn private_keys_and_addresses() {
    for (_, privkey, address) in ED25519_CASES {
        let k: PrivateKey = privkey.parse().unwrap();
        assert_eq!(k.scheme(), SignatureScheme::Ed25519);
        let mut buf = [0u8; PRIVATE_KEY_STR_LEN];
        let n = k.encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], privkey.as_bytes());
        let a = k.address().unwrap();
        assert_eq!(a, address.parse().unwrap());
        assert_eq!(
            a,
            Address::from_ed25519(&k.public_key().unwrap().as_bytes().try_into().unwrap())
        );
    }
    for (_, privkey, address) in SECP256K1_CASES {
        let k: PrivateKey = privkey.parse().unwrap();
        assert_eq!(k.scheme(), SignatureScheme::Secp256k1);
        let mut buf = [0u8; PRIVATE_KEY_STR_LEN];
        let n = k.encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], privkey.as_bytes());
        #[cfg(feature = "secp256k1")]
        assert_eq!(k.address().unwrap(), address.parse().unwrap());
        #[cfg(not(feature = "secp256k1"))]
        {
            let _ = address;
            assert_eq!(k.address(), Err(Error::UnsupportedKeyType));
        }
    }
    // a bad checksum, another prefix, an unknown flag
    let good = ED25519_CASES[0].1;
    let mut bad = good.to_owned();
    bad.pop();
    bad.push('q');
    assert!(bad.parse::<PrivateKey>().is_err());
    assert!(
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
            .parse::<PrivateKey>()
            .is_err()
    );
    let mut data = [0u8; 33];
    data[0] = 9;
    let mut buf = [0u8; 90];
    let n = crate::bech32::encode_to_slice(
        PRIVATE_KEY_HRP,
        &data,
        crate::bech32::Variant::Bech32,
        &mut buf,
    )
    .unwrap();
    let s = core::str::from_utf8(&buf[..n]).unwrap();
    assert_eq!(s.parse::<PrivateKey>(), Err(Error::UnsupportedKeyType));
    // the secret stays out of Debug
    let k: PrivateKey = good.parse().unwrap();
    assert_eq!(format!("{k:?}"), "PrivateKey(Ed25519, ..)");
    assert_eq!(k.to_string(), good);
}

#[cfg(feature = "bip39")]
#[test]
fn mnemonic_derivation() {
    for (mnemonic, privkey, address) in ED25519_CASES {
        let seed = crate::bip39::mnemonic_to_seed(mnemonic, "");
        let ext = derive_ed25519_key(&*seed, 0).unwrap();
        let k = PrivateKey::ed25519(*ext.private_key());
        assert_eq!(k.to_string(), privkey);
        assert_eq!(k.address().unwrap().to_string(), address);
    }
    assert_eq!(ed25519_derivation_path(1 << 31), Err(Error::Overflow));
}

#[test]
fn addresses() {
    // keypair.test.ts: toSuiAddress()
    let secret = hex32("3b940b5586823dfd02ae3b461bb4336b5ecbaefd6627aa922efc048fec0c881c");
    assert_eq!(
        PrivateKey::ed25519(secret).address().unwrap(),
        "0xafedf3bc60bd296aa6830d7c48ca44e0f7a32478ae4bd7b9a6ac1dc81ff7b29b"
            .parse()
            .unwrap()
    );
    // secp256k1-keypair.test.ts: the public key of that secret key; its
    // address is keypair.test.ts's k2
    let pk =
        hex::decode("021d152307c6b72b0ed0418b0e70cd80e7f5295b8d86f5722d3f5213fbd2394f36").unwrap();
    assert_eq!(
        Address::from_public_key(SignatureScheme::Secp256k1, &pk).unwrap(),
        "0x7e4f9a35bf3b5383802d990956d6f3c93e6184ebbbcf0820c124ab3a59ef77ac"
            .parse()
            .unwrap()
    );
    assert_eq!(
        Address::from_public_key(SignatureScheme::Ed25519, &pk),
        Err(Error::InvalidLength)
    );
    // parsing normalizes short forms
    let two: Address = "0x2".parse().unwrap();
    assert_eq!(two, Address::from_u8(2));
    assert_eq!(
        two.to_string(),
        "0x0000000000000000000000000000000000000000000000000000000000000002"
    );
    assert_eq!("2".parse::<Address>().unwrap(), two);
    for bad in ["", "0x", "0x0x1", " 0x1", "0xg", &"1".repeat(65)] {
        assert!(bad.parse::<Address>().is_err(), "{bad}");
    }
}

#[test]
fn signatures() {
    // keypair.test.ts: signTransaction and signPersonalMessage of
    // [0, 0, 0, 5, 72, 101, 108, 108, 111]
    let data = [0u8, 0, 0, 5, 72, 101, 108, 108, 111];
    let secret = hex32("3b940b5586823dfd02ae3b461bb4336b5ecbaefd6627aa922efc048fec0c881c");
    let k1 = PrivateKey::ed25519(secret);
    let sig = k1.sign_transaction(&data).unwrap();
    assert_eq!(
        sig.to_string(),
        "AKu3E+/SrcDpRHQYYljHAxkcUBzXHwkXtdi7X57rYd3f/VeckrWHfU6GgFiwFLEvLexGWNYPGSJKL12VJTCzFQpa4iC0svZel3wS7eYVef9RcLbCLABhaMN7XnxhrwGAgw=="
    );
    assert!(sig.verify_transaction(&data));
    assert!(!sig.verify_personal_message(&data));
    let sig = k1.sign_personal_message(&data).unwrap();
    assert_eq!(
        sig.to_string(),
        "ADXvYCSZk+ZtVL6VfB4+5zson++q0uWYINW4u1QKbbPisLUnNgYPFieiwXxp2SroKzqrULJOXdkPiDESw+IWJgVa4iC0svZel3wS7eYVef9RcLbCLABhaMN7XnxhrwGAgw=="
    );
    assert!(sig.verify_personal_message(&data));
    let parsed: Signature = sig.to_string().parse().unwrap();
    assert_eq!(parsed, sig);
    assert_eq!(parsed.address(), k1.address().unwrap());

    // the secp256k1 key of the same secret
    let k2 = PrivateKey::new(SignatureScheme::Secp256k1, secret);
    let tx_sig = "AdF5r9uq1AygqXu+WrGoe+fSVU2ld1F3lxTAcj9Uh38lR9j6trumZ7VPvIuzsnIlDqeiPKzo98KSVXy+AVraiKsCHRUjB8a3Kw7QQYsOcM2A5/UpW42G9XItP1IT+9I5TzY=";
    let msg_sig = "AViWuVdzTX9lJ2DBIPd4YR2bqTHC07AC9NZ1vbA1k/YeeSCuH6Kd1g3izZB332JgLP7GxjppPmWk4GwNlvbH0vICHRUjB8a3Kw7QQYsOcM2A5/UpW42G9XItP1IT+9I5TzY=";
    let parsed: Signature = tx_sig.parse().unwrap();
    assert_eq!(parsed.scheme(), SignatureScheme::Secp256k1);
    assert_eq!(parsed.to_bytes().len(), 98);
    #[cfg(feature = "secp256k1")]
    {
        assert_eq!(k2.sign_transaction(&data).unwrap().to_string(), tx_sig);
        assert_eq!(
            k2.sign_personal_message(&data).unwrap().to_string(),
            msg_sig
        );
        assert!(parsed.verify_transaction(&data));
        assert!(!parsed.verify_personal_message(&data));
    }
    #[cfg(not(feature = "secp256k1"))]
    {
        assert_eq!(k2.sign_transaction(&data), Err(Error::UnsupportedKeyType));
        assert!(!parsed.verify_transaction(&data));
        let _ = msg_sig;
    }

    // malformed serialized signatures
    let bytes = sig.to_bytes();
    assert_eq!(
        Signature::from_bytes(&bytes[..96]),
        Err(Error::InvalidLength)
    );
    let mut multisig = [0u8; 97];
    multisig[0] = 3;
    assert_eq!(
        Signature::from_bytes(&multisig),
        Err(Error::UnsupportedKeyType)
    );
}

#[test]
fn digests() {
    let d: Digest = "8D29Wu7HYoP7VQZQcdRezFnV7mFL9dZGm69AKJ4KPq98"
        .parse()
        .unwrap();
    assert_eq!(
        d.to_string(),
        "8D29Wu7HYoP7VQZQcdRezFnV7mFL9dZGm69AKJ4KPq98"
    );
    // 31 bytes
    assert!("1111111111111111111111111111111".parse::<Digest>().is_err());
    let mut small = [0u8; 10];
    assert_eq!(d.encode_to_slice(&mut small), Err(Error::BufferTooSmall));
}

#[cfg(feature = "alloc")]
mod transactions {
    use super::super::tx::*;
    use super::*;
    use crate::bcs::Bcs;

    /// sui-rust-sdk's PTB fixture: a programmable transaction with a
    /// shared object, a pure value, an owned object and a Move call with
    /// type arguments.
    const PTB: &str = "AAADAQFEBbUNeR/TNGdU6Bcaqra8LtJsLEbv3QM8FLMK5QesMyx96QEAAAAAAQAIVsakAAAAAAABALyyokbZ/8ynfWQer6UyP1DpeCnPU1NC7AyFNJSaTztnQF40BQAAAAAgffPXh5XuG6TWjHk6qC5w9k2a+41oTWfm0sC1FOYRqsEBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAN7pB2Nsb2JfdjIMY2FuY2VsX29yZGVyAgcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgNzdWkDU1VJAAddSzAlBmRcN/8TO5jEtQpa4UhBZZc41tcz1Z0NIXqTvwRjb2luBENPSU4AAwEAAAEBAAECAPgh00g/x3Jeuvqlo9Ejc9SZAb384UhPIZ2qcGajDfd9ASXQjpFOD6mfycbzwD1wc+IOkCXQ8rHQo/Vi5SDOGMR/Jl40BQAAAAAgV7P1E0IMKon5uI82R/0arWLt+dc1ng/4VwKDqpTCxHT4IdNIP8dyXrr6paPRI3PUmQG9/OFITyGdqnBmow33fe4CAAAAAAAAAMqaOwAAAAAA";

    fn round_trip(b64: &str) -> TransactionData {
        let bytes = crate::base64::decode(b64.trim()).unwrap();
        let tx = TransactionData::from_bcs(&bytes).unwrap();
        assert_eq!(tx.to_bcs(), bytes);
        assert_eq!(tx.to_base64(), b64.trim());
        // any byte more, or less, is refused
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(TransactionData::from_bcs(&longer), Err(Error::TrailingData));
        assert!(TransactionData::from_bcs(&bytes[..bytes.len() - 1]).is_err());
        tx
    }

    #[test]
    fn sdk_fixtures() {
        let tx = round_trip(PTB);
        assert_eq!(tx.kind.inputs.len(), 3);
        assert!(matches!(
            tx.kind.inputs[0],
            Input::SharedObject {
                mutability: SharedObjectMutability::Mutable,
                ..
            }
        ));
        let Command::MoveCall(call) = &tx.kind.commands[0] else {
            panic!("move call")
        };
        assert_eq!(call.module, "clob_v2");
        assert_eq!(call.function, "cancel_order");
        assert_eq!(
            call.type_arguments[0].to_string(),
            "0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI"
        );
        let tx = round_trip(include_str!("testdata/wormhole-pyth-transaction"));
        assert_eq!(tx.kind.inputs.len(), 11);
    }

    #[test]
    fn mainnet_transfer() {
        // 8D29Wu7HYoP7VQZQcdRezFnV7mFL9dZGm69AKJ4KPq98: SplitCoins and
        // 0x2::coin::transfer calls, signed with ed25519
        let tx = round_trip(
            "AAAHAQCoyrzCDaHBVWemoST7O2iEALxfl2MJHxQZ4yqUIwecIIO4tCMAAAAAIIXSKFe84m/93c8RIfIpALLITpHq8P5zPnZjtHz1ao0iAAighgEAAAAAAAAIMF0EAAAAAAAACAA1DAAAAAAAACAmedEKmf3jTvV78o4izBHHi/LZ6DU1MJkt81shYM9LmgAgZEb+zzUaWlCwcUxQheGr+0zfX7MrAAaiTixRZH3Jv5oAIGiMnPA3fwvzPZ/3ALlHRixZAh3jD1hm7rgv65+Js9HPBAIBAAADAQEAAQIAAQMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACBGNvaW4IdHJhbnNmZXIBB4ff4SSKHcTORzvZyyk31mzcbDD+5j8/4Nu1XHoJ013sAnVwAlVQAAIDAAAAAAEEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgRjb2luCHRyYW5zZmVyAQeH3+Ekih3Ezkc72cspN9Zs3Gww/uY/P+DbtVx6CdNd7AJ1cAJVUAACAwAAAQABBQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIEY29pbgh0cmFuc2ZlcgEHh9/hJIodxM5HO9nLKTfWbNxsMP7mPz/g27VcegnTXewCdXACVVAAAgMAAAIAAQYA/rKlLprV8mhamWtEVnqKx7qZhYi2tcIFTv3d9l97oLEBmwG5rvXdhc6ufhXvr7LeIiir1YZM3s8C0jtSfXGh+5yDuLQjAAAAACBMDdrkz4La+jmX6EtTYq6GzLZz/WzA3jH2GN+HLOVRxP6ypS6a1fJoWplrRFZ6ise6mYWItrXCBU793fZfe6CxIQIAAAAAAAAAypo7AAAAAAA=",
        );
        assert_eq!(
            tx.digest().to_string(),
            "8D29Wu7HYoP7VQZQcdRezFnV7mFL9dZGm69AKJ4KPq98"
        );
        let sender: Address = "0xfeb2a52e9ad5f2685a996b44567a8ac7ba998588b6b5c2054efdddf65f7ba0b1"
            .parse()
            .unwrap();
        assert_eq!(tx.sender, sender);
        assert_eq!(tx.gas_data.owner, sender);
        assert!(matches!(tx.kind.commands[0], Command::SplitCoins { .. }));
        let sig: Signature = "ALTZ5BnsaGo3eCwUXpYu5Ahz+qWUDr3hB0BAvRH74hodjjIqvmkRGtkmBNYpJk19rybogUY6yEBWWjlYA1xg8Q9aVi/OFS2B5affIM7DPHnPR40gmDC2XKLbxJRZtIS/Ew==".parse().unwrap();
        assert_eq!(sig.scheme(), SignatureScheme::Ed25519);
        assert_eq!(sig.address(), sender);
        assert!(sig.verify_transaction(&tx.to_bcs()));
        assert!(sig.verify_digest(&tx.signing_digest()));
    }

    #[test]
    fn mainnet_sponsored_valid_during() {
        // 4CB7XjdCP9jK77A8JqbNy5GUre8SkjHi7uuNNNpvmnsM: shared objects, gas
        // paid from an address balance (no gas coin), a ValidDuring
        // expiration, and a sender and a sponsor signature
        let tx = round_trip(
            "AAAGAQFp8YLI0s8+Eo/mBzJC6a1ir1fnHKMGlke0ljmc8wrg2xdnpTkAAAAAAQEBfOnmzoM0sSq/sAWL1wdoyTiYqKRiHCsxa4i19R3Amb26uZw/AAAAAAABAdoL16YBgu/WYrcODemSGLvStsS76d4jwLtah+xSs3w33kV5OQAAAAAAAQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABgEAAAAAAAAAAAAIiAcAAAAAAAAAIQJZbm4DAAAAACCsGedUAQAAWG5uAwAAAAC/tdhNq/7//wEA5UdXQz1mODW9qFz8icbES8jZUulBr/pa5Xu6C6oibBsOY2xlYXJpbmdfaG91c2UXdHJ5X2NhbmNlbF9zdGFsZV9vcmRlcnMCB9ujRnLjDLBlsfk+OrVTGHaP1v72bBWULJ98uEbi+QDnBHVzZGMEVVNEQwAHGmgj7VuFPcmbOFdngjBpwl4TSYnopKSzyPE6GEJx94YJYWZ0ZXJtYXRoCUFGVEVSTUFUSAAGAQAAAQEAAQIAAQQAAQUAAQMAREC+aQ1Swx5x3DjX9aS3+P6YGHZYCYEB+yONOXRUgv4AAAA33jNoCY67tbxoCCgwBPR0ajThbTLhcflADNWM3WlkAAAAAAAAAPv2BwAAAAAAAgE7BQAAAAAAAAE8BQAAAAAAAAAAIDWDSorBfKSPsUrI+ZwXyYdH6V3QcpSuQaRrOCJGpEmbo5zNeg==",
        );
        assert_eq!(
            tx.digest().to_string(),
            "4CB7XjdCP9jK77A8JqbNy5GUre8SkjHi7uuNNNpvmnsM"
        );
        assert!(tx.gas_data.payment.is_empty());
        assert!(matches!(
            tx.expiration,
            TransactionExpiration::ValidDuring(_)
        ));
        assert_ne!(tx.sender, tx.gas_data.owner);
        let bytes = tx.to_bcs();
        let sigs = [
            "AGkoD4vPdT1j2xllguieSqdqCLi4aavmAlYd2xfLltewMy7mn1yvxygWAuKN8fupc5ccvjPCdGp4E1VbU28ZYAKHLmh44SNIc3XSlP/dwgD9Sam2QAp2s0ub9vvgOtikOw==",
            "AKQhkVLVLai996WiFBTOaSmrW42n34D/J2lEaQGTgCKZ0M0FM0GIHkCk2owYKNhgdTwF5ss/t2DbL/aguUpmyQOp3/hCFqAWKPmgykEteBskrNaomRwGWa/0oQr97DJGiw==",
        ]
        .map(|s| s.parse::<Signature>().unwrap());
        assert!(sigs.iter().all(|s| s.verify_transaction(&bytes)));
        assert_eq!(sigs[0].address(), tx.sender);
        assert_eq!(sigs[1].address(), tx.gas_data.owner);
    }

    #[test]
    fn build_and_sign() {
        let key = PrivateKey::ed25519([3; 32]);
        let sender = key.address().unwrap();
        let recipient = Address::from_u8(0xb);
        let mut ptb = ProgrammableTransaction::transfer_sui(recipient, 1_000);
        assert_eq!(ptb.inputs[0], Input::Pure(1_000u64.to_bcs()));
        assert_eq!(ptb.inputs[1], Input::Pure(recipient.0.to_vec()));
        assert_eq!(
            ptb.commands[1],
            Command::TransferObjects {
                objects: vec![Argument::NestedResult(0, 0)],
                address: Argument::Input(1),
            }
        );
        let call = MoveCall::new(
            Address::from_u8(2),
            "coin",
            "zero",
            vec!["0x2::sui::SUI".parse().unwrap()],
            vec![],
        )
        .unwrap();
        ptb.command(Command::MoveCall(call));
        assert!(MoveCall::new(Address::ZERO, "a-b", "f", vec![], vec![]).is_err());
        let gas = ObjectRef::new(Address::from_u8(5), 7, Digest([1; 32]));
        let mut tx =
            TransactionData::new(sender, ptb, GasData::new(vec![gas], sender, 750, 10_000));
        tx.expiration = TransactionExpiration::Validity {
            window: ValidityWindow::new(Some(42), Some(43), Digest([7; 32]), 0xc0ffee),
            allowed_proposers: Some((42, vec![0, 2, 5])),
        };
        let bytes = tx.to_bcs();
        let back = TransactionData::from_bcs(&bytes).unwrap();
        assert_eq!(back, tx);
        let sig = tx.sign(&key).unwrap();
        assert!(sig.verify_transaction(&bytes));
        assert_eq!(sig.address(), sender);
        assert_eq!(tx.digest(), transaction_digest(&bytes));

        // an empty proposer set is refused, as on chain
        tx.expiration = TransactionExpiration::Validity {
            window: ValidityWindow::new(None, None, Digest([7; 32]), 0),
            allowed_proposers: Some((42, vec![])),
        };
        assert_eq!(
            TransactionData::from_bcs(&tx.to_bcs()),
            Err(Error::InvalidData)
        );
        // a system transaction kind
        let mut system = bytes.clone();
        system[1] = 1;
        assert_eq!(
            TransactionData::from_bcs(&system),
            Err(Error::UnsupportedTxType)
        );
        let objs = ProgrammableTransaction::transfer_objects(&[gas], recipient);
        assert_eq!(objs.inputs.len(), 2);
    }
}
