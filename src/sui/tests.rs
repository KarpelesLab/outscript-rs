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
//! - The same SDK's `multisig.test.ts`, `multisig.publickey.test.ts`,
//!   `secp256r1-keypair.test.ts`, `fixtures/zklogin-signature.ts` and
//!   `zklogin/address.test.ts`: multisig addresses and signatures (with a
//!   zkLogin member), secp256r1 keys and signatures, zkLogin addresses;
//!   and sui-rust-sdk's `crates/sui-crypto/src/passkey.rs` fixture.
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
        tx.validate().unwrap();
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
    fn sui_rejects_aptos_only_move_types() {
        // MakeMoveVec(Some(vector<u256>), []) is 05 01 06 0a 00.
        assert!(Command::from_bcs(&[5, 1, 6, 10, 0]).is_ok());
        for tag in ["i8", "vector<i64>", "0x2::coin::Coin<i128>", "|u8|(u64)"] {
            let tag: TypeTag = tag.parse().unwrap();
            let call = MoveCall::new(Address::from_u8(2), "m", "f", vec![tag.clone()], vec![]);
            assert_eq!(call, Err(Error::UnsupportedField));
            let input = Input::FundsWithdrawal {
                amount: 42,
                coin_type: tag.clone(),
                source: WithdrawFrom::Sender,
            };
            assert_eq!(
                Input::from_bcs(&input.to_bcs()),
                Err(Error::UnsupportedField)
            );
            let mut tx = TransactionData::from_base64(PTB).unwrap();
            tx.kind.command(Command::MakeMoveVec {
                type_tag: Some(tag),
                elements: vec![],
            });
            assert_eq!(tx.validate(), Err(Error::UnsupportedField));
            assert_eq!(
                TransactionData::from_bcs(&tx.to_bcs()),
                Err(Error::UnsupportedField)
            );
        }
    }

    #[test]
    fn checked_builders_bound_indices_before_assembly() {
        let recipient = Address::from_u8(7);
        let object = ObjectRef::new(Address::from_u8(5), 42, Digest([8; 32]));
        assert_eq!(
            ProgrammableTransaction::try_pay_sui(&[]),
            Err(Error::InvalidData)
        );
        assert_eq!(
            ProgrammableTransaction::try_transfer_objects(&[], recipient),
            Err(Error::InvalidData)
        );
        assert_eq!(
            ProgrammableTransaction::try_pay_sui(&vec![(recipient, 1); 32769]),
            Err(Error::TooLarge)
        );
        assert_eq!(
            ProgrammableTransaction::try_transfer_objects(&vec![object; 65536], recipient),
            Err(Error::TooLarge)
        );
        assert_eq!(
            ProgrammableTransaction::try_transfer_objects(&[object], recipient).unwrap(),
            ProgrammableTransaction::transfer_objects(&[object], recipient)
        );
        let mut ptb = ProgrammableTransaction::new();
        let input = Input::Pure(vec![]);
        ptb.inputs.resize(65535, input.clone());
        assert_eq!(ptb.try_input(input.clone()), Ok(Argument::Input(u16::MAX)));
        assert_eq!(ptb.try_input(input), Err(Error::TooLarge));
        assert_eq!(ptb.try_pure(&1u64), Err(Error::TooLarge));
        assert_eq!(ptb.inputs.len(), 65536);
        drop(ptb);
        let mut ptb = ProgrammableTransaction::new();
        let command = Command::MakeMoveVec {
            type_tag: Some(TypeTag::U8),
            elements: vec![],
        };
        ptb.commands.resize(65535, command.clone());
        assert_eq!(
            ptb.try_command(command.clone()),
            Ok(Argument::Result(u16::MAX))
        );
        assert_eq!(ptb.try_command(command), Err(Error::TooLarge));
        assert_eq!(ptb.commands.len(), 65536);
    }

    #[test]
    fn payments_round_trip_across_bcs_length_boundaries() {
        let key = PrivateKey::ed25519([9; 32]);
        let sender = key.address().unwrap();
        for n in [1, 2, 63, 64, 127, 128] {
            let payments: Vec<_> = (0..n)
                .map(|i| (Address::from_u8(i), u64::from(i) + 1))
                .collect();
            let ptb = ProgrammableTransaction::try_pay_sui(&payments).unwrap();
            let gas = ObjectRef::new(Address::from_u8(5), 42, Digest([8; 32]));
            let tx = TransactionData::new(
                sender,
                ptb,
                GasData::new(vec![gas], sender, 1000, 5_000_000),
            );
            let sig = tx.sign(&key).unwrap();
            let decoded = TransactionData::from_base64(&tx.to_base64()).unwrap();
            assert_eq!(decoded, tx);
            assert_eq!(decoded.kind.inputs.len(), usize::from(n) * 2);
            assert!(sig.verify_transaction(&decoded.to_bcs()));
        }
    }

    #[test]
    fn reject_invalid_references_and_proposers_before_signing() {
        let mut tx = TransactionData::from_base64(PTB).unwrap();
        let key = PrivateKey::ed25519([7; 32]);
        for indices in [vec![], vec![1, 1], vec![1, 3, 2]] {
            tx.expiration = TransactionExpiration::Validity {
                window: ValidityWindow::new(None, None, Digest([0; 32]), 0),
                allowed_proposers: Some((1, indices)),
            };
            assert_eq!(tx.sign(&key), Err(Error::InvalidData));
            assert_eq!(
                TransactionData::from_bcs(&tx.to_bcs()),
                Err(Error::InvalidData)
            );
        }
        tx.expiration = TransactionExpiration::None;
        tx.kind = ProgrammableTransaction::pay_sui(&[]);
        assert_eq!(tx.sign(&key), Err(Error::InvalidData));
        tx.kind = ProgrammableTransaction::pay_sui(&[(Address::ZERO, 1), (Address::from_u8(2), 2)]);
        for invalid in [
            Argument::Input(4),
            Argument::Result(0), // split returned two coins
            Argument::NestedResult(0, 2),
            Argument::Result(1),          // transfer returned no value
            Argument::Result(2),          // self reference
            Argument::NestedResult(3, 0), // forward reference
        ] {
            let Command::TransferObjects { objects, .. } = &mut tx.kind.commands[2] else {
                unreachable!()
            };
            objects[0] = invalid;
            assert_eq!(tx.sign(&key), Err(Error::IndexOutOfRange));
        }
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

#[test]
fn secp256r1_keys() {
    // secp256r1-keypair.test.ts: VALID_SECP256R1_SECRET_KEY, its public key
    // and the signature of "Hello, world!" (ECDSA over its SHA-256)
    let secret = hex32("42258dcda14cf111c602b8971b8cc843e91e46ca905151c02744a6b017e69316");
    let k3 = PrivateKey::new(SignatureScheme::Secp256r1, secret);
    let pk = k3.public_key().unwrap();
    assert_eq!(
        pk.as_bytes(),
        [
            2, 39, 50, 43, 58, 137, 26, 10, 40, 13, 107, 193, 251, 44, 187, 35, 210, 143, 84, 144,
            111, 214, 64, 127, 95, 116, 31, 109, 239, 87, 98, 96, 154
        ]
    );
    assert_eq!(
        hex::encode(p256::sign(&secret, b"Hello, world!").unwrap()),
        "26d84720652d8bc4ddd1986434a10b3b7b69f0e35a17c6a5987e6d1cba69652f4384a342487642df5e44592d304bea0ceb0fae2e347fa3cec5ce1a8144cfbbb2"
    );
    // both points of an x decompress back
    let full = p256::decompress(pk.as_bytes()).unwrap();
    assert_eq!(full[0], 4);
    let mut other = [0u8; 33];
    other.copy_from_slice(pk.as_bytes());
    other[0] ^= 1;
    let other_full = p256::decompress(&other).unwrap();
    assert_eq!(other_full[1..33], full[1..33]);
    assert_ne!(other_full[33..], full[33..]);
    // x = 0 is no point's abscissa... nor is p
    let mut bad = [0xffu8; 33];
    bad[0] = 2;
    assert_eq!(p256::decompress(&bad), Err(Error::InvalidKey));

    let data = [0u8, 0, 0, 5, 72, 101, 108, 108, 111];
    let sig = k3.sign_transaction(&data).unwrap();
    assert!(sig.verify_transaction(&data));
    assert!(!sig.verify_personal_message(&data));
    assert_eq!(sig.address(), k3.address().unwrap());
    // a high s does not verify
    let n_minus = |s: &[u8]| {
        // n - s, for the P-256 order n
        let n = hex32("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let v = i16::from(n[i]) - i16::from(s[i]) - borrow;
            borrow = i16::from(v < 0);
            out[i] = (v + 256 * borrow) as u8;
        }
        out
    };
    let mut high = *sig.signature();
    let flipped = n_minus(&high[32..]);
    high[32..].copy_from_slice(&flipped);
    let high = Signature::new(SignatureScheme::Secp256r1, high, pk.as_bytes()).unwrap();
    assert!(!high.verify_transaction(&data));
}

#[cfg(feature = "secp256k1")]
#[test]
fn secp256k1_hello_world() {
    // secp256k1-keypair.test.ts: the signature of "Hello, world!"
    let k = crate::crypto::secp256k1::SecpPrivateKey::from_bytes(&hex32(
        "3b940b5586823dfd02ae3b461bb4336b5ecbaefd6627aa922efc048fec0c881c",
    ))
    .unwrap();
    let (r, s, _) = k.sign_recoverable(&crate::hash::sha256_once(b"Hello, world!"));
    assert_eq!(
        hex::encode([r, s].concat()),
        "25d450f191f6d844bf5760c5c7b94bc67acc88be76398129d7f43abdef32dc7f7f1a65b7d65991347650f3dd3fa3b3a7f9892a0608521cbcf811ded433b31f8b"
    );
}

#[cfg(all(feature = "bip39", feature = "bip32"))]
#[test]
fn ecdsa_mnemonic_derivation() {
    // secp256k1-keypair.test.ts and secp256r1-keypair.test.ts TEST_CASES
    let cases = [
        (
            SignatureScheme::Secp256k1,
            "film crazy soon outside stand loop subway crumble thrive popular green nuclear struggle pistol arm wife phrase warfare march wheat nephew ask sunny firm",
            "suiprivkey1qyqr6yvxdqkh32ep4pk9caqvphmk9epn6rhkczcrhaeermsyvwsg783y9am",
            "0x9e8f732575cc5386f8df3c784cd3ed1b53ce538da79926b2ad54dcc1197d2532",
        ),
        (
            SignatureScheme::Secp256k1,
            "require decline left thought grid priority false tiny gasp angle royal system attack beef setup reward aunt skill wasp tray vital bounce inflict level",
            "suiprivkey1q8hexn5m2u36tx39ln5e22hfseadknp7d2qlkhe30ejy7fc6am5aqkqpqsj",
            "0x9fd5a804ed6b46d36949ff7434247f0fd594673973ece24aede6b86a7b5dae01",
        ),
        (
            SignatureScheme::Secp256k1,
            "organ crash swim stick traffic remember army arctic mesh slice swear summer police vast chaos cradle squirrel hood useless evidence pet hub soap lake",
            "suiprivkey1qxx6yf53jgxvsmccst8cuwnj0rx4k4uzvn9aalvag7ns0xf0g8j2x246jst",
            "0x60287d7c38dee783c2ab1077216124011774be6b0764d62bd05f32c88979d5c5",
        ),
        (
            SignatureScheme::Secp256r1,
            "act wing dilemma glory episode region allow mad tourist humble muffin oblige",
            "suiprivkey1qgj6vet4rstf2p00j860xctkg4fyqqq5hxgu4mm0eg60fq787ujnqs5wc8q",
            "0x4a822457f1970468d38dae8e63fb60eefdaa497d74d781f581ea2d137ec36f3a",
        ),
        (
            SignatureScheme::Secp256r1,
            "flag rebel cabbage captain minimum purpose long already valley horn enrich salt",
            "suiprivkey1qgmgr6dza8slgxn0rcxcy47xeas9l565cc5q440ngdzr575rc2356gzlq7a",
            "0xcd43ecb9dd32249ff5748f5e4d51855b01c9b1b8bbe7f8638bb8ab4cb463b920",
        ),
        (
            SignatureScheme::Secp256r1,
            "area renew bar language pudding trial small host remind supreme cabbage era",
            "suiprivkey1qt2gsye4dyn0lxey0ht6d5f2ada7ew9044a49y2f3mymy2uf0hr55jmfze3",
            "0x0d9047b7e7b698cc09c955ea97b0c68c2be7fb3aebeb59edcc84b1fb87e0f28e",
        ),
    ];
    for (scheme, mnemonic, privkey, address) in cases {
        let seed = crate::bip39::mnemonic_to_seed(mnemonic, "");
        let key = derive_ecdsa_key(&*seed, scheme, 0).unwrap();
        assert_eq!(key.to_string(), privkey);
        assert_eq!(key.address().unwrap().to_string(), address);
        let parsed: PrivateKey = privkey.parse().unwrap();
        assert_eq!(parsed.address().unwrap().to_string(), address);
    }
    assert_eq!(
        ecdsa_derivation_path(SignatureScheme::Ed25519, 0),
        Err(Error::UnsupportedKeyType)
    );
}

#[cfg(feature = "alloc")]
mod multisigs {
    use super::super::multisig::*;
    use super::*;
    use crate::bcs::Bcs;

    const ZKLOGIN_SIGNATURE: &str = "BQNNMTczMTgwODkxMjU5NTI0MjE3MzYzNDIyNjM3MTc5MzI3MTk0Mzc3MTc4NDQyODI0MTAxODc5NTc5ODQ3NTE5Mzk5NDI4OTgyNTEyNTBNMTEzNzM5NjY2NDU0NjkxMjI1ODIwNzQwODIyOTU5ODUzODgyNTg4NDA2ODE2MTgyNjg1OTM5NzY2OTczMjU4OTIyODA5MTU2ODEyMDcBMQMCTDU5Mzk4NzExNDczNDg4MzQ5OTczNjE3MjAxMjIyMzg5ODAxNzcxNTIzMDMyNzQzMTEwNDcyNDk5MDU5NDIzODQ5MTU3Njg2OTA4OTVMNDUzMzU2ODI3MTEzNDc4NTI3ODczMTIzNDU3MDM2MTQ4MjY1MTk5Njc0MDc5MTg4ODI4NTg2NDk2Njg4NDAzMjcxNzA0OTgxMTcwOAJNMTA1NjQzODcyODUwNzE1NTU0Njk3NTM5OTA2NjE0MTA4NDAxMTg2MzU5MjU0NjY1OTcwMzcwMTgwNTg3NzAwNDEzNDc1MTg0NjEzNjhNMTI1OTczMjM1NDcyNzc1NzkxNDQ2OTg0OTYzNzIyNDI2MTUzNjgwODU4MDEzMTMzNDMxNTU3MzU1MTEzMzAwMDM4ODQ3Njc5NTc4NTQCATEBMANNMTU3OTE1ODk0NzI1NTY4MjYyNjMyMzE2NDQ3Mjg4NzMzMzc2MjkwMTUyNjk5ODQ2OTk0MDQwNzM2MjM2MDMzNTI1Mzc2Nzg4MTMxNzFMNDU0Nzg2NjQ5OTI0ODg4MTQ0OTY3NjE2MTE1ODAyNDc0ODA2MDQ4NTM3MzI1MDAyOTQyMzkwNDExMzAxNzQyMjUzOTAzNzE2MjUyNwExMXdpYVhOeklqb2lhSFIwY0hNNkx5OXBaQzUwZDJsMFkyZ3VkSFl2YjJGMWRHZ3lJaXcCMmV5SmhiR2NpT2lKU1V6STFOaUlzSW5SNWNDSTZJa3BYVkNJc0ltdHBaQ0k2SWpFaWZRTTIwNzk0Nzg4NTU5NjIwNjY5NTk2MjA2NDU3MDIyOTY2MTc2OTg2Njg4NzI3ODc2MTI4MjIzNjI4MTEzOTE2MzgwOTI3NTAyNzM3OTExCgAAAAAAAABhABHpkQ5JvxqbqCKtqh9M0U5c3o3l62B6ALVOxMq6nsc0y3JlY8Gf1ZoPA976dom6y3JGBUTsry6axfqHcVrtRAy5xu4WMO8+cRFEpkjbBruyKE9ydM++5T/87lA8waSSAA==";

    fn twitch(seed: &str) -> MultisigMemberPublicKey {
        MultisigMemberPublicKey::ZkLogin(
            ZkLoginPublicIdentifier::new(
                "https://id.twitch.tv/oauth2",
                &decimal_to_be32(seed).unwrap(),
            )
            .unwrap(),
        )
    }

    #[test]
    fn multisig_publickey_vectors() {
        // multisig.publickey.test.ts: an ed25519, a secp256k1 and a
        // secp256r1 key, weights 1, 2, 3, threshold 3
        let secret = hex32("3b940b5586823dfd02ae3b461bb4336b5ecbaefd6627aa922efc048fec0c881c");
        let k1 = PrivateKey::ed25519(secret);
        let k3 = PrivateKey::new(
            SignatureScheme::Secp256r1,
            hex32("42258dcda14cf111c602b8971b8cc843e91e46ca905151c02744a6b017e69316"),
        );
        let pk2 = MultisigMemberPublicKey::Secp256k1(
            hex::decode("021d152307c6b72b0ed0418b0e70cd80e7f5295b8d86f5722d3f5213fbd2394f36")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let pk = MultisigPublicKey::new(
            vec![
                MultisigMember::from_key(&k1, 1).unwrap(),
                MultisigMember::new(pk2, 2),
                MultisigMember::from_key(&k3, 3).unwrap(),
            ],
            3,
        )
        .unwrap();
        assert_eq!(
            pk.address().to_string(),
            "0x8ee027fe556a3f6c0a23df64f090d2429fec0bb21f55594783476e81de2dec27"
        );
        let expected = "AwIANe9gJJmT5m1UvpV8Hj7nOyif76rS5Zgg1bi7VApts+KwtSc2Bg8WJ6LBfGnZKugrOqtQsk5d2Q+IMRLD4hYmBQFYlrlXc01/ZSdgwSD3eGEdm6kxwtOwAvTWdb2wNZP2Hnkgrh+indYN4s2Qd99iYCz+xsY6aT5lpOBsDZb2x9LyAwADAFriILSy9l6XfBLt5hV5/1FwtsIsAGFow3tefGGvAYCDAQECHRUjB8a3Kw7QQYsOcM2A5/UpW42G9XItP1IT+9I5TzYCAgInMis6iRoKKA1rwfssuyPSj1SQb9ZAf190H23vV2JgmgMDAA==";
        let parsed: GenericSignature = expected.parse().unwrap();
        assert_eq!(parsed.to_string(), expected);
        let GenericSignature::Multisig(m) = &parsed else {
            panic!("multisig")
        };
        assert_eq!(m.bitmap(), 3);
        assert_eq!(m.public_key(), &pk);
        assert_eq!(parsed.address().unwrap(), pk.address());
        let data = [0u8, 0, 0, 5, 72, 101, 108, 108, 111];
        #[cfg(feature = "secp256k1")]
        {
            // the personal-message signatures of k1 and k2: weight 3
            let k2 = PrivateKey::new(SignatureScheme::Secp256k1, secret);
            let s1 = k1.sign_personal_message(&data).unwrap();
            let s2 = k2.sign_personal_message(&data).unwrap();
            let combined = MultisigSignature::combine(&pk, &[s2.into(), s1.into()]).unwrap();
            assert_eq!(GenericSignature::Multisig(combined).to_string(), expected);
            parsed.verify_personal_message(&data).unwrap();
            assert_eq!(
                parsed.verify_transaction(&data),
                Err(Error::InvalidSignature)
            );
            // k1 alone (weight 1) is under the threshold
            let one = MultisigSignature::combine(&pk, &[s1.into()]).unwrap();
            assert_eq!(
                GenericSignature::Multisig(one).verify_personal_message(&data),
                Err(Error::InvalidSignature)
            );
            assert_eq!(
                MultisigSignature::combine(&pk, &[s1.into(), s1.into()]),
                Err(Error::DuplicateKey)
            );
        }
        // k3 alone (weight 3) reaches it
        let s3 = k3.sign_personal_message(&data).unwrap();
        let three =
            GenericSignature::Multisig(MultisigSignature::combine(&pk, &[s3.into()]).unwrap());
        three.verify_personal_message(&data).unwrap();
        let other = PrivateKey::ed25519([9; 32])
            .sign_personal_message(&data)
            .unwrap();
        assert_eq!(
            MultisigSignature::combine(&pk, &[other.into()]),
            Err(Error::KeyNotInvolved)
        );
        // invalid committees
        let m = |w: u8| MultisigMember::from_key(&k1, w).unwrap();
        assert!(MultisigPublicKey::new(vec![m(1)], 2).is_err());
        assert!(MultisigPublicKey::new(vec![m(0)], 0).is_err());
        assert!(MultisigPublicKey::new(vec![m(1), m(1)], 1).is_err());
        assert!(MultisigPublicKey::new(vec![], 1).is_err());
    }

    #[test]
    fn legacy_multisig() {
        // built with independent implementations run locally: pyroaring
        // 1.2.0 (CRoaring) for the roaring bitmaps, pyca/cryptography for
        // the ed25519 keys (seeds of ones, twos and threes) and signatures,
        // over the transaction bytes 0..40; the three keys weigh 1 each,
        // threshold 2; members 0 and 2 sign
        let tx: Vec<u8> = (0..40).collect();
        let sig = hex::decode("030200fbdb7aa0ca31201cdcc6f84e49a5d761242fc3bad2aaa6932d09f3243b9706ecc5ad57a65b1b3548d74bb09ede834f7c2282490b6dab0f07ced69302d1053804007abf6dff90c3851f3c191123efe99128723fe01da86b1045e71adc39e2886fd4d6312ba106d732dda9ec74b751d5f61e4ec310e37de538e19877c40e830d3a04143a30000001000000000001001000000000000200032c4149714934393130436647562f564c624c54793658584c4b5a776d2f485a5153472f4e306941473044323963012c414945356477366f6652646656714e555a734e4d66737a4c6a597152744f34336f6c33324431755079624f55012c414f314a4b4d596f30634c4736756b444f4a425a6c57457057536336584750354e6a624252685373687a6652010200").unwrap();
        let g = GenericSignature::from_bytes(&sig).unwrap();
        let GenericSignature::MultisigLegacy(m) = &g else {
            panic!("legacy")
        };
        assert_eq!(m.bitmap(), 0b101);
        assert_eq!(
            m.roaring_bitmap(),
            hex::decode("3a30000001000000000001001000000000000200").unwrap()
        );
        assert_eq!(g.to_bytes(), sig);
        // the same committee in the current format, and its address
        let keys: Vec<_> = (1..=3u8)
            .map(|i| MultisigMember::from_key(&PrivateKey::ed25519([i; 32]), 1).unwrap())
            .collect();
        let pk = MultisigPublicKey::new(keys, 2).unwrap();
        assert_eq!(m.public_key(), &pk);
        assert_eq!(g.address().unwrap(), pk.address());
        g.verify_transaction(&tx).unwrap();
        assert_eq!(g.verify_transaction(&tx[1..]), Err(Error::InvalidSignature));
        // converting both ways
        let current = m.to_multisig().unwrap();
        assert_eq!(MultisigLegacySignature::from_multisig(&current), *m);
        GenericSignature::Multisig(current)
            .verify_transaction(&tx)
            .unwrap();
        // all three sign, the bitmap in a run container (pyroaring's
        // `run_optimize` on 0..10 and on 1, 3..=8), the empty bitmap, and
        // a value out of range
        let sig = hex::decode("030300fbdb7aa0ca31201cdcc6f84e49a5d761242fc3bad2aaa6932d09f3243b9706ecc5ad57a65b1b3548d74bb09ede834f7c2282490b6dab0f07ced69302d105380400ee715f51b7f94379aeeceb3c50fc4570150063aba29ef1a7536ad811170d9c1dce1d3dbc172c4f2f3519a1e53a4c7a33c021b6b55aca4b7ac63c39064b78ab0c007abf6dff90c3851f3c191123efe99128723fe01da86b1045e71adc39e2886fd4d6312ba106d732dda9ec74b751d5f61e4ec310e37de538e19877c40e830d3a04163a300000010000000000020010000000000001000200032c4149714934393130436647562f564c624c54793658584c4b5a776d2f485a5153472f4e306941473044323963012c414945356477366f6652646656714e555a734e4d66737a4c6a597152744f34336f6c33324431755079624f55012c414f314a4b4d596f30634c4736756b444f4a425a6c57457057536336584750354e6a624252685373687a6652010200").unwrap();
        let g = GenericSignature::from_bytes(&sig).unwrap();
        g.verify_transaction(&tx).unwrap();
        assert_eq!(g.to_bytes(), sig);
        let roaring = |h: &str| super::super::multisig::roaring_to_bitmap(&hex::decode(h).unwrap());
        assert_eq!(roaring("3b3000000100000900010000000900"), Ok(0x3ff));
        assert_eq!(
            roaring("3b300000010000060002000100000003000500"),
            Ok(0b1_1111_1010)
        );
        assert_eq!(roaring("3a30000000000000"), Ok(0));
        assert_eq!(
            roaring("3a300000020000000000000001000000180000001a00000000007011"),
            Err(Error::InvalidData)
        );
        assert_eq!(roaring("3a3000"), Err(Error::InvalidData));
        // a repeated value, an unsorted array
        assert_eq!(
            roaring("3a30000001000000000001001000000000000000"),
            Err(Error::InvalidData)
        );
        assert_eq!(
            roaring("3a30000001000000000001001000000002000000"),
            Err(Error::InvalidData)
        );
    }

    #[test]
    fn multisig_with_zklogin() {
        // multisig.test.ts: zkLogin identifiers in a multisig
        let pk4 =
            twitch("20794788559620669596206457022966176986688727876128223628113916380927502737911");
        let pk5 =
            twitch("380704556853533152350240698167704405529973457670972223618755249929828551006");
        let pk = MultisigPublicKey::new(
            vec![
                MultisigMember::new(pk4.clone(), 1),
                MultisigMember::new(pk5, 1),
            ],
            1,
        )
        .unwrap();
        assert_eq!(
            pk.address().to_string(),
            "0x77a9fbf3c695d78dd83449a81a9e70aa79a77dbfd6fb72037bf09201c12052cd"
        );

        // an ed25519 key and the zkLogin one, 1 of 2; both sign
        let k6 = PrivateKey::ed25519(hex32(
            "7e39c3ebf8c4694473a408dd64fa89a0f52bdca8fa49775f13f2646951725669",
        ));
        let pk = MultisigPublicKey::new(
            vec![
                MultisigMember::from_key(&k6, 1).unwrap(),
                MultisigMember::new(pk4.clone(), 1),
            ],
            1,
        )
        .unwrap();
        assert_eq!(
            pk.address().to_string(),
            "0xb9c0780a3943cde13a2409bf1a6f06ae60b0dff2b2f373260cf627aa4f43a588"
        );
        let tx = crate::base64::decode("AAABACACAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgEBAQABAAC5wHgKOUPN4TokCb8abwauYLDf8rLzcyYM9ieqT0OliAGbB4FfBEl+LgXSLKw6oGFBCyCGjMYZFUxCocYb6ZAnFwEAAAAAAAAAIJZw7UpW1XHubORIOaY8d2+WyBNwoJ+FEAxlsa7h7JHrucB4CjlDzeE6JAm/Gm8GrmCw3/Ky83MmDPYnqk9DpYgBAAAAAAAAABAnAAAAAAAAAA==").unwrap();
        let s6 = k6.sign_transaction(&tx).unwrap();
        let zk: GenericSignature = ZKLOGIN_SIGNATURE.parse().unwrap();
        assert_eq!(zk.to_string(), ZKLOGIN_SIGNATURE);
        let GenericSignature::ZkLogin(z) = &zk else {
            panic!("zkLogin")
        };
        assert_eq!(z.iss().unwrap(), "https://id.twitch.tv/oauth2");
        assert_eq!(z.max_epoch, 10);
        assert_eq!(
            MultisigMemberPublicKey::ZkLogin(z.public_identifier().unwrap()),
            pk4
        );
        assert_eq!(zk.address().unwrap(), pk4.address());
        assert_eq!(
            z.ephemeral_signature().unwrap().scheme(),
            SignatureScheme::Ed25519
        );
        let combined = MultisigSignature::combine(&pk, &[s6.into(), zk.clone()]).unwrap();
        let combined = GenericSignature::Multisig(combined);
        let expected = "AwIAcAEsWrZtlsE3AdGUKJAPag8Tu6HPfMW7gEemeneO9fmNGiJP/rDZu/tL75lr8A22eFDx9K2G1DL4v8XlmuTtCgOaBwUDTTE3MzE4MDg5MTI1OTUyNDIxNzM2MzQyMjYzNzE3OTMyNzE5NDM3NzE3ODQ0MjgyNDEwMTg3OTU3OTg0NzUxOTM5OTQyODk4MjUxMjUwTTExMzczOTY2NjQ1NDY5MTIyNTgyMDc0MDgyMjk1OTg1Mzg4MjU4ODQwNjgxNjE4MjY4NTkzOTc2Njk3MzI1ODkyMjgwOTE1NjgxMjA3ATEDAkw1OTM5ODcxMTQ3MzQ4ODM0OTk3MzYxNzIwMTIyMjM4OTgwMTc3MTUyMzAzMjc0MzExMDQ3MjQ5OTA1OTQyMzg0OTE1NzY4NjkwODk1TDQ1MzM1NjgyNzExMzQ3ODUyNzg3MzEyMzQ1NzAzNjE0ODI2NTE5OTY3NDA3OTE4ODgyODU4NjQ5NjY4ODQwMzI3MTcwNDk4MTE3MDgCTTEwNTY0Mzg3Mjg1MDcxNTU1NDY5NzUzOTkwNjYxNDEwODQwMTE4NjM1OTI1NDY2NTk3MDM3MDE4MDU4NzcwMDQxMzQ3NTE4NDYxMzY4TTEyNTk3MzIzNTQ3Mjc3NTc5MTQ0Njk4NDk2MzcyMjQyNjE1MzY4MDg1ODAxMzEzMzQzMTU1NzM1NTExMzMwMDAzODg0NzY3OTU3ODU0AgExATADTTE1NzkxNTg5NDcyNTU2ODI2MjYzMjMxNjQ0NzI4ODczMzM3NjI5MDE1MjY5OTg0Njk5NDA0MDczNjIzNjAzMzUyNTM3Njc4ODEzMTcxTDQ1NDc4NjY0OTkyNDg4ODE0NDk2NzYxNjExNTgwMjQ3NDgwNjA0ODUzNzMyNTAwMjk0MjM5MDQxMTMwMTc0MjI1MzkwMzcxNjI1MjcBMTF3aWFYTnpJam9pYUhSMGNITTZMeTlwWkM1MGQybDBZMmd1ZEhZdmIyRjFkR2d5SWl3AjJleUpoYkdjaU9pSlNVekkxTmlJc0luUjVjQ0k2SWtwWFZDSXNJbXRwWkNJNklqRWlmUU0yMDc5NDc4ODU1OTYyMDY2OTU5NjIwNjQ1NzAyMjk2NjE3Njk4NjY4ODcyNzg3NjEyODIyMzYyODExMzkxNjM4MDkyNzUwMjczNzkxMQoAAAAAAAAAYQAR6ZEOSb8am6giraofTNFOXN6N5etgegC1TsTKup7HNMtyZWPBn9WaDwPe+naJustyRgVE7K8umsX6h3Fa7UQMucbuFjDvPnERRKZI2wa7sihPcnTPvuU//O5QPMGkkgADAAIADX2rNYyNrapO+gBJp1sHQ2VVsQo2ghm7aA9wVxNJ13UBAzwbaHR0cHM6Ly9pZC50d2l0Y2gudHYvb2F1dGgyLflu6Eag/zG3tLd5CtZRYx9p1t34RovVSn/+uHFiYfcBAQA=";
        assert_eq!(combined.to_string(), expected);
        assert_eq!(expected.parse::<GenericSignature>().unwrap(), combined);
        // the zkLogin member's proof needs the provider's key
        assert_eq!(
            combined.verify_transaction(&tx),
            Err(Error::UnsupportedScheme)
        );
        // with Twitch's key `1` (fastcrypto-zkp's `zk_login_tests.rs`
        // `TWITCH_JWK_BYTES`, at a7e883038d2d92f0aacb49cff33f3cd140cd6e85),
        // the fixture's proof verifies under the development key
        {
            use crate::sui::zklogin::{RsaJwk, ZkLoginEnv};
            let jwk = RsaJwk::new(
                "https://id.twitch.tv/oauth2",
                "1",
                "RS256",
                "6lq9MQ-q6hcxr7kOUp-tHlHtdcDsVLwVIw13iXUCvuDOeCi0VSuxCCUY6UmMjy53dX00ih2E4Y4UvlrmmurK0eG26b-HMNNAvCGsVXHU3RcRhVoHDaOwHwU72j7bpHn9XbP3Q3jebX6KIfNbei2MiR0Wyb8RZHE-aZhRYO8_-k9G2GycTpvc-2GBsP8VHLUKKfAs2B6sW3q3ymU6M0L-cFXkZ9fHkn9ejs-sqZPhMJxtBPBxoUIUQFTgv4VXTSv914f_YkNw-EjuwbgwXMvpyr06EyfImxHoxsZkFYB-qBYHtaMxTnFsZBr6fn8Ha2JqT1hoP7Z5r5wxDu3GQhKkHw",
                "AQAB",
            )
            .unwrap();
            let jwks = [jwk];
            combined
                .verify_transaction_with_jwks(&tx, &jwks, ZkLoginEnv::Test)
                .unwrap();
            zk.verify_transaction_with_jwks(&tx, &jwks, ZkLoginEnv::Test)
                .unwrap();
            assert_eq!(
                zk.verify_transaction_with_jwks(&tx, &jwks, ZkLoginEnv::Prod),
                Err(Error::InvalidSignature)
            );
            assert_eq!(
                combined.verify_transaction_with_jwks(&tx[1..], &jwks, ZkLoginEnv::Test),
                Err(Error::InvalidSignature)
            );
        }
        // the ed25519 member alone reaches the threshold
        let alone = MultisigSignature::combine(&pk, &[s6.into()]).unwrap();
        GenericSignature::Multisig(alone)
            .verify_transaction(&tx)
            .unwrap();
    }

    #[test]
    fn zklogin_addresses() {
        // zklogin/address.test.ts: the legacy form drops the seed's leading
        // zero bytes
        let google = |seed: &str| {
            ZkLoginPublicIdentifier::new(
                "https://accounts.google.com",
                &decimal_to_be32(seed).unwrap(),
            )
            .unwrap()
        };
        let id =
            google("13322897930163218532266430409510394316985274769125667290600321564259466511711");
        assert_eq!(
            id.legacy_address().to_string(),
            "0xf7badc2b245c7f74d7509a4aa357ecf80a29e7713fb4c44b0e7541ec43885ee1"
        );
        assert_eq!(id.address(), id.legacy_address());
        let id =
            google("380704556853533152350240698167704405529973457670972223618755249929828551006");
        assert_eq!(
            id.legacy_address().to_string(),
            "0xbd8b8ed42d90aebc71518385d8a899af14cef8b5a171c380434dd6f5bbfe7bf3"
        );
        assert_ne!(id.address(), id.legacy_address());
        assert_eq!(
            ZkLoginPublicIdentifier::from_bytes(id.as_bytes()).unwrap(),
            id
        );
        assert_eq!(id.iss(), "https://accounts.google.com");
        // 2^256 does not fit
        assert!(
            decimal_to_be32(
                "115792089237316195423570985008687907853269984665640564039457584007913129639936"
            )
            .is_err()
        );
        assert_eq!(
            decimal_to_be32(
                "115792089237316195423570985008687907853269984665640564039457584007913129639935"
            )
            .unwrap(),
            [0xff; 32]
        );
    }

    #[test]
    fn passkey_fixture() {
        // sui-rust-sdk crates/sui-crypto/src/passkey.rs
        // `transaction_signing_fixture`
        let tx = crate::base64::decode("AAAAACdZawPnpJRjmVcwDu6xrIumtq5NLO+6GHbs0iGdCoD7AQ0T0TolicYERdSvyCRjSSduDZLbSpBsZBoib+lF48EBcgAAAAAAAAAgpQr/Mudl9BdzyBdkbqTlqBw4/aJ21kAD/jpJKa05im4nWWsD56SUY5lXMA7usayLprauTSzvuhh27NIhnQqA++gDAAAAAAAAgIQeAAAAAAAA").unwrap();
        let sig_b64 = "BiVJlg3liA6MaHQ0Fw9kdmBbj+SuuaKGMseZXPO6gx2XYx0AAAAAhgF7InR5cGUiOiJ3ZWJhdXRobi5nZXQiLCJjaGFsbGVuZ2UiOiJXellBZmVvbHcweU15bEFheDRvbzNjVC1rdEVaM0xmenZXcURqakxKZVRvIiwib3JpZ2luIjoiaHR0cDovL2xvY2FsaG9zdDo1MTczIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfWICfOgpQ38QYao9Gj0/bqmWYNkuxvbuN3lz4uzFcXeVMEVivX41eC9H+tk+UnvUvKzThtf+uMLFzerU0zZLi8le4QJJsAUcyjsP/1UPAesax8UOC14M62FjAqtqaR46wR7jCg==";
        let sig: GenericSignature = sig_b64.parse().unwrap();
        assert_eq!(sig.to_string(), sig_b64);
        let GenericSignature::Passkey(p) = &sig else {
            panic!("passkey")
        };
        assert_eq!(p.challenge().unwrap(), transaction_signing_digest(&tx));
        sig.verify_transaction(&tx).unwrap();
        assert_eq!(
            sig.verify_personal_message(&tx),
            Err(Error::InvalidSignature)
        );
        // the transaction is the passkey account's own
        let data = super::super::tx::TransactionData::from_bcs(&tx).unwrap();
        assert_eq!(data.sender, sig.address().unwrap());
        // a tampered authenticator
        let mut bad = p.clone();
        bad.authenticator_data[0] ^= 1;
        assert_eq!(
            GenericSignature::Passkey(bad).verify_transaction(&tx),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn generic_signature_errors() {
        assert!("".parse::<GenericSignature>().is_err());
        assert_eq!(
            GenericSignature::from_bytes(&[4; 10]),
            Err(Error::UnsupportedKeyType)
        );
        assert_eq!(
            GenericSignature::from_bytes(&[7; 10]),
            Err(Error::InvalidLength)
        );
        let s = PrivateKey::ed25519([1; 32]).sign_transaction(&[1]).unwrap();
        let g = GenericSignature::from(s);
        assert_eq!(GenericSignature::from_bytes(&g.to_bytes()).unwrap(), g);
        g.verify_transaction(&[1]).unwrap();
        assert_eq!(g.verify_transaction(&[2]), Err(Error::InvalidSignature));
        // a multisig member with a trailing byte
        let pk = MultisigPublicKey::new(
            vec![MultisigMember::from_key(&PrivateKey::ed25519([1; 32]), 1).unwrap()],
            1,
        )
        .unwrap();
        let mut b = pk.to_bcs();
        b.push(0);
        assert_eq!(MultisigPublicKey::from_bcs(&b), Err(Error::TrailingData));
    }
}

/// Sui mainnet transactions fetched on 2026-12-13 from
/// `https://graphql.mainnet.sui.io/graphql` (`transaction(digest:)`:
/// digest, sender, `transactionBcs`, `signatures`), one signature each.
#[cfg(feature = "alloc")]
mod mainnet_signatures {
    use super::super::multisig::*;
    use super::super::tx::TransactionData;
    use super::*;
    use crate::bcs::Bcs;

    fn check(text: &str) -> (GenericSignature, Address) {
        let mut l = text.lines();
        let (digest, sender, tx, sig) = (
            l.next().unwrap(),
            l.next().unwrap(),
            l.next().unwrap(),
            l.next().unwrap(),
        );
        let data = TransactionData::from_base64(tx).unwrap();
        assert_eq!(data.to_base64(), tx);
        assert_eq!(data.digest().to_string(), digest);
        let sender: Address = sender.parse().unwrap();
        assert_eq!(data.sender, sender);
        let g: GenericSignature = sig.parse().unwrap();
        assert_eq!(g.to_string(), sig);
        (g, sender)
    }

    #[test]
    fn zklogin() {
        let (g, sender) = check(include_str!("testdata/mainnet-zklogin"));
        assert_eq!(g.address().unwrap(), sender);
        let GenericSignature::ZkLogin(z) = &g else {
            panic!("zkLogin")
        };
        assert!(z.iss().unwrap().starts_with("https://"));
        assert!(z.ephemeral_signature().is_ok());
        assert_eq!(g.verify_transaction(&[]), Err(Error::UnsupportedScheme));
    }

    #[test]
    fn mldsa65() {
        // the sender is not the key's own address (BLAKE2b-256 of 0x07 and
        // the key, sui-types' `From<&PublicKey> for SuiAddress` at
        // f372accfe1522f463d66a76d0bceb1cbcdb951a2): Sui accepts the
        // signature of one of the sender's address aliases
        // (`verify_sender_signed_data_message_signatures`)
        let text = include_str!("testdata/mainnet-mldsa65");
        let (g, sender) = check(text);
        assert!(matches!(g, GenericSignature::MlDsa65(_)));
        assert_ne!(g.address().unwrap(), sender);
        let tx = TransactionData::from_base64(text.lines().nth(2).unwrap())
            .unwrap()
            .to_bcs();
        g.verify_transaction(&tx).unwrap();
        assert_eq!(g.verify_transaction(&tx[1..]), Err(Error::InvalidSignature));
        let mut bad = g.to_bytes();
        bad[10] ^= 1;
        assert_eq!(
            GenericSignature::from_bytes(&bad)
                .unwrap()
                .verify_transaction(&tx),
            Err(Error::InvalidSignature)
        );
        // in a multisig, alone or with an ed25519 key
        let GenericSignature::MlDsa65(body) = &g else {
            unreachable!()
        };
        let member = MultisigMemberPublicKey::MlDsa65(body[3309..].to_vec());
        let k = PrivateKey::ed25519([7; 32]);
        let pk = MultisigPublicKey::new(
            vec![
                MultisigMember::new(member, 1),
                MultisigMember::from_key(&k, 1).unwrap(),
            ],
            2,
        )
        .unwrap();
        let s = k.sign_transaction(&tx).unwrap();
        let m = MultisigSignature::combine(&pk, &[g.clone(), s.into()]).unwrap();
        let m = GenericSignature::Multisig(m);
        m.verify_transaction(&tx).unwrap();
        assert_eq!(m.verify_transaction(&tx[1..]), Err(Error::InvalidSignature));
    }

    /// The signers' weight reaches the threshold.
    fn weight(pk: &MultisigPublicKey, bitmap: u16) {
        let w: u16 = (pk.members().iter().enumerate())
            .filter(|(i, _)| bitmap >> i & 1 == 1)
            .map(|(_, m)| u16::from(m.weight))
            .sum();
        assert!(w >= pk.threshold());
    }

    fn tampered(g: &GenericSignature, tx: &[u8]) {
        assert_eq!(g.verify_transaction(&tx[1..]), Err(Error::InvalidSignature));
        let mut other = tx.to_vec();
        *other.last_mut().unwrap() ^= 1;
        assert_eq!(g.verify_transaction(&other), Err(Error::InvalidSignature));
    }

    #[test]
    fn multisig() {
        // sent by a multisig account (checkpoint 339196377)
        let text = include_str!("testdata/mainnet-multisig");
        let (g, sender) = check(text);
        let GenericSignature::Multisig(m) = &g else {
            panic!("multisig")
        };
        assert_eq!(m.public_key().address(), sender);
        assert_eq!(g.address().unwrap(), sender);
        assert_eq!(m.signatures().len(), m.bitmap().count_ones() as usize);
        weight(m.public_key(), m.bitmap());
        let tx = TransactionData::from_base64(text.lines().nth(2).unwrap())
            .unwrap()
            .to_bcs();
        g.verify_transaction(&tx).unwrap();
        tampered(&g, &tx);
        // the legacy form of the same signature verifies too
        let legacy = MultisigLegacySignature::from_multisig(m);
        assert_eq!(legacy.to_multisig().unwrap(), *m);
        GenericSignature::MultisigLegacy(legacy)
            .verify_transaction(&tx)
            .unwrap();
    }

    #[test]
    fn multisig_legacy() {
        // a legacy multisig (roaring bitmap, base64 member keys) of
        // checkpoint 1587117
        let text = include_str!("testdata/mainnet-multisig-legacy");
        let (g, sender) = check(text);
        let GenericSignature::MultisigLegacy(l) = &g else {
            panic!("legacy multisig")
        };
        assert_eq!(l.public_key().address(), sender);
        assert_eq!(g.address().unwrap(), sender);
        assert_eq!(l.signatures().len(), l.bitmap().count_ones() as usize);
        weight(l.public_key(), l.bitmap());
        let tx = TransactionData::from_base64(text.lines().nth(2).unwrap())
            .unwrap()
            .to_bcs();
        g.verify_transaction(&tx).unwrap();
        tampered(&g, &tx);
        let m = GenericSignature::Multisig(l.to_multisig().unwrap());
        m.verify_transaction(&tx).unwrap();
    }
}
