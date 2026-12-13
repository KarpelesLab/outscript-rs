//! Aptos test vectors.
//!
//! - Aptos TypeScript SDK, aptos-labs/aptos-ts-sdk at
//!   7284fda89bad74fc5cb28f94e8284b9408498693,
//!   `packages/ts-sdk/tests/unit/helper.ts` (keys, addresses, signatures
//!   and the mnemonic wallet, as `account.test.ts` and `ed25519.test.ts`
//!   use them) and `accountAddress.test.ts` (AIP-40 forms).
//! - Aptos Python SDK, aptos-labs/aptos-python-sdk at
//!   6a287243d06a0fc29315d076db2aaa73452eb5c9, `aptos_sdk/transactions.py`:
//!   the raw and signed transaction corpus and the signed transaction hash.
//! - Aptos mainnet: transactions fetched as JSON from
//!   `https://api.mainnet.aptoslabs.com/v1/transactions/by_hash/{hash}`,
//!   rebuilt here from their fields; and, in `testdata/mainnet.txt`, the
//!   BCS of fee-payer, orderless, keyless, multi-key, secp256k1,
//!   account-abstraction, multi-agent, script and MultiEd25519
//!   transactions, fetched on
//!   2026-12-13 from
//!   `.../v1/transactions/by_version/{version}` (`Accept:
//!   application/x-bcs`).
//! - aptos-core's SLH-DSA signed-transaction vectors (single sender, fee
//!   payer, multi-key), in `testdata/slh-dsa.txt`, as the TypeScript SDK
//!   carries them (`tests/unit/fixtures/`), and its `helper.ts` secp256k1,
//!   multi-key, multi-ed25519 and keyless objects.

use super::*;

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s.trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}

fn hex64(s: &str) -> [u8; 64] {
    hex::decode(s.trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn keys_and_addresses() {
    // helper.ts `ed25519` (a legacy ed25519 account)
    let key: PrivateKey =
        "ed25519-priv-0xc5338cd251c22daa8c9c9cc94f498cc8a5c7e1d2e75287a5dda91096fe64efa5"
            .parse()
            .unwrap();
    assert_eq!(
        key.public_key(),
        hex32("0xde19e5d1880cac87d57484ce9ed2e84cf0f9599f12e7cc3a52e4e7657a763f2c")
    );
    assert_eq!(
        key.address(),
        "0x978c213990c4833df71548df7ce49d54c759d6b6d932de22b24d56060b7af2aa"
            .parse()
            .unwrap()
    );
    assert_eq!(
        key.to_string(),
        "ed25519-priv-0xc5338cd251c22daa8c9c9cc94f498cc8a5c7e1d2e75287a5dda91096fe64efa5"
    );
    // the legacy hex form (privateKeyHex)
    let legacy: PrivateKey = "0xc5338cd251c22daa8c9c9cc94f498cc8a5c7e1d2e75287a5dda91096fe64efa5"
        .parse()
        .unwrap();
    assert_eq!(legacy, key);
    let sig = key.sign(b"hello world");
    assert_eq!(
        sig,
        hex64(
            "0x9e653d56a09247570bb174a389e85b9226abd5c403ea6c504b386626a145158cd4efd66fc5e071c0e19538a96a05ddbda24d3c51e1e6a9dacc6bb1ce775cce07"
        )
    );
    assert_eq!(format!("{key:?}"), "PrivateKey(..)");

    // helper.ts `singleSignerED25519` (a SingleKey account)
    let key: PrivateKey =
        "ed25519-priv-0xf508cbef4e0fe463204aab724a90791c9a9dbe60a53b4978bbddbc712b55f2fd"
            .parse()
            .unwrap();
    let pk = key.public_key();
    assert_eq!(
        pk,
        hex32("0xe425451a5dc888ac871976c3c724dec6118910e7d11d344b4b07a22cd94e8c2e")
    );
    assert_eq!(
        AccountAddress::from_single_key_ed25519(&pk),
        "0x5bdf77d5bf826c8c04273d4e7323f7bc4a85ee7ee34b37bd7458b7aed3639dd3"
            .parse()
            .unwrap()
    );
    assert_eq!(
        key.sign(b"hello world"),
        hex64(
            "0xc6f50f4e0cb1961f6f7b28be1a1d80e3ece240dfbb7bd8a8b03cc26bfd144fc176295d7c322c5bf3d9669d2ad49d8bdbfe77254b4a6393d8c49da04b40cee600"
        )
    );

    for bad in [
        "",
        "ed25519-priv-c5338cd251c22daa8c9c9cc94f498cc8a5c7e1d2e75287a5dda91096fe64efa5",
        "ed25519-priv-0xc5338cd251c22daa8c9c9cc94f498cc8a5c7e1d2e75287a5dda91096fe64efa",
        "secp256k1-priv-0xc5338cd251c22daa8c9c9cc94f498cc8a5c7e1d2e75287a5dda91096fe64efa5",
    ] {
        assert_eq!(bad.parse::<PrivateKey>(), Err(Error::InvalidKey), "{bad}");
    }
}

#[cfg(feature = "bip39")]
#[test]
fn mnemonic_derivation() {
    // helper.ts `wallet` and `Ed25519WalletTestObject`: the same key, as a
    // legacy and as a SingleKey account
    let mnemonic =
        "shoot island position soft burden budget tooth cruel issue economy destroy above";
    let seed = crate::bip39::mnemonic_to_seed(mnemonic, "");
    let ext = derive_ed25519_key(&*seed, 0).unwrap();
    let key = PrivateKey::new(*ext.private_key());
    assert_eq!(
        key.to_string(),
        "ed25519-priv-0x5d996aa76b3212142792d9130796cd2e11e3c445a93118c08414df4f66bc60ec"
    );
    let pk = key.public_key();
    assert_eq!(
        pk,
        hex32("0xea526ba1710343d953461ff68641f1b7df5f23b9042ffa2d2a798d3adb3f3d6c")
    );
    assert_eq!(
        key.address().to_string(),
        "0x07968dab936c1bad187c60ce4082f307d030d780e91e694ae03aef16aba73f30"
    );
    assert_eq!(
        AccountAddress::from_single_key_ed25519(&pk).to_string(),
        "0x28b829b524d7c24aa7fd8916573c814df766dae542f724e1cf8914536232c346"
    );
    assert_eq!(ed25519_derivation_path(1 << 31), Err(Error::Overflow));
}

#[test]
fn aip40_addresses() {
    // accountAddress.test.ts
    let cases: [(&str, &str, &str); 7] = [
        (
            "0x0",
            "0",
            "0x0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "0x1",
            "1",
            "0x0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "0x2",
            "2",
            "0x0000000000000000000000000000000000000000000000000000000000000002",
        ),
        (
            "0x3",
            "3",
            "0x0000000000000000000000000000000000000000000000000000000000000003",
        ),
        (
            "0x4",
            "4",
            "0x0000000000000000000000000000000000000000000000000000000000000004",
        ),
        (
            "0xf",
            "f",
            "0x000000000000000000000000000000000000000000000000000000000000000f",
        ),
        (
            "0xf",
            "0f",
            "0x000000000000000000000000000000000000000000000000000000000000000f",
        ),
    ];
    for (short, without, long) in cases {
        let a: AccountAddress = long.parse().unwrap();
        assert!(a.is_special());
        assert_eq!(a.to_string(), short);
        assert_eq!(a.long().to_string(), long);
        assert_eq!(without.parse::<AccountAddress>().unwrap(), a);
        assert_eq!(long[2..].parse::<AccountAddress>().unwrap(), a);
        assert_eq!(AccountAddress::from_str_strict(long).unwrap(), a);
        assert_eq!(AccountAddress::from_str_strict(short).unwrap(), a);
        assert!(AccountAddress::from_str_strict(&long[2..]).is_err());
        assert!(AccountAddress::from_str_strict(without).is_err());
    }
    // the padded short form is refused by the strict parser
    assert!(AccountAddress::from_str_strict("0x0f").is_err());
    // non-special addresses are written long
    let ten = "0x0000000000000000000000000000000000000000000000000000000000000010";
    let a: AccountAddress = ten.parse().unwrap();
    assert!(!a.is_special());
    assert_eq!(a.to_string(), ten);
    assert!(AccountAddress::from_str_strict("0x10").is_err());
    let other = "0xca843279e3427144cead5e4d5999a3d0ca843279e3427144cead5e4d5999a3d0";
    let a = AccountAddress::from_str_strict(other).unwrap();
    assert_eq!(a.to_string(), other);
    assert_eq!(other[2..].parse::<AccountAddress>().unwrap(), a);
    assert_eq!(AccountAddress::ONE.to_string(), "0x1");
    assert_eq!(AccountAddress::ZERO.to_string(), "0x0");
}

#[test]
fn signed_transaction_hash() {
    // transactions.py test_signed_transaction_hash
    let signed = hex::decode("7deeccb1080854f499ec8b4c1b213b82c5e34b925cf6875fec02d4b77adbd2d60b0000000000000002000000000000000000000000000000000000000000000000000000000000000104636f696e087472616e73666572010700000000000000000000000000000000000000000000000000000000000000010a6170746f735f636f696e094170746f73436f696e0002202d133ddd281bb6205558357cc6ac75661817e9aaeac3afebc32842759cbf7fa9088813000000000000d0070000000000000100000000000000d202964900000000040020b9c6ee1630ef3e711144a648db06bbb2284f7274cfbee53ffcee503cc1a4920040f25b74ec60a38a1ed780fd2bef6ddb6eb4356e3ab39276c9176cdf0fcae2ab37d79b626abb43d926e91595b66503a4a3c90acbae36a28d405e308f3537af720b").unwrap();
    assert_eq!(
        transaction_hash(&signed),
        hex32("0xdb7e0f0b00b817ad8a9d2eae33cf4eec9e25110bac48fa6807000f43128f17ac")
    );
}

#[cfg(feature = "alloc")]
mod transactions {
    use super::super::tx::*;
    use super::*;
    use crate::bcs::{Bcs, TypeTag};

    #[test]
    fn python_sdk_corpus() {
        // transactions.py test_entry_function_with_corpus
        let sender = PrivateKey::new(hex32(
            "9bf49a6a0755f953811fce125f2683d50429c3bb49e074147e0089a52eae155f",
        ));
        let receiver = PrivateKey::new(hex32(
            "0564f879d27ae3c02ce82834acfa8c793a629f2ca0de6919610be82f411326be",
        ));
        let payload = EntryFunction::coin_transfer(
            "0x1::aptos_coin::AptosCoin".parse().unwrap(),
            receiver.address(),
            5000,
        );
        let raw = RawTransaction::new(sender.address(), 11, payload.into(), 2000, 1, 1234567890, 4);
        let raw_input = "7deeccb1080854f499ec8b4c1b213b82c5e34b925cf6875fec02d4b77adbd2d60b0000000000000002000000000000000000000000000000000000000000000000000000000000000104636f696e087472616e73666572010700000000000000000000000000000000000000000000000000000000000000010a6170746f735f636f696e094170746f73436f696e0002202d133ddd281bb6205558357cc6ac75661817e9aaeac3afebc32842759cbf7fa9088813000000000000d0070000000000000100000000000000d20296490000000004";
        assert_eq!(hex::encode(raw.to_bcs()), raw_input);
        assert_eq!(
            RawTransaction::from_bcs(&hex::decode(raw_input).unwrap()).unwrap(),
            raw
        );
        let signed = raw.sign(&sender);
        let signed_input = "7deeccb1080854f499ec8b4c1b213b82c5e34b925cf6875fec02d4b77adbd2d60b0000000000000002000000000000000000000000000000000000000000000000000000000000000104636f696e087472616e73666572010700000000000000000000000000000000000000000000000000000000000000010a6170746f735f636f696e094170746f73436f696e0002202d133ddd281bb6205558357cc6ac75661817e9aaeac3afebc32842759cbf7fa9088813000000000000d0070000000000000100000000000000d202964900000000040020b9c6ee1630ef3e711144a648db06bbb2284f7274cfbee53ffcee503cc1a4920040f25b74ec60a38a1ed780fd2bef6ddb6eb4356e3ab39276c9176cdf0fcae2ab37d79b626abb43d926e91595b66503a4a3c90acbae36a28d405e308f3537af720b";
        assert_eq!(hex::encode(signed.to_bcs()), signed_input);
        signed.verify().unwrap();
        let back = SignedTransaction::from_bcs(&hex::decode(signed_input).unwrap()).unwrap();
        assert_eq!(back, signed);
        assert_eq!(
            signed.hash(),
            hex32("0xdb7e0f0b00b817ad8a9d2eae33cf4eec9e25110bac48fa6807000f43128f17ac")
        );
    }

    #[test]
    fn python_sdk_apt_transfer() {
        // transactions.py test_deserialize_raw_transaction: an
        // aptos_account::transfer
        let input = "6b4003b51a1b33c398fe2b8fd3ca6a1d5dae0967350547813df937cdae2c36d400000000000000000200000000000000000000000000000000000000000000000000000000000000010d6170746f735f6163636f756e74087472616e736665720002206f20ce883cf1503cb4dc135e81a7a7b705486d342eaf182314e1a8299bc1586408e803000000000000a08601000000000064000000000000007a382e67000000009d";
        let bytes = hex::decode(input).unwrap();
        let raw = RawTransaction::from_bcs(&bytes).unwrap();
        assert_eq!(raw.to_bcs(), bytes);
        let TransactionPayload::EntryFunction(f) = &raw.payload else {
            panic!("an entry function")
        };
        let to = AccountAddress(f.args[0].clone().try_into().unwrap());
        let rebuilt = RawTransaction::new(
            raw.sender,
            raw.sequence_number,
            EntryFunction::apt_transfer(to, 1000).into(),
            raw.max_gas_amount,
            raw.gas_unit_price,
            raw.expiration_timestamp_secs,
            raw.chain_id,
        );
        assert_eq!(rebuilt, raw);
        // a fee-payer or multi-agent RawTransactionWithData is not a raw
        // transaction
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(RawTransaction::from_bcs(&longer), Err(Error::TrailingData));
    }

    struct Mainnet {
        hash: &'static str,
        sender: &'static str,
        sequence_number: u64,
        max_gas_amount: u64,
        expiration_timestamp_secs: u64,
        public_key: &'static str,
        signature: &'static str,
    }

    fn check_mainnet(m: &Mainnet, payload: EntryFunction) {
        let raw = RawTransaction::new(
            m.sender.parse().unwrap(),
            m.sequence_number,
            payload.into(),
            m.max_gas_amount,
            100,
            m.expiration_timestamp_secs,
            MAINNET_CHAIN_ID,
        );
        let public_key = hex32(m.public_key);
        let signature = hex64(m.signature);
        assert!(verify_raw_transaction(
            &public_key,
            &raw.to_bcs(),
            &signature
        ));
        assert_eq!(AccountAddress::from_ed25519(&public_key), raw.sender);
        let signed = SignedTransaction::new(
            raw,
            TransactionAuthenticator::Ed25519 {
                public_key,
                signature,
            },
        );
        signed.verify().unwrap();
        assert_eq!(signed.hash(), hex32(m.hash));
        let bytes = signed.to_bcs();
        assert_eq!(SignedTransaction::from_bcs(&bytes).unwrap(), signed);
    }

    #[test]
    fn mainnet_apt_transfer() {
        check_mainnet(
            &Mainnet {
                hash: "0xe52276bc2318c1a7b7311cfa951762bf94ea46f30bc97c9117fde532884b9dc7",
                sender: "0x966e3ee07a3403a72f44c53f457d34c7148c2c8812c8d52509f54d4a00a36c41",
                sequence_number: 1601527,
                max_gas_amount: 20000,
                expiration_timestamp_secs: 1797141178,
                public_key: "0x466ca5a1cb600f73a5edc1dc36f38d12c4514a9131ee6ec9619504778bf27280",
                signature: "0xe640a77946ca30c9663ec5b34ffa6f22e10ffd08a7e31c873d0fa9182d346285d950c1abae984cb20d6f74e1683fdb5de0ba0cd2484019efa5e9240224602206",
            },
            EntryFunction::apt_transfer(
                "0x3c5109e7507a425092d068249e80a666a26e854938c55b12ea7f518f5b224daf"
                    .parse()
                    .unwrap(),
                2200000,
            ),
        );
    }

    #[test]
    fn mainnet_fungible_asset_transfer() {
        check_mainnet(
            &Mainnet {
                hash: "0xf04a4a80aad2284a38ff4bd47f5345e1b4948e7baafaf3f364b27b6eabb35d81",
                sender: "0x84b1675891d370d5de8f169031f9c3116d7add256ecf50a4bc71e3135ddba6e0",
                sequence_number: 16404227,
                max_gas_amount: 11000,
                expiration_timestamp_secs: 1797105236,
                public_key: "0x5e9a2968688a26663d59693541591947b9b00f37c0ea2bed1cb7bcc90040a58e",
                signature: "0xd0dd9592df7e70df6661047ae3cc0f1f28defdaf6ad12193fd1562b3105cb35e6eb3d0a6da7c68afc8ced0dc3e9210bf78292c276f57429d832b9df4ea883f04",
            },
            EntryFunction::fungible_asset_transfer(
                "0x357b0b74bc833e95a115ad22604854d6b0fca151cecd94111770e5d6ffc9dc2b"
                    .parse()
                    .unwrap(),
                "0x95c3bb25c1b0821df38d4715253c4be76eaae4f6f99a0e51e914dbb243f7cf8f"
                    .parse()
                    .unwrap(),
                1610239000,
            ),
        );
    }

    #[test]
    fn mainnet_coin_transfer() {
        check_mainnet(
            &Mainnet {
                hash: "0x12ebe86aa293f8edaf44cfe9749d191ba3bfb1e05621869dd084d15f49d0d995",
                sender: "0x966ecfb7583269946dca8e424d851a4620297705f7365b5e39e5e0b615bd857a",
                sequence_number: 119304,
                max_gas_amount: 1000,
                expiration_timestamp_secs: 1797097544,
                public_key: "0xcd82facf0eb85abd5a14799aed7d770143b8ba3ff81afd235d188c4271d27b17",
                signature: "0x405c515396e49f573a58620d8ce6655fc0da72de5e8f809258b0ff256fe089dd36c8be9ff258657dc1fd6d8600fe3ee651d4fad5dc3c127f699d4ae79a507504",
            },
            EntryFunction::coin_transfer(
                "0x1::aptos_coin::AptosCoin".parse::<TypeTag>().unwrap(),
                "0xbce3eeb31e27b003aa7242d5525a685c9f1f66d864e7ff678039169e968fcd0b"
                    .parse()
                    .unwrap(),
                1,
            ),
        );
    }

    #[test]
    fn single_key_and_errors() {
        let key = PrivateKey::new([9; 32]);
        let pk = key.public_key();
        let sender = AccountAddress::from_single_key_ed25519(&pk);
        let raw = RawTransaction::new(
            sender,
            3,
            EntryFunction::transfer_coins(
                "0x1::aptos_coin::AptosCoin".parse().unwrap(),
                AccountAddress::ONE,
                7,
            )
            .into(),
            100,
            100,
            1,
            TESTNET_CHAIN_ID,
        );
        let signature = key.sign_raw_transaction(&raw.to_bcs());
        let auth = AccountAuthenticator::SingleKey {
            public_key: AnyPublicKey::Ed25519(pk),
            signature: AnySignature::Ed25519(signature),
        };
        assert_eq!(auth.authentication_key(), Some(sender));
        let signed = SignedTransaction::new(raw, TransactionAuthenticator::SingleSender(auth));
        signed.verify().unwrap();
        let bytes = signed.to_bcs();
        assert_eq!(SignedTransaction::from_bcs(&bytes).unwrap(), signed);
        // a module bundle payload, an unknown authenticator
        let mut bundle = bytes.clone();
        bundle[40] = 1;
        assert_eq!(
            SignedTransaction::from_bcs(&bundle),
            Err(Error::UnsupportedTxType)
        );
        let auth_at = signed.raw_txn.to_bcs().len();
        let mut unknown = bytes.clone();
        unknown[auth_at] = 5;
        assert_eq!(
            SignedTransaction::from_bcs(&unknown),
            Err(Error::UnsupportedField)
        );
        // a bad signature
        let mut bad = signed.clone();
        if let TransactionAuthenticator::SingleSender(AccountAuthenticator::SingleKey {
            signature: AnySignature::Ed25519(s),
            ..
        }) = &mut bad.authenticator
        {
            s[0] ^= 1;
        }
        assert_eq!(bad.verify(), Err(Error::InvalidSignature));
        assert!(EntryFunction::new(AccountAddress::ONE, "m", "f-g", vec![], vec![]).is_err());
        // the heap-free signing message
        let raw_bcs = signed.raw_txn.to_bcs();
        let mut buf = [0u8; 512];
        let n = signing_message_to_slice(&raw_bcs, &mut buf).unwrap();
        assert_eq!(&buf[..n], &signing_message(&raw_bcs)[..]);
        assert_eq!(
            signing_message_to_slice(&raw_bcs, &mut buf[..40]),
            Err(Error::BufferTooSmall)
        );
    }
}

#[cfg(feature = "secp256k1")]
#[test]
fn secp256k1_keys() {
    // helper.ts `secp256k1TestObject`
    let key: Secp256k1PrivateKey =
        "secp256k1-priv-0xd107155adf816a0a94c6db3c9489c13ad8a1eda7ada2e558ba3bfa47c020347e"
            .parse()
            .unwrap();
    assert_eq!(
        hex::encode(key.public_key()),
        "04acdd16651b839c24665b7e2033b55225f384554949fef46c397b5275f37f6ee95554d70fb5d9f93c5831ebf695c7206e7477ce708f03ae9bb2862dc6c9e033ea"
    );
    assert_eq!(
        key.address().to_string(),
        "0x5792c985bc96f436270bd2a3c692210b09c7febb8889345ceefdbae4bacfe498"
    );
    let sig = key.sign(b"hello world");
    assert_eq!(
        hex::encode(sig),
        "d0d634e843b61339473b028105930ace022980708b2855954b977da09df84a770c0b68c29c8ca1b5409a5085b0ec263be80e433c83fcf6debb82f3447e71edca"
    );
    assert_eq!(
        key.to_string(),
        "secp256k1-priv-0xd107155adf816a0a94c6db3c9489c13ad8a1eda7ada2e558ba3bfa47c020347e"
    );
    #[cfg(feature = "alloc")]
    {
        let auth = key.authenticator(b"hello world");
        assert_eq!(auth.authentication_key(), Some(key.address()));
        auth.verify(b"hello world").unwrap();
        assert_eq!(auth.verify(b"hello"), Err(Error::InvalidSignature));
    }
    assert!(
        "ed25519-priv-0xd107155adf816a0a94c6db3c9489c13ad8a1eda7ada2e558ba3bfa47c020347e"
            .parse::<Secp256k1PrivateKey>()
            .is_err()
    );
}

#[cfg(all(feature = "bip39", feature = "bip32"))]
#[test]
fn secp256k1_mnemonic_derivation() {
    // helper.ts `secp256k1WalletTestObject`, m/44'/637'/0'/0/0
    let mnemonic =
        "shoot island position soft burden budget tooth cruel issue economy destroy above";
    let seed = crate::bip39::mnemonic_to_seed(mnemonic, "");
    let key = derive_secp256k1_key(&*seed, 0).unwrap();
    assert_eq!(
        key.to_string(),
        "secp256k1-priv-0x1eec55afc2f72c4ab7b46c84d761739035ac420a2b6b22cef3411adaf91ce1f7"
    );
    assert_eq!(
        hex::encode(key.public_key()),
        "04913871f1d6cb7b867e8671cf63cf7b4c43819539fa0074ff933434bf20bab825b335535251f720fff72fd8b567e414af84aacf2f26ec804562081f2e0b0c9478"
    );
    assert_eq!(
        key.address().to_string(),
        "0x4b4aa8759fcef40ba49e999409eb73a98252f44f6612a4de2b23bad5c37b15a6"
    );
}

#[cfg(feature = "alloc")]
mod authenticators {
    use super::super::tx::*;
    use super::*;
    use crate::bcs::{Bcs, Reader};

    fn vectors(text: &'static str) -> impl Iterator<Item = (&'static str, &'static str)> {
        text.lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split_once(' ').unwrap())
    }

    #[test]
    fn mainnet_transactions() {
        let mut seen = 0;
        for line in include_str!("testdata/mainnet.txt").lines() {
            if line.starts_with('#') {
                continue;
            }
            let mut it = line.split(' ');
            let (version, hash, signed) =
                (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
            let bytes = hex::decode(signed).unwrap();
            let tx = SignedTransaction::from_bcs(&bytes).unwrap();
            assert_eq!(tx.to_bcs(), bytes, "{version}");
            assert_eq!(tx.hash(), hex32(hash), "{version}");
            let verified = tx.verify();
            let sender = tx.authenticator.sender();
            match version {
                // orderless: a nonce, the SDKs' 0xdeadbeef sequence number;
                // fee payer, ed25519
                "8479100452" => {
                    assert_eq!(tx.raw_txn.sequence_number, 0xdeadbeef);
                    assert!(tx.raw_txn.payload.replay_protection_nonce().is_some());
                    assert!(tx.authenticator.fee_payer_address().is_some());
                    verified.unwrap();
                }
                // fee payer, an account-abstraction sender
                "8478138430" => {
                    assert!(matches!(sender, AccountAuthenticator::Abstract(_)));
                    assert_eq!(sender.authentication_key(), None);
                    assert_eq!(verified, Err(Error::UnsupportedScheme));
                }
                // a 1-of-n multi-key account with keyless keys
                "8478828391" => {
                    let AccountAuthenticator::MultiKey(m) = &sender else {
                        panic!("multi-key")
                    };
                    assert!(matches!(m.signatures()[0], AnySignature::Keyless(_)));
                    // a rotated key: the account's `authentication_key`
                    // (GET /v1/accounts/<sender>, 2026-12-13)
                    assert_eq!(
                        sender.authentication_key(),
                        Some(
                            "0x4e637161208b1dfd59af7a127b0eb8c49e6466e89834a52a31246eacaeb72852"
                                .parse()
                                .unwrap()
                        )
                    );
                    assert_eq!(verified, Err(Error::UnsupportedScheme));
                }
                // a SingleKey secp256k1 account
                "8478381620" => {
                    assert!(matches!(
                        sender,
                        AccountAuthenticator::SingleKey {
                            public_key: AnyPublicKey::Secp256k1Ecdsa(_),
                            ..
                        }
                    ));
                    assert_eq!(sender.authentication_key(), Some(tx.raw_txn.sender));
                    #[cfg(feature = "secp256k1")]
                    verified.unwrap();
                    #[cfg(not(feature = "secp256k1"))]
                    assert_eq!(verified, Err(Error::UnsupportedScheme));
                }
                // a keyless account
                "8479008442" => {
                    let AccountAuthenticator::SingleKey {
                        public_key: AnyPublicKey::Keyless(pk),
                        signature: AnySignature::Keyless(_),
                    } = &sender
                    else {
                        panic!("keyless")
                    };
                    // the issuer, as a BCS string
                    let iss = Reader::new(pk).str().unwrap();
                    assert!(iss.starts_with("https://"), "{iss}");
                    assert_eq!(sender.authentication_key(), Some(tx.raw_txn.sender));
                    assert_eq!(verified, Err(Error::UnsupportedScheme));
                }
                // fee payers, with ed25519 and SingleKey ed25519 signers
                "8478791891" | "8478306713" | "8479006120" => {
                    let TransactionAuthenticator::FeePayer {
                        fee_payer_signer, ..
                    } = &tx.authenticator
                    else {
                        panic!("fee payer")
                    };
                    assert_eq!(
                        fee_payer_signer.authentication_key(),
                        tx.authenticator.fee_payer_address()
                    );
                    verified.unwrap();
                }
                // multi-agent: an ed25519 sender and one ed25519
                // secondary signer
                "8480011563" => {
                    let TransactionAuthenticator::MultiAgent {
                        secondary_signer_addresses,
                        secondary_signers,
                        ..
                    } = &tx.authenticator
                    else {
                        panic!("multi-agent")
                    };
                    assert_eq!(secondary_signers.len(), 1);
                    assert_eq!(
                        secondary_signers[0].authentication_key(),
                        Some(secondary_signer_addresses[0])
                    );
                    assert_eq!(sender.authentication_key(), Some(tx.raw_txn.sender));
                    assert!(matches!(
                        tx.raw_txn.payload,
                        TransactionPayload::EntryFunction(_)
                    ));
                    verified.unwrap();
                }
                // a script, by an ed25519 sender
                "8460002128" => {
                    assert!(matches!(
                        tx.authenticator,
                        TransactionAuthenticator::Ed25519 { .. }
                    ));
                    let TransactionPayload::Script(s) = &tx.raw_txn.payload else {
                        panic!("script")
                    };
                    assert!(s.code.starts_with(&[0xa1, 0x1c, 0xeb, 0x0b]));
                    verified.unwrap();
                }
                // a script, in a multi-agent authenticator with no
                // secondary signer
                "8440012520" => {
                    let TransactionAuthenticator::MultiAgent {
                        secondary_signers, ..
                    } = &tx.authenticator
                    else {
                        panic!("multi-agent")
                    };
                    assert!(secondary_signers.is_empty());
                    assert!(matches!(tx.raw_txn.payload, TransactionPayload::Script(_)));
                    verified.unwrap();
                }
                // a 4-of-7 MultiEd25519 sender (the JSON of the same
                // endpoint: threshold 4, bitmap 0x6c000000)
                "8461163214" => {
                    let TransactionAuthenticator::MultiEd25519 {
                        public_key,
                        signature,
                    } = &tx.authenticator
                    else {
                        panic!("multi-ed25519")
                    };
                    assert_eq!(public_key.public_keys().len(), 7);
                    assert_eq!(public_key.threshold(), 4);
                    assert_eq!(signature.signatures().len(), 4);
                    assert_eq!(signature.bitmap(), [0x6c, 0, 0, 0]);
                    assert_eq!(sender.authentication_key(), Some(tx.raw_txn.sender));
                    verified.unwrap();
                    // one signature dropped: under the threshold
                    let bitmap = signature.bitmap();
                    let mut sigs: Vec<_> = (0..32u8)
                        .filter(|&i| bitmap[usize::from(i / 8)] >> (7 - i % 8) & 1 == 1)
                        .zip(signature.signatures().iter().copied())
                        .collect();
                    sigs.pop();
                    let short = MultiEd25519Signature::new(sigs).unwrap();
                    let msg = tx.raw_txn.signing_message();
                    assert_eq!(
                        public_key.verify(&msg, &short),
                        Err(Error::InvalidSignature)
                    );
                }
                _ => panic!("{version}"),
            }
            // the signatures that verify fail over another transaction
            if tx.verify().is_ok() {
                let mut other = tx.clone();
                other.raw_txn.sequence_number ^= 1;
                assert_eq!(other.verify(), Err(Error::InvalidSignature), "{version}");
            }
            seen += 1;
        }
        assert_eq!(seen, 12);
    }

    #[test]
    fn slh_dsa_vectors() {
        let v: std::collections::HashMap<_, _> =
            vectors(include_str!("testdata/slh-dsa.txt")).collect();
        let h = |k: &str| hex::decode(v[k].trim_start_matches("0x")).unwrap();
        // the SingleKey address of an SLH-DSA key
        let slh = AnyPublicKey::SlhDsaSha2_128s(h("slh_dsa_public_key_hex"));
        assert_eq!(slh.single_key_address().to_string(), v["slh_dsa_address"]);
        let ed = PrivateKey::new(hex32(v["ed25519_private_key_hex"]));
        assert_eq!(ed.public_key()[..], h("ed25519_public_key_hex"));
        let ed_any = AnyPublicKey::Ed25519(ed.public_key());
        assert_eq!(ed.address().to_string(), v["ed25519_address"]);
        // signing messages
        let raw = RawTransaction::from_bcs(&h("single_sender.raw_txn_bcs_hex")).unwrap();
        assert_eq!(
            raw.signing_message(),
            h("single_sender.signing_message_hex")
        );

        // fee payer: SLH-DSA sender, ed25519 fee payer
        let signed = h("fee_payer.signed_txn_bcs_hex");
        let tx = SignedTransaction::from_bcs(&signed).unwrap();
        assert_eq!(tx.to_bcs(), signed);
        assert_eq!(tx.hash(), hex32(v["fee_payer.committed_hash_hex"]));
        let fee_payer: AccountAddress = v["fee_payer.fee_payer_address"].parse().unwrap();
        let message = tx
            .raw_txn
            .clone()
            .fee_payer(vec![], fee_payer)
            .signing_message();
        assert_eq!(message, h("fee_payer.signing_message_hex"));
        assert_eq!(
            message[..32],
            crate::aptos::raw_transaction_with_data_prefix()
        );
        let TransactionAuthenticator::FeePayer {
            sender,
            fee_payer_signer,
            fee_payer_address,
            ..
        } = &tx.authenticator
        else {
            panic!("fee payer")
        };
        assert_eq!(*fee_payer_address, fee_payer);
        assert_eq!(
            fee_payer_signer.to_bcs(),
            h("fee_payer.fee_payer_authenticator_bcs_hex")
        );
        assert_eq!(*fee_payer_signer, ed.authenticator(&message));
        fee_payer_signer.verify(&message).unwrap();
        assert!(matches!(
            sender,
            AccountAuthenticator::SingleKey {
                public_key: AnyPublicKey::SlhDsaSha2_128s(_),
                signature: AnySignature::SlhDsaSha2_128s(_),
            }
        ));
        // SLH-DSA verifies (FIPS 205, empty context)
        tx.verify().unwrap();
        let mut bad = tx.clone();
        bad.raw_txn.sequence_number += 1;
        assert_eq!(bad.verify(), Err(Error::InvalidSignature));

        // a 2-of-2 multi-key of ed25519 and SLH-DSA
        let mk = MultiKey::from_bcs(&h("multi_key.multi_key_bcs_hex")).unwrap();
        assert_eq!(mk.public_keys(), &[ed_any, slh]);
        assert_eq!(mk.address().to_string(), v["multi_key_address"]);
        assert_eq!(mk.address().0[..], h("multi_key.auth_key_hex"));
        let signed = h("multi_key.signed_txn_bcs_hex");
        let tx = SignedTransaction::from_bcs(&signed).unwrap();
        assert_eq!(tx.to_bcs(), signed);
        assert_eq!(tx.hash(), hex32(v["multi_key.committed_hash_hex"]));
        assert_eq!(
            tx.raw_txn.signing_message(),
            h("multi_key.signing_message_hex")
        );
        let TransactionAuthenticator::SingleSender(AccountAuthenticator::MultiKey(m)) =
            &tx.authenticator
        else {
            panic!("multi-key")
        };
        assert_eq!(m.signer_indices().collect::<Vec<_>>(), [0, 1]);
        assert_eq!(
            m.signatures()[0],
            AnySignature::Ed25519(ed.sign(&tx.raw_txn.signing_message()))
        );
        tx.verify().unwrap();
    }

    #[test]
    fn ts_sdk_multi_keys() {
        // helper.ts `multiKeyTestObject`: secp256k1, ed25519, ed25519; 2 of 3
        let bytes = hex::decode("030141049a6f7caddff8064a7dd5800e4fb512bf1ff91daee965409385dfa040e3e63008ab7ef566f4377c2de5aeb2948208a01bcee2050c1c8578ce5fa6e0c3c507cca200207a73df1afd028e75e7f9e23b2187a37d092a6ccebcb3edff6e02f93185cbde86002017fe89a825969c1c0e5f5e80b95f563a6cb6240f88c4246c19cb39c9535a148602").unwrap();
        let mk = MultiKey::from_bcs(&bytes).unwrap();
        assert_eq!(mk.signatures_required(), 2);
        assert!(matches!(
            mk.public_keys()[0],
            AnyPublicKey::Secp256k1Ecdsa(_)
        ));
        assert_eq!(mk.to_bcs(), bytes);
        // the bitmap of signers 0 and 2 is [160]
        let auth = MultiKeyAuthenticator::new(
            mk.clone(),
            vec![
                (2, AnySignature::Ed25519([2; 64])),
                (0, AnySignature::Secp256k1Ecdsa([1; 64])),
            ],
        )
        .unwrap();
        assert_eq!(auth.bitmap(), [160]);
        assert_eq!(
            MultiKeyAuthenticator::from_bcs(&auth.to_bcs()).unwrap(),
            auth
        );
        assert!(
            MultiKeyAuthenticator::new(mk.clone(), vec![(3, AnySignature::Ed25519([0; 64]))])
                .is_err()
        );
        assert!(MultiKey::new(mk.public_keys().to_vec(), 4).is_err());

        // helper.ts `multiEd25519PkTestObject` and `multiEd25519SigTestObject`
        let pk_bytes = hex::decode("b9c6ee1630ef3e711144a648db06bbb2284f7274cfbee53ffcee503cc1a49200aef3f4a4b8eca1dfc343361bf8e436bd42de9259c04b8314eb8e2054dd6e82ab8a5762e21ac1cdb3870442c77b4c3af58c7cedb8779d0270e6d4f1e2f7367d7402").unwrap();
        let pk = MultiEd25519PublicKey::from_bytes(&pk_bytes).unwrap();
        assert_eq!(pk.threshold(), 2);
        assert_eq!(pk.public_keys().len(), 3);
        assert_eq!(pk.to_bytes(), pk_bytes);
        let sig_bytes = hex::decode("e6f3ba05469b2388492397840183945d4291f0dd3989150de3248e06b4cefe0ddf6180a80a0f04c045ee8f362870cb46918478cd9b56c66076f94f3efd5a88052ae0818b7e51b853f1e43dc4c89a1f5fabc9cb256030a908f9872f3eaeb048fb1e2b4ffd5a9d5d1caedd0c8b7d6155ed8071e913536fa5c5a64327b6f2d9a102c0000000").unwrap();
        let sig = MultiEd25519Signature::from_bytes(&sig_bytes).unwrap();
        assert_eq!(sig.bitmap(), [0xc0, 0, 0, 0]);
        assert_eq!(sig.to_bytes(), sig_bytes);
        let sig2 =
            MultiEd25519Signature::new(vec![(1, sig.signatures()[1]), (0, sig.signatures()[0])])
                .unwrap();
        assert_eq!(sig2, sig);
        // bits 0, 2 and 31 (multiEd25519.test.ts `createBitmap`)
        let s =
            MultiEd25519Signature::new(vec![(0, [0; 64]), (2, [0; 64]), (31, [0; 64])]).unwrap();
        assert_eq!(s.bitmap(), [0b1010_0000, 0, 0, 1]);
        assert!(MultiEd25519Signature::new(vec![(32, [0; 64])]).is_err());
        // a bitmap without a bit per signature
        let mut bad = sig_bytes.clone();
        *bad.last_mut().unwrap() = 1;
        assert_eq!(
            MultiEd25519Signature::from_bytes(&bad),
            Err(Error::InvalidData)
        );
    }

    #[test]
    fn multi_ed25519_wire_lengths_and_bitmap_boundaries() {
        // aptos-crypto's MultiEd25519Signature needs at least one signature,
        // even when its four-byte bitmap has no set bits.
        assert_eq!(MultiEd25519Signature::new(vec![]), Err(Error::InvalidData));
        assert_eq!(
            MultiEd25519Signature::from_bytes(&[0; 4]),
            Err(Error::InvalidLength)
        );
        for n in 1..=32 {
            let signatures = (0..n).rev().map(|i| (i, [i; 64])).collect();
            let multi = MultiEd25519Signature::new(signatures).unwrap();
            assert_eq!(multi.bitmap(), (u32::MAX << (32 - n)).to_be_bytes());
            let bytes = multi.to_bytes();
            assert_eq!(MultiEd25519Signature::from_bytes(&bytes).unwrap(), multi);
            assert_eq!(
                MultiEd25519Signature::from_bcs(&multi.to_bcs()).unwrap(),
                multi
            );
            assert!(MultiEd25519Signature::from_bytes(&bytes[1..]).is_err());
        }
    }

    #[test]
    fn signed_transaction_counts_all_sender_and_secondary_signatures() {
        let keys: Vec<_> = (1..=32).map(|i| PrivateKey::new([i; 32])).collect();
        let public_key =
            MultiEd25519PublicKey::new(keys.iter().map(PrivateKey::public_key).collect(), 2)
                .unwrap();
        let secondary = PrivateKey::new([33; 32]);
        let fee_payer = PrivateKey::new([34; 32]);
        let raw = RawTransaction::new(
            public_key.address(),
            10,
            EntryFunction::apt_transfer(AccountAddress::ONE, 10).into(),
            100,
            100,
            1,
            TESTNET_CHAIN_ID,
        );
        let addresses = vec![secondary.address()];
        let message = raw
            .clone()
            .fee_payer(addresses.clone(), fee_payer.address())
            .signing_message();
        let signatures: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, key)| (i as u8, key.sign(&message)))
            .collect();
        for n in [31, 32] {
            let tx = SignedTransaction::new(
                raw.clone(),
                TransactionAuthenticator::FeePayer {
                    sender: AccountAuthenticator::MultiEd25519 {
                        public_key: public_key.clone(),
                        signature: MultiEd25519Signature::new(signatures[..n].to_vec()).unwrap(),
                    },
                    secondary_signer_addresses: addresses.clone(),
                    secondary_signers: vec![secondary.single_key_authenticator(&message)],
                    fee_payer_address: fee_payer.address(),
                    fee_payer_signer: fee_payer.authenticator(&message),
                },
            );
            // Aptos Core counts the actual signatures above the threshold.
            // Only the fee payer is excluded from the total.
            assert_eq!(tx.authenticator.signature_count(), n + 1);
            let wire = tx.to_bcs();
            let decoded = SignedTransaction::from_bcs(&wire).unwrap();
            assert_eq!(decoded.to_bcs(), wire);
            assert_eq!(
                decoded.verify(),
                if n == 31 {
                    Ok(())
                } else {
                    Err(Error::TooLarge)
                }
            );
        }
    }

    #[test]
    fn reject_out_of_range_authenticator_lengths() {
        for n in [0, 31, 33] {
            let key = AnyPublicKey::SlhDsaSha2_128s(vec![0; n]);
            assert_eq!(
                AnyPublicKey::from_bcs(&key.to_bcs()),
                Err(Error::InvalidLength)
            );
        }
        for n in [0, 7855, 7857] {
            let sig = AnySignature::SlhDsaSha2_128s(vec![0; n]);
            assert_eq!(
                AnySignature::from_bcs(&sig.to_bcs()),
                Err(Error::InvalidLength)
            );
        }
        let public_keys = MultiKey::new(vec![AnyPublicKey::Ed25519([7; 32])], 1).unwrap();
        for n in [8192, 8193] {
            let mut bytes = public_keys.to_bcs();
            bytes.push(0); // empty signature list
            bytes.extend(vec![0u8; n].to_bcs());
            let decoded = MultiKeyAuthenticator::from_bcs(&bytes);
            if n == 8192 {
                assert_eq!(decoded.unwrap().to_bcs(), bytes);
            } else {
                assert_eq!(decoded, Err(Error::InvalidLength));
            }
        }
    }

    #[test]
    fn multi_ed25519_and_multi_agent() {
        let keys: Vec<PrivateKey> = (1..=3).map(|i| PrivateKey::new([i; 32])).collect();
        let pk =
            MultiEd25519PublicKey::new(keys.iter().map(|k| k.public_key()).collect(), 2).unwrap();
        let raw = RawTransaction::new(
            pk.address(),
            0,
            EntryFunction::apt_transfer(AccountAddress::ONE, 1).into(),
            100,
            100,
            1,
            TESTNET_CHAIN_ID,
        );
        let m = raw.signing_message();
        let signature =
            MultiEd25519Signature::new(vec![(2, keys[2].sign(&m)), (0, keys[0].sign(&m))]).unwrap();
        let tx = SignedTransaction::new(
            raw.clone(),
            TransactionAuthenticator::MultiEd25519 {
                public_key: pk.clone(),
                signature,
            },
        );
        tx.verify().unwrap();
        assert_eq!(SignedTransaction::from_bcs(&tx.to_bcs()).unwrap(), tx);
        assert_eq!(
            tx.authenticator.sender().authentication_key(),
            Some(pk.address())
        );
        // under the threshold
        let one = MultiEd25519Signature::new(vec![(0, keys[0].sign(&m))]).unwrap();
        let tx = SignedTransaction::new(
            raw.clone(),
            TransactionAuthenticator::MultiEd25519 {
                public_key: pk,
                signature: one,
            },
        );
        assert_eq!(tx.verify(), Err(Error::InvalidSignature));

        // multi-agent: both sign the RawTransactionWithData
        let second = PrivateKey::new([8; 32]);
        let with_data = raw.clone().multi_agent(vec![second.address()]);
        let m = with_data.signing_message();
        let tx = SignedTransaction::new(
            raw.clone(),
            TransactionAuthenticator::MultiAgent {
                sender: keys[0].authenticator(&m),
                secondary_signer_addresses: vec![second.address()],
                secondary_signers: vec![second.single_key_authenticator(&m)],
            },
        );
        tx.verify().unwrap();
        assert_eq!(SignedTransaction::from_bcs(&tx.to_bcs()).unwrap(), tx);
        assert_eq!(
            RawTransactionWithData::from_bcs(&with_data.to_bcs()).unwrap(),
            with_data
        );
        // signed as a single-signer transaction instead
        let tx = SignedTransaction::new(
            raw.clone(),
            TransactionAuthenticator::MultiAgent {
                sender: keys[0].authenticator(&raw.signing_message()),
                secondary_signer_addresses: vec![second.address()],
                secondary_signers: vec![second.single_key_authenticator(&m)],
            },
        );
        assert_eq!(tx.verify(), Err(Error::InvalidSignature));

        // fee payer, the sender signing over the fee payer's own address
        let fp = PrivateKey::new([9; 32]);
        let m = raw
            .clone()
            .fee_payer(vec![], fp.address())
            .signing_message();
        let tx = SignedTransaction::new(
            raw.clone(),
            TransactionAuthenticator::FeePayer {
                sender: keys[1].authenticator(&m),
                secondary_signer_addresses: vec![],
                secondary_signers: vec![],
                fee_payer_address: fp.address(),
                fee_payer_signer: fp.authenticator(&m),
            },
        );
        tx.verify().unwrap();
        // the fee payer may not sign over the zero address
        let m0 = raw
            .clone()
            .fee_payer(vec![], AccountAddress::ZERO)
            .signing_message();
        let tx = SignedTransaction::new(
            raw,
            TransactionAuthenticator::FeePayer {
                sender: keys[1].authenticator(&m0),
                secondary_signer_addresses: vec![],
                secondary_signers: vec![],
                fee_payer_address: fp.address(),
                fee_payer_signer: fp.authenticator(&m0),
            },
        );
        assert_eq!(tx.verify(), Err(Error::InvalidSignature));
    }

    #[test]
    fn payloads() {
        // a script with every argument kind, a multisig execution and
        // orderless payloads round-trip
        let script = Script::new(
            vec![0xa1, 0x1c, 0xeb, 0x0b],
            vec!["0x1::aptos_coin::AptosCoin".parse().unwrap()],
            vec![
                TransactionArgument::U8(1),
                TransactionArgument::U64(2),
                TransactionArgument::U128(3),
                TransactionArgument::Address(AccountAddress::ONE),
                TransactionArgument::U8Vector(vec![4, 5]),
                TransactionArgument::Bool(true),
                TransactionArgument::U16(6),
                TransactionArgument::U32(7),
                TransactionArgument::U256([8; 32]),
                TransactionArgument::Serialized(vec![9]),
                TransactionArgument::I8(-1),
                TransactionArgument::I16(-2),
                TransactionArgument::I32(-3),
                TransactionArgument::I64(-4),
                TransactionArgument::I128(-5),
                TransactionArgument::I256([0xff; 32]),
            ],
        );
        let entry = EntryFunction::apt_transfer(AccountAddress::ONE, 5);
        let payloads: Vec<TransactionPayload> = vec![
            script.clone().into(),
            Multisig::new(
                AccountAddress::from_u8(7),
                Some(MultisigTransactionPayload::EntryFunction(entry.clone())),
            )
            .into(),
            Multisig::new(AccountAddress::from_u8(7), None).into(),
            TransactionPayload::orderless(TransactionExecutable::EntryFunction(entry.clone()), 42),
            TransactionPayload::orderless(TransactionExecutable::Script(script), 43),
            TransactionPayload::Payload(TransactionPayloadInner::V1 {
                executable: TransactionExecutable::Empty,
                extra_config: TransactionExtraConfig::V2 {
                    multisig_address: Some(AccountAddress::from_u8(7)),
                    replay_protection_nonce: None,
                    txn_limits_request: Some(UserTxnLimitsRequest::DelegatedVoter {
                        pool_address: AccountAddress::from_u8(9),
                        multipliers: RequestedMultipliers::V1 {
                            execution_multiplier_percent: 200,
                            io_multiplier_percent: 150,
                        },
                    }),
                },
            }),
        ];
        for p in payloads {
            let bytes = p.to_bcs();
            assert_eq!(TransactionPayload::from_bcs(&bytes).unwrap(), p);
        }
        // I8(-1) is one byte 0xff, after its variant 10
        assert_eq!(TransactionArgument::I8(-1).to_bcs(), [10, 0xff]);
        // an orderless payload: variant 4, V1, EntryFunction (1)
        let p = TransactionPayload::orderless(TransactionExecutable::EntryFunction(entry), 42);
        assert_eq!(p.to_bcs()[..3], [4, 0, 1]);
        assert_eq!(p.replay_protection_nonce(), Some(42));
        // the extra config: V1, no multisig, Some(42)
        assert_eq!(
            p.to_bcs()[p.to_bcs().len() - 11..],
            [0, 0, 1, 42, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn keyless_and_webauthn() {
        // helper.ts `keylessTestObject`: a KeylessPublicKey and a
        // KeylessSignature (a Groth16 certificate)
        let pk = hex::decode("12746573742e6f6964632e70726f766964657220bdc98aab184dc40bbb5c483410ccac4c0b2ef20eeac8d568cf25125e9cdafc0f").unwrap();
        let mut any = vec![3];
        any.extend_from_slice(&pk);
        let key = AnyPublicKey::from_bcs(&any).unwrap();
        assert_eq!(key, AnyPublicKey::Keyless(pk));
        assert_eq!(
            key.single_key_address().to_string(),
            "0x3d255a4ea36dfedc32205a522f440064fab38fb2d8cf727642d113cb8d43045f"
        );
        let sig = hex::decode("000028edb9b770bd33823ed3aa95d6a464ee61a6370f3662f9edb205e1fad45e3c943296fed377bcece279bd6f68649fdab2f81ca3e83b34fce490492574e2943f04e4f9bfda70c4325e4567bcb58c1a7ccbd67ff9ba618e03be794be0483141bc15a436433070367193c102fbad99c1fed866e34b1f624d64ecfd818a09aa62a41b80969800000000000000010040119893806295fa773fa806a1f5e0754055f773e8a2ca72a0442c23945c004f011c3a03ed218f246e0d758032f16de78b9c93b6868b0b81bea083c114e6d855052c7b22616c67223a225253323536222c22747970223a224a5754222c226b6964223a22746573742d727361227dea16b04c020000000020d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c97787370040be6bc1c26488a31fdb030ccd1546e0dcb6dd4ffbada797040deba21231ce894470f1aef38272fe4c77725e77945c6c3b67c6c16d29e2d3ccf4f30bf4374b0f08").unwrap();
        let mut any = vec![3];
        any.extend_from_slice(&sig);
        assert_eq!(
            AnySignature::from_bcs(&any).unwrap(),
            AnySignature::Keyless(sig.clone())
        );
        // one byte short, one byte long
        assert!(AnySignature::from_bcs(&any[..any.len() - 1]).is_err());
        any.push(0);
        assert_eq!(AnySignature::from_bcs(&any), Err(Error::TrailingData));

        // aptos-core types/src/transaction/webauthn.rs (at eb7a1a5)
        // `verify_real_partial_authenticator_assertion_response_failure`:
        // a passkey assertion over RAW_TXN_BCS_BYTES, its key from
        // ATTESTATION_OBJECT's COSE key
        let raw: Vec<u8> = [
            &[0u8; 31][..],
            &[1, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            &[0; 31],
            &[1, 13],
            b"aptos_account",
            &[14],
            b"transfer_coins",
            &[1, 7],
            &[0; 31],
            &[1, 10],
            b"aptos_coin",
            &[9],
            b"AptosCoin",
            &[0, 2, 32],
            &[0; 31],
            &[
                1, 8, 232, 3, 0, 0, 0, 0, 0, 0, 232, 3, 0, 0, 0, 0, 0, 0, 100,
            ],
            &[0, 0, 0, 0, 0, 0, 0, 128, 116, 23, 188, 190, 0, 0, 0, 89],
        ]
        .concat();
        let raw = RawTransaction::from_bcs(&raw).unwrap();
        let pk: [u8; 65] = hex::decode("04c5d2864ca7d52815f25f452b34dd0a14c38279fd1c1d93b971cb7f5180fd5b86463f085b6c8ae8071e7ecadf6ccffa588a8ae424d5a6486d4fc58546f5007dc8").unwrap().try_into().unwrap();
        let w = WebAuthnSignature::new(
            hex64("71a8d884e7f00c27b810f6e6a68e46758302039b2c57ecc0c01c6e02218f11c83edd66e393187e600aa8c7b8550b03d418940c763c747b75e49f8beb8206723c"),
            hex::decode("49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d97631d00000000").unwrap(),
            br#"{"type":"webauthn.get","challenge":"eUf1aXwdtHKnIYUXkTgHxmWtYQ_U0c3O8Ldmx3PTA_g","origin":"http://localhost:5173","crossOrigin":false}"#.to_vec(),
        );
        let key = AnyPublicKey::Secp256r1Ecdsa(pk);
        let sig = AnySignature::WebAuthn(w.clone());
        key.verify(&raw.signing_message(), &sig).unwrap();
        // another message, an empty authenticator data
        assert_eq!(key.verify(b"other", &sig), Err(Error::InvalidSignature));
        let mut bad = w.clone();
        bad.authenticator_data.clear();
        assert_eq!(
            key.verify(&raw.signing_message(), &AnySignature::WebAuthn(bad)),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            AnyPublicKey::Ed25519([0; 32]).verify(&raw.signing_message(), &sig),
            Err(Error::UnsupportedKeyType)
        );

        // a WebAuthn assertion, built here: the challenge must be the
        // base64url of SHA3-256 of the signing message
        let w = WebAuthnSignature::new(
            [1; 64],
            vec![0; 37],
            br#"{"type":"webauthn.get","challenge":"abc","origin":"x"}"#.to_vec(),
        );
        assert_eq!(w.challenge(), Some("abc"));
        assert_eq!(w.verify(&[4; 65], b"m"), Err(Error::InvalidSignature));
        let any = AnySignature::WebAuthn(w);
        assert_eq!(AnySignature::from_bcs(&any.to_bcs()).unwrap(), any);
    }
}
