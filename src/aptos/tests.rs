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
//!   rebuilt here from their fields.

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
        assert!(signed.verify());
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
        let TransactionPayload::EntryFunction(f) = &raw.payload;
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
        assert!(signed.verify());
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
        let auth = AccountAuthenticator::SingleKeyEd25519 {
            public_key: pk,
            signature,
        };
        assert_eq!(auth.address(), sender);
        let signed = SignedTransaction::new(raw, TransactionAuthenticator::SingleSender(auth));
        assert!(signed.verify());
        let bytes = signed.to_bcs();
        assert_eq!(SignedTransaction::from_bcs(&bytes).unwrap(), signed);
        // a script payload, a fee-payer authenticator
        let mut script = bytes.clone();
        script[40] = 0;
        assert_eq!(
            SignedTransaction::from_bcs(&script),
            Err(Error::UnsupportedTxType)
        );
        let auth_at = signed.raw_txn.to_bcs().len();
        let mut fee_payer = bytes.clone();
        fee_payer[auth_at] = 3;
        assert_eq!(
            SignedTransaction::from_bcs(&fee_payer),
            Err(Error::UnsupportedField)
        );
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
