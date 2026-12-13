//! Vectors from rusty-kaspa (commit
//! `eb30fc43b56c33662c45cd3d1ee69c35fc652690`): `crypto/addresses/src/lib.rs`
//! (addresses), `crypto/txscript/src/standard.rs` (scripts),
//! `crypto/hashes/src/hashers.rs` (the keyed hashers),
//! `consensus/core/src/hashing/tx.rs` (ids and hashes) and
//! `consensus/core/src/hashing/sighash.rs` (signature hashes); and Kaspa
//! mainnet transactions, see `testdata/kaspa_mainnet.json`,
//! `testdata/kaspa_mainnet_p2sh.json` and
//! `testdata/kaspa_mainnet_nonstandard.json` (`_source`). The P2SH and
//! multisig tests follow `crypto/txscript/src/standard/multisig.rs` and
//! `standard.rs` at the same commit.

use super::address::{decode_payload_to_slice, encode_payload_to_slice};
use super::tx::{B2, B3, Put};
use super::*;
use std::string::String;
use std::vec::Vec;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn h32(s: &str) -> [u8; 32] {
    h(s).try_into().unwrap()
}

fn enc(prefix: &str, version: u8, payload: &[u8]) -> String {
    let mut buf = [0u8; 128];
    let n = encode_payload_to_slice(prefix, version, payload, &mut buf).unwrap();
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

/// `crypto/addresses/src/lib.rs`, `cases()`: the test-only prefixes `a` and
/// `b` with any payload length go through the bare payload codec.
#[test]
fn rusty_kaspa_address_cases() {
    let generic: &[(&str, u8, &[u8], &str)] = &[
        ("a", 0, b"", "a:qqeq69uvrh"),
        ("a", 8, b"", "a:pq99546ray"),
        ("b", 8, b" ", "b:pqsqzsjd64fv"),
        ("b", 8, b"-", "b:pqksmhczf8ud"),
        ("b", 8, b"0", "b:pqcq53eqrk0e"),
        ("b", 8, b"1", "b:pqcshg75y0vf"),
        ("b", 8, b"-1", "b:pqknzl4e9y0zy"),
        ("b", 8, b"11", "b:pqcnzt888ytdg"),
        ("b", 8, b"abc", "b:ppskycc8txxxn2w"),
        ("b", 8, b"1234598760", "b:pqcnyve5x5unsdekxqeusxeyu2"),
        (
            "b",
            8,
            b"abcdefghijklmnopqrstuvwxyz",
            "b:ppskycmyv4nxw6rfdf4kcmtwdac8zunnw36hvamc09aqtpppz8lk",
        ),
        (
            "b",
            8,
            b"000000000000000000000000000000000000000000",
            "b:pqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrq7ag684l3",
        ),
    ];
    for &(prefix, version, payload, text) in generic {
        let (p, body) = text.split_once(':').unwrap();
        assert_eq!(p, prefix);
        assert_eq!(enc(prefix, version, payload), body, "{text}");
        let mut out = [0u8; 64];
        let (v, n) = decode_payload_to_slice(prefix, body, &mut out).unwrap();
        assert_eq!((v, &out[..n]), (version, payload), "{text}");
    }

    let ecdsa = h("ba01fc5f4e9d9879599c69a3dafdb835a7255e5f2e934e9322ecd3af190ab0f60e");
    let pk = h("5fff3c4da18f45adcdd499e44611e9fff148ba69db3c4ea2ddd955fc46a59522");
    let real: &[(Prefix, AddressVersion, &[u8], &str)] = &[
        (
            Prefix::Testnet,
            AddressVersion::PubKey,
            &[0; 32],
            "kaspatest:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhqrxplya",
        ),
        (
            Prefix::Testnet,
            AddressVersion::PubKeyEcdsa,
            &[0; 33],
            "kaspatest:qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhe837j2d",
        ),
        (
            Prefix::Testnet,
            AddressVersion::PubKeyEcdsa,
            &ecdsa,
            "kaspatest:qxaqrlzlf6wes72en3568khahq66wf27tuhfxn5nytkd8tcep2c0vrse6gdmpks",
        ),
        (
            Prefix::Mainnet,
            AddressVersion::PubKey,
            &[0; 32],
            "kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e",
        ),
        (
            Prefix::Mainnet,
            AddressVersion::PubKey,
            &pk,
            "kaspa:qp0l70zd5x85ttwd6jv7g3s3a8llzj96d8dncn4zmhv4tlzx5k2jyqh70xmfj",
        ),
    ];
    for &(prefix, version, payload, text) in real {
        let a = KaspaAddress::new(prefix, version, payload).unwrap();
        assert_eq!(a.to_string(), text);
        let mut buf = [0u8; ADDRESS_MAX_LEN];
        let n = a.encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], text.as_bytes());
        let b: KaspaAddress = text.parse().unwrap();
        assert_eq!(b, a);
        assert_eq!(b.payload(), payload);
    }
}

/// `crypto/addresses/src/lib.rs`, `test_errors`.
#[test]
fn rusty_kaspa_address_errors() {
    let bad = |s: &str| s.parse::<KaspaAddress>().unwrap_err();
    // an invalid character ('1', '|', a non-ASCII character)
    assert_eq!(
        bad("kaspa:qqqqqqqqqqqqq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"),
        Error::InvalidAddress
    );
    assert_eq!(
        bad("kaspa:qqqqqqqqqqqqq|qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"),
        Error::InvalidAddress
    );
    assert_eq!(
        bad("kaspa:qqqqqqqqqqqqq\u{81}qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"),
        Error::InvalidAddress
    );
    // an unknown prefix, a missing prefix
    assert_eq!(
        bad("kaspa1:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"),
        Error::UnsupportedNetwork
    );
    assert_eq!(
        bad("kaspaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"),
        Error::InvalidAddress
    );
    // a changed checksum, a missing character
    assert_eq!(
        bad("kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4l"),
        Error::BadChecksum
    );
    assert_eq!(
        bad("kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"),
        Error::BadChecksum
    );
    // the checksum is bound to the prefix
    assert_eq!(
        bad("kaspatest:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"),
        Error::BadChecksum
    );
    // a valid checksum over a payload of the wrong length or version
    let short = std::format!("kaspa:{}", enc("kaspa", 0, &[0; 31]));
    assert_eq!(bad(&short), Error::InvalidLength);
    let v2 = std::format!("kaspa:{}", enc("kaspa", 2, &[0; 32]));
    assert_eq!(bad(&v2), Error::UnsupportedAddressVersion(2));
    // uppercase is not accepted
    assert!(
        "KASPA:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQKX9AWP4E"
            .parse::<KaspaAddress>()
            .is_err()
    );
}

/// `crypto/txscript/src/standard.rs`,
/// `test_extract_address_and_encode_script`.
#[test]
fn rusty_kaspa_address_scripts() {
    let cases = [
        (
            Prefix::Mainnet,
            "207bc04196f1125e4f2676cd09ed14afb77223b1f62177da5488346323eaa91a69ac",
            "kaspa:qpauqsvk7yf9unexwmxsnmg547mhyga37csh0kj53q6xxgl24ydxjsgzthw5j",
        ),
        (
            Prefix::Testnet,
            "21ba01fc5f4e9d9879599c69a3dafdb835a7255e5f2e934e9322ecd3af190ab0f60eab",
            "kaspatest:qxaqrlzlf6wes72en3568khahq66wf27tuhfxn5nytkd8tcep2c0vrse6gdmpks",
        ),
    ];
    for (prefix, script, text) in cases {
        let a = KaspaAddress::from_script(prefix, 0, &h(script)).unwrap();
        assert_eq!(a.to_string(), text);
        assert_eq!(a.script().as_bytes(), &h(script)[..]);
        assert_eq!(a.script_version(), 0);
    }
    // a non-standard script, an unknown script version
    assert_eq!(
        KaspaAddress::from_script(
            Prefix::Testnet,
            0,
            &h("2001fc5f4e9d9879599c69a3dafdb835a7255e5f2e934e9322ecd3af190ab0f60eab")
        ),
        Err(Error::UnsupportedScript)
    );
    assert_eq!(
        KaspaAddress::from_script(
            Prefix::Mainnet,
            1,
            &h("207bc04196f1125e4f2676cd09ed14afb77223b1f62177da5488346323eaa91a69ac")
        ),
        Err(Error::UnsupportedScript)
    );
}

fn mainnet() -> serde_json::Value {
    serde_json::from_str(include_str!("../../testdata/kaspa_mainnet.json")).unwrap()
}

/// Every output and spent output of the mainnet fixtures: the address the
/// node shows for a script is the one derived here, and back.
#[test]
fn mainnet_address_scripts() {
    let v = mainnet();
    let mut seen = 0;
    for t in v["transactions"].as_array().unwrap() {
        for o in t["rpc"]["outputs"].as_array().unwrap() {
            let spk = &o["scriptPublicKey"];
            let script = h(spk["scriptPublicKey"].as_str().unwrap());
            let text = o["verboseData"]["scriptPublicKeyAddress"].as_str().unwrap();
            let a = KaspaAddress::from_script(Prefix::Mainnet, 0, &script).unwrap();
            assert_eq!(a.to_string(), text);
            let b: KaspaAddress = text.parse().unwrap();
            assert_eq!(b.script().as_bytes(), &script[..]);
            seen += 1;
        }
    }
    // the P2SH output of 61d45412...
    assert!(seen >= 3);
    let p2sh: KaspaAddress = "kaspa:pq8dkumr0n8rng47qwmnl3zptyg9c060f3y8tt4qkx4mkllhqhjjqpwxzewh0"
        .parse()
        .unwrap();
    assert_eq!(p2sh.version(), AddressVersion::ScriptHash);
    assert_eq!(
        p2sh.script().as_bytes(),
        &h("aa200edb73637cce39a2be03b73fc44159105c3f4f4c4875aea0b1abbb7ff705e52087")[..]
    );
}

/// `crypto/hashes/src/hashers.rs`, `test_vectors` and `test_blake3_vectors`:
/// each hasher is fed the inputs one after another, the digest checked
/// after each.
#[test]
fn rusty_kaspa_hashers() {
    let inputs: [&[u8]; 5] = [
        &[],
        &[1],
        &[
            5, 199, 126, 44, 71, 32, 82, 139, 122, 217, 43, 48, 52, 112, 40, 209, 180, 83, 139,
            231, 72, 48, 136, 48, 168, 226, 133, 7, 60, 4, 160, 205,
        ],
        &[42; 64],
        &[0; 8],
    ];
    let b2 = [
        (
            &b"TransactionHash"[..],
            [
                "50272a9e37c728026f93d0eda6ab4467f627338b879076483c88d291193cb3bf",
                "f9bf7e04c712621a0f4bb75d763f9ef5f73af6c438fd15b80744393bc96398ad",
                "8e791f3edcc92b71b8de2778efbc4666ee5bd146acbe8723a55bca26b022b0e0",
                "a6dab1a3088548c62d13a082fa28e870fdbbe51adcd8c364e2ea37e473c04d81",
                "3b79b78b967233843ad30f707b165eb3d6a91af8338076be8755c46a963c3d1d",
            ],
        ),
        (
            b"TransactionID",
            [
                "e5f65efda0894d2b0590c2e9e46e9acc03032f505a1522f5e8c78c5ec70b1d9c",
                "aea52cf5e5a13da13a52dd69abd636eb1b0f86e58bc1dda6b17886b94593415a",
                "a50a2f87bdce075740189e9e23907ae22b5addbd875ccb70c116811b1fa5fb18",
                "0db7a485f7013a346a8f7f5caf73d52ca3c3b5ee101ad8753adedd4235b7236b",
                "2afc9c855854b0a6e94a722c3451d0cdfc8c11748b78ef65b9786f87b48d0d07",
            ],
        ),
        (
            b"TransactionSigningHash",
            [
                "34c75037ad62740d4b3228f88f844f7901c07bfacd55a045be518eabc15e52ce",
                "8523b0471bcbea04575ccaa635eef9f9114f2890bda54367e5ff8caa3878bf82",
                "a51c49d9eb3d13f9de16e1aa8d1ff17668d55633ce00f36a643ac714b0fb137f",
                "487f199ef74c3e893e85bd37770e6334575a2d4d113b2e10474593c49807de93",
                "6392adc33a8e24e9a0a0c4c5f07f9c1cc958ad40c16d7a9a276e374cebb4e32b",
            ],
        ),
    ];
    for (key, want) in b2 {
        let mut hasher = B2::new(key);
        for (data, want) in inputs.iter().zip(want) {
            hasher.put(data);
            assert_eq!(hex::encode(hasher.clone().finish()), want);
        }
    }
    let ecdsa = [
        "b31ad1fbbe41b0e2a90e07c84708b38ba581f0c0e9185416913a04fb6d342027",
        "c43e1f75ea9df6379b56a95074c2b6289ed8c5a01fff2d49d9d44ad5575c164b",
        "49085f99fa0084b5436663f757a5916b1e4290c3321707fb76921ed4e47844ec",
        "3f887e866428de813c1d0463b14eef3ca1363c8187e917dda1eee0ec5996490b",
        "56de89a8c75f0fee2de61b11ab05d0d42e29ed50879467cf128dd80800a52ada",
    ];
    // the ECDSA hasher is SHA-256 prefixed with the SHA-256 of its domain
    let mut acc = Vec::new();
    for (data, want) in inputs.iter().zip(ecdsa) {
        acc.extend_from_slice(data);
        let mut pre = crate::hash::sha256_once(b"TransactionSigningHashECDSA").to_vec();
        pre.extend_from_slice(&acc);
        assert_eq!(hex::encode(crate::hash::sha256_once(&pre)), want);
    }
    let payload = [
        "9c0ca2acb45e92ffe6ceb4ae29188b35c82d9676cdd3ce067fd6ccc30a9c4a38",
        "a69883bfb2bb000249639d8bbf5019fd08ceb7daa7a86f170530522dfedba124",
        "04d7abe0495ff2c520f93ed31bb37f58a9375abb48d50b163864335af8d834de",
        "5a4aa21c7235ec3edb7bd198b576f78cca6c5027dd7938ed41e74ae982858021",
        "d6e0e23e9130b0e44734f3639489e22e7f7d928f474386599db6fca3b02d6295",
    ];
    let mut hasher = B3::new(b"PayloadDigest");
    let mut acc = Vec::new();
    for (data, want) in inputs.iter().zip(payload) {
        hasher.put(data);
        acc.extend_from_slice(data);
        assert_eq!(hex::encode(hasher.clone().finish()), want);
        assert_eq!(hex::encode(payload_digest(&acc)), want);
    }
}

/// `consensus/core/src/hashing/tx.rs`, `test_transaction_hashing`: the id
/// and hash of each transaction.
#[test]
fn rusty_kaspa_transaction_hashing() {
    let prev = h32("59b3d6dc6cdc660c389c3fdb5704c48c598d279cdf1bab54182db586a4c95dd5");
    let in0 = [TxInputRef::new(Outpoint::new([0; 32], 2), &[1, 2], 7, 5)];
    let in1 = [TxInputRef::new(Outpoint::new(prev, 2), &[1, 2], 7, 5)];
    let outs = [TxOutputRef::new(1564, 7, &[1, 2, 3, 4, 5])];
    let tx = |version, inputs, outputs, lock_time, subnetwork_id, gas, payload, mass| {
        let mut t = TxRef::new(version, inputs, outputs);
        t.lock_time = lock_time;
        t.subnetwork_id = subnetwork_id;
        t.gas = gas;
        t.payload = payload;
        t.storage_mass = mass;
        t
    };
    let native = SUBNETWORK_ID_NATIVE;
    let registry = SUBNETWORK_ID_REGISTRY;
    let v1a = [TxInputRef::new(Outpoint::default(), &[], 0, 0).with_compute_budget(111)];
    let v1b = [TxInputRef::new(Outpoint::default(), &[], 0, 0).with_compute_budget(222)];
    // tests 13 and 14: a signature operation count, which version 1 ignores
    let v1c = [TxInputRef::new(Outpoint::default(), &[], 0, 111)];
    let v1d = [TxInputRef::new(Outpoint::default(), &[], 0, 222)];
    let cases: &[(TxRef<'_>, &str, &str)] = &[
        (
            tx(0, &[], &[], 0, native, 0, &[], 0),
            "2c18d5e59ca8fc4c23d9560da3bf738a8f40935c11c162017fbf2c907b7e665c",
            "c9e29784564c269ce2faaffd3487cb4684383018ace11133de082dce4bb88b0b",
        ),
        (
            tx(0, &in0, &[], 0, native, 0, &[], 0),
            "b2d65ae36e123eb73f253176d7234a57656b84d0d60b9fc746ab0d0f085c9cc7",
            "7d9f7cfdd77f236a41895ac5cdda2fa42f7122964ba995fdfacebce54efad7e8",
        ),
        (
            tx(0, &in0, &outs, 0, native, 0, &[], 0),
            "67289b12146d1b5ef384332137399791a5cfe89506ff31688b0d95ae821d0a0c",
            "492279c0ed5018aa00b0b2d42c1c42350285f2e689236a81829edaf818e30fdb",
        ),
        (
            tx(0, &in0, &outs, 54, native, 3, &[], 0),
            "7cd34b788d7d230970d4bfd955c34c5abc49e3bcdd5adb03a77bb71d05554401",
            "de319664ee9f4197e89be0d0e08b2b6cac110efc2cf107de1fbc6bd2ce29d545",
        ),
        (
            tx(0, &in1, &outs, 54, native, 3, &[], 0),
            "c9dd78e818445f617a28348d6db752142e2fab440effa58140ad2773e638b628",
            "1be9978bcab9424f15adac6fca0a64c3f56344a7cd0ec92a225496e19a0d122c",
        ),
        (
            tx(0, &[], &outs, 54, SUBNETWORK_ID_COINBASE, 3, &[], 0),
            "2578783ec93c3a02414a228e10b1b5af298623254775f972f97df08d4ec28c8f",
            "dffa96c75ef9d17520991fc6d88813531e230488e75b65f65ce958f2d54d2451",
        ),
        (
            tx(0, &in1, &outs, 54, registry, 3, &[], 0),
            "3f6cea6d7ac8f6b2f86209fa748ea0ef5a1d5d380d43b79e77d52e770bb9a7b9",
            "9abf01c6c312dd984ff19c23bec85e8678e6ea34041fe3c5de52fd9344adac63",
        ),
        (
            tx(0, &in1, &outs, 54, registry, 3, &[1, 2, 3], 0),
            "4acda997dfb31c6518224c9ac00d0777fc7cbecdab461be3c0816b1cba19a056",
            "f0bb137ed71a91445ddf9224c76f755153a296eeb4fdc29b8393ddd81bf34ce6",
        ),
        (
            tx(0, &in1, &outs, 54, registry, 3, &[1, 2, 3], 5),
            "4acda997dfb31c6518224c9ac00d0777fc7cbecdab461be3c0816b1cba19a056",
            "ced89bbf642cda42d29d9518d16e35cbbf85d10e1ab106b7dc2e0a821308ac91",
        ),
        (
            tx(1, &in1, &outs, 54, registry, 3, &[1, 2, 3], 0),
            "a08a500b21be3e692c080b14e399fcfa2cfa01b25c08f2f8e7414d1c116e8d18",
            "773f5582d847a1c48947eb4e6e6ac569f90f0f9d979b4c939b72ef008f025e02",
        ),
        (
            tx(1, &v1a, &[], 0, native, 0, &[], 0),
            "5978e7aa1a9ba8fdf12dae6aa39aa198a91985e91192b291e207d4d6246349e6",
            "c41c18964aab2abe309a79de3dcf0353eee216e29ab83448cbec0c4c5792056c",
        ),
        (
            tx(1, &v1b, &[], 0, native, 0, &[], 0),
            "5978e7aa1a9ba8fdf12dae6aa39aa198a91985e91192b291e207d4d6246349e6",
            "415dfbc5b38e5805e20831d43a49bc770f4f591b00964ac922d108f6a224c590",
        ),
        (
            tx(1, &v1c, &[], 0, native, 0, &[], 0),
            "5978e7aa1a9ba8fdf12dae6aa39aa198a91985e91192b291e207d4d6246349e6",
            "55724643b090b9a1c1b9b93b03ffac9cb1bd913a1cf0605a36509322af825864",
        ),
        (
            tx(1, &v1d, &[], 0, native, 0, &[], 0),
            "5978e7aa1a9ba8fdf12dae6aa39aa198a91985e91192b291e207d4d6246349e6",
            "55724643b090b9a1c1b9b93b03ffac9cb1bd913a1cf0605a36509322af825864",
        ),
    ];
    for (i, (t, id, hash)) in cases.iter().enumerate() {
        assert_eq!(hex::encode(t.id()), *id, "id {}", i + 1);
        assert_eq!(hex::encode(t.hash()), *hash, "hash {}", i + 1);
        let mut buf = [0u8; 512];
        let n = t.serialize_to_slice(&mut buf).unwrap();
        assert_eq!(n, t.serialized_len());
        let mut b = B2::new(b"TransactionHash");
        b.put(&buf[..n]);
        assert_eq!(hex::encode(b.finish()), *hash);
        assert_eq!(
            t.serialize_to_slice(&mut buf[..n - 1]),
            Err(Error::BufferTooSmall)
        );
    }
}

/// `consensus/core/src/hashing/sighash.rs`, `test_signature_hash`: each
/// case modifies one field of a three-input transaction before hashing.
#[test]
fn rusty_kaspa_signature_hashes() {
    #[derive(Clone, Copy)]
    enum Modify {
        None,
        Output(usize),
        Input(usize),
        ComputeBudget(usize),
        SigOpCount(usize),
        AmountSpent(usize),
        PrevScript(usize),
        Sequence(usize),
        Payload,
        Gas,
        SubnetworkId,
    }
    #[derive(Clone, Copy)]
    enum Base {
        Native,
        NativeV1,
        Subnetwork,
    }
    use Modify as M;
    let prev = h32("880eb9819a31821d9d2399e2f35e2433b72637e393d71ecc9b8d0250f49153c3");
    let spk1 = h("208325613d2eeaf7176ac6c670b13c0043156c427438ed72d74b7800862ad884e8ac");
    let spk2 = h("20fcef4c106cf11135bbd70f02a726a92162d2fb8b22f0469126f800862ad884e8ac");
    let all = SigHashType::ALL;
    let none = SigHashType::NONE;
    let single = SigHashType::SINGLE;
    let all_acp = SigHashType::ALL_ANYONE_CAN_PAY;
    let none_acp = SigHashType::NONE_ANYONE_CAN_PAY;
    let single_acp = SigHashType::SINGLE_ANYONE_CAN_PAY;
    let cases: &[(&str, Base, SigHashType, usize, Modify, &str)] = &[
        (
            "native-all-0",
            Base::Native,
            all,
            0,
            M::None,
            "03b7ac6927b2b67100734c3cc313ff8c2e8b3ce3e746d46dd660b706a916b1f5",
        ),
        (
            "native-all-0-modify-input-1",
            Base::Native,
            all,
            0,
            M::Input(1),
            "a9f563d86c0ef19ec2e4f483901d202e90150580b6123c3d492e26e7965f488c",
        ),
        (
            "native-all-0-modify-compute-mass-1",
            Base::Native,
            all,
            0,
            M::ComputeBudget(1),
            "03b7ac6927b2b67100734c3cc313ff8c2e8b3ce3e746d46dd660b706a916b1f5",
        ),
        (
            "native-v1-all-0-modify-sigopcount-0",
            Base::NativeV1,
            all,
            0,
            M::SigOpCount(0),
            "5b2657524be672e019897646b56da3d192b453d78ae5e6e5c07f029a69f5f075",
        ),
        (
            "native-v1-all-0-modify-sigopcount-1",
            Base::NativeV1,
            all,
            0,
            M::SigOpCount(1),
            "5b2657524be672e019897646b56da3d192b453d78ae5e6e5c07f029a69f5f075",
        ),
        (
            "native-v1-all-0-modify-compute-budget-0",
            Base::NativeV1,
            all,
            0,
            M::ComputeBudget(0),
            "5b2657524be672e019897646b56da3d192b453d78ae5e6e5c07f029a69f5f075",
        ),
        (
            "native-v1-all-0-modify-compute-budget-1",
            Base::NativeV1,
            all,
            0,
            M::ComputeBudget(1),
            "5b2657524be672e019897646b56da3d192b453d78ae5e6e5c07f029a69f5f075",
        ),
        (
            "native-all-0-modify-output-1",
            Base::Native,
            all,
            0,
            M::Output(1),
            "aad2b61bd2405dfcf7294fc2be85f325694f02dda22d0af30381cb50d8295e0a",
        ),
        (
            "native-all-0-modify-sequence-1",
            Base::Native,
            all,
            0,
            M::Sequence(1),
            "0818bd0a3703638d4f01014c92cf866a8903cab36df2fa2506dc0d06b94295e8",
        ),
        (
            "native-all-anyonecanpay-0",
            Base::Native,
            all_acp,
            0,
            M::None,
            "24821e466e53ff8e5fa93257cb17bb06131a48be4ef282e87f59d2bdc9afebc2",
        ),
        (
            "native-all-anyonecanpay-0-modify-input-0",
            Base::Native,
            all_acp,
            0,
            M::Input(0),
            "d09cb639f335ee69ac71f2ad43fd9e59052d38a7d0638de4cf989346588a7c38",
        ),
        (
            "native-all-anyonecanpay-0-modify-input-1",
            Base::Native,
            all_acp,
            0,
            M::Input(1),
            "24821e466e53ff8e5fa93257cb17bb06131a48be4ef282e87f59d2bdc9afebc2",
        ),
        (
            "native-all-anyonecanpay-0-modify-sequence",
            Base::Native,
            all_acp,
            0,
            M::Sequence(1),
            "24821e466e53ff8e5fa93257cb17bb06131a48be4ef282e87f59d2bdc9afebc2",
        ),
        (
            "native-none-0",
            Base::Native,
            none,
            0,
            M::None,
            "38ce4bc93cf9116d2e377b33ff8449c665b7b5e2f2e65303c543b9afdaa4bbba",
        ),
        (
            "native-none-0-modify-output-1",
            Base::Native,
            none,
            0,
            M::Output(1),
            "38ce4bc93cf9116d2e377b33ff8449c665b7b5e2f2e65303c543b9afdaa4bbba",
        ),
        (
            "native-none-0-modify-sequence-0",
            Base::Native,
            none,
            0,
            M::Sequence(0),
            "d9efdd5edaa0d3fd0133ee3ab731d8c20e0a1b9f3c0581601ae2075db1109268",
        ),
        (
            "native-none-0-modify-sequence-1",
            Base::Native,
            none,
            0,
            M::Sequence(1),
            "38ce4bc93cf9116d2e377b33ff8449c665b7b5e2f2e65303c543b9afdaa4bbba",
        ),
        (
            "native-none-anyonecanpay-0",
            Base::Native,
            none_acp,
            0,
            M::None,
            "06aa9f4239491e07bb2b6bda6b0657b921aeae51e193d2c5bf9e81439cfeafa0",
        ),
        (
            "native-none-anyonecanpay-0-modify-amount-spent",
            Base::Native,
            none_acp,
            0,
            M::AmountSpent(0),
            "f07f45f3634d3ea8c0f2cb676f56e20993edf9be07a83bf0dfdb3debcf1441bf",
        ),
        (
            "native-none-anyonecanpay-0-modify-script-public-key",
            Base::Native,
            none_acp,
            0,
            M::PrevScript(0),
            "20a525c54dc33b2a61201f05233c086dbe8e06e9515775181ed96550b4f2d714",
        ),
        (
            "native-single-0",
            Base::Native,
            single,
            0,
            M::None,
            "44a0b407ff7b239d447743dd503f7ad23db5b2ee4d25279bd3dffaf6b474e005",
        ),
        (
            "native-single-0-modify-output-1",
            Base::Native,
            single,
            0,
            M::Output(1),
            "44a0b407ff7b239d447743dd503f7ad23db5b2ee4d25279bd3dffaf6b474e005",
        ),
        (
            "native-single-0-modify-sequence-0",
            Base::Native,
            single,
            0,
            M::Sequence(0),
            "83796d22879718eee1165d4aace667bb6778075dab579c32c57be945f466a451",
        ),
        (
            "native-single-0-modify-sequence-1",
            Base::Native,
            single,
            0,
            M::Sequence(1),
            "44a0b407ff7b239d447743dd503f7ad23db5b2ee4d25279bd3dffaf6b474e005",
        ),
        (
            "native-single-2-no-corresponding-output",
            Base::Native,
            single,
            2,
            M::None,
            "022ad967192f39d8d5895d243e025ec14cc7a79708c5e364894d4eff3cecb1b0",
        ),
        (
            "native-single-2-no-corresponding-output-modify-output-1",
            Base::Native,
            single,
            2,
            M::Output(1),
            "022ad967192f39d8d5895d243e025ec14cc7a79708c5e364894d4eff3cecb1b0",
        ),
        (
            "native-single-anyonecanpay-0",
            Base::Native,
            single_acp,
            0,
            M::None,
            "43b20aba775050cf9ba8d5e48fc7ed2dc6c071d23f30382aea58b7c59cfb8ed7",
        ),
        (
            "native-single-anyonecanpay-2-no-corresponding-output",
            Base::Native,
            single_acp,
            2,
            M::None,
            "846689131fb08b77f83af1d3901076732ef09d3f8fdff945be89aa4300562e5f",
        ),
        (
            "native-all-0-modify-payload",
            Base::Native,
            all,
            0,
            M::Payload,
            "72ea6c2871e0f44499f1c2b556f265d9424bfea67cca9cb343b4b040ead65525",
        ),
        (
            "subnetwork-all-0",
            Base::Subnetwork,
            all,
            0,
            M::None,
            "b2f421c933eb7e1a91f1d9e1efa3f120fe419326c0dbac487752189522550e0c",
        ),
        (
            "subnetwork-all-modify-payload",
            Base::Subnetwork,
            all,
            0,
            M::Payload,
            "12ab63b9aea3d58db339245a9b6e9cb6075b2253615ce0fb18104d28de4435a1",
        ),
        (
            "subnetwork-all-modify-gas",
            Base::Subnetwork,
            all,
            0,
            M::Gas,
            "2501edfc0068d591160c4bd98646c6e6892cdc051182a8be3ccd6d67f104fd17",
        ),
        (
            "subnetwork-all-subnetwork-id",
            Base::Subnetwork,
            all,
            0,
            M::SubnetworkId,
            "a5d1230ede0dfcfd522e04123a7bcd721462fed1d3a87352031a4f6e3c4389b6",
        ),
    ];
    for &(name, base, hash_type, index, modify, want) in cases {
        let v1 = matches!(base, Base::NativeV1);
        let mut inputs: Vec<TxInputRef<'_>> = (0..3u32)
            .map(|i| {
                let input = TxInputRef::new(Outpoint::new(prev, i), &[], u64::from(i), 0);
                if v1 {
                    input.with_compute_budget([11, 22, 33][i as usize])
                } else {
                    input
                }
            })
            .collect();
        let mut outputs = [
            TxOutputRef::new(300, 0, &spk2),
            TxOutputRef::new(300, 0, &spk1),
        ];
        let mut amounts = [100u64, 200, 300];
        let mut scripts: [Vec<u8>; 3] = [spk1.clone(), spk2.clone(), spk2.clone()];
        let mut payload: &[u8] = &[];
        let mut gas = 0;
        let mut subnetwork_id = SUBNETWORK_ID_NATIVE;
        if matches!(base, Base::Subnetwork) {
            subnetwork_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            gas = 250;
            payload = &[10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];
        }
        match modify {
            M::None => {}
            M::Output(i) => outputs[i].value = 100,
            M::Input(i) => inputs[i].previous_outpoint.index = 2,
            // rusty-kaspa replaces the commitment by a compute budget
            M::ComputeBudget(i) => {
                inputs[i].compute_budget = 1234;
                inputs[i].sig_op_count = 0;
            }
            M::SigOpCount(i) => {
                inputs[i].sig_op_count = 123;
                inputs[i].compute_budget = 0;
            }
            M::AmountSpent(i) => amounts[i] = 666,
            M::PrevScript(i) => scripts[i].extend_from_slice(&[1, 2, 3]),
            M::Sequence(i) => inputs[i].sequence = 12345,
            M::Payload => payload = &[6, 6, 6, 4, 2, 0, 1, 3, 3, 7],
            M::Gas => gas = 1234,
            M::SubnetworkId => {
                subnetwork_id = [6, 6, 6, 4, 2, 0, 1, 3, 3, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            }
        }
        let mut tx = TxRef::new(u16::from(v1), &inputs, &outputs);
        tx.lock_time = 1615462089000;
        tx.subnetwork_id = subnetwork_id;
        tx.gas = gas;
        tx.payload = payload;
        let spent = SpentOutput::new(amounts[index], 0, &scripts[index]);
        let mut reused = SigHashReusedValues::new();
        let got = tx
            .signature_hash(index, &spent, hash_type, &mut reused)
            .unwrap();
        assert_eq!(hex::encode(got), want, "{name}");
        // the cache filled by this input gives the same hash again
        let again = tx
            .signature_hash(index, &spent, hash_type, &mut reused)
            .unwrap();
        assert_eq!(again, got, "{name}");
        // and the ECDSA hash is the domain-prefixed SHA-256 of it
        let ecdsa = tx
            .ecdsa_signature_hash(index, &spent, hash_type, &mut reused)
            .unwrap();
        let mut pre = crate::hash::sha256_once(b"TransactionSigningHashECDSA").to_vec();
        pre.extend_from_slice(&got);
        assert_eq!(ecdsa, crate::hash::sha256_once(&pre));
    }
}

#[test]
fn sighash_types_and_cache() {
    for b in 0..=255u8 {
        let ok = [0x01, 0x02, 0x04, 0x81, 0x82, 0x84].contains(&b);
        assert_eq!(SigHashType::from_u8(b).is_ok(), ok, "{b:#x}");
        if ok {
            assert_eq!(SigHashType::from_u8(b).unwrap().to_u8(), b);
        }
    }
    // a cache is filled once: hashing another transaction with it reuses
    // the first one's shared parts (the documented misuse)
    let spk = [0x51u8];
    let a_in = [TxInputRef::new(Outpoint::new([1; 32], 0), &[], 0, 1)];
    let b_in = [TxInputRef::new(Outpoint::new([2; 32], 0), &[], 0, 1)];
    let outs = [TxOutputRef::new(1, 0, &spk)];
    let a = TxRef::new(0, &a_in, &outs);
    let b = TxRef::new(0, &b_in, &outs);
    let spent = SpentOutput::new(5, 0, &spk);
    let mut shared = SigHashReusedValues::new();
    let ha = a
        .signature_hash(0, &spent, SigHashType::ALL, &mut shared)
        .unwrap();
    let hb_stale = b
        .signature_hash(0, &spent, SigHashType::ALL, &mut shared)
        .unwrap();
    let hb = b
        .signature_hash(0, &spent, SigHashType::ALL, &mut SigHashReusedValues::new())
        .unwrap();
    assert_ne!(ha, hb);
    assert_ne!(hb_stale, hb);
    // anyone-can-pay leaves the cache alone
    let mut fresh = SigHashReusedValues::new();
    b.signature_hash(0, &spent, SigHashType::ALL_ANYONE_CAN_PAY, &mut fresh)
        .unwrap();
    assert_eq!(
        b.signature_hash(0, &spent, SigHashType::ALL, &mut fresh)
            .unwrap(),
        hb
    );
    assert_eq!(
        a.signature_hash(1, &spent, SigHashType::ALL, &mut fresh),
        Err(Error::InputIndex)
    );
}

struct Fixture {
    id: String,
    hash: String,
    version: u16,
    inputs: Vec<(Outpoint, Vec<u8>, u64, u8, u16)>,
    outputs: Vec<(u64, u16, Vec<u8>)>,
    lock_time: u64,
    subnetwork_id: SubnetworkId,
    gas: u64,
    payload: Vec<u8>,
    mass: u64,
    utxos: Vec<(u64, Vec<u8>)>,
}

fn fixtures() -> Vec<Fixture> {
    let s = |v: &serde_json::Value| v.as_str().unwrap().to_owned();
    let u = |v: &serde_json::Value| v.as_u64().unwrap();
    mainnet()["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let r = &t["rpc"];
            Fixture {
                id: s(&r["verboseData"]["transactionId"]),
                hash: s(&r["verboseData"]["hash"]),
                version: u(&r["version"]) as u16,
                inputs: r["inputs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| {
                        (
                            Outpoint::new(
                                h32(i["previousOutpoint"]["transactionId"].as_str().unwrap()),
                                u(&i["previousOutpoint"]["index"]) as u32,
                            ),
                            h(i["signatureScript"].as_str().unwrap()),
                            u(&i["sequence"]),
                            u(&i["sigOpCount"]) as u8,
                            u(&i["computeBudget"]) as u16,
                        )
                    })
                    .collect(),
                outputs: r["outputs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|o| {
                        let spk = &o["scriptPublicKey"];
                        (
                            u(&o["amount"]),
                            u(&spk["version"]) as u16,
                            h(spk["scriptPublicKey"].as_str().unwrap()),
                        )
                    })
                    .collect(),
                lock_time: u(&r["lockTime"]),
                subnetwork_id: h(r["subnetworkId"].as_str().unwrap()).try_into().unwrap(),
                gas: u(&r["gas"]),
                payload: h(r["payload"].as_str().unwrap()),
                mass: u(&r["mass"]),
                utxos: t["utxos"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| (u(&x["amount"]), h(x["script_public_key"].as_str().unwrap())))
                    .collect(),
            }
        })
        .collect()
}

/// Mainnet transactions (version 0 with 29 inputs; version 0 with a
/// storage mass commitment and a P2SH output; version 1 in a user
/// subnetwork with a payload and a compute budget): rebuilt here, their id
/// and hash are the node's, and every input's Schnorr signature verifies
/// against the signature hash computed from the spent outputs.
#[test]
fn mainnet_transactions() {
    let all = fixtures();
    assert_eq!(all.len(), 3);
    let mut checked = 0;
    for f in &all {
        let inputs: Vec<TxInputRef<'_>> = f
            .inputs
            .iter()
            .map(|(op, sig, seq, ops, budget)| {
                TxInputRef::new(*op, sig, *seq, *ops).with_compute_budget(*budget)
            })
            .collect();
        let outputs: Vec<TxOutputRef<'_>> = f
            .outputs
            .iter()
            .map(|(v, ver, s)| TxOutputRef::new(*v, *ver, s))
            .collect();
        let mut tx = TxRef::new(f.version, &inputs, &outputs);
        tx.lock_time = f.lock_time;
        tx.subnetwork_id = f.subnetwork_id;
        tx.gas = f.gas;
        tx.payload = &f.payload;
        tx.storage_mass = f.mass;
        assert_eq!(hex::encode(tx.id()), f.id);
        assert_eq!(hex::encode(tx.hash()), f.hash, "{}", f.id);
        let mut reused = SigHashReusedValues::new();
        for (i, (amount, script)) in f.utxos.iter().enumerate() {
            let spent = SpentOutput::new(*amount, 0, script);
            tx.verify_input(i, &spent, &mut reused).unwrap();
            // a changed amount breaks the signature
            let wrong = SpentOutput::new(amount + 1, 0, script);
            assert_eq!(
                tx.verify_input(i, &wrong, &mut reused),
                Err(Error::SignatureVerification(i))
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 31);
    assert!(all.iter().any(|f| f.version == 1 && !f.payload.is_empty()));
    assert!(all.iter().any(|f| f.version == 0 && f.mass > 0));
}

/// Signing and verifying, Schnorr and ECDSA, for every hash type; the
/// signature hashes are checked against an independent verifier
/// (`bip340_verify`, `SecpPublicKey::verify`) with the hashes computed
/// above.
#[test]
fn sign_and_verify() {
    use crate::crypto::secp256k1::{SecpPrivateKey, bip340_verify};
    let key = SecpPrivateKey::from_bytes(&[0x11; 32]).unwrap();
    let other = SecpPrivateKey::from_bytes(&[0x22; 32]).unwrap();
    let schnorr = p2pk_address(Prefix::Mainnet, &key).script();
    let ecdsa = p2pk_ecdsa_address(Prefix::Mainnet, &key).script();
    assert_eq!(ecdsa.len(), 35);
    let outs = [
        TxOutputRef::new(5, 0, &schnorr),
        TxOutputRef::new(6, 0, &ecdsa),
    ];
    for version in [0u16, 1] {
        for t in [0x01, 0x02, 0x04, 0x81, 0x82, 0x84] {
            let hash_type = SigHashType::from_u8(t).unwrap();
            let spent = [
                SpentOutput::new(10, 0, &schnorr),
                SpentOutput::new(20, 0, &ecdsa),
            ];
            let unsigned = [
                TxInputRef::new(Outpoint::new([3; 32], 0), &[], 0, 1).with_compute_budget(10),
                TxInputRef::new(Outpoint::new([3; 32], 1), &[], 0, 1).with_compute_budget(10),
            ];
            let tx = TxRef::new(version, &unsigned, &outs);
            let mut r = SigHashReusedValues::new();
            let s0 = tx
                .sign_input(0, &spent[0], &key, hash_type, &mut r)
                .unwrap();
            let s1 = tx
                .sign_input(1, &spent[1], &key, hash_type, &mut r)
                .unwrap();
            assert_eq!(s0[0], 0x41);
            assert_eq!(s0[65], t);
            let h0 = tx.signature_hash(0, &spent[0], hash_type, &mut r).unwrap();
            assert!(bip340_verify(
                &key.xonly_public_key(),
                &h0,
                &s0[1..65].try_into().unwrap()
            ));
            let h1 = tx
                .ecdsa_signature_hash(1, &spent[1], hash_type, &mut r)
                .unwrap();
            assert!(key.public_key().verify(
                &h1,
                &s1[1..33].try_into().unwrap(),
                &s1[33..65].try_into().unwrap()
            ));
            assert_eq!(
                tx.sign_input(0, &spent[0], &other, hash_type, &mut r),
                Err(Error::KeyNotInvolved)
            );
            let signed = [
                TxInputRef::new(Outpoint::new([3; 32], 0), &s0, 0, 1).with_compute_budget(10),
                TxInputRef::new(Outpoint::new([3; 32], 1), &s1, 0, 1).with_compute_budget(10),
            ];
            let stx = TxRef::new(version, &signed, &outs);
            assert_eq!(stx.id(), tx.id());
            let mut r = SigHashReusedValues::new();
            stx.verify_input(0, &spent[0], &mut r).unwrap();
            stx.verify_input(1, &spent[1], &mut r).unwrap();
            // swapped signatures fail
            let swapped = [signed[1], signed[0]];
            let swapped = TxRef::new(version, &swapped, &outs);
            let mut r = SigHashReusedValues::new();
            assert!(swapped.verify_input(0, &spent[0], &mut r).is_err());
            assert_eq!(tx.verify_input(0, &spent[0], &mut r), Err(Error::NotSigned));
        }
    }
    // a P2SH output cannot be signed here
    let p2sh = KaspaAddress::p2sh_from_redeem_script(Prefix::Mainnet, &[0x51]).script();
    let inp = [TxInputRef::new(Outpoint::default(), &[], 0, 1)];
    let tx = TxRef::new(0, &inp, &[]);
    assert_eq!(
        tx.sign_input(
            0,
            &SpentOutput::new(1, 0, &p2sh),
            &key,
            SigHashType::ALL,
            &mut SigHashReusedValues::new()
        ),
        Err(Error::UnsupportedScript)
    );
}

#[cfg(feature = "alloc")]
#[test]
fn owned_transactions() {
    use crate::crypto::secp256k1::SecpPrivateKey;
    for f in fixtures() {
        let mut tx = KaspaTx::new(
            f.version,
            f.inputs
                .iter()
                .map(|(op, sig, seq, ops, budget)| {
                    let mut i = KaspaInput::new(*op);
                    i.signature_script = sig.clone();
                    i.sequence = *seq;
                    i.sig_op_count = if f.version == 0 { *ops } else { 0 };
                    i.compute_budget = if f.version == 0 { 0 } else { *budget };
                    i
                })
                .collect(),
            f.outputs
                .iter()
                .map(|(v, ver, s)| KaspaOutput::new(*v, ScriptPublicKey::new(*ver, s.clone())))
                .collect(),
        );
        tx.lock_time = f.lock_time;
        tx.subnetwork_id = f.subnetwork_id;
        tx.gas = f.gas;
        tx.payload = f.payload.clone();
        tx.storage_mass = f.mass;
        assert_eq!(hex::encode(tx.id()), f.id);
        assert_eq!(hex::encode(tx.hash()), f.hash);
        let bytes = tx.to_bytes();
        assert_eq!(KaspaTx::from_bytes(&bytes).unwrap(), tx);
        assert_eq!(
            KaspaTx::from_bytes(&bytes[..bytes.len() - 1]).unwrap_err(),
            Error::UnexpectedEof
        );
        let mut long = bytes.clone();
        long.extend_from_slice(&[0; 9]);
        assert!(KaspaTx::from_bytes(&long).is_err());
        let utxos: Vec<KaspaUtxo> = f
            .utxos
            .iter()
            .map(|(a, s)| KaspaUtxo::new(*a, ScriptPublicKey::new(0, s.clone())))
            .collect();
        tx.verify(&utxos).unwrap();
        assert_eq!(tx.verify(&utxos[1..]), Err(Error::PrevOutCount));
    }
    // a version 0 transaction with a zero storage mass written out
    let tx = KaspaTx::new(0, std::vec![], std::vec![]);
    let mut b = tx.to_bytes();
    assert_eq!(KaspaTx::from_bytes(&b).unwrap(), tx);
    b.extend_from_slice(&[0; 8]);
    assert_eq!(KaspaTx::from_bytes(&b), Err(Error::NonCanonical));
    // a huge count is refused before allocating
    let mut b = std::vec![0u8, 0];
    b.extend_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(KaspaTx::from_bytes(&b), Err(Error::UnexpectedEof));

    // build, sign with two keys, verify
    let k1 = SecpPrivateKey::from_bytes(&[0x31; 32]).unwrap();
    let k2 = SecpPrivateKey::from_bytes(&[0x32; 32]).unwrap();
    let a1 = p2pk_address(Prefix::Testnet, &k1);
    let a2 = p2pk_ecdsa_address(Prefix::Testnet, &k2);
    let utxos = std::vec![
        KaspaUtxo::new(1000, ScriptPublicKey::from_address(&a1)),
        KaspaUtxo::new(2000, ScriptPublicKey::from_address(&a2)),
    ];
    for version in [0, 1] {
        let mut tx = KaspaTx::new(
            version,
            std::vec![
                KaspaInput::new(Outpoint::new([9; 32], 0)),
                KaspaInput::new(Outpoint::new([9; 32], 1)),
            ],
            std::vec![KaspaOutput::new(2900, ScriptPublicKey::from_address(&a1))],
        );
        assert_eq!(tx.verify(&utxos), Err(Error::NotSigned));
        assert_eq!(tx.sign(&utxos, &k1, SigHashType::ALL).unwrap(), 1);
        assert_eq!(tx.sign(&utxos, &k2, SigHashType::ALL).unwrap(), 1);
        tx.verify(&utxos).unwrap();
        // the commitment the version does not carry reads back as 0
        let back = KaspaTx::from_bytes(&tx.to_bytes()).unwrap();
        assert_eq!(back.to_bytes(), tx.to_bytes());
        assert_eq!(
            back.inputs[0].sig_op_count,
            if version == 0 { 1 } else { 0 }
        );
        assert_eq!(
            back.inputs[0].compute_budget,
            if version == 0 { 0 } else { 10 }
        );
        back.verify(&utxos).unwrap();
    }
}

#[cfg(feature = "serde")]
#[test]
fn json_forms() {
    let v = mainnet();
    for t in v["transactions"].as_array().unwrap() {
        // the protowire form, as relayed by the REST API
        let tx = KaspaTx::from_json(&t["rpc"]).unwrap();
        assert_eq!(
            hex::encode(tx.id()),
            t["rpc"]["verboseData"]["transactionId"]
        );
        assert_eq!(hex::encode(tx.hash()), t["rpc"]["verboseData"]["hash"]);
        // rusty-kaspa's RpcTransaction form, and back
        let j = tx.to_json();
        assert_eq!(j["mass"], j["storageMass"]);
        let spk = j["outputs"][0]["scriptPublicKey"].as_str().unwrap();
        assert!(spk.starts_with("0000"));
        assert_eq!(KaspaTx::from_json(&j).unwrap(), tx);
        let s = serde_json::to_string(&tx).unwrap();
        assert_eq!(serde_json::from_str::<KaspaTx>(&s).unwrap(), tx);
    }
    // the shape of rusty-kaspa's `rpc_transaction_json_tests`
    let base = r#"{"version":1,"inputs":[],"outputs":[],"lockTime":0,
        "subnetworkId":"0000000000000000000000000000000000000000","gas":0,"payload":"","#;
    let parse =
        |tail: &str| KaspaTx::from_json(&serde_json::from_str(&(base.to_owned() + tail)).unwrap());
    assert_eq!(parse(r#""storageMass":123}"#).unwrap().storage_mass, 123);
    assert_eq!(parse(r#""mass":123}"#).unwrap().storage_mass, 123);
    assert_eq!(
        parse(r#""mass":123,"storageMass":123}"#)
            .unwrap()
            .storage_mass,
        123
    );
    assert!(parse(r#""mass":456,"storageMass":123}"#).is_err());
    assert!(parse(r#""verboseData":null}"#).is_err());
    // an object script public key, decimal strings, a covenant binding
    let j: serde_json::Value = serde_json::from_str(
        r#"{"version":"1","inputs":[{"previousOutpoint":{"transactionId":
        "0101010101010101010101010101010101010101010101010101010101010101","index":3},
        "signatureScript":"","sequence":"18446744073709551615","sigOpCount":0,"computeBudget":10}],
        "outputs":[{"value":"7","scriptPublicKey":{"version":0,"script":"51"},
        "covenant":{"authorizingInput":0,"covenantId":
        "0202020202020202020202020202020202020202020202020202020202020202"}}],
        "lockTime":0,"subnetworkId":"0000000000000000000000000000000000000000","gas":0,
        "payload":"","mass":0}"#,
    )
    .unwrap();
    let tx = KaspaTx::from_json(&j).unwrap();
    assert_eq!(tx.inputs[0].sequence, u64::MAX);
    assert_eq!(
        tx.outputs[0].covenant,
        Some(CovenantBinding::new(0, [2; 32]))
    );
    assert_eq!(KaspaTx::from_json(&tx.to_json()).unwrap(), tx);
    assert_eq!(KaspaTx::from_bytes(&tx.to_bytes()).unwrap(), tx);
}

// ---------------------------------------------------------------------------
// P2SH and multisig (`crypto/txscript`)
// ---------------------------------------------------------------------------

/// `crypto/txscript/src/standard/multisig.rs`, `check_multisig_scenario`:
/// a version 0 transaction spending one P2SH multisig output, the
/// signatures of the signing keys (in key order) followed by the redeem
/// script, run through the engine. `keys` are the redeem script's keys
/// (`required`), then the keys that sign (`sign`).
fn multisig_scenario(
    keys: &[(&crate::crypto::secp256k1::SecpPrivateKey, bool, bool)],
    required: usize,
    ecdsa: bool,
) -> Result<(), Error> {
    use super::txscript::*;
    let mut script = [0u8; 1000];
    let in_script = keys.iter().filter(|(_, req, _)| *req);
    let n = if ecdsa {
        let pks: Vec<[u8; 33]> = in_script
            .map(|(k, _, _)| k.public_key().serialize_compressed())
            .collect();
        multisig_ecdsa_redeem_script_to_slice(required, &pks, &mut script).unwrap()
    } else {
        let pks: Vec<[u8; 32]> = in_script.map(|(k, _, _)| k.xonly_public_key()).collect();
        multisig_redeem_script_to_slice(required, &pks, &mut script).unwrap()
    };
    let script = &script[..n];
    let spk = KaspaAddress::p2sh_from_redeem_script(Prefix::Mainnet, script).script();
    let spent = SpentOutput::new(12793000000000, 0, &spk);
    let outpoint = Outpoint::new(
        h32("63020db736215f8b1105a9281f7bcbb6473d965ecc45bb2fb5da59bd35e6ff84"),
        0,
    );
    let unsigned = [TxInputRef::new(outpoint, &[], 0, 4)];
    let tx = TxRef::new(0, &unsigned, &[]);
    let mut reused = SigHashReusedValues::new();
    let mut sigs = Vec::new();
    for (k, _, sign) in keys {
        if !*sign {
            continue;
        }
        let s = if ecdsa {
            let hash = tx
                .ecdsa_signature_hash(0, &spent, SigHashType::ALL, &mut reused)
                .unwrap();
            ecdsa_signature_script(k, &hash, SigHashType::ALL)
        } else {
            let hash = tx
                .signature_hash(0, &spent, SigHashType::ALL, &mut reused)
                .unwrap();
            schnorr_signature_script(k, &hash, SigHashType::ALL).unwrap()
        };
        sigs.extend_from_slice(&s);
    }
    let mut sig_script = [0u8; 2000];
    let n = p2sh_signature_script_to_slice(&sigs, script, &mut sig_script).unwrap();
    let inputs = [TxInputRef::new(outpoint, &sig_script[..n], 0, 4)];
    TxRef::new(0, &inputs, &[]).verify_input(0, &spent, &mut SigHashReusedValues::new())
}

#[test]
fn rusty_kaspa_multisig() {
    use crate::crypto::secp256k1::SecpPrivateKey;
    let kp1 = SecpPrivateKey::from_bytes(&h32(
        "1d99c236b1f37b3b845336e6c568ba37e9ced4769d83b7a096eec446b940d160",
    ))
    .unwrap();
    let kp2 = SecpPrivateKey::from_bytes(&h32(
        "349ca0c824948fed8c2c568ce205e9d9be4468ef099cad76e3e5ec918954aca4",
    ))
    .unwrap();
    // the test's third key is random: any key not in the script will do
    let kp3 = SecpPrivateKey::from_bytes(&[0x33; 32]).unwrap();
    for ecdsa in [false, true] {
        // test_multisig_1_2
        assert_eq!(
            multisig_scenario(&[(&kp1, true, false), (&kp2, true, true)], 1, ecdsa),
            Ok(())
        );
        assert_eq!(
            multisig_scenario(&[(&kp1, true, true), (&kp2, true, false)], 1, ecdsa),
            Ok(())
        );
        // test_multisig_2_2
        assert_eq!(
            multisig_scenario(&[(&kp1, true, true), (&kp2, true, true)], 2, ecdsa),
            Ok(())
        );
        // test_multisig_wrong_signer
        assert_eq!(
            multisig_scenario(
                &[
                    (&kp1, true, false),
                    (&kp2, true, false),
                    (&kp3, false, true)
                ],
                1,
                ecdsa
            ),
            Err(Error::SignatureVerification(0))
        );
        // test_multisig_not_enough
        assert_eq!(
            multisig_scenario(
                &[(&kp1, true, true), (&kp2, true, true), (&kp3, true, false)],
                3,
                ecdsa
            ),
            Err(Error::SignatureVerification(0))
        );
        // the same keys in the other order
        assert!(multisig_scenario(&[(&kp2, true, true), (&kp1, true, true)], 2, ecdsa).is_ok());
    }
    // test_too_many_required_sigs, test_empty_keys
    let mut buf = [0u8; 100];
    assert_eq!(
        txscript::multisig_redeem_script_to_slice(2, &[[0u8; 32]], &mut buf),
        Err(Error::InvalidData)
    );
    assert_eq!(
        txscript::multisig_ecdsa_redeem_script_to_slice(2, &[[0u8; 33]], &mut buf),
        Err(Error::InvalidData)
    );
    assert_eq!(
        txscript::multisig_redeem_script_to_slice(0, &[], &mut buf),
        Err(Error::InvalidData)
    );
}

/// `crypto/txscript/src/standard.rs`, `test_helpers::op_true_script`: the
/// P2SH of the redeem script `OP_TRUE`, spent by a signature script that is
/// the push of the redeem script alone.
#[test]
fn rusty_kaspa_op_true_p2sh() {
    let redeem = [0x51];
    let spk = KaspaAddress::p2sh_from_redeem_script(Prefix::Mainnet, &redeem).script();
    let mut sig_script = [0u8; 8];
    let n = txscript::p2sh_signature_script_to_slice(&[], &redeem, &mut sig_script).unwrap();
    assert_eq!(&sig_script[..n], &[0x01, 0x51]);
    let spent = SpentOutput::new(1000, 0, &spk);
    let op = Outpoint::new([7; 32], 0);
    let inputs = [TxInputRef::new(op, &sig_script[..n], u64::MAX, 1)];
    let tx = TxRef::new(0, &inputs, &[]);
    let mut reused = SigHashReusedValues::new();
    tx.verify_input(0, &spent, &mut reused).unwrap();
    // another redeem script does not hash to the output
    let inputs = [TxInputRef::new(op, &[0x01, 0x52], u64::MAX, 1)];
    assert_eq!(
        TxRef::new(0, &inputs, &[]).verify_input(0, &spent, &mut reused),
        Err(Error::SignatureVerification(0))
    );
    // any redeem script runs
    let redeem = [0x51, 0x61]; // OP_TRUE OP_NOP
    let spk = KaspaAddress::p2sh_from_redeem_script(Prefix::Mainnet, &redeem).script();
    let spent = SpentOutput::new(1000, 0, &spk);
    let inputs = [TxInputRef::new(op, &[0x02, 0x51, 0x61], u64::MAX, 1)];
    TxRef::new(0, &inputs, &[])
        .verify_input(0, &spent, &mut reused)
        .unwrap();
    // a zero-knowledge proof is not verified here
    let redeem = [0x01, 0x20, 0xa6]; // <0x20> OP_ZKPRECOMPILE
    let spk = KaspaAddress::p2sh_from_redeem_script(Prefix::Mainnet, &redeem).script();
    let spent = SpentOutput::new(1000, 0, &spk);
    let inputs = [TxInputRef::new(
        op,
        &[0x03, 0x01, 0x20, 0xa6],
        u64::MAX,
        255,
    )];
    assert_eq!(
        TxRef::new(0, &inputs, &[]).verify_input(0, &spent, &mut reused),
        Err(Error::UnsupportedScript)
    );
}

/// Two mainnet spends of a P2SH 2-of-4 Schnorr multisig (see
/// `testdata/kaspa_mainnet_p2sh.json`): rebuilt here, their id and hash are
/// the node's, every input verifies, and the redeem script, its address and
/// the signature script are what this module builds from the same parts.
#[test]
fn mainnet_p2sh_multisig() {
    use super::txscript::*;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../testdata/kaspa_mainnet_p2sh.json")).unwrap();
    let z = |v: &serde_json::Value| v.as_u64().unwrap_or(0);
    let mut checked = 0;
    for t in v["transactions"].as_array().unwrap() {
        let r = &t["rpc"];
        let sig_scripts: Vec<Vec<u8>> = r["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| h(i["signatureScript"].as_str().unwrap()))
            .collect();
        let inputs: Vec<TxInputRef<'_>> = r["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .zip(&sig_scripts)
            .map(|(i, s)| {
                TxInputRef::new(
                    Outpoint::new(
                        h32(i["previousOutpoint"]["transactionId"].as_str().unwrap()),
                        z(&i["previousOutpoint"]["index"]) as u32,
                    ),
                    s,
                    z(&i["sequence"]),
                    z(&i["sigOpCount"]) as u8,
                )
            })
            .collect();
        let spks: Vec<(u64, Vec<u8>)> = r["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                (
                    z(&o["amount"]),
                    h(o["scriptPublicKey"]["scriptPublicKey"].as_str().unwrap()),
                )
            })
            .collect();
        let outputs: Vec<TxOutputRef<'_>> = spks
            .iter()
            .map(|(a, s)| TxOutputRef::new(*a, 0, s))
            .collect();
        let mut tx = TxRef::new(z(&r["version"]) as u16, &inputs, &outputs);
        tx.lock_time = z(&r["lockTime"]);
        tx.gas = z(&r["gas"]);
        assert_eq!(
            hex::encode(tx.id()),
            r["verboseData"]["transactionId"].as_str().unwrap()
        );
        // these transactions commit to no storage mass: the API's `mass`
        // repeats `verboseData.computeMass` (the node's hash confirms it)
        assert_eq!(r["mass"], r["verboseData"]["computeMass"]);
        assert_eq!(
            hex::encode(tx.hash()),
            r["verboseData"]["hash"].as_str().unwrap()
        );
        let utxos: Vec<(u64, Vec<u8>)> = t["utxos"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| (z(&u["amount"]), h(u["script_public_key"].as_str().unwrap())))
            .collect();
        let mut reused = SigHashReusedValues::new();
        for (i, (amount, spk)) in utxos.iter().enumerate() {
            let spent = SpentOutput::new(*amount, 0, spk);
            tx.verify_input(i, &spent, &mut reused).unwrap();
            let wrong = SpentOutput::new(amount + 1, 0, spk);
            assert_eq!(
                tx.verify_input(i, &wrong, &mut reused),
                Err(Error::SignatureVerification(i))
            );
            // the signature script: two signatures, then the redeem script
            let s = &sig_scripts[i];
            let (sigs, push) = s.split_at(132);
            let redeem = &push[2..];
            assert_eq!(push[..2], [0x4c, redeem.len() as u8]);
            let ms = MultisigScript::parse(redeem).unwrap();
            assert_eq!(
                (ms.required(), ms.key_count(), ms.is_ecdsa()),
                (2, 4, false)
            );
            assert_eq!(ms.sig_op_count(), inputs[i].sig_op_count);
            let keys: Vec<[u8; 32]> = ms.keys().map(|k| k.try_into().unwrap()).collect();
            let mut buf = [0u8; 200];
            let n = multisig_redeem_script_to_slice(2, &keys, &mut buf).unwrap();
            assert_eq!(&buf[..n], redeem);
            let addr = ms.address(Prefix::Mainnet);
            let mut text = [0u8; ADDRESS_MAX_LEN];
            let n = addr.encode_to_slice(&mut text).unwrap();
            assert_eq!(
                core::str::from_utf8(&text[..n]).unwrap(),
                "kaspa:precqv0krj3r6uyyfa36ga7s0u9jct0v4wg8ctsfde2gkrsgwgw8jgxfzfc98"
            );
            assert_eq!(&addr.script()[..], &spk[..]);
            // the signatures in any order give back the signature script
            let pair: [[u8; 66]; 2] = [
                sigs[66..].try_into().unwrap(),
                sigs[..66].try_into().unwrap(),
            ];
            let mut out = [0u8; 400];
            let n = tx
                .multisig_signature_script_to_slice(i, &spent, redeem, &pair, &mut reused, &mut out)
                .unwrap();
            assert_eq!(&out[..n], &s[..]);
            assert_eq!(
                tx.multisig_signature_script_to_slice(
                    i,
                    &spent,
                    redeem,
                    &pair[..1],
                    &mut reused,
                    &mut out
                ),
                Err(Error::MissingSignatures)
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 3);
}

/// Signing a P2SH multisig input, Schnorr and ECDSA, version 0 and 1,
/// every hash type, through the borrowed and owned transactions.
#[cfg(feature = "alloc")]
#[test]
fn sign_multisig() {
    use crate::crypto::secp256k1::SecpPrivateKey;
    let keys: Vec<SecpPrivateKey> = (1u8..=3)
        .map(|i| SecpPrivateKey::from_bytes(&[i; 32]).unwrap())
        .collect();
    let outsider = SecpPrivateKey::from_bytes(&[9; 32]).unwrap();
    for ecdsa in [false, true] {
        let mut buf = [0u8; 200];
        let n = if ecdsa {
            let pks: Vec<[u8; 33]> = keys
                .iter()
                .map(|k| k.public_key().serialize_compressed())
                .collect();
            txscript::multisig_ecdsa_redeem_script_to_slice(2, &pks, &mut buf).unwrap()
        } else {
            let pks: Vec<[u8; 32]> = keys.iter().map(|k| k.xonly_public_key()).collect();
            txscript::multisig_redeem_script_to_slice(2, &pks, &mut buf).unwrap()
        };
        let redeem = buf[..n].to_vec();
        let ms = MultisigScript::parse(&redeem).unwrap();
        assert_eq!(ms.is_ecdsa(), ecdsa);
        assert_eq!(ms.key_position(&keys[2]), Some(2));
        assert_eq!(ms.key_position(&outsider), None);
        let utxo = KaspaUtxo::new(
            50_000,
            ScriptPublicKey::from_address(&ms.address(Prefix::Mainnet)),
        );
        for version in [0u16, 1] {
            for t in [0x01, 0x02, 0x04, 0x81, 0x82, 0x84] {
                let hash_type = SigHashType::from_u8(t).unwrap();
                let mut input = KaspaInput::new(Outpoint::new([5; 32], 1));
                input.sig_op_count = ms.sig_op_count();
                input.compute_budget = ms.compute_budget();
                let out = KaspaOutput::new(
                    40_000,
                    ScriptPublicKey::from_address(&p2pk_address(Prefix::Mainnet, &outsider)),
                );
                let mut tx = KaspaTx::new(version, vec![input], vec![out]);
                assert_eq!(
                    tx.sign_multisig_input(0, &utxo, &redeem, &outsider, hash_type),
                    Err(Error::KeyNotInvolved)
                );
                // keys 3 and 1 sign, in that order
                let sigs = [
                    tx.sign_multisig_input(0, &utxo, &redeem, &keys[2], hash_type)
                        .unwrap(),
                    tx.sign_multisig_input(0, &utxo, &redeem, &keys[0], hash_type)
                        .unwrap(),
                ];
                assert_eq!(
                    tx.set_multisig_signatures(0, &utxo, &redeem, &sigs[..1]),
                    Err(Error::MissingSignatures)
                );
                tx.set_multisig_signatures(0, &utxo, &redeem, &sigs)
                    .unwrap();
                tx.verify(core::slice::from_ref(&utxo)).unwrap();
                // a third signature is left out
                let more = [
                    sigs[0],
                    sigs[1],
                    tx.sign_multisig_input(0, &utxo, &redeem, &keys[1], hash_type)
                        .unwrap(),
                ];
                tx.set_multisig_signatures(0, &utxo, &redeem, &more)
                    .unwrap();
                assert_eq!(
                    tx.inputs[0].signature_script.len(),
                    2 * 66 + 2 + redeem.len()
                );
                tx.verify(core::slice::from_ref(&utxo)).unwrap();
                // the signatures in reverse key order fail
                let mut s = tx.inputs[0].signature_script.clone();
                let (a, b) = s.split_at_mut(66);
                a.swap_with_slice(&mut b[..66]);
                tx.inputs[0].signature_script = s;
                assert_eq!(
                    tx.verify(core::slice::from_ref(&utxo)),
                    Err(Error::SignatureVerification(0))
                );
            }
        }
    }
}

/// Two mainnet spends of non-standard P2SH scripts (see
/// `testdata/kaspa_mainnet_nonstandard.json`): a version 1 covenant
/// contract, whose redeem script reads the transaction through
/// introspection and covenant opcodes, and a KRC-20 inscription reveal.
/// Rebuilt here, their id and hash are the node's, and every input passes
/// the full engine, which fails with another amount or covenant.
// The covenant contract computes stack elements longer than the engine keeps
// inline without a heap, so without `alloc` it ends in `UnsupportedScript`.
#[cfg(feature = "alloc")]
#[test]
fn mainnet_nonstandard_spends() {
    use super::txscript::*;
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../testdata/kaspa_mainnet_nonstandard.json"
    ))
    .unwrap();
    let z = |v: &serde_json::Value| v.as_u64().unwrap_or(0);
    let mut checked = 0;
    for t in v["transactions"].as_array().unwrap() {
        let r = &t["rpc"];
        let sig_scripts: Vec<Vec<u8>> = r["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| h(i["signatureScript"].as_str().unwrap()))
            .collect();
        let inputs: Vec<TxInputRef<'_>> = r["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .zip(&sig_scripts)
            .map(|(i, s)| {
                TxInputRef::new(
                    Outpoint::new(
                        h32(i["previousOutpoint"]["transactionId"].as_str().unwrap()),
                        z(&i["previousOutpoint"]["index"]) as u32,
                    ),
                    s,
                    z(&i["sequence"]),
                    z(&i["sigOpCount"]) as u8,
                )
                .with_compute_budget(z(&i["computeBudget"]) as u16)
            })
            .collect();
        let spks: Vec<Vec<u8>> = r["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| h(o["scriptPublicKey"]["scriptPublicKey"].as_str().unwrap()))
            .collect();
        let outputs: Vec<TxOutputRef<'_>> = r["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .zip(&spks)
            .map(|(o, s)| {
                let out = TxOutputRef::new(z(&o["amount"]), 0, s);
                match o.get("covenant") {
                    Some(c) if !c.is_null() => out.with_covenant(CovenantBinding::new(
                        z(&c["authorizingInput"]) as u16,
                        h32(c["covenantId"].as_str().unwrap()),
                    )),
                    _ => out,
                }
            })
            .collect();
        let payload = r["payload"].as_str().map(h).unwrap_or_default();
        let mut tx = TxRef::new(z(&r["version"]) as u16, &inputs, &outputs);
        tx.lock_time = z(&r["lockTime"]);
        tx.gas = z(&r["gas"]);
        tx.payload = &payload;
        assert_eq!(
            hex::encode(tx.id()),
            r["verboseData"]["transactionId"].as_str().unwrap()
        );
        // no storage mass: `mass` repeats `verboseData.computeMass`
        assert_eq!(r["mass"], r["verboseData"]["computeMass"]);
        assert_eq!(
            hex::encode(tx.hash()),
            r["verboseData"]["hash"].as_str().unwrap()
        );
        let utxo_spks: Vec<Vec<u8>> = t["utxos"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| h(u["script_public_key"].as_str().unwrap()))
            .collect();
        let utxos: Vec<SpentOutput<'_>> = t["utxos"]
            .as_array()
            .unwrap()
            .iter()
            .zip(&utxo_spks)
            .map(|(u, s)| {
                let o = SpentOutput::new(z(&u["amount"]), 0, s)
                    .with_block_daa_score(z(&u["block_daa_score"]))
                    .with_coinbase(u["is_coinbase"].as_bool().unwrap());
                match u["covenant_id"].as_str() {
                    Some(c) => o.with_covenant_id(h32(c)),
                    None => o,
                }
            })
            .collect();
        let options = EngineOptions::new();
        tx.verify_inputs(&utxos, &options).unwrap();
        let mut reused = SigHashReusedValues::new();
        for i in 0..inputs.len() {
            tx.execute_input(i, &utxos, &options, &mut reused).unwrap();
            let mut wrong = utxos.clone();
            wrong[i].amount += 1;
            assert_eq!(
                tx.verify_inputs(&wrong, &options),
                Err(Error::SignatureVerification(i))
            );
            checked += 1;
        }
        // the P2SH input's redeem script is not a standard one
        let s = &sig_scripts[0];
        assert_eq!(utxo_spks[0][0], 0xaa);
        assert!(MultisigScript::parse(s).is_err());
        assert_eq!(*s.last().unwrap(), 0x68); // OP_ENDIF
        if tx.version == 1 {
            // the contract re-binds its output to its covenant
            assert_eq!(
                utxos[0].covenant_id,
                outputs[0].covenant.map(|c| c.covenant_id)
            );
            let mut moved = utxos.clone();
            moved[0].covenant_id = None;
            assert!(tx.verify_inputs(&moved, &options).is_err());
        }
    }
    assert_eq!(checked, 4);
}
