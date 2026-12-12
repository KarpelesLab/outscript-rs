use super::*;

fn hex32(s: &str) -> [u8; 32] {
    let mut a = [0u8; 32];
    hex::decode_to_slice(s.trim_start_matches("0x"), &mut a).unwrap();
    a
}

fn hex20(s: &str) -> [u8; 20] {
    let mut a = [0u8; 20];
    hex::decode_to_slice(s.trim_start_matches("0x"), &mut a).unwrap();
    a
}

fn key(s: &str) -> SecpPrivateKey {
    SecpPrivateKey::from_bytes(&hex32(s)).unwrap()
}

fn hex_of(sig: &MessageSignature) -> ([u8; 132], usize) {
    let mut buf = [0u8; 132];
    let n = sig.to_hex_slice(&mut buf).unwrap();
    (buf, n)
}

fn assert_hex(sig: &MessageSignature, want: &str) {
    let (buf, n) = hex_of(sig);
    assert_eq!(core::str::from_utf8(&buf[..n]).unwrap(), want);
}

/// The keccak-256 of "cow", the signing key of EIP-712's Mail example.
#[cfg(feature = "evm")]
fn cow() -> SecpPrivateKey {
    SecpPrivateKey::from_bytes(&keccak256_once(b"cow")).unwrap()
}

/// The domain and Mail struct of EIP-712's example, built by hand.
#[cfg(feature = "evm")]
fn mail_hashes() -> ([u8; 32], [u8; 32]) {
    let domain = Eip712Domain::new()
        .with_name("Ether Mail")
        .with_version("1")
        .with_chain_id(U256::ONE)
        .with_verifying_contract(hex20("CcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"));
    let person = |name: &str, wallet: &str| {
        let mut h = StructHasher::new("Person(string name,address wallet)");
        h.string(name).address(&hex20(wallet));
        h.finish()
    };
    let mut mail = StructHasher::new(
        "Mail(Person from,Person to,string contents)Person(string name,address wallet)",
    );
    mail.word(&person("Cow", "CD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"))
        .word(&person("Bob", "bBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"))
        .string("Hello, Bob!");
    (domain.separator(), mail.finish())
}

/// web3.js documentation, `web3.eth.accounts.sign('Some data', key)`
/// (messageHash and signature); ethers documentation,
/// `hashMessage("Hello World")`. Signatures of "Hello World" and of the
/// empty and long messages computed with Python's eth-account 0.14
/// (`Account.sign_message(encode_defunct(...))`).
#[cfg(feature = "evm")]
#[test]
fn eip191_vectors() {
    assert_eq!(
        message_hash(b"Hello World"),
        hex32("a1de988600a42c4b4ab089b619297c17d53cffae5d5120d82d8a92d0bb3b78f2")
    );

    let k = key("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
    assert_eq!(
        message_hash(b"Some data"),
        hex32("1da44b586eb0729ff70a73c326926f6ed5a25f5b056e7f47fbc6e58d86871655")
    );
    let sig = sign_message(&k, b"Some data");
    let want = "0xb91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a0291c";
    assert_hex(&sig, want);
    assert_eq!(sig.v(), 28);
    let addr = "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23";
    assert_eq!(verify_message(addr, want, b"Some data"), Ok(true));
    assert_eq!(
        verify_message(&addr.to_ascii_lowercase(), want, b"Some data"),
        Ok(true)
    );
    assert_eq!(verify_message(addr, want, b"Some date"), Ok(false));
    assert_eq!(
        sig.recover_address(b"Some data"),
        Ok(hex20("2c7536E3605D9C16a7a3D7b1898e529396a65c23"))
    );

    let k = key("0123456789012345678901234567890123456789012345678901234567890123");
    let sig = sign_message(&k, b"Hello World");
    assert_hex(
        &sig,
        "0xe0ed34fbbe927a58267ce2e8067a611c69869e20e731bc99187a8bc97058664c16de07f7660f06ce0985d1d8e063726783033fda59b307897f26a21392d62b3a1c",
    );
    assert_eq!(
        verify_message(
            "0x14791697260E4c9A71f18484C9f997B308e59325",
            &sig.to_string(),
            b"Hello World"
        ),
        Ok(true)
    );
}

/// The length is decimal, however many digits it takes.
#[cfg(feature = "evm")]
#[test]
fn eip191_length_prefix() {
    let msg = [b'x'; 1234];
    let mut buf = [0u8; 26 + 4 + 1234];
    buf[..26].copy_from_slice(ETHEREUM_PREFIX.as_bytes());
    buf[26..30].copy_from_slice(b"1234");
    buf[30..].copy_from_slice(&msg);
    assert_eq!(message_hash(&msg), keccak256_once(&buf));
    assert_eq!(
        message_hash(b""),
        keccak256_once(b"\x19Ethereum Signed Message:\n0")
    );
}

/// Python eth-account 0.14:
/// `_hash_eip191_message(encode_intended_validator("0x11..11", hexstr="0xdeadbeef"))`.
#[test]
fn eip191_validator() {
    assert_eq!(
        validator_data_hash(&[0x11; 20], &[0xde, 0xad, 0xbe, 0xef]),
        hex32("c38981e5904e8cfd7097e66cd9d582fdf8a72ee00154c491f803b5cca60f9b17")
    );
}

/// EIP-712's Mail example: its digest, and the signature by keccak256("cow")
/// (v = 28, r = 0x4355c47d..., s = 0x07299936...).
#[cfg(feature = "evm")]
#[test]
fn eip712_mail_by_hand() {
    let (domain, mail) = mail_hashes();
    assert_eq!(
        domain,
        hex32("f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f")
    );
    assert_eq!(
        mail,
        hex32("c52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e")
    );
    let digest = typed_data_hash(&domain, &mail);
    assert_eq!(
        digest,
        hex32("be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2")
    );
    let sig = MessageSignature::sign_hash(&cow(), &digest);
    assert_eq!(sig.v(), 28);
    assert_eq!(
        sig.r(),
        &hex32("4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d")
    );
    assert_eq!(
        sig.s(),
        &hex32("07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562")
    );
    assert_eq!(
        verify_hash("0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826", &sig, &digest),
        Ok(true)
    );
}

#[test]
fn signature_forms() {
    let k = key("0000000000000000000000000000000000000000000000000000000000000001");
    let hash = [7u8; 32];
    let sig = MessageSignature::sign_hash(&k, &hash);
    assert!(sig.is_low_s());
    let bytes = sig.to_bytes();
    assert_eq!(MessageSignature::from_bytes(&bytes), Ok(sig));

    // v as the bare recovery id
    let mut bare = bytes;
    bare[64] -= 27;
    assert_eq!(MessageSignature::from_bytes(&bare), Ok(sig));
    for bad in [4u8, 26, 31, 35, 37, 255] {
        bare[64] = bad;
        assert_eq!(MessageSignature::from_bytes(&bare), Err(Error::InvalidV));
    }
    assert_eq!(
        MessageSignature::from_bytes(&bytes[..64]),
        Err(Error::InvalidLength)
    );

    // hex, with or without 0x, in either case
    let (buf, n) = hex_of(&sig);
    let text = core::str::from_utf8(&buf[..n]).unwrap();
    assert_eq!(MessageSignature::from_hex(text), Ok(sig));
    assert_eq!(MessageSignature::from_hex(&text[2..]), Ok(sig));
    assert_eq!(
        MessageSignature::from_hex(&text.to_ascii_uppercase()[2..]),
        Ok(sig)
    );
    assert_eq!(
        MessageSignature::from_hex(&text[..130]),
        Err(Error::InvalidLength)
    );
    let mut bad = [0u8; 132];
    bad.copy_from_slice(&buf);
    bad[10] = b'g';
    assert_eq!(
        MessageSignature::from_hex(core::str::from_utf8(&bad).unwrap()),
        Err(Error::InvalidData)
    );
    assert_eq!(
        sig.to_hex_slice(&mut [0u8; 131]),
        Err(Error::BufferTooSmall)
    );

    // EIP-2098 compact form
    let compact = sig.to_compact().unwrap();
    assert_eq!(compact[32] >> 7, sig.recid());
    assert_eq!(MessageSignature::from_compact(&compact), sig);

    // a high s still recovers the same key, but has no compact form
    let n_minus_s = {
        const N: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        let n = U256::from_be_bytes(&N).unwrap();
        n.wrapping_sub(U256::from_be_bytes(sig.s()).unwrap())
            .to_be_bytes()
    };
    let high = MessageSignature::new(*sig.r(), n_minus_s, sig.recid() ^ 1).unwrap();
    assert!(!high.is_low_s());
    assert_eq!(high.to_compact(), None);
    assert_eq!(
        high.recover_address_hash(&hash),
        sig.recover_address_hash(&hash)
    );
    assert_eq!(
        sig.recover_address_hash(&hash),
        Ok(hex20("7E5F4552091A69125d5DfCb7b8C2659029395Bdf"))
    );

    // nothing recovers from r = s = 0
    let zero = MessageSignature::new([0; 32], [0; 32], 0).unwrap();
    assert_eq!(zero.recover_hash(&hash).err(), Some(Error::Recovery));
    assert_eq!(MessageSignature::new([0; 32], [0; 32], 4), None);
}

#[cfg(feature = "evm")]
#[test]
fn verify_rejects() {
    let k = key("0000000000000000000000000000000000000000000000000000000000000001");
    let sig = sign_message(&k, b"m").to_string();
    let addr = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
    assert_eq!(verify_message(addr, &sig, b"m"), Ok(true));
    // a wrong EIP-55 checksum
    assert_eq!(
        verify_message("0x7e5F4552091A69125d5DfCb7b8C2659029395Bdf", &sig, b"m"),
        Err(Error::BadChecksum)
    );
    // all upper case carries no checksum
    assert_eq!(
        verify_message("0x7E5F4552091A69125D5DFCB7B8C2659029395BDF", &sig, b"m"),
        Ok(true)
    );
    for bad in ["7E5F4552091A69125d5DfCb7b8C2659029395Bdf", "0x7E5F", ""] {
        assert_eq!(verify_message(bad, &sig, b"m"), Err(Error::InvalidAddress));
    }
    assert_eq!(
        verify_message(addr, "0x1234", b"m"),
        Err(Error::InvalidLength)
    );
    let zero = MessageSignature::new([0; 32], [0; 32], 0).unwrap();
    assert_eq!(
        verify_message(addr, &zero.to_string(), b"m"),
        Err(Error::Recovery)
    );
}

/// TronWeb's test cases (test/testcases/src/sign-message.ts): hashMessage,
/// signMessage and verifyMessage (signMessageV2/verifyMessageV2) with the
/// private key 1, whose address is TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC.
#[cfg(feature = "tron")]
#[test]
fn tronweb_message_vectors() {
    let k = key("0000000000000000000000000000000000000000000000000000000000000001");
    let addr = "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC";
    let id = keccak256_once(b"0x7f23b5eed5bc7e89f267f339561b2697faab234a2");
    let bytes32 = hex32("47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad");
    for (msg, hash, sig) in [
        (
            &b"hello world"[..],
            "cf02daeb2bea196ed5692322a66ed50080ce74ff8cb711199f1b04f3c13bc10d",
            "0x0dc0b53d525e0103a6013061cf18e60cf158809149f2b8994a545af65a7004cb1eeaff560e801ab51b28df5d42549aa024c2aa7e9d34de1e01294b9afb5e6c7e1c",
        ),
        (
            &bytes32[..],
            "66733cf31ee3f133db9561efdca3d65ba930bdf57fb1af3b6cc0ba4966ecc882",
            "0x7e65909ea47c732a4734bf6c41959761b23a58f4ca34e265428fb4576ee1db402e1e007a9019131a999e9dbbe81cc1f8ba424135a529a1b56220fec02e7647fa1c",
        ),
        (
            &id[..],
            "c6bb689ca3663d132c07540d31f46e03b0e4291d990c77083c136a234f079455",
            "0xbfa9f76ee93acd5b78f2b19e0385a2513a0b42a7c3e885677ef386322ea3fc3e474389c4f106282bd1cf5b53a977c3678076736212b7239672488698ce8990361b",
        ),
    ] {
        assert_eq!(tron_message_hash(msg), hex32(hash));
        let signature = sign_tron_message(&k, msg);
        assert_hex(&signature, sig);
        assert_eq!(verify_tron_message(addr, sig, msg), Ok(true));
        assert_eq!(verify_tron_message(addr, sig, b"other"), Ok(false));
        assert_eq!(
            signature.recover_tron_address(msg),
            crate::tron::address_from_str(addr)
        );
    }
    assert_eq!(
        verify_tron_message("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HD", "0x00", b""),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        verify_tron_message(
            "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HD",
            &sign_tron_message(&k, b"").to_string(),
            b""
        ),
        Err(Error::BadChecksum)
    );

    // TronWeb 6.5.1, utils.message.signMessage('Ωmega €', key 1): the length
    // is that of the UTF-8 bytes
    let msg = "Ωmega €".as_bytes();
    assert_eq!(
        tron_message_hash(msg),
        hex32("30fab4f6a2d05f8652dfc4fb0c791d6218c673b70d2f32d05b409fa76d64f348")
    );
    assert_hex(
        &sign_tron_message(&k, msg),
        "0x4cce10222c93ff3d3bf89afff3e31820093bad52b59be3c04f4b1d3b39b5cfc3388088bcb76b5d451368fcb3e96b922183183063e656cd15d4e33e04a95d1b7b1c",
    );

    // TronWeb 6.5.1, Trx.signString (the legacy trx.sign) of the 32-byte hex
    // message: its fixed header coincides with signMessageV2's for 32 bytes
    let v1 = tron_message_hash_v1(&bytes32);
    assert_eq!(v1, tron_message_hash(&bytes32));
    assert_hex(
        &MessageSignature::sign_hash(&k, &v1),
        "0x7e65909ea47c732a4734bf6c41959761b23a58f4ca34e265428fb4576ee1db402e1e007a9019131a999e9dbbe81cc1f8ba424135a529a1b56220fec02e7647fa1c",
    );
    assert_ne!(tron_message_hash_v1(b"ab"), tron_message_hash(b"ab"));
}

#[test]
fn domain_types() {
    let mut buf = [0u8; Eip712Domain::MAX_TYPE_LEN];
    let all = Eip712Domain::new()
        .with_name("n")
        .with_version("v")
        .with_chain_id(U256::ONE)
        .with_verifying_contract([0; 20])
        .with_salt([0; 32]);
    let n = all.encode_type(&mut buf).unwrap();
    assert_eq!(n, Eip712Domain::MAX_TYPE_LEN);
    let n = Eip712Domain::new().encode_type(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"EIP712Domain()");
    let n = Eip712Domain::new()
        .with_chain_id(U256::ONE)
        .with_salt([1; 32])
        .encode_type(&mut buf)
        .unwrap();
    assert_eq!(&buf[..n], b"EIP712Domain(uint256 chainId,bytes32 salt)");
    assert_eq!(all.encode_type(&mut [0u8; 20]), Err(Error::BufferTooSmall));
}

#[cfg(feature = "serde")]
mod json {
    use super::*;
    use crate::evmmessage::{Dialect, TypedData};
    use serde_json::json;

    #[cfg(feature = "evm")]
    fn mail_json() -> serde_json::Value {
        json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "Person": [
                    {"name": "name", "type": "string"},
                    {"name": "wallet", "type": "address"}
                ],
                "Mail": [
                    {"name": "from", "type": "Person"},
                    {"name": "to", "type": "Person"},
                    {"name": "contents", "type": "string"}
                ]
            },
            "primaryType": "Mail",
            "domain": {
                "name": "Ether Mail",
                "version": "1",
                "chainId": 1,
                "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
            },
            "message": {
                "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
                "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
                "contents": "Hello, Bob!"
            }
        })
    }

    /// EIP-712's Mail example from its JSON form: type encoding, hashes,
    /// digest and the signature by keccak256("cow").
    #[cfg(feature = "evm")]
    #[test]
    fn mail() {
        let data = TypedData::from_value(&mail_json(), Dialect::Eip712).unwrap();
        assert_eq!(data.primary_type(), "Mail");
        assert_eq!(
            data.encode_type("Mail").unwrap(),
            "Mail(Person from,Person to,string contents)Person(string name,address wallet)"
        );
        assert_eq!(
            data.type_hash("Mail").unwrap(),
            hex32("a0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2")
        );
        let (domain, mail) = mail_hashes();
        assert_eq!(data.domain_separator(), Ok(domain));
        assert_eq!(data.struct_hash(), Ok(mail));
        let digest = data.signing_hash().unwrap();
        assert_eq!(
            digest,
            hex32("be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2")
        );
        let sig = data.sign(&cow()).unwrap();
        assert_hex(
            &sig,
            "0x4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b915621c",
        );
        assert_eq!(
            data.verify("0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826", &sig),
            Ok(true)
        );
        assert_eq!(
            data.verify("0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB", &sig),
            Ok(false)
        );

        // the same from text, with the domain type left out (as ethers
        // derives it) and the primary type left out
        let mut v = mail_json();
        v["types"].as_object_mut().unwrap().remove("EIP712Domain");
        v.as_object_mut().unwrap().remove("primaryType");
        let data = TypedData::from_json(&v.to_string(), Dialect::Eip712).unwrap();
        assert_eq!(data.primary_type(), "Mail");
        assert_eq!(data.signing_hash(), Ok(digest));
    }

    /// Arrays (dynamic, fixed, of structs, nested), bytesN, bytes, bool,
    /// the extremes of int8, uint8, int256 and uint256, and a domain with a
    /// salt and a string chain id. Expected values computed independently,
    /// identically, by Python's eth-account 0.14 (`encode_typed_data`) and
    /// ethers 6 (`TypedDataEncoder`, as TronWeb 6.5.1 bundles it); the
    /// signature by eth-account with the web3.js documentation key.
    #[cfg(feature = "evm")]
    #[test]
    fn complex() {
        let v = json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "salt", "type": "bytes32"}
                ],
                "Item": [
                    {"name": "id", "type": "uint8"},
                    {"name": "delta", "type": "int8"},
                    {"name": "tag", "type": "bytes4"},
                    {"name": "data", "type": "bytes"}
                ],
                "Box": [
                    {"name": "owner", "type": "address"},
                    {"name": "items", "type": "Item[]"},
                    {"name": "pair", "type": "Item[2]"}
                ],
                "Order": [
                    {"name": "boxes", "type": "Box[]"},
                    {"name": "flags", "type": "bool[3]"},
                    {"name": "amount", "type": "int256"},
                    {"name": "big", "type": "uint256"},
                    {"name": "names", "type": "string[]"},
                    {"name": "grid", "type": "uint16[2][]"},
                    {"name": "empty", "type": "bytes"}
                ]
            },
            "primaryType": "Order",
            "domain": {
                "name": "Complex",
                "chainId": "137",
                "salt": "0x00000000000000000000000000000000000000000000000000000000deadbeef"
            },
            "message": {
                "boxes": [
                    {
                        "owner": "0x5B38Da6a701c568545dCfcB03FcB875f56beddC4",
                        "items": [
                            {"id": 255, "delta": -128, "tag": "0x01020304", "data": "0xdeadbeef"},
                            {"id": 0, "delta": 127, "tag": "0xffffffff", "data": "0x"}
                        ],
                        "pair": [
                            {"id": 1, "delta": -1, "tag": "0x00000000", "data": "0x00"},
                            {"id": 2, "delta": 0, "tag": "0xabcdef01", "data": "0x0102"}
                        ]
                    },
                    {
                        "owner": "0x0000000000000000000000000000000000000000",
                        "items": [],
                        "pair": [
                            {"id": 3, "delta": 5, "tag": "0x11111111", "data": "0x"},
                            {"id": 4, "delta": -5, "tag": "0x22222222", "data": "0x33"}
                        ]
                    }
                ],
                "flags": [true, false, true],
                "amount": "-57896044618658097711785492504343953926634992332820282019728792003956564819968",
                "big": "115792089237316195423570985008687907853269984665640564039457584007913129639935",
                "names": ["alpha", "", "Ωmega"],
                "grid": [[1, 2], [65535, 0]],
                "empty": "0x"
            }
        });
        let data = TypedData::from_value(&v, Dialect::Eip712).unwrap();
        assert_eq!(
            data.encode_type("Order").unwrap(),
            "Order(Box[] boxes,bool[3] flags,int256 amount,uint256 big,string[] names,uint16[2][] grid,bytes empty)Box(address owner,Item[] items,Item[2] pair)Item(uint8 id,int8 delta,bytes4 tag,bytes data)"
        );
        assert_eq!(
            data.domain_separator(),
            Ok(hex32(
                "04dd9fb5bdb9eab67bc5ac2e0195fbcb4ea1d018b9c9255a532167bb4d14e0cc"
            ))
        );
        assert_eq!(
            data.struct_hash(),
            Ok(hex32(
                "51b7c06e0624209f6384ec54abe381679d8f89f9368feb5fd7bb50f2dcdc7d4f"
            ))
        );
        assert_eq!(
            data.signing_hash(),
            Ok(hex32(
                "cf64e5b593be1867f0ef6f94fb3b540994ef63e21af02093b4a274d02e06ee28"
            ))
        );
        let k = key("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
        assert_hex(
            &data.sign(&k).unwrap(),
            "0x60aa0f92e52dda17acd1d1aa6edd90d15666f25412f7a914787ebbc7ec31d98265743078a63311ab646deb09ee9140947ff5745582625508729a4b37fce5454a1c",
        );
    }

    fn one(ty: &str, value: serde_json::Value) -> Result<[u8; 32]> {
        let v = json!({
            "types": {"T": [{"name": "x", "type": ty}]},
            "primaryType": "T",
            "domain": {},
            "message": {"x": value}
        });
        TypedData::from_value(&v, Dialect::Eip712)?.struct_hash()
    }

    /// The struct hash of a one-member struct holding the word `word`.
    fn one_word(ty: &str, word: [u8; 32]) -> [u8; 32] {
        let mut h = StructHasher::new(&format!("T({ty} x)"));
        h.word(&word);
        h.finish()
    }

    #[test]
    fn integer_ranges() {
        let uint = |v: U256| v.to_be_bytes();
        let neg = |v: u64| U256::ZERO.wrapping_sub(U256::from(v)).to_be_bytes();
        assert_eq!(
            one("uint8", json!(255)),
            Ok(one_word("uint8", uint(255u8.into())))
        );
        assert_eq!(
            one("uint8", json!("0xff")),
            Ok(one_word("uint8", uint(255u8.into())))
        );
        assert_eq!(one("uint8", json!(256)), Err(Error::Overflow));
        assert_eq!(one("uint8", json!(-1)), Err(Error::Overflow));
        assert_eq!(one("uint8", json!("-0")), Ok(one_word("uint8", [0; 32])));
        assert_eq!(one("int8", json!(-128)), Ok(one_word("int8", neg(128))));
        assert_eq!(one("int8", json!("-128")), Ok(one_word("int8", neg(128))));
        assert_eq!(one("int8", json!(-129)), Err(Error::Overflow));
        assert_eq!(one("int8", json!(128)), Err(Error::Overflow));
        assert_eq!(
            one("int16", json!("-0x8000")),
            Ok(one_word("int16", neg(0x8000)))
        );
        assert_eq!(
            one("int256", json!(i64::MIN)),
            Ok(one_word("int256", neg(1 << 63)))
        );
        assert_eq!(
            one("uint", json!(u64::MAX)),
            Ok(one_word("uint", uint(u64::MAX.into())))
        );
        assert_eq!(one("uint256", json!(1.5)), Err(Error::AbiValueMismatch));
        assert_eq!(one("uint256", json!(true)), Err(Error::AbiValueMismatch));
        assert_eq!(one("uint256", json!("")), Err(Error::InvalidData));
        assert_eq!(one("uint256", json!("+1")), Err(Error::InvalidData));
        assert_eq!(one("uint256", json!("12a")), Err(Error::InvalidData));
        // 2^256
        assert_eq!(
            one(
                "uint256",
                json!(
                    "115792089237316195423570985008687907853269984665640564039457584007913129639936"
                )
            ),
            Err(Error::Overflow)
        );
    }

    #[test]
    fn atomic_values() {
        let word = |prefix: &[u8], at_end: bool| {
            let mut w = [0u8; 32];
            if at_end {
                w[32 - prefix.len()..].copy_from_slice(prefix);
            } else {
                w[..prefix.len()].copy_from_slice(prefix);
            }
            w
        };
        assert_eq!(
            one("bool", json!(true)),
            Ok(one_word("bool", word(&[1], true)))
        );
        assert_eq!(one("bool", json!("false")), Ok(one_word("bool", [0; 32])));
        assert_eq!(one("bool", json!(1)), Err(Error::AbiValueMismatch));
        assert_eq!(
            one("bytes2", json!("0xABcd")),
            Ok(one_word("bytes2", word(&[0xab, 0xcd], false)))
        );
        assert_eq!(one("bytes2", json!("0xab")), Err(Error::InvalidLength));
        assert_eq!(one("bytes2", json!("abcd")), Err(Error::AbiValueMismatch));
        assert_eq!(one("bytes2", json!("0xabzz")), Err(Error::InvalidData));
        assert_eq!(
            one("bytes", json!("0x616263")),
            Ok(one_word("bytes", keccak256_once(b"abc")))
        );
        // MetaMask reads a non-hex string as its UTF-8 bytes
        assert_eq!(one("bytes", json!("abc")), one("bytes", json!("0x616263")));
        assert_eq!(one("bytes", json!("0x123")), Err(Error::InvalidLength));
        assert_eq!(
            one("string", json!("abc")),
            Ok(one_word("string", keccak256_once(b"abc")))
        );
        assert_eq!(one("string", json!(1)), Err(Error::AbiValueMismatch));
        let addr = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
        let want = Ok(one_word(
            "address",
            word(&hex20("7E5F4552091A69125d5DfCb7b8C2659029395Bdf"), true),
        ));
        assert_eq!(one("address", json!(addr)), want);
        assert_eq!(one("address", json!(addr.to_ascii_lowercase())), want);
        assert_eq!(
            one(
                "address",
                json!("0x7e5F4552091A69125d5DfCb7b8C2659029395Bdf")
            ),
            Err(Error::BadChecksum)
        );
        assert_eq!(
            one("address", json!("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC")),
            Err(Error::InvalidAddress)
        );
        // fixed arrays must have their length
        assert_eq!(one("bool[2]", json!([true])), Err(Error::InvalidLength));
        assert_eq!(one("bool[]", json!(true)), Err(Error::AbiValueMismatch));
        // a missing atomic member
        assert_eq!(
            one("bool", serde_json::Value::Null),
            Err(Error::InvalidTypedData)
        );
    }

    #[test]
    fn malformed_types() {
        let types = |t: serde_json::Value| {
            TypedData::from_value(
                &json!({"types": t, "primaryType": "T", "domain": {}, "message": {}}),
                Dialect::Eip712,
            )
            .err()
        };
        for bad in [
            json!({"T": [{"name": "x", "type": "uint7"}]}),
            json!({"T": [{"name": "x", "type": "uint264"}]}),
            json!({"T": [{"name": "x", "type": "uint08"}]}),
            json!({"T": [{"name": "x", "type": "bytes0"}]}),
            json!({"T": [{"name": "x", "type": "bytes33"}]}),
            json!({"T": [{"name": "x", "type": "Missing"}]}),
            json!({"T": [{"name": "x", "type": "bool[01]"}]}),
            json!({"T": [{"name": "x", "type": "bool[x]"}]}),
            json!({"T": [{"name": "x", "type": "[]"}]}),
            json!({"T": [{"name": "x", "type": "trcToken"}]}),
            json!({"T": [{"name": "x", "type": "bool"}, {"name": "x", "type": "bool"}]}),
            json!({"T": [{"name": "x"}]}),
            json!({"T": {}}),
            json!({"T": [], "uint256": []}),
            json!([]),
        ] {
            assert_eq!(types(bad.clone()), Some(Error::InvalidTypedData), "{bad}");
        }
        assert_eq!(types(json!({"T": []})), None);
        // an unknown primary type, or none to deduce
        for v in [
            json!({"types": {"T": []}, "primaryType": "U", "message": {}}),
            json!({"types": {"T": [], "U": []}, "message": {}}),
            json!({"types": {"T": []}, "domain": {"foo": 1}, "message": {}}),
            json!("not an object"),
        ] {
            assert_eq!(
                TypedData::from_value(&v, Dialect::Eip712).err(),
                Some(Error::InvalidTypedData)
            );
        }
        assert_eq!(
            TypedData::from_json("{", Dialect::Eip712).err(),
            Some(Error::InvalidData)
        );
    }

    /// Recursive types, missing struct members (a zero word, as MetaMask's
    /// v4 encodes them) and members the type does not declare.
    #[test]
    fn structs() {
        let v = json!({
            "types": {
                "Node": [
                    {"name": "v", "type": "uint8"},
                    {"name": "kids", "type": "Node[]"},
                    {"name": "leaf", "type": "Leaf"}
                ],
                "Leaf": [{"name": "s", "type": "string"}]
            },
            "domain": {"chainId": 1},
            "message": {
                "v": 1,
                "kids": [{"v": 2, "kids": [], "leaf": {"s": "x"}, "extra": 9}],
                "leaf": null
            }
        });
        let data = TypedData::from_value(&v, Dialect::Eip712).unwrap();
        assert_eq!(data.primary_type(), "Node");
        let node_type = "Node(uint8 v,Node[] kids,Leaf leaf)Leaf(string s)";
        assert_eq!(data.encode_type("Node").unwrap(), node_type);
        assert_eq!(data.encode_type("Leaf").unwrap(), "Leaf(string s)");
        assert_eq!(data.encode_type("Nope"), Err(Error::InvalidTypedData));

        let mut leaf = StructHasher::new("Leaf(string s)");
        leaf.string("x");
        let mut kid = StructHasher::new(node_type);
        kid.uint(2u8.into())
            .word(&StructHasher::array().finish())
            .word(&leaf.finish());
        let mut kids = StructHasher::array();
        kids.word(&kid.finish());
        let mut root = StructHasher::new(node_type);
        root.uint(1u8.into()).word(&kids.finish()).word(&[0; 32]);
        assert_eq!(data.struct_hash(), Ok(root.finish()));

        let domain = Eip712Domain::new().with_chain_id(U256::ONE).separator();
        assert_eq!(data.domain_separator(), Ok(domain));
        assert_eq!(
            data.signing_hash(),
            Ok(typed_data_hash(&domain, &data.struct_hash().unwrap()))
        );
        assert_eq!(
            data.hash_struct("Leaf", &json!("x")),
            Err(Error::AbiValueMismatch)
        );
    }

    /// With the primary type `EIP712Domain`, the digest covers the domain
    /// alone.
    #[test]
    fn domain_only() {
        let v = json!({
            "types": {"EIP712Domain": [{"name": "name", "type": "string"}]},
            "primaryType": "EIP712Domain",
            "domain": {"name": "x"}
        });
        let data = TypedData::from_value(&v, Dialect::Eip712).unwrap();
        let domain = Eip712Domain::new().with_name("x").separator();
        let mut buf = [0u8; 34];
        buf[..2].copy_from_slice(&[0x19, 0x01]);
        buf[2..].copy_from_slice(&domain);
        assert_eq!(data.signing_hash(), Ok(keccak256_once(&buf)));
    }

    /// TronWeb's typedData tests (test/utils/typedData.test.ts): the
    /// `trcToken` example (from the Nile contract TRHsc32MH4CLJf9VMhMjW6M9VgyvN85ku3)
    /// with its domain, struct and digest hashes; and the signature 6.5.0
    /// made of a struct type named `__proto__`, by the key 0x0101...01.
    #[cfg(feature = "tron")]
    #[test]
    fn tronweb_typed_vectors() {
        let v = json!({
            "types": {
                "FromPerson": [
                    {"name": "name", "type": "string"},
                    {"name": "wallet", "type": "address"},
                    {"name": "trcTokenId", "type": "trcToken"}
                ],
                "ToPerson": [
                    {"name": "name", "type": "string"},
                    {"name": "wallet", "type": "address"},
                    {"name": "trcTokenArr", "type": "trcToken[]"}
                ],
                "Mail": [
                    {"name": "from", "type": "FromPerson"},
                    {"name": "to", "type": "ToPerson"},
                    {"name": "contents", "type": "string"},
                    {"name": "tAddr", "type": "address[]"},
                    {"name": "trcTokenId", "type": "trcToken"},
                    {"name": "trcTokenArr", "type": "trcToken[]"}
                ]
            },
            "domain": {
                "name": "TrcToken Test",
                "version": "1",
                "chainId": "0xd698d4192c56cb6be724a558448e2684802de4d6cd8690dc",
                "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
            },
            "message": {
                "from": {
                    "name": "Cow",
                    "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826",
                    "trcTokenId": "1002000"
                },
                "to": {
                    "name": "Bob",
                    "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
                    "trcTokenArr": ["1002000", "1002000"]
                },
                "contents": "Hello, Bob!",
                "tAddr": [
                    "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
                    "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"
                ],
                "trcTokenId": "1002000",
                "trcTokenArr": ["1002000", "1002000"]
            }
        });
        // trcToken is Tron's
        assert_eq!(
            TypedData::from_value(&v, Dialect::Eip712).err(),
            Some(Error::InvalidTypedData)
        );
        let data = TypedData::from_value(&v, Dialect::Tip712).unwrap();
        assert_eq!(data.primary_type(), "Mail");
        assert_eq!(
            data.domain_separator(),
            Ok(hex32(
                "23ce0ffcd4ff9a13936b4f1210884749acd9373a333dd7faa43f4045bb3aa1f7"
            ))
        );
        let msg = data.message();
        assert_eq!(
            data.hash_struct("FromPerson", &msg["from"]),
            Ok(hex32(
                "73b79ecc2530586800050c46ee7361ed28c013dfa3d062ed216295cbd5e6a55d"
            ))
        );
        assert_eq!(
            data.hash_struct("ToPerson", &msg["to"]),
            Ok(hex32(
                "f49c4819cbb0a7fbab3d7223830bbd2a2121cadb3139a59acd0c7fe2ac3a9ce9"
            ))
        );
        assert_eq!(
            data.struct_hash(),
            Ok(hex32(
                "f2f2a76e94f3c517b1e4c263854df0ef926aa17919b880a15d0ccf3ea121573c"
            ))
        );
        assert_eq!(
            data.signing_hash(),
            Ok(hex32(
                "15a2ddfbd93ad048b6c1391659543b5e0dd5799cde747e219cbb07c2c3badd09"
            ))
        );

        let v = json!({
            "types": {"__proto__": [{"name": "contents", "type": "string"}]},
            "domain": {
                "name": "Snapshot Test",
                "version": "1",
                "chainId": 1,
                "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
            },
            "message": {"contents": "Hello, Bob!"}
        });
        let data = TypedData::from_value(&v, Dialect::Tip712).unwrap();
        let k = SecpPrivateKey::from_bytes(&[1; 32]).unwrap();
        let sig = data.sign(&k).unwrap();
        assert_hex(
            &sig,
            "0x50fda93510f3b2061a5b068e8cd34cc45d7c1eee09a9da526a585ba53e3a16380dd4869722599007ef30546b438552b3e322c9f7d5c7dd2f9dd4e3fd2d8a24ec1b",
        );
        let addr = crate::tron::address_from_pubkey(&k.public_key());
        let mut text = [0u8; 34];
        let n = crate::tron::address_to_slice(&addr, &mut text).unwrap();
        let text = core::str::from_utf8(&text[..n]).unwrap();
        assert_eq!(data.verify(text, &sig), Ok(true));
        assert_eq!(
            data.verify("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC", &sig),
            Ok(false)
        );
    }

    /// Tron addresses in every form TronWeb takes (`T...`, `41...` hex, `0x`
    /// hex) and a Tron chain id. Expected values computed with TronWeb 6.5.1
    /// (`utils.typedData.hashTypedData` and `Trx._signTypedData`, key 1).
    #[cfg(feature = "tron")]
    #[test]
    fn tron_addresses() {
        let v = json!({
            "types": {
                "Transfer": [
                    {"name": "from", "type": "address"},
                    {"name": "to", "type": "address"},
                    {"name": "others", "type": "address[]"},
                    {"name": "token", "type": "trcToken"},
                    {"name": "amount", "type": "uint256"}
                ]
            },
            "domain": {
                "name": "TrcToken Test",
                "version": "1",
                "chainId": "0x2b6653dc",
                "verifyingContract": "TRHsc32MH4CLJf9VMhMjW6M9VgyvN85ku3"
            },
            "message": {
                "from": "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC",
                "to": "41bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "others": [
                    "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826",
                    "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
                ],
                "token": "1002000",
                "amount": "1000000"
            }
        });
        let data = TypedData::from_value(&v, Dialect::Tip712).unwrap();
        assert_eq!(
            data.signing_hash(),
            Ok(hex32(
                "b3a672706955b1426b6f62f33609b29fb153e8986d253fb236f9ab267bbdbd36"
            ))
        );
        let k = key("0000000000000000000000000000000000000000000000000000000000000001");
        let sig = data.sign(&k).unwrap();
        assert_hex(
            &sig,
            "0x7487aea59cdff0c9ab23dc03c695932f47cee783baf47f47b3c9f73a9b099ab019ad91e99f32140806c1b93be34368a67463947e57a113e558f62691682785c91c",
        );
        for addr in [
            "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC",
            "417e5f4552091a69125d5dfcb7b8c2659029395bdf",
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
        ] {
            assert_eq!(data.verify(addr, &sig), Ok(true), "{addr}");
        }
        // TronWeb does not check EIP-55 checksums
        assert_eq!(
            data.verify("0x7e5F4552091A69125d5DfCb7b8C2659029395Bdf", &sig),
            Ok(true)
        );
        assert_eq!(
            data.verify("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HD", &sig),
            Err(Error::BadChecksum)
        );
        assert_eq!(
            data.verify("41zz5f4552091a69125d5dfcb7b8c2659029395bdf", &sig),
            Err(Error::InvalidAddress)
        );
    }
}
