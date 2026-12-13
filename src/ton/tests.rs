//! Test vectors:
//!
//! - addresses: ton-core `src/address/Address.spec.ts` at
//!   5aa5d6deb7f68b488563ca92c713c525605b7d5d, and the `user_friendly`
//!   forms toncenter returns for the mainnet accounts of
//!   `testdata/toncenter_mainnet.txt`;
//! - mnemonics: ton-crypto `src/mnemonic/mnemonic.spec.ts` at
//!   43d6e2ef876b8c4e119ceb0f1d2b8702d0048194, and the HMAC/PBKDF2 vectors
//!   of tonweb-mnemonic `src/functions/common.test.ts` at
//!   a338a00d4ca0ed833431e0e49e4cfad766ac713c;
//! - cells and bags of cells: ton-core
//!   `src/boc/cell/serialization.spec.ts` and its `__testdata__` (at the
//!   commit above), and real mainnet transactions;
//! - wallets, messages, jettons: mainnet accounts and transactions
//!   fetched from toncenter (see the header of
//!   `testdata/toncenter_mainnet.txt`);
//! - v5r1 extended actions: ton-org/ton
//!   `src/wallets/v5r1/WalletV5R1Actions.spec.ts` at
//!   311dc3313dd31e44781551b398b92256518b2c61, with the layouts of
//!   ton-blockchain/wallet-contract-v5 `types.tlb` at
//!   4fab977f4fae3a37c1aac216ed2b7e611a9bc2af;
//! - message addresses: ton-core `src/boc/BitReader.spec.ts` ("should
//!   read anycat address") and `src/types/Message.spec.ts` at the ton-core
//!   commit above, and the layouts of xssnick/tonutils-go
//!   `tvm/cell/slice_test.go` (`TestSlice_LoadAddrVariants`) at
//!   b4dc4a3234723f3ae8618baa25402e4882c470f5.

use super::address::{Address, FriendlyAddress, crc16_xmodem};
use super::mnemonic;
use crate::Error;

fn unhex(s: &str) -> std::vec::Vec<u8> {
    hex::decode(s.trim()).unwrap()
}

#[test]
fn crc16() {
    // CRC-16/XMODEM check value
    assert_eq!(crc16_xmodem(b"123456789"), 0x31c3);
}

#[test]
fn address_vectors_ton_core() {
    let raw = "0:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e3";
    let hash: [u8; 32] = unhex(&raw[2..]).try_into().unwrap();
    let a = Address::from_raw(raw).unwrap();
    assert_eq!(a, Address::new(0, hash));
    assert_eq!(a.to_string(), raw);
    let forms = [
        // (bounceable, testnet, url-safe, string)
        (
            true,
            false,
            true,
            "EQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4wJB",
        ),
        (
            true,
            true,
            true,
            "kQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi47nL",
        ),
        (
            true,
            false,
            false,
            "EQAs9VlT6S776tq3unJcP5Ogsj+ELLunLXuOb1EKcOQi4wJB",
        ),
        (
            true,
            true,
            false,
            "kQAs9VlT6S776tq3unJcP5Ogsj+ELLunLXuOb1EKcOQi47nL",
        ),
        (
            false,
            false,
            true,
            "UQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi41-E",
        ),
        (
            false,
            true,
            true,
            "0QAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4-QO",
        ),
        (
            false,
            false,
            false,
            "UQAs9VlT6S776tq3unJcP5Ogsj+ELLunLXuOb1EKcOQi41+E",
        ),
        (
            false,
            true,
            false,
            "0QAs9VlT6S776tq3unJcP5Ogsj+ELLunLXuOb1EKcOQi4+QO",
        ),
    ];
    for (bounceable, testnet, url, s) in forms {
        let f = FriendlyAddress::new(a, bounceable, testnet);
        let mut buf = [0u8; 48];
        assert_eq!(f.to_str(url, &mut buf), s);
        if url {
            assert_eq!(f.to_string(), s);
        }
        assert_eq!(FriendlyAddress::parse(s).unwrap(), f);
        assert_eq!(s.parse::<Address>().unwrap(), a);
    }
    let m = Address::parse("-1:3333333333333333333333333333333333333333333333333333333333333333")
        .unwrap();
    assert_eq!(m, Address::new(-1, [0x33; 32]));
    assert_eq!(
        m.to_string(),
        "-1:3333333333333333333333333333333333333333333333333333333333333333"
    );
    // upper-case hex (as toncenter writes it) reads too
    assert_eq!(Address::from_raw(&raw.to_uppercase()).unwrap(), a);
    // a friendly address with workchain -1 writes the byte 0xff
    let f = FriendlyAddress::new(m, true, false);
    assert_eq!(f.to_bytes()[1], 0xff);
    assert_eq!(FriendlyAddress::parse(&f.to_string()).unwrap(), f);
}

#[test]
fn address_all_workchains_and_flags() {
    use super::address::{FRIENDLY_LEN, MAX_RAW_LEN};

    for wc in i8::MIN..=i8::MAX {
        let address = Address::new(wc, [wc as u8; 32]);
        let mut raw = [0; MAX_RAW_LEN];
        assert_eq!(
            Address::from_raw(address.to_raw_str(&mut raw)).unwrap(),
            address
        );
        for (bounce, testnet, tag) in [
            (true, false, 0x11),
            (false, false, 0x51),
            (true, true, 0x91),
            (false, true, 0xd1),
        ] {
            let friendly = address.to_friendly(bounce, testnet);
            let bytes = friendly.to_bytes();
            assert_eq!(bytes[..2], [tag, wc as u8]);
            assert_eq!(FriendlyAddress::from_bytes(&bytes).unwrap(), friendly);
            for url_safe in [false, true] {
                let mut out = [0; FRIENDLY_LEN];
                let text = friendly.to_str(url_safe, &mut out);
                assert_eq!(FriendlyAddress::parse(text).unwrap(), friendly);
                assert_eq!(Address::parse(text).unwrap(), address);
            }
        }
    }
}

#[test]
fn address_rejects() {
    let bad = [
        // from ton-core
        "0:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422",
        "0:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e",
        "ton://EQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4wJB",
        "EQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4wJ",
        "ton://transfer/EQDXDCFLXgiTrjGSNVBuvKPZVYlPn3J_u96xxLas3_yoRWRk",
        "0:EQDXDCFLXgiTrjGSNVBuvKPZVYlPn3J_u96xxLas3_yoRWRk",
        "!@#$%^&*AAAAAAAAAAAAAA AAAAAAAAAA AAAAAAAAAAAA A",
        "                                                ",
        // strictness
        "+0:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e3",
        "00:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e3",
        "-0:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e3",
        "128:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e3",
        ":2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e3",
        "0:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422g3",
        "0:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e3 ",
    ];
    for s in bad {
        assert!(Address::parse(s).is_err(), "{s}");
    }
    // a url-safe and a standard character together
    assert_eq!(
        FriendlyAddress::parse("EQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4/JB"),
        Err(Error::InvalidAddress)
    );
    // a changed character breaks the checksum
    assert_eq!(
        FriendlyAddress::parse("EQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4wJC"),
        Err(Error::BadChecksum)
    );
    // an unknown tag with a valid checksum
    let mut bytes = FriendlyAddress::new(Address::new(0, [1; 32]), true, false).to_bytes();
    bytes[0] = 0x12;
    let crc = crc16_xmodem(&bytes[..34]);
    bytes[34..].copy_from_slice(&crc.to_be_bytes());
    assert_eq!(
        FriendlyAddress::from_bytes(&bytes),
        Err(Error::InvalidAddress)
    );
}

const MNEMONIC_VECTORS: [(&str, &str); 5] = [
    (
        "hospital stove relief fringe tongue always charge angry urge sentence again match nerve inquiry senior coconut label tumble carry category beauty bean road solution",
        "9d659a6c2234db7f6e4f977e6e8653b9f5946d557163f31034011375d8f3f97df6c450a16bb1c514e22f1977e390a3025599aa1e7b00068a6aacf2119484c1bd",
    ),
    (
        "dose ice enrich trigger test dove century still betray gas diet dune use other base gym mad law immense village world example praise game",
        "119dcf2840a3d56521d260b2f125eedc0d4f3795b9e627269a4b5a6dca8257bdc04ad1885c127fe863abb00752fa844e6439bb04f264d70de7cea580b32637ab",
    ),
    (
        "hobby coil wisdom mechanic fossil pretty enough attract since choice exhaust hazard kit oven damp flip hawk tribe spice glare step hammer apple number",
        "764c63ecdc92b331caf3c5a81c483da8444d4ac87d87af9e3cd36ae207d94e5199ac861b19db16bc0f01adfc6897f4760dfc44f9415284c78689d4fcc28b94f7",
    ),
    (
        "now wide tag purity diamond coin unit rack device replace cheap deposit mention fence elite elder city measure reward lion chef promote depart connect",
        "2a8a63e0467f1f4148e0be0cc13e922d726f0b1c29272d6743eb83cf5549128f313abf58635fd310310d1debd54f4fe1fd63631ced044ba0af96b67b85eed31b",
    ),
    (
        "clinic toward wedding category tip spin purity absent army gun brain happy move company that cheap tank way shoe awkward pole protect wear crystal",
        "e5e78a8e1e509da180bc5aeb8af1a37d4311c5110402842925760a4035119362b1f8a0b9b4c2353ddfad8937ed396fb7670e88e8b72128b15006839a2a86be47",
    ),
];

#[test]
fn mnemonic_ton_crypto_vectors() {
    for (words, secret) in MNEMONIC_VECTORS {
        let secret = unhex(secret);
        let key = mnemonic::mnemonic_to_private_key(words, "").unwrap();
        assert_eq!(key[..], secret[..32]);
        assert_eq!(
            crate::crypto::ed25519::public_from_seed(&key)[..],
            secret[32..]
        );
        #[cfg(feature = "bip39")]
        assert_eq!(mnemonic::validate(words, ""), Ok(()));
        assert!(!mnemonic::is_password_needed(words).unwrap());
    }
    // normalization: case and extra whitespace
    let (words, secret) = MNEMONIC_VECTORS[0];
    let messy = std::format!("  {}  ", words.to_uppercase().replace(' ', "  \t"));
    assert_eq!(
        mnemonic::mnemonic_to_private_key(&messy, "").unwrap()[..],
        unhex(secret)[..32]
    );
}

#[cfg(feature = "bip39")]
#[test]
fn mnemonic_validate_rejects() {
    assert!(mnemonic::validate("a", "").is_err());
    let (words, _) = MNEMONIC_VECTORS[0];
    // a word swapped for another list word: the seed check fails
    let swapped = words.replacen("hospital", "abandon", 1);
    assert_eq!(mnemonic::validate(&swapped, ""), Err(Error::BadChecksum));
    // a mnemonic made without a password, given one
    assert_eq!(mnemonic::validate(words, "secret"), Err(Error::InvalidData));
}

#[test]
fn mnemonic_hmac_tonweb_vectors() {
    for (phrase, password, expected) in [
        (
            "mustafa",
            "carrot",
            "651df9349efe6bd60e33ab842eed03ca5816e0248982af6cfb42db5af28beb204524cf96e33d405cecb3c9e05a6ebf23635bc32591b828bd26e673995d511d06",
        ),
        (
            "gimmler",
            "witcher",
            "17389339d22f8554f4ab07d30cede0c67079c55ae9dee19709f3b4ac4a9d9b380016f76da860d3b4757cbe9dc8c0ceeda07c42fd4fb673414c3af458cd1c3eb0",
        ),
        (
            "1",
            "",
            "70cf5c654a3335e493c263498b849b1aa425012914f8b5e77f4b7b7408ad207db9758f7c431887aa8f4885097e3bc032ee78238157c2ad43e900b69c60aee71e",
        ),
    ] {
        let e = mnemonic::mnemonic_to_entropy(phrase, password).unwrap();
        assert_eq!(e[..], unhex(expected)[..]);
    }
}

#[test]
fn mnemonic_pbkdf2_tonweb_vectors() {
    for (key, salt, rounds, expected) in [
        (
            "tutturu",
            "blabla",
            10,
            "3817ff5ce29ec89db7a591b3ec8b053088731a7c967665b6dac9203bc1d75674800a2846c17b6e417269d787cff0b5c23aba5aab6e76ffde441633db1f2bf87b",
        ),
        (
            "gizmodo_lopez",
            "hashimoto",
            1000,
            "308f90aab4434b62e13ff593b5472ee8ae3672e82fe08dfe48a0a6625a9d20304134186cf9889c8b8f135a0f9d5392ed0875fcd1e50c53d54b72dc3001f48377",
        ),
    ] {
        let out = mnemonic::pbkdf2_sha512(key.as_bytes(), salt.as_bytes(), rounds);
        assert_eq!(out[..], unhex(expected)[..]);
    }
}

#[cfg(feature = "alloc")]
mod with_alloc {
    use super::super::boc;
    use super::super::cell::{Cell, CellBuilder, CellType};
    use super::super::message::{self, InternalMessage, JettonTransfer, StateInit};
    use super::super::wallet::{self, SendMessage, UnsignedBody, WalletV4R2, WalletV5R1};
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    const FIXTURES: &str = include_str!("testdata/toncenter_mainnet.txt");

    fn fx(key: &str) -> &'static str {
        FIXTURES
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(": "))
            .unwrap_or_else(|| panic!("fixture {key}"))
    }

    fn b64(s: &str) -> Vec<u8> {
        crate::base64::decode(s.trim()).unwrap()
    }

    fn std_b64(bytes: &[u8]) -> String {
        crate::base64::encode(bytes)
    }

    fn addr(s: &str) -> Address {
        s.parse().unwrap()
    }

    #[test]
    fn boc_vectors_ton_core() {
        // (cell, toString, hash, [no idx/no crc, crc, idx, idx+crc])
        let child = CellBuilder::new()
            .store_uint(123456789, 32)
            .unwrap()
            .build()
            .unwrap();
        let mut one_ref = CellBuilder::new();
        one_ref
            .store_uint(987654321, 32)
            .unwrap()
            .store_ref(child.clone())
            .unwrap();
        let mut three_refs = one_ref.clone();
        three_refs
            .store_ref(child.clone())
            .unwrap()
            .store_ref(child.clone())
            .unwrap();
        let cases: [(Cell, &str, &str, [&str; 4]); 5] = [
            (
                Cell::empty(),
                "x{}",
                "lqKW0iTyhcZ77pPDD4owkVfw2qNdxbh+QQt4YwoJz8c=",
                [
                    "te6ccgEBAQEAAgAAAA==",
                    "te6cckEBAQEAAgAAAEysuc0=",
                    "te6ccoEBAQEAAgACAAA=",
                    "te6ccsEBAQEAAgACAAC4Afhr",
                ],
            ),
            (
                child.clone(),
                "x{075BCD15}",
                "keNT38owvINaYYHwYjE1R8HYk0c1NSMH72u+/aMJ+1c=",
                [
                    "te6ccgEBAQEABgAACAdbzRU=",
                    "te6cckEBAQEABgAACAdbzRVRblCS",
                    "te6ccoEBAQEABgAGAAgHW80V",
                    "te6ccsEBAQEABgAGAAgHW80ViGH1dQ==",
                ],
            ),
            (
                CellBuilder::new()
                    .store_uint(123456789, 34)
                    .unwrap()
                    .build()
                    .unwrap(),
                "x{01D6F3456_}",
                "Rk+nt8kkAyN9S1v4H0zwFbGs2INwpMHvESvPQbrI6d0=",
                [
                    "te6ccgEBAQEABwAACQHW80Vg",
                    "te6cckEBAQEABwAACQHW80Vgb11ZoQ==",
                    "te6ccoEBAQEABwAHAAkB1vNFYA==",
                    "te6ccsEBAQEABwAHAAkB1vNFYM0Si3w=",
                ],
            ),
            (
                one_ref.build().unwrap(),
                "x{3ADE68B1}\n x{075BCD15}",
                "goaQYcsXO2c/gd3qvMo3ncEjzpbU7urNQ7hPDo0qC1c=",
                [
                    "te6ccgEBAgEADQABCDreaLEBAAgHW80V",
                    "te6cckEBAgEADQABCDreaLEBAAgHW80VSW/75w==",
                    "te6ccoEBAgEADQAHDQEIOt5osQEACAdbzRU=",
                    "te6ccsEBAgEADQAHDQEIOt5osQEACAdbzRUxP4cd",
                ],
            ),
            (
                three_refs.build().unwrap(),
                "x{3ADE68B1}\n x{075BCD15}\n x{075BCD15}\n x{075BCD15}",
                "cks0wbfqFZE9/yb0sWMWQGoj0XBOLkUi+aX5xpJ6jjA=",
                [
                    "te6ccgEBAgEADwADCDreaLEBAQEACAdbzRU=",
                    "te6cckEBAgEADwADCDreaLEBAQEACAdbzRWpQD2p",
                    "te6ccoEBAgEADwAJDwMIOt5osQEBAQAIB1vNFQ==",
                    "te6ccsEBAgEADwAJDwMIOt5osQEBAQAIB1vNFZz9usI=",
                ],
            ),
        ];
        for (cell, text, hash, bocs) in cases {
            assert_eq!(cell.to_string(), text);
            assert_eq!(std_b64(&cell.hash()), hash);
            for (i, b) in bocs.iter().enumerate() {
                let (idx, crc) = (i >= 2, i % 2 == 1);
                let ser = boc::serialize(core::slice::from_ref(&cell), idx, crc).unwrap();
                assert_eq!(std_b64(&ser), *b, "{text} idx={idx} crc={crc}");
                assert_eq!(Cell::from_boc(&b64(b)).unwrap(), cell);
            }
            assert_eq!(cell.to_boc_base64(), bocs[1]);
        }

        // "should serialize boc with index"
        let mut b = CellBuilder::new();
        b.store_uint(228, 32)
            .unwrap()
            .store_ref(
                CellBuilder::new()
                    .store_uint(1337, 32)
                    .unwrap()
                    .build()
                    .unwrap(),
            )
            .unwrap()
            .store_ref(
                CellBuilder::new()
                    .store_uint(1338, 32)
                    .unwrap()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        let c = b.build().unwrap();
        assert_eq!(c.to_string(), "x{000000E4}\n x{00000539}\n x{0000053A}");
        assert_eq!(
            hex::encode(boc::serialize(&[c], true, false).unwrap()),
            "b5ee9c7281010301001400080e140208000000e4010200080000053900080000053a"
        );

        // "should deserialize cell from hex"
        let c = Cell::from_boc(&unhex(
            "b5ee9c7241010201000d00010800000001010008000000027d4b3cf8",
        ))
        .unwrap();
        assert_eq!(c.to_string(), "x{00000001}\n x{00000002}");

        // a library cell round-trips
        let lib = "te6ccgEBAgEALQABDv8AiNDtHtgBCEICGbgzd5nhZ9WhSM+4juFCvgMYJOtxthFdtTKIH6M/6SM=";
        let c = Cell::from_boc_base64(lib).unwrap();
        assert_eq!(
            c.to_string(),
            "x{FF0088D0ED1ED8}\n x{0219B8337799E167D5A148CFB88EE142BE031824EB71B6115DB532881FA33FE923}"
        );
        assert_eq!(c.refs()[0].cell_type(), CellType::Library);
        assert_eq!(std_b64(&boc::serialize(&[c], false, false).unwrap()), lib);
    }

    #[test]
    fn boc_wallet_codes_round_trip() {
        // ton-core serialization.spec.ts `wallets`: BOCs with a CRC32C
        for w in [
            "B5EE9C72410101010044000084FF0020DDA4F260810200D71820D70B1FED44D0D31FD3FFD15112BAF2A122F901541044F910F2A2F80001D31F3120D74A96D307D402FB00DED1A4C8CB1FCBFFC9ED5441FDF089",
            "B5EE9C724101010100530000A2FF0020DD2082014C97BA9730ED44D0D70B1FE0A4F260810200D71820D70B1FED44D0D31FD3FFD15112BAF2A122F901541044F910F2A2F80001D31F3120D74A96D307D402FB00DED1A4C8CB1FCBFFC9ED54D0E2786F",
            "B5EE9C7241010101005F0000BAFF0020DD2082014C97BA218201339CBAB19C71B0ED44D0D31FD70BFFE304E0A4F260810200D71820D70B1FED44D0D31FD3FFD15112BAF2A122F901541044F910F2A2F80001D31F3120D74A96D307D402FB00DED1A4C8CB1FCBFFC9ED54B5B86E42",
            "B5EE9C724101010100570000AAFF0020DD2082014C97BA9730ED44D0D70B1FE0A4F2608308D71820D31FD31F01F823BBF263ED44D0D31FD3FFD15131BAF2A103F901541042F910F2A2F800029320D74A96D307D402FB00E8D1A4C8CB1FCBFFC9ED54A1370BB6",
            "B5EE9C724101010100630000C2FF0020DD2082014C97BA218201339CBAB19C71B0ED44D0D31FD70BFFE304E0A4F2608308D71820D31FD31F01F823BBF263ED44D0D31FD3FFD15131BAF2A103F901541042F910F2A2F800029320D74A96D307D402FB00E8D1A4C8CB1FCBFFC9ED54044CD7A1",
            "B5EE9C724101010100620000C0FF0020DD2082014C97BA9730ED44D0D70B1FE0A4F2608308D71820D31FD31FD31FF82313BBF263ED44D0D31FD31FD3FFD15132BAF2A15144BAF2A204F901541055F910F2A3F8009320D74A96D307D402FB00E8D101A4C8CB1FCB1FCBFFC9ED543FBE6EE0",
            "B5EE9C724101010100710000DEFF0020DD2082014C97BA218201339CBAB19F71B0ED44D0D31FD31F31D70BFFE304E0A4F2608308D71820D31FD31FD31FF82313BBF263ED44D0D31FD31FD3FFD15132BAF2A15144BAF2A204F901541055F910F2A3F8009320D74A96D307D402FB00E8D101A4C8CB1FCB1FCBFFC9ED5410BD6DAD",
        ] {
            let bytes = unhex(w);
            let c = Cell::from_boc(&bytes).unwrap();
            assert_eq!(c.to_boc(), bytes);
        }
        // the wallet code constants round-trip
        let v4 = wallet::wallet_v4r2_code();
        assert_eq!(
            std_b64(&boc::serialize(&[v4], false, false).unwrap()),
            wallet::WALLET_V4R2_CODE_BOC
        );
        // (the v5r1 constant comes from a serializer ordering cells as
        // ton-core does, not as the node: same cells, other order)
        let v5 = wallet::wallet_v5r1_code();
        let bytes = v5.to_boc();
        assert_eq!(bytes.len() * 2, wallet::WALLET_V5R1_CODE_BOC_HEX.len());
        assert_eq!(Cell::from_boc(&bytes).unwrap(), v5);
    }

    #[test]
    fn boc_checks_every_stored_hash_and_depth() {
        // A pruned branch with level mask 0b101. Its significant levels
        // are 0, 1 and 3. The last is its representation hash and depth.
        let mut data = vec![1, 5];
        data.extend_from_slice(&[0x11; 32]);
        data.extend_from_slice(&[0x22; 32]);
        data.extend_from_slice(&[0, 7, 0, 9]);
        let cell = Cell::new_exotic(&data, data.len() * 8, vec![]).unwrap();
        let mut bytes = unhex("b5ee9c720101010100ae00b88c");
        let first_hash = bytes.len();
        bytes.extend_from_slice(&data[2..66]);
        bytes.extend_from_slice(&cell.hash());
        let first_depth = bytes.len();
        bytes.extend_from_slice(&[0, 7, 0, 9, 0, 0]);
        bytes.extend_from_slice(&data);
        assert_eq!(Cell::from_boc(&bytes).unwrap(), cell);
        for i in 0..3 {
            for pos in [first_hash + 32 * i, first_depth + 2 * i] {
                let mut bad = bytes.clone();
                bad[pos] ^= 1;
                assert_eq!(Cell::from_boc(&bad), Err(Error::InvalidData));
            }
        }
    }

    #[test]
    fn boc_rejects_excessive_pruned_depth() {
        use super::super::cell::MAX_DEPTH;

        let mut data = [0u8; 36];
        data[..2].copy_from_slice(&[1, 1]);
        for depth in [MAX_DEPTH + 1, u16::MAX] {
            data[34..].copy_from_slice(&depth.to_be_bytes());
            assert_eq!(Cell::new_exotic(&data, 288, vec![]), Err(Error::TooLarge));
            let mut bytes = unhex("b5ee9c72010101010026002848");
            bytes.extend_from_slice(&data);
            assert_eq!(Cell::from_boc(&bytes), Err(Error::TooLarge));
        }
        data[34..].copy_from_slice(&MAX_DEPTH.to_be_bytes());
        let cell = Cell::new_exotic(&data, 288, vec![]).unwrap();
        assert_eq!(cell.depth_at(0), MAX_DEPTH);
        assert_eq!(Cell::new(&[], 0, vec![cell]), Err(Error::TooLarge));
    }

    #[test]
    fn boc_cache_bits_and_shared_roots() {
        // A parent with two references to the empty cell. Index entries
        // are (4 << 1) and (6 << 1) | 1, marking only the child for caching.
        let bytes = unhex("b5ee9c72a1010201000600080d020001010000");
        let root = Cell::from_boc(&bytes).unwrap();
        assert_eq!(root.refs(), &[Cell::empty(), Cell::empty()]);
        for index in [11, 12] {
            let mut bad = bytes.clone();
            bad[index] ^= 1;
            assert_eq!(Cell::from_boc(&bad), Err(Error::InvalidData));
        }
        // A root list entry also counts as a use of the referenced child.
        let bytes = unhex("b5ee9c72a101020200050001060b0100010000");
        let roots = boc::deserialize(&bytes).unwrap();
        assert_eq!(roots[0].refs(), &[roots[1].clone()]);
        for index in [false, true] {
            for crc in [false, true] {
                let encoded = boc::serialize(&roots, index, crc).unwrap();
                assert_eq!(boc::deserialize(&encoded).unwrap(), roots);
            }
        }
        assert_eq!(
            boc::serialize(&[Cell::empty(), Cell::empty()], false, false),
            Err(Error::InvalidData)
        );
    }

    #[test]
    fn boc_rejects() {
        let good = b64("te6cckEBAgEADQABCDreaLEBAAgHW80VSW/75w==");
        assert!(Cell::from_boc(&good).is_ok());
        // a CRC32C mismatch
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(Cell::from_boc(&bad), Err(Error::BadChecksum));
        // trailing and missing bytes
        let mut long = b64("te6ccgEBAgEADQABCDreaLEBAAgHW80V");
        long.push(0);
        assert_eq!(Cell::from_boc(&long), Err(Error::TrailingData));
        assert!(Cell::from_boc(&good[..good.len() - 5]).is_err());
        // a bad magic
        let mut m = good.clone();
        m[0] = 0;
        assert_eq!(Cell::from_boc(&m), Err(Error::InvalidData));
        // an index that is not the cells' end offsets (ton-core accepts it,
        // as it ignores the index; the node reads cells through it)
        assert!(Cell::from_boc(&b64("te6ccoEBAgEADQAABwEIOt5osQEACAdbzRU=")).is_err());
        // a reference to an earlier cell
        let back = unhex("b5ee9c720101020100060001000100");
        assert!(Cell::from_boc(&back).is_err());
        // overlong completion tag: one data byte holding only the tag
        assert_eq!(
            Cell::from_boc(&unhex("b5ee9c7201010101000300000180")),
            Err(Error::NonCanonical)
        );
        // the shortest overlong-free form of the same cell (0 bits) is fine
        assert_eq!(
            Cell::from_boc(&unhex("b5ee9c72010101010002000000")).unwrap(),
            Cell::empty()
        );
    }

    #[test]
    fn boc_ton_core_testdata() {
        // block2.txt, with the hash ton-core checks
        let block2 = Cell::from_boc_base64(include_str!("testdata/block2.txt").trim()).unwrap();
        assert_eq!(
            hex::encode(block2.hash()),
            "25e19f8c4574804a8cabade6bab736a27a67f4f6696a8a0feb93b3dfbfab7fcf"
        );
        // a transaction with a Merkle proof in its body
        let mut lines = include_str!("testdata/tx_with_merkle_body.txt").lines();
        let tx = Cell::from_boc(&unhex(lines.next().unwrap())).unwrap();
        assert_eq!(hex::encode(tx.hash()), lines.next().unwrap());
        // every file re-serializes to a bag of cells of the same root
        for text in [
            include_str!("testdata/block2.txt"),
            include_str!("testdata/accountProof.txt"),
            include_str!("testdata/accountStateTest.txt"),
            include_str!("testdata/accountStateTestPruned.txt"),
        ] {
            let bytes = b64(text);
            let roots = boc::deserialize(&bytes).unwrap();
            let again = boc::serialize(&roots, false, false).unwrap();
            assert_eq!(boc::deserialize(&again).unwrap(), roots);
        }
        // a pruned branch holds the hash of the cell it replaces
        let full =
            Cell::from_boc_base64(include_str!("testdata/accountStateTest.txt").trim()).unwrap();
        let proof =
            Cell::from_boc_base64(include_str!("testdata/accountStateTestPruned.txt").trim())
                .unwrap();
        assert_eq!(proof.cell_type(), CellType::MerkleProof);
        assert_eq!(proof.level(), 0);
        let inner = &proof.refs()[0];
        assert_eq!(inner.hash_at(0), full.hash());
        for i in 0..2 {
            let pruned = &inner.refs()[i];
            assert_eq!(pruned.cell_type(), CellType::PrunedBranch);
            assert_eq!(pruned.hash_at(0), full.refs()[i].hash());
            assert_eq!(pruned.depth_at(0), full.refs()[i].depth());
        }
    }

    /// A mainnet transaction: its cell (checked against the transaction
    /// hash and re-serialized byte for byte) and its inbound message.
    fn transaction(prefix: &str) -> (Cell, Cell) {
        let bytes = b64(fx(&std::format!("{prefix}_boc")));
        let tx = Cell::from_boc(&bytes).unwrap();
        assert_eq!(hex::encode(tx.hash()), fx(&std::format!("{prefix}_hash")));
        assert_eq!(tx.to_boc(), bytes, "node cell order");
        // transaction$0111 ... ^[ in_msg:(Maybe ^Message) out_msgs:... ]
        let io = &tx.refs()[0];
        let mut s = io.parse();
        let in_msg = s.load_maybe_ref().unwrap().unwrap().clone();
        assert_eq!(
            hex::encode(in_msg.hash()),
            fx(&std::format!("{prefix}_in_msg_hash"))
        );
        assert_eq!(
            hex::encode(message::normalized_hash(&in_msg).unwrap()),
            fx(&std::format!("{prefix}_hash_norm"))
        );
        (tx, in_msg)
    }

    /// The parts of an inbound external message: dest, init, body.
    fn split_external(msg: &Cell) -> (Address, Option<Cell>, Cell) {
        let mut s = msg.parse();
        assert_eq!(s.load_uint(2).unwrap(), 0b10);
        assert_eq!(s.load_address().unwrap(), None);
        let dest = s.load_address().unwrap().unwrap();
        assert_eq!(s.load_coins().unwrap(), 0);
        let init = if s.load_bit().unwrap() {
            Some(if s.load_bit().unwrap() {
                s.load_ref().unwrap().clone()
            } else {
                // inline: no split_depth or special, code, data, no library
                assert_eq!(s.load_uint(2).unwrap(), 0);
                let code = s.load_maybe_ref().unwrap().unwrap().clone();
                let data = s.load_maybe_ref().unwrap().unwrap().clone();
                assert!(!s.load_bit().unwrap());
                StateInit::new(code, data).to_cell().unwrap()
            })
        } else {
            None
        };
        let body = if s.load_bit().unwrap() {
            s.load_ref().unwrap().clone()
        } else {
            s.to_cell().unwrap()
        };
        (dest, init, body)
    }

    /// Re-builds each internal message of a wallet request from its fields
    /// (dest, value, bounce and comment), checking it is byte-identical.
    fn check_internal(msg: &Cell) {
        let mut s = msg.parse();
        assert!(!s.load_bit().unwrap());
        assert!(s.load_bit().unwrap()); // ihr_disabled
        let bounce = s.load_bit().unwrap();
        assert!(!s.load_bit().unwrap());
        assert_eq!(s.load_address().unwrap(), None);
        let dest = s.load_address().unwrap().unwrap();
        let value = s.load_coins().unwrap();
        let mut m = InternalMessage::new(dest, value, bounce);
        s.skip_bits(1 + 4 + 4 + 64 + 32).unwrap();
        assert!(!s.load_bit().unwrap()); // no init
        let body = if s.load_bit().unwrap() {
            Some(s.load_ref().unwrap().clone())
        } else if s.is_empty() {
            None
        } else {
            Some(s.to_cell().unwrap())
        };
        match &body {
            Some(body) if body.bit_len() == 0 && body.refs().is_empty() => {
                // An empty body the wallet app put in a reference, where
                // `InternalMessage` stores it inline: same message
                // otherwise.
                let ours = m.to_cell().unwrap();
                let mut b = CellBuilder::new();
                b.store_bits(ours.data(), ours.bit_len() - 1)
                    .unwrap()
                    .store_bit(true)
                    .unwrap()
                    .store_ref(Cell::empty())
                    .unwrap();
                assert_eq!(b.build().unwrap(), *msg);
                return;
            }
            Some(body) => {
                let text = message::read_comment(body).unwrap().unwrap();
                assert_eq!(message::comment(&text).unwrap(), *body);
                m = m.with_comment(&text).unwrap();
            }
            None => {}
        }
        assert_eq!(m.to_cell().unwrap(), *msg);
    }

    #[test]
    fn wallet_v4r2_mainnet() {
        let code = Cell::from_boc_base64(fx("v4_code")).unwrap();
        assert_eq!(code, wallet::wallet_v4r2_code());
        let data = Cell::from_boc_base64(fx("v4_data")).unwrap();
        let mut s = data.parse();
        s.skip_bits(32).unwrap(); // seqno
        assert_eq!(
            s.load_uint(32).unwrap(),
            wallet::V4_DEFAULT_SUBWALLET_ID as u128
        );
        let pk = s.load_array::<32>().unwrap();
        let w = WalletV4R2::new(pk, 0);
        let address = addr(fx("v4_address"));
        assert_eq!(w.address().unwrap(), address);
        assert_eq!(
            FriendlyAddress::new(address, false, false).to_string(),
            fx("v4_friendly")
        );

        for (prefix, deploy) in [("v4_deploy", true), ("v4_tx", false)] {
            let (_, in_msg) = transaction(prefix);
            let (dest, init, body) = split_external(&in_msg);
            assert_eq!(dest, address);
            assert_eq!(init.is_some(), deploy);
            if let Some(init) = init {
                assert_eq!(init, w.state_init().unwrap().to_cell().unwrap());
            }
            // body: signature, subwallet_id, valid_until, seqno, op 0, (mode, ^msg)*
            let mut s = body.parse();
            let sig = s.load_array::<64>().unwrap();
            assert_eq!(s.load_uint(32).unwrap(), w.subwallet_id as u128);
            let valid_until = s.load_uint(32).unwrap() as u32;
            let seqno = s.load_uint(32).unwrap() as u32;
            assert_eq!(s.load_uint(8).unwrap(), 0);
            let mut msgs = Vec::new();
            while s.remaining_refs() > 0 {
                let mode = s.load_uint(8).unwrap() as u8;
                let m = s.load_ref().unwrap().clone();
                check_internal(&m);
                msgs.push(SendMessage::new(mode, m));
            }
            s.end_parse().unwrap();
            let unsigned = w.transfer(seqno, valid_until, &msgs).unwrap();
            assert!(unsigned.verify(&body, &pk));
            assert!(crate::crypto::ed25519::verify(
                &pk,
                &unsigned.signing_hash(),
                &sig
            ));
            assert_eq!(unsigned.with_signature(&sig).unwrap(), body);
            let ext = w.external_message(body.clone(), deploy).unwrap();
            assert_eq!(
                hex::encode(ext.normalized_hash().unwrap()),
                fx(&std::format!("{prefix}_hash_norm"))
            );
            if deploy {
                // This wallet app put the StateInit and the body in
                // references (as tonweb does), where ton-core's layout
                // (ours) keeps them inline when they fit: the message hash
                // differs, the normalized hash above does not.
                let mut b = CellBuilder::new();
                b.store_uint(0b10, 2).unwrap();
                b.store_address_none().unwrap();
                b.store_address(&address).unwrap();
                b.store_coins(0).unwrap();
                b.store_uint(0b11, 2).unwrap();
                b.store_ref(w.state_init().unwrap().to_cell().unwrap())
                    .unwrap();
                b.store_bit(true).unwrap();
                b.store_ref(body.clone()).unwrap();
                assert_eq!(b.build().unwrap(), in_msg);
                assert_ne!(ext.to_cell().unwrap(), in_msg);
            } else {
                // the whole external message, as the wallet app built it
                assert_eq!(ext.to_cell().unwrap(), in_msg);
            }
            // a wrong key or seqno does not verify
            assert!(!unsigned.verify(&body, &[1; 32]));
            assert!(
                !w.transfer(seqno + 1, valid_until, &msgs)
                    .unwrap()
                    .verify(&body, &pk)
            );
        }
    }

    #[test]
    fn wallet_v5r1_mainnet() {
        let code = Cell::from_boc_base64(fx("v5_code")).unwrap();
        assert_eq!(code, wallet::wallet_v5r1_code());
        let wallet_id: u32 = fx("v5_wallet_id").parse().unwrap();
        assert_eq!(
            wallet::wallet_v5r1_id(wallet::MAINNET_GLOBAL_ID, 0, 0).unwrap(),
            wallet_id
        );
        let data = Cell::from_boc_base64(fx("v5_data")).unwrap();
        let mut s = data.parse();
        assert!(s.load_bit().unwrap());
        s.skip_bits(32).unwrap(); // seqno
        assert_eq!(s.load_uint(32).unwrap(), wallet_id as u128);
        let pk = s.load_array::<32>().unwrap();
        let w = WalletV5R1::new(pk, 0, wallet::MAINNET_GLOBAL_ID);
        assert_eq!(w.wallet_id, wallet_id);
        let address = addr(fx("v5_address"));
        assert_eq!(w.address().unwrap(), address);
        assert_eq!(
            FriendlyAddress::new(address, false, false).to_string(),
            fx("v5_friendly")
        );

        for (prefix, deploy) in [("v5_deploy", true), ("v5_tx", false)] {
            let (_, in_msg) = transaction(prefix);
            let (dest, init, body) = split_external(&in_msg);
            assert_eq!(dest, address);
            assert_eq!(init.is_some(), deploy);
            if let Some(init) = init {
                assert_eq!(init, w.state_init().unwrap().to_cell().unwrap());
            }
            // "sign" wallet_id valid_until seqno Maybe ^OutList bit ... signature
            let mut s = body.parse();
            assert_eq!(
                s.load_uint(32).unwrap(),
                wallet::V5R1_OP_SIGNED_EXTERNAL as u128
            );
            assert_eq!(s.load_uint(32).unwrap(), wallet_id as u128);
            let valid_until = s.load_uint(32).unwrap() as u32;
            let seqno = s.load_uint(32).unwrap() as u32;
            let mut list = s.load_maybe_ref().unwrap().cloned();
            assert!(!s.load_bit().unwrap());
            let sig = s.load_array::<64>().unwrap();
            s.end_parse().unwrap();
            let mut msgs = Vec::new();
            while let Some(node) = list {
                if node.refs().is_empty() {
                    break;
                }
                let mut n = node.parse();
                let prev = n.load_ref().unwrap().clone();
                assert_eq!(n.load_uint(32).unwrap(), wallet::ACTION_SEND_MSG as u128);
                let mode = n.load_uint(8).unwrap() as u8;
                let m = n.load_ref().unwrap().clone();
                n.end_parse().unwrap();
                check_internal(&m);
                msgs.insert(0, SendMessage::new(mode, m));
                list = Some(prev);
            }
            assert!(!msgs.is_empty());
            let unsigned = w.transfer(seqno, valid_until, &msgs).unwrap();
            assert!(unsigned.verify(&body, &pk));
            assert!(crate::crypto::ed25519::verify(
                &pk,
                &unsigned.signing_hash(),
                &sig
            ));
            assert_eq!(unsigned.with_signature(&sig).unwrap(), body);
            let ext = w.external_message(body.clone(), deploy).unwrap();
            assert_eq!(
                hex::encode(ext.normalized_hash().unwrap()),
                fx(&std::format!("{prefix}_hash_norm"))
            );
            assert_eq!(ext.to_cell().unwrap(), in_msg);
        }
    }

    #[test]
    fn sign_and_verify() {
        let seed = [42u8; 32];
        let pk = crate::crypto::ed25519::public_from_seed(&seed);
        let to = addr("EQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4wJB");
        let msg = InternalMessage::new(to, 10_000_000, true)
            .with_comment("hi")
            .unwrap();
        let send = SendMessage::internal(wallet::SEND_MODE_DEFAULT, &msg).unwrap();
        let w5 = WalletV5R1::new(pk, 0, wallet::TESTNET_GLOBAL_ID);
        assert_ne!(
            w5.address().unwrap(),
            WalletV5R1::new(pk, 0, wallet::MAINNET_GLOBAL_ID)
                .address()
                .unwrap()
        );
        let w4 = WalletV4R2::new(pk, 0);
        let bodies: [(UnsignedBody, Cell); 2] = [
            {
                let u = w5
                    .transfer(0, 1_900_000_000, core::slice::from_ref(&send))
                    .unwrap();
                let b = u.sign(&seed).unwrap();
                (u, b)
            },
            {
                let u = w4
                    .transfer(3, 1_900_000_000, core::slice::from_ref(&send))
                    .unwrap();
                let b = u.sign(&seed).unwrap();
                (u, b)
            },
        ];
        for (u, b) in &bodies {
            assert!(u.verify(b, &pk));
            assert!(!u.verify(b, &[2; 32]));
        }
        // the deploy message carries the StateInit; the hash ignores it
        let ext = w5.external_message(bodies[0].1.clone(), true).unwrap();
        let plain = w5.external_message(bodies[0].1.clone(), false).unwrap();
        assert!(ext.init.is_some());
        assert_ne!(ext.to_cell().unwrap(), plain.to_cell().unwrap());
        assert_eq!(
            ext.normalized_hash().unwrap(),
            plain.normalized_hash().unwrap()
        );
        assert_eq!(
            message::normalized_hash(&ext.to_cell().unwrap()).unwrap(),
            ext.normalized_hash().unwrap()
        );
        // too many messages
        let five = vec![send.clone(); 5];
        assert_eq!(w4.transfer(0, 0, &five), Err(Error::TooLarge));
        let many = vec![send.clone(); 256];
        assert_eq!(w5.transfer(0, 0, &many), Err(Error::TooLarge));
        assert!(w5.transfer(0, 0, &many[..255]).is_ok());
        // v5r1 adds +2 to every mode
        let u = w5
            .transfer(0, 0, &[SendMessage::new(1, msg.to_cell().unwrap())])
            .unwrap();
        let mut s = u.signing_cell().parse();
        s.skip_bits(128).unwrap();
        let mut n = s.load_maybe_ref().unwrap().unwrap().parse();
        n.skip_bits(32).unwrap();
        assert_eq!(n.load_uint(8).unwrap(), 3);
    }

    #[test]
    fn jetton_transfer_mainnet() {
        let body = Cell::from_boc_base64(fx("jetton_body")).unwrap();
        assert_eq!(hex::encode(body.hash()), fx("jetton_body_hash"));
        let t = JettonTransfer::from_cell(&body).unwrap();
        assert_eq!(t.query_id, fx("jetton_query_id").parse::<u64>().unwrap());
        assert_eq!(t.amount, fx("jetton_amount").parse::<u128>().unwrap());
        assert_eq!(t.destination, addr(fx("jetton_destination")));
        assert_eq!(t.response_destination, Some(addr(fx("jetton_response"))));
        assert_eq!(t.custom_payload, None);
        assert_eq!(
            t.forward_ton_amount,
            fx("jetton_forward_ton").parse::<u128>().unwrap()
        );
        assert_eq!(t.forward_payload, None);
        assert_eq!(t.to_cell().unwrap(), body);
        let mut t2 = JettonTransfer::new(t.amount, t.destination, t.response_destination);
        t2.query_id = t.query_id;
        t2.forward_ton_amount = t.forward_ton_amount;
        assert_eq!(t2.to_cell().unwrap(), body);
        // with a comment as the forward payload (in a reference)
        t2.forward_payload = Some(message::comment("order 7").unwrap());
        let c = t2.to_cell().unwrap();
        assert_eq!(JettonTransfer::from_cell(&c).unwrap(), t2);
        assert_eq!(
            fx("jetton_sender_friendly").parse::<Address>().unwrap(),
            addr(fx("jetton_response"))
        );
    }

    #[test]
    fn jetton_wallet_addresses_mainnet() {
        let code = Cell::from_boc_base64(fx("usdt_jetton_wallet_code")).unwrap();
        assert_eq!(code.cell_type(), CellType::Library);
        let master = addr(fx("usdt_master"));
        assert_eq!(
            fx("usdt_master_friendly").parse::<Address>().unwrap(),
            master
        );
        let jw = wallet::stablecoin_jetton_wallet_address(&addr(fx("usdt_owner")), &master, &code)
            .unwrap();
        assert_eq!(jw, addr(fx("usdt_jetton_wallet")));
        assert_eq!(
            FriendlyAddress::new(jw, true, false).to_string(),
            fx("usdt_jetton_wallet_friendly")
        );
        let code = Cell::from_boc_base64(fx("ref_jetton_wallet_code")).unwrap();
        let jw = wallet::standard_jetton_wallet_address(
            &addr(fx("ref_owner")),
            &addr(fx("ref_master")),
            &code,
        )
        .unwrap();
        assert_eq!(jw, addr(fx("ref_jetton_wallet")));
    }

    #[test]
    fn contract_address_ton_core() {
        // ton-core contractAddress.spec.ts
        let code = CellBuilder::new()
            .store_uint(1, 8)
            .unwrap()
            .build()
            .unwrap();
        let data = CellBuilder::new()
            .store_uint(2, 8)
            .unwrap()
            .build()
            .unwrap();
        let a = StateInit::new(code, data).address(0).unwrap();
        assert_eq!(a, addr("EQCSY_vTjwGrlvTvkfwhinJ60T2oiwgGn3U7Tpw24kupIhHz"));
    }

    #[test]
    fn comments() {
        for text in [
            "",
            "hello",
            &"x".repeat(123),
            &"é".repeat(200),
            &"z".repeat(1000),
        ] {
            let c = message::comment(text).unwrap();
            assert_eq!(message::read_comment(&c).unwrap().as_deref(), Some(text));
        }
        let long = message::comment(&"a".repeat(124)).unwrap();
        assert_eq!(long.bit_len(), 32 + 123 * 8);
        assert_eq!(long.refs()[0].bit_len(), 8);
        let not = CellBuilder::new()
            .store_uint(5, 32)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(message::read_comment(&not).unwrap(), None);
    }

    #[test]
    fn coins_use_minimal_unsigned_bytes() {
        use super::super::cell::MAX_COINS;

        for amount in [0, 1, 255, 256, u64::MAX as u128, MAX_COINS] {
            let mut b = CellBuilder::new();
            b.store_coins(amount).unwrap();
            let cell = b.build().unwrap();
            let mut s = cell.parse();
            assert_eq!(s.load_coins().unwrap(), amount);
            s.end_parse().unwrap();
        }
        // TON's VarUInteger::validate_skip rejects a zero first byte.
        for len in 1..=15 {
            let mut b = CellBuilder::new();
            b.store_bit(true)
                .unwrap()
                .store_uint(len, 4)
                .unwrap()
                .store_uint(if len == 1 { 0 } else { 1 }, len as usize * 8)
                .unwrap();
            let cell = b.build().unwrap();
            let mut s = cell.parse();
            assert!(s.load_bit().unwrap());
            let before = s.remaining_bits();
            assert_eq!(s.load_coins(), Err(Error::NonCanonical));
            assert_eq!(s.remaining_bits(), before);
        }
    }

    #[test]
    fn builder_and_slice() {
        let a = Address::new(-1, [9; 32]);
        let mut b = CellBuilder::new();
        b.store_coins(0)
            .unwrap()
            .store_coins(1)
            .unwrap()
            .store_coins(crate::ton::cell::MAX_COINS)
            .unwrap()
            .store_address(&a)
            .unwrap()
            .store_address_none()
            .unwrap()
            .store_int(-5, 7)
            .unwrap()
            .store_maybe_ref(None)
            .unwrap()
            .store_maybe_ref(Some(Cell::empty()))
            .unwrap();
        assert_eq!(
            b.store_coins(crate::ton::cell::MAX_COINS + 1).unwrap_err(),
            Error::Overflow
        );
        assert_eq!(b.store_uint(4, 2).unwrap_err(), Error::Overflow);
        assert_eq!(b.store_int(64, 7).unwrap_err(), Error::Overflow);
        let c = b.build().unwrap();
        assert_eq!(c.bit_len(), 4 + 12 + 124 + 267 + 2 + 7 + 2);
        let mut s = c.parse();
        assert_eq!(s.load_coins().unwrap(), 0);
        assert_eq!(s.load_coins().unwrap(), 1);
        assert_eq!(s.load_coins().unwrap(), crate::ton::cell::MAX_COINS);
        assert_eq!(s.load_address().unwrap(), Some(a));
        assert_eq!(s.load_address().unwrap(), None);
        assert_eq!(s.load_int(7).unwrap(), -5);
        assert_eq!(s.load_maybe_ref().unwrap(), None);
        assert_eq!(s.load_maybe_ref().unwrap(), Some(&Cell::empty()));
        s.end_parse().unwrap();
        assert_eq!(s.load_bit(), Err(Error::UnexpectedEof));
        assert_eq!(s.load_ref().unwrap_err(), Error::UnexpectedEof);
        // limits
        let mut b = CellBuilder::new();
        b.store_zeros(1023).unwrap();
        assert_eq!(b.store_bit(true).unwrap_err(), Error::TooLarge);
        for _ in 0..4 {
            b.store_ref(Cell::empty()).unwrap();
        }
        assert_eq!(b.store_ref(Cell::empty()).unwrap_err(), Error::TooLarge);
        assert_eq!(
            b.build().unwrap().to_builder().build().unwrap(),
            b.build().unwrap()
        );
        // strict constructors
        assert_eq!(Cell::new(&[0x81], 1, Vec::new()), Err(Error::InvalidData));
        assert_eq!(
            Cell::new(&[0x80, 0], 1, Vec::new()),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            Cell::new(&[0x80], 1, Vec::new()).unwrap().to_string(),
            "x{C_}"
        );
        assert!(Cell::new_exotic(&[9; 33], 264, Vec::new()).is_err());
    }
}

#[cfg(feature = "alloc")]
mod v5_actions_and_messages {
    use super::super::boc;
    use super::super::cell::{Cell, CellBuilder};
    use super::super::message::{self, Anycast, InternalMessage, Message, MessageInfo, MsgAddress};
    use super::super::wallet::{
        self, ExtendedAction, SendMessage, V5R1Auth, V5R1Request, WalletV5R1,
    };
    use super::*;
    use std::vec::Vec;

    fn mock_address() -> Address {
        Address::new(0, [0x11; 32])
    }

    fn uint8_zero_body() -> Cell {
        let mut b = CellBuilder::new();
        b.store_uint(0, 8).unwrap();
        b.build().unwrap()
    }

    /// `mockMessageRelaxed1` of WalletV5R1Actions.spec.ts: an external-out
    /// message, no addresses, created at 0, body `uint8 0`.
    fn mock_message_1() -> Cell {
        Message::new(
            MessageInfo::ExternalOut {
                src: MsgAddress::None,
                dest: MsgAddress::None,
                created_lt: 0,
                created_at: 0,
            },
            uint8_zero_body(),
        )
        .to_cell()
        .unwrap()
    }

    /// `mockMessageRelaxed2`: an internal message to `0:22..22` of 1
    /// nanoton, IHR and forward fees 1, created at lt 12345, time 123456.
    fn mock_message_2() -> Cell {
        Message::new(
            MessageInfo::Internal {
                ihr_disabled: true,
                bounce: false,
                bounced: false,
                src: MsgAddress::None,
                dest: Address::new(0, [0x22; 32]).into(),
                value: 1,
                extra_currencies: None,
                ihr_fee: 1,
                fwd_fee: 1,
                created_lt: 12345,
                created_at: 123456,
            },
            uint8_zero_body(),
        )
        .to_cell()
        .unwrap()
    }

    fn inner(messages: &[SendMessage], actions: &[ExtendedAction]) -> Cell {
        let mut b = CellBuilder::new();
        wallet::store_inner_request(&mut b, messages, actions, 0).unwrap();
        b.build().unwrap()
    }

    /// "Should serialize extended out list and produce the expected boc"
    /// and "... for complex structures".
    #[test]
    fn extended_out_list_ton_vectors() {
        let m1 = SendMessage::new(3, mock_message_1());
        let m2 = SendMessage::new(0, mock_message_2());
        for (messages, actions, boc) in [
            (
                std::vec![m1.clone()],
                std::vec![
                    ExtendedAction::AddExtension(mock_address()),
                    ExtendedAction::SetSignatureAllowed(false),
                ],
                "b5ee9c72410105010046000245c0a000888888888888888888888888888888888888888888888888888888888888888c0104020a0ec3c86d0302030000001cc000000000000000000000000000000304409c06218f",
            ),
            (
                std::vec![m1, m2],
                std::vec![
                    ExtendedAction::AddExtension(mock_address()),
                    ExtendedAction::SetSignatureAllowed(false),
                    ExtendedAction::RemoveExtension(mock_address()),
                ],
                "b5ee9c724101080100ab000245c0a000888888888888888888888888888888888888888888888888888888888888888c0301010304400200450380022222222222222222222222222222222222222222222222222222222222222230020a0ec3c86d0005040068420011111111111111111111111111111111111111111111111111111111111111110808404404000000000000c0e40007890000020a0ec3c86d030706001cc0000000000000000000000000000000a78e5373",
            ),
        ] {
            let expected = Cell::from_boc(&unhex(boc)).unwrap();
            let cell = inner(&messages, &actions);
            assert_eq!(cell, expected);
            let mut s = expected.parse();
            let (m, a) = wallet::load_inner_request(&mut s).unwrap();
            assert_eq!(m, messages);
            assert_eq!(a, actions);
            // and the messages read back as messages
            for sm in &m {
                let parsed = Message::from_cell(&sm.message).unwrap();
                assert_eq!(parsed.to_cell().unwrap(), sm.message);
            }
        }
    }

    /// Single actions, as WalletV5R1Actions.spec.ts serializes them.
    #[test]
    fn extended_action_layouts() {
        for (action, tag, tail_bits) in [
            (ExtendedAction::SetSignatureAllowed(true), 0x04u8, 1usize),
            (ExtendedAction::SetSignatureAllowed(false), 0x04, 1),
            (ExtendedAction::AddExtension(mock_address()), 0x02, 267),
            (ExtendedAction::RemoveExtension(mock_address()), 0x03, 267),
        ] {
            let cell = inner(&[], &[action]);
            let mut s = cell.parse();
            assert!(!s.load_bit().unwrap()); // no out list
            assert!(s.load_bit().unwrap()); // has_other_actions
            assert_eq!(s.load_uint(8).unwrap(), tag as u128);
            assert_eq!(s.remaining_bits(), tail_bits);
            match action {
                ExtendedAction::SetSignatureAllowed(on) => assert_eq!(s.load_bit().unwrap(), on),
                _ => assert_eq!(s.load_address().unwrap(), Some(mock_address())),
            }
        }
    }

    #[test]
    fn v5r1_signed_action_restrictions() {
        // ton-blockchain/wallet-contract-v5, contracts/wallet_v5.fc,
        // process_actions at 4fab977f4fae3a37c1aac216ed2b7e611a9bc2af.
        let wallet = WalletV5R1::new([7; 32], 0, wallet::MAINNET_GLOBAL_ID);
        let other = Address::new(-1, [0x11; 32]);
        for (action, error) in [
            (ExtendedAction::AddExtension(other), Error::InvalidAddress),
            (
                ExtendedAction::RemoveExtension(other),
                Error::InvalidAddress,
            ),
            (
                ExtendedAction::SetSignatureAllowed(true),
                Error::UnsupportedField,
            ),
            (
                ExtendedAction::SetSignatureAllowed(false),
                Error::UnsupportedField,
            ),
        ] {
            assert_eq!(wallet.request(1, 2, &[], &[action]), Err(error));
            assert_eq!(wallet.internal_request(1, 2, &[], &[action]), Err(error));
        }
    }

    #[test]
    fn v5r1_requests_round_trip() {
        let seed = [9u8; 32];
        let pk = crate::crypto::ed25519::public_from_seed(&seed);
        let w = WalletV5R1::new(pk, 0, wallet::MAINNET_GLOBAL_ID);
        let msgs = [
            SendMessage::new(1, mock_message_2()),
            SendMessage::new(0, mock_message_2()),
        ];
        let actions = [
            ExtendedAction::AddExtension(mock_address()),
            ExtendedAction::RemoveExtension(Address::new(0, [0x33; 32])),
            ExtendedAction::SetSignatureAllowed(true),
        ];
        // external: modes get +2
        let u = w.request(4, 1_900_000_000, &msgs, &actions[..2]).unwrap();
        let body = u.sign(&seed).unwrap();
        let r = V5R1Request::parse(&body).unwrap();
        let V5R1Auth::SignedExternal {
            wallet_id,
            valid_until,
            seqno,
            signature,
        } = r.auth
        else {
            panic!("not external");
        };
        assert_eq!(
            (wallet_id, valid_until, seqno),
            (w.wallet_id, 1_900_000_000, 4)
        );
        assert_eq!(r.messages[0].mode, 3);
        assert_eq!(r.messages[1].mode, 2);
        assert_eq!(r.actions, &actions[..2]);
        assert_eq!(r.unsigned_body(), Some(&u));
        assert!(u.verify(&body, &pk));
        assert_eq!(u.with_signature(&signature).unwrap(), body);
        // internal: modes kept
        let u = w.internal_request(5, 7, &msgs, &actions[..1]).unwrap();
        let body = u.sign(&seed).unwrap();
        let r = V5R1Request::parse(&body).unwrap();
        assert!(matches!(r.auth, V5R1Auth::SignedInternal { seqno: 5, .. }));
        assert_eq!(r.messages, msgs);
        assert_eq!(r.actions, &actions[..1]);
        assert!(r.unsigned_body().unwrap().verify(&body, &pk));
        // extension: no signature
        let body = WalletV5R1::extension_request(77, &msgs[..1], &actions).unwrap();
        let mut s = body.parse();
        assert_eq!(s.load_uint(32).unwrap(), 0x6578746e);
        let r = V5R1Request::parse(&body).unwrap();
        assert_eq!(r.auth, V5R1Auth::Extension { query_id: 77 });
        assert_eq!(r.messages, &msgs[..1]);
        assert_eq!(r.actions, actions);
        assert!(r.unsigned_body().is_none());
        let body = WalletV5R1::extension_request(0, &[], &[]).unwrap();
        let r = V5R1Request::parse(&body).unwrap();
        assert!(r.messages.is_empty() && r.actions.is_empty());
        // the plain transfer is a request without actions
        assert_eq!(
            w.transfer(1, 2, &msgs).unwrap(),
            w.request(1, 2, &msgs, &[]).unwrap()
        );
        // rejects
        let mut b = CellBuilder::new();
        b.store_uint(0x1234, 32).unwrap();
        assert_eq!(
            V5R1Request::parse(&b.build().unwrap()),
            Err(Error::InvalidData)
        );
        let mut b = CellBuilder::new();
        b.store_uint(0x6578746e, 32)
            .unwrap()
            .store_uint(0, 64)
            .unwrap()
            .store_bit(false)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .store_uint(0x05, 8)
            .unwrap();
        assert_eq!(
            V5R1Request::parse(&b.build().unwrap()),
            Err(Error::UnsupportedField)
        );
    }

    /// The mainnet v5r1 requests read back as requests whose signature
    /// verifies.
    #[test]
    fn v5r1_mainnet_requests_parse() {
        const FIXTURES: &str = include_str!("testdata/toncenter_mainnet.txt");
        let fx = |key: &str| {
            FIXTURES
                .lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix(": "))
                .unwrap()
        };
        let data = Cell::from_boc_base64(fx("v5_data")).unwrap();
        let mut s = data.parse();
        s.skip_bits(1 + 32 + 32).unwrap();
        let pk = s.load_array::<32>().unwrap();
        for prefix in ["v5_deploy", "v5_tx"] {
            let tx = Cell::from_boc_base64(fx(&std::format!("{prefix}_boc"))).unwrap();
            let in_msg = tx.refs()[0]
                .parse()
                .load_maybe_ref()
                .unwrap()
                .unwrap()
                .clone();
            let msg = Message::from_cell(&in_msg).unwrap();
            assert_eq!(msg.to_cell().unwrap(), in_msg);
            let MessageInfo::ExternalIn { dest, .. } = &msg.info else {
                panic!("not external");
            };
            assert_eq!(dest.address(), Some(addr_of(fx("v5_address"))));
            let r = V5R1Request::parse(&msg.body).unwrap();
            assert!(matches!(r.auth, V5R1Auth::SignedExternal { .. }));
            assert!(!r.messages.is_empty());
            assert!(r.unsigned_body().unwrap().verify(&msg.body, &pk));
            for m in &r.messages {
                let parsed = Message::from_cell(&m.message).unwrap();
                assert!(matches!(parsed.info, MessageInfo::Internal { .. }));
                assert_eq!(parsed.to_cell().unwrap(), m.message);
            }
        }
    }

    fn addr_of(s: &str) -> Address {
        s.parse().unwrap()
    }

    /// ton-core BitReader.spec.ts "should read anycat address": the
    /// anycast prefix rewrites the account id's first bits.
    #[test]
    fn anycast_ton_core() {
        let mut b = CellBuilder::new();
        b.store_uint(0b10, 2)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .store_uint(2, 5)
            .unwrap()
            .store_uint(1, 2)
            .unwrap()
            .store_int(0, 8)
            .unwrap()
            .store_uint(0, 128)
            .unwrap()
            .store_uint(1, 128)
            .unwrap();
        let cell = b.build().unwrap();
        let a = MsgAddress::load(&mut cell.parse()).unwrap();
        assert_eq!(
            a.address().unwrap().to_string(),
            "0:4000000000000000000000000000000000000000000000000000000000000001"
        );
        let MsgAddress::Std { anycast, .. } = &a else {
            panic!("not std");
        };
        assert_eq!(*anycast, Some(Anycast::new(2, 1).unwrap()));
        let mut back = CellBuilder::new();
        a.store(&mut back).unwrap();
        assert_eq!(back.build().unwrap(), cell);
        // the plain loader still refuses it
        assert_eq!(cell.parse().load_address(), Err(Error::UnsupportedField));
    }

    #[test]
    fn malformed_message_addresses() {
        for (bits, bit_len, error) in [
            (vec![0xab], 4, Error::InvalidData),
            (vec![0xab, 0], 8, Error::InvalidLength),
            (vec![], 1, Error::InvalidLength),
            (vec![0; 64], 512, Error::InvalidLength),
        ] {
            for address in [
                MsgAddress::External {
                    bits: bits.clone(),
                    bit_len,
                },
                MsgAddress::Var {
                    anycast: None,
                    workchain: 0,
                    bits,
                    bit_len,
                },
            ] {
                assert_eq!(address.store(&mut CellBuilder::new()), Err(error));
            }
        }
        let mut anycast = Anycast::new(1, 1).unwrap();
        anycast.depth = 40;
        let bad = MsgAddress::Std {
            anycast: Some(anycast),
            workchain: 0,
            hash: [0; 32],
        };
        assert_eq!(bad.address(), None);
        assert_eq!(bad.store(&mut CellBuilder::new()), Err(Error::InvalidData));
    }

    #[test]
    fn external_message_preserves_exotic_body() {
        let mut data = [0x3a; 33];
        data[0] = 2; // library reference
        let body = Cell::new_exotic(&data, 264, vec![]).unwrap();
        let msg = message::ExternalMessage::new(mock_address(), body.clone());
        let cell = msg.to_cell().unwrap();
        let parsed = Message::from_cell(&cell).unwrap();
        assert!(parsed.body_in_ref);
        assert_eq!(parsed.body, body);
        assert_eq!(
            message::normalized_hash(&cell).unwrap(),
            msg.normalized_hash().unwrap()
        );
        let mut explicit = Message::new(parsed.info, body);
        assert_eq!(explicit.to_cell().unwrap(), cell);
        explicit.body_in_ref = false;
        assert_eq!(explicit.to_cell(), Err(Error::InvalidData));
    }

    #[test]
    fn signed_wallet_message_roundtrips() {
        use crate::crypto::ed25519;

        let seed = [7; 32];
        let pk = ed25519::public_from_seed(&seed);
        let wallet = WalletV5R1::new(pk, -1, wallet::MAINNET_GLOBAL_ID);
        for (seqno, size) in [0, 123, 124, 251].into_iter().enumerate() {
            let text = "x".repeat(size);
            let transfer = InternalMessage::new(mock_address(), 1_000_000, false)
                .with_comment(&text)
                .unwrap();
            let send = SendMessage::internal(wallet::SEND_MODE_DEFAULT, &transfer).unwrap();
            let request = wallet
                .transfer(seqno as u32, 1_800_000_000, &[send])
                .unwrap();
            let ext = wallet
                .external_message(request.sign(&seed).unwrap(), seqno == 0)
                .unwrap();
            let cell = ext.to_cell().unwrap();
            let raw =
                boc::serialize(core::slice::from_ref(&cell), seqno % 2 == 0, seqno < 2).unwrap();
            let decoded = Cell::from_boc(&raw).unwrap();
            assert_eq!(
                message::normalized_hash(&decoded).unwrap(),
                ext.normalized_hash().unwrap()
            );
            let outer = Message::from_cell(&decoded).unwrap();
            assert_eq!(outer.to_cell().unwrap(), cell);
            assert_eq!(outer.init.is_some(), seqno == 0);
            let signed = wallet::V5R1Request::parse(&outer.body).unwrap();
            assert!(signed.unsigned_body().unwrap().verify(&outer.body, &pk));
            let inner = Message::from_cell(&signed.messages[0].message).unwrap();
            assert_eq!(inner.to_cell().unwrap(), transfer.to_cell().unwrap());
            assert_eq!(message::read_comment(&inner.body).unwrap(), Some(text));
        }
    }

    /// The address kinds of tonutils-go's `TestSlice_LoadAddrVariants`,
    /// built bit by bit as that test does, read and written back.
    #[test]
    fn address_kinds_tonutils() {
        let ext = MsgAddress::External {
            bits: std::vec![0xaa, 0xbb, 0xc0],
            bit_len: 20,
        };
        let var = MsgAddress::Var {
            anycast: None,
            workchain: -1,
            bits: std::vec![0xde, 0xad, 0xb0],
            bit_len: 20,
        };
        for a in [&ext, &var] {
            let mut b = CellBuilder::new();
            a.store(&mut b).unwrap();
            let cell = b.build().unwrap();
            assert_eq!(&MsgAddress::load(&mut cell.parse()).unwrap(), a);
            assert_eq!(a.address(), None);
        }
        // std with anycast: depth 3, prefix 101, workchain 0xff
        let mut b = CellBuilder::new();
        b.store_uint(0b10, 2)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .store_uint(3, 5)
            .unwrap()
            .store_uint(0b101, 3)
            .unwrap()
            .store_uint(0xff, 8)
            .unwrap()
            .store_bytes(&[0xab; 32])
            .unwrap();
        let cell = b.build().unwrap();
        let a = MsgAddress::load(&mut cell.parse()).unwrap();
        assert_eq!(
            a,
            MsgAddress::Std {
                anycast: Some(Anycast::new(3, 0b101).unwrap()),
                workchain: -1,
                hash: [0xab; 32],
            }
        );
        let mut back = CellBuilder::new();
        a.store(&mut back).unwrap();
        assert_eq!(back.build().unwrap(), cell);
        // var with anycast: depth 3, prefix 101, 20 bits, workchain -1
        let mut b = CellBuilder::new();
        b.store_uint(0b11, 2)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .store_uint(3, 5)
            .unwrap()
            .store_uint(0b101, 3)
            .unwrap()
            .store_uint(20, 9)
            .unwrap()
            .store_int(-1, 32)
            .unwrap()
            .store_bits(&[0xf0, 0x0d, 0x50], 20)
            .unwrap();
        let cell = b.build().unwrap();
        let a = MsgAddress::load(&mut cell.parse()).unwrap();
        assert_eq!(
            a,
            MsgAddress::Var {
                anycast: Some(Anycast::new(3, 0b101).unwrap()),
                workchain: -1,
                bits: std::vec![0xf0, 0x0d, 0x50],
                bit_len: 20,
            }
        );
        let mut back = CellBuilder::new();
        a.store(&mut back).unwrap();
        assert_eq!(back.build().unwrap(), cell);
        // bad anycast depths
        assert!(Anycast::new(0, 0).is_err());
        assert!(Anycast::new(31, 0).is_err());
        assert!(Anycast::new(2, 4).is_err());
        let mut b = CellBuilder::new();
        b.store_uint(0b10, 2)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .store_uint(0, 5)
            .unwrap()
            .store_zeros(8 + 256)
            .unwrap();
        assert_eq!(
            MsgAddress::load(&mut b.build().unwrap().parse()),
            Err(Error::InvalidData)
        );
    }

    /// A message with `addr_var` and anycast addresses reads and writes
    /// back, and its normalized hash reads its destination.
    #[test]
    fn message_with_var_addresses() {
        let dest = MsgAddress::Var {
            anycast: Some(Anycast::new(3, 0b101).unwrap()),
            workchain: 7,
            bits: std::vec![0x12, 0x34, 0x50],
            bit_len: 20,
        };
        let info = MessageInfo::ExternalIn {
            src: MsgAddress::External {
                bits: std::vec![0xaa],
                bit_len: 8,
            },
            dest: dest.clone(),
            import_fee: 5,
        };
        let m = Message::new(info, uint8_zero_body());
        let cell = m.to_cell().unwrap();
        let back = Message::from_cell(&cell).unwrap();
        assert_eq!(back, m);
        assert!(super::super::message::normalized_hash(&cell).is_ok());
        // an internal message may not go to an external address
        let bad = Message::new(
            MessageInfo::Internal {
                ihr_disabled: true,
                bounce: true,
                bounced: false,
                src: MsgAddress::None,
                dest: MsgAddress::None,
                value: 0,
                extra_currencies: None,
                ihr_fee: 0,
                fwd_fee: 0,
                created_lt: 0,
                created_at: 0,
            },
            Cell::empty(),
        );
        assert_eq!(bad.to_cell(), Err(Error::InvalidAddress));
        // The same invalid header, built directly with two addr_none fields.
        let mut raw = CellBuilder::new();
        raw.store_uint(0b0110, 4)
            .unwrap()
            .store_zeros(4 + 4 + 1 + 4 + 4 + 64 + 32 + 2)
            .unwrap();
        assert_eq!(
            Message::from_cell(&raw.build().unwrap()),
            Err(Error::InvalidAddress)
        );
    }

    /// ton-core Message.spec.ts "should handle edge case with extra
    /// currency": reads and stores back identically.
    #[test]
    fn message_extra_currency_ton_core() {
        let tx = "te6cckEBBwEA3QADs2gB7ix8WDhQdzzFOCf6hmZ2Dzw2vFNtbavUArvbhXqqqmEAMpuMhx8zp7O3wqMokkuyFkklKpftc4Dh9_5bvavmCo-UXR6uVOIGMkCwAAAAAAC3GwLLUHl_4AYCAQCA_____________________________________________________________________________________gMBPAUEAwFDoAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAOAUACAAAAAAAAAANoAAAAAEIDF-r-4Q";
        let std: std::string::String = tx
            .chars()
            .map(|c| match c {
                '-' => '+',
                '_' => '/',
                c => c,
            })
            .collect();
        let cell = Cell::from_boc_base64(&std).unwrap();
        let m = Message::from_cell(&cell).unwrap();
        let MessageInfo::Internal {
            extra_currencies, ..
        } = &m.info
        else {
            panic!("not internal");
        };
        assert!(extra_currencies.is_some());
        assert!(m.init.is_some());
        assert_eq!(m.to_cell().unwrap(), cell);
        let _: Vec<u8> = cell.to_boc();
    }
}
