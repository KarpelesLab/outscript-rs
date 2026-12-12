//! Stellar tests.
//!
//! Vectors:
//! - SEP-23 (strkeys) and SEP-5 (key derivation), from stellar-protocol at
//!   commit 8b1533dd56e35ba1d2504c4a778bbae62eddf621
//!   (`ecosystem/sep-0023.md`, `ecosystem/sep-0005.md`);
//! - mainnet transactions from Horizon (`https://horizon.stellar.org/transactions/<hash>`,
//!   `envelope_xdr` and `hash`, `inner_transaction.hash` for fee bumps),
//!   fetched on 2026-12-12 from ledgers 65960994 to 65960997, with the
//!   decoded fields checked against Horizon's `/transactions/<hash>/operations`.

use super::*;
use crate::crypto::ed25519;

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

// --- SEP-23 ---

const SEP23_KEY: &str = "3f0c34bf93ad0d9971d04ccc90f705511c838aad9734a4a2fb0d7a03fc7fe89a";

#[test]
fn sep23_valid() {
    let k = h32(SEP23_KEY);
    let cases: &[(&str, StrKey)] = &[
        (
            "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ",
            StrKey::AccountId(k),
        ),
        (
            "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUQ",
            StrKey::MuxedAccount { ed25519: k, id: 0 },
        ),
        (
            "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK",
            StrKey::MuxedAccount {
                ed25519: k,
                id: 9223372036854775808,
            },
        ),
        (
            "PA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAQACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB6IBZGM",
            StrKey::SignedPayload(
                SignedPayload::new(
                    k,
                    &hex::decode(
                        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                    )
                    .unwrap(),
                )
                .unwrap(),
            ),
        ),
        (
            "PA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAOQCAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUAAAAFGBU",
            StrKey::SignedPayload(
                SignedPayload::new(
                    k,
                    &hex::decode("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d")
                        .unwrap(),
                )
                .unwrap(),
            ),
        ),
        (
            "CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUWDA",
            StrKey::Contract(k),
        ),
        (
            "LA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUPJN",
            StrKey::LiquidityPool(k),
        ),
        (
            "BAAD6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGR4TU",
            StrKey::ClaimableBalance(k),
        ),
        (
            "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAAAWWC",
            StrKey::MuxedContract { contract: k, id: 0 },
        ),
        (
            "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAACWJY",
            StrKey::MuxedContract {
                contract: k,
                id: 9223372036854775808,
            },
        ),
    ];
    for (s, key) in cases {
        assert_eq!(StrKey::decode(s).unwrap(), *key, "{s}");
        assert_eq!(key.to_string(), *s);
        let mut buf = [0u8; strkey::MAX_STRKEY_LEN];
        let n = key.encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], s.as_bytes());
    }
    assert_eq!(
        decode_account_id("GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ").unwrap(),
        k
    );
    assert!(decode_account_id("CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUWDA").is_err());
}

#[test]
fn sep23_invalid() {
    // the array at the end of SEP-23's invalid test cases
    for s in [
        "GAAAAAAAACGC6",
        "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUR",
        "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZA",
        "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUACUSI",
        "G47QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVP2I",
        "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLKA",
        "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAAV75I",
        "M47QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUQ",
        "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUK===",
        "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUO",
        "PA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAQACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB6IAAAAAAAAPM",
        "PA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAOQCAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4Z2PQ",
        "PA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAOQCAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DXFH6",
        "BAAD6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGR4TV",
        "BAAT6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGXACA",
        "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAAAWWD",
        "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAAAWWCA",
        "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAAAAIOUI",
        "W47QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAADXHW",
        "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAAAWWA",
    ] {
        assert!(StrKey::decode(s).is_err(), "{s} decoded");
    }
    // lower case, an empty string and one too long
    assert!(StrKey::decode("ga7qynf7sowq3glr2bgmzehxavirza4kvwltjjfc7mgxua74p7ujvsgz").is_err());
    assert!(StrKey::decode("").is_err());
    assert!(StrKey::decode(&"A".repeat(200)).is_err());
}

#[test]
fn strkey_types_round_trip() {
    let k = [0x5au8; 32];
    for key in [
        StrKey::Seed(k),
        StrKey::PreAuthTx(k),
        StrKey::HashX(k),
        StrKey::SignedPayload(SignedPayload::new(k, &[9u8; 64]).unwrap()),
        StrKey::SignedPayload(SignedPayload::new(k, &[9u8; 1]).unwrap()),
    ] {
        let s = key.to_string();
        assert_eq!(StrKey::decode(&s).unwrap(), key);
    }
    assert!(StrKey::Seed(k).to_string().starts_with('S'));
    assert!(StrKey::PreAuthTx(k).to_string().starts_with('T'));
    assert!(StrKey::HashX(k).to_string().starts_with('X'));
    assert_eq!(format!("{:?}", StrKey::Seed(k)), "Seed(..)");
    assert!(SignedPayload::new(k, &[]).is_err());
    assert!(SignedPayload::new(k, &[0; 65]).is_err());
    assert_eq!(
        StrKey::SignedPayload(SignedPayload::new(k, &[9u8; 64]).unwrap())
            .to_string()
            .len(),
        strkey::MAX_STRKEY_LEN
    );
}

// --- SEP-5 ---

struct Sep5 {
    #[cfg_attr(not(feature = "bip39"), allow(dead_code))]
    mnemonic: &'static str,
    #[cfg_attr(not(feature = "bip39"), allow(dead_code))]
    passphrase: &'static str,
    seed: &'static str,
    key_44_148: &'static str,
    accounts: &'static [(&'static str, &'static str)],
}

const SEP5: &[Sep5] = &[
    Sep5 {
        mnemonic: "illness spike retreat truth genius clock brain pass fit cave bargain toe",
        passphrase: "",
        seed: "e4a5a632e70943ae7f07659df1332160937fad82587216a4c64315a0fb39497ee4a01f76ddab4cba68147977f3a147b6ad584c41808e8238a07f6cc4b582f186",
        key_44_148: "e0eec84fe165cd427cb7bc9b6cfdef0555aa1cb6f9043ff1fe986c3c8ddd22e3",
        accounts: &[
            (
                "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6",
                "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN",
            ),
            (
                "GBAW5XGWORWVFE2XTJYDTLDHXTY2Q2MO73HYCGB3XMFMQ562Q2W2GJQX",
                "SCEPFFWGAG5P2VX5DHIYK3XEMZYLTYWIPWYEKXFHSK25RVMIUNJ7CTIS",
            ),
            (
                "GAY5PRAHJ2HIYBYCLZXTHID6SPVELOOYH2LBPH3LD4RUMXUW3DOYTLXW",
                "SDAILLEZCSA67DUEP3XUPZJ7NYG7KGVRM46XA7K5QWWUIGADUZCZWTJP",
            ),
            (
                "GAOD5NRAEORFE34G5D4EOSKIJB6V4Z2FGPBCJNQI6MNICVITE6CSYIAE",
                "SBMWLNV75BPI2VB4G27RWOMABVRTSSF7352CCYGVELZDSHCXWCYFKXIX",
            ),
            (
                "GBCUXLFLSL2JE3NWLHAWXQZN6SQC6577YMAU3M3BEMWKYPFWXBSRCWV4",
                "SCPCY3CEHMOP2TADSV2ERNNZBNHBGP4V32VGOORIEV6QJLXD5NMCJUXI",
            ),
            (
                "GBRQY5JFN5UBG5PGOSUOL4M6D7VRMAYU6WW2ZWXBMCKB7GPT3YCBU2XZ",
                "SCK27SFHI3WUDOEMJREV7ZJQG34SCBR6YWCE6OLEXUS2VVYTSNGCRS6X",
            ),
            (
                "GBY27SJVFEWR3DUACNBSMJB6T4ZPR4C7ZXSTHT6GMZUDL23LAM5S2PQX",
                "SDJ4WDPOQAJYR3YIAJOJP3E6E4BMRB7VZ4QAEGCP7EYVDW6NQD3LRJMZ",
            ),
            (
                "GAY7T23Z34DWLSTEAUKVBPHHBUE4E3EMZBAQSLV6ZHS764U3TKUSNJOF",
                "SA3HXJUCE2N27TBIZ5JRBLEBF3TLPQEBINP47E6BTMIWW2RJ5UKR2B3L",
            ),
            (
                "GDJTCF62UUYSAFAVIXHPRBR4AUZV6NYJR75INVDXLLRZLZQ62S44443R",
                "SCD5OSHUUC75MSJG44BAT3HFZL2HZMMQ5M4GPDL7KA6HJHV3FLMUJAME",
            ),
            (
                "GBTVYYDIYWGUQUTKX6ZMLGSZGMTESJYJKJWAATGZGITA25ZB6T5REF44",
                "SCJGVMJ66WAUHQHNLMWDFGY2E72QKSI3XGSBYV6BANDFUFE7VY4XNXXR",
            ),
        ],
    },
    Sep5 {
        mnemonic: "resource asthma orphan phone ice canvas fire useful arch jewel impose vague theory cushion top",
        passphrase: "",
        seed: "7b36d4e725b48695c3ffd2b4b317d5552cb157c1a26c46d36a05317f0d3053eb8b3b6496ba39ebd9312d10e3f9937b47a6790541e7c577da027a564862e92811",
        key_44_148: "2e5d4e6b54a4b96c5e887c9ec92f619a3c134d8b1059dcef15c1a9b228ae3751",
        accounts: &[
            (
                "GAVXVW5MCK7Q66RIBWZZKZEDQTRXWCZUP4DIIFXCCENGW2P6W4OA34RH",
                "SAKS7I2PNDBE5SJSUSU2XLJ7K5XJ3V3K4UDFAHMSBQYPOKE247VHAGDB",
            ),
            (
                "GDFCYVCICATX5YPJUDS22KM2GW5QU2KKSPPPT2IC5AQIU6TP3BZSLR5K",
                "SAZ2H5GLAVWCUWNPQMB6I3OHRI63T2ACUUAWSH7NAGYYPXGIOPLPW3Q4",
            ),
            (
                "GAUA3XK3SGEQFNCBM423WIM5WCZ4CR4ZDPDFCYSFLCTODGGGJMPOHAAE",
                "SDVSSLPL76I33DKAI4LFTOAKCHJNCXUERGPCMVFT655Z4GRLWM6ZZTSC",
            ),
            (
                "GAH3S77QXTAPZ77REY6LGFIJ2XWVXFOKXHCFLA6HQTL3POLVZJDHHUDM",
                "SCH56YSGOBYVBC6DO3ZI2PY62GBVXT4SEJSXJOBQYGC2GCEZSB5PEVBZ",
            ),
            (
                "GCSCZVGV2Y3EQ2RATJ7TE6PVWTW5OH5SMG754AF6W6YM3KJF7RMNPB4Y",
                "SBWBM73VUNBGBMFD4E2BA7Q756AKVEAAVTQH34RYEUFD6X64VYL5KXQ2",
            ),
            (
                "GDKWYAJE3W6PWCXDZNMFNFQSPTF6BUDANE6OVRYMJKBYNGL62VKKCNCC",
                "SAVS4CDQZI6PSA5DPCC42S5WLKYIPKXPCJSFYY4N3VDK25T2XX2BTGVX",
            ),
            (
                "GCDTVB4XDLNX22HI5GUWHBXJFBCPB6JNU6ZON7E57FA3LFURS74CWDJH",
                "SDFC7WZT3GDQVQUQMXN7TC7UWDW5E3GSMFPHUT2TSTQ7RKWTRA4PLBAL",
            ),
            (
                "GBTDPL5S4IOUQHDLCZ7I2UXJ2TEHO6DYIQ3F2P5OOP3IS7JSJI4UMHQJ",
                "SA6UO2FIYC6AS2MSDECLR6F7NKCJTG67F7R4LV2GYB4HCZYXJZRLPOBB",
            ),
            (
                "GD3KWA24OIM7V3MZKDAVSLN3NBHGKVURNJ72ZCTAJSDTF7RIGFXPW5FQ",
                "SBDNHDDICLLMBIDZ2IF2D3LH44OVUGGAVHQVQ6BZQI5IQO6AB6KNJCOV",
            ),
            (
                "GB3C6RRQB3V7EPDXEDJCMTS45LVDLSZQ46PTIGKZUY37DXXEOAKJIWSV",
                "SDHRG2J34MGDAYHMOVKVJC6LX2QZMCTIKRO5I4JQ6BJQ36KVL6QUTT72",
            ),
        ],
    },
    Sep5 {
        mnemonic: "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better",
        passphrase: "",
        seed: "937ae91f6ab6f12461d9936dfc1375ea5312d097f3f1eb6fed6a82fbe38c85824da8704389831482db0433e5f6c6c9700ff1946aa75ad8cc2654d6e40f567866",
        key_44_148: "df474e0dc2711089b89af6b089aceeb77e73120e9f895bd330a36fa952835ea8",
        accounts: &[
            (
                "GC3MMSXBWHL6CPOAVERSJITX7BH76YU252WGLUOM5CJX3E7UCYZBTPJQ",
                "SAEWIVK3VLNEJ3WEJRZXQGDAS5NVG2BYSYDFRSH4GKVTS5RXNVED5AX7",
            ),
            (
                "GB3MTYFXPBZBUINVG72XR7AQ6P2I32CYSXWNRKJ2PV5H5C7EAM5YYISO",
                "SBKSABCPDWXDFSZISAVJ5XKVIEWV4M5O3KBRRLSPY3COQI7ZP423FYB4",
            ),
            (
                "GDYF7GIHS2TRGJ5WW4MZ4ELIUIBINRNYPPAWVQBPLAZXC2JRDI4DGAKU",
                "SD5CCQAFRIPB3BWBHQYQ5SC66IB2AVMFNWWPBYGSUXVRZNCIRJ7IHESQ",
            ),
            (
                "GAFLH7DGM3VXFVUID7JUKSGOYG52ZRAQPZHQASVCEQERYC5I4PPJUWBD",
                "SBSGSAIKEF7JYQWQSGXKB4SRHNSKDXTEI33WZDRR6UHYQCQ5I6ZGZQPK",
            ),
            (
                "GAXG3LWEXWCAWUABRO6SMAEUKJXLB5BBX6J2KMHFRIWKAMDJKCFGS3NN",
                "SBIZH53PIRFTPI73JG7QYA3YAINOAT2XMNAUARB3QOWWVZVBAROHGXWM",
            ),
            (
                "GA6RUD4DZ2NEMAQY4VZJ4C6K6VSEYEJITNSLUQKLCFHJ2JOGC5UCGCFQ",
                "SCVM6ZNVRUOP4NMCMMKLTVBEMAF2THIOMHPYSSMPCD2ZU7VDPARQQ6OY",
            ),
            (
                "GCUDW6ZF5SCGCMS3QUTELZ6LSAH6IVVXNRPRLAUNJ2XYLCA7KH7ZCVQS",
                "SBSHUZQNC45IAIRSAHMWJEJ35RY7YNW6SMOEBZHTMMG64NKV7Y52ZEO2",
            ),
            (
                "GBJ646Q524WGBN5X5NOAPIF5VQCR2WZCN6QZIDOSY6VA2PMHJ2X636G4",
                "SC2QO2K2B4EBNBJMBZIKOYSHEX4EZAZNIF4UNLH63AQYV6BE7SMYWC6E",
            ),
            (
                "GDHX4LU6YBSXGYTR7SX2P4ZYZSN24VXNJBVAFOB2GEBKNN3I54IYSRM4",
                "SCGMC5AHAAVB3D4JXQPCORWW37T44XJZUNPEMLRW6DCOEARY3H5MAQST",
            ),
            (
                "GDXOY6HXPIDT2QD352CH7VWX257PHVFR72COWQ74QE3TEV4PK2KCKZX7",
                "SCPA5OX4EYINOPAUEQCPY6TJMYICUS5M7TVXYKWXR3G5ZRAJXY3C37GF",
            ),
        ],
    },
    Sep5 {
        mnemonic: "cable spray genius state float twenty onion head street palace net private method loan turn phrase state blanket interest dry amazing dress blast tube",
        passphrase: "p4ssphr4se",
        seed: "d425d39998fb42ce4cf31425f0eaec2f0a68f47655ea030d6d26e70200d8ff8bd4326b4bdf562ea8640a1501ae93ccd0fd7992116da5dfa24900e570a742a489",
        key_44_148: "c83c61dc97d37832f0f20e258c3ba4040a258800fd14abaff124a4dee114b17e",
        accounts: &[
            (
                "GDAHPZ2NSYIIHZXM56Y36SBVTV5QKFIZGYMMBHOU53ETUSWTP62B63EQ",
                "SAFWTGXVS7ELMNCXELFWCFZOPMHUZ5LXNBGUVRCY3FHLFPXK4QPXYP2X",
            ),
            (
                "GDY47CJARRHHL66JH3RJURDYXAMIQ5DMXZLP3TDAUJ6IN2GUOFX4OJOC",
                "SBQPDFUGLMWJYEYXFRM5TQX3AX2BR47WKI4FDS7EJQUSEUUVY72MZPJF",
            ),
            (
                "GCLAQF5H5LGJ2A6ACOMNEHSWYDJ3VKVBUBHDWFGRBEPAVZ56L4D7JJID",
                "SAF2LXRW6FOSVQNC4HHIIDURZL4SCGCG7UEGG23ZQG6Q2DKIGMPZV6BZ",
            ),
            (
                "GBC36J4KG7ZSIQ5UOSJFQNUP4IBRN6LVUFAHQWT2ODEQ7Y3ASWC5ZN3B",
                "SDCCVBIYZDMXOR4VPC3IYMIPODNEDZCS44LDN7B5ZWECIE57N3BTV4GQ",
            ),
            (
                "GA6NHA4KPH5LFYD6LZH35SIX3DU5CWU3GX6GCKPJPPTQCCQPP627E3CB",
                "SA5TRXTO7BG2Z6QTQT3O2LC7A7DLZZ2RBTGUNCTG346PLVSSHXPNDVNT",
            ),
            (
                "GBOWMXTLABFNEWO34UJNSJJNVEF6ESLCNNS36S5SX46UZT2MNYJOLA5L",
                "SDEOED2KPHV355YNOLLDLVQB7HDPQVIGKXCAJMA3HTM4325ZHFZSKKUC",
            ),
            (
                "GBL3F5JUZN3SQKZ7SL4XSXEJI2SNSVGO6WZWNJLG666WOJHNDDLEXTSZ",
                "SDYNO6TLFNV3IM6THLNGUG5FII4ET2H7NH3KCT6OAHIUSHKR4XBEEI6A",
            ),
            (
                "GA5XPPWXL22HFFL5K5CE37CEPUHXYGSP3NNWGM6IK6K4C3EFHZFKSAND",
                "SDXMJXAY45W3WEFWMYEPLPIF4CXAD5ECQ37XKMGY5EKLM472SSRJXCYD",
            ),
            (
                "GDS5I7L7LWFUVSYVAOHXJET2565MGGHJ4VHGVJXIKVKNO5D4JWXIZ3XU",
                "SAIZA26BUP55TDCJ4U7I2MSQEAJDPDSZSBKBPWQTD5OQZQSJAGNN2IQB",
            ),
            (
                "GBOSMFQYKWFDHJWCMCZSMGUMWCZOM4KFMXXS64INDHVCJ2A2JAABCYRR",
                "SDXDYPDNRMGOF25AWYYKPHFAD3M54IT7LCLG7RWTGR3TS32A4HTUXNOS",
            ),
        ],
    },
    Sep5 {
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        passphrase: "",
        seed: "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
        key_44_148: "03df7921b4f789040e361d07d5e4eddad277c376350d7b5d585400a0ef18f2f5",
        accounts: &[
            (
                "GB3JDWCQJCWMJ3IILWIGDTQJJC5567PGVEVXSCVPEQOTDN64VJBDQBYX",
                "SBUV3MRWKNS6AYKZ6E6MOUVF2OYMON3MIUASWL3JLY5E3ISDJFELYBRZ",
            ),
            (
                "GDVSYYTUAJ3ACHTPQNSTQBDQ4LDHQCMNY4FCEQH5TJUMSSLWQSTG42MV",
                "SCHDCVCWGAKGIMTORV6K5DYYV3BY4WG3RA4M6MCBGJLHUCWU2MC6DL66",
            ),
            (
                "GBFPWBTN4AXHPWPTQVQBP4KRZ2YVYYOGRMV2PEYL2OBPPJDP7LECEVHR",
                "SAPLVTLUXSDLFRDGCCFLPDZMTCEVMP3ZXTM74EBJCVKZKM34LGQPF7K3",
            ),
            (
                "GCCCOWAKYVFY5M6SYHOW33TSNC7Z5IBRUEU2XQVVT34CIZU7CXZ4OQ4O",
                "SDQYXOP2EAUZP4YOEQ5BUJIQ3RDSP5XV4ZFI6C5Y3QCD5Y63LWPXT7PW",
            ),
            (
                "GCQ3J35MKPKJX7JDXRHC5YTXTULFMCBMZ5IC63EDR66QA3LO7264ZL7Q",
                "SCT7DUHYZD6DRCETT6M73GWKFJI4D56P3SNWNWNJ7ANLJZS6XIFYYXSB",
            ),
            (
                "GDTA7622ZA5PW7F7JL7NOEFGW62M7GW2GY764EQC2TUJ42YJQE2A3QUL",
                "SDTWG5AFDI6GRQNLPWOC7IYS7AKOGMI2GX4OXTBTZHHYPMNZ2PX4ONWU",
            ),
            (
                "GD7A7EACTPTBCYCURD43IEZXGIBCEXNBHN3OFWV2FOX67XKUIGRCTBNU",
                "SDJMWY4KFRS4PTA5WBFVCPS2GKYLXOMCLQSBNEIBG7KRGHNQOM25KMCP",
            ),
            (
                "GAF4AGPVLQXFKEWQV3DZU5YEFU6YP7XJHAEEQH4G3R664MSF77FLLRK3",
                "SDOJH5JRCNGT57QTPTJEQGBEBZJPXE7XUDYDB24VTOPP7PH3ALKHAHFG",
            ),
            (
                "GABTYCZJMCP55SS6I46SR76IHETZDLG4L37MLZRZKQDGBLS5RMP65TSX",
                "SC6N6GYQ2VA4T7CUP2BWGBRT2P6L2HQSZIUNQRHNDLISF6ND7TW4P4ER",
            ),
            (
                "GAKFARYSPI33KUJE7HYLT47DCX2PFWJ77W3LZMRBPSGPGYPMSDBE7W7X",
                "SALJ5LPBTXCFML2CQ7ORP7WJNJOZSVBVRQAAODMVHMUF4P4XXFZB7MKY",
            ),
        ],
    },
];

#[test]
fn sep5_vectors() {
    for v in SEP5 {
        let seed = hex::decode(v.seed).unwrap();
        let k = crate::slip10::Ed25519ExtendedKey::from_seed(&seed)
            .unwrap()
            .derive_path([44 | 1 << 31, 148 | 1 << 31])
            .unwrap();
        assert_eq!(hex::encode(k.private_key()), v.key_44_148);
        for (i, (g, s)) in v.accounts.iter().enumerate() {
            let key = sep5_key(&seed, i as u32).unwrap();
            assert_eq!(StrKey::Seed(*key.private_key()).to_string(), *s);
            assert_eq!(StrKey::AccountId(key.public_key()).to_string(), *g);
            // and back: the seed's public key is the account
            let StrKey::Seed(sk) = StrKey::decode(s).unwrap() else {
                panic!("not a seed")
            };
            assert_eq!(
                decode_account_id(g).unwrap(),
                ed25519::public_from_seed(&sk)
            );
        }
    }
    assert!(sep5_key(&[0u8; 64], 1 << 31).is_err());
}

#[cfg(feature = "bip39")]
#[test]
fn sep5_mnemonics() {
    for v in SEP5 {
        let seed = crate::bip39::mnemonic_to_seed(v.mnemonic, v.passphrase);
        assert_eq!(hex::encode(&seed[..]), v.seed);
    }
}

// --- signing ---

#[test]
fn network_ids_and_signing() {
    // the network ids are the SHA-256 of the passphrases
    assert_eq!(
        network_id(MAINNET_PASSPHRASE),
        crate::hash::sha256_once(b"Public Global Stellar Network ; September 2015")
    );
    let net = network_id(TESTNET_PASSPHRASE);
    let mut base = net.to_vec();
    base.extend_from_slice(&[0, 0, 0, 2]);
    base.extend_from_slice(b"tx");
    let hash = transaction_hash(&net, ENVELOPE_TYPE_TX, b"tx");
    assert_eq!(hash, crate::hash::sha256_once(&base));

    let seed = [3u8; 32];
    let public = ed25519::public_from_seed(&seed);
    let sig = sign_hash(&seed, &hash);
    assert_eq!(sig.hint, public[28..]);
    assert!(sig.verify(&public, &hash));
    assert!(!sig.verify(&public, &[0; 32]));
    assert!(!sig.verify(&[1; 32], &hash));
    assert!(DecoratedSignature::new([0; 4], &[0; 65]).is_err());
}

/// js-stellar-base `test/unit/keypair_test.js` (commit
/// 6ad55f781139898ade2bbb54987c268af0d6ecb6, "returning the correct
/// hints", generated with the Go SDK): a short payload's hint is zero padded
/// at the end. (Its empty-payload case is not a valid CAP-40 signer.)
#[test]
fn signed_payload_hints() {
    let StrKey::Seed(seed) = "SDVSYBKP7ESCODJSNGVDNXAJB63NPS5GQXSBZXLNT2Y4YVUJCFZWODGJ"
        .parse()
        .unwrap()
    else {
        panic!("not a seed")
    };
    let public = ed25519::public_from_seed(&seed);
    assert_eq!(signature_hint(&public), [8, 170, 203, 16]);
    for (data, hint) in [
        (&[1u8, 2, 3, 4, 5, 6][..], [11u8, 174, 206, 22]),
        (&[1, 2][..], [9, 168, 203, 16]),
    ] {
        let signer = SignedPayload::new(public, data).unwrap();
        assert_eq!(signed_payload_hint(&signer), hint);
        let sig = sign_payload(&seed, data).unwrap();
        assert_eq!(sig.hint, hint);
        assert_eq!(sig.signature(), &ed25519::sign(&seed, data)[..]);
        assert!(sig.verify_payload(&signer));
        let other = SignedPayload::new(public, &[9, 9]).unwrap();
        assert!(!sig.verify_payload(&other));
    }
    assert_eq!(sign_payload(&seed, &[]), Err(Error::InvalidLength));
}

// --- XDR ---

#[cfg(feature = "alloc")]
mod xdr_tests {
    use super::*;
    use crate::stellar::xdr::*;

    struct Horizon {
        hash: &'static str,
        inner_hash: Option<&'static str>,
        #[allow(dead_code)]
        ledger: u32,
        envelope: &'static str,
    }

    const HORIZON: &[Horizon] = &[
        Horizon {
            hash: "115eed1613659d85fd8218e32569c29dff5a9cb5338a540e1bdc6f79f9efced4",
            inner_hash: None,
            ledger: 65960997,
            envelope: "AAAAAgAAAAB3EbxxkTUfeGed0C07IU90sV1x29Ist0sbnn5qxNgVPwABhqADUKxCAAAIWgAAAAAAAAABAAAADE9SWVZFTElTQVJDSAAAAAEAAAABAAAAAHcRvHGRNR94Z53QLTshT3SxXXHb0iy3SxuefmrE2BU/AAAAAQAAAAALAIgcTJqjQp2C+xehR0dW56qahKsfm4CO0/D0dd9zSwAAAAAAAAAASLe5AAAAAAAAAAABxNgVPwAAAEBrqwgBAKqQqH9E0rWFayq2utO8cRTwnk0Ri/KaRRgZVDe4NCD1YewXeMMiBL5yvaOEewAzui87MkLTP9Tp2fMK",
        },
        Horizon {
            hash: "28dabca593892e392208ab31b7aabe4c4102c9a54c71f7f85b851ecb0c9659ff",
            inner_hash: None,
            ledger: 65960994,
            envelope: "AAAAAgAAAAAa2aPOmqPrSdVyDUZP5mSkR9d0Xu3Ko1qqy222fQBdnQAPQkAD3c/WAAIUgwAAAAEAAAAAAAAAAAAAAABrHYNTAAAAAQAAAA5MQ1BDQVZLNzkxNTM0RwAAAAAAAQAAAAEAAAAAGtmjzpqj60nVcg1GT+ZkpEfXdF7tyqNaqstttn0AXZ0AAAABAAAAACJJytZ4cqVpQGBnpMXlmLRYIie5Fi5mKyIjDsCe4D5MAAAAAVRaUwAAAAAANMlLKkup6LV7IlR9y7MPRDxMsC2jgpqJqhvUeA5EZroAAAABKgXyAAAAAAAAAAABfQBdnQAAAEDN1rSzqd4b+ESxmhzmypOkCsOR3KGvQmWkYbM7qUESW1qjL9bfJJYsA+W5gMo8xOUkI0UOilE8piouFnUjf18E",
        },
        Horizon {
            hash: "751d4f413a087e1dfbf9d2be85bc14b8090786fcb5f48b52c98d840403826058",
            inner_hash: None,
            ledger: 65960994,
            envelope: "AAAAAgAAAABZ3w0JTQw3JI2sc+0stF1R81Zakeb0rCc/BZaSrtzRSgAADDoD7mJ+AAAB4gAAAAEAAAAAAAAAAAAAAABrHYNUAAAAA8V3gCXAIrrCZzAZlJHgJfBylsropagz73P4vk/I2HSWAAAAAQAAAAEAAAAA5LpFWKJj2Pw1zQZJzSgOUsAa34juSLh4ZXkYkHyBpsIAAAANAAAAAVpBUloAAAAAIuPwld2rWcYKJjmzZVu8ohJgk41z+VTdWezgAbJgppAAAAAAILwggAAAAADj2QmWCmvhw7m26dn0Eb9sTeiP4w4Q0TjWrPhXnA68OQAAAAFVU0RaAAAAABU1vFzNd/lISJw6iXQQ5Z5eCLyuUwe8EXSNdmHAmXtPAAAAAAHE38YAAAAAAAAAAAAAAAKu3NFKAAAAQKD+08oo7r5nO3b+ybo6LV/n8tswIi4xW1of6wVwd1VJxZNugkorQV6NiUX1QEi7L6A+rgN06G6Ei0ORonSHkA58gabCAAAAQOHben+JhYllcYmIYvlbySltWd+vLgTp03PYSoLx+qaHz9NO5MS7f7DNtb4R1ayLLZTOCwBGBuK+FbjZS2HHAgg=",
        },
        Horizon {
            hash: "426fc7d89a34b4dff7de61c3a16e1e6f38207e4ebea600e092b6efa4dbaebfbc",
            inner_hash: None,
            ledger: 65960995,
            envelope: "AAAAAgAAAACeFngnWuDY6x5URO7sVE9ruCfYOzPl0jW+/Cbm5KlGCgABhqADyJSKAAADFQAAAAAAAAAAAAAAAQAAAAEAAAAAnhZ4J1rg2OseVETu7FRPa7gn2Dsz5dI1vvwm5uSpRgoAAAAGAAAAAUJUQwAAAAAAJwuzLsZ4xEhzIB5LcsITchNTyWcvkuOuA4J8wZaNlEN//////////wAAAAAAAAAB5KlGCgAAAEDcSpSWyA2mZYoqkhPI4lJgr9+GQN5zR5Kx3uN7JFGVAIzKL2NuVNRfZ10GtwIjP3Zfah4flFgZUM9Wvyzh1rwI",
        },
        Horizon {
            hash: "919466cd8bddb1a609ae98f458378a963b2298c0b3cc19cd2bd1aef0b29cf55f",
            inner_hash: None,
            ledger: 65960997,
            envelope: "AAAAAgAAAACtmBSk0+n/RemHj03n7ezA9aoCX6ZFmD+koUhMppQk5AAAASwDjbv2AANr9AAAAAEAAAAAAAAAAAAAAABrHYRzAAAAAAAAAAMAAAABAAAAAK2YFKTT6f9F6YePTeft7MD1qgJfpkWYP6ShSEymlCTkAAAAEAAAAAAbS3IQq9AcmAqBvNytJwx7Akut1kEMLuXzOrYcAMGluQAAAAEAAAAArZgUpNPp/0Xph49N5+3swPWqAl+mRZg/pKFITKaUJOQAAAAAAAAAABtLchCr0ByYCoG83K0nDHsCS63WQQwu5fM6thwAwaW5AAAAAAAAAAAAAAABAAAAABtLchCr0ByYCoG83K0nDHsCS63WQQwu5fM6thwAwaW5AAAAEQAAAAAAAAACAMGluQAAAEAKDwThd7i3Z7pQRcAPq4aRH8JH+tcKIfvRR5oMuM/cK4k/B/QP3Q1gEdxAqr1/ifcpMv7vWhQsOC4mnbrdikgBppQk5AAAAEDo5X1Mvu02SI7oo8IEMlJYA4C3BbtvFdExKRLD6w5fIwVwIOmrNXSGp1ozWaxSvP+fbQFUtYGTEUL7QT/P1+4P",
        },
        Horizon {
            hash: "7e77bd2cd7be1646f20aab6dacb830b6667b1992baab5ce95a933cf43728eef5",
            inner_hash: None,
            ledger: 65960997,
            envelope: "AAAAAgAAAADGaA+53j5T3x99rlJ0VDXETHZH6kJAVe6Oc/iLv77B4gAAL0kC8rxnAB3JRQAAAAEAAAAAAAAAAAAAAABrHYNUAAAAAAAAAAEAAAABAAAAAJ3OidZAR5IZOxxMMwhCTdX//LqXh+PeCr1DsioVFCnwAAAAAgAAAAAAAAAAAAACXQAAAACdzonWQEeSGTscTDMIQk3V//y6l4fj3gq9Q7IqFRQp8AAAAAAAAAAAAAACXQAAAAUAAAACWFJQQkFOSzExMwAAAAAAACgnrk8KVOk39sq9IY9Bw+DBbxKzF35e+Py4l8CrTciGAAAAAldHVUFSRElBTgAAAAAAAABwGtnOqLhE1igvDssbofvcsUvpi/HVYjsIlkVriEwcagAAAAFBUVVBAAAAAFuULlOsM8j9CoDMfBsahdfYOKnEGXeq0Ys68Ff44z3wAAAAAmFtYWxnYW0AAAAAAAAAAABCFkmt8CS378gPf/uOkJyWuSwFPmdm5d4F550q03JczQAAAAExeAAAAAAAAE0QioHy/rPxMPEeN/4kPoYwCYKkEf8zb/DZ3ULU1nq0AAAAAAAAAAIVFCnwAAAAQBIBNlXJKYmi4Zzruuk7ykhTWg54gbkP/Fbw1D/PU1Xn8+4CGvu5GSGs8sjuX0x/BH36QRjDNpnxJXweBo7Lkgq/vsHiAAAAQNL5dp35jqJBrskslsaOAlVQUTjQdi4MGhDBEhy1xBOecV8ORoQ/Vd8/lPt8ntsByqH8Rh7acHJLpKPdeNVVLw8=",
        },
        Horizon {
            hash: "c526a0e28c28ada68efdfe9b79b67468d500a589537bc3f87658fdb16a26a45c",
            inner_hash: Some("49c4666fc4dbf64029b08accfae9345da8e75fee4480c0f2e5a6c840f74bf185"),
            ledger: 65960994,
            envelope: "AAAABQAAAAAoD919V3ghaGMz//KnWAnilc9+E/I72ezzH/YBrjG/9wAAAAAAHoSAAAAAAgAAAAAxYWGTqfQoiN3Dth9GNnytxMf02wUT3i5Uk2l9sGejsAAAAAAC+JVoAAbKNQAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAABAAAAACgP3X1XeCFoYzP/8qdYCeKVz34T8jvZ7PMf9gGuMb/3AAAAAQAAAABu9jCybDSn2jy5lw7GsCRNgkhofcGSk7QFfzlha16BwQAAAAFVU0RDAAAAADuZETgO/piLoKiQDrHP5E82b32+lGvtB3JA9/Yk3xXFAAAAAAFURWAAAAAAAAAAArYFpb4AAABAl73hfxn83XVW1bb8ma7Xg9ro8bzmD2FoVYcCxa526VXgFEwSXAOPbLC58TYBEYAmx+2ThwuVxgewFcbuQX5nBLBno7AAAABApL7wqYS60U8uuB7IUp6SuRhw4jwNO4k9nz3TaVpvTcYT2fSmhLhsZo29u7eVD2tT2M6K3lBoXSKEGTSQuD1zAwAAAAAAAAABtgWlvgAAAEApF6Nb7OpMRl+41nETn3fY5YfrT07leovtZ1lfNFK8UICraZzSVH8qgWTkWi72FQ76HA7tPJQf8yrVPipSJR8O",
        },
        Horizon {
            hash: "535b050e2967cf46990b83ccf93781c6be7b411bee5abb24ba2420fa3c6544cb",
            inner_hash: Some("5403b9d2c6a99f8e1cb6425544ef82fc3265cf27969a1b0cede4a9d98c494e01"),
            ledger: 65960994,
            envelope: "AAAABQAAAAAoD919V3ghaGMz//KnWAnilc9+E/I72ezzH/YBrjG/9wAAAAAALcbAAAAAAgAAAAD8qtUD1fgy2xGtsM6uV75Lgq9zk66LPCRqLi0odQB9twAAAAAC+JXHAAgZ6AAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAABAAAAACgP3X1XeCFoYzP/8qdYCeKVz34T8jvZ7PMf9gGuMb/3AAAAAQAAAAC0SnDk8iuYhxAXNiTif9EvA8h1+gmpEiQshJmJn/atyAAAAAFVU0RDAAAAADuZETgO/piLoKiQDrHP5E82b32+lGvtB3JA9/Yk3xXFAAAAAAQZzgAAAAABAAAAACgP3X1XeCFoYzP/8qdYCeKVz34T8jvZ7PMf9gGuMb/3AAAAAQAAAACBCUK3onLxtHwlLQxESfcQaG4kgrQqyuekIa8YUyMQZAAAAAFVU0RDAAAAADuZETgO/piLoKiQDrHP5E82b32+lGvtB3JA9/Yk3xXFAAAAAAAST4AAAAAAAAAAArYFpb4AAABAIF3qzTOSK8n3xwBXvgBSL8BgmevhF3Nf3rGYEIpQ1qDWzd83gWfw+NCScLDiN1Wij5sJYrRCjIh4wH/XUKpIB3UAfbcAAABAkAZ5IPehfUdzwljN+Ph6Gb0caUidSugqW1d+hwwRIByE2/MKgqZ0CQufpuqDS93+FPD8R4VtMNjDpSncIQLkAgAAAAAAAAABtgWlvgAAAEB4nWwJ+BN2Tz8qo27lFWfBUlUATg63ZmgsY+ZC5wFg901y0ocbbrNlTmQhpHvW0XFVj1Wjw7iswl9y8canALgA",
        },
    ];

    /// The signers of GAUA7XL5K54CC2DDGP77FJ2YBHRJLT36CPZDXWPM6MP7MANOGG77PNJU,
    /// the fee source of the fee bumps (Horizon `/accounts/<id>`, `signers`).
    const FEE_SOURCE_SIGNERS: &[&str] = &[
        "GAO5YGLDQ3CUYKPLO776GSGYU2CAXAOFUKFUD2NKS2DHW3NWAWS3574H",
        "GAP5GK5CXT5DXBITLIH5WU2VFXRRT22YAQLQITF4XCMPAQ7JQGUQ4E3Z",
        "GAVNCSZG2BHKV2BUTHQCTL7NDQUXE6RP6TT2HDCK5XXP7ND2FAU2ZHX4",
        "GCGP7I5BPYNGDCQRRH2EQ6RSWZZDJPICB3H2N5T3LFGURHUCHPYBDUPK",
        "GD7LBT2KB3PX57RQCILAMY4THCI5KRST6AQRMWL7AL7KEZGY6QSBUPHY",
        "GDGJHJYYXNZFMATLO2UOVNWDNJQKRGSJEHYT4U4QUI3BLEJBC3TRZX57",
        "GDUZXSXAHGCNRMOMXBQ2JACZFUKB7QJ35A75WERNO4FPP2RTSMLF2EWO",
        "GDX3HWFUR6ZGQRFSTCANOOULAYEVTUCOOXV3EBVNSH5W2JRRU3PEEC46",
        "GAUA7XL5K54CC2DDGP77FJ2YBHRJLT36CPZDXWPM6MP7MANOGG77PNJU",
    ];

    fn g(s: &str) -> [u8; 32] {
        decode_account_id(s).unwrap()
    }

    /// The transaction's source and operation sources, and the fee
    /// source's signers.
    fn candidates(tx: &Transaction) -> Vec<[u8; 32]> {
        let mut c = vec![tx.source_account.ed25519()];
        c.extend(
            tx.operations
                .iter()
                .filter_map(|o| o.source_account.map(|s| s.ed25519())),
        );
        c.extend(FEE_SOURCE_SIGNERS.iter().map(|s| g(s)));
        c
    }

    /// Every signature is by one of `signers` and verifies.
    fn check_signatures(sigs: &[DecoratedSignature], signers: &[[u8; 32]], hash: &[u8; 32]) {
        assert!(!sigs.is_empty());
        for sig in sigs {
            assert!(
                signers.iter().any(|k| sig.verify(k, hash)),
                "signature with hint {:02x?} not verified",
                sig.hint
            );
        }
    }

    #[test]
    fn horizon_envelopes() {
        let net = network_id(MAINNET_PASSPHRASE);
        for v in HORIZON {
            let bytes = crate::base64::decode(v.envelope).unwrap();
            let env = TransactionEnvelope::from_xdr(&bytes).unwrap();
            assert_eq!(env.to_xdr().unwrap(), bytes, "{}", v.hash);
            assert_eq!(env.to_base64().unwrap(), v.envelope);
            assert_eq!(TransactionEnvelope::from_base64(v.envelope).unwrap(), env);
            assert_eq!(hex::encode(env.hash(&net).unwrap()), v.hash);
            match &env {
                TransactionEnvelope::Tx(e) => {
                    assert!(v.inner_hash.is_none());
                    check_signatures(&e.signatures, &candidates(&e.tx), &env.hash(&net).unwrap());
                }
                TransactionEnvelope::TxV0(e) => {
                    assert!(v.inner_hash.is_none());
                    let v1 = e.tx.to_v1();
                    check_signatures(&e.signatures, &candidates(&v1), &env.hash(&net).unwrap());
                }
                TransactionEnvelope::FeeBump(e) => {
                    let inner = &e.tx.inner_tx;
                    let inner_hash = inner.tx.hash(&net).unwrap();
                    assert_eq!(Some(hex::encode(inner_hash).as_str()), v.inner_hash);
                    check_signatures(&inner.signatures, &candidates(&inner.tx), &inner_hash);
                    check_signatures(
                        &e.signatures,
                        &candidates(&inner.tx),
                        &env.hash(&net).unwrap(),
                    );
                }
            }
            // every truncation fails, and so does a trailing byte
            for n in 0..bytes.len() {
                assert!(TransactionEnvelope::from_xdr(&bytes[..n]).is_err());
            }
            let mut long = bytes.clone();
            long.push(0);
            assert_eq!(
                TransactionEnvelope::from_xdr(&long),
                Err(Error::TrailingData)
            );
        }
    }

    fn decode(i: usize) -> TransactionV1Envelope {
        match TransactionEnvelope::from_base64(HORIZON[i].envelope).unwrap() {
            TransactionEnvelope::Tx(e) => e,
            _ => panic!("not a v1 envelope"),
        }
    }

    #[test]
    fn horizon_fields() {
        // 115eed16...: a 122 XLM payment with a text memo
        let e = decode(0);
        assert_eq!(
            e.tx.source_account.to_strkey().to_string(),
            "GB3RDPDRSE2R66DHTXIC2OZBJ52LCXLR3PJCZN2LDOPH42WE3AKT6LR5"
        );
        assert_eq!(e.tx.fee, 100000);
        assert_eq!(e.tx.seq_num, 238880179718457434);
        assert_eq!(e.tx.memo, Memo::text("ORYVELISARCH").unwrap());
        assert_eq!(e.tx.cond, Preconditions::None);
        assert_eq!(
            e.tx.operations,
            [Operation::new(OperationBody::Payment {
                destination: "GAFQBCA4JSNKGQU5QL5RPIKHI5LOPKU2QSVR7G4AR3J7B5DV35ZUWOEC"
                    .parse()
                    .unwrap(),
                asset: Asset::Native,
                amount: 1_220_000_000,
            })
            .with_source(e.tx.source_account)]
        );

        // 28dabca5...: 500 TZS, time bounds
        let e = decode(1);
        assert_eq!(e.tx.memo, Memo::text("LCPCAVK791534G").unwrap());
        assert_eq!(
            e.tx.cond,
            Preconditions::Time(TimeBounds {
                min_time: 0,
                max_time: 1797096275
            })
        );
        let OperationBody::Payment { asset, amount, .. } = &e.tx.operations[0].body else {
            panic!("not a payment")
        };
        assert_eq!(*amount, 5_000_000_000);
        assert_eq!(asset.code(), Some("TZS"));
        assert_eq!(
            *asset,
            Asset::credit(
                "TZS",
                g("GA2MSSZKJOU6RNL3EJKH3S5TB5CDYTFQFWRYFGUJVIN5I6AOIRTLUHTO")
            )
            .unwrap()
        );

        // 751d4f41...: path payment strict send, hash memo, operation source
        let e = decode(2);
        assert_eq!(e.tx.fee, 3130);
        assert_eq!(
            crate::base64::encode(match &e.tx.memo {
                Memo::Hash(h) => h,
                _ => panic!("not a hash memo"),
            }),
            "xXeAJcAiusJnMBmUkeAl8HKWyuilqDPvc/i+T8jYdJY="
        );
        let op = &e.tx.operations[0];
        assert_eq!(
            op.source_account,
            Some(MuxedAccount::Ed25519(g(
                "GDSLURKYUJR5R7BVZUDETTJIBZJMAGW7RDXERODYMV4RRED4QGTMFGB6"
            )))
        );
        assert_eq!(
            op.body,
            OperationBody::PathPaymentStrictSend {
                send_asset: Asset::credit(
                    "ZARZ",
                    g("GAROH4EV3WVVTRQKEY43GZK3XSRBEYETRVZ7SVG5LHWOAANSMCTJBB3U")
                )
                .unwrap(),
                send_amount: 549_200_000,
                destination: MuxedAccount::Ed25519(g(
                    "GDR5SCMWBJV6DQ5ZW3U5T5ARX5WE32EP4MHBBUJY22WPQV44B26DSRHS"
                )),
                dest_asset: Asset::credit(
                    "USDZ",
                    g("GAKTLPC4ZV37SSCITQ5IS5AQ4WPF4CF4VZJQPPAROSGXMYOATF5U6XPR")
                )
                .unwrap(),
                dest_min: 29_679_558,
                path: vec![],
            }
        );

        // 426fc7d8...: change trust BTC, maximum limit
        let e = decode(3);
        assert_eq!(
            e.tx.operations[0].body,
            OperationBody::ChangeTrust {
                line: ChangeTrustAsset::Asset(
                    Asset::credit(
                        "BTC",
                        g("GATQXMZOYZ4MISDTEAPEW4WCCNZBGU6JM4XZFY5OAOBHZQMWRWKEGXTP")
                    )
                    .unwrap()
                ),
                limit: i64::MAX,
            }
        );

        // 919466cd...: sponsored account creation
        let e = decode(4);
        let new = g("GANUW4QQVPIBZGAKQG6NZLJHBR5QES5N2ZAQYLXF6M5LMHAAYGS3TEIN");
        let bodies: Vec<_> = e.tx.operations.iter().map(|o| o.body.clone()).collect();
        assert_eq!(
            bodies,
            [
                OperationBody::BeginSponsoringFutureReserves { sponsored_id: new },
                OperationBody::CreateAccount {
                    destination: new,
                    starting_balance: 0
                },
                OperationBody::EndSponsoringFutureReserves,
            ]
        );
        assert_eq!(
            e.tx.operations[2].source_account,
            Some(MuxedAccount::Ed25519(new))
        );

        // 7e77bd2c...: path payment strict receive of lumens
        let e = decode(5);
        assert!(matches!(
            e.tx.operations[0].body,
            OperationBody::PathPaymentStrictReceive {
                dest_asset: Asset::Native,
                ..
            }
        ));
    }

    #[test]
    fn build_sign_round_trip() {
        let net = network_id(TESTNET_PASSPHRASE);
        let seed = [9u8; 32];
        let source = ed25519::public_from_seed(&seed);
        let issuer = [4u8; 32];
        let mut tx = Transaction::new(
            MuxedAccount::Muxed {
                id: u64::MAX,
                ed25519: source,
            },
            500,
            i64::MAX,
        );
        let mut v2 = PreconditionsV2::new();
        v2.time_bounds = Some(TimeBounds {
            min_time: 1,
            max_time: 2,
        });
        v2.ledger_bounds = Some(LedgerBounds {
            min_ledger: 3,
            max_ledger: 0,
        });
        v2.min_seq_num = Some(-1);
        v2.min_seq_age = 60;
        v2.min_seq_ledger_gap = 5;
        v2.extra_signers = vec![
            SignerKey::HashX([1; 32]),
            SignerKey::Ed25519SignedPayload(SignedPayload::new([2; 32], b"abcde").unwrap()),
        ];
        tx.cond = Preconditions::V2(v2);
        tx.memo = Memo::Return([7; 32]);
        let usdc = Asset::credit("USDC", issuer).unwrap();
        let long = Asset::credit("LONGASSET12", issuer).unwrap();
        assert_eq!(long.code(), Some("LONGASSET12"));
        assert!(Asset::credit("", issuer).is_err());
        assert!(Asset::credit("THIRTEENCHARS", issuer).is_err());
        assert!(Asset::credit("US-D", issuer).is_err());
        let price = Price { n: 1, d: 3 };
        for body in [
            OperationBody::CreateAccount {
                destination: issuer,
                starting_balance: 1,
            },
            OperationBody::PathPaymentStrictReceive {
                send_asset: usdc,
                send_max: 2,
                destination: MuxedAccount::Ed25519(issuer),
                dest_asset: long,
                dest_amount: 3,
                path: vec![Asset::Native, usdc],
            },
            OperationBody::ManageSellOffer {
                selling: usdc,
                buying: Asset::Native,
                amount: 4,
                price,
                offer_id: 5,
            },
            OperationBody::CreatePassiveSellOffer {
                selling: usdc,
                buying: long,
                amount: 6,
                price,
            },
            OperationBody::ChangeTrust {
                line: ChangeTrustAsset::PoolShare {
                    asset_a: Asset::Native,
                    asset_b: usdc,
                    fee: 30,
                },
                limit: 7,
            },
            OperationBody::AccountMerge {
                destination: MuxedAccount::Muxed {
                    id: 1,
                    ed25519: issuer,
                },
            },
            OperationBody::BumpSequence { bump_to: 8 },
            OperationBody::ManageBuyOffer {
                selling: long,
                buying: usdc,
                buy_amount: 9,
                price,
                offer_id: 0,
            },
        ] {
            tx.operations
                .push(Operation::new(body).with_source(MuxedAccount::Ed25519(issuer)));
        }
        let tx_xdr = tx.to_xdr().unwrap();
        assert_eq!(Transaction::from_xdr(&tx_xdr).unwrap(), tx);

        let mut inner = TransactionV1Envelope::new(tx.clone());
        inner.sign(&net, &seed).unwrap();
        let hash = tx.hash(&net).unwrap();
        assert_eq!(hash, transaction_hash(&net, ENVELOPE_TYPE_TX, &tx_xdr));
        assert!(inner.signatures[0].verify(&source, &hash));

        let env = TransactionEnvelope::Tx(inner.clone());
        let back = TransactionEnvelope::from_base64(&env.to_base64().unwrap()).unwrap();
        assert_eq!(back, env);

        let fee_seed = [10u8; 32];
        let fee_source = ed25519::public_from_seed(&fee_seed);
        let mut fb = TransactionEnvelope::FeeBump(FeeBumpTransactionEnvelope::new(
            FeeBumpTransaction::new(MuxedAccount::Ed25519(fee_source), 10_000, inner),
        ));
        fb.sign(&net, &fee_seed).unwrap();
        let fb_hash = fb.hash(&net).unwrap();
        assert_ne!(fb_hash, hash);
        assert!(fb.signatures()[0].verify(&fee_source, &fb_hash));
        let bytes = fb.to_xdr().unwrap();
        assert_eq!(TransactionEnvelope::from_xdr(&bytes).unwrap(), fb);

        // bounds are enforced when encoding
        let mut big = tx.clone();
        big.operations = vec![Operation::new(OperationBody::EndSponsoringFutureReserves); 101];
        assert_eq!(big.to_xdr(), Err(Error::TooLarge));
        assert!(Memo::text(&"x".repeat(29)).is_err());
    }

    fn round_trip_op(body: OperationBody) {
        let seed = [5u8; 32];
        let source = MuxedAccount::Ed25519(ed25519::public_from_seed(&seed));
        let mut tx = Transaction::new(source, 1000, 77);
        tx.operations.push(Operation::new(body));
        let net = network_id(TESTNET_PASSPHRASE);
        let mut env = TransactionEnvelope::Tx(TransactionV1Envelope::new(tx));
        env.sign(&net, &seed).unwrap();
        let bytes = env.to_xdr().unwrap();
        let back = TransactionEnvelope::from_xdr(&bytes).unwrap();
        assert_eq!(back, env);
        assert!(back.signatures()[0].verify(&source.ed25519(), &back.hash(&net).unwrap()));
    }

    /// Every classic operation added here, built and round-tripped.
    #[test]
    fn classic_operations() {
        let a = [3u8; 32];
        let usd = Asset::credit("USD", a).unwrap();
        let mut so = SetOptionsOp::new();
        so.home_domain = Some(b"example.com".to_vec());
        so.master_weight = Some(1);
        so.signer = Some(Signer::new(
            SignerKey::Ed25519SignedPayload(SignedPayload::new(a, &[1, 2, 3]).unwrap()),
            1,
        ));
        let pred = ClaimPredicate::And(vec![
            ClaimPredicate::Not(Some(Box::new(ClaimPredicate::BeforeRelativeTime(60)))),
            ClaimPredicate::Or(vec![
                ClaimPredicate::Unconditional,
                ClaimPredicate::BeforeAbsoluteTime(1_800_000_000),
            ]),
        ]);
        for body in [
            OperationBody::SetOptions(so),
            OperationBody::AllowTrust {
                trustor: a,
                asset: AssetCode::Alphanum4(*b"USD\0"),
                authorize: 1,
            },
            OperationBody::Inflation,
            OperationBody::ManageData {
                data_name: b"config".to_vec(),
                data_value: Some(vec![1; 64]),
            },
            OperationBody::ManageData {
                data_name: b"gone".to_vec(),
                data_value: None,
            },
            OperationBody::CreateClaimableBalance {
                asset: usd,
                amount: 5,
                claimants: vec![Claimant::new(a, pred)],
            },
            OperationBody::ClaimClaimableBalance {
                balance_id: [7; 32],
            },
            OperationBody::RevokeSponsorship(RevokeSponsorship::LedgerEntry(
                LedgerKey::TrustLine {
                    account_id: a,
                    asset: TrustLineAsset::PoolShare([8; 32]),
                },
            )),
            OperationBody::RevokeSponsorship(RevokeSponsorship::Signer {
                account_id: a,
                signer_key: SignerKey::HashX([9; 32]),
            }),
            OperationBody::Clawback {
                asset: usd,
                from: MuxedAccount::Muxed { id: 4, ed25519: a },
                amount: 10,
            },
            OperationBody::ClawbackClaimableBalance {
                balance_id: [7; 32],
            },
            OperationBody::SetTrustLineFlags {
                trustor: a,
                asset: usd,
                clear_flags: 1,
                set_flags: 2,
            },
            OperationBody::LiquidityPoolDeposit {
                liquidity_pool_id: [8; 32],
                max_amount_a: 100,
                max_amount_b: 200,
                min_price: Price { n: 1, d: 3 },
                max_price: Price { n: 1, d: 1 },
            },
            OperationBody::LiquidityPoolWithdraw {
                liquidity_pool_id: [8; 32],
                amount: 50,
                min_amount_a: 1,
                min_amount_b: 2,
            },
        ] {
            round_trip_op(body);
        }
        // bounds: a 65-byte data value, 11 claimants, 3 predicates
        let mut tx = Transaction::new(MuxedAccount::Ed25519(a), 100, 1);
        tx.operations
            .push(Operation::new(OperationBody::ManageData {
                data_name: b"x".to_vec(),
                data_value: Some(vec![0; 65]),
            }));
        assert_eq!(tx.to_xdr(), Err(Error::TooLarge));
        tx.operations[0] = Operation::new(OperationBody::CreateClaimableBalance {
            asset: Asset::Native,
            amount: 1,
            claimants: vec![Claimant::new(a, ClaimPredicate::Unconditional); 11],
        });
        assert_eq!(tx.to_xdr(), Err(Error::TooLarge));
    }

    /// Soroban: an invocation with every kind of `SCVal`, authorization
    /// entries, uploads and deployments, footprints of every ledger key,
    /// and the transaction data.
    #[test]
    fn soroban_operations() {
        let c = ScAddress::Contract([1; 32]);
        let acct = ScAddress::Account([2; 32]);
        let every = vec![
            ScVal::Bool(true),
            ScVal::Void,
            ScVal::Error(ScError::Contract(7)),
            ScVal::Error(ScError::Host {
                error_type: 9,
                code: 3,
            }),
            ScVal::U32(1),
            ScVal::I32(-1),
            ScVal::U64(2),
            ScVal::I64(-2),
            ScVal::Timepoint(3),
            ScVal::Duration(4),
            ScVal::U128(u128::MAX),
            ScVal::I128(-5),
            ScVal::U256([6; 32]),
            ScVal::I256([0xff; 32]),
            ScVal::Bytes(vec![1, 2, 3]),
            ScVal::String(b"hello".to_vec()),
            ScVal::symbol("transfer").unwrap(),
            ScVal::Vec(None),
            ScVal::Map(Some(vec![ScMapEntry::new(
                ScVal::symbol("k").unwrap(),
                ScVal::vec(vec![ScVal::Void]),
            )])),
            ScVal::Address(acct),
            ScVal::Address(ScAddress::MuxedAccount {
                id: 9,
                ed25519: [2; 32],
            }),
            ScVal::Address(ScAddress::ClaimableBalance([3; 32])),
            ScVal::Address(ScAddress::LiquidityPool([4; 32])),
            ScVal::Address(ScAddress::MuxedContract {
                id: 1,
                contract_id: [1; 32],
            }),
            ScVal::ContractInstance(ScContractInstance::new(ContractExecutable::StellarAsset)),
            ScVal::LedgerKeyContractInstance,
            ScVal::LedgerKeyNonce(-9),
            ScVal::ExecutableTag(b"t".to_vec()),
        ];
        for v in &every {
            assert_eq!(&ScVal::from_xdr(&v.to_xdr().unwrap()).unwrap(), v);
        }
        let call = InvokeContractArgs::new(c, "transfer", every.clone()).unwrap();
        let mut creds = SorobanAddressCredentials::new(acct, 42, 1000);
        creds.signature = ScVal::vec(vec![]);
        let mut root =
            SorobanAuthorizedInvocation::new(SorobanAuthorizedFunction::ContractFn(call.clone()));
        root.sub_invocations.push(SorobanAuthorizedInvocation::new(
            SorobanAuthorizedFunction::CreateContractHostFn(CreateContractArgs::new(
                ContractIdPreimage::FromAsset(Asset::Native),
                ContractExecutable::StellarAsset,
            )),
        ));
        let mut op = InvokeHostFunctionOp::new(HostFunction::InvokeContract(call));
        op.auth = vec![
            SorobanAuthorizationEntry::new(SorobanCredentials::SourceAccount, root.clone()),
            SorobanAuthorizationEntry::new(SorobanCredentials::Address(creds.clone()), root),
            SorobanAuthorizationEntry::new(
                SorobanCredentials::AddressWithDelegates {
                    address_credentials: creds,
                    delegates: vec![SorobanDelegateSignature::new(c, ScVal::Void)],
                },
                SorobanAuthorizedInvocation::new(
                    SorobanAuthorizedFunction::CreateContractV2HostFn(CreateContractArgsV2::new(
                        ContractIdPreimage::FromAddress {
                            address: acct,
                            salt: [5; 32],
                        },
                        ContractExecutable::Wasm([6; 32]),
                        vec![ScVal::U32(1)],
                    )),
                ),
            ),
        ];
        let keys = vec![
            LedgerKey::Account {
                account_id: [2; 32],
            },
            LedgerKey::TrustLine {
                account_id: [2; 32],
                asset: TrustLineAsset::Asset(Asset::credit("USDC", [3; 32]).unwrap()),
            },
            LedgerKey::Offer {
                seller_id: [2; 32],
                offer_id: 5,
            },
            LedgerKey::Data {
                account_id: [2; 32],
                data_name: b"n".to_vec(),
            },
            LedgerKey::ClaimableBalance {
                balance_id: [3; 32],
            },
            LedgerKey::LiquidityPool {
                liquidity_pool_id: [4; 32],
            },
            LedgerKey::ContractData {
                contract: c,
                key: ScVal::LedgerKeyContractInstance,
                durability: ContractDataDurability::Persistent,
            },
            LedgerKey::ContractCode { hash: [6; 32] },
            LedgerKey::ConfigSetting {
                config_setting_id: 10,
            },
            LedgerKey::Ttl { key_hash: [7; 32] },
        ];
        for k in &keys {
            assert_eq!(&LedgerKey::from_xdr(&k.to_xdr().unwrap()).unwrap(), k);
        }
        let mut res = SorobanResources::new();
        res.footprint.read_only = keys.clone();
        res.footprint.read_write = keys;
        res.instructions = 1_000_000;
        let mut data = SorobanTransactionData::new(res, 12345);
        data.archived_soroban_entries = Some(vec![0, 2]);
        assert_eq!(
            SorobanTransactionData::from_xdr(&data.to_xdr().unwrap()).unwrap(),
            data
        );

        for body in [
            OperationBody::InvokeHostFunction(op),
            OperationBody::InvokeHostFunction(InvokeHostFunctionOp::new(
                HostFunction::UploadContractWasm(b"\0asm\x01\0\0\0".to_vec()),
            )),
            OperationBody::InvokeHostFunction(InvokeHostFunctionOp::new(
                HostFunction::CreateContract(CreateContractArgs::new(
                    ContractIdPreimage::FromAddress {
                        address: acct,
                        salt: [1; 32],
                    },
                    ContractExecutable::Wasm([2; 32]),
                )),
            )),
            OperationBody::ExtendFootprintTtl { extend_to: 500_000 },
            OperationBody::RestoreFootprint,
        ] {
            round_trip_op(body);
        }

        let mut tx = Transaction::new(MuxedAccount::Ed25519([2; 32]), 100, 1);
        tx.operations
            .push(Operation::new(OperationBody::RestoreFootprint));
        tx.soroban_data = Some(data);
        assert_eq!(Transaction::from_xdr(&tx.to_xdr().unwrap()).unwrap(), tx);

        // strictness: a bad SCVal type, a symbol over 32 bytes, an unknown
        // host error, a config setting id past the last
        assert_eq!(ScVal::from_xdr(&[0, 0, 0, 23]), Err(Error::InvalidData));
        assert!(ScVal::symbol(&"a".repeat(33)).is_err());
        assert!(ScVal::symbol("a-b").is_err());
        assert_eq!(
            ScVal::from_xdr(&[0, 0, 0, 2, 0, 0, 0, 10, 0, 0, 0, 0]),
            Err(Error::InvalidData)
        );
        assert_eq!(
            LedgerKey::from_xdr(&[0, 0, 0, 8, 0, 0, 0, 21]),
            Err(Error::InvalidData)
        );
        // nesting: 128 levels decode, 129 do not
        let mut deep = ScVal::Void;
        for _ in 0..127 {
            deep = ScVal::vec(vec![deep]);
        }
        let bytes = deep.to_xdr().unwrap();
        assert_eq!(ScVal::from_xdr(&bytes).unwrap(), deep);
        let deeper = ScVal::vec(vec![deep]).to_xdr().unwrap();
        assert_eq!(ScVal::from_xdr(&deeper), Err(Error::TooLarge));
        // a vector claiming more elements than the data holds fails before
        // allocating them
        assert_eq!(
            ScVal::from_xdr(&[0, 0, 0, 16, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]),
            Err(Error::UnexpectedEof)
        );
    }

    /// A v0 envelope hashes, and is signed, as its v1 form.
    #[test]
    fn v0_envelopes() {
        let seed = [4u8; 32];
        let public = ed25519::public_from_seed(&seed);
        let mut tx = TransactionV0 {
            source_account_ed25519: public,
            fee: 100,
            seq_num: 3,
            time_bounds: Some(TimeBounds {
                min_time: 1,
                max_time: 2,
            }),
            memo: Memo::Id(5),
            operations: vec![Operation::new(OperationBody::Inflation)],
        };
        let net = network_id(MAINNET_PASSPHRASE);
        let v0 = tx.to_xdr().unwrap();
        let v1 = tx.to_v1().to_xdr().unwrap();
        // the v1 bytes are KEY_TYPE_ED25519 then the v0 bytes
        assert_eq!(v1[..4], [0, 0, 0, 0]);
        assert_eq!(v1[4..], v0[..]);
        assert_eq!(tx.hash(&net).unwrap(), tx.to_v1().hash(&net).unwrap());
        let mut env = TransactionEnvelope::TxV0(TransactionV0Envelope::new(tx.clone()));
        env.sign(&net, &seed).unwrap();
        let bytes = env.to_xdr().unwrap();
        assert_eq!(bytes[..4], [0, 0, 0, 0]);
        let back = TransactionEnvelope::from_xdr(&bytes).unwrap();
        assert_eq!(back, env);
        assert!(back.signatures()[0].verify(&public, &tx.hash(&net).unwrap()));
        tx.time_bounds = None;
        assert_eq!(tx.to_v1().cond, Preconditions::None);
    }

    /// The scan keys (see `testdata/stellar_vectors.json`) an operation
    /// matches.
    fn kinds(op: &Operation) -> Vec<&'static str> {
        match &op.body {
            OperationBody::SetOptions(_) => vec!["set_options"],
            OperationBody::AllowTrust { .. } => vec!["allow_trust"],
            OperationBody::Inflation => vec!["inflation"],
            OperationBody::ManageData { .. } => vec!["manage_data"],
            OperationBody::CreateClaimableBalance { .. } => vec!["create_claimable_balance"],
            OperationBody::ClaimClaimableBalance { .. } => vec!["claim_claimable_balance"],
            OperationBody::RevokeSponsorship(_) => vec!["revoke_sponsorship"],
            OperationBody::Clawback { .. } => vec!["clawback"],
            OperationBody::ClawbackClaimableBalance { .. } => vec!["clawback_claimable_balance"],
            OperationBody::SetTrustLineFlags { .. } => vec!["set_trust_line_flags"],
            OperationBody::LiquidityPoolDeposit { .. } => vec!["liquidity_pool_deposit"],
            OperationBody::LiquidityPoolWithdraw { .. } => vec!["liquidity_pool_withdraw"],
            OperationBody::ExtendFootprintTtl { .. } => vec!["extend_footprint_ttl"],
            OperationBody::RestoreFootprint => vec!["restore_footprint"],
            OperationBody::InvokeHostFunction(f) => {
                let mut k = vec!["invoke_host_function"];
                let f = match &f.host_function {
                    HostFunction::InvokeContract(c) => {
                        // the USDC Stellar Asset Contract
                        let usdc = "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75";
                        let StrKey::Contract(usdc) = usdc.parse().unwrap() else {
                            unreachable!()
                        };
                        if c.contract_address == ScAddress::Contract(usdc)
                            && c.function_name == b"transfer"
                        {
                            k.push("usdc_sac_transfer");
                        }
                        "hostfn_0"
                    }
                    HostFunction::CreateContract(_) => "hostfn_1",
                    HostFunction::UploadContractWasm(_) => "hostfn_2",
                    HostFunction::CreateContractV2(_) => "hostfn_3",
                };
                k.push(f);
                k
            }
            _ => vec![],
        }
    }

    fn signature_groups(
        env: &TransactionEnvelope,
        net: &[u8; 32],
    ) -> Vec<(Vec<DecoratedSignature>, [u8; 32])> {
        match env {
            TransactionEnvelope::Tx(e) => vec![(e.signatures.clone(), e.tx.hash(net).unwrap())],
            TransactionEnvelope::TxV0(e) => vec![(e.signatures.clone(), e.tx.hash(net).unwrap())],
            TransactionEnvelope::FeeBump(e) => vec![
                (
                    e.tx.inner_tx.signatures.clone(),
                    e.tx.inner_tx.tx.hash(net).unwrap(),
                ),
                (e.signatures.clone(), e.tx.hash(net).unwrap()),
            ],
        }
    }

    /// Real mainnet envelopes (from the history archive, see the file's
    /// `_source`), one per operation family (and Soroban host
    /// function, a USDC transfer through its Stellar Asset Contract, a
    /// Soroban transaction with archived entries to restore, a
    /// `RestoreFootprintOp`, and a legacy v0 envelope): they round-trip,
    /// hash to their id, contain what they were picked for, and every
    /// signature verifies with the signer recorded for it (a key of the
    /// source accounts' signer lists where no source signed).
    #[test]
    fn mainnet_families() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/stellar_vectors.json")).unwrap();
        let net = network_id(MAINNET_PASSPHRASE);
        let txs = v["envelopes"].as_array().unwrap();
        assert_eq!(txs.len(), 22);
        let mut total_verified = 0;
        for t in txs {
            let kind = t["kind"].as_str().unwrap();
            let b64 = t["envelope"].as_str().unwrap();
            let bytes = crate::base64::decode(b64).unwrap();
            let env =
                TransactionEnvelope::from_xdr(&bytes).unwrap_or_else(|e| panic!("{kind}: {e:?}"));
            assert_eq!(env.to_xdr().unwrap(), bytes, "{kind}");
            assert_eq!(env.to_base64().unwrap(), b64, "{kind}");
            assert_eq!(
                hex::encode(env.hash(&net).unwrap()),
                t["hash"].as_str().unwrap()
            );
            let tx = match &env {
                TransactionEnvelope::Tx(e) => e.tx.clone(),
                TransactionEnvelope::TxV0(e) => e.tx.to_v1(),
                TransactionEnvelope::FeeBump(e) => {
                    assert_eq!(
                        hex::encode(e.tx.inner_tx.tx.hash(&net).unwrap()),
                        t["inner_hash"].as_str().unwrap()
                    );
                    e.tx.inner_tx.tx.clone()
                }
            };
            let found: Vec<_> = tx.operations.iter().flat_map(kinds).collect();
            match kind {
                "envelope_v0" => assert!(matches!(env, TransactionEnvelope::TxV0(_))),
                "soroban_archived_ext" => assert!(
                    tx.soroban_data
                        .as_ref()
                        .is_some_and(|d| d.archived_soroban_entries.is_some())
                ),
                "restore_footprint" => {
                    // as py stellar-sdk 13.1.0 decodes it: the operation
                    // alone, one contract-data entry to restore (read-write),
                    // 4000000 stroops of resource fee, no instructions
                    assert_eq!(found, ["restore_footprint"]);
                    assert_eq!((tx.fee, tx.seq_num), (4000100, 215648688729489485));
                    let d = tx.soroban_data.as_ref().unwrap();
                    assert_eq!(d.archived_soroban_entries, None);
                    assert_eq!(d.resource_fee, 4000000);
                    assert_eq!(d.resources.instructions, 0);
                    assert!(d.resources.footprint.read_only.is_empty());
                    assert!(matches!(
                        d.resources.footprint.read_write[..],
                        [LedgerKey::ContractData { .. }]
                    ));
                }
                _ => assert!(found.contains(&kind), "{kind}: {found:?}"),
            }
            for (i, (sigs, hash)) in signature_groups(&env, &net).iter().enumerate() {
                let signers = t["signers"][i].as_array().unwrap();
                assert_eq!(sigs.len(), signers.len(), "{kind}");
                for (sig, signer) in sigs.iter().zip(signers) {
                    let key = decode_account_id(signer.as_str().unwrap()).unwrap();
                    assert!(sig.verify(&key, hash), "{kind}");
                    assert!(!sig.verify(&key, &[0; 32]), "{kind}");
                    total_verified += 1;
                }
            }
        }
        assert_eq!(total_verified, 37);
    }

    #[test]
    fn strict_decoding() {
        // a minimal transaction: source, fee, seq, no cond, text memo "a"
        let mut tx = Transaction::new(MuxedAccount::Ed25519([1; 32]), 100, 1);
        tx.memo = Memo::text("a").unwrap();
        tx.operations
            .push(Operation::new(OperationBody::EndSponsoringFutureReserves));
        let good = tx.to_xdr().unwrap();
        assert_eq!(Transaction::from_xdr(&good).unwrap(), tx);
        // the memo text is at 36 + 4 + 8 + 4 + 4 + 4 = 60, then 3 padding bytes
        assert_eq!(&good[56..64], &[0, 0, 0, 1, b'a', 0, 0, 0]);
        let mut bad = good.clone();
        bad[63] = 1;
        assert_eq!(Transaction::from_xdr(&bad), Err(Error::NonCanonical));
        // a bad optional flag on the operation source
        let mut bad = good.clone();
        bad[68] = 2;
        assert_eq!(Transaction::from_xdr(&bad), Err(Error::InvalidData));
        // an unknown operation type
        let mut bad = good.clone();
        bad[75] = 99;
        assert_eq!(Transaction::from_xdr(&bad), Err(Error::UnsupportedField));
        // an unknown extension, and a Soroban one without its data
        let mut bad = good.clone();
        let n = bad.len();
        bad[n - 1] = 2;
        assert_eq!(Transaction::from_xdr(&bad), Err(Error::InvalidData));
        bad[n - 1] = 1;
        assert_eq!(Transaction::from_xdr(&bad), Err(Error::UnexpectedEof));
        // not a transaction envelope (ENVELOPE_TYPE_SCP)
        assert_eq!(
            TransactionEnvelope::from_xdr(&[0, 0, 0, 1]),
            Err(Error::UnsupportedTxType)
        );
    }
}

/// The generic layer (`generate_script`, `encode_address_to_slice`,
/// `decode_stellar_address`) against the SEP-23 and SEP-5 vectors.
mod generic {
    use super::*;
    use crate::PubKey;
    use crate::address::{MAX_ADDRESS_LEN, decode_stellar_address, encode_address_to_slice};
    use crate::script::{formats_per_network, generate_script};

    fn render(format: &str, script: &[u8]) -> std::string::String {
        let mut buf = [0u8; MAX_ADDRESS_LEN];
        let n = encode_address_to_slice(format, script, "stellar", &mut buf).unwrap();
        std::string::String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    /// SEP-23's account id and multiplexed accounts.
    #[test]
    fn sep23_round_trip() {
        let k = h32(SEP23_KEY);
        let g = "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ";
        let script = generate_script(&PubKey::Ed25519(k), "stellar").unwrap();
        assert_eq!(script[..], k[..]);
        assert_eq!(render("stellar", &script), g);
        let d = decode_stellar_address(g).unwrap();
        assert_eq!(
            (d.format, &d.script[..], d.networks),
            ("stellar", &k[..], &["stellar"][..])
        );
        for (m, id) in [
            (
                "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUQ",
                0u64,
            ),
            (
                "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK",
                9223372036854775808,
            ),
        ] {
            let d = decode_stellar_address(m).unwrap();
            assert_eq!(d.format, "stellar_muxed");
            assert_eq!(d.script[..32], k[..]);
            assert_eq!(d.script[32..], id.to_be_bytes());
            assert_eq!(render(d.format, &d.script), m);
        }
        assert_eq!(formats_per_network("stellar"), Some(&["stellar"][..]));
    }

    /// SEP-5's accounts: the `stellar` format of each seed's public key is
    /// its `G...` address.
    #[test]
    fn sep5_accounts() {
        for v in SEP5 {
            for (g, s) in v.accounts {
                let StrKey::Seed(sk) = StrKey::decode(s).unwrap() else {
                    panic!("not a seed")
                };
                let pk = PubKey::Ed25519(ed25519::public_from_seed(&sk));
                let script = generate_script(&pk, "stellar").unwrap();
                assert_eq!(render("stellar", &script), *g);
                assert_eq!(decode_stellar_address(g).unwrap().script, script);
                // a secret seed is not an address
                assert_eq!(
                    decode_stellar_address(s),
                    Err(Error::UnsupportedAddressVersion(18 << 3))
                );
            }
        }
    }

    #[test]
    fn rejects() {
        // SEP-23's invalid strings, and the other strkey types
        for bad in [
            "GAAAAAAAACGC6",
            "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUR",
            "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZA",
            "G47QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVP2I",
            "ga7qynf7sowq3glr2bgmzehxavirza4kvwltjjfc7mgxua74p7ujvsgz",
            "CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUWDA",
            "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAAAWWC",
            // other chains
            "rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN",
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "",
        ] {
            assert!(decode_stellar_address(bad).is_err(), "{bad}");
        }
        let mut buf = [0u8; MAX_ADDRESS_LEN];
        for (format, len) in [
            ("stellar", 31),
            ("stellar", 33),
            ("stellar_muxed", 32),
            ("stellar_muxed", 41),
        ] {
            assert_eq!(
                encode_address_to_slice(format, &[1u8; 41][..len], "stellar", &mut buf),
                Err(Error::InvalidScript)
            );
        }
        // a Stellar address is no address of the base58 chains
        #[cfg(any(feature = "bitcoin", feature = "solana", feature = "xrp"))]
        let g = "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ";
        #[cfg(feature = "bitcoin")]
        assert!(crate::decode_bitcoin_based_address("auto", g).is_err());
        #[cfg(feature = "solana")]
        assert!(crate::decode_solana_address(g).is_err());
        #[cfg(feature = "xrp")]
        assert!(crate::decode_xrp_address("auto", g).is_err());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn script_and_out() {
        use crate::{Script, get_outs, parse_stellar_address};
        let k = h32(SEP23_KEY);
        let g = "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ";
        assert_eq!(
            Script::new(PubKey::Ed25519(k))
                .address("stellar", &[])
                .unwrap(),
            g
        );
        let outs = get_outs(PubKey::Ed25519(k));
        let out = outs.iter().find(|o| o.name == "stellar").unwrap();
        assert_eq!(out.hash().unwrap(), k);
        let parsed = parse_stellar_address(g).unwrap();
        assert_eq!(parsed.bytes(), out.bytes());
        assert_eq!(parsed.address(&[]).unwrap(), g);
        let m = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK";
        let parsed = parse_stellar_address(m).unwrap();
        assert_eq!(parsed.address(&[]).unwrap(), m);
        assert_eq!(parsed.hash().unwrap(), k);
    }
}
