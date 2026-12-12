//! zkLogin vectors.
//!
//! - MystenLabs/fastcrypto at `a7e883038d2d92f0aacb49cff33f3cd140cd6e85`,
//!   `fastcrypto-zkp/src/bn254/unit_tests/zk_login_tests.rs`: string and
//!   modulus hashing, address seeds and addresses, the nonce, and two
//!   proofs (one for the production key, one for the development key)
//!   with their provider keys. Their ephemeral key is fastcrypto's
//!   `Ed25519KeyPair::generate(&mut StdRng::from_seed([0; 32]))`, whose
//!   public key the TypeScript SDK fixture below also carries.
//! - The Sui mainnet zkLogin transaction of `../testdata/mainnet-zklogin`,
//!   signed through Google's key `9e7b714e8bfb4ef03bac2570eb322bfb7d686ee9`,
//!   as archived by UnitVectorY-Labs/jwks-observer at
//!   `a1ea6a5ad90e924a3cd9139a4a5a61a9e2e3ad59`
//!   (`data/google/keys/9e7b714e8bfb4ef03bac2570eb322bfb7d686ee9.json`).

use super::*;
use crate::bcs::Bcs;
use crate::sui::multisig::GenericSignature;
use crate::sui::tx::TransactionData;
use crate::sui::{SignatureScheme, transaction_signing_digest};
use crate::zkp::fr_from_decimal;

const GOOGLE: &str = "https://accounts.google.com";

fn fr(s: &str) -> Fr {
    fr_from_decimal(s).unwrap()
}

/// The ed25519 key of `StdRng::from_seed([0; 32])`.
const EPH_PK: &str = "b9c6ee1630ef3e711144a648db06bbb2284f7274cfbee53ffcee503cc1a49200";

fn flagged_eph() -> Vec<u8> {
    let mut v = vec![0];
    v.extend_from_slice(&hex::decode(EPH_PK).unwrap());
    v
}

#[test]
fn string_and_modulus_hashing() {
    // `test_hash_ascii_str_to_field` (generated with the TypeScript SDK)
    assert_eq!(
        hash_ascii_str_to_field("test@gmail.com", 30).unwrap(),
        fr("13606676331558803166736332982602687405662978305929711411606106012181987145625")
    );
    assert_eq!(
        hash_ascii_str_to_field("test@gmail.com", 32).unwrap(),
        fr("10404231015713323946367565043703223078961469658905861259850380980432751872181")
    );
    assert_eq!(
        hash_ascii_str_to_field("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjEifQ", 248).unwrap(),
        fr("10859137172532636243875876865378218840892896099608302223608404291948352005840")
    );
    // `test_hash_to_field`, 8-bit inputs packed 248 bits at a time
    assert_eq!(
        pack_and_hash(&[32, 25, 73]).unwrap(),
        fr("12957933350199698616059824573728499566767221415248116668293168872342238553232")
    );
    assert_eq!(hash_ascii_str_to_field("abc", 2), Err(Error::TooLarge));
    assert!(hash_ascii_str_to_field("é", 2).is_ok());
    assert_eq!(hash_ascii_str_to_field("€", 2), Err(Error::InvalidData));
}

#[test]
fn seeds_and_addresses() {
    // `test_gen_seed`
    let seed = address_seed(
        "248191903847969014646285995941615069143",
        "sub",
        "904448692",
        "rs1bh065i9ya4ydvifixl4kss0uhpt",
    )
    .unwrap();
    assert_eq!(
        address_seed_to_decimal(&seed),
        "16657007263003735230240998439420301694514420923267872433517882233836276100450"
    );
    // `test_verify_zk_login_id_and_iss`
    let a = address(
        GOOGLE,
        "575519204237-msop9ep45u2uo98hapqmngv8d84qdc8k.apps.googleusercontent.com",
        "sub",
        "106294049240999307923",
        "6588741469050502421550140105345050859",
    )
    .unwrap();
    assert_eq!(
        a.to_string(),
        "0x1c6b623a2f2c91333df730c98d220f11484953b391a3818680f922c264cc0c6b"
    );
    // too long a claim name or value
    let long = "subsubsubsubsubsubsubsubsubsubsubsub";
    assert_eq!(address_seed("1", long, "v", "a"), Err(Error::TooLarge));
    assert_eq!(
        address_seed("1", "sub", &"1".repeat(116), "a"),
        Err(Error::TooLarge)
    );
    assert_eq!(address_seed("01", "sub", "v", "a"), Err(Error::InvalidData));
}

#[test]
fn nonce_vector() {
    // `test_get_nonce`
    assert_eq!(
        nonce(
            &flagged_eph(),
            10,
            "100681567828351849884072155819400689117"
        )
        .unwrap(),
        "hTPpgF7XAKbW37rEUS6pEVZqmoI"
    );
}

#[allow(clippy::too_many_arguments)]
fn authenticator(
    a: [&str; 2],
    b: [[&str; 2]; 2],
    c: [&str; 2],
    iss: &str,
    index: u8,
    header: &str,
    seed: &str,
    max_epoch: u64,
) -> ZkLoginAuthenticator {
    let s = |x: &str| String::from(x);
    let mut user_signature = vec![0u8; 65];
    user_signature.extend_from_slice(&hex::decode(EPH_PK).unwrap());
    ZkLoginAuthenticator {
        proof_a: vec![s(a[0]), s(a[1]), s("1")],
        proof_b: vec![
            vec![s(b[0][0]), s(b[0][1])],
            vec![s(b[1][0]), s(b[1][1])],
            vec![s("1"), s("0")],
        ],
        proof_c: vec![s(c[0]), s(c[1]), s("1")],
        iss_base64_details: s(iss),
        iss_index_mod_4: index,
        header_base64: s(header),
        address_seed: s(seed),
        max_epoch,
        user_signature,
    }
}

#[test]
fn production_key_proof() {
    // `test_verify_zk_login_google`: the production verifying key
    let seed = address_seed(
        "206703048842351542647799591018316385612",
        "sub",
        "106294049240999307923",
        "25769832374-famecqrhe2gkebt5fvqms2263046lj96.apps.googleusercontent.com",
    )
    .unwrap();
    let z = authenticator(
        [
            "8247215875293406890829839156897863742504615191361518281091302475904551111016",
            "6872980335748205979379321982220498484242209225765686471076081944034292159666",
        ],
        [
            [
                "21419680064642047510915171723230639588631899775315750803416713283740137406807",
                "21566716915562037737681888858382287035712341650647439119820808127161946325890",
            ],
            [
                "17867714710686394159919998503724240212517838710399045289784307078087926404555",
                "21812769875502013113255155836896615164559280911997219958031852239645061854221",
            ],
        ],
        [
            "7530826803702928198368421787278524256623871560746240215547076095911132653214",
            "16244547936249959771862454850485726883972969173921727256151991751860694123976",
        ],
        "yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC",
        1,
        "eyJhbGciOiJSUzI1NiIsImtpZCI6IjZmNzI1NDEwMWY1NmU0MWNmMzVjOTkyNmRlODRhMmQ1NTJiNGM2ZjEiLCJ0eXAiOiJKV1QifQ",
        &address_seed_to_decimal(&seed),
        10,
    );
    assert_eq!(z.kid().unwrap(), "6f7254101f56e41cf35c9926de84a2d552b4c6f1");
    assert_eq!(z.iss().unwrap(), GOOGLE);
    assert_eq!(
        z.address().unwrap().to_string(),
        "0xa64ae946d5efd2dea396cb2fe81837f028c32f2b2f211176b65a3a152deb35a2"
    );
    let jwk = RsaJwk::new(
        GOOGLE,
        "6f7254101f56e41cf35c9926de84a2d552b4c6f1",
        "RS256",
        "oUriU8GqbRw-avcMn95DGW1cpZR1IoM6L7krfrWvLSSCcSX6Ig117o25Yk7QWBiJpaPV0FbP7Y5-DmThZ3SaF0AXW-3BsKPEXfFfeKVc6vBqk3t5mKlNEowjdvNTSzoOXO5UIHwsXaxiJlbMRalaFEUm-2CKgmXl1ss_yGh1OHkfnBiGsfQUndKoHiZuDzBMGw8Sf67am_Ok-4FShK0NuR3-q33aB_3Z7obC71dejSLWFOEcKUVCaw6DGVuLog3x506h1QQ1r0FXKOQxnmqrRgpoHqGSouuG35oZve1vgCU4vLZ6EAgBAbC0KL35I7_0wUDSMpiAvf7iZxzJVbspkQ",
        "AQAB",
    )
    .unwrap();
    let jwks = [jwk.clone()];
    z.verify_proof(&jwks, ZkLoginEnv::Prod).unwrap();
    assert_eq!(
        z.verify_proof(&jwks, ZkLoginEnv::Test),
        Err(Error::InvalidSignature)
    );
    // another epoch, another key id, another issuer
    let mut bad = z.clone();
    bad.max_epoch = 11;
    assert_eq!(
        bad.verify_proof(&jwks, ZkLoginEnv::Prod),
        Err(Error::InvalidSignature)
    );
    let mut other = jwk.clone();
    other.kid = "x".into();
    assert_eq!(
        z.verify_proof(&[other], ZkLoginEnv::Prod),
        Err(Error::MissingKey)
    );
    let mut other = jwk;
    other.iss = "https://example.com".into();
    assert_eq!(
        z.verify_proof(&[other], ZkLoginEnv::Prod),
        Err(Error::MissingKey)
    );
}

#[test]
fn development_key_proof() {
    // `test_verify_zk_login`: the development verifying key, an ephemeral
    // "key" of 35 bytes
    let seed = "4959624758616676340947699768172740454110375485415332267384397278368360470616";
    let header = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImM5YWZkYTM2ODJlYmYwOWViMzA1NWMxYzRiZDM5Yjc1MWZiZjgxOTUiLCJ0eXAiOiJKV1QifQ";
    let iss = "yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC";
    let b = [
        [
            "11369230593957954942221175389182778816136534144714579815927653075736806430994",
            "11928003240637992017698644299021052465098754853899210401706726930513411198353",
        ],
        [
            "2597127058046351054449743605218058440565462021354202666955356076272028963802",
            "3385145993275542896693643488618289924488296318344621918448585222369718288892",
        ],
    ];
    let c = [
        "395141536511114303768253959602639884294254888080713473665269769443249414257",
        "21430657725804540809568084344756144327539843580919730138594118365564728808275",
    ];
    let a = [
        "7566241567720780416751598994698310678767195459947224622023785587667176814058",
        "18104499930818305143361187733659014043953751050617136254447624192327280445771",
    ];
    let z = authenticator(a, b, c, iss, 1, header, seed, 10000);
    let jwks = [RsaJwk::new(
        GOOGLE,
        "c9afda3682ebf09eb3055c1c4bd39b751fbf8195",
        "RS256",
        "whYOFK2Ocbbpb_zVypi9SeKiNUqKQH0zTKN1-6fpCTu6ZalGI82s7XK3tan4dJt90ptUPKD2zvxqTzFNfx4HHHsrYCf2-FMLn1VTJfQazA2BvJqAwcpW1bqRUEty8tS_Yv4hRvWfQPcc2Gc3-_fQOOW57zVy-rNoJc744kb30NjQxdGp03J2S3GLQu7oKtSDDPooQHD38PEMNnITf0pj-KgDPjymkMGoJlO3aKppsjfbt_AH6GGdRghYRLOUwQU-h-ofWHR3lbYiKtXPn5dN24kiHy61e3VAQ9_YAZlwXC_99GGtw_NpghFAuM4P1JDn0DppJldy3PGFC0GfBCZASw",
        "AQAB",
    )
    .unwrap()];
    // 0 || 3598866369818193253063936208363210863933653800990958031560302098730308306242903464
    let eph = hex::decode("0079686aa4ca7d8b8730615205effecb4023183f2434b00ff4f439bdf1c0b37f281da8")
        .unwrap();
    z.verify_proof_for(&eph, &jwks, ZkLoginEnv::Test).unwrap();
    assert_eq!(
        z.verify_proof_for(&eph, &jwks, ZkLoginEnv::Prod),
        Err(Error::InvalidSignature)
    );
    // the invalid proof: `a.x` and `b.x.c0` replaced by 1 (not on the curve)
    let bad = authenticator(
        ["1", a[1]],
        [["1", b[0][1]], b[1]],
        c,
        iss,
        1,
        header,
        seed,
        10000,
    );
    assert_eq!(
        bad.verify_proof_for(&eph, &jwks, ZkLoginEnv::Test),
        Err(Error::InvalidPoint)
    );
}

#[test]
fn mainnet_transaction() {
    let text = include_str!("../testdata/mainnet-zklogin");
    let mut l = text.lines();
    let (_, sender, tx, sig) = (
        l.next().unwrap(),
        l.next().unwrap(),
        l.next().unwrap(),
        l.next().unwrap(),
    );
    let tx = TransactionData::from_base64(tx).unwrap().to_bcs();
    let g: GenericSignature = sig.parse().unwrap();
    let GenericSignature::ZkLogin(z) = &g else {
        panic!("zkLogin")
    };
    assert_eq!(z.kid().unwrap(), "9e7b714e8bfb4ef03bac2570eb322bfb7d686ee9");
    assert_eq!(z.address().unwrap().to_string(), sender);
    let jwks = [RsaJwk::new(
        GOOGLE,
        "9e7b714e8bfb4ef03bac2570eb322bfb7d686ee9",
        "RS256",
        "7O_xgke58DhpSDJRmIMm-u4fcgxyybcqhkKLHesjVvRuhcxYWFUDkb4elTCgEZGH35JXHK0BDZzA1IDuNdum6wnHFC9emCtE0j781ZPVdpK40qBB_tCk05iJrBaeL92Ep4AznwgCUI0ETQkZHnRcHDn2u-XDlABu1a9nfi3ZNL-JYZEBioielRWvIST64Q7EADp8VglvLQTTNcIYXYSoySBlI4YLipMwJYlw49Skac2IunodvJB6z8Z8VcZKvM87uC00CZMfi6ZuIN7Qjval66BIgamM4sJ6W6aUHDFfCiDOuEQtsXo5ItWg70fItLeTpss1_pJdxkM0nzfx6ccmQQ",
        "AQAB",
    )
    .unwrap()];
    g.verify_transaction_with_jwks(&tx, &jwks, ZkLoginEnv::Prod)
        .unwrap();
    // without the keys, with the development key, over another transaction
    assert_eq!(g.verify_transaction(&tx), Err(Error::UnsupportedScheme));
    assert_eq!(
        g.verify_transaction_with_jwks(&tx, &jwks, ZkLoginEnv::Test),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        g.verify_transaction_with_jwks(&tx[1..], &jwks, ZkLoginEnv::Prod),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        g.verify_transaction_with_jwks(&tx, &[], ZkLoginEnv::Prod),
        Err(Error::MissingKey)
    );
    // the proof's input, recomputed from a tampered seed, no longer holds
    let mut z2 = z.clone();
    z2.address_seed.push('1');
    let digest = transaction_signing_digest(&tx);
    assert!(z2.verify_digest(&digest, &jwks, ZkLoginEnv::Prod).is_err());
    assert_eq!(
        z.ephemeral_signature().unwrap().scheme(),
        SignatureScheme::Ed25519
    );
}
