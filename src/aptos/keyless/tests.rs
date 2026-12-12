//! Keyless vectors.
//!
//! - aptos-core at `eb7a1a5cad402d63595cbab7b8713a93530baaef`,
//!   `types/src/keyless/circuit_testcases.rs`, `test_utils.rs` and
//!   `tests.rs`: the sample account (`test.oidc.provider`, `sub`, pepper
//!   76), its JWT and the Groth16 proofs `SAMPLE_PROOF` (with the extra
//!   field) and `SAMPLE_PROOF_NO_EXTRA_FIELD` under the development key
//!   and the insecure test RSA key (`types/src/jwks/rsa/`). Its ephemeral
//!   key is `Ed25519PrivateKey::generate_for_testing()`, the ed25519 key of
//!   rand 0.7's `StdRng::from_seed([0; 32])` (ChaCha20: the first 32 bytes
//!   of its keystream, the RFC 8439 block-function output for a zero key,
//!   nonce and counter), and its training-wheels key the ed25519 key of 32
//!   bytes `0x11`.
//! - The zkless (`OpenIdSig`) sample: its JWT signed with the insecure test
//!   private key, and its nonce, by independent code run locally (pyca/
//!   cryptography's RS256, and a direct transcription of circomlibjs'
//!   reference Poseidon over its published constants).
//! - The Aptos mainnet keyless transactions of `../testdata/mainnet.txt`,
//!   signed through Google's key `9e7b714e8bfb4ef03bac2570eb322bfb7d686ee9`,
//!   as archived by UnitVectorY-Labs/jwks-observer at
//!   `a1ea6a5ad90e924a3cd9139a4a5a61a9e2e3ad59`, under the mainnet keyless
//!   configuration and verifying key of `../testdata/keyless-config.txt`
//!   (fetched from the `0x1` resources).

use super::*;
use crate::aptos::PrivateKey;
use crate::aptos::auth::*;
use crate::aptos::tx::*;

const TEST_N: &str = "6S7asUuzq5Q_3U9rbs-PkDVIdjgmtgWreG5qWPsC9xXZKiMV1AiV9LXyqQsAYpCqEDM3XbfmZqGb48yLhb_XqZaKgSYaC_h2DjM7lgrIQAp9902Rr8fUmLN2ivr5tnLxUUOnMOc2SQtr9dgzTONYW5Zu3PwyvAWk5D6ueIUhLtYzpcB-etoNdL3Ir2746KIy_VUsDwAM7dhrqSK8U2xFCGlau4ikOTtvzDownAMHMrfE7q1B6WZQDAQlBmxRQsyKln5DIsKv6xauNsHRgBAKctUxZG8M4QJIx3S6Aughd3RZC4Ca5Ae9fd8L8mlNYBCrQhOZ7dS0f4at4arlLcajtw";
const ISS: &str = "test.oidc.provider";
const AUD: &str = "407408718192.apps.googleusercontent.com";
const UID_VAL: &str = "113990307082899718775";
const HEADER: &str = r#"{"alg":"RS256","typ":"JWT","kid":"test-rsa"}"#;
const EXP_DATE: u64 = 111_111_111_111;
const EXP_HORIZON: u64 = 999_999_999_999;
/// The ephemeral key's seed: the first 32 bytes of ChaCha20 with a zero key.
const ESK: &str = "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7";

fn esk() -> PrivateKey {
    PrivateKey::new(hex::decode(ESK).unwrap().try_into().unwrap())
}

fn pepper() -> [u8; 31] {
    let mut p = [0u8; 31];
    p[0] = 76;
    p
}

fn sample_pk() -> KeylessPublicKey {
    KeylessPublicKey::from_preimage(ISS, &pepper(), AUD, "sub", UID_VAL).unwrap()
}

fn test_jwk() -> RsaJwk {
    RsaJwk::new(ISS, "test-rsa", "RS256", TEST_N, "AQAB").unwrap()
}

fn testing_config() -> Configuration {
    let mut c = Configuration::new_for_devnet();
    c.max_exp_horizon_secs = EXP_HORIZON + 1;
    c
}

fn arr<const N: usize>(h: &str) -> [u8; N] {
    hex::decode(h).unwrap().try_into().unwrap()
}

/// The sample signature, its ephemeral signature over `message`.
fn sample_sig(extra: bool, message: &[u8]) -> KeylessSignature {
    let (proof, extra_field) = if extra {
        (
            Groth16Proof::new(
                arr("3304cc0defd488d770af0439480ec24c8473b30dbcbfad9fdf99ca62256bd908"),
                arr(
                    "2f432b9459375ed2032bcb1ff3ccc1dd5d05a752d6956d2bb003f4e3b42d0b242cf4ab4d3dc8dc700ede17bbfeaddedd42033691e3d85ff8d6621663cb2e779a",
                ),
                arr("d44ee2772f4b48fdb0dbd8d870d3fb4401cd3a28fbdde535e9c57bac9a263f9c"),
            ),
            Some(r#""family_name":"Straka","#.into()),
        )
    } else {
        (
            Groth16Proof::new(
                arr("bdfda383c9131ab44dd3d8efe65c59842b28e17467e2d07c4020742407c580a7"),
                arr(
                    "d27b4c0296ec1045dd050894c635095c25ff8d89c8adf5da401b3434639c560550e3da14e5ec953769aac9d256ddc9b2a8071c021f271f0937fd5be404f2b919",
                ),
                arr("52a25b0b58013a77f8713105d7e0f817468bbdd25d644e9f2a9b3eabd7d4bc17"),
            ),
            None,
        )
    };
    let m = transaction_and_proof_message(message, Some(&proof)).unwrap();
    KeylessSignature {
        cert: EphemeralCertificate::ZeroKnowledgeSig(ZeroKnowledgeSig {
            proof,
            exp_horizon_secs: EXP_HORIZON,
            extra_field,
            override_aud_val: None,
            training_wheels_signature: None,
        }),
        jwt_header_json: HEADER.into(),
        exp_date_secs: EXP_DATE,
        ephemeral_pubkey: EphemeralPublicKey::Ed25519(esk().public_key()),
        ephemeral_signature: EphemeralSignature::Ed25519(esk().sign(&m)),
    }
}

#[test]
fn sample_groth16() {
    assert_eq!(
        hex::encode(esk().public_key()),
        "20fdbac9b10b7587bba7b5bc163bce69e796d71e4ed44c10fcb4488689f7a144"
    );
    let pk = sample_pk();
    let jwks = [test_jwk()];
    let vk = Groth16VerificationKey::devnet();
    let config = testing_config();
    // aptos-core's SLH-DSA single-sender raw transaction (`../testdata/slh-dsa.txt`)
    let raw_hex = include_str!("../testdata/slh-dsa.txt")
        .lines()
        .find_map(|l| l.strip_prefix("single_sender.raw_txn_bcs_hex "))
        .unwrap();
    let raw = RawTransaction::from_bcs(&hex::decode(raw_hex).unwrap()).unwrap();
    let message = raw.signing_message();
    let v = KeylessVerifier::new(&jwks, &vk, &config, 1_700_000_000_000_000);
    for extra in [true, false] {
        let sig = sample_sig(extra, &message);
        assert_eq!(KeylessSignature::from_bcs(&sig.to_bcs()).unwrap(), sig);
        sig.verify(&pk, &message, &v).unwrap();
        // through AnyPublicKey, a SingleKey authenticator and a transaction
        let any_pk = AnyPublicKey::Keyless(pk.to_bcs());
        let any_sig = AnySignature::Keyless(sig.to_bcs());
        assert_eq!(
            any_pk.verify(&message, &any_sig),
            Err(Error::UnsupportedScheme)
        );
        any_pk.verify_keyless(&message, &any_sig, &v).unwrap();
        let tx = SignedTransaction {
            raw_txn: raw.clone(),
            authenticator: TransactionAuthenticator::SingleSender(
                AccountAuthenticator::SingleKey {
                    public_key: any_pk,
                    signature: any_sig,
                },
            ),
        };
        tx.verify_keyless(&v).unwrap();
        assert_eq!(tx.verify(), Err(Error::UnsupportedScheme));
        let mut one = config.clone();
        one.max_signatures_per_txn = 0;
        assert_eq!(
            tx.verify_keyless(&KeylessVerifier::new(&jwks, &vk, &one, v.now_micros)),
            Err(Error::InvalidSignature)
        );
        // another message, another key, after the expiry, the production
        // key, too long a horizon
        assert_eq!(
            sig.verify(&pk, &message[1..], &v),
            Err(Error::InvalidSignature)
        );
        let other = KeylessPublicKey::from_preimage(ISS, &pepper(), AUD, "sub", "1").unwrap();
        assert_eq!(
            sig.verify(&other, &message, &v),
            Err(Error::InvalidSignature)
        );
        let late = KeylessVerifier::new(&jwks, &vk, &config, EXP_DATE * 1_000_000 + 1);
        assert_eq!(
            sig.verify(&pk, &message, &late),
            Err(Error::InvalidSignature)
        );
        let at = KeylessVerifier::new(&jwks, &vk, &config, EXP_DATE * 1_000_000);
        sig.verify(&pk, &message, &at).unwrap();
        let main = Groth16VerificationKey::mainnet();
        let prod = KeylessVerifier::new(&jwks, &main, &config, v.now_micros);
        assert_eq!(
            sig.verify(&pk, &message, &prod),
            Err(Error::InvalidSignature)
        );
        let devnet = Configuration::new_for_devnet();
        let short = KeylessVerifier::new(&jwks, &vk, &devnet, v.now_micros);
        assert_eq!(
            sig.verify(&pk, &message, &short),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            sig.verify(&pk, &message, &KeylessVerifier::new(&[], &vk, &config, 0)),
            Err(Error::MissingKey)
        );
    }
}

#[test]
fn training_wheels() {
    // the training-wheels key's signature of the proof and statement,
    // required once the configuration names the key
    let message = [7u8; 40];
    let mut sig = sample_sig(true, &message);
    let pk = sample_pk();
    let jwks = [test_jwk()];
    let vk = Groth16VerificationKey::devnet();
    let tw = PrivateKey::new([0x11; 32]);
    let mut config = testing_config();
    config.training_wheels_pubkey = Some(tw.public_key().to_vec());
    let v = KeylessVerifier::new(&jwks, &vk, &config, 0);
    assert_eq!(sig.verify(&pk, &message, &v), Err(Error::InvalidSignature));
    let input = public_inputs_hash(&sig, &pk, &jwks[0], &config).unwrap();
    let EphemeralCertificate::ZeroKnowledgeSig(z) = &mut sig.cert else {
        unreachable!()
    };
    let mut m = salt_hash(b"APTOS::Groth16ProofAndStatement").to_vec();
    z.proof.encode(&mut m);
    m.extend_from_slice(&input);
    z.training_wheels_signature = Some(EphemeralSignature::Ed25519(tw.sign(&m)));
    sig.verify(&pk, &message, &v).unwrap();
    // signed by another key
    let EphemeralCertificate::ZeroKnowledgeSig(z) = &mut sig.cert else {
        unreachable!()
    };
    z.training_wheels_signature = Some(EphemeralSignature::Ed25519(esk().sign(&m)));
    assert_eq!(sig.verify(&pk, &message, &v), Err(Error::InvalidSignature));
}

#[test]
fn openid_sample() {
    // `get_sample_openid_sig_and_pk`, the payload as aptos-core formats it
    let nonce = "2284473333442251804379681643965308154311773667525398119496797545594705356495";
    let config = testing_config();
    let epk = EphemeralPublicKey::Ed25519(esk().public_key());
    let mut blinder = vec![0u8; 31];
    blinder[0] = 42;
    assert_eq!(
        oauth_nonce(&blinder, EXP_DATE, &epk, &config).unwrap(),
        nonce
    );
    let payload = format!(
        r#"{{
            "iss":"{ISS}",
            "azp":"407408718192.apps.googleusercontent.com",
            "aud":"407408718192.apps.googleusercontent.com",
            "sub":"{UID_VAL}",
            "hd":"aptoslabs.com",
            "email":"michael@aptoslabs.com",
            "email_verified":true,
            "at_hash":"bxIESuI59IoZb5alCASqBg",
            "name":"Michael Straka",
            "picture":"https://lh3.googleusercontent.com/a/ACg8ocJvY4kVUBRtLxe1IqKWL5i7tBDJzFp9YuWVXMzwPpbs=s96-c",
            "given_name":"Michael",
            "family_name":"Straka",
            "locale":"en",
            "iat":1700255944,
            "nonce":"{nonce}",
            "exp":2700259544
         }}"#
    );
    let jwt_sig = hex::decode("26a5fbb23a2f17f35f9fdba09a109514bf8786c13fdb04b1d65cfaa452aa5951fcda9994723cb60966db902708955d272771ac8f0d48e09f9c5a81bf70d24500d1fba3890a0cc2b683ac5ad8dc14d261b864632bab5e7eaf1f3400b75fd55084e7f2db54b4201166cce3897c93f835ff97f16b7c7c719f09b0d7763aab6790285dfc7a2aad08e0fb3fff327bfe40f80e255a012db75d957f736223e0384f03c0880524cfef2de7363ffcb0b33437b4d427c70c356e14601327da65d73935c051140605ab01d78beadbb97ef6263ce009e77e3398843e6412d6d6d49fb363928af592e9dd35b1f04a868aea1fb94aff07917aef1c988228e499b4c0302e4f2771").unwrap();
    let message = [9u8; 50];
    let m = transaction_and_proof_message(&message, None).unwrap();
    let open = |uid_key: &str, payload: &str, sig: &[u8]| KeylessSignature {
        cert: EphemeralCertificate::OpenIdSig(OpenIdSig {
            jwt_sig: sig.to_vec(),
            jwt_payload_json: payload.into(),
            uid_key: uid_key.into(),
            epk_blinder: blinder.clone(),
            pepper: pepper(),
            idc_aud_val: None,
        }),
        jwt_header_json: HEADER.into(),
        exp_date_secs: EXP_DATE,
        ephemeral_pubkey: epk.clone(),
        ephemeral_signature: EphemeralSignature::Ed25519(esk().sign(&m)),
    };
    let sig = open("sub", &payload, &jwt_sig);
    assert_eq!(KeylessSignature::from_bcs(&sig.to_bcs()).unwrap(), sig);
    let pk = sample_pk();
    let jwks = [test_jwk()];
    let vk = Groth16VerificationKey::devnet();
    let v = KeylessVerifier::new(&jwks, &vk, &config, 0);
    sig.verify(&pk, &message, &v).unwrap();
    // a tampered JWT signature, payload, or another uid claim
    let mut bad = jwt_sig.clone();
    bad[100] ^= 1;
    assert_eq!(
        open("sub", &payload, &bad).verify(&pk, &message, &v),
        Err(Error::InvalidSignature)
    );
    let tampered = payload.replace("Michael", "Micheal");
    assert_eq!(
        open("sub", &tampered, &jwt_sig).verify(&pk, &message, &v),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        open("email", &payload, &jwt_sig).verify(&pk, &message, &v),
        Err(Error::InvalidSignature)
    );
    // the expiry date beyond `iat` and the horizon
    let devnet = Configuration::new_for_devnet();
    let short = KeylessVerifier::new(&jwks, &vk, &devnet, 0);
    assert_eq!(
        sig.verify(&pk, &message, &short),
        Err(Error::InvalidSignature)
    );
    assert!(public_inputs_hash(&sig, &pk, &jwks[0], &config).is_err());
}

#[test]
fn json_claims() {
    let o = json::parse_object(
        r#" { "a" : "x\"é😀", "n": 12, "b": true, "z": [1, {"q": null}], "f": 1.5 } "#,
    )
    .unwrap();
    assert_eq!(json::get(&o, "a"), Some(&json::Value::Str("x\"é😀".into())));
    assert_eq!(json::get(&o, "n"), Some(&json::Value::Num(12)));
    assert_eq!(json::get(&o, "b"), Some(&json::Value::Bool(true)));
    assert_eq!(json::get(&o, "z"), Some(&json::Value::Other));
    assert_eq!(json::get(&o, "f"), Some(&json::Value::Other));
    for bad in [
        "",
        "[]",
        r#"{"a":1,"a":2}"#,
        r#"{"a":1}x"#,
        r#"{"a":"\x"}"#,
        r#"{"a":tru}"#,
        "{\"a\":\"\n\"}",
        r#"{"a":"\ud83d"}"#,
    ] {
        assert!(json::parse_object(bad).is_err(), "{bad}");
    }
}

#[test]
fn verifying_keys_and_configuration() {
    // the development key, compressed here, has the alpha, beta and gamma
    // of the on-chain key aptos-core's pepper service documents
    for vk in [
        Groth16VerificationKey::devnet(),
        Groth16VerificationKey::mainnet(),
    ] {
        vk.prepared().unwrap();
        assert_eq!(Groth16VerificationKey::from_bcs(&vk.to_bcs()).unwrap(), vk);
    }
    let mut vk = Groth16VerificationKey::devnet();
    vk.gamma_abc_g1.pop();
    assert_eq!(vk.prepared().err(), Some(Error::InvalidLength));
    let c = Configuration::new_for_devnet();
    assert_eq!(Configuration::from_bcs(&c.to_bcs()).unwrap(), c);
}

#[test]
fn mainnet_configuration() {
    let text = include_str!("../testdata/keyless-config.txt");
    let mut l = text.lines().filter(|l| !l.starts_with('#'));
    let (bcs, config_json, vk_json) = (l.next().unwrap(), l.next().unwrap(), l.next().unwrap());
    let bcs = hex::decode(bcs).unwrap();
    let config = Configuration::from_bcs(&bcs).unwrap();
    assert_eq!(config, Configuration::mainnet());
    assert_eq!(config.to_bcs(), bcs);
    let tw = hex::encode(MAINNET_TRAINING_WHEELS_PUBKEY);
    assert!(config_json.contains(&format!(r#""training_wheels_pubkey":{{"vec":["0x{tw}"]}}"#)));
    // the on-chain verifying key is `Groth16VerificationKey::mainnet`
    let vk = Groth16VerificationKey::mainnet();
    let field = |name: &str, v: &[u8]| format!(r#""{name}":"0x{}""#, hex::encode(v));
    assert!(vk_json.contains(&field("alpha_g1", &vk.alpha_g1)));
    assert!(vk_json.contains(&field("beta_g2", &vk.beta_g2)));
    assert!(vk_json.contains(&field("gamma_g2", &vk.gamma_g2)));
    assert!(vk_json.contains(&field("delta_g2", &vk.delta_g2)));
    let abc: Vec<_> = vk
        .gamma_abc_g1
        .iter()
        .map(|p| format!(r#""0x{}""#, hex::encode(p)))
        .collect();
    assert!(vk_json.contains(&format!(r#""gamma_abc_g1":[{}]"#, abc.join(","))));
}

#[test]
fn mainnet_transactions() {
    let google = [RsaJwk::new(
        "https://accounts.google.com",
        "9e7b714e8bfb4ef03bac2570eb322bfb7d686ee9",
        "RS256",
        "7O_xgke58DhpSDJRmIMm-u4fcgxyybcqhkKLHesjVvRuhcxYWFUDkb4elTCgEZGH35JXHK0BDZzA1IDuNdum6wnHFC9emCtE0j781ZPVdpK40qBB_tCk05iJrBaeL92Ep4AznwgCUI0ETQkZHnRcHDn2u-XDlABu1a9nfi3ZNL-JYZEBioielRWvIST64Q7EADp8VglvLQTTNcIYXYSoySBlI4YLipMwJYlw49Skac2IunodvJB6z8Z8VcZKvM87uC00CZMfi6ZuIN7Qjval66BIgamM4sJ6W6aUHDFfCiDOuEQtsXo5ItWg70fItLeTpss1_pJdxkM0nzfx6ccmQQ",
        "AQAB",
    )
    .unwrap()];
    let vk = Groth16VerificationKey::mainnet();
    // the on-chain configuration, training wheels included
    let config = Configuration::mainnet();
    let mut no_tw = config.clone();
    no_tw.training_wheels_pubkey = None;
    let mut other_tw = config.clone();
    other_tw.training_wheels_pubkey = Some(esk().public_key().to_vec());
    let mut seen = 0;
    for line in include_str!("../testdata/mainnet.txt").lines() {
        let mut it = line.split(' ');
        let (version, signed) = (it.next().unwrap(), it.nth(1).unwrap_or(""));
        if !["8479008442", "8478828391"].contains(&version) {
            continue;
        }
        let tx = SignedTransaction::from_bcs(&hex::decode(signed).unwrap()).unwrap();
        let now = tx.raw_txn.expiration_timestamp_secs * 1_000_000 - 60_000_000;
        tx.verify_keyless(&KeylessVerifier::new(&google, &vk, &config, now))
            .unwrap();
        let devnet = Groth16VerificationKey::devnet();
        assert_eq!(
            tx.verify_keyless(&KeylessVerifier::new(&google, &devnet, &config, now)),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            tx.verify_keyless(&KeylessVerifier::new(&[], &vk, &config, now)),
            Err(Error::MissingKey)
        );
        // the proof is co-signed by the mainnet training-wheels key only
        tx.verify_keyless(&KeylessVerifier::new(&google, &vk, &no_tw, now))
            .unwrap();
        assert_eq!(
            tx.verify_keyless(&KeylessVerifier::new(&google, &vk, &other_tw, now)),
            Err(Error::InvalidSignature)
        );
        seen += 1;
    }
    assert_eq!(seen, 2);
}
