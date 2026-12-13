use super::derive::*;
use super::extrinsic::*;
use super::scale::{Reader, compact};
use super::sr25519::*;
use super::ss58::{self, AccountId32, Ss58Address};

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn h64(s: &str) -> [u8; 64] {
    hex::decode(s).unwrap().try_into().unwrap()
}

// paritytech/polkadot-sdk substrate/primitives/core/src/sr25519.rs tests
// (`sr_test_vector_should_work`, `seeded_pair_should_work`), commit
// c1fffe5c5d4e81bd0611a2ef428f6a09f18b24e2.
#[test]
fn sp_core_seed_vectors() {
    let k = Sr25519Keypair::from_seed(&h32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    assert_eq!(
        hex::encode(k.public_key().to_bytes()),
        "44a996beb1eef7bdcab976ab6d2ca26104834164ecf28fb375600576fcc6eb0f"
    );
    let sig = k.sign(b"");
    assert!(k.public_key().verify(b"", &sig));

    let k = Sr25519Keypair::from_seed(b"12345678901234567890123456789012");
    assert_eq!(
        hex::encode(k.public_key().to_bytes()),
        "741c08a06f41c596608f6774259bd9043304adfa5d3eea62760bd9be97634d63"
    );
    let msg = hex::decode("2f8c6129d816cf51c374bc7f08c3e63ed156cf78aefb4a6550d97b87997977ee00000000000000000200d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a4500000000000000").unwrap();
    let sig = k.sign(&msg);
    assert!(k.public_key().verify(&msg, &sig));
    let mut bad = sig;
    bad[0] ^= 0xff;
    bad[2] ^= 0xff;
    assert!(!k.public_key().verify(&msg, &bad));
    assert!(!k.public_key().verify(b"Something unimportant", &sig));
}

// The same file, `verify_known_old_message_should_work` and
// `verify_from_old_wasm_works`: pre-audit signatures without the
// schnorrkel marker bit, which Substrate's `verify` refuses.
#[test]
fn sp_core_refuses_preaudit_signatures() {
    let pk = Sr25519PublicKey::from_bytes(&h32(
        "b4bfa1f7a5166695eb75299fd1c4c03ea212871c342f2c5dfea0902b2c246918",
    ))
    .unwrap();
    let sig = h64(
        "5a9755f069939f45d96aaf125cf5ce7ba1db998686f87f2fb3cbdea922078741a73891ba265f70c31436e18a9acd14d189d73c12317ab6c313285cd938453202",
    );
    let msg = b"Verifying that I am the owner of 5G9hQLdsKQswNPgB499DeA5PkFBbgkLPJWkkS6FAM6xGQ8xD. Hash: 221455a3\n";
    assert!(!pk.verify(msg, &sig));

    let k = Sr25519Keypair::from_seed(&[0u8; 32]);
    let sig = h64(
        "28a854d54903e056f89581c691c1f7d2ff39f8f896c9e9c22475e60902cc2b3547199e0e91fa32902028f2ca2355e8cdd16cfe19ba5e8b658c94aa80f3b81a00",
    );
    assert!(!k.public_key().verify(b"SUBSTRATE", &sig));
}

// w3f/schnorrkel src/keys.rs, the `SecretKey::from_ed25519_bytes` doctest,
// commit 322b17595e7798485a1b5a9a83d9ca69bd41b2ed.
#[test]
fn schnorrkel_ed25519_bytes() {
    let secret = h64(
        "28b0ae221c6bb06856b287f60d7ea0d98552ea5a16db16956849aa371db3eb51fd190cce74df356432b410bd64682309d6dedb27c76845daf388557cbac3ca34",
    );
    let k = Sr25519Keypair::from_ed25519_bytes(&secret);
    assert_eq!(
        hex::encode(k.public_key().to_bytes()),
        "46ebddef8cd9bb167dc30878d7113b7e168e6f0646beffd77d69d39bad76b47a"
    );
    assert_eq!(*k.to_ed25519_bytes(), secret);
    let k2 = Sr25519Keypair::from_secret_bytes(&k.secret_bytes()).unwrap();
    assert_eq!(k2.public_key(), k.public_key());
}

#[test]
fn sign_verify_roundtrip_and_context() {
    let k = Sr25519Keypair::from_seed(&[7u8; 32]);
    let sig = k.sign_with_randomness(b"other", b"msg", &[9u8; 32]);
    assert!(k.public_key().verify_with_context(b"other", b"msg", &sig));
    assert!(!k.public_key().verify(b"msg", &sig));
    assert_ne!(sig, k.sign_with_randomness(b"other", b"msg", &[8u8; 32]));
    // the marker bit is required
    let mut unmarked = sig;
    unmarked[63] &= 0x7f;
    assert!(
        !k.public_key()
            .verify_with_context(b"other", b"msg", &unmarked)
    );
}

#[test]
fn soft_derivation_public_matches_secret() {
    let k = Sr25519Keypair::from_seed(&h32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let j = DeriveJunction::from_index(1, false);
    let d = k.derive(&[j]);
    assert_eq!(d.public_key(), k.public_key().derive(&[j]).unwrap());
    assert_ne!(
        d.public_key(),
        k.derive(&[DeriveJunction::from_index(2, false)])
            .public_key()
    );
    assert!(
        k.public_key()
            .derive(&[DeriveJunction::from_index(1, true)])
            .is_err()
    );
    let sig = d.sign(b"x");
    assert!(d.public_key().verify(b"x", &sig));
}

#[test]
fn secret_uri_debug_redacts_all_parts() {
    for text in [
        "secret words//hard///password",
        "0x01020304/soft///password",
    ] {
        let uri = SecretUri::parse(text).unwrap();
        assert_eq!(format!("{uri:?}"), "SecretUri(..)");
        assert_eq!(format!("{uri:#?}"), "SecretUri(..)");
    }
}

#[test]
fn junction_chain_codes() {
    // sp-core `DeriveJunction::soft`: a SCALE-encoded string, zero-padded.
    let j = DeriveJunction::parse("Alice", true);
    let mut cc = [0u8; 32];
    cc[0] = 5 << 2;
    cc[1..6].copy_from_slice(b"Alice");
    assert_eq!(j, DeriveJunction::Hard(cc));
    let j = DeriveJunction::parse("42", false);
    let mut cc = [0u8; 32];
    cc[0] = 42;
    assert_eq!(j, DeriveJunction::Soft(cc));
    // longer than 32 bytes encoded: hashed
    let long = "a".repeat(40);
    let j = DeriveJunction::from_name(&long, false);
    let mut enc = vec![40 << 2];
    enc.extend_from_slice(long.as_bytes());
    assert_eq!(*j.chain_code(), purecrypto::hash::blake2b256(&enc));

    let uri = SecretUri::parse("0x00//a/b///pw").unwrap();
    assert_eq!(uri.phrase, "0x00");
    assert_eq!(uri.path, "//a/b");
    assert_eq!(uri.password, Some("pw"));
    let js: Vec<_> = uri.junctions().map(Result::unwrap).collect();
    assert_eq!(
        js,
        [
            DeriveJunction::parse("a", true),
            DeriveJunction::parse("b", false)
        ]
    );
    assert!(SecretUri::parse("x//a//").is_err());
}

#[test]
fn compact_codec() {
    for (v, e) in [
        (0u128, "00"),
        (1, "04"),
        (63, "fc"),
        (64, "0101"),
        (16383, "fdff"),
        (16384, "02000100"),
        (1073741823, "feffffff"),
        (1073741824, "0300000040"),
        (u128::from(u64::MAX), "13ffffffffffffffff"),
    ] {
        assert_eq!(hex::encode(compact(v).as_bytes()), e, "{v}");
        let bytes = hex::decode(e).unwrap();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.compact().unwrap(), v);
        assert!(r.remaining().is_empty());
    }
    assert!(Reader::new(&[0x01, 0x00]).compact().is_err());
}

// paritytech/polkadot-sdk substrate/primitives/runtime/src/generic/era.rs
// tests, commit c1fffe5c5d4e81bd0611a2ef428f6a09f18b24e2.
#[test]
fn era_vectors() {
    let e = Era::mortal(64, 42);
    assert_eq!(
        e,
        Era::Mortal {
            period: 64,
            phase: 42
        }
    );
    assert_eq!(e.encode().as_bytes(), [5 + 42 % 16 * 16, 42 / 16]);
    assert_eq!(
        Era::decode(&mut Reader::new(e.encode().as_bytes())).unwrap(),
        e
    );
    let e = Era::mortal(32768, 20000);
    assert_eq!(
        e.encode().as_bytes(),
        [(14 + 2500 % 16 * 16) as u8, (2500 / 16) as u8]
    );
    assert_eq!(
        Era::decode(&mut Reader::new(e.encode().as_bytes())).unwrap(),
        e
    );
    assert_eq!(
        Era::mortal(200, 513),
        Era::Mortal {
            period: 256,
            phase: 1
        }
    );
    assert_eq!(
        Era::mortal(2, 1),
        Era::Mortal {
            period: 4,
            phase: 1
        }
    );
    assert_eq!(
        Era::mortal(4, 5),
        Era::Mortal {
            period: 4,
            phase: 1
        }
    );
    assert_eq!(
        Era::mortal(1000000, 1000001),
        Era::Mortal {
            period: 65536,
            phase: 1000001 % 65536 / 4 * 4
        }
    );
    let e = Era::mortal(4, 6);
    for i in 6..10 {
        assert_eq!(e.birth(i), 6);
        assert_eq!(e.death(i), 10);
    }
    assert_ne!(e.birth(10), 6);
    assert_ne!(e.birth(5), 6);
    Era::mortal(4, 3).birth(1);
    assert_eq!(Era::Immortal.encode().as_bytes(), [0]);
}

#[test]
fn ss58_roundtrip_and_errors() {
    let acct = AccountId32([0x11; 32]);
    for prefix in [0u16, 2, 42, 63, 64, 255, 1284, 16383] {
        let a = acct.to_ss58(prefix).unwrap();
        let s = a.to_string();
        let b: Ss58Address = s.parse().unwrap();
        assert_eq!(b, a);
        assert_eq!(b.prefix(), prefix);
    }
    assert!(acct.to_ss58(16384).is_err());
    let s = acct.to_ss58(0).unwrap().to_string();
    let mut bad = s.into_bytes();
    let last = bad.last_mut().unwrap();
    *last = if *last == b'1' { b'2' } else { b'1' };
    assert!(ss58::decode(core::str::from_utf8(&bad).unwrap()).is_err());
}

#[test]
fn ss58_all_prefixes() {
    let mut out = [0; ss58::MAX_LEN];
    for prefix in 0..=ss58::MAX_PREFIX {
        let account = AccountId32([prefix as u8; 32]);
        let encoded = ss58::encode_to_slice(prefix, &account, &mut out);
        if matches!(prefix, 46 | 47) {
            assert_eq!(encoded, Err(crate::Error::UnsupportedNetwork));
            assert!(account.to_ss58(prefix).is_err());
        } else {
            assert_eq!(ss58::decode(encoded.unwrap()).unwrap(), (prefix, account));
        }
    }
}

#[test]
fn ss58_reserved_and_overlong_prefixes() {
    // Valid checksums for account [0x11; 32], computed with Python's
    // hashlib.blake2b(b"SS58PRE" + prefix + account).digest()[:2].
    for address in [
        "5bbimuLqhsRYryJa4KvhGBPJuZ49Tn1Ntbb3otRjjKnvuJpS", // 46
        "5hPP2ttF6AJH22i2xroie5ejZ3CSWxdu5Y9BRa53CBPRBi7D", // 47
        "VBoSjtjHxqGeWbzqdtpnkaxRv79QLA3TCjteBUwktXcbWwqhr", // 0 as 40 00
        "Zp1XphUfhuKaERnGaVwUbbDJ9MRnjgfzHnBm7ECUD84vDSQSt", // 42 as 4a 80
        "c87aN6rMaSM36Lfz3oVpX6LjFyZywSzFqJLKa6ppsRJ5ZggVa", // 63 as 4f c0
    ] {
        assert_eq!(ss58::decode(address), Err(crate::Error::InvalidAddress));
    }
}

#[test]
fn location_of_assets() {
    let usdt = FeeAsset::asset_hub_asset(USDT_ASSET_ID);
    assert_eq!(usdt.asset_hub_asset_id(), Some(1984));
    assert_eq!(FeeAsset::from_encoded(usdt.as_bytes()).unwrap(), usdt);
    assert!(FeeAsset::from_encoded(&[0, 2, 4, 50]).is_err());
}

#[test]
fn xcm_location_integer_widths() {
    // paritytech/polkadot-sdk polkadot/xcm/src/v5/junction.rs and
    // v3/junction.rs (BodyId and BodyPart). Each fixture holds one junction.
    for (start, end, width) in [
        (&[0, 1, 0][..], &[][..], 32),  // Parachain
        (&[0, 1, 2, 0], &[], 64),       // AccountIndex64, no network
        (&[0, 1, 9, 7], &[], 64),       // GlobalConsensus(Ethereum)
        (&[0, 1, 8, 2], &[0], 32),      // Plurality: Index, Voice
        (&[0, 1, 8, 0, 1], &[], 32),    // Unit, Members
        (&[0, 1, 8, 0, 2], &[4], 32),   // Unit, Fraction numerator
        (&[0, 1, 8, 0, 4, 4], &[], 32), // Unit, MoreThanProportion denominator
    ] {
        let encode = |v| [start, compact(v).as_bytes(), end].concat();
        let good = encode((1u128 << width) - 1);
        assert_eq!(FeeAsset::from_encoded(&good).unwrap().as_bytes(), good);
        let bad = encode(1u128 << width);
        assert_eq!(FeeAsset::from_encoded(&bad), Err(crate::Error::Overflow));
        // Extra decodes the same Location embedded between tip and mode.
        let extra = [&[0, 0, 0, 1][..], &bad, &[0]].concat();
        assert_eq!(
            Extra::decode(&mut Reader::new(&extra), PaymentKind::Asset),
            Err(crate::Error::Overflow)
        );
    }
    let general_index = [&[0, 1, 5][..], compact(u128::MAX).as_bytes()].concat();
    assert!(FeeAsset::from_encoded(&general_index).is_ok());
}

#[test]
fn signing_rejects_unrepresentable_eras_and_missing_indices() {
    let signer = Signer::Ed25519(&[7; 32]);
    let additional = Additional::new(1, 1, POLKADOT_GENESIS, POLKADOT_GENESIS);
    let call = [5, 0];
    let zero = Era::Mortal {
        period: 0,
        phase: 9,
    };
    assert_eq!((zero.birth(15), zero.death(15)), (9, 9));
    assert_eq!(Era::mortal(64, u64::MAX).death(u64::MAX), u64::MAX);
    for era in [
        zero,
        Era::Mortal {
            period: 3,
            phase: 1,
        },
        Era::Mortal {
            period: 16,
            phase: 16,
        },
        Era::Mortal {
            period: 8192,
            phase: 3,
        },
        Era::Mortal {
            period: 131072,
            phase: 0,
        },
    ] {
        assert!(!era.is_valid());
        let extra = Extra::new(era, 0, Payment::Native);
        assert_eq!(
            SignedExtrinsic::sign(&call, extra, &additional, &signer),
            Err(crate::Error::InvalidData)
        );
    }
    let extra = Extra::new(Era::Immortal, 0, Payment::Native);
    for len in 0..2 {
        assert_eq!(
            SignedExtrinsic::sign(&call[..len], extra, &additional, &signer),
            Err(crate::Error::InvalidLength)
        );
    }
    let wrong = Additional::new(1, 1, POLKADOT_GENESIS, [8; 32]);
    assert_eq!(
        SignedExtrinsic::sign(&call, extra, &wrong, &signer),
        Err(crate::Error::InvalidData)
    );
}

#[test]
fn signed_payload_hash_threshold_and_roundtrip() {
    let signer = Signer::Ed25519(&[7; 32]);
    let additional = Additional::new(1, 2, POLKADOT_GENESIS, POLKADOT_GENESIS);
    let extra = Extra::new(Era::Immortal, 0, Payment::Native);
    let call = [8; 300];
    // 4 bytes of extra and 73 implicit bytes. Hash only above 256 bytes.
    for (len, payload_len) in [(2, 79), (178, 255), (179, 256), (180, 32), (300, 32)] {
        let call = &call[..len];
        let mut expected = call.to_vec();
        expected.extend_from_slice(&[0, 0, 0, 0]); // era, nonce, tip, mode
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.extend_from_slice(&POLKADOT_GENESIS);
        expected.extend_from_slice(&POLKADOT_GENESIS);
        expected.push(0);
        if payload_len == 32 {
            expected = purecrypto::hash::blake2b256(&expected).to_vec();
        }
        let payload = SigningPayload::new(call, &extra, &additional).unwrap();
        assert_eq!(payload.as_bytes().len(), payload_len);
        assert_eq!(payload.as_bytes(), expected);
        let signed = SignedExtrinsic::sign(call, extra, &additional, &signer).unwrap();
        assert!(signed.signature.verify(&expected, &signer.account()));
        let mut buf = [0; 420];
        let n = signed.encode_to_slice(&mut buf).unwrap();
        assert_eq!(
            signed.encode_to_slice(&mut buf[..n - 1]),
            Err(crate::Error::BufferTooSmall)
        );
        let n = signed.encode_to_slice(&mut buf[..n]).unwrap();
        let decoded = SignedExtrinsic::decode(&buf[..n], PaymentKind::Native).unwrap();
        assert_eq!(decoded, signed);
        assert!(decoded.verify(&additional));
        buf[n - 1] ^= 1;
        assert!(
            !SignedExtrinsic::decode(&buf[..n], PaymentKind::Native)
                .unwrap()
                .verify(&additional)
        );
    }
}

#[test]
fn sign_encode_decode_all_key_types() {
    let sr = Sr25519Keypair::from_seed(&[1u8; 32]);
    let ed = [2u8; 32];
    let ec = crate::crypto::secp256k1::SecpPrivateKey::from_bytes(&[3u8; 32]).unwrap();
    let dest = MultiAddress::Id(AccountId32([9; 32]));
    let call = balances_transfer(POLKADOT_TRANSFER_KEEP_ALIVE, &dest, 12345678901234);
    let extra = Extra::new(Era::mortal(64, 1000), 7, Payment::Native)
        .with_tip(5)
        .with_metadata_hash();
    let add = Additional::new(1, 2, POLKADOT_GENESIS, [4; 32]).with_metadata_hash([5; 32]);
    for signer in [
        Signer::Sr25519(&sr),
        Signer::Ed25519(&ed),
        Signer::Ecdsa(&ec),
    ] {
        let tx = SignedExtrinsic::sign(call.as_bytes(), extra, &add, &signer).unwrap();
        assert!(tx.verify(&add));
        assert!(
            !tx.verify(
                &Additional::new(1, 3, POLKADOT_GENESIS, [4; 32]).with_metadata_hash([5; 32])
            )
        );
        let mut buf = [0u8; 300];
        let n = tx.encode_to_slice(&mut buf).unwrap();
        assert_eq!(n, tx.encoded_len());
        assert_eq!(tx.hash(), extrinsic_hash(&buf[..n]));
        let back = SignedExtrinsic::decode(&buf[..n], PaymentKind::Native).unwrap();
        assert_eq!(back, tx);
        assert_eq!(back.address, MultiAddress::Id(signer.account()));
    }
    // mode enabled without a hash
    let no_hash = Additional::new(1, 2, POLKADOT_GENESIS, [4; 32]);
    assert!(SigningPayload::new(call.as_bytes(), &extra, &no_hash).is_err());
}

/// A signed transfer from Polkadot Asset Hub (spec version 2007001,
/// transaction version 15): the extrinsic hex of `chain_getBlock`, its
/// hash, the hash of its era's birth block, and the call it must hold.
struct MainnetTx {
    hex: &'static str,
    hash: &'static str,
    checkpoint: &'static str,
    call: fn() -> crate::InlineBytes<64>,
}

fn ss58_dest(s: &str) -> MultiAddress {
    MultiAddress::Id(s.parse::<Ss58Address>().unwrap().account())
}

// Fetched 2026-12-13 from https://polkadot-asset-hub-rpc.polkadot.io
// (`chain_getBlockHash`, `chain_getBlock`, `state_getRuntimeVersion`):
// extrinsic 2 of blocks 24319064, 24318891, 24319005, 24318745, 24318544
// and 24318602. The checkpoints are the hashes of their era birth blocks
// 24319045, 24318872, 24318983, 24318724, 24318538 and 24318561; the
// extrinsic hashes are those py-substrate-interface 1.9.0 reported.
// Spec version 2007001 is still the runtime there at block 24323587
// (`state_getRuntimeVersion`, 2026-12-13).
const MAINNET: &[MainnetTx] = &[
    // sr25519, Balances.transfer_allow_death, era (64, 5)
    MainnetTx {
        hex: "51028400d673d9abda2acf230b3ea549f5f2fef33b4de1e09d05b9d72aafc98c60e0bb5b010ef7254a2d087d1f4f90aa665c7b3ed29e2119d261c78868f8e1a4915acd5015c3a9b8f4a5f040764be1707efdb5a14d1e979d03f2f695060f209d2a8544c6845500ad1e0000000a0000a7208d10c6622f3f7eca1551de8355fde9de577dbb308d38994ace561738a51f0b9706c741d406",
        hash: "d94d6c26c8b323d3fc8b10e6ce3c2a3e4dc944013d1a75e21248fa042681db3a",
        checkpoint: "3c8c7ac40943bc399a5a9a2956343645dbffdf9219c1cdcb6513d840bec1252e",
        call: || {
            balances_transfer(
                ASSET_HUB_TRANSFER_ALLOW_DEATH,
                &ss58_dest("14n8ferDrb3uorc5esxHgt2gePPFDTSn4qvxBywVEosejVFL"),
                7508706395799,
            )
        },
    },
    // sr25519, Balances.transfer_keep_alive, era (1024, 920)
    MainnetTx {
        hex: "4d028400d89e47e24e8eb9616a007d27c4a8b9be88f3540bdaff3e539459119d5eddc376013e9114dc597e6575a0fc82f3517d131c5141e0c15524869f416a0c6f1c658b0b483adfbe66ee5457f08c81d42e6498217989fdb773fb2fb8d5cf7c6e42840e88893945ee0000000a0300c2c19049c9f88c3fe307dd69b0a85bf3726e0304bc728d9a5924669f3ffd0b480700d2a542a4",
        hash: "b50819fc429fc2f5adc9b6cfdc5f7e7fcf46cd6a426b95c0b2d9af462825017d",
        checkpoint: "35e287d97369e2970b22328f0763bb828c765f0675f608007f84790484747e32",
        call: || {
            balances_transfer(
                ASSET_HUB_TRANSFER_KEEP_ALIVE,
                &ss58_dest("15QMnphK71d6BWfqAjurLEUaC1VJM66FKWpM18FkXzrbME3x"),
                705492800000,
            )
        },
    },
    // ed25519, Balances.transfer_allow_death with a tip of 10000000
    MainnetTx {
        hex: "5d0284007158d3d2bbd33fb5317126861210d8a426864145798f60655d97e2684f9c7ff300966243681d4690ca989cc42b7183de1255d42146b95d142c367d45b79854d8ec5daf8b69a60bdbda8a9d910edb34b6c3f3fe4a7701bafcf1257758b2d5c82f037900b101025a620200000a0000962b2d6f5e17d6fc87a3aa563953898d122282caf3f14290b3778b5b4a5ef9f80b0060736f374e",
        hash: "70e6a0eb125c1446976aedd138f55c847f617986f27c9958984a1a7d0330c585",
        checkpoint: "46b8b6b815a8a11cb57b4abb0b88fe4297d4a482dcc88afb5b2b46117ebeacdb",
        call: || {
            balances_transfer(
                ASSET_HUB_TRANSFER_ALLOW_DEATH,
                &ss58_dest("14Pu1XbrGuh4347sHFP2ifkraUDBZHQCUQPuZh9va7BemLVr"),
                86000000000000,
            )
        },
    },
    // ECDSA, Balances.transfer_allow_death
    MainnetTx {
        hex: "59028400a7208d10c6622f3f7eca1551de8355fde9de577dbb308d38994ace561738a51f020c4e30f451e389c6daab849ff634476609bd0c5925eb1b0a1bb456f7aca2a6c94d9e2bd3fb09b7f51bedb258016f7f4844fe31e4bdc8b8fef6c7ada884eabe200045008ab801000000000a0000dc8eff2b36688889bccdfb5aa9c9de6304bb18171404fccb6ab621b7cf7c2dc607c8a31c8f06",
        hash: "1be22300be375abbd94f8f79e5b2ba2e2f2f8f24ba62a02f46a1b5297f98af29",
        checkpoint: "6191b89c8389daf0dc5fef01897d7cec217c0f5ffe8f43f6a2590a63bce1627b",
        call: || {
            balances_transfer(
                ASSET_HUB_TRANSFER_ALLOW_DEATH,
                &ss58_dest("15zC1nZWt5mww2mHoFPzUmGqooTwvTs5SaEqR2tok37Fjk4G"),
                28170822600,
            )
        },
    },
    // sr25519, Assets.transfer of USDC (1337)
    MainnetTx {
        hex: "4d028400e6ae9de080e54efa391c582a3dfe9a40a7194b98ef008cd7e7690e02093c55380160b4133f0badb81569c611e998f2703b7e4a509038b080760d051033259ed457fee1d7bcfbb1b227ef89c481a5c9184a9ff741525e2598c24d9c518c6ed9d68ea40039140000003208e51400128616292d5995a2218f69e28c556482c95b7dedeeae8ad0a61388d46d28ed135a56b608",
        hash: "86ec7aff3e2f5858662e07c7b5f2fb75f6aece8b54560efd2236484cb8467b51",
        checkpoint: "85a41f621e93b48259be71c5d378978bbd1ac87f787d4baa91d25616e41e895d",
        call: || {
            assets_transfer(
                ASSET_HUB_ASSETS_TRANSFER,
                USDC_ASSET_ID,
                &ss58_dest("1RHhFTuADhJJZKE6D8YcLKUiA9yrqTqASqT5i3W6QxYAvh6"),
                36541846,
            )
        },
    },
    // ed25519, Assets.transfer of USDC
    MainnetTx {
        hex: "4d028400128616292d5995a2218f69e28c556482c95b7dedeeae8ad0a61388d46d28ed1300b83124704067f3cfb8217a519dc81f5b1657623b0d1bede85811eaf66bca97fe3df93632328a196b1b9f783765beb183eab14a84b2fb8cf1c817f25f2d35410a1926e1020000003208e51400def13599cffaec89ff066f008857330b8c2ff72c92bb85c01db5cfb7082f29795a56b608",
        hash: "77d78953037713d17832aa41600dc226cbefa4837f7726104a17c076f1efe203",
        checkpoint: "99f9c6200cdac62e074447b1bb494771ad074d0f0efc4dba6e5424a55dc5bac9",
        call: || {
            assets_transfer(
                ASSET_HUB_ASSETS_TRANSFER,
                USDC_ASSET_ID,
                &ss58_dest("163KHWFRr1xcjkm43Nr7sL4RKXx3nSihQFqWRtWWF7JW2HBX"),
                36541846,
            )
        },
    },
];

#[test]
fn mainnet_asset_hub_extrinsics() {
    for (i, tx) in MAINNET.iter().enumerate() {
        let bytes = hex::decode(tx.hex).unwrap();
        let ext = SignedExtrinsic::decode(&bytes, PaymentKind::Asset).unwrap();
        assert_eq!(ext.call, (tx.call)().as_bytes(), "call {i}");
        let mut buf = [0u8; 256];
        let n = ext.encode_to_slice(&mut buf).unwrap();
        assert_eq!(buf[..n], bytes[..], "re-encoding {i}");
        #[cfg(feature = "alloc")]
        assert_eq!(ext.encode(), bytes);
        assert_eq!(hex::encode(ext.hash()), tx.hash, "hash {i}");
        assert_eq!(ext.extra.payment, Payment::Asset(None));
        assert!(!ext.extra.metadata_hash);
        let add = Additional::new(2007001, 15, POLKADOT_ASSET_HUB_GENESIS, h32(tx.checkpoint));
        assert!(ext.verify(&add), "signature {i}");
        let wrong = Additional::new(2007001, 14, POLKADOT_ASSET_HUB_GENESIS, h32(tx.checkpoint));
        assert!(!ext.verify(&wrong));
    }
}

// substrate/bin/utils/subkey/README.md of paritytech/polkadot-sdk, commit
// c1fffe5c5d4e81bd0611a2ef428f6a09f18b24e2: `subkey generate`, `inspect`,
// `sign`/`verify` and the vanity example.
#[test]
fn subkey_readme_vectors() {
    let seed = h32("a05c75731970cc7868a2fb7cb577353cd5b31f62dccced92c441acd8fee0c92d");
    let k = Sr25519Keypair::from_seed(&seed);
    let pk = k.public_key();
    assert_eq!(
        hex::encode(pk.to_bytes()),
        "fec70cfbf1977c6965b5af10a4534a6a35d548eb14580594d0bc543286892515"
    );
    let acct = AccountId32(pk.to_bytes());
    for (prefix, addr) in [
        (
            ss58::SUBSTRATE,
            "5Hpm9fq3W3dQgwWpAwDS2ZHKAdnk86QRCu7iX4GnmDxycrte",
        ),
        (
            ss58::POLKADOT,
            "16m4J167Mptt8UXL8aGSAi7U2FnPpPxZHPrCgMG9KJzVoFqM",
        ),
        (
            ss58::KUSAMA,
            "JLNozAv8QeLSbLFwe2UvWeKKE4yvmDbfGxTuiYkF2BUMx4M",
        ),
    ] {
        assert_eq!(acct.to_ss58(prefix).unwrap().to_string(), addr);
        assert_eq!(ss58::decode(addr).unwrap(), (prefix, acct));
    }
    let uri =
        SecretUri::parse("0xa05c75731970cc7868a2fb7cb577353cd5b31f62dccced92c441acd8fee0c92d")
            .unwrap();
    assert_eq!(uri.sr25519(None).unwrap().public_key(), pk);

    let sig = h64(
        "9201af3788ad4f986b800853c79da47155f2e08fde2070d866be4c27ab060466fea0623dc2b51f4392f4c61f25381a62848dd66c5d8217fae3858e469ebd668c",
    );
    assert!(pk.verify(b"hello", &sig));
    assert!(!pk.verify(b"hellO", &sig));

    let k = Sr25519Keypair::from_seed(&h32(
        "8c9a73097f235b84021a446bc2826a00c690ea0be3e0d81a84931cb4146d6691",
    ));
    assert_eq!(
        hex::encode(k.public_key().to_bytes()),
        "1a8b32e95c1f571118ea0b84801264c3c70f823e320d099e5de31b9b1f18f843"
    );
    assert_eq!(
        AccountId32(k.public_key().to_bytes())
            .to_ss58(ss58::POLKADOT)
            .unwrap()
            .to_string(),
        "1bobYxBPjZWRPbVo35aSwci1u5Zmq8P6J2jpa4kkudBZMqE"
    );
}

#[cfg(feature = "bip39")]
#[test]
fn subkey_readme_phrases() {
    let k = MiniSecretKey::from_phrase(
        "hotel forest jar hover kite book view eight stuff angle legend defense",
        "",
    )
    .unwrap();
    assert_eq!(
        hex::encode(k.as_bytes()),
        "a05c75731970cc7868a2fb7cb577353cd5b31f62dccced92c441acd8fee0c92d"
    );
    let phrase = "soup lyrics media market way crouch elevator put moon useful question wide";
    let k = MiniSecretKey::from_phrase(phrase, "extra_secret").unwrap();
    assert_eq!(
        hex::encode(k.as_bytes()),
        "e7cfd179d6537a676cb94bac3b5c5c9cb1550e846ac4541040d077dfbac2e7fd"
    );
    let pk = k.expand().public_key();
    assert_eq!(
        hex::encode(pk.to_bytes()),
        "f6a233c3e1de1a2ae0486100b460b3ce3d7231ddfe9dadabbd35ab968c70905d"
    );
    let addr = |k: &Sr25519Keypair| {
        AccountId32(k.public_key().to_bytes())
            .to_ss58(ss58::SUBSTRATE)
            .unwrap()
            .to_string()
    };
    let uri = format!("{phrase}///extra_secret");
    let k = SecretUri::parse(&uri).unwrap().sr25519(None).unwrap();
    assert_eq!(addr(&k), "5He5pZpc7AJ8evPuab37vJF6KkFDqq9uDq2WXh877Qw6iaVC");
    let k = SecretUri::parse(phrase).unwrap().sr25519(None).unwrap();
    assert_eq!(addr(&k), "5Fe4sqj2K4fRuzEGvToi4KATqZfiDU7TqynjXG6PZE2dxwyh");
    let k = SecretUri::parse(phrase)
        .unwrap()
        .sr25519(Some("extra_secret"))
        .unwrap();
    assert_eq!(addr(&k), "5He5pZpc7AJ8evPuab37vJF6KkFDqq9uDq2WXh877Qw6iaVC");
}

// sp-core crypto.rs (`DEV_PHRASE`, `DEV_ADDRESS`) and sr25519.rs tests
// (`derive_hard_known_pair_should_work`, `derive_soft_known_pair_should_work`,
// `default_phrase_should_be_used`), commit
// c1fffe5c5d4e81bd0611a2ef428f6a09f18b24e2; the longer paths were checked
// against py-substrate-interface 1.9.0 (`Keypair.create_from_uri`, on
// py-sr25519-bindings 0.2.4).
#[cfg(feature = "bip39")]
#[test]
fn dev_phrase_derivations() {
    let sr = |s: &str| {
        hex::encode(
            SecretUri::parse(s)
                .unwrap()
                .sr25519(None)
                .unwrap()
                .public_key()
                .to_bytes(),
        )
    };
    let root = SecretUri::parse("").unwrap().sr25519(None).unwrap();
    assert_eq!(
        AccountId32(root.public_key().to_bytes())
            .to_ss58(42)
            .unwrap()
            .to_string(),
        "5DfhGyQdFobKM8NsWvEeAKk5EQQgYe9AydgJ7rMB6E1EqRzV"
    );
    assert_eq!(
        sr(&format!("{DEV_PHRASE}//Alice")),
        "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d"
    );
    assert_eq!(sr("//Alice"), sr(&format!("{DEV_PHRASE}//Alice")));
    assert_eq!(
        sr("/Alice"),
        "d6c71059dbbe9ad2b0ed3f289738b800836eb425544ce694825285b958ca755e"
    );
    assert_eq!(
        sr("//Alice///password"),
        hex::encode(
            SecretUri::parse(&format!("{DEV_PHRASE}//Alice"))
                .unwrap()
                .sr25519(Some("password"))
                .unwrap()
                .public_key()
                .to_bytes()
        )
    );
    assert_ne!(sr("//Alice///password"), sr("//Alice"));
    assert_eq!(
        sr("//Alice//stash"),
        "be5ddb1579b72e84524fc29e78609e3caf42e85aa118ebfe0b0ad404b5bdd25f"
    );
    assert_eq!(
        sr("//polkadot//0/1/hello"),
        "6ebae717132d558d191215123a8e9af9b13231da5165f98f9fd4939576c2a424"
    );
    assert_eq!(
        sr("hotel forest jar hover kite book view eight stuff angle legend defense//hard/soft"),
        "2812c08670819361e2e1f3e27070b9e0db084be0f81c7d42118520be48705715"
    );
    // soft derivation of the public key alone
    let alice = SecretUri::parse("//Alice").unwrap().sr25519(None).unwrap();
    let j = DeriveJunction::parse("soft", false);
    assert_eq!(
        alice.public_key().derive(&[j]).unwrap(),
        alice.derive(&[j]).public_key()
    );

    // sp-keyring ed25519.rs: the public keys of `//Alice` and
    // `//Alice//stash`.
    let ed = |s: &str| {
        let seed = SecretUri::parse(s).unwrap().ed25519(None).unwrap();
        hex::encode(crate::crypto::ed25519::public_from_seed(&seed))
    };
    assert_eq!(
        ed("//Alice"),
        "88dc3417d5058ec4b4503e0c12ea1a0a89be200fe98922423d4334014fa6b0ee"
    );
    assert_eq!(
        ed("//Alice//stash"),
        "451781cd0c5504504f69ceec484cc66e4c22a2b6a9d20fb1a426d91ad074a2a8"
    );
    assert_eq!(
        SecretUri::parse("//Alice/soft")
            .unwrap()
            .ed25519(None)
            .err(),
        Some(crate::Error::HardenedFromPublic)
    );
}

// sp-core ed25519.rs and ecdsa.rs tests (`seed_and_derive_should_work`,
// `test_vector_should_work`), commit c1fffe5c5d4e81bd0611a2ef428f6a09f18b24e2.
#[test]
fn ed25519_and_ecdsa_vectors() {
    let seed = h32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    assert_eq!(
        hex::encode(*ed25519_derive_hard(&seed, &[0u8; 32])),
        "ede3354e133f9c8e337ddd6ee5415ed4b4ffe5fc7d21e933f4930a3730e5b21c"
    );
    assert_eq!(
        hex::encode(*ecdsa_derive_hard(&seed, &[0u8; 32])),
        "b8eefc4937200a8382d00050e050ced2d4ab72cc2ef1b061477afb51564fdd61"
    );
    let ed = Signer::Ed25519(&seed);
    assert_eq!(
        hex::encode(ed.account().0),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    assert_eq!(
        ed.sign(b""),
        MultiSignature::Ed25519(h64(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ))
    );

    let ec = crate::crypto::secp256k1::SecpPrivateKey::from_bytes(&seed).unwrap();
    assert_eq!(
        hex::encode(&ec.public_key().serialize_uncompressed()[1..]),
        "8db55b05db86c0b1786ca49f095d76344c9e6056b2f02701a7e7f3c20aabfd913ebbe148dd17c56551a52952371071a6c604b3f3abe8f2c8fa742158ea6dd7d4"
    );
    let signer = Signer::Ecdsa(&ec);
    let sig = signer.sign(b"");
    let MultiSignature::Ecdsa(raw) = sig else {
        panic!()
    };
    assert_eq!(
        hex::encode(raw),
        "3dde91174bd9359027be59a428b8146513df80a2a3c7eda2194f64de04a69ab97b753169e94db6ffd50921a2668a48b94ca11e3d32c1ff19cfe88890aa7e8f3c00"
    );
    assert!(sig.verify(b"", &signer.account()));
    assert!(!sig.verify(b"x", &signer.account()));
}

// One- and two-byte prefixes of the subkey README key, from
// py-scalecodec 1.3.0 (`scalecodec.utils.ss58.ss58_encode`).
#[test]
fn ss58_two_byte_prefixes() {
    let acct = AccountId32(h32(
        "fec70cfbf1977c6965b5af10a4534a6a35d548eb14580594d0bc543286892515",
    ));
    for (prefix, addr) in [
        (63u16, "7PMcaWCWa9zfyB1ZC7gvxUsEjpnvGwdMAekUSQn7VBTDXvUu"),
        (64, "cEbLG45fCNJiNndhqWJvsXziABeSXqmUGSbXAeUQPwLgmYS6d"),
        (255, "yGJVZmS9eNmq9zAvTAUdDPVeaX2Uzk4UnGKU9FbvssqFKmwBh"),
        (1284, "VdwHamQG1UYcypXFp2XCnR8oXdp2rMviB3SyeEF2jG7LnFNZZ"),
        (16383, "yNb683wG3b6vwpsQgE23iBGQMEbVXCc9a9aNR1fSr3hi3WNjg"),
    ] {
        assert_eq!(acct.to_ss58(prefix).unwrap().to_string(), addr);
        assert_eq!(ss58::decode(addr).unwrap(), (prefix, acct));
    }
}

// Fetched 2026-12-13 from the archive node https://rpc.polkadot.io
// (`chain_getBlock`, `chain_getBlockHash`, `state_getRuntimeVersion`): the
// Polkadot relay chain before the Asset Hub migration, spec version
// 1007001, transaction version 26. Extrinsic 2 of blocks 28299912,
// 28299961, 28299972, 28299975 and 28299926; the checkpoints are the
// hashes of their era birth blocks 28299908, 28299953, 28299969, 28299963
// and 28299921, the extrinsic hashes are Python's `hashlib.blake2b`. The
// first two enable `CheckMetadataHash`: the RFC-78 metadata hash of that
// runtime (DOT, 10 decimals, prefix 0) is the digest
// `@polkadot-api/merkleize-metadata` 1.3.3 computes from its V15 metadata
// (`Metadata_metadata_at_version(15)` at block 28299912).
const RELAY_METADATA_HASH: &str =
    "454cd6e6f0c1188489bd634c92b1691287594d8aee088b899fd4c7690bb5025c";

const RELAY: &[MainnetTx] = &[
    // sr25519, Balances.transfer_allow_death, metadata hash enabled
    MainnetTx {
        hex: "490284004a3918e04dff371089865e660662b3df27922b660787dee1c9243d624dc72c3f014873cb6f6f47c80afc0521bba9c2596d83840236f51d799582288dba161f0523d4e692c2a87d777186afd4cf27701b8fd7a5bd4ebb82b8c26f1f2437917c0f8645003d0300010500005ca1cafa4e25d07ed22523c75548d45ee6bec48e46204613cad80f8568b9904d0700e40b5402",
        hash: "6959f8f1bf281ca737fcd8fde71d0891d77af2512e7e36af0750a032c09ff2d3",
        checkpoint: "946f39e63f2e38e8bbe627dbccd526edfd5faecd512f2baa3b1c508ff013b49d",
        call: || {
            balances_transfer(
                POLKADOT_TRANSFER_ALLOW_DEATH,
                &ss58_dest("136TU95QHGUrt2vHk3veRQafpGzFVNV4TEt6wxjvFFDcvN5M"),
                10000000000,
            )
        },
    },
    // ed25519, Balances.transfer_keep_alive, metadata hash enabled
    MainnetTx {
        hex: "4902840090813837fba515d419f7faec0c7f11be0ee125d264dfc2db6326fd845ffbb73000ba1feefbfcadea4cae8355bf5ab64c643e8279e59f00e39f53694e9f231b31b64006dab07e3c7995f79f3662d3b6a531f175b66ffe6d227c8eb0ad71ada0e70c1503540001050300d301a82c443b1f270499eaebcba1f4d8d774f1c8b168d24a08b8cfcf0de8ea5a0b00c0bcf7e90a",
        hash: "dcaa53aa1f834f6e515ec56206aa53833e1eb86e97262e55a60bdae915bff631",
        checkpoint: "f253733ba5e805774a7981f289552655edd5fb3d8d31cd91afe7de1349e6ad84",
        call: || {
            balances_transfer(
                POLKADOT_TRANSFER_KEEP_ALIVE,
                &ss58_dest("15mfbZYo76vmNKUf2j9j3TgpBnhzwgX6KxxxTruKhJmHW8U1"),
                12000000000000,
            )
        },
    },
    // sr25519, Balances.transfer_keep_alive
    MainnetTx {
        hex: "31028400604a37b297a4d87eea27d04959dc0748ed8cd0e952627bd14e28571688856b67012446c06776f0d9abeab92d38e3b0e1cb3a21b8e1318db7e0a7742403d885ab08f956338ac2ce745c186600f475339d594159a24db7d9c83f07f6661237d4a18a1500000000050300df327da5fb6e78133dcb99a95405be0fb8253d68aaf69a89509f3d2a6920923a04",
        hash: "0f7d22cd0d42e47c8df70481c4627361cd47d2ad3fc671ba5bf4d85f09eabdc4",
        checkpoint: "93925ae5366ef9ef4c1d54db7e79bbab356c5f2d30eb72d9e81aed3f6fc8aa4f",
        call: || {
            balances_transfer(
                POLKADOT_TRANSFER_KEEP_ALIVE,
                &ss58_dest("163egH5dubAAwbYQQ6wH3jhe8J5YV3wAiEExAvu67BAXmxyx"),
                1,
            )
        },
    },
    // ECDSA, Balances.transfer_allow_death
    MainnetTx {
        hex: "590284008029cbd104203d8325d73fd8f00b067c512605419ca48e21047c5ea76e0a6f1902ecff2fcfbfcff9942db97a4539a8c17f94a90a5408f5df05a8a0d195c3ebde975b441a1c9f1eb39b07f6b5e857884aad0a2173c3d2bdf3d1847926d3dc5b681b01b80bea7501000000050000f2e6afc3613bd64653e53d12ebd904e69a7e44ef1a8befb5a02bd89e2932e9740b0006970e2b01",
        hash: "9581c1955c8bc76cc2cadb1e1672c14ca2340a872757aeb8deff87ad310ef255",
        checkpoint: "ef95b9d0d8f9d316b54e5fcd09d7c423924577837fbb4768b8ab271aa2341e90",
        call: || {
            balances_transfer(
                POLKADOT_TRANSFER_ALLOW_DEATH,
                &ss58_dest("16VV7kKTqJcw4y8rZBnz97tszDWxpNe4m7ZPD8DbGtmXAvgP"),
                1284440000000,
            )
        },
    },
    // ed25519, Balances.transfer_allow_death with a tip of 50000000
    MainnetTx {
        hex: "59028400bd5189b0864edc6b09dadf96d19d7b0e1aa7991690943b610ed88075ec352ddb00536df8b066054cdfd8c0df7445650f40c1b6fe16ebe71d3c65716a860763e9fda6602d1030928c43d811c0224b47ec88db36d6619e894184889085041a2f19061929391e02c2eb0b000500003499d6fbebb2405b4b0c5651850dbfd7c005c8b4b5e37c0563caa2f8b4cca6bc0b0094a5099c02",
        hash: "d610140523916dafe88ae487be86f429827ef80a1f95f4773cedbc9038103b81",
        checkpoint: "159850c3a9b146405dc15bc259ebb5082ac2c6060c251929a67e609999aa69d1",
        call: || {
            balances_transfer(
                POLKADOT_TRANSFER_ALLOW_DEATH,
                &ss58_dest("12ByC23YDTxxepAgxA5K38N9wxGkQDeUZAj3fz7MSYqTS4Wx"),
                2869200000000,
            )
        },
    },
];

#[test]
fn mainnet_polkadot_relay_extrinsics() {
    for (i, tx) in RELAY.iter().enumerate() {
        let bytes = hex::decode(tx.hex).unwrap();
        let ext = SignedExtrinsic::decode(&bytes, PaymentKind::Native).unwrap();
        assert_eq!(ext.call, (tx.call)().as_bytes(), "call {i}");
        let mut buf = [0u8; 256];
        let n = ext.encode_to_slice(&mut buf).unwrap();
        assert_eq!(buf[..n], bytes[..], "re-encoding {i}");
        assert_eq!(hex::encode(ext.hash()), tx.hash, "hash {i}");
        assert_eq!(ext.extra.payment, Payment::Native);
        assert_eq!(ext.extra.metadata_hash, i < 2);
        let add = Additional::new(1007001, 26, POLKADOT_GENESIS, h32(tx.checkpoint))
            .with_metadata_hash(h32(RELAY_METADATA_HASH));
        assert!(ext.verify(&add), "signature {i}");
        if i < 2 {
            let other = Additional::new(1007001, 26, POLKADOT_GENESIS, h32(tx.checkpoint))
                .with_metadata_hash([0; 32]);
            assert!(!ext.verify(&other));
        }
    }
}

// Fetched 2026-12-13 from the archive node https://kusama-rpc.polkadot.io
// (`chain_getBlock`, `chain_getBlockHash`, `state_getRuntimeVersion`,
// `state_call` of `Metadata_metadata_at_version(15)`): the Kusama relay
// chain before its Asset Hub migration, spec version 1007001, transaction
// version 26. Extrinsic 2 of blocks 30000109, 30000135, 30000148, 30000785 and 30000611; the checkpoints are the
// hashes of their era birth blocks 30000104, 30000131, 30000143, 30000780 and 30000607, the extrinsic
// hashes are Python's `hashlib.blake2b`, the destinations and values are
// decoded by hand (SCALE, SS58 prefix 2). The V15 metadata at block
// 30000109 has `Balances` at index 4, with `transfer_allow_death` call 0
// and `transfer_keep_alive` call 3, and the extensions of the relay chain
// layout (`ChargeTransactionPayment`, `CheckMetadataHash`); the first
// transaction enables `CheckMetadataHash`, and the RFC-78 metadata hash of
// that runtime (KSM, 12 decimals, prefix 2) is the digest
// `@polkadot-api/merkleize-metadata` 1.3.3 computes from that metadata.
const KUSAMA_METADATA_HASH: &str =
    "0c02b8bf31bca828a4f4c2354c48c721d19307e6437e78f0a41aa10f7dc65ef4";

const KUSAMA: &[MainnetTx] = &[
    // sr25519, Balances.transfer_allow_death, metadata hash enabled
    MainnetTx {
        hex: "4d02840082932e5e54cf1f8a285afc687a8f5eb4a759180b6f8c4f643bb71166d0becf38019805499fa5fe9d33b01cdf577fb5eb1b03ef555a0d7c5efd300186ad2652c05b162ba7336fb6c6ad5f1c83dcbd7f2fafd507d2821899b4bcb819afe5883073808502b5050001040000eec4ffd1454cc6d0a90bf92a29b16a05852e73d6e7e747681bee2538be1cf9740b00f04d0abf2a",
        hash: "3facd4603820e0b137bfbbc308d2a8a3886ca29a2a4921c7683e4d1c12d3fffe",
        checkpoint: "b242fc79494bb55f5743d44f3eb1309b7e52184b36646bc1b142beda75f9fc98",
        call: || {
            balances_transfer(
                KUSAMA_TRANSFER_ALLOW_DEATH,
                &ss58_dest("HyPSCo3iEkLBiwBAGvD1J7vCkyN3StGvGG6w2TZRFeUNYfB"),
                47000000000000,
            )
        },
    },
    // sr25519, Balances.transfer_keep_alive
    MainnetTx {
        hex: "4d028400eec4ffd1454cc6d0a90bf92a29b16a05852e73d6e7e747681bee2538be1cf9740196ce8bbd6962fcdffa5e891d788d8e3577a3ac133b65f73649b104ae1bb45866985aaa1760408ba7a58de900b42fdba898b274c56d4938581423fcae7c32bc833500610100000403004e6d5dcc916c3e66e26f720f3042e3b9f0aab417210077c005c05f56532494540b204c0feabe2a",
        hash: "42679b04d847ca79e87725830f119bf187c5ab1774db2db77bd6792ef35cea78",
        checkpoint: "8d4727c396e8b6a9a44fd3de1bd461bf631070a0e338f4e5a8d0038c8ec4048d",
        call: || {
            balances_transfer(
                KUSAMA_TRANSFER_KEEP_ALIVE,
                &ss58_dest("EM9jxKiiB4vU1C66Wg7MzFxNXJmY4mPgpPVafK1Kjw8FHyj"),
                46999459023904,
            )
        },
    },
    // ed25519, Balances.transfer_allow_death
    MainnetTx {
        hex: "5502840068e8ca19a25c1aee85d10ef31f6426d23b2fc84b9953aa2056029fade59450d6005fd6dbf602291b1c0e0c879a572d52b50afade4cc2b6c337faef86ef50a9e3740bbecb4c7416540fe4af8607dd39f572ea1505bd2aa052401d4fd9903575ed03f500b28906000000040000388e1333dfa8acad5259ffd22e64827142f7adc41beeb80032c009a9e98166d30b0060defb7405",
        hash: "7eb1ef7d0c98742402cd9a38b77e1177de9538ab0c5aca1b6793fb284004876b",
        checkpoint: "bb7f7e96a80842cdb3cd8ac19536882d03b6649e7fff0ea5a1b3034faa4a46dc",
        call: || {
            balances_transfer(
                KUSAMA_TRANSFER_ALLOW_DEATH,
                &ss58_dest("DrUQQjNDvTwKcWroz64RAzrtdP6GCJVwEms7QogAXdxa7mh"),
                6000000000000,
            )
        },
    },
    // ed25519, Balances.transfer_keep_alive
    MainnetTx {
        hex: "4d0284004290ed25253732b96cde999bb370f301fd35abfa3810824bf9fc529517d7b1480060b098d0f97b68f1b36b97359401798b1f3949fa948881d95c23c23b97d2651104798f8df2ec364414e9f4ce01a0251afcd482b93e91904533bc77d3a355a60fc8089000000403004991316faad891c459a27e39ce028d901c4fb9f131fc4a4b72f4f44691ed53690fe84ba1466ae304",
        hash: "954eb7d86493a8ca452a527760d3827bd074be4ed5065bc449f436b5272299b1",
        checkpoint: "7533351919608ce791838e2dc0289a5c130a49330d794330d9bdbe45b420bee6",
        call: || {
            balances_transfer(
                KUSAMA_TRANSFER_KEEP_ALIVE,
                &ss58_dest("EEn9M8ZQehVbioeDNFhgjvVMtf2qJAkoxbn3PXzWYK9oBtM"),
                1375945497857000,
            )
        },
    },
    // sr25519, Balances.transfer_allow_death
    MainnetTx {
        hex: "490284007c75bbbd3a50867a79dd92b707228de8883fca27e6062941e1dac256f6cf5358012eaa1360c63fde525e5d6c6ff37833036b65642d7a8a66be22f6616b63687f5d7a5b9c18897259276100e12e96e0e8634967107b48acc75bed5657e4b7ca0483f501e90500000400002e4c8ff50c1eb931511a7decbd8502f57b023d41384aa77ca0b1dd087b3880a807b0d4ac8a0c",
        hash: "0fe6c24488e530450fe1ba145504e882aac3fdce7f437a62cd0e202f8a1ba016",
        checkpoint: "575b3770dd9b67ce15bac4a118a39f759cb5991c9d903ad8d1b349d3ae772ff8",
        call: || {
            balances_transfer(
                KUSAMA_TRANSFER_ALLOW_DEATH,
                &ss58_dest("Dd2TsyVtMjx3zGV7A4JLLkd6pzaRUwGhuRMc5XtGjEthzsy"),
                53866190000,
            )
        },
    },
];

#[test]
fn mainnet_kusama_relay_extrinsics() {
    assert_eq!(KUSAMA_TRANSFER_ALLOW_DEATH, CallIndex::new(4, 0));
    assert_eq!(KUSAMA_TRANSFER_KEEP_ALIVE, CallIndex::new(4, 3));
    for (i, tx) in KUSAMA.iter().enumerate() {
        let bytes = hex::decode(tx.hex).unwrap();
        let ext = SignedExtrinsic::decode(&bytes, PaymentKind::Native).unwrap();
        assert_eq!(ext.call, (tx.call)().as_bytes(), "call {i}");
        let mut buf = [0u8; 256];
        let n = ext.encode_to_slice(&mut buf).unwrap();
        assert_eq!(buf[..n], bytes[..], "re-encoding {i}");
        #[cfg(feature = "alloc")]
        assert_eq!(ext.encode(), bytes);
        assert_eq!(hex::encode(ext.hash()), tx.hash, "hash {i}");
        assert_eq!(ext.extra.payment, Payment::Native);
        assert_eq!(ext.extra.tip, 0);
        assert_eq!(ext.extra.metadata_hash, i == 0);
        let add = Additional::new(1007001, 26, KUSAMA_GENESIS, h32(tx.checkpoint))
            .with_metadata_hash(h32(KUSAMA_METADATA_HASH));
        assert!(ext.verify(&add), "signature {i}");
        // not on Polkadot, nor at another transaction version
        let polkadot = Additional::new(1007001, 26, POLKADOT_GENESIS, h32(tx.checkpoint))
            .with_metadata_hash(h32(KUSAMA_METADATA_HASH));
        assert!(!ext.verify(&polkadot));
        let wrong = Additional::new(1007001, 25, KUSAMA_GENESIS, h32(tx.checkpoint))
            .with_metadata_hash(h32(KUSAMA_METADATA_HASH));
        assert!(!ext.verify(&wrong));
    }
    let bytes = hex::decode(KUSAMA[0].hex).unwrap();
    let first = SignedExtrinsic::decode(&bytes, PaymentKind::Native).unwrap();
    let other = Additional::new(1007001, 26, KUSAMA_GENESIS, h32(KUSAMA[0].checkpoint))
        .with_metadata_hash(h32(RELAY_METADATA_HASH));
    assert!(!first.verify(&other));
}

// Fetched 2026-12-13 from https://kusama-asset-hub-rpc.polkadot.io
// (`chain_getBlock`, `chain_getBlockHash`, `state_getRuntimeVersion`,
// `state_call` of `Metadata_metadata_at_version(15)`): Kusama Asset Hub
// (`statemine`) at spec version 2007001, transaction version 15, the
// current runtime. Extrinsic 2 of blocks 24966315, 24966637, 24967199, 24967223 and 24972353; the checkpoints are the
// hashes of their era birth blocks 24966296, 24966623, 24967197, 24967205 and 24972334, the extrinsic hashes are
// Python's `hashlib.blake2b`, the destinations and values are decoded by
// hand (SCALE, SS58 prefix 2). The V15 metadata at block 24972353 has
// `Balances` at index 10 (`transfer_allow_death` 0, `transfer_keep_alive`
// 3), as on Polkadot Asset Hub, and the extensions `AuthorizeCall`,
// `CheckNonZeroSender`, `CheckSpecVersion`, `CheckTxVersion`,
// `CheckGenesis`, `CheckMortality`, `CheckNonce`, `CheckWeight`,
// `ChargeAssetTxPayment`, `PrevalidateAttests`, `CheckMetadataHash`,
// `EthSetOrigin` and `StorageWeightReclaim`, of which only mortality,
// nonce, the asset payment and the metadata-hash mode are encoded, and
// only spec and transaction version, genesis, checkpoint and metadata
// hash are signed. None of these transactions enables the metadata hash.
const KUSAMA_ASSET_HUB: &[MainnetTx] = &[
    // ed25519, Balances.transfer_allow_death with a tip of 1000000000, era (1024, 152)
    MainnetTx {
        hex: "5d0284004db736d9a81526c8a0e256de8a6b5ba9b0a01f9e9ddda4e01d14e31aee8c520a00a2c3987c915ab62b21303b17d979cb00a524899783cfdecc997231055403e77f24b1b90ddbbc007ec5d241a7fc915dcdb75bb26f76c9a0b8f6a671bb88d19f0989097d4a02286bee00000a00005b71d804ed379bd7ceb2ccc1da3ad5e31b946dc470b73c0589feb796a1eaa1000ba0f05f35e445",
        hash: "f3234f0c047416a774ad5c7fdef0ade408d6061233b54ed5d5e85711ac1d9fd0",
        checkpoint: "f790a14e013d4a6e01f3ae7f6330423078eb56f5f4ff5f37e1cee5b3277ac37c",
        call: || {
            balances_transfer(
                ASSET_HUB_TRANSFER_ALLOW_DEATH,
                &ss58_dest("EeDhCnEPX8eitysY6ApQXxMeiZSYMcst3YixR4nzMuARyVy"),
                76846450340000,
            )
        },
    },
    // ed25519, Balances.transfer_keep_alive, era (1024, 479)
    MainnetTx {
        hex: "5102840035bc8ed9a9d3382ad1f7ea7371977546de0b4148c282c8d669924e1420d8e85700488de60c937dcf8eb516eac6c0757f175a496a8aaac6edc85487e3195536463694783f4c3bee44d904c7cee211a487cdcef13a7c2b7a176cc34fc8e48e33bd04f91d35350000000a0300b50f2ff555981936113a452f489286f4eeb4cbf25f24ab0ca7002672971e2f3a0b8080fc3f8b1e",
        hash: "6e786d640cf5f0d2fa186d573efde40b301660dff2279ba15a40c803e88b718e",
        checkpoint: "f44d62891787a1480051bd2ff55eee50c591aebe96db179e0ccc854227bdbcfb",
        call: || {
            balances_transfer(
                ASSET_HUB_TRANSFER_KEEP_ALIVE,
                &ss58_dest("GfihMGsSJLjTowthAWHxiqJ8iVWxRvhCJ4nUXh7ByfBCw8t"),
                33583422800000,
            )
        },
    },
    // sr25519, Balances.transfer_allow_death, era (32, 29)
    MainnetTx {
        hex: "51028400e86a0bb86e84afdb1729b19fa4fe3bc22f5f9ad97fb538bac551bbe3f1373b70014083f46057f9d77e25feba39fdacfec519fe65fcc31314e0efc363951d31f61199755618793db72944b44bacc895e21538fe84e183b6c5a0a9c2a8400d4bb58ad40159020000000a00003ca65179050228ad68ac64bb834e5b472f94345efefcb014fb56c021bccd9a450be500c218301b",
        hash: "14e154c9190aa5ffd57144788161ddb4ad805cd9c888b703d25236582a4a2a95",
        checkpoint: "04f604bf919b41d6a486f7a6267190325d27c1356f08ba222837801e59b6febd",
        call: || {
            balances_transfer(
                ASSET_HUB_TRANSFER_ALLOW_DEATH,
                &ss58_dest("DwqoDkDMwntwnM6GVZr77FXj5KLnbkibBpiNwQhSgdF2Ujj"),
                29893387747557,
            )
        },
    },
    // sr25519, Balances.transfer_allow_death, era (64, 37)
    MainnetTx {
        hex: "510284003ca65179050228ad68ac64bb834e5b472f94345efefcb014fb56c021bccd9a4501928e9346187c43c997da5c1a9c352874d11bd8a15362abf260e5be7b5d8a191f35f1059cb6b206d04e51fd74a9caa18e849728015ab05d3393cbbb9a52590281550271180000000a0000a7208d10c6622f3f7eca1551de8355fde9de577dbb308d38994ace561738a51f0b3fb69614301b",
        hash: "146c9b4d1a9b5ec6b030e008e16dddc201860117f5dd2237aca86a0253dfeb91",
        checkpoint: "8740af1cec6aaf664983c423559cadb75556c7992e27eda93ee5b581df934a1e",
        call: || {
            balances_transfer(
                ASSET_HUB_TRANSFER_ALLOW_DEATH,
                &ss58_dest("GMTBdw2dAoN7yR1TwiLSgZXwMfqKphpSj3DRME6AX4dJEPu"),
                29893317801535,
            )
        },
    },
    // ed25519, Balances.transfer_allow_death with a tip of 1000000000, era (1024, 46)
    MainnetTx {
        hex: "59028400f2ef5493678c2fe4b3f6f0e41f6a8ee2a38ba13a11d4bc821f6ae35538f4fa96006d034cae06313f92fc849fd6042febc2925ac4a1e97006c5082daf246705178191751de68622633ef95a4c297711a0781c8786e2976dfdb2e1556ab7580f4c04e9020802286bee00000a0000abbba6ae0bfdd63ef37f0bed75417dd79cfc0f59b97440558e0cf5f3c6977f110b290ea0ae2302",
        hash: "37762333b9543a6c28b8a8c610c083dc613a8fa2e0dec0bb4d7e65e0594df219",
        checkpoint: "9c3b74df35bb8395a2f34cb8d877af8ab75bf7417d160e1d6b955ee08768cd9a",
        call: || {
            balances_transfer(
                ASSET_HUB_TRANSFER_ALLOW_DEATH,
                &ss58_dest("GTVT4MHLJRJwHtMX3nquS56EJwYWLshjgqrNJqZXNZVTThq"),
                2352276835881,
            )
        },
    },
];

#[test]
fn mainnet_kusama_asset_hub_extrinsics() {
    for (i, tx) in KUSAMA_ASSET_HUB.iter().enumerate() {
        let bytes = hex::decode(tx.hex).unwrap();
        let ext = SignedExtrinsic::decode(&bytes, PaymentKind::Asset).unwrap();
        assert_eq!(ext.call, (tx.call)().as_bytes(), "call {i}");
        let mut buf = [0u8; 256];
        let n = ext.encode_to_slice(&mut buf).unwrap();
        assert_eq!(buf[..n], bytes[..], "re-encoding {i}");
        #[cfg(feature = "alloc")]
        assert_eq!(ext.encode(), bytes);
        assert_eq!(hex::encode(ext.hash()), tx.hash, "hash {i}");
        assert_eq!(ext.extra.payment, Payment::Asset(None));
        assert!(!ext.extra.metadata_hash);
        let add = Additional::new(2007001, 15, KUSAMA_ASSET_HUB_GENESIS, h32(tx.checkpoint));
        assert!(ext.verify(&add), "signature {i}");
        // not on Polkadot Asset Hub, nor at another transaction version
        let polkadot = Additional::new(2007001, 15, POLKADOT_ASSET_HUB_GENESIS, h32(tx.checkpoint));
        assert!(!ext.verify(&polkadot));
        let wrong = Additional::new(2007001, 14, KUSAMA_ASSET_HUB_GENESIS, h32(tx.checkpoint));
        assert!(!ext.verify(&wrong));
    }
}

// Polkadot Asset Hub block 24318384, extrinsic 2 (fetched as
// `mainnet_asset_hub_extrinsics`): an ed25519 `Assets.transfer` of USDT
// paying its fee in USDT through `ChargeAssetTxPayment`; its era birth
// block is 24318366.
#[test]
fn mainnet_asset_hub_fee_in_usdt() {
    let bytes = hex::decode("65028400aa662ef017f115c4620b51fe96a4f3c0912259369c58b00774f7ab68e640bed2000c9bc937b424ac014c8ee1c84f3f9d3dfc72f1307528e75a92623e4d980d74bb2c776ac203861f2e48fcda1b95fc385a34a85bd3ef7a9e22c4787cd960b08404e5010000010002043205011f003208011f00bf51bb722622b9be94d03ec0670b0a118203579153a06b8d6d17f8ebbb3575fea2783214").unwrap();
    let ext = SignedExtrinsic::decode(&bytes, PaymentKind::Asset).unwrap();
    let usdt = FeeAsset::asset_hub_asset(USDT_ASSET_ID);
    assert_eq!(ext.extra.payment, Payment::Asset(Some(usdt)));
    assert_eq!(
        ext.call,
        assets_transfer(
            ASSET_HUB_ASSETS_TRANSFER,
            USDT_ASSET_ID,
            &ss58_dest("15KrRgSPPo5ta7pmDfXihfdpfFRkQ2dMKS5AfjhAYGUiMNqE"),
            84713000,
        )
        .as_bytes()
    );
    let mut buf = [0u8; 256];
    let n = ext.encode_to_slice(&mut buf).unwrap();
    assert_eq!(buf[..n], bytes[..]);
    assert_eq!(
        hex::encode(ext.hash()),
        "3f327d54a2cb425eaea1848224527edda952c8378c2e57eb24d832f0ffa6991e"
    );
    let add = Additional::new(
        2007001,
        15,
        POLKADOT_ASSET_HUB_GENESIS,
        h32("32dd421336424a885ba7780b29e290434f304ccbbcb175d1fb471798928bb36e"),
    );
    assert!(ext.verify(&add));
    // the same transaction rebuilt from its parts signs the same payload
    let extra = Extra::new(ext.extra.era, ext.extra.nonce, Payment::Asset(Some(usdt)));
    let rebuilt = SignedExtrinsic { extra, ..ext };
    assert_eq!(rebuilt, ext);
}

// Polkadot Asset Hub block 24319119, extrinsic 2 (fetched as
// `mainnet_asset_hub_extrinsics`, era birth block 24319096): an ed25519
// `Balances.transfer_allow_death` with `CheckMetadataHash` enabled. The
// metadata hash is the digest `@polkadot-api/merkleize-metadata` 1.3.3
// computes from the V15 metadata at that block (`statemint` 2007001, DOT,
// 10 decimals, prefix 0); the extrinsic hash is Python's `hashlib.blake2b`.
#[test]
fn mainnet_asset_hub_metadata_hash() {
    let bytes = hex::decode("4d028400b9685ae47cd9d06721273a54db4ab3c0175964c2a5f1e24e9dea6f165d6fbd8a00ebafae679160be807ec03ad1b41130ce7c3915c0575a3e19be829221f6f6854329fe126d85c0c8ea1d96e542c3bef30fcb63a8c189c47dd30c80ad5276df6904870771010000010a00003332c81e3926c060116ee69b8a453b1fe9de396cd7f8a874e580afeeb08247310700ac23fc06").unwrap();
    let ext = SignedExtrinsic::decode(&bytes, PaymentKind::Asset).unwrap();
    assert!(ext.extra.metadata_hash);
    assert_eq!(ext.extra.payment, Payment::Asset(None));
    assert_eq!(
        ext.call,
        balances_transfer(
            ASSET_HUB_TRANSFER_ALLOW_DEATH,
            &ss58_dest("12A8XbJhticHqoDicB5Bsoufj3igXwh1ZmKCiEqZHSNp7weU"),
            30000000000,
        )
        .as_bytes()
    );
    assert_eq!(
        hex::encode(ext.hash()),
        "969ed5252b930db630f14484210196182a489a43583d940b98dd1babec8bd05a"
    );
    let checkpoint = h32("fba7c9cc3e7dde0d0af05c429f566f881a41e1607858563d3ab25f4862db7b21");
    let add = Additional::new(2007001, 15, POLKADOT_ASSET_HUB_GENESIS, checkpoint)
        .with_metadata_hash(h32(
            "647a184c78d6e3572f42418c46d7b901c37c1980a22fbbf2d383b5556a00a44d",
        ));
    assert!(ext.verify(&add));
    assert!(!ext.verify(&Additional::new(
        2007001,
        15,
        POLKADOT_ASSET_HUB_GENESIS,
        checkpoint
    )));
}

// Extrinsic format 5 and `MultiAddress::Raw`. The expected encodings were
// produced offline by sp-runtime 50.0.0 (crates.io; its
// `generic/unchecked_extrinsic.rs` matches polkadot-sdk commit
// c1fffe5c5d4e81bd0611a2ef428f6a09f18b24e2) for
// `UncheckedExtrinsic<MultiAddress<AccountId32, u32>, _, MultiSignature, _>`
// with an extension encoding mortality, compact nonce, compact tip and the
// metadata-hash mode: `new_bare`, `new_bare_legacy` and `new_transaction`,
// as that file's tests (`unsigned_codec_should_work`,
// `transaction_codec_should_work`, `legacy_unsigned_encode_decode`) build
// them.

/// `Balances.transfer_keep_alive` of 12345 planck to //Bob.
const V5_CALL: &str = "0503008eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48e5c0";

#[test]
fn bare_extrinsics_v4_and_v5() {
    let call = hex::decode(V5_CALL).unwrap();
    for (version, enc) in [
        (
            BARE_V5,
            "98050503008eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48e5c0",
        ),
        (
            BARE_V4,
            "98040503008eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48e5c0",
        ),
    ] {
        let enc = hex::decode(enc).unwrap();
        let bare = if version == BARE_V5 {
            BareExtrinsic::new(&call)
        } else {
            BareExtrinsic::new_v4(&call)
        };
        let mut buf = [0u8; 64];
        let n = bare.encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], &enc[..]);
        assert_eq!(bare.encoded_len(), n);
        assert_eq!(bare.hash(), extrinsic_hash(&enc));
        assert_eq!(BareExtrinsic::decode(&enc).unwrap(), bare);
        assert_eq!(
            Extrinsic::decode(&enc, PaymentKind::Native).unwrap(),
            Extrinsic::Bare(bare)
        );
        assert_eq!(
            SignedExtrinsic::decode(&enc, PaymentKind::Native).unwrap_err(),
            crate::Error::UnsupportedTxType
        );
        #[cfg(feature = "alloc")]
        assert_eq!(Extrinsic::from(bare).encode(), enc);
    }
}

#[test]
fn general_extrinsics_v5() {
    let call = hex::decode(V5_CALL).unwrap();
    for (extra, enc) in [
        (
            Extra::new(Era::mortal(64, 24_000_000), 7, Payment::Native),
            "b0450005001c00000503008eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48e5c0",
        ),
        (
            Extra::new(Era::Immortal, 300, Payment::Native)
                .with_tip(1_000_000)
                .with_metadata_hash(),
            "bc450000b10402093d00010503008eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48e5c0",
        ),
    ] {
        let enc = hex::decode(enc).unwrap();
        let tx = GeneralExtrinsic::new(extra, &call);
        let mut buf = [0u8; 64];
        let n = tx.encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], &enc[..]);
        assert_eq!(tx.encoded_len(), n);
        assert_eq!(tx.hash(), extrinsic_hash(&enc));
        assert_eq!(
            GeneralExtrinsic::decode(&enc, PaymentKind::Native).unwrap(),
            tx
        );
        let any = Extrinsic::decode(&enc, PaymentKind::Native).unwrap();
        assert_eq!(any, Extrinsic::General(tx));
        assert_eq!(any.call(), &call[..]);
        assert_eq!(any.hash(), tx.hash());
        #[cfg(feature = "alloc")]
        assert_eq!(tx.encode(), enc);
    }
}

/// What sp-runtime 50.0.0 refuses to decode: a general transaction of
/// extension version 1 (the default pipeline knows only version 0), a
/// signed extrinsic of format 5, a general one of format 4, and bare
/// extrinsics of formats 6 and 3. And its `invalid_length_prefix_is_detected`.
#[test]
fn extrinsic_preamble_errors() {
    use crate::Error;
    let general = hex::decode(
        "b0450005001c00000503008eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48e5c0",
    )
    .unwrap();
    let bare = hex::decode(
        "98050503008eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48e5c0",
    )
    .unwrap();
    for (base, at, byte) in [
        (&general, 2, 1u8),
        (&general, 1, 0x85),
        (&general, 1, 0x44),
        (&bare, 1, 0x06),
        (&bare, 1, 0x03),
    ] {
        let mut bad = base.clone();
        bad[at] = byte;
        assert_eq!(
            Extrinsic::decode(&bad, PaymentKind::Native).unwrap_err(),
            Error::UnsupportedTxType
        );
    }
    let mut long = bare.clone();
    long[0] += 10 << 2;
    assert_eq!(
        Extrinsic::decode(&long, PaymentKind::Native).unwrap_err(),
        Error::UnexpectedEof
    );
    // a general transaction with an asset-payment layout decodes there
    let mut buf = [0u8; 64];
    let call = hex::decode(V5_CALL).unwrap();
    let tx = GeneralExtrinsic::new(Extra::new(Era::Immortal, 1, Payment::Asset(None)), &call);
    let n = tx.encode_to_slice(&mut buf).unwrap();
    assert_eq!(
        GeneralExtrinsic::decode(&buf[..n], PaymentKind::Asset).unwrap(),
        tx
    );
    assert_eq!(
        tx.encode_to_slice(&mut buf[..n - 1]).unwrap_err(),
        Error::BufferTooSmall
    );
}

#[test]
fn multi_address_raw() {
    let raw64: std::vec::Vec<u8> = (0u8..64).collect();
    for (bytes, enc) in [(&[1u8, 2, 3][..], "020c010203"), (&[][..], "0200")] {
        let a = MultiAddress::raw(bytes).unwrap();
        let enc = hex::decode(enc).unwrap();
        let mut r = Reader::new(&enc);
        assert_eq!(MultiAddress::decode(&mut r).unwrap(), a);
        assert!(r.remaining().is_empty());
        // encoded inside a call, between the call index and compact(0)
        let call = balances_transfer(POLKADOT_TRANSFER_KEEP_ALIVE, &a, 0);
        assert_eq!(&call[2..call.len() - 1], &enc[..]);
    }
    // a 64-byte raw address is valid SCALE, longer than this keeps
    let enc = hex::decode(
        "020101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    )
    .unwrap();
    assert_eq!(
        MultiAddress::decode(&mut Reader::new(&enc)).unwrap_err(),
        crate::Error::TooLarge
    );
    assert!(MultiAddress::raw(&raw64).is_none());
    // `Balances.transfer_keep_alive` of 1 planck to a 33-byte raw address
    let call = balances_transfer(
        POLKADOT_TRANSFER_KEEP_ALIVE,
        &MultiAddress::raw(&[0xaa; 33]).unwrap(),
        1,
    );
    assert_eq!(
        hex::encode(call.as_bytes()),
        "05030284aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa04"
    );
    // the longest raw address still fits both transfer calls
    let longest = MultiAddress::raw(&[0xbb; MAX_RAW_ADDRESS_LEN]).unwrap();
    let call = assets_transfer(ASSET_HUB_ASSETS_TRANSFER, u32::MAX, &longest, u128::MAX);
    assert_eq!(call.len(), 64);
    let call = balances_transfer(POLKADOT_TRANSFER_KEEP_ALIVE, &longest, u128::MAX);
    assert_eq!(call.len(), 59);
}
