//! Threshold multisig keys and signers against the cosmjs fixtures (cosmjs
//! commit `ec55c660ad18cca4dec8d7ab637cce9c6b5588f7`:
//! `packages/amino/src/testutils.ts`, `packages/amino/src/multisig.spec.ts`,
//! `packages/amino/src/addresses.spec.ts` and
//! `packages/stargate/src/multisignature.spec.ts`).

use super::multisig::bit_array;
use super::*;
use crate::crypto::secp256k1::SecpPrivateKey;

/// The 33-byte key of a cosmjs `wasmpub1addwnpep...` bech32 public key: the
/// amino prefix `eb5ae987`, the length 33, the key.
fn bech32_key(s: &str) -> [u8; 33] {
    let mut buf = [0u8; 64];
    let (_, n, _) = crate::bech32::decode_to_slice(s, &mut buf).unwrap();
    assert_eq!(&buf[..5], [0xeb, 0x5a, 0xe9, 0x87, 33]);
    assert_eq!(n, 38);
    buf[5..38].try_into().unwrap()
}

fn bech32_bytes(s: &str) -> std::vec::Vec<u8> {
    let mut buf = [0u8; 512];
    let (_, n, _) = crate::bech32::decode_to_slice(s, &mut buf).unwrap();
    buf[..n].to_vec()
}

fn pk(s: &str) -> PublicKey {
    PublicKey::Secp256k1(KeyType::Secp256k1, bech32_key(s))
}

const TEST1: &str = "wasmpub1addwnpepqwxttx8w2sfs6d8cuzqcuau84grp8xsw95qzdjkmvc44tnckskdxw3zw2km";
const TEST2: &str = "wasmpub1addwnpepq2gx7x7e29kge5a4ycunytyqr0u8ynql5h583s8r9wdads9m3v8ks6y0nhc";
const TEST3: &str = "wasmpub1addwnpepq0xfx5vavxmgdkn0p6x0l9p3udttghu3qcldd7ql08wa3xy93qq0xuzvtxc";

/// `testgroup1` to `testgroup4` and their `...PubkeyBech32`: the amino
/// encoding of each key.
#[test]
fn cosmjs_amino_encoding() {
    let (t1, t2, t3) = (pk(TEST1), pk(TEST2), pk(TEST3));
    let groups = [
        (
            2,
            std::vec![t1.clone(), t2.clone(), t3.clone()],
            "wasmpub1ytql0csgqgfzd666axrjzquvkkvwu4qnp5603cyp3emc02sxzwdqutgqym9dke3t2h83dpv6vufzd666axrjzq5sdudaj5tv3nfm2f3exgkgqxlcwfxplf0g0rqwx2um6mqthzc0dqfzd666axrjzq7vjdge6cdksmdx7r5vl72rrc6kk30ezp376mup77wamzvgtzqq7v7aysdd",
        ),
        (
            1,
            std::vec![t1.clone(), t2.clone(), t3.clone()],
            "wasmpub1ytql0csgqyfzd666axrjzquvkkvwu4qnp5603cyp3emc02sxzwdqutgqym9dke3t2h83dpv6vufzd666axrjzq5sdudaj5tv3nfm2f3exgkgqxlcwfxplf0g0rqwx2um6mqthzc0dqfzd666axrjzq7vjdge6cdksmdx7r5vl72rrc6kk30ezp376mup77wamzvgtzqq7vc4ejke",
        ),
        (
            2,
            std::vec![t1.clone(), t3.clone()],
            "wasmpub1ytql0csgqgfzd666axrjzquvkkvwu4qnp5603cyp3emc02sxzwdqutgqym9dke3t2h83dpv6vufzd666axrjzq7vjdge6cdksmdx7r5vl72rrc6kk30ezp376mup77wamzvgtzqq7vzjhugu",
        ),
        (
            2,
            std::vec![t3.clone(), t1.clone()],
            "wasmpub1ytql0csgqgfzd666axrjzq7vjdge6cdksmdx7r5vl72rrc6kk30ezp376mup77wamzvgtzqq7vfzd666axrjzquvkkvwu4qnp5603cyp3emc02sxzwdqutgqym9dke3t2h83dpv6vujvg56k",
        ),
    ];
    for (threshold, keys, bech32) in groups {
        let key = LegacyAminoPubKey::new(threshold, keys).unwrap();
        assert_eq!(key.amino_bytes().unwrap(), bech32_bytes(bech32));
        // the Any round trip
        let any = key.to_any();
        assert_eq!(any.type_url, MULTISIG_TYPE_URL);
        assert_eq!(LegacyAminoPubKey::from_any(&any).unwrap(), key);
        assert_eq!(
            PublicKey::from_any(any.clone()),
            PublicKey::Multisig(key.clone())
        );
        assert_eq!(PublicKey::Multisig(key).to_any(), any);
    }
}

/// `pubkeyToRawAddress` and `pubkeyToAddress` "works for multisig".
#[test]
fn cosmjs_address() {
    let key = LegacyAminoPubKey::new(2, std::vec![pk(TEST1), pk(TEST2), pk(TEST3)]).unwrap();
    assert_eq!(
        key.address_bytes().unwrap(),
        *b"\x08\x92\xa7\x7f\xab\x2f\xa7\xe1\x92\xc3\xb7\xb2\x74\x1e\x66\x82\xf3\xab\xb7\x2f"
    );
    assert_eq!(
        key.address("wasm").unwrap().to_string(),
        "wasm1pzf2wlat97n7rykrk7e8g8nxste6hde0r8jqsy"
    );
}

/// `createMultisigThresholdPubkey`, "works with sorting" and "throws for
/// threshold larger than number of keys".
#[test]
fn cosmjs_sorting() {
    let (t1, t2, t3) = (pk(TEST1), pk(TEST2), pk(TEST3));
    let sorted = |th, keys| LegacyAminoPubKey::sorted(th, keys).unwrap().public_keys;
    let want = std::vec![t1.clone(), t2.clone(), t3.clone()];
    assert_eq!(sorted(2, want.clone()), want);
    assert_eq!(
        sorted(2, std::vec![t3.clone(), t1.clone(), t2.clone()]),
        want
    );
    assert_eq!(
        sorted(2, std::vec![t3.clone(), t1.clone()]),
        std::vec![t1.clone(), t3.clone()]
    );
    // "works with nosort"
    assert_eq!(
        LegacyAminoPubKey::new(2, std::vec![t3.clone(), t1.clone()])
            .unwrap()
            .public_keys,
        std::vec![t3, t1]
    );
    for threshold in [0, 4, 75] {
        assert_eq!(
            LegacyAminoPubKey::new(threshold, want.clone()),
            Err(Error::KeyCount)
        );
    }
}

/// `makeCompactBitArray`: every case of the three tests.
#[test]
fn cosmjs_compact_bit_array() {
    let f = false;
    for n in 0..=10 {
        let (extra, elems) = bit_array(&std::vec![f; n]);
        assert_eq!(extra as usize, n % 8);
        assert_eq!(elems, std::vec![0u8; n.div_ceil(8)]);
    }
    let ones: [&[u8]; 11] = [
        &[],
        &[0b1000_0000],
        &[0b1100_0000],
        &[0b1110_0000],
        &[0b1111_0000],
        &[0b1111_1000],
        &[0b1111_1100],
        &[0b1111_1110],
        &[0b1111_1111],
        &[0b1111_1111, 0b1000_0000],
        &[0b1111_1111, 0b1100_0000],
    ];
    for (n, want) in ones.iter().enumerate() {
        let (extra, elems) = bit_array(&std::vec![true; n]);
        assert_eq!((extra as usize, elems.as_slice()), (n % 8, *want));
    }
    let places: [[u8; 2]; 10] = [
        [0b1000_0000, 0],
        [0b0100_0000, 0],
        [0b0010_0000, 0],
        [0b0001_0000, 0],
        [0b0000_1000, 0],
        [0b0000_0100, 0],
        [0b0000_0010, 0],
        [0b0000_0001, 0],
        [0, 0b1000_0000],
        [0, 0b0100_0000],
    ];
    for (i, want) in places.iter().enumerate() {
        let mut bits = [false; 10];
        bits[i] = true;
        assert_eq!(bit_array(&bits), (2, want.to_vec()));
    }
    // and back, through a mode info
    for n in 0..=17 {
        let bits: std::vec::Vec<bool> = (0..n).map(|i| i % 3 == 1).collect();
        let m = MultiModeInfo::new(
            bits,
            std::vec![ModeInfo::Single(SIGN_MODE_LEGACY_AMINO_JSON)],
        );
        assert_eq!(MultiModeInfo::decode(&m.encode()), Ok(m.clone()));
        assert_eq!(ModeInfo::multi(&m).to_multi(), Some(Ok(m)));
    }
    assert_eq!(ModeInfo::Single(1).to_multi(), None);
}

/// A 2-of-3 multisig built, signed by two keys and verified; one
/// signature short, a wrong key or a tampered body fail.
#[test]
fn build_sign_verify() {
    let keys: std::vec::Vec<SecpPrivateKey> = (1..=3u8)
        .map(|i| SecpPrivateKey::from_bytes(&[i; 32]).unwrap())
        .collect();
    let pubs = keys
        .iter()
        .map(|k| PublicKey::new(KeyType::Secp256k1, &k.public_key()))
        .collect();
    let multisig = LegacyAminoPubKey::sorted(2, pubs).unwrap();
    let from = multisig.address("cosmos").unwrap().to_string();
    let send = MsgSend::new(
        &from,
        "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6",
        std::vec![Coin::new(1_000, "uatom")],
    );
    let mut tx = Tx::new(
        TxBody::new(std::vec![Msg::Send(send)]).with_memo("multisig"),
        AuthInfo::new(
            std::vec![SignerInfo::multisig(multisig.clone(), 7)],
            Fee::new(std::vec![Coin::new(5_000, "uatom")], 200_000),
        ),
    );
    let (chain, account) = ("cosmoshub-4", 42);
    let a = tx.sign_multisig(0, &keys[2], chain, account).unwrap();
    let b = tx.sign_multisig(0, &keys[0], chain, account).unwrap();
    // one is not enough
    assert_eq!(
        tx.set_multisig_signatures(0, core::slice::from_ref(&a)),
        Err(Error::MissingSignatures)
    );
    assert_eq!(
        tx.set_multisig_signatures(0, &[a.clone(), a.clone()]),
        Err(Error::DuplicateKey)
    );
    tx.set_multisig_signatures(0, &[a.clone(), b.clone()])
        .unwrap();
    tx.verify(0, chain, account).unwrap();
    // the bits and signatures are in key order
    let mode = tx.auth_info.signer_infos[0]
        .mode_info
        .to_multi()
        .unwrap()
        .unwrap();
    assert_eq!(mode.signers.iter().filter(|b| **b).count(), 2);
    let sigs = MultiSignature::decode(&tx.signatures[0])
        .unwrap()
        .signatures;
    let order = if a.0 < b.0 {
        [&a.1, &b.1]
    } else {
        [&b.1, &a.1]
    };
    assert_eq!([&sigs[0], &sigs[1]], order);
    // round trip
    let raw = tx.encode();
    let back = Tx::decode(&raw).unwrap();
    assert_eq!(back, tx);
    back.verify(0, chain, account).unwrap();
    // another account number, or a changed body, fails
    assert_eq!(
        tx.verify(0, chain, account + 1),
        Err(Error::SignatureVerification(0))
    );
    let mut changed = tx.clone();
    changed.body.memo = "other".into();
    assert_eq!(
        changed.verify(0, chain, account),
        Err(Error::SignatureVerification(0))
    );
    // a signature moved to the wrong key fails
    let mut swapped = tx.clone();
    let wrong = (0..3).find(|p| *p != a.0 && *p != b.0).unwrap();
    swapped
        .set_multisig_signatures(0, &[(wrong, a.1.clone()), b.clone()])
        .unwrap();
    assert_eq!(
        swapped.verify(0, chain, account),
        Err(Error::SignatureVerification(0))
    );
    // a key outside the multisig
    let other = SecpPrivateKey::from_bytes(&[9; 32]).unwrap();
    assert_eq!(
        tx.sign_multisig(0, &other, chain, account),
        Err(Error::KeyNotInvolved)
    );
}
