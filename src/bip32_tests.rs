//! BIP-32 test vectors 1 to 5, and the derivation-path parser.

use crate::bip32::*;
use crate::crypto::secp256k1::SecpPrivateKey;

// --- the vectors of BIP-32, verbatim (hardened written as `h`) ---

const TV1_SEED: &str = "000102030405060708090a0b0c0d0e0f";
const TV1: &[(&str, &str, &str)] = &[
    (
        "m",
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
    ),
    (
        "m/0h",
        "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
        "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
    ),
    (
        "m/0h/1",
        "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
        "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
    ),
    (
        "m/0h/1/2h",
        "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
        "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
    ),
    (
        "m/0h/1/2h/2",
        "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
        "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
    ),
    (
        "m/0h/1/2h/2/1000000000",
        "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
        "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
    ),
];

const TV2_SEED: &str = "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542";
const TV2: &[(&str, &str, &str)] = &[
    (
        "m",
        "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
        "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
    ),
    (
        "m/0",
        "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
        "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
    ),
    (
        "m/0/2147483647h",
        "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a",
        "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
    ),
    (
        "m/0/2147483647h/1",
        "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon",
        "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
    ),
    (
        "m/0/2147483647h/1/2147483646h",
        "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
        "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
    ),
    (
        "m/0/2147483647h/1/2147483646h/2",
        "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt",
        "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
    ),
];

const TV3_SEED: &str = "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be";
const TV3: &[(&str, &str, &str)] = &[
    (
        "m",
        "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13",
        "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
    ),
    (
        "m/0h",
        "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y",
        "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
    ),
];

const TV4_SEED: &str = "3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678";
const TV4: &[(&str, &str, &str)] = &[
    (
        "m",
        "xpub661MyMwAqRbcGczjuMoRm6dXaLDEhW1u34gKenbeYqAix21mdUKJyuyu5F1rzYGVxyL6tmgBUAEPrEz92mBXjByMRiJdba9wpnN37RLLAXa",
        "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv",
    ),
    (
        "m/0h",
        "xpub69AUMk3qDBi3uW1sXgjCmVjJ2G6WQoYSnNHyzkmdCHEhSZ4tBok37xfFEqHd2AddP56Tqp4o56AePAgCjYdvpW2PU2jbUPFKsav5ut6Ch1m",
        "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G",
    ),
    (
        "m/0h/1h",
        "xpub6BJA1jSqiukeaesWfxe6sNK9CCGaujFFSJLomWHprUL9DePQ4JDkM5d88n49sMGJxrhpjazuXYWdMf17C9T5XnxkopaeS7jGk1GyyVziaMt",
        "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1",
    ),
];

const TV5: &[(&str, &str)] = &[
    (
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",
        "pubkey version / prvkey mismatch",
    ),
    (
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH",
        "prvkey version / pubkey mismatch",
    ),
    (
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",
        "invalid pubkey prefix 04",
    ),
    (
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ",
        "invalid prvkey prefix 04",
    ),
    (
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",
        "invalid pubkey prefix 01",
    ),
    (
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J",
        "invalid prvkey prefix 01",
    ),
    (
        "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv",
        "zero depth with non-zero parent fingerprint",
    ),
    (
        "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",
        "zero depth with non-zero parent fingerprint",
    ),
    (
        "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN",
        "zero depth with non-zero index",
    ),
    (
        "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",
        "zero depth with non-zero index",
    ),
    (
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
        "unknown extended key version",
    ),
    (
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9",
        "unknown extended key version",
    ),
    (
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx",
        "private key 0 not in 1..n-1",
    ),
    (
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G",
        "private key n not in 1..n-1",
    ),
    (
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",
        "invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007",
    ),
    (
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL",
        "invalid checksum",
    ),
];

// --- helpers ---

fn enc_prv(k: &ExtendedPrivKey, version: u32) -> String {
    let mut buf = [0u8; MAX_ENCODED_LEN];
    let n = k.encode_to_slice(version, &mut buf).unwrap();
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

fn enc_pub(k: &ExtendedPubKey, version: u32) -> String {
    let mut buf = [0u8; MAX_ENCODED_LEN];
    let n = k.encode_to_slice(version, &mut buf).unwrap();
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

fn path(s: &str) -> DerivationPath<'_> {
    DerivationPath::parse(s).unwrap()
}

/// Checks one test vector: every chain's xprv and xpub, derived from the
/// seed by path, step by step and (for normal steps) from the parent xpub,
/// and their round trips through the string and raw forms.
fn check_vector(seed_hex: &str, chains: &[(&str, &str, &str)]) {
    let seed = hex::decode(seed_hex).unwrap();
    let master = ExtendedPrivKey::from_seed(&seed).unwrap();
    let mut prev: Option<(ExtendedPrivKey, ExtendedPubKey)> = None;

    for &(p, xpub_s, xprv_s) in chains {
        let p = path(p);
        let xprv = master.derive_path(p).unwrap();
        let xpub = xprv.neuter();
        assert_eq!(enc_prv(&xprv, XPRV), xprv_s, "xprv at {p}");
        assert_eq!(enc_pub(&xpub, XPUB), xpub_s, "xpub at {p}");
        assert_eq!(xprv.depth() as usize, p.len());
        assert_eq!(xprv.child_number(), p.iter().last().unwrap_or(0));
        assert_eq!(xprv.fingerprint(), xpub.fingerprint());
        assert_eq!(xprv.identifier(), xpub.identifier());
        assert_eq!(xprv.fingerprint()[..], xprv.identifier()[..4]);

        // string round trips, typed and untyped
        let back = ExtendedPrivKey::decode(xprv_s, XPRV).unwrap();
        assert_eq!(enc_prv(&back, XPRV), xprv_s);
        assert_eq!(back.neuter(), xpub);
        let back = ExtendedPubKey::decode(xpub_s, XPUB).unwrap();
        assert_eq!(back, xpub);
        match ExtendedKey::decode(xprv_s).unwrap() {
            (XPRV, ExtendedKey::Private(k)) => assert_eq!(k.neuter(), xpub),
            other => panic!("{other:?}"),
        }
        match ExtendedKey::decode(xpub_s).unwrap() {
            (XPUB, ExtendedKey::Public(k)) => assert_eq!(k, xpub),
            other => panic!("{other:?}"),
        }
        // the wrong kind for the version asked
        assert!(ExtendedPrivKey::decode(xpub_s, XPUB).is_err());
        assert!(ExtendedPubKey::decode(xprv_s, XPRV).is_err());
        assert_eq!(
            ExtendedPrivKey::decode(xprv_s, TPRV).unwrap_err(),
            Error::VersionMismatch
        );

        // raw round trips
        let raw = xprv.to_bytes(XPRV);
        assert_eq!(&raw[..], &decode_payload(xprv_s).unwrap()[..]);
        let back = ExtendedPrivKey::from_bytes(&raw[..], XPRV).unwrap();
        assert_eq!(&back.to_bytes(XPRV)[..], &raw[..]);
        let raw = xpub.to_bytes(XPUB);
        assert_eq!(ExtendedPubKey::from_bytes(&raw, XPUB).unwrap(), xpub);

        #[cfg(feature = "alloc")]
        {
            assert_eq!(xprv.encode(XPRV).as_str(), xprv_s);
            assert_eq!(xpub.encode(XPUB), xpub_s);
        }

        if let Some((pprv, ppub)) = &prev {
            let index = p.iter().last().unwrap();
            // one step from the previous chain (each extends the last)
            let step = pprv.derive_child(index).unwrap();
            assert_eq!(enc_prv(&step, XPRV), xprv_s);
            assert_eq!(xprv.parent_fingerprint(), pprv.fingerprint());
            // CKDpub agrees with the neutered CKDpriv on normal steps
            if is_hardened(index) {
                assert_eq!(
                    ppub.derive_child(index).unwrap_err(),
                    Error::HardenedFromPublic
                );
            } else {
                assert_eq!(ppub.derive_child(index).unwrap(), xpub);
            }
        }

        // the public chain below the last hardened step
        let indices: Vec<u32> = p.iter().collect();
        let split = indices
            .iter()
            .rposition(|&i| is_hardened(i))
            .map_or(0, |i| i + 1);
        let anchor = master
            .derive_path(indices[..split].iter().copied())
            .unwrap();
        let from_pub = anchor
            .neuter()
            .derive_path(indices[split..].iter().copied())
            .unwrap();
        assert_eq!(from_pub, xpub, "CKDpub chain at {p}");

        prev = Some((xprv, xpub));
    }
}

// --- vectors 1 to 4 ---

#[test]
fn test_vector_1() {
    check_vector(TV1_SEED, TV1);
}

#[test]
fn test_vector_2() {
    check_vector(TV2_SEED, TV2);
}

#[test]
fn test_vector_3() {
    check_vector(TV3_SEED, TV3);
}

#[test]
fn test_vector_4() {
    check_vector(TV4_SEED, TV4);
}

// --- vector 5: invalid keys ---

#[test]
fn test_vector_5() {
    assert_eq!(TV5.len(), 16);
    for &(s, why) in TV5 {
        let expected = if why.contains("checksum") {
            Error::BadChecksum
        } else if why.contains("unknown extended key version") {
            Error::UnknownVersion(u32::from_be_bytes(
                decode_payload(s).unwrap()[..4].try_into().unwrap(),
            ))
        } else if why.contains("zero depth") {
            Error::InvalidData
        } else {
            Error::InvalidKey
        };
        assert_eq!(ExtendedKey::decode(s).unwrap_err(), expected, "{why}");
        // and the typed decoders, whichever version they expect
        for version in [XPRV, XPUB] {
            assert!(ExtendedPrivKey::decode(s, version).is_err(), "{why}");
            assert!(ExtendedPubKey::decode(s, version).is_err(), "{why}");
        }
        if let Ok(raw) = decode_payload(s) {
            assert!(ExtendedKey::from_bytes(&raw[..]).is_err(), "{why}");
        }
    }
}

// --- other properties ---

#[test]
fn seed_length() {
    assert_eq!(
        ExtendedPrivKey::from_seed(&[1; 15]).unwrap_err(),
        Error::InvalidLength
    );
    assert_eq!(
        ExtendedPrivKey::from_seed(&[1; 65]).unwrap_err(),
        Error::InvalidLength
    );
    assert!(ExtendedPrivKey::from_seed(&[1; 16]).is_ok());
    assert!(ExtendedPrivKey::from_seed(&[1; 64]).is_ok());
}

#[test]
fn slip132_prefixes() {
    let master = ExtendedPrivKey::from_seed(&hex::decode(TV1_SEED).unwrap()).unwrap();
    let child = master.derive_path(path("m/0h/1")).unwrap();
    let cases: &[(u32, u32, &str, &str)] = &[
        (XPRV, XPUB, "xprv", "xpub"),
        (TPRV, TPUB, "tprv", "tpub"),
        (YPRV, YPUB, "yprv", "ypub"),
        (ZPRV, ZPUB, "zprv", "zpub"),
        (YPRV_MULTISIG, YPUB_MULTISIG, "Yprv", "Ypub"),
        (ZPRV_MULTISIG, ZPUB_MULTISIG, "Zprv", "Zpub"),
        (UPRV, UPUB, "uprv", "upub"),
        (VPRV, VPUB, "vprv", "vpub"),
        (UPRV_MULTISIG, UPUB_MULTISIG, "Uprv", "Upub"),
        (VPRV_MULTISIG, VPUB_MULTISIG, "Vprv", "Vpub"),
    ];
    for &(prv, publ, prv_prefix, pub_prefix) in cases {
        assert_eq!(version_is_private(prv), Some(true));
        assert_eq!(version_is_private(publ), Some(false));
        for key in [&master, &child] {
            let s = enc_prv(key, prv);
            assert!(s.starts_with(prv_prefix), "{s}");
            assert_eq!(s.len(), 111);
            let p = enc_pub(&key.neuter(), publ);
            assert!(p.starts_with(pub_prefix), "{p}");
            assert_eq!(p.len(), 111);
            match ExtendedKey::decode(&s).unwrap() {
                (v, ExtendedKey::Private(k)) => {
                    assert_eq!(v, prv);
                    assert_eq!(k.neuter(), key.neuter());
                }
                other => panic!("{other:?}"),
            }
            match ExtendedKey::decode(&p).unwrap() {
                (v, k @ ExtendedKey::Public(_)) => {
                    assert_eq!(v, publ);
                    assert_eq!(k.to_public(), key.neuter());
                }
                other => panic!("{other:?}"),
            }
        }
    }
    assert_eq!(version_is_private(0x1234_5678), None);
}

#[test]
fn custom_version_and_longest_encoding() {
    let master = ExtendedPrivKey::from_seed(&hex::decode(TV1_SEED).unwrap()).unwrap();
    let xpub = master.neuter();
    let k = ExtendedPubKey::new(
        xpub.public_key().clone(),
        [0xff; 32],
        255,
        [0xff; 4],
        u32::MAX,
    )
    .unwrap();
    let s = enc_pub(&k, u32::MAX);
    assert!(s.len() <= MAX_ENCODED_LEN);
    assert_eq!(ExtendedPubKey::decode(&s, u32::MAX).unwrap(), k);
    assert_eq!(
        ExtendedKey::decode(&s).unwrap_err(),
        Error::UnknownVersion(u32::MAX)
    );
    // the deepest key has no children
    assert_eq!(k.derive_child(0).unwrap_err(), Error::Overflow);
    let deep =
        ExtendedPrivKey::new(master.private_key().clone(), [7; 32], 255, [1, 2, 3, 4], 5).unwrap();
    assert_eq!(deep.derive_child(harden(0)).unwrap_err(), Error::Overflow);
    assert_eq!(deep.depth(), 255);
}

#[test]
fn master_parts_are_checked() {
    let master = ExtendedPrivKey::from_seed(&hex::decode(TV1_SEED).unwrap()).unwrap();
    let key = master.private_key().clone();
    assert_eq!(
        ExtendedPrivKey::new(key.clone(), [0; 32], 0, [0, 0, 0, 1], 0).unwrap_err(),
        Error::InvalidData
    );
    assert_eq!(
        ExtendedPubKey::new(key.public_key(), [0; 32], 0, [0; 4], 1).unwrap_err(),
        Error::InvalidData
    );
    let again = ExtendedPrivKey::new(key, master.chain_code(), 0, [0; 4], 0).unwrap();
    assert_eq!(&again.to_bytes(XPRV)[..], &master.to_bytes(XPRV)[..]);
}

#[test]
fn malformed_payloads() {
    let master = ExtendedPrivKey::from_seed(&hex::decode(TV1_SEED).unwrap()).unwrap();
    let raw = master.to_bytes(XPRV);
    assert_eq!(
        ExtendedPrivKey::from_bytes(&raw[..77], XPRV).unwrap_err(),
        Error::InvalidLength
    );
    assert_eq!(
        ExtendedKey::from_bytes(&[0u8; 79]).unwrap_err(),
        Error::InvalidLength
    );
    // base58 of the wrong length, or not base58 at all
    assert_eq!(decode_payload("").unwrap_err(), Error::InvalidLength);
    assert_eq!(decode_payload("xprv").unwrap_err(), Error::InvalidLength);
    let long = "1".repeat(200);
    assert_eq!(decode_payload(&long).unwrap_err(), Error::InvalidLength);
    assert!(matches!(
        decode_payload("0OIl").unwrap_err(),
        Error::Base58(_)
    ));
    let s = enc_prv(&master, XPRV);
    assert!(decode_payload(&s[..110]).is_err());
}

#[test]
fn keys_sign() {
    let master = ExtendedPrivKey::from_seed(&hex::decode(TV2_SEED).unwrap()).unwrap();
    let child = master.derive_path(path("m/0/2147483647'/1")).unwrap();
    let digest = [0x5a; 32];
    let (r, s, _) = child.private_key().sign_recoverable(&digest);
    assert!(child.neuter().public_key().verify(&digest, &r, &s));
    let sk: SecpPrivateKey = child.private_key().clone();
    assert_eq!(
        sk.public_key().serialize_compressed(),
        child.public_key().serialize_compressed()
    );
}

#[test]
fn debug_hides_secrets() {
    let master = ExtendedPrivKey::from_seed(&hex::decode(TV1_SEED).unwrap()).unwrap();
    let dbg = format!("{master:?}");
    let raw = master.to_bytes(XPRV);
    assert!(!dbg.contains(&hex::encode(&raw[46..])));
    assert!(!dbg.contains(&hex::encode(master.chain_code())));
    assert!(dbg.contains(&hex::encode(master.public_key().serialize_compressed())));
}

#[test]
fn zeroize_wipes() {
    use crate::crypto::{Zeroize, ZeroizeOnDrop};
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ExtendedPrivKey>();
    let mut k = ExtendedPrivKey::from_seed(&hex::decode(TV1_SEED).unwrap()).unwrap();
    k.zeroize();
    assert_eq!(k.chain_code(), [0; 32]);
    assert_eq!(&k.to_bytes(XPRV)[46..], &[0u8; 32]);
}

// --- derivation paths ---

#[test]
fn path_parsing() {
    let p = path("m/44'/0'/0'/0/5");
    assert!(p.is_absolute());
    assert_eq!(p.len(), 5);
    assert_eq!(
        p.iter().collect::<Vec<_>>(),
        [harden(44), harden(0), harden(0), 0, 5]
    );
    assert_eq!(p.iter().len(), 5);
    assert_eq!(p, path("m/44h/0H/0'/0/5"));
    assert_eq!(p.to_string(), "m/44'/0'/0'/0/5");
    assert_eq!(path("m/44h/0H/0'/0/5").to_string(), "m/44'/0'/0'/0/5");
    assert_eq!(format!("{:?}", path("1h")), "DerivationPath(\"1'\")");

    let m = path("m");
    assert!(m.is_absolute() && m.is_empty());
    assert_eq!(m.iter().next(), None);
    assert_eq!(m.to_string(), "m");

    let empty = path("");
    assert!(!empty.is_absolute() && empty.is_empty());
    assert_eq!(empty.to_string(), "");
    assert_ne!(empty, m);

    let rel = path("0/1h/2147483647'");
    assert!(!rel.is_absolute());
    assert_eq!(
        rel.iter().collect::<Vec<_>>(),
        [0, harden(1), harden(2_147_483_647)]
    );
    assert_eq!(rel.to_string(), "0/1'/2147483647'");
    assert_ne!(rel, path("m/0/1h/2147483647'"));
    assert_eq!(path("2147483647").iter().next(), Some(2_147_483_647));
    assert_eq!(path("007").iter().next(), Some(7));

    // by value and by reference
    let mut n = 0;
    for _ in rel {
        n += 1;
    }
    for _ in &rel {
        n += 1;
    }
    assert_eq!(n, 6);
}

#[test]
fn path_errors() {
    for bad in [
        "m/",
        "/",
        "/0",
        "0/",
        "m//0",
        "m/0//1",
        "m/0/",
        "'",
        "m/h",
        "M/0",
        "m0",
        "mm/0",
        "m/0''",
        "m/0'h",
        "m/-1",
        "m/+1",
        "m/ 1",
        "m/1 ",
        " m/1",
        "m/1x",
        "m/0x10",
        "m/1/a",
        "m\\0",
        "m/\u{ff11}",
    ] {
        assert_eq!(
            DerivationPath::parse(bad).unwrap_err(),
            Error::InvalidPath,
            "{bad:?}"
        );
    }
    for over in [
        "m/2147483648",
        "m/2147483648'",
        "4294967295",
        "4294967296",
        "m/0/99999999999999999999h",
    ] {
        assert_eq!(
            DerivationPath::parse(over).unwrap_err(),
            Error::Overflow,
            "{over:?}"
        );
    }
}

#[test]
fn derive_path_forms() {
    let master = ExtendedPrivKey::from_seed(&hex::decode(TV1_SEED).unwrap()).unwrap();
    let by_path = master.derive_path(path("m/0h/1/2h")).unwrap();
    let by_array = master.derive_path([harden(0), 1, harden(2)]).unwrap();
    let by_rel = master
        .derive_path(path("0'"))
        .unwrap()
        .derive_path(path("1/2'"))
        .unwrap();
    assert_eq!(&by_path.to_bytes(XPRV)[..], &by_array.to_bytes(XPRV)[..]);
    assert_eq!(&by_path.to_bytes(XPRV)[..], &by_rel.to_bytes(XPRV)[..]);
    // an empty path is the key itself
    let same = master.derive_path(path("m")).unwrap();
    assert_eq!(&same.to_bytes(XPRV)[..], &master.to_bytes(XPRV)[..]);
    // public derivation stops at the first hardened step
    assert_eq!(
        master.neuter().derive_path(path("m/0/1h")).unwrap_err(),
        Error::HardenedFromPublic
    );
}
