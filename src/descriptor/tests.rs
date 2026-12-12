//! Test vectors.
//!
//! The `BIP38x_*` tables are each BIP's "Test Vectors" section, extracted
//! from the mediawiki files of bitcoin/bips at commit
//! c1adae92e056679a24d0849d46a9909e5f3cbf93. `CORE_CHECK` holds `Check`
//! cases of Bitcoin Core's `src/test/descriptor_tests.cpp` at commit
//! 65800c81b1aa85d1e5f4b0a9d515891d38cc1d15 (line numbers given), the
//! `musig()` and miniscript ones included, and
//! `CORE_MINISCRIPT_UNPARSABLE` its `CheckUnparsable` miniscript cases.
//! `BIP390_*` are bip-0390.mediawiki's at the same bips commit.

use super::*;

fn scripts(d: &Descriptor, index: u32) -> Vec<String> {
    d.derive(0, index)
        .unwrap()
        .iter()
        .map(|s| hexstr::encode(&s.script_pubkey))
        .collect()
}

/// Each descriptor parses, gives the listed scripts for indices 0, 1, 2...
/// and survives a canonical round trip and a conversion to its public form.
fn check_valid(vectors: &[(&str, &[&[&str]])]) {
    for (desc, expected) in vectors {
        let d = Descriptor::parse(desc).unwrap_or_else(|e| panic!("{desc}: {e}"));
        for (i, want) in expected.iter().enumerate() {
            assert_eq!(scripts(&d, i as u32), *want, "{desc} index {i}");
        }
        // the canonical form parses to the same scripts, with its checksum
        let canon = d.to_string();
        let again = Descriptor::parse(&canon).unwrap_or_else(|e| panic!("{canon}: {e}"));
        assert_eq!(again.to_string(), canon);
        let public = d.to_public().unwrap();
        assert!(!public.has_private_keys());
        for i in 0..expected.len() as u32 {
            assert_eq!(scripts(&again, i), scripts(&d, i), "{canon}");
            // a hardened wildcard stays on the xpub, which cannot derive it
            match public.derive(0, i) {
                Ok(_) => assert_eq!(scripts(&public, i), scripts(&d, i), "{public:?}"),
                Err(e) => assert_eq!(e, Error::HardenedFromPublic, "{public:?}"),
            }
        }
    }
}

fn check_invalid(vectors: &[&str]) {
    for desc in vectors {
        assert!(Descriptor::parse(desc).is_err(), "{desc} should not parse");
    }
}

#[test]
fn bip380_checksum() {
    for (desc, ok) in BIP380_CHECKSUM {
        assert_eq!(Descriptor::parse(desc).is_ok(), *ok, "{desc}");
    }
    assert_eq!(&checksum("raw(deadbeef)").unwrap(), b"89f8spxm");
    assert_eq!(
        Descriptor::parse("raw(deadbeef)").unwrap().to_string(),
        "raw(deadbeef)#89f8spxm"
    );
    assert_eq!(
        Descriptor::parse("raw(deedbeef)#89f8spxm").unwrap_err(),
        Error::BadChecksum
    );
    assert_eq!(
        Descriptor::parse("raw(Ü)#00000000").unwrap_err(),
        Error::Descriptor(DescriptorError::InvalidCharacter)
    );
}

#[test]
fn bip380_keys() {
    for key in BIP380_VALID_KEYS {
        let desc = format!("pkh({key})");
        let d = Descriptor::parse(&desc).unwrap_or_else(|e| panic!("{desc}: {e}"));
        // `'` and `h` both read as hardened, and write as `h`
        assert_eq!(d.to_string_without_checksum(), desc.replace('\'', "h"));
    }
    for key in BIP380_INVALID_KEYS {
        assert!(
            Descriptor::parse(&format!("pkh({key})")).is_err(),
            "{key} should not parse"
        );
    }
}

#[test]
fn bip381() {
    check_valid(BIP381_VALID);
    check_invalid(BIP381_INVALID);
}

#[test]
fn bip382() {
    check_valid(BIP382_VALID);
    check_invalid(BIP382_INVALID);
}

#[test]
fn bip383() {
    check_valid(BIP383_VALID);
    check_invalid(BIP383_INVALID);
}

#[test]
fn bip384() {
    check_valid(BIP384_VALID);
    check_invalid(BIP384_INVALID);
}

#[test]
fn bip385() {
    check_valid(BIP385_VALID);
    check_invalid(BIP385_INVALID);
}

#[test]
fn bip386() {
    check_valid(BIP386_VALID);
    check_invalid(BIP386_INVALID);
}

#[test]
fn bip387() {
    check_valid(BIP387_VALID);
    check_invalid(BIP387_INVALID);
}

#[test]
fn bip390() {
    check_valid(BIP390_VALID);
    check_invalid(BIP390_INVALID);
    // the rules each invalid vector breaks
    let ctx = Error::Descriptor(DescriptorError::Context);
    let musig = Error::Descriptor(DescriptorError::Musig);
    let want = [
        ctx, ctx, ctx, ctx, ctx, ctx, ctx, ctx, musig, musig, musig, musig, musig, musig,
    ];
    for (desc, want) in BIP390_INVALID.iter().zip(want) {
        // wsh(musig()) and sh(musig()) are a key where a script belongs
        match Descriptor::parse(desc).unwrap_err() {
            Error::Descriptor(
                DescriptorError::ExpectedScript | DescriptorError::UnknownFragment,
            ) if desc.starts_with("wsh(musig") || desc.starts_with("sh(musig") => {}
            e => assert_eq!(e, want, "{desc}"),
        }
    }
}

/// `musig()` keys: canonical form, participant sorting and BIP-328
/// derivation.
#[test]
fn musig_keys() {
    let a = "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL";
    let b = "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y";
    // the order of the participants does not matter: they are sorted
    let ab = Descriptor::parse(&format!("tr(musig({a},{b})/0/*)")).unwrap();
    let ba = Descriptor::parse(&format!("tr(musig({b},{a})/0/*)")).unwrap();
    assert_eq!(scripts(&ab, 5), scripts(&ba, 5));
    assert!(ab.is_range());
    assert_eq!(
        ab.to_string_without_checksum(),
        format!("tr(musig({a},{b})/0/*)")
    );
    // the internal key is the derived aggregate
    let d = &ab.derive(0, 1).unwrap()[0];
    assert!(d.internal_key.is_some());
    // musig() inside multi_a(), and a multipath step after musig()
    let m = Descriptor::parse(&format!(
        "tr(f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,multi_a(1,musig({a},{b})/<0;1>/*,f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9))"
    ))
    .unwrap();
    assert_eq!(m.multipath_len(), 2);
    assert_ne!(
        m.script_pubkey(0, 0).unwrap(),
        m.script_pubkey(1, 0).unwrap()
    );
    assert_eq!(
        m.single_descriptors()[1].script_pubkey(0, 0).unwrap(),
        m.script_pubkey(1, 0).unwrap()
    );
    // errors: nesting, x-only participants, an origin on musig(), a
    // hardened multipath step
    let k = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    for (desc, e) in [
        (
            format!("tr(musig(musig({k},{k}),{k}))"),
            DescriptorError::Context,
        ),
        (format!("tr(musig({a},{b})/<0;1h>)"), DescriptorError::Musig),
    ] {
        assert_eq!(
            Descriptor::parse(&desc).unwrap_err(),
            Error::Descriptor(e),
            "{desc}"
        );
    }
    assert_eq!(
        Descriptor::parse(&format!("tr(musig({},{k}))", &k[2..])).unwrap_err(),
        Error::InvalidKey
    );
    assert!(Descriptor::parse(&format!("tr([00000000]musig({k},{k}))")).is_err());
}

/// `rawtr()` puts the key itself in the output, untweaked (BIP-386 has no
/// vectors for it; this is the definition).
#[test]
fn rawtr_is_the_key() {
    let k = "a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    let d = Descriptor::parse(&format!("rawtr({k})")).unwrap();
    assert_eq!(scripts(&d, 0), [format!("5120{k}")]);
    assert_eq!(d.to_string_without_checksum(), format!("rawtr({k})"));
    assert!(
        d.derive(0, 0).unwrap()[0]
            .address("bitcoin")
            .unwrap()
            .starts_with("bc1p")
    );
}

#[test]
fn bip389() {
    for (desc, singles) in BIP389_VALID {
        let d = Descriptor::parse(desc).unwrap_or_else(|e| panic!("{desc}: {e}"));
        assert_eq!(d.multipath_len(), singles.len(), "{desc}");
        let expanded = d.single_descriptors();
        assert_eq!(expanded.len(), singles.len());
        for (b, (got, want)) in expanded.iter().zip(singles.iter()).enumerate() {
            assert_eq!(got.to_string_without_checksum(), *want, "{desc} branch {b}");
            // a branch of the multipath descriptor is its expansion; xpubs
            // under hardened steps cannot derive, both fail alike
            let single = Descriptor::parse(want).unwrap();
            assert_eq!(single.multipath_len(), 1);
            match (d.derive(b, 0), single.derive(0, 0)) {
                (Ok(a), Ok(s)) => assert_eq!(a, s, "{desc} branch {b}"),
                (Err(a), Err(s)) => assert_eq!(a, s),
                (a, s) => panic!("{desc} branch {b}: {a:?} vs {s:?}"),
            }
        }
        assert_eq!(
            d.derive(singles.len(), 0).unwrap_err(),
            Error::IndexOutOfRange
        );
    }
    check_invalid(BIP389_INVALID);
}

#[test]
fn bitcoin_core() {
    for (prv, publ, norm, expected) in CORE_CHECK {
        let strip = |s: &str| s.split('#').next().unwrap().to_string();
        let d = Descriptor::parse(prv).unwrap_or_else(|e| panic!("{prv}: {e}"));
        for (i, want) in expected.iter().enumerate() {
            assert_eq!(scripts(&d, i as u32), *want, "{prv} index {i}");
        }
        // the normalized public form, as Bitcoin Core writes it
        let public = d.to_public().unwrap();
        assert_eq!(public.to_string_without_checksum(), strip(norm), "{prv}");
        // the public forms parse, to the same scripts (unless a hardened
        // step stays on an xpub)
        for p in [publ, norm] {
            let pd = Descriptor::parse(p).unwrap_or_else(|e| panic!("{p}: {e}"));
            assert!(!pd.has_private_keys());
            if let Ok(s) = pd.derive(0, 0) {
                assert_eq!(s, d.derive(0, 0).unwrap(), "{p}");
            }
        }
    }
}

#[test]
fn core_checksums() {
    // descriptor_tests.cpp lines 1092 and 1097 to 1099
    let prv = "sh(multi(2,[00000000/111'/222]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0))";
    let d = Descriptor::parse(&format!("{prv}#ggrsrxfy")).unwrap();
    assert_eq!(
        d.to_public().unwrap().to_string(),
        "sh(multi(2,[00000000/111h/222]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0))#hgmsckna"
    );
    let publ = "sh(multi(2,[00000000/111'/222]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0))";
    Descriptor::parse(&format!("{publ}#tjg09x5t")).unwrap();
    assert_eq!(
        Descriptor::parse(&format!("{}#ggrsrxfy", prv.replace("multi(2", "multi(3"))).unwrap_err(),
        Error::BadChecksum
    );
    assert_eq!(
        Descriptor::parse(&format!("{prv}#ggssrxfy")).unwrap_err(),
        Error::BadChecksum
    );
    assert_eq!(
        Descriptor::parse(&format!("{prv}##ggssrxfy")).unwrap_err(),
        Error::Descriptor(DescriptorError::ChecksumFormat)
    );
}

#[test]
fn core_multipath() {
    // descriptor_tests.cpp CheckMultipath cases: the scripts of each branch
    let d = Descriptor::parse("pk(xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/<0;1>)").unwrap();
    assert_eq!(
        hexstr::encode(d.script_pubkey(0, 0).unwrap()),
        "210379e45b3cf75f9c5f9befd8e9506fb962f6a9d185ac87001ec44a8d3df8d4a9e3ac"
    );
    assert_eq!(
        hexstr::encode(d.script_pubkey(1, 0).unwrap()),
        "21034f8d02282ac6786737d0f37f0df7655f49daa24843bc7de3f4ea88603d26d10aac"
    );
    let d = Descriptor::parse("pkh(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/<2147483647h;0>/0)").unwrap();
    assert_eq!(
        hexstr::encode(d.script_pubkey(0, 0).unwrap()),
        "76a914ebdc90806a9c4356c1c88e42216611e1cb4c1c1788ac"
    );
    assert_eq!(
        hexstr::encode(d.script_pubkey(1, 0).unwrap()),
        "76a914f103317b9f0b758a62cb3879281d23e3b1deb90d88ac"
    );
    // the hardened step follows the multipath step: it stays on the xpub
    assert_eq!(
        d.to_public().unwrap().to_string_without_checksum(),
        "pkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/<2147483647h;0>/0)"
    );
}

#[test]
fn core_miniscript_unparsable() {
    // descriptor_tests.cpp CheckUnparsable cases with miniscript, private
    // and public forms, with the error Bitcoin Core reports mapped to ours
    for (desc, want) in CORE_MINISCRIPT_UNPARSABLE {
        let e = Descriptor::parse(desc).unwrap_err();
        if let Some(want) = want {
            assert_eq!(e, *want, "{desc}");
        }
    }
}

#[test]
fn miniscript_descriptors() {
    // a miniscript is only valid in wsh() and tr()
    let k = "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    for d in [
        format!("and_v(v:pk({k}),older(10))"),
        format!("sh(and_v(v:pk({k}),older(10)))"),
    ] {
        assert_eq!(
            Descriptor::parse(&d).unwrap_err(),
            Error::Descriptor(DescriptorError::Context),
            "{d}"
        );
    }
    let d = Descriptor::parse(&format!("wsh(and_v(v:pk({k}),older(10)))")).unwrap();
    assert_eq!(
        d.derive(0, 0).unwrap()[0].witness_script.as_ref().unwrap()[..2],
        [0x21, 0x03]
    );
}

#[test]
fn unsupported() {
    assert_eq!(
        Descriptor::parse("sp(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)")
            .unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        Descriptor::parse("foo(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)")
            .unwrap_err(),
        Error::Descriptor(DescriptorError::UnknownFragment)
    );
    assert_eq!(
        Descriptor::parse(
            "sh(sh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)))"
        )
        .unwrap_err(),
        Error::Descriptor(DescriptorError::Context)
    );
    // bare multisig takes at most 3 keys
    let k = "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    assert_eq!(
        Descriptor::parse(&format!("multi(1,{k},{k},{k},{k})")).unwrap_err(),
        Error::Descriptor(DescriptorError::KeyCount)
    );
    // a hybrid key
    assert_eq!(
        Descriptor::parse("pkh(07a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)").unwrap_err(),
        Error::InvalidKey
    );
    // a hardened step under an xpub fails at derivation
    let d = Descriptor::parse("wpkh(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/*h)").unwrap();
    assert_eq!(d.derive(0, 0).unwrap_err(), Error::HardenedFromPublic);
    assert_eq!(d.derive(0, HARDENED).unwrap_err(), Error::IndexOutOfRange);
    // combo() has no single script
    let d = Descriptor::parse(&format!("combo({k})")).unwrap();
    assert_eq!(
        d.script_pubkey(0, 0).unwrap_err(),
        Error::Descriptor(DescriptorError::MultipleScripts)
    );
}

/// An `spscan` (or `spspend`) key for these secrets.
fn sp_key(scan: &[u8; 32], spend: &[u8; 32], spend_secret: bool, testnet: bool) -> String {
    let scan = SecpPrivateKey::from_bytes(scan).unwrap();
    let spend = SecpPrivateKey::from_bytes(spend).unwrap();
    let mut s = String::new();
    sp::write_key(
        &mut s,
        &scan,
        &spend.public_key(),
        spend_secret.then_some(&spend),
        testnet,
    );
    s
}

#[test]
fn bip392_examples() {
    // bip-0392.mediawiki "Examples" (bips commit
    // a7f91321f25b5be8d93e901775621c21519e80b7), the concrete ones
    let wif = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1";
    let spend = "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600";
    let d = Descriptor::parse(&format!("sp({wif},{spend})")).unwrap();
    assert!(d.is_silent_payment());
    assert_eq!(d.to_string_without_checksum(), format!("sp({wif},{spend})"));
    let keys = d.silent_payment_keys().unwrap();
    // the public key of this WIF key, as Bitcoin Core's descriptor tests pair
    // them (descriptor_tests.cpp line 1066)
    assert_eq!(
        hexstr::encode(keys.scan_key()),
        "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd"
    );
    assert_eq!(hexstr::encode(keys.spend_key), spend);
    assert!(keys.spend_secret.is_none() && keys.keys().is_none());
    assert!(!keys.testnet);
    assert!(d.silent_payment_address(None).unwrap().starts_with("sp1q"));
    // sp() has no script of its own
    assert_eq!(
        d.derive(0, 0).unwrap_err(),
        Error::Descriptor(DescriptorError::NoScript)
    );
    assert_eq!(
        d.script_pubkey(0, 0).unwrap_err(),
        Error::Descriptor(DescriptorError::NoScript)
    );

    // a MuSig2 aggregate spend key: the participants, sorted and aggregated
    let (p1, p2) = (
        "03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        "023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66",
    );
    let d = Descriptor::parse(&format!("sp({wif},musig({p1},{p2}))")).unwrap();
    let mut pks = [p1, p2].map(|p| <[u8; 33]>::try_from(hexstr::decode(p).unwrap()).unwrap());
    musig2::key_sort(&mut pks);
    let agg = KeyAggContext::new(&pks).unwrap().plain_pubkey();
    assert_eq!(d.silent_payment_keys().unwrap().spend_key, agg);
    let again = Descriptor::parse(&d.to_string()).unwrap();
    assert_eq!(again.to_string(), d.to_string());

    // the invalid examples that are written out
    assert!(Descriptor::parse("sp()").is_err());
    assert_eq!(
        Descriptor::parse(&format!(
            "sp(5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss,{spend})"
        ))
        .unwrap_err(),
        Error::Descriptor(DescriptorError::UncompressedKey)
    );
}

#[test]
fn bip392_rules() {
    // the example spscan key of bip-0329.mediawiki (same bips commit)
    let spscan = "spscan1q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zsq9q6qjevn2kmdrnpuxt0v6h2kr2a2epkr0g6nk55ftf0xcxtddazgkrth3e";
    let d = Descriptor::parse(&format!("sp({spscan})")).unwrap();
    assert_eq!(d.to_string_without_checksum(), format!("sp({spscan})"));
    let keys = d.silent_payment_keys().unwrap();
    assert_eq!(*keys.scan_secret, [0xa0; 32]);
    assert_eq!(
        hexstr::encode(keys.spend_key),
        "0283409659355b6d1cc3c32decd5d561abaac86c37a353b52895a5e6c196d6f448"
    );
    assert!(keys.spend_secret.is_none());
    // upper case reads the same
    let upper = Descriptor::parse(&format!("sp({})", spscan.to_ascii_uppercase())).unwrap();
    assert_eq!(upper.to_string(), d.to_string());
    // with a key origin
    let o = Descriptor::parse(&format!("sp([deadbeef/352h/0h/0h]{spscan})")).unwrap();
    assert_eq!(
        o.to_string_without_checksum(),
        format!("sp([deadbeef/352h/0h/0h]{spscan})")
    );
    // the same keys in the two-key form give the same address
    let scan = SecpPrivateKey::from_bytes(&[0xa0; 32]).unwrap();
    let pair = Descriptor::parse(&format!(
        "sp({},{})",
        encode_wif(&scan, true, false).as_str(),
        hexstr::encode(keys.spend_key)
    ))
    .unwrap();
    assert_eq!(
        pair.silent_payment_address(None).unwrap(),
        d.silent_payment_address(None).unwrap()
    );
    assert_eq!(
        pair.silent_payment_address(Some(1)).unwrap(),
        d.silent_payment_address(Some(1)).unwrap()
    );

    // what BIP-392 rejects
    let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    for bad in [
        format!("sp({xpub})"),
        format!("sp({xpub},{xpub})"),
        format!("sp({spscan},{spscan})"),
        format!("sp({xprv},{spscan})"),
        format!("sp({xprv}/*,{xpub})"),
        format!("sp({xprv},{xpub}/<0;1>)"),
        format!("sp({xprv},{xprv},{xprv})"),
        format!("pk({spscan})"),
    ] {
        let e = Descriptor::parse(&bad).unwrap_err();
        assert!(
            matches!(
                e,
                Error::Descriptor(DescriptorError::SilentPayment | DescriptorError::Syntax)
            ),
            "{bad}: {e:?}"
        );
    }
    for bad in [format!("sh(sp({spscan}))"), format!("wsh(sp({spscan}))")] {
        assert_eq!(
            Descriptor::parse(&bad).unwrap_err(),
            Error::Descriptor(DescriptorError::Context),
            "{bad}"
        );
    }
    // a hardened step below a public spend key cannot be derived
    assert_eq!(
        Descriptor::parse(&format!("sp({xprv}/1h/0,{xpub}/0h/0)")).unwrap_err(),
        Error::HardenedFromPublic
    );
    // a bad checksum
    let mut broken = spscan.to_string();
    broken.pop();
    broken.push('f');
    assert_eq!(
        Descriptor::parse(&format!("sp({broken})")).unwrap_err(),
        Error::BadChecksum
    );
    // extended keys: the scan and spend keys are derived along their paths
    let d = Descriptor::parse(&format!(
        "sp([deadbeef/352h/0h/0h]{xprv}/1h/0,[deadbeef/352h/0h/0h]{xprv}/0h/0)"
    ))
    .unwrap();
    let keys = d.silent_payment_keys().unwrap();
    let master = match ExtendedKey::decode(xprv).unwrap().1 {
        ExtendedKey::Private(k) => k,
        _ => unreachable!(),
    };
    let derive = |path: [u32; 2]| {
        master
            .derive_path(path)
            .unwrap()
            .private_key()
            .secret_bytes()
    };
    assert_eq!(*keys.scan_secret, *derive([1 | HARDENED, 0]));
    assert_eq!(
        **keys.spend_secret.as_ref().unwrap(),
        *derive([HARDENED, 0])
    );
    assert!(keys.keys().is_some());
    // the public form keeps the scan key private
    let public = d.to_public().unwrap();
    assert!(public.has_private_keys());
    let pk = public.silent_payment_keys().unwrap();
    assert_eq!(*pk.scan_secret, *keys.scan_secret);
    assert_eq!(pk.spend_key, keys.spend_key);
    assert!(pk.spend_secret.is_none());
}

#[test]
fn bip392_bip352_address() {
    // the receiving keys of the silentpayments module example (from the
    // BIP-352 test vectors), and the address BIP-352 gives for them
    let scan =
        hexstr::decode("0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c").unwrap();
    let spend =
        hexstr::decode("9d6ad855ce3417ef84e836892e5a56392bfba05fa5d97ccea30e266f540e08b3").unwrap();
    let (scan, spend): ([u8; 32], [u8; 32]) = (scan.try_into().unwrap(), spend.try_into().unwrap());
    let want = "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv";
    let spspend = sp_key(&scan, &spend, true, false);
    assert!(spspend.starts_with("spspend1q"));
    let d = Descriptor::parse(&format!("sp({spspend})")).unwrap();
    assert_eq!(d.silent_payment_address(None).unwrap(), want);
    let keys = d.silent_payment_keys().unwrap();
    assert_eq!(*keys.spend_secret.unwrap(), spend);
    // spspend becomes spscan in the public form
    let public = d.to_public().unwrap();
    assert_eq!(
        public.to_string_without_checksum(),
        format!("sp({})", sp_key(&scan, &spend, false, false))
    );
    assert_eq!(public.silent_payment_address(None).unwrap(), want);
    // the Debug form shows no secret
    let dbg = format!("{d:?}");
    assert!(!dbg.contains("spspend") && !dbg.contains("spscan"), "{dbg}");
    // testnet keys give a tsp1 address
    let t = Descriptor::parse(&format!("sp({})", sp_key(&scan, &spend, false, true))).unwrap();
    assert!(t.to_string().starts_with("sp(tspscan1q"));
    assert!(t.silent_payment_address(None).unwrap().starts_with("tsp1q"));
    // not an sp() descriptor
    assert_eq!(
        Descriptor::parse("raw(00)")
            .unwrap()
            .silent_payment_keys()
            .unwrap_err(),
        Error::Descriptor(DescriptorError::SilentPayment)
    );
}

/// The BIP-373 vector PSBT `i` (testdata/bip373_vectors.json, from
/// bip-0373.mediawiki at bips commit c1adae92), with the records of map
/// `input`/`output` whose type is in `types` removed.
fn bip373_vector(i: usize, input: bool, types: &[u64]) -> (Vec<u8>, Vec<u8>) {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../testdata/bip373_vectors.json")).unwrap();
    let full = hex::decode(v["valid"][i]["hex"].as_str().unwrap()).unwrap();
    let psbt = crate::psbt::Psbt::parse(&full).unwrap();
    let map = if input {
        psbt.input(0).unwrap().map()
    } else {
        psbt.output(0).unwrap().map()
    };
    let keys: Vec<Vec<u8>> = map
        .records()
        .filter(|r| types.contains(&r.key_type()))
        .map(|r| {
            let mut k = vec![r.key_type() as u8];
            k.extend_from_slice(r.key_data());
            k
        })
        .collect();
    assert!(!keys.is_empty());
    let mut cur = full.clone();
    for k in keys {
        let p = crate::psbt::Psbt::parse(&cur).unwrap();
        let mut out = vec![0u8; p.len()];
        let n = if input {
            p.remove_input_record(0, &k, &mut out)
        } else {
            p.remove_output_record(0, &k, &mut out)
        }
        .unwrap();
        out.truncate(n);
        cur = out;
    }
    (cur, full)
}

#[test]
fn bip373_updater() {
    // the participants of the BIP-373 vectors; the "with participant pubkeys
    // only" PSBTs are what Bitcoin Core's updater writes for these
    // descriptors: stripping the updater's records and updating again gives
    // the vectors byte for byte
    let m = "musig(02346B99593357107C9D3459E9DEBA8D3EAF44E6636C85C7F853EB90BA52E8CD00,024fafd65f8169186fc2bfdb2233c77e630d10be280a24c7165c09a27611775c2c,02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)";
    // BIP-341's NUMS point H, the internal key of the script-path case
    let nums = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
    let in_types = [0x15, 0x16, 0x17, 0x18, 0x1a];
    for (i, desc) in [
        (0, format!("rawtr({m})")),
        (3, format!("tr({m})")),
        (6, format!("tr({nums},pk({m}))")),
    ] {
        let (stripped, want) = bip373_vector(i, true, &in_types);
        let d = Descriptor::parse(&desc).unwrap();
        let psbt = crate::psbt::Psbt::parse(&stripped).unwrap();
        let got = d.update_psbt_input(&psbt, 0, 0, 0).unwrap();
        assert_eq!(hex::encode(&got), hex::encode(&want), "{desc}");
        // the updated PSBT has the session the signer needs
        let up = crate::psbt::Psbt::parse(&got).unwrap();
        assert_eq!(up.musig2_sessions(0).unwrap().count(), 1);
        // another descriptor's script is refused
        let other = Descriptor::parse(&format!("tr({nums})")).unwrap();
        assert_eq!(
            other.update_psbt_input(&psbt, 0, 0, 0).unwrap_err(),
            Error::Descriptor(DescriptorError::ScriptMismatch)
        );
    }
    // receiving: output 0 of the first receiving case
    let (stripped, want) = bip373_vector(12, false, &[0x05, 0x06, 0x07, 0x08]);
    let d = Descriptor::parse(&format!("tr({m})")).unwrap();
    let psbt = crate::psbt::Psbt::parse(&stripped).unwrap();
    let got = d.update_psbt_output(&psbt, 0, 0, 0).unwrap();
    assert_eq!(hex::encode(&got), hex::encode(&want));
    assert_eq!(
        d.update_psbt_output(&psbt, 1, 0, 0).unwrap_err(),
        Error::Descriptor(DescriptorError::ScriptMismatch)
    );
}

#[test]
fn bip174_updater() {
    // BIP-174's test vectors: the "creator" PSBT with the UTXOs, updated
    // from descriptors for the keys and paths the "updater" step lists,
    // gives the "updater" PSBT byte for byte (the same vectors as the psbt
    // module's tests)
    use crate::psbt::Psbt;
    let creator = hex::decode(BIP174_CREATOR).unwrap();
    let prev_b = hex::decode(BIP174_PREV_TX_B).unwrap();
    let p = Psbt::parse(&creator).unwrap();
    let mut buf = vec![0u8; 4096];
    let n = p.set_non_witness_utxo(0, &prev_b, &mut buf).unwrap();
    let cur = buf[..n].to_vec();
    let spk = hex::decode("a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e887").unwrap();
    let cur = Psbt::parse(&cur)
        .unwrap()
        .set_witness_utxo_to_vec(1, 200_000_000, &spk)
        .unwrap();
    let k = |path: u32, key: &str| format!("[d90c6a4f/0h/0h/{path}h]{key}");
    let in0 = format!(
        "sh(multi(2,{},{}))",
        k(
            0,
            "029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f"
        ),
        k(
            1,
            "02dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d7"
        )
    );
    let in1 = format!(
        "sh(wsh(multi(2,{},{})))",
        k(
            2,
            "03089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc"
        ),
        k(
            3,
            "023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e73"
        )
    );
    let out0 = format!(
        "wpkh({})",
        k(
            4,
            "03a9a4c37f5996d3aa25dbac6b570af0650394492942460b354753ed9eeca58771"
        )
    );
    let out1 = format!(
        "wpkh({})",
        k(
            5,
            "027f6399757d2eff55a136ad02c684b1838b6556e5f1b6b34282a94b6b50051096"
        )
    );
    let d = |s: &str| Descriptor::parse(s).unwrap();
    let cur = d(&in0)
        .update_psbt_input(&Psbt::parse(&cur).unwrap(), 0, 0, 0)
        .unwrap();
    let cur = d(&in1)
        .update_psbt_input(&Psbt::parse(&cur).unwrap(), 1, 0, 0)
        .unwrap();
    let cur = d(&out0)
        .update_psbt_output(&Psbt::parse(&cur).unwrap(), 0, 0, 0)
        .unwrap();
    let cur = d(&out1)
        .update_psbt_output(&Psbt::parse(&cur).unwrap(), 1, 0, 0)
        .unwrap();
    assert_eq!(hex::encode(&cur), BIP174_UPDATER);
    // updating again changes nothing
    let again = d(&in1)
        .update_psbt_input(&Psbt::parse(&cur).unwrap(), 1, 0, 0)
        .unwrap();
    assert_eq!(again, cur);
    // the wrong descriptor for an input
    assert_eq!(
        d(&in0)
            .update_psbt_input(&Psbt::parse(&cur).unwrap(), 1, 0, 0)
            .unwrap_err(),
        Error::Descriptor(DescriptorError::ScriptMismatch)
    );
}

#[test]
fn musig_descriptor_signing() {
    // a musig() of two extended keys with BIP-328 derivation from the
    // aggregate: the updater writes what session discovery needs, the
    // participants sign, and the finalizer aggregates the partial signatures
    use crate::psbt::Psbt;
    let x1 = "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc";
    let x2 = "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L";
    let secret = |x: &str, step: u32| match ExtendedKey::decode(x).unwrap().1 {
        ExtendedKey::Private(k) => k.derive_path([step]).unwrap().private_key().clone(),
        _ => unreachable!(),
    };
    let signers = [secret(x1, 0), secret(x2, 1)];
    let nums = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
    for desc in [
        format!("tr(musig({x1}/0,{x2}/1)/3/*)"),
        format!("tr({nums},pk(musig({x1}/0,{x2}/1)/3/*))"),
    ] {
        let watch = Descriptor::parse(&desc).unwrap().to_public().unwrap();
        assert!(!watch.has_private_keys());
        let spk = watch.script_pubkey(0, 7).unwrap();
        // a one-input PSBT (from the BIP-373 vectors) spending that output
        let (stripped, _) = bip373_vector(0, true, &[0x16, 0x1a]);
        let start = Psbt::parse(&stripped)
            .unwrap()
            .set_witness_utxo_to_vec(0, 100_000_000, &spk)
            .unwrap();
        let updated = watch
            .update_psbt_input(&Psbt::parse(&start).unwrap(), 0, 0, 7)
            .unwrap();
        let mut cur = updated.clone();
        let psbt = Psbt::parse(&updated).unwrap();
        let sessions: Vec<_> = psbt.musig2_sessions(0).unwrap().collect();
        assert_eq!(sessions.len(), 1, "{desc}");
        let session = sessions[0].clone();
        let mut secnonces = Vec::new();
        for (i, k) in signers.iter().enumerate() {
            let p = Psbt::parse(&cur).unwrap();
            let (next, sec) = p
                .add_musig2_nonce_to_vec(0, &session, k, &[i as u8 + 1; 32])
                .unwrap();
            cur = next;
            secnonces.push(sec);
        }
        for (k, sec) in signers.iter().zip(secnonces) {
            let p = Psbt::parse(&cur).unwrap();
            cur = p
                .add_musig2_partial_sig_to_vec(0, &session, k, sec)
                .unwrap();
        }
        let (fin, count) = Psbt::parse(&cur).unwrap().finalize_to_vec().unwrap();
        assert_eq!(count, 1, "{desc}");
        assert!(Psbt::parse(&fin).unwrap().is_finalized());
    }
}

/// A one-input one-output PSBT (version 2) spending 100000 sat at `spk`,
/// with the input's `sequence` and the transaction's `locktime`.
fn spend_psbt(spk: &[u8], sequence: u32, locktime: u32) -> Vec<u8> {
    use crate::btcraw::{RawTx, RawTxIn, RawTxOut};
    use crate::psbt::Psbt;
    let inputs = [RawTxIn {
        txid: [0x11; 32],
        vout: 0,
        script_sig: &[],
        sequence,
        witness: &[],
    }];
    let pay = [
        0x00, 0x14, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    ];
    let outputs = [RawTxOut {
        amount: 90_000,
        script: &pay,
    }];
    let tx = RawTx {
        version: 2,
        inputs: &inputs,
        outputs: &outputs,
        locktime,
    };
    let p = Psbt::create_to_vec(&tx).unwrap();
    Psbt::parse(&p)
        .unwrap()
        .set_witness_utxo_to_vec(0, 100_000, spk)
        .unwrap()
}

/// Verifies input 0 of a finalized PSBT from `spend_psbt` with the script
/// interpreter (standard flags).
fn verify_final(fin: &[u8], spk: &[u8]) {
    use crate::btcraw::{RawTx, RawTxIn, RawTxOut};
    use crate::btcscript::{STANDARD_SCRIPT_VERIFY_FLAGS, verify_input};
    let p = crate::psbt::Psbt::parse(fin).unwrap();
    assert!(p.is_finalized());
    let inp = p.input(0).unwrap();
    let mut items: Vec<&[u8]> = Vec::new();
    if let Some(mut w) = inp.final_script_witness() {
        // compact sizes below 0xfd only, as these witnesses have
        let n = w[0];
        w = &w[1..];
        for _ in 0..n {
            let len = w[0] as usize;
            assert!(len < 0xfd);
            items.push(&w[1..1 + len]);
            w = &w[1 + len..];
        }
        assert!(w.is_empty());
    }
    let unsigned = p.unsigned_tx();
    let txin = unsigned.inputs().next().unwrap();
    let inputs = [RawTxIn {
        script_sig: inp.final_script_sig().unwrap_or(&[]),
        witness: &items,
        ..txin
    }];
    let outputs: Vec<RawTxOut<'_>> = unsigned.outputs().collect();
    let tx = RawTx {
        version: unsigned.version(),
        inputs: &inputs,
        outputs: &outputs,
        locktime: unsigned.locktime(),
    };
    let prevouts = [RawTxOut {
        amount: 100_000,
        script: spk,
    }];
    verify_input(&tx, 0, &prevouts, STANDARD_SCRIPT_VERIFY_FLAGS).unwrap();
}

/// The generic finalizer (`Psbt::finalize_to_vec`, which decodes the
/// miniscript from the script) agrees with the descriptor's.
fn check_generic(psbt: &[u8], by_descriptor: &Result<Vec<u8>, Error>) {
    let (fin, n) = crate::psbt::Psbt::parse(psbt)
        .unwrap()
        .finalize_to_vec()
        .unwrap();
    match by_descriptor {
        Ok(want) => {
            assert_eq!(n, 1);
            assert_eq!(&fin, want);
        }
        Err(_) => assert_eq!(n, 0),
    }
}

fn xprv_secret(x: &str, path: &[u32]) -> SecpPrivateKey {
    match ExtendedKey::decode(x).unwrap().1 {
        ExtendedKey::Private(k) => k
            .derive_path(path.iter().copied())
            .unwrap()
            .private_key()
            .clone(),
        _ => unreachable!(),
    }
}

#[test]
fn miniscript_finalizer() {
    // descriptor_tests.cpp lines 1191 to 1202: a hash lock and a key, which
    // need the preimage to sign; the witness is checked with the script
    // interpreter
    use crate::psbt::{Psbt, input};
    let xprv = "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc";
    let preimage =
        hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f").unwrap();
    let key = xprv_secret(xprv, &[]);
    for (frag, hash, ty) in [
        (
            "ripemd160",
            "ff9aa1829c90d26e73301383f549e1497b7d6325",
            input::RIPEMD160,
        ),
        (
            "sha256",
            "7426ba0604c3f8682c7016b44673f85c5bd9da2fa6c1080810cf53ae320c9863",
            input::SHA256,
        ),
        (
            "hash160",
            "292e2df59e3a22109200beed0cdc84b12e66793e",
            input::HASH160,
        ),
        (
            "hash256",
            "ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588",
            input::HASH256,
        ),
    ] {
        let d = Descriptor::parse(&format!("wsh(and_v(v:{frag}({hash}),pk({xprv})))")).unwrap();
        let spk = d.script_pubkey(0, 0).unwrap();
        let start = spend_psbt(&spk, 0xffff_fffd, 0);
        let updated = d
            .update_psbt_input(&Psbt::parse(&start).unwrap(), 0, 0, 0)
            .unwrap();
        let (signed, n) = Psbt::parse(&updated).unwrap().sign_to_vec(&key).unwrap();
        assert_eq!(n, 1);
        // without the preimage there is no satisfaction
        let r = d.finalize_psbt_input(&Psbt::parse(&signed).unwrap(), 0, 0, 0);
        check_generic(&signed, &r);
        assert_eq!(
            r.unwrap_err(),
            Error::Descriptor(DescriptorError::Unsatisfiable),
            "{frag}"
        );
        let mut k = vec![ty as u8];
        k.extend_from_slice(&hex::decode(hash).unwrap());
        let with = Psbt::parse(&signed)
            .unwrap()
            .set_input_record_to_vec(0, &k, &preimage)
            .unwrap();
        let r = d.finalize_psbt_input(&Psbt::parse(&with).unwrap(), 0, 0, 0);
        check_generic(&with, &r);
        verify_final(&r.unwrap(), &spk);
    }

    // descriptor_tests.cpp lines 1185 to 1189: both timelocks, under
    // sh(wsh()): signable with nLockTime 1000 and nSequence 2 only
    let x2 = "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L";
    let d = Descriptor::parse(&format!(
        "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,{xprv},{x2}/0),n:older(2)))))"
    ))
    .unwrap();
    let spk = d.script_pubkey(0, 0).unwrap();
    for (locktime, sequence, ok) in [(1000, 1, false), (999, 2, false), (1000, 2, true)] {
        let start = spend_psbt(&spk, sequence, locktime);
        let updated = d
            .update_psbt_input(&Psbt::parse(&start).unwrap(), 0, 0, 0)
            .unwrap();
        let (signed, _) = Psbt::parse(&updated).unwrap().sign_to_vec(&key).unwrap();
        let r = d.finalize_psbt_input(&Psbt::parse(&signed).unwrap(), 0, 0, 0);
        check_generic(&signed, &r);
        match r {
            Ok(fin) => {
                assert!(ok);
                verify_final(&fin, &spk);
            }
            Err(e) => {
                assert!(!ok);
                assert_eq!(e, Error::Descriptor(DescriptorError::Unsatisfiable));
            }
        }
    }

    // descriptor_tests.cpp lines 1213 and 1214: a tapscript leaf with a
    // hash lock, a key and older(42); the other leaf needs two signatures
    // and has one key
    let d = Descriptor::parse("tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),v:pk(KykUPmR5967F4URzMUeCv9kNMU9CNRWycrPmx3ZvfkWoQLabbimL)),older(42)),multi_a(2,adf586a32ad4b0674a86022b000348b681b4c97a811f67eefe4a6e066e55080c,KztMyyi1pXUtuZfJSB7JzVdmJMAz7wfGVFoSRUR5CVZxXxULXuGR)})").unwrap();
    let spk = d.script_pubkey(0, 0).unwrap();
    let keys = [
        "KykUPmR5967F4URzMUeCv9kNMU9CNRWycrPmx3ZvfkWoQLabbimL",
        "KztMyyi1pXUtuZfJSB7JzVdmJMAz7wfGVFoSRUR5CVZxXxULXuGR",
    ]
    .map(|w| decode_wif(w).unwrap().0);
    let mut k = vec![input::HASH256 as u8];
    k.extend_from_slice(
        &hex::decode("ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588").unwrap(),
    );
    for (sequence, ok) in [(0xffff_fffd, false), (42, true)] {
        let start = spend_psbt(&spk, sequence, 0);
        let mut cur = d
            .update_psbt_input(&Psbt::parse(&start).unwrap(), 0, 0, 0)
            .unwrap();
        for key in &keys {
            cur = Psbt::parse(&cur).unwrap().sign_to_vec(key).unwrap().0;
        }
        let cur = Psbt::parse(&cur)
            .unwrap()
            .set_input_record_to_vec(0, &k, &preimage)
            .unwrap();
        let r = d.finalize_psbt_input(&Psbt::parse(&cur).unwrap(), 0, 0, 0);
        check_generic(&cur, &r);
        match r {
            Ok(fin) => {
                assert!(ok);
                verify_final(&fin, &spk);
            }
            Err(e) => {
                assert!(!ok);
                assert_eq!(e, Error::Descriptor(DescriptorError::Unsatisfiable));
            }
        }
    }
}

#[test]
fn generic_finalizer_pk_h() {
    // a pk_h() names its key by hash: the generic finalizer finds it among
    // the input's signatures and derivations (keys of descriptor_tests.cpp
    // line 1213)
    use crate::psbt::Psbt;
    let (k1, k2) = (
        "KykUPmR5967F4URzMUeCv9kNMU9CNRWycrPmx3ZvfkWoQLabbimL",
        "KztMyyi1pXUtuZfJSB7JzVdmJMAz7wfGVFoSRUR5CVZxXxULXuGR",
    );
    let keys = [k1, k2].map(|w| decode_wif(w).unwrap().0);
    for desc in [
        format!("wsh(and_v(v:pkh({k1}),pk({k2})))"),
        format!(
            "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,and_v(v:pkh({k1}),pk({k2})))"
        ),
    ] {
        let d = Descriptor::parse(&desc).unwrap();
        let spk = d.script_pubkey(0, 0).unwrap();
        let start = spend_psbt(&spk, 0xffff_fffd, 0);
        let mut cur = d
            .update_psbt_input(&Psbt::parse(&start).unwrap(), 0, 0, 0)
            .unwrap();
        for (i, key) in keys.iter().enumerate() {
            let r = d.finalize_psbt_input(&Psbt::parse(&cur).unwrap(), 0, 0, 0);
            check_generic(&cur, &r);
            assert!(r.is_err(), "{desc} with {i} signatures");
            cur = Psbt::parse(&cur).unwrap().sign_to_vec(key).unwrap().0;
        }
        let r = d.finalize_psbt_input(&Psbt::parse(&cur).unwrap(), 0, 0, 0);
        check_generic(&cur, &r);
        verify_final(&r.unwrap(), &spk);
    }
}

#[test]
fn derived_scripts_and_addresses() {
    // BIP-382's sh(wsh(pkh())) vector: the redeem script is the P2WSH
    // output, whose program is the witness script's hash
    let d = Descriptor::parse(
        "sh(wsh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)))",
    )
    .unwrap();
    let out = &d.derive(0, 0).unwrap()[0];
    let ws = out.witness_script.as_ref().unwrap();
    let rs = out.redeem_script.as_ref().unwrap();
    assert_eq!(rs[..2], [0x00, 0x20]);
    assert_eq!(rs[2..], sha256_once(ws));
    assert_eq!(out.script_pubkey[2..22], hash160(rs));
    assert_eq!(out.out().name, "p2sh");
    // BIP-385's addr() vector writes back the address it was given
    let d = Descriptor::parse("addr(3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j)").unwrap();
    assert_eq!(
        d.address("bitcoin", 0, 0).unwrap(),
        "3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j"
    );
    // pk() has no address
    let d =
        Descriptor::parse("pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)")
            .unwrap();
    assert_eq!(
        d.address("bitcoin", 0, 0).unwrap_err(),
        Error::UnsupportedFormat
    );
    // a taproot tree's leaves come out depth-first with their depths
    let (desc, expected) = BIP386_VALID[4];
    let d = Descriptor::parse(desc).unwrap();
    let out = &d.derive(0, 0).unwrap()[0];
    assert_eq!(hexstr::encode(&out.script_pubkey), expected[0][0]);
    let depths: Vec<u8> = out.tap_leaves.iter().map(|(depth, _)| *depth).collect();
    assert_eq!(depths, [1, 3, 3, 2]);
    assert_eq!(
        out.internal_key.unwrap(),
        hexstr::decode("a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd").unwrap()
            [..]
    );
    // Debug never shows a private key
    let d =
        Descriptor::parse("wpkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)").unwrap();
    assert!(d.has_private_keys());
    assert_eq!(
        format!("{d:?}"),
        "Descriptor(\"wpkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)\")"
    );
    assert!(
        d.to_string()
            .starts_with("wpkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)#")
    );
}

/// BIP-381 valid descriptors: the scripts of indices 0, 1, 2...
const BIP381_VALID: &[(&str, &[&[&str]])] = &[
    (
        "pk(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
        &[&["2103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bdac"]],
    ),
    (
        "pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&["2103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bdac"]],
    ),
    (
        "pkh([deadbeef/1/2'/3/4']L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
        &[&["76a9149a1c78a507689f6f54b847ad1cef1e614ee23f1e88ac"]],
    ),
    (
        "pkh([deadbeef/1/2'/3/4']03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&["76a9149a1c78a507689f6f54b847ad1cef1e614ee23f1e88ac"]],
    ),
    (
        "pkh([deadbeef/1/2h/3/4h]03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&["76a9149a1c78a507689f6f54b847ad1cef1e614ee23f1e88ac"]],
    ),
    (
        "pk(5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss)",
        &[&[
            "4104a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235ac",
        ]],
    ),
    (
        "pk(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
        &[&[
            "4104a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235ac",
        ]],
    ),
    (
        "pkh(5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss)",
        &[&["76a914b5bd079c4d57cc7fc28ecf8213a6b791625b818388ac"]],
    ),
    (
        "pkh(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
        &[&["76a914b5bd079c4d57cc7fc28ecf8213a6b791625b818388ac"]],
    ),
    (
        "sh(pk(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1))",
        &[&["a9141857af51a5e516552b3086430fd8ce55f7c1a52487"]],
    ),
    (
        "sh(pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
        &[&["a9141857af51a5e516552b3086430fd8ce55f7c1a52487"]],
    ),
    (
        "sh(pkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1))",
        &[&["a9141a31ad23bf49c247dd531a623c2ef57da3c400c587"]],
    ),
    (
        "sh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
        &[&["a9141a31ad23bf49c247dd531a623c2ef57da3c400c587"]],
    ),
    (
        "pkh(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0)",
        &[&["76a914ebdc90806a9c4356c1c88e42216611e1cb4c1c1788ac"]],
    ),
    (
        "pkh([bd16bee5/2147483647h]xpub69H7F5dQzmVd3vPuLKtcXJziMEQByuDidnX3YdwgtNsecY5HRGtAAQC5mXTt4dsv9RzyjgDjAQs9VGVV6ydYCHnprc9vvaA5YtqWyL6hyds/0)",
        &[&["76a914ebdc90806a9c4356c1c88e42216611e1cb4c1c1788ac"]],
    ),
    (
        "pk(xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0)",
        &[&["210379e45b3cf75f9c5f9befd8e9506fb962f6a9d185ac87001ec44a8d3df8d4a9e3ac"]],
    ),
    (
        "pk(xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0)",
        &[&["210379e45b3cf75f9c5f9befd8e9506fb962f6a9d185ac87001ec44a8d3df8d4a9e3ac"]],
    ),
];
/// BIP-381 invalid descriptors.
const BIP381_INVALID: &[&str] = &[
    "pk(pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
    "pkh(pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
    "sh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
    "sh(sh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)))",
];
/// BIP-382 valid descriptors: the scripts of indices 0, 1, 2...
const BIP382_VALID: &[(&str, &[&[&str]])] = &[
    (
        "wpkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
        &[&["00149a1c78a507689f6f54b847ad1cef1e614ee23f1e"]],
    ),
    (
        "wpkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&["00149a1c78a507689f6f54b847ad1cef1e614ee23f1e"]],
    ),
    (
        "wpkh([ffffffff/13']xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt/1/2/0)",
        &[&["0014326b2249e3a25d5dc60935f044ee835d090ba859"]],
    ),
    (
        "wpkh([ffffffff/13']xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH/1/2/*)",
        &[
            &["0014326b2249e3a25d5dc60935f044ee835d090ba859"],
            &["0014af0bd98abc2f2cae66e36896a39ffe2d32984fb7"],
            &["00141fa798efd1cbf95cebf912c031b8a4a6e9fb9f27"],
        ],
    ),
    (
        "sh(wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/10/20/30/40/*'))",
        &[
            &["a9149a4d9901d6af519b2a23d4a2f51650fcba87ce7b87"],
            &["a914bed59fc0024fae941d6e20a3b44a109ae740129287"],
            &["a9148483aa1116eb9c05c482a72bada4b1db24af654387"],
        ],
    ),
    (
        "sh(wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/10/20/30/40/*h))",
        &[
            &["a9149a4d9901d6af519b2a23d4a2f51650fcba87ce7b87"],
            &["a914bed59fc0024fae941d6e20a3b44a109ae740129287"],
            &["a9148483aa1116eb9c05c482a72bada4b1db24af654387"],
        ],
    ),
    (
        "wsh(pkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1))",
        &[&["0020338e023079b91c58571b20e602d7805fb808c22473cbc391a41b1bd3a192e75b"]],
    ),
    (
        "wsh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
        &[&["0020338e023079b91c58571b20e602d7805fb808c22473cbc391a41b1bd3a192e75b"]],
    ),
    (
        "wsh(pk(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1))",
        &[&["00202e271faa2325c199d25d22e1ead982e45b64eeb4f31e73dbdf41bd4b5fec23fa"]],
    ),
    (
        "wsh(pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
        &[&["00202e271faa2325c199d25d22e1ead982e45b64eeb4f31e73dbdf41bd4b5fec23fa"]],
    ),
    (
        "sh(wsh(pkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)))",
        &[&["a914b61b92e2ca21bac1e72a3ab859a742982bea960a87"]],
    ),
    (
        "sh(wsh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)))",
        &[&["a914b61b92e2ca21bac1e72a3ab859a742982bea960a87"]],
    ),
];
/// BIP-382 invalid descriptors.
const BIP382_INVALID: &[&str] = &[
    "wpkh(5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss)",
    "sh(wpkh(5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss))",
    "wpkh(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
    "sh(wpkh(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235))",
    "wsh(pk(5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss))",
    "wsh(pk(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235))",
    "wsh(wpkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
    "wsh(wsh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)))",
    "sh(wsh(wsh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))))",
    "wpkh(wsh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)))",
    "wsh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
];
/// BIP-383 valid descriptors: the scripts of indices 0, 1, 2...
const BIP383_VALID: &[(&str, &[&[&str]])] = &[
    (
        "multi(1,L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1,5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss)",
        &[&[
            "512103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd4104a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea23552ae",
        ]],
    ),
    (
        "multi(1,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
        &[&[
            "512103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd4104a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea23552ae",
        ]],
    ),
    (
        "sortedmulti(1,04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&[
            "512103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd4104a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea23552ae",
        ]],
    ),
    (
        "sh(multi(2,[00000000/111'/222]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0))",
        &[&["a91445a9a622a8b0a1269944be477640eedc447bbd8487"]],
    ),
    (
        "sortedmulti(2,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0/0/*)",
        &[
            &[
                "5221025d5fc65ebb8d44a5274b53bac21ff8307fec2334a32df05553459f8b1f7fe1b62102fbd47cc8034098f0e6a94c6aeee8528abf0a2153a5d8e46d325b7284c046784652ae",
            ],
            &[
                "52210264fd4d1f5dea8ded94c61e9641309349b62f27fbffe807291f664e286bfbe6472103f4ece6dfccfa37b211eb3d0af4d0c61dba9ef698622dc17eecdf764beeb005a652ae",
            ],
            &[
                "5221022ccabda84c30bad578b13c89eb3b9544ce149787e5b538175b1d1ba259cbb83321024d902e1a2fc7a8755ab5b694c575fce742c48d9ff192e63df5193e4c7afe1f9c52ae",
            ],
        ],
    ),
    (
        "wsh(multi(2,xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0,xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt/1/2/*,xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/10/20/30/40/*'))",
        &[
            &["0020b92623201f3bb7c3771d45b2ad1d0351ea8fbf8cfe0a0e570264e1075fa1948f"],
            &["002036a08bbe4923af41cf4316817c93b8d37e2f635dd25cfff06bd50df6ae7ea203"],
            &["0020a96e7ab4607ca6b261bfe3245ffda9c746b28d3f59e83d34820ec0e2b36c139c"],
        ],
    ),
    (
        "sh(wsh(multi(16,03669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0362a74e399c39ed5593852a30147f2959b56bb827dfa3e60e464b02ccf87dc5e8,0261345b53de74a4d721ef877c255429961b7e43714171ac06168d7e08c542a8b8,02da72e8b46901a65d4374fe6315538d8f368557dda3a1dcf9ea903f3afe7314c8,0318c82dd0b53fd3a932d16e0ba9e278fcc937c582d5781be626ff16e201f72286,0297ccef1ef99f9d73dec9ad37476ddb232f1238aff877af19e72ba04493361009,02e502cfd5c3f972fe9a3e2a18827820638f96b6f347e54d63deb839011fd5765d,03e687710f0e3ebe81c1037074da939d409c0025f17eb86adb9427d28f0f7ae0e9,02c04d3a5274952acdbc76987f3184b346a483d43be40874624b29e3692c1df5af,02ed06e0f418b5b43a7ec01d1d7d27290fa15f75771cb69b642a51471c29c84acd,036d46073cbb9ffee90473f3da429abc8de7f8751199da44485682a989a4bebb24,02f5d1ff7c9029a80a4e36b9a5497027ef7f3e73384a4a94fbfe7c4e9164eec8bc,02e41deffd1b7cce11cde209a781adcffdabd1b91c0ba0375857a2bfd9302419f3,02d76625f7956a7fc505ab02556c23ee72d832f1bac391bcd2d3abce5710a13d06,0399eb0a5487515802dc14544cf10b3666623762fbed2ec38a3975716e2c29c232)))",
        &[&["a9147fc63e13dc25e8a95a3cee3d9a714ac3afd96f1e87"]],
    ),
    (
        "wsh(multi(20,KzoAz5CanayRKex3fSLQ2BwJpN7U52gZvxMyk78nDMHuqrUxuSJy,KwGNz6YCCQtYvFzMtrC6D3tKTKdBBboMrLTsjr2NYVBwapCkn7Mr,KxogYhiNfwxuswvXV66eFyKcCpm7dZ7TqHVqujHAVUjJxyivxQ9X,L2BUNduTSyZwZjwNHynQTF14mv2uz2NRq5n5sYWTb4FkkmqgEE9f,L1okJGHGn1kFjdXHKxXjwVVtmCMR2JA5QsbKCSpSb7ReQjezKeoD,KxDCNSST75HFPaW5QKpzHtAyaCQC7p9Vo3FYfi2u4dXD1vgMiboK,L5edQjFtnkcf5UWURn6UuuoFrabgDQUHdheKCziwN42aLwS3KizU,KzF8UWFcEC7BYTq8Go1xVimMkDmyNYVmXV5PV7RuDicvAocoPB8i,L3nHUboKG2w4VSJ5jYZ5CBM97oeK6YuKvfZxrefdShECcjEYKMWZ,KyjHo36dWkYhimKmVVmQTq3gERv3pnqA4xFCpvUgbGDJad7eS8WE,KwsfyHKRUTZPQtysN7M3tZ4GXTnuov5XRgjdF2XCG8faAPmFruRF,KzCUbGhN9LJhdeFfL9zQgTJMjqxdBKEekRGZX24hXdgCNCijkkap,KzgpMBwwsDLwkaC5UrmBgCYaBD2WgZ7PBoGYXR8KT7gCA9UTN5a3,KyBXTPy4T7YG4q9tcAM3LkvfRpD1ybHMvcJ2ehaWXaSqeGUxEdkP,KzJDe9iwJRPtKP2F2AoN6zBgzS7uiuAwhWCfGdNeYJ3PC1HNJ8M8,L1xbHrxynrqLKkoYc4qtoQPx6uy5qYXR5ZDYVYBSRmCV5piU3JG9,KzRedjSwMggebB3VufhbzpYJnvHfHe9kPJSjCU5QpJdAW3NSZxYS,Kyjtp5858xL7JfeV4PNRCKy2t6XvgqNNepArGY9F9F1SSPqNEMs3,L2D4RLHPiHBidkHS8ftx11jJk1hGFELvxh8LoxNQheaGT58dKenW,KyLPZdwY4td98bKkXqEXTEBX3vwEYTQo1yyLjX2jKXA63GBpmSjv))",
        &[&["0020376bd8344b8b6ebe504ff85ef743eaa1aa9272178223bcb6887e9378efb341ac"]],
    ),
    (
        "sh(wsh(multi(20,KzoAz5CanayRKex3fSLQ2BwJpN7U52gZvxMyk78nDMHuqrUxuSJy,KwGNz6YCCQtYvFzMtrC6D3tKTKdBBboMrLTsjr2NYVBwapCkn7Mr,KxogYhiNfwxuswvXV66eFyKcCpm7dZ7TqHVqujHAVUjJxyivxQ9X,L2BUNduTSyZwZjwNHynQTF14mv2uz2NRq5n5sYWTb4FkkmqgEE9f,L1okJGHGn1kFjdXHKxXjwVVtmCMR2JA5QsbKCSpSb7ReQjezKeoD,KxDCNSST75HFPaW5QKpzHtAyaCQC7p9Vo3FYfi2u4dXD1vgMiboK,L5edQjFtnkcf5UWURn6UuuoFrabgDQUHdheKCziwN42aLwS3KizU,KzF8UWFcEC7BYTq8Go1xVimMkDmyNYVmXV5PV7RuDicvAocoPB8i,L3nHUboKG2w4VSJ5jYZ5CBM97oeK6YuKvfZxrefdShECcjEYKMWZ,KyjHo36dWkYhimKmVVmQTq3gERv3pnqA4xFCpvUgbGDJad7eS8WE,KwsfyHKRUTZPQtysN7M3tZ4GXTnuov5XRgjdF2XCG8faAPmFruRF,KzCUbGhN9LJhdeFfL9zQgTJMjqxdBKEekRGZX24hXdgCNCijkkap,KzgpMBwwsDLwkaC5UrmBgCYaBD2WgZ7PBoGYXR8KT7gCA9UTN5a3,KyBXTPy4T7YG4q9tcAM3LkvfRpD1ybHMvcJ2ehaWXaSqeGUxEdkP,KzJDe9iwJRPtKP2F2AoN6zBgzS7uiuAwhWCfGdNeYJ3PC1HNJ8M8,L1xbHrxynrqLKkoYc4qtoQPx6uy5qYXR5ZDYVYBSRmCV5piU3JG9,KzRedjSwMggebB3VufhbzpYJnvHfHe9kPJSjCU5QpJdAW3NSZxYS,Kyjtp5858xL7JfeV4PNRCKy2t6XvgqNNepArGY9F9F1SSPqNEMs3,L2D4RLHPiHBidkHS8ftx11jJk1hGFELvxh8LoxNQheaGT58dKenW,KyLPZdwY4td98bKkXqEXTEBX3vwEYTQo1yyLjX2jKXA63GBpmSjv)))",
        &[&["a914c2c9c510e9d7f92fd6131e94803a8d34a8ef675e87"]],
    ),
];
/// BIP-383 invalid descriptors.
const BIP383_INVALID: &[&str] = &[
    "sh(multi(16,03669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600,0362a74e399c39ed5593852a30147f2959b56bb827dfa3e60e464b02ccf87dc5e8,0261345b53de74a4d721ef877c255429961b7e43714171ac06168d7e08c542a8b8,02da72e8b46901a65d4374fe6315538d8f368557dda3a1dcf9ea903f3afe7314c8,0318c82dd0b53fd3a932d16e0ba9e278fcc937c582d5781be626ff16e201f72286,0297ccef1ef99f9d73dec9ad37476ddb232f1238aff877af19e72ba04493361009,02e502cfd5c3f972fe9a3e2a18827820638f96b6f347e54d63deb839011fd5765d,03e687710f0e3ebe81c1037074da939d409c0025f17eb86adb9427d28f0f7ae0e9,02c04d3a5274952acdbc76987f3184b346a483d43be40874624b29e3692c1df5af,02ed06e0f418b5b43a7ec01d1d7d27290fa15f75771cb69b642a51471c29c84acd,036d46073cbb9ffee90473f3da429abc8de7f8751199da44485682a989a4bebb24,02f5d1ff7c9029a80a4e36b9a5497027ef7f3e73384a4a94fbfe7c4e9164eec8bc,02e41deffd1b7cce11cde209a781adcffdabd1b91c0ba0375857a2bfd9302419f3,02d76625f7956a7fc505ab02556c23ee72d832f1bac391bcd2d3abce5710a13d06,0399eb0a5487515802dc14544cf10b3666623762fbed2ec38a3975716e2c29c232))",
    "multi(a,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
    "multi(0,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
    "multi(3,L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1,5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss)",
];
/// BIP-384 valid descriptors: the scripts of indices 0, 1, 2...
const BIP384_VALID: &[(&str, &[&[&str]])] = &[
    (
        "combo(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
        &[&[
            "2103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bdac",
            "76a9149a1c78a507689f6f54b847ad1cef1e614ee23f1e88ac",
            "00149a1c78a507689f6f54b847ad1cef1e614ee23f1e",
            "a91484ab21b1b2fd065d4504ff693d832434b6108d7b87",
        ]],
    ),
    (
        "combo(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
        &[&[
            "4104a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235ac",
            "76a914b5bd079c4d57cc7fc28ecf8213a6b791625b818388ac",
        ]],
    ),
    (
        "combo([01234567]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)",
        &[&[
            "2102d2b36900396c9282fa14628566582f206a5dd0bcc8d5e892611806cafb0301f0ac",
            "76a91431a507b815593dfc51ffc7245ae7e5aee304246e88ac",
            "001431a507b815593dfc51ffc7245ae7e5aee304246e",
            "a9142aafb926eb247cb18240a7f4c07983ad1f37922687",
        ]],
    ),
    (
        "combo(xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334/*)",
        &[
            &[
                "2102df12b7035bdac8e3bab862a3a83d06ea6b17b6753d52edecba9be46f5d09e076ac",
                "76a914f90e3178ca25f2c808dc76624032d352fdbdfaf288ac",
                "0014f90e3178ca25f2c808dc76624032d352fdbdfaf2",
                "a91408f3ea8c68d4a7585bf9e8bda226723f70e445f087",
            ],
            &[
                "21032869a233c9adff9a994e4966e5b821fd5bac066da6c3112488dc52383b4a98ecac",
                "76a914a8409d1b6dfb1ed2a3e8aa5e0ef2ff26b15b75b788ac",
                "0014a8409d1b6dfb1ed2a3e8aa5e0ef2ff26b15b75b7",
                "a91473e39884cb71ae4e5ac9739e9225026c99763e6687",
            ],
        ],
    ),
];
/// BIP-384 invalid descriptors.
const BIP384_INVALID: &[&str] = &[
    "sh(combo(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
    "wsh(combo(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
    "combo(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
];
/// BIP-385 valid descriptors: the scripts of indices 0, 1, 2...
const BIP385_VALID: &[(&str, &[&[&str]])] = &[
    ("raw(deadbeef)", &[&["deadbeef"]]),
    (
        "raw(512103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd4104a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea23552ae)",
        &[&[
            "512103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd4104a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea23552ae",
        ]],
    ),
    (
        "raw(a9149a4d9901d6af519b2a23d4a2f51650fcba87ce7b87)",
        &[&["a9149a4d9901d6af519b2a23d4a2f51650fcba87ce7b87"]],
    ),
    (
        "addr(3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j)",
        &[&["a914eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee87"]],
    ),
];
/// BIP-385 invalid descriptors.
const BIP385_INVALID: &[&str] = &[
    "raw(asdf)",
    "addr(asdf)",
    "sh(raw(deadbeef))",
    "wsh(raw(deadbeef))",
    "sh(addr(3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j))",
    "wsh(addr(3PUNyaW7M55oKWJ3kDukwk9bsKvryra15j))",
];
/// BIP-386 valid descriptors: the scripts of indices 0, 1, 2...
const BIP386_VALID: &[(&str, &[&[&str]])] = &[
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&["512077aab6e066f8a7419c5ab714c12c67d25007ed55a43cadcacb4d7a970a093f11"]],
    ),
    (
        "tr(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
        &[&["512077aab6e066f8a7419c5ab714c12c67d25007ed55a43cadcacb4d7a970a093f11"]],
    ),
    (
        "tr(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/0/*,pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/1/*))",
        &[
            &["512078bc707124daa551b65af74de2ec128b7525e10f374dc67b64e00ce0ab8b3e12"],
            &["512001f0a02a17808c20134b78faab80ef93ffba82261ccef0a2314f5d62b6438f11"],
            &["512021024954fcec88237a9386fce80ef2ced5f1e91b422b26c59ccfc174c8d1ad25"],
        ],
    ),
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,pk(669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0))",
        &[&["512017cf18db381d836d8923b1bdb246cfcd818da1a9f0e6e7907f187f0b2f937754"]],
    ),
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{pk(xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334/0),{{pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL),pk(02df12b7035bdac8e3bab862a3a83d06ea6b17b6753d52edecba9be46f5d09e076)},pk(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)}})",
        &[&["512071fff39599a7b78bc02623cbe814efebf1a404f5d8ad34ea80f213bd8943f574"]],
    ),
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,pkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1))",
        &[],
    ),
];
/// BIP-386 invalid descriptors.
const BIP386_INVALID: &[&str] = &[
    "tr(5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss)",
    "tr(04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235)",
    "wsh(tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
    "sh(tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
];
/// BIP-387 valid descriptors: the scripts of indices 0, 1, 2...
const BIP387_VALID: &[(&str, &[&[&str]])] = &[
    (
        "tr(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1,multi_a(1,KzoAz5CanayRKex3fSLQ2BwJpN7U52gZvxMyk78nDMHuqrUxuSJy))",
        &[&["5120eb5bd3894327d75093891cc3a62506df7d58ec137fcd104cdd285d67816074f3"]],
    ),
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,multi_a(1,669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0))",
        &[&["5120eb5bd3894327d75093891cc3a62506df7d58ec137fcd104cdd285d67816074f3"]],
    ),
    (
        "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,multi_a(2,[00000000/111'/222]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0))",
        &[&["51202eea93581594a43c0c8423b70dc112e5651df63984d108d4fc8ccd3b63b4eafa"]],
    ),
    (
        "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,sortedmulti_a(2,[00000000/111'/222]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0))",
        &[&["512016fa6a6ba7e98c54b5bf43b3144912b78a61b60b02f6a74172b8dcb35b12bc30"]],
    ),
    (
        "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,sortedmulti_a(2,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0/0/*))",
        &[
            &["5120abd47468515223f58a1a18edfde709a7a2aab2b696d59ecf8c34f0ba274ef772"],
            &["5120fe62e7ed20705bd1d3678e072bc999acb014f07795fa02cb8f25a7aa787e8cbd"],
            &["51201311093750f459039adaa2a5ed23b0f7a8ae2c2ffb07c5390ea37e2fb1050b41"],
        ],
    ),
    (
        "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,multi_a(2,xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0,xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt/1/2/*,xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/10/20/30/40/*'))",
        &[
            &["5120e4c8f2b0a7d3a688ac131cb03248c0d4b0a59bbd4f37211c848cfbd22a981192"],
            &["5120827faedaa21e52fca2ac83b53afd1ab7d4d1e6ce67ff42b19f2723d48b5a19ab"],
            &["5120647495ed09de61a3a324704f9203c130d655bf3141f9b748df8f7be7e9af55a4"],
        ],
    ),
];
/// BIP-387 invalid descriptors.
const BIP387_INVALID: &[&str] = &[
    "multi_a(1,03669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0)",
    "sh(multi_a(1,03669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0))",
    "wsh(multi_a(1,03669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0))",
    "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,multi_a(a,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
    "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,multi_a(0,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
    "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,multi_a(1,04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235))",
    "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,multi_a(3,L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1,5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss))",
];
/// BIP-389 multipath descriptors and what they expand into.
const BIP389_VALID: &[(&str, &[&str])] = &[
    (
        "pk(xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/<0;1>)",
        &[
            "pk(xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0)",
            "pk(xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/1)",
        ],
    ),
    (
        "pkh(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/<2147483647h;0>/0)",
        &[
            "pkh(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647h/0)",
            "pkh(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/0/0)",
        ],
    ),
    (
        "wpkh([ffffffff/13h]xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH/<1;3>/2/*)",
        &[
            "wpkh([ffffffff/13h]xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH/1/2/*)",
            "wpkh([ffffffff/13h]xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH/3/2/*)",
        ],
    ),
    (
        "multi(2,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/<1;2>/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/<3;4>/0/*)",
        &[
            "multi(2,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/3/0/*)",
            "multi(2,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/2/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/4/0/*)",
        ],
    ),
    (
        "pkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/<0;1;2>)",
        &[
            "pkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/0)",
            "pkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/1)",
            "pkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/2)",
        ],
    ),
    (
        "sh(multi(2,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/<1;2;3>/0/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0/*,xpub661MyMwAqRbcGDZQUKLqmWodYLcoBQnQH33yYkkF3jjxeLvY8qr2wWGEWkiKFaaQfJCoi3HeEq3Dc5DptfbCyjD38fNhSqtKc1UHaP4ba3t/0/0/<3;4;5>/*))",
        &[
            "sh(multi(2,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1/0/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0/*,xpub661MyMwAqRbcGDZQUKLqmWodYLcoBQnQH33yYkkF3jjxeLvY8qr2wWGEWkiKFaaQfJCoi3HeEq3Dc5DptfbCyjD38fNhSqtKc1UHaP4ba3t/0/0/3/*))",
            "sh(multi(2,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/2/0/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0/*,xpub661MyMwAqRbcGDZQUKLqmWodYLcoBQnQH33yYkkF3jjxeLvY8qr2wWGEWkiKFaaQfJCoi3HeEq3Dc5DptfbCyjD38fNhSqtKc1UHaP4ba3t/0/0/4/*))",
            "sh(multi(2,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3/0/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0/*,xpub661MyMwAqRbcGDZQUKLqmWodYLcoBQnQH33yYkkF3jjxeLvY8qr2wWGEWkiKFaaQfJCoi3HeEq3Dc5DptfbCyjD38fNhSqtKc1UHaP4ba3t/0/0/5/*))",
        ],
    ),
];
/// BIP-389 invalid descriptors.
const BIP389_INVALID: &[&str] = &[
    "pkh(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/<0;1>/<2;3>)",
    "pkh([deadbeef/<0;1>]xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/0)",
    "tr(xpub661MyMwAqRbcF3yVrV2KyYetLMYA5mCbv4BhrKwUrFE9LZM6JRR1AEt8Jq4V4C8LwtTke6YEEdCZqgXp85YRk2j74EfJKhe3QybQ9kcUjs4/<6;7;8;9>/*,{pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/<1;2;3>/0/*),pk(xpub661MyMwAqRbcGDZQUKLqmWodYLcoBQnQH33yYkkF3jjxeLvY8qr2wWGEWkiKFaaQfJCoi3HeEq3Dc5DptfbCyjD38fNhSqtKc1UHaP4ba3t/0/0/<3;4;5>/*)})",
    "sh(multi(2,xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/<1;2;3>/0/*,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0/*,xprv9s21ZrQH143K3jUwNHoqQNrtzJnJmx4Yup8NkNLdVQCymYbPbJXnPhwkfTfxZfptcs3rLAPUXS39oDLgrNKQGwbGsEmJJ8BU3RzQuvShEG4/0/0/<3;4>/*))",
    "wpkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/<>/*)",
    "wpkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/0>/*)",
    "wpkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/<0/*)",
    "wpkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/<0;>/*)",
];
/// BIP-380 checksum cases: the descriptor and whether it is valid.
const BIP380_CHECKSUM: &[(&str, bool)] = &[
    ("raw(deadbeef)#89f8spxm", true),
    ("raw(deadbeef)", true),
    ("raw(deadbeef)#", false),
    ("raw(deadbeef)#89f8spxmx", false),
    ("raw(deadbeef)#89f8spx", false),
    ("raw(deedbeef)#89f8spxm", false),
    ("raw(deedbeef)##9f8spxm", false),
    ("raw(Ü)#00000000", false),
];
/// BIP-380 valid key expressions.
const BIP380_VALID_KEYS: &[&str] = &[
    "0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235",
    "[deadbeef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "[deadbeef/0'/0'/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "[deadbeef/0'/0h/0']0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss",
    "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1",
    "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
    "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
    "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3/4/5",
    "[deadbeef/0h/1h/2h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3/4/5/*",
    "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3h/4h/5h/*",
    "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3h/4h/5h/*h",
    "[deadbeef/0h/1h/2]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/3h/4h/5h/*h",
    "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
    "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
    "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3/4/5",
    "[deadbeef/0h/1h/2h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3/4/5/*",
    "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3h/4h/5h/*",
    "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3h/4h/5h/*h",
    "[deadbeef/0h/1h/2]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3h/4h/5h/*h",
];
/// BIP-380 invalid key expressions.
const BIP380_INVALID_KEYS: &[&str] = &[
    "[deadbeef/0h/0h/0h/*]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "[deadbeef/0h/0h/0h/]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "[deadbef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "[deadbeeef/0h/0h/0h]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "[deadbeef/0f/0f/0f]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "[deadbeef/-0/-0/-0]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "[deadbeef/0H/0H/0H]0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600",
    "[deadbeef/0h/1h/2]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/3H/4h/5h/*H",
    "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1/0",
    "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1/*",
    "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483648",
    "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/1aa",
    "[aaaaaaaa][aaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
    "aaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
    "[gaaaaaaa]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0",
    "[deadbeef]",
];

/// BIP-390 valid descriptors with the scripts of indices 0, 1 and 2 (one
/// script for a descriptor without a wildcard).
const BIP390_VALID: &[(&str, &[&[&str]])] = &[
    (
        "rawtr(musig(KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74sHUHy8S,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
        &[&["5120789d937bade6673538f3e28d8368dda4d0512f94da44cf477a505716d26a1575"]],
    ),
    (
        "tr(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
        &[&["512079e6c3e628c9bfbce91de6b7fb28e2aec7713d377cf260ab599dcbc40e542312"]],
    ),
    (
        "rawtr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*)",
        &[
            &["51209508c08832f3bb9d5e8baf8cb5cfa3669902e2f2da19acea63ff47b93faa9bfc"],
            &["51205ca1102663025a83dd9b5dbc214762c5a6309af00d48167d2d6483808525a298"],
            &["51207dbed1b89c338df6a1ae137f133a19cae6e03d481196ee6f1a5c7d1aeb56b166"],
        ],
    ),
    (
        "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*,pk(f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9))",
        &[
            &["51201d377b637b5c73f670f5c8a96a2c0bb0d1a682a1fca6aba91fe673501a189782"],
            &["51208950c83b117a6c208d5205ffefcf75b187b32512eb7f0d8577db8d9102833036"],
            &["5120a49a477c61df73691b77fcd563a80a15ea67bb9c75470310ce5c0f25918db60d"],
        ],
    ),
    (
        "tr(f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,pk(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*))",
        &[
            &["512068983d461174afc90c26f3b2821d8a9ced9534586a756763b68371a404635cc8"],
            &["5120368e2d864115181bdc8bb5dc8684be8d0760d5c33315570d71a21afce4afd43e"],
            &["512097a1e6270b33ad85744677418bae5f59ea9136027223bc6e282c47c167b471d5"],
        ],
    ),
    (
        "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1)/2)",
        &[&["5120a17ceacd6422bd5ffd9f165807b254b7d68ad39f179cc4f11545a6835227e97c"]],
    ),
];

/// BIP-390 invalid descriptors.
const BIP390_INVALID: &[&str] = &[
    "pk(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
    "pkh(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
    "wpkh(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
    "combo(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
    "sh(wpkh(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66)))",
    "sh(wsh(pk(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))))",
    "wsh(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
    "sh(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
    "tr(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66)/0/0)",
    "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*)",
    "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/<0;1>,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/<2;3>)",
    "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0h/*)",
    "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*h)",
    "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/*)/1/2)",
];

/// Bitcoin Core `descriptor_tests.cpp` `Check` cases: private form, public form,
/// normalized public form, and the scripts of indices 0, 1, 2...
const CORE_CHECK: &[(&str, &str, &str, &[&[&str]])] = &[
    // descriptor_tests.cpp line 660
    (
        "combo(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
        "combo(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        "combo(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&[
            "2103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bdac",
            "76a9149a1c78a507689f6f54b847ad1cef1e614ee23f1e88ac",
            "00149a1c78a507689f6f54b847ad1cef1e614ee23f1e",
            "a91484ab21b1b2fd065d4504ff693d832434b6108d7b87",
        ]],
    ),
    // descriptor_tests.cpp line 661
    (
        "pk(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
        "pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        "pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&["2103a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bdac"]],
    ),
    // descriptor_tests.cpp line 662
    (
        "pkh([deadbeef/1/2'/3/4']L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
        "pkh([deadbeef/1/2'/3/4']03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        "pkh([deadbeef/1/2h/3/4h]03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&["76a9149a1c78a507689f6f54b847ad1cef1e614ee23f1e88ac"]],
    ),
    // descriptor_tests.cpp line 663
    (
        "wpkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
        "wpkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        "wpkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&["00149a1c78a507689f6f54b847ad1cef1e614ee23f1e"]],
    ),
    // descriptor_tests.cpp line 664
    (
        "sh(wpkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1))",
        "sh(wpkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
        "sh(wpkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
        &[&["a91484ab21b1b2fd065d4504ff693d832434b6108d7b87"]],
    ),
    // descriptor_tests.cpp line 665
    (
        "tr(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1)",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd)",
        &[&["512077aab6e066f8a7419c5ab714c12c67d25007ed55a43cadcacb4d7a970a093f11"]],
    ),
    // descriptor_tests.cpp line 685
    (
        "sh(pkh(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1))",
        "sh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
        "sh(pkh(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
        &[&["a9141a31ad23bf49c247dd531a623c2ef57da3c400c587"]],
    ),
    // descriptor_tests.cpp line 690
    (
        "tr(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5,{pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5),{pk(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1),pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5)}})",
        "tr(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5,{pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5),{pk(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd),pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5)}})",
        "tr(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5,{pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5),{pk(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd),pk(03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5)}})",
        &[&["51201497ae16f30dacb88523ed9301bff17773b609e8a90518a3f96ea328a47d1500"]],
    ),
    // descriptor_tests.cpp line 695
    (
        "pkh(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0)",
        "pkh(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/2147483647'/0)",
        "pkh([bd16bee5/2147483647h]xpub69H7F5dQzmVd3vPuLKtcXJziMEQByuDidnX3YdwgtNsecY5HRGtAAQC5mXTt4dsv9RzyjgDjAQs9VGVV6ydYCHnprc9vvaA5YtqWyL6hyds/0)",
        &[&["76a914ebdc90806a9c4356c1c88e42216611e1cb4c1c1788ac"]],
    ),
    // descriptor_tests.cpp line 698
    (
        "sh(wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/10/20/30/40/*'))",
        "sh(wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/10/20/30/40/*'))",
        "sh(wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/10/20/30/40/*h))",
        &[
            &["a9149a4d9901d6af519b2a23d4a2f51650fcba87ce7b87"],
            &["a914bed59fc0024fae941d6e20a3b44a109ae740129287"],
            &["a9148483aa1116eb9c05c482a72bada4b1db24af654387"],
        ],
    ),
    // descriptor_tests.cpp line 699
    (
        "combo(xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334/*)",
        "combo(xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV/*)",
        "combo(xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV/*)",
        &[
            &[
                "2102df12b7035bdac8e3bab862a3a83d06ea6b17b6753d52edecba9be46f5d09e076ac",
                "76a914f90e3178ca25f2c808dc76624032d352fdbdfaf288ac",
                "0014f90e3178ca25f2c808dc76624032d352fdbdfaf2",
                "a91408f3ea8c68d4a7585bf9e8bda226723f70e445f087",
            ],
            &[
                "21032869a233c9adff9a994e4966e5b821fd5bac066da6c3112488dc52383b4a98ecac",
                "76a914a8409d1b6dfb1ed2a3e8aa5e0ef2ff26b15b75b788ac",
                "0014a8409d1b6dfb1ed2a3e8aa5e0ef2ff26b15b75b7",
                "a91473e39884cb71ae4e5ac9739e9225026c99763e6687",
            ],
        ],
    ),
    // descriptor_tests.cpp line 700
    (
        "tr(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/0/*,pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/1/*))",
        "tr(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/0/*,pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1/*))",
        "tr(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/0/*,pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1/*))",
        &[
            &["512078bc707124daa551b65af74de2ec128b7525e10f374dc67b64e00ce0ab8b3e12"],
            &["512001f0a02a17808c20134b78faab80ef93ffba82261ccef0a2314f5d62b6438f11"],
            &["512021024954fcec88237a9386fce80ef2ced5f1e91b422b26c59ccfc174c8d1ad25"],
        ],
    ),
    // descriptor_tests.cpp line 702
    (
        "wsh(multi(1,xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334/0,L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1))",
        "wsh(multi(1,xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV/0,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
        "wsh(multi(1,xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV/0,03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
        &[&["0020cb155486048b23a6da976d4c6fe071a2dbc8a7b57aaf225b8955f2e2a27b5f00"]],
    ),
    // descriptor_tests.cpp line 710
    (
        "pkh([01234567/10/20]xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0)",
        "pkh([01234567/10/20]xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/2147483647'/0)",
        "pkh([01234567/10/20/2147483647h]xpub69H7F5dQzmVd3vPuLKtcXJziMEQByuDidnX3YdwgtNsecY5HRGtAAQC5mXTt4dsv9RzyjgDjAQs9VGVV6ydYCHnprc9vvaA5YtqWyL6hyds/0)",
        &[&["76a914ebdc90806a9c4356c1c88e42216611e1cb4c1c1788ac"]],
    ),
    // descriptor_tests.cpp line 1058
    (
        "tr(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1,pk(KzoAz5CanayRKex3fSLQ2BwJpN7U52gZvxMyk78nDMHuqrUxuSJy))",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,pk(669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0))",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,pk(669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0))",
        &[&["512017cf18db381d836d8923b1bdb246cfcd818da1a9f0e6e7907f187f0b2f937754"]],
    ),
    // descriptor_tests.cpp line 1059
    (
        "tr(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1,multi_a(1,KzoAz5CanayRKex3fSLQ2BwJpN7U52gZvxMyk78nDMHuqrUxuSJy))",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,multi_a(1,669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0))",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,multi_a(1,669b8afcec803a0d323e9a17f3ea8e68e8abe5a278020a929adbec52421adbd0))",
        &[&["5120eb5bd3894327d75093891cc3a62506df7d58ec137fcd104cdd285d67816074f3"]],
    ),
    // descriptor_tests.cpp line 1092
    (
        "sh(multi(2,[00000000/111'/222]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0))#ggrsrxfy",
        "sh(multi(2,[00000000/111'/222]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0))#tjg09x5t",
        "sh(multi(2,[00000000/111h/222]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0))#hgmsckna",
        &[&["a91445a9a622a8b0a1269944be477640eedc447bbd8487"]],
    ),
    // descriptor_tests.cpp line 1206
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,pkh(L1NKM8dVA1h52mwDrmk1YreTWkAZZTu2vmKLpmLEbFRqGQYjHeEV))",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,pkh(30a6069f344fb784a2b4c99540a91ee727c91e3a25ef6aae867d9c65b5f23529))",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,pkh(30a6069f344fb784a2b4c99540a91ee727c91e3a25ef6aae867d9c65b5f23529))",
        &[&["51201e9875f690f5847404e4c5951e2f029887df0525691ee11a682afd37b608aad4"]],
    ),
    // descriptor_tests.cpp line 1230
    (
        "rawtr(musig(KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74sHUHy8S,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
        "rawtr(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
        "rawtr(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
        &[&["5120789d937bade6673538f3e28d8368dda4d0512f94da44cf477a505716d26a1575"]],
    ),
    // descriptor_tests.cpp line 1231
    (
        "tr(musig(KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74sHUHy8S,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
        "tr(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
        "tr(musig(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,03dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659,023590a94e768f8e1815c2f24b4d80a8e3149316c3518ce7b7ad338368d038ca66))",
        &[&["512079e6c3e628c9bfbce91de6b7fb28e2aec7713d377cf260ab599dcbc40e542312"]],
    ),
    // descriptor_tests.cpp line 1232
    (
        "rawtr(musig(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/0/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0/*))",
        "rawtr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/0/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0/*))",
        "rawtr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/0/*,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0/*))",
        &[
            &["5120754ccfd18ed4051de3b1144b6145cad4b2999387338dfb85ec392f2963ceaa3a"],
            &["5120be80016576d2691ccc4077bc91d7ece4db34667d6e84829d5e08480cd4bc0b78"],
            &["5120b7139e2f8b92570ad96c40c3b5e6557a5194e288a96df6f29980523365239d58"],
        ],
    ),
    // descriptor_tests.cpp line 1233
    (
        "rawtr(musig(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*)",
        "rawtr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*)",
        "rawtr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*)",
        &[
            &["51209508c08832f3bb9d5e8baf8cb5cfa3669902e2f2da19acea63ff47b93faa9bfc"],
            &["51205ca1102663025a83dd9b5dbc214762c5a6309af00d48167d2d6483808525a298"],
            &["51207dbed1b89c338df6a1ae137f133a19cae6e03d481196ee6f1a5c7d1aeb56b166"],
        ],
    ),
    // descriptor_tests.cpp line 1234
    (
        "rawtr(musig(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/0,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/1)",
        "rawtr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/0,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/1)",
        "rawtr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/0,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/1)",
        &[&["51200e355f2bc9e754268e12bbd337499c2f7ffafc3101c41792709007b25a862532"]],
    ),
    // descriptor_tests.cpp line 1235
    (
        "tr(musig(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*,pk(KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74sHUHy8S))",
        "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*,pk(f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9))",
        "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*,pk(f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9))",
        &[
            &["51201d377b637b5c73f670f5c8a96a2c0bb0d1a682a1fca6aba91fe673501a189782"],
            &["51208950c83b117a6c208d5205ffefcf75b187b32512eb7f0d8577db8d9102833036"],
            &["5120a49a477c61df73691b77fcd563a80a15ea67bb9c75470310ce5c0f25918db60d"],
        ],
    ),
    // descriptor_tests.cpp line 1236
    (
        "tr(KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74sHUHy8S,pk(musig(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*))",
        "tr(f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,pk(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*))",
        "tr(f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,pk(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*))",
        &[
            &["512068983d461174afc90c26f3b2821d8a9ced9534586a756763b68371a404635cc8"],
            &["5120368e2d864115181bdc8bb5dc8684be8d0760d5c33315570d71a21afce4afd43e"],
            &["512097a1e6270b33ad85744677418bae5f59ea9136027223bc6e282c47c167b471d5"],
        ],
    ),
    // descriptor_tests.cpp line 1237
    (
        "tr(musig(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/1,xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/1)/2)",
        "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1)/2)",
        "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1)/2)",
        &[&["5120a17ceacd6422bd5ffd9f165807b254b7d68ad39f179cc4f11545a6835227e97c"]],
    ),
    // descriptor_tests.cpp line 1238
    (
        "rawtr(musig(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/1)",
        "rawtr(musig(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/2147483647'/0,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/1)",
        "rawtr(musig([bd16bee5/2147483647h]xpub69H7F5dQzmVd3vPuLKtcXJziMEQByuDidnX3YdwgtNsecY5HRGtAAQC5mXTt4dsv9RzyjgDjAQs9VGVV6ydYCHnprc9vvaA5YtqWyL6hyds/0,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/1)",
        &[&["5120ebf2bcce516ef6567a9001ce6e5dc43a02bb62d37b51d86d773fa96dcd3a8d4c"]],
    ),
    // descriptor_tests.cpp line 1243
    (
        "tr(musig([0f056943/86h/1h/0h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/1,[0f056943/86h/1h/0h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/1)/2)",
        "tr(musig([0f056943/86h/1h/0h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1,[0f056943/86h/1h/0h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1)/2)",
        "tr(musig([0f056943/86h/1h/0h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1,[0f056943/86h/1h/0h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1)/2)",
        &[&["5120a17ceacd6422bd5ffd9f165807b254b7d68ad39f179cc4f11545a6835227e97c"]],
    ),
    // descriptor_tests.cpp line 1246
    (
        "tr(musig(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/1,[0f056943/86h]xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/1)/2)",
        "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1,[0f056943/86h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1)/2)",
        "tr(musig(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1,[0f056943/86h]xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/1)/2)",
        &[&["5120a17ceacd6422bd5ffd9f165807b254b7d68ad39f179cc4f11545a6835227e97c"]],
    ),
    // descriptor_tests.cpp line 1174
    (
        "wsh(and_v(v:pk(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0),pk(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/1)))",
        "wsh(and_v(v:pk(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/2147483647'/0),pk(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/2147483647'/1)))",
        "wsh(and_v(v:pk([bd16bee5/2147483647h]xpub69H7F5dQzmVd3vPuLKtcXJziMEQByuDidnX3YdwgtNsecY5HRGtAAQC5mXTt4dsv9RzyjgDjAQs9VGVV6ydYCHnprc9vvaA5YtqWyL6hyds/0),pk([bd16bee5/2147483647h]xpub69H7F5dQzmVd3vPuLKtcXJziMEQByuDidnX3YdwgtNsecY5HRGtAAQC5mXTt4dsv9RzyjgDjAQs9VGVV6ydYCHnprc9vvaA5YtqWyL6hyds/1)))",
        &[&["0020cc001315f76b134f2027a7dff589fd9bbdfebc4691a77e0f589fafdadb01f662"]],
    ),
    // descriptor_tests.cpp line 1178
    (
        "wsh(and_v(v:ripemd160(095ff41131e5946f3c85f79e44adbcf8e27e080e),multi(1,xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0)))",
        "wsh(and_v(v:ripemd160(095ff41131e5946f3c85f79e44adbcf8e27e080e),multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0)))",
        "wsh(and_v(v:ripemd160(095ff41131e5946f3c85f79e44adbcf8e27e080e),multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0)))",
        &[&["0020acf425291b98a1d7e0d4690139442abc289175be32ef1f75945e339924246d73"]],
    ),
    // descriptor_tests.cpp line 1180
    (
        "sh(wsh(thresh(1,pkh(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd),a:and_n(multi(1,xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0),n:older(2)))))",
        "sh(wsh(thresh(1,pkh(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),a:and_n(multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0),n:older(2)))))",
        "sh(wsh(thresh(1,pkh(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),a:and_n(multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0),n:older(2)))))",
        &[&["a914767e9119ff3b3ac0cb6dcfe21de1842ccf85f1c487"]],
    ),
    // descriptor_tests.cpp line 1182
    (
        "wsh(thresh(1,pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc),a:pkh(xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0)))",
        "wsh(thresh(1,pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL),a:pkh(xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0)))",
        "wsh(thresh(1,pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL),a:pkh(xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0)))",
        &[&["00204a4528fbc0947e02e921b54bd476fc8cc2ebb5c6ae2ccf10ed29fe2937fb6892"]],
    ),
    // descriptor_tests.cpp line 1185
    (
        "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0),n:older(2)))))",
        "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0),n:older(2)))))",
        "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0),n:older(2)))))",
        &[&["a914099f400961f930d4c16c3b33c0e2a58ef53ac38f87"]],
    ),
    // descriptor_tests.cpp line 1187
    (
        "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0),n:older(2)))))",
        "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0),n:older(2)))))",
        "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0),n:older(2)))))",
        &[&["a914099f400961f930d4c16c3b33c0e2a58ef53ac38f87"]],
    ),
    // descriptor_tests.cpp line 1189
    (
        "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc,xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L/0),n:older(2)))))",
        "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0),n:older(2)))))",
        "sh(wsh(thresh(2,ndv:after(1000),a:and_n(multi(1,xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y/0),n:older(2)))))",
        &[&["a914099f400961f930d4c16c3b33c0e2a58ef53ac38f87"]],
    ),
    // descriptor_tests.cpp line 1191
    (
        "wsh(and_v(v:ripemd160(ff9aa1829c90d26e73301383f549e1497b7d6325),pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc)))",
        "wsh(and_v(v:ripemd160(ff9aa1829c90d26e73301383f549e1497b7d6325),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        "wsh(and_v(v:ripemd160(ff9aa1829c90d26e73301383f549e1497b7d6325),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        &[&["002001549deda34cbc4a5982263191380f522695a2ddc2f99fc3a65c736264bd6cab"]],
    ),
    // descriptor_tests.cpp line 1193
    (
        "wsh(and_v(v:ripemd160(ff9aa1829c90d26e73301383f549e1497b7d6325),pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc)))",
        "wsh(and_v(v:ripemd160(ff9aa1829c90d26e73301383f549e1497b7d6325),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        "wsh(and_v(v:ripemd160(ff9aa1829c90d26e73301383f549e1497b7d6325),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        &[&["002001549deda34cbc4a5982263191380f522695a2ddc2f99fc3a65c736264bd6cab"]],
    ),
    // descriptor_tests.cpp line 1195
    (
        "wsh(and_v(v:sha256(7426ba0604c3f8682c7016b44673f85c5bd9da2fa6c1080810cf53ae320c9863),pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc)))",
        "wsh(and_v(v:sha256(7426ba0604c3f8682c7016b44673f85c5bd9da2fa6c1080810cf53ae320c9863),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        "wsh(and_v(v:sha256(7426ba0604c3f8682c7016b44673f85c5bd9da2fa6c1080810cf53ae320c9863),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        &[&["002071f7283dbbb9a55ed43a54cda16ba0efd0f16dc48fe200f299e57bb5d7be8dd4"]],
    ),
    // descriptor_tests.cpp line 1196
    (
        "wsh(and_v(v:sha256(7426ba0604c3f8682c7016b44673f85c5bd9da2fa6c1080810cf53ae320c9863),pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc)))",
        "wsh(and_v(v:sha256(7426ba0604c3f8682c7016b44673f85c5bd9da2fa6c1080810cf53ae320c9863),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        "wsh(and_v(v:sha256(7426ba0604c3f8682c7016b44673f85c5bd9da2fa6c1080810cf53ae320c9863),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        &[&["002071f7283dbbb9a55ed43a54cda16ba0efd0f16dc48fe200f299e57bb5d7be8dd4"]],
    ),
    // descriptor_tests.cpp line 1198
    (
        "wsh(and_v(v:hash160(292e2df59e3a22109200beed0cdc84b12e66793e),pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc)))",
        "wsh(and_v(v:hash160(292e2df59e3a22109200beed0cdc84b12e66793e),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        "wsh(and_v(v:hash160(292e2df59e3a22109200beed0cdc84b12e66793e),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        &[&["00209b9d5b45735d0e15df5b41d6594602d3de472262f7b75edc6cf5f3e3fa4e3ae4"]],
    ),
    // descriptor_tests.cpp line 1199
    (
        "wsh(and_v(v:hash160(292e2df59e3a22109200beed0cdc84b12e66793e),pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc)))",
        "wsh(and_v(v:hash160(292e2df59e3a22109200beed0cdc84b12e66793e),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        "wsh(and_v(v:hash160(292e2df59e3a22109200beed0cdc84b12e66793e),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        &[&["00209b9d5b45735d0e15df5b41d6594602d3de472262f7b75edc6cf5f3e3fa4e3ae4"]],
    ),
    // descriptor_tests.cpp line 1201
    (
        "wsh(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc)))",
        "wsh(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        "wsh(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        &[&["0020cf62bf97baf977aec69cbc290c372899f913337a9093e8f066ab59b8657a365c"]],
    ),
    // descriptor_tests.cpp line 1202
    (
        "wsh(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc)))",
        "wsh(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        "wsh(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL)))",
        &[&["0020cf62bf97baf977aec69cbc290c372899f913337a9093e8f066ab59b8657a365c"]],
    ),
    // descriptor_tests.cpp line 1204
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,thresh(2,pk(L1NKM8dVA1h52mwDrmk1YreTWkAZZTu2vmKLpmLEbFRqGQYjHeEV),s:pk(Kz3iCBy3HNGP5CZWDsAMmnCMFNwqdDohudVN9fvkrN7tAkzKNtM7),adv:older(42)))",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,thresh(2,pk(30a6069f344fb784a2b4c99540a91ee727c91e3a25ef6aae867d9c65b5f23529),s:pk(9918d400c1b8c3c478340a40117ced4054b6b58f48cdb3c89b836bdfee1f5766),adv:older(42)))",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,thresh(2,pk(30a6069f344fb784a2b4c99540a91ee727c91e3a25ef6aae867d9c65b5f23529),s:pk(9918d400c1b8c3c478340a40117ced4054b6b58f48cdb3c89b836bdfee1f5766),adv:older(42)))",
        &[&["512033982eebe204dc66508e4b19cfc31b5ffc6e1bfcbf6e5597dfc2521a52270795"]],
    ),
    // descriptor_tests.cpp line 1208
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{{pkh(KykUPmR5967F4URzMUeCv9kNMU9CNRWycrPmx3ZvfkWoQLabbimL),pk(L3Enys1jFgTq4E24b8Uom1kAz6cNkz3Z82XZpBKCE2ztErq9fqvJ)},thresh(1,pk(L1NKM8dVA1h52mwDrmk1YreTWkAZZTu2vmKLpmLEbFRqGQYjHeEV),s:pk(Kz3iCBy3HNGP5CZWDsAMmnCMFNwqdDohudVN9fvkrN7tAkzKNtM7))})",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{{pkh(1c9bc926084382e76da33b5a52d17b1fa153c072aae5fb5228ecc2ccf89d79d5),pk(0dd6b52b192ab195558d22dd8437a9ec4519ee5ded496c0d55bc9b1a8b0e8c2b)},thresh(1,pk(30a6069f344fb784a2b4c99540a91ee727c91e3a25ef6aae867d9c65b5f23529),s:pk(9918d400c1b8c3c478340a40117ced4054b6b58f48cdb3c89b836bdfee1f5766))})",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{{pkh(1c9bc926084382e76da33b5a52d17b1fa153c072aae5fb5228ecc2ccf89d79d5),pk(0dd6b52b192ab195558d22dd8437a9ec4519ee5ded496c0d55bc9b1a8b0e8c2b)},thresh(1,pk(30a6069f344fb784a2b4c99540a91ee727c91e3a25ef6aae867d9c65b5f23529),s:pk(9918d400c1b8c3c478340a40117ced4054b6b58f48cdb3c89b836bdfee1f5766))})",
        &[&["5120d8ea39b29de2b550b68bd2ada8b075c888c2b2df3290c7a35856482747848934"]],
    ),
    // descriptor_tests.cpp line 1210
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(v:pk(xpub6AGbgdKcAGeUWaGNKH2o3sRvjtvJCGZ1NwrHqMJDwD4bN1QuwPQSsdeAYkPZGPt2FTAyu6nWGsC3fN2nsBELrLPcRNuwwr5k1X7yW5WV4aX/*),pk(02daf6e3477fc3906a1997820ed2940c8f5fa0942946d0368f981b001fdd85afcb)),and_v(v:pk(xprv9wCN7tTqN5ATsmBGEijuNeUgQjma9tv3GmdWLmbYiuArPsAMj6tD1uASiBfm47kdoi7bDBAVxUZNLM2MkeouPK5menDTyCNZtExQrKhVu7C/*),pk(03272c0c1ae2c07528283b91ca57b45d2cc84e7960e1f17f58815372285f35e99a))})",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(v:pk(xpub6AGbgdKcAGeUWaGNKH2o3sRvjtvJCGZ1NwrHqMJDwD4bN1QuwPQSsdeAYkPZGPt2FTAyu6nWGsC3fN2nsBELrLPcRNuwwr5k1X7yW5WV4aX/*),pk(02daf6e3477fc3906a1997820ed2940c8f5fa0942946d0368f981b001fdd85afcb)),and_v(v:pk(xpub6ABiXPzjCSim6FFjLkGujnRQxmc4ZMdtdzZ79A1AHEhqGfVWGeCTZhUvZTSf1mNnGUtyNqgfE9eWaYdYReDKbPYqgqi9LLVZSmWnLQRx477/*),pk(03272c0c1ae2c07528283b91ca57b45d2cc84e7960e1f17f58815372285f35e99a))})",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(v:pk(xpub6AGbgdKcAGeUWaGNKH2o3sRvjtvJCGZ1NwrHqMJDwD4bN1QuwPQSsdeAYkPZGPt2FTAyu6nWGsC3fN2nsBELrLPcRNuwwr5k1X7yW5WV4aX/*),pk(02daf6e3477fc3906a1997820ed2940c8f5fa0942946d0368f981b001fdd85afcb)),and_v(v:pk(xpub6ABiXPzjCSim6FFjLkGujnRQxmc4ZMdtdzZ79A1AHEhqGfVWGeCTZhUvZTSf1mNnGUtyNqgfE9eWaYdYReDKbPYqgqi9LLVZSmWnLQRx477/*),pk(03272c0c1ae2c07528283b91ca57b45d2cc84e7960e1f17f58815372285f35e99a))})",
        &[&["5120793185cd1a9a0bb710fa57df3845ac4ddf7df63b74beadce2573cbb0b508b3a4"]],
    ),
    // descriptor_tests.cpp line 1213
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),v:pk(KykUPmR5967F4URzMUeCv9kNMU9CNRWycrPmx3ZvfkWoQLabbimL)),older(42)),multi_a(2,adf586a32ad4b0674a86022b000348b681b4c97a811f67eefe4a6e066e55080c,KztMyyi1pXUtuZfJSB7JzVdmJMAz7wfGVFoSRUR5CVZxXxULXuGR)})",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),v:pk(1c9bc926084382e76da33b5a52d17b1fa153c072aae5fb5228ecc2ccf89d79d5)),older(42)),multi_a(2,adf586a32ad4b0674a86022b000348b681b4c97a811f67eefe4a6e066e55080c,14fa4ad085cdee1e2fc73d491b36a96c192382b1d9a21108eb3533f630364f9f)})",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),v:pk(1c9bc926084382e76da33b5a52d17b1fa153c072aae5fb5228ecc2ccf89d79d5)),older(42)),multi_a(2,adf586a32ad4b0674a86022b000348b681b4c97a811f67eefe4a6e066e55080c,14fa4ad085cdee1e2fc73d491b36a96c192382b1d9a21108eb3533f630364f9f)})",
        &[&["51209a3d79db56fbe3ba4d905d827b62e1ed31cd6df1198b8c759d589c0f4efc27bd"]],
    ),
    // descriptor_tests.cpp line 1214
    (
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),v:pk(KykUPmR5967F4URzMUeCv9kNMU9CNRWycrPmx3ZvfkWoQLabbimL)),older(42)),multi_a(2,adf586a32ad4b0674a86022b000348b681b4c97a811f67eefe4a6e066e55080c,KztMyyi1pXUtuZfJSB7JzVdmJMAz7wfGVFoSRUR5CVZxXxULXuGR)})",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),v:pk(1c9bc926084382e76da33b5a52d17b1fa153c072aae5fb5228ecc2ccf89d79d5)),older(42)),multi_a(2,adf586a32ad4b0674a86022b000348b681b4c97a811f67eefe4a6e066e55080c,14fa4ad085cdee1e2fc73d491b36a96c192382b1d9a21108eb3533f630364f9f)})",
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),v:pk(1c9bc926084382e76da33b5a52d17b1fa153c072aae5fb5228ecc2ccf89d79d5)),older(42)),multi_a(2,adf586a32ad4b0674a86022b000348b681b4c97a811f67eefe4a6e066e55080c,14fa4ad085cdee1e2fc73d491b36a96c192382b1d9a21108eb3533f630364f9f)})",
        &[&["51209a3d79db56fbe3ba4d905d827b62e1ed31cd6df1198b8c759d589c0f4efc27bd"]],
    ),
    // descriptor_tests.cpp line 1241
    (
        "tr(KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74sHUHy8S,and_v(v:pk(musig(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647',xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*),pk(xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc/2147483647'/*)))",
        "tr(f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,and_v(v:pk(musig(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/2147483647',xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*),pk(xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/2147483647'/*)))",
        "tr(f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9,and_v(v:pk(musig([bd16bee5/2147483647h]xpub69H7F5dQzmVd3vPuLKtcXJziMEQByuDidnX3YdwgtNsecY5HRGtAAQC5mXTt4dsv9RzyjgDjAQs9VGVV6ydYCHnprc9vvaA5YtqWyL6hyds,xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y)/0/*),pk([31a507b8/2147483647h]xpub6FnCn6njftEsJk8fVPgMd9wrx9V8kbev3sQd1aQKHhUqY5es9yhtRWZBTb6YxtxVCZZYBoFWSEGDDD9m6hFCSZEyzr1e7NGixS6iTZ4jTJq/*)))",
        &[
            &["51209e6f89f5d818d823b2d6f5369da1622e9c5886733e496ae1f8dedbd7cb7e75f8"],
            &["5120a9cd4ed7371eda00f4e9a7f72ba9b7eacac03e4bae45799eaa443dba0e2a23cb"],
            &["5120a0b097ec0957a48ad2cc6fb214abdb63c35674abed9b6d10349721ffd004578f"],
        ],
    ),
];

/// What Bitcoin Core's `Expand` gives `InferDescriptor` in `Check()`: the
/// redeem, witness and taproot scripts, and the keys.
fn expand_provider(d: &Descriptor, index: u32) -> InferProvider {
    let mut p = InferProvider::new();
    for out in d.derive(0, index).unwrap() {
        p.add_derived(&out).unwrap();
    }
    d.node.for_each_key(&mut |k| {
        if let Ok(b) = k.script_bytes(0, index) {
            p.add_pubkey(&b);
        }
    });
    p
}

#[test]
fn core_infer_roundtrip() {
    // descriptor_tests.cpp `Check()` lines 481 to 489: the descriptor
    // inferred from each script (with what expanding the descriptor
    // provides) is solvable (none of the cases is UNSOLVABLE) and gives the
    // same script
    for (prv, _, _, expected) in CORE_CHECK {
        let d = Descriptor::parse(prv).unwrap();
        for i in 0..expected.len() as u32 {
            let p = expand_provider(&d, i);
            for out in d.derive(0, i).unwrap() {
                let inferred = Descriptor::infer(&out.script_pubkey, &p);
                assert!(
                    !matches!(inferred.node, Node::Raw(_) | Node::Addr(..)),
                    "{prv}: {inferred:?}"
                );
                let again = inferred.derive(0, 0).unwrap();
                assert_eq!(again.len(), 1);
                assert_eq!(again[0].script_pubkey, out.script_pubkey, "{prv}");
                // its canonical form parses back
                let text = inferred.to_string();
                let parsed = Descriptor::parse(&text);
                if let Ok(parsed) = parsed {
                    assert_eq!(parsed.script_pubkey(0, 0).unwrap(), out.script_pubkey);
                }
            }
        }
    }
}

#[test]
fn core_infer() {
    // descriptor_tests.cpp `CheckInferDescriptor` cases, lines 1216 to 1227:
    // (script, expected descriptor, known scripts, known keys with origins)
    type Case<'a> = (&'a str, &'a str, &'a [&'a str], &'a [(&'a str, &'a str)]);
    let cases: &[Case<'_>] = &[
        (
            "a9141a31ad23bf49c247dd531a623c2ef57da3c400c587",
            "sh(pkh([deadbeef/0h/0h/0]03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd))",
            &["76a9149a1c78a507689f6f54b847ad1cef1e614ee23f1e88ac"],
            &[(
                "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd",
                "deadbeef/0h/0h/0",
            )],
        ),
        (
            "41069228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4ac",
            "raw(41069228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4ac)",
            &[],
            &[(
                "069228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4",
                "",
            )],
        ),
        (
            "76a91445ff7c2327866472639d507334a9a00119dfd32688ac",
            "addr(17P7ge56F2QcdHxxRBa2NyzmejFggPwBJ9)",
            &[],
            &[(
                "069228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4",
                "",
            )],
        ),
        (
            "001422e363a523947a110d9a9eb114820de183aca313",
            "addr(bc1qyt3k8ffrj3apzrv6n6c3fqsduxp6egcnk2r66j)",
            &[],
            &[(
                "049228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4",
                "",
            )],
        ),
        (
            "76a914a31725c74421fadc50d35520ab8751ed120af80588ac",
            "pkh(04c56fe4a92d401bcbf1b3dfbe4ac3dac5602ca155a3681497f02c1b9a733b92d704e2da6ec4162e4846af9236ef4171069ac8b7f8234a8405b6cadd96f34f5a31)",
            &[],
            &[(
                "04c56fe4a92d401bcbf1b3dfbe4ac3dac5602ca155a3681497f02c1b9a733b92d704e2da6ec4162e4846af9236ef4171069ac8b7f8234a8405b6cadd96f34f5a31",
                "",
            )],
        ),
        (
            "4104032540df1d3c7070a8ab3a9cdd304dfc7fd1e6541369c53c4c3310b2537d91059afc8b8e7673eb812a32978dabb78c40f2e423f7757dca61d11838c7aeeb5220ac",
            "pk(04032540df1d3c7070a8ab3a9cdd304dfc7fd1e6541369c53c4c3310b2537d91059afc8b8e7673eb812a32978dabb78c40f2e423f7757dca61d11838c7aeeb5220)",
            &[],
            &[(
                "04032540df1d3c7070a8ab3a9cdd304dfc7fd1e6541369c53c4c3310b2537d91059afc8b8e7673eb812a32978dabb78c40f2e423f7757dca61d11838c7aeeb5220",
                "",
            )],
        ),
    ];
    for (script, want, scripts, keys) in cases {
        let mut p = InferProvider::new();
        for s in *scripts {
            p.add_script(&hex::decode(s).unwrap());
        }
        for (k, origin) in *keys {
            let k = hex::decode(k).unwrap();
            if origin.is_empty() {
                p.add_pubkey(&k);
            } else {
                let mut parts = origin.split('/');
                let mut fp = [0u8; 4];
                fp.copy_from_slice(&hex::decode(parts.next().unwrap()).unwrap());
                let path: Vec<u32> = parts.map(|s| parse_step(s).unwrap()).collect();
                p.add_key_origin(&k, fp, &path);
            }
        }
        let d = Descriptor::infer(&hex::decode(script).unwrap(), &p);
        assert_eq!(
            d.to_string(),
            format!(
                "{want}#{}",
                core::str::from_utf8(&checksum(want).unwrap()).unwrap()
            )
        );
    }

    // lines 1129 to 1149: a 2-of-4 multisig with a non-minimal push of the
    // threshold, or of the key count, is not multi() (keys made up)
    let keys: Vec<String> = (1u8..=4)
        .map(|i| {
            let mut sk = [0u8; 32];
            sk[31] = i;
            hexstr::encode(
                SecpPrivateKey::from_bytes(&sk)
                    .unwrap()
                    .public_key()
                    .serialize_compressed(),
            )
        })
        .collect();
    let body: String = keys.iter().map(|k| format!("21{k}")).collect();
    for script in [format!("0102{body}54ae"), format!("52{body}0104ae")] {
        let d = Descriptor::infer(&hex::decode(&script).unwrap(), &InferProvider::new());
        assert!(d.to_string().starts_with("raw("), "{script}");
    }
    // with OP_2 and OP_4 it is
    let d = Descriptor::infer(
        &hex::decode(format!("52{body}54ae")).unwrap(),
        &InferProvider::new(),
    );
    assert!(d.to_string().starts_with("multi(2,"));
}

#[test]
fn infer_miniscript() {
    // descriptor_tests.cpp lines 1213 and 1214: the taproot tree with a
    // miniscript leaf and a multi_a() leaf infers back to the descriptor,
    // keys in hex; without the tree it is rawtr()
    let d = Descriptor::parse("tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),v:pk(KykUPmR5967F4URzMUeCv9kNMU9CNRWycrPmx3ZvfkWoQLabbimL)),older(42)),multi_a(2,adf586a32ad4b0674a86022b000348b681b4c97a811f67eefe4a6e066e55080c,KztMyyi1pXUtuZfJSB7JzVdmJMAz7wfGVFoSRUR5CVZxXxULXuGR)})").unwrap();
    let spk = d.script_pubkey(0, 0).unwrap();
    let inferred = Descriptor::infer(&spk, &expand_provider(&d, 0));
    assert_eq!(
        inferred.to_string_without_checksum(),
        "tr(a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd,{and_v(and_v(v:hash256(ae253ca2a54debcac7ecf414f6734f48c56421a08bb59182ff9f39a6fffdb588),v:pk(1c9bc926084382e76da33b5a52d17b1fa153c072aae5fb5228ecc2ccf89d79d5)),older(42)),multi_a(2,adf586a32ad4b0674a86022b000348b681b4c97a811f67eefe4a6e066e55080c,14fa4ad085cdee1e2fc73d491b36a96c192382b1d9a21108eb3533f630364f9f)})"
    );
    assert_eq!(
        Descriptor::infer(&spk, &InferProvider::new()).to_string_without_checksum(),
        format!("rawtr({})", hexstr::encode(&spk[2..]))
    );
    // a wsh() miniscript (line 1154's normalized form): without its
    // witness script, the output is an address
    let d = Descriptor::parse("wsh(and_v(vc:andor(pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),pk_k(032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0),and_v(v:older(1),pk_k(02aa27e5eb2c185e87cd1dbc3e0efc9cb1175235e0259df1713424941c3cb40402))),after(10)))").unwrap();
    let spk = d.script_pubkey(0, 0).unwrap();
    let inferred = Descriptor::infer(&spk, &expand_provider(&d, 0));
    assert_eq!(inferred.to_string(), d.to_string());
    assert_eq!(
        Descriptor::infer(&spk, &InferProvider::new()).to_string_without_checksum(),
        format!("addr({})", d.address("bitcoin", 0, 0).unwrap())
    );
}

#[test]
fn testnet_keys() {
    // the same keys with testnet version bytes give the same scripts, and
    // write back with their own versions
    let xprv = "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc";
    let (_, key) = ExtendedKey::decode(xprv).unwrap();
    let ExtendedKey::Private(key) = key else {
        panic!("private key expected")
    };
    let tprv = key.encode(TPRV);
    let main = Descriptor::parse(&format!("wpkh([deadbeef/84h/1h/0h]{xprv}/1/*)")).unwrap();
    let test = Descriptor::parse(&format!("wpkh([deadbeef/84h/1h/0h]{}/1/*)", *tprv)).unwrap();
    assert_eq!(test.derive(0, 7).unwrap(), main.derive(0, 7).unwrap());
    let public = test.to_public().unwrap().to_string_without_checksum();
    assert!(
        public.starts_with("wpkh([deadbeef/84h/1h/0h]tpub"),
        "{public}"
    );
    assert!(test.to_string().contains(&*tprv));
    assert!(
        test.address("bitcoin-testnet", 0, 7)
            .unwrap()
            .starts_with("tb1q")
    );
    // a testnet WIF of BIP-381's key
    let (secret, compressed, testnet) =
        decode_wif("L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1").unwrap();
    assert!(compressed && !testnet);
    let wif = encode_wif(&secret, true, true);
    let d = Descriptor::parse(&format!("pk({})", *wif)).unwrap();
    assert_eq!(
        hexstr::encode(d.script_pubkey(0, 0).unwrap()),
        BIP381_VALID[0].1[0][0]
    );
    assert_eq!(d.to_string_without_checksum(), format!("pk({})", *wif));
}

const CORE_MINISCRIPT_UNPARSABLE: &[(&str, Option<Error>)] = &[
    // descriptor_tests.cpp line 1040
    (
        "wsh(andor(pk(xprv9xGFvhWa1Koc8dmeEG5JXVfMaNBkioYscFGmn7yx8YnhFQYeydFfudxdKRzR5p7v1kip85ohB6eUQbPpAee9cFZu9M85G9X4ovPP4xw4xbM/0'/<0;1;2;3>/*),older(10000),pk(xprv9x9bas78RYwopceXTStT8vDuTiu6g1u91L6sG3DhHfDDXKPrYdcHcDuDw4Hv1kjZBWKoZnobUHrdoFxBPUMBTMruUs8HwzL8GxGA95MmZ7v/8/<0;1;2>/*)))",
        Some(Error::Descriptor(DescriptorError::Multipath)),
    ),
    // descriptor_tests.cpp line 1040
    (
        "wsh(andor(pk(xpub6BFcLD3TqhMuM7r7LHcJtdc68Q2F8GGiyUCNaWPZgtKg8CsoXAZvTSH7AhaCPnuuewjwzA2gbAm1y6uaDNNxa7JqTiL76cdioT5rxjgxWXF/0'/<0;1;2;3>/*),older(10000),pk(xpub6B8wzNe2FvW736izZURTW4Ae1kjb5UczNZ2U4RdJqzkCQ7j16AvYA2DhnL8Kb5FeWAZJ43NnGPdjpeSKvAeM8YGaqhCzpD743Uv6S87hfAt/8/<0;1;2>/*)))",
        Some(Error::Descriptor(DescriptorError::Multipath)),
    ),
    // descriptor_tests.cpp line 1154
    (
        "wsh(and_v(vc:andor(pk(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd),pk_k(Kx9HCDjGiwFcgVNhTrS5z5NeZdD6veeam61eDxLDCkGWujvL4Gnn),and_v(v:older(1),pk_k(L4o2kDvXXDRH2VS9uBnouScLduWt4dZnM25se7kvEjJeQ285en2A))),after(10)))#abcdef12",
        Some(Error::BadChecksum),
    ),
    // descriptor_tests.cpp line 1154
    (
        "wsh(and_v(vc:andor(pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),pk_k(032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0),and_v(v:older(1),pk_k(02aa27e5eb2c185e87cd1dbc3e0efc9cb1175235e0259df1713424941c3cb40402))),after(10)))#abcdef12",
        Some(Error::BadChecksum),
    ),
    // descriptor_tests.cpp line 1156
    (
        "sh(and_v(vc:andor(pk(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd),pk_k(Kx9HCDjGiwFcgVNhTrS5z5NeZdD6veeam61eDxLDCkGWujvL4Gnn),and_v(v:older(1),pk_k(L4o2kDvXXDRH2VS9uBnouScLduWt4dZnM25se7kvEjJeQ285en2A))),after(10)))",
        Some(Error::Descriptor(DescriptorError::Context)),
    ),
    // descriptor_tests.cpp line 1156
    (
        "sh(and_v(vc:andor(pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),pk_k(032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0),and_v(v:older(1),pk_k(02aa27e5eb2c185e87cd1dbc3e0efc9cb1175235e0259df1713424941c3cb40402))),after(10)))",
        Some(Error::Descriptor(DescriptorError::Context)),
    ),
    // descriptor_tests.cpp line 1157
    (
        "tr(and_v(vc:andor(pk(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd),pk_k(Kx9HCDjGiwFcgVNhTrS5z5NeZdD6veeam61eDxLDCkGWujvL4Gnn),and_v(v:older(1),pk_k(L4o2kDvXXDRH2VS9uBnouScLduWt4dZnM25se7kvEjJeQ285en2A))),after(10)))",
        None,
    ),
    // descriptor_tests.cpp line 1157
    (
        "tr(and_v(vc:andor(pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),pk_k(032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0),and_v(v:older(1),pk_k(02aa27e5eb2c185e87cd1dbc3e0efc9cb1175235e0259df1713424941c3cb40402))),after(10)))",
        None,
    ),
    // descriptor_tests.cpp line 1158
    (
        "raw(and_v(vc:andor(pk(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd),pk_k(Kx9HCDjGiwFcgVNhTrS5z5NeZdD6veeam61eDxLDCkGWujvL4Gnn),and_v(v:older(1),pk_k(L4o2kDvXXDRH2VS9uBnouScLduWt4dZnM25se7kvEjJeQ285en2A))),after(10)))",
        None,
    ),
    // descriptor_tests.cpp line 1158
    (
        "sh(and_v(vc:andor(pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),pk_k(032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0),and_v(v:older(1),pk_k(02aa27e5eb2c185e87cd1dbc3e0efc9cb1175235e0259df1713424941c3cb40402))),after(10)))",
        None,
    ),
    // descriptor_tests.cpp line 1161
    (
        "wsh(and_v(vc:andor(pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),pk_k(032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0),and_v(v:older(1),pk_k(049228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4))),after(10)))",
        Some(Error::Descriptor(DescriptorError::UncompressedKey)),
    ),
    // descriptor_tests.cpp line 1163
    (
        "wsh(and_v(vc:andor(pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),pk_k(032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0),and_v(v:older(1),pk_k(069228de6902abb4f541791f6d7f925b10e2078ccb1298856e5ea5cc5fd667f930eac37a00cc07f9a91ef3c2d17bf7a17db04552ff90ac312a5b8b4caca6c97aa4))),after(10)))",
        Some(Error::InvalidKey),
    ),
    // descriptor_tests.cpp line 1165
    (
        "wsh(and_b(vc:andor(pk(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd),pk_k(Kx9HCDjGiwFcgVNhTrS5z5NeZdD6veeam61eDxLDCkGWujvL4Gnn),and_v(v:older(1),pk_k(L4o2kDvXXDRH2VS9uBnouScLduWt4dZnM25se7kvEjJeQ285en2A))),after(10)))",
        Some(Error::Descriptor(DescriptorError::Miniscript)),
    ),
    // descriptor_tests.cpp line 1165
    (
        "wsh(and_b(vc:andor(pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),pk_k(032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0),and_v(v:older(1),pk_k(02aa27e5eb2c185e87cd1dbc3e0efc9cb1175235e0259df1713424941c3cb40402))),after(10)))",
        Some(Error::Descriptor(DescriptorError::Miniscript)),
    ),
    // descriptor_tests.cpp line 1167
    (
        "wsh(and_v(vc:andor(v:pk_k(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd),pk_k(Kx9HCDjGiwFcgVNhTrS5z5NeZdD6veeam61eDxLDCkGWujvL4Gnn),and_v(v:older(1),pk_k(L4o2kDvXXDRH2VS9uBnouScLduWt4dZnM25se7kvEjJeQ285en2A))),after(10)))",
        Some(Error::Descriptor(DescriptorError::Miniscript)),
    ),
    // descriptor_tests.cpp line 1167
    (
        "wsh(and_v(vc:andor(v:pk_k(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),pk_k(032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0),and_v(v:older(1),pk_k(02aa27e5eb2c185e87cd1dbc3e0efc9cb1175235e0259df1713424941c3cb40402))),after(10)))",
        Some(Error::Descriptor(DescriptorError::Miniscript)),
    ),
    // descriptor_tests.cpp line 1169
    (
        "wsh(or_i(older(1),pk(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd)))",
        Some(Error::Descriptor(DescriptorError::InsaneMiniscript)),
    ),
    // descriptor_tests.cpp line 1169
    (
        "wsh(or_i(older(1),pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204)))",
        Some(Error::Descriptor(DescriptorError::InsaneMiniscript)),
    ),
    // descriptor_tests.cpp line 1170
    (
        "wsh(or_b(sha256(cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),s:pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204)))",
        Some(Error::Descriptor(DescriptorError::InsaneMiniscript)),
    ),
    // descriptor_tests.cpp line 1170
    (
        "wsh(or_b(sha256(cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),s:pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204)))",
        Some(Error::Descriptor(DescriptorError::InsaneMiniscript)),
    ),
    // descriptor_tests.cpp line 1171
    (
        "wsh(and_b(and_b(older(1),a:older(100000000)),s:pk(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd)))",
        Some(Error::Descriptor(DescriptorError::InsaneMiniscript)),
    ),
    // descriptor_tests.cpp line 1171
    (
        "wsh(and_b(and_b(older(1),a:older(100000000)),s:pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204)))",
        Some(Error::Descriptor(DescriptorError::InsaneMiniscript)),
    ),
    // descriptor_tests.cpp line 1172
    (
        "wsh(and_b(or_b(pkh(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd),s:pk(Kx9HCDjGiwFcgVNhTrS5z5NeZdD6veeam61eDxLDCkGWujvL4Gnn)),s:pk(L4gM1FBdyHNpkzsFh9ipnofLhpZRp2mwobpeULy1a6dBTvw8Ywtd)))",
        Some(Error::Descriptor(DescriptorError::InsaneMiniscript)),
    ),
    // descriptor_tests.cpp line 1172
    (
        "wsh(and_b(or_b(pkh(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204),s:pk(032707170c71d8f75e4ca4e3fce870b9409dcaf12b051d3bcadff74747fa7619c0)),s:pk(03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204)))",
        Some(Error::Descriptor(DescriptorError::InsaneMiniscript)),
    ),
    // descriptor_tests.cpp line 1176
    (
        "wsh(and_v(v:pk(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0),pk(xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U/2147483647'/0)))",
        Some(Error::Descriptor(DescriptorError::InsaneMiniscript)),
    ),
    // descriptor_tests.cpp line 1176
    (
        "wsh(and_v(v:pk(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/2147483647'/0),pk(xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB/2147483647'/0)))",
        Some(Error::Descriptor(DescriptorError::InsaneMiniscript)),
    ),
];

// BIP-174 test vectors (as in src/psbt/tests.rs)
const BIP174_CREATOR: &str = "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff0270aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f000000000000000000";
const BIP174_PREV_TX_B: &str = "0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f618765000000";
const BIP174_UPDATER: &str = "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff0270aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f00000000000100bb0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f6187650000000104475221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae2206029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f10d90c6a4f000000800000008000000080220602dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d710d90c6a4f0000008000000080010000800001012000c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e88701042200208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903010547522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae2206023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7310d90c6a4f000000800000008003000080220603089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc10d90c6a4f00000080000000800200008000220203a9a4c37f5996d3aa25dbac6b570af0650394492942460b354753ed9eeca5877110d90c6a4f000000800000008004000080002202027f6399757d2eff55a136ad02c684b1838b6556e5f1b6b34282a94b6b5005109610d90c6a4f00000080000000800500008000";
