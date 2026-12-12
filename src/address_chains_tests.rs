//! The account-based chains of the generic layer (TON, Cosmos SDK, Sui,
//! Aptos, Kaspa) and Litecoin MWEB addresses: formats from keys, address
//! rendering and the decoders, against each module's own vectors.

#![allow(unused_imports, dead_code)]

use super::*;
use crate::pubkey::PubKey;
use crate::script::{formats_per_network, generate_script};

/// Renders `script` in `format` on `network`.
fn render(format: &str, script: &[u8], network: &str) -> Result<std::string::String, Error> {
    let mut out = [0u8; MAX_ADDRESS_LEN];
    let n = encode_address_to_slice(format, script, network, &mut out)?;
    Ok(core::str::from_utf8(&out[..n]).unwrap().into())
}

fn h(s: &str) -> std::vec::Vec<u8> {
    hex::decode(s.trim_start_matches("0x")).unwrap()
}

fn h32(s: &str) -> [u8; 32] {
    h(s).try_into().unwrap()
}

#[cfg(feature = "secp256k1")]
fn secp(compressed: &str) -> PubKey {
    PubKey::Secp256k1(crate::crypto::secp256k1::SecpPublicKey::from_sec1(&h(compressed)).unwrap())
}

// --- TON ---

/// ton-core `src/address/Address.spec.ts` at
/// 5aa5d6deb7f68b488563ca92c713c525605b7d5d: one address in its eight
/// user-friendly forms (bounceable, testnet, url-safe), as `ton/tests.rs`
/// has them.
#[cfg(feature = "ton")]
const TON_CORE_FORMS: [(bool, bool, &str); 8] = [
    (
        true,
        false,
        "EQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4wJB",
    ),
    (
        true,
        true,
        "kQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi47nL",
    ),
    (
        true,
        false,
        "EQAs9VlT6S776tq3unJcP5Ogsj+ELLunLXuOb1EKcOQi4wJB",
    ),
    (
        true,
        true,
        "kQAs9VlT6S776tq3unJcP5Ogsj+ELLunLXuOb1EKcOQi47nL",
    ),
    (
        false,
        false,
        "UQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi41-E",
    ),
    (
        false,
        true,
        "0QAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4-QO",
    ),
    (
        false,
        false,
        "UQAs9VlT6S776tq3unJcP5Ogsj+ELLunLXuOb1EKcOQi41+E",
    ),
    (
        false,
        true,
        "0QAs9VlT6S776tq3unJcP5Ogsj+ELLunLXuOb1EKcOQi4+QO",
    ),
];

#[cfg(feature = "ton")]
#[test]
fn ton_decode_and_render() {
    let raw = "0:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e3";
    let mut script = [0u8; 33];
    script[1..].copy_from_slice(&h(&raw[2..]));
    for (bounceable, testnet, s) in TON_CORE_FORMS {
        let net = if testnet { "ton-testnet" } else { "ton" };
        let other = if testnet { "ton" } else { "ton-testnet" };
        let format = if bounceable { "ton_bounceable" } else { "ton" };
        for mode in ["auto", net] {
            let d = decode_ton_address(mode, s).unwrap();
            assert_eq!((d.format, d.networks), (format, &[net][..]), "{s}");
            assert_eq!(&*d.script, &script[..], "{s}");
        }
        assert_eq!(decode_ton_address(other, s), Err(Error::NetworkMismatch));
        // rendered back in the url-safe alphabet, with its flags
        let url = s.replace('+', "-").replace('/', "_");
        assert_eq!(render(format, &script, net).unwrap(), url);
    }
    // a raw address has no network and no bounce flag
    let d = decode_ton_address("auto", raw).unwrap();
    assert_eq!((d.format, d.networks), ("ton", &["ton", "ton-testnet"][..]));
    assert_eq!(&*d.script, &script[..]);
    let d = decode_ton_address("ton-testnet", raw).unwrap();
    assert_eq!(d.networks, &["ton-testnet"]);
    assert_eq!(
        render("ton", &script, "ton").unwrap(),
        "UQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi41-E"
    );
    // the masterchain
    let m = "-1:3333333333333333333333333333333333333333333333333333333333333333";
    let d = decode_ton_address("ton", m).unwrap();
    assert_eq!(d.script[0], 0xff);
    assert_eq!(&d.script[1..], &[0x33; 32]);

    // what is not a TON address
    assert_eq!(
        decode_ton_address("bitcoin", raw),
        Err(Error::UnsupportedNetwork)
    );
    for bad in [
        "EQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4wJC",
        "EQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4wJ",
        "0:2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e",
        "0x2cf55953e92efbeadab7ba725c3f93a0b23f842cbba72d7b8e6f510a70e422e3",
    ] {
        assert!(decode_ton_address("auto", bad).is_err(), "{bad}");
    }
    assert_eq!(
        render("ton", &script[..32], "ton"),
        Err(Error::InvalidScript)
    );
    assert_eq!(
        render("ton", &script, "evm"),
        Err(Error::UnsupportedNetwork)
    );
}

/// The v4r2 and v5r1 wallets of `ton/testdata/toncenter_mainnet.txt`:
/// their keys (from the `v4_data` and `v5_data` cells) give the
/// user-friendly addresses toncenter shows (`v4_friendly`,
/// `v5_friendly`).
#[cfg(feature = "ton")]
#[test]
fn ton_wallet_formats() {
    let v4 = PubKey::Ed25519(h32(
        "ebfd73b78323a49a6b1154b36a5c03688fdd2ba307f0c5406365d42e019e13e1",
    ));
    let v5 = PubKey::Ed25519(h32(
        "32568201d413f3aea521a4fc9ba7d82dcecce7a307fe81ddc0c3ff28e21207bf",
    ));
    let s = generate_script(&v4, "ton_v4r2").unwrap();
    assert_eq!(
        render("ton_v4r2", &s, "ton").unwrap(),
        "UQCNaO9VAv2q3q5n4AiDeS5q_i_5Sc4ED6iasfxwCbHFI-wJ"
    );
    // the same wallet on the testnet
    assert!(
        render("ton_v4r2", &s, "ton-testnet")
            .unwrap()
            .starts_with("0Q")
    );
    let d = decode_ton_address("ton", "UQCNaO9VAv2q3q5n4AiDeS5q_i_5Sc4ED6iasfxwCbHFI-wJ").unwrap();
    assert_eq!(d.script, s);
    let s = generate_script(&v5, "ton_v5r1").unwrap();
    assert_eq!(
        render("ton_v5r1", &s, "ton").unwrap(),
        "UQBSms-updhy012rijwPUUUPxwg8P-EHD8xdqocxvwPwx9PN"
    );
    // the testnet v5r1 wallet of a key is another contract
    assert_eq!(
        render("ton_v5r1", &s, "ton-testnet"),
        Err(Error::UnsupportedNetwork)
    );
    assert_eq!(
        formats_per_network("ton"),
        Some(&["ton_v5r1", "ton_v4r2"][..])
    );
    assert_eq!(formats_per_network("ton-testnet"), Some(&["ton_v4r2"][..]));
    #[cfg(feature = "secp256k1")]
    assert_eq!(
        generate_script(
            &secp("03f146c27639179e5b67b8646108f48e1a78b146c74939e34afaa5414ad5c93f8a"),
            "ton_v4r2"
        ),
        Err(Error::UnsupportedKeyType)
    );
}

// --- Cosmos SDK ---

/// Signer keys and accounts of the mainnet transactions of
/// `cosmos/tests.rs` (Cosmos Hub, Noble, Osmosis, Injective, Dymension:
/// the key from each transaction's `AuthInfo`, the signer as the chain
/// shows it), and cosmjs `directsecp256k1wallet.spec.ts` (at
/// ec55c660ad18cca4dec8d7ab637cce9c6b5588f7): (network, format, compressed
/// key, address).
#[cfg(feature = "cosmos")]
const COSMOS_KEYS: [(&str, &str, &str, &str); 7] = [
    (
        "cosmos",
        "cosmos",
        "03f146c27639179e5b67b8646108f48e1a78b146c74939e34afaa5414ad5c93f8a",
        "cosmos1kxt5x5q2l57ma2d434pqpafxdm0mgeg9c8cvtx",
    ),
    (
        "cosmos",
        "cosmos",
        "03a954c2b01f6a21582c04c1b2914a3d9c6950209ddb2cf2ae9f3678d01bc403e3",
        "cosmos1zq2ckklkt4enly03dsjznk932t0vljzrwvxrjt",
    ),
    (
        "noble",
        "cosmos",
        "0209bd02218ef0cb97e72961e72d23f2ebadb28b526abcb6d24e66c55342cf1156",
        "noble13fp67nvwn7xte03qdklessemfpazftcelxjx3e",
    ),
    (
        "osmosis",
        "cosmos",
        "02a8caa3ba0ea2ea73c5c03e629e1498ca650191e003e6498d00daf21e27f65c03",
        "osmo1qctsnew9jprsk2jdngu6ddemgd3h4f49sg49p8",
    ),
    (
        "injective",
        "cosmos_eth",
        "0229b590eb5c3fc1b4590de79588f2e15b5800bb77d74664ef732b39e10c9172af",
        "inj1megn94zcz2sam30zu5pdwqk6xehslzunmkrzdf",
    ),
    (
        "injective",
        "cosmos_eth",
        "03e601c19dc04c6c8bae6c92cbf98ae6d997a503aae2b0906d926d9790ccf77edc",
        "inj1nggjewfkgcanzwgyg7zhguppkuaenme7k53827",
    ),
    (
        "dymension",
        "cosmos_eth",
        "038104b9668f0ddca26cb774c4c7f4d2570c53ba80b27f2e6b92c0946739838759",
        "dym1fqyry4vfnmj5wm6c4cket2fm544n7y6xe66xfs",
    ),
];

#[cfg(feature = "cosmos")]
#[test]
fn cosmos_keys_render_and_decode() {
    for (net, format, key, addr) in COSMOS_KEYS {
        let script = generate_script(&secp(key), format).unwrap();
        assert_eq!(script.len(), 20);
        assert_eq!(render(format, &script, net).unwrap(), addr);
        assert_eq!(
            formats_per_network(net),
            Some(core::slice::from_ref(&format)),
            "{net}"
        );
        for mode in ["auto", net] {
            let d = decode_cosmos_address(mode, addr).unwrap();
            assert_eq!((d.format, d.networks), ("cosmos", &[net][..]), "{addr}");
            assert_eq!(d.script, script, "{addr}");
        }
        // the decoded format renders the same
        assert_eq!(render("cosmos", &script, net).unwrap(), addr);
        // and under another chain's prefix
        let other = if net == "cosmos" { "osmosis" } else { "cosmos" };
        assert_eq!(
            decode_cosmos_address(other, addr),
            Err(Error::NetworkMismatch)
        );
        let moved = render("cosmos", &script, other).unwrap();
        assert_eq!(
            decode_cosmos_address("auto", &moved).unwrap().networks,
            &[other]
        );
    }
    // the key types differ
    let k = secp(COSMOS_KEYS[0].2);
    assert_ne!(
        generate_script(&k, "cosmos"),
        generate_script(&k, "cosmos_eth")
    );
}

#[cfg(feature = "cosmos")]
#[test]
fn cosmos_rejects() {
    let addr = "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs6";
    assert!(decode_cosmos_address("auto", addr).is_ok());
    // a validator operator, an unknown chain, a bad checksum, mixed case
    let valoper = crate::cosmos::Address::decode(addr)
        .unwrap()
        .to_valoper()
        .unwrap()
        .to_string();
    assert_eq!(
        decode_cosmos_address("auto", &valoper),
        Err(Error::UnsupportedNetwork)
    );
    assert_eq!(
        decode_cosmos_address("bitcoin", addr),
        Err(Error::UnsupportedNetwork)
    );
    assert!(
        decode_cosmos_address("auto", "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rs7").is_err()
    );
    assert!(
        decode_cosmos_address("auto", "cosmos1pkptre7fdkl6gfrzlesjjvhxhlc3r4gmmk8rS6").is_err()
    );
    // a 32-byte (module or contract) account
    let mut out = [0u8; 128];
    let n = crate::cosmos::Address::new("osmo", &[7; 32])
        .unwrap()
        .encode_to_slice(&mut out)
        .unwrap();
    let long = core::str::from_utf8(&out[..n]).unwrap();
    let d = decode_cosmos_address("osmosis", long).unwrap();
    assert_eq!(&*d.script, &[7; 32]);
    assert_eq!(render("cosmos", &d.script, "osmosis").unwrap(), long);
    assert_eq!(render("cosmos", &[], "osmosis"), Err(Error::InvalidScript));
    assert_eq!(
        render("cosmos", &[1; 20], "nope"),
        Err(Error::UnsupportedNetwork)
    );
}

// --- Sui and Aptos ---

/// Sui TypeScript SDK (MystenLabs/ts-sdks at
/// 18f19bcc04a7cc4a1647a689064c72fd657109fe, as `sui/tests.rs` has them):
/// `keypair.test.ts`'s Ed25519 secret key and its address, and
/// `secp256k1-keypair.test.ts`'s public key of that secret, with its
/// address.
#[cfg(feature = "sui")]
#[test]
fn sui_keys_render_and_decode() {
    let ed = PubKey::Ed25519(crate::crypto::ed25519::public_from_seed(&h32(
        "3b940b5586823dfd02ae3b461bb4336b5ecbaefd6627aa922efc048fec0c881c",
    )));
    #[allow(unused_mut)]
    let mut cases = std::vec![(
        ed,
        "0xafedf3bc60bd296aa6830d7c48ca44e0f7a32478ae4bd7b9a6ac1dc81ff7b29b"
    )];
    #[cfg(feature = "secp256k1")]
    cases.push((
        secp("021d152307c6b72b0ed0418b0e70cd80e7f5295b8d86f5722d3f5213fbd2394f36"),
        "0x7e4f9a35bf3b5383802d990956d6f3c93e6184ebbbcf0820c124ab3a59ef77ac",
    ));
    for (key, addr) in cases {
        let script = generate_script(&key, "sui").unwrap();
        assert_eq!(render("sui", &script, "sui").unwrap(), addr);
        let d = decode_sui_address(addr).unwrap();
        assert_eq!(
            (d.format, d.networks, &*d.script),
            ("sui", &["sui"][..], &*script)
        );
        assert_eq!(decode_move_address("sui", addr), Ok(d));
        // either case
        assert_eq!(
            decode_sui_address(&addr.to_ascii_uppercase().replace("0X", "0x")).unwrap(),
            d
        );
        // under "auto" it could be an Aptos account too
        let m = decode_move_address("auto", addr).unwrap();
        assert_eq!((m.format, m.networks), ("move", &["sui", "aptos"][..]));
        assert_eq!(m.script, d.script);
        for net in ["sui", "aptos"] {
            assert_eq!(render("move", &m.script, net).unwrap(), addr);
        }
        assert_eq!(
            render("move", &m.script, "evm"),
            Err(Error::UnsupportedNetwork)
        );
    }
    assert_eq!(formats_per_network("sui"), Some(&["sui"][..]));
    // the short forms, no 0x, other lengths
    for bad in [
        "0x2",
        "afedf3bc60bd296aa6830d7c48ca44e0f7a32478ae4bd7b9a6ac1dc81ff7b29b",
        "0xafedf3bc60bd296aa6830d7c48ca44e0f7a32478ae4bd7b9a6ac1dc81ff7b2",
        "0xafedf3bc60bd296aa6830d7c48ca44e0f7a32478ae4bd7b9a6ac1dc81ff7b29b00",
        "0xafedf3bc60bd296aa6830d7c48ca44e0f7a32478ae4bd7b9a6ac1dc81ff7b29g",
    ] {
        assert_eq!(decode_sui_address(bad), Err(Error::InvalidAddress), "{bad}");
        assert!(decode_move_address("auto", bad).is_err(), "{bad}");
    }
}

/// Aptos TypeScript SDK (aptos-labs/aptos-ts-sdk at
/// 7284fda89bad74fc5cb28f94e8284b9408498693, as `aptos/tests.rs` has
/// them): `helper.ts`'s legacy Ed25519 account, and
/// `accountAddress.test.ts`'s AIP-40 forms.
#[cfg(feature = "aptos")]
#[test]
fn aptos_keys_render_and_decode() {
    let key = PubKey::Ed25519(h32(
        "de19e5d1880cac87d57484ce9ed2e84cf0f9599f12e7cc3a52e4e7657a763f2c",
    ));
    let addr = "0x978c213990c4833df71548df7ce49d54c759d6b6d932de22b24d56060b7af2aa";
    let script = generate_script(&key, "aptos").unwrap();
    assert_eq!(render("aptos", &script, "aptos").unwrap(), addr);
    let d = decode_aptos_address(addr).unwrap();
    assert_eq!(
        (d.format, d.networks, &*d.script),
        ("aptos", &["aptos"][..], &*script)
    );
    assert_eq!(decode_move_address("aptos", addr), Ok(d));
    assert_eq!(formats_per_network("aptos"), Some(&["aptos"][..]));

    // AIP-40: special addresses in short form, the others long
    let one = "0x0000000000000000000000000000000000000000000000000000000000000001";
    for form in ["0x1", one] {
        let d = decode_aptos_address(form).unwrap();
        assert_eq!(&*d.script, &h32(one)[..]);
        assert_eq!(render("aptos", &d.script, "aptos").unwrap(), "0x1");
    }
    let ten = "0x0000000000000000000000000000000000000000000000000000000000000010";
    let d = decode_aptos_address(ten).unwrap();
    assert_eq!(render("aptos", &d.script, "aptos").unwrap(), ten);
    for bad in ["0x01", "0x10", "1", &one[2..]] {
        assert_eq!(
            decode_aptos_address(bad),
            Err(Error::InvalidAddress),
            "{bad}"
        );
    }
    // the special short form is no Sui (or "auto") address
    assert!(decode_move_address("auto", "0x1").is_err());
    let m = decode_move_address("auto", one).unwrap();
    assert_eq!(render("move", &m.script, "aptos").unwrap(), one);
}

/// A 20-byte EVM address and a 32-byte Move one are told apart by length:
/// neither decoder takes the other's.
#[cfg(all(feature = "evm", any(feature = "sui", feature = "aptos")))]
#[test]
fn move_and_evm_addresses_do_not_overlap() {
    let evm = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    let lower = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
    assert!(decode_evm_address(evm).is_ok());
    for a in [evm, lower] {
        assert_eq!(decode_move_address("auto", a), Err(Error::InvalidAddress));
    }
    let long = "0x978c213990c4833df71548df7ce49d54c759d6b6d932de22b24d56060b7af2aa";
    assert_eq!(decode_evm_address(long), Err(Error::InvalidAddress));
}

// --- Kaspa ---

/// rusty-kaspa (eb30fc43b56c33662c45cd3d1ee69c35fc652690)
/// `crypto/txscript/src/standard.rs` scripts and their addresses, and the
/// mainnet P2SH output of `kaspa/tests.rs`: (network, format, script,
/// address).
#[cfg(feature = "kaspa")]
const KASPA_VECTORS: [(&str, &str, &str, &str); 3] = [
    (
        "kaspa",
        "kaspa",
        "207bc04196f1125e4f2676cd09ed14afb77223b1f62177da5488346323eaa91a69ac",
        "kaspa:qpauqsvk7yf9unexwmxsnmg547mhyga37csh0kj53q6xxgl24ydxjsgzthw5j",
    ),
    (
        "kaspa-testnet",
        "kaspa_ecdsa",
        "21ba01fc5f4e9d9879599c69a3dafdb835a7255e5f2e934e9322ecd3af190ab0f60eab",
        "kaspatest:qxaqrlzlf6wes72en3568khahq66wf27tuhfxn5nytkd8tcep2c0vrse6gdmpks",
    ),
    (
        "kaspa",
        "kaspa_p2sh",
        "aa200edb73637cce39a2be03b73fc44159105c3f4f4c4875aea0b1abbb7ff705e52087",
        "kaspa:pq8dkumr0n8rng47qwmnl3zptyg9c060f3y8tt4qkx4mkllhqhjjqpwxzewh0",
    ),
];

#[cfg(feature = "kaspa")]
#[test]
fn kaspa_decode_and_render() {
    for (net, format, script, addr) in KASPA_VECTORS {
        let script = h(script);
        for mode in ["auto", net] {
            let d = decode_kaspa_address(mode, addr).unwrap();
            assert_eq!((d.format, d.networks), (format, &[net][..]), "{addr}");
            assert_eq!(&*d.script, &script[..], "{addr}");
        }
        assert_eq!(render(format, &script, net).unwrap(), addr);
        let other = if net == "kaspa" {
            "kaspa-testnet"
        } else {
            "kaspa"
        };
        assert_eq!(
            decode_kaspa_address(other, addr),
            Err(Error::NetworkMismatch)
        );
        // under another network's prefix it decodes back to that network
        let moved = render(format, &script, "kaspa-devnet").unwrap();
        assert!(moved.starts_with("kaspadev:"), "{moved}");
        assert_eq!(
            decode_kaspa_address("auto", &moved).unwrap().networks,
            &["kaspa-devnet"]
        );
        // a format other than the script's own does not render it
        for f in ["kaspa", "kaspa_ecdsa", "kaspa_p2sh"] {
            if f != format {
                assert_eq!(render(f, &script, net), Err(Error::InvalidScript), "{f}");
            }
        }
        #[cfg(feature = "alloc")]
        assert_eq!(
            crate::out::Out::make(format, script.clone(), &[])
                .hash()
                .unwrap(),
            addr.parse::<crate::kaspa::KaspaAddress>()
                .unwrap()
                .payload()
        );
    }
    assert_eq!(
        decode_kaspa_address("bitcoin", KASPA_VECTORS[0].3),
        Err(Error::UnsupportedNetwork)
    );
    // the prefix is required
    assert!(decode_kaspa_address("auto", &KASPA_VECTORS[0].3[6..]).is_err());
}

/// The formats of a key are the scripts of the module's P2PK addresses.
#[cfg(feature = "kaspa")]
#[test]
fn kaspa_key_formats() {
    use crate::crypto::secp256k1::SecpPrivateKey;
    use crate::kaspa::{Prefix, p2pk_address, p2pk_ecdsa_address};
    for seed in [0x11u8, 0x31, 0x32] {
        let sk = SecpPrivateKey::from_bytes(&[seed; 32]).unwrap();
        let pk = PubKey::Secp256k1(sk.public_key());
        let schnorr = p2pk_address(Prefix::Mainnet, &sk);
        let ecdsa = p2pk_ecdsa_address(Prefix::Testnet, &sk);
        let s = generate_script(&pk, "kaspa").unwrap();
        assert_eq!(s.as_bytes(), schnorr.script().as_bytes());
        assert_eq!(render("kaspa", &s, "kaspa").unwrap(), schnorr.to_string());
        let s = generate_script(&pk, "kaspa_ecdsa").unwrap();
        assert_eq!(s.as_bytes(), ecdsa.script().as_bytes());
        assert_eq!(
            render("kaspa_ecdsa", &s, "kaspa-testnet").unwrap(),
            ecdsa.to_string()
        );
    }
    assert_eq!(
        formats_per_network("kaspa"),
        Some(&["kaspa", "kaspa_ecdsa"][..])
    );
}

// --- Litecoin MWEB ---

/// Litecoin Core `src/wallet/test/scriptpubkeyman_tests.cpp`
/// (`StealthAddresses`), litecoin-project/litecoin at
/// 9fe73a4bd1433f9b90ee0ea5fc6e985b6702d343: the change, peg-in and first
/// receive addresses of its keychain, with their scan and spend keys as the
/// BIP-173 reference implementation (sipa/bech32 `ref/python/segwit_addr.py`
/// at 7a7d7ab158db7078a333384e0e918c90dbc42917, without its length limit)
/// decodes them, and the same keys under the testnet prefix `tmweb` as it
/// encodes them.
#[cfg(feature = "bitcoin")]
const MWEB_VECTORS: [(&str, &str, &str); 3] = [
    (
        "ltcmweb1qq20e2arnhvxw97katjkmsd35agw3capxjkrkh7dk8d30rczm8ypxuq329nwh2twmchhqn3jqh7ua4ps539f6aazh79jy76urqht4qa59ts3at6gf",
        "029f957473bb0ce2fadd5cadb83634ea1d1c742695876bf9b63b62f1e05b39026e022a2cdd752ddbc5ee09c640bfb9da86148953aef457f1644f6b8305d75076855c",
        "tmweb1qq20e2arnhvxw97katjkmsd35agw3capxjkrkh7dk8d30rczm8ypxuq329nwh2twmchhqn3jqh7ua4ps539f6aazh79jy76urqht4qa59tss52d57",
    ),
    (
        "ltcmweb1qqg5hddkl4uhspjwg9tkmatxa4s6gswdaq9swl8vsg5xxznmye7phcqatzc62mzkg788tsrfcuegxe9q3agf5cplw7ztqdusqf7x3n2tl55x4gvyt",
        "022976b6dfaf2f00c9c82aedbeacddac348839bd0160ef9d90450c614f64cf837c03ab1634ad8ac8f1ceb80d38e6506c9411ea134c07eef09606f2004f8d19a97fa5",
        "tmweb1qqg5hddkl4uhspjwg9tkmatxa4s6gswdaq9swl8vsg5xxznmye7phcqatzc62mzkg788tsrfcuegxe9q3agf5cplw7ztqdusqf7x3n2tl558ufmcu",
    ),
    (
        "ltcmweb1qq0yq03ewm830ugmkkvrvjmyyeslcpwk8ayd7k27qx63sryy6kx3ksqm3k6jd24ld3r5dp5lzx7rm7uyxfujf8sn7v4nlxeqwrcq6k6xxwqdc6tl3",
        "03c807c72ed9e2fe2376b306c96c84cc3f80bac7e91beb2bc036a301909ab1a3680371b6a4d557ed88e8d0d3e23787bf70864f2493c27e6567f3640e1e01ab68c670",
        "tmweb1qq0yq03ewm830ugmkkvrvjmyyeslcpwk8ayd7k27qx63sryy6kx3ksqm3k6jd24ld3r5dp5lzx7rm7uyxfujf8sn7v4nlxeqwrcq6k6xxwqv3murx",
    ),
];

#[cfg(feature = "bitcoin")]
#[test]
fn mweb_decode_and_render() {
    for (main, keys, test) in MWEB_VECTORS {
        let keys = h(keys);
        assert_eq!(main.len(), MAX_ADDRESS_LEN);
        for (addr, net, other) in [
            (main, "litecoin", "litecoin-testnet"),
            (test, "litecoin-testnet", "litecoin"),
        ] {
            for mode in ["auto", net] {
                let d = decode_mweb_address(mode, addr).unwrap();
                assert_eq!((d.format, d.networks), ("mweb", &[net][..]), "{addr}");
                assert_eq!(&*d.script, &keys[..], "{addr}");
            }
            assert_eq!(
                decode_mweb_address(other, addr),
                Err(Error::NetworkMismatch)
            );
            assert_eq!(render("mweb", &keys, net).unwrap(), addr);
            // upper case, as in QR codes
            let upper = addr.to_ascii_uppercase();
            assert_eq!(
                &*decode_mweb_address("auto", &upper).unwrap().script,
                &keys[..]
            );
            // not an output script: the Bitcoin-family decoder refuses it
            assert!(decode_bitcoin_based_address("auto", addr).is_err());
        }
    }
    let keys = h(MWEB_VECTORS[0].1);
    assert_eq!(
        render("mweb", &keys, "bitcoin"),
        Err(Error::UnsupportedNetwork)
    );
    assert_eq!(
        render("mweb", &keys[..65], "litecoin"),
        Err(Error::InvalidScript)
    );
    assert_eq!(
        decode_mweb_address("bitcoin", MWEB_VECTORS[0].0),
        Err(Error::UnsupportedNetwork)
    );
}

/// Malformed MWEB addresses, encoded with the reference implementation
/// above from the first vector's keys: bech32m, version 1, a 65-byte
/// payload, a scan key that is no point (prefix 0x05), another prefix, and
/// a broken checksum.
#[cfg(feature = "bitcoin")]
#[test]
fn mweb_rejects() {
    for (addr, want) in [
        (
            "ltcmweb1qq20e2arnhvxw97katjkmsd35agw3capxjkrkh7dk8d30rczm8ypxuq329nwh2twmchhqn3jqh7ua4ps539f6aazh79jy76urqht4qa59tsypmkdt",
            Error::from(bech32::Error::WrongVariant),
        ),
        (
            "ltcmweb1pq20e2arnhvxw97katjkmsd35agw3capxjkrkh7dk8d30rczm8ypxuq329nwh2twmchhqn3jqh7ua4ps539f6aazh79jy76urqht4qa59tsh63rxx",
            Error::UnsupportedAddressVersion(1),
        ),
        (
            "ltcmweb1qq20e2arnhvxw97katjkmsd35agw3capxjkrkh7dk8d30rczm8ypxuq329nwh2twmchhqn3jqh7ua4ps539f6aazh79jy76urqht4qa5906frm8",
            Error::InvalidLength,
        ),
        (
            "ltcmweb1qqk0e2arnhvxw97katjkmsd35agw3capxjkrkh7dk8d30rczm8ypxuq329nwh2twmchhqn3jqh7ua4ps539f6aazh79jy76urqht4qa59tsqlt3zp",
            Error::InvalidKey,
        ),
        (
            "ltc1qq20e2arnhvxw97katjkmsd35agw3capxjkrkh7dk8d30rczm8ypxuq329nwh2twmchhqn3jqh7ua4ps539f6aazh79jy76urqht4qa59tsxvu04k",
            Error::UnsupportedNetwork,
        ),
    ] {
        assert_eq!(decode_mweb_address("auto", addr), Err(want), "{addr}");
    }
    let mut broken = std::string::String::from(MWEB_VECTORS[0].0);
    broken.pop();
    broken.push('h');
    assert!(decode_mweb_address("auto", &broken).is_err());
    assert!(decode_mweb_address("auto", "ltcmweb1").is_err());
}

#[cfg(all(feature = "alloc", feature = "bitcoin"))]
#[test]
fn mweb_out_round_trip() {
    let out = parse_mweb_address("auto", MWEB_VECTORS[1].0).unwrap();
    assert_eq!(out.name, "mweb");
    assert_eq!(out.address(&[]).unwrap(), MWEB_VECTORS[1].0);
    assert_eq!(
        out.address(&["litecoin-testnet"]).unwrap(),
        MWEB_VECTORS[1].2
    );
}
