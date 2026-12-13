//! Output-script generation for a public key.
//!
//! [`generate_script`] derives any built-in format into an inline buffer
//! without allocating. With `alloc`, the `Script` engine wraps it with a
//! cache and `Out` conversion, and `format_def` describes each format as
//! composable `Insertable` steps.

pub use crate::Error;

#[cfg(feature = "alloc")]
use crate::prelude::*;
#[cfg(feature = "alloc")]
use alloc::collections::BTreeMap;
#[cfg(feature = "alloc")]
use core::cell::RefCell;

#[cfg(feature = "bitcoin")]
use crate::crypto::secp256k1::taproot_tweak;
#[cfg(feature = "cardano")]
use crate::hash::blake2b224;
#[cfg(all(feature = "alloc", feature = "cardano"))]
use crate::hash::blake2b224_vec;
#[cfg(feature = "massa")]
use crate::hash::blake3_256;
#[cfg(all(feature = "alloc", feature = "massa"))]
use crate::hash::blake3_vec;
#[cfg(any(feature = "evm", feature = "tron", feature = "cosmos"))]
use crate::hash::ether_hash;
#[cfg(all(
    feature = "alloc",
    any(feature = "evm", feature = "tron", feature = "cosmos")
))]
use crate::hash::ether_hash_vec;
#[cfg(any(
    feature = "bitcoin",
    feature = "zcash",
    feature = "xrp",
    feature = "cosmos"
))]
use crate::hash::hash160;
#[cfg(feature = "bitcoin")]
use crate::hash::sha256_once;
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
use crate::hash::sha256_vec;
use crate::inline::InlineBytes;
// `Format` plus the constructors `format_def` uses for the enabled chains.
#[cfg(feature = "alloc")]
use crate::insertable::*;
#[cfg(feature = "alloc")]
use crate::out::Out;
use crate::pubkey::PubKey;

/// The longest script any built-in format produces (`p2puk`: a 65-byte push
/// plus `OP_CHECKSIG`).
pub const MAX_SCRIPT_LEN: usize = 67;

/// A generated output script (or public-key encoding), stored inline.
pub type ScriptBytes = InlineBytes<MAX_SCRIPT_LEN>;

fn script_of(parts: &[&[u8]]) -> ScriptBytes {
    let mut out = ScriptBytes::new();
    for p in parts {
        out.extend_from_slice(p)
            .expect("built-in formats fit MAX_SCRIPT_LEN");
    }
    out
}

/// Generates the bytes of a built-in format (any name in [`ALL_FORMATS`], or
/// `pubkey:comp` / `pubkey:uncomp` / `pubkey:ed25519`) for `pubkey`, without
/// allocating.
///
/// Formats of chains that are not enabled are unknown
/// ([`Error::UnknownFormat`]); the key-encoding formats always exist but fail
/// with [`Error::UnsupportedKeyType`] for a key of another curve.
///
/// With the `xrp` feature, `pubkey:xrp` is the 33-byte XRP Ledger public
/// key: the compressed secp256k1 key, or `0xED` followed by the Ed25519
/// key. The `xrp` format (the 20-byte account ID) takes either kind of key.
///
/// With the `sui` feature, `pubkey:sui` is the scheme flag and the key
/// (`0x00` and an Ed25519 key, or `0x01` and a compressed secp256k1 key),
/// whose BLAKE2b-256 is the `sui` address. `aptos` is the address of an
/// Ed25519 key (its legacy authentication key). `ton_v4r2` and `ton_v5r1`
/// are the workchain byte (0) and account id of a key's standard wallet
/// (v4r2, or v5r1 on the mainnet), as TON addresses are those of wallet
/// contracts. `cosmos` is the account bytes of a Cosmos SDK secp256k1 key,
/// `cosmos_eth` those of an Ethermint one (Injective, Evmos). `kaspa` and
/// `kaspa_ecdsa` are the Kaspa script public keys paying a key with
/// Schnorr and ECDSA signatures.
pub fn generate_script(pubkey: &PubKey, name: &str) -> Result<ScriptBytes, Error> {
    let comp = || -> Result<[u8; 33], Error> {
        match pubkey {
            #[cfg(feature = "secp256k1")]
            PubKey::Secp256k1(k) => Ok(k.serialize_compressed()),
            #[allow(unreachable_patterns)]
            _ => Err(Error::UnsupportedKeyType),
        }
    };
    let uncomp = || -> Result<[u8; 65], Error> {
        match pubkey {
            #[cfg(feature = "secp256k1")]
            PubKey::Secp256k1(k) => Ok(k.serialize_uncompressed()),
            #[allow(unreachable_patterns)]
            _ => Err(Error::UnsupportedKeyType),
        }
    };
    let ed = || -> Result<[u8; 32], Error> {
        match pubkey {
            #[cfg(feature = "ed25519")]
            PubKey::Ed25519(k) => Ok(*k),
            #[allow(unreachable_patterns)]
            _ => Err(Error::UnsupportedKeyType),
        }
    };

    #[cfg(feature = "bitcoin")]
    if let Some(inner) = name.strip_prefix("p2sh:") {
        if !matches!(inner, "p2pkh" | "p2pukh" | "p2pk" | "p2puk" | "p2wpkh") {
            return Err(Error::UnknownFormat);
        }
        let redeem = generate_script(pubkey, inner)?;
        return Ok(script_of(&[&[0xa9, 0x14], &hash160(&redeem), &[0x87]]));
    }
    #[cfg(feature = "bitcoin")]
    if let Some(inner) = name.strip_prefix("p2wsh:") {
        // no `p2wpkh` here: a witness program is not a valid witness script
        // (it leaves two stack items, failing the clean-stack rule), so such
        // an output could never be spent. Nesting is `p2sh:p2wpkh`.
        if !matches!(inner, "p2pkh" | "p2pukh" | "p2pk" | "p2puk") {
            return Err(Error::UnknownFormat);
        }
        let witness_script = generate_script(pubkey, inner)?;
        return Ok(script_of(&[&[0x00, 0x20], &sha256_once(&witness_script)]));
    }

    Ok(match name {
        "pubkey:comp" => script_of(&[&comp()?]),
        "pubkey:uncomp" => script_of(&[&uncomp()?]),
        "pubkey:ed25519" => script_of(&[&ed()?]),
        #[cfg(feature = "xrp")]
        "pubkey:xrp" => match pubkey {
            PubKey::Ed25519(k) => script_of(&[&[0xed], k]),
            _ => script_of(&[&comp()?]),
        },
        #[cfg(any(feature = "bitcoin", feature = "zcash"))]
        "p2pkh" => script_of(&[&[0x76, 0xa9, 0x14], &hash160(&comp()?), &[0x88, 0xac]]),
        #[cfg(feature = "bitcoin")]
        "p2pukh" => script_of(&[&[0x76, 0xa9, 0x14], &hash160(&uncomp()?), &[0x88, 0xac]]),
        #[cfg(feature = "bitcoin")]
        "p2pk" => script_of(&[&[0x21], &comp()?, &[0xac]]),
        #[cfg(feature = "bitcoin")]
        "p2puk" => script_of(&[&[0x41], &uncomp()?, &[0xac]]),
        #[cfg(feature = "bitcoin")]
        "p2wpkh" => script_of(&[&[0x00, 0x14], &hash160(&comp()?)]),
        #[cfg(feature = "bitcoin")]
        "p2tr" => {
            let c = comp()?;
            let mut x_only = [0u8; 32];
            x_only.copy_from_slice(&c[1..]);
            let (tweaked, _) = taproot_tweak(&x_only).map_err(|_| Error::InvalidKey)?;
            script_of(&[&[0x51, 0x20], &tweaked])
        }
        #[cfg(feature = "evm")]
        "eth" => script_of(&[&ether_hash(&uncomp()?)]),
        // the same account hash as `eth` behind the 0x41 address prefix
        #[cfg(feature = "tron")]
        "tron" => script_of(&[&[crate::tron::ADDRESS_PREFIX], &ether_hash(&uncomp()?)]),
        #[cfg(feature = "massa")]
        "massa_pubkey" => script_of(&[&[0x00], &ed()?]),
        #[cfg(feature = "massa")]
        "massa" => {
            let mut massa_pubkey = [0u8; 33];
            massa_pubkey[1..].copy_from_slice(&ed()?);
            script_of(&[&[0x00, 0x00], &blake3_256(&massa_pubkey)])
        }
        #[cfg(feature = "solana")]
        "solana" => script_of(&[&ed()?]),
        // type-6 enterprise address payload (mainnet header 0x61) followed by
        // the blake2b-224 payment key hash; the address encoder adjusts the
        // network nibble.
        #[cfg(feature = "cardano")]
        "cardano" => script_of(&[&[0x61], &blake2b224(&ed()?)]),
        // the account ID: hash160 of the 33-byte XRPL public key
        #[cfg(feature = "xrp")]
        "xrp" => script_of(&[&hash160(&generate_script(pubkey, "pubkey:xrp")?)]),
        #[cfg(feature = "stellar")]
        "stellar" => script_of(&[&ed()?]),
        #[cfg(feature = "sui")]
        "pubkey:sui" => match pubkey {
            #[cfg(feature = "secp256k1")]
            PubKey::Secp256k1(k) => script_of(&[&[0x01], &k.serialize_compressed()]),
            #[allow(unreachable_patterns)]
            _ => script_of(&[&[0x00], &ed()?]),
        },
        #[cfg(feature = "sui")]
        "sui" => script_of(&[&crate::hash::blake2b_256(&generate_script(
            pubkey,
            "pubkey:sui",
        )?)]),
        #[cfg(feature = "aptos")]
        "aptos" => script_of(&[&crate::aptos::AccountAddress::from_ed25519(&ed()?).0]),
        #[cfg(feature = "ton")]
        "ton_v4r2" => script_of(&[
            &[0x00],
            &crate::ton::wallet_address::wallet_v4r2_address(&ed()?, 0).hash,
        ]),
        #[cfg(feature = "ton")]
        "ton_v5r1" => script_of(&[
            &[0x00],
            &crate::ton::wallet_address::wallet_v5r1_address(&ed()?, 0, TON_MAINNET_GLOBAL_ID).hash,
        ]),
        #[cfg(feature = "cosmos")]
        "cosmos" => script_of(&[&hash160(&comp()?)]),
        #[cfg(feature = "cosmos")]
        "cosmos_eth" => script_of(&[&ether_hash(&uncomp()?)]),
        // OP_DATA_32 <x-only key> OP_CHECKSIG
        #[cfg(feature = "kaspa")]
        "kaspa" => script_of(&[&[0x20], &comp()?[1..], &[0xac]]),
        // OP_DATA_33 <compressed key> OP_CHECKSIGECDSA
        #[cfg(feature = "kaspa")]
        "kaspa_ecdsa" => script_of(&[&[0x21], &comp()?, &[0xab]]),
        _ => return Err(Error::UnknownFormat),
    })
}

/// Returns the format definition for a name (`None` for unknown names and for
/// the formats of chains that are not enabled).
#[cfg(feature = "alloc")]
pub fn format_def(name: &str) -> Option<Format> {
    match name {
        #[cfg(any(feature = "bitcoin", feature = "zcash"))]
        "p2pkh" => Some(vec![
            b(&[0x76, 0xa9]),
            push(ihash160(lookup("pubkey:comp"))),
            b(&[0x88, 0xac]),
        ]),
        #[cfg(feature = "bitcoin")]
        "p2pukh" => Some(vec![
            b(&[0x76, 0xa9]),
            push(ihash160(lookup("pubkey:uncomp"))),
            b(&[0x88, 0xac]),
        ]),
        #[cfg(feature = "bitcoin")]
        "p2pk" => Some(vec![push(lookup("pubkey:comp")), b(&[0xac])]),
        #[cfg(feature = "bitcoin")]
        "p2puk" => Some(vec![push(lookup("pubkey:uncomp")), b(&[0xac])]),
        #[cfg(feature = "bitcoin")]
        "p2wpkh" => Some(vec![b(&[0x00]), push(ihash160(lookup("pubkey:comp")))]),
        #[cfg(feature = "bitcoin")]
        "p2tr" => Some(vec![b(&[0x51]), push(ttweak(lookup("pubkey:comp")))]),
        #[cfg(feature = "bitcoin")]
        "p2sh:p2pkh" => Some(vec![
            b(&[0xa9]),
            push(ihash160(lookup("p2pkh"))),
            b(&[0x87]),
        ]),
        #[cfg(feature = "bitcoin")]
        "p2sh:p2pukh" => Some(vec![
            b(&[0xa9]),
            push(ihash160(lookup("p2pukh"))),
            b(&[0x87]),
        ]),
        #[cfg(feature = "bitcoin")]
        "p2sh:p2pk" => Some(vec![b(&[0xa9]), push(ihash160(lookup("p2pk"))), b(&[0x87])]),
        #[cfg(feature = "bitcoin")]
        "p2sh:p2puk" => Some(vec![
            b(&[0xa9]),
            push(ihash160(lookup("p2puk"))),
            b(&[0x87]),
        ]),
        #[cfg(feature = "bitcoin")]
        "p2sh:p2wpkh" => Some(vec![
            b(&[0xa9]),
            push(ihash160(lookup("p2wpkh"))),
            b(&[0x87]),
        ]),
        #[cfg(feature = "bitcoin")]
        "p2wsh:p2pkh" => Some(vec![
            b(&[0x00]),
            push(ihash(lookup("p2pkh"), &[sha256_vec])),
        ]),
        #[cfg(feature = "bitcoin")]
        "p2wsh:p2pukh" => Some(vec![
            b(&[0x00]),
            push(ihash(lookup("p2pukh"), &[sha256_vec])),
        ]),
        #[cfg(feature = "bitcoin")]
        "p2wsh:p2pk" => Some(vec![b(&[0x00]), push(ihash(lookup("p2pk"), &[sha256_vec]))]),
        #[cfg(feature = "bitcoin")]
        "p2wsh:p2puk" => Some(vec![
            b(&[0x00]),
            push(ihash(lookup("p2puk"), &[sha256_vec])),
        ]),
        #[cfg(feature = "evm")]
        "eth" => Some(vec![ihash(lookup("pubkey:uncomp"), &[ether_hash_vec])]),
        #[cfg(feature = "tron")]
        "tron" => Some(vec![
            b(&[crate::tron::ADDRESS_PREFIX]),
            ihash(lookup("pubkey:uncomp"), &[ether_hash_vec]),
        ]),
        #[cfg(feature = "massa")]
        "massa_pubkey" => Some(vec![b(&[0x00]), lookup("pubkey:ed25519")]),
        #[cfg(feature = "massa")]
        "massa" => Some(vec![
            b(&[0x00, 0x00]),
            ihash(lookup("massa_pubkey"), &[blake3_vec]),
        ]),
        #[cfg(feature = "solana")]
        "solana" => Some(vec![lookup("pubkey:ed25519")]),
        // cardano: type-6 enterprise address payload (mainnet header 0x61) followed
        // by the blake2b-224 payment key hash. Out::address adjusts the network nibble.
        #[cfg(feature = "cardano")]
        "cardano" => Some(vec![
            b(&[0x61]),
            ihash(lookup("pubkey:ed25519"), &[blake2b224_vec]),
        ]),
        #[cfg(feature = "xrp")]
        "xrp" => Some(vec![ihash(
            lookup("pubkey:xrp"),
            &[crate::hash::sha256_vec, crate::hash::ripemd160_vec],
        )]),
        #[cfg(feature = "stellar")]
        "stellar" => Some(vec![lookup("pubkey:ed25519")]),
        #[cfg(feature = "sui")]
        "sui" => Some(vec![ihash(lookup("pubkey:sui"), &[blake2b_256_vec])]),
        #[cfg(feature = "aptos")]
        "aptos" => Some(vec![ihash(lookup("pubkey:ed25519"), &[aptos_address_vec])]),
        #[cfg(feature = "ton")]
        "ton_v4r2" => Some(vec![ihash(lookup("pubkey:ed25519"), &[ton_v4r2_vec])]),
        #[cfg(feature = "ton")]
        "ton_v5r1" => Some(vec![ihash(lookup("pubkey:ed25519"), &[ton_v5r1_vec])]),
        #[cfg(feature = "cosmos")]
        "cosmos" => Some(vec![ihash(
            lookup("pubkey:comp"),
            &[crate::hash::sha256_vec, crate::hash::ripemd160_vec],
        )]),
        #[cfg(feature = "cosmos")]
        "cosmos_eth" => Some(vec![ihash(lookup("pubkey:uncomp"), &[ether_hash_vec])]),
        #[cfg(feature = "kaspa")]
        "kaspa" => Some(vec![
            b(&[0x20]),
            ihash(lookup("pubkey:comp"), &[x_only_vec]),
            b(&[0xac]),
        ]),
        #[cfg(feature = "kaspa")]
        "kaspa_ecdsa" => Some(vec![b(&[0x21]), lookup("pubkey:comp"), b(&[0xab])]),
        _ => None,
    }
}

/// The v5r1 wallet network id of the TON mainnet.
#[cfg(feature = "ton")]
const TON_MAINNET_GLOBAL_ID: i32 = -239;

/// BLAKE2b-256, as a chainable `HashFn` (the Sui address of `pubkey:sui`).
#[cfg(all(feature = "alloc", feature = "sui"))]
fn blake2b_256_vec(data: &[u8]) -> Vec<u8> {
    crate::hash::blake2b_256(data).to_vec()
}

/// The 32-byte key of a `pubkey:ed25519` lookup.
#[cfg(all(feature = "alloc", any(feature = "aptos", feature = "ton")))]
fn ed25519_key(data: &[u8]) -> &[u8; 32] {
    data.try_into().expect("pubkey:ed25519 is 32 bytes")
}

/// The Aptos address of an Ed25519 key, as a chainable `HashFn`.
#[cfg(all(feature = "alloc", feature = "aptos"))]
fn aptos_address_vec(data: &[u8]) -> Vec<u8> {
    crate::aptos::AccountAddress::from_ed25519(ed25519_key(data))
        .0
        .to_vec()
}

/// The `ton_v4r2` script of an Ed25519 key, as a chainable `HashFn`.
#[cfg(all(feature = "alloc", feature = "ton"))]
fn ton_v4r2_vec(data: &[u8]) -> Vec<u8> {
    let a = crate::ton::wallet_address::wallet_v4r2_address(ed25519_key(data), 0);
    [&[0x00][..], &a.hash].concat()
}

/// The `ton_v5r1` script of an Ed25519 key, as a chainable `HashFn`.
#[cfg(all(feature = "alloc", feature = "ton"))]
fn ton_v5r1_vec(data: &[u8]) -> Vec<u8> {
    let a = crate::ton::wallet_address::wallet_v5r1_address(
        ed25519_key(data),
        0,
        TON_MAINNET_GLOBAL_ID,
    );
    [&[0x00][..], &a.hash].concat()
}

/// The x-only form of a compressed key (its last 32 bytes), as a chainable
/// `HashFn`.
#[cfg(all(feature = "alloc", feature = "kaspa"))]
fn x_only_vec(data: &[u8]) -> Vec<u8> {
    data.get(1..).unwrap_or_default().to_vec()
}

/// All built-in format names of the enabled chains (enumerated by `get_outs`).
pub const ALL_FORMATS: &[&str] = &[
    #[cfg(any(feature = "bitcoin", feature = "zcash"))]
    "p2pkh",
    #[cfg(feature = "bitcoin")]
    "p2pukh",
    #[cfg(feature = "bitcoin")]
    "p2pk",
    #[cfg(feature = "bitcoin")]
    "p2puk",
    #[cfg(feature = "bitcoin")]
    "p2wpkh",
    #[cfg(feature = "bitcoin")]
    "p2tr",
    #[cfg(feature = "bitcoin")]
    "p2sh:p2pkh",
    #[cfg(feature = "bitcoin")]
    "p2sh:p2pukh",
    #[cfg(feature = "bitcoin")]
    "p2sh:p2pk",
    #[cfg(feature = "bitcoin")]
    "p2sh:p2puk",
    #[cfg(feature = "bitcoin")]
    "p2sh:p2wpkh",
    #[cfg(feature = "bitcoin")]
    "p2wsh:p2pkh",
    #[cfg(feature = "bitcoin")]
    "p2wsh:p2pukh",
    #[cfg(feature = "bitcoin")]
    "p2wsh:p2pk",
    #[cfg(feature = "bitcoin")]
    "p2wsh:p2puk",
    #[cfg(feature = "evm")]
    "eth",
    #[cfg(feature = "tron")]
    "tron",
    #[cfg(feature = "massa")]
    "massa_pubkey",
    #[cfg(feature = "massa")]
    "massa",
    #[cfg(feature = "solana")]
    "solana",
    #[cfg(feature = "cardano")]
    "cardano",
    #[cfg(feature = "xrp")]
    "xrp",
    #[cfg(feature = "stellar")]
    "stellar",
    #[cfg(feature = "sui")]
    "sui",
    #[cfg(feature = "aptos")]
    "aptos",
    #[cfg(feature = "ton")]
    "ton_v5r1",
    #[cfg(feature = "ton")]
    "ton_v4r2",
    #[cfg(feature = "cosmos")]
    "cosmos",
    #[cfg(feature = "cosmos")]
    "cosmos_eth",
    #[cfg(feature = "kaspa")]
    "kaspa",
    #[cfg(feature = "kaspa")]
    "kaspa_ecdsa",
];

/// Typical formats available for each network (port of `FormatsPerNetwork`).
/// Networks of chains that are not enabled are unknown (`None`).
pub fn formats_per_network(network: &str) -> Option<&'static [&'static str]> {
    match network {
        // Bitcoin, its test networks and Litecoin support taproot.
        #[cfg(feature = "bitcoin")]
        "bitcoin" | "bitcoin-testnet" | "bitcoin-regtest" | "litecoin" => Some(&[
            "p2tr",
            "p2wpkh",
            "p2sh:p2wpkh",
            "p2puk",
            "p2pk",
            "p2pukh",
            "p2pkh",
        ]),
        // The codec also renders p2tr on these networks. Only advertise
        // the deployed witness formats here.
        #[cfg(feature = "bitcoin")]
        "namecoin" | "monacoin" | "electraproto" => {
            Some(&["p2wpkh", "p2sh:p2wpkh", "p2puk", "p2pk", "p2pukh", "p2pkh"])
        }
        #[cfg(feature = "bitcoin")]
        "bitcoin-cash"
        | "bitcoincash"
        | "bitcoin-cash-testnet"
        | "bitcoin-cash-regtest"
        | "dogecoin"
        | "dash" => Some(&["p2puk", "p2pk", "p2pukh", "p2pkh"]),
        #[cfg(feature = "zcash")]
        "zcash" | "zcash-testnet" => Some(&["p2pkh"]),
        #[cfg(feature = "evm")]
        "evm" => Some(&["eth"]),
        #[cfg(feature = "tron")]
        "tron" => Some(&["tron"]),
        #[cfg(feature = "massa")]
        "massa" => Some(&["massa"]),
        #[cfg(feature = "solana")]
        "solana" => Some(&["solana"]),
        #[cfg(feature = "cardano")]
        "cardano" | "cardano-mainnet" | "cardano-testnet" => Some(&["cardano"]),
        // classic addresses are the same on every XRP Ledger network;
        // X-addresses tell the main network from the test ones
        #[cfg(feature = "xrp")]
        "xrp" | "xrp-testnet" => Some(&["xrp"]),
        #[cfg(feature = "stellar")]
        "stellar" => Some(&["stellar"]),
        // TON addresses are those of wallet contracts: v5r1 (the current
        // default) and v4r2. The v5r1 wallet id folds in the network, and
        // `ton_v5r1` is the mainnet one.
        #[cfg(feature = "ton")]
        "ton" => Some(&["ton_v5r1", "ton_v4r2"]),
        #[cfg(feature = "ton")]
        "ton-testnet" => Some(&["ton_v4r2"]),
        // the address is the same on every Sui (and Aptos) network
        #[cfg(feature = "sui")]
        "sui" => Some(&["sui"]),
        #[cfg(feature = "aptos")]
        "aptos" => Some(&["aptos"]),
        #[cfg(feature = "kaspa")]
        "kaspa" | "kaspa-testnet" | "kaspa-simnet" | "kaspa-devnet" => {
            Some(&["kaspa", "kaspa_ecdsa"])
        }
        // a Cosmos SDK chain, named as `decode_cosmos_address` names it
        #[cfg(feature = "cosmos")]
        n if crate::address::cosmos_chain(n).is_some_and(|(_, _, eth)| eth) => {
            Some(&["cosmos_eth"])
        }
        #[cfg(feature = "cosmos")]
        n if crate::address::cosmos_chain(n).is_some() => Some(&["cosmos"]),
        _ => None,
    }
}

/// Holds a public key and caches generated output scripts for various formats.
#[cfg(feature = "alloc")]
pub struct Script {
    pubkey: PubKey,
    cache: RefCell<BTreeMap<String, Vec<u8>>>,
}

#[cfg(feature = "alloc")]
impl Script {
    /// Creates a new [`Script`] for the given public key.
    pub fn new(pubkey: impl Into<PubKey>) -> Script {
        Script {
            pubkey: pubkey.into(),
            cache: RefCell::new(BTreeMap::new()),
        }
    }

    /// The underlying public key.
    pub fn pubkey(&self) -> &PubKey {
        &self.pubkey
    }

    /// Returns the byte value for the specified format name, generating and
    /// caching it as needed.
    pub fn generate(&self, name: &str) -> Result<Vec<u8>, Error> {
        if let Some(v) = self.cache.borrow().get(name) {
            return Ok(v.clone());
        }

        let out: Vec<u8> = generate_script(&self.pubkey, name)?.into();
        self.cache
            .borrow_mut()
            .insert(name.to_string(), out.clone());
        Ok(out)
    }

    /// Returns an [`Out`] for the requested format.
    pub fn out(&self, name: &str) -> Result<Out, Error> {
        let buf = self.generate(name)?;
        Ok(Out::make(name, buf, &[]))
    }

    /// Formats the key as an address using the given format and optional network
    /// hints.
    pub fn address(&self, script: &str, flags: &[&str]) -> Result<String, crate::address::Error> {
        let out = self.out(script)?;
        out.address(flags)
    }
}

#[test]
fn network_discovery_follows_chain_features() {
    for net in ["dash", "namecoin", "monacoin", "electraproto"] {
        assert_eq!(
            formats_per_network(net).is_some(),
            cfg!(feature = "bitcoin"),
            "{net}"
        );
    }
    for net in ["cardano", "cardano-mainnet", "cardano-testnet"] {
        assert_eq!(
            formats_per_network(net),
            cfg!(feature = "cardano").then_some(&["cardano"][..]),
            "{net}"
        );
    }
    assert_eq!(formats_per_network("unknown"), None);
}

#[cfg(all(test, feature = "bitcoin"))]
mod tests {
    use super::*;
    use crate::crypto::secp256k1::SecpPrivateKey;

    #[test]
    fn generate_script_checks_names_and_key_types() {
        let secp = PubKey::Secp256k1(key().public_key());
        assert_eq!(
            generate_script(&secp, "p2puk").unwrap().len(),
            MAX_SCRIPT_LEN
        );
        assert_eq!(
            generate_script(&secp, "pubkey:ed25519"),
            Err(Error::UnsupportedKeyType)
        );
        #[cfg(feature = "solana")]
        assert_eq!(
            generate_script(&secp, "solana"),
            Err(Error::UnsupportedKeyType)
        );
        #[cfg(feature = "ed25519")]
        assert_eq!(
            generate_script(&PubKey::Ed25519([9u8; 32]), "p2sh:p2pkh"),
            Err(Error::UnsupportedKeyType)
        );
        assert_eq!(
            generate_script(&secp, "p2sh:eth"),
            Err(Error::UnknownFormat)
        );
        assert_eq!(generate_script(&secp, "nope"), Err(Error::UnknownFormat));
    }

    /// A P2WPKH program is not a spendable witness script, so `p2wsh:p2wpkh`
    /// is not a format; the P2SH nesting still is.
    #[test]
    fn p2wsh_p2wpkh_is_not_a_format() {
        let secp = PubKey::Secp256k1(key().public_key());
        assert_eq!(
            generate_script(&secp, "p2wsh:p2wpkh"),
            Err(Error::UnknownFormat)
        );
        assert!(!ALL_FORMATS.contains(&"p2wsh:p2wpkh"));
        #[cfg(feature = "alloc")]
        assert!(format_def("p2wsh:p2wpkh").is_none());
        assert!(generate_script(&secp, "p2sh:p2wpkh").is_ok());
        assert!(ALL_FORMATS.contains(&"p2sh:p2wpkh"));
        for inner in ["p2pkh", "p2pukh", "p2pk", "p2puk"] {
            let mut name = [0u8; 12];
            let n = 6 + inner.len();
            name[..6].copy_from_slice(b"p2wsh:");
            name[6..n].copy_from_slice(inner.as_bytes());
            let name = core::str::from_utf8(&name[..n]).unwrap();
            assert_eq!(generate_script(&secp, name).unwrap().len(), 34, "{name}");
        }
    }

    /// The heap-free generator must agree with the `Insertable` format
    /// definitions for every built-in format and both key types.
    #[cfg(feature = "alloc")]
    #[test]
    fn generate_script_matches_format_defs() {
        for pk in [
            PubKey::Secp256k1(key().public_key()),
            #[cfg(feature = "ed25519")]
            PubKey::Ed25519(crate::crypto::ed25519::public_from_seed(&[7u8; 32])),
        ] {
            let s = Script::new(pk.clone());
            for name in ALL_FORMATS {
                let via_defs: Result<Vec<u8>, Error> = format_def(name)
                    .unwrap()
                    .iter()
                    .map(|piece| piece.bytes(&s))
                    .collect::<Result<Vec<_>, _>>()
                    .map(|parts| parts.concat());
                match generate_script(&pk, name) {
                    Ok(got) => assert_eq!(Ok(got.to_vec()), via_defs, "{name}"),
                    Err(_) => assert!(via_defs.is_err(), "{name}"),
                }
            }
        }
    }

    fn key() -> SecpPrivateKey {
        let mut s = [0u8; 32];
        s.copy_from_slice(
            &hex::decode("eb696a065ef48a2192da5b28b694f87544b30fae8327c4510137a922f32c6dcf")
                .unwrap(),
        );
        SecpPrivateKey::from_bytes(&s).unwrap()
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn generates_p2pkh_script() {
        let s = Script::new(key().public_key());
        let script = s.generate("p2pkh").unwrap();
        // OP_DUP OP_HASH160 <20> ... OP_EQUALVERIFY OP_CHECKSIG
        assert_eq!(script.len(), 25);
        assert_eq!(&script[..3], &[0x76, 0xa9, 0x14]);
        assert_eq!(&script[23..], &[0x88, 0xac]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn generates_p2wpkh_and_p2tr() {
        let s = Script::new(key().public_key());
        let wpkh = s.generate("p2wpkh").unwrap();
        assert_eq!(wpkh.len(), 22);
        assert_eq!(&wpkh[..2], &[0x00, 0x14]);
        let tr = s.generate("p2tr").unwrap();
        assert_eq!(tr.len(), 34);
        assert_eq!(&tr[..2], &[0x51, 0x20]);
    }

    /// Every typical format of a Bitcoin-like network has an address on
    /// that network: p2tr included on the test networks, regtest and
    /// Litecoin.
    #[test]
    fn typical_formats_render_on_their_network() {
        use crate::address::{
            MAX_ADDRESS_LEN, decode_bitcoin_based_address, encode_address_to_slice,
        };
        let pk = PubKey::Secp256k1(key().public_key());
        for (net, segwit, taproot) in [
            ("bitcoin", true, "bc1p"),
            ("bitcoin-testnet", true, "tb1p"),
            ("bitcoin-regtest", true, "bcrt1p"),
            ("litecoin", true, "ltc1p"),
            ("namecoin", true, ""),
            ("monacoin", true, ""),
            ("electraproto", true, ""),
            ("bitcoin-cash", false, ""),
            ("bitcoincash", false, ""),
            ("bitcoin-cash-testnet", false, ""),
            ("bitcoin-cash-regtest", false, ""),
            ("dogecoin", false, ""),
            ("dash", false, ""),
        ] {
            let formats = formats_per_network(net).unwrap();
            assert!(formats.contains(&"p2pkh"), "{net}");
            assert_eq!(formats.contains(&"p2tr"), !taproot.is_empty(), "{net}");
            for fmt in ["p2wpkh", "p2sh:p2wpkh"] {
                assert_eq!(formats.contains(&fmt), segwit, "{net} {fmt}");
            }
            // p2pk outputs have no address form
            for fmt in formats.iter().filter(|f| !matches!(**f, "p2pk" | "p2puk")) {
                let script = generate_script(&pk, fmt).unwrap();
                let mut out = [0u8; MAX_ADDRESS_LEN];
                let n = encode_address_to_slice(fmt, &script, net, &mut out)
                    .unwrap_or_else(|e| panic!("{fmt}/{net}: {e}"));
                let address = core::str::from_utf8(&out[..n]).unwrap();
                let decoded = decode_bitcoin_based_address(net, address).unwrap();
                assert_eq!(decoded.script, script, "{net} {fmt}");
                if *fmt == "p2tr" {
                    assert!(address.starts_with(taproot), "{net}");
                }
            }
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn caching_is_consistent() {
        let s = Script::new(key().public_key());
        assert_eq!(
            s.generate("p2sh:p2wpkh").unwrap(),
            s.generate("p2sh:p2wpkh").unwrap()
        );
    }
}
