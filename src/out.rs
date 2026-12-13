//! The [`Out`] type: a generated output script with format name and network
//! flags, plus script-recognition helpers (`guess_out`, `get_outs`).

use crate::prelude::*;

#[cfg(feature = "serde")]
use serde::{Deserialize, Deserializer, Serialize};

#[cfg(feature = "bitcoin")]
use crate::address::witness_program;
#[cfg(feature = "bitcoin")]
use crate::hash::hash160;
use crate::pubkey::PubKey;
#[cfg(feature = "bitcoin")]
use crate::pushbytes::{parse_push_bytes, push_bytes};
use crate::script::{ALL_FORMATS, Script};

/// A generated output script with its format name, hex-encoded script and
/// optional network flags. With the `serde` feature it implements
/// `Serialize` and `Deserialize`. Deserialization decodes the hex script
/// to populate [`Out::bytes`]. It takes the format and flags as supplied
/// without checking whether they match that script.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize))]
pub struct Out {
    /// Format name, e.g. "p2pkh", "p2sh", "eth".
    pub name: String,
    /// Hex-encoded output script.
    pub script: String,
    /// Optional network flags / hints.
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Vec::is_empty", default)
    )]
    pub flags: Vec<String>,
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) raw: Vec<u8>,
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for Out {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct OutJson {
            name: String,
            script: String,
            #[serde(default)]
            flags: Vec<String>,
        }
        let mut out = OutJson::deserialize(deserializer)?;
        let raw = crate::hexstr::decode(&out.script)
            .ok_or_else(|| serde::de::Error::custom("invalid hex script"))?;
        out.script.make_ascii_lowercase();
        Ok(Self {
            name: out.name,
            script: out.script,
            flags: out.flags,
            raw,
        })
    }
}

impl Out {
    /// Builds an [`Out`] from a format name, raw script bytes, and flags.
    pub fn make(name: &str, script: Vec<u8>, flags: &[&str]) -> Out {
        Out {
            name: name.to_string(),
            script: crate::hexstr::encode(&script),
            flags: flags.iter().map(|s| s.to_string()).collect(),
            raw: script,
        }
    }

    /// The raw output script bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }

    /// The base format name (the part before any ':').
    pub fn base_name(&self) -> &str {
        match self.name.split_once(':') {
            Some((base, _)) => base,
            None => &self.name,
        }
    }

    /// Extracts the hash part of the output, or `None` if there is no known hash
    /// (including the formats of chains that are not enabled). For a wrapped
    /// output such as `p2sh:p2wpkh`, returns the outer script hash.
    #[allow(clippy::match_single_binding)]
    pub fn hash(&self) -> Option<Vec<u8>> {
        match self.base_name() {
            #[cfg(feature = "bitcoin")]
            "p2wpkh" | "p2wsh" | "p2tr" | "p2sh" | "p2sh32" => self
                .raw
                .get(1..)
                .and_then(parse_push_bytes)
                .map(|(d, _)| d.to_vec()),
            #[cfg(feature = "bitcoin")]
            "p2pkh" | "p2pukh" => self
                .raw
                .get(2..)
                .and_then(parse_push_bytes)
                .map(|(d, _)| d.to_vec()),
            #[cfg(feature = "bitcoin")]
            "p2pk" | "p2puk" => parse_push_bytes(&self.raw).map(|(pub_, _)| hash160(pub_).to_vec()),
            #[cfg(feature = "evm")]
            "eth" => Some(self.raw.clone()),
            // the account hash behind the address prefix
            #[cfg(feature = "tron")]
            "tron" if self.raw.len() == 21 => Some(self.raw[1..].to_vec()),
            #[cfg(feature = "massa")]
            "massa" => Some(self.raw.clone()),
            #[cfg(feature = "solana")]
            "solana" => Some(self.raw.clone()),
            // raw is "header byte + credential(s)"; return the payment/stake credential
            #[cfg(feature = "cardano")]
            "cardano" if self.raw.len() >= 29 => Some(self.raw[1..29].to_vec()),
            // the account ID, without the destination tag
            #[cfg(feature = "xrp")]
            "xrp" | "xrp_tag" if self.raw.len() >= 20 => Some(self.raw[..20].to_vec()),
            // the Ed25519 key, without the multiplexed id
            #[cfg(feature = "stellar")]
            "stellar" | "stellar_muxed" if self.raw.len() >= 32 => Some(self.raw[..32].to_vec()),
            // the account id, without the workchain
            #[cfg(feature = "ton")]
            "ton" | "ton_bounceable" | "ton_v4r2" | "ton_v5r1" if self.raw.len() == 33 => {
                Some(self.raw[1..].to_vec())
            }
            #[cfg(feature = "cosmos")]
            "cosmos" | "cosmos_eth" => Some(self.raw.clone()),
            #[cfg(feature = "sui")]
            "sui" => Some(self.raw.clone()),
            #[cfg(feature = "aptos")]
            "aptos" => Some(self.raw.clone()),
            #[cfg(any(feature = "sui", feature = "aptos"))]
            "move" => Some(self.raw.clone()),
            // the key or script hash inside the script public key
            #[cfg(feature = "kaspa")]
            "kaspa" | "kaspa_ecdsa" | "kaspa_p2sh" => {
                crate::kaspa::KaspaAddress::from_script(crate::kaspa::Prefix::Mainnet, 0, &self.raw)
                    .ok()
                    .map(|a| a.payload().to_vec())
            }
            _ => None,
        }
    }
}

impl core::fmt::Display for Out {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}:{}", self.name, self.script)
    }
}

/// Attempts to identify the output-script type of `script`, optionally using a
/// public-key hint to distinguish compressed/uncompressed variants.
///
/// Native segwit outputs are `p2wpkh`, `p2wsh` and `p2tr`; any other
/// witness program of version 1 to 16 and 2 to 40 bytes is
/// `witness_unknown`, whose [`Out::address`] is its BIP-350 bech32m address.
///
/// Bitcoin Cash's `OP_HASH256 <32 bytes> OP_EQUAL` is `p2sh32` (its address
/// is a CashAddr P2SH one with a 256-bit hash).
#[cfg(feature = "bitcoin")]
pub fn guess_out(script: &[u8], pubkey_hint: Option<&PubKey>) -> Out {
    if script.is_empty() {
        return Out::make("empty", script.to_vec(), &["invalid"]);
    }

    // native segwit: a version opcode and a single push of 2 to 40 bytes.
    // Versions 1 to 16 other than p2tr have a BIP-350 address too.
    if let Some((version, program)) = witness_program(script) {
        let name = match (version, program.len()) {
            (0, 20) => "p2wpkh",
            (0, 32) => "p2wsh",
            (0, _) => "invalid",
            (1, 32) => "p2tr",
            _ => "witness_unknown",
        };
        return Out::make(name, script.to_vec(), &[]);
    }
    if script[0] == 0 || script[0] == 0x51 {
        // OP_0 / OP_1 without a well-formed witness program
        return Out::make("invalid", script.to_vec(), &[]);
    }
    if script[0] == 0x6a {
        // OP_RETURN
        return Out::make("op_return", script.to_vec(), &[]);
    }

    let last = script[script.len() - 1];
    if last == 0xac {
        // OP_CHECKSIG
        if script.len() == 25
            && script.starts_with(&[0x76, 0xa9, 0x14])
            && script.ends_with(&[0x88, 0xac])
        {
            // pay-to-keyhash
            if let Some(hint) = pubkey_hint {
                let s = Script::new(hint.clone());
                for e in ["p2pkh", "p2pukh"] {
                    if let Ok(buf) = s.generate(e)
                        && buf == script
                    {
                        return Out::make(e, script.to_vec(), &[]);
                    }
                }
            }
            return Out::make("p2pkh", script.to_vec(), &[]);
        }
        if let Some((v, _)) = parse_push_bytes(script) {
            let mut rebuilt = push_bytes(v);
            rebuilt.push(0xac);
            if rebuilt == script {
                match v.len() {
                    33 => return Out::make("p2pk", script.to_vec(), &[]),
                    65 => return Out::make("p2puk", script.to_vec(), &[]),
                    _ => {}
                }
            }
        }
    } else if last == 0x87 {
        // OP_EQUAL (likely P2SH)
        if let [0xaa, 0x20, h @ .., 0x87] = script
            && h.len() == 32
        {
            // Bitcoin Cash P2SH32: OP_HASH256 <32> OP_EQUAL
            return Out::make("p2sh32", script.to_vec(), &[]);
        }
        if let Some((v, _)) = parse_push_bytes(&script[1..]) {
            let mut rebuilt = vec![0xa9];
            rebuilt.extend_from_slice(&push_bytes(v));
            rebuilt.push(0x87);
            if rebuilt == script {
                if let Some(hint) = pubkey_hint {
                    let s = Script::new(hint.clone());
                    for e in [
                        "p2sh:p2pk",
                        "p2sh:p2pkh",
                        "p2sh:p2puk",
                        "p2sh:p2pukh",
                        "p2sh:p2wpkh",
                    ] {
                        if let Ok(buf) = s.generate(e)
                            && buf == script
                        {
                            return Out::make(e, script.to_vec(), &[]);
                        }
                    }
                }
                return Out::make("p2sh", script.to_vec(), &[]);
            }
        }
    }

    Out::make("invalid", script.to_vec(), &[])
}

/// Returns the potential outputs that could in theory be opened with the given
/// public key.
pub fn get_outs(pubkey: impl Into<PubKey>) -> Vec<Out> {
    let s = Script::new(pubkey);
    let mut outs = Vec::new();
    for name in ALL_FORMATS {
        if let Ok(out) = s.out(name) {
            outs.push(out);
        }
    }
    outs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "serde")]
    #[test]
    fn deserialize_rebuilds_script_bytes() {
        let out = Out::make("p2sh:p2wpkh", vec![0xa9, 0x14, 0xaa], &["bitcoin"]);
        let json = serde_json::to_string(&out).unwrap();
        let back: Out = serde_json::from_str(&json).unwrap();
        assert_eq!(back.bytes(), out.bytes());
        assert_eq!(back.name, out.name);
        assert_eq!(back.script, out.script);
        assert_eq!(back.flags, out.flags);
        let unflagged: Out = serde_json::from_str(r#"{"name":"op_return","script":"6A"}"#).unwrap();
        assert_eq!(unflagged.bytes(), &[0x6a]);
        assert_eq!(unflagged.script, "6a");
        assert!(unflagged.flags.is_empty());
        for bad in ["zz", "0"] {
            let json = serde_json::json!({"name":"unknown", "script":bad});
            assert!(serde_json::from_value::<Out>(json).is_err());
        }
    }

    #[cfg(feature = "bitcoin")]
    #[test]
    fn hash_of_wrapped_output() {
        use crate::crypto::secp256k1::SecpPrivateKey;
        use crate::hash::sha256_once;

        let key = SecpPrivateKey::from_bytes(&[1; 32]).unwrap();
        let scripts = Script::new(key.public_key());
        let wpkh = scripts.generate("p2wpkh").unwrap();
        let sh = scripts.out("p2sh:p2wpkh").unwrap();
        assert_eq!(sh.hash(), Some(hash160(&wpkh).to_vec()));
        let pkh = scripts.generate("p2pkh").unwrap();
        let wsh = scripts.out("p2wsh:p2pkh").unwrap();
        assert_eq!(wsh.hash(), Some(sha256_once(&pkh).to_vec()));
        assert_eq!(guess_out(wsh.bytes(), None).hash(), wsh.hash());
    }

    #[test]
    fn hash_returns_none_on_short_raw() {
        // raw shorter than the format's fixed prefix must yield None, not panic.
        assert_eq!(Out::make("p2wpkh", vec![], &[]).hash(), None);
        assert_eq!(Out::make("p2pkh", vec![0x76], &[]).hash(), None);
        assert_eq!(Out::make("p2sh", vec![], &[]).hash(), None);
        assert_eq!(Out::make("cardano", vec![0x01], &[]).hash(), None);
        // unknown formats have no hash either
        assert_eq!(Out::make("nope", vec![1, 2, 3], &[]).hash(), None);
    }

    /// Witness programs are recognized by their exact template, not just by
    /// the first byte and the total length.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn guess_out_requires_exact_witness_templates() {
        let script = |version: u8, push: u8, len: usize| {
            let mut s = vec![version, push];
            s.resize(len, 0x11);
            s
        };
        for (version, push, len, want) in [
            (0x00, 0x14, 22, "p2wpkh"),
            (0x00, 0x20, 34, "p2wsh"),
            (0x51, 0x20, 34, "p2tr"),
            // right first byte and length, wrong push opcode
            (0x00, 0x15, 22, "invalid"),
            (0x00, 0x20, 22, "invalid"),
            (0x00, 0x14, 34, "invalid"),
            (0x00, 0x21, 34, "invalid"),
            (0x51, 0x21, 34, "invalid"),
            (0x51, 0x14, 34, "invalid"),
            // wrong length
            (0x00, 0x14, 21, "invalid"),
            (0x00, 0x20, 35, "invalid"),
            (0x51, 0x20, 33, "invalid"),
        ] {
            let s = script(version, push, len);
            assert_eq!(guess_out(&s, None).name, want, "{}", hex::encode(&s));
        }
        assert_eq!(guess_out(&[0x00], None).name, "invalid");
        assert_eq!(guess_out(&[0x51], None).name, "invalid");
    }

    /// Bitcoin Cash P2SH32 (CHIP-2022-05-Pay-to-Script-Hash-32): recognized
    /// by its exact template, with its 32-byte hash and CashAddr address
    /// (the CashTokens CHIP's `bitcoincash:pvqq...` vector).
    #[cfg(feature = "bitcoin")]
    #[test]
    fn guess_out_p2sh32() {
        let hash = hex::decode("0000000000000000000000000000123456789000000000000000000000000000")
            .unwrap();
        let mut s = vec![0xaa, 0x20];
        s.extend_from_slice(&hash);
        s.push(0x87);
        let out = guess_out(&s, None);
        assert_eq!(out.name, "p2sh32");
        assert_eq!(out.hash(), Some(hash));
        let addr = "bitcoincash:pvqqqqqqqqqqqqqqqqqqqqqqzg69v7ysqqqqqqqqqqqqqqqqqqqqqpkp7fqn0";
        assert_eq!(out.address(&["bitcoin-cash"]).unwrap(), addr);
        let back = crate::parse_bitcoin_based_address("auto", addr).unwrap();
        assert_eq!((back.name.as_str(), back.bytes()), ("p2sh32", &s[..]));
        assert_eq!(
            out.address(&["bitcoin"]),
            Err(crate::Error::UnsupportedNetwork)
        );
        // other lengths and opcodes are not p2sh32
        assert_eq!(guess_out(&s[1..], None).name, "invalid");
        let mut wrong = s.clone();
        wrong[1] = 0x21;
        assert_eq!(guess_out(&wrong, None).name, "invalid");
    }

    /// The CashAddr vectors of the plain and token-aware types: an output
    /// decoded from either renders both forms, `Out::address` the plain one
    /// and `Out::token_aware_address` the token-aware one.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn token_aware_address_vectors() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../testdata/cashaddr.json")).unwrap();
        let mut checked = 0;
        for v in vectors {
            let addr = v["cashaddr"].as_str().unwrap();
            let Ok(d) = crate::decode_cashaddr("auto", addr) else {
                continue;
            };
            let out = Out::from(d.address);
            let (plain, token) = if d.token_aware {
                (out.address(&[]).unwrap(), addr.to_string())
            } else {
                (addr.to_string(), out.token_aware_address(&[]).unwrap())
            };
            assert_eq!(out.address(&[]).unwrap(), plain, "{addr}");
            assert_eq!(out.token_aware_address(&[]).unwrap(), token, "{addr}");
            let back = crate::decode_cashaddr("auto", &token).unwrap();
            assert!(back.token_aware, "{addr}");
            assert_eq!(back.address, d.address, "{addr}");
            checked += 1;
        }
        assert!(checked >= 10, "{checked}");

        // only on Bitcoin Cash, for the CashAddr formats, with their scripts
        let p2pkh = crate::decode_cashaddr(
            "auto",
            "bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2",
        )
        .unwrap()
        .address;
        let out = Out::from(p2pkh);
        let test = out.token_aware_address(&["bitcoin-cash-testnet"]).unwrap();
        assert!(test.starts_with("bchtest:z"), "{test}");
        let back = crate::decode_cashaddr("bitcoin-cash-testnet", &test).unwrap();
        assert!(back.token_aware);
        assert_eq!(back.address.script, out.bytes()[..]);
        assert_eq!(
            out.token_aware_address(&["bitcoin"]),
            Err(crate::Error::UnsupportedNetwork)
        );
        let wrong = Out::make("p2sh", out.bytes().to_vec(), &["bitcoin-cash"]);
        assert_eq!(
            wrong.token_aware_address(&[]),
            Err(crate::Error::InvalidScript)
        );
        let wpkh = Out::make("p2wpkh", vec![0; 22], &["bitcoin-cash"]);
        assert_eq!(
            wpkh.token_aware_address(&[]),
            Err(crate::Error::UnsupportedFormat)
        );
    }

    /// BIP-350's valid scriptPubKeys, v1 and v16 programs of unusual
    /// lengths included, are classified and render as its addresses.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn guess_out_bip350_vectors() {
        use crate::address::tests::BIP350_VALID;
        for (addr, spk, net, fmt) in BIP350_VALID {
            let out = guess_out(&hex::decode(spk).unwrap(), None);
            assert_eq!(out.name, fmt, "{addr}");
            assert_eq!(out.address(&[net]).unwrap(), addr.to_ascii_lowercase());
        }
    }

    /// Witness versions 2 to 16 (and v1 other than 32 bytes) with programs
    /// of 2 to 40 bytes have an address that parses back to the script.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn guess_out_witness_v1_to_v16() {
        for version in 1u8..=16 {
            for len in 0u8..=42 {
                let mut s = vec![0x50 + version, len];
                s.resize(2 + len as usize, 0xa5);
                let out = guess_out(&s, None);
                let want = match (version, len) {
                    (_, 0..=1 | 41..) => "invalid",
                    (1, 32) => "p2tr",
                    _ => "witness_unknown",
                };
                assert_eq!(out.name, want, "{}", hex::encode(&s));
                if want == "invalid" {
                    continue;
                }
                for net in ["bitcoin", "bitcoin-testnet", "bitcoin-regtest"] {
                    let addr = out.address(&[net]).unwrap();
                    let back = crate::parse_bitcoin_based_address(net, &addr).unwrap();
                    assert_eq!((back.name.as_str(), back.bytes()), (want, &s[..]), "{addr}");
                }
            }
        }
        // a push that does not end the script is no witness program
        assert_eq!(guess_out(&[0x52, 0x02, 0, 0, 0], None).name, "invalid");
        assert_eq!(guess_out(&[0x52, 0x02, 0], None).name, "invalid");
    }
}
