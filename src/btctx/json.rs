//! The JSON form of [`BtcTx`], in the shape of Bitcoin Core's
//! `decoderawtransaction` (hex scripts, decimal amounts).

use super::*;
use crate::cashtoken::NftCapability;
use crate::hexstr;

use serde::de;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const INVALID_HEX: &str = "invalid hex string";

#[derive(Serialize)]
struct ScriptPubKeyJson {
    hex: String,
    #[serde(rename = "type")]
    typ: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<String>,
}

/// The `tokenData` of a Bitcoin Cash output, as Bitcoin Cash Node's
/// `decoderawtransaction` writes it.
#[derive(Serialize, Deserialize)]
struct TokenDataJson {
    category: String,
    #[serde(default = "zero_amount")]
    amount: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    nft: Option<NftJson>,
}

fn zero_amount() -> String {
    "0".into()
}

#[derive(Serialize, Deserialize)]
struct NftJson {
    capability: String,
    #[serde(default)]
    commitment: String,
}

impl Serialize for BtcTxOutput {
    /// A script with a valid CashTokens prefix is written as Bitcoin Cash
    /// Node does: the locking bytecode in `scriptPubKey`, the tokens in
    /// `tokenData`. Any other script is written whole.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (token, bytecode) = match self.split_token() {
            Ok((Some(t), bytecode)) => (Some(t), bytecode),
            _ => (None, &self.script[..]),
        };
        let mut st = serializer.serialize_struct("BtcTxOutput", 4)?;
        st.serialize_field("value", &self.amount)?;
        st.serialize_field("n", &self.n)?;
        st.serialize_field(
            "scriptPubKey",
            &ScriptPubKeyJson {
                hex: hexstr::encode(bytecode),
                typ: String::new(),
                addresses: Vec::new(),
            },
        )?;
        match token {
            Some(t) => st.serialize_field(
                "tokenData",
                &TokenDataJson {
                    category: hexstr::encode(t.category),
                    amount: t.amount.to_string(),
                    nft: t.nft.map(|n| NftJson {
                        capability: n.capability.as_str().into(),
                        commitment: hexstr::encode(n.commitment),
                    }),
                },
            )?,
            None => st.skip_field("tokenData")?,
        }
        st.end()
    }
}

#[derive(Deserialize)]
struct ScriptHexJson {
    #[serde(default)]
    hex: String,
}

#[derive(Deserialize)]
struct BtcTxOutputDe {
    #[serde(default)]
    value: BtcAmount,
    #[serde(default)]
    n: usize,
    #[serde(rename = "scriptPubKey", default)]
    script_pub_key: Option<ScriptHexJson>,
    #[serde(rename = "tokenData", default)]
    token_data: Option<TokenDataJson>,
}

impl<'de> Deserialize<'de> for BtcTxOutput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let de = BtcTxOutputDe::deserialize(deserializer)?;
        let script = match de.script_pub_key {
            Some(s) if !s.hex.is_empty() => {
                hexstr::decode(&s.hex).ok_or_else(|| de::Error::custom(INVALID_HEX))?
            }
            _ => Vec::new(),
        };
        let mut output = BtcTxOutput {
            amount: de.value,
            n: de.n,
            script,
        };
        if let Some(t) = de.token_data {
            let category: [u8; 32] = hexstr::decode(&t.category)
                .and_then(|c| c.try_into().ok())
                .ok_or_else(|| de::Error::custom("token category must be 32 hex bytes"))?;
            let amount = t
                .amount
                .parse()
                .map_err(|_| de::Error::custom("invalid token amount"))?;
            let commitment = match &t.nft {
                Some(n) => {
                    hexstr::decode(&n.commitment).ok_or_else(|| de::Error::custom(INVALID_HEX))?
                }
                None => Vec::new(),
            };
            let mut token = TokenData::fungible(category, amount);
            if let Some(n) = &t.nft {
                let capability = NftCapability::from_name(&n.capability)
                    .ok_or_else(|| de::Error::custom("invalid NFT capability"))?;
                token = TokenData::nft(category, capability, &commitment).with_amount(amount);
            }
            // the locking bytecode must not carry a prefix of its own
            if output.script.first() == Some(&crate::cashtoken::PREFIX_TOKEN) {
                return Err(de::Error::custom("scriptPubKey starts with a token prefix"));
            }
            output.set_token(Some(&token)).map_err(de::Error::custom)?;
        }
        Ok(output)
    }
}

impl Serialize for BtcTxInput {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("BtcTxInput", 5)?;
        st.serialize_field("txid", &hexstr::encode(self.txid))?;
        st.serialize_field("vout", &self.vout)?;
        st.serialize_field(
            "scriptSig",
            &ScriptHexOut {
                hex: hexstr::encode(&self.script),
            },
        )?;
        st.serialize_field("sequence", &self.sequence)?;
        let witnesses: Vec<String> = self.witnesses.iter().map(hexstr::encode).collect();
        if witnesses.is_empty() {
            st.skip_field("witnesses")?;
        } else {
            st.serialize_field("witnesses", &witnesses)?;
        }
        st.end()
    }
}

#[derive(Serialize)]
struct ScriptHexOut {
    hex: String,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct BtcTxInputDe {
    #[serde(default)]
    txid: String,
    #[serde(default)]
    vout: u32,
    #[serde(rename = "scriptSig", default)]
    script_sig: Option<ScriptHexJson>,
    #[serde(default)]
    sequence: u32,
    #[serde(default)]
    witnesses: Vec<String>,
}

impl<'de> Deserialize<'de> for BtcTxInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let de = BtcTxInputDe::deserialize(deserializer)?;
        let mut txid = [0u8; 32];
        if !de.txid.is_empty() {
            let raw = hexstr::decode(&de.txid).ok_or_else(|| de::Error::custom(INVALID_HEX))?;
            if raw.len() != 32 {
                return Err(de::Error::custom("txid must be 32 bytes"));
            }
            txid.copy_from_slice(&raw);
        }
        let script = match de.script_sig {
            Some(s) if !s.hex.is_empty() => {
                hexstr::decode(&s.hex).ok_or_else(|| de::Error::custom(INVALID_HEX))?
            }
            _ => Vec::new(),
        };
        let mut witnesses = Vec::with_capacity(de.witnesses.len());
        for w in de.witnesses {
            witnesses.push(hexstr::decode(&w).ok_or_else(|| de::Error::custom(INVALID_HEX))?);
        }
        Ok(BtcTxInput {
            txid,
            vout: de.vout,
            script,
            sequence: de.sequence,
            witnesses,
        })
    }
}

impl Serialize for BtcTx {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("BtcTx", 4)?;
        st.serialize_field("version", &self.version)?;
        st.serialize_field("vin", &self.inputs)?;
        st.serialize_field("vout", &self.outputs)?;
        st.serialize_field("locktime", &self.locktime)?;
        st.end()
    }
}

#[derive(Deserialize)]
struct BtcTxDe {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    vin: Vec<BtcTxInput>,
    #[serde(default)]
    vout: Vec<BtcTxOutput>,
    #[serde(default)]
    locktime: u32,
}

impl<'de> Deserialize<'de> for BtcTx {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let de = BtcTxDe::deserialize(deserializer)?;
        Ok(BtcTx {
            version: de.version,
            inputs: de.vin,
            outputs: de.vout,
            locktime: de.locktime,
        })
    }
}
