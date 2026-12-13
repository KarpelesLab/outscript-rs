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
        let coinbase = self.txid == [0; 32] && self.vout == u32::MAX;
        let fields = if coinbase { 2 } else { 4 } + usize::from(!self.witnesses.is_empty());
        let mut st = serializer.serialize_struct("BtcTxInput", fields)?;
        if coinbase {
            st.serialize_field("coinbase", &hexstr::encode(&self.script))?;
        } else {
            st.serialize_field("txid", &hexstr::encode(self.txid))?;
            st.serialize_field("vout", &self.vout)?;
            st.serialize_field(
                "scriptSig",
                &ScriptHexOut {
                    hex: hexstr::encode(&self.script),
                },
            )?;
        }
        if !self.witnesses.is_empty() {
            let witnesses: Vec<String> = self.witnesses.iter().map(hexstr::encode).collect();
            st.serialize_field("txinwitness", &witnesses)?;
        }
        st.serialize_field("sequence", &self.sequence)?;
        st.end()
    }
}

#[derive(Serialize)]
struct ScriptHexOut {
    hex: String,
}

// Distinguish a missing field from a supplied value, rejecting JSON null.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct BtcTxInputDe {
    #[serde(default, deserialize_with = "present")]
    coinbase: Option<String>,
    #[serde(default, deserialize_with = "present")]
    txid: Option<String>,
    #[serde(default, deserialize_with = "present")]
    vout: Option<u32>,
    #[serde(rename = "scriptSig", default)]
    script_sig: Option<ScriptHexJson>,
    #[serde(default)]
    sequence: u32,
    #[serde(rename = "txinwitness", alias = "witnesses", default)]
    witnesses: Vec<String>,
}

impl<'de> Deserialize<'de> for BtcTxInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let de = BtcTxInputDe::deserialize(deserializer)?;
        let mut txid = [0u8; 32];
        let (vout, script_hex) = if let Some(coinbase) = de.coinbase {
            if de.txid.is_some() || de.vout.is_some() || de.script_sig.is_some() {
                return Err(de::Error::custom(
                    "coinbase conflicts with txid, vout or scriptSig",
                ));
            }
            (u32::MAX, coinbase)
        } else {
            if let Some(id) = de.txid.filter(|s| !s.is_empty()) {
                hexstr::decode_to_slice(&id, &mut txid)
                    .ok_or_else(|| de::Error::custom("txid must be 32 hex bytes"))?;
            }
            (
                de.vout.unwrap_or_default(),
                de.script_sig.map(|s| s.hex).unwrap_or_default(),
            )
        };
        let script = hexstr::decode(&script_hex).ok_or_else(|| de::Error::custom(INVALID_HEX))?;
        let mut witnesses = Vec::with_capacity(de.witnesses.len());
        for w in de.witnesses {
            witnesses.push(hexstr::decode(&w).ok_or_else(|| de::Error::custom(INVALID_HEX))?);
        }
        Ok(BtcTxInput {
            txid,
            vout,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_coinbase_preserves_transaction_bytes() {
        let json = r#"{
            "version":2,
            "vin":[{
                "coinbase":"03000001",
                "txinwitness":["0000000000000000000000000000000000000000000000000000000000000000"],
                "sequence":4294967295
            }],
            "vout":[{"value":0.00000001,"n":0,"scriptPubKey":{"hex":"6a"}}],
            "locktime":0
        }"#;
        let tx: BtcTx = serde_json::from_str(json).unwrap();
        let raw = concat!(
            "02000000000101",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffff0403000001ffffffff",
            "010100000000000000016a",
            "01200000000000000000000000000000000000000000000000000000000000000000",
            "00000000"
        );
        assert_eq!(hex::encode(tx.bytes()), raw);
        let encoded = serde_json::to_string(&tx).unwrap();
        let before: serde_json::Value = serde_json::from_str(json).unwrap();
        let after: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(after["vin"], before["vin"]);
        let back: BtcTx = serde_json::from_str(&encoded).unwrap();
        assert_eq!(hex::encode(back.bytes()), raw);
    }

    #[test]
    fn core_and_legacy_witness_fields() {
        let json = r#"{
            "txid":"1111111111111111111111111111111111111111111111111111111111111111",
            "vout":1, "scriptSig":{"hex":"00"}, "txinwitness":["","0102"], "sequence":1
        }"#;
        let expected: serde_json::Value = serde_json::from_str(json).unwrap();
        for text in [json.to_string(), json.replace("txinwitness", "witnesses")] {
            let input: BtcTxInput = serde_json::from_str(&text).unwrap();
            assert_eq!(input.witnesses, [vec![], vec![1, 2]]);
            assert_eq!(serde_json::to_value(&input).unwrap(), expected);
        }
        for bad in [
            r#"{"txinwitness":["00"],"witnesses":["01"]}"#,
            r#"{"txinwitness":["zz"]}"#,
            r#"{"coinbase":null}"#,
            r#"{"coinbase":"zz"}"#,
            r#"{"coinbase":"00","txid":""}"#,
            r#"{"coinbase":"00","vout":0}"#,
            r#"{"coinbase":"00","scriptSig":{"hex":"00"}}"#,
        ] {
            assert!(serde_json::from_str::<BtcTxInput>(bad).is_err(), "{bad}");
        }
    }
}
