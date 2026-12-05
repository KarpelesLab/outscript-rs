//! The JSON form of [`EvmTx`], as Ethereum nodes give it (hex quantities).

use super::*;
use crate::hexstr;

use num_traits::Num;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

fn hex0x_u64(v: u64) -> String {
    format!("0x{v:x}")
}
fn hex0x_big(v: &BigInt) -> String {
    format!("0x{v:x}")
}

fn parse_u64_auto(s: &str) -> Result<u64, core::num::ParseIntError> {
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16)
    } else {
        s.parse::<u64>()
    }
}
fn parse_big_auto(s: &str) -> Result<BigInt, num_bigint::ParseBigIntError> {
    if let Some(h) = s.strip_prefix("0x") {
        BigInt::from_str_radix(h, 16)
    } else {
        BigInt::from_str_radix(s, 10)
    }
}

#[derive(Serialize, Deserialize, Default)]
struct EvmTxJson {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    from: String,
    #[serde(default)]
    gas: String,
    #[serde(rename = "gasPrice", default, skip_serializing_if = "String::is_empty")]
    gas_price: String,
    #[serde(
        rename = "maxPriorityFeePerGas",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    gas_tip_cap: String,
    #[serde(
        rename = "maxFeePerGas",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    gas_fee_cap: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    hash: String,
    #[serde(default)]
    input: String,
    #[serde(default)]
    nonce: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    to: String,
    #[serde(default)]
    value: String,
    #[serde(rename = "chainId", default)]
    chain_id: String,
    #[serde(default)]
    v: String,
    #[serde(default)]
    r: String,
    #[serde(default)]
    s: String,
    /// The EIP-2718 type, e.g. `"0x2"`. Optional on input: without it the
    /// type is inferred from the fee fields.
    #[serde(rename = "type", default, skip_serializing_if = "String::is_empty")]
    tx_type: String,
    #[serde(
        rename = "accessList",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    access_list: Option<Vec<AccessListEntryJson>>,
}

#[derive(Serialize, Deserialize)]
struct AccessListEntryJson {
    address: String,
    #[serde(rename = "storageKeys", default)]
    storage_keys: Vec<String>,
}

/// The JSON form of an access list; `None` when empty.
fn access_list_to_json(entries: &[RlpItem]) -> Result<Option<Vec<AccessListEntryJson>>, Error> {
    check_access_list(entries)?;
    if entries.is_empty() {
        return Ok(None);
    }
    let hex0x = |item: &RlpItem| format!("0x{}", hexstr::encode(item.as_bytes().unwrap_or(&[])));
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some([address, RlpItem::List(keys)]) = entry.as_list() else {
            return Err(Error::InvalidData);
        };
        out.push(AccessListEntryJson {
            address: hex0x(address),
            storage_keys: keys.iter().map(hex0x).collect(),
        });
    }
    Ok(Some(out))
}

/// `"0x"` followed by exactly `2 * N` hex digits.
fn fixed_hex<const N: usize>(s: &str) -> Result<RlpItem, Error> {
    let mut out = [0u8; N];
    let body = s.strip_prefix("0x").ok_or(Error::InvalidData)?;
    hexstr::decode_to_slice(body, &mut out).ok_or(Error::InvalidData)?;
    Ok(RlpItem::Bytes(out.to_vec()))
}

fn access_list_from_json(entries: &[AccessListEntryJson]) -> Result<Vec<RlpItem>, Error> {
    entries
        .iter()
        .map(|e| {
            let keys = e
                .storage_keys
                .iter()
                .map(|k| fixed_hex::<32>(k))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(RlpItem::List(vec![
                fixed_hex::<20>(&e.address)?,
                RlpItem::List(keys),
            ]))
        })
        .collect()
}

impl Serialize for EvmTx {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error;
        let mut obj = EvmTxJson {
            tx_type: hex0x_u64(u64::from(self.tx_type.type_value())),
            access_list: access_list_to_json(&self.access_list).map_err(S::Error::custom)?,
            gas: hex0x_u64(self.gas),
            input: format!("0x{}", hexstr::encode(&self.data)),
            nonce: hex0x_u64(self.nonce),
            to: self.to.clone(),
            value: hex0x_big(&self.value),
            chain_id: hex0x_u64(self.chain_id),
            ..Default::default()
        };
        if matches!(self.tx_type, EvmTxType::Legacy | EvmTxType::Eip2930) {
            obj.gas_price = hex0x_big(&self.gas_fee_cap);
        } else {
            obj.gas_fee_cap = hex0x_big(&self.gas_fee_cap);
            obj.gas_tip_cap = hex0x_big(&self.gas_tip_cap);
        }
        if self.signed {
            obj.from = self.sender_address().unwrap_or_default();
            obj.v = hex0x_big(&self.y);
            obj.r = hex0x_big(&self.r);
            obj.s = hex0x_big(&self.s);
        }
        obj.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EvmTx {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let o = EvmTxJson::deserialize(deserializer)?;
        let mut tx = EvmTx::default();
        if !o.gas.is_empty() {
            tx.gas = parse_u64_auto(&o.gas).map_err(D::Error::custom)?;
        }
        let typed = !o.tx_type.is_empty();
        tx.tx_type = if typed {
            match parse_u64_auto(&o.tx_type).map_err(D::Error::custom)? {
                0 => EvmTxType::Legacy,
                1 => EvmTxType::Eip2930,
                2 => EvmTxType::Eip1559,
                _ => return Err(D::Error::custom(crate::Error::UnsupportedTxType)),
            }
        } else if !o.gas_fee_cap.is_empty() && !o.gas_tip_cap.is_empty() {
            // no type given: fee cap and tip mean EIP-1559
            EvmTxType::Eip1559
        } else {
            EvmTxType::Legacy
        };
        if tx.tx_type == EvmTxType::Eip1559 {
            if !o.gas_fee_cap.is_empty() {
                tx.gas_fee_cap = parse_big_auto(&o.gas_fee_cap).map_err(D::Error::custom)?;
            }
            if !o.gas_tip_cap.is_empty() {
                tx.gas_tip_cap = parse_big_auto(&o.gas_tip_cap).map_err(D::Error::custom)?;
            }
        } else if !o.gas_price.is_empty() {
            tx.gas_fee_cap = parse_big_auto(&o.gas_price).map_err(D::Error::custom)?;
        } else if typed && !o.gas_fee_cap.is_empty() {
            tx.gas_fee_cap = parse_big_auto(&o.gas_fee_cap).map_err(D::Error::custom)?;
        }
        if let Some(access_list) = &o.access_list {
            tx.access_list = access_list_from_json(access_list).map_err(D::Error::custom)?;
        }
        if !o.input.is_empty() {
            let h = o
                .input
                .strip_prefix("0x")
                .ok_or_else(|| D::Error::custom("input must start with 0x"))?;
            tx.data = hexstr::decode(h).ok_or_else(|| D::Error::custom("input is not hex"))?;
        }
        if !o.nonce.is_empty() {
            tx.nonce = parse_u64_auto(&o.nonce).map_err(D::Error::custom)?;
        }
        if !o.to.is_empty() {
            // "0x" or a full 20-byte address, never a shorter one
            to_item(&o.to).map_err(D::Error::custom)?;
            tx.to = o.to;
        }
        if !o.value.is_empty() {
            tx.value = parse_big_auto(&o.value).map_err(D::Error::custom)?;
        }
        if !o.chain_id.is_empty() {
            tx.chain_id = parse_u64_auto(&o.chain_id).map_err(D::Error::custom)?;
        }
        if !o.v.is_empty() {
            tx.y = parse_big_auto(&o.v).map_err(D::Error::custom)?;
        }
        if !o.r.is_empty() {
            tx.r = parse_big_auto(&o.r).map_err(D::Error::custom)?;
        }
        if !o.s.is_empty() {
            tx.s = parse_big_auto(&o.s).map_err(D::Error::custom)?;
        }
        // A signature makes this a signed transaction: `hash` and `to_bytes`
        // must cover it.
        tx.signed = tx.r.sign() != Sign::NoSign && tx.s.sign() != Sign::NoSign;
        // A legacy transaction's chain id is in its EIP-155 v when the JSON
        // does not give it.
        if tx.signed
            && tx.tx_type == EvmTxType::Legacy
            && o.chain_id.is_empty()
            && let Some(v) = tx.y.to_u64()
            && v >= 35
        {
            tx.chain_id = (v - 35) / 2;
        }
        Ok(tx)
    }
}
