//! The XRPL JSON form (`tx_json`) of transactions and amounts.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use super::amount::{hex_to_slice, parse_drops, parse_mpt_value};
use super::tx::{
    F, T_ACCOUNT, T_AMOUNT, T_ARRAY, T_BLOB, T_HASH128, T_HASH256, T_OBJECT, T_PATHSET, T_UINT8,
    T_UINT16, T_UINT32, TX_TYPES, V,
};
use super::{
    AccountId, Currency, IouValue, IssuedAmount, MptAmount, XrpAmount, XrpPathStep, XrpTx,
    address_from_str, address_to_string,
};
use crate::Error;
use crate::prelude::*;

fn hex_upper(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(char::from(D[usize::from(x >> 4)]));
        s.push(char::from(D[usize::from(x & 15)]));
    }
    s
}

fn hex_vec(v: &Value) -> Result<Vec<u8>, Error> {
    let s = v.as_str().ok_or(Error::InvalidData)?;
    if s.len() % 2 != 0 {
        return Err(Error::InvalidData);
    }
    let mut out = vec![0u8; s.len() / 2];
    if !hex_to_slice(s, &mut out) {
        return Err(Error::InvalidData);
    }
    Ok(out)
}

fn hex_array<const N: usize>(v: &Value) -> Result<[u8; N], Error> {
    let s = v.as_str().ok_or(Error::InvalidData)?;
    let mut out = [0u8; N];
    if !hex_to_slice(s, &mut out) {
        return Err(Error::InvalidData);
    }
    Ok(out)
}

fn account(v: &Value) -> Result<AccountId, Error> {
    address_from_str(v.as_str().ok_or(Error::InvalidData)?)
}

fn currency(v: &Value) -> Result<Currency, Error> {
    v.as_str().ok_or(Error::InvalidData)?.parse()
}

/// The JSON form of an amount: drops as a string, or an object.
pub(super) fn amount_to_json(a: &XrpAmount) -> Value {
    match a {
        XrpAmount::Drops(d) => Value::String(d.to_string()),
        XrpAmount::Issued(a) => {
            let mut m = Map::new();
            m.insert("currency".into(), a.currency.to_string().into());
            m.insert("issuer".into(), address_to_string(&a.issuer).into());
            m.insert("value".into(), a.value.to_string().into());
            Value::Object(m)
        }
        XrpAmount::Mpt(a) => {
            let mut m = Map::new();
            m.insert("mpt_issuance_id".into(), hex_upper(&a.issuance_id).into());
            m.insert("value".into(), a.value.to_string().into());
            Value::Object(m)
        }
    }
}

/// Reads an amount's JSON form.
pub(super) fn amount_from_json(v: &Value) -> Result<XrpAmount, Error> {
    match v {
        Value::String(s) => Ok(XrpAmount::Drops(parse_drops(s)?)),
        Value::Object(m) => {
            let value = m
                .get("value")
                .and_then(Value::as_str)
                .ok_or(Error::InvalidAmount)?;
            if m.len() == 3 && m.contains_key("currency") && m.contains_key("issuer") {
                Ok(XrpAmount::Issued(IssuedAmount::new(
                    value.parse::<IouValue>()?,
                    currency(&m["currency"])?,
                    account(&m["issuer"])?,
                )))
            } else if m.len() == 2 && m.contains_key("mpt_issuance_id") {
                Ok(XrpAmount::Mpt(MptAmount::new(
                    parse_mpt_value(value)?,
                    hex_array(&m["mpt_issuance_id"])?,
                )?))
            } else {
                Err(Error::InvalidAmount)
            }
        }
        _ => Err(Error::InvalidAmount),
    }
}

fn object_to_json(fields: &[(F, V)]) -> Map<String, Value> {
    let mut m = Map::new();
    for (k, v) in fields {
        m.insert(k.name().into(), value_to_json(*k, v));
    }
    m
}

fn value_to_json(f: F, v: &V) -> Value {
    match v {
        V::U8(x) => (*x).into(),
        V::U16(t) if f == F::TransactionType => TX_TYPES
            .iter()
            .find(|e| e.0 == *t)
            .map_or_else(|| (*t).into(), |e| e.1.into()),
        V::U16(x) => (*x).into(),
        V::U32(x) => (*x).into(),
        V::H128(h) => hex_upper(h).into(),
        V::H256(h) => hex_upper(h).into(),
        V::Amount(a) => amount_to_json(a),
        V::Blob(b) => hex_upper(b).into(),
        V::Account(a) => address_to_string(a).into(),
        V::Object(fields) => Value::Object(object_to_json(fields)),
        V::Array(items) => Value::Array(
            items
                .iter()
                .map(|(k, fields)| {
                    let mut m = Map::new();
                    m.insert(k.name().into(), Value::Object(object_to_json(fields)));
                    Value::Object(m)
                })
                .collect(),
        ),
        V::PathSet(paths) => Value::Array(
            paths
                .iter()
                .map(|p| {
                    Value::Array(
                        p.iter()
                            .map(|s| {
                                let mut m = Map::new();
                                if let Some(a) = &s.account {
                                    m.insert("account".into(), address_to_string(a).into());
                                }
                                if let Some(c) = &s.currency {
                                    m.insert("currency".into(), c.to_string().into());
                                }
                                if let Some(a) = &s.issuer {
                                    m.insert("issuer".into(), address_to_string(a).into());
                                }
                                Value::Object(m)
                            })
                            .collect(),
                    )
                })
                .collect(),
        ),
    }
}

fn uint<T: TryFrom<u64>>(v: &Value) -> Result<T, Error> {
    v.as_u64()
        .and_then(|x| T::try_from(x).ok())
        .ok_or(Error::InvalidData)
}

fn object_from_json(m: &Map<String, Value>, top: bool) -> Result<Vec<(F, V)>, Error> {
    let mut fields = Vec::new();
    for (name, v) in m {
        if top && name == "hash" {
            // informational, as nodes return it
            continue;
        }
        if top && name == "DeliverMax" {
            // API v2's name for a payment's `Amount`; both must agree
            let a = amount_from_json(v)?;
            match m.get("Amount") {
                Some(x) if amount_from_json(x)? != a => return Err(Error::InvalidData),
                Some(_) => {}
                None => fields.push((F::Amount, V::Amount(a))),
            }
            continue;
        }
        let f = F::from_name(name).ok_or(Error::UnsupportedField)?;
        fields.push((f, value_from_json(f, v)?));
    }
    Ok(fields)
}

fn value_from_json(f: F, v: &Value) -> Result<V, Error> {
    Ok(match f.type_code() {
        T_UINT8 => V::U8(uint(v)?),
        T_UINT16 if f == F::TransactionType => {
            let name = v.as_str().ok_or(Error::InvalidData)?;
            let t = TX_TYPES
                .iter()
                .find(|e| e.1 == name)
                .ok_or(Error::UnsupportedTxType)?;
            V::U16(t.0)
        }
        T_UINT16 => V::U16(uint(v)?),
        T_UINT32 => V::U32(uint(v)?),
        T_HASH128 => V::H128(hex_array(v)?),
        T_HASH256 => V::H256(hex_array(v)?),
        T_AMOUNT => V::Amount(amount_from_json(v)?),
        T_BLOB => V::Blob(hex_vec(v)?),
        T_ACCOUNT => V::Account(account(v)?),
        T_OBJECT => V::Object(object_from_json(
            v.as_object().ok_or(Error::InvalidData)?,
            false,
        )?),
        T_ARRAY => {
            let mut items = Vec::new();
            for item in v.as_array().ok_or(Error::InvalidData)? {
                let m = item.as_object().ok_or(Error::InvalidData)?;
                let [(name, inner)] = m.iter().collect::<Vec<_>>()[..] else {
                    return Err(Error::InvalidData);
                };
                let k = F::from_name(name).ok_or(Error::UnsupportedField)?;
                if k.type_code() != T_OBJECT {
                    return Err(Error::InvalidData);
                }
                let inner = inner.as_object().ok_or(Error::InvalidData)?;
                items.push((k, object_from_json(inner, false)?));
            }
            V::Array(items)
        }
        T_PATHSET => {
            let mut paths = Vec::new();
            for p in v.as_array().ok_or(Error::InvalidData)? {
                let mut path = Vec::new();
                for s in p.as_array().ok_or(Error::InvalidData)? {
                    let m = s.as_object().ok_or(Error::InvalidData)?;
                    let mut step = XrpPathStep::default();
                    for (k, v) in m {
                        match k.as_str() {
                            "account" => step.account = Some(account(v)?),
                            "currency" => step.currency = Some(currency(v)?),
                            "issuer" => step.issuer = Some(account(v)?),
                            // rippled adds the step type, implied by the rest
                            "type" | "type_hex" => {}
                            _ => return Err(Error::UnsupportedField),
                        }
                    }
                    path.push(step);
                }
                paths.push(path);
            }
            V::PathSet(paths)
        }
        _ => unreachable!("every listed type is handled"),
    })
}

impl XrpTx {
    /// The `tx_json` form.
    pub fn to_json(&self) -> Value {
        let mut fields = self.to_fields();
        fields.sort_by_key(|(k, _)| k.name());
        Value::Object(object_to_json(&fields))
    }

    /// Reads the `tx_json` form. `hash` is ignored and `DeliverMax` read
    /// as `Amount`; other fields this type does not model fail with
    /// [`Error::UnsupportedField`].
    pub fn from_json(v: &Value) -> Result<Self, Error> {
        let m = v.as_object().ok_or(Error::InvalidData)?;
        XrpTx::from_fields(object_from_json(m, true)?)
    }
}

impl Serialize for XrpTx {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(s)
    }
}

impl<'de> Deserialize<'de> for XrpTx {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        XrpTx::from_json(&v).map_err(serde::de::Error::custom)
    }
}

impl Serialize for XrpAmount {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        amount_to_json(self).serialize(s)
    }
}

impl<'de> Deserialize<'de> for XrpAmount {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        amount_from_json(&v).map_err(serde::de::Error::custom)
    }
}
