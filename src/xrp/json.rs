//! The XRPL JSON form (`tx_json`) of transactions and amounts.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use super::amount::{hex_to_slice, parse_drops, parse_mpt_value};
use super::body::TX_TYPES;
use super::tx::{
    F, T_ACCOUNT, T_AMOUNT, T_ARRAY, T_BLOB, T_HASH128, T_HASH160, T_HASH192, T_HASH256, T_ISSUE,
    T_OBJECT, T_PATHSET, T_UINT8, T_UINT16, T_UINT32, T_UINT64, T_VECTOR256, T_XCHAIN_BRIDGE, V,
};
use super::{
    AccountId, Currency, IouValue, IssuedAmount, MptAmount, XAddress, XrpAmount, XrpIssue,
    XrpPathStep, XrpTx, XrpXChainBridge, address_from_str, address_to_string,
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

/// The `UInt64` fields ripple-binary-codec writes in base 10 (its
/// `BASE10_AMOUNT_FIELDS`); the others are 16 hex digits.
fn is_base10_u64(f: F) -> bool {
    f == F::MaximumAmount
}

fn uint64_from_json(f: F, v: &Value) -> Result<u64, Error> {
    if let Some(x) = v.as_u64() {
        return Ok(x);
    }
    let s = v.as_str().ok_or(Error::InvalidData)?;
    let ok = if is_base10_u64(f) {
        (1..=20).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit())
    } else {
        (1..=16).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_hexdigit())
    };
    if !ok {
        return Err(Error::InvalidData);
    }
    let radix = if is_base10_u64(f) { 10 } else { 16 };
    u64::from_str_radix(s, radix).map_err(|_| Error::InvalidData)
}

fn issue_to_json(i: &XrpIssue) -> Value {
    let mut m = Map::new();
    match i {
        XrpIssue::Mpt(id) => {
            m.insert("mpt_issuance_id".into(), hex_upper(id).into());
        }
        XrpIssue::Issued { currency, issuer } => {
            m.insert("currency".into(), currency.to_string().into());
            m.insert("issuer".into(), address_to_string(issuer).into());
        }
        XrpIssue::Xrp => {
            m.insert("currency".into(), "XRP".into());
        }
    }
    Value::Object(m)
}

fn issue_from_json(v: &Value) -> Result<XrpIssue, Error> {
    let m = v.as_object().ok_or(Error::InvalidData)?;
    match (
        m.len(),
        m.get("currency"),
        m.get("issuer"),
        m.get("mpt_issuance_id"),
    ) {
        (1, Some(c), None, None) if currency(c)?.is_xrp() => Ok(XrpIssue::Xrp),
        (2, Some(c), Some(i), None) => Ok(XrpIssue::Issued {
            currency: currency(c)?,
            issuer: account(i)?,
        }),
        (1, None, None, Some(id)) => Ok(XrpIssue::Mpt(hex_array(id)?)),
        _ => Err(Error::InvalidData),
    }
}

fn bridge_to_json(b: &XrpXChainBridge) -> Value {
    let mut m = Map::new();
    m.insert(
        "LockingChainDoor".into(),
        address_to_string(&b.locking_chain_door).into(),
    );
    m.insert(
        "LockingChainIssue".into(),
        issue_to_json(&b.locking_chain_issue),
    );
    m.insert(
        "IssuingChainDoor".into(),
        address_to_string(&b.issuing_chain_door).into(),
    );
    m.insert(
        "IssuingChainIssue".into(),
        issue_to_json(&b.issuing_chain_issue),
    );
    Value::Object(m)
}

/// Reads a bridge object, which has exactly its four fields.
fn bridge_from_json(v: &Value) -> Result<XrpXChainBridge, Error> {
    let m = v.as_object().ok_or(Error::InvalidData)?;
    let get = |k: &str| m.get(k).ok_or(Error::InvalidData);
    if m.len() != 4 {
        return Err(Error::InvalidData);
    }
    Ok(XrpXChainBridge::new(
        account(get("LockingChainDoor")?)?,
        issue_from_json(get("LockingChainIssue")?)?,
        account(get("IssuingChainDoor")?)?,
        issue_from_json(get("IssuingChainIssue")?)?,
    ))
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
        V::U64(x) if is_base10_u64(f) => x.to_string().into(),
        V::U64(x) => hex_upper(&x.to_be_bytes()).into(),
        V::H128(h) => hex_upper(h).into(),
        V::H160(h) => hex_upper(h).into(),
        V::H192(h) => hex_upper(h).into(),
        V::H256(h) => hex_upper(h).into(),
        V::Vector256(hs) => Value::Array(hs.iter().map(|h| hex_upper(h).into()).collect()),
        V::Issue(i) => issue_to_json(i),
        V::Bridge(b) => bridge_to_json(b),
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
        if top && matches!(name.as_str(), "hash" | "ctid" | "date" | "ledger_index") {
            // informational, as nodes return them (API v2's `tx_json`)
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
        if f.type_code() == T_ACCOUNT
            && let Some(x) = v.as_str().and_then(|s| s.parse::<XAddress>().ok())
        {
            // ripple-binary-codec's `handleXAddress`: the tag moves to the
            // account's tag field, which must not also be given
            fields.push((f, V::Account(x.account)));
            if let Some(tag) = x.tag {
                let t = match f {
                    F::Account => F::SourceTag,
                    F::Destination => F::DestinationTag,
                    _ => return Err(Error::InvalidAddress),
                };
                if m.contains_key(t.name()) {
                    return Err(Error::InvalidData);
                }
                fields.push((t, V::U32(tag)));
            }
            continue;
        }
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
        T_UINT64 => V::U64(uint64_from_json(f, v)?),
        T_HASH128 => V::H128(hex_array(v)?),
        T_HASH160 => V::H160(hex_array(v)?),
        T_HASH192 => V::H192(hex_array(v)?),
        T_HASH256 => V::H256(hex_array(v)?),
        T_VECTOR256 => V::Vector256(
            v.as_array()
                .ok_or(Error::InvalidData)?
                .iter()
                .map(hex_array)
                .collect::<Result<_, _>>()?,
        ),
        T_ISSUE => V::Issue(issue_from_json(v)?),
        T_XCHAIN_BRIDGE => V::Bridge(bridge_from_json(v)?),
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

/// The JSON form of some fields.
#[cfg(test)]
pub(super) fn fields_to_json(fields: &[(F, V)]) -> Value {
    Value::Object(object_to_json(fields))
}

/// Some fields from their JSON form.
#[cfg(test)]
pub(super) fn fields_from_json(v: &Value) -> Result<Vec<(F, V)>, Error> {
    object_from_json(v.as_object().ok_or(Error::InvalidData)?, true)
}

impl XrpTx {
    /// The `tx_json` form.
    pub fn to_json(&self) -> Value {
        let mut fields = self.to_fields();
        fields.sort_by_key(|(k, _)| k.name());
        Value::Object(object_to_json(&fields))
    }

    /// Reads the `tx_json` form. The informational `hash`, `ctid`, `date`
    /// and `ledger_index` that nodes add are ignored and `DeliverMax` read
    /// as `Amount`; other fields this type does not model fail with
    /// [`Error::UnsupportedField`]. X-addresses are accepted in account
    /// fields: a tag in `Account` becomes the `SourceTag`, one in
    /// `Destination` the `DestinationTag` (giving that field as well fails
    /// with [`Error::InvalidData`]), and one elsewhere fails with
    /// [`Error::InvalidAddress`].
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
