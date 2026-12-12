//! The RPC JSON form of transactions (with `serde`).
//!
//! [`KaspaTx::to_json`] writes rusty-kaspa's `RpcTransaction` JSON
//! (`rpc/core/src/model/tx.rs`): camelCase fields, hex byte strings, and
//! the script public key as one hex string, its version in two big-endian
//! bytes before the script. [`KaspaTx::from_json`] reads that form and
//! kaspad's protowire form too, as REST indexers relay it: outputs with an
//! `amount` and a `scriptPublicKey` object (`version` and `scriptPublicKey`
//! or `script`), and 64-bit numbers as decimal strings.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use super::owned::{KaspaInput, KaspaOutput, KaspaTx, ScriptPublicKey};
use super::tx::{CovenantBinding, Outpoint};
use crate::Error;
use crate::hexstr;
use crate::prelude::*;

fn hex_vec(v: &Value) -> Result<Vec<u8>, Error> {
    hexstr::decode(v.as_str().ok_or(Error::InvalidData)?).ok_or(Error::InvalidData)
}

fn hex_array<const N: usize>(v: &Value) -> Result<[u8; N], Error> {
    let s = v.as_str().ok_or(Error::InvalidData)?;
    if s.len() != 2 * N {
        return Err(Error::InvalidLength);
    }
    let mut out = [0u8; N];
    hexstr::decode_to_slice(s, &mut out).ok_or(Error::InvalidData)?;
    Ok(out)
}

/// A number, or a decimal string of one.
fn uint<T: TryFrom<u64>>(v: &Value) -> Result<T, Error> {
    let n = match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().ok()
        }
        _ => None,
    };
    n.and_then(|x| T::try_from(x).ok())
        .ok_or(Error::InvalidData)
}

fn field<'a>(m: &'a Map<String, Value>, k: &str) -> Result<&'a Value, Error> {
    m.get(k).ok_or(Error::InvalidData)
}

fn object(v: &Value) -> Result<&Map<String, Value>, Error> {
    v.as_object().ok_or(Error::InvalidData)
}

fn spk_from_json(v: &Value) -> Result<ScriptPublicKey, Error> {
    match v {
        Value::String(_) => {
            let b = hex_vec(v)?;
            if b.len() < 2 {
                return Err(Error::InvalidLength);
            }
            Ok(ScriptPublicKey::new(
                u16::from_be_bytes([b[0], b[1]]),
                b[2..].to_vec(),
            ))
        }
        Value::Object(m) => {
            let script = m
                .get("script")
                .or_else(|| m.get("scriptPublicKey"))
                .ok_or(Error::InvalidData)?;
            Ok(ScriptPublicKey::new(
                uint(field(m, "version")?)?,
                hex_vec(script)?,
            ))
        }
        _ => Err(Error::InvalidData),
    }
}

fn spk_to_json(spk: &ScriptPublicKey) -> Value {
    let mut b = Vec::with_capacity(2 + spk.script.len());
    b.extend_from_slice(&spk.version.to_be_bytes());
    b.extend_from_slice(&spk.script);
    hexstr::encode(b).into()
}

fn input_from_json(v: &Value) -> Result<KaspaInput, Error> {
    let m = object(v)?;
    let op = object(field(m, "previousOutpoint")?)?;
    let mut input = KaspaInput::new(Outpoint::new(
        hex_array(field(op, "transactionId")?)?,
        uint(field(op, "index")?)?,
    ));
    input.signature_script = hex_vec(field(m, "signatureScript")?)?;
    input.sequence = uint(field(m, "sequence")?)?;
    input.sig_op_count = uint(field(m, "sigOpCount")?)?;
    input.compute_budget = match m.get("computeBudget") {
        Some(v) => uint(v)?,
        None => 0,
    };
    Ok(input)
}

fn output_from_json(v: &Value) -> Result<KaspaOutput, Error> {
    let m = object(v)?;
    let value = m
        .get("value")
        .or_else(|| m.get("amount"))
        .ok_or(Error::InvalidData)?;
    let mut o = KaspaOutput::new(uint(value)?, spk_from_json(field(m, "scriptPublicKey")?)?);
    o.covenant = match m.get("covenant") {
        None | Some(Value::Null) => None,
        Some(c) => {
            let c = object(c)?;
            Some(CovenantBinding::new(
                uint(field(c, "authorizingInput")?)?,
                hex_array(field(c, "covenantId")?)?,
            ))
        }
    };
    Ok(o)
}

impl KaspaTx {
    /// The RPC JSON form (rusty-kaspa's `RpcTransaction`), with the storage
    /// mass under both `storageMass` and the older `mass`.
    pub fn to_json(&self) -> Value {
        let inputs = self
            .inputs
            .iter()
            .map(|i| {
                let mut op = Map::new();
                op.insert(
                    "transactionId".into(),
                    hexstr::encode(i.previous_outpoint.transaction_id).into(),
                );
                op.insert("index".into(), i.previous_outpoint.index.into());
                let mut m = Map::new();
                m.insert("previousOutpoint".into(), Value::Object(op));
                m.insert(
                    "signatureScript".into(),
                    hexstr::encode(&i.signature_script).into(),
                );
                m.insert("sequence".into(), i.sequence.into());
                m.insert("sigOpCount".into(), i.sig_op_count.into());
                m.insert("computeBudget".into(), i.compute_budget.into());
                Value::Object(m)
            })
            .collect();
        let outputs = self
            .outputs
            .iter()
            .map(|o| {
                let mut m = Map::new();
                m.insert("value".into(), o.value.into());
                m.insert("scriptPublicKey".into(), spk_to_json(&o.script_public_key));
                m.insert(
                    "covenant".into(),
                    match &o.covenant {
                        Some(c) => {
                            let mut cm = Map::new();
                            cm.insert("authorizingInput".into(), c.authorizing_input.into());
                            cm.insert("covenantId".into(), hexstr::encode(c.covenant_id).into());
                            Value::Object(cm)
                        }
                        None => Value::Null,
                    },
                );
                Value::Object(m)
            })
            .collect();
        let mut m = Map::new();
        m.insert("version".into(), self.version.into());
        m.insert("inputs".into(), Value::Array(inputs));
        m.insert("outputs".into(), Value::Array(outputs));
        m.insert("lockTime".into(), self.lock_time.into());
        m.insert(
            "subnetworkId".into(),
            hexstr::encode(self.subnetwork_id).into(),
        );
        m.insert("gas".into(), self.gas.into());
        m.insert("payload".into(), hexstr::encode(&self.payload).into());
        m.insert("storageMass".into(), self.storage_mass.into());
        m.insert("mass".into(), self.storage_mass.into());
        Value::Object(m)
    }

    /// Reads the RPC JSON form, or the protowire form (see the module
    /// documentation). Verbose data is ignored. The storage mass comes from
    /// `storageMass` or `mass`, which must agree when both are present.
    pub fn from_json(v: &Value) -> Result<Self, Error> {
        let m = object(v)?;
        let inputs = field(m, "inputs")?
            .as_array()
            .ok_or(Error::InvalidData)?
            .iter()
            .map(input_from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let outputs = field(m, "outputs")?
            .as_array()
            .ok_or(Error::InvalidData)?
            .iter()
            .map(output_from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let mut tx = KaspaTx::new(uint(field(m, "version")?)?, inputs, outputs);
        tx.lock_time = uint(field(m, "lockTime")?)?;
        tx.subnetwork_id = hex_array(field(m, "subnetworkId")?)?;
        tx.gas = uint(field(m, "gas")?)?;
        tx.payload = hex_vec(field(m, "payload")?)?;
        let storage = m.get("storageMass").map(uint::<u64>).transpose()?;
        let mass = m.get("mass").map(uint::<u64>).transpose()?;
        tx.storage_mass = match (storage, mass) {
            (Some(a), Some(b)) if a != b => return Err(Error::InvalidData),
            (Some(a), _) | (None, Some(a)) => a,
            (None, None) => return Err(Error::InvalidData),
        };
        Ok(tx)
    }
}

impl Serialize for KaspaTx {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(s)
    }
}

impl<'de> Deserialize<'de> for KaspaTx {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        KaspaTx::from_json(&v).map_err(serde::de::Error::custom)
    }
}
