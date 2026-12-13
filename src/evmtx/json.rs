//! The JSON form of [`EvmTx`], as Ethereum nodes give it (hex quantities).
//!
//! A blob transaction's [`EvmBlobSidecar`] is written as go-ethereum
//! writes and reads it: three arrays of `0x` hex, `blobs`, `commitments`
//! and `proofs` (go-ethereum `core/types/transaction_marshalling.go`,
//! `txJSON`, and `internal/ethapi/transaction_args.go`, `TransactionArgs`,
//! the arguments of `eth_sendTransaction`, `eth_signTransaction` and
//! `eth_fillTransaction`, at commit
//! `9faf70a4ae5a47c570572d2cb38a75b38b0470a3`). There is no version field:
//! go-ethereum takes a sidecar with 128 proofs per blob as an EIP-7594 one
//! (`TransactionArgs.ToTransaction`), and so does this crate. alloy's
//! name for the EIP-7594 cell proofs, `cellProofs` (alloy-rs/alloy
//! `crates/eips/src/eip7594/sidecar.rs` at
//! `6df17ab78786eadb064a593156048981edd75308`,
//! `BlobTransactionSidecarVariant`), is read too. viem sends `blobs` alone
//! and leaves the commitments and proofs to the node
//! (`src/utils/formatters/transactionRequest.ts` at wevm/viem
//! `d6b460a2d258fad5d6e6bdb9d2caedec3e8a2f67`), and ethers v6 leaves the
//! blobs out of its JSON (`Transaction.toJSON`). Deserialization requires
//! commitments and proofs even with the `kzg` feature enabled.

use super::*;
use crate::hexstr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

fn hex0x_u64(v: u64) -> String {
    format!("0x{v:x}")
}
fn hex0x_big(v: &U256) -> String {
    format!("{v:#x}")
}

fn parse_u64_auto(s: &str) -> Result<u64, core::num::ParseIntError> {
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16)
    } else {
        s.parse::<u64>()
    }
}
fn parse_big_auto(s: &str) -> Result<U256, Error> {
    U256::from_dec_or_hex_str(s)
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
    input: Option<String>,
    #[serde(default, skip_serializing)]
    data: Option<String>,
    #[serde(default)]
    nonce: String,
    #[serde(
        default,
        deserialize_with = "destination",
        skip_serializing_if = "String::is_empty"
    )]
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
    #[serde(
        rename = "maxFeePerBlobGas",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    max_fee_per_blob_gas: String,
    #[serde(
        rename = "blobVersionedHashes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    blob_versioned_hashes: Option<Vec<String>>,
    #[serde(
        rename = "authorizationList",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    authorization_list: Option<Vec<AuthorizationJson>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blobs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commitments: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proofs: Option<Vec<String>>,
    /// alloy's name for the proofs of an EIP-7594 sidecar; read only.
    #[serde(rename = "cellProofs", default, skip_serializing)]
    cell_proofs: Option<Vec<String>>,
}

/// Nodes use null for contract creation. A missing field keeps the
/// uninitialized default, so a request without a destination cannot
/// accidentally become a contract creation.
fn destination<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_else(|| "0x".into()))
}

/// `0x` and the hex of `bytes`.
fn hex0x_bytes(bytes: &[u8]) -> String {
    format!("0x{}", hexstr::encode(bytes))
}

/// The bytes of `0x`-prefixed hex.
fn bytes_hex0x(s: &str) -> Result<Vec<u8>, Error> {
    let body = s.strip_prefix("0x").ok_or(Error::InvalidData)?;
    hexstr::decode(body).ok_or(Error::InvalidData)
}

/// A KZG commitment or proof: `0x` and 96 hex digits.
fn bytes48(s: &str) -> Result<[u8; 48], Error> {
    let mut out = [0u8; 48];
    let body = s.strip_prefix("0x").ok_or(Error::InvalidData)?;
    hexstr::decode_to_slice(body, &mut out).ok_or(Error::InvalidLength)?;
    Ok(out)
}

impl EvmTxJson {
    /// Whether any sidecar field is there.
    fn has_sidecar(&self) -> bool {
        self.blobs.is_some()
            || self.commitments.is_some()
            || self.proofs.is_some()
            || self.cell_proofs.is_some()
    }

    /// The sidecar of the `blobs`, `commitments` and `proofs` (or
    /// `cellProofs`) fields. Its version is 1 (EIP-7594) for `cellProofs`
    /// or 128 proofs per blob, as go-ethereum decides it, else 0.
    fn sidecar(&self) -> Result<EvmBlobSidecar, &'static str> {
        let (Some(blobs), Some(commitments)) = (&self.blobs, &self.commitments) else {
            return Err(
                "a blob sidecar needs blobs, commitments and proofs (computing commitments \
                 and proofs needs a KZG library)",
            );
        };
        let (proofs, cells) = match (&self.proofs, &self.cell_proofs) {
            (Some(p), None) => (p, false),
            (None, Some(p)) => (p, true),
            (None, None) => return Err("blobs and commitments without proofs"),
            (Some(_), Some(_)) => return Err("both proofs and cellProofs"),
        };
        let bad = "malformed blob, commitment or proof";
        let blobs = blobs
            .iter()
            .map(|b| bytes_hex0x(b))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| bad)?;
        let list48 = |v: &[String]| v.iter().map(|x| bytes48(x)).collect::<Result<Vec<_>, _>>();
        let commitments = list48(commitments).map_err(|_| bad)?;
        let proofs = list48(proofs).map_err(|_| bad)?;
        let cell_sized = !blobs.is_empty() && proofs.len() == blobs.len() * CELL_PROOFS_PER_BLOB;
        Ok(if cells || cell_sized {
            EvmBlobSidecar::v1(blobs, commitments, proofs)
        } else {
            EvmBlobSidecar::v0(blobs, commitments, proofs)
        })
    }
}

/// An EIP-7702 authorization, as nodes give it.
#[derive(Serialize, Deserialize)]
struct AuthorizationJson {
    #[serde(rename = "chainId")]
    chain_id: String,
    address: String,
    nonce: String,
    #[serde(rename = "yParity")]
    y_parity: String,
    r: String,
    s: String,
}

impl AuthorizationJson {
    fn from_authorization(a: &EvmAuthorization) -> AuthorizationJson {
        let big = |b: &[u8; 32]| hex0x_big(&U256::from_be_bytes(b).unwrap_or(U256::ZERO));
        AuthorizationJson {
            chain_id: hex0x_big(&a.chain_id),
            address: format!("0x{}", hexstr::encode(a.address)),
            nonce: hex0x_u64(a.nonce),
            y_parity: hex0x_u64(u64::from(a.y_parity)),
            r: big(&a.r),
            s: big(&a.s),
        }
    }

    fn to_authorization(&self) -> Result<EvmAuthorization, Error> {
        let mut address = [0u8; 20];
        let body = self
            .address
            .strip_prefix("0x")
            .ok_or(Error::InvalidAddress)?;
        hexstr::decode_to_slice(body, &mut address).ok_or(Error::InvalidAddress)?;
        let nonce = parse_u64_auto(&self.nonce).map_err(|_| Error::InvalidData)?;
        let mut a = EvmAuthorization::new(parse_big_auto(&self.chain_id)?, address, nonce);
        a.y_parity = parse_u64_auto(&self.y_parity)
            .ok()
            .and_then(|v| u8::try_from(v).ok())
            .ok_or(Error::InvalidV)?;
        a.r = parse_big_auto(&self.r)?.to_be_bytes();
        a.s = parse_big_auto(&self.s)?.to_be_bytes();
        Ok(a)
    }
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
            input: Some(hex0x_bytes(&self.data)),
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
        if self.tx_type == EvmTxType::Eip4844 {
            obj.max_fee_per_blob_gas = hex0x_big(&self.max_fee_per_blob_gas);
            obj.blob_versioned_hashes = Some(
                self.blob_versioned_hashes
                    .iter()
                    .map(|h| format!("0x{}", hexstr::encode(h)))
                    .collect(),
            );
        }
        if let Some(sidecar) = &self.blob_sidecar {
            if self.tx_type != EvmTxType::Eip4844 {
                return Err(S::Error::custom(
                    "a blob sidecar on a transaction of another type",
                ));
            }
            let list48 = |v: &[[u8; 48]]| v.iter().map(|x| hex0x_bytes(x)).collect();
            obj.blobs = Some(sidecar.blobs.iter().map(|b| hex0x_bytes(b)).collect());
            obj.commitments = Some(list48(&sidecar.commitments));
            obj.proofs = Some(list48(&sidecar.proofs));
        }
        if self.tx_type == EvmTxType::Eip7702 {
            obj.authorization_list = Some(
                self.authorization_list
                    .iter()
                    .map(AuthorizationJson::from_authorization)
                    .collect(),
            );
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
                3 => EvmTxType::Eip4844,
                4 => EvmTxType::Eip7702,
                _ => return Err(D::Error::custom(crate::Error::UnsupportedTxType)),
            }
        } else if o.blob_versioned_hashes.is_some() || o.has_sidecar() {
            EvmTxType::Eip4844
        } else if o.authorization_list.is_some() {
            EvmTxType::Eip7702
        } else if !o.gas_fee_cap.is_empty() && !o.gas_tip_cap.is_empty() {
            // no type given: fee cap and tip mean EIP-1559
            EvmTxType::Eip1559
        } else {
            EvmTxType::Legacy
        };
        if !matches!(tx.tx_type, EvmTxType::Legacy | EvmTxType::Eip2930) {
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
        if !o.max_fee_per_blob_gas.is_empty() {
            tx.max_fee_per_blob_gas =
                parse_big_auto(&o.max_fee_per_blob_gas).map_err(D::Error::custom)?;
        }
        if let Some(hashes) = &o.blob_versioned_hashes {
            tx.blob_versioned_hashes = hashes
                .iter()
                .map(|h| {
                    let mut out = [0u8; 32];
                    let body = h.strip_prefix("0x").ok_or(crate::Error::InvalidData)?;
                    hexstr::decode_to_slice(body, &mut out).ok_or(crate::Error::InvalidData)?;
                    Ok(out)
                })
                .collect::<Result<_, crate::Error>>()
                .map_err(D::Error::custom)?;
        }
        if o.has_sidecar() {
            if tx.tx_type != EvmTxType::Eip4844 {
                return Err(D::Error::custom(
                    "blobs, commitments and proofs on a transaction of another type",
                ));
            }
            let sidecar = o.sidecar().map_err(D::Error::custom)?;
            // as go-ethereum, the versioned hashes are those of the
            // commitments when the JSON leaves them out
            if o.blob_versioned_hashes.is_none() {
                tx.blob_versioned_hashes = sidecar.versioned_hashes();
            }
            sidecar
                .check(&tx.blob_versioned_hashes)
                .map_err(D::Error::custom)?;
            tx.blob_sidecar = Some(sidecar);
        }
        if let Some(list) = &o.authorization_list {
            tx.authorization_list = list
                .iter()
                .map(AuthorizationJson::to_authorization)
                .collect::<Result<_, _>>()
                .map_err(D::Error::custom)?;
        }
        let calldata = |s: &str| {
            bytes_hex0x(s).map_err(|_| D::Error::custom("calldata must be 0x-prefixed hex"))
        };
        if let Some(input) = o.input {
            tx.data = calldata(&input)?;
            if let Some(data) = o.data
                && tx.data != calldata(&data)?
            {
                return Err(D::Error::custom("conflicting input and data"));
            }
        } else if let Some(data) = o.data {
            tx.data = calldata(&data)?;
        }
        if !o.nonce.is_empty() {
            tx.nonce = parse_u64_auto(&o.nonce).map_err(D::Error::custom)?;
        }
        if !o.to.is_empty() {
            // "0x" or a full 20-byte address, never a shorter one
            to_item(&o.to).map_err(D::Error::custom)?;
            if o.to == "0x" && matches!(tx.tx_type, EvmTxType::Eip4844 | EvmTxType::Eip7702) {
                return Err(D::Error::custom(crate::Error::InvalidAddress));
            }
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
        tx.signed = !tx.r.is_zero() && !tx.s.is_zero();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::secp256k1::SecpPrivateKey;
    use serde_json::{Value, json};

    #[test]
    fn rpc_calldata_aliases() {
        let key = SecpPrivateKey::from_bytes(&[7; 32]).unwrap();
        let mut expected = EvmTx::legacy(1, 0, TO, 0u64, 50_000, 1u64).with_data([0xab, 0xcd]);
        expected.sign(&key).unwrap();
        for mut request in [
            json!({"data": "0xabcd"}),
            json!({"input": "0xabcd"}),
            json!({"input": "0xabcd", "data": "0xABCD"}),
        ] {
            request["chainId"] = json!("0x1");
            request["to"] = json!(TO);
            request["gas"] = json!("0xc350");
            request["gasPrice"] = json!("0x1");
            let mut tx: EvmTx = serde_json::from_value(request).unwrap();
            tx.sign(&key).unwrap();
            assert_eq!(tx.to_bytes().unwrap(), expected.to_bytes().unwrap());
            let node = serde_json::to_value(tx).unwrap();
            assert_eq!(node["input"], "0xabcd");
            assert!(node.get("data").is_none());
        }
        for invalid in [
            json!({"input":"0xab", "data":"0xac"}),
            json!({"input":"0x", "data":"0xab"}),
            json!({"input":"0xab", "data":"ab"}),
            json!({"data":"0x1"}),
            json!({"data":"xyz"}),
        ] {
            assert!(serde_json::from_value::<EvmTx>(invalid).is_err());
        }
    }

    #[test]
    fn rpc_contract_creation() {
        for kind in ["0x0", "0x1", "0x2"] {
            let tx: EvmTx = serde_json::from_value(
                json!({"type":kind, "chainId":"0x1", "to":null, "input":"0x010203"}),
            )
            .unwrap();
            assert_eq!(tx.to, "0x");
            let parsed = EvmTx::from_bytes(&tx.to_bytes().unwrap()).unwrap();
            assert_eq!(parsed.to, "0x");
            assert_eq!(parsed.data, [1, 2, 3]);
        }
        for kind in ["0x3", "0x4"] {
            for to in [Value::Null, json!("0x")] {
                assert!(serde_json::from_value::<EvmTx>(json!({"type":kind, "to":to})).is_err());
            }
        }
        let missing: EvmTx = serde_json::from_str("{}").unwrap();
        assert_eq!(missing.sign_bytes(), Err(Error::InvalidAddress));
    }

    const TO: &str = "0x2aeb8add8337360e088b7d9ce4e857b9be60f3a7";

    /// The point at infinity, compressed: the KZG commitment of the zero
    /// blob, and its proofs.
    fn infinity() -> [u8; 48] {
        let mut p = [0u8; 48];
        p[0] = 0xc0;
        p
    }

    /// A fixture of `testdata/evm_blob_network.json` (alloy's network-form
    /// blob transactions), with `blob` in place of the blob it leaves out.
    fn fixture(version: &str, blob: &[u8]) -> (Value, Vec<u8>) {
        let all: Value =
            serde_json::from_str(include_str!("../../testdata/evm_blob_network.json")).unwrap();
        let j = all[version].clone();
        let mut raw = hex::decode(j["prefix"].as_str().unwrap()).unwrap();
        raw.extend_from_slice(blob);
        raw.extend_from_slice(&hex::decode(j["suffix"].as_str().unwrap()).unwrap());
        (j, raw)
    }

    /// The JSON of the network-form transaction `raw`, checked to read back
    /// to the same network form, sidecar included.
    fn roundtrip(raw: &[u8]) -> (EvmTx, Value) {
        let tx = EvmTx::parse_network_transaction(raw).unwrap();
        let j = serde_json::to_value(&tx).unwrap();
        let back: EvmTx = serde_json::from_value(j.clone()).unwrap();
        assert_eq!(back.blob_sidecar, tx.blob_sidecar);
        assert_eq!(back.to_network_bytes().unwrap(), raw);
        assert_eq!(back.hash().unwrap(), tx.hash().unwrap());
        // and through the text
        let text = serde_json::to_string(&tx).unwrap();
        let back: EvmTx = serde_json::from_str(&text).unwrap();
        assert_eq!(back.to_network_bytes().unwrap(), raw);
        (tx, j)
    }

    fn hex48(p: [u8; 48]) -> String {
        format!("0x{}", hex::encode(p))
    }

    #[test]
    fn sidecar_v0_fixture() {
        let (_, raw) = fixture("v0", &[0; BLOB_SIZE]);
        let (_, j) = roundtrip(&raw);
        assert_eq!(j["type"], "0x3");
        let blob = format!("0x{}", "00".repeat(BLOB_SIZE));
        assert_eq!(j["blobs"], json!([blob]));
        assert_eq!(j["commitments"], json!([hex48(infinity())]));
        assert_eq!(j["proofs"], json!([hex48(infinity())]));
        // as go-ethereum's: no version, no cellProofs
        assert!(j.get("version").is_none());
        assert!(j.get("cellProofs").is_none());
    }

    #[test]
    fn sidecar_v1_fixture() {
        let (_, raw) = fixture("v1", &[0x11; BLOB_SIZE]);
        let (tx, j) = roundtrip(&raw);
        let sidecar = tx.blob_sidecar.as_ref().unwrap();
        assert_eq!(sidecar.version, EvmBlobSidecar::VERSION_EIP7594);
        assert_eq!(j["blobs"].as_array().unwrap().len(), 1);
        assert_eq!(j["proofs"].as_array().unwrap().len(), CELL_PROOFS_PER_BLOB);

        // alloy writes the cell proofs as cellProofs
        let mut alloy = j.clone();
        let proofs = alloy.as_object_mut().unwrap().remove("proofs").unwrap();
        alloy["cellProofs"] = proofs;
        let back: EvmTx = serde_json::from_value(alloy.clone()).unwrap();
        assert_eq!(back.blob_sidecar.as_ref(), Some(sidecar));
        // but not both
        alloy["proofs"] = alloy["cellProofs"].clone();
        assert!(serde_json::from_value::<EvmTx>(alloy).is_err());
    }

    #[test]
    fn sidecar_v0_mainnet_fixture() {
        let (f, raw) = fixture("v0_mainnet", &[0x22; BLOB_SIZE]);
        let (tx, j) = roundtrip(&raw);
        assert_eq!(
            format!("0x{}", hex::encode(tx.hash().unwrap())),
            f["hash"].as_str().unwrap()
        );
        assert_eq!(j["from"].as_str().unwrap().to_lowercase(), f["from"]);
    }

    fn sidecar(version: u8, n: usize) -> EvmBlobSidecar {
        let blobs = (0..n).map(|i| vec![i as u8; BLOB_SIZE]).collect();
        let commitments = (0..n).map(|i| [i as u8 + 1; 48]).collect();
        match version {
            0 => EvmBlobSidecar::v0(blobs, commitments, vec![infinity(); n]),
            _ => EvmBlobSidecar::v1(
                blobs,
                commitments,
                vec![infinity(); n * CELL_PROOFS_PER_BLOB],
            ),
        }
    }

    fn blob_tx(sidecar: EvmBlobSidecar) -> EvmTx {
        EvmTx::eip4844(
            1,
            3,
            TO,
            0u64,
            21_000,
            30u64,
            2u64,
            9u64,
            sidecar.versioned_hashes(),
        )
        .with_blob_sidecar(sidecar)
    }

    #[test]
    fn sidecar_blob_counts() {
        let key = SecpPrivateKey::from_bytes(&[7; 32]).unwrap();
        for (version, n) in [(0, 1), (0, 2), (1, 1), (1, 3)] {
            // unsigned, as eth_signTransaction and eth_sendTransaction take
            // it
            let mut tx = blob_tx(sidecar(version, n));
            let j = serde_json::to_value(&tx).unwrap();
            assert_eq!(j["blobs"].as_array().unwrap().len(), n);
            assert_eq!(j["commitments"].as_array().unwrap().len(), n);
            let back: EvmTx = serde_json::from_value(j).unwrap();
            assert_eq!(back.blob_sidecar, tx.blob_sidecar);
            assert_eq!(back.blob_versioned_hashes, tx.blob_versioned_hashes);
            assert!(!back.signed);
            // signed, as eth_signTransaction returns it
            tx.sign(&key).unwrap();
            let raw = tx.to_network_bytes().unwrap();
            roundtrip(&raw);
        }
    }

    #[test]
    fn sidecar_fills_in_hashes_and_type() {
        // go-ethereum takes the versioned hashes from the commitments when
        // they are left out
        let tx = blob_tx(sidecar(0, 2));
        let mut j = serde_json::to_value(&tx).unwrap();
        let o = j.as_object_mut().unwrap();
        o.remove("blobVersionedHashes");
        o.remove("type");
        let back: EvmTx = serde_json::from_value(j).unwrap();
        assert_eq!(back.tx_type, EvmTxType::Eip4844);
        assert_eq!(back.blob_versioned_hashes, tx.blob_versioned_hashes);
        assert_eq!(back.blob_sidecar, tx.blob_sidecar);
    }

    #[test]
    fn sidecar_rejects_malformed() {
        let tx = blob_tx(sidecar(0, 1));
        let j = serde_json::to_value(&tx).unwrap();
        let without = |keys: &[&str]| {
            let mut j = j.clone();
            for k in keys {
                j.as_object_mut().unwrap().remove(*k);
            }
            j
        };
        let mut cases = vec![
            // blobs alone: their commitments and proofs need KZG
            without(&["commitments", "proofs"]),
            without(&["proofs"]),
            without(&["commitments"]),
            without(&["blobs"]),
        ];
        // a commitment that is not the versioned hash's
        let mut bad = j.clone();
        bad["commitments"] = json!([hex48([9; 48])]);
        cases.push(bad);
        // a short blob, a short proof
        let mut bad = j.clone();
        bad["blobs"] = json!(["0x00"]);
        cases.push(bad);
        let mut bad = j.clone();
        bad["proofs"] = json!(["0xc0"]);
        cases.push(bad);
        // one proof too many
        let mut bad = j.clone();
        bad["proofs"] = json!([hex48(infinity()), hex48(infinity())]);
        cases.push(bad);
        // not hex
        let mut bad = j.clone();
        bad["blobs"] = json!(["00"]);
        cases.push(bad);
        // on another type
        let mut bad = j.clone();
        bad["type"] = json!("0x2");
        cases.push(bad);
        for (i, case) in cases.into_iter().enumerate() {
            assert!(serde_json::from_value::<EvmTx>(case).is_err(), "case {i}");
        }

        // a sidecar on another type is not written
        let mut tx = EvmTx::eip1559(1, 7, TO, 5u64, 21_000, 30u64, 2u64);
        tx.blob_sidecar = Some(sidecar(0, 1));
        assert!(serde_json::to_value(&tx).is_err());
    }
}
