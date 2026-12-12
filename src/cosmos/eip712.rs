//! Injective's EIP-712 transactions: the `ExtensionOptionsWeb3Tx`
//! extension, and (with `evm` and `serde`) the typed data an Ethereum
//! wallet signs in their place.
//!
//! A transaction signed by an Ethereum wallet (MetaMask...) carries the
//! extension `/injective.types.v1beta1.ExtensionOptionsWeb3Tx` (the EVM
//! chain id of the typed data, and an optional fee payer and its
//! signature) and its signer signs EIP-712 typed data built from the
//! transaction, in one of two forms, by its sign mode:
//!
//! - [`SIGN_MODE_LEGACY_AMINO_JSON`](super::SIGN_MODE_LEGACY_AMINO_JSON)
//!   (the Ethermint form, "v1"): the message is the amino JSON `StdSignDoc`
//!   of the body without its extensions, under the domain `Injective
//!   Web3` / `1.0.0` / chain id / `verifyingContract: "cosmos"` /
//!   `salt: "0"` (both typed `string`), with `Tx`, `Fee`, `Coin`, `Msg`
//!   and `MsgValue` types, the latter derived from the first message's
//!   fields;
//! - [`SIGN_MODE_EIP712_V2`] (128): the message is two strings, `context`
//!   (the account number, chain id, fee, memo, sequence and timeout
//!   height as JSON) and `msgs` (the messages as protobuf JSON), under the
//!   domain with `verifyingContract` the address
//!   `0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC`.
//!
//! The signature is 65 bytes, `r || s || v`; the chain checks `r || s`
//! against the signer's `ethsecp256k1` key.
//!
//! The forms follow InjectiveLabs/sdk-go at commit
//! `753a6aee5be6644e495a374ce2e5e6bdc943d84a` (`eip712.go`,
//! `eip712_cosmos.go`: `WrapTxToEIP712AminoJSON`, `WrapTxToEIP712V2`;
//! `typeddata/typed_data.go`: `ExtractMsgTypes`, `SignableTypes`;
//! `proto/injective/types/v1beta1/tx_ext.proto`), and injective-ts at
//! commit `ea75abef0d7f9bfe6e9c11352512f7aa7f430d17`
//! (`packages/sdk-ts/src/core/tx/eip712/utils.ts`). The typed messages of
//! this crate but `MsgTransfer` have typed data; others fail with
//! [`Error::UnsupportedField`].

use super::proto::{Message, Out, Reader, put_bytes, put_uint};
use super::tx::{Any, TxBody};
use crate::Error;
use crate::prelude::*;

/// The type URL of [`ExtensionOptionsWeb3Tx`].
pub const WEB3_EXTENSION_TYPE_URL: &str = "/injective.types.v1beta1.ExtensionOptionsWeb3Tx";

/// `SIGN_MODE_EIP712_V2`: Injective's EIP-712 typed data of the
/// transaction's JSON (see the module documentation).
pub const SIGN_MODE_EIP712_V2: i32 = 128;

/// `injective.types.v1beta1.ExtensionOptionsWeb3Tx`: the extension option
/// of a transaction signed as EIP-712 typed data.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct ExtensionOptionsWeb3Tx {
    /// The EVM chain id of the typed data's domain (`typedDataChainID`):
    /// 1 or 1776 for `injective-1`, 11155111 or 1439 for the test
    /// networks.
    pub typed_data_chain_id: u64,
    /// A fee payer (`feePayer`), who signs the same typed data, or empty.
    pub fee_payer: String,
    /// The fee payer's signature (`feePayerSig`).
    pub fee_payer_sig: Vec<u8>,
}

impl ExtensionOptionsWeb3Tx {
    /// The extension for typed data of EVM chain `typed_data_chain_id`,
    /// without a fee payer.
    pub fn new(typed_data_chain_id: u64) -> Self {
        ExtensionOptionsWeb3Tx {
            typed_data_chain_id,
            ..Default::default()
        }
    }

    /// The extension as the `Any` of a body's `extension_options`.
    pub fn to_any(&self) -> Any {
        Any::new(WEB3_EXTENSION_TYPE_URL, self.to_bytes())
    }

    /// The extension of an `Any` of [`WEB3_EXTENSION_TYPE_URL`]
    /// ([`Error::UnsupportedField`] for another type or a field it does not
    /// model, [`Error::NonCanonical`] if it would not encode back the
    /// same).
    pub fn from_any(any: &Any) -> Result<Self, Error> {
        if any.type_url != WEB3_EXTENSION_TYPE_URL {
            return Err(Error::UnsupportedField);
        }
        let mut e = ExtensionOptionsWeb3Tx::default();
        let mut r = Reader::new(&any.value);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => e.typed_data_chain_id = r.uint(w)?,
                2 => e.fee_payer = r.string(w)?,
                3 => e.fee_payer_sig = r.bytes(w)?.to_vec(),
                _ => return Err(Error::UnsupportedField),
            }
        }
        if e.to_bytes() != any.value {
            return Err(Error::NonCanonical);
        }
        Ok(e)
    }
}

impl Message for ExtensionOptionsWeb3Tx {
    fn write(&self, o: &mut dyn Out) {
        put_uint(o, 1, self.typed_data_chain_id);
        put_bytes(o, 2, self.fee_payer.as_bytes());
        put_bytes(o, 3, &self.fee_payer_sig);
    }
}

impl TxBody {
    /// The Web3 extension of the body: its first extension option, if it
    /// is one (as the chain reads it). `None` without one.
    pub fn web3_extension(&self) -> Option<Result<ExtensionOptionsWeb3Tx, Error>> {
        let first = self.extension_options.first()?;
        (first.type_url == WEB3_EXTENSION_TYPE_URL).then(|| ExtensionOptionsWeb3Tx::from_any(first))
    }
}

#[cfg(all(feature = "evm", feature = "serde"))]
mod typed {
    use serde_json::{Map, Value, json};

    use super::super::tx::{Coin, ModeInfo, Msg, SIGN_MODE_LEGACY_AMINO_JSON, Tx, TxBody};
    use super::{ExtensionOptionsWeb3Tx, SIGN_MODE_EIP712_V2};
    use crate::Error;
    use crate::evmmessage::{Dialect, TypedData};
    use crate::prelude::*;

    /// The address `verifyingContract` of the `SIGN_MODE_EIP712_V2` domain.
    const V2_VERIFYING_CONTRACT: &str = "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC";

    fn member(name: &str, ty: &str) -> Value {
        json!({ "name": name, "type": ty })
    }

    fn members(list: &[(&str, &str)]) -> Value {
        Value::Array(list.iter().map(|(n, t)| member(n, t)).collect())
    }

    /// The members of a `cosmos.base.v1beta1.Coin`, by `ExtractMsgTypes`:
    /// the denomination unless empty, the amount (an `Int`, a string).
    fn coin_members(c: &Coin) -> Value {
        let mut m = Vec::new();
        if !c.denom.is_empty() {
            m.push(("denom", "string"));
        }
        m.push(("amount", "string"));
        members(&m)
    }

    /// The `MsgValue` type of a message and the types it refers to, as
    /// sdk-go's `ExtractMsgTypes` derives them from the Go struct: its
    /// fields in order under their JSON names, empty strings and empty
    /// lists left out, a nested struct as `Type` + its field name in
    /// title case.
    fn msg_types(m: &Msg, types: &mut Map<String, Value>) -> Result<(), Error> {
        let mut value = Vec::new();
        let mut string = |name: &'static str, s: &str| {
            if !s.is_empty() {
                value.push((name, "string"));
            }
        };
        match m {
            Msg::Send(s) => {
                string("from_address", &s.from_address);
                string("to_address", &s.to_address);
                if let Some(first) = s.amount.first() {
                    value.push(("amount", "TypeAmount[]"));
                    types.insert("TypeAmount".into(), coin_members(first));
                }
            }
            Msg::Delegate(d) | Msg::Undelegate(d) => {
                string("delegator_address", &d.delegator_address);
                string("validator_address", &d.validator_address);
                value.push(("amount", "TypeAmount"));
                types.insert("TypeAmount".into(), coin_members(&d.amount));
            }
            Msg::WithdrawDelegatorReward(w) => {
                string("delegator_address", &w.delegator_address);
                string("validator_address", &w.validator_address);
            }
            _ => return Err(Error::UnsupportedField),
        }
        types.insert("MsgValue".into(), members(&value));
        Ok(())
    }

    /// The Ethermint ("v1") typed data of signer `sequence`: the amino
    /// JSON `StdSignDoc` of the body without its extensions.
    fn legacy(
        tx: &Tx,
        ext: &ExtensionOptionsWeb3Tx,
        chain_id: &str,
        account_number: u64,
        sequence: u64,
    ) -> Result<Value, Error> {
        let first = tx.body.messages.first().ok_or(Error::InvalidData)?;
        let same_kind = tx
            .body
            .messages
            .iter()
            .all(|m| core::mem::discriminant(m) == core::mem::discriminant(first));
        if !same_kind {
            return Err(Error::UnsupportedField);
        }
        let mut types = Map::new();
        types.insert(
            "EIP712Domain".into(),
            members(&[
                ("name", "string"),
                ("version", "string"),
                ("chainId", "uint256"),
                ("verifyingContract", "string"),
                ("salt", "string"),
            ]),
        );
        types.insert(
            "Tx".into(),
            members(&[
                ("account_number", "string"),
                ("chain_id", "string"),
                ("fee", "Fee"),
                ("memo", "string"),
                ("msgs", "Msg[]"),
                ("sequence", "string"),
                ("timeout_height", "string"),
            ]),
        );
        types.insert(
            "Coin".into(),
            members(&[("denom", "string"), ("amount", "string")]),
        );
        types.insert(
            "Msg".into(),
            members(&[("type", "string"), ("value", "MsgValue")]),
        );
        msg_types(first, &mut types)?;

        let body = TxBody {
            extension_options: Vec::new(),
            non_critical_extension_options: Vec::new(),
            ..tx.body.clone()
        };
        let doc = super::super::amino::std_sign_doc(
            &body,
            &tx.auth_info.fee,
            chain_id,
            account_number,
            sequence,
        )?;
        let mut message: Value = serde_json::from_slice(&doc).map_err(|_| Error::InvalidData)?;
        let obj = message.as_object_mut().ok_or(Error::InvalidData)?;
        obj.entry("timeout_height")
            .or_insert_with(|| Value::String("0".into()));
        if ext.fee_payer.is_empty() {
            types.insert(
                "Fee".into(),
                members(&[("amount", "Coin[]"), ("gas", "string")]),
            );
        } else {
            types.insert(
                "Fee".into(),
                members(&[
                    ("feePayer", "string"),
                    ("amount", "Coin[]"),
                    ("gas", "string"),
                ]),
            );
            obj.get_mut("fee")
                .and_then(Value::as_object_mut)
                .ok_or(Error::InvalidData)?
                .insert("feePayer".into(), Value::String(ext.fee_payer.clone()));
        }
        Ok(json!({
            "types": types,
            "primaryType": "Tx",
            "domain": {
                "name": "Injective Web3",
                "version": "1.0.0",
                "chainId": ext.typed_data_chain_id,
                "verifyingContract": "cosmos",
                "salt": "0",
            },
            "message": message,
        }))
    }

    /// Appends `s` as Go's `encoding/json` writes a string.
    fn string(out: &mut String, s: &str) {
        super::super::amino::json_string(out, s);
    }

    fn coin_json(out: &mut String, c: &Coin) {
        out.push_str("{\"denom\":");
        string(out, &c.denom);
        out.push_str(",\"amount\":");
        string(out, &c.amount);
        out.push('}');
    }

    /// A message as the SDK's protobuf JSON (original field names, default
    /// values written) with its `@type`.
    fn msg_json(out: &mut String, m: &Msg) -> Result<(), Error> {
        out.push_str("{\"@type\":");
        string(out, m.type_url());
        let field = |out: &mut String, name: &str, value: &str| {
            out.push_str(",\"");
            out.push_str(name);
            out.push_str("\":");
            string(out, value);
        };
        match m {
            Msg::Send(s) => {
                field(out, "from_address", &s.from_address);
                field(out, "to_address", &s.to_address);
                out.push_str(",\"amount\":[");
                for (i, c) in s.amount.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    coin_json(out, c);
                }
                out.push(']');
            }
            Msg::Delegate(d) | Msg::Undelegate(d) => {
                field(out, "delegator_address", &d.delegator_address);
                field(out, "validator_address", &d.validator_address);
                out.push_str(",\"amount\":");
                coin_json(out, &d.amount);
            }
            Msg::WithdrawDelegatorReward(w) => {
                field(out, "delegator_address", &w.delegator_address);
                field(out, "validator_address", &w.validator_address);
            }
            _ => return Err(Error::UnsupportedField),
        }
        out.push('}');
        Ok(())
    }

    /// The `SIGN_MODE_EIP712_V2` typed data: the context and messages as
    /// the JSON text sdk-go's `WrapTxToEIP712V2` writes.
    fn v2(
        tx: &Tx,
        ext: &ExtensionOptionsWeb3Tx,
        chain_id: &str,
        account_number: u64,
        sequence: u64,
    ) -> Result<Value, Error> {
        let mut msgs = String::from("[");
        for (i, m) in tx.body.messages.iter().enumerate() {
            if i > 0 {
                msgs.push(',');
            }
            msg_json(&mut msgs, m)?;
        }
        msgs.push(']');

        // `legacytx.StdFee`: amount (null when empty), gas, payer
        let fee = &tx.auth_info.fee;
        let mut fee_json = String::from("{\"amount\":");
        if fee.amount.is_empty() {
            fee_json.push_str("null");
        } else {
            fee_json.push('[');
            for (i, c) in fee.amount.iter().enumerate() {
                if i > 0 {
                    fee_json.push(',');
                }
                coin_json(&mut fee_json, c);
            }
            fee_json.push(']');
        }
        fee_json.push_str(",\"gas\":");
        fee_json.push_str(&fee.gas_limit.to_string());
        if !ext.fee_payer.is_empty() {
            fee_json.push_str(",\"payer\":");
            string(&mut fee_json, &ext.fee_payer);
        }
        fee_json.push('}');

        // a Go map: its keys sorted
        let mut context = String::from("{\"account_number\":");
        context.push_str(&account_number.to_string());
        context.push_str(",\"chain_id\":");
        string(&mut context, chain_id);
        context.push_str(",\"fee\":");
        context.push_str(&fee_json);
        context.push_str(",\"memo\":");
        string(&mut context, &tx.body.memo);
        context.push_str(",\"sequence\":");
        context.push_str(&sequence.to_string());
        context.push_str(",\"timeout_height\":");
        context.push_str(&tx.body.timeout_height.to_string());
        context.push('}');

        Ok(json!({
            "types": {
                "EIP712Domain": members(&[
                    ("name", "string"),
                    ("version", "string"),
                    ("chainId", "uint256"),
                    ("verifyingContract", "address"),
                    ("salt", "string"),
                ]),
                "Tx": members(&[("context", "string"), ("msgs", "string")]),
            },
            "primaryType": "Tx",
            "domain": {
                "name": "Injective Web3",
                "version": "1.0.0",
                "chainId": ext.typed_data_chain_id,
                "verifyingContract": V2_VERIFYING_CONTRACT,
                "salt": "0",
            },
            "message": { "context": context, "msgs": msgs },
        }))
    }

    impl Tx {
        /// Whether signer `index` signs EIP-712 typed data: its mode is
        /// [`SIGN_MODE_EIP712_V2`], or `SIGN_MODE_LEGACY_AMINO_JSON` with a
        /// Web3 extension in the body.
        pub(in super::super) fn signs_eip712(&self, index: usize) -> bool {
            match self.auth_info.signer_infos.get(index).map(|s| &s.mode_info) {
                Some(ModeInfo::Single(SIGN_MODE_EIP712_V2)) => true,
                Some(ModeInfo::Single(SIGN_MODE_LEGACY_AMINO_JSON)) => {
                    self.body.web3_extension().is_some()
                }
                _ => false,
            }
        }

        /// The EIP-712 typed data signer `index` of an Injective
        /// transaction signs, in its sign mode ([`SIGN_MODE_EIP712_V2`],
        /// or `SIGN_MODE_LEGACY_AMINO_JSON` for the Ethermint form), for
        /// its `account_number` on `chain_id`: what a wallet's
        /// `eth_signTypedData_v4` is given.
        ///
        /// Fails with [`Error::MissingChainId`] without a Web3 extension
        /// (it holds the EVM chain id), [`Error::UnsupportedSighash`] for
        /// another sign mode, and [`Error::UnsupportedField`] for a
        /// message without a typed form here (or, in the Ethermint form,
        /// messages of several kinds).
        pub fn eip712_typed_data(
            &self,
            index: usize,
            chain_id: &str,
            account_number: u64,
        ) -> Result<TypedData, Error> {
            let signer = self
                .auth_info
                .signer_infos
                .get(index)
                .ok_or(Error::IndexOutOfRange)?;
            let ext = self.body.web3_extension().ok_or(Error::MissingChainId)??;
            let value = match signer.mode_info {
                ModeInfo::Single(SIGN_MODE_EIP712_V2) => {
                    v2(self, &ext, chain_id, account_number, signer.sequence)?
                }
                ModeInfo::Single(SIGN_MODE_LEGACY_AMINO_JSON) => {
                    legacy(self, &ext, chain_id, account_number, signer.sequence)?
                }
                _ => return Err(Error::UnsupportedSighash),
            };
            TypedData::from_value(&value, Dialect::Eip712)
        }

        /// The digest signer `index` signs as EIP-712 typed data (see
        /// [`eip712_typed_data`](Self::eip712_typed_data)).
        pub fn eip712_digest(
            &self,
            index: usize,
            chain_id: &str,
            account_number: u64,
        ) -> Result<[u8; 32], Error> {
            self.eip712_typed_data(index, chain_id, account_number)?
                .signing_hash()
        }
    }
}
