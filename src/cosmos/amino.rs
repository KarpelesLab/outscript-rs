//! `SIGN_MODE_LEGACY_AMINO_JSON`: the amino JSON `StdSignDoc`, with its
//! keys sorted, no whitespace, and Go's escaping of strings.
//!
//! Each object below writes its keys in sorted order by hand. Integers that
//! are 64-bit in the protos are strings, as amino writes them; empty
//! strings and zero integers are left out unless the proto says
//! `dont_omitempty`, which the coin lists, the coins and the IBC height
//! (an object, possibly `{}`) do.

use super::tx::{Coin, Fee, Height, Msg, TxBody};
use crate::Error;
use crate::prelude::*;

/// Appends `s` as a JSON string, escaped as Go's `encoding/json` does
/// (`<`, `>`, `&`, U+2028 and U+2029 as `\u` escapes too).
#[cfg(all(feature = "evm", feature = "serde"))]
pub(super) fn json_string(out: &mut String, s: &str) {
    string(out, s)
}

fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A JSON object written key by key; the caller passes the keys in sorted
/// order.
struct Obj<'a> {
    out: &'a mut String,
    first: bool,
}

impl<'a> Obj<'a> {
    fn new(out: &'a mut String) -> Self {
        out.push('{');
        Obj { out, first: true }
    }

    fn key(&mut self, k: &str) -> &mut String {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        string(self.out, k);
        self.out.push(':');
        self.out
    }

    fn str(&mut self, k: &str, v: &str) {
        let o = self.key(k);
        string(o, v);
    }

    /// A string left out when empty.
    fn str_omit(&mut self, k: &str, v: &str) {
        if !v.is_empty() {
            self.str(k, v);
        }
    }

    /// A 64-bit integer (a string), left out when zero.
    fn u64_omit(&mut self, k: &str, v: u64) {
        if v != 0 {
            self.str(k, &v.to_string());
        }
    }

    fn end(self) {
        self.out.push('}');
    }
}

fn coin(out: &mut String, c: &Coin) {
    let mut o = Obj::new(out);
    o.str("amount", &c.amount);
    o.str("denom", &c.denom);
    o.end();
}

fn coins(out: &mut String, cs: &[Coin]) {
    out.push('[');
    for (i, c) in cs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        coin(out, c);
    }
    out.push(']');
}

fn height(out: &mut String, h: &Height) {
    let mut o = Obj::new(out);
    o.u64_omit("revision_height", h.revision_height);
    o.u64_omit("revision_number", h.revision_number);
    o.end();
}

/// `{"type": <amino name>, "value": {...}}` of a typed message.
fn msg(out: &mut String, m: &Msg) -> Result<(), Error> {
    let name = match m {
        Msg::Send(_) => "cosmos-sdk/MsgSend",
        Msg::Delegate(_) => "cosmos-sdk/MsgDelegate",
        Msg::Undelegate(_) => "cosmos-sdk/MsgUndelegate",
        Msg::WithdrawDelegatorReward(_) => "cosmos-sdk/MsgWithdrawDelegationReward",
        Msg::Transfer(_) => "cosmos-sdk/MsgTransfer",
        _ => return Err(Error::UnsupportedField),
    };
    let mut o = Obj::new(out);
    o.str("type", name);
    let v = o.key("value");
    let mut w = Obj::new(v);
    match m {
        Msg::Send(s) => {
            coins(w.key("amount"), &s.amount);
            w.str_omit("from_address", &s.from_address);
            w.str_omit("to_address", &s.to_address);
        }
        Msg::Delegate(d) | Msg::Undelegate(d) => {
            coin(w.key("amount"), &d.amount);
            w.str_omit("delegator_address", &d.delegator_address);
            w.str_omit("validator_address", &d.validator_address);
        }
        Msg::WithdrawDelegatorReward(d) => {
            w.str_omit("delegator_address", &d.delegator_address);
            w.str_omit("validator_address", &d.validator_address);
        }
        Msg::Transfer(t) => {
            w.str_omit("encoding", &t.encoding);
            w.str_omit("memo", &t.memo);
            w.str_omit("receiver", &t.receiver);
            w.str_omit("sender", &t.sender);
            w.str_omit("source_channel", &t.source_channel);
            w.str_omit("source_port", &t.source_port);
            height(w.key("timeout_height"), &t.timeout_height);
            w.u64_omit("timeout_timestamp", t.timeout_timestamp);
            coin(w.key("token"), &t.token);
        }
        _ => unreachable!("rejected above"),
    }
    w.end();
    o.end();
    Ok(())
}

/// The amino JSON `StdSignDoc` of `body` and `fee` for a signer at
/// `sequence` with `account_number` on `chain_id`. Fails with
/// [`Error::UnsupportedField`] if a message has no amino form here, or the
/// body sets what amino cannot carry (extension options, the unordered
/// flag or the timeout timestamp).
pub(super) fn std_sign_doc(
    body: &TxBody,
    fee: &Fee,
    chain_id: &str,
    account_number: u64,
    sequence: u64,
) -> Result<Vec<u8>, Error> {
    if body.unordered
        || body.timeout_timestamp.is_some()
        || !body.extension_options.is_empty()
        || !body.non_critical_extension_options.is_empty()
    {
        return Err(Error::UnsupportedField);
    }
    let mut out = String::new();
    let mut o = Obj::new(&mut out);
    o.str("account_number", &account_number.to_string());
    o.str("chain_id", chain_id);
    {
        let f = o.key("fee");
        let mut fo = Obj::new(f);
        coins(fo.key("amount"), &fee.amount);
        fo.str("gas", &fee.gas_limit.to_string());
        fo.str_omit("granter", &fee.granter);
        fo.str_omit("payer", &fee.payer);
        fo.end();
    }
    o.str("memo", &body.memo);
    {
        let ms = o.key("msgs");
        ms.push('[');
        for (i, m) in body.messages.iter().enumerate() {
            if i > 0 {
                ms.push(',');
            }
            msg(ms, m)?;
        }
        ms.push(']');
    }
    o.str("sequence", &sequence.to_string());
    o.u64_omit("timeout_height", body.timeout_height);
    o.end();
    Ok(out.into_bytes())
}
