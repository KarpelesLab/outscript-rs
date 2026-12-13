//! BIP-21 / BIP-321 payment URIs, for Bitcoin and the networks that use
//! the same form.

use core::fmt::{self, Write};

use super::{
    DecimalSyntax, parse_decimal, percent_decode, query_pairs, set_once, write_decimal, write_key,
    write_param,
};
use crate::address::decode_bitcoin_based_address;
use crate::prelude::*;
use crate::{BtcAmount, Error};

/// The URI schemes of the Bitcoin family and the networks (as the address
/// decoders name them) their addresses may belong to.
const SCHEMES: [(&str, &[&str]); 7] = [
    (
        "bitcoin",
        &["bitcoin", "bitcoin-testnet", "bitcoin-regtest"],
    ),
    ("litecoin", &["litecoin"]),
    ("dogecoin", &["dogecoin"]),
    ("dash", &["dash"]),
    ("bitcoincash", &["bitcoin-cash"]),
    ("bchtest", &["bitcoin-cash-testnet"]),
    ("bchreg", &["bitcoin-cash-regtest"]),
];

/// BIP-321 segwit payment instructions: the query key (the address's
/// human-readable part), for each scheme, and the network it pays on.
const SEGWIT_KEYS: [(&str, &str, &str); 4] = [
    ("bitcoin", "bc", "bitcoin"),
    ("bitcoin", "tb", "bitcoin-testnet"),
    ("bitcoin", "bcrt", "bitcoin-regtest"),
    ("litecoin", "ltc", "litecoin"),
];

/// Schemes a `pop` callback must not use: BIP-321 forbids the ones that
/// open in a web browser, which would reveal the payer to a web server.
const BROWSER_SCHEMES: [&str; 11] = [
    "http",
    "https",
    "file",
    "javascript",
    "mailto",
    "ftp",
    "data",
    "blob",
    "about",
    "ws",
    "wss",
];

/// A BIP-21 / BIP-321 payment URI: `bitcoin:<address>?amount=...`.
///
/// The same form serves `litecoin:`, `dogecoin:` and `dash:`, and Bitcoin
/// Cash, whose CashAddr prefix is the scheme (`bitcoincash:`, `bchtest:`,
/// `bchreg:`) with the rest of the address in the path. Amounts are in
/// decimal coins of 10^8 units, as [`BtcAmount`].
///
/// BIP-321 makes the query keys case-insensitive (they are stored in lower
/// case), lets the address be left out when a payment instruction is in the
/// query (`lightning=`, `lno=`, `sp=`, or a segwit address under its
/// human-readable part, `bc=` or `tb=`), and adds the `pop` proof-of-payment
/// callback. An unknown `req-` parameter makes the URI invalid
/// ([`Error::UnsupportedField`]); other unknown parameters are kept in
/// [`params`](Self::params).
///
/// ```
/// use outscript::BtcAmount;
/// use outscript::uri::BitcoinUri;
///
/// let uri = BitcoinUri::parse(
///     "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.0015&label=Shop%20order",
/// )
/// .unwrap();
/// assert_eq!(uri.network, Some("bitcoin"));
/// assert_eq!(uri.amount, Some(BtcAmount(150_000)));
/// assert_eq!(uri.label.as_deref(), Some("Shop order"));
///
/// let mut request = BitcoinUri::new("bitcoin").unwrap();
/// request.address = Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into());
/// request.amount = Some(BtcAmount(2_030_000_000));
/// request.message = Some("Donation for project xyz".into());
/// assert_eq!(
///     request.to_string(),
///     "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=20.3&message=Donation%20for%20project%20xyz",
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BitcoinUri {
    /// The scheme, in lower case: `bitcoin`, `litecoin`, `dogecoin`,
    /// `dash`, `bitcoincash`, `bchtest` or `bchreg`.
    pub scheme: &'static str,
    /// The address of the path, if any. For Bitcoin Cash it is the CashAddr
    /// address without its prefix (the scheme).
    pub address: Option<String>,
    /// The network the addresses were checked against (`bitcoin`,
    /// `bitcoin-testnet`, `bitcoin-cash`...), as the address decoders name
    /// it. Set by [`parse`](Self::parse) and [`check`](Self::check); `None`
    /// from [`parse_unchecked`](Self::parse_unchecked). Testnet and regtest
    /// base58 addresses share their versions: they report
    /// `bitcoin-testnet` unless an instruction or [`parse_for_network`](Self::parse_for_network)
    /// selects regtest.
    pub network: Option<&'static str>,
    /// The requested amount.
    pub amount: Option<BtcAmount>,
    /// The `label`: the name of the recipient.
    pub label: Option<String>,
    /// The `message`: what the payment is for.
    pub message: Option<String>,
    /// The BOLT 11 Lightning invoices of the `lightning` parameters (kept as
    /// text, not decoded).
    pub lightning: Vec<String>,
    /// The BOLT 12 offers of the `lno` parameters (kept as text).
    pub lno: Vec<String>,
    /// The BIP-352 silent payment addresses of the `sp` parameters (kept as
    /// text).
    pub sp: Vec<String>,
    /// The segwit addresses given as payment instructions, with their key:
    /// `("bc", "bc1q...")`, `("tb", "tb1q...")`, `("bcrt", ...)` or
    /// `("ltc", ...)`.
    pub segwit: Vec<(String, String)>,
    /// The BIP-321 proof-of-payment callback (`pop`, or `req-pop`),
    /// percent-decoded once: a URI prefix. See
    /// [`pop_callback`](Self::pop_callback).
    pub pop: Option<String>,
    /// Whether the callback came as `req-pop`: a wallet that will not call
    /// it back must not pay.
    pub pop_required: bool,
    /// The other parameters, keys in lower case, both percent-decoded, in
    /// their order. A parameter without `=` has an empty value.
    pub params: Vec<(String, String)>,
}

impl BitcoinUri {
    /// An empty request for `scheme` (`bitcoin`, `litecoin`, `dogecoin`,
    /// `dash`, `bitcoincash`, `bchtest` or `bchreg`, in any case), or
    /// [`Error::UnsupportedNetwork`].
    pub fn new(scheme: &str) -> Result<Self, Error> {
        let (scheme, _) = SCHEMES
            .iter()
            .find(|(s, _)| s.eq_ignore_ascii_case(scheme))
            .ok_or(Error::UnsupportedNetwork)?;
        Ok(BitcoinUri {
            scheme,
            address: None,
            network: None,
            amount: None,
            label: None,
            message: None,
            lightning: Vec::new(),
            lno: Vec::new(),
            sp: Vec::new(),
            segwit: Vec::new(),
            pop: None,
            pop_required: false,
            params: Vec::new(),
        })
    }

    /// Parses a URI and checks its addresses ([`check`](Self::check)),
    /// setting [`network`](Self::network).
    pub fn parse(uri: &str) -> Result<Self, Error> {
        Self::parse_for_network(uri, "auto")
    }

    /// Parses a URI and checks every on-chain address against `network`
    /// (as in [`check_network`](Self::check_network)).
    pub fn parse_for_network(uri: &str, network: &str) -> Result<Self, Error> {
        let mut parsed = Self::parse_unchecked(uri)?;
        parsed.network = parsed.check_network(network)?;
        Ok(parsed)
    }

    /// Parses a URI without decoding its addresses: only the syntax, the
    /// amount, the duplicate and `req-` rules, and that a segwit instruction
    /// starts with its key (`bc=tb1...` is refused with
    /// [`Error::NetworkMismatch`]). The examples of BIP-21 and BIP-321 use
    /// an address with a bad checksum on purpose: this reads them.
    pub fn parse_unchecked(uri: &str) -> Result<Self, Error> {
        let (scheme, rest) = uri.split_once(':').ok_or(Error::InvalidData)?;
        let mut out = Self::new(scheme)?;
        let (path, query) = match rest.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rest, None),
        };
        // base58, bech32 or CashAddr: letters and digits only
        if !path.bytes().all(|c| c.is_ascii_alphanumeric()) {
            return Err(Error::InvalidAddress);
        }
        if !path.is_empty() {
            out.address = Some(path.to_string());
        }
        for (key, value) in query_pairs(query.unwrap_or("")) {
            let key = percent_decode(key)?.to_ascii_lowercase();
            let value = value.map(percent_decode).transpose()?;
            let required = || value.clone().ok_or(Error::InvalidData);
            match key.as_str() {
                "amount" => {
                    let v = required()?;
                    let sats = parse_decimal(&v, 8, DecimalSyntax::Loose)?;
                    set_once(&mut out.amount, BtcAmount(sats))?;
                }
                "label" => set_once(&mut out.label, required()?)?,
                "message" => set_once(&mut out.message, required()?)?,
                "pop" | "req-pop" => {
                    set_once(&mut out.pop, required()?)?;
                    out.pop_required = key == "req-pop";
                }
                "lightning" => out.lightning.push(required()?),
                "lno" => out.lno.push(required()?),
                "sp" => out.sp.push(required()?),
                k if out.segwit_network(k).is_some() => {
                    let v = required()?;
                    if !starts_with_hrp(&v, k) {
                        return Err(Error::NetworkMismatch);
                    }
                    out.segwit.push((key, v));
                }
                k if k.starts_with("req-") => return Err(Error::UnsupportedField),
                _ => out.params.push((key, value.unwrap_or_default())),
            }
        }
        if out.address.is_none() && !out.has_instruction() {
            return Err(Error::EmptyAddress);
        }
        Ok(out)
    }

    /// Whether the query carries a payment instruction BIP-321 defines
    /// (`lightning`, `lno`, `sp`, a segwit address, or `pay`, BIP-351),
    /// which allows the address to be left out.
    fn has_instruction(&self) -> bool {
        !(self.lightning.is_empty() && self.lno.is_empty() && self.sp.is_empty())
            || !self.segwit.is_empty()
            || self.params.iter().any(|(k, _)| k == "pay")
    }

    /// The network of a segwit instruction key of this scheme.
    fn segwit_network(&self, key: &str) -> Option<&'static str> {
        SEGWIT_KEYS
            .iter()
            .find(|(s, k, _)| *s == self.scheme && *k == key)
            .map(|(_, _, n)| *n)
    }

    /// Checks the addresses with
    /// [`decode_bitcoin_based_address`](crate::decode_bitcoin_based_address):
    /// the path address must be valid on one of the scheme's networks (for
    /// `bitcoin:`, mainnet, testnet or regtest), and each segwit
    /// instruction a segwit address of its key's network. All must agree
    /// on one network ([`Error::NetworkMismatch`] otherwise). Returns `None`
    /// if there is no address to check. The Lightning, BOLT 12 and silent
    /// payment instructions are not decoded.
    pub fn check(&self) -> Result<Option<&'static str>, Error> {
        self.check_network("auto")
    }

    /// Checks that the scheme, path address and all segwit alternatives
    /// agree with `network` (e.g. `bitcoin-regtest`). With `auto`, infers
    /// the network from the addresses. A request without an on-chain
    /// address returns `None`, even with an explicit network.
    pub fn check_network(&self, network: &str) -> Result<Option<&'static str>, Error> {
        let (_, networks) = SCHEMES
            .iter()
            .find(|(s, _)| *s == self.scheme)
            .ok_or(Error::UnsupportedNetwork)?;
        let mut expected = if network == "auto" {
            None
        } else if let Some(&net) = networks.iter().find(|&&net| net == network) {
            Some(net)
        } else if SCHEMES.iter().any(|(_, nets)| nets.contains(&network)) {
            return Err(Error::NetworkMismatch);
        } else {
            return Err(Error::UnsupportedNetwork);
        };
        // A segwit HRP can disambiguate a testnet/regtest base58 path.
        for (key, address) in &self.segwit {
            let net = self.segwit_network(key).ok_or(Error::UnsupportedField)?;
            if expected.is_some_and(|n| n != net) {
                return Err(Error::NetworkMismatch);
            }
            let decoded = decode_bitcoin_based_address(net, address)?;
            if !matches!(
                decoded.format,
                "p2wpkh" | "p2wsh" | "p2tr" | "witness_unknown"
            ) {
                return Err(Error::InvalidAddress);
            }
            expected = Some(net);
        }
        if let Some(address) = &self.address {
            let mut last = Error::InvalidAddress;
            for &net in *networks {
                match decode_bitcoin_based_address(net, address) {
                    Ok(_) if expected.is_none_or(|n| n == net) => return Ok(Some(net)),
                    Ok(_) => last = Error::NetworkMismatch,
                    Err(e) if last != Error::NetworkMismatch => last = e,
                    Err(_) => {}
                }
            }
            return Err(last);
        }
        Ok(if self.segwit.is_empty() {
            None
        } else {
            expected
        })
    }

    /// The BIP-321 proof-of-payment callback to open once paid: the `pop`
    /// prefix, then `key` (the query key the payment instruction was read
    /// from, or `onchain` for the address of the path), `=`, and `info`
    /// (the hex transaction for an on-chain payment, the hex preimage for
    /// a BOLT 11 one).
    ///
    /// `None` if there is no callback, or if it would open in a web
    /// browser (`http`, `https`, `file`, `javascript`, `mailto` and the
    /// like, or no scheme at all), which BIP-321 forbids: then, if
    /// [`pop_required`](Self::pop_required), the wallet must not pay.
    pub fn pop_callback(&self, key: &str, info: &str) -> Option<String> {
        let pop = self.pop.as_deref()?;
        let (scheme, _) = pop.split_once(':')?;
        let valid = scheme
            .bytes()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'));
        if !valid
            || BROWSER_SCHEMES
                .iter()
                .any(|b| b.eq_ignore_ascii_case(scheme))
        {
            return None;
        }
        Some(format!("{pop}{key}={info}"))
    }
}

/// Whether `address` starts with `hrp` and the bech32 separator, in any
/// case.
fn starts_with_hrp(address: &str, hrp: &str) -> bool {
    address
        .as_bytes()
        .get(..hrp.len() + 1)
        .is_some_and(|p| p[..hrp.len()].eq_ignore_ascii_case(hrp.as_bytes()) && p.ends_with(b"1"))
}

impl fmt::Display for BitcoinUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.scheme)?;
        f.write_char(':')?;
        if let Some(address) = &self.address {
            // a CashAddr address may be given with its prefix
            let bare = address
                .split_once(':')
                .filter(|(p, _)| p.eq_ignore_ascii_case(self.scheme))
                .map_or(address.as_str(), |(_, a)| a);
            f.write_str(bare)?;
        }
        let mut first = true;
        if let Some(amount) = self.amount {
            write_key(f, &mut first, "amount")?;
            write_decimal(f, amount.0, 8)?;
        }
        if let Some(label) = &self.label {
            write_param(f, &mut first, "label", label)?;
        }
        if let Some(message) = &self.message {
            write_param(f, &mut first, "message", message)?;
        }
        for v in &self.lightning {
            write_param(f, &mut first, "lightning", v)?;
        }
        for v in &self.lno {
            write_param(f, &mut first, "lno", v)?;
        }
        for v in &self.sp {
            write_param(f, &mut first, "sp", v)?;
        }
        for (k, v) in &self.segwit {
            write_param(f, &mut first, k, v)?;
        }
        if let Some(pop) = &self.pop {
            let key = if self.pop_required { "req-pop" } else { "pop" };
            write_param(f, &mut first, key, pop)?;
        }
        for (k, v) in &self.params {
            f.write_char(if core::mem::take(&mut first) {
                '?'
            } else {
                '&'
            })?;
            super::percent_encode(f, k)?;
            f.write_char('=')?;
            super::percent_encode(f, v)?;
        }
        Ok(())
    }
}
