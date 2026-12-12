//! Monero payment URIs (`monero:`), as the Monero wallet reads and writes
//! them (`wallet2::parse_uri` and `make_uri`).

use core::fmt::{self, Write};

use super::{DecimalSyntax, parse_decimal, percent_encode, strip_scheme, write_decimal};
use crate::Error;
use crate::monero::{Address, AddressKind, Network};
use crate::prelude::*;

/// A Monero payment URI:
/// `monero:<address>?tx_amount=...&tx_payment_id=...&recipient_name=...&tx_description=...`.
///
/// The rules are those of the reference wallet (`wallet2::parse_uri` in
/// monero-project/monero): the address must be valid, each parameter is
/// one `key=value` and may appear once, `tx_amount` is decimal XMR,
/// `tx_payment_id` a 32-byte (64 hex digits) payment id that an integrated
/// address cannot also carry, and unknown parameters are kept. Like the
/// wallet, the text of `recipient_name` and `tx_description` keeps a `%`
/// that does not start a valid escape as it is.
///
/// ```
/// use outscript::uri::MoneroUri;
///
/// let address = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";
/// let uri = MoneroUri::parse(&format!("monero:{address}?tx_amount=0.25&tx_description=Coffee%20beans")).unwrap();
/// assert_eq!(uri.amount, Some(250_000_000_000));
/// assert_eq!(uri.description.as_deref(), Some("Coffee beans"));
/// assert_eq!(uri.to_string(), format!("monero:{address}?tx_amount=0.25&tx_description=Coffee%20beans"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MoneroUri {
    /// The recipient's address.
    pub address: Address,
    /// The `tx_amount`, in piconero (10^-12 XMR).
    pub amount: Option<u64>,
    /// The `tx_payment_id`: a long (32-byte) payment id. Deprecated by the
    /// wallet, which refuses to write one; integrated addresses carry a
    /// short one instead.
    pub payment_id: Option<[u8; 32]>,
    /// The `recipient_name`.
    pub recipient_name: Option<String>,
    /// The `tx_description`.
    pub description: Option<String>,
    /// The other parameters, as `(key, value)` with the value decoded like
    /// the description.
    pub params: Vec<(String, String)>,
}

/// Percent-decodes `s` the way the Monero wallet does
/// (`epee::net_utils::convert_from_url_format`): a `%` that is not followed
/// by two hex digits stays as it is.
fn lenient_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |j: usize| b.get(j).copied().and_then(super::hex_value);
        if b[i] == b'%'
            && let (Some(hi), Some(lo)) = (hex(i + 1), hex(i + 2))
        {
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl MoneroUri {
    /// A request to pay `address`, with no amount or other parameter.
    pub fn new(address: Address) -> Self {
        MoneroUri {
            address,
            amount: None,
            payment_id: None,
            recipient_name: None,
            description: None,
            params: Vec::new(),
        }
    }

    /// The network of the address.
    pub fn network(&self) -> Network {
        self.address.network
    }

    /// Parses a `monero:` URI.
    ///
    /// Fails with [`Error::UnsupportedNetwork`] for another scheme, the
    /// address errors of [`Address::decode`], [`Error::InvalidData`] for a
    /// parameter that is not one `key=value`, or a bad payment id (or one
    /// with an integrated address), [`Error::DuplicateKey`] for a key given
    /// twice, and the amount errors (12 decimals at most).
    pub fn parse(uri: &str) -> Result<Self, Error> {
        let rest = strip_scheme(uri, "monero").ok_or(Error::UnsupportedNetwork)?;
        let (address, query) = match rest.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (rest, None),
        };
        let mut out = Self::new(Address::decode(address)?);
        let mut seen: Vec<&str> = Vec::new();
        // `monero:<address>?` has no parameter; any other empty one is an
        // error, as in the wallet
        let args = query.filter(|q| !q.is_empty()).map(|q| q.split('&'));
        for arg in args.into_iter().flatten() {
            let mut kv = arg.split('=');
            let (Some(key), Some(value), None) = (kv.next(), kv.next(), kv.next()) else {
                return Err(Error::InvalidData);
            };
            if seen.contains(&key) {
                return Err(Error::DuplicateKey);
            }
            seen.push(key);
            match key {
                "tx_amount" => out.amount = Some(parse_decimal(value, 12, DecimalSyntax::Loose)?),
                "tx_payment_id" => {
                    if matches!(out.address.kind, AddressKind::Integrated(_)) {
                        return Err(Error::InvalidData);
                    }
                    let mut id = [0u8; 32];
                    crate::hexstr::decode_to_slice(value, &mut id).ok_or(Error::InvalidData)?;
                    out.payment_id = Some(id);
                }
                "recipient_name" => out.recipient_name = Some(lenient_decode(value)),
                "tx_description" => out.description = Some(lenient_decode(value)),
                _ => out.params.push((key.to_string(), lenient_decode(value))),
            }
        }
        Ok(out)
    }
}

impl fmt::Display for MoneroUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "monero:{}", self.address)?;
        let mut first = true;
        let mut key = |f: &mut fmt::Formatter<'_>, k: &str| {
            f.write_char(if core::mem::take(&mut first) {
                '?'
            } else {
                '&'
            })?;
            f.write_str(k)?;
            f.write_char('=')
        };
        if let Some(id) = &self.payment_id {
            key(f, "tx_payment_id")?;
            for b in id {
                write!(f, "{b:02x}")?;
            }
        }
        if let Some(amount) = self.amount {
            key(f, "tx_amount")?;
            write_decimal(f, amount, 12)?;
        }
        if let Some(name) = &self.recipient_name {
            key(f, "recipient_name")?;
            percent_encode(f, name)?;
        }
        if let Some(description) = &self.description {
            key(f, "tx_description")?;
            percent_encode(f, description)?;
        }
        for (k, v) in &self.params {
            key(f, k)?;
            percent_encode(f, v)?;
        }
        Ok(())
    }
}
