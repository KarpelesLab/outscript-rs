//! Solana Pay transfer and transaction requests (`solana:`).

use core::fmt::{self, Write};

use super::{
    DecimalSyntax, parse_decimal, percent_decode, query_pairs, set_once, strip_scheme,
    write_decimal, write_param,
};
use crate::Error;
use crate::base58;
use crate::prelude::*;
use crate::solana_addr::decode_solana_key;

/// The decimals of SOL: 1 SOL is 10^9 lamports.
const SOL_DECIMALS: u8 = 9;

/// A Solana Pay transfer request:
/// `solana:<recipient>?amount=...&spl-token=...&reference=...&label=...&message=...&memo=...`.
///
/// The recipient, the SPL token mint and the references are 32-byte keys
/// (base58 in the text). The amount is decimal "user" units, SOL or the
/// token's: it is kept as its text, and [`amount_units`](Self::amount_units)
/// scales it by the mint's decimals, refusing more decimals than the mint
/// has, as the specification requires.
///
/// Solana Pay's other form, the interactive transaction request
/// (`solana:https://...`), is not a transfer request: it fails with
/// [`Error::InvalidAddress`]. It is a [`SolanaTransactionRequest`], and
/// [`SolanaPayRequest`] parses either.
///
/// ```
/// use outscript::uri::SolanaUri;
///
/// // the Solana Pay specification's first example
/// let uri = SolanaUri::parse(
///     "solana:mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN?amount=1&label=Michael&message=Thanks%20for%20all%20the%20fish&memo=OrderId12345",
/// )
/// .unwrap();
/// assert_eq!(uri.lamports().unwrap(), Some(1_000_000_000));
/// assert_eq!(uri.message.as_deref(), Some("Thanks for all the fish"));
/// assert_eq!(uri.memo.as_deref(), Some("OrderId12345"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SolanaUri {
    /// The recipient: a native SOL account (the wallet derives the
    /// associated token account for a token transfer).
    pub recipient: [u8; 32],
    /// The `amount`, as written: a non-negative decimal of SOL or token
    /// units, with a digit before any point and no exponent.
    pub amount: Option<String>,
    /// The `spl-token` mint, for an SPL Token transfer.
    pub spl_token: Option<[u8; 32]>,
    /// The `reference` keys, in their order: the wallet adds them to the
    /// transfer instruction as read-only accounts.
    pub references: Vec<[u8; 32]>,
    /// The `label`: who asks for the payment.
    pub label: Option<String>,
    /// The `message`: what it is for.
    pub message: Option<String>,
    /// The `memo`, for an SPL Memo instruction before the transfer.
    pub memo: Option<String>,
    /// The other parameters, percent-decoded, in their order. A parameter
    /// without `=` has an empty value.
    pub params: Vec<(String, String)>,
}

/// Checks a Solana Pay amount: `1*DIGIT [ "." 1*DIGIT ]`.
fn check_amount(s: &str) -> Result<(), Error> {
    // the most decimals any u64 amount can have
    parse_decimal(s, 19, DecimalSyntax::Strict)
        .map(|_| ())
        .or_else(|e| match e {
            // a long amount is still well-formed: its size is checked
            // against the mint's decimals
            Error::Overflow | Error::TooManyDecimals => Ok(()),
            e => Err(e),
        })
}

impl SolanaUri {
    /// A request to pay `recipient`, with no amount or other parameter.
    pub fn new(recipient: [u8; 32]) -> Self {
        SolanaUri {
            recipient,
            amount: None,
            spl_token: None,
            references: Vec::new(),
            label: None,
            message: None,
            memo: None,
            params: Vec::new(),
        }
    }

    /// Parses a `solana:` transfer request.
    ///
    /// Fails with [`Error::UnsupportedNetwork`] for another scheme, the
    /// errors of [`decode_solana_key`](crate::solana_addr::decode_solana_key)
    /// for the recipient, a mint or a reference, [`Error::InvalidAmount`]
    /// for an amount that is not a plain non-negative decimal,
    /// [`Error::DuplicateKey`] for a parameter other than `reference`
    /// given twice, and [`Error::InvalidData`] for malformed
    /// percent-encoding.
    pub fn parse(uri: &str) -> Result<Self, Error> {
        let rest = strip_scheme(uri, "solana").ok_or(Error::UnsupportedNetwork)?;
        let (recipient, query) = match rest.split_once('?') {
            Some((r, q)) => (r, Some(q)),
            None => (rest, None),
        };
        let mut out = Self::new(decode_solana_key(recipient)?);
        for (key, value) in query_pairs(query.unwrap_or("")) {
            let key = percent_decode(key)?;
            let value = percent_decode(value.unwrap_or(""))?;
            match key.as_str() {
                "amount" => {
                    check_amount(&value)?;
                    set_once(&mut out.amount, value)?;
                }
                "spl-token" => set_once(&mut out.spl_token, decode_solana_key(&value)?)?,
                "reference" => out.references.push(decode_solana_key(&value)?),
                "label" => set_once(&mut out.label, value)?,
                "message" => set_once(&mut out.message, value)?,
                "memo" => set_once(&mut out.memo, value)?,
                _ => out.params.push((key, value)),
            }
        }
        Ok(out)
    }

    /// The amount in the smallest unit of a mint with `decimals` decimals
    /// (`amount * 10^decimals`): `None` without an amount.
    /// [`Error::TooManyDecimals`] if it has more decimals than the mint,
    /// which makes the request malformed.
    pub fn amount_units(&self, decimals: u8) -> Result<Option<u64>, Error> {
        self.amount
            .as_deref()
            .map(|a| parse_decimal(a, u32::from(decimals), DecimalSyntax::Strict))
            .transpose()
    }

    /// The amount in lamports, for a SOL transfer (no
    /// [`spl_token`](Self::spl_token)).
    pub fn lamports(&self) -> Result<Option<u64>, Error> {
        self.amount_units(SOL_DECIMALS)
    }

    /// Sets the amount to `units` of a mint with `decimals` decimals
    /// (lamports with 9), written as the shortest decimal.
    pub fn set_amount_units(&mut self, units: u64, decimals: u8) {
        let mut text = String::new();
        // writing to a String cannot fail
        let _ = write_decimal(&mut text, units, u32::from(decimals));
        self.amount = Some(text);
    }
}

impl fmt::Display for SolanaUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("solana:")?;
        f.write_str(&base58::encode(&self.recipient))?;
        let mut first = true;
        if let Some(amount) = &self.amount {
            write_param(f, &mut first, "amount", amount)?;
        }
        if let Some(mint) = &self.spl_token {
            write_param(f, &mut first, "spl-token", &base58::encode(mint))?;
        }
        for r in &self.references {
            write_param(f, &mut first, "reference", &base58::encode(r))?;
        }
        if let Some(label) = &self.label {
            write_param(f, &mut first, "label", label)?;
        }
        if let Some(message) = &self.message {
            write_param(f, &mut first, "message", message)?;
        }
        if let Some(memo) = &self.memo {
            write_param(f, &mut first, "memo", memo)?;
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

/// A Solana Pay transaction request: `solana:<link>?label=...&message=...`,
/// where the link is an absolute HTTPS URL the wallet asks for a
/// transaction to sign (a `GET` for a label and an icon, then a `POST` of
/// the signing account). The HTTP exchange is the wallet's: this type only
/// reads and writes the URI.
///
/// The link is URL-encoded in the URI when it has a query (or anything
/// else that would be read as part of the URI), and written as it is
/// otherwise, as the specification asks; parsing URL-decodes it either
/// way. A link that is not an absolute `https://` URL is malformed.
///
/// ```
/// use outscript::uri::SolanaTransactionRequest;
///
/// // the Solana Pay specification's second example
/// let uri = "solana:https%3A%2F%2Fexample.com%2Fsolana-pay%3Forder%3D12345";
/// let request = SolanaTransactionRequest::parse(uri).unwrap();
/// assert_eq!(request.link, "https://example.com/solana-pay?order=12345");
/// assert_eq!(request.host(), "example.com");
/// assert_eq!(request.to_string(), uri);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SolanaTransactionRequest {
    /// The link, URL-decoded: an absolute HTTPS URL.
    pub link: String,
    /// The `label`: who asks for the transaction.
    pub label: Option<String>,
    /// The `message`: what it is for.
    pub message: Option<String>,
    /// The other parameters of the `solana:` URI (not of the link),
    /// percent-decoded, in their order. A parameter without `=` has an
    /// empty value.
    pub params: Vec<(String, String)>,
}

/// The host (with any port and user information) of an `https://` URL,
/// or `None` for another scheme or an empty host.
fn https_host(link: &str) -> Option<&str> {
    let scheme = link.get(..8)?;
    if !scheme.eq_ignore_ascii_case("https://") {
        return None;
    }
    let rest = &link[8..];
    let host = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    (!host.is_empty()).then_some(host)
}

impl SolanaTransactionRequest {
    /// A request to fetch a transaction from `link`, which must be an
    /// absolute HTTPS URL ([`Error::InvalidData`] otherwise; it is not
    /// otherwise checked). The wallet should show the user its
    /// [`host`](Self::host).
    pub fn new(link: impl Into<String>) -> Result<Self, Error> {
        let link = link.into();
        if https_host(&link).is_none() || link.chars().any(char::is_control) {
            return Err(Error::InvalidData);
        }
        Ok(SolanaTransactionRequest {
            link,
            label: None,
            message: None,
            params: Vec::new(),
        })
    }

    /// Parses a `solana:` transaction request.
    ///
    /// Fails with [`Error::UnsupportedNetwork`] for another scheme,
    /// [`Error::InvalidData`] for malformed percent-encoding or a link that
    /// is not an absolute HTTPS URL once URL-decoded (a transfer request's
    /// recipient included), and [`Error::DuplicateKey`] for a `label` or
    /// `message` given twice.
    pub fn parse(uri: &str) -> Result<Self, Error> {
        let rest = strip_scheme(uri, "solana").ok_or(Error::UnsupportedNetwork)?;
        let (link, query) = match rest.split_once('?') {
            Some((l, q)) => (l, Some(q)),
            None => (rest, None),
        };
        let mut out = Self::new(percent_decode(link)?)?;
        for (key, value) in query_pairs(query.unwrap_or("")) {
            let key = percent_decode(key)?;
            let value = percent_decode(value.unwrap_or(""))?;
            match key.as_str() {
                "label" => set_once(&mut out.label, value)?,
                "message" => set_once(&mut out.message, value)?,
                _ => out.params.push((key, value)),
            }
        }
        Ok(out)
    }

    /// The host of the link (with any port), which the wallet should
    /// display while it makes the requests.
    pub fn host(&self) -> &str {
        https_host(&self.link).unwrap_or("")
    }
}

impl fmt::Display for SolanaTransactionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("solana:")?;
        // written as it is if parsing gives it back: no query, fragment,
        // percent sign or character outside the URI's
        let plain = self
            .link
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~:/@!$'()*+,;=[]".contains(&c));
        if plain {
            f.write_str(&self.link)?;
        } else {
            super::percent_encode(f, &self.link)?;
        }
        let mut first = true;
        if let Some(label) = &self.label {
            write_param(f, &mut first, "label", label)?;
        }
        if let Some(message) = &self.message {
            write_param(f, &mut first, "message", message)?;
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

/// Either form of Solana Pay request, told apart as the reference
/// implementation does: a path with a `:` or a `%` is a transaction
/// request's link, anything else a transfer request's recipient.
///
/// ```
/// use outscript::uri::SolanaPayRequest;
///
/// let r = SolanaPayRequest::parse("solana:https://example.com/solana-pay").unwrap();
/// assert!(matches!(r, SolanaPayRequest::Transaction(_)));
/// let r = SolanaPayRequest::parse("solana:mvines9iiHiQTysrwkJjGf2gb9Ex9jXJX8ns3qwf2kN").unwrap();
/// assert!(matches!(r, SolanaPayRequest::Transfer(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SolanaPayRequest {
    /// A transfer request: the payment is in the URI.
    Transfer(SolanaUri),
    /// A transaction request: the wallet fetches the transaction.
    Transaction(SolanaTransactionRequest),
}

impl SolanaPayRequest {
    /// Parses either form, with the errors of [`SolanaUri::parse`] or
    /// [`SolanaTransactionRequest::parse`].
    pub fn parse(uri: &str) -> Result<Self, Error> {
        let rest = strip_scheme(uri, "solana").ok_or(Error::UnsupportedNetwork)?;
        let path = rest.split_once('?').map_or(rest, |(p, _)| p);
        if path.contains([':', '%']) {
            SolanaTransactionRequest::parse(uri).map(SolanaPayRequest::Transaction)
        } else {
            SolanaUri::parse(uri).map(SolanaPayRequest::Transfer)
        }
    }
}

impl fmt::Display for SolanaPayRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SolanaPayRequest::Transfer(t) => t.fmt(f),
            SolanaPayRequest::Transaction(t) => t.fmt(f),
        }
    }
}
