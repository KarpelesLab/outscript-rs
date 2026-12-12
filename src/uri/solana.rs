//! Solana Pay transfer requests (`solana:`).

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
/// [`Error::InvalidAddress`].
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
