//! Payment request URIs: the `bitcoin:`, `ethereum:`, `zcash:`, `monero:`
//! and `solana:` links wallets open from web pages and scan from QR codes.
//!
//! Each scheme has its own type, built with its chain feature:
//!
//! - `BitcoinUri` (`bitcoin`): BIP-21 and its 2024 update BIP-321
//!   (`bitcoin:`, also address-less, with `lightning=`, `lno=`, `sp=`,
//!   `bc=`/`tb=` and `pop=`), and the same form for `litecoin:`,
//!   `dogecoin:`, `dash:` and Bitcoin Cash (`bitcoincash:`, `bchtest:`,
//!   `bchreg:`, a CashAddr address in the path);
//! - `EvmUri` (`evm`): EIP-681 transaction requests (`ethereum:`), native
//!   payments and ERC-20 `transfer` calls, with ENS names kept as text;
//! - `ZcashUri` (`zcash`): ZIP-321 payment requests, one or several
//!   payments, memos and ZSA `req-asset`s;
//! - `MoneroUri` (`monero`): the URIs of the Monero wallet
//!   (`tx_amount`, `tx_payment_id`, `recipient_name`, `tx_description`);
//! - `SolanaUri` (`solana`): Solana Pay transfer requests, and
//!   `SolanaTransactionRequest` for its transaction requests (the URI
//!   only, with the wallet fetching the transaction). `SolanaPayRequest`
//!   accepts either form.
//!
//! Tron has no URI standard, and is left out.
//!
//! Every type parses (`parse`, which checks the addresses with the crate's
//! decoders; `parse_unchecked` where the specification's own examples use
//! made-up addresses) and prints its canonical text ([`Display`]), with
//! label and message text percent-encoded both ways. Amounts use exact
//! integers or decimal strings. Solana Pay needs the mint's decimals
//! to convert token amounts into the smallest unit.
//!
//! Parse failures are [`Error`] values: [`Error::UnsupportedNetwork`] for a
//! scheme of another chain, [`Error::InvalidData`] for malformed syntax or
//! percent-encoding, [`Error::DuplicateKey`] for a parameter given twice
//! that may appear once, [`Error::UnsupportedField`] for an unknown `req-`
//! parameter in Bitcoin or Zcash payment requests, and the
//! address and amount errors of the decoders.
//!
//! Acting on a URI is up to the wallet: the specifications all ask for the
//! user's approval of every payment, and treat amounts, labels and messages
//! as suggestions from an untrusted source.
//!
//! [`Display`]: core::fmt::Display

// The helpers below serve all the schemes: with only some chains built, some
// of them go unused.
#![cfg_attr(
    not(all(
        feature = "bitcoin",
        feature = "evm",
        feature = "zcash",
        feature = "monero",
        feature = "solana"
    )),
    allow(dead_code)
)]

use core::fmt::{self, Write};

use crate::Error;
use crate::prelude::*;

#[cfg(feature = "bitcoin")]
mod bitcoin;
#[cfg(feature = "evm")]
mod evm;
#[cfg(feature = "monero")]
mod monero;
#[cfg(feature = "solana")]
mod solana;
#[cfg(feature = "zcash")]
mod zcash;

#[cfg(test)]
mod tests;

#[cfg(feature = "bitcoin")]
pub use bitcoin::BitcoinUri;
#[cfg(feature = "evm")]
pub use evm::{EvmTarget, EvmUri};
#[cfg(feature = "monero")]
pub use monero::MoneroUri;
#[cfg(feature = "solana")]
pub use solana::{SolanaPayRequest, SolanaTransactionRequest, SolanaUri};
#[cfg(feature = "zcash")]
pub use zcash::{ZcashAddressKind, ZcashPayment, ZcashUri};

/// Splits `scheme:rest`, matching the scheme without regard to ASCII case
/// (RFC 3986 section 3.1). Returns the rest, or `None` if `uri` has another
/// scheme.
fn strip_scheme<'a>(uri: &'a str, scheme: &str) -> Option<&'a str> {
    let (s, rest) = uri.split_once(':')?;
    s.eq_ignore_ascii_case(scheme).then_some(rest)
}

/// The query parameters of `query`: `&`-separated, empty ones skipped, each
/// split at its first `=` (the value is `None` without one).
fn query_pairs(query: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (p, None),
        })
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes `s` (RFC 3986 section 2.1) into UTF-8 text. A `%` not
/// followed by two hex digits, or bytes that are not UTF-8, fail with
/// [`Error::InvalidData`]. A `+` stays a `+`: it is not a space outside
/// HTML forms.
fn percent_decode(s: &str) -> Result<String, Error> {
    if !s.contains('%') {
        return Ok(s.to_string());
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hi = b.get(i + 1).copied().and_then(hex_value);
            let lo = b.get(i + 2).copied().and_then(hex_value);
            let (hi, lo) = hi.zip(lo).ok_or(Error::InvalidData)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::InvalidData)
}

/// Writes `s` percent-encoded: every byte but the RFC 3986 unreserved
/// characters (`A-Z a-z 0-9 - . _ ~`) becomes `%XX`, upper-case hex.
fn percent_encode(f: &mut impl Write, s: &str) -> fmt::Result {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut start = 0;
    for (i, &c) in s.as_bytes().iter().enumerate() {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
            continue;
        }
        // `start` is past an escaped byte: not a char boundary when it is
        // inside a multi-byte character, but then there is nothing to copy
        if start < i {
            f.write_str(&s[start..i])?;
        }
        f.write_char('%')?;
        f.write_char(char::from(HEX[usize::from(c >> 4)]))?;
        f.write_char(char::from(HEX[usize::from(c & 15)]))?;
        start = i + 1;
    }
    f.write_str(&s[start..])
}

/// Writes the separator before the next query parameter (`?` for the
/// first, `&` after it) and the `key=`.
fn write_key(f: &mut impl Write, first: &mut bool, key: &str) -> fmt::Result {
    f.write_char(if core::mem::take(first) { '?' } else { '&' })?;
    f.write_str(key)?;
    f.write_char('=')
}

/// Writes a `key=value` parameter with the value percent-encoded.
fn write_param(f: &mut impl Write, first: &mut bool, key: &str, value: &str) -> fmt::Result {
    write_key(f, first, key)?;
    percent_encode(f, value)
}

/// How strictly [`parse_decimal`] reads the text.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DecimalSyntax {
    /// `*DIGIT [ "." *DIGIT ]` with at least one digit (BIP-21, and the
    /// Monero wallet's `parse_amount`): `5.` and `.5` are accepted.
    Loose,
    /// `1*DIGIT [ "." 1*DIGIT ]` (ZIP-321, Solana Pay).
    Strict,
}

/// Parses a decimal amount with at most `decimals` fractional digits into
/// an integer count of the smallest unit (`amount * 10^decimals`).
///
/// Fails with [`Error::InvalidAmount`] for anything but digits and one
/// point (no sign, exponent or grouping), [`Error::TooManyDecimals`] for
/// more fractional digits than `decimals`, and [`Error::Overflow`] above
/// `u64::MAX` units.
fn parse_decimal(s: &str, decimals: u32, syntax: DecimalSyntax) -> Result<u64, Error> {
    let (int, frac) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    let all_digits = |t: &str| t.bytes().all(|c| c.is_ascii_digit());
    if !all_digits(int) || !frac.is_none_or(all_digits) {
        return Err(Error::InvalidAmount);
    }
    let frac = frac.unwrap_or("");
    let empty = match syntax {
        DecimalSyntax::Loose => int.is_empty() && frac.is_empty(),
        DecimalSyntax::Strict => int.is_empty() || (s.contains('.') && frac.is_empty()),
    };
    if empty {
        return Err(Error::InvalidAmount);
    }
    if frac.len() > decimals as usize {
        return Err(Error::TooManyDecimals);
    }
    let mut v: u64 = 0;
    let padding = core::iter::repeat_n(b'0', decimals as usize - frac.len());
    for c in int.bytes().chain(frac.bytes()).chain(padding) {
        v = v
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(c - b'0')))
            .ok_or(Error::Overflow)?;
    }
    Ok(v)
}

/// Writes `units` (of `10^-decimals`) as the shortest decimal: no trailing
/// fractional zeros and no point for whole amounts (`20.3`, `50`).
fn write_decimal(f: &mut impl Write, units: u64, decimals: u32) -> fmt::Result {
    // A Solana mint can specify more decimal places than fit in a u64.
    // In that case the entire value belongs after the decimal point.
    let (whole, mut frac) = match 10u64.checked_pow(decimals) {
        Some(scale) => (units / scale, units % scale),
        None => (0, units),
    };
    write!(f, "{whole}")?;
    if frac == 0 {
        return Ok(());
    }
    let mut width = decimals as usize;
    while frac.is_multiple_of(10) {
        frac /= 10;
        width -= 1;
    }
    write!(f, ".{frac:0width$}")
}

/// The base64url alphabet (RFC 4648 section 5).
#[cfg(feature = "zcash")]
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Decodes unpadded base64url. `+`, `/` and `=` are refused (ZIP-321
/// requires it). The bits left over after the last whole byte are dropped,
/// zero or not: RFC 4648 lets decoders accept them, and one of ZIP-321's
/// valid examples has some.
#[cfg(feature = "zcash")]
fn base64url_decode(s: &str) -> Result<Vec<u8>, Error> {
    if s.len() % 4 == 1 {
        return Err(Error::InvalidData);
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = BASE64URL
            .iter()
            .position(|&a| a == c)
            .ok_or(Error::InvalidData)?;
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

/// Writes `data` as unpadded base64url.
#[cfg(feature = "zcash")]
fn base64url_encode(f: &mut impl Write, data: &[u8]) -> fmt::Result {
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            f.write_char(char::from(BASE64URL[((acc >> bits) & 63) as usize]))?;
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        f.write_char(char::from(BASE64URL[((acc << (6 - bits)) & 63) as usize]))?;
    }
    Ok(())
}

/// Sets `slot` to `value`, failing with [`Error::DuplicateKey`] if it is
/// already set.
fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::DuplicateKey);
    }
    *slot = Some(value);
    Ok(())
}
