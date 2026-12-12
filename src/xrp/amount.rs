//! XRPL amounts: XRP drops, issued currencies and MPTs.

use core::fmt;
use core::str::FromStr;

use super::AccountId;
use crate::Error;

/// A 160-bit currency code. The standard form holds a 3-character ISO-like
/// code in bytes 12..15 and zeros elsewhere; all zeros is XRP itself (only
/// meaningful in paths). Its text form is the code, or 40 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Currency([u8; 20]);

fn is_iso_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"?!@#$%^&*(){}[]|".contains(&c)
}

impl Currency {
    /// The all-zero currency, XRP.
    pub const XRP: Currency = Currency([0; 20]);

    /// A currency from its 20 bytes.
    pub const fn from_bytes(bytes: [u8; 20]) -> Self {
        Currency(bytes)
    }

    /// The 20 bytes.
    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }

    /// Whether this is the all-zero XRP currency.
    pub fn is_xrp(&self) -> bool {
        self.0 == [0; 20]
    }

    /// The 3-character code of a standard currency (not XRP), if it is one.
    pub fn iso_code(&self) -> Option<&str> {
        let code = &self.0[12..15];
        if self.0[..12].iter().chain(&self.0[15..]).any(|&b| b != 0)
            || !code.iter().all(|&c| is_iso_char(c))
            || code == b"XRP"
        {
            return None;
        }
        core::str::from_utf8(code).ok()
    }
}

impl FromStr for Currency {
    type Err = Error;

    /// A 3-character code (letters, digits and `?!@#$%^&*(){}[]|`; `XRP`
    /// is the all-zero currency) or 40 hex digits.
    fn from_str(s: &str) -> Result<Self, Error> {
        let b = s.as_bytes();
        let mut out = [0u8; 20];
        if b == b"XRP" {
            return Ok(Currency::XRP);
        }
        if b.len() == 3 && b.iter().all(|&c| is_iso_char(c)) {
            out[12..15].copy_from_slice(b);
            return Ok(Currency(out));
        }
        if b.len() == 40 && hex_to_slice(s, &mut out) {
            return Ok(Currency(out));
        }
        Err(Error::InvalidData)
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_xrp() {
            return f.write_str("XRP");
        }
        if let Some(code) = self.iso_code() {
            return f.write_str(code);
        }
        for b in self.0 {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Currency({self})")
    }
}

/// Hex digits (either case) into `out`, which they must fill exactly.
pub(super) fn hex_to_slice(s: &str, out: &mut [u8]) -> bool {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let s = s.as_bytes();
    if s.len() != out.len() * 2 {
        return false;
    }
    for (o, [hi, lo]) in out.iter_mut().zip(s.as_chunks::<2>().0) {
        match (nibble(*hi), nibble(*lo)) {
            (Some(h), Some(l)) => *o = (h << 4) | l,
            _ => return false,
        }
    }
    true
}

const MIN_MANTISSA: u64 = 1_000_000_000_000_000;
const MAX_MANTISSA: u64 = 9_999_999_999_999_999;
const MIN_EXPONENT: i32 = -96;
const MAX_EXPONENT: i32 = 80;

/// The value of an issued-currency amount: a sign, a 16-digit mantissa and a
/// power-of-ten exponent in -96..=80, kept normalized (or zero), as the
/// ledger stores it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct IouValue {
    negative: bool,
    mantissa: u64,
    exponent: i32,
}

impl IouValue {
    /// Zero.
    pub const ZERO: IouValue = IouValue {
        negative: false,
        mantissa: 0,
        exponent: 0,
    };

    /// `±mantissa × 10^exponent`, normalized. Fails with
    /// [`Error::InvalidAmount`] if it needs more than 16 significant digits
    /// or its exponent falls out of range.
    pub fn new(negative: bool, mantissa: u64, exponent: i32) -> Result<Self, Error> {
        if mantissa == 0 {
            return Ok(Self::ZERO);
        }
        let (mut m, mut e) = (mantissa, i64::from(exponent));
        while m > MAX_MANTISSA {
            if m % 10 != 0 {
                return Err(Error::InvalidAmount);
            }
            m /= 10;
            e += 1;
        }
        while m < MIN_MANTISSA {
            m *= 10;
            e -= 1;
        }
        if e < i64::from(MIN_EXPONENT) || e > i64::from(MAX_EXPONENT) {
            return Err(Error::InvalidAmount);
        }
        Ok(IouValue {
            negative,
            mantissa: m,
            exponent: e as i32,
        })
    }

    /// Whether the value is zero.
    pub fn is_zero(&self) -> bool {
        self.mantissa == 0
    }

    /// Whether the value is below zero.
    pub fn is_negative(&self) -> bool {
        self.negative
    }

    /// The normalized mantissa (in `10^15..10^16`, or 0).
    pub fn mantissa(&self) -> u64 {
        self.mantissa
    }

    /// The exponent of the normalized mantissa.
    pub fn exponent(&self) -> i32 {
        self.exponent
    }

    /// The 8-byte ledger encoding (with the "not XRP" bit set).
    pub fn to_bytes(&self) -> [u8; 8] {
        if self.is_zero() {
            return 0x8000_0000_0000_0000u64.to_be_bytes();
        }
        let mut v = 0x8000_0000_0000_0000u64 | self.mantissa;
        if !self.negative {
            v |= 1 << 62;
        }
        v |= ((self.exponent + 97) as u64) << 54;
        v.to_be_bytes()
    }

    /// Decodes the 8-byte ledger encoding, which must be canonical.
    pub fn from_bytes(bytes: &[u8; 8]) -> Result<Self, Error> {
        let v = u64::from_be_bytes(*bytes);
        if v & (1 << 63) == 0 {
            return Err(Error::InvalidData);
        }
        if v == 1 << 63 {
            return Ok(Self::ZERO);
        }
        let mantissa = v & ((1 << 54) - 1);
        let exponent = ((v >> 54) & 0xff) as i32 - 97;
        if !(MIN_MANTISSA..=MAX_MANTISSA).contains(&mantissa)
            || !(MIN_EXPONENT..=MAX_EXPONENT).contains(&exponent)
        {
            return Err(Error::NonCanonical);
        }
        Ok(IouValue {
            negative: v & (1 << 62) == 0,
            mantissa,
            exponent,
        })
    }
}

impl FromStr for IouValue {
    type Err = Error;

    /// A decimal number, optionally signed and with an exponent (`-1.5`,
    /// `1000000000000000e-1`). More than 16 significant digits, or a value
    /// out of range, fail with [`Error::InvalidAmount`]: no rounding.
    fn from_str(s: &str) -> Result<Self, Error> {
        let b = s.as_bytes();
        let (negative, mut i) = match b.first() {
            Some(b'-') => (true, 1),
            Some(b'+') => (false, 1),
            _ => (false, 0),
        };
        let (mut m, mut digits, mut zeros, mut e) = (0u64, 0u32, 0u32, 0i64);
        let (mut seen_digit, mut in_fraction) = (false, false);
        while i < b.len() {
            match b[i] {
                b'.' if !in_fraction => in_fraction = true,
                c @ b'0'..=b'9' => {
                    seen_digit = true;
                    let d = u64::from(c - b'0');
                    if in_fraction {
                        e -= 1;
                    }
                    if d == 0 {
                        // deferred so trailing zeros do not count as digits
                        if m != 0 {
                            zeros += 1;
                        }
                    } else {
                        digits += zeros + 1;
                        if digits > 16 {
                            return Err(Error::InvalidAmount);
                        }
                        m = m * 10u64.pow(zeros) * 10 + d;
                        zeros = 0;
                    }
                }
                b'e' | b'E' => break,
                _ => return Err(Error::InvalidAmount),
            }
            i += 1;
        }
        if !seen_digit {
            return Err(Error::InvalidAmount);
        }
        e += i64::from(zeros);
        if i < b.len() {
            // the exponent
            let exp = &s[i + 1..];
            let digits = exp.strip_prefix(['-', '+']).unwrap_or(exp);
            if digits.is_empty() || digits.len() > 6 || !digits.bytes().all(|c| c.is_ascii_digit())
            {
                return Err(Error::InvalidAmount);
            }
            let x: i64 = digits.parse().map_err(|_| Error::InvalidAmount)?;
            e += if exp.starts_with('-') { -x } else { x };
        }
        if m == 0 {
            return Ok(Self::ZERO);
        }
        while m < MIN_MANTISSA {
            m *= 10;
            e -= 1;
        }
        if e < i64::from(MIN_EXPONENT) || e > i64::from(MAX_EXPONENT) {
            return Err(Error::InvalidAmount);
        }
        Ok(IouValue {
            negative,
            mantissa: m,
            exponent: e as i32,
        })
    }
}

impl fmt::Display for IouValue {
    /// Plain decimal notation without trailing zeros (`1150.848`, `0.04`),
    /// as `ripple-binary-codec` writes it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            return f.write_str("0");
        }
        let (mut m, mut e) = (self.mantissa, self.exponent);
        while m % 10 == 0 {
            m /= 10;
            e += 1;
        }
        let mut buf = [0u8; 20];
        let mut n = 0;
        while m > 0 {
            buf[n] = b'0' + (m % 10) as u8;
            m /= 10;
            n += 1;
        }
        buf[..n].reverse();
        let digits = core::str::from_utf8(&buf[..n]).expect("ASCII");
        if self.negative {
            f.write_str("-")?;
        }
        if e >= 0 {
            f.write_str(digits)?;
            for _ in 0..e {
                f.write_str("0")?;
            }
            return Ok(());
        }
        let point = n as i32 + e;
        if point > 0 {
            let (int, frac) = digits.split_at(point as usize);
            write!(f, "{int}.{frac}")
        } else {
            f.write_str("0.")?;
            for _ in 0..-point {
                f.write_str("0")?;
            }
            f.write_str(digits)
        }
    }
}

/// An issued-currency (IOU) amount.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct IssuedAmount {
    /// The value.
    pub value: IouValue,
    /// The currency.
    pub currency: Currency,
    /// The issuing account.
    pub issuer: AccountId,
}

impl IssuedAmount {
    /// An issued-currency amount.
    pub fn new(value: IouValue, currency: Currency, issuer: AccountId) -> Self {
        IssuedAmount {
            value,
            currency,
            issuer,
        }
    }
}

/// A multi-purpose token (MPT) amount.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct MptAmount {
    /// The amount, at most `i64::MAX`.
    pub value: u64,
    /// The 24-byte `MPTokenIssuanceID`.
    pub issuance_id: [u8; 24],
}

impl MptAmount {
    /// An MPT amount; [`Error::InvalidAmount`] above `i64::MAX`.
    pub fn new(value: u64, issuance_id: [u8; 24]) -> Result<Self, Error> {
        if value > i64::MAX as u64 {
            return Err(Error::InvalidAmount);
        }
        Ok(MptAmount { value, issuance_id })
    }
}

/// The most drops there can be (100 billion XRP).
pub const MAX_DROPS: u64 = 100_000_000_000_000_000;

/// An amount: XRP drops (a millionth of an XRP), an issued currency or an
/// MPT.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum XrpAmount {
    /// XRP, in drops (at most [`MAX_DROPS`]).
    Drops(u64),
    /// An issued currency.
    Issued(IssuedAmount),
    /// A multi-purpose token.
    Mpt(MptAmount),
}

impl XrpAmount {
    /// The length of the binary form: 8, 48 or 33 bytes.
    pub fn encoded_len(&self) -> usize {
        match self {
            XrpAmount::Drops(_) => 8,
            XrpAmount::Issued(_) => 48,
            XrpAmount::Mpt(_) => 33,
        }
    }

    /// Writes the binary form into `out`, returning its length. Fails with
    /// [`Error::InvalidAmount`] for more than [`MAX_DROPS`] or an MPT value
    /// above `i64::MAX`.
    pub fn to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        let n = self.encoded_len();
        let out = out.get_mut(..n).ok_or(Error::BufferTooSmall)?;
        match self {
            XrpAmount::Drops(d) => {
                if *d > MAX_DROPS {
                    return Err(Error::InvalidAmount);
                }
                out.copy_from_slice(&(d | (1 << 62)).to_be_bytes());
            }
            XrpAmount::Issued(a) => {
                out[..8].copy_from_slice(&a.value.to_bytes());
                out[8..28].copy_from_slice(&a.currency.0);
                out[28..].copy_from_slice(&a.issuer);
            }
            XrpAmount::Mpt(a) => {
                if a.value > i64::MAX as u64 {
                    return Err(Error::InvalidAmount);
                }
                out[0] = 0x60;
                out[1..9].copy_from_slice(&a.value.to_be_bytes());
                out[9..].copy_from_slice(&a.issuance_id);
            }
        }
        Ok(n)
    }

    /// Decodes a binary amount from the start of `data`, returning it and
    /// its length. Negative XRP and MPT amounts are refused
    /// ([`Error::InvalidAmount`]), as are non-canonical forms.
    pub fn from_slice(data: &[u8]) -> Result<(Self, usize), Error> {
        let first = *data.first().ok_or(Error::UnexpectedEof)?;
        if first & 0x80 != 0 {
            let b = data.get(..48).ok_or(Error::UnexpectedEof)?;
            let value = IouValue::from_bytes(b[..8].try_into().expect("8 bytes"))?;
            let a = IssuedAmount {
                value,
                currency: Currency(b[8..28].try_into().expect("20 bytes")),
                issuer: b[28..].try_into().expect("20 bytes"),
            };
            return Ok((XrpAmount::Issued(a), 48));
        }
        if first & 0x20 != 0 {
            let b = data.get(..33).ok_or(Error::UnexpectedEof)?;
            if b[0] != 0x60 {
                return Err(Error::InvalidAmount);
            }
            let value = u64::from_be_bytes(b[1..9].try_into().expect("8 bytes"));
            let a = MptAmount::new(value, b[9..].try_into().expect("24 bytes"))?;
            return Ok((XrpAmount::Mpt(a), 33));
        }
        let b = data.get(..8).ok_or(Error::UnexpectedEof)?;
        let v = u64::from_be_bytes(b.try_into().expect("8 bytes"));
        if v & (1 << 62) == 0 {
            return Err(Error::InvalidAmount);
        }
        let drops = v & !(1 << 62);
        if drops > MAX_DROPS {
            return Err(Error::InvalidAmount);
        }
        Ok((XrpAmount::Drops(drops), 8))
    }
}

#[cfg(any(feature = "serde", test))]
/// Parses XRP drops: decimal digits only, at most [`MAX_DROPS`].
pub(super) fn parse_drops(s: &str) -> Result<u64, Error> {
    if s.is_empty() || s.len() > 18 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::InvalidAmount);
    }
    let v: u64 = s.parse().map_err(|_| Error::InvalidAmount)?;
    if v > MAX_DROPS {
        return Err(Error::InvalidAmount);
    }
    Ok(v)
}

#[cfg(any(feature = "serde", test))]
/// Parses an MPT value: decimal or `0x` hex, at most `i64::MAX` (`-0` is 0).
pub(super) fn parse_mpt_value(s: &str) -> Result<u64, Error> {
    let v = if let Some(h) = s.strip_prefix("0x") {
        if h.is_empty() || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::InvalidAmount);
        }
        u64::from_str_radix(h, 16).map_err(|_| Error::InvalidAmount)?
    } else {
        let d = s.strip_prefix('-').unwrap_or(s);
        if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) {
            return Err(Error::InvalidAmount);
        }
        let v: u64 = d.parse().map_err(|_| Error::InvalidAmount)?;
        if s.starts_with('-') && v != 0 {
            return Err(Error::InvalidAmount);
        }
        v
    };
    if v > i64::MAX as u64 {
        return Err(Error::InvalidAmount);
    }
    Ok(v)
}

/// An asset without an amount (the `Issue` field type, as in an AMM's
/// `Asset` and `Asset2`): XRP, an issued currency, or an MPT.
///
/// The binary form follows ripple-binary-codec's `Issue`: 20 zero bytes for
/// XRP; the currency and the issuer for an issued currency; and for an MPT
/// the issuer (bytes 4..24 of the issuance ID), the account `0x00...01` and
/// the issuance's sequence (bytes 0..4 of the ID) little-endian.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum XrpIssue {
    /// XRP.
    Xrp,
    /// An issued currency.
    Issued {
        /// The currency (not [`Currency::XRP`]).
        currency: Currency,
        /// The issuer (not the account `0x00...01`, which marks an MPT).
        issuer: AccountId,
    },
    /// A multi-purpose token, by its 24-byte `MPTokenIssuanceID`.
    Mpt([u8; 24]),
}

/// The account that marks an MPT `Issue`.
const MPT_MARKER: AccountId = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

impl XrpIssue {
    /// The length of the binary form: 20, 40 or 44 bytes.
    pub fn encoded_len(&self) -> usize {
        match self {
            XrpIssue::Xrp => 20,
            XrpIssue::Issued { .. } => 40,
            XrpIssue::Mpt(_) => 44,
        }
    }

    /// Writes the binary form into `out`, returning its length. An issued
    /// currency of [`Currency::XRP`] or issued by `0x00...01` cannot be
    /// told apart from the other kinds and fails with
    /// [`Error::InvalidData`].
    pub fn to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        let n = self.encoded_len();
        let out = out.get_mut(..n).ok_or(Error::BufferTooSmall)?;
        match self {
            XrpIssue::Xrp => out.fill(0),
            XrpIssue::Issued { currency, issuer } => {
                if currency.is_xrp() || *issuer == MPT_MARKER {
                    return Err(Error::InvalidData);
                }
                out[..20].copy_from_slice(&currency.0);
                out[20..].copy_from_slice(issuer);
            }
            XrpIssue::Mpt(id) => {
                out[..20].copy_from_slice(&id[4..]);
                out[20..40].copy_from_slice(&MPT_MARKER);
                let seq = u32::from_be_bytes(id[..4].try_into().expect("4 bytes"));
                out[40..].copy_from_slice(&seq.to_le_bytes());
            }
        }
        Ok(n)
    }

    /// Decodes a binary `Issue` from the start of `data`, returning it and
    /// its length.
    pub fn from_slice(data: &[u8]) -> Result<(Self, usize), Error> {
        let first: [u8; 20] = data
            .get(..20)
            .ok_or(Error::UnexpectedEof)?
            .try_into()
            .expect("20 bytes");
        if first == [0; 20] {
            return Ok((XrpIssue::Xrp, 20));
        }
        let second: AccountId = data
            .get(20..40)
            .ok_or(Error::UnexpectedEof)?
            .try_into()
            .expect("20 bytes");
        if second == MPT_MARKER {
            let seq: [u8; 4] = data
                .get(40..44)
                .ok_or(Error::UnexpectedEof)?
                .try_into()
                .expect("4 bytes");
            let mut id = [0u8; 24];
            id[..4].copy_from_slice(&u32::from_le_bytes(seq).to_be_bytes());
            id[4..].copy_from_slice(&first);
            return Ok((XrpIssue::Mpt(id), 44));
        }
        Ok((
            XrpIssue::Issued {
                currency: Currency(first),
                issuer: second,
            },
            40,
        ))
    }
}
