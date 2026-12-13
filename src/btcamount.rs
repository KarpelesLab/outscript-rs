//! Bitcoin amount type (satoshis) with Go-compatible JSON.

pub use crate::Error;

#[cfg(feature = "alloc")]
use crate::prelude::*;
#[cfg(feature = "serde")]
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// A Bitcoin amount in satoshis (1 BTC = 100,000,000 satoshis).
///
/// With the `serde` feature, serializes to JSON as an unquoted decimal number
/// with 8 decimal places (e.g. `1.00000000`), and deserializes from JSON
/// numbers, decimal strings, integer strings, and `0x`-prefixed hex strings.
/// JSON numbers may use exponents and must represent a whole number of
/// satoshis. Parse directly from the original JSON to preserve precision,
/// since an intermediate floating-point value may have already rounded it.
/// JSON `null` is treated as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct BtcAmount(pub u64);

/// Parses decimal digits, skipping the byte at `skip` (the decimal point).
/// Like `u64::from_str`, a `+` is accepted only as the very first byte of `s`.
fn parse_digits(s: &[u8], skip: Option<usize>) -> Result<u64, Error> {
    let start = usize::from(s.first() == Some(&b'+'));
    let digits = s
        .iter()
        .enumerate()
        .skip(start)
        .filter(|&(i, _)| Some(i) != skip)
        .map(|(_, &c)| c);
    let mut v: u64 = 0;
    let mut any = false;
    for c in digits {
        let d = c
            .checked_sub(b'0')
            .filter(|d| *d < 10)
            .ok_or(Error::InvalidAmount)?;
        v = v
            .checked_mul(10)
            .and_then(|v| v.checked_add(d as u64))
            .ok_or(Error::Overflow)?;
        any = true;
    }
    if any {
        Ok(v)
    } else {
        Err(Error::InvalidAmount)
    }
}

impl BtcAmount {
    /// Formats the amount as a decimal string with exactly 8 decimal places
    /// (the same text as the [`Display`](core::fmt::Display) implementation).
    #[cfg(feature = "alloc")]
    pub fn to_decimal_string(self) -> String {
        self.to_string()
    }

    /// Parses a textual amount. Accepts decimal strings (e.g. "1.5"), integer
    /// strings (multiplied by 10^8), and `0x`-prefixed hex (treated as raw
    /// satoshis).
    pub fn from_text(s: &str) -> Result<BtcAmount, Error> {
        if let Some(hex_part) = s.strip_prefix("0x") {
            // `from_str_radix` would accept a sign here
            if !hex_part.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(Error::InvalidAmount);
            }
            return u64::from_str_radix(hex_part, 16)
                .map(BtcAmount)
                .map_err(|e| match e.kind() {
                    core::num::IntErrorKind::PosOverflow => Error::Overflow,
                    _ => Error::InvalidAmount,
                });
        }
        match s.find('.') {
            None => {
                let v = parse_digits(s.as_bytes(), None)?;
                Ok(BtcAmount(
                    v.checked_mul(100_000_000).ok_or(Error::Overflow)?,
                ))
            }
            Some(pos) => {
                let dec_count = s.len() - pos - 1;
                if dec_count > 8 {
                    return Err(Error::TooManyDecimals);
                }
                let mut v = parse_digits(s.as_bytes(), Some(pos))?;
                for _ in dec_count..8 {
                    v = v.checked_mul(10).ok_or(Error::Overflow)?;
                }
                Ok(BtcAmount(v))
            }
        }
    }
}

/// Formats as a decimal number with exactly 8 decimal places, e.g.
/// `1.50000000`.
impl core::fmt::Display for BtcAmount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{:08}", self.0 / 100_000_000, self.0 % 100_000_000)
    }
}

impl From<u64> for BtcAmount {
    fn from(v: u64) -> Self {
        BtcAmount(v)
    }
}

impl From<BtcAmount> for u64 {
    fn from(v: BtcAmount) -> Self {
        v.0
    }
}

#[cfg(feature = "serde")]
impl Serialize for BtcAmount {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Emit an unquoted JSON number with 8 decimal places, matching Go.
        let raw = serde_json::value::RawValue::from_string(self.to_decimal_string())
            .map_err(serde::ser::Error::custom)?;
        raw.serialize(serializer)
    }
}

/// Scales a non-negative JSON number directly from its decimal digits.
#[cfg(feature = "serde")]
fn parse_json_number(s: &str) -> Result<BtcAmount, Error> {
    let (mantissa, exponent) = s.split_once(['e', 'E']).unwrap_or((s, "0"));
    // Remove insignificant zeros before parsing into u64. Even a very long
    // mantissa can fit exactly once we account for the exponent.
    let significant = mantissa.trim_end_matches(['0', '.']);
    if significant.is_empty() {
        return Ok(BtcAmount(0));
    }
    let point = mantissa.find('.');
    let value = parse_digits(significant.as_bytes(), point)?;
    // The decimal point follows `whole` digits. Move it by the exponent
    // and another eight places to convert BTC to satoshis.
    let whole = point.unwrap_or(mantissa.len());
    let digits = significant.len() - usize::from(significant.len() > whole);
    let exponent = exponent.parse::<i64>().map_err(|_| Error::Overflow)?;
    let shift = exponent
        .saturating_add(whole as i64 - digits as i64)
        .saturating_add(8);
    if shift < 0 {
        return Err(Error::TooManyDecimals);
    }
    let shift = u32::try_from(shift).map_err(|_| Error::Overflow)?;
    10u64
        .checked_pow(shift)
        .and_then(|scale| value.checked_mul(scale))
        .map(BtcAmount)
        .ok_or(Error::Overflow)
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for BtcAmount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Keep the number's original spelling through serde_json. A visitor
        // receiving f64 cannot tell adjacent satoshi amounts apart.
        let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
        let s = raw.get();
        match s.as_bytes().first() {
            Some(b'0'..=b'9') => parse_json_number(s),
            Some(b'"') => {
                let text = serde_json::from_str::<String>(s).map_err(de::Error::custom)?;
                Self::from_text(&text)
            }
            _ if s == "null" => Ok(Self(0)),
            _ => Err(Error::InvalidAmount),
        }
        .map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_matches_std_integer_rules() {
        assert_eq!(BtcAmount::from_text("+1.5"), Ok(BtcAmount(150_000_000)));
        assert_eq!(BtcAmount::from_text(".5"), Ok(BtcAmount(50_000_000)));
        assert_eq!(BtcAmount::from_text("5."), Ok(BtcAmount(500_000_000)));
        for bad in ["", ".", "+", "1.2.3", "-1", "1 ", "0x", "0xzz", "++1"] {
            assert!(BtcAmount::from_text(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            BtcAmount::from_text("18446744073709551616"),
            Err(Error::Overflow)
        );
    }

    /// A sign is only valid as the very first byte: not after the decimal
    /// point, and not after the `0x` prefix.
    #[test]
    fn sign_only_leads() {
        for bad in [
            ".+5", "1.+5", "+.+5", "1+", "0x+10", "0x-10", "+0x10", "0x+", "+", "+.", "-.5",
        ] {
            assert_eq!(
                BtcAmount::from_text(bad),
                Err(Error::InvalidAmount),
                "{bad:?}"
            );
        }
        assert_eq!(BtcAmount::from_text("+5"), Ok(BtcAmount(500_000_000)));
        assert_eq!(BtcAmount::from_text("+.5"), Ok(BtcAmount(50_000_000)));
        assert_eq!(BtcAmount::from_text("0x10"), Ok(BtcAmount(16)));
        assert_eq!(BtcAmount::from_text("0xfF"), Ok(BtcAmount(255)));
        assert_eq!(
            BtcAmount::from_text("0x10000000000000000"),
            Err(Error::Overflow)
        );
    }

    #[test]
    fn display() {
        use core::fmt::Write;
        struct Buf([u8; 32], usize);
        impl Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                self.0[self.1..self.1 + s.len()].copy_from_slice(s.as_bytes());
                self.1 += s.len();
                Ok(())
            }
        }
        for (v, want) in [
            (0u64, "0.00000000"),
            (1, "0.00000001"),
            (150_000_000, "1.50000000"),
            (u64::MAX, "184467440737.09551615"),
        ] {
            let mut b = Buf([0; 32], 0);
            write!(b, "{}", BtcAmount(v)).unwrap();
            assert_eq!(&b.0[..b.1], want.as_bytes());
        }
    }

    #[test]
    fn unmarshal_text_decimal() {
        let cases = [
            ("1.5", 150_000_000u64),
            ("0.00000001", 1),
            ("21000000.00000000", 2_100_000_000_000_000),
            ("0.1", 10_000_000),
            ("100", 10_000_000_000),
        ];
        for (input, want) in cases {
            assert_eq!(
                BtcAmount::from_text(input).unwrap().0,
                want,
                "input {input}"
            );
        }
    }

    #[test]
    fn unmarshal_text_hex() {
        assert_eq!(BtcAmount::from_text("0x5f5e100").unwrap().0, 100_000_000);
    }

    #[test]
    fn unmarshal_text_integer() {
        assert_eq!(BtcAmount::from_text("50").unwrap().0, 5_000_000_000);
    }

    #[test]
    fn too_many_decimals() {
        assert!(BtcAmount::from_text("1.123456789").is_err());
    }

    #[test]
    fn overflow_is_rejected() {
        // integer path: v * 1e8 wraps u64
        assert!(BtcAmount::from_text("1000000000000").is_err());
        // decimal-scaling path: v *= 10 wraps u64
        assert!(BtcAmount::from_text("1844674407370955161.5").is_err());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_roundtrip() {
        let a = BtcAmount(150_000_000);
        let j = serde_json::to_string(&a).unwrap();
        assert_eq!(j, "1.50000000");
        let b: BtcAmount = serde_json::from_str(&j).unwrap();
        assert_eq!(a, b);
        for amount in [0, 1, 10_000_000_000_000_001, u64::MAX - 1, u64::MAX] {
            let json = serde_json::to_string(&BtcAmount(amount)).unwrap();
            let back: BtcAmount = serde_json::from_slice(json.as_bytes()).unwrap();
            assert_eq!(back.0, amount);
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_numbers_are_exact() {
        for (text, sats) in [
            ("100000000.00000001", 10_000_000_000_000_001),
            ("1e-8", 1),
            ("10.00e-9", 1),
            ("1.5E+2", 15_000_000_000),
            ("0.000000010", 1),
            ("18446744073709551615000e-11", u64::MAX),
            ("0e999", 0),
        ] {
            assert_eq!(serde_json::from_str::<BtcAmount>(text).unwrap().0, sats);
        }
        for text in [
            "1.00000000000000001",
            "184467440737.09551616",
            "1e-9",
            "1e-99999",
            "1e99999",
            "-1",
            "true",
            "{}",
            "[]",
        ] {
            assert!(serde_json::from_str::<BtcAmount>(text).is_err(), "{text}");
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_from_value() {
        use serde_json::json;
        for (value, sats) in [
            (json!(null), 0),
            (json!(1), 100_000_000),
            (json!(0.125), 12_500_000),
            (json!("184467440737.09551615"), u64::MAX),
        ] {
            assert_eq!(serde_json::from_value::<BtcAmount>(value).unwrap().0, sats);
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_from_quoted_and_null() {
        let b: BtcAmount = serde_json::from_str("\"1.5\"").unwrap();
        assert_eq!(b.0, 150_000_000);
        let hex: BtcAmount = serde_json::from_str(r#""0x\u0031f""#).unwrap();
        assert_eq!(hex.0, 31);
        let n: BtcAmount = serde_json::from_str("null").unwrap();
        assert_eq!(n.0, 0);
    }
}
