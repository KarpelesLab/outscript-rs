//! Fixed-width 256-bit integers for the EVM: [`U256`] (unsigned) and
//! [`I256`] (two's complement), as `EvmTx` amounts, gas prices and
//! signature values and as ABI `uint256`/`int256` words.
//!
//! Both are plain `Copy` values of 32 bytes: no heap, no `alloc`. They are
//! built on purecrypto's fixed-width `bignum::Uint<4>`, the crate's single
//! big-number implementation, but the purecrypto type is not part of this
//! API, so outscript's semver does not follow purecrypto's.
//!
//! None of the arithmetic done with these types is secret: they carry
//! amounts, gas, chain ids and public signature values. Secret arithmetic
//! (keys, nonces) stays inside purecrypto's constant-time curve code. So the
//! comparisons, formatting and parsing here are ordinary, variable-time code.
//!
//! The module comes with the `evm` feature.

use core::cmp::Ordering;
use core::fmt;
use core::str::FromStr;

use purecrypto::bignum::Uint;

pub use crate::Error;

/// An unsigned 256-bit integer.
///
/// ```
/// use outscript::U256;
///
/// let wei: U256 = "1000000000000000000".parse().unwrap();
/// assert_eq!(wei, U256::from(10u64.pow(18)));
/// assert_eq!(format!("{wei:#x}"), "0xde0b6b3a7640000");
/// assert_eq!(U256::MAX.checked_add(U256::ONE), None);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct U256(Uint<4>);

/// The largest power of ten that fits a `u64`, for decimal formatting.
const TEN_19: u64 = 10_000_000_000_000_000_000;

impl U256 {
    /// Zero.
    pub const ZERO: U256 = U256(Uint::ZERO);
    /// One.
    pub const ONE: U256 = U256(Uint::ONE);
    /// 2^256 - 1.
    pub const MAX: U256 = U256(Uint::from_be_bytes(&[0xff; 32]));

    /// `v` as a `U256`.
    pub const fn from_u64(v: u64) -> U256 {
        U256(Uint::from_u64(v))
    }

    /// `v` as a `U256`.
    pub const fn from_u128(v: u128) -> U256 {
        U256(Uint::from_be_bytes(&v.to_be_bytes()))
    }

    /// Reads a big-endian integer of at most 32 bytes (shorter input is
    /// zero-extended on the left). Longer input is an [`Error::TooLarge`],
    /// even when its extra leading bytes are zero.
    pub fn from_be_bytes(bytes: &[u8]) -> Result<U256, Error> {
        if bytes.len() > 32 {
            return Err(Error::TooLarge);
        }
        Ok(U256(Uint::from_be_bytes(bytes)))
    }

    /// The 32-byte big-endian encoding.
    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.0.write_be_bytes(&mut out);
        out
    }

    /// The number of bytes of the minimal big-endian encoding: 0 for zero,
    /// otherwise the encoding without leading zero bytes, as RLP wants it,
    /// is `&v.to_be_bytes()[32 - v.byte_len()..]`.
    pub fn byte_len(&self) -> usize {
        self.bits().div_ceil(8) as usize
    }

    /// The number of significant bits: 0 for zero, 256 for [`U256::MAX`].
    pub fn bits(&self) -> u32 {
        // at most 256
        self.0.bit_len() as u32
    }

    /// Whether the value is zero.
    pub fn is_zero(&self) -> bool {
        *self == U256::ZERO
    }

    /// `self + rhs`, or `None` on overflow.
    pub fn checked_add(self, rhs: U256) -> Option<U256> {
        let (sum, carry) = self.0.adc(&rhs.0, 0);
        (carry == 0).then_some(U256(sum))
    }

    /// `self - rhs`, or `None` if `rhs` is larger.
    pub fn checked_sub(self, rhs: U256) -> Option<U256> {
        let (diff, borrow) = self.0.sbb(&rhs.0, 0);
        (borrow == 0).then_some(U256(diff))
    }

    /// `self * rhs`, or `None` on overflow.
    pub fn checked_mul(self, rhs: U256) -> Option<U256> {
        let (lo, hi) = self.0.mul_wide(&rhs.0);
        bool::from(hi.is_zero()).then_some(U256(lo))
    }

    /// `self + rhs` modulo 2^256.
    pub fn wrapping_add(self, rhs: U256) -> U256 {
        U256(self.0.wrapping_add(&rhs.0))
    }

    /// `self - rhs` modulo 2^256.
    pub fn wrapping_sub(self, rhs: U256) -> U256 {
        U256(self.0.wrapping_sub(&rhs.0))
    }

    /// The quotient and remainder of `self / rhs`, or `None` when `rhs` is
    /// zero.
    pub fn checked_div_rem(self, rhs: U256) -> Option<(U256, U256)> {
        if rhs.is_zero() {
            return None;
        }
        let (q, r) = self.0.divrem(&rhs.0);
        Some((U256(q), U256(r)))
    }

    /// The value as a `u64`, or `None` if it does not fit.
    pub fn to_u64(&self) -> Option<u64> {
        let b = self.to_be_bytes();
        let (high, low) = b.split_at(24);
        high.iter()
            .all(|&x| x == 0)
            .then(|| u64::from_be_bytes(low.try_into().unwrap()))
    }

    /// The value as a `u128`, or `None` if it does not fit.
    pub fn to_u128(&self) -> Option<u128> {
        let b = self.to_be_bytes();
        let (high, low) = b.split_at(16);
        high.iter()
            .all(|&x| x == 0)
            .then(|| u128::from_be_bytes(low.try_into().unwrap()))
    }

    /// Parses hexadecimal digits (either case), with or without a `0x`
    /// prefix: `"0x1f"`, `"1f"`. Leading zeros are allowed. An empty number
    /// or another character is an [`Error::InvalidData`], and a value of
    /// 2^256 or more an [`Error::Overflow`].
    pub fn from_hex_str(s: &str) -> Result<U256, Error> {
        let digits = s.strip_prefix("0x").unwrap_or(s).as_bytes();
        if digits.is_empty() {
            return Err(Error::InvalidData);
        }
        let mut out = [0u8; 32];
        let mut nibbles = 0usize;
        for &c in digits.iter().rev() {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(Error::InvalidData),
            };
            if nibbles >= 64 {
                if d != 0 {
                    return Err(Error::Overflow);
                }
                continue;
            }
            out[31 - nibbles / 2] |= d << (4 * (nibbles % 2));
            nibbles += 1;
        }
        Ok(U256(Uint::from_be_bytes(&out)))
    }

    /// Parses a decimal number, or a hexadecimal one after a `0x` prefix
    /// (see [`U256::from_hex_str`]): the two forms of a JSON-RPC quantity.
    pub fn from_dec_or_hex_str(s: &str) -> Result<U256, Error> {
        if s.starts_with("0x") {
            U256::from_hex_str(s)
        } else {
            s.parse()
        }
    }

    /// Writes the decimal digits into the end of `buf` and returns them.
    fn decimal_digits<'a>(&self, buf: &'a mut [u8; 78]) -> &'a str {
        let mut pos = buf.len();
        let mut v = *self;
        let chunk = U256::from_u64(TEN_19);
        loop {
            let (q, r) = v.checked_div_rem(chunk).unwrap();
            let mut r = r.to_u64().unwrap();
            let last = q.is_zero();
            // 19 digits per chunk, without the leading zeros of the last one
            for _ in 0..19 {
                pos -= 1;
                buf[pos] = b'0' + (r % 10) as u8;
                r /= 10;
                if last && r == 0 {
                    break;
                }
            }
            if last {
                break;
            }
            v = q;
        }
        // ASCII digits only
        core::str::from_utf8(&buf[pos..]).unwrap()
    }

    /// Writes the lowercase hex digits, without leading zeros, into the end
    /// of `buf` and returns them.
    fn hex_digits<'a>(&self, buf: &'a mut [u8; 64]) -> &'a str {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, b) in self.to_be_bytes().iter().enumerate() {
            buf[2 * i] = HEX[usize::from(b >> 4)];
            buf[2 * i + 1] = HEX[usize::from(b & 15)];
        }
        let start = buf.iter().position(|&c| c != b'0').unwrap_or(63);
        core::str::from_utf8(&buf[start..]).unwrap()
    }
}

impl From<u8> for U256 {
    fn from(v: u8) -> U256 {
        U256::from_u64(u64::from(v))
    }
}

impl From<u16> for U256 {
    fn from(v: u16) -> U256 {
        U256::from_u64(u64::from(v))
    }
}

impl From<u32> for U256 {
    fn from(v: u32) -> U256 {
        U256::from_u64(u64::from(v))
    }
}

impl From<u64> for U256 {
    fn from(v: u64) -> U256 {
        U256::from_u64(v)
    }
}

impl From<u128> for U256 {
    fn from(v: u128) -> U256 {
        U256::from_u128(v)
    }
}

impl From<bool> for U256 {
    fn from(v: bool) -> U256 {
        U256::from_u64(u64::from(v))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &U256) -> Ordering {
        // big-endian bytes compare as the numbers do
        self.to_be_bytes().cmp(&other.to_be_bytes())
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &U256) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl core::hash::Hash for U256 {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.to_be_bytes().hash(state);
    }
}

impl core::ops::Not for U256 {
    type Output = U256;

    /// The bitwise complement, `2^256 - 1 - self`.
    fn not(self) -> U256 {
        U256::MAX.wrapping_sub(self)
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "U256({self})")
    }
}

/// Decimal, honouring width, fill and the `+` and `0` flags.
impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 78];
        f.pad_integral(true, "", self.decimal_digits(&mut buf))
    }
}

/// Lowercase hex without leading zeros (`0` for zero); `{:#x}` adds `0x`
/// and `{:064x}` pads to a full word.
impl fmt::LowerHex for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 64];
        f.pad_integral(true, "0x", self.hex_digits(&mut buf))
    }
}

/// Parses a decimal number: ASCII digits, after an optional `+`. Leading
/// zeros are allowed. An empty number or another character is an
/// [`Error::InvalidData`], and a value of 2^256 or more an
/// [`Error::Overflow`]. For hexadecimal, see [`U256::from_hex_str`].
impl FromStr for U256 {
    type Err = Error;

    fn from_str(s: &str) -> Result<U256, Error> {
        let digits = s.strip_prefix('+').unwrap_or(s).as_bytes();
        if digits.is_empty() {
            return Err(Error::InvalidData);
        }
        let ten = U256::from_u64(10);
        let mut v = U256::ZERO;
        for &c in digits {
            if !c.is_ascii_digit() {
                return Err(Error::InvalidData);
            }
            v = v
                .checked_mul(ten)
                .and_then(|v| v.checked_add(U256::from(c - b'0')))
                .ok_or(Error::Overflow)?;
        }
        Ok(v)
    }
}

/// A signed 256-bit integer, in two's complement: from
/// [`I256::MIN`] (-2^255) to [`I256::MAX`] (2^255 - 1), the range of an ABI
/// `int256`.
///
/// ```
/// use outscript::{I256, U256};
///
/// let v: I256 = "-1".parse().unwrap();
/// assert_eq!(v, I256::MINUS_ONE);
/// assert_eq!(v.to_be_bytes(), [0xff; 32]);
/// assert_eq!(I256::MIN.to_string(), "-57896044618658097711785492504343953926634992332820282019728792003956564819968");
/// assert_eq!(U256::try_from(I256::MINUS_ONE).ok(), None);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct I256(U256);

impl I256 {
    /// Zero.
    pub const ZERO: I256 = I256(U256::ZERO);
    /// One.
    pub const ONE: I256 = I256(U256::ONE);
    /// Minus one.
    pub const MINUS_ONE: I256 = I256(U256::MAX);
    /// -2^255.
    pub const MIN: I256 = I256(U256(Uint::from_be_bytes(&[
        0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ])));
    /// 2^255 - 1.
    pub const MAX: I256 = I256(U256(Uint::from_be_bytes(&[
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ])));

    /// `v` as an `I256`.
    pub const fn from_i64(v: i64) -> I256 {
        I256::from_i128(v as i128)
    }

    /// `v` as an `I256`.
    pub const fn from_i128(v: i128) -> I256 {
        let fill = if v < 0 { 0xff } else { 0 };
        let mut b = [fill; 32];
        let low = v.to_be_bytes();
        let mut i = 0;
        while i < 16 {
            b[16 + i] = low[i];
            i += 1;
        }
        I256(U256(Uint::from_be_bytes(&b)))
    }

    /// The value whose two's-complement bits are `bits`: a `bits` of 2^255
    /// or more is negative.
    pub const fn from_bits(bits: U256) -> I256 {
        I256(bits)
    }

    /// The two's-complement bits: `2^256 + self` for a negative value.
    pub const fn to_bits(self) -> U256 {
        self.0
    }

    /// Reads the 32-byte big-endian two's-complement encoding.
    pub fn from_be_bytes(bytes: &[u8; 32]) -> I256 {
        I256(U256(Uint::from_be_bytes(bytes)))
    }

    /// The 32-byte big-endian two's-complement encoding.
    pub fn to_be_bytes(&self) -> [u8; 32] {
        self.0.to_be_bytes()
    }

    /// Whether the value is below zero.
    pub fn is_negative(&self) -> bool {
        self.0.bits() == 256
    }

    /// The absolute value, as a `U256` (`I256::MIN`'s, 2^255, does not fit
    /// an `I256`).
    pub fn unsigned_abs(&self) -> U256 {
        if self.is_negative() {
            U256::ZERO.wrapping_sub(self.0)
        } else {
            self.0
        }
    }

    /// `-self`, or `None` for [`I256::MIN`].
    pub fn checked_neg(self) -> Option<I256> {
        (self != I256::MIN).then(|| I256(U256::ZERO.wrapping_sub(self.0)))
    }

    /// The value as an `i64`, or `None` if it does not fit.
    pub fn to_i64(&self) -> Option<i64> {
        self.to_i128().and_then(|v| i64::try_from(v).ok())
    }

    /// The value as an `i128`, or `None` if it does not fit.
    pub fn to_i128(&self) -> Option<i128> {
        let b = self.0.to_be_bytes();
        let (high, low) = b.split_at(16);
        let v = i128::from_be_bytes(low.try_into().unwrap());
        // the high half must be the sign extension of the low half
        let fill = if v < 0 { 0xff } else { 0 };
        high.iter().all(|&x| x == fill).then_some(v)
    }
}

macro_rules! i256_from {
    ($($t:ty),*) => {$(
        impl From<$t> for I256 {
            fn from(v: $t) -> I256 {
                I256::from_i128(i128::from(v))
            }
        }
    )*};
}
i256_from!(i8, i16, i32, i64, i128);

macro_rules! i256_from_unsigned {
    ($($t:ty),*) => {$(
        impl From<$t> for I256 {
            fn from(v: $t) -> I256 {
                I256(U256::from(v))
            }
        }
    )*};
}
i256_from_unsigned!(u8, u16, u32, u64);

/// A `U256` of at most [`I256::MAX`]; [`Error::Overflow`] otherwise.
impl TryFrom<U256> for I256 {
    type Error = Error;

    fn try_from(v: U256) -> Result<I256, Error> {
        if v.bits() == 256 {
            return Err(Error::Overflow);
        }
        Ok(I256(v))
    }
}

/// A non-negative `I256`; [`Error::Overflow`] for a negative one.
impl TryFrom<I256> for U256 {
    type Error = Error;

    fn try_from(v: I256) -> Result<U256, Error> {
        if v.is_negative() {
            return Err(Error::Overflow);
        }
        Ok(v.0)
    }
}

impl Ord for I256 {
    fn cmp(&self, other: &I256) -> Ordering {
        // flipping the sign bit maps two's complement onto unsigned order
        let flip = |v: &I256| {
            let mut b = v.to_be_bytes();
            b[0] ^= 0x80;
            b
        };
        flip(self).cmp(&flip(other))
    }
}

impl PartialOrd for I256 {
    fn partial_cmp(&self, other: &I256) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for I256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "I256({self})")
    }
}

/// Decimal with a leading `-` for a negative value, honouring width, fill
/// and the `+` and `0` flags.
impl fmt::Display for I256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 78];
        let abs = self.unsigned_abs();
        f.pad_integral(!self.is_negative(), "", abs.decimal_digits(&mut buf))
    }
}

/// Parses a decimal number with an optional `+` or `-` sign; errors as for
/// [`U256`]'s `FromStr`, with [`Error::Overflow`] outside
/// [`I256::MIN`]..=[`I256::MAX`].
impl FromStr for I256 {
    type Err = Error;

    fn from_str(s: &str) -> Result<I256, Error> {
        match s.strip_prefix('-') {
            Some(digits) => {
                if digits.starts_with('+') {
                    return Err(Error::InvalidData);
                }
                let abs: U256 = digits.parse()?;
                if abs > I256::MIN.0 {
                    return Err(Error::Overflow);
                }
                Ok(I256(U256::ZERO.wrapping_sub(abs)))
            }
            None => I256::try_from(s.parse::<U256>()?),
        }
    }
}

/// The JSON form of a `U256` is a JSON-RPC quantity: a `"0x"` hex string
/// without leading zeros (`"0x0"` for zero), as the JSON of `EvmTx` writes
/// its amounts.
#[cfg(feature = "serde")]
impl serde::Serialize for U256 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{self:#x}"))
    }
}

/// Reads a `"0x"` hex string, a decimal string or a non-negative JSON
/// integer.
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for U256 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<U256, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = U256;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 256-bit unsigned integer, as a 0x hex or decimal string")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<U256, E> {
                Ok(U256::from(v))
            }

            fn visit_u128<E: serde::de::Error>(self, v: u128) -> Result<U256, E> {
                Ok(U256::from(v))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<U256, E> {
                U256::from_dec_or_hex_str(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pow2(n: u32) -> U256 {
        let mut b = [0u8; 32];
        b[31 - (n / 8) as usize] = 1 << (n % 8);
        U256::from_be_bytes(&b).unwrap()
    }

    #[test]
    fn constants() {
        assert_eq!(U256::ZERO.to_be_bytes(), [0; 32]);
        assert_eq!(U256::ONE, U256::from(1u8));
        assert_eq!(U256::MAX.to_be_bytes(), [0xff; 32]);
        assert_eq!(U256::default(), U256::ZERO);
        assert_eq!(I256::MIN.to_bits(), pow2(255));
        assert_eq!(I256::MAX.to_bits(), pow2(255).wrapping_sub(U256::ONE));
        assert_eq!(I256::MINUS_ONE.to_bits(), U256::MAX);
        assert_eq!(I256::default(), I256::ZERO);
    }

    #[test]
    fn bytes_round_trip() {
        for v in [U256::ZERO, U256::ONE, U256::MAX, pow2(255), pow2(64)] {
            assert_eq!(U256::from_be_bytes(&v.to_be_bytes()).unwrap(), v);
        }
        assert_eq!(U256::from_be_bytes(&[]).unwrap(), U256::ZERO);
        assert_eq!(U256::from_be_bytes(&[1, 0]).unwrap(), U256::from(256u32));
        assert_eq!(U256::from_be_bytes(&[0; 33]), Err(Error::TooLarge));
        assert_eq!(U256::from_be_bytes(&[1; 33]), Err(Error::TooLarge));

        assert_eq!(U256::ZERO.byte_len(), 0);
        assert_eq!(U256::ONE.byte_len(), 1);
        assert_eq!(U256::from(255u8).byte_len(), 1);
        assert_eq!(U256::from(256u16).byte_len(), 2);
        assert_eq!(U256::MAX.byte_len(), 32);
        assert_eq!(U256::ZERO.bits(), 0);
        assert_eq!(pow2(200).bits(), 201);
        assert_eq!(U256::MAX.bits(), 256);
    }

    #[test]
    fn arithmetic_and_overflow() {
        assert_eq!(U256::MAX.checked_add(U256::ONE), None);
        assert_eq!(U256::MAX.checked_add(U256::ZERO), Some(U256::MAX));
        assert_eq!(
            U256::MAX.checked_sub(U256::MAX.wrapping_sub(U256::ONE)),
            Some(U256::ONE)
        );
        assert_eq!(U256::ZERO.checked_sub(U256::ONE), None);
        assert_eq!(U256::ZERO.wrapping_sub(U256::ONE), U256::MAX);
        assert_eq!(U256::MAX.wrapping_add(U256::ONE), U256::ZERO);
        assert_eq!(pow2(128).checked_mul(pow2(127)), Some(pow2(255)));
        assert_eq!(pow2(128).checked_mul(pow2(128)), None);
        assert_eq!(U256::MAX.checked_mul(U256::ONE), Some(U256::MAX));
        assert_eq!(U256::MAX.checked_mul(U256::from(2u8)), None);
        assert_eq!(
            U256::from(17u8).checked_div_rem(U256::from(5u8)),
            Some((U256::from(3u8), U256::from(2u8)))
        );
        assert_eq!(U256::ONE.checked_div_rem(U256::ZERO), None);
        assert_eq!(!U256::ZERO, U256::MAX);
        assert_eq!(!pow2(255), I256::MAX.to_bits());
    }

    #[test]
    fn primitive_conversions() {
        assert_eq!(U256::from(u64::MAX).to_u64(), Some(u64::MAX));
        assert_eq!(pow2(64).to_u64(), None);
        assert_eq!(pow2(64).to_u128(), Some(1u128 << 64));
        assert_eq!(U256::from(u128::MAX).to_u128(), Some(u128::MAX));
        assert_eq!(pow2(128).to_u128(), None);
        assert_eq!(U256::MAX.to_u64(), None);
        assert_eq!(U256::from(true), U256::ONE);
    }

    #[test]
    fn ordering() {
        let mut v = vec![U256::MAX, pow2(64), U256::ZERO, U256::from(u64::MAX)];
        v.sort();
        assert_eq!(v, [U256::ZERO, U256::from(u64::MAX), pow2(64), U256::MAX]);
        let mut v = vec![
            I256::MAX,
            I256::ONE,
            I256::MINUS_ONE,
            I256::MIN,
            I256::ZERO,
            I256::from(-300i64),
        ];
        v.sort();
        assert_eq!(
            v,
            [
                I256::MIN,
                I256::from(-300i64),
                I256::MINUS_ONE,
                I256::ZERO,
                I256::ONE,
                I256::MAX
            ]
        );
    }

    #[test]
    fn decimal() {
        const MAX: &str =
            "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(U256::MAX.to_string(), MAX);
        assert_eq!(MAX.parse::<U256>().unwrap(), U256::MAX);
        assert_eq!(U256::ZERO.to_string(), "0");
        assert_eq!(
            U256::from(10_000_000_000_000_000_000u64).to_string(),
            "10000000000000000000"
        );
        assert_eq!(pow2(64).to_string(), "18446744073709551616");
        assert_eq!(U256::from(u128::MAX).to_string(), u128::MAX.to_string());
        assert_eq!(format!("{:>5}", U256::from(42u8)), "   42");
        assert_eq!(format!("{:05}", U256::from(42u8)), "00042");
        // edge cases
        assert_eq!("0".parse::<U256>().unwrap(), U256::ZERO);
        assert_eq!("000123".parse::<U256>().unwrap(), U256::from(123u8));
        assert_eq!("+7".parse::<U256>().unwrap(), U256::from(7u8));
        assert_eq!(format!("0000{MAX}").parse::<U256>().unwrap(), U256::MAX);
        // MAX + 1
        assert_eq!(
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
                .parse::<U256>(),
            Err(Error::Overflow)
        );
        assert_eq!(format!("{MAX}0").parse::<U256>(), Err(Error::Overflow));
        for bad in ["", "+", "-1", "1a", " 1", "0x10", "1_000"] {
            assert_eq!(bad.parse::<U256>(), Err(Error::InvalidData), "{bad:?}");
        }
    }

    #[test]
    fn hex() {
        assert_eq!(format!("{:x}", U256::ZERO), "0");
        assert_eq!(format!("{:#x}", U256::ZERO), "0x0");
        assert_eq!(format!("{:x}", U256::from(0xabcu32)), "abc");
        assert_eq!(
            format!("{:#x}", pow2(255)),
            format!("0x8{}", "0".repeat(63))
        );
        assert_eq!(format!("{:x}", U256::MAX), "f".repeat(64));
        assert_eq!(
            format!("{:064x}", U256::ONE),
            format!("{}1", "0".repeat(63))
        );

        assert_eq!(U256::from_hex_str("0x0").unwrap(), U256::ZERO);
        assert_eq!(U256::from_hex_str("0").unwrap(), U256::ZERO);
        assert_eq!(U256::from_hex_str("0xABcd").unwrap(), U256::from(0xabcdu32));
        assert_eq!(U256::from_hex_str("0x123").unwrap(), U256::from(0x123u32));
        assert_eq!(U256::from_hex_str(&"f".repeat(64)).unwrap(), U256::MAX);
        assert_eq!(
            U256::from_hex_str(&format!("0x0000{}", "f".repeat(64))).unwrap(),
            U256::MAX
        );
        assert_eq!(
            U256::from_hex_str(&format!("0x1{}", "0".repeat(64))),
            Err(Error::Overflow)
        );
        for bad in ["", "0x", "0xg", "0x 1", "-0x1", "0x-1", "0X1"] {
            assert_eq!(U256::from_hex_str(bad), Err(Error::InvalidData), "{bad:?}");
        }

        assert_eq!(U256::from_dec_or_hex_str("0x10").unwrap(), U256::from(16u8));
        assert_eq!(U256::from_dec_or_hex_str("10").unwrap(), U256::from(10u8));
        assert_eq!(U256::from_dec_or_hex_str("0x"), Err(Error::InvalidData));
        assert_eq!(U256::from_dec_or_hex_str("ff"), Err(Error::InvalidData));
    }

    #[test]
    fn signed() {
        assert_eq!(I256::from(-1i8), I256::MINUS_ONE);
        assert_eq!(I256::MINUS_ONE.to_be_bytes(), [0xff; 32]);
        assert!(I256::MINUS_ONE.is_negative());
        assert!(I256::MIN.is_negative());
        assert!(!I256::MAX.is_negative());
        assert!(!I256::ZERO.is_negative());
        let mut min = [0u8; 32];
        min[0] = 0x80;
        assert_eq!(I256::MIN.to_be_bytes(), min);
        assert_eq!(I256::from_be_bytes(&min), I256::MIN);

        assert_eq!(I256::MINUS_ONE.unsigned_abs(), U256::ONE);
        assert_eq!(I256::MIN.unsigned_abs(), pow2(255));
        assert_eq!(I256::MIN.checked_neg(), None);
        assert_eq!(
            I256::MAX.checked_neg().unwrap().checked_neg(),
            Some(I256::MAX)
        );
        assert_eq!(I256::MINUS_ONE.checked_neg(), Some(I256::ONE));

        assert_eq!(I256::from(i64::MIN).to_i64(), Some(i64::MIN));
        assert_eq!(I256::from(i128::MIN).to_i128(), Some(i128::MIN));
        assert_eq!(I256::from(i128::MIN).to_i64(), None);
        assert_eq!(I256::MIN.to_i128(), None);
        assert_eq!(I256::from(u64::MAX).to_i128(), Some(i128::from(u64::MAX)));
        assert_eq!(I256::from(-5i32).to_i64(), Some(-5));

        assert_eq!(I256::try_from(pow2(255)), Err(Error::Overflow));
        assert_eq!(
            I256::try_from(pow2(255).wrapping_sub(U256::ONE)).unwrap(),
            I256::MAX
        );
        assert_eq!(U256::try_from(I256::MINUS_ONE), Err(Error::Overflow));
        assert_eq!(U256::try_from(I256::MAX).unwrap(), I256::MAX.to_bits());
    }

    #[test]
    fn signed_decimal() {
        const MIN: &str =
            "-57896044618658097711785492504343953926634992332820282019728792003956564819968";
        const MAX: &str =
            "57896044618658097711785492504343953926634992332820282019728792003956564819967";
        assert_eq!(I256::MIN.to_string(), MIN);
        assert_eq!(I256::MAX.to_string(), MAX);
        assert_eq!(I256::MINUS_ONE.to_string(), "-1");
        assert_eq!(I256::ZERO.to_string(), "0");
        assert_eq!(format!("{:+}", I256::ONE), "+1");
        assert_eq!(format!("{:05}", I256::from(-42i8)), "-0042");
        assert_eq!(MIN.parse::<I256>().unwrap(), I256::MIN);
        assert_eq!(MAX.parse::<I256>().unwrap(), I256::MAX);
        assert_eq!("-1".parse::<I256>().unwrap(), I256::MINUS_ONE);
        assert_eq!("-0".parse::<I256>().unwrap(), I256::ZERO);
        assert_eq!("+5".parse::<I256>().unwrap(), I256::from(5u8));
        // one past each end
        assert_eq!(
            "-57896044618658097711785492504343953926634992332820282019728792003956564819969"
                .parse::<I256>(),
            Err(Error::Overflow)
        );
        assert_eq!(
            "57896044618658097711785492504343953926634992332820282019728792003956564819968"
                .parse::<I256>(),
            Err(Error::Overflow)
        );
        for bad in ["", "-", "--1", "-+1", "+-1", "1-"] {
            assert_eq!(bad.parse::<I256>(), Err(Error::InvalidData), "{bad:?}");
        }
    }

    #[test]
    fn hashes_agree_with_eq() {
        use core::hash::{Hash, Hasher};
        use std::collections::hash_map::DefaultHasher;
        let h = |v: U256| {
            let mut s = DefaultHasher::new();
            v.hash(&mut s);
            s.finish()
        };
        assert_eq!(h(U256::from(5u8)), h("5".parse().unwrap()));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json() {
        let v = U256::from(0x1234u32);
        assert_eq!(serde_json::to_string(&v).unwrap(), "\"0x1234\"");
        assert_eq!(serde_json::to_string(&U256::ZERO).unwrap(), "\"0x0\"");
        assert_eq!(
            serde_json::to_string(&U256::MAX).unwrap(),
            format!("\"0x{}\"", "f".repeat(64))
        );
        for s in ["\"0x1234\"", "\"4660\"", "4660"] {
            assert_eq!(serde_json::from_str::<U256>(s).unwrap(), v, "{s}");
        }
        assert_eq!(
            serde_json::from_str::<U256>(&serde_json::to_string(&U256::MAX).unwrap()).unwrap(),
            U256::MAX
        );
        assert!(serde_json::from_str::<U256>("\"-1\"").is_err());
        assert!(serde_json::from_str::<U256>("-1").is_err());
        assert!(serde_json::from_str::<U256>("\"0x\"").is_err());
    }
}
