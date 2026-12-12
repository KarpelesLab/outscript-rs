//! Script numbers of the Bitcoin Cash VM: arbitrary-precision signed
//! integers (CHIP-2024-07-BigInt), as Bitcoin Cash Node's `ScriptBigInt`
//! and `CScriptNum` hold them.
//!
//! A number is a sign and a little-endian magnitude of 64-bit limbs. Encoded
//! on the stack it is little-endian sign and magnitude, the sign in the top
//! bit of the last byte. The VM limits numbers to a bit length (63 bits
//! before the May 2025 upgrade, 79 999 after it), checked by the callers with
//! [`Num::fits`].

use core::cmp::Ordering;

use crate::prelude::*;

use super::bch::BchScriptError;

/// A signed integer of any size.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Num {
    neg: bool,
    /// Little-endian limbs, without high zero limbs (empty for zero, which is
    /// never negative).
    mag: Vec<u64>,
}

/// The number-range error for a number of at most `max_size` bytes
/// (`throwIfInvalidScriptNumEncoding`).
fn range_error(max_size: usize) -> BchScriptError {
    match max_size {
        0..=7 => BchScriptError::InvalidNumberRange32Bit,
        8 => BchScriptError::InvalidNumberRange64Bit,
        _ => BchScriptError::InvalidNumberRangeBigInt,
    }
}

/// Reports whether `v` is a minimal number encoding of at most `max_size`
/// bytes (`ScriptNumEncoding::IsMinimallyEncoded`).
pub(crate) fn is_minimally_encoded(v: &[u8], max_size: usize) -> bool {
    if v.len() > max_size {
        return false;
    }
    match v {
        [] => true,
        [.., last] if last & 0x7f != 0 => true,
        // the byte below needs the sign bit to itself
        [.., below, _] => below & 0x80 != 0,
        _ => false,
    }
}

/// Rewrites `v` as the minimal encoding of the same number
/// (`ScriptNumEncoding::MinimallyEncode`).
pub(crate) fn minimally_encode(v: &mut Vec<u8>) {
    let Some(&last) = v.last() else {
        return;
    };
    if last & 0x7f != 0 {
        return;
    }
    let sign = last & 0x80;
    // drop the zero bytes below the sign byte
    let mut n = v.len() - 1;
    while n > 0 && v[n - 1] == 0 {
        n -= 1;
    }
    if n == 0 {
        v.clear();
    } else if v[n - 1] & 0x80 != 0 {
        // the sign needs a byte of its own
        v[n] = sign;
        v.truncate(n + 1);
    } else {
        v[n - 1] |= sign;
        v.truncate(n);
    }
}

fn trim(mag: &mut Vec<u64>) {
    while mag.last() == Some(&0) {
        mag.pop();
    }
}

fn mag_cmp(a: &[u64], b: &[u64]) -> Ordering {
    a.len()
        .cmp(&b.len())
        .then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

fn mag_add(a: &[u64], b: &[u64]) -> Vec<u64> {
    let (a, b) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry = false;
    for (i, &x) in a.iter().enumerate() {
        let (s, c1) = x.overflowing_add(b.get(i).copied().unwrap_or(0));
        let (s, c2) = s.overflowing_add(carry as u64);
        out.push(s);
        carry = c1 || c2;
    }
    if carry {
        out.push(1);
    }
    out
}

/// `a - b` for `a >= b`.
fn mag_sub(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = false;
    for (i, &x) in a.iter().enumerate() {
        let (d, b1) = x.overflowing_sub(b.get(i).copied().unwrap_or(0));
        let (d, b2) = d.overflowing_sub(borrow as u64);
        out.push(d);
        borrow = b1 || b2;
    }
    debug_assert!(!borrow);
    trim(&mut out);
    out
}

fn mag_mul(a: &[u64], b: &[u64]) -> Vec<u64> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u64; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u128;
        for (j, &y) in b.iter().enumerate() {
            let t = x as u128 * y as u128 + out[i + j] as u128 + carry;
            out[i + j] = t as u64;
            carry = t >> 64;
        }
        out[i + b.len()] = carry as u64;
    }
    trim(&mut out);
    out
}

/// Divides by one limb, returning the quotient and the remainder.
fn mag_divrem_small(a: &[u64], d: u64) -> (Vec<u64>, u64) {
    let mut q = vec![0u64; a.len()];
    let mut r = 0u128;
    for i in (0..a.len()).rev() {
        let cur = (r << 64) | a[i] as u128;
        q[i] = (cur / d as u128) as u64;
        r = cur % d as u128;
    }
    trim(&mut q);
    (q, r as u64)
}

/// Long division of magnitudes (Knuth's algorithm D), `b` not zero.
fn mag_divrem(a: &[u64], b: &[u64]) -> (Vec<u64>, Vec<u64>) {
    if mag_cmp(a, b) == Ordering::Less {
        return (Vec::new(), a.to_vec());
    }
    if b.len() == 1 {
        let (q, r) = mag_divrem_small(a, b[0]);
        let mut r = vec![r];
        trim(&mut r);
        return (q, r);
    }
    // normalize so the divisor's top limb has its high bit set
    let shift = b[b.len() - 1].leading_zeros();
    let v = shl_limbs(b, shift);
    let mut u = shl_limbs(a, shift);
    u.resize(a.len() + 1, 0);
    let n = v.len();
    let m = a.len() - n;
    let mut q = vec![0u64; m + 1];
    let vtop = v[n - 1] as u128;
    let vnext = v[n - 2] as u128;
    for j in (0..=m).rev() {
        let num = ((u[j + n] as u128) << 64) | u[j + n - 1] as u128;
        let mut qhat = num / vtop;
        let mut rhat = num % vtop;
        while qhat >> 64 != 0 || qhat * vnext > ((rhat << 64) | u[j + n - 2] as u128) {
            qhat -= 1;
            rhat += vtop;
            if rhat >> 64 != 0 {
                break;
            }
        }
        // u[j..=j+n] -= qhat * v
        let mut borrow = 0i128;
        let mut carry = 0u128;
        for i in 0..n {
            let p = qhat * v[i] as u128 + carry;
            carry = p >> 64;
            let t = u[i + j] as i128 - (p as u64) as i128 + borrow;
            u[i + j] = t as u64;
            borrow = t >> 64;
        }
        let t = u[j + n] as i128 - carry as i128 + borrow;
        u[j + n] = t as u64;
        if t < 0 {
            // qhat was one too large: add the divisor back
            qhat -= 1;
            let mut c = 0u128;
            for i in 0..n {
                let s = u[i + j] as u128 + v[i] as u128 + c;
                u[i + j] = s as u64;
                c = s >> 64;
            }
            u[j + n] = u[j + n].wrapping_add(c as u64);
        }
        q[j] = qhat as u64;
    }
    trim(&mut q);
    u.truncate(n);
    let mut r = shr_limbs(&u, shift);
    trim(&mut r);
    (q, r)
}

/// Shifts left by less than 64 bits, keeping the carried-out limb.
fn shl_limbs(a: &[u64], shift: u32) -> Vec<u64> {
    if shift == 0 {
        return a.to_vec();
    }
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry = 0;
    for &x in a {
        out.push((x << shift) | carry);
        carry = x >> (64 - shift);
    }
    if carry != 0 {
        out.push(carry);
    }
    out
}

/// Shifts right by less than 64 bits.
fn shr_limbs(a: &[u64], shift: u32) -> Vec<u64> {
    if shift == 0 {
        return a.to_vec();
    }
    let mut out = vec![0u64; a.len()];
    for i in 0..a.len() {
        let hi = a.get(i + 1).map_or(0, |&h| h << (64 - shift));
        out[i] = (a[i] >> shift) | hi;
    }
    out
}

impl Num {
    /// Zero.
    pub(crate) fn zero() -> Num {
        Num::default()
    }

    /// The number `v`.
    pub(crate) fn from_i64(v: i64) -> Num {
        let mut n = Num {
            neg: v < 0,
            mag: vec![v.unsigned_abs()],
        };
        n.normalize();
        n
    }

    fn normalize(&mut self) {
        trim(&mut self.mag);
        if self.mag.is_empty() {
            self.neg = false;
        }
    }

    /// Decodes a stack element as a number of at most `max_size` bytes,
    /// minimally encoded if `require_minimal`.
    pub(crate) fn decode(
        v: &[u8],
        require_minimal: bool,
        max_size: usize,
    ) -> Result<Num, BchScriptError> {
        if v.len() > max_size {
            return Err(range_error(max_size));
        }
        if require_minimal && !is_minimally_encoded(v, max_size) {
            return Err(BchScriptError::MinimalNum);
        }
        let Some(&last) = v.last() else {
            return Ok(Num::zero());
        };
        let mut mag = vec![0u64; v.len().div_ceil(8)];
        for (i, &b) in v.iter().enumerate() {
            let b = if i == v.len() - 1 { b & 0x7f } else { b };
            mag[i / 8] |= (b as u64) << (8 * (i % 8));
        }
        let mut n = Num {
            neg: last & 0x80 != 0,
            mag,
        };
        n.normalize();
        Ok(n)
    }

    /// The minimal stack encoding.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out: Vec<u8> = self.mag.iter().flat_map(|l| l.to_le_bytes()).collect();
        while out.last() == Some(&0) {
            out.pop();
        }
        match out.last_mut() {
            None => {}
            Some(top) if *top & 0x80 != 0 => out.push(if self.neg { 0x80 } else { 0 }),
            Some(top) if self.neg => *top |= 0x80,
            Some(_) => {}
        }
        out
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.mag.is_empty()
    }

    /// The bit length of the absolute value, at least 1 (`absValNumBits`).
    pub(crate) fn abs_bits(&self) -> usize {
        match self.mag.last() {
            None => 1,
            Some(top) => (self.mag.len() - 1) * 64 + (64 - top.leading_zeros() as usize),
        }
    }

    /// Reports whether the absolute value fits in `max_bits` bits.
    pub(crate) fn fits(&self, max_bits: usize) -> bool {
        self.is_zero() || self.abs_bits() <= max_bits
    }

    /// The value, if it fits an `i64`.
    pub(crate) fn to_i64(&self) -> Option<i64> {
        match self.mag.as_slice() {
            [] => Some(0),
            [m] if self.neg => 0i64.checked_sub_unsigned(*m),
            [m] => i64::try_from(*m).ok(),
            _ => None,
        }
    }

    /// The value clamped to the `i32` range (`getint32`).
    pub(crate) fn clamp_i32(&self) -> i32 {
        match self.to_i64() {
            Some(v) => v.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
            None if self.neg => i32::MIN,
            None => i32::MAX,
        }
    }

    pub(crate) fn negate(&mut self) {
        if !self.is_zero() {
            self.neg = !self.neg;
        }
    }

    pub(crate) fn abs(&mut self) {
        self.neg = false;
    }

    fn with_sign(neg: bool, mag: Vec<u64>) -> Num {
        let mut n = Num { neg, mag };
        n.normalize();
        n
    }

    pub(crate) fn add(&self, o: &Num) -> Num {
        if self.neg == o.neg {
            return Num::with_sign(self.neg, mag_add(&self.mag, &o.mag));
        }
        match mag_cmp(&self.mag, &o.mag) {
            Ordering::Less => Num::with_sign(o.neg, mag_sub(&o.mag, &self.mag)),
            _ => Num::with_sign(self.neg, mag_sub(&self.mag, &o.mag)),
        }
    }

    pub(crate) fn sub(&self, o: &Num) -> Num {
        let mut neg = o.clone();
        neg.negate();
        self.add(&neg)
    }

    pub(crate) fn mul(&self, o: &Num) -> Num {
        Num::with_sign(self.neg != o.neg, mag_mul(&self.mag, &o.mag))
    }

    /// Truncated division and its remainder (the remainder has the sign of
    /// the dividend), as C++ and `BigInt` divide. `o` is not zero.
    pub(crate) fn div_rem(&self, o: &Num) -> (Num, Num) {
        let (q, r) = mag_divrem(&self.mag, &o.mag);
        (
            Num::with_sign(self.neg != o.neg, q),
            Num::with_sign(self.neg, r),
        )
    }

    /// `self * 2^bits`.
    pub(crate) fn shl(&self, bits: usize) -> Num {
        let mut mag = vec![0u64; bits / 64];
        mag.extend(shl_limbs(&self.mag, (bits % 64) as u32));
        Num::with_sign(self.neg, mag)
    }

    /// `self / 2^bits`, rounded towards negative infinity.
    pub(crate) fn shr_floor(&self, bits: usize) -> Num {
        if self.is_zero() {
            return Num::zero();
        }
        if bits >= self.abs_bits() {
            return Num::from_i64(if self.neg { -1 } else { 0 });
        }
        let limbs = bits / 64;
        let low = (bits % 64) as u32;
        let shifted = shr_limbs(&self.mag[limbs..], low);
        let mut n = Num::with_sign(self.neg, shifted);
        if self.neg {
            // round away from zero when bits were shifted out
            let lost = self.mag[..limbs].iter().any(|&l| l != 0)
                || (low != 0 && self.mag[limbs] & ((1u64 << low) - 1) != 0);
            if lost {
                n = n.sub(&Num::from_i64(1));
            }
        }
        n
    }
}

impl PartialOrd for Num {
    fn partial_cmp(&self, o: &Num) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for Num {
    fn cmp(&self, o: &Num) -> Ordering {
        match (self.neg, o.neg) {
            (false, true) => Ordering::Greater,
            (true, false) => Ordering::Less,
            (false, false) => mag_cmp(&self.mag, &o.mag),
            (true, true) => mag_cmp(&o.mag, &self.mag),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(v: i64) -> Num {
        Num::from_i64(v)
    }

    #[test]
    fn small_arithmetic_matches_i128() {
        let vals = [
            0i64,
            1,
            -1,
            2,
            -7,
            127,
            128,
            -128,
            255,
            256,
            65535,
            -65536,
            i32::MAX as i64,
            i32::MIN as i64,
            i64::MAX,
            -i64::MAX,
            0x1234_5678_9abc,
        ];
        for &a in &vals {
            for &b in &vals {
                let (x, y) = (a as i128, b as i128);
                let check = |r: Num, want: i128| {
                    let enc = r.encode();
                    let back = Num::decode(&enc, true, 32).unwrap();
                    assert_eq!(back, r);
                    let mut bytes = want.unsigned_abs().to_le_bytes().to_vec();
                    while bytes.last() == Some(&0) {
                        bytes.pop();
                    }
                    let want_num = {
                        let mut v = bytes.clone();
                        if let Some(&t) = v.last()
                            && t & 0x80 != 0
                        {
                            v.push(0);
                        }
                        if want < 0 {
                            *v.last_mut().unwrap() |= 0x80;
                        }
                        v
                    };
                    assert_eq!(enc, want_num, "{a} {b}");
                };
                check(n(a).add(&n(b)), x + y);
                check(n(a).sub(&n(b)), x - y);
                check(n(a).mul(&n(b)), x * y);
                if b != 0 {
                    let (q, r) = n(a).div_rem(&n(b));
                    check(q, x / y);
                    check(r, x % y);
                }
                assert_eq!(n(a).cmp(&n(b)), a.cmp(&b));
            }
        }
    }

    #[test]
    fn wide_division_roundtrips() {
        // (2^200 + 12345) * (2^130 + 99) + 777, divided back
        let a = n(1).shl(200).add(&n(12345));
        let b = n(1).shl(130).add(&n(99));
        let p = a.mul(&b).add(&n(777));
        let (q, r) = p.div_rem(&b);
        assert_eq!(q, a);
        assert_eq!(r, n(777));
        let (q, r) = p.div_rem(&a);
        assert_eq!(q, b);
        assert_eq!(r, n(777));
    }

    #[test]
    fn shifts_round_down() {
        assert_eq!(n(-1).shr_floor(1), n(-1));
        assert_eq!(n(1).shr_floor(1), n(0));
        assert_eq!(n(-5).shr_floor(1), n(-3));
        assert_eq!(n(-4).shr_floor(1), n(-2));
        assert_eq!(n(-4).shr_floor(100), n(-1));
        assert_eq!(n(5).shl(70).shr_floor(70), n(5));
        assert_eq!(n(-5).shl(70).add(&n(-1)).shr_floor(70), n(-6));
    }

    #[test]
    fn minimal_encoding() {
        let mut v = vec![0x01, 0x00, 0x00, 0x80];
        minimally_encode(&mut v);
        assert_eq!(v, [0x81]);
        let mut v = vec![0x80, 0x00];
        minimally_encode(&mut v);
        assert_eq!(v, [0x80, 0x00]);
        let mut v = vec![0x80, 0x00, 0x00];
        minimally_encode(&mut v);
        assert_eq!(v, [0x80, 0x00]);
        let mut v = vec![0x00, 0x80];
        minimally_encode(&mut v);
        assert!(v.is_empty());
        assert!(!is_minimally_encoded(&[0x00], 8));
        assert!(is_minimally_encoded(&[0x80, 0x00], 8));
    }
}
