//! The scalar field of BLS12-381 as KZG uses it: big-endian encodings,
//! inversion, roots of unity, the bit-reversal permutation and FFTs.
//!
//! Everything here works on public data (blobs, challenges, setup), so the
//! exponentiations and loops are variable time.

use purecrypto::bls::Fr;

use crate::Error;
use crate::prelude::*;

/// `r - 1`, little-endian limbs (`r` the order of the scalar field).
const R_MINUS_1: [u64; 4] = [
    0xffff_ffff_0000_0000,
    0x53bd_a402_fffe_5bfe,
    0x3339_d808_09a1_d805,
    0x73ed_a753_299d_7d48,
];

/// `r - 2`, the exponent of inversion.
const R_MINUS_2: [u64; 4] = [
    0xffff_fffe_ffff_ffff,
    0x53bd_a402_fffe_5bfe,
    0x3339_d808_09a1_d805,
    0x73ed_a753_299d_7d48,
];

/// The generator the roots of unity are derived from (`PRIMITIVE_ROOT_OF_UNITY`).
pub(super) const PRIMITIVE_ROOT: u64 = 7;

/// `a^e`, `e` in little-endian limbs: square and multiply, variable time.
pub(super) fn pow(a: &Fr, e: &[u64]) -> Fr {
    let mut acc = Fr::ONE;
    for limb in e.iter().rev() {
        for bit in (0..64).rev() {
            acc = acc.square();
            if (limb >> bit) & 1 == 1 {
                acc = acc.mul(a);
            }
        }
    }
    acc
}

/// `a^-1` (zero for zero).
pub(super) fn inv(a: &Fr) -> Fr {
    pow(a, &R_MINUS_2)
}

/// Inverts every element in place with one inversion (Montgomery's trick).
/// The elements must all be nonzero.
pub(super) fn batch_inv(v: &mut [Fr]) {
    let mut prefix = Vec::with_capacity(v.len());
    let mut acc = Fr::ONE;
    for x in v.iter() {
        prefix.push(acc);
        acc = acc.mul(x);
    }
    let mut inv_acc = inv(&acc);
    for (x, p) in v.iter_mut().zip(prefix).rev() {
        let xi = inv_acc.mul(&p);
        inv_acc = inv_acc.mul(x);
        *x = xi;
    }
}

/// `true` for zero.
pub(super) fn is_zero(a: &Fr) -> bool {
    bool::from(a.is_zero())
}

/// A primitive root of unity of `order`, a power of two up to `2^32`:
/// `7^((r - 1) / order)`.
pub(super) fn root_of_unity(order: usize) -> Fr {
    debug_assert!(order.is_power_of_two() && order.trailing_zeros() <= 32);
    let s = order.trailing_zeros();
    // (r - 1) >> s: r - 1 is divisible by 2^32
    let mut e = [0u64; 4];
    for (i, out) in e.iter_mut().enumerate() {
        let lo = R_MINUS_1[i] >> s;
        let hi = if s == 0 {
            0
        } else {
            R_MINUS_1.get(i + 1).map_or(0, |n| n << (64 - s))
        };
        *out = lo | hi;
    }
    pow(&Fr::from_u64(PRIMITIVE_ROOT), &e)
}

/// The powers `w^0 .. w^(n-1)` of `w`.
pub(super) fn powers(w: &Fr, n: usize) -> Vec<Fr> {
    let mut out = Vec::with_capacity(n);
    let mut cur = Fr::ONE;
    for _ in 0..n {
        out.push(cur);
        cur = cur.mul(w);
    }
    out
}

/// Reverses the low `bits` bits of `i`.
pub(super) fn reverse_bits(i: usize, bits: u32) -> usize {
    if bits == 0 {
        return 0;
    }
    i.reverse_bits() >> (usize::BITS - bits)
}

/// The bit-reversal permutation of a slice whose length is a power of two,
/// in place (it is an involution).
pub(super) fn bit_reverse<T>(v: &mut [T]) {
    let n = v.len();
    debug_assert!(n.is_power_of_two());
    let bits = n.trailing_zeros();
    for i in 0..n {
        let j = reverse_bits(i, bits);
        if i < j {
            v.swap(i, j);
        }
    }
}

/// A canonical big-endian field element (`bytes_to_bls_field`):
/// [`Error::InvalidData`] when it is not below the modulus.
pub(super) fn from_bytes(b: &[u8]) -> Result<Fr, Error> {
    let b: &[u8; 32] = b.try_into().map_err(|_| Error::InvalidLength)?;
    Fr::from_bytes(b).ok_or(Error::InvalidData)
}

/// A 32-byte big-endian integer reduced modulo `r` (`hash_to_bls_field`
/// after the hash).
pub(super) fn from_bytes_reduce(b: &[u8; 32]) -> Fr {
    // value = hi * 2^128 + lo, both halves below r
    let mut hi = [0u8; 32];
    let mut lo = [0u8; 32];
    hi[16..].copy_from_slice(&b[..16]);
    lo[16..].copy_from_slice(&b[16..]);
    let two_32 = Fr::from_u64(1 << 32);
    let two_128 = two_32.square().square();
    let hi = Fr::from_bytes(&hi).expect("below 2^128");
    let lo = Fr::from_bytes(&lo).expect("below 2^128");
    hi.mul(&two_128).add(&lo)
}

/// The canonical limbs of `a`, little-endian, for windowed scalar
/// multiplication.
pub(super) fn to_limbs(a: &Fr) -> [u64; 4] {
    let b = a.to_bytes();
    let mut out = [0u64; 4];
    for (i, limb) in out.iter_mut().enumerate() {
        let start = 32 - 8 * (i + 1);
        *limb = u64::from_be_bytes(b[start..start + 8].try_into().expect("8 bytes"));
    }
    out
}

/// The roots of unity of the largest domain, `w^0 .. w^(n-1)`, from which
/// every smaller power-of-two domain takes its twiddles with a stride.
pub(super) struct Domain {
    roots: Vec<Fr>,
}

impl Domain {
    /// The domain of `n` roots of unity.
    pub(super) fn new(n: usize) -> Domain {
        Domain {
            roots: powers(&root_of_unity(n), n),
        }
    }

    /// `w_n^k`, `w_n` the primitive `n`-th root of unity (`n` dividing the
    /// domain size), `k` taken modulo `n`.
    pub(super) fn root(&self, n: usize, k: usize) -> Fr {
        let stride = self.roots.len() / n;
        self.roots[(k % n) * stride]
    }

    /// The forward FFT over `n = vals.len()` roots of unity, in place:
    /// `out[k] = sum_i vals[i] * w_n^(i*k)`.
    pub(super) fn fft(&self, vals: &mut [Fr]) {
        self.fft_dir(vals, false);
    }

    /// The inverse FFT, scaled by `1/n`.
    pub(super) fn ifft(&self, vals: &mut [Fr]) {
        self.fft_dir(vals, true);
        let inv_n = inv(&Fr::from_u64(vals.len() as u64));
        for v in vals.iter_mut() {
            *v = v.mul(&inv_n);
        }
    }

    /// Iterative radix-2 FFT (decimation in time, inputs bit-reversed
    /// first). `inverse` uses the inverse roots, unscaled.
    fn fft_dir(&self, vals: &mut [Fr], inverse: bool) {
        let n = vals.len();
        debug_assert!(n.is_power_of_two() && n <= self.roots.len());
        bit_reverse(vals);
        let mut len = 2;
        while len <= n {
            let half = len / 2;
            let stride = self.roots.len() / len;
            for start in (0..n).step_by(len) {
                for j in 0..half {
                    let idx = j * stride;
                    let w = if inverse {
                        self.roots[(self.roots.len() - idx) % self.roots.len()]
                    } else {
                        self.roots[idx]
                    };
                    let u = vals[start + j];
                    let t = vals[start + j + half].mul(&w);
                    vals[start + j] = u.add(&t);
                    vals[start + j + half] = u.sub(&t);
                }
            }
            len *= 2;
        }
    }

    /// The twiddle `w_len^j` or its inverse, for the G1 FFTs.
    pub(super) fn twiddle(&self, len: usize, j: usize, inverse: bool) -> Fr {
        let idx = j * (self.roots.len() / len);
        if inverse {
            self.roots[(self.roots.len() - idx) % self.roots.len()]
        } else {
            self.roots[idx]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_and_inverse() {
        let w = root_of_unity(8192);
        assert_eq!(pow(&w, &[8192]), Fr::ONE);
        assert_ne!(pow(&w, &[4096]), Fr::ONE);
        let a = Fr::from_u64(12345);
        assert_eq!(inv(&a).mul(&a), Fr::ONE);
        let mut v = [Fr::from_u64(3), Fr::from_u64(5), Fr::from_u64(7)];
        batch_inv(&mut v);
        assert_eq!(v[1].mul(&Fr::from_u64(5)), Fr::ONE);
        assert_eq!(v[2].mul(&Fr::from_u64(7)), Fr::ONE);
        assert_eq!(to_limbs(&Fr::from_u64(9)), [9, 0, 0, 0]);
    }

    #[test]
    fn fft_roundtrip() {
        let d = Domain::new(64);
        let orig: Vec<Fr> = (0..16).map(|i| Fr::from_u64(i * i + 1)).collect();
        let mut v = orig.clone();
        d.fft(&mut v);
        // out[1] = sum_i a_i w^i
        let w = d.root(16, 1);
        let mut e = Fr::ZERO;
        for a in orig.iter().rev() {
            e = e.mul(&w).add(a);
        }
        assert_eq!(v[1], e);
        d.ifft(&mut v);
        assert_eq!(v, orig);
    }
}
