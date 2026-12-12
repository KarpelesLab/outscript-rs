//! G1 arithmetic for the multi-scalar multiplications of KZG, on
//! purecrypto's BLS12-381 base field: affine and Jacobian points, the
//! compressed encoding, and Pippenger's bucket method.
//!
//! purecrypto's `G1` is constant time and projective; commitments and
//! proofs are computed from public data, so here the group law is the
//! faster variable-time Jacobian one with mixed additions. Points cross
//! back into `G1` (which checks them) for the pairings and the FFTs.

use purecrypto::bls::{Fp, Fr, G1};

use super::field::to_limbs;
use crate::Error;
use crate::prelude::*;

fn fp_is_zero(a: &Fp) -> bool {
    bool::from(a.is_zero())
}

#[cfg(test)]
fn fp_eq(a: &Fp, b: &Fp) -> bool {
    fp_is_zero(&a.sub(b))
}

/// `b = 4` in `y^2 = x^3 + 4`.
fn curve_b() -> Fp {
    Fp::ONE.double().double()
}

/// Whether `y` is the larger of `y` and `-y` (the sign bit of the
/// compressed encoding).
fn lexicographically_largest(y: &Fp) -> bool {
    y.to_bytes() > y.neg().to_bytes()
}

/// An affine point, or the point at infinity.
#[derive(Clone, Copy, Debug)]
pub(super) struct Affine {
    x: Fp,
    y: Fp,
    infinity: bool,
}

impl Affine {
    pub(super) const INFINITY: Affine = Affine {
        x: Fp::ZERO,
        y: Fp::ZERO,
        infinity: true,
    };

    /// Decodes a compressed point checking only that it is on the curve:
    /// for the trusted setup, whose subgroup membership is a property of
    /// the constants (checked by the tests), not of untrusted input.
    pub(super) fn from_compressed_on_curve(b: &[u8; 48]) -> Option<Affine> {
        let (compressed, infinity, sign) = (b[0] & 0x80 != 0, b[0] & 0x40 != 0, b[0] & 0x20 != 0);
        if !compressed {
            return None;
        }
        if infinity {
            let empty = !sign && b[0] & 0x1f == 0 && b[1..].iter().all(|&x| x == 0);
            return empty.then_some(Affine::INFINITY);
        }
        let mut xb = *b;
        xb[0] &= 0x1f;
        let x = Fp::from_bytes(&xb).into_option();
        let x = x?;
        let y2 = x.square().mul(&x).add(&curve_b());
        let y = y2.sqrt().into_option();
        let mut y = y?;
        if lexicographically_largest(&y) != sign {
            y = y.neg();
        }
        Some(Affine {
            x,
            y,
            infinity: false,
        })
    }

    /// The compressed encoding.
    pub(super) fn to_compressed(self) -> [u8; 48] {
        let mut out = [0u8; 48];
        if self.infinity {
            out[0] = 0xc0;
            return out;
        }
        out = self.x.to_bytes();
        out[0] |= 0x80;
        if lexicographically_largest(&self.y) {
            out[0] |= 0x20;
        }
        out
    }

    /// A checked point of purecrypto's `G1`.
    pub(super) fn from_g1(p: &G1) -> Affine {
        match p.to_affine() {
            Some((x, y)) => Affine {
                x,
                y,
                infinity: false,
            },
            None => Affine::INFINITY,
        }
    }

    /// The point as purecrypto's `G1`, which checks it is on the curve
    /// and in the subgroup.
    pub(super) fn to_g1(self) -> Result<G1, Error> {
        if self.infinity {
            return Ok(G1::identity());
        }
        G1::from_affine(self.x, self.y).map_err(|_| Error::InvalidPoint)
    }

    pub(super) fn neg(&self) -> Affine {
        Affine {
            x: self.x,
            y: self.y.neg(),
            infinity: self.infinity,
        }
    }
}

/// A point in Jacobian coordinates `(X/Z^2, Y/Z^3)`, `Z = 0` at infinity.
#[derive(Clone, Copy, Debug)]
pub(super) struct Jacobian {
    x: Fp,
    y: Fp,
    z: Fp,
}

impl Jacobian {
    pub(super) const INFINITY: Jacobian = Jacobian {
        x: Fp::ONE,
        y: Fp::ONE,
        z: Fp::ZERO,
    };

    pub(super) fn is_infinity(&self) -> bool {
        fp_is_zero(&self.z)
    }

    pub(super) fn from_affine(p: &Affine) -> Jacobian {
        if p.infinity {
            return Jacobian::INFINITY;
        }
        Jacobian {
            x: p.x,
            y: p.y,
            z: Fp::ONE,
        }
    }

    pub(super) fn neg(&self) -> Jacobian {
        Jacobian {
            x: self.x,
            y: self.y.neg(),
            z: self.z,
        }
    }

    /// `2P` (dbl-2009-l, `a = 0`).
    pub(super) fn double(&self) -> Jacobian {
        if self.is_infinity() {
            return *self;
        }
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = self.x.add(&b).square().sub(&a).sub(&c).double();
        let e = a.double().add(&a);
        let f = e.square();
        let x3 = f.sub(&d.double());
        let y3 = e.mul(&d.sub(&x3)).sub(&c.double().double().double());
        let z3 = self.y.mul(&self.z).double();
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `P + Q` for an affine `Q` (madd-2007-bl).
    pub(super) fn add_affine(&self, q: &Affine) -> Jacobian {
        if q.infinity {
            return *self;
        }
        if self.is_infinity() {
            return Jacobian::from_affine(q);
        }
        let z1z1 = self.z.square();
        let u2 = q.x.mul(&z1z1);
        let s2 = q.y.mul(&self.z).mul(&z1z1);
        let h = u2.sub(&self.x);
        let r = s2.sub(&self.y).double();
        if fp_is_zero(&h) {
            return if fp_is_zero(&r) {
                self.double()
            } else {
                Jacobian::INFINITY
            };
        }
        let hh = h.square();
        let i = hh.double().double();
        let j = h.mul(&i);
        let v = self.x.mul(&i);
        let x3 = r.square().sub(&j).sub(&v.double());
        let y3 = r.mul(&v.sub(&x3)).sub(&self.y.mul(&j).double());
        let z3 = self.z.add(&h).square().sub(&z1z1).sub(&hh);
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `P + Q` (add-2007-bl).
    pub(super) fn add(&self, q: &Jacobian) -> Jacobian {
        if q.is_infinity() {
            return *self;
        }
        if self.is_infinity() {
            return *q;
        }
        let z1z1 = self.z.square();
        let z2z2 = q.z.square();
        let u1 = self.x.mul(&z2z2);
        let u2 = q.x.mul(&z1z1);
        let s1 = self.y.mul(&q.z).mul(&z2z2);
        let s2 = q.y.mul(&self.z).mul(&z1z1);
        let h = u2.sub(&u1);
        let r = s2.sub(&s1).double();
        if fp_is_zero(&h) {
            return if fp_is_zero(&r) {
                self.double()
            } else {
                Jacobian::INFINITY
            };
        }
        let i = h.double().square();
        let j = h.mul(&i);
        let v = u1.mul(&i);
        let x3 = r.square().sub(&j).sub(&v.double());
        let y3 = r.mul(&v.sub(&x3)).sub(&s1.mul(&j).double());
        let z3 = self.z.add(&q.z).square().sub(&z1z1).sub(&z2z2).mul(&h);
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    pub(super) fn sub(&self, q: &Jacobian) -> Jacobian {
        self.add(&q.neg())
    }

    /// The affine point (one inversion).
    pub(super) fn to_affine(self) -> Affine {
        if self.is_infinity() {
            return Affine::INFINITY;
        }
        let zi = self.z.invert().into_option();
        let zi = zi.expect("nonzero");
        let zi2 = zi.square();
        Affine {
            x: self.x.mul(&zi2),
            y: self.y.mul(&zi2).mul(&zi),
            infinity: false,
        }
    }

    /// The affine points of many (one inversion in all).
    pub(super) fn batch_to_affine(points: &[Jacobian]) -> Vec<Affine> {
        let mut prefix = Vec::with_capacity(points.len());
        let mut acc = Fp::ONE;
        for p in points {
            prefix.push(acc);
            if !p.is_infinity() {
                acc = acc.mul(&p.z);
            }
        }
        let inv = acc.invert().into_option();
        let mut inv = inv.expect("nonzero");
        let mut out = vec![Affine::INFINITY; points.len()];
        for (i, p) in points.iter().enumerate().rev() {
            if p.is_infinity() {
                continue;
            }
            let zi = inv.mul(&prefix[i]);
            inv = inv.mul(&p.z);
            let zi2 = zi.square();
            out[i] = Affine {
                x: p.x.mul(&zi2),
                y: p.y.mul(&zi2).mul(&zi),
                infinity: false,
            };
        }
        out
    }

    /// The point as purecrypto's `G1` (checked).
    pub(super) fn to_g1(self) -> Result<G1, Error> {
        self.to_affine().to_g1()
    }

    #[cfg(test)]
    pub(super) fn eq(&self, q: &Jacobian) -> bool {
        match (self.is_infinity(), q.is_infinity()) {
            (true, true) => true,
            (false, false) => {
                let (a, b) = (self.to_affine(), q.to_affine());
                fp_eq(&a.x, &b.x) && fp_eq(&a.y, &b.y)
            }
            _ => false,
        }
    }
}

/// The window size of Pippenger's method for `n` points.
fn window_bits(n: usize) -> usize {
    match n {
        0..=3 => 2,
        4..=31 => 3,
        32..=95 => 4,
        96..=255 => 5,
        256..=767 => 6,
        768..=1535 => 7,
        1536..=3071 => 8,
        3072..=6143 => 9,
        6144..=12287 => 10,
        _ => 11,
    }
}

/// `sum_i scalars[i] * points[i]`: Pippenger's bucket method with signed
/// digits. Variable time: for public scalars only.
pub(super) fn msm(points: &[Affine], scalars: &[Fr]) -> Jacobian {
    debug_assert_eq!(points.len(), scalars.len());
    let n = points.len().min(scalars.len());
    if n == 0 {
        return Jacobian::INFINITY;
    }
    let c = window_bits(n);
    let windows = 255 / c + 2;
    let half = 1i32 << (c - 1);
    let mask = (1u64 << c) - 1;
    // the signed digits of every scalar, window by window
    let mut digits = vec![0i32; n * windows];
    for (i, s) in scalars.iter().take(n).enumerate() {
        let limbs = to_limbs(s);
        let mut carry = 0i32;
        for w in 0..windows {
            let bit = w * c;
            let mut d = if bit >= 256 {
                0
            } else {
                let (limb, off) = (bit / 64, bit % 64);
                let mut v = limbs[limb] >> off;
                if off + c > 64 && limb + 1 < 4 {
                    v |= limbs[limb + 1] << (64 - off);
                }
                (v & mask) as i32
            };
            d += carry;
            if d > half {
                d -= 1 << c;
                carry = 1;
            } else {
                carry = 0;
            }
            digits[i * windows + w] = d;
        }
    }
    let mut acc = Jacobian::INFINITY;
    let mut buckets = vec![Jacobian::INFINITY; half as usize];
    for w in (0..windows).rev() {
        for _ in 0..c {
            acc = acc.double();
        }
        buckets.fill(Jacobian::INFINITY);
        for (i, p) in points.iter().take(n).enumerate() {
            let d = digits[i * windows + w];
            if d > 0 {
                let b = &mut buckets[d as usize - 1];
                *b = b.add_affine(p);
            } else if d < 0 {
                let b = &mut buckets[(-d) as usize - 1];
                *b = b.add_affine(&p.neg());
            }
        }
        // sum_j (j + 1) * buckets[j], by running sums
        let mut running = Jacobian::INFINITY;
        let mut total = Jacobian::INFINITY;
        for b in buckets.iter().rev() {
            running = running.add(b);
            total = total.add(&running);
        }
        acc = acc.add(&total);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msm_matches_g1() {
        let g = G1::generator();
        let pts: Vec<G1> = (1..=40u64)
            .map(|i| g.mul(&Fr::from_u64(i * 7919)))
            .collect();
        let scalars: Vec<Fr> = (0..40u64)
            .map(|i| {
                let a = Fr::from_u64(0x1234_5678_9abc_def0 ^ (i * 0x9e37_79b9));
                // large scalars, near the modulus too
                if i % 3 == 0 {
                    a.neg()
                } else {
                    a.square().square()
                }
            })
            .collect();
        for n in [0, 1, 2, 5, 40] {
            let mut want = G1::identity();
            for (p, s) in pts.iter().zip(&scalars).take(n) {
                want = want.add(&p.mul(s));
            }
            let affine: Vec<Affine> = pts.iter().map(Affine::from_g1).collect();
            let got = msm(&affine[..n], &scalars[..n]);
            assert_eq!(got.to_g1().unwrap(), want, "n = {n}");
        }
        // identity points and zero scalars
        let got = msm(
            &[Affine::INFINITY, Affine::from_g1(&g)],
            &[Fr::ONE, Fr::ZERO],
        );
        assert!(got.is_infinity());
    }

    #[test]
    fn group_law_and_encoding() {
        let g = G1::generator();
        let a = Affine::from_g1(&g);
        let j = Jacobian::from_affine(&a);
        let two = j.double();
        assert!(two.eq(&j.add_affine(&a)));
        assert!(two.eq(&j.add(&j)));
        assert!(j.sub(&j).is_infinity());
        assert!(j.add_affine(&a.neg()).is_infinity());
        assert_eq!(two.to_g1().unwrap(), g.double());
        let three = two.add(&j);
        let batch = Jacobian::batch_to_affine(&[three, Jacobian::INFINITY, two]);
        assert_eq!(batch[0].to_g1().unwrap(), g.double().add(&g));
        assert!(batch[1].infinity);
        for p in [g, g.double(), g.neg(), G1::identity()] {
            let enc = p.to_compressed();
            let a = Affine::from_compressed_on_curve(&enc).unwrap();
            assert_eq!(a.to_compressed(), enc);
            assert_eq!(a.to_g1().unwrap(), p);
        }
        assert!(Affine::from_compressed_on_curve(&[0; 48]).is_none());
        let mut bad = [0u8; 48];
        bad[0] = 0xe0;
        assert!(Affine::from_compressed_on_curve(&bad).is_none());
    }
}
