//! Groth16 verification on BN254, for circuits with one public input (Sui
//! zkLogin's and Aptos keyless' input hash), and the point encodings the
//! two chains use: circom's decimal Jacobian coordinates (Sui) and
//! arkworks' compressed little-endian form (Aptos).

#[cfg(feature = "sui")]
use purecrypto::bn254::{Fp, Fp2};
use purecrypto::bn254::{Fr, G1, G2, pairing_check};

#[cfg(feature = "sui")]
use super::decimal_to_be32;
#[cfg(feature = "sui")]
use crate::Error;

/// A verifying key with one public input: `alpha` in G1, `beta`, `gamma`
/// and `delta` in G2, and the two input commitments `ic`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VerifyingKey {
    pub(crate) alpha: G1,
    pub(crate) beta: G2,
    pub(crate) gamma: G2,
    pub(crate) delta: G2,
    pub(crate) ic: [G1; 2],
}

/// A proof: `a` and `c` in G1, `b` in G2.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Proof {
    pub(crate) a: G1,
    pub(crate) b: G2,
    pub(crate) c: G1,
}

/// Whether `proof` verifies for the public input `input`:
/// `e(a, b) = e(alpha, beta) · e(ic0 + input·ic1, gamma) · e(c, delta)`.
pub(crate) fn verify(vk: &VerifyingKey, proof: &Proof, input: &Fr) -> bool {
    let vk_x = vk.ic[0].add(&vk.ic[1].mul(input));
    let (na, nx, nc) = (vk.alpha.neg(), vk_x.neg(), proof.c.neg());
    pairing_check(&[
        (&proof.a, &proof.b),
        (&na, &vk.beta),
        (&nx, &vk.gamma),
        (&nc, &vk.delta),
    ])
}

// --- circom (decimal, Jacobian) ---

#[cfg(feature = "sui")]
fn fp_from_decimal(s: &str) -> Result<Fp, Error> {
    Fp::from_bytes(&decimal_to_be32(s)?)
        .into_public_option()
        .ok_or(Error::InvalidPoint)
}

#[cfg(feature = "sui")]
fn fp_is_one(f: &Fp) -> bool {
    *f == Fp::ONE
}

#[cfg(feature = "sui")]
/// A G1 point from circom's decimal Jacobian coordinates `(x, y, z)`
/// (`z = 1` for affine ones; the point is `(x/z², y/z³)`). Fails with
/// [`Error::InvalidPoint`] for a non-canonical coordinate, the point at
/// infinity or a point off the curve.
pub(crate) fn g1_from_circom(x: &str, y: &str, z: &str) -> Result<G1, Error> {
    let (x, y, z) = (
        fp_from_decimal(x)?,
        fp_from_decimal(y)?,
        fp_from_decimal(z)?,
    );
    let (x, y) = if fp_is_one(&z) {
        (x, y)
    } else {
        let zi: Fp = z.invert().into_public_option().ok_or(Error::InvalidPoint)?;
        let zi2 = zi.square();
        (x.mul(&zi2), y.mul(&zi2.mul(&zi)))
    };
    G1::from_affine(x, y).map_err(|_| Error::InvalidPoint)
}

#[cfg(feature = "sui")]
/// A G2 point from circom's decimal Jacobian coordinates, each an `Fp2`
/// written `[c0, c1]`. Fails as [`g1_from_circom`] does, and for a point
/// outside the prime-order subgroup.
pub(crate) fn g2_from_circom(x: [&str; 2], y: [&str; 2], z: [&str; 2]) -> Result<G2, Error> {
    let f = |c: [&str; 2]| -> Result<Fp2, Error> {
        Ok(Fp2::new(fp_from_decimal(c[0])?, fp_from_decimal(c[1])?))
    };
    let (x, y, z) = (f(x)?, f(y)?, f(z)?);
    let (x, y) = if fp_is_one(&z.c0) && bool::from(z.c1.is_zero()) {
        (x, y)
    } else {
        let zi: Fp2 = z.invert().into_public_option().ok_or(Error::InvalidPoint)?;
        let zi2 = zi.square();
        (x.mul(&zi2), y.mul(&zi2.mul(&zi)))
    };
    G2::from_affine(x, y).map_err(|_| Error::InvalidPoint)
}

// --- arkworks (compressed, little-endian) ---

#[cfg(feature = "aptos")]
pub(crate) use arkworks::{g1_from_arkworks, g2_from_arkworks};

#[cfg(feature = "aptos")]
mod arkworks {
    use purecrypto::bn254::{Fp, Fp2, G1, G2};

    use crate::Error;

    /// The flags arkworks keeps in the top bits of a compressed point's last
    /// byte: bit 7 for the larger `y`, bit 6 for the point at infinity.
    pub(super) const FLAG_LARGEST: u8 = 0x80;
    pub(super) const FLAG_INFINITY: u8 = 0x40;

    /// A field element from 32 little-endian bytes, the flags cleared.
    fn fp_from_le(bytes: &[u8]) -> Result<Fp, Error> {
        let mut be: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        be.reverse();
        Fp::from_bytes(&be)
            .into_public_option()
            .ok_or(Error::InvalidPoint)
    }

    /// Splits off the flags of a compressed point: the coordinate bytes with
    /// the top two bits cleared, and whether `y` is the larger root. Fails
    /// with [`Error::InvalidPoint`] for the point at infinity (proofs and keys
    /// never hold it).
    fn take_flags<const N: usize>(bytes: &[u8; N]) -> Result<([u8; N], bool), Error> {
        let flags = bytes[N - 1] & (FLAG_LARGEST | FLAG_INFINITY);
        if flags & FLAG_INFINITY != 0 {
            return Err(Error::InvalidPoint);
        }
        let mut b = *bytes;
        b[N - 1] &= !(FLAG_LARGEST | FLAG_INFINITY);
        Ok((b, flags & FLAG_LARGEST != 0))
    }

    /// Whether `a > b` as integers in `[0, p)`.
    fn fp_gt(a: &Fp, b: &Fp) -> bool {
        a.to_bytes() > b.to_bytes()
    }

    /// Whether `a > b` in arkworks' order of `Fp2`: by `c1`, then by `c0`.
    fn fp2_gt(a: &Fp2, b: &Fp2) -> bool {
        let (a1, b1) = (a.c1.to_bytes(), b.c1.to_bytes());
        if a1 != b1 {
            return a1 > b1;
        }
        fp_gt(&a.c0, &b.c0)
    }

    /// A G1 point in arkworks' 32-byte compressed form (`x` little-endian,
    /// bit 7 of the last byte set for the larger `y`). Fails with
    /// [`Error::InvalidPoint`] for a non-canonical `x`, one with no point, or
    /// the point at infinity.
    pub(crate) fn g1_from_arkworks(bytes: &[u8; 32]) -> Result<G1, Error> {
        let (b, largest) = take_flags(bytes)?;
        let x = fp_from_le(&b)?;
        let rhs = x.square().mul(&x).add(&fp_small(3));
        let y: Fp = rhs.sqrt().into_public_option().ok_or(Error::InvalidPoint)?;
        let ny = y.neg();
        // arkworks: the flag picks the larger of the two roots
        let y = if fp_gt(&y, &ny) == largest { y } else { ny };
        G1::from_affine(x, y).map_err(|_| Error::InvalidPoint)
    }

    fn fp_small(v: u8) -> Fp {
        let mut b = [0u8; 32];
        b[31] = v;
        Fp::from_bytes(&b).into_public_option().expect("small")
    }

    /// The constant `b` of the twist `y² = x³ + b`: `3 / (9 + u)`.
    fn twist_b() -> Fp2 {
        let nine_u = Fp2::new(fp_small(9), Fp::ONE);
        let three = Fp2::new(fp_small(3), Fp::ZERO);
        three.mul(&nine_u.invert().into_public_option().expect("nonzero"))
    }

    /// A G2 point in arkworks' 64-byte compressed form (`x.c0` then `x.c1`,
    /// little-endian, the flags in the last byte). Fails as
    /// [`g1_from_arkworks`] does, and for a point outside the prime-order
    /// subgroup.
    pub(crate) fn g2_from_arkworks(bytes: &[u8; 64]) -> Result<G2, Error> {
        let (b, largest) = take_flags(bytes)?;
        let x = Fp2::new(fp_from_le(&b[..32])?, fp_from_le(&b[32..])?);
        let rhs = x.square().mul(&x).add(&twist_b());
        let y: Fp2 = rhs.sqrt().into_public_option().ok_or(Error::InvalidPoint)?;
        let ny = y.neg();
        let y = if fp2_gt(&y, &ny) == largest { y } else { ny };
        G2::from_affine(x, y).map_err(|_| Error::InvalidPoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "aptos")]
    #[test]
    fn arkworks_round_trip_shapes() {
        use super::arkworks::{FLAG_INFINITY, FLAG_LARGEST};
        use crate::Error;
        // the generators, compressed the arkworks way by hand: G1 is (1, 2)
        let mut g1 = [0u8; 32];
        g1[0] = 1;
        // 2 is the smaller root (p - 2 is larger)
        assert_eq!(g1_from_arkworks(&g1).unwrap(), G1::generator());
        g1[31] |= FLAG_LARGEST;
        assert_eq!(g1_from_arkworks(&g1).unwrap(), G1::generator().neg());
        g1[31] |= FLAG_INFINITY;
        assert_eq!(g1_from_arkworks(&g1), Err(Error::InvalidPoint));
        // G2: x from the uncompressed EIP-197 encoding (c1 || c0, big-endian)
        let u = G2::generator().to_uncompressed();
        let mut g2 = [0u8; 64];
        for i in 0..32 {
            g2[i] = u[63 - i]; // x.c0
            g2[32 + i] = u[31 - i]; // x.c1
        }
        let p = g2_from_arkworks(&g2).unwrap();
        let mut g2n = g2;
        g2n[63] |= FLAG_LARGEST;
        let q = g2_from_arkworks(&g2n).unwrap();
        assert_eq!(p.neg(), q);
        assert!(p == G2::generator() || q == G2::generator());
    }

    #[cfg(feature = "sui")]
    #[test]
    fn circom_jacobian() {
        let g = G1::generator();
        assert_eq!(g1_from_circom("1", "2", "1").unwrap(), g);
        // (x z², y z³, z) with z = 2
        assert_eq!(g1_from_circom("4", "16", "2").unwrap(), g);
        assert_eq!(g1_from_circom("1", "3", "1"), Err(Error::InvalidPoint));
        assert_eq!(g1_from_circom("1", "2", "0"), Err(Error::InvalidPoint));
    }
}
