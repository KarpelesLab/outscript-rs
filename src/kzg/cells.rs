//! EIP-7594 (PeerDAS, the Fulu fork): cells of the extended blob, their
//! KZG multi-proofs (with the FK20 algorithm), their batch verification
//! (the universal verification equation) and recovery from half of them.
//!
//! Source: consensus-specs `specs/fulu/polynomial-commitments-sampling.md`
//! (tag v1.6.0, commit `f96d3e7acf35125295d234da4b0c67591fdef49c`); the
//! FK20 arrangement follows c-kzg-4844 `src/eip7594/fk20.c` and
//! `src/setup/setup.c` (commit `a751e2d92abcd63b01d1400789789f5ea289a8b0`),
//! after <https://eprint.iacr.org/2023/033.pdf>.

use alloc::collections::BTreeMap;

use purecrypto::bls::{Fr, G1, multi_pairing};
use purecrypto::hash::{Digest, Sha256};

use super::curve::{Affine, Jacobian, msm};
use super::field::{
    PRIMITIVE_ROOT, batch_inv, bit_reverse, from_bytes, from_bytes_reduce, inv, powers,
    reverse_bits,
};
use super::{
    BYTES_PER_CELL, CELLS_PER_EXT_BLOB, Cell, CellsAndProofs, FIELD_ELEMENTS_PER_BLOB,
    FIELD_ELEMENTS_PER_CELL, FIELD_ELEMENTS_PER_EXT_BLOB, KzgSettings, g1_from_bytes,
    setup_g1_monomial,
};
use crate::Error;
use crate::prelude::*;

/// The Fiat-Shamir domain of the cell batch verification challenge.
const RANDOM_CHALLENGE_KZG_CELL_BATCH_DOMAIN: &[u8; 16] = b"RCKZGCBATCH__V1_";

/// `log2(CELLS_PER_EXT_BLOB)`.
const CELL_INDEX_BITS: u32 = CELLS_PER_EXT_BLOB.trailing_zeros();

/// The number of cells of the original blob (half of the extended one): the
/// size `r` of FK20's Toeplitz matrices.
const CELLS_PER_BLOB: usize = CELLS_PER_EXT_BLOB / 2;

/// The size of FK20's circulant matrices: `2r`.
const CIRCULANT_SIZE: usize = 2 * CELLS_PER_BLOB;

/// The precomputed half of FK20: for each of the `2r` rows, the FFTs of the
/// setup subvectors, one point per offset within a cell.
pub(super) struct Fk20 {
    columns: Vec<Vec<Affine>>,
}

impl Fk20 {
    /// Builds the tables from the monomial setup: `l` (one per offset
    /// within a cell) G1 FFTs of size `2r`. Takes a few seconds of
    /// computation, spread over the available cores with `std`.
    pub(super) fn new(s: &KzgSettings) -> Fk20 {
        let l = FIELD_ELEMENTS_PER_CELL;
        let by_offset = par_map(l, |offset| Self::column(s, offset));
        // transposed: one row per point of the FFTs
        let columns = (0..CIRCULANT_SIZE)
            .map(|row| by_offset.iter().map(|c| c[row]).collect())
            .collect();
        Fk20 { columns }
    }

    /// The FFT, over `2r` points, of the setup points FK20 multiplies the
    /// coefficients at `offset` within each cell by: `[tau^(d - l - offset
    /// - i l)]` for `i < r - 1`, then the identity.
    fn column(s: &KzgSettings, offset: usize) -> Vec<Affine> {
        let (l, d) = (FIELD_ELEMENTS_PER_CELL, FIELD_ELEMENTS_PER_BLOB - 1);
        let start = d - l - offset;
        let mut x = vec![G1::identity(); CIRCULANT_SIZE];
        for (i, p) in x.iter_mut().take(CELLS_PER_BLOB - 1).enumerate() {
            *p = G1::from_compressed(setup_g1_monomial(start - i * l)).expect("trusted setup");
        }
        g1_fft(&mut x, s, false);
        x.iter().map(Affine::from_g1).collect()
    }

    /// The `2r` proofs of the polynomial with coefficients `poly`
    /// (`FIELD_ELEMENTS_PER_BLOB` of them), at the cosets of the `2r`-th
    /// roots of unity in natural order.
    fn proofs(&self, s: &KzgSettings, poly: &[Fr]) -> Result<Vec<G1>, Error> {
        let (l, d) = (FIELD_ELEMENTS_PER_CELL, FIELD_ELEMENTS_PER_BLOB - 1);
        // the circulant vectors, transformed and prescaled by 1/(2r) (the
        // inverse FFT below is left unscaled), transposed into rows
        let inv_size = inv(&Fr::from_u64(CIRCULANT_SIZE as u64));
        let mut rows: Vec<Vec<Fr>> = (0..CIRCULANT_SIZE).map(|_| Vec::with_capacity(l)).collect();
        let mut circ = vec![Fr::ZERO; CIRCULANT_SIZE];
        for offset in 0..l {
            circ.fill(Fr::ZERO);
            circ[0] = poly[d - offset];
            for j in 1..CELLS_PER_BLOB - 1 {
                circ[CIRCULANT_SIZE - j] = poly[d - offset - j * l];
            }
            s.domain.fft(&mut circ);
            for (row, c) in rows.iter_mut().zip(&circ) {
                row.push(c.mul(&inv_size));
            }
        }
        let u = par_map(CIRCULANT_SIZE, |k| msm(&self.columns[k], &rows[k]));
        let mut v = Jacobian::batch_to_affine(&u)
            .iter()
            .map(|p| p.to_g1())
            .collect::<Result<Vec<_>, _>>()?;
        g1_fft(&mut v, s, true);
        // the polynomial of the proofs has degree r - 1
        for p in v.iter_mut().skip(CELLS_PER_BLOB) {
            *p = G1::identity();
        }
        g1_fft(&mut v, s, false);
        Ok(v)
    }
}

/// `f(i)` for every `i < n`, in order: spread over the available cores
/// with `std`.
fn par_map<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    #[cfg(any(feature = "std", test))]
    {
        let threads = std::thread::available_parallelism().map_or(1, |t| t.get().min(16));
        if threads > 1 && n > 1 {
            let per_thread = n.div_ceil(threads);
            let f = &f;
            return std::thread::scope(|scope| {
                let handles: Vec<_> = (0..n)
                    .step_by(per_thread)
                    .map(|first| {
                        scope.spawn(move || {
                            (first..(first + per_thread).min(n))
                                .map(f)
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().expect("KZG worker thread"))
                    .collect()
            });
        }
    }
    (0..n).map(f).collect()
}

/// The FFT of G1 points over `vals.len()` roots of unity, in place;
/// `inverse` uses the inverse roots and does not scale.
fn g1_fft(vals: &mut [G1], s: &KzgSettings, inverse: bool) {
    let n = vals.len();
    bit_reverse(vals);
    let mut len = 2;
    while len <= n {
        let half = len / 2;
        for start in (0..n).step_by(len) {
            for j in 0..half {
                let b = vals[start + j + half];
                let t = if j == 0 || bool::from(b.is_identity()) {
                    b
                } else {
                    b.mul(&s.domain.twiddle(len, j, inverse))
                };
                let a = vals[start + j];
                vals[start + j] = a.add(&t);
                vals[start + j + half] = a.sub(&t);
            }
        }
        len *= 2;
    }
}

/// The Fiat-Shamir challenge of a cell batch
/// (`compute_verify_cell_kzg_proof_batch_challenge`): the distinct
/// commitments, then for each cell the index of its commitment, its own
/// index, its field elements (`cells[k]`, their canonical encodings) and its
/// proof.
pub(super) fn cell_batch_challenge<C: AsRef<[u8]>>(
    commitments: &[[u8; 48]],
    commitment_indices: &[usize],
    cell_indices: &[usize],
    cells: &[C],
    proofs: &[[u8; 48]],
) -> Fr {
    let n = cells.len();
    let mut h = Sha256::new();
    h.update(RANDOM_CHALLENGE_KZG_CELL_BATCH_DOMAIN);
    h.update(&(FIELD_ELEMENTS_PER_BLOB as u64).to_be_bytes());
    h.update(&(FIELD_ELEMENTS_PER_CELL as u64).to_be_bytes());
    h.update(&(commitments.len() as u64).to_be_bytes());
    h.update(&(n as u64).to_be_bytes());
    for c in commitments {
        h.update(c);
    }
    for k in 0..n {
        h.update(&(commitment_indices[k] as u64).to_be_bytes());
        h.update(&(cell_indices[k] as u64).to_be_bytes());
        h.update(cells[k].as_ref());
        h.update(&proofs[k]);
    }
    from_bytes_reduce(&h.finalize())
}

/// The field elements of a cell.
fn cell_to_evals(cell: &[u8; BYTES_PER_CELL]) -> Result<Vec<Fr>, Error> {
    cell.as_chunks::<32>()
        .0
        .iter()
        .map(|b| from_bytes(b))
        .collect()
}

/// The coset shift `h` of a cell: its points are `h * w_64^j`.
fn coset_shift(s: &KzgSettings, cell_index: usize) -> Fr {
    s.domain.root(
        FIELD_ELEMENTS_PER_EXT_BLOB,
        reverse_bits(cell_index, CELL_INDEX_BITS),
    )
}

impl KzgSettings {
    /// Runs `f` with the FK20 tables, built now when not cached.
    fn with_fk20<R>(&self, f: impl FnOnce(&Fk20) -> R) -> R {
        #[cfg(any(feature = "std", test))]
        {
            f(self.fk20.get_or_init(|| Fk20::new(self)))
        }
        #[cfg(not(any(feature = "std", test)))]
        match &self.fk20 {
            Some(fk20) => f(fk20),
            None => f(&Fk20::new(self)),
        }
    }

    /// The cells of the extended blob of the polynomial with coefficients
    /// `poly`.
    pub(super) fn cells_from_coeff(&self, poly: &[Fr]) -> Vec<Cell> {
        let mut ext = poly.to_vec();
        ext.resize(FIELD_ELEMENTS_PER_EXT_BLOB, Fr::ZERO);
        self.domain.fft(&mut ext);
        bit_reverse(&mut ext);
        ext.as_chunks::<FIELD_ELEMENTS_PER_CELL>()
            .0
            .iter()
            .map(|evals| {
                let mut cell: Cell = [0u8; BYTES_PER_CELL];
                for (out, e) in cell.as_chunks_mut::<32>().0.iter_mut().zip(evals) {
                    out.copy_from_slice(&e.to_bytes());
                }
                cell
            })
            .collect()
    }

    /// The cells and cell proofs of the polynomial with coefficients `poly`.
    pub(super) fn cells_and_proofs_from_coeff(&self, poly: &[Fr]) -> Result<CellsAndProofs, Error> {
        let cells = self.cells_from_coeff(poly);
        let mut proofs = self.with_fk20(|fk20| fk20.proofs(self, poly))?;
        bit_reverse(&mut proofs);
        Ok((cells, proofs.iter().map(G1::to_compressed).collect()))
    }

    /// The coefficients of the polynomial of a blob.
    pub(super) fn blob_to_coeff(&self, blob: &[u8]) -> Result<Vec<Fr>, Error> {
        let mut poly = super::blob_to_polynomial(blob)?;
        bit_reverse(&mut poly);
        self.domain.ifft(&mut poly);
        Ok(poly)
    }

    /// Verifies a batch of cells against their commitments (see
    /// [`KzgSettings::verify_cell_kzg_proof_batch`]).
    pub(super) fn verify_cells(
        &self,
        commitments: &[[u8; 48]],
        cell_indices: &[u64],
        cells: &[Cell],
        proofs: &[[u8; 48]],
    ) -> Result<bool, Error> {
        let n = cells.len();
        if commitments.len() != n || cell_indices.len() != n || proofs.len() != n {
            return Err(Error::InvalidData);
        }
        let cell_indices = cell_indices
            .iter()
            .map(|&i| {
                usize::try_from(i)
                    .ok()
                    .filter(|&i| i < CELLS_PER_EXT_BLOB)
                    .ok_or(Error::InvalidData)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // the distinct commitments, in order of first appearance
        let mut unique: Vec<[u8; 48]> = Vec::new();
        let mut index_of = BTreeMap::new();
        let commitment_indices: Vec<usize> = commitments
            .iter()
            .map(|c| {
                *index_of.entry(*c).or_insert_with(|| {
                    unique.push(*c);
                    unique.len() - 1
                })
            })
            .collect();
        let unique_points = unique
            .iter()
            .map(|c| g1_from_bytes(c).map(|p| Affine::from_g1(&p)))
            .collect::<Result<Vec<_>, _>>()?;
        let evals = cells
            .iter()
            .map(cell_to_evals)
            .collect::<Result<Vec<_>, _>>()?;
        let proof_points = proofs
            .iter()
            .map(|p| g1_from_bytes(p).map(|p| Affine::from_g1(&p)))
            .collect::<Result<Vec<_>, _>>()?;
        if n == 0 {
            return Ok(true);
        }

        // the challenge r and its powers
        let r = cell_batch_challenge(&unique, &commitment_indices, &cell_indices, cells, proofs);
        let r_powers = powers(&r, n);

        // LL = sum_k r^k proofs[k]
        let ll = msm(&proof_points, &r_powers);

        // RLC = sum_i weights[i] commitments[i]
        let mut weights = vec![Fr::ZERO; unique.len()];
        for (&i, rk) in commitment_indices.iter().zip(&r_powers) {
            weights[i] = weights[i].add(rk);
        }
        let rlc = msm(&unique_points, &weights);

        // RLI = [sum_k r^k I_k(s)]: the evaluations are summed per cell
        // index first, then each sum is interpolated over its coset
        let mut aggregated: Vec<Option<Vec<Fr>>> = vec![None; CELLS_PER_EXT_BLOB];
        for k in 0..n {
            let agg = aggregated[cell_indices[k]]
                .get_or_insert_with(|| vec![Fr::ZERO; FIELD_ELEMENTS_PER_CELL]);
            for (a, e) in agg.iter_mut().zip(&evals[k]) {
                *a = a.add(&e.mul(&r_powers[k]));
            }
        }
        let mut interpolation = vec![Fr::ZERO; FIELD_ELEMENTS_PER_CELL];
        for (cell_index, agg) in aggregated.into_iter().enumerate() {
            let Some(mut coeff) = agg else { continue };
            // the cell lists its coset in bit-reversed order
            bit_reverse(&mut coeff);
            self.domain.ifft(&mut coeff);
            // I(x) = g(x / h) where g interpolates over the subgroup
            let h_inv = inv(&coset_shift(self, cell_index));
            let mut scale = Fr::ONE;
            for (acc, c) in interpolation.iter_mut().zip(&coeff) {
                *acc = acc.add(&c.mul(&scale));
                scale = scale.mul(&h_inv);
            }
        }
        let rli = msm(&self.g1_monomial_cell, &interpolation);

        // RLP = sum_k r^k h_k^n proofs[k]
        let weighted: Vec<Fr> = (0..n)
            .map(|k| {
                let h_pow_n = self.domain.root(
                    CELLS_PER_EXT_BLOB,
                    reverse_bits(cell_indices[k], CELL_INDEX_BITS),
                );
                r_powers[k].mul(&h_pow_n)
            })
            .collect();
        let rlp = msm(&proof_points, &weighted);

        let rl = rlc.sub(&rli).add(&rlp);
        let (ll, rl) = (ll.to_g1()?, rl.to_g1()?);
        let neg_g2 = self.g2_monomial_0.neg();
        Ok(bool::from(
            multi_pairing(&[(&ll, &self.g2_monomial_cell), (&rl, &neg_g2)]).is_identity(),
        ))
    }

    /// Recovers the polynomial coefficients of a blob from at least half of
    /// its cells (see [`KzgSettings::recover_cells_and_kzg_proofs`]).
    pub(super) fn recover_coeff(
        &self,
        cell_indices: &[u64],
        cells: &[Cell],
    ) -> Result<Vec<Fr>, Error> {
        let n = cell_indices.len();
        if cells.len() != n || !(CELLS_PER_EXT_BLOB / 2..=CELLS_PER_EXT_BLOB).contains(&n) {
            return Err(Error::InvalidData);
        }
        // strictly ascending (so without duplicates) and in range
        if cell_indices.windows(2).any(|w| w[0] >= w[1])
            || cell_indices[n - 1] >= CELLS_PER_EXT_BLOB as u64
        {
            return Err(Error::InvalidData);
        }
        let evals = cells
            .iter()
            .map(cell_to_evals)
            .collect::<Result<Vec<_>, _>>()?;

        // E(x): the known evaluations, zero where missing
        let mut present = [false; CELLS_PER_EXT_BLOB];
        let mut extended = vec![Fr::ZERO; FIELD_ELEMENTS_PER_EXT_BLOB];
        for (&i, e) in cell_indices.iter().zip(&evals) {
            let i = i as usize;
            present[i] = true;
            extended[i * FIELD_ELEMENTS_PER_CELL..(i + 1) * FIELD_ELEMENTS_PER_CELL]
                .copy_from_slice(e);
        }
        bit_reverse(&mut extended);

        // Z(x), vanishing on the missing cells: the vanishing polynomial of
        // their points in the small domain, at x^FIELD_ELEMENTS_PER_CELL
        let mut short_zero = vec![Fr::ONE];
        for (i, _) in present.iter().enumerate().filter(|(_, p)| !**p) {
            let a = self
                .domain
                .root(CELLS_PER_EXT_BLOB, reverse_bits(i, CELL_INDEX_BITS));
            let mut next = vec![Fr::ZERO; short_zero.len() + 1];
            for (j, c) in short_zero.iter().enumerate() {
                next[j + 1] = next[j + 1].add(c);
                next[j] = next[j].sub(&c.mul(&a));
            }
            short_zero = next;
        }
        let mut zero_coeff = vec![Fr::ZERO; FIELD_ELEMENTS_PER_EXT_BLOB];
        for (i, c) in short_zero.iter().enumerate() {
            zero_coeff[i * FIELD_ELEMENTS_PER_CELL] = *c;
        }
        let mut zero_eval = zero_coeff.clone();
        self.domain.fft(&mut zero_eval);

        // (E * Z)(x) agrees with (P * Z)(x) over the domain
        let mut ez: Vec<Fr> = zero_eval
            .iter()
            .zip(&extended)
            .map(|(a, b)| a.mul(b))
            .collect();
        self.domain.ifft(&mut ez);

        // P = (P * Z) / Z, over a coset where Z does not vanish
        let shift = Fr::from_u64(PRIMITIVE_ROOT);
        let shift_powers = powers(&shift, FIELD_ELEMENTS_PER_EXT_BLOB);
        for (v, s) in ez.iter_mut().zip(&shift_powers) {
            *v = v.mul(s);
        }
        self.domain.fft(&mut ez);
        for (v, s) in zero_coeff.iter_mut().zip(&shift_powers) {
            *v = v.mul(s);
        }
        self.domain.fft(&mut zero_coeff);
        batch_inv(&mut zero_coeff);
        for (v, z) in ez.iter_mut().zip(&zero_coeff) {
            *v = v.mul(z);
        }
        self.domain.ifft(&mut ez);
        let shift_inv = inv(&shift);
        let mut s = Fr::ONE;
        for v in ez.iter_mut() {
            *v = v.mul(&s);
            s = s.mul(&shift_inv);
        }
        ez.truncate(FIELD_ELEMENTS_PER_BLOB);
        Ok(ez)
    }
}
