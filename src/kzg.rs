//! KZG commitments and proofs for EIP-4844 blob transactions, and the cell
//! proofs of EIP-7594 (PeerDAS), on purecrypto's BLS12-381.
//!
//! [`KzgSettings`] holds Ethereum's trusted setup (the output of the KZG
//! ceremony, embedded in the crate) and computes and verifies:
//!
//! - EIP-4844 (Deneb), `polynomial-commitments.md`:
//!   [`blob_to_kzg_commitment`](KzgSettings::blob_to_kzg_commitment),
//!   [`compute_blob_kzg_proof`](KzgSettings::compute_blob_kzg_proof),
//!   [`verify_blob_kzg_proof`](KzgSettings::verify_blob_kzg_proof),
//!   [`verify_blob_kzg_proof_batch`](KzgSettings::verify_blob_kzg_proof_batch),
//!   [`compute_kzg_proof`](KzgSettings::compute_kzg_proof) and
//!   [`verify_kzg_proof`](KzgSettings::verify_kzg_proof);
//! - EIP-7594 (Fulu), `polynomial-commitments-sampling.md`:
//!   [`compute_cells`](KzgSettings::compute_cells),
//!   [`compute_cells_and_kzg_proofs`](KzgSettings::compute_cells_and_kzg_proofs)
//!   (with the FK20 algorithm),
//!   [`verify_cell_kzg_proof_batch`](KzgSettings::verify_cell_kzg_proof_batch)
//!   and [`recover_cells_and_kzg_proofs`](KzgSettings::recover_cells_and_kzg_proofs).
//!
//! The functions follow the consensus specifications (tag v1.6.0, commit
//! `f96d3e7acf35125295d234da4b0c67591fdef49c`) and are checked against
//! their test vectors. The names, inputs and outputs are those of the
//! specifications and of c-kzg-4844: a blob is
//! [`BYTES_PER_BLOB`] bytes of big-endian field elements, commitments and
//! proofs are compressed G1 points of 48 bytes. Malformed inputs (a field
//! element not below the modulus, a point that is not in G1, mismatched
//! counts) are errors; a proof that does not verify is `Ok(false)`.
//!
//! [`EvmBlobSidecar`](crate::EvmBlobSidecar) builds the network form of a
//! blob transaction from its blobs with these
//! ([`EvmBlobSidecar::v0_from_blobs`](crate::EvmBlobSidecar::v0_from_blobs),
//! [`EvmBlobSidecar::v1_from_blobs`](crate::EvmBlobSidecar::v1_from_blobs)).
//!
//! # Trusted setup
//!
//! The setup is c-kzg-4844's `src/trusted_setup.txt` at commit
//! `a751e2d92abcd63b01d1400789789f5ea289a8b0` (SHA-256
//! `d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7`):
//! 4096 G1 points in Lagrange form, 65 G2 points and 4096 G1 points in
//! monomial form, embedded as their compressed encodings (390 KiB).
//! [`KzgSettings::ethereum`] decodes what EIP-4844 and the cell
//! verification use (a tenth of a second or so); the FK20 tables that
//! computing cell proofs needs are built from the monomial points the first
//! time (a few seconds, see [`KzgSettings::precompute_cell_proofs`]).
//!
//! # Example
//!
//! ```
//! use outscript::kzg::{BYTES_PER_BLOB, KzgSettings};
//!
//! let kzg = KzgSettings::ethereum();
//! let mut blob = vec![0u8; BYTES_PER_BLOB];
//! blob[31] = 1; // the first field element
//! let commitment = kzg.blob_to_kzg_commitment(&blob).unwrap();
//! let proof = kzg.compute_blob_kzg_proof(&blob, &commitment).unwrap();
//! assert!(kzg.verify_blob_kzg_proof(&blob, &commitment, &proof).unwrap());
//! ```
//!
//! # Performance
//!
//! Pure Rust and variable time (everything here is public data). A
//! commitment or a blob proof is one multi-scalar multiplication of 4096
//! points; verification is two pairings. The cell proofs of a blob take
//! FK20's 128 multi-scalar multiplications of 64 points and two G1 FFTs of
//! 128 points. In a release build on one core: loading 0.1 s, a commitment
//! or a blob proof 70 ms, its verification 2 ms, the FK20 tables 2.6 s
//! (once), the cells and cell proofs of a blob 0.4 s. With `std` the FK20
//! work is spread over the available cores.

mod cells;
mod curve;
mod field;
#[cfg(test)]
mod tests;

use purecrypto::bls::{Fr, G1, G2, multi_pairing};
use purecrypto::hash::{Digest, Sha256};

use crate::Error;
use crate::prelude::*;
use curve::{Affine, msm};
use field::{Domain, batch_inv, bit_reverse, from_bytes, from_bytes_reduce, inv, is_zero, powers};

/// The number of field elements in a blob.
pub const FIELD_ELEMENTS_PER_BLOB: usize = 4096;
/// The size of an encoded field element.
pub const BYTES_PER_FIELD_ELEMENT: usize = 32;
/// The size of a blob: [`FIELD_ELEMENTS_PER_BLOB`] big-endian field
/// elements.
pub const BYTES_PER_BLOB: usize = FIELD_ELEMENTS_PER_BLOB * BYTES_PER_FIELD_ELEMENT;
/// The size of a commitment: a compressed G1 point.
pub const BYTES_PER_COMMITMENT: usize = 48;
/// The size of a proof: a compressed G1 point.
pub const BYTES_PER_PROOF: usize = 48;
/// The number of field elements in the extended blob of EIP-7594 (the
/// blob's polynomial evaluated over twice as many points).
pub const FIELD_ELEMENTS_PER_EXT_BLOB: usize = 2 * FIELD_ELEMENTS_PER_BLOB;
/// The number of field elements in a cell.
pub const FIELD_ELEMENTS_PER_CELL: usize = 64;
/// The size of a cell.
pub const BYTES_PER_CELL: usize = FIELD_ELEMENTS_PER_CELL * BYTES_PER_FIELD_ELEMENT;
/// The number of cells of an extended blob, and of cell proofs per blob.
pub const CELLS_PER_EXT_BLOB: usize = FIELD_ELEMENTS_PER_EXT_BLOB / FIELD_ELEMENTS_PER_CELL;

/// A cell: [`FIELD_ELEMENTS_PER_CELL`] big-endian field elements of the
/// extended blob.
pub type Cell = [u8; BYTES_PER_CELL];

/// The [`CELLS_PER_EXT_BLOB`] cells of an extended blob and their proofs,
/// in cell order.
pub type CellsAndProofs = (Vec<Cell>, Vec<[u8; 48]>);

/// The Fiat-Shamir domain of the blob proof challenge.
const FIAT_SHAMIR_PROTOCOL_DOMAIN: &[u8; 16] = b"FSBLOBVERIFY_V1_";
/// The Fiat-Shamir domain of the batch verification challenge.
const RANDOM_CHALLENGE_KZG_BATCH_DOMAIN: &[u8; 16] = b"RCKZGBATCH___V1_";

/// The trusted setup: the compressed G1 Lagrange points, G2 monomial points
/// and G1 monomial points of `trusted_setup.txt`, in its order.
static TRUSTED_SETUP: &[u8] = include_bytes!("kzg/trusted_setup.bin");
const NUM_G2_POINTS: usize = 65;
const G2_OFFSET: usize = FIELD_ELEMENTS_PER_BLOB * 48;
const G1_MONOMIAL_OFFSET: usize = G2_OFFSET + NUM_G2_POINTS * 96;

fn setup_g1_lagrange(i: usize) -> &'static [u8; 48] {
    TRUSTED_SETUP[i * 48..(i + 1) * 48]
        .try_into()
        .expect("48 bytes")
}

fn setup_g2_monomial(i: usize) -> &'static [u8; 96] {
    TRUSTED_SETUP[G2_OFFSET + i * 96..G2_OFFSET + (i + 1) * 96]
        .try_into()
        .expect("96 bytes")
}

fn setup_g1_monomial(i: usize) -> &'static [u8; 48] {
    let start = G1_MONOMIAL_OFFSET + i * 48;
    TRUSTED_SETUP[start..start + 48]
        .try_into()
        .expect("48 bytes")
}

/// A commitment or proof from its bytes, validated (`validate_kzg_g1`): a
/// point of G1, the point at infinity included ([`Error::InvalidPoint`]).
fn g1_from_bytes(b: &[u8; 48]) -> Result<G1, Error> {
    G1::from_compressed(b).map_err(|_| Error::InvalidPoint)
}

/// The field elements of a blob, in its (bit-reversed) order.
fn blob_to_polynomial(blob: &[u8]) -> Result<Vec<Fr>, Error> {
    if blob.len() != BYTES_PER_BLOB {
        return Err(Error::InvalidLength);
    }
    blob.as_chunks::<BYTES_PER_FIELD_ELEMENT>()
        .0
        .iter()
        .map(|b| from_bytes(b))
        .collect()
}

/// The Fiat-Shamir challenge of a blob proof (`compute_challenge`).
fn compute_challenge(blob: &[u8], commitment: &[u8; 48]) -> Fr {
    let mut h = Sha256::new();
    h.update(FIAT_SHAMIR_PROTOCOL_DOMAIN);
    h.update(&(FIELD_ELEMENTS_PER_BLOB as u128).to_be_bytes());
    h.update(blob);
    h.update(commitment);
    from_bytes_reduce(&h.finalize())
}

/// Ethereum's KZG trusted setup, decoded, with the tables the computations
/// need.
///
/// Loading it decodes the 4096 Lagrange points (about a tenth of a second
/// in a release build); keep one and share it (with `std`,
/// `KzgSettings::shared` keeps one for the whole program).
pub struct KzgSettings {
    /// The Lagrange points, in bit-reversed order (the blob's order).
    g1_lagrange_brp: Vec<Affine>,
    /// The monomial points `[tau^0] .. [tau^63]`, for cell verification.
    g1_monomial_cell: Vec<Affine>,
    /// `[tau^0]_2`, `[tau^1]_2` and `[tau^64]_2`.
    g2_monomial_0: G2,
    g2_monomial_1: G2,
    g2_monomial_cell: G2,
    /// The roots of unity of the extended blob's domain.
    domain: Domain,
    /// The roots of unity of the blob's domain, in bit-reversed order.
    roots_brp: Vec<Fr>,
    /// The FK20 tables, built on first use.
    #[cfg(any(feature = "std", test))]
    fk20: std::sync::OnceLock<cells::Fk20>,
    #[cfg(not(any(feature = "std", test)))]
    fk20: Option<cells::Fk20>,
}

impl core::fmt::Debug for KzgSettings {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KzgSettings").finish_non_exhaustive()
    }
}

impl KzgSettings {
    /// Loads Ethereum's trusted setup (the KZG ceremony output, embedded in
    /// the crate).
    pub fn ethereum() -> KzgSettings {
        let mut g1_lagrange_brp: Vec<Affine> = (0..FIELD_ELEMENTS_PER_BLOB)
            .map(|i| Affine::from_compressed_on_curve(setup_g1_lagrange(i)).expect("trusted setup"))
            .collect();
        bit_reverse(&mut g1_lagrange_brp);
        let g1_monomial_cell = (0..FIELD_ELEMENTS_PER_CELL)
            .map(|i| Affine::from_compressed_on_curve(setup_g1_monomial(i)).expect("trusted setup"))
            .collect();
        let g2 = |i| G2::from_compressed(setup_g2_monomial(i)).expect("trusted setup");
        let domain = Domain::new(FIELD_ELEMENTS_PER_EXT_BLOB);
        let mut roots_brp: Vec<Fr> = (0..FIELD_ELEMENTS_PER_BLOB)
            .map(|i| domain.root(FIELD_ELEMENTS_PER_BLOB, i))
            .collect();
        bit_reverse(&mut roots_brp);
        KzgSettings {
            g1_lagrange_brp,
            g1_monomial_cell,
            g2_monomial_0: g2(0),
            g2_monomial_1: g2(1),
            g2_monomial_cell: g2(FIELD_ELEMENTS_PER_CELL),
            domain,
            roots_brp,
            fk20: Default::default(),
        }
    }

    /// The settings shared by the whole program, loaded on first use.
    #[cfg(feature = "std")]
    pub fn shared() -> &'static KzgSettings {
        static SHARED: std::sync::OnceLock<KzgSettings> = std::sync::OnceLock::new();
        SHARED.get_or_init(KzgSettings::ethereum)
    }

    /// Builds the FK20 tables that computing cell proofs
    /// ([`compute_cells_and_kzg_proofs`](Self::compute_cells_and_kzg_proofs),
    /// [`recover_cells_and_kzg_proofs`](Self::recover_cells_and_kzg_proofs))
    /// needs: 64 G1 FFTs of 128 points over the monomial setup, about
    /// 2.6 s of computation in a release build (spread over the cores with
    /// `std`).
    ///
    /// With `std` they are built on first use anyway and kept (this only
    /// chooses when). Without `std` they are kept only when built here:
    /// otherwise each call builds them again.
    pub fn precompute_cell_proofs(&mut self) {
        #[cfg(any(feature = "std", test))]
        self.fk20.get_or_init(|| cells::Fk20::new(self));
        #[cfg(not(any(feature = "std", test)))]
        if self.fk20.is_none() {
            self.fk20 = Some(cells::Fk20::new(self));
        }
    }

    /// The KZG commitment of a blob (`blob_to_kzg_commitment`).
    ///
    /// [`Error::InvalidLength`] if the blob is not [`BYTES_PER_BLOB`]
    /// bytes, [`Error::InvalidData`] if a field element is not below the
    /// modulus.
    pub fn blob_to_kzg_commitment(&self, blob: &[u8]) -> Result<[u8; 48], Error> {
        let poly = blob_to_polynomial(blob)?;
        Ok(msm(&self.g1_lagrange_brp, &poly)
            .to_affine()
            .to_compressed())
    }

    /// The KZG proof that the blob's polynomial takes the value `y` at `z`
    /// (`compute_kzg_proof`): returns the proof and `y`.
    pub fn compute_kzg_proof(
        &self,
        blob: &[u8],
        z: &[u8; 32],
    ) -> Result<([u8; 48], [u8; 32]), Error> {
        let poly = blob_to_polynomial(blob)?;
        let z = from_bytes(z)?;
        let (proof, y) = self.compute_kzg_proof_impl(&poly, &z);
        Ok((proof, y.to_bytes()))
    }

    /// The proof that a blob matches its commitment
    /// (`compute_blob_kzg_proof`): a KZG proof at the Fiat-Shamir challenge
    /// of the blob and commitment. The commitment is validated, not
    /// checked to be the blob's.
    pub fn compute_blob_kzg_proof(
        &self,
        blob: &[u8],
        commitment: &[u8; 48],
    ) -> Result<[u8; 48], Error> {
        g1_from_bytes(commitment)?;
        let poly = blob_to_polynomial(blob)?;
        let z = compute_challenge(blob, commitment);
        Ok(self.compute_kzg_proof_impl(&poly, &z).0)
    }

    /// Verifies a KZG proof that the polynomial committed to takes the value
    /// `y` at `z` (`verify_kzg_proof`).
    pub fn verify_kzg_proof(
        &self,
        commitment: &[u8; 48],
        z: &[u8; 32],
        y: &[u8; 32],
        proof: &[u8; 48],
    ) -> Result<bool, Error> {
        let commitment = g1_from_bytes(commitment)?;
        let z = from_bytes(z)?;
        let y = from_bytes(y)?;
        let proof = g1_from_bytes(proof)?;
        Ok(self.verify_kzg_proof_impl(&commitment, &z, &y, &proof))
    }

    /// Verifies the proof that a blob matches its commitment
    /// (`verify_blob_kzg_proof`).
    pub fn verify_blob_kzg_proof(
        &self,
        blob: &[u8],
        commitment: &[u8; 48],
        proof: &[u8; 48],
    ) -> Result<bool, Error> {
        let c = g1_from_bytes(commitment)?;
        let poly = blob_to_polynomial(blob)?;
        let p = g1_from_bytes(proof)?;
        let z = compute_challenge(blob, commitment);
        let y = self.evaluate(&poly, &z);
        Ok(self.verify_kzg_proof_impl(&c, &z, &y, &p))
    }

    /// Verifies the proofs of many blobs at once
    /// (`verify_blob_kzg_proof_batch`): one random linear combination, two
    /// pairings. `true` for no blobs; [`Error::InvalidData`] when the
    /// counts differ.
    pub fn verify_blob_kzg_proof_batch<B: AsRef<[u8]>>(
        &self,
        blobs: &[B],
        commitments: &[[u8; 48]],
        proofs: &[[u8; 48]],
    ) -> Result<bool, Error> {
        let n = blobs.len();
        if commitments.len() != n || proofs.len() != n {
            return Err(Error::InvalidData);
        }
        let mut cs = Vec::with_capacity(n);
        let mut zs = Vec::with_capacity(n);
        let mut ys = Vec::with_capacity(n);
        let mut ps = Vec::with_capacity(n);
        for ((blob, c), p) in blobs.iter().zip(commitments).zip(proofs) {
            let blob = blob.as_ref();
            cs.push(Affine::from_g1(&g1_from_bytes(c)?));
            let poly = blob_to_polynomial(blob)?;
            let z = compute_challenge(blob, c);
            ys.push(self.evaluate(&poly, &z));
            zs.push(z);
            ps.push(Affine::from_g1(&g1_from_bytes(p)?));
        }
        if n == 0 {
            return Ok(true);
        }
        // r from everything verified
        let mut h = Sha256::new();
        h.update(RANDOM_CHALLENGE_KZG_BATCH_DOMAIN);
        h.update(&(FIELD_ELEMENTS_PER_BLOB as u64).to_be_bytes());
        h.update(&(n as u64).to_be_bytes());
        for k in 0..n {
            h.update(&commitments[k]);
            h.update(&zs[k].to_bytes());
            h.update(&ys[k].to_bytes());
            h.update(&proofs[k]);
        }
        let r = from_bytes_reduce(&h.finalize());
        let r_powers = powers(&r, n);
        // e(sum r^i proof_i, [s]) == e(sum r^i (C_i - [y_i]) + sum r^i z_i proof_i, [1])
        let proof_lincomb = msm(&ps, &r_powers);
        let mut points = cs;
        points.extend_from_slice(&ps);
        points.push(Affine::from_g1(&G1::generator()));
        let mut scalars = r_powers.clone();
        scalars.extend(zs.iter().zip(&r_powers).map(|(z, r)| z.mul(r)));
        let y_sum = ys
            .iter()
            .zip(&r_powers)
            .fold(Fr::ZERO, |acc, (y, r)| acc.add(&y.mul(r)));
        scalars.push(y_sum.neg());
        let rhs = msm(&points, &scalars);
        let (lhs, rhs) = (proof_lincomb.to_g1()?, rhs.to_g1()?);
        let neg_s = self.g2_monomial_1.neg();
        Ok(pairing_check(&lhs, &neg_s, &rhs, &G2::generator()))
    }

    /// The cells of a blob's extended blob (`compute_cells`), without
    /// their proofs: [`CELLS_PER_EXT_BLOB`] cells, the first half the blob
    /// itself.
    pub fn compute_cells(&self, blob: &[u8]) -> Result<Vec<Cell>, Error> {
        let poly = self.blob_to_coeff(blob)?;
        Ok(self.cells_from_coeff(&poly))
    }

    /// The cells of a blob's extended blob and their KZG proofs
    /// (`compute_cells_and_kzg_proofs`): [`CELLS_PER_EXT_BLOB`] of each,
    /// the cell proofs of the version 1 (EIP-7594) sidecar.
    ///
    /// The proofs come from the FK20 algorithm, whose tables are built
    /// from the trusted setup on first use (see
    /// [`precompute_cell_proofs`](Self::precompute_cell_proofs)).
    pub fn compute_cells_and_kzg_proofs(&self, blob: &[u8]) -> Result<CellsAndProofs, Error> {
        let poly = self.blob_to_coeff(blob)?;
        self.cells_and_proofs_from_coeff(&poly)
    }

    /// Verifies cells against the commitments of their blobs
    /// (`verify_cell_kzg_proof_batch`): `cells[k]`, the cell of index
    /// `cell_indices[k]` of the blob committed to by `commitments[k]`,
    /// proven by `proofs[k]`. The four lists have one entry per cell
    /// ([`Error::InvalidData`] otherwise, or for an index not below
    /// [`CELLS_PER_EXT_BLOB`]). `true` for no cells.
    pub fn verify_cell_kzg_proof_batch(
        &self,
        commitments: &[[u8; 48]],
        cell_indices: &[u64],
        cells: &[Cell],
        proofs: &[[u8; 48]],
    ) -> Result<bool, Error> {
        self.verify_cells(commitments, cell_indices, cells, proofs)
    }

    /// Recovers all the cells of an extended blob, and their proofs, from
    /// at least half of them (`recover_cells_and_kzg_proofs`). The indices
    /// must be ascending, without duplicates, below [`CELLS_PER_EXT_BLOB`],
    /// one per cell and at least half of them ([`Error::InvalidData`]).
    pub fn recover_cells_and_kzg_proofs(
        &self,
        cell_indices: &[u64],
        cells: &[Cell],
    ) -> Result<CellsAndProofs, Error> {
        let poly = self.recover_coeff(cell_indices, cells)?;
        self.cells_and_proofs_from_coeff(&poly)
    }

    /// The value at `z` of the polynomial with evaluations `poly` over the
    /// domain (`evaluate_polynomial_in_evaluation_form`).
    fn evaluate(&self, poly: &[Fr], z: &Fr) -> Fr {
        if let Some(i) = self.roots_brp.iter().position(|w| w == z) {
            return poly[i];
        }
        let mut denominators: Vec<Fr> = self.roots_brp.iter().map(|w| z.sub(w)).collect();
        batch_inv(&mut denominators);
        let sum = poly
            .iter()
            .zip(&self.roots_brp)
            .zip(&denominators)
            .fold(Fr::ZERO, |acc, ((p, w), d)| acc.add(&p.mul(w).mul(d)));
        let z_n = field::pow(z, &[FIELD_ELEMENTS_PER_BLOB as u64]);
        let inv_width = inv(&Fr::from_u64(FIELD_ELEMENTS_PER_BLOB as u64));
        sum.mul(&z_n.sub(&Fr::ONE)).mul(&inv_width)
    }

    /// The proof at `z` and the value there (`compute_kzg_proof_impl`):
    /// the quotient `(p(x) - y) / (x - z)` in evaluation form, committed.
    fn compute_kzg_proof_impl(&self, poly: &[Fr], z: &Fr) -> ([u8; 48], Fr) {
        let y = self.evaluate(poly, z);
        let in_domain = self.roots_brp.iter().position(|w| w == z);
        // 1 / (w_i - z), with a placeholder where z is w_i
        let mut inv_denominators: Vec<Fr> = self
            .roots_brp
            .iter()
            .map(|w| {
                let d = w.sub(z);
                if is_zero(&d) { Fr::ONE } else { d }
            })
            .collect();
        batch_inv(&mut inv_denominators);
        let mut quotient: Vec<Fr> = poly
            .iter()
            .zip(&inv_denominators)
            .map(|(p, d)| p.sub(&y).mul(d))
            .collect();
        if let Some(m) = in_domain {
            // q(z) = sum_{i != m} (p_i - y) w_i / (z (z - w_i))
            let inv_z = inv(z);
            let mut q = Fr::ZERO;
            for (i, ((p, w), d)) in poly
                .iter()
                .zip(&self.roots_brp)
                .zip(&inv_denominators)
                .enumerate()
            {
                if i != m {
                    // 1 / (z - w_i) = -1 / (w_i - z)
                    q = q.sub(&p.sub(&y).mul(w).mul(d));
                }
            }
            quotient[m] = q.mul(&inv_z);
        }
        let proof = msm(&self.g1_lagrange_brp, &quotient).to_affine();
        (proof.to_compressed(), y)
    }

    /// `e(P - [y], -[1]) * e(proof, [s - z]) == 1` (`verify_kzg_proof_impl`).
    fn verify_kzg_proof_impl(&self, commitment: &G1, z: &Fr, y: &Fr, proof: &G1) -> bool {
        let g2 = G2::generator();
        let x_minus_z = self.g2_monomial_1.sub(&g2.mul(z));
        let p_minus_y = commitment.sub(&G1::generator().mul(y));
        pairing_check(&p_minus_y, &g2.neg(), proof, &x_minus_z)
    }
}

/// `e(a1, b1) * e(a2, b2) == 1`.
fn pairing_check(a1: &G1, b1: &G2, a2: &G1, b2: &G2) -> bool {
    bool::from(multi_pairing(&[(a1, b1), (a2, b2)]).is_identity())
}

/// The settings the tests share (loaded once per test binary).
#[cfg(test)]
pub(crate) fn test_settings() -> &'static KzgSettings {
    tests::settings()
}
