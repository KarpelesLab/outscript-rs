//! The network form of an EIP-4844 blob transaction: the signed transaction
//! wrapped with its blobs, their KZG commitments and their proofs, as
//! `eth_sendRawTransaction` takes it and the peer-to-peer network carries it.
//!
//! Two wrappers exist (sources: [EIP-4844], "Networking"; [EIP-7594],
//! "Networking"; go-ethereum `core/types/tx_blob.go` at commit
//! `9faf70a4ae5a47c570572d2cb38a75b38b0470a3`, `blobTxWithBlobsV0`/`V1` and
//! `BlobTx.decode`):
//!
//! - version 0, before Osaka: `0x03 || rlp([tx_payload_body, blobs,
//!   commitments, proofs])`, one proof per blob;
//! - version 1, from Osaka (Fusaka) on: `0x03 || rlp([tx_payload_body,
//!   wrapper_version, blobs, commitments, cell_proofs])` with
//!   `wrapper_version` 1 and [`CELL_PROOFS_PER_BLOB`] cell proofs per blob,
//!   those of the first blob first.
//!
//! `tx_payload_body` is the RLP list of the signed transaction, `[chain_id,
//! nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value,
//! data, access_list, max_fee_per_blob_gas, blob_versioned_hashes, y_parity,
//! r, s]`: the canonical form without its type byte. The two wrappers are
//! told apart by their second element, a list of blobs in version 0 and the
//! version number in version 1.
//!
//! [EIP-4844]: https://eips.ethereum.org/EIPS/eip-4844
//! [EIP-7594]: https://eips.ethereum.org/EIPS/eip-7594

use super::*;

use crate::hash::sha256_once;

/// The size of a blob: 4096 field elements of 32 bytes.
pub const BLOB_SIZE: usize = 131_072;

/// The number of cell proofs per blob in a version 1 (EIP-7594) sidecar:
/// one for each cell of the extended blob.
pub const CELL_PROOFS_PER_BLOB: usize = 128;

/// The version byte of a versioned hash for a KZG commitment.
const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

/// The blobs of an EIP-4844 transaction, with their KZG commitments and
/// proofs, which its network form carries (see [`EvmTx::to_network_bytes`]).
///
/// With the `kzg` feature, `EvmBlobSidecar::v0_from_blobs` and
/// `EvmBlobSidecar::v1_from_blobs` compute the commitments and proofs from
/// the blobs (with the `kzg` module and Ethereum's trusted setup), and
/// `EvmBlobSidecar::verify_kzg_proofs` verifies them. Otherwise they are
/// taken as opaque bytes, from a KZG library such as c-kzg-4844
/// (`blob_to_kzg_commitment`, `compute_blob_kzg_proof`,
/// `compute_cells_and_kzg_proofs`). What [`check`](Self::check) checks is
/// the shape: the sizes, the counts, and that each commitment matches the
/// versioned hash the transaction names its blob by.
///
/// With `serde`, the JSON form of [`EvmTx`] carries the sidecar as
/// go-ethereum does: `blobs`, `commitments` and `proofs` arrays of `0x`
/// hex, with no version (128 proofs per blob make it a version 1 sidecar).
///
/// ```
/// use outscript::{EvmBlobSidecar, EvmTx};
/// use outscript::crypto::secp256k1::SecpPrivateKey;
///
/// // the zero blob commits to the point at infinity, and so does its proof
/// let mut infinity = [0u8; 48];
/// infinity[0] = 0xc0;
/// let sidecar = EvmBlobSidecar::v0(vec![vec![0; 131_072]], vec![infinity], vec![infinity]);
/// let mut tx = EvmTx::eip4844(
///     1,                                            // chain id
///     3,                                            // nonce
///     "0x2AeB8ADD8337360E088B7D9ce4e857b9BE60f3a7", // to
///     0u64,                                         // value, in wei
///     21_000,                                       // gas limit
///     20_000_000_000u64,                            // max fee per gas
///     1_000_000_000u64,                             // max priority fee per gas
///     1_000_000_000u64,                             // max fee per blob gas
///     sidecar.versioned_hashes(),
/// )
/// .with_blob_sidecar(sidecar);
/// tx.sign(&SecpPrivateKey::from_bytes(&[7; 32]).unwrap()).unwrap();
/// // for eth_sendRawTransaction
/// let raw = tx.to_network_bytes().unwrap();
/// let (parsed, hash) = (EvmTx::parse_network_transaction(&raw).unwrap(), tx.hash().unwrap());
/// assert_eq!(parsed.hash().unwrap(), hash);
/// ```
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EvmBlobSidecar {
    /// The wrapper version: [`EvmBlobSidecar::VERSION_EIP4844`] (one proof
    /// per blob) or [`EvmBlobSidecar::VERSION_EIP7594`] (cell proofs).
    pub version: u8,
    /// The blobs, [`BLOB_SIZE`] bytes each.
    pub blobs: Vec<Vec<u8>>,
    /// The KZG commitment of each blob.
    pub commitments: Vec<[u8; 48]>,
    /// The KZG proofs: one per blob in version 0, [`CELL_PROOFS_PER_BLOB`]
    /// per blob in version 1, in blob order.
    pub proofs: Vec<[u8; 48]>,
}

impl core::fmt::Debug for EvmBlobSidecar {
    /// Leaves out the blobs' bytes, only counting them.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let hex = |v: &[[u8; 48]]| -> Vec<String> { v.iter().map(crate::hexstr::encode).collect() };
        f.debug_struct("EvmBlobSidecar")
            .field("version", &self.version)
            .field("blobs", &self.blobs.len())
            .field("commitments", &hex(&self.commitments))
            .field("proofs", &self.proofs.len())
            .finish()
    }
}

impl EvmBlobSidecar {
    /// The EIP-4844 wrapper, without a version number: one proof per blob.
    /// Nodes stopped taking it from Osaka on.
    pub const VERSION_EIP4844: u8 = 0;
    /// The EIP-7594 (PeerDAS) wrapper, from Osaka on: version 1,
    /// [`CELL_PROOFS_PER_BLOB`] cell proofs per blob.
    pub const VERSION_EIP7594: u8 = 1;

    /// A version 0 (EIP-4844) sidecar: the `blobs`, their `commitments` and
    /// one blob proof for each.
    pub fn v0(blobs: Vec<Vec<u8>>, commitments: Vec<[u8; 48]>, proofs: Vec<[u8; 48]>) -> Self {
        EvmBlobSidecar {
            version: Self::VERSION_EIP4844,
            blobs,
            commitments,
            proofs,
        }
    }

    /// A version 1 (EIP-7594) sidecar: the `blobs`, their `commitments` and
    /// the [`CELL_PROOFS_PER_BLOB`] cell proofs of each blob, flattened in
    /// blob order.
    pub fn v1(blobs: Vec<Vec<u8>>, commitments: Vec<[u8; 48]>, cell_proofs: Vec<[u8; 48]>) -> Self {
        EvmBlobSidecar {
            version: Self::VERSION_EIP7594,
            blobs,
            commitments,
            proofs: cell_proofs,
        }
    }

    /// The versioned hash that names a blob by its KZG `commitment`:
    /// `0x01 || sha256(commitment)[1..]` (EIP-4844 `kzg_to_versioned_hash`).
    ///
    /// ```
    /// use outscript::EvmBlobSidecar;
    ///
    /// let mut infinity = [0u8; 48]; // the zero blob's commitment
    /// infinity[0] = 0xc0;
    /// let hash = EvmBlobSidecar::versioned_hash(&infinity);
    /// assert_eq!(hash[0], 0x01);
    /// ```
    pub fn versioned_hash(commitment: &[u8; 48]) -> [u8; 32] {
        let mut h = sha256_once(commitment);
        h[0] = VERSIONED_HASH_VERSION_KZG;
        h
    }

    /// The versioned hashes of the commitments, in order: the
    /// `blob_versioned_hashes` of the transaction that carries them.
    pub fn versioned_hashes(&self) -> Vec<[u8; 32]> {
        self.commitments.iter().map(Self::versioned_hash).collect()
    }

    /// The number of proofs each blob has in this version.
    fn proofs_per_blob(&self) -> Result<usize, Error> {
        match self.version {
            Self::VERSION_EIP4844 => Ok(1),
            Self::VERSION_EIP7594 => Ok(CELL_PROOFS_PER_BLOB),
            v => Err(Error::UnsupportedVersion(v)),
        }
    }

    /// Checks the sidecar against the `versioned_hashes` of its
    /// transaction: a known version ([`Error::UnsupportedVersion`]), blobs
    /// of [`BLOB_SIZE`] bytes ([`Error::InvalidLength`]), one blob and one
    /// commitment per versioned hash and as many proofs as the version
    /// needs ([`Error::InvalidData`]), and each versioned hash that of its
    /// commitment ([`Error::InvalidData`]).
    ///
    /// The KZG proofs are not verified: that needs the trusted setup (see
    /// `EvmBlobSidecar::verify_kzg_proofs`, with the `kzg` feature).
    pub fn check(&self, versioned_hashes: &[[u8; 32]]) -> Result<(), Error> {
        let per_blob = self.proofs_per_blob()?;
        let n = versioned_hashes.len();
        if self.blobs.len() != n
            || self.commitments.len() != n
            || Some(self.proofs.len()) != n.checked_mul(per_blob)
        {
            return Err(Error::InvalidData);
        }
        if self.blobs.iter().any(|b| b.len() != BLOB_SIZE) {
            return Err(Error::InvalidLength);
        }
        if self
            .commitments
            .iter()
            .zip(versioned_hashes)
            .any(|(c, h)| Self::versioned_hash(c) != *h)
        {
            return Err(Error::InvalidData);
        }
        Ok(())
    }

    /// The RLP elements of the wrapper after the transaction: the version
    /// (version 1 only), the blobs, the commitments and the proofs.
    fn rlp_items(&self) -> Vec<RlpItem> {
        let list48 =
            |v: &[[u8; 48]]| RlpItem::List(v.iter().map(|x| RlpItem::Bytes(x.to_vec())).collect());
        let mut items = Vec::with_capacity(4);
        if self.version != Self::VERSION_EIP4844 {
            items.push(RlpItem::uint(u64::from(self.version)));
        }
        items.push(RlpItem::List(
            self.blobs
                .iter()
                .map(|b| RlpItem::Bytes(b.clone()))
                .collect(),
        ));
        items.push(list48(&self.commitments));
        items.push(list48(&self.proofs));
        items
    }

    /// The sidecar from the RLP elements of a wrapper after the
    /// transaction. Its shape is checked against the transaction by
    /// [`check`](Self::check).
    fn from_rlp_items(items: &[RlpItem]) -> Result<Self, Error> {
        let (version, rest) = match items {
            [RlpItem::List(_), ..] => (Self::VERSION_EIP4844, items),
            [RlpItem::Bytes(v), rest @ ..] => match v.as_slice() {
                // a version 0 is not written: the wrapper has no version
                [] => return Err(Error::UnsupportedVersion(0)),
                &[v] => (v, rest),
                _ => return Err(Error::InvalidData),
            },
            [] => return Err(Error::InvalidFieldCount),
        };
        let [blobs, commitments, proofs] = rest else {
            return Err(Error::InvalidFieldCount);
        };
        fn list(item: &RlpItem) -> Result<&[RlpItem], Error> {
            item.as_list().ok_or(Error::InvalidData)
        }
        let list48 = |item: &RlpItem| -> Result<Vec<[u8; 48]>, Error> {
            list(item)?
                .iter()
                .map(|x| field_bytes(x)?.try_into().map_err(|_| Error::InvalidLength))
                .collect()
        };
        let sidecar = EvmBlobSidecar {
            version,
            blobs: list(blobs)?
                .iter()
                .map(|b| field_bytes(b).map(<[u8]>::to_vec))
                .collect::<Result<_, _>>()?,
            commitments: list48(commitments)?,
            proofs: list48(proofs)?,
        };
        sidecar.proofs_per_blob()?;
        Ok(sidecar)
    }
}

#[cfg(feature = "kzg")]
impl EvmBlobSidecar {
    /// A version 0 (EIP-4844) sidecar for `blobs`: the KZG commitment of
    /// each blob and its blob proof, computed with `kzg`.
    ///
    /// Each blob is [`BLOB_SIZE`] bytes of field elements below the BLS
    /// modulus ([`Error::InvalidLength`], [`Error::InvalidData`]).
    ///
    /// ```
    /// use outscript::EvmBlobSidecar;
    /// use outscript::kzg::KzgSettings;
    ///
    /// let kzg = KzgSettings::ethereum();
    /// let mut blob = vec![0u8; 131_072];
    /// blob[..12].copy_from_slice(b"\0hello blobs"); // keep each first byte low
    /// let sidecar = EvmBlobSidecar::v0_from_blobs(&kzg, vec![blob]).unwrap();
    /// assert!(sidecar.verify_kzg_proofs(&kzg).unwrap());
    /// // the transaction names its blobs by sidecar.versioned_hashes()
    /// ```
    pub fn v0_from_blobs(
        kzg: &crate::kzg::KzgSettings,
        blobs: Vec<Vec<u8>>,
    ) -> Result<Self, Error> {
        let mut commitments = Vec::with_capacity(blobs.len());
        let mut proofs = Vec::with_capacity(blobs.len());
        for blob in &blobs {
            let commitment = kzg.blob_to_kzg_commitment(blob)?;
            proofs.push(kzg.compute_blob_kzg_proof(blob, &commitment)?);
            commitments.push(commitment);
        }
        Ok(Self::v0(blobs, commitments, proofs))
    }

    /// A version 1 (EIP-7594) sidecar for `blobs`: the KZG commitment of
    /// each blob and its [`CELL_PROOFS_PER_BLOB`] cell proofs, computed with
    /// `kzg` (the FK20 tables are built on first use: see
    /// `KzgSettings::precompute_cell_proofs`).
    ///
    /// Each blob is [`BLOB_SIZE`] bytes of field elements below the BLS
    /// modulus ([`Error::InvalidLength`], [`Error::InvalidData`]).
    pub fn v1_from_blobs(
        kzg: &crate::kzg::KzgSettings,
        blobs: Vec<Vec<u8>>,
    ) -> Result<Self, Error> {
        let mut commitments = Vec::with_capacity(blobs.len());
        let mut proofs = Vec::with_capacity(blobs.len() * CELL_PROOFS_PER_BLOB);
        for blob in &blobs {
            commitments.push(kzg.blob_to_kzg_commitment(blob)?);
            proofs.extend(kzg.compute_cells_and_kzg_proofs(blob)?.1);
        }
        Ok(Self::v1(blobs, commitments, proofs))
    }

    /// Verifies the KZG proofs of the sidecar with `kzg`, as a node does:
    /// in version 0 the blob proofs (`verify_blob_kzg_proof_batch`), in
    /// version 1 the cell proofs of every cell of every blob
    /// (`verify_cell_kzg_proof_batch`). `Ok(false)` when a proof does not
    /// verify; an error when the sidecar is malformed (as
    /// [`check`](Self::check) finds it) or holds an encoding that is not a
    /// field element or a point of G1.
    pub fn verify_kzg_proofs(&self, kzg: &crate::kzg::KzgSettings) -> Result<bool, Error> {
        self.check(&self.versioned_hashes())?;
        if self.version == Self::VERSION_EIP4844 {
            return kzg.verify_blob_kzg_proof_batch(&self.blobs, &self.commitments, &self.proofs);
        }
        let n = self.blobs.len() * CELL_PROOFS_PER_BLOB;
        let mut commitments = Vec::with_capacity(n);
        let mut indices = Vec::with_capacity(n);
        let mut cells = Vec::with_capacity(n);
        for (blob, commitment) in self.blobs.iter().zip(&self.commitments) {
            cells.extend(kzg.compute_cells(blob)?);
            commitments.extend(core::iter::repeat_n(*commitment, CELL_PROOFS_PER_BLOB));
            indices.extend(0..CELL_PROOFS_PER_BLOB as u64);
        }
        kzg.verify_cell_kzg_proof_batch(&commitments, &indices, &cells, &self.proofs)
    }
}

impl EvmTx {
    /// Serializes the transaction in its network form, the one
    /// `eth_sendRawTransaction` takes.
    ///
    /// For a blob transaction (EIP-4844) that is the signed transaction
    /// wrapped with its [`blob_sidecar`](Self::blob_sidecar), which must be
    /// there ([`Error::InvalidData`] otherwise) and match the transaction's
    /// versioned hashes (see [`EvmBlobSidecar::check`]); the transaction
    /// must be signed ([`Error::NotSigned`]). Its [`hash`](Self::hash) stays
    /// that of the canonical form.
    ///
    /// Every other type has no network form of its own: this is
    /// [`to_bytes`](Self::to_bytes), and a sidecar on it is refused
    /// ([`Error::InvalidData`]).
    pub fn to_network_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.tx_type != EvmTxType::Eip4844 {
            if self.blob_sidecar.is_some() {
                return Err(Error::InvalidData);
            }
            return self.to_bytes();
        }
        let sidecar = self.blob_sidecar.as_ref().ok_or(Error::InvalidData)?;
        if !self.signed {
            return Err(Error::NotSigned);
        }
        sidecar.check(&self.blob_versioned_hashes)?;
        let mut items = vec![RlpItem::List(self.signed_fields()?)];
        items.extend(sidecar.rlp_items());
        let mut out = vec![self.tx_type.type_value()];
        out.extend_from_slice(&rlp::encode_list(&items));
        Ok(out)
    }

    /// Parses a transaction in its network form, as
    /// `eth_sendRawTransaction` takes it.
    ///
    /// A blob transaction (type 3) must be the network form, version 0 or
    /// 1, of a signed transaction: its sidecar, checked as
    /// [`EvmBlobSidecar::check`] does, is kept in
    /// [`blob_sidecar`](Self::blob_sidecar). Its canonical form, without
    /// the blobs, is refused here and read by
    /// [`parse_transaction`](Self::parse_transaction). Every other type is
    /// read as [`parse_transaction`](Self::parse_transaction) does.
    pub fn parse_network_transaction(buf: &[u8]) -> Result<EvmTx, Error> {
        let Some(payload) = buf.strip_prefix(&[EvmTxType::Eip4844.type_value()]) else {
            return Self::parse_transaction(buf);
        };
        let dec = rlp::decode(payload).map_err(Error::from)?;
        let [RlpItem::List(outer)] = dec.as_slice() else {
            return Err(Error::InvalidData);
        };
        let [RlpItem::List(fields), rest @ ..] = outer.as_slice() else {
            // the canonical form, or nothing
            return Err(Error::InvalidData);
        };
        let mut tx = Self::from_fields(EvmTxType::Eip4844, fields)?;
        if !tx.signed {
            return Err(Error::NotSigned);
        }
        let sidecar = EvmBlobSidecar::from_rlp_items(rest)?;
        sidecar.check(&tx.blob_versioned_hashes)?;
        tx.blob_sidecar = Some(sidecar);
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TO: &str = "0x2aeb8add8337360e088b7d9ce4e857b9be60f3a7";

    /// The point at infinity, compressed: the KZG commitment of the zero
    /// blob, and its proofs.
    fn infinity() -> [u8; 48] {
        let mut p = [0u8; 48];
        p[0] = 0xc0;
        p
    }

    fn key() -> SecpPrivateKey {
        SecpPrivateKey::from_bytes(&[7; 32]).unwrap()
    }

    /// A fixture of `testdata/evm_blob_network.json`, with `blob` in place
    /// of the blob it leaves out.
    fn fixture(version: &str, blob: &[u8]) -> (serde_json::Value, Vec<u8>) {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/evm_blob_network.json")).unwrap();
        let j = all[version].clone();
        let mut raw = hex::decode(j["prefix"].as_str().unwrap()).unwrap();
        raw.extend_from_slice(blob);
        raw.extend_from_slice(&hex::decode(j["suffix"].as_str().unwrap()).unwrap());
        (j, raw)
    }

    /// Checks a parsed network form against its bytes: it serializes back
    /// to them, and its canonical form is the transaction they wrap, with
    /// the same hash.
    fn check_network(raw: &[u8]) -> EvmTx {
        let tx = EvmTx::parse_network_transaction(raw).unwrap();
        assert_eq!(tx.tx_type, EvmTxType::Eip4844);
        assert!(tx.signed);
        assert_eq!(tx.to_network_bytes().unwrap(), raw);
        // 0x03, the outer list's header (a length of 3 bytes: 0xfa), then
        // the signed transaction's list, as in the canonical form
        let canonical = tx.to_bytes().unwrap();
        assert_eq!(raw[1], 0xfa);
        assert_eq!(canonical[0], 0x03);
        assert_eq!(&raw[5..5 + canonical.len() - 1], &canonical[1..]);
        let parsed = EvmTx::parse_transaction(&canonical).unwrap();
        assert!(parsed.blob_sidecar.is_none());
        assert_eq!(parsed.hash().unwrap(), tx.hash().unwrap());
        assert_eq!(tx.hash().unwrap(), keccak256_once(&canonical));
        parsed.sender_address().unwrap();
        tx
    }

    /// alloy's `4844rlp/0.rlp`: a version 0 wrapper around the zero blob.
    #[test]
    fn network_v0_fixture() {
        let (j, raw) = fixture("v0", &[0; BLOB_SIZE]);
        assert_eq!(
            hex::encode(sha256_once(&raw)),
            j["raw_sha256"].as_str().unwrap()
        );
        let tx = check_network(&raw);
        let sidecar = tx.blob_sidecar.as_ref().unwrap();
        assert_eq!(sidecar.version, EvmBlobSidecar::VERSION_EIP4844);
        assert_eq!(sidecar.blobs, [vec![0; BLOB_SIZE]]);
        // the zero blob commits to the point at infinity, and the
        // transaction names it by the versioned hash of that
        assert_eq!(sidecar.commitments, [infinity()]);
        assert_eq!(sidecar.proofs, [infinity()]);
        assert_eq!(
            tx.blob_versioned_hashes,
            [EvmBlobSidecar::versioned_hash(&infinity())]
        );
        assert_eq!(
            hex::encode(tx.blob_versioned_hashes[0]),
            "010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014"
        );
    }

    /// alloy's `7594rlp/1.rlp`: a version 1 wrapper, here around a stand-in
    /// blob (the fixture's is not kept). Commitment, cell proofs and
    /// transaction are the fixture's.
    #[test]
    fn network_v1_fixture() {
        let (_, raw) = fixture("v1", &[0x11; BLOB_SIZE]);
        let tx = check_network(&raw);
        assert_eq!(tx.chain_id, 11_155_111); // Sepolia
        let sidecar = tx.blob_sidecar.as_ref().unwrap();
        assert_eq!(sidecar.version, EvmBlobSidecar::VERSION_EIP7594);
        assert_eq!(sidecar.blobs.len(), 1);
        assert_eq!(sidecar.proofs.len(), CELL_PROOFS_PER_BLOB);
        assert_eq!(sidecar.versioned_hashes(), tx.blob_versioned_hashes);
        // the version byte follows the transaction
        let canonical_len = tx.to_bytes().unwrap().len();
        assert_eq!(raw[5 + canonical_len - 1], 0x01);
    }

    fn blob_tx(sidecar: EvmBlobSidecar) -> EvmTx {
        let mut tx = EvmTx::eip4844(
            1,
            3,
            TO,
            0u64,
            21_000,
            30u64,
            2u64,
            9u64,
            sidecar.versioned_hashes(),
        )
        .with_blob_sidecar(sidecar);
        tx.sign(&key()).unwrap();
        tx
    }

    fn v0(n: usize) -> EvmBlobSidecar {
        EvmBlobSidecar::v0(
            (0..n).map(|i| vec![i as u8; BLOB_SIZE]).collect(),
            (0..n).map(|i| [i as u8 + 1; 48]).collect(),
            vec![infinity(); n],
        )
    }

    fn v1(n: usize) -> EvmBlobSidecar {
        EvmBlobSidecar::v1(
            (0..n).map(|i| vec![i as u8; BLOB_SIZE]).collect(),
            (0..n).map(|i| [i as u8 + 1; 48]).collect(),
            vec![infinity(); n * CELL_PROOFS_PER_BLOB],
        )
    }

    #[test]
    fn network_sign_roundtrip() {
        for sidecar in [v0(1), v0(2), v1(1), v1(3)] {
            let tx = blob_tx(sidecar.clone());
            let raw = tx.to_network_bytes().unwrap();
            let parsed = check_network(&raw);
            assert_eq!(parsed.blob_sidecar, Some(sidecar));
            assert_eq!(
                parsed.sender_address().unwrap(),
                tx.sender_address().unwrap()
            );
        }
        // other types: the network form is the canonical one
        let mut tx = EvmTx::eip1559(1, 7, TO, 5u64, 21_000, 30u64, 2u64);
        tx.sign(&key()).unwrap();
        let raw = tx.to_network_bytes().unwrap();
        assert_eq!(raw, tx.to_bytes().unwrap());
        let parsed = EvmTx::parse_network_transaction(&raw).unwrap();
        assert_eq!(parsed.hash().unwrap(), tx.hash().unwrap());
        assert!(parsed.blob_sidecar.is_none());
    }

    #[test]
    fn network_debug_leaves_blobs_out() {
        let text = format!("{:?}", blob_tx(v1(2)));
        assert!(text.len() < 4096, "{}", text.len());
        assert!(text.contains("blobs: 2"));
    }

    #[test]
    fn network_encoding_checked() {
        let with = |f: &dyn Fn(&mut EvmBlobSidecar)| {
            let mut tx = blob_tx(v1(2));
            f(tx.blob_sidecar.as_mut().unwrap());
            tx.to_network_bytes()
        };
        type Change<'a> = &'a dyn Fn(&mut EvmBlobSidecar);
        let cases: [(Change, Error); 8] = [
            (&|s| s.version = 2, Error::UnsupportedVersion(2)),
            (&|s| s.version = 0, Error::InvalidData), // 256 proofs for 2 blobs
            (
                &|s| s.blobs[1].pop().map(drop).unwrap(),
                Error::InvalidLength,
            ),
            (&|s| s.blobs[0].push(0), Error::InvalidLength),
            (&|s| s.blobs.truncate(1), Error::InvalidData),
            (&|s| s.commitments.truncate(1), Error::InvalidData),
            (&|s| s.proofs.truncate(255), Error::InvalidData),
            (&|s| s.commitments[1][47] ^= 1, Error::InvalidData),
        ];
        for (i, (f, err)) in cases.into_iter().enumerate() {
            assert_eq!(with(f), Err(err), "case {i}");
        }
        let mut tx = blob_tx(v0(1));
        tx.blob_sidecar.as_mut().unwrap().proofs.push(infinity());
        assert_eq!(tx.to_network_bytes(), Err(Error::InvalidData));

        // a blob transaction needs its sidecar and its signature
        let mut tx = blob_tx(v0(1));
        tx.blob_sidecar = None;
        assert_eq!(tx.to_network_bytes(), Err(Error::InvalidData));
        // but its canonical form does not need the sidecar
        tx.to_bytes().unwrap();
        let mut tx = blob_tx(v0(1));
        tx.signed = false;
        assert_eq!(tx.to_network_bytes(), Err(Error::NotSigned));
        // and no other type takes one
        let mut tx = EvmTx::eip1559(1, 7, TO, 5u64, 21_000, 30u64, 2u64).with_blob_sidecar(v0(1));
        tx.sign(&key()).unwrap();
        assert_eq!(tx.to_network_bytes(), Err(Error::InvalidData));
        tx.to_bytes().unwrap();
    }

    /// The network form of `tx` with its wrapper elements after the
    /// transaction changed by `f`.
    fn reencode(tx: &EvmTx, f: impl FnOnce(&mut Vec<RlpItem>)) -> Vec<u8> {
        let raw = tx.to_network_bytes().unwrap();
        let mut dec = rlp::decode(&raw[1..]).unwrap();
        let RlpItem::List(items) = &mut dec[0] else {
            panic!()
        };
        f(items);
        let mut out = vec![0x03];
        out.extend_from_slice(&dec[0].encode());
        out
    }

    #[test]
    fn network_parse_rejects_malformed() {
        let parse = |raw: &[u8]| EvmTx::parse_network_transaction(raw).map(drop);
        let tx0 = blob_tx(v0(1));
        let tx1 = blob_tx(v1(1));
        // unchanged, it parses
        parse(&reencode(&tx1, |_| {})).unwrap();

        // the canonical form is not the network form
        assert_eq!(parse(&tx0.to_bytes().unwrap()), Err(Error::InvalidData));
        // an unsigned transaction is never sent
        let unsigned = reencode(&tx0, |items| {
            let RlpItem::List(f) = &mut items[0] else {
                panic!()
            };
            f.truncate(11);
        });
        assert_eq!(parse(&unsigned), Err(Error::NotSigned));
        // versions: 0 is not written, 2 does not exist, and it is one byte
        for (version, err) in [
            (vec![], Error::UnsupportedVersion(0)),
            (vec![2], Error::UnsupportedVersion(2)),
            (vec![1, 0], Error::InvalidData),
        ] {
            let raw = reencode(&tx1, |items| items[1] = RlpItem::Bytes(version));
            assert_eq!(parse(&raw), Err(err));
        }
        // a version 1 wrapper with one proof per blob, or the other way round
        let raw = reencode(&tx0, |items| items.insert(1, RlpItem::uint(1)));
        assert_eq!(parse(&raw), Err(Error::InvalidData));
        let raw = reencode(&tx1, |items| drop(items.remove(1)));
        assert_eq!(parse(&raw), Err(Error::InvalidData));
        // a missing or extra element
        let raw = reencode(&tx0, |items| drop(items.pop()));
        assert_eq!(parse(&raw), Err(Error::InvalidFieldCount));
        let raw = reencode(&tx1, |items| items.push(RlpItem::List(vec![])));
        assert_eq!(parse(&raw), Err(Error::InvalidFieldCount));
        let raw = reencode(&tx0, |items| items.truncate(1));
        assert_eq!(parse(&raw), Err(Error::InvalidFieldCount));
        // a short commitment or proof, a short blob, a blob that is a list
        let short = |i: usize| {
            move |items: &mut Vec<RlpItem>| {
                let RlpItem::List(l) = &mut items[i] else {
                    panic!()
                };
                l[0] = RlpItem::Bytes(vec![0xc0; 47]);
            }
        };
        assert_eq!(parse(&reencode(&tx0, short(1))), Err(Error::InvalidLength));
        assert_eq!(parse(&reencode(&tx0, short(2))), Err(Error::InvalidLength));
        assert_eq!(parse(&reencode(&tx1, short(4))), Err(Error::InvalidLength));
        let raw = reencode(&tx0, |items| {
            items[1] = RlpItem::List(vec![RlpItem::List(vec![])]);
        });
        assert_eq!(parse(&raw), Err(Error::InvalidData));
        // a commitment that is not the one the transaction names
        let raw = reencode(&tx0, |items| {
            items[2] = RlpItem::List(vec![RlpItem::Bytes(vec![0xc1; 48])]);
        });
        assert_eq!(parse(&raw), Err(Error::InvalidData));
        // truncated, or with bytes after it
        let raw = tx1.to_network_bytes().unwrap();
        assert!(parse(&raw[..raw.len() - 1]).is_err());
        let mut long = raw.clone();
        long.push(0);
        assert!(parse(&long).is_err());
        assert!(parse(&[0x03]).is_err());
    }

    /// alloy's `4844rlp/11.rlp`, a mainnet transaction, around a stand-in
    /// blob: its hash and sender are those a node gives.
    #[test]
    fn network_v0_mainnet_fixture() {
        let (j, raw) = fixture("v0_mainnet", &[0x22; BLOB_SIZE]);
        let tx = check_network(&raw);
        assert_eq!(
            format!("0x{}", hex::encode(tx.hash().unwrap())),
            j["hash"].as_str().unwrap()
        );
        assert_eq!(
            tx.sender_address().unwrap().to_lowercase(),
            j["from"].as_str().unwrap()
        );
        let sidecar = tx.blob_sidecar.as_ref().unwrap();
        assert_eq!(sidecar.version, EvmBlobSidecar::VERSION_EIP4844);
        assert_eq!(sidecar.proofs.len(), 1);
        assert_eq!(sidecar.versioned_hashes(), tx.blob_versioned_hashes);
    }

    /// Sidecars built from blobs verify, keep verifying through the
    /// network form, and stop verifying when a byte changes.
    #[cfg(feature = "kzg")]
    #[test]
    fn sidecar_from_blobs() {
        let kzg = crate::kzg::test_settings();
        // alloy's version 0 fixture: the zero blob, its commitment and proof
        let (_, raw) = fixture("v0", &[0; BLOB_SIZE]);
        let tx = EvmTx::parse_network_transaction(&raw).unwrap();
        assert_eq!(tx.blob_sidecar.unwrap().verify_kzg_proofs(kzg), Ok(true));

        let mut blob = vec![0u8; BLOB_SIZE];
        for (i, fe) in blob.chunks_mut(32).enumerate() {
            fe[24..].copy_from_slice(&(i as u64 * 0x9e37_79b9).to_be_bytes());
        }
        let blobs = vec![blob, vec![0; BLOB_SIZE]];
        let v0 = EvmBlobSidecar::v0_from_blobs(kzg, blobs.clone()).unwrap();
        let v1 = EvmBlobSidecar::v1_from_blobs(kzg, blobs.clone()).unwrap();
        assert_eq!(v0.commitments, v1.commitments);
        assert_eq!(v1.commitments[1], infinity());
        assert_eq!(v1.proofs.len(), 2 * CELL_PROOFS_PER_BLOB);
        for sidecar in [v0, v1] {
            assert_eq!(sidecar.verify_kzg_proofs(kzg), Ok(true));
            let tx = blob_tx(sidecar.clone());
            let parsed = EvmTx::parse_network_transaction(&tx.to_network_bytes().unwrap()).unwrap();
            let parsed = parsed.blob_sidecar.unwrap();
            assert_eq!(parsed.verify_kzg_proofs(kzg), Ok(true));
            // another blob, or a proof of another blob
            let mut bad = sidecar.clone();
            bad.blobs[0][100] ^= 1;
            assert_eq!(bad.verify_kzg_proofs(kzg), Ok(false));
            let mut bad = sidecar.clone();
            let last = bad.proofs.len() - 1;
            bad.proofs.swap(0, last);
            assert_eq!(bad.verify_kzg_proofs(kzg), Ok(false));
            // malformed: a field element above the modulus, a point off G1
            let mut bad = sidecar.clone();
            bad.blobs[1][0] = 0xff;
            assert_eq!(bad.verify_kzg_proofs(kzg), Err(Error::InvalidData));
            let mut bad = sidecar;
            bad.proofs[0] = [0x80; 48];
            assert_eq!(bad.verify_kzg_proofs(kzg), Err(Error::InvalidPoint));
        }
        let mut big = blobs;
        big[0][0] = 0x80;
        assert_eq!(
            EvmBlobSidecar::v0_from_blobs(kzg, big.clone()),
            Err(Error::InvalidData)
        );
        big[0].pop();
        assert_eq!(
            EvmBlobSidecar::v1_from_blobs(kzg, big),
            Err(Error::InvalidLength)
        );
    }
}
