//! Heap-free transactions: borrowed views, the hashing serialization, the
//! transaction id and hash, the signature hashes, and P2PK signing and
//! verification.
//!
//! Everything follows rusty-kaspa's `consensus/core/src/hashing/tx.rs` and
//! `hashing/sighash.rs`: version 0 inputs commit to a signature operation
//! count, version 1 (and later) inputs to a compute budget and outputs to an
//! optional covenant binding; a version 0 transaction's id is a keyed
//! BLAKE2b-256 of its serialization without signature scripts, a version 1
//! transaction's id a keyed BLAKE3 over the digests of its payload and the
//! rest.

use purecrypto::hash::{Blake2bMac, Blake3, Digest, Sha256};

use crate::Error;
use crate::crypto::secp256k1::{SecpPrivateKey, SecpPublicKey, bip340_verify, is_over_half_order};

use super::address::{OP_CHECKSIG, OP_CHECKSIGECDSA, OP_DATA_32, OP_DATA_33, OP_DATA_65};

/// A transaction id or hash, in its natural byte order (Kaspa shows hashes
/// in hex without reversing them).
pub type Hash = [u8; 32];

/// A subnetwork id.
pub type SubnetworkId = [u8; 20];

/// The native subnetwork, where ordinary transactions live.
pub const SUBNETWORK_ID_NATIVE: SubnetworkId = [0; 20];
/// The coinbase subnetwork.
pub const SUBNETWORK_ID_COINBASE: SubnetworkId = {
    let mut s = [0; 20];
    s[0] = 1;
    s
};
/// The registry subnetwork.
pub const SUBNETWORK_ID_REGISTRY: SubnetworkId = {
    let mut s = [0; 20];
    s[0] = 2;
    s
};

/// The sequence of an input that does not use relative lock times.
pub const MAX_SEQUENCE: u64 = u64::MAX;

/// A reference to a transaction output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Outpoint {
    /// The id of the transaction holding the output.
    pub transaction_id: Hash,
    /// The output's index in that transaction.
    pub index: u32,
}

impl Outpoint {
    /// The output `index` of transaction `transaction_id`.
    pub const fn new(transaction_id: Hash, index: u32) -> Self {
        Outpoint {
            transaction_id,
            index,
        }
    }
}

/// Binds an output (in a version 1 transaction) to a covenant and the input
/// authorizing its creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CovenantBinding {
    /// The index of the authorizing input.
    pub authorizing_input: u16,
    /// The covenant id.
    pub covenant_id: Hash,
}

impl CovenantBinding {
    /// A binding to `covenant_id`, authorized by input `authorizing_input`.
    pub const fn new(authorizing_input: u16, covenant_id: Hash) -> Self {
        CovenantBinding {
            authorizing_input,
            covenant_id,
        }
    }
}

/// A transaction input, borrowing its signature script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxInputRef<'a> {
    /// The output spent.
    pub previous_outpoint: Outpoint,
    /// The signature script (for a P2PK input, `OP_DATA_65 <sig> <hash type>`).
    pub signature_script: &'a [u8],
    /// The sequence number.
    pub sequence: u64,
    /// The signature operation count (version 0 transactions only).
    pub sig_op_count: u8,
    /// The compute budget (version 1 transactions only).
    pub compute_budget: u16,
}

impl<'a> TxInputRef<'a> {
    /// An input spending `previous_outpoint`, with a zero compute budget.
    pub const fn new(
        previous_outpoint: Outpoint,
        signature_script: &'a [u8],
        sequence: u64,
        sig_op_count: u8,
    ) -> Self {
        TxInputRef {
            previous_outpoint,
            signature_script,
            sequence,
            sig_op_count,
            compute_budget: 0,
        }
    }

    /// The same input with a compute budget (for version 1 transactions).
    pub const fn with_compute_budget(mut self, compute_budget: u16) -> Self {
        self.compute_budget = compute_budget;
        self
    }
}

/// A transaction output, borrowing its script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxOutputRef<'a> {
    /// The amount, in sompi (10^-8 KAS).
    pub value: u64,
    /// The script public key's version.
    pub script_version: u16,
    /// The script public key's script.
    pub script: &'a [u8],
    /// The covenant binding (version 1 transactions only).
    pub covenant: Option<CovenantBinding>,
}

impl<'a> TxOutputRef<'a> {
    /// An output paying `value` sompi to a script, without a covenant.
    pub const fn new(value: u64, script_version: u16, script: &'a [u8]) -> Self {
        TxOutputRef {
            value,
            script_version,
            script,
            covenant: None,
        }
    }

    /// The same output bound to a covenant.
    pub const fn with_covenant(mut self, covenant: CovenantBinding) -> Self {
        self.covenant = Some(covenant);
        self
    }
}

/// The output an input spends (rusty-kaspa's `UtxoEntry`): its amount and
/// script public key, which the signature hash commits to, and the DAA
/// score, coinbase flag and covenant id the introspection opcodes read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpentOutput<'a> {
    /// The amount, in sompi.
    pub amount: u64,
    /// The script public key's version.
    pub script_version: u16,
    /// The script public key's script.
    pub script: &'a [u8],
    /// The DAA score of the block that created it.
    pub block_daa_score: u64,
    /// Whether a coinbase transaction created it.
    pub is_coinbase: bool,
    /// The covenant it carries, if any.
    pub covenant_id: Option<Hash>,
}

impl<'a> SpentOutput<'a> {
    /// A spent output of `amount` sompi locked by a script, with a zero DAA
    /// score, not from a coinbase and without a covenant.
    pub const fn new(amount: u64, script_version: u16, script: &'a [u8]) -> Self {
        SpentOutput {
            amount,
            script_version,
            script,
            block_daa_score: 0,
            is_coinbase: false,
            covenant_id: None,
        }
    }

    /// Sets the DAA score of the block that created it.
    pub const fn with_block_daa_score(mut self, block_daa_score: u64) -> Self {
        self.block_daa_score = block_daa_score;
        self
    }

    /// Marks it as created by a coinbase transaction.
    pub const fn with_coinbase(mut self, is_coinbase: bool) -> Self {
        self.is_coinbase = is_coinbase;
        self
    }

    /// Sets the covenant it carries.
    pub const fn with_covenant_id(mut self, covenant_id: Hash) -> Self {
        self.covenant_id = Some(covenant_id);
        self
    }
}

/// A transaction borrowing its inputs, outputs and payload: everything here
/// works on it without a heap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxRef<'a> {
    /// The transaction version (0, or 1 since the covenants hard fork).
    pub version: u16,
    /// The inputs.
    pub inputs: &'a [TxInputRef<'a>],
    /// The outputs.
    pub outputs: &'a [TxOutputRef<'a>],
    /// The lock time (a DAA score, or a time in milliseconds).
    pub lock_time: u64,
    /// The subnetwork id.
    pub subnetwork_id: SubnetworkId,
    /// The gas.
    pub gas: u64,
    /// The payload.
    pub payload: &'a [u8],
    /// The storage mass commitment (KIP-9), which only the transaction hash
    /// covers.
    pub storage_mass: u64,
}

impl<'a> TxRef<'a> {
    /// A native-subnetwork transaction with no lock time, gas, payload or
    /// storage mass; set the public fields for the rest.
    pub const fn new(
        version: u16,
        inputs: &'a [TxInputRef<'a>],
        outputs: &'a [TxOutputRef<'a>],
    ) -> Self {
        TxRef {
            version,
            inputs,
            outputs,
            lock_time: 0,
            subnetwork_id: SUBNETWORK_ID_NATIVE,
            gas: 0,
            payload: &[],
            storage_mass: 0,
        }
    }

    /// The transaction id. For version 0, the BLAKE2b-256 keyed with
    /// `TransactionID` of the serialization without signature scripts,
    /// signature operation counts and mass; from version 1, the BLAKE3 keyed
    /// with `TransactionV1Id` of the payload digest and the digest of the
    /// rest (also without the payload).
    pub fn id(&self) -> Hash {
        if self.version == 0 {
            let mut h = B2::new(b"TransactionID");
            write_tx(&mut h, self, EXCLUDE_SIGNATURE_SCRIPT | EXCLUDE_MASS_COMMIT);
            h.finish()
        } else {
            let payload = payload_digest(self.payload);
            let mut rest = B3::new(b"TransactionRest");
            write_tx(
                &mut rest,
                self,
                EXCLUDE_PAYLOAD | EXCLUDE_SIGNATURE_SCRIPT | EXCLUDE_MASS_COMMIT,
            );
            let rest = rest.finish();
            let mut h = B3::new(b"TransactionV1Id");
            h.put(&payload);
            h.put(&rest);
            h.finish()
        }
    }

    /// The transaction hash: the BLAKE2b-256 keyed with `TransactionHash` of
    /// the whole serialization ([`serialize_to_slice`](Self::serialize_to_slice)).
    pub fn hash(&self) -> Hash {
        let mut h = B2::new(b"TransactionHash");
        write_tx(&mut h, self, 0);
        h.finish()
    }

    /// The length of the serialization.
    pub fn serialized_len(&self) -> usize {
        let mut c = Counter(0);
        write_tx(&mut c, self, 0);
        c.0
    }

    /// Writes the serialization the transaction hash covers: version,
    /// inputs, outputs, lock time, subnetwork id, gas, payload and storage
    /// mass, little-endian with 8-byte lengths. Returns its length.
    pub fn serialize_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        let n = self.serialized_len();
        if out.len() < n {
            return Err(Error::BufferTooSmall);
        }
        let mut w = SliceWriter { out, pos: 0 };
        write_tx(&mut w, self, 0);
        Ok(w.pos)
    }

    /// The Schnorr signature hash of input `input_index`, spending `spent`
    /// (rusty-kaspa's `calc_schnorr_signature_hash`). `reused` caches the
    /// parts shared by all inputs; use one per transaction.
    pub fn signature_hash(
        &self,
        input_index: usize,
        spent: &SpentOutput<'_>,
        hash_type: SigHashType,
        reused: &mut SigHashReusedValues,
    ) -> Result<Hash, Error> {
        let input = self.inputs.get(input_index).ok_or(Error::InputIndex)?;
        let mut h = B2::new(b"TransactionSigningHash");
        h.put(&self.version.to_le_bytes());
        h.put(&previous_outputs_hash(self, hash_type, reused));
        h.put(&sequences_hash(self, hash_type, reused));
        if self.version < 1 {
            h.put(&sig_op_counts_hash(self, hash_type, reused));
        }
        h.put(&input.previous_outpoint.transaction_id);
        h.put(&input.previous_outpoint.index.to_le_bytes());
        h.put(&spent.script_version.to_le_bytes());
        put_var_bytes(&mut h, spent.script);
        h.put(&spent.amount.to_le_bytes());
        h.put(&input.sequence.to_le_bytes());
        if self.version < 1 {
            h.put(&[input.sig_op_count]);
        }
        h.put(&outputs_hash(self, hash_type, reused, input_index));
        h.put(&self.lock_time.to_le_bytes());
        h.put(&self.subnetwork_id);
        h.put(&self.gas.to_le_bytes());
        h.put(&payload_hash(self, reused));
        h.put(&[hash_type.to_u8()]);
        Ok(h.finish())
    }

    /// The ECDSA signature hash of an input (rusty-kaspa's
    /// `calc_ecdsa_signature_hash`): the SHA-256 of the SHA-256 of
    /// `TransactionSigningHashECDSA` followed by the
    /// [`signature_hash`](Self::signature_hash).
    pub fn ecdsa_signature_hash(
        &self,
        input_index: usize,
        spent: &SpentOutput<'_>,
        hash_type: SigHashType,
        reused: &mut SigHashReusedValues,
    ) -> Result<Hash, Error> {
        let h = self.signature_hash(input_index, spent, hash_type, reused)?;
        Ok(ecdsa_hash(&h))
    }

    /// Signs input `input_index`, spending `spent`, with `key`, and returns
    /// its signature script (`OP_DATA_65 <sig> <hash type>`). The spent
    /// script picks the scheme: a P2PK script is signed with BIP-340
    /// Schnorr, a P2PK-ECDSA one with ECDSA (64-byte compact, low-S); the
    /// key must be the script's.
    pub fn sign_input(
        &self,
        input_index: usize,
        spent: &SpentOutput<'_>,
        key: &SecpPrivateKey,
        hash_type: SigHashType,
        reused: &mut SigHashReusedValues,
    ) -> Result<[u8; 66], Error> {
        let pk = key.public_key();
        match p2pk_kind(spent)? {
            P2pk::Schnorr(x) => {
                if x != key.xonly_public_key() {
                    return Err(Error::KeyNotInvolved);
                }
                let h = self.signature_hash(input_index, spent, hash_type, reused)?;
                schnorr_signature_script(key, &h, hash_type)
            }
            P2pk::Ecdsa(c) => {
                if c != pk.serialize_compressed() {
                    return Err(Error::KeyNotInvolved);
                }
                let h = self.ecdsa_signature_hash(input_index, spent, hash_type, reused)?;
                Ok(ecdsa_signature_script(key, &h, hash_type))
            }
        }
    }

    /// Verifies input `input_index` spending `spent` as the node does, by
    /// running its scripts ([`TxRef::execute_input`]) with the default
    /// [`EngineOptions`](super::txscript::EngineOptions): within
    /// the script units the input commits to.
    ///
    /// A P2PK or P2PK-ECDSA spend with the standard signature script
    /// (`OP_DATA_65 <sig> <hash type>`) takes a short path to the same
    /// result. Only the output this input spends is known here: a script
    /// reading the outputs other inputs spend (or covenant ids) fails with
    /// [`Error::UnsupportedScript`]; [`TxRef::verify_inputs`] has them all.
    /// So do zero-knowledge proofs. A spent output of a script version above
    /// 0 is accepted, as by the node. Fails with [`Error::NotSigned`] for an
    /// empty signature script that does not verify, and
    /// [`Error::SignatureVerification`] for any other failure.
    pub fn verify_input(
        &self,
        input_index: usize,
        spent: &SpentOutput<'_>,
        reused: &mut SigHashReusedValues,
    ) -> Result<(), Error> {
        use super::txscript::{self, DEFAULT_SIGOP_SCRIPT_UNITS, EngineOptions, Utxos};
        let input = self.inputs.get(input_index).ok_or(Error::InputIndex)?;
        let kind = p2pk_kind(spent);
        if let (Ok(kind), [OP_DATA_65, rest @ ..]) = (&kind, input.signature_script)
            && rest.len() == 65
        {
            let sig: [u8; 64] = rest[..64].try_into().expect("64 bytes");
            let hash_type = SigHashType::from_u8(rest[64])?;
            // the engine charges the signature check, then the true it pushes
            let limit = txscript::allowed_script_units(
                self.version,
                input.sig_op_count,
                input.compute_budget,
            );
            let ok = limit > DEFAULT_SIGOP_SCRIPT_UNITS
                && match kind {
                    P2pk::Schnorr(x) => {
                        let h = self.signature_hash(input_index, spent, hash_type, reused)?;
                        bip340_verify(x, &h, &sig)
                    }
                    P2pk::Ecdsa(c) => {
                        let h = self.ecdsa_signature_hash(input_index, spent, hash_type, reused)?;
                        let pk = SecpPublicKey::from_sec1(c).map_err(|_| Error::InvalidKey)?;
                        let (r, s) = sig.split_at(32);
                        let r: [u8; 32] = r.try_into().expect("32 bytes");
                        let s: [u8; 32] = s.try_into().expect("32 bytes");
                        !is_over_half_order(&s) && pk.verify(&h, &r, &s)
                    }
                };
            return if ok {
                Ok(())
            } else {
                Err(Error::SignatureVerification(input_index))
            };
        }
        txscript::run_input(
            self,
            input_index,
            Utxos::One(input_index, spent),
            &EngineOptions::new(),
            reused,
        )
        .map(|_| ())
        .map_err(|e| txscript::script_error(self, input_index, e))
    }
}

enum P2pk {
    Schnorr([u8; 32]),
    Ecdsa([u8; 33]),
}

fn p2pk_kind(spent: &SpentOutput<'_>) -> Result<P2pk, Error> {
    if spent.script_version != 0 {
        return Err(Error::UnsupportedScript);
    }
    match spent.script {
        [OP_DATA_32, key @ .., OP_CHECKSIG] if key.len() == 32 => {
            Ok(P2pk::Schnorr(key.try_into().expect("32 bytes")))
        }
        [OP_DATA_33, key @ .., OP_CHECKSIGECDSA] if key.len() == 33 => {
            Ok(P2pk::Ecdsa(key.try_into().expect("33 bytes")))
        }
        _ => Err(Error::UnsupportedScript),
    }
}

/// The signature script of a P2PK input: `OP_DATA_65`, the BIP-340
/// signature of `sighash` (with zero auxiliary randomness) and the hash
/// type byte.
pub fn schnorr_signature_script(
    key: &SecpPrivateKey,
    sighash: &Hash,
    hash_type: SigHashType,
) -> Result<[u8; 66], Error> {
    let sig = key.sign_schnorr(sighash).map_err(|_| Error::InvalidKey)?;
    Ok(signature_script(&sig, hash_type))
}

/// The signature script of a P2PK-ECDSA input: `OP_DATA_65`, the 64-byte
/// compact (`r || s`, low-S, RFC 6979) ECDSA signature of the ECDSA
/// `sighash` and the hash type byte.
pub fn ecdsa_signature_script(
    key: &SecpPrivateKey,
    sighash: &Hash,
    hash_type: SigHashType,
) -> [u8; 66] {
    let (r, s, _) = key.sign_recoverable(sighash);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r);
    sig[32..].copy_from_slice(&s);
    signature_script(&sig, hash_type)
}

fn signature_script(sig: &[u8; 64], hash_type: SigHashType) -> [u8; 66] {
    let mut out = [0u8; 66];
    out[0] = OP_DATA_65;
    out[1..65].copy_from_slice(sig);
    out[65] = hash_type.to_u8();
    out
}

/// A signature hash type: which inputs and outputs a signature covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SigHashType(u8);

impl SigHashType {
    /// All inputs and outputs.
    pub const ALL: SigHashType = SigHashType(0x01);
    /// All inputs, no outputs.
    pub const NONE: SigHashType = SigHashType(0x02);
    /// All inputs and the output at the signed input's index.
    pub const SINGLE: SigHashType = SigHashType(0x04);
    /// Only the signed input, and all outputs.
    pub const ALL_ANYONE_CAN_PAY: SigHashType = SigHashType(0x81);
    /// Only the signed input, no outputs.
    pub const NONE_ANYONE_CAN_PAY: SigHashType = SigHashType(0x82);
    /// Only the signed input, and the output at its index.
    pub const SINGLE_ANYONE_CAN_PAY: SigHashType = SigHashType(0x84);

    const MASK: u8 = 0x07;
    const ANYONE_CAN_PAY: u8 = 0x80;

    /// The hash type of a byte: one of the six values above, or
    /// [`Error::UnsupportedSighash`].
    pub const fn from_u8(v: u8) -> Result<Self, Error> {
        match v {
            0x01 | 0x02 | 0x04 | 0x81 | 0x82 | 0x84 => Ok(SigHashType(v)),
            _ => Err(Error::UnsupportedSighash),
        }
    }

    /// The hash type byte.
    pub const fn to_u8(self) -> u8 {
        self.0
    }

    fn is_none(self) -> bool {
        self.0 & Self::MASK == Self::NONE.0
    }

    fn is_single(self) -> bool {
        self.0 & Self::MASK == Self::SINGLE.0
    }

    fn is_anyone_can_pay(self) -> bool {
        self.0 & Self::ANYONE_CAN_PAY != 0
    }
}

/// The parts of the signature hash shared by all inputs of a transaction
/// (rusty-kaspa's `SigHashReusedValues`): each is computed the first time
/// an input needs it and reused for the others. One value must only ever
/// serve one transaction; changing the transaction calls for a new one.
#[derive(Clone, Debug, Default)]
pub struct SigHashReusedValues {
    previous_outputs: Option<Hash>,
    sequences: Option<Hash>,
    sig_op_counts: Option<Hash>,
    outputs: Option<Hash>,
    payload: Option<Hash>,
}

impl SigHashReusedValues {
    /// An empty cache.
    pub const fn new() -> Self {
        SigHashReusedValues {
            previous_outputs: None,
            sequences: None,
            sig_op_counts: None,
            outputs: None,
            payload: None,
        }
    }
}

fn cached(slot: &mut Option<Hash>, f: impl FnOnce() -> Hash) -> Hash {
    *slot.get_or_insert_with(f)
}

fn previous_outputs_hash(tx: &TxRef<'_>, t: SigHashType, r: &mut SigHashReusedValues) -> Hash {
    if t.is_anyone_can_pay() {
        return [0; 32];
    }
    cached(&mut r.previous_outputs, || {
        let mut h = B2::new(b"TransactionSigningHash");
        for i in tx.inputs {
            h.put(&i.previous_outpoint.transaction_id);
            h.put(&i.previous_outpoint.index.to_le_bytes());
        }
        h.finish()
    })
}

fn sequences_hash(tx: &TxRef<'_>, t: SigHashType, r: &mut SigHashReusedValues) -> Hash {
    if t.is_single() || t.is_anyone_can_pay() || t.is_none() {
        return [0; 32];
    }
    cached(&mut r.sequences, || {
        let mut h = B2::new(b"TransactionSigningHash");
        for i in tx.inputs {
            h.put(&i.sequence.to_le_bytes());
        }
        h.finish()
    })
}

fn sig_op_counts_hash(tx: &TxRef<'_>, t: SigHashType, r: &mut SigHashReusedValues) -> Hash {
    if t.is_anyone_can_pay() {
        return [0; 32];
    }
    cached(&mut r.sig_op_counts, || {
        let mut h = B2::new(b"TransactionSigningHash");
        for i in tx.inputs {
            h.put(&[i.sig_op_count]);
        }
        h.finish()
    })
}

fn payload_hash(tx: &TxRef<'_>, r: &mut SigHashReusedValues) -> Hash {
    if tx.subnetwork_id == SUBNETWORK_ID_NATIVE && tx.payload.is_empty() {
        return [0; 32];
    }
    cached(&mut r.payload, || {
        let mut h = B2::new(b"TransactionSigningHash");
        put_var_bytes(&mut h, tx.payload);
        h.finish()
    })
}

fn outputs_hash(
    tx: &TxRef<'_>,
    t: SigHashType,
    r: &mut SigHashReusedValues,
    input_index: usize,
) -> Hash {
    if t.is_none() {
        return [0; 32];
    }
    if t.is_single() {
        let Some(o) = tx.outputs.get(input_index) else {
            return [0; 32];
        };
        let mut h = B2::new(b"TransactionSigningHash");
        write_output(&mut h, o, tx.version);
        return h.finish();
    }
    cached(&mut r.outputs, || {
        let mut h = B2::new(b"TransactionSigningHash");
        for o in tx.outputs {
            write_output(&mut h, o, tx.version);
        }
        h.finish()
    })
}

/// The SHA-256, prefixed with the SHA-256 of `TransactionSigningHashECDSA`,
/// of a Schnorr signature hash.
fn ecdsa_hash(h: &Hash) -> Hash {
    let domain = crate::hash::sha256_once(b"TransactionSigningHashECDSA");
    let mut s = Sha256::new();
    s.update(&domain);
    s.update(h);
    s.finalize()
}

/// The BLAKE3 keyed with `PayloadDigest` of a payload, the first half of a
/// version 1 transaction id.
pub fn payload_digest(payload: &[u8]) -> Hash {
    let mut h = B3::new(b"PayloadDigest");
    h.put(payload);
    h.finish()
}

pub(super) trait Put {
    fn put(&mut self, data: &[u8]);
}

#[derive(Clone)]
pub(super) struct B2(Blake2bMac);

impl B2 {
    pub(super) fn new(key: &[u8]) -> Self {
        B2(Blake2bMac::new(key, 32))
    }

    pub(super) fn finish(self) -> Hash {
        let mut out = [0u8; 32];
        self.0.finalize_into(&mut out);
        out
    }
}

impl Put for B2 {
    fn put(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

#[derive(Clone)]
pub(super) struct B3(Blake3);

impl B3 {
    /// BLAKE3 keyed with `key` padded with zeros to 32 bytes.
    pub(super) fn new(key: &[u8]) -> Self {
        let mut k = [0u8; 32];
        k[..key.len()].copy_from_slice(key);
        B3(Blake3::new_keyed(&k))
    }

    pub(super) fn finish(self) -> Hash {
        self.0.finalize()
    }
}

impl Put for B3 {
    fn put(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

struct Counter(usize);

impl Put for Counter {
    fn put(&mut self, data: &[u8]) {
        self.0 += data.len();
    }
}

struct SliceWriter<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl Put for SliceWriter<'_> {
    fn put(&mut self, data: &[u8]) {
        self.out[self.pos..self.pos + data.len()].copy_from_slice(data);
        self.pos += data.len();
    }
}

#[cfg(feature = "alloc")]
impl Put for crate::prelude::Vec<u8> {
    fn put(&mut self, data: &[u8]) {
        self.extend_from_slice(data);
    }
}

const EXCLUDE_SIGNATURE_SCRIPT: u8 = 1;
const EXCLUDE_MASS_COMMIT: u8 = 2;
const EXCLUDE_PAYLOAD: u8 = 4;

fn put_var_bytes(w: &mut impl Put, b: &[u8]) {
    w.put(&(b.len() as u64).to_le_bytes());
    w.put(b);
}

/// rusty-kaspa's `write_transaction` with its encoding flags.
pub(super) fn write_tx(w: &mut impl Put, tx: &TxRef<'_>, flags: u8) {
    w.put(&tx.version.to_le_bytes());
    w.put(&(tx.inputs.len() as u64).to_le_bytes());
    for i in tx.inputs {
        w.put(&i.previous_outpoint.transaction_id);
        w.put(&i.previous_outpoint.index.to_le_bytes());
        if flags & EXCLUDE_SIGNATURE_SCRIPT == 0 {
            put_var_bytes(w, i.signature_script);
            if tx.version < 1 {
                w.put(&[i.sig_op_count]);
            }
        } else {
            put_var_bytes(w, &[]);
        }
        w.put(&i.sequence.to_le_bytes());
        if flags & EXCLUDE_MASS_COMMIT == 0 && tx.version >= 1 {
            w.put(&i.compute_budget.to_le_bytes());
        }
    }
    w.put(&(tx.outputs.len() as u64).to_le_bytes());
    for o in tx.outputs {
        write_output(w, o, tx.version);
    }
    w.put(&tx.lock_time.to_le_bytes());
    w.put(&tx.subnetwork_id);
    w.put(&tx.gas.to_le_bytes());
    if flags & EXCLUDE_PAYLOAD == 0 {
        put_var_bytes(w, tx.payload);
    } else {
        put_var_bytes(w, &[]);
    }
    if flags & EXCLUDE_MASS_COMMIT == 0 && (tx.version >= 1 || tx.storage_mass > 0) {
        w.put(&tx.storage_mass.to_le_bytes());
    }
}

fn write_output(w: &mut impl Put, o: &TxOutputRef<'_>, version: u16) {
    w.put(&o.value.to_le_bytes());
    w.put(&o.script_version.to_le_bytes());
    put_var_bytes(w, o.script);
    if version >= 1 {
        match &o.covenant {
            Some(c) => {
                w.put(&[1]);
                w.put(&c.authorizing_input.to_le_bytes());
                w.put(&c.covenant_id);
            }
            None => w.put(&[0]),
        }
    }
}
