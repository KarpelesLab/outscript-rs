//! Owned transactions (with `alloc`): [`KaspaTx`] and its parts, the
//! hashing serialization decoded back, and signing in place.

use crate::Error;
use crate::crypto::secp256k1::SecpPrivateKey;
use crate::prelude::*;

use super::tx::{
    CovenantBinding, Hash, MAX_SEQUENCE, Outpoint, SUBNETWORK_ID_NATIVE, SigHashReusedValues,
    SigHashType, SpentOutput, SubnetworkId, TxInputRef, TxOutputRef, TxRef, write_tx,
};

/// A script public key: a version and a script.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScriptPublicKey {
    /// The script version (0 for every standard script).
    pub version: u16,
    /// The script.
    pub script: Vec<u8>,
}

impl ScriptPublicKey {
    /// A script public key of `version` with `script`.
    pub fn new(version: u16, script: Vec<u8>) -> Self {
        ScriptPublicKey { version, script }
    }

    /// The script public key paying an address.
    pub fn from_address(address: &super::KaspaAddress) -> Self {
        ScriptPublicKey::new(address.script_version(), address.script().to_vec())
    }
}

/// A transaction input.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KaspaInput {
    /// The output spent.
    pub previous_outpoint: Outpoint,
    /// The signature script.
    pub signature_script: Vec<u8>,
    /// The sequence number.
    pub sequence: u64,
    /// The signature operation count (version 0 transactions only).
    pub sig_op_count: u8,
    /// The compute budget (version 1 transactions only).
    pub compute_budget: u16,
}

impl KaspaInput {
    /// An unsigned input spending `previous_outpoint`, with the sequence
    /// [`MAX_SEQUENCE`] and what one signature needs: a signature operation
    /// count of 1 (version 0) and a compute budget of 10 (version 1), the
    /// values rusty-kaspa's `sign` sets.
    pub fn new(previous_outpoint: Outpoint) -> Self {
        KaspaInput {
            previous_outpoint,
            signature_script: Vec::new(),
            sequence: MAX_SEQUENCE,
            sig_op_count: 1,
            compute_budget: 10,
        }
    }

    fn as_ref(&self) -> TxInputRef<'_> {
        TxInputRef::new(
            self.previous_outpoint,
            &self.signature_script,
            self.sequence,
            self.sig_op_count,
        )
        .with_compute_budget(self.compute_budget)
    }
}

/// A transaction output.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KaspaOutput {
    /// The amount, in sompi (10^-8 KAS).
    pub value: u64,
    /// The script public key.
    pub script_public_key: ScriptPublicKey,
    /// The covenant binding (version 1 transactions only).
    pub covenant: Option<CovenantBinding>,
}

impl KaspaOutput {
    /// An output paying `value` sompi to a script public key.
    pub fn new(value: u64, script_public_key: ScriptPublicKey) -> Self {
        KaspaOutput {
            value,
            script_public_key,
            covenant: None,
        }
    }

    fn as_ref(&self) -> TxOutputRef<'_> {
        let o = TxOutputRef::new(
            self.value,
            self.script_public_key.version,
            &self.script_public_key.script,
        );
        match self.covenant {
            Some(c) => o.with_covenant(c),
            None => o,
        }
    }
}

/// An output being spent, owned: its amount and script public key, and
/// what the introspection opcodes read besides ([`SpentOutput`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KaspaUtxo {
    /// The amount, in sompi.
    pub amount: u64,
    /// The script public key.
    pub script_public_key: ScriptPublicKey,
    /// The DAA score of the block that created it.
    pub block_daa_score: u64,
    /// Whether a coinbase transaction created it.
    pub is_coinbase: bool,
    /// The covenant it carries, if any.
    pub covenant_id: Option<Hash>,
}

impl KaspaUtxo {
    /// A spent output of `amount` sompi, with a zero DAA score, not from a
    /// coinbase and without a covenant (set the public fields for those).
    pub fn new(amount: u64, script_public_key: ScriptPublicKey) -> Self {
        KaspaUtxo {
            amount,
            script_public_key,
            block_daa_score: 0,
            is_coinbase: false,
            covenant_id: None,
        }
    }

    /// The borrowed form.
    pub fn as_spent(&self) -> SpentOutput<'_> {
        let s = SpentOutput::new(
            self.amount,
            self.script_public_key.version,
            &self.script_public_key.script,
        )
        .with_block_daa_score(self.block_daa_score)
        .with_coinbase(self.is_coinbase);
        match self.covenant_id {
            Some(c) => s.with_covenant_id(c),
            None => s,
        }
    }
}

/// A Kaspa transaction.
///
/// Its hashing serialization is [`to_bytes`](Self::to_bytes) and
/// [`from_bytes`](Self::from_bytes); with `serde`, it also reads and writes
/// the node's RPC JSON form.
///
#[cfg_attr(feature = "serde", doc = "```")]
#[cfg_attr(not(feature = "serde"), doc = "```ignore")]
/// use outscript::crypto::secp256k1::SecpPrivateKey;
/// use outscript::kaspa::{
///     self, KaspaInput, KaspaOutput, KaspaTx, KaspaUtxo, Outpoint, Prefix, ScriptPublicKey,
///     SigHashType,
/// };
///
/// let key = SecpPrivateKey::from_bytes(&[7u8; 32])?;
/// let me = kaspa::p2pk_address(Prefix::Mainnet, &key);
/// let to: kaspa::KaspaAddress =
///     "kaspa:qpauqsvk7yf9unexwmxsnmg547mhyga37csh0kj53q6xxgl24ydxjsgzthw5j".parse()?;
///
/// // spend 2 KAS held by `me`: 1.5 KAS to `to`, the rest back minus the fee
/// let utxos = vec![KaspaUtxo::new(200_000_000, ScriptPublicKey::from_address(&me))];
/// let mut tx = KaspaTx::new(
///     0,
///     vec![KaspaInput::new(Outpoint::new([0x11; 32], 0))],
///     vec![
///         KaspaOutput::new(150_000_000, ScriptPublicKey::from_address(&to)),
///         KaspaOutput::new(49_990_000, ScriptPublicKey::from_address(&me)),
///     ],
/// );
/// assert_eq!(tx.sign(&utxos, &key, SigHashType::ALL)?, 1);
/// tx.verify(&utxos)?;
/// let id = tx.id();
/// let json = tx.to_json(); // rusty-kaspa's RpcTransaction form
/// assert_eq!(KaspaTx::from_json(&json)?.id(), id);
/// # Ok::<(), outscript::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KaspaTx {
    /// The version (0, or 1 since the covenants hard fork).
    pub version: u16,
    /// The inputs.
    pub inputs: Vec<KaspaInput>,
    /// The outputs.
    pub outputs: Vec<KaspaOutput>,
    /// The lock time.
    pub lock_time: u64,
    /// The subnetwork id.
    pub subnetwork_id: SubnetworkId,
    /// The gas.
    pub gas: u64,
    /// The payload.
    pub payload: Vec<u8>,
    /// The storage mass commitment (KIP-9), covered only by the hash.
    pub storage_mass: u64,
}

impl KaspaTx {
    /// A native-subnetwork transaction with no lock time, gas, payload or
    /// storage mass.
    pub fn new(version: u16, inputs: Vec<KaspaInput>, outputs: Vec<KaspaOutput>) -> Self {
        KaspaTx {
            version,
            inputs,
            outputs,
            lock_time: 0,
            subnetwork_id: SUBNETWORK_ID_NATIVE,
            gas: 0,
            payload: Vec::new(),
            storage_mass: 0,
        }
    }

    /// Runs `f` on the borrowed view of this transaction.
    pub fn with_ref<R>(&self, f: impl FnOnce(&TxRef<'_>) -> R) -> R {
        let inputs: Vec<TxInputRef<'_>> = self.inputs.iter().map(KaspaInput::as_ref).collect();
        let outputs: Vec<TxOutputRef<'_>> = self.outputs.iter().map(KaspaOutput::as_ref).collect();
        let mut tx = TxRef::new(self.version, &inputs, &outputs);
        tx.lock_time = self.lock_time;
        tx.subnetwork_id = self.subnetwork_id;
        tx.gas = self.gas;
        tx.payload = &self.payload;
        tx.storage_mass = self.storage_mass;
        f(&tx)
    }

    /// The transaction id ([`TxRef::id`]).
    pub fn id(&self) -> Hash {
        self.with_ref(|t| t.id())
    }

    /// The transaction hash ([`TxRef::hash`]).
    pub fn hash(&self) -> Hash {
        self.with_ref(|t| t.hash())
    }

    /// The hashing serialization ([`TxRef::serialize_to_slice`]).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.with_ref(|t| {
            let mut v = Vec::with_capacity(t.serialized_len());
            write_tx(&mut v, t, 0);
            v
        })
    }

    /// Decodes the hashing serialization. A version 0 transaction carries
    /// its storage mass only when it is not zero (8 trailing bytes); later
    /// versions always carry it. The input commitment the version does not
    /// carry (the compute budget in version 0, the signature operation
    /// count from version 1) reads as 0.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(b);
        let version = r.u16()?;
        let n = r.count(36 + 8 + 8)?;
        let mut inputs = Vec::with_capacity(n);
        for _ in 0..n {
            let mut input = KaspaInput::new(Outpoint::new(r.array()?, r.u32()?));
            input.signature_script = r.var_bytes()?.to_vec();
            input.sig_op_count = if version < 1 { r.u8()? } else { 0 };
            input.sequence = r.u64()?;
            input.compute_budget = if version >= 1 { r.u16()? } else { 0 };
            inputs.push(input);
        }
        let n = r.count(8 + 2 + 8)?;
        let mut outputs = Vec::with_capacity(n);
        for _ in 0..n {
            let value = r.u64()?;
            let spk = ScriptPublicKey::new(r.u16()?, r.var_bytes()?.to_vec());
            let mut o = KaspaOutput::new(value, spk);
            if version >= 1 {
                o.covenant = match r.u8()? {
                    0 => None,
                    1 => Some(CovenantBinding::new(r.u16()?, r.array()?)),
                    _ => return Err(Error::InvalidData),
                };
            }
            outputs.push(o);
        }
        let mut tx = KaspaTx::new(version, inputs, outputs);
        tx.lock_time = r.u64()?;
        tx.subnetwork_id = r.array()?;
        tx.gas = r.u64()?;
        tx.payload = r.var_bytes()?.to_vec();
        if version >= 1 || !r.0.is_empty() {
            tx.storage_mass = r.u64()?;
            if version < 1 && tx.storage_mass == 0 {
                return Err(Error::NonCanonical);
            }
        }
        if !r.0.is_empty() {
            return Err(Error::TrailingData);
        }
        Ok(tx)
    }

    /// The Schnorr signature hash of an input ([`TxRef::signature_hash`]).
    pub fn signature_hash(
        &self,
        input_index: usize,
        spent: &KaspaUtxo,
        hash_type: SigHashType,
        reused: &mut SigHashReusedValues,
    ) -> Result<Hash, Error> {
        self.with_ref(|t| t.signature_hash(input_index, &spent.as_spent(), hash_type, reused))
    }

    /// The ECDSA signature hash of an input
    /// ([`TxRef::ecdsa_signature_hash`]).
    pub fn ecdsa_signature_hash(
        &self,
        input_index: usize,
        spent: &KaspaUtxo,
        hash_type: SigHashType,
        reused: &mut SigHashReusedValues,
    ) -> Result<Hash, Error> {
        self.with_ref(|t| t.ecdsa_signature_hash(input_index, &spent.as_spent(), hash_type, reused))
    }

    /// Signs every input whose spent output (`utxos`, one per input) pays
    /// `key` with P2PK or P2PK-ECDSA, setting its signature script, and
    /// returns how many were signed. The other inputs are left alone, so
    /// several keys sign one after the other.
    pub fn sign(
        &mut self,
        utxos: &[KaspaUtxo],
        key: &SecpPrivateKey,
        hash_type: SigHashType,
    ) -> Result<usize, Error> {
        if utxos.len() != self.inputs.len() {
            return Err(Error::PrevOutCount);
        }
        let mut reused = SigHashReusedValues::new();
        let mut scripts = Vec::new();
        self.with_ref(|t| {
            for (i, u) in utxos.iter().enumerate() {
                match t.sign_input(i, &u.as_spent(), key, hash_type, &mut reused) {
                    Ok(s) => scripts.push((i, s)),
                    Err(Error::KeyNotInvolved | Error::UnsupportedScript) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        })?;
        for (i, s) in &scripts {
            self.inputs[*i].signature_script = s.to_vec();
        }
        Ok(scripts.len())
    }

    /// Signs input `input_index`, which spends `spent`, the P2SH output of
    /// the multisig `redeem_script`, with `key`
    /// ([`TxRef::sign_multisig_input`]): returns the signature push, for
    /// [`set_multisig_signatures`](Self::set_multisig_signatures) once
    /// enough signers have signed. A version 0 input commits to its
    /// signature operation count, and a version 1 input to its compute
    /// budget, which must be set before signing:
    /// [`MultisigScript::sig_op_count`](super::MultisigScript::sig_op_count),
    /// [`MultisigScript::compute_budget`](super::MultisigScript::compute_budget).
    pub fn sign_multisig_input(
        &self,
        input_index: usize,
        spent: &KaspaUtxo,
        redeem_script: &[u8],
        key: &SecpPrivateKey,
        hash_type: SigHashType,
    ) -> Result<[u8; 66], Error> {
        let mut reused = SigHashReusedValues::new();
        self.with_ref(|t| {
            t.sign_multisig_input(
                input_index,
                &spent.as_spent(),
                redeem_script,
                key,
                hash_type,
                &mut reused,
            )
        })
    }

    /// Sets the signature script of input `input_index`, which spends
    /// `spent`, the P2SH output of the multisig `redeem_script`, from
    /// signature pushes in any order: the first `required` valid ones in key
    /// order, then the redeem script
    /// ([`TxRef::multisig_signature_script_to_slice`]).
    pub fn set_multisig_signatures(
        &mut self,
        input_index: usize,
        spent: &KaspaUtxo,
        redeem_script: &[u8],
        signatures: &[[u8; 66]],
    ) -> Result<(), Error> {
        let mut reused = SigHashReusedValues::new();
        let len = super::txscript::p2sh_signature_script_len(66 * 20, redeem_script);
        let mut script = vec![0u8; len];
        let n = self.with_ref(|t| {
            t.multisig_signature_script_to_slice(
                input_index,
                &spent.as_spent(),
                redeem_script,
                signatures,
                &mut reused,
                &mut script,
            )
        })?;
        script.truncate(n);
        self.inputs[input_index].signature_script = script;
        Ok(())
    }

    /// Verifies every input spending `utxos` as the node does, with the
    /// script engine and the default
    /// [`EngineOptions`](super::txscript::EngineOptions)
    /// ([`TxRef::verify_inputs`]).
    pub fn verify(&self, utxos: &[KaspaUtxo]) -> Result<(), Error> {
        if utxos.len() != self.inputs.len() {
            return Err(Error::PrevOutCount);
        }
        let spent: Vec<SpentOutput<'_>> = utxos.iter().map(KaspaUtxo::as_spent).collect();
        self.with_ref(|t| t.verify_inputs(&spent, &super::txscript::EngineOptions::new()))
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::UnexpectedEof);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn len(&mut self) -> Result<usize, Error> {
        let n = self.u64()?;
        usize::try_from(n)
            .ok()
            .filter(|&n| n <= self.0.len())
            .ok_or(Error::UnexpectedEof)
    }

    /// A count of items at least `min` bytes long each.
    fn count(&mut self, min: usize) -> Result<usize, Error> {
        let n = self.u64()?;
        usize::try_from(n)
            .ok()
            .filter(|&n| n <= self.0.len() / min)
            .ok_or(Error::UnexpectedEof)
    }

    fn var_bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = self.len()?;
        self.take(n)
    }
}
