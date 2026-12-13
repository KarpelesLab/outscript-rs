//! Heap-free Bitcoin transaction signing: a borrowed transaction view
//! ([`RawTx`]) with streaming sighash computation (legacy, BIP-143 segwit v0,
//! BIP-341 taproot), serialization into a caller buffer, and txid.
//!
//! Signing an input is: compute its sighash, sign it (e.g.
//! [`SecpPrivateKey::sign_der`](crate::crypto::secp256k1::SecpPrivateKey::sign_der)
//! plus the sighash-type byte, or
//! [`SecpPrivateKey::sign_taproot`](crate::crypto::secp256k1::SecpPrivateKey::sign_taproot)),
//! place the result in that input's `script_sig`/`witness`, then serialize.
//!
//! [`RawTx::legacy_sighash`] and [`RawTx::segwit_v0_sighash`] accept only
//! whole-transaction commitments (`SIGHASH_ALL`, plus Bitcoin Cash
//! `ALL|FORKID` for the BIP-143 preimage). For other types the PSBT signer
//! offers explicit opt-in via [`crate::psbt::Psbt::sign_to_slice_with_sighash_types`].
//! Taproot supports every BIP-341 hash type, the annex and script-path
//! spends through [`RawTx::taproot_sighash`].
//!
//! For verification, [`RawTx::legacy_sighash_any_type`] and
//! [`RawTx::segwit_v0_sighash_any_type`] (or
//! [`SegwitV0Midstate::sighash_any_type`]) compute the legacy and BIP-143
//! sighashes of any hash type exactly as Bitcoin Core's `SignatureHash` does,
//! quirks included (`OP_CODESEPARATOR` removal, the `SIGHASH_SINGLE` bug).
//!
//! The unified opt-in sighash ([`RawTx::unified_sighash`]), selected by
//! [`SIGHASH_UNIFIED`] in the hash type, covers every script type and hash
//! type.
//!
//! Bitcoin Cash's `SIGHASH_FORKID` signature hash ([`RawTx::bch_sighash`],
//! or [`SegwitV0Midstate::bch_sighash`]) covers every hash type, the
//! CashTokens prefix of the spent output and `SIGHASH_UTXOS`
//! ([`BCH_SIGHASH_UTXOS`]).

pub use crate::Error;

use purecrypto::hash::{Digest, Sha256};

use crate::btcvarint::BtcVarInt;
use crate::crypto::secp256k1::tagged_hash;
use crate::hash::sha256_once;
use crate::sink::{Counter, HashSink, Sink, SliceSink};

/// A transaction input.
#[derive(Debug, Clone, Copy, Default)]
pub struct RawTxIn<'a> {
    /// Id of the spent transaction, in display (big-endian) byte order.
    pub txid: [u8; 32],
    /// Index of the spent output.
    pub vout: u32,
    /// The scriptSig (empty for segwit spends and when computing sighashes).
    pub script_sig: &'a [u8],
    /// The sequence number.
    pub sequence: u32,
    /// The witness stack (empty for legacy spends).
    pub witness: &'a [&'a [u8]],
}

/// A transaction output.
#[derive(Debug, Clone, Copy, Default)]
pub struct RawTxOut<'a> {
    /// Amount in satoshis.
    pub amount: u64,
    /// The scriptPubKey.
    pub script: &'a [u8],
}

/// The output an input spends, as needed by taproot sighashes.
pub type PrevOut<'a> = RawTxOut<'a>;

/// A borrowed transaction.
#[derive(Debug, Clone, Copy, Default)]
pub struct RawTx<'a> {
    /// Transaction version.
    pub version: u32,
    /// Inputs.
    pub inputs: &'a [RawTxIn<'a>],
    /// Outputs.
    pub outputs: &'a [RawTxOut<'a>],
    /// Lock time.
    pub locktime: u32,
}

/// The P2PKH script used as the BIP-143 scriptCode of a P2WPKH spend.
pub(crate) fn p2pkh_script_code(pk_hash: &[u8; 20]) -> [u8; 25] {
    let mut s = [0u8; 25];
    s[..3].copy_from_slice(&[0x76, 0xa9, 0x14]);
    s[3..23].copy_from_slice(pk_hash);
    s[23..].copy_from_slice(&[0x88, 0xac]);
    s
}

fn put_varint<S: Sink + ?Sized>(s: &mut S, v: usize) {
    let (buf, len) = BtcVarInt(v as u64).to_array();
    s.put(&buf[..len]);
}

fn put_outpoint<S: Sink + ?Sized>(s: &mut S, input: &RawTxIn<'_>) {
    let mut txid = input.txid;
    txid.reverse();
    s.put(&txid);
    s.put(&input.vout.to_le_bytes());
}

fn put_output<S: Sink + ?Sized>(s: &mut S, output: &RawTxOut<'_>) {
    s.put(&output.amount.to_le_bytes());
    put_varint(s, output.script.len());
    s.put(output.script);
}

/// Finishes a streamed double SHA-256.
fn dsha256_finish(h: HashSink<Sha256>) -> [u8; 32] {
    sha256_once(&h.0.finalize())
}

/// Double SHA-256 of whatever `f` writes.
fn dsha256_with(f: impl FnOnce(&mut HashSink<Sha256>)) -> [u8; 32] {
    let mut h = HashSink(Sha256::new());
    f(&mut h);
    dsha256_finish(h)
}

/// Single SHA-256 of whatever `f` writes.
fn sha256_with(f: impl FnOnce(&mut HashSink<Sha256>)) -> [u8; 32] {
    let mut h = HashSink(Sha256::new());
    f(&mut h);
    h.0.finalize()
}

/// A transaction as seen by the sighash algorithms: only outpoints,
/// sequences, outputs, version and locktime matter. Implemented by [`RawTx`]
/// and by the PSBT unsigned-transaction view.
pub(crate) trait TxSource {
    fn version(&self) -> u32;
    fn locktime(&self) -> u32;
    fn input_count(&self) -> usize;
    /// Calls `f` with each input (scripts and witnesses are ignored).
    fn for_each_input(&self, f: &mut dyn FnMut(&RawTxIn<'_>));
    /// Calls `f` with each output.
    fn for_each_output(&self, f: &mut dyn FnMut(&RawTxOut<'_>));
}

impl TxSource for RawTx<'_> {
    fn version(&self) -> u32 {
        self.version
    }
    fn locktime(&self) -> u32 {
        self.locktime
    }
    fn input_count(&self) -> usize {
        self.inputs.len()
    }
    fn for_each_input(&self, f: &mut dyn FnMut(&RawTxIn<'_>)) {
        self.inputs.iter().for_each(f)
    }
    fn for_each_output(&self, f: &mut dyn FnMut(&RawTxOut<'_>)) {
        self.outputs.iter().for_each(f)
    }
}

fn output_count<T: TxSource + ?Sized>(tx: &T) -> usize {
    let mut n = 0;
    tx.for_each_output(&mut |_| n += 1);
    n
}

/// Bitcoin Cash `SIGHASH_FORKID` (0x40): the signature hash is the
/// BIP-143-style one of [`RawTx::bch_sighash`].
pub const BCH_SIGHASH_FORKID: u32 = 0x40;

/// Bitcoin Cash `SIGHASH_UTXOS` (0x20, CHIP-2022-02-CashTokens): the
/// signature also commits to every output the transaction spends. It needs
/// [`BCH_SIGHASH_FORKID`] and excludes `SIGHASH_ANYONECANPAY`. (Bitcoin
/// Knots' [`SIGHASH_UNIFIED`] uses the same bit without the fork id.)
pub const BCH_SIGHASH_UTXOS: u32 = 0x20;

/// `SIGHASH_ALL`: the signature commits to every input and output.
const SIGHASH_ALL: u32 = 0x01;
/// `SIGHASH_ALL|SIGHASH_FORKID` of the Bitcoin Cash style networks (fork id
/// 0), signed over the BIP-143 preimage.
const SIGHASH_ALL_FORKID: u32 = 0x41;

/// The legacy sighash of input `index` of `tx` (see [`RawTx::legacy_sighash`]).
pub(crate) fn legacy_sighash_of<T: TxSource + ?Sized>(
    tx: &T,
    index: usize,
    script_code: &[u8],
    sighash_type: u32,
) -> Result<[u8; 32], Error> {
    if index >= tx.input_count() {
        return Err(Error::InputIndex);
    }
    // the preimage below is the SIGHASH_ALL one
    if sighash_type != SIGHASH_ALL {
        return Err(Error::UnsupportedSighash);
    }
    Ok(dsha256_with(|s| {
        s.put(&tx.version().to_le_bytes());
        put_varint(s, tx.input_count());
        let mut i = 0;
        tx.for_each_input(&mut |input| {
            let script = if i == index { script_code } else { &[] };
            put_outpoint(s, input);
            put_varint(s, script.len());
            s.put(script);
            s.put(&input.sequence.to_le_bytes());
            i += 1;
        });
        put_varint(s, output_count(tx));
        tx.for_each_output(&mut |o| put_output(s, o));
        s.put(&tx.locktime().to_le_bytes());
        s.put(&sighash_type.to_le_bytes());
    }))
}

/// `SIGHASH_NONE`, as the legacy and BIP-143 algorithms read the low five
/// bits of the hash type.
const SIGHASH_NONE: u32 = 0x02;
/// `SIGHASH_SINGLE`, likewise.
const SIGHASH_SINGLE: u32 = 0x03;
/// `SIGHASH_ANYONECANPAY`.
const SIGHASH_ANYONECANPAY: u32 = 0x80;
/// `OP_CODESEPARATOR`.
const OP_CODESEPARATOR: u8 = 0xab;

/// Reads the operation at `*pc` of `script` as Bitcoin Core's `GetScriptOp`
/// does: the opcode and, for a push, its data (empty otherwise).
///
/// Returns `None` at the end of the script and for a truncated push; `*pc`
/// then stays where Core's iterator stays (past the opcode and any length
/// bytes that could be read), which the legacy scriptCode serialization and
/// `FindAndDelete` depend on.
pub(crate) fn get_script_op<'s>(script: &'s [u8], pc: &mut usize) -> Option<(u8, &'s [u8])> {
    let opcode = *script.get(*pc)?;
    *pc += 1;
    if opcode > 0x4e {
        return Some((opcode, &[]));
    }
    let rest = &script[*pc..];
    let (len, len_bytes) = match opcode {
        0x4c => (*rest.first()? as usize, 1),
        0x4d => (
            u16::from_le_bytes(rest.get(..2)?.try_into().ok()?) as usize,
            2,
        ),
        0x4e => (
            u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize,
            4,
        ),
        n => (n as usize, 0),
    };
    *pc += len_bytes;
    let data = script[*pc..].get(..len)?;
    *pc += len;
    Some((opcode, data))
}

/// Writes a legacy scriptCode as Bitcoin Core's signature serializer does:
/// compact-size length, then the script with every `OP_CODESEPARATOR`
/// removed.
///
/// Like Core, the walk stops at a truncated push: the length still counts the
/// whole script, but the bytes after the truncated push are not written.
fn put_script_code_without_codeseparators<S: Sink + ?Sized>(s: &mut S, script: &[u8]) {
    let mut separators = 0;
    let mut pc = 0;
    while let Some((op, _)) = get_script_op(script, &mut pc) {
        separators += (op == OP_CODESEPARATOR) as usize;
    }
    put_varint(s, script.len() - separators);
    let (mut pc, mut begin) = (0, 0);
    while let Some((op, _)) = get_script_op(script, &mut pc) {
        if op == OP_CODESEPARATOR {
            s.put(&script[begin..pc - 1]);
            begin = pc;
        }
    }
    if begin != script.len() {
        s.put(&script[begin..pc]);
    }
}

/// The legacy sighash of input `index` (which must exist) for any hash type,
/// as Bitcoin Core's `SignatureHash` computes it for `SigVersion::BASE` (see
/// [`RawTx::legacy_sighash_any_type`]).
pub(crate) fn legacy_sighash_any_type_of<T: TxSource + ?Sized>(
    tx: &T,
    index: usize,
    script_code: &[u8],
    hash_type: u32,
) -> [u8; 32] {
    let n_outputs = output_count(tx);
    let anyone_can_pay = hash_type & SIGHASH_ANYONECANPAY != 0;
    let none = hash_type & 0x1f == SIGHASH_NONE;
    let single = hash_type & 0x1f == SIGHASH_SINGLE;
    if single && index >= n_outputs {
        // the historical SIGHASH_SINGLE bug: the "hash" is the number one
        let mut one = [0u8; 32];
        one[0] = 1;
        return one;
    }
    dsha256_with(|s| {
        s.put(&tx.version().to_le_bytes());
        put_varint(s, if anyone_can_pay { 1 } else { tx.input_count() });
        let mut i = 0;
        tx.for_each_input(&mut |input| {
            if i == index {
                put_outpoint(s, input);
                put_script_code_without_codeseparators(s, script_code);
                s.put(&input.sequence.to_le_bytes());
            } else if !anyone_can_pay {
                put_outpoint(s, input);
                put_varint(s, 0);
                let sequence = if single || none { 0 } else { input.sequence };
                s.put(&sequence.to_le_bytes());
            }
            i += 1;
        });
        let n = if none {
            0
        } else if single {
            index + 1
        } else {
            n_outputs
        };
        put_varint(s, n);
        let mut i = 0;
        tx.for_each_output(&mut |o| {
            if i < n {
                if single && i != index {
                    // an empty output: amount -1, empty script
                    s.put(&u64::MAX.to_le_bytes());
                    put_varint(s, 0);
                } else {
                    put_output(s, o);
                }
            }
            i += 1;
        });
        s.put(&tx.locktime().to_le_bytes());
        s.put(&hash_type.to_le_bytes());
    })
}

/// The BIP-143 midstate of `tx` (see [`RawTx::segwit_v0_midstate`]).
pub(crate) fn segwit_v0_midstate_of<T: TxSource + ?Sized>(tx: &T) -> SegwitV0Midstate {
    let mut prevouts = HashSink(Sha256::new());
    let mut sequences = HashSink(Sha256::new());
    tx.for_each_input(&mut |i| {
        put_outpoint(&mut prevouts, i);
        sequences.put(&i.sequence.to_le_bytes());
    });
    SegwitV0Midstate {
        version: tx.version(),
        locktime: tx.locktime(),
        hash_prevouts: dsha256_finish(prevouts),
        hash_sequence: dsha256_finish(sequences),
        hash_outputs: dsha256_with(|s| tx.for_each_output(&mut |o| put_output(s, o))),
    }
}

/// The BIP-341 midstate of `tx` given the outputs its inputs spend, in order
/// (see [`RawTx::taproot_midstate`]).
pub(crate) fn taproot_midstate_of<'p, T: TxSource + ?Sized>(
    tx: &T,
    prevouts: impl Iterator<Item = PrevOut<'p>>,
) -> Result<TaprootMidstate, Error> {
    let mut amounts = HashSink(Sha256::new());
    let mut scripts = HashSink(Sha256::new());
    let mut count = 0;
    for p in prevouts {
        amounts.put(&p.amount.to_le_bytes());
        put_varint(&mut scripts, p.script.len());
        scripts.put(p.script);
        count += 1;
    }
    if count != tx.input_count() {
        return Err(Error::PrevOutCount);
    }
    let mut outpoints = HashSink(Sha256::new());
    let mut sequences = HashSink(Sha256::new());
    tx.for_each_input(&mut |i| {
        put_outpoint(&mut outpoints, i);
        sequences.put(&i.sequence.to_le_bytes());
    });
    Ok(TaprootMidstate {
        version: tx.version(),
        locktime: tx.locktime(),
        input_count: count,
        sha_prevouts: outpoints.0.finalize(),
        sha_amounts: amounts.0.finalize(),
        sha_scriptpubkeys: scripts.0.finalize(),
        sha_sequences: sequences.0.finalize(),
        sha_outputs: sha256_with(|s| tx.for_each_output(&mut |o| put_output(s, o))),
    })
}

impl<'a> RawTx<'a> {
    /// Reports whether any input carries witness data.
    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    /// Serializes the transaction, with witness data if `witness`.
    fn write<S: Sink + ?Sized>(&self, s: &mut S, witness: bool) {
        s.put(&self.version.to_le_bytes());
        if witness {
            s.put(&[0x00, 0x01]);
        }
        put_varint(s, self.inputs.len());
        for input in self.inputs {
            put_outpoint(s, input);
            put_varint(s, input.script_sig.len());
            s.put(input.script_sig);
            s.put(&input.sequence.to_le_bytes());
        }
        put_varint(s, self.outputs.len());
        for output in self.outputs {
            put_output(s, output);
        }
        if witness {
            for input in self.inputs {
                put_varint(s, input.witness.len());
                for item in input.witness {
                    put_varint(s, item.len());
                    s.put(item);
                }
            }
        }
        s.put(&self.locktime.to_le_bytes());
    }

    /// Streams the serialization without witness data.
    pub(crate) fn write_unsigned(&self, s: &mut dyn Sink) {
        self.write(s, false)
    }

    /// The serialized length (with witness data if any input has some).
    pub fn serialized_len(&self) -> usize {
        let mut c = Counter::default();
        self.write(&mut c, self.has_witness());
        c.0
    }

    /// Serializes the transaction into `out` (with witness data if any input
    /// has some), returning the number of bytes written.
    pub fn serialize_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut s = SliceSink::new(out);
        self.write(&mut s, self.has_witness());
        s.finish().ok_or(Error::BufferTooSmall)
    }

    /// The transaction id (double SHA-256 of the non-witness serialization, in
    /// display byte order).
    pub fn txid(&self) -> [u8; 32] {
        let mut h = dsha256_with(|s| self.write(s, false));
        h.reverse();
        h
    }

    /// The pre-segwit sighash of input `index`: the transaction with every
    /// scriptSig emptied except `script_code` at `index`, followed by the
    /// 4-byte `sighash_type`, double SHA-256'd.
    ///
    /// That is the `SIGHASH_ALL` preimage: any `sighash_type` other than 1
    /// fails with [`Error::UnsupportedSighash`].
    pub fn legacy_sighash(
        &self,
        index: usize,
        script_code: &[u8],
        sighash_type: u32,
    ) -> Result<[u8; 32], Error> {
        legacy_sighash_of(self, index, script_code, sighash_type)
    }

    /// The pre-segwit sighash of input `index` for any `hash_type`, exactly as
    /// Bitcoin Core's `SignatureHash` computes it when verifying a legacy
    /// (bare or P2SH) input.
    ///
    /// `hash_type` is the signature's last byte (or any 32-bit value, which is
    /// what the preimage commits to): its low five bits select
    /// `SIGHASH_NONE` (2) or `SIGHASH_SINGLE` (3), anything else signs every
    /// output, and bit 0x80 is `SIGHASH_ANYONECANPAY`. `script_code` is
    /// serialized with its `OP_CODESEPARATOR`s removed; the caller has already
    /// cut it at the last executed separator and removed the signature from it
    /// (`FindAndDelete`).
    ///
    /// `SIGHASH_SINGLE` without an output at `index` reproduces the consensus
    /// bug: the result is the number one (`01 00 .. 00`), not a hash.
    pub fn legacy_sighash_any_type(
        &self,
        index: usize,
        script_code: &[u8],
        hash_type: u32,
    ) -> Result<[u8; 32], Error> {
        if index >= self.inputs.len() {
            return Err(Error::InputIndex);
        }
        Ok(legacy_sighash_any_type_of(
            self,
            index,
            script_code,
            hash_type,
        ))
    }

    /// The BIP-143 (segwit v0) sighash of input `index` for any `hash_type`,
    /// as Bitcoin Core computes it when verifying (see
    /// [`SegwitV0Midstate::sighash_any_type`], which reuses the midstate
    /// across inputs).
    pub fn segwit_v0_sighash_any_type(
        &self,
        index: usize,
        script_code: &[u8],
        amount: u64,
        hash_type: u32,
    ) -> Result<[u8; 32], Error> {
        self.segwit_v0_midstate()
            .sighash_any_type(self, index, script_code, amount, hash_type)
    }

    /// The Bitcoin Cash signature hash (`SIGHASH_FORKID`, fork id 0) of
    /// input `index` spending `utxo`, for any `hash_type`, as Bitcoin Cash
    /// Node computes it.
    ///
    /// The preimage is BIP-143's, extended by CHIP-2022-02-CashTokens:
    ///
    /// - if `utxo.script` (the spent output's whole script field, as
    ///   `BtcTxOutput::script` holds
    ///   it) starts with a token prefix, the prefix is signed right before
    ///   the scriptCode, whatever the hash type ([`Error::CashToken`] if the
    ///   prefix is invalid); the scriptCode itself never includes it;
    /// - with [`BCH_SIGHASH_UTXOS`], `hashUtxos` (the double SHA-256 of
    ///   every spent output, in input order, serialized as outputs, token
    ///   prefixes included) follows `hashPrevouts`; `prevouts` lists them
    ///   (it is ignored otherwise, and may be empty).
    ///
    /// `hash_type` must include [`BCH_SIGHASH_FORKID`], and not combine
    /// `SIGHASH_UTXOS` with `SIGHASH_ANYONECANPAY`
    /// ([`Error::UnsupportedSighash`]); the outputs are signed as BIP-143
    /// does for `SIGHASH_ALL`, `NONE` and `SINGLE`. The amount signed is
    /// `utxo.amount`.
    pub fn bch_sighash(
        &self,
        index: usize,
        script_code: &[u8],
        utxo: PrevOut<'_>,
        hash_type: u32,
        prevouts: &[PrevOut<'_>],
    ) -> Result<[u8; 32], Error> {
        self.segwit_v0_midstate()
            .bch_sighash(self, index, script_code, utxo, hash_type, prevouts)
    }

    /// Precomputes the BIP-143 hashes shared by every input's sighash.
    pub fn segwit_v0_midstate(&self) -> SegwitV0Midstate {
        segwit_v0_midstate_of(self)
    }

    /// The BIP-143 (segwit v0) sighash of input `index`. Prefer
    /// [`segwit_v0_midstate`](Self::segwit_v0_midstate) when signing several
    /// inputs.
    ///
    /// Only the whole-transaction preimage is implemented: a `sighash_type`
    /// other than `SIGHASH_ALL` (1) or the Bitcoin Cash `ALL|FORKID` (0x41)
    /// fails with [`Error::UnsupportedSighash`].
    pub fn segwit_v0_sighash(
        &self,
        index: usize,
        script_code: &[u8],
        amount: u64,
        sighash_type: u32,
    ) -> Result<[u8; 32], Error> {
        let input = self.inputs.get(index).ok_or(Error::InputIndex)?;
        if !matches!(sighash_type, SIGHASH_ALL | SIGHASH_ALL_FORKID) {
            return Err(Error::UnsupportedSighash);
        }
        Ok(self
            .segwit_v0_midstate()
            .sighash(input, script_code, amount, sighash_type))
    }

    /// The BIP-341 signature hash of input `index` for any hash type, key or
    /// script path, with or without an annex (see [`TapSighash`]).
    ///
    /// `midstate` comes from [`taproot_midstate`](Self::taproot_midstate) over
    /// the same `prevouts` (the outputs the inputs spend, in order); computing
    /// it once serves every input.
    pub fn taproot_sighash(
        &self,
        midstate: &TaprootMidstate,
        prevouts: &[PrevOut<'_>],
        index: usize,
        opts: &TapSighash<'_>,
    ) -> Result<[u8; 32], Error> {
        if prevouts.len() != self.inputs.len() {
            return Err(Error::PrevOutCount);
        }
        let prevout = *prevouts.get(index).ok_or(Error::InputIndex)?;
        taproot_sighash_of(self, midstate, index, prevout, opts)
    }

    /// The unified opt-in signature hash of input `index` (see
    /// [`UnifiedSpend`]), for a `hash_type` that sets [`SIGHASH_UNIFIED`] (see
    /// [`is_unified_hash_type`]).
    ///
    /// `midstate` comes from [`taproot_midstate`](Self::taproot_midstate) over
    /// the same `prevouts` (the outputs the inputs spend, in order): the
    /// aggregates are BIP-341's, and computing them once serves every input.
    ///
    /// Signatures over it are made as usual for the script type: DER ECDSA
    /// plus the hash type byte for bare, P2SH and segwit v0, and BIP-340 plus
    /// the hash type byte (always 65 bytes) for taproot. Fails with
    /// [`Error::OutputIndex`] for `SIGHASH_SINGLE` without an output at
    /// `index`.
    pub fn unified_sighash(
        &self,
        midstate: &TaprootMidstate,
        prevouts: &[PrevOut<'_>],
        index: usize,
        hash_type: u8,
        spend: &UnifiedSpend<'_>,
    ) -> Result<[u8; 32], Error> {
        if prevouts.len() != self.inputs.len() {
            return Err(Error::PrevOutCount);
        }
        let prevout = *prevouts.get(index).ok_or(Error::InputIndex)?;
        unified_sighash_of(self, midstate, index, prevout, hash_type, spend)
    }

    /// Precomputes the BIP-341 hashes shared by every input's taproot sighash
    /// (and unified sighash). `prevouts` are the outputs spent by each input,
    /// in order.
    pub fn taproot_midstate(&self, prevouts: &[PrevOut<'_>]) -> Result<TaprootMidstate, Error> {
        taproot_midstate_of(self, prevouts.iter().copied())
    }
}

/// BIP-143 hashes shared by every input of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegwitV0Midstate {
    version: u32,
    locktime: u32,
    hash_prevouts: [u8; 32],
    hash_sequence: [u8; 32],
    hash_outputs: [u8; 32],
}

impl SegwitV0Midstate {
    /// The BIP-143 sighash for `input` (which must belong to the transaction
    /// this midstate was computed from), spending `amount` satoshis under
    /// `script_code` (for P2WPKH: the P2PKH script of the key hash; for P2WSH:
    /// the witness script).
    ///
    /// This is the `SIGHASH_ALL` preimage, so `sighash_type` must be 1 (or
    /// the Bitcoin Cash `ALL|FORKID`, 0x41): the result for any other type is
    /// not that type's sighash. [`RawTx::segwit_v0_sighash`] checks it.
    pub fn sighash(
        &self,
        input: &RawTxIn<'_>,
        script_code: &[u8],
        amount: u64,
        sighash_type: u32,
    ) -> [u8; 32] {
        dsha256_with(|s| {
            s.put(&self.version.to_le_bytes());
            s.put(&self.hash_prevouts);
            s.put(&self.hash_sequence);
            put_outpoint(s, input);
            put_varint(s, script_code.len());
            s.put(script_code);
            s.put(&amount.to_le_bytes());
            s.put(&input.sequence.to_le_bytes());
            s.put(&self.hash_outputs);
            s.put(&self.locktime.to_le_bytes());
            s.put(&sighash_type.to_le_bytes());
        })
    }

    /// The BIP-143 sighash of input `index` of `tx` (the transaction this
    /// midstate was computed from) for any `hash_type`, spending `amount`
    /// satoshis under `script_code`, as Bitcoin Core computes it when
    /// verifying.
    ///
    /// The low five bits of `hash_type` select `SIGHASH_NONE` (2) or
    /// `SIGHASH_SINGLE` (3), anything else signs every output, and bit 0x80 is
    /// `SIGHASH_ANYONECANPAY`. `SIGHASH_SINGLE` without an output at `index`
    /// commits to a zero output hash.
    pub fn sighash_any_type(
        &self,
        tx: &RawTx<'_>,
        index: usize,
        script_code: &[u8],
        amount: u64,
        hash_type: u32,
    ) -> Result<[u8; 32], Error> {
        let input = tx.inputs.get(index).ok_or(Error::InputIndex)?;
        Ok(self.sighash_for_input(input, script_code, amount, hash_type, tx.outputs.get(index)))
    }

    /// BIP-143 for an already resolved input. For SINGLE, `single_output`
    /// is the output at the same index, if any. Other types ignore it.
    pub(crate) fn sighash_for_input(
        &self,
        input: &RawTxIn<'_>,
        script_code: &[u8],
        amount: u64,
        hash_type: u32,
        single_output: Option<&RawTxOut<'_>>,
    ) -> [u8; 32] {
        let anyone_can_pay = hash_type & SIGHASH_ANYONECANPAY != 0;
        let none = hash_type & 0x1f == SIGHASH_NONE;
        let single = hash_type & 0x1f == SIGHASH_SINGLE;
        let zero = [0u8; 32];
        let hash_prevouts = if anyone_can_pay {
            zero
        } else {
            self.hash_prevouts
        };
        let hash_sequence = if anyone_can_pay || single || none {
            zero
        } else {
            self.hash_sequence
        };
        let hash_outputs = if !single && !none {
            self.hash_outputs
        } else if let (true, Some(output)) = (single, single_output) {
            dsha256_with(|s| put_output(s, output))
        } else {
            zero
        };
        dsha256_with(|s| {
            s.put(&self.version.to_le_bytes());
            s.put(&hash_prevouts);
            s.put(&hash_sequence);
            put_outpoint(s, input);
            put_varint(s, script_code.len());
            s.put(script_code);
            s.put(&amount.to_le_bytes());
            s.put(&input.sequence.to_le_bytes());
            s.put(&hash_outputs);
            s.put(&self.locktime.to_le_bytes());
            s.put(&hash_type.to_le_bytes());
        })
    }
}

impl SegwitV0Midstate {
    /// The Bitcoin Cash `SIGHASH_FORKID` signature hash of input `index` of
    /// `tx` (the transaction this midstate was computed from); see
    /// [`RawTx::bch_sighash`].
    pub fn bch_sighash(
        &self,
        tx: &RawTx<'_>,
        index: usize,
        script_code: &[u8],
        utxo: PrevOut<'_>,
        hash_type: u32,
        prevouts: &[PrevOut<'_>],
    ) -> Result<[u8; 32], Error> {
        let input = tx.inputs.get(index).ok_or(Error::InputIndex)?;
        let anyone_can_pay = hash_type & SIGHASH_ANYONECANPAY != 0;
        let utxos = hash_type & BCH_SIGHASH_UTXOS != 0;
        if hash_type & BCH_SIGHASH_FORKID == 0 || (utxos && anyone_can_pay) {
            return Err(Error::UnsupportedSighash);
        }
        let hash_utxos = if utxos {
            if prevouts.len() != tx.inputs.len() {
                return Err(Error::PrevOutCount);
            }
            Some(dsha256_with(|s| {
                prevouts.iter().for_each(|p| put_output(s, p))
            }))
        } else {
            None
        };
        let (token, _) = crate::cashtoken::split_token_prefix(utxo.script)?;
        let none = hash_type & 0x1f == SIGHASH_NONE;
        let single = hash_type & 0x1f == SIGHASH_SINGLE;
        let zero = [0u8; 32];
        let hash_prevouts = if anyone_can_pay {
            zero
        } else {
            self.hash_prevouts
        };
        let hash_sequence = if anyone_can_pay || single || none {
            zero
        } else {
            self.hash_sequence
        };
        let hash_outputs = if !single && !none {
            self.hash_outputs
        } else if let (true, Some(output)) = (single, tx.outputs.get(index)) {
            dsha256_with(|s| put_output(s, output))
        } else {
            zero
        };
        Ok(dsha256_with(|s| {
            s.put(&self.version.to_le_bytes());
            s.put(&hash_prevouts);
            if let Some(h) = &hash_utxos {
                s.put(h);
            }
            s.put(&hash_sequence);
            put_outpoint(s, input);
            if let Some(token) = &token {
                token.write(&mut |b| s.put(b));
            }
            put_varint(s, script_code.len());
            s.put(script_code);
            s.put(&utxo.amount.to_le_bytes());
            s.put(&input.sequence.to_le_bytes());
            s.put(&hash_outputs);
            s.put(&self.locktime.to_le_bytes());
            s.put(&hash_type.to_le_bytes());
        }))
    }
}

/// BIP-341 hashes shared by every input of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaprootMidstate {
    version: u32,
    locktime: u32,
    input_count: usize,
    sha_prevouts: [u8; 32],
    sha_amounts: [u8; 32],
    sha_scriptpubkeys: [u8; 32],
    sha_sequences: [u8; 32],
    sha_outputs: [u8; 32],
}

impl TaprootMidstate {
    fn common(&self, hash_type: u8, spend_type: u8, index: u32) -> [u8; 175] {
        let mut buf = [0u8; 175];
        buf[0] = 0x00; // epoch
        buf[1] = hash_type;
        buf[2..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..10].copy_from_slice(&self.locktime.to_le_bytes());
        buf[10..42].copy_from_slice(&self.sha_prevouts);
        buf[42..74].copy_from_slice(&self.sha_amounts);
        buf[74..106].copy_from_slice(&self.sha_scriptpubkeys);
        buf[106..138].copy_from_slice(&self.sha_sequences);
        buf[138..170].copy_from_slice(&self.sha_outputs);
        buf[170] = spend_type; // no annex
        buf[171..].copy_from_slice(&index.to_le_bytes());
        buf
    }

    fn check(&self, index: usize) -> Result<u32, Error> {
        if index >= self.input_count {
            return Err(Error::InputIndex);
        }
        Ok(index as u32)
    }

    /// The BIP-341 key-path `SIGHASH_DEFAULT` sighash of input `index`.
    pub fn key_spend_sighash(&self, index: usize) -> Result<[u8; 32], Error> {
        self.key_spend_sighash_with_type(index, 0x00)
    }

    /// The BIP-341 key-path sighash of input `index` for `SIGHASH_DEFAULT`
    /// (0x00) or `SIGHASH_ALL` (0x01), the two types committing to the whole
    /// transaction. A `SIGHASH_ALL` signature carries the type as a 65th byte.
    pub fn key_spend_sighash_with_type(
        &self,
        index: usize,
        hash_type: u8,
    ) -> Result<[u8; 32], Error> {
        if hash_type > 0x01 {
            return Err(Error::UnsupportedSighash);
        }
        let common = self.common(hash_type, 0x00, self.check(index)?);
        Ok(tagged_hash("TapSighash", &[&common]))
    }

    /// The BIP-342 script-path `SIGHASH_DEFAULT` sighash of input `index` for a
    /// tapscript leaf (leaf version 0xc0, no code separator).
    pub fn script_path_sighash(&self, index: usize, leaf_script: &[u8]) -> Result<[u8; 32], Error> {
        let common = self.common(0x00, 0x02, self.check(index)?);
        let (len_buf, len_len) = BtcVarInt(leaf_script.len() as u64).to_array();
        let tapleaf_hash = tagged_hash("TapLeaf", &[&[0xc0], &len_buf[..len_len], leaf_script]);
        Ok(tagged_hash(
            "TapSighash",
            &[
                &common,
                &tapleaf_hash,
                &[0x00],                       // key_version
                &0xffff_ffffu32.to_le_bytes(), // codesep position
            ],
        ))
    }
}

/// The script-path extension of a taproot sighash (BIP-342): which leaf is
/// being executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TapScriptPath {
    /// The `TapLeaf` hash of the executed script (see
    /// [`tapleaf_hash`](crate::taproot::tapleaf_hash)).
    pub leaf_hash: [u8; 32],
    /// Position of the last executed `OP_CODESEPARATOR`, or `0xffff_ffff` if
    /// none was executed.
    pub codesep_pos: u32,
}

impl TapScriptPath {
    /// A script-path spend of the leaf with this hash, with no
    /// `OP_CODESEPARATOR` executed.
    pub const fn new(leaf_hash: [u8; 32]) -> Self {
        TapScriptPath {
            leaf_hash,
            codesep_pos: 0xffff_ffff,
        }
    }

    /// Sets the position of the last executed `OP_CODESEPARATOR`.
    #[must_use]
    pub const fn with_codesep_pos(mut self, pos: u32) -> Self {
        self.codesep_pos = pos;
        self
    }
}

/// What a BIP-341 signature commits to: the hash type, an optional annex, and
/// for a script-path spend the executed leaf.
///
/// The default is a key-path `SIGHASH_DEFAULT` signature with no annex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct TapSighash<'a> {
    /// `SIGHASH_DEFAULT` (0x00), `ALL` (0x01), `NONE` (0x02) or `SINGLE`
    /// (0x03), the last three optionally with `ANYONECANPAY` (0x80). Any
    /// non-default type is appended to the signature as a 65th byte.
    pub hash_type: u8,
    /// The annex (the last witness item when it starts with 0x50), if any.
    pub annex: Option<&'a [u8]>,
    /// The executed leaf, for a script-path spend.
    pub script_path: Option<TapScriptPath>,
}

impl<'a> TapSighash<'a> {
    /// A key-path signature hash of the given type.
    pub const fn new(hash_type: u8) -> Self {
        TapSighash {
            hash_type,
            annex: None,
            script_path: None,
        }
    }

    /// Commits to the annex (which must start with 0x50).
    #[must_use]
    pub const fn with_annex(mut self, annex: &'a [u8]) -> Self {
        self.annex = Some(annex);
        self
    }

    /// Makes this a script-path signature hash for the given leaf.
    #[must_use]
    pub const fn with_script_path(mut self, leaf: TapScriptPath) -> Self {
        self.script_path = Some(leaf);
        self
    }
}

/// The BIP-341 signature hash of input `index` of `tx`, whose spent output is
/// `prevout` (see [`RawTx::taproot_sighash`]).
pub(crate) fn taproot_sighash_of<T: TxSource + ?Sized>(
    tx: &T,
    mid: &TaprootMidstate,
    index: usize,
    prevout: PrevOut<'_>,
    opts: &TapSighash<'_>,
) -> Result<[u8; 32], Error> {
    if !matches!(opts.hash_type, 0x00..=0x03 | 0x81..=0x83) {
        return Err(Error::UnsupportedSighash);
    }
    mid.check(index)?;
    if let Some(annex) = opts.annex
        && annex.first() != Some(&0x50)
    {
        return Err(Error::InvalidData);
    }
    let annex_sha = opts.annex.map(|annex| {
        sha256_with(|s| {
            put_varint(s, annex.len());
            s.put(annex);
        })
    });
    taproot_sighash_with_annex_hash(
        tx,
        mid,
        index,
        prevout,
        opts.hash_type,
        annex_sha,
        opts.script_path,
    )
}

/// [`taproot_sighash_of`] with the annex given by its hash (the single
/// SHA-256 of its serialization, compact-size length prefix included), as the
/// script interpreter keeps it.
pub(crate) fn taproot_sighash_with_annex_hash<T: TxSource + ?Sized>(
    tx: &T,
    mid: &TaprootMidstate,
    index: usize,
    prevout: PrevOut<'_>,
    hash_type: u8,
    annex_sha: Option<[u8; 32]>,
    script_path: Option<TapScriptPath>,
) -> Result<[u8; 32], Error> {
    if !matches!(hash_type, 0x00..=0x03 | 0x81..=0x83) {
        return Err(Error::UnsupportedSighash);
    }
    let index32 = mid.check(index)?;
    let anyone_can_pay = hash_type & 0x80 != 0;
    let (none, single) = (hash_type & 3 == 2, hash_type & 3 == 3);

    // SIGHASH_SINGLE commits to the output at the input's own index
    let mut sha_single_output = None;
    if single {
        let mut i = 0;
        tx.for_each_output(&mut |o| {
            if i == index {
                sha_single_output = Some(sha256_with(|s| put_output(s, o)));
            }
            i += 1;
        });
        if sha_single_output.is_none() {
            return Err(Error::OutputIndex);
        }
    }

    let tag = sha256_once(b"TapSighash");
    let mut h = HashSink(Sha256::new());
    h.put(&tag);
    h.put(&tag);
    h.put(&[0x00, hash_type]); // epoch, hash_type
    h.put(&mid.version.to_le_bytes());
    h.put(&mid.locktime.to_le_bytes());
    if !anyone_can_pay {
        h.put(&mid.sha_prevouts);
        h.put(&mid.sha_amounts);
        h.put(&mid.sha_scriptpubkeys);
        h.put(&mid.sha_sequences);
    }
    if !none && !single {
        h.put(&mid.sha_outputs);
    }
    let spend_type = 2 * script_path.is_some() as u8 + annex_sha.is_some() as u8;
    h.put(&[spend_type]);
    if anyone_can_pay {
        let mut i = 0;
        tx.for_each_input(&mut |input| {
            if i == index {
                put_outpoint(&mut h, input);
                put_output(&mut h, &prevout); // amount, then scriptPubKey
                h.put(&input.sequence.to_le_bytes());
            }
            i += 1;
        });
    } else {
        h.put(&index32.to_le_bytes());
    }
    if let Some(sha) = annex_sha {
        h.put(&sha);
    }
    if let Some(sha) = sha_single_output {
        h.put(&sha);
    }
    if let Some(leaf) = script_path {
        h.put(&leaf.leaf_hash);
        h.put(&[0x00]); // key_version
        h.put(&leaf.codesep_pos.to_le_bytes());
    }
    Ok(h.0.finalize())
}

/// The hash type bit selecting the unified opt-in signature hash specified by
/// Bitcoin Knots (`doc/unified-sighash.md`, v29.4.1.knots20260508).
pub const SIGHASH_UNIFIED: u8 = 0x20;

/// What a unified sighash commits to about the script being executed: its
/// script type (the byte BIP-341 uses for the spend type) and per-type data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnifiedSpend<'a> {
    /// Script type 0, a bare or P2SH input, with its scriptCode: the
    /// scriptPubKey or redeem script from the last executed `OP_CODESEPARATOR`
    /// on, with the signature being checked removed (the legacy
    /// `FindAndDelete`, a no-op when signing).
    Legacy(&'a [u8]),
    /// Script type 1, a segwit v0 input, with its BIP-143 scriptCode: the
    /// implied P2PKH script for P2WPKH, the witness script for P2WSH.
    SegwitV0(&'a [u8]),
    /// Script type 2 (key path) or 3 (tapscript, with `script_path`), a
    /// taproot input.
    Taproot {
        /// The annex (the last witness item when it starts with 0x50), if any.
        annex: Option<&'a [u8]>,
        /// The executed leaf, for a script-path spend.
        script_path: Option<TapScriptPath>,
    },
}

impl UnifiedSpend<'_> {
    /// A taproot key-path spend without an annex.
    pub const KEY_PATH: UnifiedSpend<'static> = UnifiedSpend::Taproot {
        annex: None,
        script_path: None,
    };

    fn script_type(&self) -> u8 {
        match self {
            UnifiedSpend::Legacy(_) => 0,
            UnifiedSpend::SegwitV0(_) => 1,
            UnifiedSpend::Taproot { script_path, .. } => 2 + script_path.is_some() as u8,
        }
    }
}

/// Reports whether `hash_type` opts `spend` into the unified sighash: it sets
/// [`SIGHASH_UNIFIED`], and for taproot is otherwise one BIP-341 defines
/// (`ALL`, `NONE` or `SINGLE`, optionally with `ANYONECANPAY`). Bare, P2SH and
/// segwit v0 commit to any byte, reading its low five bits as the legacy
/// algorithm does.
pub fn is_unified_hash_type(hash_type: u8, spend: &UnifiedSpend<'_>) -> bool {
    hash_type & SIGHASH_UNIFIED != 0
        && match spend {
            UnifiedSpend::Legacy(_) | UnifiedSpend::SegwitV0(_) => true,
            UnifiedSpend::Taproot { .. } => matches!(hash_type & 0x7f, 0x21..=0x23),
        }
}

/// The unified sighash of input `index` of `tx`, whose spent output is
/// `prevout` (see [`RawTx::unified_sighash`]).
pub(crate) fn unified_sighash_of<T: TxSource + ?Sized>(
    tx: &T,
    mid: &TaprootMidstate,
    index: usize,
    prevout: PrevOut<'_>,
    hash_type: u8,
    spend: &UnifiedSpend<'_>,
) -> Result<[u8; 32], Error> {
    if !is_unified_hash_type(hash_type, spend) {
        return Err(Error::UnsupportedSighash);
    }
    let index32 = mid.check(index)?;
    let anyone_can_pay = hash_type & 0x80 != 0;
    // outputs are read as the legacy algorithm reads them: anything but NONE
    // and SINGLE signs them all
    let (none, single) = (hash_type & 0x1f == 2, hash_type & 0x1f == 3);
    let annex = match spend {
        UnifiedSpend::Taproot { annex, .. } => *annex,
        _ => None,
    };
    if let Some(annex) = annex
        && annex.first() != Some(&0x50)
    {
        return Err(Error::InvalidData);
    }

    // unlike the legacy algorithms, SINGLE needs an output at the input's index
    let mut sha_single_output = None;
    if single {
        let mut i = 0;
        tx.for_each_output(&mut |o| {
            if i == index {
                sha_single_output = Some(sha256_with(|s| put_output(s, o)));
            }
            i += 1;
        });
        if sha_single_output.is_none() {
            return Err(Error::OutputIndex);
        }
    }

    let tag = sha256_once(b"UnifiedSighash");
    let mut h = HashSink(Sha256::new());
    h.put(&tag);
    h.put(&tag);
    h.put(&[0x00, hash_type]); // epoch, hash_type
    h.put(&mid.version.to_le_bytes());
    h.put(&mid.locktime.to_le_bytes());
    h.put(&[0x00]); // locktime is five bytes here
    if !anyone_can_pay {
        h.put(&mid.sha_prevouts);
        h.put(&mid.sha_amounts);
        h.put(&mid.sha_scriptpubkeys);
        h.put(&mid.sha_sequences);
    }
    if !none && !single {
        h.put(&mid.sha_outputs);
    }
    h.put(&[spend.script_type()]);
    if anyone_can_pay {
        let mut i = 0;
        tx.for_each_input(&mut |input| {
            if i == index {
                put_outpoint(&mut h, input);
                put_output(&mut h, &prevout); // amount, then scriptPubKey
                h.put(&input.sequence.to_le_bytes());
            }
            i += 1;
        });
    } else {
        h.put(&index32.to_le_bytes());
    }
    match spend {
        UnifiedSpend::Legacy(code) | UnifiedSpend::SegwitV0(code) => {
            put_varint(&mut h, code.len());
            h.put(code);
        }
        UnifiedSpend::Taproot { .. } => match annex {
            Some(annex) => {
                h.put(&[0x01]);
                h.put(&sha256_with(|s| {
                    put_varint(s, annex.len());
                    s.put(annex);
                }));
            }
            None => h.put(&[0x00]),
        },
    }
    if let Some(sha) = sha_single_output {
        h.put(&sha);
    }
    if let UnifiedSpend::Taproot {
        script_path: Some(leaf),
        ..
    } = spend
    {
        h.put(&leaf.leaf_hash);
        h.put(&[0x00]); // key_version
        h.put(&leaf.codesep_pos.to_le_bytes());
    }
    Ok(h.0.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arr32_le(hex_s: &str) -> [u8; 32] {
        // BIP-143 lists outpoint hashes in serialized (little-endian) order
        let mut a = [0u8; 32];
        hex::decode_to_slice(hex_s, &mut a).unwrap();
        a.reverse();
        a
    }

    /// BIP-143 "Native P2WPKH" example: sighash of the second input.
    #[test]
    fn bip143_native_p2wpkh() {
        let inputs = [
            RawTxIn {
                txid: arr32_le("fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f"),
                vout: 0,
                sequence: 0xffff_ffee,
                ..Default::default()
            },
            RawTxIn {
                txid: arr32_le("ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a"),
                vout: 1,
                sequence: 0xffff_ffff,
                ..Default::default()
            },
        ];
        let mut s0 = [0u8; 25];
        hex::decode_to_slice(
            "76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac",
            &mut s0,
        )
        .unwrap();
        let mut s1 = [0u8; 25];
        hex::decode_to_slice(
            "76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac",
            &mut s1,
        )
        .unwrap();
        let outputs = [
            RawTxOut {
                amount: 112_340_000,
                script: &s0,
            },
            RawTxOut {
                amount: 223_450_000,
                script: &s1,
            },
        ];
        let tx = RawTx {
            version: 1,
            inputs: &inputs,
            outputs: &outputs,
            locktime: 0x11,
        };
        let mut script_code = [0u8; 25];
        hex::decode_to_slice(
            "76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac",
            &mut script_code,
        )
        .unwrap();
        let sighash = tx
            .segwit_v0_sighash(1, &script_code, 600_000_000, 1)
            .unwrap();
        let mut want = [0u8; 32];
        hex::decode_to_slice(
            "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670",
            &mut want,
        )
        .unwrap();
        assert_eq!(sighash, want);

        // unsigned serialization round-trips through the length and buffer APIs
        let mut buf = [0u8; 256];
        let n = tx.serialize_to_slice(&mut buf).unwrap();
        assert_eq!(n, tx.serialized_len());
        assert_eq!(
            tx.serialize_to_slice(&mut buf[..n - 1]),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(tx.segwit_v0_sighash(2, &[], 0, 1), Err(Error::InputIndex));
        assert_eq!(tx.legacy_sighash(2, &[], 1), Err(Error::InputIndex));

        // only the SIGHASH_ALL preimages are implemented
        assert!(tx.legacy_sighash(1, &script_code, 1).is_ok());
        for bad in [0u32, 0x02, 0x03, 0x41, 0x81, 0x82, 0x83, 0x101] {
            assert_eq!(
                tx.legacy_sighash(1, &script_code, bad),
                Err(Error::UnsupportedSighash),
                "{bad:#x}"
            );
        }
        let fork_id = tx
            .segwit_v0_sighash(1, &script_code, 600_000_000, 0x41)
            .unwrap();
        assert_ne!(fork_id, sighash);
        for bad in [0u32, 0x02, 0x03, 0x40, 0x81, 0x82, 0x83, 0xc1, 0x101, 0x141] {
            assert_eq!(
                tx.segwit_v0_sighash(1, &script_code, 600_000_000, bad),
                Err(Error::UnsupportedSighash),
                "{bad:#x}"
            );
        }
        assert_eq!(tx.taproot_midstate(&outputs[..1]), Err(Error::PrevOutCount));
    }
}
