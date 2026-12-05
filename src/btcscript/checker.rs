//! Signature checking: the checker trait the interpreter calls, and the
//! implementation backed by a transaction.

use core::cell::OnceCell;

use crate::Error;
use crate::btcraw::{
    PrevOut, RawTx, SegwitV0Midstate, TapScriptPath, TaprootMidstate, legacy_sighash_any_type_of,
    taproot_sighash_with_annex_hash,
};
use crate::crypto::secp256k1::{SecpPublicKey, bip340_verify};

use super::interpreter::{
    LOCKTIME_THRESHOLD, SEQUENCE_LOCKTIME_DISABLE_FLAG, SEQUENCE_LOCKTIME_MASK,
    SEQUENCE_LOCKTIME_TYPE_FLAG,
};
use super::{ScriptError, ScriptExecutionData, SigVersion};

/// What the interpreter asks of the transaction being verified (Bitcoin
/// Core's `BaseSignatureChecker`).
///
/// Every method has the default of Core's base checker, which fails every
/// check: implement the ones a custom context supports. [`TxSignatureChecker`]
/// is the implementation backed by a transaction.
pub trait SignatureChecker {
    /// Checks an ECDSA signature for `OP_CHECKSIG`/`OP_CHECKMULTISIG` in a
    /// legacy or segwit v0 script.
    ///
    /// `sig` carries its hash type as the last byte; `pubkey` is the element
    /// from the stack, in any encoding; `script_code` is the scriptCode, cut at
    /// the last executed `OP_CODESEPARATOR` and, for [`SigVersion::Base`],
    /// with the signature already removed (`FindAndDelete`). Returns whether
    /// the signature is valid: encoding rules have already been applied.
    fn check_ecdsa_signature(
        &self,
        sig: &[u8],
        pubkey: &[u8],
        script_code: &[u8],
        sigversion: SigVersion,
    ) -> bool {
        let _ = (sig, pubkey, script_code, sigversion);
        false
    }

    /// Checks a BIP-340 signature for a taproot key-path spend
    /// ([`SigVersion::Taproot`]) or a tapscript signature opcode
    /// ([`SigVersion::Tapscript`]). `pubkey` is 32 bytes; `sig` is not empty.
    ///
    /// Fails with [`ScriptError::SchnorrSigSize`],
    /// [`ScriptError::SchnorrSigHashtype`] or [`ScriptError::SchnorrSig`] as
    /// Core does.
    fn check_schnorr_signature(
        &self,
        sig: &[u8],
        pubkey: &[u8],
        sigversion: SigVersion,
        execdata: &ScriptExecutionData,
    ) -> Result<(), ScriptError> {
        let _ = (sig, pubkey, sigversion, execdata);
        Err(ScriptError::UnknownError)
    }

    /// Checks an `OP_CHECKLOCKTIMEVERIFY` operand (non-negative, at most five
    /// bytes) against the transaction.
    fn check_lock_time(&self, lock_time: i64) -> bool {
        let _ = lock_time;
        false
    }

    /// Checks an `OP_CHECKSEQUENCEVERIFY` operand (non-negative, at most five
    /// bytes, disable flag clear) against the input.
    fn check_sequence(&self, sequence: i64) -> bool {
        let _ = sequence;
        false
    }
}

/// A checker for scripts evaluated outside any transaction: every signature,
/// lock time and sequence check fails (Core's `BaseSignatureChecker`).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSignatureChecker;

impl SignatureChecker for NoSignatureChecker {}

/// A transaction with the outputs its inputs spend, and the signature-hash
/// midstates shared by its inputs, computed once (Core's
/// `PrecomputedTransactionData`).
#[derive(Debug)]
pub struct PrecomputedTx<'a> {
    tx: &'a RawTx<'a>,
    prevouts: &'a [PrevOut<'a>],
    segwit: OnceCell<SegwitV0Midstate>,
    taproot: OnceCell<TaprootMidstate>,
}

impl<'a> PrecomputedTx<'a> {
    /// Wraps `tx` and the outputs its inputs spend, one per input in order.
    /// Fails with [`Error::PrevOutCount`] if they do not match the inputs.
    ///
    /// The midstates are computed when an input first needs them.
    pub fn new(tx: &'a RawTx<'a>, prevouts: &'a [PrevOut<'a>]) -> Result<Self, Error> {
        if prevouts.len() != tx.inputs.len() {
            return Err(Error::PrevOutCount);
        }
        Ok(PrecomputedTx {
            tx,
            prevouts,
            segwit: OnceCell::new(),
            taproot: OnceCell::new(),
        })
    }

    /// The transaction.
    pub fn tx(&self) -> &'a RawTx<'a> {
        self.tx
    }

    /// The outputs spent by the inputs.
    pub fn prevouts(&self) -> &'a [PrevOut<'a>] {
        self.prevouts
    }

    /// The checker for input `index`, spending `prevouts[index]`.
    pub fn checker(&self, index: usize) -> Result<TxSignatureChecker<'_>, Error> {
        let prevout = self.prevouts.get(index).ok_or(Error::InputIndex)?;
        Ok(TxSignatureChecker {
            pre: self,
            index,
            amount: prevout.amount,
        })
    }

    fn segwit(&self) -> &SegwitV0Midstate {
        self.segwit.get_or_init(|| self.tx.segwit_v0_midstate())
    }

    fn taproot(&self) -> &TaprootMidstate {
        self.taproot.get_or_init(|| {
            self.tx
                .taproot_midstate(self.prevouts)
                .expect("prevouts match the inputs")
        })
    }
}

/// The checker of one input of a transaction (Core's
/// `GenericTransactionSignatureChecker`): legacy, BIP-143 and BIP-341/342
/// signature hashes of every hash type, lax-DER ECDSA as consensus parses it,
/// BIP-340 Schnorr, and the BIP-65/BIP-112 lock time rules.
///
/// Made by [`PrecomputedTx::checker`].
#[derive(Debug, Clone, Copy)]
pub struct TxSignatureChecker<'p> {
    pre: &'p PrecomputedTx<'p>,
    index: usize,
    amount: u64,
}

impl TxSignatureChecker<'_> {
    /// The index of the input being checked.
    pub fn index(&self) -> usize {
        self.index
    }

    /// The amount of the output it spends.
    pub fn amount(&self) -> u64 {
        self.amount
    }
}

impl SignatureChecker for TxSignatureChecker<'_> {
    fn check_ecdsa_signature(
        &self,
        sig: &[u8],
        pubkey: &[u8],
        script_code: &[u8],
        sigversion: SigVersion,
    ) -> bool {
        let Some(pubkey) = parse_pubkey(pubkey) else {
            return false;
        };
        // the hash type is the last byte
        let Some((&hash_type, der)) = sig.split_last() else {
            return false;
        };
        let tx = self.pre.tx;
        let sighash = match sigversion {
            SigVersion::Base => {
                legacy_sighash_any_type_of(tx, self.index, script_code, hash_type as u32)
            }
            SigVersion::WitnessV0 => match self.pre.segwit().sighash_any_type(
                tx,
                self.index,
                script_code,
                self.amount,
                hash_type as u32,
            ) {
                Ok(h) => h,
                Err(_) => return false,
            },
            _ => return false,
        };
        let Some((r, s)) = parse_der_lax(der) else {
            return false;
        };
        // high S verifies too: consensus never normalized it away
        pubkey.verify(&sighash, &r, &s)
    }

    fn check_schnorr_signature(
        &self,
        sig: &[u8],
        pubkey: &[u8],
        sigversion: SigVersion,
        execdata: &ScriptExecutionData,
    ) -> Result<(), ScriptError> {
        // the empty signature of tapscript never gets here
        let (sig, hash_type) = match sig.len() {
            64 => (sig, 0),
            65 => match sig[64] {
                0 => return Err(ScriptError::SchnorrSigHashtype),
                h => (&sig[..64], h),
            },
            _ => return Err(ScriptError::SchnorrSigSize),
        };
        let pubkey: &[u8; 32] = pubkey.try_into().map_err(|_| ScriptError::SchnorrSig)?;
        let sig: &[u8; 64] = sig.try_into().expect("64 bytes");
        let script_path = match sigversion {
            SigVersion::Taproot => None,
            SigVersion::Tapscript => {
                let leaf_hash = execdata.tapleaf_hash.ok_or(ScriptError::UnknownError)?;
                Some(TapScriptPath::new(leaf_hash).with_codesep_pos(execdata.codeseparator_pos))
            }
            _ => return Err(ScriptError::UnknownError),
        };
        let sighash = taproot_sighash_with_annex_hash(
            self.pre.tx,
            self.pre.taproot(),
            self.index,
            self.pre.prevouts[self.index],
            hash_type,
            execdata.annex_hash,
            script_path,
        )
        .map_err(|_| ScriptError::SchnorrSigHashtype)?;
        if bip340_verify(pubkey, &sighash, sig) {
            Ok(())
        } else {
            Err(ScriptError::SchnorrSig)
        }
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        let tx = self.pre.tx;
        let tx_lock_time = tx.locktime as i64;
        let threshold = LOCKTIME_THRESHOLD as i64;
        // compare heights with heights and times with times
        if (tx_lock_time < threshold) != (lock_time < threshold) {
            return false;
        }
        if lock_time > tx_lock_time {
            return false;
        }
        // a final input would let the transaction in regardless of nLockTime
        tx.inputs[self.index].sequence != 0xffff_ffff
    }

    fn check_sequence(&self, sequence: i64) -> bool {
        let tx = self.pre.tx;
        let tx_sequence = tx.inputs[self.index].sequence as i64;
        // BIP-68 needs version 2
        if tx.version < 2 {
            return false;
        }
        // a disabled relative lock time cannot satisfy CSV
        if tx_sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
            return false;
        }
        let mask = SEQUENCE_LOCKTIME_TYPE_FLAG | SEQUENCE_LOCKTIME_MASK;
        let tx_masked = tx_sequence & mask;
        let masked = sequence & mask;
        // compare blocks with blocks and time with time
        if (tx_masked < SEQUENCE_LOCKTIME_TYPE_FLAG) != (masked < SEQUENCE_LOCKTIME_TYPE_FLAG) {
            return false;
        }
        masked <= tx_masked
    }
}

/// secp256k1 group order n (big-endian).
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// n/2, rounded down: the largest low S.
const HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Parses a public key as Bitcoin Core does for ECDSA checks: compressed,
/// uncompressed or hybrid (`0x06`/`0x07`, the uncompressed form with the Y
/// parity in the prefix, which libsecp256k1 accepts).
pub(crate) fn parse_pubkey(pk: &[u8]) -> Option<SecpPublicKey> {
    let len = match pk.first()? {
        0x02 | 0x03 => 33,
        0x04 | 0x06 | 0x07 => 65,
        _ => return None,
    };
    if pk.len() != len {
        return None;
    }
    if matches!(pk[0], 0x06 | 0x07) {
        if pk[64] & 1 != pk[0] & 1 {
            return None;
        }
        let mut uncompressed = [0u8; 65];
        uncompressed.copy_from_slice(pk);
        uncompressed[0] = 0x04;
        return SecpPublicKey::from_sec1(&uncompressed).ok();
    }
    SecpPublicKey::from_sec1(pk).ok()
}

/// Parses a DER signature (without the hash type byte) as loosely as
/// consensus did before BIP-66 (Core's `ecdsa_signature_parse_der_lax`):
/// lengths may be long-form, integers padded, the sequence length is ignored
/// and trailing bytes are allowed.
///
/// Returns `None` when even that fails. An `r` or `s` that does not fit
/// (over 32 significant bytes, or not below the group order) parses as the
/// all-zero signature, which never verifies.
pub(crate) fn parse_der_lax(input: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let len = input.len();
    let mut pos = 0usize;

    // sequence tag and length (skipped)
    if input.first() != Some(&0x30) {
        return None;
    }
    pos += 1;
    let lenbyte = *input.get(pos)? as usize;
    pos += 1;
    if lenbyte & 0x80 != 0 {
        let n = lenbyte - 0x80;
        if n > len - pos {
            return None;
        }
        pos += n;
    }

    let (rpos, rlen) = lax_integer(input, &mut pos)?;
    let (spos, slen) = lax_integer(input, &mut pos)?;

    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    let mut overflow = !copy_trimmed(&input[rpos..rpos + rlen], &mut r)
        | !copy_trimmed(&input[spos..spos + slen], &mut s);
    if !overflow {
        overflow = r[..] >= ORDER[..] || s[..] >= ORDER[..];
    }
    if overflow {
        return Some(([0; 32], [0; 32]));
    }
    Some((r, s))
}

/// Reads an integer tag and length at `*pos`, returning the value's offset
/// and length and leaving `*pos` after it.
fn lax_integer(input: &[u8], pos: &mut usize) -> Option<(usize, usize)> {
    let len = input.len();
    if input.get(*pos) != Some(&0x02) {
        return None;
    }
    *pos += 1;
    let mut lenbyte = *input.get(*pos)? as usize;
    *pos += 1;
    let vlen = if lenbyte & 0x80 != 0 {
        lenbyte -= 0x80;
        if lenbyte > len - *pos {
            return None;
        }
        while lenbyte > 0 && input[*pos] == 0 {
            *pos += 1;
            lenbyte -= 1;
        }
        if lenbyte >= 4 {
            return None;
        }
        let mut v = 0usize;
        while lenbyte > 0 {
            v = (v << 8) + input[*pos] as usize;
            *pos += 1;
            lenbyte -= 1;
        }
        v
    } else {
        lenbyte
    };
    if vlen > len - *pos {
        return None;
    }
    let start = *pos;
    // for S, Core does not advance past the value: nothing is read after it
    *pos += vlen;
    Some((start, vlen))
}

/// Copies a big-endian integer without its leading zeros into `out`,
/// right-aligned. Returns false if it has more than 32 significant bytes.
fn copy_trimmed(mut v: &[u8], out: &mut [u8; 32]) -> bool {
    while let [0, rest @ ..] = v {
        v = rest;
    }
    if v.len() > 32 {
        return false;
    }
    out[32 - v.len()..].copy_from_slice(v);
    true
}

/// Reports whether a DER signature (without the hash type byte) has a low S
/// (Core's `CPubKey::CheckLowS`). An S that does not fit parses as zero,
/// which is low.
pub(crate) fn is_low_s(der: &[u8]) -> bool {
    match parse_der_lax(der) {
        Some((_, s)) => s[..] <= HALF_ORDER[..],
        None => false,
    }
}
