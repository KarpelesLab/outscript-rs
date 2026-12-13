//! Parsing/extraction of signatures from Bitcoin input scripts and recomputing
//! the sighash they committed to. Port of `btctxparse.go`.

use crate::prelude::*;

use crate::btcamount::BtcAmount;
use crate::btctx::{BtcTx, Error};
use crate::crypto::secp256k1::SecpPublicKey;
use crate::hash::hash160;
use crate::pushbytes::parse_push_bytes;

/// Parsed signature data for a single recognized spend.
#[derive(Debug, Clone, Default)]
pub struct BtcInputSig {
    /// `p2pkh`, `p2wpkh`, `p2sh:p2wpkh`, `p2sh-multisig`, `p2tr-keypath`
    /// or `p2tr-scriptpath`.
    pub scheme: String,
    /// 32-byte big-endian r.
    pub r: Vec<u8>,
    /// 32-byte big-endian s.
    pub s: Vec<u8>,
    /// Sighash flag (0 = SIGHASH_DEFAULT for taproot, 1 = SIGHASH_ALL).
    pub sighash_flag: u32,
    /// Signing pubkey (full compressed/uncompressed for ECDSA, x-only for taproot).
    pub pubkey: Vec<u8>,
    /// Redeem script (for `p2sh-multisig` or `p2sh:p2wpkh`).
    pub redeem_script: Vec<u8>,
    /// All N pubkeys (for p2sh-multisig).
    pub pubkeys: Vec<Vec<u8>>,
    /// Tapleaf script (p2tr-scriptpath).
    pub leaf_script: Vec<u8>,
    /// BIP-341 control block (p2tr-scriptpath).
    pub control_block: Vec<u8>,
}

/// Extracts signature data from an input's scriptSig and witness. Returns an
/// empty vector when the input does not match a recognized pattern.
/// For `p2sh:p2wpkh` the scriptSig must push exactly the witness program
/// for the supplied public key. This does not verify the signature or
/// check the spent output.
pub fn extract_btc_input_sig(
    script_sig: &[u8],
    witness: &[Vec<u8>],
) -> Result<Vec<BtcInputSig>, Error> {
    if script_sig.is_empty() && !witness.is_empty() {
        return extract_witness_only(witness);
    }
    if witness.is_empty() && !script_sig.is_empty() {
        return extract_scriptsig_only(script_sig);
    }
    // BIP-141 requires the scriptSig to be the canonical push of the
    // redeem script (OP_0 and the 20-byte public key hash).
    if let ([0x16, 0x00, 0x14, pkh @ ..], [signature, pubkey]) = (script_sig, witness)
        && pkh.len() == 20
        && matches!(pubkey.len(), 33 | 65)
        && hash160(pubkey) == pkh
        && SecpPublicKey::from_sec1(pubkey).is_ok()
    {
        let mut parsed = parse_ecdsa_sig(signature, Some(pubkey.clone()), "p2sh:p2wpkh")?;
        parsed.redeem_script = script_sig[1..].to_vec();
        return Ok(vec![parsed]);
    }
    Ok(Vec::new())
}

fn extract_witness_only(witness: &[Vec<u8>]) -> Result<Vec<BtcInputSig>, Error> {
    // Annex (BIP-341) not supported.
    if witness.len() >= 2 {
        let last = &witness[witness.len() - 1];
        if !last.is_empty() && last[0] == 0x50 {
            return Ok(Vec::new());
        }
    }
    match witness.len() {
        1 => {
            if let Some(s) = parse_taproot_sig(&witness[0], "p2tr-keypath") {
                return Ok(vec![s]);
            }
            Ok(Vec::new())
        }
        _ => {
            let cb = &witness[witness.len() - 1];
            if is_control_block(cb) {
                return parse_p2tr_script_path(witness);
            }
            if witness.len() == 2 {
                let pubb = &witness[1];
                if !pubb.is_empty() && matches!(pubb[0], 0x02 | 0x03 | 0x04 | 0x06 | 0x07) {
                    let s = parse_ecdsa_sig(&witness[0], Some(pubb.clone()), "p2wpkh")?;
                    return Ok(vec![s]);
                }
            }
            Ok(Vec::new())
        }
    }
}

fn extract_scriptsig_only(script_sig: &[u8]) -> Result<Vec<BtcInputSig>, Error> {
    if script_sig[0] == 0x00
        && let Some(out) = parse_p2sh_multisig(script_sig)
    {
        return Ok(out);
    }
    let (sig_b, n) = match parse_push_bytes(script_sig) {
        Some(v) => v,
        None => return Ok(Vec::new()),
    };
    let (pub_b, m) = match parse_push_bytes(&script_sig[n..]) {
        Some(v) => v,
        None => return Ok(Vec::new()),
    };
    if n + m != script_sig.len() {
        return Ok(Vec::new());
    }
    let s = parse_ecdsa_sig(sig_b, Some(pub_b.to_vec()), "p2pkh")?;
    Ok(vec![s])
}

fn is_control_block(b: &[u8]) -> bool {
    if b.len() < 33 || !(b.len() - 33).is_multiple_of(32) {
        return false;
    }
    (b[0] & 0xfe) == 0xc0
}

fn parse_taproot_sig(sig: &[u8], scheme: &str) -> Option<BtcInputSig> {
    if sig.len() != 64 && sig.len() != 65 {
        return None;
    }
    let (flag, rs) = if sig.len() == 65 {
        (sig[64] as u32, &sig[..64])
    } else {
        (0u32, sig)
    };
    Some(BtcInputSig {
        scheme: scheme.to_string(),
        r: rs[..32].to_vec(),
        s: rs[32..].to_vec(),
        sighash_flag: flag,
        ..Default::default()
    })
}

fn parse_p2tr_script_path(witness: &[Vec<u8>]) -> Result<Vec<BtcInputSig>, Error> {
    if witness.len() < 3 {
        return Ok(Vec::new());
    }
    let cb = &witness[witness.len() - 1];
    let leaf = &witness[witness.len() - 2];
    let stack = &witness[..witness.len() - 2];

    if leaf.len() != 34 || leaf[0] != 0x20 || leaf[33] != 0xac {
        return Ok(Vec::new());
    }
    if stack.len() != 1 {
        return Ok(Vec::new());
    }
    let mut parsed = match parse_taproot_sig(&stack[0], "p2tr-scriptpath") {
        Some(p) => p,
        None => return Ok(Vec::new()),
    };
    parsed.pubkey = leaf[1..33].to_vec();
    parsed.leaf_script = leaf.clone();
    parsed.control_block = cb.clone();
    Ok(vec![parsed])
}

fn parse_p2sh_multisig(script_sig: &[u8]) -> Option<Vec<BtcInputSig>> {
    if script_sig.len() < 2 || script_sig[0] != 0x00 {
        return None;
    }
    let mut cur = &script_sig[1..];
    let mut pushes: Vec<Vec<u8>> = Vec::new();
    while !cur.is_empty() {
        let (data, n) = parse_push_bytes(cur)?;
        if n == 0 {
            return None;
        }
        pushes.push(data.to_vec());
        cur = &cur[n..];
    }
    if pushes.len() < 2 {
        return None;
    }
    let redeem = pushes.last().unwrap().clone();
    let sig_pushes = &pushes[..pushes.len() - 1];

    let pubkeys = parse_multisig_pubkeys(&redeem)?;

    let mut out = Vec::new();
    for s in sig_pushes {
        if s.is_empty() {
            continue;
        }
        let mut parsed = parse_ecdsa_sig(s, None, "p2sh-multisig").ok()?;
        parsed.redeem_script = redeem.clone();
        parsed.pubkeys = pubkeys.clone();
        out.push(parsed);
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

fn parse_multisig_pubkeys(rs: &[u8]) -> Option<Vec<Vec<u8>>> {
    if rs.len() < 4 || rs[rs.len() - 1] != 0xae {
        return None;
    }
    if rs[0] < 0x51 || rs[0] > 0x60 {
        return None;
    }
    let n_op = rs[rs.len() - 2];
    if !(0x51..=0x60).contains(&n_op) {
        return None;
    }
    let n = (n_op as usize) - 0x50;
    let mut cur = &rs[1..rs.len() - 2];
    let mut pubkeys = Vec::new();
    while !cur.is_empty() {
        let (data, off) = parse_push_bytes(cur)?;
        if off == 0 {
            return None;
        }
        pubkeys.push(data.to_vec());
        cur = &cur[off..];
    }
    if pubkeys.len() != n {
        return None;
    }
    Some(pubkeys)
}

fn parse_ecdsa_sig(
    sig_with_flag: &[u8],
    pubkey: Option<Vec<u8>>,
    scheme: &str,
) -> Result<BtcInputSig, Error> {
    if sig_with_flag.len() < 9 {
        return Err(Error::InvalidSignature);
    }
    let flag = sig_with_flag[sig_with_flag.len() - 1] as u32;
    let der = &sig_with_flag[..sig_with_flag.len() - 1];
    if der.len() < 8 || der[0] != 0x30 {
        return Err(Error::InvalidSignature);
    }
    if der[1] as usize != der.len() - 2 {
        return Err(Error::InvalidSignature);
    }
    if der[2] != 0x02 {
        return Err(Error::InvalidSignature);
    }
    let r_len = der[3] as usize;
    if 4 + r_len + 2 > der.len() {
        return Err(Error::InvalidSignature);
    }
    let r = &der[4..4 + r_len];
    if der[4 + r_len] != 0x02 {
        return Err(Error::InvalidSignature);
    }
    let s_len = der[4 + r_len + 1] as usize;
    if 4 + r_len + 2 + s_len != der.len() {
        return Err(Error::InvalidSignature);
    }
    let s = &der[4 + r_len + 2..4 + r_len + 2 + s_len];

    Ok(BtcInputSig {
        scheme: scheme.to_string(),
        r: normalize_32(r)?,
        s: normalize_32(s)?,
        sighash_flag: flag,
        pubkey: pubkey.unwrap_or_default(),
        ..Default::default()
    })
}

fn normalize_32(b: &[u8]) -> Result<Vec<u8>, Error> {
    let mut start = 0;
    while start < b.len() && b[start] == 0x00 {
        start += 1;
    }
    let trimmed = &b[start..];
    if trimmed.len() > 32 {
        return Err(Error::InvalidSignature);
    }
    let mut out = vec![0u8; 32];
    out[32 - trimmed.len()..].copy_from_slice(trimmed);
    Ok(out)
}

impl BtcInputSig {
    /// For multisig signatures, finds the pubkey whose ECDSA signature verifies
    /// against `digest`, setting `pubkey` and returning it. No-op for
    /// non-multisig signatures.
    pub fn resolve_multisig_pubkey(&mut self, digest: &[u8; 32]) -> Option<Vec<u8>> {
        if self.scheme != "p2sh-multisig" {
            return Some(self.pubkey.clone());
        }
        if self.pubkeys.is_empty() {
            return None;
        }
        let r: [u8; 32] = self.r[..].try_into().ok()?;
        let s: [u8; 32] = self.s[..].try_into().ok()?;
        for pk in &self.pubkeys {
            if let Ok(pub_) = SecpPublicKey::from_sec1(pk)
                && pub_.verify(digest, &r, &s)
            {
                self.pubkey = pk.clone();
                return Some(pk.clone());
            }
        }
        None
    }
}

impl BtcTx {
    /// Recomputes the 32-byte digest the parsed signature at input `n`
    /// committed to. Supports p2pkh, p2wpkh, p2sh:p2wpkh and p2sh-multisig with
    /// SIGHASH_ALL, and p2pkh and p2sh-multisig with the Bitcoin Cash
    /// `SIGHASH_FORKID` types other than `SIGHASH_UTXOS` (which needs every
    /// spent output: use [`BtcTx::bch_sighash`]).
    ///
    /// For Bitcoin Cash, `prev_script` is the spent output's whole script
    /// field, CashTokens prefix included (the signature commits to it).
    pub fn input_sighash(
        &self,
        n: usize,
        sig: &BtcInputSig,
        prev_script: &[u8],
        amount: BtcAmount,
    ) -> Result<[u8; 32], Error> {
        if n >= self.inputs.len() {
            return Err(Error::InputIndex);
        }
        if sig.sighash_flag & crate::btcraw::BCH_SIGHASH_FORKID != 0
            && sig.sighash_flag & crate::btcraw::BCH_SIGHASH_UTXOS == 0
        {
            let script_code = match sig.scheme.as_str() {
                "p2pkh" => crate::cashtoken::split_token_prefix(prev_script)?.1,
                "p2sh-multisig" if sig.redeem_script.is_empty() => {
                    return Err(Error::MissingScript);
                }
                "p2sh-multisig" => &sig.redeem_script,
                _ => return Err(Error::UnsupportedScheme),
            };
            let utxo = crate::btcraw::PrevOut {
                amount: amount.0,
                script: prev_script,
            };
            return self.bch_sighash(n, script_code, utxo, sig.sighash_flag, &[]);
        }
        if sig.sighash_flag != 1 {
            return Err(Error::UnsupportedSighash);
        }
        match sig.scheme.as_str() {
            "p2pkh" => self.legacy_sighash(n, prev_script, sig.sighash_flag),
            "p2sh-multisig" => {
                if sig.redeem_script.is_empty() {
                    return Err(Error::MissingScript);
                }
                self.legacy_sighash(n, &sig.redeem_script, sig.sighash_flag)
            }
            "p2wpkh" | "p2sh:p2wpkh" => {
                let pk_hash = hash160(&sig.pubkey);
                let script_code = crate::btctx::p2pkh_script_code(&pk_hash);
                Ok(self.segwit_v0_midstate().sighash(
                    &self.inputs[n].raw(),
                    &script_code,
                    amount.0,
                    sig.sighash_flag,
                ))
            }
            _ => Err(Error::UnsupportedScheme),
        }
    }

    /// Computes the BIP-341 sighash for a parsed taproot input signature, given
    /// the prev_out scripts and amounts of every input. Supports key-path and
    /// single-sig script-path with SIGHASH_DEFAULT.
    pub fn taproot_input_sighash(
        &self,
        n: usize,
        sig: &BtcInputSig,
        prev_scripts: &[Vec<u8>],
        amounts: &[BtcAmount],
    ) -> Result<[u8; 32], Error> {
        if n >= self.inputs.len() {
            return Err(Error::InputIndex);
        }
        if sig.sighash_flag != 0 {
            return Err(Error::UnsupportedSighash);
        }
        let amounts_u: Vec<u64> = amounts.iter().map(|a| a.0).collect();
        let parts = self.taproot_sighash_parts_raw(prev_scripts, &amounts_u)?;
        match sig.scheme.as_str() {
            "p2tr-keypath" => Ok(parts.key_spend_sighash(n)?),
            "p2tr-scriptpath" => {
                if sig.leaf_script.is_empty() {
                    return Err(Error::MissingScript);
                }
                Ok(parts.script_path_sighash(n, &sig.leaf_script)?)
            }
            _ => Err(Error::UnsupportedScheme),
        }
    }
}
