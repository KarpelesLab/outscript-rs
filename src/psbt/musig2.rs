//! MuSig2 PSBT fields (BIP-373) and the MuSig2 signer role.
//!
//! An input whose taproot output involves a MuSig2 aggregate key carries
//! `PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS` (the aggregate and its participants),
//! then each participant's `PSBT_IN_MUSIG2_PUB_NONCE`, then each one's
//! `PSBT_IN_MUSIG2_PARTIAL_SIG`. Once all partial signatures are in, they sum
//! into an ordinary `PSBT_IN_TAP_KEY_SIG` or `PSBT_IN_TAP_SCRIPT_SIG`, which
//! the finalizer uses as any other taproot signature.

use super::sign::{Kind, SignCtx, SignerError, resolve, taproot_hash_type};
use super::{
    DEFAULT_SIGHASH_TYPES, Error, MapEdit, MapLoc, NewRecord, Psbt, PsbtInput, PsbtOutput,
    WriteValue, input, output, write_map,
};
use crate::btcraw::TapScriptPath;
use crate::crypto::secp256k1::{SecpPrivateKey, bip340_verify};
use crate::hash::hash160;
use crate::inline::InlineBytes;
use crate::musig2::{self, KeyAggContext, SecNonce, SessionContext, Tweak};
use crate::pushbytes::parse_push_bytes;
use crate::sink::Sink;
use crate::taproot::{ControlBlock, TAPSCRIPT_LEAF_VERSION};

#[cfg(feature = "alloc")]
use crate::prelude::*;

#[cfg(test)]
mod tests;

/// Whether `data` is a 33-byte compressed point on the curve.
pub(crate) fn is_compressed_pubkey(data: &[u8]) -> bool {
    matches!(data, [0x02 | 0x03, ..])
        && data.len() == 33
        && crate::crypto::secp256k1::SecpPublicKey::from_sec1(data).is_ok()
}

/// Checks the key data and value of the BIP-373 records.
pub(crate) fn validate_participants(data: &[u8], value: &[u8]) -> Result<(), Error> {
    if !is_compressed_pubkey(data) {
        return Err(Error::InvalidRecordKey);
    }
    let (keys, rest) = value.as_chunks::<33>();
    if !rest.is_empty() || !keys.iter().all(|k| is_compressed_pubkey(k)) {
        return Err(Error::InvalidRecordValue);
    }
    Ok(())
}

/// Checks a `PSBT_IN_MUSIG2_PUB_NONCE` or `PSBT_IN_MUSIG2_PARTIAL_SIG` record
/// whose value is `value_len` bytes.
pub(crate) fn validate_contribution(
    data: &[u8],
    value: &[u8],
    value_len: usize,
) -> Result<(), Error> {
    if !matches!(data.len(), 66 | 98)
        || !is_compressed_pubkey(&data[..33])
        || !is_compressed_pubkey(&data[33..66])
    {
        return Err(Error::InvalidRecordKey);
    }
    if value.len() != value_len {
        return Err(Error::InvalidRecordValue);
    }
    Ok(())
}

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(b);
    out
}

// ---------------------------------------------------------------------------
// Typed views
// ---------------------------------------------------------------------------

/// A `PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS` or
/// `PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS` record: an aggregate key and its
/// participants, in aggregation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Musig2Participants<'a> {
    /// The compressed aggregate key, untweaked (the result of `KeyAgg`).
    pub aggregate: [u8; 33],
    /// The participants' compressed keys.
    pub pubkeys: &'a [[u8; 33]],
}

/// The key data shared by `PSBT_IN_MUSIG2_PUB_NONCE` and
/// `PSBT_IN_MUSIG2_PARTIAL_SIG`, with the record's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Musig2Contribution<const N: usize> {
    /// The participant's compressed key.
    pub participant: [u8; 33],
    /// The compressed key being signed for: the (tweaked) aggregate key,
    /// which is the taproot output key on the key path and the key in the
    /// script on a script path.
    pub signing_key: [u8; 33],
    /// The leaf hash, on a script path.
    pub leaf_hash: Option<[u8; 32]>,
    /// The public nonce (66 bytes) or partial signature (32 bytes).
    pub value: [u8; N],
}

/// A `PSBT_IN_MUSIG2_PUB_NONCE` record.
pub type Musig2PubNonce = Musig2Contribution<66>;
/// A `PSBT_IN_MUSIG2_PARTIAL_SIG` record.
pub type Musig2PartialSig = Musig2Contribution<32>;

fn participants_of(rec: super::Record<'_>) -> Option<Musig2Participants<'_>> {
    let (pubkeys, rest) = rec.value.as_chunks::<33>();
    (rest.is_empty() && rec.key_data().len() == 33).then(|| Musig2Participants {
        aggregate: arr(rec.key_data()),
        pubkeys,
    })
}

fn contribution_of<const N: usize>(rec: super::Record<'_>) -> Option<Musig2Contribution<N>> {
    let d = rec.key_data();
    if !matches!(d.len(), 66 | 98) || rec.value.len() != N {
        return None;
    }
    Some(Musig2Contribution {
        participant: arr(&d[..33]),
        signing_key: arr(&d[33..66]),
        leaf_hash: (d.len() == 98).then(|| arr(&d[66..])),
        value: arr(rec.value),
    })
}

impl<'a> PsbtInput<'a> {
    /// The MuSig2 aggregate keys and their participants
    /// (`PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS`).
    pub fn musig2_participants(&self) -> impl Iterator<Item = Musig2Participants<'a>> + use<'a> {
        self.0
            .records_of(input::MUSIG2_PARTICIPANT_PUBKEYS)
            .filter_map(participants_of)
    }
    /// The MuSig2 public nonces (`PSBT_IN_MUSIG2_PUB_NONCE`).
    pub fn musig2_pub_nonces(&self) -> impl Iterator<Item = Musig2PubNonce> + use<'a> {
        self.0
            .records_of(input::MUSIG2_PUB_NONCE)
            .filter_map(contribution_of)
    }
    /// The MuSig2 partial signatures (`PSBT_IN_MUSIG2_PARTIAL_SIG`).
    pub fn musig2_partial_sigs(&self) -> impl Iterator<Item = Musig2PartialSig> + use<'a> {
        self.0
            .records_of(input::MUSIG2_PARTIAL_SIG)
            .filter_map(contribution_of)
    }
}

impl<'a> PsbtOutput<'a> {
    /// The MuSig2 aggregate keys and their participants
    /// (`PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS`).
    pub fn musig2_participants(&self) -> impl Iterator<Item = Musig2Participants<'a>> + use<'a> {
        self.0
            .records_of(output::MUSIG2_PARTICIPANT_PUBKEYS)
            .filter_map(participants_of)
    }
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// A MuSig2 signature an input needs: an aggregate key of the input's
/// `PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS`, and where it signs (the key path,
/// or a script leaf), with the tweaks that lead there.
///
/// Found by [`Psbt::musig2_sessions`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Musig2Session<'a> {
    /// The untweaked compressed aggregate key.
    pub aggregate: [u8; 33],
    /// The participants, in aggregation order.
    pub participants: &'a [[u8; 33]],
    /// The compressed key the signature is for (the key data of the nonce
    /// and partial signature records): the taproot output key on the key
    /// path, the key in the script on a script path.
    pub signing_key: [u8; 33],
    /// The leaf hash, on a script path.
    pub leaf_hash: Option<[u8; 32]>,
    keyagg: KeyAggContext,
}

impl<'a> Musig2Session<'a> {
    /// The aggregate key context with every tweak applied: BIP-328
    /// derivation steps (plain), then, on the key path, the BIP-341 taproot
    /// tweak (x-only).
    pub fn key_agg(&self) -> &KeyAggContext {
        &self.keyagg
    }

    fn involves(&self, pk: &[u8; 33]) -> bool {
        self.participants.contains(pk)
    }

    /// The key data of this session's records for `participant`.
    fn record_key(&self, key_type: u64, participant: &[u8; 33]) -> InlineBytes<99> {
        let mut k = InlineBytes::new();
        k.push(key_type as u8).expect("fits");
        k.extend_from_slice(participant).expect("fits");
        k.extend_from_slice(&self.signing_key).expect("fits");
        if let Some(h) = &self.leaf_hash {
            k.extend_from_slice(h).expect("fits");
        }
        k
    }

    fn matches<const N: usize>(&self, c: &Musig2Contribution<N>) -> bool {
        c.signing_key == self.signing_key && c.leaf_hash == self.leaf_hash
    }

    /// The public nonce of participant `i` in `inp`.
    fn nonce(&self, inp: &PsbtInput<'_>, i: usize) -> Option<[u8; 66]> {
        let pk = &self.participants[i];
        inp.musig2_pub_nonces()
            .find(|c| c.participant == *pk && self.matches(c))
            .map(|c| c.value)
    }

    /// The partial signature of participant `i` in `inp`.
    fn partial_sig(&self, inp: &PsbtInput<'_>, i: usize) -> Option<[u8; 32]> {
        let pk = &self.participants[i];
        inp.musig2_partial_sigs()
            .find(|c| c.participant == *pk && self.matches(c))
            .map(|c| c.value)
    }
}

/// The pushes of a script, stopping at malformed data.
struct Pushes<'s> {
    script: &'s [u8],
    pos: usize,
}

impl<'s> Iterator for Pushes<'s> {
    type Item = &'s [u8];
    fn next(&mut self) -> Option<&'s [u8]> {
        while let Some(&op) = self.script.get(self.pos) {
            if (0x01..=0x4e).contains(&op) {
                let (data, used) = parse_push_bytes(&self.script[self.pos..])?;
                self.pos += used;
                return Some(data);
            }
            self.pos += 1;
        }
        None
    }
}

/// The 32-byte pushes of a script (candidate x-only keys), each once.
fn xonly_keys(script: &[u8]) -> impl Iterator<Item = [u8; 32]> + '_ {
    let pushes = move || Pushes { script, pos: 0 };
    pushes()
        .enumerate()
        .filter(|(_, d)| d.len() == 32)
        .filter(move |(i, d)| pushes().position(|e| e == *d) == Some(*i))
        .map(|(_, d)| arr(d))
}

/// The aggregate key of `inp` that `key` is, directly or through BIP-328
/// derivation along its `PSBT_IN_TAP_BIP32_DERIVATION` path (whose
/// fingerprint is the aggregate's): the participants and the context with
/// the derivation tweaks.
fn match_aggregate<'a>(
    inp: &PsbtInput<'a>,
    key: &[u8; 32],
) -> Option<(Musig2Participants<'a>, KeyAggContext)> {
    inp.musig2_participants().find_map(|p| {
        let ctx = KeyAggContext::new(p.pubkeys).ok()?;
        if ctx.plain_pubkey() != p.aggregate {
            return None;
        }
        if ctx.xonly_pubkey() == *key {
            return Some((p, ctx));
        }
        let fingerprint = &hash160(&p.aggregate)[..4];
        let value = inp
            .0
            .records_of(input::TAP_BIP32_DERIVATION)
            .find(|r| r.key_data() == key)?
            .value;
        let mut r = super::Reader::new(value);
        let hashes = usize::try_from(r.varint().ok()?).ok()?;
        r.take(hashes.checked_mul(32)?).ok()?;
        let origin = r.take(value.len() - r.pos).ok()?;
        let (fp, path) = origin.split_at_checked(4)?;
        if fp != fingerprint {
            return None;
        }
        let steps = path
            .as_chunks::<4>()
            .0
            .iter()
            .map(|s| u32::from_le_bytes(*s));
        let derived = ctx.derive_bip328(steps).ok()?;
        (derived.xonly_pubkey() == *key).then_some((p, derived))
    })
}

impl<'a> Psbt<'a> {
    /// The MuSig2 signatures input `index` needs, key path first, then each
    /// script leaf (in record order) for each aggregate key in it.
    ///
    /// A key-path session is found when the input's taproot internal key is
    /// an aggregate key of its `PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS` (or
    /// derives from one, per BIP-328, along the path of its
    /// `PSBT_IN_TAP_BIP32_DERIVATION` record, whose fingerprint must be the
    /// aggregate key's), committed to with the input's merkle root; or when
    /// the output key itself is (or derives from) an aggregate key
    /// (`rawtr(musig(...))`). A script-path session is found for each
    /// tapscript leaf with a valid control block that pushes such a key.
    ///
    /// Fails with [`Error::UnsupportedScript`] for an input that does not
    /// spend a taproot output, or with the reason its UTXO cannot be read.
    pub fn musig2_sessions(
        &self,
        index: usize,
    ) -> Result<impl Iterator<Item = Musig2Session<'a>> + use<'a>, Error> {
        let inp = self.input(index).ok_or(Error::InputIndex)?;
        let res = resolve(self, index, &inp)?;
        let Kind::P2tr(output_key) = res.kind else {
            return Err(Error::UnsupportedScript);
        };
        let session = |p: Musig2Participants<'a>, keyagg: KeyAggContext, leaf_hash| Musig2Session {
            aggregate: p.aggregate,
            participants: p.pubkeys,
            signing_key: keyagg.plain_pubkey(),
            leaf_hash,
            keyagg,
        };
        let tweaked = inp.tap_internal_key().and_then(|internal| {
            let (p, ctx) = match_aggregate(&inp, &internal)?;
            let root = inp.tap_merkle_root();
            let ctx = ctx
                .with_tweak(&Tweak::taproot(&internal, root.as_ref()))
                .ok()?;
            (ctx.xonly_pubkey() == output_key).then(|| session(p, ctx, None))
        });
        let key_path = tweaked.or_else(|| {
            let (p, ctx) = match_aggregate(&inp, &output_key)?;
            Some(session(p, ctx, None))
        });
        let leaves = inp
            .tap_leaf_scripts()
            .filter_map(move |leaf| {
                if leaf.leaf_version != TAPSCRIPT_LEAF_VERSION {
                    return None;
                }
                let cb = ControlBlock::parse(leaf.control_block).ok()?;
                (cb.leaf_version == leaf.leaf_version && cb.verify(leaf.script, &output_key))
                    .then(|| (leaf.script, cb.leaf_hash(leaf.script)))
            })
            .enumerate()
            // a script under several control blocks is one leaf
            .filter(move |(i, (_, hash))| {
                inp.tap_leaf_scripts()
                    .filter_map(|l| {
                        let cb = ControlBlock::parse(l.control_block).ok()?;
                        (l.leaf_version == TAPSCRIPT_LEAF_VERSION
                            && cb.leaf_version == l.leaf_version
                            && cb.verify(l.script, &output_key))
                        .then(|| cb.leaf_hash(l.script))
                    })
                    .position(|h| h == *hash)
                    == Some(*i)
            })
            .flat_map(move |(_, (script, leaf_hash))| {
                xonly_keys(script).filter_map(move |k| {
                    let (p, ctx) = match_aggregate(&inp, &k)?;
                    Some(session(p, ctx, Some(leaf_hash)))
                })
            });
        Ok(key_path.into_iter().chain(leaves))
    }

    /// The sighash a MuSig2 session of input `index` signs, and its hash
    /// type (the input's `PSBT_IN_SIGHASH_TYPE`, which must be one of
    /// [`DEFAULT_SIGHASH_TYPES`]: [`Error::UnsupportedSighash`] otherwise).
    pub fn musig2_sighash(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
    ) -> Result<([u8; 32], u8), Error> {
        let inp = self.input(index).ok_or(Error::InputIndex)?;
        let res = resolve(self, index, &inp)?;
        let hash_type = taproot_hash_type(inp.sighash_type(), DEFAULT_SIGHASH_TYPES)?;
        let path = session.leaf_hash.map(TapScriptPath::new);
        let mut ctx = SignCtx::new(self, DEFAULT_SIGHASH_TYPES);
        Ok((ctx.taproot_digest(index, &res, hash_type, path)?, hash_type))
    }

    /// The MuSig2 session context of `session` on input `index`, from the
    /// public nonces of every participant in the PSBT. Fails with
    /// [`musig2::Error::MissingNonce`] naming the first participant without
    /// one.
    fn musig2_context<'s>(
        &self,
        inp: &PsbtInput<'a>,
        session: &'s Musig2Session<'_>,
        sighash: &[u8; 32],
    ) -> Result<SessionContext<'s>, Error> {
        Ok(self.musig2_context_and_nonce(inp, session, sighash)?.0)
    }

    /// [`Psbt::musig2_context`], with the aggregate nonce.
    fn musig2_context_and_nonce<'s>(
        &self,
        inp: &PsbtInput<'a>,
        session: &'s Musig2Session<'_>,
        sighash: &[u8; 32],
    ) -> Result<(SessionContext<'s>, [u8; 66]), Error> {
        if let Some(i) = (0..session.participants.len()).find(|&i| session.nonce(inp, i).is_none())
        {
            return Err(musig2::Error::MissingNonce(i).into());
        }
        let aggnonce = musig2::nonce_agg_with(session.participants.len(), |i| {
            session.nonce(inp, i).unwrap_or([0; 66])
        })?;
        let ctx = SessionContext::with_key_agg(
            &aggnonce,
            session.participants,
            &session.keyagg,
            sighash,
        )?;
        Ok((ctx, aggnonce))
    }

    /// Generates `signer`'s public nonce for `session` of input `index` and
    /// writes a copy of this PSBT with it added (`PSBT_IN_MUSIG2_PUB_NONCE`)
    /// into `out` (`self.len() + 180` bytes suffice). Returns the length
    /// written and the secret nonce, which [`Psbt::add_musig2_partial_sig`]
    /// consumes once every participant's nonce is in.
    ///
    /// `rand` must be 32 bytes of fresh randomness, never used before (see
    /// [`musig2::nonce_gen`]); the nonce also commits to the secret key, the
    /// signing key and the sighash. Fails with [`Error::KeyNotInvolved`] if
    /// `signer` is not a participant.
    pub fn add_musig2_nonce(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        signer: &SecpPrivateKey,
        rand: &[u8; 32],
        out: &mut [u8],
    ) -> Result<(usize, SecNonce), Error> {
        let pk = signer.public_key().serialize_compressed();
        if !session.involves(&pk) {
            return Err(Error::KeyNotInvolved);
        }
        let (sighash, _) = self.musig2_sighash(index, session)?;
        let (secnonce, pubnonce) = musig2::nonce_gen(
            rand,
            Some(&signer.secret_bytes()),
            &pk,
            Some(&session.keyagg.xonly_pubkey()),
            Some(&sighash),
            None,
        )?;
        let n = self.set_musig2_pub_nonce(index, session, &pk, &pubnonce, out)?;
        Ok((n, secnonce))
    }

    /// Writes a copy with the public nonce of `participant` for `session` of
    /// input `index` set (`self.len() + 180` bytes suffice).
    pub fn set_musig2_pub_nonce(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        participant: &[u8; 33],
        pubnonce: &[u8; 66],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let key = session.record_key(input::MUSIG2_PUB_NONCE, participant);
        let add = [NewRecord {
            key: &key,
            key_tail: &[],
            value: pubnonce,
        }];
        self.edit_map(out, MapLoc::Input(index), MapEdit::add(&add))
    }

    /// Signs `session` of input `index` with `signer`, consuming its secret
    /// nonce (from [`Psbt::add_musig2_nonce`] on this session), and writes a
    /// copy with the partial signature added (`PSBT_IN_MUSIG2_PARTIAL_SIG`)
    /// into `out` (`self.len() + 150` bytes suffice).
    ///
    /// Needs every participant's public nonce ([`musig2::Error::MissingNonce`]
    /// otherwise), the signer's being the one `secnonce` produced
    /// ([`musig2::Error::NonceMismatch`] otherwise). The nonce is consumed
    /// whatever the outcome: on failure, start again from a new nonce.
    pub fn add_musig2_partial_sig(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        signer: &SecpPrivateKey,
        secnonce: SecNonce,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let pk = signer.public_key().serialize_compressed();
        if !session.involves(&pk) {
            return Err(Error::KeyNotInvolved);
        }
        let inp = self.input(index).ok_or(Error::InputIndex)?;
        let (sighash, _) = self.musig2_sighash(index, session)?;
        let ctx = self.musig2_context(&inp, session, &sighash)?;
        // the PSBT must hold this very nonce for the signer: a nonce from
        // another session, or one replaced in the PSBT, is refused
        let i = session
            .participants
            .iter()
            .position(|p| *p == pk)
            .ok_or(Error::KeyNotInvolved)?;
        if session.nonce(&inp, i) != Some(secnonce.public_nonce()?) {
            return Err(musig2::Error::NonceMismatch.into());
        }
        let psig = ctx.sign(secnonce, &signer.secret_bytes())?;
        self.set_musig2_partial_sig(index, session, &pk, &psig, out)
    }

    /// Writes a copy with the partial signature of `participant` for
    /// `session` of input `index` set (`self.len() + 150` bytes suffice).
    pub fn set_musig2_partial_sig(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        participant: &[u8; 33],
        psig: &[u8; 32],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let key = session.record_key(input::MUSIG2_PARTIAL_SIG, participant);
        let add = [NewRecord {
            key: &key,
            key_tail: &[],
            value: psig,
        }];
        self.edit_map(out, MapLoc::Input(index), MapEdit::add(&add))
    }

    /// The final BIP-340 signature of `session` on input `index`, if every
    /// participant's partial signature is in the PSBT (`Ok(None)`
    /// otherwise), with the sighash type byte appended unless it is
    /// `SIGHASH_DEFAULT`.
    ///
    /// Each partial signature is verified first: a bad one fails with
    /// [`musig2::Error::InvalidPartialSig`] naming its participant. The
    /// result is verified against the signing key.
    pub fn musig2_aggregate(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
    ) -> Result<Option<InlineBytes<65>>, Error> {
        let inp = self.input(index).ok_or(Error::InputIndex)?;
        let n = session.participants.len();
        if (0..n).any(|i| session.partial_sig(&inp, i).is_none()) {
            return Ok(None);
        }
        let psig = |i| session.partial_sig(&inp, i).unwrap_or([0; 32]);
        let (sighash, hash_type) = self.musig2_sighash(index, session)?;
        let ctx = self.musig2_context(&inp, session, &sighash)?;
        for (i, pk) in session.participants.iter().enumerate() {
            let nonce = session.nonce(&inp, i).unwrap_or([0; 66]);
            ctx.verify_partial_sig(&psig(i), &nonce, pk)?;
        }
        let sig = ctx.partial_sig_agg_with(n, psig)?;
        let xonly: [u8; 32] = arr(&session.signing_key[1..]);
        if !bip340_verify(&xonly, &sighash, &sig) {
            return Err(Error::InvalidSignature);
        }
        let mut out = InlineBytes::from_slice(&sig).expect("fits");
        if hash_type != 0 {
            out.push(hash_type).expect("fits");
        }
        Ok(Some(out))
    }

    /// Aggregates every MuSig2 session whose partial signatures are all in
    /// (see [`Psbt::musig2_aggregate`]) into a `PSBT_IN_TAP_KEY_SIG` or
    /// `PSBT_IN_TAP_SCRIPT_SIG`, writing the updated PSBT into `out`
    /// ([`Psbt::musig2_aggregate_len_bound`] bytes suffice). Returns the
    /// length written and the number of signatures added.
    ///
    /// Sessions whose signature is already present, and inputs that are
    /// finalized or not taproot, are left alone; up to 9 signatures are added
    /// per input and call. A partial signature that does not verify fails
    /// the whole operation.
    pub fn musig2_aggregate_to_slice(&self, out: &mut [u8]) -> Result<(usize, usize), Error> {
        let mut added = 0;
        let n = self.emit(out, &mut |loc, map, s| {
            if let MapLoc::Input(i) = loc {
                let set = self.musig2_signatures(i)?;
                if set.len > 0 {
                    added += set.len;
                    let recs = set.records();
                    write_map(s, map, &MapEdit::add(&recs[..set.len]));
                    return Ok(());
                }
            }
            write_map(s, map, &MapEdit::none());
            Ok(())
        })?;
        Ok((n, added))
    }

    /// An upper bound on the size of the PSBT
    /// [`Psbt::musig2_aggregate_to_slice`] writes.
    pub fn musig2_aggregate_len_bound(&self) -> usize {
        // each signature record (at most 1 + 64 key bytes, 65 value bytes,
        // two one-byte lengths) stems from at least one partial signature
        let psigs: usize = self.inputs().map(|i| i.musig2_partial_sigs().count()).sum();
        self.len() + psigs * 132
    }

    /// The aggregated signatures input `index` can take.
    pub(crate) fn musig2_signatures(&self, index: usize) -> Result<AggSet, Error> {
        let mut set = AggSet::default();
        let inp = self.input(index).ok_or(Error::InputIndex)?;
        if inp.is_finalized() || inp.musig2_partial_sigs().next().is_none() {
            return Ok(set);
        }
        let sessions = match self.musig2_sessions(index) {
            Ok(s) => s,
            Err(Error::UnsupportedScript | Error::MissingUtxo) => return Ok(set),
            Err(e) => return Err(e),
        };
        for session in sessions {
            if set.len == set.items.len() {
                break;
            }
            let xonly: [u8; 32] = arr(&session.signing_key[1..]);
            let mut key = InlineBytes::<65>::new();
            match &session.leaf_hash {
                None => {
                    if inp.tap_key_sig().is_some()
                        || set.items[..set.len].iter().any(|a| a.key.len() == 1)
                    {
                        continue;
                    }
                    key.push(input::TAP_KEY_SIG as u8).expect("fits");
                }
                Some(leaf) => {
                    if inp.tap_script_sig(&xonly, leaf).is_some() {
                        continue;
                    }
                    key.push(input::TAP_SCRIPT_SIG as u8).expect("fits");
                    key.extend_from_slice(&xonly).expect("fits");
                    key.extend_from_slice(leaf).expect("fits");
                    if set.items[..set.len].iter().any(|a| a.key == key) {
                        continue;
                    }
                }
            }
            if let Some(sig) = self.musig2_aggregate(index, &session)? {
                set.items[set.len] = Agg { key, value: sig };
                set.len += 1;
            }
        }
        Ok(set)
    }

    // --- updater ---

    /// Writes a copy with `PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS` added to
    /// input `index`: the aggregate of `participants` (in this order: sort
    /// them first with [`musig2::key_sort`] if the descriptor does) and the
    /// keys. Returns the length written and the aggregate key. At most
    /// `self.len() + 33 * participants.len() + 45` bytes are written.
    pub fn add_input_musig2_participants(
        &self,
        index: usize,
        participants: &[[u8; 33]],
        out: &mut [u8],
    ) -> Result<(usize, [u8; 33]), Error> {
        self.add_musig2_participants(MapLoc::Input(index), participants, out)
    }

    /// [`Psbt::add_input_musig2_participants`] for output `index`
    /// (`PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS`), which helps signers recognize
    /// change.
    pub fn add_output_musig2_participants(
        &self,
        index: usize,
        participants: &[[u8; 33]],
        out: &mut [u8],
    ) -> Result<(usize, [u8; 33]), Error> {
        self.add_musig2_participants(MapLoc::Output(index), participants, out)
    }

    fn add_musig2_participants(
        &self,
        at: MapLoc,
        participants: &[[u8; 33]],
        out: &mut [u8],
    ) -> Result<(usize, [u8; 33]), Error> {
        let aggregate = KeyAggContext::new(participants)?.plain_pubkey();
        let key_type = match at {
            MapLoc::Output(_) => output::MUSIG2_PARTICIPANT_PUBKEYS,
            _ => input::MUSIG2_PARTICIPANT_PUBKEYS,
        };
        let mut key = [0u8; 34];
        key[0] = key_type as u8;
        key[1..].copy_from_slice(&aggregate);
        let value = KeyList(participants);
        let add = [NewRecord {
            key: &key,
            key_tail: &[],
            value: &value,
        }];
        let n = self.edit_map(out, at, MapEdit::add(&add))?;
        Ok((n, aggregate))
    }
}

/// A list of compressed keys, as a record value.
struct KeyList<'k>(&'k [[u8; 33]]);

impl WriteValue for KeyList<'_> {
    fn write_value(&self, s: &mut dyn Sink) {
        for k in self.0 {
            s.put(k);
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Agg {
    key: InlineBytes<65>,
    value: InlineBytes<65>,
}

/// The aggregated signatures added to one input.
#[derive(Clone, Copy, Default)]
pub(crate) struct AggSet {
    items: [Agg; 9],
    len: usize,
}

impl AggSet {
    fn find(&self, key: &[u8]) -> Option<&[u8]> {
        self.items[..self.len]
            .iter()
            .find(|a| &a.key[..] == key)
            .map(|a| &a.value[..])
    }

    /// The aggregated key-path signature, if any.
    pub(crate) fn tap_key_sig(&self) -> Option<&[u8]> {
        self.find(&[input::TAP_KEY_SIG as u8])
    }

    /// The aggregated signature of `xonly` for leaf `leaf_hash`, if any.
    pub(crate) fn tap_script_sig(&self, xonly: &[u8], leaf_hash: &[u8; 32]) -> Option<&[u8]> {
        let mut key = [0u8; 65];
        key[0] = input::TAP_SCRIPT_SIG as u8;
        key[1..33].copy_from_slice(xonly.get(..32)?);
        key[33..].copy_from_slice(leaf_hash);
        self.find(&key)
    }

    fn records(&self) -> [NewRecord<'_>; 9] {
        core::array::from_fn(|i| NewRecord {
            key: &self.items[i].key,
            key_tail: &[],
            value: &self.items[i].value,
        })
    }
}

// ---------------------------------------------------------------------------
// External signers
// ---------------------------------------------------------------------------

/// A MuSig2 participant that keeps its secret key and its secret nonces to
/// itself: a hardware wallet, an HSM, a remote signing service.
///
/// [`Psbt::add_musig2_nonce_from`], [`Psbt::add_musig2_partial_sig_from`]
/// and [`Psbt::musig2_sign_to_slice`] drive it through BIP-327's two rounds
/// for the sessions [`Psbt::musig2_sessions`] finds. Each call gets the
/// session (participants, signing key, leaf hash, and the key aggregation
/// context with every tweak applied, [`Musig2Session::key_agg`]) and the
/// sighash to sign. With a [`SecpPrivateKey`] at hand,
/// [`Psbt::add_musig2_nonce`] and [`Psbt::add_musig2_partial_sig`] do the
/// same without this trait.
///
/// Partial signatures are verified before they enter the PSBT.
///
/// # Example
///
/// A software signer that keeps its secret nonces in memory:
///
#[cfg_attr(feature = "alloc", doc = "```")]
#[cfg_attr(not(feature = "alloc"), doc = "```ignore")]
/// use outscript::musig2::{self, SecNonce, SessionContext};
/// use outscript::psbt::{Musig2Session, Musig2Signer, SignerError};
///
/// struct Signer {
///     secret: [u8; 32],
///     /// Fresh randomness for each nonce (from the system's RNG).
///     rand: Box<dyn FnMut() -> [u8; 32]>,
///     /// The secret nonces handed out, by public nonce.
///     nonces: Vec<([u8; 66], SecNonce)>,
/// }
///
/// impl Musig2Signer for Signer {
///     fn musig2_public_key(&self) -> [u8; 33] {
///         musig2::individual_pubkey(&self.secret).unwrap()
///     }
///
///     fn musig2_nonce(
///         &mut self,
///         session: &Musig2Session<'_>,
///         sighash: &[u8; 32],
///     ) -> Result<[u8; 66], SignerError> {
///         let (secnonce, pubnonce) = musig2::nonce_gen(
///             &(self.rand)(),
///             Some(&self.secret),
///             &self.musig2_public_key(),
///             Some(&session.key_agg().xonly_pubkey()),
///             Some(sighash),
///             None,
///         )
///         .map_err(|_| SignerError)?;
///         self.nonces.push((pubnonce, secnonce));
///         Ok(pubnonce)
///     }
///
///     fn musig2_sign(
///         &mut self,
///         session: &Musig2Session<'_>,
///         sighash: &[u8; 32],
///         pubnonce: &[u8; 66],
///         aggnonce: &[u8; 66],
///     ) -> Result<[u8; 32], SignerError> {
///         // each secret nonce signs once, whatever the outcome
///         let i = self.nonces.iter().position(|(p, _)| p == pubnonce).ok_or(SignerError)?;
///         let (_, secnonce) = self.nonces.swap_remove(i);
///         let ctx = SessionContext::with_key_agg(
///             aggnonce,
///             session.participants,
///             session.key_agg(),
///             sighash,
///         )
///         .map_err(|_| SignerError)?;
///         ctx.sign(secnonce, &self.secret).map_err(|_| SignerError)
///     }
/// }
/// # let _ = |s: Signer| s;
/// ```
pub trait Musig2Signer {
    /// The participant's compressed public key, as listed in
    /// `PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS`.
    fn musig2_public_key(&self) -> [u8; 33];

    /// Round 1: a new public nonce to sign `sighash` in `session`.
    ///
    /// The signer runs BIP-327's `NonceGen` with fresh randomness (committing
    /// to its secret key, `session.key_agg().xonly_pubkey()` and `sighash`
    /// makes a weak random source less harmful), keeps the secret nonce, and
    /// never hands out the same nonce twice.
    fn musig2_nonce(
        &mut self,
        session: &Musig2Session<'_>,
        sighash: &[u8; 32],
    ) -> Result<[u8; 66], SignerError>;

    /// Round 2: the partial signature of `sighash` in `session`, with the
    /// secret nonce behind `pubnonce` (one this signer returned from
    /// [`musig2_nonce`](Self::musig2_nonce), read back from the PSBT) under
    /// the aggregate nonce `aggnonce` of every participant.
    /// [`SessionContext::with_key_agg`]`(aggnonce, session.participants,
    /// session.key_agg(), sighash)` is BIP-327's session context.
    ///
    /// The signer must forget the secret nonce whatever the outcome, and
    /// refuse a `pubnonce` it does not hold: signing twice with one secret
    /// nonce reveals the secret key.
    fn musig2_sign(
        &mut self,
        session: &Musig2Session<'_>,
        sighash: &[u8; 32],
        pubnonce: &[u8; 66],
        aggnonce: &[u8; 66],
    ) -> Result<[u8; 32], SignerError>;
}

/// A MuSig2 record (public nonce or partial signature) to add to an input.
#[derive(Clone, Copy, Default)]
struct Contribution {
    key: InlineBytes<99>,
    value: InlineBytes<66>,
}

/// The MuSig2 records one external signer adds to one input.
#[derive(Clone, Copy, Default)]
struct ContributionSet {
    items: [Contribution; 9],
    len: usize,
}

impl<'a> Psbt<'a> {
    /// Asks `signer` for its public nonce for `session` of input `index`
    /// (round 1) and writes a copy of this PSBT with it added
    /// (`PSBT_IN_MUSIG2_PUB_NONCE`) into `out` (`self.len() + 180` bytes
    /// suffice). The secret nonce stays with the signer.
    ///
    /// Fails with [`Error::KeyNotInvolved`] if the signer is not a
    /// participant, [`Error::Signer`] if it fails, and
    /// [`musig2::Error::InvalidPubNonce`] for a malformed nonce.
    pub fn add_musig2_nonce_from(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        signer: &mut dyn Musig2Signer,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let pk = signer.musig2_public_key();
        if !session.involves(&pk) {
            return Err(Error::KeyNotInvolved);
        }
        let (sighash, _) = self.musig2_sighash(index, session)?;
        let pubnonce = signer
            .musig2_nonce(session, &sighash)
            .map_err(|_| Error::Signer)?;
        musig2::nonce_agg(&[pubnonce])?;
        self.set_musig2_pub_nonce(index, session, &pk, &pubnonce, out)
    }

    /// Asks `signer` for its partial signature for `session` of input
    /// `index` (round 2), verifies it, and writes a copy with it added
    /// (`PSBT_IN_MUSIG2_PARTIAL_SIG`) into `out` (`self.len() + 150` bytes
    /// suffice).
    ///
    /// Needs every participant's public nonce
    /// ([`musig2::Error::MissingNonce`] otherwise); the signer's own is the
    /// one it signs with. A partial signature that does not verify fails
    /// with [`musig2::Error::InvalidPartialSig`].
    pub fn add_musig2_partial_sig_from(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        signer: &mut dyn Musig2Signer,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let pk = signer.musig2_public_key();
        let psig = self.external_partial_sig(index, session, signer, &pk)?;
        self.set_musig2_partial_sig(index, session, &pk, &psig, out)
    }

    /// Round 2 with an external signer: the verified partial signature.
    fn external_partial_sig(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        signer: &mut dyn Musig2Signer,
        pk: &[u8; 33],
    ) -> Result<[u8; 32], Error> {
        let i = session
            .participants
            .iter()
            .position(|p| p == pk)
            .ok_or(Error::KeyNotInvolved)?;
        let inp = self.input(index).ok_or(Error::InputIndex)?;
        let (sighash, _) = self.musig2_sighash(index, session)?;
        let (ctx, aggnonce) = self.musig2_context_and_nonce(&inp, session, &sighash)?;
        let own = session
            .nonce(&inp, i)
            .ok_or(musig2::Error::MissingNonce(i))?;
        let psig = signer
            .musig2_sign(session, &sighash, &own, &aggnonce)
            .map_err(|_| Error::Signer)?;
        ctx.verify_partial_sig(&psig, &own, pk)?;
        Ok(psig)
    }

    /// Runs `signer`'s next MuSig2 step on every session it takes part in,
    /// writing the updated PSBT into `out`
    /// ([`Psbt::musig2_sign_len_bound`] bytes suffice). Returns the length
    /// written and the number of records added.
    ///
    /// A session without the signer's public nonce gets one (round 1); a
    /// session with every participant's nonce and without the signer's
    /// partial signature gets that, verified (round 2). Sessions with
    /// nonces missing from other participants, finalized and non-taproot
    /// inputs, and sessions beyond the first 9 of an input, are left alone.
    /// A signer failure fails the whole operation with [`Error::Signer`].
    ///
    /// Call it once to add the nonces, and again once every participant's
    /// nonce is in (after [`Psbt::combine_to_slice`]) to sign.
    pub fn musig2_sign_to_slice(
        &self,
        signer: &mut dyn Musig2Signer,
        out: &mut [u8],
    ) -> Result<(usize, usize), Error> {
        let pk = signer.musig2_public_key();
        let mut added = 0;
        let n = self.emit(out, &mut |loc, map, s| {
            if let MapLoc::Input(i) = loc {
                let set = self.external_contributions(i, signer, &pk)?;
                if set.len > 0 {
                    added += set.len;
                    let recs: [NewRecord<'_>; 9] = core::array::from_fn(|j| NewRecord {
                        key: &set.items[j].key,
                        key_tail: &[],
                        value: &set.items[j].value,
                    });
                    write_map(s, map, &MapEdit::add(&recs[..set.len]));
                    return Ok(());
                }
            }
            write_map(s, map, &MapEdit::none());
            Ok(())
        })?;
        Ok((n, added))
    }

    /// The records `signer` (with key `pk`) adds to input `index`.
    fn external_contributions(
        &self,
        index: usize,
        signer: &mut dyn Musig2Signer,
        pk: &[u8; 33],
    ) -> Result<ContributionSet, Error> {
        let mut set = ContributionSet::default();
        let inp = self.input(index).ok_or(Error::InputIndex)?;
        if inp.is_finalized() || inp.musig2_participants().next().is_none() {
            return Ok(set);
        }
        let sessions = match self.musig2_sessions(index) {
            Ok(s) => s,
            Err(Error::UnsupportedScript | Error::MissingUtxo) => return Ok(set),
            Err(e) => return Err(e),
        };
        for session in sessions.take(set.items.len()) {
            let Some(i) = session.participants.iter().position(|p| p == pk) else {
                continue;
            };
            let item = if session.nonce(&inp, i).is_none() {
                let (sighash, _) = self.musig2_sighash(index, &session)?;
                let pubnonce = signer
                    .musig2_nonce(&session, &sighash)
                    .map_err(|_| Error::Signer)?;
                musig2::nonce_agg(&[pubnonce])?;
                Contribution {
                    key: session.record_key(input::MUSIG2_PUB_NONCE, pk),
                    value: InlineBytes::from_slice(&pubnonce).expect("fits"),
                }
            } else if session.partial_sig(&inp, i).is_none()
                && (0..session.participants.len()).all(|j| session.nonce(&inp, j).is_some())
            {
                let psig = self.external_partial_sig(index, &session, signer, pk)?;
                Contribution {
                    key: session.record_key(input::MUSIG2_PARTIAL_SIG, pk),
                    value: InlineBytes::from_slice(&psig).expect("fits"),
                }
            } else {
                continue;
            };
            // a session found twice (one leaf under two control blocks)
            if set.items[..set.len].iter().any(|c| c.key == item.key) {
                continue;
            }
            set.items[set.len] = item;
            set.len += 1;
        }
        Ok(set)
    }

    /// An upper bound on the size of the PSBT [`Psbt::musig2_sign_to_slice`]
    /// writes.
    pub fn musig2_sign_len_bound(&self) -> usize {
        // a record is at most 1 + 98 key bytes, 66 value bytes and two
        // one-byte lengths; at most 9 per input
        let sessions: usize = (0..self.unsigned_tx().input_count())
            .map(|i| self.musig2_sessions(i).map_or(0, |s| s.take(9).count()))
            .sum();
        self.len() + sessions * 167
    }
}

#[cfg(feature = "alloc")]
impl Psbt<'_> {
    /// [`Psbt::add_musig2_nonce`] into a new vector.
    pub fn add_musig2_nonce_to_vec(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        signer: &SecpPrivateKey,
        rand: &[u8; 32],
    ) -> Result<(Vec<u8>, SecNonce), Error> {
        let mut buf = vec![0u8; self.len() + 180];
        let (n, secnonce) = self.add_musig2_nonce(index, session, signer, rand, &mut buf)?;
        buf.truncate(n);
        Ok((buf, secnonce))
    }

    /// [`Psbt::add_musig2_partial_sig`] into a new vector.
    pub fn add_musig2_partial_sig_to_vec(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        signer: &SecpPrivateKey,
        secnonce: SecNonce,
    ) -> Result<Vec<u8>, Error> {
        super::to_vec(self.len() + 150, |out| {
            self.add_musig2_partial_sig(index, session, signer, secnonce, out)
        })
    }

    /// [`Psbt::musig2_sign_to_slice`] into a new vector.
    pub fn musig2_sign_to_vec(
        &self,
        signer: &mut dyn Musig2Signer,
    ) -> Result<(Vec<u8>, usize), Error> {
        let mut buf = vec![0u8; self.musig2_sign_len_bound()];
        let (n, count) = self.musig2_sign_to_slice(signer, &mut buf)?;
        buf.truncate(n);
        Ok((buf, count))
    }

    /// [`Psbt::add_musig2_nonce_from`] into a new vector.
    pub fn add_musig2_nonce_from_to_vec(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        signer: &mut dyn Musig2Signer,
    ) -> Result<Vec<u8>, Error> {
        super::to_vec(self.len() + 180, |out| {
            self.add_musig2_nonce_from(index, session, signer, out)
        })
    }

    /// [`Psbt::add_musig2_partial_sig_from`] into a new vector.
    pub fn add_musig2_partial_sig_from_to_vec(
        &self,
        index: usize,
        session: &Musig2Session<'_>,
        signer: &mut dyn Musig2Signer,
    ) -> Result<Vec<u8>, Error> {
        super::to_vec(self.len() + 150, |out| {
            self.add_musig2_partial_sig_from(index, session, signer, out)
        })
    }

    /// [`Psbt::musig2_aggregate_to_slice`] into a new vector.
    pub fn musig2_aggregate_to_vec(&self) -> Result<(Vec<u8>, usize), Error> {
        let mut buf = vec![0u8; self.musig2_aggregate_len_bound()];
        let (n, count) = self.musig2_aggregate_to_slice(&mut buf)?;
        buf.truncate(n);
        Ok((buf, count))
    }

    /// [`Psbt::add_input_musig2_participants`] into a new vector.
    pub fn add_input_musig2_participants_to_vec(
        &self,
        index: usize,
        participants: &[[u8; 33]],
    ) -> Result<(Vec<u8>, [u8; 33]), Error> {
        let mut buf = vec![0u8; self.len() + 33 * participants.len() + 45];
        let (n, agg) = self.add_input_musig2_participants(index, participants, &mut buf)?;
        buf.truncate(n);
        Ok((buf, agg))
    }

    /// [`Psbt::add_output_musig2_participants`] into a new vector.
    pub fn add_output_musig2_participants_to_vec(
        &self,
        index: usize,
        participants: &[[u8; 33]],
    ) -> Result<(Vec<u8>, [u8; 33]), Error> {
        let mut buf = vec![0u8; self.len() + 33 * participants.len() + 45];
        let (n, agg) = self.add_output_musig2_participants(index, participants, &mut buf)?;
        buf.truncate(n);
        Ok((buf, agg))
    }
}
