//! The PSBT finalizer role for miniscript descriptors: witnesses from
//! Bitcoin Core's satisfier, with the signatures, preimages and timelocks
//! of the PSBT.

use super::miniscript::{self, HashKind, KeyLookup, MiniscriptContext, Ms, Satisfier};
use super::{
    Descriptor, DescriptorError, Error, Key, KeyCtx, Node, Tree, err, lookup_key, script_key,
};
use crate::hash::{dsha256, hash160, sha256_once};
use crate::prelude::*;
use crate::psbt::{Psbt, PsbtInput, input, valid_ecdsa_sig, valid_schnorr_sig};
use crate::pushbytes::push_bytes;
use crate::taproot::{
    MAX_CONTROL_BLOCK_LEN, TAPSCRIPT_LEAF_VERSION, TapLeaf, control_block_to_slice, tapleaf_hash,
};

/// `CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG`.
const SEQUENCE_DISABLE: u32 = 1 << 31;
/// `CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG`.
const SEQUENCE_TYPE: u32 = 1 << 22;
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

/// A satisfier reading input `index` of a PSBT: its (verified) signatures,
/// its preimage records, and the transaction's locktime and the input's
/// sequence.
struct PsbtSatisfier<'p, 'a> {
    psbt: &'p Psbt<'a>,
    index: usize,
    inp: PsbtInput<'a>,
    /// For P2WSH: the witness script (the ECDSA script code).
    script: &'p [u8],
    /// For tapscript: the leaf hash.
    leaf: Option<[u8; 32]>,
}

impl Satisfier for PsbtSatisfier<'_, '_> {
    fn signature(&self, key: &[u8]) -> Option<Vec<u8>> {
        match &self.leaf {
            None => {
                let sig = self.inp.partial_sig(key)?;
                valid_ecdsa_sig(self.psbt, self.index, self.script, true, key, sig)
                    .then(|| sig.to_vec())
            }
            Some(leaf) => {
                let sig = self.inp.tap_script_sig(key.try_into().ok()?, leaf)?;
                valid_schnorr_sig(self.psbt, self.index, key, sig, Some(*leaf))
                    .then(|| sig.to_vec())
            }
        }
    }

    fn preimage(&self, kind: HashKind, hash: &[u8]) -> Option<[u8; 32]> {
        let ty = match kind {
            HashKind::Ripemd160 => input::RIPEMD160,
            HashKind::Sha256 => input::SHA256,
            HashKind::Hash160 => input::HASH160,
            HashKind::Hash256 => input::HASH256,
        };
        let value = self
            .inp
            .map()
            .records_of(ty)
            .find(|r| r.key_data() == hash)?
            .value;
        let pre: [u8; 32] = value.try_into().ok()?;
        let ok = match kind {
            HashKind::Sha256 => sha256_once(&pre)[..] == *hash,
            HashKind::Hash256 => dsha256(&pre)[..] == *hash,
            HashKind::Hash160 => hash160(&pre)[..] == *hash,
            _ => crate::hash::ripemd160_vec(&pre)[..] == *hash,
        };
        ok.then_some(pre)
    }

    /// BIP-68/BIP-112's check of `older(n)` against the input's sequence.
    fn check_older(&self, n: u32) -> bool {
        let tx = self.psbt.unsigned_tx();
        let Some(seq) = tx.inputs().nth(self.index).map(|i| i.sequence) else {
            return false;
        };
        if tx.version() < 2 || seq & SEQUENCE_DISABLE != 0 {
            return false;
        }
        let mask = SEQUENCE_TYPE | 0xffff;
        let (have, want) = (seq & mask, n & mask);
        (have < SEQUENCE_TYPE) == (want < SEQUENCE_TYPE) && want <= have
    }

    /// BIP-65's check of `after(n)` against the transaction's locktime.
    fn check_after(&self, n: u32) -> bool {
        let tx = self.psbt.unsigned_tx();
        let lock = tx.locktime();
        let final_seq = tx
            .inputs()
            .nth(self.index)
            .is_none_or(|i| i.sequence == 0xffff_ffff);
        (lock < LOCKTIME_THRESHOLD) == (n < LOCKTIME_THRESHOLD) && n <= lock && !final_seq
    }
}

/// The keys of a script being decoded for a PSBT input: those in the
/// script, and for `pk_h()` the keys the input names (in its partial
/// signatures, BIP-32 derivations and taproot signatures and derivations),
/// as Bitcoin Core's finalizer looks them up.
struct PsbtKeys<'a> {
    inp: PsbtInput<'a>,
    ctx: KeyCtx,
}

impl KeyLookup for PsbtKeys<'_> {
    fn pk(&self, bytes: &[u8]) -> Option<Key> {
        script_key(bytes, self.ctx)
    }

    fn pkh(&self, hash: &[u8; 20]) -> Option<Key> {
        let map = self.inp.map();
        let tap_keys = map
            .records_of(input::TAP_SCRIPT_SIG)
            .chain(map.records_of(input::TAP_BIP32_DERIVATION))
            .filter_map(|r| r.key_data().get(..32));
        self.inp
            .partial_sigs()
            .map(|(k, _)| k)
            .chain(
                map.records_of(input::BIP32_DERIVATION)
                    .map(|r| r.key_data()),
            )
            .chain(tap_keys)
            .find_map(|k| {
                let key = lookup_key(k, self.ctx)?;
                (hash160(&key.script_bytes(0, 0).ok()?) == *hash).then_some(key)
            })
    }
}

/// For [`Psbt::finalize_to_slice`]: the witness elements (without the
/// script, nor the control block) satisfying input `index` through `script`
/// if it is a miniscript, a P2WSH witness script or (with its `leaf` hash)
/// a tapscript leaf, from the input's signatures, preimages and timelocks.
pub(crate) fn psbt_miniscript_witness(
    psbt: &Psbt<'_>,
    index: usize,
    script: &[u8],
    leaf: Option<[u8; 32]>,
) -> Option<Vec<Vec<u8>>> {
    let inp = psbt.input(index)?;
    let (ctx, kctx) = match leaf {
        Some(_) => (MiniscriptContext::Tapscript, KeyCtx::Tap),
        None => (MiniscriptContext::P2wsh, KeyCtx::Segwit),
    };
    let ms = miniscript::decode(script, ctx, &PsbtKeys { inp, ctx: kctx })?;
    let sat = PsbtSatisfier {
        psbt,
        index,
        inp,
        script,
        leaf,
    };
    ms.satisfy(&sat, 0, 0).ok()
}

/// The miniscript a script expression stands for: itself, or a descriptor
/// fragment written as the miniscript with the same script (`pk()`,
/// `pkh()`, `multi()`, `multi_a()`); `None` for `sortedmulti()` and the
/// like.
fn as_miniscript(node: &Node, ctx: MiniscriptContext) -> Option<Ms> {
    match node {
        Node::Miniscript(m) => Some((**m).clone()),
        Node::Pk(_)
        | Node::Pkh(_)
        | Node::Multi { sorted: false, .. }
        | Node::MultiA { sorted: false, .. } => {
            let mut s = String::new();
            node.write(&mut s, false);
            miniscript::parse(&s, ctx).ok()
        }
        _ => None,
    }
}

fn leaf_nodes<'a>(tree: &'a Tree, out: &mut Vec<&'a Node>) {
    match tree {
        Tree::Leaf(n) => out.push(n),
        Tree::Branch(a, b) => {
            leaf_nodes(a, out);
            leaf_nodes(b, out);
        }
    }
}

/// The serialized size of a witness.
fn witness_size(items: &[Vec<u8>]) -> usize {
    items.iter().map(|i| i.len() + 1).sum()
}

impl Descriptor {
    /// Finalizes input `input` of `psbt`, which spends this descriptor's
    /// output for `branch` and `index`, with a witness built by the
    /// miniscript satisfier (see `Miniscript::satisfy` in [`miniscript`]),
    /// returning the new PSBT. Use it for the scripts
    /// [`Psbt::finalize_to_slice`] does not know: any miniscript below
    /// `wsh()` or `sh(wsh())`, or in `tr()` leaves.
    ///
    /// The satisfier takes the input's signatures (`PSBT_IN_PARTIAL_SIG`,
    /// `PSBT_IN_TAP_SCRIPT_SIG`, each verified as the finalizer does), its
    /// hash preimages (`PSBT_IN_SHA256`, `PSBT_IN_HASH256`,
    /// `PSBT_IN_RIPEMD160`, `PSBT_IN_HASH160`), and checks `older()` against
    /// the input's sequence and `after()` against the transaction's
    /// locktime. For `tr()` a valid key-path signature wins; otherwise the
    /// leaf with the smallest witness. `pk()`, `pkh()`, `multi()` and
    /// `multi_a()` count as the miniscripts they equal.
    ///
    /// Fails with [`DescriptorError::Unsatisfiable`] if no non-malleable
    /// satisfaction is available, [`DescriptorError::ScriptMismatch`] if the
    /// input does not spend this descriptor's output, [`Error::MissingUtxo`]
    /// without its UTXO, and [`Error::UnsupportedScript`] for other
    /// descriptors.
    pub fn finalize_psbt_input(
        &self,
        psbt: &Psbt<'_>,
        input: usize,
        branch: usize,
        index: u32,
    ) -> Result<Vec<u8>, Error> {
        let inp = psbt.input(input).ok_or(Error::InputIndex)?;
        let utxo = psbt.utxo(input)?;
        let d = self
            .derive(branch, index)?
            .into_iter()
            .next()
            .ok_or(Error::UnsupportedScript)?;
        if utxo.script != d.script_pubkey {
            return err(DescriptorError::ScriptMismatch);
        }
        match &self.node {
            Node::Wsh(inner) | Node::Sh(inner) => {
                let (inner, sh) = match (&self.node, &**inner) {
                    (Node::Sh(_), Node::Wsh(ws)) => (&**ws, true),
                    (Node::Wsh(_), n) => (n, false),
                    _ => return Err(Error::UnsupportedScript),
                };
                let ms = as_miniscript(inner, MiniscriptContext::P2wsh)
                    .ok_or(Error::UnsupportedScript)?;
                let ws = d
                    .witness_script
                    .clone()
                    .expect("wsh() has a witness script");
                let sat = PsbtSatisfier {
                    psbt,
                    index: input,
                    inp,
                    script: &ws,
                    leaf: None,
                };
                let mut wit = ms.satisfy(&sat, branch, index)?;
                wit.push(ws);
                let script_sig = match (sh, &d.redeem_script) {
                    (true, Some(rs)) => push_bytes(rs),
                    _ => Vec::new(),
                };
                let items: Vec<&[u8]> = wit.iter().map(|w| &w[..]).collect();
                psbt.set_final_input_to_vec(input, &script_sig, &items)
            }
            Node::Tr(_, tree) => {
                let internal = d.internal_key.expect("tr() has an internal key");
                let output_key: [u8; 32] = d.script_pubkey[2..].try_into().expect("P2TR");
                if let Some(sig) = inp.tap_key_sig()
                    && valid_schnorr_sig(psbt, input, &output_key, sig, None)
                {
                    return psbt.set_final_input_to_vec(input, &[], &[sig]);
                }
                let mut nodes = Vec::new();
                if let Some(t) = tree {
                    leaf_nodes(t, &mut nodes);
                }
                let leaves: Vec<TapLeaf<'_>> = d
                    .tap_leaves
                    .iter()
                    .map(|(depth, s)| TapLeaf::new(*depth, s))
                    .collect();
                let mut best: Option<Vec<Vec<u8>>> = None;
                for (j, (node, (_, script))) in nodes.iter().zip(&d.tap_leaves).enumerate() {
                    let Some(ms) = as_miniscript(node, MiniscriptContext::Tapscript) else {
                        continue;
                    };
                    let leaf = tapleaf_hash(TAPSCRIPT_LEAF_VERSION, script);
                    let sat = PsbtSatisfier {
                        psbt,
                        index: input,
                        inp,
                        script,
                        leaf: Some(leaf),
                    };
                    let Ok(mut wit) = ms.satisfy(&sat, branch, index) else {
                        continue;
                    };
                    let mut cb = vec![0u8; MAX_CONTROL_BLOCK_LEN];
                    let n = control_block_to_slice(&internal, &leaves, j, &mut cb)?;
                    cb.truncate(n);
                    wit.push(script.clone());
                    wit.push(cb);
                    if best
                        .as_ref()
                        .is_none_or(|b| witness_size(&wit) < witness_size(b))
                    {
                        best = Some(wit);
                    }
                }
                let wit = best.ok_or(Error::Descriptor(DescriptorError::Unsatisfiable))?;
                let items: Vec<&[u8]> = wit.iter().map(|w| &w[..]).collect();
                psbt.set_final_input_to_vec(input, &[], &items)
            }
            _ => Err(Error::UnsupportedScript),
        }
    }
}
