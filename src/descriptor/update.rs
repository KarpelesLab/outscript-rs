//! The PSBT updater role from a descriptor: scripts, BIP-32 derivations,
//! taproot fields and BIP-373 MuSig2 participants.

use super::{Descriptor, DescriptorError, Error, Key, KeyKind, Node, Tree, err};
use crate::hash::hash160;
use crate::musig2::{self, KeyAggContext};
use crate::prelude::*;
use crate::psbt::{Psbt, input, output};
use crate::taproot::{
    MAX_CONTROL_BLOCK_LEN, TAPSCRIPT_LEAF_VERSION, TapLeaf, control_block_to_slice, tapleaf_hash,
};

/// Where a record goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Map {
    Input,
    Output,
}

/// The key origin of `key` for multipath `branch` and wildcard `index`: the
/// fingerprint and path of its master key, as Bitcoin Core records it. A
/// key without an origin is its own master: a hex or WIF key has the
/// fingerprint of its own hash and an empty path, an extended key its own
/// fingerprint and its derivation steps, and a `musig()` aggregate the
/// fingerprint of the aggregate key and its BIP-328 steps (BIP-373).
fn origin(key: &Key, branch: usize, index: u32) -> Result<([u8; 4], Vec<u32>), Error> {
    let steps = match key.deriv() {
        Some(d) => d.steps(branch, index)?,
        None => Vec::new(),
    };
    if let Some((fp, path)) = &key.origin {
        let mut path = path.clone();
        path.extend_from_slice(&steps);
        return Ok((*fp, path));
    }
    let fp = |data: &[u8]| -> [u8; 4] { hash160(data)[..4].try_into().expect("4 bytes") };
    Ok(match &key.kind {
        KeyKind::Pub {
            key, compressed, ..
        } => {
            let data = if *compressed {
                key.serialize_compressed().to_vec()
            } else {
                key.serialize_uncompressed().to_vec()
            };
            (fp(&data), steps)
        }
        KeyKind::Wif {
            key, compressed, ..
        } => {
            let pk = key.public_key();
            let data = if *compressed {
                pk.serialize_compressed().to_vec()
            } else {
                pk.serialize_uncompressed().to_vec()
            };
            (fp(&data), steps)
        }
        KeyKind::Xpub { key, .. } => (key.fingerprint(), steps),
        KeyKind::Xprv { key, .. } => (key.fingerprint(), steps),
        KeyKind::Musig { .. } => {
            let (agg, _) = musig_participants(key, branch, index)?;
            (fp(&agg), steps)
        }
        KeyKind::Sp { .. } => return err(DescriptorError::NoScript),
    })
}

/// The untweaked aggregate key of a `musig()` key and its participants, in
/// aggregation (sorted) order.
fn musig_participants(
    key: &Key,
    branch: usize,
    index: u32,
) -> Result<([u8; 33], Vec<[u8; 33]>), Error> {
    let KeyKind::Musig { keys, .. } = &key.kind else {
        return Err(Error::InvalidKey);
    };
    let mut pks = keys
        .iter()
        .map(|k| Ok(k.public_key(branch, index)?.serialize_compressed()))
        .collect::<Result<Vec<_>, Error>>()?;
    musig2::key_sort(&mut pks);
    Ok((KeyAggContext::new(&pks)?.plain_pubkey(), pks))
}

/// A BIP-32 derivation: the key as the record names it, the leaf hashes
/// (taproot), the master fingerprint and the path.
type Derivation = (Vec<u8>, Vec<[u8; 32]>, [u8; 4], Vec<u32>);

/// A PSBT record: its full key and its value.
type Record = (Vec<u8>, Vec<u8>);

/// The records an updater adds for one output, keyed by their full key.
#[derive(Default)]
struct Records {
    /// BIP-32 derivations: key data (the key as the record names it), leaf
    /// hashes (taproot), fingerprint and path.
    derivations: Vec<Derivation>,
    /// MuSig2 aggregate keys and their participants.
    musig: Vec<([u8; 33], Vec<[u8; 33]>)>,
}

impl Records {
    fn derivation(&mut self, data: Vec<u8>, leaf: Option<[u8; 32]>, fp: [u8; 4], path: Vec<u32>) {
        let i = match self.derivations.iter().position(|d| d.0 == data) {
            Some(i) => i,
            None => {
                self.derivations.push((data, Vec::new(), fp, path));
                self.derivations.len() - 1
            }
        };
        if let Some(h) = leaf {
            let hashes = &mut self.derivations[i].1;
            if !hashes.contains(&h) {
                hashes.push(h);
            }
        }
    }

    /// Records `key` (and, for `musig()`, its participants), found in the
    /// taproot leaf `leaf` (or the internal or output key if `None`), or
    /// outside taproot if `!tap`.
    fn key(
        &mut self,
        key: &Key,
        tap: bool,
        leaf: Option<[u8; 32]>,
        branch: usize,
        index: u32,
    ) -> Result<(), Error> {
        let mut found = Ok(());
        key.visit(&mut |k| {
            if found.is_err() {
                return;
            }
            found = (|| {
                let (fp, path) = origin(k, branch, index)?;
                let pk = k.public_key(branch, index)?;
                let data = if tap {
                    pk.x_only().to_vec()
                } else {
                    k.script_bytes(branch, index)?
                };
                self.derivation(data, leaf, fp, path);
                if matches!(k.kind, KeyKind::Musig { .. }) {
                    let m = musig_participants(k, branch, index)?;
                    if !self.musig.contains(&m) {
                        self.musig.push(m);
                    }
                }
                Ok(())
            })();
        });
        found
    }

    fn node_keys(
        &mut self,
        node: &Node,
        tap: bool,
        leaf: Option<[u8; 32]>,
        branch: usize,
        index: u32,
    ) -> Result<(), Error> {
        let mut keys: Vec<&Key> = Vec::new();
        node.for_each_key(&mut |k| keys.push(k));
        // for_each_key visits musig() participants too: record each key
        // through its outermost expression only
        let participant = |k: &Key| {
            keys.iter().any(|m| match &m.kind {
                KeyKind::Musig { keys, .. } => keys.iter().any(|p| core::ptr::eq(p, k)),
                _ => false,
            })
        };
        for k in &keys {
            if !participant(k) {
                self.key(k, tap, leaf, branch, index)?;
            }
        }
        Ok(())
    }
}

/// The leaf expressions of a script tree, depth-first.
fn leaf_nodes<'a>(tree: &'a Tree, out: &mut Vec<&'a Node>) {
    match tree {
        Tree::Leaf(n) => out.push(n),
        Tree::Branch(a, b) => {
            leaf_nodes(a, out);
            leaf_nodes(b, out);
        }
    }
}

fn put_varint(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        _ => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
}

impl Descriptor {
    /// The records of the output for `branch` and `index`, for an input or
    /// output map, sorted by key.
    fn psbt_records(
        &self,
        map: Map,
        branch: usize,
        index: u32,
    ) -> Result<(Vec<u8>, Vec<Record>), Error> {
        if matches!(self.node, Node::Combo(_)) {
            return err(DescriptorError::MultipleScripts);
        }
        let d = self.derive(branch, index)?.remove(0);
        let (b, i) = (branch, index);
        let mut recs = Records::default();
        let mut out: Vec<Record> = Vec::new();
        let ty = |inp: u64, outp: u64| -> u8 {
            let t = if map == Map::Input { inp } else { outp };
            t as u8
        };
        let tap = matches!(self.node, Node::Tr(..) | Node::RawTr(_));
        match &self.node {
            Node::Tr(k, tree) => {
                recs.key(k, true, None, b, i)?;
                let internal = d.internal_key.expect("tr() has an internal key");
                out.push((
                    vec![ty(input::TAP_INTERNAL_KEY, output::TAP_INTERNAL_KEY)],
                    internal.to_vec(),
                ));
                let mut nodes = Vec::new();
                if let Some(t) = tree {
                    leaf_nodes(t, &mut nodes);
                }
                let leaves: Vec<TapLeaf<'_>> = d
                    .tap_leaves
                    .iter()
                    .map(|(depth, s)| TapLeaf::new(*depth, s))
                    .collect();
                for (j, (node, (depth, script))) in nodes.iter().zip(&d.tap_leaves).enumerate() {
                    let hash = tapleaf_hash(TAPSCRIPT_LEAF_VERSION, script);
                    recs.node_keys(node, true, Some(hash), b, i)?;
                    if map == Map::Input {
                        let mut cb = vec![0u8; MAX_CONTROL_BLOCK_LEN];
                        let n = control_block_to_slice(&internal, &leaves, j, &mut cb)?;
                        let mut key = vec![input::TAP_LEAF_SCRIPT as u8];
                        key.extend_from_slice(&cb[..n]);
                        let mut value = script.clone();
                        value.push(TAPSCRIPT_LEAF_VERSION);
                        out.push((key, value));
                    } else {
                        // PSBT_OUT_TAP_TREE: depth, leaf version, script
                        let tree = out
                            .iter()
                            .position(|(k, _)| k[..] == [output::TAP_TREE as u8])
                            .unwrap_or_else(|| {
                                out.push((vec![output::TAP_TREE as u8], Vec::new()));
                                out.len() - 1
                            });
                        let v = &mut out[tree].1;
                        v.push(*depth);
                        v.push(TAPSCRIPT_LEAF_VERSION);
                        put_varint(v, script.len());
                        v.extend_from_slice(script);
                    }
                }
                if map == Map::Input && !leaves.is_empty() {
                    let root = crate::taproot::tap_tree_root(&leaves)?;
                    out.push((vec![input::TAP_MERKLE_ROOT as u8], root.to_vec()));
                }
            }
            Node::RawTr(k) => recs.key(k, true, None, b, i)?,
            node => {
                if let Some(rs) = &d.redeem_script {
                    out.push((
                        vec![ty(input::REDEEM_SCRIPT, output::REDEEM_SCRIPT)],
                        rs.clone(),
                    ));
                }
                if let Some(ws) = &d.witness_script {
                    out.push((
                        vec![ty(input::WITNESS_SCRIPT, output::WITNESS_SCRIPT)],
                        ws.clone(),
                    ));
                }
                recs.node_keys(node, false, None, b, i)?;
            }
        }
        for (data, mut hashes, fp, path) in recs.derivations {
            let mut key = vec![if tap {
                ty(input::TAP_BIP32_DERIVATION, output::TAP_BIP32_DERIVATION)
            } else {
                ty(input::BIP32_DERIVATION, output::BIP32_DERIVATION)
            }];
            key.extend_from_slice(&data);
            let mut value = Vec::new();
            if tap {
                hashes.sort();
                put_varint(&mut value, hashes.len());
                hashes.iter().for_each(|h| value.extend_from_slice(h));
            }
            value.extend_from_slice(&fp);
            path.iter()
                .for_each(|s| value.extend_from_slice(&s.to_le_bytes()));
            out.push((key, value));
        }
        for (agg, pks) in recs.musig {
            let mut key = vec![ty(
                input::MUSIG2_PARTICIPANT_PUBKEYS,
                output::MUSIG2_PARTICIPANT_PUBKEYS,
            )];
            key.extend_from_slice(&agg);
            out.push((key, pks.concat()));
        }
        out.sort();
        Ok((d.script_pubkey, out))
    }

    /// Updates input `input` of `psbt`, which spends this descriptor's output
    /// for multipath `branch` and wildcard `index`, with what signers need,
    /// returning the new PSBT (the updater role of BIP-174):
    ///
    /// - P2SH and P2WSH: the redeem and witness scripts;
    /// - every key: its BIP-32 derivation (`PSBT_IN_BIP32_DERIVATION`, or
    ///   `PSBT_IN_TAP_BIP32_DERIVATION` with the leaves the key is in);
    /// - `tr()`: the internal key, the merkle root and each leaf script with
    ///   its control block;
    /// - each `musig()` key: `PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS`
    ///   (BIP-373), the untweaked aggregate and its sorted participants, with
    ///   the derivation of the (possibly BIP-328 derived) aggregate key from
    ///   the aggregate's fingerprint and of each participant.
    ///
    /// Key origins follow Bitcoin Core: a key without one is recorded as its
    /// own master (the fingerprint of its hash, or of the extended key, with
    /// its derivation steps). Records already present with the same keys are
    /// replaced; the others are kept.
    ///
    /// When the input's UTXO is known, its scriptPubKey must be this
    /// descriptor's ([`DescriptorError::ScriptMismatch`] otherwise). Fails
    /// with [`DescriptorError::MultipleScripts`] for `combo()` and
    /// [`DescriptorError::NoScript`] for `sp()`.
    pub fn update_psbt_input(
        &self,
        psbt: &Psbt<'_>,
        input: usize,
        branch: usize,
        index: u32,
    ) -> Result<Vec<u8>, Error> {
        if input >= psbt.unsigned_tx().input_count() {
            return Err(Error::InputIndex);
        }
        let (spk, records) = self.psbt_records(Map::Input, branch, index)?;
        if let Ok(utxo) = psbt.utxo(input)
            && utxo.script != spk
        {
            return err(DescriptorError::ScriptMismatch);
        }
        let refs: Vec<(&[u8], &[u8])> = records.iter().map(|(k, v)| (&k[..], &v[..])).collect();
        psbt.set_input_records_to_vec(input, &refs)
    }

    /// Updates output `output` of `psbt`, which pays this descriptor's
    /// output for `branch` and `index` (change, typically), with the fields
    /// that let signers recognize it: as
    /// [`update_psbt_input`](Self::update_psbt_input), with the output
    /// fields (`PSBT_OUT_TAP_TREE` for the script tree, no merkle root or
    /// control blocks). The output's script must be this descriptor's
    /// ([`DescriptorError::ScriptMismatch`] otherwise).
    pub fn update_psbt_output(
        &self,
        psbt: &Psbt<'_>,
        output: usize,
        branch: usize,
        index: u32,
    ) -> Result<Vec<u8>, Error> {
        let txout = psbt
            .unsigned_tx()
            .outputs()
            .nth(output)
            .ok_or(Error::OutputIndex)?;
        let (spk, records) = self.psbt_records(Map::Output, branch, index)?;
        if txout.script != spk {
            return err(DescriptorError::ScriptMismatch);
        }
        let refs: Vec<(&[u8], &[u8])> = records.iter().map(|(k, v)| (&k[..], &v[..])).collect();
        psbt.set_output_records_to_vec(output, &refs)
    }
}
