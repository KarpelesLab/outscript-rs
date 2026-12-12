//! Descriptors from scripts: Bitcoin Core's `InferDescriptor`
//! (`src/script/descriptor.cpp`, with `Solver` of `src/script/solver.cpp`,
//! at commit 65800c81b1aa85d1e5f4b0a9d515891d38cc1d15).

use super::miniscript::{self, KeyLookup, MiniscriptContext, get_op, minimal_push, script_num};
use super::{Ctx, DerivedScript, Descriptor, Key, KeyCtx, KeyKind, Node, Tree, p2tr};
use crate::Error;
use crate::address::witness_program;
use crate::crypto::secp256k1::SecpPublicKey;
use crate::hash::{hash160, sha256_once};
use crate::out::guess_out;
use crate::prelude::*;
use crate::taproot::MAX_TAPROOT_DEPTH;

/// A taproot output: its output key, its internal key, and its leaves with
/// their depths.
type TapSpend = ([u8; 32], [u8; 32], Vec<(u8, Vec<u8>)>);

/// What [`Descriptor::infer`] may know about a script beyond its bytes
/// (Bitcoin Core's `SigningProvider`): the redeem and witness scripts
/// behind script hashes, the public keys behind key hashes, the origins
/// (BIP-32 fingerprint and path) of keys, and taproot script trees. Also
/// the network of `addr()` descriptors (`bitcoin` unless set).
///
/// [`add_derived`](Self::add_derived) records the scripts of a
/// [`DerivedScript`].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct InferProvider {
    scripts: Vec<Vec<u8>>,
    pubkeys: Vec<Vec<u8>>,
    origins: Vec<(Vec<u8>, [u8; 4], Vec<u32>)>,
    taproot: Vec<TapSpend>,
    network: Option<String>,
}

impl InferProvider {
    /// An empty provider: only what the script itself shows is inferred.
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes a redeem or witness script known, for the `sh()` and `wsh()`
    /// outputs whose hash it is.
    pub fn add_script(&mut self, script: &[u8]) -> &mut Self {
        self.scripts.push(script.to_vec());
        self
    }

    /// Makes a public key known (33-byte compressed or 65-byte
    /// uncompressed; in tapscript, a compressed key also stands for its
    /// x-only form, and a 32-byte x-only key may be given), for the
    /// `pkh()`, `wpkh()` and miniscript `pk_h()` that hash it.
    pub fn add_pubkey(&mut self, key: &[u8]) -> &mut Self {
        self.pubkeys.push(key.to_vec());
        self
    }

    /// Records the origin of a public key (as for
    /// [`add_pubkey`](Self::add_pubkey), which this implies): the key is
    /// then written `[fingerprint/path]key`. An x-only key in a script
    /// matches a compressed key of either parity.
    pub fn add_key_origin(&mut self, key: &[u8], fingerprint: [u8; 4], path: &[u32]) -> &mut Self {
        self.pubkeys.push(key.to_vec());
        self.origins
            .push((key.to_vec(), fingerprint, path.to_vec()));
        self
    }

    /// Makes a taproot output known: its x-only internal key and its
    /// tapscript leaves, depth-first with their depths (as
    /// [`DerivedScript::tap_leaves`]), from which the output key is
    /// computed. Fails with [`Error::InvalidKey`] for an internal key that
    /// is not on the curve, and on leaf depths that do not form a tree.
    pub fn add_taproot<S: AsRef<[u8]>>(
        &mut self,
        internal_key: &[u8; 32],
        leaves: &[(u8, S)],
    ) -> Result<&mut Self, Error> {
        let leaves: Vec<(u8, Vec<u8>)> = leaves
            .iter()
            .map(|(d, s)| (*d, s.as_ref().to_vec()))
            .collect();
        let spk = p2tr(internal_key, &leaves)?;
        let output: [u8; 32] = spk[2..].try_into().expect("34-byte P2TR script");
        self.taproot.push((output, *internal_key, leaves));
        Ok(self)
    }

    /// Records the redeem script, witness script and taproot tree of a
    /// derived output.
    pub fn add_derived(&mut self, d: &DerivedScript) -> Result<&mut Self, Error> {
        if let Some(s) = &d.redeem_script {
            self.add_script(s);
        }
        if let Some(s) = &d.witness_script {
            self.add_script(s);
        }
        if let Some(k) = &d.internal_key {
            self.add_taproot(k, &d.tap_leaves)?;
        }
        Ok(self)
    }

    /// Sets the network `addr()` descriptors are written for: `bitcoin`
    /// (the default), `bitcoin-testnet` or `bitcoin-regtest`.
    pub fn set_network(&mut self, network: &str) -> &mut Self {
        self.network = Some(network.to_string());
        self
    }

    fn script_by_hash160(&self, h: &[u8]) -> Option<&[u8]> {
        self.scripts
            .iter()
            .find(|s| hash160(s)[..] == *h)
            .map(|s| &s[..])
    }

    fn script_by_sha256(&self, h: &[u8]) -> Option<&[u8]> {
        self.scripts
            .iter()
            .find(|s| sha256_once(s)[..] == *h)
            .map(|s| &s[..])
    }

    /// `GetPubKey(keyid)`; in tapscript, the hash is of the x-only key.
    fn pubkey(&self, keyid: &[u8; 20], tap: bool) -> Option<&[u8]> {
        self.pubkeys
            .iter()
            .find(|k| {
                let hashed = match (tap, k.len()) {
                    (true, 33) => &k[1..],
                    (true, 32) | (false, _) => &k[..],
                    _ => return false,
                };
                hash160(hashed) == *keyid
            })
            .map(|k| &k[..])
    }

    /// `GetKeyOrigin(pubkey.GetID())`.
    fn origin(&self, key: &[u8]) -> Option<([u8; 4], Vec<u32>)> {
        self.origins
            .iter()
            .find(|(k, _, _)| k[..] == *key)
            .map(|(_, fp, path)| (*fp, path.clone()))
    }

    /// `GetKeyOriginByXOnly`: a compressed key of either parity.
    fn origin_xonly(&self, x: &[u8; 32]) -> Option<([u8; 4], Vec<u32>)> {
        self.origins
            .iter()
            .find(|(k, _, _)| matches!(&k[..], [0x02 | 0x03, rest @ ..] if rest == x))
            .map(|(_, fp, path)| (*fp, path.clone()))
    }
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// A key as a script holds it, in context `ctx`: 32 bytes x-only in
/// tapscript, else 33 bytes compressed (or, in legacy scripts, 65 bytes
/// uncompressed). Hybrid keys are refused.
pub(super) fn script_key(bytes: &[u8], ctx: KeyCtx) -> Option<Key> {
    match (ctx, bytes.len()) {
        (KeyCtx::Tap, 32) => xonly_key(bytes.try_into().ok()?, None),
        (KeyCtx::Tap, _) => None,
        _ => pub_key(bytes, ctx, None),
    }
}

/// A key given to a lookup (compressed, uncompressed, or in tapscript
/// x-only), usable in context `ctx`.
pub(super) fn lookup_key(bytes: &[u8], ctx: KeyCtx) -> Option<Key> {
    match (ctx, bytes.len()) {
        (KeyCtx::Tap, 32) => xonly_key(bytes.try_into().ok()?, None),
        _ => pub_key(bytes, ctx, None),
    }
}

/// `InferPubkey`: a valid non-hybrid key, uncompressed only in legacy
/// scripts.
fn pub_key(bytes: &[u8], ctx: KeyCtx, origin: Option<([u8; 4], Vec<u32>)>) -> Option<Key> {
    let compressed = match bytes {
        [0x02 | 0x03, ..] if bytes.len() == 33 => true,
        [0x04, ..] if bytes.len() == 65 => false,
        _ => return None,
    };
    if !compressed && ctx != KeyCtx::Legacy {
        return None;
    }
    let key = SecpPublicKey::from_sec1(bytes).ok()?;
    Some(Key {
        origin,
        kind: KeyKind::Pub {
            key,
            compressed,
            xonly: false,
        },
        ctx,
    })
}

/// `InferXOnlyPubkey`, for a key on the curve.
fn xonly_key(x: &[u8; 32], origin: Option<([u8; 4], Vec<u32>)>) -> Option<Key> {
    let mut sec = [0x02u8; 33];
    sec[1..].copy_from_slice(x);
    let key = SecpPublicKey::from_sec1(&sec).ok()?;
    Some(Key {
        origin,
        kind: KeyKind::Pub {
            key,
            compressed: true,
            xonly: true,
        },
        ctx: KeyCtx::Tap,
    })
}

impl InferProvider {
    fn infer_pubkey(&self, bytes: &[u8], ctx: KeyCtx) -> Option<Key> {
        pub_key(bytes, ctx, None).map(|mut k| {
            k.origin = self.origin(bytes);
            k
        })
    }

    fn infer_xonly(&self, x: &[u8; 32]) -> Option<Key> {
        xonly_key(x, self.origin_xonly(x))
    }
}

/// Bitcoin Core's `KeyParser` when inferring: keys from the script, and
/// `pk_h()` keys from the provider.
struct Parser<'p> {
    p: &'p InferProvider,
    tap: bool,
}

impl KeyLookup for Parser<'_> {
    fn pk(&self, bytes: &[u8]) -> Option<Key> {
        if self.tap {
            self.p.infer_xonly(bytes.try_into().ok()?)
        } else {
            self.p.infer_pubkey(bytes, KeyCtx::Segwit)
        }
    }

    fn pkh(&self, hash: &[u8; 20]) -> Option<Key> {
        let key = self.p.pubkey(hash, self.tap)?;
        match <&[u8; 32]>::try_from(key) {
            Ok(x) => self.p.infer_xonly(x),
            Err(_) => self.p.infer_pubkey(
                key,
                if self.tap {
                    KeyCtx::Tap
                } else {
                    KeyCtx::Segwit
                },
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// Solver
// ---------------------------------------------------------------------------

/// `CPubKey::ValidSize`: the length its first byte announces.
fn valid_size(data: &[u8]) -> bool {
    matches!(
        (data.first(), data.len()),
        (Some(0x02 | 0x03), 33) | (Some(0x04 | 0x06 | 0x07), 65)
    )
}

/// `GetScriptNumber`: `OP_1` to `OP_16`, or a minimal push of a minimal
/// number, within `min..=max`.
fn script_number(op: u8, data: &[u8], min: i64, max: i64) -> Option<i64> {
    let n = match op {
        0x51..=0x60 => i64::from(op - 0x50),
        0x01..=0x4e if minimal_push(data, op) => script_num(data)?,
        _ => return None,
    };
    (min..=max).contains(&n).then_some(n)
}

/// `MatchMultisig`: the threshold and the keys.
fn match_multisig(script: &[u8]) -> Option<(u32, Vec<&[u8]>)> {
    if script.last() != Some(&0xae) {
        return None;
    }
    let mut pc = 0;
    let (op, data) = get_op(script, &mut pc)?;
    let k = script_number(op, data, 1, 20)?;
    let mut keys = Vec::new();
    let (op, data) = loop {
        let (op, data) = get_op(script, &mut pc)?;
        if !valid_size(data) {
            break (op, data);
        }
        keys.push(data);
    };
    let n = script_number(op, data, k, 20)?;
    (keys.len() as i64 == n && pc + 1 == script.len()).then_some((k as u32, keys))
}

/// `MatchMultiA`: the threshold and the x-only keys.
fn match_multi_a(script: &[u8]) -> Option<(u32, Vec<&[u8; 32]>)> {
    if script.first() != Some(&32) || script.last() != Some(&0x9c) {
        return None;
    }
    let mut keys = Vec::new();
    let mut pc = 0;
    while script.len() - pc >= 34 {
        if script[pc] != 32 {
            return None;
        }
        keys.push(<&[u8; 32]>::try_from(&script[pc + 1..pc + 33]).ok()?);
        pc += 33;
        if script[pc] != if keys.len() == 1 { 0xac } else { 0xba } {
            return None;
        }
        pc += 1;
    }
    if keys.is_empty() || keys.len() > 999 {
        return None;
    }
    let (op, data) = get_op(script, &mut pc)?;
    if script.get(pc) != Some(&0x9c) || pc + 1 != script.len() {
        return None;
    }
    let k = script_number(op, data, 1, keys.len() as i64)?;
    Some((k as u32, keys))
}

/// `Solver`'s output types (those inference uses).
enum Solved<'a> {
    Pubkey(&'a [u8]),
    PubkeyHash(&'a [u8]),
    ScriptHash(&'a [u8]),
    WitnessKeyHash(&'a [u8]),
    WitnessScriptHash(&'a [u8]),
    Taproot(&'a [u8; 32]),
    Multisig(u32, Vec<&'a [u8]>),
    Other,
}

fn solve(script: &[u8]) -> Solved<'_> {
    if let [0xa9, 0x14, h @ .., 0x87] = script
        && h.len() == 20
    {
        return Solved::ScriptHash(h);
    }
    if let Some((v, prog)) = witness_program(script) {
        return match (v, prog.len()) {
            (0, 20) => Solved::WitnessKeyHash(prog),
            (0, 32) => Solved::WitnessScriptHash(prog),
            (1, 32) => Solved::Taproot(prog.try_into().expect("32 bytes")),
            _ => Solved::Other,
        };
    }
    if script.first() == Some(&0x6a) {
        return Solved::Other;
    }
    match script {
        [0x21 | 0x41, key @ .., 0xac] if key.len() == usize::from(script[0]) => {
            if valid_size(key) {
                return Solved::Pubkey(key);
            }
        }
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] if h.len() == 20 => {
            return Solved::PubkeyHash(h);
        }
        _ => {}
    }
    match match_multisig(script) {
        Some((k, keys)) => Solved::Multisig(k, keys),
        None => Solved::Other,
    }
}

/// The tree whose leaves (depth-first) have these depths.
fn build_tree(leaves: &mut core::slice::Iter<'_, (u8, Node)>, depth: u8) -> Option<Tree> {
    let next = leaves.as_slice().first()?.0;
    if usize::from(depth) > MAX_TAPROOT_DEPTH || next < depth {
        return None;
    }
    if next == depth {
        let (_, n) = leaves.next()?;
        return Some(Tree::Leaf(Box::new(n.clone())));
    }
    let a = build_tree(leaves, depth + 1)?;
    let b = build_tree(leaves, depth + 1)?;
    Some(Tree::Branch(Box::new(a), Box::new(b)))
}

impl InferProvider {
    /// `InferScript`.
    fn infer(&self, script: &[u8], ctx: Ctx) -> Option<Node> {
        let top = ctx == Ctx::Top;
        let legacy = matches!(ctx, Ctx::Top | Ctx::Sh);
        let kctx = ctx.key_ctx();
        if ctx == Ctx::Tap {
            if let [32, x @ .., 0xac] = script
                && let Ok(x) = <&[u8; 32]>::try_from(x)
                && let Some(k) = self.infer_xonly(x)
            {
                return Some(Node::Pk(k));
            }
            if let Some((k, xs)) = match_multi_a(script) {
                let keys: Option<Vec<Key>> = xs.iter().map(|x| self.infer_xonly(x)).collect();
                if let Some(keys) = keys {
                    return Some(Node::MultiA {
                        k,
                        keys,
                        sorted: false,
                    });
                }
            }
        }
        match solve(script) {
            Solved::Pubkey(key) if ctx != Ctx::Tap => {
                if let Some(k) = self.infer_pubkey(key, kctx) {
                    return Some(Node::Pk(k));
                }
            }
            Solved::PubkeyHash(h) if ctx != Ctx::Tap => {
                if let Some(k) = self
                    .pubkey(h.try_into().expect("20 bytes"), false)
                    .and_then(|key| self.infer_pubkey(key, kctx))
                {
                    return Some(Node::Pkh(k));
                }
            }
            Solved::WitnessKeyHash(h) if legacy => {
                if let Some(k) = self
                    .pubkey(h.try_into().expect("20 bytes"), false)
                    .and_then(|key| self.infer_pubkey(key, KeyCtx::Segwit))
                {
                    return Some(Node::Wpkh(k));
                }
            }
            Solved::Multisig(k, keys) if ctx != Ctx::Tap => {
                let keys: Option<Vec<Key>> = keys
                    .iter()
                    .map(|key| self.infer_pubkey(key, kctx))
                    .collect();
                if let Some(keys) = keys {
                    return Some(Node::Multi {
                        k,
                        keys,
                        sorted: false,
                    });
                }
            }
            Solved::ScriptHash(h) if top => {
                if let Some(sub) = self
                    .script_by_hash160(h)
                    .and_then(|s| self.infer(s, Ctx::Sh))
                {
                    return Some(Node::Sh(Box::new(sub)));
                }
            }
            Solved::WitnessScriptHash(h) if legacy => {
                if let Some(sub) = self
                    .script_by_sha256(h)
                    .and_then(|s| self.infer(s, Ctx::Wsh))
                {
                    return Some(Node::Wsh(Box::new(sub)));
                }
            }
            Solved::Taproot(output) if top => {
                if let Some(node) = self.infer_tr(output) {
                    return Some(node);
                }
                // else rawtr() with the output key
                if let Some(k) = self.infer_xonly(output) {
                    return Some(Node::RawTr(k));
                }
            }
            _ => {}
        }
        if matches!(ctx, Ctx::Wsh | Ctx::Tap) {
            let (mctx, tap) = match ctx {
                Ctx::Wsh => (MiniscriptContext::P2wsh, false),
                _ => (MiniscriptContext::Tapscript, true),
            };
            if let Some(ms) = miniscript::decode(script, mctx, &Parser { p: self, tap })
                && ms.is_sane()
            {
                return Some(Node::Miniscript(Box::new(ms)));
            }
        }
        if !top {
            return None;
        }
        // an address, if the script has one
        let has_address = match script {
            [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] => h.len() == 20,
            [0xa9, 0x14, h @ .., 0x87] => h.len() == 20,
            _ => {
                matches!(witness_program(script), Some((v, p)) if v != 0 || matches!(p.len(), 20 | 32))
            }
        };
        if has_address {
            let net = self.network.as_deref().unwrap_or("bitcoin");
            if let Ok(a) = guess_out(script, None).address(&[net]) {
                return Some(Node::Addr(a, script.to_vec()));
            }
        }
        Some(Node::Raw(script.to_vec()))
    }

    /// `tr()` from a known taproot tree whose every leaf infers.
    fn infer_tr(&self, output: &[u8; 32]) -> Option<Node> {
        let (_, internal, leaves) = self.taproot.iter().find(|(o, _, _)| o == output)?;
        let key = self.infer_xonly(internal)?;
        if leaves.is_empty() {
            return Some(Node::Tr(key, None));
        }
        let nodes: Option<Vec<(u8, Node)>> = leaves
            .iter()
            .map(|(d, s)| Some((*d, self.infer(s, Ctx::Tap)?)))
            .collect();
        let nodes = nodes?;
        let mut it = nodes.iter();
        let tree = build_tree(&mut it, 0)?;
        it.next().is_none().then_some(Node::Tr(key, Some(tree)))
    }
}

impl Descriptor {
    /// The descriptor of an output script (Bitcoin Core's
    /// `InferDescriptor`), using what `provider` knows: `pk()`, `pkh()`,
    /// `wpkh()`, `multi()`, `sh()`, `wsh()`, `tr()` (with `pk()`,
    /// `multi_a()` and miniscript leaves) and, below `wsh()` and in `tr()`
    /// leaves, any sane miniscript (decoded as `Miniscript::from_script`
    /// does). Keys are written in hex, with their origin when the provider
    /// has it.
    ///
    /// What cannot be inferred falls back as in Bitcoin Core: a taproot
    /// output without a known tree is `rawtr()`; a script with an address
    /// (P2PKH, P2SH, segwit) is `addr()`; anything else is `raw()`. Key
    /// hashes need the key (`pkh()`, `wpkh()`, `pk_h()`) and script hashes
    /// the script; hybrid keys are refused, and uncompressed keys outside
    /// legacy scripts.
    ///
    /// A taproot tree is the one given to the provider, in its order
    /// (Bitcoin Core rebuilds it from control blocks).
    pub fn infer(script: &[u8], provider: &InferProvider) -> Descriptor {
        let node = provider
            .infer(script, Ctx::Top)
            .unwrap_or_else(|| Node::Raw(script.to_vec()));
        Descriptor { node }
    }
}
