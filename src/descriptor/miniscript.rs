//! Miniscript (BIP-379): parsing, the type system, resource limits and
//! script output, for `wsh()` and `tr()` leaves.
//!
//! A miniscript is a tree of fragments (`pk_k`, `older`, `and_v`,
//! `thresh`...) and wrappers (`a:`, `s:`, `c:`, `d:`, `v:`, `j:`, `n:`, and
//! the `t:`, `l:`, `u:` sugars). [`Miniscript::parse`] reads one in a
//! [`MiniscriptContext`] and type-checks it: every fragment gets a basic type
//! (`B`, `V`, `K` or `W`) and the properties `z`, `o`, `n`, `d`, `u` (stack
//! behaviour), `e`, `f`, `s`, `m`, `x` (malleability, signatures, the final
//! `VERIFY`) and the timelock properties, following Bitcoin Core's
//! implementation (`src/script/miniscript.{h,cpp}`) rule for rule.
//! [`Miniscript::script`] compiles it, and [`Display`](fmt::Display) writes
//! the canonical form Bitcoin Core writes (`pk()`/`pkh()` for `c:pk_k()`/
//! `c:pk_h()`, `t:`, `l:`, `u:` and `and_n()` sugars).
//!
//! [`Miniscript::satisfy`] builds a witness from the signatures, hash
//! preimages and timelocks a [`Satisfier`] provides, with Bitcoin Core's
//! non-malleable satisfaction algorithm (`Descriptor::finalize_psbt_input`
//! does so from a PSBT).
//!
//! In a descriptor (`wsh(...)`, or a `tr()` leaf), a miniscript must be
//! *sane*, as Bitcoin Core requires ([`Miniscript::is_sane`]): of type `B`,
//! within the context's resource limits, non-malleable, needing a signature,
//! without a mix of height and time timelocks on one spending path, and
//! without a key used twice.
//!
//! # Contexts
//!
//! - [`MiniscriptContext::P2wsh`]: compressed keys, `multi()` (up to 20
//!   keys), scripts up to 3600 bytes (standardness), at most 201 non-push
//!   opcodes plus `CHECKMULTISIG` keys on a satisfying path (consensus), at
//!   most 100 witness elements (standardness). `d:` does not have the `u`
//!   property (`MINIMALIF` is policy only).
//! - [`MiniscriptContext::Tapscript`]: x-only keys (compressed keys are
//!   accepted and serialized x-only), `multi_a()` (up to 999 keys), no
//!   `multi()`, no op limit, scripts bounded so that a spending transaction
//!   stays standard, at most 1000 stack elements during execution
//!   (consensus).

use core::fmt;

use super::{DescriptorError, Error, Key, KeyCtx, err, parse_key, push_int, script_int_len};
use crate::hash::hash160;
use crate::hexstr;
use crate::prelude::*;
use crate::pushbytes::push_bytes;

mod decode;
#[cfg(test)]
mod tests;

pub(super) use decode::{KeyLookup, decode, get_op, minimal_push, script_num};

/// Where a miniscript is used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum MiniscriptContext {
    /// A `wsh()` witness script (segwit v0).
    P2wsh,
    /// A `tr()` script leaf (BIP-342 tapscript).
    Tapscript,
}

impl MiniscriptContext {
    fn is_tap(self) -> bool {
        self == MiniscriptContext::Tapscript
    }

    fn key_ctx(self) -> KeyCtx {
        match self {
            MiniscriptContext::P2wsh => KeyCtx::Segwit,
            MiniscriptContext::Tapscript => KeyCtx::Tap,
        }
    }

    /// The largest script this context allows (Bitcoin Core's
    /// `MaxScriptSize`): 3600 bytes in P2WSH (standardness); in tapscript,
    /// what leaves room for a maximal witness and a small transaction within
    /// the standard transaction weight.
    fn max_script_size(self) -> usize {
        match self {
            MiniscriptContext::P2wsh => MAX_STANDARD_P2WSH_SCRIPT_SIZE,
            MiniscriptContext::Tapscript => MAX_TAPSCRIPT_SCRIPT_SIZE,
        }
    }
}

const MAX_STANDARD_P2WSH_SCRIPT_SIZE: usize = 3600;
const MAX_OPS_PER_SCRIPT: u32 = 201;
const MAX_STANDARD_P2WSH_STACK_ITEMS: u32 = 100;
const MAX_STACK_SIZE: u32 = 1000;
const MAX_PUBKEYS_PER_MULTISIG: usize = 20;
const MAX_PUBKEYS_PER_MULTI_A: usize = 999;

/// Bitcoin Core's `MaxScriptSize(TAPSCRIPT)`: `MAX_STANDARD_TX_WEIGHT`
/// (400000) minus the weight of a one-input one-output transaction body
/// (`(8 + 1 + 41 + 1 + 43) * 4 + 2`) minus the largest tapscript witness
/// (`3 + 66 * 1000 + 3 + 4129`), less the size of its own length prefix.
const MAX_TAPSCRIPT_SCRIPT_SIZE: usize = {
    let leeway = (8 + 1 + 41 + 1 + 43) * 4 + 2;
    let max_sat = 3 + (1 + 65) * 1000 + 3 + (33 + 32 * 128);
    let max = 400_000 - leeway - max_sat;
    max - 5
};

/// `CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG`: a relative timelock in time units.
const SEQUENCE_LOCKTIME_TYPE_FLAG: u32 = 1 << 22;
/// Below this, an absolute timelock is a block height.
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A set of type properties: the basic types `B V K W`, the properties
/// `z o n d u e f s m x`, and the timelock flags `g h i j k` (relative
/// time, relative height, absolute time, absolute height, no mix).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
struct Ty(u32);

const PROPS: &[u8; 19] = b"BVKWzondufesmxghijk";

const fn ty(s: &str) -> Ty {
    let b = s.as_bytes();
    let mut flags = 0;
    let mut i = 0;
    while i < b.len() {
        let mut j = 0;
        while PROPS[j] != b[i] {
            j += 1;
        }
        flags |= 1 << j;
        i += 1;
    }
    Ty(flags)
}

impl Ty {
    /// Whether every property of `o` is in `self`.
    fn has(self, o: Ty) -> bool {
        o.0 & !self.0 == 0
    }
    fn when(self, c: bool) -> Ty {
        if c { self } else { Ty(0) }
    }
}

impl core::ops::BitOr for Ty {
    type Output = Ty;
    fn bitor(self, o: Ty) -> Ty {
        Ty(self.0 | o.0)
    }
}

impl core::ops::BitAnd for Ty {
    type Output = Ty;
    fn bitand(self, o: Ty) -> Ty {
        Ty(self.0 & o.0)
    }
}

/// Bitcoin Core's `SanitizeType`: a type with no basic type is no type.
fn sanitize(t: Ty) -> Ty {
    if (t & ty("BVKW")).0.count_ones() == 1 {
        t
    } else {
        Ty(0)
    }
}

/// Whether combining `x` and `y` on one path mixes timelock kinds.
fn mixes(x: Ty, y: Ty) -> bool {
    (x.has(ty("g")) && y.has(ty("h")))
        || (x.has(ty("h")) && y.has(ty("g")))
        || (x.has(ty("i")) && y.has(ty("j")))
        || (x.has(ty("j")) && y.has(ty("i")))
}

// ---------------------------------------------------------------------------
// Resource counters (Bitcoin Core's MaxInt, Ops, SatInfo, WitnessSize)
// ---------------------------------------------------------------------------

/// The maximum of a set of integers; `None` for the empty set.
type MaxInt = Option<u32>;

fn madd(a: MaxInt, b: MaxInt) -> MaxInt {
    Some(a?.wrapping_add(b?))
}

fn mor(a: MaxInt, b: MaxInt) -> MaxInt {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, None) => a,
        (None, b) => b,
    }
}

#[derive(Clone, Copy, Debug)]
struct Ops {
    /// Non-push opcodes.
    count: u32,
    /// Keys of the `CHECKMULTISIG`s a satisfaction may execute.
    sat: MaxInt,
    /// The same for a dissatisfaction.
    dsat: MaxInt,
}

/// A set of execution traces: the largest net stack decrease, and the
/// largest height above the final stack reached during execution.
#[derive(Clone, Copy, Debug)]
struct Si(Option<(i32, i32)>);

impl Si {
    const NONE: Si = Si(None);
    const EMPTY: Si = Si(Some((0, 0)));
    const PUSH: Si = Si(Some((-1, 0)));
    const HASH: Si = Si(Some((0, 0)));
    const NOP: Si = Si(Some((0, 0)));
    const IF: Si = Si(Some((1, 1)));
    const BINARY: Si = Si(Some((1, 1)));
    const DUP: Si = Si(Some((-1, 0)));
    const EQUALVERIFY: Si = Si(Some((2, 2)));
    const EQUAL: Si = Si(Some((1, 1)));
    const SIZE: Si = Si(Some((-1, 0)));
    const CHECKSIG: Si = Si(Some((1, 1)));
    const ZERONOTEQUAL: Si = Si(Some((0, 0)));
    const VERIFY: Si = Si(Some((1, 1)));

    fn ifdup(nonzero: bool) -> Si {
        Si(Some((if nonzero { -1 } else { 0 }, 0)))
    }

    /// Union of trace sets.
    fn or(self, b: Si) -> Si {
        match (self.0, b.0) {
            (None, _) => b,
            (_, None) => self,
            (Some((an, ae)), Some((bn, be))) => Si(Some((an.max(bn), ae.max(be)))),
        }
    }

    /// Concatenation of trace sets.
    fn then(self, b: Si) -> Si {
        match (self.0, b.0) {
            (Some((an, ae)), Some((bn, be))) => Si(Some((an + bn, be.max(bn + ae)))),
            _ => Si::NONE,
        }
    }
}

// ---------------------------------------------------------------------------
// Nodes
// ---------------------------------------------------------------------------

/// A miniscript fragment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Frag {
    Zero,
    One,
    PkK,
    PkH,
    Older,
    After,
    Sha256,
    Hash256,
    Ripemd160,
    Hash160,
    WrapA,
    WrapS,
    WrapC,
    WrapD,
    WrapV,
    WrapJ,
    WrapN,
    AndV,
    AndB,
    OrB,
    OrC,
    OrD,
    OrI,
    AndOr,
    Thresh,
    Multi,
    MultiA,
}

/// A miniscript node, with the properties of its subtree. Its children are
/// indices into the [`Ms`] arena, before the node itself.
#[derive(Clone)]
pub(super) struct Node {
    pub(super) frag: Frag,
    /// The threshold, or the timelock value.
    pub(super) k: u32,
    pub(super) keys: Vec<Key>,
    /// The hash of a hash fragment.
    pub(super) data: Vec<u8>,
    pub(super) subs: Vec<usize>,
    ctx: MiniscriptContext,
    ty: Ty,
    ops: Ops,
    ss: (Si, Si),
    ws: (MaxInt, MaxInt),
    len: usize,
}

impl Node {
    fn sub_ty(&self, a: &[Node], i: usize) -> Ty {
        self.subs.get(i).map_or(Ty(0), |&s| a[s].ty)
    }

    /// Bitcoin Core's `ComputeType`.
    fn calc_type(&self, a: &[Node]) -> Ty {
        let (x, y, z) = (self.sub_ty(a, 0), self.sub_ty(a, 1), self.sub_ty(a, 2));
        let k = self.k;
        match self.frag {
            Frag::PkK => ty("Konudemsxk"),
            Frag::PkH => ty("Knudemsxk"),
            Frag::Older => {
                ty("g").when(k & SEQUENCE_LOCKTIME_TYPE_FLAG != 0)
                    | ty("h").when(k & SEQUENCE_LOCKTIME_TYPE_FLAG == 0)
                    | ty("Bzfmxk")
            }
            Frag::After => {
                ty("i").when(k >= LOCKTIME_THRESHOLD)
                    | ty("j").when(k < LOCKTIME_THRESHOLD)
                    | ty("Bzfmxk")
            }
            Frag::Sha256 | Frag::Ripemd160 | Frag::Hash256 | Frag::Hash160 => ty("Bonudmk"),
            Frag::One => ty("Bzufmxk"),
            Frag::Zero => ty("Bzudemsxk"),
            Frag::WrapA => {
                ty("W").when(x.has(ty("B"))) | (x & ty("ghijk")) | (x & ty("udfems")) | ty("x")
            }
            Frag::WrapS => ty("W").when(x.has(ty("Bo"))) | (x & ty("ghijk")) | (x & ty("udfemsx")),
            Frag::WrapC => {
                ty("B").when(x.has(ty("K"))) | (x & ty("ghijk")) | (x & ty("ondfem")) | ty("us")
            }
            Frag::WrapD => {
                ty("B").when(x.has(ty("Vz")))
                    | ty("o").when(x.has(ty("z")))
                    | ty("e").when(x.has(ty("f")))
                    | (x & ty("ghijk"))
                    | (x & ty("ms"))
                    | ty("u").when(self.ctx.is_tap())
                    | ty("ndx")
            }
            Frag::WrapV => {
                ty("V").when(x.has(ty("B"))) | (x & ty("ghijk")) | (x & ty("zonms")) | ty("fx")
            }
            Frag::WrapJ => {
                ty("B").when(x.has(ty("Bn")))
                    | ty("e").when(x.has(ty("f")))
                    | (x & ty("ghijk"))
                    | (x & ty("oums"))
                    | ty("ndx")
            }
            Frag::WrapN => (x & ty("ghijk")) | (x & ty("Bzondfems")) | ty("ux"),
            Frag::AndV => {
                (y & ty("KVB")).when(x.has(ty("V")))
                    | (x & ty("n"))
                    | (y & ty("n")).when(x.has(ty("z")))
                    | ((x | y) & ty("o")).when((x | y).has(ty("z")))
                    | (x & y & ty("mz"))
                    | ((x | y) & ty("s"))
                    | ty("f").when(y.has(ty("f")) || x.has(ty("s")))
                    | (y & ty("ux"))
                    | ((x | y) & ty("ghij"))
                    | ty("k").when((x & y).has(ty("k")) && !mixes(x, y))
            }
            Frag::AndB => {
                (x & ty("B")).when(y.has(ty("W")))
                    | ((x | y) & ty("o")).when((x | y).has(ty("z")))
                    | (x & ty("n"))
                    | (y & ty("n")).when(x.has(ty("z")))
                    | (x & y & ty("e")).when((x & y).has(ty("s")))
                    | (x & y & ty("dzm"))
                    | ty("f").when((x & y).has(ty("f")) || x.has(ty("sf")) || y.has(ty("sf")))
                    | ((x | y) & ty("s"))
                    | ty("ux")
                    | ((x | y) & ty("ghij"))
                    | ty("k").when((x & y).has(ty("k")) && !mixes(x, y))
            }
            Frag::OrB => {
                ty("B").when(x.has(ty("Bd")) && y.has(ty("Wd")))
                    | ((x | y) & ty("o")).when((x | y).has(ty("z")))
                    | (x & y & ty("m")).when((x | y).has(ty("s")) && (x & y).has(ty("e")))
                    | (x & y & ty("zse"))
                    | ty("dux")
                    | ((x | y) & ty("ghij"))
                    | (x & y & ty("k"))
            }
            Frag::OrD => {
                (y & ty("B")).when(x.has(ty("Bdu")))
                    | (x & ty("o")).when(y.has(ty("z")))
                    | (x & y & ty("m")).when(x.has(ty("e")) && (x | y).has(ty("s")))
                    | (x & y & ty("zs"))
                    | (y & ty("ufde"))
                    | ty("x")
                    | ((x | y) & ty("ghij"))
                    | (x & y & ty("k"))
            }
            Frag::OrC => {
                (y & ty("V")).when(x.has(ty("Bdu")))
                    | (x & ty("o")).when(y.has(ty("z")))
                    | (x & y & ty("m")).when(x.has(ty("e")) && (x | y).has(ty("s")))
                    | (x & y & ty("zs"))
                    | ty("fx")
                    | ((x | y) & ty("ghij"))
                    | (x & y & ty("k"))
            }
            Frag::OrI => {
                (x & y & ty("VBKufs"))
                    | ty("o").when((x & y).has(ty("z")))
                    | ((x | y) & ty("e")).when((x | y).has(ty("f")))
                    | (x & y & ty("m")).when((x | y).has(ty("s")))
                    | ((x | y) & ty("d"))
                    | ty("x")
                    | ((x | y) & ty("ghij"))
                    | (x & y & ty("k"))
            }
            Frag::AndOr => {
                (y & z & ty("BKV")).when(x.has(ty("Bdu")))
                    | (x & y & z & ty("z"))
                    | ((x | (y & z)) & ty("o")).when((x | (y & z)).has(ty("z")))
                    | (y & z & ty("u"))
                    | (z & ty("f")).when(x.has(ty("s")) || y.has(ty("f")))
                    | (z & ty("d"))
                    | (z & ty("e")).when(x.has(ty("s")) || y.has(ty("f")))
                    | (x & y & z & ty("m")).when(x.has(ty("e")) && (x | y | z).has(ty("s")))
                    | (z & (x | y) & ty("s"))
                    | ty("x")
                    | ((x | y | z) & ty("ghij"))
                    | ty("k").when((x & y & z).has(ty("k")) && !mixes(x, y))
            }
            Frag::Multi => ty("Bnudemsk"),
            Frag::MultiA => ty("Budemsk"),
            Frag::Thresh => {
                let n_subs = self.subs.len() as u32;
                let mut all_e = true;
                let mut all_m = true;
                let mut args = 0u32;
                let mut num_s = 0u32;
                let mut acc_tl = ty("k");
                for (i, sub) in self.subs.iter().map(|&s| &a[s]).enumerate() {
                    let t = sub.ty;
                    if !t.has(if i > 0 { ty("Wdu") } else { ty("Bdu") }) {
                        return Ty(0);
                    }
                    all_e &= t.has(ty("e"));
                    all_m &= t.has(ty("m"));
                    if t.has(ty("s")) {
                        num_s += 1;
                    }
                    args += if t.has(ty("z")) {
                        0
                    } else if t.has(ty("o")) {
                        1
                    } else {
                        2
                    };
                    acc_tl = ((acc_tl | t) & ty("ghij"))
                        | ty("k").when((acc_tl & t).has(ty("k")) && (k <= 1 || !mixes(acc_tl, t)));
                }
                ty("Bdu")
                    | ty("z").when(args == 0)
                    | ty("o").when(args == 1)
                    | ty("e").when(all_e && num_s == n_subs)
                    | ty("m").when(all_e && all_m && num_s >= n_subs.saturating_sub(k))
                    | ty("s").when(num_s >= (n_subs + 1).saturating_sub(k))
                    | acc_tl
            }
        }
    }

    /// Bitcoin Core's `ComputeScriptLen`.
    fn calc_len(&self, a: &[Node]) -> usize {
        let subsize: usize = self.subs.iter().map(|&s| a[s].len).sum();
        let n_keys = self.keys.len();
        match self.frag {
            Frag::Zero | Frag::One => 1,
            Frag::PkK => {
                if self.ctx.is_tap() {
                    33
                } else {
                    34
                }
            }
            Frag::PkH => 3 + 21,
            Frag::Older | Frag::After => 1 + script_int_len(self.k),
            Frag::Hash256 | Frag::Sha256 => 4 + 2 + 33,
            Frag::Hash160 | Frag::Ripemd160 => 4 + 2 + 21,
            Frag::Multi => 1 + script_int_len(n_keys as u32) + script_int_len(self.k) + 34 * n_keys,
            Frag::MultiA => (1 + 32 + 1) * n_keys + script_int_len(self.k) + 1,
            Frag::AndV => subsize,
            Frag::WrapV => subsize + usize::from(self.sub_ty(a, 0).has(ty("x"))),
            Frag::WrapS | Frag::WrapC | Frag::WrapN | Frag::AndB | Frag::OrB => subsize + 1,
            Frag::WrapA | Frag::OrC => subsize + 2,
            Frag::WrapD | Frag::OrD | Frag::OrI | Frag::AndOr => subsize + 3,
            Frag::WrapJ => subsize + 4,
            Frag::Thresh => subsize + self.subs.len() + script_int_len(self.k),
        }
    }

    /// Bitcoin Core's `CalcOps`.
    fn calc_ops(&self, a: &[Node]) -> Ops {
        let s = |i: usize| a[self.subs[i]].ops;
        let o = |count, sat, dsat| Ops { count, sat, dsat };
        match self.frag {
            Frag::One => o(0, Some(0), None),
            Frag::Zero => o(0, None, Some(0)),
            Frag::PkK => o(0, Some(0), Some(0)),
            Frag::PkH => o(3, Some(0), Some(0)),
            Frag::Older | Frag::After => o(1, Some(0), None),
            Frag::Sha256 | Frag::Ripemd160 | Frag::Hash256 | Frag::Hash160 => o(4, Some(0), None),
            Frag::AndV => o(s(0).count + s(1).count, madd(s(0).sat, s(1).sat), None),
            Frag::AndB => o(
                1 + s(0).count + s(1).count,
                madd(s(0).sat, s(1).sat),
                madd(s(0).dsat, s(1).dsat),
            ),
            Frag::OrB => o(
                1 + s(0).count + s(1).count,
                mor(madd(s(0).sat, s(1).dsat), madd(s(1).sat, s(0).dsat)),
                madd(s(0).dsat, s(1).dsat),
            ),
            Frag::OrD => o(
                3 + s(0).count + s(1).count,
                mor(s(0).sat, madd(s(1).sat, s(0).dsat)),
                madd(s(0).dsat, s(1).dsat),
            ),
            Frag::OrC => o(
                2 + s(0).count + s(1).count,
                mor(s(0).sat, madd(s(1).sat, s(0).dsat)),
                None,
            ),
            Frag::OrI => o(
                3 + s(0).count + s(1).count,
                mor(s(0).sat, s(1).sat),
                mor(s(0).dsat, s(1).dsat),
            ),
            Frag::AndOr => o(
                3 + s(0).count + s(1).count + s(2).count,
                mor(madd(s(1).sat, s(0).sat), madd(s(0).dsat, s(2).sat)),
                madd(s(0).dsat, s(2).dsat),
            ),
            Frag::Multi => {
                let n = self.keys.len() as u32;
                o(1, Some(n), Some(n))
            }
            Frag::MultiA => o(self.keys.len() as u32 + 1, Some(0), Some(0)),
            Frag::WrapS | Frag::WrapC | Frag::WrapN => o(1 + s(0).count, s(0).sat, s(0).dsat),
            Frag::WrapA => o(2 + s(0).count, s(0).sat, s(0).dsat),
            Frag::WrapD => o(3 + s(0).count, s(0).sat, Some(0)),
            Frag::WrapJ => o(4 + s(0).count, s(0).sat, Some(0)),
            Frag::WrapV => o(
                s(0).count + u32::from(self.sub_ty(a, 0).has(ty("x"))),
                s(0).sat,
                None,
            ),
            Frag::Thresh => {
                let mut count = 0u32;
                let mut sats: Vec<MaxInt> = vec![Some(0)];
                for sub in self.subs.iter().map(|&s| &a[s]) {
                    count += sub.ops.count + 1;
                    let mut next = Vec::with_capacity(sats.len() + 1);
                    next.push(madd(sats[0], sub.ops.dsat));
                    for j in 1..sats.len() {
                        next.push(mor(
                            madd(sats[j], sub.ops.dsat),
                            madd(sats[j - 1], sub.ops.sat),
                        ));
                    }
                    next.push(madd(sats[sats.len() - 1], sub.ops.sat));
                    sats = next;
                }
                let k = (self.k as usize).min(sats.len() - 1);
                o(count, sats[k], sats[0])
            }
        }
    }

    /// Bitcoin Core's `CalcStackSize`: (satisfaction, dissatisfaction).
    fn calc_stack(&self, a: &[Node]) -> (Si, Si) {
        let s = |i: usize| a[self.subs[i]].ss;
        match self.frag {
            Frag::Zero => (Si::NONE, Si::PUSH),
            Frag::One => (Si::PUSH, Si::NONE),
            Frag::Older | Frag::After => (Si::PUSH.then(Si::NOP), Si::NONE),
            Frag::PkK => (Si::PUSH, Si::PUSH),
            Frag::PkH => {
                let v = Si::DUP.then(Si::HASH).then(Si::PUSH).then(Si::EQUALVERIFY);
                (v, v)
            }
            Frag::Sha256 | Frag::Ripemd160 | Frag::Hash256 | Frag::Hash160 => (
                Si::SIZE
                    .then(Si::PUSH)
                    .then(Si::EQUALVERIFY)
                    .then(Si::HASH)
                    .then(Si::PUSH)
                    .then(Si::EQUAL),
                Si::NONE,
            ),
            Frag::AndOr => {
                let (x, y, z) = (s(0), s(1), s(2));
                (
                    x.0.then(Si::IF).then(y.0).or(x.1.then(Si::IF).then(z.0)),
                    x.1.then(Si::IF).then(z.1),
                )
            }
            Frag::AndV => (s(0).0.then(s(1).0), Si::NONE),
            Frag::AndB => (
                s(0).0.then(s(1).0).then(Si::BINARY),
                s(0).1.then(s(1).1).then(Si::BINARY),
            ),
            Frag::OrB => {
                let (x, y) = (s(0), s(1));
                (
                    x.0.then(y.1).or(x.1.then(y.0)).then(Si::BINARY),
                    x.1.then(y.1).then(Si::BINARY),
                )
            }
            Frag::OrC => {
                let (x, y) = (s(0), s(1));
                (x.0.then(Si::IF).or(x.1.then(Si::IF).then(y.0)), Si::NONE)
            }
            Frag::OrD => {
                let (x, y) = (s(0), s(1));
                (
                    x.0.then(Si::ifdup(true)).then(Si::IF).or(x
                        .1
                        .then(Si::ifdup(false))
                        .then(Si::IF)
                        .then(y.0)),
                    x.1.then(Si::ifdup(false)).then(Si::IF).then(y.1),
                )
            }
            Frag::OrI => {
                let (x, y) = (s(0), s(1));
                (Si::IF.then(x.0.or(y.0)), Si::IF.then(x.1.or(y.1)))
            }
            Frag::Multi => {
                let k = self.k as i32;
                let v = Si(Some((k, k + self.keys.len() as i32 + 2)));
                (v, v)
            }
            Frag::MultiA => {
                let n = self.keys.len() as i32;
                let v = Si(Some((n - 1, n)));
                (v, v)
            }
            Frag::WrapA | Frag::WrapN | Frag::WrapS => s(0),
            Frag::WrapC => (s(0).0.then(Si::CHECKSIG), s(0).1.then(Si::CHECKSIG)),
            Frag::WrapD => (Si::DUP.then(Si::IF).then(s(0).0), Si::DUP.then(Si::IF)),
            Frag::WrapV => (s(0).0.then(Si::VERIFY), Si::NONE),
            Frag::WrapJ => (
                Si::SIZE.then(Si::ZERONOTEQUAL).then(Si::IF).then(s(0).0),
                Si::SIZE.then(Si::ZERONOTEQUAL).then(Si::IF),
            ),
            Frag::Thresh => {
                let mut sats = vec![Si::EMPTY];
                for (i, sub) in self.subs.iter().map(|&s| &a[s]).enumerate() {
                    let add = if i > 0 { Si::BINARY } else { Si::EMPTY };
                    let mut next = Vec::with_capacity(sats.len() + 1);
                    next.push(sats[0].then(sub.ss.1).then(add));
                    for j in 1..sats.len() {
                        next.push(
                            sats[j]
                                .then(sub.ss.1)
                                .or(sats[j - 1].then(sub.ss.0))
                                .then(add),
                        );
                    }
                    next.push(sats[sats.len() - 1].then(sub.ss.0).then(add));
                    sats = next;
                }
                let k = (self.k as usize).min(sats.len() - 1);
                (
                    sats[k].then(Si::PUSH).then(Si::EQUAL),
                    sats[0].then(Si::PUSH).then(Si::EQUAL),
                )
            }
        }
    }

    /// Bitcoin Core's `CalcWitnessSize`: (satisfaction, dissatisfaction).
    fn calc_witness(&self, a: &[Node]) -> (MaxInt, MaxInt) {
        let tap = self.ctx.is_tap();
        let sig: u32 = if tap { 1 + 65 } else { 1 + 72 };
        let pk: u32 = if tap { 1 + 32 } else { 1 + 33 };
        let s = |i: usize| a[self.subs[i]].ws;
        match self.frag {
            Frag::Zero => (None, Some(0)),
            Frag::One | Frag::Older | Frag::After => (Some(0), None),
            Frag::PkK => (Some(sig), Some(1)),
            Frag::PkH => (Some(sig + pk), Some(1 + pk)),
            Frag::Sha256 | Frag::Ripemd160 | Frag::Hash256 | Frag::Hash160 => (Some(1 + 32), None),
            Frag::AndOr => (
                mor(madd(s(0).0, s(1).0), madd(s(0).1, s(2).0)),
                madd(s(0).1, s(2).1),
            ),
            Frag::AndV => (madd(s(0).0, s(1).0), None),
            Frag::AndB => (madd(s(0).0, s(1).0), madd(s(0).1, s(1).1)),
            Frag::OrB => (
                mor(madd(s(0).1, s(1).0), madd(s(0).0, s(1).1)),
                madd(s(0).1, s(1).1),
            ),
            Frag::OrC => (mor(s(0).0, madd(s(0).1, s(1).0)), None),
            Frag::OrD => (mor(s(0).0, madd(s(0).1, s(1).0)), madd(s(0).1, s(1).1)),
            Frag::OrI => (
                mor(madd(s(0).0, Some(2)), madd(s(1).0, Some(1))),
                mor(madd(s(0).1, Some(2)), madd(s(1).1, Some(1))),
            ),
            Frag::Multi => (Some(self.k * sig + 1), Some(self.k + 1)),
            Frag::MultiA => {
                let n = self.keys.len() as u32;
                (Some(self.k * sig + n - self.k), Some(n))
            }
            Frag::WrapA | Frag::WrapN | Frag::WrapS | Frag::WrapC => s(0),
            Frag::WrapD => (madd(Some(2), s(0).0), Some(1)),
            Frag::WrapV => (s(0).0, None),
            Frag::WrapJ => (s(0).0, Some(1)),
            Frag::Thresh => {
                let mut sats: Vec<MaxInt> = vec![Some(0)];
                for sub in self.subs.iter().map(|&s| &a[s]) {
                    let mut next = Vec::with_capacity(sats.len() + 1);
                    next.push(madd(sats[0], sub.ws.1));
                    for j in 1..sats.len() {
                        next.push(mor(madd(sats[j], sub.ws.1), madd(sats[j - 1], sub.ws.0)));
                    }
                    next.push(madd(sats[sats.len() - 1], sub.ws.0));
                    sats = next;
                }
                let k = (self.k as usize).min(sats.len() - 1);
                (sats[k], sats[0])
            }
        }
    }
}

/// A miniscript tree, as an arena of nodes in which every node follows its
/// children (so the root is the last one). Walks over it use explicit
/// stacks, so no nesting depth can overflow the call stack.
#[derive(Clone)]
pub(super) struct Ms {
    pub(super) nodes: Vec<Node>,
}

/// One step of writing a miniscript's text.
enum W<'a> {
    Node(usize, bool),
    Str(&'static str),
    Key(&'a Key),
    Num(u32),
    Hex(&'a [u8]),
}

/// One step of writing a miniscript's script.
enum S<'a> {
    Node(usize, bool),
    Op(u8),
    Ops(&'static [u8]),
    Key(&'a Key),
    KeyHash(&'a Key),
    Int(u32),
    Data(&'a [u8]),
}

impl Ms {
    /// Adds a node built from children already in the arena, returning its
    /// index.
    fn push(
        &mut self,
        ctx: MiniscriptContext,
        frag: Frag,
        subs: Vec<usize>,
        keys: Vec<Key>,
        data: Vec<u8>,
        k: u32,
    ) -> usize {
        let mut n = Node {
            frag,
            k,
            keys,
            data,
            subs,
            ctx,
            ty: Ty(0),
            ops: Ops {
                count: 0,
                sat: None,
                dsat: None,
            },
            ss: (Si::NONE, Si::NONE),
            ws: (None, None),
            len: 0,
        };
        let a = &self.nodes;
        n.ty = sanitize(n.calc_type(a));
        n.ops = n.calc_ops(a);
        n.ss = n.calc_stack(a);
        n.ws = n.calc_witness(a);
        n.len = n.calc_len(a);
        self.nodes.push(n);
        self.nodes.len() - 1
    }

    fn leaf(&mut self, ctx: MiniscriptContext, frag: Frag) -> usize {
        self.push(ctx, frag, Vec::new(), Vec::new(), Vec::new(), 0)
    }

    pub(super) fn root(&self) -> &Node {
        self.nodes.last().expect("a miniscript has a root")
    }

    fn ctx(&self) -> MiniscriptContext {
        self.root().ctx
    }

    // --- queries (Bitcoin Core's names in comments) ---

    /// `IsValid`: it has a type, and fits the context's script size.
    pub(super) fn is_valid(&self) -> bool {
        let r = self.root();
        r.ty != Ty(0) && r.len <= r.ctx.max_script_size()
    }

    /// `IsValidTopLevel`.
    pub(super) fn is_valid_top_level(&self) -> bool {
        self.is_valid() && self.root().ty.has(ty("B"))
    }

    /// `GetOps`.
    pub(super) fn ops(&self) -> Option<u32> {
        let r = self.root();
        Some(r.ops.count + r.ops.sat?)
    }

    fn is_bkw(&self) -> bool {
        (self.root().ty & ty("BKW")).0 != 0
    }

    /// `GetStackSize`.
    pub(super) fn stack_size(&self) -> Option<u32> {
        let (net, _) = self.root().ss.0.0?;
        Some((net + i32::from(self.is_bkw())) as u32)
    }

    /// `GetExecStackSize`.
    pub(super) fn exec_stack_size(&self) -> Option<u32> {
        let (_, exec) = self.root().ss.0.0?;
        Some((exec + i32::from(self.is_bkw())) as u32)
    }

    /// `CheckOpsLimit`.
    fn check_ops_limit(&self) -> bool {
        self.ctx().is_tap() || self.ops().is_none_or(|o| o <= MAX_OPS_PER_SCRIPT)
    }

    /// `CheckStackSize`.
    fn check_stack_size(&self) -> bool {
        if self.ctx().is_tap() {
            self.exec_stack_size().is_none_or(|s| s <= MAX_STACK_SIZE)
        } else {
            self.stack_size()
                .is_none_or(|s| s <= MAX_STANDARD_P2WSH_STACK_ITEMS)
        }
    }

    /// Whether two keys of the tree are the same key, compared as Bitcoin
    /// Core does: by their first public key (first multipath branch, index
    /// 0), or by their text when it cannot be derived.
    pub(super) fn has_duplicate_keys(&self) -> bool {
        let mut keys: Vec<(bool, Vec<u8>)> = Vec::new();
        for k in self.nodes.iter().flat_map(|n| &n.keys) {
            keys.push(match k.public_key(0, 0) {
                Ok(pk) => (true, pk.serialize_compressed().to_vec()),
                Err(_) => {
                    let mut s = String::new();
                    k.write(&mut s, true);
                    (false, s.into_bytes())
                }
            });
        }
        keys.sort();
        keys.windows(2).any(|w| w[0] == w[1])
    }

    /// `IsSane`, and satisfiable (as descriptors also require).
    pub(super) fn is_sane(&self) -> bool {
        self.is_valid_top_level()
            && self.check_ops_limit()
            && self.check_stack_size()
            && self.root().ty.has(ty("mks"))
            && !self.has_duplicate_keys()
            && self.stack_size().is_some()
    }

    // --- walks ---

    /// Calls `f` with every key (`musig()` participants included).
    pub(super) fn for_each_key<'a>(&'a self, f: &mut impl FnMut(&'a Key)) {
        for k in self.nodes.iter().flat_map(|n| &n.keys) {
            k.visit(f);
        }
    }

    pub(super) fn map_keys(
        &self,
        f: &mut impl FnMut(&Key) -> Result<Key, Error>,
    ) -> Result<Ms, Error> {
        let mut nodes = self.nodes.clone();
        for n in &mut nodes {
            for k in &mut n.keys {
                *k = f(k)?;
            }
        }
        Ok(Ms { nodes })
    }

    /// Writes the canonical form (as Bitcoin Core's `ToString`).
    pub(super) fn write(&self, out: &mut String, public: bool) {
        let a = &self.nodes;
        let mut stack = vec![W::Node(a.len() - 1, false)];
        let mut items = Vec::new();
        while let Some(w) = stack.pop() {
            let (i, wrapped) = match w {
                W::Node(i, wrapped) => (i, wrapped),
                W::Str(s) => {
                    out.push_str(s);
                    continue;
                }
                W::Key(k) => {
                    k.write(out, public);
                    continue;
                }
                W::Num(n) => {
                    let _ = fmt::Write::write_fmt(out, format_args!("{n}"));
                    continue;
                }
                W::Hex(h) => {
                    out.push_str(&hexstr::encode(h));
                    continue;
                }
            };
            let n = &a[i];
            items.clear();
            Self::text_items(a, n, wrapped, &mut items);
            stack.extend(items.drain(..).rev());
        }
    }

    /// The text of node `n` (whose parent is a wrapper if `wrapped`), its
    /// children left as nodes to expand.
    fn text_items<'a>(a: &'a [Node], n: &'a Node, wrapped: bool, items: &mut Vec<W<'a>>) {
        let sub = |i: usize| n.subs[i];
        let is = |i: usize, f: Frag| n.subs.get(i).is_some_and(|&s| a[s].frag == f);
        let wrapper = |items: &mut Vec<W<'a>>, c: &'static str, i: usize| {
            items.push(W::Str(c));
            items.push(W::Node(sub(i), true));
        };
        match n.frag {
            Frag::WrapA => return wrapper(items, "a", 0),
            Frag::WrapS => return wrapper(items, "s", 0),
            Frag::WrapC => {
                let inner = &a[sub(0)];
                if !matches!(inner.frag, Frag::PkK | Frag::PkH) {
                    return wrapper(items, "c", 0);
                }
            }
            Frag::WrapD => return wrapper(items, "d", 0),
            Frag::WrapV => return wrapper(items, "v", 0),
            Frag::WrapJ => return wrapper(items, "j", 0),
            Frag::WrapN => return wrapper(items, "n", 0),
            Frag::AndV if is(1, Frag::One) => return wrapper(items, "t", 0),
            Frag::OrI if is(0, Frag::Zero) => return wrapper(items, "l", 1),
            Frag::OrI if is(1, Frag::Zero) => return wrapper(items, "u", 0),
            _ => {}
        }
        if wrapped {
            items.push(W::Str(":"));
        }
        let call = |items: &mut Vec<W<'a>>, name: &'static str, count: usize| {
            items.push(W::Str(name));
            for i in 0..count {
                if i > 0 {
                    items.push(W::Str(","));
                }
                items.push(W::Node(sub(i), false));
            }
            items.push(W::Str(")"));
        };
        let key_call = |items: &mut Vec<W<'a>>, name: &'static str, k: &'a Key| {
            items.push(W::Str(name));
            items.push(W::Key(k));
            items.push(W::Str(")"));
        };
        match n.frag {
            // pk() and pkh() for c:pk_k() and c:pk_h()
            Frag::WrapC => {
                let inner = &a[sub(0)];
                let name = if inner.frag == Frag::PkK {
                    "pk("
                } else {
                    "pkh("
                };
                key_call(items, name, &inner.keys[0]);
            }
            Frag::PkK => key_call(items, "pk_k(", &n.keys[0]),
            Frag::PkH => key_call(items, "pk_h(", &n.keys[0]),
            Frag::After | Frag::Older => {
                items.push(W::Str(if n.frag == Frag::After {
                    "after("
                } else {
                    "older("
                }));
                items.push(W::Num(n.k));
                items.push(W::Str(")"));
            }
            Frag::Sha256 | Frag::Hash256 | Frag::Ripemd160 | Frag::Hash160 => {
                items.push(W::Str(match n.frag {
                    Frag::Sha256 => "sha256(",
                    Frag::Hash256 => "hash256(",
                    Frag::Ripemd160 => "ripemd160(",
                    _ => "hash160(",
                }));
                items.push(W::Hex(&n.data));
                items.push(W::Str(")"));
            }
            Frag::One => items.push(W::Str("1")),
            Frag::Zero => items.push(W::Str("0")),
            Frag::AndV => call(items, "and_v(", 2),
            Frag::AndB => call(items, "and_b(", 2),
            Frag::OrB => call(items, "or_b(", 2),
            Frag::OrD => call(items, "or_d(", 2),
            Frag::OrC => call(items, "or_c(", 2),
            Frag::OrI => call(items, "or_i(", 2),
            // and_n(X,Y) for andor(X,Y,0)
            Frag::AndOr if is(2, Frag::Zero) => call(items, "and_n(", 2),
            Frag::AndOr => call(items, "andor(", 3),
            Frag::Multi | Frag::MultiA => {
                items.push(W::Str(if n.frag == Frag::Multi {
                    "multi("
                } else {
                    "multi_a("
                }));
                items.push(W::Num(n.k));
                for k in &n.keys {
                    items.push(W::Str(","));
                    items.push(W::Key(k));
                }
                items.push(W::Str(")"));
            }
            Frag::Thresh => {
                items.push(W::Str("thresh("));
                items.push(W::Num(n.k));
                for &s in &n.subs {
                    items.push(W::Str(","));
                    items.push(W::Node(s, false));
                }
                items.push(W::Str(")"));
            }
            _ => unreachable!("wrappers are written above"),
        }
    }

    /// The script for multipath `branch` and wildcard `index` (as Bitcoin
    /// Core's `ToScript`).
    pub(super) fn script(&self, branch: usize, index: u32) -> Result<Vec<u8>, Error> {
        let a = &self.nodes;
        let mut out = Vec::with_capacity(self.root().len);
        let mut stack = vec![S::Node(a.len() - 1, false)];
        let mut items = Vec::new();
        while let Some(s) = stack.pop() {
            match s {
                S::Node(i, verify) => {
                    items.clear();
                    Self::script_items(a, &a[i], verify, &mut items);
                    stack.extend(items.drain(..).rev());
                }
                S::Op(op) => out.push(op),
                S::Ops(ops) => out.extend_from_slice(ops),
                S::Key(k) => out.extend_from_slice(&push_bytes(&k.script_bytes(branch, index)?)),
                S::KeyHash(k) => {
                    out.push(0x14);
                    out.extend_from_slice(&hash160(&k.script_bytes(branch, index)?));
                }
                S::Int(n) => push_int(&mut out, n),
                S::Data(d) => out.extend_from_slice(&push_bytes(d)),
            }
        }
        Ok(out)
    }

    /// The script of node `n`, followed by an `OP_VERIFY` if `verify` (which
    /// its last opcode may absorb), its children left as nodes to expand.
    fn script_items<'a>(a: &'a [Node], n: &'a Node, verify: bool, items: &mut Vec<S<'a>>) {
        let sub = |i: usize, v: bool| S::Node(n.subs[i], v);
        let vop = |plain: u8, verified: u8| S::Op(if verify { verified } else { plain });
        match n.frag {
            Frag::PkK => items.push(S::Key(&n.keys[0])),
            Frag::PkH => {
                // OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY
                items.extend([S::Ops(&[0x76, 0xa9]), S::KeyHash(&n.keys[0]), S::Op(0x88)]);
            }
            Frag::Older => items.extend([S::Int(n.k), S::Op(0xb2)]),
            Frag::After => items.extend([S::Int(n.k), S::Op(0xb1)]),
            Frag::Sha256 | Frag::Ripemd160 | Frag::Hash256 | Frag::Hash160 => {
                // OP_SIZE <32> OP_EQUALVERIFY <hash op> <hash> OP_EQUAL(VERIFY)
                let op = match n.frag {
                    Frag::Sha256 => 0xa8,
                    Frag::Ripemd160 => 0xa6,
                    Frag::Hash256 => 0xaa,
                    _ => 0xa9,
                };
                items.extend([
                    S::Ops(&[0x82, 0x01, 0x20, 0x88]),
                    S::Op(op),
                    S::Data(&n.data),
                    vop(0x87, 0x88),
                ]);
            }
            // OP_TOALTSTACK X OP_FROMALTSTACK
            Frag::WrapA => items.extend([S::Op(0x6b), sub(0, false), S::Op(0x6c)]),
            // OP_SWAP X
            Frag::WrapS => items.extend([S::Op(0x7c), sub(0, verify)]),
            // X OP_CHECKSIG(VERIFY)
            Frag::WrapC => items.extend([sub(0, false), vop(0xac, 0xad)]),
            // OP_DUP OP_IF X OP_ENDIF
            Frag::WrapD => items.extend([S::Ops(&[0x76, 0x63]), sub(0, false), S::Op(0x68)]),
            Frag::WrapV => {
                items.push(sub(0, true));
                if n.sub_ty(a, 0).has(ty("x")) {
                    items.push(S::Op(0x69)); // OP_VERIFY
                }
            }
            // OP_SIZE OP_0NOTEQUAL OP_IF X OP_ENDIF
            Frag::WrapJ => items.extend([S::Ops(&[0x82, 0x92, 0x63]), sub(0, false), S::Op(0x68)]),
            // X OP_0NOTEQUAL
            Frag::WrapN => items.extend([sub(0, false), S::Op(0x92)]),
            Frag::One => items.push(S::Op(0x51)),
            Frag::Zero => items.push(S::Op(0x00)),
            Frag::AndV => items.extend([sub(0, false), sub(1, verify)]),
            // X Y OP_BOOLAND / OP_BOOLOR
            Frag::AndB => items.extend([sub(0, false), sub(1, false), S::Op(0x9a)]),
            Frag::OrB => items.extend([sub(0, false), sub(1, false), S::Op(0x9b)]),
            // X OP_IFDUP OP_NOTIF Y OP_ENDIF
            Frag::OrD => items.extend([
                sub(0, false),
                S::Ops(&[0x73, 0x64]),
                sub(1, false),
                S::Op(0x68),
            ]),
            // X OP_NOTIF Y OP_ENDIF
            Frag::OrC => items.extend([sub(0, false), S::Op(0x64), sub(1, false), S::Op(0x68)]),
            // OP_IF X OP_ELSE Y OP_ENDIF
            Frag::OrI => items.extend([
                S::Op(0x63),
                sub(0, false),
                S::Op(0x67),
                sub(1, false),
                S::Op(0x68),
            ]),
            // X OP_NOTIF Z OP_ELSE Y OP_ENDIF
            Frag::AndOr => items.extend([
                sub(0, false),
                S::Op(0x64),
                sub(2, false),
                S::Op(0x67),
                sub(1, false),
                S::Op(0x68),
            ]),
            Frag::Multi => {
                items.push(S::Int(n.k));
                items.extend(n.keys.iter().map(S::Key));
                items.push(S::Int(n.keys.len() as u32));
                items.push(vop(0xae, 0xaf)); // OP_CHECKMULTISIG(VERIFY)
            }
            Frag::MultiA => {
                for (i, k) in n.keys.iter().enumerate() {
                    items.push(S::Key(k));
                    // OP_CHECKSIG, then OP_CHECKSIGADD
                    items.push(S::Op(if i == 0 { 0xac } else { 0xba }));
                }
                items.push(S::Int(n.k));
                items.push(vop(0x9c, 0x9d)); // OP_NUMEQUAL(VERIFY)
            }
            Frag::Thresh => {
                for i in 0..n.subs.len() {
                    items.push(sub(i, false));
                    if i > 0 {
                        items.push(S::Op(0x93)); // OP_ADD
                    }
                }
                items.push(S::Int(n.k));
                items.push(vop(0x87, 0x88)); // OP_EQUAL(VERIFY)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Satisfaction
// ---------------------------------------------------------------------------

/// The hash function of a hash fragment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum HashKind {
    /// `sha256(h)`: SHA-256.
    Sha256,
    /// `hash256(h)`: double SHA-256.
    Hash256,
    /// `ripemd160(h)`: RIPEMD-160.
    Ripemd160,
    /// `hash160(h)`: RIPEMD-160 of SHA-256.
    Hash160,
}

/// What a satisfier knows when building a witness: signatures, hash
/// preimages, and the timelocks the spending transaction meets.
pub trait Satisfier {
    /// A signature by `key` (the key as the script has it: 33 bytes
    /// compressed in P2WSH, 32 bytes x-only in tapscript), sighash byte
    /// included, if available.
    fn signature(&self, key: &[u8]) -> Option<Vec<u8>>;

    /// The 32-byte preimage of `hash` under `kind`, if known. None by
    /// default.
    fn preimage(&self, _kind: HashKind, _hash: &[u8]) -> Option<[u8; 32]> {
        None
    }

    /// Whether the spending input's sequence meets `older(n)` (BIP-68 and
    /// BIP-112). False by default.
    fn check_older(&self, _n: u32) -> bool {
        false
    }

    /// Whether the spending transaction's locktime meets `after(n)`
    /// (BIP-65). False by default.
    fn check_after(&self, _n: u32) -> bool {
        false
    }
}

/// A (dis)satisfaction witness under construction (Bitcoin Core's
/// `InputStack`, without the size-estimation `MAYBE`).
#[derive(Clone, Debug)]
struct Wit {
    available: bool,
    has_sig: bool,
    malleable: bool,
    non_canon: bool,
    /// Serialized size, each element with a one-byte length.
    size: usize,
    stack: Vec<Vec<u8>>,
}

impl Wit {
    const EMPTY: Wit = Wit {
        available: true,
        has_sig: false,
        malleable: false,
        non_canon: false,
        size: 0,
        stack: Vec::new(),
    };
    const INVALID: Wit = Wit {
        available: false,
        has_sig: false,
        malleable: false,
        non_canon: false,
        size: usize::MAX,
        stack: Vec::new(),
    };

    fn one(item: Vec<u8>) -> Wit {
        Wit {
            size: item.len() + 1,
            stack: vec![item],
            ..Wit::EMPTY
        }
    }

    fn zero() -> Wit {
        Wit::one(Vec::new())
    }

    fn zero32() -> Wit {
        Wit::one(vec![0; 32]).malleable(true)
    }

    fn one_true() -> Wit {
        Wit::one(vec![1])
    }

    fn available(self, yes: bool) -> Wit {
        if yes { self } else { Wit::INVALID }
    }

    fn with_sig(mut self) -> Wit {
        self.has_sig = true;
        self
    }

    fn non_canon(mut self) -> Wit {
        self.non_canon = true;
        self
    }

    fn malleable(mut self, x: bool) -> Wit {
        self.malleable = x;
        self
    }

    /// `a + b`: `a`'s elements, then `b`'s (which end up on top).
    fn cat(mut self, b: Wit) -> Wit {
        if !self.available || !b.available {
            return Wit::INVALID;
        }
        self.stack.extend(b.stack);
        self.size += b.size;
        self.has_sig |= b.has_sig;
        self.malleable |= b.malleable;
        self.non_canon |= b.non_canon;
        self
    }

    /// `a | b`: the better of two alternatives (Bitcoin Core's choice rules).
    fn or(mut self, mut b: Wit) -> Wit {
        if !self.available {
            return b;
        }
        if !b.available {
            return self;
        }
        if !self.has_sig && b.has_sig {
            return self;
        }
        if !b.has_sig && self.has_sig {
            return b;
        }
        if !self.has_sig && !b.has_sig {
            // without a signature, either can replace the other
            self.malleable = true;
            b.malleable = true;
        } else {
            if b.malleable && !self.malleable {
                return self;
            }
            if self.malleable && !b.malleable {
                return b;
            }
        }
        if self.size <= b.size { self } else { b }
    }
}

impl Ms {
    /// Bitcoin Core's `ProduceInput`: the best (dissatisfaction,
    /// satisfaction) of every node, children first.
    fn produce(&self, sat: &dyn Satisfier, branch: usize, index: u32) -> Result<(Wit, Wit), Error> {
        let a = &self.nodes;
        let mut res: Vec<(Wit, Wit)> = Vec::with_capacity(a.len());
        for n in a {
            let sub = |i: usize| res[n.subs[i]].clone();
            let sign = |k: &Key| -> Result<Wit, Error> {
                let bytes = k.script_bytes(branch, index)?;
                Ok(match sat.signature(&bytes) {
                    Some(sig) => Wit::one(sig).with_sig(),
                    None => Wit::INVALID,
                })
            };
            let hash = |kind| {
                let w = match sat.preimage(kind, &n.data) {
                    Some(p) => Wit::one(p.to_vec()),
                    None => Wit::INVALID,
                };
                (Wit::zero32(), w)
            };
            let r = match n.frag {
                Frag::PkK => (Wit::zero(), sign(&n.keys[0])?),
                Frag::PkH => {
                    let key = Wit::one(n.keys[0].script_bytes(branch, index)?);
                    (Wit::zero().cat(key.clone()), sign(&n.keys[0])?.cat(key))
                }
                Frag::MultiA => {
                    // sats[j]: the best stack with j signatures among the keys
                    // seen so far, the first key's signature on top
                    let mut sats = vec![Wit::EMPTY];
                    for k in n.keys.iter().rev() {
                        let s = sign(k)?;
                        let mut next = vec![sats[0].clone().cat(Wit::zero())];
                        for j in 1..sats.len() {
                            next.push(
                                sats[j]
                                    .clone()
                                    .cat(Wit::zero())
                                    .or(sats[j - 1].clone().cat(s.clone())),
                            );
                        }
                        next.push(sats[sats.len() - 1].clone().cat(s));
                        sats = next;
                    }
                    let k = n.k as usize;
                    (sats[0].clone(), sats.swap_remove(k))
                }
                Frag::Multi => {
                    // the extra element CHECKMULTISIG pops
                    let mut sats = vec![Wit::zero()];
                    for k in &n.keys {
                        let s = sign(k)?;
                        let mut next = vec![sats[0].clone()];
                        for j in 1..sats.len() {
                            next.push(sats[j].clone().or(sats[j - 1].clone().cat(s.clone())));
                        }
                        next.push(sats[sats.len() - 1].clone().cat(s));
                        sats = next;
                    }
                    let mut nsat = Wit::zero();
                    for _ in 0..n.k {
                        nsat = nsat.cat(Wit::zero());
                    }
                    (nsat, sats.swap_remove(n.k as usize))
                }
                Frag::Thresh => {
                    // sats[j]: the best stack satisfying j of the last subs
                    let mut sats = vec![Wit::EMPTY];
                    for &si in n.subs.iter().rev() {
                        let (nsat, ssat) = res[si].clone();
                        let mut next = vec![sats[0].clone().cat(nsat.clone())];
                        for j in 1..sats.len() {
                            next.push(
                                sats[j]
                                    .clone()
                                    .cat(nsat.clone())
                                    .or(sats[j - 1].clone().cat(ssat.clone())),
                            );
                        }
                        next.push(sats[sats.len() - 1].clone().cat(ssat));
                        sats = next;
                    }
                    let k = n.k as usize;
                    let mut nsat = Wit::INVALID;
                    for (i, s) in sats.iter().enumerate() {
                        if i == k {
                            continue;
                        }
                        let s = if i != 0 {
                            s.clone().malleable(true).non_canon()
                        } else {
                            s.clone()
                        };
                        nsat = nsat.or(s);
                    }
                    (nsat, sats.swap_remove(k))
                }
                Frag::Older => (Wit::INVALID, Wit::EMPTY.available(sat.check_older(n.k))),
                Frag::After => (Wit::INVALID, Wit::EMPTY.available(sat.check_after(n.k))),
                Frag::Sha256 => hash(HashKind::Sha256),
                Frag::Ripemd160 => hash(HashKind::Ripemd160),
                Frag::Hash256 => hash(HashKind::Hash256),
                Frag::Hash160 => hash(HashKind::Hash160),
                Frag::AndV => {
                    let ((_, xs), (yn, ys)) = (sub(0), sub(1));
                    (yn.cat(xs.clone()).non_canon(), ys.cat(xs))
                }
                Frag::AndB => {
                    let ((xn, xs), (yn, ys)) = (sub(0), sub(1));
                    (
                        yn.clone()
                            .cat(xn.clone())
                            .or(ys.clone().cat(xn).malleable(true).non_canon())
                            .or(yn.cat(xs.clone()).malleable(true).non_canon()),
                        ys.cat(xs),
                    )
                }
                Frag::OrB => {
                    let ((xn, xs), (zn, zs)) = (sub(0), sub(1));
                    (
                        zn.clone().cat(xn.clone()),
                        zn.cat(xs.clone())
                            .or(zs.clone().cat(xn))
                            .or(zs.cat(xs).malleable(true).non_canon()),
                    )
                }
                Frag::OrC => {
                    let ((xn, xs), (_, zs)) = (sub(0), sub(1));
                    (Wit::INVALID, xs.or(zs.cat(xn)))
                }
                Frag::OrD => {
                    let ((xn, xs), (zn, zs)) = (sub(0), sub(1));
                    (zn.cat(xn.clone()), xs.or(zs.cat(xn)))
                }
                Frag::OrI => {
                    let ((xn, xs), (zn, zs)) = (sub(0), sub(1));
                    (
                        xn.cat(Wit::one_true()).or(zn.cat(Wit::zero())),
                        xs.cat(Wit::one_true()).or(zs.cat(Wit::zero())),
                    )
                }
                Frag::AndOr => {
                    let ((xn, xs), (yn, ys), (zn, zs)) = (sub(0), sub(1), sub(2));
                    (
                        yn.cat(xs.clone()).non_canon().or(zn.cat(xn.clone())),
                        ys.cat(xs).or(zs.cat(xn)),
                    )
                }
                Frag::WrapA | Frag::WrapS | Frag::WrapC | Frag::WrapN => sub(0),
                Frag::WrapD => (Wit::zero(), sub(0).1.cat(Wit::one_true())),
                Frag::WrapJ => {
                    let (xn, xs) = sub(0);
                    let mall = xn.available && !xn.has_sig;
                    (Wit::zero().malleable(mall), xs)
                }
                Frag::WrapV => (Wit::INVALID, sub(0).1),
                Frag::Zero => (Wit::EMPTY, Wit::INVALID),
                Frag::One => (Wit::INVALID, Wit::EMPTY),
            };
            res.push(r);
        }
        Ok(res.pop().expect("a miniscript has a root"))
    }

    /// Bitcoin Core's `Satisfy` (non-malleable): the witness elements (first
    /// at the bottom of the stack), without the script.
    pub(super) fn satisfy(
        &self,
        sat: &dyn Satisfier,
        branch: usize,
        index: u32,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let (_, s) = self.produce(sat, branch, index)?;
        if !s.available || s.malleable || !s.has_sig {
            return err(DescriptorError::Unsatisfiable);
        }
        Ok(s.stack)
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// What the parser does next (Bitcoin Core's `ParseContext`).
#[derive(Clone, Copy)]
enum Step {
    /// An expression, possibly with wrappers.
    Wrapped,
    /// Apply a wrapper (or the `t:`/`u:` sugar) to the last node.
    Wrap(u8),
    /// Combine the last two nodes into this binary fragment.
    Binary(Frag),
    /// Combine the last two nodes into `andor(X,Y,0)`.
    AndN,
    /// Combine the last three nodes into `andor(X,Y,Z)`.
    AndOr,
    /// After the `n`th argument of `thresh(k,...)`.
    Thresh(usize, u32),
    Comma,
    Close,
}

struct Parser<'s> {
    s: &'s str,
    pos: usize,
    ctx: MiniscriptContext,
    ms: Ms,
    /// The indices of the nodes built so far that have no parent yet.
    built: Vec<usize>,
}

fn syntax<T>() -> Result<T, Error> {
    err(DescriptorError::Syntax)
}

/// A decimal number without sign (leading zeros allowed, as Bitcoin Core's
/// `ToIntegral` does).
fn parse_num(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.bytes().try_fold(0u64, |v, b| {
        v.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

impl<'s> Parser<'s> {
    fn rest(&self) -> &'s str {
        &self.s[self.pos..]
    }

    fn eat(&mut self, c: u8) -> Result<(), Error> {
        if self.rest().as_bytes().first() == Some(&c) {
            self.pos += 1;
            Ok(())
        } else {
            syntax()
        }
    }

    /// The text up to the next `,` or `)` outside brackets (consumed, the
    /// delimiter not).
    fn arg(&mut self) -> Result<&'s str, Error> {
        let rest = self.rest();
        let mut level = 0usize;
        for (i, b) in rest.bytes().enumerate() {
            match b {
                b'(' | b'{' | b'[' => level += 1,
                b')' | b'}' | b']' if level > 0 => level -= 1,
                b')' | b',' if level == 0 => {
                    self.pos += i;
                    return Ok(&rest[..i]);
                }
                _ => {}
            }
        }
        syntax()
    }

    fn key(&mut self) -> Result<Key, Error> {
        let a = self.arg()?;
        parse_key(a, self.ctx.key_ctx())
    }

    fn node(&mut self, frag: Frag, subs: Vec<usize>, keys: Vec<Key>, data: Vec<u8>, k: u32) {
        let i = self.ms.push(self.ctx, frag, subs, keys, data, k);
        self.built.push(i);
    }

    fn pop(&mut self) -> Result<usize, Error> {
        self.built
            .pop()
            .ok_or(Error::Descriptor(DescriptorError::Syntax))
    }

    fn run(&mut self) -> Result<(), Error> {
        let ctx = self.ctx;
        let mut todo = vec![Step::Wrapped];
        while let Some(step) = todo.pop() {
            if self.ms.nodes.len() > self.s.len() + 2 {
                // every node but `0`/`1` sugar consumes input
                return syntax();
            }
            match step {
                Step::Wrapped => self.wrapped(&mut todo)?,
                Step::Wrap(w) => {
                    let x = self.pop()?;
                    match w {
                        b't' => {
                            let one = self.ms.leaf(ctx, Frag::One);
                            self.node(Frag::AndV, vec![x, one], Vec::new(), Vec::new(), 0);
                        }
                        b'u' => {
                            let zero = self.ms.leaf(ctx, Frag::Zero);
                            self.node(Frag::OrI, vec![x, zero], Vec::new(), Vec::new(), 0);
                        }
                        _ => {
                            let frag = match w {
                                b'a' => Frag::WrapA,
                                b's' => Frag::WrapS,
                                b'c' => Frag::WrapC,
                                b'd' => Frag::WrapD,
                                b'v' => Frag::WrapV,
                                b'j' => Frag::WrapJ,
                                _ => Frag::WrapN,
                            };
                            self.node(frag, vec![x], Vec::new(), Vec::new(), 0);
                        }
                    }
                }
                Step::Binary(frag) => {
                    let y = self.pop()?;
                    let x = self.pop()?;
                    self.node(frag, vec![x, y], Vec::new(), Vec::new(), 0);
                }
                Step::AndN => {
                    let y = self.pop()?;
                    let x = self.pop()?;
                    let zero = self.ms.leaf(ctx, Frag::Zero);
                    self.node(Frag::AndOr, vec![x, y, zero], Vec::new(), Vec::new(), 0);
                }
                Step::AndOr => {
                    let z = self.pop()?;
                    let y = self.pop()?;
                    let x = self.pop()?;
                    self.node(Frag::AndOr, vec![x, y, z], Vec::new(), Vec::new(), 0);
                }
                Step::Thresh(n, k) => match self.rest().as_bytes().first() {
                    Some(b',') => {
                        self.pos += 1;
                        todo.push(Step::Thresh(n + 1, k));
                        todo.push(Step::Wrapped);
                    }
                    Some(b')') => {
                        self.pos += 1;
                        if k as usize > n {
                            return err(DescriptorError::Threshold);
                        }
                        if self.built.len() < n {
                            return syntax();
                        }
                        let subs = self.built.split_off(self.built.len() - n);
                        self.node(Frag::Thresh, subs, Vec::new(), Vec::new(), k);
                    }
                    _ => return syntax(),
                },
                Step::Comma => self.eat(b',')?,
                Step::Close => self.eat(b')')?,
            }
        }
        Ok(())
    }

    /// An expression with optional wrappers (`av:...`): queues the wrappers
    /// to apply after it, and parses or queues the expression.
    fn wrapped(&mut self, todo: &mut Vec<Step>) -> Result<(), Error> {
        let rest = self.rest().as_bytes();
        let mut colon = None;
        for (i, &b) in rest.iter().enumerate().skip(1) {
            if b == b':' {
                colon = Some(i);
                break;
            }
            if !b.is_ascii_lowercase() {
                break;
            }
        }
        if let Some(c) = colon {
            let wrappers = &self.rest()[..c];
            if wrappers.contains("vv") {
                return err(DescriptorError::UnknownFragment);
            }
            for w in wrappers.bytes() {
                match w {
                    b'a' | b's' | b'c' | b'd' | b'v' | b'j' | b'n' | b't' | b'u' => {
                        todo.push(Step::Wrap(w))
                    }
                    // l:X is or_i(0,X)
                    b'l' => {
                        let zero = self.ms.leaf(self.ctx, Frag::Zero);
                        self.built.push(zero);
                        todo.push(Step::Binary(Frag::OrI));
                    }
                    _ => return err(DescriptorError::UnknownFragment),
                }
            }
            self.pos += c + 1;
        }
        self.expr(todo)
    }

    /// An expression without wrappers: a leaf fragment is parsed whole, a
    /// combinator queues its arguments.
    fn expr(&mut self, todo: &mut Vec<Step>) -> Result<(), Error> {
        let ctx = self.ctx;
        let rest = self.rest();
        if let Some(c @ (b'0' | b'1')) = rest.bytes().next() {
            self.pos += 1;
            let frag = if c == b'0' { Frag::Zero } else { Frag::One };
            self.node(frag, Vec::new(), Vec::new(), Vec::new(), 0);
            return Ok(());
        }
        let Some(open) = rest.find('(') else {
            return err(DescriptorError::UnknownFragment);
        };
        let name = &rest[..open];
        self.pos += open + 1;
        let binary = |todo: &mut Vec<Step>, last: Step| {
            todo.extend([last, Step::Close, Step::Wrapped, Step::Comma, Step::Wrapped]);
        };
        match name {
            "pk" | "pkh" | "pk_k" | "pk_h" => {
                let key = self.key()?;
                self.eat(b')')?;
                let frag = if matches!(name, "pkh" | "pk_h") {
                    Frag::PkH
                } else {
                    Frag::PkK
                };
                self.node(frag, Vec::new(), vec![key], Vec::new(), 0);
                if matches!(name, "pk" | "pkh") {
                    todo.push(Step::Wrap(b'c'));
                }
            }
            "sha256" | "hash256" | "ripemd160" | "hash160" => {
                let (frag, len) = match name {
                    "sha256" => (Frag::Sha256, 32),
                    "hash256" => (Frag::Hash256, 32),
                    "ripemd160" => (Frag::Ripemd160, 20),
                    _ => (Frag::Hash160, 20),
                };
                let hash = hexstr::decode(self.arg()?)
                    .filter(|h| h.len() == len)
                    .ok_or(Error::Descriptor(DescriptorError::Miniscript))?;
                self.eat(b')')?;
                self.node(frag, Vec::new(), Vec::new(), hash, 0);
            }
            "after" | "older" => {
                let n = parse_num(self.arg()?)
                    .filter(|n| (1..0x8000_0000).contains(n))
                    .ok_or(Error::Descriptor(DescriptorError::Miniscript))?;
                self.eat(b')')?;
                let frag = if name == "after" {
                    Frag::After
                } else {
                    Frag::Older
                };
                self.node(frag, Vec::new(), Vec::new(), Vec::new(), n as u32);
            }
            "multi" | "multi_a" => {
                let tap = name == "multi_a";
                if tap != ctx.is_tap() {
                    return err(DescriptorError::Context);
                }
                let k =
                    parse_num(self.arg()?).ok_or(Error::Descriptor(DescriptorError::Threshold))?;
                let mut keys = Vec::new();
                while self.rest().starts_with(',') {
                    self.pos += 1;
                    keys.push(self.key()?);
                }
                self.eat(b')')?;
                let max = if tap {
                    MAX_PUBKEYS_PER_MULTI_A
                } else {
                    MAX_PUBKEYS_PER_MULTISIG
                };
                if keys.is_empty() || keys.len() > max {
                    return err(DescriptorError::KeyCount);
                }
                if k < 1 || k > keys.len() as u64 {
                    return err(DescriptorError::Threshold);
                }
                let frag = if tap { Frag::MultiA } else { Frag::Multi };
                self.node(frag, Vec::new(), keys, Vec::new(), k as u32);
            }
            "thresh" => {
                let k = parse_num(self.arg()?)
                    .filter(|k| (1..=u64::from(u32::MAX)).contains(k))
                    .ok_or(Error::Descriptor(DescriptorError::Threshold))?;
                self.eat(b',')?;
                todo.extend([Step::Thresh(1, k as u32), Step::Wrapped]);
            }
            "andor" => todo.extend([
                Step::AndOr,
                Step::Close,
                Step::Wrapped,
                Step::Comma,
                Step::Wrapped,
                Step::Comma,
                Step::Wrapped,
            ]),
            "and_n" => binary(todo, Step::AndN),
            "and_v" => binary(todo, Step::Binary(Frag::AndV)),
            "and_b" => binary(todo, Step::Binary(Frag::AndB)),
            "or_b" => binary(todo, Step::Binary(Frag::OrB)),
            "or_c" => binary(todo, Step::Binary(Frag::OrC)),
            "or_d" => binary(todo, Step::Binary(Frag::OrD)),
            "or_i" => binary(todo, Step::Binary(Frag::OrI)),
            _ => return err(DescriptorError::UnknownFragment),
        }
        Ok(())
    }
}

/// Parses a miniscript, which must type-check (have a basic type) and fit
/// the context's script size, but need not be of type `B` nor sane.
pub(super) fn parse(s: &str, ctx: MiniscriptContext) -> Result<Ms, Error> {
    let mut p = Parser {
        s,
        pos: 0,
        ctx,
        ms: Ms { nodes: Vec::new() },
        built: Vec::new(),
    };
    p.run()?;
    if p.pos != s.len() || p.built.len() != 1 {
        return syntax();
    }
    // the root must be the last node: the `0` of a final `l:` is not
    let ms = p.ms;
    if p.built[0] != ms.nodes.len() - 1 {
        return syntax();
    }
    if !ms.is_valid() {
        return err(DescriptorError::Miniscript);
    }
    Ok(ms)
}

/// Whether a script expression is a miniscript rather than a descriptor
/// fragment: it has wrappers, is `0` or `1`, or names a miniscript-only
/// fragment.
pub(super) fn is_miniscript(s: &str) -> bool {
    if s == "0" || s == "1" {
        return true;
    }
    let head = s.split('(').next().unwrap_or("");
    head.contains(':')
        || matches!(
            head,
            "pk_k"
                | "pk_h"
                | "older"
                | "after"
                | "sha256"
                | "hash256"
                | "ripemd160"
                | "hash160"
                | "andor"
                | "and_v"
                | "and_b"
                | "and_n"
                | "or_b"
                | "or_c"
                | "or_d"
                | "or_i"
                | "thresh"
        )
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// A type-checked miniscript (see the [module](self) documentation).
///
/// [`Display`](fmt::Display) writes the canonical form, private keys
/// included; [`Debug`](fmt::Debug) writes the public form.
#[derive(Clone)]
pub struct Miniscript {
    node: Ms,
}

impl Miniscript {
    /// Parses and type-checks a miniscript in context `ctx`.
    ///
    /// Keys are descriptor key expressions (hex public keys, WIF private
    /// keys, extended keys with derivation steps, and in tapscript
    /// `musig()`). Fails with [`DescriptorError::Miniscript`] for an
    /// expression that does not type-check (a fragment whose arguments lack
    /// the properties it requires) or whose script is larger than the
    /// context allows, [`DescriptorError::UnknownFragment`] for an unknown
    /// fragment or wrapper, and [`DescriptorError::Context`] for `multi()`
    /// in tapscript or `multi_a()` in P2WSH. A valid miniscript need not be
    /// of type `B` ([`is_valid_top_level`](Self::is_valid_top_level)) nor
    /// sane ([`is_sane`](Self::is_sane)).
    pub fn parse(s: &str, ctx: MiniscriptContext) -> Result<Miniscript, Error> {
        Ok(Miniscript {
            node: parse(s, ctx)?,
        })
    }

    /// The miniscript whose script is `script` in context `ctx` (Bitcoin
    /// Core's `miniscript::FromScript`), valid at the top level but not
    /// necessarily sane ([`is_sane`](Self::is_sane)).
    ///
    /// Only the canonical script of a miniscript decodes, with Bitcoin
    /// Core's rules: minimal pushes and numbers, `OP_CHECKSIGVERIFY` (and
    /// the other `VERIFY` forms) rather than the opcode and `OP_VERIFY`, and
    /// the decomposition Core's compiler writes (`and_v()` kept outside
    /// wrappers, single expressions as the children of `and_b()` and
    /// `or_b()` and the conditions of `andor()`, `or_c()` and `or_d()`).
    /// Compiling the result gives `script` back.
    ///
    /// Keys are the script's: 33-byte compressed keys in P2WSH, 32-byte
    /// x-only keys in tapscript, written as hex. A `pk_h()` names its key by
    /// its HASH160 only, so the key must be among `pkh_keys` (in the form
    /// the script hashes: compressed in P2WSH, x-only in tapscript, where a
    /// compressed key also matches by its x-only form).
    ///
    /// Fails with [`DescriptorError::Miniscript`] if the script is not a
    /// miniscript in this context.
    pub fn from_script(
        script: &[u8],
        ctx: MiniscriptContext,
        pkh_keys: &[&[u8]],
    ) -> Result<Miniscript, Error> {
        struct Keys<'k>(&'k [&'k [u8]], MiniscriptContext);
        impl KeyLookup for Keys<'_> {
            fn pk(&self, bytes: &[u8]) -> Option<Key> {
                super::script_key(bytes, self.1.key_ctx())
            }
            fn pkh(&self, hash: &[u8; 20]) -> Option<Key> {
                self.0.iter().find_map(|k| {
                    let key = super::lookup_key(k, self.1.key_ctx())?;
                    (hash160(&key.script_bytes(0, 0).ok()?) == *hash).then_some(key)
                })
            }
        }
        let node = decode(script, ctx, &Keys(pkh_keys, ctx))
            .ok_or(Error::Descriptor(DescriptorError::Miniscript))?;
        Ok(Miniscript { node })
    }

    /// The context it was parsed for.
    pub fn context(&self) -> MiniscriptContext {
        self.node.ctx()
    }

    /// The basic type (`'B'`, `'V'`, `'K'` or `'W'`) followed by the
    /// properties it has among `z o n d u e f s m x` (in this order).
    pub fn type_string(&self) -> String {
        PROPS[..14]
            .iter()
            .enumerate()
            .filter(|(i, _)| self.node.root().ty.0 & (1 << i) != 0)
            .map(|(_, &c)| char::from(c))
            .collect()
    }

    /// Whether it can be a whole script: of type `B`.
    pub fn is_valid_top_level(&self) -> bool {
        self.node.is_valid_top_level()
    }

    /// Whether every satisfaction is non-malleable (property `m`).
    pub fn is_non_malleable(&self) -> bool {
        self.node.root().ty.has(ty("m"))
    }

    /// Whether every satisfaction needs a signature (property `s`).
    pub fn needs_signature(&self) -> bool {
        self.node.root().ty.has(ty("s"))
    }

    /// Whether some spending path needs both a height and a time timelock of
    /// the same kind (absolute or relative), which no transaction can meet.
    pub fn has_mixed_timelocks(&self) -> bool {
        !self.node.root().ty.has(ty("k"))
    }

    /// Whether a key appears twice.
    pub fn has_duplicate_keys(&self) -> bool {
        self.node.has_duplicate_keys()
    }

    /// Whether the miniscript is sane, as descriptors require: valid at the
    /// top level, within the resource limits on every satisfying path,
    /// non-malleable, needing a signature, without mixed timelocks or
    /// duplicate keys, and satisfiable.
    pub fn is_sane(&self) -> bool {
        self.node.is_sane()
    }

    /// The size of the script in bytes.
    pub fn script_size(&self) -> usize {
        self.node.root().len
    }

    /// The most non-push opcodes (plus keys of executed `CHECKMULTISIG`s) a
    /// non-malleable satisfaction executes; `None` if it cannot be
    /// satisfied. Limited to 201 in P2WSH.
    pub fn ops(&self) -> Option<u32> {
        self.node.ops()
    }

    /// The most stack elements a satisfaction starts with (the witness
    /// without the script); `None` if it cannot be satisfied. Limited to 100
    /// in P2WSH by standardness.
    pub fn stack_size(&self) -> Option<u32> {
        self.node.stack_size()
    }

    /// The most stack elements reached while executing a satisfaction;
    /// `None` if it cannot be satisfied. Limited to 1000.
    pub fn exec_stack_size(&self) -> Option<u32> {
        self.node.exec_stack_size()
    }

    /// The largest witness of a satisfaction in bytes, each element with its
    /// length prefix, without the witness script (ECDSA signatures counted as
    /// 72 bytes plus the sighash byte); `None` if it cannot be satisfied.
    pub fn max_witness_size(&self) -> Option<u32> {
        self.node.root().ws.0
    }

    /// The script for multipath `branch` and wildcard `index` (both 0 for
    /// keys without them).
    pub fn script(&self, branch: usize, index: u32) -> Result<Vec<u8>, Error> {
        self.node.script(branch, index)
    }

    /// A non-malleable witness satisfying the script for `branch` and
    /// `index`, from what `sat` provides: the stack elements, first at the
    /// bottom, without the script itself (append it for P2WSH; the script
    /// and control block for tapscript). This is Bitcoin Core's satisfier:
    /// among the satisfactions available it prefers those that need a
    /// signature and are not malleable, then the smallest.
    ///
    /// Fails with [`DescriptorError::Unsatisfiable`] when no non-malleable
    /// satisfaction with a signature is available.
    pub fn satisfy(
        &self,
        sat: &dyn Satisfier,
        branch: usize,
        index: u32,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.node.satisfy(sat, branch, index)
    }

    fn string(&self, public: bool) -> String {
        let mut s = String::new();
        self.node.write(&mut s, public);
        s
    }
}

impl fmt::Display for Miniscript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&purecrypto::zeroize::Zeroizing::new(self.string(false)))
    }
}

impl fmt::Debug for Miniscript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Miniscript")
            .field(&self.string(true))
            .finish()
    }
}
