//! Miniscript from script: Bitcoin Core's `DecomposeScript`,
//! `ParseScriptNumber` and `DecodeScript` (`src/script/miniscript.{h,cpp}`
//! at commit 65800c81b1aa85d1e5f4b0a9d515891d38cc1d15), rule for rule.
//!
//! A script decodes to at most one miniscript: the decoder reads the
//! opcodes backwards and only recognizes the canonical forms the compiler
//! writes (`and_v` is kept outside wrappers, `or_b`/`and_b` children and
//! `andor`/`or_c`/`or_d` conditions are single expressions), so that
//! decoding a compiled miniscript gives back one with the same script.

use super::{Frag, MAX_PUBKEYS_PER_MULTI_A, MAX_PUBKEYS_PER_MULTISIG, MiniscriptContext, Ms};
use crate::descriptor::Key;
use crate::prelude::*;

/// Resolves the keys of a script being decoded (Bitcoin Core's
/// `FromPKBytes` and `FromPKHBytes`).
pub(in crate::descriptor) trait KeyLookup {
    /// The key whose script form is `bytes` (32 or 33 bytes).
    fn pk(&self, bytes: &[u8]) -> Option<Key>;
    /// The key whose script form hashes (HASH160) to `hash`.
    fn pkh(&self, hash: &[u8; 20]) -> Option<Key>;
}

// opcodes
const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_IF: u8 = 0x63;
const OP_NOTIF: u8 = 0x64;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_VERIFY: u8 = 0x69;
const OP_TOALTSTACK: u8 = 0x6b;
const OP_FROMALTSTACK: u8 = 0x6c;
const OP_IFDUP: u8 = 0x73;
const OP_DUP: u8 = 0x76;
const OP_SWAP: u8 = 0x7c;
const OP_SIZE: u8 = 0x82;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_0NOTEQUAL: u8 = 0x92;
const OP_ADD: u8 = 0x93;
const OP_BOOLAND: u8 = 0x9a;
const OP_BOOLOR: u8 = 0x9b;
const OP_NUMEQUAL: u8 = 0x9c;
const OP_NUMEQUALVERIFY: u8 = 0x9d;
const OP_RIPEMD160: u8 = 0xa6;
const OP_SHA256: u8 = 0xa8;
const OP_HASH160: u8 = 0xa9;
const OP_HASH256: u8 = 0xaa;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;
const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
const OP_CHECKSIGADD: u8 = 0xba;

/// The data of `OP_1` to `OP_16`, as `DecomposeScript` gives it.
const SMALL: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

/// An opcode, with the data it pushes (`OP_n` included).
#[derive(Clone, Copy)]
struct Op<'a> {
    op: u8,
    data: &'a [u8],
}

/// `IsPushdataOp`: a direct push or `OP_PUSHDATA1/2/4` (not `OP_0`).
fn is_pushdata(op: u8) -> bool {
    op > OP_0 && op <= OP_PUSHDATA4
}

/// `CheckMinimalPush`.
pub(in crate::descriptor) fn minimal_push(data: &[u8], op: u8) -> bool {
    match data {
        [] => op == OP_0,
        [1..=16] | [0x81] => false,
        _ if data.len() <= 75 => usize::from(op) == data.len(),
        _ if data.len() <= 255 => op == OP_PUSHDATA1,
        _ if data.len() <= 65535 => op == OP_PUSHDATA2,
        _ => true,
    }
}

/// One `CScript::GetOp` step at `script[*pc..]`: the opcode and its push
/// data, or `None` for a truncated push.
pub(in crate::descriptor) fn get_op<'a>(
    script: &'a [u8],
    pc: &mut usize,
) -> Option<(u8, &'a [u8])> {
    let op = *script.get(*pc)?;
    *pc += 1;
    let len = match op {
        0x01..=0x4b => usize::from(op),
        OP_PUSHDATA1 => {
            let l = *script.get(*pc)?;
            *pc += 1;
            usize::from(l)
        }
        OP_PUSHDATA2 => {
            let l = script.get(*pc..*pc + 2)?;
            *pc += 2;
            usize::from(u16::from_le_bytes([l[0], l[1]]))
        }
        OP_PUSHDATA4 => {
            let l = script.get(*pc..*pc + 4)?;
            *pc += 4;
            u32::from_le_bytes([l[0], l[1], l[2], l[3]]) as usize
        }
        _ => return Some((op, &[])),
    };
    let data = script.get(*pc..pc.checked_add(len)?)?;
    *pc += len;
    Some((op, data))
}

/// `DecomposeScript`: the opcodes, last first, the `*VERIFY` opcodes split
/// into their base opcode and `OP_VERIFY`; `None` for an unparsable
/// script, a non-minimal push, or a base opcode followed by `OP_VERIFY`
/// (which its `*VERIFY` form replaces).
fn decompose(script: &[u8]) -> Option<Vec<Op<'_>>> {
    let mut out = Vec::new();
    let mut pc = 0;
    while pc < script.len() {
        let (mut op, mut data) = get_op(script, &mut pc)?;
        let base = match op {
            OP_CHECKSIGVERIFY => Some(OP_CHECKSIG),
            OP_CHECKMULTISIGVERIFY => Some(OP_CHECKMULTISIG),
            OP_EQUALVERIFY => Some(OP_EQUAL),
            OP_NUMEQUALVERIFY => Some(OP_NUMEQUAL),
            _ => None,
        };
        if (OP_1..=OP_16).contains(&op) {
            let n = usize::from(op - OP_1);
            data = &SMALL[n..=n];
        } else if let Some(base) = base {
            out.push(Op {
                op: base,
                data: &[],
            });
            op = OP_VERIFY;
        } else if is_pushdata(op) {
            if !minimal_push(data, op) {
                return None;
            }
        } else if matches!(op, OP_CHECKSIG | OP_CHECKMULTISIG | OP_EQUAL | OP_NUMEQUAL)
            && script.get(pc) == Some(&OP_VERIFY)
        {
            return None;
        }
        out.push(Op { op, data });
    }
    out.reverse();
    Some(out)
}

/// `CScriptNum(data, true).GetInt64()` for at most 4 bytes, minimally
/// encoded.
pub(in crate::descriptor) fn script_num(data: &[u8]) -> Option<i64> {
    let (&last, rest) = data.split_last()?;
    if data.len() > 4 || (last & 0x7f == 0 && rest.last().is_none_or(|b| b & 0x80 == 0)) {
        return None;
    }
    let mut v: i64 = 0;
    for (i, &b) in data.iter().enumerate() {
        v |= i64::from(b) << (8 * i);
    }
    Some(if last & 0x80 != 0 {
        -(v & !(0x80i64 << (8 * (data.len() - 1))))
    } else {
        v
    })
}

/// `ParseScriptNumber`: the number an opcode pushes (`OP_0`, `OP_n` or a
/// minimal push of a minimal number).
fn parse_num(o: &Op<'_>) -> Option<i64> {
    if o.op == OP_0 {
        return Some(0);
    }
    if o.data.is_empty() || (is_pushdata(o.op) && !minimal_push(o.data, o.op)) {
        return None;
    }
    script_num(o.data)
}

/// `DecodeContext`: what to decode next.
#[derive(Clone, Copy)]
enum Ctx {
    SingleBkvExpr,
    BkvExpr,
    WExpr,
    Swap,
    Alt,
    Check,
    DupIf,
    Verify,
    NonZero,
    ZeroNotEqual,
    MaybeAndV,
    AndV,
    AndB,
    AndOr,
    OrB,
    OrC,
    OrD,
    ThreshW(i64, i64),
    ThreshE(i64, i64),
    EndIf,
    EndIfNotIf,
    EndIfElse,
}

struct Decoder<'a, 'k> {
    ctx: MiniscriptContext,
    keys: &'k dyn KeyLookup,
    ms: Ms,
    /// `constructed`: arena indices.
    built: Vec<usize>,
    ops: Vec<Op<'a>>,
    pos: usize,
}

impl<'a> Decoder<'a, '_> {
    /// Opcodes left.
    fn left(&self) -> usize {
        self.ops.len() - self.pos
    }

    fn at(&self, i: usize) -> Op<'a> {
        self.ops[self.pos + i]
    }

    fn new_node(&mut self, frag: Frag, subs: Vec<usize>, keys: Vec<Key>, data: Vec<u8>, k: u32) {
        let i = self.ms.push(self.ctx, frag, subs, keys, data, k);
        self.built.push(i);
    }

    fn leaf(&mut self, frag: Frag) {
        self.new_node(frag, Vec::new(), Vec::new(), Vec::new(), 0);
    }

    /// Replaces the last built node by `frag` of it.
    fn wrap(&mut self, frag: Frag) -> Option<()> {
        let x = self.built.pop()?;
        self.new_node(frag, vec![x], Vec::new(), Vec::new(), 0);
        Some(())
    }

    /// `BuildBack(..., reverse = true)`: the last two built nodes `x` (last)
    /// and `y` become `frag(x, y)`.
    fn build_back(&mut self, frag: Frag) -> Option<()> {
        if self.built.len() < 2 {
            return None;
        }
        let x = self.built.pop()?;
        let y = self.built.pop()?;
        self.new_node(frag, vec![x, y], Vec::new(), Vec::new(), 0);
        Some(())
    }

    /// Whether the last built node is valid (`IsValid`).
    fn last_valid(&self) -> bool {
        self.built.last().is_none_or(|&i| {
            let n = &self.ms.nodes[i];
            n.ty.0 != 0 && n.len <= self.ctx.max_script_size()
        })
    }

    fn run(&mut self) -> Option<()> {
        let mut to_parse = vec![Ctx::BkvExpr];
        while let Some(cur) = to_parse.pop() {
            if !self.last_valid() {
                return None;
            }
            match cur {
                Ctx::SingleBkvExpr => self.single(&mut to_parse)?,
                Ctx::BkvExpr => to_parse.extend([Ctx::MaybeAndV, Ctx::SingleBkvExpr]),
                Ctx::WExpr => {
                    if self.left() == 0 {
                        return None;
                    }
                    if self.at(0).op == OP_FROMALTSTACK {
                        self.pos += 1;
                        to_parse.push(Ctx::Alt);
                    } else {
                        to_parse.push(Ctx::Swap);
                    }
                    to_parse.push(Ctx::BkvExpr);
                }
                Ctx::MaybeAndV => {
                    if self.left() > 0
                        && !matches!(
                            self.at(0).op,
                            OP_IF | OP_ELSE | OP_NOTIF | OP_TOALTSTACK | OP_SWAP
                        )
                    {
                        to_parse.extend([Ctx::AndV, Ctx::BkvExpr]);
                    }
                }
                Ctx::Swap | Ctx::Alt => {
                    let (op, frag) = match cur {
                        Ctx::Swap => (OP_SWAP, Frag::WrapS),
                        _ => (OP_TOALTSTACK, Frag::WrapA),
                    };
                    if self.left() == 0 || self.at(0).op != op || self.built.is_empty() {
                        return None;
                    }
                    self.pos += 1;
                    self.wrap(frag)?;
                }
                Ctx::Check => self.wrap(Frag::WrapC)?,
                Ctx::DupIf => self.wrap(Frag::WrapD)?,
                Ctx::Verify => self.wrap(Frag::WrapV)?,
                Ctx::NonZero => self.wrap(Frag::WrapJ)?,
                Ctx::ZeroNotEqual => self.wrap(Frag::WrapN)?,
                Ctx::AndV => self.build_back(Frag::AndV)?,
                Ctx::AndB => self.build_back(Frag::AndB)?,
                Ctx::OrB => self.build_back(Frag::OrB)?,
                Ctx::OrC => self.build_back(Frag::OrC)?,
                Ctx::OrD => self.build_back(Frag::OrD)?,
                Ctx::AndOr => {
                    if self.built.len() < 3 {
                        return None;
                    }
                    let left = self.built.pop()?;
                    let right = self.built.pop()?;
                    let mid = self.built.pop()?;
                    self.new_node(
                        Frag::AndOr,
                        vec![left, mid, right],
                        Vec::new(),
                        Vec::new(),
                        0,
                    );
                }
                Ctx::ThreshW(n, k) => {
                    if self.left() == 0 {
                        return None;
                    }
                    if self.at(0).op == OP_ADD {
                        self.pos += 1;
                        to_parse.extend([Ctx::ThreshW(n + 1, k), Ctx::WExpr]);
                    } else {
                        // every thresh() argument is `d`, so none is an and_v
                        to_parse.extend([Ctx::ThreshE(n + 1, k), Ctx::SingleBkvExpr]);
                    }
                }
                Ctx::ThreshE(n, k) => {
                    if k < 1 || k > n || self.built.len() < n as usize {
                        return None;
                    }
                    let at = self.built.len() - n as usize;
                    let mut subs = self.built.split_off(at);
                    subs.reverse();
                    self.new_node(Frag::Thresh, subs, Vec::new(), Vec::new(), k as u32);
                }
                Ctx::EndIf => {
                    if self.left() == 0 {
                        return None;
                    }
                    match self.at(0).op {
                        // andor() or or_i()
                        OP_ELSE => {
                            self.pos += 1;
                            to_parse.extend([Ctx::EndIfElse, Ctx::BkvExpr]);
                        }
                        // the j: or d: wrapper
                        OP_IF => {
                            if self.left() >= 2 && self.at(1).op == OP_DUP {
                                self.pos += 2;
                                to_parse.push(Ctx::DupIf);
                            } else if self.left() >= 3
                                && self.at(1).op == OP_0NOTEQUAL
                                && self.at(2).op == OP_SIZE
                            {
                                self.pos += 3;
                                to_parse.push(Ctx::NonZero);
                            } else {
                                return None;
                            }
                        }
                        // or_c() or or_d()
                        OP_NOTIF => {
                            self.pos += 1;
                            to_parse.push(Ctx::EndIfNotIf);
                        }
                        _ => return None,
                    }
                }
                Ctx::EndIfNotIf => {
                    if self.left() == 0 {
                        return None;
                    }
                    if self.at(0).op == OP_IFDUP {
                        self.pos += 1;
                        to_parse.push(Ctx::OrD);
                    } else {
                        to_parse.push(Ctx::OrC);
                    }
                    // X is `d`, so not an and_v
                    to_parse.push(Ctx::SingleBkvExpr);
                }
                Ctx::EndIfElse => {
                    if self.left() == 0 {
                        return None;
                    }
                    match self.at(0).op {
                        OP_IF => {
                            self.pos += 1;
                            self.build_back(Frag::OrI)?;
                        }
                        OP_NOTIF => {
                            self.pos += 1;
                            // X is `d`, so not an and_v
                            to_parse.extend([Ctx::AndOr, Ctx::SingleBkvExpr]);
                        }
                        _ => return None,
                    }
                }
            }
        }
        Some(())
    }

    /// `SINGLE_BKV_EXPR`.
    fn single(&mut self, to_parse: &mut Vec<Ctx>) -> Option<()> {
        if self.left() == 0 {
            return None;
        }
        let left = self.left();
        let o0 = self.at(0);
        // constants
        if o0.op == OP_1 {
            self.pos += 1;
            self.leaf(Frag::One);
            return Some(());
        }
        if o0.op == OP_0 {
            self.pos += 1;
            self.leaf(Frag::Zero);
            return Some(());
        }
        // public keys
        if matches!(o0.data.len(), 32 | 33) {
            let key = self.keys.pk(o0.data)?;
            self.pos += 1;
            self.new_node(Frag::PkK, Vec::new(), vec![key], Vec::new(), 0);
            return Some(());
        }
        if left >= 5
            && o0.op == OP_VERIFY
            && self.at(1).op == OP_EQUAL
            && self.at(3).op == OP_HASH160
            && self.at(4).op == OP_DUP
            && self.at(2).data.len() == 20
        {
            let hash: [u8; 20] = self.at(2).data.try_into().ok()?;
            let key = self.keys.pkh(&hash)?;
            self.pos += 5;
            self.new_node(Frag::PkH, Vec::new(), vec![key], Vec::new(), 0);
            return Some(());
        }
        // timelocks
        for (op, frag) in [
            (OP_CHECKSEQUENCEVERIFY, Frag::Older),
            (OP_CHECKLOCKTIMEVERIFY, Frag::After),
        ] {
            if left >= 2
                && o0.op == op
                && let Some(num) = parse_num(&self.at(1))
            {
                self.pos += 2;
                if !(1..=0x7fff_ffff).contains(&num) {
                    return None;
                }
                self.new_node(frag, Vec::new(), Vec::new(), Vec::new(), num as u32);
                return Some(());
            }
        }
        // hashes
        if left >= 7
            && o0.op == OP_EQUAL
            && self.at(3).op == OP_VERIFY
            && self.at(4).op == OP_EQUAL
            && parse_num(&self.at(5)) == Some(32)
            && self.at(6).op == OP_SIZE
        {
            let (op, hash) = (self.at(2).op, self.at(1).data);
            let frag = match (op, hash.len()) {
                (OP_SHA256, 32) => Some(Frag::Sha256),
                (OP_RIPEMD160, 20) => Some(Frag::Ripemd160),
                (OP_HASH256, 32) => Some(Frag::Hash256),
                (OP_HASH160, 20) => Some(Frag::Hash160),
                _ => None,
            };
            if let Some(frag) = frag {
                let hash = hash.to_vec();
                self.pos += 7;
                self.new_node(frag, Vec::new(), Vec::new(), hash, 0);
                return Some(());
            }
        }
        // multi()
        if left >= 3 && o0.op == OP_CHECKMULTISIG {
            if self.ctx.is_tap() {
                return None;
            }
            let n = parse_num(&self.at(1))?;
            if (left as i64) < 3 + n || !(1..=MAX_PUBKEYS_PER_MULTISIG as i64).contains(&n) {
                return None;
            }
            let n = n as usize;
            let mut keys = Vec::with_capacity(n);
            for i in 0..n {
                let d = self.at(2 + i).data;
                if d.len() != 33 {
                    return None;
                }
                keys.push(self.keys.pk(d)?);
            }
            let k = parse_num(&self.at(2 + n))?;
            if k < 1 || k > n as i64 {
                return None;
            }
            self.pos += 3 + n;
            keys.reverse();
            self.new_node(Frag::Multi, Vec::new(), keys, Vec::new(), k as u32);
            return Some(());
        }
        // multi_a()
        if left >= 4 && o0.op == OP_NUMEQUAL {
            if !self.ctx.is_tap() {
                return None;
            }
            let k = parse_num(&self.at(1))?;
            if !(1..=MAX_PUBKEYS_PER_MULTI_A as i64).contains(&k) || (left as i64) < 2 + k * 2 {
                return None;
            }
            let mut keys = Vec::new();
            let mut pos = 2;
            loop {
                if left < pos + 2 {
                    return None;
                }
                let op = self.at(pos).op;
                if op != OP_CHECKSIGADD && op != OP_CHECKSIG {
                    return None;
                }
                let d = self.at(pos + 1).data;
                if d.len() != 32 {
                    return None;
                }
                keys.push(self.keys.pk(d)?);
                if keys.len() > MAX_PUBKEYS_PER_MULTI_A {
                    return None;
                }
                if op == OP_CHECKSIG {
                    break;
                }
                pos += 2;
            }
            if (keys.len() as i64) < k {
                return None;
            }
            self.pos += 2 + keys.len() * 2;
            keys.reverse();
            self.new_node(Frag::MultiA, Vec::new(), keys, Vec::new(), k as u32);
            return Some(());
        }
        // the c:, v: and n: wrappers (and_v commutes with them, so a single
        // expression)
        let wrapper = match o0.op {
            OP_CHECKSIG => Some(Ctx::Check),
            OP_VERIFY => Some(Ctx::Verify),
            OP_0NOTEQUAL => Some(Ctx::ZeroNotEqual),
            _ => None,
        };
        if let Some(w) = wrapper {
            self.pos += 1;
            to_parse.extend([w, Ctx::SingleBkvExpr]);
            return Some(());
        }
        // thresh()
        if left >= 3
            && o0.op == OP_EQUAL
            && let Some(k) = parse_num(&self.at(1))
        {
            if k < 1 {
                return None;
            }
            self.pos += 2;
            to_parse.push(Ctx::ThreshW(0, k));
            return Some(());
        }
        // j:, d:, andor(), or_c(), or_d(), or_i()
        if o0.op == OP_ENDIF {
            self.pos += 1;
            to_parse.extend([Ctx::EndIf, Ctx::BkvExpr]);
            return Some(());
        }
        // and_b() and or_b(): single expressions, as and_v(X,or_b(Y,Z)) has
        // the script of or_b(and_v(X,Y),Z), which is not valid
        let op = match o0.op {
            OP_BOOLAND => Ctx::AndB,
            OP_BOOLOR => Ctx::OrB,
            _ => return None,
        };
        self.pos += 1;
        to_parse.extend([op, Ctx::SingleBkvExpr, Ctx::WExpr]);
        Some(())
    }
}

/// Bitcoin Core's `FromScript`: the miniscript `script` is the
/// compilation of, if any (valid at the top level, not necessarily sane).
pub(in crate::descriptor) fn decode(
    script: &[u8],
    ctx: MiniscriptContext,
    keys: &dyn KeyLookup,
) -> Option<Ms> {
    // a script too large is invalid
    if script.len() > ctx.max_script_size() {
        return None;
    }
    let ops = decompose(script)?;
    let mut d = Decoder {
        ctx,
        keys,
        ms: Ms { nodes: Vec::new() },
        built: Vec::new(),
        ops,
        pos: 0,
    };
    d.run()?;
    if d.built.len() != 1 || d.pos != d.ops.len() {
        return None;
    }
    // the last node built is the root
    debug_assert_eq!(d.built[0], d.ms.nodes.len() - 1);
    d.ms.is_valid_top_level().then_some(d.ms)
}
