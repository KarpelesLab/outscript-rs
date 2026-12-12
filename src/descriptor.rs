//! Bitcoin output script descriptors: BIP-379 (miniscript), BIP-380 to
//! BIP-387, BIP-389, BIP-390 and BIP-392 (silent payments).
//!
//! A descriptor such as
//! `wpkh([d34db33f/84h/0h/0h]xpub.../<0;1>/*)#checksum` names a set of
//! output scripts: the script type, the keys (with where they came from) and
//! how child keys are derived. [`Descriptor::parse`] reads one,
//! [`Display`](fmt::Display) writes it back in canonical form with its
//! checksum, and [`Descriptor::derive`] produces the scripts (and, through
//! [`DerivedScript::address`], the addresses) of one child index.
//!
//! # What is supported
//!
//! - BIP-380: the checksum ([`checksum`]), key expressions with origins
//!   (`[fingerprint/path]`), hex public keys, WIF private keys, `xpub`/`xprv`
//!   and `tpub`/`tprv` extended keys followed by a derivation path and an
//!   optional final `/*` or `/*h` (`'` is accepted for `h`; `H` is not).
//! - BIP-381 `pk()`, `pkh()`, `sh()`; BIP-382 `wpkh()`, `wsh()`; BIP-383
//!   `multi()`, `sortedmulti()`; BIP-384 `combo()`; BIP-385 `raw()`,
//!   `addr()`; BIP-386 `tr(KEY)` and `tr(KEY,TREE)` with `{A,B}` script
//!   trees, whose leaves may be `pk()`, `pkh()` and BIP-387's `multi_a()` and
//!   `sortedmulti_a()`.
//! - BIP-389 multipath steps (`/<0;1>`): [`Descriptor::multipath_len`]
//!   counts the branches, [`Descriptor::derive`] takes the branch to use and
//!   [`Descriptor::single_descriptors`] expands them.
//! - BIP-386's `rawtr(KEY)` (the key itself as the output key, untweaked).
//! - BIP-390 `musig(KEY,KEY,...)` key expressions inside `tr()` and
//!   `rawtr()`, as the internal key or in leaves: the participants (compressed
//!   keys, which may be extended keys with their own derivation) are derived,
//!   sorted with BIP-327's `KeySort` and aggregated
//!   ([`musig2`]). `musig(...)/NUM/.../*` derives from the
//!   aggregate's BIP-328 synthetic xpub (unhardened steps only, with
//!   extended participants that have no wildcard or multipath step of
//!   their own); breaking those rules fails with [`DescriptorError::Musig`],
//!   and `musig()` elsewhere with [`DescriptorError::Context`].
//!
//! - BIP-379 miniscript below `wsh()` and in `tr()` leaves (see
//!   [`miniscript`]): every fragment and wrapper, type-checked, compiled to
//!   script and written back in canonical form. As in Bitcoin Core, a
//!   miniscript in a descriptor must be sane (non-malleable, needing a
//!   signature, without timelock mixes or duplicate keys, within the
//!   context's resource limits), or it fails with
//!   [`DescriptorError::InsaneMiniscript`]; one that does not type-check
//!   fails with [`DescriptorError::Miniscript`], and miniscript outside
//!   `wsh()` and `tr()` with [`DescriptorError::Context`]. `pk()`, `pkh()`
//!   and `multi()` directly inside `wsh()` (and `pk()`, `pkh()`,
//!   `multi_a()` as `tr()` leaves) are the descriptor fragments, which
//!   produce the same scripts.
//!
//! - BIP-392 `sp()` silent payment descriptors: `sp(KEY)` with an
//!   `spscan`/`spspend` key (bech32m, `tspscan`/`tspspend` on test
//!   networks, optionally with a key origin), and `sp(SCAN,SPEND)` with a
//!   single private scan key (WIF or `xprv`) and any single compressed
//!   spend key, `musig()` included. They name no script:
//!   [`Descriptor::silent_payment_keys`] gives the scan and spend keys and
//!   [`Descriptor::silent_payment_address`] the `sp1`/`tsp1` address
//!   (BIP-352), while [`Descriptor::derive`] fails with
//!   [`DescriptorError::NoScript`]. Breaking BIP-392's rules fails with
//!   [`DescriptorError::SilentPayment`]. The `spscan`/`spspend` payload
//!   follows the 5-bit version `q`, as BIP-352 addresses do (and as
//!   BIP-329's `spscan` example decodes).
//!
//! Unknown fragments fail with [`DescriptorError::UnknownFragment`].
//!
//! # PSBTs
//!
//! [`Descriptor::update_psbt_input`] and [`Descriptor::update_psbt_output`]
//! are the BIP-174 updater: scripts, BIP-32 derivations, taproot fields and
//! the BIP-373 MuSig2 participants of `musig()` keys, as Bitcoin Core writes
//! them. [`Descriptor::finalize_psbt_input`] finalizes an input spending a
//! miniscript (below `wsh()` or in a `tr()` leaf) with Bitcoin Core's
//! satisfier; the generic [`Psbt::finalize_to_slice`] does the same from
//! the scripts alone, decoding them (see below).
//!
//! # From scripts
//!
//! [`Miniscript::from_script`](miniscript::Miniscript::from_script) decodes
//! a script into the miniscript it compiles from (Bitcoin Core's
//! `FromScript`), and [`Descriptor::infer`] gives the descriptor of an
//! output script (Core's `InferDescriptor`), with what an
//! [`InferProvider`] knows about its keys and scripts, falling back to
//! `rawtr()`, `addr()` or `raw()`.
//!
//! [`Psbt::finalize_to_slice`]: crate::psbt::Psbt::finalize_to_slice
//!
//! # Canonical form
//!
//! Writing a descriptor uses `h` for hardened steps, lower-case hex, and
//! appends `#` and the checksum. Keys are written as they were given (a
//! private key stays private; [`Descriptor::to_public`] converts; a hex key
//! inside `tr()` stays x-only or compressed), except that the public form
//! of a WIF key inside `tr()` is x-only (64 hex digits) as Bitcoin Core
//! writes it, and `addr()` segwit addresses in lower case.
//!
//! # Example
//!
//! ```
//! use outscript::descriptor::Descriptor;
//!
//! let d = Descriptor::parse(
//!     "wpkh([ffffffff/13h]xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH/1/2/*)",
//! )
//! .unwrap();
//! assert!(d.is_range());
//! // the first child's script and address (branch 0: there is no multipath)
//! let out = &d.derive(0, 0).unwrap()[0];
//! assert_eq!(out.script_pubkey[..2], [0x00, 0x14]);
//! assert!(out.address("bitcoin").unwrap().starts_with("bc1q"));
//! ```
//!
//! The module needs `alloc`, `bitcoin` and `bip32` (all in the default set):
//! extended keys are a core part of descriptors, so the module is not split
//! into a key-less subset.

pub use crate::Error;

use core::fmt;
use core::fmt::Write as _;
use core::str::FromStr;

use purecrypto::zeroize::Zeroizing;

use crate::base58;
use crate::bip32::{
    ExtendedKey, ExtendedPrivKey, ExtendedPubKey, HARDENED, TPRV, TPUB, XPRV, XPUB,
};
use crate::crypto::secp256k1::{SecpPrivateKey, SecpPublicKey};
use crate::hash::{dsha256, hash160, sha256_once};
use crate::hexstr;
use crate::musig2::{self, KeyAggContext};
use crate::out::{Out, guess_out};
use crate::prelude::*;
use crate::pushbytes::push_bytes;
use crate::taproot::{MAX_TAPROOT_DEPTH, TapLeaf, p2tr_script_pubkey, tap_tree_root};

mod infer;
pub mod miniscript;
mod satisfy;
mod sp;
#[cfg(test)]
mod tests;
mod update;

pub use infer::InferProvider;
pub use sp::SilentPaymentDescriptorKeys;

use infer::{lookup_key, script_key};
pub(crate) use satisfy::psbt_miniscript_witness;

use miniscript::{MiniscriptContext, Ms};

/// Why a descriptor was rejected, inside [`Error::Descriptor`].
///
/// Key and path errors use the crate's general variants instead
/// ([`Error::InvalidKey`], [`Error::InvalidPath`], [`Error::Overflow`],
/// [`Error::BadChecksum`] for a wrong checksum...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DescriptorError {
    /// A character outside BIP-380's character set.
    InvalidCharacter,
    /// The checksum is not 8 characters after a single `#`.
    ChecksumFormat,
    /// Malformed expression: unbalanced parentheses or braces, a missing or
    /// empty argument, or the wrong number of arguments.
    Syntax,
    /// A key expression was found where a script expression is required.
    ExpectedScript,
    /// A script expression was found where a key expression is required.
    ExpectedKey,
    /// The function name is not a descriptor fragment this module knows.
    UnknownFragment,
    /// An invalid miniscript expression (BIP-379): a fragment whose
    /// arguments lack the type properties it requires, a script larger than
    /// its context allows, a malformed timelock or hash, or a miniscript that
    /// is not of type `B` where a script is expected.
    Miniscript,
    /// A known fragment used where it is not allowed (`sh()` inside `sh()`,
    /// `wpkh()` inside `wsh()`, `combo()` below the top level, `multi_a()`
    /// outside `tr()`...).
    Context,
    /// An uncompressed public key in a segwit or taproot context.
    UncompressedKey,
    /// A malformed key origin (`[fingerprint/path]`).
    KeyOrigin,
    /// Derivation steps after a key that is not an extended key.
    KeyDerivation,
    /// A multipath step (`<a;b>`) that is malformed, repeated, or whose
    /// length differs from another key's.
    Multipath,
    /// A threshold that is not a number from 1 to the number of keys.
    Threshold,
    /// Too many (or no) keys for the multisig fragment and context.
    KeyCount,
    /// A P2SH redeem script larger than 520 bytes.
    ScriptSize,
    /// The script tree is deeper than 128 levels.
    TreeDepth,
    /// `combo()` produces several scripts, where one was asked for.
    MultipleScripts,
    /// A `musig()` key expression breaks a BIP-390 rule: derivation after
    /// `musig()` with a participant that is not an extended key, or that
    /// has its own wildcard or multipath step, or with a hardened step.
    Musig,
    /// A valid miniscript that is not sane, which descriptors reject as
    /// Bitcoin Core does: it has malleable witnesses or witnesses without a
    /// signature, mixes height and time timelocks on one spending path, uses
    /// a key twice, may exceed the context's resource limits (ops, stack
    /// size), or cannot be satisfied.
    InsaneMiniscript,
    /// A malformed BIP-392 `sp()` descriptor or key: `sp(KEY)` without an
    /// `spscan`/`spspend` key, `sp(KEY,KEY)` whose scan key is not a single
    /// private key or whose keys are ranged or multipath, an
    /// `spscan`/`spspend` key in the two-key form or outside `sp()`, a
    /// malformed `spscan`/`spspend` encoding; or the silent payment keys of
    /// a descriptor that is not `sp()`.
    SilentPayment,
    /// The descriptor has no script of its own: `sp()` outputs depend on the
    /// inputs of the paying transaction (BIP-352).
    NoScript,
    /// The PSBT input's UTXO, or the PSBT output, does not have the script
    /// the descriptor gives for that branch and index.
    ScriptMismatch,
    /// The signatures, preimages and timelocks at hand satisfy no spending
    /// path of the script without malleability.
    Unsatisfiable,
}

impl fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DescriptorError::InvalidCharacter => "invalid character",
            DescriptorError::ChecksumFormat => "the checksum must be 8 characters after one '#'",
            DescriptorError::Syntax => "malformed expression",
            DescriptorError::ExpectedScript => "expected a script expression",
            DescriptorError::ExpectedKey => "expected a key expression",
            DescriptorError::UnknownFragment => "unknown script expression",
            DescriptorError::Miniscript => "invalid miniscript expression",
            DescriptorError::Context => "script expression not allowed here",
            DescriptorError::UncompressedKey => "uncompressed keys are not allowed here",
            DescriptorError::KeyOrigin => "malformed key origin",
            DescriptorError::KeyDerivation => "only extended keys take derivation steps",
            DescriptorError::Multipath => "malformed or mismatched multipath step",
            DescriptorError::Threshold => "invalid multisig threshold",
            DescriptorError::KeyCount => "invalid number of multisig keys",
            DescriptorError::ScriptSize => "P2SH redeem script larger than 520 bytes",
            DescriptorError::TreeDepth => "script tree deeper than 128 levels",
            DescriptorError::MultipleScripts => "combo() produces several scripts",
            DescriptorError::Musig => "invalid musig() key expression",
            DescriptorError::InsaneMiniscript => "miniscript is not sane",
            DescriptorError::SilentPayment => "invalid sp() silent payment descriptor",
            DescriptorError::NoScript => "sp() descriptors have no fixed script",
            DescriptorError::ScriptMismatch => "the PSBT script is not the descriptor's",
            DescriptorError::Unsatisfiable => "no non-malleable satisfaction is available",
        })
    }
}

impl core::error::Error for DescriptorError {}

fn err<T>(e: DescriptorError) -> Result<T, Error> {
    Err(Error::Descriptor(e))
}

// ---------------------------------------------------------------------------
// Checksum (BIP-380)
// ---------------------------------------------------------------------------

const INPUT_CHARSET: &[u8; 95] = b"0123456789()[],'/*abcdefgh@:$%{}\
IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~\
ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(c: u64, val: u64) -> u64 {
    const GENERATOR: [u64; 5] = [
        0xf5dee51989,
        0xa9fdca3312,
        0x1bab10e32d,
        0x3706b1677a,
        0x644d626ffd,
    ];
    let top = c >> 35;
    let mut c = ((c & 0x7_ffff_ffff) << 5) ^ val;
    for (i, g) in GENERATOR.iter().enumerate() {
        if (top >> i) & 1 != 0 {
            c ^= g;
        }
    }
    c
}

/// The 8-character BIP-380 checksum of a descriptor (without its `#`
/// suffix), as ASCII bytes.
///
/// Fails with [`DescriptorError::InvalidCharacter`] for a character outside
/// the descriptor character set. It does not check that the descriptor
/// parses.
pub fn checksum(desc: &str) -> Result<[u8; 8], Error> {
    let mut c = 1u64;
    let mut cls = 0u64;
    let mut count = 0;
    for ch in desc.bytes() {
        let Some(pos) = INPUT_CHARSET.iter().position(|&x| x == ch) else {
            return err(DescriptorError::InvalidCharacter);
        };
        c = polymod(c, pos as u64 & 31);
        cls = cls * 3 + (pos as u64 >> 5);
        count += 1;
        if count == 3 {
            c = polymod(c, cls);
            cls = 0;
            count = 0;
        }
    }
    if count > 0 {
        c = polymod(c, cls);
    }
    for _ in 0..8 {
        c = polymod(c, 0);
    }
    c ^= 1;
    let mut out = [0u8; 8];
    for (j, o) in out.iter_mut().enumerate() {
        *o = CHECKSUM_CHARSET[((c >> (5 * (7 - j))) & 31) as usize];
    }
    Ok(out)
}

/// Splits `desc#checksum`, verifying the checksum if there is one, and
/// returns the descriptor without it.
fn strip_checksum(s: &str) -> Result<&str, Error> {
    let (body, sum) = match s.split_once('#') {
        Some((b, c)) => (b, Some(c)),
        None => (s, None),
    };
    let computed = checksum(body)?;
    if let Some(sum) = sum {
        if sum.len() != 8 || sum.contains('#') {
            return err(DescriptorError::ChecksumFormat);
        }
        if sum.as_bytes() != computed {
            return Err(Error::BadChecksum);
        }
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Where a key is used, which decides how it is serialized in scripts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum KeyCtx {
    /// Top level and `sh()`: compressed or uncompressed.
    Legacy,
    /// `wpkh()` and below `wsh()`: compressed only.
    Segwit,
    /// Below `tr()`: x-only.
    Tap,
    /// In `sp()`: compressed only, `musig()` and `spscan`/`spspend` keys
    /// allowed.
    Sp,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Wildcard {
    None,
    Normal,
    Hardened,
}

/// The derivation steps after an extended key.
#[derive(Clone, Debug)]
struct Deriv {
    path: Vec<u32>,
    /// A multipath step, inserted before `path[pos]`.
    multi: Option<(usize, Vec<u32>)>,
    wildcard: Wildcard,
}

impl Deriv {
    /// The steps for multipath `branch` and wildcard `index`.
    fn steps(&self, branch: usize, index: u32) -> Result<Vec<u32>, Error> {
        let mut steps = self.path.clone();
        if let Some((pos, alts)) = &self.multi {
            let step = *alts.get(branch).ok_or(Error::IndexOutOfRange)?;
            steps.insert(*pos, step);
        }
        match self.wildcard {
            Wildcard::None => {}
            Wildcard::Normal => steps.push(index),
            Wildcard::Hardened => steps.push(index | HARDENED),
        }
        Ok(steps)
    }

    fn write(&self, out: &mut String) {
        for (i, &step) in self.path.iter().enumerate() {
            if let Some((pos, alts)) = &self.multi
                && *pos == i
            {
                write_multi(out, alts);
            }
            out.push('/');
            write_step(out, step);
        }
        if let Some((pos, alts)) = &self.multi
            && *pos == self.path.len()
        {
            write_multi(out, alts);
        }
        match self.wildcard {
            Wildcard::None => {}
            Wildcard::Normal => out.push_str("/*"),
            Wildcard::Hardened => out.push_str("/*h"),
        }
    }
}

fn write_step(out: &mut String, step: u32) {
    if step >= HARDENED {
        let _ = write!(out, "{}h", step & !HARDENED);
    } else {
        let _ = write!(out, "{step}");
    }
}

fn write_multi(out: &mut String, alts: &[u32]) {
    out.push_str("/<");
    for (i, &a) in alts.iter().enumerate() {
        if i > 0 {
            out.push(';');
        }
        write_step(out, a);
    }
    out.push('>');
}

#[derive(Clone)]
enum KeyKind {
    /// A hex public key (x-only keys are kept as their even-Y point).
    Pub {
        key: SecpPublicKey,
        compressed: bool,
        /// Given as 32 bytes (in `tr()`), and written so.
        xonly: bool,
    },
    /// A WIF private key.
    Wif {
        key: SecpPrivateKey,
        compressed: bool,
        testnet: bool,
    },
    Xpub {
        key: ExtendedPubKey,
        testnet: bool,
        deriv: Deriv,
    },
    Xprv {
        key: ExtendedPrivKey,
        testnet: bool,
        deriv: Deriv,
    },
    /// A BIP-390 `musig()` aggregate of the participant keys, with optional
    /// BIP-328 derivation from the aggregate.
    Musig {
        keys: Vec<Key>,
        deriv: Option<Deriv>,
    },
    /// A BIP-392 `spscan` (or, with the spend secret, `spspend`) key.
    Sp {
        scan: SecpPrivateKey,
        spend: SecpPublicKey,
        spend_secret: Option<SecpPrivateKey>,
        testnet: bool,
    },
}

/// A key expression.
#[derive(Clone)]
struct Key {
    origin: Option<([u8; 4], Vec<u32>)>,
    kind: KeyKind,
    ctx: KeyCtx,
}

/// Parses one path step: digits below 2^31, then `h` or `'` if hardened.
fn parse_step(s: &str) -> Result<u32, Error> {
    let (digits, hardened) = match s.as_bytes().last() {
        Some(b'\'' | b'h') => (&s[..s.len() - 1], true),
        _ => (s, false),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidPath);
    }
    let mut v: u32 = 0;
    for b in digits.bytes() {
        v = v
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b - b'0')))
            .ok_or(Error::Overflow)?;
    }
    if v >= HARDENED {
        return Err(Error::Overflow);
    }
    Ok(if hardened { v | HARDENED } else { v })
}

fn parse_deriv(steps: &[&str]) -> Result<Deriv, Error> {
    let mut d = Deriv {
        path: Vec::new(),
        multi: None,
        wildcard: Wildcard::None,
    };
    for &st in steps {
        if d.wildcard != Wildcard::None {
            // the wildcard must be the last step
            return Err(Error::InvalidPath);
        }
        if let Some(inner) = st.strip_prefix('<') {
            let Some(inner) = inner.strip_suffix('>') else {
                return err(DescriptorError::Multipath);
            };
            if d.multi.is_some() {
                return err(DescriptorError::Multipath);
            }
            let mut alts = Vec::new();
            for a in inner.split(';') {
                let v = parse_step(a).map_err(|e| match e {
                    Error::InvalidPath => Error::Descriptor(DescriptorError::Multipath),
                    e => e,
                })?;
                if alts.contains(&v) {
                    return err(DescriptorError::Multipath);
                }
                alts.push(v);
            }
            if alts.len() < 2 {
                return err(DescriptorError::Multipath);
            }
            d.multi = Some((d.path.len(), alts));
        } else if matches!(st, "*" | "*h" | "*'") {
            d.wildcard = if st == "*" {
                Wildcard::Normal
            } else {
                Wildcard::Hardened
            };
        } else if st.contains(['<', '>', ';']) {
            return err(DescriptorError::Multipath);
        } else {
            d.path.push(parse_step(st)?);
        }
    }
    Ok(d)
}

/// Decodes a WIF private key: the key, whether it is compressed, and
/// whether it is a testnet key.
fn decode_wif(s: &str) -> Option<(SecpPrivateKey, bool, bool)> {
    let mut buf = Zeroizing::new([0u8; 38]);
    let n = base58::decode_to_slice(s, &mut buf[..]).ok()?;
    let (payload, chk) = buf[..n].split_at_checked(n.checked_sub(4)?)?;
    if dsha256(payload)[..4] != *chk {
        return None;
    }
    let testnet = match payload[0] {
        0x80 => false,
        0xef => true,
        _ => return None,
    };
    let compressed = match payload.len() {
        33 => false,
        34 if payload[33] == 0x01 => true,
        _ => return None,
    };
    let secret: &[u8; 32] = payload[1..33].try_into().ok()?;
    let key = SecpPrivateKey::from_bytes(secret).ok()?;
    Some((key, compressed, testnet))
}

fn encode_wif(key: &SecpPrivateKey, compressed: bool, testnet: bool) -> Zeroizing<String> {
    let mut payload = Zeroizing::new([0u8; 38]);
    payload[0] = if testnet { 0xef } else { 0x80 };
    payload[1..33].copy_from_slice(&key.secret_bytes()[..]);
    let mut n = 33;
    if compressed {
        payload[33] = 0x01;
        n = 34;
    }
    let chk = dsha256(&payload[..n]);
    payload[n..n + 4].copy_from_slice(&chk[..4]);
    Zeroizing::new(base58::encode(&payload[..n + 4]))
}

/// Parses the body of `musig(...)...` (after `musig(`): the participants
/// (compressed keys, sorted and aggregated at derivation) and optional
/// BIP-328 derivation steps after the closing parenthesis.
fn parse_musig(body: &str, ctx: KeyCtx) -> Result<Key, Error> {
    if !matches!(ctx, KeyCtx::Tap | KeyCtx::Sp) {
        // outside tr()/rawtr()/sp(), and nested in another musig()
        return err(DescriptorError::Context);
    }
    let mut depth = 0usize;
    let close = body
        .bytes()
        .position(|b| match b {
            b'(' => {
                depth += 1;
                false
            }
            b')' if depth == 0 => true,
            b')' => {
                depth -= 1;
                false
            }
            _ => false,
        })
        .ok_or(Error::Descriptor(DescriptorError::Syntax))?;
    let keys = split_args(&body[..close])?
        .into_iter()
        .map(|k| parse_key(k, KeyCtx::Segwit))
        .collect::<Result<Vec<_>, _>>()?;
    let rest = &body[close + 1..];
    let deriv = if rest.is_empty() {
        None
    } else {
        let Some(steps) = rest.strip_prefix('/') else {
            return err(DescriptorError::Syntax);
        };
        let steps: Vec<&str> = steps.split('/').collect();
        let d = parse_deriv(&steps)?;
        let hardened = d.path.iter().any(|&s| s >= HARDENED)
            || d.multi
                .as_ref()
                .is_some_and(|(_, a)| a.iter().any(|&s| s >= HARDENED))
            || d.wildcard == Wildcard::Hardened;
        // BIP-390: only extended participants without their own wildcard or
        // multipath step, and no hardened step from the aggregate
        let plain = keys.iter().all(|k| {
            matches!(k.kind, KeyKind::Xpub { .. } | KeyKind::Xprv { .. })
                && k.deriv()
                    .is_some_and(|d| d.wildcard == Wildcard::None && d.multi.is_none())
        });
        if hardened || !plain {
            return err(DescriptorError::Musig);
        }
        Some(d)
    };
    Ok(Key {
        origin: None,
        kind: KeyKind::Musig { keys, deriv },
        ctx,
    })
}

fn parse_key(s: &str, ctx: KeyCtx) -> Result<Key, Error> {
    if let Some(body) = s.strip_prefix("musig(") {
        return parse_musig(body, ctx);
    }
    if s.contains(['(', ')', '{', '}']) {
        return err(DescriptorError::ExpectedKey);
    }
    let (origin, rest) = if let Some(r) = s.strip_prefix('[') {
        let Some((inner, rest)) = r.split_once(']') else {
            return err(DescriptorError::KeyOrigin);
        };
        if rest.contains(['[', ']']) {
            return err(DescriptorError::KeyOrigin);
        }
        let mut parts = inner.split('/');
        let fp_hex = parts.next().unwrap_or("");
        let mut fp = [0u8; 4];
        if hexstr::decode_to_slice(fp_hex, &mut fp).is_none() {
            return err(DescriptorError::KeyOrigin);
        }
        let path = parts.map(parse_step).collect::<Result<Vec<_>, _>>()?;
        (Some((fp, path)), rest)
    } else {
        if s.contains(['[', ']']) {
            return err(DescriptorError::KeyOrigin);
        }
        (None, s)
    };
    if rest.is_empty() {
        return err(DescriptorError::Syntax);
    }
    let mut split = rest.split('/');
    let head = split.next().unwrap_or("");
    let steps: Vec<&str> = split.collect();

    let kind = if let Some(sp) = sp::decode_key(head) {
        if ctx != KeyCtx::Sp {
            return err(DescriptorError::SilentPayment);
        }
        if !steps.is_empty() {
            return err(DescriptorError::KeyDerivation);
        }
        sp?
    } else if head.bytes().all(|b| b.is_ascii_hexdigit()) {
        if !steps.is_empty() {
            return err(DescriptorError::KeyDerivation);
        }
        let bytes = hexstr::decode(head).ok_or(Error::InvalidKey)?;
        let xonly = bytes.len() == 32;
        let (key, compressed) = match (bytes.len(), bytes.first()) {
            (32, _) if ctx == KeyCtx::Tap => {
                let mut sec = [0x02u8; 33];
                sec[1..].copy_from_slice(&bytes);
                (SecpPublicKey::from_sec1(&sec), true)
            }
            (33, Some(0x02 | 0x03)) => (SecpPublicKey::from_sec1(&bytes), true),
            (65, Some(0x04)) => (SecpPublicKey::from_sec1(&bytes), false),
            _ => return Err(Error::InvalidKey),
        };
        let key = key.map_err(|_| Error::InvalidKey)?;
        if !compressed && ctx != KeyCtx::Legacy {
            return err(DescriptorError::UncompressedKey);
        }
        KeyKind::Pub {
            key,
            compressed,
            xonly,
        }
    } else if let Some((key, compressed, testnet)) = decode_wif(head) {
        if !steps.is_empty() {
            return err(DescriptorError::KeyDerivation);
        }
        if !compressed && ctx != KeyCtx::Legacy {
            return err(DescriptorError::UncompressedKey);
        }
        KeyKind::Wif {
            key,
            compressed,
            testnet,
        }
    } else {
        let (version, key) = ExtendedKey::decode(head).map_err(|e| match e {
            Error::BadChecksum => Error::BadChecksum,
            _ => Error::InvalidKey,
        })?;
        let deriv = parse_deriv(&steps)?;
        match (version, key) {
            (XPUB | TPUB, ExtendedKey::Public(key)) => KeyKind::Xpub {
                key,
                testnet: version == TPUB,
                deriv,
            },
            (XPRV | TPRV, ExtendedKey::Private(key)) => KeyKind::Xprv {
                key,
                testnet: version == TPRV,
                deriv,
            },
            _ => return Err(Error::VersionMismatch),
        }
    };
    Ok(Key { origin, kind, ctx })
}

impl Key {
    fn deriv(&self) -> Option<&Deriv> {
        match &self.kind {
            KeyKind::Xpub { deriv, .. } | KeyKind::Xprv { deriv, .. } => Some(deriv),
            KeyKind::Musig { deriv, .. } => deriv.as_ref(),
            _ => None,
        }
    }

    /// Calls `f` with this key, then with each `musig()` participant.
    fn visit<'a>(&'a self, f: &mut impl FnMut(&'a Key)) {
        f(self);
        if let KeyKind::Musig { keys, .. } = &self.kind {
            keys.iter().for_each(f);
        }
    }

    fn is_compressed(&self) -> bool {
        match &self.kind {
            KeyKind::Pub { compressed, .. } | KeyKind::Wif { compressed, .. } => *compressed,
            _ => true,
        }
    }

    /// The length of the key in a script.
    fn script_len(&self) -> usize {
        match (self.ctx, self.is_compressed()) {
            (KeyCtx::Tap, _) => 32,
            (_, true) => 33,
            (_, false) => 65,
        }
    }

    /// The public key for multipath `branch` and wildcard `index`.
    fn public_key(&self, branch: usize, index: u32) -> Result<SecpPublicKey, Error> {
        Ok(match &self.kind {
            KeyKind::Pub { key, .. } => key.clone(),
            KeyKind::Wif { key, .. } => key.public_key(),
            KeyKind::Xpub { key, deriv, .. } => key
                .derive_path(deriv.steps(branch, index)?)?
                .public_key()
                .clone(),
            KeyKind::Xprv { key, deriv, .. } => key
                .derive_path(deriv.steps(branch, index)?)?
                .public_key()
                .clone(),
            KeyKind::Sp { spend, .. } => spend.clone(),
            KeyKind::Musig { keys, deriv } => {
                let mut pks = keys
                    .iter()
                    .map(|k| Ok(k.public_key(branch, index)?.serialize_compressed()))
                    .collect::<Result<Vec<_>, Error>>()?;
                musig2::key_sort(&mut pks);
                let mut agg = KeyAggContext::new(&pks)?;
                if let Some(d) = deriv {
                    agg = agg.derive_bip328(d.steps(branch, index)?)?;
                }
                SecpPublicKey::from_sec1(&agg.plain_pubkey())?
            }
        })
    }

    /// The key as it appears in scripts.
    fn script_bytes(&self, branch: usize, index: u32) -> Result<Vec<u8>, Error> {
        let pk = self.public_key(branch, index)?;
        Ok(match (self.ctx, self.is_compressed()) {
            (KeyCtx::Tap, _) => pk.x_only().to_vec(),
            (_, true) => pk.serialize_compressed().to_vec(),
            (_, false) => pk.serialize_uncompressed().to_vec(),
        })
    }

    /// Writes a public key: x-only if `xonly`, else compressed or not.
    fn write_pub(out: &mut String, key: &SecpPublicKey, compressed: bool, xonly: bool) {
        let s = match (xonly, compressed) {
            (true, _) => hexstr::encode(key.x_only()),
            (_, true) => hexstr::encode(key.serialize_compressed()),
            (_, false) => hexstr::encode(key.serialize_uncompressed()),
        };
        out.push_str(&s);
    }

    /// Writes the key; `public` writes private keys as their public form
    /// (without moving hardened steps into the origin).
    fn write(&self, out: &mut String, public: bool) {
        if let Some((fp, path)) = &self.origin {
            out.push('[');
            out.push_str(&hexstr::encode(fp));
            for &step in path {
                out.push('/');
                write_step(out, step);
            }
            out.push(']');
        }
        match &self.kind {
            KeyKind::Pub {
                key,
                compressed,
                xonly,
            } => Key::write_pub(out, key, *compressed, *xonly),
            KeyKind::Wif {
                key,
                compressed,
                testnet,
            } => {
                if public {
                    // as Bitcoin Core, the public key of a WIF key is x-only
                    // in tr()
                    let xonly = self.ctx == KeyCtx::Tap;
                    Key::write_pub(out, &key.public_key(), *compressed, xonly);
                } else {
                    out.push_str(&encode_wif(key, *compressed, *testnet));
                }
            }
            KeyKind::Xpub {
                key,
                testnet,
                deriv,
            } => {
                out.push_str(&key.encode(if *testnet { TPUB } else { XPUB }));
                deriv.write(out);
            }
            KeyKind::Xprv {
                key,
                testnet,
                deriv,
            } => {
                if public {
                    out.push_str(&key.neuter().encode(if *testnet { TPUB } else { XPUB }));
                } else {
                    out.push_str(&key.encode(if *testnet { TPRV } else { XPRV }));
                }
                deriv.write(out);
            }
            KeyKind::Sp {
                scan,
                spend,
                spend_secret,
                testnet,
            } => {
                if public {
                    // the public form leaves the scan secret out: the scan
                    // and spend public keys (not a valid key expression)
                    Key::write_pub(out, &scan.public_key(), true, false);
                    out.push(',');
                    Key::write_pub(out, spend, true, false);
                } else {
                    sp::write_key(out, scan, spend, spend_secret.as_ref(), *testnet);
                }
            }
            KeyKind::Musig { keys, deriv } => {
                out.push_str("musig(");
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    k.write(out, public);
                }
                out.push(')');
                if let Some(d) = deriv {
                    d.write(out);
                }
            }
        }
    }

    /// The public form of the key. An extended private key is derived
    /// along its leading hardened steps (up to a multipath step), which move
    /// into the key origin (BIP-380's normalization).
    fn to_public(&self) -> Result<Key, Error> {
        let kind = match &self.kind {
            KeyKind::Pub { .. } | KeyKind::Xpub { .. } => self.kind.clone(),
            KeyKind::Musig { keys, deriv } => KeyKind::Musig {
                keys: keys.iter().map(Key::to_public).collect::<Result<_, _>>()?,
                deriv: deriv.clone(),
            },
            // spspend becomes spscan: watching needs the scan secret
            KeyKind::Sp {
                scan,
                spend,
                testnet,
                ..
            } => KeyKind::Sp {
                scan: scan.clone(),
                spend: spend.clone(),
                spend_secret: None,
                testnet: *testnet,
            },
            KeyKind::Wif {
                key, compressed, ..
            } => KeyKind::Pub {
                key: key.public_key(),
                compressed: *compressed,
                xonly: self.ctx == KeyCtx::Tap,
            },
            KeyKind::Xprv {
                key,
                testnet,
                deriv,
            } => {
                let prefix = deriv.multi.as_ref().map_or(deriv.path.len(), |(p, _)| *p);
                match deriv.path[..prefix].iter().rposition(|&s| s >= HARDENED) {
                    None => KeyKind::Xpub {
                        key: key.neuter(),
                        testnet: *testnet,
                        deriv: deriv.clone(),
                    },
                    Some(last) => {
                        let hoisted = &deriv.path[..=last];
                        let derived = key.derive_path(hoisted.iter().copied())?;
                        let origin = match &self.origin {
                            Some((fp, path)) => {
                                let mut path = path.clone();
                                path.extend_from_slice(hoisted);
                                (*fp, path)
                            }
                            None => (key.fingerprint(), hoisted.to_vec()),
                        };
                        let deriv = Deriv {
                            path: deriv.path[last + 1..].to_vec(),
                            multi: deriv
                                .multi
                                .as_ref()
                                .map(|(p, alts)| (p - (last + 1), alts.clone())),
                            wildcard: deriv.wildcard,
                        };
                        return Ok(Key {
                            origin: Some(origin),
                            kind: KeyKind::Xpub {
                                key: derived.neuter(),
                                testnet: *testnet,
                                deriv,
                            },
                            ctx: self.ctx,
                        });
                    }
                }
            }
        };
        Ok(Key {
            origin: self.origin.clone(),
            kind,
            ctx: self.ctx,
        })
    }

    /// The key with its multipath step replaced by alternative `branch`.
    fn single(&self, branch: usize) -> Key {
        let mut k = self.clone();
        let deriv = match &mut k.kind {
            KeyKind::Xpub { deriv, .. } | KeyKind::Xprv { deriv, .. } => Some(deriv),
            KeyKind::Musig { keys, deriv } => {
                for p in keys.iter_mut() {
                    *p = p.single(branch);
                }
                deriv.as_mut()
            }
            _ => None,
        };
        if let Some(deriv) = deriv
            && let Some((pos, alts)) = deriv.multi.take()
        {
            deriv.path.insert(pos, alts[branch]);
        }
        k
    }
}

// ---------------------------------------------------------------------------
// Expressions
// ---------------------------------------------------------------------------

/// Where a script expression is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ctx {
    Top,
    Sh,
    Wsh,
    Tap,
}

impl Ctx {
    fn key_ctx(self) -> KeyCtx {
        match self {
            Ctx::Top | Ctx::Sh => KeyCtx::Legacy,
            Ctx::Wsh => KeyCtx::Segwit,
            Ctx::Tap => KeyCtx::Tap,
        }
    }
}

#[derive(Clone)]
enum Node {
    Pk(Key),
    Pkh(Key),
    Wpkh(Key),
    Combo(Key),
    Multi {
        k: u32,
        keys: Vec<Key>,
        sorted: bool,
    },
    MultiA {
        k: u32,
        keys: Vec<Key>,
        sorted: bool,
    },
    Sh(Box<Node>),
    Wsh(Box<Node>),
    Tr(Key, Option<Tree>),
    RawTr(Key),
    Addr(String, Vec<u8>),
    Raw(Vec<u8>),
    /// A sane miniscript, below `wsh()` or in a `tr()` leaf.
    Miniscript(Box<Ms>),
    /// BIP-392 `sp(KEY)` (an `spscan`/`spspend` key) or `sp(SCAN,SPEND)`.
    Sp(Key, Option<Box<Key>>),
}

#[derive(Clone)]
enum Tree {
    Leaf(Box<Node>),
    Branch(Box<Tree>, Box<Tree>),
}

/// Splits `s` at its top-level commas. Fails on unbalanced brackets and on
/// empty arguments.
fn split_args(s: &str) -> Result<Vec<&str>, Error> {
    let mut args = Vec::new();
    let mut stack = Vec::new();
    let mut start = 0;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'(' | b'{' => stack.push(b),
            b')' if stack.pop() != Some(b'(') => return err(DescriptorError::Syntax),
            b'}' if stack.pop() != Some(b'{') => return err(DescriptorError::Syntax),
            b',' if stack.is_empty() => {
                args.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return err(DescriptorError::Syntax);
    }
    args.push(&s[start..]);
    if args.iter().any(|a| a.is_empty()) {
        return err(DescriptorError::Syntax);
    }
    Ok(args)
}

/// Splits `name(args)` into the name and the arguments.
fn split_call(s: &str) -> Result<(&str, Vec<&str>), Error> {
    let Some(open) = s.find('(') else {
        return err(if s.contains(['{', '}', ')', ',']) {
            DescriptorError::Syntax
        } else {
            DescriptorError::ExpectedScript
        });
    };
    let Some(inner) = s[open + 1..].strip_suffix(')') else {
        return err(DescriptorError::Syntax);
    };
    let name = &s[..open];
    // the closing parenthesis must be the one that matches `open`
    let args = split_args(inner)?;
    Ok((name, args))
}

fn one_arg<'a>(args: &[&'a str]) -> Result<&'a str, Error> {
    match args {
        [a] => Ok(a),
        _ => err(DescriptorError::Syntax),
    }
}

fn parse_threshold(s: &str) -> Result<u32, Error> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return err(DescriptorError::Threshold);
    }
    s.parse()
        .map_err(|_| Error::Descriptor(DescriptorError::Threshold))
}

/// The length of a minimal script number push.
fn script_int_len(n: u32) -> usize {
    let mut out = Vec::new();
    push_int(&mut out, n);
    out.len()
}

/// Appends the minimal push of `n`: `OP_0`, `OP_1`..`OP_16`, or a script
/// number.
fn push_int(out: &mut Vec<u8>, n: u32) {
    match n {
        0 => out.push(0x00),
        1..=16 => out.push(0x50 + n as u8),
        _ => {
            let mut bytes = Vec::new();
            let mut v = n;
            while v > 0 {
                bytes.push(v as u8);
                v >>= 8;
            }
            if bytes.last().is_some_and(|b| b & 0x80 != 0) {
                bytes.push(0);
            }
            out.extend_from_slice(&push_bytes(&bytes));
        }
    }
}

/// Parses a miniscript below `wsh()` or in a `tr()` leaf, which must be
/// sane (as Bitcoin Core requires).
fn parse_miniscript(s: &str, ctx: Ctx) -> Result<Node, Error> {
    let mctx = match ctx {
        Ctx::Wsh => MiniscriptContext::P2wsh,
        Ctx::Tap => MiniscriptContext::Tapscript,
        // miniscript is only valid in wsh() and tr()
        Ctx::Top | Ctx::Sh => return err(DescriptorError::Context),
    };
    let node = miniscript::parse(s, mctx)?;
    if !node.is_valid_top_level() {
        return err(DescriptorError::Miniscript);
    }
    if !node.is_sane() {
        return err(DescriptorError::InsaneMiniscript);
    }
    Ok(Node::Miniscript(Box::new(node)))
}

fn parse_script(s: &str, ctx: Ctx) -> Result<Node, Error> {
    if miniscript::is_miniscript(s) {
        return parse_miniscript(s, ctx);
    }
    let (name, args) = split_call(s)?;
    let kctx = ctx.key_ctx();
    let node = match name {
        "pk" => Node::Pk(parse_key(one_arg(&args)?, kctx)?),
        "pkh" => Node::Pkh(parse_key(one_arg(&args)?, kctx)?),
        "wpkh" if matches!(ctx, Ctx::Top | Ctx::Sh) => {
            Node::Wpkh(parse_key(one_arg(&args)?, KeyCtx::Segwit)?)
        }
        "combo" if ctx == Ctx::Top => Node::Combo(parse_key(one_arg(&args)?, kctx)?),
        "sh" if ctx == Ctx::Top => {
            let inner = parse_script(one_arg(&args)?, Ctx::Sh)?;
            if let Node::Multi { k, keys, .. } = &inner {
                let len = script_int_len(*k)
                    + keys.iter().map(|k| 1 + k.script_len()).sum::<usize>()
                    + script_int_len(keys.len() as u32)
                    + 1;
                if len > 520 {
                    return err(DescriptorError::ScriptSize);
                }
            }
            Node::Sh(Box::new(inner))
        }
        "wsh" if matches!(ctx, Ctx::Top | Ctx::Sh) => {
            Node::Wsh(Box::new(parse_script(one_arg(&args)?, Ctx::Wsh)?))
        }
        "multi" | "sortedmulti" | "multi_a" | "sortedmulti_a" => {
            let tap = name.ends_with("_a");
            if tap != (ctx == Ctx::Tap) {
                return err(DescriptorError::Context);
            }
            let Some((k, keys)) = args.split_first() else {
                return err(DescriptorError::Syntax);
            };
            let k = parse_threshold(k)?;
            let keys = keys
                .iter()
                .map(|s| parse_key(s, kctx))
                .collect::<Result<Vec<_>, _>>()?;
            let max = match ctx {
                Ctx::Tap => 999,
                Ctx::Top => 3,
                _ => 20,
            };
            if keys.is_empty() || keys.len() > max {
                return err(DescriptorError::KeyCount);
            }
            if k == 0 || k as usize > keys.len() {
                return err(DescriptorError::Threshold);
            }
            let sorted = name.starts_with("sorted");
            if tap {
                Node::MultiA { k, keys, sorted }
            } else {
                Node::Multi { k, keys, sorted }
            }
        }
        "tr" if ctx == Ctx::Top => {
            let (key, tree) = match args.as_slice() {
                [k] => (k, None),
                [k, t] => (k, Some(parse_tree(t, 0)?)),
                _ => return err(DescriptorError::Syntax),
            };
            Node::Tr(parse_key(key, KeyCtx::Tap)?, tree)
        }
        "rawtr" if ctx == Ctx::Top => Node::RawTr(parse_key(one_arg(&args)?, KeyCtx::Tap)?),
        "sp" if ctx == Ctx::Top => match args.as_slice() {
            [k] => sp::node(parse_key(k, KeyCtx::Sp)?, None)?,
            [scan, spend] => sp::node(
                parse_key(scan, KeyCtx::Sp)?,
                Some(parse_key(spend, KeyCtx::Sp)?),
            )?,
            _ => return err(DescriptorError::Syntax),
        },
        "addr" if ctx == Ctx::Top => {
            let a = one_arg(&args)?;
            let decoded = ["bitcoin", "bitcoin-testnet", "bitcoin-regtest"]
                .iter()
                .find_map(|net| crate::address::decode_bitcoin_based_address(net, a).ok())
                .ok_or(Error::InvalidAddress)?;
            let script = decoded.script.to_vec();
            // bech32 addresses are written in lower case
            let text = if crate::address::witness_program(&script).is_some() {
                a.to_ascii_lowercase()
            } else {
                a.to_string()
            };
            Node::Addr(text, script)
        }
        "raw" if ctx == Ctx::Top => {
            let h = one_arg(&args)?;
            Node::Raw(hexstr::decode(h).ok_or(Error::InvalidData)?)
        }
        "wpkh" | "combo" | "sh" | "wsh" | "tr" | "rawtr" | "addr" | "raw" | "sp" => {
            return err(DescriptorError::Context);
        }
        _ => return err(DescriptorError::UnknownFragment),
    };
    Ok(node)
}

fn parse_tree(s: &str, depth: usize) -> Result<Tree, Error> {
    if depth > MAX_TAPROOT_DEPTH {
        return err(DescriptorError::TreeDepth);
    }
    if let Some(inner) = s.strip_prefix('{') {
        let Some(inner) = inner.strip_suffix('}') else {
            return err(DescriptorError::Syntax);
        };
        let args = split_args(inner)?;
        let [a, b] = args.as_slice() else {
            return err(DescriptorError::Syntax);
        };
        Ok(Tree::Branch(
            Box::new(parse_tree(a, depth + 1)?),
            Box::new(parse_tree(b, depth + 1)?),
        ))
    } else {
        Ok(Tree::Leaf(Box::new(parse_script(s, Ctx::Tap)?)))
    }
}

impl Tree {
    fn for_each_key<'a>(&'a self, f: &mut impl FnMut(&'a Key)) {
        match self {
            Tree::Leaf(n) => n.for_each_key(f),
            Tree::Branch(a, b) => {
                a.for_each_key(f);
                b.for_each_key(f);
            }
        }
    }

    fn map_keys(&self, f: &mut impl FnMut(&Key) -> Result<Key, Error>) -> Result<Tree, Error> {
        Ok(match self {
            Tree::Leaf(n) => Tree::Leaf(Box::new(n.map_keys(f)?)),
            Tree::Branch(a, b) => Tree::Branch(Box::new(a.map_keys(f)?), Box::new(b.map_keys(f)?)),
        })
    }

    fn write(&self, out: &mut String, public: bool) {
        match self {
            Tree::Leaf(n) => n.write(out, public),
            Tree::Branch(a, b) => {
                out.push('{');
                a.write(out, public);
                out.push(',');
                b.write(out, public);
                out.push('}');
            }
        }
    }

    /// The leaves in depth-first order, with their depths.
    fn leaves(
        &self,
        depth: u8,
        branch: usize,
        index: u32,
        out: &mut Vec<(u8, Vec<u8>)>,
    ) -> Result<(), Error> {
        match self {
            Tree::Leaf(n) => out.push((depth, n.script(branch, index)?)),
            Tree::Branch(a, b) => {
                a.leaves(depth + 1, branch, index, out)?;
                b.leaves(depth + 1, branch, index, out)?;
            }
        }
        Ok(())
    }
}

impl Node {
    /// Calls `f` with every key, `musig()` participants included.
    fn for_each_key<'a>(&'a self, f: &mut impl FnMut(&'a Key)) {
        match self {
            Node::Pk(k) | Node::Pkh(k) | Node::Wpkh(k) | Node::Combo(k) | Node::RawTr(k) => {
                k.visit(f)
            }
            Node::Multi { keys, .. } | Node::MultiA { keys, .. } => {
                keys.iter().for_each(|k| k.visit(f))
            }
            Node::Sh(n) | Node::Wsh(n) => n.for_each_key(f),
            Node::Tr(k, tree) => {
                k.visit(f);
                if let Some(t) = tree {
                    t.for_each_key(f);
                }
            }
            Node::Miniscript(m) => m.for_each_key(f),
            Node::Sp(scan, spend) => {
                scan.visit(f);
                if let Some(k) = spend {
                    k.visit(f);
                }
            }
            Node::Addr(..) | Node::Raw(_) => {}
        }
    }

    fn map_keys(&self, f: &mut impl FnMut(&Key) -> Result<Key, Error>) -> Result<Node, Error> {
        Ok(match self {
            Node::Pk(k) => Node::Pk(f(k)?),
            Node::Pkh(k) => Node::Pkh(f(k)?),
            Node::Wpkh(k) => Node::Wpkh(f(k)?),
            Node::Combo(k) => Node::Combo(f(k)?),
            Node::Multi { k, keys, sorted } => Node::Multi {
                k: *k,
                keys: keys.iter().map(&mut *f).collect::<Result<_, _>>()?,
                sorted: *sorted,
            },
            Node::MultiA { k, keys, sorted } => Node::MultiA {
                k: *k,
                keys: keys.iter().map(&mut *f).collect::<Result<_, _>>()?,
                sorted: *sorted,
            },
            Node::Sh(n) => Node::Sh(Box::new(n.map_keys(f)?)),
            Node::Wsh(n) => Node::Wsh(Box::new(n.map_keys(f)?)),
            Node::Tr(k, tree) => Node::Tr(
                f(k)?,
                match tree {
                    Some(t) => Some(t.map_keys(f)?),
                    None => None,
                },
            ),
            Node::RawTr(k) => Node::RawTr(f(k)?),
            Node::Addr(a, s) => Node::Addr(a.clone(), s.clone()),
            Node::Raw(s) => Node::Raw(s.clone()),
            Node::Miniscript(m) => Node::Miniscript(Box::new(m.map_keys(f)?)),
            Node::Sp(scan, spend) => Node::Sp(
                f(scan)?,
                match spend {
                    Some(k) => Some(Box::new(f(k)?)),
                    None => None,
                },
            ),
        })
    }

    fn write(&self, out: &mut String, public: bool) {
        let call = |out: &mut String, name: &str, keys: &[&Key]| {
            out.push_str(name);
            out.push('(');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                k.write(out, public);
            }
            out.push(')');
        };
        match self {
            Node::Pk(k) => call(out, "pk", &[k]),
            Node::Pkh(k) => call(out, "pkh", &[k]),
            Node::Wpkh(k) => call(out, "wpkh", &[k]),
            Node::Combo(k) => call(out, "combo", &[k]),
            Node::RawTr(k) => call(out, "rawtr", &[k]),
            Node::Multi { k, keys, sorted } | Node::MultiA { k, keys, sorted } => {
                let tap = matches!(self, Node::MultiA { .. });
                out.push_str(match (sorted, tap) {
                    (false, false) => "multi(",
                    (true, false) => "sortedmulti(",
                    (false, true) => "multi_a(",
                    (true, true) => "sortedmulti_a(",
                });
                let _ = write!(out, "{k}");
                for key in keys {
                    out.push(',');
                    key.write(out, public);
                }
                out.push(')');
            }
            Node::Sh(n) | Node::Wsh(n) => {
                out.push_str(if matches!(self, Node::Sh(_)) {
                    "sh("
                } else {
                    "wsh("
                });
                n.write(out, public);
                out.push(')');
            }
            Node::Tr(k, tree) => {
                out.push_str("tr(");
                k.write(out, public);
                if let Some(t) = tree {
                    out.push(',');
                    t.write(out, public);
                }
                out.push(')');
            }
            Node::Addr(a, _) => {
                out.push_str("addr(");
                out.push_str(a);
                out.push(')');
            }
            Node::Raw(s) => {
                out.push_str("raw(");
                out.push_str(&hexstr::encode(s));
                out.push(')');
            }
            Node::Miniscript(m) => m.write(out, public),
            Node::Sp(scan, spend) => match spend {
                Some(k) => call(out, "sp", &[scan, k.as_ref()]),
                None => call(out, "sp", &[scan]),
            },
        }
    }

    /// The script of this expression (`combo()` excluded).
    fn script(&self, branch: usize, index: u32) -> Result<Vec<u8>, Error> {
        Ok(match self {
            Node::Pk(k) => {
                let mut s = push_bytes(&k.script_bytes(branch, index)?);
                s.push(0xac); // OP_CHECKSIG
                s
            }
            Node::Pkh(k) => p2pkh(&hash160(&k.script_bytes(branch, index)?)),
            Node::Wpkh(k) => p2wpkh(&hash160(&k.script_bytes(branch, index)?)),
            Node::Multi { k, keys, sorted } | Node::MultiA { k, keys, sorted } => {
                let mut ks = keys
                    .iter()
                    .map(|key| key.script_bytes(branch, index))
                    .collect::<Result<Vec<_>, _>>()?;
                if *sorted {
                    ks.sort();
                }
                let mut s = Vec::new();
                if matches!(self, Node::Multi { .. }) {
                    push_int(&mut s, *k);
                    for key in &ks {
                        s.extend_from_slice(&push_bytes(key));
                    }
                    push_int(&mut s, ks.len() as u32);
                    s.push(0xae); // OP_CHECKMULTISIG
                } else {
                    for (i, key) in ks.iter().enumerate() {
                        s.extend_from_slice(&push_bytes(key));
                        // OP_CHECKSIG, then OP_CHECKSIGADD
                        s.push(if i == 0 { 0xac } else { 0xba });
                    }
                    push_int(&mut s, *k);
                    s.push(0x9c); // OP_NUMEQUAL
                }
                s
            }
            Node::Sh(n) => p2sh(&hash160(&n.script(branch, index)?)),
            Node::Wsh(n) => p2wsh(&sha256_once(&n.script(branch, index)?)),
            Node::Tr(k, tree) => {
                let internal = k.public_key(branch, index)?.x_only();
                let mut leaves = Vec::new();
                if let Some(t) = tree {
                    t.leaves(0, branch, index, &mut leaves)?;
                }
                p2tr(&internal, &leaves)?.to_vec()
            }
            Node::RawTr(k) => {
                let mut s = vec![0x51, 0x20];
                s.extend_from_slice(&k.public_key(branch, index)?.x_only());
                s
            }
            Node::Addr(_, s) | Node::Raw(s) => s.clone(),
            Node::Miniscript(m) => m.script(branch, index)?,
            Node::Sp(..) => return err(DescriptorError::NoScript),
            Node::Combo(_) => return err(DescriptorError::MultipleScripts),
        })
    }
}

fn p2pkh(hash: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(hash);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

fn p2wpkh(hash: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(hash);
    s
}

fn p2sh(hash: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0xa9, 0x14];
    s.extend_from_slice(hash);
    s.push(0x87);
    s
}

fn p2wsh(hash: &[u8; 32]) -> Vec<u8> {
    let mut s = vec![0x00, 0x20];
    s.extend_from_slice(hash);
    s
}

fn p2tr(internal: &[u8; 32], leaves: &[(u8, Vec<u8>)]) -> Result<[u8; 34], Error> {
    if leaves.is_empty() {
        return p2tr_script_pubkey(internal, None);
    }
    let tap: Vec<TapLeaf<'_>> = leaves.iter().map(|(d, s)| TapLeaf::new(*d, s)).collect();
    let root = tap_tree_root(&tap)?;
    p2tr_script_pubkey(internal, Some(&root))
}

// ---------------------------------------------------------------------------
// Descriptor
// ---------------------------------------------------------------------------

/// A parsed output script descriptor (see the [module](self) documentation).
///
/// [`Display`](fmt::Display) writes the canonical form followed by `#` and
/// the checksum, private keys included; [`Debug`](fmt::Debug) writes the
/// public form, so it never shows a secret.
#[derive(Clone)]
pub struct Descriptor {
    node: Node,
}

/// The scripts of one derived output.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DerivedScript {
    /// The output script.
    pub script_pubkey: Vec<u8>,
    /// For `sh()`: the redeem script.
    pub redeem_script: Option<Vec<u8>>,
    /// For `wsh()` and `sh(wsh())`: the witness script.
    pub witness_script: Option<Vec<u8>>,
    /// For `tr()`: the x-only internal key.
    pub internal_key: Option<[u8; 32]>,
    /// For `tr()`: the tapscript leaves, depth-first, with their depths (as
    /// [`TapLeaf`] takes them).
    pub tap_leaves: Vec<(u8, Vec<u8>)>,
}

impl DerivedScript {
    fn new(script_pubkey: Vec<u8>) -> Self {
        DerivedScript {
            script_pubkey,
            redeem_script: None,
            witness_script: None,
            internal_key: None,
            tap_leaves: Vec::new(),
        }
    }

    /// The output as an [`Out`], its format recognized by
    /// [`guess_out`] (`p2pkh`, `p2sh`, `p2wpkh`, `p2wsh`, `p2tr`, `p2pk`...).
    pub fn out(&self) -> Out {
        guess_out(&self.script_pubkey, None)
    }

    /// The address of the output on `network` (`bitcoin`,
    /// `bitcoin-testnet`, `bitcoin-regtest`, or another Bitcoin-like network
    /// of [`encode_address_to_slice`](crate::encode_address_to_slice)).
    /// Outputs without an address (`pk()`, bare `multi()`, most `raw()`)
    /// fail with [`Error::UnsupportedFormat`].
    pub fn address(&self, network: &str) -> Result<String, Error> {
        self.out().address(&[network])
    }
}

impl Descriptor {
    /// Parses a descriptor, with or without its `#checksum` (which is
    /// verified when present).
    pub fn parse(s: &str) -> Result<Descriptor, Error> {
        let body = strip_checksum(s)?;
        let node = parse_script(body, Ctx::Top)?;
        // BIP-389: every multipath step has the same number of branches
        let mut len = None;
        let mut mismatch = false;
        node.for_each_key(&mut |k| {
            if let Some((_, alts)) = k.deriv().and_then(|d| d.multi.as_ref()) {
                if len.is_some_and(|l| l != alts.len()) {
                    mismatch = true;
                }
                len = Some(alts.len());
            }
        });
        if mismatch {
            return err(DescriptorError::Multipath);
        }
        Ok(Descriptor { node })
    }

    fn body(&self, public: bool) -> String {
        let mut s = String::new();
        self.node.write(&mut s, public);
        s
    }

    /// The canonical form without the checksum.
    pub fn to_string_without_checksum(&self) -> String {
        self.body(false)
    }

    /// Whether the descriptor has a wildcard (`/*`), so that
    /// [`derive`](Self::derive) produces a different output per index.
    pub fn is_range(&self) -> bool {
        let mut range = false;
        self.node.for_each_key(&mut |k| {
            range |= k.deriv().is_some_and(|d| d.wildcard != Wildcard::None);
        });
        range
    }

    /// The number of BIP-389 multipath branches: 1 without a multipath step.
    pub fn multipath_len(&self) -> usize {
        let mut len = 1;
        self.node.for_each_key(&mut |k| {
            if let Some((_, alts)) = k.deriv().and_then(|d| d.multi.as_ref()) {
                len = alts.len();
            }
        });
        len
    }

    /// The descriptors a multipath descriptor stands for, one per branch
    /// (BIP-389): the first is conventionally for receiving, the second for
    /// change. A descriptor without a multipath step gives itself.
    pub fn single_descriptors(&self) -> Vec<Descriptor> {
        (0..self.multipath_len())
            .map(|b| Descriptor {
                node: self
                    .node
                    .map_keys(&mut |k| Ok(k.single(b)))
                    .expect("no failure"),
            })
            .collect()
    }

    /// Whether any key is a private key (WIF, `xprv`/`tprv`, or the
    /// `spscan`/`spspend` keys of `sp()`, which hold the scan secret).
    pub fn has_private_keys(&self) -> bool {
        let mut private = false;
        self.node.for_each_key(&mut |k| {
            private |= matches!(
                k.kind,
                KeyKind::Wif { .. } | KeyKind::Xprv { .. } | KeyKind::Sp { .. }
            );
        });
        private
    }

    /// The descriptor with every private key replaced by its public key.
    ///
    /// As BIP-380 asks, an `xprv` is first derived along its hardened steps
    /// (those before any multipath step), and those steps move into its key
    /// origin: `pkh(xprv.../1h/0)` becomes `pkh([fingerprint/1h]xpub.../0)`.
    /// Hardened steps after a multipath step, or a hardened wildcard, stay
    /// on the `xpub`, which then cannot derive them.
    ///
    /// An `sp()` descriptor keeps its scan secret, which watching for
    /// payments needs (BIP-392): `sp(spspend...)` becomes `sp(spscan...)`,
    /// and `sp(SCAN,SPEND)` keeps its private scan key.
    pub fn to_public(&self) -> Result<Descriptor, Error> {
        let node = match &self.node {
            Node::Sp(scan, Some(spend)) => {
                Node::Sp(scan.clone(), Some(Box::new(spend.to_public()?)))
            }
            n => n.map_keys(&mut Key::to_public)?,
        };
        Ok(Descriptor { node })
    }

    /// The outputs for multipath `branch` (0 without a multipath step) and
    /// wildcard `index` (ignored by a descriptor without a wildcard).
    ///
    /// Gives one output, except for `combo()`: P2PK and P2PKH, then P2WPKH
    /// and P2SH-P2WPKH for a compressed key.
    ///
    /// Fails with [`Error::IndexOutOfRange`] for a branch beyond
    /// [`multipath_len`](Self::multipath_len) or an index of 2^31 or more,
    /// with [`Error::HardenedFromPublic`] for a hardened step under an
    /// `xpub`, and with [`DescriptorError::NoScript`] for `sp()`.
    pub fn derive(&self, branch: usize, index: u32) -> Result<Vec<DerivedScript>, Error> {
        if branch >= self.multipath_len() || index >= HARDENED {
            return Err(Error::IndexOutOfRange);
        }
        let (b, i) = (branch, index);
        Ok(match &self.node {
            Node::Combo(k) => {
                let key = k.script_bytes(b, i)?;
                let h = hash160(&key);
                let mut pk = push_bytes(&key);
                pk.push(0xac);
                let mut outs = vec![DerivedScript::new(pk), DerivedScript::new(p2pkh(&h))];
                if k.is_compressed() {
                    let w = p2wpkh(&h);
                    outs.push(DerivedScript::new(w.clone()));
                    let mut sh = DerivedScript::new(p2sh(&hash160(&w)));
                    sh.redeem_script = Some(w);
                    outs.push(sh);
                }
                outs
            }
            Node::Sh(inner) => {
                let redeem = inner.script(b, i)?;
                let mut d = DerivedScript::new(p2sh(&hash160(&redeem)));
                if let Node::Wsh(ws) = &**inner {
                    d.witness_script = Some(ws.script(b, i)?);
                }
                d.redeem_script = Some(redeem);
                vec![d]
            }
            Node::Wsh(inner) => {
                let ws = inner.script(b, i)?;
                let mut d = DerivedScript::new(p2wsh(&sha256_once(&ws)));
                d.witness_script = Some(ws);
                vec![d]
            }
            Node::Tr(k, tree) => {
                let internal = k.public_key(b, i)?.x_only();
                let mut leaves = Vec::new();
                if let Some(t) = tree {
                    t.leaves(0, b, i, &mut leaves)?;
                }
                let mut d = DerivedScript::new(p2tr(&internal, &leaves)?.to_vec());
                d.internal_key = Some(internal);
                d.tap_leaves = leaves;
                vec![d]
            }
            n => vec![DerivedScript::new(n.script(b, i)?)],
        })
    }

    /// The output script for `branch` and `index`, as
    /// [`derive`](Self::derive) gives it. Fails with
    /// [`DescriptorError::MultipleScripts`] for `combo()`.
    pub fn script_pubkey(&self, branch: usize, index: u32) -> Result<Vec<u8>, Error> {
        if matches!(self.node, Node::Combo(_)) {
            return err(DescriptorError::MultipleScripts);
        }
        let mut d = self.derive(branch, index)?;
        Ok(d.remove(0).script_pubkey)
    }

    /// The address of the output for `branch` and `index` on `network` (see
    /// [`DerivedScript::address`]).
    pub fn address(&self, network: &str, branch: usize, index: u32) -> Result<String, Error> {
        let spk = self.script_pubkey(branch, index)?;
        guess_out(&spk, None).address(&[network])
    }
}

impl fmt::Display for Descriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let body = Zeroizing::new(self.body(false));
        let sum = checksum(&body).map_err(|_| fmt::Error)?;
        f.write_str(&body)?;
        f.write_str("#")?;
        f.write_str(core::str::from_utf8(&sum).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for Descriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Descriptor").field(&self.body(true)).finish()
    }
}

impl FromStr for Descriptor {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        Descriptor::parse(s)
    }
}
