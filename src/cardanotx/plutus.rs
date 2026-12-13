//! Plutus at the transaction-format level: Plutus data, scripts, datums,
//! redeemers, and the script data hash (`script_integrity_hash`) that binds
//! them, the redeemers and the cost models to the body. Scripts are not
//! evaluated.
//!
//! The encodings are those of the Conway CDDL (`cardano-ledger`,
//! `eras/conway/impl/cddl/data/conway.cddl`) and of `plutus-core`'s
//! `PlutusCore.Data`.

use crate::prelude::*;

use super::Error;
use super::fields::CardanoNativeScript;
use crate::cbor::{Cbor, MAX_DEPTH, read_head, scan_item, write_head};
use crate::hash::{blake2b_256, blake2b224};

/// A Plutus language version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum CardanoPlutusVersion {
    /// Plutus V1 (Alonzo).
    V1,
    /// Plutus V2 (Babbage).
    V2,
    /// Plutus V3 (Conway).
    V3,
}

impl CardanoPlutusVersion {
    /// The language id, as cost models and language views number them: 0
    /// for V1, 1 for V2, 2 for V3.
    pub fn language_id(self) -> u8 {
        match self {
            CardanoPlutusVersion::V1 => 0,
            CardanoPlutusVersion::V2 => 1,
            CardanoPlutusVersion::V3 => 2,
        }
    }

    /// The byte put in front of a script of this version to hash it, also
    /// its kind in a script reference: 1 for V1, 2 for V2, 3 for V3.
    pub fn script_tag(self) -> u8 {
        self.language_id() + 1
    }

    /// The witness-set key of scripts of this version: 3, 6 and 7.
    pub(super) fn witness_key(self) -> u64 {
        match self {
            CardanoPlutusVersion::V1 => 3,
            CardanoPlutusVersion::V2 => 6,
            CardanoPlutusVersion::V3 => 7,
        }
    }

    fn from_script_tag(tag: u64) -> Option<Self> {
        match tag {
            1 => Some(CardanoPlutusVersion::V1),
            2 => Some(CardanoPlutusVersion::V2),
            3 => Some(CardanoPlutusVersion::V3),
            _ => None,
        }
    }

    pub(super) fn from_witness_key(key: u64) -> Option<Self> {
        match key {
            3 => Some(CardanoPlutusVersion::V1),
            6 => Some(CardanoPlutusVersion::V2),
            7 => Some(CardanoPlutusVersion::V3),
            _ => None,
        }
    }
}

/// A Plutus script: its version and its bytes, the content of the byte
/// string the witness set holds (the flat-encoded program, which tools such
/// as `cardano-cli` wrap in one more CBOR byte string: that wrapping is part
/// of the bytes, and of what is hashed).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CardanoPlutusScript {
    /// The language version.
    pub version: CardanoPlutusVersion,
    /// The script bytes.
    pub bytes: Vec<u8>,
}

impl CardanoPlutusScript {
    /// The script of `version` with these bytes.
    pub fn new(version: CardanoPlutusVersion, bytes: impl Into<Vec<u8>>) -> CardanoPlutusScript {
        CardanoPlutusScript {
            version,
            bytes: bytes.into(),
        }
    }

    /// The script hash: blake2b-224 of the version's tag
    /// ([`CardanoPlutusVersion::script_tag`]) followed by the bytes. This is
    /// the hash of a script address or credential, and the policy id of
    /// tokens it mints.
    pub fn hash(&self) -> [u8; 28] {
        let mut data = Vec::with_capacity(self.bytes.len() + 1);
        data.push(self.version.script_tag());
        data.extend_from_slice(&self.bytes);
        blake2b224(&data)
    }
}

/// A script of any language, as a script reference holds it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CardanoScript {
    /// A native script: `[0, native_script]`.
    Native(CardanoNativeScript),
    /// A Plutus script: `[1 / 2 / 3, bytes]`.
    Plutus(CardanoPlutusScript),
}

impl CardanoScript {
    /// The script hash (see [`CardanoNativeScript::hash`] and
    /// [`CardanoPlutusScript::hash`]).
    pub fn hash(&self) -> [u8; 28] {
        match self {
            CardanoScript::Native(s) => s.hash(),
            CardanoScript::Plutus(s) => s.hash(),
        }
    }

    /// The `script` encoding: `[kind, script]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_cbor().encode()
    }

    fn to_cbor(&self) -> Cbor {
        Cbor::Array(match self {
            CardanoScript::Native(s) => vec![Cbor::Uint(0), s.to_cbor()],
            CardanoScript::Plutus(s) => vec![
                Cbor::Uint(s.version.script_tag().into()),
                Cbor::Bytes(s.bytes.clone()),
            ],
        })
    }

    /// Decodes a `script`, `None` unless it is one this crate writes the
    /// same way.
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (c, len) = Cbor::decode(bytes).ok()?;
        if len != bytes.len() {
            return None;
        }
        let script = match c.as_array()? {
            [kind, script] => match kind.as_uint()? {
                0 => CardanoScript::Native(CardanoNativeScript::from_cbor(script)?),
                tag => CardanoScript::Plutus(CardanoPlutusScript::new(
                    CardanoPlutusVersion::from_script_tag(tag)?,
                    script.as_bytes()?,
                )),
            },
            _ => return None,
        };
        // a native script written otherwise would hash otherwise
        (script.to_bytes() == bytes).then_some(script)
    }
}

/// The CBOR tag of embedded CBOR (`#6.24`), around inline datums and
/// script references.
const EMBEDDED_CBOR: u64 = 24;

/// The datum of an output: its hash, or the datum itself (inline, since
/// Babbage).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CardanoDatum {
    /// The blake2b-256 hash of the datum, which the spending transaction
    /// supplies in its witness set.
    Hash([u8; 32]),
    /// The CBOR encoding of the Plutus data, as it is written (and hashed).
    Inline(Vec<u8>),
}

impl CardanoDatum {
    /// An inline datum of `data`, in its canonical encoding.
    pub fn inline(data: &CardanoPlutusData) -> CardanoDatum {
        CardanoDatum::Inline(data.to_bytes())
    }

    /// The datum hash: the hash itself, or that of the inline datum's
    /// bytes.
    pub fn hash(&self) -> [u8; 32] {
        match self {
            CardanoDatum::Hash(h) => *h,
            CardanoDatum::Inline(bytes) => blake2b_256(bytes),
        }
    }
}

/// What an output may carry besides its address and value, since Alonzo
/// (datum hash) and Babbage (inline datum, script reference), and the form
/// it is written in.
///
/// An output is written in the legacy array form `[address, value, ?
/// datum_hash]` when it can be and [`map_form`](Self::map_form) is not set,
/// and in the post-Alonzo map form `{0: address, 1: value, ? 2: datum, ? 3:
/// script_ref}` otherwise (an inline datum or a script reference need it).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CardanoOutputExtra {
    /// The datum, for an output locked by a Plutus script.
    pub datum: Option<CardanoDatum>,
    /// A script that transactions may use by referring to the output.
    pub script_ref: Option<CardanoScript>,
    /// Whether the output is written in the map form even when the array
    /// form would do. Set for an output parsed in the map form.
    pub map_form: bool,
}

impl CardanoOutputExtra {
    /// An extra with `datum`.
    pub fn with_datum(datum: CardanoDatum) -> CardanoOutputExtra {
        CardanoOutputExtra {
            datum: Some(datum),
            ..CardanoOutputExtra::default()
        }
    }

    /// Adds a script reference.
    #[must_use]
    pub fn and_script_ref(mut self, script: CardanoScript) -> CardanoOutputExtra {
        self.script_ref = Some(script);
        self
    }

    /// Writes the output in the map form.
    #[must_use]
    pub fn in_map_form(mut self) -> CardanoOutputExtra {
        self.map_form = true;
        self
    }

    pub(super) fn is_empty(&self) -> bool {
        self.datum.is_none() && self.script_ref.is_none() && !self.map_form
    }

    /// Whether the output is written in the map form.
    pub(super) fn needs_map(&self) -> bool {
        self.map_form
            || self.script_ref.is_some()
            || matches!(self.datum, Some(CardanoDatum::Inline(_)))
    }

    /// The map entries 2 and 3 of an output.
    pub(super) fn entries(&self) -> Vec<(Cbor, Cbor)> {
        let mut entries = Vec::new();
        match &self.datum {
            Some(CardanoDatum::Hash(h)) => entries.push((
                Cbor::Uint(2),
                Cbor::Array(vec![Cbor::Uint(0), Cbor::Bytes(h.to_vec())]),
            )),
            Some(CardanoDatum::Inline(bytes)) => entries.push((
                Cbor::Uint(2),
                Cbor::Array(vec![
                    Cbor::Uint(1),
                    Cbor::Tag(EMBEDDED_CBOR, Box::new(Cbor::Bytes(bytes.clone()))),
                ]),
            )),
            None => {}
        }
        if let Some(script) = &self.script_ref {
            entries.push((
                Cbor::Uint(3),
                Cbor::Tag(EMBEDDED_CBOR, Box::new(Cbor::Bytes(script.to_bytes()))),
            ));
        }
        entries
    }

    /// Decodes a `datum_option`.
    pub(super) fn datum_from_cbor(c: &Cbor) -> Option<CardanoDatum> {
        match c.as_array()? {
            [kind, value] => match (kind.as_uint()?, value) {
                (0, h) => Some(CardanoDatum::Hash(h.as_bytes()?.try_into().ok()?)),
                (1, Cbor::Tag(EMBEDDED_CBOR, bytes)) => {
                    let bytes = bytes.as_bytes()?;
                    // it must be one data item
                    let mut pos = 0;
                    scan_item(bytes, &mut pos).ok()?;
                    (pos == bytes.len()).then(|| CardanoDatum::Inline(bytes.to_vec()))
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// Decodes a `script_ref`.
    pub(super) fn script_from_cbor(c: &Cbor) -> Option<CardanoScript> {
        match c {
            Cbor::Tag(EMBEDDED_CBOR, bytes) => CardanoScript::from_bytes(bytes.as_bytes()?),
            _ => None,
        }
    }
}

/// An integer of any size, as Plutus data holds them: a sign and a
/// big-endian magnitude.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct CardanoBigInt {
    negative: bool,
    /// Without leading zeros; empty for zero.
    magnitude: Vec<u8>,
}

impl CardanoBigInt {
    /// The integer `-magnitude` if `negative`, `magnitude` otherwise, from
    /// its big-endian bytes (leading zeros are fine).
    pub fn from_be_bytes(negative: bool, magnitude: &[u8]) -> CardanoBigInt {
        let start = magnitude
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(magnitude.len());
        let magnitude = magnitude[start..].to_vec();
        CardanoBigInt {
            negative: negative && !magnitude.is_empty(),
            magnitude,
        }
    }

    /// Whether the integer is below zero.
    pub fn is_negative(&self) -> bool {
        self.negative
    }

    /// The absolute value, big-endian, without leading zeros (empty for
    /// zero).
    pub fn magnitude(&self) -> &[u8] {
        &self.magnitude
    }

    /// The value, if it fits.
    pub fn to_i128(&self) -> Option<i128> {
        if self.magnitude.len() > 16 {
            return None;
        }
        let mut be = [0u8; 16];
        be[16 - self.magnitude.len()..].copy_from_slice(&self.magnitude);
        let m = u128::from_be_bytes(be);
        if self.negative {
            0i128.checked_sub_unsigned(m)
        } else {
            i128::try_from(m).ok()
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        if self.magnitude.len() <= 8 && !self.negative {
            write_head(out, 0, be_u64(&self.magnitude));
            return;
        }
        if self.negative {
            // -1 - n
            let n = sub_one(&self.magnitude);
            if n.len() <= 8 {
                write_head(out, 1, be_u64(&n));
            } else {
                write_head(out, 6, 3);
                write_bounded_bytes(out, &n);
            }
            return;
        }
        write_head(out, 6, 2);
        write_bounded_bytes(out, &self.magnitude);
    }
}

fn be_u64(be: &[u8]) -> u64 {
    be.iter().fold(0, |v, &b| (v << 8) | u64::from(b))
}

/// `be - 1`, for `be` above zero, without leading zeros.
fn sub_one(be: &[u8]) -> Vec<u8> {
    let mut out = be.to_vec();
    for b in out.iter_mut().rev() {
        let (v, borrow) = b.overflowing_sub(1);
        *b = v;
        if !borrow {
            break;
        }
    }
    CardanoBigInt::from_be_bytes(false, &out).magnitude
}

/// `be + 1`.
fn add_one(be: &[u8]) -> Vec<u8> {
    let mut out = be.to_vec();
    for b in out.iter_mut().rev() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            return out;
        }
    }
    out.insert(0, 1);
    out
}

impl From<u64> for CardanoBigInt {
    fn from(v: u64) -> Self {
        CardanoBigInt::from_be_bytes(false, &v.to_be_bytes())
    }
}

impl From<i64> for CardanoBigInt {
    fn from(v: i64) -> Self {
        CardanoBigInt::from_be_bytes(v < 0, &v.unsigned_abs().to_be_bytes())
    }
}

impl From<u32> for CardanoBigInt {
    fn from(v: u32) -> Self {
        u64::from(v).into()
    }
}

impl From<i32> for CardanoBigInt {
    fn from(v: i32) -> Self {
        i64::from(v).into()
    }
}

impl From<u128> for CardanoBigInt {
    fn from(v: u128) -> Self {
        CardanoBigInt::from_be_bytes(false, &v.to_be_bytes())
    }
}

impl From<i128> for CardanoBigInt {
    fn from(v: i128) -> Self {
        CardanoBigInt::from_be_bytes(v < 0, &v.unsigned_abs().to_be_bytes())
    }
}

/// Plutus data: what datums and redeemers are made of.
///
/// [`to_bytes`](Self::to_bytes) writes the encoding of `plutus-core`
/// (`PlutusCore.Data.encodeData`), which wallets and the Cardano CLI use:
/// constructors as tags 121-127, 1280-1400 or 102 `[alternative, fields]`;
/// non-empty lists and constructor fields as indefinite-length arrays, empty
/// ones as `[]`; maps definite, in the order of their entries; integers in
/// shortest form, as tag 2 or 3 big numbers beyond 64 bits; byte strings of
/// more than 64 bytes as indefinite-length strings of 64-byte chunks.
///
/// [`from_bytes`](Self::from_bytes) reads any encoding the ledger accepts.
/// The value keeps what the data says, not how it is written, so the hash of
/// data that was not written as above is that of its bytes, not of
/// [`to_bytes`](Self::to_bytes): the datums and redeemers of a
/// [`CardanoTx`](super::CardanoTx) are therefore kept as bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CardanoPlutusData {
    /// A constructor application: the alternative and its fields.
    Constr(u64, Vec<CardanoPlutusData>),
    /// A map, its entries in order.
    Map(Vec<(CardanoPlutusData, CardanoPlutusData)>),
    /// A list.
    List(Vec<CardanoPlutusData>),
    /// An integer.
    Integer(CardanoBigInt),
    /// A byte string.
    Bytes(Vec<u8>),
}

impl CardanoPlutusData {
    /// An integer.
    pub fn int(v: impl Into<CardanoBigInt>) -> CardanoPlutusData {
        CardanoPlutusData::Integer(v.into())
    }

    /// The canonical encoding (see the type's documentation).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// The blake2b-256 hash of [`to_bytes`](Self::to_bytes): the datum
    /// hash of this data, written canonically.
    pub fn hash(&self) -> [u8; 32] {
        blake2b_256(&self.to_bytes())
    }

    /// Decodes Plutus data, which must be the whole of `bytes`. Arrays and
    /// maps may be of definite or indefinite length; byte strings (and the
    /// magnitudes of big numbers) are at most 64 bytes, or chunks of at most
    /// 64 bytes. Data nested deeper than [`MAX_DEPTH`] is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<CardanoPlutusData, Error> {
        let mut pos = 0;
        let data = read_data(bytes, &mut pos, 0)?;
        if pos != bytes.len() {
            return Err(Error::TrailingData);
        }
        Ok(data)
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            CardanoPlutusData::Constr(alternative, fields) => {
                match *alternative {
                    a @ 0..=6 => write_head(out, 6, 121 + a),
                    a @ 7..=127 => write_head(out, 6, 1280 + a - 7),
                    a => {
                        write_head(out, 6, 102);
                        write_head(out, 4, 2);
                        write_head(out, 0, a);
                    }
                }
                write_list(out, fields);
            }
            CardanoPlutusData::Map(entries) => {
                write_head(out, 5, entries.len() as u64);
                for (k, v) in entries {
                    k.write(out);
                    v.write(out);
                }
            }
            CardanoPlutusData::List(items) => write_list(out, items),
            CardanoPlutusData::Integer(i) => i.write(out),
            CardanoPlutusData::Bytes(b) => write_bounded_bytes(out, b),
        }
    }
}

fn write_list(out: &mut Vec<u8>, items: &[CardanoPlutusData]) {
    if items.is_empty() {
        write_head(out, 4, 0);
        return;
    }
    out.push(0x9f);
    for item in items {
        item.write(out);
    }
    out.push(0xff);
}

/// Bytes of at most 64 bytes as they are, longer ones in 64-byte chunks.
fn write_bounded_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() <= 64 {
        write_head(out, 2, bytes.len() as u64);
        out.extend_from_slice(bytes);
        return;
    }
    out.push(0x5f);
    for chunk in bytes.chunks(64) {
        write_head(out, 2, chunk.len() as u64);
        out.extend_from_slice(chunk);
    }
    out.push(0xff);
}

/// Reads a byte string of at most 64 bytes, or of chunks of at most 64.
fn read_bounded_bytes(data: &[u8], pos: &mut usize) -> Result<Vec<u8>, Error> {
    let (major, len, indefinite) = read_head(data, pos)?;
    if major != 2 {
        return Err(Error::InvalidData);
    }
    let chunk = |pos: &mut usize, len: u64, out: &mut Vec<u8>| {
        if len > 64 {
            return Err(Error::InvalidData);
        }
        let end = *pos + len as usize;
        out.extend_from_slice(data.get(*pos..end).ok_or(Error::InvalidData)?);
        *pos = end;
        Ok(())
    };
    let mut out = Vec::new();
    if !indefinite {
        chunk(pos, len, &mut out)?;
        return Ok(out);
    }
    loop {
        if data.get(*pos) == Some(&0xff) {
            *pos += 1;
            return Ok(out);
        }
        let (major, len, indefinite) = read_head(data, pos)?;
        if major != 2 || indefinite {
            return Err(Error::InvalidData);
        }
        chunk(pos, len, &mut out)?;
    }
}

/// Calls `item` for each item of the array at `pos`, of definite or
/// indefinite length, with the number of items it is a pair of (1, or 2 for
/// a map).
pub(super) fn read_items<'a>(
    data: &'a [u8],
    pos: &mut usize,
    count: u64,
    indefinite: bool,
    mut item: impl FnMut(&'a [u8], &mut usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if indefinite {
        while data.get(*pos) != Some(&0xff) {
            item(data, pos)?;
        }
        *pos += 1;
    } else {
        // a claim: every item takes a byte at least, and running out of
        // them ends the loop
        for _ in 0..count {
            item(data, pos)?;
        }
    }
    Ok(())
}

fn read_list(data: &[u8], pos: &mut usize, depth: usize) -> Result<Vec<CardanoPlutusData>, Error> {
    let (major, count, indefinite) = read_head(data, pos)?;
    if major != 4 {
        return Err(Error::InvalidData);
    }
    let mut items = Vec::new();
    read_items(data, pos, count, indefinite, |data, pos| {
        items.push(read_data(data, pos, depth + 1)?);
        Ok(())
    })?;
    Ok(items)
}

fn read_data(data: &[u8], pos: &mut usize, depth: usize) -> Result<CardanoPlutusData, Error> {
    if depth >= MAX_DEPTH {
        return Err(crate::cbor::Error::NestingTooDeep.into());
    }
    let start = *pos;
    let (major, arg, indefinite) = read_head(data, pos)?;
    Ok(match (major, indefinite) {
        (0, false) => CardanoPlutusData::int(arg),
        (1, false) => CardanoPlutusData::Integer(CardanoBigInt {
            negative: true,
            magnitude: CardanoBigInt::from(u128::from(arg) + 1).magnitude,
        }),
        (2, _) => {
            *pos = start;
            CardanoPlutusData::Bytes(read_bounded_bytes(data, pos)?)
        }
        (4, _) => {
            *pos = start;
            CardanoPlutusData::List(read_list(data, pos, depth)?)
        }
        (5, _) => {
            let mut entries = Vec::new();
            read_items(data, pos, arg, indefinite, |data, pos| {
                let k = read_data(data, pos, depth + 1)?;
                let v = read_data(data, pos, depth + 1)?;
                entries.push((k, v));
                Ok(())
            })?;
            CardanoPlutusData::Map(entries)
        }
        (6, false) => match arg {
            2 | 3 => {
                let n = read_bounded_bytes(data, pos)?;
                let n = CardanoBigInt::from_be_bytes(false, &n).magnitude;
                CardanoPlutusData::Integer(if arg == 2 {
                    CardanoBigInt {
                        negative: false,
                        magnitude: n,
                    }
                } else {
                    // -1 - n
                    CardanoBigInt {
                        negative: true,
                        magnitude: add_one(&n),
                    }
                })
            }
            121..=127 => CardanoPlutusData::Constr(arg - 121, read_list(data, pos, depth)?),
            1280..=1400 => CardanoPlutusData::Constr(arg - 1280 + 7, read_list(data, pos, depth)?),
            102 => {
                let (major, count, indefinite) = read_head(data, pos)?;
                if major != 4 || (!indefinite && count != 2) {
                    return Err(Error::InvalidData);
                }
                let (major, alternative, false) = read_head(data, pos)? else {
                    return Err(Error::InvalidData);
                };
                if major != 0 {
                    return Err(Error::InvalidData);
                }
                let fields = read_list(data, pos, depth + 1)?;
                if indefinite {
                    if data.get(*pos) != Some(&0xff) {
                        return Err(Error::InvalidData);
                    }
                    *pos += 1;
                }
                CardanoPlutusData::Constr(alternative, fields)
            }
            _ => return Err(Error::InvalidData),
        },
        _ => return Err(Error::InvalidData),
    })
}

/// The purpose a redeemer is for, which the index counts within.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum CardanoRedeemerTag {
    /// Spending the input at the index (of the sorted inputs).
    Spend,
    /// Minting under the policy at the index (of the sorted policy ids).
    Mint,
    /// The certificate at the index.
    Cert,
    /// The withdrawal at the index (of the sorted reward accounts).
    Reward,
    /// The voter at the index (of the sorted voters).
    Voting,
    /// The proposal at the index.
    Proposing,
}

impl CardanoRedeemerTag {
    fn number(self) -> u64 {
        match self {
            CardanoRedeemerTag::Spend => 0,
            CardanoRedeemerTag::Mint => 1,
            CardanoRedeemerTag::Cert => 2,
            CardanoRedeemerTag::Reward => 3,
            CardanoRedeemerTag::Voting => 4,
            CardanoRedeemerTag::Proposing => 5,
        }
    }

    fn from_number(n: u64) -> Option<Self> {
        Some(match n {
            0 => CardanoRedeemerTag::Spend,
            1 => CardanoRedeemerTag::Mint,
            2 => CardanoRedeemerTag::Cert,
            3 => CardanoRedeemerTag::Reward,
            4 => CardanoRedeemerTag::Voting,
            5 => CardanoRedeemerTag::Proposing,
            _ => return None,
        })
    }
}

/// The execution budget of a script: memory units and CPU steps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct CardanoExUnits {
    /// Memory units.
    pub mem: u64,
    /// CPU steps.
    pub steps: u64,
}

impl CardanoExUnits {
    /// The budget of `mem` memory units and `steps` CPU steps.
    pub fn new(mem: u64, steps: u64) -> CardanoExUnits {
        CardanoExUnits { mem, steps }
    }

    fn to_cbor(self) -> Cbor {
        Cbor::Array(vec![Cbor::Uint(self.mem), Cbor::Uint(self.steps)])
    }

    fn from_cbor(c: &Cbor) -> Option<Self> {
        match c.as_array()? {
            [mem, steps] => Some(CardanoExUnits::new(mem.as_uint()?, steps.as_uint()?)),
            _ => None,
        }
    }
}

/// A redeemer: the argument a Plutus script is run with, for one purpose,
/// and its budget.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CardanoRedeemer {
    /// What the redeemer is for.
    pub tag: CardanoRedeemerTag,
    /// Which of those (see [`CardanoRedeemerTag`]).
    pub index: u32,
    /// The CBOR encoding of the Plutus data, as it is written.
    pub data: Vec<u8>,
    /// The execution budget.
    pub ex_units: CardanoExUnits,
}

impl CardanoRedeemer {
    /// The redeemer for `tag` `index`, of `data` (in its canonical encoding),
    /// with the budget `ex_units`.
    pub fn new(
        tag: CardanoRedeemerTag,
        index: u32,
        data: &CardanoPlutusData,
        ex_units: CardanoExUnits,
    ) -> CardanoRedeemer {
        CardanoRedeemer {
            tag,
            index,
            data: data.to_bytes(),
            ex_units,
        }
    }

    /// Decodes the data.
    pub fn plutus_data(&self) -> Result<CardanoPlutusData, Error> {
        CardanoPlutusData::from_bytes(&self.data)
    }
}

/// How the redeemers of the witness set are written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CardanoRedeemerFormat {
    /// `{[tag, index] => [data, ex_units]}`, the Conway form.
    #[default]
    Map,
    /// `[[tag, index, data, ex_units]]`, the legacy form (Alonzo, Babbage).
    Array,
}

/// Encodes the redeemers, in the order given for the array form, in
/// canonical key order for the map form, which may not have a key twice.
pub(super) fn redeemers_bytes(
    redeemers: &[CardanoRedeemer],
    format: CardanoRedeemerFormat,
) -> Result<Vec<u8>, Error> {
    let raw = |r: &CardanoRedeemer| Cbor::Raw(r.data.clone());
    let key = |r: &CardanoRedeemer| {
        Cbor::Array(vec![Cbor::Uint(r.tag.number()), Cbor::Uint(r.index.into())])
    };
    for r in redeemers {
        // Raw data goes in verbatim: it must be one item
        let mut pos = 0;
        scan_item(&r.data, &mut pos)?;
        if pos != r.data.len() {
            return Err(Error::TrailingData);
        }
    }
    Ok(match format {
        CardanoRedeemerFormat::Array => Cbor::Array(
            redeemers
                .iter()
                .map(|r| {
                    Cbor::Array(vec![
                        Cbor::Uint(r.tag.number()),
                        Cbor::Uint(r.index.into()),
                        raw(r),
                        r.ex_units.to_cbor(),
                    ])
                })
                .collect(),
        ),
        CardanoRedeemerFormat::Map => {
            let entries: Vec<(Cbor, Cbor)> = redeemers
                .iter()
                .map(|r| (key(r), Cbor::Array(vec![raw(r), r.ex_units.to_cbor()])))
                .collect();
            super::fields::check_unique_keys(&entries)?;
            Cbor::Map(entries)
        }
    }
    .encode())
}

/// Decodes the redeemers of a witness set, in either form.
pub(super) fn redeemers_from_bytes(
    value: &[u8],
) -> Option<(Vec<CardanoRedeemer>, CardanoRedeemerFormat)> {
    let decode = |item: &[u8]| -> Option<Cbor> {
        let (c, len) = Cbor::decode(item).ok()?;
        (len == item.len()).then_some(c)
    };
    let tag_index = |tag: &[u8], index: &[u8]| -> Option<(CardanoRedeemerTag, u32)> {
        Some((
            CardanoRedeemerTag::from_number(decode(tag)?.as_uint()?)?,
            decode(index)?.as_uint()?.try_into().ok()?,
        ))
    };
    let data = |item: &[u8]| -> Option<Vec<u8>> {
        // valid Plutus data
        CardanoPlutusData::from_bytes(item).ok()?;
        Some(item.to_vec())
    };
    let mut redeemers = Vec::new();
    if value.first().is_some_and(|b| b >> 5 == 5) {
        for (key, value) in raw_map(value).ok()? {
            let [tag, index] = <[&[u8]; 2]>::try_from(raw_array(key).ok()?).ok()?;
            let [d, ex] = <[&[u8]; 2]>::try_from(raw_array(value).ok()?).ok()?;
            let (tag, index) = tag_index(tag, index)?;
            redeemers.push(CardanoRedeemer {
                tag,
                index,
                data: data(d)?,
                ex_units: CardanoExUnits::from_cbor(&decode(ex)?)?,
            });
        }
        Some((redeemers, CardanoRedeemerFormat::Map))
    } else {
        for item in raw_array(value).ok()? {
            let [tag, index, d, ex] = <[&[u8]; 4]>::try_from(raw_array(item).ok()?).ok()?;
            let (tag, index) = tag_index(tag, index)?;
            redeemers.push(CardanoRedeemer {
                tag,
                index,
                data: data(d)?,
                ex_units: CardanoExUnits::from_cbor(&decode(ex)?)?,
            });
        }
        Some((redeemers, CardanoRedeemerFormat::Array))
    }
}

/// The items of an array of definite or indefinite length, which must be the
/// whole of `data`.
pub(super) fn raw_array(data: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut pos = 0;
    let (major, count, indefinite) = read_head(data, &mut pos)?;
    if major != 4 {
        return Err(Error::InvalidData);
    }
    let mut items = Vec::new();
    read_items(data, &mut pos, count, indefinite, |data, pos| {
        let start = *pos;
        scan_item(data, pos)?;
        items.push(&data[start..*pos]);
        Ok(())
    })?;
    if pos != data.len() {
        return Err(Error::TrailingData);
    }
    Ok(items)
}

/// A map entry: the bytes of its key and of its value.
type RawEntry<'a> = (&'a [u8], &'a [u8]);

/// The entries of a map of definite or indefinite length, which must be the
/// whole of `data`.
fn raw_map(data: &[u8]) -> Result<Vec<RawEntry<'_>>, Error> {
    let mut pos = 0;
    let (major, count, indefinite) = read_head(data, &mut pos)?;
    if major != 5 {
        return Err(Error::InvalidData);
    }
    let mut entries = Vec::new();
    read_items(data, &mut pos, count, indefinite, |data, pos| {
        let start = *pos;
        scan_item(data, pos)?;
        let value = *pos;
        scan_item(data, pos)?;
        entries.push((&data[start..value], &data[value..*pos]));
        Ok(())
    })?;
    if pos != data.len() {
        return Err(Error::TrailingData);
    }
    Ok(entries)
}

/// The datums of a witness set (key 4), each as it is written.
pub(super) fn datums_from_bytes(value: &[u8]) -> Option<Vec<Vec<u8>>> {
    raw_array(value)
        .ok()?
        .into_iter()
        .map(|d| {
            CardanoPlutusData::from_bytes(d).ok()?;
            Some(d.to_vec())
        })
        .collect()
}

/// The language views of the cost models of the languages a transaction
/// uses: the third part of what the script data hash is of.
///
/// `cost_models` gives, for each language, the cost model of the protocol
/// parameters, as the list of its integers in the ledger's order (as the
/// `costModels` of the protocol parameters list them). They are written as
/// the Alonzo CDDL says, V1's with its quirks: its key is the CBOR of 0 in a
/// byte string (`41 00`), and its value the CBOR of the list, indefinite, in
/// a byte string. A language may not be given twice.
pub fn cardano_language_views(
    cost_models: &[(CardanoPlutusVersion, &[i64])],
) -> Result<Vec<u8>, Error> {
    let int = |v: &i64| {
        if *v >= 0 {
            Cbor::Uint(v.unsigned_abs())
        } else {
            Cbor::NegInt(v.unsigned_abs() - 1)
        }
    };
    let mut entries = Vec::new();
    for (version, model) in cost_models {
        entries.push(match version {
            CardanoPlutusVersion::V1 => {
                let mut list = vec![0x9f];
                for v in *model {
                    list.extend_from_slice(&int(v).encode());
                }
                list.push(0xff);
                (Cbor::Bytes(vec![0x00]), Cbor::Bytes(list))
            }
            v => (
                Cbor::Uint(v.language_id().into()),
                Cbor::Array(model.iter().map(int).collect()),
            ),
        });
    }
    super::fields::check_unique_keys(&entries)?;
    Ok(Cbor::Map(entries).encode())
}

/// The script data hash (`script_integrity_hash`, body key 11): blake2b-256
/// of the redeemers, the datums and the language views, each as it is
/// written in the witness set (see [`cardano_language_views`]). `None`
/// without redeemers or datums, as the body then has no script data hash.
///
/// Without redeemers, the redeemers and the language views are both written
/// as an empty map (`a0`), as in Conway (Alonzo and Babbage wrote the
/// redeemers as an empty array).
pub fn cardano_script_data_hash(
    redeemers: Option<&[u8]>,
    datums: Option<&[u8]>,
    language_views: &[u8],
) -> Option<[u8; 32]> {
    if redeemers.is_none() && datums.is_none() {
        return None;
    }
    let mut data = Vec::new();
    match redeemers {
        Some(redeemers) => {
            data.extend_from_slice(redeemers);
            data.extend_from_slice(datums.unwrap_or_default());
            data.extend_from_slice(language_views);
        }
        None => {
            data.push(0xa0);
            data.extend_from_slice(datums.unwrap_or_default());
            data.push(0xa0);
        }
    }
    Some(blake2b_256(&data))
}

/// A bootstrap (Byron address) witness.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CardanoBootstrapWitness {
    /// The 32-byte Ed25519 public key.
    pub vkey: Vec<u8>,
    /// The 64-byte signature over the body hash.
    pub signature: Vec<u8>,
    /// The 32-byte chain code of the extended key.
    pub chain_code: Vec<u8>,
    /// The Byron address attributes.
    pub attributes: Vec<u8>,
}

impl CardanoBootstrapWitness {
    /// The witness of `vkey`'s `signature`, with the chain code and address
    /// attributes of the Byron address it is for.
    pub fn new(
        vkey: impl Into<Vec<u8>>,
        signature: impl Into<Vec<u8>>,
        chain_code: impl Into<Vec<u8>>,
        attributes: impl Into<Vec<u8>>,
    ) -> CardanoBootstrapWitness {
        CardanoBootstrapWitness {
            vkey: vkey.into(),
            signature: signature.into(),
            chain_code: chain_code.into(),
            attributes: attributes.into(),
        }
    }

    pub(super) fn to_cbor(&self) -> Cbor {
        Cbor::Array(vec![
            Cbor::Bytes(self.vkey.clone()),
            Cbor::Bytes(self.signature.clone()),
            Cbor::Bytes(self.chain_code.clone()),
            Cbor::Bytes(self.attributes.clone()),
        ])
    }

    pub(super) fn from_cbor(c: &Cbor) -> Option<Self> {
        match c.as_array()? {
            [vkey, signature, chain_code, attributes] => Some(CardanoBootstrapWitness::new(
                vkey.as_bytes()?,
                signature.as_bytes()?,
                chain_code.as_bytes()?,
                attributes.as_bytes()?,
            )),
            _ => None,
        }
    }
}
