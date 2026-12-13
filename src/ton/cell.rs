//! TON cells: up to 1023 bits and 4 references, their hashes and depths,
//! and the builder and slice that write and read them.
//!
//! A [`Cell`] is immutable and cheap to clone (its contents are shared).
//! Its hashes and depths are computed once, when it is built: the
//! representation hash ([`Cell::hash`]) is the SHA-256 of the descriptor
//! bytes, the data (padded with a completion tag) and the depths and hashes
//! of the references. Cells with a non-zero level (under Merkle proofs and
//! updates, or pruned branches) carry one hash per significant level, as
//! the node computes them
//! (`crypto/vm/cells/DataCell.cpp` in ton-blockchain/ton, ported from
//! ton-core's `wonderCalculator`,
//! <https://github.com/ton-org/ton-core/blob/5aa5d6deb7f68b488563ca92c713c525605b7d5d/src/boc/cell/wonderCalculator.ts>).
//!
//! Exotic cells (pruned branches, library references, Merkle proofs and
//! updates) are checked and hashed, so that bags of cells holding them
//! (block and state proofs) round-trip; nothing here evaluates them.
//!
//! [`CellBuilder`] appends bits, integers, `Coins` (`VarUInteger 16`),
//! addresses (`addr_std`, `addr_none`) and references; [`CellSlice`]
//! reads them back.
//!
//! ```
//! use outscript::ton::cell::{Cell, CellBuilder};
//!
//! let child = CellBuilder::new().store_uint(123456789, 32)?.build()?;
//! let mut b = CellBuilder::new();
//! b.store_uint(987654321, 32)?.store_ref(child)?;
//! let cell = b.build()?;
//! assert_eq!(cell.to_string(), "x{3ADE68B1}\n x{075BCD15}");
//!
//! let mut s = cell.parse();
//! assert_eq!(s.load_uint(32)?, 987654321);
//! assert_eq!(s.load_ref()?.parse().load_uint(32)?, 123456789);
//! s.end_parse()?;
//! # Ok::<(), outscript::Error>(())
//! ```

use alloc::sync::Arc;
use core::fmt;
use core::hash::{Hash, Hasher};

use purecrypto::hash::{Digest, Sha256};

use super::address::Address;
pub use crate::Error;
use crate::prelude::*;

/// The most data bits of a cell.
pub const MAX_BITS: usize = 1023;
/// The most references of a cell.
pub const MAX_REFS: usize = 4;
/// The deepest a cell tree may be.
pub const MAX_DEPTH: u16 = 1024;
/// The largest `Coins` (`VarUInteger 16`) value: 2^120 - 1.
pub const MAX_COINS: u128 = (1 << 120) - 1;

/// The kind of a cell.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum CellType {
    /// An ordinary cell.
    Ordinary,
    /// A pruned branch (exotic type 1): the hashes and depths of a cell
    /// left out of a proof.
    PrunedBranch,
    /// A library reference (exotic type 2): the hash of a library cell.
    Library,
    /// A Merkle proof (exotic type 3).
    MerkleProof,
    /// A Merkle update (exotic type 4).
    MerkleUpdate,
}

impl CellType {
    /// The type byte an exotic cell's data starts with (`None` for an
    /// ordinary cell).
    pub const fn tag(self) -> Option<u8> {
        match self {
            CellType::Ordinary => None,
            CellType::PrunedBranch => Some(1),
            CellType::Library => Some(2),
            CellType::MerkleProof => Some(3),
            CellType::MerkleUpdate => Some(4),
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        Some(match tag {
            1 => CellType::PrunedBranch,
            2 => CellType::Library,
            3 => CellType::MerkleProof,
            4 => CellType::MerkleUpdate,
            _ => return None,
        })
    }

    fn is_merkle(self) -> bool {
        matches!(self, CellType::MerkleProof | CellType::MerkleUpdate)
    }
}

/// An immutable cell: data bits, references, type, and its hashes and
/// depths. Clones share the contents.
///
/// Two cells are equal when their representation hashes are.
/// [`Display`](fmt::Display) writes the tree as ton-core and fift do:
/// `x{...}` per cell (with a trailing `_` when the bits do not fill the
/// last hex digit), one line per cell, references indented by a space.
#[derive(Clone)]
pub struct Cell(Arc<Inner>);

struct Inner {
    cell_type: CellType,
    /// `ceil(bit_len / 8)` bytes; the bits after `bit_len` are zero.
    data: Box<[u8]>,
    bit_len: u16,
    refs: Vec<Cell>,
    level_mask: u8,
    hashes: [[u8; 32]; 4],
    depths: [u16; 4],
}

/// The level of a level mask: the position of its highest set bit.
const fn mask_level(mask: u8) -> u8 {
    8 - mask.leading_zeros() as u8
}

/// The mask restricted to the levels below `level`.
const fn mask_apply(mask: u8, level: u8) -> u8 {
    mask & ((1u8 << level) - 1)
}

pub(super) const fn mask_significant(mask: u8, level: u8) -> bool {
    level == 0 || (mask >> (level - 1)) & 1 != 0
}

/// The data-length descriptor byte: `ceil(bits / 8) + floor(bits / 8)`.
pub(crate) fn bits_descriptor(bit_len: usize) -> u8 {
    (bit_len.div_ceil(8) + bit_len / 8) as u8
}

fn get_bit(data: &[u8], i: usize) -> bool {
    data[i / 8] >> (7 - i % 8) & 1 != 0
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

impl Cell {
    /// An ordinary cell of `bit_len` bits from `data` and up to four
    /// references. `data` must have exactly `ceil(bit_len / 8)` bytes and
    /// zero bits after `bit_len`; fails with [`Error::TooLarge`] past 1023
    /// bits or 4 references.
    pub fn new(data: &[u8], bit_len: usize, refs: Vec<Cell>) -> Result<Cell, Error> {
        check_data(data, bit_len)?;
        Self::create(CellType::Ordinary, data.into(), bit_len, refs)
    }

    /// An exotic cell, its type taken from its first byte. Fails with
    /// [`Error::InvalidData`] if the data does not have the layout of that
    /// type (or a Merkle proof's hashes do not match its references).
    pub fn new_exotic(data: &[u8], bit_len: usize, refs: Vec<Cell>) -> Result<Cell, Error> {
        check_data(data, bit_len)?;
        if bit_len < 8 {
            return Err(Error::InvalidData);
        }
        let cell_type = CellType::from_tag(data[0]).ok_or(Error::InvalidData)?;
        Self::create(cell_type, data.into(), bit_len, refs)
    }

    /// The empty ordinary cell.
    pub fn empty() -> Cell {
        Self::create(CellType::Ordinary, Box::new([]), 0, Vec::new()).expect("empty cell")
    }

    pub(crate) fn create(
        cell_type: CellType,
        data: Box<[u8]>,
        bit_len: usize,
        refs: Vec<Cell>,
    ) -> Result<Cell, Error> {
        if bit_len > MAX_BITS || refs.len() > MAX_REFS {
            return Err(Error::TooLarge);
        }
        let d = &data[..];
        // The level mask, and the layout checks of exotic cells.
        let level_mask = match cell_type {
            CellType::Ordinary => refs.iter().fold(0, |m, r| m | r.level_mask()),
            CellType::PrunedBranch => {
                if !refs.is_empty() {
                    return Err(Error::InvalidData);
                }
                if bit_len < 16 {
                    return Err(Error::InvalidData);
                }
                let mask = d[1];
                let level = mask_level(mask);
                if !(1..=3).contains(&level)
                    || bit_len != 16 + mask.count_ones() as usize * (256 + 16)
                {
                    return Err(Error::InvalidData);
                }
                mask
            }
            CellType::Library => {
                if bit_len != 8 + 256 || !refs.is_empty() {
                    return Err(Error::InvalidData);
                }
                0
            }
            CellType::MerkleProof => {
                if bit_len != 8 + 256 + 16 || refs.len() != 1 {
                    return Err(Error::InvalidData);
                }
                if d[1..33] != refs[0].hash_at(0) || be16(&d[33..35]) != refs[0].depth_at(0) {
                    return Err(Error::InvalidData);
                }
                refs[0].level_mask() >> 1
            }
            CellType::MerkleUpdate => {
                if bit_len != 8 + 2 * (256 + 16) || refs.len() != 2 {
                    return Err(Error::InvalidData);
                }
                if d[1..33] != refs[0].hash_at(0)
                    || d[33..65] != refs[1].hash_at(0)
                    || be16(&d[65..67]) != refs[0].depth_at(0)
                    || be16(&d[67..69]) != refs[1].depth_at(0)
                {
                    return Err(Error::InvalidData);
                }
                (refs[0].level_mask() | refs[1].level_mask()) >> 1
            }
        };

        let pruned = cell_type == CellType::PrunedBranch;
        let total = level_mask.count_ones() as usize + 1;
        let count = if pruned { 1 } else { total };
        let offset = total - count;
        let exotic = cell_type != CellType::Ordinary;
        let mut hashes_c = [[0u8; 32]; 4];
        let mut depths_c = [0u16; 4];
        let mut hash_i = 0usize;
        for level in 0..=mask_level(level_mask) {
            if !mask_significant(level_mask, level) {
                continue;
            }
            if hash_i < offset {
                hash_i += 1;
                continue;
            }
            let dest = hash_i - offset;
            let child_level = if cell_type.is_merkle() {
                level + 1
            } else {
                level
            };
            let mut depth = 0u16;
            for r in &refs {
                depth = depth.max(r.depth_at(child_level));
            }
            if !refs.is_empty() {
                depth += 1;
            }
            if depth > MAX_DEPTH {
                return Err(Error::TooLarge);
            }
            let mut h = Sha256::new();
            let d1 =
                refs.len() as u8 + if exotic { 8 } else { 0 } + 32 * mask_apply(level_mask, level);
            h.update(&[d1, bits_descriptor(bit_len)]);
            if dest == 0 {
                update_augmented(&mut h, d, bit_len);
            } else {
                h.update(&hashes_c[dest - 1]);
            }
            for r in &refs {
                h.update(&r.depth_at(child_level).to_be_bytes());
            }
            for r in &refs {
                h.update(&r.hash_at(child_level));
            }
            hashes_c[dest] = h.finalize();
            depths_c[dest] = depth;
            hash_i += 1;
        }

        let mut hashes = [[0u8; 32]; 4];
        let mut depths = [0u16; 4];
        let own = level_mask.count_ones() as usize;
        for level in 0..4u8 {
            let i = mask_apply(level_mask, level).count_ones() as usize;
            let li = level as usize;
            if pruned && i != own {
                // A level below the branch's own: stored in its data.
                let n = level_mask.count_ones() as usize;
                hashes[li].copy_from_slice(&d[2 + 32 * i..34 + 32 * i]);
                depths[li] = be16(&d[2 + 32 * n + 2 * i..]);
                // These depths came from the pruned branch, so they did
                // not pass through the ordinary child-depth check above.
                if depths[li] > MAX_DEPTH {
                    return Err(Error::TooLarge);
                }
            } else {
                let i = if pruned { 0 } else { i };
                hashes[li] = hashes_c[i];
                depths[li] = depths_c[i];
            }
        }

        Ok(Cell(Arc::new(Inner {
            cell_type,
            data,
            bit_len: bit_len as u16,
            refs,
            level_mask,
            hashes,
            depths,
        })))
    }

    /// The data bytes: `ceil(bit_len / 8)` of them, the unused bits of the
    /// last one zero.
    pub fn data(&self) -> &[u8] {
        &self.0.data
    }

    /// The number of data bits.
    pub fn bit_len(&self) -> usize {
        self.0.bit_len as usize
    }

    /// The references.
    pub fn refs(&self) -> &[Cell] {
        &self.0.refs
    }

    /// The cell's type.
    pub fn cell_type(&self) -> CellType {
        self.0.cell_type
    }

    /// Whether the cell is exotic (not [`CellType::Ordinary`]).
    pub fn is_exotic(&self) -> bool {
        self.0.cell_type != CellType::Ordinary
    }

    /// The level mask: bit `i` set when the cell has a distinct hash at
    /// level `i + 1`.
    pub fn level_mask(&self) -> u8 {
        self.0.level_mask
    }

    /// The level: 0 for every cell outside a Merkle proof or update.
    pub fn level(&self) -> u8 {
        mask_level(self.0.level_mask)
    }

    /// The representation hash: the cell's identity, the hash a contract
    /// address, a message hash or a transaction hash is.
    pub fn hash(&self) -> [u8; 32] {
        self.0.hashes[3]
    }

    /// The hash at `level` (levels above 3 give the representation hash).
    pub fn hash_at(&self, level: u8) -> [u8; 32] {
        self.0.hashes[level.min(3) as usize]
    }

    /// The depth: 0 for a cell without references, else one more than the
    /// deepest reference.
    pub fn depth(&self) -> u16 {
        self.0.depths[3]
    }

    /// The depth at `level`.
    pub fn depth_at(&self, level: u8) -> u16 {
        self.0.depths[level.min(3) as usize]
    }

    /// A slice reading the cell from its first bit and reference.
    pub fn parse(&self) -> CellSlice<'_> {
        CellSlice {
            cell: self,
            pos: 0,
            ref_pos: 0,
        }
    }

    /// A builder holding this cell's bits and references (the type is not
    /// kept).
    pub fn to_builder(&self) -> CellBuilder {
        let mut b = CellBuilder::new();
        b.store_cell(self).expect("a cell fits a builder");
        b
    }

    fn fmt_tree(&self, f: &mut fmt::Formatter<'_>, indent: usize) -> fmt::Result {
        for _ in 0..indent {
            f.write_str(" ")?;
        }
        f.write_str("x{")?;
        let bits = self.bit_len();
        let d = self.data();
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let full = bits / 4;
        for i in 0..full {
            let nib = if i % 2 == 0 {
                d[i / 2] >> 4
            } else {
                d[i / 2] & 15
            };
            write!(f, "{}", HEX[nib as usize] as char)?;
        }
        let rem = bits % 4;
        if rem != 0 {
            let mut nib = 0u8;
            for j in 0..rem {
                if get_bit(d, full * 4 + j) {
                    nib |= 8 >> j;
                }
            }
            nib |= 8 >> rem;
            write!(f, "{}_", HEX[nib as usize] as char)?;
        }
        f.write_str("}")?;
        for r in self.refs() {
            f.write_str("\n")?;
            r.fmt_tree(f, indent + 1)?;
        }
        Ok(())
    }
}

pub(super) fn check_data(data: &[u8], bit_len: usize) -> Result<(), Error> {
    if bit_len > MAX_BITS {
        return Err(Error::TooLarge);
    }
    if data.len() != bit_len.div_ceil(8) {
        return Err(Error::InvalidLength);
    }
    if !bit_len.is_multiple_of(8) && data[bit_len / 8] & (0xff >> (bit_len % 8)) != 0 {
        return Err(Error::InvalidData);
    }
    Ok(())
}

/// Hashes the data with its completion tag (a 1 bit after the data, then
/// zeros to the byte boundary) when the bits do not fill the last byte.
fn update_augmented(h: &mut Sha256, data: &[u8], bit_len: usize) {
    if bit_len.is_multiple_of(8) {
        h.update(data);
    } else {
        let n = data.len();
        h.update(&data[..n - 1]);
        h.update(&[data[n - 1] | (0x80 >> (bit_len % 8))]);
    }
}

/// Writes the data with its completion tag.
pub(crate) fn augmented_data(data: &[u8], bit_len: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(data);
    if !bit_len.is_multiple_of(8) {
        let n = out.len();
        out[n - 1] |= 0x80 >> (bit_len % 8);
    }
}

impl PartialEq for Cell {
    fn eq(&self, other: &Cell) -> bool {
        self.hash() == other.hash()
    }
}

impl Eq for Cell {}

impl Hash for Cell {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hashes[3].hash(state);
    }
}

impl fmt::Display for Cell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_tree(f, 0)
    }
}

impl fmt::Debug for Cell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cell(")?;
        self.fmt_tree(f, 0)?;
        f.write_str(")")
    }
}

impl Default for Cell {
    fn default() -> Self {
        Cell::empty()
    }
}

/// A cell under construction: up to 1023 bits and 4 references.
///
/// Every `store_*` method returns `&mut Self` so calls chain with `?`, and
/// fails with [`Error::TooLarge`] when the bits or references would not
/// fit (leaving the builder unchanged), or [`Error::Overflow`] when a value
/// does not fit its width.
#[derive(Clone)]
pub struct CellBuilder {
    data: [u8; 128],
    bit_len: usize,
    refs: Vec<Cell>,
}

impl Default for CellBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CellBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CellBuilder")
            .field("bit_len", &self.bit_len)
            .field("refs", &self.refs.len())
            .finish()
    }
}

impl CellBuilder {
    /// An empty builder.
    pub fn new() -> Self {
        CellBuilder {
            data: [0; 128],
            bit_len: 0,
            refs: Vec::new(),
        }
    }

    /// The bits stored so far.
    pub fn bit_len(&self) -> usize {
        self.bit_len
    }

    /// The references stored so far.
    pub fn refs_len(&self) -> usize {
        self.refs.len()
    }

    /// The bits that may still be stored.
    pub fn available_bits(&self) -> usize {
        MAX_BITS - self.bit_len
    }

    /// The references that may still be stored.
    pub fn available_refs(&self) -> usize {
        MAX_REFS - self.refs.len()
    }

    fn reserve(&self, bits: usize) -> Result<(), Error> {
        if bits > self.available_bits() {
            Err(Error::TooLarge)
        } else {
            Ok(())
        }
    }

    fn push_bit(&mut self, bit: bool) {
        if bit {
            self.data[self.bit_len / 8] |= 0x80 >> (self.bit_len % 8);
        }
        self.bit_len += 1;
    }

    /// Appends one bit.
    pub fn store_bit(&mut self, bit: bool) -> Result<&mut Self, Error> {
        self.reserve(1)?;
        self.push_bit(bit);
        Ok(self)
    }

    /// Appends `bits` zero bits.
    pub fn store_zeros(&mut self, bits: usize) -> Result<&mut Self, Error> {
        self.reserve(bits)?;
        self.bit_len += bits;
        Ok(self)
    }

    /// Appends `value` as a `bits`-bit unsigned big-endian integer (`bits`
    /// up to 128).
    pub fn store_uint(&mut self, value: u128, bits: usize) -> Result<&mut Self, Error> {
        if bits > 128 || (bits < 128 && value >> bits != 0) {
            return Err(Error::Overflow);
        }
        self.reserve(bits)?;
        for i in (0..bits).rev() {
            self.push_bit(value >> i & 1 != 0);
        }
        Ok(self)
    }

    /// Appends `value` as a `bits`-bit two's complement integer (`bits` 1
    /// to 128).
    pub fn store_int(&mut self, value: i128, bits: usize) -> Result<&mut Self, Error> {
        if bits == 0 || bits > 128 {
            return Err(Error::Overflow);
        }
        if bits < 128 {
            let min = -(1i128 << (bits - 1));
            if value < min || value > -(min + 1) {
                return Err(Error::Overflow);
            }
        }
        self.reserve(bits)?;
        for i in (0..bits).rev() {
            self.push_bit(value >> i & 1 != 0);
        }
        Ok(self)
    }

    /// Appends whole bytes.
    pub fn store_bytes(&mut self, bytes: &[u8]) -> Result<&mut Self, Error> {
        self.store_bits(bytes, bytes.len() * 8)
    }

    /// Appends the first `bit_len` bits of `data`.
    pub fn store_bits(&mut self, data: &[u8], bit_len: usize) -> Result<&mut Self, Error> {
        if bit_len > data.len() * 8 {
            return Err(Error::InvalidLength);
        }
        self.reserve(bit_len)?;
        if self.bit_len.is_multiple_of(8) && bit_len.is_multiple_of(8) {
            let at = self.bit_len / 8;
            self.data[at..at + bit_len / 8].copy_from_slice(&data[..bit_len / 8]);
            self.bit_len += bit_len;
        } else {
            for i in 0..bit_len {
                self.push_bit(get_bit(data, i));
            }
        }
        Ok(self)
    }

    /// Appends a `Coins` amount (`VarUInteger 16`: a 4-bit byte length and
    /// the value in that many bytes). Fails with [`Error::Overflow`] above
    /// [`MAX_COINS`].
    pub fn store_coins(&mut self, amount: u128) -> Result<&mut Self, Error> {
        if amount > MAX_COINS {
            return Err(Error::Overflow);
        }
        let len = (128 - amount.leading_zeros() as usize).div_ceil(8);
        self.reserve(4 + 8 * len)?;
        self.store_uint(len as u128, 4)?;
        self.store_uint(amount, 8 * len)
    }

    /// Appends an `addr_std` address (`10`, no anycast, the workchain as
    /// `int8` and the 256-bit account id: 267 bits).
    pub fn store_address(&mut self, address: &Address) -> Result<&mut Self, Error> {
        self.reserve(267)?;
        self.store_uint(0b100, 3)?;
        self.store_int(address.workchain as i128, 8)?;
        self.store_bytes(&address.hash)
    }

    /// Appends `addr_none` (`00`).
    pub fn store_address_none(&mut self) -> Result<&mut Self, Error> {
        self.store_uint(0, 2)
    }

    /// Appends an address, or `addr_none` for `None`.
    pub fn store_maybe_address(&mut self, address: Option<&Address>) -> Result<&mut Self, Error> {
        match address {
            Some(a) => self.store_address(a),
            None => self.store_address_none(),
        }
    }

    /// Appends a reference.
    pub fn store_ref(&mut self, cell: Cell) -> Result<&mut Self, Error> {
        if self.refs.len() >= MAX_REFS {
            return Err(Error::TooLarge);
        }
        self.refs.push(cell);
        Ok(self)
    }

    /// Appends `Maybe ^Cell`: a `0` bit for `None`, or a `1` bit and the
    /// reference.
    pub fn store_maybe_ref(&mut self, cell: Option<Cell>) -> Result<&mut Self, Error> {
        match cell {
            Some(c) => {
                self.reserve(1)?;
                if self.refs.len() >= MAX_REFS {
                    return Err(Error::TooLarge);
                }
                self.push_bit(true);
                self.refs.push(c);
                Ok(self)
            }
            None => self.store_bit(false),
        }
    }

    /// Appends the remaining bits and references of a slice.
    pub fn store_slice(&mut self, slice: &CellSlice<'_>) -> Result<&mut Self, Error> {
        let refs = &slice.cell.refs()[slice.ref_pos..];
        if refs.len() > self.available_refs() {
            return Err(Error::TooLarge);
        }
        self.reserve(slice.remaining_bits())?;
        for i in slice.pos..slice.cell.bit_len() {
            self.push_bit(get_bit(slice.cell.data(), i));
        }
        self.refs.extend(refs.iter().cloned());
        Ok(self)
    }

    /// Appends a cell's bits and references (inline, not as a reference).
    pub fn store_cell(&mut self, cell: &Cell) -> Result<&mut Self, Error> {
        self.store_slice(&cell.parse())
    }

    /// Appends another builder's bits and references.
    pub fn store_builder(&mut self, other: &CellBuilder) -> Result<&mut Self, Error> {
        if other.refs.len() > self.available_refs() {
            return Err(Error::TooLarge);
        }
        self.store_bits(&other.data, other.bit_len)?;
        self.refs.extend(other.refs.iter().cloned());
        Ok(self)
    }

    fn data_bytes(&self) -> &[u8] {
        &self.data[..self.bit_len.div_ceil(8)]
    }

    /// The ordinary cell holding what was stored.
    pub fn build(&self) -> Result<Cell, Error> {
        Cell::create(
            CellType::Ordinary,
            self.data_bytes().into(),
            self.bit_len,
            self.refs.clone(),
        )
    }

    /// The exotic cell holding what was stored, its type taken from the
    /// first byte (see [`Cell::new_exotic`]).
    pub fn build_exotic(&self) -> Result<Cell, Error> {
        Cell::new_exotic(self.data_bytes(), self.bit_len, self.refs.clone())
    }
}

/// A reader over a cell's bits and references, from the front.
///
/// Every `load_*` method fails with [`Error::UnexpectedEof`] when the cell
/// has too few bits or references left, consuming nothing.
#[derive(Clone, Debug)]
pub struct CellSlice<'a> {
    cell: &'a Cell,
    pos: usize,
    ref_pos: usize,
}

impl<'a> CellSlice<'a> {
    /// The cell being read.
    pub fn cell(&self) -> &'a Cell {
        self.cell
    }

    /// The bits left.
    pub fn remaining_bits(&self) -> usize {
        self.cell.bit_len() - self.pos
    }

    /// The references left.
    pub fn remaining_refs(&self) -> usize {
        self.cell.refs().len() - self.ref_pos
    }

    /// Whether no bits and no references are left.
    pub fn is_empty(&self) -> bool {
        self.remaining_bits() == 0 && self.remaining_refs() == 0
    }

    /// Fails with [`Error::TrailingData`] unless everything was read.
    pub fn end_parse(&self) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }

    fn need(&self, bits: usize) -> Result<(), Error> {
        if bits > self.remaining_bits() {
            Err(Error::UnexpectedEof)
        } else {
            Ok(())
        }
    }

    fn next_bit(&mut self) -> bool {
        let b = get_bit(self.cell.data(), self.pos);
        self.pos += 1;
        b
    }

    /// Skips `bits` bits.
    pub fn skip_bits(&mut self, bits: usize) -> Result<(), Error> {
        self.need(bits)?;
        self.pos += bits;
        Ok(())
    }

    /// Reads one bit.
    pub fn load_bit(&mut self) -> Result<bool, Error> {
        self.need(1)?;
        Ok(self.next_bit())
    }

    /// Reads a `bits`-bit unsigned big-endian integer (`bits` up to 128).
    pub fn load_uint(&mut self, bits: usize) -> Result<u128, Error> {
        if bits > 128 {
            return Err(Error::Overflow);
        }
        self.need(bits)?;
        let mut v = 0u128;
        for _ in 0..bits {
            v = v << 1 | self.next_bit() as u128;
        }
        Ok(v)
    }

    /// Reads a `bits`-bit two's complement integer (`bits` 1 to 128).
    pub fn load_int(&mut self, bits: usize) -> Result<i128, Error> {
        if bits == 0 || bits > 128 {
            return Err(Error::Overflow);
        }
        let v = self.load_uint(bits)?;
        Ok(if bits < 128 && v >> (bits - 1) & 1 != 0 {
            (v | (u128::MAX << bits)) as i128
        } else {
            v as i128
        })
    }

    /// Reads `out.len()` whole bytes.
    pub fn load_bytes(&mut self, out: &mut [u8]) -> Result<(), Error> {
        self.need(out.len() * 8)?;
        for o in out.iter_mut() {
            let mut b = 0u8;
            for _ in 0..8 {
                b = b << 1 | self.next_bit() as u8;
            }
            *o = b;
        }
        Ok(())
    }

    /// Reads `N` whole bytes.
    pub fn load_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0u8; N];
        self.load_bytes(&mut out)?;
        Ok(out)
    }

    /// Reads a `Coins` amount (`VarUInteger 16`). Rejects a leading
    /// zero byte with [`Error::NonCanonical`]. Zero uses a length of 0.
    pub fn load_coins(&mut self) -> Result<u128, Error> {
        let save = self.pos;
        let len = self.load_uint(4)? as usize;
        let value = self.load_uint(len * 8).inspect_err(|_| self.pos = save)?;
        if len > 0 && value >> ((len - 1) * 8) == 0 {
            self.pos = save;
            return Err(Error::NonCanonical);
        }
        Ok(value)
    }

    /// Reads a `MsgAddress`: `Some` for `addr_std` without anycast, `None`
    /// for `addr_none`. Fails with [`Error::UnsupportedField`] for
    /// `addr_extern`, `addr_var` and anycast addresses.
    pub fn load_address(&mut self) -> Result<Option<Address>, Error> {
        let save = self.pos;
        let r = self.load_address_inner();
        if r.is_err() {
            self.pos = save;
        }
        r
    }

    fn load_address_inner(&mut self) -> Result<Option<Address>, Error> {
        match self.load_uint(2)? {
            0b00 => Ok(None),
            0b10 => {
                if self.load_bit()? {
                    return Err(Error::UnsupportedField);
                }
                let workchain = self.load_int(8)? as i8;
                let hash = self.load_array::<32>()?;
                Ok(Some(Address::new(workchain, hash)))
            }
            _ => Err(Error::UnsupportedField),
        }
    }

    /// Reads the next reference.
    pub fn load_ref(&mut self) -> Result<&'a Cell, Error> {
        let r = self
            .cell
            .refs()
            .get(self.ref_pos)
            .ok_or(Error::UnexpectedEof)?;
        self.ref_pos += 1;
        Ok(r)
    }

    /// Reads `Maybe ^Cell`.
    pub fn load_maybe_ref(&mut self) -> Result<Option<&'a Cell>, Error> {
        if self.remaining_bits() == 0 {
            return Err(Error::UnexpectedEof);
        }
        if get_bit(self.cell.data(), self.pos) {
            if self.remaining_refs() == 0 {
                return Err(Error::UnexpectedEof);
            }
            self.pos += 1;
            self.load_ref().map(Some)
        } else {
            self.pos += 1;
            Ok(None)
        }
    }

    /// The bits and references left, as a new ordinary cell.
    pub fn to_cell(&self) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        b.store_slice(self)?;
        b.build()
    }
}
