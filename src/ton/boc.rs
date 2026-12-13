//! Bags of cells (BOC): the binary form cells travel in, from the
//! `b5ee9c72` magic to the optional CRC32C.
//!
//! ```text
//! serialized_boc#b5ee9c72 has_idx:(## 1) has_crc32c:(## 1)
//!   has_cache_bits:(## 1) flags:(## 2) { flags = 0 }
//!   size:(## 3) { size <= 4 } off_bytes:(## 8) { off_bytes <= 8 }
//!   cells:(##(size * 8)) roots:(##(size * 8)) absent:(##(size * 8))
//!   tot_cells_size:(##(off_bytes * 8)) root_list:(roots * ##(size * 8))
//!   index:has_idx?(cells * ##(off_bytes * 8))
//!   cell_data:(tot_cells_size * [ uint8 ]) crc32c:has_crc32c?uint32
//! ```
//!
//! [`serialize`] orders the cells as the node does (`BagOfCells` in
//! `crypto/vm/boc.cpp` of ton-blockchain/ton), so a bag of cells produced
//! by the node re-serializes byte for byte. [`deserialize`] also reads the
//! two legacy magics (`68ff65f3`, `acc3a728`), and is strict: the header
//! sizes must add up to the input, no trailing byte, every reference to a
//! later cell, data without an overlong completion tag, level masks as
//! computed, stored hashes and depths checked at each significant level,
//! and the index, cache bits and CRC32C verified when present.
//! Absent cells (`absent` above zero, cells given only by their
//! hashes) are refused with [`Error::UnsupportedField`], as the node's
//! deserializer refuses them (`"TODO: absent cells"` in `boc.cpp`).

use alloc::collections::BTreeMap;

use super::cell::{Cell, CellType, augmented_data, bits_descriptor, mask_significant};
pub use crate::Error;
use crate::prelude::*;

/// The magic of a generic bag of cells, `b5ee9c72`.
pub const BOC_MAGIC: u32 = 0xb5ee9c72;
const MAGIC_IDX: u32 = 0x68ff65f3;
const MAGIC_IDX_CRC32C: u32 = 0xacc3a728;

/// CRC32C (Castagnoli, reflected polynomial `0x82f63b78`), the checksum
/// of a bag of cells (stored little-endian after it).
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82f6_3b78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::UnexpectedEof)?;
        let s = self.data.get(self.pos..end).ok_or(Error::UnexpectedEof)?;
        self.pos = end;
        Ok(s)
    }

    fn uint(&mut self, n: usize) -> Result<u64, Error> {
        Ok(self.take(n)?.iter().fold(0u64, |v, &b| v << 8 | b as u64))
    }
}

/// Reads a bag of cells, returning its root cells.
pub fn deserialize(bytes: &[u8]) -> Result<Vec<Cell>, Error> {
    let mut r = Reader {
        data: bytes,
        pos: 0,
    };
    let magic = r.uint(4)? as u32;
    let (has_idx, has_crc, has_cache_bits, size) = match magic {
        BOC_MAGIC => {
            let b = r.uint(1)? as u8;
            if b & 0x18 != 0 {
                return Err(Error::InvalidData);
            }
            (
                b & 0x80 != 0,
                b & 0x40 != 0,
                b & 0x20 != 0,
                (b & 7) as usize,
            )
        }
        MAGIC_IDX | MAGIC_IDX_CRC32C => {
            (true, magic == MAGIC_IDX_CRC32C, false, r.uint(1)? as usize)
        }
        _ => return Err(Error::InvalidData),
    };
    if has_cache_bits && !has_idx {
        return Err(Error::InvalidData);
    }
    if !(1..=4).contains(&size) {
        return Err(Error::InvalidData);
    }
    let off_bytes = r.uint(1)? as usize;
    if !(1..=8).contains(&off_bytes) {
        return Err(Error::InvalidData);
    }
    let cells = r.uint(size)? as usize;
    let roots = r.uint(size)? as usize;
    let absent = r.uint(size)? as usize;
    let tot_cells_size = r.uint(off_bytes)?;
    if cells == 0 || roots == 0 || roots > cells {
        return Err(Error::InvalidData);
    }
    if absent != 0 {
        return Err(Error::UnsupportedField);
    }
    if magic != BOC_MAGIC && roots != 1 {
        return Err(Error::InvalidData);
    }
    // Every cell takes at least two bytes: this bounds the allocations.
    if tot_cells_size > bytes.len() as u64 || (cells as u64) * 2 > tot_cells_size {
        return Err(Error::InvalidData);
    }
    let tot_cells_size = tot_cells_size as usize;

    let mut root_list = Vec::with_capacity(roots);
    let mut uses = if has_cache_bits {
        vec![0u8; cells]
    } else {
        Vec::new()
    };
    if magic == BOC_MAGIC {
        for _ in 0..roots {
            let i = r.uint(size)? as usize;
            if i >= cells {
                return Err(Error::InvalidData);
            }
            if has_cache_bits {
                uses[i] = uses[i].saturating_add(1);
            }
            root_list.push(i);
        }
    } else {
        root_list.push(0);
    }
    let index = if has_idx {
        let len = cells.checked_mul(off_bytes).ok_or(Error::InvalidData)?;
        Some(r.take(len)?)
    } else {
        None
    };
    let cell_data = r.take(tot_cells_size)?;
    if has_crc {
        let body = r.pos;
        let stored = r.take(4)?;
        if crc32c(&bytes[..body]).to_le_bytes() != stored {
            return Err(Error::BadChecksum);
        }
    }
    if r.pos != bytes.len() {
        return Err(Error::TrailingData);
    }

    // Parse every cell's descriptor, data and reference indices.
    struct Raw<'a> {
        cell_type: CellType,
        level_mask: u8,
        data: &'a [u8],
        bit_len: usize,
        refs: [usize; 4],
        ref_num: usize,
        stored: Option<(&'a [u8], &'a [u8])>,
    }
    let mut raws: Vec<Raw<'_>> = Vec::with_capacity(cells);
    let mut c = Reader {
        data: cell_data,
        pos: 0,
    };
    for i in 0..cells {
        let d1 = c.uint(1)? as u8;
        let d2 = c.uint(1)? as usize;
        let ref_num = (d1 & 7) as usize;
        if ref_num > 4 {
            return Err(Error::InvalidData);
        }
        let exotic = d1 & 8 != 0;
        let with_hashes = d1 & 16 != 0;
        let level_mask = d1 >> 5;
        let stored = if with_hashes {
            let n = level_mask.count_ones() as usize + 1;
            Some((c.take(32 * n)?, c.take(2 * n)?))
        } else {
            None
        };
        let data_len = (d2 >> 1) + (d2 & 1);
        let data = c.take(data_len)?;
        let bit_len = if d2 & 1 != 0 {
            let last = data[data_len - 1];
            if last & 0x7f == 0 {
                return Err(Error::NonCanonical);
            }
            (data_len - 1) * 8 + 7 - last.trailing_zeros() as usize
        } else {
            data_len * 8
        };
        let cell_type = if exotic {
            match data.first() {
                Some(1) => CellType::PrunedBranch,
                Some(2) => CellType::Library,
                Some(3) => CellType::MerkleProof,
                Some(4) => CellType::MerkleUpdate,
                _ => return Err(Error::InvalidData),
            }
        } else {
            CellType::Ordinary
        };
        let mut refs = [0usize; 4];
        for rf in refs.iter_mut().take(ref_num) {
            let k = c.uint(size)? as usize;
            if k <= i || k >= cells {
                return Err(Error::InvalidData);
            }
            if has_cache_bits {
                uses[k] = uses[k].saturating_add(1);
            }
            *rf = k;
        }
        if let Some(index) = index {
            let e = &index[i * off_bytes..(i + 1) * off_bytes];
            let mut entry = e.iter().fold(0u64, |v, &b| v << 8 | b as u64);
            if has_cache_bits {
                // All references point forward, so by now we have counted
                // every use of this cell, including entries in the root list.
                if (entry & 1 != 0) != (uses[i] > 1) {
                    return Err(Error::InvalidData);
                }
                entry >>= 1;
            }
            if entry != c.pos as u64 {
                return Err(Error::InvalidData);
            }
        }
        raws.push(Raw {
            cell_type,
            level_mask,
            data,
            bit_len,
            refs,
            ref_num,
            stored,
        });
    }
    if c.pos != cell_data.len() {
        return Err(Error::InvalidData);
    }

    // Build the cells from the last one, each referring to later ones.
    let mut built: Vec<Option<Cell>> = vec![None; cells];
    for i in (0..cells).rev() {
        let raw = &raws[i];
        let refs = raw.refs[..raw.ref_num]
            .iter()
            .map(|&k| built[k].clone().ok_or(Error::InvalidData))
            .collect::<Result<Vec<_>, _>>()?;
        let mut data: Box<[u8]> = raw.data.into();
        if !raw.bit_len.is_multiple_of(8) {
            let n = data.len();
            data[n - 1] &= !(0xffu8 >> (raw.bit_len % 8));
        }
        let cell = Cell::create(raw.cell_type, data, raw.bit_len, refs)?;
        if cell.level_mask() != raw.level_mask {
            return Err(Error::InvalidData);
        }
        if let Some((hashes, depths)) = raw.stored {
            let (hashes, _) = hashes.as_chunks::<32>();
            let (depths, _) = depths.as_chunks::<2>();
            let levels = (0..=cell.level()).filter(|&l| mask_significant(raw.level_mask, l));
            for (level, (hash, depth)) in levels.zip(hashes.iter().zip(depths)) {
                if cell.hash_at(level) != *hash || cell.depth_at(level).to_be_bytes() != *depth {
                    return Err(Error::InvalidData);
                }
            }
        }
        built[i] = Some(cell);
    }
    Ok(root_list
        .into_iter()
        .map(|i| built[i].clone().expect("every cell is built"))
        .collect())
}

struct Info {
    cell: Cell,
    refs: [usize; 4],
    ref_num: usize,
    wt: u8,
    new_idx: i64,
    new_refs: [usize; 4],
}

/// The weight cap of the node's cell ordering (`max_cell_whs`).
const MAX_CELL_WHS: i32 = 64;

/// Serializes `roots` (and every cell under them, each once) as a bag of
/// cells, with an index and a CRC32C if asked.
///
/// The cells are ordered as the node orders them, the smallest reference
/// and offset widths are used, and no cell hashes are stored. The root
/// count must be positive and at most the number of distinct cells.
pub fn serialize(roots: &[Cell], index: bool, crc: bool) -> Result<Vec<u8>, Error> {
    if roots.is_empty() {
        return Err(Error::InvalidData);
    }
    // Import: children first, each cell once (by hash).
    let mut list: Vec<Info> = Vec::new();
    let mut seen: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut root_idx = Vec::with_capacity(roots.len());
    for root in roots {
        if let Some(&i) = seen.get(&root.hash()) {
            root_idx.push(i);
            continue;
        }
        // (cell, next child, child indices, weight sum)
        let mut stack: Vec<(Cell, usize, [usize; 4], u32)> = vec![(root.clone(), 0, [0; 4], 1)];
        loop {
            let top = stack.last_mut().expect("non-empty");
            if top.1 < top.0.refs().len() {
                let child = top.0.refs()[top.1].clone();
                if let Some(&i) = seen.get(&child.hash()) {
                    top.2[top.1] = i;
                    top.3 += list[i].wt as u32;
                    top.1 += 1;
                } else {
                    stack.push((child, 0, [0; 4], 1));
                }
                continue;
            }
            let (cell, _, refs, sum) = stack.pop().expect("non-empty");
            let idx = list.len();
            seen.insert(cell.hash(), idx);
            let ref_num = cell.refs().len();
            let wt = sum.min(255) as u8;
            list.push(Info {
                cell,
                refs,
                ref_num,
                wt,
                new_idx: -1,
                new_refs: [0; 4],
            });
            match stack.last_mut() {
                Some(parent) => {
                    parent.2[parent.1] = idx;
                    parent.3 += wt as u32;
                    parent.1 += 1;
                }
                None => {
                    root_idx.push(idx);
                    break;
                }
            }
        }
    }
    let n = list.len();
    // The generic BoC header requires roots + absent <= cells.
    if roots.len() > n {
        return Err(Error::InvalidData);
    }

    // Weights (`BagOfCells::reorder_cells`).
    for i in (0..n).rev() {
        let s = list[i].ref_num as i32;
        let mut c = s;
        let mut sum = MAX_CELL_WHS - 1;
        let mut mask = 0u8;
        for j in 0..s {
            let wt = list[list[i].refs[j as usize]].wt as i32;
            let limit = (MAX_CELL_WHS - 1 + j) / s;
            if wt <= limit {
                sum -= wt;
                c -= 1;
                mask |= 1 << j;
            }
        }
        if c != 0 {
            for j in 0..s {
                if mask & (1 << j) == 0 {
                    let k = list[i].refs[j as usize];
                    let limit = sum / c;
                    sum += 1;
                    if list[k].wt as i32 > limit {
                        list[k].wt = limit as u8;
                    }
                }
            }
        }
    }
    for i in 0..n {
        let sum = 1
            + (0..list[i].ref_num)
                .map(|j| list[list[i].refs[j]].wt as u32)
                .sum::<u32>();
        list[i].wt = if sum <= list[i].wt as u32 {
            sum as u8
        } else {
            0
        };
    }
    let mut order: Vec<usize> = Vec::with_capacity(n);
    for &r in &root_idx {
        revisit(&mut list, &mut order, r, 0);
        revisit(&mut list, &mut order, r, 1);
    }
    for &r in &root_idx {
        revisit(&mut list, &mut order, r, 2);
    }
    debug_assert_eq!(order.len(), n);

    // Sizes.
    let mut size = 1usize;
    while size <= 4 && n as u64 >= 1u64 << (size * 8) {
        size += 1;
    }
    if size > 4 {
        return Err(Error::TooLarge);
    }
    let data_size: usize = list
        .iter()
        .map(|c| 2 + c.cell.data().len() + c.ref_num * size)
        .sum();
    let mut off_bytes = 1usize;
    while off_bytes < 8 && (data_size as u64) >= 1u64 << (off_bytes * 8) {
        off_bytes += 1;
    }

    let mut out = Vec::with_capacity(
        6 + 3 * size
            + off_bytes
            + roots.len() * size
            + data_size
            + if index { n * off_bytes } else { 0 }
            + 4,
    );
    let put =
        |out: &mut Vec<u8>, v: u64, w: usize| out.extend_from_slice(&v.to_be_bytes()[8 - w..]);
    out.extend_from_slice(&BOC_MAGIC.to_be_bytes());
    out.push((index as u8) << 7 | (crc as u8) << 6 | size as u8);
    out.push(off_bytes as u8);
    put(&mut out, n as u64, size);
    put(&mut out, roots.len() as u64, size);
    put(&mut out, 0, size);
    put(&mut out, data_size as u64, off_bytes);
    // Output position of a cell: the reverse of the allocation order.
    let pos = |list: &[Info], i: usize| n - 1 - list[i].new_idx as usize;
    for &r in &root_idx {
        put(&mut out, pos(&list, r) as u64, size);
    }
    if index {
        let mut offs = 0usize;
        for &i in order.iter().rev() {
            offs += 2 + list[i].cell.data().len() + list[i].ref_num * size;
            put(&mut out, offs as u64, off_bytes);
        }
    }
    for &i in order.iter().rev() {
        let info = &list[i];
        let cell = &info.cell;
        let d1 = info.ref_num as u8 + if cell.is_exotic() { 8 } else { 0 } + 32 * cell.level_mask();
        out.push(d1);
        out.push(bits_descriptor(cell.bit_len()));
        augmented_data(cell.data(), cell.bit_len(), &mut out);
        for &k in &info.new_refs[..info.ref_num] {
            put(&mut out, (n - 1 - k) as u64, size);
        }
    }
    if crc {
        let c = crc32c(&out);
        out.extend_from_slice(&c.to_le_bytes());
    }
    Ok(out)
}

/// `BagOfCells::revisit`: force 0 previsits (down to the cells of weight
/// 0, which are visited), 1 visits (allocating every child), 2 allocates.
fn revisit(list: &mut [Info], order: &mut Vec<usize>, idx: usize, force: u8) -> i64 {
    let ni = list[idx].new_idx;
    if ni >= 0 {
        return ni;
    }
    if force == 0 {
        if ni != -1 {
            return ni;
        }
        for j in (0..list[idx].ref_num).rev() {
            let child = list[idx].refs[j];
            let special = list[child].wt == 0;
            revisit(list, order, child, special as u8);
        }
        list[idx].new_idx = -2;
        return -2;
    }
    if force > 1 {
        let i = order.len() as i64;
        list[idx].new_idx = i;
        order.push(idx);
        return i;
    }
    if ni == -3 {
        return -3;
    }
    if list[idx].wt == 0 {
        revisit(list, order, idx, 0);
    }
    for j in (0..list[idx].ref_num).rev() {
        revisit(list, order, list[idx].refs[j], 1);
    }
    for j in (0..list[idx].ref_num).rev() {
        let k = revisit(list, order, list[idx].refs[j], 2);
        list[idx].new_refs[j] = k as usize;
    }
    list[idx].new_idx = -3;
    -3
}

impl Cell {
    /// Reads a bag of cells with exactly one root.
    pub fn from_boc(bytes: &[u8]) -> Result<Cell, Error> {
        let mut roots = deserialize(bytes)?;
        if roots.len() != 1 {
            return Err(Error::InvalidData);
        }
        Ok(roots.pop().expect("one root"))
    }

    /// Reads a base64 bag of cells (standard or url-safe alphabet, padded
    /// or not) with exactly one root, as APIs return them (`te6cc...`).
    pub fn from_boc_base64(text: &str) -> Result<Cell, Error> {
        Cell::from_boc(&decode_base64(text)?)
    }

    /// This cell as a bag of cells with a CRC32C and no index, the form
    /// wallets send (`te6cck...` in base64).
    pub fn to_boc(&self) -> Vec<u8> {
        serialize(core::slice::from_ref(self), false, true).expect("one root")
    }

    /// [`to_boc`](Cell::to_boc) in standard padded base64.
    pub fn to_boc_base64(&self) -> String {
        crate::base64::encode(&self.to_boc())
    }
}

/// Decodes base64 in either alphabet, with or without padding.
fn decode_base64(text: &str) -> Result<Vec<u8>, Error> {
    let mut s: String = text
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    while !s.len().is_multiple_of(4) {
        s.push('=');
    }
    Ok(crate::base64::decode(&s)?)
}
