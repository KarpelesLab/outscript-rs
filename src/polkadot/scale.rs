//! The parts of the SCALE codec that transactions need: compact integers
//! and a strict reader. No heap.

use crate::Error;
use crate::InlineBytes;

/// The SCALE compact encoding of `v` (at most 17 bytes).
pub fn compact(v: u128) -> InlineBytes<17> {
    let mut out = InlineBytes::new();
    if v < 1 << 6 {
        out.push((v as u8) << 2);
    } else if v < 1 << 14 {
        out.extend_from_slice(&(((v as u16) << 2) | 1).to_le_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&(((v as u32) << 2) | 2).to_le_bytes());
    } else {
        let bytes = v.to_le_bytes();
        let len = 16 - (v.leading_zeros() as usize / 8);
        out.push((((len - 4) as u8) << 2) | 3);
        out.extend_from_slice(&bytes[..len]);
    }
    out
}

/// A strict SCALE reader over a byte slice.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader at the start of `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    /// The bytes not read yet.
    pub fn remaining(&self) -> &'a [u8] {
        self.data
    }

    /// Takes `n` bytes; fails with [`Error::UnexpectedEof`].
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.data.len() < n {
            return Err(Error::UnexpectedEof);
        }
        let (a, b) = self.data.split_at(n);
        self.data = b;
        Ok(a)
    }

    /// Takes `N` bytes as an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    /// Reads one byte.
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    /// Reads a little-endian `u32`.
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// Reads a compact integer; fails with [`Error::NonCanonical`] if it is
    /// not in its shortest form, and with [`Error::Overflow`] above
    /// `u128`.
    pub fn compact(&mut self) -> Result<u128, Error> {
        let b = self.u8()?;
        let v = match b & 3 {
            0 => u128::from(b >> 2),
            1 => {
                let v = u16::from_le_bytes([b, self.u8()?]) >> 2;
                if v < 1 << 6 {
                    return Err(Error::NonCanonical);
                }
                u128::from(v)
            }
            2 => {
                let rest = self.array::<3>()?;
                let v = u32::from_le_bytes([b, rest[0], rest[1], rest[2]]) >> 2;
                if v < 1 << 14 {
                    return Err(Error::NonCanonical);
                }
                u128::from(v)
            }
            _ => {
                let len = usize::from(b >> 2) + 4;
                if len > 16 {
                    return Err(Error::Overflow);
                }
                let mut buf = [0u8; 16];
                buf[..len].copy_from_slice(self.take(len)?);
                let v = u128::from_le_bytes(buf);
                if buf[len - 1] == 0 || v < 1 << 30 {
                    return Err(Error::NonCanonical);
                }
                v
            }
        };
        Ok(v)
    }

    /// Reads a compact integer that must fit a `u32`.
    pub fn compact_u32(&mut self) -> Result<u32, Error> {
        u32::try_from(self.compact()?).map_err(|_| Error::Overflow)
    }

    /// Reads a compact integer that must fit a `u64`.
    pub fn compact_u64(&mut self) -> Result<u64, Error> {
        u64::try_from(self.compact()?).map_err(|_| Error::Overflow)
    }

    /// Reads a compact length followed by that many bytes.
    pub fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::try_from(self.compact()?).map_err(|_| Error::Overflow)?;
        self.take(n)
    }
}
