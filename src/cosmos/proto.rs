//! The few pieces of the protobuf wire format the Cosmos messages need:
//! varints, tags, length-delimited fields, and a reader.
//!
//! Writing goes to any [`Out`]: a hasher (so a sign doc is hashed without a
//! heap), a length counter, or (with `alloc`) a `Vec`. Fields follow proto3:
//! scalars equal to their default are left out, embedded messages that
//! gogoproto declares non-nullable are always written.

#[cfg(feature = "alloc")]
use crate::Error;
#[cfg(feature = "alloc")]
use crate::prelude::*;

pub(crate) const WIRE_VARINT: u8 = 0;
#[cfg(feature = "alloc")]
pub(crate) const WIRE_FIXED64: u8 = 1;
pub(crate) const WIRE_LEN: u8 = 2;
#[cfg(feature = "alloc")]
pub(crate) const WIRE_FIXED32: u8 = 5;

/// Where encoded bytes go.
pub(crate) trait Out {
    fn put(&mut self, b: &[u8]);
}

/// A byte counter, to size embedded messages before writing them.
#[cfg(feature = "alloc")]
#[derive(Default)]
pub(crate) struct Count(pub(crate) usize);

#[cfg(feature = "alloc")]
impl Out for Count {
    fn put(&mut self, b: &[u8]) {
        self.0 += b.len();
    }
}

#[cfg(feature = "alloc")]
impl Out for Vec<u8> {
    fn put(&mut self, b: &[u8]) {
        self.extend_from_slice(b);
    }
}

/// A streaming hasher.
pub(crate) struct Hashing<D>(pub(crate) D);

impl<D: purecrypto::hash::Digest> Out for Hashing<D> {
    fn put(&mut self, b: &[u8]) {
        self.0.update(b);
    }
}

pub(crate) fn put_varint(o: &mut dyn Out, mut v: u64) {
    let mut buf = [0u8; 10];
    let mut n = 0;
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            buf[n] = b;
            n += 1;
            break;
        }
        buf[n] = b | 0x80;
        n += 1;
    }
    o.put(&buf[..n]);
}

pub(crate) fn put_tag(o: &mut dyn Out, field: u32, wire: u8) {
    put_varint(o, (u64::from(field) << 3) | u64::from(wire));
}

/// An integer field; proto3 omits zero.
pub(crate) fn put_uint(o: &mut dyn Out, field: u32, v: u64) {
    if v != 0 {
        put_tag(o, field, WIRE_VARINT);
        put_varint(o, v);
    }
}

/// A bytes or string field; proto3 omits empty ones.
pub(crate) fn put_bytes(o: &mut dyn Out, field: u32, b: &[u8]) {
    if !b.is_empty() {
        put_len(o, field, b);
    }
}

/// A length-delimited field, written even when empty (an element of a
/// repeated bytes field).
pub(crate) fn put_len(o: &mut dyn Out, field: u32, b: &[u8]) {
    put_tag(o, field, WIRE_LEN);
    put_varint(o, b.len() as u64);
    o.put(b);
}

/// A message that encodes itself.
#[cfg(feature = "alloc")]
pub(crate) trait Message {
    fn write(&self, o: &mut dyn Out);

    fn encoded_len(&self) -> usize {
        let mut c = Count(0);
        self.write(&mut c);
        c.0
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.encoded_len());
        self.write(&mut v);
        v
    }
}

/// An embedded message field, always written (gogoproto non-nullable, or a
/// present nullable one).
#[cfg(feature = "alloc")]
pub(crate) fn put_msg(o: &mut dyn Out, field: u32, m: &dyn Message) {
    put_tag(o, field, WIRE_LEN);
    put_varint(o, m.encoded_len() as u64);
    m.write(o);
}

/// Reads protobuf fields off a byte slice.
#[cfg(feature = "alloc")]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

#[cfg(feature = "alloc")]
impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub(crate) fn varint(&mut self) -> Result<u64, Error> {
        let mut v: u64 = 0;
        for i in 0..10 {
            let b = *self.buf.get(self.pos).ok_or(Error::UnexpectedEof)?;
            self.pos += 1;
            if i == 9 && b > 1 {
                return Err(Error::Overflow);
            }
            v |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(Error::Overflow)
    }

    /// The next field's number and wire type, or `None` at the end.
    pub(crate) fn tag(&mut self) -> Result<Option<(u32, u8)>, Error> {
        if self.pos == self.buf.len() {
            return Ok(None);
        }
        let t = self.varint()?;
        let field = u32::try_from(t >> 3).map_err(|_| Error::InvalidData)?;
        if field == 0 {
            return Err(Error::InvalidData);
        }
        Ok(Some((field, (t & 7) as u8)))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(len).ok_or(Error::UnexpectedEof)?;
        let s = self.buf.get(self.pos..end).ok_or(Error::UnexpectedEof)?;
        self.pos = end;
        Ok(s)
    }

    /// A length-delimited value.
    pub(crate) fn bytes(&mut self, wire: u8) -> Result<&'a [u8], Error> {
        if wire != WIRE_LEN {
            return Err(Error::InvalidData);
        }
        let len = usize::try_from(self.varint()?).map_err(|_| Error::TooLarge)?;
        self.take(len)
    }

    /// A UTF-8 string value.
    pub(crate) fn string(&mut self, wire: u8) -> Result<String, Error> {
        let b = self.bytes(wire)?;
        core::str::from_utf8(b)
            .map(String::from)
            .map_err(|_| Error::InvalidData)
    }

    /// A varint value.
    pub(crate) fn uint(&mut self, wire: u8) -> Result<u64, Error> {
        if wire != WIRE_VARINT {
            return Err(Error::InvalidData);
        }
        self.varint()
    }

    /// Skips a value of any wire type but the deprecated groups.
    pub(crate) fn skip(&mut self, wire: u8) -> Result<(), Error> {
        match wire {
            WIRE_VARINT => self.varint().map(|_| ()),
            WIRE_FIXED64 => self.take(8).map(|_| ()),
            WIRE_LEN => self.bytes(wire).map(|_| ()),
            WIRE_FIXED32 => self.take(4).map(|_| ()),
            _ => Err(Error::InvalidData),
        }
    }
}
