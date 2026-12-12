//! BCS (Binary Canonical Serialization), the wire format of Move chains
//! (Sui and Aptos), and the Move type tags both of them carry in their
//! transactions.
//!
//! BCS is a non-self-describing format with exactly one encoding per value:
//!
//! - fixed-width integers (`u8` to `u128`, and `u256` as 32 bytes) are
//!   little-endian; `bool` is one byte, `0` or `1`;
//! - sequence lengths and enum variant indices are ULEB128 `u32`s (lengths
//!   at most 2^31 - 1), in their shortest form;
//! - a vector is its length then its elements; a string is a byte vector
//!   holding UTF-8; a fixed-size array is its elements, with no length;
//! - an `Option` is a vector of at most one element (`0`, or `1` then the
//!   value); an enum is its variant index then the variant's fields; a
//!   struct is its fields in order.
//!
//! [`Reader`] decodes strictly: a non-canonical ULEB128, a `bool` other
//! than `0` or `1`, an unknown variant, invalid UTF-8 or bytes left after
//! the value are errors, so a decoded value re-encodes to the same bytes.
//! [`Encoder`] writes into a `Vec<u8>` (with `alloc`) or, without a heap,
//! into a caller buffer through [`SliceEncoder`]. Types implement [`Bcs`]
//! to go both ways.
//!
//! Spec: <https://github.com/diem/bcs/blob/30ce9f4ac51342d2fb4c04c4f5b40683d9652dc6/README.md>.
//!
//! ```
//! use outscript::bcs::{Bcs, Reader, SliceEncoder};
//!
//! let mut buf = [0u8; 16];
//! let n = (300u16, Some(true)).encode_to_slice(&mut buf).unwrap();
//! assert_eq!(&buf[..n], &[0x2c, 0x01, 0x01, 0x01]);
//! assert_eq!(<(u16, Option<bool>)>::from_bcs(&buf[..n]).unwrap(), (300, Some(true)));
//!
//! // a non-canonical length (0x80 0x00 for 0) is refused
//! assert!(Reader::new(&[0x80, 0x00]).uleb128().is_err());
//! ```

#[cfg(feature = "alloc")]
use crate::prelude::*;

pub use crate::Error;

/// The longest sequence BCS allows: 2^31 - 1 elements.
pub const MAX_SEQUENCE_LENGTH: u32 = (1 << 31) - 1;

// --- decoding ---

/// A strict BCS decoder over a byte slice.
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

    /// Whether every byte has been read.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Fails with [`Error::TrailingData`] unless every byte has been read.
    pub fn finish(self) -> Result<(), Error> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }

    /// The next `n` raw bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.data.len() < n {
            return Err(Error::UnexpectedEof);
        }
        let (a, b) = self.data.split_at(n);
        self.data = b;
        Ok(a)
    }

    /// A fixed-size byte array (no length prefix).
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    /// A `u8`.
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    /// A little-endian `u16`.
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.fixed()?))
    }

    /// A little-endian `u32`.
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.fixed()?))
    }

    /// A little-endian `u64`.
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.fixed()?))
    }

    /// A little-endian `u128`.
    pub fn u128(&mut self) -> Result<u128, Error> {
        Ok(u128::from_le_bytes(self.fixed()?))
    }

    /// A `u256`, as its 32 little-endian bytes.
    pub fn u256(&mut self) -> Result<[u8; 32], Error> {
        self.fixed()
    }

    /// A `bool`: fails with [`Error::InvalidData`] for a byte other than 0
    /// or 1.
    pub fn bool(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::InvalidData),
        }
    }

    /// A ULEB128 `u32` in its shortest form: fails with
    /// [`Error::NonCanonical`] for a padded encoding (a last byte of zero
    /// after the first) and with [`Error::Overflow`] past `u32::MAX`.
    pub fn uleb128(&mut self) -> Result<u32, Error> {
        let mut value: u64 = 0;
        for shift in (0..).step_by(7).take(5) {
            let byte = self.u8()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                if shift > 0 && byte == 0 {
                    return Err(Error::NonCanonical);
                }
                return u32::try_from(value).map_err(|_| Error::Overflow);
            }
        }
        Err(Error::Overflow)
    }

    /// A sequence length: a ULEB128 of at most [`MAX_SEQUENCE_LENGTH`]
    /// (else [`Error::TooLarge`]).
    pub fn len(&mut self) -> Result<usize, Error> {
        let len = self.uleb128()?;
        if len > MAX_SEQUENCE_LENGTH {
            return Err(Error::TooLarge);
        }
        Ok(len as usize)
    }

    /// An enum variant index.
    pub fn variant(&mut self) -> Result<u32, Error> {
        self.uleb128()
    }

    /// A byte vector (`vector<u8>`): its length, then the bytes.
    pub fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let len = self.len()?;
        self.take(len)
    }

    /// A string: a byte vector holding UTF-8 (else [`Error::InvalidData`]).
    pub fn str(&mut self) -> Result<&'a str, Error> {
        core::str::from_utf8(self.bytes()?).map_err(|_| Error::InvalidData)
    }

    /// An `Option<T>`: a tag `0` (none) or `1` then the value.
    pub fn option<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        if self.bool()? {
            Ok(Some(f(self)?))
        } else {
            Ok(None)
        }
    }

    /// A vector of `T`, each element read by `f`.
    #[cfg(feature = "alloc")]
    pub fn vec<T>(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let len = self.len()?;
        // every element takes at least a byte in practice; do not trust
        // the length for the allocation
        let mut v = Vec::with_capacity(len.min(self.data.len()));
        for _ in 0..len {
            v.push(f(self)?);
        }
        Ok(v)
    }
}

// --- encoding ---

/// A BCS output: bytes go in through [`put`](Encoder::put), and the
/// provided methods write each primitive.
///
/// Lengths are written as given: a sequence longer than
/// [`MAX_SEQUENCE_LENGTH`] encodes, but no decoder takes it back.
pub trait Encoder {
    /// Appends raw bytes.
    fn put(&mut self, data: &[u8]);

    /// A `u8`.
    fn put_u8(&mut self, v: u8) {
        self.put(&[v]);
    }

    /// A little-endian `u16`.
    fn put_u16(&mut self, v: u16) {
        self.put(&v.to_le_bytes());
    }

    /// A little-endian `u32`.
    fn put_u32(&mut self, v: u32) {
        self.put(&v.to_le_bytes());
    }

    /// A little-endian `u64`.
    fn put_u64(&mut self, v: u64) {
        self.put(&v.to_le_bytes());
    }

    /// A little-endian `u128`.
    fn put_u128(&mut self, v: u128) {
        self.put(&v.to_le_bytes());
    }

    /// A `u256`, given as its 32 little-endian bytes.
    fn put_u256(&mut self, le: &[u8; 32]) {
        self.put(le);
    }

    /// A `bool`.
    fn put_bool(&mut self, v: bool) {
        self.put_u8(u8::from(v));
    }

    /// A ULEB128 integer, in its shortest form.
    fn put_uleb128(&mut self, v: u64) {
        let mut buf = [0u8; 10];
        let n = uleb128_to_slice(v, &mut buf);
        self.put(&buf[..n]);
    }

    /// A sequence length.
    fn put_len(&mut self, len: usize) {
        self.put_uleb128(len as u64);
    }

    /// An enum variant index.
    fn put_variant(&mut self, index: u32) {
        self.put_uleb128(u64::from(index));
    }

    /// A byte vector: its length, then the bytes.
    fn put_bytes(&mut self, data: &[u8]) {
        self.put_len(data.len());
        self.put(data);
    }

    /// A string: its UTF-8 bytes as a byte vector.
    fn put_str(&mut self, s: &str) {
        self.put_bytes(s.as_bytes());
    }
}

/// Writes the shortest ULEB128 of `v` into `out`, returning its length.
fn uleb128_to_slice(mut v: u64, out: &mut [u8; 10]) -> usize {
    let mut n = 0;
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out[n] = byte;
            return n + 1;
        }
        out[n] = byte | 0x80;
        n += 1;
    }
}

#[cfg(feature = "alloc")]
impl Encoder for Vec<u8> {
    fn put(&mut self, data: &[u8]) {
        self.extend_from_slice(data);
    }
}

/// An [`Encoder`] into a caller buffer, for heap-free encoding; it
/// remembers whether the buffer overflowed.
#[derive(Debug)]
pub struct SliceEncoder<'a> {
    out: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl<'a> SliceEncoder<'a> {
    /// An encoder writing from the start of `out`.
    pub fn new(out: &'a mut [u8]) -> Self {
        SliceEncoder {
            out,
            pos: 0,
            overflow: false,
        }
    }

    /// The number of bytes written, or [`Error::BufferTooSmall`] if the
    /// buffer was too small.
    pub fn finish(self) -> Result<usize, Error> {
        if self.overflow {
            Err(Error::BufferTooSmall)
        } else {
            Ok(self.pos)
        }
    }
}

impl Encoder for SliceEncoder<'_> {
    fn put(&mut self, data: &[u8]) {
        let Some(end) = self.pos.checked_add(data.len()) else {
            self.overflow = true;
            return;
        };
        match self.out.get_mut(self.pos..end) {
            Some(dst) if !self.overflow => {
                dst.copy_from_slice(data);
                self.pos = end;
            }
            _ => self.overflow = true,
        }
    }
}

/// An [`Encoder`] feeding a hash, for the crate's digests.
#[cfg(feature = "sui")]
pub(crate) struct HashEncoder<D: purecrypto::hash::Digest>(pub(crate) D);

#[cfg(feature = "sui")]
impl<D: purecrypto::hash::Digest> Encoder for HashEncoder<D> {
    fn put(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

// --- the codec trait ---

/// A type with a BCS form.
pub trait Bcs: Sized {
    /// Writes the BCS form of `self`.
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E);

    /// Reads a value, leaving the reader after it.
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error>;

    /// The BCS form of `self`.
    #[cfg(feature = "alloc")]
    fn to_bcs(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.encode(&mut v);
        v
    }

    /// Writes the BCS form of `self` into `out`, returning its length, or
    /// fails with [`Error::BufferTooSmall`].
    fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut e = SliceEncoder::new(out);
        self.encode(&mut e);
        e.finish()
    }

    /// Decodes a whole value: no byte may follow it.
    fn from_bcs(data: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(data);
        let v = Self::decode(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

macro_rules! bcs_int {
    ($($t:ty => $put:ident, $get:ident;)*) => {$(
        impl Bcs for $t {
            fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
                e.$put(*self);
            }
            fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
                r.$get()
            }
        }
    )*};
}

bcs_int! {
    u8 => put_u8, u8;
    u16 => put_u16, u16;
    u32 => put_u32, u32;
    u64 => put_u64, u64;
    u128 => put_u128, u128;
    bool => put_bool, bool;
}

/// A fixed-size byte array: its bytes, with no length.
impl<const N: usize> Bcs for [u8; N] {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put(self);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.fixed()
    }
}

impl<T: Bcs> Bcs for Option<T> {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            Some(v) => {
                e.put_u8(1);
                v.encode(e);
            }
            None => e.put_u8(0),
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.option(T::decode)
    }
}

impl<A: Bcs, B: Bcs> Bcs for (A, B) {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.0.encode(e);
        self.1.encode(e);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok((A::decode(r)?, B::decode(r)?))
    }
}

#[cfg(feature = "alloc")]
impl<T: Bcs> Bcs for Vec<T> {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put_len(self.len());
        for v in self {
            v.encode(e);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.vec(T::decode)
    }
}

#[cfg(feature = "alloc")]
impl Bcs for String {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put_str(self);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(r.str()?.into())
    }
}

// --- hex account addresses (shared by the Sui and Aptos modules) ---

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parses 1 to 64 hex digits (an optional `0x` already stripped) as a
/// 32-byte big-endian address, left-padding with zeros.
pub(crate) fn parse_hex_address_digits(digits: &str) -> Result<[u8; 32], Error> {
    let d = digits.as_bytes();
    if d.is_empty() || d.len() > 64 {
        return Err(Error::InvalidAddress);
    }
    let mut out = [0u8; 32];
    // walk from the last digit, filling bytes from the end
    for (i, &c) in d.iter().rev().enumerate() {
        let v = nibble(c).ok_or(Error::InvalidAddress)?;
        out[31 - i / 2] |= if i % 2 == 0 { v } else { v << 4 };
    }
    Ok(out)
}

/// Writes `0x` and the 64 lowercase hex digits of `bytes`.
pub(crate) fn fmt_hex_long(
    f: &mut core::fmt::Formatter<'_>,
    bytes: &[u8; 32],
) -> core::fmt::Result {
    f.write_str("0x")?;
    for b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

// --- Move type tags ---

#[cfg(feature = "alloc")]
mod type_tag;
#[cfg(feature = "alloc")]
pub(crate) use type_tag::decode_identifier;
#[cfg(feature = "alloc")]
pub use type_tag::{
    ABILITY_COPY, ABILITY_DROP, ABILITY_KEY, ABILITY_STORE, FunctionParamOrReturnTag, FunctionTag,
    StructTag, TypeTag, is_valid_identifier,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uleb128_vectors() {
        // the table of the BCS README (diem/bcs at 30ce9f4)
        let cases: &[(u32, &[u8])] = &[
            (1, &[0x01]),
            (128, &[0x80, 0x01]),
            (16384, &[0x80, 0x80, 0x01]),
            (2097152, &[0x80, 0x80, 0x80, 0x01]),
            (268435456, &[0x80, 0x80, 0x80, 0x80, 0x01]),
            (9487, &[0x8f, 0x4a]),
        ];
        for &(v, bytes) in cases {
            let mut buf = [0u8; 10];
            let n = uleb128_to_slice(u64::from(v), &mut buf);
            assert_eq!(&buf[..n], bytes, "{v:#x}");
            let mut r = Reader::new(bytes);
            assert_eq!(r.uleb128().unwrap(), v);
            r.finish().unwrap();
        }
    }

    #[test]
    fn uleb128_strict() {
        assert_eq!(
            Reader::new(&[0x80, 0x00]).uleb128(),
            Err(Error::NonCanonical)
        );
        assert_eq!(
            Reader::new(&[0x81, 0x80, 0x00]).uleb128(),
            Err(Error::NonCanonical)
        );
        // 2^32 does not fit
        assert_eq!(
            Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x10]).uleb128(),
            Err(Error::Overflow)
        );
        assert_eq!(
            Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01]).uleb128(),
            Err(Error::Overflow)
        );
        assert_eq!(Reader::new(&[0x80]).uleb128(), Err(Error::UnexpectedEof));
        // 2^31 is past the sequence bound
        assert_eq!(
            Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x08]).len(),
            Err(Error::TooLarge)
        );
    }

    #[test]
    fn primitives() {
        // the BCS README's examples (diem/bcs at 30ce9f4)
        let mut buf = [0u8; 64];
        let n = (-1i8 as u8).encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0xff]);
        let n = 4660u16.encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0x34, 0x12]);
        let n = 305419896u32.encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0x78, 0x56, 0x34, 0x12]);
        let n = 1311768467750121216u64.encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0x00, 0xef, 0xcd, 0xab, 0x78, 0x56, 0x34, 0x12]);
        let n = Some(8u8).encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[1, 8]);
        let n = None::<u8>.encode_to_slice(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0]);
        assert_eq!(bool::from_bcs(&[2]), Err(Error::InvalidData));
        assert_eq!(u16::from_bcs(&[1, 2, 3]), Err(Error::TrailingData));
        assert_eq!(u32::from_bcs(&[1, 2, 3]), Err(Error::UnexpectedEof));
        assert_eq!(
            u128::from_bcs(&[1; 16]).unwrap(),
            u128::from_le_bytes([1; 16])
        );
        let mut tiny = [0u8; 3];
        assert_eq!(1u32.encode_to_slice(&mut tiny), Err(Error::BufferTooSmall));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn vectors_and_strings() {
        // the BCS README (diem/bcs at 30ce9f4): a vector and a string
        assert_eq!(vec![1u16, 2].to_bcs(), [2, 1, 0, 2, 0]);
        let s = String::from("çå∞≠¢õß∂ƒ∫");
        let want = [
            24, 0xc3, 0xa7, 0xc3, 0xa5, 0xe2, 0x88, 0x9e, 0xe2, 0x89, 0xa0, 0xc2, 0xa2, 0xc3, 0xb5,
            0xc3, 0x9f, 0xe2, 0x88, 0x82, 0xc6, 0x92, 0xe2, 0x88, 0xab,
        ];
        assert_eq!(s.to_bcs(), want);
        assert_eq!(String::from_bcs(&want).unwrap(), s);
        // a tuple of (u8, string)
        let t: (u8, String) = (0xff, "diem".into());
        assert_eq!(t.to_bcs(), [0xff, 4, b'd', b'i', b'e', b'm']);
        assert_eq!(String::from_bcs(&[1, 0xff]), Err(Error::InvalidData));
        // a length larger than the data
        assert_eq!(Vec::<u8>::from_bcs(&[5, 1]), Err(Error::UnexpectedEof));
        assert_eq!(
            Vec::<(u8, u16)>::from_bcs(&[2, 1, 2, 0, 3, 4, 0]).unwrap(),
            [(1, 2), (3, 4)]
        );
    }

    #[test]
    fn hex_addresses() {
        let a = parse_hex_address_digits("1").unwrap();
        assert_eq!(a[31], 1);
        assert!(a[..31].iter().all(|&b| b == 0));
        let a = parse_hex_address_digits("abc").unwrap();
        assert_eq!(&a[30..], &[0x0a, 0xbc]);
        assert!(parse_hex_address_digits("").is_err());
        assert!(parse_hex_address_digits("0g").is_err());
        assert!(parse_hex_address_digits(&"1".repeat(65)).is_err());
    }
}
