//! EVM ABI encoding and canonical decoding.
//!
//! The fixed-size helpers ([`function_selector`], [`address_word`],
//! [`uint_word`], [`erc20_transfer_calldata`]) never allocate. The dynamic
//! `AbiBuffer` encoder and the `decode_abi` and `decode_evm_call` decoders
//! need `alloc`. Integers wider than 64 bits are
//! [`crate::U256`] (`uint256`) and [`crate::I256`] (`int256`).

pub use crate::Error;

#[cfg(feature = "alloc")]
use crate::prelude::*;

#[cfg(feature = "alloc")]
use crate::u256::{I256, U256};

use purecrypto::hash::{Digest, Keccak256};

#[cfg(feature = "alloc")]
use crate::out::Out;

#[cfg(feature = "alloc")]
mod decode;
#[cfg(feature = "alloc")]
pub use decode::{decode_abi, decode_evm_call};

/// Returns the 4-byte function selector for a signature such as
/// `"transfer(address,uint256)"`: the first 4 bytes of its keccak-256 hash.
///
/// The selector is defined over canonical type names, so the aliases `uint`
/// and `int` in the parameter list are hashed as `uint256` and `int256`:
/// `"f(uint)"` and `"f(uint256)"` give the same selector.
pub fn function_selector(signature: &str) -> [u8; 4] {
    let b = signature.as_bytes();
    let is_word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut hash = Keccak256::new();
    // the name, up to the parameter list, is hashed as written
    let mut i = b.iter().position(|&c| c == b'(').unwrap_or(b.len());
    hash.update(&b[..i]);
    while i < b.len() {
        let start = i;
        if is_word(b[i]) {
            while i < b.len() && is_word(b[i]) {
                i += 1;
            }
            hash.update(&b[start..i]);
            if matches!(&b[start..i], b"uint" | b"int") {
                hash.update(b"256");
            }
        } else {
            i += 1;
            hash.update(&b[start..i]);
        }
    }
    let h: [u8; 32] = hash.finalize();
    [h[0], h[1], h[2], h[3]]
}

/// Encodes a 20-byte address as a 32-byte ABI word (left-padded with zeros).
pub fn address_word(addr: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(addr);
    w
}

/// Encodes an unsigned integer as a 32-byte big-endian ABI word.
pub fn uint_word(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

/// Builds ERC-20 `transfer(address,uint256)` calldata for sending `amount` (a
/// 32-byte big-endian uint256, e.g. from [`uint_word`]) to `to`.
pub fn erc20_transfer_calldata(to: &[u8; 20], amount: &[u8; 32]) -> [u8; 68] {
    let mut out = [0u8; 68];
    out[..4].copy_from_slice(&function_selector("transfer(address,uint256)"));
    out[4..36].copy_from_slice(&address_word(to));
    out[36..].copy_from_slice(amount);
    out
}

/// The width of an integer type: `prefix` (`uint` or `int`) alone means 256
/// bits, otherwise it is followed by a multiple of 8 from 8 to 256.
#[cfg(feature = "alloc")]
fn int_bits(t: &str, prefix: &str) -> Option<u32> {
    let n = t.strip_prefix(prefix)?;
    if n.is_empty() {
        return Some(256);
    }
    if n.starts_with('0') || !n.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let bits: u32 = n.parse().ok()?;
    (bits.is_multiple_of(8) && (8..=256).contains(&bits)).then_some(bits)
}

/// The size of a fixed-size byte array type, `bytes1` to `bytes32`.
#[cfg(feature = "alloc")]
fn fixed_bytes_len(t: &str) -> Option<usize> {
    let n = t.strip_prefix("bytes")?;
    if n.is_empty() || n.starts_with('0') || !n.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let len: usize = n.parse().ok()?;
    (1..=32).contains(&len).then_some(len)
}

#[cfg(feature = "alloc")]
const MAX_DEPTH: usize = 32;

/// Parse the element type even for empty arrays and reuse it for every value.
#[cfg(feature = "alloc")]
enum AbiType {
    Integer { bits: u32, signed: bool },
    Bool,
    Address,
    Bytes,
    String,
    FixedBytes(usize),
    Array(Box<Self>, Option<usize>),
    Tuple(Vec<Self>),
}

#[cfg(feature = "alloc")]
impl AbiType {
    fn signature(abi: &str) -> Result<Vec<Self>, Error> {
        let (_, args) = abi.split_once('(').ok_or(Error::InvalidAbiSignature)?;
        let inner = args.strip_suffix(')').ok_or(Error::InvalidAbiSignature)?;
        Self::parse_list(inner, 0)
    }

    fn parse(t: &str, depth: usize) -> Result<Self, Error> {
        if t.is_empty() || depth > MAX_DEPTH {
            return Err(Error::InvalidAbiSignature);
        }
        if let Some(array) = t.strip_suffix(']') {
            let (element, n) = array.rsplit_once('[').ok_or(Error::InvalidAbiSignature)?;
            let len = if n.is_empty() {
                None
            } else {
                if (n.len() > 1 && n.starts_with('0')) || !n.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(Error::InvalidAbiSignature);
                }
                Some(n.parse().map_err(|_| Error::InvalidAbiSignature)?)
            };
            return Ok(Self::Array(Box::new(Self::parse(element, depth + 1)?), len));
        }
        if let Some(tuple) = t.strip_prefix('(') {
            let inner = tuple.strip_suffix(')').ok_or(Error::InvalidAbiSignature)?;
            return Ok(Self::Tuple(Self::parse_list(inner, depth + 1)?));
        }
        match t {
            "bool" => Ok(Self::Bool),
            "address" => Ok(Self::Address),
            "bytes" => Ok(Self::Bytes),
            "string" => Ok(Self::String),
            _ => {
                let signed = t.starts_with("int");
                if let Some(bits) = int_bits(t, if signed { "int" } else { "uint" }) {
                    Ok(Self::Integer { bits, signed })
                } else {
                    fixed_bytes_len(t)
                        .map(Self::FixedBytes)
                        .ok_or(Error::UnsupportedAbiType)
                }
            }
        }
    }

    fn parse_list(list: &str, depth: usize) -> Result<Vec<Self>, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::InvalidAbiSignature);
        }
        let mut types = Vec::new();
        if list.is_empty() {
            return Ok(types);
        }
        // Split only at commas outside tuple types.
        let mut nesting = 0usize;
        let mut start = 0;
        for (i, c) in list.bytes().enumerate() {
            match c {
                b'(' => nesting += 1,
                b')' => nesting = nesting.checked_sub(1).ok_or(Error::InvalidAbiSignature)?,
                b',' if nesting == 0 => {
                    types.push(Self::parse(&list[start..i], depth)?);
                    start = i + 1;
                }
                _ => {}
            }
        }
        if nesting != 0 {
            return Err(Error::InvalidAbiSignature);
        }
        types.push(Self::parse(&list[start..], depth)?);
        Ok(types)
    }

    fn is_dynamic(&self) -> bool {
        match self {
            Self::Bytes | Self::String | Self::Array(_, None) => true,
            Self::Array(element, Some(_)) => element.is_dynamic(),
            Self::Tuple(fields) => fields.iter().any(Self::is_dynamic),
            _ => false,
        }
    }
}

#[cfg(feature = "alloc")]
/// A value for ABI encoding and decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AbiValue {
    /// Unsigned integer of up to 256 bits.
    Uint(U256),
    /// Signed integer of up to 256 bits (two's complement).
    Int256(I256),
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer.
    Uint64(u64),
    /// Boolean.
    Bool(bool),
    /// A byte string, including `bytesN` and 20-byte `address` values.
    Bytes(Vec<u8>),
    /// UTF-8 string.
    Str(String),
    /// An `Out` (used as an EVM address by `encode_auto`).
    Out(Out),
    /// Elements of a dynamic (`T[]`) or fixed-size (`T[N]`) array.
    Array(Vec<AbiValue>),
    /// Tuple fields in declaration order, e.g. `(address,bool)`.
    Tuple(Vec<AbiValue>),
}

#[cfg(feature = "alloc")]
struct AbiTail {
    offset: usize,
    data: Vec<u8>,
}

#[cfg(feature = "alloc")]
/// A builder for EVM ABI-encoded data.
#[derive(Default)]
pub struct AbiBuffer {
    buf: Vec<u8>,
    tails: Vec<AbiTail>,
    /// The length of the seed given to [`AbiBuffer::new`], which precedes
    /// the encoding and is not counted in its offsets.
    base: usize,
}

#[cfg(feature = "alloc")]
impl AbiBuffer {
    /// Creates a new buffer seeded with `buf`, typically a 4-byte function
    /// selector. The encoding starts after the seed: the offsets of dynamic
    /// values are relative to its end.
    pub fn new(buf: Vec<u8>) -> AbiBuffer {
        AbiBuffer {
            base: buf.len(),
            buf,
            tails: Vec::new(),
        }
    }

    /// Encodes values by inferring their natural ABI representation.
    ///
    /// Arrays use the dynamic form. The caller must supply elements of the
    /// same type. Use [`Self::encode_types`] to check the element type or
    /// specify fixed array sizes.
    pub fn encode_auto(&mut self, params: &[AbiValue]) -> Result<(), Error> {
        self.append_auto(params, 0)
    }

    fn append_auto(&mut self, params: &[AbiValue], depth: usize) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::InvalidAbiSignature);
        }
        for p in params {
            match p {
                AbiValue::Int(o) => self.append_int(I256::from(*o)),
                AbiValue::Uint64(o) => self.append_uint(U256::from(*o)),
                AbiValue::Uint(o) => self.append_uint(*o),
                AbiValue::Int256(o) => self.append_int(*o),
                AbiValue::Bool(b) => self.append_uint(U256::from(*b)),
                AbiValue::Bytes(o) => self.append_bytes(o),
                AbiValue::Str(s) => self.append_bytes(s.as_bytes()),
                AbiValue::Array(items) => {
                    let mut nested = Self::dynamic_array(items.len());
                    nested.append_auto(items, depth + 1)?;
                    self.append_dynamic(nested.into_bytes());
                }
                AbiValue::Tuple(fields) => {
                    let mut nested = Self::default();
                    nested.append_auto(fields, depth + 1)?;
                    if nested.tails.is_empty() {
                        self.buf.extend_from_slice(&nested.buf);
                    } else {
                        self.append_dynamic(nested.into_bytes());
                    }
                }
                AbiValue::Out(o) => {
                    if o.name == "evm" || o.name == "eth" {
                        // an address of more than 32 bytes is no uint256
                        let v = U256::from_be_bytes(o.bytes()).map_err(|_| Error::Overflow)?;
                        self.append_uint(v);
                    } else {
                        return Err(Error::AbiValueMismatch);
                    }
                }
            }
        }
        Ok(())
    }

    /// Encodes parameters according to an ABI signature like
    /// `transfer(address,uint256)`. Write tuples in canonical form, as in
    /// `batch((address,uint256)[],bool)`. See [`Self::encode_types`].
    pub fn encode_abi(&mut self, abi: &str, params: &[AbiValue]) -> Result<(), Error> {
        self.append_fields(&AbiType::signature(abi)?, params)
    }

    /// Encodes parameters according to explicit ABI type strings.
    ///
    /// Supports `address`, `bool`, `bytes`, `string`, `bytesN` (exactly `N`
    /// bytes) and range-checked `uintN` and `intN` (`uint` and `int` mean 256
    /// bits). Use [`AbiValue::Array`] for both `T[]` and `T[N]` and
    /// [`AbiValue::Tuple`] for `(T1,T2,...)`. Arrays and tuples may be nested
    /// up to 32 levels. Omit spaces and parameter names.
    pub fn encode_types(&mut self, types: &[&str], params: &[AbiValue]) -> Result<(), Error> {
        if types.len() != params.len() {
            return Err(Error::AbiArgumentCount);
        }
        for (t, p) in types.iter().zip(params) {
            self.append_typed(&AbiType::parse(t, 0)?, p)?;
        }
        Ok(())
    }

    fn append_fields(&mut self, types: &[AbiType], params: &[AbiValue]) -> Result<(), Error> {
        if types.len() != params.len() {
            return Err(Error::AbiArgumentCount);
        }
        for (t, p) in types.iter().zip(params) {
            self.append_typed(t, p)?;
        }
        Ok(())
    }

    // Element offsets are measured from the end of the array length word.
    fn dynamic_array(len: usize) -> Self {
        Self::new(uint_word(len as u128).to_vec())
    }

    fn append_typed(&mut self, t: &AbiType, p: &AbiValue) -> Result<(), Error> {
        match (t, p) {
            (AbiType::Bool, AbiValue::Bool(b)) => self.append_uint(U256::from(*b)),
            (AbiType::Address, _) => self.append_address_any(p)?,
            (AbiType::Bytes | AbiType::String, _) => self.append_buffer_any(p)?,
            (AbiType::Integer { bits, signed }, _) => self.append_int_any(p, *bits, *signed)?,
            (AbiType::FixedBytes(n), _) => self.append_fixed_bytes_any(p, *n)?,
            (AbiType::Array(element, len), AbiValue::Array(items)) => {
                if len.is_some_and(|n| n != items.len()) {
                    return Err(Error::InvalidLength);
                }
                let count = len.is_none().then_some(items.len());
                self.append_composite(t, count, |buf| {
                    for item in items {
                        buf.append_typed(element, item)?;
                    }
                    Ok(())
                })?;
            }
            (AbiType::Tuple(types), AbiValue::Tuple(fields)) => {
                self.append_composite(t, None, |buf| buf.append_fields(types, fields))?;
            }
            _ => return Err(Error::AbiValueMismatch),
        }
        Ok(())
    }

    // A static tuple or fixed array occupies its full width in the head.
    // Dynamic composites have their own offset base and occupy one pointer.
    fn append_composite(
        &mut self,
        t: &AbiType,
        count: Option<usize>,
        encode: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !t.is_dynamic() {
            return encode(self);
        }
        let mut nested = count.map(Self::dynamic_array).unwrap_or_default();
        encode(&mut nested)?;
        self.append_dynamic(nested.into_bytes());
        Ok(())
    }

    /// Appends an integer of a `bits`-wide type, checking its range: a
    /// negative value is not a `uintN` ([`Error::AbiValueMismatch`]), and a
    /// value outside the type's range is an [`Error::Overflow`].
    fn append_int_any(&mut self, v: &AbiValue, bits: u32, signed: bool) -> Result<(), Error> {
        // the 256-bit two's-complement word, and the sign
        let (word, negative) = match v {
            AbiValue::Bool(b) => (U256::from(*b), false),
            AbiValue::Int(o) => (I256::from(*o).to_bits(), *o < 0),
            AbiValue::Uint64(o) => (U256::from(*o), false),
            AbiValue::Uint(o) => (*o, false),
            AbiValue::Int256(o) => (o.to_bits(), o.is_negative()),
            _ => return Err(Error::AbiValueMismatch),
        };
        let in_range = if signed {
            // -2^(bits-1) <= v < 2^(bits-1): for a negative v, the complement
            // of its word is -v - 1, which must be below 2^(bits-1) too
            let magnitude = if negative { !word } else { word };
            magnitude.bits() < bits
        } else {
            if negative {
                return Err(Error::AbiValueMismatch);
            }
            word.bits() <= bits
        };
        if !in_range {
            return Err(Error::Overflow);
        }
        self.buf.extend_from_slice(&word.to_be_bytes());
        Ok(())
    }

    /// Appends a `bytesN` value: exactly `len` bytes, left-aligned in the
    /// word and zero-padded on the right. Integers are not accepted, as they
    /// would be right-aligned.
    fn append_fixed_bytes_any(&mut self, v: &AbiValue, len: usize) -> Result<(), Error> {
        let AbiValue::Bytes(b) = v else {
            return Err(Error::AbiValueMismatch);
        };
        if b.len() != len {
            return Err(Error::InvalidLength);
        }
        let mut word = [0u8; 32];
        word[..len].copy_from_slice(b);
        self.buf.extend_from_slice(&word);
        Ok(())
    }

    /// Validates that `addr` is exactly 20 bytes and appends it as a uint256-style
    /// ABI word (left-padded to 32 bytes).
    fn append_address_bytes(&mut self, addr: &[u8]) -> Result<(), Error> {
        if addr.len() != 20 {
            return Err(Error::InvalidAddress);
        }
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(addr);
        self.buf.extend_from_slice(&word);
        Ok(())
    }

    fn append_address_any(&mut self, v: &AbiValue) -> Result<(), Error> {
        match v {
            AbiValue::Out(o) => {
                if o.name != "evm" && o.name != "eth" {
                    return Err(Error::AbiValueMismatch);
                }
                self.append_address_bytes(o.bytes())
            }
            AbiValue::Bytes(b) => self.append_address_bytes(b),
            AbiValue::Str(s) => {
                let s = s.strip_prefix("0x").unwrap_or(s);
                let addr = crate::hexstr::decode(s).ok_or(Error::InvalidAddress)?;
                self.append_address_bytes(&addr)
            }
            _ => Err(Error::AbiValueMismatch),
        }
    }

    fn append_buffer_any(&mut self, v: &AbiValue) -> Result<(), Error> {
        match v {
            AbiValue::Bytes(o) => {
                self.append_bytes(o);
                Ok(())
            }
            AbiValue::Str(s) => {
                self.append_bytes(s.as_bytes());
                Ok(())
            }
            _ => Err(Error::AbiValueMismatch),
        }
    }

    /// Appends a `uint256` word: `v` as 32 big-endian bytes.
    pub fn append_uint(&mut self, v: U256) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Appends an `int256` word: `v` in 32-byte big-endian two's complement
    /// (`-1` is all ones, [`I256::MIN`] is `0x80` followed by zeros).
    pub fn append_int(&mut self, v: I256) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Appends a dynamic byte buffer (stored as an offset pointer + tail data).
    pub fn append_bytes(&mut self, v: &[u8]) {
        let mut data = uint_word(v.len() as u128).to_vec();
        data.extend_from_slice(v);
        self.append_dynamic(data);
    }

    fn append_dynamic(&mut self, data: Vec<u8>) {
        let offset = self.buf.len();
        self.buf.extend_from_slice(&[0u8; 32]);
        self.tails.push(AbiTail { offset, data });
    }

    /// Returns the encoded ABI buffer.
    pub fn bytes(&self) -> Vec<u8> {
        Self::finish(self.buf.clone(), self.base, &self.tails)
    }

    fn into_bytes(self) -> Vec<u8> {
        Self::finish(self.buf, self.base, &self.tails)
    }

    fn finish(mut buf: Vec<u8>, base: usize, tails: &[AbiTail]) -> Vec<u8> {
        for tail in tails {
            let pos = uint_word((buf.len() - base) as u128);
            buf[tail.offset..tail.offset + 32].copy_from_slice(&pos);
            buf.extend_from_slice(&tail.data);
            let rem = tail.data.len() % 32;
            if rem != 0 {
                buf.resize(buf.len() + 32 - rem, 0);
            }
        }
        buf
    }

    /// Returns the ABI-encoded method call (4-byte selector + encoded args).
    /// The selector is that of the canonical signature (see
    /// [`function_selector`]).
    pub fn call(&self, method: &str) -> Vec<u8> {
        let mut out = function_selector(method).to_vec();
        out.extend_from_slice(&self.bytes());
        out
    }
}

#[cfg(feature = "alloc")]
/// Generates calldata for an EVM call, checking arguments against the
/// signature. See [`AbiBuffer::encode_types`] for supported types.
///
/// ```
/// use outscript::{AbiValue::{Array, Bool, Tuple, Uint64}, evm_call};
///
/// let flags = Array(vec![Tuple(vec![Uint64(7), Bool(true)])]);
/// let call = evm_call("setFlags((uint,bool)[])", &[flags]).unwrap();
/// // Selector, offset, array length and two tuple fields.
/// assert_eq!(call.len(), 4 + 4 * 32);
/// ```
pub fn evm_call(method: &str, params: &[AbiValue]) -> Result<Vec<u8>, Error> {
    let mut buf = AbiBuffer::new(function_selector(method).to_vec());
    buf.encode_abi(method, params)?;
    Ok(buf.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "alloc")]
    use crate::address::parse_evm_address;

    #[test]
    fn erc20_transfer_fixed() {
        let mut to = [0u8; 20];
        hex::decode_to_slice("5fb84129ad9e7818f099966de975ff41213f028d", &mut to).unwrap();
        let data = erc20_transfer_calldata(&to, &uint_word(123456789123456789));
        let mut want = [0u8; 68];
        hex::decode_to_slice(
            "a9059cbb0000000000000000000000005fb84129ad9e7818f099966de975ff41213f028d00000000000000000000000000000000000000000000000001b69b4bacd05f15",
            &mut want,
        )
        .unwrap();
        assert_eq!(data, want);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn transfer_encode_auto() {
        let mut buf = AbiBuffer::default();
        let addr = parse_evm_address("0x5Fb84129AD9E7818F099966de975ff41213F028d").unwrap();
        buf.encode_auto(&[
            AbiValue::Out(addr),
            AbiValue::Uint(U256::from(123456789123456789u64)),
        ])
        .unwrap();
        let call = buf.call("transfer(address,uint256)");
        assert_eq!(
            hex::encode(call),
            "a9059cbb0000000000000000000000005fb84129ad9e7818f099966de975ff41213f028d00000000000000000000000000000000000000000000000001b69b4bacd05f15"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn address_abi_type_encodes() {
        // The "address" ABI type must be usable via encode_abi (the evm_call path),
        // not only encode_auto.
        let addr = parse_evm_address("0x5Fb84129AD9E7818F099966de975ff41213F028d").unwrap();
        let mut buf = AbiBuffer::default();
        buf.encode_abi(
            "transfer(address,uint256)",
            &[
                AbiValue::Out(addr),
                AbiValue::Uint(U256::from(123456789123456789u64)),
            ],
        )
        .unwrap();
        let call = buf.call("transfer(address,uint256)");
        assert_eq!(
            hex::encode(call),
            "a9059cbb0000000000000000000000005fb84129ad9e7818f099966de975ff41213f028d00000000000000000000000000000000000000000000000001b69b4bacd05f15"
        );

        // a "0x..." string address also works
        let mut buf2 = AbiBuffer::default();
        buf2.encode_types(
            &["address"],
            &[AbiValue::Str(
                "0x5Fb84129AD9E7818F099966de975ff41213F028d".into(),
            )],
        )
        .unwrap();

        // an address that is not 20 bytes is rejected
        let mut buf3 = AbiBuffer::default();
        assert!(
            buf3.encode_types(&["address"], &[AbiValue::Bytes(vec![0u8; 19])])
                .is_err()
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn negative_two_complement() {
        // -1 must encode as the all-ones 32-byte word, not be rejected.
        let mut buf = AbiBuffer::default();
        buf.append_int(I256::MINUS_ONE);
        assert_eq!(hex::encode(buf.bytes()), "f".repeat(64));
        // and so through encode_auto and int256
        let mut buf = AbiBuffer::default();
        buf.encode_auto(&[AbiValue::Int(-1), AbiValue::Int256(I256::MINUS_ONE)])
            .unwrap();
        assert_eq!(hex::encode(buf.bytes()), "f".repeat(128));
        let mut buf = AbiBuffer::default();
        buf.encode_types(&["int256"], &[AbiValue::Int256(I256::from(-2i8))])
            .unwrap();
        assert_eq!(hex::encode(buf.bytes()), format!("{}e", "f".repeat(63)));
    }

    #[test]
    fn selector_canonicalizes_aliases() {
        assert_eq!(
            function_selector("transfer(address,uint256)"),
            [0xa9, 0x05, 0x9c, 0xbb]
        );
        assert_eq!(
            function_selector("transfer(address,uint)"),
            function_selector("transfer(address,uint256)")
        );
        assert_eq!(
            function_selector("f(int,uint[],(uint,int)[2])"),
            function_selector("f(int256,uint256[],(uint256,int256)[2])")
        );
        // only whole type names, and only in the parameter list
        assert_ne!(
            function_selector("f(uint8)"),
            function_selector("f(uint2568)")
        );
        assert_ne!(
            function_selector("uint(bool)"),
            function_selector("uint256(bool)")
        );
        assert_ne!(
            function_selector("f(my_uint)"),
            function_selector("f(my_uint256)")
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn call_selector_for_aliases() {
        let args = [AbiValue::Uint64(5)];
        assert_eq!(
            evm_call("f(uint)", &args).unwrap(),
            evm_call("f(uint256)", &args).unwrap()
        );
        assert_eq!(
            evm_call("f(int)", &args).unwrap(),
            evm_call("f(int256)", &args).unwrap()
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn typed_bool() {
        use AbiValue::{Bool, Uint64};

        let call = evm_call("f(bool,bool)", &[Bool(true), Bool(false)]).unwrap();
        assert_eq!(&call[4..], [uint_word(1), uint_word(0)].concat());
        assert_eq!(
            evm_call("f(bool)", &[Uint64(1)]),
            Err(Error::AbiValueMismatch)
        );
    }

    // Solidity ABI specification, "Use of Dynamic Types".
    // https://docs.soliditylang.org/en/latest/abi-spec.html#use-of-dynamic-types
    #[cfg(feature = "alloc")]
    #[test]
    fn nested_dynamic_arrays() {
        use AbiValue::{Array, Str, Uint64};

        let args = [
            Array(vec![
                Array(vec![Uint64(1), Uint64(2)]),
                Array(vec![Uint64(3)]),
            ]),
            Array(vec![
                Str("one".into()),
                Str("two".into()),
                Str("three".into()),
            ]),
        ];
        let mut want = vec![0x22, 0x89, 0xb1, 0x8c];
        for n in [
            64, 320, // offsets of the two arrays
            2, 64, 160, // two subarrays, offsets relative to the first element head
            2, 1, 2, 1, 3, // subarray lengths and values
            3, 96, 160, 224, // three strings and their offsets
        ] {
            want.extend_from_slice(&uint_word(n));
        }
        for s in ["one", "two", "three"] {
            want.extend_from_slice(&uint_word(s.len() as u128));
            let mut word = [0; 32];
            word[..s.len()].copy_from_slice(s.as_bytes());
            want.extend_from_slice(&word);
        }
        assert_eq!(evm_call("g(uint[][],string[])", &args).unwrap(), want);
        let decoded = decode_evm_call("g(uint[][],string[])", &want).unwrap();
        assert_eq!(evm_call("g(uint256[][],string[])", &decoded).unwrap(), want);
        let mut buf = AbiBuffer::default();
        buf.encode_auto(&args).unwrap();
        assert_eq!(buf.call("g(uint256[][],string[])"), want);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn fixed_arrays_and_tuples() {
        use AbiValue::{Array, Bool, Bytes, Tuple, Uint64};

        let args = [
            Array(vec![
                Tuple(vec![Uint64(5), Bool(false)]),
                Tuple(vec![Uint64(6), Bool(true)]),
            ]),
            Tuple(vec![Bytes(vec![0xab]), Bool(true)]),
            Array(vec![Bytes(vec![]), Bytes(vec![0xcd])]),
        ];
        let words = [
            5, 0, 6, 1, // static tuples inline, no length
            192, 320, // offsets after all six head words
            64, 1, 1, 0, // tuple, then one byte
            64, 96, 0, 1, 0, // fixed array, then empty and one-byte strings
        ];
        let mut want = words.map(uint_word);
        want[9][0] = 0xab;
        want[14][0] = 0xcd;
        let call = evm_call("f((uint,bool)[2],(bytes,bool),bytes[2])", &args).unwrap();
        assert_eq!(
            &call[..4],
            &function_selector("f((uint256,bool)[2],(bytes,bool),bytes[2])")
        );
        let want = want.concat();
        let types = ["(uint,bool)[2]", "(bytes,bool)", "bytes[2]"];
        assert_eq!(&call[4..], want);
        let decoded = decode_abi(&types, &want).unwrap();
        assert_eq!(
            evm_call("f((uint,bool)[2],(bytes,bool),bytes[2])", &decoded).unwrap(),
            call
        );
        let mut buf = AbiBuffer::default();
        buf.encode_types(&types, &args).unwrap();
        assert_eq!(buf.bytes(), want);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn tuple_array_with_nested_empty_values() {
        use AbiValue::{Array, Bool, Tuple, Uint64};

        let args = [Array(vec![
            Tuple(vec![Tuple(vec![Uint64(7), Bool(true)]), Array(vec![])]),
            Tuple(vec![
                Tuple(vec![Uint64(8), Bool(false)]),
                Array(vec![Uint64(9)]),
            ]),
        ])];
        let call = evm_call("f(((uint,bool),uint[])[])", &args).unwrap();
        let want = [
            32, 2, 64, 192, // array, with offsets to two dynamic tuples
            7, 1, 96, 0, // static nested tuple and an empty dynamic array
            8, 0, 96, 1, 9,
        ];
        assert_eq!(&call[4..], want.map(uint_word).concat());
        let mut buf = AbiBuffer::default();
        buf.encode_auto(&args).unwrap();
        assert_eq!(buf.bytes(), &call[4..]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn rejects_invalid_composites() {
        use AbiValue::{Array, Bool, Tuple, Uint64};

        for sig in [
            "f((uint,bool)",
            "f(uint,bool))",
            "f((,uint))",
            "f((bool,))",
            "f(uint[+1])",
            "f(uint[01])",
            "f(uint[18446744073709551616])",
            "f([])",
            "f(uint7[])",
            "f((unknown,uint)[])",
        ] {
            assert!(evm_call(sig, &[Array(vec![])]).is_err(), "{sig}");
        }
        let sig = format!("f(uint{})", "[]".repeat(MAX_DEPTH));
        assert!(evm_call(&sig, &[Array(vec![])]).is_ok());
        let sig = format!("f(uint{})", "[]".repeat(MAX_DEPTH + 1));
        assert_eq!(
            evm_call(&sig, &[Array(vec![])]),
            Err(Error::InvalidAbiSignature)
        );
        assert_eq!(
            evm_call("f(uint[2])", &[Array(vec![Uint64(1)])]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            evm_call("f((bool,uint))", &[Tuple(vec![Bool(true)])]),
            Err(Error::AbiArgumentCount)
        );
        assert_eq!(
            evm_call("f(bool[])", &[Array(vec![Bool(true), Uint64(1)])]),
            Err(Error::AbiValueMismatch)
        );
        assert_eq!(
            evm_call("f((uint8)[])", &[Array(vec![Tuple(vec![Uint64(256)])])]),
            Err(Error::Overflow)
        );
        assert_eq!(
            evm_call("f(uint[])", &[Tuple(vec![])]),
            Err(Error::AbiValueMismatch)
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn fixed_bytes_are_left_aligned() {
        let enc = |t: &str, v: AbiValue| {
            let mut buf = AbiBuffer::default();
            buf.encode_types(&[t], &[v])
                .map(|()| hex::encode(buf.bytes()))
        };
        assert_eq!(
            enc("bytes4", AbiValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef])).unwrap(),
            format!("deadbeef{}", "0".repeat(56))
        );
        assert_eq!(
            enc("bytes32", AbiValue::Bytes(vec![0xab; 32])).unwrap(),
            "ab".repeat(32)
        );
        assert_eq!(
            enc("bytes1", AbiValue::Bytes(vec![0x01])).unwrap(),
            format!("01{}", "0".repeat(62))
        );
        // the wrong length, and integers (which would be right-aligned)
        assert_eq!(
            enc("bytes4", AbiValue::Bytes(vec![1, 2, 3])),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            enc("bytes4", AbiValue::Bytes(vec![1, 2, 3, 4, 5])),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            enc("bytes4", AbiValue::Uint64(0xdeadbeef)),
            Err(Error::AbiValueMismatch)
        );
        assert_eq!(
            enc("bytes32", AbiValue::Int(1)),
            Err(Error::AbiValueMismatch)
        );
        // not types
        for t in [
            "bytes0", "bytes33", "bytes04", "uint7", "uint264", "uint08", "int0", "uintx",
        ] {
            assert_eq!(
                enc(t, AbiValue::Bytes(vec![1])),
                Err(Error::UnsupportedAbiType),
                "{t}"
            );
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn integers_are_range_checked() {
        let enc = |t: &str, v: AbiValue| {
            let mut buf = AbiBuffer::default();
            buf.encode_types(&[t], &[v])
                .map(|()| hex::encode(buf.bytes()))
        };
        let pow = pow2;
        let word = |v: u64| format!("{v:064x}");

        // uintN: no negatives, nothing at or above 2^N
        assert_eq!(
            enc("uint256", AbiValue::Int(-1)),
            Err(Error::AbiValueMismatch)
        );
        assert_eq!(enc("uint", AbiValue::Int(-1)), Err(Error::AbiValueMismatch));
        assert_eq!(
            enc("uint8", AbiValue::Int256(I256::MINUS_ONE)),
            Err(Error::AbiValueMismatch)
        );
        assert_eq!(enc("uint8", AbiValue::Uint64(255)).unwrap(), word(255));
        assert_eq!(enc("uint8", AbiValue::Uint64(256)), Err(Error::Overflow));
        assert_eq!(enc("uint8", AbiValue::Int(256)), Err(Error::Overflow));
        assert_eq!(
            enc("uint64", AbiValue::Uint64(u64::MAX)).unwrap(),
            word(u64::MAX)
        );
        assert_eq!(enc("uint64", AbiValue::Uint(pow(64))), Err(Error::Overflow));
        assert_eq!(
            enc("uint64", AbiValue::Uint(pow(64).wrapping_sub(U256::ONE))).unwrap(),
            word(u64::MAX)
        );
        assert_eq!(
            enc("uint256", AbiValue::Uint(U256::MAX)).unwrap(),
            "f".repeat(64)
        );
        assert_eq!(
            enc("uint256", AbiValue::Int256(I256::MAX)).unwrap(),
            format!("7{}", "f".repeat(63))
        );
        assert_eq!(
            enc("uint256", AbiValue::Int256(I256::MIN)),
            Err(Error::AbiValueMismatch)
        );
        assert_eq!(
            enc("uint24", AbiValue::Uint64(0xff_ffff)).unwrap(),
            word(0xff_ffff)
        );
        assert_eq!(
            enc("uint24", AbiValue::Uint64(0x100_0000)),
            Err(Error::Overflow)
        );
        assert_eq!(enc("uint8", AbiValue::Bool(true)).unwrap(), word(1));

        // intN: two's complement within N bits
        assert_eq!(enc("int8", AbiValue::Int(-1)).unwrap(), "f".repeat(64));
        assert_eq!(enc("int8", AbiValue::Int(127)).unwrap(), word(127));
        assert_eq!(
            enc("int8", AbiValue::Int(-128)).unwrap(),
            format!("{}80", "f".repeat(62))
        );
        assert_eq!(enc("int8", AbiValue::Int(128)), Err(Error::Overflow));
        assert_eq!(enc("int8", AbiValue::Int(-129)), Err(Error::Overflow));
        assert_eq!(enc("int8", AbiValue::Uint64(128)), Err(Error::Overflow));
        assert_eq!(
            enc("int256", AbiValue::Int256(I256::MIN)).unwrap(),
            format!("8{}", "0".repeat(63))
        );
        assert_eq!(
            enc("int256", AbiValue::Int256(I256::MINUS_ONE)).unwrap(),
            "f".repeat(64)
        );
        assert_eq!(
            enc("int", AbiValue::Uint(pow(255).wrapping_sub(U256::ONE))).unwrap(),
            format!("7{}", "f".repeat(63))
        );
        assert_eq!(
            enc("int", AbiValue::Int256(I256::MAX)).unwrap(),
            format!("7{}", "f".repeat(63))
        );
        assert_eq!(
            enc("int256", AbiValue::Uint(pow(255))),
            Err(Error::Overflow)
        );
        assert_eq!(
            enc("int256", AbiValue::Uint(U256::MAX)),
            Err(Error::Overflow)
        );
        // the edges of a narrower signed type, in 256-bit values
        let neg = |m: U256| AbiValue::Int256(I256::from_bits(U256::ZERO.wrapping_sub(m)));
        assert_eq!(
            enc("int64", neg(pow(63))).unwrap(),
            format!("{}8{}", "f".repeat(48), "0".repeat(15))
        );
        assert_eq!(
            enc("int64", neg(pow(63).wrapping_add(U256::ONE))),
            Err(Error::Overflow)
        );
        assert_eq!(
            enc("int64", AbiValue::Int256(I256::MIN)),
            Err(Error::Overflow)
        );
        assert_eq!(
            enc("int64", AbiValue::Int(i64::MIN)).unwrap(),
            format!("{}8{}", "f".repeat(48), "0".repeat(15))
        );
        assert_eq!(enc("int64", AbiValue::Uint(pow(63))), Err(Error::Overflow));
        assert_eq!(
            enc("int8", AbiValue::Int256(I256::from(-128i16))).unwrap(),
            format!("{}80", "f".repeat(62))
        );
        assert_eq!(
            enc("int8", AbiValue::Int256(I256::from(-129i16))),
            Err(Error::Overflow)
        );
        assert_eq!(
            enc("int256", AbiValue::Str("1".into())),
            Err(Error::AbiValueMismatch)
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn append_int_edges() {
        let app_int = |v: I256| {
            let mut buf = AbiBuffer::default();
            buf.append_int(v);
            hex::encode(buf.bytes())
        };
        let app_uint = |v: U256| {
            let mut buf = AbiBuffer::default();
            buf.append_uint(v);
            hex::encode(buf.bytes())
        };
        assert_eq!(app_int(I256::MIN), format!("8{}", "0".repeat(63)));
        assert_eq!(app_int(I256::MAX), format!("7{}", "f".repeat(63)));
        assert_eq!(app_int(I256::MINUS_ONE), "f".repeat(64));
        assert_eq!(app_int(I256::ZERO), "0".repeat(64));
        assert_eq!(
            app_int(I256::from(i64::MIN)),
            format!("{}8{}", "f".repeat(48), "0".repeat(15))
        );
        assert_eq!(app_uint(U256::MAX), "f".repeat(64));
        assert_eq!(app_uint(U256::ZERO), "0".repeat(64));
        assert_eq!(app_uint(pow2(255)), format!("8{}", "0".repeat(63)));
    }

    #[cfg(feature = "alloc")]
    fn pow2(n: u32) -> U256 {
        let mut b = [0u8; 32];
        b[31 - (n / 8) as usize] = 1 << (n % 8);
        U256::from_be_bytes(&b).unwrap()
    }

    /// Offsets of dynamic values are relative to the start of the encoding,
    /// not of a selector the buffer was seeded with.
    #[cfg(feature = "alloc")]
    #[test]
    fn seeded_buffer_offsets() {
        let sig = "castVoteWithReason(uint256,uint8,string)";
        let args = [
            AbiValue::Int(123456789123456789),
            AbiValue::Int(1),
            AbiValue::Str("this is a test".into()),
        ];
        let mut seeded = AbiBuffer::new(function_selector(sig).to_vec());
        seeded.encode_abi(sig, &args).unwrap();
        assert_eq!(seeded.bytes(), evm_call(sig, &args).unwrap());

        // two dynamic values
        let mut seeded = AbiBuffer::new(vec![1, 2, 3, 4]);
        let mut plain = AbiBuffer::default();
        for buf in [&mut seeded, &mut plain] {
            buf.encode_types(
                &["bytes", "uint8", "string"],
                &[
                    AbiValue::Bytes(vec![0xaa; 33]),
                    AbiValue::Uint64(7),
                    AbiValue::Str("x".into()),
                ],
            )
            .unwrap();
        }
        assert_eq!(&seeded.bytes()[4..], &plain.bytes()[..]);
        assert_eq!(&plain.bytes()[..32], &uint_word(0x60)[..]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn cast_vote_with_reason() {
        let call = evm_call(
            "castVoteWithReason(uint256,uint8,string)",
            &[
                AbiValue::Int(123456789123456789),
                AbiValue::Int(1),
                AbiValue::Str("this is a test".into()),
            ],
        )
        .unwrap();
        assert_eq!(
            hex::encode(call),
            "7b3c71d300000000000000000000000000000000000000000000000001b69b4bacd05f1500000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000060000000000000000000000000000000000000000000000000000000000000000e7468697320697320612074657374000000000000000000000000000000000000"
        );
    }
}
