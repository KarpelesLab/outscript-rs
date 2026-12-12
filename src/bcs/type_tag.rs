//! Move type tags (`TypeTag`, `StructTag`), as Sui and Aptos encode them in
//! BCS and write them as text (`0x2::sui::SUI`, `vector<u8>`).

use core::fmt;
use core::str::FromStr;

use super::{Bcs, Encoder, Error, Reader, fmt_hex_long, parse_hex_address_digits};
use crate::prelude::*;

/// How deeply type tags may nest (`vector<vector<...>>`, type parameters),
/// in decoding and parsing alike.
const MAX_DEPTH: usize = 64;

/// Whether `s` is a Move identifier: an ASCII letter then letters, digits
/// and underscores, or an underscore followed by at least one of those.
pub fn is_valid_identifier(s: &str) -> bool {
    let b = s.as_bytes();
    let rest_ok = |r: &[u8]| r.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_');
    match b.first() {
        Some(c) if c.is_ascii_alphabetic() => rest_ok(&b[1..]),
        Some(b'_') => b.len() > 1 && rest_ok(&b[1..]),
        _ => false,
    }
}

/// Reads a string that must be a Move identifier.
pub(crate) fn decode_identifier(r: &mut Reader<'_>) -> Result<String, Error> {
    let s = r.str()?;
    if !is_valid_identifier(s) {
        return Err(Error::InvalidData);
    }
    Ok(s.into())
}

/// A Move type.
///
/// BCS variant indices: `bool` 0, `u8` 1, `u64` 2, `u128` 3, `address` 4,
/// `signer` 5, `vector` 6, struct 7, `u16` 8, `u32` 9, `u256` 10.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TypeTag {
    /// `bool`.
    Bool,
    /// `u8`.
    U8,
    /// `u64`.
    U64,
    /// `u128`.
    U128,
    /// `address`.
    Address,
    /// `signer`.
    Signer,
    /// `vector<T>`.
    Vector(Box<TypeTag>),
    /// A struct type, such as `0x2::sui::SUI`.
    Struct(Box<StructTag>),
    /// `u16`.
    U16,
    /// `u32`.
    U32,
    /// `u256`.
    U256,
}

/// A Move struct type: `address::module::name<type_params>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct StructTag {
    /// The address of the package (Sui) or account (Aptos) publishing the
    /// module.
    pub address: [u8; 32],
    /// The module name.
    pub module: String,
    /// The struct name.
    pub name: String,
    /// The type parameters.
    pub type_params: Vec<TypeTag>,
}

impl StructTag {
    /// A struct tag; fails with [`Error::InvalidData`] unless `module` and
    /// `name` are Move identifiers.
    pub fn new(
        address: [u8; 32],
        module: &str,
        name: &str,
        type_params: Vec<TypeTag>,
    ) -> Result<Self, Error> {
        if !is_valid_identifier(module) || !is_valid_identifier(name) {
            return Err(Error::InvalidData);
        }
        Ok(StructTag {
            address,
            module: module.into(),
            name: name.into(),
            type_params,
        })
    }
}

impl From<StructTag> for TypeTag {
    fn from(s: StructTag) -> Self {
        TypeTag::Struct(Box::new(s))
    }
}

impl TypeTag {
    fn encode_inner<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            TypeTag::Bool => e.put_variant(0),
            TypeTag::U8 => e.put_variant(1),
            TypeTag::U64 => e.put_variant(2),
            TypeTag::U128 => e.put_variant(3),
            TypeTag::Address => e.put_variant(4),
            TypeTag::Signer => e.put_variant(5),
            TypeTag::Vector(t) => {
                e.put_variant(6);
                t.encode_inner(e);
            }
            TypeTag::Struct(s) => {
                e.put_variant(7);
                s.encode(e);
            }
            TypeTag::U16 => e.put_variant(8),
            TypeTag::U32 => e.put_variant(9),
            TypeTag::U256 => e.put_variant(10),
        }
    }

    fn decode_depth(r: &mut Reader<'_>, depth: usize) -> Result<Self, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        Ok(match r.variant()? {
            0 => TypeTag::Bool,
            1 => TypeTag::U8,
            2 => TypeTag::U64,
            3 => TypeTag::U128,
            4 => TypeTag::Address,
            5 => TypeTag::Signer,
            6 => TypeTag::Vector(Box::new(Self::decode_depth(r, depth + 1)?)),
            7 => TypeTag::Struct(Box::new(StructTag::decode_depth(r, depth + 1)?)),
            8 => TypeTag::U16,
            9 => TypeTag::U32,
            10 => TypeTag::U256,
            _ => return Err(Error::UnsupportedField),
        })
    }
}

impl StructTag {
    fn decode_depth(r: &mut Reader<'_>, depth: usize) -> Result<Self, Error> {
        let address = r.fixed()?;
        let module = decode_identifier(r)?;
        let name = decode_identifier(r)?;
        let type_params = r.vec(|r| TypeTag::decode_depth(r, depth + 1))?;
        Ok(StructTag {
            address,
            module,
            name,
            type_params,
        })
    }
}

impl Bcs for TypeTag {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.encode_inner(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Self::decode_depth(r, 0)
    }
}

impl Bcs for StructTag {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        e.put(&self.address);
        e.put_str(&self.module);
        e.put_str(&self.name);
        self.type_params.encode(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Self::decode_depth(r, 0)
    }
}

/// Writes the address in full (`0x` and 64 hex digits).
impl fmt::Display for StructTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex_long(f, &self.address)?;
        write!(f, "::{}::{}", self.module, self.name)?;
        if let Some((first, rest)) = self.type_params.split_first() {
            write!(f, "<{first}")?;
            for t in rest {
                write!(f, ", {t}")?;
            }
            f.write_str(">")?;
        }
        Ok(())
    }
}

impl fmt::Display for TypeTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TypeTag::Bool => f.write_str("bool"),
            TypeTag::U8 => f.write_str("u8"),
            TypeTag::U16 => f.write_str("u16"),
            TypeTag::U32 => f.write_str("u32"),
            TypeTag::U64 => f.write_str("u64"),
            TypeTag::U128 => f.write_str("u128"),
            TypeTag::U256 => f.write_str("u256"),
            TypeTag::Address => f.write_str("address"),
            TypeTag::Signer => f.write_str("signer"),
            TypeTag::Vector(t) => write!(f, "vector<{t}>"),
            TypeTag::Struct(s) => s.fmt(f),
        }
    }
}

// --- text form ---

struct Parser<'a> {
    s: &'a str,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        self.s = self.s.trim_start();
    }

    fn eat(&mut self, tok: &str) -> bool {
        self.skip_ws();
        if let Some(rest) = self.s.strip_prefix(tok) {
            self.s = rest;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, tok: &str) -> Result<(), Error> {
        if self.eat(tok) {
            Ok(())
        } else {
            Err(Error::InvalidData)
        }
    }

    /// A run of identifier characters (also used for hex digits).
    fn word(&mut self) -> &'a str {
        self.skip_ws();
        let end = self
            .s
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(self.s.len());
        let (w, rest) = self.s.split_at(end);
        self.s = rest;
        w
    }

    fn identifier(&mut self) -> Result<String, Error> {
        let w = self.word();
        if is_valid_identifier(w) {
            Ok(w.into())
        } else {
            Err(Error::InvalidData)
        }
    }

    fn type_tag(&mut self, depth: usize) -> Result<TypeTag, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        let w = self.word();
        Ok(match w {
            "bool" => TypeTag::Bool,
            "u8" => TypeTag::U8,
            "u16" => TypeTag::U16,
            "u32" => TypeTag::U32,
            "u64" => TypeTag::U64,
            "u128" => TypeTag::U128,
            "u256" => TypeTag::U256,
            "address" => TypeTag::Address,
            "signer" => TypeTag::Signer,
            "vector" => {
                self.expect("<")?;
                let t = self.type_tag(depth + 1)?;
                self.expect(">")?;
                TypeTag::Vector(Box::new(t))
            }
            _ => {
                let digits = w
                    .strip_prefix("0x")
                    .or_else(|| w.strip_prefix("0X"))
                    .unwrap_or(w);
                let address = parse_hex_address_digits(digits).map_err(|_| Error::InvalidData)?;
                self.expect("::")?;
                let module = self.identifier()?;
                self.expect("::")?;
                let name = self.identifier()?;
                let mut type_params = Vec::new();
                if self.eat("<") {
                    loop {
                        type_params.push(self.type_tag(depth + 1)?);
                        if self.eat(">") {
                            break;
                        }
                        self.expect(",")?;
                    }
                }
                TypeTag::Struct(Box::new(StructTag {
                    address,
                    module,
                    name,
                    type_params,
                }))
            }
        })
    }
}

/// Parses the text form: a primitive (`u64`, `address`, ...),
/// `vector<T>`, or `address::module::Name<T, ...>` where the address is
/// 1 to 64 hex digits, with or without `0x`.
impl FromStr for TypeTag {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let mut p = Parser { s };
        let t = p.type_tag(0)?;
        p.skip_ws();
        if !p.s.is_empty() {
            return Err(Error::InvalidData);
        }
        Ok(t)
    }
}

impl FromStr for StructTag {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        match s.parse::<TypeTag>()? {
            TypeTag::Struct(st) => Ok(*st),
            _ => Err(Error::InvalidData),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers() {
        for ok in ["a", "Coin", "aptos_coin", "_a", "a1_", "__"] {
            assert!(is_valid_identifier(ok), "{ok}");
        }
        for bad in ["", "_", "1a", "a-b", "a::b", "é"] {
            assert!(!is_valid_identifier(bad), "{bad}");
        }
    }

    #[test]
    fn parse_and_display() {
        let t: TypeTag = "0x2::coin::Coin<0x2::sui::SUI>".parse().unwrap();
        let TypeTag::Struct(s) = &t else {
            panic!("struct")
        };
        assert_eq!(s.address[31], 2);
        assert_eq!(s.module, "coin");
        assert_eq!(s.type_params.len(), 1);
        assert_eq!(
            t.to_string(),
            "0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<\
             0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI>"
        );
        assert_eq!(t.to_string().parse::<TypeTag>().unwrap(), t);
        let v: TypeTag = "vector< vector<u8> >".parse().unwrap();
        assert_eq!(v.to_string(), "vector<vector<u8>>");
        let m: TypeTag = "0x1::m::P<u8, address, bool>".parse().unwrap();
        assert!(m.to_string().ends_with("::m::P<u8, address, bool>"));
        for bad in [
            "",
            "u9",
            "vector<u8",
            "0x1::m",
            "0x1::m::",
            "0x1::m::P<>",
            "0x1::m::P<u8,>",
            "0xg::m::P",
            "u8 u8",
        ] {
            assert!(bad.parse::<TypeTag>().is_err(), "{bad}");
        }
        let deep = "vector<".repeat(100) + "u8" + &">".repeat(100);
        assert_eq!(deep.parse::<TypeTag>(), Err(Error::TooLarge));
    }

    #[test]
    fn bcs_round_trip() {
        let t: TypeTag = "0x1::coin::CoinStore<vector<u64>>".parse().unwrap();
        let b = t.to_bcs();
        assert_eq!(b[0], 7);
        assert_eq!(&b[1..33], &t_addr(1));
        assert_eq!(TypeTag::from_bcs(&b).unwrap(), t);
        // an unknown variant and a non-identifier module
        assert_eq!(TypeTag::from_bcs(&[11]), Err(Error::UnsupportedField));
        let mut bad = b.clone();
        bad[34] = b'-';
        assert_eq!(TypeTag::from_bcs(&bad), Err(Error::InvalidData));
        let deep = [6u8; 100];
        assert_eq!(TypeTag::from_bcs(&deep), Err(Error::TooLarge));
    }

    fn t_addr(last: u8) -> [u8; 32] {
        let mut a = [0u8; 32];
        a[31] = last;
        a
    }
}
