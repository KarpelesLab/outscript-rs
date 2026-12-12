//! Move type tags (`TypeTag`, `StructTag`), as Sui and Aptos encode them in
//! BCS and write them as text (`0x2::sui::SUI`, `vector<u8>`), with Aptos'
//! function types and signed integers (aptos-core
//! `third_party/move/move-core/types/src/language_storage.rs` and
//! `ability.rs` at commit `eb7a1a5cad402d63595cbab7b8713a93530baaef`).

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
/// `signer` 5, `vector` 6, struct 7, `u16` 8, `u32` 9, `u256` 10, and, on
/// Aptos only, function 11 and `i8` to `i256` 12 to 17.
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
    /// A function type (Aptos), such as `|&u8, u64|(bool) has copy`.
    Function(Box<FunctionTag>),
    /// `i8` (Aptos).
    I8,
    /// `i16` (Aptos).
    I16,
    /// `i32` (Aptos).
    I32,
    /// `i64` (Aptos).
    I64,
    /// `i128` (Aptos).
    I128,
    /// `i256` (Aptos).
    I256,
}

/// The ability bit of `copy` in an ability set.
pub const ABILITY_COPY: u8 = 0x1;
/// The ability bit of `drop`.
pub const ABILITY_DROP: u8 = 0x2;
/// The ability bit of `store`.
pub const ABILITY_STORE: u8 = 0x4;
/// The ability bit of `key`.
pub const ABILITY_KEY: u8 = 0x8;

const ABILITIES: [(u8, &str); 4] = [
    (ABILITY_COPY, "copy"),
    (ABILITY_DROP, "drop"),
    (ABILITY_STORE, "store"),
    (ABILITY_KEY, "key"),
];

/// An Aptos function type: its parameters, results and abilities.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct FunctionTag {
    /// The parameters.
    pub args: Vec<FunctionParamOrReturnTag>,
    /// The results.
    pub results: Vec<FunctionParamOrReturnTag>,
    /// The ability set, a byte of [`ABILITY_COPY`], [`ABILITY_DROP`],
    /// [`ABILITY_STORE`] and [`ABILITY_KEY`] bits; other bits are kept
    /// (BCS takes any byte) but not written in the text form.
    pub abilities: u8,
}

impl FunctionTag {
    /// A function type.
    pub fn new(
        args: Vec<FunctionParamOrReturnTag>,
        results: Vec<FunctionParamOrReturnTag>,
        abilities: u8,
    ) -> Self {
        FunctionTag {
            args,
            results,
            abilities,
        }
    }
}

/// A parameter or result of a function type.
///
/// BCS variant indices: reference 0, mutable reference 1, value 2.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FunctionParamOrReturnTag {
    /// `&T`.
    Reference(TypeTag),
    /// `&mut T`.
    MutableReference(TypeTag),
    /// `T`.
    Value(TypeTag),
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

impl From<FunctionTag> for TypeTag {
    fn from(f: FunctionTag) -> Self {
        TypeTag::Function(Box::new(f))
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
            TypeTag::Function(f) => {
                e.put_variant(11);
                for list in [&f.args, &f.results] {
                    e.put_len(list.len());
                    for a in list {
                        let (v, t) = match a {
                            FunctionParamOrReturnTag::Reference(t) => (0, t),
                            FunctionParamOrReturnTag::MutableReference(t) => (1, t),
                            FunctionParamOrReturnTag::Value(t) => (2, t),
                        };
                        e.put_variant(v);
                        t.encode_inner(e);
                    }
                }
                e.put_u8(f.abilities);
            }
            TypeTag::I8 => e.put_variant(12),
            TypeTag::I16 => e.put_variant(13),
            TypeTag::I32 => e.put_variant(14),
            TypeTag::I64 => e.put_variant(15),
            TypeTag::I128 => e.put_variant(16),
            TypeTag::I256 => e.put_variant(17),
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
            11 => {
                let list = |r: &mut Reader<'_>| {
                    r.vec(|r| {
                        let v = r.variant()?;
                        let t = Self::decode_depth(r, depth + 1)?;
                        Ok(match v {
                            0 => FunctionParamOrReturnTag::Reference(t),
                            1 => FunctionParamOrReturnTag::MutableReference(t),
                            2 => FunctionParamOrReturnTag::Value(t),
                            _ => return Err(Error::UnsupportedField),
                        })
                    })
                };
                TypeTag::Function(Box::new(FunctionTag {
                    args: list(r)?,
                    results: list(r)?,
                    abilities: r.u8()?,
                }))
            }
            12 => TypeTag::I8,
            13 => TypeTag::I16,
            14 => TypeTag::I32,
            15 => TypeTag::I64,
            16 => TypeTag::I128,
            17 => TypeTag::I256,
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
            TypeTag::Function(func) => func.fmt(f),
            TypeTag::I8 => f.write_str("i8"),
            TypeTag::I16 => f.write_str("i16"),
            TypeTag::I32 => f.write_str("i32"),
            TypeTag::I64 => f.write_str("i64"),
            TypeTag::I128 => f.write_str("i128"),
            TypeTag::I256 => f.write_str("i256"),
        }
    }
}

impl fmt::Display for FunctionParamOrReturnTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FunctionParamOrReturnTag::Reference(t) => write!(f, "&{t}"),
            FunctionParamOrReturnTag::MutableReference(t) => write!(f, "&mut {t}"),
            FunctionParamOrReturnTag::Value(t) => t.fmt(f),
        }
    }
}

/// Writes `|args|(results)`, then ` has` and the abilities joined by ` + `
/// if there are any (aptos-core's `to_canonical_string`, with addresses
/// in full).
impl fmt::Display for FunctionTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let list = |f: &mut fmt::Formatter<'_>, l: &[FunctionParamOrReturnTag]| {
            for (i, a) in l.iter().enumerate() {
                if i > 0 {
                    f.write_str(", ")?;
                }
                a.fmt(f)?;
            }
            Ok(())
        };
        f.write_str("|")?;
        list(f, &self.args)?;
        f.write_str("|(")?;
        list(f, &self.results)?;
        f.write_str(")")?;
        let mut sep = " has ";
        for (bit, name) in ABILITIES {
            if self.abilities & bit != 0 {
                write!(f, "{sep}{name}")?;
                sep = " + ";
            }
        }
        Ok(())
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

    /// Whether the next word is `w` (followed by no identifier character).
    fn at_word(&mut self, w: &str) -> bool {
        self.skip_ws();
        self.s.strip_prefix(w).is_some_and(|rest| {
            !rest
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    }

    fn param(&mut self, depth: usize) -> Result<FunctionParamOrReturnTag, Error> {
        if self.eat("&") {
            if self.at_word("mut") {
                self.word();
                Ok(FunctionParamOrReturnTag::MutableReference(
                    self.type_tag(depth)?,
                ))
            } else {
                Ok(FunctionParamOrReturnTag::Reference(self.type_tag(depth)?))
            }
        } else {
            Ok(FunctionParamOrReturnTag::Value(self.type_tag(depth)?))
        }
    }

    /// A function type, after its opening `|`.
    fn function(&mut self, depth: usize) -> Result<TypeTag, Error> {
        let mut args = Vec::new();
        // `|(` closes the parameters: no type starts with `(`, so a `|`
        // not followed by `(` opens a function-typed parameter
        self.skip_ws();
        let closes = |p: &mut Self| {
            p.skip_ws();
            p.s.starts_with('|') && p.s[1..].trim_start().starts_with('(')
        };
        if !closes(self) {
            loop {
                args.push(self.param(depth)?);
                if !self.eat(",") {
                    break;
                }
            }
        }
        self.expect("|")?;
        self.expect("(")?;
        let mut results = Vec::new();
        if !self.eat(")") {
            loop {
                results.push(self.param(depth)?);
                if self.eat(")") {
                    break;
                }
                self.expect(",")?;
            }
        }
        let mut abilities = 0u8;
        if self.at_word("has") {
            self.word();
            loop {
                let w = self.word();
                let bit = ABILITIES
                    .iter()
                    .find(|(_, name)| *name == w)
                    .ok_or(Error::InvalidData)?
                    .0;
                if abilities & bit != 0 {
                    return Err(Error::InvalidData);
                }
                abilities |= bit;
                if !self.eat("+") {
                    break;
                }
            }
        }
        Ok(TypeTag::Function(Box::new(FunctionTag {
            args,
            results,
            abilities,
        })))
    }

    fn type_tag(&mut self, depth: usize) -> Result<TypeTag, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        if self.eat("|") {
            return self.function(depth + 1);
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
            "i8" => TypeTag::I8,
            "i16" => TypeTag::I16,
            "i32" => TypeTag::I32,
            "i64" => TypeTag::I64,
            "i128" => TypeTag::I128,
            "i256" => TypeTag::I256,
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
        assert_eq!(TypeTag::from_bcs(&[18]), Err(Error::UnsupportedField));
        let mut bad = b.clone();
        bad[34] = b'-';
        assert_eq!(TypeTag::from_bcs(&bad), Err(Error::InvalidData));
        let deep = [6u8; 100];
        assert_eq!(TypeTag::from_bcs(&deep), Err(Error::TooLarge));
    }

    #[test]
    fn aptos_functions_and_signed_integers() {
        use FunctionParamOrReturnTag::*;
        // aptos-core third_party/move/move-core/types/src/language_storage.rs
        // (eb7a1a5cad402d63595cbab7b8713a93530baaef) `test_to_canonical_string`,
        // whose canonical strings shorten addresses (`0x1`) where ours are
        // written in full
        let f =
            |args, results, abilities| TypeTag::from(FunctionTag::new(args, results, abilities));
        let one = "0x0000000000000000000000000000000000000000000000000000000000000001";
        let cases = [
            (f(vec![], vec![], 0), "||()".to_string()),
            (
                f(
                    vec![],
                    vec![MutableReference(TypeTag::U8), Value(TypeTag::U64)],
                    0,
                ),
                "||(&mut u8, u64)".into(),
            ),
            (
                f(vec![Reference(TypeTag::U8), Value(TypeTag::U64)], vec![], 0),
                "|&u8, u64|()".into(),
            ),
            (
                StructTag::new(
                    t_addr(1),
                    "a",
                    "A",
                    vec![f(
                        vec![Value(f(
                            vec![Value(f(vec![], vec![], ABILITY_COPY))],
                            vec![],
                            0,
                        ))],
                        vec![Value(f(vec![], vec![], 0xf))],
                        0,
                    )],
                )
                .unwrap()
                .into(),
                format!("{one}::a::A<||||() has copy|()|(||() has copy + drop + store + key)>"),
            ),
        ];
        for (tag, text) in cases {
            assert_eq!(tag.to_string(), text);
            assert_eq!(text.parse::<TypeTag>().unwrap(), tag, "{text}");
            assert_eq!(TypeTag::from_bcs(&tag.to_bcs()).unwrap(), tag);
        }
        // `test_unknown_function_ability_bits_collide_in_canonical_string`:
        // BCS keeps ability bit 0x10, the text drops it
        let odd = f(vec![], vec![], 0x17);
        assert_eq!(odd.to_string(), "||() has copy + drop + store");
        assert_eq!(odd.to_bcs(), [11, 0, 0, 0x17]);
        assert_eq!(TypeTag::from_bcs(&odd.to_bcs()).unwrap(), odd);
        // the BCS layout: variant 11, the parameters (variant, type), the
        // results, the abilities
        let g = f(
            vec![Reference(TypeTag::U8)],
            vec![Value(TypeTag::I64)],
            ABILITY_DROP,
        );
        assert_eq!(g.to_bcs(), [11, 1, 0, 1, 1, 2, 15, 2]);
        assert_eq!(g.to_string(), "|&u8|(i64) has drop");
        // signed integers: variants 12 to 17
        for (i, (t, s)) in [
            (TypeTag::I8, "i8"),
            (TypeTag::I16, "i16"),
            (TypeTag::I32, "i32"),
            (TypeTag::I64, "i64"),
            (TypeTag::I128, "i128"),
            (TypeTag::I256, "i256"),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(t.to_bcs(), [12 + i as u8]);
            assert_eq!(t.to_string(), s);
            assert_eq!(s.parse::<TypeTag>().unwrap(), t);
        }
        assert_eq!(TypeTag::from_bcs(&[18]), Err(Error::UnsupportedField));
        assert_eq!(
            TypeTag::from_bcs(&[11, 1, 3, 1, 0, 0]),
            Err(Error::UnsupportedField)
        );
        for bad in [
            "|u8",
            "|u8|",
            "|u8|(",
            "||() has",
            "||() has copy + copy",
            "||() has fly",
            "|&mut|()",
            "|u8,|()",
        ] {
            assert!(bad.parse::<TypeTag>().is_err(), "{bad}");
        }
        let parsed: TypeTag = "| &mut vector<i8> , &u8 | ( ) has key".parse().unwrap();
        assert_eq!(parsed.to_string(), "|&mut vector<i8>, &u8|() has key");
        let deep = "|".repeat(200) + "()";
        assert!(deep.parse::<TypeTag>().is_err());
    }

    fn t_addr(last: u8) -> [u8; 32] {
        let mut a = [0u8; 32];
        a[31] = last;
        a
    }
}
