//! EIP-712 / TIP-712 typed data from its JSON form.

use alloc::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::{
    Error, MessageSignature, Result, StructHasher, decode_hex, parse_hex_address, typed_data_hash,
};
use crate::crypto::secp256k1::SecpPrivateKey;
use crate::hash::keccak256_once;
use crate::prelude::*;
use crate::u256::U256;

/// The name of the domain's struct type.
const DOMAIN: &str = "EIP712Domain";

/// The members of `EIP712Domain` in their standard order, with their types:
/// the type of a domain given without one.
const DOMAIN_MEMBERS: [(&str, &str); 5] = [
    ("name", "string"),
    ("version", "string"),
    ("chainId", "uint256"),
    ("verifyingContract", "address"),
    ("salt", "bytes32"),
];

/// The flavour of typed data: which addresses it takes, and which atomic
/// types it knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Dialect {
    /// Ethereum's EIP-712: `0x` hex addresses (an EIP-55 mixed-case one must
    /// have a valid checksum).
    #[default]
    Eip712,
    /// Tron's TIP-712, as TronWeb's `_signTypedData` and TronLink take it:
    /// addresses may also be `T...` (base58check) or `41`-prefixed hex, and
    /// are encoded without the `0x41` prefix; `0x` hex addresses are read
    /// whatever their case; the `trcToken` type is a `uint256`.
    #[cfg(feature = "tron")]
    Tip712,
}

/// A struct member: its name and type.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    name: String,
    ty: String,
}

/// An atomic EIP-712 type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Atomic {
    Uint(u32),
    Int(u32),
    Address,
    Bool,
    FixedBytes(usize),
    Bytes,
    String,
}

/// The width of `uintN`/`intN`/`bytesN` (`digits` after the name): a
/// canonical decimal number between 1 and `max`, a multiple of `step`.
fn width(digits: &str, step: u32, max: u32) -> Option<u32> {
    if digits.starts_with('0') || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: u32 = digits.parse().ok()?;
    (n >= 1 && n <= max && n.is_multiple_of(step)).then_some(n)
}

impl Atomic {
    fn parse(ty: &str, dialect: Dialect) -> Option<Atomic> {
        Some(match ty {
            "address" => Atomic::Address,
            "bool" => Atomic::Bool,
            "bytes" => Atomic::Bytes,
            "string" => Atomic::String,
            "uint" => Atomic::Uint(256),
            "int" => Atomic::Int(256),
            #[cfg(feature = "tron")]
            "trcToken" if dialect == Dialect::Tip712 => Atomic::Uint(256),
            _ => {
                let _ = dialect;
                if let Some(d) = ty.strip_prefix("uint") {
                    Atomic::Uint(width(d, 8, 256)?)
                } else if let Some(d) = ty.strip_prefix("int") {
                    Atomic::Int(width(d, 8, 256)?)
                } else {
                    Atomic::FixedBytes(width(ty.strip_prefix("bytes")?, 1, 32)? as usize)
                }
            }
        })
    }
}

/// Splits an array type into its element type and its length (`None` for a
/// dynamic array), or returns `None` for a type that is not an array.
fn split_array(ty: &str) -> Result<Option<(&str, Option<usize>)>> {
    let Some(rest) = ty.strip_suffix(']') else {
        return Ok(None);
    };
    let open = rest.rfind('[').ok_or(Error::InvalidTypedData)?;
    let (inner, len) = (&rest[..open], &rest[open + 1..]);
    if inner.is_empty() {
        return Err(Error::InvalidTypedData);
    }
    if len.is_empty() {
        return Ok(Some((inner, None)));
    }
    if !len.bytes().all(|c| c.is_ascii_digit()) || (len.len() > 1 && len.starts_with('0')) {
        return Err(Error::InvalidTypedData);
    }
    let n = len.parse().map_err(|_| Error::InvalidTypedData)?;
    Ok(Some((inner, Some(n))))
}

/// EIP-712 typed data in the JSON form of `eth_signTypedData_v4`: `types`,
/// `primaryType`, `domain` and `message`. It computes the domain separator,
/// the struct hashes and the digest to sign, and signs and verifies.
///
/// ```
/// # use outscript::evmmessage::{Dialect, TypedData};
/// let json = r#"{
///   "types": {
///     "EIP712Domain": [
///       {"name": "name", "type": "string"},
///       {"name": "version", "type": "string"},
///       {"name": "chainId", "type": "uint256"},
///       {"name": "verifyingContract", "type": "address"}
///     ],
///     "Person": [
///       {"name": "name", "type": "string"},
///       {"name": "wallet", "type": "address"}
///     ],
///     "Mail": [
///       {"name": "from", "type": "Person"},
///       {"name": "to", "type": "Person"},
///       {"name": "contents", "type": "string"}
///     ]
///   },
///   "primaryType": "Mail",
///   "domain": {
///     "name": "Ether Mail", "version": "1", "chainId": 1,
///     "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
///   },
///   "message": {
///     "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
///     "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
///     "contents": "Hello, Bob!"
///   }
/// }"#;
/// let data = TypedData::from_json(json, Dialect::Eip712).unwrap();
/// assert_eq!(
///     data.encode_type("Mail").unwrap(),
///     "Mail(Person from,Person to,string contents)Person(string name,address wallet)"
/// );
/// let digest = data.signing_hash().unwrap();
/// assert_eq!(digest[..4], [0xbe, 0x60, 0x9a, 0xee]);
/// ```
///
/// # Reading the JSON
///
/// The encoding follows EIP-712 and, where the standard leaves room, what
/// MetaMask's `eth_signTypedData_v4`, ethers and TronWeb do:
///
/// - `uintN` and `intN` values are JSON integers or strings, in decimal or
///   `0x` hex, with an optional `-`; they must fit their type
///   ([`Error::Overflow`] otherwise). Integers past 2^64 must be strings:
///   JSON numbers with a fraction or an exponent are refused.
/// - `bytesN` values are `0x` hex strings of exactly `N` bytes; `bytes` are
///   `0x` hex strings, or (as MetaMask reads them) any other string, taken
///   as its UTF-8 bytes.
/// - `bool` values are JSON booleans (or the strings `"true"` and
///   `"false"`); `string` values are JSON strings.
/// - A member missing from a struct value is an error, except a member of a
///   struct type, which is encoded as a zero word (as MetaMask does);
///   members the type does not declare are ignored.
/// - Without an `EIP712Domain` in `types`, the domain's type is made of the
///   standard members present in `domain`, in their standard order (as
///   ethers and TronWeb do).
/// - Without a `primaryType`, the primary type is the one type no other
///   refers to (as ethers and TronWeb do). With `"primaryType":
///   "EIP712Domain"`, the digest covers the domain alone (as MetaMask does).
#[derive(Debug, Clone, PartialEq)]
pub struct TypedData {
    types: BTreeMap<String, Vec<Member>>,
    primary_type: String,
    domain: Map<String, Value>,
    message: Value,
    dialect: Dialect,
}

impl TypedData {
    /// Parses the JSON text of typed data: see [`TypedData::from_value`].
    /// Text that is not JSON fails with [`Error::InvalidData`].
    pub fn from_json(json: &str, dialect: Dialect) -> Result<Self> {
        let value: Value = serde_json::from_str(json).map_err(|_| Error::InvalidData)?;
        Self::from_value(&value, dialect)
    }

    /// Reads typed data from its JSON value, an object with `types`,
    /// `primaryType`, `domain` and `message`, and checks its types: every
    /// member type must be atomic, an array or a declared struct
    /// ([`Error::InvalidTypedData`] otherwise). Values are checked when
    /// they are hashed.
    pub fn from_value(value: &Value, dialect: Dialect) -> Result<Self> {
        let obj = value.as_object().ok_or(Error::InvalidTypedData)?;
        let mut types = BTreeMap::new();
        for (name, members) in obj
            .get("types")
            .and_then(Value::as_object)
            .ok_or(Error::InvalidTypedData)?
        {
            if name.is_empty()
                || name.contains(['[', ']', '(', ')', ',', ' '])
                || Atomic::parse(name, dialect).is_some()
            {
                return Err(Error::InvalidTypedData);
            }
            let mut list = Vec::new();
            for m in members.as_array().ok_or(Error::InvalidTypedData)? {
                let field = |key| {
                    m.get(key)
                        .and_then(Value::as_str)
                        .ok_or(Error::InvalidTypedData)
                };
                let member = Member {
                    name: field("name")?.to_string(),
                    ty: field("type")?.to_string(),
                };
                if list.iter().any(|m: &Member| m.name == member.name) {
                    return Err(Error::InvalidTypedData);
                }
                list.push(member);
            }
            types.insert(name.clone(), list);
        }

        let domain = match obj.get("domain") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(d)) => d.clone(),
            Some(_) => return Err(Error::InvalidTypedData),
        };
        if !types.contains_key(DOMAIN) {
            let mut members = Vec::new();
            for (key, v) in &domain {
                if !v.is_null() && !DOMAIN_MEMBERS.iter().any(|(n, _)| n == key) {
                    return Err(Error::InvalidTypedData);
                }
            }
            for (name, ty) in DOMAIN_MEMBERS {
                if domain.get(name).is_some_and(|v| !v.is_null()) {
                    members.push(Member {
                        name: name.to_string(),
                        ty: ty.to_string(),
                    });
                }
            }
            types.insert(DOMAIN.to_string(), members);
        }

        let mut data = TypedData {
            types,
            primary_type: String::new(),
            domain,
            message: obj.get("message").cloned().unwrap_or(Value::Null),
            dialect,
        };
        for members in data.types.values() {
            for m in members {
                data.check_type(&m.ty)?;
            }
        }
        data.primary_type = match obj.get("primaryType") {
            Some(Value::String(p)) if data.types.contains_key(p) => p.clone(),
            None | Some(Value::Null) => data.root_type()?,
            Some(_) => return Err(Error::InvalidTypedData),
        };
        Ok(data)
    }

    /// The one struct type no other refers to, the domain aside.
    fn root_type(&self) -> Result<String> {
        let mut referenced = BTreeSet::new();
        for (name, members) in &self.types {
            for m in members {
                let base = self.base_type(&m.ty);
                if base != name {
                    referenced.insert(base);
                }
            }
        }
        let mut roots = self
            .types
            .keys()
            .filter(|n| *n != DOMAIN && !referenced.contains(n.as_str()));
        match (roots.next(), roots.next()) {
            (Some(root), None) => Ok(root.clone()),
            _ => Err(Error::InvalidTypedData),
        }
    }

    /// `ty` without its array suffixes.
    fn base_type<'t>(&self, ty: &'t str) -> &'t str {
        ty.find('[').map_or(ty, |i| &ty[..i])
    }

    /// Checks that `ty` is atomic, a declared struct, or an array of either.
    fn check_type(&self, ty: &str) -> Result<()> {
        match split_array(ty)? {
            Some((inner, _)) => self.check_type(inner),
            None if Atomic::parse(ty, self.dialect).is_some() || self.types.contains_key(ty) => {
                Ok(())
            }
            None => Err(Error::InvalidTypedData),
        }
    }

    /// The primary type.
    pub fn primary_type(&self) -> &str {
        &self.primary_type
    }

    /// The dialect the data was read in.
    pub fn dialect(&self) -> Dialect {
        self.dialect
    }

    /// The domain's values.
    pub fn domain(&self) -> &Map<String, Value> {
        &self.domain
    }

    /// The message: the value of the primary type.
    pub fn message(&self) -> &Value {
        &self.message
    }

    /// The encoded type of the struct `name`: `Name(type member,...)`, then
    /// each struct type it refers to (directly or not), sorted by name.
    /// Fails with [`Error::InvalidTypedData`] for an undeclared type.
    pub fn encode_type(&self, name: &str) -> Result<String> {
        let members = self.types.get(name).ok_or(Error::InvalidTypedData)?;
        let mut deps = BTreeSet::new();
        self.collect_deps(members, &mut deps);
        deps.remove(name);
        let mut out = String::new();
        for ty in core::iter::once(name).chain(deps) {
            out.push_str(ty);
            out.push('(');
            for (i, m) in self.types[ty].iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&m.ty);
                out.push(' ');
                out.push_str(&m.name);
            }
            out.push(')');
        }
        Ok(out)
    }

    fn collect_deps<'s>(&'s self, members: &'s [Member], deps: &mut BTreeSet<&'s str>) {
        for m in members {
            let base = self.base_type(&m.ty);
            if let Some((name, inner)) = self.types.get_key_value(base)
                && deps.insert(name.as_str())
            {
                self.collect_deps(inner, deps);
            }
        }
    }

    /// The type hash of the struct `name`: the keccak-256 of its
    /// [encoded type](Self::encode_type).
    pub fn type_hash(&self, name: &str) -> Result<[u8; 32]> {
        Ok(keccak256_once(self.encode_type(name)?.as_bytes()))
    }

    /// The struct hash of `value` as a `name`.
    pub fn hash_struct(&self, name: &str, value: &Value) -> Result<[u8; 32]> {
        let obj = value.as_object().ok_or(Error::AbiValueMismatch)?;
        self.hash_object(name, obj)
    }

    fn hash_object(&self, name: &str, obj: &Map<String, Value>) -> Result<[u8; 32]> {
        let members = self.types.get(name).ok_or(Error::InvalidTypedData)?;
        let mut h = StructHasher::from_type_hash(&self.type_hash(name)?);
        for m in members {
            let word = match obj.get(&m.name) {
                Some(v) if !v.is_null() => self.encode_value(&m.ty, v)?,
                // MetaMask's v4 encodes a missing struct as a zero word
                _ if self.types.contains_key(&m.ty) => [0u8; 32],
                _ => return Err(Error::InvalidTypedData),
            };
            h.word(&word);
        }
        Ok(h.finish())
    }

    /// The 32-byte word of `value` as a `ty`.
    fn encode_value(&self, ty: &str, value: &Value) -> Result<[u8; 32]> {
        if let Some((inner, len)) = split_array(ty)? {
            let items = value.as_array().ok_or(Error::AbiValueMismatch)?;
            if len.is_some_and(|n| n != items.len()) {
                return Err(Error::InvalidLength);
            }
            let mut h = StructHasher::array();
            for item in items {
                h.word(&self.encode_value(inner, item)?);
            }
            return Ok(h.finish());
        }
        if self.types.contains_key(ty) {
            return match value {
                Value::Null => Ok([0u8; 32]),
                _ => self.hash_struct(ty, value),
            };
        }
        let atomic = Atomic::parse(ty, self.dialect).ok_or(Error::InvalidTypedData)?;
        self.encode_atomic(atomic, value)
    }

    fn encode_atomic(&self, ty: Atomic, value: &Value) -> Result<[u8; 32]> {
        let mut w = [0u8; 32];
        match ty {
            Atomic::Uint(bits) => {
                let (negative, mag) = integer(value)?;
                if (negative && !mag.is_zero()) || mag.bits() > bits {
                    return Err(Error::Overflow);
                }
                w = mag.to_be_bytes();
            }
            Atomic::Int(bits) => {
                let (negative, mag) = integer(value)?;
                if negative && !mag.is_zero() {
                    // down to -2^(bits-1)
                    if mag.wrapping_sub(U256::ONE).bits() > bits - 1 {
                        return Err(Error::Overflow);
                    }
                    w = U256::ZERO.wrapping_sub(mag).to_be_bytes();
                } else {
                    if mag.bits() > bits - 1 {
                        return Err(Error::Overflow);
                    }
                    w = mag.to_be_bytes();
                }
            }
            Atomic::Address => {
                let s = value.as_str().ok_or(Error::AbiValueMismatch)?;
                w[12..].copy_from_slice(&self.parse_address(s)?);
            }
            Atomic::Bool => {
                w[31] = match value {
                    Value::Bool(b) => u8::from(*b),
                    Value::String(s) if s == "true" => 1,
                    Value::String(s) if s == "false" => 0,
                    _ => return Err(Error::AbiValueMismatch),
                };
            }
            Atomic::FixedBytes(n) => {
                let s = value.as_str().ok_or(Error::AbiValueMismatch)?;
                let digits = s.strip_prefix("0x").ok_or(Error::AbiValueMismatch)?;
                if digits.len() != 2 * n {
                    return Err(Error::InvalidLength);
                }
                decode_hex(digits.as_bytes(), &mut w[..n])?;
            }
            Atomic::Bytes => {
                let s = value.as_str().ok_or(Error::AbiValueMismatch)?;
                w = match s.strip_prefix("0x") {
                    Some(digits) => {
                        if digits.len() % 2 != 0 {
                            return Err(Error::InvalidLength);
                        }
                        let mut bytes = vec![0u8; digits.len() / 2];
                        decode_hex(digits.as_bytes(), &mut bytes)?;
                        keccak256_once(&bytes)
                    }
                    None => keccak256_once(s.as_bytes()),
                };
            }
            Atomic::String => {
                let s = value.as_str().ok_or(Error::AbiValueMismatch)?;
                w = keccak256_once(s.as_bytes());
            }
        }
        Ok(w)
    }

    /// Reads an address as the dialect writes it.
    fn parse_address(&self, s: &str) -> Result<[u8; 20]> {
        match self.dialect {
            Dialect::Eip712 => parse_hex_address(s, true),
            #[cfg(feature = "tron")]
            Dialect::Tip712 => {
                if s.starts_with("0x") {
                    parse_hex_address(s, false)
                } else if s.len() == 42 && s.starts_with("41") {
                    let mut raw = [0u8; 21];
                    decode_hex(s.as_bytes(), &mut raw).map_err(|_| Error::InvalidAddress)?;
                    Ok(raw[1..].try_into().expect("20 bytes"))
                } else {
                    let raw = crate::tron::address_from_str(s)?;
                    Ok(raw[1..].try_into().expect("20 bytes"))
                }
            }
        }
    }

    /// The domain separator: the struct hash of the domain as an
    /// `EIP712Domain`.
    pub fn domain_separator(&self) -> Result<[u8; 32]> {
        self.hash_object(DOMAIN, &self.domain)
    }

    /// The struct hash of the message as the primary type.
    pub fn struct_hash(&self) -> Result<[u8; 32]> {
        self.hash_struct(&self.primary_type, &self.message)
    }

    /// The digest to sign: `keccak256(0x19 0x01 || domainSeparator ||
    /// hashStruct(message))` ([`typed_data_hash`]); with the primary type
    /// `EIP712Domain`, `keccak256(0x19 0x01 || domainSeparator)`.
    pub fn signing_hash(&self) -> Result<[u8; 32]> {
        let domain = self.domain_separator()?;
        if self.primary_type == DOMAIN {
            let mut buf = [0u8; 34];
            buf[..2].copy_from_slice(&[0x19, 0x01]);
            buf[2..].copy_from_slice(&domain);
            return Ok(keccak256_once(&buf));
        }
        Ok(typed_data_hash(&domain, &self.struct_hash()?))
    }

    /// Signs the data (`eth_signTypedData_v4`, TronWeb's `_signTypedData`).
    pub fn sign(&self, key: &SecpPrivateKey) -> Result<MessageSignature> {
        Ok(MessageSignature::sign_hash(key, &self.signing_hash()?))
    }

    /// Recovers the 20-byte address of the signer (for Tron, the address
    /// without its `0x41` prefix).
    pub fn recover_address(&self, signature: &MessageSignature) -> Result<[u8; 20]> {
        signature.recover_address_hash(&self.signing_hash()?)
    }

    /// Verifies a signature against an address written as the dialect
    /// writes them (`0x` hex; for TIP-712 also `T...` or `41...` hex).
    /// Returns `Ok(false)` if another key signed or the data differs.
    pub fn verify(&self, address: &str, signature: &MessageSignature) -> Result<bool> {
        let address = self.parse_address(address)?;
        Ok(self.recover_address(signature)? == address)
    }
}

/// Reads an integer value: a JSON integer, or a decimal or `0x` hex string,
/// with an optional `-`. Returns the sign and the magnitude.
fn integer(value: &Value) -> Result<(bool, U256)> {
    match value {
        Value::Number(n) => {
            if let Some(v) = n.as_u64() {
                Ok((false, U256::from(v)))
            } else if let Some(v) = n.as_i64() {
                Ok((v < 0, U256::from(v.unsigned_abs())))
            } else {
                Err(Error::AbiValueMismatch)
            }
        }
        Value::String(s) => {
            let (negative, digits) = match s.strip_prefix('-') {
                Some(d) => (true, d),
                None => (false, s.as_str()),
            };
            if !digits.bytes().next().is_some_and(|c| c.is_ascii_digit()) {
                return Err(Error::InvalidData);
            }
            Ok((negative, U256::from_dec_or_hex_str(digits)?))
        }
        _ => Err(Error::AbiValueMismatch),
    }
}
