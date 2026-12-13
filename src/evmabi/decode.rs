//! Strict ABI decoding. Each sequence consumes its head and its tails in
//! declaration order, so offsets can never cause data to be read twice.

use super::{AbiType, AbiValue, Error, I256, U256, function_selector};
use crate::prelude::*;

// Even a tiny input can represent many zero-width values, e.g. ()[].
const MAX_VALUES: usize = 65_536;

/// Decodes ABI arguments or return values without a function selector.
///
/// Use the type names accepted by [`AbiBuffer::encode_types`](super::AbiBuffer::encode_types).
/// The result uses [`AbiValue::Uint`] and [`AbiValue::Int256`] for all
/// integer widths, [`AbiValue::Bytes`] for addresses (20 bytes), `bytes`
/// and `bytesN`, and [`AbiValue::Str`] for UTF-8 strings. Booleans, arrays
/// and tuples use their corresponding variants. The results can be encoded
/// again with the same types.
///
/// Requires a complete, canonical encoding with contiguous tails in field
/// order, correct padding and no trailing bytes. The decoder accepts up to
/// 32 levels of nesting and 65,536 values in total, counting each array,
/// tuple and element. This also bounds arrays of empty tuples.
///
/// ```
/// use outscript::evmabi::{AbiValue, decode_abi, uint_word};
///
/// let returned = [uint_word(1), uint_word(42)].concat();
/// let values = decode_abi(&["bool", "uint64"], &returned).unwrap();
/// assert!(matches!(values[0], AbiValue::Bool(true)));
/// assert!(matches!(values[1], AbiValue::Uint(n) if n.to_u64() == Some(42)));
/// ```
pub fn decode_abi(types: &[&str], data: &[u8]) -> Result<Vec<AbiValue>, Error> {
    if types.len() > MAX_VALUES {
        return Err(Error::TooLarge);
    }
    let types = types
        .iter()
        .map(|t| AbiType::parse(t, 0))
        .collect::<Result<Vec<_>, _>>()?;
    decode(&types, data)
}

/// Checks the four-byte selector and decodes the arguments of a function
/// call. The method uses the signature syntax of [`evm_call`](super::evm_call).
/// The canonical encoding and size limits of [`decode_abi`] apply.
///
/// ```
/// use outscript::evmabi::{AbiValue, decode_evm_call, erc20_transfer_calldata, uint_word};
///
/// let to = [0x11; 20];
/// let data = erc20_transfer_calldata(&to, &uint_word(500));
/// let args = decode_evm_call("transfer(address,uint256)", &data).unwrap();
/// assert!(matches!(&args[0], AbiValue::Bytes(address) if address == &to));
/// assert!(decode_evm_call("approve(address,uint256)", &data).is_err());
/// ```
pub fn decode_evm_call(method: &str, calldata: &[u8]) -> Result<Vec<AbiValue>, Error> {
    let (selector, data) = calldata
        .split_first_chunk::<4>()
        .ok_or(Error::UnexpectedEof)?;
    if selector != &function_selector(method) {
        return Err(Error::InvalidAbiSignature);
    }
    decode(&AbiType::signature(method)?, data)
}

fn decode(types: &[AbiType], mut data: &[u8]) -> Result<Vec<AbiValue>, Error> {
    let mut decoder = Decoder {
        remaining: MAX_VALUES,
    };
    let values = decoder.tuple(types, &mut data)?;
    if !data.is_empty() {
        return Err(Error::TrailingData);
    }
    Ok(values)
}

// A dynamic value always occupies one word in its parent's head. A static
// aggregate contributes the combined widths of all its fields instead.
fn head_size(ty: &AbiType) -> Result<usize, Error> {
    if ty.is_dynamic() {
        return Ok(32);
    }
    match ty {
        AbiType::Tuple(fields) => tuple_head_size(fields),
        AbiType::Array(_, Some(0)) => Ok(0),
        AbiType::Array(element, Some(n)) => {
            head_size(element)?.checked_mul(*n).ok_or(Error::TooLarge)
        }
        _ => Ok(32),
    }
}

fn tuple_head_size(types: &[AbiType]) -> Result<usize, Error> {
    types.iter().try_fold(0usize, |width, ty| {
        width.checked_add(head_size(ty)?).ok_or(Error::TooLarge)
    })
}

struct Decoder {
    remaining: usize,
}

impl Decoder {
    fn tuple(&mut self, types: &[AbiType], data: &mut &[u8]) -> Result<Vec<AbiValue>, Error> {
        let fields = types.iter().map(|ty| (ty, ty.is_dynamic()));
        self.sequence(fields, tuple_head_size(types)?, data)
    }

    // Offsets within a tuple or fixed array start at its first word. For a
    // dynamic array the caller has already consumed its length word.
    fn sequence<'a>(
        &mut self,
        fields: impl ExactSizeIterator<Item = (&'a AbiType, bool)>,
        head_len: usize,
        data: &mut &[u8],
    ) -> Result<Vec<AbiValue>, Error> {
        self.remaining = self
            .remaining
            .checked_sub(fields.len())
            .ok_or(Error::TooLarge)?;
        let (mut head, mut tail) = data
            .split_at_checked(head_len)
            .ok_or(Error::UnexpectedEof)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(fields.len())
            .map_err(|_| Error::TooLarge)?;
        for (ty, dynamic) in fields {
            let value = if dynamic {
                // Compare, never seek. Reject offsets into the head, gaps,
                // overlapping or reordered tails and misaligned offsets.
                if size(&mut head)? != data.len() - tail.len() {
                    return Err(Error::InvalidData);
                }
                self.value(ty, &mut tail)?
            } else {
                self.value(ty, &mut head)?
            };
            values.push(value);
        }
        debug_assert!(head.is_empty());
        *data = tail;
        Ok(values)
    }

    fn value(&mut self, ty: &AbiType, data: &mut &[u8]) -> Result<AbiValue, Error> {
        Ok(match ty {
            AbiType::Tuple(fields) => AbiValue::Tuple(self.tuple(fields, data)?),
            AbiType::Array(element, count) => {
                let n = match count {
                    Some(n) => *n,
                    None => size(data)?,
                };
                if n == 0 {
                    return Ok(AbiValue::Array(Vec::new()));
                }
                let width = head_size(element)?.checked_mul(n).ok_or(Error::TooLarge)?;
                let fields = core::iter::repeat_n((element.as_ref(), element.is_dynamic()), n);
                AbiValue::Array(self.sequence(fields, width, data)?)
            }
            AbiType::Bytes => AbiValue::Bytes(bytes(data)?.to_vec()),
            AbiType::String => {
                let s = core::str::from_utf8(bytes(data)?).map_err(|_| Error::InvalidData)?;
                AbiValue::Str(s.into())
            }
            AbiType::FixedBytes(n) => {
                let (value, padding) = word(data)?.split_at(*n);
                check_padding(padding, 0)?;
                AbiValue::Bytes(value.to_vec())
            }
            AbiType::Address => {
                let (padding, address) = word(data)?.split_at(12);
                check_padding(padding, 0)?;
                AbiValue::Bytes(address.to_vec())
            }
            AbiType::Bool => {
                let w = word(data)?;
                check_padding(&w[..31], 0)?;
                AbiValue::Bool(match w[31] {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::InvalidData),
                })
            }
            AbiType::Integer { bits, signed } => {
                let w = word(data)?;
                let first = 32 - (*bits / 8) as usize;
                let sign = *signed && w[first] & 0x80 != 0;
                check_padding(&w[..first], if sign { 0xff } else { 0 })?;
                if *signed {
                    AbiValue::Int256(I256::from_be_bytes(w))
                } else {
                    AbiValue::Uint(U256::from_be_bytes(w)?)
                }
            }
        })
    }
}

fn check_padding(padding: &[u8], expected: u8) -> Result<(), Error> {
    if padding.iter().any(|&b| b != expected) {
        return Err(Error::InvalidData);
    }
    Ok(())
}

fn word<'a>(data: &mut &'a [u8]) -> Result<&'a [u8; 32], Error> {
    let (word, rest) = data.split_first_chunk().ok_or(Error::UnexpectedEof)?;
    *data = rest;
    Ok(word)
}

fn size(data: &mut &[u8]) -> Result<usize, Error> {
    U256::from_be_bytes(word(data)?)?
        .to_u64()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or(Error::TooLarge)
}

fn bytes<'a>(data: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let n = size(data)?;
    let (value, rest) = data.split_at_checked(n).ok_or(Error::UnexpectedEof)?;
    let (padding, rest) = rest
        .split_at_checked((32 - n % 32) % 32)
        .ok_or(Error::UnexpectedEof)?;
    check_padding(padding, 0)?;
    *data = rest;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evmabi::{AbiBuffer, AbiValue::*, evm_call, uint_word};

    // Solidity ABI specification, "Use of Dynamic Types".
    // https://docs.soliditylang.org/en/latest/abi-spec.html#use-of-dynamic-types
    #[test]
    fn solidity_call_vector() {
        let data = hex::decode(concat!(
            "8be65246",
            "0000000000000000000000000000000000000000000000000000000000000123",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "3132333435363738393000000000000000000000000000000000000000000000",
            "00000000000000000000000000000000000000000000000000000000000000e0",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000456",
            "0000000000000000000000000000000000000000000000000000000000000789",
            "000000000000000000000000000000000000000000000000000000000000000d",
            "48656c6c6f2c20776f726c642100000000000000000000000000000000000000",
        ))
        .unwrap();
        let method = "f(uint,uint32[],bytes10,bytes)";
        let decoded = decode_evm_call(method, &data).unwrap();
        assert_eq!(
            decoded,
            [
                Uint(U256::from(0x123u64)),
                Array(vec![Uint(U256::from(0x456u64)), Uint(U256::from(0x789u64))]),
                Bytes(b"1234567890".to_vec()),
                Bytes(b"Hello, world!".to_vec()),
            ]
        );
        assert_eq!(evm_call(method, &decoded).unwrap(), data);
        for n in 0..data.len() {
            assert!(decode_evm_call(method, &data[..n]).is_err(), "{n}");
        }
    }

    #[test]
    fn scalars_and_sign_extension() {
        let mut min_i8 = [0xff; 32];
        min_i8[31] = 0x80;
        let mut address = [0; 32];
        address[12..].fill(0x42);
        let types = [
            "int8", "uint8", "int256", "uint256", "address", "bytes32", "bool",
        ];
        let data = [
            min_i8,
            uint_word(255),
            I256::MIN.to_be_bytes(),
            [0xff; 32],
            address,
            [9; 32],
            uint_word(0),
        ]
        .concat();
        let decoded = decode_abi(&types, &data).unwrap();
        assert_eq!(
            decoded,
            [
                Int256(I256::from(-128i16)),
                Uint(U256::from(255u64)),
                Int256(I256::MIN),
                Uint(U256::MAX),
                Bytes(vec![0x42; 20]),
                Bytes(vec![9; 32]),
                Bool(false),
            ]
        );
        let mut encoded = AbiBuffer::default();
        encoded.encode_types(&types, &decoded).unwrap();
        assert_eq!(encoded.bytes(), data);
    }

    #[test]
    fn tuple_arrays_and_empty_values() {
        let method = "f((string,(int,bool)[2])[],bytes[],uint[][0],(),()[])";
        let pair = Tuple(vec![Int256(I256::MINUS_ONE), Bool(true)]);
        let pairs = Array(vec![pair.clone(), pair]);
        let args = [
            Array(vec![
                Tuple(vec![Str("東京".into()), pairs.clone()]),
                Tuple(vec![Str("".into()), pairs]),
            ]),
            Array(vec![
                Bytes(vec![]),
                Bytes(vec![0xff; 32]),
                Bytes(vec![1; 33]),
            ]),
            Array(vec![]),
            Tuple(vec![]),
            Array(vec![Tuple(vec![]), Tuple(vec![])]),
        ];
        let call = evm_call(method, &args).unwrap();
        assert_eq!(decode_evm_call(method, &call).unwrap(), args);
        let empty = function_selector("f()");
        assert!(decode_evm_call("f()", &empty).unwrap().is_empty());
        assert_eq!(
            decode_evm_call("g()", &empty),
            Err(Error::InvalidAbiSignature)
        );
        assert_eq!(decode_abi(&[], &[0; 32]), Err(Error::TrailingData));
    }

    #[test]
    fn rejects_noncanonical_words() {
        let mut bad_sign = [0xff; 32];
        bad_sign[31] = 1;
        for (ty, word) in [
            ("uint8", uint_word(256)),
            ("int8", uint_word(128)),
            ("int8", bad_sign),
            ("bool", uint_word(2)),
            ("bool", uint_word(257)),
            ("address", [0xff; 32]),
            ("bytes31", uint_word(1)),
        ] {
            assert_eq!(decode_abi(&[ty], &word), Err(Error::InvalidData), "{ty}");
        }
        let mut data = [32, 1, 1].map(uint_word).concat();
        assert_eq!(decode_abi(&["bytes"], &data), Err(Error::InvalidData)); // right padding
        data[95] = 0;
        data[64] = 0xff;
        assert_eq!(decode_abi(&["string"], &data), Err(Error::InvalidData)); // UTF-8
        assert_eq!(decode_abi(&["bytes"], &data).unwrap(), [Bytes(vec![0xff])]);
        data.push(0);
        assert_eq!(decode_abi(&["bytes"], &data), Err(Error::TrailingData));
    }

    #[test]
    fn rejects_offsets_at_every_level() {
        let types = ["(bytes[],bytes)"];
        // Outer tuple, its two pointers, array length, pointers to two
        // empty byte strings, their lengths, and the tuple's final bytes.
        let words = [32, 64, 224, 2, 64, 96, 0, 0, 0];
        assert!(decode_abi(&types, &words.map(uint_word).concat()).is_ok());
        for i in [0, 1, 2, 4, 5] {
            for wrong in [0, words[i] - 32, words[i] + 1, words[i] + 32, u128::MAX] {
                let mut bad = words;
                bad[i] = wrong;
                assert!(
                    decode_abi(&types, &bad.map(uint_word).concat()).is_err(),
                    "{i} {wrong}"
                );
            }
        }
    }

    #[test]
    fn bounds_lengths_and_total_values() {
        for len in [[0xff; 32], uint_word(usize::MAX as u128), uint_word(65_536)] {
            let data = [uint_word(32), len].concat();
            for ty in ["bytes", "string", "uint[]", "()[]", "(bytes[],bool)[]"] {
                assert!(decode_abi(&[ty], &data).is_err(), "{ty}");
            }
        }
        let huge = format!("uint[{}]", usize::MAX);
        assert_eq!(decode_abi(&[&huge], &[]), Err(Error::TooLarge));
        // Two independent fields share one budget, including their containers.
        assert_eq!(
            decode_abi(&["()[1]", "()[65534]"], &[]),
            Err(Error::TooLarge)
        );
        assert_eq!(
            decode_abi(&["uint7[]"], &[0; 64]),
            Err(Error::UnsupportedAbiType)
        );
        let too_deep = format!("bool{}", "[]".repeat(33));
        assert_eq!(
            decode_abi(&[&too_deep], &[]),
            Err(Error::InvalidAbiSignature)
        );
    }
}
