//! Hexadecimal text, for the few heap APIs that take or produce it. Lowercase
//! out; either case in.

use crate::prelude::*;

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// The lowercase hex form of `bytes`.
pub(crate) fn encode(bytes: impl AsRef<[u8]>) -> String {
    let bytes = bytes.as_ref();
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    s
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The hex digits of `s` (an even number of them) into `out`, which they
/// must fill exactly. `None` on any other length or a non-hex character.
pub(crate) fn decode_to_slice(s: &str, out: &mut [u8]) -> Option<()> {
    let s = s.as_bytes();
    if s.len() != out.len() * 2 {
        return None;
    }
    for (o, [hi, lo]) in out.iter_mut().zip(s.as_chunks::<2>().0) {
        *o = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Some(())
}

/// The bytes of an even number of hex digits; `None` on an odd length or a
/// non-hex character.
pub(crate) fn decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = vec![0u8; s.len() / 2];
    decode_to_slice(s, &mut out)?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let all: Vec<u8> = (0..=255).collect();
        let s = encode(&all);
        assert_eq!(s, hex::encode(&all));
        assert_eq!(decode(&s).unwrap(), all);
        assert_eq!(decode(&s.to_uppercase()).unwrap(), all);
        assert_eq!(encode([]), "");
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn rejects() {
        assert_eq!(decode("abc"), None);
        assert_eq!(decode("0g"), None);
        assert_eq!(decode("+1"), None);
        assert_eq!(decode("é0"), None);
        let mut two = [0u8; 2];
        assert_eq!(decode_to_slice("00", &mut two), None);
        assert_eq!(decode_to_slice("000000", &mut two), None);
        assert_eq!(decode_to_slice("beef", &mut two), Some(()));
        assert_eq!(two, [0xbe, 0xef]);
    }
}
