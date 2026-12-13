//! Massa address encoding and parsing (port of `massa.go`).

use crate::address::{DecodedAddress, Error};
use crate::base58;
use crate::hash::dsha256;
#[cfg(feature = "alloc")]
use crate::out::Out;

/// Address prefixes indexed by the script's type byte.
const ADDRESS_PREFIXES: [&str; 2] = ["AU", "AS"];

/// Both addresses and public keys carry version 0 followed by 32 bytes.
fn validate_payload(payload: &[u8]) -> Result<(), Error> {
    if payload.len() != 33 {
        return Err(Error::InvalidLength);
    }
    if payload[0] != 0 {
        return Err(Error::UnsupportedAddressVersion(payload[0]));
    }
    Ok(())
}

pub(crate) fn encode_to_slice(format: &str, script: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let (prefix, payload) = match (format, script) {
        ("massa_pubkey", payload) => ("P", payload),
        ("massa", [typ, payload @ ..]) => {
            let prefix = ADDRESS_PREFIXES
                .get(*typ as usize)
                .ok_or(Error::InvalidScript)?;
            (*prefix, payload)
        }
        _ => return Err(Error::InvalidScript),
    };
    validate_payload(payload).map_err(|_| Error::InvalidScript)?;
    let chk = dsha256(payload);
    let body = out.get_mut(prefix.len()..).ok_or(Error::BufferTooSmall)?;
    let n = base58::encode_iter_to_slice(payload.iter().chain(&chk[..4]).copied(), body)?;
    out[..prefix.len()].copy_from_slice(prefix.as_bytes());
    Ok(prefix.len() + n)
}

/// Decodes a Massa address ("AU" for user accounts, "AS" for smart contracts)
/// without allocating. The script is the address type byte followed by the
/// decoded payload: a version byte, which must be 0, and a 32-byte hash. Any
/// other payload is rejected, even with a valid checksum.
pub fn decode_massa_address(address: &str) -> Result<DecodedAddress, Error> {
    let typ = ADDRESS_PREFIXES
        .iter()
        .position(|prefix| address.starts_with(prefix))
        .ok_or(Error::InvalidAddress)? as u8;

    // type byte + payload must fit a script buffer
    let mut buf = [0u8; crate::script::MAX_SCRIPT_LEN - 1 + 4];
    let n = base58::decode_to_slice(&address[2..], &mut buf).map_err(|e| match e {
        base58::Error::BufferTooSmall => Error::InvalidLength,
        _ => Error::InvalidAddress,
    })?;
    if n < 4 {
        return Err(Error::InvalidLength);
    }
    let (payload, chk) = buf[..n].split_at(n - 4);
    if dsha256(payload)[..4] != *chk {
        return Err(Error::BadChecksum);
    }
    validate_payload(payload)?;
    Ok(DecodedAddress::new("massa", &[&[typ], payload], &["massa"]))
}

/// Parses a Massa address ("AU" for user accounts, "AS" for smart contracts).
#[cfg(feature = "alloc")]
pub fn parse_massa_address(address: &str) -> Result<Out, Error> {
    decode_massa_address(address).map(Out::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::{MAX_ADDRESS_LEN, encode_address_to_slice};

    #[test]
    fn rejects_malformed() {
        assert_eq!(
            decode_massa_address("not-a-massa-address"),
            Err(Error::InvalidAddress)
        );
        assert_eq!(decode_massa_address("AU"), Err(Error::InvalidLength));
        assert_eq!(decode_massa_address("AU11111"), Err(Error::BadChecksum));
    }

    /// An address for `payload`, with a valid checksum.
    fn encode(prefix: &str, payload: &[u8]) -> ([u8; 96], usize) {
        let mut raw = [0u8; 64];
        raw[..payload.len()].copy_from_slice(payload);
        raw[payload.len()..payload.len() + 4].copy_from_slice(&dsha256(payload)[..4]);
        let mut out = [0u8; 96];
        out[..prefix.len()].copy_from_slice(prefix.as_bytes());
        let n =
            base58::encode_to_slice(&raw[..payload.len() + 4], &mut out[prefix.len()..]).unwrap();
        (out, n + prefix.len())
    }

    /// A valid checksum is not enough: the payload must be a version 0 byte
    /// and a 32-byte hash.
    #[test]
    fn requires_version_and_hash_length() {
        let decode = |prefix: &str, payload: &[u8]| {
            let (buf, n) = encode(prefix, payload);
            decode_massa_address(core::str::from_utf8(&buf[..n]).unwrap())
        };
        let mut good = [0x5au8; 33];
        good[0] = 0;
        for (prefix, typ) in [("AU", 0u8), ("AS", 1)] {
            let decoded = decode(prefix, &good).unwrap();
            let mut script = [0x5au8; 34];
            script[0] = typ;
            script[1] = 0;
            assert_eq!(&decoded.script[..], &script[..]);

            let mut long = [0x5au8; 40];
            long[0] = 0;
            for len in [0, 1, 21, 32, 34, 40] {
                assert_eq!(
                    decode(prefix, &long[..len]),
                    Err(Error::InvalidLength),
                    "{len}-byte payload"
                );
            }
            let mut versioned = good;
            versioned[0] = 1;
            assert_eq!(
                decode(prefix, &versioned),
                Err(Error::UnsupportedAddressVersion(1))
            );
        }
    }

    #[test]
    fn encode_checks_type_version_and_length() {
        let mut out = [0u8; MAX_ADDRESS_LEN];
        for (fmt, len) in [("massa", 34), ("massa_pubkey", 33)] {
            let mut script = [0u8; 35];
            for n in [0, 1, len - 1, len + 1] {
                assert_eq!(
                    encode_address_to_slice(fmt, &script[..n], "massa", &mut out),
                    Err(Error::InvalidScript)
                );
            }
            script[len - 33] = 1;
            assert_eq!(
                encode_address_to_slice(fmt, &script[..len], "massa", &mut out),
                Err(Error::InvalidScript)
            );
        }
        let mut script = [0u8; 34];
        script[0] = 2;
        assert_eq!(
            encode_address_to_slice("massa", &script, "massa", &mut out),
            Err(Error::InvalidScript)
        );
        for (fmt, typ, prefix) in [
            ("massa", 0, "AU"),
            ("massa", 1, "AS"),
            ("massa_pubkey", 0, "P"),
        ] {
            script[0] = typ;
            let bytes = if fmt == "massa" {
                &script[..]
            } else {
                &script[1..]
            };
            let n = encode_address_to_slice(fmt, bytes, "massa", &mut out).unwrap();
            let (expected, len) = encode(prefix, &script[1..]);
            assert_eq!(&out[..n], &expected[..len]);
        }
    }
}
