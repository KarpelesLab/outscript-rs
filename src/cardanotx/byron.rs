//! Bootstrap (Byron address) witnesses: their signature, and the Byron
//! address their key, chain code and attributes are the root of
//! (`cardano-ledger`, `libs/cardano-ledger-core/src/Cardano/Ledger/Keys/Bootstrap.hs`).

use crate::prelude::*;

use super::{CardanoBootstrapWitness, Error, check_one_item};
use crate::cbor::{read_head, scan_item};
use crate::crypto::ed25519;
use crate::hash::blake2b224;

/// What the address root of a key is the hash of, before the extended key
/// and the attributes: `[0, [0, bytes(64)], ...` (an array of three, the
/// verification-key address type, the spending data of that type, and the
/// head of the 64-byte extended key).
const ROOT_PREFIX: [u8; 6] = [0x83, 0x00, 0x82, 0x00, 0x58, 0x40];

impl CardanoBootstrapWitness {
    /// The root of the Byron address this witness is for: blake2b-224 of
    /// sha3-256 of `[0, [0, vkey || chain_code], attributes]`, the
    /// attributes written as they are in the witness. The witness can spend
    /// only an output at the Byron address with this root, which is the
    /// key hash the ledger checks it against.
    ///
    /// Fails with [`Error::InvalidLength`] unless the key and the chain code
    /// are 32 bytes each, and with an error unless the attributes are one
    /// CBOR item.
    pub fn address_root(&self) -> Result<[u8; 28], Error> {
        if self.vkey.len() != 32 || self.chain_code.len() != 32 {
            return Err(Error::InvalidLength);
        }
        check_one_item(&self.attributes)?;
        let mut data = Vec::with_capacity(ROOT_PREFIX.len() + 64 + self.attributes.len());
        data.extend_from_slice(&ROOT_PREFIX);
        data.extend_from_slice(&self.vkey);
        data.extend_from_slice(&self.chain_code);
        data.extend_from_slice(&self.attributes);
        Ok(blake2b224(&purecrypto::hash::sha3_256(&data)))
    }

    /// Verifies the signature: an Ed25519 signature by
    /// [`vkey`](Self::vkey) over `body_hash`, the transaction body hash
    /// ([`CardanoTx::sign_bytes`](super::CardanoTx::sign_bytes)).
    ///
    /// Fails with [`Error::InvalidLength`] for a key or signature of the
    /// wrong length, and with [`Error::SignatureVerification`] (index 0) for
    /// a signature that does not verify.
    pub fn verify(&self, body_hash: &[u8; 32]) -> Result<(), Error> {
        let vkey: [u8; 32] = self
            .vkey
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidLength)?;
        let signature: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidLength)?;
        if !ed25519::verify(&vkey, body_hash, &signature) {
            return Err(Error::SignatureVerification(0));
        }
        Ok(())
    }

    /// Checks that this witness is for the Byron address `address`, given
    /// as its raw bytes (as the address of an output is, or as base58
    /// decodes an `Ae2...` or `DdzFF...` address): that its root is
    /// [`address_root`](Self::address_root).
    ///
    /// Fails with [`Error::InvalidAddress`] if `address` is not a Byron
    /// address, [`Error::BadChecksum`] if its CRC-32 does not match, and
    /// [`Error::KeyNotInvolved`] if it is the address of another key or
    /// attributes.
    pub fn check_byron_address(&self, address: &[u8]) -> Result<(), Error> {
        if byron_address_root(address)? != self.address_root()? {
            return Err(Error::KeyNotInvolved);
        }
        Ok(())
    }
}

/// The parts of a Byron address: its root, its attributes as they are
/// written, and its type.
pub(super) struct ByronAddress<'a> {
    pub(super) root: [u8; 28],
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) attributes: &'a [u8],
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) kind: u64,
}

/// Splits a raw Byron address, `[#6.24(bytes .cbor [root, attributes,
/// type]), crc32]`, checking its CRC-32.
pub(super) fn byron_address(address: &[u8]) -> Result<ByronAddress<'_>, Error> {
    let bad = |_| Error::InvalidAddress;
    let mut pos = 0;
    if read_head(address, &mut pos).map_err(bad)? != (4, 2, false)
        || read_head(address, &mut pos).map_err(bad)? != (6, 24, false)
    {
        return Err(Error::InvalidAddress);
    }
    let payload = match read_head(address, &mut pos).map_err(bad)? {
        (2, len, false) => {
            let end = usize::try_from(len)
                .ok()
                .and_then(|len| pos.checked_add(len))
                .filter(|&end| end <= address.len())
                .ok_or(Error::InvalidAddress)?;
            let payload = &address[pos..end];
            pos = end;
            payload
        }
        _ => return Err(Error::InvalidAddress),
    };
    let crc = match read_head(address, &mut pos).map_err(bad)? {
        (0, crc, false) => crc,
        _ => return Err(Error::InvalidAddress),
    };
    if pos != address.len() {
        return Err(Error::InvalidAddress);
    }
    if u64::from(crc32(payload)) != crc {
        return Err(Error::BadChecksum);
    }

    let mut pos = 0;
    if read_head(payload, &mut pos).map_err(bad)? != (4, 3, false)
        || read_head(payload, &mut pos).map_err(bad)? != (2, 28, false)
    {
        return Err(Error::InvalidAddress);
    }
    let root = payload
        .get(pos..pos + 28)
        .and_then(|r| r.try_into().ok())
        .ok_or(Error::InvalidAddress)?;
    pos += 28;
    let start = pos;
    scan_item(payload, &mut pos).map_err(bad)?;
    let attributes = &payload[start..pos];
    if !attributes.first().is_some_and(|b| b >> 5 == 5) {
        return Err(Error::InvalidAddress);
    }
    let kind = match read_head(payload, &mut pos).map_err(bad)? {
        (0, kind, false) => kind,
        _ => return Err(Error::InvalidAddress),
    };
    if pos != payload.len() {
        return Err(Error::InvalidAddress);
    }
    Ok(ByronAddress {
        root,
        attributes,
        kind,
    })
}

/// The root of a raw Byron address.
fn byron_address_root(address: &[u8]) -> Result<[u8; 28], Error> {
    Ok(byron_address(address)?.root)
}

/// CRC-32 (IEEE 802.3, reflected), the checksum of a Byron address.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}
