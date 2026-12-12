//! Threshold multisig accounts: `LegacyAminoPubKey` keys, the
//! `ModeInfo.Multi` of their signer infos and their `MultiSignature`s.
//!
//! Field numbers come from cosmos-sdk v0.53.4 (commit
//! `908df9d4e2e07c2cd923d7b35f18b1e008c5106c`):
//! `cosmos/crypto/multisig/keys.proto` (`LegacyAminoPubKey`: threshold 1,
//! public keys 2), `cosmos/crypto/multisig/v1beta1/multisig.proto`
//! (`MultiSignature`: signatures 1; `CompactBitArray`: extra bits stored 1,
//! elements 2) and `cosmos/tx/v1beta1/tx.proto` (`ModeInfo.Multi`: bit
//! array 1, mode infos 2). The amino form, whose hash is the account
//! address, is that of `crypto/keys/multisig` and the tendermint amino
//! names `tendermint/PubKeyMultisigThreshold` (prefix `22c1f7e2`) and
//! `tendermint/PubKeySecp256k1` (prefix `eb5ae987`).

use super::KeyType;
use super::proto::{Message, Out, Reader, put_bytes, put_len, put_msg, put_uint};
use super::tx::{Any, ModeInfo, PublicKey};
use crate::Error;
use crate::hash::sha256_once;
use crate::prelude::*;

/// The type URL of a threshold multisig public key.
pub const MULTISIG_TYPE_URL: &str = "/cosmos.crypto.multisig.LegacyAminoPubKey";

/// The amino prefix of `tendermint/PubKeyMultisigThreshold`.
const AMINO_MULTISIG: [u8; 4] = [0x22, 0xc1, 0xf7, 0xe2];
/// The amino prefix of `tendermint/PubKeySecp256k1`.
const AMINO_SECP256K1: [u8; 4] = [0xeb, 0x5a, 0xe9, 0x87];

/// `cosmos.crypto.multisig.LegacyAminoPubKey`: `threshold` signatures out
/// of the `public_keys` make a valid signature of the account. The order of
/// the keys matters (it is the order of the signer bits); the SDK's
/// `keys add --multisig` sorts them by address ([`sorted`](Self::sorted)).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct LegacyAminoPubKey {
    /// How many signatures it takes.
    pub threshold: u32,
    /// The keys, in order.
    pub public_keys: Vec<PublicKey>,
}

impl LegacyAminoPubKey {
    /// A `threshold` of `public_keys`, in the order given. Fails with
    /// [`Error::KeyCount`] unless `threshold` is between 1 and the number
    /// of keys.
    pub fn new(threshold: u32, public_keys: Vec<PublicKey>) -> Result<Self, Error> {
        if threshold == 0 || threshold as usize > public_keys.len() {
            return Err(Error::KeyCount);
        }
        Ok(LegacyAminoPubKey {
            threshold,
            public_keys,
        })
    }

    /// As [`new`](Self::new), with the keys sorted by their account bytes,
    /// as the SDK and cosmjs do by default. Only secp256k1 keys can be
    /// sorted: [`Error::UnsupportedKeyType`] otherwise.
    pub fn sorted(threshold: u32, mut public_keys: Vec<PublicKey>) -> Result<Self, Error> {
        for k in &public_keys {
            account_bytes(k)?;
        }
        public_keys.sort_by_cached_key(|k| account_bytes(k).expect("checked"));
        Self::new(threshold, public_keys)
    }

    /// The `Any` of the key, as a signer info carries it.
    pub fn to_any(&self) -> Any {
        Any::new(MULTISIG_TYPE_URL, self.to_bytes())
    }

    /// The key of an `Any` of [`MULTISIG_TYPE_URL`]. Fails with
    /// [`Error::UnsupportedKeyType`] for another type,
    /// [`Error::UnsupportedField`] for a field it does not model,
    /// [`Error::NonCanonical`] if it would not encode back the same, and
    /// [`Error::KeyCount`] for a threshold out of range.
    pub fn from_any(any: &Any) -> Result<Self, Error> {
        if any.type_url != MULTISIG_TYPE_URL {
            return Err(Error::UnsupportedKeyType);
        }
        let mut threshold = 0;
        let mut keys = Vec::new();
        let mut r = Reader::new(&any.value);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => threshold = u32::try_from(r.uint(w)?).map_err(|_| Error::TooLarge)?,
                2 => keys.push(PublicKey::from_any(Any::decode(r.bytes(w)?)?)),
                _ => return Err(Error::UnsupportedField),
            }
        }
        let key = Self::new(threshold, keys)?;
        if key.to_bytes() != any.value {
            return Err(Error::NonCanonical);
        }
        Ok(key)
    }

    /// The amino binary encoding of the key, whose SHA-256 makes the
    /// address. Only keys of Cosmos secp256k1 keys have one here
    /// ([`Error::UnsupportedKeyType`] otherwise).
    pub fn amino_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut v = AMINO_MULTISIG.to_vec();
        put_uint(&mut v, 1, u64::from(self.threshold));
        for k in &self.public_keys {
            let PublicKey::Secp256k1(KeyType::Secp256k1, key) = k else {
                return Err(Error::UnsupportedKeyType);
            };
            let mut inner = AMINO_SECP256K1.to_vec();
            inner.push(33);
            inner.extend_from_slice(key);
            put_len(&mut v, 2, &inner);
        }
        Ok(v)
    }

    /// The 20 account bytes: the first 20 bytes of the SHA-256 of
    /// [`amino_bytes`](Self::amino_bytes).
    pub fn address_bytes(&self) -> Result<[u8; 20], Error> {
        let h = sha256_once(&self.amino_bytes()?);
        let mut out = [0u8; 20];
        out.copy_from_slice(&h[..20]);
        Ok(out)
    }

    /// The account address under the human-readable prefix `hrp`.
    pub fn address(&self, hrp: &str) -> Result<super::Address, Error> {
        super::Address::new(hrp, &self.address_bytes()?)
    }

    /// The position of the secp256k1 key `key` (compressed) among the keys.
    pub fn position(&self, key: &[u8; 33]) -> Option<usize> {
        self.public_keys
            .iter()
            .position(|k| matches!(k, PublicKey::Secp256k1(_, c) if c == key))
    }
}

/// The account bytes of a secp256k1 key, by which keys sort.
fn account_bytes(k: &PublicKey) -> Result<[u8; 20], Error> {
    match k {
        PublicKey::Secp256k1(t, c) => {
            Ok(t.address_bytes(&crate::crypto::secp256k1::SecpPublicKey::from_sec1(c)?))
        }
        _ => Err(Error::UnsupportedKeyType),
    }
}

impl Message for LegacyAminoPubKey {
    fn write(&self, o: &mut dyn Out) {
        put_uint(o, 1, u64::from(self.threshold));
        for k in &self.public_keys {
            put_msg(o, 2, &k.to_any());
        }
    }
}

/// `cosmos.tx.v1beta1.ModeInfo.Multi`: which keys of a multisig signed
/// (its `CompactBitArray`), and how each of them did.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct MultiModeInfo {
    /// One flag per key of the multisig, set for the keys that signed.
    pub signers: Vec<bool>,
    /// The sign mode of each signature, in the order of the set flags.
    pub mode_infos: Vec<ModeInfo>,
}

impl MultiModeInfo {
    /// The flags `signers` and the `mode_infos` of the signatures.
    pub fn new(signers: Vec<bool>, mode_infos: Vec<ModeInfo>) -> Self {
        MultiModeInfo {
            signers,
            mode_infos,
        }
    }

    /// The protobuf encoding (what [`ModeInfo::Multi`] holds).
    pub fn encode(&self) -> Vec<u8> {
        self.to_bytes()
    }

    /// Parses the encoding of a `ModeInfo.Multi`, as strictly as the rest
    /// of the transaction ([`Error::UnsupportedField`],
    /// [`Error::NonCanonical`]).
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut m = MultiModeInfo::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => m.signers = decode_bit_array(r.bytes(w)?)?,
                2 => m.mode_infos.push(ModeInfo::decode(r.bytes(w)?)?),
                _ => return Err(Error::UnsupportedField),
            }
        }
        if m.to_bytes() != b {
            return Err(Error::NonCanonical);
        }
        Ok(m)
    }
}

impl Message for MultiModeInfo {
    fn write(&self, o: &mut dyn Out) {
        let (extra, elems) = bit_array(&self.signers);
        let mut bits = Vec::new();
        put_uint(&mut bits, 1, u64::from(extra));
        put_bytes(&mut bits, 2, &elems);
        put_len(o, 1, &bits);
        for m in &self.mode_infos {
            put_msg(o, 2, m);
        }
    }
}

/// A `CompactBitArray`: the number of bits in the last byte (0 for a full
/// one) and the bytes, first bit in the high bit.
pub(super) fn bit_array(bits: &[bool]) -> (u32, Vec<u8>) {
    let mut elems = vec![0u8; bits.len().div_ceil(8)];
    for (i, _) in bits.iter().enumerate().filter(|(_, b)| **b) {
        elems[i / 8] |= 0x80 >> (i % 8);
    }
    ((bits.len() % 8) as u32, elems)
}

fn decode_bit_array(b: &[u8]) -> Result<Vec<bool>, Error> {
    let (mut extra, mut elems) = (0u64, &[][..]);
    let mut r = Reader::new(b);
    while let Some((f, w)) = r.tag()? {
        match f {
            1 => extra = r.uint(w)?,
            2 => elems = r.bytes(w)?,
            _ => return Err(Error::UnsupportedField),
        }
    }
    if extra > 7 || (extra != 0 && elems.is_empty()) {
        return Err(Error::InvalidData);
    }
    let len = match extra {
        0 => elems.len() * 8,
        e => (elems.len() - 1) * 8 + e as usize,
    };
    Ok((0..len)
        .map(|i| elems[i / 8] & (0x80 >> (i % 8)) != 0)
        .collect())
}

/// `cosmos.crypto.multisig.v1beta1.MultiSignature`: the signatures of the
/// keys that signed, in key order. Its encoding is the signature a
/// multisig signer carries in the transaction.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub struct MultiSignature {
    /// The signatures.
    pub signatures: Vec<Vec<u8>>,
}

impl MultiSignature {
    /// These signatures.
    pub fn new(signatures: Vec<Vec<u8>>) -> Self {
        MultiSignature { signatures }
    }

    /// The protobuf encoding.
    pub fn encode(&self) -> Vec<u8> {
        self.to_bytes()
    }

    /// Parses the encoding ([`Error::UnsupportedField`],
    /// [`Error::NonCanonical`]).
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut m = MultiSignature::default();
        let mut r = Reader::new(b);
        while let Some((f, w)) = r.tag()? {
            match f {
                1 => m.signatures.push(r.bytes(w)?.to_vec()),
                _ => return Err(Error::UnsupportedField),
            }
        }
        if m.to_bytes() != b {
            return Err(Error::NonCanonical);
        }
        Ok(m)
    }
}

impl Message for MultiSignature {
    fn write(&self, o: &mut dyn Out) {
        for s in &self.signatures {
            put_len(o, 1, s);
        }
    }
}
