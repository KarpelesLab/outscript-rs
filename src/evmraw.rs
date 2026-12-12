//! Heap-free EVM transaction signing: [`RawEvmTx`] holds fixed-size fields and
//! streams its RLP encoding straight into keccak-256 or a caller buffer.
//!
//! Supports legacy, EIP-2930 and EIP-1559 transactions with an empty access
//! list (`EvmTx`, which needs `alloc`, also carries access lists, and EIP-4844
//! and EIP-7702 transactions). The EIP-7702 authorizations that such a
//! transaction carries are signed and their authority recovered here, without
//! a heap: see [`EvmAuthorization`].
//! [`RawEvmTx::sign`] requires a chain id, so that the signature is bound to
//! one network; a legacy transaction without EIP-155 replay protection is
//! signed with the explicit [`RawEvmTx::sign_unprotected`], and one that
//! exists already is encoded, hashed and its sender recovered as before.

pub use crate::Error;

use purecrypto::hash::{Digest, Keccak256};

use crate::crypto::secp256k1::{SecpPrivateKey, recover_public_key};
use crate::hash::ether_hash;
use crate::sink::{Counter, HashSink, Sink, SliceSink};
use crate::u256::U256;

/// EVM transaction type.
///
/// Non-exhaustive: Ethereum continues to define new EIP-2718 transaction types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvmTxType {
    /// Legacy (pre-EIP-2718).
    Legacy,
    /// EIP-2930 access-list transaction.
    Eip2930,
    /// EIP-1559 dynamic-fee transaction.
    Eip1559,
    /// EIP-4844 blob transaction.
    Eip4844,
    /// EIP-7702 set-code transaction.
    Eip7702,
}

impl EvmTxType {
    pub(crate) fn type_value(self) -> u8 {
        match self {
            EvmTxType::Legacy => 0,
            EvmTxType::Eip2930 => 1,
            EvmTxType::Eip1559 => 2,
            EvmTxType::Eip4844 => 3,
            EvmTxType::Eip7702 => 4,
        }
    }
}

/// A transaction signature as carried in the encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvmSignature {
    /// `v`: the y-parity for typed transactions, `27 + recid` for pre-EIP-155
    /// legacy, or `chain_id * 2 + 35 + recid` for EIP-155 legacy.
    pub v: u64,
    /// `r`, big-endian.
    pub r: [u8; 32],
    /// `s`, big-endian.
    pub s: [u8; 32],
}

/// An EVM transaction with fixed-size fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawEvmTx<'a> {
    /// Transaction type.
    pub tx_type: EvmTxType,
    /// Chain id. 0 means none, which only a pre-EIP-155 legacy transaction
    /// has: [`sign`](RawEvmTx::sign) refuses it (see
    /// [`sign_unprotected`](RawEvmTx::sign_unprotected)).
    pub chain_id: u64,
    /// Account nonce.
    pub nonce: u64,
    /// Max priority fee per gas (EIP-1559 only).
    pub max_priority_fee_per_gas: u128,
    /// Max fee per gas (EIP-1559), or the gas price (legacy/EIP-2930).
    pub max_fee_per_gas: u128,
    /// Gas limit.
    pub gas: u64,
    /// Destination, or `None` for contract creation.
    pub to: Option<[u8; 20]>,
    /// Value in wei, as a big-endian uint256.
    pub value: [u8; 32],
    /// Calldata.
    pub data: &'a [u8],
}

// --- RLP ---

fn trim(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[start..]
}

/// The RLP header for a string (`base` 0x80) or list (`base` 0xc0) of `len`
/// bytes, as a buffer and its used length.
fn rlp_header(base: u8, len: usize) -> ([u8; 9], usize) {
    let mut h = [0u8; 9];
    if len <= 55 {
        h[0] = base + len as u8;
        (h, 1)
    } else {
        let be = (len as u64).to_be_bytes();
        let len_bytes = trim(&be);
        h[0] = base + 55 + len_bytes.len() as u8;
        h[1..=len_bytes.len()].copy_from_slice(len_bytes);
        (h, 1 + len_bytes.len())
    }
}

fn rlp_bytes<S: Sink>(s: &mut S, b: &[u8]) {
    if b.len() == 1 && b[0] <= 0x7f {
        s.put(b);
    } else {
        let (h, n) = rlp_header(0x80, b.len());
        s.put(&h[..n]);
        s.put(b);
    }
}

fn rlp_uint<S: Sink>(s: &mut S, be: &[u8]) {
    rlp_bytes(s, trim(be));
}

impl RawEvmTx<'_> {
    /// Writes the RLP list items; `sig` adds v, r, s, and `eip155_suffix` adds
    /// the legacy `[chain_id, 0, 0]` signing suffix.
    fn write_fields<S: Sink>(&self, s: &mut S, sig: Option<&EvmSignature>, eip155_suffix: bool) {
        let to: &[u8] = match &self.to {
            Some(a) => a,
            None => &[],
        };
        match self.tx_type {
            EvmTxType::Legacy => {
                rlp_uint(s, &self.nonce.to_be_bytes());
                rlp_uint(s, &self.max_fee_per_gas.to_be_bytes());
                rlp_uint(s, &self.gas.to_be_bytes());
                rlp_bytes(s, to);
                rlp_uint(s, &self.value);
                rlp_bytes(s, self.data);
                if eip155_suffix {
                    rlp_uint(s, &self.chain_id.to_be_bytes());
                    rlp_uint(s, &[]);
                    rlp_uint(s, &[]);
                }
            }
            EvmTxType::Eip2930 | EvmTxType::Eip1559 => {
                rlp_uint(s, &self.chain_id.to_be_bytes());
                rlp_uint(s, &self.nonce.to_be_bytes());
                if self.tx_type == EvmTxType::Eip1559 {
                    rlp_uint(s, &self.max_priority_fee_per_gas.to_be_bytes());
                }
                rlp_uint(s, &self.max_fee_per_gas.to_be_bytes());
                rlp_uint(s, &self.gas.to_be_bytes());
                rlp_bytes(s, to);
                rlp_uint(s, &self.value);
                rlp_bytes(s, self.data);
                s.put(&[0xc0]); // empty access list
            }
            EvmTxType::Eip4844 | EvmTxType::Eip7702 => unreachable!("rejected by encode"),
        }
        if let Some(sig) = sig {
            rlp_uint(s, &sig.v.to_be_bytes());
            rlp_uint(s, &sig.r);
            rlp_uint(s, &sig.s);
        }
    }

    /// Writes the full encoding: optional type byte, then the RLP list.
    fn encode<S: Sink>(&self, s: &mut S, sig: Option<&EvmSignature>) -> Result<(), Error> {
        if matches!(self.tx_type, EvmTxType::Eip4844 | EvmTxType::Eip7702) {
            return Err(Error::UnsupportedTxType);
        }
        let eip155_suffix =
            sig.is_none() && self.tx_type == EvmTxType::Legacy && self.chain_id != 0;
        let mut body = Counter::default();
        self.write_fields(&mut body, sig, eip155_suffix);
        if self.tx_type != EvmTxType::Legacy {
            s.put(&[self.tx_type.type_value()]);
        }
        let (h, n) = rlp_header(0xc0, body.0);
        s.put(&h[..n]);
        self.write_fields(s, sig, eip155_suffix);
        Ok(())
    }

    /// The keccak-256 digest that is signed.
    pub fn signing_hash(&self) -> Result<[u8; 32], Error> {
        let mut h = HashSink(Keccak256::new());
        self.encode(&mut h, None)?;
        Ok(h.0.finalize())
    }

    /// Signs the transaction, returning the signature with `v` in the form the
    /// transaction type requires.
    ///
    /// The transaction must name its network: a `chain_id` of 0 fails with
    /// [`Error::MissingChainId`], for every transaction type. A legacy
    /// transaction is signed with EIP-155 replay protection
    /// (`v = chain_id * 2 + 35 + recid`); EIP-2930 and EIP-1559 transactions
    /// carry the chain id in the signed fields, and no network has chain
    /// id 0.
    ///
    /// Fails with [`Error::Overflow`] for a legacy transaction whose chain id
    /// is so large that the EIP-155 `v` does not fit a `u64`.
    ///
    /// # Migration
    ///
    /// Up to 0.2.8 a legacy transaction with chain id 0 was silently signed
    /// without replay protection (`v` = 27/28), and a typed one with chain id
    /// 0 was signed as is. Set the chain id, or, for the rare legacy
    /// transaction that must be valid on every chain, call
    /// [`sign_unprotected`](Self::sign_unprotected).
    pub fn sign(&self, key: &SecpPrivateKey) -> Result<EvmSignature, Error> {
        if self.chain_id == 0 {
            return Err(Error::MissingChainId);
        }
        // the base of v, before the recovery id (0 or 1) is added
        let base = match self.tx_type {
            EvmTxType::Legacy => {
                self.chain_id
                    .checked_mul(2)
                    .and_then(|v| v.checked_add(36))
                    .ok_or(Error::Overflow)?
                    - 1
            }
            _ => 0,
        };
        self.sign_with_base(key, base)
    }

    /// Signs a legacy transaction **without replay protection**, the way
    /// transactions were signed before EIP-155 (`v` = 27/28).
    ///
    /// Such a signature does not commit to a network: anyone can rebroadcast
    /// the signed transaction on every other chain that accepts unprotected
    /// transactions and where the sender has funds and the same nonce. Use
    /// it only when that is the intent (for example a deployment meant to
    /// land at the same address on every chain); otherwise set the chain id
    /// and call [`sign`](Self::sign).
    ///
    /// The transaction must be a legacy one ([`Error::UnsupportedTxType`]
    /// otherwise) with a `chain_id` of 0 ([`Error::InvalidData`] otherwise:
    /// a transaction that names a chain is not signed without it).
    pub fn sign_unprotected(&self, key: &SecpPrivateKey) -> Result<EvmSignature, Error> {
        if self.tx_type != EvmTxType::Legacy {
            return Err(Error::UnsupportedTxType);
        }
        if self.chain_id != 0 {
            return Err(Error::InvalidData);
        }
        self.sign_with_base(key, 27)
    }

    fn sign_with_base(&self, key: &SecpPrivateKey, base: u64) -> Result<EvmSignature, Error> {
        let (r, s, recid) = key.sign_recoverable(&self.signing_hash()?);
        let v = base + recid as u64;
        Ok(EvmSignature { v, r, s })
    }

    /// Recovers the 20-byte sender address from a signature.
    pub fn recover_sender(&self, sig: &EvmSignature) -> Result<[u8; 20], Error> {
        let recid = match (self.tx_type, sig.v) {
            (EvmTxType::Legacy, v) if v >= 35 => {
                if (v - 35) / 2 != self.chain_id {
                    return Err(Error::InvalidV);
                }
                (v - 35) % 2
            }
            (EvmTxType::Legacy, 27 | 28) if self.chain_id == 0 => sig.v - 27,
            (EvmTxType::Legacy, _) => return Err(Error::InvalidV),
            (_, v @ (0 | 1)) => v,
            _ => return Err(Error::InvalidV),
        };
        let pubkey = recover_public_key(&sig.r, &sig.s, recid as u8, &self.signing_hash()?)
            .map_err(|_| Error::Recovery)?;
        Ok(ether_hash(&pubkey.serialize_uncompressed()))
    }

    /// The length of the signed encoding.
    pub fn signed_len(&self, sig: &EvmSignature) -> Result<usize, Error> {
        let mut c = Counter::default();
        self.encode(&mut c, Some(sig))?;
        Ok(c.0)
    }

    /// Writes the signed encoding into `out`, returning the number of bytes
    /// written.
    pub fn encode_signed_to_slice(
        &self,
        sig: &EvmSignature,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut s = SliceSink::new(out);
        self.encode(&mut s, Some(sig))?;
        s.finish().ok_or(Error::BufferTooSmall)
    }

    /// The transaction hash: keccak-256 of the signed encoding.
    pub fn tx_hash(&self, sig: &EvmSignature) -> Result<[u8; 32], Error> {
        let mut h = HashSink(Keccak256::new());
        self.encode(&mut h, Some(sig))?;
        Ok(h.0.finalize())
    }
}

/// The magic byte that starts the message an EIP-7702 authorization signs.
const AUTHORIZATION_MAGIC: u8 = 0x05;

/// An EIP-7702 authorization: the account that signs it (its authority)
/// delegates its code to `address`, the code of a contract.
///
/// It is signed by the authority's key, which need not be the key of the
/// transaction that carries it: one account can sponsor the delegation of
/// another. An authorization with `chain_id` 0 is valid on every chain;
/// [`sign`](Self::sign) refuses it, and
/// [`sign_any_chain`](Self::sign_any_chain) makes it on purpose. Delegating
/// to the zero address clears the delegation.
///
/// ```
/// use outscript::crypto::secp256k1::SecpPrivateKey;
/// use outscript::evmraw::EvmAuthorization;
///
/// let key = SecpPrivateKey::from_bytes(&[7; 32]).unwrap();
/// // the delegate's code, on mainnet, at the authority's next nonce
/// let mut auth = EvmAuthorization::new(1u64, [0x69; 20], 0);
/// auth.sign(&key).unwrap();
/// let authority = auth.recover_authority().unwrap();
/// assert_eq!(authority, outscript::hash::ether_hash(
///     &key.public_key().serialize_uncompressed()));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EvmAuthorization {
    /// The chain the authorization is for, or 0 for every chain.
    pub chain_id: U256,
    /// The address whose code the authority delegates to.
    pub address: [u8; 20],
    /// The authority's nonce when the authorization is processed.
    pub nonce: u64,
    /// The signature's y-parity: 0 or 1.
    pub y_parity: u8,
    /// The signature's `r`, big-endian.
    pub r: [u8; 32],
    /// The signature's `s`, big-endian.
    pub s: [u8; 32],
}

impl EvmAuthorization {
    /// An unsigned authorization, its signature zero.
    pub fn new(chain_id: impl Into<U256>, address: [u8; 20], nonce: u64) -> EvmAuthorization {
        EvmAuthorization {
            chain_id: chain_id.into(),
            address,
            nonce,
            y_parity: 0,
            r: [0; 32],
            s: [0; 32],
        }
    }

    /// Writes `[chain_id, address, nonce]`, then the signature when `signed`.
    fn write_fields<S: Sink>(&self, s: &mut S, signed: bool) {
        rlp_uint(s, &self.chain_id.to_be_bytes());
        rlp_bytes(s, &self.address);
        rlp_uint(s, &self.nonce.to_be_bytes());
        if signed {
            rlp_uint(s, &[self.y_parity]);
            rlp_uint(s, &self.r);
            rlp_uint(s, &self.s);
        }
    }

    fn write_list<S: Sink>(&self, s: &mut S, signed: bool) {
        let mut body = Counter::default();
        self.write_fields(&mut body, signed);
        let (h, n) = rlp_header(0xc0, body.0);
        s.put(&h[..n]);
        self.write_fields(s, signed);
    }

    /// The digest the authority signs:
    /// `keccak256(0x05 || rlp([chain_id, address, nonce]))`.
    pub fn signing_hash(&self) -> [u8; 32] {
        let mut h = HashSink(Keccak256::new());
        h.put(&[AUTHORIZATION_MAGIC]);
        self.write_list(&mut h, false);
        h.0.finalize()
    }

    /// Signs the authorization with the authority's key, for the one chain
    /// it names: a `chain_id` of 0 fails with [`Error::MissingChainId`].
    pub fn sign(&mut self, key: &SecpPrivateKey) -> Result<(), Error> {
        if self.chain_id.is_zero() {
            return Err(Error::MissingChainId);
        }
        self.sign_as_is(key);
        Ok(())
    }

    /// Signs an authorization **valid on every chain**: `chain_id` must be 0
    /// ([`Error::InvalidData`] otherwise).
    ///
    /// Anyone can then submit it on every EVM chain that implements
    /// EIP-7702, where it delegates the authority's account to `address` as
    /// soon as the account's nonce there is `nonce`. Use it only when that
    /// is the intent; otherwise set the chain id and call
    /// [`sign`](Self::sign).
    pub fn sign_any_chain(&mut self, key: &SecpPrivateKey) -> Result<(), Error> {
        if !self.chain_id.is_zero() {
            return Err(Error::InvalidData);
        }
        self.sign_as_is(key);
        Ok(())
    }

    fn sign_as_is(&mut self, key: &SecpPrivateKey) {
        let (r, s, recid) = key.sign_recoverable(&self.signing_hash());
        self.y_parity = recid;
        self.r = r;
        self.s = s;
    }

    /// Recovers the authority: the address of the account that signed.
    ///
    /// The signature must be one that EIP-7702 accepts: a y-parity of 0 or 1
    /// ([`Error::InvalidV`] otherwise), and `s` in the lower half of the
    /// curve order ([`Error::InvalidSignature`] otherwise).
    pub fn recover_authority(&self) -> Result<[u8; 20], Error> {
        if self.y_parity > 1 {
            return Err(Error::InvalidV);
        }
        if crate::crypto::secp256k1::is_over_half_order(&self.s) {
            return Err(Error::InvalidSignature);
        }
        let pubkey = recover_public_key(&self.r, &self.s, self.y_parity, &self.signing_hash())
            .map_err(|_| Error::Recovery)?;
        Ok(ether_hash(&pubkey.serialize_uncompressed()))
    }

    /// The length of the signed authorization's RLP encoding, the list
    /// `[chain_id, address, nonce, y_parity, r, s]`.
    pub fn encoded_len(&self) -> usize {
        let mut c = Counter::default();
        self.write_list(&mut c, true);
        c.0
    }

    /// Writes the signed authorization's RLP encoding into `out`, returning
    /// the number of bytes written.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut s = SliceSink::new(out);
        self.write_list(&mut s, true);
        s.finish().ok_or(Error::BufferTooSmall)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h<const N: usize>(s: &str) -> [u8; N] {
        let mut a = [0u8; N];
        hex::decode_to_slice(s, &mut a).unwrap();
        a
    }

    fn u256(v: u128) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[16..].copy_from_slice(&v.to_be_bytes());
        w
    }

    /// Mainnet legacy EIP-155 transaction (also used by `evmtx`'s tests).
    #[test]
    fn legacy_known_vector() {
        let tx = RawEvmTx {
            tx_type: EvmTxType::Legacy,
            chain_id: 1,
            nonce: 0x1e,
            max_priority_fee_per_gas: 0,
            max_fee_per_gas: 0x07ea8ed400,
            gas: 0x5208,
            to: Some(h("43badf0e63ac147ace611dc1113afe0ea3f86917")),
            value: u256(0xd529ae9e860000),
            data: &[],
        };
        let sig = EvmSignature {
            v: 0x26,
            r: h("cacce90eb140f837a139e5d8acbe73527663aea163d4e4c6e8218681d1d37b0f"),
            s: h("7fdb860517234804b71bbc518ecb4dc4bb96c1944ab28d502fc429baac939b3c"),
        };
        let want: [u8; 109] = h(
            "f86b1e8507ea8ed4008252089443badf0e63ac147ace611dc1113afe0ea3f8691787d529ae9e8600008026a0cacce90eb140f837a139e5d8acbe73527663aea163d4e4c6e8218681d1d37b0fa07fdb860517234804b71bbc518ecb4dc4bb96c1944ab28d502fc429baac939b3c",
        );
        let mut out = [0u8; 109];
        assert_eq!(tx.signed_len(&sig), Ok(109));
        assert_eq!(tx.encode_signed_to_slice(&sig, &mut out), Ok(109));
        assert_eq!(out, want);
        assert_eq!(
            tx.tx_hash(&sig),
            Ok(h(
                "bac4cb10f95b37dab2c8a78e880d39661cc53f87386ded2fb721ac2304113ea3"
            ))
        );
        assert_eq!(
            tx.recover_sender(&sig),
            Ok(h("ebe790e554f30924801b48197dcb6f71de2760bc"))
        );
        assert_eq!(
            tx.encode_signed_to_slice(&sig, &mut out[..108]),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn sign_recover_roundtrip_all_types() {
        let key = SecpPrivateKey::from_bytes(&h(
            "eb696a065ef48a2192da5b28b694f87544b30fae8327c4510137a922f32c6dcf",
        ))
        .unwrap();
        let want = h("2aeb8add8337360e088b7d9ce4e857b9be60f3a7");
        let data = [0xabu8; 100]; // long enough for a two-byte RLP header
        for (tx_type, chain_id) in [
            (EvmTxType::Legacy, 0),
            (EvmTxType::Legacy, 137),
            (EvmTxType::Eip2930, 1),
            (EvmTxType::Eip1559, 1),
        ] {
            let tx = RawEvmTx {
                tx_type,
                chain_id,
                nonce: 42,
                max_priority_fee_per_gas: 2_000_000_000,
                max_fee_per_gas: 30_000_000_000,
                gas: 60_000,
                to: None,
                value: u256(10u128.pow(18)),
                data: &data,
            };
            let sig = if chain_id == 0 {
                tx.sign_unprotected(&key).unwrap()
            } else {
                tx.sign(&key).unwrap()
            };
            assert_eq!(tx.recover_sender(&sig), Ok(want), "{tx_type:?}/{chain_id}");
            let wrong_chain = RawEvmTx {
                chain_id: chain_id + 1,
                ..tx
            };
            assert_ne!(wrong_chain.recover_sender(&sig), Ok(want));
        }
        let blob = RawEvmTx {
            tx_type: EvmTxType::Eip4844,
            chain_id: 1,
            nonce: 0,
            max_priority_fee_per_gas: 0,
            max_fee_per_gas: 0,
            gas: 0,
            to: None,
            value: [0; 32],
            data: &[],
        };
        assert_eq!(blob.signing_hash(), Err(Error::UnsupportedTxType));
    }

    /// Signing without a chain id is refused: an unprotected legacy signature
    /// takes the explicit method, and typed transactions always need one.
    #[test]
    fn sign_requires_chain_id() {
        let key = SecpPrivateKey::from_bytes(&h(
            "eb696a065ef48a2192da5b28b694f87544b30fae8327c4510137a922f32c6dcf",
        ))
        .unwrap();
        let sender = h("2aeb8add8337360e088b7d9ce4e857b9be60f3a7");
        let tx = |tx_type, chain_id| RawEvmTx {
            tx_type,
            chain_id,
            nonce: 3,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 2,
            gas: 21000,
            to: Some([0x11; 20]),
            value: u256(5),
            data: &[],
        };
        for tx_type in [EvmTxType::Legacy, EvmTxType::Eip2930, EvmTxType::Eip1559] {
            assert_eq!(tx(tx_type, 0).sign(&key), Err(Error::MissingChainId));
            let sig = tx(tx_type, 1).sign(&key).unwrap();
            assert_eq!(tx(tx_type, 1).recover_sender(&sig), Ok(sender));
            if tx_type == EvmTxType::Legacy {
                assert!(sig.v == 37 || sig.v == 38, "{}", sig.v);
            } else {
                assert!(sig.v <= 1);
                assert_eq!(
                    tx(tx_type, 0).sign_unprotected(&key),
                    Err(Error::UnsupportedTxType)
                );
            }
        }
        // the explicit opt-in gives the pre-EIP-155 form, for chain id 0 only
        let legacy = tx(EvmTxType::Legacy, 0);
        let sig = legacy.sign_unprotected(&key).unwrap();
        assert!(sig.v == 27 || sig.v == 28, "{}", sig.v);
        assert_eq!(legacy.recover_sender(&sig), Ok(sender));
        assert_eq!(
            tx(EvmTxType::Legacy, 1).sign_unprotected(&key),
            Err(Error::InvalidData)
        );
        // an existing unprotected transaction still encodes and hashes
        let mut out = [0u8; 128];
        let n = legacy.encode_signed_to_slice(&sig, &mut out).unwrap();
        assert_eq!(legacy.signed_len(&sig), Ok(n));
        legacy.tx_hash(&sig).unwrap();
    }

    /// A legacy `v` that does not fit a `u64` is an error, not a wrapped
    /// value naming another chain.
    #[test]
    fn sign_rejects_chain_id_overflowing_v() {
        let key = SecpPrivateKey::from_bytes(&h(
            "eb696a065ef48a2192da5b28b694f87544b30fae8327c4510137a922f32c6dcf",
        ))
        .unwrap();
        let tx = |tx_type, chain_id| RawEvmTx {
            tx_type,
            chain_id,
            nonce: 0,
            max_priority_fee_per_gas: 0,
            max_fee_per_gas: 1,
            gas: 21000,
            to: None,
            value: [0; 32],
            data: &[],
        };
        let max_ok = (u64::MAX - 36) / 2;
        for chain_id in [u64::MAX, u64::MAX / 2, max_ok + 1] {
            assert_eq!(
                tx(EvmTxType::Legacy, chain_id).sign(&key),
                Err(Error::Overflow)
            );
            // typed transactions carry the chain id itself
            let typed = tx(EvmTxType::Eip1559, chain_id);
            let sig = typed.sign(&key).unwrap();
            assert!(sig.v <= 1);
        }
        let legacy = tx(EvmTxType::Legacy, max_ok);
        let sig = legacy.sign(&key).unwrap();
        assert_eq!((sig.v - 35) / 2, max_ok);
        assert_eq!(
            legacy.recover_sender(&sig),
            Ok(h("2aeb8add8337360e088b7d9ce4e857b9be60f3a7"))
        );
    }
}
