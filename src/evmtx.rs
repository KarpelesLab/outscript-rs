//! EVM transactions: legacy, EIP-2930, EIP-1559, EIP-4844 and EIP-7702.
//! Build, sign, serialize, parse and recover sender. Port of `evmtx.go`.
//!
//! An EIP-4844 transaction has two forms. The canonical one, signed, hashed
//! and included in blocks, names its blobs by their versioned hashes:
//! [`EvmTx::to_bytes`], [`EvmTx::parse_transaction`] and [`EvmTx::hash`]
//! use it. The network form that `eth_sendRawTransaction` takes also
//! carries the blobs, their KZG commitments and proofs, in an
//! [`EvmBlobSidecar`] (the EIP-4844 wrapper, or the EIP-7594 one with cell
//! proofs from Osaka on): [`EvmTx::to_network_bytes`] and
//! [`EvmTx::parse_network_transaction`] use it. The optional `kzg` feature
//! includes the trusted setup for computing commitments and proofs.

pub use crate::Error;

use crate::prelude::*;

use crate::u256::U256;

use crate::address::eip55;
use crate::crypto::secp256k1::{SecpPrivateKey, recover_public_key};
use crate::evmabi::{AbiValue, evm_call};
pub use crate::evmraw::{EvmAuthorization, EvmTxType};
use crate::hash::keccak256_once;
use crate::rlp::{self, RlpItem};

#[cfg(feature = "serde")]
mod json;
mod sidecar;

pub use sidecar::{BLOB_SIZE, CELL_PROOFS_PER_BLOB, EvmBlobSidecar};

/// An EVM transaction.
///
/// The struct is `#[non_exhaustive]`, so new fields can be added without
/// breaking callers: outside this crate, build one with [`EvmTx::eip1559`],
/// [`EvmTx::erc20_transfer`], [`EvmTx::legacy`], [`EvmTx::eip2930`],
/// [`EvmTx::eip4844`] or [`EvmTx::eip7702`] (plus the `with_*` methods), or start from [`EvmTx::default`] and set the
/// fields you need, the chain id among them: [`EvmTx::sign`] refuses a
/// transaction without one.
///
/// With `serde`, JSON accepts calldata as `input` or `data`. When both are
/// present their bytes must agree. A null `to` means contract creation on
/// transaction types that support it. Serialization writes `input` and
/// represents contract creation as `"to":"0x"`.
///
/// ```
/// use outscript::EvmTx;
///
/// // 1 ether to an address, on mainnet
/// let tx = EvmTx::eip1559(
///     1,                                            // chain id
///     7,                                            // nonce
///     "0x2AeB8ADD8337360E088B7D9ce4e857b9BE60f3a7", // to
///     1_000_000_000_000_000_000u64,                 // value, in wei
///     21_000,                                       // gas limit
///     20_000_000_000u64,                            // max fee per gas
///     1_000_000_000u64,                             // max priority fee per gas
/// );
/// assert_eq!(tx.sign_bytes().unwrap()[0], 0x02);
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EvmTx {
    /// Account nonce.
    pub nonce: u64,
    /// Max priority fee per gas (EIP-1559).
    pub gas_tip_cap: U256,
    /// Max fee per gas / gas price (legacy/2930).
    pub gas_fee_cap: U256,
    /// Gas limit.
    pub gas: u64,
    /// Destination address, "0x..." (empty "0x" for contract creation).
    pub to: String,
    /// Value in wei.
    pub value: U256,
    /// Calldata.
    pub data: Vec<u8>,
    /// Chain id (encoded in v for legacy EIP-155). 0 means none: only a
    /// parsed pre-EIP-155 transaction, or one for
    /// [`sign_unprotected`](EvmTx::sign_unprotected), has it.
    pub chain_id: u64,
    /// Transaction type.
    pub tx_type: EvmTxType,
    /// Whether the transaction has been signed.
    pub signed: bool,
    /// Signature y-parity / v.
    pub y: U256,
    /// Signature r.
    pub r: U256,
    /// Signature s.
    pub s: U256,
    /// The access list of a typed transaction, as its RLP entries: each a
    /// list of a 20-byte address and a list of 32-byte storage keys. Empty
    /// for none; must be empty for a legacy transaction.
    pub access_list: Vec<RlpItem>,
    /// Max fee per blob gas (EIP-4844 only).
    pub max_fee_per_blob_gas: U256,
    /// The versioned hashes of the blobs (EIP-4844 only, which needs at
    /// least one; each is a version byte, `0x01` for KZG, and the end of
    /// the SHA-256 of the blob's commitment).
    pub blob_versioned_hashes: Vec<[u8; 32]>,
    /// The signed authorizations (EIP-7702 only, which needs at least one).
    pub authorization_list: Vec<EvmAuthorization>,
    /// The blobs, with their KZG commitments and proofs, that the network
    /// form of a blob transaction carries (EIP-4844 only). Not part of the
    /// canonical form: [`to_bytes`](Self::to_bytes) and
    /// [`hash`](Self::hash) leave it out, [`to_network_bytes`](Self::to_network_bytes)
    /// needs it.
    pub blob_sidecar: Option<EvmBlobSidecar>,
}

impl Default for EvmTx {
    fn default() -> Self {
        EvmTx {
            nonce: 0,
            gas_tip_cap: U256::ZERO,
            gas_fee_cap: U256::ZERO,
            gas: 0,
            to: String::new(),
            value: U256::ZERO,
            data: Vec::new(),
            chain_id: 0,
            tx_type: EvmTxType::Legacy,
            signed: false,
            y: U256::ZERO,
            r: U256::ZERO,
            s: U256::ZERO,
            access_list: Vec::new(),
            max_fee_per_blob_gas: U256::ZERO,
            blob_versioned_hashes: Vec::new(),
            authorization_list: Vec::new(),
            blob_sidecar: None,
        }
    }
}

impl EvmTx {
    /// An unsigned EIP-1559 (type 2) transaction: `value` wei to `to` (a
    /// `0x` address, or `"0x"` to create a contract), paying at most
    /// `max_fee_per_gas` per gas of which at most `max_priority_fee_per_gas`
    /// goes to the block producer. Add calldata with [`EvmTx::with_data`] or
    /// [`EvmTx::call`].
    pub fn eip1559(
        chain_id: u64,
        nonce: u64,
        to: &str,
        value: impl Into<U256>,
        gas: u64,
        max_fee_per_gas: impl Into<U256>,
        max_priority_fee_per_gas: impl Into<U256>,
    ) -> EvmTx {
        EvmTx {
            tx_type: EvmTxType::Eip1559,
            chain_id,
            nonce,
            to: to.into(),
            value: value.into(),
            gas,
            gas_fee_cap: max_fee_per_gas.into(),
            gas_tip_cap: max_priority_fee_per_gas.into(),
            ..EvmTx::default()
        }
    }

    /// An unsigned legacy transaction with EIP-155 replay protection:
    /// `value` wei to `to` at `gas_price` per gas. The `chain_id` must be the
    /// network's: [`EvmTx::sign`] refuses 0. A transaction without replay
    /// protection (pre-EIP-155, valid on every chain) takes a `chain_id` of 0
    /// and the explicit [`EvmTx::sign_unprotected`].
    pub fn legacy(
        chain_id: u64,
        nonce: u64,
        to: &str,
        value: impl Into<U256>,
        gas: u64,
        gas_price: impl Into<U256>,
    ) -> EvmTx {
        EvmTx {
            tx_type: EvmTxType::Legacy,
            chain_id,
            nonce,
            to: to.into(),
            value: value.into(),
            gas,
            gas_fee_cap: gas_price.into(),
            ..EvmTx::default()
        }
    }

    /// An unsigned EIP-2930 (type 1) transaction: as [`EvmTx::legacy`], with
    /// an access list (see [`EvmTx::with_access_list`]).
    pub fn eip2930(
        chain_id: u64,
        nonce: u64,
        to: &str,
        value: impl Into<U256>,
        gas: u64,
        gas_price: impl Into<U256>,
    ) -> EvmTx {
        EvmTx {
            tx_type: EvmTxType::Eip2930,
            ..EvmTx::legacy(chain_id, nonce, to, value, gas, gas_price)
        }
    }

    /// An unsigned EIP-4844 (type 3) blob transaction: as [`EvmTx::eip1559`],
    /// paying at most `max_fee_per_blob_gas` per blob gas for the blobs
    /// named by their `blob_versioned_hashes`. A blob transaction cannot
    /// create a contract: `to` is an address.
    #[allow(clippy::too_many_arguments)]
    pub fn eip4844(
        chain_id: u64,
        nonce: u64,
        to: &str,
        value: impl Into<U256>,
        gas: u64,
        max_fee_per_gas: impl Into<U256>,
        max_priority_fee_per_gas: impl Into<U256>,
        max_fee_per_blob_gas: impl Into<U256>,
        blob_versioned_hashes: Vec<[u8; 32]>,
    ) -> EvmTx {
        EvmTx {
            tx_type: EvmTxType::Eip4844,
            max_fee_per_blob_gas: max_fee_per_blob_gas.into(),
            blob_versioned_hashes,
            ..EvmTx::eip1559(
                chain_id,
                nonce,
                to,
                value,
                gas,
                max_fee_per_gas,
                max_priority_fee_per_gas,
            )
        }
    }

    /// An unsigned EIP-7702 (type 4) set-code transaction: as
    /// [`EvmTx::eip1559`], carrying the signed `authorization_list` that
    /// delegates the code of each authority (see [`EvmAuthorization`]). A
    /// set-code transaction cannot create a contract: `to` is an address.
    ///
    /// ```
    /// use outscript::crypto::secp256k1::SecpPrivateKey;
    /// use outscript::{EvmAuthorization, EvmTx};
    ///
    /// let account = SecpPrivateKey::from_bytes(&[7; 32]).unwrap();
    /// let sponsor = SecpPrivateKey::from_bytes(&[8; 32]).unwrap();
    /// // the account delegates its code, and the sponsor pays for it
    /// let mut auth = EvmAuthorization::new(1u64, [0x69; 20], 0);
    /// auth.sign(&account).unwrap();
    /// let mut tx = EvmTx::eip7702(
    ///     1,                                            // chain id
    ///     12,                                           // sponsor's nonce
    ///     "0x2AeB8ADD8337360E088B7D9ce4e857b9BE60f3a7", // to
    ///     0u64,                                         // value, in wei
    ///     100_000,                                      // gas limit
    ///     20_000_000_000u64,                            // max fee per gas
    ///     1_000_000_000u64,                             // max priority fee per gas
    ///     vec![auth],
    /// );
    /// tx.sign(&sponsor).unwrap();
    /// assert_eq!(tx.to_bytes().unwrap()[0], 0x04);
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn eip7702(
        chain_id: u64,
        nonce: u64,
        to: &str,
        value: impl Into<U256>,
        gas: u64,
        max_fee_per_gas: impl Into<U256>,
        max_priority_fee_per_gas: impl Into<U256>,
        authorization_list: Vec<EvmAuthorization>,
    ) -> EvmTx {
        EvmTx {
            tx_type: EvmTxType::Eip7702,
            authorization_list,
            ..EvmTx::eip1559(
                chain_id,
                nonce,
                to,
                value,
                gas,
                max_fee_per_gas,
                max_priority_fee_per_gas,
            )
        }
    }

    /// An unsigned EIP-1559 transaction calling `transfer(to, amount)` on the
    /// ERC-20 contract `token`: it sends `amount` of the token's base units
    /// and no ether. The other arguments are those of [`EvmTx::eip1559`];
    /// a token transfer needs more gas than the 21000 of a plain one.
    ///
    /// `token` and `to` must be full 20-byte `0x` addresses
    /// ([`Error::InvalidAddress`] otherwise), and a mixed-case one must carry
    /// a valid EIP-55 checksum ([`Error::BadChecksum`]).
    ///
    /// ```
    /// use outscript::EvmTx;
    ///
    /// // 5 USDT (6 decimals) on mainnet
    /// let tx = EvmTx::erc20_transfer(
    ///     1,                                            // chain id
    ///     7,                                            // nonce
    ///     "0xdAC17F958D2ee523a2206206994597C13D831ec7", // token contract
    ///     "0x2AeB8ADD8337360E088B7D9ce4e857b9BE60f3a7", // recipient
    ///     5_000_000u64,                                 // amount, in base units
    ///     60_000,                                       // gas limit
    ///     20_000_000_000u64,                            // max fee per gas
    ///     1_000_000_000u64,                             // max priority fee per gas
    /// )
    /// .unwrap();
    /// assert_eq!(tx.data[..4], [0xa9, 0x05, 0x9c, 0xbb]);
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn erc20_transfer(
        chain_id: u64,
        nonce: u64,
        token: &str,
        to: &str,
        amount: impl Into<U256>,
        gas: u64,
        max_fee_per_gas: impl Into<U256>,
        max_priority_fee_per_gas: impl Into<U256>,
    ) -> Result<EvmTx, Error> {
        let address = |s: &str| -> Result<[u8; 20], Error> {
            let decoded = crate::address::decode_evm_address(s)?;
            <[u8; 20]>::try_from(&decoded.script[..]).map_err(|_| Error::InvalidAddress)
        };
        address(token)?;
        let word = amount.into().to_be_bytes();
        let data = crate::evmabi::erc20_transfer_calldata(&address(to)?, &word);
        Ok(EvmTx::eip1559(
            chain_id,
            nonce,
            token,
            0u8,
            gas,
            max_fee_per_gas,
            max_priority_fee_per_gas,
        )
        .with_data(data))
    }

    /// Sets the calldata.
    #[must_use]
    pub fn with_data(mut self, data: impl Into<Vec<u8>>) -> EvmTx {
        self.data = data.into();
        self
    }

    /// Attaches the blobs, commitments and proofs of a blob transaction,
    /// for its network form (see [`EvmTx::to_network_bytes`]).
    #[must_use]
    pub fn with_blob_sidecar(mut self, sidecar: EvmBlobSidecar) -> EvmTx {
        self.blob_sidecar = Some(sidecar);
        self
    }

    /// Sets the access list, as its RLP entries (see
    /// [`EvmTx::access_list`]). Its shape is checked when the transaction is
    /// encoded.
    #[must_use]
    pub fn with_access_list(mut self, access_list: Vec<RlpItem>) -> EvmTx {
        self.access_list = access_list;
        self
    }
}

/// The `to` field: empty for `"0x"` (contract creation), otherwise exactly 20
/// bytes from 40 hex digits. Anything else is an error: a truncated address
/// must never be padded into a different one.
fn to_item(to: &str) -> Result<RlpItem, Error> {
    let body = to.strip_prefix("0x").ok_or(Error::InvalidAddress)?;
    if body.is_empty() {
        return Ok(RlpItem::Bytes(Vec::new()));
    }
    let mut addr = [0u8; 20];
    crate::hexstr::decode_to_slice(body, &mut addr).ok_or(Error::InvalidAddress)?;
    Ok(RlpItem::Bytes(addr.to_vec()))
}

/// Checks that every access-list entry is `[address, [storage key, ...]]`
/// with a 20-byte address and 32-byte keys.
fn check_access_list(entries: &[RlpItem]) -> Result<(), Error> {
    for entry in entries {
        let Some([RlpItem::Bytes(address), RlpItem::List(keys)]) = entry.as_list() else {
            return Err(Error::InvalidData);
        };
        if address.len() != 20 {
            return Err(Error::InvalidData);
        }
        for key in keys {
            match key {
                RlpItem::Bytes(k) if k.len() == 32 => {}
                _ => return Err(Error::InvalidData),
            }
        }
    }
    Ok(())
}

// --- parsed fields ---

/// A byte-string field; a list is malformed.
fn field_bytes(item: &RlpItem) -> Result<&[u8], Error> {
    item.as_bytes().ok_or(Error::InvalidData)
}

/// An integer field: a byte string without a leading zero byte.
fn field_int(item: &RlpItem) -> Result<&[u8], Error> {
    let b = field_bytes(item)?;
    if b.first() == Some(&0) {
        return Err(Error::NonCanonical);
    }
    Ok(b)
}

fn field_u64(item: &RlpItem) -> Result<u64, Error> {
    rlp::decode_uint64_checked(field_int(item)?).map_err(Error::from)
}

/// An integer field of at most 256 bits.
fn field_u256(item: &RlpItem) -> Result<U256, Error> {
    U256::from_be_bytes(field_int(item)?)
}

/// The `to` field: empty (contract creation) or a 20-byte address.
fn field_to(item: &RlpItem) -> Result<String, Error> {
    let b = field_bytes(item)?;
    if !b.is_empty() && b.len() != 20 {
        return Err(Error::InvalidAddress);
    }
    Ok(format!("0x{}", crate::hexstr::encode(b)))
}

/// A signature's `r` or `s`: an integer of at most 32 bytes.
fn field_sig(item: &RlpItem) -> Result<U256, Error> {
    U256::from_be_bytes(field_int(item)?).map_err(|_| Error::InvalidSignature)
}

/// A signed authorization, `[chain_id, address, nonce, y_parity, r, s]`.
fn authorization_item(a: &EvmAuthorization) -> RlpItem {
    RlpItem::List(vec![
        RlpItem::u256(a.chain_id),
        RlpItem::Bytes(a.address.to_vec()),
        RlpItem::uint(a.nonce),
        RlpItem::uint(u64::from(a.y_parity)),
        RlpItem::u256(U256::from_be_bytes(&a.r).unwrap_or(U256::ZERO)),
        RlpItem::u256(U256::from_be_bytes(&a.s).unwrap_or(U256::ZERO)),
    ])
}

fn field_authorization(item: &RlpItem) -> Result<EvmAuthorization, Error> {
    let Some([chain_id, address, nonce, y_parity, r, s]) = item.as_list() else {
        return Err(Error::InvalidData);
    };
    let mut a = EvmAuthorization::new(
        field_u256(chain_id)?,
        field_bytes(address)?
            .try_into()
            .map_err(|_| Error::InvalidAddress)?,
        field_u64(nonce)?,
    );
    a.y_parity = match field_int(y_parity)? {
        [] => 0,
        &[v] => v,
        _ => return Err(Error::InvalidV),
    };
    a.r = field_sig(r)?.to_be_bytes();
    a.s = field_sig(s)?.to_be_bytes();
    Ok(a)
}

impl EvmTx {
    /// Returns the RLP fields for the transaction (excluding signature fields).
    pub fn rlp_fields(&self) -> Result<Vec<RlpItem>, Error> {
        self.check_type_fields()?;
        check_access_list(&self.access_list)?;
        Ok(match self.tx_type {
            EvmTxType::Legacy => vec![
                RlpItem::uint(self.nonce),
                RlpItem::u256(self.gas_fee_cap),
                RlpItem::uint(self.gas),
                to_item(&self.to)?,
                RlpItem::u256(self.value),
                RlpItem::Bytes(self.data.clone()),
            ],
            EvmTxType::Eip2930 => vec![
                RlpItem::uint(self.chain_id),
                RlpItem::uint(self.nonce),
                RlpItem::u256(self.gas_fee_cap),
                RlpItem::uint(self.gas),
                to_item(&self.to)?,
                RlpItem::u256(self.value),
                RlpItem::Bytes(self.data.clone()),
                RlpItem::List(self.access_list.clone()),
            ],
            EvmTxType::Eip1559 | EvmTxType::Eip4844 | EvmTxType::Eip7702 => {
                let to = to_item(&self.to)?;
                if self.tx_type != EvmTxType::Eip1559 && to.as_bytes() == Some(&[]) {
                    // neither creates a contract
                    return Err(Error::InvalidAddress);
                }
                let mut f = vec![
                    RlpItem::uint(self.chain_id),
                    RlpItem::uint(self.nonce),
                    RlpItem::u256(self.gas_tip_cap),
                    RlpItem::u256(self.gas_fee_cap),
                    RlpItem::uint(self.gas),
                    to,
                    RlpItem::u256(self.value),
                    RlpItem::Bytes(self.data.clone()),
                    RlpItem::List(self.access_list.clone()),
                ];
                match self.tx_type {
                    EvmTxType::Eip4844 => {
                        f.push(RlpItem::u256(self.max_fee_per_blob_gas));
                        f.push(RlpItem::List(
                            self.blob_versioned_hashes
                                .iter()
                                .map(|h| RlpItem::Bytes(h.to_vec()))
                                .collect(),
                        ));
                    }
                    EvmTxType::Eip7702 => f.push(RlpItem::List(
                        self.authorization_list
                            .iter()
                            .map(authorization_item)
                            .collect(),
                    )),
                    _ => {}
                }
                f
            }
        })
    }

    /// Checks the fields that only some transaction types have: they are
    /// empty on the others, and a blob or set-code transaction has at least
    /// one blob or authorization.
    fn check_type_fields(&self) -> Result<(), Error> {
        let blob = self.tx_type == EvmTxType::Eip4844;
        let set_code = self.tx_type == EvmTxType::Eip7702;
        if (self.tx_type == EvmTxType::Legacy && !self.access_list.is_empty())
            || (blob == self.blob_versioned_hashes.is_empty())
            || (!blob && !self.max_fee_per_blob_gas.is_zero())
            || (set_code == self.authorization_list.is_empty())
        {
            return Err(Error::InvalidData);
        }
        Ok(())
    }

    /// Returns the bytes signed to produce the signature.
    pub fn sign_bytes(&self) -> Result<Vec<u8>, Error> {
        match self.tx_type {
            EvmTxType::Legacy => {
                let mut f = self.rlp_fields()?;
                if self.chain_id != 0 {
                    f.push(RlpItem::uint(self.chain_id));
                    f.push(RlpItem::uint(0));
                    f.push(RlpItem::uint(0));
                }
                Ok(rlp::encode_list(&f))
            }
            _ => {
                let f = self.rlp_fields()?;
                let mut out = vec![self.tx_type.type_value()];
                out.extend_from_slice(&rlp::encode_list(&f));
                Ok(out)
            }
        }
    }

    /// The RLP fields of the signed transaction, signature included.
    fn signed_fields(&self) -> Result<Vec<RlpItem>, Error> {
        let mut f = self.rlp_fields()?;
        f.push(RlpItem::u256(self.y));
        f.push(RlpItem::u256(self.r));
        f.push(RlpItem::u256(self.s));
        Ok(f)
    }

    /// Serializes the transaction in its canonical form, the one that is
    /// signed, hashed and included in blocks. A blob transaction's
    /// [`blob_sidecar`](Self::blob_sidecar) is left out: see
    /// [`to_network_bytes`](Self::to_network_bytes).
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        if !self.signed {
            return self.sign_bytes();
        }
        let f = self.signed_fields()?;
        match self.tx_type {
            EvmTxType::Legacy => Ok(rlp::encode_list(&f)),
            _ => {
                let mut out = vec![self.tx_type.type_value()];
                out.extend_from_slice(&rlp::encode_list(&f));
                Ok(out)
            }
        }
    }

    /// Parses a signed transaction or an unsigned signing payload.
    ///
    /// A legacy transaction with six fields is unsigned and unprotected.
    /// With nine fields and zero `r` and `s`, it is an unsigned EIP-155
    /// payload. Its seventh field must be a nonzero chain ID fitting a `u64`.
    ///
    /// The encoding must be well formed, so that the parsed transaction
    /// serializes back to the same bytes: integer fields have no leading zero
    /// byte, `to` is empty or 20 bytes (always 20 for EIP-4844 and EIP-7702),
    /// `r` and `s` are at most 32 bytes, the access list of a typed
    /// transaction (kept in [`access_list`](Self::access_list)) is a list of
    /// `[address, [storage key, ...]]` entries, a blob transaction names at
    /// least one blob by a 32-byte hash, and a set-code transaction carries
    /// at least one authorization, each `[chain_id, address, nonce,
    /// y_parity, r, s]`.
    ///
    /// A blob transaction is read in its canonical form, without its blobs:
    /// its network form is read by
    /// [`parse_network_transaction`](Self::parse_network_transaction).
    ///
    /// The authorizations' signatures are not checked here: an invalid one
    /// is skipped when the transaction is processed, not refused; see
    /// [`EvmAuthorization::recover_authority`].
    pub fn parse_transaction(buf: &[u8]) -> Result<EvmTx, Error> {
        let (tx_type, payload) = match buf.first() {
            None => return Err(Error::UnexpectedEof),
            Some(&b) if b >= 0x80 => (EvmTxType::Legacy, buf),
            Some(1) => (EvmTxType::Eip2930, &buf[1..]),
            Some(2) => (EvmTxType::Eip1559, &buf[1..]),
            Some(3) => (EvmTxType::Eip4844, &buf[1..]),
            Some(4) => (EvmTxType::Eip7702, &buf[1..]),
            Some(_) => return Err(Error::UnsupportedTxType),
        };
        let dec = rlp::decode(payload).map_err(Error::from)?;
        let [RlpItem::List(list)] = dec.as_slice() else {
            return Err(Error::InvalidData);
        };
        Self::from_fields(tx_type, list)
    }

    /// The transaction of `tx_type` whose RLP list holds `list`, signed or
    /// not.
    fn from_fields(tx_type: EvmTxType, list: &[RlpItem]) -> Result<EvmTx, Error> {
        let unsigned_len = match tx_type {
            EvmTxType::Legacy => 6,
            EvmTxType::Eip2930 => 8,
            EvmTxType::Eip4844 => 11,
            EvmTxType::Eip7702 => 10,
            _ => 9,
        };
        let has_trailer = match list.len() {
            n if n == unsigned_len => false,
            n if n == unsigned_len + 3 => true,
            _ => return Err(Error::InvalidFieldCount),
        };
        let mut fields = list.iter();
        let mut next = || fields.next().ok_or(Error::InvalidFieldCount);
        let mut tx = EvmTx {
            tx_type,
            ..Default::default()
        };
        if tx_type != EvmTxType::Legacy {
            tx.chain_id = field_u64(next()?)?;
        }
        tx.nonce = field_u64(next()?)?;
        let dynamic_fee = !matches!(tx_type, EvmTxType::Legacy | EvmTxType::Eip2930);
        if dynamic_fee {
            tx.gas_tip_cap = field_u256(next()?)?;
        }
        tx.gas_fee_cap = field_u256(next()?)?;
        tx.gas = field_u64(next()?)?;
        tx.to = field_to(next()?)?;
        tx.value = field_u256(next()?)?;
        tx.data = field_bytes(next()?)?.to_vec();
        if tx_type != EvmTxType::Legacy {
            let access_list = next()?.as_list().ok_or(Error::InvalidData)?;
            check_access_list(access_list)?;
            tx.access_list = access_list.to_vec();
        }
        if tx_type == EvmTxType::Eip4844 {
            tx.max_fee_per_blob_gas = field_u256(next()?)?;
            let hashes = next()?.as_list().ok_or(Error::InvalidData)?;
            tx.blob_versioned_hashes = hashes
                .iter()
                .map(|h| field_bytes(h)?.try_into().map_err(|_| Error::InvalidData))
                .collect::<Result<_, _>>()?;
        }
        if tx_type == EvmTxType::Eip7702 {
            let list = next()?.as_list().ok_or(Error::InvalidData)?;
            tx.authorization_list = list
                .iter()
                .map(field_authorization)
                .collect::<Result<_, _>>()?;
        }
        if matches!(tx_type, EvmTxType::Eip4844 | EvmTxType::Eip7702) && tx.to == "0x" {
            return Err(Error::InvalidAddress);
        }
        tx.check_type_fields()?;
        if has_trailer {
            let v = next()?;
            tx.r = field_sig(next()?)?;
            tx.s = field_sig(next()?)?;
            // EIP-155 appends [chain_id, 0, 0] to the signing payload.
            // Treating chain_id as a signature v would change the network.
            if tx_type == EvmTxType::Legacy && tx.r.is_zero() && tx.s.is_zero() {
                tx.chain_id = field_u64(v)?;
                if tx.chain_id == 0 {
                    return Err(Error::MissingChainId);
                }
                return Ok(tx);
            }
            tx.signed = true;
            tx.y = U256::from_be_bytes(field_int(v)?).map_err(|_| Error::InvalidV)?;
            // Derive chain id from v (EIP-155) so SignBytes reconstructs
            // the same preimage during sender recovery.
            if tx_type == EvmTxType::Legacy
                && let Some(v) = tx.y.to_u64()
                && v >= 35
            {
                tx.chain_id = (v - 35) / 2;
            }
        }
        Ok(tx)
    }

    /// Parses from bytes (alias for `parse_transaction`).
    pub fn from_bytes(buf: &[u8]) -> Result<EvmTx, Error> {
        Self::parse_transaction(buf)
    }

    /// Returns `(r, s, recovery_id)` for the signed transaction, normalizing the
    /// legacy `v` and checking it against `chain_id`: an EIP-155 `v` must be
    /// for this chain id, and a pre-EIP-155 `v` (27/28) needs chain id 0.
    /// Otherwise the signed bytes would be those of another transaction.
    fn signature_parts(&self) -> Result<([u8; 32], [u8; 32], u8), Error> {
        if !self.signed {
            return Err(Error::NotSigned);
        }
        let r = self.r.to_be_bytes();
        let s = self.s.to_be_bytes();
        let mut v = self.y.to_u64().ok_or(Error::InvalidV)?;
        if self.tx_type == EvmTxType::Legacy {
            if v >= 35 {
                // EIP-155: v = chainId*2 + 35 + recid.
                if (v - 35) / 2 != self.chain_id {
                    return Err(Error::InvalidV);
                }
                v = (v - 35) % 2;
            } else {
                // Pre-EIP-155 legacy: v is the standard 27/28 (map to recovery
                // 0/1), or already a raw 0/1 recovery id. Anything else is invalid
                // and would otherwise be rejected below or panic in recovery.
                v = match v {
                    27 | 28 if self.chain_id == 0 => v - 27,
                    0 | 1 => v,
                    _ => return Err(Error::InvalidV),
                };
            }
        }
        if v > 3 {
            return Err(Error::InvalidV);
        }
        Ok((r, s, v as u8))
    }

    /// Recovers the sender's public key.
    pub fn sender_pubkey(&self) -> Result<crate::crypto::secp256k1::SecpPublicKey, Error> {
        let (r, s, recid) = self.signature_parts()?;
        let buf = self.sign_bytes()?;
        let digest = keccak256_once(&buf);
        recover_public_key(&r, &s, recid, &digest).map_err(|_| Error::Recovery)
    }

    /// Recovers the EIP-55 checksummed sender address.
    pub fn sender_address(&self) -> Result<String, Error> {
        let pubkey = self.sender_pubkey()?;
        let addr = crate::hash::ether_hash(&pubkey.serialize_uncompressed());
        Ok(eip55(&addr))
    }

    /// Signs the transaction with the given key.
    ///
    /// The transaction must name its network: a `chain_id` of 0 (the
    /// [`Default`], and what JSON without `chainId` gives) fails with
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
    pub fn sign(&mut self, key: &SecpPrivateKey) -> Result<(), Error> {
        if self.chain_id == 0 {
            return Err(Error::MissingChainId);
        }
        self.sign_as_is(key)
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
    pub fn sign_unprotected(&mut self, key: &SecpPrivateKey) -> Result<(), Error> {
        if self.tx_type != EvmTxType::Legacy {
            return Err(Error::UnsupportedTxType);
        }
        if self.chain_id != 0 {
            return Err(Error::InvalidData);
        }
        self.sign_as_is(key)
    }

    /// Signs whatever the fields say: a legacy transaction with chain id 0
    /// gets a pre-EIP-155 signature.
    fn sign_as_is(&mut self, key: &SecpPrivateKey) -> Result<(), Error> {
        let eip155_base = if self.tx_type == EvmTxType::Legacy && self.chain_id != 0 {
            let max_v = self
                .chain_id
                .checked_mul(2)
                .and_then(|v| v.checked_add(36))
                .ok_or(Error::Overflow)?;
            Some(max_v - 1)
        } else {
            None
        };
        let buf = self.sign_bytes()?;
        let digest = keccak256_once(&buf);
        let (r, s, recid) = key.sign_recoverable(&digest);
        self.signed = true;
        self.r = U256::from_be_bytes(&r)?;
        self.s = U256::from_be_bytes(&s)?;
        let v = recid as u64;
        self.y = U256::from(match (self.tx_type, eip155_base) {
            (EvmTxType::Legacy, Some(base)) => base + v,
            (EvmTxType::Legacy, None) => 27 + v,
            _ => v,
        });
        Ok(())
    }

    /// Returns the keccak-256 hash of the signed transaction's encoding.
    pub fn hash(&self) -> Result<[u8; 32], Error> {
        let data = self.to_bytes()?;
        Ok(keccak256_once(&data))
    }

    /// Sets the transaction's calldata to the ABI-encoded method call.
    pub fn call(&mut self, method: &str, params: &[AbiValue]) -> Result<(), Error> {
        self.data = evm_call(method, params)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructors() {
        let to = "0x2AeB8ADD8337360E088B7D9ce4e857b9BE60f3a7";
        let tx = EvmTx::eip1559(1, 7, to, 5u64, 21_000, 30u64, 2u64).with_data([1, 2]);
        let by_hand = EvmTx {
            tx_type: EvmTxType::Eip1559,
            chain_id: 1,
            nonce: 7,
            to: to.into(),
            value: U256::from(5u64),
            gas: 21_000,
            gas_fee_cap: U256::from(30u64),
            gas_tip_cap: U256::from(2u64),
            data: vec![1, 2],
            ..Default::default()
        };
        assert_eq!(tx.sign_bytes().unwrap(), by_hand.sign_bytes().unwrap());

        let legacy = EvmTx::legacy(5, 1, to, 9u64, 21_000, 3u64);
        assert_eq!(
            (legacy.tx_type, legacy.chain_id, &legacy.gas_fee_cap),
            (EvmTxType::Legacy, 5, &U256::from(3u64))
        );
        legacy.sign_bytes().unwrap();
        let t1 = EvmTx::eip2930(5, 1, to, 9u64, 21_000, 3u64).with_access_list(Vec::new());
        assert_eq!(t1.sign_bytes().unwrap()[0], 0x01);
    }

    fn key() -> SecpPrivateKey {
        let mut s = [0u8; 32];
        s.copy_from_slice(
            &hex::decode("eb696a065ef48a2192da5b28b694f87544b30fae8327c4510137a922f32c6dcf")
                .unwrap(),
        );
        SecpPrivateKey::from_bytes(&s).unwrap()
    }

    #[test]
    fn legacy_parse_sender_hash() {
        let bin = hex::decode("f86b1e8507ea8ed4008252089443badf0e63ac147ace611dc1113afe0ea3f8691787d529ae9e8600008026a0cacce90eb140f837a139e5d8acbe73527663aea163d4e4c6e8218681d1d37b0fa07fdb860517234804b71bbc518ecb4dc4bb96c1944ab28d502fc429baac939b3c").unwrap();
        let tx = EvmTx::parse_transaction(&bin).unwrap();
        assert_eq!(
            tx.sender_address().unwrap(),
            "0xebE790E554f30924801B48197DCb6f71de2760BC"
        );
        assert_eq!(
            hex::encode(tx.hash().unwrap()),
            "bac4cb10f95b37dab2c8a78e880d39661cc53f87386ded2fb721ac2304113ea3"
        );
    }

    #[test]
    fn unsigned_legacy_chain_id_survives_parsing_and_signing() {
        for chain_id in [0, 1, 27, 35, 37, 137, (u64::MAX - 36) / 2] {
            let mut original = EvmTx::legacy(chain_id, 7, TO, 1u64, 21_000, 2u64);
            let payload = original.to_bytes().unwrap();
            let mut parsed = EvmTx::from_bytes(&payload).unwrap();
            assert_eq!((parsed.signed, parsed.chain_id), (false, chain_id));
            assert_eq!(parsed.y, U256::ZERO);
            assert_eq!(parsed.sender_address(), Err(Error::NotSigned));
            assert_eq!(parsed.sign_bytes().unwrap(), payload);
            sign_any(&mut parsed);
            sign_any(&mut original);
            assert_eq!(parsed.to_bytes().unwrap(), original.to_bytes().unwrap());
            assert_eq!(parsed.sender_address().unwrap(), SENDER);
        }
        // A zero chain ID would re-encode as six fields and lose the trailer.
        for id in [bytes(&[]), bytes(&[1; 9]), bytes(&[0, 1])] {
            let mut fields = legacy_fields();
            fields.extend([id, bytes(&[]), bytes(&[])]);
            assert!(parse_list(&[], fields).is_err());
        }
    }

    #[test]
    fn eip1559_parse_sender_hash() {
        let bin = hex::decode("02f87101830bdfbb80850243e1963982798e94e866fecdb429c72c30868d3582192a878298698487d3c0ba13571e2080c080a08032999a5ae9477f5f52134c9dc1690d1e25d0bb78ef0f22b949afd0df73a9e4a07106563a788499eb370a48e7c86c08e357866fcc12867a8c530b5ca22175e784").unwrap();
        let tx = EvmTx::parse_transaction(&bin).unwrap();
        assert_eq!(
            tx.sender_address().unwrap(),
            "0x4838B106FCe9647Bdf1E7877BF73cE8B0BAD5f97"
        );
        assert_eq!(
            hex::encode(tx.hash().unwrap()),
            "c0c7f78587ebe1f3b377f9c572fe59f4007c88677a1bbd78349f7356304e06b4"
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_roundtrip() {
        let mut tx = EvmTx {
            chain_id: 1,
            nonce: 42,
            gas_fee_cap: U256::from(30_000_000_000u64),
            gas: 21000,
            to: "0x2aeb8add8337360e088b7d9ce4e857b9be60f3a7".into(),
            value: U256::from(10u64.pow(18)),
            ..Default::default()
        };
        tx.sign(&key()).unwrap();
        let j = serde_json::to_string(&tx).unwrap();
        assert!(j.contains("\"from\":\"0x2AeB8ADD8337360E088B7D9ce4e857b9BE60f3a7\""));
        let parsed: EvmTx = serde_json::from_str(&j).unwrap();
        assert_eq!(parsed.nonce, 42);
        assert_eq!(parsed.value, U256::from(10u64.pow(18)));
    }

    #[test]
    fn sign_and_recover_sender() {
        let mut tx = EvmTx {
            chain_id: 1,
            nonce: 42,
            gas_fee_cap: U256::from(30_000_000_000u64),
            gas: 21000,
            to: "0x2aeb8add8337360e088b7d9ce4e857b9be60f3a7".into(),
            value: U256::from(10u64.pow(18)),
            ..Default::default()
        };
        tx.sign(&key()).unwrap();
        assert_eq!(
            tx.sender_address().unwrap(),
            "0x2AeB8ADD8337360E088B7D9ce4e857b9BE60f3a7"
        );
    }

    #[test]
    fn pre_eip155_sign_and_recover() {
        // chain_id == 0 gives a pre-EIP-155 legacy signature (v = 27/28).
        // Recovery must not panic and must return the signer.
        let mut tx = EvmTx {
            chain_id: 0,
            nonce: 7,
            gas_fee_cap: U256::from(20_000_000_000u64),
            gas: 21000,
            to: "0x2aeb8add8337360e088b7d9ce4e857b9be60f3a7".into(),
            value: U256::from(1u64),
            ..Default::default()
        };
        // signing without a chain id is refused unless asked for by name
        assert_eq!(tx.sign(&key()), Err(Error::MissingChainId));
        assert!(!tx.signed);
        tx.sign_unprotected(&key()).unwrap();
        // v must be the legacy 27/28 form
        let v = tx.y.to_u64().unwrap();
        assert!(v == 27 || v == 28, "expected legacy v 27/28, got {v}");
        assert_eq!(
            tx.sender_address().unwrap(),
            "0x2AeB8ADD8337360E088B7D9ce4e857b9BE60f3a7"
        );
    }

    /// Signs, without replay protection when the chain id is 0.
    fn sign_any(tx: &mut EvmTx) {
        if tx.chain_id == 0 {
            tx.sign_unprotected(&key()).unwrap();
        } else {
            tx.sign(&key()).unwrap();
        }
    }

    fn to_raw(tx: &EvmTx) -> (crate::evmraw::RawEvmTx<'_>, crate::evmraw::EvmSignature) {
        let u128_of = |v: &U256| v.to_u128().unwrap();
        let to = tx.to.strip_prefix("0x").unwrap();
        let raw = crate::evmraw::RawEvmTx {
            tx_type: tx.tx_type,
            chain_id: tx.chain_id,
            nonce: tx.nonce,
            max_priority_fee_per_gas: u128_of(&tx.gas_tip_cap),
            max_fee_per_gas: u128_of(&tx.gas_fee_cap),
            gas: tx.gas,
            to: (!to.is_empty()).then(|| hex::decode(to).unwrap().try_into().unwrap()),
            value: tx.value.to_be_bytes(),
            data: &tx.data,
        };
        let sig = crate::evmraw::EvmSignature {
            v: tx.y.to_u64().unwrap(),
            r: tx.r.to_be_bytes(),
            s: tx.s.to_be_bytes(),
        };
        (raw, sig)
    }

    /// `RawEvmTx` must encode, hash and sign identically to `EvmTx`.
    #[test]
    fn raw_evm_tx_matches_evmtx() {
        let bin = hex::decode("02f87101830bdfbb80850243e1963982798e94e866fecdb429c72c30868d3582192a878298698487d3c0ba13571e2080c080a08032999a5ae9477f5f52134c9dc1690d1e25d0bb78ef0f22b949afd0df73a9e4a07106563a788499eb370a48e7c86c08e357866fcc12867a8c530b5ca22175e784").unwrap();
        let tx = EvmTx::parse_transaction(&bin).unwrap();
        let (raw, sig) = to_raw(&tx);
        let mut out = vec![0u8; raw.signed_len(&sig).unwrap()];
        raw.encode_signed_to_slice(&sig, &mut out).unwrap();
        assert_eq!(out, bin);
        assert_eq!(raw.tx_hash(&sig).unwrap(), tx.hash().unwrap());
        assert_eq!(
            eip55(&raw.recover_sender(&sig).unwrap()),
            "0x4838B106FCe9647Bdf1E7877BF73cE8B0BAD5f97"
        );

        for (tx_type, chain_id) in [
            (EvmTxType::Legacy, 0),
            (EvmTxType::Legacy, 1),
            (EvmTxType::Eip2930, 5),
            (EvmTxType::Eip1559, 1),
        ] {
            let mut tx = EvmTx {
                tx_type,
                chain_id,
                nonce: 7,
                gas_tip_cap: U256::from(1_000_000_000u64),
                gas_fee_cap: U256::from(20_000_000_000u64),
                gas: 21000,
                to: "0x2aeb8add8337360e088b7d9ce4e857b9be60f3a7".into(),
                value: U256::from(10u64.pow(18)),
                data: vec![1, 2, 3],
                ..Default::default()
            };
            let unsigned = tx.clone();
            sign_any(&mut tx);
            let (raw, _) = to_raw(&unsigned);
            assert_eq!(
                raw.signing_hash().unwrap(),
                keccak256_once(&unsigned.sign_bytes().unwrap())
            );
            let sig = if chain_id == 0 {
                assert_eq!(raw.sign(&key()), Err(Error::MissingChainId));
                raw.sign_unprotected(&key()).unwrap()
            } else {
                raw.sign(&key()).unwrap()
            };
            let mut out = vec![0u8; raw.signed_len(&sig).unwrap()];
            raw.encode_signed_to_slice(&sig, &mut out).unwrap();
            assert_eq!(out, tx.to_bytes().unwrap(), "{tx_type:?}/{chain_id}");
        }
    }

    #[test]
    fn parse_rejects_oversized_uint_field() {
        // A legacy tx whose nonce field is 9 bytes is valid RLP but must error
        // (not panic) when decoded as a u64.
        let nine = vec![0x88u8; 9]; // RLP byte string of 9 bytes -> 0x88 prefix
        let fields: Vec<crate::rlp::RlpItem> = vec![
            crate::rlp::RlpItem::Bytes(nine),             // nonce (9 bytes)
            crate::rlp::RlpItem::Bytes(vec![0x01]),       // gas price
            crate::rlp::RlpItem::Bytes(vec![0x52, 0x08]), // gas
            crate::rlp::RlpItem::Bytes(vec![0u8; 20]),    // to
            crate::rlp::RlpItem::Bytes(vec![]),           // value
            crate::rlp::RlpItem::Bytes(vec![]),           // data
        ];
        let encoded = crate::rlp::RlpItem::List(fields).encode();
        assert!(EvmTx::parse_transaction(&encoded).is_err());
    }

    const TO: &str = "0x2aeb8add8337360e088b7d9ce4e857b9be60f3a7";
    const SENDER: &str = "0x2AeB8ADD8337360E088B7D9ce4e857b9BE60f3a7";

    fn bytes(b: &[u8]) -> RlpItem {
        RlpItem::Bytes(b.to_vec())
    }

    /// The unsigned fields of a well-formed legacy transaction.
    fn legacy_fields() -> Vec<RlpItem> {
        vec![
            bytes(&[0x01]),       // nonce
            bytes(&[0x02]),       // gas price
            bytes(&[0x52, 0x08]), // gas
            bytes(&[0x11; 20]),   // to
            bytes(&[0x03]),       // value
            bytes(&[]),           // data
        ]
    }

    fn parse_list(prefix: &[u8], fields: Vec<RlpItem>) -> Result<EvmTx, Error> {
        let mut buf = prefix.to_vec();
        buf.extend_from_slice(&RlpItem::List(fields).encode());
        EvmTx::parse_transaction(&buf)
    }

    /// Deeply nested lists must fail cleanly instead of overflowing the stack.
    #[test]
    fn parse_rejects_deep_nesting() {
        // 20,000 nested lists: each wraps the previous one's encoding
        let mut nested = vec![0xc0u8];
        for _ in 0..20_000 {
            let len = nested.len();
            let mut outer = if len <= 55 {
                vec![0xc0 + len as u8]
            } else {
                let be = (len as u64).to_be_bytes();
                let be = &be[be.iter().position(|&b| b != 0).unwrap()..];
                let mut h = vec![0xf7 + be.len() as u8];
                h.extend_from_slice(be);
                h
            };
            outer.extend_from_slice(&nested);
            nested = outer;
        }
        for prefix in [&[][..], &[0x01], &[0x02]] {
            let mut buf = prefix.to_vec();
            buf.extend_from_slice(&nested);
            assert_eq!(
                EvmTx::parse_transaction(&buf).map(drop),
                Err(Error::Rlp(rlp::Error::TooDeep))
            );
        }
    }

    /// A typed transaction with an access list, built field by field here
    /// (not through `rlp_fields`), must survive parse -> to_bytes unchanged.
    #[test]
    fn access_list_roundtrip() {
        let access_list = RlpItem::List(vec![
            RlpItem::List(vec![
                bytes(&[0xaa; 20]),
                RlpItem::List(vec![bytes(&[0x01; 32]), bytes(&[0x02; 32])]),
            ]),
            RlpItem::List(vec![bytes(&[0xbb; 20]), RlpItem::List(vec![])]),
        ]);
        for tx_type in [1u8, 2] {
            let mut fields = vec![
                RlpItem::uint(1),  // chain id
                RlpItem::uint(42), // nonce
            ];
            if tx_type == 2 {
                fields.push(RlpItem::uint(1_000_000_000)); // tip
            }
            fields.extend([
                RlpItem::uint(30_000_000_000),
                RlpItem::uint(60_000),
                bytes(&hex::decode(&TO[2..]).unwrap()),
                RlpItem::uint(1_000_000),
                bytes(&[1, 2, 3]),
                access_list.clone(),
            ]);
            let mut unsigned = vec![tx_type];
            unsigned.extend_from_slice(&rlp::encode_list(&fields));
            let (r, s, recid) = key().sign_recoverable(&keccak256_once(&unsigned));
            fields.push(RlpItem::uint(recid as u64));
            fields.push(RlpItem::u256(U256::from_be_bytes(&r).unwrap()));
            fields.push(RlpItem::u256(U256::from_be_bytes(&s).unwrap()));
            let mut signed = vec![tx_type];
            signed.extend_from_slice(&rlp::encode_list(&fields));

            let tx = EvmTx::parse_transaction(&signed).unwrap();
            assert_eq!(tx.access_list.len(), 2);
            assert_eq!(tx.to_bytes().unwrap(), signed);
            assert_eq!(tx.hash().unwrap(), keccak256_once(&signed));
            assert_eq!(tx.sign_bytes().unwrap(), unsigned);
            assert_eq!(tx.sender_address().unwrap(), SENDER);

            // the unsigned form round-trips too
            let tx = EvmTx::parse_transaction(&unsigned).unwrap();
            assert!(!tx.signed);
            assert_eq!(tx.to_bytes().unwrap(), unsigned);

            // and so does the JSON form, type and access list included
            #[cfg(feature = "serde")]
            {
                let tx = EvmTx::parse_transaction(&signed).unwrap();
                let j = serde_json::to_string(&tx).unwrap();
                assert!(j.contains("\"accessList\""), "{j}");
                let back: EvmTx = serde_json::from_str(&j).unwrap();
                assert_eq!(back.tx_type, tx.tx_type);
                assert_eq!(back.to_bytes().unwrap(), signed);
            }
        }
    }

    #[test]
    fn access_list_shape_is_checked() {
        let base = |access_list: RlpItem| {
            let mut f = vec![RlpItem::uint(1)];
            f.extend(legacy_fields());
            f.push(access_list);
            parse_list(&[0x01], f).map(drop)
        };
        assert_eq!(base(RlpItem::List(vec![])), Ok(()));
        // not a list
        assert_eq!(base(bytes(&[])), Err(Error::InvalidData));
        // an entry that is not [address, keys]
        assert_eq!(
            base(RlpItem::List(vec![bytes(&[0xaa; 20])])),
            Err(Error::InvalidData)
        );
        let entry = |addr: &[u8], key: &[u8]| {
            RlpItem::List(vec![RlpItem::List(vec![
                bytes(addr),
                RlpItem::List(vec![bytes(key)]),
            ])])
        };
        assert_eq!(base(entry(&[0xaa; 20], &[1; 32])), Ok(()));
        assert_eq!(base(entry(&[0xaa; 19], &[1; 32])), Err(Error::InvalidData));
        assert_eq!(base(entry(&[0xaa; 20], &[1; 31])), Err(Error::InvalidData));

        // when building: a malformed list, or any list on a legacy transaction
        let mut tx = EvmTx {
            tx_type: EvmTxType::Eip1559,
            chain_id: 1,
            to: TO.into(),
            access_list: vec![bytes(&[1])],
            ..Default::default()
        };
        assert_eq!(tx.sign_bytes(), Err(Error::InvalidData));
        assert_eq!(tx.sign(&key()), Err(Error::InvalidData));
        tx.access_list = vec![RlpItem::List(vec![
            bytes(&[0xaa; 20]),
            RlpItem::List(vec![]),
        ])];
        tx.sign(&key()).unwrap();
        assert_eq!(tx.sender_address().unwrap(), SENDER);
        tx.tx_type = EvmTxType::Legacy;
        assert_eq!(tx.sign_bytes(), Err(Error::InvalidData));
    }

    #[test]
    fn parse_rejects_malformed_fields() {
        assert!(parse_list(&[], legacy_fields()).is_ok());
        let with = |i: usize, item: RlpItem| {
            let mut f = legacy_fields();
            f[i] = item;
            parse_list(&[], f).map(drop)
        };
        // a list where a scalar is expected
        for i in 0..6 {
            assert_eq!(with(i, RlpItem::List(vec![])), Err(Error::InvalidData));
        }
        // integers with a leading zero byte
        for i in [0, 1, 2, 4] {
            assert_eq!(with(i, bytes(&[0x00, 0x01])), Err(Error::NonCanonical));
            assert_eq!(with(i, bytes(&[0x00])), Err(Error::NonCanonical));
        }
        // integers wider than 256 bits
        assert_eq!(with(1, bytes(&[1; 33])), Err(Error::TooLarge));
        assert_eq!(with(4, bytes(&[1; 33])), Err(Error::TooLarge));
        // `to` is empty or 20 bytes
        assert_eq!(with(3, bytes(&[])), Ok(()));
        assert_eq!(with(3, bytes(&[0x11; 19])), Err(Error::InvalidAddress));
        assert_eq!(with(3, bytes(&[0x11; 21])), Err(Error::InvalidAddress));

        // signature fields
        let signed = |v: RlpItem, r: RlpItem, s: RlpItem| {
            let mut f = legacy_fields();
            f.extend([v, r, s]);
            parse_list(&[], f).map(drop)
        };
        let ok = || bytes(&[0x22; 32]);
        assert_eq!(signed(bytes(&[27]), ok(), ok()), Ok(()));
        assert_eq!(
            signed(bytes(&[27]), bytes(&[0x22; 33]), ok()),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            signed(bytes(&[27]), ok(), bytes(&[0x22; 33])),
            Err(Error::InvalidSignature)
        );
        let mut zero_led = [0x22u8; 32];
        zero_led[0] = 0;
        assert_eq!(
            signed(bytes(&[27]), bytes(&zero_led), ok()),
            Err(Error::NonCanonical)
        );
        assert_eq!(
            signed(bytes(&[0, 27]), ok(), ok()),
            Err(Error::NonCanonical)
        );
        assert_eq!(
            signed(RlpItem::List(vec![]), ok(), ok()),
            Err(Error::InvalidData)
        );
        // wrong field counts, and trailing data
        let mut f = legacy_fields();
        f.push(bytes(&[27]));
        assert_eq!(parse_list(&[], f).map(drop), Err(Error::InvalidFieldCount));
        let mut buf = RlpItem::List(legacy_fields()).encode();
        buf.push(0x80);
        assert_eq!(
            EvmTx::parse_transaction(&buf).map(drop),
            Err(Error::InvalidData)
        );
    }

    /// A recipient that is not exactly 20 bytes must never be padded into
    /// another address and signed.
    #[test]
    fn to_must_be_a_full_address() {
        let tx = |to: &str| EvmTx {
            chain_id: 1,
            gas: 21000,
            to: to.into(),
            ..Default::default()
        };
        for bad in [
            "0x2aeb8add8337360e088b7d9ce4e857b9be60f3a", // 39 digits
            "0x2aeb8add8337360e088b7d9ce4e857b9be60f3",  // 19 bytes
            "0x2aeb8add8337360e088b7d9ce4e857b9be60f3a700", // 21 bytes
            "0x2aeb8add8337360e088b7d9ce4e857b9be60f3ag", // not hex
            "2aeb8add8337360e088b7d9ce4e857b9be60f3a7",  // no prefix
            "0x0",
            "",
        ] {
            let mut t = tx(bad);
            assert_eq!(t.sign_bytes(), Err(Error::InvalidAddress), "{bad:?}");
            assert_eq!(t.sign(&key()), Err(Error::InvalidAddress), "{bad:?}");
            assert!(!t.signed);
            assert_eq!(t.to_bytes(), Err(Error::InvalidAddress), "{bad:?}");
            #[cfg(feature = "serde")]
            if !bad.is_empty() {
                let j = format!("{{\"to\":\"{bad}\"}}");
                assert!(serde_json::from_str::<EvmTx>(&j).is_err(), "{bad:?}");
            }
        }
        // a full address and contract creation are accepted
        let mut t = tx(TO);
        t.sign(&key()).unwrap();
        let parsed = EvmTx::parse_transaction(&t.to_bytes().unwrap()).unwrap();
        assert_eq!(parsed.to, TO);
        let mut t = tx("0x");
        t.sign(&key()).unwrap();
        let parsed = EvmTx::parse_transaction(&t.to_bytes().unwrap()).unwrap();
        assert_eq!(parsed.to, "0x");
        #[cfg(feature = "serde")]
        assert!(serde_json::from_str::<EvmTx>(&format!("{{\"to\":\"{TO}\"}}")).is_ok());
    }

    /// A transaction without a chain id is not signed by `sign`: the default
    /// and JSON without `chainId` must not yield a replayable signature.
    #[test]
    fn sign_requires_chain_id() {
        for tx_type in [EvmTxType::Legacy, EvmTxType::Eip2930, EvmTxType::Eip1559] {
            let mut tx = EvmTx {
                tx_type,
                gas: 21000,
                to: TO.into(),
                ..Default::default()
            };
            assert_eq!(tx.sign(&key()), Err(Error::MissingChainId), "{tx_type:?}");
            assert!(!tx.signed);
            if tx_type != EvmTxType::Legacy {
                assert_eq!(
                    tx.sign_unprotected(&key()),
                    Err(Error::UnsupportedTxType),
                    "{tx_type:?}"
                );
                assert!(!tx.signed);
            }
            tx.chain_id = 1;
            tx.sign(&key()).unwrap();
            assert_eq!(tx.sender_address().unwrap(), SENDER);
        }
        assert_eq!(
            EvmTx::legacy(0, 0, TO, 1u64, 21000, 1u64).sign(&key()),
            Err(Error::MissingChainId)
        );
        // JSON without a chain id
        #[cfg(feature = "serde")]
        {
            let mut tx: EvmTx = serde_json::from_str(&format!(
                r#"{{"gas":"0x5208","gasPrice":"0x2","to":"{TO}"}}"#
            ))
            .unwrap();
            assert_eq!(tx.sign(&key()), Err(Error::MissingChainId));
        }
        // a protected signature is the EIP-155 one
        let mut tx = EvmTx::legacy(1, 0, TO, 1u64, 21000, 1u64);
        tx.sign(&key()).unwrap();
        assert!(matches!(tx.y.to_u64(), Some(37 | 38)));
        // the opt-in is for transactions without a chain id only
        let mut tx = EvmTx::legacy(1, 0, TO, 1u64, 21000, 1u64);
        assert_eq!(tx.sign_unprotected(&key()), Err(Error::InvalidData));
        assert!(!tx.signed);
        // an unprotected transaction that exists is still parsed and recovered
        let mut tx = EvmTx::legacy(0, 0, TO, 1u64, 21000, 1u64);
        tx.sign_unprotected(&key()).unwrap();
        let parsed = EvmTx::parse_transaction(&tx.to_bytes().unwrap()).unwrap();
        assert_eq!(parsed.chain_id, 0);
        assert_eq!(parsed.sender_address().unwrap(), SENDER);
        assert_eq!(parsed.hash().unwrap(), tx.hash().unwrap());
    }

    #[test]
    fn erc20_transfer_constructor() {
        const TOKEN: &str = "0xdAC17F958D2ee523a2206206994597C13D831ec7";
        let tx =
            EvmTx::erc20_transfer(1, 7, TOKEN, SENDER, 5_000_000u64, 60_000, 30u64, 2u64).unwrap();
        let mut by_hand = EvmTx::eip1559(1, 7, TOKEN, 0u64, 60_000, 30u64, 2u64);
        by_hand
            .call(
                "transfer(address,uint256)",
                &[
                    AbiValue::Out(crate::address::parse_evm_address(SENDER).unwrap()),
                    AbiValue::Uint(U256::from(5_000_000u64)),
                ],
            )
            .unwrap();
        assert_eq!(tx.data, by_hand.data);
        assert_eq!(tx.sign_bytes().unwrap(), by_hand.sign_bytes().unwrap());
        assert_eq!(
            hex::encode(&tx.data),
            "a9059cbb0000000000000000000000002aeb8add8337360e088b7d9ce4e857b9be60f3a7\
             00000000000000000000000000000000000000000000000000000000004c4b40"
        );
        // the largest amount
        let tx = EvmTx::erc20_transfer(1, 7, TOKEN, TO, U256::MAX, 60_000, 30u64, 2u64).unwrap();
        assert_eq!(&tx.data[36..], &[0xff; 32]);

        let build = |token: &str, to: &str, amount: U256| {
            EvmTx::erc20_transfer(1, 7, token, to, amount, 60_000, 30u64, 2u64).map(drop)
        };
        let one = || U256::ONE;
        // neither address may be empty, short or without its prefix
        for bad in [
            "0x",
            "",
            "0x2aeb8add8337360e088b7d9ce4e857b9be60f3",
            &TO[2..],
        ] {
            assert_eq!(build(bad, TO, one()), Err(Error::InvalidAddress), "{bad:?}");
            assert_eq!(
                build(TOKEN, bad, one()),
                Err(Error::InvalidAddress),
                "{bad:?}"
            );
        }
        // nor wrongly checksummed
        let bad_case = "0xdAC17F958D2ee523a2206206994597C13D831eC7";
        assert_eq!(build(bad_case, TO, one()), Err(Error::BadChecksum));
        assert_eq!(build(TOKEN, bad_case, one()), Err(Error::BadChecksum));
    }

    #[test]
    fn sign_rejects_chain_id_overflowing_v() {
        for chain_id in [u64::MAX, u64::MAX / 2, (u64::MAX - 36) / 2 + 1] {
            let mut tx = EvmTx {
                chain_id,
                to: TO.into(),
                ..Default::default()
            };
            assert_eq!(tx.sign(&key()), Err(Error::Overflow), "{chain_id}");
            assert!(!tx.signed);
            // a typed transaction carries the chain id itself
            tx.tx_type = EvmTxType::Eip1559;
            tx.sign(&key()).unwrap();
            assert_eq!(tx.sender_address().unwrap(), SENDER);
        }
        // the largest chain id whose v fits
        let mut tx = EvmTx {
            chain_id: (u64::MAX - 36) / 2,
            to: TO.into(),
            ..Default::default()
        };
        tx.sign(&key()).unwrap();
        assert_eq!(tx.sender_address().unwrap(), SENDER);
        let parsed = EvmTx::parse_transaction(&tx.to_bytes().unwrap()).unwrap();
        assert_eq!(parsed.chain_id, tx.chain_id);
        assert_eq!(parsed.sender_address().unwrap(), SENDER);
    }

    /// JSON with a signature is a signed transaction, of the type it names.
    #[cfg(feature = "serde")]
    #[test]
    fn json_keeps_signature_and_type() {
        for (tx_type, chain_id) in [
            (EvmTxType::Legacy, 0),
            (EvmTxType::Legacy, 1),
            (EvmTxType::Eip2930, 5),
            (EvmTxType::Eip1559, 1),
        ] {
            let mut tx = EvmTx {
                tx_type,
                chain_id,
                nonce: 7,
                gas_tip_cap: U256::from(1_000_000_000u64),
                gas_fee_cap: U256::from(20_000_000_000u64),
                gas: 21000,
                to: TO.into(),
                value: U256::from(10u64.pow(18)),
                data: vec![1, 2, 3],
                ..Default::default()
            };
            // unsigned stays unsigned
            let j = serde_json::to_string(&tx).unwrap();
            let back: EvmTx = serde_json::from_str(&j).unwrap();
            assert!(!back.signed);
            assert_eq!(back.to_bytes().unwrap(), tx.to_bytes().unwrap());

            sign_any(&mut tx);
            let j = serde_json::to_string(&tx).unwrap();
            let back: EvmTx = serde_json::from_str(&j).unwrap();
            assert!(back.signed, "{tx_type:?}");
            assert_eq!(back.tx_type, tx_type);
            assert_eq!(back.to_bytes().unwrap(), tx.to_bytes().unwrap());
            assert_eq!(back.hash().unwrap(), tx.hash().unwrap());
            assert_eq!(back.sender_address().unwrap(), SENDER);
        }

        // without "type" the fee fields decide, as before
        let j = r#"{"gas":"0x5208","maxFeePerGas":"0x2","maxPriorityFeePerGas":"0x1","to":"0x"}"#;
        let tx: EvmTx = serde_json::from_str(j).unwrap();
        assert_eq!(tx.tx_type, EvmTxType::Eip1559);
        assert!(!tx.signed);
        let tx: EvmTx = serde_json::from_str(r#"{"gasPrice":"0x2"}"#).unwrap();
        assert_eq!(tx.tx_type, EvmTxType::Legacy);
        assert!(serde_json::from_str::<EvmTx>(r#"{"type":"0x5"}"#).is_err());

        // a legacy transaction's chain id comes from v when not given
        let mut tx = EvmTx {
            chain_id: 137,
            to: TO.into(),
            ..Default::default()
        };
        tx.sign(&key()).unwrap();
        let j = serde_json::to_string(&tx).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&j).unwrap();
        let obj = v.as_object_mut().unwrap();
        obj.remove("chainId");
        obj.remove("type");
        let back: EvmTx = serde_json::from_value(v).unwrap();
        assert_eq!(back.chain_id, 137);
        assert_eq!(back.sender_address().unwrap(), SENDER);
    }

    /// A legacy `v` must agree with the chain id the signed bytes are built
    /// from.
    #[test]
    fn legacy_v_must_match_chain_id() {
        let mut tx = EvmTx {
            chain_id: 1,
            to: TO.into(),
            ..Default::default()
        };
        tx.sign(&key()).unwrap();
        assert_eq!(tx.sender_address().unwrap(), SENDER);
        tx.chain_id = 2;
        assert_eq!(tx.sender_address(), Err(Error::InvalidV));
        tx.chain_id = 0;
        assert_eq!(tx.sender_address(), Err(Error::InvalidV));

        // a pre-EIP-155 v needs chain id 0
        let mut tx = EvmTx {
            to: TO.into(),
            ..Default::default()
        };
        tx.sign_unprotected(&key()).unwrap();
        assert_eq!(tx.sender_address().unwrap(), SENDER);
        tx.chain_id = 1;
        assert_eq!(tx.sender_address(), Err(Error::InvalidV));
    }

    /// A mainnet transaction of `kind` as a node gives it: its JSON, and its
    /// raw encoding (`eth_getRawTransactionByHash`).
    fn mainnet(kind: &str) -> (serde_json::Value, Vec<u8>) {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/evm_typed_mainnet.json")).unwrap();
        let j = all[kind].clone();
        let raw = hex::decode(&j["raw"].as_str().unwrap()[2..]).unwrap();
        (j, raw)
    }

    fn h32(s: &str) -> [u8; 32] {
        hex::decode(s.trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .unwrap()
    }

    /// Checks a parsed mainnet transaction against what the node says of it.
    fn check_mainnet(kind: &str, tx_type: EvmTxType) -> EvmTx {
        let (j, raw) = mainnet(kind);
        let tx = EvmTx::parse_transaction(&raw).unwrap();
        assert_eq!(tx.tx_type, tx_type);
        assert!(tx.signed);
        assert_eq!(tx.to_bytes().unwrap(), raw);
        assert_eq!(
            format!("0x{}", hex::encode(tx.hash().unwrap())),
            j["hash"].as_str().unwrap()
        );
        assert_eq!(
            tx.sender_address().unwrap().to_lowercase(),
            j["from"].as_str().unwrap()
        );
        assert_eq!(tx.to, j["to"].as_str().unwrap());
        assert_eq!(format!("{:#x}", tx.gas_fee_cap), j["maxFeePerGas"]);
        assert_eq!(format!("{:#x}", tx.gas_tip_cap), j["maxPriorityFeePerGas"]);
        assert_eq!(format!("{:#x}", tx.nonce), j["nonce"]);
        // the node's JSON gives the same transaction, and ours reads back
        #[cfg(feature = "serde")]
        {
            let from_node: EvmTx = serde_json::from_value(j.clone()).unwrap();
            assert_eq!(from_node.tx_type, tx_type);
            assert_eq!(from_node.to_bytes().unwrap(), raw);
            let mut no_type = j.clone();
            no_type.as_object_mut().unwrap().remove("type");
            let inferred: EvmTx = serde_json::from_value(no_type).unwrap();
            assert_eq!(inferred.to_bytes().unwrap(), raw);
            let ours = serde_json::to_value(&tx).unwrap();
            for key in [
                "type",
                "maxFeePerBlobGas",
                "blobVersionedHashes",
                "authorizationList",
            ] {
                assert_eq!(ours.get(key), j.get(key), "{key}");
            }
            let back: EvmTx = serde_json::from_value(ours).unwrap();
            assert_eq!(back.to_bytes().unwrap(), raw);
        }
        tx
    }

    #[test]
    fn eip4844_mainnet() {
        let tx = check_mainnet("eip4844", EvmTxType::Eip4844);
        assert_eq!(tx.max_fee_per_blob_gas, U256::from(1_000_000_000u64));
        assert_eq!(
            tx.blob_versioned_hashes,
            [h32(
                "012a14620978049bf8f016dc98f214d0361f37422aa3fa5fe3b32ddb587f782c"
            )]
        );
        assert!(tx.authorization_list.is_empty());
    }

    #[test]
    fn eip7702_mainnet() {
        let tx = check_mainnet("eip7702", EvmTxType::Eip7702);
        let [auth] = tx.authorization_list.as_slice() else {
            panic!("{:?}", tx.authorization_list);
        };
        assert_eq!(auth.chain_id, U256::ONE);
        assert_eq!(
            hex::encode(auth.address),
            "69e6bd1c4082403fc7917a61f6216552fc1a541d"
        );
        assert_eq!(auth.nonce, 0);
        assert_eq!(auth.y_parity, 1);
        // the authority is the account the transaction calls, whose code on
        // mainnet is the delegation 0xef0100 || 69e6bd1c...
        assert_eq!(
            eip55(&auth.recover_authority().unwrap()).to_lowercase(),
            tx.to
        );
        // the heap-free encoding of the authorization is the one in the list
        let mut buf = [0u8; 128];
        let n = auth.encode_to_slice(&mut buf).unwrap();
        assert_eq!(n, auth.encoded_len());
        assert_eq!(&buf[..n], authorization_item(auth).encode());
        assert_eq!(
            auth.encode_to_slice(&mut buf[..n - 1]),
            Err(Error::BufferTooSmall)
        );
    }

    fn signed_auth(chain_id: u64) -> EvmAuthorization {
        let mut a = EvmAuthorization::new(chain_id, [0x69; 20], 3);
        if chain_id == 0 {
            a.sign_any_chain(&key()).unwrap();
        } else {
            a.sign(&key()).unwrap();
        }
        a
    }

    #[test]
    fn eip4844_eip7702_sign_parse() {
        let hashes = vec![[1u8; 32], h32(&format!("01{}", "ab".repeat(31)))];
        let blob = EvmTx::eip4844(1, 7, TO, 5u64, 21_000, 30u64, 2u64, 9u64, hashes.clone());
        let set_code = EvmTx::eip7702(
            1,
            7,
            TO,
            5u64,
            80_000,
            30u64,
            2u64,
            vec![signed_auth(1), signed_auth(0)],
        )
        .with_data([1, 2, 3]);
        for (mut tx, tx_type) in [(blob, 3u8), (set_code, 4)] {
            let unsigned = tx.to_bytes().unwrap();
            assert_eq!(unsigned[0], tx_type);
            let parsed = EvmTx::parse_transaction(&unsigned).unwrap();
            assert!(!parsed.signed);
            assert_eq!(parsed.to_bytes().unwrap(), unsigned);
            tx.sign(&key()).unwrap();
            assert!(tx.y.to_u64().unwrap() <= 1);
            assert_eq!(tx.sender_address().unwrap(), SENDER);
            let signed = tx.to_bytes().unwrap();
            let parsed = EvmTx::parse_transaction(&signed).unwrap();
            assert_eq!(parsed.tx_type, tx.tx_type);
            assert_eq!(parsed.blob_versioned_hashes, tx.blob_versioned_hashes);
            assert_eq!(parsed.authorization_list, tx.authorization_list);
            assert_eq!(parsed.to_bytes().unwrap(), signed);
            assert_eq!(parsed.sender_address().unwrap(), SENDER);
            // the heap-free form does not take them
            let (raw, sig) = to_raw(&tx);
            assert_eq!(raw.signing_hash(), Err(Error::UnsupportedTxType));
            assert_eq!(raw.tx_hash(&sig), Err(Error::UnsupportedTxType));
            assert_eq!(raw.sign(&key()), Err(Error::UnsupportedTxType));
            // nor is either a legacy transaction without a chain id
            let mut t = tx.clone();
            t.chain_id = 0;
            assert_eq!(t.sign(&key()), Err(Error::MissingChainId));
            assert_eq!(t.sign_unprotected(&key()), Err(Error::UnsupportedTxType));
            #[cfg(feature = "serde")]
            {
                let back: EvmTx =
                    serde_json::from_str(&serde_json::to_string(&tx).unwrap()).unwrap();
                assert_eq!(back.to_bytes().unwrap(), signed);
            }
        }
        assert_eq!(
            EvmTx::parse_transaction(&[0x05, 0xc0]).map(drop),
            Err(Error::UnsupportedTxType)
        );
    }

    /// The fields of one type are refused on the others, a blob or set-code
    /// transaction needs a blob or an authorization, and neither creates a
    /// contract.
    #[test]
    fn eip4844_eip7702_fields_checked() {
        let blob = || EvmTx::eip4844(1, 7, TO, 5u64, 21_000, 30u64, 2u64, 9u64, vec![[1; 32]]);
        let set_code = || EvmTx::eip7702(1, 7, TO, 0u64, 80_000, 30u64, 2u64, vec![signed_auth(1)]);
        let refused = |tx: EvmTx, err: Error| {
            assert_eq!(tx.sign_bytes(), Err(err), "{tx:?}");
            let mut tx = tx;
            assert_eq!(tx.sign(&key()), Err(err));
            assert!(!tx.signed);
        };
        refused(
            EvmTx {
                blob_versioned_hashes: vec![],
                ..blob()
            },
            Error::InvalidData,
        );
        refused(
            EvmTx {
                authorization_list: vec![],
                ..set_code()
            },
            Error::InvalidData,
        );
        refused(
            EvmTx {
                to: "0x".into(),
                ..blob()
            },
            Error::InvalidAddress,
        );
        refused(
            EvmTx {
                to: "0x".into(),
                ..set_code()
            },
            Error::InvalidAddress,
        );
        for tx_type in [
            EvmTxType::Legacy,
            EvmTxType::Eip2930,
            EvmTxType::Eip1559,
            EvmTxType::Eip7702,
        ] {
            let tx = EvmTx {
                tx_type,
                authorization_list: vec![],
                ..blob()
            };
            refused(tx.clone(), Error::InvalidData);
            refused(
                EvmTx {
                    blob_versioned_hashes: vec![],
                    ..tx
                },
                Error::InvalidData,
            );
        }
        let plain = EvmTx::eip1559(1, 7, TO, 5u64, 21_000, 30u64, 2u64);
        plain.sign_bytes().unwrap();
        refused(
            EvmTx {
                max_fee_per_blob_gas: U256::ONE,
                ..plain.clone()
            },
            Error::InvalidData,
        );
        refused(
            EvmTx {
                authorization_list: vec![signed_auth(1)],
                ..plain.clone()
            },
            Error::InvalidData,
        );
        refused(
            EvmTx {
                blob_versioned_hashes: vec![[1; 32]],
                ..plain
            },
            Error::InvalidData,
        );

        // parsing: build the fields by hand from a valid transaction
        let fields = |tx: &EvmTx| tx.rlp_fields().unwrap();
        let parse = |tx_type: u8, f: Vec<RlpItem>| parse_list(&[tx_type], f).map(drop);
        assert_eq!(parse(3, fields(&blob())), Ok(()));
        assert_eq!(parse(4, fields(&set_code())), Ok(()));
        let with = |tx: &EvmTx, i: usize, item: RlpItem| {
            let mut f = fields(tx);
            f[i] = item;
            f
        };
        // contract creation
        assert_eq!(
            parse(3, with(&blob(), 5, bytes(&[]))),
            Err(Error::InvalidAddress)
        );
        assert_eq!(
            parse(4, with(&set_code(), 5, bytes(&[]))),
            Err(Error::InvalidAddress)
        );
        // no blob, no authorization
        assert_eq!(
            parse(3, with(&blob(), 10, RlpItem::List(vec![]))),
            Err(Error::InvalidData)
        );
        assert_eq!(
            parse(4, with(&set_code(), 9, RlpItem::List(vec![]))),
            Err(Error::InvalidData)
        );
        // a blob hash that is not 32 bytes, or not a byte string
        for bad in [bytes(&[1; 31]), bytes(&[1; 33]), RlpItem::List(vec![])] {
            assert_eq!(
                parse(3, with(&blob(), 10, RlpItem::List(vec![bad]))),
                Err(Error::InvalidData)
            );
        }
        // an authorization of the wrong shape
        let auth_with = |i: usize, item: RlpItem| {
            let mut a = authorization_item(&signed_auth(1))
                .as_list()
                .unwrap()
                .to_vec();
            if i == a.len() {
                a.push(item);
            } else {
                a[i] = item;
            }
            parse(
                4,
                with(&set_code(), 9, RlpItem::List(vec![RlpItem::List(a)])),
            )
        };
        assert_eq!(auth_with(6, bytes(&[])), Err(Error::InvalidData));
        assert_eq!(auth_with(1, bytes(&[0x69; 19])), Err(Error::InvalidAddress));
        assert_eq!(auth_with(1, RlpItem::List(vec![])), Err(Error::InvalidData));
        assert_eq!(auth_with(2, bytes(&[0, 1])), Err(Error::NonCanonical));
        assert_eq!(auth_with(3, bytes(&[1, 0])), Err(Error::InvalidV));
        assert_eq!(auth_with(4, bytes(&[1; 33])), Err(Error::InvalidSignature));
        // a y-parity that fits a byte parses, and is refused at recovery
        assert_eq!(auth_with(3, bytes(&[2])), Ok(()));
        // field counts
        let mut f = fields(&blob());
        f.pop();
        assert_eq!(parse(3, f), Err(Error::InvalidFieldCount));
        let mut f = fields(&set_code());
        f.push(RlpItem::List(vec![]));
        assert_eq!(parse(4, f), Err(Error::InvalidFieldCount));
    }

    #[test]
    fn authorization_sign_recover() {
        let sender = crate::hash::ether_hash(&key().public_key().serialize_uncompressed());
        let mut a = EvmAuthorization::new(0u64, [0x69; 20], 3);
        assert_eq!(a.sign(&key()), Err(Error::MissingChainId));
        a.sign_any_chain(&key()).unwrap();
        assert_eq!(a.recover_authority(), Ok(sender));
        let mut b = EvmAuthorization::new(U256::MAX, [0x69; 20], u64::MAX);
        assert_eq!(b.sign_any_chain(&key()), Err(Error::InvalidData));
        b.sign(&key()).unwrap();
        assert_eq!(b.recover_authority(), Ok(sender));
        // the signature covers every field
        for other in [
            EvmAuthorization {
                chain_id: U256::ONE,
                ..b
            },
            EvmAuthorization {
                address: [0x6a; 20],
                ..b
            },
            EvmAuthorization { nonce: 0, ..b },
        ] {
            assert_ne!(other.recover_authority(), Ok(sender));
        }
        // the digest is keccak256(0x05 || rlp([chain_id, address, nonce]))
        let mut msg = vec![0x05];
        msg.extend(rlp::encode_list(&[
            RlpItem::uint(0),
            bytes(&[0x69; 20]),
            RlpItem::uint(3),
        ]));
        assert_eq!(a.signing_hash(), keccak256_once(&msg));
        // a y-parity other than 0 or 1, or a high s, is refused
        assert_eq!(
            EvmAuthorization { y_parity: 2, ..a }.recover_authority(),
            Err(Error::InvalidV)
        );
        let n = h32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        let high_s = (U256::from_be_bytes(&n)
            .unwrap()
            .checked_sub(U256::from_be_bytes(&a.s).unwrap()))
        .unwrap()
        .to_be_bytes();
        let flipped = EvmAuthorization {
            s: high_s,
            y_parity: 1 - a.y_parity,
            ..a
        };
        assert_eq!(flipped.recover_authority(), Err(Error::InvalidSignature));
    }
}
