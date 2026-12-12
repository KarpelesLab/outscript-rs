//! Bitcoin Cash CashTokens (CHIP-2022-02-CashTokens): the token prefix of
//! transaction outputs, parsed and encoded without allocating.
//!
//! A token-carrying output keeps the usual wire layout, with the token
//! prefix placed in front of the locking bytecode and counted by the same
//! length:
//!
//! ```text
//! <amount> <length of prefix and bytecode> [PREFIX_TOKEN <token data>] <locking bytecode>
//! PREFIX_TOKEN <category id> <bitfield> [<commitment length> <commitment>] [<fungible amount>]
//! ```
//!
//! [`BtcTxOutput::script`](crate::btctx::BtcTxOutput::script) holds the
//! whole field (prefix and bytecode), so token outputs round-trip through
//! parsing and serialization unchanged; [`split_token_prefix`] separates the
//! two parts.

#[cfg(feature = "alloc")]
use crate::prelude::*;

use crate::btcvarint::BtcVarInt;

/// The byte that starts a token prefix (`PREFIX_TOKEN`).
pub const PREFIX_TOKEN: u8 = 0xef;

/// The largest fungible token amount: the largest VM number, `2^63 - 1`.
pub const MAX_FT_AMOUNT: u64 = i64::MAX as u64;

/// The largest NFT commitment consensus currently accepts in a new output.
///
/// The encoding allows longer ones (the CHIP calls them reserved: future
/// upgrades may raise the limit), and [`TokenData::parse`] reads them.
pub const MAX_CONSENSUS_COMMITMENT_LEN: usize = 40;

const RESERVED_BIT: u8 = 0x80;
const HAS_COMMITMENT_LENGTH: u8 = 0x40;
const HAS_NFT: u8 = 0x20;
const HAS_AMOUNT: u8 = 0x10;

/// Why a token prefix is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The data does not start with [`PREFIX_TOKEN`].
    NotTokenPrefix,
    /// The prefix ends before its category id, bitfield, commitment or
    /// amount does.
    Truncated,
    /// The reserved bit (0x80) of the bitfield is set.
    ReservedBit,
    /// The NFT capability is not none (0), mutable (1) or minting (2).
    InvalidCapability(u8),
    /// A capability is set without an NFT.
    CapabilityWithoutNft,
    /// A commitment is encoded without an NFT.
    CommitmentWithoutNft,
    /// The prefix encodes neither an NFT nor fungible tokens.
    NoTokens,
    /// A commitment length or amount is not a minimally encoded CompactSize.
    NonMinimal,
    /// A commitment length is encoded, but is zero.
    EmptyCommitment,
    /// A fungible amount is encoded, but is zero.
    ZeroAmount,
    /// The fungible amount exceeds [`MAX_FT_AMOUNT`].
    AmountTooLarge,
    /// The output buffer is too small.
    BufferTooSmall,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::NotTokenPrefix => f.write_str("not a token prefix"),
            Error::Truncated => f.write_str("token prefix is truncated"),
            Error::ReservedBit => f.write_str("token prefix sets the reserved bit"),
            Error::InvalidCapability(c) => write!(f, "invalid NFT capability {c}"),
            Error::CapabilityWithoutNft => f.write_str("NFT capability without an NFT"),
            Error::CommitmentWithoutNft => f.write_str("NFT commitment without an NFT"),
            Error::NoTokens => f.write_str("token prefix encodes no tokens"),
            Error::NonMinimal => f.write_str("token prefix CompactSize is not minimal"),
            Error::EmptyCommitment => f.write_str("encoded NFT commitment is empty"),
            Error::ZeroAmount => f.write_str("encoded fungible token amount is zero"),
            Error::AmountTooLarge => f.write_str("fungible token amount is too large"),
            Error::BufferTooSmall => f.write_str("output buffer too small"),
        }
    }
}

impl core::error::Error for Error {}

/// The capability of a non-fungible token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum NftCapability {
    /// No capability: an immutable token.
    #[default]
    None,
    /// The `mutable` capability: the token's commitment may be changed when
    /// it is spent.
    Mutable,
    /// The `minting` capability: the token may create new tokens of its
    /// category.
    Minting,
}

impl NftCapability {
    /// The capability's value in the token bitfield.
    pub fn to_u8(self) -> u8 {
        match self {
            NftCapability::None => 0,
            NftCapability::Mutable => 1,
            NftCapability::Minting => 2,
        }
    }

    /// The capability of a bitfield value, if it is a defined one.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => NftCapability::None,
            1 => NftCapability::Mutable,
            2 => NftCapability::Minting,
            _ => return None,
        })
    }

    /// The capability's name as Bitcoin Cash Node's RPC and the CHIP's test
    /// vectors write it: `none`, `mutable` or `minting`.
    pub fn as_str(self) -> &'static str {
        match self {
            NftCapability::None => "none",
            NftCapability::Mutable => "mutable",
            NftCapability::Minting => "minting",
        }
    }

    /// The capability of a name written by [`as_str`](Self::as_str).
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "none" => NftCapability::None,
            "mutable" => NftCapability::Mutable,
            "minting" => NftCapability::Minting,
            _ => return None,
        })
    }
}

/// A non-fungible token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct Nft<'a> {
    /// The token's capability.
    pub capability: NftCapability,
    /// The token's commitment (possibly empty).
    pub commitment: &'a [u8],
}

impl<'a> Nft<'a> {
    /// A non-fungible token with the given capability and commitment.
    pub fn new(capability: NftCapability, commitment: &'a [u8]) -> Self {
        Nft {
            capability,
            commitment,
        }
    }
}

/// The tokens an output carries: a category, at most one NFT and an amount
/// of fungible tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct TokenData<'a> {
    /// The token category id: the id of the transaction whose first input's
    /// outpoint created it, in display byte order, as
    /// [`BtcTxInput::txid`](crate::btctx::BtcTxInput::txid) holds ids, node
    /// RPCs and explorers show them, and the CHIP's JSON test vectors write
    /// them. The prefix stores it reversed (`OP_HASH256` byte order).
    pub category: [u8; 32],
    /// The non-fungible token, if any.
    pub nft: Option<Nft<'a>>,
    /// The amount of fungible tokens (0 for none), at most
    /// [`MAX_FT_AMOUNT`].
    pub amount: u64,
}

/// Reads a minimally encoded CompactSize from the start of `buf`.
fn read_compact(buf: &[u8]) -> Result<(u64, usize), Error> {
    let (v, n) = BtcVarInt::decode(buf).ok_or(Error::Truncated)?;
    if BtcVarInt(v.0).len() != n {
        return Err(Error::NonMinimal);
    }
    Ok((v.0, n))
}

impl<'a> TokenData<'a> {
    /// Fungible tokens only.
    pub fn fungible(category: [u8; 32], amount: u64) -> Self {
        TokenData {
            category,
            nft: None,
            amount,
        }
    }

    /// A non-fungible token (add fungible tokens with
    /// [`with_amount`](Self::with_amount)).
    pub fn nft(category: [u8; 32], capability: NftCapability, commitment: &'a [u8]) -> Self {
        TokenData {
            category,
            nft: Some(Nft::new(capability, commitment)),
            amount: 0,
        }
    }

    /// The same tokens with `amount` fungible tokens.
    pub fn with_amount(mut self, amount: u64) -> Self {
        self.amount = amount;
        self
    }

    /// Parses the token prefix at the start of `data` (which starts with
    /// [`PREFIX_TOKEN`]), returning the tokens and the length of the prefix.
    ///
    /// Every rule of the CHIP's token prefix encoding is checked: the
    /// reserved bit, the capability values, a commitment or capability only
    /// with an NFT, at least one token, minimal CompactSize encodings, a
    /// commitment length and an amount above zero when encoded, and amounts
    /// up to [`MAX_FT_AMOUNT`]. Commitments longer than
    /// [`MAX_CONSENSUS_COMMITMENT_LEN`] are well-formed and accepted.
    pub fn parse(data: &'a [u8]) -> Result<(Self, usize), Error> {
        let (&first, rest) = data.split_first().ok_or(Error::NotTokenPrefix)?;
        if first != PREFIX_TOKEN {
            return Err(Error::NotTokenPrefix);
        }
        let (category, rest) = rest.split_first_chunk::<32>().ok_or(Error::Truncated)?;
        let (&bitfield, mut rest) = rest.split_first().ok_or(Error::Truncated)?;
        if bitfield & RESERVED_BIT != 0 {
            return Err(Error::ReservedBit);
        }
        let capability = bitfield & 0x0f;
        let has_nft = bitfield & HAS_NFT != 0;
        let capability = match (NftCapability::from_u8(capability), has_nft) {
            (None, _) => return Err(Error::InvalidCapability(capability)),
            (Some(NftCapability::None), _) => NftCapability::None,
            (Some(_), false) => return Err(Error::CapabilityWithoutNft),
            (Some(c), true) => c,
        };
        if bitfield & HAS_COMMITMENT_LENGTH != 0 && !has_nft {
            return Err(Error::CommitmentWithoutNft);
        }
        if !has_nft && bitfield & HAS_AMOUNT == 0 {
            return Err(Error::NoTokens);
        }
        let mut commitment: &[u8] = &[];
        if bitfield & HAS_COMMITMENT_LENGTH != 0 {
            let (len, n) = read_compact(rest)?;
            if len == 0 {
                return Err(Error::EmptyCommitment);
            }
            let len = usize::try_from(len).map_err(|_| Error::Truncated)?;
            (commitment, rest) = rest[n..].split_at_checked(len).ok_or(Error::Truncated)?;
        }
        let mut amount = 0;
        if bitfield & HAS_AMOUNT != 0 {
            let (v, n) = read_compact(rest)?;
            if v == 0 {
                return Err(Error::ZeroAmount);
            }
            if v > MAX_FT_AMOUNT {
                return Err(Error::AmountTooLarge);
            }
            amount = v;
            rest = &rest[n..];
        }
        let mut category = *category;
        category.reverse();
        let token = TokenData {
            category,
            nft: has_nft.then_some(Nft {
                capability,
                commitment,
            }),
            amount,
        };
        Ok((token, data.len() - rest.len()))
    }

    /// Checks that the tokens can be encoded: at least one token (an NFT or
    /// a non-zero amount), and an amount up to [`MAX_FT_AMOUNT`].
    pub fn validate(&self) -> Result<(), Error> {
        if self.nft.is_none() && self.amount == 0 {
            return Err(Error::NoTokens);
        }
        if self.amount > MAX_FT_AMOUNT {
            return Err(Error::AmountTooLarge);
        }
        Ok(())
    }

    fn bitfield(&self) -> u8 {
        let mut b = 0;
        if let Some(nft) = &self.nft {
            b |= HAS_NFT | nft.capability.to_u8();
            if !nft.commitment.is_empty() {
                b |= HAS_COMMITMENT_LENGTH;
            }
        }
        if self.amount != 0 {
            b |= HAS_AMOUNT;
        }
        b
    }

    /// The length of the encoded prefix, [`PREFIX_TOKEN`] included.
    pub fn encoded_len(&self) -> usize {
        let mut n = 34;
        if let Some(nft) = &self.nft
            && !nft.commitment.is_empty()
        {
            n += BtcVarInt(nft.commitment.len() as u64).len() + nft.commitment.len();
        }
        if self.amount != 0 {
            n += BtcVarInt(self.amount).len();
        }
        n
    }

    /// Streams the encoded prefix (the tokens must be valid).
    pub(crate) fn write(&self, put: &mut dyn FnMut(&[u8])) {
        let mut category = self.category;
        category.reverse();
        put(&[PREFIX_TOKEN]);
        put(&category);
        put(&[self.bitfield()]);
        if let Some(nft) = &self.nft
            && !nft.commitment.is_empty()
        {
            let (b, n) = BtcVarInt(nft.commitment.len() as u64).to_array();
            put(&b[..n]);
            put(nft.commitment);
        }
        if self.amount != 0 {
            let (b, n) = BtcVarInt(self.amount).to_array();
            put(&b[..n]);
        }
    }

    /// Writes the encoded prefix into `out`, returning its length
    /// ([`encoded_len`](Self::encoded_len)). Fails if the tokens are not
    /// valid (see [`validate`](Self::validate)) or `out` is too small.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.validate()?;
        let len = self.encoded_len();
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        let mut pos = 0;
        self.write(&mut |b| {
            out[pos..pos + b.len()].copy_from_slice(b);
            pos += b.len();
        });
        Ok(len)
    }

    /// The encoded prefix. Fails if the tokens are not valid (see
    /// [`validate`](Self::validate)).
    #[cfg(feature = "alloc")]
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut v = vec![0; self.encoded_len()];
        self.encode_to_slice(&mut v)?;
        Ok(v)
    }
}

/// Splits an output's script field into its tokens (if it starts with
/// [`PREFIX_TOKEN`]) and its locking bytecode.
///
/// A field starting with [`PREFIX_TOKEN`] whose prefix is invalid fails:
/// on Bitcoin Cash, a transaction creating such an output is invalid.
pub fn split_token_prefix(script: &[u8]) -> Result<(Option<TokenData<'_>>, &[u8]), Error> {
    if script.first() != Some(&PREFIX_TOKEN) {
        return Ok((None, script));
    }
    let (token, n) = TokenData::parse(script)?;
    Ok((Some(token), &script[n..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn category(v: &serde_json::Value) -> [u8; 32] {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    /// Every valid token prefix of the CHIP's test vectors parses to its
    /// data and encodes back to the same bytes. Source: bitjson/cashtokens
    /// `test-vectors/token-prefix-valid.json` at commit
    /// 41d2444c17bbfb456d4061953a3ed0e32161571b.
    #[test]
    fn chip_valid_vectors() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../testdata/token_prefix_valid.json")).unwrap();
        assert_eq!(vectors.len(), 62);
        for v in vectors {
            let prefix = hex::decode(v["prefix"].as_str().unwrap()).unwrap();
            let data = &v["data"];
            let (token, n) = TokenData::parse(&prefix).unwrap();
            assert_eq!(n, prefix.len(), "{}", v["prefix"]);
            assert_eq!(token.category, category(&data["category"]));
            let amount = data["amount"].as_str().map_or(0, |a| a.parse().unwrap());
            assert_eq!(token.amount, amount);
            let commitment;
            match data.get("nft") {
                None => assert_eq!(token.nft, None),
                Some(nft) => {
                    commitment = hex::decode(nft["commitment"].as_str().unwrap()).unwrap();
                    let cap = NftCapability::from_name(nft["capability"].as_str().unwrap());
                    assert_eq!(token.nft, Some(Nft::new(cap.unwrap(), &commitment)));
                }
            }
            assert_eq!(token.encoded_len(), prefix.len());
            let mut out = [0u8; 2100];
            let n = token.encode_to_slice(&mut out).unwrap();
            assert_eq!(out[..n], prefix[..]);

            // the locking bytecode follows the prefix
            let mut script = prefix.clone();
            script.extend_from_slice(&[0x51, 0x87]);
            let (t, bytecode) = split_token_prefix(&script).unwrap();
            assert_eq!((t, bytecode), (Some(token), &[0x51, 0x87][..]));
        }
    }

    /// Every invalid token prefix of the CHIP's test vectors is refused, for
    /// the reason the vector gives. Source: bitjson/cashtokens
    /// `test-vectors/token-prefix-invalid.json` at commit
    /// 41d2444c17bbfb456d4061953a3ed0e32161571b.
    #[test]
    fn chip_invalid_vectors() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../testdata/token_prefix_invalid.json")).unwrap();
        assert_eq!(vectors.len(), 55);
        for v in vectors {
            let prefix = hex::decode(v["prefix"].as_str().unwrap()).unwrap();
            let reason = v["error"].as_str().unwrap();
            let err = TokenData::parse(&prefix).unwrap_err();
            let want: &[Error] = if reason.contains("insufficient") {
                &[Error::Truncated]
            } else if reason.contains("not minimally") {
                &[Error::NonMinimal]
            } else if reason.contains("reserved bit") {
                &[Error::ReservedBit]
            } else if reason.contains("capability must be") {
                &[Error::InvalidCapability(prefix[33] & 0x0f)]
            } else if reason.contains("capability requires") {
                &[Error::CapabilityWithoutNft]
            } else if reason.contains("commitment requires") {
                &[Error::CommitmentWithoutNft]
            } else if reason.contains("at least one token") {
                &[Error::NoTokens]
            } else if reason.contains("commitment length must be greater") {
                &[Error::EmptyCommitment]
            } else if reason.contains("amount must be greater") {
                &[Error::ZeroAmount]
            } else if reason.contains("exceeds maximum") {
                &[Error::AmountTooLarge]
            } else if reason.contains("requires at least one byte") {
                // a CompactSize with no byte left
                &[Error::Truncated]
            } else {
                panic!("unclassified vector: {reason}");
            };
            assert!(want.contains(&err), "{reason}: {err:?}");
            assert!(split_token_prefix(&prefix).is_err());
        }
    }

    #[test]
    fn encode_rejects_invalid_tokens() {
        let mut out = [0u8; 64];
        let none = TokenData::fungible([1; 32], 0);
        assert_eq!(none.encode_to_slice(&mut out), Err(Error::NoTokens));
        let big = TokenData::fungible([1; 32], MAX_FT_AMOUNT + 1);
        assert_eq!(big.encode_to_slice(&mut out), Err(Error::AmountTooLarge));
        let ok = TokenData::nft([1; 32], NftCapability::Minting, b"ab").with_amount(1);
        assert_eq!(
            ok.encode_to_slice(&mut out[..37]),
            Err(Error::BufferTooSmall)
        );
        let n = ok.encode_to_slice(&mut out).unwrap();
        assert_eq!(n, 38);
        assert_eq!(TokenData::parse(&out[..n]), Ok((ok, n)));
        // a script without a prefix is all bytecode
        assert_eq!(split_token_prefix(&[0x51]), Ok((None, &[0x51][..])));
        assert_eq!(split_token_prefix(&[]), Ok((None, &[][..])));
        assert_eq!(TokenData::parse(&[0x51]), Err(Error::NotTokenPrefix));
    }
}
