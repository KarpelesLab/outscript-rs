//! SEP-23 StrKey: Stellar's base32 key and address strings.
//!
//! A strkey is RFC 4648 base32 (no padding) of a version byte, the key bytes
//! and a CRC16-XModem checksum (little-endian). Decoding is strict, as SEP-23
//! asks: the string must be upper-case, unpadded, of a length a byte string
//! can have, with zero unused trailing bits, a known version byte and the
//! exact payload length of its type, so that re-encoding the result yields
//! the same string.
//!
//! Spec and test vectors:
//! <https://github.com/stellar/stellar-protocol/blob/8b1533dd56e35ba1d2504c4a778bbae62eddf621/ecosystem/sep-0023.md>.

use core::fmt;
use core::str::FromStr;

pub use crate::Error;
use crate::InlineBytes;

/// The longest strkey, in characters: a signed payload with a 64-byte
/// payload (103 bytes).
pub const MAX_STRKEY_LEN: usize = 165;

/// The longest strkey, in bytes before base32 (version, 100 bytes of key
/// data and the checksum).
const MAX_BINARY_LEN: usize = 103;

const VERSION_ACCOUNT_ID: u8 = 6 << 3; // G
const VERSION_MUXED_ACCOUNT: u8 = 12 << 3; // M
const VERSION_SEED: u8 = 18 << 3; // S
const VERSION_PRE_AUTH_TX: u8 = 19 << 3; // T
const VERSION_HASH_X: u8 = 23 << 3; // X
const VERSION_SIGNED_PAYLOAD: u8 = 15 << 3; // P
const VERSION_CONTRACT: u8 = 2 << 3; // C
const VERSION_LIQUIDITY_POOL: u8 = 11 << 3; // L
const VERSION_CLAIMABLE_BALANCE: u8 = 1 << 3; // B
const VERSION_MUXED_CONTRACT: u8 = 22 << 3; // W

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// An ed25519 signed payload (`P...`, CAP-40): a public key and a payload
/// of 1 to 64 bytes that its signature must cover.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SignedPayload {
    /// The ed25519 public key.
    pub ed25519: [u8; 32],
    payload: InlineBytes<64>,
}

impl SignedPayload {
    /// A signed payload; fails with [`Error::InvalidLength`] unless the
    /// payload has 1 to 64 bytes.
    pub fn new(ed25519: [u8; 32], payload: &[u8]) -> Result<Self, Error> {
        if payload.is_empty() {
            return Err(Error::InvalidLength);
        }
        let payload = InlineBytes::from_slice(payload).ok_or(Error::InvalidLength)?;
        Ok(SignedPayload { ed25519, payload })
    }

    /// The payload.
    pub fn payload(&self) -> &[u8] {
        self.payload.as_bytes()
    }
}

/// A decoded strkey.
///
/// The `S...` seed is a secret: its [`Debug`](fmt::Debug) output hides it,
/// but [`Display`](fmt::Display) writes it out.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StrKey {
    /// `G...`: an account id, an ed25519 public key.
    AccountId([u8; 32]),
    /// `S...`: an ed25519 secret seed (the RFC 8032 private key).
    Seed([u8; 32]),
    /// `M...`: a multiplexed account, an ed25519 public key with a 64-bit id.
    MuxedAccount {
        /// The ed25519 public key.
        ed25519: [u8; 32],
        /// The id.
        id: u64,
    },
    /// `T...`: a pre-authorized transaction hash.
    PreAuthTx([u8; 32]),
    /// `X...`: the SHA-256 hash of a hash-x signer's preimage.
    HashX([u8; 32]),
    /// `P...`: an ed25519 signed payload.
    SignedPayload(SignedPayload),
    /// `C...`: a contract id.
    Contract([u8; 32]),
    /// `L...`: a liquidity pool id.
    LiquidityPool([u8; 32]),
    /// `B...`: a claimable balance id (version 0, the only one).
    ClaimableBalance([u8; 32]),
    /// `W...`: a multiplexed contract, a contract id with a 64-bit id.
    MuxedContract {
        /// The contract id.
        contract: [u8; 32],
        /// The id.
        id: u64,
    },
}

impl fmt::Debug for StrKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StrKey::Seed(_) => f.write_str("Seed(..)"),
            _ => {
                let mut buf = [0u8; MAX_STRKEY_LEN];
                let n = self.encode_to_slice(&mut buf).map_err(|_| fmt::Error)?;
                // ASCII by construction
                let s = core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?;
                write!(f, "StrKey({s})")
            }
        }
    }
}

/// CRC16-XModem (polynomial 0x1021, initial value 0).
pub fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn base32_encode(data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let n = (data.len() * 8).div_ceil(5);
    if out.len() < n {
        return Err(Error::BufferTooSmall);
    }
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut o = 0;
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out[o] = ALPHABET[((acc >> bits) & 31) as usize];
            o += 1;
        }
    }
    if bits > 0 {
        out[o] = ALPHABET[((acc << (5 - bits)) & 31) as usize];
        o += 1;
    }
    Ok(o)
}

/// Strict unpadded upper-case base32 decoding: rejects other characters,
/// lengths no byte string encodes to (1, 3 or 6 mod 8) and nonzero unused
/// trailing bits.
fn base32_decode(text: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    if matches!(text.len() % 8, 1 | 3 | 6) {
        return Err(Error::InvalidLength);
    }
    let n = text.len() * 5 / 8;
    if out.len() < n {
        return Err(Error::InvalidLength);
    }
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut o = 0;
    for &c in text {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(Error::InvalidAddress),
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[o] = (acc >> bits) as u8;
            o += 1;
        }
    }
    if acc & ((1 << bits) - 1) != 0 {
        return Err(Error::NonCanonical);
    }
    Ok(o)
}

impl StrKey {
    pub(crate) fn version(&self) -> u8 {
        match self {
            StrKey::AccountId(_) => VERSION_ACCOUNT_ID,
            StrKey::Seed(_) => VERSION_SEED,
            StrKey::MuxedAccount { .. } => VERSION_MUXED_ACCOUNT,
            StrKey::PreAuthTx(_) => VERSION_PRE_AUTH_TX,
            StrKey::HashX(_) => VERSION_HASH_X,
            StrKey::SignedPayload(_) => VERSION_SIGNED_PAYLOAD,
            StrKey::Contract(_) => VERSION_CONTRACT,
            StrKey::LiquidityPool(_) => VERSION_LIQUIDITY_POOL,
            StrKey::ClaimableBalance(_) => VERSION_CLAIMABLE_BALANCE,
            StrKey::MuxedContract { .. } => VERSION_MUXED_CONTRACT,
        }
    }

    /// Writes the binary form (version, key data, checksum) into `buf`,
    /// returning its length.
    fn to_binary(self, buf: &mut [u8; MAX_BINARY_LEN]) -> usize {
        buf[0] = self.version();
        let mut n = 1;
        let mut put = |data: &[u8], n: &mut usize| {
            buf[*n..*n + data.len()].copy_from_slice(data);
            *n += data.len();
        };
        match &self {
            StrKey::AccountId(k)
            | StrKey::Seed(k)
            | StrKey::PreAuthTx(k)
            | StrKey::HashX(k)
            | StrKey::Contract(k)
            | StrKey::LiquidityPool(k) => put(k, &mut n),
            StrKey::ClaimableBalance(k) => {
                put(&[0], &mut n);
                put(k, &mut n);
            }
            StrKey::MuxedAccount { ed25519: k, id } | StrKey::MuxedContract { contract: k, id } => {
                put(k, &mut n);
                put(&id.to_be_bytes(), &mut n);
            }
            StrKey::SignedPayload(sp) => {
                let p = sp.payload();
                put(&sp.ed25519, &mut n);
                put(&(p.len() as u32).to_be_bytes(), &mut n);
                put(p, &mut n);
                put(&[0u8; 3][..(4 - p.len() % 4) % 4], &mut n);
            }
        }
        let crc = crc16_xmodem(&buf[..n]);
        buf[n..n + 2].copy_from_slice(&crc.to_le_bytes());
        n + 2
    }

    /// Encodes the strkey into `out` (ASCII), returning the number of bytes
    /// written. [`MAX_STRKEY_LEN`] bytes always suffice.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut bin = [0u8; MAX_BINARY_LEN];
        let n = self.to_binary(&mut bin);
        base32_encode(&bin[..n], out)
    }

    /// Decodes a strkey of any type.
    ///
    /// Fails with [`Error::InvalidLength`] for a length no strkey (or no
    /// byte string) has, [`Error::InvalidAddress`] for a character outside
    /// the upper-case base32 alphabet (`=` padding included),
    /// [`Error::NonCanonical`] for nonzero unused trailing bits,
    /// [`Error::BadChecksum`], [`Error::UnsupportedAddressVersion`] for an
    /// unknown version byte (type or algorithm), and [`Error::InvalidData`]
    /// for a malformed signed payload or claimable balance.
    pub fn decode(s: &str) -> Result<StrKey, Error> {
        let text = s.as_bytes();
        if text.len() > MAX_STRKEY_LEN {
            return Err(Error::InvalidLength);
        }
        let mut bin = [0u8; MAX_BINARY_LEN];
        let n = base32_decode(text, &mut bin)?;
        if n < 3 {
            return Err(Error::InvalidLength);
        }
        let (body, crc) = bin[..n].split_at(n - 2);
        if crc16_xmodem(body) != u16::from_le_bytes([crc[0], crc[1]]) {
            return Err(Error::BadChecksum);
        }
        let (version, data) = (body[0], &body[1..]);
        let key32 = |d: &[u8]| -> Result<[u8; 32], Error> {
            d.try_into().map_err(|_| Error::InvalidLength)
        };
        let muxed = |d: &[u8]| -> Result<([u8; 32], u64), Error> {
            if d.len() != 40 {
                return Err(Error::InvalidLength);
            }
            let id = u64::from_be_bytes(d[32..].try_into().expect("8 bytes"));
            Ok((key32(&d[..32])?, id))
        };
        Ok(match version {
            VERSION_ACCOUNT_ID => StrKey::AccountId(key32(data)?),
            VERSION_SEED => StrKey::Seed(key32(data)?),
            VERSION_PRE_AUTH_TX => StrKey::PreAuthTx(key32(data)?),
            VERSION_HASH_X => StrKey::HashX(key32(data)?),
            VERSION_CONTRACT => StrKey::Contract(key32(data)?),
            VERSION_LIQUIDITY_POOL => StrKey::LiquidityPool(key32(data)?),
            VERSION_CLAIMABLE_BALANCE => {
                if data.len() != 33 {
                    return Err(Error::InvalidLength);
                }
                if data[0] != 0 {
                    return Err(Error::InvalidData);
                }
                StrKey::ClaimableBalance(key32(&data[1..])?)
            }
            VERSION_MUXED_ACCOUNT => {
                let (ed25519, id) = muxed(data)?;
                StrKey::MuxedAccount { ed25519, id }
            }
            VERSION_MUXED_CONTRACT => {
                let (contract, id) = muxed(data)?;
                StrKey::MuxedContract { contract, id }
            }
            VERSION_SIGNED_PAYLOAD => {
                if !(32 + 4 + 4..=32 + 4 + 64).contains(&data.len()) {
                    return Err(Error::InvalidLength);
                }
                let len = u32::from_be_bytes(data[32..36].try_into().expect("4 bytes")) as usize;
                if len == 0 || len > 64 || 36 + len.next_multiple_of(4) != data.len() {
                    return Err(Error::InvalidData);
                }
                if data[36 + len..].iter().any(|&b| b != 0) {
                    return Err(Error::InvalidData);
                }
                StrKey::SignedPayload(SignedPayload::new(
                    key32(&data[..32])?,
                    &data[36..36 + len],
                )?)
            }
            v => return Err(Error::UnsupportedAddressVersion(v)),
        })
    }
}

impl fmt::Display for StrKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; MAX_STRKEY_LEN];
        let n = self.encode_to_slice(&mut buf).map_err(|_| fmt::Error)?;
        f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?)
    }
}

impl FromStr for StrKey {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        StrKey::decode(s)
    }
}

/// Decodes a `G...` account id into its ed25519 public key. Any other
/// strkey type fails with [`Error::UnsupportedAddressVersion`].
pub fn decode_account_id(s: &str) -> Result<[u8; 32], Error> {
    match StrKey::decode(s)? {
        StrKey::AccountId(k) => Ok(k),
        other => Err(Error::UnsupportedAddressVersion(other.version())),
    }
}

/// Encodes an ed25519 public key as a `G...` account id into `out`,
/// returning the 56 bytes written.
pub fn encode_account_id_to_slice(pubkey: &[u8; 32], out: &mut [u8]) -> Result<usize, Error> {
    StrKey::AccountId(*pubkey).encode_to_slice(out)
}
