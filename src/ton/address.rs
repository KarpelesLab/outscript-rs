//! TON account addresses: the raw form `workchain:hex` and the
//! user-friendly base64 form, both directions, without a heap.
//!
//! An address is a workchain (`0` for the basechain, `-1` for the
//! masterchain) and the 32-byte hash of the account's `StateInit`. The
//! user-friendly form is 36 bytes in base64 (48 characters, url-safe
//! `-_` or standard `+/`): a tag byte (`0x11` bounceable, `0x51`
//! non-bounceable, `| 0x80` for testnet-only), the workchain as a signed
//! byte, the hash and the CRC16-XModem of those 34 bytes, big-endian.
//!
//! Decoding is strict: a raw address has a decimal workchain without
//! leading zeros or `+` and exactly 64 hex digits; a user-friendly one
//! has exactly 48 characters from one of the two alphabets (never a mix),
//! a known tag and a matching checksum.
//!
//! Format: <https://docs.ton.org/learn/overviews/addresses>, and the
//! `Address` of ton-core
//! (<https://github.com/ton-org/ton-core/blob/5aa5d6deb7f68b488563ca92c713c525605b7d5d/src/address/Address.ts>).

use core::fmt;
use core::str::FromStr;

pub use crate::Error;

/// The length of a user-friendly address, in characters.
pub const FRIENDLY_LEN: usize = 48;
/// The longest raw address, in characters (`-128:` and 64 hex digits).
pub const MAX_RAW_LEN: usize = 69;

const TAG_BOUNCEABLE: u8 = 0x11;
const TAG_NON_BOUNCEABLE: u8 = 0x51;
const TAG_TESTNET: u8 = 0x80;

const STD_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// CRC16-XModem (polynomial 0x1021, initial value 0), the checksum of a
/// user-friendly address.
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

/// A standard (`addr_std`) account address: a workchain and a 32-byte
/// account id.
///
/// [`Display`](fmt::Display) writes the raw form (`0:` and 64 lowercase
/// hex digits); [`FromStr`] reads either form (dropping the flags of a
/// user-friendly one, see [`FriendlyAddress`] to keep them).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Address {
    /// The workchain: `0` for the basechain, `-1` for the masterchain.
    pub workchain: i8,
    /// The account id: the hash of the account's initial `StateInit`.
    pub hash: [u8; 32],
}

impl Address {
    /// The basechain.
    pub const BASECHAIN: i8 = 0;
    /// The masterchain.
    pub const MASTERCHAIN: i8 = -1;

    /// An address.
    pub const fn new(workchain: i8, hash: [u8; 32]) -> Self {
        Address { workchain, hash }
    }

    /// Parses the raw form `workchain:hex`: a decimal workchain in the
    /// `i8` range (no `+`, no leading zeros, no `-0`) and exactly 64 hex
    /// digits (either case). Fails with [`Error::InvalidAddress`].
    pub fn from_raw(s: &str) -> Result<Self, Error> {
        let (wc, hex) = s.split_once(':').ok_or(Error::InvalidAddress)?;
        let workchain = parse_workchain(wc)?;
        let hex = hex.as_bytes();
        if hex.len() != 64 {
            return Err(Error::InvalidAddress);
        }
        let mut hash = [0u8; 32];
        for (i, pair) in hex.chunks(2).enumerate() {
            hash[i] = (hex_val(pair[0])? << 4) | hex_val(pair[1])?;
        }
        Ok(Address { workchain, hash })
    }

    /// Parses a user-friendly or a raw address, keeping only the address
    /// (see [`FriendlyAddress::parse`] for the flags).
    pub fn parse(s: &str) -> Result<Self, Error> {
        if s.len() == FRIENDLY_LEN && !s.contains(':') {
            Ok(FriendlyAddress::parse(s)?.address)
        } else {
            Self::from_raw(s)
        }
    }

    /// Writes the raw form (`0:` and 64 lowercase hex digits) into `buf`,
    /// returning it as a `&str`.
    pub fn to_raw_str<'a>(&self, buf: &'a mut [u8; MAX_RAW_LEN]) -> &'a str {
        let mut n = 0;
        let wc = self.workchain as i16;
        if wc < 0 {
            buf[n] = b'-';
            n += 1;
        }
        let mut digits = [0u8; 3];
        let mut v = wc.unsigned_abs();
        let mut d = 0;
        loop {
            digits[d] = b'0' + (v % 10) as u8;
            d += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for i in (0..d).rev() {
            buf[n] = digits[i];
            n += 1;
        }
        buf[n] = b':';
        n += 1;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for b in self.hash {
            buf[n] = HEX[(b >> 4) as usize];
            buf[n + 1] = HEX[(b & 15) as usize];
            n += 2;
        }
        core::str::from_utf8(&buf[..n]).expect("ASCII")
    }

    /// The user-friendly form of this address with the given flags.
    pub const fn to_friendly(self, bounceable: bool, testnet: bool) -> FriendlyAddress {
        FriendlyAddress {
            address: self,
            bounceable,
            testnet,
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; MAX_RAW_LEN];
        f.write_str(self.to_raw_str(&mut buf))
    }
}

impl FromStr for Address {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        Address::parse(s)
    }
}

/// A user-friendly address: an [`Address`] with its bounceable and
/// testnet-only flags.
///
/// [`Display`](fmt::Display) writes the url-safe base64 form, as wallets
/// show it (`EQ...` bounceable, `UQ...` non-bounceable, `kQ...`/`0Q...` on
/// testnet).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FriendlyAddress {
    /// The address.
    pub address: Address,
    /// Whether funds sent to it should bounce back if the account cannot
    /// take them (smart contracts); wallets are shown non-bounceable.
    pub bounceable: bool,
    /// Whether the address is meant for the testnet only.
    pub testnet: bool,
}

impl FriendlyAddress {
    /// A user-friendly address.
    pub const fn new(address: Address, bounceable: bool, testnet: bool) -> Self {
        FriendlyAddress {
            address,
            bounceable,
            testnet,
        }
    }

    /// The 36 bytes behind the base64: tag, workchain, hash and checksum.
    pub fn to_bytes(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        let mut tag = if self.bounceable {
            TAG_BOUNCEABLE
        } else {
            TAG_NON_BOUNCEABLE
        };
        if self.testnet {
            tag |= TAG_TESTNET;
        }
        out[0] = tag;
        out[1] = self.address.workchain as u8;
        out[2..34].copy_from_slice(&self.address.hash);
        let crc = crc16_xmodem(&out[..34]);
        out[34..].copy_from_slice(&crc.to_be_bytes());
        out
    }

    /// Decodes the 36 bytes behind the base64, checking the tag and the
    /// checksum.
    pub fn from_bytes(bytes: &[u8; 36]) -> Result<Self, Error> {
        let crc = crc16_xmodem(&bytes[..34]);
        if bytes[34..] != crc.to_be_bytes() {
            return Err(Error::BadChecksum);
        }
        let mut tag = bytes[0];
        let testnet = tag & TAG_TESTNET != 0;
        tag &= !TAG_TESTNET;
        let bounceable = match tag {
            TAG_BOUNCEABLE => true,
            TAG_NON_BOUNCEABLE => false,
            _ => return Err(Error::InvalidAddress),
        };
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[2..34]);
        Ok(FriendlyAddress {
            address: Address::new(bytes[1] as i8, hash),
            bounceable,
            testnet,
        })
    }

    /// Parses the 48-character base64 form, url-safe (`-_`) or standard
    /// (`+/`), but not a mix of both. Fails with [`Error::InvalidAddress`]
    /// for a bad length, character or tag, and with [`Error::BadChecksum`].
    pub fn parse(s: &str) -> Result<Self, Error> {
        let s = s.as_bytes();
        if s.len() != FRIENDLY_LEN {
            return Err(Error::InvalidAddress);
        }
        let url = s.iter().any(|&c| c == b'-' || c == b'_');
        let std = s.iter().any(|&c| c == b'+' || c == b'/');
        if url && std {
            return Err(Error::InvalidAddress);
        }
        let mut bytes = [0u8; 36];
        for (chunk, out) in s.chunks(4).zip(bytes.chunks_mut(3)) {
            let mut v = 0u32;
            for &c in chunk {
                v = (v << 6) | b64_val(c).ok_or(Error::InvalidAddress)?;
            }
            out.copy_from_slice(&v.to_be_bytes()[1..]);
        }
        Self::from_bytes(&bytes)
    }

    /// Writes the base64 form into `buf`, url-safe (`-_`, as wallets show
    /// it) or standard (`+/`), returning it as a `&str`.
    pub fn to_str<'a>(&self, url_safe: bool, buf: &'a mut [u8; FRIENDLY_LEN]) -> &'a str {
        let alphabet = if url_safe { URL_ALPHABET } else { STD_ALPHABET };
        let bytes = self.to_bytes();
        for (chunk, out) in bytes.chunks(3).zip(buf.chunks_mut(4)) {
            let v = (chunk[0] as u32) << 16 | (chunk[1] as u32) << 8 | chunk[2] as u32;
            for (i, o) in out.iter_mut().enumerate() {
                *o = alphabet[((v >> (18 - 6 * i)) & 63) as usize];
            }
        }
        core::str::from_utf8(buf).expect("ASCII")
    }
}

impl fmt::Display for FriendlyAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; FRIENDLY_LEN];
        f.write_str(self.to_str(true, &mut buf))
    }
}

impl FromStr for FriendlyAddress {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        FriendlyAddress::parse(s)
    }
}

impl From<FriendlyAddress> for Address {
    fn from(f: FriendlyAddress) -> Address {
        f.address
    }
}

fn parse_workchain(s: &str) -> Result<i8, Error> {
    let (neg, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s),
    };
    let d = digits.as_bytes();
    if d.is_empty() || d.len() > 3 || !d.iter().all(u8::is_ascii_digit) {
        return Err(Error::InvalidAddress);
    }
    if d[0] == b'0' && (d.len() > 1 || neg) {
        return Err(Error::InvalidAddress);
    }
    let mut v: i16 = 0;
    for &c in d {
        v = v * 10 + (c - b'0') as i16;
    }
    if neg {
        v = -v;
    }
    i8::try_from(v).map_err(|_| Error::InvalidAddress)
}

fn hex_val(c: u8) -> Result<u8, Error> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(Error::InvalidAddress),
    }
}

fn b64_val(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    } as u32)
}
