//! Address parsing and encoding across Bitcoin-family, EVM, Tron, Massa and
//! Solana networks (port of `address.go`, `eip55.go`).

pub use crate::Error;

use purecrypto::hash::{Digest, Sha256};

use crate::base58;
#[cfg(feature = "bitcoin")]
use crate::bech32;
#[cfg(any(feature = "bitcoin", feature = "massa"))]
use crate::hash::dsha256;
#[cfg(feature = "evm")]
use crate::hash::keccak256_once;
use crate::hash::sha256_once;
use crate::script::ScriptBytes;
#[cfg(feature = "tron")]
use crate::tron::ADDRESS_PREFIX as TRON_ADDRESS_PREFIX;

#[cfg(feature = "alloc")]
use crate::out::Out;
#[cfg(feature = "alloc")]
use crate::prelude::*;

/// An upper bound on the length of any address [`encode_address_to_slice`]
/// produces for a built-in format (a Cardano base address is the longest).
pub const MAX_ADDRESS_LEN: usize = 108;

/// base58check versions of P2PKH and P2SH addresses for a network.
#[cfg(feature = "bitcoin")]
fn base58_versions(network: &str) -> Option<(u8, u8)> {
    Some(match network {
        "litecoin" => (0x30, 0x32),
        "namecoin" => (0x34, 0x0d),
        "dogecoin" => (0x1e, 0x16),
        "monacoin" => (0x32, 0x37),
        "electraproto" => (0x37, 0x89),
        "dash" => (0x4c, 0x10),
        // testnet3, testnet4, signet and regtest share one pair of versions
        "bitcoin-testnet" | "bitcoin-regtest" => (0x6f, 0xc4),
        "bitcoin" => (0x00, 0x05),
        _ => return None,
    })
}

/// The segwit human-readable part for a network.
///
/// `bitcoin-testnet` covers every public test network (testnet3, testnet4
/// and signet all use `tb`); Bitcoin Core's regtest has its own part,
/// `bcrt`, so it is the separate network `bitcoin-regtest`.
///
/// Every network listed here encodes and decodes witness versions 0 to 16,
/// `p2tr` included: BIP-350 defines bech32m for every human-readable part,
/// and the address is only an encoding of the output script. Whether a
/// chain gives a v1 (or later) output its taproot meaning is a consensus
/// matter the codec cannot know; [`formats_per_network`] lists `p2tr` only
/// for the networks where it is active.
///
/// [`formats_per_network`]: crate::script::formats_per_network
#[cfg(feature = "bitcoin")]
fn segwit_hrp(network: &str) -> Option<&'static str> {
    Some(match network {
        "litecoin" => "ltc",
        "namecoin" => "nc",
        "bitcoin" => "bc",
        "bitcoin-testnet" => "tb",
        "bitcoin-regtest" => "bcrt",
        "monacoin" => "mona",
        "electraproto" => "ep",
        _ => return None,
    })
}

/// The witness version and program of a native segwit output script
/// (BIP-141): a version opcode (`OP_0`, or `OP_1` to `OP_16`) followed by a
/// single direct push of 2 to 40 bytes that ends the script.
///
/// Version 0 programs other than 20 or 32 bytes are returned too: they are
/// witness programs that no address can carry.
#[cfg(feature = "bitcoin")]
pub(crate) fn witness_program(script: &[u8]) -> Option<(u8, &[u8])> {
    match script {
        [op @ (0x00 | 0x51..=0x60), len @ 2..=40, program @ ..]
            if program.len() == *len as usize =>
        {
            Some((op.saturating_sub(0x50), program))
        }
        _ => None,
    }
}

/// Writes `prefix` followed by the base58 of `data || dsha256(data)[..4]`.
#[cfg(feature = "massa")]
fn prefixed_base58check(prefix: &[u8], data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let chk = dsha256(data);
    let body = out.get_mut(prefix.len()..).ok_or(Error::BufferTooSmall)?;
    let n =
        base58::encode_iter_to_slice(data.iter().copied().chain(chk[..4].iter().copied()), body)?;
    out[..prefix.len()].copy_from_slice(prefix);
    Ok(prefix.len() + n)
}

/// Renders the human-readable address of an output script into `out`,
/// returning the number of (ASCII) bytes written.
///
/// `format` is the script's format name (as produced by
/// [`generate_script`](crate::script::generate_script); anything after a `:`
/// is ignored, so `p2sh:p2wpkh` renders as `p2sh`), `script` its bytes, and
/// `network` selects the encoding where a format is shared between chains
/// (e.g. `bitcoin`, `litecoin`, `bitcoin-cash`, `cardano-testnet`).
/// [`MAX_ADDRESS_LEN`] bytes always suffice for built-in formats. Formats of
/// chains that are not enabled fail with [`Error::UnsupportedFormat`].
///
/// `witness_unknown` is a native segwit output of a version and length with
/// no named format (witness version 1 with a program other than 32 bytes,
/// or versions 2 to 16, programs of 2 to 40 bytes): it renders as the
/// BIP-350 bech32m address of its network, as `guess_out` and the address
/// decoder name it. No version beyond 1 is defined on any network, so
/// funds sent to such an address can be taken by anyone until a soft fork
/// gives it a meaning; BIP-350 still asks wallets to accept them as
/// recipients, for forward compatibility.
#[cfg_attr(
    not(any(feature = "bitcoin", feature = "cardano", feature = "zcash")),
    allow(unused_variables)
)]
pub fn encode_address_to_slice(
    format: &str,
    script: &[u8],
    network: &str,
    out: &mut [u8],
) -> Result<usize, Error> {
    let base = format.split_once(':').map_or(format, |(b, _)| b);
    match base {
        #[cfg(feature = "solana")]
        "solana" => Ok(base58::encode_to_slice(script, out)?),
        #[cfg(feature = "cardano")]
        "cardano" => crate::cardano::cardano_address_from_raw_to_slice(script, network, out),
        #[cfg(feature = "evm")]
        "eth" | "evm" => {
            if script.len() != 20 {
                return Err(Error::InvalidScript);
            }
            eip55_to_slice(script, out).ok_or(Error::BufferTooSmall)
        }
        #[cfg(feature = "tron")]
        "tron" => match script {
            [TRON_ADDRESS_PREFIX, hash @ ..] if hash.len() == 20 => {
                Ok(encode_base58_addr_to_slice(TRON_ADDRESS_PREFIX, hash, out)?)
            }
            _ => Err(Error::InvalidScript),
        },
        #[cfg(feature = "massa")]
        "massa_pubkey" => prefixed_base58check(b"P", script, out),
        #[cfg(feature = "massa")]
        "massa" => match script.split_first() {
            Some((0, rest)) => prefixed_base58check(b"AU", rest, out),
            Some((1, rest)) => prefixed_base58check(b"AS", rest, out),
            _ => Err(Error::InvalidScript),
        },
        #[cfg(feature = "zcash")]
        "p2pkh" | "p2sh" if network.starts_with("zcash") => {
            let (p2sh, hash) = match script {
                [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => (false, hash),
                [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => (true, hash),
                _ => return Err(Error::InvalidScript),
            };
            crate::zcash::encode_to_slice(p2sh, hash, network, out)
        }
        #[cfg(feature = "bitcoin")]
        "p2pkh" | "p2pukh" | "p2sh" => {
            // The script must be the exact template of the claimed format.
            let p2sh = base == "p2sh";
            let hash = match script {
                [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if !p2sh && hash.len() == 20 => hash,
                [0xa9, 0x14, hash @ .., 0x87] if p2sh && hash.len() == 20 => hash,
                _ => return Err(Error::InvalidScript),
            };
            if matches!(network, "bitcoin-cash" | "bitcoincash") {
                return Ok(bech32::cashaddr_encode_to_slice(
                    "bitcoincash:",
                    p2sh as u8,
                    hash,
                    out,
                )?);
            }
            let (pkh, sh) = base58_versions(network).ok_or(Error::UnsupportedNetwork)?;
            Ok(encode_base58_addr_to_slice(
                if p2sh { sh } else { pkh },
                hash,
                out,
            )?)
        }
        #[cfg(feature = "bitcoin")]
        "p2wpkh" | "p2wsh" | "p2tr" => {
            // The script must be the exact template of the claimed format:
            // the witness version opcode and one push of the right length.
            let hash = match (base, script) {
                ("p2wpkh", [0x00, 0x14, hash @ ..]) if hash.len() == 20 => hash,
                ("p2wsh", [0x00, 0x20, hash @ ..]) if hash.len() == 32 => hash,
                ("p2tr", [0x51, 0x20, hash @ ..]) if hash.len() == 32 => hash,
                _ => return Err(Error::InvalidScript),
            };
            // p2tr is v1 on every segwit network: see `segwit_hrp`
            let version = if base == "p2tr" { 1 } else { 0 };
            let hrp = segwit_hrp(network).ok_or(Error::UnsupportedNetwork)?;
            Ok(bech32::segwit_addr_encode_to_slice(
                hrp, version, hash, out,
            )?)
        }
        #[cfg(feature = "bitcoin")]
        "witness_unknown" => match witness_program(script) {
            // v0 has its own formats (and no other lengths), v1 with 32
            // bytes is p2tr: the formats do not overlap
            Some((version, program)) if version >= 1 && !(version == 1 && program.len() == 32) => {
                let hrp = segwit_hrp(network).ok_or(Error::UnsupportedNetwork)?;
                Ok(bech32::segwit_addr_encode_to_slice(
                    hrp, version, program, out,
                )?)
            }
            _ => Err(Error::InvalidScript),
        },
        _ => Err(Error::UnsupportedFormat),
    }
}

/// Writes the EIP-55 checksummed hex address (`0x...`) for the 20-byte `addr`
/// into `out`, returning the number of (ASCII) bytes written (always 42).
///
/// Returns `None` if `addr` is not exactly 20 bytes or `out` is shorter than
/// 42 bytes.
#[cfg(feature = "evm")]
pub fn eip55_to_slice(addr: &[u8], out: &mut [u8]) -> Option<usize> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // The checksum takes one nibble of a 32-byte digest per hex digit, and an
    // EVM address is 20 bytes: nothing else has an EIP-55 form.
    if addr.len() != 20 {
        return None;
    }
    let len = 2 + addr.len() * 2;
    let out = out.get_mut(..len)?;
    out[0] = b'0';
    out[1] = b'x';
    for (i, &b) in addr.iter().enumerate() {
        out[2 + 2 * i] = HEX[(b >> 4) as usize];
        out[3 + 2 * i] = HEX[(b & 0xf) as usize];
    }
    // The checksum hashes the lower-case hex digits.
    let hash = keccak256_once(&out[2..]);
    for (i, c) in out[2..].iter_mut().enumerate() {
        let hash_byte = hash[i / 2];
        let nibble = if i % 2 == 0 {
            hash_byte >> 4
        } else {
            hash_byte & 0xf
        };
        if *c > b'9' && nibble > 7 {
            *c -= 32;
        }
    }
    Some(len)
}

/// Computes the EIP-55 checksummed hex address (`0x...`) for a 20-byte address.
///
/// EIP-55 is only defined for 20-byte addresses: any other length yields an
/// empty string (use [`eip55_to_slice`] to tell the cases apart).
#[cfg(all(feature = "alloc", feature = "evm"))]
pub fn eip55(addr: &[u8]) -> String {
    let mut buf = [0u8; 42];
    match eip55_to_slice(addr, &mut buf) {
        Some(n) => String::from_utf8(buf[..n].to_vec()).expect("hex output is ASCII"),
        None => String::new(),
    }
}

/// Writes a base58check address built from a version byte and payload into
/// `out`, returning the number of (ASCII) bytes written.
/// [`base58::encoded_len_bound`]`(payload.len() + 5)` bytes always suffice
/// (35 for a standard 20-byte hash).
pub fn encode_base58_addr_to_slice(
    version: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, base58::Error> {
    let mut h = Sha256::new();
    h.update(&[version]);
    h.update(payload);
    let chk = sha256_once(&h.finalize());
    let data = core::iter::once(version)
        .chain(payload.iter().copied())
        .chain(chk[..4].iter().copied());
    base58::encode_iter_to_slice(data, out)
}

/// Builds a base58check address from a version byte and payload.
#[cfg(feature = "alloc")]
pub fn encode_base58_addr(version: u8, buf: &[u8]) -> String {
    let mut out = vec![0u8; base58::encoded_len_bound(buf.len() + 5)];
    let n = encode_base58_addr_to_slice(version, buf, &mut out).expect("buffer sized by bound");
    out.truncate(n);
    String::from_utf8(out).expect("base58 output is ASCII")
}

/// An address decoded without allocating: the output script it pays to, its
/// format name and the networks it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedAddress {
    /// Format name, e.g. "p2pkh", "p2wsh", "eth", "cardano".
    pub format: &'static str,
    /// The output script (for EVM, Tron, Massa, Solana and Cardano: the raw
    /// address payload, as produced by [`generate_script`](crate::script::generate_script)).
    pub script: ScriptBytes,
    /// The networks the address is valid on.
    pub networks: &'static [&'static str],
}

impl DecodedAddress {
    #[cfg_attr(
        not(any(
            feature = "bitcoin",
            feature = "evm",
            feature = "solana",
            feature = "cardano",
            feature = "massa",
            feature = "zcash",
            feature = "tron"
        )),
        allow(dead_code)
    )]
    pub(crate) fn new(
        format: &'static str,
        parts: &[&[u8]],
        networks: &'static [&'static str],
    ) -> Self {
        let mut script = ScriptBytes::new();
        for p in parts {
            script
                .extend_from_slice(p)
                .expect("decoded payload fits a script buffer");
        }
        DecodedAddress {
            format,
            script,
            networks,
        }
    }
}

#[cfg(feature = "alloc")]
impl From<DecodedAddress> for Out {
    fn from(a: DecodedAddress) -> Out {
        Out::make(a.format, a.script.to_vec(), a.networks)
    }
}

/// The network of a segwit human-readable part (matched case-insensitively,
/// as an all-upper-case address is valid) and its canonical lower-case form.
#[cfg(feature = "bitcoin")]
fn segwit_network(hrp: &str) -> Option<(&'static str, &'static str)> {
    const KNOWN: [(&str, &str); 7] = [
        ("ltc", "litecoin"),
        ("nc", "namecoin"),
        ("bc", "bitcoin"),
        ("tb", "bitcoin-testnet"),
        ("bcrt", "bitcoin-regtest"),
        ("mona", "monacoin"),
        ("ep", "electraproto"),
    ];
    KNOWN
        .iter()
        .copied()
        .find(|(known, _)| known.eq_ignore_ascii_case(hrp))
}

/// The single-network flag list for a known network name.
#[cfg(feature = "bitcoin")]
fn network_flags(net: &str) -> &'static [&'static str] {
    match net {
        "bitcoin" => &["bitcoin"],
        "bitcoin-cash" => &["bitcoin-cash"],
        "bitcoin-testnet" => &["bitcoin-testnet"],
        "bitcoin-regtest" => &["bitcoin-regtest"],
        "litecoin" => &["litecoin"],
        "namecoin" => &["namecoin"],
        "dogecoin" => &["dogecoin"],
        "monacoin" => &["monacoin"],
        "electraproto" => &["electraproto"],
        "dash" => &["dash"],
        _ => &[],
    }
}

#[cfg(feature = "evm")]
fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes an EVM (`0x...`) address. Mixed-case addresses must carry a valid
/// EIP-55 checksum.
#[cfg(feature = "evm")]
pub fn decode_evm_address(address: &str) -> Result<DecodedAddress, Error> {
    let digits = address
        .strip_prefix("0x")
        .filter(|d| d.len() == 40)
        .ok_or(Error::InvalidAddress)?
        .as_bytes();
    let mut addr = [0u8; 20];
    for (i, pair) in digits.as_chunks::<2>().0.iter().enumerate() {
        let (hi, lo) = hex_nibble(pair[0])
            .zip(hex_nibble(pair[1]))
            .ok_or(Error::InvalidAddress)?;
        addr[i] = (hi << 4) | lo;
    }
    if address.bytes().any(|b| b.is_ascii_uppercase()) {
        let mut checksummed = [0u8; 42];
        eip55_to_slice(&addr, &mut checksummed);
        if checksummed != address.as_bytes() {
            return Err(Error::BadChecksum);
        }
    }
    Ok(DecodedAddress::new("eth", &[&addr], &["evm"]))
}

#[cfg(feature = "bitcoin")]
fn p2pkh(hash: &[u8], networks: &'static [&'static str]) -> DecodedAddress {
    DecodedAddress::new(
        "p2pkh",
        &[&[0x76, 0xa9, 0x14], hash, &[0x88, 0xac]],
        networks,
    )
}

#[cfg(feature = "bitcoin")]
fn p2sh(hash: &[u8], networks: &'static [&'static str]) -> DecodedAddress {
    DecodedAddress::new("p2sh", &[&[0xa9, 0x14], hash, &[0x87]], networks)
}

/// Decodes a Bitcoin-family address for `network`, without allocating. The
/// special network `"auto"` detects the network from the address.
///
/// # Ambiguous base58 versions in `"auto"` mode
///
/// Two base58 version bytes are shared between networks, so `"auto"` cannot
/// tell which one an address belongs to and always picks the P2SH reading:
///
/// - `0x32` is Monacoin P2PKH **and** Litecoin P2SH — decoded as Litecoin
///   P2SH;
/// - `0x37` is Electraproto P2PKH **and** Monacoin P2SH — decoded as Monacoin
///   P2SH.
///
/// A Monacoin or Electraproto P2PKH address therefore decodes under `"auto"`
/// to a *different script* (P2SH instead of P2PKH) on a *different network*,
/// and paying to it would lose the funds. Never rely on `"auto"` for these
/// versions: pass the explicit network whenever Litecoin, Monacoin or
/// Electraproto addresses may be involved.
#[cfg(feature = "bitcoin")]
pub fn decode_bitcoin_based_address(network: &str, address: &str) -> Result<DecodedAddress, Error> {
    // case 1: explicit bitcoincash: prefix
    if address.starts_with("bitcoincash:") {
        if network != "bitcoin-cash" && network != "auto" {
            return Err(Error::NetworkMismatch);
        }
        return decode_cashaddr(address);
    }

    // attempt segwit bech32 decode
    if let Some(pos) = address.rfind('1')
        && pos > 0
    {
        // The part is matched without regard to case: an all-upper-case
        // address (as used in QR codes) is valid, and the decoder rejects
        // mixed case.
        let hrp = &address[..pos];
        let known = segwit_network(hrp);
        let expected = known.map_or(hrp, |(lower, _)| lower);
        let mut program = [0u8; 40];
        if let Ok((version, len)) =
            bech32::segwit_addr_decode_to_slice(expected, address, &mut program)
        {
            let program = &program[..len];
            let Some((_, net)) = known else {
                return Err(Error::UnsupportedNetwork);
            };
            if net != network && network != "auto" {
                return Err(Error::NetworkMismatch);
            }
            let flags = network_flags(net);
            // p2tr on every segwit network: see `segwit_hrp`
            if version == 1 && len == 32 {
                return Ok(DecodedAddress::new(
                    "p2tr",
                    &[&[0x51, 0x20], program],
                    flags,
                ));
            }
            return match (version, len) {
                (0, 20) => Ok(DecodedAddress::new(
                    "p2wpkh",
                    &[&[0x00, 0x14], program],
                    flags,
                )),
                (0, 32) => Ok(DecodedAddress::new(
                    "p2wsh",
                    &[&[0x00, 0x20], program],
                    flags,
                )),
                (0, _) => Err(Error::InvalidLength),
                // BIP-350: every other version (1 to 16) and length (2 to
                // 40, checked by the decoder) is a valid recipient
                (v, len) => Ok(DecodedAddress::new(
                    "witness_unknown",
                    &[&[0x50 + v, len as u8], program],
                    flags,
                )),
            };
        }
    }

    // base58check
    let mut buf = [0u8; 64];
    if let Ok(n) = base58::decode_to_slice(address, &mut buf)
        && n >= 5
    {
        let (payload, chk) = buf[..n].split_at(n - 4);
        if dsha256(payload)[..4] == *chk {
            // a standard P2PKH/P2SH payload is exactly 1 version byte + a 20-byte
            // hash; reject anything else rather than emit a non-standard script.
            if payload.len() != 21 {
                return Err(Error::InvalidLength);
            }
            return decode_base58_versioned(network, payload[0], &payload[1..]);
        }
    }

    // bitcoincash: addr missing its prefix
    if (network == "auto" || network == "bitcoin-cash")
        && let Ok(a) = decode_cashaddr(address)
    {
        return Ok(a);
    }

    Err(Error::InvalidAddress)
}

#[cfg(feature = "bitcoin")]
fn decode_cashaddr(address: &str) -> Result<DecodedAddress, Error> {
    let mut hash = [0u8; 64];
    let (typ, len) = bech32::cashaddr_decode_to_slice("bitcoincash:", address, &mut hash)?;
    // only the 20-byte P2PKH/P2SH forms have an output script here
    if len != 20 {
        return Err(Error::InvalidLength);
    }
    match typ {
        0 => Ok(p2pkh(&hash[..20], &["bitcoin-cash"])),
        1 => Ok(p2sh(&hash[..20], &["bitcoin-cash"])),
        n => Err(Error::UnsupportedAddressVersion(n)),
    }
}

#[cfg(feature = "bitcoin")]
fn decode_base58_versioned(
    network: &str,
    version: u8,
    hash: &[u8],
) -> Result<DecodedAddress, Error> {
    if network == "auto" {
        // 0x32 (also Monacoin P2PKH) and 0x37 (also Electraproto P2PKH) are
        // ambiguous and resolve to their P2SH reading: see the warning on
        // `decode_bitcoin_based_address`.
        return match version {
            0x00 => Ok(p2pkh(hash, &["bitcoin", "bitcoin-cash"])),
            0x05 => Ok(p2sh(hash, &["bitcoin", "bitcoin-cash"])),
            0x0d => Ok(p2sh(hash, &["namecoin"])),
            0x10 => Ok(p2sh(hash, &["dash"])),
            0x16 => Ok(p2sh(hash, &["dogecoin"])),
            0x1e => Ok(p2pkh(hash, &["dogecoin"])),
            0x30 => Ok(p2pkh(hash, &["litecoin"])),
            0x32 => Ok(p2sh(hash, &["litecoin"])),
            0x34 => Ok(p2pkh(hash, &["namecoin"])),
            0x37 => Ok(p2sh(hash, &["monacoin"])),
            0x4c => Ok(p2pkh(hash, &["dash"])),
            // regtest shares the testnet versions
            0x6f => Ok(p2pkh(hash, &["bitcoin-testnet", "bitcoin-regtest"])),
            0x89 => Ok(p2sh(hash, &["electraproto"])),
            0xc4 => Ok(p2sh(hash, &["bitcoin-testnet", "bitcoin-regtest"])),
            v => Err(Error::UnsupportedAddressVersion(v)),
        };
    }
    // bitcoin-cash legacy addresses share bitcoin's versions
    let lookup = if network == "bitcoin-cash" {
        "bitcoin"
    } else {
        network
    };
    let (pkh, sh) = base58_versions(lookup).ok_or(Error::UnsupportedNetwork)?;
    let flags = network_flags(network);
    match version {
        v if v == pkh => Ok(p2pkh(hash, flags)),
        v if v == sh => Ok(p2sh(hash, flags)),
        v => Err(Error::UnsupportedAddressVersion(v)),
    }
}

/// Parses an EVM (`0x...`) address.
#[cfg(all(feature = "alloc", feature = "evm"))]
pub fn parse_evm_address(address: &str) -> Result<Out, Error> {
    decode_evm_address(address).map(Out::from)
}

/// Parses a Bitcoin-family address for the given network. The special network
/// `"auto"` attempts to detect the network from the address.
///
/// # Ambiguous base58 versions in `"auto"` mode
///
/// Two base58 version bytes are shared between networks, so `"auto"` cannot
/// tell which one an address belongs to and always picks the P2SH reading:
///
/// - `0x32` is Monacoin P2PKH **and** Litecoin P2SH — decoded as Litecoin
///   P2SH;
/// - `0x37` is Electraproto P2PKH **and** Monacoin P2SH — decoded as Monacoin
///   P2SH.
///
/// A Monacoin or Electraproto P2PKH address therefore decodes under `"auto"`
/// to a *different script* (P2SH instead of P2PKH) on a *different network*,
/// and paying to it would lose the funds. Never rely on `"auto"` for these
/// versions: pass the explicit network whenever Litecoin, Monacoin or
/// Electraproto addresses may be involved.
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub fn parse_bitcoin_based_address(network: &str, address: &str) -> Result<Out, Error> {
    decode_bitcoin_based_address(network, address).map(Out::from)
}

#[cfg(feature = "alloc")]
impl Out {
    /// Returns the human-readable address for this output. Flags provide network
    /// hints when multiple addresses are possible.
    pub fn address(&self, flags: &[&str]) -> Result<String, Error> {
        // the first of the provided flags, then of the output's own flags
        let net = flags
            .first()
            .copied()
            .or_else(|| self.flags.first().map(String::as_str))
            .unwrap_or("");
        let mut buf = vec![0u8; MAX_ADDRESS_LEN.max(16 + 2 * self.raw.len())];
        let n = encode_address_to_slice(&self.name, &self.raw, net, &mut buf)?;
        buf.truncate(n);
        Ok(String::from_utf8(buf).expect("addresses are ASCII"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[cfg(feature = "evm")]
    #[test]
    fn eip55_slice() {
        let addr = [
            0x5a, 0xae, 0xb6, 0x05, 0x3f, 0x3e, 0x94, 0xc9, 0xb9, 0xa0, 0x9f, 0x33, 0x66, 0x94,
            0x35, 0xe7, 0xef, 0x1b, 0xea, 0xed,
        ];
        let mut out = [0u8; 42];
        assert_eq!(eip55_to_slice(&addr, &mut out), Some(42));
        assert_eq!(&out, b"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
        assert_eq!(eip55_to_slice(&addr, &mut out[..41]), None);
    }

    /// Only a 20-byte address has an EIP-55 form; longer inputs used to index
    /// past the 32-byte keccak digest and panic.
    #[cfg(feature = "evm")]
    #[test]
    fn eip55_rejects_other_lengths() {
        let mut out = [0u8; 2 + 2 * 64];
        for len in [0, 19, 21, 32, 33, 40, 64] {
            let addr = [0xabu8; 64];
            assert_eq!(eip55_to_slice(&addr[..len], &mut out), None, "{len}");
            for fmt in ["eth", "evm"] {
                assert_eq!(
                    encode_address_to_slice(fmt, &addr[..len], "evm", &mut out),
                    Err(Error::InvalidScript),
                    "{fmt} {len}"
                );
            }
            #[cfg(feature = "alloc")]
            assert_eq!(eip55(&addr[..len]), "", "{len}");
        }
        assert_eq!(
            encode_address_to_slice("eth", &[0xab; 20], "evm", &mut out),
            Ok(42)
        );
    }

    /// A script that is not the exact template of the claimed format has no
    /// address, even when it holds a push of a plausible length.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn render_requires_matching_template() {
        fn script(parts: &[&[u8]]) -> ScriptBytes {
            let mut s = ScriptBytes::new();
            for p in parts {
                s.extend_from_slice(p).unwrap();
            }
            s
        }
        let h20 = [0x11u8; 20];
        let h32 = [0x22u8; 32];
        let p2pkh = script(&[&[0x76, 0xa9, 0x14], &h20, &[0x88, 0xac]]);
        let p2sh = script(&[&[0xa9, 0x14], &h20, &[0x87]]);
        let p2wpkh = script(&[&[0x00, 0x14], &h20]);
        let p2wsh = script(&[&[0x00, 0x20], &h32]);
        let p2tr = script(&[&[0x51, 0x20], &h32]);
        let all: [(&str, &ScriptBytes); 5] = [
            ("p2pkh", &p2pkh),
            ("p2sh", &p2sh),
            ("p2wpkh", &p2wpkh),
            ("p2wsh", &p2wsh),
            ("p2tr", &p2tr),
        ];
        let mut out = [0u8; MAX_ADDRESS_LEN];
        for (fmt, _) in all {
            for (other, s) in all {
                let r = encode_address_to_slice(fmt, s, "bitcoin", &mut out);
                if fmt == other {
                    assert!(r.is_ok(), "{fmt}");
                } else {
                    assert_eq!(r, Err(Error::InvalidScript), "{fmt} with a {other} script");
                }
            }
        }
        // the uncompressed-key variant shares the P2PKH template
        assert!(encode_address_to_slice("p2pukh", &p2pkh, "bitcoin", &mut out).is_ok());
        // the same check guards the cashaddr rendering
        assert!(encode_address_to_slice("p2pkh", &p2pkh, "bitcoin-cash", &mut out).is_ok());
        assert_eq!(
            encode_address_to_slice("p2pkh", &p2sh, "bitcoin-cash", &mut out),
            Err(Error::InvalidScript)
        );
        // right pushes, wrong opcodes around them
        let bad: [(&str, ScriptBytes); 6] = [
            ("p2pkh", script(&[&[0x76, 0xa9, 0x14], &h20, &[0x88, 0xad]])),
            ("p2pkh", script(&[&[0x00, 0x00, 0x14], &h20, &[0x00, 0x00]])),
            ("p2sh", script(&[&[0xa9, 0x14], &h20, &[0x88]])),
            ("p2wpkh", script(&[&[0x51, 0x14], &h20])),
            ("p2tr", script(&[&[0x52, 0x20], &h32])),
            ("p2tr", script(&[&[0x51, 0x20], &h32, &[0x00]])),
        ];
        for (fmt, s) in &bad {
            assert_eq!(
                encode_address_to_slice(fmt, s, "bitcoin", &mut out),
                Err(Error::InvalidScript),
                "{fmt}"
            );
        }
        // a sub-format after the colon does not relax the template
        assert!(encode_address_to_slice("p2sh:p2wpkh", &p2sh, "bitcoin", &mut out).is_ok());
        assert!(encode_address_to_slice("p2wsh:p2pkh", &p2wsh, "bitcoin", &mut out).is_ok());
    }

    /// BIP-173: an all-upper-case address is valid, a mixed-case one is not.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn uppercase_segwit_addresses_decode() {
        let lower = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let upper = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";
        let want = decode_bitcoin_based_address("bitcoin", lower).unwrap();
        assert_eq!(want.format, "p2wpkh");
        for net in ["bitcoin", "auto"] {
            assert_eq!(decode_bitcoin_based_address(net, upper), Ok(want), "{net}");
        }
        assert_eq!(
            decode_bitcoin_based_address("litecoin", upper),
            Err(Error::NetworkMismatch)
        );
        // taproot (bech32m), upper-cased
        let tr = "bc1pgf6m46mr8c55veujxg3qvqxfektwmmpfrt5mhwtvwrzeacmm7xaqdndj5l";
        let mut buf = [0u8; 62];
        buf.copy_from_slice(tr.as_bytes());
        buf.make_ascii_uppercase();
        let tr_upper = core::str::from_utf8(&buf).unwrap();
        let want = decode_bitcoin_based_address("auto", tr).unwrap();
        assert_eq!(want.format, "p2tr");
        assert_eq!(decode_bitcoin_based_address("auto", tr_upper), Ok(want));
        // mixed case stays invalid
        for mixed in [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3T4",
            "BC1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "Bc1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        ] {
            assert!(
                decode_bitcoin_based_address("auto", mixed).is_err(),
                "{mixed}"
            );
        }
    }

    #[cfg(all(feature = "bitcoin", feature = "massa"))]
    #[test]
    fn render_rejects_short_scripts() {
        let mut out = [0u8; MAX_ADDRESS_LEN];
        for fmt in ["p2pkh", "p2sh", "p2wpkh", "p2tr", "massa"] {
            assert_eq!(
                encode_address_to_slice(fmt, &[], "bitcoin", &mut out),
                Err(Error::InvalidScript),
                "{fmt}"
            );
            if fmt == "massa" {
                continue; // any non-empty payload is renderable
            }
            for len in 1..4 {
                let r = encode_address_to_slice(fmt, &[0u8; 3][..len], "bitcoin", &mut out);
                assert!(r.is_err(), "{fmt} {len}");
            }
        }
        assert_eq!(
            encode_address_to_slice("p2pk", &[0u8; 35], "bitcoin", &mut out),
            Err(Error::UnsupportedFormat)
        );
    }

    #[test]
    fn base58_addr_slice() {
        // decoding must give back version + hash + dsha256 checksum
        let hash = [
            0xb5, 0xbd, 0x07, 0x9c, 0x4d, 0x57, 0xcc, 0x7f, 0xc2, 0x8e, 0xcf, 0x8a, 0x6e, 0xba,
            0xf9, 0x65, 0x6e, 0x6b, 0x4c, 0x5c,
        ];
        let mut out = [0u8; 35];
        let n = encode_base58_addr_to_slice(0x00, &hash, &mut out).unwrap();
        let mut dec = [0u8; 25];
        assert_eq!(
            base58::decode_to_slice(core::str::from_utf8(&out[..n]).unwrap(), &mut dec),
            Ok(25)
        );
        assert_eq!(dec[0], 0x00);
        assert_eq!(&dec[1..21], &hash);
        assert_eq!(&dec[21..], &crate::hash::dsha256(&dec[..21])[..4]);
    }

    /// The output scripts of one key (the `address_tests` key,
    /// eb696a06...6dcf): its P2WPKH, a P2WSH (of its P2PK script) and its
    /// key-path P2TR. The addresses in [`SEGWIT_VECTORS`] were encoded from
    /// these programs with the BIP-350 reference implementation
    /// (sipa/bech32 `ref/python/segwit_addr.py`), independently of this
    /// crate; BIP-173 and BIP-350 have no regtest vectors.
    #[cfg(feature = "bitcoin")]
    const KEY_SCRIPTS: [(&str, &str); 3] = [
        ("p2wpkh", "001479091972186c449eb1ded22b78e40d009bdf0089"),
        (
            "p2wsh",
            "0020bcb14b0a5d1f70b57a9fba6c0723c07f7040406087843d7f7781b18c47f880b8",
        ),
        (
            "p2tr",
            "5120f9bfc8c796be6f363a553e71d1db6a34d9eed0fddbacba796d31539a330f99c3",
        ),
    ];

    /// (network, [p2wpkh, p2wsh, p2tr] addresses) for every segwit network.
    #[cfg(feature = "bitcoin")]
    const SEGWIT_VECTORS: [(&str, [&str; 3]); 7] = [
        (
            "bitcoin",
            [
                "bc1q0yy3juscd3zfavw76g4h3eqdqzda7qyf58rj4m",
                "bc1qhjc5kzjaract275lhfkqwg7q0acyqsrqs7zr6lmhsxccc3lcszuqd0z0ul",
                "bc1plxlu33ukhehnvwj48ecarkm2xnv7a58amwkt57tdx9fe5vc0n8pspdxpju",
            ],
        ),
        (
            "bitcoin-testnet",
            [
                "tb1q0yy3juscd3zfavw76g4h3eqdqzda7qyf7pcpwg",
                "tb1qhjc5kzjaract275lhfkqwg7q0acyqsrqs7zr6lmhsxccc3lcszuq685qxs",
                "tb1plxlu33ukhehnvwj48ecarkm2xnv7a58amwkt57tdx9fe5vc0n8psk9swgn",
            ],
        ),
        (
            "bitcoin-regtest",
            [
                "bcrt1q0yy3juscd3zfavw76g4h3eqdqzda7qyfugpvep",
                "bcrt1qhjc5kzjaract275lhfkqwg7q0acyqsrqs7zr6lmhsxccc3lcszuqh77xn2",
                "bcrt1plxlu33ukhehnvwj48ecarkm2xnv7a58amwkt57tdx9fe5vc0n8psmu6gaf",
            ],
        ),
        (
            "litecoin",
            [
                "ltc1q0yy3juscd3zfavw76g4h3eqdqzda7qyfsmekdt",
                "ltc1qhjc5kzjaract275lhfkqwg7q0acyqsrqs7zr6lmhsxccc3lcszuqwtvlx6",
                "ltc1plxlu33ukhehnvwj48ecarkm2xnv7a58amwkt57tdx9fe5vc0n8pszfg3ge",
            ],
        ),
        (
            "namecoin",
            [
                "nc1q0yy3juscd3zfavw76g4h3eqdqzda7qyfntu44c",
                "nc1qhjc5kzjaract275lhfkqwg7q0acyqsrqs7zr6lmhsxccc3lcszuqp5vrzc",
                "nc1plxlu33ukhehnvwj48ecarkm2xnv7a58amwkt57tdx9fe5vc0n8psdkgdvm",
            ],
        ),
        (
            "monacoin",
            [
                "mona1q0yy3juscd3zfavw76g4h3eqdqzda7qyfs54sc6",
                "mona1qhjc5kzjaract275lhfkqwg7q0acyqsrqs7zr6lmhsxccc3lcszuqyfm6ch",
                "mona1plxlu33ukhehnvwj48ecarkm2xnv7a58amwkt57tdx9fe5vc0n8psgtl5k5",
            ],
        ),
        (
            "electraproto",
            [
                "ep1q0yy3juscd3zfavw76g4h3eqdqzda7qyf4r3klt",
                "ep1qhjc5kzjaract275lhfkqwg7q0acyqsrqs7zr6lmhsxccc3lcszuqek0dcn",
                "ep1plxlu33ukhehnvwj48ecarkm2xnv7a58amwkt57tdx9fe5vc0n8ps45trks",
            ],
        ),
    ];

    /// p2wpkh, p2wsh and p2tr encode and decode on every segwit network,
    /// regtest (`bcrt`) included, heap-free.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn segwit_addresses_on_every_network() {
        for (net, addrs) in SEGWIT_VECTORS {
            for ((fmt, spk), want) in KEY_SCRIPTS.iter().zip(addrs) {
                let mut script = [0u8; 34];
                let script = &mut script[..spk.len() / 2];
                hex::decode_to_slice(spk, script).unwrap();
                let mut out = [0u8; MAX_ADDRESS_LEN];
                let n = encode_address_to_slice(fmt, script, net, &mut out)
                    .unwrap_or_else(|e| panic!("{fmt}/{net}: {e}"));
                assert_eq!(&out[..n], want.as_bytes(), "{fmt}/{net}");
                for mode in [net, "auto"] {
                    let d = decode_bitcoin_based_address(mode, want)
                        .unwrap_or_else(|e| panic!("{want} as {mode}: {e}"));
                    assert_eq!(d.format, *fmt, "{want}");
                    assert_eq!(&*d.script, &*script, "{want}");
                    assert_eq!(d.networks, &[net][..], "{want}");
                }
                // the upper-case form (QR codes) decodes too
                let mut upper = [0u8; MAX_ADDRESS_LEN];
                upper[..n].copy_from_slice(want.as_bytes());
                upper[..n].make_ascii_uppercase();
                let upper = core::str::from_utf8(&upper[..n]).unwrap();
                assert_eq!(
                    decode_bitcoin_based_address("auto", upper).map(|d| d.script),
                    decode_bitcoin_based_address("auto", want).map(|d| d.script),
                    "{upper}"
                );
            }
        }
    }

    /// Regtest is its own network for segwit (`bcrt`), and shares the
    /// testnet base58 versions.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn regtest_is_its_own_segwit_network() {
        let [wpkh, _, tr] = SEGWIT_VECTORS[2].1;
        for addr in [wpkh, tr] {
            assert_eq!(
                decode_bitcoin_based_address("bitcoin-testnet", addr),
                Err(Error::NetworkMismatch),
                "{addr}"
            );
            assert_eq!(
                decode_bitcoin_based_address("bitcoin", addr),
                Err(Error::NetworkMismatch),
                "{addr}"
            );
        }
        let tb = SEGWIT_VECTORS[1].1[0];
        assert_eq!(
            decode_bitcoin_based_address("bitcoin-regtest", tb),
            Err(Error::NetworkMismatch)
        );

        // base58: the testnet versions on both networks
        let h20 = [0x11u8; 20];
        let mut p2pkh = [0u8; 25];
        p2pkh[..3].copy_from_slice(&[0x76, 0xa9, 0x14]);
        p2pkh[3..23].copy_from_slice(&h20);
        p2pkh[23..].copy_from_slice(&[0x88, 0xac]);
        let mut test = [0u8; MAX_ADDRESS_LEN];
        let mut reg = [0u8; MAX_ADDRESS_LEN];
        let n = encode_address_to_slice("p2pkh", &p2pkh, "bitcoin-testnet", &mut test).unwrap();
        let m = encode_address_to_slice("p2pkh", &p2pkh, "bitcoin-regtest", &mut reg).unwrap();
        assert_eq!(&test[..n], &reg[..m]);
        let addr = core::str::from_utf8(&test[..n]).unwrap();
        assert!(addr.starts_with(['m', 'n']), "{addr}");
        let d = decode_bitcoin_based_address("bitcoin-regtest", addr).unwrap();
        assert_eq!((d.format, d.networks), ("p2pkh", &["bitcoin-regtest"][..]));
        assert_eq!(&*d.script, &p2pkh[..]);
        let d = decode_bitcoin_based_address("auto", addr).unwrap();
        assert_eq!(d.networks, &["bitcoin-testnet", "bitcoin-regtest"]);
    }

    /// A network without a segwit part (Dogecoin, Dash, Bitcoin Cash) has
    /// no p2tr address, as it has no p2wpkh one.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn p2tr_needs_a_segwit_network() {
        let mut script = [0u8; 34];
        hex::decode_to_slice(KEY_SCRIPTS[2].1, &mut script).unwrap();
        let mut out = [0u8; MAX_ADDRESS_LEN];
        for net in ["dogecoin", "dash", "bitcoin-cash", "nonsense"] {
            assert_eq!(
                encode_address_to_slice("p2tr", &script, net, &mut out),
                Err(Error::UnsupportedNetwork),
                "{net}"
            );
        }
    }

    /// BIP-350's valid segwit addresses: (address, scriptPubKey, network,
    /// format this crate names it).
    #[cfg(feature = "bitcoin")]
    pub(crate) const BIP350_VALID: [(&str, &str, &str, &str); 8] = [
        (
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
            "0014751e76e8199196d454941c45d1b3a323f1433bd6",
            "bitcoin",
            "p2wpkh",
        ),
        (
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
            "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
            "bitcoin-testnet",
            "p2wsh",
        ),
        (
            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
            "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
            "bitcoin",
            "witness_unknown",
        ),
        ("BC1SW50QGDZ25J", "6002751e", "bitcoin", "witness_unknown"),
        (
            "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
            "5210751e76e8199196d454941c45d1b3a323",
            "bitcoin",
            "witness_unknown",
        ),
        (
            "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
            "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
            "bitcoin-testnet",
            "p2wsh",
        ),
        (
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
            "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
            "bitcoin-testnet",
            "p2tr",
        ),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "bitcoin",
            "p2tr",
        ),
    ];

    /// BIP-350's invalid segwit addresses, with the reason it gives.
    #[cfg(feature = "bitcoin")]
    const BIP350_INVALID: [(&str, &str); 15] = [
        (
            "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",
            "invalid human-readable part",
        ),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
            "bech32 instead of bech32m",
        ),
        (
            "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",
            "bech32 instead of bech32m",
        ),
        (
            "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
            "bech32 instead of bech32m",
        ),
        (
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
            "bech32m instead of bech32",
        ),
        (
            "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",
            "bech32m instead of bech32",
        ),
        (
            "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
            "invalid character in checksum",
        ),
        (
            "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
            "invalid witness version",
        ),
        ("bc1pw5dgrnzv", "invalid program length (1 byte)"),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
            "invalid program length (41 bytes)",
        ),
        (
            "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
            "invalid program length for witness version 0",
        ),
        (
            "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",
            "mixed case",
        ),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
            "zero padding of more than 4 bits",
        ),
        (
            "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",
            "non-zero padding in 8-to-5 conversion",
        ),
        ("bc1gmk9yu", "empty data section"),
    ];

    /// BIP-350's valid addresses decode to their scriptPubKey and render
    /// back (lower-cased), heap-free; its invalid ones are rejected.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn bip350_vectors() {
        for (addr, spk, net, fmt) in BIP350_VALID {
            let mut script = [0u8; 42];
            let script = &mut script[..spk.len() / 2];
            hex::decode_to_slice(spk, script).unwrap();
            for mode in [net, "auto"] {
                let d = decode_bitcoin_based_address(mode, addr)
                    .unwrap_or_else(|e| panic!("{addr} as {mode}: {e}"));
                assert_eq!(d.format, fmt, "{addr}");
                assert_eq!(&*d.script, &*script, "{addr}");
                assert_eq!(d.networks, &[net][..], "{addr}");
            }
            let mut out = [0u8; MAX_ADDRESS_LEN];
            let n = encode_address_to_slice(fmt, script, net, &mut out)
                .unwrap_or_else(|e| panic!("{addr}: {e}"));
            let mut lower = [0u8; MAX_ADDRESS_LEN];
            lower[..addr.len()].copy_from_slice(addr.as_bytes());
            lower[..addr.len()].make_ascii_lowercase();
            assert_eq!(&out[..n], &lower[..addr.len()], "{addr}");
        }
        for (addr, why) in BIP350_INVALID {
            for net in ["auto", "bitcoin", "bitcoin-testnet"] {
                assert!(
                    decode_bitcoin_based_address(net, addr).is_err(),
                    "{addr} ({why}) as {net}"
                );
            }
        }
    }

    /// Every witness version 1 to 16 and program length 2 to 40 round-trips
    /// through its bech32m address; outside those bounds, or with the wrong
    /// shape, there is no address.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn witness_unknown_round_trips() {
        let mut out = [0u8; MAX_ADDRESS_LEN];
        for version in 1u8..=16 {
            for len in 2u8..=40 {
                let mut script = [0x5au8; 42];
                script[0] = 0x50 + version;
                script[1] = len;
                let script = &script[..2 + len as usize];
                let fmt = if version == 1 && len == 32 {
                    "p2tr"
                } else {
                    "witness_unknown"
                };
                for net in ["bitcoin-regtest", "litecoin"] {
                    let n = encode_address_to_slice(fmt, script, net, &mut out)
                        .unwrap_or_else(|e| panic!("v{version}/{len}: {e}"));
                    let addr = core::str::from_utf8(&out[..n]).unwrap();
                    let d = decode_bitcoin_based_address("auto", addr).unwrap();
                    assert_eq!((d.format, d.networks), (fmt, &[net][..]), "{addr}");
                    assert_eq!(&*d.script, script, "{addr}");
                }
                // the formats do not overlap
                let other = if fmt == "p2tr" {
                    "witness_unknown"
                } else {
                    "p2tr"
                };
                assert_eq!(
                    encode_address_to_slice(other, script, "bitcoin", &mut out),
                    Err(Error::InvalidScript),
                    "{other} v{version}/{len}"
                );
            }
        }
        let bad: [&[u8]; 8] = [
            &[0x52, 0x01, 0x00],             // 1-byte program
            &[0x52, 0x29, 0x00],             // claims 41 bytes
            &[0x52, 0x02, 0x00],             // short push
            &[0x52, 0x02, 0x00, 0x00, 0x00], // trailing byte
            &[0x50, 0x02, 0x00, 0x00],       // OP_RESERVED is no version
            &[0x61, 0x02, 0x00, 0x00],       // OP_NOP
            &[0x00, 0x14, 0x00, 0x00],       // v0 has its own formats
            &[0x52, 0x4c, 0x02, 0x00, 0x00], // OP_PUSHDATA1 is not direct
        ];
        for s in bad {
            assert!(
                encode_address_to_slice("witness_unknown", s, "bitcoin", &mut out).is_err(),
                "{s:02x?}"
            );
        }
        let mut wpkh = [0u8; 22];
        wpkh[1] = 0x14;
        assert_eq!(
            encode_address_to_slice("witness_unknown", &wpkh, "bitcoin", &mut out),
            Err(Error::InvalidScript)
        );
        assert_eq!(
            encode_address_to_slice("witness_unknown", &[0x52, 0x02, 0, 0], "dogecoin", &mut out),
            Err(Error::UnsupportedNetwork)
        );
    }
}
