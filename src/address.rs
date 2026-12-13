//! Address parsing and encoding across Bitcoin-family (Litecoin MWEB
//! included), EVM, Tron, Massa, Solana, XRP Ledger, Stellar, TON, Cosmos
//! SDK, Sui, Aptos and Kaspa networks (port of `address.go`, `eip55.go`).

pub use crate::Error;

use purecrypto::hash::{Digest, Sha256};

use crate::base58;
#[cfg(feature = "bitcoin")]
use crate::bech32;
#[cfg(feature = "bitcoin")]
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
/// produces for a built-in format (a Litecoin MWEB address, 121
/// characters, is the longest).
pub const MAX_ADDRESS_LEN: usize = 121;

/// The bech32 prefix of Litecoin's MWEB stealth addresses.
#[cfg(feature = "bitcoin")]
const MWEB_HRP: &str = "ltcmweb";
/// The bech32 prefix of MWEB stealth addresses on Litecoin's testnet (and
/// regtest).
#[cfg(feature = "bitcoin")]
const MWEB_TEST_HRP: &str = "tmweb";

#[cfg(any(feature = "evm", feature = "sui", feature = "aptos"))]
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Copies `s` to the start of `out`, returning its length.
#[cfg(any(feature = "ton", feature = "aptos"))]
fn copy_out(s: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    out.get_mut(..s.len())
        .ok_or(Error::BufferTooSmall)?
        .copy_from_slice(s);
    Ok(s.len())
}

/// Writes `0x` and the 64 lowercase hex digits of a 32-byte address.
#[cfg(any(feature = "sui", feature = "aptos"))]
fn hex_0x_to_slice(bytes: &[u8; 32], out: &mut [u8]) -> Result<usize, Error> {
    let out = out.get_mut(..66).ok_or(Error::BufferTooSmall)?;
    out[0] = b'0';
    out[1] = b'x';
    for (i, b) in bytes.iter().enumerate() {
        out[2 + 2 * i] = HEX_DIGITS[(b >> 4) as usize];
        out[3 + 2 * i] = HEX_DIGITS[(b & 15) as usize];
    }
    Ok(66)
}

/// The Cosmos SDK chains with a network name: (network, bech32 account
/// prefix, whether its keys are Ethermint ones, `cosmos_eth`).
#[cfg(feature = "cosmos")]
static COSMOS_CHAINS: [(&str, &str, bool); 16] = [
    ("cosmos", "cosmos", false),
    ("osmosis", "osmo", false),
    ("noble", "noble", false),
    ("celestia", "celestia", false),
    ("dydx", "dydx", false),
    ("juno", "juno", false),
    ("stargaze", "stars", false),
    ("akash", "akash", false),
    ("axelar", "axelar", false),
    ("kava", "kava", false),
    ("secret", "secret", false),
    ("neutron", "neutron", false),
    ("sei", "sei", false),
    ("injective", "inj", true),
    ("evmos", "evmos", true),
    ("dymension", "dym", true),
];

/// The Cosmos SDK chain of a network name: its name, account prefix and
/// whether its keys are Ethermint ones.
#[cfg(feature = "cosmos")]
pub(crate) fn cosmos_chain(network: &str) -> Option<(&'static str, &'static str, bool)> {
    COSMOS_CHAINS
        .iter()
        .copied()
        .find(|(n, _, _)| *n == network)
}

/// The Kaspa address prefix of a network name.
#[cfg(feature = "kaspa")]
fn kaspa_prefix(network: &str) -> Option<crate::kaspa::Prefix> {
    use crate::kaspa::Prefix;
    Some(match network {
        "kaspa" => Prefix::Mainnet,
        "kaspa-testnet" => Prefix::Testnet,
        "kaspa-simnet" => Prefix::Simnet,
        "kaspa-devnet" => Prefix::Devnet,
        _ => return None,
    })
}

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
        // testnet3, testnet4, signet and regtest share one pair of versions,
        // and Bitcoin Cash's legacy addresses share Bitcoin's
        "bitcoin-testnet" | "bitcoin-regtest" | "bitcoin-cash-testnet" | "bitcoin-cash-regtest" => {
            (0x6f, 0xc4)
        }
        "bitcoin" | "bitcoin-cash" => (0x00, 0x05),
        _ => return None,
    })
}

/// The CashAddr prefix of a Bitcoin Cash network, and the network's
/// canonical name.
///
/// `bitcoin-cash-testnet` (`bchtest`) covers every public test network
/// (testnet3, testnet4 and chipnet all use it); regtest has its own prefix,
/// `bchreg`, so it is the separate network `bitcoin-cash-regtest`.
/// `bitcoincash` is accepted as another name for `bitcoin-cash`.
#[cfg(feature = "bitcoin")]
fn cashaddr_network(network: &str) -> Option<(&'static str, &'static str)> {
    Some(match network {
        "bitcoin-cash" | "bitcoincash" => ("bitcoincash", "bitcoin-cash"),
        "bitcoin-cash-testnet" => ("bchtest", "bitcoin-cash-testnet"),
        "bitcoin-cash-regtest" => ("bchreg", "bitcoin-cash-regtest"),
        _ => return None,
    })
}

/// The CashAddr prefixes and their networks.
#[cfg(feature = "bitcoin")]
const CASHADDR_NETWORKS: [(&str, &str); 3] = [
    ("bitcoincash", "bitcoin-cash"),
    ("bchtest", "bitcoin-cash-testnet"),
    ("bchreg", "bitcoin-cash-regtest"),
];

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
/// `solana` expects a 32-byte key. `massa` expects a type byte (0 for users,
/// 1 for contracts), version 0 and a 32-byte hash. `massa_pubkey` takes
/// version 0 and a 32-byte key. `cardano` accepts the raw base, enterprise
/// and reward payloads produced by the Shelley address decoder.
///
/// `witness_unknown` is a native segwit output of a version and length with
/// no named format (witness version 1 with a program other than 32 bytes,
/// or versions 2 to 16, programs of 2 to 40 bytes): it renders as the
/// BIP-350 bech32m address of its network, as `guess_out` and the address
/// decoder name it. No version beyond 1 is defined on any network, so
/// funds sent to such an address can be taken by anyone until a soft fork
/// gives it a meaning; BIP-350 still asks wallets to accept them as
/// recipients, for forward compatibility.
///
/// On the Bitcoin Cash networks (`bitcoin-cash`, `bitcoin-cash-testnet`,
/// `bitcoin-cash-regtest`) `p2pkh`, `p2sh` and `p2sh32` (`OP_HASH256
/// <32 bytes> OP_EQUAL`) render as CashAddr addresses of the plain types (0
/// and 1); `encode_cashaddr_to_slice` (and, with `alloc`,
/// `Out::token_aware_address`) renders the token-aware ones.
///
/// XRP Ledger: `xrp` (the 20-byte account ID) renders as a classic `r...`
/// address on any network, `xrp_tag` (the account ID and a 4-byte
/// big-endian destination tag, as decoded from an X-address) as an
/// X-address of `xrp` (`X...`) or `xrp-testnet` (`T...`). Stellar:
/// `stellar` (an Ed25519 key) renders as a `G...` account id,
/// `stellar_muxed` (the key and an 8-byte big-endian id) as a `M...`
/// multiplexed account.
///
/// TON: `ton`, `ton_v4r2` and `ton_v5r1` (a workchain byte and the 32-byte
/// account id) render as non-bounceable user-friendly addresses (`UQ...`
/// on `ton`, `0Q...` on `ton-testnet`; `ton_v5r1` only on `ton`, as its
/// wallet differs on the testnet), `ton_bounceable` as bounceable ones
/// (`EQ...`, `kQ...`). Cosmos SDK: `cosmos` and `cosmos_eth` (the account
/// bytes) render under the bech32 prefix of the chain `network` names (see
/// `decode_cosmos_address`). Sui: `sui` as `0x` and 64 hex digits; Aptos:
/// `aptos` in its AIP-40 form; `move` (either chain's) in the long form on
/// `sui` or `aptos`. Kaspa: `kaspa`, `kaspa_ecdsa` and `kaspa_p2sh` (the
/// script public key) on `kaspa`, `kaspa-testnet`, `kaspa-simnet` and
/// `kaspa-devnet`. Litecoin MWEB: `mweb` (the scan and spend keys) as a
/// `ltcmweb1...` stealth address on `litecoin`, `tmweb1...` on
/// `litecoin-testnet`.
#[cfg_attr(
    not(any(
        feature = "bitcoin",
        feature = "cardano",
        feature = "zcash",
        feature = "xrp",
        feature = "ton",
        feature = "cosmos",
        feature = "sui",
        feature = "aptos",
        feature = "kaspa"
    )),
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
        "solana" => {
            let key =
                crate::solana::SolanaKey(script.try_into().map_err(|_| Error::InvalidScript)?);
            Ok(key.to_base58_slice(out)?)
        }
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
        // the 20-byte account ID: a classic `r...` address, the same on
        // every XRP Ledger network
        #[cfg(feature = "xrp")]
        "xrp" => {
            let account: &crate::xrp::AccountId =
                script.try_into().map_err(|_| Error::InvalidScript)?;
            crate::xrp::address_to_slice(account, out)
        }
        // the account ID and a big-endian destination tag: an X-address,
        // whose form tells the main network (`X...`) from the test ones
        // (`T...`)
        #[cfg(feature = "xrp")]
        "xrp_tag" => {
            let (account, tag) = match script {
                [account @ .., t0, t1, t2, t3] if account.len() == 20 => (
                    account.try_into().expect("20 bytes"),
                    u32::from_be_bytes([*t0, *t1, *t2, *t3]),
                ),
                _ => return Err(Error::InvalidScript),
            };
            let test = match network {
                "xrp" => false,
                "xrp-testnet" => true,
                _ => return Err(Error::UnsupportedNetwork),
            };
            crate::xrp::XAddress::new(account, Some(tag), test).to_slice(out)
        }
        // an Ed25519 public key: a `G...` account id
        #[cfg(feature = "stellar")]
        "stellar" => {
            let key: [u8; 32] = script.try_into().map_err(|_| Error::InvalidScript)?;
            crate::stellar::encode_account_id_to_slice(&key, out)
        }
        // an Ed25519 public key and a big-endian 64-bit id: a `M...`
        // multiplexed account
        #[cfg(feature = "stellar")]
        "stellar_muxed" => {
            let (key, id) = match script {
                [key @ .., i0, i1, i2, i3, i4, i5, i6, i7] if key.len() == 32 => (
                    key.try_into().expect("32 bytes"),
                    u64::from_be_bytes([*i0, *i1, *i2, *i3, *i4, *i5, *i6, *i7]),
                ),
                _ => return Err(Error::InvalidScript),
            };
            crate::stellar::StrKey::MuxedAccount { ed25519: key, id }.encode_to_slice(out)
        }
        // a workchain byte and the account id: the user-friendly form,
        // non-bounceable (as wallets are shown) but for `ton_bounceable`
        #[cfg(feature = "ton")]
        "ton" | "ton_bounceable" | "ton_v4r2" | "ton_v5r1" => {
            let address = match script {
                [wc, hash @ ..] if hash.len() == 32 => {
                    crate::ton::Address::new(*wc as i8, hash.try_into().expect("32 bytes"))
                }
                _ => return Err(Error::InvalidScript),
            };
            let testnet = match network {
                "ton" => false,
                // the v5r1 wallet id folds in the network: the testnet
                // wallet of a key is another address
                "ton-testnet" if base != "ton_v5r1" => true,
                _ => return Err(Error::UnsupportedNetwork),
            };
            let friendly = address.to_friendly(base == "ton_bounceable", testnet);
            let mut buf = [0u8; crate::ton::address::FRIENDLY_LEN];
            copy_out(friendly.to_str(true, &mut buf).as_bytes(), out)
        }
        // the account bytes under the network's bech32 prefix
        #[cfg(feature = "cosmos")]
        "cosmos" | "cosmos_eth" => {
            let (_, hrp, _) = cosmos_chain(network).ok_or(Error::UnsupportedNetwork)?;
            crate::cosmos::Address::new(hrp, script)
                .map_err(|_| Error::InvalidScript)?
                .encode_to_slice(out)
        }
        // a 32-byte account address: `0x` and 64 hex digits
        #[cfg(feature = "sui")]
        "sui" => hex_0x_to_slice(script.try_into().map_err(|_| Error::InvalidScript)?, out),
        // AIP-40: `0x0` to `0xf` in short form, any other in long form
        #[cfg(feature = "aptos")]
        "aptos" => {
            let a =
                crate::aptos::AccountAddress(script.try_into().map_err(|_| Error::InvalidScript)?);
            if a.is_special() {
                copy_out(&[b'0', b'x', HEX_DIGITS[a.0[31] as usize]], out)
            } else {
                hex_0x_to_slice(&a.0, out)
            }
        }
        // a 32-byte address that could be either chain's
        #[cfg(any(feature = "sui", feature = "aptos"))]
        "move" => match network {
            "sui" | "aptos" => {
                hex_0x_to_slice(script.try_into().map_err(|_| Error::InvalidScript)?, out)
            }
            _ => Err(Error::UnsupportedNetwork),
        },
        // the script public key (version 0) of a standard address, which
        // must be the format's own
        #[cfg(feature = "kaspa")]
        "kaspa" | "kaspa_ecdsa" | "kaspa_p2sh" => {
            use crate::kaspa::{AddressVersion, KaspaAddress};
            let prefix = kaspa_prefix(network).ok_or(Error::UnsupportedNetwork)?;
            let a =
                KaspaAddress::from_script(prefix, 0, script).map_err(|_| Error::InvalidScript)?;
            let want = match base {
                "kaspa" => AddressVersion::PubKey,
                "kaspa_ecdsa" => AddressVersion::PubKeyEcdsa,
                _ => AddressVersion::ScriptHash,
            };
            if a.version() != want {
                return Err(Error::InvalidScript);
            }
            a.encode_to_slice(out)
        }
        // a Litecoin MWEB stealth address: the scan and spend keys
        #[cfg(feature = "bitcoin")]
        "mweb" => {
            if script.len() != 66 {
                return Err(Error::InvalidScript);
            }
            let hrp = match network {
                "litecoin" => MWEB_HRP,
                "litecoin-testnet" => MWEB_TEST_HRP,
                _ => return Err(Error::UnsupportedNetwork),
            };
            Ok(bech32::encode_versioned_to_slice(
                hrp,
                0,
                script,
                bech32::Variant::Bech32,
                out,
            )?)
        }
        #[cfg(feature = "massa")]
        "massa" | "massa_pubkey" => crate::massa::encode_to_slice(base, script, out),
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
            if cashaddr_network(network).is_some() {
                return encode_cashaddr_to_slice(script, network, false, out);
            }
            let (pkh, sh) = base58_versions(network).ok_or(Error::UnsupportedNetwork)?;
            Ok(encode_base58_addr_to_slice(
                if p2sh { sh } else { pkh },
                hash,
                out,
            )?)
        }
        #[cfg(feature = "bitcoin")]
        "p2sh32" => match cashaddr_network(network) {
            Some(_) => encode_cashaddr_to_slice(script, network, false, out),
            None if cashaddr_script(script).is_some() => Err(Error::UnsupportedNetwork),
            None => Err(Error::InvalidScript),
        },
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

/// The CashAddr type (0 for P2PKH, 1 for P2SH) and hash of a P2PKH, P2SH
/// or P2SH32 output script.
#[cfg(feature = "bitcoin")]
fn cashaddr_script(script: &[u8]) -> Option<(u8, &[u8])> {
    match script {
        [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => Some((0, hash)),
        [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => Some((1, hash)),
        [0xaa, 0x20, hash @ .., 0x87] if hash.len() == 32 => Some((1, hash)),
        _ => None,
    }
}

/// Renders the CashAddr address of a Bitcoin Cash output script into `out`,
/// returning the number of (ASCII) bytes written ([`MAX_ADDRESS_LEN`]
/// bytes always suffice).
///
/// `script` is a P2PKH, P2SH or P2SH32 (`OP_HASH256 <32 bytes> OP_EQUAL`)
/// output script ([`Error::InvalidScript`] otherwise) and `network` one of
/// `bitcoin-cash` (`bitcoincash:`), `bitcoin-cash-testnet` (`bchtest:`) or
/// `bitcoin-cash-regtest` (`bchreg:`). With `token_aware` the address has
/// the CashTokens type (2 for P2PKH, 3 for P2SH, CHIP-2022-02-CashTokens),
/// telling the sender that its wallet accepts tokens; it pays to the same
/// script.
#[cfg(feature = "bitcoin")]
pub fn encode_cashaddr_to_slice(
    script: &[u8],
    network: &str,
    token_aware: bool,
    out: &mut [u8],
) -> Result<usize, Error> {
    let (prefix, _) = cashaddr_network(network).ok_or(Error::UnsupportedNetwork)?;
    let (typ, hash) = cashaddr_script(script).ok_or(Error::InvalidScript)?;
    let typ = if token_aware { typ + 2 } else { typ };
    Ok(bech32::cashaddr_encode_to_slice(prefix, typ, hash, out)?)
}

/// The CashAddr address of a Bitcoin Cash output script: see
/// [`encode_cashaddr_to_slice`].
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub fn encode_cashaddr(script: &[u8], network: &str, token_aware: bool) -> Result<String, Error> {
    let mut buf = [0u8; MAX_ADDRESS_LEN];
    let n = encode_cashaddr_to_slice(script, network, token_aware, &mut buf)?;
    Ok(String::from_utf8(buf[..n].to_vec()).expect("addresses are ASCII"))
}

/// Writes the EIP-55 checksummed hex address (`0x...`) for the 20-byte `addr`
/// into `out`, returning the number of (ASCII) bytes written (always 42).
///
/// Returns `None` if `addr` is not exactly 20 bytes or `out` is shorter than
/// 42 bytes.
#[cfg(feature = "evm")]
pub fn eip55_to_slice(addr: &[u8], out: &mut [u8]) -> Option<usize> {
    const HEX: &[u8; 16] = HEX_DIGITS;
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
    /// The output script (for EVM, Tron, Massa, Solana, Cardano and the
    /// other account-based chains: the raw address payload, as produced by
    /// [`generate_script`](crate::script::generate_script); for Kaspa the
    /// script public key; for a Litecoin MWEB address its two keys).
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
            feature = "tron",
            feature = "xrp",
            feature = "stellar",
            feature = "ton",
            feature = "sui",
            feature = "aptos",
            feature = "kaspa"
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
        "bitcoin-cash-testnet" => &["bitcoin-cash-testnet"],
        "bitcoin-cash-regtest" => &["bitcoin-cash-regtest"],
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

/// A decoded CashAddr address: the output script it pays to, and whether it
/// is token-aware.
#[cfg(feature = "bitcoin")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodedCashAddr {
    /// The output script (`p2pkh`, `p2sh` or `p2sh32`) and network.
    pub address: DecodedAddress,
    /// Whether the address has a CashTokens type (2 or 3): its wallet
    /// accepts tokens. CHIP-2022-02-CashTokens asks wallets not to send
    /// tokens to any other address.
    pub token_aware: bool,
}

/// Decodes a Bitcoin Cash CashAddr address, without allocating.
///
/// `network` is `bitcoin-cash`, `bitcoin-cash-testnet`,
/// `bitcoin-cash-regtest` or `"auto"`. The prefix (`bitcoincash:`,
/// `bchtest:` or `bchreg:`) may be left out: the checksum covers it, so the
/// address is then tried with the network's prefix (every known prefix for
/// `"auto"`). All upper-case addresses are accepted, mixed case is not.
///
/// The types are those of the CashAddr specification and
/// CHIP-2022-02-CashTokens: 0 (P2PKH, 20 bytes), 1 (P2SH: 20 bytes, or 32
/// bytes for P2SH32, `OP_HASH256 <32 bytes> OP_EQUAL`), and their
/// token-aware forms 2 and 3. Other hash sizes fail with
/// [`Error::InvalidLength`], other types with
/// [`Error::UnsupportedAddressVersion`], and size bits that do not match the
/// payload with a [`bech32`] error.
#[cfg(feature = "bitcoin")]
pub fn decode_cashaddr(network: &str, address: &str) -> Result<DecodedCashAddr, Error> {
    let wanted = match network {
        "auto" => None,
        n => Some(cashaddr_network(n).ok_or(Error::UnsupportedNetwork)?.1),
    };
    let explicit = address.split_once(':').map(|(p, _)| p);
    let mut last = Error::InvalidAddress;
    for (prefix, net) in CASHADDR_NETWORKS {
        match explicit {
            Some(p) if !p.eq_ignore_ascii_case(prefix) => continue,
            Some(_) if wanted.is_some_and(|w| w != net) => return Err(Error::NetworkMismatch),
            None if wanted.is_some_and(|w| w != net) => continue,
            _ => {}
        }
        let mut hash = [0u8; 64];
        match bech32::cashaddr_decode_to_slice(prefix, address, &mut hash) {
            Ok((typ, len)) => return cashaddr_output(typ, &hash[..len], network_flags(net)),
            Err(e) => last = e.into(),
        }
    }
    if explicit.is_some() && last == Error::InvalidAddress {
        // an unknown prefix
        return Err(Error::UnsupportedNetwork);
    }
    Err(last)
}

/// The output script of a decoded CashAddr type and hash.
#[cfg(feature = "bitcoin")]
fn cashaddr_output(
    typ: u8,
    hash: &[u8],
    networks: &'static [&'static str],
) -> Result<DecodedCashAddr, Error> {
    let address = match (typ, hash.len()) {
        (0 | 2, 20) => p2pkh(hash, networks),
        (1 | 3, 20) => p2sh(hash, networks),
        (1 | 3, 32) => DecodedAddress::new("p2sh32", &[&[0xaa, 0x20], hash, &[0x87]], networks),
        (0..=3, _) => return Err(Error::InvalidLength),
        (t, _) => return Err(Error::UnsupportedAddressVersion(t)),
    };
    Ok(DecodedCashAddr {
        address,
        token_aware: typ >= 2,
    })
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
    // case 1: an explicit CashAddr prefix (bitcoincash:, bchtest:, bchreg:)
    let bch = cashaddr_network(network).is_some();
    if let Some((prefix, _)) = address.split_once(':')
        && let Some((_, net)) = CASHADDR_NETWORKS
            .iter()
            .find(|(p, _)| p.eq_ignore_ascii_case(prefix))
    {
        if network != "auto" && cashaddr_network(network).map(|(_, n)| n) != Some(*net) {
            return Err(Error::NetworkMismatch);
        }
        return decode_cashaddr(network, address).map(|d| d.address);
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

    // a CashAddr address missing its prefix
    if (network == "auto" || bch)
        && let Ok(a) = decode_cashaddr(network, address)
    {
        return Ok(a.address);
    }

    Err(Error::InvalidAddress)
}

/// The networks of the testnet base58 versions (0x6f and 0xc4).
#[cfg(feature = "bitcoin")]
const TEST_NETWORKS: &[&str] = &[
    "bitcoin-testnet",
    "bitcoin-regtest",
    "bitcoin-cash-testnet",
    "bitcoin-cash-regtest",
];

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
            // regtest shares the testnet versions, and Bitcoin Cash's legacy
            // addresses share Bitcoin's
            0x6f => Ok(p2pkh(hash, TEST_NETWORKS)),
            0x89 => Ok(p2sh(hash, &["electraproto"])),
            0xc4 => Ok(p2sh(hash, TEST_NETWORKS)),
            v => Err(Error::UnsupportedAddressVersion(v)),
        };
    }
    let (pkh, sh) = base58_versions(network).ok_or(Error::UnsupportedNetwork)?;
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

/// Decodes an XRP Ledger address for `network` (`xrp`, `xrp-testnet`, or
/// `"auto"`), without allocating.
///
/// - A classic `r...` address is the `xrp` format (the 20-byte account ID).
///   It is the same on every network: `"auto"` lists both.
/// - An X-address (XLS-5d: `X...` on the main network, `T...` on the test
///   ones) folds in a destination tag and its network, which must be
///   `network`'s ([`Error::NetworkMismatch`] otherwise). Without a tag it
///   is the `xrp` format; with one it is `xrp_tag`, the account ID and the
///   tag as 4 big-endian bytes, so that the tag is not lost: a payment to
///   such an address must carry it as its `DestinationTag`.
///
/// XRPL base58 has its own alphabet: the addresses of the other base58
/// chains fail the checksum here, as XRP's fail theirs.
#[cfg(feature = "xrp")]
pub fn decode_xrp_address(network: &str, address: &str) -> Result<DecodedAddress, Error> {
    let wanted = match network {
        "auto" => None,
        "xrp" => Some(false),
        "xrp-testnet" => Some(true),
        _ => return Err(Error::UnsupportedNetwork),
    };
    // version 0 makes every classic address start with `r`; the X-address
    // prefixes make them start with `X` or `T`
    if address.starts_with('r') {
        let account = crate::xrp::address_from_str(address)?;
        let networks: &'static [&'static str] = match wanted {
            None => &["xrp", "xrp-testnet"],
            Some(false) => &["xrp"],
            Some(true) => &["xrp-testnet"],
        };
        return Ok(DecodedAddress::new("xrp", &[&account], networks));
    }
    if !address.starts_with(['X', 'T']) {
        return Err(Error::InvalidAddress);
    }
    let x: crate::xrp::XAddress = address.parse()?;
    if wanted.is_some_and(|test| test != x.test) {
        return Err(Error::NetworkMismatch);
    }
    let networks: &'static [&'static str] = if x.test { &["xrp-testnet"] } else { &["xrp"] };
    Ok(match x.tag {
        None => DecodedAddress::new("xrp", &[&x.account], networks),
        Some(tag) => DecodedAddress::new("xrp_tag", &[&x.account, &tag.to_be_bytes()], networks),
    })
}

/// Parses an XRP Ledger address: see [`decode_xrp_address`].
#[cfg(all(feature = "alloc", feature = "xrp"))]
pub fn parse_xrp_address(network: &str, address: &str) -> Result<Out, Error> {
    decode_xrp_address(network, address).map(Out::from)
}

/// Decodes a Stellar address, without allocating: a `G...` account id is
/// the `stellar` format (its Ed25519 public key), a `M...` multiplexed
/// account `stellar_muxed` (the key and its 64-bit id, 8 big-endian bytes).
///
/// The strkey is checked as SEP-23 asks (upper-case base32, checksum,
/// canonical length and padding bits). Other strkey types, secret seeds
/// included, fail with [`Error::UnsupportedAddressVersion`].
#[cfg(feature = "stellar")]
pub fn decode_stellar_address(address: &str) -> Result<DecodedAddress, Error> {
    use crate::stellar::StrKey;
    match StrKey::decode(address)? {
        StrKey::AccountId(key) => Ok(DecodedAddress::new("stellar", &[&key], &["stellar"])),
        StrKey::MuxedAccount { ed25519, id } => Ok(DecodedAddress::new(
            "stellar_muxed",
            &[&ed25519, &id.to_be_bytes()],
            &["stellar"],
        )),
        other => Err(Error::UnsupportedAddressVersion(other.version())),
    }
}

/// Parses a Stellar address: see [`decode_stellar_address`].
#[cfg(all(feature = "alloc", feature = "stellar"))]
pub fn parse_stellar_address(address: &str) -> Result<Out, Error> {
    decode_stellar_address(address).map(Out::from)
}

/// Decodes a TON address for `network` (`ton`, `ton-testnet`, or
/// `"auto"`), without allocating.
///
/// The script is the workchain (as a signed byte) and the 32-byte account
/// id. A user-friendly address (`EQ...`, `UQ...`, base64 in either
/// alphabet) carries its network, which must be `network`'s
/// ([`Error::NetworkMismatch`] otherwise), and its bounce flag: a
/// bounceable one is the `ton_bounceable` format, a non-bounceable one
/// `ton`, so that the flag is kept when the address is rendered again. A
/// raw address (`0:4f...`) has neither: it is the `ton` format, on both
/// networks under `"auto"`, and the sender chooses whether its message
/// bounces.
///
/// A key alone gives no TON address: the address is that of a wallet
/// contract, which depends on the wallet version. The `ton_v4r2` and
/// `ton_v5r1` formats of [`generate_script`](crate::script::generate_script)
/// are those of the standard wallets.
#[cfg(feature = "ton")]
pub fn decode_ton_address(network: &str, address: &str) -> Result<DecodedAddress, Error> {
    use crate::ton::{Address, FriendlyAddress, address::FRIENDLY_LEN};
    let wanted = match network {
        "auto" => None,
        "ton" => Some(false),
        "ton-testnet" => Some(true),
        _ => return Err(Error::UnsupportedNetwork),
    };
    let (address, format, networks): (Address, _, &'static [&'static str]) =
        if address.len() == FRIENDLY_LEN && !address.contains(':') {
            let f = FriendlyAddress::parse(address)?;
            if wanted.is_some_and(|test| test != f.testnet) {
                return Err(Error::NetworkMismatch);
            }
            let format = if f.bounceable {
                "ton_bounceable"
            } else {
                "ton"
            };
            let networks: &'static [&'static str] = if f.testnet {
                &["ton-testnet"]
            } else {
                &["ton"]
            };
            (f.address, format, networks)
        } else {
            let a = Address::from_raw(address)?;
            let networks: &'static [&'static str] = match wanted {
                None => &["ton", "ton-testnet"],
                Some(false) => &["ton"],
                Some(true) => &["ton-testnet"],
            };
            (a, "ton", networks)
        };
    Ok(DecodedAddress::new(
        format,
        &[&[address.workchain as u8], &address.hash],
        networks,
    ))
}

/// Parses a TON address: see [`decode_ton_address`].
#[cfg(all(feature = "alloc", feature = "ton"))]
pub fn parse_ton_address(network: &str, address: &str) -> Result<Out, Error> {
    decode_ton_address(network, address).map(Out::from)
}

/// Decodes a Cosmos SDK account address for `network`, without allocating:
/// the `cosmos` format, whose script is the account bytes (20 for a key's
/// account, 32 for module and contract accounts).
///
/// `network` names the chain, which gives the bech32 prefix: `cosmos`
/// (`cosmos1...`), `osmosis` (`osmo`), `noble`, `celestia`, `dydx`, `juno`,
/// `stargaze` (`stars`), `akash`, `axelar`, `kava`, `secret`, `neutron`,
/// `sei`, `injective` (`inj`) and `evmos`; or `"auto"`, which finds the
/// chain from the prefix. An address of another chain fails with
/// [`Error::NetworkMismatch`], an unknown prefix (validator operator
/// addresses included) with [`Error::UnsupportedNetwork`].
///
/// The address alone does not tell how its key makes it (a Cosmos or an
/// Ethermint key: `cosmos` and `cosmos_eth` in
/// [`generate_script`](crate::script::generate_script)); both render the
/// same bytes under the chain's prefix.
#[cfg(feature = "cosmos")]
pub fn decode_cosmos_address(network: &str, address: &str) -> Result<DecodedAddress, Error> {
    let wanted = match network {
        "auto" => None,
        n => Some(cosmos_chain(n).ok_or(Error::UnsupportedNetwork)?),
    };
    let a = crate::cosmos::Address::decode(address)?;
    let chain = COSMOS_CHAINS
        .iter()
        .find(|(_, hrp, _)| *hrp == a.hrp())
        .ok_or(Error::UnsupportedNetwork)?;
    if wanted.is_some_and(|w| w.0 != chain.0) {
        return Err(Error::NetworkMismatch);
    }
    let script = ScriptBytes::from_slice(a.bytes()).ok_or(Error::InvalidLength)?;
    Ok(DecodedAddress {
        format: "cosmos",
        script,
        networks: core::slice::from_ref(&chain.0),
    })
}

/// Parses a Cosmos SDK account address: see [`decode_cosmos_address`].
#[cfg(all(feature = "alloc", feature = "cosmos"))]
pub fn parse_cosmos_address(network: &str, address: &str) -> Result<Out, Error> {
    decode_cosmos_address(network, address).map(Out::from)
}

/// Reads `0x` (or `0X`) and exactly 64 hex digits, in either case.
#[cfg(any(feature = "sui", feature = "aptos"))]
fn long_hex_address(address: &str) -> Result<[u8; 32], Error> {
    let digits = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))
        .filter(|d| d.len() == 64)
        .ok_or(Error::InvalidAddress)?;
    crate::bcs::parse_hex_address_digits(digits)
}

/// Decodes a Sui address, without allocating: `0x` and 64 hex digits (the
/// normalized form, in either case), the `sui` format, whose script is the
/// 32 address bytes. The short forms the SDKs pad (`0x2`) name objects
/// rather than accounts, and are refused with [`Error::InvalidAddress`].
#[cfg(feature = "sui")]
pub fn decode_sui_address(address: &str) -> Result<DecodedAddress, Error> {
    let a = long_hex_address(address)?;
    Ok(DecodedAddress::new("sui", &[&a], &["sui"]))
}

/// Parses a Sui address: see [`decode_sui_address`].
#[cfg(all(feature = "alloc", feature = "sui"))]
pub fn parse_sui_address(address: &str) -> Result<Out, Error> {
    decode_sui_address(address).map(Out::from)
}

/// Decodes an Aptos address in an AIP-40 form, without allocating: `0x`
/// and 64 hex digits, or `0x` and one hex digit for the special addresses
/// `0x0` to `0xf`. It is the `aptos` format, whose script is the 32
/// address bytes; the relaxed forms (`0x01`, no `0x`) fail with
/// [`Error::InvalidAddress`].
#[cfg(feature = "aptos")]
pub fn decode_aptos_address(address: &str) -> Result<DecodedAddress, Error> {
    let a = crate::aptos::AccountAddress::from_str_strict(address)?;
    Ok(DecodedAddress::new("aptos", &[&a.0], &["aptos"]))
}

/// Parses an Aptos address: see [`decode_aptos_address`].
#[cfg(all(feature = "alloc", feature = "aptos"))]
pub fn parse_aptos_address(address: &str) -> Result<Out, Error> {
    decode_aptos_address(address).map(Out::from)
}

/// Decodes a 32-byte Move account address for `network`: `sui` (as
/// `decode_sui_address`), `aptos` (as `decode_aptos_address`) or
/// `"auto"`, without allocating.
///
/// Sui and Aptos write their accounts the same way, `0x` and 64 hex
/// digits, so under `"auto"` such an address is the `move` format, valid on
/// both networks (and rendered the same on either); its owner's chain
/// decides which one it is. It is never an EVM address, which has 40
/// digits. The special Aptos forms (`0x1`) are not taken under `"auto"`.
#[cfg(any(feature = "sui", feature = "aptos"))]
pub fn decode_move_address(network: &str, address: &str) -> Result<DecodedAddress, Error> {
    match network {
        "auto" => {
            let a = long_hex_address(address)?;
            Ok(DecodedAddress::new("move", &[&a], &["sui", "aptos"]))
        }
        #[cfg(feature = "sui")]
        "sui" => decode_sui_address(address),
        #[cfg(feature = "aptos")]
        "aptos" => decode_aptos_address(address),
        _ => Err(Error::UnsupportedNetwork),
    }
}

/// Parses a 32-byte Move account address: see [`decode_move_address`].
#[cfg(all(feature = "alloc", any(feature = "sui", feature = "aptos")))]
pub fn parse_move_address(network: &str, address: &str) -> Result<Out, Error> {
    decode_move_address(network, address).map(Out::from)
}

/// Decodes a Kaspa address for `network` (`kaspa`, `kaspa-testnet`,
/// `kaspa-simnet`, `kaspa-devnet`, or `"auto"`), without allocating. The
/// prefix (`kaspa:`, `kaspatest:`, ...) is required, as in rusty-kaspa.
///
/// The script is the script public key (version 0) paying the address:
/// `kaspa` for a Schnorr key (`OP_DATA_32 <x> OP_CHECKSIG`), `kaspa_ecdsa`
/// for an ECDSA key (`OP_DATA_33 <key> OP_CHECKSIGECDSA`) and `kaspa_p2sh`
/// for a script hash (`OP_BLAKE2B OP_DATA_32 <hash> OP_EQUAL`).
#[cfg(feature = "kaspa")]
pub fn decode_kaspa_address(network: &str, address: &str) -> Result<DecodedAddress, Error> {
    use crate::kaspa::{AddressVersion, KaspaAddress, Prefix};
    let a: KaspaAddress = address.parse()?;
    let net: &'static [&'static str] = match a.prefix() {
        Prefix::Mainnet => &["kaspa"],
        Prefix::Testnet => &["kaspa-testnet"],
        Prefix::Simnet => &["kaspa-simnet"],
        Prefix::Devnet => &["kaspa-devnet"],
    };
    if network != "auto" {
        kaspa_prefix(network).ok_or(Error::UnsupportedNetwork)?;
        if net[0] != network {
            return Err(Error::NetworkMismatch);
        }
    }
    let format = match a.version() {
        AddressVersion::PubKey => "kaspa",
        AddressVersion::PubKeyEcdsa => "kaspa_ecdsa",
        AddressVersion::ScriptHash => "kaspa_p2sh",
    };
    Ok(DecodedAddress::new(format, &[a.script().as_bytes()], net))
}

/// Parses a Kaspa address: see [`decode_kaspa_address`].
#[cfg(all(feature = "alloc", feature = "kaspa"))]
pub fn parse_kaspa_address(network: &str, address: &str) -> Result<Out, Error> {
    decode_kaspa_address(network, address).map(Out::from)
}

/// Decodes a Litecoin MWEB stealth address (LIP-0004) for `network`
/// (`litecoin`, `litecoin-testnet` or `"auto"`), without allocating.
///
/// The address is the bech32 (not bech32m, and over the 90-character
/// limit) of a version character, 0, and the 33-byte compressed scan and
/// spend public keys, under `ltcmweb` (`tmweb` on the testnet and
/// regtest), as Litecoin Core's `key_io.cpp` encodes it. It is the `mweb`
/// format, whose script is the two keys (66 bytes): not an output script,
/// as MWEB outputs live outside the main chain's scripts; only an MWEB
/// transaction can pay it. Both keys must be valid points
/// ([`Error::InvalidKey`] otherwise), and other versions fail with
/// [`Error::UnsupportedAddressVersion`].
#[cfg(feature = "bitcoin")]
pub fn decode_mweb_address(network: &str, address: &str) -> Result<DecodedAddress, Error> {
    let wanted = match network {
        "auto" => None,
        "litecoin" => Some(MWEB_HRP),
        "litecoin-testnet" => Some(MWEB_TEST_HRP),
        _ => return Err(Error::UnsupportedNetwork),
    };
    let mut keys = [0u8; 66];
    let (hrp, version, len, variant) = bech32::decode_versioned_to_slice(address, &mut keys)
        .map_err(|e| match e {
            bech32::Error::BufferTooSmall => Error::InvalidLength,
            e => e.into(),
        })?;
    let (hrp, networks): (&str, &'static [&'static str]) = if hrp.eq_ignore_ascii_case(MWEB_HRP) {
        (MWEB_HRP, &["litecoin"])
    } else if hrp.eq_ignore_ascii_case(MWEB_TEST_HRP) {
        (MWEB_TEST_HRP, &["litecoin-testnet"])
    } else {
        return Err(Error::UnsupportedNetwork);
    };
    if wanted.is_some_and(|w| w != hrp) {
        return Err(Error::NetworkMismatch);
    }
    if variant != bech32::Variant::Bech32 {
        return Err(bech32::Error::WrongVariant.into());
    }
    if version != 0 {
        return Err(Error::UnsupportedAddressVersion(version));
    }
    if len != 66 {
        return Err(Error::InvalidLength);
    }
    for key in keys.chunks(33) {
        crate::crypto::secp256k1::SecpPublicKey::from_sec1(key).map_err(|_| Error::InvalidKey)?;
    }
    Ok(DecodedAddress::new("mweb", &[&keys], networks))
}

/// Parses a Litecoin MWEB stealth address: see [`decode_mweb_address`].
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub fn parse_mweb_address(network: &str, address: &str) -> Result<Out, Error> {
    decode_mweb_address(network, address).map(Out::from)
}

#[cfg(feature = "alloc")]
impl Out {
    /// The network an address is rendered for: the first of `flags`, then
    /// of the output's own flags.
    fn address_network<'a>(&'a self, flags: &[&'a str]) -> &'a str {
        flags
            .first()
            .copied()
            .or_else(|| self.flags.first().map(String::as_str))
            .unwrap_or("")
    }

    /// Returns the human-readable address for this output. Flags provide network
    /// hints when multiple addresses are possible.
    pub fn address(&self, flags: &[&str]) -> Result<String, Error> {
        let net = self.address_network(flags);
        let mut buf = vec![0u8; MAX_ADDRESS_LEN.max(16 + 2 * self.raw.len())];
        let n = encode_address_to_slice(&self.name, &self.raw, net, &mut buf)?;
        buf.truncate(n);
        Ok(String::from_utf8(buf).expect("addresses are ASCII"))
    }

    /// Returns the token-aware CashAddr address (CHIP-2022-02-CashTokens
    /// types 2 and 3) of a Bitcoin Cash `p2pkh`, `p2sh` or `p2sh32` output,
    /// the network chosen as by [`Out::address`]: it tells senders that the
    /// receiving wallet accepts CashTokens, and pays to the same script as
    /// the plain address.
    ///
    /// Networks other than `bitcoin-cash`, `bitcoin-cash-testnet` and
    /// `bitcoin-cash-regtest` fail with [`Error::UnsupportedNetwork`], other
    /// formats with [`Error::UnsupportedFormat`], and a script that is not
    /// the template of its format with [`Error::InvalidScript`].
    #[cfg(feature = "bitcoin")]
    pub fn token_aware_address(&self, flags: &[&str]) -> Result<String, Error> {
        let template_ok = match (self.base_name(), cashaddr_script(&self.raw)) {
            ("p2pkh" | "p2pukh", Some((typ, _))) => typ == 0,
            ("p2sh", Some((typ, hash))) => typ == 1 && hash.len() == 20,
            ("p2sh32", Some((typ, hash))) => typ == 1 && hash.len() == 32,
            ("p2pkh" | "p2pukh" | "p2sh" | "p2sh32", None) => false,
            _ => return Err(Error::UnsupportedFormat),
        };
        if !template_ok {
            return Err(Error::InvalidScript);
        }
        encode_cashaddr(&self.raw, self.address_network(flags), true)
    }
}

#[cfg(test)]
#[path = "address_chains_tests.rs"]
mod chains_tests;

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

    #[cfg(feature = "solana")]
    #[test]
    fn render_solana_requires_32_bytes() {
        let mut out = [0u8; MAX_ADDRESS_LEN];
        for len in [0, 1, 31, 33, 64] {
            assert_eq!(
                encode_address_to_slice("solana", &[0; 64][..len], "solana", &mut out),
                Err(Error::InvalidScript)
            );
        }
        for key in [[0; 32], [0xff; 32]] {
            let n = encode_address_to_slice("solana", &key, "solana", &mut out).unwrap();
            let addr = core::str::from_utf8(&out[..n]).unwrap();
            assert_eq!(crate::solana_addr::decode_solana_key(addr), Ok(key));
        }
    }

    #[cfg(feature = "bitcoin")]
    #[test]
    fn render_rejects_short_scripts() {
        let mut out = [0u8; MAX_ADDRESS_LEN];
        for fmt in ["p2pkh", "p2sh", "p2wpkh", "p2tr"] {
            assert_eq!(
                encode_address_to_slice(fmt, &[], "bitcoin", &mut out),
                Err(Error::InvalidScript),
                "{fmt}"
            );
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
        // every network the testnet versions are valid on, Bitcoin Cash's
        // legacy addresses included; the first is the one `Out::address`
        // renders on, so the address round-trips
        let d = decode_bitcoin_based_address("auto", addr).unwrap();
        assert_eq!(
            d.networks,
            &[
                "bitcoin-testnet",
                "bitcoin-regtest",
                "bitcoin-cash-testnet",
                "bitcoin-cash-regtest"
            ]
        );
        for net in d.networks {
            let e = decode_bitcoin_based_address(net, addr).unwrap();
            assert_eq!((e.format, &*e.script), ("p2pkh", &p2pkh[..]), "{net}");
        }
        let mut again = [0u8; MAX_ADDRESS_LEN];
        let k = encode_address_to_slice("p2pkh", &d.script, d.networks[0], &mut again).unwrap();
        assert_eq!(&again[..k], addr.as_bytes());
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

    /// The output script a CashAddr type and hash pay to.
    #[cfg(feature = "bitcoin")]
    fn cashaddr_vector_script(typ: u8, hash: &[u8]) -> Option<(&'static str, ScriptBytes)> {
        let mut s = ScriptBytes::new();
        let name = match (typ, hash.len()) {
            (0 | 2, 20) => {
                s.extend_from_slice(&[0x76, 0xa9, 0x14]).unwrap();
                s.extend_from_slice(hash).unwrap();
                s.extend_from_slice(&[0x88, 0xac]).unwrap();
                "p2pkh"
            }
            (1 | 3, 20) => {
                s.extend_from_slice(&[0xa9, 0x14]).unwrap();
                s.extend_from_slice(hash).unwrap();
                s.extend_from_slice(&[0x87]).unwrap();
                "p2sh"
            }
            (1 | 3, 32) => {
                s.extend_from_slice(&[0xaa, 0x20]).unwrap();
                s.extend_from_slice(hash).unwrap();
                s.extend_from_slice(&[0x87]).unwrap();
                "p2sh32"
            }
            _ => return None,
        };
        Some((name, s))
    }

    /// Every vector of the CashAddr test set (the specification's table,
    /// extended with the token-aware types 2 and 3 and P2SH32 by
    /// CHIP-2022-02-CashTokens): bitjson/cashtokens
    /// `test-vectors/cashaddr.json` at commit
    /// 41d2444c17bbfb456d4061953a3ed0e32161571b. Those of the three Bitcoin
    /// Cash networks with an output script decode to it and render back;
    /// the rest (other sizes, type 15, other prefixes) are refused.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn cashaddr_vectors_decode_to_scripts() {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../testdata/cashaddr.json")).unwrap();
        let mut decoded = 0;
        for v in vectors {
            let addr = v["cashaddr"].as_str().unwrap();
            let typ = v["type"].as_u64().unwrap() as u8;
            let hash = hex::decode(v["payload"].as_str().unwrap()).unwrap();
            let (prefix, body) = addr.split_once(':').unwrap();
            let Some((_, net)) = CASHADDR_NETWORKS.iter().find(|(p, _)| *p == prefix) else {
                assert_eq!(
                    decode_cashaddr("auto", addr),
                    Err(Error::UnsupportedNetwork),
                    "{addr}"
                );
                assert_eq!(
                    decode_bitcoin_based_address("auto", addr),
                    Err(Error::InvalidAddress),
                    "{addr}"
                );
                continue;
            };
            let got = decode_cashaddr("auto", addr);
            let Some((name, script)) = cashaddr_vector_script(typ, &hash) else {
                let want = if typ <= 3 {
                    Error::InvalidLength
                } else {
                    Error::UnsupportedAddressVersion(typ)
                };
                assert_eq!(got, Err(want), "{addr}");
                assert_eq!(decode_bitcoin_based_address(net, addr), Err(want), "{addr}");
                continue;
            };
            decoded += 1;
            let got = got.unwrap();
            assert_eq!(got.token_aware, typ >= 2, "{addr}");
            assert_eq!(got.address.format, name, "{addr}");
            assert_eq!(got.address.script, script, "{addr}");
            assert_eq!(got.address.networks, &[*net], "{addr}");
            // the same through the generic decoder, with or without the
            // prefix, and in upper case
            let upper = addr.to_ascii_uppercase();
            for (n, form) in [
                ("auto", addr),
                (net, addr),
                (net, body),
                ("auto", body),
                (net, &upper),
            ] {
                let d = decode_bitcoin_based_address(n, form).unwrap();
                assert_eq!(d, got.address, "{n} {form}");
            }
            // a different Bitcoin Cash network is refused
            let other = if *net == "bitcoin-cash" {
                "bitcoin-cash-testnet"
            } else {
                "bitcoin-cash"
            };
            assert_eq!(
                decode_bitcoin_based_address(other, addr),
                Err(Error::NetworkMismatch)
            );
            assert_eq!(
                decode_bitcoin_based_address("bitcoin", addr),
                Err(Error::NetworkMismatch)
            );
            assert!(decode_bitcoin_based_address(other, body).is_err());

            // rendering
            let mut out = [0u8; MAX_ADDRESS_LEN];
            let n = encode_cashaddr_to_slice(&script, net, typ >= 2, &mut out).unwrap();
            assert_eq!(&out[..n], addr.as_bytes());
            if typ < 2 {
                let n = encode_address_to_slice(name, &script, net, &mut out).unwrap();
                assert_eq!(&out[..n], addr.as_bytes());
            }
        }
        assert_eq!(decoded, 36);
    }

    /// The legacy-to-CashAddr translation table of the CashAddr
    /// specification (bitcoincashorg/bitcoincash.org `spec/cashaddr.md` at
    /// commit a86ce75cbdce8b14fa90b2315ebc7f0d78e6c9cb).
    #[cfg(feature = "bitcoin")]
    #[test]
    fn cashaddr_legacy_translation() {
        for (legacy, cash) in [
            (
                "1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu",
                "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
            ),
            (
                "1KXrWXciRDZUpQwQmuM1DbwsKDLYAYsVLR",
                "bitcoincash:qr95sy3j9xwd2ap32xkykttr4cvcu7as4y0qverfuy",
            ),
            (
                "16w1D5WRVKJuZUsSRzdLp9w3YGcgoxDXb",
                "bitcoincash:qqq3728yw0y47sqn6l2na30mcw6zm78dzqre909m2r",
            ),
            (
                "3CWFddi6m4ndiGyKqzYvsFYagqDLPVMTzC",
                "bitcoincash:ppm2qsznhks23z7629mms6s4cwef74vcwvn0h829pq",
            ),
            (
                "3LDsS579y7sruadqu11beEJoTjdFiFCdX4",
                "bitcoincash:pr95sy3j9xwd2ap32xkykttr4cvcu7as4yc93ky28e",
            ),
            (
                "31nwvkZwyPdgzjBJZXfDmSWsC4ZLKpYyUw",
                "bitcoincash:pqq3728yw0y47sqn6l2na30mcw6zm78dzq5ucqzc37",
            ),
        ] {
            let a = decode_bitcoin_based_address("bitcoin-cash", legacy).unwrap();
            let b = decode_bitcoin_based_address("bitcoin-cash", cash).unwrap();
            assert_eq!(a, b, "{legacy}");
            let mut out = [0u8; MAX_ADDRESS_LEN];
            let n = encode_address_to_slice(a.format, &a.script, "bitcoin-cash", &mut out).unwrap();
            assert_eq!(&out[..n], cash.as_bytes());
        }
    }

    /// The Bitcoin Cash test networks: `bchtest` and `bchreg` CashAddr
    /// prefixes, and the testnet base58 versions for legacy addresses.
    #[cfg(feature = "bitcoin")]
    #[test]
    fn cashaddr_test_networks() {
        let hash = [0x5a; 20];
        let mut p2pkh_script = [0u8; 25];
        p2pkh_script[..3].copy_from_slice(&[0x76, 0xa9, 0x14]);
        p2pkh_script[3..23].copy_from_slice(&hash);
        p2pkh_script[23..].copy_from_slice(&[0x88, 0xac]);
        let mut out = [0u8; MAX_ADDRESS_LEN];
        for (net, prefix) in [
            ("bitcoin-cash", "bitcoincash:q"),
            ("bitcoin-cash-testnet", "bchtest:q"),
            ("bitcoin-cash-regtest", "bchreg:q"),
        ] {
            let n = encode_address_to_slice("p2pkh", &p2pkh_script, net, &mut out).unwrap();
            let addr = core::str::from_utf8(&out[..n]).unwrap();
            assert!(addr.starts_with(prefix), "{addr}");
            let d = decode_bitcoin_based_address("auto", addr).unwrap();
            assert_eq!((d.format, d.networks), ("p2pkh", &[net][..]));
            assert_eq!(&d.script[..], &p2pkh_script[..]);
        }
        // legacy testnet addresses on the Bitcoin Cash test networks
        let n =
            encode_address_to_slice("p2pkh", &p2pkh_script, "bitcoin-testnet", &mut out).unwrap();
        let legacy = core::str::from_utf8(&out[..n]).unwrap();
        for net in ["bitcoin-cash-testnet", "bitcoin-cash-regtest"] {
            let d = decode_bitcoin_based_address(net, legacy).unwrap();
            assert_eq!((d.format, d.networks), ("p2pkh", &[net][..]));
        }
        // p2sh32 has no address outside Bitcoin Cash
        let mut p2sh32 = [0u8; 35];
        p2sh32[..2].copy_from_slice(&[0xaa, 0x20]);
        p2sh32[34] = 0x87;
        assert_eq!(
            encode_address_to_slice("p2sh32", &p2sh32, "bitcoin", &mut out),
            Err(Error::UnsupportedNetwork)
        );
        assert_eq!(
            encode_address_to_slice("p2sh32", &p2sh32[..34], "bitcoin-cash", &mut out),
            Err(Error::InvalidScript)
        );
        assert_eq!(
            encode_cashaddr_to_slice(&p2sh32, "bitcoin", true, &mut out),
            Err(Error::UnsupportedNetwork)
        );
        // an unknown prefix is no CashAddr network
        assert_eq!(
            decode_cashaddr("auto", "prefix:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2"),
            Err(Error::UnsupportedNetwork)
        );
        assert_eq!(
            decode_cashaddr("bitcoin", "qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2"),
            Err(Error::UnsupportedNetwork)
        );
    }
}
