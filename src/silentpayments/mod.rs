//! BIP-352 silent payments: `sp1`/`tsp1` addresses, labels, the sender's
//! output keys and the receiver's scanning, heap-free.
//!
//! A silent payment address carries two public keys: the scan key
//! `B_scan` and the spend key `B_spend` (or a labeled `B_m`). A sender pays
//! it with a taproot output whose key only the receiver can recognize: the
//! key is tweaked by an ECDH secret between the sum of the sender's eligible
//! input keys and `B_scan`, bound to the transaction by the smallest
//! outpoint it spends (`input_hash`).
//!
//! - Addresses: [`SilentPaymentAddress`] encodes and decodes the bech32m
//!   strings (`sp` on mainnet, `tsp` on the test networks; version 0 holds
//!   exactly the two keys, versions 1 to 30 are read forward-compatibly, and
//!   strings may run to [`MAX_ADDRESS_LEN`] characters).
//! - Labels: [`Label`] and [`labeled_spend_key`] give
//!   `B_m = B_spend + hash_BIP0352/Label(b_scan || m)·G`; `m = 0` is the
//!   change label.
//! - Inputs: [`input_public_key`] picks the public key out of an input the
//!   way the BIP requires (P2TR, P2WPKH, P2SH-P2WPKH and P2PKH, with
//!   uncompressed keys, NUMS script paths and everything else skipped), and
//!   [`input_hash`] hashes the smallest outpoint with the key sum.
//! - Sender: [`create_outputs_to_slice`] (or, with `alloc`, `create_outputs`)
//!   sums the private keys, negating odd-y taproot keys, and returns each
//!   recipient's taproot output key, counting `k` per scan key.
//! - Receiver: [`tweak_data`] (or [`tx_tweak_data`] straight from the
//!   transaction's inputs) is the `input_hash·A` point an index server hands to
//!   light clients; [`scan_outputs_to_slice`] (or, with `alloc`,
//!   `scan_outputs`) finds the outputs that pay the wallet, with the private
//!   key tweak that spends each one.
//! - Keys: [`SilentPaymentKeys`] holds the scan and spend secrets; with the
//!   `bip32` feature it derives them along `m/352'/coin'/account'/1'/0` (scan)
//!   and `m/352'/coin'/account'/0'/0` (spend).
//!
//! Secrets are 32-byte big-endian scalars; public keys are 33-byte compressed
//! SEC1; taproot output keys are 32-byte x-only.
//!
//! ```
//! use outscript::crypto::secp256k1::SecpPrivateKey;
//! use outscript::silentpayments::{
//!     self, Label, OutPoint, SilentPaymentAddress, SilentPaymentKeys, SenderKey,
//! };
//!
//! # fn main() -> Result<(), outscript::Error> {
//! # fn h32(s: &str) -> [u8; 32] {
//! #     let mut a = [0u8; 32];
//! #     for (i, b) in a.iter_mut().enumerate() {
//! #         *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
//! #     }
//! #     a
//! # }
//! // the receiver (keys from the BIP-352 test vectors)
//! let keys = SilentPaymentKeys::from_secrets(
//!     &h32("0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c"),
//!     &h32("9d6ad855ce3417ef84e836892e5a56392bfba05fa5d97ccea30e266f540e08b3"),
//! )?;
//! let mut buf = [0u8; silentpayments::V0_ADDRESS_MAX_LEN];
//! let n = keys.address(None)?.encode_to_slice("sp", &mut buf)?;
//! let addr = core::str::from_utf8(&buf[..n]).unwrap();
//! assert_eq!(
//!     addr,
//!     "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv"
//! );
//!
//! // the sender: one P2WPKH input
//! let recipient = SilentPaymentAddress::decode_with_hrp("sp", addr)?;
//! let secret = [0x11u8; 32];
//! let outpoint = OutPoint { txid: [0x22; 32], vout: 1 };
//! let mut out = [[0u8; 32]; 1];
//! silentpayments::create_outputs_to_slice(
//!     &[SenderKey { secret: &secret, is_taproot: false }],
//!     &[outpoint],
//!     &[recipient],
//!     &mut out,
//! )?;
//!
//! // the receiver, from the input's public key and the outpoint
//! let input_key = SecpPrivateKey::from_bytes(&secret)?.public_key().serialize_compressed();
//! let a_sum = silentpayments::sum_public_keys(&[input_key])?.unwrap();
//! let tweak = silentpayments::tweak_data(&[outpoint], &a_sum)?;
//! let mut found = [silentpayments::FoundOutput::default(); 1];
//! let labels: [Label; 0] = [];
//! let n = silentpayments::scan_outputs_to_slice(
//!     keys.scan_secret(),
//!     &keys.spend_key(),
//!     &tweak,
//!     &out,
//!     &labels[..],
//!     &mut found,
//! )?;
//! assert_eq!(n, 1);
//! assert_eq!(found[0].output_key, out[0]);
//! # Ok(())
//! # }
//! ```

pub use crate::Error;

use purecrypto::ec::secp256k1::{AffinePoint, ProjectivePoint, Scalar};
use purecrypto::zeroize::Zeroizing;

use crate::crypto::secp256k1::tagged_hash;
use crate::hash::hash160;
#[cfg(feature = "alloc")]
use crate::prelude::*;

#[cfg(all(test, feature = "alloc"))]
mod tests;

/// The per-group recipient limit `K_max`: a sender fails if more than this
/// many outputs go to one scan key, and a receiver stops scanning at
/// `k = K_MAX`.
pub const K_MAX: u32 = 2323;

/// The BIP-341 NUMS point `H` (x-only): a script-path spend with this
/// internal key is not used for the shared secret.
pub const NUMS_H: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// The BIP-43 purpose of silent payment key derivation.
pub const PURPOSE: u32 = 352;

/// The human-readable part of mainnet addresses.
pub const HRP_MAINNET: &str = "sp";
/// The human-readable part of test-network addresses (testnet, signet,
/// regtest).
pub const HRP_TESTNET: &str = "tsp";

/// The longest address accepted (BIP-352 recommends this limit, as later
/// versions may carry more data).
pub const MAX_ADDRESS_LEN: usize = 1023;

/// The length of a version 0 address with the 3-character test-network
/// prefix: a buffer of this size holds any address [`encode_to_slice`]
/// writes for `sp` or `tsp`.
///
/// [`encode_to_slice`]: SilentPaymentAddress::encode_to_slice
pub const V0_ADDRESS_MAX_LEN: usize = 117;

// ---------------------------------------------------------------------------
// Curve helpers
// ---------------------------------------------------------------------------

/// Parses a 33-byte compressed key.
fn point(bytes: &[u8; 33]) -> Result<AffinePoint, Error> {
    if bytes[0] != 0x02 && bytes[0] != 0x03 {
        return Err(Error::InvalidKey);
    }
    AffinePoint::from_sec1(bytes).map_err(|_| Error::InvalidKey)
}

/// The even-y point with x coordinate `x`.
fn lift_x(x: &[u8; 32]) -> Result<AffinePoint, Error> {
    let mut c = [0x02u8; 33];
    c[1..].copy_from_slice(x);
    point(&c)
}

/// A non-zero scalar below the group order.
fn scalar(bytes: &[u8; 32]) -> Result<Scalar, Error> {
    let s = Scalar::from_bytes_be(bytes).map_err(|_| Error::InvalidKey)?;
    if bool::from(s.is_zero()) {
        return Err(Error::InvalidKey);
    }
    Ok(s)
}

fn affine(p: &ProjectivePoint) -> Result<AffinePoint, Error> {
    p.to_affine().ok_or(Error::InvalidKey)
}

fn has_odd_y(p: &AffinePoint) -> bool {
    p.y_bytes()[31] & 1 == 1
}

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn polymod_step(chk: u32, v: u8) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let b = chk >> 25;
    let mut chk = ((chk & 0x1ff_ffff) << 5) ^ (v as u32);
    for (i, g) in GEN.iter().enumerate() {
        if (b >> i) & 1 == 1 {
            chk ^= g;
        }
    }
    chk
}

fn hrp_polymod(hrp: &[u8]) -> u32 {
    let mut chk = 1;
    for &c in hrp {
        chk = polymod_step(chk, c.to_ascii_lowercase() >> 5);
    }
    chk = polymod_step(chk, 0);
    for &c in hrp {
        chk = polymod_step(chk, c.to_ascii_lowercase() & 31);
    }
    chk
}

fn charset_value(c: u8) -> Option<u8> {
    let c = c.to_ascii_lowercase();
    CHARSET.iter().position(|&x| x == c).map(|p| p as u8)
}

/// A silent payment address: its version and the receiver's scan and
/// (possibly labeled) spend keys, 33-byte compressed.
///
/// The keys are checked when an address is decoded or built from keys; an
/// address assembled by hand with invalid keys fails later, with
/// [`Error::InvalidKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SilentPaymentAddress {
    /// The address version: 0 for this BIP. Versions 1 to 30 decode
    /// (keeping only the two keys); 31 is rejected.
    pub version: u8,
    /// `B_scan`.
    pub scan_key: [u8; 33],
    /// `B_spend`, or the labeled `B_m`.
    pub spend_key: [u8; 33],
}

impl SilentPaymentAddress {
    /// A version 0 address for the scan key and the (possibly labeled) spend
    /// key. Fails with [`Error::InvalidKey`] if either is not a compressed
    /// point.
    pub fn new(scan_key: &[u8; 33], spend_key: &[u8; 33]) -> Result<Self, Error> {
        point(scan_key)?;
        point(spend_key)?;
        Ok(SilentPaymentAddress {
            version: 0,
            scan_key: *scan_key,
            spend_key: *spend_key,
        })
    }

    /// The version 0 address with label `m` (`B_m = B_spend + label·G`), for
    /// the scan secret and the unlabeled spend key.
    pub fn labeled(scan_secret: &[u8; 32], spend_key: &[u8; 33], m: u32) -> Result<Self, Error> {
        let scan_key = public_key(scan_secret)?;
        let b_m = labeled_spend_key(scan_secret, spend_key, m)?;
        Ok(SilentPaymentAddress {
            version: 0,
            scan_key,
            spend_key: b_m,
        })
    }

    /// Writes the bech32m address under `hrp` (such as [`HRP_MAINNET`]) into
    /// `out`, returning its length. `hrp` must be lower-case printable ASCII;
    /// the version must be at most 30.
    /// [`V0_ADDRESS_MAX_LEN`] bytes suffice for `sp` and `tsp`.
    pub fn encode_to_slice(&self, hrp: &str, out: &mut [u8]) -> Result<usize, Error> {
        let h = hrp.as_bytes();
        if h.is_empty()
            || h.iter()
                .any(|&c| !(33..=126).contains(&c) || c.is_ascii_uppercase())
        {
            return Err(Error::InvalidAddress);
        }
        if self.version > 30 {
            return Err(Error::UnsupportedAddressVersion(self.version));
        }
        // hrp, '1', version, 66 bytes in 106 groups, checksum
        let len = h.len() + 1 + 1 + 106 + 6;
        if len > MAX_ADDRESS_LEN {
            return Err(Error::TooLarge);
        }
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        out[..h.len()].copy_from_slice(h);
        out[h.len()] = b'1';
        let mut pos = h.len() + 1;
        let mut chk = hrp_polymod(h);
        let mut emit = |v: u8, out: &mut [u8]| {
            chk = polymod_step(chk, v);
            out[pos] = CHARSET[v as usize];
            pos += 1;
        };
        emit(self.version, out);
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in self.scan_key.iter().chain(self.spend_key.iter()) {
            acc = (acc << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                emit(((acc >> bits) & 31) as u8, out);
            }
        }
        if bits > 0 {
            emit(((acc << (5 - bits)) & 31) as u8, out);
        }
        for _ in 0..6 {
            chk = polymod_step(chk, 0);
        }
        chk ^= BECH32M_CONST;
        for i in 0..6 {
            out[pos + i] = CHARSET[((chk >> (5 * (5 - i))) & 31) as usize];
        }
        Ok(len)
    }

    /// The bech32m address under `hrp`.
    #[cfg(feature = "alloc")]
    pub fn encode(&self, hrp: &str) -> Result<String, Error> {
        let mut buf = vec![0u8; hrp.len() + 1 + 1 + 106 + 6];
        let n = self.encode_to_slice(hrp, &mut buf)?;
        buf.truncate(n);
        Ok(String::from_utf8(buf).expect("bech32 is ASCII"))
    }

    /// Decodes an address, returning its human-readable part (as written)
    /// and the address.
    ///
    /// The string must be bech32m, all lower or all upper case, and at most
    /// [`MAX_ADDRESS_LEN`] characters. A version 0 address must carry exactly
    /// 66 bytes; versions 1 to 30 carry at least 66, of which the first 66
    /// are the keys; version 31 fails with
    /// [`Error::UnsupportedAddressVersion`].
    pub fn decode(s: &str) -> Result<(&str, Self), Error> {
        let bytes = s.as_bytes();
        if bytes.len() > MAX_ADDRESS_LEN {
            return Err(Error::TooLarge);
        }
        if bytes.iter().any(|&c| !(33..=126).contains(&c)) {
            return Err(Error::InvalidAddress);
        }
        if bytes.iter().any(u8::is_ascii_lowercase) && bytes.iter().any(u8::is_ascii_uppercase) {
            return Err(Error::InvalidAddress);
        }
        let sep = s.rfind('1').ok_or(Error::InvalidAddress)?;
        // a non-empty hrp, the version and the checksum
        if sep == 0 || sep + 1 + 1 + 6 > bytes.len() {
            return Err(Error::InvalidAddress);
        }
        let (hrp, data) = (&s[..sep], &bytes[sep + 1..]);
        let mut chk = hrp_polymod(hrp.as_bytes());
        for &c in data {
            chk = polymod_step(chk, charset_value(c).ok_or(Error::InvalidAddress)?);
        }
        if chk != BECH32M_CONST {
            return Err(Error::BadChecksum);
        }
        let data = &data[..data.len() - 6];
        let version = charset_value(data[0]).expect("checked");
        if version == 31 {
            return Err(Error::UnsupportedAddressVersion(version));
        }
        let mut keys = [0u8; 66];
        let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
        for &c in &data[1..] {
            acc = ((acc << 5) | charset_value(c).expect("checked") as u32) & 0xfff;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                if let Some(b) = keys.get_mut(n) {
                    *b = (acc >> bits) as u8;
                }
                n += 1;
            }
        }
        // at most 4 padding bits, all zero
        if bits >= 5 || (acc & ((1 << bits) - 1)) != 0 {
            return Err(Error::InvalidAddress);
        }
        if n < 66 || (version == 0 && n != 66) {
            return Err(Error::InvalidLength);
        }
        let mut addr = SilentPaymentAddress::new(
            keys[..33].try_into().expect("33 bytes"),
            keys[33..].try_into().expect("33 bytes"),
        )?;
        addr.version = version;
        Ok((hrp, addr))
    }

    /// Decodes an address whose human-readable part must be `hrp` (compared
    /// without regard to ASCII case); fails with [`Error::NetworkMismatch`]
    /// otherwise.
    pub fn decode_with_hrp(hrp: &str, s: &str) -> Result<Self, Error> {
        let (got, addr) = Self::decode(s)?;
        if !got.eq_ignore_ascii_case(hrp) {
            return Err(Error::NetworkMismatch);
        }
        Ok(addr)
    }
}

// ---------------------------------------------------------------------------
// Keys and labels
// ---------------------------------------------------------------------------

/// The compressed public key of a secret.
fn public_key(secret: &[u8; 32]) -> Result<[u8; 33], Error> {
    Ok(affine(&ProjectivePoint::mul_generator(&scalar(secret)?))?.to_sec1_compressed())
}

/// The label tweak `hash_BIP0352/Label(ser256(b_scan) || ser32(m))`.
pub fn label_tweak(scan_secret: &[u8; 32], m: u32) -> Result<[u8; 32], Error> {
    let t = tagged_hash("BIP0352/Label", &[scan_secret, &m.to_be_bytes()]);
    scalar(&t)?;
    Ok(t)
}

/// The labeled spend key `B_m = B_spend + label_tweak(b_scan, m)·G`.
pub fn labeled_spend_key(
    scan_secret: &[u8; 32],
    spend_key: &[u8; 33],
    m: u32,
) -> Result<[u8; 33], Error> {
    let t = scalar(&label_tweak(scan_secret, m)?)?;
    let b_m = ProjectivePoint::mul_generator(&t).add(&point(spend_key)?.to_projective());
    Ok(affine(&b_m)?.to_sec1_compressed())
}

/// A label the receiver scans for: its integer `m`, its tweak and the tweak's
/// point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Label {
    /// The label integer (`0` is the change label).
    pub m: u32,
    /// `hash_BIP0352/Label(ser256(b_scan) || ser32(m))`.
    pub tweak: [u8; 32],
    /// `tweak·G`, compressed.
    pub point: [u8; 33],
}

impl Label {
    /// Computes label `m` for the scan secret.
    pub fn new(scan_secret: &[u8; 32], m: u32) -> Result<Label, Error> {
        let tweak = label_tweak(scan_secret, m)?;
        Ok(Label {
            m,
            tweak,
            point: public_key(&tweak)?,
        })
    }
}

/// A set of labels the scanner can look up.
///
/// A slice of [`Label`] is searched by adding each label to the candidate
/// key, which suits a handful of labels. For many labels (a wallet recovering
/// from a seed may check 100,000), implement this over a map from
/// [`Label::point`] to the label: the scanner then subtracts the candidate
/// key from each output and looks the difference up.
pub trait LabelLookup {
    /// The label whose point is `point`, if any.
    fn lookup(&self, point: &[u8; 33]) -> Option<Label>;

    /// All the labels, when there are few enough to try one by one; `None`
    /// (the default) has the scanner use [`lookup`](Self::lookup) instead.
    fn as_slice(&self) -> Option<&[Label]> {
        None
    }
}

impl LabelLookup for [Label] {
    fn lookup(&self, point: &[u8; 33]) -> Option<Label> {
        self.iter().find(|l| l.point == *point).copied()
    }

    fn as_slice(&self) -> Option<&[Label]> {
        Some(self)
    }
}

/// A receiver's scan and spend secrets.
///
/// Both secrets are wiped when the value is dropped.
#[derive(Clone)]
pub struct SilentPaymentKeys {
    scan_secret: Zeroizing<[u8; 32]>,
    spend_secret: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for SilentPaymentKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SilentPaymentKeys").finish_non_exhaustive()
    }
}

impl SilentPaymentKeys {
    /// The keys from the scan secret `b_scan` and the spend secret
    /// `b_spend`; fails with [`Error::InvalidKey`] unless both are valid
    /// secp256k1 secrets.
    pub fn from_secrets(scan_secret: &[u8; 32], spend_secret: &[u8; 32]) -> Result<Self, Error> {
        scalar(scan_secret)?;
        scalar(spend_secret)?;
        Ok(SilentPaymentKeys {
            scan_secret: Zeroizing::new(*scan_secret),
            spend_secret: Zeroizing::new(*spend_secret),
        })
    }

    /// Derives the keys from a BIP-32 master key: the scan key at
    /// `m/352'/coin_type'/account'/1'/0` and the spend key at
    /// `m/352'/coin_type'/account'/0'/0`. `coin_type` and `account` are
    /// given unhardened (`0` for Bitcoin, `1` for the test networks).
    #[cfg(feature = "bip32")]
    pub fn from_bip32(
        master: &crate::bip32::ExtendedPrivKey,
        coin_type: u32,
        account: u32,
    ) -> Result<Self, Error> {
        use crate::bip32::harden;
        if coin_type >= crate::bip32::HARDENED || account >= crate::bip32::HARDENED {
            return Err(Error::InvalidPath);
        }
        let base = master.derive_path([harden(PURPOSE), harden(coin_type), harden(account)])?;
        let scan = base.derive_path([harden(1), 0])?;
        let spend = base.derive_path([harden(0), 0])?;
        Self::from_secrets(
            &scan.private_key().secret_bytes(),
            &spend.private_key().secret_bytes(),
        )
    }

    /// The scan secret `b_scan`.
    pub fn scan_secret(&self) -> &[u8; 32] {
        &self.scan_secret
    }

    /// The spend secret `b_spend`.
    pub fn spend_secret(&self) -> &[u8; 32] {
        &self.spend_secret
    }

    /// The scan key `B_scan`.
    pub fn scan_key(&self) -> [u8; 33] {
        public_key(&self.scan_secret).expect("checked secret")
    }

    /// The (unlabeled) spend key `B_spend`.
    pub fn spend_key(&self) -> [u8; 33] {
        public_key(&self.spend_secret).expect("checked secret")
    }

    /// The version 0 address, with label `m` if given (`Some(0)` is the
    /// change address).
    pub fn address(&self, label: Option<u32>) -> Result<SilentPaymentAddress, Error> {
        match label {
            None => SilentPaymentAddress::new(&self.scan_key(), &self.spend_key()),
            Some(m) => SilentPaymentAddress::labeled(&self.scan_secret, &self.spend_key(), m),
        }
    }

    /// Label `m`, to scan for.
    pub fn label(&self, m: u32) -> Result<Label, Error> {
        Label::new(&self.scan_secret, m)
    }

    /// The private key of a found output: `b_spend + tweak` (not yet negated
    /// for BIP-340; a taproot signer does that).
    pub fn output_secret(&self, found: &FoundOutput) -> Result<Zeroizing<[u8; 32]>, Error> {
        found.spend_secret(&self.spend_secret)
    }
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// A transaction outpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OutPoint {
    /// The txid in its serialized (internal) byte order: the reverse of the
    /// hex usually displayed.
    pub txid: [u8; 32],
    /// The output index.
    pub vout: u32,
}

impl OutPoint {
    /// The 36-byte serialization: the txid, then the index little-endian.
    pub fn to_bytes(&self) -> [u8; 36] {
        let mut b = [0u8; 36];
        b[..32].copy_from_slice(&self.txid);
        b[32..].copy_from_slice(&self.vout.to_le_bytes());
        b
    }
}

/// Whether a previous output is a witness program of version 2 or above.
/// BIP-352 v0 skips transactions spending such an output, for both senders
/// and receivers.
pub fn is_future_segwit(prev_script_pubkey: &[u8]) -> bool {
    // OP_2 to OP_16, then a single 2- to 40-byte push
    matches!(prev_script_pubkey, [0x52..=0x60, len, rest @ ..]
        if (2..=40).contains(len) && rest.len() == *len as usize)
}

fn is_p2tr(spk: &[u8]) -> Option<&[u8; 32]> {
    match spk {
        [0x51, 0x20, x @ ..] => x.try_into().ok(),
        _ => None,
    }
}

fn is_p2wpkh(spk: &[u8]) -> bool {
    matches!(spk, [0x00, 0x14, h @ ..] if h.len() == 20)
}

/// The public key an input contributes to the shared secret, if any.
///
/// `prev_script_pubkey` is the scriptPubKey the input spends; `script_sig`
/// and `witness` are the input's, as in the signed transaction. Following
/// BIP-352:
///
/// - P2TR: the output key, lifted to even y, unless the input is a script
///   path spend whose internal key is [`NUMS_H`] (an annex is ignored);
/// - P2WPKH and P2SH-P2WPKH: the last witness item, if a compressed key;
/// - P2PKH: the compressed key in the scriptSig that hashes to the
///   scriptPubKey's hash, searched from the end, so malleated scriptSigs
///   still give the right key;
/// - anything else, and uncompressed keys: `None`.
///
/// The transaction is assumed consensus-valid.
pub fn input_public_key(
    prev_script_pubkey: &[u8],
    script_sig: &[u8],
    witness: &[&[u8]],
) -> Option<[u8; 33]> {
    let compressed = |item: &[u8]| -> Option<[u8; 33]> {
        let key: [u8; 33] = item.try_into().ok()?;
        point(&key).ok().map(|_| key)
    };
    match prev_script_pubkey {
        // P2PKH
        [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => {
            if script_sig.len() < 33 {
                return None;
            }
            (33..=script_sig.len()).rev().find_map(|end| {
                let window = &script_sig[end - 33..end];
                if (window[0] == 0x02 || window[0] == 0x03) && hash160(window)[..] == *hash {
                    compressed(window)
                } else {
                    None
                }
            })
        }
        // P2SH: only P2SH-P2WPKH
        [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => match script_sig {
            [0x16, redeem @ ..] if is_p2wpkh(redeem) => compressed(witness.last()?),
            _ => None,
        },
        spk if is_p2wpkh(spk) => compressed(witness.last()?),
        spk => {
            let output_key = is_p2tr(spk)?;
            let mut stack = witness;
            if stack.is_empty() {
                return None;
            }
            if stack.len() > 1 && stack.last()?.first() == Some(&0x50) {
                stack = &stack[..stack.len() - 1];
            }
            if stack.len() > 1 {
                // script path: <...> <script> <control block>
                let cb = stack.last()?;
                if cb.len() < 33 || cb.len() > 33 + 32 * 128 || (cb.len() - 33) % 32 != 0 {
                    return None;
                }
                if cb[1..33] == NUMS_H {
                    return None;
                }
            }
            lift_x(output_key).ok().map(|p| p.to_sec1_compressed())
        }
    }
}

/// The sum `A` of the inputs' public keys, or `None` for the point at
/// infinity (or no keys). Fails with [`Error::InvalidKey`] on a key that is
/// not a compressed point.
pub fn sum_public_keys<'a>(
    keys: impl IntoIterator<Item = &'a [u8; 33]>,
) -> Result<Option<[u8; 33]>, Error> {
    let mut sum = ProjectivePoint::identity();
    for k in keys {
        sum = sum.add(&point(k)?.to_projective());
    }
    Ok(sum.to_affine().map(|p| p.to_sec1_compressed()))
}

/// The smallest outpoint, by its 36-byte serialization, or `None` for no
/// outpoints.
pub fn smallest_outpoint<'a>(
    outpoints: impl IntoIterator<Item = &'a OutPoint>,
) -> Option<[u8; 36]> {
    outpoints.into_iter().map(OutPoint::to_bytes).min()
}

/// `input_hash = hash_BIP0352/Inputs(outpoint_L || A)`, over the smallest of
/// all the transaction's `outpoints` (every input, eligible or not) and the
/// key sum `A`. Fails with [`Error::NoInputs`] for no outpoints, and with
/// [`Error::InvalidKey`] if the hash is not a valid scalar.
pub fn input_hash(outpoints: &[OutPoint], a_sum: &[u8; 33]) -> Result<[u8; 32], Error> {
    let lowest = smallest_outpoint(outpoints).ok_or(Error::NoInputs)?;
    let h = tagged_hash("BIP0352/Inputs", &[&lowest, a_sum]);
    scalar(&h)?;
    Ok(h)
}

/// The tweak data `input_hash·A`: what an index server publishes per
/// transaction so a light client can scan with one ECDH each
/// ([`receiver_shared_secret`]).
pub fn tweak_data(outpoints: &[OutPoint], a_sum: &[u8; 33]) -> Result<[u8; 33], Error> {
    let h = scalar(&input_hash(outpoints, a_sum)?)?;
    let a = point(a_sum)?;
    Ok(affine(&a.to_projective().mul(&h))?.to_sec1_compressed())
}

/// One transaction input, as signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxInput<'a> {
    /// The outpoint it spends.
    pub outpoint: OutPoint,
    /// Its scriptSig.
    pub script_sig: &'a [u8],
    /// Its witness stack.
    pub witness: &'a [&'a [u8]],
    /// The scriptPubKey of the output it spends.
    pub prev_script_pubkey: &'a [u8],
}

/// The tweak data of a transaction, from its inputs: `None` when the
/// transaction is not scanned (it spends a witness program of version 2 or
/// above, has no eligible input, or its input keys sum to the point at
/// infinity).
///
/// Whether the transaction has a taproot output is left to the caller.
pub fn tx_tweak_data(inputs: &[TxInput<'_>]) -> Result<Option<[u8; 33]>, Error> {
    if inputs
        .iter()
        .any(|i| is_future_segwit(i.prev_script_pubkey))
    {
        return Ok(None);
    }
    let mut sum = ProjectivePoint::identity();
    for i in inputs {
        if let Some(k) = input_public_key(i.prev_script_pubkey, i.script_sig, i.witness) {
            sum = sum.add(&point(&k)?.to_projective());
        }
    }
    let Some(a) = sum.to_affine() else {
        return Ok(None);
    };
    // with at most a few thousand inputs, a second pass beats a buffer
    let mut lowest: Option<[u8; 36]> = None;
    for i in inputs {
        let b = i.outpoint.to_bytes();
        if lowest.is_none_or(|l| b < l) {
            lowest = Some(b);
        }
    }
    let a_bytes = a.to_sec1_compressed();
    let h = tagged_hash("BIP0352/Inputs", &[&lowest.expect("non-empty"), &a_bytes]);
    let h = scalar(&h)?;
    Ok(Some(
        affine(&a.to_projective().mul(&h))?.to_sec1_compressed(),
    ))
}

// ---------------------------------------------------------------------------
// Shared secret and output keys
// ---------------------------------------------------------------------------

/// `t_k = hash_BIP0352/SharedSecret(ser_P(ecdh_shared_secret) || ser32(k))`.
pub fn shared_secret_tweak(shared_secret: &[u8; 33], k: u32) -> Result<[u8; 32], Error> {
    let t = tagged_hash("BIP0352/SharedSecret", &[shared_secret, &k.to_be_bytes()]);
    scalar(&t)?;
    Ok(t)
}

/// The x-only taproot output key `P_k = B_m + t_k·G`.
pub fn output_key(
    shared_secret: &[u8; 33],
    spend_key: &[u8; 33],
    k: u32,
) -> Result<[u8; 32], Error> {
    let t = scalar(&shared_secret_tweak(shared_secret, k)?)?;
    let p = ProjectivePoint::mul_generator(&t).add(&point(spend_key)?.to_projective());
    Ok(affine(&p)?.x_bytes())
}

/// The receiver's `ecdh_shared_secret = b_scan·tweak_data`.
pub fn receiver_shared_secret(
    scan_secret: &[u8; 32],
    tweak_data: &[u8; 33],
) -> Result<[u8; 33], Error> {
    let b = scalar(scan_secret)?;
    Ok(affine(&point(tweak_data)?.to_projective().mul(&b))?.to_sec1_compressed())
}

/// The private key of one of the sender's eligible inputs.
#[derive(Clone, Copy)]
pub struct SenderKey<'a> {
    /// The input's private key: for P2TR, the tweaked key of the output key.
    pub secret: &'a [u8; 32],
    /// Whether the input is P2TR (its key is negated if its point has odd y).
    pub is_taproot: bool,
}

impl core::fmt::Debug for SenderKey<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SenderKey")
            .field("is_taproot", &self.is_taproot)
            .finish_non_exhaustive()
    }
}

fn sum_secret_scalar(keys: &[SenderKey<'_>]) -> Result<Scalar, Error> {
    if keys.is_empty() {
        return Err(Error::NoInputs);
    }
    let mut sum = Scalar::ZERO;
    for k in keys {
        let mut a = scalar(k.secret)?;
        if k.is_taproot && has_odd_y(&affine(&ProjectivePoint::mul_generator(&a))?) {
            a = a.negate();
        }
        sum = sum.add(&a);
    }
    if bool::from(sum.is_zero()) {
        return Err(Error::InvalidKey);
    }
    Ok(sum)
}

/// The sum `a` of the eligible inputs' private keys, odd-y taproot keys
/// negated. Fails with [`Error::NoInputs`] for no keys and
/// [`Error::InvalidKey`] if the sum is zero.
pub fn sum_private_keys(keys: &[SenderKey<'_>]) -> Result<Zeroizing<[u8; 32]>, Error> {
    Ok(Zeroizing::new(sum_secret_scalar(keys)?.to_bytes_be()))
}

/// The sender's `ecdh_shared_secret = input_hash·a·B_scan`, for the key sum
/// `a` ([`sum_private_keys`]) and [`input_hash`].
pub fn sender_shared_secret(
    a_sum: &[u8; 32],
    input_hash: &[u8; 32],
    scan_key: &[u8; 33],
) -> Result<[u8; 33], Error> {
    let e = scalar(input_hash)?.mul(&scalar(a_sum)?);
    Ok(affine(&point(scan_key)?.to_projective().mul(&e))?.to_sec1_compressed())
}

/// Computes the taproot output key paying each recipient, writing the
/// x-only key for `recipients[i]` into `out[i]`.
///
/// `keys` are the private keys of the transaction's eligible inputs (see
/// [`input_public_key`] for which those are), `outpoints` all its inputs'
/// outpoints. Recipients sharing a scan key form a group, counted by `k` in
/// the order given; the same address listed twice receives two outputs. Each
/// output must appear in the transaction.
///
/// Fails with [`Error::NoInputs`] without eligible keys,
/// [`Error::InvalidKey`] if the keys sum to zero (or a recipient key is
/// invalid), [`Error::TooLarge`] if a group exceeds [`K_MAX`], and
/// [`Error::BufferTooSmall`] if `out` is shorter than `recipients`.
pub fn create_outputs_to_slice(
    keys: &[SenderKey<'_>],
    outpoints: &[OutPoint],
    recipients: &[SilentPaymentAddress],
    out: &mut [[u8; 32]],
) -> Result<(), Error> {
    let out = out
        .get_mut(..recipients.len())
        .ok_or(Error::BufferTooSmall)?;
    let a = sum_secret_scalar(keys)?;
    let a_point = affine(&ProjectivePoint::mul_generator(&a))?.to_sec1_compressed();
    let e = scalar(&input_hash(outpoints, &a_point)?)?.mul(&a);
    for (i, r) in recipients.iter().enumerate() {
        if recipients[..i].iter().any(|p| p.scan_key == r.scan_key) {
            continue; // the group was done at its first member
        }
        let group = recipients[i..]
            .iter()
            .filter(|p| p.scan_key == r.scan_key)
            .count();
        if group > K_MAX as usize {
            return Err(Error::TooLarge);
        }
    }
    for (i, r) in recipients.iter().enumerate() {
        if recipients[..i].iter().any(|p| p.scan_key == r.scan_key) {
            continue;
        }
        let ss = affine(&point(&r.scan_key)?.to_projective().mul(&e))?.to_sec1_compressed();
        let mut k = 0u32;
        for (j, member) in recipients.iter().enumerate().skip(i) {
            if member.scan_key == r.scan_key {
                out[j] = output_key(&ss, &member.spend_key, k)?;
                k += 1;
            }
        }
    }
    Ok(())
}

/// [`create_outputs_to_slice`] into a vector, one key per recipient.
#[cfg(feature = "alloc")]
pub fn create_outputs(
    keys: &[SenderKey<'_>],
    outpoints: &[OutPoint],
    recipients: &[SilentPaymentAddress],
) -> Result<Vec<[u8; 32]>, Error> {
    let mut out = vec![[0u8; 32]; recipients.len()];
    create_outputs_to_slice(keys, outpoints, recipients, &mut out)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

/// An output that pays the wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FoundOutput {
    /// Its index in the scanned output list.
    pub output_index: usize,
    /// Its x-only taproot output key.
    pub output_key: [u8; 32],
    /// The private key tweak: `t_k`, plus the label tweak for a labeled
    /// output. The output's private key is `b_spend + tweak`.
    pub tweak: [u8; 32],
    /// The label it was paid to, if any.
    pub label: Option<u32>,
}

impl FoundOutput {
    /// The output's private key `b_spend + tweak` (not yet negated for
    /// BIP-340; a taproot signer does that).
    pub fn spend_secret(&self, spend_secret: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
        let d = scalar(spend_secret)?
            .add(&Scalar::from_bytes_be(&self.tweak).map_err(|_| Error::InvalidKey)?);
        if bool::from(d.is_zero()) {
            return Err(Error::InvalidKey);
        }
        Ok(Zeroizing::new(d.to_bytes_be()))
    }
}

fn add_tweaks(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32], Error> {
    Ok(scalar(a)?.add(&scalar(b)?).to_bytes_be())
}

/// Finds the outputs of one transaction that pay the wallet.
///
/// `outputs` are the x-only keys of all the transaction's taproot outputs
/// (spent or not), `tweak_data` its `input_hash·A` ([`tweak_data`],
/// [`tx_tweak_data`]). `labels` are the labels to recognize; BIP-352 asks
/// wallets to always include the change label `m = 0`. Matches are written to
/// `found` in the order of `k`; the count is returned.
///
/// Scanning stops at the first `k` that matches no output, or at [`K_MAX`].
/// Fails with [`Error::BufferTooSmall`] when `found` fills up before that
/// (`min(outputs.len(), K_MAX)` entries always suffice), and with
/// [`Error::InvalidKey`] on invalid keys.
pub fn scan_outputs_to_slice<L: LabelLookup + ?Sized>(
    scan_secret: &[u8; 32],
    spend_key: &[u8; 33],
    tweak_data: &[u8; 33],
    outputs: &[[u8; 32]],
    labels: &L,
    found: &mut [FoundOutput],
) -> Result<usize, Error> {
    let ss = receiver_shared_secret(scan_secret, tweak_data)?;
    let b_spend = point(spend_key)?.to_projective();
    let mut n = 0usize;
    // an output already found is out of the running
    let taken = |found: &[FoundOutput], idx: usize| found.iter().any(|f| f.output_index == idx);
    for k in 0..K_MAX {
        let t_bytes = shared_secret_tweak(&ss, k)?;
        let p_k = ProjectivePoint::mul_generator(&scalar(&t_bytes)?).add(&b_spend);
        let p_k_x = p_k.to_affine().map(|p| p.x_bytes());
        // the first output, in order, that is P_k or P_k plus a label
        let mut hit: Option<(usize, Option<Label>)> = None;
        if let Some(x) = p_k_x {
            hit = outputs
                .iter()
                .enumerate()
                .find(|(i, o)| **o == x && !taken(&found[..n], *i))
                .map(|(i, _)| (i, None));
        }
        match labels.as_slice() {
            Some(list) => {
                // P_k + label for each label: its x matches an output of
                // either parity
                for l in list {
                    let cand = p_k.add(&point(&l.point)?.to_projective());
                    let Some(c) = cand.to_affine() else { continue };
                    let cx = c.x_bytes();
                    let limit = hit.map_or(outputs.len(), |(i, _)| i);
                    if let Some(i) =
                        (0..limit).find(|&i| outputs[i] == cx && !taken(&found[..n], i))
                    {
                        hit = Some((i, Some(*l)));
                    }
                }
            }
            None => {
                let limit = hit.map_or(outputs.len(), |(i, _)| i);
                let neg_p_k = p_k.negate();
                for (i, o) in outputs[..limit].iter().enumerate() {
                    if taken(&found[..n], i) {
                        continue;
                    }
                    let Ok(o_pt) = lift_x(o) else { continue };
                    let o_pt = o_pt.to_projective();
                    // output - P_k, then -output - P_k
                    let l = [o_pt.add(&neg_p_k), o_pt.negate().add(&neg_p_k)]
                        .iter()
                        .filter_map(|d| d.to_affine())
                        .find_map(|d| labels.lookup(&d.to_sec1_compressed()));
                    if let Some(l) = l {
                        hit = Some((i, Some(l)));
                        break;
                    }
                }
            }
        }
        let Some((i, label)) = hit else { break };
        let tweak = match &label {
            None => t_bytes,
            Some(l) => add_tweaks(&t_bytes, &l.tweak)?,
        };
        *found.get_mut(n).ok_or(Error::BufferTooSmall)? = FoundOutput {
            output_index: i,
            output_key: outputs[i],
            tweak,
            label: label.map(|l| l.m),
        };
        n += 1;
    }
    Ok(n)
}

/// [`scan_outputs_to_slice`] into a vector.
#[cfg(feature = "alloc")]
pub fn scan_outputs<L: LabelLookup + ?Sized>(
    scan_secret: &[u8; 32],
    spend_key: &[u8; 33],
    tweak_data: &[u8; 33],
    outputs: &[[u8; 32]],
    labels: &L,
) -> Result<Vec<FoundOutput>, Error> {
    let mut found = vec![FoundOutput::default(); outputs.len().min(K_MAX as usize)];
    let n = scan_outputs_to_slice(
        scan_secret,
        spend_key,
        tweak_data,
        outputs,
        labels,
        &mut found,
    )?;
    found.truncate(n);
    Ok(found)
}
