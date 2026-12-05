//! BIP-32 hierarchical deterministic keys on secp256k1.
//!
//! An [`ExtendedPrivKey`] (xprv) or [`ExtendedPubKey`] (xpub) is a secp256k1
//! key with a 32-byte chain code and its place in the tree: depth, parent
//! fingerprint and child number. From a seed (usually a BIP-39 seed),
//! [`ExtendedPrivKey::from_seed`] makes the master key, and
//! [`derive_child`](ExtendedPrivKey::derive_child) /
//! [`derive_path`](ExtendedPrivKey::derive_path) walk the tree. Indices from
//! [`HARDENED`] (2^31) up are hardened children, which only the private key
//! can derive; [`ExtendedPubKey`] derives the normal ones, and
//! [`neuter`](ExtendedPrivKey::neuter) turns an xprv into its xpub.
//!
//! [`DerivationPath`] parses paths such as `m/84'/0'/0'/0/5` (with `'`, `h`
//! or `H` for hardened) without allocating: it checks the whole string once,
//! then iterates over its indices.
//!
//! Keys serialize to BIP-32's 78-byte form ([`to_bytes`](ExtendedPubKey::to_bytes))
//! and its base58check string. The version bytes are always the caller's
//! choice: [`XPRV`]/[`XPUB`] and [`TPRV`]/[`TPUB`] for BIP-32 itself, or the
//! SLIP-132 versions ([`ZPUB`] and friends) that tell wallets which script
//! type to use. Decoding applies BIP-32's validity rules: the version must be
//! the one asked for (and not a known version of the other kind), the key
//! data must be a valid private key (`0x00 ||
//! k`, `0 < k < n`) or compressed point, and a depth-0 key must have a zero
//! parent fingerprint and child number. [`ExtendedKey::decode`] takes any of
//! the [known versions](version_is_private) and tells which kind it found.
//!
//! Everything here works without a heap; the `alloc` feature adds `String`
//! encoders.
//!
//! An [`ExtendedPrivKey`] wipes its secret key and chain code when dropped,
//! and [`ExtendedPrivKey::to_bytes`] returns a self-wiping buffer.
//!
//! ```
//! use outscript::bip32::{DerivationPath, ExtendedPrivKey, MAX_ENCODED_LEN, XPUB};
//!
//! let seed = [0x42u8; 64];
//! let master = ExtendedPrivKey::from_seed(&seed).unwrap();
//! let path = DerivationPath::parse("m/84h/0h/0h/0/5").unwrap();
//! let child = master.derive_path(path).unwrap();
//! assert_eq!(child.depth(), 5);
//!
//! // the watch-only side: an account xpub derives the same public keys
//! let account = master
//!     .derive_path(DerivationPath::parse("m/84'/0'/0'").unwrap())
//!     .unwrap()
//!     .neuter();
//! let same = account.derive_path(DerivationPath::parse("0/5").unwrap()).unwrap();
//! assert_eq!(same.public_key().serialize_compressed(),
//!            child.public_key().serialize_compressed());
//!
//! let mut buf = [0u8; MAX_ENCODED_LEN];
//! let n = account.encode_to_slice(XPUB, &mut buf).unwrap();
//! assert!(buf[..n].starts_with(b"xpub"));
//! ```

pub use crate::Error;

use core::fmt;

use purecrypto::hash::HmacSha512;
use purecrypto::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::base58;
use crate::crypto::secp256k1::{SecpPrivateKey, SecpPublicKey};
use crate::hash::{dsha256, hash160};
#[cfg(feature = "alloc")]
use crate::prelude::*;

/// The offset that marks a child index as hardened (2^31).
pub const HARDENED: u32 = 0x8000_0000;

/// Returns the hardened form of a child index (`index | 2^31`).
pub const fn harden(index: u32) -> u32 {
    index | HARDENED
}

/// Whether a child index is hardened (`index >= 2^31`).
pub const fn is_hardened(index: u32) -> bool {
    index >= HARDENED
}

// ---------------------------------------------------------------------------
// Version bytes
// ---------------------------------------------------------------------------

/// Mainnet private key, `xprv` (BIP-32; SLIP-132 P2PKH or P2SH).
pub const XPRV: u32 = 0x0488_ADE4;
/// Mainnet public key, `xpub` (BIP-32; SLIP-132 P2PKH or P2SH).
pub const XPUB: u32 = 0x0488_B21E;
/// Testnet private key, `tprv` (BIP-32; SLIP-132 P2PKH or P2SH).
pub const TPRV: u32 = 0x0435_8394;
/// Testnet public key, `tpub` (BIP-32; SLIP-132 P2PKH or P2SH).
pub const TPUB: u32 = 0x0435_87CF;
/// Mainnet private key for P2WPKH nested in P2SH, `yprv` (SLIP-132, BIP-49).
pub const YPRV: u32 = 0x049D_7878;
/// Mainnet public key for P2WPKH nested in P2SH, `ypub` (SLIP-132, BIP-49).
pub const YPUB: u32 = 0x049D_7CB2;
/// Mainnet private key for P2WPKH, `zprv` (SLIP-132, BIP-84).
pub const ZPRV: u32 = 0x04B2_430C;
/// Mainnet public key for P2WPKH, `zpub` (SLIP-132, BIP-84).
pub const ZPUB: u32 = 0x04B2_4746;
/// Mainnet private key for multisig P2WSH nested in P2SH, `Yprv` (SLIP-132).
pub const YPRV_MULTISIG: u32 = 0x0295_B005;
/// Mainnet public key for multisig P2WSH nested in P2SH, `Ypub` (SLIP-132).
pub const YPUB_MULTISIG: u32 = 0x0295_B43F;
/// Mainnet private key for multisig P2WSH, `Zprv` (SLIP-132).
pub const ZPRV_MULTISIG: u32 = 0x02AA_7A99;
/// Mainnet public key for multisig P2WSH, `Zpub` (SLIP-132).
pub const ZPUB_MULTISIG: u32 = 0x02AA_7ED3;
/// Testnet private key for P2WPKH nested in P2SH, `uprv` (SLIP-132).
pub const UPRV: u32 = 0x044A_4E28;
/// Testnet public key for P2WPKH nested in P2SH, `upub` (SLIP-132).
pub const UPUB: u32 = 0x044A_5262;
/// Testnet private key for P2WPKH, `vprv` (SLIP-132).
pub const VPRV: u32 = 0x045F_18BC;
/// Testnet public key for P2WPKH, `vpub` (SLIP-132).
pub const VPUB: u32 = 0x045F_1CF6;
/// Testnet private key for multisig P2WSH nested in P2SH, `Uprv` (SLIP-132).
pub const UPRV_MULTISIG: u32 = 0x0242_85B5;
/// Testnet public key for multisig P2WSH nested in P2SH, `Upub` (SLIP-132).
pub const UPUB_MULTISIG: u32 = 0x0242_89EF;
/// Testnet private key for multisig P2WSH, `Vprv` (SLIP-132).
pub const VPRV_MULTISIG: u32 = 0x0257_5048;
/// Testnet public key for multisig P2WSH, `Vpub` (SLIP-132).
pub const VPUB_MULTISIG: u32 = 0x0257_5483;

/// Every version constant of this module, with whether it is private.
const KNOWN_VERSIONS: [(u32, bool); 20] = [
    (XPRV, true),
    (XPUB, false),
    (TPRV, true),
    (TPUB, false),
    (YPRV, true),
    (YPUB, false),
    (ZPRV, true),
    (ZPUB, false),
    (YPRV_MULTISIG, true),
    (YPUB_MULTISIG, false),
    (ZPRV_MULTISIG, true),
    (ZPUB_MULTISIG, false),
    (UPRV, true),
    (UPUB, false),
    (VPRV, true),
    (VPUB, false),
    (UPRV_MULTISIG, true),
    (UPUB_MULTISIG, false),
    (VPRV_MULTISIG, true),
    (VPUB_MULTISIG, false),
];

/// Whether `version` is one of this module's private (`Some(true)`) or
/// public (`Some(false)`) version constants; `None` for any other value.
pub fn version_is_private(version: u32) -> Option<bool> {
    KNOWN_VERSIONS
        .iter()
        .find(|&&(v, _)| v == version)
        .map(|&(_, private)| private)
}

// ---------------------------------------------------------------------------
// Serialization
// ---------------------------------------------------------------------------

/// The length of a serialized extended key: version (4), depth (1), parent
/// fingerprint (4), child number (4), chain code (32) and key data (33).
pub const PAYLOAD_LEN: usize = 78;

/// The longest base58check string an extended key encodes to, whatever its
/// version: a buffer of this size always suffices for `encode_to_slice`.
/// (Keys with the module's version constants are always 111 characters.)
pub const MAX_ENCODED_LEN: usize = 112;

/// Base58check-encodes a 78-byte extended key payload into `out` (at least
/// [`MAX_ENCODED_LEN`] bytes always suffices), returning the encoded length.
/// The written bytes are ASCII. The scratch buffer is wiped, as the payload
/// may hold a private key.
pub fn encode_payload_to_slice(
    payload: &[u8; PAYLOAD_LEN],
    out: &mut [u8],
) -> Result<usize, Error> {
    let mut buf = Zeroizing::new([0u8; PAYLOAD_LEN + 4]);
    buf[..PAYLOAD_LEN].copy_from_slice(payload);
    let check = dsha256(payload);
    buf[PAYLOAD_LEN..].copy_from_slice(&check[..4]);
    Ok(base58::encode_to_slice(&buf[..], out)?)
}

/// Decodes a base58check string into its 78-byte extended key payload,
/// without interpreting it. The result wipes itself, as it may hold a private
/// key.
///
/// Fails with [`Error::InvalidLength`] if the string does not decode to
/// exactly 82 bytes, and [`Error::BadChecksum`] if the checksum does not
/// match.
pub fn decode_payload(s: &str) -> Result<Zeroizing<[u8; PAYLOAD_LEN]>, Error> {
    let mut buf = Zeroizing::new([0u8; PAYLOAD_LEN + 4]);
    let n = base58::decode_to_slice(s, &mut buf[..]).map_err(|e| match e {
        base58::Error::BufferTooSmall => Error::InvalidLength,
        e => Error::Base58(e),
    })?;
    if n != PAYLOAD_LEN + 4 {
        return Err(Error::InvalidLength);
    }
    let check = dsha256(&buf[..PAYLOAD_LEN]);
    if check[..4] != buf[PAYLOAD_LEN..] {
        return Err(Error::BadChecksum);
    }
    let mut payload = Zeroizing::new([0u8; PAYLOAD_LEN]);
    payload.copy_from_slice(&buf[..PAYLOAD_LEN]);
    Ok(payload)
}

/// The fields every extended key shares, as read from a payload.
struct Header {
    version: u32,
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: [u8; 32],
}

fn read_header(bytes: &[u8]) -> Result<Header, Error> {
    if bytes.len() != PAYLOAD_LEN {
        return Err(Error::InvalidLength);
    }
    let mut chain_code = [0u8; 32];
    chain_code.copy_from_slice(&bytes[13..45]);
    let header = Header {
        version: u32::from_be_bytes(bytes[0..4].try_into().expect("4 bytes")),
        depth: bytes[4],
        parent_fingerprint: bytes[5..9].try_into().expect("4 bytes"),
        child_number: u32::from_be_bytes(bytes[9..13].try_into().expect("4 bytes")),
        chain_code,
    };
    check_master(
        header.depth,
        &header.parent_fingerprint,
        header.child_number,
    )?;
    Ok(header)
}

/// A depth-0 key is a master key: it has no parent and no index.
fn check_master(depth: u8, parent_fingerprint: &[u8; 4], child_number: u32) -> Result<(), Error> {
    if depth == 0 && (*parent_fingerprint != [0; 4] || child_number != 0) {
        return Err(Error::InvalidData);
    }
    Ok(())
}

fn write_header(
    out: &mut [u8; PAYLOAD_LEN],
    version: u32,
    depth: u8,
    parent_fingerprint: &[u8; 4],
    child_number: u32,
    chain_code: &[u8; 32],
) {
    out[0..4].copy_from_slice(&version.to_be_bytes());
    out[4] = depth;
    out[5..9].copy_from_slice(parent_fingerprint);
    out[9..13].copy_from_slice(&child_number.to_be_bytes());
    out[13..45].copy_from_slice(chain_code);
}

/// HMAC-SHA512 of the concatenation of `parts`, keyed by `key`, in a buffer
/// wiped when dropped.
fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut mac = HmacSha512::new(key);
    for p in parts {
        mac.update(p);
    }
    Zeroizing::new(mac.finalize())
}

/// Splits an HMAC output into `I_L` (wiped on drop) and `I_R`.
fn split_i(i: &[u8; 64]) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut il = Zeroizing::new([0u8; 32]);
    il.copy_from_slice(&i[..32]);
    let mut ir = [0u8; 32];
    ir.copy_from_slice(&i[32..]);
    (il, ir)
}

fn fmt_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}

/// Writes the base58check encoding as a `String`.
#[cfg(feature = "alloc")]
fn encode_payload_string(payload: &[u8; PAYLOAD_LEN]) -> String {
    let mut buf = Zeroizing::new([0u8; MAX_ENCODED_LEN]);
    let n = encode_payload_to_slice(payload, &mut buf[..]).expect("MAX_ENCODED_LEN suffices");
    // sized up front: a reallocation would leave an unwiped copy behind
    let mut s = String::with_capacity(n);
    s.push_str(core::str::from_utf8(&buf[..n]).expect("base58 is ASCII"));
    s
}

// ---------------------------------------------------------------------------
// Extended private key
// ---------------------------------------------------------------------------

/// A BIP-32 extended private key (xprv).
///
/// The secret key and chain code are wiped when the key is dropped
/// ([`ZeroizeOnDrop`]), including every intermediate key of a
/// [`derive_path`](Self::derive_path); [`Zeroize::zeroize`] scrubs them
/// earlier on demand, after which the key must not be used again. The
/// [`Debug`](fmt::Debug) output shows neither.
#[derive(Clone)]
pub struct ExtendedPrivKey {
    key: SecpPrivateKey,
    public: SecpPublicKey, // cached: normal derivation and fingerprints need it
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

impl Zeroize for ExtendedPrivKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
        // the chain code with the public key derives every normal child, and
        // with one of those children's private key gives this one away
        self.chain_code.zeroize();
    }
}

impl Drop for ExtendedPrivKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ExtendedPrivKey {}

impl fmt::Debug for ExtendedPrivKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ExtendedPrivKey {{ depth: {}, parent_fingerprint: ",
            self.depth
        )?;
        fmt_hex(f, &self.parent_fingerprint)?;
        write!(f, ", child_number: {:#x}, public_key: ", self.child_number)?;
        fmt_hex(f, &self.public.serialize_compressed())?;
        f.write_str(", .. }")
    }
}

impl ExtendedPrivKey {
    /// Derives the master key from a seed of 16 to 64 bytes (usually the
    /// 64-byte BIP-39 seed): `I = HMAC-SHA512("Bitcoin seed", seed)`, with
    /// `I_L` the key and `I_R` the chain code.
    ///
    /// Fails with [`Error::InvalidLength`] for a seed of another length, and
    /// with [`Error::InvalidDerivedKey`] if `I_L` is 0 or `>= n` (BIP-32 then
    /// asks for another seed).
    pub fn from_seed(seed: &[u8]) -> Result<ExtendedPrivKey, Error> {
        if !(16..=64).contains(&seed.len()) {
            return Err(Error::InvalidLength);
        }
        let i = hmac_sha512(b"Bitcoin seed", &[seed]);
        let (il, chain_code) = split_i(&i);
        let key = SecpPrivateKey::from_bytes(&il).map_err(|_| Error::InvalidDerivedKey)?;
        Ok(Self::assemble(key, chain_code, 0, [0; 4], 0))
    }

    /// Builds an extended key from its parts. Fails with
    /// [`Error::InvalidData`] if `depth` is 0 but `parent_fingerprint` or
    /// `child_number` is not.
    pub fn new(
        key: SecpPrivateKey,
        chain_code: [u8; 32],
        depth: u8,
        parent_fingerprint: [u8; 4],
        child_number: u32,
    ) -> Result<ExtendedPrivKey, Error> {
        check_master(depth, &parent_fingerprint, child_number)?;
        Ok(Self::assemble(
            key,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        ))
    }

    fn assemble(
        key: SecpPrivateKey,
        chain_code: [u8; 32],
        depth: u8,
        parent_fingerprint: [u8; 4],
        child_number: u32,
    ) -> ExtendedPrivKey {
        let public = key.public_key();
        ExtendedPrivKey {
            key,
            public,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        }
    }

    /// The private key, for signing.
    pub fn private_key(&self) -> &SecpPrivateKey {
        &self.key
    }

    /// The public key.
    pub fn public_key(&self) -> &SecpPublicKey {
        &self.public
    }

    /// The 32-byte chain code.
    pub fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    /// The depth in the tree: 0 for the master key.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// The fingerprint of the parent key (zero for the master key).
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// The index this key was derived at (zero for the master key).
    pub fn child_number(&self) -> u32 {
        self.child_number
    }

    /// The key identifier: HASH160 of the compressed public key.
    pub fn identifier(&self) -> [u8; 20] {
        hash160(&self.public.serialize_compressed())
    }

    /// The key fingerprint: the first 4 bytes of the
    /// [`identifier`](Self::identifier).
    pub fn fingerprint(&self) -> [u8; 4] {
        fingerprint_of(&self.public)
    }

    /// The extended public key: the same key without its private half.
    pub fn neuter(&self) -> ExtendedPubKey {
        ExtendedPubKey {
            key: self.public.clone(),
            chain_code: self.chain_code,
            depth: self.depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: self.child_number,
        }
    }

    /// Derives the child at `index` (CKDpriv); indices from [`HARDENED`] up
    /// derive hardened children.
    ///
    /// Fails with [`Error::InvalidDerivedKey`] in BIP-32's invalid-key case
    /// (probability below 2^-127): the caller should move on to the next
    /// index, which this function does not do on its own. Fails with
    /// [`Error::Overflow`] past depth 255.
    pub fn derive_child(&self, index: u32) -> Result<ExtendedPrivKey, Error> {
        let depth = self.depth.checked_add(1).ok_or(Error::Overflow)?;
        let ser_i = index.to_be_bytes();
        let i = if is_hardened(index) {
            let k = self.key.secret_bytes();
            hmac_sha512(&self.chain_code, &[&[0x00], &k[..], &ser_i])
        } else {
            let pk = self.public.serialize_compressed();
            hmac_sha512(&self.chain_code, &[&pk, &ser_i])
        };
        let (il, chain_code) = split_i(&i);
        let key = self
            .key
            .tweak_add(&il)
            .map_err(|_| Error::InvalidDerivedKey)?;
        Ok(Self::assemble(
            key,
            chain_code,
            depth,
            self.fingerprint(),
            index,
        ))
    }

    /// Derives the descendant along `path`: a [`DerivationPath`], or any
    /// sequence of indices such as `[harden(84), harden(0), harden(0)]`.
    ///
    /// The path is taken from this key, whether it starts with `m` or not.
    /// Fails as [`derive_child`](Self::derive_child) does at the first step
    /// that fails.
    pub fn derive_path<I: IntoIterator<Item = u32>>(
        &self,
        path: I,
    ) -> Result<ExtendedPrivKey, Error> {
        let mut cur = self.clone();
        for index in path {
            cur = cur.derive_child(index)?;
        }
        Ok(cur)
    }

    /// Serializes the key to BIP-32's 78-byte form with the given version
    /// bytes (such as [`XPRV`]). The buffer wipes itself when dropped.
    ///
    /// The version is not checked: passing a public version produces a
    /// payload that decoders reject.
    pub fn to_bytes(&self, version: u32) -> Zeroizing<[u8; PAYLOAD_LEN]> {
        let mut out = Zeroizing::new([0u8; PAYLOAD_LEN]);
        write_header(
            &mut out,
            version,
            self.depth,
            &self.parent_fingerprint,
            self.child_number,
            &self.chain_code,
        );
        out[45] = 0x00;
        out[46..].copy_from_slice(&self.key.secret_bytes()[..]);
        out
    }

    /// Parses BIP-32's 78-byte form, requiring the version bytes `version`.
    ///
    /// Fails with [`Error::InvalidLength`] if `bytes` is not 78 bytes long,
    /// [`Error::VersionMismatch`] for other version bytes (or if `version` is
    /// one of the module's public versions), [`Error::InvalidKey`] unless the
    /// key data is `0x00` followed by a
    /// private key in `1..n`, and [`Error::InvalidData`] for a depth-0 key
    /// with a parent fingerprint or child number.
    pub fn from_bytes(bytes: &[u8], version: u32) -> Result<ExtendedPrivKey, Error> {
        let header = read_header(bytes)?;
        if header.version != version || version_is_private(version) == Some(false) {
            return Err(Error::VersionMismatch);
        }
        Self::from_header(&header, bytes)
    }

    fn from_header(header: &Header, bytes: &[u8]) -> Result<ExtendedPrivKey, Error> {
        if bytes[45] != 0x00 {
            return Err(Error::InvalidKey);
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&bytes[46..]);
        let key = SecpPrivateKey::from_bytes(&k).map_err(|_| Error::InvalidKey)?;
        Ok(Self::assemble(
            key,
            header.chain_code,
            header.depth,
            header.parent_fingerprint,
            header.child_number,
        ))
    }

    /// Base58check-encodes the key with the given version bytes into `out`
    /// ([`MAX_ENCODED_LEN`] bytes always suffices), returning the encoded
    /// length. The written bytes are ASCII, and are the caller's to wipe.
    pub fn encode_to_slice(&self, version: u32, out: &mut [u8]) -> Result<usize, Error> {
        encode_payload_to_slice(&self.to_bytes(version), out)
    }

    /// Base58check-encodes the key with the given version bytes, as a string
    /// that wipes itself when dropped.
    #[cfg(feature = "alloc")]
    pub fn encode(&self, version: u32) -> Zeroizing<String> {
        Zeroizing::new(encode_payload_string(&self.to_bytes(version)))
    }

    /// Decodes a base58check xprv, requiring the version bytes `version`.
    /// Fails as [`decode_payload`] and [`from_bytes`](Self::from_bytes) do.
    pub fn decode(s: &str, version: u32) -> Result<ExtendedPrivKey, Error> {
        Self::from_bytes(&decode_payload(s)?[..], version)
    }
}

fn fingerprint_of(key: &SecpPublicKey) -> [u8; 4] {
    let id = hash160(&key.serialize_compressed());
    [id[0], id[1], id[2], id[3]]
}

// ---------------------------------------------------------------------------
// Extended public key
// ---------------------------------------------------------------------------

/// A BIP-32 extended public key (xpub), for watch-only derivation of normal
/// (non-hardened) children.
#[derive(Clone)]
pub struct ExtendedPubKey {
    key: SecpPublicKey,
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

impl PartialEq for ExtendedPubKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes(0) == other.to_bytes(0)
    }
}

impl Eq for ExtendedPubKey {}

impl fmt::Debug for ExtendedPubKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ExtendedPubKey {{ depth: {}, parent_fingerprint: ",
            self.depth
        )?;
        fmt_hex(f, &self.parent_fingerprint)?;
        write!(f, ", child_number: {:#x}, chain_code: ", self.child_number)?;
        fmt_hex(f, &self.chain_code)?;
        f.write_str(", public_key: ")?;
        fmt_hex(f, &self.key.serialize_compressed())?;
        f.write_str(" }")
    }
}

impl ExtendedPubKey {
    /// Builds an extended key from its parts. Fails with
    /// [`Error::InvalidData`] if `depth` is 0 but `parent_fingerprint` or
    /// `child_number` is not.
    pub fn new(
        key: SecpPublicKey,
        chain_code: [u8; 32],
        depth: u8,
        parent_fingerprint: [u8; 4],
        child_number: u32,
    ) -> Result<ExtendedPubKey, Error> {
        check_master(depth, &parent_fingerprint, child_number)?;
        Ok(ExtendedPubKey {
            key,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        })
    }

    /// The public key.
    pub fn public_key(&self) -> &SecpPublicKey {
        &self.key
    }

    /// The 32-byte chain code.
    pub fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    /// The depth in the tree: 0 for the master key.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// The fingerprint of the parent key (zero for the master key).
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// The index this key was derived at (zero for the master key).
    pub fn child_number(&self) -> u32 {
        self.child_number
    }

    /// The key identifier: HASH160 of the compressed public key.
    pub fn identifier(&self) -> [u8; 20] {
        hash160(&self.key.serialize_compressed())
    }

    /// The key fingerprint: the first 4 bytes of the
    /// [`identifier`](Self::identifier).
    pub fn fingerprint(&self) -> [u8; 4] {
        fingerprint_of(&self.key)
    }

    /// Derives the normal child at `index` (CKDpub).
    ///
    /// Fails with [`Error::HardenedFromPublic`] for a hardened index,
    /// [`Error::InvalidDerivedKey`] in BIP-32's invalid-key case (probability
    /// below 2^-127; the caller should move on to the next index) and
    /// [`Error::Overflow`] past depth 255.
    pub fn derive_child(&self, index: u32) -> Result<ExtendedPubKey, Error> {
        if is_hardened(index) {
            return Err(Error::HardenedFromPublic);
        }
        let depth = self.depth.checked_add(1).ok_or(Error::Overflow)?;
        let pk = self.key.serialize_compressed();
        let i = hmac_sha512(&self.chain_code, &[&pk, &index.to_be_bytes()]);
        let (il, chain_code) = split_i(&i);
        let key = self
            .key
            .tweak_add(&il)
            .map_err(|_| Error::InvalidDerivedKey)?;
        Ok(ExtendedPubKey {
            key,
            chain_code,
            depth,
            parent_fingerprint: fingerprint_of(&self.key),
            child_number: index,
        })
    }

    /// Derives the descendant along `path`: a [`DerivationPath`], or any
    /// sequence of normal indices such as `[0, 5]`.
    ///
    /// The path is taken from this key, whether it starts with `m` or not.
    /// Fails as [`derive_child`](Self::derive_child) does at the first step
    /// that fails.
    pub fn derive_path<I: IntoIterator<Item = u32>>(
        &self,
        path: I,
    ) -> Result<ExtendedPubKey, Error> {
        let mut cur = self.clone();
        for index in path {
            cur = cur.derive_child(index)?;
        }
        Ok(cur)
    }

    /// Serializes the key to BIP-32's 78-byte form with the given version
    /// bytes (such as [`XPUB`]).
    ///
    /// The version is not checked: passing a private version produces a
    /// payload that decoders reject.
    pub fn to_bytes(&self, version: u32) -> [u8; PAYLOAD_LEN] {
        let mut out = [0u8; PAYLOAD_LEN];
        write_header(
            &mut out,
            version,
            self.depth,
            &self.parent_fingerprint,
            self.child_number,
            &self.chain_code,
        );
        out[45..].copy_from_slice(&self.key.serialize_compressed());
        out
    }

    /// Parses BIP-32's 78-byte form, requiring the version bytes `version`.
    ///
    /// Fails with [`Error::InvalidLength`] if `bytes` is not 78 bytes long,
    /// [`Error::VersionMismatch`] for other version bytes (or if `version` is
    /// one of the module's private versions), [`Error::InvalidKey`] unless the
    /// key data is a compressed point on the
    /// curve (`0x02` or `0x03` prefix), and [`Error::InvalidData`] for a
    /// depth-0 key with a parent fingerprint or child number.
    pub fn from_bytes(bytes: &[u8], version: u32) -> Result<ExtendedPubKey, Error> {
        let header = read_header(bytes)?;
        if header.version != version || version_is_private(version) == Some(true) {
            return Err(Error::VersionMismatch);
        }
        Self::from_header(&header, bytes)
    }

    fn from_header(header: &Header, bytes: &[u8]) -> Result<ExtendedPubKey, Error> {
        if bytes[45] != 0x02 && bytes[45] != 0x03 {
            return Err(Error::InvalidKey);
        }
        let key = SecpPublicKey::from_sec1(&bytes[45..]).map_err(|_| Error::InvalidKey)?;
        Ok(ExtendedPubKey {
            key,
            chain_code: header.chain_code,
            depth: header.depth,
            parent_fingerprint: header.parent_fingerprint,
            child_number: header.child_number,
        })
    }

    /// Base58check-encodes the key with the given version bytes into `out`
    /// ([`MAX_ENCODED_LEN`] bytes always suffices), returning the encoded
    /// length. The written bytes are ASCII.
    pub fn encode_to_slice(&self, version: u32, out: &mut [u8]) -> Result<usize, Error> {
        encode_payload_to_slice(&self.to_bytes(version), out)
    }

    /// Base58check-encodes the key with the given version bytes.
    #[cfg(feature = "alloc")]
    pub fn encode(&self, version: u32) -> String {
        encode_payload_string(&self.to_bytes(version))
    }

    /// Decodes a base58check xpub, requiring the version bytes `version`.
    /// Fails as [`decode_payload`] and [`from_bytes`](Self::from_bytes) do.
    pub fn decode(s: &str, version: u32) -> Result<ExtendedPubKey, Error> {
        Self::from_bytes(&decode_payload(s)?[..], version)
    }
}

// ---------------------------------------------------------------------------
// Either kind
// ---------------------------------------------------------------------------

/// An extended key of either kind, as found by [`ExtendedKey::decode`].
#[derive(Clone, Debug)]
pub enum ExtendedKey {
    /// An extended private key.
    Private(ExtendedPrivKey),
    /// An extended public key.
    Public(ExtendedPubKey),
}

impl ExtendedKey {
    /// Parses BIP-32's 78-byte form with any of the module's version
    /// constants (see [`version_is_private`]), returning the version and the
    /// key of the kind it names.
    ///
    /// Fails with [`Error::UnknownVersion`] for other version bytes, and
    /// otherwise as [`ExtendedPrivKey::from_bytes`] or
    /// [`ExtendedPubKey::from_bytes`] do; key data of the other kind than the
    /// version names is [`Error::InvalidKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<(u32, ExtendedKey), Error> {
        let header = read_header(bytes)?;
        let key = match version_is_private(header.version) {
            Some(true) => ExtendedKey::Private(ExtendedPrivKey::from_header(&header, bytes)?),
            Some(false) => ExtendedKey::Public(ExtendedPubKey::from_header(&header, bytes)?),
            None => return Err(Error::UnknownVersion(header.version)),
        };
        Ok((header.version, key))
    }

    /// Decodes a base58check extended key with any of the module's version
    /// constants. Fails as [`decode_payload`] and
    /// [`from_bytes`](Self::from_bytes) do.
    pub fn decode(s: &str) -> Result<(u32, ExtendedKey), Error> {
        Self::from_bytes(&decode_payload(s)?[..])
    }

    /// The extended public key: the key itself, or the neutered private key.
    pub fn to_public(&self) -> ExtendedPubKey {
        match self {
            ExtendedKey::Private(k) => k.neuter(),
            ExtendedKey::Public(k) => k.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Derivation paths
// ---------------------------------------------------------------------------

/// A parsed BIP-32 derivation path, borrowing its text.
///
/// An absolute path starts with `m` (`m`, `m/44'/0'/0'/0/5`); a relative one
/// does not (`0/5`, or the empty string). Each component is a decimal index
/// below 2^31, optionally followed by `'`, `h` or `H` to harden it.
/// [`parse`](Self::parse) checks the whole path, so iterating over it (it
/// yields the `u32` indices, hardened ones with [`HARDENED`] set) cannot
/// fail. The path is passed to `derive_path` by reference or by value.
///
/// [`Display`](fmt::Display) writes the canonical form, with `'` for
/// hardened indices; equality compares the indices and whether the path is
/// absolute, not the spelling.
#[derive(Clone, Copy)]
pub struct DerivationPath<'a> {
    components: &'a str, // after "m/", empty for no components
    absolute: bool,
    len: usize,
}

impl<'a> DerivationPath<'a> {
    /// Parses a derivation path.
    ///
    /// Fails with [`Error::InvalidPath`] for an empty component (`m/`,
    /// `0//1`, a leading or trailing `/`), a stray character (including signs
    /// and spaces) or a doubled hardened marker, and with [`Error::Overflow`]
    /// for an index of 2^31 or more before hardening.
    pub fn parse(s: &'a str) -> Result<DerivationPath<'a>, Error> {
        let (components, absolute) = if s == "m" {
            ("", true)
        } else if let Some(rest) = s.strip_prefix("m/") {
            if rest.is_empty() {
                return Err(Error::InvalidPath);
            }
            (rest, true)
        } else {
            (s, false)
        };
        let mut len = 0;
        if !components.is_empty() {
            for c in components.split('/') {
                parse_component(c)?;
                len += 1;
            }
        }
        Ok(DerivationPath {
            components,
            absolute,
            len,
        })
    }

    /// Whether the path starts with `m`.
    pub fn is_absolute(&self) -> bool {
        self.absolute
    }

    /// The number of indices.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the path has no indices (`m` or the empty string).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The indices, hardened ones with [`HARDENED`] set.
    pub fn iter(&self) -> PathIter<'a> {
        PathIter {
            inner: (!self.components.is_empty()).then(|| self.components.split('/')),
            remaining: self.len,
        }
    }
}

/// Parses one path component: digits, then an optional hardened marker.
fn parse_component(c: &str) -> Result<u32, Error> {
    let (digits, hardened) = match c.as_bytes().last() {
        Some(b'\'' | b'h' | b'H') => (&c[..c.len() - 1], true),
        _ => (c, false),
    };
    if digits.is_empty() {
        return Err(Error::InvalidPath);
    }
    let mut value: u32 = 0;
    for &b in digits.as_bytes() {
        if !b.is_ascii_digit() {
            return Err(Error::InvalidPath);
        }
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b - b'0')))
            .ok_or(Error::Overflow)?;
    }
    if value >= HARDENED {
        return Err(Error::Overflow);
    }
    Ok(if hardened { harden(value) } else { value })
}

impl PartialEq for DerivationPath<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.absolute == other.absolute && self.len == other.len && self.iter().eq(other.iter())
    }
}

impl Eq for DerivationPath<'_> {}

impl fmt::Display for DerivationPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.absolute {
            f.write_str("m")?;
        }
        for (n, index) in self.iter().enumerate() {
            if self.absolute || n > 0 {
                f.write_str("/")?;
            }
            if is_hardened(index) {
                write!(f, "{}'", index & !HARDENED)?;
            } else {
                write!(f, "{index}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for DerivationPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DerivationPath(\"{self}\")")
    }
}

impl<'a> IntoIterator for DerivationPath<'a> {
    type Item = u32;
    type IntoIter = PathIter<'a>;
    fn into_iter(self) -> PathIter<'a> {
        self.iter()
    }
}

impl<'a> IntoIterator for &DerivationPath<'a> {
    type Item = u32;
    type IntoIter = PathIter<'a>;
    fn into_iter(self) -> PathIter<'a> {
        self.iter()
    }
}

/// The indices of a [`DerivationPath`].
#[derive(Clone, Debug)]
pub struct PathIter<'a> {
    inner: Option<core::str::Split<'a, char>>,
    remaining: usize,
}

impl Iterator for PathIter<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        let c = self.inner.as_mut()?.next()?;
        self.remaining -= 1;
        Some(parse_component(c).expect("checked by DerivationPath::parse"))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for PathIter<'_> {}

impl core::iter::FusedIterator for PathIter<'_> {}
