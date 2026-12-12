//! BIP-85: deterministic entropy from a BIP-32 root key.
//!
//! One backed-up root key derives independent secrets for other wallets: the
//! child private key `k` at a fully hardened path under `m/83696968'` goes
//! through `HMAC-SHA512(key = "bip-entropy-from-k", msg = k)`, and each
//! application takes what it needs from the 64 bytes:
//!
//! - [`bip39_entropy`] / `bip39_mnemonic_to_slice` (application 39'): a
//!   BIP-39 mnemonic of 12 to 24 words (needs the `bip39` feature),
//! - [`hd_seed_key`] / [`hd_seed_wif_to_slice`] (2'): a WIF private key,
//!   the `hdseed` of Bitcoin Core wallets,
//! - [`xprv`] (32'): a BIP-32 root key,
//! - [`hex_entropy`] (128169'): 16 to 64 raw bytes,
//! - [`pwd_base64_to_slice`] (707764') and [`pwd_base85_to_slice`]
//!   (707785'): passwords, the start of the base64 or base85 text of the
//!   64 bytes,
//! - [`dice`] (89101'): rolls of an N-sided die, drawn from a [`Drng`],
//!
//! and [`Drng`] is BIP85-DRNG-SHAKE256, a SHAKE256 stream seeded with the
//! 64 bytes, for applications that need more. [`derive_entropy`] runs any
//! path, for the other applications.
//!
//! The RSA and RSA-GPG applications (828365') are not provided: they feed
//! the DRNG to an RSA key generator, and the keys depend on that
//! generator's exact candidate and primality-test draws (the reference
//! implementation uses PyCryptodome's), which purecrypto's generator does
//! not reproduce.
//!
//! Spec and test vectors:
//! <https://github.com/bitcoin/bips/blob/8a959f1c18583398b56f5e727c26ce2d2619020e/bip-0085.mediawiki>.
//!
//! Everything works without a heap (the `alloc` feature adds `String`
//! forms); entropy and keys are wiped when dropped.
//!
//! ```
//! use outscript::bip32::ExtendedPrivKey;
//! use outscript::bip85;
//!
//! let root = ExtendedPrivKey::decode(
//!     "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb",
//!     outscript::bip32::XPRV,
//! ).unwrap();
//! let entropy = bip85::hex_entropy(&root, 16, 0).unwrap();
//! assert_eq!(entropy.as_bytes().len(), 16);
//! # #[cfg(feature = "bip39")] {
//! let mut buf = [0u8; outscript::bip39::MAX_MNEMONIC_LEN];
//! let words = bip85::bip39_mnemonic_to_slice(
//!     &root, outscript::bip39::Language::English, 12, 0, &mut buf).unwrap();
//! assert_eq!(words, "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose");
//! # }
//! ```

use core::fmt;

use purecrypto::hash::{ExtendableOutput, HmacSha512, KeccakReader, Shake256, XofReader};
use purecrypto::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use crate::Error;
use crate::base58;
use crate::bip32::{ExtendedPrivKey, HARDENED, harden};
use crate::crypto::secp256k1::SecpPrivateKey;
use crate::hash::dsha256;
#[cfg(feature = "alloc")]
use crate::prelude::*;

/// The BIP-85 purpose, `83696968'` ("SEED" in ASCII decimal codes).
pub const PURPOSE: u32 = 83_696_968;
/// Application number of BIP-39 mnemonics.
pub const APP_BIP39: u32 = 39;
/// Application number of HD-seed WIF keys.
pub const APP_HD_SEED_WIF: u32 = 2;
/// Application number of BIP-32 root keys (XPRV).
pub const APP_XPRV: u32 = 32;
/// Application number of raw hex entropy.
pub const APP_HEX: u32 = 128_169;
/// Application number of base64 passwords.
pub const APP_PWD_BASE64: u32 = 707_764;
/// Application number of base85 passwords.
pub const APP_PWD_BASE85: u32 = 707_785;
/// Application number of dice rolls.
pub const APP_DICE: u32 = 89_101;

/// The longest password of the PWD BASE64 (86 characters) and PWD BASE85
/// (80) applications.
pub const MAX_PWD_LEN: usize = 86;

/// The HMAC key of BIP-85.
const HMAC_KEY: &[u8] = b"bip-entropy-from-k";

/// The longest WIF string (`0x80 || k || 0x01` plus a 4-byte checksum is
/// 38 bytes, at most 52 base58 characters).
pub const MAX_WIF_LEN: usize = 52;

/// Derived entropy: up to 64 bytes, wiped when dropped.
#[derive(Clone)]
pub struct Entropy {
    bytes: [u8; 64],
    len: usize,
}

impl Entropy {
    /// The entropy bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Keeps the first `len` bytes (the most significant ones, as BIP-85
    /// truncates).
    fn truncate(mut self, len: usize) -> Entropy {
        self.bytes[len..].zeroize();
        self.len = len;
        self
    }
}

impl Zeroize for Entropy {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for Entropy {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Entropy {}

impl fmt::Debug for Entropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Entropy({} bytes, ..)", self.len)
    }
}

/// `HMAC-SHA512("bip-entropy-from-k", k)` of a 32-byte private key.
pub fn entropy_from_k(k: &[u8; 32]) -> Entropy {
    let mut mac = HmacSha512::new(HMAC_KEY);
    mac.update(k);
    Entropy {
        bytes: mac.finalize(),
        len: 64,
    }
}

/// The 64 bytes of entropy at `path` below `root` (normally the BIP-32
/// master key): the derived key's `k` through the BIP-85 HMAC. The path is
/// any iterator of indices (`[u32; N]`, `bip32::DerivationPath`); BIP-85
/// asks for `m/83696968'/...` with every index hardened, which this does not
/// check.
pub fn derive_entropy<I: IntoIterator<Item = u32>>(
    root: &ExtendedPrivKey,
    path: I,
) -> Result<Entropy, Error> {
    let child = root.derive_path(path)?;
    Ok(entropy_from_k(&child.private_key().secret_bytes()))
}

/// Hardens an index given without the hardened bit, or fails with
/// [`Error::Overflow`].
fn hardened(i: u32) -> Result<u32, Error> {
    if i >= HARDENED {
        return Err(Error::Overflow);
    }
    Ok(harden(i))
}

/// The path of the BIP-39 application,
/// `m/83696968'/39'/{language}'/{words}'/{index}'`, for a BIP-85 language
/// code (0 for English, see the BIP's table) and a word count of 12, 15,
/// 18, 21 or 24.
pub fn bip39_path(language_code: u32, words: u32, index: u32) -> Result<[u32; 5], Error> {
    Ok([
        harden(PURPOSE),
        harden(APP_BIP39),
        hardened(language_code)?,
        hardened(words)?,
        hardened(index)?,
    ])
}

/// The BIP-39 entropy of the application 39' for `language_code` (English
/// is 0) and `words` (12, 15, 18, 21 or 24, else [`Error::InvalidLength`]):
/// the first 16 to 32 bytes of the derived entropy.
pub fn bip39_entropy(
    root: &ExtendedPrivKey,
    language_code: u32,
    words: u32,
    index: u32,
) -> Result<Entropy, Error> {
    let len = match words {
        12 | 15 | 18 | 21 | 24 => words as usize * 4 / 3,
        _ => return Err(Error::InvalidLength),
    };
    let path = bip39_path(language_code, words, index)?;
    Ok(derive_entropy(root, path)?.truncate(len))
}

/// The BIP-85 language code of a word list.
#[cfg(feature = "bip39")]
fn language_code(language: crate::bip39::Language) -> u32 {
    match language {
        crate::bip39::Language::English => 0,
    }
}

/// Writes the BIP-39 mnemonic of the application 39' into `out`
/// ([`bip39::MAX_MNEMONIC_LEN`](crate::bip39::MAX_MNEMONIC_LEN) bytes
/// always suffice) and returns it.
#[cfg(feature = "bip39")]
pub fn bip39_mnemonic_to_slice<'a>(
    root: &ExtendedPrivKey,
    language: crate::bip39::Language,
    words: u32,
    index: u32,
    out: &'a mut [u8],
) -> Result<&'a str, Error> {
    let entropy = bip39_entropy(root, language_code(language), words, index)?;
    Ok(crate::bip39::entropy_to_mnemonic_to_slice(
        language,
        entropy.as_bytes(),
        out,
    )?)
}

/// The BIP-39 mnemonic of the application 39', as a self-wiping `String`.
#[cfg(all(feature = "bip39", feature = "alloc"))]
pub fn bip39_mnemonic(
    root: &ExtendedPrivKey,
    language: crate::bip39::Language,
    words: u32,
    index: u32,
) -> Result<Zeroizing<String>, Error> {
    let entropy = bip39_entropy(root, language_code(language), words, index)?;
    Ok(crate::bip39::entropy_to_mnemonic(
        language,
        entropy.as_bytes(),
    )?)
}

/// The private key of the HD-seed WIF application, at
/// `m/83696968'/2'/{index}'`: the first 32 bytes of the entropy. Fails with
/// [`Error::InvalidDerivedKey`] if they are 0 or `>= n` (BIP-85 then says to
/// move on to the next index).
pub fn hd_seed_key(root: &ExtendedPrivKey, index: u32) -> Result<SecpPrivateKey, Error> {
    let path = [harden(PURPOSE), harden(APP_HD_SEED_WIF), hardened(index)?];
    let entropy = derive_entropy(root, path)?;
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&entropy.as_bytes()[..32]);
    SecpPrivateKey::from_bytes(&k).map_err(|_| Error::InvalidDerivedKey)
}

/// Writes the [`hd_seed_key`] as a mainnet compressed WIF into `out`
/// ([`MAX_WIF_LEN`] bytes always suffice), returning its length.
pub fn hd_seed_wif_to_slice(
    root: &ExtendedPrivKey,
    index: u32,
    out: &mut [u8],
) -> Result<usize, Error> {
    let key = hd_seed_key(root, index)?;
    let mut buf = Zeroizing::new([0u8; 38]);
    buf[0] = 0x80;
    buf[1..33].copy_from_slice(&key.secret_bytes()[..]);
    buf[33] = 0x01;
    let check = dsha256(&buf[..34]);
    buf[34..].copy_from_slice(&check[..4]);
    Ok(base58::encode_to_slice(&buf[..], out)?)
}

/// The [`hd_seed_key`] as a mainnet compressed WIF, in a self-wiping
/// `String`.
#[cfg(feature = "alloc")]
pub fn hd_seed_wif(root: &ExtendedPrivKey, index: u32) -> Result<Zeroizing<String>, Error> {
    let mut buf = Zeroizing::new([0u8; MAX_WIF_LEN]);
    let n = hd_seed_wif_to_slice(root, index, &mut buf[..])?;
    let mut s = Zeroizing::new(String::with_capacity(n));
    s.push_str(core::str::from_utf8(&buf[..n]).map_err(|_| Error::InvalidData)?);
    Ok(s)
}

/// The BIP-32 root key of the XPRV application, at
/// `m/83696968'/32'/{index}'`: the chain code is the first 32 bytes of the
/// entropy and the private key the last 32 (the reverse of BIP-32's order),
/// at depth 0. Fails with [`Error::InvalidDerivedKey`] if the key is 0 or
/// `>= n`.
pub fn xprv(root: &ExtendedPrivKey, index: u32) -> Result<ExtendedPrivKey, Error> {
    let path = [harden(PURPOSE), harden(APP_XPRV), hardened(index)?];
    let entropy = derive_entropy(root, path)?;
    let mut chain_code = [0u8; 32];
    chain_code.copy_from_slice(&entropy.as_bytes()[..32]);
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&entropy.as_bytes()[32..]);
    let key = SecpPrivateKey::from_bytes(&k).map_err(|_| Error::InvalidDerivedKey)?;
    let xprv = ExtendedPrivKey::new(key, chain_code, 0, [0; 4], 0);
    chain_code.zeroize();
    xprv
}

/// The HEX application, at `m/83696968'/128169'/{num_bytes}'/{index}'`:
/// the first `num_bytes` (16 to 64, else [`Error::InvalidLength`]) bytes of
/// the entropy.
pub fn hex_entropy(root: &ExtendedPrivKey, num_bytes: u32, index: u32) -> Result<Entropy, Error> {
    if !(16..=64).contains(&num_bytes) {
        return Err(Error::InvalidLength);
    }
    let path = [
        harden(PURPOSE),
        harden(APP_HEX),
        harden(num_bytes),
        hardened(index)?,
    ];
    Ok(derive_entropy(root, path)?.truncate(num_bytes as usize))
}

/// The PWD BASE64 application, at
/// `m/83696968'/707764'/{pwd_len}'/{index}'`: the first `pwd_len` (20 to
/// 86, else [`Error::InvalidLength`]) characters of the standard base64
/// (RFC 4648, `+/`) text of the 64 bytes of entropy, written into `out`
/// ([`MAX_PWD_LEN`] bytes always suffice).
pub fn pwd_base64_to_slice<'a>(
    root: &ExtendedPrivKey,
    pwd_len: u32,
    index: u32,
    out: &'a mut [u8],
) -> Result<&'a str, Error> {
    if !(20..=86).contains(&pwd_len) {
        return Err(Error::InvalidLength);
    }
    let path = [
        harden(PURPOSE),
        harden(APP_PWD_BASE64),
        harden(pwd_len),
        hardened(index)?,
    ];
    let entropy = derive_entropy(root, path)?;
    let mut text = Zeroizing::new([0u8; crate::base64::encoded_len(64)]);
    crate::base64::encode_to_slice(entropy.as_bytes(), &mut text[..])
        .map_err(|_| Error::InvalidData)?;
    copy_pwd(&text[..pwd_len as usize], out)
}

/// The RFC 1924 base85 alphabet (Python's `base64.b85encode`).
const BASE85: &[u8; 85] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

/// The PWD BASE85 application, at
/// `m/83696968'/707785'/{pwd_len}'/{index}'`: the first `pwd_len` (10 to
/// 80, else [`Error::InvalidLength`]) characters of the base85 text (the
/// RFC 1924 alphabet, 4 bytes to 5 characters big-endian) of the 64 bytes
/// of entropy, written into `out` ([`MAX_PWD_LEN`] bytes always suffice).
pub fn pwd_base85_to_slice<'a>(
    root: &ExtendedPrivKey,
    pwd_len: u32,
    index: u32,
    out: &'a mut [u8],
) -> Result<&'a str, Error> {
    if !(10..=80).contains(&pwd_len) {
        return Err(Error::InvalidLength);
    }
    let path = [
        harden(PURPOSE),
        harden(APP_PWD_BASE85),
        harden(pwd_len),
        hardened(index)?,
    ];
    let entropy = derive_entropy(root, path)?;
    let mut text = Zeroizing::new([0u8; 80]);
    let (chunks, _) = entropy.as_bytes().as_chunks::<4>();
    let (dsts, _) = text.as_chunks_mut::<5>();
    for (chunk, dst) in chunks.iter().zip(dsts.iter_mut()) {
        let mut v = u32::from_be_bytes(*chunk);
        for d in dst.iter_mut().rev() {
            *d = BASE85[(v % 85) as usize];
            v /= 85;
        }
    }
    copy_pwd(&text[..pwd_len as usize], out)
}

/// Copies an ASCII password into `out`.
fn copy_pwd<'a>(pwd: &[u8], out: &'a mut [u8]) -> Result<&'a str, Error> {
    let out = out.get_mut(..pwd.len()).ok_or(Error::BufferTooSmall)?;
    out.copy_from_slice(pwd);
    core::str::from_utf8(out).map_err(|_| Error::InvalidData)
}

/// The PWD BASE64 password, as a self-wiping `String`.
#[cfg(feature = "alloc")]
pub fn pwd_base64(
    root: &ExtendedPrivKey,
    pwd_len: u32,
    index: u32,
) -> Result<Zeroizing<String>, Error> {
    let mut buf = Zeroizing::new([0u8; MAX_PWD_LEN]);
    let pwd = pwd_base64_to_slice(root, pwd_len, index, &mut buf[..])?;
    Ok(Zeroizing::new(String::from(pwd)))
}

/// The PWD BASE85 password, as a self-wiping `String`.
#[cfg(feature = "alloc")]
pub fn pwd_base85(
    root: &ExtendedPrivKey,
    pwd_len: u32,
    index: u32,
) -> Result<Zeroizing<String>, Error> {
    let mut buf = Zeroizing::new([0u8; MAX_PWD_LEN]);
    let pwd = pwd_base85_to_slice(root, pwd_len, index, &mut buf[..])?;
    Ok(Zeroizing::new(String::from(pwd)))
}

/// The DICE application, at `m/83696968'/89101'/{sides}'/{rolls}'/{index}'`:
/// `rolls` (at least 1) rolls of a `sides`-sided die (at least 2), each in
/// `0..sides`, drawn from the [`Drng`] of the entropy. Both counts must be
/// below 2^31 to be hardened (else [`Error::Overflow`]); fewer than 2 sides
/// or no roll fails with [`Error::InvalidData`].
pub fn dice(root: &ExtendedPrivKey, sides: u32, rolls: u32, index: u32) -> Result<Dice, Error> {
    if sides < 2 || rolls == 0 {
        return Err(Error::InvalidData);
    }
    let path = [
        harden(PURPOSE),
        harden(APP_DICE),
        hardened(sides)?,
        hardened(rolls)?,
        hardened(index)?,
    ];
    let drng = Drng::new(&derive_entropy(root, path)?)?;
    let bits = 32 - (sides - 1).leading_zeros();
    Ok(Dice {
        drng,
        sides,
        bits,
        remaining: rolls,
    })
}

/// The rolls of the [`dice`] application, an iterator yielding each roll
/// in `0..sides`.
pub struct Dice {
    drng: Drng,
    sides: u32,
    bits: u32,
    remaining: u32,
}

impl Iterator for Dice {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        if self.remaining == 0 {
            return None;
        }
        let bytes = self.bits.div_ceil(8) as usize;
        loop {
            // a trial is the top `bits` bits of `bytes` big-endian bytes;
            // one at or above `sides` is skipped
            let mut buf = Zeroizing::new([0u8; 4]);
            self.drng.fill_bytes(&mut buf[4 - bytes..]);
            let trial = u32::from_be_bytes(*buf) >> (bytes as u32 * 8 - self.bits);
            if trial < self.sides {
                self.remaining -= 1;
                return Some(trial);
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining as usize, Some(self.remaining as usize))
    }
}

impl fmt::Debug for Dice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dice")
            .field("sides", &self.sides)
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}

/// BIP85-DRNG-SHAKE256: a SHAKE256 stream seeded with 64 bytes of BIP-85
/// entropy, read with [`fill_bytes`](Self::fill_bytes). Its state is wiped
/// when dropped.
pub struct Drng {
    reader: KeccakReader,
}

impl Drng {
    /// Seeds the generator with the full 64 bytes of a [`derive_entropy`]
    /// (BIP-85 requires exactly 64). Fails with [`Error::InvalidLength`] for
    /// truncated entropy.
    pub fn new(entropy: &Entropy) -> Result<Drng, Error> {
        if entropy.len != 64 {
            return Err(Error::InvalidLength);
        }
        let mut shake = Shake256::new();
        shake.update(entropy.as_bytes());
        Ok(Drng {
            reader: shake.finalize_xof(),
        })
    }

    /// Fills `out` with the next bytes of the stream.
    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        self.reader.read(out);
    }
}

impl fmt::Debug for Drng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Drng { .. }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bip32::{DerivationPath, XPRV};

    // Every vector below is from BIP-85 (bitcoin/bips commit 8a959f1),
    // with this root key.
    const ROOT: &str = "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";

    fn root() -> ExtendedPrivKey {
        ExtendedPrivKey::decode(ROOT, XPRV).unwrap()
    }

    fn entropy_at(path: &str) -> Entropy {
        derive_entropy(&root(), DerivationPath::parse(path).unwrap()).unwrap()
    }

    #[test]
    fn test_cases_1_and_2() {
        let r = root();
        let k = r
            .derive_path(DerivationPath::parse("m/83696968'/0'/0'").unwrap())
            .unwrap();
        assert_eq!(
            hex::encode(&k.private_key().secret_bytes()[..]),
            "cca20ccb0e9a90feb0912870c3323b24874b0ca3d8018c4b96d0b97c0e82ded0"
        );
        assert_eq!(
            hex::encode(entropy_at("m/83696968'/0'/0'").as_bytes()),
            "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f00b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7"
        );
        assert_eq!(
            hex::encode(entropy_at("m/83696968'/0'/1'").as_bytes()),
            "70c6e3e8ebee8dc4c0dbba66076819bb8c09672527c4277ca8729532ad711872218f826919f6b67218adde99018a6df9095ab2b58d803b5b93ec9802085a690e"
        );
    }

    #[test]
    fn drng() {
        let mut drng = Drng::new(&entropy_at("m/83696968'/0'/0'")).unwrap();
        let mut out = [0u8; 80];
        drng.fill_bytes(&mut out);
        assert_eq!(
            hex::encode(out),
            "b78b1ee6b345eae6836c2d53d33c64cdaf9a696487be81b03e822dc84b3f1cd883d7559e53d175f243e4c349e822a957bbff9224bc5dde9492ef54e8a439f6bc8c7355b87a925a37ee405a7502991111"
        );
        let short = hex_entropy(&root(), 16, 0).unwrap();
        assert_eq!(Drng::new(&short).unwrap_err(), Error::InvalidLength);
    }

    #[test]
    fn bip39_application() {
        let r = root();
        for (words, entropy, _mnemonic) in [
            (
                12,
                "6250b68daf746d12a24d58b4787a714b",
                "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose",
            ),
            (
                18,
                "938033ed8b12698449d4bbca3c853c66b293ea1b1ce9d9dc",
                "near account window bike charge season chef number sketch tomorrow excuse sniff circle vital hockey outdoor supply token",
            ),
            (
                24,
                "ae131e2312cdc61331542efe0d1077bac5ea803adf24b313a4f0e48e9c51f37f",
                "puppy ocean match cereal symbol another shed magic wrap hammer bulb intact gadget divorce twin tonight reason outdoor destroy simple truth cigar social volcano",
            ),
        ] {
            assert_eq!(
                hex::encode(bip39_entropy(&r, 0, words, 0).unwrap().as_bytes()),
                entropy
            );
            #[cfg(feature = "bip39")]
            {
                use crate::bip39::{Language, MAX_MNEMONIC_LEN};
                let mut buf = [0u8; MAX_MNEMONIC_LEN];
                assert_eq!(
                    bip39_mnemonic_to_slice(&r, Language::English, words, 0, &mut buf).unwrap(),
                    _mnemonic
                );
                #[cfg(feature = "alloc")]
                assert_eq!(
                    bip39_mnemonic(&r, Language::English, words, 0)
                        .unwrap()
                        .as_str(),
                    _mnemonic
                );
            }
        }
        assert_eq!(
            bip39_entropy(&r, 0, 13, 0).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(bip39_path(0, 12, HARDENED).unwrap_err(), Error::Overflow);
    }

    #[test]
    fn wif_application() {
        let r = root();
        let key = hd_seed_key(&r, 0).unwrap();
        assert_eq!(
            hex::encode(&key.secret_bytes()[..]),
            "7040bb53104f27367f317558e78a994ada7296c6fde36a364e5baf206e502bb1"
        );
        let mut buf = [0u8; MAX_WIF_LEN];
        let n = hd_seed_wif_to_slice(&r, 0, &mut buf).unwrap();
        assert_eq!(
            &buf[..n],
            b"Kzyv4uF39d4Jrw2W7UryTHwZr1zQVNk4dAFyqE6BuMrMh1Za7uhp"
        );
        #[cfg(feature = "alloc")]
        assert_eq!(
            hd_seed_wif(&r, 0).unwrap().as_str(),
            "Kzyv4uF39d4Jrw2W7UryTHwZr1zQVNk4dAFyqE6BuMrMh1Za7uhp"
        );
    }

    #[test]
    fn xprv_application() {
        let derived = xprv(&root(), 0).unwrap();
        let mut buf = [0u8; crate::bip32::MAX_ENCODED_LEN];
        let n = derived.encode_to_slice(XPRV, &mut buf).unwrap();
        assert_eq!(
            &buf[..n],
            b"xprv9s21ZrQH143K2srSbCSg4m4kLvPMzcWydgmKEnMmoZUurYuBuYG46c6P71UGXMzmriLzCCBvKQWBUv3vPB3m1SATMhp3uEjXHJ42jFg7myX"
        );
        // the 32 bytes the BIP lists as "DERIVED ENTROPY" are the private
        // key, the second half of the HMAC output
        assert_eq!(
            hex::encode(&derived.private_key().secret_bytes()[..]),
            "ead0b33988a616cf6a497f1c169d9e92562604e38305ccd3fc96f2252c177682"
        );
    }

    #[test]
    fn hex_application() {
        assert_eq!(
            hex::encode(hex_entropy(&root(), 64, 0).unwrap().as_bytes()),
            "492db4698cf3b73a5a24998aa3e9d7fa96275d85724a91e71aa2d645442f878555d078fd1f1f67e368976f04137b1f7a0d19232136ca50c44614af72b5582a5c"
        );
        assert_eq!(
            hex_entropy(&root(), 15, 0).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            hex_entropy(&root(), 65, 0).unwrap_err(),
            Error::InvalidLength
        );
    }

    #[test]
    fn pwd_applications() {
        let r = root();
        assert_eq!(
            hex::encode(entropy_at("m/83696968'/707764'/21'/0'").as_bytes()),
            "74a2e87a9ba0cdd549bdd2f9ea880d554c6c355b08ed25088cfa88f3f1c4f74632b652fd4a8f5fda43074c6f6964a3753b08bb5210c8f5e75c07a4c2a20bf6e9"
        );
        let mut buf = [0u8; MAX_PWD_LEN];
        assert_eq!(
            pwd_base64_to_slice(&r, 21, 0, &mut buf).unwrap(),
            "dKLoepugzdVJvdL56ogNV"
        );
        assert_eq!(
            hex::encode(entropy_at("m/83696968'/707785'/12'/0'").as_bytes()),
            "f7cfe56f63dca2490f65fcbf9ee63dcd85d18f751b6b5e1c1b8733af6459c904a75e82b4a22efff9b9e69de2144b293aa8714319a054b6cb55826a8e51425209"
        );
        assert_eq!(
            pwd_base85_to_slice(&r, 12, 0, &mut buf).unwrap(),
            "_s`{TW89)i4`"
        );
        #[cfg(feature = "alloc")]
        {
            assert_eq!(
                pwd_base64(&r, 21, 0).unwrap().as_str(),
                "dKLoepugzdVJvdL56ogNV"
            );
            assert_eq!(pwd_base85(&r, 12, 0).unwrap().as_str(), "_s`{TW89)i4`");
        }
        // the longest passwords fit MAX_PWD_LEN, and have no padding
        assert_eq!(pwd_base64_to_slice(&r, 86, 0, &mut buf).unwrap().len(), 86);
        assert!(
            !pwd_base64_to_slice(&r, 86, 0, &mut buf)
                .unwrap()
                .contains('=')
        );
        assert_eq!(pwd_base85_to_slice(&r, 80, 0, &mut buf).unwrap().len(), 80);
        for (len, err) in [(19, Error::InvalidLength), (87, Error::InvalidLength)] {
            assert_eq!(pwd_base64_to_slice(&r, len, 0, &mut buf).unwrap_err(), err);
        }
        for len in [9, 81] {
            assert_eq!(
                pwd_base85_to_slice(&r, len, 0, &mut buf).unwrap_err(),
                Error::InvalidLength
            );
        }
        assert_eq!(
            pwd_base64_to_slice(&r, 21, 0, &mut buf[..20]).unwrap_err(),
            Error::BufferTooSmall
        );
    }

    #[test]
    fn dice_application() {
        let r = root();
        assert_eq!(
            hex::encode(entropy_at("m/83696968'/89101'/6'/10'/0'").as_bytes()),
            "5e41f8f5d5d9ac09a20b8a5797a3172b28c806aead00d27e36609e2dd116a59176a738804236586f668da8a51b90c708a4226d7f92259c69f64c51124b6f6cd2"
        );
        let rolls = dice(&r, 6, 10, 0).unwrap();
        assert_eq!(rolls.size_hint(), (10, Some(10)));
        let mut got = [0u32; 10];
        let mut n = 0;
        for (dst, roll) in got.iter_mut().zip(rolls) {
            *dst = roll;
            n += 1;
        }
        assert_eq!(n, 10);
        assert_eq!(got, [1, 0, 0, 2, 0, 1, 5, 5, 2, 4]);
        assert_eq!(dice(&r, 1, 10, 0).unwrap_err(), Error::InvalidData);
        assert_eq!(dice(&r, 6, 0, 0).unwrap_err(), Error::InvalidData);
        assert_eq!(dice(&r, HARDENED, 1, 0).unwrap_err(), Error::Overflow);
        // large dice stay in range
        assert!(dice(&r, 1000, 50, 0).unwrap().all(|x| x < 1000));
        assert!(
            dice(&r, (1 << 31) - 1, 5, 0)
                .unwrap()
                .all(|x| x < (1 << 31) - 1)
        );
    }
}
