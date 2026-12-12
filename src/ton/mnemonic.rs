//! TON mnemonics: the 24 words of TON wallets (Tonkeeper, Tonhub, the
//! reference wallets) and the ed25519 key they stand for. No heap.
//!
//! The words come from the BIP-39 English list, but TON does not use
//! BIP-39's checksum or seed:
//!
//! - entropy = HMAC-SHA512(key = the words joined by single spaces,
//!   message = the password, empty if none);
//! - the private key (ed25519 seed) = the first 32 bytes of
//!   PBKDF2-HMAC-SHA512(entropy, salt `"TON default seed"`, 100000
//!   rounds);
//! - a mnemonic without a password is valid when PBKDF2-HMAC-SHA512(entropy,
//!   `"TON seed version"`, 390 rounds) starts with a zero byte (the
//!   "basic seed" check, which takes the place of a checksum);
//!   one with a password, when PBKDF2(entropy without the password,
//!   `"TON fast seed version"`, 1 round) starts with `1` and it is not
//!   basic itself.
//!
//! The words are trimmed and lowercased before use, as ton-crypto does.
//! Reference: tonlib `Mnemonic.cpp` (ton-blockchain/ton), ton-crypto
//! (<https://github.com/ton-org/ton-crypto/blob/43d6e2ef876b8c4e119ceb0f1d2b8702d0048194/src/mnemonic/mnemonic.ts>)
//! and tonweb-mnemonic.
//!
//! ```
//! use outscript::ton::mnemonic;
//!
//! let words = "hospital stove relief fringe tongue always charge angry urge \
//!              sentence again match nerve inquiry senior coconut label tumble \
//!              carry category beauty bean road solution";
//! let key = mnemonic::mnemonic_to_private_key(words, "")?;
//! assert_eq!(key[..4], [0x9d, 0x65, 0x9a, 0x6c]);
//! # Ok::<(), outscript::Error>(())
//! ```

use purecrypto::hash::HmacSha512;
use purecrypto::zeroize::Zeroizing;

pub use crate::Error;

/// The PBKDF2 rounds of the private key.
pub const PBKDF2_ITERATIONS: u32 = 100_000;
/// The number of words TON wallets generate.
pub const WORD_COUNT: usize = 24;
/// The longest normalized mnemonic accepted, in bytes.
pub const MAX_MNEMONIC_LEN: usize = 1024;

/// PBKDF2-HMAC-SHA512 with one 64-byte output block.
pub(super) fn pbkdf2_sha512(key: &[u8], salt: &[u8], rounds: u32) -> Zeroizing<[u8; 64]> {
    let prf = HmacSha512::new(key);
    let mut u = Zeroizing::new(
        prf.clone()
            .chain(salt)
            .chain(&1u32.to_be_bytes())
            .finalize(),
    );
    let mut out = Zeroizing::new(*u);
    for _ in 1..rounds {
        *u = prf.clone().chain(&u[..]).finalize();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= b;
        }
    }
    out
}

/// Writes the words of `mnemonic` (split on whitespace), lowercased and
/// joined by single spaces, into `buf`.
fn normalize<'a>(mnemonic: &str, buf: &'a mut [u8; MAX_MNEMONIC_LEN]) -> Result<&'a [u8], Error> {
    let mut n = 0;
    for (i, word) in mnemonic.split_whitespace().enumerate() {
        let extra = if i > 0 { 1 } else { 0 };
        if n + extra + word.len() > MAX_MNEMONIC_LEN {
            return Err(Error::TooLarge);
        }
        if i > 0 {
            buf[n] = b' ';
            n += 1;
        }
        for &c in word.as_bytes() {
            buf[n] = c.to_ascii_lowercase();
            n += 1;
        }
    }
    if n == 0 {
        return Err(Error::InvalidLength);
    }
    Ok(&buf[..n])
}

/// The 64-byte entropy of a mnemonic and a password (empty if none):
/// HMAC-SHA512 keyed with the normalized words, of the password.
pub fn mnemonic_to_entropy(mnemonic: &str, password: &str) -> Result<Zeroizing<[u8; 64]>, Error> {
    let mut buf = Zeroizing::new([0u8; MAX_MNEMONIC_LEN]);
    let words = normalize(mnemonic, &mut buf)?;
    Ok(Zeroizing::new(
        HmacSha512::new(words).chain(password.as_bytes()).finalize(),
    ))
}

/// Whether the entropy passes the "basic seed" check of a mnemonic
/// without a password.
pub fn is_basic_seed(entropy: &[u8; 64]) -> bool {
    pbkdf2_sha512(
        entropy,
        b"TON seed version",
        (PBKDF2_ITERATIONS / 256).max(1),
    )[0] == 0
}

/// Whether the entropy is that of a mnemonic made for a password.
pub fn is_password_seed(entropy: &[u8; 64]) -> bool {
    pbkdf2_sha512(entropy, b"TON fast seed version", 1)[0] == 1
}

/// Whether the mnemonic was generated to be used with a password.
pub fn is_password_needed(mnemonic: &str) -> Result<bool, Error> {
    let entropy = mnemonic_to_entropy(mnemonic, "")?;
    Ok(is_password_seed(&entropy) && !is_basic_seed(&entropy))
}

/// The 64-byte seed: PBKDF2-HMAC-SHA512 of the entropy with the salt
/// `"TON default seed"` over [`PBKDF2_ITERATIONS`] rounds.
pub fn mnemonic_to_seed(mnemonic: &str, password: &str) -> Result<Zeroizing<[u8; 64]>, Error> {
    let entropy = mnemonic_to_entropy(mnemonic, password)?;
    Ok(pbkdf2_sha512(
        &entropy[..],
        b"TON default seed",
        PBKDF2_ITERATIONS,
    ))
}

/// The wallet's ed25519 private key (the RFC 8032 32-byte seed of
/// `crypto::ed25519`): the first 32 bytes of [`mnemonic_to_seed`]. The
/// mnemonic is not checked (see `validate`).
pub fn mnemonic_to_private_key(
    mnemonic: &str,
    password: &str,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let seed = mnemonic_to_seed(mnemonic, password)?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&seed[..32]);
    Ok(key)
}

/// Checks a mnemonic as TON wallets do before importing it: every word in
/// the BIP-39 English list, then (with a password) a mnemonic made for
/// one, and the basic-seed check. Fails with [`Error::InvalidData`] for an
/// unknown word or a mnemonic that needs no password given one, and with
/// [`Error::BadChecksum`] when the seed check fails. Needs the `bip39`
/// feature for the word list.
#[cfg(feature = "bip39")]
pub fn validate(mnemonic: &str, password: &str) -> Result<(), Error> {
    let mut buf = Zeroizing::new([0u8; MAX_MNEMONIC_LEN]);
    let words = normalize(mnemonic, &mut buf)?;
    let words = core::str::from_utf8(words).map_err(|_| Error::InvalidData)?;
    for w in words.split(' ') {
        if crate::bip39::Language::English.word_index(w).is_none() {
            return Err(Error::InvalidData);
        }
    }
    if !password.is_empty() && !is_password_needed(mnemonic)? {
        return Err(Error::InvalidData);
    }
    if is_basic_seed(&*mnemonic_to_entropy(mnemonic, password)?) {
        Ok(())
    } else {
        Err(Error::BadChecksum)
    }
}
