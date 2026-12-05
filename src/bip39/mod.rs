//! BIP-39 mnemonics: the words that write down a wallet's entropy, their
//! checksum, and the 64-byte seed they stretch into (the input of BIP-32).
//!
//! Entropy of 16, 20, 24, 28 or 32 bytes gets the first `bytes / 4` bits of
//! its SHA-256 appended as a checksum, and the result is cut into 11-bit
//! numbers, each a word of a 2048-word list: 12, 15, 18, 21 or 24 words.
//! The seed is PBKDF2-HMAC-SHA512 of the mnemonic sentence, with
//! `"mnemonic" + passphrase` as the salt and 2048 rounds.
//!
//! Everything here works without a heap: [`entropy_to_indices`] and
//! [`entropy_to_mnemonic_to_slice`] write into caller buffers,
//! [`mnemonic_to_entropy`] returns a fixed-size [`Entropy`], and
//! [`mnemonic_to_seed`] streams the salt into the HMAC. With `alloc`,
//! `entropy_to_mnemonic` returns a `String`.
//!
//! Only the English list is here ([`Language::English`]). The other lists of
//! BIP-39 have words beyond ASCII, which the specification compares after
//! Unicode NFKD normalization, and this crate has no normalizer.
//!
//! # Secrets
//!
//! A mnemonic, its entropy, its word indices and its seed are all secrets.
//! [`Entropy`] wipes itself when dropped, the seed and the `alloc` mnemonic
//! come in a [`Zeroizing`] guard, and the functions wipe the intermediate
//! buffers they create. Strings and buffers you pass in, or the slices the
//! `_to_slice` functions fill, remain yours to wipe.
//!
//! ```
//! use outscript::bip39::{self, Language};
//!
//! let entropy = [0x7f; 16];
//! let mut buf = [0u8; bip39::MAX_MNEMONIC_LEN];
//! let mnemonic = bip39::entropy_to_mnemonic_to_slice(Language::English, &entropy, &mut buf)?;
//! assert_eq!(
//!     mnemonic,
//!     "legal winner thank year wave sausage worth useful legal winner thank yellow"
//! );
//!
//! let back = bip39::mnemonic_to_entropy(Language::English, mnemonic)?;
//! assert_eq!(back.as_bytes(), &entropy);
//!
//! let seed = bip39::mnemonic_to_seed(mnemonic, "TREZOR");
//! assert_eq!(seed[..4], [0x2e, 0x89, 0x05, 0x81]);
//! # Ok::<(), bip39::Error>(())
//! ```

use purecrypto::hash::HmacSha512;
use purecrypto::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(feature = "alloc")]
use crate::prelude::*;

/// The number of words in a list.
pub const LIST_LEN: usize = 2048;
/// The fewest words of a mnemonic (16 bytes of entropy).
pub const MIN_WORDS: usize = 12;
/// The most words of a mnemonic (32 bytes of entropy).
pub const MAX_WORDS: usize = 24;
/// The longest entropy, in bytes.
pub const MAX_ENTROPY_LEN: usize = 32;
/// The length of a seed, in bytes.
pub const SEED_LEN: usize = 64;
/// The PBKDF2 rounds of the seed.
pub const PBKDF2_ROUNDS: u32 = 2048;
/// The longest mnemonic of any list, in bytes: a buffer this large always
/// holds the output of [`entropy_to_mnemonic_to_slice`]. Each list has its
/// own bound, [`Language::max_mnemonic_len`].
pub const MAX_MNEMONIC_LEN: usize = ENGLISH.max_mnemonic_len();

/// The bits of a word index.
const BITS_PER_WORD: usize = 11;

/// A word list: its words, one per line, and where each starts.
struct WordList {
    text: &'static str,
    /// The offset of each word in `text`, and the length of `text`.
    offsets: [u16; LIST_LEN + 1],
    /// The longest word, in bytes.
    max_word_len: usize,
    /// Whether the words are in strictly increasing byte order, so a word
    /// can be looked up by a binary search.
    sorted: bool,
    /// What goes between two words of a mnemonic.
    separator: &'static str,
}

impl WordList {
    /// Indexes a list of [`LIST_LEN`] newline-terminated words. Evaluated at
    /// compile time, where a malformed list is an error.
    const fn new(text: &'static str, separator: &'static str) -> WordList {
        let bytes = text.as_bytes();
        assert!(bytes.len() <= u16::MAX as usize);
        let mut offsets = [0u16; LIST_LEN + 1];
        let mut count = 0;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\n' {
                count += 1;
                assert!(count <= LIST_LEN);
                offsets[count] = (i + 1) as u16;
            }
            i += 1;
        }
        assert!(count == LIST_LEN && offsets[LIST_LEN] as usize == bytes.len());

        let mut max_word_len = 0;
        let mut sorted = true;
        let mut index = 0;
        while index < LIST_LEN {
            let (start, end) = Self::bounds(bytes, &offsets, index);
            assert!(end > start, "empty word");
            if end - start > max_word_len {
                max_word_len = end - start;
            }
            if index > 0 {
                let (prev_start, prev_end) = Self::bounds(bytes, &offsets, index - 1);
                if !Self::less(bytes, prev_start, prev_end, start, end) {
                    sorted = false;
                }
            }
            index += 1;
        }
        WordList {
            text,
            offsets,
            max_word_len,
            sorted,
            separator,
        }
    }

    /// Where word number `index` starts and ends in `bytes`, without its
    /// newline nor the carriage return a checkout that converts line endings
    /// puts before it.
    const fn bounds(bytes: &[u8], offsets: &[u16; LIST_LEN + 1], index: usize) -> (usize, usize) {
        let start = offsets[index] as usize;
        let mut end = offsets[index + 1] as usize - 1;
        if end > start && bytes[end - 1] == b'\r' {
            end -= 1;
        }
        (start, end)
    }

    /// Whether `bytes[a..a_end]` sorts strictly before `bytes[b..b_end]`.
    const fn less(bytes: &[u8], a: usize, a_end: usize, b: usize, b_end: usize) -> bool {
        let mut i = 0;
        while a + i < a_end && b + i < b_end {
            if bytes[a + i] != bytes[b + i] {
                return bytes[a + i] < bytes[b + i];
            }
            i += 1;
        }
        a_end - a < b_end - b
    }

    /// The longest mnemonic, in bytes: [`MAX_WORDS`] of the longest word.
    const fn max_mnemonic_len(&self) -> usize {
        MAX_WORDS * self.max_word_len + (MAX_WORDS - 1) * self.separator.len()
    }

    /// The word number `index`.
    fn word(&self, index: usize) -> Option<&'static str> {
        if index >= LIST_LEN {
            return None;
        }
        let (start, end) = Self::bounds(self.text.as_bytes(), &self.offsets, index);
        self.text.get(start..end)
    }

    /// The words, in order.
    fn words(&self) -> impl Iterator<Item = &'static str> {
        (0..LIST_LEN).filter_map(|index| self.word(index))
    }

    /// The index of the first word not sorting before `key`, for a sorted
    /// list.
    fn lower_bound(&self, key: &str) -> usize {
        let (mut lo, mut hi) = (0, LIST_LEN);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.word(mid).is_some_and(|word| word < key) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// The index of `word` itself.
    fn index(&self, word: &str) -> Option<u16> {
        let index = if self.sorted {
            Some(self.lower_bound(word)).filter(|&i| self.word(i) == Some(word))
        } else {
            self.words().position(|w| w == word)
        };
        index.map(|i| i as u16)
    }

    /// The index of `prefix` itself, or of the only word starting with it if
    /// it has at least four characters.
    fn index_by_prefix(&self, prefix: &str) -> Option<u16> {
        if let Some(index) = self.index(prefix) {
            return Some(index);
        }
        // Shorter prefixes are not enough.
        prefix.chars().nth(3)?;
        let starts = |i: &usize| self.word(*i).is_some_and(|w| w.starts_with(prefix));
        let (first, second) = if self.sorted {
            // The words starting with `prefix` follow one another.
            let mut found = (self.lower_bound(prefix)..LIST_LEN).take_while(starts);
            (found.next(), found.next())
        } else {
            let mut found = (0..LIST_LEN).filter(starts);
            (found.next(), found.next())
        };
        match (first, second) {
            (Some(index), None) => Some(index as u16),
            _ => None,
        }
    }
}

macro_rules! word_lists {
    ($($name:ident = $file:literal, $separator:literal;)*) => {
        $(static $name: WordList = WordList::new(include_str!($file), $separator);)*
    };
}

word_lists! {
    ENGLISH = "wordlists/english.txt", " ";
}

/// A language of the BIP-39 word lists.
///
/// Only English for now: the other lists need Unicode NFKD normalization of
/// what is typed in, which this crate does not have.
///
/// ```
/// use outscript::bip39::Language;
///
/// let english = Language::English;
/// assert_eq!(english.word(0), Some("abandon"));
/// assert_eq!(english.word(2047), Some("zoo"));
/// assert_eq!(english.word_index("zoo"), Some(2047));
/// // Four letters are enough to tell the words apart.
/// assert_eq!(english.word_index_by_prefix("aban"), Some(0));
/// assert_eq!(english.word_index_by_prefix("abandon"), Some(0));
/// assert_eq!(english.word_index_by_prefix("aba"), None);
/// assert_eq!(english.word_index("bitcoin"), None);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Language {
    /// English.
    #[default]
    English,
}

impl Language {
    /// Every language.
    pub const ALL: &'static [Language] = &[Language::English];

    fn list(self) -> &'static WordList {
        match self {
            Language::English => &ENGLISH,
        }
    }

    /// The word number `index` (below [`LIST_LEN`]).
    pub fn word(self, index: usize) -> Option<&'static str> {
        self.list().word(index)
    }

    /// The [`LIST_LEN`] words, in order.
    pub fn words(self) -> impl Iterator<Item = &'static str> {
        self.list().words()
    }

    /// The index of a word, which must be written exactly as in the list
    /// (lowercase, for English).
    pub fn word_index(self, word: &str) -> Option<u16> {
        self.list().index(word)
    }

    /// The index of a word, or of the only word starting with `prefix` when
    /// it has at least four characters: BIP-39 picks its words so that
    /// their first four letters tell them apart. So `"aban"` and
    /// `"abandon"` find `abandon`, while `"aba"` and `"abandons"` find
    /// nothing.
    ///
    /// A mnemonic for [`mnemonic_to_seed`] must have the whole words: expand
    /// prefixes with [`word`](Self::word) first.
    pub fn word_index_by_prefix(self, prefix: &str) -> Option<u16> {
        self.list().index_by_prefix(prefix)
    }

    /// The longest mnemonic of this list, in bytes.
    pub fn max_mnemonic_len(self) -> usize {
        self.list().max_mnemonic_len()
    }

    /// What separates the words of a mnemonic (a space, for English).
    pub fn separator(self) -> &'static str {
        self.list().separator
    }
}

/// Errors from mnemonic operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The entropy is not 16, 20, 24, 28 or 32 bytes long.
    InvalidEntropyLength,
    /// The mnemonic does not have 12, 15, 18, 21 or 24 words.
    InvalidWordCount,
    /// The word at this position (from 0) is not in the list, or the index
    /// at this position is not below [`LIST_LEN`].
    UnknownWord(usize),
    /// The checksum bits of the last word do not match the entropy.
    BadChecksum,
    /// The output buffer is too small.
    BufferTooSmall,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidEntropyLength => {
                f.write_str("mnemonic entropy is not 16, 20, 24, 28 or 32 bytes")
            }
            Error::InvalidWordCount => {
                f.write_str("mnemonic does not have 12, 15, 18, 21 or 24 words")
            }
            Error::UnknownWord(i) => write!(f, "mnemonic word {} is not in the word list", i + 1),
            Error::BadChecksum => f.write_str("bad mnemonic checksum"),
            Error::BufferTooSmall => f.write_str("mnemonic output buffer too small"),
        }
    }
}

impl core::error::Error for Error {}

/// The number of words of a mnemonic for `entropy_len` bytes of entropy, or
/// `None` if BIP-39 has no such length.
pub const fn word_count(entropy_len: usize) -> Option<usize> {
    match entropy_len {
        16 | 20 | 24 | 28 | 32 => Some(entropy_len * 3 / 4),
        _ => None,
    }
}

/// The bytes of entropy of a mnemonic of `words` words, or `None` if BIP-39
/// has no such count.
pub const fn entropy_len(words: usize) -> Option<usize> {
    match words {
        12 | 15 | 18 | 21 | 24 => Some(words * 4 / 3),
        _ => None,
    }
}

/// The entropy of a mnemonic: 16 to 32 bytes, wiped when dropped.
#[derive(Clone)]
pub struct Entropy {
    bytes: [u8; MAX_ENTROPY_LEN],
    len: u8,
}

impl Entropy {
    /// The entropy bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl AsRef<[u8]> for Entropy {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Shows the length only.
impl core::fmt::Debug for Entropy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Entropy")
            .field("len", &self.len)
            .finish_non_exhaustive()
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

/// Splits entropy, with its checksum, into the word indices of its mnemonic.
/// Returns the filled part of `out`.
pub fn entropy_to_indices<'a>(
    entropy: &[u8],
    out: &'a mut [u16; MAX_WORDS],
) -> Result<&'a [u16], Error> {
    let words = word_count(entropy.len()).ok_or(Error::InvalidEntropyLength)?;
    let mut buf = Zeroizing::new([0u8; MAX_ENTROPY_LEN + 1]);
    buf[..entropy.len()].copy_from_slice(entropy);
    let mut hash = Zeroizing::new(crate::hash::sha256_once(entropy));
    // The checksum is at most 8 bits: the first byte of the hash holds it.
    buf[entropy.len()] = hash[0];
    hash.zeroize();
    for (w, slot) in out[..words].iter_mut().enumerate() {
        let mut index = 0u16;
        for bit in w * BITS_PER_WORD..(w + 1) * BITS_PER_WORD {
            index = (index << 1) | u16::from((buf[bit / 8] >> (7 - bit % 8)) & 1);
        }
        *slot = index;
    }
    Ok(&out[..words])
}

/// Writes the mnemonic of `entropy` into `out`, and returns it.
/// [`MAX_MNEMONIC_LEN`] bytes are always enough. On error, the part of `out`
/// already written is wiped.
pub fn entropy_to_mnemonic_to_slice<'a>(
    language: Language,
    entropy: &[u8],
    out: &'a mut [u8],
) -> Result<&'a str, Error> {
    let mut indices = Zeroizing::new([0u16; MAX_WORDS]);
    let indices = entropy_to_indices(entropy, &mut indices)?;
    let list = language.list();
    let mut pos = 0;
    for (i, &index) in indices.iter().enumerate() {
        let word = list.word(usize::from(index)).unwrap_or_default();
        let sep = if i == 0 { "" } else { list.separator };
        for part in [sep, word] {
            let Some(dst) = out.get_mut(pos..pos + part.len()) else {
                out[..pos].zeroize();
                return Err(Error::BufferTooSmall);
            };
            dst.copy_from_slice(part.as_bytes());
            pos += part.len();
        }
    }
    // Whole words of the list and separators: valid UTF-8.
    core::str::from_utf8(&out[..pos]).map_err(|_| Error::BufferTooSmall)
}

/// The mnemonic of `entropy`.
#[cfg(feature = "alloc")]
pub fn entropy_to_mnemonic(language: Language, entropy: &[u8]) -> Result<Zeroizing<String>, Error> {
    let mut indices = Zeroizing::new([0u16; MAX_WORDS]);
    let indices = entropy_to_indices(entropy, &mut indices)?;
    let list = language.list();
    // Reserved up front, so no reallocation leaves a copy behind.
    let mut mnemonic = Zeroizing::new(String::with_capacity(list.max_mnemonic_len()));
    for (i, &index) in indices.iter().enumerate() {
        if i > 0 {
            mnemonic.push_str(list.separator);
        }
        mnemonic.push_str(list.word(usize::from(index)).unwrap_or_default());
    }
    Ok(mnemonic)
}

/// Looks up the words of a mnemonic, and returns their indices: the filled
/// part of `out`. Words are separated by any run of ASCII whitespace, and
/// must be written exactly as in the list. The word count is checked first,
/// then the words; the checksum is not (see [`indices_to_entropy`]).
pub fn mnemonic_to_indices<'a>(
    language: Language,
    mnemonic: &str,
    out: &'a mut [u16; MAX_WORDS],
) -> Result<&'a [u16], Error> {
    let words = mnemonic.split_ascii_whitespace();
    let count = words.clone().count();
    entropy_len(count).ok_or(Error::InvalidWordCount)?;
    let list = language.list();
    for (i, (word, slot)) in words.zip(out.iter_mut()).enumerate() {
        *slot = list.index(word).ok_or(Error::UnknownWord(i))?;
    }
    Ok(&out[..count])
}

/// Joins word indices back into entropy, and checks their checksum.
pub fn indices_to_entropy(indices: &[u16]) -> Result<Entropy, Error> {
    let len = entropy_len(indices.len()).ok_or(Error::InvalidWordCount)?;
    let mut buf = Zeroizing::new([0u8; MAX_ENTROPY_LEN + 1]);
    for (w, &index) in indices.iter().enumerate() {
        if usize::from(index) >= LIST_LEN {
            return Err(Error::UnknownWord(w));
        }
        for b in 0..BITS_PER_WORD {
            let bit = w * BITS_PER_WORD + b;
            let value = ((index >> (BITS_PER_WORD - 1 - b)) & 1) as u8;
            buf[bit / 8] |= value << (7 - bit % 8);
        }
    }
    let mut hash = Zeroizing::new(crate::hash::sha256_once(&buf[..len]));
    let checksum_bits = len / 4;
    let mask = 0xffu8 << (8 - checksum_bits);
    let ok = (buf[len] ^ hash[0]) & mask == 0;
    hash.zeroize();
    if !ok {
        return Err(Error::BadChecksum);
    }
    let mut entropy = Entropy {
        bytes: [0; MAX_ENTROPY_LEN],
        len: len as u8,
    };
    entropy.bytes[..len].copy_from_slice(&buf[..len]);
    Ok(entropy)
}

/// The entropy of a mnemonic, after checking its word count, its words and
/// its checksum (see [`mnemonic_to_indices`] for the accepted spelling).
pub fn mnemonic_to_entropy(language: Language, mnemonic: &str) -> Result<Entropy, Error> {
    let mut indices = Zeroizing::new([0u16; MAX_WORDS]);
    indices_to_entropy(mnemonic_to_indices(language, mnemonic, &mut indices)?)
}

/// Checks that a mnemonic has a valid word count, known words and a correct
/// checksum.
pub fn validate(language: Language, mnemonic: &str) -> Result<(), Error> {
    mnemonic_to_entropy(language, mnemonic).map(drop)
}

/// The 64-byte seed of a mnemonic and a passphrase (empty if none):
/// PBKDF2-HMAC-SHA512 of `mnemonic`, salted with `"mnemonic" + passphrase`,
/// over [`PBKDF2_ROUNDS`] rounds. Nothing is allocated, and the HMAC state
/// and the intermediate blocks are wiped.
///
/// Both strings are used byte for byte as given. BIP-39 hashes them after
/// Unicode NFKD normalization, which leaves ASCII unchanged, so an English
/// mnemonic and an ASCII passphrase need nothing more; a passphrase with
/// other characters must be NFKD-normalized by the caller, or the seed will
/// not match other wallets'. The mnemonic is not checked (see [`validate`]),
/// and must be spelled as BIP-39 joins it: whole lowercase words, separated
/// by single spaces, as [`entropy_to_mnemonic_to_slice`] writes them.
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Zeroizing<[u8; SEED_LEN]> {
    // Keyed once with the mnemonic; every round clones it. `HmacSha512`
    // wipes its state when dropped.
    let prf = HmacSha512::new(mnemonic.as_bytes());
    // U_1 = HMAC(mnemonic, "mnemonic" || passphrase || INT_32_BE(1))
    let mut u = Zeroizing::new(
        prf.clone()
            .chain(b"mnemonic")
            .chain(passphrase.as_bytes())
            .chain(&1u32.to_be_bytes())
            .finalize(),
    );
    let mut seed = Zeroizing::new(*u);
    for _ in 1..PBKDF2_ROUNDS {
        *u = prf.clone().chain(&u[..]).finalize();
        for (s, b) in seed.iter_mut().zip(u.iter()) {
            *s ^= b;
        }
    }
    seed
}

#[cfg(test)]
mod tests;
