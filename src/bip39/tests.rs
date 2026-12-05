//! The English vectors of the reference implementation (trezor/python-mnemonic
//! `vectors.json`, passphrase "TREZOR"), and the checks of the word list.
//! Everything but the last test runs without `alloc`.

use super::*;

const VECTORS: &str = include_str!("../../testdata/bip39_vectors.json");

/// Each vector: entropy, mnemonic, seed (hex), and the BIP-32 root key,
/// which is not this module's business.
fn vectors() -> impl Iterator<Item = (Vec<u8>, String, Vec<u8>)> {
    let json: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let list = json["english"].as_array().unwrap().clone();
    assert_eq!(list.len(), 24);
    list.into_iter().map(|v| {
        let field = |i: usize| v[i].as_str().unwrap().to_owned();
        (
            hex::decode(field(0)).unwrap(),
            field(1),
            hex::decode(field(2)).unwrap(),
        )
    })
}

#[test]
fn english_list() {
    let words: Vec<&str> = Language::English.words().collect();
    assert_eq!(words.len(), LIST_LEN);
    assert!(ENGLISH.sorted);
    assert!(words.windows(2).all(|w| w[0] < w[1]));
    assert!(words.iter().all(|w| (3..=8).contains(&w.len())));
    assert!(
        words
            .iter()
            .all(|w| w.bytes().all(|b| b.is_ascii_lowercase()))
    );
    // The first four letters tell the words apart.
    let prefix = |w: &str| w[..w.len().min(4)].to_owned();
    assert!(words.windows(2).all(|w| prefix(w[0]) != prefix(w[1])));
    assert_eq!(MAX_MNEMONIC_LEN, 24 * 8 + 23);
    assert_eq!(Language::English.separator(), " ");
    assert_eq!(Language::ALL, &[Language::English]);
}

#[test]
fn word_lookup() {
    let english = Language::English;
    for (i, word) in english.words().enumerate() {
        assert_eq!(english.word_index(word), Some(i as u16));
        assert_eq!(english.word_index_by_prefix(word), Some(i as u16));
        if word.len() > 4 {
            assert_eq!(english.word_index_by_prefix(&word[..4]), Some(i as u16));
        }
    }
    assert_eq!(english.word(LIST_LEN), None);
    assert_eq!(english.word_index(""), None);
    assert_eq!(english.word_index("Abandon"), None);
    assert_eq!(english.word_index("aban"), None);
    assert_eq!(english.word_index("zzz"), None);
    assert_eq!(english.word_index_by_prefix("zoo"), Some(2047));
    assert_eq!(english.word_index_by_prefix("zo"), None);
    assert_eq!(english.word_index_by_prefix("abandons"), None);
    assert_eq!(english.word_index_by_prefix("zzzz"), None);
    assert_eq!(english.word_index_by_prefix(""), None);
}

#[test]
fn lengths() {
    for (entropy, words) in [(16, 12), (20, 15), (24, 18), (28, 21), (32, 24)] {
        assert_eq!(word_count(entropy), Some(words));
        assert_eq!(entropy_len(words), Some(entropy));
    }
    for n in [0, 12, 15, 17, 31, 33, 64] {
        assert_eq!(word_count(n), None);
    }
    for n in [0, 11, 13, 16, 23, 25] {
        assert_eq!(entropy_len(n), None);
    }
}

#[test]
fn trezor_vectors() {
    let english = Language::English;
    for (entropy, mnemonic, seed) in vectors() {
        let mut buf = [0u8; MAX_MNEMONIC_LEN];
        let written = entropy_to_mnemonic_to_slice(english, &entropy, &mut buf).unwrap();
        assert_eq!(written, mnemonic);

        let mut indices = [0u16; MAX_WORDS];
        let indices = entropy_to_indices(&entropy, &mut indices).unwrap();
        let words: Vec<&str> = indices
            .iter()
            .map(|&i| english.word(usize::from(i)).unwrap())
            .collect();
        assert_eq!(words.join(" "), mnemonic);

        let back = mnemonic_to_entropy(english, &mnemonic).unwrap();
        assert_eq!(back.as_bytes(), &entropy[..]);
        assert_eq!(back.as_ref(), &entropy[..]);
        validate(english, &mnemonic).unwrap();

        assert_eq!(&mnemonic_to_seed(&mnemonic, "TREZOR")[..], &seed[..]);
    }
}

#[test]
fn empty_passphrase() {
    // The seed of the first vector without a passphrase (python-mnemonic).
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    assert_eq!(
        hex::encode(*mnemonic_to_seed(mnemonic, "")),
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
    );
}

#[test]
fn whitespace() {
    let english = Language::English;
    let spaced = "  legal winner\tthank year wave sausage worth useful legal winner thank\nyellow ";
    let entropy = mnemonic_to_entropy(english, spaced).unwrap();
    assert_eq!(entropy.as_bytes(), &[0x7f; 16]);
}

#[test]
fn bad_checksum() {
    let english = Language::English;
    // The last word of "abandon ... about" carries the checksum.
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    assert_eq!(
        mnemonic_to_entropy(english, mnemonic).unwrap_err(),
        Error::BadChecksum
    );
    assert_eq!(validate(english, mnemonic), Err(Error::BadChecksum));
    // Every vector with its last word replaced by the next in the list.
    for (_, mnemonic, _) in vectors() {
        let (head, last) = mnemonic.rsplit_once(' ').unwrap();
        let next = english.word(usize::from(english.word_index(last).unwrap() + 1) % LIST_LEN);
        let altered = format!("{head} {}", next.unwrap());
        assert_eq!(validate(english, &altered), Err(Error::BadChecksum));
    }
}

#[test]
fn unknown_word() {
    let english = Language::English;
    let mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yelow";
    assert_eq!(validate(english, mnemonic), Err(Error::UnknownWord(11)));
    let mnemonic = "Legal winner thank year wave sausage worth useful legal winner thank yellow";
    assert_eq!(validate(english, mnemonic), Err(Error::UnknownWord(0)));
    // A prefix is not a word.
    let mnemonic = "lega winner thank year wave sausage worth useful legal winner thank yellow";
    assert_eq!(validate(english, mnemonic), Err(Error::UnknownWord(0)));
    assert_eq!(
        indices_to_entropy(&[2048; 12]).unwrap_err(),
        Error::UnknownWord(0)
    );
}

#[test]
fn wrong_word_count() {
    let english = Language::English;
    for mnemonic in [
        "",
        "   ",
        "legal winner thank year wave sausage worth useful legal winner thank",
        "legal winner thank year wave sausage worth useful legal winner thank yellow yellow",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo",
    ] {
        assert_eq!(validate(english, mnemonic), Err(Error::InvalidWordCount));
    }
    // The count is checked before the words.
    assert_eq!(validate(english, "bitcoin"), Err(Error::InvalidWordCount));
    assert_eq!(
        indices_to_entropy(&[0; 13]).unwrap_err(),
        Error::InvalidWordCount
    );
}

#[test]
fn entropy_errors() {
    let english = Language::English;
    let mut buf = [0u8; MAX_MNEMONIC_LEN];
    for len in [0, 15, 17, 33] {
        let entropy = [0u8; 33];
        assert_eq!(
            entropy_to_mnemonic_to_slice(english, &entropy[..len], &mut buf).unwrap_err(),
            Error::InvalidEntropyLength
        );
        let mut indices = [0u16; MAX_WORDS];
        assert_eq!(
            entropy_to_indices(&entropy[..len], &mut indices).unwrap_err(),
            Error::InvalidEntropyLength
        );
    }
    // Too small a buffer is reported, and what was written is wiped.
    let mut small = [0xaau8; 20];
    assert_eq!(
        entropy_to_mnemonic_to_slice(english, &[0x7f; 16], &mut small).unwrap_err(),
        Error::BufferTooSmall
    );
    // "legal winner thank " fits, "year" does not.
    assert_eq!(small[..19], [0; 19]);
    assert_eq!(small[19], 0xaa);
    // An exact fit is enough.
    let mnemonic = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote";
    let mut exact = [0u8; 96];
    assert_eq!(
        entropy_to_mnemonic_to_slice(english, &[0xff; 32], &mut exact).unwrap(),
        mnemonic
    );
}

#[test]
fn entropy_debug_hides_bytes() {
    let entropy = mnemonic_to_entropy(
        Language::English,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )
    .unwrap();
    assert_eq!(format!("{entropy:?}"), "Entropy { len: 16, .. }");
}

#[test]
fn into_crate_error() {
    assert_eq!(
        crate::Error::from(Error::BadChecksum),
        crate::Error::BadChecksum
    );
    assert_eq!(
        crate::Error::from(Error::BufferTooSmall),
        crate::Error::BufferTooSmall
    );
    assert_eq!(
        crate::Error::from(Error::UnknownWord(3)),
        crate::Error::Bip39(Error::UnknownWord(3))
    );
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_mnemonic() {
    for (entropy, mnemonic, _) in vectors() {
        assert_eq!(
            *entropy_to_mnemonic(Language::English, &entropy).unwrap(),
            mnemonic
        );
    }
    assert_eq!(
        entropy_to_mnemonic(Language::English, &[0; 15]).unwrap_err(),
        Error::InvalidEntropyLength
    );
}
