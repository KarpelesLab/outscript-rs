//! SLIP-10 hierarchical deterministic keys on Ed25519.
//!
//! SLIP-10 carries BIP-32 over to other curves. For Ed25519 the master key is
//! `I = HMAC-SHA512("ed25519 seed", seed)`, with `I_L` the private key (an
//! RFC 8032 seed) and `I_R` the chain code, and a child is
//! `I = HMAC-SHA512(chain code, 0x00 || key || ser32(i))`. Only hardened
//! children exist: a normal index fails with [`Error::InvalidPath`], and no
//! public derivation is possible.
//!
//! This is the derivation of Solana (`m/44'/501'/account'/0'`, see
//! [`bip44::solana_path`](crate::bip44::solana_path)), Stellar, Sui, Aptos
//! and NEAR wallets; the [`private_key`](Ed25519ExtendedKey::private_key)
//! signs with [`crypto::ed25519::sign`](crate::crypto::ed25519::sign) and
//! the [`public_key`](Ed25519ExtendedKey::public_key) is the account address.
//! SLIP-10 on secp256k1 is BIP-32 itself (see `bip32`); NIST P-256 and
//! curve25519 are not supported.
//!
//! Spec and test vectors:
//! <https://github.com/satoshilabs/slips/blob/a00312491693714d9bc1b6e4cb5b2e356e6c511e/slip-0010.md>.
//!
//! Derivation needs no heap; keys and chain codes are wiped when dropped.
//!
//! ```
//! use outscript::slip10::Ed25519ExtendedKey;
//! use outscript::crypto::ed25519;
//!
//! let seed = [7u8; 64]; // a BIP-39 seed
//! let path = outscript::bip44::solana_path(0).unwrap();
//! let key = Ed25519ExtendedKey::from_seed(&seed).unwrap().derive_path(path).unwrap();
//! let sig = ed25519::sign(key.private_key(), b"hello");
//! assert!(ed25519::verify(&key.public_key(), b"hello", &sig));
//! ```

use core::fmt;

use purecrypto::hash::HmacSha512;
use purecrypto::zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use crate::Error;
use crate::crypto::ed25519;
use crate::hash::hash160;

/// The hardened-index offset (2^31).
const HARDENED: u32 = 0x8000_0000;

/// The HMAC key of the Ed25519 master key.
const ED25519_CURVE: &[u8] = b"ed25519 seed";

/// A SLIP-10 extended Ed25519 private key: a 32-byte RFC 8032 private key
/// (seed) with its chain code and place in the tree.
///
/// The private key and chain code are wiped when the key is dropped; the
/// [`Debug`](fmt::Debug) output shows neither.
#[derive(Clone)]
pub struct Ed25519ExtendedKey {
    key: [u8; 32],
    public: [u8; 32], // cached: fingerprints need it
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

impl Zeroize for Ed25519ExtendedKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.chain_code.zeroize();
    }
}

impl Drop for Ed25519ExtendedKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Ed25519ExtendedKey {}

impl fmt::Debug for Ed25519ExtendedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ed25519ExtendedKey {{ depth: {}, parent_fingerprint: ",
            self.depth
        )?;
        self.parent_fingerprint
            .iter()
            .try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, ", child_number: {:#x}, public_key: ", self.child_number)?;
        self.public.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(", .. }")
    }
}

/// HMAC-SHA512 of the concatenation of `parts`, in a buffer wiped on drop.
fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut mac = HmacSha512::new(key);
    for p in parts {
        mac.update(p);
    }
    Zeroizing::new(mac.finalize())
}

impl Ed25519ExtendedKey {
    /// Derives the master key from a seed of 16 to 64 bytes (usually the
    /// 64-byte BIP-39 seed). Fails with [`Error::InvalidLength`] for a seed
    /// of another length.
    pub fn from_seed(seed: &[u8]) -> Result<Ed25519ExtendedKey, Error> {
        if !(16..=64).contains(&seed.len()) {
            return Err(Error::InvalidLength);
        }
        let i = hmac_sha512(ED25519_CURVE, &[seed]);
        Ok(Self::from_i(&i, 0, [0; 4], 0))
    }

    /// Builds an extended key from its parts. Fails with
    /// [`Error::InvalidData`] if `depth` is 0 but `parent_fingerprint` or
    /// `child_number` is not.
    pub fn new(
        private_key: [u8; 32],
        chain_code: [u8; 32],
        depth: u8,
        parent_fingerprint: [u8; 4],
        child_number: u32,
    ) -> Result<Ed25519ExtendedKey, Error> {
        if depth == 0 && (parent_fingerprint != [0; 4] || child_number != 0) {
            return Err(Error::InvalidData);
        }
        Ok(Ed25519ExtendedKey {
            public: ed25519::public_from_seed(&private_key),
            key: private_key,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        })
    }

    fn from_i(
        i: &[u8; 64],
        depth: u8,
        parent_fingerprint: [u8; 4],
        child_number: u32,
    ) -> Ed25519ExtendedKey {
        let mut key = [0u8; 32];
        key.copy_from_slice(&i[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&i[32..]);
        Ed25519ExtendedKey {
            public: ed25519::public_from_seed(&key),
            key,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        }
    }

    /// The 32-byte Ed25519 private key (the RFC 8032 seed), for
    /// [`crypto::ed25519::sign`](crate::crypto::ed25519::sign) or as a
    /// Solana signing seed.
    pub fn private_key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The 32-byte Ed25519 public key (a Solana address, for one).
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// The 32-byte chain code.
    pub fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    /// The depth: 0 for the master key.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// The parent's fingerprint (zero for the master key).
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// The index this key was derived with (zero for the master key).
    pub fn child_number(&self) -> u32 {
        self.child_number
    }

    /// The key's fingerprint: the first 4 bytes of HASH160 of SLIP-10's
    /// `serP`, `0x00 || public key`.
    pub fn fingerprint(&self) -> [u8; 4] {
        let mut ser = [0u8; 33];
        ser[1..].copy_from_slice(&self.public);
        let h = hash160(&ser);
        [h[0], h[1], h[2], h[3]]
    }

    /// Derives the hardened child `index` (which must have the hardened bit,
    /// 2^31, set, as `bip32::harden` does). Fails with [`Error::InvalidPath`]
    /// for a normal index, which Ed25519 does not have, and with
    /// [`Error::Overflow`] past depth 255.
    pub fn derive_child(&self, index: u32) -> Result<Ed25519ExtendedKey, Error> {
        if index < HARDENED {
            return Err(Error::InvalidPath);
        }
        let depth = self.depth.checked_add(1).ok_or(Error::Overflow)?;
        let i = hmac_sha512(
            &self.chain_code,
            &[&[0x00], &self.key, &index.to_be_bytes()],
        );
        Ok(Self::from_i(&i, depth, self.fingerprint(), index))
    }

    /// Derives the descendant along `path`: any iterator of indices, such as
    /// a `[u32; N]`, a [`Bip44Path`](crate::bip44::Bip44Path)'s
    /// [`hardened_indices`](crate::bip44::Bip44Path::hardened_indices) or
    /// (with `bip32`) a `bip32::DerivationPath`. Every index must be
    /// hardened.
    pub fn derive_path<I: IntoIterator<Item = u32>>(
        &self,
        path: I,
    ) -> Result<Ed25519ExtendedKey, Error> {
        let mut key = self.clone();
        for index in path {
            key = key.derive_child(index)?;
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// One row of a SLIP-10 vector: index, fingerprint (of the parent),
    /// chain code, private key, public key (with its 0x00 prefix).
    type Row = (u32, &'static str, &'static str, &'static str, &'static str);

    fn check(seed: &str, rows: &[Row]) {
        let seed = hex::decode(seed).unwrap();
        let mut key = Ed25519ExtendedKey::from_seed(&seed).unwrap();
        for (depth, &(index, fp, cc, private, public)) in rows.iter().enumerate() {
            if depth > 0 {
                key = key.derive_child(index | HARDENED).unwrap();
                assert_eq!(key.child_number(), index | HARDENED);
            }
            assert_eq!(key.depth() as usize, depth);
            assert_eq!(hex::encode(key.parent_fingerprint()), fp);
            assert_eq!(key.chain_code(), hex32(cc));
            assert_eq!(key.private_key(), &hex32(private));
            assert_eq!(&public[..2], "00");
            assert_eq!(key.public_key(), hex32(&public[2..]));
        }
    }

    // SLIP-0010, "Test vector 1 for ed25519" (slips commit a003124).
    #[test]
    fn slip10_vector1() {
        check(
            "000102030405060708090a0b0c0d0e0f",
            &[
                (
                    0,
                    "00000000",
                    "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb",
                    "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7",
                    "00a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed",
                ),
                (
                    0,
                    "ddebc675",
                    "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69",
                    "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3",
                    "008c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c",
                ),
                (
                    1,
                    "13dab143",
                    "a320425f77d1b5c2505a6b1b27382b37368ee640e3557c315416801243552f14",
                    "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2",
                    "001932a5270f335bed617d5b935c80aedb1a35bd9fc1e31acafd5372c30f5c1187",
                ),
                (
                    2,
                    "ebe4cb29",
                    "2e69929e00b5ab250f49c3fb1c12f252de4fed2c1db88387094a0f8c4c9ccd6c",
                    "92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9",
                    "00ae98736566d30ed0e9d2f4486a64bc95740d89c7db33f52121f8ea8f76ff0fc1",
                ),
                (
                    2,
                    "316ec1c6",
                    "8f6d87f93d750e0efccda017d662a1b31a266e4a6f5993b15f5c1f07f74dd5cc",
                    "30d1dc7e5fc04c31219ab25a27ae00b50f6fd66622f6e9c913253d6511d1e662",
                    "008abae2d66361c879b900d204ad2cc4984fa2aa344dd7ddc46007329ac76c429c",
                ),
                (
                    1000000000,
                    "d6322ccd",
                    "68789923a0cac2cd5a29172a475fe9e0fb14cd6adb5ad98a3fa70333e7afa230",
                    "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793",
                    "003c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a",
                ),
            ],
        );
    }

    // SLIP-0010, "Test vector 2 for ed25519" (slips commit a003124).
    #[test]
    fn slip10_vector2() {
        check(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
            &[
                (
                    0,
                    "00000000",
                    "ef70a74db9c3a5af931b5fe73ed8e1a53464133654fd55e7a66f8570b8e33c3b",
                    "171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012",
                    "008fe9693f8fa62a4305a140b9764c5ee01e455963744fe18204b4fb948249308a",
                ),
                (
                    0,
                    "31981b50",
                    "0b78a3226f915c082bf118f83618a618ab6dec793752624cbeb622acb562862d",
                    "1559eb2bbec5790b0c65d8693e4d0875b1747f4970ae8b650486ed7470845635",
                    "0086fab68dcb57aa196c77c5f264f215a112c22a912c10d123b0d03c3c28ef1037",
                ),
                (
                    2147483647,
                    "1e9411b1",
                    "138f0b2551bcafeca6ff2aa88ba8ed0ed8de070841f0c4ef0165df8181eaad7f",
                    "ea4f5bfe8694d8bb74b7b59404632fd5968b774ed545e810de9c32a4fb4192f4",
                    "005ba3b9ac6e90e83effcd25ac4e58a1365a9e35a3d3ae5eb07b9e4d90bcf7506d",
                ),
                (
                    1,
                    "fcadf38c",
                    "73bd9fff1cfbde33a1b846c27085f711c0fe2d66fd32e139d3ebc28e5a4a6b90",
                    "3757c7577170179c7868353ada796c839135b3d30554bbb74a4b1e4a5a58505c",
                    "002e66aa57069c86cc18249aecf5cb5a9cebbfd6fadeab056254763874a9352b45",
                ),
                (
                    2147483646,
                    "aca70953",
                    "0902fe8a29f9140480a00ef244bd183e8a13288e4412d8389d140aac1794825a",
                    "5837736c89570de861ebc173b1086da4f505d4adb387c6a1b1342d5e4ac9ec72",
                    "00e33c0f7d81d843c572275f287498e8d408654fdf0d1e065b84e2e6f157aab09b",
                ),
                (
                    2,
                    "422c654b",
                    "5d70af781f3a37b829f0d060924d5e960bdc02e85423494afc0b1a41bbe196d4",
                    "551d333177df541ad876a60ea71f00447931c0a9da16f227c11ea080d7391b8d",
                    "0047150c75db263559a70d5778bf36abbab30fb061ad69f69ece61a72b0cfa4fc0",
                ),
            ],
        );
    }

    #[test]
    fn normal_index_and_seed_length() {
        let key = Ed25519ExtendedKey::from_seed(&[1u8; 32]).unwrap();
        assert_eq!(key.derive_child(0).unwrap_err(), Error::InvalidPath);
        assert_eq!(
            key.derive_path([HARDENED, 5]).unwrap_err(),
            Error::InvalidPath
        );
        assert_eq!(
            Ed25519ExtendedKey::from_seed(&[0u8; 15]).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            Ed25519ExtendedKey::from_seed(&[0u8; 65]).unwrap_err(),
            Error::InvalidLength
        );
        // new() round-trips the parts
        let child = key.derive_child(HARDENED | 3).unwrap();
        let rebuilt = Ed25519ExtendedKey::new(
            *child.private_key(),
            child.chain_code(),
            child.depth(),
            child.parent_fingerprint(),
            child.child_number(),
        )
        .unwrap();
        assert_eq!(rebuilt.public_key(), child.public_key());
        assert_eq!(
            Ed25519ExtendedKey::new([0; 32], [0; 32], 0, [0; 4], 1).unwrap_err(),
            Error::InvalidData
        );
    }

    // The Solana wallet of the BIP-39 test mnemonic "abandon ×11 about" at
    // m/44'/501'/0'/0', as Phantom and Solflare derive it. Expected address
    // from the Solana Foundation's txtx test suite,
    // addons/svm/core/src/signers/secret_key.rs at commit 4d675f8
    // (test_mnemonic_to_solana_keypair: "Public key should match expected
    // value from Solana wallet").
    #[cfg(all(feature = "bip39", feature = "solana"))]
    #[test]
    fn solana_wallet_abandon_about() {
        let seed = crate::bip39::mnemonic_to_seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        );
        let key = Ed25519ExtendedKey::from_seed(&seed[..])
            .unwrap()
            .derive_path(crate::bip44::solana_path(0).unwrap())
            .unwrap();
        let addr = crate::solana::SolanaKey(key.public_key());
        assert_eq!(
            addr.to_string(),
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
        );
        assert_eq!(key.depth(), 4);
    }
}
