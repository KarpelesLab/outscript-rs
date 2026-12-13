//! Substrate key derivation: junctions (`//hard`, `/soft`), secret URIs
//! (`phrase//path///password`), and the hard derivation of ed25519 and
//! ECDSA seeds. No heap.

use purecrypto::hash::HmacSha512;

use super::scale::compact;
use super::sr25519::{MiniSecretKey, Sr25519Keypair};
use crate::Error;
use crate::crypto::{Zeroize, Zeroizing};

/// The phrase of Substrate's well-known development keys (`//Alice`,
/// `//Bob`, ...), which a secret URI starting with `/` derives from.
/// Never hold funds under it.
pub const DEV_PHRASE: &str =
    "bottom drive obey lake curtain smoke basket hold race lonely fit walk";

/// One step of a derivation path: a 32-byte chain code, hard (`//`) or
/// soft (`/`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DeriveJunction {
    /// A soft junction (`/name`): public keys derive too.
    Soft([u8; 32]),
    /// A hard junction (`//name`): only secret keys derive.
    Hard([u8; 32]),
}

impl DeriveJunction {
    /// The chain code of a numeric junction: the 8-byte little-endian
    /// number, zero-padded.
    pub fn from_index(index: u64, hard: bool) -> Self {
        let mut cc = [0u8; 32];
        cc[..8].copy_from_slice(&index.to_le_bytes());
        Self::new(cc, hard)
    }

    /// The chain code of a named junction: the SCALE encoding of the
    /// string (compact length, then bytes), zero-padded, or its
    /// BLAKE2b-256 when longer than 32 bytes.
    pub fn from_name(name: &str, hard: bool) -> Self {
        let len = compact(name.len() as u128);
        let total = len.as_bytes().len() + name.len();
        let mut cc = [0u8; 32];
        if total > 32 {
            let mut h = purecrypto::hash::Blake2bMac::new_unkeyed(32);
            h.update(len.as_bytes());
            h.update(name.as_bytes());
            h.finalize_into(&mut cc);
        } else {
            let l = len.as_bytes().len();
            cc[..l].copy_from_slice(len.as_bytes());
            cc[l..total].copy_from_slice(name.as_bytes());
        }
        Self::new(cc, hard)
    }

    /// The junction of a path component as `sp-core` reads it: a decimal
    /// number that fits a `u64` is an index, anything else a name.
    pub fn parse(code: &str, hard: bool) -> Self {
        match code.parse::<u64>() {
            Ok(n) => Self::from_index(n, hard),
            Err(_) => Self::from_name(code, hard),
        }
    }

    fn new(cc: [u8; 32], hard: bool) -> Self {
        if hard {
            DeriveJunction::Hard(cc)
        } else {
            DeriveJunction::Soft(cc)
        }
    }

    /// The chain code.
    pub fn chain_code(&self) -> &[u8; 32] {
        match self {
            DeriveJunction::Soft(cc) | DeriveJunction::Hard(cc) => cc,
        }
    }

    /// Whether the junction is hard.
    pub fn is_hard(&self) -> bool {
        matches!(self, DeriveJunction::Hard(_))
    }
}

/// The junctions of a derivation path such as `//polkadot//0/1`, in
/// order. A path is a run of `/name` (soft) and `//name` (hard)
/// components; names may not be empty or contain `/`.
#[derive(Clone, Debug)]
pub struct Junctions<'a> {
    rest: &'a str,
}

impl<'a> Junctions<'a> {
    /// The junctions of `path`, which must be empty or start with `/`.
    /// Fails with [`Error::InvalidPath`] otherwise, or if a component is
    /// empty or starts with `///`.
    pub fn new(path: &'a str) -> Result<Self, Error> {
        let mut check = Junctions { rest: path };
        for j in &mut check {
            j?;
        }
        Ok(Junctions { rest: path })
    }
}

impl Iterator for Junctions<'_> {
    type Item = Result<DeriveJunction, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let Some(r) = self.rest.strip_prefix('/') else {
            self.rest = "";
            return Some(Err(Error::InvalidPath));
        };
        let (hard, r) = match r.strip_prefix('/') {
            Some(r) => (true, r),
            None => (false, r),
        };
        let end = r.find('/').unwrap_or(r.len());
        let code = &r[..end];
        self.rest = &r[end..];
        if code.is_empty() {
            self.rest = "";
            return Some(Err(Error::InvalidPath));
        }
        Some(Ok(DeriveJunction::parse(code, hard)))
    }
}

/// A secret URI as `subkey` and `sp-core` read it:
/// `<phrase or 0x seed><path>///<password>`, where the path is a run of
/// `/soft` and `//hard` junctions and the password part is optional.
///
/// Debug formatting hides the URI. The caller owns the original string
/// and is responsible for clearing it after use.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SecretUri<'a> {
    /// The BIP-39 phrase or `0x`-prefixed hex seed; empty for
    /// [`DEV_PHRASE`].
    pub phrase: &'a str,
    /// The derivation path (see [`Junctions`]).
    pub path: &'a str,
    /// The password, after `///`.
    pub password: Option<&'a str>,
}

impl core::fmt::Debug for SecretUri<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretUri(..)")
    }
}

impl<'a> SecretUri<'a> {
    /// Splits a secret URI; fails with [`Error::InvalidPath`] if the path
    /// is malformed.
    pub fn parse(s: &'a str) -> Result<Self, Error> {
        let (head, password) = match s.find("///") {
            Some(i) => (&s[..i], Some(&s[i + 3..])),
            None => (s, None),
        };
        let (phrase, path) = head.split_at(head.find('/').unwrap_or(head.len()));
        Junctions::new(path)?;
        Ok(SecretUri {
            phrase,
            path,
            password,
        })
    }

    /// The junctions of the path.
    pub fn junctions(&self) -> Junctions<'a> {
        Junctions { rest: self.path }
    }

    /// The root seed: the `0x` hex seed as is, or the phrase's (empty:
    /// [`DEV_PHRASE`]) through `MiniSecretKey::from_phrase` with the
    /// password (`password_override` if given). ed25519 and ECDSA roots are
    /// the same 32 bytes. Without the `bip39` feature only hex seeds are
    /// read, and phrases fail with [`Error::UnsupportedFormat`].
    pub fn root_seed(&self, password_override: Option<&str>) -> Result<MiniSecretKey, Error> {
        if let Some(hex) = self.phrase.strip_prefix("0x") {
            let mut seed = Zeroizing::new([0u8; 32]);
            decode_hex32(hex, &mut seed)?;
            return Ok(MiniSecretKey::from_bytes(&seed));
        }
        #[cfg(feature = "bip39")]
        {
            let phrase = if self.phrase.is_empty() {
                DEV_PHRASE
            } else {
                self.phrase
            };
            let password = password_override.or(self.password).unwrap_or("");
            MiniSecretKey::from_phrase(phrase, password)
        }
        #[cfg(not(feature = "bip39"))]
        {
            let _ = password_override;
            Err(Error::UnsupportedFormat)
        }
    }

    /// The sr25519 keypair: the root seed, expanded, along the path.
    pub fn sr25519(&self, password_override: Option<&str>) -> Result<Sr25519Keypair, Error> {
        let mut key = self.root_seed(password_override)?.expand();
        for j in self.junctions() {
            key = key.derive(&[j?]);
        }
        Ok(key)
    }

    /// The ed25519 seed: the root seed along the path, whose junctions
    /// must all be hard ([`Error::HardenedFromPublic`] otherwise: ed25519
    /// has no soft derivation).
    pub fn ed25519(&self, password_override: Option<&str>) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.hard_only(password_override, b"Ed25519HDKD")
    }

    /// The secp256k1 secret key: the root seed along the path, whose
    /// junctions must all be hard.
    pub fn ecdsa(&self, password_override: Option<&str>) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.hard_only(password_override, b"Secp256k1HDKD")
    }

    fn hard_only(
        &self,
        password_override: Option<&str>,
        tag: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut seed = Zeroizing::new(*self.root_seed(password_override)?.as_bytes());
        for j in self.junctions() {
            match j? {
                DeriveJunction::Hard(cc) => *seed = hard_derive_seed(tag, &seed, &cc),
                DeriveJunction::Soft(_) => return Err(Error::HardenedFromPublic),
            }
        }
        Ok(seed)
    }
}

/// The hard derivation of an ed25519 seed (`sp_core::ed25519`):
/// BLAKE2b-256 of the SCALE tuple `("Ed25519HDKD", seed, chain code)`.
pub fn ed25519_derive_hard(seed: &[u8; 32], chain_code: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hard_derive_seed(b"Ed25519HDKD", seed, chain_code))
}

/// The hard derivation of a secp256k1 secret key (`sp_core::ecdsa`):
/// BLAKE2b-256 of the SCALE tuple `("Secp256k1HDKD", secret, chain
/// code)`.
pub fn ecdsa_derive_hard(secret: &[u8; 32], chain_code: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hard_derive_seed(b"Secp256k1HDKD", secret, chain_code))
}

fn hard_derive_seed(tag: &[u8], seed: &[u8; 32], cc: &[u8; 32]) -> [u8; 32] {
    let mut h = purecrypto::hash::Blake2bMac::new_unkeyed(32);
    h.update(compact(tag.len() as u128).as_bytes());
    h.update(tag);
    h.update(seed);
    h.update(cc);
    let mut out = [0u8; 32];
    h.finalize_into(&mut out);
    out
}

fn decode_hex32(hex: &str, out: &mut [u8; 32]) -> Result<(), Error> {
    let b = hex.as_bytes();
    if b.len() != 64 {
        return Err(Error::InvalidLength);
    }
    fn nibble(c: u8) -> Result<u8, Error> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(Error::InvalidData),
        }
    }
    for (o, pair) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(())
}

/// The first 64-byte block of PBKDF2-HMAC-SHA512 over 2048 rounds, with
/// the salt `"mnemonic" || password`.
pub(crate) fn pbkdf2_sha512_block1(key: &[u8], password: &[u8]) -> Zeroizing<[u8; 64]> {
    let prf = HmacSha512::new(key);
    let mut u = Zeroizing::new(
        prf.clone()
            .chain(b"mnemonic")
            .chain(password)
            .chain(&1u32.to_be_bytes())
            .finalize(),
    );
    let mut out = Zeroizing::new(*u);
    for _ in 1..2048 {
        *u = prf.clone().chain(&u[..]).finalize();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= b;
        }
    }
    u.zeroize();
    out
}
