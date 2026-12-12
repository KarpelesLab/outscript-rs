//! Sui's other user signatures: multisig, zkLogin and passkey, and the
//! [`GenericSignature`] that holds any of them.
//!
//! Every user signature is serialized as a flag byte and its body (see
//! `sui-sdk-types`' `crypto/` at commit
//! `e0130f12015041c2ae15cd57443fbee141d789e9`, and the TypeScript SDK's
//! `bcs.ts`): `0x00`-`0x02` for the simple [`Signature`]s, `0x03` for a
//! [`MultisigSignature`], `0x05` for a [`ZkLoginAuthenticator`], `0x06` for
//! a [`PasskeyAuthenticator`] and `0x07` for an ML-DSA-65 signature (kept
//! as bytes).
//!
//! - A [`MultisigPublicKey`] is up to ten weighted member keys and a
//!   threshold; its [`address`](MultisigPublicKey::address) is the
//!   BLAKE2b-256 of `0x03`, the threshold (`u16`, little-endian) and each
//!   member's flag, key and weight. A [`MultisigSignature`] carries the
//!   members' signatures, a bitmap of who signed, and the public key;
//!   [`MultisigSignature::combine`] builds one from the members'
//!   signatures, and [`MultisigSignature::verify_digest`] checks it.
//! - A zkLogin signature carries a Groth16 proof over an OpenID token and
//!   an ephemeral key's signature: it decodes, and its
//!   [`address`](ZkLoginAuthenticator::address) (from the issuer and the
//!   address seed) is computed, but the proof does not verify here (the
//!   validators check it against the providers' keys).
//!   [`ZkLoginPublicIdentifier`] holds the issuer and address seed.
//! - A passkey signature is a WebAuthn assertion by a secp256r1 key, whose
//!   client data challenge is the intent digest: it verifies.
//!
#![cfg_attr(all(feature = "alloc", feature = "secp256k1"), doc = "```")]
#![cfg_attr(not(all(feature = "alloc", feature = "secp256k1")), doc = "```ignore")]
//! use outscript::sui::{PrivateKey, SignatureScheme, multisig::*};
//!
//! let k1 = PrivateKey::ed25519([1; 32]);
//! let k2 = PrivateKey::new(SignatureScheme::Secp256k1, [2; 32]);
//! let k3 = PrivateKey::new(SignatureScheme::Secp256r1, [3; 32]);
//! // 2 of 3, the ed25519 key counting double
//! let pk = MultisigPublicKey::new(
//!     vec![
//!         MultisigMember::from_key(&k1, 2).unwrap(),
//!         MultisigMember::from_key(&k2, 1).unwrap(),
//!         MultisigMember::from_key(&k3, 1).unwrap(),
//!     ],
//!     2,
//! )
//! .unwrap();
//! let sender = pk.address(); // the multisig account
//!
//! let tx_bcs = [0u8; 8]; // the BCS of a `TransactionData` from `sender`
//! let s2 = k2.sign_transaction(&tx_bcs).unwrap();
//! let s3 = k3.sign_transaction(&tx_bcs).unwrap();
//! let sig = MultisigSignature::combine(&pk, &[s3.into(), s2.into()]).unwrap();
//! let sig = GenericSignature::Multisig(sig);
//! assert!(sig.verify_transaction(&tx_bcs).is_ok());
//! assert_eq!(sig.address().unwrap(), sender);
//! let text = sig.to_string(); // base64, for executeTransaction
//! assert_eq!(text.parse::<GenericSignature>().unwrap(), sig);
//! ```

use core::fmt;
use core::str::FromStr;

use purecrypto::hash::{Blake2b256, Digest as _, Sha256};

use super::{Address, PrivateKey, Signature, SignatureScheme};
pub use crate::Error;
use crate::bcs::{Bcs, Encoder, Reader};
use crate::prelude::*;

/// The flag of a multisig signature.
pub const MULTISIG_FLAG: u8 = 0x03;
/// The flag of a zkLogin signature.
pub const ZKLOGIN_FLAG: u8 = 0x05;
/// The flag of a passkey signature.
pub const PASSKEY_FLAG: u8 = 0x06;
/// The flag of an ML-DSA-65 signature.
pub const MLDSA65_FLAG: u8 = 0x07;

/// The most members in a multisig.
pub const MAX_MULTISIG_MEMBERS: usize = 10;

const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
const MLDSA65_SIGNATURE_LEN: usize = 3309;

fn read_vec_sized(r: &mut Reader<'_>, n: usize) -> Result<Vec<u8>, Error> {
    Ok(r.take(n)?.to_vec())
}

// --- zkLogin ---

/// The public identifier of a zkLogin account: its OpenID issuer and
/// address seed, serialized as the issuer's length (a byte), the issuer
/// and the 32-byte big-endian seed.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ZkLoginPublicIdentifier {
    bytes: Vec<u8>,
}

impl ZkLoginPublicIdentifier {
    /// An identifier; fails with [`Error::InvalidLength`] for an issuer of
    /// 256 bytes or more.
    pub fn new(iss: &str, address_seed: &[u8; 32]) -> Result<Self, Error> {
        let len = u8::try_from(iss.len()).map_err(|_| Error::InvalidLength)?;
        let mut bytes = Vec::with_capacity(1 + iss.len() + 32);
        bytes.push(len);
        bytes.extend_from_slice(iss.as_bytes());
        bytes.extend_from_slice(address_seed);
        Ok(ZkLoginPublicIdentifier { bytes })
    }

    /// Parses the serialized form; fails with [`Error::InvalidLength`]
    /// unless it is the issuer and a 32-byte seed, and with
    /// [`Error::InvalidData`] for an issuer that is not UTF-8.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (&len, rest) = bytes.split_first().ok_or(Error::InvalidLength)?;
        if rest.len() != usize::from(len) + 32 {
            return Err(Error::InvalidLength);
        }
        core::str::from_utf8(&rest[..usize::from(len)]).map_err(|_| Error::InvalidData)?;
        Ok(ZkLoginPublicIdentifier {
            bytes: bytes.to_vec(),
        })
    }

    /// The serialized form.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The issuer (`iss` of the OpenID token).
    pub fn iss(&self) -> &str {
        let len = usize::from(self.bytes[0]);
        core::str::from_utf8(&self.bytes[1..1 + len]).expect("checked")
    }

    /// The address seed, 32 bytes big-endian.
    pub fn address_seed(&self) -> &[u8; 32] {
        self.bytes[self.bytes.len() - 32..].try_into().expect("32")
    }

    /// The address: BLAKE2b-256 of `0x05` and the serialized form.
    pub fn address(&self) -> Address {
        let mut h = Blake2b256::new();
        h.update(&[ZKLOGIN_FLAG]);
        h.update(&self.bytes);
        Address(h.finalize())
    }

    /// The legacy address of the account, which some early accounts use:
    /// the same, with the seed's leading zero bytes dropped.
    pub fn legacy_address(&self) -> Address {
        let len = 1 + usize::from(self.bytes[0]);
        let seed = self.address_seed();
        let skip = seed.iter().take_while(|&&b| b == 0).count().min(31);
        let mut h = Blake2b256::new();
        h.update(&[ZKLOGIN_FLAG]);
        h.update(&self.bytes[..len]);
        h.update(&seed[skip..]);
        Address(h.finalize())
    }
}

/// Parses a decimal BN254 field element (as zkLogin's address seed is
/// written) into 32 big-endian bytes; fails with [`Error::InvalidData`]
/// for a non-digit or a value of 2^256 or more.
pub fn decimal_to_be32(s: &str) -> Result<[u8; 32], Error> {
    if s.is_empty() || s.len() > 78 {
        return Err(Error::InvalidData);
    }
    let mut out = [0u8; 32];
    for c in s.bytes() {
        if !c.is_ascii_digit() {
            return Err(Error::InvalidData);
        }
        let mut carry = u32::from(c - b'0');
        for b in out.iter_mut().rev() {
            let v = u32::from(*b) * 10 + carry;
            *b = v as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return Err(Error::InvalidData);
        }
    }
    Ok(out)
}

/// The value of a 6-bit base64url character.
fn b64url_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodes unpadded base64url, whose last character's spare bits must be
/// zero.
fn b64url_decode(s: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        acc = (acc << 6) | u32::from(b64url_value(c).ok_or(Error::InvalidData)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits >= 6 || acc & ((1 << bits) - 1) != 0 {
        return Err(Error::InvalidData);
    }
    Ok(out)
}

/// A zkLogin signature: a Groth16 proof that an OpenID provider signed a
/// token binding an ephemeral key, valid until `max_epoch`, and that
/// ephemeral key's signature.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct ZkLoginAuthenticator {
    /// The proof's `a` point (decimal coordinates).
    pub proof_a: Vec<String>,
    /// The proof's `b` point.
    pub proof_b: Vec<Vec<String>>,
    /// The proof's `c` point.
    pub proof_c: Vec<String>,
    /// The base64url piece of the token payload holding the `iss` claim.
    pub iss_base64_details: String,
    /// The offset (mod 4) of that piece in the payload.
    pub iss_index_mod_4: u8,
    /// The token header, base64url.
    pub header_base64: String,
    /// The address seed, decimal.
    pub address_seed: String,
    /// The last epoch the ephemeral key is valid in.
    pub max_epoch: u64,
    /// The ephemeral key's serialized signature (`flag || signature ||
    /// public key`).
    pub user_signature: Vec<u8>,
}

impl ZkLoginAuthenticator {
    /// The `iss` claim (the issuer), from the base64url piece of the
    /// payload; fails with [`Error::InvalidData`] if it does not decode to
    /// a `"iss":"..."` member.
    pub fn iss(&self) -> Result<String, Error> {
        let s = self.iss_base64_details.as_bytes();
        let first_skip = match self.iss_index_mod_4 {
            0 => 0,
            1 => 2,
            2 => 4,
            _ => return Err(Error::InvalidData),
        };
        if s.len() < 2 {
            return Err(Error::InvalidData);
        }
        let last_drop = match (usize::from(self.iss_index_mod_4) + s.len() - 1) % 4 {
            3 => 0,
            2 => 2,
            1 => 4,
            _ => return Err(Error::InvalidData),
        };
        let mut bits = Vec::with_capacity(s.len() * 6);
        for &c in s {
            let v = b64url_value(c).ok_or(Error::InvalidData)?;
            bits.extend((0..6).rev().map(|i| (v >> i) & 1));
        }
        let bits = &bits[first_skip..bits.len() - last_drop];
        if bits.len() % 8 != 0 {
            return Err(Error::InvalidData);
        }
        let bytes: Vec<u8> = bits
            .chunks(8)
            .map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | b))
            .collect();
        let claim = core::str::from_utf8(&bytes).map_err(|_| Error::InvalidData)?;
        // `"iss":"value",` or `"iss":"value"}`
        let body = claim
            .strip_suffix(',')
            .or_else(|| claim.strip_suffix('}'))
            .ok_or(Error::InvalidData)?
            .trim();
        let rest = body
            .strip_prefix("\"iss\"")
            .ok_or(Error::InvalidData)?
            .trim_start()
            .strip_prefix(':')
            .ok_or(Error::InvalidData)?
            .trim();
        let value = rest
            .strip_prefix('"')
            .and_then(|r| r.strip_suffix('"'))
            .ok_or(Error::InvalidData)?;
        if value.contains(['"', '\\']) {
            return Err(Error::InvalidData);
        }
        Ok(value.into())
    }

    /// The public identifier (issuer and address seed).
    pub fn public_identifier(&self) -> Result<ZkLoginPublicIdentifier, Error> {
        ZkLoginPublicIdentifier::new(&self.iss()?, &decimal_to_be32(&self.address_seed)?)
    }

    /// The address of the account (see
    /// [`ZkLoginPublicIdentifier::legacy_address`] for the older form).
    pub fn address(&self) -> Result<Address, Error> {
        Ok(self.public_identifier()?.address())
    }

    /// The ephemeral key's signature.
    pub fn ephemeral_signature(&self) -> Result<Signature, Error> {
        Signature::from_bytes(&self.user_signature)
    }

    fn encode_body<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.proof_a.encode(e);
        self.proof_b.encode(e);
        self.proof_c.encode(e);
        e.put_str(&self.iss_base64_details);
        e.put_u8(self.iss_index_mod_4);
        e.put_str(&self.header_base64);
        e.put_str(&self.address_seed);
        e.put_u64(self.max_epoch);
        e.put_bytes(&self.user_signature);
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(ZkLoginAuthenticator {
            proof_a: Vec::decode(r)?,
            proof_b: Vec::decode(r)?,
            proof_c: Vec::decode(r)?,
            iss_base64_details: r.str()?.into(),
            iss_index_mod_4: r.u8()?,
            header_base64: r.str()?.into(),
            address_seed: r.str()?.into(),
            max_epoch: r.u64()?,
            user_signature: r.bytes()?.to_vec(),
        })
    }

    /// The serialized signature: `0x05` and the BCS body.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = vec![ZKLOGIN_FLAG];
        self.encode_body(&mut v);
        v
    }

    /// Parses the serialized signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (&flag, body) = bytes.split_first().ok_or(Error::InvalidLength)?;
        if flag != ZKLOGIN_FLAG {
            return Err(Error::UnsupportedKeyType);
        }
        let mut r = Reader::new(body);
        let v = Self::decode_body(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

// --- passkey ---

/// A passkey signature: a WebAuthn assertion by a secp256r1 key, signing
/// `authenticator_data || SHA-256(client_data_json)`, whose client data
/// `challenge` is the base64url of the intent digest.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct PasskeyAuthenticator {
    /// The authenticator data.
    pub authenticator_data: Vec<u8>,
    /// The client data JSON.
    pub client_data_json: String,
    /// The serialized secp256r1 signature (`0x02 || signature || public
    /// key`).
    pub user_signature: Vec<u8>,
}

impl PasskeyAuthenticator {
    /// The secp256r1 signature and key.
    pub fn signature(&self) -> Result<Signature, Error> {
        let s = Signature::from_bytes(&self.user_signature)?;
        if s.scheme() != SignatureScheme::Secp256r1 {
            return Err(Error::UnsupportedKeyType);
        }
        Ok(s)
    }

    /// The compressed public key.
    pub fn public_key(&self) -> Result<[u8; 33], Error> {
        Ok(self.signature()?.public_key().try_into().expect("33 bytes"))
    }

    /// The address: BLAKE2b-256 of `0x06` and the compressed key.
    pub fn address(&self) -> Result<Address, Error> {
        let mut h = Blake2b256::new();
        h.update(&[PASSKEY_FLAG]);
        h.update(&self.public_key()?);
        Ok(Address(h.finalize()))
    }

    /// The decoded client data challenge.
    pub fn challenge(&self) -> Result<Vec<u8>, Error> {
        let c = json_string(self.client_data_json.as_bytes(), b"challenge")
            .ok_or(Error::InvalidData)?;
        b64url_decode(c)
    }

    /// Verifies the assertion for an intent digest.
    pub fn verify_digest(&self, digest: &[u8; 32]) -> Result<(), Error> {
        let sig = self.signature()?;
        if self.challenge()? != digest[..] {
            return Err(Error::InvalidSignature);
        }
        let mut data = self.authenticator_data.clone();
        data.extend_from_slice(&Sha256::digest(self.client_data_json.as_bytes()));
        if super::p256::verify(sig.public_key(), &data, sig.signature()) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// The serialized signature: `0x06` and the BCS body.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = vec![PASSKEY_FLAG];
        v.put_bytes(&self.authenticator_data);
        v.put_str(&self.client_data_json);
        v.put_bytes(&self.user_signature);
        v
    }

    /// Parses the serialized signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (&flag, body) = bytes.split_first().ok_or(Error::InvalidLength)?;
        if flag != PASSKEY_FLAG {
            return Err(Error::UnsupportedKeyType);
        }
        let mut r = Reader::new(body);
        let v = PasskeyAuthenticator {
            authenticator_data: r.bytes()?.to_vec(),
            client_data_json: r.str()?.into(),
            user_signature: r.bytes()?.to_vec(),
        };
        r.finish()?;
        Ok(v)
    }
}

/// The value of a `"key":"..."` string member of a JSON object, without
/// escapes.
fn json_string<'a>(json: &'a [u8], key: &[u8]) -> Option<&'a str> {
    let mut i = 0;
    while i < json.len() {
        if json[i] != b'"' {
            i += 1;
            continue;
        }
        // a string: find its end
        let start = i + 1;
        let mut j = start;
        while j < json.len() && json[j] != b'"' {
            j += if json[j] == b'\\' { 2 } else { 1 };
        }
        let end = j.min(json.len());
        let mut k = end + 1;
        while k < json.len() && json[k].is_ascii_whitespace() {
            k += 1;
        }
        if &json[start..end] == key && json.get(k) == Some(&b':') {
            k += 1;
            while k < json.len() && json[k].is_ascii_whitespace() {
                k += 1;
            }
            let v = k.checked_add(1).filter(|_| json.get(k) == Some(&b'"'))?;
            let e = v + json.get(v..)?.iter().position(|&c| c == b'"')?;
            let value = &json[v..e];
            if value.contains(&b'\\') {
                return None;
            }
            return core::str::from_utf8(value).ok();
        }
        i = end + 1;
    }
    None
}

// --- multisig ---

/// A member key of a multisig.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum MultisigMemberPublicKey {
    /// An ed25519 key (variant 0, flag 0).
    Ed25519([u8; 32]),
    /// A compressed secp256k1 key (variant 1, flag 1).
    Secp256k1([u8; 33]),
    /// A compressed secp256r1 key (variant 2, flag 2).
    Secp256r1([u8; 33]),
    /// A zkLogin identifier (variant 3, flag 5).
    ZkLogin(ZkLoginPublicIdentifier),
    /// A compressed secp256r1 passkey (variant 4, flag 6).
    Passkey([u8; 33]),
    /// An ML-DSA-65 key of 1952 bytes (variant 5, flag 7).
    MlDsa65(Vec<u8>),
}

impl MultisigMemberPublicKey {
    /// The signature-scheme flag.
    pub fn flag(&self) -> u8 {
        match self {
            MultisigMemberPublicKey::Ed25519(_) => 0,
            MultisigMemberPublicKey::Secp256k1(_) => 1,
            MultisigMemberPublicKey::Secp256r1(_) => 2,
            MultisigMemberPublicKey::ZkLogin(_) => ZKLOGIN_FLAG,
            MultisigMemberPublicKey::Passkey(_) => PASSKEY_FLAG,
            MultisigMemberPublicKey::MlDsa65(_) => MLDSA65_FLAG,
        }
    }

    /// The key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            MultisigMemberPublicKey::Ed25519(k) => k,
            MultisigMemberPublicKey::Secp256k1(k)
            | MultisigMemberPublicKey::Secp256r1(k)
            | MultisigMemberPublicKey::Passkey(k) => k,
            MultisigMemberPublicKey::ZkLogin(id) => id.as_bytes(),
            MultisigMemberPublicKey::MlDsa65(k) => k,
        }
    }

    /// The key of a simple signature's signer.
    pub fn from_signature(sig: &Signature) -> Self {
        Self::from_scheme(sig.scheme(), sig.public_key()).expect("checked length")
    }

    fn from_scheme(scheme: SignatureScheme, pk: &[u8]) -> Result<Self, Error> {
        Ok(match scheme {
            SignatureScheme::Ed25519 => {
                MultisigMemberPublicKey::Ed25519(pk.try_into().map_err(|_| Error::InvalidLength)?)
            }
            SignatureScheme::Secp256k1 => {
                MultisigMemberPublicKey::Secp256k1(pk.try_into().map_err(|_| Error::InvalidLength)?)
            }
            SignatureScheme::Secp256r1 => {
                MultisigMemberPublicKey::Secp256r1(pk.try_into().map_err(|_| Error::InvalidLength)?)
            }
        })
    }

    /// The address of this key on its own.
    pub fn address(&self) -> Address {
        if let MultisigMemberPublicKey::ZkLogin(id) = self {
            return id.address();
        }
        let mut h = Blake2b256::new();
        h.update(&[self.flag()]);
        h.update(self.as_bytes());
        Address(h.finalize())
    }
}

impl Bcs for MultisigMemberPublicKey {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            MultisigMemberPublicKey::Ed25519(k) => {
                e.put_variant(0);
                e.put(k);
            }
            MultisigMemberPublicKey::Secp256k1(k) => {
                e.put_variant(1);
                e.put(k);
            }
            MultisigMemberPublicKey::Secp256r1(k) => {
                e.put_variant(2);
                e.put(k);
            }
            MultisigMemberPublicKey::ZkLogin(id) => {
                e.put_variant(3);
                e.put_bytes(id.as_bytes());
            }
            MultisigMemberPublicKey::Passkey(k) => {
                e.put_variant(4);
                e.put(k);
            }
            MultisigMemberPublicKey::MlDsa65(k) => {
                e.put_variant(5);
                e.put(k);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => MultisigMemberPublicKey::Ed25519(r.fixed()?),
            1 => MultisigMemberPublicKey::Secp256k1(r.fixed()?),
            2 => MultisigMemberPublicKey::Secp256r1(r.fixed()?),
            3 => MultisigMemberPublicKey::ZkLogin(ZkLoginPublicIdentifier::from_bytes(r.bytes()?)?),
            4 => MultisigMemberPublicKey::Passkey(r.fixed()?),
            5 => MultisigMemberPublicKey::MlDsa65(read_vec_sized(r, MLDSA65_PUBLIC_KEY_LEN)?),
            _ => return Err(Error::UnsupportedKeyType),
        })
    }
}

/// A weighted member of a multisig.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct MultisigMember {
    /// The key.
    pub public_key: MultisigMemberPublicKey,
    /// Its weight.
    pub weight: u8,
}

impl MultisigMember {
    /// A member.
    pub fn new(public_key: MultisigMemberPublicKey, weight: u8) -> Self {
        MultisigMember { public_key, weight }
    }

    /// The member holding a private key (see [`PrivateKey::public_key`]
    /// for the errors).
    pub fn from_key(key: &PrivateKey, weight: u8) -> Result<Self, Error> {
        Ok(MultisigMember::new(
            MultisigMemberPublicKey::from_scheme(key.scheme(), key.public_key()?.as_bytes())?,
            weight,
        ))
    }
}

impl Bcs for MultisigMember {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.public_key.encode(e);
        e.put_u8(self.weight);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(MultisigMember {
            public_key: MultisigMemberPublicKey::decode(r)?,
            weight: r.u8()?,
        })
    }
}

/// A multisig public key: weighted members and the threshold their
/// signatures' weights must reach.
///
/// Decoding takes any committee, as the chain stores it; verifying checks
/// that it is valid (see [`MultisigPublicKey::new`]).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct MultisigPublicKey {
    members: Vec<MultisigMember>,
    threshold: u16,
}

impl MultisigPublicKey {
    /// A multisig key; the order of the members is part of its address.
    /// Fails with [`Error::InvalidData`] for no member or more than
    /// [`MAX_MULTISIG_MEMBERS`], a member of weight 0, a repeated member,
    /// a threshold of 0 or one above the weights' sum.
    pub fn new(members: Vec<MultisigMember>, threshold: u16) -> Result<Self, Error> {
        let pk = MultisigPublicKey { members, threshold };
        if !pk.is_valid() {
            return Err(Error::InvalidData);
        }
        Ok(pk)
    }

    fn is_valid(&self) -> bool {
        let m = &self.members;
        self.threshold != 0
            && !m.is_empty()
            && m.len() <= MAX_MULTISIG_MEMBERS
            && m.iter().all(|x| x.weight != 0)
            && m.iter().map(|x| u32::from(x.weight)).sum::<u32>() >= u32::from(self.threshold)
            && !m
                .iter()
                .enumerate()
                .any(|(i, a)| m[i + 1..].iter().any(|b| a.public_key == b.public_key))
    }

    /// The members.
    pub fn members(&self) -> &[MultisigMember] {
        &self.members
    }

    /// The threshold.
    pub fn threshold(&self) -> u16 {
        self.threshold
    }

    /// The address: BLAKE2b-256 of `0x03`, the threshold (little-endian)
    /// and, for each member, its flag, key and weight.
    pub fn address(&self) -> Address {
        let mut h = Blake2b256::new();
        h.update(&[MULTISIG_FLAG]);
        h.update(&self.threshold.to_le_bytes());
        for m in &self.members {
            h.update(&[m.public_key.flag()]);
            h.update(m.public_key.as_bytes());
            h.update(&[m.weight]);
        }
        Address(h.finalize())
    }
}

impl Bcs for MultisigPublicKey {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.members.encode(e);
        e.put_u16(self.threshold);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(MultisigPublicKey {
            members: Vec::decode(r)?,
            threshold: r.u16()?,
        })
    }
}

/// A member's signature in a multisig.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum MultisigMemberSignature {
    /// An ed25519 signature (variant 0).
    Ed25519([u8; 64]),
    /// A secp256k1 signature (variant 1).
    Secp256k1([u8; 64]),
    /// A secp256r1 signature (variant 2).
    Secp256r1([u8; 64]),
    /// A zkLogin signature (variant 3).
    ZkLogin(ZkLoginAuthenticator),
    /// A passkey signature (variant 4).
    Passkey(PasskeyAuthenticator),
    /// An ML-DSA-65 signature of 3309 bytes (variant 5).
    MlDsa65(Vec<u8>),
}

impl Bcs for MultisigMemberSignature {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        match self {
            MultisigMemberSignature::Ed25519(s) => {
                e.put_variant(0);
                e.put(s);
            }
            MultisigMemberSignature::Secp256k1(s) => {
                e.put_variant(1);
                e.put(s);
            }
            MultisigMemberSignature::Secp256r1(s) => {
                e.put_variant(2);
                e.put(s);
            }
            MultisigMemberSignature::ZkLogin(z) => {
                e.put_variant(3);
                e.put_bytes(&z.to_bytes());
            }
            MultisigMemberSignature::Passkey(p) => {
                e.put_variant(4);
                e.put_bytes(&p.to_bytes());
            }
            MultisigMemberSignature::MlDsa65(s) => {
                e.put_variant(5);
                e.put(s);
            }
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.variant()? {
            0 => MultisigMemberSignature::Ed25519(r.fixed()?),
            1 => MultisigMemberSignature::Secp256k1(r.fixed()?),
            2 => MultisigMemberSignature::Secp256r1(r.fixed()?),
            3 => MultisigMemberSignature::ZkLogin(ZkLoginAuthenticator::from_bytes(r.bytes()?)?),
            4 => MultisigMemberSignature::Passkey(PasskeyAuthenticator::from_bytes(r.bytes()?)?),
            5 => MultisigMemberSignature::MlDsa65(read_vec_sized(r, MLDSA65_SIGNATURE_LEN)?),
            _ => return Err(Error::UnsupportedKeyType),
        })
    }
}

/// A multisig signature: the members' signatures in member order, a bitmap
/// (bit `i` for member `i`) of the members who signed, and the public key.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct MultisigSignature {
    signatures: Vec<MultisigMemberSignature>,
    bitmap: u16,
    public_key: MultisigPublicKey,
}

impl MultisigSignature {
    /// Combines members' signatures (in any order) into a multisig
    /// signature. Fails with [`Error::KeyNotInvolved`] for a signature by a
    /// key that is no member, [`Error::DuplicateKey`] for two by the same
    /// member, and [`Error::UnsupportedKeyType`] for a nested multisig or
    /// an ML-DSA-65 signature.
    pub fn combine(
        public_key: &MultisigPublicKey,
        signatures: &[GenericSignature],
    ) -> Result<Self, Error> {
        let mut by_member: Vec<(usize, MultisigMemberSignature)> = Vec::new();
        let mut bitmap = 0u16;
        for sig in signatures {
            let (key, member_sig) = match sig {
                GenericSignature::Simple(s) => {
                    let key = MultisigMemberPublicKey::from_signature(s);
                    let ms = match s.scheme() {
                        SignatureScheme::Ed25519 => {
                            MultisigMemberSignature::Ed25519(*s.signature())
                        }
                        SignatureScheme::Secp256k1 => {
                            MultisigMemberSignature::Secp256k1(*s.signature())
                        }
                        SignatureScheme::Secp256r1 => {
                            MultisigMemberSignature::Secp256r1(*s.signature())
                        }
                    };
                    (key, ms)
                }
                GenericSignature::ZkLogin(z) => (
                    MultisigMemberPublicKey::ZkLogin(z.public_identifier()?),
                    MultisigMemberSignature::ZkLogin(z.clone()),
                ),
                GenericSignature::Passkey(p) => (
                    MultisigMemberPublicKey::Passkey(p.public_key()?),
                    MultisigMemberSignature::Passkey(p.clone()),
                ),
                _ => return Err(Error::UnsupportedKeyType),
            };
            let i = public_key
                .members
                .iter()
                .position(|m| m.public_key == key)
                .ok_or(Error::KeyNotInvolved)?;
            if bitmap & (1 << i) != 0 {
                return Err(Error::DuplicateKey);
            }
            bitmap |= 1 << i;
            by_member.push((i, member_sig));
        }
        by_member.sort_by_key(|(i, _)| *i);
        Ok(MultisigSignature {
            signatures: by_member.into_iter().map(|(_, s)| s).collect(),
            bitmap,
            public_key: public_key.clone(),
        })
    }

    /// The members' signatures, in member order.
    pub fn signatures(&self) -> &[MultisigMemberSignature] {
        &self.signatures
    }

    /// The bitmap of the members who signed.
    pub fn bitmap(&self) -> u16 {
        self.bitmap
    }

    /// The public key.
    pub fn public_key(&self) -> &MultisigPublicKey {
        &self.public_key
    }

    /// Verifies the signatures of a 32-byte intent digest, as the
    /// validators do: a valid committee, a signature per bitmap bit, each
    /// verifying under its member's key, weights reaching the threshold.
    /// Fails with [`Error::InvalidSignature`], or with
    /// [`Error::UnsupportedScheme`] for a zkLogin or ML-DSA-65 member's
    /// signature (and a secp256k1 one without the `secp256k1` feature).
    pub fn verify_digest(&self, digest: &[u8; 32]) -> Result<(), Error> {
        let pk = &self.public_key;
        if !pk.is_valid()
            || self.signatures.len() != self.bitmap.count_ones() as usize
            || self.signatures.len() > pk.members.len()
        {
            return Err(Error::InvalidSignature);
        }
        let mut weight = 0u32;
        let indices = (0..16).filter(|i| self.bitmap & (1 << i) != 0);
        for (i, sig) in indices.zip(&self.signatures) {
            let member = pk.members.get(i).ok_or(Error::InvalidSignature)?;
            verify_member(&member.public_key, sig, digest)?;
            weight += u32::from(member.weight);
        }
        if weight >= u32::from(pk.threshold) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// The serialized signature: `0x03` and the BCS.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = vec![MULTISIG_FLAG];
        self.encode(&mut v);
        v
    }
}

fn verify_member(
    key: &MultisigMemberPublicKey,
    sig: &MultisigMemberSignature,
    digest: &[u8; 32],
) -> Result<(), Error> {
    let simple = |scheme, pk: &[u8], s: &[u8; 64]| {
        let ok = Signature::new(scheme, *s, pk)
            .map(|s| s.verify_digest(digest))
            .unwrap_or(false);
        if ok {
            Ok(())
        } else if scheme == SignatureScheme::Secp256k1 && !cfg!(feature = "secp256k1") {
            Err(Error::UnsupportedScheme)
        } else {
            Err(Error::InvalidSignature)
        }
    };
    match (key, sig) {
        (MultisigMemberPublicKey::Ed25519(pk), MultisigMemberSignature::Ed25519(s)) => {
            simple(SignatureScheme::Ed25519, pk, s)
        }
        (MultisigMemberPublicKey::Secp256k1(pk), MultisigMemberSignature::Secp256k1(s)) => {
            simple(SignatureScheme::Secp256k1, pk, s)
        }
        (MultisigMemberPublicKey::Secp256r1(pk), MultisigMemberSignature::Secp256r1(s)) => {
            simple(SignatureScheme::Secp256r1, pk, s)
        }
        (MultisigMemberPublicKey::Passkey(pk), MultisigMemberSignature::Passkey(p)) => {
            if p.public_key()? != *pk {
                return Err(Error::InvalidSignature);
            }
            p.verify_digest(digest)
        }
        (MultisigMemberPublicKey::ZkLogin(id), MultisigMemberSignature::ZkLogin(z)) => {
            if z.public_identifier()? != *id {
                return Err(Error::InvalidSignature);
            }
            Err(Error::UnsupportedScheme)
        }
        (MultisigMemberPublicKey::MlDsa65(_), MultisigMemberSignature::MlDsa65(_)) => {
            Err(Error::UnsupportedScheme)
        }
        _ => Err(Error::InvalidSignature),
    }
}

impl Bcs for MultisigSignature {
    fn encode<E: Encoder + ?Sized>(&self, e: &mut E) {
        self.signatures.encode(e);
        e.put_u16(self.bitmap);
        self.public_key.encode(e);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(MultisigSignature {
            signatures: Vec::decode(r)?,
            bitmap: r.u16()?,
            public_key: MultisigPublicKey::decode(r)?,
        })
    }
}

// --- any user signature ---

/// Any serialized user signature (`GenericSignature` in Sui), as
/// transactions carry them: its text form is base64.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum GenericSignature {
    /// An ed25519, secp256k1 or secp256r1 signature (flags 0 to 2).
    Simple(Signature),
    /// A multisig (flag 3).
    Multisig(MultisigSignature),
    /// A zkLogin signature (flag 5).
    ZkLogin(ZkLoginAuthenticator),
    /// A passkey signature (flag 6).
    Passkey(PasskeyAuthenticator),
    /// An ML-DSA-65 signature (flag 7): the signature and the public key,
    /// after the flag.
    MlDsa65(Vec<u8>),
}

impl From<Signature> for GenericSignature {
    fn from(s: Signature) -> Self {
        GenericSignature::Simple(s)
    }
}

impl GenericSignature {
    /// The serialized form: the flag and the body.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            GenericSignature::Simple(s) => s.to_bytes().as_bytes().to_vec(),
            GenericSignature::Multisig(m) => m.to_bytes(),
            GenericSignature::ZkLogin(z) => z.to_bytes(),
            GenericSignature::Passkey(p) => p.to_bytes(),
            GenericSignature::MlDsa65(body) => {
                let mut v = vec![MLDSA65_FLAG];
                v.extend_from_slice(body);
                v
            }
        }
    }

    /// Parses the serialized form; fails with
    /// [`Error::UnsupportedKeyType`] for an unknown flag (or BLS, flag 4,
    /// which users do not sign with), and as the decoders of each kind do.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (&flag, body) = bytes.split_first().ok_or(Error::InvalidLength)?;
        Ok(match flag {
            0..=2 => GenericSignature::Simple(Signature::from_bytes(bytes)?),
            MULTISIG_FLAG => GenericSignature::Multisig(MultisigSignature::from_bcs(body)?),
            ZKLOGIN_FLAG => GenericSignature::ZkLogin(ZkLoginAuthenticator::from_bytes(bytes)?),
            PASSKEY_FLAG => GenericSignature::Passkey(PasskeyAuthenticator::from_bytes(bytes)?),
            MLDSA65_FLAG => {
                if body.len() != MLDSA65_SIGNATURE_LEN + MLDSA65_PUBLIC_KEY_LEN {
                    return Err(Error::InvalidLength);
                }
                GenericSignature::MlDsa65(body.to_vec())
            }
            _ => return Err(Error::UnsupportedKeyType),
        })
    }

    /// The address of the signer (for a zkLogin signature, the current
    /// form: see [`ZkLoginPublicIdentifier::legacy_address`]).
    pub fn address(&self) -> Result<Address, Error> {
        match self {
            GenericSignature::Simple(s) => Ok(s.address()),
            GenericSignature::Multisig(m) => Ok(m.public_key.address()),
            GenericSignature::ZkLogin(z) => z.address(),
            GenericSignature::Passkey(p) => p.address(),
            GenericSignature::MlDsa65(body) => {
                let mut h = Blake2b256::new();
                h.update(&[MLDSA65_FLAG]);
                h.update(&body[MLDSA65_SIGNATURE_LEN..]);
                Ok(Address(h.finalize()))
            }
        }
    }

    /// Verifies the signature of a 32-byte intent digest. Fails with
    /// [`Error::InvalidSignature`] if it does not verify, and with
    /// [`Error::UnsupportedScheme`] for zkLogin and ML-DSA-65 signatures.
    pub fn verify_digest(&self, digest: &[u8; 32]) -> Result<(), Error> {
        match self {
            GenericSignature::Simple(s) => {
                if s.verify_digest(digest) {
                    Ok(())
                } else if s.scheme() == SignatureScheme::Secp256k1 && !cfg!(feature = "secp256k1") {
                    Err(Error::UnsupportedScheme)
                } else {
                    Err(Error::InvalidSignature)
                }
            }
            GenericSignature::Multisig(m) => m.verify_digest(digest),
            GenericSignature::Passkey(p) => p.verify_digest(digest),
            GenericSignature::ZkLogin(_) | GenericSignature::MlDsa65(_) => {
                Err(Error::UnsupportedScheme)
            }
        }
    }

    /// Verifies a transaction signature, given the transaction's BCS.
    pub fn verify_transaction(&self, tx_bcs: &[u8]) -> Result<(), Error> {
        self.verify_digest(&super::transaction_signing_digest(tx_bcs))
    }

    /// Verifies a personal message signature.
    pub fn verify_personal_message(&self, message: &[u8]) -> Result<(), Error> {
        self.verify_digest(&super::personal_message_signing_digest(message))
    }
}

impl fmt::Display for GenericSignature {
    /// The base64 of the serialized form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::base64::encode(&self.to_bytes()))
    }
}

impl FromStr for GenericSignature {
    type Err = Error;

    /// The base64 of the serialized form.
    fn from_str(s: &str) -> Result<Self, Error> {
        Self::from_bytes(&crate::base64::decode(s)?)
    }
}
