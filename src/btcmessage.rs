//! Bitcoin signed messages: the `signmessage` / `verifymessage` scheme, with
//! the BIP-137 signature headers.
//!
//! A message is signed by an ECDSA key over the double SHA-256 of
//! `varint(len(magic)) || magic || varint(len(message)) || message`, where the
//! magic is `"Bitcoin Signed Message:\n"` ([`BITCOIN_MAGIC`]); other networks
//! use their own ([`LITECOIN_MAGIC`], [`DOGECOIN_MAGIC`], or any other through
//! the `_with_magic` functions). The signature is 65 bytes, a header byte and
//! the 32-byte `r` and `s`, usually shown in base64. The header carries the
//! recovery id, so the verifier recovers the public key from the signature
//! instead of being given it, and the kind of address the signer advertises
//! ([`KeyKind`], BIP-137):
//!
//! | header    | kind                          |
//! |-----------|-------------------------------|
//! | `27..=30` | P2PKH, uncompressed key       |
//! | `31..=34` | P2PKH, compressed key         |
//! | `35..=38` | P2SH-P2WPKH (compressed key)  |
//! | `39..=42` | P2WPKH (compressed key)       |
//!
//! [`verify_message`] checks a signature against a P2PKH, P2WPKH or
//! P2SH-P2WPKH address: the HASH160 of the recovered key (serialized
//! compressed or not, as the header says) must be the address's key hash, or
//! for a P2SH address the HASH160 of the `0x0014 {keyhash}` redeem script.
//! Electrum and others sign segwit addresses with the plain P2PKH-compressed
//! headers, so any header kind is accepted as long as the recovered key pays
//! to the address; a segwit address needs a compressed key, though. Addresses
//! that are not controlled by a single key hash (P2TR, P2WSH, and P2SH other
//! than P2SH-P2WPKH, such as multisig) need the generic signed messages of
//! BIP-322 ([`bip322`]): here P2TR and P2WSH addresses are rejected with
//! [`Error::UnsupportedMessageAddress`], and a P2SH address that is not the
//! key's P2SH-P2WPKH simply does not verify.
//!
//! Everything works without allocating; the message is hashed as a stream, so
//! its length is not limited. With `alloc`, `MessageSignature::to_base64`
//! returns a `String` (so does `to_string()`, through `Display`).
//!
//! The [`bip322`] submodule signs and verifies BIP-322 simple and full
//! signatures for any address (signing and verifying need `alloc`), and its
//! [`verify`](bip322::verify) also takes the legacy signatures of this
//! module.
//!
//! ```
//! # use outscript::btcmessage::{sign_message, verify_message, KeyKind};
//! # use outscript::crypto::secp256k1::SecpPrivateKey;
//! let mut secret = [0u8; 32];
//! secret[31] = 1;
//! let key = SecpPrivateKey::from_bytes(&secret).unwrap();
//! let sig = sign_message(&key, b"vires is numeris", KeyKind::P2wpkh);
//! let mut b64 = [0u8; 88];
//! let n = sig.to_base64_slice(&mut b64).unwrap();
//! let b64 = core::str::from_utf8(&b64[..n]).unwrap();
//! let addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
//! assert!(verify_message(addr, b64, b"vires is numeris").unwrap());
//! assert!(!verify_message(addr, b64, b"something else").unwrap());
//! ```

use core::fmt;

use purecrypto::hash::{Digest, Sha256, sha256};

#[cfg(feature = "alloc")]
use crate::prelude::*;

use crate::address::decode_bitcoin_based_address;
use crate::base64;
use crate::btcvarint::BtcVarInt;
use crate::crypto::secp256k1::{SecpPrivateKey, SecpPublicKey, recover_public_key};
use crate::hash::hash160;
use crate::inline::InlineBytes;

pub use crate::error::Error;

pub mod bip322;

type Result<T> = core::result::Result<T, Error>;

/// The magic prefix of Bitcoin (and Bitcoin Cash) signed messages.
pub const BITCOIN_MAGIC: &str = "Bitcoin Signed Message:\n";
/// The magic prefix of Litecoin signed messages.
pub const LITECOIN_MAGIC: &str = "Litecoin Signed Message:\n";
/// The magic prefix of Dogecoin signed messages.
pub const DOGECOIN_MAGIC: &str = "Dogecoin Signed Message:\n";

/// The digest a Bitcoin signed message signs:
/// [`message_hash_with_magic`] with [`BITCOIN_MAGIC`].
pub fn message_hash(message: &[u8]) -> [u8; 32] {
    message_hash_with_magic(BITCOIN_MAGIC.as_bytes(), message)
}

/// The digest of a signed message under any magic prefix: the double SHA-256
/// of `varint(len(magic)) || magic || varint(len(message)) || message`.
pub fn message_hash_with_magic(magic: &[u8], message: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [magic, message] {
        let (len, n) = BtcVarInt(part.len() as u64).to_array();
        h.update(&len[..n]);
        h.update(part);
    }
    sha256(&h.finalize())
}

/// The kind of address a signature advertises in its header (BIP-137), which
/// also says whether the key is serialized compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyKind {
    /// P2PKH with an uncompressed key (headers 27..=30).
    P2pkhUncompressed,
    /// P2PKH with a compressed key (headers 31..=34). Electrum and Bitcoin
    /// Core sign with this kind whatever the address type.
    P2pkhCompressed,
    /// P2SH-P2WPKH (headers 35..=38).
    P2shP2wpkh,
    /// Native P2WPKH (headers 39..=42).
    P2wpkh,
}

impl KeyKind {
    /// Whether the key is serialized compressed: every kind but
    /// [`P2pkhUncompressed`](KeyKind::P2pkhUncompressed).
    pub fn is_compressed(self) -> bool {
        self != KeyKind::P2pkhUncompressed
    }

    /// The header byte for recovery id 0.
    fn base(self) -> u8 {
        match self {
            KeyKind::P2pkhUncompressed => 27,
            KeyKind::P2pkhCompressed => 31,
            KeyKind::P2shP2wpkh => 35,
            KeyKind::P2wpkh => 39,
        }
    }
}

/// A signature's header byte: the recovery id (0..=3) and the advertised
/// [`KeyKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignatureHeader {
    recid: u8,
    kind: KeyKind,
}

impl SignatureHeader {
    /// A header, or `None` if `recid` is above 3.
    pub fn new(recid: u8, kind: KeyKind) -> Option<Self> {
        (recid <= 3).then_some(SignatureHeader { recid, kind })
    }

    /// Parses a header byte (27..=42), or fails with
    /// [`Error::InvalidSignature`].
    pub fn from_byte(b: u8) -> Result<Self> {
        let kind = match b {
            27..=30 => KeyKind::P2pkhUncompressed,
            31..=34 => KeyKind::P2pkhCompressed,
            35..=38 => KeyKind::P2shP2wpkh,
            39..=42 => KeyKind::P2wpkh,
            _ => return Err(Error::InvalidSignature),
        };
        Ok(SignatureHeader {
            recid: (b - 27) & 3,
            kind,
        })
    }

    /// The header byte.
    pub fn to_byte(self) -> u8 {
        self.kind.base() + self.recid
    }

    /// The recovery id, 0..=3.
    pub fn recid(self) -> u8 {
        self.recid
    }

    /// The advertised kind of address.
    pub fn kind(self) -> KeyKind {
        self.kind
    }
}

/// A 65-byte compact message signature: a [`SignatureHeader`], `r` and `s`.
///
/// `Display` writes it in base64, as `signmessage` returns it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageSignature {
    header: SignatureHeader,
    r: [u8; 32],
    s: [u8; 32],
}

impl MessageSignature {
    /// The length of the raw signature.
    pub const LEN: usize = 65;
    /// The length of its base64 form.
    pub const BASE64_LEN: usize = base64::encoded_len(Self::LEN);

    /// Assembles a signature from its parts.
    pub fn new(header: SignatureHeader, r: [u8; 32], s: [u8; 32]) -> Self {
        MessageSignature { header, r, s }
    }

    /// Signs a digest (from [`message_hash`] or [`message_hash_with_magic`])
    /// with RFC 6979 and low S, advertising `kind`.
    pub fn sign_hash(key: &SecpPrivateKey, hash: &[u8; 32], kind: KeyKind) -> Self {
        let (r, s, recid) = key.sign_recoverable(hash);
        let header = SignatureHeader::new(recid, kind).expect("recovery id is at most 3");
        MessageSignature { header, r, s }
    }

    /// Parses the raw 65 bytes. A slice of another length fails with
    /// [`Error::InvalidLength`], a bad header byte with
    /// [`Error::InvalidSignature`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; 65] = bytes.try_into().map_err(|_| Error::InvalidLength)?;
        let header = SignatureHeader::from_byte(bytes[0])?;
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[1..33]);
        s.copy_from_slice(&bytes[33..]);
        Ok(MessageSignature { header, r, s })
    }

    /// Parses the base64 form. Text that is not canonical padded base64
    /// fails with [`Error::Base64`], text that does not decode to 65 bytes
    /// with [`Error::InvalidLength`].
    pub fn from_base64(text: &str) -> Result<Self> {
        // one spare byte: anything longer than a signature overflows it
        let mut buf = [0u8; Self::LEN + 1];
        let n = base64::decode_to_slice(text, &mut buf).map_err(|e| match e {
            base64::Error::BufferTooSmall => Error::InvalidLength,
            e => Error::from(e),
        })?;
        Self::from_bytes(&buf[..n])
    }

    /// The raw 65 bytes.
    pub fn to_bytes(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = self.header.to_byte();
        out[1..33].copy_from_slice(&self.r);
        out[33..].copy_from_slice(&self.s);
        out
    }

    /// Writes the base64 form (88 ASCII bytes) into `out`, returning its
    /// length, or [`Error::BufferTooSmall`].
    pub fn to_base64_slice(&self, out: &mut [u8]) -> Result<usize> {
        Ok(base64::encode_to_slice(&self.to_bytes(), out)?)
    }

    /// The base64 form.
    #[cfg(feature = "alloc")]
    pub fn to_base64(&self) -> String {
        base64::encode(&self.to_bytes())
    }

    /// The header.
    pub fn header(&self) -> SignatureHeader {
        self.header
    }

    /// The advertised kind of address.
    pub fn kind(&self) -> KeyKind {
        self.header.kind
    }

    /// `r`, big-endian.
    pub fn r(&self) -> &[u8; 32] {
        &self.r
    }

    /// `s`, big-endian.
    pub fn s(&self) -> &[u8; 32] {
        &self.s
    }

    /// Recovers the signing key from a digest. Fails with
    /// [`Error::Recovery`] if no key produces this signature (an `r` or `s`
    /// out of range, or an `r` that is no curve point's x coordinate).
    pub fn recover_hash(&self, hash: &[u8; 32]) -> Result<RecoveredKey> {
        let public_key = recover_public_key(&self.r, &self.s, self.header.recid, hash)
            .map_err(|_| Error::Recovery)?;
        Ok(RecoveredKey {
            public_key,
            kind: self.header.kind,
        })
    }

    /// Recovers the signing key of a Bitcoin signed message.
    pub fn recover(&self, message: &[u8]) -> Result<RecoveredKey> {
        self.recover_hash(&message_hash(message))
    }

    /// Recovers the signing key of a message signed under `magic`.
    pub fn recover_with_magic(&self, magic: &[u8], message: &[u8]) -> Result<RecoveredKey> {
        self.recover_hash(&message_hash_with_magic(magic, message))
    }
}

impl fmt::Display for MessageSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; Self::BASE64_LEN];
        let n = self.to_base64_slice(&mut buf).map_err(|_| fmt::Error)?;
        f.write_str(core::str::from_utf8(&buf[..n]).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for MessageSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageSignature({self})")
    }
}

/// A public key recovered from a [`MessageSignature`], with the kind of
/// address its header advertises.
#[derive(Clone)]
pub struct RecoveredKey {
    /// The recovered key.
    pub public_key: SecpPublicKey,
    /// The advertised kind; it says whether the key is serialized
    /// compressed.
    pub kind: KeyKind,
}

impl RecoveredKey {
    /// Whether the header says the key is serialized compressed.
    pub fn is_compressed(&self) -> bool {
        self.kind.is_compressed()
    }

    /// The SEC1 serialization the header calls for: 33 bytes compressed, 65
    /// uncompressed.
    pub fn sec1(&self) -> InlineBytes<65> {
        let bytes = if self.is_compressed() {
            InlineBytes::from_slice(&self.public_key.serialize_compressed())
        } else {
            InlineBytes::from_slice(&self.public_key.serialize_uncompressed())
        };
        bytes.expect("a SEC1 key fits 65 bytes")
    }

    /// HASH160 of [`sec1`](Self::sec1), the key hash of P2PKH and P2WPKH
    /// addresses.
    pub fn pubkey_hash(&self) -> [u8; 20] {
        hash160(&self.sec1())
    }

    /// Whether the key pays to the output script `script_pubkey`: a P2PKH,
    /// P2WPKH or P2SH-P2WPKH script whose hash matches, whatever kind the
    /// header advertises (segwit scripts need a compressed key).
    ///
    /// Fails with [`Error::UnsupportedMessageAddress`] for other scripts
    /// (P2TR, P2WSH, bare scripts), which need BIP-322 ([`bip322`]); a P2SH
    /// script that is not the key's P2SH-P2WPKH returns `false`.
    pub fn pays_to(&self, script_pubkey: &[u8]) -> Result<bool> {
        let pkh = self.pubkey_hash();
        match script_pubkey {
            [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => Ok(*hash == pkh),
            [0x00, 0x14, hash @ ..] if hash.len() == 20 => Ok(self.is_compressed() && *hash == pkh),
            [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => {
                if !self.is_compressed() {
                    return Ok(false);
                }
                let mut redeem = [0u8; 22];
                redeem[..2].copy_from_slice(&[0x00, 0x14]);
                redeem[2..].copy_from_slice(&pkh);
                Ok(*hash == hash160(&redeem))
            }
            _ => Err(Error::UnsupportedMessageAddress),
        }
    }
}

impl fmt::Debug for RecoveredKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveredKey { public_key: ")?;
        for b in self.sec1().iter() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ", kind: {:?} }}", self.kind)
    }
}

/// Signs a Bitcoin message, advertising `kind`.
pub fn sign_message(key: &SecpPrivateKey, message: &[u8], kind: KeyKind) -> MessageSignature {
    sign_message_with_magic(key, BITCOIN_MAGIC.as_bytes(), message, kind)
}

/// Signs a message under `magic` (e.g. [`LITECOIN_MAGIC`]), advertising
/// `kind`.
pub fn sign_message_with_magic(
    key: &SecpPrivateKey,
    magic: &[u8],
    message: &[u8],
    kind: KeyKind,
) -> MessageSignature {
    MessageSignature::sign_hash(key, &message_hash_with_magic(magic, message), kind)
}

/// Verifies a base64 Bitcoin signed message against an address of any
/// Bitcoin-family network (decoded with the network `"auto"`), as
/// `verifymessage` does.
///
/// Returns `Ok(true)` if the key recovered from the signature pays to the
/// address, and `Ok(false)` if another key signed or the message differs.
/// Fails with the address decoding error for a malformed address,
/// [`Error::UnsupportedMessageAddress`] for an address only BIP-322 can
/// verify (P2TR, P2WSH), [`Error::Base64`], [`Error::InvalidLength`] or
/// [`Error::InvalidSignature`] for a malformed signature, and
/// [`Error::Recovery`] if no key can be recovered from it.
pub fn verify_message(address: &str, signature: &str, message: &[u8]) -> Result<bool> {
    let script = decode_bitcoin_based_address("auto", address)?.script;
    let signature = MessageSignature::from_base64(signature)?;
    verify_script(&script, &signature, BITCOIN_MAGIC.as_bytes(), message)
}

/// Verifies a signed message against an address of `network` (as named by
/// [`decode_bitcoin_based_address`], or `"auto"`), under `magic`. Results
/// and errors are those of [`verify_message`].
pub fn verify_message_with(
    network: &str,
    magic: &[u8],
    address: &str,
    signature: &MessageSignature,
    message: &[u8],
) -> Result<bool> {
    let script = decode_bitcoin_based_address(network, address)?.script;
    verify_script(&script, signature, magic, message)
}

/// Verifies a signed message against an output script: see
/// [`RecoveredKey::pays_to`].
pub fn verify_script(
    script_pubkey: &[u8],
    signature: &MessageSignature,
    magic: &[u8],
    message: &[u8],
) -> Result<bool> {
    // reject unsupported scripts before recovering anything
    if !matches!(
        script_pubkey,
        [0x76, 0xa9, 0x14, .., 0x88, 0xac] | [0x00, 0x14, ..] | [0xa9, 0x14, .., 0x87]
    ) {
        return Err(Error::UnsupportedMessageAddress);
    }
    signature
        .recover_with_magic(magic, message)?
        .pays_to(script_pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;

    const D1: [u8; 32] = {
        let mut d = [0u8; 32];
        d[31] = 1;
        d
    };

    fn hex32(s: &str) -> [u8; 32] {
        let mut a = [0u8; 32];
        hex::decode_to_slice(s, &mut a).unwrap();
        a
    }

    fn b64(sig: &MessageSignature) -> ([u8; 88], usize) {
        let mut buf = [0u8; 88];
        let n = sig.to_base64_slice(&mut buf).unwrap();
        (buf, n)
    }

    fn assert_b64(sig: &MessageSignature, want: &str) {
        let (buf, n) = b64(sig);
        assert_eq!(core::str::from_utf8(&buf[..n]).unwrap(), want);
    }

    /// bitcoinjs-message fixtures: magicHash.
    #[test]
    fn digest_vectors() {
        for (magic, msg, want) in [
            (
                BITCOIN_MAGIC,
                "",
                "80e795d4a4caadd7047af389d9f7f220562feb6196032e2131e10563352c4bcc",
            ),
            (
                BITCOIN_MAGIC,
                "Vires is Numeris",
                "f8a5affbef4a3241b19067aa694562f64f513310817297089a8929a930f4f933",
            ),
            (
                BITCOIN_MAGIC,
                "Virès is Numéris",
                "af3d51b82a6694d76af5b49401d6f824d66cfce6f96213e606e7da95fe675f25",
            ),
            (
                DOGECOIN_MAGIC,
                "Vires is Numeris",
                "c0963d20d0accd0ea0df6c1020bf85a7e629a40e7b5363f2c3e9dcafd5638f12",
            ),
            (
                DOGECOIN_MAGIC,
                "Virès is Numéris",
                "188eaf871fc659e3dd7503863fcfe051db149eb4dd8fd77ef020f099b7122b75",
            ),
        ] {
            assert_eq!(
                message_hash_with_magic(magic.as_bytes(), msg.as_bytes()),
                hex32(want),
                "{msg}"
            );
        }
        assert_eq!(message_hash(b"abc"), {
            let mut buf = [0u8; 64];
            buf[0] = 24;
            buf[1..25].copy_from_slice(BITCOIN_MAGIC.as_bytes());
            buf[25] = 3;
            buf[26..29].copy_from_slice(b"abc");
            crate::hash::dsha256(&buf[..29])
        });
    }

    /// Bitcoin Core message_hash: a message past 252 bytes takes a 3-byte
    /// varint, and the digest differs from the plain dsha256.
    #[test]
    fn digest_long_message() {
        let msg = [b'x'; 300];
        let mut buf = [0u8; 25 + 3 + 300];
        buf[0] = 24;
        buf[1..25].copy_from_slice(BITCOIN_MAGIC.as_bytes());
        buf[25..28].copy_from_slice(&[0xfd, 0x2c, 0x01]);
        buf[28..].copy_from_slice(&msg);
        assert_eq!(message_hash(&msg), crate::hash::dsha256(&buf));
        assert_ne!(message_hash(&msg), crate::hash::dsha256(&msg));
    }

    /// Bitcoin Core util_tests.cpp message_sign and message_verify.
    #[test]
    fn bitcoin_core_vectors() {
        let key = SecpPrivateKey::from_bytes(&hex32(
            "d97f5108f11cda6eeebaaa420fef0726b1f898060b98489fa3098463c0032866",
        ))
        .unwrap();
        let sig = sign_message(&key, b"Trust no one", KeyKind::P2pkhCompressed);
        let want = "IPojfrX2dfPnH26UegfbGQQLrdK844DlHq5157/P6h57WyuS/Qsl+h/WSVGDF4MUi4rWSswW38oimDYfNNUBUOk=";
        assert_b64(&sig, want);

        let addr = "15CRxFdyRpGZLW9w8HnHvVduizdL5jKNbs";
        assert_eq!(verify_message(addr, want, b"Trust no one"), Ok(true));
        assert_eq!(
            verify_message(addr, want, b"I never signed this"),
            Ok(false)
        );
        assert_eq!(
            verify_message(
                "11canuhp9X2NocwCq7xNrQYTmUgZAnLK3",
                "IIcaIENoYW5jZWxsb3Igb24gYnJpbmsgb2Ygc2Vjb25kIGJhaWxvdXQgZm9yIGJhbmtzIAaHRtbCeDZINyavx14=",
                b"Trust me"
            ),
            Ok(true)
        );
        assert_eq!(
            verify_message("invalid address", "irrelevant", b"message too"),
            Err(Error::InvalidAddress)
        );
        assert!(matches!(
            verify_message(
                "1KqbBpLy5FARmTPD4VZnDDpYjkUvkr82Pm",
                "invalid signature, not in base64 encoding",
                b"message should be irrelevant"
            ),
            Err(Error::Base64(_))
        ));
        // Core cannot recover a key from this; its header (0) is not even valid
        assert_eq!(
            verify_message(
                "1KqbBpLy5FARmTPD4VZnDDpYjkUvkr82Pm",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                b"message should be irrelevant"
            ),
            Err(Error::InvalidSignature)
        );
        // a valid header with r = s = 0 recovers nothing
        let mut zero = [0u8; 65];
        zero[0] = 31;
        let sig = MessageSignature::from_bytes(&zero).unwrap();
        assert_eq!(
            verify_message(
                "1KqbBpLy5FARmTPD4VZnDDpYjkUvkr82Pm",
                core::str::from_utf8(&b64(&sig).0).unwrap(),
                b"m"
            ),
            Err(Error::Recovery)
        );
    }

    /// bitcoinjs-message fixtures: sign (d = 1, every kind, and Dogecoin).
    #[test]
    fn bitcoinjs_sign() {
        let key = SecpPrivateKey::from_bytes(&D1).unwrap();
        let msg = b"vires is numeris";
        for (kind, want) in [
            (
                KeyKind::P2pkhUncompressed,
                "HF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=",
            ),
            (
                KeyKind::P2pkhCompressed,
                "IF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=",
            ),
            (
                KeyKind::P2shP2wpkh,
                "JF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=",
            ),
            (
                KeyKind::P2wpkh,
                "KF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=",
            ),
        ] {
            let sig = sign_message(&key, msg, kind);
            assert_b64(&sig, want);
            assert_eq!(MessageSignature::from_base64(want), Ok(sig));
            assert_eq!(sig.kind(), kind);
        }
        let sig = sign_message_with_magic(
            &key,
            DOGECOIN_MAGIC.as_bytes(),
            msg,
            KeyKind::P2pkhUncompressed,
        );
        assert_b64(
            &sig,
            "G6k+dZwJ8oOei3PCSpdj603fDvhlhQ+sqaFNIDvo/bI+Xh6zyIKGzZpyud6YhZ1a5mcrwMVtTWL+VXq/hC5Zj7s=",
        );
    }

    /// bitcoinjs-message fixtures: verify, valid and invalid.
    #[test]
    fn bitcoinjs_verify() {
        let msg = b"vires is numeris";
        let uncompressed = "G8JawPtQOrybrSP1WHQnQPr67B9S3qrxBrl1mlzoTJOSHEpmnF7D3+t+LX0Xei9J20B5AIdPbeL3AaTBZ4N3bY0=";
        let compressed = "H8JawPtQOrybrSP1WHQnQPr67B9S3qrxBrl1mlzoTJOSHEpmnF7D3+t+LX0Xei9J20B5AIdPbeL3AaTBZ4N3bY0=";
        let p2sh_p2wpkh = "JF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=";
        let p2wpkh = "KF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=";
        let plain_d1 = "IF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=";
        let uncompressed_d1 = "HF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=";
        let a_unc = "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM";
        let a_comp = "1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs";
        let a_p2sh = "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN";
        let a_wpkh = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

        assert_eq!(verify_message(a_unc, uncompressed, msg), Ok(true));
        assert_eq!(verify_message(a_comp, compressed, msg), Ok(true));
        assert_eq!(verify_message(a_p2sh, p2sh_p2wpkh, msg), Ok(true));
        assert_eq!(verify_message(a_wpkh, p2wpkh, msg), Ok(true));
        // Electrum style: a plain compressed header for segwit addresses
        assert_eq!(verify_message(a_p2sh, plain_d1, msg), Ok(true));
        assert_eq!(verify_message(a_wpkh, plain_d1, msg), Ok(true));
        // the segwit headers also verify against the key's P2PKH address
        let a_d1 = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
        assert_eq!(verify_message(a_d1, p2wpkh, msg), Ok(true));
        assert_eq!(verify_message(a_d1, p2sh_p2wpkh, msg), Ok(true));
        // an uncompressed header never verifies a segwit address
        assert_eq!(verify_message(a_wpkh, uncompressed_d1, msg), Ok(false));
        assert_eq!(verify_message(a_p2sh, uncompressed_d1, msg), Ok(false));

        let doge = MessageSignature::from_base64(
            "H6k+dZwJ8oOei3PCSpdj603fDvhlhQ+sqaFNIDvo/bI+Xh6zyIKGzZpyud6YhZ1a5mcrwMVtTWL+VXq/hC5Zj7s=",
        )
        .unwrap();
        for net in ["dogecoin", "auto"] {
            assert_eq!(
                verify_message_with(
                    net,
                    DOGECOIN_MAGIC.as_bytes(),
                    "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE",
                    &doge,
                    msg
                ),
                Ok(true)
            );
        }
        assert_eq!(
            verify_message_with(
                "dogecoin",
                BITCOIN_MAGIC.as_bytes(),
                "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE",
                &doge,
                msg
            ),
            Ok(false)
        );

        // invalid: wrong message, wrong address, no cross verification
        assert_eq!(verify_message(a_unc, uncompressed, b"foobar"), Ok(false));
        assert_eq!(
            verify_message("1111111111111111111114oLvT2", compressed, msg),
            Ok(false)
        );
        assert_eq!(verify_message(a_unc, compressed, msg), Ok(false));
        assert_eq!(verify_message(a_comp, uncompressed, msg), Ok(false));
    }

    /// bitcoinjs-message fixtures: invalid signatures.
    #[test]
    fn bitcoinjs_invalid_signatures() {
        let body = "987ceade6a304fc5823ab38f99fc3c5f772a2d3e89ea05931e2726105fc53b9e601fc3231f35962c714fcbce5c95b427496edc7ae8b3d12e93791d7629795b62";
        let mut raw = [0u8; 68];
        hex::decode_to_slice(body, &mut raw[1..65]).unwrap();
        raw[0] = 0x2b;
        assert_eq!(
            MessageSignature::from_bytes(&raw[..65]),
            Err(Error::InvalidSignature)
        );
        raw[0] = 0x1c;
        assert!(MessageSignature::from_bytes(&raw[..65]).is_ok());
        assert_eq!(
            MessageSignature::from_bytes(&raw),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            MessageSignature::from_bytes(&raw[..62]),
            Err(Error::InvalidLength)
        );
    }

    /// bitcoinjs-message fixtures: randomSig, signatures made with extra
    /// nonce entropy by the key of an uncompressed WIF.
    #[test]
    fn bitcoinjs_random_sigs() {
        let mut wif = [0u8; 40];
        let n = crate::base58::decode_to_slice(
            "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss",
            &mut wif,
        )
        .unwrap();
        assert_eq!(n, 37);
        let key = SecpPrivateKey::from_bytes(wif[1..33].try_into().unwrap()).unwrap();
        let pkh = hash160(&key.public_key().serialize_uncompressed());
        let mut addr = [0u8; 40];
        let n = crate::encode_base58_addr_to_slice(0, &pkh, &mut addr).unwrap();
        let addr = core::str::from_utf8(&addr[..n]).unwrap();
        for sig in [
            "HMzQ6VfHpu+frKdemK6xcxpJaCLp0xNlpAzsAGPWZhMKE3i1nDLveuFOjPZ4vk20Y7wP4rJ6rJWvCNJ0EZRoGZ0=",
            "G9b9KZWgwjh3Ye5z3p+JMNrgZFaMl6QZVwYHuOQcKUSEXYh8a8lrV2/AFlc31+O181Xrj2iZ62YFFgZDl1GsDh0=",
        ] {
            assert_eq!(verify_message(addr, sig, b"vires is numeris"), Ok(true));
        }
    }

    /// bitcoinjs-message fixtures: signature headers.
    #[test]
    fn bitcoinjs_headers() {
        for (hex_sig, recid, compressed) in [
            (
                "1f33a69cd2065432a30f3d1ce4eb0d59b8ab58c74f27c41a7fdb5696ad4e6108c96f807982866f785d3f6418d24163ddae117b7db4d5fdf0071de069fa54342262",
                0,
                true,
            ),
            (
                "1b54c4a33c6423d689378f160a7ff8b61330444abb58fb470f96ea16d99d4a2fed07082304410efa6b2943111b6a4e0aaa7b7db55a07e9861d1fb3cb1f421044a5",
                0,
                false,
            ),
            (
                "1cc0dafec8251f1d5010289d210232220b03202cba34ec11fec58b3e93a85b91d375afdc06b7d6322a590955bf264e7aaa155847f614d80078a90292fe205064d3",
                1,
                false,
            ),
            (
                "20cde1302d83f8dd835d89aef803c74a119f561fbaef3eb9129e45f30de86abbf906ce643f5049ee1f27890467b77a6a8e11ec4661cc38cd8badf90115fbd03cef",
                1,
                true,
            ),
        ] {
            let mut raw = [0u8; 65];
            hex::decode_to_slice(hex_sig, &mut raw).unwrap();
            let sig = MessageSignature::from_bytes(&raw).unwrap();
            assert_eq!(sig.header().recid(), recid);
            assert_eq!(sig.kind().is_compressed(), compressed);
            assert_eq!(sig.to_bytes(), raw);
        }
        for b in 0..=255u8 {
            let h = SignatureHeader::from_byte(b);
            if (27..=42).contains(&b) {
                assert_eq!(h.unwrap().to_byte(), b);
            } else {
                assert_eq!(h, Err(Error::InvalidSignature));
            }
        }
        assert_eq!(SignatureHeader::new(4, KeyKind::P2wpkh), None);
    }

    #[test]
    fn round_trip_every_kind() {
        let key = SecpPrivateKey::from_bytes(&hex32(
            "d97f5108f11cda6eeebaaa420fef0726b1f898060b98489fa3098463c0032866",
        ))
        .unwrap();
        let pk = key.public_key();
        let comp = hash160(&pk.serialize_compressed());
        let unc = hash160(&pk.serialize_uncompressed());
        let mut redeem = [0u8; 22];
        redeem[1] = 0x14;
        redeem[2..].copy_from_slice(&comp);
        let sh = hash160(&redeem);

        let mut p2pkh_c = [
            0x76, 0xa9, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
            0xac,
        ];
        p2pkh_c[3..23].copy_from_slice(&comp);
        let mut p2pkh_u = p2pkh_c;
        p2pkh_u[3..23].copy_from_slice(&unc);
        let mut p2wpkh = [0u8; 22];
        p2wpkh[1] = 0x14;
        p2wpkh[2..].copy_from_slice(&comp);
        let mut p2sh = [0u8; 23];
        p2sh[..2].copy_from_slice(&[0xa9, 0x14]);
        p2sh[2..22].copy_from_slice(&sh);
        p2sh[22] = 0x87;

        let msg = b"round trip";
        for (kind, script) in [
            (KeyKind::P2pkhUncompressed, &p2pkh_u[..]),
            (KeyKind::P2pkhCompressed, &p2pkh_c[..]),
            (KeyKind::P2shP2wpkh, &p2sh[..]),
            (KeyKind::P2wpkh, &p2wpkh[..]),
        ] {
            let sig = sign_message(&key, msg, kind);
            let rec = sig.recover(msg).unwrap();
            assert_eq!(rec.kind, kind);
            assert_eq!(
                rec.public_key.serialize_compressed(),
                pk.serialize_compressed()
            );
            assert_eq!(
                verify_script(script, &sig, BITCOIN_MAGIC.as_bytes(), msg),
                Ok(true)
            );
            assert_eq!(
                verify_script(script, &sig, BITCOIN_MAGIC.as_bytes(), b"tampered"),
                Ok(false)
            );
            assert_eq!(
                verify_script(script, &sig, LITECOIN_MAGIC.as_bytes(), msg),
                Ok(false)
            );
            // raw and base64 round trips
            assert_eq!(MessageSignature::from_bytes(&sig.to_bytes()), Ok(sig));
            let (buf, n) = b64(&sig);
            assert_eq!(n, MessageSignature::BASE64_LEN);
            assert_eq!(
                MessageSignature::from_base64(core::str::from_utf8(&buf[..n]).unwrap()),
                Ok(sig)
            );
            // a flipped s recovers some other key
            let mut raw = sig.to_bytes();
            raw[64] ^= 1;
            let bad = MessageSignature::from_bytes(&raw).unwrap();
            assert_eq!(
                verify_script(script, &bad, BITCOIN_MAGIC.as_bytes(), msg),
                Ok(false)
            );
        }
        // compressed signatures verify every single-key script but the
        // uncompressed P2PKH; the uncompressed one only that
        let c = sign_message(&key, msg, KeyKind::P2pkhCompressed);
        let u = sign_message(&key, msg, KeyKind::P2pkhUncompressed);
        let m = BITCOIN_MAGIC.as_bytes();
        for s in [&p2pkh_c[..], &p2sh, &p2wpkh] {
            assert_eq!(verify_script(s, &c, m, msg), Ok(true));
            assert_eq!(verify_script(s, &u, m, msg), Ok(false));
        }
        assert_eq!(verify_script(&p2pkh_u, &c, m, msg), Ok(false));
        assert_eq!(verify_script(&p2pkh_u, &u, m, msg), Ok(true));

        // a Litecoin round trip, with its own magic and network
        let l = sign_message_with_magic(&key, LITECOIN_MAGIC.as_bytes(), msg, KeyKind::P2wpkh);
        let mut addr = [0u8; 90];
        let n = crate::encode_address_to_slice("p2wpkh", &p2wpkh, "litecoin", &mut addr).unwrap();
        let addr = core::str::from_utf8(&addr[..n]).unwrap();
        assert!(addr.starts_with("ltc1"));
        assert_eq!(
            verify_message_with("litecoin", LITECOIN_MAGIC.as_bytes(), addr, &l, msg),
            Ok(true)
        );
        assert_eq!(
            verify_message_with("bitcoin", LITECOIN_MAGIC.as_bytes(), addr, &l, msg),
            Err(Error::NetworkMismatch)
        );
    }

    #[test]
    fn unsupported_addresses_and_malformed_signatures() {
        let sig = "IF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=";
        let msg = b"vires is numeris";
        for addr in [
            // P2TR and P2WSH (BIP-173/BIP-350 test vectors)
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        ] {
            assert_eq!(
                verify_message(addr, sig, msg),
                Err(Error::UnsupportedMessageAddress),
                "{addr}"
            );
        }
        // Bitcoin Core's message_verify P2SH address, a valid signature of
        // another key: not its P2SH-P2WPKH, so it does not verify
        assert_eq!(
            verify_message("3B5fQsEXEaV8v6U3ejYc8XaKXAkyQj2MjV", sig, msg),
            Ok(false)
        );
        let a = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
        // bad header bytes, on an otherwise valid signature
        let base = "KF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=";
        assert_eq!(verify_message(a, base, msg), Ok(true));
        let mut raw = MessageSignature::from_base64(base).unwrap().to_bytes();
        raw[0] = 43;
        let mut buf = [0u8; 88];
        base64::encode_to_slice(&raw, &mut buf).unwrap();
        assert_eq!(
            verify_message(a, core::str::from_utf8(&buf).unwrap(), msg),
            Err(Error::InvalidSignature)
        );
        raw[0] = 26;
        base64::encode_to_slice(&raw, &mut buf).unwrap();
        assert_eq!(
            verify_message(a, core::str::from_utf8(&buf).unwrap(), msg),
            Err(Error::InvalidSignature)
        );
        // bad base64: a bad character, missing padding, whitespace
        for text in [
            "IF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl!=",
            "IF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8",
            " IF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=",
            "not base64 at all, and much longer than any signature would be in base64 encoding, really",
        ] {
            assert!(
                matches!(verify_message(a, text, msg), Err(Error::Base64(_))),
                "{text}"
            );
        }
        // well-formed base64 of the wrong length
        let long = [b'A'; 400];
        for text in [
            "",
            "AAAA",
            core::str::from_utf8(&long[..92]).unwrap(),
            core::str::from_utf8(&long).unwrap(),
        ] {
            assert_eq!(
                MessageSignature::from_base64(text),
                Err(Error::InvalidLength),
                "{text}"
            );
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn strings() {
        let key = SecpPrivateKey::from_bytes(&D1).unwrap();
        let sig = sign_message(&key, b"vires is numeris", KeyKind::P2pkhCompressed);
        let want = "IF8nHqFr3K2UKYahhX3soVeoW8W1ECNbr0wfck7lzyXjCS5Q16Ek45zyBuy1Fiy9sTPKVgsqqOuPvbycuVSSVl8=";
        assert_eq!(sig.to_base64(), want);
        assert_eq!(sig.to_string(), want);
        assert_eq!(format!("{sig:?}"), format!("MessageSignature({want})"));
        let rec = sig.recover(b"vires is numeris").unwrap();
        assert_eq!(
            format!("{rec:?}"),
            "RecoveredKey { public_key: 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798, kind: P2pkhCompressed }"
        );
    }
}
