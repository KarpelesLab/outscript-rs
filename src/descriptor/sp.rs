//! BIP-392 `sp()` silent payment descriptors: the `spscan`/`spspend` key
//! encodings and the keys and addresses an `sp()` descriptor gives.

use core::fmt;

use purecrypto::zeroize::Zeroizing;

use super::{Descriptor, DescriptorError, Error, Key, KeyKind, Node};
use crate::crypto::secp256k1::{SecpPrivateKey, SecpPublicKey};
use crate::prelude::*;
use crate::silentpayments::{HRP_MAINNET, HRP_TESTNET, SilentPaymentAddress, SilentPaymentKeys};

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
    let mut chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(v);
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
        chk = polymod_step(chk, c >> 5);
    }
    chk = polymod_step(chk, 0);
    for &c in hrp {
        chk = polymod_step(chk, c & 31);
    }
    chk
}

/// The human-readable parts: `spscan`/`tspscan` carry the scan secret and
/// the spend public key, `spspend`/`tspspend` both secrets.
const HRPS: [(&str, bool, bool); 4] = [
    // (hrp, spend secret included, testnet)
    ("spscan", false, false),
    ("tspscan", false, true),
    ("spspend", true, false),
    ("tspspend", true, true),
];

/// Encodes a BIP-392 key: `hrp`, `1`, the version `q` (0), the payload in
/// 5-bit groups and the bech32m checksum.
fn encode(hrp: &str, payload: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(hrp.len() + 2 + 106 + 6));
    out.push_str(hrp);
    out.push('1');
    let mut chk = hrp_polymod(hrp.as_bytes());
    let mut emit = |v: u8, out: &mut String| {
        chk = polymod_step(chk, v);
        out.push(char::from(CHARSET[usize::from(v)]));
    };
    emit(0, &mut out);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in payload {
        acc = ((acc << 8) | u32::from(b)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            emit(((acc >> bits) & 31) as u8, &mut out);
        }
    }
    if bits > 0 {
        emit(((acc << (5 - bits)) & 31) as u8, &mut out);
    }
    for _ in 0..6 {
        chk = polymod_step(chk, 0);
    }
    chk ^= BECH32M_CONST;
    for i in 0..6 {
        out.push(char::from(CHARSET[((chk >> (5 * (5 - i))) & 31) as usize]));
    }
    out
}

/// Decodes an `spscan`/`spspend` key (all lower or all upper case): the
/// scan secret, the spend public key, the spend secret if present, and
/// whether it is a testnet key. `None` if `s` does not look like one; an
/// error if it does but is malformed.
pub(super) fn decode_key(s: &str) -> Option<Result<KeyKind, Error>> {
    let lower = s.to_ascii_lowercase();
    let (sep, &(hrp, has_spend_secret, testnet)) = HRPS.iter().find_map(|h| {
        lower
            .strip_prefix(h.0)?
            .strip_prefix('1')
            .map(|_| (h.0.len(), h))
    })?;
    Some(
        decode_payload(s, &lower[sep + 1..], hrp, has_spend_secret).map(
            |(scan, spend, spend_secret)| KeyKind::Sp {
                scan,
                spend,
                spend_secret,
                testnet,
            },
        ),
    )
}

#[allow(clippy::type_complexity)]
fn decode_payload(
    s: &str,
    data: &str,
    hrp: &str,
    has_spend_secret: bool,
) -> Result<(SecpPrivateKey, SecpPublicKey, Option<SecpPrivateKey>), Error> {
    let bad = Error::Descriptor(DescriptorError::SilentPayment);
    if s.bytes().any(|b| b.is_ascii_lowercase()) && s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(bad);
    }
    let values = data
        .bytes()
        .map(|c| CHARSET.iter().position(|&x| x == c).map(|v| v as u8))
        .collect::<Option<Vec<u8>>>()
        .ok_or(bad)?;
    if values.len() < 7 {
        return Err(bad);
    }
    let mut chk = hrp_polymod(hrp.as_bytes());
    for &v in &values {
        chk = polymod_step(chk, v);
    }
    if chk != BECH32M_CONST {
        return Err(Error::BadChecksum);
    }
    let data = &values[..values.len() - 6];
    // version 0 only
    if data[0] != 0 {
        return Err(bad);
    }
    let mut payload = Zeroizing::new(Vec::with_capacity(65));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &v in &data[1..] {
        acc = ((acc << 5) | u32::from(v)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            payload.push((acc >> bits) as u8);
        }
    }
    // at most 4 padding bits, all zero
    if bits >= 5 || (acc & ((1 << bits) - 1)) != 0 {
        return Err(bad);
    }
    let want = if has_spend_secret { 64 } else { 65 };
    if payload.len() != want {
        return Err(bad);
    }
    let secret = |b: &[u8]| -> Result<SecpPrivateKey, Error> {
        SecpPrivateKey::from_bytes(b.try_into().expect("32 bytes")).map_err(|_| Error::InvalidKey)
    };
    let scan = secret(&payload[..32])?;
    if has_spend_secret {
        let spend_secret = secret(&payload[32..])?;
        Ok((scan, spend_secret.public_key(), Some(spend_secret)))
    } else {
        let spend = SecpPublicKey::from_sec1(&payload[32..]).map_err(|_| Error::InvalidKey)?;
        Ok((scan, spend, None))
    }
}

/// Writes an `spscan` (or, with the spend secret, `spspend`) key.
pub(super) fn write_key(
    out: &mut String,
    scan: &SecpPrivateKey,
    spend: &SecpPublicKey,
    spend_secret: Option<&SecpPrivateKey>,
    testnet: bool,
) {
    let mut payload = Zeroizing::new([0u8; 65]);
    payload[..32].copy_from_slice(&scan.secret_bytes()[..]);
    let (hrp, len) = match spend_secret {
        Some(s) => {
            payload[32..64].copy_from_slice(&s.secret_bytes()[..]);
            (if testnet { "tspspend" } else { "spspend" }, 64)
        }
        None => {
            payload[32..].copy_from_slice(&spend.serialize_compressed());
            (if testnet { "tspscan" } else { "spscan" }, 65)
        }
    };
    out.push_str(&encode(hrp, &payload[..len]));
}

/// The keys of an `sp()` descriptor (BIP-392), from
/// [`Descriptor::silent_payment_keys`].
///
/// [`Debug`](fmt::Debug) leaves the secrets out.
#[non_exhaustive]
pub struct SilentPaymentDescriptorKeys {
    /// The scan secret `b_scan`.
    pub scan_secret: Zeroizing<[u8; 32]>,
    /// The spend public key `B_spend` (for a `musig()` spend key, the
    /// untweaked aggregate key).
    pub spend_key: [u8; 33],
    /// The spend secret `b_spend`, when the descriptor holds it (`spspend`,
    /// or a private spend key).
    pub spend_secret: Option<Zeroizing<[u8; 32]>>,
    /// Whether the keys are for a test network (`tspscan`/`tspspend`, or a
    /// testnet WIF or `tprv` scan key): the address then starts with `tsp1`.
    pub testnet: bool,
}

impl fmt::Debug for SilentPaymentDescriptorKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SilentPaymentDescriptorKeys")
            .field("spend_key", &crate::hexstr::encode(self.spend_key))
            .field("has_spend_secret", &self.spend_secret.is_some())
            .field("testnet", &self.testnet)
            .finish_non_exhaustive()
    }
}

impl SilentPaymentDescriptorKeys {
    /// The scan public key `B_scan`.
    pub fn scan_key(&self) -> [u8; 33] {
        SecpPrivateKey::from_bytes(&self.scan_secret)
            .expect("a valid scan secret")
            .public_key()
            .serialize_compressed()
    }

    /// The silent payment address (`sp1...`, or `tsp1...` on test networks),
    /// with label `m` if given (`Some(0)` is the change label).
    pub fn address(&self, label: Option<u32>) -> Result<String, Error> {
        let addr = match label {
            None => SilentPaymentAddress::new(&self.scan_key(), &self.spend_key)?,
            Some(m) => SilentPaymentAddress::labeled(&self.scan_secret, &self.spend_key, m)?,
        };
        addr.encode(if self.testnet {
            HRP_TESTNET
        } else {
            HRP_MAINNET
        })
    }

    /// The scan and spend secrets as [`SilentPaymentKeys`], for scanning
    /// and spending; `None` for a watch-only descriptor.
    pub fn keys(&self) -> Option<SilentPaymentKeys> {
        let spend = self.spend_secret.as_ref()?;
        SilentPaymentKeys::from_secrets(&self.scan_secret, spend).ok()
    }
}

impl Key {
    /// The private key for multipath `branch` and wildcard `index`, if the
    /// key holds it (a WIF key or an `xprv`).
    pub(super) fn private_key(
        &self,
        branch: usize,
        index: u32,
    ) -> Option<Result<SecpPrivateKey, Error>> {
        match &self.kind {
            KeyKind::Wif { key, .. } => Some(Ok(key.clone())),
            KeyKind::Xprv { key, deriv, .. } => Some((|| {
                Ok(key
                    .derive_path(deriv.steps(branch, index)?)?
                    .private_key()
                    .clone())
            })()),
            _ => None,
        }
    }

    fn is_testnet(&self) -> bool {
        match &self.kind {
            KeyKind::Wif { testnet, .. }
            | KeyKind::Xprv { testnet, .. }
            | KeyKind::Xpub { testnet, .. }
            | KeyKind::Sp { testnet, .. } => *testnet,
            _ => false,
        }
    }
}

fn secret_bytes(k: &SecpPrivateKey) -> Zeroizing<[u8; 32]> {
    k.secret_bytes()
}

/// The keys of `sp(scan)` or `sp(scan,spend)`.
pub(super) fn keys(scan: &Key, spend: Option<&Key>) -> Result<SilentPaymentDescriptorKeys, Error> {
    let bad = Error::Descriptor(DescriptorError::SilentPayment);
    match (&scan.kind, spend) {
        (
            KeyKind::Sp {
                scan,
                spend,
                spend_secret,
                testnet,
            },
            None,
        ) => Ok(SilentPaymentDescriptorKeys {
            scan_secret: secret_bytes(scan),
            spend_key: spend.serialize_compressed(),
            spend_secret: spend_secret.as_ref().map(secret_bytes),
            testnet: *testnet,
        }),
        (_, Some(spend)) => {
            let scan_secret = scan.private_key(0, 0).ok_or(bad)??;
            let spend_secret = spend.private_key(0, 0).transpose()?;
            let spend_key = match &spend_secret {
                Some(s) => s.public_key(),
                None => spend.public_key(0, 0)?,
            };
            Ok(SilentPaymentDescriptorKeys {
                scan_secret: secret_bytes(&scan_secret),
                spend_key: spend_key.serialize_compressed(),
                spend_secret: spend_secret.as_ref().map(secret_bytes),
                testnet: scan.is_testnet(),
            })
        }
        _ => Err(bad),
    }
}

/// Checks the keys of `sp(KEY)` / `sp(KEY,KEY)` (BIP-392) and builds the
/// node.
pub(super) fn node(scan: Key, spend: Option<Key>) -> Result<Node, Error> {
    let bad = || Error::Descriptor(DescriptorError::SilentPayment);
    match &spend {
        // sp(KEY): an spscan or spspend key
        None if !matches!(scan.kind, KeyKind::Sp { .. }) => return Err(bad()),
        // sp(KEY,KEY): a single private scan key, and a single spend key
        Some(spend) => {
            if !matches!(scan.kind, KeyKind::Wif { .. } | KeyKind::Xprv { .. })
                || matches!(spend.kind, KeyKind::Sp { .. })
            {
                return Err(bad());
            }
            let mut ranged = false;
            for k in [&scan, spend] {
                k.visit(&mut |k| {
                    ranged |= k
                        .deriv()
                        .is_some_and(|d| d.wildcard != super::Wildcard::None || d.multi.is_some())
                });
            }
            if ranged {
                return Err(bad());
            }
        }
        None => {}
    }
    // the keys derive now (a hardened step below an xpub fails here)
    keys(&scan, spend.as_ref())?;
    Ok(Node::Sp(scan, spend.map(Box::new)))
}

impl Descriptor {
    /// Whether this is a BIP-392 `sp()` silent payment descriptor.
    pub fn is_silent_payment(&self) -> bool {
        matches!(self.node, Node::Sp(..))
    }

    /// The scan and spend keys of an `sp()` descriptor (BIP-392). Fails with
    /// [`DescriptorError::SilentPayment`] for another descriptor.
    ///
    /// An `sp()` descriptor has no script of its own: its outputs are the
    /// taproot outputs BIP-352 derives from these keys and the inputs of the
    /// paying transaction (see `crate::silentpayments`).
    pub fn silent_payment_keys(&self) -> Result<SilentPaymentDescriptorKeys, Error> {
        match &self.node {
            Node::Sp(scan, spend) => keys(scan, spend.as_deref()),
            _ => Err(Error::Descriptor(DescriptorError::SilentPayment)),
        }
    }

    /// The silent payment address of an `sp()` descriptor, with label `m` if
    /// given (see [`SilentPaymentDescriptorKeys::address`]).
    pub fn silent_payment_address(&self, label: Option<u32>) -> Result<String, Error> {
        self.silent_payment_keys()?.address(label)
    }
}
