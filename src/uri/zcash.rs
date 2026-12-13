//! ZIP-321 payment request URIs (`zcash:`).

use alloc::collections::{BTreeMap, BTreeSet};
use core::fmt::{self, Write};

use super::{
    DecimalSyntax, base64url_decode, base64url_encode, parse_decimal, percent_decode,
    percent_encode, set_once, strip_scheme, write_decimal,
};
use crate::Error;
use crate::prelude::*;
use crate::zcash::{decode_tex_address, decode_zcash_address};

/// The largest amount ZIP-321 accepts: 21,000,000 ZEC, in zatoshis.
const MAX_AMOUNT: u64 = 21_000_000 * 100_000_000;

/// The longest memo: 512 bytes.
const MAX_MEMO_LEN: usize = 512;

/// The kind of a Zcash address, as its prefix tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ZcashAddressKind {
    /// A transparent address (`t1`, `t3`, `tm`, `t2`): no memo.
    Transparent,
    /// A ZIP-320 TEX address (`tex1`, `textest1`): transparent, no memo.
    Tex,
    /// A Sapling address (`zs1`, `ztestsapling1`, `zregtestsapling1`).
    Sapling,
    /// A unified address (`u1`, `utest1`, `uregtest1`).
    Unified,
    /// Another kind (a format newer than this crate). It is accepted by
    /// [`ZcashUri::parse_unchecked`] only, with no limit on its parameters.
    Unknown,
}

impl ZcashAddressKind {
    /// The kind of `address`, by its prefix. Sprout addresses (`zc`, `zt`),
    /// which ZIP-321 forbids, fail with [`Error::UnsupportedAddressVersion`].
    pub fn of(address: &str) -> Result<Self, Error> {
        let lower = |n: usize| address.get(..n).map(str::to_ascii_lowercase);
        let starts = |p: &str| lower(p.len()).as_deref() == Some(p);
        Ok(if starts("tex1") || starts("textest1") {
            ZcashAddressKind::Tex
        } else if starts("zs1") || starts("ztestsapling1") || starts("zregtestsapling1") {
            ZcashAddressKind::Sapling
        } else if starts("u1") || starts("utest1") || starts("uregtest1") {
            ZcashAddressKind::Unified
        } else if ["t1", "t3", "tm", "t2"]
            .iter()
            .any(|p| address.starts_with(p))
        {
            ZcashAddressKind::Transparent
        } else if address.starts_with("zc") || address.starts_with("zt") {
            return Err(Error::UnsupportedAddressVersion(b'z'));
        } else {
            ZcashAddressKind::Unknown
        })
    }

    /// Whether a payment to such an address may carry a memo.
    pub fn allows_memo(self) -> bool {
        !matches!(self, ZcashAddressKind::Transparent | ZcashAddressKind::Tex)
    }
}

/// One payment of a [`ZcashUri`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ZcashPayment {
    /// The `paramindex` of its parameters (`address.1` is 1), from 1 to
    /// 9999; `None` for the parameters without one (and the address of the
    /// path).
    pub index: Option<u16>,
    /// The recipient.
    pub address: String,
    /// The `amount`, in zatoshis (10^-8 ZEC), at most 21,000,000 ZEC.
    pub amount: Option<u64>,
    /// The `req-asset` of a ZSA payment, base64url-decoded: a version byte
    /// and its data (see [`asset_v0`](Self::asset_v0)). It excludes
    /// [`amount`](Self::amount).
    pub asset: Option<Vec<u8>>,
    /// The `memo`, base64url-decoded: at most 512 bytes, for a shielded
    /// recipient only (the wallet pads it with zeros).
    pub memo: Option<Vec<u8>>,
    /// The `label` of the recipient.
    pub label: Option<String>,
    /// The `message` about the payment.
    pub message: Option<String>,
    /// The other parameters of this index (without the index), values
    /// percent-decoded. A parameter without `=` has an empty value.
    pub params: Vec<(String, String)>,
}

impl ZcashPayment {
    /// A payment to `address` with no other parameter, without an index.
    pub fn new(address: impl Into<String>) -> Self {
        ZcashPayment {
            index: None,
            address: address.into(),
            amount: None,
            asset: None,
            memo: None,
            label: None,
            message: None,
            params: Vec::new(),
        }
    }

    // Both the parser and callers constructing payments directly must
    // obey the same rules before the address is decoded.
    fn check_fields(&self) -> Result<ZcashAddressKind, Error> {
        if self.amount.is_some_and(|v| v > MAX_AMOUNT)
            || self.memo.as_ref().is_some_and(|m| m.len() > MAX_MEMO_LEN)
        {
            return Err(Error::TooLarge);
        }
        let kind = ZcashAddressKind::of(&self.address)?;
        if self.memo.is_some() && !kind.allows_memo() {
            return Err(Error::InvalidData);
        }
        if self.asset.is_some() {
            if self.amount.is_some() {
                return Err(Error::InvalidData);
            }
            if !matches!(kind, ZcashAddressKind::Unified | ZcashAddressKind::Unknown) {
                return Err(Error::InvalidAddress);
            }
        }
        let mut names = BTreeSet::new();
        for (name, _) in &self.params {
            let n = name.as_str();
            if matches!(
                n,
                "address" | "amount" | "req-asset" | "memo" | "label" | "message"
            ) || !names.insert(n)
            {
                return Err(Error::DuplicateKey);
            }
            if !is_param_name(n.strip_prefix("req-").unwrap_or(n)) {
                return Err(Error::InvalidData);
            }
            if n.starts_with("req-") {
                return Err(Error::UnsupportedField);
            }
        }
        Ok(kind)
    }

    /// The parts of a version 0 `req-asset`: the amount in the asset's
    /// minimal units and the encoded asset id (ZIP-227 `EncodeAssetId`).
    /// `None` without an asset or for another version.
    pub fn asset_v0(&self) -> Option<(u64, &[u8])> {
        match self.asset.as_deref()? {
            [0, rest @ ..] if rest.len() >= 8 => {
                let (amount, id) = rest.split_at(8);
                Some((u64::from_le_bytes(amount.try_into().ok()?), id))
            }
            _ => None,
        }
    }
}

/// A ZIP-321 payment request: one or more payments for one transaction.
///
/// A single payment is usually written with the address in the path
/// (`zcash:<address>?amount=...`); several use indexed parameters
/// (`address.1=...&amount.1=...`). ZIP-321's grammar is strict: keys are
/// case-sensitive, and percent-encoding is only allowed in the label,
/// message and unknown parameter values.
///
/// ```
/// use outscript::uri::{ZcashPayment, ZcashUri};
///
/// let mut payment = ZcashPayment::new("tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU");
/// payment.amount = Some(12_345_600_000);
/// let request = ZcashUri::new(vec![payment]);
/// assert_eq!(
///     request.to_string(),
///     "zcash:tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU?amount=123.456",
/// );
/// let parsed = ZcashUri::parse(&request.to_string()).unwrap();
/// assert_eq!(parsed.network, Some("zcash-testnet"));
/// assert_eq!(parsed.payments[0].amount, Some(12_345_600_000));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ZcashUri {
    /// The payments, the one without an index first, then by index.
    pub payments: Vec<ZcashPayment>,
    /// The network of the addresses, `zcash` or `zcash-testnet` (regtest
    /// included), once checked by [`parse`](Self::parse) or
    /// [`check`](Self::check).
    pub network: Option<&'static str>,
}

/// Whether `s` is a ZIP-321 `paramname`: `ALPHA *( ALPHA / DIGIT / "+" /
/// "-" )`.
fn is_param_name(s: &str) -> bool {
    let mut b = s.bytes();
    b.next().is_some_and(|c| c.is_ascii_alphabetic())
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'-')
}

/// Checks that `s` is `*qchar` and percent-decodes it.
fn qchars(s: &str) -> Result<String, Error> {
    let ok = s
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-._~%!$'()*+,;:@".contains(&c));
    if !ok {
        return Err(Error::InvalidData);
    }
    percent_decode(s)
}

/// Splits `name.N` into the name and its `paramindex` (no leading zero, 1
/// to 4 digits).
fn split_index(key: &str) -> Result<(&str, Option<u16>), Error> {
    let Some((name, index)) = key.split_once('.') else {
        return Ok((key, None));
    };
    let valid = (1..=4).contains(&index.len())
        && !index.starts_with('0')
        && index.bytes().all(|c| c.is_ascii_digit());
    if !valid {
        return Err(Error::InvalidData);
    }
    Ok((name, Some(index.parse().map_err(|_| Error::InvalidData)?)))
}

/// `1*( ALPHA / DIGIT )`.
fn check_address_chars(address: &str) -> Result<(), Error> {
    if address.is_empty() || !address.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return Err(Error::InvalidAddress);
    }
    Ok(())
}

/// The parameters read for one index, before the address is known to be
/// there.
#[derive(Default)]
struct Slot {
    address: Option<String>,
    amount: Option<u64>,
    asset: Option<Vec<u8>>,
    memo: Option<Vec<u8>>,
    label: Option<String>,
    message: Option<String>,
    params: Vec<(String, String)>,
}

impl ZcashUri {
    /// A request for these payments. Keeps the first unindexed payment
    /// unindexed and assigns subsequent ones the first free indices.
    /// [`check`](Self::check) detects duplicate or out-of-range explicit
    /// indices and requests exceeding the 10,000 payment limit.
    pub fn new(mut payments: Vec<ZcashPayment>) -> Self {
        if payments
            .iter()
            .filter(|p| p.index.is_none())
            .nth(1)
            .is_some()
        {
            let used: BTreeSet<_> = payments.iter().filter_map(|p| p.index).collect();
            let mut free = (1..=9999).filter(|i| !used.contains(i));
            for p in payments.iter_mut().filter(|p| p.index.is_none()).skip(1) {
                p.index = free.next();
            }
        }
        ZcashUri {
            payments,
            network: None,
        }
    }

    /// Parses a URI and checks its addresses ([`check`](Self::check)).
    pub fn parse(uri: &str) -> Result<Self, Error> {
        let mut parsed = Self::parse_unchecked(uri)?;
        parsed.network = Some(parsed.check()?);
        Ok(parsed)
    }

    /// Parses a URI and checks that its addresses are all of `network`:
    /// `zcash` (mainnet) or `zcash-testnet` (testnet and regtest); `auto`
    /// accepts either, as [`parse`](Self::parse) does.
    ///
    /// Fails with [`Error::UnsupportedNetwork`] for another `network`, and
    /// [`Error::NetworkMismatch`] for an address of the other network, on
    /// top of the errors of [`parse`](Self::parse).
    ///
    /// ```
    /// use outscript::Error;
    /// use outscript::uri::ZcashUri;
    ///
    /// let uri = "zcash:tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU?amount=1";
    /// assert!(ZcashUri::parse_for_network(uri, "zcash-testnet").is_ok());
    /// assert_eq!(
    ///     ZcashUri::parse_for_network(uri, "zcash"),
    ///     Err(Error::NetworkMismatch),
    /// );
    /// ```
    pub fn parse_for_network(uri: &str, network: &str) -> Result<Self, Error> {
        if !matches!(network, "auto" | "zcash" | "zcash-testnet") {
            return Err(Error::UnsupportedNetwork);
        }
        let mut parsed = Self::parse_unchecked(uri)?;
        parsed.network = Some(parsed.check_network(network)?);
        Ok(parsed)
    }

    /// Parses a URI by the ZIP-321 grammar and rules, without decoding the
    /// addresses (their kind is still read from their prefix, to refuse a
    /// memo for a transparent one and an asset for one that is not
    /// unified).
    ///
    /// Fails with [`Error::UnsupportedNetwork`] for another scheme,
    /// [`Error::InvalidData`] for text outside the grammar (a `//`
    /// authority, percent-encoding outside the values that allow it, a
    /// `paramindex` with a leading zero, bad base64url, a memo for a
    /// transparent recipient, an amount with an asset),
    /// [`Error::DuplicateKey`] for a parameter given twice for one index,
    /// [`Error::EmptyAddress`] for an index with parameters but no
    /// address, [`Error::NoOutputs`] for no payment at all,
    /// [`Error::UnsupportedField`] for an unknown `req-` parameter, the
    /// amount errors, and [`Error::TooLarge`] for an amount above 21
    /// million ZEC or a memo over 512 bytes.
    pub fn parse_unchecked(uri: &str) -> Result<Self, Error> {
        let rest = strip_scheme(uri, "zcash").ok_or(Error::UnsupportedNetwork)?;
        let (path, query) = match rest.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rest, None),
        };
        let mut slots = BTreeMap::new();
        if !path.is_empty() {
            check_address_chars(path)?;
            slots.insert(
                None,
                Slot {
                    address: Some(path.to_string()),
                    ..Slot::default()
                },
            );
        } else if query.is_none() {
            return Err(Error::NoOutputs);
        }
        for param in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
            let (key, value) = match param.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (param, None),
            };
            let (name, index) = split_index(key)?;
            let slot = slots.entry(index).or_default();
            let required = || value.ok_or(Error::InvalidData);
            match name {
                "address" => {
                    let v = required()?;
                    check_address_chars(v)?;
                    set_once(&mut slot.address, v.to_string())?;
                }
                "amount" => {
                    let v = parse_decimal(required()?, 8, DecimalSyntax::Strict)?;
                    set_once(&mut slot.amount, v)?;
                }
                "req-asset" => set_once(&mut slot.asset, base64url_decode(required()?)?)?,
                "memo" => {
                    let memo = base64url_decode(required()?)?;
                    set_once(&mut slot.memo, memo)?;
                }
                "label" => set_once(&mut slot.label, qchars(required()?)?)?,
                "message" => set_once(&mut slot.message, qchars(required()?)?)?,
                n => {
                    let v = qchars(value.unwrap_or(""))?;
                    slot.params.push((n.to_string(), v));
                }
            }
        }
        let mut payments = Vec::with_capacity(slots.len());
        for (index, slot) in slots {
            let address = slot.address.ok_or(Error::EmptyAddress)?;
            let payment = ZcashPayment {
                index,
                address,
                amount: slot.amount,
                asset: slot.asset,
                memo: slot.memo,
                label: slot.label,
                message: slot.message,
                params: slot.params,
            };
            payment.check_fields()?;
            payments.push(payment);
        }
        if payments.is_empty() {
            return Err(Error::NoOutputs);
        }
        Ok(ZcashUri {
            payments,
            network: None,
        })
    }

    /// Checks payment fields and decodes every address, returning their
    /// network (`zcash`, or `zcash-testnet` for testnet and regtest).
    ///
    /// Transparent addresses go through
    /// [`decode_zcash_address`](crate::decode_zcash_address), TEX ones
    /// through [`decode_tex_address`](crate::zcash::decode_tex_address).
    /// Sapling addresses are decoded as such with `zcash-sapling` (else
    /// their bech32 checksum, prefix and length are checked), and unified
    /// addresses with `zcash-orchard`, which also requires an Orchard
    /// receiver for a `req-asset` (else their bech32m checksum and prefix
    /// are checked).
    ///
    /// Applies the same amount, memo, asset and parameter rules as
    /// [`parse_unchecked`](Self::parse_unchecked). Custom parameters must
    /// use distinct names and cannot override built-in fields.
    /// Fails with [`Error::TooLarge`] for over 10,000 payments,
    /// [`Error::DuplicateKey`] for a repeated index, [`Error::InvalidData`]
    /// for an explicit index outside 1 to 9999, the decoders' errors,
    /// [`Error::InvalidAddress`] for an
    /// address of an unknown kind, and [`Error::NetworkMismatch`] when the
    /// payments are not all on the same network.
    pub fn check(&self) -> Result<&'static str, Error> {
        if self.payments.len() > 10_000 {
            return Err(Error::TooLarge);
        }
        let mut indices = BTreeSet::new();
        let mut network = None;
        for p in &self.payments {
            if p.index.is_some_and(|i| !(1..=9999).contains(&i)) {
                return Err(Error::InvalidData);
            }
            if self.payments.len() > 1 && !indices.insert(p.index) {
                return Err(Error::DuplicateKey);
            }
            let kind = p.check_fields()?;
            let net = check_address(&p.address, kind, p.asset.is_some())?;
            if network.is_some_and(|n| n != net) {
                return Err(Error::NetworkMismatch);
            }
            network = Some(net);
        }
        network.ok_or(Error::NoOutputs)
    }

    /// [`check`](Self::check), then checks that the network is `network`
    /// (`zcash` or `zcash-testnet`; `auto` accepts either).
    ///
    /// Fails with [`Error::UnsupportedNetwork`] for another `network`, and
    /// [`Error::NetworkMismatch`] for addresses of the other network.
    pub fn check_network(&self, network: &str) -> Result<&'static str, Error> {
        if !matches!(network, "auto" | "zcash" | "zcash-testnet") {
            return Err(Error::UnsupportedNetwork);
        }
        let found = self.check()?;
        if network != "auto" && network != found {
            return Err(Error::NetworkMismatch);
        }
        Ok(found)
    }
}

/// Decodes `address` and returns its network.
fn check_address(
    address: &str,
    kind: ZcashAddressKind,
    asset: bool,
) -> Result<&'static str, Error> {
    let testnet = |main: bool| if main { "zcash" } else { "zcash-testnet" };
    match kind {
        ZcashAddressKind::Transparent => {
            let d = decode_zcash_address("auto", address)?;
            Ok(testnet(d.networks.contains(&"zcash")))
        }
        ZcashAddressKind::Tex => Ok(decode_tex_address("auto", address)?.1),
        ZcashAddressKind::Sapling => {
            #[cfg(feature = "zcash-sapling")]
            {
                use crate::sapling::keys::{Network, PaymentAddress};
                let (net, _) = PaymentAddress::decode(address)?;
                Ok(testnet(net == Network::Main))
            }
            #[cfg(not(feature = "zcash-sapling"))]
            {
                let hrps = ["zs", "ztestsapling", "zregtestsapling"];
                let (hrp, len, variant) = bech32_parts(address)?;
                let i = hrps
                    .iter()
                    .position(|h| h.eq_ignore_ascii_case(hrp))
                    .ok_or(Error::InvalidAddress)?;
                if variant != crate::bech32::Variant::Bech32 || len != 43 {
                    return Err(Error::InvalidAddress);
                }
                Ok(testnet(i == 0))
            }
        }
        ZcashAddressKind::Unified => {
            #[cfg(feature = "zcash-orchard")]
            {
                use crate::orchard::unified::{Network, UnifiedAddress};
                let (net, ua) = UnifiedAddress::decode(address)?;
                if asset && ua.orchard.is_none() {
                    return Err(Error::InvalidAddress);
                }
                Ok(testnet(net == Network::Main))
            }
            #[cfg(not(feature = "zcash-orchard"))]
            {
                let _ = asset;
                let hrps = ["u", "utest", "uregtest"];
                let (hrp, _, variant) = bech32_parts(address)?;
                let i = hrps
                    .iter()
                    .position(|h| h.eq_ignore_ascii_case(hrp))
                    .ok_or(Error::InvalidAddress)?;
                if variant != crate::bech32::Variant::Bech32m {
                    return Err(Error::InvalidAddress);
                }
                Ok(testnet(i == 0))
            }
        }
        ZcashAddressKind::Unknown => Err(Error::InvalidAddress),
    }
}

/// The human-readable part, payload length and variant of a bech32 string.
#[cfg(not(all(feature = "zcash-sapling", feature = "zcash-orchard")))]
fn bech32_parts(address: &str) -> Result<(&str, usize, crate::bech32::Variant), Error> {
    let mut buf = vec![0u8; address.len()];
    crate::bech32::decode_to_slice(address, &mut buf).map_err(|e| match e {
        crate::bech32::Error::InvalidChecksum => Error::BadChecksum,
        _ => Error::InvalidAddress,
    })
}

impl fmt::Display for ZcashUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("zcash:")?;
        let single = match self.payments.as_slice() {
            [p] if p.index.is_none() => {
                f.write_str(&p.address)?;
                true
            }
            _ => false,
        };
        let mut first = true;
        let mut key = |f: &mut fmt::Formatter<'_>, name: &str, index: Option<u16>| {
            f.write_char(if core::mem::take(&mut first) {
                '?'
            } else {
                '&'
            })?;
            f.write_str(name)?;
            if let Some(i) = index {
                write!(f, ".{i}")?;
            }
            f.write_char('=')
        };
        for p in &self.payments {
            let i = p.index;
            if !single {
                key(f, "address", i)?;
                f.write_str(&p.address)?;
            }
            if let Some(amount) = p.amount {
                key(f, "amount", i)?;
                write_decimal(f, amount, 8)?;
            }
            if let Some(asset) = &p.asset {
                key(f, "req-asset", i)?;
                base64url_encode(f, asset)?;
            }
            if let Some(memo) = &p.memo {
                key(f, "memo", i)?;
                base64url_encode(f, memo)?;
            }
            if let Some(label) = &p.label {
                key(f, "label", i)?;
                percent_encode(f, label)?;
            }
            if let Some(message) = &p.message {
                key(f, "message", i)?;
                percent_encode(f, message)?;
            }
            for (k, v) in &p.params {
                key(f, k, i)?;
                percent_encode(f, v)?;
            }
        }
        Ok(())
    }
}
