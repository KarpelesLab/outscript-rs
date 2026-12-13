//! EIP-681 transaction request URIs (`ethereum:`).

use core::fmt::{self, Write};

use super::{percent_decode, percent_encode, query_pairs, set_once, strip_scheme, write_key};
use crate::address::{decode_evm_address, eip55};
use crate::prelude::*;
use crate::{Error, U256};

/// The target of an EIP-681 request, or an `address` argument: a hex
/// address, or an ENS name, kept as text (resolving it is the wallet's
/// business, at payment time).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvmTarget {
    /// A 20-byte address.
    Address([u8; 20]),
    /// An ENS name (ERC-137), such as `alice.eth`.
    Ens(String),
}

impl EvmTarget {
    /// Reads a target: `0x` and 40 hex digits is an address (mixed case
    /// must carry its EIP-55 checksum), anything else an ENS name, which
    /// must have a dot between non-empty labels. EIP-681 gives hex
    /// addresses precedence over ENS names, so text starting with `0x` that
    /// is not a valid address is refused rather than read as a name.
    pub fn parse(s: &str) -> Result<Self, Error> {
        if s.as_bytes()
            .first_chunk::<2>()
            .is_some_and(|p| p.eq_ignore_ascii_case(b"0x"))
        {
            let decoded = decode_evm_address(s)?;
            let mut a = [0u8; 20];
            a.copy_from_slice(decoded.script.as_ref());
            return Ok(EvmTarget::Address(a));
        }
        let ens_ok = s.contains('.')
            && s.split('.').all(|l| !l.is_empty())
            && !s
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "/?#@&=:%".contains(c));
        if !ens_ok {
            return Err(Error::InvalidAddress);
        }
        Ok(EvmTarget::Ens(s.to_string()))
    }

    /// The address, if this is one.
    pub fn address(&self) -> Option<&[u8; 20]> {
        match self {
            EvmTarget::Address(a) => Some(a),
            EvmTarget::Ens(_) => None,
        }
    }
}

/// Prints an address with its EIP-55 checksum, an ENS name as it is.
impl fmt::Display for EvmTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvmTarget::Address(a) => f.write_str(&eip55(a)),
            EvmTarget::Ens(name) => f.write_str(name),
        }
    }
}

/// An EIP-681 transaction request:
/// `ethereum:[pay-]<target>[@<chain id>][/<function>]?<parameters>`.
///
/// Without a function it asks for a native payment of [`value`](Self::value)
/// wei to the target; with one, for a call of the target contract. The
/// ERC-20 payment is the `transfer` call with an `address` and a `uint256`
/// argument: [`erc20_transfer`](Self::erc20_transfer) builds it and
/// [`transfer_args`](Self::transfer_args) reads it.
///
/// Numbers may use scientific notation (`2.014e18`), as long as the result
/// is an integer; they print as plain integers. Hex addresses print with
/// their EIP-55 checksum.
///
/// ```
/// use outscript::U256;
/// use outscript::uri::{EvmTarget, EvmUri};
///
/// // EIP-681's example, 2.014 ETH (its mixed-case address is lowered
/// // here: the EIP's casing is not a valid EIP-55 checksum)
/// let uri = EvmUri::parse("ethereum:0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359?value=2.014e18").unwrap();
/// assert_eq!(uri.value, Some(U256::from(2_014_000_000_000_000_000u64)));
///
/// // 1 USDC (6 decimals) on Base
/// let usdc = EvmTarget::parse("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap();
/// let to = EvmTarget::parse("alice.eth").unwrap();
/// let mut request = EvmUri::erc20_transfer(usdc, to, U256::from(1_000_000u64));
/// request.chain_id = Some(8453);
/// assert_eq!(
///     request.to_string(),
///     "ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913@8453/transfer?address=alice.eth&uint256=1000000",
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EvmUri {
    /// Whether the scheme was written with the `pay-` prefix
    /// (`ethereum:pay-...`).
    pub pay: bool,
    /// The payee of a native payment, or the contract to call.
    pub target: EvmTarget,
    /// The chain id (`@1`); without it the wallet keeps its current network.
    pub chain_id: Option<u64>,
    /// The function to call (`/transfer`), percent-decoded.
    pub function: Option<String>,
    /// The `value`: wei to send with the transaction.
    pub value: Option<U256>,
    /// The suggested gas limit (`gasLimit`, or its abbreviation `gas`).
    pub gas_limit: Option<U256>,
    /// The suggested gas price (`gasPrice`), in wei.
    pub gas_price: Option<U256>,
    /// The function arguments, `(type, value)` in their order
    /// (`("address", "0x...")`, `("uint256", "1")`), both
    /// percent-decoded. `address` values and integer values are checked
    /// when parsing; other types are kept as text.
    pub params: Vec<(String, String)>,
}

impl EvmUri {
    /// A request with only a target: a native payment of an amount the user
    /// chooses.
    pub fn new(target: EvmTarget) -> Self {
        EvmUri {
            pay: false,
            target,
            chain_id: None,
            function: None,
            value: None,
            gas_limit: None,
            gas_price: None,
            params: Vec::new(),
        }
    }

    /// A native payment of `value` wei to `to`.
    pub fn native(to: EvmTarget, value: U256) -> Self {
        let mut uri = Self::new(to);
        uri.value = Some(value);
        uri
    }

    /// An ERC-20 payment: `transfer(recipient, amount)` on `token`, with
    /// `amount` in the token's smallest unit.
    pub fn erc20_transfer(token: EvmTarget, recipient: EvmTarget, amount: U256) -> Self {
        let mut uri = Self::new(token);
        uri.function = Some("transfer".into());
        uri.params.push(("address".into(), recipient.to_string()));
        uri.params.push(("uint256".into(), amount.to_string()));
        uri
    }

    /// Parses an `ethereum:` URI.
    ///
    /// Fails with [`Error::UnsupportedNetwork`] for another scheme, the
    /// errors of [`EvmTarget::parse`] for a bad target or `address`
    /// argument, [`Error::InvalidAmount`] for a number that is malformed,
    /// negative where it cannot be, or not an integer, [`Error::Overflow`]
    /// above 2^256, [`Error::DuplicateKey`] for `value`, `gas`/`gasLimit`
    /// or `gasPrice` given twice, and [`Error::InvalidData`] for other
    /// malformed text.
    pub fn parse(uri: &str) -> Result<Self, Error> {
        let rest = strip_scheme(uri, "ethereum").ok_or(Error::UnsupportedNetwork)?;
        let (pay, rest) = match rest.strip_prefix("pay-") {
            Some(r) => (true, r),
            None => (false, rest),
        };
        let (head, query) = match rest.split_once('?') {
            Some((h, q)) => (h, Some(q)),
            None => (rest, None),
        };
        let (head, function) = match head.split_once('/') {
            Some((h, f)) => (h, Some(f)),
            None => (head, None),
        };
        let (target, chain) = match head.split_once('@') {
            Some((t, c)) => (t, Some(c)),
            None => (head, None),
        };
        let mut out = Self::new(EvmTarget::parse(&percent_decode(target)?)?);
        out.pay = pay;
        if let Some(chain) = chain {
            if chain.is_empty() || !chain.bytes().all(|c| c.is_ascii_digit()) {
                return Err(Error::InvalidData);
            }
            out.chain_id = Some(chain.parse().map_err(|_| Error::Overflow)?);
        }
        if let Some(function) = function {
            let function = percent_decode(function)?;
            if function.is_empty() {
                return Err(Error::InvalidData);
            }
            out.function = Some(function);
        }
        for (key, value) in query_pairs(query.unwrap_or("")) {
            let key = percent_decode(key)?;
            let value = percent_decode(value.ok_or(Error::InvalidData)?)?;
            match key.as_str() {
                "value" => set_once(&mut out.value, parse_number(&value)?)?,
                "gas" | "gasLimit" => set_once(&mut out.gas_limit, parse_number(&value)?)?,
                "gasPrice" => set_once(&mut out.gas_price, parse_number(&value)?)?,
                _ => {
                    check_argument(&key, &value)?;
                    out.params.push((key, value));
                }
            }
        }
        Ok(out)
    }

    /// The recipient and amount of an ERC-20 `transfer` request: `None` if
    /// the function is not `transfer`. The amount is `None` when the URI
    /// leaves it to the user; a missing recipient is an
    /// [`Error::InvalidData`].
    pub fn transfer_args(&self) -> Result<Option<(EvmTarget, Option<U256>)>, Error> {
        if self.function.as_deref() != Some("transfer") {
            return Ok(None);
        }
        let arg = |ty: &str| self.params.iter().find(|(k, _)| k == ty).map(|(_, v)| v);
        let recipient = EvmTarget::parse(arg("address").ok_or(Error::InvalidData)?)?;
        let amount = arg("uint256").map(|v| parse_number(v)).transpose()?;
        Ok(Some((recipient, amount)))
    }
}

/// Checks the arguments whose type this module knows: an `address` must be
/// a target, an integer type a number (signed ones may be negative).
fn check_argument(ty: &str, value: &str) -> Result<(), Error> {
    if ty == "address" {
        EvmTarget::parse(value)?;
    } else if ty.starts_with("uint") {
        parse_number(value)?;
    } else if let Some(bits) = ty.strip_prefix("int")
        && bits.bytes().all(|c| c.is_ascii_digit())
    {
        parse_number(value.strip_prefix('-').unwrap_or(value))?;
    }
    Ok(())
}

/// Reads an EIP-681 `number`, `[ "-" / "+" ] *DIGIT [ "." 1*DIGIT ] [ ( "e"
/// / "E" ) [ 1*DIGIT ] ]`, as a non-negative integer: the exponent must be
/// at least the number of decimals.
fn parse_number(s: &str) -> Result<U256, Error> {
    let s = s.strip_prefix('+').unwrap_or(s);
    let (mantissa, exponent) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => (s, ""),
    };
    let (int, frac) = match mantissa.split_once('.') {
        Some((i, f)) if !f.is_empty() => (i, f),
        Some(_) => return Err(Error::InvalidAmount),
        None => (mantissa, ""),
    };
    let digits = |t: &str| t.bytes().all(|c| c.is_ascii_digit());
    if int.len() + frac.len() == 0 || !digits(int) || !digits(frac) || !digits(exponent) {
        return Err(Error::InvalidAmount);
    }
    let exponent: usize = match exponent {
        "" => 0,
        e => e.parse().map_err(|_| Error::Overflow)?,
    };
    let shift = exponent
        .checked_sub(frac.len())
        .ok_or(Error::InvalidAmount)?;
    let ten = U256::from(10u8);
    let mut v = U256::ZERO;
    for c in int.bytes().chain(frac.bytes()) {
        v = v
            .checked_mul(ten)
            .and_then(|v| v.checked_add(U256::from(c - b'0')))
            .ok_or(Error::Overflow)?;
    }
    for _ in 0..shift {
        if v.is_zero() {
            break;
        }
        v = v.checked_mul(ten).ok_or(Error::Overflow)?;
    }
    Ok(v)
}

impl fmt::Display for EvmUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Without a marker, a leading "pay-" in the ENS name would itself
        // be consumed as the marker, changing the recipient.
        let needs_marker = matches!(&self.target, EvmTarget::Ens(name) if name.starts_with("pay-"));
        f.write_str(if self.pay || needs_marker {
            "ethereum:pay-"
        } else {
            "ethereum:"
        })?;
        match &self.target {
            EvmTarget::Address(_) => write!(f, "{}", self.target)?,
            EvmTarget::Ens(name) => percent_encode(f, name)?,
        }
        if let Some(chain) = self.chain_id {
            write!(f, "@{chain}")?;
        }
        if let Some(function) = &self.function {
            f.write_char('/')?;
            percent_encode(f, function)?;
        }
        let mut first = true;
        for (key, v) in [
            ("value", self.value),
            ("gasLimit", self.gas_limit),
            ("gasPrice", self.gas_price),
        ] {
            if let Some(v) = v {
                write_key(f, &mut first, key)?;
                write!(f, "{v}")?;
            }
        }
        for (k, v) in &self.params {
            f.write_char(if core::mem::take(&mut first) {
                '?'
            } else {
                '&'
            })?;
            percent_encode(f, k)?;
            f.write_char('=')?;
            percent_encode(f, v)?;
        }
        Ok(())
    }
}
