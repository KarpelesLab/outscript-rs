//! Messages: `StateInit`, internal messages (TON transfers with a comment,
//! TEP-74 jetton transfers), external messages and the TEP-467 normalized
//! message hash, and the reading of any message ([`Message`], with every
//! address kind of [`MsgAddress`]: `addr_none`, `addr_extern`, `addr_std`
//! and `addr_var`, with anycast).
//!
//! The layouts follow `block.tlb`, and where TL-B leaves a choice (a
//! `StateInit` or a body inline or in a reference) they make ton-core's
//! (`storeMessage`/`storeMessageRelaxed`,
//! <https://github.com/ton-org/ton-core/blob/5aa5d6deb7f68b488563ca92c713c525605b7d5d/src/types/Message.ts>):
//! inline when it fits, in a reference otherwise.

use super::address::Address;
use super::cell::{Cell, CellBuilder, CellSlice};
pub use crate::Error;
use crate::prelude::*;

/// The op code of a text comment (a body starting with 32 zero bits).
pub const OP_COMMENT: u32 = 0;
/// The op code of a TEP-74 jetton `transfer`.
pub const OP_JETTON_TRANSFER: u32 = 0x0f8a_7ea5;

/// A contract's initial state: its code and data (no split depth, no
/// tick-tock, no libraries). Its cell's hash is the contract's address.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct StateInit {
    /// The code.
    pub code: Cell,
    /// The initial data.
    pub data: Cell,
}

impl StateInit {
    /// A `StateInit` of `code` and `data`.
    pub fn new(code: Cell, data: Cell) -> Self {
        StateInit { code, data }
    }

    /// Appends the `StateInit` fields: `split_depth` and `special` absent,
    /// code and data as `Maybe ^Cell`, an empty library dictionary.
    pub fn store(&self, b: &mut CellBuilder) -> Result<(), Error> {
        b.store_uint(0b00, 2)?
            .store_maybe_ref(Some(self.code.clone()))?
            .store_maybe_ref(Some(self.data.clone()))?
            .store_bit(false)?;
        Ok(())
    }

    /// The `StateInit` cell.
    pub fn to_cell(&self) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        self.store(&mut b)?;
        b.build()
    }

    /// The address of the contract deployed with this state in
    /// `workchain`: the hash of the `StateInit` cell.
    pub fn address(&self, workchain: i8) -> Result<Address, Error> {
        Ok(Address::new(workchain, self.to_cell()?.hash()))
    }
}

/// Stores `init` (`Maybe (Either StateInit ^StateInit)`) and `body`
/// (`Either X ^X`) after a message header, inline when they fit.
fn store_init_and_body(
    b: &mut CellBuilder,
    init: Option<&StateInit>,
    body: &Cell,
    external: bool,
) -> Result<(), Error> {
    match init {
        Some(init) => {
            let init_cell = init.to_cell()?;
            b.store_bit(true)?;
            // ton-core: an external message also keeps room for the body.
            let need = init_cell.bit_len() + if external { body.bit_len() } else { 0 };
            let fits =
                b.available_bits() >= 2 + need && b.available_refs() >= init_cell.refs().len();
            if fits {
                b.store_bit(false)?.store_cell(&init_cell)?;
            } else {
                b.store_bit(true)?.store_ref(init_cell)?;
            }
        }
        None => {
            b.store_bit(false)?;
        }
    }
    // Inlining copies only bits and references. An exotic body would lose
    // its cell type and change the normalized external message hash.
    let inline = b.available_bits() > body.bit_len()
        && b.refs_len() + body.refs().len() <= 4
        && !body.is_exotic();
    if inline {
        b.store_bit(false)?.store_cell(body)?;
    } else {
        b.store_bit(true)?.store_ref(body.clone())?;
    }
    Ok(())
}

/// An internal message from a wallet (`MessageRelaxed`, with the source
/// and fees left for the network to fill in).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct InternalMessage {
    /// The destination.
    pub dest: Address,
    /// The value, in nanotons.
    pub value: u128,
    /// Whether the message should bounce back if the destination fails to
    /// process it (or does not exist).
    pub bounce: bool,
    /// The `StateInit` to deploy the destination with, if any.
    pub init: Option<StateInit>,
    /// The body (`None` for an empty one).
    pub body: Option<Cell>,
}

impl InternalMessage {
    /// A plain transfer of `value` nanotons to `dest`.
    pub fn new(dest: Address, value: u128, bounce: bool) -> Self {
        InternalMessage {
            dest,
            value,
            bounce,
            init: None,
            body: None,
        }
    }

    /// The same message with `body`.
    pub fn with_body(mut self, body: Cell) -> Self {
        self.body = Some(body);
        self
    }

    /// The same message with a text comment body (see [`comment`]).
    pub fn with_comment(self, text: &str) -> Result<Self, Error> {
        Ok(self.with_body(comment(text)?))
    }

    /// The same message deploying its destination with `init`.
    pub fn with_init(mut self, init: StateInit) -> Self {
        self.init = Some(init);
        self
    }

    /// The message cell: `int_msg_info$0`, `ihr_disabled`, `bounce`,
    /// `bounced = 0`, `src = addr_none`, `dest`, the value (no extra
    /// currencies), zero fees, `created_lt` and `created_at`, then the
    /// `StateInit` and the body.
    pub fn to_cell(&self) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        b.store_bit(false)? // int_msg_info$0
            .store_bit(true)? // ihr_disabled
            .store_bit(self.bounce)?
            .store_bit(false)? // bounced
            .store_address_none()? // src
            .store_address(&self.dest)?
            .store_coins(self.value)?
            .store_bit(false)? // no extra currencies
            .store_coins(0)? // ihr_fee
            .store_coins(0)? // fwd_fee
            .store_uint(0, 64)? // created_lt
            .store_uint(0, 32)?; // created_at
        let empty = Cell::empty();
        let body = self.body.as_ref().unwrap_or(&empty);
        store_init_and_body(&mut b, self.init.as_ref(), body, false)?;
        b.build()
    }
}

/// A text comment body: op 0 (32 zero bits) and the UTF-8 text, continued
/// in a chain of references ("snake" format) when it does not fit one
/// cell (123 bytes in the first cell, 127 in each next).
pub fn comment(text: &str) -> Result<Cell, Error> {
    let mut b = CellBuilder::new();
    b.store_uint(OP_COMMENT as u128, 32)?;
    store_snake(b, text.as_bytes())
}

/// Stores bytes in a builder, as many as fit, and the rest in a chain of
/// references.
fn store_snake(mut b: CellBuilder, bytes: &[u8]) -> Result<Cell, Error> {
    // Split from the tail so the chain is built without recursion.
    let first = (b.available_bits() / 8).min(bytes.len());
    let rest = &bytes[first..];
    let mut tail: Option<Cell> = None;
    let chunks: Vec<&[u8]> = rest.chunks(127).collect();
    for chunk in chunks.into_iter().rev() {
        let mut c = CellBuilder::new();
        c.store_bytes(chunk)?;
        if let Some(t) = tail.take() {
            c.store_ref(t)?;
        }
        tail = Some(c.build()?);
    }
    b.store_bytes(&bytes[..first])?;
    if let Some(t) = tail {
        b.store_ref(t)?;
    }
    b.build()
}

/// Reads the text of a comment body (op 0 and snake-format UTF-8), or
/// `None` if the body is not a comment. Fails with [`Error::InvalidData`]
/// for a comment that is not whole bytes of UTF-8.
pub fn read_comment(body: &Cell) -> Result<Option<String>, Error> {
    let mut s = body.parse();
    if s.remaining_bits() < 32 || s.load_uint(32)? != OP_COMMENT as u128 {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    loop {
        if !s.remaining_bits().is_multiple_of(8) || s.remaining_refs() > 1 {
            return Err(Error::InvalidData);
        }
        let mut chunk = vec![0u8; s.remaining_bits() / 8];
        s.load_bytes(&mut chunk)?;
        bytes.extend_from_slice(&chunk);
        if s.remaining_refs() == 0 {
            break;
        }
        s = s.load_ref()?.parse();
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| Error::InvalidData)
}

/// A TEP-74 jetton `transfer`, sent by the owner to its jetton wallet:
///
/// ```text
/// transfer#0f8a7ea5 query_id:uint64 amount:(VarUInteger 16)
///   destination:MsgAddress response_destination:MsgAddress
///   custom_payload:(Maybe ^Cell) forward_ton_amount:(VarUInteger 16)
///   forward_payload:(Either Cell ^Cell) = InternalMsgBody;
/// ```
///
/// `destination` is the recipient's owner address (its wallet, not its
/// jetton wallet). The message carrying it goes to the sender's jetton
/// wallet, whose address the jetton master's `get_wallet_address` returns
/// (see [`standard_jetton_wallet_address`](super::wallet::standard_jetton_wallet_address)
/// for when it can be computed).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct JettonTransfer {
    /// Any 64-bit id, echoed in the notifications.
    pub query_id: u64,
    /// The amount, in the jetton's smallest units.
    pub amount: u128,
    /// The recipient (owner) address.
    pub destination: Address,
    /// Where the excess TON goes (`None` for `addr_none`).
    pub response_destination: Option<Address>,
    /// A custom payload for the jetton wallet (rarely used).
    pub custom_payload: Option<Cell>,
    /// The nanotons forwarded to the recipient with the
    /// `transfer_notification` (0 for none).
    pub forward_ton_amount: u128,
    /// The forward payload, stored as a reference (`None` stores an empty
    /// inline payload).
    pub forward_payload: Option<Cell>,
}

impl JettonTransfer {
    /// A transfer of `amount` to `destination`, returning the excess TON to
    /// `response_destination`, with query id 0 and nothing forwarded.
    pub fn new(amount: u128, destination: Address, response_destination: Option<Address>) -> Self {
        JettonTransfer {
            query_id: 0,
            amount,
            destination,
            response_destination,
            custom_payload: None,
            forward_ton_amount: 0,
            forward_payload: None,
        }
    }

    /// The transfer body cell.
    pub fn to_cell(&self) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        b.store_uint(OP_JETTON_TRANSFER as u128, 32)?
            .store_uint(self.query_id as u128, 64)?
            .store_coins(self.amount)?
            .store_address(&self.destination)?
            .store_maybe_address(self.response_destination.as_ref())?
            .store_maybe_ref(self.custom_payload.clone())?
            .store_coins(self.forward_ton_amount)?
            .store_maybe_ref(self.forward_payload.clone())?;
        b.build()
    }

    /// Reads a transfer body (the forward payload, inline or in a
    /// reference, as a cell). Fails with [`Error::InvalidData`] if the op
    /// code is not `transfer`.
    pub fn from_cell(body: &Cell) -> Result<Self, Error> {
        let mut s = body.parse();
        if s.load_uint(32)? != OP_JETTON_TRANSFER as u128 {
            return Err(Error::InvalidData);
        }
        let query_id = s.load_uint(64)? as u64;
        let amount = s.load_coins()?;
        let destination = s.load_address()?.ok_or(Error::InvalidAddress)?;
        let response_destination = s.load_address()?;
        let custom_payload = s.load_maybe_ref()?.cloned();
        let forward_ton_amount = s.load_coins()?;
        let forward_payload = if s.load_bit()? {
            let r = s.load_ref()?.clone();
            s.end_parse()?;
            Some(r)
        } else if s.is_empty() {
            None
        } else {
            Some(s.to_cell()?)
        };
        Ok(JettonTransfer {
            query_id,
            amount,
            destination,
            response_destination,
            custom_payload,
            forward_ton_amount,
            forward_payload,
        })
    }
}

/// An inbound external message: a body (a wallet's signed request) for
/// `dest`, with the `StateInit` deploying it if it is new.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct ExternalMessage {
    /// The destination (the wallet).
    pub dest: Address,
    /// The `StateInit` to deploy the destination with, for its first
    /// message.
    pub init: Option<StateInit>,
    /// The body.
    pub body: Cell,
}

impl ExternalMessage {
    /// An external message of `body` for `dest`.
    pub fn new(dest: Address, body: Cell) -> Self {
        ExternalMessage {
            dest,
            init: None,
            body,
        }
    }

    /// The same message deploying its destination with `init`.
    pub fn with_init(mut self, init: StateInit) -> Self {
        self.init = Some(init);
        self
    }

    /// The message cell: `ext_in_msg_info$10`, `src = addr_none`, `dest`,
    /// `import_fee = 0`, then the `StateInit` and the body. Its bag of
    /// cells ([`Cell::to_boc`]) is what `sendBoc` takes.
    pub fn to_cell(&self) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        b.store_uint(0b10, 2)?
            .store_address_none()?
            .store_address(&self.dest)?
            .store_coins(0)?;
        store_init_and_body(&mut b, self.init.as_ref(), &self.body, true)?;
        b.build()
    }

    /// The TEP-467 normalized hash, the id explorers and wallets show for
    /// the transfer (see [`normalized_hash`]).
    pub fn normalized_hash(&self) -> Result<[u8; 32], Error> {
        Ok(normalized_cell(&self.dest_bits()?, &self.body)?.hash())
    }

    fn dest_bits(&self) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        b.store_address(&self.dest)?;
        b.build()
    }
}

fn normalized_cell(dest: &Cell, body: &Cell) -> Result<Cell, Error> {
    let mut b = CellBuilder::new();
    b.store_uint(0b10, 2)? // ext_in_msg_info$10
        .store_address_none()? // src
        .store_cell(dest)?
        .store_coins(0)? // import_fee
        .store_bit(false)? // no init
        .store_bit(true)? // body as a reference
        .store_ref(body.clone())?;
    b.build()
}

/// Skips a `MsgAddressInt` (`addr_std` or `addr_var`, with an optional
/// anycast), returning its bits as a cell.
fn take_msg_address_int(s: &mut CellSlice<'_>) -> Result<Cell, Error> {
    let start = s.clone();
    let tag = s.load_uint(2)?;
    if s.load_bit()? {
        // anycast_info$_ depth:(#<= 30) { depth >= 1 } rewrite_pfx:(bits depth)
        let depth = s.load_uint(5)? as usize;
        if !(1..=30).contains(&depth) {
            return Err(Error::InvalidData);
        }
        s.skip_bits(depth)?;
    }
    match tag {
        0b10 => s.skip_bits(8 + 256)?,
        0b11 => {
            let len = s.load_uint(9)? as usize;
            s.skip_bits(32 + len)?;
        }
        _ => return Err(Error::InvalidAddress),
    }
    let n = start.remaining_bits() - s.remaining_bits();
    let mut b = CellBuilder::new();
    let mut t = start;
    for _ in 0..n {
        b.store_bit(t.load_bit()?)?;
    }
    b.build()
}

/// Skips an inline `StateInit`.
fn skip_state_init(s: &mut CellSlice<'_>) -> Result<(), Error> {
    if s.load_bit()? {
        s.skip_bits(5)?; // split_depth
    }
    if s.load_bit()? {
        s.skip_bits(2)?; // special (tick, tock)
    }
    s.load_maybe_ref()?; // code
    s.load_maybe_ref()?; // data
    s.load_maybe_ref()?; // library
    Ok(())
}

/// The TEP-467 normalized hash of an inbound external message cell: the
/// hash of the message re-packed with `src = addr_none`, `import_fee = 0`,
/// no `StateInit` and the body in a reference. It does not change when a
/// relay re-packs the message, so wallets and explorers use it as the
/// transfer's id before (and after) it lands in a transaction.
///
/// Spec: <https://github.com/ton-blockchain/TEPs/blob/6b83acf9a2e6d9b042a8e5430a9f30c52060f62f/text/0467-normalized-message-hash.md>.
/// Fails with [`Error::InvalidData`] if `message` is not an inbound
/// external message.
pub fn normalized_hash(message: &Cell) -> Result<[u8; 32], Error> {
    let mut s = message.parse();
    if s.load_uint(2)? != 0b10 {
        return Err(Error::InvalidData);
    }
    // src: MsgAddressExt
    match s.load_uint(2)? {
        0b00 => {}
        0b01 => {
            let len = s.load_uint(9)? as usize;
            s.skip_bits(len)?;
        }
        _ => return Err(Error::InvalidData),
    }
    let dest = take_msg_address_int(&mut s)?;
    s.load_coins()?; // import_fee
    if s.load_bit()? {
        if s.load_bit()? {
            s.load_ref()?;
        } else {
            skip_state_init(&mut s)?;
        }
    }
    let body = if s.load_bit()? {
        let b = s.load_ref()?.clone();
        s.end_parse()?;
        b
    } else {
        s.to_cell()?
    };
    Ok(normalized_cell(&dest, &body)?.hash())
}

/// The anycast information of an internal address: the first `depth` bits
/// of the account id are rewritten with `rewrite_pfx` (`anycast_info$_
/// depth:(#<= 30) { depth >= 1 } rewrite_pfx:(bits depth)`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct Anycast {
    /// The prefix length, 1 to 30 bits.
    pub depth: u8,
    /// The prefix, in the low `depth` bits.
    pub rewrite_pfx: u32,
}

impl Anycast {
    /// Anycast information; fails with [`Error::InvalidData`] unless
    /// `depth` is 1 to 30 and `rewrite_pfx` fits in it.
    pub fn new(depth: u8, rewrite_pfx: u32) -> Result<Self, Error> {
        if !(1..=30).contains(&depth) || rewrite_pfx >> depth != 0 {
            return Err(Error::InvalidData);
        }
        Ok(Anycast { depth, rewrite_pfx })
    }

    fn load(s: &mut CellSlice<'_>) -> Result<Option<Anycast>, Error> {
        if !s.load_bit()? {
            return Ok(None);
        }
        let depth = s.load_uint(5)? as u8;
        if !(1..=30).contains(&depth) {
            return Err(Error::InvalidData);
        }
        let rewrite_pfx = s.load_uint(depth as usize)? as u32;
        Ok(Some(Anycast { depth, rewrite_pfx }))
    }

    fn store(anycast: &Option<Anycast>, b: &mut CellBuilder) -> Result<(), Error> {
        match anycast {
            None => {
                b.store_bit(false)?;
            }
            Some(a) => {
                Anycast::new(a.depth, a.rewrite_pfx)?;
                b.store_bit(true)?
                    .store_uint(a.depth as u128, 5)?
                    .store_uint(a.rewrite_pfx as u128, a.depth as usize)?;
            }
        }
        Ok(())
    }
}

/// Any `MsgAddress` of `block.tlb`: `addr_none`, `addr_extern`, and the
/// internal `addr_std` and `addr_var`, with their optional anycast.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum MsgAddress {
    /// `addr_none$00`.
    None,
    /// `addr_extern$01 len:(## 9) external_address:(bits len)`: the bits,
    /// left-aligned and zero-padded, and their count.
    External {
        /// The address bits.
        bits: Vec<u8>,
        /// How many bits.
        bit_len: u16,
    },
    /// `addr_std$10 anycast:(Maybe Anycast) workchain_id:int8
    /// address:bits256`, as stored (see [`address`](Self::address) for
    /// the rewritten account).
    Std {
        /// The anycast information.
        anycast: Option<Anycast>,
        /// The workchain.
        workchain: i8,
        /// The account id.
        hash: [u8; 32],
    },
    /// `addr_var$11 anycast:(Maybe Anycast) addr_len:(## 9)
    /// workchain_id:int32 address:(bits addr_len)`.
    Var {
        /// The anycast information.
        anycast: Option<Anycast>,
        /// The workchain.
        workchain: i32,
        /// The address bits, left-aligned and zero-padded.
        bits: Vec<u8>,
        /// How many bits.
        bit_len: u16,
    },
}

impl From<Address> for MsgAddress {
    fn from(a: Address) -> Self {
        MsgAddress::Std {
            anycast: None,
            workchain: a.workchain,
            hash: a.hash,
        }
    }
}

/// Reads `n` bits, left-aligned and zero-padded.
fn load_bits(s: &mut CellSlice<'_>, n: usize) -> Result<Vec<u8>, Error> {
    if n > s.remaining_bits() {
        return Err(Error::UnexpectedEof);
    }
    let mut out = vec![0u8; n.div_ceil(8)];
    for i in 0..n {
        if s.load_bit()? {
            out[i / 8] |= 0x80 >> (i % 8);
        }
    }
    Ok(out)
}

impl MsgAddress {
    /// The standard address, for `addr_std`: with anycast, the account id
    /// with its first `depth` bits replaced by the rewrite prefix (as
    /// ton-core's `loadAddress` reads it). `None` for the other kinds or
    /// invalid anycast fields.
    pub fn address(&self) -> Option<Address> {
        let MsgAddress::Std {
            anycast,
            workchain,
            hash,
        } = self
        else {
            return None;
        };
        let mut hash = *hash;
        if let Some(a) = anycast {
            Anycast::new(a.depth, a.rewrite_pfx).ok()?;
            for i in 0..a.depth as usize {
                let bit = a.rewrite_pfx >> (a.depth as usize - 1 - i) & 1 != 0;
                let mask = 0x80 >> (i % 8);
                if bit {
                    hash[i / 8] |= mask;
                } else {
                    hash[i / 8] &= !mask;
                }
            }
        }
        Some(Address::new(*workchain, hash))
    }

    /// Reads a `MsgAddress`.
    pub fn load(s: &mut CellSlice<'_>) -> Result<Self, Error> {
        Ok(match s.load_uint(2)? {
            0b00 => MsgAddress::None,
            0b01 => {
                let bit_len = s.load_uint(9)? as u16;
                MsgAddress::External {
                    bits: load_bits(s, bit_len as usize)?,
                    bit_len,
                }
            }
            0b10 => {
                let anycast = Anycast::load(s)?;
                let workchain = s.load_int(8)? as i8;
                MsgAddress::Std {
                    anycast,
                    workchain,
                    hash: s.load_array()?,
                }
            }
            _ => {
                let anycast = Anycast::load(s)?;
                let bit_len = s.load_uint(9)? as u16;
                let workchain = s.load_int(32)? as i32;
                MsgAddress::Var {
                    anycast,
                    workchain,
                    bits: load_bits(s, bit_len as usize)?,
                    bit_len,
                }
            }
        })
    }

    /// Appends the address. A variable-length address needs exactly
    /// `ceil(bit_len / 8)` bytes and zero padding in the final byte.
    /// The bit count must fit 9 bits.
    pub fn store(&self, b: &mut CellBuilder) -> Result<(), Error> {
        if let MsgAddress::External { bits, bit_len } | MsgAddress::Var { bits, bit_len, .. } = self
        {
            if *bit_len >= 1 << 9 {
                return Err(Error::InvalidLength);
            }
            super::cell::check_data(bits, usize::from(*bit_len))?;
        }
        match self {
            MsgAddress::None => {
                b.store_uint(0b00, 2)?;
            }
            MsgAddress::External { bits, bit_len } => {
                b.store_uint(0b01, 2)?
                    .store_uint(*bit_len as u128, 9)?
                    .store_bits(bits, *bit_len as usize)?;
            }
            MsgAddress::Std {
                anycast,
                workchain,
                hash,
            } => {
                b.store_uint(0b10, 2)?;
                Anycast::store(anycast, b)?;
                b.store_int(*workchain as i128, 8)?.store_bytes(hash)?;
            }
            MsgAddress::Var {
                anycast,
                workchain,
                bits,
                bit_len,
            } => {
                b.store_uint(0b11, 2)?;
                Anycast::store(anycast, b)?;
                b.store_uint(*bit_len as u128, 9)?
                    .store_int(*workchain as i128, 32)?
                    .store_bits(bits, *bit_len as usize)?;
            }
        }
        Ok(())
    }

    fn is_internal(&self) -> bool {
        matches!(self, MsgAddress::Std { .. } | MsgAddress::Var { .. })
    }

    fn is_external_or_none(&self) -> bool {
        matches!(self, MsgAddress::None | MsgAddress::External { .. })
    }
}

/// The header of a message (`CommonMsgInfo`, or `CommonMsgInfoRelaxed`
/// where an internal source may be `addr_none`).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum MessageInfo {
    /// `int_msg_info$0`.
    Internal {
        /// Instant hypercube routing disabled.
        ihr_disabled: bool,
        /// Whether the message bounces on failure.
        bounce: bool,
        /// Whether this is a bounced message.
        bounced: bool,
        /// The source (`addr_none` in a wallet's outgoing message).
        src: MsgAddress,
        /// The destination.
        dest: MsgAddress,
        /// The value, in nanotons.
        value: u128,
        /// The extra currencies dictionary, if not empty.
        extra_currencies: Option<Cell>,
        /// The IHR fee.
        ihr_fee: u128,
        /// The forwarding fee.
        fwd_fee: u128,
        /// The logical time it was created at.
        created_lt: u64,
        /// The unix time it was created at.
        created_at: u32,
    },
    /// `ext_in_msg_info$10`: an inbound external message.
    ExternalIn {
        /// The source (`addr_none` or `addr_extern`).
        src: MsgAddress,
        /// The destination.
        dest: MsgAddress,
        /// The import fee.
        import_fee: u128,
    },
    /// `ext_out_msg_info$11`: an outbound external message (an event).
    ExternalOut {
        /// The source.
        src: MsgAddress,
        /// The destination (`addr_none` or `addr_extern`).
        dest: MsgAddress,
        /// The logical time it was created at.
        created_lt: u64,
        /// The unix time it was created at.
        created_at: u32,
    },
}

impl MessageInfo {
    fn check_addresses(&self) -> Result<(), Error> {
        let valid = match self {
            Self::Internal { src, dest, .. } => {
                (src.is_internal() || *src == MsgAddress::None) && dest.is_internal()
            }
            Self::ExternalIn { src, dest, .. } => src.is_external_or_none() && dest.is_internal(),
            Self::ExternalOut { src, dest, .. } => {
                (src.is_internal() || *src == MsgAddress::None) && dest.is_external_or_none()
            }
        };
        if !valid {
            return Err(Error::InvalidAddress);
        }
        Ok(())
    }

    /// Reads the header; fails with [`Error::InvalidAddress`] for an
    /// address of the wrong kind (an external destination of an internal
    /// message, say).
    pub fn load(s: &mut CellSlice<'_>) -> Result<Self, Error> {
        let info = if !s.load_bit()? {
            let ihr_disabled = s.load_bit()?;
            let bounce = s.load_bit()?;
            let bounced = s.load_bit()?;
            let src = MsgAddress::load(s)?;
            let dest = MsgAddress::load(s)?;
            let value = s.load_coins()?;
            let extra_currencies = s.load_maybe_ref()?.cloned();
            let ihr_fee = s.load_coins()?;
            let fwd_fee = s.load_coins()?;
            let created_lt = s.load_uint(64)? as u64;
            let created_at = s.load_uint(32)? as u32;
            MessageInfo::Internal {
                ihr_disabled,
                bounce,
                bounced,
                src,
                dest,
                value,
                extra_currencies,
                ihr_fee,
                fwd_fee,
                created_lt,
                created_at,
            }
        } else if !s.load_bit()? {
            let src = MsgAddress::load(s)?;
            let dest = MsgAddress::load(s)?;
            let import_fee = s.load_coins()?;
            MessageInfo::ExternalIn {
                src,
                dest,
                import_fee,
            }
        } else {
            let src = MsgAddress::load(s)?;
            let dest = MsgAddress::load(s)?;
            let created_lt = s.load_uint(64)? as u64;
            let created_at = s.load_uint(32)? as u32;
            MessageInfo::ExternalOut {
                src,
                dest,
                created_lt,
                created_at,
            }
        };
        info.check_addresses()?;
        Ok(info)
    }

    /// Appends the header, checking address kinds as in [`Self::load`].
    pub fn store(&self, b: &mut CellBuilder) -> Result<(), Error> {
        self.check_addresses()?;
        match self {
            MessageInfo::Internal {
                ihr_disabled,
                bounce,
                bounced,
                src,
                dest,
                value,
                extra_currencies,
                ihr_fee,
                fwd_fee,
                created_lt,
                created_at,
            } => {
                b.store_bit(false)?
                    .store_bit(*ihr_disabled)?
                    .store_bit(*bounce)?
                    .store_bit(*bounced)?;
                src.store(b)?;
                dest.store(b)?;
                b.store_coins(*value)?
                    .store_maybe_ref(extra_currencies.clone())?
                    .store_coins(*ihr_fee)?
                    .store_coins(*fwd_fee)?
                    .store_uint(*created_lt as u128, 64)?
                    .store_uint(*created_at as u128, 32)?;
            }
            MessageInfo::ExternalIn {
                src,
                dest,
                import_fee,
            } => {
                b.store_uint(0b10, 2)?;
                src.store(b)?;
                dest.store(b)?;
                b.store_coins(*import_fee)?;
            }
            MessageInfo::ExternalOut {
                src,
                dest,
                created_lt,
                created_at,
            } => {
                b.store_uint(0b11, 2)?;
                src.store(b)?;
                dest.store(b)?;
                b.store_uint(*created_lt as u128, 64)?
                    .store_uint(*created_at as u128, 32)?;
            }
        }
        Ok(())
    }
}

/// The bits and references read from `start` up to `end`, as a cell.
fn read_between(start: &CellSlice<'_>, end: &CellSlice<'_>) -> Result<Cell, Error> {
    let bits = start.remaining_bits() - end.remaining_bits();
    let refs = start.remaining_refs() - end.remaining_refs();
    let mut t = start.clone();
    let mut b = CellBuilder::new();
    for _ in 0..bits {
        b.store_bit(t.load_bit()?)?;
    }
    for _ in 0..refs {
        b.store_ref(t.load_ref()?.clone())?;
    }
    b.build()
}

/// Any message (`Message Any`, or `MessageRelaxed Any`), as read from a
/// cell: its header, its `StateInit` and its body, each with where it was
/// (inline or in a reference) so that [`to_cell`](Self::to_cell) gives
/// the same cell back.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Message {
    /// The header.
    pub info: MessageInfo,
    /// The `StateInit` cell, if any.
    pub init: Option<Cell>,
    /// Whether the `StateInit` is in a reference.
    pub init_in_ref: bool,
    /// The body (an empty cell for none).
    pub body: Cell,
    /// Whether the body is in a reference.
    pub body_in_ref: bool,
}

impl Message {
    /// A message with no `StateInit` and `body` inline, or in a reference
    /// when it is an exotic cell.
    pub fn new(info: MessageInfo, body: Cell) -> Self {
        Message {
            info,
            init: None,
            init_in_ref: false,
            body_in_ref: body.is_exotic(),
            body,
        }
    }

    /// Reads a message cell, any address kind included (`addr_var`,
    /// anycast). Fails with [`Error::TrailingData`] if a body in a
    /// reference is followed by more data.
    pub fn from_cell(cell: &Cell) -> Result<Self, Error> {
        let mut s = cell.parse();
        let info = MessageInfo::load(&mut s)?;
        let (init, init_in_ref) = if s.load_bit()? {
            if s.load_bit()? {
                (Some(s.load_ref()?.clone()), true)
            } else {
                let start = s.clone();
                skip_state_init(&mut s)?;
                (Some(read_between(&start, &s)?), false)
            }
        } else {
            (None, false)
        };
        let (body, body_in_ref) = if s.load_bit()? {
            let b = s.load_ref()?.clone();
            s.end_parse()?;
            (b, true)
        } else {
            (s.to_cell()?, false)
        };
        Ok(Message {
            info,
            init,
            init_in_ref,
            body,
            body_in_ref,
        })
    }

    /// The message cell.
    pub fn to_cell(&self) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        self.info.store(&mut b)?;
        match &self.init {
            None => {
                b.store_bit(false)?;
            }
            Some(init) if self.init_in_ref => {
                b.store_bit(true)?
                    .store_bit(true)?
                    .store_ref(init.clone())?;
            }
            Some(init) => {
                b.store_bit(true)?.store_bit(false)?.store_cell(init)?;
            }
        }
        if self.body_in_ref {
            b.store_bit(true)?.store_ref(self.body.clone())?;
        } else {
            if self.body.is_exotic() {
                return Err(Error::InvalidData);
            }
            b.store_bit(false)?.store_cell(&self.body)?;
        }
        b.build()
    }
}
