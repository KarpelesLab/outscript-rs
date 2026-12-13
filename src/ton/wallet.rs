//! Wallet contracts v4r2 and v5r1 (W5): their addresses from a public
//! key, and the signed external messages that make them send.
//!
//! A wallet's address is the hash of its `StateInit`: the contract code
//! (a public constant, below) and the initial data holding the public key
//! and the wallet id. Its first external message carries that `StateInit`
//! to deploy it ([`WalletV4R2::external_message`] with `deploy`).
//!
//! A transfer is a body signed with the wallet's ed25519 key:
//!
//! - v4r2: `signature(512) subwallet_id:uint32 valid_until:uint32
//!   seqno:uint32 op:uint8 (0, simple send)` and, per message (up to 4),
//!   `mode:uint8` and a reference to the internal message.
//! - v5r1: `0x7369676e (signed external) wallet_id:int32
//!   valid_until:uint32 seqno:uint32 out_actions:(Maybe ^OutList)
//!   has_extended_actions:(## 1)` then the signature (512 bits) at the
//!   tail. `OutList` chains `action_send_msg#0ec3c86d mode:(## 8)
//!   out_msg:^MessageRelaxed` (up to 255), the last action in the outer
//!   cell. External requests must set send mode `+2` (ignore errors), so
//!   [`WalletV5R1::transfer`] adds it, as ton-core does.
//!   `has_extended_actions` set, the first extended action follows inline
//!   and the next ones chain through references ([`ExtendedAction`]: add or
//!   remove an extension, allow or forbid signatures).
//!
//! A v5r1 wallet also takes requests in internal messages: signed ones
//! (`0x73696e74`, [`WalletV5R1::internal_request`]) and, from one of its
//! extensions, unsigned ones (`0x6578746e query_id:uint64`,
//! [`WalletV5R1::extension_request`]). [`V5R1Request::parse`] reads any of
//! the three.
//!
//! The signature covers the hash of the request cell without it
//! ([`UnsignedBody::signing_hash`]), so the key may sign elsewhere
//! ([`UnsignedBody::with_signature`]).
//!
//! Sources of the layouts and the code: ton-org/ton at
//! 311dc3313dd31e44781551b398b92256518b2c61
//! (`src/wallets/v4/WalletContractV4.ts`,
//! `src/wallets/v5r1/WalletContractV5R1.ts`,
//! `src/wallets/signing/createWalletTransfer.ts`), and
//! ton-blockchain/wallet-contract-v5 at
//! 4fab977f4fae3a37c1aac216ed2b7e611a9bc2af (`contracts/wallet_v5.fc`,
//! `types.tlb`).

use super::address::Address;
use super::cell::CellSlice;
use super::cell::{Cell, CellBuilder};
use super::message::{ExternalMessage, InternalMessage, StateInit};
pub use crate::Error;
use crate::crypto::ed25519;
use crate::prelude::*;

/// The wallet v4r2 code, as a base64 bag of cells: from ton-org/ton,
/// `src/wallets/v4/WalletContractV4.ts` at commit
/// 311dc3313dd31e44781551b398b92256518b2c61 (the `wallet-v4-code.fc` of
/// ton-blockchain/wallet-contract, compiled). Its cell is the code of
/// every deployed v4r2 wallet.
pub const WALLET_V4R2_CODE_BOC: &str = concat!(
    "te6ccgECFAEAAtQAART/APSkE/S88sgLAQIBIAIDAgFIBAUE+PKDCNcYINMf0x/THwL4I7vyZO1E0NMf0x/T//QE",
    "0VFDuvKhUVG68qIF+QFUEGT5EPKj+AAkpMjLH1JAyx9SMMv/UhD0AMntVPgPAdMHIcAAn2xRkyDXSpbTB9QC+wDo",
    "MOAhwAHjACHAAuMAAcADkTDjDQOkyMsfEssfy/8QERITAubQAdDTAyFxsJJfBOAi10nBIJJfBOAC0x8hghBwbHVn",
    "vSKCEGRzdHK9sJJfBeAD+kAwIPpEAcjKB8v/ydDtRNCBAUDXIfQEMFyBAQj0Cm+hMbOSXwfgBdM/yCWCEHBsdWe6",
    "kjgw4w0DghBkc3RyupJfBuMNBgcCASAICQB4AfoA9AQw+CdvIjBQCqEhvvLgUIIQcGx1Z4MesXCAGFAEywUmzxZY",
    "+gIZ9ADLaRfLH1Jgyz8gyYBA+wAGAIpQBIEBCPRZMO1E0IEBQNcgyAHPFvQAye1UAXKwjiOCEGRzdHKDHrFwgBhQ",
    "BcsFUAPPFiP6AhPLassfyz/JgED7AJJfA+ICASAKCwBZvSQrb2omhAgKBrkPoCGEcNQICEekk30pkQzmkD6f+YN4",
    "EoAbeBAUiYcVnzGEAgFYDA0AEbjJftRNDXCx+AA9sp37UTQgQFA1yH0BDACyMoHy//J0AGBAQj0Cm+hMYAIBIA4P",
    "ABmtznaiaEAga5Drhf/AABmvHfaiaEAQa5DrhY/AAG7SB/oA1NQi+QAFyMoHFcv/ydB3dIAYyMsFywIizxZQBfoC",
    "FMtrEszMyXP7AMhAFIEBCPRR8qcCAHCBAQjXGPoA0z/IVCBHgQEI9FHyp4IQbm90ZXB0gBjIywXLAlAGzxZQBPoC",
    "FMtqEssfyz/Jc/sAAgBsgQEI1xj6ANM/MFIkgQEI9Fnyp4IQZHN0cnB0gBjIywXLAlAFzxZQA/oCE8tqyx8Syz/J",
    "c/sAAAr0AMntVA==",
);

/// The wallet v5r1 (W5) code, as a hex bag of cells: from ton-org/ton,
/// `src/wallets/v5r1/WalletContractV5R1.ts` at commit
/// 311dc3313dd31e44781551b398b92256518b2c61, which takes it from
/// ton-blockchain/wallet-contract-v5 `build/wallet_v5.compiled.json` at
/// commit 4fab977f4fae3a37c1aac216ed2b7e611a9bc2af.
pub const WALLET_V5R1_CODE_BOC_HEX: &str = concat!(
    "b5ee9c7241021401000281000114ff00f4a413f4bcf2c80b01020120020d020148030402dcd020d749c12091",
    "5b8f6320d70b1f2082106578746ebd21821073696e74bdb0925f03e082106578746eba8eb48020d72101d074",
    "d721fa4030fa44f828fa443058bd915be0ed44d0810141d721f4058307f40e6fa1319130e18040d721707fdb",
    "3ce03120d749810280b99130e070e2100f020120050c020120060902016e07080019adce76a2684020eb90eb",
    "85ffc00019af1df6a2684010eb90eb858fc00201480a0b0017b325fb51341c75c875c2c7e00011b262fb5134",
    "35c280200019be5f0f6a2684080a0eb90fa02c0102f20e011e20d70b1f82107369676ebaf2e08a7f0f01e68e",
    "f0eda2edfb218308d722028308d723208020d721d31fd31fd31fed44d0d200d31f20d31fd3ffd70a000af901",
    "40ccf9109a28945f0adb31e1f2c087df02b35007b0f2d0845125baf2e0855036baf2e086f823bbf2d0882292",
    "f800de01a47fc8ca00cb1f01cf16c9ed542092f80fde70db3cd81003f6eda2edfb02f404216e926c218e4c02",
    "21d73930709421c700b38e2d01d72820761e436c20d749c008f2e09320d74ac002f2e09320d71d06c712c200",
    "5230b0f2d089d74cd7393001a4e86c128407bbf2e093d74ac000f2e093ed55e2d20001c000915be0ebd72c08",
    "142091709601d72c081c12e25210b1e30f20d74a111213009601fa4001fa44f828fa443058baf2e091ed44d0",
    "810141d718f405049d7fc8ca0040048307f453f2e08b8e14038307f45bf2e08c22d70a00216e01b3b0f2d090",
    "e2c85003cf1612f400c9ed54007230d72c08248e2d21f2e092d200ed44d0d2005113baf2d08f54503091319c",
    "01810140d721d70a00f2e08ee2c8ca0058cf16c9ed5493f2c08de20010935bdb31e1d74cd0b4d6c35e",
);

/// The default v4 `subwallet_id` in the basechain (the workchain is
/// added to it).
pub const V4_DEFAULT_SUBWALLET_ID: u32 = 698_983_191;
/// The global id of the mainnet, from which v5r1 wallet ids derive.
pub const MAINNET_GLOBAL_ID: i32 = -239;
/// The global id of the testnet.
pub const TESTNET_GLOBAL_ID: i32 = -3;
/// The op code of a v5r1 request signed for an external message
/// (`"sign"`).
pub const V5R1_OP_SIGNED_EXTERNAL: u32 = 0x7369_676e;
/// The op code of a v5r1 request signed for an internal message
/// (`"sint"`).
pub const V5R1_OP_SIGNED_INTERNAL: u32 = 0x7369_6e74;
/// The op code of a v5r1 request from one of its extensions (`"extn"`).
pub const V5R1_OP_EXTENSION_ACTION: u32 = 0x6578_746e;
/// The tag of an `action_send_msg` out action.
pub const ACTION_SEND_MSG: u32 = 0x0ec3_c86d;
/// The tag of the v5r1 extended action adding an extension.
pub const ACTION_ADD_EXTENSION: u8 = 0x02;
/// The tag of the v5r1 extended action removing an extension.
pub const ACTION_REMOVE_EXTENSION: u8 = 0x03;
/// The tag of the v5r1 extended action allowing or forbidding signatures.
pub const ACTION_SET_SIGNATURE_ALLOWED: u8 = 0x04;

/// Send mode `+1`: pay the forwarding fees from the wallet's balance,
/// apart from the value.
pub const SEND_MODE_PAY_GAS_SEPARATELY: u8 = 1;
/// Send mode `+2`: ignore errors in this message (it is skipped, the
/// others are still sent).
pub const SEND_MODE_IGNORE_ERRORS: u8 = 2;
/// Send mode `+32`: destroy the account if its balance reaches zero.
pub const SEND_MODE_DESTROY_IF_ZERO: u8 = 32;
/// Send mode `+64`: carry the rest of the inbound message's value.
pub const SEND_MODE_CARRY_ALL_REMAINING_INCOMING_VALUE: u8 = 64;
/// Send mode `+128`: carry the whole remaining balance.
pub const SEND_MODE_CARRY_ALL_REMAINING_BALANCE: u8 = 128;

/// The usual mode of a wallet transfer: pay fees separately and ignore
/// errors (`1 + 2`).
pub const SEND_MODE_DEFAULT: u8 = SEND_MODE_PAY_GAS_SEPARATELY | SEND_MODE_IGNORE_ERRORS;

fn decode_hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|p| {
            let v = |c: u8| match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => unreachable!("lowercase hex constant"),
            };
            v(p[0]) << 4 | v(p[1])
        })
        .collect()
}

/// The wallet v4r2 code cell.
pub fn wallet_v4r2_code() -> Cell {
    Cell::from_boc_base64(WALLET_V4R2_CODE_BOC).expect("valid constant")
}

/// The wallet v5r1 code cell.
pub fn wallet_v5r1_code() -> Cell {
    Cell::from_boc(&decode_hex(WALLET_V5R1_CODE_BOC_HEX)).expect("valid constant")
}

/// An internal message for a wallet to send, with its send mode.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct SendMessage {
    /// The send mode (`SEND_MODE_*` flags).
    pub mode: u8,
    /// The internal message cell (`MessageRelaxed`).
    pub message: Cell,
}

impl SendMessage {
    /// A message cell to send with `mode`.
    pub fn new(mode: u8, message: Cell) -> Self {
        SendMessage { mode, message }
    }

    /// An [`InternalMessage`] to send with `mode`.
    pub fn internal(mode: u8, message: &InternalMessage) -> Result<Self, Error> {
        Ok(SendMessage {
            mode,
            message: message.to_cell()?,
        })
    }
}

/// A wallet request before its signature: the cell to sign, and where the
/// signature goes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UnsignedBody {
    signing: Cell,
    signature_at_tail: bool,
}

impl UnsignedBody {
    /// The request cell the signature covers.
    pub fn signing_cell(&self) -> &Cell {
        &self.signing
    }

    /// The hash the ed25519 signature is over (the request cell's hash).
    pub fn signing_hash(&self) -> [u8; 32] {
        self.signing.hash()
    }

    /// The body with `signature` (of [`signing_hash`](Self::signing_hash))
    /// in its place.
    pub fn with_signature(&self, signature: &[u8; 64]) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        if self.signature_at_tail {
            b.store_cell(&self.signing)?.store_bytes(signature)?;
        } else {
            b.store_bytes(signature)?.store_cell(&self.signing)?;
        }
        b.build()
    }

    /// The body signed with the ed25519 `seed` (the 32-byte private key).
    pub fn sign(&self, seed: &[u8; 32]) -> Result<Cell, Error> {
        self.with_signature(&ed25519::sign(seed, &self.signing_hash()))
    }

    /// Whether `body` carries a valid signature of this request by
    /// `public_key`.
    pub fn verify(&self, body: &Cell, public_key: &[u8; 32]) -> bool {
        let mut s = body.parse();
        let sig = if self.signature_at_tail {
            if s.remaining_bits() < 512 {
                return false;
            }
            let skip = s.remaining_bits() - 512;
            if s.skip_bits(skip).is_err() {
                return false;
            }
            s.load_array::<64>()
        } else {
            s.load_array::<64>()
        };
        let Ok(sig) = sig else { return false };
        matches!(self.with_signature(&sig), Ok(b) if b == *body)
            && ed25519::verify(public_key, &self.signing_hash(), &sig)
    }
}

/// A wallet v4r2.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct WalletV4R2 {
    /// The ed25519 public key.
    pub public_key: [u8; 32],
    /// The workchain.
    pub workchain: i8,
    /// The subwallet id: [`V4_DEFAULT_SUBWALLET_ID`] plus the workchain
    /// by default.
    pub subwallet_id: u32,
}

impl WalletV4R2 {
    /// The default wallet of `public_key` in `workchain`.
    pub fn new(public_key: [u8; 32], workchain: i8) -> Self {
        WalletV4R2 {
            public_key,
            workchain,
            subwallet_id: V4_DEFAULT_SUBWALLET_ID.wrapping_add(workchain as i32 as u32),
        }
    }

    /// The same wallet with another subwallet id.
    pub fn with_subwallet_id(mut self, subwallet_id: u32) -> Self {
        self.subwallet_id = subwallet_id;
        self
    }

    /// The initial data: `seqno = 0`, the subwallet id, the public key and
    /// an empty plugin dictionary.
    pub fn data(&self) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        b.store_uint(0, 32)?
            .store_uint(self.subwallet_id as u128, 32)?
            .store_bytes(&self.public_key)?
            .store_bit(false)?;
        b.build()
    }

    /// The `StateInit`: [`wallet_v4r2_code`] and [`data`](Self::data).
    pub fn state_init(&self) -> Result<StateInit, Error> {
        Ok(StateInit::new(wallet_v4r2_code(), self.data()?))
    }

    /// The wallet's address.
    pub fn address(&self) -> Result<Address, Error> {
        self.state_init()?.address(self.workchain)
    }

    /// A transfer request (op 0) of up to four messages, valid until the
    /// unix time `valid_until`, for the wallet's current `seqno`. Fails
    /// with [`Error::TooLarge`] for more than four messages.
    pub fn transfer(
        &self,
        seqno: u32,
        valid_until: u32,
        messages: &[SendMessage],
    ) -> Result<UnsignedBody, Error> {
        if messages.len() > 4 {
            return Err(Error::TooLarge);
        }
        let mut b = CellBuilder::new();
        b.store_uint(self.subwallet_id as u128, 32)?
            .store_uint(valid_until as u128, 32)?
            .store_uint(seqno as u128, 32)?
            .store_uint(0, 8)?;
        for m in messages {
            b.store_uint(m.mode as u128, 8)?
                .store_ref(m.message.clone())?;
        }
        Ok(UnsignedBody {
            signing: b.build()?,
            signature_at_tail: false,
        })
    }

    /// The external message carrying a signed `body` to the wallet, with
    /// its `StateInit` if `deploy` (for the first message, while the
    /// wallet is not deployed: seqno 0).
    pub fn external_message(&self, body: Cell, deploy: bool) -> Result<ExternalMessage, Error> {
        let msg = ExternalMessage::new(self.address()?, body);
        Ok(if deploy {
            msg.with_init(self.state_init()?)
        } else {
            msg
        })
    }
}

/// The v5r1 wallet id of a client wallet: the network's global id XOR the
/// context `1 (client) | workchain:int8 | version:uint8 (0 for v5r1) |
/// subwallet_number:uint15`. The default wallet has subwallet number 0
/// (`2147483409`, `0x7fffff11`, on the mainnet basechain). Fails with
/// [`Error::Overflow`] if `subwallet_number` does not fit 15 bits.
pub fn wallet_v5r1_id(global_id: i32, workchain: i8, subwallet_number: u16) -> Result<u32, Error> {
    if subwallet_number >= 1 << 15 {
        return Err(Error::Overflow);
    }
    let context = 1u32 << 31 | (workchain as u8 as u32) << 23 | subwallet_number as u32;
    Ok(global_id as u32 ^ context)
}

/// A wallet v5r1 (W5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct WalletV5R1 {
    /// The ed25519 public key.
    pub public_key: [u8; 32],
    /// The workchain.
    pub workchain: i8,
    /// The wallet id (see [`wallet_v5r1_id`]).
    pub wallet_id: u32,
}

impl WalletV5R1 {
    /// The default wallet of `public_key` in `workchain` of the network
    /// with `global_id` ([`MAINNET_GLOBAL_ID`] or [`TESTNET_GLOBAL_ID`]):
    /// subwallet number 0.
    pub fn new(public_key: [u8; 32], workchain: i8, global_id: i32) -> Self {
        WalletV5R1 {
            public_key,
            workchain,
            wallet_id: wallet_v5r1_id(global_id, workchain, 0).expect("subwallet 0"),
        }
    }

    /// The same wallet with another wallet id.
    pub fn with_wallet_id(mut self, wallet_id: u32) -> Self {
        self.wallet_id = wallet_id;
        self
    }

    /// The initial data: signature auth allowed, `seqno = 0`, the wallet
    /// id, the public key and an empty extension dictionary.
    pub fn data(&self) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        b.store_bit(true)?
            .store_uint(0, 32)?
            .store_uint(self.wallet_id as u128, 32)?
            .store_bytes(&self.public_key)?
            .store_bit(false)?;
        b.build()
    }

    /// The `StateInit`: [`wallet_v5r1_code`] and [`data`](Self::data).
    pub fn state_init(&self) -> Result<StateInit, Error> {
        Ok(StateInit::new(wallet_v5r1_code(), self.data()?))
    }

    /// The wallet's address.
    pub fn address(&self) -> Result<Address, Error> {
        self.state_init()?.address(self.workchain)
    }

    /// A signed-external request sending up to 255 messages (an empty
    /// list is allowed), valid until the unix time `valid_until`, for the
    /// wallet's current `seqno`. Each mode gets [`SEND_MODE_IGNORE_ERRORS`]
    /// added, as the contract requires of external requests. Fails with
    /// [`Error::TooLarge`] for more than 255 messages.
    pub fn transfer(
        &self,
        seqno: u32,
        valid_until: u32,
        messages: &[SendMessage],
    ) -> Result<UnsignedBody, Error> {
        self.request(seqno, valid_until, messages, &[])
    }

    /// A signed-external request with extended actions after the
    /// messages, as [`transfer`](Self::transfer) otherwise. Returns
    /// [`Error::InvalidAddress`] for extensions in another workchain, and
    /// [`Error::UnsupportedField`] for [`ExtendedAction::SetSignatureAllowed`].
    /// Only an extension can change signature mode.
    pub fn request(
        &self,
        seqno: u32,
        valid_until: u32,
        messages: &[SendMessage],
        actions: &[ExtendedAction],
    ) -> Result<UnsignedBody, Error> {
        self.signed_request(
            V5R1_OP_SIGNED_EXTERNAL,
            seqno,
            valid_until,
            messages,
            actions,
        )
    }

    /// A request signed for an internal message to the wallet (from any
    /// sender, which pays its gas): as [`request`](Self::request), but the
    /// send modes are kept as given.
    pub fn internal_request(
        &self,
        seqno: u32,
        valid_until: u32,
        messages: &[SendMessage],
        actions: &[ExtendedAction],
    ) -> Result<UnsignedBody, Error> {
        self.signed_request(
            V5R1_OP_SIGNED_INTERNAL,
            seqno,
            valid_until,
            messages,
            actions,
        )
    }

    fn signed_request(
        &self,
        op: u32,
        seqno: u32,
        valid_until: u32,
        messages: &[SendMessage],
        actions: &[ExtendedAction],
    ) -> Result<UnsignedBody, Error> {
        // Wallet v5 process_actions rejects these requests unconditionally
        // (exit codes 145 and 146), even when the signature is correct.
        for action in actions {
            match action {
                ExtendedAction::AddExtension(a) | ExtendedAction::RemoveExtension(a) => {
                    if a.workchain != self.workchain {
                        return Err(Error::InvalidAddress);
                    }
                }
                ExtendedAction::SetSignatureAllowed(_) => return Err(Error::UnsupportedField),
            }
        }
        let mut b = CellBuilder::new();
        b.store_uint(op as u128, 32)?
            .store_uint(self.wallet_id as u128, 32)?
            .store_uint(valid_until as u128, 32)?
            .store_uint(seqno as u128, 32)?;
        let force = if op == V5R1_OP_SIGNED_EXTERNAL {
            SEND_MODE_IGNORE_ERRORS
        } else {
            0
        };
        store_inner_request(&mut b, messages, actions, force)?;
        Ok(UnsignedBody {
            signing: b.build()?,
            signature_at_tail: true,
        })
    }

    /// The body of an internal message from one of the wallet's extensions
    /// (it needs no signature: the sender is the authority), with the
    /// messages' send modes as given. The caller must supply extensions in
    /// the wallet's workchain and check actions against the wallet's state.
    pub fn extension_request(
        query_id: u64,
        messages: &[SendMessage],
        actions: &[ExtendedAction],
    ) -> Result<Cell, Error> {
        let mut b = CellBuilder::new();
        b.store_uint(V5R1_OP_EXTENSION_ACTION as u128, 32)?
            .store_uint(query_id as u128, 64)?;
        store_inner_request(&mut b, messages, actions, 0)?;
        b.build()
    }

    /// The external message carrying a signed `body` to the wallet, with
    /// its `StateInit` if `deploy` (for the first message, while the
    /// wallet is not deployed: seqno 0).
    pub fn external_message(&self, body: Cell, deploy: bool) -> Result<ExternalMessage, Error> {
        let msg = ExternalMessage::new(self.address()?, body);
        Ok(if deploy {
            msg.with_init(self.state_init()?)
        } else {
            msg
        })
    }
}

/// The address of the jetton wallet of `owner` for the jetton `master`,
/// for jettons built on the reference implementation (ton-blockchain
/// `token-contract`, as most minted with minter.ton.org): the hash of the
/// `StateInit` of `wallet_code` and the data `balance:Coins (0)
/// owner:MsgAddress master:MsgAddress wallet_code:^Cell`, in the
/// basechain.
///
/// A jetton wallet's address cannot in general be computed without chain
/// state: `wallet_code` is the master's (its `get_jetton_data` returns
/// it), and each jetton implementation lays out its wallet data its own
/// way. When in doubt, ask the master (`get_wallet_address`). See
/// [`stablecoin_jetton_wallet_address`] for USDT's layout.
pub fn standard_jetton_wallet_address(
    owner: &Address,
    master: &Address,
    wallet_code: &Cell,
) -> Result<Address, Error> {
    let mut b = CellBuilder::new();
    b.store_coins(0)?
        .store_address(owner)?
        .store_address(master)?
        .store_ref(wallet_code.clone())?;
    StateInit::new(wallet_code.clone(), b.build()?).address(Address::BASECHAIN)
}

/// The address of the jetton wallet of `owner` for the jetton `master`,
/// for jettons built on ton-blockchain `stablecoin-contract` (USDT on
/// TON, and other governed jettons): the hash of the `StateInit` of
/// `wallet_code` (a library cell, as `get_jetton_data` returns it) and
/// the data `status:uint4 (0) balance:Coins (0) owner:MsgAddress
/// master:MsgAddress`, in the basechain. See
/// [`standard_jetton_wallet_address`] for the caveats.
pub fn stablecoin_jetton_wallet_address(
    owner: &Address,
    master: &Address,
    wallet_code: &Cell,
) -> Result<Address, Error> {
    let mut b = CellBuilder::new();
    b.store_uint(0, 4)?
        .store_coins(0)?
        .store_address(owner)?
        .store_address(master)?;
    StateInit::new(wallet_code.clone(), b.build()?).address(Address::BASECHAIN)
}

/// An extended action of a v5r1 request (`ExtendedAction` of the
/// wallet's `types.tlb`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ExtendedAction {
    /// `action_add_ext#02 addr:MsgAddressInt`: add an extension (in the
    /// wallet's workchain).
    AddExtension(Address),
    /// `action_delete_ext#03 addr:MsgAddressInt`: remove an extension.
    RemoveExtension(Address),
    /// `action_set_signature_auth_allowed#04 allowed:(## 1)`: allow or
    /// forbid signed requests (only from an extension).
    SetSignatureAllowed(bool),
}

impl ExtendedAction {
    fn store(&self, b: &mut CellBuilder) -> Result<(), Error> {
        match self {
            ExtendedAction::AddExtension(a) => {
                b.store_uint(ACTION_ADD_EXTENSION as u128, 8)?
                    .store_address(a)?;
            }
            ExtendedAction::RemoveExtension(a) => {
                b.store_uint(ACTION_REMOVE_EXTENSION as u128, 8)?
                    .store_address(a)?;
            }
            ExtendedAction::SetSignatureAllowed(allowed) => {
                b.store_uint(ACTION_SET_SIGNATURE_ALLOWED as u128, 8)?
                    .store_bit(*allowed)?;
            }
        }
        Ok(())
    }

    fn load(s: &mut CellSlice<'_>) -> Result<Self, Error> {
        let tag = s.load_uint(8)? as u8;
        let addr = |s: &mut CellSlice<'_>| s.load_address()?.ok_or(Error::InvalidAddress);
        Ok(match tag {
            ACTION_ADD_EXTENSION => ExtendedAction::AddExtension(addr(s)?),
            ACTION_REMOVE_EXTENSION => ExtendedAction::RemoveExtension(addr(s)?),
            ACTION_SET_SIGNATURE_ALLOWED => ExtendedAction::SetSignatureAllowed(s.load_bit()?),
            _ => return Err(Error::UnsupportedField),
        })
    }
}

/// Appends a v5r1 `InnerRequest`: the messages as a `Maybe ^OutList` (the
/// first message deepest), each mode or-ed with `force_mode`, then
/// `has_other_actions` and the extended actions, the first inline and the
/// rest chained through references (as ton-org/ton's
/// `storeOutListExtendedV5R1`).
pub(super) fn store_inner_request(
    b: &mut CellBuilder,
    messages: &[SendMessage],
    actions: &[ExtendedAction],
    force_mode: u8,
) -> Result<(), Error> {
    if messages.len() > 255 {
        return Err(Error::TooLarge);
    }
    let out_list = if messages.is_empty() {
        None
    } else {
        let mut list = Cell::empty();
        for m in messages {
            let mut c = CellBuilder::new();
            c.store_ref(list)?
                .store_uint(ACTION_SEND_MSG as u128, 32)?
                .store_uint((m.mode | force_mode) as u128, 8)?
                .store_ref(m.message.clone())?;
            list = c.build()?;
        }
        Some(list)
    };
    b.store_maybe_ref(out_list)?;
    let Some((first, rest)) = actions.split_first() else {
        b.store_bit(false)?;
        return Ok(());
    };
    b.store_bit(true)?;
    first.store(b)?;
    let mut tail: Option<Cell> = None;
    for a in rest.iter().rev() {
        let mut c = CellBuilder::new();
        a.store(&mut c)?;
        if let Some(t) = tail.take() {
            c.store_ref(t)?;
        }
        tail = Some(c.build()?);
    }
    if let Some(t) = tail {
        b.store_ref(t)?;
    }
    Ok(())
}

/// Reads a v5r1 `InnerRequest` (the rest of `s`): the messages, in
/// order, and the extended actions.
pub(super) fn load_inner_request(
    s: &mut CellSlice<'_>,
) -> Result<(Vec<SendMessage>, Vec<ExtendedAction>), Error> {
    let mut messages = Vec::new();
    if let Some(list) = s.load_maybe_ref()? {
        let mut c = list;
        loop {
            let mut l = c.parse();
            if l.is_empty() {
                break;
            }
            if messages.len() == 255 {
                return Err(Error::TooLarge);
            }
            let prev = l.load_ref()?;
            if l.load_uint(32)? != ACTION_SEND_MSG as u128 {
                return Err(Error::UnsupportedField);
            }
            let mode = l.load_uint(8)? as u8;
            let message = l.load_ref()?.clone();
            l.end_parse()?;
            messages.push(SendMessage::new(mode, message));
            c = prev;
        }
        if messages.is_empty() {
            return Err(Error::InvalidData);
        }
        messages.reverse();
    }
    let mut actions = Vec::new();
    if s.load_bit()? {
        let mut cur = s.clone();
        loop {
            actions.push(ExtendedAction::load(&mut cur)?);
            if cur.remaining_refs() == 0 {
                break;
            }
            let next = cur.load_ref()?;
            cur.end_parse()?;
            cur = next.parse();
        }
        cur.end_parse()?;
        *s = cur;
    } else {
        s.end_parse()?;
    }
    Ok((messages, actions))
}

/// How a v5r1 request is authorized, with its signed fields.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum V5R1Auth {
    /// A signed request in an external message.
    SignedExternal {
        /// The wallet id.
        wallet_id: u32,
        /// The unix time it expires at.
        valid_until: u32,
        /// The wallet's sequence number it is for.
        seqno: u32,
        /// The ed25519 signature.
        signature: [u8; 64],
    },
    /// A signed request in an internal message.
    SignedInternal {
        /// The wallet id.
        wallet_id: u32,
        /// The unix time it expires at.
        valid_until: u32,
        /// The wallet's sequence number it is for.
        seqno: u32,
        /// The ed25519 signature.
        signature: [u8; 64],
    },
    /// A request from an extension, in an internal message.
    Extension {
        /// Any 64-bit id.
        query_id: u64,
    },
}

/// A v5r1 request body, as read by [`V5R1Request::parse`].
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct V5R1Request {
    /// How it is authorized.
    pub auth: V5R1Auth,
    /// The messages to send, in order.
    pub messages: Vec<SendMessage>,
    /// The extended actions, in order.
    pub actions: Vec<ExtendedAction>,
    unsigned: Option<UnsignedBody>,
}

impl V5R1Request {
    /// Reads a v5r1 request body: signed external, signed internal or
    /// from an extension. Fails with [`Error::InvalidData`] for another op
    /// code, [`Error::UnsupportedField`] for an action the contract does
    /// not take, and [`Error::TrailingData`] for bits after the request.
    pub fn parse(body: &Cell) -> Result<Self, Error> {
        let mut s = body.parse();
        let op = s.load_uint(32)? as u32;
        match op {
            V5R1_OP_EXTENSION_ACTION => {
                let query_id = s.load_uint(64)? as u64;
                let (messages, actions) = load_inner_request(&mut s)?;
                Ok(V5R1Request {
                    auth: V5R1Auth::Extension { query_id },
                    messages,
                    actions,
                    unsigned: None,
                })
            }
            V5R1_OP_SIGNED_EXTERNAL | V5R1_OP_SIGNED_INTERNAL => {
                // the signature is the last 512 bits of the root cell
                let n = body
                    .bit_len()
                    .checked_sub(512)
                    .ok_or(Error::UnexpectedEof)?;
                let mut sig = body.parse();
                sig.skip_bits(n)?;
                let signature = sig.load_array::<64>()?;
                let mut b = CellBuilder::new();
                b.store_bits(body.data(), n)?;
                for r in body.refs() {
                    b.store_ref(r.clone())?;
                }
                let signing = b.build()?;
                let mut s = signing.parse();
                s.skip_bits(32)?;
                let wallet_id = s.load_uint(32)? as u32;
                let valid_until = s.load_uint(32)? as u32;
                let seqno = s.load_uint(32)? as u32;
                let (messages, actions) = load_inner_request(&mut s)?;
                let auth = if op == V5R1_OP_SIGNED_EXTERNAL {
                    V5R1Auth::SignedExternal {
                        wallet_id,
                        valid_until,
                        seqno,
                        signature,
                    }
                } else {
                    V5R1Auth::SignedInternal {
                        wallet_id,
                        valid_until,
                        seqno,
                        signature,
                    }
                };
                Ok(V5R1Request {
                    auth,
                    messages,
                    actions,
                    unsigned: Some(UnsignedBody {
                        signing,
                        signature_at_tail: true,
                    }),
                })
            }
            _ => Err(Error::InvalidData),
        }
    }

    /// The request without its signature, to check the signature with
    /// ([`UnsignedBody::verify`]); `None` for an extension's request.
    pub fn unsigned_body(&self) -> Option<&UnsignedBody> {
        self.unsigned.as_ref()
    }
}
