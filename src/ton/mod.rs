//! TON (The Open Network): addresses, cells and bags of cells, wallet v4r2
//! and v5r1 contracts, messages and their hashes, and TON mnemonics.
//!
//! - [`address`]: raw (`0:4f...`) and user-friendly (`EQ...`/`UQ...`)
//!   addresses with their bounceable and testnet flags and CRC16 checksum.
//!   No heap.
//! - [`mnemonic`]: the 24-word TON mnemonic and its ed25519 key
//!   (PBKDF2-HMAC-SHA512, not BIP-39's seed). No heap.
//! - With `alloc`:
//!   - `cell`: cells with their hashes, depths and levels, and the builder
//!     and slice that write and read bits, integers, `Coins`, addresses
//!     and references;
//!   - `boc`: bags of cells (`b5ee9c72`, with or without index and CRC32C);
//!   - `message`: `StateInit`, internal messages (TON transfers with a
//!     comment, TEP-74 jetton transfers), external messages and the
//!     TEP-467 normalized message hash, and the reading of any message
//!     with any address kind (`addr_var`, anycast);
//!   - `wallet`: wallet v4r2 and v5r1 addresses from a public key, and
//!     their signed transfer requests (the first one deploying the wallet);
//!     v5r1 extended actions (extensions, signature mode), its signed
//!     internal and extension requests, and the parsing of its requests.
//!
//! A TON wallet key is an ed25519 key: the private key is the RFC 8032
//! seed of [`crypto::ed25519`](crate::crypto::ed25519).
//!
//! # Transaction hashes
//!
//! A transfer is an external message to the wallet; the hash wallets and
//! explorers show for it before it lands is the message's TEP-467
//! *normalized* hash (`message::normalized_hash`, or
//! `ExternalMessage::normalized_hash`), which, unlike the plain hash of the
//! message cell, does not change when a relay re-packs the message. The
//! transaction it starts has its own hash (the hash of the transaction
//! cell).
//!
#![cfg_attr(feature = "alloc", doc = "```")]
#![cfg_attr(not(feature = "alloc"), doc = "```ignore")]
//! use outscript::crypto::ed25519;
//! use outscript::ton::message::InternalMessage;
//! use outscript::ton::wallet::{self, SendMessage, WalletV5R1};
//! use outscript::ton::{Address, FriendlyAddress};
//!
//! let seed = [7u8; 32];
//! let w = WalletV5R1::new(ed25519::public_from_seed(&seed), 0, wallet::MAINNET_GLOBAL_ID);
//! let addr = w.address()?;
//! let shown = FriendlyAddress::new(addr, false, false).to_string(); // "UQ..."
//! assert_eq!(shown.parse::<Address>()?, addr);
//!
//! let to: Address = "EQAs9VlT6S776tq3unJcP5Ogsj-ELLunLXuOb1EKcOQi4wJB".parse()?;
//! let msg = InternalMessage::new(to, 1_000_000_000, false).with_comment("hello")?;
//! let send = SendMessage::internal(wallet::SEND_MODE_DEFAULT, &msg)?;
//! let body = w.transfer(0, 1_800_000_000, &[send])?.sign(&seed)?;
//! let ext = w.external_message(body, true)?; // seqno 0: deploy
//! let boc = ext.to_cell()?.to_boc_base64(); // for sendBoc
//! let id = ext.normalized_hash()?; // the id explorers show
//! # let _ = (boc, id);
//! # Ok::<(), outscript::Error>(())
//! ```

pub use crate::Error;

pub mod address;
#[cfg(feature = "alloc")]
pub mod boc;
#[cfg(feature = "alloc")]
pub mod cell;
#[cfg(feature = "alloc")]
pub mod message;
pub mod mnemonic;
#[cfg(feature = "alloc")]
pub mod wallet;
pub mod wallet_address;

#[cfg(test)]
mod tests;

pub use address::{Address, FriendlyAddress};
#[cfg(feature = "alloc")]
pub use cell::{Cell, CellBuilder, CellSlice};
