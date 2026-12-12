//! Polkadot, Kusama and their Asset Hubs: sr25519 keys, SS58 addresses
//! and signed transfer extrinsics.
//!
//! - [`sr25519`]: schnorrkel signatures over ristretto255 with Merlin
//!   transcripts, keys from a seed (Ed25519-style expansion, as Substrate
//!   expands them), hard and soft derivation. No heap.
//! - [`derive`](mod@derive): derivation junctions (`//hard`, `/soft`), secret URIs
//!   (`phrase//path///password`, as `subkey` reads them), keys from a
//!   BIP-39 mnemonic the Substrate way (PBKDF2 of the *entropy*; phrases
//!   need the `bip39` feature) and the hard derivation of ed25519 and
//!   ECDSA keys, which accounts may also hold.
//! - [`ss58`]: SS58 addresses (prefix 0 Polkadot, 2 Kusama, 42 generic;
//!   one- and two-byte prefixes) of 32-byte [`AccountId32`]s. No heap.
//! - [`extrinsic`]: signed extrinsics of format 4 (and general and bare
//!   extrinsics of format 5) in SCALE: the
//!   `Balances` transfers and Asset Hub's `Assets.transfer` (USDT is asset
//!   1984, USDC 1337), the signed extensions (mortality, nonce, tip or
//!   asset tip, metadata hash, and the signed-only versions and hashes),
//!   the signing payload, signing with any of the three key types,
//!   encoding, decoding and the extrinsic hash. No heap (with `alloc`, a
//!   `Vec` encoding too).
//! - [`scale`]: SCALE compact integers and a strict reader.
//!
#![cfg_attr(feature = "bip39", doc = "```")]
#![cfg_attr(not(feature = "bip39"), doc = "```ignore")]
//! use outscript::polkadot::derive::SecretUri;
//! use outscript::polkadot::extrinsic::*;
//! use outscript::polkadot::ss58::{self, AccountId32};
//!
//! // `//Alice` of the well-known development phrase.
//! let alice = SecretUri::parse("//Alice").unwrap().sr25519(None).unwrap();
//! let account = AccountId32(alice.public_key().to_bytes());
//! assert_eq!(
//!     account.to_ss58(ss58::SUBSTRATE).unwrap().to_string(),
//!     "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
//! );
//!
//! // 1 USDT (6 decimals) on Polkadot Asset Hub, fees in DOT.
//! let bob: ss58::Ss58Address = "14n8ferDrb3uorc5esxHgt2gePPFDTSn4qvxBywVEosejVFL".parse().unwrap();
//! let call = assets_transfer(ASSET_HUB_ASSETS_TRANSFER, USDT_ASSET_ID, &bob.account().into(), 1_000_000);
//! let block = 24_000_000;
//! let era = Era::mortal(64, block);
//! let extra = Extra::new(era, 0, Payment::Asset(None));
//! let block_hash = [0u8; 32]; // the hash of block `era.birth(block)`
//! let additional = Additional::new(2_007_001, 15, POLKADOT_ASSET_HUB_GENESIS, block_hash);
//! let tx = SignedExtrinsic::sign(call.as_bytes(), extra, &additional, &Signer::Sr25519(&alice)).unwrap();
//! assert!(tx.verify(&additional));
//! let mut buf = [0u8; 256];
//! let n = tx.encode_to_slice(&mut buf).unwrap();
//! assert_eq!(SignedExtrinsic::decode(&buf[..n], PaymentKind::Asset).unwrap(), tx);
//! ```

pub use crate::Error;

pub mod derive;
pub mod extrinsic;
mod merlin;
pub mod scale;
pub mod sr25519;
pub mod ss58;

#[cfg(test)]
mod tests;

pub use derive::{DEV_PHRASE, DeriveJunction, SecretUri};
pub use sr25519::{MiniSecretKey, Sr25519Keypair, Sr25519PublicKey};
pub use ss58::{AccountId32, Ss58Address};
