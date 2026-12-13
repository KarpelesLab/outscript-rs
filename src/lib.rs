//! outscript generates potential output scripts for a given public key.
//!
//! It supports Bitcoin and Bitcoin-like cryptocurrency output script formats
//! (P2PKH, P2SH, P2WPKH, P2WSH, P2PK, P2TR, etc.), EVM-based networks (Ethereum
//! and compatible chains), and other blockchains such as Litecoin, Dogecoin,
//! Namecoin, Monacoin, Electraproto, Dash, Bitcoin Cash, Zcash, Tron, Massa,
//! Solana, Cardano, Stellar, the XRP Ledger, Kaspa, the Cosmos SDK chains,
//! Sui, Aptos, TON and Polkadot (with Kusama and the Asset Hubs).
//!
//! This is a Rust port of the Go library `github.com/KarpelesLab/outscript`. All
//! cryptography is provided by the `purecrypto` crate.
//!
//! # Errors
//!
//! Everything in the crate reports failures as [`Error`], which each module
//! re-exports (`psbt::Error`, `btctx::Error` and `outscript::Error` are the
//! same type), so `?` composes across modules. The self-contained codecs
//! ([`base58`], [`base64`], [`bech32`], `bcur`, `bbqr`, `bip39`, `cbor`,
//! `rlp`, `crypto::secp256k1`, `cryptonote` and Solana's compact-u16) keep their own
//! small error types, which convert into [`Error`]; so do the `monero` and
//! `zano` modules.
//!
//! # Secrets
//!
//! `SecpPrivateKey`, `CardanoExtendedKey` and `bip32::ExtendedPrivKey` wipe
//! their key material when dropped, and implement [`crypto::Zeroize`] to scrub it
//! earlier. Signing and derivation wipe the secret-derived buffers they create
//! (nonces, HMAC state, PBKDF2 output), and `CardanoExtendedKey::bytes` and
//! `bip32::ExtendedPrivKey::to_bytes` return a [`crypto::Zeroizing`] buffer.
//! Seeds and key bytes you pass in by reference remain yours to wipe: wrap
//! them in [`crypto::Zeroizing`]. The `bip39`
//! entropy wipes itself, and its seed and `String` mnemonics come in a
//! [`crypto::Zeroizing`] buffer.
//!
//! # Features
//!
//! Chains are opt-in. Each chain feature enables its modules, output-script
//! formats and address codecs, and pulls in only the curve arithmetic it
//! needs from `purecrypto`; all of them are on by default.
//!
//! - `bitcoin`: Bitcoin and Bitcoin-like networks (Litecoin, Dogecoin,
//!   Namecoin, Monacoin, Dash, Bitcoin Cash, Electraproto) — scripts,
//!   addresses, `btcraw`, `psbt`, `taproot` (script trees and control
//!   blocks), `silentpayments` (BIP-352 addresses, sending and scanning),
//!   `musig2` (BIP-327 MuSig2, with BIP-373 PSBT signing),
//!   `btcmessage` (`signmessage`/`verifymessage` signed messages
//!   with BIP-137 headers, and BIP-322 generic signed messages, which sign
//!   and verify with `alloc`), `btcguess`, `BtcAmount`, (with
//!   `alloc`) `BtcTx` and `btcscript` (Bitcoin Core script verification
//!   and Bitcoin Cash's CashVM), and block rewards (`block_reward`,
//!   `cumulative_reward` and historical ranges from previous headers).
//!   Implies `secp256k1`.
//! - `evm`: EIP-55 addresses, `evmraw`, `evmabi`, the fixed-width 256-bit
//!   `U256` and `I256`, `evmmessage` (EIP-191 `personal_sign` and EIP-712
//!   typed data; with `serde`, typed data from its JSON form), and (with
//!   `alloc`) `EvmTx`, dynamic ABI encoding and canonical decoding.
//!   Implies `secp256k1`.
//! - `solana`: addresses, program-derived addresses and (with `alloc`)
//!   `SolanaTx`. Implies `ed25519`.
//! - `cardano`: Shelley addresses, BIP32-Ed25519 derivation and (with
//!   `alloc`) `CardanoTx`. Implies `ed25519`.
//! - `massa`: addresses. Implies `ed25519`.
//! - `zcash`: transparent addresses, `zcashtx` (v5 and v6 transactions:
//!   ids and signature digests, signing, ZIP-317 fees) and, with `alloc`,
//!   `zcash_builder` (whole transactions with transparent and shielded
//!   parts). Implies `secp256k1`.
//! - `tron`: `T...` addresses, Tron signed messages and typed data
//!   (`evmmessage`: TIP-191 `signMessageV2` and TIP-712, with `U256` and
//!   `I256`), and `trontx` (protobuf transactions: TRX, TRC-10 and
//!   smart-contract/TRC-20 calls, ids, signing, parsing). Implies
//!   `secp256k1`.
//! - `stellar`: the `stellar` module — SEP-23 strkeys (`G...`, `S...`,
//!   `M...` and the other key types), SEP-5 keys, transaction hashes and
//!   ed25519 signatures, and (with `alloc`) XDR transaction envelopes
//!   with every classic and Soroban operation, fee bumps and v0 envelopes
//!   included. Implies `ed25519`.
//! - `zcash-sapling`: the `sapling` module — Jubjub, ZIP-32 keys, `zs`
//!   addresses, notes, note encryption and scanning, RedJubjub signatures
//!   and typed Sapling bundles. Implies `zcash`.
//! - `zcash-orchard`: the `orchard` module — Pallas/Vesta, Sinsemilla,
//!   Poseidon, ZIP-32 keys, unified addresses, notes, note encryption and
//!   scanning, RedPallas signatures and typed Orchard bundles. Implies
//!   `zcash`.
//! - `zcash-shielded`: both of the above.
//! - `monero`: the `monero` module — addresses and subaddresses, keys and
//!   mnemonic seeds, view-key scanning, CLSAG, and (with `alloc`)
//!   transaction parsing, Bulletproofs+ and transaction construction.
//!   Implies `cryptonote`.
//! - `zano`: the `zano` module — addresses, wallet keys, output scanning,
//!   and (with `alloc`) transaction serialization, range/asset proofs and
//!   offline signing of unsigned transactions. Implies `cryptonote`.
//! - `xrp`: the `xrp` module — XRP Ledger classic (`r...`) and X-addresses,
//!   family seeds with their secp256k1 and Ed25519 keys, signing, amounts
//!   (XRP, issued currencies, MPTs), and (with `alloc`) `XrpTx`: payments,
//!   checks, escrows, channels, offers, account setup, NFT, AMM and MPT
//!   transactions in the canonical binary form, signing and multi-signing,
//!   transaction ids, and (with `serde`) the `tx_json` form.
//!   Implies `secp256k1` and `ed25519`.
//! - `kaspa`: the `kaspa` module — `kaspa:` addresses (and the testnet,
//!   simnet and devnet prefixes) with their scripts, Schnorr and ECDSA
//!   keys, version 0 and 1 transactions with their ids, hashes and
//!   signature hashes (every hash type), P2PK signing and verification,
//!   and (with `alloc`) `KaspaTx`, its hashing serialization and (with
//!   `serde`) its RPC JSON form. Implies `secp256k1`.
//! - `cosmos`: the `cosmos` module — bech32 account and validator
//!   addresses under any prefix (Cosmos Hub, Osmosis, Noble, Injective,
//!   Ethermint chains, ...) for secp256k1 and Ethermint keys, `SignDoc`
//!   digests, signing and transaction hashes, and (with `alloc`)
//!   protobuf transactions (`MsgSend`, staking, rewards, IBC `MsgTransfer`,
//!   any other message as `Any`) in `SIGN_MODE_DIRECT` and
//!   `SIGN_MODE_LEGACY_AMINO_JSON`. Implies `secp256k1`.
//! - `sui`: the `sui` module — addresses (BLAKE2b-256 of a scheme flag and
//!   a key), SIP-15 `suiprivkey` keys and their SLIP-10 derivation, intent
//!   signing of transactions and personal messages, transaction digests,
//!   and (with `alloc`) BCS `TransactionData` with programmable
//!   transactions, and multisig, zkLogin, ML-DSA-65 and passkey signatures. Implies
//!   `ed25519` (secp256r1 keys sign too, and secp256k1 ones when
//!   `secp256k1` is on).
//! - `aptos`: the `aptos` module — AIP-40 addresses, ed25519 keys with
//!   their SLIP-10 derivation and AIP-80 strings, signing messages and
//!   transaction hashes, and (with `alloc`) BCS `RawTransaction` and
//!   `SignedTransaction` (entry-function, script, multisig and orderless
//!   payloads, multi-agent, fee-payer, multi-key, secp256k1, WebAuthn,
//!   SLH-DSA and keyless authenticators). Implies `ed25519`.
//! - `ton`: the `ton` module — raw and user-friendly TON addresses and TON
//!   mnemonics, and (with `alloc`) cells, bags of cells, messages (comments,
//!   TEP-74 jetton transfers, the TEP-467 normalized hash) and the v4r2 and
//!   v5r1 wallets: addresses from a public key, signed transfers and
//!   deployment. Implies `ed25519`.
//! - `polkadot`: the `polkadot` module — sr25519 (schnorrkel over
//!   ristretto255, Merlin transcripts), hard and soft derivation and secret
//!   URIs, keys from mnemonics the Substrate way (with `bip39`), SS58
//!   addresses, and signed extrinsics (`Balances` and Asset Hub `Assets`
//!   transfers, the signed extensions, sr25519, ed25519 and ECDSA signing,
//!   encoding, decoding, hashes), all without a heap. Implies `ed25519`
//!   and `secp256k1`.
//! - `cryptonote`: what the CryptoNote family shares (the `cryptonote`
//!   module) — Keccak hashing to scalars and points, one-time key derivation,
//!   key images, the varint, the block-wise base58 and the address framing.
//!   Implies `ed25519`.
//! - `bcs` comes with either of the two: BCS (Binary Canonical
//!   Serialization), strict decoding included, and Move type tags.
//! - `secp256k1` / `ed25519`: the raw [`crypto`] helpers and the matching
//!   [`PubKey`] variant, without any chain.
//!
//! So are the transports, which move PSBTs and other payloads between devices
//! as text, usually shown as QR codes (rendering and scanning those is not
//! this crate's business). They need no chain, and are on by default:
//!
//! - `bcur`: Uniform Resources (`ur:crypto-psbt/...`) — bytewords and
//!   single-part URs, and (with `alloc`) multi-part fountain encoding and
//!   decoding.
//! - `bbqr`: BBQr (`B$ZP0500...`) — headers, hex/base32 parts and compression,
//!   and (with `alloc`) splitting and joining.
//!
//! The wallet standards need no chain either, and are on by default:
//!
//! - `bip39`: BIP-39 mnemonics — the English word list, entropy to words and
//!   back with their checksum, and the 64-byte seed (PBKDF2-HMAC-SHA512),
//!   without a heap; with `alloc`, mnemonics as `String`s too.
//! - `bip32`: the `bip32` module — BIP-32 extended keys on secp256k1 (xprv
//!   and xpub, with any version bytes, including SLIP-132's ypub/zpub),
//!   master keys from seeds, private and public child derivation, derivation
//!   paths such as `m/84'/0'/0'/0/5`, fingerprints and the 78-byte and
//!   base58check forms. Implies `secp256k1`. With it comes `bip85`
//!   (deterministic entropy: BIP-39 mnemonics, WIF, xprv and hex from one
//!   root key, and the SHAKE256 DRNG). With `alloc` and `bitcoin`, also
//!   `descriptor`: BIP-380 output script descriptors, with BIP-390
//!   `musig()` keys, BIP-379 miniscript and BIP-392 `sp()` descriptors.
//!
//! With `alloc`, `uri` parses and builds payment request URIs, each scheme
//! with its chain: BIP-21/BIP-321 (`bitcoin`), EIP-681 (`evm`), ZIP-321
//! (`zcash`), `monero:` (`monero`) and Solana Pay (`solana`).
//!
//! Without a feature of their own: [`bip44`] (BIP-44/49/84/86 and CIP-1852
//! paths, SLIP-44 coin types) is always built, and `slip10` (SLIP-10 Ed25519
//! derivation, the Solana/Stellar/Sui/Aptos wallet keys, and curve25519 and
//! NIST P-256) comes with `ed25519`.
//!
//! The runtime environment is selected separately:
//!
//! - `std` (default): implies `alloc`, and adds `std::io` adapters
//!   (`BtcVarInt::read_from`/`write_to`, `BtcTx::read_from`).
//! - `alloc`: the heap API on `no_std` targets with a global allocator —
//!   `Out`/`Script`, the `BtcTx`/`SolanaTx`/`CardanoTx` builders and
//!   parsers, RLP/CBOR. It adds no dependency.
//!
//! One heap extra, on by default, carries the heavier dependencies; it
//! implies `alloc`, and is enabled neither by `std` nor by a chain:
//!
//! - `serde`: serde `Serialize`/`Deserialize` for the JSON forms of `Out`,
//!   `BtcAmount`, `BtcTx` (with its inputs and outputs), `EvmTx`, `U256` and
//!   Zano's `ViewWalletData`. Pulls in serde and serde_json.
//!
//! Off by default, `kzg` (implies `evm` and `alloc`) adds the `kzg` module:
//! KZG commitments and proofs of EIP-4844 blobs and the cell proofs of
//! EIP-7594, on purecrypto's BLS12-381 with Ethereum's trusted setup
//! embedded (390 KiB), and `EvmBlobSidecar`s built from blobs.
//!
//! There is no arbitrary-precision integer crate: the EVM's 256-bit values
//! (`U256`, `I256`) and the field elements used in Bitcoin Cash Schnorr checks are
//! fixed-width integers on purecrypto's `bignum::Uint`, with no heap.
//!
//! With neither `std` nor `alloc` the crate is `no_std` and never allocates. That core
//! offers (for the enabled chains):
//!
//! - [`hash`], [`crypto`] (secp256k1 ECDSA/Schnorr/taproot, Ed25519),
//!   `bip32` (extended keys, derivation, paths and their encodings, into
//!   caller buffers) and `cardano_derive` (BIP32-Ed25519 keys);
//! - output-script generation for every built-in format
//!   ([`generate_script`]), address rendering
//!   ([`encode_address_to_slice`], plus the `cardano` address builders) and
//!   address decoding (`decode_bitcoin_based_address` and friends);
//! - transaction signing: `btcraw` (legacy, BIP-143 and every BIP-341 taproot
//!   sighash, serialization, txid), `taproot` (script trees, merkle roots and
//!   control blocks), `psbt` (BIP-174 creator, updater, signer, combiner,
//!   finalizer and extractor, including taproot script paths, and BIP-373
//!   MuSig2 signing), `musig2` (BIP-327 MuSig2) and `evmraw`
//!   (legacy/EIP-2930/EIP-1559 signing, encoding, hashing and sender
//!   recovery; EIP-7702 authorizations), `zcashtx` (v5/v6 transaction serialization, ZIP-244 ids and
//!   sighashes, signing), `trontx` (protobuf encoding and parsing, ids,
//!   signing, signer recovery), `cosmos` (addresses, `SignDoc` digests,
//!   signing, transaction hashes);
//! - `btcmessage` signed messages: digests, signing, key recovery and
//!   verification against P2PKH, P2WPKH and P2SH-P2WPKH addresses, and the
//!   BIP-322 message hash and transaction ids;
//!   `evmmessage` signed messages (EIP-191 and Tron's TIP-191) and the
//!   EIP-712/TIP-712 typed-data digests;
//! - `cryptonote` (hashing to scalars and points, key derivation, key images,
//!   signatures, varint, base58 and address framing);
//! - `sui` and `aptos` addresses, keys, signing digests and transaction
//!   hashes, and `bcs` encoding into caller buffers;
//! - `solana` keys, program-derived addresses and compact-u16; `evmabi`
//!   selectors, words and ERC-20 calldata; the 256-bit `U256` and `I256`;
//!   `BtcAmount` parsing/formatting; `block_reward` and `cumulative_reward`;
//!   `btcguess` script heuristics;
//! - caller-buffer codecs: [`base58`], [`base64`], [`bech32`] (segwit, CashAddr and generic
//!   bech32), `eip55_to_slice`, [`encode_base58_addr_to_slice`],
//!   [`pushbytes`] and [`BtcVarInt`];
//! - transports, a part at a time: `bcur` bytewords, UR parsing and
//!   single-part URs; `bbqr` headers, parts and compression;
//! - `bip39` mnemonics: entropy to words and back, validation and the seed;
//! - `ton` addresses (raw and user-friendly) and TON mnemonics;
//! - `polkadot` sr25519 keys and signatures, SS58 addresses and signed
//!   extrinsics.

#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

/// The `alloc` items used across the crate, imported by each module that needs
/// them (a `no_std` crate has no implicit `Vec`/`String` prelude).
#[cfg(feature = "alloc")]
mod prelude {
    pub(crate) use alloc::boxed::Box;
    pub(crate) use alloc::string::{String, ToString};
    pub(crate) use alloc::vec::Vec;
    pub(crate) use alloc::{format, vec};
}

pub mod address;
#[cfg(feature = "aptos")]
pub mod aptos;
pub mod base58;
pub mod base64;
#[cfg(feature = "bbqr")]
pub mod bbqr;
#[cfg(any(feature = "sui", feature = "aptos"))]
pub mod bcs;
#[cfg(feature = "bcur")]
pub mod bcur;
pub mod bech32;
#[cfg(feature = "bip32")]
pub mod bip32;
#[cfg(feature = "bip39")]
pub mod bip39;
pub mod bip44;
#[cfg(feature = "bip32")]
pub mod bip85;
#[cfg(feature = "bitcoin")]
pub mod btcguess;
#[cfg(feature = "bitcoin")]
pub mod btcmessage;
#[cfg(feature = "bitcoin")]
pub mod btcraw;
#[cfg(feature = "cardano")]
pub mod cardano;
#[cfg(feature = "cardano")]
pub mod cardano_derive;
#[cfg(feature = "bitcoin")]
pub mod cashtoken;
#[cfg(feature = "cosmos")]
pub mod cosmos;
pub mod crypto;
#[cfg(feature = "cryptonote")]
pub mod cryptonote;
#[cfg(feature = "evm")]
pub mod evmabi;
#[cfg(any(feature = "evm", feature = "tron"))]
pub mod evmmessage;
#[cfg(feature = "evm")]
pub mod evmraw;
pub mod hash;
pub mod inline;
#[cfg(feature = "kaspa")]
pub mod kaspa;
#[cfg(feature = "kzg")]
pub mod kzg;
#[cfg(feature = "massa")]
pub mod massa;
#[cfg(feature = "monero")]
pub mod monero;
#[cfg(feature = "bitcoin")]
pub mod musig2;
#[cfg(feature = "zcash-orchard")]
pub mod orchard;
#[cfg(feature = "polkadot")]
pub mod polkadot;
#[cfg(feature = "bitcoin")]
pub mod psbt;
pub mod pubkey;
pub mod pushbytes;
#[cfg(feature = "zcash-sapling")]
pub mod sapling;
pub mod script;
#[cfg(feature = "bitcoin")]
pub mod silentpayments;
#[cfg(feature = "ed25519")]
pub mod slip10;
#[cfg(feature = "solana")]
pub mod solana;
#[cfg(feature = "solana")]
pub mod solana_addr;
#[cfg(feature = "stellar")]
pub mod stellar;
#[cfg(feature = "sui")]
pub mod sui;
#[cfg(feature = "bitcoin")]
pub mod taproot;
#[cfg(feature = "ton")]
pub mod ton;
#[cfg(feature = "tron")]
pub mod tron;
#[cfg(feature = "tron")]
pub mod trontx;
#[cfg(feature = "xrp")]
pub mod xrp;
#[cfg(feature = "zano")]
pub mod zano;
#[cfg(feature = "zcash")]
pub mod zcash;
#[cfg(all(feature = "alloc", feature = "zcash"))]
pub mod zcash_builder;
#[cfg(feature = "zcash")]
pub mod zcashtx;
#[cfg(all(feature = "alloc", any(feature = "sui", feature = "aptos")))]
mod zkp;

#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub mod btcscript;
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub mod btctx;
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub mod btctxparse;
#[cfg(all(feature = "alloc", feature = "cardano"))]
pub mod cardanotx;
#[cfg(feature = "alloc")]
pub mod cbor;
#[cfg(all(feature = "alloc", feature = "bitcoin", feature = "bip32"))]
pub mod descriptor;
#[cfg(all(feature = "alloc", feature = "evm"))]
pub mod evmtx;
#[cfg(feature = "alloc")]
pub mod insertable;
#[cfg(feature = "alloc")]
pub mod out;
#[cfg(feature = "bitcoin")]
pub mod reward;
#[cfg(feature = "alloc")]
pub mod rlp;
#[cfg(any(feature = "evm", feature = "tron"))]
pub mod u256;
#[cfg(all(
    feature = "alloc",
    any(
        feature = "bitcoin",
        feature = "evm",
        feature = "zcash",
        feature = "monero",
        feature = "solana"
    )
))]
pub mod uri;

#[cfg(feature = "bitcoin")]
mod btcamount;
mod btcvarint;
mod error;
#[cfg(feature = "alloc")]
mod hexstr;
#[cfg(any(
    feature = "bitcoin",
    feature = "evm",
    feature = "zcash",
    feature = "tron"
))]
mod sink;

#[cfg(feature = "aptos")]
pub use address::decode_aptos_address;
#[cfg(feature = "bitcoin")]
pub use address::decode_bitcoin_based_address;
#[cfg(feature = "cosmos")]
pub use address::decode_cosmos_address;
#[cfg(feature = "kaspa")]
pub use address::decode_kaspa_address;
#[cfg(any(feature = "sui", feature = "aptos"))]
pub use address::decode_move_address;
#[cfg(feature = "bitcoin")]
pub use address::decode_mweb_address;
#[cfg(feature = "stellar")]
pub use address::decode_stellar_address;
#[cfg(feature = "sui")]
pub use address::decode_sui_address;
#[cfg(feature = "ton")]
pub use address::decode_ton_address;
#[cfg(feature = "xrp")]
pub use address::decode_xrp_address;
pub use address::{DecodedAddress, encode_address_to_slice, encode_base58_addr_to_slice};
#[cfg(feature = "bitcoin")]
pub use address::{DecodedCashAddr, decode_cashaddr, encode_cashaddr_to_slice};
#[cfg(feature = "evm")]
pub use address::{decode_evm_address, eip55_to_slice};
#[cfg(feature = "bitcoin")]
pub use btcamount::BtcAmount;
pub use crypto::SignerError;
pub use error::Error;

/// A [`Result`](core::result::Result) with this crate's [`Error`].
pub type Result<T> = core::result::Result<T, Error>;
#[cfg(feature = "bitcoin")]
pub use btcguess::{ScriptGuess, guess_in_script, guess_out_script};
pub use btcvarint::BtcVarInt;
#[cfg(feature = "cardano")]
pub use cardano::decode_cardano_address;
#[cfg(feature = "cardano")]
pub use cardano_derive::{
    CARDANO_HARDENED, CardanoExtendedKey, CardanoExtendedPubKey, cardano_harden,
    cardano_icarus_master_key,
};
pub use inline::InlineBytes;
#[cfg(feature = "massa")]
pub use massa::decode_massa_address;
pub use pubkey::PubKey;
pub use pushbytes::{parse_push_bytes, push_bytes_to_slice};
pub use script::{ALL_FORMATS, ScriptBytes, formats_per_network, generate_script};
#[cfg(feature = "solana")]
pub use solana_addr::decode_solana_address;
#[cfg(feature = "tron")]
pub use tron::decode_tron_address;
#[cfg(any(feature = "evm", feature = "tron"))]
pub use u256::{I256, U256};
#[cfg(feature = "zcash")]
pub use zcash::decode_zcash_address;

#[cfg(feature = "alloc")]
pub use address::encode_base58_addr;
#[cfg(all(feature = "alloc", feature = "aptos"))]
pub use address::parse_aptos_address;
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub use address::parse_bitcoin_based_address;
#[cfg(all(feature = "alloc", feature = "cosmos"))]
pub use address::parse_cosmos_address;
#[cfg(all(feature = "alloc", feature = "kaspa"))]
pub use address::parse_kaspa_address;
#[cfg(all(feature = "alloc", any(feature = "sui", feature = "aptos")))]
pub use address::parse_move_address;
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub use address::parse_mweb_address;
#[cfg(all(feature = "alloc", feature = "stellar"))]
pub use address::parse_stellar_address;
#[cfg(all(feature = "alloc", feature = "sui"))]
pub use address::parse_sui_address;
#[cfg(all(feature = "alloc", feature = "ton"))]
pub use address::parse_ton_address;
#[cfg(all(feature = "alloc", feature = "xrp"))]
pub use address::parse_xrp_address;
#[cfg(all(feature = "alloc", feature = "evm"))]
pub use address::{eip55, parse_evm_address};
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub use btcguess::{GuessResult, guess_by_in_script, guess_by_out_script};
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub use btctx::{BtcTx, BtcTxInput, BtcTxOutput, BtcTxSign, Signer};
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub use btctxparse::{BtcInputSig, extract_btc_input_sig};
#[cfg(all(feature = "alloc", feature = "cardano"))]
pub use cardano::{
    cardano_base_address, cardano_enterprise_address, cardano_key_hash, cardano_reward_address,
    parse_cardano_address,
};
#[cfg(all(feature = "alloc", feature = "cardano"))]
pub use cardanotx::{
    CardanoAnchor, CardanoAsset, CardanoCertificate, CardanoCredential, CardanoDrep, CardanoInput,
    CardanoMetadatum, CardanoMint, CardanoNativeScript, CardanoOutput, CardanoParsed,
    CardanoSigner, CardanoTx, CardanoVkeyWitness, CardanoWithdrawal,
};
#[cfg(all(feature = "alloc", feature = "cardano"))]
pub use cardanotx::{
    CardanoBigInt, CardanoBootstrapWitness, CardanoDatum, CardanoExUnits, CardanoGovAction,
    CardanoGovActionId, CardanoOutputExtra, CardanoPlutusData, CardanoPlutusScript,
    CardanoPlutusVersion, CardanoProposal, CardanoRedeemer, CardanoRedeemerFormat,
    CardanoRedeemerTag, CardanoScript, CardanoVote, CardanoVoteChoice, CardanoVoter,
    cardano_language_views, cardano_script_data_hash,
};
#[cfg(all(feature = "alloc", feature = "cardano"))]
pub use cardanotx::{CardanoPoolMetadata, CardanoPoolParams, CardanoRelay};
#[cfg(all(feature = "alloc", feature = "evm"))]
pub use evmabi::{AbiBuffer, AbiValue, decode_abi, decode_evm_call, evm_call};
#[cfg(feature = "evm")]
pub use evmraw::EvmAuthorization;
#[cfg(all(feature = "alloc", feature = "evm"))]
pub use evmraw::EvmTxType;
#[cfg(all(feature = "alloc", feature = "evm"))]
pub use evmtx::{EvmBlobSidecar, EvmTx};
#[cfg(feature = "alloc")]
pub use insertable::{Format, Insertable};
#[cfg(all(feature = "alloc", feature = "massa"))]
pub use massa::parse_massa_address;
#[cfg(all(feature = "alloc", feature = "bitcoin"))]
pub use out::guess_out;
#[cfg(feature = "alloc")]
pub use out::{Out, get_outs};
#[cfg(feature = "alloc")]
pub use pushbytes::push_bytes;
#[cfg(feature = "bitcoin")]
pub use reward::{
    DashSubsidy, block_reward, cumulative_reward, dash_block_reward, dash_reward_with_bits,
    dogecoin_block_reward, dogecoin_reward_with_hashes, reward_in_range,
};
#[cfg(feature = "alloc")]
pub use script::{Script, format_def};
#[cfg(all(feature = "alloc", feature = "solana"))]
pub use solana_addr::parse_solana_address;
#[cfg(all(feature = "alloc", feature = "tron"))]
pub use tron::parse_tron_address;
#[cfg(all(feature = "alloc", feature = "zcash"))]
pub use zcash::parse_zcash_address;

#[cfg(all(
    test,
    feature = "bitcoin",
    feature = "evm",
    feature = "solana",
    feature = "cardano",
    feature = "massa",
    feature = "tron"
))]
mod nostd_tests;

#[cfg(all(
    test,
    feature = "alloc",
    feature = "bitcoin",
    feature = "evm",
    feature = "massa"
))]
mod address_tests;
#[cfg(all(test, feature = "bip32"))]
mod bip32_tests;
#[cfg(all(test, feature = "alloc", feature = "bitcoin"))]
mod btctx_tests;
#[cfg(all(test, feature = "alloc", feature = "cardano"))]
mod cardano_tests;
#[cfg(all(test, feature = "alloc", feature = "solana"))]
mod solana_tests;
#[cfg(all(test, feature = "alloc", feature = "zcash"))]
mod zcash_tests;
