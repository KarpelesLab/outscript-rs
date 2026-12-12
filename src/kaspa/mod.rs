//! Kaspa: addresses, keys, transactions, their ids and hashes, signature
//! hashes, P2PK signing, P2SH multisig, and the script engine.
//!
//! Formats follow rusty-kaspa (`kaspanet/rusty-kaspa`, commit
//! `eb30fc43b56c33662c45cd3d1ee69c35fc652690`):
//!
//! - [`address`]: `kaspa:`, `kaspatest:`, `kaspasim:` and `kaspadev:`
//!   addresses (`crypto/addresses`), with the scripts they stand for
//!   (`crypto/txscript/src/standard.rs`). No heap.
//! - Keys are secp256k1 ([`SecpPrivateKey`]): a P2PK address holds the
//!   x-only (BIP-340) key and is spent with a Schnorr signature, a
//!   P2PK-ECDSA address the compressed key and a 64-byte compact ECDSA
//!   signature ([`p2pk_address`], [`p2pk_ecdsa_address`]).
//! - [`TxRef`]: a transaction borrowing its parts, with its hashing
//!   serialization, id ([`TxRef::id`]), hash ([`TxRef::hash`]), Schnorr and
//!   ECDSA signature hashes for every [`SigHashType`] (with the
//!   [`SigHashReusedValues`] cache), and P2PK signing and verification
//!   (`consensus/core/src/hashing`). No heap.
//! - [`txscript`]: the script engine (`crypto/txscript`): every opcode,
//!   KIP-10 introspection and the covenant opcodes included, under the
//!   script unit budget each input commits to, as the node runs it
//!   ([`TxRef::execute_input`], [`TxRef::verify_inputs`];
//!   [`TxRef::verify_input`] uses it for anything but a standard P2PK
//!   spend); and pay-to-script-hash spends with standard multisig
//!   ([`MultisigScript`]): redeem scripts, signature scripts and signing
//!   ([`TxRef::sign_multisig_input`]). No heap, except for computed stack
//!   elements over 40 bytes.
//! - With `alloc`, `KaspaTx`: an owned transaction, decoded from its hashing
//!   serialization and signed in place; with `serde`, its RPC JSON form.
//!
//! Both transaction versions are covered: version 0, whose inputs commit to
//! a signature operation count, and version 1 (the covenants hard fork),
//! whose inputs commit to a compute budget, whose outputs may carry a
//! covenant binding, and whose id is a BLAKE3 of the payload digest and the
//! rest.
//!
//! ```
//! use outscript::crypto::secp256k1::SecpPrivateKey;
//! use outscript::kaspa::{
//!     self, Outpoint, Prefix, SigHashReusedValues, SigHashType, SpentOutput, TxInputRef,
//!     TxOutputRef, TxRef,
//! };
//!
//! let key = SecpPrivateKey::from_bytes(&[7u8; 32])?;
//! let addr = kaspa::p2pk_address(Prefix::Mainnet, &key);
//! let script = addr.script();
//! let mut buf = [0u8; kaspa::ADDRESS_MAX_LEN];
//! let n = addr.encode_to_slice(&mut buf)?;
//! let text = core::str::from_utf8(&buf[..n]).unwrap();
//! assert!(text.starts_with("kaspa:q"));
//! assert_eq!(text.parse::<kaspa::KaspaAddress>()?, addr);
//!
//! // spend 1 KAS held by that key, paying it back to itself minus a fee
//! let spent = SpentOutput::new(100_000_000, 0, &script);
//! let unsigned = [TxInputRef::new(Outpoint::new([1; 32], 0), &[], u64::MAX, 1)];
//! let outputs = [TxOutputRef::new(99_990_000, 0, &script)];
//! let tx = TxRef::new(0, &unsigned, &outputs);
//! let mut reused = SigHashReusedValues::new();
//! let sig = tx.sign_input(0, &spent, &key, SigHashType::ALL, &mut reused)?;
//!
//! let inputs = [TxInputRef::new(Outpoint::new([1; 32], 0), &sig, u64::MAX, 1)];
//! let signed = TxRef::new(0, &inputs, &outputs);
//! signed.verify_input(0, &spent, &mut SigHashReusedValues::new())?;
//! assert_eq!(signed.id(), tx.id()); // the id leaves out signatures
//! # Ok::<(), outscript::Error>(())
//! ```

pub use crate::Error;
use crate::crypto::secp256k1::SecpPrivateKey;

pub mod address;
#[cfg(feature = "serde")]
mod json;
#[cfg(feature = "alloc")]
mod owned;
#[cfg(test)]
mod script_tests;
#[cfg(test)]
mod tests;
mod tx;
pub mod txscript;

pub use address::{ADDRESS_MAX_LEN, AddressVersion, KaspaAddress, Prefix};
#[cfg(feature = "alloc")]
pub use owned::{KaspaInput, KaspaOutput, KaspaTx, KaspaUtxo, ScriptPublicKey};
pub use tx::{
    CovenantBinding, Hash, MAX_SEQUENCE, Outpoint, SUBNETWORK_ID_COINBASE, SUBNETWORK_ID_NATIVE,
    SUBNETWORK_ID_REGISTRY, SigHashReusedValues, SigHashType, SpentOutput, SubnetworkId,
    TxInputRef, TxOutputRef, TxRef, ecdsa_signature_script, payload_digest,
    schnorr_signature_script,
};
pub use txscript::MultisigScript;

/// The P2PK (Schnorr) address of a key: its x-only public key.
pub fn p2pk_address(prefix: Prefix, key: &SecpPrivateKey) -> KaspaAddress {
    KaspaAddress::p2pk(prefix, &key.xonly_public_key())
}

/// The P2PK-ECDSA address of a key: its compressed public key.
pub fn p2pk_ecdsa_address(prefix: Prefix, key: &SecpPrivateKey) -> KaspaAddress {
    KaspaAddress::p2pk_ecdsa(prefix, &key.public_key().serialize_compressed())
}
