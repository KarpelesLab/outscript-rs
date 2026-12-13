//! Cardano (Shelley/Conway-era) transactions: build, sign and (de)serialize the
//! CBOR wire format expected by the Cardano ledger.
//!
//! ```text
//! transaction = [transaction_body, transaction_witness_set, bool, auxiliary_data/nil]
//! ```
//!
//! A [`CardanoTx`] models:
//!
//! - inputs, ADA/native-asset outputs, the fee, the time-to-live and the
//!   validity interval start;
//! - staking and governance certificates ([`CardanoCertificate`]): stake
//!   registration, deregistration and delegation to a pool, vote delegation
//!   to a DRep (or always abstain / always no confidence), the combined
//!   Conway forms, pool registration ([`CardanoPoolParams`]) and
//!   retirement, DRep and committee certificates;
//! - reward withdrawals ([`CardanoWithdrawal`]);
//! - minting and burning ([`CardanoMint`]), with the minting policies as
//!   native script witnesses ([`CardanoNativeScript`]);
//! - transaction metadata ([`CardanoMetadatum`]), carried in the auxiliary
//!   data and committed to by its hash in the body;
//! - required signers and the network id;
//! - Plutus: collateral, its return and total, reference inputs, the script
//!   data hash, outputs with a datum (hash or inline) and a script reference
//!   ([`CardanoOutputExtra`]), Plutus V1/V2/V3 scripts
//!   ([`CardanoPlutusScript`]), datums and redeemers
//!   ([`CardanoPlutusData`], [`CardanoRedeemer`]) in the witness set;
//! - governance: votes ([`CardanoVote`]) and proposals
//!   ([`CardanoProposal`]), the treasury value and donations;
//! - Ed25519 vkey witnesses, and bootstrap (Byron) witnesses
//!   ([`CardanoBootstrapWitness`]), whose key can be checked against the
//!   Byron address of the output it spends.
//!
//! Scripts are not run: the execution budgets of the redeemers and the fee
//! are the caller's, and so are the cost models the script data hash
//! commits to (see [`CardanoTx::set_script_data_hash`]). Sets
//! (inputs, certificates, required signers, witnesses) are written as plain
//! arrays (the CDDL `set` form without the optional #6.258 tag).
//!
//! # Staking
//!
//! A wallet registers its stake key, delegates it to a pool and its vote to
//! a DRep (here, always abstain) in one transaction, signed by its payment
//! key (for the inputs) and its stake key (for the delegations):
//!
//! ```
//! use outscript::{
//!     CardanoCertificate, CardanoCredential, CardanoDrep, CardanoInput, CardanoOutput,
//!     CardanoTx, CardanoWithdrawal, cardano_base_address, cardano_key_hash,
//!     cardano_reward_address, parse_cardano_address,
//! };
//! use outscript::crypto::ed25519;
//!
//! let (payment, stake) = ([1u8; 32], [2u8; 32]); // Ed25519 seeds
//! let payment_hash = cardano_key_hash(&ed25519::public_from_seed(&payment));
//! let stake_hash = cardano_key_hash(&ed25519::public_from_seed(&stake));
//! let me = cardano_base_address(&payment_hash, &stake_hash, "cardano").unwrap();
//! let me = parse_cardano_address(&me).unwrap().bytes().to_vec();
//! let credential = CardanoCredential::KeyHash(stake_hash);
//!
//! let mut tx = CardanoTx::new(
//!     vec![CardanoInput::new([0x11; 32], 0)],
//!     vec![CardanoOutput::new(me.clone(), 7_800_000)],
//!     200_000,
//! )
//! .with_ttl(150_000_000)
//! .with_certificate(CardanoCertificate::Registration { credential, deposit: 2_000_000 })
//! .with_certificate(CardanoCertificate::StakeDelegation { credential, pool: [0x42; 28] })
//! .with_certificate(CardanoCertificate::VoteDelegation {
//!     credential,
//!     drep: CardanoDrep::AlwaysAbstain,
//! });
//! tx.sign(&[payment, stake]).unwrap();
//! tx.verify().unwrap();
//! let signed = tx.to_bytes().unwrap();
//! assert_eq!(CardanoTx::from_bytes(&signed).unwrap().certificates, tx.certificates);
//!
//! // later, withdraw the rewards (the whole balance of the reward account)
//! let rewards = cardano_reward_address(&stake_hash, "cardano").unwrap();
//! let rewards = parse_cardano_address(&rewards).unwrap().bytes().to_vec();
//! let mut tx = CardanoTx::new(
//!     vec![CardanoInput::new([0x22; 32], 0)],
//!     vec![CardanoOutput::new(me, 6_100_000)],
//!     180_000,
//! )
//! .with_withdrawal(CardanoWithdrawal::new(rewards, 480_000));
//! tx.sign(&[payment, stake]).unwrap();
//! ```
//!
//! Deposits and refunds count in the balance: the inputs and withdrawals
//! must equal the outputs, the fee and the deposits, less the refunds.
//! Neither that nor the protocol parameters (the stake key deposit is
//! 2 ADA on mainnet) are checked here.
//!
//! # Metadata and minting
//!
//! [`CardanoTx::metadata`] goes into the auxiliary data, in its Shelley form
//! (the metadata map), and its blake2b-256 hash into the body. Tokens are
//! minted under a native script policy whose hash is their policy id; the
//! script goes into the witness set, and its keys sign:
//!
//! ```
//! use outscript::{
//!     CardanoAsset, CardanoInput, CardanoMetadatum, CardanoMint, CardanoNativeScript,
//!     CardanoOutput, CardanoTx, cardano_key_hash,
//! };
//! use outscript::crypto::ed25519;
//!
//! let key = [3u8; 32];
//! let policy = CardanoNativeScript::All(vec![
//!     CardanoNativeScript::PubKey(cardano_key_hash(&ed25519::public_from_seed(&key))),
//!     CardanoNativeScript::InvalidHereafter(160_000_000),
//! ]);
//! let policy_id = policy.hash();
//! let mut out = CardanoOutput::new(vec![0x61; 29], 2_000_000);
//! out.assets.push(CardanoAsset { policy_id: policy_id.to_vec(), asset_name: b"Token".to_vec(), amount: 1 });
//! let mut tx = CardanoTx::new(vec![CardanoInput::new([0x33; 32], 1)], vec![out], 190_000)
//!     .with_ttl(150_000_000)
//!     .with_mint(CardanoMint::new(policy_id, *b"Token", 1))
//!     .with_native_script(policy)
//!     .with_metadata(674, CardanoMetadatum::Map(vec![(
//!         CardanoMetadatum::text("msg"),
//!         CardanoMetadatum::List(vec![CardanoMetadatum::text("hello")]),
//!     )]));
//! tx.sign(&[key]).unwrap();
//! let signed = tx.to_bytes().unwrap();
//! ```
//!
//! The transaction is signed by hashing the CBOR-encoded transaction body with
//! blake2b-256 and producing Ed25519 signatures over that 32-byte hash.
//! [`CardanoTx::sign`] takes standard 32-byte Ed25519 seeds; [`CardanoTx::sign_with`]
//! accepts any [`CardanoSigner`], including the BIP32-Ed25519 extended keys used
//! by Cardano HD wallets (see [`crate::cardano_derive`]) and external/HSM signers.
//!
//! # Plutus
//!
//! A transaction spending an output locked by a Plutus script carries the
//! script (or refers to an output holding it), the datum (unless the output
//! holds it inline), a redeemer with its execution budget, collateral, and
//! the script data hash, computed from the cost models of the languages it
//! uses:
//!
//! ```
//! use outscript::{
//!     CardanoExUnits, CardanoInput, CardanoOutput, CardanoPlutusData, CardanoPlutusScript,
//!     CardanoPlutusVersion, CardanoRedeemer, CardanoRedeemerTag, CardanoTx,
//! };
//!
//! let script = CardanoPlutusScript::new(CardanoPlutusVersion::V3, vec![0x46, 0x01, 0x01, 0x00, 0x24, 0x99, 0x01]);
//! let redeemer = CardanoRedeemer::new(
//!     CardanoRedeemerTag::Spend,
//!     0,
//!     &CardanoPlutusData::Constr(0, vec![CardanoPlutusData::int(42)]),
//!     CardanoExUnits::new(14_000, 10_000_000),
//! );
//! let v3_cost_model: Vec<i64> = vec![0; 297]; // from the protocol parameters
//! let mut tx = CardanoTx::new(
//!     vec![CardanoInput::new([0x44; 32], 0)], // the script output
//!     vec![CardanoOutput::new(vec![0x61; 29], 9_000_000)],
//!     300_000,
//! )
//! .with_collateral(CardanoInput::new([0x55; 32], 1))
//! .with_plutus_script(script)
//! .with_redeemer(redeemer);
//! tx.set_script_data_hash(&[(CardanoPlutusVersion::V3, &v3_cost_model)]).unwrap();
//! tx.sign(&[[7u8; 32]]).unwrap(); // the collateral's key
//! let signed = tx.to_bytes().unwrap();
//! ```
//!
//! # Parsed transactions
//!
//! A transaction id is the hash of the body's exact bytes, and those of a
//! transaction made elsewhere need not be the ones this crate would write:
//! integers may not be in shortest form, the map may be ordered differently,
//! and the body may carry fields this crate does not model. So [`CardanoTx::from_bytes`] keeps the original
//! bytes, in [`CardanoTx::parsed`], and [`CardanoTx::hash`],
//! [`CardanoTx::sign`], [`CardanoTx::verify`] and [`CardanoTx::to_bytes`] use
//! them as they are: what is signed is the transaction that was given, and
//! nothing of it is dropped when it is serialized again. See
//! [`CardanoParsed`].
//!
//! Port of `cardanotx.go`.

pub use crate::Error;

use crate::prelude::*;

use alloc::collections::BTreeSet;

use crate::cbor::{Cbor, read_head, scan_item, write_head};
use crate::crypto::SignerError;
use crate::crypto::ed25519;
use crate::hash::blake2b_256;

mod byron;
mod fields;
mod gov;
mod plutus;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_plutus;
#[cfg(test)]
mod tests_pool_bootstrap;

pub use fields::{
    CardanoAnchor, CardanoCertificate, CardanoCredential, CardanoDrep, CardanoMetadatum,
    CardanoMint, CardanoNativeScript, CardanoPoolMetadata, CardanoPoolParams, CardanoRelay,
    CardanoWithdrawal,
};
use fields::{check_unique_keys, metadata_cbor, metadata_from_aux, mint_from_cbor, mint_map};
pub use gov::{
    CardanoGovAction, CardanoGovActionId, CardanoProposal, CardanoVote, CardanoVoteChoice,
    CardanoVoter,
};
pub use plutus::{
    CardanoBigInt, CardanoBootstrapWitness, CardanoDatum, CardanoExUnits, CardanoOutputExtra,
    CardanoPlutusData, CardanoPlutusScript, CardanoPlutusVersion, CardanoRedeemer,
    CardanoRedeemerFormat, CardanoRedeemerTag, CardanoScript, cardano_language_views,
    cardano_script_data_hash,
};

/// References an unspent transaction output being spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardanoInput {
    /// 32-byte id of the transaction that produced the output.
    pub txid: Vec<u8>,
    /// Index of the output within that transaction (0 to 65535).
    pub index: u64,
}

/// A native-token amount within an output (multiasset value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardanoAsset {
    /// 28-byte minting policy id (script hash).
    pub policy_id: Vec<u8>,
    /// 0..32 byte asset name.
    pub asset_name: Vec<u8>,
    /// Positive token amount.
    pub amount: u64,
}

/// A transaction output: a destination address, an ADA amount in lovelace, and
/// optional native tokens. `address` holds the raw address bytes (header byte
/// followed by credentials), as produced by [`crate::out::Out::bytes`] for a
/// parsed Cardano address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardanoOutput {
    /// Raw address bytes (header + credentials).
    pub address: Vec<u8>,
    /// Amount in lovelace.
    pub amount: u64,
    /// Optional native tokens.
    pub assets: Vec<CardanoAsset>,
}

/// Produces an Ed25519 signature over a 32-byte message (the transaction body
/// hash) and exposes the public key it signs with. This lets a [`CardanoTx`] be
/// signed by standard Ed25519 keys, BIP32-Ed25519 extended keys (see
/// [`crate::cardano_derive::CardanoExtendedKey`]), or external signers such as
/// HSMs.
pub trait CardanoSigner {
    /// Returns the 32-byte Ed25519 public key.
    fn cardano_public_key(&self) -> [u8; 32];
    /// Returns a 64-byte Ed25519 signature over `message`.
    fn sign_cardano(&self, message: &[u8]) -> Result<[u8; 64], SignerError>;
}

/// Adapts a standard 32-byte Ed25519 seed to [`CardanoSigner`]. The copied
/// seed is wiped when the adapter is dropped.
struct StdEd25519Signer {
    seed: [u8; 32],
}

impl Drop for StdEd25519Signer {
    fn drop(&mut self) {
        crate::crypto::Zeroize::zeroize(&mut self.seed);
    }
}

impl CardanoSigner for StdEd25519Signer {
    fn cardano_public_key(&self) -> [u8; 32] {
        ed25519::public_from_seed(&self.seed)
    }
    fn sign_cardano(&self, message: &[u8]) -> Result<[u8; 64], SignerError> {
        Ok(ed25519::sign(&self.seed, message))
    }
}

/// An Ed25519 verification-key witness: the 32-byte public key and its 64-byte
/// signature over the transaction body hash.
#[derive(Debug, Clone)]
pub struct CardanoVkeyWitness {
    /// 32-byte Ed25519 public key.
    pub vkey: Vec<u8>,
    /// 64-byte signature over the body hash.
    pub signature: Vec<u8>,
}

/// What a transaction parsed by [`CardanoTx::from_bytes`] keeps of its
/// original bytes: the exact transaction body, and everything else this crate
/// does not model (the other entries of the witness set, the validity flag
/// and the auxiliary data, as they were written).
///
/// While a [`CardanoTx`] has one, its body *is* these bytes: they are what is
/// hashed, signed, verified and serialized, not a re-encoding of the fields
/// of the [`CardanoTx`]. Those fields are then a view of the body, and a
/// partial one:
///
/// - [`extra_body_keys`](Self::extra_body_keys) lists the body fields that
///   have no counterpart in [`CardanoTx`], and those that do but could not
///   be decoded into it (certificates that do not follow the CDDL,
///   auxiliary data holding more than metadata, ...). A wallet showing a
///   transaction for approval must not present the fields as the whole of
///   it when this is not empty.
/// - [`undecoded_witness_keys`](Self::undecoded_witness_keys) does the same
///   for the witness set.
///
/// Changing a field of a parsed transaction (any field of the body, the
/// metadata) does not change its body: the methods that need the body then
/// fail with [`Error::UnsupportedField`] rather than sign or serialize
/// something other than what the fields say, and so does
/// [`CardanoTx::to_bytes`] when the witness-set fields (scripts, datums,
/// redeemers, bootstrap witnesses) were changed. To edit a
/// parsed transaction, set [`CardanoTx::parsed`] to `None` first: the body is
/// then encoded from the fields alone, which drops everything listed above
/// (and the witnesses, made for another body, no longer verify).
///
/// `witnesses` may be changed freely: they are written in place of the vkey
/// witnesses that were parsed, next to the preserved rest of the witness set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardanoParsed {
    /// The transaction body, as it was.
    body: Vec<u8>,
    /// Body map keys other than 0..=3, in body order.
    extra_body_keys: Vec<u64>,
    /// Whether the vkey witnesses were wrapped in the set tag (#6.258).
    vkeys_tagged: bool,
    /// The witness-set entries other than the vkey witnesses (key 0): their
    /// count, and their keys and values as they were.
    extra_witness_count: u64,
    extra_witnesses: Vec<u8>,
    /// The items after the witness set (validity flag, auxiliary data): their
    /// count, and their bytes as they were.
    trailer_count: u64,
    trailer: Vec<u8>,
    /// Where the auxiliary data is in `trailer`, unless it is null or absent.
    aux: Option<core::ops::Range<usize>>,
    /// The metadata the auxiliary data holds, `None` if it holds something
    /// else too.
    metadata: Option<Vec<(u64, CardanoMetadatum)>>,
    /// The witness-set fields, as decoded (empty where they could not be).
    witness_view: WitnessView,
    /// The witness-set keys whose values could not be decoded.
    undecoded_witness_keys: Vec<u64>,
    /// Where the datums (key 4) and the redeemers (key 5) are in
    /// `extra_witnesses`, as they were written: the script data hash is
    /// that of these bytes.
    datums: Option<core::ops::Range<usize>>,
    redeemers: Option<core::ops::Range<usize>>,
}

/// The witness-set fields of a [`CardanoTx`] besides the vkey witnesses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct WitnessView {
    native_scripts: Vec<CardanoNativeScript>,
    bootstrap_witnesses: Vec<CardanoBootstrapWitness>,
    plutus_scripts: Vec<CardanoPlutusScript>,
    datums: Vec<Vec<u8>>,
    redeemers: Vec<CardanoRedeemer>,
    redeemer_format: CardanoRedeemerFormat,
}

impl CardanoParsed {
    /// The exact bytes of the transaction body: what is hashed for the
    /// transaction id and signed.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The keys of the body fields that [`CardanoTx`] does not show, in body
    /// order. These are the fields it does not model (keys the Conway CDDL
    /// does not have, such as 6, the pre-Conway protocol parameter update),
    /// and those it does but that could not be decoded into it: 4 when a
    /// certificate does not follow the CDDL, 7
    /// (the auxiliary data hash) when the auxiliary data holds more than
    /// metadata or does not hash to it, 1 when an output's datum or script
    /// reference is not one this crate writes the same way, 16 likewise for
    /// the collateral return, and any field that does not follow the CDDL.
    pub fn extra_body_keys(&self) -> &[u64] {
        &self.extra_body_keys
    }

    /// The auxiliary data as it was written, `None` if it is null or absent.
    /// Its blake2b-256 hash is the auxiliary data hash of the body (key 7).
    pub fn auxiliary_data(&self) -> Option<&[u8]> {
        self.aux.clone().map(|range| &self.trailer[range])
    }

    /// Whether the witness set has entries other than vkey witnesses (native
    /// or Plutus scripts, datums, redeemers, bootstrap witnesses). They are
    /// preserved on serialization.
    pub fn has_extra_witnesses(&self) -> bool {
        self.extra_witness_count != 0
    }

    /// The keys of the witness-set entries that could not be decoded into
    /// the fields of [`CardanoTx`] (which are then empty for them), in
    /// witness-set order: keys the Conway CDDL does not have, and values
    /// that do not follow it. They are preserved on serialization.
    pub fn undecoded_witness_keys(&self) -> &[u64] {
        &self.undecoded_witness_keys
    }

    /// The datums of the witness set (key 4), as they were written, set tag
    /// included: what the script data hash is of.
    pub fn datums(&self) -> Option<&[u8]> {
        self.datums.clone().map(|r| &self.extra_witnesses[r])
    }

    /// The redeemers of the witness set (key 5), as they were written: what
    /// the script data hash is of.
    pub fn redeemers(&self) -> Option<&[u8]> {
        self.redeemers.clone().map(|r| &self.extra_witnesses[r])
    }
}

/// A Cardano transaction.
///
/// Build one with [`CardanoTx::new`] (and [`CardanoTx::with_ttl`]), or parse
/// one with [`CardanoTx::from_bytes`]. The struct is `#[non_exhaustive]`, so
/// it cannot be written as a struct literal outside this crate and new fields
/// can be added without breaking callers.
///
/// ```
/// use outscript::{CardanoInput, CardanoOutput, CardanoTx};
///
/// let tx = CardanoTx::new(
///     vec![CardanoInput::new([0x11; 32], 0)],              // txid, output index
///     vec![CardanoOutput::new(vec![0x61; 29], 1_000_000)], // address bytes, lovelace
///     170_000,                                             // fee
/// )
/// .with_ttl(41_000_000);
/// assert_eq!(tx.hash().unwrap().len(), 32);
/// ```
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct CardanoTx {
    /// Inputs being spent.
    pub inputs: Vec<CardanoInput>,
    /// Outputs being created.
    pub outputs: Vec<CardanoOutput>,
    /// Fee in lovelace.
    pub fee: u64,
    /// Optional time-to-live (slot); 0 means omit.
    pub ttl: u64,
    /// Ed25519 vkey witnesses.
    pub witnesses: Vec<CardanoVkeyWitness>,
    /// Certificates (body key 4), in order.
    pub certificates: Vec<CardanoCertificate>,
    /// Reward withdrawals (body key 5).
    pub withdrawals: Vec<CardanoWithdrawal>,
    /// The first slot in which the transaction is valid (body key 8), if
    /// any.
    pub validity_start: Option<u64>,
    /// Tokens minted or burned (body key 9).
    pub mint: Vec<CardanoMint>,
    /// Hashes of keys that must sign besides those the inputs, certificates
    /// and withdrawals call for (body key 14), for Plutus scripts to see.
    pub required_signers: Vec<[u8; 28]>,
    /// The network id (body key 15): 1 for mainnet, 0 for the test networks.
    pub network_id: Option<u8>,
    /// Transaction metadata, by label (CIP-10), in the auxiliary data. Its
    /// hash goes into the body (key 7).
    pub metadata: Vec<(u64, CardanoMetadatum)>,
    /// Native scripts in the witness set (key 1): the minting policies of
    /// [`mint`](Self::mint) and the scripts behind script credentials and
    /// addresses the transaction uses.
    pub native_scripts: Vec<CardanoNativeScript>,
    /// The datums and script references of the outputs: the extra at an
    /// index is that of the output at the same index of
    /// [`outputs`](Self::outputs). It may be shorter than the outputs (the
    /// others have none), not longer.
    pub output_extras: Vec<CardanoOutputExtra>,
    /// The script data hash (body key 11): see
    /// [`set_script_data_hash`](Self::set_script_data_hash).
    pub script_data_hash: Option<[u8; 32]>,
    /// Collateral inputs (body key 13), forfeited if a script fails.
    pub collateral: Vec<CardanoInput>,
    /// The output the collateral, less the total collateral, goes to if a
    /// script fails (body key 16).
    pub collateral_return: Option<CardanoOutput>,
    /// The datum, script reference and form of the collateral return.
    pub collateral_return_extra: CardanoOutputExtra,
    /// The collateral forfeited if a script fails (body key 17).
    pub total_collateral: Option<u64>,
    /// Inputs whose outputs scripts see, and whose script references the
    /// transaction uses, without spending them (body key 18).
    pub reference_inputs: Vec<CardanoInput>,
    /// Votes (body key 19).
    pub votes: Vec<CardanoVote>,
    /// Governance proposals (body key 20).
    pub proposals: Vec<CardanoProposal>,
    /// The treasury value the transaction expects (body key 21).
    pub current_treasury_value: Option<u64>,
    /// A donation to the treasury (body key 22), above zero.
    pub donation: Option<u64>,
    /// Bootstrap (Byron address) witnesses (witness-set key 2).
    pub bootstrap_witnesses: Vec<CardanoBootstrapWitness>,
    /// Plutus scripts (witness-set keys 3, 6 and 7, by version).
    pub plutus_scripts: Vec<CardanoPlutusScript>,
    /// Datums (witness-set key 4), each the CBOR of Plutus data as it is
    /// written (see [`CardanoPlutusData::to_bytes`]).
    pub datums: Vec<Vec<u8>>,
    /// Redeemers (witness-set key 5).
    pub redeemers: Vec<CardanoRedeemer>,
    /// How the redeemers are written.
    pub redeemer_format: CardanoRedeemerFormat,
    /// The original bytes of a transaction that was parsed, `None` for one
    /// built from its fields. When set, the body is these bytes and not an
    /// encoding of the fields above: see [`CardanoParsed`].
    pub parsed: Option<CardanoParsed>,
}

impl CardanoInput {
    /// The output `index` of transaction `txid` (32 bytes).
    pub fn new(txid: impl Into<Vec<u8>>, index: u64) -> CardanoInput {
        CardanoInput {
            txid: txid.into(),
            index,
        }
    }
}

impl CardanoOutput {
    /// An ADA-only output: `amount` lovelace to `address` (the raw address
    /// bytes, as [`parse_cardano_address`](crate::parse_cardano_address)
    /// returns them).
    pub fn new(address: impl Into<Vec<u8>>, amount: u64) -> CardanoOutput {
        CardanoOutput {
            address: address.into(),
            amount,
            assets: Vec::new(),
        }
    }
}

impl CardanoTx {
    /// An unsigned transaction spending `inputs` into `outputs` for `fee`
    /// lovelace, without a time-to-live.
    pub fn new(inputs: Vec<CardanoInput>, outputs: Vec<CardanoOutput>, fee: u64) -> CardanoTx {
        CardanoTx {
            inputs,
            outputs,
            fee,
            ..CardanoTx::default()
        }
    }

    /// Sets the time-to-live: the last slot in which the transaction is
    /// valid (0 omits it).
    #[must_use]
    pub fn with_ttl(mut self, ttl: u64) -> CardanoTx {
        self.ttl = ttl;
        self
    }

    /// Sets the validity interval start: the first slot in which the
    /// transaction is valid.
    #[must_use]
    pub fn with_validity_start(mut self, slot: u64) -> CardanoTx {
        self.validity_start = Some(slot);
        self
    }

    /// Appends a certificate.
    #[must_use]
    pub fn with_certificate(mut self, certificate: CardanoCertificate) -> CardanoTx {
        self.certificates.push(certificate);
        self
    }

    /// Appends a reward withdrawal.
    #[must_use]
    pub fn with_withdrawal(mut self, withdrawal: CardanoWithdrawal) -> CardanoTx {
        self.withdrawals.push(withdrawal);
        self
    }

    /// Appends tokens minted or burned.
    #[must_use]
    pub fn with_mint(mut self, mint: CardanoMint) -> CardanoTx {
        self.mint.push(mint);
        self
    }

    /// Appends a native script witness.
    #[must_use]
    pub fn with_native_script(mut self, script: CardanoNativeScript) -> CardanoTx {
        self.native_scripts.push(script);
        self
    }

    /// Appends a metadata entry under `label`.
    #[must_use]
    pub fn with_metadata(mut self, label: u64, value: CardanoMetadatum) -> CardanoTx {
        self.metadata.push((label, value));
        self
    }

    /// Appends a required signer: the hash of a key that must sign.
    #[must_use]
    pub fn with_required_signer(mut self, key_hash: [u8; 28]) -> CardanoTx {
        self.required_signers.push(key_hash);
        self
    }

    /// Sets the network id: 1 for mainnet, 0 for the test networks.
    #[must_use]
    pub fn with_network_id(mut self, network_id: u8) -> CardanoTx {
        self.network_id = Some(network_id);
        self
    }

    /// Sets the datum and script reference of the existing output at `index`.
    /// Returns [`Error::InvalidData`] if the index is out of range, before
    /// growing the extras vector.
    pub fn try_with_output_extra(
        self,
        index: usize,
        extra: CardanoOutputExtra,
    ) -> Result<CardanoTx, Error> {
        if index >= self.outputs.len() {
            return Err(Error::InvalidData);
        }
        Ok(self.with_output_extra(index, extra))
    }

    /// Sets the datum and script reference of the output at `index`.
    /// This grows the extras vector through `index`, even when the output
    /// has yet to be added. Use [`Self::try_with_output_extra`] for indices
    /// supplied at runtime.
    ///
    /// # Panics
    /// Panics when the requested vector length exceeds its capacity limit.
    #[must_use]
    pub fn with_output_extra(mut self, index: usize, extra: CardanoOutputExtra) -> CardanoTx {
        if self.output_extras.len() <= index {
            self.output_extras
                .resize(index + 1, CardanoOutputExtra::default());
        }
        self.output_extras[index] = extra;
        self
    }

    /// Appends a collateral input.
    #[must_use]
    pub fn with_collateral(mut self, input: CardanoInput) -> CardanoTx {
        self.collateral.push(input);
        self
    }

    /// Sets the collateral return output and the total collateral.
    #[must_use]
    pub fn with_collateral_return(mut self, output: CardanoOutput, total: u64) -> CardanoTx {
        self.collateral_return = Some(output);
        self.total_collateral = Some(total);
        self
    }

    /// Appends a reference input.
    #[must_use]
    pub fn with_reference_input(mut self, input: CardanoInput) -> CardanoTx {
        self.reference_inputs.push(input);
        self
    }

    /// Appends a Plutus script witness.
    #[must_use]
    pub fn with_plutus_script(mut self, script: CardanoPlutusScript) -> CardanoTx {
        self.plutus_scripts.push(script);
        self
    }

    /// Appends a datum witness, in its canonical encoding.
    #[must_use]
    pub fn with_datum(mut self, datum: &CardanoPlutusData) -> CardanoTx {
        self.datums.push(datum.to_bytes());
        self
    }

    /// Appends a redeemer.
    #[must_use]
    pub fn with_redeemer(mut self, redeemer: CardanoRedeemer) -> CardanoTx {
        self.redeemers.push(redeemer);
        self
    }

    /// Appends a vote.
    #[must_use]
    pub fn with_vote(mut self, vote: CardanoVote) -> CardanoTx {
        self.votes.push(vote);
        self
    }

    /// Appends a governance proposal.
    #[must_use]
    pub fn with_proposal(mut self, proposal: CardanoProposal) -> CardanoTx {
        self.proposals.push(proposal);
        self
    }

    /// Sets a donation to the treasury, with the treasury value the
    /// transaction expects, if any.
    #[must_use]
    pub fn with_donation(
        mut self,
        donation: u64,
        current_treasury_value: Option<u64>,
    ) -> CardanoTx {
        self.donation = Some(donation);
        self.current_treasury_value = current_treasury_value;
        self
    }

    /// The script data hash of this transaction's redeemers and datums,
    /// with the cost models of the Plutus languages it uses (see
    /// [`cardano_language_views`]): those of the scripts run, whether in the
    /// witness set or in reference inputs and spent outputs, which only the
    /// caller knows. `None` without redeemers or datums.
    ///
    /// The redeemers and datums of a parsed transaction are hashed as they
    /// were written.
    pub fn compute_script_data_hash(
        &self,
        cost_models: &[(CardanoPlutusVersion, &[i64])],
    ) -> Result<Option<[u8; 32]>, Error> {
        let views = cardano_language_views(cost_models)?;
        let (redeemers, datums) = match &self.parsed {
            Some(parsed) => {
                if self.witness_view() != parsed.witness_view {
                    return Err(Error::UnsupportedField);
                }
                (
                    parsed.redeemers().map(<[u8]>::to_vec),
                    parsed.datums().map(<[u8]>::to_vec),
                )
            }
            None => (
                (!self.redeemers.is_empty())
                    .then(|| plutus::redeemers_bytes(&self.redeemers, self.redeemer_format))
                    .transpose()?,
                (!self.datums.is_empty())
                    .then(|| datums_bytes(&self.datums))
                    .transpose()?,
            ),
        };
        Ok(cardano_script_data_hash(
            redeemers.as_deref(),
            datums.as_deref(),
            &views,
        ))
    }

    /// Sets [`script_data_hash`](Self::script_data_hash) to
    /// [`compute_script_data_hash`](Self::compute_script_data_hash). Call it
    /// once the redeemers (with their final budgets) and datums are set,
    /// before signing.
    pub fn set_script_data_hash(
        &mut self,
        cost_models: &[(CardanoPlutusVersion, &[i64])],
    ) -> Result<(), Error> {
        self.script_data_hash = self.compute_script_data_hash(cost_models)?;
        Ok(())
    }

    /// The witness-set fields besides the vkey witnesses.
    fn witness_view(&self) -> WitnessView {
        WitnessView {
            native_scripts: self.native_scripts.clone(),
            bootstrap_witnesses: self.bootstrap_witnesses.clone(),
            plutus_scripts: self.plutus_scripts.clone(),
            datums: self.datums.clone(),
            redeemers: self.redeemers.clone(),
            redeemer_format: self.redeemer_format,
        }
    }

    /// The auxiliary data this transaction carries, as it is written: the
    /// original bytes for a transaction that was parsed, the encoding of
    /// [`metadata`](Self::metadata) for one that was built. `None` without
    /// auxiliary data.
    pub fn auxiliary_data(&self) -> Result<Option<Vec<u8>>, Error> {
        match &self.parsed {
            Some(parsed) => {
                self.check_metadata(parsed)?;
                Ok(parsed.auxiliary_data().map(<[u8]>::to_vec))
            }
            None if self.metadata.is_empty() => Ok(None),
            None => Ok(Some(metadata_cbor(&self.metadata)?.encode())),
        }
    }
}

impl CardanoAsset {
    fn validate(&self) -> Result<(), Error> {
        if self.policy_id.len() != 28 || self.asset_name.len() > 32 {
            return Err(Error::InvalidLength);
        }
        if self.amount == 0 {
            return Err(Error::InvalidAmount);
        }
        Ok(())
    }
}

/// Groups assets by policy id then asset name, summing amounts of duplicates,
/// and builds the CBOR multiasset map `{policy_id => {asset_name => amount}}`.
/// Returns an error if aggregating duplicate `(policy, asset name)` entries
/// overflows `u64`, rather than silently wrapping.
fn multiasset_map(assets: &[CardanoAsset]) -> Result<Cbor, Error> {
    // (policy_id, [(asset_name, amount)]) grouping, built in insertion order;
    // the CBOR encoder applies the canonical key ordering at encode time.
    type Policy = (Vec<u8>, Vec<(Vec<u8>, u64)>);
    let mut policies: Vec<Policy> = Vec::new();
    for a in assets {
        a.validate()?;
        let policy = policies.iter_mut().find(|(p, _)| *p == a.policy_id);
        let names = match policy {
            Some((_, names)) => names,
            None => {
                policies.push((a.policy_id.clone(), Vec::new()));
                &mut policies.last_mut().unwrap().1
            }
        };
        match names.iter_mut().find(|(n, _)| *n == a.asset_name) {
            Some((_, amount)) => {
                *amount = amount.checked_add(a.amount).ok_or(Error::Overflow)?;
            }
            None => names.push((a.asset_name.clone(), a.amount)),
        }
    }
    let entries = policies
        .into_iter()
        .map(|(policy, names)| {
            let inner = names
                .into_iter()
                .map(|(name, amount)| (Cbor::Bytes(name), Cbor::Uint(amount)))
                .collect();
            (Cbor::Bytes(policy), Cbor::Map(inner))
        })
        .collect();
    Ok(Cbor::Map(entries))
}

/// Returns the CBOR value for an output's amount: a bare coin for ADA-only
/// outputs, or `[coin, multiasset]` when native tokens are present.
fn output_value(out: &CardanoOutput) -> Result<Cbor, Error> {
    if out.assets.is_empty() {
        Ok(Cbor::Uint(out.amount))
    } else {
        Ok(Cbor::Array(vec![
            Cbor::Uint(out.amount),
            multiasset_map(&out.assets)?,
        ]))
    }
}

fn validate_inputs(inputs: &[CardanoInput]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for input in inputs {
        if input.txid.len() != 32 {
            return Err(Error::InvalidLength);
        }
        if input.index > u16::MAX as u64 {
            return Err(Error::Overflow);
        }
        if !seen.insert((&input.txid, input.index)) {
            return Err(Error::DuplicateKey);
        }
    }
    Ok(())
}

/// The inputs as an array, each `[txid, index]`.
fn inputs_cbor(inputs: &[CardanoInput]) -> Result<Cbor, Error> {
    validate_inputs(inputs)?;
    let mut items = Vec::with_capacity(inputs.len());
    for input in inputs {
        items.push(Cbor::Array(vec![
            Cbor::Bytes(input.txid.clone()),
            Cbor::Uint(input.index),
        ]));
    }
    Ok(Cbor::Array(items))
}

fn inputs_from_cbor(c: &Cbor) -> Result<Vec<CardanoInput>, Error> {
    let mut inputs = Vec::new();
    for item in c.as_array().ok_or(Error::InvalidData)? {
        let Some([txid, index]) = item.as_array() else {
            return Err(Error::InvalidData);
        };
        inputs.push(CardanoInput {
            txid: txid.as_bytes().ok_or(Error::InvalidData)?.to_vec(),
            index: index.as_uint().ok_or(Error::InvalidData)?,
        });
    }
    validate_inputs(&inputs)?;
    Ok(inputs)
}

/// An output: `[address, value]`, or the map form when it has a datum or a
/// script reference.
fn output_cbor(out: &CardanoOutput, extra: Option<&CardanoOutputExtra>) -> Result<Cbor, Error> {
    if out.address.is_empty() {
        return Err(Error::EmptyAddress);
    }
    let address = Cbor::Bytes(out.address.clone());
    match extra.filter(|e| !e.is_empty()) {
        None => Ok(Cbor::Array(vec![address, output_value(out)?])),
        Some(extra) if !extra.needs_map() => {
            let mut fields = vec![address, output_value(out)?];
            if let Some(datum) = &extra.datum {
                fields.push(Cbor::Bytes(datum.hash().to_vec()));
            }
            Ok(Cbor::Array(fields))
        }
        Some(extra) => {
            let mut entries = vec![
                (Cbor::Uint(0), address),
                (Cbor::Uint(1), output_value(out)?),
            ];
            if let Some(CardanoDatum::Inline(bytes)) = &extra.datum {
                check_one_item(bytes)?;
            }
            entries.extend(extra.entries());
            Ok(Cbor::Map(entries))
        }
    }
}

/// Fails unless `bytes` is one CBOR item, to be written verbatim.
fn check_one_item(bytes: &[u8]) -> Result<(), Error> {
    let mut pos = 0;
    scan_item(bytes, &mut pos).map_err(Error::from)?;
    if pos != bytes.len() {
        return Err(Error::TrailingData);
    }
    Ok(())
}

/// The datums of a witness set, as an array of the data as written.
fn datums_bytes(datums: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    write_head(&mut out, 4, datums.len() as u64);
    for datum in datums {
        check_one_item(datum)?;
        out.extend_from_slice(datum);
    }
    Ok(out)
}

/// The extras, but for the empty ones at the end.
fn trimmed_extras(extras: &[CardanoOutputExtra]) -> &[CardanoOutputExtra] {
    let len = extras
        .iter()
        .rposition(|e| !e.is_empty())
        .map_or(0, |i| i + 1);
    &extras[..len]
}

impl CardanoTx {
    /// Builds the transaction_body as an integer-keyed CBOR map.
    fn body_map(&self) -> Result<Cbor, Error> {
        if self.inputs.is_empty() {
            return Err(Error::NoInputs);
        }
        if self.outputs.is_empty() {
            return Err(Error::NoOutputs);
        }

        let inputs = inputs_cbor(&self.inputs)?;
        if self.output_extras.len() > self.outputs.len() {
            return Err(Error::InvalidData);
        }
        let mut outputs = Vec::with_capacity(self.outputs.len());
        for (i, out) in self.outputs.iter().enumerate() {
            outputs.push(output_cbor(out, self.output_extras.get(i))?);
        }

        let mut entries = vec![
            (Cbor::Uint(0), inputs),
            (Cbor::Uint(1), Cbor::Array(outputs)),
            (Cbor::Uint(2), Cbor::Uint(self.fee)),
        ];
        if self.ttl != 0 {
            entries.push((Cbor::Uint(3), Cbor::Uint(self.ttl)));
        }
        if !self.certificates.is_empty() {
            let certificates = self
                .certificates
                .iter()
                .map(CardanoCertificate::to_cbor)
                .collect::<Result<_, _>>()?;
            entries.push((Cbor::Uint(4), Cbor::Array(certificates)));
        }
        if !self.withdrawals.is_empty() {
            let mut withdrawals = Vec::with_capacity(self.withdrawals.len());
            for w in &self.withdrawals {
                if w.reward_address.is_empty() {
                    return Err(Error::EmptyAddress);
                }
                withdrawals.push((Cbor::Bytes(w.reward_address.clone()), Cbor::Uint(w.amount)));
            }
            check_unique_keys(&withdrawals)?;
            entries.push((Cbor::Uint(5), Cbor::Map(withdrawals)));
        }
        if let Some(aux) = self.auxiliary_data()? {
            entries.push((Cbor::Uint(7), Cbor::Bytes(blake2b_256(&aux).to_vec())));
        }
        if let Some(slot) = self.validity_start {
            entries.push((Cbor::Uint(8), Cbor::Uint(slot)));
        }
        if !self.mint.is_empty() {
            entries.push((Cbor::Uint(9), mint_map(&self.mint)?));
        }
        if !self.required_signers.is_empty() {
            let signers = self
                .required_signers
                .iter()
                .map(|h| Cbor::Bytes(h.to_vec()))
                .collect();
            entries.push((Cbor::Uint(14), Cbor::Array(signers)));
        }
        if let Some(id) = self.network_id {
            if id > 1 {
                return Err(Error::UnsupportedNetwork);
            }
            entries.push((Cbor::Uint(15), Cbor::Uint(id.into())));
        }
        if let Some(hash) = self.script_data_hash {
            entries.push((Cbor::Uint(11), Cbor::Bytes(hash.to_vec())));
        }
        if !self.collateral.is_empty() {
            entries.push((Cbor::Uint(13), inputs_cbor(&self.collateral)?));
        }
        if let Some(out) = &self.collateral_return {
            entries.push((
                Cbor::Uint(16),
                output_cbor(out, Some(&self.collateral_return_extra))?,
            ));
        }
        if let Some(total) = self.total_collateral {
            entries.push((Cbor::Uint(17), Cbor::Uint(total)));
        }
        if !self.reference_inputs.is_empty() {
            entries.push((Cbor::Uint(18), inputs_cbor(&self.reference_inputs)?));
        }
        if !self.votes.is_empty() {
            entries.push((Cbor::Uint(19), gov::votes_cbor(&self.votes)?));
        }
        if !self.proposals.is_empty() {
            let proposals = self
                .proposals
                .iter()
                .map(CardanoProposal::to_cbor)
                .collect::<Result<_, _>>()?;
            entries.push((Cbor::Uint(20), Cbor::Array(proposals)));
        }
        if let Some(value) = self.current_treasury_value {
            entries.push((Cbor::Uint(21), Cbor::Uint(value)));
        }
        match self.donation {
            Some(0) => return Err(Error::InvalidData),
            Some(donation) => entries.push((Cbor::Uint(22), Cbor::Uint(donation))),
            None => {}
        }
        Ok(Cbor::Map(entries))
    }

    /// Fails with [`Error::UnsupportedField`] unless the metadata is that of
    /// the parsed auxiliary data.
    fn check_metadata(&self, parsed: &CardanoParsed) -> Result<(), Error> {
        if parsed.metadata.as_deref().unwrap_or_default() != self.metadata {
            return Err(Error::UnsupportedField);
        }
        Ok(())
    }

    /// Returns the CBOR encoding of the transaction body: the canonical
    /// encoding of the fields for a transaction that was built, the original
    /// bytes for one that was parsed (see [`CardanoParsed`]).
    ///
    /// Fails with [`Error::UnsupportedField`] if a field of a parsed
    /// transaction was changed (other than the witnesses and the native
    /// scripts), as the original body no longer says what it does.
    pub fn body_bytes(&self) -> Result<Vec<u8>, Error> {
        let Some(parsed) = &self.parsed else {
            return Ok(self.body_map()?.encode());
        };
        let body = parse_body(&parsed.body)?;
        if body.inputs != self.inputs
            || body.outputs != self.outputs
            || body.fee != self.fee
            || body.ttl != self.ttl
            || body.certificates != self.certificates
            || body.withdrawals != self.withdrawals
            || body.validity_start != self.validity_start
            || body.mint != self.mint
            || body.required_signers != self.required_signers
            || body.network_id != self.network_id
            || trimmed_extras(&body.output_extras) != trimmed_extras(&self.output_extras)
            || body.script_data_hash != self.script_data_hash
            || body.collateral != self.collateral
            || body.collateral_return != self.collateral_return
            || body.collateral_return_extra != self.collateral_return_extra
            || body.total_collateral != self.total_collateral
            || body.reference_inputs != self.reference_inputs
            || body.votes != self.votes
            || body.proposals != self.proposals
            || body.current_treasury_value != self.current_treasury_value
            || body.donation != self.donation
        {
            return Err(Error::UnsupportedField);
        }
        self.check_metadata(parsed)?;
        Ok(parsed.body.clone())
    }

    /// Returns the 32-byte blake2b-256 hash of the transaction body, which is
    /// the digest Ed25519 witnesses sign and also the transaction id.
    pub fn sign_bytes(&self) -> Result<[u8; 32], Error> {
        Ok(blake2b_256(&self.body_bytes()?))
    }

    /// Returns the transaction id: the blake2b-256 hash of the transaction body.
    pub fn hash(&self) -> Result<[u8; 32], Error> {
        self.sign_bytes()
    }

    /// Signs the transaction body with each provided 32-byte standard Ed25519
    /// seed, appending a vkey witness for each. Existing witnesses are preserved.
    /// For BIP32-Ed25519 extended keys or external signers, use
    /// [`CardanoTx::sign_with`].
    pub fn sign(&mut self, seeds: &[[u8; 32]]) -> Result<(), Error> {
        let signers: Vec<StdEd25519Signer> = seeds
            .iter()
            .map(|&seed| StdEd25519Signer { seed })
            .collect();
        let refs: Vec<&dyn CardanoSigner> =
            signers.iter().map(|s| s as &dyn CardanoSigner).collect();
        self.sign_with(&refs)
    }

    /// Signs the transaction body with each provided [`CardanoSigner`], appending
    /// a vkey witness for each. If a signer fails, the witnesses are unchanged.
    pub fn sign_with(&mut self, signers: &[&dyn CardanoSigner]) -> Result<(), Error> {
        let digest = self.sign_bytes()?;
        let mut witnesses = Vec::with_capacity(signers.len());
        for signer in signers {
            let pub_key = signer.cardano_public_key();
            let sig = signer.sign_cardano(&digest).map_err(|_| Error::Signer)?;
            witnesses.push(CardanoVkeyWitness {
                vkey: pub_key.to_vec(),
                signature: sig.to_vec(),
            });
        }
        self.witnesses.extend(witnesses);
        Ok(())
    }

    /// Appends a pre-computed vkey witness (32-byte public key, 64-byte
    /// signature over [`CardanoTx::sign_bytes`]). For external/hardware signers.
    pub fn add_witness(&mut self, vkey: &[u8], signature: &[u8]) -> Result<(), Error> {
        if vkey.len() != 32 {
            return Err(Error::InvalidLength);
        }
        if signature.len() != 64 {
            return Err(Error::InvalidLength);
        }
        self.witnesses.push(CardanoVkeyWitness {
            vkey: vkey.to_vec(),
            signature: signature.to_vec(),
        });
        Ok(())
    }

    /// Verifies every vkey witness signature, then every bootstrap witness
    /// signature, against the transaction body digest. A signature that
    /// does not verify fails with [`Error::SignatureVerification`]: the
    /// index of the vkey witness, or for a bootstrap witness the number of
    /// vkey witnesses plus its index.
    ///
    /// That a bootstrap witness is for the Byron address of the output it
    /// spends is not checked, as the outputs spent are not in the
    /// transaction: see [`CardanoBootstrapWitness::check_byron_address`].
    pub fn verify(&self) -> Result<(), Error> {
        let digest = self.sign_bytes()?;
        for (i, w) in self.witnesses.iter().enumerate() {
            if w.vkey.len() != 32 {
                return Err(Error::InvalidLength);
            }
            if w.signature.len() != 64 {
                return Err(Error::InvalidLength);
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&w.vkey);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&w.signature);
            if !ed25519::verify(&pk, &digest, &sig) {
                return Err(Error::SignatureVerification(i));
            }
        }
        for (i, w) in self.bootstrap_witnesses.iter().enumerate() {
            w.verify(&digest).map_err(|e| match e {
                Error::SignatureVerification(_) => {
                    Error::SignatureVerification(self.witnesses.len() + i)
                }
                e => e,
            })?;
        }
        Ok(())
    }

    /// Appends the transaction_witness_set CBOR map: for a transaction that
    /// was parsed, the vkey witnesses under key 0, when there are any, then
    /// the entries of `parsed` that are not vkey witnesses, as they were;
    /// for one that was built, the canonical encoding of its witness fields.
    fn write_witness_set(
        &self,
        out: &mut Vec<u8>,
        parsed: Option<&CardanoParsed>,
    ) -> Result<(), Error> {
        if self
            .witnesses
            .iter()
            .any(|w| w.vkey.len() != 32 || w.signature.len() != 64)
        {
            return Err(Error::InvalidLength);
        }
        let vkeys = |out: &mut Vec<u8>, tagged: bool| {
            if tagged {
                write_head(out, 6, SET_TAG);
            }
            write_head(out, 4, self.witnesses.len() as u64);
            for w in &self.witnesses {
                write_head(out, 4, 2);
                write_head(out, 2, w.vkey.len() as u64);
                out.extend_from_slice(&w.vkey);
                write_head(out, 2, w.signature.len() as u64);
                out.extend_from_slice(&w.signature);
            }
        };
        let has_vkeys = !self.witnesses.is_empty();
        if let Some(parsed) = parsed {
            write_head(out, 5, parsed.extra_witness_count + has_vkeys as u64);
            if has_vkeys {
                write_head(out, 0, 0);
                vkeys(out, parsed.vkeys_tagged);
            }
            out.extend_from_slice(&parsed.extra_witnesses);
            return Ok(());
        }

        let mut entries = Vec::new();
        if has_vkeys {
            let mut bytes = Vec::new();
            vkeys(&mut bytes, false);
            entries.push((Cbor::Uint(0), Cbor::Raw(bytes)));
        }
        if !self.native_scripts.is_empty() {
            let scripts = self.native_scripts.iter().map(CardanoNativeScript::to_cbor);
            entries.push((Cbor::Uint(1), Cbor::Array(scripts.collect())));
        }
        if !self.bootstrap_witnesses.is_empty() {
            let witnesses = self
                .bootstrap_witnesses
                .iter()
                .map(CardanoBootstrapWitness::to_cbor);
            entries.push((Cbor::Uint(2), Cbor::Array(witnesses.collect())));
        }
        for version in [
            CardanoPlutusVersion::V1,
            CardanoPlutusVersion::V2,
            CardanoPlutusVersion::V3,
        ] {
            let scripts: Vec<Cbor> = self
                .plutus_scripts
                .iter()
                .filter(|s| s.version == version)
                .map(|s| Cbor::Bytes(s.bytes.clone()))
                .collect();
            if !scripts.is_empty() {
                entries.push((Cbor::Uint(version.witness_key()), Cbor::Array(scripts)));
            }
        }
        if !self.datums.is_empty() {
            entries.push((Cbor::Uint(4), Cbor::Raw(datums_bytes(&self.datums)?)));
        }
        if !self.redeemers.is_empty() {
            let redeemers = plutus::redeemers_bytes(&self.redeemers, self.redeemer_format)?;
            entries.push((Cbor::Uint(5), Cbor::Raw(redeemers)));
        }
        out.extend_from_slice(&Cbor::Map(entries).encode());
        Ok(())
    }

    /// Encodes the full transaction as CBOR. The embedded body bytes are
    /// byte-identical to those hashed for signing.
    ///
    /// A transaction that was built is written in canonical form, with a true
    /// validity flag and the metadata as auxiliary data (null without). One
    /// that was parsed keeps its original body, validity flag, auxiliary data
    /// and witness-set entries other than vkey witnesses, byte for byte; only
    /// the vkey witnesses are written from [`CardanoTx::witnesses`], and the
    /// other witness fields (scripts, datums, redeemers, bootstrap
    /// witnesses) must be those that were parsed
    /// ([`Error::UnsupportedField`]).
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let body_bytes = self.body_bytes()?;
        let parsed = self.parsed.as_ref();
        if let Some(parsed) = parsed
            && parsed.witness_view != self.witness_view()
        {
            return Err(Error::UnsupportedField);
        }
        let mut out = Vec::with_capacity(body_bytes.len() + 16);
        write_head(&mut out, 4, 2 + parsed.map_or(2, |p| p.trailer_count));
        out.extend_from_slice(&body_bytes);
        self.write_witness_set(&mut out, parsed)?;
        match parsed {
            Some(parsed) => out.extend_from_slice(&parsed.trailer),
            None => {
                // script validity flag: always true (no Plutus phase-2 support)
                out.push(0xf5);
                match self.auxiliary_data()? {
                    Some(aux) => out.extend_from_slice(&aux),
                    None => out.push(0xf6),
                }
            }
        }
        Ok(out)
    }

    /// Decodes a CBOR-encoded Cardano transaction: `[body, witness_set]`
    /// followed by up to two more items (the validity flag and the auxiliary
    /// data). The whole input must be the transaction: trailing bytes are an
    /// error.
    ///
    /// The original bytes are kept in [`CardanoTx::parsed`] and are what
    /// [`hash`](Self::hash), [`sign`](Self::sign), [`verify`](Self::verify)
    /// and [`to_bytes`](Self::to_bytes) work on, so the transaction id and
    /// the signed digest are those of the transaction that was given,
    /// whatever its encoding and whatever fields it has. See
    /// [`CardanoParsed`] for what the fields of the result do not show.
    ///
    /// Every field of the Conway body is decoded into the fields of the
    /// result (outputs in the legacy array form and the post-Alonzo map
    /// form, with their datums and script references in
    /// [`output_extras`](Self::output_extras)), and so are the metadata of the auxiliary data and every
    /// entry of the witness set. What cannot be decoded is preserved without
    /// being decoded (see [`CardanoParsed::extra_body_keys`] and
    /// [`CardanoParsed::undecoded_witness_keys`]).
    /// Definite and indefinite CBOR containers are supported. The body must
    /// include inputs, outputs and a fee. A duplicate body, witness or output
    /// token map key gives [`Error::DuplicateKey`]. Parsing checks the structure
    /// of the transaction. It does not check ledger rules or verify signatures.
    pub fn from_bytes(data: &[u8]) -> Result<CardanoTx, Error> {
        let items = plutus::raw_array(data)?;
        if !(2..=4).contains(&items.len()) {
            return Err(Error::InvalidData);
        }
        if items.len() == 4 && !matches!(items[2], [0xf4] | [0xf5]) {
            return Err(Error::InvalidData);
        }

        let mut body = parse_body(items[0])?;

        let mut witnesses = Vec::new();
        let mut vkeys_tagged = false;
        let mut extra_witness_count = 0;
        let mut extra_witnesses = Vec::new();
        let mut view = WitnessView::default();
        let mut undecoded_witness_keys = Vec::new();
        let (mut datums_range, mut redeemers_range) = (None, None);
        for (key, key_and_value, value) in split_uint_map(items[1])? {
            if key != 0 {
                extra_witness_count += 1;
                extra_witnesses.extend_from_slice(key_and_value);
                let range = extra_witnesses.len() - value.len()..extra_witnesses.len();
                let array = || decode_whole(strip_set_tag(value).1).ok();
                let decoded = match key {
                    1 => array()
                        .and_then(|c| {
                            c.as_array()?
                                .iter()
                                .map(CardanoNativeScript::from_cbor)
                                .collect::<Option<Vec<_>>>()
                        })
                        .map(|s| view.native_scripts = s),
                    2 => array()
                        .and_then(|c| {
                            c.as_array()?
                                .iter()
                                .map(CardanoBootstrapWitness::from_cbor)
                                .collect::<Option<Vec<_>>>()
                        })
                        .map(|w| view.bootstrap_witnesses = w),
                    3 | 6 | 7 => array()
                        .and_then(|c| {
                            let version = CardanoPlutusVersion::from_witness_key(key)?;
                            c.as_array()?
                                .iter()
                                .map(|s| Some(CardanoPlutusScript::new(version, s.as_bytes()?)))
                                .collect::<Option<Vec<_>>>()
                        })
                        .map(|s| view.plutus_scripts.extend(s)),
                    4 => {
                        datums_range = Some(range);
                        plutus::datums_from_bytes(strip_set_tag(value).1).map(|d| view.datums = d)
                    }
                    5 => {
                        redeemers_range = Some(range);
                        plutus::redeemers_from_bytes(value).map(|(r, format)| {
                            view.redeemers = r;
                            view.redeemer_format = format;
                        })
                    }
                    _ => None,
                };
                if decoded.is_none() {
                    undecoded_witness_keys.push(key);
                }
                continue;
            }
            let (tagged, vkeys) = strip_set_tag(value);
            vkeys_tagged = tagged;
            let vkeys = decode_whole(vkeys)?;
            for vk in vkeys.as_array().ok_or(Error::InvalidData)? {
                let fields = vk.as_array().ok_or(Error::InvalidData)?;
                if fields.len() != 2 {
                    return Err(Error::InvalidData);
                }
                let vkey = fields[0].as_bytes().ok_or(Error::InvalidData)?.to_vec();
                let signature = fields[1].as_bytes().ok_or(Error::InvalidData)?.to_vec();
                if vkey.len() != 32 || signature.len() != 64 {
                    return Err(Error::InvalidLength);
                }
                witnesses.push(CardanoVkeyWitness { vkey, signature });
            }
        }

        let raw_body = items[0].to_vec();
        let trailer_count = (items.len() - 2) as u64;
        let trailer = items[2..].concat();

        // The auxiliary data is the last item: after the validity flag, or
        // right after the witness set in the three-item (pre-Alonzo) form.
        let aux = match trailer_count {
            0 => None,
            1 => Some(0..trailer.len()),
            _ => {
                let mut pos = 0;
                scan_item(&trailer, &mut pos).map_err(Error::from)?;
                Some(pos..trailer.len())
            }
        }
        .filter(|range| trailer[range.clone()] != [0xf6]);
        let metadata = match &aux {
            None => Some(Vec::new()),
            Some(range) => decode_whole(&trailer[range.clone()])
                .ok()
                .and_then(|aux| metadata_from_aux(&aux)),
        };
        // the auxiliary data hash is shown as the metadata it is the hash of
        if let Some(hash) = body.aux_hash
            && let (Some(_), Some(range)) = (&metadata, &aux)
            && blake2b_256(&trailer[range.clone()]) == hash
        {
            body.extra_keys.retain(|&k| k != 7);
        }

        Ok(CardanoTx {
            inputs: body.inputs,
            outputs: body.outputs,
            fee: body.fee,
            ttl: body.ttl,
            witnesses,
            certificates: body.certificates,
            withdrawals: body.withdrawals,
            validity_start: body.validity_start,
            mint: body.mint,
            required_signers: body.required_signers,
            network_id: body.network_id,
            metadata: metadata.clone().unwrap_or_default(),
            native_scripts: view.native_scripts.clone(),
            output_extras: trimmed_extras(&body.output_extras).to_vec(),
            script_data_hash: body.script_data_hash,
            collateral: body.collateral,
            collateral_return: body.collateral_return,
            collateral_return_extra: body.collateral_return_extra,
            total_collateral: body.total_collateral,
            reference_inputs: body.reference_inputs,
            votes: body.votes,
            proposals: body.proposals,
            current_treasury_value: body.current_treasury_value,
            donation: body.donation,
            bootstrap_witnesses: view.bootstrap_witnesses.clone(),
            plutus_scripts: view.plutus_scripts.clone(),
            datums: view.datums.clone(),
            redeemers: view.redeemers.clone(),
            redeemer_format: view.redeemer_format,
            parsed: Some(CardanoParsed {
                body: raw_body,
                extra_body_keys: body.extra_keys,
                vkeys_tagged,
                extra_witness_count,
                extra_witnesses,
                trailer_count,
                trailer,
                aux,
                metadata,
                witness_view: view,
                undecoded_witness_keys,
                datums: datums_range,
                redeemers: redeemers_range,
            }),
        })
    }
}

/// The CBOR tag marking a set (#6.258), optional around the inputs and the
/// vkey witnesses since Conway.
const SET_TAG: u64 = 258;

/// Removes the set tag (#6.258) from the front of an item, telling whether it
/// was there.
fn strip_set_tag(item: &[u8]) -> (bool, &[u8]) {
    let mut pos = 0;
    match read_head(item, &mut pos) {
        Ok((6, SET_TAG, false)) => (true, &item[pos..]),
        _ => (false, item),
    }
}

/// Decodes `item`, which must be one CBOR value and nothing more.
fn decode_whole(item: &[u8]) -> Result<Cbor, Error> {
    let (value, len) = Cbor::decode_indefinite(item).map_err(Error::from)?;
    if len != item.len() {
        return Err(Error::TrailingData);
    }
    Ok(value)
}

/// An entry of a map with unsigned-integer keys: the key, the bytes of the
/// key and its value together, and those of the value alone.
type UintMapEntry<'a> = (u64, &'a [u8], &'a [u8]);

/// Splits a CBOR map with unsigned-integer keys (a
/// transaction body or a witness set) into its entries, in the order they
/// come, without decoding the values. The map must be the whole of `data`,
/// and no key may come twice ([`Error::DuplicateKey`]): which of the two
/// values a ledger or another parser would take is not something to guess.
fn split_uint_map(data: &[u8]) -> Result<Vec<UintMapEntry<'_>>, Error> {
    let mut pos = 0;
    let (major, count, indefinite) = read_head(data, &mut pos).map_err(Error::from)?;
    if major != 5 {
        return Err(Error::InvalidData);
    }
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    plutus::read_items(data, &mut pos, count, indefinite, |data, pos| {
        let start = *pos;
        let (major, key, indefinite) = read_head(data, pos).map_err(Error::from)?;
        if major != 0 || indefinite {
            return Err(Error::InvalidData);
        }
        if !seen.insert(key) {
            return Err(Error::DuplicateKey);
        }
        let value = *pos;
        scan_item(data, pos).map_err(Error::from)?;
        entries.push((key, &data[start..*pos], &data[value..*pos]));
        Ok(())
    })?;
    if pos != data.len() {
        return Err(Error::TrailingData);
    }
    Ok(entries)
}

/// The fields of a transaction body that [`CardanoTx`] models, and the keys
/// of those it does not.
#[derive(Default)]
struct Body {
    inputs: Vec<CardanoInput>,
    outputs: Vec<CardanoOutput>,
    fee: u64,
    ttl: u64,
    certificates: Vec<CardanoCertificate>,
    withdrawals: Vec<CardanoWithdrawal>,
    validity_start: Option<u64>,
    mint: Vec<CardanoMint>,
    required_signers: Vec<[u8; 28]>,
    network_id: Option<u8>,
    output_extras: Vec<CardanoOutputExtra>,
    script_data_hash: Option<[u8; 32]>,
    collateral: Vec<CardanoInput>,
    collateral_return: Option<CardanoOutput>,
    collateral_return_extra: CardanoOutputExtra,
    total_collateral: Option<u64>,
    reference_inputs: Vec<CardanoInput>,
    votes: Vec<CardanoVote>,
    proposals: Vec<CardanoProposal>,
    current_treasury_value: Option<u64>,
    donation: Option<u64>,
    /// The auxiliary data hash, also listed in `extra_keys`: whether it is
    /// shown depends on the auxiliary data.
    aux_hash: Option<[u8; 32]>,
    extra_keys: Vec<u64>,
}

/// Decodes a body field `f` models, `None` if the value is not one.
fn decode_field<T>(value: &[u8], f: impl FnOnce(&Cbor) -> Option<T>) -> Option<T> {
    f(&decode_whole(strip_set_tag(value).1).ok()?)
}

/// Decodes the modelled fields of a transaction body, noting the keys of the
/// others without decoding their values.
///
/// Inputs, outputs, fee and ttl must decode. The fields modelled since
/// (certificates, withdrawals, ...) are noted as extra keys when they do not,
/// as before they were modelled: a transaction with a certificate that does
/// not follow the CDDL still parses, with its certificates kept as they are.
fn parse_body(raw: &[u8]) -> Result<Body, Error> {
    let mut body = Body::default();
    let entries = split_uint_map(raw)?;
    if !(0..=2).all(|required| entries.iter().any(|(key, _, _)| *key == required)) {
        return Err(Error::InvalidData);
    }
    for (key, _, value) in entries {
        let modelled = match key {
            4 => decode_field(value, |c| {
                c.as_array()?
                    .iter()
                    .map(CardanoCertificate::from_cbor)
                    .collect()
            })
            .map(|certificates| body.certificates = certificates),
            5 => decode_field(value, |c| {
                c.as_map()?
                    .iter()
                    .map(|(address, amount)| {
                        Some(CardanoWithdrawal {
                            reward_address: address.as_bytes()?.to_vec(),
                            amount: amount.as_uint()?,
                        })
                    })
                    .collect()
            })
            .map(|withdrawals| body.withdrawals = withdrawals),
            7 => {
                // shown as the metadata, if it is the hash of that: see
                // `from_bytes`
                body.aux_hash = decode_field(value, |c| c.as_bytes()?.try_into().ok());
                None
            }
            8 => decode_field(value, Cbor::as_uint).map(|slot| body.validity_start = Some(slot)),
            9 => decode_field(value, mint_from_cbor).map(|mint| body.mint = mint),
            14 => decode_field(value, |c| {
                c.as_array()?
                    .iter()
                    .map(|h| h.as_bytes()?.try_into().ok())
                    .collect()
            })
            .map(|signers| body.required_signers = signers),
            15 => decode_field(value, |c| {
                u8::try_from(c.as_uint()?).ok().filter(|id| *id <= 1)
            })
            .map(|id| body.network_id = Some(id)),
            11 => decode_field(value, |c| c.as_bytes()?.try_into().ok())
                .map(|h| body.script_data_hash = Some(h)),
            13 => decode_field(value, |c| inputs_from_cbor(c).ok()).map(|i| body.collateral = i),
            16 => match decode_output(value) {
                Ok((out, extra, true)) => {
                    body.collateral_return = Some(out);
                    body.collateral_return_extra = extra;
                    Some(())
                }
                _ => None,
            },
            17 => decode_field(value, Cbor::as_uint).map(|v| body.total_collateral = Some(v)),
            18 => {
                decode_field(value, |c| inputs_from_cbor(c).ok()).map(|i| body.reference_inputs = i)
            }
            19 => decode_field(value, gov::votes_from_cbor).map(|v| body.votes = v),
            20 => decode_field(value, |c| {
                c.as_array()?
                    .iter()
                    .map(CardanoProposal::from_cbor)
                    .collect()
            })
            .map(|p| body.proposals = p),
            21 => decode_field(value, Cbor::as_uint).map(|v| body.current_treasury_value = Some(v)),
            22 => decode_field(value, Cbor::as_uint)
                .filter(|&v| v != 0)
                .map(|v| body.donation = Some(v)),
            _ => Some(()),
        };
        if modelled.is_none() {
            body.extra_keys.push(key);
            continue;
        }
        match key {
            0 => {
                let inputs = decode_whole(strip_set_tag(value).1)?;
                body.inputs = inputs_from_cbor(&inputs)?;
            }
            1 => {
                let mut shown = true;
                for raw_out in plutus::raw_array(value)? {
                    let (out, extra, decoded) = decode_output(raw_out)?;
                    body.outputs.push(out);
                    body.output_extras.push(extra);
                    shown &= decoded;
                }
                if !shown {
                    body.extra_keys.push(1);
                }
            }
            2 => body.fee = decode_whole(value)?.as_uint().ok_or(Error::InvalidData)?,
            3 => body.ttl = decode_whole(value)?.as_uint().ok_or(Error::InvalidData)?,
            4 | 5 | 7 | 8 | 9 | 11 | 13..=22 => {}
            _ => body.extra_keys.push(key),
        }
    }
    Ok(body)
}

/// Decodes a single transaction output, in the legacy (alonzo) array form
/// `[address, value, ? datum_hash]` or the post-Alonzo map form
/// `{0: address, 1: value, ? 2: datum_option, ? 3: script_ref}`. The flag
/// tells whether the datum and script reference could be decoded (into what
/// this crate writes the same way).
fn decode_output(raw: &[u8]) -> Result<(CardanoOutput, CardanoOutputExtra, bool), Error> {
    let mut extra = CardanoOutputExtra::default();
    let mut decoded = true;
    let (address, value) = if raw.first().is_some_and(|b| b >> 5 == 5) {
        extra.map_form = true;
        let (mut address, mut value) = (None, None);
        for (key, _, field) in split_uint_map(raw)? {
            match key {
                0 => address = Some(decode_whole(field)?),
                1 => value = Some(decode_whole(field)?),
                2 => {
                    extra.datum = decode_whole(field)
                        .ok()
                        .and_then(|c| CardanoOutputExtra::datum_from_cbor(&c));
                    decoded &= extra.datum.is_some();
                }
                3 => {
                    extra.script_ref = decode_whole(field)
                        .ok()
                        .and_then(|c| CardanoOutputExtra::script_from_cbor(&c));
                    decoded &= extra.script_ref.is_some();
                }
                _ => return Err(Error::InvalidData),
            }
        }
        (
            address.ok_or(Error::InvalidData)?,
            value.ok_or(Error::InvalidData)?,
        )
    } else {
        let fields = decode_whole(raw)?;
        match fields.as_array().ok_or(Error::InvalidData)? {
            [address, value] => (address.clone(), value.clone()),
            [address, value, hash] => {
                match hash.as_bytes().and_then(|h| h.try_into().ok()) {
                    Some(h) => extra.datum = Some(CardanoDatum::Hash(h)),
                    None => decoded = false,
                }
                (address.clone(), value.clone())
            }
            _ => return Err(Error::InvalidData),
        }
    };
    let address = address.as_bytes().ok_or(Error::InvalidData)?.to_vec();

    // value is either a bare coin (uint) or [coin, multiasset]
    if let Some(amount) = value.as_uint() {
        let out = CardanoOutput {
            address,
            amount,
            assets: Vec::new(),
        };
        return Ok((out, extra, decoded));
    }
    let value = value.as_array().ok_or(Error::InvalidData)?;
    if value.len() != 2 {
        return Err(Error::InvalidData);
    }
    let amount = value[0].as_uint().ok_or(Error::InvalidData)?;
    let multiasset = value[1].as_map().ok_or(Error::InvalidData)?;
    let assets = flatten_assets(multiasset)?;
    let out = CardanoOutput {
        address,
        amount,
        assets,
    };
    Ok((out, extra, decoded))
}

/// Converts a decoded `{policy => {name => amount}}` map into a deterministically
/// ordered slice of [`CardanoAsset`].
fn flatten_assets(multiasset: &[(Cbor, Cbor)]) -> Result<Vec<CardanoAsset>, Error> {
    check_unique_keys(multiasset)?;
    let mut assets = Vec::new();
    for (policy, names) in multiasset {
        let policy_id = policy.as_bytes().ok_or(Error::InvalidData)?.to_vec();
        let names = names.as_map().ok_or(Error::InvalidData)?;
        if names.is_empty() {
            return Err(Error::InvalidData);
        }
        check_unique_keys(names)?;
        for (name, amount) in names {
            let asset = CardanoAsset {
                policy_id: policy_id.clone(),
                asset_name: name.as_bytes().ok_or(Error::InvalidData)?.to_vec(),
                amount: amount.as_uint().ok_or(Error::InvalidData)?,
            };
            asset.validate()?;
            assets.push(asset);
        }
    }
    assets.sort_by(|a, b| {
        a.policy_id
            .cmp(&b.policy_id)
            .then_with(|| a.asset_name.cmp(&b.asset_name))
    });
    Ok(assets)
}
