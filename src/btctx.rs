//! Bitcoin transactions: building, signing (legacy, segwit BIP-143, taproot
//! BIP-341/340), serialization and parsing. Port of `btctx.go` and
//! `btctx_p2tr.go`.

pub use crate::Error;

use crate::prelude::*;

#[cfg(feature = "std")]
use std::io::{self, Read};

use crate::address::decode_bitcoin_based_address;
use crate::btcamount::BtcAmount;
use crate::btcraw::{
    BCH_SIGHASH_FORKID, BCH_SIGHASH_UTXOS, PrevOut, RawTx, RawTxIn, RawTxOut, SIGHASH_UNIFIED,
    SegwitV0Midstate, TapScriptPath, TapSighash, TaprootMidstate, UnifiedSpend, taproot_sighash_of,
    unified_sighash_of,
};
use crate::btcvarint::BtcVarInt;
use crate::cashtoken::{TokenData, split_token_prefix};
use crate::crypto::SignerError;
use crate::crypto::secp256k1::DerSignature;
use crate::crypto::secp256k1::SecpPublicKey;
use crate::hash::{dsha256, hash160, sha256_once};
use crate::pubkey::PubKey;
use crate::pushbytes::push_bytes;
use crate::script::Script;
use crate::taproot::ControlBlock;

#[cfg(feature = "serde")]
mod json;

/// A signer capable of producing ECDSA and/or taproot signatures for a single
/// transaction input. Implemented by
/// [`crate::crypto::secp256k1::SecpPrivateKey`]; external signers (TSS, HSM,
/// MuSig2) can implement only [`Signer::sign_taproot`].
pub trait Signer {
    /// The public key used to derive scriptCode / witness pubkeys, if available.
    fn ecdsa_public_key(&self) -> Option<SecpPublicKey> {
        None
    }
    /// Produces a DER-encoded low-S ECDSA signature over the 32-byte digest.
    /// External signers can build the return value with
    /// [`DerSignature::from_rs_low_s`] or [`DerSignature::from_der`].
    fn sign_ecdsa_der(&self, _digest: &[u8; 32]) -> Result<DerSignature, SignerError> {
        Err(SignerError)
    }
    /// Produces a 64-byte BIP-340 Schnorr signature over the 32-byte taproot
    /// sighash. For a raw key this applies the BIP-341 key-path tweak; external
    /// signers are expected to already hold the tweaked key.
    fn sign_taproot(&self, _sighash: &[u8; 32]) -> Result<[u8; 64], SignerError> {
        Err(SignerError)
    }
    /// A BIP-340 key-path signature for an output committing to the script
    /// tree with `merkle_root` (`None` for an empty tree, as
    /// [`sign_taproot`](Self::sign_taproot)). By default only the empty tree
    /// is supported, through `sign_taproot`.
    fn sign_taproot_with_root(
        &self,
        sighash: &[u8; 32],
        merkle_root: Option<&[u8; 32]>,
    ) -> Result<[u8; 64], SignerError> {
        match merkle_root {
            None => self.sign_taproot(sighash),
            Some(_) => Err(SignerError),
        }
    }
    /// A BIP-340 signature over a taproot script-path sighash with the key as
    /// is (no tweak), for a tapscript `OP_CHECKSIG`. Unsupported by default.
    fn sign_schnorr(&self, _sighash: &[u8; 32]) -> Result<[u8; 64], SignerError> {
        Err(SignerError)
    }
}

impl Signer for crate::crypto::secp256k1::SecpPrivateKey {
    fn ecdsa_public_key(&self) -> Option<SecpPublicKey> {
        Some(self.public_key())
    }
    fn sign_ecdsa_der(&self, digest: &[u8; 32]) -> Result<DerSignature, SignerError> {
        Ok(self.sign_der(digest))
    }
    fn sign_taproot(&self, sighash: &[u8; 32]) -> Result<[u8; 64], SignerError> {
        self.sign_taproot(sighash).map_err(|_| SignerError)
    }
    fn sign_taproot_with_root(
        &self,
        sighash: &[u8; 32],
        merkle_root: Option<&[u8; 32]>,
    ) -> Result<[u8; 64], SignerError> {
        self.sign_taproot_with_root(sighash, merkle_root)
            .map_err(|_| SignerError)
    }
    fn sign_schnorr(&self, sighash: &[u8; 32]) -> Result<[u8; 64], SignerError> {
        self.sign_schnorr(sighash).map_err(|_| SignerError)
    }
}

/// A single transaction input.
///
/// With `serde`, the witness stack is written as `txinwitness`. The older
/// `witnesses` spelling is also accepted on input. A null outpoint (all-zero
/// transaction id, index `u32::MAX`) uses Bitcoin Core's `coinbase` field for
/// the script in place of `txid`, `vout` and `scriptSig`.
#[derive(Debug, Clone, Default)]
pub struct BtcTxInput {
    /// Transaction id of the spent output, in display (big-endian) byte order.
    pub txid: [u8; 32],
    /// Index of the spent output.
    pub vout: u32,
    /// The scriptSig.
    pub script: Vec<u8>,
    /// The input sequence number.
    pub sequence: u32,
    /// The segwit witness stack.
    pub witnesses: Vec<Vec<u8>>,
}

/// A single transaction output.
#[derive(Debug, Clone, Default)]
pub struct BtcTxOutput {
    /// Output amount in satoshis.
    pub amount: BtcAmount,
    /// Output index (not serialized in the wire format).
    pub n: usize,
    /// The scriptPubKey: the whole script field of the wire format. On
    /// Bitcoin Cash it starts with the output's CashTokens prefix, if any
    /// (see [`split_token`](Self::split_token)).
    pub script: Vec<u8>,
}

/// A Bitcoin transaction.
#[derive(Debug, Clone, Default)]
pub struct BtcTx {
    /// Transaction version.
    pub version: u32,
    /// Inputs.
    pub inputs: Vec<BtcTxInput>,
    /// Outputs.
    pub outputs: Vec<BtcTxOutput>,
    /// Lock time.
    pub locktime: u32,
}

/// Signing parameters for a single transaction input.
///
/// Non-exhaustive: build one with [`BtcTxSign::new`] (or
/// [`BtcTxSign::without_key`]) and the setter methods.
#[derive(Default)]
#[non_exhaustive]
pub struct BtcTxSign<'a> {
    /// The signer (required for signing; may be `None` for sighash-only use).
    pub key: Option<&'a dyn Signer>,
    /// Spend scheme, e.g. "p2pk", "p2wpkh", "p2wsh:p2pkh", "p2tr".
    pub scheme: String,
    /// Value of the input being spent (required for segwit and taproot).
    pub amount: BtcAmount,
    /// Sighash flag. 0 defaults to `SIGHASH_ALL`, except for taproot where it
    /// is `SIGHASH_DEFAULT`; taproot accepts every BIP-341 type. Setting
    /// [`SIGHASH_UNIFIED`] without the fork id opts into the unified sighash
    /// (see [`BtcTx::sign`]).
    ///
    /// Otherwise the segwit ECDSA schemes only sign `SIGHASH_ALL` (1). The
    /// non-segwit ones (`p2pk`, `p2puk`, `p2pkh`, `p2pukh`) sign
    /// `SIGHASH_ALL`, or the Bitcoin Cash `SIGHASH_FORKID` types (0x40 with
    /// `ALL`, `NONE` or `SINGLE`, and optionally `ANYONECANPAY` or
    /// `SIGHASH_UTXOS`, 0x20, but not both): those use the preimage of
    /// [`RawTx::bch_sighash`], which needs the `amount`, and with
    /// `SIGHASH_UTXOS` every input's `amount` and `prev_script`. Any other
    /// value fails with [`Error::UnsupportedSighash`].
    pub sighash: u32,
    /// scriptPubKey of the output being spent (required for taproot, and for
    /// every input once any input uses the unified sighash or Bitcoin Cash's
    /// `SIGHASH_UTXOS`).
    ///
    /// On Bitcoin Cash this is the spent output's whole script field
    /// ([`BtcTxOutput::script`]): a `SIGHASH_FORKID` signature commits to
    /// its CashTokens prefix, so spending an output that carries tokens
    /// needs it here, prefix included.
    pub prev_script: Vec<u8>,
    /// Taproot: the merkle root of the script tree the output commits to, for
    /// a key-path spend of such an output (`None` for a BIP-86 output).
    pub tap_merkle_root: Option<[u8; 32]>,
    /// Taproot: the `(leaf script, control block)` to spend through, making
    /// this a script-path spend of a `<key> OP_CHECKSIG` leaf.
    pub tap_leaf: Option<(Vec<u8>, Vec<u8>)>,
}

impl<'a> BtcTxSign<'a> {
    /// Creates signing parameters with the given key and scheme.
    pub fn new(key: &'a dyn Signer, scheme: &str) -> Self {
        BtcTxSign {
            key: Some(key),
            scheme: scheme.to_string(),
            ..Default::default()
        }
    }
    /// Parameters without a signer, for computing sighashes only (see
    /// [`BtcTx::taproot_sighash`]).
    pub fn without_key(scheme: &str) -> Self {
        BtcTxSign {
            scheme: scheme.to_string(),
            ..Default::default()
        }
    }
    /// Sets the sighash flag.
    pub fn sighash(mut self, flag: u32) -> Self {
        self.sighash = flag;
        self
    }
    /// Taproot key path: the merkle root of the script tree the output
    /// commits to (see [`tap_tree_root`](crate::taproot::tap_tree_root)).
    pub fn tap_merkle_root(mut self, root: [u8; 32]) -> Self {
        self.tap_merkle_root = Some(root);
        self
    }
    /// Taproot script path: spend through the `<key> OP_CHECKSIG` leaf
    /// `script`, proven by `control_block` (see
    /// [`control_block_to_slice`](crate::taproot::control_block_to_slice)).
    /// The signer signs with its untweaked key.
    pub fn tap_leaf(mut self, script: Vec<u8>, control_block: Vec<u8>) -> Self {
        self.tap_leaf = Some((script, control_block));
        self
    }
    /// Sets the input amount.
    pub fn amount(mut self, amount: u64) -> Self {
        self.amount = BtcAmount(amount);
        self
    }
    /// Sets the previous scriptPubKey (taproot, unified sighash).
    pub fn prev_script(mut self, script: Vec<u8>) -> Self {
        self.prev_script = script;
        self
    }
}

/// `SIGHASH_ALL`, the only type the legacy and BIP-143 preimages built here
/// commit with.
const SIGHASH_ALL: u32 = 0x01;

/// How an ECDSA-signed input is spent, which selects its sighash algorithm.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EcdsaSpend {
    /// Bare or P2SH script.
    Legacy,
    /// Segwit v0 program.
    SegwitV0,
}

fn signer_pubkey_script(key: &dyn Signer, name: &str) -> Result<Vec<u8>, Error> {
    let pk = key.ecdsa_public_key().ok_or(Error::NoPublicKey)?;
    Script::new(PubKey::Secp256k1(pk)).generate(name)
}

impl BtcTx {
    /// Signs the transaction. Requires one signing entry per input.
    ///
    /// A `sighash` with [`SIGHASH_UNIFIED`] (0x20) set signs that input under
    /// the unified opt-in signature hash (Bitcoin Knots
    /// `doc/unified-sighash.md`) rather than the legacy, BIP-143 or BIP-341
    /// one, whatever the scheme. It commits to every spent output, so every
    /// entry then needs its `amount` and `prev_script`.
    ///
    /// Without it, ECDSA inputs are signed with `SIGHASH_ALL`, or for
    /// non-segwit schemes the Bitcoin Cash `SIGHASH_FORKID` types (see
    /// [`BtcTxSign::sighash`]; a spent output carrying CashTokens needs its
    /// `prev_script`); other types fail with [`Error::UnsupportedSighash`]
    /// rather than produce a signature over the wrong message.
    pub fn sign(&mut self, keys: &[BtcTxSign]) -> Result<(), Error> {
        if self.inputs.is_empty() || self.inputs.len() != keys.len() {
            return Err(Error::KeyCount);
        }

        let mut cache = SighashCache {
            keys,
            segwit: None,
            taproot: None,
        };

        for (n, k) in keys.iter().enumerate() {
            let mut sighash = k.sighash;
            if k.scheme != "p2tr" && sighash == 0 {
                sighash = 1; // SIGHASH_ALL
            }
            let key = k.key.ok_or(Error::MissingKey)?;

            match k.scheme.as_str() {
                "p2pk" | "p2puk" | "p2pkh" | "p2pukh" => {
                    let script_code = signer_pubkey_script(key, &k.scheme)?;
                    let digest = self.ecdsa_digest(
                        &mut cache,
                        n,
                        &script_code,
                        EcdsaSpend::Legacy,
                        sighash,
                    )?;
                    let mut sig: Vec<u8> = key.sign_ecdsa_der(&digest)?.into();
                    sig.push((sighash & 0xff) as u8);
                    let mut script = push_bytes(&sig);
                    if matches!(k.scheme.as_str(), "p2pkh" | "p2pukh") {
                        let format = if k.scheme == "p2pkh" {
                            "pubkey:comp"
                        } else {
                            "pubkey:uncomp"
                        };
                        script.extend_from_slice(&push_bytes(&signer_pubkey_script(key, format)?));
                    }
                    self.inputs[n].script = script;
                    self.inputs[n].witnesses.clear();
                }
                "p2wpkh" | "p2sh:p2wpkh" => {
                    self.p2wpkh_sign(&mut cache, n, k, sighash)?;
                }
                "p2wsh" | "p2wsh:p2pk" | "p2wsh:p2puk" | "p2wsh:p2pkh" | "p2wsh:p2pukh" => {
                    self.p2wsh_sign(&mut cache, n, k, sighash)?;
                }
                "p2tr" => {
                    self.p2tr_sign(&mut cache, n, k)?;
                }
                _ => return Err(Error::UnsupportedScheme),
            }
        }
        Ok(())
    }

    /// The digest an ECDSA signature on input `n` commits to: the unified
    /// sighash if `sighash` opts in, otherwise BIP-143 for segwit inputs (and
    /// for legacy ones signing with the Bitcoin Cash fork id) and the legacy
    /// one for the rest.
    ///
    /// Outside the unified sighash only the `SIGHASH_ALL` preimages are
    /// implemented, so every other type is refused.
    fn ecdsa_digest(
        &self,
        cache: &mut SighashCache<'_, '_>,
        n: usize,
        script_code: &[u8],
        spend: EcdsaSpend,
        sighash: u32,
    ) -> Result<[u8; 32], Error> {
        if sighash & BCH_SIGHASH_FORKID != 0 {
            // Bitcoin Cash: legacy spends only, the defined base types, and
            // not SIGHASH_UTXOS with ANYONECANPAY
            let valid = spend == EcdsaSpend::Legacy
                && sighash <= 0xff
                && matches!(sighash & 0x1f, 1..=3)
                && sighash & 0xa0 != 0xa0;
            if !valid {
                return Err(Error::UnsupportedSighash);
            }
            let keys = cache.keys;
            let mut prevouts = Vec::new();
            if sighash & BCH_SIGHASH_UTXOS != 0 {
                for (i, k) in keys.iter().enumerate() {
                    if k.prev_script.is_empty() {
                        return Err(Error::MissingPrevScript(i));
                    }
                    prevouts.push(PrevOut {
                        amount: k.amount.0,
                        script: &k.prev_script,
                    });
                }
            }
            let mid = *cache
                .segwit
                .get_or_insert_with(|| self.segwit_v0_midstate());
            let utxo = PrevOut {
                amount: keys[n].amount.0,
                script: &keys[n].prev_script,
            };
            return self
                .with_raw(|raw| mid.bch_sighash(raw, n, script_code, utxo, sighash, &prevouts));
        }
        if sighash & u32::from(SIGHASH_UNIFIED) != 0 {
            // 0x40 is the Bitcoin Cash fork id, whose digests differ
            let hash_type = match u8::try_from(sighash) {
                Ok(t) if t & 0x40 == 0 => t,
                _ => return Err(Error::UnsupportedSighash),
            };
            let spend = match spend {
                EcdsaSpend::SegwitV0 => UnifiedSpend::SegwitV0(script_code),
                EcdsaSpend::Legacy => UnifiedSpend::Legacy(script_code),
            };
            return self.unified_digest(cache, n, hash_type, &spend);
        }
        let bip143 = match (spend, sighash) {
            (EcdsaSpend::Legacy, SIGHASH_ALL) => false,
            (EcdsaSpend::SegwitV0, SIGHASH_ALL) => true,
            _ => return Err(Error::UnsupportedSighash),
        };
        if bip143 {
            let mid = *cache
                .segwit
                .get_or_insert_with(|| self.segwit_v0_midstate());
            let amount = cache.keys[n].amount.0;
            return Ok(mid.sighash(&self.inputs[n].raw(), script_code, amount, sighash));
        }
        self.legacy_sighash(n, script_code, sighash)
    }

    /// The unified sighash of input `n`, through the cached midstate.
    fn unified_digest(
        &self,
        cache: &mut SighashCache<'_, '_>,
        n: usize,
        hash_type: u8,
        spend: &UnifiedSpend<'_>,
    ) -> Result<[u8; 32], Error> {
        let mid = cache.taproot(self)?;
        let k = &cache.keys[n];
        let prevout = PrevOut {
            amount: k.amount.0,
            script: &k.prev_script,
        };
        self.with_raw(|raw| unified_sighash_of(raw, &mid, n, prevout, hash_type, spend))
    }

    fn p2wpkh_sign(
        &mut self,
        cache: &mut SighashCache<'_, '_>,
        n: usize,
        k: &BtcTxSign,
        sighash: u32,
    ) -> Result<(), Error> {
        let key = k.key.ok_or(Error::MissingKey)?;
        let pubkey = signer_pubkey_script(key, "pubkey:comp")?;
        let pk_hash = hash160(&pubkey);
        let script_code = p2pkh_script_code(&pk_hash);
        let digest = self.ecdsa_digest(cache, n, &script_code, EcdsaSpend::SegwitV0, sighash)?;
        let mut sig: Vec<u8> = key.sign_ecdsa_der(&digest)?.into();
        sig.push((sighash & 0xff) as u8);

        match k.scheme.as_str() {
            "p2wpkh" => {
                self.inputs[n].witnesses = vec![sig, pubkey];
                self.inputs[n].script = Vec::new();
            }
            "p2sh:p2wpkh" => {
                self.inputs[n].witnesses = vec![sig, pubkey.clone()];
                let mut inner = vec![0u8];
                inner.extend_from_slice(&push_bytes(&pk_hash));
                self.inputs[n].script = push_bytes(&inner);
            }
            _ => {}
        }
        Ok(())
    }

    fn p2wsh_sign(
        &mut self,
        cache: &mut SighashCache<'_, '_>,
        n: usize,
        k: &BtcTxSign,
        sighash: u32,
    ) -> Result<(), Error> {
        let key = k.key.ok_or(Error::MissingKey)?;
        let (inner_scheme, witness_script): (&str, Vec<u8>) = if k.scheme == "p2wsh" {
            self.detect_p2wsh_inner(n, key)?
        } else {
            let inner = &k.scheme["p2wsh:".len()..];
            (inner, signer_pubkey_script(key, inner)?)
        };

        let digest = self.ecdsa_digest(cache, n, &witness_script, EcdsaSpend::SegwitV0, sighash)?;
        let mut sig: Vec<u8> = key.sign_ecdsa_der(&digest)?.into();
        sig.push((sighash & 0xff) as u8);

        match inner_scheme {
            "p2pk" | "p2puk" => {
                self.inputs[n].witnesses = vec![sig, witness_script];
            }
            "p2pkh" => {
                let pubkey = signer_pubkey_script(key, "pubkey:comp")?;
                self.inputs[n].witnesses = vec![sig, pubkey, witness_script];
            }
            "p2pukh" => {
                let pubkey = signer_pubkey_script(key, "pubkey:uncomp")?;
                self.inputs[n].witnesses = vec![sig, pubkey, witness_script];
            }
            _ => return Err(Error::UnsupportedScheme),
        }
        self.inputs[n].script = Vec::new();
        Ok(())
    }

    fn detect_p2wsh_inner(
        &self,
        n: usize,
        key: &dyn Signer,
    ) -> Result<(&'static str, Vec<u8>), Error> {
        let candidates = ["p2pkh", "p2pk", "p2pukh", "p2puk"];
        let pk = key.ecdsa_public_key().ok_or(Error::NoPublicKey)?;
        let s = Script::new(PubKey::Secp256k1(pk));

        let sc = &self.inputs[n].script;
        let target_hash: Option<[u8; 32]> = if sc.len() == 34 && sc[0] == 0x00 && sc[1] == 0x20 {
            let mut h = [0u8; 32];
            h.copy_from_slice(&sc[2..34]);
            Some(h)
        } else {
            None
        };

        for inner in candidates {
            let ws = match s.generate(inner) {
                Ok(v) => v,
                Err(_) => continue,
            };
            match target_hash {
                Some(t) => {
                    if sha256_once(&ws) == t {
                        return Ok((inner, ws));
                    }
                }
                None => return Ok((inner, ws)),
            }
        }
        Err(Error::NoMatchingWitnessScript)
    }

    /// Runs `f` on a borrowed [`RawTx`] view of this transaction, with every
    /// input's scriptSig and witness. That is the form the [`btcraw`] sighash
    /// functions and [`btcscript`] verification take, so this is how to verify
    /// the inputs of a parsed or signed `BtcTx`:
    ///
    /// ```
    /// # use outscript::{BtcTx, btcraw::PrevOut, btcscript};
    /// # fn check(tx: &BtcTx, prevouts: &[PrevOut<'_>]) -> outscript::Result<()> {
    /// tx.with_raw(|raw| btcscript::verify_tx(raw, prevouts, btcscript::STANDARD_SCRIPT_VERIFY_FLAGS))
    /// # }
    /// ```
    ///
    /// The view borrows the transaction, so it lives only for the call;
    /// building it allocates two small vectors of references.
    ///
    /// [`btcraw`]: crate::btcraw
    /// [`btcscript`]: crate::btcscript
    pub fn with_raw<R>(&self, f: impl FnOnce(&RawTx<'_>) -> R) -> R {
        let witnesses: Vec<Vec<&[u8]>> = self
            .inputs
            .iter()
            .map(|i| i.witnesses.iter().map(Vec::as_slice).collect())
            .collect();
        let inputs: Vec<RawTxIn<'_>> = self
            .inputs
            .iter()
            .zip(&witnesses)
            .map(|(i, w)| RawTxIn {
                script_sig: &i.script,
                witness: w,
                ..i.raw()
            })
            .collect();
        let outputs: Vec<RawTxOut<'_>> = self
            .outputs
            .iter()
            .map(|o| RawTxOut {
                amount: o.amount.0,
                script: &o.script,
            })
            .collect();
        f(&RawTx {
            version: self.version,
            inputs: &inputs,
            outputs: &outputs,
            locktime: self.locktime,
        })
    }

    /// Creates a BIP-174 PSBT for this transaction, which must not carry any
    /// scriptSig or witness yet. Add UTXO and script information with the
    /// [`Psbt`](crate::psbt::Psbt) updater methods before signing.
    pub fn to_psbt(&self) -> Result<Vec<u8>, Error> {
        if self
            .inputs
            .iter()
            .any(|i| !i.script.is_empty() || !i.witnesses.is_empty())
        {
            return Err(Error::InvalidUnsignedTx);
        }
        self.with_raw(crate::psbt::Psbt::create_to_vec)
    }

    /// The BIP-143 hashes shared by every input.
    pub(crate) fn segwit_v0_midstate(&self) -> SegwitV0Midstate {
        self.with_raw(|raw| raw.segwit_v0_midstate())
    }

    /// Serializes the transaction (including witness data if present).
    pub fn bytes(&self) -> Vec<u8> {
        self.export_bytes(self.has_witness())
    }

    /// Alias for [`Self::bytes`], serializing the transaction to its wire form.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes()
    }

    /// Reports whether any input has witness data.
    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witnesses.is_empty())
    }

    /// Removes all input scripts and witnesses (used during signing).
    pub fn clear_inputs(&mut self) {
        for inp in &mut self.inputs {
            inp.script.clear();
            inp.witnesses.clear();
        }
    }

    /// Adds an output for the given address, auto-detecting the network.
    ///
    /// Base58 versions `0x32` and `0x37` have different scripts on different
    /// networks. For these addresses this returns [`Error::UnsupportedAddressVersion`].
    /// Use [`Self::add_net_output`] with an explicit network to select the script.
    pub fn add_output(&mut self, address: &str, amount: u64) -> Result<(), Error> {
        self.add_net_output("auto", address, amount)
    }

    /// Adds a Bitcoin Cash output carrying CashTokens to `address`, a
    /// token-aware CashAddr address (type 2 or 3) of `network`
    /// (`bitcoin-cash`, `bitcoin-cash-testnet`, `bitcoin-cash-regtest` or
    /// `"auto"`).
    ///
    /// CHIP-2022-02-CashTokens asks wallets not to send tokens to any other
    /// address (it may belong to a wallet that cannot spend them): those fail
    /// with [`Error::NotTokenAware`]. Invalid tokens (see
    /// [`TokenData::validate`]) fail with [`Error::CashToken`].
    pub fn add_token_output(
        &mut self,
        network: &str,
        address: &str,
        amount: u64,
        token: &TokenData<'_>,
    ) -> Result<(), Error> {
        let addr = crate::address::decode_cashaddr(network, address)?;
        if !addr.token_aware {
            return Err(Error::NotTokenAware);
        }
        let mut output = BtcTxOutput {
            amount: BtcAmount(amount),
            n: self.outputs.len(),
            script: addr.address.script.to_vec(),
        };
        output.set_token(Some(token))?;
        self.outputs.push(output);
        Ok(())
    }

    /// The Bitcoin Cash `SIGHASH_FORKID` signature hash of input `index`,
    /// spending `utxo` (its amount, and its whole script field, CashTokens
    /// prefix included); see [`RawTx::bch_sighash`].
    pub fn bch_sighash(
        &self,
        index: usize,
        script_code: &[u8],
        utxo: PrevOut<'_>,
        hash_type: u32,
        prevouts: &[PrevOut<'_>],
    ) -> Result<[u8; 32], Error> {
        self.with_raw(|raw| raw.bch_sighash(index, script_code, utxo, hash_type, prevouts))
    }

    /// Adds an output for the given address parsed for `network`.
    ///
    /// With `"auto"`, ambiguous Base58 versions fail as in [`Self::add_output`].
    /// Use `"litecoin"` or `"monacoin"` for `0x32`, and `"monacoin"` or
    /// `"electraproto"` for `0x37`.
    pub fn add_net_output(
        &mut self,
        network: &str,
        address: &str,
        amount: u64,
    ) -> Result<(), Error> {
        let addr = decode_bitcoin_based_address(network, address)?;
        // The low-level auto decoder picks the P2SH interpretation in
        // these cases. Paying a P2PKH recipient that way would lose funds.
        if network == "auto" && addr.format == "p2sh" {
            match addr.networks {
                ["litecoin"] => return Err(Error::UnsupportedAddressVersion(0x32)),
                ["monacoin"] => return Err(Error::UnsupportedAddressVersion(0x37)),
                _ => {}
            }
        }
        let n = self.outputs.len();
        self.outputs.push(BtcTxOutput {
            amount: BtcAmount(amount),
            n,
            script: addr.script.to_vec(),
        });
        Ok(())
    }

    fn export_bytes(&self, wit: bool) -> Vec<u8> {
        let mut buf = self.version.to_le_bytes().to_vec();
        if wit {
            buf.push(0);
            buf.push(1);
        }
        buf.extend_from_slice(&BtcVarInt(self.inputs.len() as u64).bytes());
        for inp in &self.inputs {
            buf.extend_from_slice(&inp.bytes());
        }
        buf.extend_from_slice(&BtcVarInt(self.outputs.len() as u64).bytes());
        for o in &self.outputs {
            buf.extend_from_slice(&o.bytes());
        }
        if wit {
            for inp in &self.inputs {
                buf.extend_from_slice(&BtcVarInt(inp.witnesses.len() as u64).bytes());
                for w in &inp.witnesses {
                    buf.extend_from_slice(&BtcVarInt(w.len() as u64).bytes());
                    buf.extend_from_slice(w);
                }
            }
        }
        buf.extend_from_slice(&self.locktime.to_le_bytes());
        buf
    }

    /// Computes the transaction id (reversed double-SHA-256).
    pub fn hash(&self) -> [u8; 32] {
        let mut h = dsha256(&self.export_bytes(false));
        h.reverse();
        h
    }

    /// Estimates the (virtual) transaction size, accounting for segwit.
    pub fn compute_size(&self) -> usize {
        let mut ln = 4
            + BtcVarInt(self.inputs.len() as u64).len()
            + BtcVarInt(self.outputs.len() as u64).len()
            + 4;
        let mut witln = 0;
        for inp in &self.inputs {
            ln += inp.compute_size();
            witln += inp.compute_witness_size();
        }
        for o in &self.outputs {
            ln += o.compute_size();
        }
        if !self.has_witness() {
            return ln;
        }
        witln += 2; // marker, flag
        ln + witln.div_ceil(4)
    }

    /// Parses a transaction from bytes, which must hold exactly one
    /// transaction ([`Error::TrailingData`] otherwise).
    ///
    /// The encoding must be the canonical one: minimal CompactSize integers
    /// ([`Error::NonCanonical`]) and, for the segwit form, a flag byte of 1
    /// and at least one non-empty witness stack ([`Error::InvalidData`]).
    /// Transactions over 4,000,000 bytes, more than
    /// the consensus weight limit allows, fail with [`Error::TooLarge`].
    pub fn from_bytes(buf: &[u8]) -> Result<BtcTx, Error> {
        let mut tx = BtcTx::default();
        let mut src = SliceSource(buf);
        tx.read_source(&mut src).map_err(ReadError::into_error)?;
        if !src.0.is_empty() {
            return Err(Error::TrailingData);
        }
        Ok(tx)
    }

    /// Reads a transaction from `r`, returning the number of bytes consumed
    /// and leaving whatever follows it unread. The same rules as
    /// [`from_bytes`](Self::from_bytes) apply to the encoding.
    #[cfg(feature = "std")]
    pub fn read_from<R: Read>(&mut self, r: &mut R) -> io::Result<u64> {
        self.read_source(&mut IoSource(r))
            .map_err(ReadError::into_io)
    }

    fn read_source<S: ByteSource>(&mut self, r: &mut S) -> Result<u64, ReadError> {
        let mut n = 0u64;
        self.version = read_u32le(r, &mut n)?;
        let mut in_cnt = read_count(r, &mut n, MIN_INPUT_BYTES)?;
        let mut segwit = false;
        if in_cnt == 0 {
            // segwit marker; the flag byte that follows only has bit 0 defined
            if read_u8(r, &mut n)? != 0x01 {
                return Err(ReadError::Invalid);
            }
            segwit = true;
            in_cnt = read_count(r, &mut n, MIN_INPUT_BYTES)?;
        }
        self.inputs = Vec::with_capacity(in_cnt.min(MAX_PREALLOC));
        for _ in 0..in_cnt {
            let mut inp = BtcTxInput::default();
            inp.read_source(r, &mut n)?;
            self.inputs.push(inp);
        }
        let out_cnt = read_count(r, &mut n, MIN_OUTPUT_BYTES)?;
        self.outputs = Vec::with_capacity(out_cnt.min(MAX_PREALLOC));
        for idx in 0..out_cnt {
            let mut o = BtcTxOutput {
                n: idx,
                ..Default::default()
            };
            o.read_source(r, &mut n)?;
            self.outputs.push(o);
        }
        if segwit {
            for inp in &mut self.inputs {
                // each witness item takes at least its one-byte length
                let wc = read_count(r, &mut n, 1)?;
                let mut ws = Vec::with_capacity(wc.min(MAX_PREALLOC));
                for _ in 0..wc {
                    ws.push(read_var_buf(r, &mut n)?);
                }
                inp.witnesses = ws;
            }
            if !self.has_witness() {
                return Err(ReadError::Invalid);
            }
        }
        self.locktime = read_u32le(r, &mut n)?;
        Ok(n)
    }
}

impl BtcTxInput {
    fn compute_size(&self) -> usize {
        32 + 4 + BtcVarInt(self.script.len() as u64).len() + self.script.len() + 4
    }
    fn compute_witness_size(&self) -> usize {
        let mut ln = BtcVarInt(self.witnesses.len() as u64).len();
        for w in &self.witnesses {
            ln += BtcVarInt(w.len() as u64).len() + w.len();
        }
        ln
    }

    /// Serializes the input (txid + vout + script + sequence).
    pub fn bytes(&self) -> Vec<u8> {
        let mut txid = self.txid;
        txid.reverse();
        let mut buf = txid.to_vec();
        buf.extend_from_slice(&self.vout.to_le_bytes());
        buf.extend_from_slice(&BtcVarInt(self.script.len() as u64).bytes());
        buf.extend_from_slice(&self.script);
        buf.extend_from_slice(&self.sequence.to_le_bytes());
        buf
    }

    /// The outpoint and sequence as a [`RawTxIn`] (without script or witness).
    pub(crate) fn raw(&self) -> RawTxIn<'_> {
        RawTxIn {
            txid: self.txid,
            vout: self.vout,
            sequence: self.sequence,
            ..Default::default()
        }
    }

    fn read_source<S: ByteSource>(&mut self, r: &mut S, n: &mut u64) -> Result<(), ReadError> {
        read_full(r, &mut self.txid, n)?;
        self.txid.reverse();
        self.vout = read_u32le(r, n)?;
        self.script = read_var_buf(r, n)?;
        self.sequence = read_u32le(r, n)?;
        Ok(())
    }

    /// Fills the input with placeholder data of the expected signature size for
    /// the given scheme (used for fee estimation).
    pub fn prefill(&mut self, scheme: &str) -> Result<(), Error> {
        // worst-case sizes used for fee estimation
        let empty_sig = vec![0u8; 72];
        let comp_key = vec![0u8; 33];
        let uncomp_key = vec![0u8; 65];
        let p2pk_script = vec![0u8; 35];
        let p2puk_script = vec![0u8; 67];
        let p2pkh_script = vec![0u8; 25];
        match scheme {
            "p2pk" | "p2puk" => {
                self.script = push_bytes(&empty_sig);
                self.witnesses.clear();
            }
            "p2pkh" => {
                let mut s = push_bytes(&empty_sig);
                s.extend_from_slice(&push_bytes(&comp_key));
                self.script = s;
                self.witnesses.clear();
            }
            "p2pukh" => {
                let mut s = push_bytes(&empty_sig);
                s.extend_from_slice(&push_bytes(&uncomp_key));
                self.script = s;
                self.witnesses.clear();
            }
            "p2wpkh" | "p2sh:p2wpkh" => {
                self.script.clear();
                if scheme == "p2sh:p2wpkh" {
                    // Push the 22-byte witness program with a placeholder key hash.
                    self.script.extend_from_slice(&[0x16, 0x00, 0x14]);
                    self.script.resize(23, 0);
                }
                self.witnesses = vec![empty_sig, comp_key];
            }
            "p2wsh:p2pk" => {
                self.script = Vec::new();
                self.witnesses = vec![empty_sig, p2pk_script];
            }
            "p2wsh:p2puk" => {
                self.script = Vec::new();
                self.witnesses = vec![empty_sig, p2puk_script];
            }
            "p2wsh" | "p2wsh:p2pkh" => {
                self.script = Vec::new();
                self.witnesses = vec![empty_sig, comp_key, p2pkh_script];
            }
            "p2wsh:p2pukh" => {
                self.script = Vec::new();
                self.witnesses = vec![empty_sig, uncomp_key, p2pkh_script];
            }
            "p2tr" => {
                self.script = Vec::new();
                self.witnesses = vec![vec![0u8; 64]];
            }
            _ => return Err(Error::UnsupportedScheme),
        }
        Ok(())
    }
}

impl BtcTxOutput {
    /// The output's CashTokens (if its script starts with a token prefix)
    /// and its locking bytecode, the rest of the script.
    ///
    /// A script that starts with the token prefix byte (0xef) but holds no
    /// valid prefix fails with [`Error::CashToken`]: on Bitcoin Cash such an
    /// output is invalid. Other networks have no tokens; a script starting
    /// with 0xef is unspendable there.
    pub fn split_token(&self) -> Result<(Option<TokenData<'_>>, &[u8]), Error> {
        Ok(split_token_prefix(&self.script)?)
    }

    /// Replaces the output's CashTokens: `None` removes them, keeping the
    /// locking bytecode. Fails with [`Error::CashToken`] (leaving the output
    /// as it was) if the tokens are not valid or the current script starts
    /// with an invalid prefix.
    pub fn set_token(&mut self, token: Option<&TokenData<'_>>) -> Result<(), Error> {
        let (_, bytecode) = split_token_prefix(&self.script)?;
        let mut script = match token {
            Some(t) => t.to_bytes()?,
            None => Vec::new(),
        };
        script.extend_from_slice(bytecode);
        self.script = script;
        Ok(())
    }

    fn compute_size(&self) -> usize {
        8 + BtcVarInt(self.script.len() as u64).len() + self.script.len()
    }

    /// Serializes the output (amount + script).
    pub fn bytes(&self) -> Vec<u8> {
        let mut buf = self.amount.0.to_le_bytes().to_vec();
        buf.extend_from_slice(&BtcVarInt(self.script.len() as u64).bytes());
        buf.extend_from_slice(&self.script);
        buf
    }

    fn read_source<S: ByteSource>(&mut self, r: &mut S, n: &mut u64) -> Result<(), ReadError> {
        self.amount = BtcAmount(read_u64le(r, n)?);
        self.script = read_var_buf(r, n)?;
        Ok(())
    }
}

// --- taproot (BIP-341) sighash ---

/// Cached per-transaction BIP-341 sighash components.
pub type TaprootSighashParts = TaprootMidstate;

pub(crate) use crate::btcraw::p2pkh_script_code;

impl BtcTx {
    fn taproot_sighash_parts_from_keys(
        &self,
        keys: &[BtcTxSign],
    ) -> Result<TaprootSighashParts, Error> {
        if keys.len() != self.inputs.len() {
            return Err(Error::KeyCount);
        }
        let mut prevouts = Vec::with_capacity(keys.len());
        for (i, k) in keys.iter().enumerate() {
            if k.prev_script.is_empty() {
                return Err(Error::MissingPrevScript(i));
            }
            prevouts.push(PrevOut {
                amount: k.amount.0,
                script: &k.prev_script,
            });
        }
        self.with_raw(|raw| raw.taproot_midstate(&prevouts))
    }

    pub(crate) fn taproot_sighash_parts_raw(
        &self,
        prev_scripts: &[Vec<u8>],
        amounts: &[u64],
    ) -> Result<TaprootSighashParts, Error> {
        if prev_scripts.len() != self.inputs.len() || amounts.len() != self.inputs.len() {
            return Err(Error::PrevOutCount);
        }
        let mut prevouts = Vec::with_capacity(prev_scripts.len());
        for (i, (script, &amount)) in prev_scripts.iter().zip(amounts).enumerate() {
            if script.is_empty() {
                return Err(Error::MissingPrevScript(i));
            }
            prevouts.push(PrevOut { amount, script });
        }
        self.with_raw(|raw| raw.taproot_midstate(&prevouts))
    }

    /// Pre-segwit legacy sighash: clear inputs, substitute `script_code` at
    /// input `n`, serialize without witness, append the sighash flag (u32 LE),
    /// double-SHA256. Only `SIGHASH_ALL` (`flag` 1) is supported.
    pub(crate) fn legacy_sighash(
        &self,
        n: usize,
        script_code: &[u8],
        flag: u32,
    ) -> Result<[u8; 32], Error> {
        self.with_raw(|raw| raw.legacy_sighash(n, script_code, flag))
    }

    /// Computes the BIP-341 key-path SIGHASH_DEFAULT digest for input `idx`.
    /// Each entry in `keys` must have its `prev_script` and `amount` set.
    pub fn taproot_sighash(&self, keys: &[BtcTxSign], idx: usize) -> Result<[u8; 32], Error> {
        let parts = self.taproot_sighash_parts_from_keys(keys)?;
        parts.key_spend_sighash(idx)
    }

    /// Computes the BIP-341 digest of input `idx` for any hash type, the key
    /// or a script path, with or without an annex (see [`TapSighash`]). Each
    /// entry in `keys` must have its `prev_script` and `amount` set.
    pub fn taproot_sighash_with(
        &self,
        keys: &[BtcTxSign],
        idx: usize,
        opts: &TapSighash<'_>,
    ) -> Result<[u8; 32], Error> {
        let parts = self.taproot_sighash_parts_from_keys(keys)?;
        let k = keys.get(idx).ok_or(Error::InputIndex)?;
        let prevout = PrevOut {
            amount: k.amount.0,
            script: &k.prev_script,
        };
        self.with_raw(|raw| taproot_sighash_of(raw, &parts, idx, prevout, opts))
    }

    /// Computes the unified opt-in digest of input `idx` (see
    /// [`RawTx::unified_sighash`]). Each entry in `keys` must have its
    /// `prev_script` and `amount` set.
    pub fn unified_sighash(
        &self,
        keys: &[BtcTxSign],
        idx: usize,
        hash_type: u8,
        spend: &UnifiedSpend<'_>,
    ) -> Result<[u8; 32], Error> {
        let parts = self.taproot_sighash_parts_from_keys(keys)?;
        let k = keys.get(idx).ok_or(Error::InputIndex)?;
        let prevout = PrevOut {
            amount: k.amount.0,
            script: &k.prev_script,
        };
        self.with_raw(|raw| unified_sighash_of(raw, &parts, idx, prevout, hash_type, spend))
    }

    fn p2tr_sign(
        &mut self,
        cache: &mut SighashCache<'_, '_>,
        n: usize,
        k: &BtcTxSign,
    ) -> Result<(), Error> {
        let hash_type = match k.sighash {
            t @ (0x00..=0x03 | 0x81..=0x83 | 0x21..=0x23 | 0xa1..=0xa3) => t as u8,
            _ => return Err(Error::UnsupportedSighash),
        };
        let key = k.key.ok_or(Error::MissingKey)?;
        let prevout = PrevOut {
            amount: k.amount.0,
            script: &k.prev_script,
        };
        let mut opts = TapSighash::new(hash_type);
        if let Some((script, control_block)) = &k.tap_leaf {
            // only a `<32-byte key> OP_CHECKSIG` leaf has the witness built here
            let leaf_key = match script.as_slice() {
                [0x20, key @ .., 0xac] if key.len() == 32 => key,
                _ => return Err(Error::UnsupportedScript),
            };
            if let Some(pk) = key.ecdsa_public_key()
                && pk.serialize_compressed()[1..] != *leaf_key
            {
                return Err(Error::KeyNotInvolved);
            }
            let output_key: [u8; 32] = match k.prev_script.as_slice() {
                [0x51, 0x20, key @ ..] => key.try_into().map_err(|_| Error::InvalidScript)?,
                _ => return Err(Error::InvalidScript),
            };
            let cb = ControlBlock::parse(control_block)?;
            if !cb.verify(script, &output_key) {
                return Err(Error::InvalidScript);
            }
            opts = opts.with_script_path(TapScriptPath::new(cb.leaf_hash(script)));
        }
        let sighash = if hash_type & SIGHASH_UNIFIED != 0 {
            let spend = UnifiedSpend::Taproot {
                annex: None,
                script_path: opts.script_path,
            };
            self.unified_digest(cache, n, hash_type, &spend)?
        } else {
            let parts = cache.taproot(self)?;
            self.with_raw(|raw| taproot_sighash_of(raw, &parts, n, prevout, &opts))?
        };
        let mut sig = match &k.tap_leaf {
            Some(_) => key.sign_schnorr(&sighash)?,
            None => key.sign_taproot_with_root(&sighash, k.tap_merkle_root.as_ref())?,
        }
        .to_vec();
        if hash_type != 0 {
            sig.push(hash_type);
        }
        self.inputs[n].witnesses = match &k.tap_leaf {
            Some((script, control_block)) => vec![sig, script.clone(), control_block.clone()],
            None => vec![sig],
        };
        self.inputs[n].script = Vec::new();
        Ok(())
    }
}

/// Midstates shared by the inputs of one [`BtcTx::sign`] call, computed on
/// first use.
struct SighashCache<'k, 'a> {
    keys: &'k [BtcTxSign<'a>],
    segwit: Option<SegwitV0Midstate>,
    taproot: Option<TaprootSighashParts>,
}

impl SighashCache<'_, '_> {
    /// The BIP-341 aggregates, shared with the unified sighash.
    fn taproot(&mut self, tx: &BtcTx) -> Result<TaprootSighashParts, Error> {
        if let Some(parts) = self.taproot {
            return Ok(parts);
        }
        Ok(*self
            .taproot
            .insert(tx.taproot_sighash_parts_from_keys(self.keys)?))
    }
}

// --- read helpers ---

/// The largest serialized transaction the parser accepts. Consensus limits a
/// transaction to 4,000,000 weight units, and every byte weighs at least one,
/// so no valid transaction is longer. Every count and length is checked
/// against what is left of this budget.
const MAX_TX_BYTES: u64 = 4_000_000;
/// The smallest serialized input: outpoint, empty scriptSig, sequence.
const MIN_INPUT_BYTES: u64 = 41;
/// The smallest serialized output: amount, empty scriptPubKey.
const MIN_OUTPUT_BYTES: u64 = 9;
/// The most elements reserved up front for a count read from the data; a
/// longer list grows as its elements are actually read.
const MAX_PREALLOC: usize = 1024;
/// The most bytes reserved up front for a length read from a stream.
const READ_CHUNK: usize = 64 * 1024;

/// Errors from parsing a serialized transaction.
#[derive(Debug)]
enum ReadError {
    Eof,
    TooLarge,
    /// The segwit flag byte is invalid or superfluous.
    Invalid,
    /// A CompactSize integer is not minimally encoded.
    NonCanonical,
    #[cfg(feature = "std")]
    Io(io::Error),
}

impl core::fmt::Display for ReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ReadError::Eof => f.write_str("unexpected end of transaction data"),
            ReadError::TooLarge => f.write_str("transaction data exceeds the allowed maximum"),
            ReadError::Invalid => f.write_str("invalid segwit flag"),
            ReadError::NonCanonical => f.write_str("non-canonical transaction encoding"),
            #[cfg(feature = "std")]
            ReadError::Io(e) => e.fmt(f),
        }
    }
}

impl ReadError {
    fn into_error(self) -> Error {
        match self {
            ReadError::Eof => Error::UnexpectedEof,
            ReadError::TooLarge => Error::TooLarge,
            ReadError::Invalid => Error::InvalidData,
            ReadError::NonCanonical => Error::NonCanonical,
            #[cfg(feature = "std")]
            ReadError::Io(_) => Error::UnexpectedEof,
        }
    }

    #[cfg(feature = "std")]
    fn into_io(self) -> io::Error {
        match self {
            ReadError::Io(e) => e,
            ReadError::Eof => io::Error::from(io::ErrorKind::UnexpectedEof),
            other => io::Error::other(other.into_error()),
        }
    }
}

/// A source of bytes for transaction parsing: a slice, or (with `std`) any
/// [`Read`].
trait ByteSource {
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), ReadError>;
    /// The number of bytes left, when the source knows it.
    fn remaining(&self) -> Option<u64>;
}

struct SliceSource<'a>(&'a [u8]);

impl ByteSource for SliceSource<'_> {
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), ReadError> {
        if self.0.len() < buf.len() {
            return Err(ReadError::Eof);
        }
        let (head, rest) = self.0.split_at(buf.len());
        buf.copy_from_slice(head);
        self.0 = rest;
        Ok(())
    }
    fn remaining(&self) -> Option<u64> {
        Some(self.0.len() as u64)
    }
}

#[cfg(feature = "std")]
struct IoSource<'r, R>(&'r mut R);

#[cfg(feature = "std")]
impl<R: Read> ByteSource for IoSource<'_, R> {
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), ReadError> {
        self.0.read_exact(buf).map_err(ReadError::Io)
    }
    fn remaining(&self) -> Option<u64> {
        None
    }
}

fn read_u8<S: ByteSource>(r: &mut S, n: &mut u64) -> Result<u8, ReadError> {
    let mut b = [0u8; 1];
    read_full(r, &mut b, n)?;
    Ok(b[0])
}
fn read_u32le<S: ByteSource>(r: &mut S, n: &mut u64) -> Result<u32, ReadError> {
    let mut b = [0u8; 4];
    read_full(r, &mut b, n)?;
    Ok(u32::from_le_bytes(b))
}
fn read_u64le<S: ByteSource>(r: &mut S, n: &mut u64) -> Result<u64, ReadError> {
    let mut b = [0u8; 8];
    read_full(r, &mut b, n)?;
    Ok(u64::from_le_bytes(b))
}
fn read_full<S: ByteSource>(r: &mut S, buf: &mut [u8], n: &mut u64) -> Result<(), ReadError> {
    let end = *n + buf.len() as u64;
    if end > MAX_TX_BYTES {
        return Err(ReadError::TooLarge);
    }
    r.read_exact(buf)?;
    *n = end;
    Ok(())
}
fn read_varint<S: ByteSource>(r: &mut S, n: &mut u64) -> Result<u64, ReadError> {
    let mut buf = [0u8; 9];
    read_full(r, &mut buf[..1], n)?;
    let extra = match buf[0] {
        0xfd => 2,
        0xfe => 4,
        0xff => 8,
        _ => 0,
    };
    read_full(r, &mut buf[1..1 + extra], n)?;
    let (v, used) = BtcVarInt::decode(&buf).expect("buffer holds a full varint");
    // as consensus requires: the shortest encoding of the value
    if v.len() != used {
        return Err(ReadError::NonCanonical);
    }
    Ok(v.0)
}
/// Reads the count of elements that each take at least `min_bytes` (or, with
/// `min_bytes` of 1, a byte length), checking that so many can follow: within
/// the size budget, and within the source when it knows its length. The
/// result is therefore at most [`MAX_TX_BYTES`].
fn read_count<S: ByteSource>(r: &mut S, n: &mut u64, min_bytes: u64) -> Result<usize, ReadError> {
    let count = read_varint(r, n)?;
    if count > (MAX_TX_BYTES - *n) / min_bytes {
        return Err(ReadError::TooLarge);
    }
    if let Some(left) = r.remaining()
        && count > left / min_bytes
    {
        return Err(ReadError::Eof);
    }
    Ok(count as usize)
}
fn read_var_buf<S: ByteSource>(r: &mut S, n: &mut u64) -> Result<Vec<u8>, ReadError> {
    let ln = read_count(r, n, 1)?;
    // a slice is known to hold `ln` more bytes; a stream may not deliver
    // them, so its buffer grows as they arrive
    let reserve = match r.remaining() {
        Some(_) => ln,
        None => ln.min(READ_CHUNK),
    };
    let mut buf = Vec::with_capacity(reserve);
    while buf.len() < ln {
        let start = buf.len();
        buf.resize(ln.min(start + READ_CHUNK), 0);
        read_full(r, &mut buf[start..], n)?;
    }
    Ok(buf)
}
