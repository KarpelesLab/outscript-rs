//! BIP-322 generic signed messages.
//!
//! A BIP-322 signature proves that the signer could spend an output paying to
//! an address, by spending it in a virtual transaction that commits to the
//! message. The message is hashed with the BIP-340 tag
//! `BIP0322-signed-message` ([`message_hash`]); the virtual `to_spend`
//! transaction (version 0, one input spending `000..000:ffffffff` with the
//! scriptSig `OP_0 PUSH32[message_hash]` and sequence 0, one output of 0
//! paying to the address's script, lock time 0) has an output that `to_sign`
//! spends: version 0, one input spending `to_spend:0` with sequence 0, and a
//! single output of 0 paying to `OP_RETURN`. The signature satisfies that
//! input as any transaction input would be:
//!
//! - a *simple* signature is the input's witness stack, consensus-encoded,
//!   in base64 with the prefix `smp`; it serves native segwit addresses
//!   (P2WPKH, P2WSH, P2TR), whose spend needs no scriptSig, with version,
//!   lock time and sequence left at 0;
//! - a *full* signature is the whole signed `to_sign`, in base64 with the
//!   prefix `ful`; it serves every address, P2PKH and P2SH included, and may
//!   set the version, lock time and sequence (for time-locked scripts).
//!
//! # Signing
//!
//! [`sign_simple`] and [`sign_full`] sign for an address with a key;
//! [`sign_script`] signs for an output script, with the witness or redeem
//! script a P2WSH or P2SH output needs. The key can sign for P2PKH (compressed
//! or not), P2WPKH, P2SH-P2WPKH, P2TR key-path spends (BIP-341, with
//! `SIGHASH_DEFAULT` or, by [`SignOptions::with_taproot_sighash_all`],
//! `SIGHASH_ALL`), bare P2PK, and P2WSH, P2SH-P2WSH and P2SH whose inner
//! script is a single-key `<pubkey> OP_CHECKSIG` or
//! `OP_DUP OP_HASH160 <keyhash> OP_EQUALVERIFY OP_CHECKSIG`. ECDSA signatures
//! are RFC 6979 with low S (not ground to low R), BIP-340 signatures use zero
//! auxiliary randomness, so signing is deterministic. Multisig and taproot
//! script paths, which need several signers or a script tree, are not signed
//! here; their signatures verify.
//!
//! # Verification
//!
//! [`verify`] takes an address, a signature and a message;
//! [`verify_script`] an output script instead of the address;
//! [`verify_simple`] and [`verify_full`] a decoded witness or `to_sign`. The
//! input is run through the crate's script interpreter
//! ([`btcscript`]), so any script verifies, multisig and
//! taproot script paths included. The result is one of the three states of
//! BIP-322 ([`Verification`]):
//!
//! - *invalid*: `to_sign` does not have the required shape (one input
//!   spending `to_spend:0`, one output of 0 paying to `OP_RETURN`), or a
//!   required rule fails: the consensus rules, plus signatures with
//!   `SIGHASH_ALL` only (or `SIGHASH_DEFAULT` for taproot), no
//!   `OP_CODESEPARATOR` in any executed script and no `FindAndDelete`, strict
//!   DER, low S, `NULLFAIL`, minimal pushes, a clean stack, minimal `OP_IF`
//!   arguments, and (as the relay policy and other implementations require)
//!   compressed keys in segwit v0 scripts;
//! - *inconclusive*: an upgradeable rule fails: a `to_sign` version other
//!   than 0 or 2, an upgradable NOP, a witness version above 1, an unknown
//!   taproot leaf version, an annex, `OP_SUCCESSx`, or a tapscript key of an
//!   unknown type;
//! - *valid at time T and age S*, T and S being the lock time of `to_sign`
//!   and the sequence of its input.
//!
//! Lock times and sequences are not checked against a chain, as BIP-322 says,
//! but `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY` are checked
//! against `to_sign` as usual.
//!
//! [`decode_signature`] reads the text forms: `smp` and `ful` as above, and,
//! for signatures made before the prefixes were added to BIP-322, text
//! without a prefix as a simple signature. Text without a prefix that decodes
//! to 65 bytes starting with a BIP-137 header byte (27 to 42) is a legacy
//! [`MessageSignature`] instead: [`verify`] then checks it as
//! [`verify_message`](super::verify_message) does, so one call verifies both
//! kinds. Bitcoin Core's `verifymessage` (through 28 and current master)
//! only verifies legacy signatures for P2PKH addresses; its BIP-322 support
//! is a pull request still open (bitcoin/bitcoin#36809).
//!
//! # Not supported
//!
//! *Proof of funds* (prefix `pof`: a PSBT of a `to_sign` with more inputs,
//! proving control of other outputs) is neither signed nor verified; its
//! text fails with [`Error::UnsupportedFormat`], and a full `to_sign` with
//! more than one input is invalid. The legacy format is not produced here:
//! [`sign_message`](super::sign_message) makes it.
//!
//! The message hash and the two transaction ids ([`message_hash`],
//! [`to_spend_txid`], [`to_sign_txid`]) need no heap; signing and verification
//! need `alloc`.
//!
#![cfg_attr(feature = "alloc", doc = "```")]
#![cfg_attr(not(feature = "alloc"), doc = "```ignore")]
//! # use outscript::btcmessage::bip322::{sign_simple, verify};
//! # use outscript::crypto::secp256k1::SecpPrivateKey;
//! let mut secret = [0u8; 32];
//! secret[31] = 1;
//! let key = SecpPrivateKey::from_bytes(&secret).unwrap();
//! let addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
//! let sig = sign_simple(&key, addr, b"Hello World")?;
//! assert!(sig.starts_with("smp"));
//! assert!(verify(addr, &sig, b"Hello World")?.is_valid());
//! assert!(!verify(addr, &sig, b"Goodbye")?.is_valid());
//! # Ok::<(), outscript::Error>(())
//! ```

use crate::btcraw::{RawTx, RawTxIn, RawTxOut};
use crate::crypto::secp256k1::tagged_hash;

#[cfg(feature = "alloc")]
use crate::{
    address::decode_bitcoin_based_address,
    base64,
    btcraw::{PrevOut, get_script_op},
    btcscript::{
        self, MANDATORY_SCRIPT_VERIFY_FLAGS, PrecomputedTx, SCRIPT_VERIFY_CLEANSTACK,
        SCRIPT_VERIFY_CONST_SCRIPTCODE, SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS,
        SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS, SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE,
        SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION,
        SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, SCRIPT_VERIFY_LOW_S,
        SCRIPT_VERIFY_MINIMALDATA, SCRIPT_VERIFY_MINIMALIF, SCRIPT_VERIFY_NULLFAIL,
        SCRIPT_VERIFY_STRICTENC, SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, ScriptError,
        ScriptExecutionData, SigVersion, SignatureChecker, TxSignatureChecker, is_p2sh,
        witness_program,
    },
    btctx::BtcTx,
    btcvarint::BtcVarInt,
    crypto::secp256k1::{SecpPrivateKey, taproot_tweak},
    hash::{hash160, sha256_once},
    prelude::*,
    pushbytes::push_bytes,
};

#[cfg(feature = "alloc")]
use super::{BITCOIN_MAGIC, MessageSignature, SignatureHeader};

pub use crate::error::Error;

#[cfg(feature = "alloc")]
type Result<T> = core::result::Result<T, Error>;

/// The BIP-340 tag of the message hash.
pub const MESSAGE_TAG: &str = "BIP0322-signed-message";

/// The prefix of a simple signature.
pub const SIMPLE_PREFIX: &str = "smp";
/// The prefix of a full signature.
pub const FULL_PREFIX: &str = "ful";
/// The prefix of a proof of funds, which this module does not support.
pub const PROOF_OF_FUNDS_PREFIX: &str = "pof";

const OP_RETURN_SCRIPT: [u8; 1] = [0x6a];

/// The message hash: the BIP-340 tagged hash of the message with the tag
/// [`MESSAGE_TAG`].
pub fn message_hash(message: &[u8]) -> [u8; 32] {
    tagged_hash(MESSAGE_TAG, &[message])
}

/// The id of the virtual `to_spend` transaction for an output script and a
/// message, in display byte order.
pub fn to_spend_txid(script_pubkey: &[u8], message: &[u8]) -> [u8; 32] {
    let mut script_sig = [0u8; 34];
    script_sig[1] = 0x20; // OP_0 PUSH32
    script_sig[2..].copy_from_slice(&message_hash(message));
    let inputs = [RawTxIn {
        txid: [0; 32],
        vout: 0xffff_ffff,
        script_sig: &script_sig,
        sequence: 0,
        witness: &[],
    }];
    let outputs = [RawTxOut {
        amount: 0,
        script: script_pubkey,
    }];
    RawTx {
        version: 0,
        inputs: &inputs,
        outputs: &outputs,
        locktime: 0,
    }
    .txid()
}

/// The id of the virtual `to_sign` transaction of a simple signature (version,
/// lock time and sequence 0), in display byte order. Witness data does not
/// change it.
pub fn to_sign_txid(script_pubkey: &[u8], message: &[u8]) -> [u8; 32] {
    let inputs = [to_sign_input(script_pubkey, message, 0)];
    to_sign_tx(&inputs, 0, 0).txid()
}

fn to_sign_input<'a>(script_pubkey: &[u8], message: &[u8], sequence: u32) -> RawTxIn<'a> {
    RawTxIn {
        txid: to_spend_txid(script_pubkey, message),
        vout: 0,
        script_sig: &[],
        sequence,
        witness: &[],
    }
}

const TO_SIGN_OUTPUTS: [RawTxOut<'static>; 1] = [RawTxOut {
    amount: 0,
    script: &OP_RETURN_SCRIPT,
}];

fn to_sign_tx<'a>(inputs: &'a [RawTxIn<'a>], version: u32, locktime: u32) -> RawTx<'a> {
    RawTx {
        version,
        inputs,
        outputs: &TO_SIGN_OUTPUTS,
        locktime,
    }
}

/// The two signature formats this module signs and verifies.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// The witness stack, prefixed `smp`: native segwit addresses only.
    Simple,
    /// The whole `to_sign` transaction, prefixed `ful`.
    Full,
}

/// Options of a BIP-322 signature: the version, lock time and input sequence
/// of `to_sign` (full signatures only; 0 by default), and the taproot hash
/// type.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SignOptions {
    version: u32,
    locktime: u32,
    sequence: u32,
    taproot_sighash_all: bool,
}

#[cfg(feature = "alloc")]
impl SignOptions {
    /// The defaults: version, lock time and sequence 0, taproot signatures
    /// with `SIGHASH_DEFAULT`.
    pub const fn new() -> Self {
        SignOptions {
            version: 0,
            locktime: 0,
            sequence: 0,
            taproot_sighash_all: false,
        }
    }

    /// Sets the version of `to_sign` (BIP-322 verifiers only accept 0 and
    /// 2; others are inconclusive).
    pub const fn with_version(mut self, version: u32) -> Self {
        self.version = version;
        self
    }

    /// Sets the lock time of `to_sign`.
    pub const fn with_locktime(mut self, locktime: u32) -> Self {
        self.locktime = locktime;
        self
    }

    /// Sets the sequence of the input of `to_sign`.
    pub const fn with_sequence(mut self, sequence: u32) -> Self {
        self.sequence = sequence;
        self
    }

    /// Signs taproot key-path spends with `SIGHASH_ALL` (a 65-byte signature)
    /// instead of `SIGHASH_DEFAULT` (64 bytes). Both are valid.
    pub const fn with_taproot_sighash_all(mut self) -> Self {
        self.taproot_sighash_all = true;
        self
    }

    /// The version of `to_sign`.
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// The lock time of `to_sign`.
    pub const fn locktime(&self) -> u32 {
        self.locktime
    }

    /// The sequence of the input of `to_sign`.
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    fn is_default_lock(&self) -> bool {
        self.version == 0 && self.locktime == 0 && self.sequence == 0
    }
}

/// The outcome of a BIP-322 verification: the three states of the BIP.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verification {
    /// Valid at time `locktime` and age `sequence`: the lock time of
    /// `to_sign` and the sequence of its input (both 0 for simple and legacy
    /// signatures).
    Valid {
        /// The lock time of `to_sign`.
        locktime: u32,
        /// The sequence of the input of `to_sign`.
        sequence: u32,
    },
    /// An upgradeable rule failed: the signature uses features reserved for
    /// upgrades, which this verifier cannot judge.
    Inconclusive,
    /// A check failed: the shape of `to_sign` ([`Error::TxMismatch`],
    /// [`Error::TooLarge`]), a script rule ([`Error::Script`]), or for a
    /// legacy signature another key ([`Error::InvalidSignature`]) or an error
    /// of [`verify_message`](super::verify_message).
    Invalid(Error),
}

#[cfg(feature = "alloc")]
impl Verification {
    /// Whether the signature is valid (at whatever time and age).
    pub fn is_valid(&self) -> bool {
        matches!(self, Verification::Valid { .. })
    }
}

/// A decoded BIP-322 (or legacy) signature, from [`decode_signature`].
#[cfg(feature = "alloc")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Signature {
    /// A simple signature: the witness stack.
    Simple(Vec<Vec<u8>>),
    /// A full signature: the signed `to_sign`.
    Full(BtcTx),
    /// A legacy (BIP-137) signature, without prefix.
    Legacy(MessageSignature),
}

// ---------------------------------------------------------------------------
// signing
// ---------------------------------------------------------------------------

/// Signs `message` for `address` (of any Bitcoin-family network, decoded with
/// `"auto"`) in the simple format: P2WPKH and P2TR (key path) addresses.
/// P2WSH needs its witness script: see [`sign_script`].
///
/// Fails with the address decoding error, [`Error::UnsupportedFormat`] for an
/// address that is not native segwit, and the errors of [`sign_script`].
#[cfg(feature = "alloc")]
pub fn sign_simple(key: &SecpPrivateKey, address: &str, message: &[u8]) -> Result<String> {
    let script = decode_bitcoin_based_address("auto", address)?.script;
    sign_script(
        key,
        &script,
        None,
        message,
        Format::Simple,
        &SignOptions::new(),
    )
}

/// Signs `message` for `address` (of any Bitcoin-family network, decoded with
/// `"auto"`) in the full format: P2PKH, P2WPKH, P2SH-P2WPKH and P2TR (key
/// path) addresses. P2WSH and other P2SH addresses need their inner script:
/// see [`sign_script`].
#[cfg(feature = "alloc")]
pub fn sign_full(
    key: &SecpPrivateKey,
    address: &str,
    message: &[u8],
    options: &SignOptions,
) -> Result<String> {
    let script = decode_bitcoin_based_address("auto", address)?.script;
    sign_script(key, &script, None, message, Format::Full, options)
}

/// Signs `message` for the output script `script_pubkey`, returning the
/// prefixed base64 signature.
///
/// `inner_script` is the witness script of a P2WSH or P2SH-P2WSH output, or
/// the redeem script of another P2SH output; it must be a single-key script
/// of `key` (`<pubkey> OP_CHECKSIG` or the P2PKH template). It is ignored for
/// other outputs and for P2SH-P2WPKH, which is recognized from the key.
///
/// Fails with [`Error::UnsupportedFormat`] for a simple signature of an
/// output that is not native segwit, [`Error::InvalidTxConfig`] for a simple
/// signature with options other than the default lock fields,
/// [`Error::KeyNotInvolved`] if `key` cannot spend the output,
/// [`Error::MissingWitnessScript`] or [`Error::MissingRedeemScript`] without
/// the needed inner script, [`Error::WitnessScriptMismatch`] or
/// [`Error::RedeemScriptMismatch`] if it does not hash to the output, and
/// [`Error::UnsupportedScript`] for scripts it cannot sign (multisig, taproot
/// script paths, anything else).
#[cfg(feature = "alloc")]
pub fn sign_script(
    key: &SecpPrivateKey,
    script_pubkey: &[u8],
    inner_script: Option<&[u8]>,
    message: &[u8],
    format: Format,
    options: &SignOptions,
) -> Result<String> {
    if format == Format::Simple && !options.is_default_lock() {
        return Err(Error::InvalidTxConfig);
    }
    let spend = Spend::classify(key, script_pubkey, inner_script)?;
    if format == Format::Simple && !spend.is_native_segwit() {
        return Err(Error::UnsupportedFormat);
    }

    let unsigned = [to_sign_input(script_pubkey, message, options.sequence)];
    let tx = to_sign_tx(&unsigned, options.version, options.locktime);
    let (script_sig, witness) = spend.sign(key, &tx, script_pubkey, options)?;

    let mut out = String::new();
    match format {
        Format::Simple => {
            out.push_str(SIMPLE_PREFIX);
            out.push_str(&base64::encode(&encode_witness(&witness)));
        }
        Format::Full => {
            let witness: Vec<&[u8]> = witness.iter().map(Vec::as_slice).collect();
            let inputs = [RawTxIn {
                script_sig: &script_sig,
                witness: &witness,
                ..unsigned[0]
            }];
            let tx = RawTx {
                inputs: &inputs,
                ..tx
            };
            let mut bytes = vec![0u8; tx.serialized_len()];
            tx.serialize_to_slice(&mut bytes)?;
            out.push_str(FULL_PREFIX);
            out.push_str(&base64::encode(&bytes));
        }
    }
    Ok(out)
}

/// How a single key unlocks a script: the key's serialization and whether
/// the unlocking pushes it after the signature (P2PKH template) or not (P2PK).
#[cfg(feature = "alloc")]
struct KeyUse {
    pubkey: Vec<u8>,
    push_pubkey: bool,
}

#[cfg(feature = "alloc")]
impl KeyUse {
    /// Matches a single-key script of `key`: `<pubkey> OP_CHECKSIG` or the
    /// P2PKH template, with the key compressed or (outside segwit)
    /// uncompressed.
    fn of(key: &SecpPrivateKey, script: &[u8], segwit: bool) -> Result<KeyUse> {
        let pk = key.public_key();
        let comp = pk.serialize_compressed();
        let unc = pk.serialize_uncompressed();
        let candidates: &[&[u8]] = if segwit { &[&comp] } else { &[&comp, &unc] };
        let found = match script {
            [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => candidates
                .iter()
                .find(|c| hash160(c) == *hash)
                .map(|c| (c, true)),
            [len, pubkey @ .., 0xac]
                if (*len == 33 || *len == 65) && pubkey.len() == *len as usize =>
            {
                candidates
                    .iter()
                    .find(|c| **c == pubkey)
                    .map(|c| (c, false))
            }
            _ => return Err(Error::UnsupportedScript),
        };
        let (pubkey, push_pubkey) = found.ok_or(Error::KeyNotInvolved)?;
        Ok(KeyUse {
            pubkey: pubkey.to_vec(),
            push_pubkey,
        })
    }
}

/// What spending the challenge output takes.
#[cfg(feature = "alloc")]
enum Spend<'a> {
    /// A bare script (P2PKH, P2PK): the scriptSig.
    Bare(KeyUse),
    /// P2WPKH, native or nested.
    Wpkh { pubkey: [u8; 33], nested: bool },
    /// P2WSH, native or nested.
    Wsh {
        script: &'a [u8],
        key: KeyUse,
        nested: bool,
    },
    /// P2SH with a legacy redeem script.
    Sh { script: &'a [u8], key: KeyUse },
    /// P2TR key path.
    Tr,
}

#[cfg(feature = "alloc")]
impl<'a> Spend<'a> {
    fn classify(
        key: &SecpPrivateKey,
        script_pubkey: &[u8],
        inner: Option<&'a [u8]>,
    ) -> Result<Spend<'a>> {
        let comp = key.public_key().serialize_compressed();
        let pkh = hash160(&comp);
        if let Some((version, program)) = witness_program(script_pubkey) {
            return match (version, program.len()) {
                (0, 20) if *program == pkh => Ok(Spend::Wpkh {
                    pubkey: comp,
                    nested: false,
                }),
                (0, 20) => Err(Error::KeyNotInvolved),
                (0, 32) => {
                    let script = inner.ok_or(Error::MissingWitnessScript)?;
                    if sha256_once(script) != *program {
                        return Err(Error::WitnessScriptMismatch);
                    }
                    Ok(Spend::Wsh {
                        script,
                        key: KeyUse::of(key, script, true)?,
                        nested: false,
                    })
                }
                (1, 32) => {
                    let (output_key, _) = taproot_tweak(&key.xonly_public_key())?;
                    if output_key != *program {
                        return Err(Error::KeyNotInvolved);
                    }
                    Ok(Spend::Tr)
                }
                _ => Err(Error::UnsupportedScript),
            };
        }
        if let [0xa9, 0x14, hash @ .., 0x87] = script_pubkey
            && hash.len() == 20
        {
            let mut wpkh = [0u8; 22];
            wpkh[1] = 0x14;
            wpkh[2..].copy_from_slice(&pkh);
            if hash160(&wpkh) == *hash {
                return Ok(Spend::Wpkh {
                    pubkey: comp,
                    nested: true,
                });
            }
            let script = inner.ok_or(Error::MissingRedeemScript)?;
            if hash160(&p2wsh_script(script)) == *hash {
                return Ok(Spend::Wsh {
                    script,
                    key: KeyUse::of(key, script, true)?,
                    nested: true,
                });
            }
            if hash160(script) != *hash {
                return Err(Error::RedeemScriptMismatch);
            }
            return Ok(Spend::Sh {
                script,
                key: KeyUse::of(key, script, false)?,
            });
        }
        Ok(Spend::Bare(KeyUse::of(key, script_pubkey, false)?))
    }

    fn is_native_segwit(&self) -> bool {
        matches!(
            self,
            Spend::Wpkh { nested: false, .. } | Spend::Wsh { nested: false, .. } | Spend::Tr
        )
    }

    /// Signs the input of `tx`, returning its scriptSig and witness.
    fn sign(
        &self,
        key: &SecpPrivateKey,
        tx: &RawTx<'_>,
        script_pubkey: &[u8],
        options: &SignOptions,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
        let ecdsa = |hash: [u8; 32]| {
            let mut sig = key.sign_der(&hash).to_vec();
            sig.push(0x01); // SIGHASH_ALL
            sig
        };
        let legacy = |script: &[u8], k: &KeyUse| -> Result<Vec<u8>> {
            let sig = ecdsa(tx.legacy_sighash(0, script, 1)?);
            let mut script_sig = push_bytes(&sig);
            if k.push_pubkey {
                script_sig.extend_from_slice(&push_bytes(&k.pubkey));
            }
            Ok(script_sig)
        };
        Ok(match self {
            Spend::Bare(k) => (legacy(script_pubkey, k)?, Vec::new()),
            Spend::Sh { script, key: k } => {
                let mut script_sig = legacy(script, k)?;
                script_sig.extend_from_slice(&push_bytes(script));
                (script_sig, Vec::new())
            }
            Spend::Wpkh { pubkey, nested } => {
                let code = crate::btcraw::p2pkh_script_code(&hash160(pubkey));
                let sig = ecdsa(tx.segwit_v0_sighash(0, &code, 0, 1)?);
                let script_sig = if *nested {
                    let mut redeem = vec![0x00, 0x14];
                    redeem.extend_from_slice(&hash160(pubkey));
                    push_bytes(&redeem)
                } else {
                    Vec::new()
                };
                (script_sig, vec![sig, pubkey.to_vec()])
            }
            Spend::Wsh {
                script,
                key: k,
                nested,
            } => {
                let sig = ecdsa(tx.segwit_v0_sighash(0, script, 0, 1)?);
                let mut witness = vec![sig];
                if k.push_pubkey {
                    witness.push(k.pubkey.clone());
                }
                witness.push(script.to_vec());
                let script_sig = if *nested {
                    push_bytes(&p2wsh_script(script))
                } else {
                    Vec::new()
                };
                (script_sig, witness)
            }
            Spend::Tr => {
                let prevouts = [PrevOut {
                    amount: 0,
                    script: script_pubkey,
                }];
                let hash_type = u8::from(options.taproot_sighash_all);
                let sighash = tx
                    .taproot_midstate(&prevouts)?
                    .key_spend_sighash_with_type(0, hash_type)?;
                let mut sig = key.sign_taproot(&sighash)?.to_vec();
                if options.taproot_sighash_all {
                    sig.push(0x01);
                }
                (Vec::new(), vec![sig])
            }
        })
    }
}

/// The P2WSH output script of a witness script.
#[cfg(feature = "alloc")]
fn p2wsh_script(witness_script: &[u8]) -> [u8; 34] {
    let mut s = [0u8; 34];
    s[1] = 0x20;
    s[2..].copy_from_slice(&sha256_once(witness_script));
    s
}

// ---------------------------------------------------------------------------
// encoding
// ---------------------------------------------------------------------------

/// Consensus-encodes a witness stack: the item count, then each item with
/// its length, as compact sizes.
#[cfg(feature = "alloc")]
pub fn encode_witness<T: AsRef<[u8]>>(witness: &[T]) -> Vec<u8> {
    let mut out = BtcVarInt(witness.len() as u64).bytes();
    for item in witness {
        let item = item.as_ref();
        out.extend_from_slice(&BtcVarInt(item.len() as u64).bytes());
        out.extend_from_slice(item);
    }
    out
}

/// Reads a canonical compact size from the start of `buf`.
#[cfg(feature = "alloc")]
fn read_compact(buf: &mut &[u8]) -> Result<usize> {
    let (v, n) = BtcVarInt::decode(buf).ok_or(Error::UnexpectedEof)?;
    let min = match n {
        1 => 0,
        3 => 0xfd,
        5 => 0x1_0000,
        _ => 0x1_0000_0000,
    };
    if v.0 < min {
        return Err(Error::NonCanonical);
    }
    *buf = &buf[n..];
    usize::try_from(v.0).map_err(|_| Error::TooLarge)
}

/// Decodes a consensus-encoded witness stack, which must fill `bytes`.
///
/// Fails with [`Error::UnexpectedEof`] for truncated (or empty) data,
/// [`Error::TrailingData`] for bytes after the stack, and
/// [`Error::NonCanonical`] for a compact size that is not minimal.
#[cfg(feature = "alloc")]
pub fn decode_witness(mut bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let count = read_compact(&mut bytes)?;
    // each item takes at least its length byte
    if count > bytes.len() {
        return Err(Error::UnexpectedEof);
    }
    let mut stack = Vec::with_capacity(count);
    for _ in 0..count {
        let len = read_compact(&mut bytes)?;
        let item = bytes.get(..len).ok_or(Error::UnexpectedEof)?;
        stack.push(item.to_vec());
        bytes = &bytes[len..];
    }
    if !bytes.is_empty() {
        return Err(Error::TrailingData);
    }
    Ok(stack)
}

/// Decodes the text of a signature.
///
/// Text prefixed `smp` is a simple signature, `ful` a full one; `pof` (proof
/// of funds) fails with [`Error::UnsupportedFormat`]. Text without a prefix is
/// a [`Signature::Legacy`] if it decodes to 65 bytes starting with a BIP-137
/// header byte (27 to 42), and an unprefixed simple signature otherwise.
///
/// Fails with [`Error::Base64`] for bad base64, the errors of
/// [`decode_witness`] for a bad witness stack, and those of
/// [`BtcTx::from_bytes`] for a bad transaction.
#[cfg(feature = "alloc")]
pub fn decode_signature(text: &str) -> Result<Signature> {
    if let Some(rest) = text.strip_prefix(SIMPLE_PREFIX) {
        return Ok(Signature::Simple(decode_witness(&base64::decode(rest)?)?));
    }
    if let Some(rest) = text.strip_prefix(FULL_PREFIX) {
        return Ok(Signature::Full(BtcTx::from_bytes(&base64::decode(rest)?)?));
    }
    if text.starts_with(PROOF_OF_FUNDS_PREFIX) {
        return Err(Error::UnsupportedFormat);
    }
    let bytes = base64::decode(text)?;
    if bytes.len() == MessageSignature::LEN && SignatureHeader::from_byte(bytes[0]).is_ok() {
        return Ok(Signature::Legacy(MessageSignature::from_bytes(&bytes)?));
    }
    Ok(Signature::Simple(decode_witness(&bytes)?))
}

// ---------------------------------------------------------------------------
// verification
// ---------------------------------------------------------------------------

/// The required rules: invalid when they fail.
#[cfg(feature = "alloc")]
const REQUIRED_FLAGS: u32 = MANDATORY_SCRIPT_VERIFY_FLAGS
    | SCRIPT_VERIFY_STRICTENC
    | SCRIPT_VERIFY_LOW_S
    | SCRIPT_VERIFY_NULLFAIL
    | SCRIPT_VERIFY_MINIMALDATA
    | SCRIPT_VERIFY_CLEANSTACK
    | SCRIPT_VERIFY_MINIMALIF
    | SCRIPT_VERIFY_CONST_SCRIPTCODE
    | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE;

/// The upgradeable rules: inconclusive when they fail.
#[cfg(feature = "alloc")]
const UPGRADEABLE_FLAGS: u32 = SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS
    | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM
    | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION
    | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS
    | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE;

/// Verifies a signature (simple, full or legacy, see [`decode_signature`])
/// of `message` for `address`, of any Bitcoin-family network (decoded with
/// `"auto"`).
///
/// Fails with the address decoding error or the errors of
/// [`decode_signature`] for malformed input; a well-formed signature that
/// does not verify is [`Verification::Invalid`].
#[cfg(feature = "alloc")]
pub fn verify(address: &str, signature: &str, message: &[u8]) -> Result<Verification> {
    let script = decode_bitcoin_based_address("auto", address)?.script;
    verify_script(&script, signature, message)
}

/// Verifies a signature of `message` for the output script `script_pubkey`:
/// see [`verify`]. Legacy signatures use the Bitcoin magic.
#[cfg(feature = "alloc")]
pub fn verify_script(
    script_pubkey: &[u8],
    signature: &str,
    message: &[u8],
) -> Result<Verification> {
    Ok(match decode_signature(signature)? {
        Signature::Simple(witness) => {
            let witness: Vec<&[u8]> = witness.iter().map(Vec::as_slice).collect();
            verify_simple(script_pubkey, &witness, message)
        }
        Signature::Full(tx) => verify_full(script_pubkey, &tx, message),
        Signature::Legacy(sig) => {
            match super::verify_script(script_pubkey, &sig, BITCOIN_MAGIC.as_bytes(), message) {
                Ok(true) => Verification::Valid {
                    locktime: 0,
                    sequence: 0,
                },
                Ok(false) => Verification::Invalid(Error::InvalidSignature),
                Err(e) => Verification::Invalid(e),
            }
        }
    })
}

/// Verifies a simple signature, the witness stack of `to_sign`'s input, of
/// `message` for `script_pubkey`.
#[cfg(feature = "alloc")]
pub fn verify_simple(script_pubkey: &[u8], witness: &[&[u8]], message: &[u8]) -> Verification {
    let input = RawTxIn {
        witness,
        ..to_sign_input(script_pubkey, message, 0)
    };
    check_to_sign(script_pubkey, 0, 0, input)
}

/// Verifies a full signature, the signed `to_sign`, of `message` for
/// `script_pubkey`.
///
/// `to_sign` must have exactly one input, spending output 0 of `to_spend`,
/// and one output of 0 paying to `OP_RETURN` ([`Error::TxMismatch`]
/// otherwise): proofs of funds, with more inputs, are not supported.
#[cfg(feature = "alloc")]
pub fn verify_full(script_pubkey: &[u8], to_sign: &BtcTx, message: &[u8]) -> Verification {
    let [input] = to_sign.inputs.as_slice() else {
        return Verification::Invalid(Error::TxMismatch);
    };
    let [output] = to_sign.outputs.as_slice() else {
        return Verification::Invalid(Error::TxMismatch);
    };
    if input.txid != to_spend_txid(script_pubkey, message)
        || input.vout != 0
        || output.amount.0 != 0
        || output.script != OP_RETURN_SCRIPT
    {
        return Verification::Invalid(Error::TxMismatch);
    }
    let witness: Vec<&[u8]> = input.witnesses.iter().map(Vec::as_slice).collect();
    let input = RawTxIn {
        txid: input.txid,
        vout: input.vout,
        script_sig: &input.script,
        sequence: input.sequence,
        witness: &witness,
    };
    check_to_sign(script_pubkey, to_sign.version, to_sign.locktime, input)
}

/// Runs the checks on a `to_sign` of the required shape.
#[cfg(feature = "alloc")]
fn check_to_sign(
    script_pubkey: &[u8],
    version: u32,
    locktime: u32,
    input: RawTxIn<'_>,
) -> Verification {
    let inputs = [input];
    let tx = to_sign_tx(&inputs, version, locktime);

    // consensus size limits: the weight, and the size without witness data
    let stripped_inputs = [RawTxIn {
        witness: &[],
        ..input
    }];
    let base = to_sign_tx(&stripped_inputs, version, locktime).serialized_len();
    if base * 4 > 4_000_000 || base * 3 + tx.serialized_len() > 4_000_000 {
        return Verification::Invalid(Error::TooLarge);
    }

    if has_code_separator(script_pubkey, input.script_sig, input.witness) {
        return Verification::Invalid(Error::Script(ScriptError::OpCodeSeparator));
    }

    let prevouts = [PrevOut {
        amount: 0,
        script: script_pubkey,
    }];
    let pre = match PrecomputedTx::new(&tx, &prevouts) {
        Ok(pre) => pre,
        Err(e) => return Verification::Invalid(e),
    };
    let checker = match pre.checker(0) {
        Ok(c) => Bip322Checker(c),
        Err(e) => return Verification::Invalid(e),
    };
    let run = |flags| {
        btcscript::verify_script(
            input.script_sig,
            script_pubkey,
            input.witness,
            flags,
            &checker,
        )
    };
    if let Err(e) = run(REQUIRED_FLAGS) {
        return Verification::Invalid(Error::Script(e));
    }
    if run(REQUIRED_FLAGS | UPGRADEABLE_FLAGS).is_err()
        || has_annex(script_pubkey, input.witness)
        || !matches!(version, 0 | 2)
    {
        return Verification::Inconclusive;
    }
    Verification::Valid {
        locktime,
        sequence: input.sequence,
    }
}

/// The signature checker of a transaction, refusing hash types other than
/// `SIGHASH_ALL` (and, for BIP-340 signatures, the implied
/// `SIGHASH_DEFAULT`).
#[cfg(feature = "alloc")]
struct Bip322Checker<'p>(TxSignatureChecker<'p>);

#[cfg(feature = "alloc")]
impl SignatureChecker for Bip322Checker<'_> {
    fn check_ecdsa_signature(
        &self,
        sig: &[u8],
        pubkey: &[u8],
        script_code: &[u8],
        sigversion: SigVersion,
    ) -> bool {
        sig.last() == Some(&0x01)
            && self
                .0
                .check_ecdsa_signature(sig, pubkey, script_code, sigversion)
    }

    fn check_schnorr_signature(
        &self,
        sig: &[u8],
        pubkey: &[u8],
        sigversion: SigVersion,
        execdata: &ScriptExecutionData,
    ) -> core::result::Result<(), ScriptError> {
        if sig.len() == 65 && sig[64] != 0x01 {
            return Err(ScriptError::SchnorrSigHashtype);
        }
        self.0
            .check_schnorr_signature(sig, pubkey, sigversion, execdata)
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        self.0.check_lock_time(lock_time)
    }

    fn check_sequence(&self, sequence: i64) -> bool {
        self.0.check_sequence(sequence)
    }
}

/// Whether `script` contains `OP_CODESEPARATOR` (up to a truncated push).
#[cfg(feature = "alloc")]
fn script_has_code_separator(script: &[u8]) -> bool {
    let mut pc = 0;
    while let Some((op, _)) = get_script_op(script, &mut pc) {
        if op == 0xab {
            return true;
        }
    }
    false
}

/// The last push of a scriptSig, the redeem script of a P2SH spend.
#[cfg(feature = "alloc")]
fn last_push(script_sig: &[u8]) -> Option<&[u8]> {
    let mut pc = 0;
    let mut last = None;
    while let Some((op, data)) = get_script_op(script_sig, &mut pc) {
        last = (op <= 0x4e).then_some(data);
    }
    last
}

/// The witness without its annex, for a taproot spend.
#[cfg(feature = "alloc")]
fn strip_annex<'w>(witness: &'w [&'w [u8]]) -> (&'w [&'w [u8]], bool) {
    match witness {
        [rest @ .., last] if !rest.is_empty() && last.first() == Some(&0x50) => (rest, true),
        _ => (witness, false),
    }
}

/// Whether a taproot spend of `script_pubkey` carries an annex.
#[cfg(feature = "alloc")]
fn has_annex(script_pubkey: &[u8], witness: &[&[u8]]) -> bool {
    matches!(witness_program(script_pubkey), Some((1, p)) if p.len() == 32)
        && strip_annex(witness).1
}

/// Whether any script the spend executes contains `OP_CODESEPARATOR`: the
/// scriptSig, the scriptPubKey, a P2SH redeem script, a P2WSH witness script
/// or a tapscript.
#[cfg(feature = "alloc")]
fn has_code_separator(script_pubkey: &[u8], script_sig: &[u8], witness: &[&[u8]]) -> bool {
    if script_has_code_separator(script_sig) || script_has_code_separator(script_pubkey) {
        return true;
    }
    let mut program = witness_program(script_pubkey);
    let mut nested = false;
    if is_p2sh(script_pubkey)
        && let Some(redeem) = last_push(script_sig)
    {
        if script_has_code_separator(redeem) {
            return true;
        }
        program = witness_program(redeem);
        nested = true;
    }
    match program {
        Some((0, p)) if p.len() == 32 => witness
            .last()
            .is_some_and(|ws| script_has_code_separator(ws)),
        Some((1, p)) if p.len() == 32 && !nested => match strip_annex(witness).0 {
            [.., script, _control] => script_has_code_separator(script),
            _ => false,
        },
        _ => false,
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests;

#[cfg(test)]
mod hash_tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let mut a = [0u8; 32];
        hex::decode_to_slice(s, &mut a).unwrap();
        a
    }

    /// `bip-0322/basic-test-vectors.json`, `tx_hashes`, all for the P2WPKH
    /// script of `bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l`.
    #[test]
    fn hashes_and_txids() {
        let script = crate::address::decode_bitcoin_based_address(
            "bitcoin",
            "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l",
        )
        .unwrap()
        .script;
        for (msg, hash, to_spend, to_sign) in [
            (
                "",
                "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1",
                "c5680aa69bb8d860bf82d4e9cd3504b55dde018de765a91bb566283c545a99a7",
                "1e9654e951a5ba44c8604c4de6c67fd78a27e81dcadcfe1edf638ba3aaebaed6",
            ),
            (
                "Hello World",
                "f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a",
                "b79d196740ad5217771c1098fc4a4b51e0535c32236c71f1ea4d61a2d603352b",
                "88737ae86f2077145f93cc4b153ae9a1cb8d56afa511988c149c5c8c9d93bddf",
            ),
            (
                "UTF-8 support: \u{f6}\u{e4}\u{fc}\u{e9}\u{e0}\u{e8} \u{6d4b}\u{8bd5}\u{6587}\u{672c} \u{1f604}",
                "43936b237ea38c7794eb5d755e0d220b6db92ebfc5c8f482759d22b1286376d7",
                "c8f4f525fe8afb1bc09b44175bd2096f079c98425e8a1be676b712add1fb62f0",
                "8f488e06b89eafd019ec528109eafaf7f1d1811fd617aa1eeb9658f1c1be6586",
            ),
        ] {
            let msg = msg.as_bytes();
            assert_eq!(message_hash(msg), hex32(hash));
            assert_eq!(to_spend_txid(&script, msg), hex32(to_spend));
            assert_eq!(to_sign_txid(&script, msg), hex32(to_sign));
        }
    }
}
