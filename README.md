# outscript

[![CI](https://github.com/KarpelesLab/outscript-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/outscript-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/outscript.svg)](https://crates.io/crates/outscript)
[![docs.rs](https://img.shields.io/docsrs/outscript)](https://docs.rs/outscript)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Rust crate for generating output scripts, parsing/encoding addresses, and
building/signing transactions across multiple cryptocurrency networks.

This is a Rust port of the Go library
[`github.com/KarpelesLab/outscript`](https://github.com/KarpelesLab/outscript).
All cryptography is provided by the pure-Rust
[`purecrypto`](https://crates.io/crates/purecrypto) crate.

Upgrading from 0.4.1? Read the [migration notes](MIGRATION.md), especially
if you sign Polkadot extrinsics or log secret URIs.

## Supported Networks

| Network | Address Formats | Transactions |
|---------|----------------|--------------|
| Bitcoin | p2pkh, p2pk, p2wpkh, p2sh:p2wpkh, p2wsh, p2tr | `BtcTx` |
| Bitcoin testnet / signet, regtest | as Bitcoin (`tb` and `bcrt` segwit prefixes) | `BtcTx` |
| Bitcoin Cash (mainnet, `bitcoin-cash-testnet`, `bitcoin-cash-regtest`) | p2pkh, p2pk, p2sh, p2sh32 (CashAddr `bitcoincash:` / `bchtest:` / `bchreg:`, token-aware types 2 and 3) | `BtcTx` (CashTokens outputs, `SIGHASH_FORKID` types with `SIGHASH_UTXOS`) |
| Litecoin | p2pkh, p2pk, p2wpkh, p2sh:p2wpkh, p2tr | `BtcTx` |
| Dogecoin | p2pkh, p2pk | `BtcTx` |
| Namecoin | p2pkh, p2sh, p2wpkh | `BtcTx` |
| Monacoin | p2pkh, p2sh, p2wpkh | `BtcTx` |
| Dash | p2pkh, p2sh | `BtcTx` |
| Electraproto | p2pkh, p2sh, p2wpkh | `BtcTx` |
| EVM (Ethereum, etc.) | EIP-55 checksummed | `EvmTx` |
| Massa | AU (user) / AS (smart contract) | - |
| Solana | Base58 (32 bytes) | `SolanaTx` |
| Cardano | Shelley bech32 (addr / addr_test / stake) | `CardanoTx` |
| Zcash (transparent) | t1 / t3 base58check (tm / t2 on testnet) | `zcashtx::ZcashTx` (v5 and v6, ZIP-244 / ZIP-229), `zcash_builder::Builder` |
| Zcash (shielded) | Sapling `zs`, unified `u1` (Orchard, Sapling and transparent receivers) | `sapling` / `orchard` (Orchard and Ironwood pools): keys, notes, scanning, signatures, proofs, bundle builders |
| Tron | T... base58check | `trontx::TronTx` (TRX, TRC-10, TRC-20 / smart-contract calls, Stake 2.0 resources, votes) |
| Stellar | SEP-23 strkeys: `G...` accounts, `M...` muxed accounts, `S...` seeds and the other key types | `stellar::xdr::TransactionEnvelope` (every classic operation, Soroban contract calls / uploads / deployments with their auth and resources, fee bumps, legacy v0) |
| Monero | standard, integrated and subaddresses (mainnet, testnet, stagenet) | `monero::Transaction`, `monero::TransactionBuilder` (RingCT, CLSAG, Bulletproofs+) |
| Zano | standard, integrated and auditable | `zano::Transaction`, offline signing of wallet-prepared transactions |
| XRP Ledger | classic `r...` and X-addresses (`X...` / `T...`, with destination tags) | `xrp::XrpTx` (payments, checks, escrows, channels, offers, account setup, NFTs, AMMs, MPTs; single and multi-signing) |
| Kaspa | `kaspa:` (and `kaspatest:`, `kaspasim:`, `kaspadev:`): P2PK (Schnorr), P2PK-ECDSA, P2SH | `kaspa::TxRef` (heap-free) and `kaspa::KaspaTx`: versions 0 and 1, ids, hashes, every sighash type, P2PK signing, the script engine |
| Cosmos SDK (Cosmos Hub, Osmosis, Noble, Celestia, dYdX, Injective, Ethermint chains, ...) | bech32 accounts under any prefix (`cosmos1...`, `osmo1...`, `noble1...`, `inj1...`) and validators (`cosmosvaloper1...`); secp256k1 and Ethermint (EVM address) keys | `cosmos::Tx` (protobuf `TxRaw`; MsgSend, MsgDelegate, MsgUndelegate, MsgWithdrawDelegatorReward, IBC MsgTransfer, any other message as `Any`; `SIGN_MODE_DIRECT` and `SIGN_MODE_LEGACY_AMINO_JSON`) |
| Sui | `0x` + 64 hex (BLAKE2b-256 of scheme flag and key), `suiprivkey1...` keys | `sui::tx::TransactionData` (programmable transactions: SUI and object transfers, coin splits and merges, Move calls; intent signing, digests) |
| Aptos | AIP-40 `0x` addresses (short form for `0x0`..`0xf`), `ed25519-priv-0x...` keys | `aptos::tx::RawTransaction` / `SignedTransaction` (entry functions: APT, fungible asset and coin transfers; signing, hashes) |
| TON | raw `0:...` and user-friendly `EQ...` / `UQ...` (bounceable, testnet flags) | `ton::wallet` (v4r2 and v5r1 transfers: TON with comments, TEP-74 jettons; deployment; TEP-467 normalized hashes), `ton::cell` / `ton::boc` |
| Polkadot, Kusama, Asset Hub | SS58 (`1...` Polkadot, Kusama, `5...` generic; one- and two-byte prefixes) of sr25519, ed25519 and ECDSA accounts | `polkadot::extrinsic::SignedExtrinsic` (signed extrinsics v4: `Balances` transfers, Asset Hub `Assets.transfer` with USDT/USDC, fees in DOT or an asset, metadata hash; signing, decoding, hashes) |

Segwit addresses use the prefix (human-readable part) of their network:

| Network name | Segwit prefix | Base58 versions |
|--------------|---------------|-----------------|
| `bitcoin` | `bc` | Bitcoin |
| `bitcoin-testnet` (testnet3, testnet4, signet) | `tb` | testnet |
| `bitcoin-regtest` | `bcrt` | testnet |
| `litecoin` | `ltc` | Litecoin |
| `namecoin` | `nc` | Namecoin |
| `monacoin` | `mona` | Monacoin |
| `electraproto` | `ep` | Electraproto |

Every segwit network encodes and decodes p2wpkh, p2wsh and p2tr addresses
(BIP-350 bech32m applies to any prefix). `formats_per_network` lists p2tr only
where taproot is active: Bitcoin and its test networks, and Litecoin. Other
witness programs (versions 1 to 16, 2 to 40 bytes, as BIP-350 allows) are the
`witness_unknown` format: `guess_out` names them, and they render to and parse
from bech32m addresses. No network defines those versions yet, so anyone can
spend what is sent to them.

Bitcoin Cash outputs carry CashTokens (CHIP-2022-02) in a token prefix before
the locking bytecode, which `BtcTxOutput::script` keeps as on the wire:
`cashtoken::TokenData` parses and encodes it without allocating,
`BtcTxOutput::split_token`/`set_token` read and replace it, and
`BtcTx::add_token_output` pays tokens to token-aware CashAddr addresses only
(`decode_cashaddr` tells them apart). Signing with a `SIGHASH_FORKID` type
commits to the spent output's token prefix, taken from `prev_script`.

## Usage

### Address generation

```rust
use outscript::Script;
use outscript::crypto::secp256k1::SecpPrivateKey;
use outscript::crypto::ed25519;
use outscript::PubKey;

// Bitcoin / EVM (secp256k1)
let key = SecpPrivateKey::from_bytes(&seed).unwrap();
let s = Script::new(key.public_key());
let addr = s.address("p2wpkh", &["bitcoin"]).unwrap(); // bc1q...
let eth  = s.address("eth", &[]).unwrap();              // 0x...
let trx  = s.address("tron", &[]).unwrap();             // T...

// Solana / Massa (ed25519)
let pk = ed25519::public_from_seed(&seed);
let s = Script::new(PubKey::Ed25519(pk));
let sol = s.address("solana", &["solana"]).unwrap();    // base58

// Cardano (ed25519). "cardano" yields a Shelley enterprise address (payment
// credential only); pass "cardano-testnet" for the testnet form.
let addr = s.address("cardano", &[]).unwrap();                  // addr1...
let test = s.address("cardano", &["cardano-testnet"]).unwrap(); // addr_test1...

// Base (payment+stake) and reward addresses need two key hashes:
use outscript::{cardano_base_address, cardano_reward_address, cardano_key_hash};
let ph = cardano_key_hash(&payment_pub);
let sh = cardano_key_hash(&stake_pub);
let base   = cardano_base_address(&ph, &sh, "cardano").unwrap();  // addr1...
let reward = cardano_reward_address(&sh, "cardano").unwrap();     // stake1...
```

### Address parsing

```rust
use outscript::{parse_bitcoin_based_address, parse_evm_address, parse_solana_address, parse_massa_address};

let out = parse_bitcoin_based_address("auto", "1A1zP1...").unwrap(); // auto-detect
let out = parse_evm_address("0x2AeB8ADD...").unwrap();
let out = parse_solana_address("83astBRgu...").unwrap();
let out = parse_massa_address("AU16f3K8u...").unwrap();

// Tron (T...): the output's bytes are the 21-byte raw address (0x41 + hash)
use outscript::parse_tron_address;
let out = parse_tron_address("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t").unwrap();

// Cardano (addr / addr_test / stake / stake_test)
use outscript::parse_cardano_address;
let out = parse_cardano_address("addr1vx2fxv2umyhttkxyxp8...").unwrap();
let raw = out.bytes(); // raw address bytes (header + credentials), for a tx output

// TON, Cosmos SDK (the network names the chain: cosmos, osmosis, noble,
// injective, ...), Sui and Aptos, Kaspa, Litecoin MWEB stealth addresses
use outscript::{parse_cosmos_address, parse_kaspa_address, parse_move_address};
use outscript::{parse_mweb_address, parse_ton_address};
let out = parse_ton_address("auto", "UQAs9VlT6S776tq3...").unwrap(); // "ton" or "ton_bounceable"
let out = parse_cosmos_address("auto", "osmo1qctsnew9...").unwrap(); // flags ["osmosis"]
let out = parse_move_address("auto", "0x978c2139...").unwrap();      // "move": Sui or Aptos
let out = parse_kaspa_address("kaspa", "kaspa:qpauqsvk...").unwrap(); // the script public key
let out = parse_mweb_address("litecoin", "ltcmweb1qq20e...").unwrap(); // scan and spend keys
```

A key alone gives no TON address (it is a wallet contract's): `ton_v5r1`
(mainnet) and `ton_v4r2` are the formats of a key's standard wallets.

### Bitcoin transactions

Use `tx.add_net_output(network, address, satoshis)` to select the payment
network explicitly. Base58 version `0x32` means P2SH on Litecoin and P2PKH
on Monacoin. Version `0x37` means P2SH on Monacoin and P2PKH on Electraproto.
`add_output` and `add_net_output("auto", …)` reject both versions with
`Error::UnsupportedAddressVersion`. The low-level auto decoder still picks
the P2SH interpretation.

`BtcTx::sign` needs one signing entry per input, in input order. These
examples use test keys and made-up outpoints. For a real spend, use the
amount and script of each output being spent.

<!-- test-readme -->
```rust
use outscript::{BtcTx, BtcTxInput, BtcTxSign, Script};
use outscript::crypto::secp256k1::SecpPrivateKey;

let key0 = SecpPrivateKey::from_bytes(&[1; 32])?;
let key1 = SecpPrivateKey::from_bytes(&[2; 32])?;
let recipient = Script::new(key1.public_key()).address("p2wpkh", &["bitcoin"])?;
let input = |txid| BtcTxInput { txid, vout: 0, sequence: u32::MAX, ..Default::default() };

// Spend a 50,000 sat P2PK output and a 60,000 sat P2WPKH output.
let mut tx = BtcTx {
    version: 2,
    inputs: vec![input([0x11; 32]), input([0x22; 32])],
    ..Default::default()
};
tx.add_net_output("bitcoin", &recipient, 109_000)?;
tx.sign(&[
    BtcTxSign::new(&key0, "p2pk"),
    BtcTxSign::new(&key1, "p2wpkh").amount(60_000),
])?;
let bytes = tx.bytes();
assert_eq!(BtcTx::from_bytes(&bytes)?.inputs.len(), 2);

// A separate P2TR key-path spend (BIP-341, SIGHASH_DEFAULT).
let prev_spk = Script::new(key0.public_key()).generate("p2tr")?;
let mut taproot = BtcTx {
    version: 2,
    inputs: vec![input([0x33; 32])],
    ..Default::default()
};
taproot.add_net_output("bitcoin", &recipient, 99_000)?;
taproot.sign(&[BtcTxSign::new(&key0, "p2tr").amount(100_000).prev_script(prev_spk)])?;
assert_eq!(taproot.inputs[0].witnesses[0].len(), 64);
```

Taproot supports both raw `SecpPrivateKey` signing (the library applies the
BIP-341 tweak) and external signers implementing the [`Signer::sign_taproot`]
method (TSS / MuSig2 / FROST / HSM). Use [`crypto::secp256k1::taproot_tweak`]
and [`BtcTx::taproot_sighash`] to compute the tweaked key and sighash offline.
Every BIP-341 sighash type is supported (`.sighash(0x83)` for
`SINGLE|ANYONECANPAY`, and so on).

`extract_btc_input_sig` recognizes a wrapped `p2sh:p2wpkh` spend when
the redeem script matches the witness public key. `Out::hash` returns
the outer hash for wrapped formats and the script hash for P2WSH.

#### Bitcoin Core JSON

With `serde`, inputs use `txinwitness` for the witness stack and
`coinbase` for a coinbase script. The older `witnesses` spelling is still
accepted on input. Parse the original JSON directly into `BtcTx` or
`BtcAmount` to keep every decimal digit. An intermediate floating-point
value can lose satoshis. JSON numbers may use exponents and must represent
a whole number of satoshis.

<!-- test-readme -->
```rust
use outscript::BtcAmount;

let amount: BtcAmount = serde_json::from_str("2.50000001")?;
assert_eq!(amount.0, 250_000_001);
assert_eq!(serde_json::from_str::<BtcAmount>("1e-8")?, BtcAmount(1));
assert!(serde_json::from_str::<BtcAmount>("1e-9").is_err());
```

When reading an `Out`, Serde decodes the hex script into `Out::bytes()`.
The caller must check that its format name and network flags fit that script.

#### Unified opt-in sighash

Setting bit `0x20` (`btcraw::SIGHASH_UNIFIED`) in an input's sighash signs it
under the unified signature hash that Bitcoin Knots specifies
([`doc/unified-sighash.md`](https://github.com/bitcoinknots/bitcoin/blob/v29.4.1.knots20260508/doc/unified-sighash.md)).
It is one BIP-341-style message for every script type (bare/P2SH, segwit v0,
taproot key path and tapscript) and every hash type. It commits to every spent
output, so each entry needs `amount` and `prev_script`. It applies only on a
chain that activates it; elsewhere such signatures are invalid.

```rust
use outscript::btcraw::SIGHASH_UNIFIED;

let all = u32::from(SIGHASH_UNIFIED) | 0x01; // ALL|UNIFIED
tx.sign(&[
    BtcTxSign::new(&key0, "p2wpkh").amount(50_000).prev_script(spk0).sighash(all),
    BtcTxSign::new(&key1, "p2tr").amount(70_000).prev_script(spk1).sighash(all),
]).unwrap();
```

A PSBT input whose `PSBT_IN_SIGHASH_TYPE` sets the bit is signed the same
way (`ALL|UNIFIED` by default; other unified types need the opt-in described
under PSBT below). `RawTx::unified_sighash` computes the digest directly, including the annex
and codeseparator position.

### Taproot script trees

The `taproot` module builds script trees without allocating. A tree is a
slice of leaves in depth-first order with their depths, the same shape as the
BIP-371 tap tree:

```rust
use outscript::taproot::{
    TapLeaf, MAX_CONTROL_BLOCK_LEN, control_block_to_slice, p2tr_script_pubkey, tap_tree_root,
};

//        root
//       /    \
//   leaf_a    *          two scripts at depth 2 under one branch,
//            / \         one at depth 1
//      leaf_b   leaf_c
let leaves = [TapLeaf::new(1, &leaf_a), TapLeaf::new(2, &leaf_b), TapLeaf::new(2, &leaf_c)];
let root = tap_tree_root(&leaves).unwrap();
let script_pubkey = p2tr_script_pubkey(&internal_key, Some(&root)).unwrap();

let mut control_block = [0u8; MAX_CONTROL_BLOCK_LEN];
let n = control_block_to_slice(&internal_key, &leaves, 1, &mut control_block).unwrap();
```

Spend such an output through the key path by giving the signer the root, or
through a `<key> OP_CHECKSIG` leaf with its control block:

```rust
// key path: the internal key, tweaked with the tree's merkle root
tx.sign(&[BtcTxSign::new(&internal, "p2tr").amount(amt).prev_script(spk.clone())
    .tap_merkle_root(root)]).unwrap();

// script path: the leaf key signs untweaked; witness = [sig, script, control block]
tx.sign(&[BtcTxSign::new(&leaf_key, "p2tr").amount(amt).prev_script(spk)
    .tap_leaf(leaf_b.to_vec(), control_block[..n].to_vec())]).unwrap();
```

For other leaf scripts, compute the digest with `RawTx::taproot_sighash` (any
hash type, annex, code separator position), sign it with
`SecpPrivateKey::sign_schnorr`, and assemble the witness yourself.

### PSBT (BIP-174)

Parse, update, sign (fully or partially), combine, finalize and extract
Partially Signed Bitcoin Transactions. Every operation works on borrowed bytes
and writes into a caller buffer, so it also runs without `alloc`; the
`*_to_vec` variants below need `alloc`.

```rust
use outscript::psbt::Psbt;

// creator: from an unsigned BtcTx (or a btcraw::RawTx with create_to_slice)
let psbt = tx.to_psbt().unwrap();

// updater: attach what signers need
let psbt = Psbt::parse(&psbt)?.set_witness_utxo_to_vec(0, 100_000, &prev_spk)?;

// signer: signs every input the key is involved in
let (psbt, signed) = Psbt::parse(&psbt)?.sign_to_vec(&key)?;

// combiner / finalizer / extractor
let psbt = Psbt::parse(&psbt)?.combine_to_vec(&Psbt::parse(&other_signers_psbt)?)?;
let (psbt, finalized) = Psbt::parse(&psbt)?.finalize_to_vec()?;
let raw_tx = Psbt::parse(&psbt)?.extract_tx_to_vec()?;

// base64
let text = Psbt::parse(&psbt)?.to_base64();
let bytes = Psbt::decode_base64(&text)?;
```

Signing covers P2PKH, P2PK, multisig, P2WPKH, P2WSH, their P2SH-nested forms
and P2TR, through the `PsbtSigner` trait for external signers. The
implementation reproduces the BIP-174 test vectors byte for byte.

The PSBT creator supplies `PSBT_IN_SIGHASH_TYPE`. The default policy permits
`ALL`, `ALL|UNIFIED` and Taproot `DEFAULT`. Legacy, SegWit v0 and Taproot
can also sign `NONE`, `SINGLE` and types with `ANYONECANPAY` when explicitly
allowed. For example, `psbt.sign_to_vec_with_sighash_types(&key, &[0x01, 0x83])`
permits only `ALL` and `SINGLE|ANYONECANPAY`. The list replaces the defaults.
It does not change the type requested by the input.

Use these modes only when the protocol requires them. `NONE` leaves all
outputs unsigned, `SINGLE` covers only the output at the input's index, and
`ANYONECANPAY` allows other inputs to change. PSBT signing and finalization
reject `SINGLE` without a corresponding output. Review amounts and outputs
before signing.

Taproot supports both the key path and the script path. The finalizer
verifies signatures before using them. It prefers the key path and otherwise
spends through a `<key> OP_CHECKSIG` or `multi_a` leaf with enough signatures.

```rust
// updater: what a signer needs for an output that commits to a script tree
psbt.set_tap_internal_key(0, &internal_key, &mut out)?;
psbt.set_tap_merkle_root(0, &root, &mut out)?;
psbt.add_tap_leaf_script(0, &control_block[..n], &leaf_b, &mut out)?;
```

### MuSig2 (BIP-327, BIP-373)

The `musig2` module (`bitcoin`) implements MuSig2 without a heap: key sorting
and aggregation, plain and x-only tweaks (BIP-328 derivation from the
aggregate key, the BIP-341 taproot tweak), nonce generation and aggregation,
partial signing and verification, signature aggregation and
`deterministic_sign`. The secret nonce is consumed by signing, cannot be
cloned, and is wiped on drop. The result is an ordinary BIP-340 signature for
the (tweaked) aggregate key. It passes every BIP-327 test vector.

```rust
use outscript::musig2::{KeyAggContext, SessionContext, Tweak, nonce_agg, nonce_gen};

let agg = KeyAggContext::new(&pubkeys)?; // sort them first with key_sort if agreed
let tweaks = [Tweak::taproot(&agg.xonly_pubkey(), None)];
// round 1: `rand` must be fresh randomness for every nonce
let (secnonce, pubnonce) = nonce_gen(&rand, Some(&sk), &my_pk, None, Some(&sighash), None)?;
let aggnonce = nonce_agg(&all_pubnonces)?;
// round 2
let session = SessionContext::new(&aggnonce, &pubkeys, &tweaks, &sighash)?;
let psig = session.sign(secnonce, &sk)?;
let sig = session.partial_sig_agg(&all_psigs)?; // a BIP-340 signature
```

In PSBTs, BIP-373's participant keys, public nonces and partial signatures
are parsed, validated and combined. `Psbt::musig2_sessions` finds what an
input needs signed (key path or script leaf, with derivation and the taproot
tweak); `add_musig2_nonce` and `add_musig2_partial_sig` run a participant's
two rounds, and `musig2_aggregate_to_slice` writes the final
`PSBT_IN_TAP_KEY_SIG` / `PSBT_IN_TAP_SCRIPT_SIG` for the finalizer. The
BIP-373 vectors' partial signatures, made by Bitcoin Core, verify and
aggregate to the vectors' signatures.

```rust
let session = psbt.musig2_sessions(0)?.next().unwrap();
let (psbt, secnonce) = psbt.add_musig2_nonce_to_vec(0, &session, &key, &rand)?;
// ... once every participant's nonce is in:
let psbt = Psbt::parse(&psbt)?.add_musig2_partial_sig_to_vec(0, &session, &key, secnonce)?;
// ... once every partial signature is in:
let (psbt, added) = Psbt::parse(&psbt)?.musig2_aggregate_to_vec()?;
```

### Signed messages

`btcmessage` implements Bitcoin's `signmessage` / `verifymessage`: the
message digest (with the Bitcoin magic or another network's, such as
Litecoin's or Dogecoin's), 65-byte compact signatures with BIP-137 headers,
key recovery, and verification against P2PKH, P2WPKH and P2SH-P2WPKH
addresses. Electrum-style signatures (a plain compressed header on a segwit
address) verify too. It allocates nothing.

`btcmessage::bip322` adds BIP-322 generic signed messages (with `alloc`):
simple (`smp`) and full (`ful`) signatures, signed for P2PKH, P2WPKH,
P2SH-P2WPKH, P2TR key paths and single-key P2WSH/P2SH scripts, and verified
for any address through the script interpreter, multisig and time locks
included, with the BIP's valid, inconclusive and invalid states. Its `verify`
also accepts legacy signatures. Proofs of funds (`pof`) are not supported.

```rust
use outscript::btcmessage::{KeyKind, sign_message, verify_message};

let sig = sign_message(&key, b"Trust no one", KeyKind::P2wpkh);
let text = sig.to_base64(); // or to_base64_slice without alloc
assert!(verify_message("bc1q...", &text, b"Trust no one")?);

let smp = outscript::btcmessage::bip322::sign_simple(&key, "bc1p...", b"Trust no one")?;
assert!(outscript::btcmessage::bip322::verify("bc1p...", &smp, b"Trust no one")?.is_valid());
```

### Silent payments (BIP-352)

`silentpayments` (with `bitcoin`) implements BIP-352 without a heap: `sp1`/
`tsp1` addresses (bech32m, version 0 with forward-compatible reading of
versions 1 to 30, up to 1023 characters) and labels (`m = 0` for change); the
sender's side, summing the eligible inputs' private keys (odd-y taproot keys
negated) and producing each recipient's taproot output key with the per-scan-
key `k` counter and the `K_max` limit; and the receiver's, extracting each
input's public key as the BIP prescribes (P2TR with the NUMS script-path
exception, P2WPKH, P2SH-P2WPKH, P2PKH including malleated scriptSigs),
computing the `input_hash·A` tweak data light clients scan with, and finding
the outputs that pay the wallet with the private key tweak that spends them.
With `bip32`, `SilentPaymentKeys::from_bip32` derives the scan and spend keys
along `m/352'/coin'/account'/1'/0` and `.../0'/0`. It passes all of the BIP's
`send_and_receive_test_vectors.json`.

```rust
use outscript::silentpayments::{self, SenderKey, SilentPaymentAddress};

// sender: one output key per recipient
let recipient = SilentPaymentAddress::decode_with_hrp("sp", "sp1q...")?;
let outputs = silentpayments::create_outputs(
    &[SenderKey { secret: &input_secret, is_taproot: false }],
    &outpoints, // every input of the transaction
    &[recipient],
)?;

// receiver: the transaction's tweak data, then its taproot outputs
let tweak = silentpayments::tx_tweak_data(&inputs)?.expect("eligible");
let labels = [keys.label(0)?]; // always scan for change
let found = silentpayments::scan_outputs(
    keys.scan_secret(), &keys.spend_key(), &tweak, &taproot_output_keys, &labels[..],
)?;
let secret = keys.output_secret(&found[0])?; // b_spend + tweak
```

### Ethereum and Tron signed messages and typed data

`evmmessage` implements EIP-191 `personal_sign` (and version `0x00`, data
for an intended validator) and EIP-712 typed data, and their Tron versions:
TIP-191 (TronWeb's `signMessageV2`, prefix `"\x19TRON Signed Message:\n"`)
and TIP-712 (`T...` addresses, `trcToken`). Signatures are 65-byte
`r || s || v` (`v` = 27/28; 0/1 accepted on input, as is a high `s`, like
geth and ethers), shown in `0x` hex; verification recovers the signer's
address. Messages, signatures, domain separators and struct hashes
(`Eip712Domain`, `StructHasher`) need no heap; with `serde`, `TypedData`
encodes the whole JSON form of `eth_signTypedData_v4`.

```rust
use outscript::evmmessage::{Dialect, TypedData, sign_message, verify_message, verify_tron_message};

let sig = sign_message(&key, b"hello"); // Display: 0x...
assert!(verify_message("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", &sig.to_string(), b"hello")?);
assert!(verify_tron_message("TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC", tron_sig_hex, b"hello")?);

let data = TypedData::from_json(json, Dialect::Eip712)?; // or Dialect::Tip712
let digest = data.signing_hash()?;
let sig = data.sign(&key)?;
```

### BIP-32 HD keys

The `bip32` module derives secp256k1 keys from a seed (usually a BIP-39 seed)
along paths such as `m/84'/0'/0'/0/5`, and reads and writes xprv/xpub strings
with any version bytes (BIP-32's `xpub`/`tpub`, SLIP-132's `ypub`/`zpub`/...).
None of it needs a heap:

```rust
use outscript::bip32::{DerivationPath, ExtendedPrivKey, ExtendedPubKey, MAX_ENCODED_LEN, ZPUB};

let master = ExtendedPrivKey::from_seed(&seed).unwrap();
let account = master.derive_path(DerivationPath::parse("m/84h/0h/0h").unwrap()).unwrap();
let key = account.derive_path([0, 5]).unwrap();
let sig = key.private_key().sign_der(&digest); // a plain SecpPrivateKey

// watch-only: the account zpub derives the same public keys
let mut buf = [0u8; MAX_ENCODED_LEN];
let n = account.neuter().encode_to_slice(ZPUB, &mut buf).unwrap(); // zpub6...
let zpub = ExtendedPubKey::decode(core::str::from_utf8(&buf[..n]).unwrap(), ZPUB).unwrap();
let same = zpub.derive_path([0, 5]).unwrap();
assert_eq!(same.fingerprint(), key.fingerprint());
```

Decoding enforces BIP-32's validity rules (all of its test vector 5), and
`ExtendedKey::decode` accepts any known version and tells which kind it found.

### Output script descriptors

The `descriptor` module (`bitcoin` + `bip32` + `alloc`) parses, writes and
derives BIP-380 descriptors: `pk`, `pkh`, `wpkh`, `sh`, `wsh`, `multi`,
`sortedmulti`, `combo`, `raw`, `addr`, `rawtr` and `tr` with script trees
(leaves: `pk`, `pkh`, `multi_a`, `sortedmulti_a`), keys with origins, `/*`
ranges, BIP-389 `/<0;1>` multipath steps and BIP-390 `musig(...)` keys (with
`/NUM/*` derivation from the aggregate), with the descriptor checksum.
BIP-379 miniscript is supported inside `wsh()` and in `tr()` leaves: parsed,
type-checked with Bitcoin Core's sanity rules, compiled to script and
satisfied (`Descriptor::finalize_psbt_input` builds the witness from a PSBT's
signatures, preimages and timelocks). BIP-392 `sp(...)` descriptors give the
silent-payment scan and spend keys and the `sp1` address instead of a script.
`Descriptor::update_psbt_input` / `update_psbt_output` fill a PSBT from a
descriptor (BIP-32 and taproot derivations, scripts, and the BIP-373 MuSig2
participants); signers that keep their own secret nonces take part in MuSig2
through the `Musig2Signer` trait, and the finalizer aggregates the partial
signatures.

```rust
use outscript::descriptor::Descriptor;

let d = Descriptor::parse("wpkh([d34db33f/84h/0h/0h]xpub.../<0;1>/*)").unwrap();
let receive = d.address("bitcoin", 0, 5).unwrap(); // branch 0, index 5: bc1q...
let change = d.derive(1, 5).unwrap(); // the scripts, with redeem/witness scripts
println!("{d}"); // canonical form with its #checksum
let watch_only = d.to_public().unwrap(); // xprv/WIF keys become xpub/hex keys
```

### BIP-44 paths, SLIP-10 and BIP-85

`bip44` builds the standard paths (`Bip44Path::bip44`/`bip49`/`bip84`/`bip86`
and Cardano's `cip1852`) with the SLIP-44 coin types (`bip44::coin`,
`bip44::coin_type("litecoin")`). The registry is available with any feature
set. Recognized test networks map to coin type 1. Check the wallet's
derivation convention when restoring keys, since some wallets reuse their
mainnet paths for tests. `slip10` derives Ed25519 keys the way
Solana, Stellar, Sui and Aptos wallets do (SLIP-10, hardened only), and `bip85`
(with `bip32`) derives child BIP-39 mnemonics, WIF keys, xprvs and hex
entropy from one root key, plus the SHAKE256 DRNG. None of it needs a heap.

```rust
use outscript::{bip44, bip85, slip10::Ed25519ExtendedKey, solana::SolanaKey};

let path = bip44::Bip44Path::bip84(bip44::coin::BITCOIN, 0, 0, 5)?; // m/84'/0'/0'/0/5
let key = master.derive_path(path)?;

// Phantom/Solflare's first Solana account, m/44'/501'/0'/0'
let sol = Ed25519ExtendedKey::from_seed(&seed[..])?.derive_path(bip44::solana_path(0)?)?;
let address = SolanaKey(sol.public_key());

let mut buf = [0u8; outscript::bip39::MAX_MNEMONIC_LEN];
let child_words = bip85::bip39_mnemonic_to_slice(&master, Language::English, 12, 0, &mut buf)?;
```

### Script verification

The `btcscript` module (`bitcoin` + `alloc`) checks that an input's
scriptSig and witness validly spend the output it references, as a port of
Bitcoin Core's interpreter: every opcode and limit, P2SH, segwit v0, taproot
key and script paths with BIP-342 tapscript, and every verification flag. It
passes all of Core's `script_tests.json`, `tx_valid.json`, `tx_invalid.json`
and `sighash.json` vectors.

```rust
use outscript::btcscript::{verify_tx, PrecomputedTx, STANDARD_SCRIPT_VERIFY_FLAGS};

// prevouts: the output each input spends (amount and scriptPubKey), in order
verify_tx(&raw_tx, &prevouts, STANDARD_SCRIPT_VERIFY_FLAGS)?;

// which input fails, with Core's error (ScriptError::SigNullFail, ...)
let pre = PrecomputedTx::new(&raw_tx, &prevouts)?;
if let Err((index, err)) = pre.verify_all(STANDARD_SCRIPT_VERIFY_FLAGS) { /* ... */ }
```

`MANDATORY_SCRIPT_VERIFY_FLAGS` applies the consensus rules only.
`eval_script` runs a script on a stack for tooling. For Bitcoin Cash, use
`btcscript::bch::verify_bch_tx` or `verify_bch_input`. The CashVM supports
`SIGHASH_FORKID`, CashTokens, P2SH32 and the May 2025 and May 2026 upgrades.
BSV rules are outside these interpreters' scope.

### EVM transactions

An ERC-20 approval calls the token contract with zero native value. Pass
the spender address and allowance in the token's base units. This example
uses a test key and example addresses.

<!-- test-readme -->
```rust
use outscript::{AbiValue, EvmTx, U256};
use outscript::crypto::secp256k1::SecpPrivateKey;

let key = SecpPrivateKey::from_bytes(&[7; 32])?;
let token = "0x1111111111111111111111111111111111111111";
let spender = "0x2222222222222222222222222222222222222222";
let amount = U256::from(5_000_000u64);

// chain id, nonce, to, value, gas limit, max fee, max priority fee
let mut tx = EvmTx::eip1559(1, 0, token, 0u64, 60_000, 20_000_000_000u64, 1_000_000_000u64);
tx.call("approve(address,uint256)", &[
    AbiValue::Str(spender.into()),
    AbiValue::Uint(amount),
])?;
assert_eq!(&tx.data[..4], &[0x09, 0x5e, 0xa7, 0xb3]);
tx.sign(&key)?;
let raw = tx.to_bytes()?;
assert_eq!(EvmTx::from_bytes(&raw)?.sender_address()?, tx.sender_address()?);

// A separate ERC-20 transfer, with the next nonce.
let recipient = "0x3333333333333333333333333333333333333333";
let mut transfer = EvmTx::erc20_transfer(
    1, 1, token, recipient, amount, 60_000, 20_000_000_000u64, 1_000_000_000u64,
)?;
transfer.sign(&key)?;
```

`EvmTx::call` and `evm_call` check arguments against the signature. Write
tuple types in parentheses and omit spaces and field names. Use
`AbiValue::Bool` for `bool`, `Tuple` for tuple fields and `Array` for
both fixed arrays (`T[N]`) and dynamic arrays (`T[]`). Tuples and arrays
can nest up to 32 levels. The selector expands `uint` and `int` to their
256-bit forms, including inside tuples and arrays.

<!-- test-readme -->
```rust
use outscript::{AbiValue::{Array, Bool, Tuple, Uint64}, decode_evm_call, evm_call};

let flags = Array(vec![
    Tuple(vec![Uint64(7), Bool(true)]),
    Tuple(vec![Uint64(8), Bool(false)]),
]);
let method = "setFlags((uint,bool)[])";
let calldata = evm_call(method, &[flags])?;
assert_eq!(calldata.len(), 4 + 6 * 32); // selector, offset, length and four fields
let args = decode_evm_call(method, &calldata)?;
assert_eq!(evm_call(method, &args)?, calldata);
```

`decode_evm_call` checks the selector. Use `decode_abi(&["bool", "uint64"], &data)`
for return data or arguments without a selector. Both require canonical
offsets, padding and complete consumption of the input. The limit is 65,536
values including containers and their elements. Integers decode to `Uint` or
`Int256` at every width, addresses to 20-byte `Bytes` and UTF-8 strings to `Str`.

Use `EvmTx::legacy`, `eip2930`, `eip1559`, `eip4844` or `eip7702` to select
the transaction type. Set additional fields by assignment or with helpers
such as `with_data` and `with_access_list`. For legacy (type 0) transactions,
`EvmTx::from_bytes` recognizes the unsigned EIP-155 payload ending in
`[chain_id, 0, 0]` and preserves its chain ID for signing. A six-field
payload has no chain ID.

With the `serde` feature, JSON accepts calldata as `input` or `data`. If
both are present, their decoded bytes must match. An explicit `"to": null`
means contract creation for types 0, 1 and 2. Serialization writes `input`
and represents contract creation as `"to": "0x"`.

<!-- test-readme -->
```rust
use outscript::EvmTx;

let tx: EvmTx = serde_json::from_str(r#"{
    "type":"0x0", "chainId":"0x89", "gas":"0x186a0", "gasPrice":"0x3b9aca00",
    "to":null, "data":"0x60006000f3"
}"#)?;
let unsigned = EvmTx::from_bytes(&tx.sign_bytes()?)?;
assert!(!unsigned.signed);
assert_eq!(unsigned.chain_id, 137);
assert_eq!(unsigned.to, "0x");
assert_eq!(unsigned.data, [0x60, 0, 0x60, 0, 0xf3]);
```

`EvmTx::sign` and `evmraw::RawEvmTx::sign` return `Error::MissingChainId`
when `chain_id` is zero. To sign a legacy transaction without EIP-155
replay protection, use `sign_unprotected`. `EvmTx` also parses existing
unprotected transactions and recovers their senders.

EIP-4844 blob transactions and EIP-7702 set-code transactions are built,
signed, parsed and serialized by `EvmTx` (not by the heap-free `RawEvmTx`).
A blob transaction names its blobs by their versioned hashes, in the
canonical form that is signed, hashed and included in blocks (`to_bytes`,
`hash`). The network form for `eth_sendRawTransaction` also carries an
`EvmBlobSidecar` with the blobs and their KZG commitments and proofs (or,
from Osaka on, cell proofs), computed with the `kzg` feature (see below) or
given by a KZG library such as c-kzg: `with_blob_sidecar`, then
`to_network_bytes` / `parse_network_transaction`. The
authorizations of a set-code transaction are `EvmAuthorization`s, signed by
each delegating account and checked with `recover_authority`, without a heap.

<!-- test-readme -->
```rust
use outscript::{EvmAuthorization, EvmTx, Script};
use outscript::crypto::secp256k1::SecpPrivateKey;

let account_key = SecpPrivateKey::from_bytes(&[1; 32])?;
let sponsor_key = SecpPrivateKey::from_bytes(&[2; 32])?;
let account = Script::new(account_key.public_key()).address("eth", &[])?;
let delegate = [0x11; 20];

// the account delegates its code to a contract, on mainnet, at its nonce 0
let mut auth = EvmAuthorization::new(1u64, delegate, 0);
auth.sign(&account_key)?; // sign_any_chain for chain id 0, valid everywhere
// chain id, nonce, to, value, gas limit, max fee, max priority fee, authorizations
let mut tx = EvmTx::eip7702(
    1, 4, &account, 0u64, 100_000, 20_000_000_000u64, 1_000_000_000u64, vec![auth],
);
tx.sign(&sponsor_key)?;
assert_eq!(tx.to_bytes()?[0], 4);

// A separate blob transaction with a mock versioned hash.
let mut blob_tx = EvmTx::eip4844(
    1, 5, &account, 0u64, 100_000, 20_000_000_000u64, 1_000_000_000u64,
    1_000_000_000u64, vec![[1; 32]], // max fee per blob gas, versioned hashes
);
blob_tx.sign(&sponsor_key)?;
assert_eq!(blob_tx.to_bytes()?[0], 3);
```

### KZG commitments and proofs for blobs (EIP-4844, EIP-7594)

With the `kzg` feature (not in the default set), `kzg::KzgSettings` holds
Ethereum's KZG trusted setup (the ceremony output of c-kzg-4844's
`trusted_setup.txt`, embedded as compressed points: 390 KiB) and computes
and verifies, in pure Rust on purecrypto's BLS12-381, what a blob
transaction needs. The functions are those of the consensus specifications
and c-kzg-4844, checked against the consensus-spec-tests vectors:

- EIP-4844: `blob_to_kzg_commitment`, `compute_blob_kzg_proof`,
  `verify_blob_kzg_proof`, `verify_blob_kzg_proof_batch`,
  `compute_kzg_proof`, `verify_kzg_proof`;
- EIP-7594 (PeerDAS, from Osaka on): `compute_cells`,
  `compute_cells_and_kzg_proofs` (the FK20 algorithm),
  `verify_cell_kzg_proof_batch`, `recover_cells_and_kzg_proofs`.

`EvmBlobSidecar::v0_from_blobs` / `v1_from_blobs` build the sidecar of a
blob transaction from its blobs, and `verify_kzg_proofs` checks one as a
node does:

```rust
use outscript::{EvmBlobSidecar, EvmTx};
use outscript::kzg::KzgSettings;

let kzg = KzgSettings::shared(); // with `std`; KzgSettings::ethereum() otherwise
// each blob is 131072 bytes: 4096 big-endian field elements below the BLS modulus
let sidecar = EvmBlobSidecar::v1_from_blobs(kzg, vec![blob])?; // v0_from_blobs before Osaka
let mut tx = EvmTx::eip4844(1, 5, "0x<to>", 0u64, 21_000, 20_000_000_000u64,
    1_000_000_000u64, 1_000_000_000u64, sidecar.versioned_hashes())
    .with_blob_sidecar(sidecar);
tx.sign(&key)?;
let raw = tx.to_network_bytes()?; // for eth_sendRawTransaction
```

Loading the setup takes about 0.1 s (release build). A commitment or a
blob proof takes about 70 ms, verifying one about 2 ms. Cell proofs need
FK20 tables, built from the setup on first use (2.6 s of computation, spread
over the cores with `std`), then about 0.4 s of computation per blob
(spread over the cores too: about 0.12 s on 16 threads).

### Solana transactions

The examples below use a test seed, mock blockhash and example account keys.
`SolanaTx::hash()` returns the fee payer's signature. An unsigned transaction
returns `Error::NoSignature`, including after a wire round trip. Use
`verify()` to check all required signatures.

<!-- test-readme -->
```rust
use outscript::crypto::ed25519::public_from_seed;
use outscript::solana::{new_solana_tx, transfer_instruction, SolanaKey, SolanaTx};

let seed = [1; 32];
let from = SolanaKey(public_from_seed(&seed));
let to = SolanaKey([2; 32]);
let blockhash = SolanaKey([3; 32]);
let ix = transfer_instruction(from, to, 1_000_000); // lamports
let mut tx = new_solana_tx(from, blockhash, &[ix])?;
let unsigned = SolanaTx::from_bytes(&tx.to_bytes()?)?;
assert_eq!(unsigned.hash(), Err(outscript::Error::NoSignature));
tx.sign(&[seed])?;
let signed = SolanaTx::from_bytes(&tx.to_bytes()?)?;
signed.verify()?;
assert_eq!(signed.hash()?, tx.hash()?);
```

`solana::token` builds the SPL Token and Token-2022 instructions of a token
payment (`transfer_checked`, `transfer`, `approve_checked`, `close_account`,
`sync_native`), the associated token account's `create_associated_token_account`
(and `_idempotent`), and Memo program memos; the ATA address depends on the
token program:

```rust
use outscript::solana::{token, token_program};

let program = token_program(); // or token::token_2022_program() for Token-2022 mints
let from = token::associated_token_address_with_program(owner, usdc, program)?;
let to = token::associated_token_address_with_program(recipient, usdc, program)?;
let ixs = [
    token::create_associated_token_account_idempotent(owner, recipient, usdc, program)?,
    token::transfer_checked(program, from, usdc, to, owner, 1_500_000, 6), // 1.5 USDC
    token::memo(b"invoice 42", &[]),
];
```

For v0, supply each table's active addresses in on-chain order to
`new_solana_tx_v0_with_tables`. It keeps signers, program IDs and the
durable nonce account static. Instruction indices count the static keys
first, then loaded writable keys, then loaded read-only keys. Verify the
table contents and final transaction size before submitting. The low-level
`new_solana_tx_v0` appends lookup descriptors but compiles every instruction
account as a static key.

<!-- test-readme -->
```rust
use outscript::solana::{
    new_solana_tx_v0_with_tables, transfer_instruction, SolanaAddressLookupTable, SolanaKey,
};

let payer = SolanaKey([1; 32]);
let blockhash = SolanaKey([2; 32]);
let recipients = [SolanaKey([3; 32]), SolanaKey([4; 32])];
let table = SolanaAddressLookupTable { account_key: SolanaKey([5; 32]), addresses: &recipients };
let instructions = recipients.map(|to| transfer_instruction(payer, to, 1_000_000));
let tx = new_solana_tx_v0_with_tables(payer, blockhash, &[table], &instructions)?;
let message = tx.message_v0.unwrap();
assert_eq!(message.account_keys.len(), 2); // payer and system program
assert_eq!(message.address_table_lookups[0].writable_indexes, [0, 1]);
```

`new_solana_tx_v1` builds a v1 transaction (SIMD-0385, up to 4096 bytes).
Fee and resource requests move from ComputeBudget instructions into a
`SolanaTxConfig`, and the signatures trail the message.

<!-- test-readme -->
```rust
use outscript::crypto::ed25519::public_from_seed;
use outscript::solana::{new_solana_tx_v1, transfer_instruction, SolanaKey, SolanaTxConfig};

let seed = [1; 32];
let from = SolanaKey(public_from_seed(&seed));
let blockhash = SolanaKey([3; 32]);
let ix = transfer_instruction(from, SolanaKey([2; 32]), 1_000_000);
let config = SolanaTxConfig::new()      // unset = minimum (0 CU, 32 KiB heap, ...)
    .with_priority_fee(5_000)           // total lamports, not per compute unit
    .with_compute_unit_limit(200_000);
let mut tx = new_solana_tx_v1(from, blockhash, config, &[ix])?;
tx.sign(&[seed])?;
assert_eq!(tx.to_bytes()?[0], 0x81);
```

`SolanaTx::from_bytes` recognizes all three formats.

### Cardano transactions

Builds Shelley/Conway-era transactions: a CBOR-encoded body (inputs, outputs,
fee, optional TTL and validity start), ADA and native-asset outputs, staking and
governance certificates, reward withdrawals, minting under native script
policies, transaction metadata (with its auxiliary data hash), required signers,
and Ed25519 vkey witnesses. The transaction id and signing digest are
`blake2b-256` of the transaction body. `CardanoTx::from_bytes` parses those
fields out of any transaction and keeps the original bytes, so the id and every
field it does not model (Plutus scripts, collateral, votes, ...) are preserved.

```rust
use outscript::{CardanoTx, CardanoInput, CardanoOutput, parse_cardano_address};

let to = parse_cardano_address("addr1vx2fxv2umyhttkxyxp8...").unwrap();

let mut tx = CardanoTx::new(
    vec![CardanoInput::new(prev_txid /* 32 bytes */, 0)],
    vec![CardanoOutput::new(to.bytes(), 1_000_000)], // lovelace; set `assets` for tokens
    170_000,                                         // fee
)
.with_ttl(41_000_000); // optional (slot)

// Sign with one or more 32-byte standard Ed25519 seeds (a vkey witness per seed)
tx.sign(&[seed]).unwrap();

let data = tx.to_bytes().unwrap(); // CBOR transaction
let txid = tx.hash().unwrap();           // blake2b-256 of the body
```

Staking: register the stake key, delegate to a pool and the vote to a DRep (or
always abstain), signed by the payment and the stake keys; withdraw rewards
later.

```rust
use outscript::{CardanoCertificate, CardanoCredential, CardanoDrep, CardanoWithdrawal};

let credential = CardanoCredential::KeyHash(cardano_key_hash(&stake_pub));
let mut tx = CardanoTx::new(inputs, outputs, fee)
    .with_certificate(CardanoCertificate::Registration { credential, deposit: 2_000_000 })
    .with_certificate(CardanoCertificate::StakeDelegation { credential, pool: pool_id })
    .with_certificate(CardanoCertificate::VoteDelegation {
        credential,
        drep: CardanoDrep::AlwaysAbstain,
    });
tx.sign(&[payment_seed, stake_seed]).unwrap();

let reward = parse_cardano_address("stake1...").unwrap();
let tx = CardanoTx::new(inputs, outputs, fee)
    .with_withdrawal(CardanoWithdrawal::new(reward.bytes(), rewards_balance));
```

Minting with a native script policy, and metadata:

```rust
use outscript::{CardanoMetadatum, CardanoMint, CardanoNativeScript};

let policy = CardanoNativeScript::All(vec![
    CardanoNativeScript::PubKey(cardano_key_hash(&policy_pub)),
    CardanoNativeScript::InvalidHereafter(160_000_000),
]);
let tx = CardanoTx::new(inputs, outputs, fee)
    .with_ttl(150_000_000)
    .with_mint(CardanoMint::new(policy.hash(), *b"Token", 1)) // negative burns
    .with_native_script(policy)
    .with_metadata(674, CardanoMetadatum::Map(vec![(
        CardanoMetadatum::text("msg"),
        CardanoMetadatum::List(vec![CardanoMetadatum::text("hello")]),
    )]));
```

Cardano HD wallets (CIP-1852) use BIP32-Ed25519 *extended* keys, which store an
already-expanded 64-byte secret and cannot be used as a standard Ed25519 seed.
Sign with those (or any external/HSM signer) through the `CardanoSigner` trait:

```rust
use outscript::CardanoExtendedKey;

// secret is the 64-byte extended secret (e.g. the first 64 bytes of an xprv)
let ext = CardanoExtendedKey::new(&secret).unwrap();
tx.sign_with(&[&ext]).unwrap(); // standard Ed25519 signature, verifiable as usual
```

#### HD key derivation (CIP-1852 / BIP32-Ed25519)

Derive keys from BIP-39 entropy using the Icarus master-key scheme and the
CIP-1852 path `m/1852'/1815'/account'/role/index`:

```rust
use outscript::{cardano_icarus_master_key, cardano_harden as h, cardano_key_hash,
    cardano_base_address};

let master = cardano_icarus_master_key(&entropy, &[]).unwrap(); // &[] = no passphrase

// payment key m/1852'/1815'/0'/0/0 and stake key m/1852'/1815'/0'/2/0
let spend = master.derive_path(&[h(1852), h(1815), h(0), 0, 0]).unwrap();
let stake = master.derive_path(&[h(1852), h(1815), h(0), 2, 0]).unwrap();

let ph = cardano_key_hash(&spend.public_key());
let sh = cardano_key_hash(&stake.public_key());
let addr = cardano_base_address(&ph, &sh, "cardano").unwrap(); // addr1...

// `spend` signs transactions directly via sign_with.
// Watch-only soft derivation (no private key) is available from an xpub:
let xpub = master.derive_path(&[h(1852), h(1815), h(0), 0]).unwrap()
    .extended_public_key().unwrap();
let child = xpub.derive_child(0).unwrap();
```

Native tokens are added via `CardanoOutput.assets` (`CardanoAsset { policy_id,
asset_name, amount }`). Plutus scripts, certificates, staking actions and
metadata are out of scope.

### Zcash transactions (transparent)

Zcash's transparent side is Bitcoin-like: P2PKH outputs and ECDSA scriptSigs.
What differs is the v5 header and the ZIP-244 digests, personalized
BLAKE2b-256 trees rather than double SHA-256. `zcashtx::ZcashTx` borrows its
transparent inputs and outputs, and any Sapling or Orchard bundle as raw
bytes, so a transparent input can be signed inside a transaction built by a
shielded wallet too (the digests only hash the bundles' fields). Everything
runs without `alloc`.

```rust
use outscript::zcashtx::{ZcashTx, ZcashTxIn, ZcashTxOut, branch};

let inputs = [ZcashTxIn { txid: prev_txid, vout: 1, ..Default::default() }];
let outputs = [ZcashTxOut { amount: 90_000, script: &dest_script }];
let tx = ZcashTx {
    consensus_branch_id: branch::NU6_2,   // the upgrade in force when mined
    expiry_height: current_height + 40,
    inputs: &inputs,
    outputs: &outputs,
    ..Default::default()
};
// what each input spends: its amount and scriptPubKey
let prevouts = [ZcashTxOut { amount: 100_000, script: &my_script }];
let signed = tx.sign(&[&key], &prevouts)?;   // one key per input, SIGHASH_ALL
let txid = tx.txid()?;
```

`sighash` gives any ZIP-244 signature digest (all hash types, with or without
`ANYONECANPAY`, and the shielded one), `sign_input_to_slice` one scriptSig,
and `parse_into` reads a v5 or v6 transaction back. Shielded spends and outputs
(Sapling, Orchard and, in v6, Ironwood) are built with `zcash_builder::Builder`
and the `zcash-sapling-prover` / `zcash-orchard-prover` features, which also
verify proofs. Keys, shielded addresses and note scanning are in the `sapling`
and `orchard` modules. Transparent addresses go through
`decode_zcash_address` / `parse_zcash_address`, and `encode_address_to_slice`
with the `zcash` or `zcash-testnet` network.

### Tron transactions

Tron transactions are protobuf messages. Their id is the SHA-256 of the
`raw_data`, and that id is what each signer signs, into a 65-byte recoverable
signature. `trontx::TronTx` holds the raw data (reference block, expiration,
timestamp, fee limit, memo) and its one contract; it serializes the fields the
way java-tron does, so its ids match the network's. Everything runs without
`alloc`.

```rust
use outscript::tron::{address_from_pubkey, address_from_str};
use outscript::trontx::{TronTx, trc20_transfer_data};

let me = address_from_pubkey(&key.public_key());
let to = address_from_str("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")?;

// 1 TRX (in sun); the reference block is a recent block's height and id
let tx = TronTx {
    expiration: now_ms + 60_000,
    timestamp: now_ms,
    ..TronTx::transfer(me, to, 1_000_000)?
}
.with_ref_block(block_height, &block_id);
let sig = tx.sign(&key)?;
let txid = tx.txid()?;
let raw = tx.encode_signed(&[sig])?;  // the Transaction message, for broadcast

// a TRC-20 transfer is a smart-contract call; fee_limit bounds the energy
let data = trc20_transfer_data(&to, 5_000_000);          // 5 USDT (6 decimals)
let tx = TronTx {
    expiration: now_ms + 60_000,
    timestamp: now_ms,
    ..TronTx::trc20_transfer(me, usdt_contract, &data, 30_000_000)?
}
.with_ref_block(block_height, &block_id);

// staking (Stake 2.0): freeze for energy, delegate it, vote, claim rewards
use outscript::trontx::{TronResource, TronVote};
let freeze = TronTx::freeze_balance_v2(me, 100_000_000, TronResource::Energy)?;
let lend = TronTx::delegate_resource(me, to, TronResource::Energy, 50_000_000, Some(28_800))?; // locked ~1 day
let votes = [TronVote { address: sr, count: 100 }];
let vote = TronTx::vote_witness(me, &votes)?;
let claim = TronTx::withdraw_balance(me)?;
```

The resource and staking contracts have typed constructors and variants:
`freeze_balance_v2`, `unfreeze_balance_v2`, `withdraw_expire_unfreeze`,
`delegate_resource` (with an optional lock period), `undelegate_resource`,
`cancel_all_unfreeze_v2`, `vote_witness` and `withdraw_balance`. Other
contracts go through `TronTx::new` with a `TronContract` (a TRC-10 transfer,
any smart-contract call, or a contract as its raw protobuf parameter). The integer fields are `int64` on the wire (`int32` for the
permission id and the contract type), so `txid`, `sign`, `signer` and every
encoder return `Error::TooLarge` for a value above the signed maximum rather
than the id or signature of a transaction the network would read as negative;
`TronTx::validate` checks the same up front.

Nodes build transactions too (`createtransaction` and friends return a
`raw_data_hex`). `TronTx::parse` reads that back, so a wallet can show what it
is about to sign, and rejects anything it could not reproduce byte for byte.
Or sign the bytes as they are: `sign_txid(&sha256(raw_data), &key)`, then
`transaction_to_slice` to wrap raw data and signatures for broadcast.
`TronTx::signer` / `recover_signer` give the address behind a signature, and
`parse_transaction` splits a signed `Transaction` into raw data and signatures.
Addresses go through `tron::address_from_str` / `address_to_slice` (raw
21-byte form) or `decode_tron_address` / `parse_tron_address` (as an `Out`).

### XRP Ledger

The `xrp` module covers XRP Ledger accounts and the transactions a wallet
sends. Accounts are the RIPEMD-160 of the SHA-256 of a 33-byte public key
(compressed secp256k1, or Ed25519 behind an `0xED` byte), written as classic
`r...` addresses or as X-addresses that carry a destination tag. Family seeds
(`s...`, `sEd...`) derive keys as rippled and `ripple-keypairs` do. Addresses,
seeds, keys, signing and amounts need no heap.

<!-- test-readme -->
```rust
use outscript::xrp::{IssuedAmount, XAddress, XrpAmount, XrpPrivateKey, XrpSeed, XrpTx, address_from_str};

let key = XrpPrivateKey::from_seed(&"sEdSKaCy2JT7JaM7v95H9SxkhP9wS2r".parse::<XrpSeed>()?)?;
let to = address_from_str("rJrRMgiRgrU6hDF4pgu5DXQdWyPbY35ErN")?;

// 1 XRP (in drops), fee 12 drops, account sequence 7
let mut tx = XrpTx::payment(key.account_id(), to, XrpAmount::Drops(1_000_000), 12, 7);
tx.last_ledger_sequence = Some(90_000_000);
tx.sign(&key)?;
let blob = tx.encode()?;  // tx_blob, for `submit`
let id = tx.hash()?;      // the transaction id

// an X-address is an account and a destination tag in one string
let x: XAddress = "XVLhHMPHU98es4dbozjVtdWzVrDjtV8AqEL4xcZj5whKbmc".parse()?;
assert_eq!(x.tag, Some(0));
```

`XrpTx` encodes and decodes rippled's canonical binary form (fields sorted by
type and field code) for `Payment` (XRP, issued-currency and MPT amounts,
`SendMax`, `DeliverMin`, paths, `InvoiceID`), `TrustSet`, `AccountSet`,
`OfferCreate` / `OfferCancel`, escrows, checks, payment channels,
`SetRegularKey`, `SignerListSet`, `AccountDelete`, `TicketCreate`,
`DepositPreauth`, the `NFToken*`, `AMM*` and `MPToken*` types (one
`XrpTxBody` variant and struct each), with the common fields (`Flags`, `LastLedgerSequence`, `SourceTag` /
`DestinationTag`, `TicketSequence`, `NetworkID`, memos). A blob with a field
it does not model is refused rather than half-read. The single signature
covers `STX\0` and the signing fields (secp256k1 signs their SHA-512Half,
DER with a low S; Ed25519 the bytes); `multisign` and `add_signer` build
multi-signed transactions (`SMT\0` and the signer's account), and `verify`
checks either kind. With `serde`, `XrpTx` reads and writes the `tx_json` form
(a node's `DeliverMax` is read as `Amount`, and X-addresses in `Account` and
`Destination` as the classic address and its tag).

### Stellar transactions

Stellar keys are ed25519: an `S...` seed is the private key and its public key
is the `G...` account. `stellar::StrKey` encodes and decodes every SEP-23 type
with SEP-23's strict checks, and `stellar::sep5_key` derives the SEP-5 wallet
key `m/44'/148'/account'` from a BIP-39 seed; both run without `alloc`. A
transaction is signed by its hash, the SHA-256 of `network id || envelope type
|| transaction XDR` (`stellar::transaction_hash`, also heap-free); with `alloc`,
`stellar::xdr` encodes and decodes the envelopes (the base64 Horizon shows as
`envelope_xdr`) byte for byte.

```rust
use outscript::stellar::{self, StrKey, xdr::*};

let StrKey::Seed(seed) = StrKey::decode("SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN")? else {
    unreachable!()
};
let source = outscript::crypto::ed25519::public_from_seed(&seed);
let mut tx = Transaction::new(MuxedAccount::Ed25519(source), 100, seq_num + 1);
tx.memo = Memo::text("invoice 42")?;
tx.operations.push(Operation::new(OperationBody::Payment {
    destination: "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ".parse()?,
    asset: Asset::credit("USDC", usdc_issuer)?,
    amount: 25_000_000, // 2.5 USDC (7 decimals)
}));

let net = stellar::network_id(stellar::MAINNET_PASSPHRASE);
let mut env = TransactionEnvelope::Tx(TransactionV1Envelope::new(tx));
env.sign(&net, &seed)?;
let hash = env.hash(&net)?;        // the transaction id
let b64 = env.to_base64()?;        // for Horizon's POST /transactions

// and back
let env = TransactionEnvelope::from_base64(&b64)?;
```

Every operation type decodes: the classic ones (payments, path payments,
offers, trust lines and their flags, options, data entries, claimable
balances, clawbacks, sponsorship, liquidity pools, ...) and Soroban's
`InvokeHostFunction` (contract calls with `ScVal` arguments and
`SorobanAuthorizationEntry`s, Wasm uploads, contract creation),
`ExtendFootprintTtl` and `RestoreFootprint`, with the transaction's
`SorobanTransactionData` (footprint, resources, resource fee). Preconditions
may be time bounds or V2, and legacy v0 envelopes decode and hash as their v1
form. `stellar::sign_payload` signs for signed-payload (CAP-40) signers.

### Kaspa

The `kaspa` module follows rusty-kaspa. Addresses are its CashAddr-like
bech32 variant (`kaspa:qp...`): the version byte (0 for a Schnorr x-only
key, 1 for a compressed ECDSA key, 8 for a script hash) and the payload,
with CashAddr's 40-bit polymod over the prefix. `KaspaAddress::script` gives
the script it stands for (`OP_DATA_32 <x> OP_CHECKSIG`,
`OP_DATA_33 <key> OP_CHECKSIGECDSA`, `OP_BLAKE2B OP_DATA_32 <hash> OP_EQUAL`)
and `KaspaAddress::from_script` goes back.

`kaspa::TxRef` borrows a transaction's parts and needs no heap: its hashing
serialization, its id (a BLAKE2b keyed with `TransactionID` for version 0,
a keyed BLAKE3 of the payload digest and the rest from version 1), its hash
(with signature scripts and the storage mass), the Schnorr and ECDSA
signature hashes for all six hash types (with the `SigHashReusedValues`
cache shared across inputs), and P2PK signing and verification.
`kaspa::txscript` is rusty-kaspa's script engine: every opcode (KIP-10
introspection and the covenant opcodes included), its limits and the script
unit budget each input commits to; `TxRef::verify_inputs` checks a
transaction as the node does. Zero-knowledge proofs (`OP_ZKPRECOMPILE`) are
not verified.

<!-- test-readme -->
```rust
use outscript::crypto::secp256k1::SecpPrivateKey;
use outscript::kaspa::{self, KaspaInput, KaspaOutput, KaspaTx, KaspaUtxo, Outpoint, Prefix,
    ScriptPublicKey, SigHashType};

let key = SecpPrivateKey::from_bytes(&[7u8; 32])?;
let me = kaspa::p2pk_address(Prefix::Mainnet, &key);
let to: kaspa::KaspaAddress =
    "kaspa:qpauqsvk7yf9unexwmxsnmg547mhyga37csh0kj53q6xxgl24ydxjsgzthw5j".parse()?;

// spend 2 KAS held by `me`: 1.5 KAS to `to`, the rest back minus the fee
let utxos = vec![KaspaUtxo::new(200_000_000, ScriptPublicKey::from_address(&me))];
let mut tx = KaspaTx::new(
    0,
    vec![KaspaInput::new(Outpoint::new([0x11; 32], 0))],
    vec![
        KaspaOutput::new(150_000_000, ScriptPublicKey::from_address(&to)),
        KaspaOutput::new(49_990_000, ScriptPublicKey::from_address(&me)),
    ],
);
tx.sign(&utxos, &key, SigHashType::ALL)?;
tx.verify(&utxos)?;
let id = tx.id();
let json = tx.to_json(); // rusty-kaspa's RpcTransaction form, for submitTransaction
```

Version 1 transactions (the covenants hard fork) commit to a compute budget
per input instead of a signature operation count, and their outputs may
carry a covenant binding; both versions are covered. `KaspaTx::from_json`
also reads the protowire form REST indexers relay. Only P2PK and P2PK-ECDSA
inputs are signed; P2SH spends need their redeem script built by hand.

### Cosmos SDK transactions

The `cosmos` module covers the Cosmos SDK chains. An account is the bech32 of
20 account bytes under the chain's prefix: for a Cosmos key
(`/cosmos.crypto.secp256k1.PubKey`) the RIPEMD-160 of the SHA-256 of the
compressed key, for an Ethermint key (`/ethermint.crypto.v1.ethsecp256k1.PubKey`,
Injective's `/injective.crypto.v1beta1.ethsecp256k1.PubKey`) its EVM address.
`cosmos::Address` decodes and encodes any prefix, converts between chains
and to and from validator (`valoper`) addresses, and needs no heap; so do the
`SignDoc` digest (`cosmos::sign_doc_digest`), signing (64 bytes `r || s`,
low-S; SHA-256 for Cosmos keys, Keccak-256 for Ethermint ones) and the
transaction hash (the upper-case hex SHA-256 of the `TxRaw`).

<!-- test-readme -->
```rust
use outscript::cosmos::{
    Address, AuthInfo, Coin, Fee, KeyType, Msg, MsgTransfer, SignerInfo, Tx, TxBody,
};
use outscript::crypto::secp256k1::SecpPrivateKey;

let key = SecpPrivateKey::from_bytes(&[7u8; 32])?;
let me = Address::from_public_key("noble", KeyType::Secp256k1, &key.public_key())?;

// 5 USDC from Noble to Osmosis over IBC, timing out at a given time (ns)
let transfer = MsgTransfer::new(
    "channel-1",
    Coin::new(5_000_000, "uusdc"),
    &me.to_string(),
    "osmo1...",
)
.with_timeout_timestamp(1_800_000_000_000_000_000);
let mut tx = Tx::new(
    TxBody::new(vec![Msg::Transfer(transfer)]).with_memo("invoice 42"),
    AuthInfo::new(
        vec![SignerInfo::new(KeyType::Secp256k1, &key.public_key(), 3)], // sequence
        Fee::new(vec![Coin::new(20_000, "uusdc")], 200_000),
    ),
);
tx.sign(&key, "noble-1", 434_877)?; // chain id, account number
let tx_bytes = tx.encode();        // TxRaw, for /cosmos/tx/v1beta1/txs
let hash = tx.hash_hex();          // as explorers show it

// and back: a node's base64 `tx`, decoded, parses into the same messages
let parsed = Tx::decode(&tx_bytes)?;
parsed.verify(0, "noble-1", 434_877)?;
```

`Tx::decode` reads `MsgSend`, `MsgDelegate`, `MsgUndelegate`,
`MsgWithdrawDelegatorReward` and IBC `MsgTransfer` into their types and keeps
any other message as its `Any`, and refuses what it would not encode back
byte for byte, so a parsed transaction hashes, signs and verifies as the
original. A signer info in `SIGN_MODE_LEGACY_AMINO_JSON` (Ledger) signs the
sorted amino JSON `StdSignDoc` instead of the protobuf `SignDoc`. The tests
check real Cosmos Hub, Noble, Osmosis, Injective and Dymension transactions
(round trip, hash and signature, in both sign modes) and the cosmjs fixtures.

### Sui transactions

A Sui address is the BLAKE2b-256 of a signature-scheme flag (0 for ed25519, 1
for secp256k1, 2 for secp256r1) and the public key. `sui::PrivateKey` reads and
writes the SIP-15 `suiprivkey1...` strings, and `sui::derive_ed25519_key`
derives the wallet key `m/44'/784'/account'/0'/0'` from a BIP-39 seed; both run
without `alloc`. A transaction is signed by the BLAKE2b-256 of the intent
`[0, 0, 0]` and its BCS, a personal message by that of `[3, 0, 0]` and the
message as a BCS byte vector; the serialized signature is `flag || signature
|| public key`, and the transaction digest (its id) is the base58 of the
BLAKE2b-256 of `"TransactionData::" || bcs`. With `alloc`, `sui::tx` encodes
and decodes `TransactionData` V1 byte for byte: programmable transactions with
pure, owned, shared and receiving inputs and every command, gas data and
expirations.

```rust
use outscript::sui::{Address, Digest, PrivateKey, tx::*};

let key: PrivateKey = "suiprivkey1qrwsjvr6gwaxmsvxk4cfun99ra8uwxg3c9pl0nhle7xxpe4s80y05ctazer".parse()?;
let sender = key.address()?;
// send 1 SUI (10^9 MIST) out of the gas coin: SplitCoins then TransferObjects
let ptb = ProgrammableTransaction::transfer_sui("0xbad".parse()?, 1_000_000_000);
let gas_coin = ObjectRef::new(coin_id, coin_version, coin_digest);
let tx = TransactionData::new(sender, ptb, GasData::new(vec![gas_coin], sender, gas_price, 5_000_000));

let sig = tx.sign(&key)?;
let tx_bytes = tx.to_base64();   // with sig.to_string() (base64), for executeTransaction
let digest = tx.digest();        // base58, the transaction id
```

Secp256r1 keys sign too (ECDSA over the SHA-256 of the intent digest), and
secp256k1 ones when the `secp256k1` curve is built (`sui::derive_ecdsa_key`
derives both, at `m/54'/784'/0'/0/0` and `m/74'/784'/0'/0/0`); system
transactions fail to decode with `Error::UnsupportedTxType`.
`sui::multisig::GenericSignature` decodes and verifies multisig, passkey
and ML-DSA-65 signatures. For zkLogin, including a zkLogin member of a
multisig, call `verify_transaction_with_jwks` with the transaction BCS,
the OpenID providers' RSA keys and the appropriate `ZkLoginEnv`. The caller
must check the authenticator's maximum epoch against the current epoch.

### Aptos transactions

An Aptos ed25519 account's address is its authentication key, the SHA3-256 of
`public key || 0x00` (or, for a `SingleKey` account, of the BCS
`AnyPublicKey` and `0x02`), written as AIP-40 asks: in full, except `0x0` to
`0xf`. `aptos::PrivateKey` reads and writes AIP-80's `ed25519-priv-0x...`, and
`aptos::derive_ed25519_key` derives `m/44'/637'/account'/0'/0'`. A raw
transaction is signed over `SHA3-256("APTOS::RawTransaction") || bcs`, and a
signed transaction's hash is `SHA3-256(SHA3-256("APTOS::Transaction") || 0x00
|| bcs)`; both run without `alloc`. With `alloc`, `aptos::tx` builds, signs and
decodes `RawTransaction` and `SignedTransaction` with entry-function payloads.

```rust
use outscript::aptos::{AccountAddress, MAINNET_CHAIN_ID, PrivateKey, tx::*};

let key: PrivateKey = "ed25519-priv-0xc5338cd251c22daa8c9c9cc94f498cc8a5c7e1d2e75287a5dda91096fe64efa5".parse()?;
let to: AccountAddress = "0x3c5109e7507a425092d068249e80a666a26e854938c55b12ea7f518f5b224daf".parse()?;

// APT (0x1::aptos_account::transfer), or a fungible asset such as USDC by its metadata address
let payload = EntryFunction::apt_transfer(to, 1_000_000);
let payload = EntryFunction::fungible_asset_transfer(usdc_metadata, to, 2_500_000);

let raw = RawTransaction::new(key.address(), sequence_number, payload.into(), 2_000, 100, expiration_secs, MAINNET_CHAIN_ID);
let signed = raw.sign(&key);
let body = signed.to_bcs();  // POST /v1/transactions, application/x.aptos.signed_transaction+bcs
let hash = signed.hash();
```

Scripts, multisig-account and orderless (nonce) payloads decode and encode
too, as do every authenticator: multi-ed25519, `SingleKey` and `MultiKey`
(ed25519, secp256k1, WebAuthn, keyless, SLH-DSA), multi-agent and fee payer
(signed over `RawTransactionWithData`), and account abstraction.
`SignedTransaction::verify` checks signatures including SLH-DSA-SHA2-128s.
For keyless or federated keyless accounts, use `verify_keyless` with
`aptos::keyless::KeylessVerifier`. Supply the providers' keys, the chain's
Groth16 verifying key and configuration, and the current time in microseconds.
Both methods leave the check against the accounts' current authentication
keys to the caller.

### TON

`ton::Address` reads and writes TON addresses in both forms, the raw
`workchain:hex` and the user-friendly base64 (`EQ...` bounceable, `UQ...`
non-bounceable, `kQ...`/`0Q...` on the testnet) with its CRC16 checksum, and
`ton::mnemonic` turns the 24 TON words into the wallet's ed25519 key (TON's
own PBKDF2 scheme, not BIP-39's seed); both run without `alloc`. With
`alloc`, `ton::cell` builds and reads cells (with their hashes, levels and
depths), `ton::boc` encodes and decodes bags of cells as the node does, and
`ton::wallet` computes v4r2 and v5r1 wallet addresses from a public key and
signs their transfers. The first message carries the wallet's `StateInit` to
deploy it.

```rust
use outscript::ton::message::{InternalMessage, JettonTransfer};
use outscript::ton::wallet::{self, SendMessage, WalletV5R1};
use outscript::ton::{Address, FriendlyAddress};

let wallet = WalletV5R1::new(public_key, 0, wallet::MAINNET_GLOBAL_ID);
let me = wallet.address()?;
println!("{}", FriendlyAddress::new(me, false, false)); // UQ...

// 1 TON with a comment, and 10 USDT (6 decimals) through the sender's
// jetton wallet (its address comes from the jetton master)
let to: Address = "UQCNaO9VAv2q3q5n4AiDeS5q_i_5Sc4ED6iasfxwCbHFI-wJ".parse()?;
let pay = InternalMessage::new(to, 1_000_000_000, false).with_comment("invoice 42")?;
let usdt = JettonTransfer::new(10_000_000, to, Some(me)).to_cell()?;
let jetton = InternalMessage::new(my_usdt_wallet, 50_000_000, true).with_body(usdt);
let msgs = [
    SendMessage::internal(wallet::SEND_MODE_DEFAULT, &pay)?,
    SendMessage::internal(wallet::SEND_MODE_DEFAULT, &jetton)?,
];
let body = wallet.transfer(seqno, valid_until, &msgs)?.sign(&private_key)?;
let ext = wallet.external_message(body, seqno == 0)?; // deploys at seqno 0
let boc = ext.to_cell()?.to_boc_base64(); // for toncenter's sendBoc
let id = ext.normalized_hash()?;          // the hash explorers show
```

The hash a wallet shows for a transfer is the TEP-467 normalized hash of its
external message (`ton::message::normalized_hash` reads it from any inbound
external message cell): unlike the message cell's own hash, it does not change
when a relay re-packs the message. A jetton wallet's address is known to its
jetton master (`get_wallet_address`); `ton::wallet` computes it for the
reference jetton implementation and for USDT's, given the wallet code the
master's `get_jetton_data` returns, but other jettons lay out their wallets
their own way.

### Polkadot, Kusama and Asset Hub

`polkadot::sr25519` signs and verifies schnorrkel sr25519 signatures (on
purecrypto's ristretto255, with Merlin transcripts) under Substrate's
`substrate` context, and expands seeds the way Substrate does.
`polkadot::SecretUri` reads `subkey`'s secret URIs, `phrase//hard/soft///password`
(or a `0x` seed), into sr25519 keypairs, ed25519 seeds or ECDSA keys, with
hard and soft derivation as `sp-core` does it; mnemonics follow
`substrate-bip39` (PBKDF2 of the BIP-39 *entropy*, not BIP-39's seed) and need
the `bip39` feature. `polkadot::ss58` encodes and decodes SS58 addresses
with canonical prefixes from 0 through 16,383, excluding reserved values
46 and 47. `polkadot::extrinsic` builds the signed extrinsics (format
4) of the `Balances` transfers and Asset Hub's `Assets.transfer` (USDT is
asset 1984, USDC 1337): the signed extensions (mortality, nonce, tip, the
fee asset of `ChargeAssetTxPayment`, `CheckMetadataHash`, and the
signed-only versions, genesis and checkpoint hashes), the signing payload,
signatures by sr25519, ed25519 or ECDSA keys, the encoding
`author_submitExtrinsic` takes, decoding, and the extrinsic hash; all of it
without a heap. Pallet and call indices differ per runtime: the constants
are those of the current Polkadot, Kusama and Asset Hub runtimes (spec
2007001).

```rust
use outscript::polkadot::{SecretUri, ss58::{self, Ss58Address}};
use outscript::polkadot::extrinsic::*;

let key = SecretUri::parse(phrase)?.sr25519(None)?;
let me = ss58::AccountId32(key.public_key().to_bytes());
println!("{}", me.to_ss58(ss58::POLKADOT)?); // 1...

// 10 USDT (6 decimals) on Polkadot Asset Hub, the fee paid in USDT too
let to: Ss58Address = "14n8ferDrb3uorc5esxHgt2gePPFDTSn4qvxBywVEosejVFL".parse()?;
let call = assets_transfer(ASSET_HUB_ASSETS_TRANSFER, USDT_ASSET_ID, &to.account().into(), 10_000_000);
let era = Era::mortal(64, best_block);
let fee = Payment::Asset(Some(FeeAsset::asset_hub_asset(USDT_ASSET_ID)));
let extra = Extra::new(era, nonce, fee);
// spec and transaction versions from `state_getRuntimeVersion`, and the
// hash of block `era.birth(best_block)` as the checkpoint
let additional = Additional::new(spec_version, tx_version, POLKADOT_ASSET_HUB_GENESIS, birth_hash);
let tx = SignedExtrinsic::sign(call.as_bytes(), extra, &additional, &Signer::Sr25519(&key))?;
let mut raw = [0u8; 256];
let n = tx.encode_to_slice(&mut raw)?; // for author_submitExtrinsic
let id = tx.hash();                    // the hash explorers show
```

### Payment URIs

The `uri` module (with `alloc`) reads and writes the payment links wallets
open from web pages and scan from QR codes, each scheme with its chain
feature: BIP-21/BIP-321 (`bitcoin:`, and the same form for `litecoin:`,
`dogecoin:`, `dash:` and Bitcoin Cash's `bitcoincash:`), EIP-681
(`ethereum:`), ZIP-321 (`zcash:`), the Monero wallet's `monero:` and Solana
Pay transfer and transaction requests (`solana:`). The parsers percent-decode
labels and messages. EVM targets may include ENS names, which the caller
resolves. A target named `pay-alice.eth` prints as `ethereum:pay-pay-alice.eth`
so the optional payment marker stays separate from the name.

<!-- test-readme -->
```rust
use outscript::BtcAmount;
use outscript::uri::{BitcoinUri, EvmTarget, EvmUri, ZcashUri};

let uri = BitcoinUri::parse_for_network(
    "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=20.3&label=Luke-Jr",
    "bitcoin",
)?;
assert_eq!(uri.amount, Some(BtcAmount(2_030_000_000)));
// BIP-321: no on-chain address, a Lightning invoice instead
let ln = BitcoinUri::parse_unchecked("bitcoin:?lightning=lnbc420bogusinvoice")?;

// EIP-681: an ERC-20 transfer, numbers in scientific notation allowed
let req = EvmUri::parse("ethereum:0x89205a3a3b2a69de6dbf7f01ed13b2108b2c43e7/transfer?address=alice.eth&uint256=2.5e6")?;
let (to, amount) = req.transfer_args()?.unwrap(); // (Ens("alice.eth"), 2500000)

// ZIP-321: several payments in one request, memos for shielded recipients
let zec = ZcashUri::parse("zcash:?address=tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU&amount=123.456&address.1=ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez&amount.1=0.789&memo.1=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg")?;
assert_eq!(zec.payments.len(), 2);
```

Use `parse_for_network` or `check_network` on `BitcoinUri` and `ZcashUri`
to check the intended network. Bitcoin's path and SegWit alternatives
must agree. Lightning, BOLT 12 and silent payment instructions need
separate validation. `ZcashUri::new` assigns free indices to subsequent
unindexed payments. Call `check` before formatting to verify indices,
addresses, amount and memo limits, asset constraints and custom parameters.

Bitcoin and Zcash reject unknown `req-` parameters. The EVM, Monero and
Solana parsers preserve unknown fields, including those starting with `req-`.

`SolanaPayRequest::parse` distinguishes direct transfers from HTTPS
transaction requests. The wallet handles HTTP and checks the returned
transaction. For a transfer, `SolanaUri` preserves the decimal amount as
text. Use `lamports()` for SOL or `amount_units(mint_decimals)` for a token.

### Moving PSBTs around: UR and BBQr

Air-gapped signers take PSBTs in and out as QR codes, in one of two text
encodings. Both are implemented down to the strings — what goes into the QR
codes, or comes out of a scanner — and need no chain feature.

**Uniform Resources** (`bcur`, [BCR-2020-005]) carry CBOR as bytewords. Long
payloads become a fountain-coded stream of parts: the receiver needs no
particular one of them, only enough of them.

```rust
use outscript::bcur::{self, Decoder, Encoder};

// a PSBT travels as a CBOR byte string, in fragments of at most 200 bytes
let cbor = bcur::bytes_to_cbor(&psbt);
let mut encoder = Encoder::new(bcur::TYPE_CRYPTO_PSBT, &cbor, 200)?;
// "ur:crypto-psbt/1-3/lpadaxcs...": show these in a loop until the other
// side is done; uppercase them for smaller QR codes
let part = encoder.next_part().to_ascii_uppercase();

// the other way: feed whatever the scanner sees, in any order, any case
let mut decoder = Decoder::new();
while !decoder.receive(&scan()?)? {}
assert_eq!(decoder.ur_type(), Some("crypto-psbt"));
let psbt = bcur::cbor_to_bytes(decoder.message().unwrap())?;
```

Short payloads are single-part (`bcur::encode` / `bcur::decode`), and
`bcur::bytewords` has the three bytewords styles on their own.

**BBQr** (`bbqr`, [Coinkite's specification][BBQr]) cuts a file into numbered
parts, in hex, base32, or compressed then base32. Every part has to be
received, in any order.

```rust
use outscript::bbqr::{self, FileType, Joiner};

// parts of at most 2132 characters: a version 27 QR code. Compressed if
// that makes the file smaller, as base32 otherwise.
let parts = bbqr::split(&psbt, FileType::PSBT, 2132)?; // "B$ZP0300..."

let mut joiner = Joiner::new();
while !joiner.receive(&scan()?)? {
    println!("{} of {}", joiner.received_part_count(), joiner.part_count());
}
let (file_type, psbt) = joiner.finish()?;
```

Compressed data stays within the 1 KiB window the specification asks for, so
that hardware wallets can decompress it. The compressor ([compcol]'s
`embed::flate`) is a small one: close to zlib on the likes of PSBTs, where
little repeats, and a long way behind on very repetitive files. Anything zlib produces is decompressed.

Both decoders bound what untrusted parts can make them allocate
(`Decoder::with_limits`, `Joiner::with_max_len`).

[BCR-2020-005]: https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md
[BBQr]: https://github.com/coinkite/BBQr/blob/master/BBQr.md
[compcol]: https://crates.io/crates/compcol

### BIP-39 mnemonics

`bip39` turns 16 to 32 bytes of entropy into 12 to 24 English words and
back, checks their checksum, and stretches them into the 64-byte seed that
BIP-32 derives keys from. None of it needs a heap.

```rust
use outscript::bip39::{self, Language};

let mut buf = [0u8; bip39::MAX_MNEMONIC_LEN];
let words = bip39::entropy_to_mnemonic_to_slice(Language::English, &entropy, &mut buf)?;

bip39::validate(Language::English, words)?; // word count, words, checksum
let entropy = bip39::mnemonic_to_entropy(Language::English, words)?; // wiped on drop
let seed = bip39::mnemonic_to_seed(words, "passphrase"); // Zeroizing<[u8; 64]>
```

Errors tell an unknown word (and where it is) from a wrong word count and a
bad checksum. `Language::word_index_by_prefix` finds a word by its first four
letters. Only the English list is included: the others need Unicode NFKD
normalization, and so does a non-ASCII passphrase, which callers must
normalize themselves.

### Block rewards

Rewards are scheduled subsidies in the smallest unit, excluding fees.
The cumulative total includes the genesis coinbase and can differ from
the spendable supply.

<!-- test-readme -->
```rust
use outscript::{block_reward, cumulative_reward, reward_in_range};

assert_eq!(block_reward("bitcoin", 840_000)?, 312_500_000);
let total = cumulative_reward("bitcoin", 840_000)?;
assert_eq!(total - cumulative_reward("bitcoin", 839_999)?, 312_500_000);
assert_eq!(reward_in_range("dogecoin", 199_999, 200_000)?, 375_000 * 100_000_000);
assert_eq!(cumulative_reward("dogecoin", 144_999)?, 61_226_986_837u128 * 100_000_000);
```

- Dogecoin heights 1 through 144,999 require
  `dogecoin_block_reward(height, &previous_hash)` with the hash in display
  order. For those heights `block_reward` returns `Error::MissingBlockContext`.
  `cumulative_reward` includes verified mainnet totals at genesis, 99,999
  and every height from 144,999 onward. `reward_in_range` can include
  either randomized era in full. For partial eras use
  `dogecoin_reward_with_hashes(first, last, previous_hashes)`.
- **Dash heights 1 through 1,987,775 give a lower bound with `block_reward`.**
  Use `dash_block_reward(height, previous_bits)` with the previous header's
  compact target for the difficulty-dependent result. Its `regular` field
  covers miners and masternodes. The `treasury` reserve is separate.
  `cumulative_reward` returns `Error::MissingBlockContext` past genesis
  for Dash. Use `dash_reward_with_bits(first, last, previous_bits)` or
  extend a verified total with `reward_in_range` from height 1,987,776.

Both header iterators take one `(previous_height, value)` per requested
block in the header-dependent interval, in order, including complete eras.
For example, blocks 1 and 2 need headers 0 and 1. Supply validated mainnet
headers. All ranges include both endpoints and exclude Dash treasury reserves.

## Cargo features

Chains are opt-in. Each chain feature enables its modules, output-script
formats and address codecs, and pulls in only the curve arithmetic it needs
from `purecrypto`. All chains are enabled by default.

| Feature | Enables | Curve |
|---------|---------|-------|
| `bitcoin` | Bitcoin-family scripts and addresses, `btcraw`, `BtcTx`, PSBT, MuSig2 (`musig2`), signed messages (`btcmessage`), silent payments (`silentpayments`), script guessing, `BtcAmount`, block rewards | `secp256k1` |
| `evm` | EIP-55 addresses, `evmraw`, ABI helpers, the 256-bit `U256`/`I256`, signed messages and typed data (`evmmessage`: EIP-191, EIP-712), and with `alloc` `EvmTx` and the dynamic ABI codec (`AbiValue`, `AbiBuffer`, `evm_call`, `decode_abi`, `decode_evm_call`) | `secp256k1` |
| `solana` | addresses, program-derived addresses, `SolanaTx` | `ed25519` |
| `cardano` | Shelley addresses, BIP32-Ed25519 derivation, `CardanoTx` | `ed25519` |
| `massa` | addresses | `ed25519` |
| `zcash` | transparent addresses, `zcashtx` (v5 and v6 transactions, their ids and sighashes, signing, ZIP-317 fees), and with `alloc` `zcash_builder` (one builder for transparent, Sapling, Orchard and Ironwood parts; the shielded parts need the prover features) | `secp256k1` |
| `tron` | addresses, `trontx` (protobuf transactions: TRX, TRC-10 and smart-contract calls, ids, signing, parsing), signed messages and typed data (`evmmessage`: TIP-191, TIP-712) | `secp256k1` |
| `zcash-sapling` | `sapling`: Jubjub, ZIP-32 keys, `zs` addresses, notes, note encryption and scanning, RedJubjub, typed bundles | `zcash` |
| `zcash-orchard` | `orchard`: Pallas/Vesta, Sinsemilla, Poseidon, ZIP-32 keys, unified addresses, notes, note encryption and scanning, RedPallas, typed bundles | `zcash` |
| `zcash-shielded` | both shielded pools | `zcash-sapling`, `zcash-orchard` |
| `zcash-sapling-prover` | `sapling::groth16`, `sapling::circuit`, `sapling::prover`, `sapling::builder`: Sapling spend and output proofs and a shielded bundle builder. Needs the Sapling parameter files at run time; not in the default set | `zcash-sapling`, `alloc` |
| `zcash-orchard-prover` | `orchard::halo2`, `orchard::circuit`, `orchard::builder`: Orchard Action proofs (create and verify, embedded verifying keys) and a shielded bundle builder. Needs no parameter files; not in the default set | `zcash-orchard`, `alloc` |
| `stellar` | `stellar`: SEP-23 strkeys, SEP-5 keys, transaction hashes and signing, and with `alloc` XDR envelopes (`stellar::xdr`, fee bumps included) | `ed25519` |
| `monero` | `monero`: addresses, keys, mnemonic seeds (12 languages), scanning over the whole chain history, CLSAG, fee estimates, and with `alloc` transactions, verification of every signature and range-proof type, Bulletproofs+, decoy selection and transaction building | `ed25519` |
| `zano` | `zano`: addresses, wallet keys, scanning, and with `alloc` transactions of every mainnet era, full transaction verification (incl. assets and PoS proofs), proofs and offline signing | `ed25519` |
| `xrp` | `xrp`: classic and X-addresses, family seeds and keys, signing, amounts (XRP, issued currencies, MPTs), and with `alloc` `XrpTx` (Payment, TrustSet, AccountSet: binary codec, signing, multi-signing, ids; with `serde` the `tx_json` form) | `secp256k1`, `ed25519` |
| `kaspa` | `kaspa`: addresses and their scripts, Schnorr and ECDSA keys, transaction ids, hashes and sighashes (versions 0 and 1), P2PK and P2PK-ECDSA signing and verification, without a heap; with `alloc` `KaspaTx` (hashing serialization; with `serde` the RPC JSON form) | `secp256k1` |
| `cosmos` | `cosmos`: bech32 account and validator addresses of secp256k1 and Ethermint keys, `SignDoc` digests, signing and transaction hashes, and with `alloc` `cosmos::Tx` (protobuf `TxBody`/`AuthInfo`/`TxRaw`, bank, staking, distribution and IBC transfer messages, parsing, `SIGN_MODE_DIRECT` and `SIGN_MODE_LEGACY_AMINO_JSON`) | `secp256k1` |
| `sui` | `sui`: addresses, `suiprivkey` keys and their derivation, intent signing (transactions and personal messages), digests, and with `alloc` BCS `TransactionData` (`sui::tx`); with it, `bcs` | `ed25519` |
| `aptos` | `aptos`: AIP-40 addresses, keys (derivation, AIP-80), signing messages, transaction hashes, and with `alloc` BCS `RawTransaction`/`SignedTransaction` (`aptos::tx`); with it, `bcs` | `ed25519` |
| `ton` | `ton`: raw and user-friendly addresses and TON mnemonics without a heap, and with `alloc` cells, bags of cells, messages (comments, jetton transfers, TEP-467 normalized hashes) and the v4r2 and v5r1 wallets (addresses, signing, deployment) | `ed25519` |
| `polkadot` | `polkadot`: sr25519 (schnorrkel over ristretto255), secret URIs with hard and soft derivation (with `bip39`, mnemonics), SS58 addresses, and signed extrinsics (`Balances` and `Assets` transfers, signed extensions, sr25519/ed25519/ECDSA signing, encoding, decoding, hashes), all without a heap | `ed25519`, `secp256k1`, purecrypto's `ristretto255` |
| `kzg` | `kzg`: KZG commitments and proofs of EIP-4844 blobs and the cell proofs of EIP-7594 (compute, verify, recover), with Ethereum's trusted setup embedded (390 KiB), and `EvmBlobSidecar::v0_from_blobs`/`v1_from_blobs`/`verify_kzg_proofs`. Not in the default set | `evm`, `alloc`, purecrypto's `bls` (BLS12-381) |

The transports are features too, independent of any chain and enabled by
default:

| Feature | Enables | Dependency |
|---------|---------|------------|
| `bcur` | Uniform Resources: bytewords, `ur:` strings, fountain encoder and decoder | |
| `bbqr` | BBQr: parts, splitting and joining, compression | `compcol` |

So are the wallet standards:

| Feature | Enables | Dependency |
|---------|---------|------------|
| `bip39` | BIP-39 mnemonics: English word list, entropy to words and back, checksum, seed | |
| `bip32` | BIP-32 extended keys (xprv/xpub and SLIP-132 versions), derivation, derivation paths, 78-byte and base58check forms | the `secp256k1` curve |

The heavier dependencies come with a heap extra, on by default. It implies
`alloc` and is enabled neither by `std` nor by a chain, so a Bitcoin wallet
built with `alloc` (on wasm, say) does not compile it:

| Feature | Enables | Dependency |
|---------|---------|------------|
| `serde` | `Serialize`/`Deserialize` for the JSON forms of `Out`, `BtcAmount`, `BtcTx` and its inputs and outputs, `EvmTx`, `U256` and Zano's `ViewWalletData` | `serde`, `serde_json` |

The EVM's 256-bit values (`U256`, `I256`) and Bitcoin Cash Schnorr checks
use purecrypto's fixed-width `bignum::Uint` without a heap.

The `secp256k1` and `ed25519` features can also be enabled on their own for
the raw `crypto` helpers and the matching `PubKey` variant. Formats and
networks of chains that are not enabled are simply unknown to
`generate_script`, `formats_per_network` and `encode_address_to_slice`.

```toml
# Solana only: no secp256k1 code is compiled in
outscript = { version = "0.4", default-features = false, features = ["std", "solana"] }
```

## Key hygiene

`SecpPrivateKey`, `CardanoExtendedKey` and `bip32::ExtendedPrivKey` wipe their
key material when dropped and implement `Zeroize` to scrub it on demand.
Signing and key derivation wipe the secret-derived buffers they create, and
`CardanoExtendedKey::bytes` and `ExtendedPrivKey::to_bytes` return self-wiping
buffers. The wiping API is re-exported from `purecrypto`, so no
extra dependency is needed:

```rust
use outscript::crypto::{Zeroize, Zeroizing, secp256k1::SecpPrivateKey};

let secret = Zeroizing::new(load_secret());   // your copy: wiped on drop
let mut key = SecpPrivateKey::from_bytes(&secret).unwrap();
let sig = key.sign_der(&digest);
key.zeroize();                                // or just let it drop
```

The BIP-39 `Entropy` wipes itself, and seeds and `String` mnemonics come
back as `Zeroizing` buffers. Seeds passed by reference (Solana and Cardano
`sign(&[seed])`) stay yours to wipe. Wiping is hygiene: it cannot reach copies the compiler left in registers
or on the stack.

## `no_std` and no-alloc

The crate is `#![no_std]`. Independently of the chain features, the runtime
tiers are:

| Features | Available |
|----------|-----------|
| `std` (default) | everything, plus `std::io` adapters (`BtcTx::read_from`, `BtcVarInt::read_from`/`write_to`) |
| `alloc` | everything else: `Out`/`Script`, address parsing, all transaction types, RLP/CBOR, multi-part UR and BBQr; no extra dependency (JSON needs `serde`) |
| none | a heap-free core (below) |

Disabling the default features also disables every chain, so name the ones
you need:

```toml
# heap-free core only
outscript = { version = "0.4", default-features = false, features = ["bitcoin", "evm"] }
# full API on no_std targets with an allocator
outscript = { version = "0.4", default-features = false, features = ["alloc", "serde", "bitcoin", "evm", "solana", "cardano", "massa", "zcash", "tron"] }
# a Bitcoin wallet with a heap, without serde
outscript = { version = "0.4", default-features = false, features = ["alloc", "bitcoin", "bip32", "bip39"] }
```

Without `alloc` you still get:

- **Keys and signing** — secp256k1 ECDSA/Schnorr/taproot, Ed25519, BIP-32
  extended keys and derivation paths, Cardano BIP32-Ed25519 derivation.
- **Scripts and addresses** — `generate_script` for every built-in format,
  `encode_address_to_slice` to render them, and `decode_*_address` to parse
  Bitcoin-family, EVM, Tron, Massa, Solana and Cardano addresses;
  `cosmos::Address` for the Cosmos SDK chains.
- **Transaction signing** — `psbt::Psbt` (the full BIP-174 workflow, and
  BIP-373 MuSig2 signing), `musig2` (BIP-327 MuSig2),
  `btcraw::RawTx` (legacy, BIP-143, taproot and unified sighashes,
  serialization, txid), `zcashtx::ZcashTx` (v5 and v6 serialization, ZIP-244 ids
  and sighashes, signing), `trontx::TronTx` (protobuf encoding and parsing,
  ids, signing, signer recovery), `cosmos` (`SignDoc` digests, signing,
  transaction hashes) and `evmraw::RawEvmTx`
  (legacy/EIP-2930/EIP-1559 signing, encoding, hash, sender recovery), with
  `evmraw::EvmAuthorization` (EIP-7702 authorizations, signed and their
  authority recovered).
- **Signed messages** — `btcmessage`: digests, signing, key recovery and
  verification of Bitcoin-family signed messages (BIP-137 headers), and the
  BIP-322 message hash and transaction ids (BIP-322 signing and verification
  need `alloc`); `evmmessage`: EIP-191/TIP-191 messages and the EIP-712/TIP-712
  domain separators, struct hashes and digests.
- **Utilities** — Solana keys/PDAs/compact-u16, EVM ABI selectors and ERC-20
  calldata, `BtcAmount` parsing/formatting, script guessing, and base58,
  bech32/CashAddr, EIP-55, pushdata and varint codecs.
- **Transports** — one part at a time: `bcur` bytewords, `Ur::parse` and
  single-part URs; `bbqr` headers, `encode_part_to_slice` /
  `decode_part_to_slice`, and `deflate_to_slice` / `inflate_to_slice`. The
  fountain code and the splitting and joining of whole files need `alloc`.
- **Sui and Aptos** — addresses, keys and their derivation, signatures,
  Sui digests and Aptos transaction hashes, and BCS encoding into caller
  buffers (`bcs::SliceEncoder`) with strict decoding (`bcs::Reader`).
- **BIP-39** — mnemonics written into a caller buffer, read back into a
  fixed-size `Entropy`, validated, and stretched into the seed.
- **Polkadot** — sr25519 keys, derivation and signatures, SS58 addresses,
  and whole signed extrinsics: signing payloads, encoding, decoding and
  hashes (`polkadot`).

Results come back in caller buffers or small inline values:

```rust
use outscript::{PubKey, address, generate_script, crypto::secp256k1::SecpPrivateKey};
use outscript::evmraw::{EvmTxType, RawEvmTx};

let key = SecpPrivateKey::from_bytes(&secret).unwrap();
let pubkey = PubKey::Secp256k1(key.public_key());

// bc1q... for the key's P2WPKH script
let script = generate_script(&pubkey, "p2wpkh").unwrap();
let mut buf = [0u8; address::MAX_ADDRESS_LEN];
let n = address::encode_address_to_slice("p2wpkh", &script, "bitcoin", &mut buf).unwrap();

// sign an EIP-1559 transfer and encode it for broadcast
let tx = RawEvmTx {
    tx_type: EvmTxType::Eip1559,
    chain_id: 1,
    nonce: 0,
    max_priority_fee_per_gas: 1_000_000_000,
    max_fee_per_gas: 30_000_000_000,
    gas: 21_000,
    to: Some(recipient),
    value: amount_be,
    data: &[],
};
let sig = tx.sign(&key).unwrap();
let mut raw = [0u8; 128];
let len = tx.encode_signed_to_slice(&sig, &mut raw).unwrap();
```

## Architecture

- **Format / Insertable** — a sequence of operations (literal bytes, lookups,
  hashes, push-data, taproot tweak) that derive an output script from a key.
- **Script** — holds a [`PubKey`] and evaluates named formats, caching results.
- **Out** — a generated output script with its format name, hex and network
  flags; converts to/from human-readable addresses.
- **Transactions** — `BtcTx`, `EvmTx`, `SolanaTx`, `CardanoTx`, `ZcashTx`,
  `TronTx` with binary serialization, signing and hashing.

## Testing

Run `cargo test` for the default suite, including the deterministic
round-trip cases in [tests/roundtrips.rs](tests/roundtrips.rs). Run
`bash scripts/test-readme.sh` for the self-contained examples.

The [CI workflow](.github/workflows/ci.yml) pins the reference repositories
and downloads the Dogecoin headers and Sapling parameters. To reproduce the
external suites locally, use the revisions and directory layout from the
`vectors` job and run from the project root.

```sh
export BCH_VMB_DIR=vectors/libauth/src/lib/vmb-tests/generated
export BIP379_VECTORS=vectors/bips/bip-0379
export KZG_VECTORS_DIR=vectors/c-kzg-4844/tests
bash scripts/test-vectors.sh
export OUTSCRIPT_DOGE_HEADERS_CSV=vectors/doge_headers.csv
cargo test --release --lib --no-default-features --features std,bitcoin -- \
  --ignored --exact reward::tests::dogecoin_mainnet_headers
```

The script checks the sizes of the supported libauth and KZG suites before
running. The Dogecoin test verifies the archive digest, header links and
checkpoints before comparing subsidy totals. The separate `slow` job runs
the shielded transaction proofs. For local proof tests set `ZCASH_PARAMS`
to the directory containing `sapling-spend.params` and `sapling-output.params`.

## License

See [LICENSE](LICENSE).
