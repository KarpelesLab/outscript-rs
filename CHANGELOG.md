# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.2](https://github.com/KarpelesLab/outscript-rs/compare/v0.4.1...v0.4.2) - 2026-12-13

### Other

- explain signature and log migration, validation changes and reference tests
- exercise generated transaction, address, amount and URI round trips
- check built ZIP-321 payments and match Zcash and BCH scripts to address formats
- check Dogecoin mainnet totals and sum historical ranges from headers
- preserve exotic bodies and check message and signed wallet action constraints
- redact secret URIs from Debug output
- cardano, sui: offer fallible transaction builder helpers for runtime indices
- validate change view keys, payment recipients and RingCT widths
- check stored cell hashes, depths and cache bits in bags of cells
- sign exactly 256 payload bytes without wrapping and validate SCALE fields
- check signature counts and authenticator lengths against chain limits
- validate programmable transaction references and Sui type tags before signing
- reject reserved and noncanonical SS58 prefixes
- run pinned Bitcoin Cash, BIP-379 and KZG suites and require real vectors
- decode canonical ABI values and selector-checked calls
- support opted-in ECDSA sighash modes and verify them before finalization
- validate transaction fields, preserve indefinite bodies and sign atomically
- explain payment validation, lookup tables, signature checks and reward limits
- run complete README examples in CI and enforce public API docs
- account for Dogecoin and Dash history and separate treasury reserves
- list supported network formats and SLIP-44 coin types
- reject malformed Solana, Cardano and Massa payloads during encoding
- handle wrapped key spends, expose outer hashes and deserialize Out
- encode typed booleans, arrays and tuples with nested ABI offsets
- compile v0 instructions against resolved address lookup tables
- preserve exact JSON amounts and Core witness and coinbase fields
- preserve payment targets and amounts and validate networks and indices
- preserve unsigned legacy chain ids and JSON calldata
- require a network for ambiguous outputs and enforce witness consistency
- keep unsigned transactions without an id across wire round trips
- the covenant mainnet spend is tested where alloc is built
- a mainnet multi-ed25519 transaction
- mainnet multi-agent and script transactions
- mainnet multisig fixtures, current and legacy format
- mainnet keyless configuration and training-wheels key
- a mainnet legacy token Transfer
- mainnet CheckCancel, EscrowCancel, payment channel and MPT transactions
- a mainnet Token-2022 TransferCheckedWithFee transaction
- a mainnet LegacyAminoPubKey multisig transaction, verified
- mainnet AMMBid, AMMVote, NFTokenBurn, SignerListSet and multi-signed transactions
- a mainnet restore_footprint envelope, every signer key filled in
- kusama asset hub mainnet transfers at the current runtime
- mainnet icarus bootstrap witnesses checked against the addresses they spend
- mainnet covenant contract and krc-20 reveal spends through the full engine
- kusama relay mainnet transfers, with the metadata hash and call indices confirmed
- script data hash of the repository mainnet transaction with its epoch's cost models
- readme note on the script engine
- the full txscript engine, with kip-10 and covenant opcodes
- rusty-kaspa script_tests.json vectors
- pool registration certificates and bootstrap witness verification
- sui, aptos: module docs for the new verification
- aptos function types and signed integer type tags
- keyless and slh-dsa verification
- zklogin verification, ml-dsa-65 signatures and legacy multisig
- readme section and ci entries
- eip-4844 and eip-7594 commitments and proofs, with the trusted setup
- v5r1 extended actions and requests, and message parsing with any address
- extrinsic format 5 (general and bare) and multiaddress raw
- hash160 and xchainbridge fields, and the xchain transaction types
- curve25519 and nist p-256 derivation
- pwd base64, pwd base85 and dice applications
- plutus scripts, datums, redeemers, script data hash and conway governance fields
- decode indefinite-length items on request

See the [migration notes](MIGRATION.md) for compatibility changes and
steps to recheck pending Polkadot signatures.

### Security

- Fix Polkadot signing and verification of exactly 256 payload bytes.
  The old length wrapped to zero and both operations used empty input.
  Rebuild and re-sign affected pending transactions.
- Redact `polkadot::SecretUri` in debug output. Prior logs may contain
  mnemonics, raw seeds, derivation paths and passwords.

### Changed

- `BtcTx::add_output` and `add_net_output("auto", …)` reject Base58 versions
  `0x32` and `0x37` because the script type depends on the network. Pass
  the payment network to `add_net_output`.
- Bitcoin JSON writes `txinwitness` and `coinbase` as Bitcoin Core does.
  The previous `witnesses` spelling remains readable. Parse JSON directly
  into `BtcAmount` or `BtcTx` to retain every satoshi.
- Dogecoin's early rewards require a previous hash. Dash's height-only
  `block_reward` is a lower bound for heights 1 through 1,987,775 and
  excludes treasury reserves. Use `dogecoin_block_reward` or
  `dash_block_reward` with the previous header data. `cumulative_reward`
  supports Dogecoin genesis, block 99,999 and every height from 144,999.
  Dash totals past genesis still need header data.
- Solana, Cardano and Massa address encoders reject malformed payloads.
  Bitcoin payment requests reject mixed on-chain networks.
- Reject reserved and noncanonical SS58 prefixes, invalid Polkadot eras
  and inconsistent immortal checkpoints. `InlineBytes` rejects lengths
  over 255 without modifying the buffer.
- Check Aptos signature counts and authenticator sizes, Sui transaction
  references and type tags, and Cardano transaction fields and bounds.
- Require matching Monero change view keys, consistent recipient networks
  and payment IDs, and uniform RingCT input ring widths.
- Validate TON cell hashes, depths and cache bits, message encodings and
  signed V5R1 extension actions.

### Added

- Solana v0 transaction compilation from resolved address lookup tables
  with `new_solana_tx_v0_with_tables`.
- Typed EVM ABI encoding and canonical decoding of nested arrays, tuples
  and primitives with `decode_abi` and selector-checked `decode_evm_call`.
- Explicit opt-in for legacy and SegWit v0 PSBT `NONE`, `SINGLE` and
  `ANYONECANPAY`. Finalization verifies the corresponding signatures.
- Fallible Cardano and Sui transaction builder methods for runtime indices.
- `dogecoin_reward_with_hashes` and `dash_reward_with_bits` for inclusive
  historical ranges from caller-supplied headers.
- Bitcoin URI network selection, wrapped P2SH-P2WPKH signature extraction
  and fee estimation, P2WSH and wrapped output hashes, and `Out` JSON input.
- More Bitcoin-family address formats in network discovery and SLIP-44
  lookups for Stellar, Sui, Aptos and other supported networks.
- CI tests for complete README examples and a missing documentation check.
- Generated transaction, address, amount and payment URI round trips.
  CI runs the pinned BCH, BIP-379 and KZG suites and replays Dogecoin
  mainnet subsidy checkpoints.

### Fixed

- Preserve the chain ID of unsigned legacy EIP-155 payloads across parsing
  and signing. EVM JSON accepts `data` or `input`, rejects conflicts and
  accepts a null destination for contract creation.
- Reject redundant SegWit markers and clear stale witnesses on legacy signing.
- Preserve ENS targets beginning with `pay-`, handle Unicode URI inputs
  without panics, format high-decimal Solana Pay amounts and allocate
  distinct indices for multiple Zcash payments.
- Unsigned Solana transactions still report `NoSignature` after decoding.
- Preserve original Cardano body bytes with indefinite CBOR containers
  and retain existing witnesses if a signer fails.
- Preserve exotic TON bodies when embedding external messages.
- Check the requested Zcash and Bitcoin Cash address formats against the
  supplied scripts. Validate manually built ZIP-321 payment fields.
- Correct Dogecoin halving amounts and Dash difficulty eras, integer
  reductions and treasury accounting.

## [0.4.1](https://github.com/KarpelesLab/outscript-rs/compare/v0.4.0...v0.4.1) - 2026-12-12

### Other

- p2sh spends and standard multisig, with the engine subset to verify them
- finalize miniscript witness scripts and tapscript leaves
- miniscript from script, and descriptor inference
- the full vmb suite runs only when its directory is given
- libauth vmb test vectors for the bitcoin cash vm
- bitcoin cash vm as of the may 2026 upgrade
- xrp, stellar: mainnet vectors per transaction family, node JSON fields, docs
- Soroban operations and data, every classic operation, v0 envelopes, signed-payload hints
- offers, escrows, checks, channels, account setup, NFT, AMM and MPT transactions
- mainnet cancel-all-unfreeze vectors
- mainnet multisig transfer vector
- injective eip-712 transactions and the web3 extension
- threshold multisig signers
- spl multisig authorities, token-2022 transfer fees and hook accounts
- account permission update contract
- solana pay transaction requests
- zcash requests checked against a caller-chosen network
- mainnet zklogin and ml-dsa-65 signatures
- webauthn assertion vector of aptos-core
- readme, lib: aptos authenticators and payloads, sui multisig and secp256r1
- multisig, zklogin and passkey signatures, secp256r1 keys
- fee-payer, multi-agent and every authenticator; script, multisig and orderless payloads
- mainnet vectors, external signers, README and CI
- sr25519, SS58 addresses and signed extrinsics
- bip379_full runs only when the vector files are given
- address, script: ton, cosmos, sui, aptos, kaspa and litecoin mweb in the generic layer
- heap-free wallet v4r2 and v5r1 addresses of a key
- readme, lib: miniscript, sp() descriptors, PSBT updates from descriptors and MuSig2 signers
- miniscript satisfaction and PSBT finalization
- set_final_input_to_vec, and signature checks for outside satisfiers
- PSBT updater from descriptors, with BIP-373 participants
- MuSig2 for external signers, and aggregation in the finalizer
- BIP-392 sp() silent payment descriptors
- BIP-379 miniscript in wsh() and tr() leaves
- the ton feature beside kaspa, cosmos, sui and aptos
- readme, ci: document the ton module and test the ton feature
- addresses, mnemonics, cells, bags of cells, messages and v4r2/v5r1 wallets
- the sui and aptos features beside kaspa and cosmos
- readme, ci, lib: the sui and aptos features
- aip-40 addresses, keys, signing messages, hashes and bcs transactions
- addresses, suiprivkey keys, intent signing and bcs transactions
- binary canonical serialization codec and move type tags
- a blank line before the cosmos section
- readme, lib, ci: the cosmos feature
- bech32 addresses, secp256k1 and ethermint keys, protobuf transactions and amino json signing
- Kaspa addresses and transactions
- build and test the kaspa feature
- a signing example for KaspaTx
- addresses, keys, transaction ids, hashes, sighashes and p2pk signing
- address, script: xrp and stellar formats, address rendering and decoders
- address, out: bitcoin cash test networks for legacy testnet addresses, and Out::token_aware_address
- stake 2.0 resource contracts, votes and reward withdrawal
- certificates, withdrawals, mint, metadata and native scripts
- negative integers, text strings and tags
- refuse a secret nonce that is not the signer's nonce in the PSBT
- readme, lib: document MuSig2, BIP-373 PSBT signing and musig() descriptors
- BIP-390 musig() key expressions and rawtr()
- BIP-373 MuSig2 fields, sessions, nonces, partial signatures and aggregation
- BIP-327 key aggregation, tweaks, nonces, signing and aggregation
- blobs, commitments and proofs of the blob sidecar in the JSON form
- payment URIs
- BIP-21/BIP-321, EIP-681, ZIP-321, Monero and Solana Pay payment request URIs
- Stellar strkeys and transactions
- build and test the stellar feature
- strkeys, sep-5 keys, signing and xdr transaction envelopes
- readme, ci: the xrp feature
- addresses, seeds, keys, amounts and the transaction codec
- silent payments (bip-352)
- bip-352 addresses, labels, sending and scanning
- no intra-doc links to items another feature builds
- the bip-322 example only where alloc is built
- Bitcoin Cash networks, P2SH32 and CashTokens
- btcraw, btctx: CashTokens outputs and the Bitcoin Cash FORKID sighash
- CHIP-2022-02 token prefix parsing and encoding
- address, bech32: CashAddr P2SH32, token-aware types and Bitcoin Cash test networks
- SPL Token and Token-2022 payment instructions, associated token accounts per token program, and memos
- slip10, bip44, bip85: SLIP-10 Ed25519 keys, BIP-44 paths with SLIP-44 coin types, and BIP-85 entropy
- document the module in the readme and feature comments
- BIP-380 output script descriptors, their checksum and derivation
- the module example only where Ethereum is built
- ethereum and tron signed messages and typed data
- EIP-191 and TIP-191 signed messages, EIP-712 and TIP-712 typed data
- readme, lib: document bip-322 signed messages
- bip-322 generic signed messages, simple and full
- blob transactions in their network form
- network form of blob transactions (EIP-4844 and EIP-7594 sidecars)
- EIP-4844 blob and EIP-7702 set-code transactions, and their authorizations

## [0.4.0](https://github.com/KarpelesLab/outscript-rs/compare/v0.3.1...v0.4.0) - 2026-12-05

### Added

- [**breaking**] alloc is only alloc; serde, JSON and big numbers on their own

### Other

- evm, reward: fixed-width U256 on purecrypto's Uint in place of num-bigint
- address, out: bech32m addresses for witness versions 1 to 16 (witness_unknown)
- bitcoin-regtest network (bcrt), and p2tr on every segwit network
- with_raw is public, and carries each input's scriptSig and witness

## [0.3.1](https://github.com/KarpelesLab/outscript-rs/compare/v0.3.0...v0.3.1) - 2026-12-05

### Other

- no intra-doc link to to_base64, which needs alloc
- sapling, orchard: iterate the ommers rather than index them
- evaluate scripts and verify an input against the output it spends
- legacy and BIP-143 sighashes of every hash type, as Core verifies them
- extended keys on secp256k1, their derivation and paths
- mnemonics, their checksum and the seed
- signed messages, their digest, key recovery and verification

## [0.3.0](https://github.com/KarpelesLab/outscript-rs/compare/v0.2.8...v0.3.0) - 2026-11-11

### Other

- compcol's embed::flate in place of minizlib, which only re-exports it
- a late transaction of version 1, the fetch script reads keys not to be mixed
- transactions of the chain of hard fork 6 without 7, and what a daemon confirms
- verify separately signed transactions
- the reward of an oversized block, on block 3 832 995
- blocks of the main network and the stakes of its first blocks
- blocks, block reward, stake kernel, getrandom_outs3 replies, daemon tools
- multisig as in the reference wallet (experimental)
- the files of the reference wallet's cold signing
- cn_slow_hash (CryptoNight v0), the key derivation of the reference wallet
- the circuit build test signs both actions of a restricted bundle
- any transparent input, external signing, change, coinbase
- coinbase inputs, block subsidy and funding streams of mainnet
- bundles without cross-address transfers as ZIP 326 has them
- TEX addresses (ZIP 320)
- P2SH and bare multisig, P2PK and custom scriptSigs, external signatures
- tests against the compiled C++ (payload encryption, wallet blobs, signing both ways)
- payload encryption of hard fork 6, decryption of both eras, the 2.1.8 wallet blob layout
- no id, signature or encoding for a transaction out of range
- sign refuses a transaction without a chain id
- Document version 6 transactions, the unified builder and the wider Monero and Zano coverage
- version 6 transactions (ZIP 229), parsed, digested and built
- the Ironwood pool (notes of ZIP 2005, flags, bundles, builder)
- Fix the Monero word lists on Windows checkouts
- mainnet fixtures of every era, ported proof tests, multi-asset transfers
- current-chain formats, full transaction verification, construct_tx alignment
- weights, fees and decoy selection as the reference wallet
- scan the whole chain history, more real-chain fixtures
- mnemonics in the eleven other languages of the reference wallet
- verify every historical signature and proof type, batch range proofs
- documentation of threads, test lock, batch count
- no blanket dead_code allowance in the circuit
- ZIP-316 Revision 2 unified encodings
- incremental witnesses, batched trial decryption
- batch validation of bundles, mainnet fixtures after NU6.2
- circuit version of a consensus branch or height
- spend authorization signatures made elsewhere
- multithreaded key generation and proving, shared subexpressions
- the Sapling fields of v4 transactions, module docs
- reference checks of depth-32 witnesses and of zivks encodings
- builder change, dummies, padding, shuffle and external signing
- batched verification of signatures and proofs, verify_bundle
- witnesses in zcashd's IncrementalWitness format
- batched trial decryption, wipe key agreement secrets
- cite the reference's bundle versions, fix doc links
- one builder for transparent, Sapling and Orchard parts
- strict compact sizes, typed bundle views, ZIP-317 fee
- run the slow tests in release, with the Sapling parameters

## [0.2.8](https://github.com/KarpelesLab/outscript-rs/compare/v0.2.7...v0.2.8) - 2026-11-10

### Other

- Mark EvmTx and CardanoTx as non_exhaustive
- cancel superseded runs on the same ref
- describe the Sapling prover feature
- document the prover modules, fix alloc-only test imports
- shielded bundle builder (spends, outputs, proofs, signatures)
- Spend and Output circuits, parameter loading, embedded verifying keys
- Groth16 over BLS12-381 (R1CS, QAP, MSM, prover, verifier, bellman parameter format)
- Wire the shielded pools into the crate error, document the new chains
- scanning vectors from real transactions, documented proof fields
- mnemonic seeds, pruned transactions, module documentation
- addresses, keys, transactions, scanning, CLSAG, Bulletproofs+ and transaction construction
- module overview, zanolib's crypto vector tables, faster verification
- addresses, wallet keys, proofs, serialization, offline signing and scanning
- build the prover features on alloc, so the bare-metal step applies
- Scaffold the Zcash prover features
- verify a mainnet transaction's signatures, Vesta hash-to-curve vector
- keys, notes, note encryption, RedPallas, bundles, unified encodings
- Sinsemilla, Poseidon and the fixed generators
- Pasta fields and the Pallas/Vesta curves
- cross-check against the reference implementation, scanning helpers
- fix lints and documentation links
- typed v5 Sapling bundle
- notes, note encryption and RedJubjub
- keys, payment addresses and ZIP-32 derivation
- note commitment tree (MerkleCRH, empty roots, frontier, witnesses)
- Jubjub fields and curve, group hash, generators, Pedersen hashes
- shared CryptoNote primitives, and the monero/zano feature scaffolding
- Sort the new module declarations (rustfmt)
- Scaffold the zcash-sapling and zcash-orchard features
- bound the fountain decoder's parts on hold by memory, require canonical fragment length
- Follow up the PSBT sighash policy and Cardano parsed-body changes
- harden signer, finalizer and parser against untrusted input
- hash, sign and serialize the original body of a parsed tx (audit findings 1, 6)
- no panics on short signature lists or oversize lengths; reject trailing bytes (audit findings 2, 5, 6)
- decode false/true/null by exact initial byte (audit finding 7)
- require a version-0, 33-byte address payload (audit finding 4)
- checked compact-size arithmetic in take_items (audit finding 3)
- strict contract type/URL pairing, address prefix and int64 bounds (audit findings 10, 11)
- range-check integers, left-align bytesN, fix seeded offsets and alias selectors (audit findings 5, 6)
- strict parsing, access lists, address and v checks (audit findings 2-4, 7-9)
- limit list nesting depth when decoding (audit finding 1)
- strict, consensus-bounded transaction parsing (audit finding 4)
- btctx, btcraw: refuse ECDSA sighash types that are not implemented (audit finding 2)
- accept a sign only as the first byte (audit finding 6)
- guess_out requires exact witness program templates (audit finding 5)
- no overflow or unbounded work at extreme heights (audit finding 3)
- drop the unspendable p2wsh:p2wpkh format (audit finding 1)
- Document ether_hash input contract and cofactored Ed25519 verify
- strict BIP-66 DER parsing and r/s range checks
- Harden address rendering and bech32/CashAddr case handling

## [0.2.7](https://github.com/KarpelesLab/outscript-rs/compare/v0.2.6...v0.2.7) - 2026-10-18

### Other

- Update purecrypto to 0.10 and bump MSRV to 1.95

## [0.2.6](https://github.com/KarpelesLab/outscript-rs/compare/v0.2.5...v0.2.6) - 2026-10-03

### Other

- addresses and protobuf transaction signing
- transparent addresses and v5 transaction signing (ZIP-244)

## [0.2.5](https://github.com/KarpelesLab/outscript-rs/compare/v0.2.4...v0.2.5) - 2026-09-20

### Other

- Add public constructors for DerSignature

## [0.2.4](https://github.com/KarpelesLab/outscript-rs/compare/v0.2.3...v0.2.4) - 2026-09-19

### Other

- errors, not panics, on hostile lengths, counts and nesting
- Uniform Resources (bcur) and BBQr strings

## [0.2.3](https://github.com/KarpelesLab/outscript-rs/compare/v0.2.2...v0.2.3) - 2026-09-18

### Other

- Sign with the unified sighash in BtcTx and PSBT
- Unified opt-in sighash (hash type bit 0x20)

## [0.2.2](https://github.com/KarpelesLab/outscript-rs/compare/v0.2.1...v0.2.2) - 2026-09-17

### Other

- [**breaking**] taproot script trees, script-path spends, all sighash types
- taproot script trees, script-path signing and finalization
- Taproot sighash: all hash types, annex and script path
- Taproot script trees: leaf/branch hashes, merkle roots, control blocks

## [0.2.1](https://github.com/KarpelesLab/outscript-rs/compare/v0.2.0...v0.2.1) - 2026-09-17

### Other

- Zeroize key material on drop and wipe secret temporaries (breaking)

## [0.2.0](https://github.com/KarpelesLab/outscript-rs/compare/v0.1.3...v0.2.0) - 2026-09-17

### Other

- make SolanaTx and SolanaTxConfig non_exhaustive
- support v1 transactions (SIMD-0385)
- Feature-gate chains so each pulls in only its curve (breaking)
- Bump purecrypto to 0.9
- Unify the domain error types into one outscript::Error
- Replace String errors with typed errors (Cardano, Solana)
- Replace String errors with typed errors (addresses, scripts, EVM, Bitcoin)
- cross-check against BtcTx signing, add BtcTx::to_psbt, docs
- PSBT (BIP-174) support without alloc

## [0.1.3](https://github.com/KarpelesLab/outscript-rs/compare/v0.1.2...v0.1.3) - 2026-09-15

### Other

- Heap-free EVM transaction signing (evmraw)
- Heap-free Bitcoin transaction signing (btcraw)
- Heap-free Solana keys/PDA, amounts, script guessing and ABI helpers
- Heap-free address decoding
- Heap-free script generation and address rendering
- Support no_std and no-alloc builds (breaking)
- Raise MSRV to 1.89 (required by purecrypto 0.8.6)
- Bump purecrypto to 0.8.6

## [0.1.2](https://github.com/KarpelesLab/outscript-rs/compare/v0.1.1...v0.1.2) - 2026-06-27

### Other

- Guard Out::hash() against short raw scripts
- Rename APIs to idiomatic Rust conventions (breaking)
- Clean up Go-isms, tighten idiomatic Rust, mark growth enums non_exhaustive

## [0.1.1](https://github.com/KarpelesLab/outscript-rs/compare/v0.1.0...v0.1.1) - 2026-06-27

### Other

- Replace HashFn enum with a function-pointer alias
- Port security hardening from upstream outscript audit
- Add Cardano support: addresses, transactions, and BIP32-Ed25519 HD keys
- Bump purecrypto to 0.6.14 (MSRV 1.88)
- add MSRV (1.88) build check; lower rust-version to 1.88
- Add CI workflow + badge
- Add crates.io, docs.rs and license badges to README
