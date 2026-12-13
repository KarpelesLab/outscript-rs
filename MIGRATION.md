# Upgrading from 0.4.1 to the unreleased changes

## Check Polkadot signatures and logs first

In 0.4.1, a signing payload of **exactly 256 bytes** wrapped its stored
length to zero. The signer and the local verifier both used empty input.
A successful verification with that version does not establish that the
signature covers the intended call.

1. Rebuild the signing payload from the original call, signed extensions
   and additional signed data. Measure their combined encoded length before
   hashing. The length of the serialized extrinsic is a different number.
2. Recheck pending signatures with the updated code. For affected payloads,
   review the original intent, current nonce, era and checkpoint, then
   regenerate and sign the transaction before submission. The updated
   `SigningPayload` signs up to 256 bytes directly and hashes longer inputs.
3. If you logged `SecretUri` with `Debug`, older logs may contain the seed
   or mnemonic, derivation path and password. Restrict access to those logs
   and handle any exposed credentials as compromised. Debug output now
   reads `SecretUri(..)`. Explicit access to the fields still returns secrets.

SS58 decoding rejects two-byte encodings of prefixes below 64. Encoding and
decoding both reject reserved prefixes 46 and 47. Check stored addresses
against the intended network before replacing them. Signing also checks
the call indices, era and immortal checkpoint. The general `InlineBytes<N>`
type has a one-byte length and rejects values longer than 255 bytes.

## Review transaction construction

| Area | Changes to check in your application |
| --- | --- |
| Bitcoin | Pass the network to `BtcTx::add_net_output` for ambiguous Base58 versions `0x32` and `0x37`. Automatic selection rejects those versions. Clear redundant SegWit markers in unsigned wire data. |
| PSBT | Default signing still commits to all inputs and outputs. If you use `sign_to_vec_with_sighash_types` or its slice variants, review your allow-list. Legacy and SegWit v0 now honor explicitly permitted `NONE`, `SINGLE` and `ANYONECANPAY` modes. `SINGLE` needs an output at the same index. |
| EVM | Unsigned legacy EIP-155 payloads retain their chain ID. Check it against the target chain. A six-field signing payload is unprotected. JSON `data` and `input` must agree when both are present. |
| Solana | A decoded transaction with only placeholder signatures has no ID. Handle `NoSignature` until the first signature is present. Supply resolved lookup tables when compiling v0 instructions with `new_solana_tx_v0_with_tables`. |
| Cardano | Validate input indices, asset names and quantities, and witness lengths. Use `try_with_output_extra` for an index from external data. A failed signing operation preserves existing witnesses. |
| Sui | `TransactionData::sign` calls `validate`. Use `try_input`, `try_pure`, `try_command`, `try_pay_sui` and `try_transfer_objects` for fallible construction. Move package types, object ownership and network limits still require chain state. |
| Aptos | Verification checks authenticator lengths, bitmaps and a maximum of 32 signatures across sender and secondary signers. The fee payer is outside that count. |
| Monero | Use a single network, a change address with its matching view key, and equal input ring sizes for RingCT. Keep integrated payment IDs with their intended recipient. |
| TON | Regenerate bags of cells with inconsistent stored hashes, depths or cache bits from trusted source data. V5R1 signed requests require extensions in the wallet workchain. Only an extension can change signature mode. |

## Preserve payment amounts and addresses

- Parse Bitcoin JSON directly into `BtcAmount` or `BtcTx`. An intermediate
  floating-point value can lose satoshis. Writers emit `txinwitness` and
  `coinbase`. Readers also accept the old `witnesses` field.
- Use `parse_for_network` for Bitcoin and Zcash payment URIs. For manually
  built Zcash requests, call `check_network` before rendering. It checks
  payment fields as well as indices and addresses. Custom parameters cannot
  shadow built-in fields.
- Check the script format and network when rendering Zcash transparent or
  Bitcoin Cash P2SH32 addresses. The encoder rejects mismatched templates.
  Solana, Cardano and Massa also reject malformed address payloads.

## Recompute cached subsidies

The reward APIs return scheduled subsidies, including genesis and excluding
fees. Dash totals exclude treasury reserves. Recompute any cached totals
that used the former schedules. For exact historical ranges pass validated
previous headers to `dogecoin_reward_with_hashes` or `dash_reward_with_bits`.
The [reward documentation](README.md#block-rewards) lists the verified
Dogecoin totals and explains when `MissingBlockContext` is expected.
