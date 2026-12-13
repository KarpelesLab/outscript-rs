#!/usr/bin/env bash
# Run from the repository root with the directories and revisions in ci.yml.
set -euo pipefail

: "${BCH_VMB_DIR:?set BCH_VMB_DIR to libauth/src/lib/vmb-tests/generated}"
: "${BIP379_VECTORS:?set BIP379_VECTORS to bips/bip-0379}"
: "${KZG_VECTORS_DIR:?set KZG_VECTORS_DIR to c-kzg-4844/tests}"
unset BCH_VMB_FILTER KZG_VECTORS_FILTER

# Count inputs before running. A partial checkout must not look like a pass.
# The BCH packs cover the three supported rule sets, excluding experimental
# bch_spec proposals. BIP-379 reads each expected filename explicitly.
shopt -s nullglob globstar
bch=("$BCH_VMB_DIR"/bch_{2023,2025,2026}_{standard,nonstandard,invalid}/*.vmb_tests.json)
kzg=("$KZG_VECTORS_DIR"/**/data.yaml)
echo "Found ${#bch[@]} BCH files (expected 515), ${#kzg[@]} KZG cases (expected 344)"
[[ ${#bch[@]} == 515 && ${#kzg[@]} == 344 ]]

# Run by exact test name so a missing feature gate or renamed test is visible.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
cargo test --release --lib --no-default-features --features std,bitcoin,bip32,kzg "$@" -- \
  --ignored --exact --nocapture --color never \
  btcscript::bch::tests::vmb_full_suite \
  descriptor::miniscript::tests::bip379_full \
  kzg::tests::kzg_vectors_full 2>&1 | tee "$log"
grep -Fq 'test result: ok. 3 passed' "$log"
