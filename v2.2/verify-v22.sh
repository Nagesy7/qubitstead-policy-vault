#!/usr/bin/env bash
set -euo pipefail
PROGRAM_ID="${1:-}"
EXPECTED_SHA="$(awk '{print $1}' "$(dirname "$0")/SHA256SUMS.txt")"
echo "Expected ELF SHA-256: $EXPECTED_SHA"
if [ -n "$PROGRAM_ID" ]; then
  solana program dump "$PROGRAM_ID" /tmp/onchain_v22.so >/dev/null
  ONCHAIN_SHA="$(sha256sum /tmp/onchain_v22.so | awk '{print $1}')"
  echo "On-chain ELF SHA-256: $ONCHAIN_SHA"
  test "$EXPECTED_SHA" = "$ONCHAIN_SHA" && echo "MATCH: On-chain bytecode == reproducible build"
fi
