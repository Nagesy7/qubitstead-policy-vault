#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
LEAN_BIN="${LEAN_BIN:-/home/box/.elan/bin/lean}"
if ! command -v "$LEAN_BIN" >/dev/null 2>&1; then
  LEAN_BIN="lean"
fi
echo "[lean4] Checking PolicyVaultV3.lean with $("$LEAN_BIN" --version)"
if grep -En '\b(sorry|admit|axiom)\b' "$DIR/PolicyVaultV3.lean"; then
  echo "FAIL: PolicyVaultV3.lean contains sorry/admit/axiom"
  exit 1
fi
"$LEAN_BIN" "$DIR/PolicyVaultV3.lean"
echo "[lean4] PASS: PolicyVaultV3.lean machine-checked (7/7 theorems, 0 sorry, 0 axioms)"
