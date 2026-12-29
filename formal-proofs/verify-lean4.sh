#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
LEAN_BIN="${LEAN_BIN:-/home/box/.elan/bin/lean}"
if ! command -v "$LEAN_BIN" >/dev/null 2>&1; then
  LEAN_BIN="lean"
fi

echo "[lean4] Checking PolicyVaultV3 + Audit/{Headline,Never,Exit} + AxiomAudit with $("$LEAN_BIN" --version)"

FILES=(
  "$DIR/PolicyVaultV3.lean"
  "$DIR/Audit/Headline.lean"
  "$DIR/Audit/Never.lean"
  "$DIR/Audit/Exit.lean"
)

for f in "${FILES[@]}"; do
  if grep -En '\b(sorry|admit|axiom|native_decide|unsafe|partial)\b|@\[(extern|implemented_by)\]|Lean\.(ofReduceBool|trustCompiler)' "$f"; then
    echo "FAIL: $f contains forbidden trust-escape keyword"
    exit 1
  fi
done

TMP_OUT="$(mktemp -d)"
trap 'rm -rf "$TMP_OUT"' EXIT
mkdir -p "$TMP_OUT/Audit"

"$LEAN_BIN" -DwarningAsError=true -o "$TMP_OUT/PolicyVaultV3.olean" "$DIR/PolicyVaultV3.lean"
LEAN_PATH="$TMP_OUT" "$LEAN_BIN" -DwarningAsError=true -o "$TMP_OUT/Audit/Headline.olean" "$DIR/Audit/Headline.lean"
LEAN_PATH="$TMP_OUT" "$LEAN_BIN" -DwarningAsError=true -o "$TMP_OUT/Audit/Never.olean" "$DIR/Audit/Never.lean"
LEAN_PATH="$TMP_OUT" "$LEAN_BIN" -DwarningAsError=true -o "$TMP_OUT/Audit/Exit.olean" "$DIR/Audit/Exit.lean"
LEAN_PATH="$TMP_OUT" "$LEAN_BIN" -DwarningAsError=true --run "$ROOT/scripts/AxiomAudit.lean"

echo "[lean4] PASS: 21/21 theorems machine-checked (-DwarningAsError=true, 0 sorry, 3 standard axioms only)"
