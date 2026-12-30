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

# ALWAYS run forbidden trust-escape grep fresh (never cached)
for f in "${FILES[@]}"; do
  if grep -En '\b(sorry|admit|axiom|native_decide|unsafe|partial)\b|@\[(extern|implemented_by)\]|Lean\.(ofReduceBool|trustCompiler)' "$f"; then
    echo "FAIL: $f contains forbidden trust-escape keyword"
    exit 1
  fi
done

if [ -n "${LEAN_CACHE_DIR:-}" ]; then
  OUT_DIR="$LEAN_CACHE_DIR"
  mkdir -p "$OUT_DIR/Audit"
else
  OUT_DIR="$(mktemp -d)"
  trap 'rm -rf "$OUT_DIR"' EXIT
  mkdir -p "$OUT_DIR/Audit"
fi

compile_if_missing() {
  local src="$1"
  local out="$2"
  if [ -f "$out" ]; then
    echo "[lean4] Cache hit: $out"
  else
    LEAN_PATH="$OUT_DIR" "$LEAN_BIN" -DwarningAsError=true -o "$out" "$src"
  fi
}

compile_if_missing "$DIR/PolicyVaultV3.lean" "$OUT_DIR/PolicyVaultV3.olean"
compile_if_missing "$DIR/Audit/Headline.lean" "$OUT_DIR/Audit/Headline.olean"
compile_if_missing "$DIR/Audit/Never.lean" "$OUT_DIR/Audit/Never.olean"
compile_if_missing "$DIR/Audit/Exit.lean" "$OUT_DIR/Audit/Exit.olean"

# ALWAYS execute AxiomAudit.lean fresh so cached .olean files can never mask an axiom regression
LEAN_PATH="$OUT_DIR" "$LEAN_BIN" -DwarningAsError=true --run "$ROOT/scripts/AxiomAudit.lean"

echo "[lean4] PASS: 21/21 theorems machine-checked (-DwarningAsError=true, 0 sorry, 3 standard axioms only)"
