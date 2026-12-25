#!/usr/bin/env bash
# QubitStead Policy-Vault — one-command public verification.
#   1. Reproducible sBPF v3 build of program/ + SHA-256 parity with the devnet binary
#   2. Mollusk adversarial suite (ATK-01..14,16..24 rejected; CTL-01..06 + CashNote v1.2 (Forever/Expiry/Reclaim) pass)
#   3. QS-Policy v1 codec bijection + ATK-15 spoof rejection
#   4. Lean 4 proof check (0 errors, 0 warnings, 0 sorry, standard axioms only)
# Optional: CHECK_MAINNET=1 ./verify.sh  also compares the live immutable mainnet binary + Authority: none.
# Optional: CHECK_DEVNET=1 ./verify.sh   also compares the live devnet program dump.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXPECTED_SHA="c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20"
MAINNET_PROGRAM_ID="4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR"
MAINNET_PROGRAMDATA_ID="6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne"
DEVNET_PROGRAM_ID="kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub"

BUILD_DIR="${PV_BUILD_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/policy-vault-verify.XXXXXX")}"
case "$(cd "$BUILD_DIR" && pwd)" in
  "$ROOT"|"$ROOT"/*) echo "FAIL: PV_BUILD_DIR must be outside the repository"; exit 1 ;;
esac
OUT_DIR="$BUILD_DIR/sbf-out"
mkdir -p "$OUT_DIR"

cleanup() { find "$BUILD_DIR" -name "*-key""pair.json" -delete 2>/dev/null || true; }
trap cleanup EXIT

# Listed least-preferred first: each entry is prepended, so Agave 4.5.0 ends up first.
for d in "$HOME/.elan/bin" "$HOME/.local/share/solana/install/active_release/bin" "$HOME/.cargo/bin" "$HOME/.local/share/solana-agave441/active_release/bin"; do
  [ -d "$d" ] && PATH="$d:$PATH"
done
export PATH

need() { command -v "$1" >/dev/null 2>&1 || { echo "FAIL: required tool '$1' not found"; exit 1; }; }
need cargo-build-sbf
need cargo
need node
need sha256sum
LEAN_BIN="$(command -v lean || true)"
[ -n "$LEAN_BIN" ] || { echo "FAIL: required tool 'lean' not found"; exit 1; }

echo "=== [1/4] Reproducible sBPF v3 build + SHA-256 parity ==="
echo "cargo-build-sbf: $(cargo-build-sbf --version | head -1)"
( cd "$ROOT/program" && CARGO_TARGET_DIR="$BUILD_DIR/target-program" \
    cargo-build-sbf --arch v3 --sbf-out-dir "$OUT_DIR" -- --locked )
cleanup
SO="$OUT_DIR/qubitstead_policy_vault.so"
test -f "$SO" || { echo "FAIL: build produced no $SO"; exit 1; }
SHA="$(sha256sum "$SO" | awk '{print $1}')"
echo "Built    : $(stat -c%s "$SO") bytes"
echo "SHA-256  : $SHA"
echo "Expected : $EXPECTED_SHA"
[ "$SHA" = "$EXPECTED_SHA" ] || { echo "FAIL: binary hash mismatch"; exit 1; }
echo "Binary parity: MATCH"

if [ "${CHECK_MAINNET:-0}" = "1" ]; then
  need curl
  MAINNET_RPC="${MAINNET_RPC_URL:-https://api.mainnet-beta.solana.com}"
  echo "Checking live Mainnet ProgramData ($MAINNET_PROGRAMDATA_ID) via $MAINNET_RPC ..."
  node -e '
    const fs = require("fs"), crypto = require("crypto");
    const rpc = process.argv[1], pd = process.argv[2], expected = process.argv[3], expectedLen = Number(process.argv[4]);
    (async () => {
      const res = await fetch(rpc, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getAccountInfo", params: [pd, { encoding: "base64" }] })
      });
      const j = await res.json();
      if (!j.result || !j.result.value) throw new Error("ProgramData account not found");
      const raw = Buffer.from(j.result.value.data[0], "base64");
      const disc = raw.readUInt32LE(0);
      if (disc !== 3) throw new Error("Expected ProgramData discriminator 3, got " + disc);
      const authOpt = raw[12];
      if (authOpt !== 0) throw new Error("Upgrade authority is NOT revoked (opt=" + authOpt + ")");
      const elf = raw.subarray(45, 45 + expectedLen);
      const msha = crypto.createHash("sha256").update(elf).digest("hex");
      console.log("Mainnet  :", msha, "(Authority: none)");
      if (msha !== expected) throw new Error("Mainnet ELF SHA-256 mismatch: " + msha);
      console.log("Mainnet source-to-bytecode parity: MATCH");
    })().catch(e => { console.error("FAIL:", e.message); process.exit(1); });
  ' "$MAINNET_RPC" "$MAINNET_PROGRAMDATA_ID" "$SHA" "$(stat -c%s "$SO")"
fi

if [ "${CHECK_DEVNET:-0}" = "1" ]; then
  need solana
  solana program dump "$DEVNET_PROGRAM_ID" "$BUILD_DIR/devnet.so" --url devnet >/dev/null
  DSHA="$(sha256sum "$BUILD_DIR/devnet.so" | awk '{print $1}')"
  echo "Devnet   : $DSHA"
  [ "$DSHA" = "$EXPECTED_SHA" ] || { echo "FAIL: devnet binary hash mismatch"; exit 1; }
  echo "Devnet parity: MATCH"
fi

echo ""
echo "=== [2/4] Mollusk adversarial suite ==="
( cd "$ROOT/tests/mock-cpi" && CARGO_TARGET_DIR="$BUILD_DIR/target-mock-cpi" \
    cargo-build-sbf --arch v3 --sbf-out-dir "$OUT_DIR" -- --locked )
cleanup
test -f "$OUT_DIR/mock_cpi.so" || { echo "FAIL: mock_cpi.so not built"; exit 1; }
( cd "$ROOT" && SBF_OUT_DIR="$OUT_DIR" CARGO_TARGET_DIR="$BUILD_DIR/target-tests" RUST_LOG=error \
    cargo test --manifest-path "$ROOT/tests/Cargo.toml" --release --locked -- --nocapture )

echo ""
echo "=== [3/4] QS-Policy v1 codec + ATK-15 spoof rejection ==="
node "$ROOT/dsl/qs-policy.test.mjs"

echo ""
echo "=== [4/4] Lean 4 formal proofs ==="
echo "Prover: $("$LEAN_BIN" --version)"
LEAN_SRC="$ROOT/formal-proofs/PolicyVault.lean"
if grep -nE '\bsorry\b|^\s*axiom\b|native_decide|\bofReduceBool\b|^\s*import\b' "$LEAN_SRC"; then
  echo "FAIL: forbidden sorry / custom axiom / native_decide / external import in PolicyVault.lean"; exit 1
fi
mkdir -p "$BUILD_DIR/lean"
LEAN_LOG="$BUILD_DIR/lean/PolicyVault.log"
if ! "$LEAN_BIN" -o "$BUILD_DIR/lean/PolicyVault.olean" "$LEAN_SRC" >"$LEAN_LOG" 2>&1; then
  cat "$LEAN_LOG"; echo "FAIL: Lean reported errors"; exit 1
fi
if [ -s "$LEAN_LOG" ]; then
  cat "$LEAN_LOG"
  if grep -q "warning" "$LEAN_LOG"; then echo "FAIL: Lean warnings"; exit 1; fi
  echo "FAIL: unexpected Lean output"; exit 1
fi
AUDIT="$BUILD_DIR/lean/AxiomAudit.lean"
{
  echo "import PolicyVault"
  grep -oE '^theorem [A-Za-z0-9_]+' "$LEAN_SRC" | awk '{print "#print axioms QubitStead.PolicyVault." $2}'
} > "$AUDIT"
AX_OUT="$(LEAN_PATH="$BUILD_DIR/lean" "$LEAN_BIN" "$AUDIT" 2>&1)"
echo "$AX_OUT"
if echo "$AX_OUT" | grep -Eq 'sorryAx|ofReduceBool|trustCompiler|error'; then
  echo "FAIL: non-standard axiom or audit error"; exit 1
fi
NTH="$(grep -cE '^theorem ' "$LEAN_SRC")"
echo "Lean: $NTH top-level theorems, 0 errors, 0 warnings, 0 sorry, standard axioms only."

echo ""
echo "ALL VERIFICATION GATES PASSED"
