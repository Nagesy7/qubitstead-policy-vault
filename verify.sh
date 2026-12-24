#!/usr/bin/env bash
# QubitStead Policy-Vault — one-command public verification.
#   1. Reproducible sBPF v3 build of program/ + SHA-256 parity with the deployed mainnet/devnet binary
#   2. Mollusk adversarial suite (ATK-01..14,16..24 rejected; CTL-01..06 + CashNote v1.2 (Forever/Expiry/Reclaim) pass)
#   3. QS-Policy v1 codec bijection + ATK-15 spoof rejection
#   4. Lean 4 proof check (0 errors, 0 warnings, 0 sorry, standard axioms only)
# Optional: CHECK_MAINNET=1 ./verify.sh  also compares the live mainnet program dump and checks
#                                        that the mainnet upgrade authority is none (immutable).
#           CHECK_DEVNET=1 ./verify.sh   also compares the live devnet program dump.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXPECTED_SHA="c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20"
DEVNET_PROGRAM_ID="kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub"
MAINNET_PROGRAM_ID="4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR"
MAINNET_PROGRAM_DATA="6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne"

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

dump_and_compare() { # $1 label, $2 program id, $3 url
  need solana
  solana program dump "$2" "$BUILD_DIR/$1.so" --url "$3" >/dev/null
  local dsha
  dsha="$(sha256sum "$BUILD_DIR/$1.so" | awk '{print $1}')"
  echo "$1   : $dsha ($(stat -c%s "$BUILD_DIR/$1.so") bytes)"
  [ "$dsha" = "$EXPECTED_SHA" ] || { echo "FAIL: $1 binary hash mismatch"; exit 1; }
  echo "$1 parity: MATCH"
}

# Prints "<programdata> none" when the upgrade authority is revoked, "<programdata> set" otherwise.
# Only the option flag is inspected; no authority address is printed.
mainnet_authority_state() {
  node -e '
    const [rpc, id] = process.argv.slice(1);
    const get = async (a) => {
      const r = await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getAccountInfo", params: [a, { encoding: "base64" }] }) });
      const j = await r.json();
      if (!j.result || !j.result.value) throw new Error("account not found: " + a);
      return Buffer.from(j.result.value.data[0], "base64");
    };
    (async () => {
      const prog = await get(id);
      if (prog.readUInt32LE(0) !== 2) throw new Error("not an upgradeable program account");
      const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
      const key = prog.subarray(4, 36);
      let n = BigInt("0x" + key.toString("hex")), pd = "";
      while (n > 0n) { pd = alphabet[Number(n % 58n)] + pd; n /= 58n; }
      for (const b of key) { if (b !== 0) break; pd = "1" + pd; }
      const data = await get(pd);
      if (data.readUInt32LE(0) !== 3) throw new Error("not a programdata account");
      console.log(pd + " " + (data[12] === 1 ? "set" : "none"));
    })().catch((e) => { console.error(e.message); process.exit(1); });
  ' "https://api.mainnet-beta.solana.com" "$1"
}

if [ "${CHECK_MAINNET:-0}" = "1" ]; then
  dump_and_compare mainnet "$MAINNET_PROGRAM_ID" mainnet-beta
  read -r PD AUTH < <(mainnet_authority_state "$MAINNET_PROGRAM_ID")
  echo "Mainnet ProgramData: $PD"
  [ "$PD" = "$MAINNET_PROGRAM_DATA" ] || { echo "FAIL: unexpected mainnet ProgramData account"; exit 1; }
  echo "Mainnet upgrade authority: $AUTH"
  [ "$AUTH" = "none" ] || { echo "FAIL: mainnet upgrade authority is not none"; exit 1; }
  echo "Mainnet immutability: VERIFIED (Authority: none)"
fi

if [ "${CHECK_DEVNET:-0}" = "1" ]; then
  dump_and_compare devnet "$DEVNET_PROGRAM_ID" devnet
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
