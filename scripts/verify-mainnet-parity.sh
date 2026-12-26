#!/usr/bin/env bash
# QubitStead Policy-Vault v2.3.1 + v1.2 — Mainnet self-verifier (read-only).
# One command, zero package dependencies: bash + curl + sha256sum|shasum + python3|node.
# Uses the Solana CLI only as an optional cross-check when it is installed.
#
#   bash verify-mainnet-parity.sh
#   SOLANA_RPC_URL=https://... bash verify-mainnet-parity.sh
#   bash verify-mainnet-parity.sh --lean-dir ./formal-proofs
#
# Exit 0 only when every executed check passes.

set -u
set -o pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RPC_URL="${SOLANA_RPC_URL:-https://api.mainnet-beta.solana.com}"

PROGRAM_ID="4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR"
PROGRAMDATA_ID="6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne"
LOADER_ID="BPFLoaderUpgradeab1e11111111111111111111111"
VAULT_PDA="33B1JN9nmzzXMDfCKhtzobt36DHAK9U79w8nuuuNtM9n"
EXPECTED_SHA="c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20"
EXPECTED_ELF_LEN=54136
PROGRAMDATA_HEADER=45
VAULT_STATE_LEN=1328

LEAN_DIR=""
LEAN_REQUESTED=0
FAILURES=0
CHECKS_RUN=0

usage() {
  cat <<'EOF'
Usage: verify-mainnet-parity.sh [--lean-dir <path>] [--rpc <url>] [--no-color] [-h|--help]

Read-only Mainnet checks for QubitStead Policy-Vault v1.2.
  SOLANA_RPC_URL   RPC endpoint (default https://api.mainnet-beta.solana.com)
  --lean-dir PATH  Also check Lean 4 theorem files under PATH for sorry/axiom placeholders.
                   If omitted, the same check runs only when ./lean contains .lean files.
  --no-color       Disable ANSI colors (also honored via NO_COLOR).
EOF
}

NO_COLOR_FLAG=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --lean-dir)
      [ "$#" -ge 2 ] || { echo "FAIL: --lean-dir requires a path"; exit 2; }
      LEAN_DIR="$2"
      LEAN_REQUESTED=1
      shift 2
      ;;
    --lean-dir=*)
      LEAN_DIR="${1#--lean-dir=}"
      LEAN_REQUESTED=1
      shift
      ;;
    --rpc)
      [ "$#" -ge 2 ] || { echo "FAIL: --rpc requires a URL"; exit 2; }
      RPC_URL="$2"
      shift 2
      ;;
    --rpc=*)
      RPC_URL="${1#--rpc=}"
      shift
      ;;
    --no-color)
      NO_COLOR_FLAG=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "FAIL: unknown argument: $1"
      usage
      exit 2
      ;;
  esac
done

USE_COLOR=0
if [ "$NO_COLOR_FLAG" -eq 0 ] && [ -z "${NO_COLOR:-}" ] && [ -t 1 ]; then
  USE_COLOR=1
fi

c_green() { if [ "$USE_COLOR" -eq 1 ]; then printf '\033[32m%s\033[0m' "$1"; else printf '%s' "$1"; fi; }
c_red()   { if [ "$USE_COLOR" -eq 1 ]; then printf '\033[31m%s\033[0m' "$1"; else printf '%s' "$1"; fi; }
c_dim()   { if [ "$USE_COLOR" -eq 1 ]; then printf '\033[2m%s\033[0m' "$1"; else printf '%s' "$1"; fi; }

pass() {
  CHECKS_RUN=$((CHECKS_RUN + 1))
  printf '  [%s] %s\n' "$(c_green PASS)" "$1"
}
fail() {
  CHECKS_RUN=$((CHECKS_RUN + 1))
  FAILURES=$((FAILURES + 1))
  printf '  [%s] %s\n' "$(c_red FAIL)" "$1"
}
info() {
  printf '         %s\n' "$1"
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

if ! need_cmd curl; then
  echo "FAIL: curl is required"
  exit 1
fi

HASH_CMD=""
if need_cmd sha256sum; then
  HASH_CMD="sha256sum"
elif need_cmd shasum; then
  HASH_CMD="shasum"
else
  echo "FAIL: sha256sum or shasum is required"
  exit 1
fi

JSON_TOOL=""
if need_cmd python3; then
  JSON_TOOL="python3"
elif need_cmd node; then
  JSON_TOOL="node"
else
  echo "FAIL: python3 or node is required to decode JSON-RPC responses"
  exit 1
fi

sha256_file() {
  if [ "$HASH_CMD" = "sha256sum" ]; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/pv-mainnet-parity.XXXXXX")"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

rpc_call() {
  # rpc_call <outfile> <json-body>
  local out="$1"
  local body="$2"
  local code
  code="$(curl -sS -o "$out" -w '%{http_code}' \
    --connect-timeout 15 --max-time 60 \
    -H 'Content-Type: application/json' \
    -X POST "$RPC_URL" \
    --data "$body" 2>"$WORKDIR/curl.err" || true)"
  if [ "$code" != "200" ]; then
    echo "HTTP $code" > "$WORKDIR/rpc.err"
    return 1
  fi
  return 0
}

get_account() {
  # get_account <pubkey> <json-out>
  rpc_call "$2" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getAccountInfo\",\"params\":[\"$1\",{\"encoding\":\"base64\",\"commitment\":\"confirmed\"}]}"
}

# Decode one getAccountInfo response.
# Prints lines: OK, OWNER, EXECUTABLE, LAMPORTS, DATALEN, SLOT
# Writes raw account bytes to the data file.
# Exit 1 if the RPC payload is an error or the account is missing.
decode_account() {
  local json="$1"
  local datafile="$2"
  if [ "$JSON_TOOL" = "python3" ]; then
    python3 - "$json" "$datafile" <<'PY'
import base64, json, sys
src, dst = sys.argv[1], sys.argv[2]
try:
    obj = json.load(open(src, "r", encoding="utf-8"))
except Exception as e:
    print("ERR json")
    sys.exit(1)
if not isinstance(obj, dict) or "error" in obj:
    print("ERR rpc")
    sys.exit(1)
try:
    val = obj["result"]["value"]
    slot = obj["result"]["context"]["slot"]
except Exception:
    print("ERR shape")
    sys.exit(1)
if val is None:
    print("ERR missing")
    sys.exit(1)
data_field = val.get("data")
if not (isinstance(data_field, list) and len(data_field) >= 1 and data_field[1] == "base64"):
    print("ERR encoding")
    sys.exit(1)
raw = base64.b64decode(data_field[0])
open(dst, "wb").write(raw)
exe = "true" if val.get("executable") is True else "false"
print("OK")
print("OWNER=" + str(val.get("owner", "")))
print("EXECUTABLE=" + exe)
print("LAMPORTS=" + str(val.get("lamports", "")))
print("DATALEN=" + str(len(raw)))
print("SLOT=" + str(slot))
PY
  else
    node - "$json" "$datafile" <<'JS'
const fs = require("fs");
const src = process.argv[2];
const dst = process.argv[3];
let obj;
try { obj = JSON.parse(fs.readFileSync(src, "utf8")); }
catch (e) { console.log("ERR json"); process.exit(1); }
if (!obj || typeof obj !== "object" || obj.error) { console.log("ERR rpc"); process.exit(1); }
const result = obj.result;
if (!result || !result.context || !("value" in result)) { console.log("ERR shape"); process.exit(1); }
const val = result.value;
if (val === null) { console.log("ERR missing"); process.exit(1); }
const dataField = val.data;
if (!Array.isArray(dataField) || dataField.length < 1 || dataField[1] !== "base64") {
  console.log("ERR encoding"); process.exit(1);
}
const raw = Buffer.from(dataField[0], "base64");
fs.writeFileSync(dst, raw);
console.log("OK");
console.log("OWNER=" + String(val.owner || ""));
console.log("EXECUTABLE=" + (val.executable === true ? "true" : "false"));
console.log("LAMPORTS=" + String(val.lamports));
console.log("DATALEN=" + String(raw.length));
console.log("SLOT=" + String(result.context.slot));
JS
  fi
}

field() {
  # field <decoded-text> <KEY>
  printf '%s\n' "$1" | awk -F= -v k="$2" '$1==k {print substr($0, length(k)+2); exit}'
}

b58_slice() {
  # b58_slice <file> <offset> <length>
  if [ "$JSON_TOOL" = "python3" ]; then
    python3 - "$1" "$2" "$3" <<'PY'
import sys
alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
data = open(sys.argv[1], "rb").read()
off = int(sys.argv[2]); ln = int(sys.argv[3])
chunk = data[off:off+ln]
n = int.from_bytes(chunk, "big")
s = ""
while n:
    n, r = divmod(n, 58)
    s = alphabet[r] + s
pad = 0
for c in chunk:
    if c == 0:
        pad += 1
    else:
        break
print("1" * pad + s)
PY
  else
    node - "$1" "$2" "$3" <<'JS'
const fs = require("fs");
const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const data = fs.readFileSync(process.argv[2]);
const off = Number(process.argv[3]);
const ln = Number(process.argv[4]);
const chunk = data.subarray(off, off + ln);
let n = 0n;
for (const c of chunk) n = (n << 8n) + BigInt(c);
let s = "";
while (n > 0n) {
  const r = n % 58n;
  s = alphabet[Number(r)] + s;
  n = n / 58n;
}
let pad = 0;
for (const c of chunk) {
  if (c === 0) pad++;
  else break;
}
console.log("1".repeat(pad) + s);
JS
  fi
}

byte_at() {
  # byte_at <file> <offset>  -> decimal
  if [ "$JSON_TOOL" = "python3" ]; then
    python3 - "$1" "$2" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
off = int(sys.argv[2])
print(data[off] if off < len(data) else "MISSING")
PY
  else
    node - "$1" "$2" <<'JS'
const fs = require("fs");
const data = fs.readFileSync(process.argv[2]);
const off = Number(process.argv[3]);
console.log(off < data.length ? data[off] : "MISSING");
JS
  fi
}

u32le_at() {
  if [ "$JSON_TOOL" = "python3" ]; then
    python3 - "$1" "$2" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
off = int(sys.argv[2])
print(int.from_bytes(data[off:off+4], "little") if off + 4 <= len(data) else "MISSING")
PY
  else
    node - "$1" "$2" <<'JS'
const fs = require("fs");
const data = fs.readFileSync(process.argv[2]);
const off = Number(process.argv[3]);
console.log(off + 4 <= data.length ? data.readUInt32LE(off) : "MISSING");
JS
  fi
}

u64le_at() {
  if [ "$JSON_TOOL" = "python3" ]; then
    python3 - "$1" "$2" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
off = int(sys.argv[2])
print(int.from_bytes(data[off:off+8], "little") if off + 8 <= len(data) else "MISSING")
PY
  else
    node - "$1" "$2" <<'JS'
const fs = require("fs");
const data = fs.readFileSync(process.argv[2]);
const off = Number(process.argv[3]);
console.log(off + 8 <= data.length ? data.readBigUInt64LE(off).toString() : "MISSING");
JS
  fi
}

ascii_at() {
  if [ "$JSON_TOOL" = "python3" ]; then
    python3 - "$1" "$2" "$3" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
off = int(sys.argv[2]); ln = int(sys.argv[3])
chunk = data[off:off+ln]
try:
    print(chunk.decode("ascii"))
except Exception:
    print(chunk.hex())
PY
  else
    node - "$1" "$2" "$3" <<'JS'
const fs = require("fs");
const data = fs.readFileSync(process.argv[2]);
const off = Number(process.argv[3]);
const ln = Number(process.argv[4]);
console.log(data.subarray(off, off + ln).toString("latin1"));
JS
  fi
}

slice_file() {
  # slice_file <src> <offset> <length> <dst>
  if [ "$JSON_TOOL" = "python3" ]; then
    python3 - "$1" "$2" "$3" "$4" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
off = int(sys.argv[2]); ln = int(sys.argv[3])
open(sys.argv[4], "wb").write(data[off:off+ln])
PY
  else
    node - "$1" "$2" "$3" "$4" <<'JS'
const fs = require("fs");
const data = fs.readFileSync(process.argv[2]);
const off = Number(process.argv[3]);
const ln = Number(process.argv[4]);
fs.writeFileSync(process.argv[5], data.subarray(off, off + ln));
JS
  fi
}

tail_nonzero() {
  # tail_nonzero <file> <offset> -> count of nonzero bytes from offset to end, and tail length "nonzero tail"
  if [ "$JSON_TOOL" = "python3" ]; then
    python3 - "$1" "$2" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
off = int(sys.argv[2])
tail = data[off:] if off <= len(data) else b""
print(sum(1 for b in tail if b != 0), len(tail))
PY
  else
    node - "$1" "$2" <<'JS'
const fs = require("fs");
const data = fs.readFileSync(process.argv[2]);
const off = Number(process.argv[3]);
const tail = off <= data.length ? data.subarray(off) : Buffer.alloc(0);
let n = 0;
for (const b of tail) if (b !== 0) n++;
console.log(n + " " + tail.length);
JS
  fi
}

file_size() {
  wc -c < "$1" | tr -d ' '
}

echo "QubitStead Policy-Vault v1.2 — Mainnet parity self-verifier"
echo "RPC        : $RPC_URL"
echo "Decoder    : $JSON_TOOL"
echo "SHA-256    : $HASH_CMD"
if need_cmd solana; then
  echo "Solana CLI : present (optional dump cross-check enabled)"
else
  echo "Solana CLI : not installed (JSON-RPC ProgramData path)"
fi
echo "Mode       : read-only (no transactions, 0 SOL)"
echo

# ---------------------------------------------------------------------------
# Fetch accounts
# ---------------------------------------------------------------------------
PROG_JSON="$WORKDIR/program.json"
PD_JSON="$WORKDIR/programdata.json"
VAULT_JSON="$WORKDIR/vault.json"
PROG_BIN="$WORKDIR/program.bin"
PD_BIN="$WORKDIR/programdata.bin"
VAULT_BIN="$WORKDIR/vault.bin"

PROG_OK=0
PD_OK=0
VAULT_OK=0
PROG_META=""
PD_META=""
VAULT_META=""

if get_account "$PROGRAM_ID" "$PROG_JSON" && PROG_META="$(decode_account "$PROG_JSON" "$PROG_BIN")"; then
  PROG_OK=1
fi
if get_account "$PROGRAMDATA_ID" "$PD_JSON" && PD_META="$(decode_account "$PD_JSON" "$PD_BIN")"; then
  PD_OK=1
fi
if get_account "$VAULT_PDA" "$VAULT_JSON" && VAULT_META="$(decode_account "$VAULT_JSON" "$VAULT_BIN")"; then
  VAULT_OK=1
fi

# ---------------------------------------------------------------------------
# Check 1
# ---------------------------------------------------------------------------
echo "Check 1 — Program executable and owner"
if [ "$PROG_OK" -ne 1 ]; then
  fail "could not read program account $PROGRAM_ID from RPC"
else
  P_OWNER="$(field "$PROG_META" OWNER)"
  P_EXEC="$(field "$PROG_META" EXECUTABLE)"
  P_LEN="$(field "$PROG_META" DATALEN)"
  P_SLOT="$(field "$PROG_META" SLOT)"
  info "program $PROGRAM_ID"
  info "rpc slot $P_SLOT, account data $P_LEN bytes"
  if [ "$P_EXEC" = "true" ]; then
    pass "executable: true"
  else
    fail "executable: $P_EXEC (expected true)"
  fi
  if [ "$P_OWNER" = "$LOADER_ID" ]; then
    pass "owner is $LOADER_ID"
  else
    fail "owner is $P_OWNER (expected $LOADER_ID)"
  fi
  if [ "$P_LEN" = "36" ]; then
    P_DISC="$(u32le_at "$PROG_BIN" 0)"
    P_PD="$(b58_slice "$PROG_BIN" 4 32)"
    if [ "$P_DISC" = "2" ]; then
      pass "upgradeable loader state is Program (discriminant 2)"
    else
      fail "loader discriminant $P_DISC (expected 2 = Program)"
    fi
    if [ "$P_PD" = "$PROGRAMDATA_ID" ]; then
      pass "points to ProgramData $PROGRAMDATA_ID"
    else
      fail "points to ProgramData $P_PD (expected $PROGRAMDATA_ID)"
    fi
  else
    fail "program account data length $P_LEN (expected 36)"
  fi
fi
echo

# ---------------------------------------------------------------------------
# Check 2
# ---------------------------------------------------------------------------
echo "Check 2 — Permanent immutability"
if [ "$PD_OK" -ne 1 ]; then
  fail "could not read ProgramData account $PROGRAMDATA_ID from RPC"
else
  D_OWNER="$(field "$PD_META" OWNER)"
  D_EXEC="$(field "$PD_META" EXECUTABLE)"
  D_LEN="$(field "$PD_META" DATALEN)"
  info "ProgramData $PROGRAMDATA_ID"
  info "account data $D_LEN bytes, executable $D_EXEC"
  if [ "$D_OWNER" = "$LOADER_ID" ]; then
    pass "ProgramData owner is $LOADER_ID"
  else
    fail "ProgramData owner is $D_OWNER (expected $LOADER_ID)"
  fi
  if [ "$D_LEN" -ge "$PROGRAMDATA_HEADER" ] 2>/dev/null; then
    D_DISC="$(u32le_at "$PD_BIN" 0)"
    D_SLOT="$(u64le_at "$PD_BIN" 4)"
    AUTH_OPT="$(byte_at "$PD_BIN" 12)"
    if [ "$D_DISC" = "3" ]; then
      pass "upgradeable loader state is ProgramData (discriminant 3), deployed slot $D_SLOT"
    else
      fail "ProgramData discriminant $D_DISC (expected 3)"
    fi
    if [ "$AUTH_OPT" = "0" ]; then
      pass "upgrade authority option byte 0x00 (Authority: none — permanently immutable)"
    else
      fail "upgrade authority option byte $AUTH_OPT (expected 0x00 / Authority: none)"
    fi
  else
    fail "ProgramData shorter than the 45-byte header ($D_LEN bytes)"
  fi
fi
echo

# ---------------------------------------------------------------------------
# Check 3
# ---------------------------------------------------------------------------
echo "Check 3 — Exact on-chain bytecode parity"
if [ "$PD_OK" -ne 1 ]; then
  fail "ProgramData unavailable; cannot extract ELF"
else
  D_LEN="$(field "$PD_META" DATALEN)"
  NEED=$((PROGRAMDATA_HEADER + EXPECTED_ELF_LEN))
  if [ "$D_LEN" -lt "$NEED" ] 2>/dev/null; then
    fail "ProgramData length $D_LEN is shorter than header+ELF ($NEED)"
  else
    ELF="$WORKDIR/onchain.so"
    slice_file "$PD_BIN" "$PROGRAMDATA_HEADER" "$EXPECTED_ELF_LEN" "$ELF"
    ELF_LEN="$(file_size "$ELF")"
    ELF_SHA="$(sha256_file "$ELF")"
    TAIL_INFO="$(tail_nonzero "$PD_BIN" "$NEED")"
    TAIL_NZ="${TAIL_INFO%% *}"
    TAIL_LEN="${TAIL_INFO##* }"
    info "header offset $PROGRAMDATA_HEADER, ELF length $ELF_LEN bytes"
    info "SHA-256  $ELF_SHA"
    info "expected $EXPECTED_SHA"
    if [ "$ELF_LEN" = "$EXPECTED_ELF_LEN" ]; then
      pass "extracted $EXPECTED_ELF_LEN-byte ELF after the 45-byte ProgramData header"
    else
      fail "extracted ELF length $ELF_LEN (expected $EXPECTED_ELF_LEN)"
    fi
    if [ "$ELF_SHA" = "$EXPECTED_SHA" ]; then
      pass "on-chain ELF SHA-256 matches $EXPECTED_SHA"
    else
      fail "on-chain ELF SHA-256 mismatch"
    fi
    if [ "$TAIL_NZ" = "0" ]; then
      pass "trailing buffer after ELF is zero ($TAIL_LEN trailing bytes)"
    else
      fail "trailing buffer has $TAIL_NZ nonzero bytes out of $TAIL_LEN"
    fi

    if need_cmd solana; then
      DUMP="$WORKDIR/cli-dump.so"
      if solana program dump "$PROGRAM_ID" "$DUMP" --url "$RPC_URL" >/dev/null 2>"$WORKDIR/dump.err"; then
        DUMP_LEN="$(file_size "$DUMP")"
        DUMP_SHA="$(sha256_file "$DUMP")"
        info "solana program dump: $DUMP_LEN bytes, SHA-256 $DUMP_SHA"
        if [ "$DUMP_SHA" = "$EXPECTED_SHA" ]; then
          pass "optional solana program dump matches expected SHA-256"
        else
          fail "optional solana program dump SHA-256 mismatch"
        fi
      else
        info "solana program dump unavailable or failed; JSON-RPC extraction stands on its own"
      fi
    fi
  fi
fi
echo

# ---------------------------------------------------------------------------
# Check 4
# ---------------------------------------------------------------------------
echo "Check 4 — Live Mainnet /break-the-cap honeypot vault"
if [ "$VAULT_OK" -ne 1 ]; then
  fail "could not read vault $VAULT_PDA from RPC"
else
  V_OWNER="$(field "$VAULT_META" OWNER)"
  V_LEN="$(field "$VAULT_META" DATALEN)"
  V_LAMPORTS="$(field "$VAULT_META" LAMPORTS)"
  info "vault $VAULT_PDA"
  if [ "$V_OWNER" = "$PROGRAM_ID" ]; then
    pass "owner is $PROGRAM_ID"
  else
    fail "owner is $V_OWNER (expected $PROGRAM_ID)"
  fi
  if [ "$V_LEN" = "$VAULT_STATE_LEN" ]; then
    pass "state length $VAULT_STATE_LEN bytes"
  else
    fail "state length $V_LEN (expected $VAULT_STATE_LEN)"
  fi
  if [ "$V_LEN" = "$VAULT_STATE_LEN" ]; then
    MAGIC="$(ascii_at "$VAULT_BIN" 0 8)"
    STATUS="$(byte_at "$VAULT_BIN" 10)"
    # sol_policy starts at 280; max_per_tx at +32 => 312; epoch_cap at +40 => 320
    MAX_TX="$(u64le_at "$VAULT_BIN" 312)"
    EPOCH_CAP="$(u64le_at "$VAULT_BIN" 320)"
    if [ "$MAGIC" = "QS-PV-v1" ]; then
      pass "magic QS-PV-v1"
    else
      fail "magic '$MAGIC' (expected QS-PV-v1)"
    fi
    if [ "$STATUS" = "0" ]; then
      pass "status == 0 (ACTIVE)"
    else
      fail "status == $STATUS (expected 0 ACTIVE)"
    fi
    if [ "$MAX_TX" = "1000" ]; then
      pass "sol_max_per_tx == 1000"
    else
      fail "sol_max_per_tx == $MAX_TX (expected 1000)"
    fi
    if [ "$EPOCH_CAP" = "2000" ]; then
      pass "sol_epoch_cap == 2000"
    else
      fail "sol_epoch_cap == $EPOCH_CAP (expected 2000)"
    fi
  fi

  RENT_JSON="$WORKDIR/rent.json"
  RENT=""
  if rpc_call "$RENT_JSON" '{"jsonrpc":"2.0","id":1,"method":"getMinimumBalanceForRentExemption","params":[1328]}'; then
    if [ "$JSON_TOOL" = "python3" ]; then
      RENT="$(python3 - "$RENT_JSON" <<'PY'
import json, sys
obj = json.load(open(sys.argv[1], encoding="utf-8"))
print(obj.get("result", ""))
PY
)"
    else
      RENT="$(node - "$RENT_JSON" <<'JS'
const fs = require("fs");
const obj = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(obj.result === undefined ? "" : obj.result);
JS
)"
    fi
  fi
  if [ -n "$RENT" ] && [ -n "$V_LAMPORTS" ]; then
    ABOVE=$((V_LAMPORTS - RENT))
    info "lamports $V_LAMPORTS, rent-exempt minimum $RENT"
    if [ "$ABOVE" -gt 0 ]; then
      pass "live lamport balance above rent: $ABOVE lamports (balance $V_LAMPORTS, rent $RENT)"
    else
      fail "lamport balance $V_LAMPORTS is not above rent $RENT"
    fi
  else
    fail "could not read rent-exempt minimum or vault lamports"
  fi
fi
echo

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Check 4b — Active Policy-Vault v2.3.1 (--final immutable) Mainnet parity
# ---------------------------------------------------------------------------
echo "Check 4b — Active Policy-Vault v2.3.1 (7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH)"
V231_PROG="7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH"
V231_PD="3RTGssHHFDsV5Bd2vP6A7BnRjdf5cEmpy14d85q6Stah"
V231_SHA="ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802"
V231_LEN=71560

V231_PD_JSON="$WORKDIR/v231_pd.json"
V231_PD_BIN="$WORKDIR/v231_pd.bin"
if get_account "$V231_PD" "$V231_PD_JSON" && V231_PD_META="$(decode_account "$V231_PD_JSON" "$V231_PD_BIN")"; then
  V231_AUTH_TAG="$(byte_at "$V231_PD_BIN" 12)"
  V231_ELF="$WORKDIR/v231_onchain.so"
  slice_file "$V231_PD_BIN" "$PROGRAMDATA_HEADER" "$V231_LEN" "$V231_ELF"
  V231_ACTUAL_SHA="$(sha256_file "$V231_ELF")"
  if [ "$V231_AUTH_TAG" = "0" ] && [ "$V231_ACTUAL_SHA" = "$V231_SHA" ]; then
    pass "v2.3.1 ($V231_PROG) is permanently immutable (--final, Authority: none, $V231_LEN B, SHA-256 $V231_ACTUAL_SHA)"
  else
    fail "v2.3.1 ($V231_PROG) parity mismatch (auth_tag=$V231_AUTH_TAG, sha=$V231_ACTUAL_SHA)"
  fi
else
  fail "could not read v2.3.1 ProgramData ($V231_PD) from RPC"
fi
echo

# Check 5 (optional Lean)
# ---------------------------------------------------------------------------
echo "Check 5 — Optional local Lean 4 proof check"
if [ "$LEAN_REQUESTED" -eq 0 ]; then
  if [ -d "$ROOT/lean" ] && find "$ROOT/lean" -type f -name '*.lean' | grep -q .; then
    LEAN_DIR="$ROOT/lean"
    LEAN_REQUESTED=1
  elif [ -d "./lean" ] && find "./lean" -type f -name '*.lean' | grep -q .; then
    LEAN_DIR="./lean"
    LEAN_REQUESTED=1
  fi
fi

if [ "$LEAN_REQUESTED" -eq 0 ]; then
  info "skipped (no --lean-dir and no Lean 4 files in ./lean)"
else
  if [ ! -d "$LEAN_DIR" ]; then
    fail "Lean directory not found: $LEAN_DIR"
  else
    LEAN_COUNT="$(find "$LEAN_DIR" -type f -name '*.lean' | wc -l | tr -d ' ')"
    if [ "$LEAN_COUNT" -eq 0 ]; then
      fail "no Lean 4 theorem files (*.lean) under $LEAN_DIR"
    else
      pass "Lean 4 theorem files present: $LEAN_COUNT under $LEAN_DIR"
      # Placeholders: sorry / axiom as whole words. Ignore matches inside line comments.
      HITS="$(find "$LEAN_DIR" -type f -name '*.lean' -print0 | xargs -0 grep -nE '(^|[^A-Za-z0-9_])(sorry|axiom)([^A-Za-z0-9_]|$)' 2>/dev/null || true)"
      if [ -z "$HITS" ]; then
        pass "zero sorry/axiom placeholders"
      else
        fail "sorry/axiom placeholders found:"
        printf '%s\n' "$HITS" | sed 's/^/         /'
      fi
    fi
  fi
fi
echo

if [ "$FAILURES" -eq 0 ]; then
  printf '%s\n' "$(c_green "ALL CHECKS PASSED") ($CHECKS_RUN assertions, 0 failures)"
  exit 0
else
  printf '%s\n' "$(c_red "VERIFICATION FAILED") ($FAILURES failure(s) across $CHECKS_RUN assertions)"
  exit 1
fi

