// QubitStead Policy-Vault — QS-Policy v1 Canonical Bijective Codec (Zero-Dependency ESM)
// Maps 1-to-1 with on-chain ACTION_SET_POLICY_DIFF payload bytes in policy_vault.so.
//
// Invariant (ATK-15):
//   parsePolicy(formatPolicy(bytes)) === bytes   (exact byte equality)
//   formatPolicy(parsePolicy(text))  === text    (exact string equality; non-canonical text rejected)

const MAX_MINTS = 9; // SOL + up to 8 SPL/Token-2022 mints
const MAX_PROGS = 8;
const MAX_U64 = (1n << 64n) - 1n;
const MAX_I64 = (1n << 63n) - 1n;
const ZERO_MINT_HEX = "00".repeat(32);

const FREEZE_TO_STR = new Map([
  [1, "root_only"],
  [2, "watchtower_or_root"],
]);
const STR_TO_FREEZE = new Map([
  ["root_only", 1],
  ["watchtower_or_root", 2],
]);

function bytesToHex(u8) {
  let s = "";
  for (let i = 0; i < u8.length; i++) {
    s += u8[i].toString(16).padStart(2, "0");
  }
  return s;
}

function hexToBytes32(hex) {
  if (!/^[0-9a-f]{64}$/.test(hex)) {
    throw new Error("QS-Policy: invalid 32-byte lowercase hex");
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function cmpBytes32(a, b) {
  for (let i = 0; i < 32; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

function parseStrictU64(str, maxVal = MAX_U64) {
  if (!/^(0|[1-9][0-9]*)$/.test(str)) {
    throw new Error(`QS-Policy: non-canonical integer "${str}"`);
  }
  const v = BigInt(str);
  if (v > maxVal) {
    throw new Error(`QS-Policy: integer overflow "${str}"`);
  }
  return v;
}

function readU64LE(buf, off) {
  let v = 0n;
  for (let i = 0; i < 8; i++) {
    v |= BigInt(buf[off + i]) << BigInt(8 * i);
  }
  return v;
}

function writeU64LE(buf, off, val) {
  let v = val;
  for (let i = 0; i < 8; i++) {
    buf[off + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

/**
 * Decode canonical on-chain QS-PV-v1 PolicyDiff bytes into human-readable QS-Policy v1 text.
 * Rejects any malformed, unsorted, duplicate, or out-of-range binary payload.
 */
export function formatPolicy(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error("QS-Policy: input must be Uint8Array");
  }
  if (bytes.length < 12) {
    throw new Error("QS-Policy: payload too short");
  }
  if (bytes[0] !== 1) {
    throw new Error(`QS-Policy: unsupported version ${bytes[0]}`);
  }
  const freezeStr = FREEZE_TO_STR.get(bytes[1]);
  if (!freezeStr) {
    throw new Error(`QS-Policy: invalid freeze_mask ${bytes[1]}`);
  }
  const hbSecs = readU64LE(bytes, 2);
  if (hbSecs === 0n || hbSecs > MAX_I64) {
    throw new Error("QS-Policy: invalid heartbeat_secs");
  }
  const mintCount = bytes[10];
  if (mintCount > MAX_MINTS) {
    throw new Error("QS-Policy: mint_count exceeds max");
  }
  const progCountOff = 11 + mintCount * 56;
  if (bytes.length < progCountOff + 1) {
    throw new Error("QS-Policy: truncated mint rules");
  }
  const progCount = bytes[progCountOff];
  if (progCount > MAX_PROGS) {
    throw new Error("QS-Policy: prog_count exceeds max");
  }
  const expectedLen = progCountOff + 1 + progCount * 32;
  if (bytes.length !== expectedLen) {
    throw new Error(`QS-Policy: trailing or missing bytes (${bytes.length} != ${expectedLen})`);
  }

  const lines = [
    "QS-POLICY v1",
    `FREEZE ${freezeStr}`,
    `HEARTBEAT ${hbSecs}s`,
  ];

  let prevMint = null;
  for (let i = 0; i < mintCount; i++) {
    const off = 11 + i * 56;
    const mint = bytes.subarray(off, off + 32);
    if (prevMint && cmpBytes32(mint, prevMint) <= 0) {
      throw new Error("QS-Policy: non-canonical or duplicate mint order");
    }
    prevMint = mint;
    const maxTx = readU64LE(bytes, off + 32);
    const cap = readU64LE(bytes, off + 40);
    const epochLen = readU64LE(bytes, off + 48);
    if (epochLen === 0n || epochLen > MAX_I64) {
      throw new Error("QS-Policy: invalid epoch_len_secs");
    }
    if (maxTx > cap) {
      throw new Error("QS-Policy: max_per_tx exceeds epoch_cap");
    }
    const hex = bytesToHex(mint);
    const label = hex === ZERO_MINT_HEX ? "SOL" : `0x${hex}`;
    lines.push(`ALLOW ${label} max_tx=${maxTx} cap=${cap} epoch=${epochLen}s`);
  }

  let prevProg = null;
  for (let i = 0; i < progCount; i++) {
    const off = progCountOff + 1 + i * 32;
    const prog = bytes.subarray(off, off + 32);
    if (prevProg && cmpBytes32(prog, prevProg) <= 0) {
      throw new Error("QS-Policy: non-canonical or duplicate program order");
    }
    prevProg = prog;
    lines.push(`PROGRAM 0x${bytesToHex(prog)}`);
  }

  return lines.join("\n");
}

/**
 * Parse canonical QS-Policy v1 text into exact on-chain ACTION_SET_POLICY_DIFF bytes.
 * Fails closed on any ambiguous whitespace, duplicates, out-of-order rules, or overflows.
 */
export function parsePolicy(text) {
  if (typeof text !== "string" || text.length === 0) {
    throw new Error("QS-Policy: text must be non-empty string");
  }
  if (text.includes("\r") || text.includes("\t")) {
    throw new Error("QS-Policy: CR/TAB whitespace forbidden");
  }
  const lines = text.split("\n");
  if (lines.length < 3) {
    throw new Error("QS-Policy: missing required header lines");
  }
  for (const l of lines) {
    if (l.length === 0 || l !== l.trim() || l.includes("  ")) {
      throw new Error("QS-Policy: non-canonical whitespace");
    }
  }
  if (lines[0] !== "QS-POLICY v1") {
    throw new Error("QS-Policy: invalid header");
  }

  const freezeParts = lines[1].split(" ");
  if (freezeParts.length !== 2 || freezeParts[0] !== "FREEZE") {
    throw new Error("QS-Policy: invalid FREEZE line");
  }
  const freezeMask = STR_TO_FREEZE.get(freezeParts[1]);
  if (!freezeMask) {
    throw new Error(`QS-Policy: unknown freeze policy "${freezeParts[1]}"`);
  }

  const hbParts = lines[2].split(" ");
  if (hbParts.length !== 2 || hbParts[0] !== "HEARTBEAT" || !hbParts[1].endsWith("s")) {
    throw new Error("QS-Policy: invalid HEARTBEAT line");
  }
  const hbSecs = parseStrictU64(hbParts[1].slice(0, -1), MAX_I64);
  if (hbSecs === 0n) {
    throw new Error("QS-Policy: heartbeat_secs must be > 0");
  }

  const mintRules = [];
  const progs = [];
  let inProgs = false;

  for (let i = 3; i < lines.length; i++) {
    const parts = lines[i].split(" ");
    if (parts[0] === "ALLOW") {
      if (inProgs) {
        throw new Error("QS-Policy: ALLOW rule after PROGRAM section");
      }
      if (parts.length !== 5) {
        throw new Error("QS-Policy: invalid ALLOW syntax");
      }
      let mintBytes;
      if (parts[1] === "SOL") {
        mintBytes = new Uint8Array(32);
      } else if (parts[1].startsWith("0x")) {
        const hex = parts[1].slice(2);
        if (hex === ZERO_MINT_HEX) {
          throw new Error("QS-Policy: zero mint must be written as SOL");
        }
        mintBytes = hexToBytes32(hex);
      } else {
        throw new Error(`QS-Policy: invalid mint token "${parts[1]}"`);
      }
      if (!parts[2].startsWith("max_tx=") || !parts[3].startsWith("cap=") || !parts[4].startsWith("epoch=") || !parts[4].endsWith("s")) {
        throw new Error("QS-Policy: invalid ALLOW fields");
      }
      const maxTx = parseStrictU64(parts[2].slice(7), MAX_U64);
      const cap = parseStrictU64(parts[3].slice(4), MAX_U64);
      const epochLen = parseStrictU64(parts[4].slice(6, -1), MAX_I64);
      if (epochLen === 0n) {
        throw new Error("QS-Policy: epoch_len must be > 0");
      }
      if (maxTx > cap) {
        throw new Error("QS-Policy: max_tx > cap");
      }
      if (mintRules.length > 0 && cmpBytes32(mintBytes, mintRules[mintRules.length - 1].mint) <= 0) {
        throw new Error("QS-Policy: duplicate or unsorted mint rule");
      }
      mintRules.push({ mint: mintBytes, maxTx, cap, epochLen });
      if (mintRules.length > MAX_MINTS) {
        throw new Error("QS-Policy: too many mint rules");
      }
    } else if (parts[0] === "PROGRAM") {
      inProgs = true;
      if (parts.length !== 2 || !parts[1].startsWith("0x")) {
        throw new Error("QS-Policy: invalid PROGRAM syntax");
      }
      const progBytes = hexToBytes32(parts[1].slice(2));
      if (progs.length > 0 && cmpBytes32(progBytes, progs[progs.length - 1]) <= 0) {
        throw new Error("QS-Policy: duplicate or unsorted program");
      }
      progs.push(progBytes);
      if (progs.length > MAX_PROGS) {
        throw new Error("QS-Policy: too many programs");
      }
    } else {
      throw new Error(`QS-Policy: unknown directive "${parts[0]}"`);
    }
  }

  const totalLen = 11 + mintRules.length * 56 + 1 + progs.length * 32;
  const out = new Uint8Array(totalLen);
  out[0] = 1;
  out[1] = freezeMask;
  writeU64LE(out, 2, hbSecs);
  out[10] = mintRules.length;
  for (let i = 0; i < mintRules.length; i++) {
    const off = 11 + i * 56;
    out.set(mintRules[i].mint, off);
    writeU64LE(out, off + 32, mintRules[i].maxTx);
    writeU64LE(out, off + 40, mintRules[i].cap);
    writeU64LE(out, off + 48, mintRules[i].epochLen);
  }
  const progCountOff = 11 + mintRules.length * 56;
  out[progCountOff] = progs.length;
  for (let i = 0; i < progs.length; i++) {
    out.set(progs[i], progCountOff + 1 + i * 32);
  }

  // Bijection self-check: guarantees parsePolicy(text) is strictly canonical
  const roundTrip = formatPolicy(out);
  if (roundTrip !== text) {
    throw new Error("QS-Policy: bijection invariant violated");
  }
  return out;
}
