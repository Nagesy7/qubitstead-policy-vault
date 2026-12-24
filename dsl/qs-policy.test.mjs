import assert from "node:assert/strict";
import { parsePolicy, formatPolicy } from "./qs-policy.mjs";

const MINT_A = "0x" + "11".repeat(32);
const MINT_B = "0x" + "22".repeat(32);
const PROG_A = "0x" + "aa".repeat(32);
const PROG_B = "0x" + "bb".repeat(32);

const canonicalText = [
  "QS-POLICY v1",
  "FREEZE watchtower_or_root",
  "HEARTBEAT 3600s",
  "ALLOW SOL max_tx=500000000 cap=2000000000 epoch=3600s",
  `ALLOW ${MINT_A} max_tx=500 cap=1000 epoch=3600s`,
  `ALLOW ${MINT_B} max_tx=100 cap=500 epoch=86400s`,
  `PROGRAM ${PROG_A}`,
  `PROGRAM ${PROG_B}`,
].join("\n");

// 1. Strict round-trip bijection: parsePolicy(formatPolicy(bytes)) == bytes
const bytes = parsePolicy(canonicalText);
const formatted = formatPolicy(bytes);
assert.equal(formatted, canonicalText, "formatPolicy(parsePolicy(text)) must equal text");
const reparsed = parsePolicy(formatted);
assert.deepEqual(reparsed, bytes, "parsePolicy(formatPolicy(bytes)) must equal bytes");

// 2. ATK-15: Reject all non-canonical / spoofed inputs
const badCases = [
  ["double spaces", canonicalText.replace("FREEZE watchtower_or_root", "FREEZE  watchtower_or_root")],
  ["trailing space", canonicalText + " "],
  ["CRLF line ending", canonicalText.replaceAll("\n", "\r\n")],
  ["tab whitespace", canonicalText.replace("HEARTBEAT 3600s", "HEARTBEAT\t3600s")],
  ["duplicate mint", canonicalText.replace(MINT_B, MINT_A)],
  ["unsorted mints", [
    "QS-POLICY v1",
    "FREEZE root_only",
    "HEARTBEAT 3600s",
    `ALLOW ${MINT_B} max_tx=100 cap=500 epoch=3600s`,
    `ALLOW ${MINT_A} max_tx=100 cap=500 epoch=3600s`,
  ].join("\n")],
  ["duplicate program", canonicalText.replace(PROG_B, PROG_A)],
  ["leading zero integer", canonicalText.replace("cap=1000", "cap=01000")],
  ["max_tx > cap", canonicalText.replace("max_tx=500 cap=1000", "max_tx=1500 cap=1000")],
  ["u64 overflow", canonicalText.replace("cap=1000", "cap=18446744073709551616")],
  ["zero epoch", canonicalText.replace("epoch=3600s", "epoch=0s")],
  ["uppercase hex", canonicalText.replace(PROG_A, PROG_A.toUpperCase())],
  ["zero mint as hex instead of SOL", canonicalText.replace("ALLOW SOL", `ALLOW 0x${"00".repeat(32)}`)],
  ["unknown directive", canonicalText + "\nDRAIN 999"],
];

for (const [name, bad] of badCases) {
  assert.throws(() => parsePolicy(bad), `ATK-15 must reject: ${name}`);
}

// 3. Reject corrupted / non-canonical binary inputs in formatPolicy
const badBin = bytes.slice();
badBin[0] = 2; // bad version
assert.throws(() => formatPolicy(badBin), "formatPolicy must reject bad version");

const trailingBin = new Uint8Array(bytes.length + 1);
trailingBin.set(bytes);
assert.throws(() => formatPolicy(trailingBin), "formatPolicy must reject trailing bytes");

console.log(`ATK-15 PASS: QS-Policy v1 strict bijection verified (${bytes.length}B payload) + ${badCases.length + 2} spoof vectors rejected!`);
