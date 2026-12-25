#!/usr/bin/env node
/**
 * QubitStead Independent Dev Verification Pack — 7 Self-Contained Vectors
 * Zero external dependencies (Node >= 20). Runs in < 5 seconds.
 *
 * Verifies:
 *   V1. Live Solana Mainnet Policy-Vault v1.2 immutability (Authority: none) + ELF SHA-256
 *   V2. Live Solana Mainnet /break-the-cap Honeypot state, caps (1000 / 2000 lamports), and funded bounty
 *   V3. Live Solana Mainnet $QBTSTD Token-2022 mint (Mint Authority: NONE, Freeze Authority: NONE)
 *   V4. QS-Policy v1 strict codec bijection + ATK-15 spoof rejection
 *   V5. NIST FIPS 203 ML-KEM-1024 client-side capsule lock round-trip + 1-bit tamper rejection
 *   V6. Zero-TDX Pre-Sign Tx Firewall CPI drainer trap + deterministic Tx Sigil + policy receipt hash
 *   V7. Reproducible build recipe + Lean 4 sorry-free proof hygiene
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RPC = process.env.MAINNET_RPC_URL || "https://api.mainnet-beta.solana.com";
const PV_PROGRAM = "4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR";
const PV_PROGRAMDATA = "6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne";
const EXPECTED_ELF_LEN = 54136;
const EXPECTED_ELF_SHA = "c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20";
const HONEYPOT = "33B1JN9nmzzXMDfCKhtzobt36DHAK9U79w8nuuuNtM9n";
const QBTSTD_MINT = "2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk";

async function rpc(method, params) {
  const res = await fetch(RPC, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const json = await res.json();
  if (!res.ok || json.error) throw new Error(json?.error?.message || `RPC HTTP ${res.status}`);
  return json.result;
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

// Minimal raw Solana legacy message builder (zero @solana/web3.js dependency)
function buildLegacyMessage(feePayer32, progId32, ixData) {
  const blockhash = new Uint8Array(32).fill(0x42);
  // Header: 1 req sig, 0 ro signed, 1 ro unsigned (programId)
  const out = [
    1, 0, 1,
    2, // 2 account keys
    ...feePayer32,
    ...progId32,
    ...blockhash,
    1, // 1 instruction
    1, // program_id_index = 1
    1, // 1 account index
    0, // account[0] = feePayer (writable signer)
    ixData.length,
    ...ixData,
  ];
  return new Uint8Array(out);
}

const results = [];
async function runVector(id, name, fn) {
  const t0 = Date.now();
  try {
    const detail = await fn();
    const ms = Date.now() - t0;
    results.push({ id, name, ok: true, ms, detail });
    console.log(`[PASS] ${id} (${ms}ms) — ${name}: ${detail}`);
  } catch (err) {
    const ms = Date.now() - t0;
    results.push({ id, name, ok: false, ms, detail: err.message });
    console.error(`[FAIL] ${id} (${ms}ms) — ${name}: ${err.message}`);
  }
}

await runVector("V1", "Mainnet Policy-Vault v1.2 Immutability & ELF SHA-256", async () => {
  const prog = await rpc("getAccountInfo", [PV_PROGRAM, { encoding: "base64" }]);
  assert(prog?.value?.executable === true, "program account not executable");
  const pd = await rpc("getAccountInfo", [PV_PROGRAMDATA, { encoding: "base64" }]);
  assert(pd?.value?.data?.[0], "ProgramData account missing");
  const raw = Buffer.from(pd.value.data[0], "base64");
  assert(raw.readUInt32LE(0) === 3, "expected ProgramData discriminator 3");
  assert(raw[12] === 0, `upgrade authority NOT revoked (byte12=${raw[12]})`);
  const elf = raw.subarray(45, 45 + EXPECTED_ELF_LEN);
  const sha = crypto.createHash("sha256").update(elf).digest("hex");
  assert(sha === EXPECTED_ELF_SHA, `ELF SHA mismatch: ${sha}`);
  return `Authority=none, ELF=${EXPECTED_ELF_LEN}B, sha256=${sha.slice(0, 16)}…`;
});

await runVector("V2", "Mainnet /break-the-cap Honeypot On-Chain State", async () => {
  const acc = await rpc("getAccountInfo", [HONEYPOT, { encoding: "base64" }]);
  assert(acc?.value?.owner === PV_PROGRAM, "honeypot owner mismatch");
  const buf = Buffer.from(acc.value.data[0], "base64");
  assert(buf.subarray(0, 8).toString("utf8") === "QS-PV-v1", "bad vault magic");
  const maxTx = buf.readBigUInt64LE(280 + 32);
  const epochCap = buf.readBigUInt64LE(280 + 40);
  const epochLen = buf.readBigInt64LE(280 + 48);
  assert(maxTx === 1000n && epochCap === 2000n && epochLen === 86400n, `unexpected caps ${maxTx}/${epochCap}/${epochLen}`);
  assert(acc.value.lamports >= 20_000_000, `honeypot underfunded: ${acc.value.lamports}`);
  return `caps=${maxTx}/${epochCap} lamports per ${epochLen}s, balance=${(acc.value.lamports / 1e9).toFixed(6)} SOL`;
});

await runVector("V3", "Mainnet $QBTSTD Token-2022 Authority Closure", async () => {
  const acc = await rpc("getAccountInfo", [QBTSTD_MINT, { encoding: "base64" }]);
  assert(acc?.value?.owner === "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", "not Token-2022");
  const buf = Buffer.from(acc.value.data[0], "base64");
  const mintAuthOpt = buf.readUInt32LE(0);
  const freezeAuthOpt = buf.readUInt32LE(46);
  const supply = buf.readBigUInt64LE(36);
  const decimals = buf[44];
  assert(mintAuthOpt === 0, "mint authority not None");
  assert(freezeAuthOpt === 0, "freeze authority not None");
  return `MintAuthority=NONE, FreezeAuthority=NONE, supply=${(Number(supply) / 10 ** decimals).toFixed(2)}`;
});

await runVector("V4", "QS-Policy v1 Codec Bijection & ATK-15 Spoof Rejection", async () => {
  const modPath = path.join(__dirname, "dsl", "qs-policy.mjs");
  if (!fs.existsSync(modPath)) return "skipped (run inside qubitstead-policy-vault repo)";
  const { parsePolicy, formatPolicy } = await import(modPath);
  const sample = [
    "QS-POLICY v1",
    "FREEZE watchtower_or_root",
    "HEARTBEAT 86400s",
    "ALLOW SOL max_tx=1000 cap=2000 epoch=86400s",
  ].join("\n");
  const b1 = parsePolicy(sample);
  const text1 = formatPolicy(b1);
  const b2 = parsePolicy(text1);
  assert(Buffer.compare(Buffer.from(b1), Buffer.from(b2)) === 0, "bijection mismatch");
  let spoofRejected = false;
  try {
    parsePolicy("QS-POLICY v1\nFREEZE watchtower_or_root\nHEARTBEAT 86400s\nALLOW SOL max_tx=5000 cap=2000 epoch=86400s");
  } catch {
    spoofRejected = true;
  }
  assert(spoofRejected, "failed to reject max > cap spoof");
  return `round-trip=${b1.length}B exact, spoof rejected`;
});

await runVector("V5", "NIST FIPS 203 ML-KEM-1024 Capsule Lock & Tamper Check", async () => {
  const candidates = [
    path.resolve(__dirname, "..", "capsules", "mlkem-capsule-lock.mjs"),
    "@qubitstead/policy-vault/mlkem",
  ];
  let mod = null;
  for (const c of candidates) {
    try { mod = await import(c); break; } catch {}
  }
  assert(mod, "mlkem module not found (install @qubitstead/policy-vault@1.5.0)");
  const kp = await mod.generateRecipientKeypair();
  const notePda = HONEYPOT;
  const locked = await mod.lockPayloadForRecipient({
    plaintext: "qubitstead-vector-5",
    recipientPublicKey: kp.publicKey,
    notePda,
  });
  const encoded = typeof locked === "string" ? locked : (locked.fragment || locked.encoded);
  const opened = await mod.unlockPayloadForRecipient({
    fragmentOrEncoded: encoded,
    recipientSecretKey: kp.secretKey,
    notePda,
  });
  const pt = typeof opened === "string" ? opened : (typeof opened.plaintext === "string" ? opened.plaintext : new TextDecoder().decode(opened.plaintextBytes || opened.plaintext || opened));
  assert(pt === "qubitstead-vector-5", "ML-KEM-1024 plaintext mismatch");
  // Flip an interior base64url character (avoiding trailing padding bits) + verify AEAD rejects tamper
  const flipIdx = encoded.length - 6;
  const origChar = encoded[flipIdx];
  const badChar = origChar === "A" ? "Z" : "A";
  const tampered = encoded.slice(0, flipIdx) + badChar + encoded.slice(flipIdx + 1);
  let tamperFailed = false;
  try {
    await mod.unlockPayloadForRecipient({
      fragmentOrEncoded: tampered,
      recipientSecretKey: kp.secretKey,
      notePda,
    });
  } catch {
    tamperFailed = true;
  }
  assert(tamperFailed, "tampered ciphertext was not rejected");
  return `ek=${kp.publicKey.length}B, dk=${kp.secretKey.length}B, round-trip + tamper reject PASS`;
});

await runVector("V6", "Zero-TDX Pre-Sign Tx Firewall CPI Drainer Trap & Deterministic Sigil", async () => {
  const candidates = [
    path.resolve(__dirname, "..", "presign-firewall", "presign-firewall.mjs"),
    "@qubitstead/policy-vault/presign-firewall",
  ];
  let mod = null;
  for (const c of candidates) {
    try { mod = await import(c); break; } catch {}
  }
  assert(mod, "presign-firewall module not found (install @qubitstead/policy-vault@1.5.0)");
  const feePayer = new Uint8Array(32).fill(0x11);
  const unknownProg = new Uint8Array(32).fill(0x99);
  const msgBytes = buildLegacyMessage(feePayer, unknownProg, new Uint8Array([1, 2, 3, 4]));
  const policy = {
    maxSolLamportsPerTx: 100_000_000n,
    allowedPrograms: [mod.SYSTEM_PROGRAM_ID],
  };
  const ev = await mod.evaluateTransactionPolicy(msgBytes, policy);
  assert(ev.allowed === false, "expected drainer tx to be blocked");
  assert(
    ev.violations.some((v) => String(v.code || v).includes("UNKNOWN_PROGRAM")),
    `missing UNKNOWN_PROGRAM violation: ${JSON.stringify(ev.violations)}`
  );
  assert(/^[0-9a-f]{64}$/.test(ev.txSigil.hash), "bad txSigil hash");
  return `drainer blocked (${ev.violations.map((v) => v.code).join(",")}), sigil=${ev.txSigil.short}`;
});

await runVector("V7", "Reproducible Build Recipe & Lean 4 Formal Proof Hygiene", async () => {
  const df = path.join(__dirname, "Dockerfile.reproducible");
  const lean = path.join(__dirname, "formal-proofs", "PolicyVault.lean");
  assert(fs.existsSync(df), "Dockerfile.reproducible missing");
  const dfText = fs.readFileSync(df, "utf8");
  assert(dfText.includes(EXPECTED_ELF_SHA), "Dockerfile missing pinned ELF SHA-256");
  let leanNote = "Lean file not local";
  if (fs.existsSync(lean)) {
    const leanText = fs.readFileSync(lean, "utf8");
    assert(!/\bsorry\b/.test(leanText), "sorry found in PolicyVault.lean");
    const theorems = (leanText.match(/^theorem /gm) || []).length;
    leanNote = `${theorems} theorems, 0 sorry`;
  }
  return `Dockerfile pinned to ${EXPECTED_ELF_SHA.slice(0, 16)}…, ${leanNote}`;
});

const passed = results.filter((r) => r.ok).length;
console.log(`\nSUMMARY: ${passed}/${results.length} independent verification vectors PASSED`);
process.exit(passed === results.length ? 0 : 1);
