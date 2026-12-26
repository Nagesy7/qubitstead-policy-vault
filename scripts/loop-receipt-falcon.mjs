#!/usr/bin/env node
/* QubitStead · Domain-Separated Falcon-512 Qubit Loop Lifecycle Receipt Signer & Verifier (offline, no network).
   Domain tag: "QBTSTD:LOOP-RECEIPT:v1\n" (strictly separated from QUBITSTEAD-ADDRESSES-V1).
   Usage:
     node scripts/loop-receipt-falcon.mjs --self-test
     node scripts/loop-receipt-falcon.mjs --sign <receipt.json> --secret-key <falcon512.sec.hex> [--out <signed.json>]
     node scripts/loop-receipt-falcon.mjs --verify <signed.json> [--pin <sha256-of-pk-bytes>]
*/
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { pathToFileURL, fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DOMAIN = "QBTSTD:LOOP-RECEIPT:v1\n";
export const PINNED_PUBKEY_SHA256 = "3ce8ca3aeb5daf7d81fe9926351821dd0dcd74812a8106b0aa2b109b50a21091";
const PK_LEN = 897;
const SK_LEN = 1281;

async function loadFalcon() {
  const cands = [
    process.env.QS_NOBLE_PQ,
    path.join(HERE, "..", "node_modules/@noble/post-quantum/falcon.js"),
    path.join(HERE, "vendor/@noble/post-quantum/falcon.js"),
  ].filter(Boolean);
  for (const c of cands) {
    if (fs.existsSync(c)) return (await import(pathToFileURL(c).href)).falcon512;
  }
  throw new Error("@noble/post-quantum not found (install @noble/post-quantum or set QS_NOBLE_PQ=/path/to/falcon.js)");
}

export const canonicalJson = (v) =>
  Array.isArray(v)
    ? "[" + v.map(canonicalJson).join(",") + "]"
    : v && typeof v === "object"
      ? "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}"
      : JSON.stringify(v);

export const receiptPayloadBytes = (r) =>
  new TextEncoder().encode(DOMAIN + canonicalJson({ ...r, signature: { algorithm: r?.signature?.algorithm || "Falcon-512", domain: "QBTSTD:LOOP-RECEIPT:v1" } }));

const hex2u8 = (h) => {
  if (typeof h !== "string" || h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error("invalid hex");
  return Uint8Array.from(Buffer.from(h, "hex"));
};
const u82hex = (u) => Buffer.from(u).toString("hex");
const sha256hex = (u) => crypto.createHash("sha256").update(u).digest("hex");

function validateStructure(r) {
  const errs = [];
  if (!r || typeof r !== "object" || Array.isArray(r)) return ["receipt must be a JSON object"];
  if (r.schema !== "QBTSTD:LOOP-RECEIPT:v1") errs.push("schema must be QBTSTD:LOOP-RECEIPT:v1");
  if (typeof r.runId !== "string" || !r.runId.length) errs.push("missing runId");
  if (typeof r.timestampUtc !== "string" || !r.timestampUtc.length) errs.push("missing timestampUtc");
  if (typeof r.programId !== "string" || r.programId.length < 32) errs.push("missing programId");
  if (!r.transitions || typeof r.transitions !== "object") errs.push("missing transitions object (claimTx/splitTx/swapTx/burnTx)");
  if (typeof r.feeBps !== "number" || r.feeBps < 0 || r.feeBps > 1000) errs.push("invalid feeBps");
  return errs;
}

export async function signLoopReceipt(receipt, secretKeyHex) {
  const errs = validateStructure(receipt);
  if (errs.length) throw new Error("Invalid receipt: " + errs.join("; "));
  const falcon = await loadFalcon();
  const sk = hex2u8(secretKeyHex.trim());
  if (sk.length !== SK_LEN) throw new Error(`secret key must be ${SK_LEN} bytes`);
  const pk = falcon.getPublicKey(sk);
  const out = {
    ...receipt,
    signature: {
      algorithm: "Falcon-512",
      domain: "QBTSTD:LOOP-RECEIPT:v1",
      publicKeySha256: sha256hex(pk),
      publicKeyHex: u82hex(pk),
      signatureHex: null,
    },
  };
  out.signature.signatureHex = u82hex(falcon.sign(receiptPayloadBytes(out), sk));
  return out;
}

export async function verifyLoopReceipt(receipt, { pin = PINNED_PUBKEY_SHA256 } = {}) {
  const errs = validateStructure(receipt);
  if (errs.length) return { ok: false, reason: errs.join("; ") };
  const sig = receipt.signature;
  if (!sig || sig.algorithm !== "Falcon-512" || sig.domain !== "QBTSTD:LOOP-RECEIPT:v1") {
    return { ok: false, reason: "signature must declare Falcon-512 and domain QBTSTD:LOOP-RECEIPT:v1" };
  }
  let pk, sg;
  try {
    pk = hex2u8(sig.publicKeyHex);
    sg = hex2u8(sig.signatureHex);
  } catch {
    return { ok: false, reason: "malformed publicKeyHex or signatureHex" };
  }
  if (pk.length !== PK_LEN) return { ok: false, reason: `public key must be ${PK_LEN} bytes` };
  const fp = sha256hex(pk);
  if (sig.publicKeySha256 !== undefined && String(sig.publicKeySha256).toLowerCase() !== fp) {
    return { ok: false, reason: `declared publicKeySha256 ${sig.publicKeySha256} does not match pubkey ${fp}` };
  }
  if (pin && fp !== pin.toLowerCase()) {
    return { ok: false, reason: `pubkey fingerprint ${fp} does not match pinned ${pin}` };
  }
  const falcon = await loadFalcon();
  let valid = false;
  try {
    valid = falcon.verify(sg, receiptPayloadBytes(receipt), pk);
  } catch {
    valid = false;
  }
  return valid
    ? { ok: true, fingerprint: fp, pinned: Boolean(pin), domain: "QBTSTD:LOOP-RECEIPT:v1" }
    : { ok: false, reason: "Falcon-512 signature verification failed" };
}

async function selfTest() {
  const falcon = await loadFalcon();
  const kp = falcon.keygen();
  const fp = sha256hex(kp.publicKey);
  const sample = {
    schema: "QBTSTD:LOOP-RECEIPT:v1",
    runId: "loop-2026-12-26T08:00:00Z",
    timestampUtc: "2026-12-26T08:00:00Z",
    network: "solana-mainnet-beta",
    programId: "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH",
    tokenMint: "2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk",
    feeBps: 15,
    netBurnedQbtstd: "60.913195",
    transitions: {
      claimTx: null,
      splitTx: null,
      swapTx: "fdAn1rr3QMW3EjdJStheYMzsjMRSgfVCz4Mj2RKdMCkZ3DNcmz3JSBuGNaRmQfsAaa8RngWqT8i8XWCG4pJfsBc",
      burnTx: null,
    },
  };
  const signed = await signLoopReceipt(sample, u82hex(kp.secretKey));
  const v1 = await verifyLoopReceipt(signed, { pin: fp });
  if (!v1.ok) throw new Error("valid receipt failed: " + v1.reason);

  // Tamper test 1: mutate netBurnedQbtstd
  const tampered = structuredClone(signed);
  tampered.netBurnedQbtstd = "999999.000000";
  const v2 = await verifyLoopReceipt(tampered, { pin: fp });
  if (v2.ok) throw new Error("tampered amount accepted!");

  // Tamper test 2: mutate transition tx
  const tamperedTx = structuredClone(signed);
  tamperedTx.transitions.burnTx = "fakeTx1111111111111111111111111111111111111";
  const v3 = await verifyLoopReceipt(tamperedTx, { pin: fp });
  if (v3.ok) throw new Error("tampered burnTx accepted!");

  // Tamper test 3: wrong pin rejected
  const v4 = await verifyLoopReceipt(signed, { pin: PINNED_PUBKEY_SHA256 });
  if (v4.ok) throw new Error("wrong pin accepted!");

  // Tamper test 4: spoofed signature.publicKeySha256 metadata rejected
  const tamperedFp = structuredClone(signed);
  tamperedFp.signature.publicKeySha256 = "0".repeat(64);
  const v5 = await verifyLoopReceipt(tamperedFp, { pin: fp });
  if (v5.ok) throw new Error("spoofed publicKeySha256 accepted!");

  console.log("LOOP_RECEIPT_FALCON_SELF_TEST_PASS (5/5: valid+pin, tamper-amount-rejected, tamper-tx-rejected, wrong-pin-rejected, spoofed-fp-rejected)");
  console.log("Pinned QubitStead pubkey SHA-256:", PINNED_PUBKEY_SHA256);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = process.argv.slice(2);
  const get = (f) => { const i = args.indexOf(f); return i >= 0 ? args[i + 1] : undefined; };
  if (args.includes("--self-test")) {
    await selfTest();
  } else if (args.includes("--sign")) {
    const inFile = get("--sign");
    const skFile = get("--secret-key");
    const force = args.includes("--force");
    const outFile = get("--out") || (inFile ? inFile.replace(/\.json$/i, "") + ".signed.json" : undefined);
    if (!inFile || !skFile) throw new Error("Usage: --sign <receipt.json> --secret-key <falcon512.sec.hex> [--out <file>] [--force]");
    const signed = await signLoopReceipt(JSON.parse(fs.readFileSync(inFile, "utf8")), fs.readFileSync(skFile, "utf8"));
    fs.writeFileSync(outFile, JSON.stringify(signed, null, 2) + "\n", { flag: force ? "w" : "wx" });
    console.log("SIGNED", outFile, "pubkeySha256=" + signed.signature.publicKeySha256);
  } else if (args.includes("--verify")) {
    const inFile = get("--verify");
    const rawPin = args.includes("--pin") ? get("--pin") : PINNED_PUBKEY_SHA256;
  if (!rawPin || !/^[0-9a-f]{64}$/i.test(rawPin)) { console.error("ERROR: --pin must be a 64-hex SHA-256 fingerprint"); process.exit(2); }
  const pin = rawPin;
    const res = await verifyLoopReceipt(JSON.parse(fs.readFileSync(inFile, "utf8")), { pin });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  } else {
    console.error("Usage: node scripts/loop-receipt-falcon.mjs --self-test | --sign <file> --secret-key <hex> | --verify <file> [--pin <sha256>]");
    process.exit(2);
  }
}
