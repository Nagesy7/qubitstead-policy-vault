#!/usr/bin/env node
/* QubitStead · Feature #4: Post-Quantum Signed AI-Agent Messages (Falcon-512, offline, zero-network).
   Domain tag: "QBTSTD:AGENT-MSG:v1\n" (strictly separated from LOOP-RECEIPT and ELF-MANIFEST).
   Binds senderId, targetAgent, sessionId, 16-byte nonce, issuedAtSec, expiresAtSec, payloadSha256, and publicKeySha256.
   Usage:
     node scripts/agent-msg-falcon.mjs --self-test
     node scripts/agent-msg-falcon.mjs --keygen [--out keypair.json]
     node scripts/agent-msg-falcon.mjs --sign <msg.json> --secret-key <sk.hex> --public-key <pk.hex> [--out signed.json]
     node scripts/agent-msg-falcon.mjs --verify <signed.json> --pin <pk-sha256> [--expect-target <agent>] [--expect-session <sid>] [--now <unix-sec>]
*/
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { pathToFileURL, fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DOMAIN = "QBTSTD:AGENT-MSG:v1\n";
export const SCHEMA = "QBTSTD:AGENT-MSG:v1";
const PK_LEN = 897;
const SK_LEN = 1281;
const MAX_CLOCK_SKEW_SECS = 300;
const MAX_TTL_SECS = 86_400 * 30;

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

const hex2u8 = (h) => {
  if (typeof h !== "string" || h.length === 0 || h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error("invalid hex");
  return Uint8Array.from(Buffer.from(h, "hex"));
};
const u82hex = (u) => Buffer.from(u).toString("hex");
const sha256hex = (u) => crypto.createHash("sha256").update(u).digest("hex");

function validateEnvelope(env) {
  const errs = [];
  if (!env || typeof env !== "object" || Array.isArray(env)) return ["envelope must be a JSON object"];
  if (env.schema !== SCHEMA) errs.push(`schema must be ${SCHEMA}`);
  if (typeof env.senderId !== "string" || !env.senderId.trim()) errs.push("missing senderId");
  if (typeof env.targetAgent !== "string" || !env.targetAgent.trim()) errs.push("missing targetAgent");
  if (typeof env.sessionId !== "string" || !env.sessionId.trim()) errs.push("missing sessionId");
  if (typeof env.nonce !== "string" || !/^[0-9a-f]{32,64}$/i.test(env.nonce)) errs.push("nonce must be 16-32 bytes hex (32-64 hex chars)");
  if (!Number.isInteger(env.issuedAtSec) || env.issuedAtSec <= 0) errs.push("issuedAtSec must be positive integer unix seconds");
  if (!Number.isInteger(env.expiresAtSec) || env.expiresAtSec <= env.issuedAtSec) errs.push("expiresAtSec must be > issuedAtSec");
  if (Number.isInteger(env.issuedAtSec) && Number.isInteger(env.expiresAtSec) && (env.expiresAtSec - env.issuedAtSec) > MAX_TTL_SECS) {
    errs.push("TTL exceeds 30-day safety cap");
  }
  if (env.payload === undefined) errs.push("missing payload");
  return errs;
}

export function signingBytes(env, pkSha256) {
  const payloadSha256 = sha256hex(Buffer.from(canonicalJson(env.payload), "utf8"));
  const body = {
    schema: SCHEMA,
    senderId: env.senderId,
    targetAgent: env.targetAgent,
    sessionId: env.sessionId,
    nonce: env.nonce.toLowerCase(),
    issuedAtSec: env.issuedAtSec,
    expiresAtSec: env.expiresAtSec,
    payloadSha256,
    publicKeySha256: pkSha256.toLowerCase(),
  };
  return { bytes: new TextEncoder().encode(DOMAIN + canonicalJson(body)), payloadSha256 };
}

export async function signAgentMessage(env, secretKeyHex, publicKeyHex) {
  const errs = validateEnvelope(env);
  if (errs.length) throw new Error("Invalid envelope: " + errs.join("; "));
  const falcon = await loadFalcon();
  const sk = hex2u8(secretKeyHex.trim());
  if (sk.length !== SK_LEN) throw new Error(`secretKey must be ${SK_LEN} bytes`);
  const pk = hex2u8(publicKeyHex.trim());
  if (pk.length !== PK_LEN) throw new Error(`publicKey must be ${PK_LEN} bytes`);
  const pkSha = sha256hex(pk);
  const { bytes, payloadSha256 } = signingBytes(env, pkSha);
  const sig = falcon.sign(bytes, sk);
  sk.fill(0);
  return {
    ...env,
    nonce: env.nonce.toLowerCase(),
    payloadSha256,
    signature: {
      algorithm: "Falcon-512",
      domain: SCHEMA,
      publicKeyHex: u82hex(pk),
      publicKeySha256: pkSha,
      signatureHex: u82hex(sig),
    },
  };
}

export async function verifyAgentMessage(signed, opts = {}) {
  const errs = validateEnvelope(signed);
  if (errs.length) return { ok: false, error: errs.join("; ") };
  const s = signed.signature;
  if (!s || s.algorithm !== "Falcon-512" || s.domain !== SCHEMA) return { ok: false, error: "invalid signature metadata" };
  if (typeof opts.pin !== "string" || !/^[0-9a-f]{64}$/i.test(opts.pin.trim())) {
    return { ok: false, error: "strict 64-hex --pin (publicKeySha256) is required" };
  }
  const nowSec = Number.isInteger(opts.nowSec) ? opts.nowSec : Math.floor(Date.now() / 1000);
  if (nowSec > signed.expiresAtSec) return { ok: false, error: `message expired (${nowSec} > ${signed.expiresAtSec})` };
  if (signed.issuedAtSec > nowSec + MAX_CLOCK_SKEW_SECS) return { ok: false, error: "issuedAtSec exceeds clock skew allowance" };
  if (opts.expectTarget && signed.targetAgent !== opts.expectTarget) {
    return { ok: false, error: `targetAgent mismatch (${signed.targetAgent} !== ${opts.expectTarget})` };
  }
  if (opts.expectSession && signed.sessionId !== opts.expectSession) {
    return { ok: false, error: `sessionId mismatch (${signed.sessionId} !== ${opts.expectSession})` };
  }


  let pk, sig;
  try {
    pk = hex2u8(s.publicKeyHex);
    sig = hex2u8(s.signatureHex);
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (pk.length !== PK_LEN) return { ok: false, error: `publicKey length must be ${PK_LEN}` };
  const pkSha = sha256hex(pk);
  if (s.publicKeySha256?.toLowerCase() !== pkSha) return { ok: false, error: "declared publicKeySha256 does not match publicKeyHex" };
  if (pkSha !== opts.pin.trim().toLowerCase()) return { ok: false, error: `pubkey pin mismatch (${pkSha} !== ${opts.pin})` };
  const replayKey = `${pkSha}:${signed.nonce.toLowerCase()}`;
  if (opts.seenNonces instanceof Set && opts.seenNonces.has(replayKey)) {
    return { ok: false, error: "replay detected: (sender_pk_hash, nonce) already seen" };
  }

  const { bytes, payloadSha256 } = signingBytes(signed, pkSha);
  if (signed.payloadSha256 && signed.payloadSha256 !== payloadSha256) return { ok: false, error: "payloadSha256 mismatch" };

  const falcon = await loadFalcon();
  const valid = falcon.verify(sig, bytes, pk);
  if (!valid) return { ok: false, error: "Falcon-512 signature verification FAILED" };
  if (opts.seenNonces instanceof Set) opts.seenNonces.add(replayKey);
  return { ok: true, senderId: signed.senderId, targetAgent: signed.targetAgent, sessionId: signed.sessionId, publicKeySha256: pkSha, payloadSha256 };
}

async function selfTest() {
  const falcon = await loadFalcon();
  const kp = falcon.keygen(crypto.randomBytes(48));
  const pkHex = u82hex(kp.publicKey);
  const skHex = u82hex(kp.secretKey);
  const pin = sha256hex(kp.publicKey);
  const now = 1_766_700_000;
  const env = {
    schema: SCHEMA,
    senderId: "agent:master-coder",
    targetAgent: "agent:ceo-overseer",
    sessionId: "ubl-session-01",
    nonce: crypto.randomBytes(16).toString("hex"),
    issuedAtSec: now - 5,
    expiresAtSec: now + 300,
    payload: { action: "deploy-devnet", artifactSha256: "0081b25b50c388aff3f3888a99cee16e9fdcfa7ba3e7a2588bf863ccc5b739dd" },
  };
  const signed = await signAgentMessage(env, skHex, pkHex);
  const seen = new Set();

  const r1 = await verifyAgentMessage(signed, { pin, expectTarget: "agent:ceo-overseer", expectSession: "ubl-session-01", nowSec: now, seenNonces: seen });
  if (!r1.ok) throw new Error("valid msg rejected: " + r1.error);
  const rReplay = await verifyAgentMessage(signed, { pin, nowSec: now, seenNonces: seen });
  if (rReplay.ok) throw new Error("replay accepted");
  const rTamper = await verifyAgentMessage({ ...signed, payload: { ...signed.payload, action: "drain" } }, { pin, nowSec: now });
  if (rTamper.ok) throw new Error("tampered payload accepted");
  const rExpired = await verifyAgentMessage(signed, { pin, nowSec: now + 301 });
  if (rExpired.ok) throw new Error("expired msg accepted");
  const rWrongTarget = await verifyAgentMessage(signed, { pin, expectTarget: "agent:other", nowSec: now });
  if (rWrongTarget.ok) throw new Error("wrong target accepted");
  const rWrongSession = await verifyAgentMessage(signed, { pin, expectSession: "other-sess", nowSec: now });
  if (rWrongSession.ok) throw new Error("wrong session accepted");
  const rWrongPin = await verifyAgentMessage(signed, { pin: "0".repeat(64), nowSec: now });
  if (rWrongPin.ok) throw new Error("wrong pin accepted");

  console.log(JSON.stringify({ ok: true, feature: "#4 Signed AI-Agent Messages", tests: "7/7 PASS", publicKeySha256: pin }));
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const argv = process.argv.slice(2);
  const get = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
  if (argv.includes("--self-test")) {
    await selfTest();
  } else if (argv.includes("--keygen")) {
    const falcon = await loadFalcon();
    const kp = falcon.keygen(crypto.randomBytes(48));
    const out = { algorithm: "Falcon-512", publicKeyHex: u82hex(kp.publicKey), publicKeySha256: sha256hex(kp.publicKey), secretKeyHex: u82hex(kp.secretKey) };
    kp.secretKey.fill(0);
    if (get("--out")) fs.writeFileSync(get("--out"), JSON.stringify(out, null, 2), { mode: 0o600, flag: "wx" });
    else console.log(JSON.stringify(out, null, 2));
  } else if (get("--sign")) {
    const env = JSON.parse(fs.readFileSync(get("--sign"), "utf8"));
    const skHex = fs.readFileSync(get("--secret-key"), "utf8").trim();
    const pkHex = fs.readFileSync(get("--public-key"), "utf8").trim();
    const signed = await signAgentMessage(env, skHex, pkHex);
    const json = JSON.stringify(signed, null, 2);
    if (get("--out")) fs.writeFileSync(get("--out"), json, { flag: "wx" });
    else console.log(json);
  } else if (get("--verify")) {
    const signed = JSON.parse(fs.readFileSync(get("--verify"), "utf8"));
    const res = await verifyAgentMessage(signed, {
      pin: get("--pin"),
      expectTarget: get("--expect-target"),
      expectSession: get("--expect-session"),
      nowSec: get("--now") !== undefined ? (() => { const n = Number(get("--now")); if (!Number.isInteger(n) || n <= 0) { console.error("invalid --now"); process.exit(2); } return n; })() : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  } else {
    console.error("Usage: agent-msg-falcon.mjs --self-test | --keygen | --sign <in.json> --secret-key <sk> --public-key <pk> | --verify <signed.json> --pin <sha256>");
    process.exit(2);
  }
}
