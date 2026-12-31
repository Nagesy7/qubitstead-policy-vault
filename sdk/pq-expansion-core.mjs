/* QubitStead PQ Expansion Core (v2, crypto-agile) — zero-dependency Node + Browser.
   Covers #4 Agent Messages, #5 Sealed-Bid Auctions, #6 Timelock Capsules, #7 PQ Deploy Gate.
   Dispatches signing & verification through pq-verifier-registry.mjs (r3) with QS-AGILE:v1 preimages
   across Falcon-512, ML-DSA-44, and ML-DSA-65, while remaining 100% backward-compatible with v1 bundles.
   Developer-reviewed, not independently audited. No network calls. */

import { MAINNET_V3_PROGRAM_ID } from "./constants.mjs";
import { transactionWireVersion, wireSizeLimit } from "./solana-v2-decoder.mjs";
import { PQ_SCHEMES, getScheme, buildAgilePreimage, createVerifierRegistry } from "./pq-verifier-registry.mjs";

export { PQ_SCHEMES, getScheme, buildAgilePreimage, createVerifierRegistry, MAINNET_V3_PROGRAM_ID };

export const DEVNET_V3_PROGRAM_ID = "HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP";
export const KNOWN_V3_PROGRAM_IDS = Object.freeze([MAINNET_V3_PROGRAM_ID, DEVNET_V3_PROGRAM_ID]);

export const AGENT_DOMAIN = "QBTSTD:AGENT-MSG:v1\n";
export const AGENT_SCHEMA = "QBTSTD:AGENT-MSG:v1";
export const AGENT_SCHEMA_V2 = "QBTSTD:AGENT-MSG:v2";

export const ELF_DOMAIN = "QBTSTD:ELF-MANIFEST:v1\n";
export const ELF_SCHEMA = "QBTSTD:ELF-MANIFEST:v1";
export const ELF_SCHEMA_V2 = "QBTSTD:ELF-MANIFEST:v2";

export const CAPSULE_DOMAIN = "QBTSTD:QSCAPSULE:v1\n";
export const CAPSULE_SCHEMA = "QBTSTD:QSCAPSULE:v1";
export const CAPSULE_SCHEMA_V2 = "QBTSTD:QSCAPSULE:v2";
export const CAPSULE_AAD_DOMAIN_V2 = "QBTSTD:QSCAPSULE:AAD:v2\n";
export const CAPSULE_HASHLOCK_INFO_V2 = "QBTSTD:QSCAPSULE:HASHLOCK:v2";

export const BID_DOMAIN = "QBTSTD:BIDCOMMIT:v1\n";
export const BID_SCHEMA = "QBTSTD:BIDCOMMIT:v1";
export const BID_SCHEMA_V2 = "QBTSTD:BIDCOMMIT:v2";
export const BID_REVEAL_SCHEMA = "QBTSTD:BIDREVEAL:v1";
export const AUCTION_PROOF_SCHEMA = "qs-proof-bundle-v2";
export const AUCTION_PROOF_DOMAIN = "QSPROOF:AUCTION:v2";

export const AGILE_SIGN_ALG_IDS = Object.freeze(["falcon-512", "ml-dsa-44", "ml-dsa-65"]);
const DEFAULT_FALCON_SCHEME = getScheme("falcon-512");
export const PK_LEN = DEFAULT_FALCON_SCHEME.pkBytes;
export const SK_LEN = DEFAULT_FALCON_SCHEME.skBytes;
export const MAX_JSON_BYTES = 256 * 1024;
export const MAX_BATCH_ENTRIES = 128;

const MAX_CLOCK_SKEW_SECS = 300;
const MAX_TTL_SECS = 86400 * 30;
export const VALID_CLUSTERS = Object.freeze(new Set(["mainnet-beta", "devnet", "testnet", "localnet", "edgenet"]));
const LAMPORTS_PER_BYTE = 2575n;
export const SOLANA_TX_MTU = 1232;
// SIMD-0742 raises the v1/v2 transaction limit to 8,192 B on Edgenet.
export const SOLANA_V2_TX_MTU = 8192;
// SIMD-0791 proposes a 12 KiB target, modelled as 12,288 B. It is not an Edgenet limit.
export const SOLANA_V2_TX_TARGET_MTU = 12288;

export const COND = Object.freeze({
  time: 0,
  hashlock: 1,
  accountLamports: 2,
  splBalance: 3,
  slot: 4,
});

export const EDGENET_MLDSA44_UPGRADE_GUIDE = Object.freeze({
  cluster: "edgenet",
  rpcUrl: "https://edgenet.solana.com",
  simd: "SIMD-0759",
  algorithm: "ml-dsa-44",
  txVersion: "TransactionV2 (8,192 B max)",
  writeChunkBytes: 1200,
  mldsa44OverheadBytes: 3734,
  handoverCommand:
    "solana -u https://edgenet.solana.com program set-upgrade-authority <PROGRAM_ID> --new-upgrade-authority <ML_DSA_ADDRESS> --skip-new-upgrade-authority-signer-check",
  referenceRepo: "https://github.com/ASCorreia/edgenet-program-upgrade",
  notes: [
    "Edgenet validators verify ML-DSA-44 signatures natively in TransactionV2 and set the signer flag on the authority account; the Upgradeable BPF Loader works unchanged.",
    "Standard `solana program deploy` only signs with Ed25519 keypairs; buffer/program accounts are derived via createAccountWithSeed from the ML-DSA-44 authority.",
    "Upload the ELF in 1,200-byte Write chunks (~4,900 B per v2 tx including 3,734 B ML-DSA-44 pk+sig).",
    "Keep authority seed encrypted offline (e.g. inside a QubitSafe .qbs vault) — never commit raw authority-seed.json.",
  ],
});

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });

export function canonicalJson(v, depth = 0) {
  if (depth > 32) throw new Error("JSON nesting exceeds max depth 32");
  if (Array.isArray(v)) return "[" + v.map((x) => canonicalJson(x, depth + 1)).join(",") + "]";
  if (v && typeof v === "object") {
    return (
      "{" +
      Object.keys(v)
        .filter((k) => v[k] !== undefined)
        .sort()
        .map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k], depth + 1))
        .join(",") +
      "}"
    );
  }
  return JSON.stringify(v);
}

export function hex2u8(h) {
  if (typeof h !== "string" || h.length === 0 || h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error("invalid hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function u82hex(u) {
  let s = "";
  for (const b of u) s += b.toString(16).padStart(2, "0");
  return s;
}

export async function sha256Bytes(u) {
  const buf = await globalThis.crypto.subtle.digest("SHA-256", u);
  return new Uint8Array(buf);
}

export async function sha256hex(u) {
  return u82hex(await sha256Bytes(u));
}

export async function hkdfSha256(ikm, salt, info, len = 32) {
  const key = await globalThis.crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: typeof info === "string" ? te.encode(info) : info },
    key,
    len * 8,
  );
  return new Uint8Array(bits);
}

export function concatBytes(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function u64le(n) {
  let v = BigInt(n);
  if (v < 0n || v > 0xffffffffffffffffn) throw new Error("u64 out of range");
  const b = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    b[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return b;
}

export function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

export function wipeBytes(...arrs) {
  for (const a of arrs) if (a && ArrayBuffer.isView(a) && typeof a.fill === "function") a.fill(0);
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const P = (1n << 255n) - 19n;
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const mod = (a) => ((a % P) + P) % P;
const pow = (b, e) => {
  let r = 1n;
  b = mod(b);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return r;
};

export function encodeBase58(bytes) {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let n = 0n;
  for (const b of bytes) n = (n << 8n) + BigInt(b);
  let out = "";
  while (n > 0n) {
    out = B58[Number(n % 58n)] + out;
    n /= 58n;
  }
  return "1".repeat(zeros) + out;
}

export function decodeBase58_32(addr) {
  if (typeof addr !== "string" || addr.length < 32 || addr.length > 44) return null;
  let n = 0n;
  for (const ch of addr) {
    const idx = B58.indexOf(ch);
    if (idx < 0) return null;
    n = n * 58n + BigInt(idx);
  }
  const bytes = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    bytes[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  if (n !== 0n) return null;
  let lz = 0;
  while (lz < addr.length && addr[lz] === "1") lz++;
  for (let i = 0; i < lz; i++) if (bytes[i] !== 0) return null;
  if (encodeBase58(bytes) !== addr) return null;
  return bytes;
}

function isOnCurve(b) {
  const sign = (b[31] >> 7) & 1;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? b[i] & 0x7f : b[i]);
  if (y >= P) return false;
  const y2 = (y * y) % P;
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  if (v === 0n) return false;
  const x2 = (u * pow(v, P - 2n)) % P;
  if (x2 === 0n) return sign === 0;
  return pow(x2, (P - 1n) >> 1n) === 1n;
}

export async function findProgramAddress(seeds, programIdB58) {
  const pid = decodeBase58_32(programIdB58);
  if (!pid) throw new Error("invalid program id");
  const marker = te.encode("ProgramDerivedAddress");
  for (let bump = 255; bump >= 0; bump--) {
    const h = await sha256Bytes(concatBytes([...seeds, new Uint8Array([bump]), pid, marker]));
    if (!isOnCurve(h)) return { address: h, bump, base58: encodeBase58(h) };
  }
  throw new Error("unable to find program address");
}

// ---------- Agile Scheme Resolution & Dispatch ----------

export function resolveAgileSignScheme(algIdOrLabel = "falcon-512") {
  const s = getScheme(algIdOrLabel);
  if (!s || !s.pqSafe || s.deprecated || !AGILE_SIGN_ALG_IDS.includes(s.algId)) {
    throw new Error("unsupported PQ signing algorithm (allowed: falcon-512, ml-dsa-44, ml-dsa-65)");
  }
  return s;
}

function resolveSignatureBlockScheme(sigBlock, expectedDomain, allowV1) {
  if (!sigBlock || typeof sigBlock !== "object") return null;
  if (sigBlock.domain !== expectedDomain) return null;
  const label = sigBlock.algId || sigBlock.algorithm;
  let scheme = null;
  try {
    scheme = resolveAgileSignScheme(label);
  } catch {
    return null;
  }
  if (allowV1 && !sigBlock.algId) {
    // Legacy v1 strictly binds Falcon-512 only
    if (scheme.algId !== "falcon-512") return null;
    return scheme;
  }
  if (sigBlock.verifierId !== undefined && Number(sigBlock.verifierId) !== scheme.verifierId) return null;
  if (sigBlock.algorithm && sigBlock.algorithm !== (scheme.label || scheme.algId) && sigBlock.algorithm.toLowerCase() !== scheme.algId) {
    return null;
  }
  return scheme;
}

async function signBytesWithAdapter({ algId, message, secretKeyBytes, publicKeyBytes, signer, registry }) {
  const scheme = resolveAgileSignScheme(algId);
  if (publicKeyBytes.length !== scheme.pkBytes) {
    throw new Error(`publicKey length must be ${scheme.pkBytes} bytes for ${(scheme.label || scheme.algId)}`);
  }
  if (typeof signer === "function") {
    return await signer(message, secretKeyBytes, scheme);
  }
  if (registry && typeof registry.sign === "function") {
    return await registry.sign(scheme.algId, message, secretKeyBytes);
  }
  throw new Error(`no signer registered for ${scheme.algId}; pass signer or registry`);
}

async function verifyBytesWithAdapter({ algId, signature, message, publicKey, verifier, registry }) {
  const scheme = resolveAgileSignScheme(algId);
  if (publicKey.length !== scheme.pkBytes) return false;
  if (typeof verifier === "function") {
    return (await verifier(signature, message, publicKey, scheme)) === true;
  }
  if (registry && typeof registry.verify === "function") {
    const res = await registry.verify(scheme.algId, signature, message, publicKey);
    return res === true || (res && res.ok === true);
  }
  throw new Error(`no verifier registered for ${scheme.algId}; pass verifier or registry`);
}

function buildPreimageForVersion(isV2, scheme, domainV1, domainV2, body) {
  const canonical = te.encode(canonicalJson(body));
  if (!isV2) return concatBytes([te.encode(domainV1), canonical]);
  return buildAgilePreimage(domainV2, scheme, canonical);
}

// ---------- #4 Agent Messages (v1 + agile v2 + 1-click Tamper Suite) ----------

function validateAgent(env) {
  const errs = [];
  if (!env || typeof env !== "object" || Array.isArray(env)) return ["envelope must be a JSON object"];
  if (env.schema !== AGENT_SCHEMA && env.schema !== AGENT_SCHEMA_V2) {
    errs.push("schema must be " + AGENT_SCHEMA + " or " + AGENT_SCHEMA_V2);
  }
  if (typeof env.senderId !== "string" || !env.senderId.trim()) errs.push("missing senderId");
  if (typeof env.targetAgent !== "string" || !env.targetAgent.trim()) errs.push("missing targetAgent");
  if (typeof env.sessionId !== "string" || !env.sessionId.trim()) errs.push("missing sessionId");
  if (typeof env.nonce !== "string" || !/^[0-9a-f]{32,64}$/i.test(env.nonce)) {
    errs.push("nonce must be 16-32 bytes hex (32-64 hex chars)");
  }
  if (!Number.isInteger(env.issuedAtSec) || env.issuedAtSec <= 0) {
    errs.push("issuedAtSec must be positive integer unix seconds");
  }
  if (!Number.isInteger(env.expiresAtSec) || env.expiresAtSec <= env.issuedAtSec) {
    errs.push("expiresAtSec must be > issuedAtSec");
  }
  if (
    Number.isInteger(env.issuedAtSec) &&
    Number.isInteger(env.expiresAtSec) &&
    env.expiresAtSec - env.issuedAtSec > MAX_TTL_SECS
  ) {
    errs.push("TTL exceeds 30-day safety cap");
  }
  if (env.payload === undefined) errs.push("missing payload");
  return errs;
}

export async function agentSigningBytes(env, pkSha256, algId = "falcon-512") {
  const isV2 = env.schema === AGENT_SCHEMA_V2;
  const scheme = resolveAgileSignScheme(algId);
  const payloadSha256 = await sha256hex(te.encode(canonicalJson(env.payload)));
  const body = {
    schema: env.schema,
    senderId: env.senderId,
    targetAgent: env.targetAgent,
    sessionId: env.sessionId,
    nonce: env.nonce.toLowerCase(),
    issuedAtSec: env.issuedAtSec,
    expiresAtSec: env.expiresAtSec,
    payloadSha256,
    publicKeySha256: pkSha256.toLowerCase(),
  };
  if (isV2) {
    body.algId = scheme.algId;
    body.verifierId = scheme.verifierId;
  }
  const bytes = buildPreimageForVersion(isV2, scheme, AGENT_DOMAIN, AGENT_SCHEMA_V2, body);
  return { bytes, payloadSha256 };
}

export async function signAgentMessage(env, secretKeyHex, publicKeyHex, opts = {}) {
  const algId = opts.algId || (env.schema === AGENT_SCHEMA_V2 ? "falcon-512" : "falcon-512");
  const scheme = resolveAgileSignScheme(algId);
  const schema = env.schema || (opts.legacyV1 ? AGENT_SCHEMA : AGENT_SCHEMA_V2);
  const normalizedEnv = { ...env, schema };
  const errs = validateAgent(normalizedEnv);
  if (errs.length) throw new Error("Invalid envelope: " + errs.join("; "));
  const sk = hex2u8(secretKeyHex.trim());
  const pk = hex2u8(publicKeyHex.trim());
  if (pk.length !== scheme.pkBytes) {
    wipeBytes(sk);
    throw new Error(`publicKey must be ${scheme.pkBytes} bytes for ${(scheme.label || scheme.algId)}`);
  }
  const pkSha = await sha256hex(pk);
  const { bytes, payloadSha256 } = await agentSigningBytes(normalizedEnv, pkSha, scheme.algId);
  let sig;
  try {
    sig = await signBytesWithAdapter({
      algId: scheme.algId,
      message: bytes,
      secretKeyBytes: sk,
      publicKeyBytes: pk,
      signer: opts.signer,
      registry: opts.registry,
    });
  } finally {
    wipeBytes(sk);
  }
  const isV2 = schema === AGENT_SCHEMA_V2;
  return {
    ...normalizedEnv,
    nonce: normalizedEnv.nonce.toLowerCase(),
    payloadSha256,
    signature: isV2
      ? {
          algId: scheme.algId,
          verifierId: scheme.verifierId,
          algorithm: (scheme.label || scheme.algId),
          domain: AGENT_SCHEMA_V2,
          preimage: "QS-AGILE:v1",
          publicKeyHex: u82hex(pk),
          publicKeySha256: pkSha,
          signatureHex: u82hex(sig),
        }
      : {
          algorithm: "Falcon-512",
          domain: AGENT_SCHEMA,
          publicKeyHex: u82hex(pk),
          publicKeySha256: pkSha,
          signatureHex: u82hex(sig),
        },
  };
}

export async function verifyAgentMessage(signed, opts = {}) {
  const errs = validateAgent(signed);
  if (errs.length) return { ok: false, error: errs.join("; ") };
  const isV2 = signed.schema === AGENT_SCHEMA_V2;
  const scheme = resolveSignatureBlockScheme(signed.signature, signed.schema, !isV2);
  if (!scheme) return { ok: false, error: "invalid signature metadata or unsupported algorithm" };
  if (typeof opts.pin !== "string" || !/^[0-9a-f]{64}$/i.test(opts.pin.trim())) {
    return { ok: false, error: "strict 64-hex pin (publicKeySha256) is required" };
  }
  const nowSec = Number.isInteger(opts.nowSec) ? opts.nowSec : Math.floor(Date.now() / 1000);
  if (nowSec > signed.expiresAtSec) {
    return { ok: false, error: "message expired (" + nowSec + " > " + signed.expiresAtSec + ")" };
  }
  if (signed.issuedAtSec > nowSec + MAX_CLOCK_SKEW_SECS) {
    return { ok: false, error: "issuedAtSec exceeds clock skew allowance" };
  }
  if (opts.expectTarget && signed.targetAgent !== opts.expectTarget) {
    return { ok: false, error: "targetAgent mismatch (" + signed.targetAgent + " !== " + opts.expectTarget + ")" };
  }
  if (opts.expectSession && signed.sessionId !== opts.expectSession) {
    return { ok: false, error: "sessionId mismatch (" + signed.sessionId + " !== " + opts.expectSession + ")" };
  }
  let pk, sig;
  try {
    pk = hex2u8(signed.signature.publicKeyHex);
    sig = hex2u8(signed.signature.signatureHex);
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (pk.length !== scheme.pkBytes) {
    return { ok: false, error: `publicKey length must be ${scheme.pkBytes} for ${(scheme.label || scheme.algId)}` };
  }
  const pkSha = await sha256hex(pk);
  if (signed.signature.publicKeySha256?.toLowerCase() !== pkSha) {
    return { ok: false, error: "declared publicKeySha256 does not match publicKeyHex" };
  }
  if (pkSha !== opts.pin.trim().toLowerCase()) {
    return { ok: false, error: "pubkey pin mismatch (" + pkSha + " !== " + opts.pin + ")" };
  }
  const replayKey = pkSha + ":" + signed.nonce.toLowerCase();
  if (opts.seenNonces instanceof Set && opts.seenNonces.has(replayKey)) {
    return { ok: false, error: "replay detected: (sender_pk_hash, nonce) already seen" };
  }
  const { bytes, payloadSha256 } = await agentSigningBytes(signed, pkSha, scheme.algId);
  if (signed.payloadSha256 && signed.payloadSha256 !== payloadSha256) {
    return { ok: false, error: "payloadSha256 mismatch" };
  }
  let ok = false;
  try {
    ok = await verifyBytesWithAdapter({
      algId: scheme.algId,
      signature: sig,
      message: bytes,
      publicKey: pk,
      verifier: opts.verifier,
      registry: opts.registry,
    });
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (!ok) return { ok: false, error: `${(scheme.label || scheme.algId)} signature verification FAILED` };
  if (opts.seenNonces instanceof Set) opts.seenNonces.add(replayKey);
  return {
    ok: true,
    schema: signed.schema,
    algId: scheme.algId,
    algorithm: (scheme.label || scheme.algId),
    senderId: signed.senderId,
    targetAgent: signed.targetAgent,
    sessionId: signed.sessionId,
    publicKeySha256: pkSha,
    payloadSha256,
  };
}

/** 1-click Tamper / Attack Test suite for #4 Agent Messages (PQ Proof Passport). */
export async function runAgentTamperSuite(signed, opts = {}) {
  const pin = opts.pin || signed?.signature?.publicKeySha256 || "";
  const seen = new Set();
  const baseOpts = { pin, registry: opts.registry, verifier: opts.verifier, nowSec: opts.nowSec };

  const baseline = await verifyAgentMessage(signed, { ...baseOpts, seenNonces: seen });

  // Attack 1: Payload tamper
  const tamperedPayload = JSON.parse(JSON.stringify(signed));
  tamperedPayload.payload = { __tampered: true, note: "MITM modified payload" };
  const attack1 = await verifyAgentMessage(tamperedPayload, baseOpts);

  // Attack 2: Wrong signer fingerprint pin (spoofed identity)
  const wrongPin = (pin.startsWith("0") ? "f" : "0") + pin.slice(1);
  const attack2 = await verifyAgentMessage(signed, { ...baseOpts, pin: wrongPin });

  // Attack 3: Replay attack (same envelope submitted twice to same receiver)
  const attack3 = await verifyAgentMessage(signed, { ...baseOpts, seenNonces: seen });

  // Attack 4: Expired TTL / wrong targetAgent
  const attack4 = await verifyAgentMessage(signed, {
    ...baseOpts,
    nowSec: (signed.expiresAtSec || Math.floor(Date.now() / 1000)) + 10,
  });

  const checks = [
    { id: "baseline", label: "Original signed passport", expected: "ACCEPT", passed: baseline.ok === true, detail: baseline.ok ? `${baseline.algorithm} verified` : baseline.error },
    { id: "payload-tamper", label: "Attack 1: Payload modified in transit", expected: "REJECT", passed: attack1.ok === false, detail: attack1.error || "UNEXPECTED ACCEPT" },
    { id: "pin-spoof", label: "Attack 2: Wrong signer fingerprint pin", expected: "REJECT", passed: attack2.ok === false, detail: attack2.error || "UNEXPECTED ACCEPT" },
    { id: "nonce-replay", label: "Attack 3: Nonce replay attack", expected: "REJECT", passed: attack3.ok === false, detail: attack3.error || "UNEXPECTED ACCEPT" },
    { id: "expired-ttl", label: "Attack 4: Expired TTL window", expected: "REJECT", passed: attack4.ok === false, detail: attack4.error || "UNEXPECTED ACCEPT" },
  ];
  return { ok: checks.every((c) => c.passed), checks };
}

// ---------- #7 PQ Deploy Gate (v1 + agile v2 + Edgenet + GitHub Action) ----------

export async function checkElfBytes(buf, maxElf = 0) {
  const bytes = buf.length;
  const sha256 = await sha256hex(buf);
  const rentLamports = Number((BigInt(bytes + 45) + 128n) * LAMPORTS_PER_BYTE);
  const rentSol = +(rentLamports / 1e9).toFixed(9);
  const delta = maxElf > 0 ? bytes - maxElf : 0;
  const pass = maxElf > 0 ? bytes <= maxElf : true;
  const elfMagic = bytes >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;
  return { kind: "elf", bytes, maxElf: maxElf || null, delta, sha256, rentLamports, rentSol, pass, elfMagic };
}

/**
 * Wire version of a serialized transaction.
 * Returns 1 or 2 only for a 0x81/0x82 prefix followed by a valid v1/v2 header.
 * Everything else returns "legacy" and uses the 1,232 B limit.
 */
export { transactionWireVersion } from "./solana-v2-decoder.mjs";

/**
 * Version-aware transaction size limit.
 * legacy/v0: 1,232 B. v1/v2: 8,192 B (Edgenet, SIMD-0742), or 12,288 B with
 * { profile: "simd-0791" } for the proposed 12 KiB target.
 * An explicit opts.maxBytes can only lower the limit.
 */
export function transactionSizeLimit(wireVersion, opts = {}) {
  return wireSizeLimit(wireVersion, opts);
}

/**
 * Check a serialized transaction against the size limit for its wire version.
 * An explicit maxTx can only tighten the version limit, never raise it.
 */
export function checkTxBytes(rawBytes, maxTx, opts = {}) {
  const version = transactionWireVersion(rawBytes);
  let limit = transactionSizeLimit(version, opts);
  if (maxTx !== undefined && maxTx !== null) {
    if (!Number.isInteger(maxTx) || maxTx <= 0) throw new Error("maxTx must be a positive integer");
    limit = Math.min(limit, maxTx);
  }
  const bytes = rawBytes.length;
  return {
    kind: "tx",
    version,
    profile: opts.profile === "simd-0791" ? "simd-0791" : "edgenet",
    bytes,
    limit,
    mtu: limit,
    delta: bytes - limit,
    headroom: limit - bytes,
    pass: bytes <= limit,
  };
}

async function manifestSigningBytes(m, pkSha256, algId = "falcon-512") {
  const isV2 = m.schema === ELF_SCHEMA_V2;
  const scheme = resolveAgileSignScheme(algId);
  const body = {
    schema: m.schema,
    programId: m.programId,
    cluster: m.cluster,
    elfSha256: m.elfSha256.toLowerCase(),
    elfBytes: m.elfBytes,
    rentLamports: m.rentLamports,
    maxElfBytes: m.maxElfBytes || null,
    gitCommit: m.gitCommit || "",
    issuedAtSec: m.issuedAtSec,
    publicKeySha256: pkSha256.toLowerCase(),
  };
  if (isV2) {
    body.algId = scheme.algId;
    body.verifierId = scheme.verifierId;
  }
  return buildPreimageForVersion(isV2, scheme, ELF_DOMAIN, ELF_SCHEMA_V2, body);
}

export async function signDeployManifest({
  elfBytes,
  programId,
  cluster,
  maxElfBytes = 0,
  gitCommit = "",
  issuedAtSec,
  secretKeyHex,
  publicKeyHex,
  algId = "falcon-512",
  legacyV1 = false,
  signer,
  registry,
}) {
  if (!VALID_CLUSTERS.has(cluster)) throw new Error("invalid cluster");
  if (typeof programId !== "string" || programId.length < 32 || programId.length > 44 || !decodeBase58_32(programId)) {
    throw new Error("invalid programId");
  }
  const elf = await checkElfBytes(elfBytes, maxElfBytes);
  if (!elf.pass) throw new Error("ELF size gate failed: " + elf.bytes + " > " + maxElfBytes);
  if (elf.bytes <= 0) throw new Error("ELF is empty");
  const scheme = resolveAgileSignScheme(algId);
  const sk = hex2u8(secretKeyHex.trim());
  const pk = hex2u8(publicKeyHex.trim());
  if (pk.length !== scheme.pkBytes) {
    wipeBytes(sk);
    throw new Error(`invalid ${(scheme.label || scheme.algId)} public key length`);
  }
  const pkSha = await sha256hex(pk);
  const schema = legacyV1 ? ELF_SCHEMA : ELF_SCHEMA_V2;
  const manifest = {
    schema,
    programId,
    cluster,
    elfSha256: elf.sha256,
    elfBytes: elf.bytes,
    rentLamports: elf.rentLamports,
    maxElfBytes: maxElfBytes || null,
    gitCommit,
    issuedAtSec: Number.isInteger(issuedAtSec) ? issuedAtSec : Math.floor(Date.now() / 1000),
  };
  let sig;
  try {
    sig = await signBytesWithAdapter({
      algId: scheme.algId,
      message: await manifestSigningBytes(manifest, pkSha, scheme.algId),
      secretKeyBytes: sk,
      publicKeyBytes: pk,
      signer,
      registry,
    });
  } finally {
    wipeBytes(sk);
  }
  return {
    ...manifest,
    signature:
      schema === ELF_SCHEMA_V2
        ? {
            algId: scheme.algId,
            verifierId: scheme.verifierId,
            algorithm: (scheme.label || scheme.algId),
            domain: ELF_SCHEMA_V2,
            preimage: "QS-AGILE:v1",
            publicKeyHex: u82hex(pk),
            publicKeySha256: pkSha,
            signatureHex: u82hex(sig),
          }
        : {
            algorithm: "Falcon-512",
            domain: ELF_SCHEMA,
            publicKeyHex: u82hex(pk),
            publicKeySha256: pkSha,
            signatureHex: u82hex(sig),
          },
  };
}

export async function verifyDeployManifest(manifest, opts = {}) {
  if (
    !manifest ||
    typeof manifest !== "object" ||
    Array.isArray(manifest) ||
    (manifest.schema !== ELF_SCHEMA && manifest.schema !== ELF_SCHEMA_V2)
  ) {
    return { ok: false, error: "schema must be " + ELF_SCHEMA + " or " + ELF_SCHEMA_V2 };
  }
  if (!VALID_CLUSTERS.has(manifest.cluster)) return { ok: false, error: "invalid cluster" };
  if (typeof manifest.programId !== "string" || !decodeBase58_32(manifest.programId)) {
    return { ok: false, error: "invalid programId" };
  }
  if (typeof manifest.elfSha256 !== "string" || !/^[0-9a-f]{64}$/i.test(manifest.elfSha256)) {
    return { ok: false, error: "invalid elfSha256" };
  }
  if (!Number.isInteger(manifest.elfBytes) || manifest.elfBytes <= 0) return { ok: false, error: "invalid elfBytes" };
  if (!Number.isInteger(manifest.rentLamports) || manifest.rentLamports < 0) return { ok: false, error: "invalid rentLamports" };
  if (!Number.isInteger(manifest.issuedAtSec) || manifest.issuedAtSec <= 0) return { ok: false, error: "invalid issuedAtSec" };
  if (typeof opts.pin !== "string" || !/^[0-9a-f]{64}$/i.test(opts.pin.trim())) {
    return { ok: false, error: "strict 64-hex pin (publicKeySha256) is required" };
  }
  if (opts.expectProgram && manifest.programId !== opts.expectProgram) {
    return { ok: false, error: "programId mismatch (" + manifest.programId + " !== " + opts.expectProgram + ")" };
  }
  if (opts.expectCluster && manifest.cluster !== opts.expectCluster) {
    return { ok: false, error: "cluster mismatch (" + manifest.cluster + " !== " + opts.expectCluster + ")" };
  }
  if (opts.maxElfBytes && manifest.elfBytes > opts.maxElfBytes) {
    return { ok: false, error: "ELF exceeds CI budget (" + manifest.elfBytes + " > " + opts.maxElfBytes + ")" };
  }
  const isV2 = manifest.schema === ELF_SCHEMA_V2;
  const scheme = resolveSignatureBlockScheme(manifest.signature, manifest.schema, !isV2);
  if (!scheme) return { ok: false, error: "invalid signature metadata or unsupported algorithm" };
  let pk, sig;
  try {
    pk = hex2u8(manifest.signature.publicKeyHex);
    sig = hex2u8(manifest.signature.signatureHex);
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (pk.length !== scheme.pkBytes) return { ok: false, error: `publicKey length must be ${scheme.pkBytes}` };
  const pkSha = await sha256hex(pk);
  if (manifest.signature.publicKeySha256?.toLowerCase() !== pkSha) {
    return { ok: false, error: "declared publicKeySha256 does not match publicKeyHex" };
  }
  if (pkSha !== opts.pin.trim().toLowerCase()) return { ok: false, error: "pubkey pin mismatch" };
  if (opts.elfBytes) {
    const actual = await checkElfBytes(opts.elfBytes, opts.maxElfBytes || 0);
    if (actual.sha256 !== manifest.elfSha256.toLowerCase()) return { ok: false, error: "loaded ELF SHA-256 does not match manifest" };
    if (actual.bytes !== manifest.elfBytes) return { ok: false, error: "loaded ELF byte length does not match manifest" };
  }
  let ok = false;
  try {
    ok = await verifyBytesWithAdapter({
      algId: scheme.algId,
      signature: sig,
      message: await manifestSigningBytes(manifest, pkSha, scheme.algId),
      publicKey: pk,
      verifier: opts.verifier,
      registry: opts.registry,
    });
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (!ok) return { ok: false, error: `${(scheme.label || scheme.algId)} manifest signature FAILED` };
  return {
    ok: true,
    schema: manifest.schema,
    algId: scheme.algId,
    algorithm: (scheme.label || scheme.algId),
    programId: manifest.programId,
    cluster: manifest.cluster,
    elfSha256: manifest.elfSha256.toLowerCase(),
    elfBytes: manifest.elfBytes,
    publicKeySha256: pkSha,
  };
}

export function buildPqDeployGithubActionYaml({
  programId = MAINNET_V3_PROGRAM_ID,
  cluster = "mainnet-beta",
  pinHex = "<YOUR_64_HEX_SIGNER_PIN>",
  maxElfBytes = 100000,
  manifestPath = "pq-deploy-manifest.json",
  elfPath = "target/deploy/program.so",
} = {}) {
  return [
    "name: QubitStead PQ Deploy Gate",
    "on: [push, pull_request]",
    "jobs:",
    "  pq-deploy-gate:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      - uses: actions/setup-node@v4",
    "        with:",
    "          node-version: 22",
    "      - name: Verify PQ release manifest + ELF hash + size gate",
    "        run: |",
    `          npx --yes @qubitstead/policy-vault verify-deploy \\`,
    `            --manifest ${manifestPath} \\`,
    `            --elf ${elfPath} \\`,
    `            --program ${programId} \\`,
    `            --cluster ${cluster} \\`,
    `            --max-bytes ${maxElfBytes} \\`,
    `            --pin ${pinHex}`,
    "",
  ].join("\n");
}

// ---------- #6 Timelock Capsules (v1 + agile v2 with full Header AAD + HKDF Hashlock) ----------

export async function deriveCapsulePda(vaultB58, capsuleId, programId = MAINNET_V3_PROGRAM_ID) {
  const vault = decodeBase58_32(vaultB58);
  if (!vault) throw new Error("vault must be a base58 address");
  return findProgramAddress([te.encode("QSCAP3"), vault, u64le(capsuleId)], programId);
}

function capsuleHeaderAadBytes(c) {
  const body = {
    schema: c.schema,
    programId: c.programId,
    condKind: c.condKind,
    unlockTs: c.unlockTs,
    expiryTs: c.expiryTs,
    slotThreshold: c.slotThreshold,
    condAccount: c.condAccount,
    condThreshold: c.condThreshold,
    hashlockHex: c.hashlockHex,
    beneficiary: c.beneficiary,
    nonceHex: c.nonceHex,
    publicKeySha256: c.publicKeySha256,
    algId: c.algId,
  };
  return te.encode(CAPSULE_AAD_DOMAIN_V2 + canonicalJson(body));
}

function capsuleSignedBody(c, pkSha) {
  const body = {
    schema: c.schema,
    programId: c.programId,
    condKind: c.condKind,
    unlockTs: c.unlockTs,
    expiryTs: c.expiryTs,
    slotThreshold: c.slotThreshold,
    condAccount: c.condAccount,
    condThreshold: c.condThreshold,
    hashlockHex: c.hashlockHex,
    beneficiary: c.beneficiary,
    nonceHex: c.nonceHex,
    ciphertextSha256: c.ciphertextSha256,
    publicKeySha256: pkSha.toLowerCase(),
  };
  if (c.schema === CAPSULE_SCHEMA_V2) {
    body.algId = c.algId;
    body.verifierId = c.verifierId;
    body.aadBound = true;
    body.hashlockKdf = c.condKind === COND.hashlock ? CAPSULE_HASHLOCK_INFO_V2 : null;
  }
  return body;
}

async function deriveCapsuleAesKey(contentKeyBytes, condKind, preimageBytes, nonce, isV2) {
  if (isV2 && condKind === COND.hashlock) {
    if (!preimageBytes || preimageBytes.length === 0) {
      throw new Error("secret preimage is required to derive the hashlock decryption key");
    }
    const ikm = concatBytes([contentKeyBytes, preimageBytes]);
    try {
      return await hkdfSha256(ikm, nonce, CAPSULE_HASHLOCK_INFO_V2, 32);
    } finally {
      wipeBytes(ikm);
    }
  }
  return contentKeyBytes;
}

export async function sealCapsule({
  plaintext,
  condKind,
  unlockTs,
  expiryTs,
  slotThreshold = 0,
  condAccount = "",
  condThreshold = 0,
  preimageHex = "",
  beneficiary = "",
  programId = MAINNET_V3_PROGRAM_ID,
  algId = "falcon-512",
  legacyV1 = false,
  secretKeyHex,
  publicKeyHex,
  signer,
  registry,
}) {
  if (typeof plaintext !== "string" || plaintext.length === 0) throw new Error("plaintext is required");
  if (![0, 1, 2, 3, 4].includes(condKind)) throw new Error("invalid condKind");
  if (!Number.isInteger(unlockTs) || !Number.isInteger(expiryTs) || expiryTs <= unlockTs) {
    throw new Error("expiryTs must be > unlockTs");
  }
  if (!KNOWN_V3_PROGRAM_IDS.includes(programId)) {
    throw new Error("programId must be Mainnet v3 (G23M...) or Devnet v3 (Hqtpsu...)");
  }
  let hashlockHex = "";
  let preimageBytes = null;
  if (condKind === COND.hashlock) {
    if (!preimageHex || !/^[0-9a-f]{16,}$/i.test(preimageHex)) {
      throw new Error("hashlock condition requires at least 8 bytes (16 hex chars) of secret preimage");
    }
    preimageBytes = hex2u8(preimageHex);
    hashlockHex = await sha256hex(preimageBytes);
  }
  if ((condKind === COND.accountLamports || condKind === COND.splBalance) && !decodeBase58_32(condAccount)) {
    throw new Error("balance condition requires a valid base58 Solana account");
  }
  if (condKind === COND.slot && (!Number.isInteger(slotThreshold) || slotThreshold <= 0)) {
    throw new Error("slot condition requires a positive integer slotThreshold");
  }
  if (beneficiary && !decodeBase58_32(beneficiary)) throw new Error("beneficiary must be a valid base58 address");

  const scheme = resolveAgileSignScheme(algId);
  const sk = hex2u8(secretKeyHex.trim());
  const pk = hex2u8(publicKeyHex.trim());
  if (pk.length !== scheme.pkBytes) {
    wipeBytes(sk, preimageBytes);
    throw new Error(`invalid ${(scheme.label || scheme.algId)} public key length`);
  }
  const pkSha = await sha256hex(pk);
  const isV2 = !legacyV1;
  const schema = isV2 ? CAPSULE_SCHEMA_V2 : CAPSULE_SCHEMA;
  const contentKey = randomBytes(32);
  const nonce = randomBytes(12);
  const nonceHex = u82hex(nonce);

  const capsuleMeta = {
    schema,
    programId,
    network: programId === MAINNET_V3_PROGRAM_ID ? "mainnet-beta" : "devnet-reference",
    algId: scheme.algId,
    verifierId: scheme.verifierId,
    condKind,
    unlockTs,
    expiryTs,
    slotThreshold: condKind === COND.slot ? slotThreshold : 0,
    condAccount: condKind === COND.accountLamports || condKind === COND.splBalance ? condAccount : "",
    condThreshold: condKind === COND.accountLamports || condKind === COND.splBalance ? Number(condThreshold || 0) : 0,
    hashlockHex,
    beneficiary,
    nonceHex,
    publicKeySha256: pkSha,
  };

  let aesRawKey;
  let ctBytes;
  try {
    aesRawKey = await deriveCapsuleAesKey(contentKey, condKind, preimageBytes, nonce, isV2);
    const cryptoKey = await globalThis.crypto.subtle.importKey("raw", aesRawKey, { name: "AES-GCM" }, false, ["encrypt"]);
    const gcmParams = isV2
      ? { name: "AES-GCM", iv: nonce, additionalData: capsuleHeaderAadBytes(capsuleMeta) }
      : { name: "AES-GCM", iv: nonce };
    ctBytes = new Uint8Array(await globalThis.crypto.subtle.encrypt(gcmParams, cryptoKey, te.encode(plaintext)));
  } finally {
    if (aesRawKey && aesRawKey !== contentKey) wipeBytes(aesRawKey);
    wipeBytes(preimageBytes);
  }

  const ciphertextHex = u82hex(ctBytes);
  const ciphertextSha256 = await sha256hex(ctBytes);
  const capsule = {
    ...capsuleMeta,
    ciphertextHex,
    ciphertextSha256,
  };
  if (isV2) {
    capsule.aadBound = true;
    capsule.hashlockKdf = condKind === COND.hashlock ? CAPSULE_HASHLOCK_INFO_V2 : null;
  }

  let sig;
  try {
    const signBytes = buildPreimageForVersion(isV2, scheme, CAPSULE_DOMAIN, CAPSULE_SCHEMA_V2, capsuleSignedBody(capsule, pkSha));
    sig = await signBytesWithAdapter({
      algId: scheme.algId,
      message: signBytes,
      secretKeyBytes: sk,
      publicKeyBytes: pk,
      signer,
      registry,
    });
  } finally {
    wipeBytes(sk);
  }

  capsule.signature = isV2
    ? {
        algId: scheme.algId,
        verifierId: scheme.verifierId,
        algorithm: (scheme.label || scheme.algId),
        domain: CAPSULE_SCHEMA_V2,
        preimage: "QS-AGILE:v1",
        publicKeyHex: u82hex(pk),
        publicKeySha256: pkSha,
        signatureHex: u82hex(sig),
      }
    : {
        algorithm: "Falcon-512",
        domain: CAPSULE_SCHEMA,
        publicKeyHex: u82hex(pk),
        publicKeySha256: pkSha,
        signatureHex: u82hex(sig),
      };

  const contentKeyHex = u82hex(contentKey);
  wipeBytes(contentKey);
  return { capsule, contentKeyHex };
}

export async function verifyCapsule(capsule, opts = {}) {
  if (
    !capsule ||
    typeof capsule !== "object" ||
    (capsule.schema !== CAPSULE_SCHEMA && capsule.schema !== CAPSULE_SCHEMA_V2)
  ) {
    return { ok: false, error: "schema must be " + CAPSULE_SCHEMA + " or " + CAPSULE_SCHEMA_V2 };
  }
  if (!KNOWN_V3_PROGRAM_IDS.includes(capsule.programId)) {
    return { ok: false, error: "programId is not a recognized Policy-Vault v3 program" };
  }
  const isV2 = capsule.schema === CAPSULE_SCHEMA_V2;
  const scheme = resolveSignatureBlockScheme(capsule.signature, capsule.schema, !isV2);
  if (!scheme) return { ok: false, error: "invalid signature metadata or unsupported algorithm" };
  if (typeof opts.pin !== "string" || !/^[0-9a-f]{64}$/i.test(opts.pin.trim())) {
    return { ok: false, error: "strict 64-hex pin (publicKeySha256) is required" };
  }
  let pk, sig, ct;
  try {
    pk = hex2u8(capsule.signature.publicKeyHex);
    sig = hex2u8(capsule.signature.signatureHex);
    ct = hex2u8(capsule.ciphertextHex);
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (pk.length !== scheme.pkBytes) return { ok: false, error: `publicKey length must be ${scheme.pkBytes}` };
  const pkSha = await sha256hex(pk);
  if (capsule.signature.publicKeySha256?.toLowerCase() !== pkSha) return { ok: false, error: "publicKeySha256 mismatch" };
  if (pkSha !== opts.pin.trim().toLowerCase()) return { ok: false, error: "pubkey pin mismatch" };
  const ctHash = await sha256hex(ct);
  if (ctHash !== capsule.ciphertextSha256) return { ok: false, error: "ciphertextSha256 mismatch" };

  let ok = false;
  try {
    const signBytes = buildPreimageForVersion(isV2, scheme, CAPSULE_DOMAIN, CAPSULE_SCHEMA_V2, capsuleSignedBody(capsule, pkSha));
    ok = await verifyBytesWithAdapter({
      algId: scheme.algId,
      signature: sig,
      message: signBytes,
      publicKey: pk,
      verifier: opts.verifier,
      registry: opts.registry,
    });
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (!ok) return { ok: false, error: `${(scheme.label || scheme.algId)} capsule signature FAILED` };
  return {
    ok: true,
    schema: capsule.schema,
    algId: scheme.algId,
    algorithm: (scheme.label || scheme.algId),
    condKind: capsule.condKind,
    programId: capsule.programId,
    aadBound: isV2,
    publicKeySha256: pkSha,
  };
}

export async function openCapsule(capsule, contentKeyHex, obs = {}, opts = {}) {
  const v = await verifyCapsule(capsule, opts);
  if (!v.ok) return v;
  const nowTs = Number.isFinite(obs.nowTs) ? obs.nowTs : Math.floor(Date.now() / 1000);
  if (nowTs >= capsule.expiryTs) return { ok: false, error: "capsule expired (" + nowTs + " >= " + capsule.expiryTs + ")" };
  if (nowTs < capsule.unlockTs) {
    return { ok: false, error: "still locked until unix " + capsule.unlockTs };
  }
  if (capsule.condKind === COND.slot && (!Number.isFinite(obs.slot) || obs.slot < capsule.slotThreshold)) {
    return { ok: false, error: "still locked until Solana slot " + capsule.slotThreshold };
  }
  let preimageBytes = null;
  if (capsule.condKind === COND.hashlock) {
    if (!obs.preimageHex) return { ok: false, error: "secret preimage hex is required" };
    try {
      preimageBytes = hex2u8(obs.preimageHex.trim());
    } catch {
      return { ok: false, error: "invalid preimage hex" };
    }
    const h = await sha256hex(preimageBytes);
    if (h !== capsule.hashlockHex) {
      wipeBytes(preimageBytes);
      return { ok: false, error: "secret preimage does not match hashlock" };
    }
  }
  if (capsule.condKind === COND.accountLamports || capsule.condKind === COND.splBalance) {
    if (obs.account && obs.account !== capsule.condAccount) {
      return { ok: false, error: "observed account does not match condition account" };
    }
    if (!Number.isFinite(obs.balance) || obs.balance < capsule.condThreshold) {
      return { ok: false, error: "observed balance below threshold " + capsule.condThreshold };
    }
  }

  let rawKey, aesKey;
  try {
    rawKey = hex2u8(contentKeyHex.trim());
    if (rawKey.length !== 32) return { ok: false, error: "contentKey must be 32 bytes hex" };
    const nonce = hex2u8(capsule.nonceHex);
    const ct = hex2u8(capsule.ciphertextHex);
    const isV2 = capsule.schema === CAPSULE_SCHEMA_V2;
    aesKey = await deriveCapsuleAesKey(rawKey, capsule.condKind, preimageBytes, nonce, isV2);
    const cryptoKey = await globalThis.crypto.subtle.importKey("raw", aesKey, { name: "AES-GCM" }, false, ["decrypt"]);
    const gcmParams = isV2
      ? { name: "AES-GCM", iv: nonce, additionalData: capsuleHeaderAadBytes(capsule) }
      : { name: "AES-GCM", iv: nonce };
    const pt = new Uint8Array(await globalThis.crypto.subtle.decrypt(gcmParams, cryptoKey, ct));
    return { ok: true, plaintext: td.decode(pt), algId: v.algId, aadBound: isV2 };
  } catch (e) {
    return { ok: false, error: "AES-256-GCM decryption failed (wrong key, preimage, or tampered header AAD): " + e.message };
  } finally {
    if (aesKey && aesKey !== rawKey) wipeBytes(aesKey);
    wipeBytes(rawKey, preimageBytes);
  }
}

// ---------- #5 Sealed-Bid Auctions (v1 + agile v2 + Batch Import + .qsproof Transcript) ----------

export function revealBondLamports(amountLamports, bondBps) {
  const amt = BigInt(amountLamports);
  const bps = BigInt(bondBps);
  if (amt < 0n) throw new Error("amount must be non-negative");
  if (bps < 500n || bps > 2000n) throw new Error("revealBondBps must be between 500 (5%) and 2000 (20%)");
  return (amt * bps + 9999n) / 10000n;
}

export async function bidCommitmentHash({ programId = MAINNET_V3_PROGRAM_ID, auctionPda, bidder, bidLamports, saltHex }) {
  const pid = decodeBase58_32(programId);
  const auc = decodeBase58_32(auctionPda);
  const bidr = decodeBase58_32(bidder);
  if (!pid || !auc || !bidr) throw new Error("program, auction PDA, and bidder must be base58 addresses");
  const salt = hex2u8(saltHex);
  if (salt.length !== 32) throw new Error("salt must be 32 bytes");
  return sha256Bytes(concatBytes([te.encode("QBTSTD:BID:v3"), pid, auc, bidr, u64le(bidLamports), salt]));
}

export async function deriveAuctionPda(vaultB58, auctionId, programId = MAINNET_V3_PROGRAM_ID) {
  const vault = decodeBase58_32(vaultB58);
  if (!vault) throw new Error("vault must be a base58 address");
  return findProgramAddress([te.encode("QSAUC3"), vault, u64le(auctionId)], programId);
}

function bidSignedBody(c, pkSha) {
  const body = {
    schema: c.schema,
    programId: c.programId,
    auctionPda: c.auctionPda,
    bidder: c.bidder,
    commitHashHex: c.commitHashHex,
    escrowLamports: c.escrowLamports,
    revealBondBps: c.revealBondBps,
    revealBondLamports: c.revealBondLamports,
    commitEndTs: c.commitEndTs,
    revealEndTs: c.revealEndTs,
    mode: c.mode,
    reserveLamports: c.reserveLamports,
    publicKeySha256: pkSha.toLowerCase(),
  };
  if (c.schema === BID_SCHEMA_V2) {
    body.algId = c.algId;
    body.verifierId = c.verifierId;
  }
  return body;
}

export async function sealBid({
  vault,
  auctionId,
  bidder,
  bidLamports,
  bondBps,
  escrowLamports,
  commitEndTs,
  revealEndTs,
  mode = 1,
  reserveLamports = 0,
  saltHex,
  programId = MAINNET_V3_PROGRAM_ID,
  algId = "falcon-512",
  legacyV1 = false,
  secretKeyHex,
  publicKeyHex,
  signer,
  registry,
}) {
  if (!KNOWN_V3_PROGRAM_IDS.includes(programId)) {
    throw new Error("programId must be Mainnet v3 (G23M...) or Devnet v3 (Hqtpsu...)");
  }
  const bid = BigInt(bidLamports);
  if (bid <= 0n || bid > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("bidLamports must be a positive safe integer");
  const bps = BigInt(bondBps);
  if (bps < 500n || bps > 2000n) throw new Error("revealBondBps must be between 500 and 2000");
  const denom = 10000n - bps;
  const minEscrow = (bid * 10000n + denom - 1n) / denom;
  const escrow = escrowLamports === undefined || escrowLamports === null || escrowLamports === "" ? minEscrow : BigInt(escrowLamports);
  if (escrow <= 0n || escrow > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("escrowLamports must be a positive safe integer");
  const bond = revealBondLamports(escrow, bondBps);
  if (escrow < bid + bond) throw new Error("escrow must cover the bid plus the reveal bond");
  if (!Number.isInteger(commitEndTs) || !Number.isInteger(revealEndTs) || revealEndTs <= commitEndTs) {
    throw new Error("reveal deadline must be after commit deadline");
  }
  if (mode !== 0 && mode !== 1) throw new Error("mode must be 0 (first price) or 1 (Vickrey)");
  const salt = saltHex ? saltHex.toLowerCase() : u82hex(randomBytes(32));
  const auc = await deriveAuctionPda(vault, auctionId, programId);
  const commit = await bidCommitmentHash({ programId, auctionPda: auc.base58, bidder, bidLamports: bid, saltHex: salt });
  const scheme = resolveAgileSignScheme(algId);
  const sk = hex2u8(secretKeyHex.trim());
  const pk = hex2u8(publicKeyHex.trim());
  if (pk.length !== scheme.pkBytes) {
    wipeBytes(sk);
    throw new Error(`invalid ${(scheme.label || scheme.algId)} public key length`);
  }
  const pkSha = await sha256hex(pk);
  const isV2 = !legacyV1;
  const schema = isV2 ? BID_SCHEMA_V2 : BID_SCHEMA;
  const commitment = {
    schema,
    programId,
    network: programId === MAINNET_V3_PROGRAM_ID ? "mainnet-beta" : "devnet-reference",
    algId: scheme.algId,
    verifierId: scheme.verifierId,
    vault,
    auctionId: Number(auctionId),
    auctionPda: auc.base58,
    auctionBump: auc.bump,
    bidder,
    commitHashHex: u82hex(commit),
    escrowLamports: Number(escrow),
    revealBondBps: Number(bondBps),
    revealBondLamports: Number(bond),
    commitEndTs,
    revealEndTs,
    mode,
    reserveLamports: Number(reserveLamports),
  };
  let sig;
  try {
    const signBytes = buildPreimageForVersion(isV2, scheme, BID_DOMAIN, BID_SCHEMA_V2, bidSignedBody(commitment, pkSha));
    sig = await signBytesWithAdapter({
      algId: scheme.algId,
      message: signBytes,
      secretKeyBytes: sk,
      publicKeyBytes: pk,
      signer,
      registry,
    });
  } finally {
    wipeBytes(sk);
  }
  commitment.signature = isV2
    ? {
        algId: scheme.algId,
        verifierId: scheme.verifierId,
        algorithm: (scheme.label || scheme.algId),
        domain: BID_SCHEMA_V2,
        preimage: "QS-AGILE:v1",
        publicKeyHex: u82hex(pk),
        publicKeySha256: pkSha,
        signatureHex: u82hex(sig),
      }
    : {
        algorithm: "Falcon-512",
        domain: BID_SCHEMA,
        publicKeyHex: u82hex(pk),
        publicKeySha256: pkSha,
        signatureHex: u82hex(sig),
      };
  const reveal = {
    schema: BID_REVEAL_SCHEMA,
    commitHashHex: commitment.commitHashHex,
    bidder,
    auctionPda: auc.base58,
    bidLamports: Number(bid),
    saltHex: salt,
    revealBondBps: Number(bondBps),
    revealBondLamports: Number(bond),
  };
  return { commitment, reveal, saltHex: salt };
}

export async function verifyCommitment(commitment, opts = {}) {
  if (!commitment || (commitment.schema !== BID_SCHEMA && commitment.schema !== BID_SCHEMA_V2)) {
    return { ok: false, error: "schema must be " + BID_SCHEMA + " or " + BID_SCHEMA_V2 };
  }
  if (!KNOWN_V3_PROGRAM_IDS.includes(commitment.programId)) {
    return { ok: false, error: "programId is not a recognized Policy-Vault v3 program" };
  }
  if (commitment.bidLamports !== undefined) {
    return { ok: false, error: "commitment must not include plaintext bidLamports" };
  }
  let expectBond;
  try {
    expectBond = revealBondLamports(commitment.escrowLamports, commitment.revealBondBps);
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (BigInt(commitment.revealBondLamports) !== expectBond) {
    return { ok: false, error: "reveal bond does not match the configured escrow percentage" };
  }
  if (BigInt(commitment.escrowLamports) < expectBond) {
    return { ok: false, error: "escrow is smaller than the reveal bond" };
  }
  const isV2 = commitment.schema === BID_SCHEMA_V2;
  const scheme = resolveSignatureBlockScheme(commitment.signature, commitment.schema, !isV2);
  if (!scheme) return { ok: false, error: "invalid signature metadata or unsupported algorithm" };
  if (typeof opts.pin !== "string" || !/^[0-9a-f]{64}$/i.test(opts.pin.trim())) {
    return { ok: false, error: "strict 64-hex pin (publicKeySha256) is required" };
  }
  let pk, sig;
  try {
    pk = hex2u8(commitment.signature.publicKeyHex);
    sig = hex2u8(commitment.signature.signatureHex);
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (pk.length !== scheme.pkBytes) return { ok: false, error: `publicKey length must be ${scheme.pkBytes}` };
  const pkSha = await sha256hex(pk);
  if (commitment.signature.publicKeySha256?.toLowerCase() !== pkSha) return { ok: false, error: "publicKeySha256 mismatch" };
  if (pkSha !== opts.pin.trim().toLowerCase()) return { ok: false, error: "pubkey pin mismatch" };

  let ok = false;
  try {
    const signBytes = buildPreimageForVersion(isV2, scheme, BID_DOMAIN, BID_SCHEMA_V2, bidSignedBody(commitment, pkSha));
    ok = await verifyBytesWithAdapter({
      algId: scheme.algId,
      signature: sig,
      message: signBytes,
      publicKey: pk,
      verifier: opts.verifier,
      registry: opts.registry,
    });
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (!ok) return { ok: false, error: `${(scheme.label || scheme.algId)} commitment signature FAILED` };
  return {
    ok: true,
    schema: commitment.schema,
    algId: scheme.algId,
    algorithm: (scheme.label || scheme.algId),
    commitHashHex: commitment.commitHashHex,
    revealBondLamports: commitment.revealBondLamports,
    publicKeySha256: pkSha,
  };
}

export async function verifyReveal(commitment, reveal, opts = {}) {
  const c = await verifyCommitment(commitment, opts);
  if (!c.ok) return c;
  if (!reveal || reveal.schema !== BID_REVEAL_SCHEMA) return { ok: false, error: "reveal schema must be " + BID_REVEAL_SCHEMA };
  if (reveal.bidder !== commitment.bidder || reveal.auctionPda !== commitment.auctionPda) {
    return { ok: false, error: "reveal is bound to a different bidder or auction" };
  }
  let bid;
  try {
    bid = BigInt(reveal.bidLamports);
  } catch {
    return { ok: false, error: "invalid reveal bidLamports" };
  }
  if (bid <= 0n) return { ok: false, error: "revealed bid must be positive" };
  if (bid + BigInt(commitment.revealBondLamports) > BigInt(commitment.escrowLamports)) {
    return { ok: false, error: "escrow does not cover revealed bid plus reveal bond" };
  }
  let h;
  try {
    h = u82hex(
      await bidCommitmentHash({
        programId: commitment.programId,
        auctionPda: commitment.auctionPda,
        bidder: commitment.bidder,
        bidLamports: bid,
        saltHex: reveal.saltHex,
      }),
    );
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (h !== commitment.commitHashHex) return { ok: false, error: "reveal does not open the sealed commitment" };
  const revealedAt = Number.isInteger(opts.revealedAtSec) ? opts.revealedAtSec : null;
  if (revealedAt !== null) {
    if (revealedAt < commitment.commitEndTs) return { ok: false, error: "reveal is before the commit deadline" };
    if (revealedAt >= commitment.revealEndTs) return { ok: false, error: "reveal is after the reveal deadline" };
  }
  return { ok: true, bidLamports: Number(bid), bidder: commitment.bidder };
}

export function settleBond({ revealed, revealedAtSec, revealEndTs, escrowLamports, revealBondLamports }) {
  const escrow = BigInt(escrowLamports);
  const bond = BigInt(revealBondLamports);
  const late = !revealed || (Number.isInteger(revealedAtSec) && revealedAtSec >= revealEndTs);
  if (late && Number.isInteger(revealedAtSec) && revealedAtSec < revealEndTs && !revealed) {
    return { forfeited: false, pending: true, toSeller: 0, toBidder: 0, reason: "reveal window still open" };
  }
  if (!late) return { forfeited: false, pending: false, bondReturned: Number(bond), reason: "revealed in time; bond is not forfeited" };
  const slash = escrow < bond ? escrow : bond;
  return {
    forfeited: true,
    pending: false,
    toSeller: Number(slash),
    toBidder: Number(escrow - slash),
    reason: "failed to reveal before the reveal deadline; reveal bond forfeited",
  };
}

export function parseRevealBatch(rawJsonOrArray) {
  let parsed = rawJsonOrArray;
  if (typeof rawJsonOrArray === "string") {
    if (te.encode(rawJsonOrArray).length > MAX_JSON_BYTES) throw new Error("reveal batch exceeds 256 KiB cap");
    parsed = JSON.parse(rawJsonOrArray);
  }
  const arr = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.entries) ? parsed.entries : null;
  if (!arr || arr.length === 0) throw new Error("reveal batch must be a non-empty array of { commitment, reveal, pin }");
  if (arr.length > MAX_BATCH_ENTRIES) throw new Error(`reveal batch exceeds ${MAX_BATCH_ENTRIES} entries`);
  return arr.map((e, i) => {
    if (!e || typeof e !== "object" || !e.commitment) throw new Error(`batch entry #${i + 1} is missing commitment`);
    const pin = typeof e.pin === "string" && e.pin.trim() ? e.pin.trim() : e.commitment?.signature?.publicKeySha256 || "";
    return { commitment: e.commitment, reveal: e.reveal || null, pin, revealedAtSec: e.revealedAtSec };
  });
}

export async function rankReveals(entries, opts = {}) {
  const now = Number.isInteger(opts.nowSec) ? opts.nowSec : Math.floor(Date.now() / 1000);
  const rows = [];
  const seenBidders = new Set();
  let bookAuctionPda = null;
  let bookMode = null;
  let bookReserve = null;
  for (const e of entries) {
    const commitment = e.commitment;
    const reveal = e.reveal || null;
    const pin = typeof e.pin === "string" ? e.pin.trim() : "";
    if (!pin) {
      rows.push({ bidder: commitment?.bidder || "", status: "invalid-commitment", error: "strict 64-hex pin (publicKeySha256) is required" });
      continue;
    }
    const cv = await verifyCommitment(commitment, { pin, verifier: opts.verifier, registry: opts.registry });
    if (!cv.ok) {
      rows.push({ bidder: commitment?.bidder || "", status: "invalid-commitment", error: cv.error });
      continue;
    }
    if (bookAuctionPda === null) {
      bookAuctionPda = commitment.auctionPda;
      bookMode = commitment.mode;
      bookReserve = BigInt(commitment.reserveLamports || 0);
    } else if (
      commitment.auctionPda !== bookAuctionPda ||
      commitment.mode !== bookMode ||
      BigInt(commitment.reserveLamports || 0) !== bookReserve
    ) {
      rows.push({ bidder: commitment.bidder, status: "invalid-commitment", error: "commitment auctionPda, mode, or reserveLamports does not match the auction book" });
      continue;
    }
    if (seenBidders.has(commitment.bidder)) {
      rows.push({ bidder: commitment.bidder, status: "invalid-commitment", error: "duplicate bidder in auction book" });
      continue;
    }
    seenBidders.add(commitment.bidder);
    if (!reveal) {
      const bond = settleBond({ revealed: false, revealedAtSec: now, revealEndTs: commitment.revealEndTs, escrowLamports: commitment.escrowLamports, revealBondLamports: commitment.revealBondLamports });
      rows.push({ bidder: commitment.bidder, status: bond.forfeited ? "forfeited" : "sealed", bidLamports: null, bond });
      continue;
    }
    const rv = await verifyReveal(commitment, reveal, { pin, revealedAtSec: e.revealedAtSec, verifier: opts.verifier, registry: opts.registry });
    if (!rv.ok) {
      const bond = settleBond({ revealed: false, revealedAtSec: now, revealEndTs: commitment.revealEndTs, escrowLamports: commitment.escrowLamports, revealBondLamports: commitment.revealBondLamports });
      rows.push({ bidder: commitment.bidder, status: "invalid-reveal", error: rv.error, bond });
      continue;
    }
    const bidBi = BigInt(reveal.bidLamports);
    if (bidBi < bookReserve) {
      rows.push({
        bidder: commitment.bidder,
        status: "below-reserve",
        bidLamports: Number(bidBi),
        bond: settleBond({ revealed: true, revealedAtSec: e.revealedAtSec ?? commitment.commitEndTs, revealEndTs: commitment.revealEndTs, escrowLamports: commitment.escrowLamports, revealBondLamports: commitment.revealBondLamports }),
      });
      continue;
    }
    rows.push({
      bidder: commitment.bidder,
      status: "revealed",
      bidLamports: Number(bidBi),
      _bidBi: bidBi,
      mode: commitment.mode,
      reserveLamports: Number(bookReserve),
      bond: settleBond({ revealed: true, revealedAtSec: e.revealedAtSec ?? commitment.commitEndTs, revealEndTs: commitment.revealEndTs, escrowLamports: commitment.escrowLamports, revealBondLamports: commitment.revealBondLamports }),
    });
  }
  const ranked = rows
    .filter((r) => r.status === "revealed")
    .sort((a, b) => (b._bidBi > a._bidBi ? 1 : b._bidBi < a._bidBi ? -1 : String(a.bidder).localeCompare(String(b.bidder))));
  let winner = null;
  if (ranked.length) {
    const top = ranked[0];
    const mode = top.mode;
    const reserve = bookReserve ?? 0n;
    let clearingBi;
    if (mode === 1) {
      clearingBi = ranked.length > 1 ? (ranked[1]._bidBi > reserve ? ranked[1]._bidBi : reserve) : reserve > 0n ? reserve : top._bidBi;
    } else {
      clearingBi = top._bidBi;
    }
    winner = {
      bidder: top.bidder,
      bidLamports: top.bidLamports,
      clearingLamports: Number(clearingBi),
      mode: mode === 1 ? "vickrey" : "first-price",
    };
  }
  const cleanRows = rows.map(({ _bidBi, ...rest }) => rest);
  return { auctionPda: bookAuctionPda, rows: cleanRows, ranked: ranked.map((r, i) => ({ rank: i + 1, bidder: r.bidder, bidLamports: r.bidLamports })), winner };
}

/** Export a signed .qsproof Auction Settlement Transcript (agile QS-AGILE:v1 preimage). */
export async function buildAuctionSettlementProof({
  ranking,
  programId = MAINNET_V3_PROGRAM_ID,
  chain = "solana-mainnet",
  algId = "falcon-512",
  secretKeyHex,
  publicKeyHex,
  issuedAtSec,
  signer,
  registry,
}) {
  if (!ranking || !Array.isArray(ranking.rows)) throw new Error("ranking result is required");
  const scheme = resolveAgileSignScheme(algId);
  const sk = hex2u8(secretKeyHex.trim());
  const pk = hex2u8(publicKeyHex.trim());
  if (pk.length !== scheme.pkBytes) {
    wipeBytes(sk);
    throw new Error(`invalid ${(scheme.label || scheme.algId)} public key length`);
  }
  const pkSha = await sha256hex(pk);
  const transcript = {
    schema: AUCTION_PROOF_SCHEMA,
    kind: "auction-settlement-transcript",
    chain,
    programId,
    auctionPda: ranking.auctionPda || "",
    issuedAtSec: Number.isInteger(issuedAtSec) ? issuedAtSec : Math.floor(Date.now() / 1000),
    winner: ranking.winner,
    ranked: ranking.ranked,
    rows: ranking.rows,
  };
  const transcriptSha256 = await sha256hex(te.encode(canonicalJson(transcript)));
  const signBytes = buildAgilePreimage(AUCTION_PROOF_DOMAIN, scheme,
    te.encode(canonicalJson({ ...transcript, transcriptSha256, algId: scheme.algId, verifierId: scheme.verifierId, publicKeySha256: pkSha })),
  );
  let sig;
  try {
    sig = await signBytesWithAdapter({ algId: scheme.algId, message: signBytes, secretKeyBytes: sk, publicKeyBytes: pk, signer, registry });
  } finally {
    wipeBytes(sk);
  }
  return {
    ...transcript,
    transcriptSha256,
    signature: {
      algId: scheme.algId,
      verifierId: scheme.verifierId,
      algorithm: (scheme.label || scheme.algId),
      domain: AUCTION_PROOF_DOMAIN,
      preimage: "QS-AGILE:v1",
      publicKeyHex: u82hex(pk),
      publicKeySha256: pkSha,
      signatureHex: u82hex(sig),
    },
  };
}

export async function verifyAuctionSettlementProof(proof, opts = {}) {
  if (!proof || proof.schema !== AUCTION_PROOF_SCHEMA || proof.kind !== "auction-settlement-transcript") {
    return { ok: false, error: "not an auction-settlement-transcript .qsproof bundle" };
  }
  const scheme = resolveSignatureBlockScheme(proof.signature, AUCTION_PROOF_DOMAIN, false);
  if (!scheme) return { ok: false, error: "invalid signature metadata or unsupported algorithm" };
  if (typeof opts.pin !== "string" || !/^[0-9a-f]{64}$/i.test(opts.pin.trim())) {
    return { ok: false, error: "strict 64-hex pin (publicKeySha256) is required" };
  }
  let pk, sig;
  try {
    pk = hex2u8(proof.signature.publicKeyHex);
    sig = hex2u8(proof.signature.signatureHex);
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (pk.length !== scheme.pkBytes) return { ok: false, error: `publicKey length must be ${scheme.pkBytes}` };
  const pkSha = await sha256hex(pk);
  if (proof.signature.publicKeySha256?.toLowerCase() !== pkSha || pkSha !== opts.pin.trim().toLowerCase()) {
    return { ok: false, error: "pubkey pin mismatch" };
  }
  const transcript = {
    schema: proof.schema,
    kind: proof.kind,
    chain: proof.chain,
    programId: proof.programId,
    auctionPda: proof.auctionPda,
    issuedAtSec: proof.issuedAtSec,
    winner: proof.winner,
    ranked: proof.ranked,
    rows: proof.rows,
  };
  const computedHash = await sha256hex(te.encode(canonicalJson(transcript)));
  if (computedHash !== proof.transcriptSha256) return { ok: false, error: "transcriptSha256 mismatch" };
  const signBytes = buildAgilePreimage(AUCTION_PROOF_DOMAIN, scheme,
    te.encode(canonicalJson({ ...transcript, transcriptSha256: computedHash, algId: scheme.algId, verifierId: scheme.verifierId, publicKeySha256: pkSha })),
  );
  let ok = false;
  try {
    ok = await verifyBytesWithAdapter({ algId: scheme.algId, signature: sig, message: signBytes, publicKey: pk, verifier: opts.verifier, registry: opts.registry });
  } catch (e) {
    return { ok: false, error: e.message };
  }
  if (!ok) return { ok: false, error: `${(scheme.label || scheme.algId)} settlement transcript signature FAILED` };
  return { ok: true, algId: scheme.algId, algorithm: (scheme.label || scheme.algId), winner: proof.winner, transcriptSha256: computedHash, publicKeySha256: pkSha };
}
