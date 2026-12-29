/**
 * QubitStead Capsules SDK — Programmable Post-Quantum Bearer Capsules (100% Browser + Node Native)
 * Built on immutable Solana Mainnet Policy-Vault v1.2 (4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR).
 * Zero Node-only imports, zero Buffer usage, zero external dependencies.
 */
import {
  MAINNET_PROGRAM_ID,
  DEVNET_PROGRAM_ID,
  IX_INIT_CASH_NOTE,
  IX_REDEEM_CASH_NOTE,
  IX_RECLAIM_CASH_NOTE,
  decodeBase58,
} from "./agent-guard.mjs";
import { sha256 as sha256Pure } from "./bytes.mjs";

export const CAPSULE_SCHEMA = "qubitstead-capsule-v1";
export const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";
export const ALLOWED_NETWORKS = Object.freeze(["mainnet", "devnet"]);

export const CAPSULE_PRESETS = Object.freeze({
  instant: Object.freeze({ label: "Instant Gift Capsule", expirySecs: 0 }),
  "1h": Object.freeze({ label: "1-Hour Flash Capsule", expirySecs: 3600 }),
  "24h": Object.freeze({ label: "24-Hour Drop Capsule", expirySecs: 86400 }),
  "7d": Object.freeze({ label: "7-Day Bounty Capsule", expirySecs: 7 * 86400 }),
  "30d": Object.freeze({ label: "30-Day Airdrop Capsule", expirySecs: 30 * 86400 }),
});

const WOTS_CHAINS = 43;
const WOTS_ELEM_LEN = 16;
const WOTS_SIG_LEN = WOTS_CHAINS * WOTS_ELEM_LEN;
const te = new TextEncoder();
const td = new TextDecoder();
const TAG_NOTE_SK = te.encode("QS-NOTE-SK");
const TAG_WOTS = te.encode("QS-WOTS");
const TAG_LEAF = te.encode("QS-LEAF");
const TAG_NOTE_SIGN = te.encode("QS-NOTE-v1");

export class CapsuleError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "CapsuleError";
    this.code = code;
  }
}

function concatU8(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function eqU8(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function toHex(u8) {
  let s = "";
  for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, "0");
  return s;
}

function fromHex(hex, len, label) {
  if (typeof hex !== "string" || !/^[0-9a-fA-F]+$/.test(hex) || hex.length !== len * 2) {
    throw new CapsuleError("INVALID_HEX", `${label} must be ${len * 2} hex chars`);
  }
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toBase64Url(u8) {
  if (typeof Buffer !== "undefined") return Buffer.from(u8).toString("base64url");
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new CapsuleError("INVALID_FRAGMENT", "Malformed base64url capsule fragment");
  }
  if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(str, "base64url"));
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function digestToNibbles(digest) {
  const nibbles = new Uint8Array(WOTS_CHAINS);
  let csum = 0;
  for (let i = 0; i < 20; i++) {
    const hi = (digest[i] >> 4) & 0x0f;
    const lo = digest[i] & 0x0f;
    nibbles[2 * i] = hi;
    nibbles[2 * i + 1] = lo;
    csum += (15 - hi) + (15 - lo);
  }
  nibbles[40] = (csum >> 8) & 0x0f;
  nibbles[41] = (csum >> 4) & 0x0f;
  nibbles[42] = csum & 0x0f;
  return nibbles;
}

function wotsKeygenPure(seed32) {
  const leafIdxLe = new Uint8Array(4);
  const sk = new Uint8Array(WOTS_SIG_LEN);
  const pk = new Uint8Array(WOTS_SIG_LEN);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = sha256Pure(concatU8(TAG_NOTE_SK, seed32, new Uint8Array([c]))).subarray(0, WOTS_ELEM_LEN);
    sk.set(cur, c * WOTS_ELEM_LEN);
    for (let step = 0; step < 15; step++) {
      cur = sha256Pure(concatU8(TAG_WOTS, leafIdxLe, new Uint8Array([c, step]), cur)).subarray(0, WOTS_ELEM_LEN);
    }
    pk.set(cur, c * WOTS_ELEM_LEN);
  }
  return { sk, commitment: sha256Pure(concatU8(TAG_LEAF, pk)) };
}

function wotsSignPure(sk, notePda32, recipient32) {
  const digest = sha256Pure(concatU8(TAG_NOTE_SIGN, notePda32, recipient32));
  const nibbles = digestToNibbles(digest);
  const leafIdxLe = new Uint8Array(4);
  const sig = new Uint8Array(WOTS_SIG_LEN);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = sk.slice(c * WOTS_ELEM_LEN, (c + 1) * WOTS_ELEM_LEN);
    for (let step = 0; step < nibbles[c]; step++) {
      cur = sha256Pure(concatU8(TAG_WOTS, leafIdxLe, new Uint8Array([c, step]), cur)).subarray(0, WOTS_ELEM_LEN);
    }
    sig.set(cur, c * WOTS_ELEM_LEN);
  }
  return sig;
}

function wotsVerifyPure(commitment32, notePda32, recipient32, sig688) {
  if (sig688.length !== WOTS_SIG_LEN) return false;
  const digest = sha256Pure(concatU8(TAG_NOTE_SIGN, notePda32, recipient32));
  const nibbles = digestToNibbles(digest);
  const leafIdxLe = new Uint8Array(4);
  const pk = new Uint8Array(WOTS_SIG_LEN);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = sig688.slice(c * WOTS_ELEM_LEN, (c + 1) * WOTS_ELEM_LEN);
    for (let step = nibbles[c]; step < 15; step++) {
      cur = sha256Pure(concatU8(TAG_WOTS, leafIdxLe, new Uint8Array([c, step]), cur)).subarray(0, WOTS_ELEM_LEN);
    }
    pk.set(cur, c * WOTS_ELEM_LEN);
  }
  return eqU8(sha256Pure(concatU8(TAG_LEAF, pk)), commitment32);
}

function randomSeed32() {
  const out = new Uint8Array(32);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function createSolCapsule({
  amountLamports,
  network = "mainnet",
  programId,
  expirySecs = 0,
  nowUnixSecs = Math.floor(Date.now() / 1000),
  memo = "",
  seed32 = randomSeed32(),
} = {}) {
  if (!ALLOWED_NETWORKS.includes(network)) {
    throw new CapsuleError("INVALID_NETWORK", `Unsupported network: ${network}`);
  }
  const amt = BigInt(amountLamports);
  if (amt <= 0n) throw new CapsuleError("INVALID_AMOUNT", "Capsule amount must be > 0 lamports");
  if (!Number.isInteger(expirySecs) || expirySecs < 0) {
    throw new CapsuleError("INVALID_EXPIRY", "expirySecs must be a non-negative integer");
  }
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) {
    throw new CapsuleError("INVALID_SEED", "seed32 must be 32 bytes");
  }
  const resolvedProgram = programId ?? (network === "mainnet" ? MAINNET_PROGRAM_ID : DEVNET_PROGRAM_ID);
  decodeBase58(resolvedProgram, 32);

  const { sk, commitment } = wotsKeygenPure(seed32);
  const expiresAt = expirySecs > 0 ? BigInt(Math.floor(nowUnixSecs)) + BigInt(expirySecs) : 0n;

  return {
    schema: CAPSULE_SCHEMA,
    asset: "SOL",
    network,
    programId: resolvedProgram,
    amountLamports: amt,
    expiresAt,
    memo: String(memo).slice(0, 64),
    commitmentHex: toHex(commitment),
    commitmentBytes: commitment,
    seedHex: toHex(seed32),
    skBytes: sk,
  };
}

export function buildInitSolCapsuleIx({
  creatorPubkey,
  notePda,
  noteBump,
  commitmentBytes,
  amountLamports,
  expiresAt = 0n,
  programId = MAINNET_PROGRAM_ID,
}) {
  decodeBase58(creatorPubkey, 32);
  decodeBase58(notePda, 32);
  decodeBase58(programId, 32);
  const amt = BigInt(amountLamports);
  const exp = BigInt(expiresAt);
  if (amt <= 0n) throw new CapsuleError("INVALID_AMOUNT", "amountLamports must be > 0");
  if (exp < 0n) throw new CapsuleError("INVALID_EXPIRY", "expiresAt must be >= 0");
  if (!(commitmentBytes instanceof Uint8Array) || commitmentBytes.length !== 32) {
    throw new CapsuleError("INVALID_COMMITMENT", "commitmentBytes must be 32 bytes");
  }

  const data = new Uint8Array(exp > 0n ? 50 : 42);
  const dv = new DataView(data.buffer);
  data[0] = IX_INIT_CASH_NOTE;
  data.set(commitmentBytes, 1);
  data[33] = noteBump & 0xff;
  dv.setBigUint64(34, amt, true);
  if (exp > 0n) dv.setBigInt64(42, exp, true);

  return {
    programId,
    keys: [
      { pubkey: creatorPubkey, isSigner: true, isWritable: true },
      { pubkey: notePda, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  };
}

export function buildRedeemSolCapsuleIx({
  seedHex,
  notePda,
  recipientPubkey,
  programId = MAINNET_PROGRAM_ID,
}) {
  const seed = fromHex(seedHex, 32, "seedHex");
  const noteBytes = decodeBase58(notePda, 32);
  const recBytes = decodeBase58(recipientPubkey, 32);
  decodeBase58(programId, 32);
  if (notePda === recipientPubkey) {
    throw new CapsuleError("DUPLICATE_ACCOUNT", "recipientPubkey cannot equal notePda");
  }
  const { sk, commitment } = wotsKeygenPure(seed);
  const sig688 = wotsSignPure(sk, noteBytes, recBytes);
  seed.fill(0);
  sk.fill(0);

  if (!wotsVerifyPure(commitment, noteBytes, recBytes, sig688)) {
    throw new CapsuleError("SIGN_SELF_CHECK_FAILED", "WOTS+ self-check failed");
  }

  const data = new Uint8Array(1 + WOTS_SIG_LEN);
  data[0] = IX_REDEEM_CASH_NOTE;
  data.set(sig688, 1);

  return {
    programId,
    keys: [
      { pubkey: notePda, isSigner: false, isWritable: true },
      { pubkey: recipientPubkey, isSigner: false, isWritable: true },
    ],
    data,
    commitmentHex: toHex(commitment),
  };
}

export function buildReclaimSolCapsuleIx({
  notePda,
  creatorPubkey,
  programId = MAINNET_PROGRAM_ID,
}) {
  decodeBase58(notePda, 32);
  decodeBase58(creatorPubkey, 32);
  decodeBase58(programId, 32);
  if (notePda === creatorPubkey) {
    throw new CapsuleError("DUPLICATE_ACCOUNT", "creatorPubkey cannot equal notePda");
  }
  return {
    programId,
    keys: [
      { pubkey: notePda, isSigner: false, isWritable: true },
      { pubkey: creatorPubkey, isSigner: true, isWritable: true },
    ],
    data: new Uint8Array([IX_RECLAIM_CASH_NOTE]),
  };
}

export function encodeCapsuleFragment({ seedHex, notePda, network = "mainnet", programId = MAINNET_PROGRAM_ID }) {
  if (!ALLOWED_NETWORKS.includes(network)) {
    throw new CapsuleError("INVALID_NETWORK", `Unsupported network: ${network}`);
  }
  fromHex(seedHex, 32, "seedHex");
  decodeBase58(notePda, 32);
  decodeBase58(programId, 32);
  const payload = JSON.stringify({ v: 1, s: seedHex, p: notePda, n: network, g: programId });
  return `#capsule=${toBase64Url(te.encode(payload))}`;
}

export function decodeCapsuleFragment(hashStr) {
  if (typeof hashStr !== "string") throw new CapsuleError("INVALID_FRAGMENT", "Expected fragment string");
  const m = hashStr.match(/#?capsule=([A-Za-z0-9_-]+)/);
  if (!m) throw new CapsuleError("INVALID_FRAGMENT", "Missing #capsule= payload");
  let obj;
  try {
    obj = JSON.parse(td.decode(fromBase64Url(m[1])));
  } catch {
    throw new CapsuleError("INVALID_FRAGMENT", "Malformed JSON inside #capsule= fragment");
  }
  if (!obj || typeof obj !== "object" || obj.v !== 1) {
    throw new CapsuleError("UNSUPPORTED_VERSION", `Unsupported capsule version ${obj?.v}`);
  }
  if (!ALLOWED_NETWORKS.includes(obj.n)) {
    throw new CapsuleError("INVALID_NETWORK", `Unsupported capsule network: ${obj.n}`);
  }
  fromHex(obj.s, 32, "seedHex");
  decodeBase58(obj.p, 32);
  decodeBase58(obj.g, 32);
  return { seedHex: obj.s, notePda: obj.p, network: obj.n, programId: obj.g };
}
