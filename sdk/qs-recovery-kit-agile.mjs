/**
 * QubitStead Crypto-Agility Core — qs-recovery-kit-agile.mjs (r2)
 * KDF-agile and cipher-agile encrypted Recovery Kit envelope (`qs-recovery-kit-v3`)
 * with full backward compatibility for live `/simple-vault` `qs-recovery-kit-v2` files.
 * Pure WebCrypto + standard btoa/atob (zero Node Buffer, zero innerHTML, zero plaintext persistence).
 */

import { scryptAsync } from "./pq-backup-scrypt.bundle.mjs";

const TE = new TextEncoder();
const TD = new TextDecoder();
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export const SUPPORTED_KDFS = Object.freeze({
  "pbkdf2-hmac-sha256": Object.freeze({ minIterations: 600_000, maxIterations: 5_000_000, saltBytes: 16 }),
  // Bounded memory-hard scrypt: N = 2^logN with logN 15..20, r = 8, p = 1.
  "scrypt": Object.freeze({ minLogN: 15, maxLogN: 20, defaultLogN: 15, r: 8, p: 1, saltBytes: 16 }),
});

export const SUPPORTED_CIPHERS = Object.freeze({
  "aes-256-gcm": Object.freeze({ ivBytes: 12, keyBits: 256 }),
});

function b64e(u8) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < u8.length; i += chunk) {
    bin += String.fromCharCode(...u8.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function b64d(s) {
  if (typeof s !== "string" || s.length === 0 || s.length % 4 === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) {
    throw new Error("Invalid base64");
  }
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function base58Decode(str) {
  if (typeof str !== "string" || str.length === 0) throw new Error("Empty base58 string");
  let lz = 0;
  while (lz < str.length && str[lz] === "1") lz++;
  const bytes = [];
  for (let i = lz; i < str.length; i++) {
    const val = B58.indexOf(str[i]);
    if (val < 0) throw new Error("Invalid base58 character");
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) { bytes.push(carry & 0xff); carry >>= 8; }
  }
  const out = new Uint8Array(lz + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[lz + i] = bytes[bytes.length - 1 - i];
  return out;
}

function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

async function importAesKey(raw32) {
  return crypto.subtle.importKey("raw", raw32, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function deriveAesKey(passphrase, kdfSpec, salt) {
  if (typeof passphrase !== "string" || passphrase.length === 0) throw new Error("Passphrase required");
  const cfg = Object.hasOwn(SUPPORTED_KDFS, kdfSpec.id) ? SUPPORTED_KDFS[kdfSpec.id] : null;
  if (!cfg) throw new Error(`Unsupported KDF: ${kdfSpec.id}`);
  if (salt.length < cfg.saltBytes) throw new Error("Salt too short");
  const norm = passphrase.normalize("NFKC");
  const passBytes = TE.encode(norm);
  try {
    return await deriveAesKeyFromBytes(passBytes, kdfSpec, salt);
  } finally {
    passBytes.fill(0);
  }
}

async function deriveAesKeyFromBytes(passBytes, kdfSpec, salt) {
  const cfg = Object.hasOwn(SUPPORTED_KDFS, kdfSpec.id) ? SUPPORTED_KDFS[kdfSpec.id] : null;
  if (!cfg) throw new Error(`Unsupported KDF: ${kdfSpec.id}`);
  if (kdfSpec.id === "scrypt") {
    const logN = kdfSpec.logN;
    if (!Number.isInteger(logN) || logN < cfg.minLogN || logN > cfg.maxLogN) {
      throw new Error(`scrypt logN out of safe bounds (${cfg.minLogN}..${cfg.maxLogN})`);
    }
    if ((kdfSpec.r ?? cfg.r) !== cfg.r || (kdfSpec.p ?? cfg.p) !== cfg.p) throw new Error("Unsupported scrypt r/p (expected r=8, p=1)");
    const raw = new Uint8Array(await scryptAsync(passBytes, salt, { N: 2 ** logN, r: cfg.r, p: cfg.p, dkLen: 32, maxmem: 2 ** 32 }));
    try { return await importAesKey(raw); } finally { raw.fill(0); }
  }
  if (!Number.isInteger(kdfSpec.iterations) || kdfSpec.iterations < cfg.minIterations || kdfSpec.iterations > cfg.maxIterations) {
    throw new Error(`KDF iterations out of safe bounds (${cfg.minIterations}..${cfg.maxIterations})`);
  }
  const baseKey = await crypto.subtle.importKey("raw", passBytes, "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: kdfSpec.iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/** Vault-bound AAD suffix: present programId/vaultAddress are authenticated, so swapping either in the JSON fails decryption. */
function vaultBindingSuffix(binding) {
  if (!binding) return "";
  const pid = binding.programId, va = binding.vaultAddress;
  const hasPid = pid !== undefined && pid !== null && pid !== "";
  const hasVa = va !== undefined && va !== null && va !== "";
  if (!hasPid && !hasVa) return "";
  if (!hasPid || !hasVa) throw new Error("Recovery kit binding requires both programId and vaultAddress");
  return `|programId=${String(pid)}|vaultAddress=${String(va)}`;
}

function kdfCostLabel(kdf) {
  return kdf.id === "scrypt" ? `logN=${kdf.logN}|r=${kdf.r}|p=${kdf.p}` : String(kdf.iterations);
}

export async function sealRecoveryKitAgile(payloadObj, passphrase, opts = {}) {
  if (typeof passphrase !== "string" || passphrase.length < 10) {
    throw new Error("Passphrase must be at least 10 characters");
  }
  const kdfId = opts.kdfId || "pbkdf2-hmac-sha256";
  const cipherId = opts.cipherId || "aes-256-gcm";
  const kdfCfg = Object.hasOwn(SUPPORTED_KDFS, kdfId) ? SUPPORTED_KDFS[kdfId] : null;
  const cipherCfg = Object.hasOwn(SUPPORTED_CIPHERS, cipherId) ? SUPPORTED_CIPHERS[cipherId] : null;
  if (!kdfCfg) throw new Error(`Unsupported KDF: ${kdfId}`);
  if (!cipherCfg) throw new Error(`Unsupported cipher: ${cipherId}`);
  const salt = crypto.getRandomValues(new Uint8Array(kdfCfg.saltBytes));
  const iv = crypto.getRandomValues(new Uint8Array(cipherCfg.ivBytes));
  let kdf;
  if (kdfId === "scrypt") {
    const logN = opts.logN ?? kdfCfg.defaultLogN;
    kdf = { id: kdfId, logN, r: kdfCfg.r, p: kdfCfg.p, saltB64: b64e(salt) };
  } else {
    const iterations = opts.iterations ?? kdfCfg.minIterations;
    kdf = { id: kdfId, iterations, saltB64: b64e(salt) };
  }
  const cipher = { id: cipherId, ivB64: b64e(iv) };
  const binding = opts.binding;
  const aad = TE.encode(`qs-recovery-kit-v3|${kdf.id}|${kdfCostLabel(kdf)}|${cipher.id}|${kdf.saltB64}|${cipher.ivB64}` + vaultBindingSuffix(binding));

  const key = await deriveAesKey(passphrase, kdf, salt);
  const pt = TE.encode(JSON.stringify(payloadObj));
  let ct;
  try {
    ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, pt));
  } finally {
    pt.fill(0);
  }
  return { schema: "qs-recovery-kit-v3", kdf, cipher, ciphertextB64: b64e(ct) };
}

export async function openRecoveryKitAgile(envelope, passphrase) {
  if (!envelope || typeof envelope !== "object") throw new Error("Invalid recovery kit object");
  if (typeof passphrase !== "string" || passphrase.length === 0) throw new Error("Passphrase required");

  if (envelope.schema === "qs-recovery-kit-v3") {
    const { kdf, cipher, ciphertextB64 } = envelope;
    const binding = envelope;
    if (!kdf || !cipher || !Object.hasOwn(SUPPORTED_CIPHERS, cipher.id)) throw new Error("Unsupported or missing KDF/cipher");
    const salt = b64d(kdf.saltB64);
    const iv = b64d(cipher.ivB64);
    if (iv.length !== SUPPORTED_CIPHERS[cipher.id].ivBytes) throw new Error("Invalid IV length");
    const aad = TE.encode(`qs-recovery-kit-v3|${kdf.id}|${kdfCostLabel(kdf)}|${cipher.id}|${kdf.saltB64}|${cipher.ivB64}` + vaultBindingSuffix(binding));
    const key = await deriveAesKey(passphrase, kdf, salt);
    const pt = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, b64d(ciphertextB64)));
    try { return JSON.parse(TD.decode(pt)); } finally { pt.fill(0); }
  }

  // Backward-compatible live /simple-vault qs-recovery-kit-v2 (supports both format & schema tags + encryption.* + AAD)
  if (envelope.schema === "qs-recovery-kit-v2" || envelope.format === "qs-recovery-kit-v2") {
    const enc = envelope.encryption || envelope;
    const kdf = { id: "pbkdf2-hmac-sha256", iterations: enc.iterations ?? envelope.kdf?.iterations ?? 600_000 };
    const salt = b64d(enc.saltB64 || envelope.kdf?.saltB64);
    const iv = b64d(enc.ivB64);
    if (iv.length !== 12) throw new Error("Invalid v2 IV length (expected 12 bytes)");
    const key = await deriveAesKey(passphrase, kdf, salt);
    const decryptParams = { name: "AES-GCM", iv };
    if (envelope.programId && envelope.vaultAddress) {
      decryptParams.additionalData = concatBytes(
        TE.encode("QBTSTD:SIMPLE-RECOVERY:v2:"),
        TE.encode(String(envelope.programId)),
        base58Decode(String(envelope.vaultAddress))
      );
    }
    const pt = new Uint8Array(await crypto.subtle.decrypt(decryptParams, key, b64d(enc.ciphertextB64)));
    try { return JSON.parse(TD.decode(pt)); } finally { pt.fill(0); }
  }

  throw new Error(`Unsupported recovery kit schema: ${envelope.schema || envelope.format}`);
}
