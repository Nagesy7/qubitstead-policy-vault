/* QubitStead Crypto-Agile Messaging Core (v2) — Features #1 PQ Messages (QSPQM2) & #2 Dead-Drop Notes (QSDD02).
   Zero-dependency Node + Browser: accepts injected KEM/signer/scrypt adapters (e.g. @noble/post-quantum + @noble/hashes).
   Supports ML-KEM-768, ML-KEM-1024, and X-Wing (hybrid X25519 + ML-KEM-768),
   agile PQ signatures (Falcon-512, ML-DSA-44, ML-DSA-65) via pq-verifier-registry.mjs (QS-AGILE:v1 preimages),
   bounded scrypt for QSDD02 passphrase mode, optional .qbs encrypted attachment binding,
   and 100% backward-compatible v1 (QSPQM1 / QSDD01) parsing.
   Developer-reviewed, not independently audited. No network calls. */

import { getScheme, buildAgilePreimage } from "./pq-verifier-registry.mjs";

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });

export const MAGIC_MSG_V1 = te.encode("QSPQM1\0\0");
export const MAGIC_MSG_V2 = te.encode("QSPQM2\0\0");
export const MAGIC_DD_V1 = te.encode("QSDD01\0\0");
export const MAGIC_DD_V2 = te.encode("QSDD02\0\0");

export const MSG_ARMOR = "QBTSTD PQ MESSAGE";
export const DD_ARMOR = "QBTSTD DEAD DROP";
export const DD_FRAGMENT_PREFIX = "dd=";
export const DD_MAX_B64_CHARS = 32 * 1024;
export const DD_WARN_B64_CHARS = 4 * 1024;
export const MAX_PLAINTEXT = 64 * 1024;
export const MAX_QBS_ATTACHMENT_BYTES = 16 * 1024 * 1024; // 16 MiB .qbs attachment cap for .qdrop files

export const NONCE_LEN = 12;
export const TAG_LEN = 16;
export const MSG_ID_LEN = 16;
export const SALT_LEN = 16;
export const LINK_KEY_LEN = 32;

export const DD_MODE = Object.freeze({ RECIPIENT: 1, RECIPIENT_SIGNED: 2, LINK: 3, PASSPHRASE: 4 });

export const KEM_PROFILES = Object.freeze({
  1: Object.freeze({ kemId: 1, name: "ml-kem-768", label: "ML-KEM-768 (FIPS 203)", pkBytes: 1184, ctBytes: 1088, ssBytes: 32 }),
  2: Object.freeze({ kemId: 2, name: "ml-kem-1024", label: "ML-KEM-1024 (FIPS 203)", pkBytes: 1568, ctBytes: 1568, ssBytes: 32 }),
  3: Object.freeze({ kemId: 3, name: "x-wing", label: "X-Wing (X25519 + ML-KEM-768)", pkBytes: 1216, ctBytes: 1120, ssBytes: 32 }),
});

export function resolveKemProfile(idOrName = "ml-kem-1024") {
  if (typeof idOrName === "number" && KEM_PROFILES[idOrName]) return KEM_PROFILES[idOrName];
  const s = String(idOrName || "").trim().toLowerCase();
  for (const p of Object.values(KEM_PROFILES)) {
    if (p.name === s || String(p.kemId) === s) return p;
  }
  throw new PQMessagingError("KEM", "unsupported KEM profile (allowed: ml-kem-768, ml-kem-1024, x-wing)");
}

export const AGILE_MSG_SIGNERS = Object.freeze(["falcon-512", "ml-dsa-44", "ml-dsa-65"]);

export function resolveMsgSignScheme(idOrName = "falcon-512") {
  const s = getScheme(idOrName);
  if (!s || !s.pqSafe || s.deprecated || !AGILE_MSG_SIGNERS.includes(s.algId)) {
    throw new PQMessagingError("SIGNER", "unsupported signing scheme (allowed: falcon-512, ml-dsa-44, ml-dsa-65)");
  }
  return s;
}

// Bounded scrypt parameters (aligned with QubitSafe .qbs security floor)
export const MIN_SCRYPT_N = 16384;
export const MAX_SCRYPT_N = 1048576;
export const MAX_SCRYPT_R = 16;
export const MAX_SCRYPT_P = 4;
export const MAX_SCRYPT_MEMORY = 128 * 1024 * 1024;
export const DEFAULT_SCRYPT_PARAMS = Object.freeze({ N: 32768, r: 8, p: 1 });

export function validateScryptParams(N, r, p) {
  if (!Number.isInteger(N) || N < MIN_SCRYPT_N || N > MAX_SCRYPT_N || (N & (N - 1)) !== 0) {
    throw new PQMessagingError("KDF", `scrypt N must be a power of 2 in [${MIN_SCRYPT_N}, ${MAX_SCRYPT_N}]`);
  }
  if (!Number.isInteger(r) || r < 1 || r > MAX_SCRYPT_R) {
    throw new PQMessagingError("KDF", `scrypt r must be in [1, ${MAX_SCRYPT_R}]`);
  }
  if (!Number.isInteger(p) || p < 1 || p > MAX_SCRYPT_P) {
    throw new PQMessagingError("KDF", `scrypt p must be in [1, ${MAX_SCRYPT_P}]`);
  }
  if (128 * N * r > MAX_SCRYPT_MEMORY) {
    throw new PQMessagingError("KDF", "scrypt memory exceeds 128 MiB safety cap");
  }
}

export const DOMAIN_V2 = Object.freeze({
  MSG_SIG: "QBTSTD:PQ-MSG:SIG:v2",
  MSG_AEAD: "QBTSTD:PQ-MSG:AEAD:v2\n",
  DD_AEAD: "QBTSTD:DEADDROP:AEAD:v2\n",
  DD_SIG: "QBTSTD:DEADDROP:SIG:v2",
  DD_LINK: "QBTSTD:DEADDROP:LINKKEY:v2\n",
  DD_PASS: "QBTSTD:DEADDROP:SCRYPT:v2\n",
});

export class PQMessagingError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "PQMessagingError";
    this.code = code;
  }
}

function wipe(...arrs) {
  for (const a of arrs) if (a && ArrayBuffer.isView(a) && typeof a.fill === "function") a.fill(0);
}
function concat(...parts) {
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
function eq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
function u16be(n) { return new Uint8Array([(n >>> 8) & 255, n & 255]); }
function u32be(n) { return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]); }
function u64be(n) {
  const v = BigInt(n);
  if (v < 0n || v > 0xffffffffffffffffn) throw new PQMessagingError("RANGE", "u64 out of range");
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) out[i] = Number((v >> BigInt((7 - i) * 8)) & 255n);
  return out;
}
function readU16(b, o) { return (b[o] << 8) | b[o + 1]; }
function readU32(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }
function readU64(b, o) {
  let v = 0n;
  for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(b[o + i]);
  return v;
}
function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}
function nowSec() { return Math.floor(Date.now() / 1000); }

export function b64uEncode(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  let s = "";
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) s += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str)) throw new PQMessagingError("B64", "invalid base64url");
  const out =
    typeof Buffer !== "undefined"
      ? new Uint8Array(Buffer.from(str.replace(/-/g, "+").replace(/_/g, "/"), "base64"))
      : (() => {
          let s = str.replace(/-/g, "+").replace(/_/g, "/");
          while (s.length % 4) s += "=";
          const bin = atob(s);
          const u = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
          return u;
        })();
  if (b64uEncode(out) !== str) throw new PQMessagingError("B64", "non-canonical base64url");
  return out;
}

async function sha256(...parts) {
  const buf = await globalThis.crypto.subtle.digest("SHA-256", concat(...parts));
  return new Uint8Array(buf);
}

async function hkdfSha256(ikm, salt, info, len = 32) {
  const key = await globalThis.crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: typeof info === "string" ? te.encode(info) : info },
    key,
    len * 8,
  );
  return new Uint8Array(bits);
}

async function aesGcmEncrypt(rawKey, nonce, aad, plaintext) {
  const k = await globalThis.crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt"]);
  return new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, k, plaintext));
}

async function aesGcmDecrypt(rawKey, nonce, aad, ciphertext) {
  const k = await globalThis.crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
  try {
    return new Uint8Array(await globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, k, ciphertext));
  } catch {
    throw new PQMessagingError("DECRYPT", "TAMPERED / INVALID: AES-256-GCM authentication failed");
  }
}

export function armor(label, wire) {
  const b64 = b64uEncode(wire);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

export function unarmor(text, label) {
  const re = new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`);
  const m = String(text || "").match(re);
  if (!m) throw new PQMessagingError("ARMOR", `missing ${label} armor block`);
  return b64uDecode(m[1].replace(/\s+/g, ""));
}

// ---------- #1 PQ Messages v2 (QSPQM2) ----------
// Wire: MAGIC_MSG_V2(8) | kemId(1) | kemCt(kem.ctBytes) | nonce(12) | ciphertext
// AAD:  DOMAIN_V2.MSG_AEAD | kemId(1) | sha256(recipientKemPk)(32) | kemCt | nonce
// Inner: signerVerifierId(1) | senderPkLen(u16) | senderPk | sigLen(u16) | sig | ts(u64) | msgId(16) | plaintext

export async function encryptSignMessageV2({
  recipientKemPk,
  kemProfile = "ml-kem-1024",
  sender,
  signerAlgId = "falcon-512",
  plaintext,
  timestamp,
  msgId,
  kemAdapter,
  signAdapter,
}) {
  const kem = resolveKemProfile(kemProfile);
  const signScheme = resolveMsgSignScheme(signerAlgId);
  if (!(recipientKemPk instanceof Uint8Array) || recipientKemPk.length !== kem.pkBytes) {
    throw new PQMessagingError("LEN", `recipient ${kem.label} public key must be ${kem.pkBytes} bytes`);
  }
  if (!sender || !(sender.pk instanceof Uint8Array) || sender.pk.length !== signScheme.pkBytes || !(sender.sk instanceof Uint8Array)) {
    throw new PQMessagingError("KEY", `sender ${(signScheme.label || signScheme.algId)} keypair is required`);
  }
  const pt = typeof plaintext === "string" ? te.encode(plaintext) : plaintext;
  if (pt.length > MAX_PLAINTEXT) throw new PQMessagingError("SIZE", "message exceeds 64 KiB cap");
  if (!kemAdapter || typeof kemAdapter.encapsulate !== "function") throw new PQMessagingError("ADAPTER", "kemAdapter.encapsulate is required");
  if (!signAdapter || typeof signAdapter.sign !== "function") throw new PQMessagingError("ADAPTER", "signAdapter.sign is required");

  const ts = timestamp ?? nowSec();
  const id = msgId ?? randomBytes(MSG_ID_LEN);
  let ss, key, inner;
  try {
    const enc = await kemAdapter.encapsulate(kem.name, recipientKemPk);
    const kemCt = enc.cipherText;
    ss = enc.sharedSecret;
    if (kemCt.length !== kem.ctBytes) throw new PQMessagingError("LEN", `KEM ciphertext must be ${kem.ctBytes} bytes`);

    const rHash = await sha256(recipientKemPk);
    const sHash = await sha256(sender.pk);
    const sigPreimage = buildAgilePreimage(DOMAIN_V2.MSG_SIG, signScheme,
      concat(new Uint8Array([kem.kemId]), rHash, sHash, u64be(ts), id, pt),
    );
    const sig = await signAdapter.sign(signScheme.algId, sigPreimage, sender.sk);
    const nonce = randomBytes(NONCE_LEN);
    const salt = await sha256(new Uint8Array([kem.kemId]), kemCt, recipientKemPk);
    key = await hkdfSha256(ss, salt, DOMAIN_V2.MSG_AEAD, 32);
    wipe(salt);

    const aad = concat(te.encode(DOMAIN_V2.MSG_AEAD), new Uint8Array([kem.kemId]), rHash, kemCt, nonce);
    inner = concat(
      new Uint8Array([signScheme.verifierId]),
      u16be(sender.pk.length),
      sender.pk,
      u16be(sig.length),
      sig,
      u64be(ts),
      id,
      pt,
    );
    const ct = await aesGcmEncrypt(key, nonce, aad, inner);
    const wire = concat(MAGIC_MSG_V2, new Uint8Array([kem.kemId]), kemCt, nonce, ct);
    return { wire, armored: armor(MSG_ARMOR, wire), kemId: kem.kemId, kemName: kem.name, algId: signScheme.algId };
  } finally {
    wipe(ss, key, inner);
  }
}

export function parseMessageWireV2(wire) {
  if (!(wire instanceof Uint8Array) || wire.length < 9) throw new PQMessagingError("LEN", "message wire too short");
  if (!eq(wire.subarray(0, 8), MAGIC_MSG_V2)) throw new PQMessagingError("MAGIC", "not a QSPQM2 envelope");
  const kem = resolveKemProfile(wire[8]);
  const headerLen = 9 + kem.ctBytes + NONCE_LEN;
  if (wire.length < headerLen + TAG_LEN) throw new PQMessagingError("LEN", "truncated QSPQM2 envelope");
  return {
    version: 2,
    kem,
    kemCt: wire.subarray(9, 9 + kem.ctBytes),
    nonce: wire.subarray(9 + kem.ctBytes, headerLen),
    ct: wire.subarray(headerLen),
  };
}

export async function decryptVerifyMessageV2({ envelope, recipient, kemAdapter, verifyAdapter }) {
  const wire = typeof envelope === "string" ? unarmor(envelope, MSG_ARMOR) : envelope;
  const { kem, kemCt, nonce, ct } = parseMessageWireV2(wire);
  if (!recipient || !(recipient.kemPk instanceof Uint8Array) || recipient.kemPk.length !== kem.pkBytes) {
    throw new PQMessagingError("LEN", `recipient ${kem.label} public key must be ${kem.pkBytes} bytes`);
  }
  if (!kemAdapter || typeof kemAdapter.decapsulate !== "function") throw new PQMessagingError("ADAPTER", "kemAdapter.decapsulate is required");
  if (!verifyAdapter || typeof verifyAdapter.verify !== "function") throw new PQMessagingError("ADAPTER", "verifyAdapter.verify is required");

  let ss, key, inner;
  try {
    ss = await kemAdapter.decapsulate(kem.name, kemCt, recipient.kemSk);
    const salt = await sha256(new Uint8Array([kem.kemId]), kemCt, recipient.kemPk);
    key = await hkdfSha256(ss, salt, DOMAIN_V2.MSG_AEAD, 32);
    wipe(salt);
    const rHash = await sha256(recipient.kemPk);
    const aad = concat(te.encode(DOMAIN_V2.MSG_AEAD), new Uint8Array([kem.kemId]), rHash, kemCt, nonce);
    inner = await aesGcmDecrypt(key, nonce, aad, ct);

    if (inner.length < 1 + 2 + 2 + 8 + MSG_ID_LEN) throw new PQMessagingError("INNER", "TAMPERED / INVALID: inner payload too short");
    const signScheme = resolveMsgSignScheme(inner[0]);
    const pkLen = readU16(inner, 1);
    if (pkLen !== signScheme.pkBytes || 3 + pkLen + 2 > inner.length) {
      throw new PQMessagingError("INNER", "TAMPERED / INVALID: bad sender public key length");
    }
    const senderPk = inner.slice(3, 3 + pkLen);
    const sigLen = readU16(inner, 3 + pkLen);
    const sigStart = 3 + pkLen + 2;
    const sigEnd = sigStart + sigLen;
    if (sigLen < signScheme.sigBytesMin || sigLen > signScheme.sigBytesMax || sigEnd + 8 + MSG_ID_LEN > inner.length) {
      throw new PQMessagingError("INNER", "TAMPERED / INVALID: bad signature length");
    }
    const sig = inner.slice(sigStart, sigEnd);
    const ts = readU64(inner, sigEnd);
    const msgId = inner.slice(sigEnd + 8, sigEnd + 8 + MSG_ID_LEN);
    const pt = inner.slice(sigEnd + 8 + MSG_ID_LEN);

    const sHash = await sha256(senderPk);
    const sigPreimage = buildAgilePreimage(DOMAIN_V2.MSG_SIG, signScheme,
      concat(new Uint8Array([kem.kemId]), rHash, sHash, u64be(ts), msgId, pt),
    );
    const ok = (await verifyAdapter.verify(signScheme.algId, sig, sigPreimage, senderPk)) === true;
    if (!ok) throw new PQMessagingError("SIG", `TAMPERED / INVALID: ${(signScheme.label || signScheme.algId)} sender signature did not verify`);
    return {
      version: 2,
      kemName: kem.name,
      algId: signScheme.algId,
      algorithm: (signScheme.label || signScheme.algId),
      plaintextBytes: pt,
      plaintext: td.decode(pt),
      timestamp: Number(ts),
      msgId,
      senderPk,
      senderPkSha256: Array.from(sHash, (b) => b.toString(16).padStart(2, "0")).join(""),
    };
  } finally {
    wipe(ss, key, inner);
  }
}

// ---------- #2 Dead-Drop Notes v2 (QSDD02: Agile KEM + Agile Signer + Bounded scrypt + .qbs Attachment) ----------
// Header (authenticated as AAD):
//   MAGIC_DD_V2(8) | mode(1) | expiry(u64) |
//   [RECIPIENT / RECIPIENT_SIGNED]: kemId(1) | kemCt(kem.ctBytes)
//   [LINK]:                         (empty)
//   [PASSPHRASE]:                   scryptN(u32) | scryptR(u16) | scryptP(u16) | salt(16)
//   followed by nonce(12) | ciphertext
// Optional .qbs attachment metadata is authenticated inside inner payload:
//   attFlag(1): 0 = none, 1 = attNameLen(u16) | attNameUtf8 | attSha256(32) | attSize(u64)

function encodeAttachmentMeta(qbsAttachment) {
  if (!qbsAttachment) return new Uint8Array([0]);
  if (!(qbsAttachment.bytes instanceof Uint8Array) || qbsAttachment.bytes.length === 0) {
    throw new PQMessagingError("ATT", "qbsAttachment.bytes must be non-empty Uint8Array");
  }
  if (qbsAttachment.bytes.length > MAX_QBS_ATTACHMENT_BYTES) {
    throw new PQMessagingError("ATT", "qbsAttachment exceeds 16 MiB cap");
  }
  const safeName = String(qbsAttachment.name || "vault-attachment.qbs")
    .replace(/[^A-Za-z0-9._-]/g, "_")
    .slice(0, 128);
  const nameBytes = te.encode(safeName);
  return { safeName, nameBytes, size: qbsAttachment.bytes.length };
}

export async function sealDeadDropV2({
  mode,
  plaintext,
  expiry = 0,
  recipientKemPk,
  kemProfile = "ml-kem-1024",
  sender = null,
  signerAlgId = "falcon-512",
  passphrase = "",
  scryptParams = DEFAULT_SCRYPT_PARAMS,
  qbsAttachment = null,
  timestamp,
  msgId,
  kemAdapter,
  signAdapter,
  scryptAdapter,
}) {
  const pt = typeof plaintext === "string" ? te.encode(plaintext) : plaintext;
  if (pt.length > MAX_PLAINTEXT) throw new PQMessagingError("SIZE", "note exceeds 64 KiB cap");
  const exp = expiry ? Math.floor(Number(expiry)) : 0;
  if (exp < 0 || !Number.isFinite(exp)) throw new PQMessagingError("EXPIRY", "invalid expiry");
  const ts = timestamp ?? nowSec();
  const id = msgId ?? randomBytes(MSG_ID_LEN);

  let attMetaBytes = new Uint8Array([0]);
  let attOut = null;
  if (qbsAttachment) {
    const info = encodeAttachmentMeta(qbsAttachment);
    const attSha = await sha256(qbsAttachment.bytes);
    attMetaBytes = concat(new Uint8Array([1]), u16be(info.nameBytes.length), info.nameBytes, attSha, u64be(info.size));
    attOut = {
      name: info.safeName,
      size: info.size,
      sha256Hex: Array.from(attSha, (b) => b.toString(16).padStart(2, "0")).join(""),
      bytes: qbsAttachment.bytes,
    };
  }

  let header, key, linkKeyBytes = null, ss, dk, inner;
  const nonce = randomBytes(NONCE_LEN);
  try {
    if (mode === DD_MODE.RECIPIENT || mode === DD_MODE.RECIPIENT_SIGNED) {
      const kem = resolveKemProfile(kemProfile);
      if (!(recipientKemPk instanceof Uint8Array) || recipientKemPk.length !== kem.pkBytes) {
        throw new PQMessagingError("LEN", `recipient ${kem.label} public key must be ${kem.pkBytes} bytes`);
      }
      const enc = await kemAdapter.encapsulate(kem.name, recipientKemPk);
      const kemCt = enc.cipherText;
      ss = enc.sharedSecret;
      header = concat(MAGIC_DD_V2, new Uint8Array([mode]), u64be(exp), new Uint8Array([kem.kemId]), kemCt);
      const salt = await sha256(new Uint8Array([kem.kemId]), kemCt, recipientKemPk);
      key = await hkdfSha256(ss, salt, DOMAIN_V2.DD_AEAD, 32);
      wipe(salt);

      if (mode === DD_MODE.RECIPIENT_SIGNED) {
        const signScheme = resolveMsgSignScheme(signerAlgId);
        if (!sender || !(sender.pk instanceof Uint8Array) || sender.pk.length !== signScheme.pkBytes) {
          throw new PQMessagingError("KEY", `sender ${(signScheme.label || signScheme.algId)} keypair is required`);
        }
        const rHash = await sha256(recipientKemPk);
        const sHash = await sha256(sender.pk);
        const sigPreimage = buildAgilePreimage(DOMAIN_V2.DD_SIG, signScheme,
          concat(new Uint8Array([kem.kemId]), rHash, sHash, u64be(ts), id, u64be(exp), attMetaBytes, pt),
        );
        const sig = await signAdapter.sign(signScheme.algId, sigPreimage, sender.sk);
        inner = concat(
          new Uint8Array([1, signScheme.verifierId]),
          u64be(ts),
          id,
          u16be(sender.pk.length),
          sender.pk,
          u16be(sig.length),
          sig,
          attMetaBytes,
          pt,
        );
      } else {
        inner = concat(new Uint8Array([0]), u64be(ts), id, attMetaBytes, pt);
      }
    } else if (mode === DD_MODE.LINK) {
      linkKeyBytes = randomBytes(LINK_KEY_LEN);
      header = concat(MAGIC_DD_V2, new Uint8Array([mode]), u64be(exp));
      key = await hkdfSha256(linkKeyBytes, await sha256(header), DOMAIN_V2.DD_LINK, 32);
      inner = concat(u64be(ts), id, attMetaBytes, pt);
    } else if (mode === DD_MODE.PASSPHRASE) {
      if (typeof passphrase !== "string" || passphrase.length < 10) {
        throw new PQMessagingError("PASS", "passphrase must be at least 10 characters");
      }
      const { N, r, p } = scryptParams || DEFAULT_SCRYPT_PARAMS;
      validateScryptParams(N, r, p);
      if (typeof scryptAdapter !== "function") throw new PQMessagingError("ADAPTER", "scryptAdapter function is required");
      const salt = randomBytes(SALT_LEN);
      header = concat(MAGIC_DD_V2, new Uint8Array([mode]), u64be(exp), u32be(N), u16be(r), u16be(p), salt);
      const pwBytes = te.encode(passphrase.normalize("NFKC"));
      try {
        dk = await scryptAdapter(pwBytes, salt, { N, r, p, dkLen: 32 });
      } finally {
        wipe(pwBytes);
      }
      key = await hkdfSha256(dk, await sha256(header), DOMAIN_V2.DD_PASS, 32);
      inner = concat(u64be(ts), id, attMetaBytes, pt);
    } else {
      throw new PQMessagingError("MODE", "unsupported dead-drop mode");
    }

    const aad = concat(header, nonce);
    const ct = await aesGcmEncrypt(key, nonce, aad, inner);
    const wire = concat(header, nonce, ct);
    let fileText = armor(DD_ARMOR, wire);
    if (linkKeyBytes) fileText += "Link-Key: " + b64uEncode(linkKeyBytes) + "\n";
    if (attOut) {
      fileText += `Qbs-Attachment-Name: ${attOut.name}\n`;
      fileText += `Qbs-Attachment-Sha256: ${attOut.sha256Hex}\n`;
      fileText += `Qbs-Attachment: ${b64uEncode(attOut.bytes)}\n`;
    }
    return { wire, linkKeyBytes, fileText, attachment: attOut };
  } finally {
    wipe(ss, dk, key, inner);
  }
}

export function parseDeadDropV2(wire) {
  if (!(wire instanceof Uint8Array) || wire.length < 17) throw new PQMessagingError("LEN", "dead-drop wire too short");
  if (!eq(wire.subarray(0, 8), MAGIC_DD_V2)) throw new PQMessagingError("MAGIC", "not a QSDD02 dead-drop");
  const mode = wire[8];
  const expiry = Number(readU64(wire, 9));
  let pos = 17;
  let kem = null, kemCt = null, scrypt = null;
  if (mode === DD_MODE.RECIPIENT || mode === DD_MODE.RECIPIENT_SIGNED) {
    kem = resolveKemProfile(wire[pos]);
    pos += 1;
    if (wire.length < pos + kem.ctBytes + NONCE_LEN + TAG_LEN) throw new PQMessagingError("LEN", "truncated recipient dead-drop");
    kemCt = wire.subarray(pos, pos + kem.ctBytes);
    pos += kem.ctBytes;
  } else if (mode === DD_MODE.PASSPHRASE) {
    if (wire.length < pos + 8 + SALT_LEN + NONCE_LEN + TAG_LEN) throw new PQMessagingError("LEN", "truncated passphrase dead-drop");
    const N = readU32(wire, pos);
    const r = readU16(wire, pos + 4);
    const p = readU16(wire, pos + 6);
    validateScryptParams(N, r, p);
    const salt = wire.subarray(pos + 8, pos + 8 + SALT_LEN);
    scrypt = { N, r, p, salt };
    pos += 8 + SALT_LEN;
  } else if (mode !== DD_MODE.LINK) {
    throw new PQMessagingError("MODE", "unknown QSDD02 mode " + mode);
  }
  const header = wire.subarray(0, pos);
  const nonce = wire.subarray(pos, pos + NONCE_LEN);
  const ct = wire.subarray(pos + NONCE_LEN);
  if (ct.length < TAG_LEN) throw new PQMessagingError("LEN", "truncated ciphertext");
  return { version: 2, mode, expiry, kem, kemCt, scrypt, header, nonce, ct };
}

export function parseDeadDropFileV2(text) {
  const wire = unarmor(text, DD_ARMOR);
  const p = parseDeadDropV2(wire);
  const lk = String(text).match(/Link-Key:\s*([A-Za-z0-9_-]+)/);
  const linkKeyBytes = lk ? b64uDecode(lk[1]) : null;
  const attMatch = String(text).match(/Qbs-Attachment:\s*([A-Za-z0-9_-]+)/);
  let attBytes = null;
  if (attMatch) {
    const maxB64Len = Math.ceil((MAX_QBS_ATTACHMENT_BYTES * 4) / 3) + 4;
    if (attMatch[1].length > maxB64Len) {
      throw new PQMessagingError("LEN", "Qbs-Attachment exceeds 16 MiB cap");
    }
    attBytes = b64uDecode(attMatch[1]);
    if (attBytes.length > MAX_QBS_ATTACHMENT_BYTES) {
      throw new PQMessagingError("LEN", "Qbs-Attachment exceeds 16 MiB cap");
    }
  }
  return { ...p, wire, linkKeyBytes, qbsAttachmentBytes: attBytes };
}

export async function openDeadDropV2({
  wire,
  fileText,
  recipient = null,
  linkKeyBytes = null,
  passphrase = "",
  qbsAttachmentBytes = null,
  now = nowSec(),
  kemAdapter,
  verifyAdapter,
  scryptAdapter,
}) {
  let parsed;
  if (fileText) {
    parsed = parseDeadDropFileV2(fileText);
    wire = parsed.wire;
    if (!linkKeyBytes && parsed.linkKeyBytes) linkKeyBytes = parsed.linkKeyBytes;
    if (!qbsAttachmentBytes && parsed.qbsAttachmentBytes) qbsAttachmentBytes = parsed.qbsAttachmentBytes;
  } else {
    parsed = parseDeadDropV2(wire);
  }
  if (parsed.expiry > 0 && now > parsed.expiry) {
    throw new PQMessagingError("EXPIRED", "dead-drop expired at unix " + parsed.expiry);
  }

  let ss, dk, key, inner;
  try {
    if (parsed.mode === DD_MODE.RECIPIENT || parsed.mode === DD_MODE.RECIPIENT_SIGNED) {
      if (!recipient || !(recipient.kemPk instanceof Uint8Array) || recipient.kemPk.length !== parsed.kem.pkBytes) {
        throw new PQMessagingError("LEN", `recipient ${parsed.kem.label} keypair required`);
      }
      ss = await kemAdapter.decapsulate(parsed.kem.name, parsed.kemCt, recipient.kemSk);
      const salt = await sha256(new Uint8Array([parsed.kem.kemId]), parsed.kemCt, recipient.kemPk);
      key = await hkdfSha256(ss, salt, DOMAIN_V2.DD_AEAD, 32);
      wipe(salt);
    } else if (parsed.mode === DD_MODE.LINK) {
      if (!(linkKeyBytes instanceof Uint8Array) || linkKeyBytes.length !== LINK_KEY_LEN) {
        throw new PQMessagingError("NEED_LINKKEY", "32-byte linkKeyBytes required");
      }
      key = await hkdfSha256(linkKeyBytes, await sha256(parsed.header), DOMAIN_V2.DD_LINK, 32);
    } else if (parsed.mode === DD_MODE.PASSPHRASE) {
      const pwBytes = te.encode(String(passphrase).normalize("NFKC"));
      try {
        dk = await scryptAdapter(pwBytes, parsed.scrypt.salt, { N: parsed.scrypt.N, r: parsed.scrypt.r, p: parsed.scrypt.p, dkLen: 32 });
      } finally {
        wipe(pwBytes);
      }
      key = await hkdfSha256(dk, await sha256(parsed.header), DOMAIN_V2.DD_PASS, 32);
    }

    inner = await aesGcmDecrypt(key, parsed.nonce, concat(parsed.header, parsed.nonce), parsed.ct);
    const need = (n, label) => {
      if (pos + n > inner.length) throw new PQMessagingError("INNER", "TAMPERED / INVALID: truncated inner " + label);
    };
    let pos = 0;
    let signed = false, signScheme = null, senderPk = null, sig = null;
    let ts, id;
    if (parsed.mode === DD_MODE.RECIPIENT || parsed.mode === DD_MODE.RECIPIENT_SIGNED) {
      need(1, "flags");
      const flags = inner[pos++];
      signed = flags === 1;
      if (signed !== (parsed.mode === DD_MODE.RECIPIENT_SIGNED)) {
        throw new PQMessagingError("INNER", "TAMPERED / INVALID: mode/flag mismatch");
      }
      if (signed) {
        need(1, "signScheme");
        signScheme = resolveMsgSignScheme(inner[pos++]);
      }
      need(8 + MSG_ID_LEN, "ts/id");
      ts = readU64(inner, pos); pos += 8;
      id = inner.slice(pos, pos + MSG_ID_LEN); pos += MSG_ID_LEN;
      if (signed) {
        need(2, "pkLen");
        const pkLen = readU16(inner, pos); pos += 2;
        if (pkLen !== signScheme.pkBytes) throw new PQMessagingError("INNER", "bad sender pk length");
        need(pkLen + 2, "senderPk/sigLen");
        senderPk = inner.slice(pos, pos + pkLen); pos += pkLen;
        const sigLen = readU16(inner, pos); pos += 2;
        if (sigLen < signScheme.sigBytesMin || sigLen > signScheme.sigBytesMax) {
          throw new PQMessagingError("INNER", "TAMPERED / INVALID: bad signature length");
        }
        need(sigLen, "sig");
        sig = inner.slice(pos, pos + sigLen); pos += sigLen;
      }
    } else {
      need(8 + MSG_ID_LEN, "ts/id");
      ts = readU64(inner, pos); pos += 8;
      id = inner.slice(pos, pos + MSG_ID_LEN); pos += MSG_ID_LEN;
    }

    const attStart = pos;
    need(1, "attFlag");
    const attFlag = inner[pos++];
    let attachment = null;
    if (attFlag === 1) {
      need(2, "attNameLen");
      const nameLen = readU16(inner, pos); pos += 2;
      need(nameLen + 32 + 8, "attMeta");
      const attName = td.decode(inner.subarray(pos, pos + nameLen)); pos += nameLen;
      const attSha = inner.slice(pos, pos + 32); pos += 32;
      const attSize = Number(readU64(inner, pos)); pos += 8;
      if (!(qbsAttachmentBytes instanceof Uint8Array)) {
        throw new PQMessagingError("ATT", "note carries a bound .qbs attachment that is missing");
      }
      if (qbsAttachmentBytes.length > MAX_QBS_ATTACHMENT_BYTES || attSize > MAX_QBS_ATTACHMENT_BYTES) {
        throw new PQMessagingError("LEN", "Qbs-Attachment exceeds 16 MiB cap");
      }
      if (qbsAttachmentBytes.length !== attSize) {
        throw new PQMessagingError("ATT", "TAMPERED / INVALID: .qbs attachment size mismatch");
      }
      const actualSha = await sha256(qbsAttachmentBytes);
      if (!eq(actualSha, attSha)) {
        throw new PQMessagingError("ATT", "TAMPERED / INVALID: .qbs attachment SHA-256 mismatch");
      }
      attachment = {
        name: attName,
        size: attSize,
        sha256Hex: Array.from(attSha, (b) => b.toString(16).padStart(2, "0")).join(""),
        bytes: qbsAttachmentBytes,
      };
    } else if (attFlag !== 0) {
      throw new PQMessagingError("INNER", "invalid attachment flag");
    }
    const attMetaBytes = inner.subarray(attStart, pos);
    const pt = inner.slice(pos);

    let senderPkSha256 = null;
    if (signed) {
      const rHash = await sha256(recipient.kemPk);
      const sHash = await sha256(senderPk);
      const sigPreimage = buildAgilePreimage(DOMAIN_V2.DD_SIG, signScheme,
        concat(new Uint8Array([parsed.kem.kemId]), rHash, sHash, u64be(ts), id, u64be(parsed.expiry), attMetaBytes, pt),
      );
      const ok = (await verifyAdapter.verify(signScheme.algId, sig, sigPreimage, senderPk)) === true;
      if (!ok) throw new PQMessagingError("SIG", `TAMPERED / INVALID: ${(signScheme.label || signScheme.algId)} sender signature failed`);
      senderPkSha256 = Array.from(sHash, (b) => b.toString(16).padStart(2, "0")).join("");
    }

    return {
      version: 2,
      mode: parsed.mode,
      expiry: parsed.expiry,
      kemName: parsed.kem ? parsed.kem.name : null,
      algId: signScheme ? signScheme.algId : null,
      plaintextBytes: pt,
      plaintext: td.decode(pt),
      timestamp: Number(ts),
      msgId: id,
      senderPkSha256,
      attachment,
    };
  } finally {
    wipe(ss, dk, key, inner);
  }
}
