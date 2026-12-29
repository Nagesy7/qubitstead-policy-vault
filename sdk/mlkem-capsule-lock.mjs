/**
 * QubitStead ML-KEM-1024 (NIST FIPS 203) Client-Side Recipient Encryption
 * Locks Collapse Cash Note (#note=) and QubitStead Capsule (#capsule=) payloads
 * directly to a recipient's 1,568-byte ML-KEM-1024 encapsulation key.
 *
 * Works identically in modern browsers (WebCrypto) and Node 18+.
 * $0 SOL, zero on-chain changes — compatible with immutable Mainnet v1.2 & Devnet v2.0.
 */
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { decodeBase58 } from "./agent-guard.mjs";

export const MLKEM1024_DOMAIN = "QS-MLKEM1024-v1";
export const MLKEM1024_EK_LEN = 1568;
export const MLKEM1024_DK_LEN = 3168;
export const MLKEM1024_CT_LEN = 1568;
export const MLKEM1024_SS_LEN = 32;
export const MLKEM1024_Q = 3329;
export const ENVELOPE_VERSION = 1;
export const IV_LEN = 12;

export const QR_DENSITY_WARNING =
  "ML-KEM-1024 recipient-locked links (~2,150+ base64url chars) are designed for digital links and Capsules; avoid printing as a single QR bill (near QR Version 40 density).";

export class MlKemLockError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "MlKemLockError";
    this.code = code;
  }
}

const subtle = globalThis.crypto?.subtle;
const getRandomValues = (arr) => globalThis.crypto.getRandomValues(arr);
const te = new TextEncoder();
const td = new TextDecoder();

function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function toBase64Url(bytes) {
  if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64url");
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(str, label = "base64url") {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new MlKemLockError("INVALID_ENCODING", `Malformed ${label}`);
  }
  if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(str, "base64url"));
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toNotePda32(notePda) {
  if (typeof notePda === "string") return decodeBase58(notePda, 32);
  if (notePda instanceof Uint8Array && notePda.length === 32) return notePda;
  throw new MlKemLockError("INVALID_NOTE_PDA", "notePda must be a base58 Solana address or 32-byte Uint8Array");
}

/**
 * NIST FIPS 203 §7.2 Encapsulation Key Validation:
 * Verifies length == 1568 bytes AND every 12-bit coefficient in ek[0..1536] is strictly < 3329.
 */
export function validateMlKem1024PublicKey(ek) {
  if (!(ek instanceof Uint8Array) || ek.length !== MLKEM1024_EK_LEN) {
    throw new MlKemLockError("INVALID_EK_LEN", `ML-KEM-1024 encapsulation key must be ${MLKEM1024_EK_LEN} bytes`);
  }
  // 1536 bytes = 512 pairs of 12-bit coefficients (1024 total coefficients for k=4, n=256)
  for (let i = 0; i < 1536; i += 3) {
    const b0 = ek[i];
    const b1 = ek[i + 1];
    const b2 = ek[i + 2];
    const c0 = b0 | ((b1 & 0x0f) << 8);
    const c1 = (b1 >> 4) | (b2 << 4);
    if (c0 >= MLKEM1024_Q || c1 >= MLKEM1024_Q) {
      throw new MlKemLockError(
        "INVALID_EK_MODULUS",
        `FIPS 203 §7.2 violation: encapsulation key coefficient >= ${MLKEM1024_Q} at byte offset ${i}`
      );
    }
  }
  return true;
}

/** Generate a fresh NIST FIPS 203 ML-KEM-1024 recipient keypair. */
export function generateRecipientKeypair(seed64 = undefined) {
  const kp = seed64 ? ml_kem1024.keygen(seed64) : ml_kem1024.keygen();
  validateMlKem1024PublicKey(kp.publicKey);
  return {
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    publicKeyB64Url: toBase64Url(kp.publicKey),
  };
}

async function deriveBoundAesKey(sharedSecret32, notePda32, kemCt) {
  const ctHash = new Uint8Array(await subtle.digest("SHA-256", kemCt));
  const binding = concatBytes(te.encode(MLKEM1024_DOMAIN), notePda32, ctHash);
  const ikm = await subtle.importKey("raw", sharedSecret32, "HKDF", false, ["deriveKey"]);
  const aesKey = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: notePda32, info: binding },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  return { aesKey, binding };
}

/**
 * Lock a Cash Note or Capsule plaintext payload to a recipient's ML-KEM-1024 public key.
 * Envelope binary layout: version(1B=1) || iv(12B) || kemCt(1568B) || aesGcmCiphertext+Tag(>=16B).
 */
export async function lockPayloadForRecipient({ plaintext, recipientPublicKey, notePda }) {
  const ek =
    typeof recipientPublicKey === "string"
      ? fromBase64Url(recipientPublicKey, "recipientPublicKey")
      : recipientPublicKey;
  validateMlKem1024PublicKey(ek);
  const notePda32 = toNotePda32(notePda);
  const ptBytes = typeof plaintext === "string" ? te.encode(plaintext) : new Uint8Array(plaintext);
  if (ptBytes.length === 0) throw new MlKemLockError("EMPTY_PLAINTEXT", "plaintext cannot be empty");

  const { cipherText: kemCt, sharedSecret } = ml_kem1024.encapsulate(ek);
  const iv = getRandomValues(new Uint8Array(IV_LEN));
  try {
    const { aesKey, binding } = await deriveBoundAesKey(sharedSecret, notePda32, kemCt);
    const aeadCt = new Uint8Array(
      await subtle.encrypt({ name: "AES-GCM", iv, additionalData: binding }, aesKey, ptBytes)
    );
    const envelope = concatBytes(new Uint8Array([ENVELOPE_VERSION]), iv, kemCt, aeadCt);
    const encoded = toBase64Url(envelope);
    return {
      schema: MLKEM1024_DOMAIN,
      fragment: `#pqnote=${encoded}`,
      encoded,
      envelopeBytes: envelope,
      isQrPrintable: false,
      qrWarning: QR_DENSITY_WARNING,
    };
  } finally {
    sharedSecret.fill(0);
  }
}

/**
 * Unlock a recipient-encrypted Cash Note or Capsule payload using the recipient's ML-KEM-1024 secret key.
 * Fails closed on tampered ciphertext, wrong recipient key, or moved notePda (AAD mismatch).
 */
export async function unlockPayloadForRecipient({ fragmentOrEncoded, recipientSecretKey, notePda }) {
  const dk =
    typeof recipientSecretKey === "string"
      ? fromBase64Url(recipientSecretKey, "recipientSecretKey")
      : recipientSecretKey;
  if (!(dk instanceof Uint8Array) || dk.length !== MLKEM1024_DK_LEN) {
    throw new MlKemLockError("INVALID_DK_LEN", `ML-KEM-1024 decapsulation key must be ${MLKEM1024_DK_LEN} bytes`);
  }
  const notePda32 = toNotePda32(notePda);

  const rawStr = typeof fragmentOrEncoded === "string"
    ? fragmentOrEncoded.replace(/^#?pqnote=/, "")
    : null;
  const env = rawStr !== null ? fromBase64Url(rawStr, "pqnote") : new Uint8Array(fragmentOrEncoded);
  const minLen = 1 + IV_LEN + MLKEM1024_CT_LEN + 16;
  if (env.length < minLen) {
    throw new MlKemLockError("MALFORMED_ENVELOPE", `Envelope too short (${env.length} < ${minLen})`);
  }
  if (env[0] !== ENVELOPE_VERSION) {
    throw new MlKemLockError("UNSUPPORTED_VERSION", `Unsupported envelope version ${env[0]}`);
  }

  const iv = env.subarray(1, 1 + IV_LEN);
  const kemCt = env.subarray(1 + IV_LEN, 1 + IV_LEN + MLKEM1024_CT_LEN);
  const aeadCt = env.subarray(1 + IV_LEN + MLKEM1024_CT_LEN);

  const sharedSecret = ml_kem1024.decapsulate(kemCt, dk);
  try {
    const { aesKey, binding } = await deriveBoundAesKey(sharedSecret, notePda32, kemCt);
    let ptBuf;
    try {
      ptBuf = await subtle.decrypt({ name: "AES-GCM", iv, additionalData: binding }, aesKey, aeadCt);
    } catch {
      throw new MlKemLockError("DECRYPT_FAILED", "ML-KEM-1024 unlock failed (wrong key, tampered ciphertext, or wrong notePda)");
    }
    const plaintextBytes = new Uint8Array(ptBuf);
    return {
      plaintextBytes,
      plaintext: td.decode(plaintextBytes),
    };
  } finally {
    sharedSecret.fill(0);
  }
}
