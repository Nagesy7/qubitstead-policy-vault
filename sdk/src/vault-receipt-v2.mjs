/* QubitStead Wave 7.18 — QBTSTD:VAULT-RECEIPT:v2 signed vault receipt + trusted-issuer verifier.
   v1 (QBTSTD:VAULT-RECEIPT:v1) is unchanged and lives in freeqdex-core.mjs.
   v2 adds a FALCON-512 (NIST FN-DSA) signature and the signer's public key.
   A valid signature is only trusted when the signer key is on the caller's pinned trusted-signer list.
   Zero network, zero storage. Signature backend is injected, or @noble/post-quantum is loaded if installed.
   Developer-reviewed, not independently audited. */

import {
  looksLikeSecretValue,
  containsSecretKey,
  validateRecoveryClusterIsolation,
  isValidSolanaAddress32,
} from "./freeqdex-core.mjs";

export const VAULT_RECEIPT_V2_DOMAIN = "QBTSTD:VAULT-RECEIPT:v2";
export const VAULT_RECEIPT_V2_SIG_ALG = "falcon-512";
export const VAULT_RECEIPT_V2_VERDICTS = Object.freeze({
  VALID_TRUSTED: "VALID_TRUSTED",
  VALID_UNKNOWN_SIGNER: "VALID_UNKNOWN_SIGNER",
  INVALID: "INVALID",
});

export const VAULT_RECEIPT_V2_ALLOWED_KEYS = Object.freeze([
  "domain", "cluster", "programId", "elfSha256", "vaultAddress", "vaultAuthPda", "scheme",
  "pqPubkeyHashHex", "rpcUrl", "createdAtSec", "programLabel", "containsPrivateKeys", "receiptSha256",
  "amountLamports", "sigAlg", "signerPublicKeyHex", "signatureHex",
]);
const ALLOWED = new Set(VAULT_RECEIPT_V2_ALLOWED_KEYS);
const SCHEMES = new Set(["falcon-512", "ml-dsa-44", "ml-dsa-65", "xmss-wots-plus"]);
const FALCON512_PK_BYTES = 897;
// Structural floor only (1-byte header + 40-byte nonce + >=1 byte body). Compressed FALCON-512 signatures vary in length, so verify() decides validity.
const FALCON512_SIG_MIN = 42;
const FALCON512_SIG_MAX = 752;
const te = new TextEncoder();

const invalid = (reason) => ({ verdict: "INVALID", trusted: false, reason });

function hexToBytes(h) {
  if (typeof h !== "string" || h.length % 2 !== 0 || !/^[0-9a-f]*$/.test(h)) return null;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function bytesToHex(b) {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}
async function sha256Hex(text) {
  const d = await crypto.subtle.digest("SHA-256", te.encode(text));
  return bytesToHex(new Uint8Array(d));
}

/** Canonical JSON of the receipt fields covered by receiptSha256 (fixed key order, signature excluded). */
export function canonicalVaultReceiptV2Payload(r) {
  return JSON.stringify({
    domain: VAULT_RECEIPT_V2_DOMAIN,
    cluster: r.cluster,
    programId: r.programId,
    elfSha256: r.elfSha256 ?? null,
    vaultAddress: r.vaultAddress,
    vaultAuthPda: r.vaultAuthPda ?? null,
    scheme: r.scheme,
    pqPubkeyHashHex: r.pqPubkeyHashHex,
    rpcUrl: r.rpcUrl,
    createdAtSec: r.createdAtSec,
    programLabel: r.programLabel,
    amountLamports: r.amountLamports,
    sigAlg: VAULT_RECEIPT_V2_SIG_ALG,
    signerPublicKeyHex: r.signerPublicKeyHex,
  });
}

/** Bytes the issuer signs: domain string, NUL, canonical payload. */
export function vaultReceiptV2SigningBytes(r) {
  const body = te.encode(canonicalVaultReceiptV2Payload(r));
  const head = te.encode(VAULT_RECEIPT_V2_DOMAIN + "\0");
  const out = new Uint8Array(head.length + body.length);
  out.set(head, 0);
  out.set(body, head.length);
  return out;
}

async function loadFalcon512(backend) {
  if (backend && backend.falcon512) return backend.falcon512;
  if (backend && typeof backend.verify === "function") return backend;
  try {
    const m = await import("@noble/post-quantum/falcon.js");
    return m.falcon512;
  } catch {
    return null;
  }
}

function normalizeFields(input) {
  const cluster = String(input.cluster ?? "").trim();
  const programId = String(input.programId ?? "").trim();
  return {
    cluster,
    programId,
    elfSha256: input.elfSha256 ?? null,
    vaultAddress: String(input.vaultAddress ?? "").trim(),
    vaultAuthPda: input.vaultAuthPda ? String(input.vaultAuthPda).trim() : null,
    scheme: String(input.scheme ?? "").trim().toLowerCase(),
    pqPubkeyHashHex: String(input.pqPubkeyHashHex ?? "").trim().toLowerCase(),
    rpcUrl: String(input.rpcUrl ?? "").trim(),
    createdAtSec: Math.floor(Number(input.createdAtSec)),
    amountLamports: typeof input.amountLamports === "string" ? input.amountLamports : null,
    sigAlg: VAULT_RECEIPT_V2_SIG_ALG,
    signerPublicKeyHex: String(input.signerPublicKeyHex ?? "").trim().toLowerCase(),
  };
}

/**
 * Build and sign a v2 receipt. issuerSecretKeyHex is used only in memory and never written into the receipt.
 */
export async function buildVaultReceiptV2(input = {}, { issuerSecretKeyHex, issuerPublicKeyHex, backend } = {}) {
  const f = normalizeFields({ ...input, signerPublicKeyHex: issuerPublicKeyHex });
  const iso = validateRecoveryClusterIsolation({ cluster: f.cluster, programId: f.programId, rpcUrl: f.rpcUrl, vaultAddress: f.vaultAddress });
  if (!iso.ok) throw new Error(iso.errors.join(" "));
  f.elfSha256 = iso.programInfo?.elfSha256 ?? null;
  // Always derived from the pinned program, never caller-supplied, and covered by the signature.
  f.programLabel = iso.programInfo?.label || "Policy-Vault";
  if (!isValidSolanaAddress32(f.vaultAddress)) throw new Error("vaultAddress must be a 32-byte Base58 Solana address.");
  if (f.vaultAuthPda && !isValidSolanaAddress32(f.vaultAuthPda)) throw new Error("vaultAuthPda must be a 32-byte Base58 Solana address.");
  if (!SCHEMES.has(f.scheme)) throw new Error("Unsupported PQ scheme.");
  if (!/^[0-9a-f]{64}$/.test(f.pqPubkeyHashHex)) throw new Error("pqPubkeyHashHex must be 64 lowercase hex chars.");
  if (!Number.isFinite(f.createdAtSec) || f.createdAtSec <= 0) throw new Error("createdAtSec must be a positive Unix timestamp.");
  if (f.amountLamports === null || !/^(0|[1-9][0-9]{0,19})$/.test(f.amountLamports) || BigInt(f.amountLamports) > (1n << 64n) - 1n) {
    throw new Error("amountLamports must be a decimal u64 string.");
  }
  const pk = hexToBytes(f.signerPublicKeyHex);
  if (!pk || pk.length !== FALCON512_PK_BYTES) throw new Error("issuerPublicKeyHex must be a 897-byte FALCON-512 public key in lowercase hex.");
  const sk = hexToBytes(String(issuerSecretKeyHex ?? "").trim().toLowerCase());
  if (!sk || sk.length !== 1281) throw new Error("issuerSecretKeyHex must be a 1281-byte FALCON-512 secret key in hex.");
  const falcon = await loadFalcon512(backend);
  if (!falcon || typeof falcon.sign !== "function") throw new Error("No FALCON-512 signing backend available.");
  const sig = await falcon.sign(vaultReceiptV2SigningBytes(f), sk);
  sk.fill(0);
  const receiptSha256 = await sha256Hex(canonicalVaultReceiptV2Payload(f));
  return {
    domain: VAULT_RECEIPT_V2_DOMAIN,
    cluster: f.cluster,
    programId: f.programId,
    elfSha256: f.elfSha256,
    vaultAddress: f.vaultAddress,
    vaultAuthPda: f.vaultAuthPda,
    scheme: f.scheme,
    pqPubkeyHashHex: f.pqPubkeyHashHex,
    rpcUrl: f.rpcUrl,
    createdAtSec: f.createdAtSec,
    programLabel: f.programLabel,
    containsPrivateKeys: false,
    receiptSha256,
    amountLamports: f.amountLamports,
    sigAlg: VAULT_RECEIPT_V2_SIG_ALG,
    signerPublicKeyHex: f.signerPublicKeyHex,
    signatureHex: bytesToHex(sig instanceof Uint8Array ? sig : new Uint8Array(sig)),
  };
}

/**
 * Verify a v2 receipt. Returns exactly one verdict:
 *   VALID_TRUSTED         signature valid AND signer key is on trustedSigners
 *   VALID_UNKNOWN_SIGNER  signature valid BUT signer key is not pinned (never treated as trusted)
 *   INVALID               anything else (fail closed)
 * trustedSigners: array of pinned FALCON-512 issuer public keys (lowercase hex). Required; missing => INVALID.
 * expectedCluster: optional; when given, the receipt cluster must equal it.
 */
/**
 * Backend requirement: pass { backend } with a FALCON-512 verify(), or install the optional peer dependency
 * @noble/post-quantum. Without either, every receipt fails closed to INVALID (requires a FALCON-512 backend).
 */
export async function verifyVaultReceiptV2(receipt, { trustedSigners, expectedCluster, backend } = {}) {
  try {
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) return invalid("Receipt must be a JSON object.");
    if (!Array.isArray(trustedSigners)) return invalid("A pinned trusted-signer key list is required.");
    const pinned = new Set();
    for (const k of trustedSigners) {
      const t = typeof k === "string" ? k.trim().toLowerCase() : "";
      const b = hexToBytes(t);
      if (!b || b.length !== FALCON512_PK_BYTES) return invalid("Trusted-signer list contains an invalid FALCON-512 public key.");
      pinned.add(t);
    }
    const unknown = Object.keys(receipt).filter((k) => !ALLOWED.has(k));
    if (unknown.length) return invalid("Unknown receipt field(s) outside the QBTSTD:VAULT-RECEIPT:v2 schema.");
    for (const k of VAULT_RECEIPT_V2_ALLOWED_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(receipt, k)) return invalid("Missing receipt field: " + k);
    }
    if (containsSecretKey(receipt) || Object.values(receipt).some((v) => looksLikeSecretValue(v))) {
      return invalid("Secret-looking value inside receipt JSON.");
    }
    if (receipt.domain !== VAULT_RECEIPT_V2_DOMAIN) return invalid("Invalid domain: expected " + VAULT_RECEIPT_V2_DOMAIN + ".");
    if (receipt.containsPrivateKeys !== false) return invalid("containsPrivateKeys must be false.");
    if (receipt.sigAlg !== VAULT_RECEIPT_V2_SIG_ALG) return invalid("sigAlg must be falcon-512.");
    if (expectedCluster !== undefined && receipt.cluster !== expectedCluster) return invalid("Receipt cluster does not match the expected cluster.");
    for (const k of ["cluster", "programId", "vaultAddress", "scheme", "pqPubkeyHashHex", "rpcUrl", "amountLamports", "signerPublicKeyHex", "signatureHex", "receiptSha256"]) {
      if (typeof receipt[k] !== "string") return invalid("Field " + k + " must be a string.");
    }
    if (!(receipt.vaultAuthPda === null || typeof receipt.vaultAuthPda === "string")) return invalid("vaultAuthPda must be a string or null.");
    if (!(receipt.elfSha256 === null || typeof receipt.elfSha256 === "string")) return invalid("elfSha256 must be a string or null.");
    if (typeof receipt.programLabel !== "string") return invalid("programLabel must be a string.");
    if (!Number.isSafeInteger(receipt.createdAtSec) || receipt.createdAtSec <= 0) return invalid("Invalid createdAtSec.");

    const iso = validateRecoveryClusterIsolation({
      cluster: receipt.cluster, programId: receipt.programId, rpcUrl: receipt.rpcUrl, vaultAddress: receipt.vaultAddress,
    });
    if (!iso.ok) return invalid("Cluster / program / RPC isolation check failed: " + iso.errors.join(" "));
    if (!isValidSolanaAddress32(receipt.vaultAddress)) return invalid("Invalid vaultAddress.");
    if (receipt.vaultAuthPda && !isValidSolanaAddress32(receipt.vaultAuthPda)) return invalid("Invalid vaultAuthPda.");
    if (!SCHEMES.has(receipt.scheme)) return invalid("Unsupported PQ scheme.");
    if (!/^[0-9a-f]{64}$/.test(receipt.pqPubkeyHashHex)) return invalid("Invalid pqPubkeyHashHex.");
    // programLabel is display text: it must equal the label derived from the pinned program, never issuer-chosen.
    const expectedLabel = iso.programInfo?.label || "Policy-Vault";
    if (receipt.programLabel !== expectedLabel) return invalid("programLabel does not match the pinned program's label.");
    const expectedElf = iso.programInfo?.elfSha256 ?? null;
    if (expectedElf && receipt.elfSha256 !== expectedElf) return invalid("Pinned ELF SHA-256 mismatch.");
    if (!/^(0|[1-9][0-9]{0,19})$/.test(receipt.amountLamports) || BigInt(receipt.amountLamports) > (1n << 64n) - 1n) {
      return invalid("Invalid amountLamports.");
    }
    const pk = hexToBytes(receipt.signerPublicKeyHex);
    if (!pk || pk.length !== FALCON512_PK_BYTES) return invalid("signerPublicKeyHex must be a 897-byte FALCON-512 public key in lowercase hex.");
    const sig = hexToBytes(receipt.signatureHex);
    if (!sig || sig.length < FALCON512_SIG_MIN || sig.length > FALCON512_SIG_MAX) return invalid("signatureHex is missing, truncated, or malformed.");

    const computed = await sha256Hex(canonicalVaultReceiptV2Payload(receipt));
    if (receipt.receiptSha256 !== computed) return invalid("receiptSha256 does not match the canonical payload.");

    const falcon = await loadFalcon512(backend);
    if (!falcon || typeof falcon.verify !== "function") return invalid("No FALCON-512 verification backend available.");
    let ok = false;
    try {
      ok = (await falcon.verify(sig, vaultReceiptV2SigningBytes(receipt), pk)) === true;
    } catch {
      ok = false;
    }
    if (!ok) return invalid("FALCON-512 signature does not verify for this signer key and receipt.");
    if (pinned.has(receipt.signerPublicKeyHex)) {
      return { verdict: "VALID_TRUSTED", trusted: true, reason: "Signature valid and signer key is pinned as trusted." };
    }
    return { verdict: "VALID_UNKNOWN_SIGNER", trusted: false, reason: "Signature valid, but the signer key is not on the pinned trusted-signer list." };
  } catch {
    return invalid("Verification failed closed.");
  }
}
