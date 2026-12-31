/**
 * QubitStead Solana V2 ML-DSA-44 signer and verifier (SIMD-0759 typed signers).
 *
 * Signs and verifies the message bytes of a V2 transaction: ML-DSA-44 (FIPS 204)
 * with the 32-byte typed-signer address as the context, Ed25519 over the same bytes.
 * Signing is deterministic (FIPS 204 deterministic variant), so a re-signed
 * transaction can be compared byte for byte with a known wire.
 *
 * Crypto-agile: signature slots are dispatched by their scheme tag, and the
 * ML-DSA-44 sizes come from pq-verifier-registry.mjs.
 * Uses @noble/post-quantum and @noble/curves (optional peer dependencies).
 * Developer-reviewed, not independently audited.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import {
  decodeSolanaTransaction,
  deriveMldsa44Address,
  encodeSolanaTransaction,
  base58Encode,
} from "./solana-v2-decoder.mjs";
import { getScheme } from "./pq-verifier-registry.mjs";
import { isOnEd25519Curve } from "../scripts/ed25519-curve.mjs";

const ML_DSA_44 = getScheme("ml-dsa-44");
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export const SIGNATURE_SCHEME_ED25519 = 0;
export const SIGNATURE_SCHEME_ML_DSA_44 = 1;

function base58Decode(str) {
  if (typeof str !== "string" || str.length === 0) throw new Error("Empty base58 string");
  let leading = 0;
  while (leading < str.length && str[leading] === "1") leading++;
  const bytes = [];
  for (let i = leading; i < str.length; i++) {
    const val = B58.indexOf(str[i]);
    if (val < 0) throw new Error("Invalid base58 character");
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  const out = new Uint8Array(leading + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[leading + bytes.length - 1 - i] = bytes[i];
  return out;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error("Invalid hex string");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** ML-DSA-44 keypair from a 32-byte seed, with its canonical SIMD-0759 typed-signer address. */
export function mldsa44KeypairFromSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error("ML-DSA-44 seed must be 32 bytes");
  const { publicKey, secretKey } = ml_dsa44.keygen(seed);
  for (let bump = 255; bump >= 0; bump--) {
    const addressBytes = deriveMldsa44Address(publicKey, bump);
    if (!isOnEd25519Curve(addressBytes)) {
      return { scheme: "ml-dsa-44", algId: ML_DSA_44.algId, verifierId: ML_DSA_44.verifierId, publicKey, secretKey, bump, addressBytes, address: base58Encode(addressBytes) };
    }
  }
  throw new Error("Unable to find an off-curve typed-signer bump");
}

/** Ed25519 keypair from a 32-byte seed. The address is the public key. */
export function ed25519KeypairFromSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");
  const secretKey = new Uint8Array(seed);
  const publicKey = ed25519.getPublicKey(secretKey);
  return { scheme: "ed25519", secretKey, publicKey, addressBytes: publicKey, address: base58Encode(publicKey) };
}

/** Deterministic ML-DSA-44 signature over V2 message bytes, context = signer address. */
export function signMldsa44Message(messageBytes, secretKey, signerAddressBytes) {
  if (!(signerAddressBytes instanceof Uint8Array) || signerAddressBytes.length !== 32) throw new Error("Signer address must be 32 bytes");
  return ml_dsa44.sign(messageBytes, secretKey, { context: signerAddressBytes, extraEntropy: false });
}

export function verifyMldsa44Message(signature, messageBytes, publicKey, signerAddressBytes) {
  try {
    return ml_dsa44.verify(signature, messageBytes, publicKey, { context: signerAddressBytes });
  } catch {
    return false;
  }
}

/**
 * Verify every signature slot of a serialized V2 transaction.
 * Returns { valid, format, bytes, signers, schemes, roundTrip, reason? }.
 * A decode error is reported as valid: false with decoded: false, never as a pass.
 */
export function verifyTransactionV2(wireBytes, opts = {}) {
  let decoded;
  try {
    decoded = decodeSolanaTransaction(wireBytes, opts);
  } catch (err) {
    return { valid: false, decoded: false, reason: err instanceof Error ? err.message : String(err) };
  }
  if (decoded.format !== "v2") return { valid: false, decoded: true, reason: "Not a V2 transaction" };
  const wire = wireBytes instanceof Uint8Array ? wireBytes : null;
  let roundTrip = false;
  try {
    const again = encodeSolanaTransaction(decoded, opts);
    roundTrip = wire !== null && bytesEqual(again, wire);
  } catch (err) {
    return { valid: false, decoded: true, reason: `Round trip failed: ${err.message}` };
  }
  if (!roundTrip) return { valid: false, decoded: true, roundTrip, reason: "Wire round-trip bytes differ" };
  const schemes = [];
  for (let i = 0; i < decoded.signatures.length; i++) {
    const slot = decoded.signatures[i];
    const addr = base58Decode(decoded.addresses[i]);
    schemes.push(slot.scheme);
    if (slot.scheme === "ed25519") {
      let ok = false;
      try { ok = ed25519.verify(slot.signature, decoded.signedBytes, addr); } catch { ok = false; }
      if (!ok) return { valid: false, decoded: true, roundTrip, reason: `Ed25519 verification failed for signer ${i}` };
    } else if (slot.scheme === "ml-dsa-44") {
      if (slot.publicKey.length !== ML_DSA_44.pkBytes || slot.signature.length !== ML_DSA_44.sigBytes) {
        return { valid: false, decoded: true, roundTrip, reason: "Invalid ML-DSA-44 key or signature length" };
      }
      if (!bytesEqual(deriveMldsa44Address(slot.publicKey, slot.bump), addr)) {
        return { valid: false, decoded: true, roundTrip, reason: `ML-DSA-44 signer ${i} key does not match its address` };
      }
      if (!verifyMldsa44Message(slot.signature, decoded.signedBytes, slot.publicKey, addr)) {
        return { valid: false, decoded: true, roundTrip, reason: `ML-DSA-44 verification failed for signer ${i}` };
      }
    } else {
      return { valid: false, decoded: true, roundTrip, reason: `Unknown scheme ${slot.scheme}` };
    }
  }
  return { valid: true, decoded: true, format: "v2", bytes: decoded.wireBytes, signers: decoded.signatures.length, schemes, roundTrip };
}

/**
 * Sign a V2 transaction's message again with the given keypairs, one per required signer,
 * in signer order. Returns the re-serialised wire bytes.
 * Each keypair's address must equal the signer address in that slot.
 */
export function resignTransactionV2(wireBytes, keypairs, opts = {}) {
  const decoded = decodeSolanaTransaction(wireBytes, opts);
  if (decoded.format !== "v2") throw new Error("Not a V2 transaction");
  if (!Array.isArray(keypairs) || keypairs.length !== decoded.signatures.length) {
    throw new Error("Expected one keypair per required signer");
  }
  const signatures = decoded.signatures.map((slot, i) => {
    const kp = keypairs[i];
    const addr = base58Decode(decoded.addresses[i]);
    if (!kp || kp.scheme !== slot.scheme) throw new Error(`Signer ${i} scheme mismatch`);
    if (!bytesEqual(kp.addressBytes, addr)) throw new Error(`Signer ${i} key does not match the signer address`);
    if (slot.scheme === "ed25519") {
      return { ...slot, signature: ed25519.sign(decoded.signedBytes, kp.secretKey) };
    }
    if (kp.bump !== slot.bump) throw new Error(`Signer ${i} bump mismatch`);
    if (!bytesEqual(kp.publicKey, slot.publicKey)) throw new Error(`Signer ${i} public key mismatch`);
    return { ...slot, signature: signMldsa44Message(decoded.signedBytes, kp.secretKey, addr) };
  });
  return encodeSolanaTransaction({ ...decoded, signatures }, opts);
}

export { hexToBytes };
