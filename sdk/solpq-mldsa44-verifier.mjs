/**
 * QubitStead SolPQ Runtime Verifier Adapter (r1)
 * Bridges QubitStead's developer-reviewed `solana-v2-decoder.mjs r4` (813115ff) +
 * `pq-verifier-registry.mjs r2` (769e7a85) into SolPQ's official
 * `compat/pq/run.mjs --verifier` FIPS 204 ML-DSA-44 + SIMD-0759 TxV2 suite.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { decodeSolanaTransaction } from "./solana-v2-decoder.mjs";
import { getScheme } from "./pq-verifier-registry.mjs";

const ML_DSA_44 = getScheme("ml-dsa-44");
const MAX_12KIB_WIRE_BYTES = 12288;
const SIGNER_ADDR_BYTES = 32;
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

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

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Re-serialize a decoded V2 transaction (message + typed signature section)
 * to prove byte-for-byte wire round-trip up to 12,288 B (SIMD-0791).
 */
export function reserializeDecodedV2(decoded) {
  if (!decoded || decoded.version !== 2) throw new Error("Expected decoded V2 transaction");
  const parts = [decoded.signedBytes];
  for (const s of decoded.signatures) {
    if (s.scheme === "ed25519") {
      parts.push(new Uint8Array([0x00]), s.signature);
    } else if (s.scheme === "ml-dsa-44") {
      parts.push(new Uint8Array([0x01, s.bump]), s.publicKey, s.signature);
    } else {
      throw new Error(`Unsupported signature scheme: ${s.scheme}`);
    }
  }
  let total = 0;
  for (const p of parts) total += p.length;
  if (total > MAX_12KIB_WIRE_BYTES) throw new Error(`Wire exceeds ${MAX_12KIB_WIRE_BYTES} B`);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/**
 * SolPQ compat/pq/run.mjs --verifier entry point.
 * Returns { verified: boolean, reason?: string }.
 */
export function verifyVector(vector) {
  try {
    const wireBytes = hexToBytes(vector.wire_hex);
    if (wireBytes.length !== vector.bytes) {
      return { verified: false, reason: "Wire byte length mismatch" };
    }
    const expectedMsg = hexToBytes(vector.message_hex);
    const expectedPk = hexToBytes(vector.public_key_hex);
    const expectedSig = hexToBytes(vector.signature_hex);
    const expectedSignerAddr = hexToBytes(vector.signer_address_hex);

    // 1. Decode with QubitStead's developer-reviewed SIMD-0759 V2 decoder (header, ≤ 12,288 B under simd-0791 (8,192 B default), PDA bump/pk->address)
    const decoded = decodeSolanaTransaction(wireBytes, { profile: "simd-0791" });
    if (decoded.version !== 2) {
      return { verified: false, reason: "Not a V2 transaction" };
    }
    if (decoded.header.requiredSignatures !== vector.signers) {
      return { verified: false, reason: "Signer count mismatch" };
    }
    if (!bytesEqual(decoded.signedBytes, expectedMsg)) {
      return { verified: false, reason: "Deserialized message bytes differ from vector" };
    }

    // 2. Canonical byte-for-byte wire round-trip check (SIMD-0791 12 KiB)
    const reserialized = reserializeDecodedV2(decoded);
    if (!bytesEqual(reserialized, wireBytes)) {
      return { verified: false, reason: "Wire round-trip bytes differ" };
    }

    // 3. Verify every typed signer cryptographically (Ed25519 + FIPS 204 ML-DSA-44)
    let matchedPrimaryMlDsa = false;
    for (let i = 0; i < decoded.signatures.length; i++) {
      const slot = decoded.signatures[i];
      const addrBytes = base58Decode(decoded.addresses[i]);
      if (addrBytes.length !== SIGNER_ADDR_BYTES) return { verified: false, reason: "Invalid signer address length" };
      if (slot.scheme === "ed25519") {
        if (slot.signature.length !== SIGNER_ADDR_BYTES * 2) return { verified: false, reason: "Invalid Ed25519 sig length" };
        if (!ed25519.verify(slot.signature, decoded.signedBytes, addrBytes)) {
          return { verified: false, reason: `Ed25519 verification failed for signer ${i}` };
        }
      } else if (slot.scheme === "ml-dsa-44") {
        if (slot.publicKey.length !== ML_DSA_44.pkBytes || slot.signature.length !== ML_DSA_44.sigBytes) {
          return { verified: false, reason: "Invalid ML-DSA-44 key or signature length" };
        }
        if (!ml_dsa44.verify(slot.signature, decoded.signedBytes, slot.publicKey, { context: addrBytes })) {
          return { verified: false, reason: `ML-DSA-44 verification failed for signer ${i}` };
        }
        if (
          bytesEqual(addrBytes, expectedSignerAddr) &&
          bytesEqual(slot.publicKey, expectedPk) &&
          bytesEqual(slot.signature, expectedSig)
        ) {
          matchedPrimaryMlDsa = true;
        }
      } else {
        return { verified: false, reason: `Unknown scheme ${slot.scheme}` };
      }
    }

    if (!matchedPrimaryMlDsa) {
      return { verified: false, reason: "Vector primary ML-DSA-44 signer/key/signature not matched" };
    }
    return { verified: true };
  } catch (err) {
    return { verified: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

export default verifyVector;
