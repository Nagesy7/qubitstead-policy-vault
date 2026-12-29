/**
 * QubitStead v2.0 SPL / Token-2022 Collapse Cash Note SDK (Audit-Hardened Devnet Prototype)
 * Zero-dependency WOTS+ domain-separated signer, verifier, and instruction encoder.
 */
import crypto from "node:crypto";
import { encodeBase58, decodeBase58 } from "./bytes.mjs";
import { wotsNoteKeygen } from "./wots.mjs";

export const TOKEN_CASH_NOTE_MAGIC = Buffer.from("QS-TCN-2", "ascii");
export const TOKEN_CASH_NOTE_SIGN_DOMAIN = Buffer.from("QS-TNOTE-v2", "ascii");
export const TOKEN_CASH_NOTE_LEN = 154;
export const DEVNET_V2_PROGRAM_ID = "46pfUf6EufZ9tJSbV4eWiaLqWdpaUB8zozvrYNeFE7Vt";
export const DEVNET_V2_PROGRAM_SHA256 = "f80c9f7fe123525bd3f18256b9f5b9399a89485e9b73970f30eb63fa8ffda10d";

export const SPL_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

export const ALLOWED_TOKEN_2022_EXTENSIONS = Object.freeze([3, 18, 19]); // MintCloseAuthority, MetadataPointer, TokenMetadata

export const IX_INIT_TOKEN_CASH_NOTE = 0x0b;
export const IX_REDEEM_TOKEN_CASH_NOTE = 0x0c;
export const IX_RECLAIM_TOKEN_CASH_NOTE = 0x0d;

const WOTS_CHAINS = 43;
const WOTS_ELEM_LEN = 16;

function sha256(...parts) {
  const h = crypto.createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
}

function toPubkey32(val, label) {
  if (typeof val === "string") return Buffer.from(decodeBase58(val, 32));
  if (val instanceof Uint8Array) {
    if (val.length !== 32) throw new Error(`${label} must be exactly 32 bytes, got ${val.length}`);
    return Buffer.from(val);
  }
  throw new Error(`${label} must be a base58 string or 32-byte Uint8Array`);
}

function digestToNibbles(digest32) {
  const nibbles = new Uint8Array(WOTS_CHAINS);
  let csum = 0;
  for (let i = 0; i < 20; i++) {
    const hi = (digest32[i] >> 4) & 0x0f;
    const lo = digest32[i] & 0x0f;
    nibbles[2 * i] = hi;
    nibbles[2 * i + 1] = lo;
    csum += (15 - hi) + (15 - lo);
  }
  nibbles[40] = (csum >> 8) & 0x0f;
  nibbles[41] = (csum >> 4) & 0x0f;
  nibbles[42] = csum & 0x0f;
  return nibbles;
}

/**
 * Domain-separated v2.0 Token Cash Note digest:
 * SHA256("QS-TNOTE-v2" || chainId || programId || notePda || mint || recipientAta || rentRecipient).
 */
export function tokenCashNoteDigest({ chainId, programId, notePda, mint, recipientAta, rentRecipient }) {
  if (!Number.isInteger(chainId) || chainId < 1 || chainId > 255) {
    throw new Error("chainId must be 1..255");
  }
  return sha256(
    TOKEN_CASH_NOTE_SIGN_DOMAIN,
    Buffer.from([chainId]),
    toPubkey32(programId, "programId"),
    toPubkey32(notePda, "notePda"),
    toPubkey32(mint, "mint"),
    toPubkey32(recipientAta, "recipientAta"),
    toPubkey32(rentRecipient, "rentRecipient")
  );
}

export function generateTokenCashNoteKeys(seed32 = crypto.randomBytes(32)) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) {
    throw new Error("seed32 must be 32 bytes");
  }
  return wotsNoteKeygen(seed32);
}

export function signTokenCashNoteRedeem(sk, params) {
  const digest = tokenCashNoteDigest(params);
  const nibbles = digestToNibbles(digest);
  const leafIdxLe = Buffer.alloc(4);
  const sig = Buffer.alloc(WOTS_CHAINS * WOTS_ELEM_LEN);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = Buffer.from(sk.subarray(c * WOTS_ELEM_LEN, (c + 1) * WOTS_ELEM_LEN));
    for (let step = 0; step < nibbles[c]; step++) {
      cur = sha256(Buffer.from("QS-WOTS"), leafIdxLe, Buffer.from([c, step]), cur).subarray(0, WOTS_ELEM_LEN);
    }
    cur.copy(sig, c * WOTS_ELEM_LEN);
  }
  return { sig, digest };
}

export function verifyTokenCashNoteRedeem(commitment32, params, sig688) {
  if (!(sig688 instanceof Uint8Array) || sig688.length !== WOTS_CHAINS * WOTS_ELEM_LEN) return false;
  const digest = tokenCashNoteDigest(params);
  const nibbles = digestToNibbles(digest);
  const leafIdxLe = Buffer.alloc(4);
  const pk = Buffer.alloc(WOTS_CHAINS * WOTS_ELEM_LEN);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = Buffer.from(sig688.subarray(c * WOTS_ELEM_LEN, (c + 1) * WOTS_ELEM_LEN));
    for (let step = nibbles[c]; step < 15; step++) {
      cur = sha256(Buffer.from("QS-WOTS"), leafIdxLe, Buffer.from([c, step]), cur).subarray(0, WOTS_ELEM_LEN);
    }
    cur.copy(pk, c * WOTS_ELEM_LEN);
  }
  return sha256(Buffer.from("QS-LEAF"), pk).equals(toPubkey32(commitment32, "commitment32"));
}

export function encodeInitTokenCashNoteData({ commitment, noteBump, escrowBump, amount, decimals, expiresAt = 0n }) {
  const amt = BigInt(amount);
  const exp = BigInt(expiresAt);
  if (amt <= 0n) throw new Error("Token Cash Note amount must be > 0");
  if (exp < 0n) throw new Error("expiresAt must be >= 0");
  const out = Buffer.alloc(52);
  out[0] = IX_INIT_TOKEN_CASH_NOTE;
  toPubkey32(commitment, "commitment").copy(out, 1);
  out[33] = noteBump & 0xff;
  out[34] = escrowBump & 0xff;
  out.writeBigUInt64LE(amt, 35);
  out[43] = decimals & 0xff;
  out.writeBigInt64LE(exp, 44);
  return out;
}

export function decodeTokenCashNote(raw) {
  const buf = Buffer.from(raw);
  if (buf.length !== TOKEN_CASH_NOTE_LEN) throw new Error(`Expected ${TOKEN_CASH_NOTE_LEN}B, got ${buf.length}B`);
  if (!buf.subarray(0, 8).equals(TOKEN_CASH_NOTE_MAGIC)) throw new Error("Invalid QS-TCN-2 magic");
  return {
    commitment: buf.subarray(8, 40),
    mint: encodeBase58(buf.subarray(40, 72)),
    tokenProgram: encodeBase58(buf.subarray(72, 104)),
    amount: buf.readBigUInt64LE(104),
    decimals: buf[112],
    burned: buf[113] !== 0,
    creator: encodeBase58(buf.subarray(114, 146)),
    expiresAt: buf.readBigInt64LE(146),
  };
}

/**
 * Encode 0x0c RedeemTokenCashNote instruction data:
 * [0x0c, chainId (1B, default 2 = devnet), wotsSig (688B)] = 690B total.
 */
export function encodeRedeemTokenCashNoteData({ wotsSig, chainId = 2 }) {
  if (!Number.isInteger(chainId) || chainId < 1 || chainId > 255) {
    throw new Error("chainId must be 1..255");
  }
  if (!(wotsSig instanceof Uint8Array) || wotsSig.length !== WOTS_CHAINS * WOTS_ELEM_LEN) {
    throw new Error("wotsSig must be exactly 688 bytes");
  }
  const out = Buffer.alloc(690);
  out[0] = IX_REDEEM_TOKEN_CASH_NOTE;
  out[1] = chainId;
  Buffer.from(wotsSig).copy(out, 2);
  return out;
}
