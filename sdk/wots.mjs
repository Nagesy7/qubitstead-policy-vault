import { sha256, utf8, equalBytes, decodeBase58, encodeBase58, toHex } from "./bytes.mjs";
import { findCashNotePda } from "./pda.mjs";
import {
  CASH_NOTE_SIGN_DOMAIN,
  WOTS_CHAINS,
  WOTS_ELEM_LEN,
  WOTS_SIG_LEN,
} from "./constants.mjs";

const WOTS_TAG = utf8("QS-WOTS");
const LEAF_TAG = utf8("QS-LEAF");
const NOTE_SK_TAG = utf8("QS-NOTE-SK");
const SIGN_DOMAIN = utf8(CASH_NOTE_SIGN_DOMAIN);

function asBytes(value, len, label) {
  if (value instanceof Uint8Array) {
    if (len !== undefined && value.length !== len) throw new Error(label + " must be " + len + " bytes");
    return value;
  }
  if (typeof value === "string") {
    const s = value.trim();
    if (/^[0-9a-fA-F]+$/.test(s) && (len === undefined || s.length === len * 2)) {
      const out = new Uint8Array(s.length / 2);
      for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
      if (len !== undefined && out.length !== len) throw new Error(label + " must be " + len + " bytes");
      return out;
    }
    const decoded = decodeBase58(s, len);
    return decoded;
  }
  if (Array.isArray(value)) {
    const out = Uint8Array.from(value);
    if (len !== undefined && out.length !== len) throw new Error(label + " must be " + len + " bytes");
    return out;
  }
  throw new Error(label + " is required");
}

export function digestToNibbles(digest) {
  const nibbles = new Uint8Array(WOTS_CHAINS);
  let csum = 0;
  for (let i = 0; i < 20; i++) {
    const hi = digest[i] >> 4;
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

export function cashNoteDigest(notePda, recipient) {
  const note = asBytes(notePda, 32, "notePda");
  const rec = asBytes(recipient, 32, "recipient");
  return sha256(SIGN_DOMAIN, note, rec);
}

function chainStep(cur, chain, step, leafIndex) {
  const leafIdxLe = new Uint8Array(4);
  new DataView(leafIdxLe.buffer).setUint32(0, leafIndex >>> 0, true);
  return sha256(WOTS_TAG, leafIdxLe, new Uint8Array([chain, step]), cur).subarray(0, WOTS_ELEM_LEN);
}

export function wotsNoteKeygen(seed) {
  let seed32;
  if (seed === undefined || seed === null) {
    seed32 = new Uint8Array(32);
    globalThis.crypto.getRandomValues(seed32);
  } else {
    seed32 = asBytes(seed, 32, "seed");
  }
  const sk = new Uint8Array(WOTS_SIG_LEN);
  const pk = new Uint8Array(WOTS_SIG_LEN);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = sha256(NOTE_SK_TAG, seed32, new Uint8Array([c])).subarray(0, WOTS_ELEM_LEN);
    sk.set(cur, c * WOTS_ELEM_LEN);
    for (let step = 0; step < 15; step++) cur = chainStep(cur, c, step, 0);
    pk.set(cur, c * WOTS_ELEM_LEN);
  }
  const commitment = sha256(LEAF_TAG, pk);
  const note = findCashNotePda(commitment);
  return {
    seed: seed32,
    sk,
    commitment,
    commitmentHex: toHex(commitment),
    notePda: note.pda,
    notePdaB58: note.pdaB58,
    bump: note.bump,
  };
}

export function wotsNoteSign(sk, notePda, recipient) {
  const secret = asBytes(sk, WOTS_SIG_LEN, "sk");
  const nibbles = digestToNibbles(cashNoteDigest(notePda, recipient));
  const sig = new Uint8Array(WOTS_SIG_LEN);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = secret.subarray(c * WOTS_ELEM_LEN, (c + 1) * WOTS_ELEM_LEN);
    for (let step = 0; step < nibbles[c]; step++) cur = chainStep(cur, c, step, 0);
    sig.set(cur, c * WOTS_ELEM_LEN);
  }
  return sig;
}

export function verifyCashNoteWots(commitment, notePda, recipient, sig) {
  let commitment32, sig688;
  try {
    commitment32 = asBytes(commitment, 32, "commitment");
    sig688 = asBytes(sig, WOTS_SIG_LEN, "wotsSig");
  } catch {
    return false;
  }
  if (sig688.length !== WOTS_SIG_LEN) return false;
  let nibbles;
  try {
    nibbles = digestToNibbles(cashNoteDigest(notePda, recipient));
  } catch {
    return false;
  }
  const pk = new Uint8Array(WOTS_SIG_LEN);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = sig688.subarray(c * WOTS_ELEM_LEN, (c + 1) * WOTS_ELEM_LEN);
    for (let step = nibbles[c]; step < 15; step++) cur = chainStep(cur, c, step, 0);
    pk.set(cur, c * WOTS_ELEM_LEN);
  }
  return equalBytes(sha256(LEAF_TAG, pk), commitment32);
}

export function encodeNoteCommitment(commitment) {
  return encodeBase58(asBytes(commitment, 32, "commitment"));
}
