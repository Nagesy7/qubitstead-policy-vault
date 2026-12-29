// QubitStead Pre-Sign Transaction Firewall (QS-PRESIGN v1)
// 100% browser-native, zero-dependency ESM core.
// Uses only Uint8Array, TextEncoder/TextDecoder and globalThis.crypto.subtle.

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: false });

export const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";
export const TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const COMPUTE_BUDGET_PROGRAM_ID = "ComputeBudget111111111111111111111111111111";
export const MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
export const MEMO_PROGRAM_V1_ID = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo";

const BENIGN_PROGRAMS = new Set([COMPUTE_BUDGET_PROGRAM_ID, MEMO_PROGRAM_ID, MEMO_PROGRAM_V1_ID]);
const TOKEN_PROGRAMS = new Set([TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]);

export const TX_SIGIL_DOMAIN = "QS-TX-SIGIL-v1";
export const RECEIPT_DOMAIN = "QS-PRESIGN-RECEIPT-v1";
export const POLICY_DOMAIN = "QS-PRESIGN-POLICY-v1";
export const MLDSA65_RECEIPT_DOMAIN = "QS-PRESIGN-MLDSA65-v1";
export const CHAIN_ID_MAINNET = 1;
export const CHAIN_ID_DEVNET = 2;

export const SIGIL_WORDS = Object.freeze([
  "amber", "anchor", "apple", "arrow", "aspen", "atlas", "azure", "badge",
  "bamboo", "beacon", "birch", "bloom", "breeze", "canyon", "cedar", "cliff",
  "cloud", "clover", "cobalt", "comet", "coral", "crane", "creek", "crystal",
  "dawn", "delta", "dune", "eagle", "ember", "falcon", "fern", "fjord",
  "flint", "forest", "frost", "garden", "glacier", "harbor", "hazel", "heron",
  "island", "ivory", "jade", "juniper", "lagoon", "lantern", "lotus", "maple",
  "meadow", "mesa", "meteor", "moss", "nebula", "nectar", "oak", "ocean",
  "olive", "onyx", "opal", "orbit", "otter", "pebble", "pine", "quartz",
]);

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class PreSignFirewallError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = "PreSignFirewallError";
    this.code = details.code || "PRESIGN_BLOCKED";
    this.violations = details.violations || [];
    this.warnings = details.warnings || [];
    this.txSigil = details.txSigil || null;
    this.evaluation = details.evaluation || null;
    this.index = details.index;
  }
}

export class TransactionParseError extends Error {
  constructor(message) {
    super(message);
    this.name = "TransactionParseError";
  }
}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

function toBytes(x) {
  if (!x || typeof x !== "object") return null;
  if (typeof x.byteLength !== "number" || typeof x.length !== "number") return null;
  if (typeof x.byteOffset !== "number") return null;
  try { return Uint8Array.from(x); } catch (_) { return null; }
}

function concatBytes(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) throw new TypeError("invalid hex");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = (() => { const m = new Int16Array(128).fill(-1); for (let i = 0; i < B58.length; i++) m[B58.charCodeAt(i)] = i; return m; })();

export function base58Encode(bytes) {
  if (bytes.length === 0) return "";
  const digits = [0];
  for (let i = 0; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) { digits.push(carry % 58); carry = (carry / 58) | 0; }
  }
  let out = "";
  for (let k = 0; k < bytes.length && bytes[k] === 0; k++) out += "1";
  if (!(digits.length === 1 && digits[0] === 0)) {
    for (let q = digits.length - 1; q >= 0; q--) out += B58[digits[q]];
  }
  return out;
}

export function base58Decode(str) {
  if (typeof str !== "string") throw new TypeError("base58 input must be a string");
  if (str.length === 0) return new Uint8Array(0);
  const bytes = [0];
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    const v = c < 128 ? B58_MAP[c] : -1;
    if (v < 0) throw new TypeError("invalid base58 character");
    let carry = v;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) { bytes.push(carry & 0xff); carry >>= 8; }
  }
  let zeros = 0;
  for (let k = 0; k < str.length && str[k] === "1"; k++) zeros++;
  const out = new Uint8Array(zeros + (bytes.length === 1 && bytes[0] === 0 ? 0 : bytes.length));
  for (let q = 0; q < out.length - zeros; q++) out[zeros + q] = bytes[bytes.length - 1 - q];
  return out;
}

function pubkeyToString(pk) {
  if (typeof pk === "string") return pk;
  if (pk && typeof pk.toBase58 === "function") return pk.toBase58();
  const b = toBytes(pk);
  if (b && b.length === 32) return base58Encode(b);
  if (pk && pk._bn === undefined && pk && typeof pk.toString === "function" && isBytes(pk.toBytes && pk.toBytes())) return base58Encode(toBytes(pk.toBytes()));
  return String(pk);
}

async function sha256(bytes) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) throw new Error("WebCrypto subtle is unavailable");
  const digest = await subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

// ---------------------------------------------------------------------------
// Wire parsing
// ---------------------------------------------------------------------------

class Reader {
  constructor(bytes) { this.b = bytes; this.o = 0; }
  get remaining() { return this.b.length - this.o; }
  u8() {
    if (this.o >= this.b.length) throw new TransactionParseError("unexpected end of message");
    return this.b[this.o++];
  }
  take(n) {
    if (n < 0 || this.o + n > this.b.length) throw new TransactionParseError("unexpected end of message");
    const s = this.b.subarray(this.o, this.o + n);
    this.o += n;
    return s;
  }
  compactU16() {
    let val = 0;
    for (let i = 0; i < 3; i++) {
      const byte = this.u8();
      val |= (byte & 0x7f) << (i * 7);
      if ((byte & 0x80) === 0) {
        if (i > 0 && (byte === 0)) throw new TransactionParseError("non-canonical compact-u16");
        if (val > 0xffff) throw new TransactionParseError("compact-u16 overflow");
        return val >>> 0;
      }
    }
    throw new TransactionParseError("compact-u16 too long");
  }
}

function u32le(data, off) {
  return (data[off] | (data[off + 1] << 8) | (data[off + 2] << 16) | (data[off + 3] << 24)) >>> 0;
}
function u64le(data, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(data[off + i]);
  return v;
}

function parseMessageAt(bytes, start) {
  const r = new Reader(bytes);
  r.o = start;
  let version = "legacy";
  const first = bytes[start];
  if (first === undefined) throw new TransactionParseError("empty message");
  if (first & 0x80) {
    const v = first & 0x7f;
    r.o++;
    if (v !== 0) throw new TransactionParseError("unsupported message version " + v);
    version = 0;
  }
  const numRequiredSignatures = r.u8();
  const numReadonlySignedAccounts = r.u8();
  const numReadonlyUnsignedAccounts = r.u8();
  if (numRequiredSignatures === 0) throw new TransactionParseError("message has no required signatures");
  const nKeys = r.compactU16();
  if (nKeys === 0 || nKeys > 256) throw new TransactionParseError("invalid account key count");
  if (numRequiredSignatures > nKeys) throw new TransactionParseError("required signatures exceed account keys");
  if (numReadonlySignedAccounts >= numRequiredSignatures) throw new TransactionParseError("invalid readonly signed count");
  const accountKeys = [];
  for (let i = 0; i < nKeys; i++) accountKeys.push(base58Encode(r.take(32)));
  const recentBlockhash = base58Encode(r.take(32));
  const nIx = r.compactU16();
  if (nIx > 256) throw new TransactionParseError("too many instructions");
  const instructions = [];
  for (let i = 0; i < nIx; i++) {
    const programIdIndex = r.u8();
    const nAcc = r.compactU16();
    const accountIndexes = Array.from(r.take(nAcc));
    const dLen = r.compactU16();
    const data = r.take(dLen).slice();
    instructions.push({ programIdIndex, accountIndexes, data });
  }
  const addressTableLookups = [];
  if (version === 0) {
    const nL = r.compactU16();
    for (let i = 0; i < nL; i++) {
      const accountKey = base58Encode(r.take(32));
      const wLen = r.compactU16();
      const writableIndexes = Array.from(r.take(wLen));
      const rLen = r.compactU16();
      const readonlyIndexes = Array.from(r.take(rLen));
      addressTableLookups.push({ accountKey, writableIndexes, readonlyIndexes });
    }
  }
  return {
    end: r.o,
    message: {
      version,
      header: { numRequiredSignatures, numReadonlySignedAccounts, numReadonlyUnsignedAccounts },
      accountKeys,
      recentBlockhash,
      instructions,
      addressTableLookups,
    },
  };
}

function tryParseMessage(bytes) {
  try {
    const res = parseMessageAt(bytes, 0);
    if (res.end === bytes.length) return res;
  } catch (_) { /* fall through */ }
  return null;
}

function tryParseTransaction(bytes) {
  try {
    const r = new Reader(bytes);
    const nSig = r.compactU16();
    if (nSig > 64) return null;
    const signatures = [];
    for (let i = 0; i < nSig; i++) signatures.push(r.take(64).slice());
    const msgStart = r.o;
    const res = parseMessageAt(bytes, msgStart);
    if (res.end !== bytes.length) return null;
    return { ...res, msgStart, signatures };
  } catch (_) {
    return null;
  }
}

function extractFromObject(tx) {
  if (typeof tx.serializeMessage === "function") {
    const b = toBytes(tx.serializeMessage());
    if (b) return b;
  }
  if (tx.message && typeof tx.message.serialize === "function") {
    const b = toBytes(tx.message.serialize());
    if (b) return b;
  }
  if (tx.message) {
    const b = toBytes(tx.message);
    if (b) return b;
  }
  if (typeof tx.serialize === "function") {
    const b = toBytes(tx.serialize({ requireAllSignatures: false, verifySignatures: false }));
    if (b) return b;
  }
  return null;
}

/**
 * Normalize input into serialized message bytes.
 */
export function toMessageBytes(tx) {
  let raw = toBytes(tx);
  if (!raw && tx && typeof tx === "object") raw = extractFromObject(tx);
  if (!raw) throw new TransactionParseError("unsupported transaction input");
  const asMsg = tryParseMessage(raw);
  if (asMsg) return { messageBytes: raw, kind: "message" };
  const asTx = tryParseTransaction(raw);
  if (asTx) return { messageBytes: raw.slice(asTx.msgStart), kind: "transaction" };
  // Surface a useful error from the message parser.
  try { parseMessageAt(raw, 0); } catch (e) { throw e; }
  throw new TransactionParseError("trailing bytes after message");
}

function decodeInstruction(ix, keys, loadedCount) {
  const programId = ix.programIdIndex < keys.length ? keys[ix.programIdIndex] : null;
  const accounts = ix.accountIndexes.map((i) => (i < keys.length ? keys[i] : null));
  const unresolvedAccounts = ix.accountIndexes.map((i) => i >= keys.length);
  const out = {
    programId,
    programIdIndex: ix.programIdIndex,
    accounts,
    accountIndexes: ix.accountIndexes.slice(),
    unresolvedAccounts,
    dataHex: bytesToHex(ix.data),
    kind: "unknown",
    program: "unknown",
  };
  if (programId === null) { out.kind = "unresolved-program"; return out; }
  const d = ix.data;
  if (programId === SYSTEM_PROGRAM_ID) {
    out.program = "system";
    if (d.length < 4) { out.kind = "system:malformed"; return out; }
    const tag = u32le(d, 0);
    out.tag = tag;
    switch (tag) {
      case 0: out.kind = "system:createAccount"; if (d.length >= 12) out.lamports = u64le(d, 4); if (d.length >= 48) out.owner = base58Encode(d.subarray(48, 80)); out.destination = accounts[1] ?? null; break;
      case 1: out.kind = "system:assign"; if (d.length >= 36) out.owner = base58Encode(d.subarray(4, 36)); out.account = accounts[0] ?? null; out.drainer = true; break;
      case 2: out.kind = "system:transfer"; if (d.length >= 12) out.lamports = u64le(d, 4); out.source = accounts[0] ?? null; out.destination = accounts[1] ?? null; break;
      case 3: out.kind = "system:createAccountWithSeed"; out.destination = accounts[1] ?? null; break;
      case 4: out.kind = "system:advanceNonceAccount"; out.nonceAccount = accounts[0] ?? null; out.durableNonce = true; break;
      case 5: out.kind = "system:withdrawNonceAccount"; if (d.length >= 12) out.lamports = u64le(d, 4); out.destination = accounts[1] ?? null; break;
      case 6: out.kind = "system:initializeNonceAccount"; break;
      case 7: out.kind = "system:authorizeNonceAccount"; out.drainer = true; break;
      case 8: out.kind = "system:allocate"; break;
      case 9: out.kind = "system:allocateWithSeed"; break;
      case 10: out.kind = "system:assignWithSeed"; out.drainer = true; break;
      case 11: {
        out.kind = "system:transferWithSeed";
        out.drainer = true;
        out.source = accounts[0] ?? null;
        out.destination = accounts[2] ?? null;
        if (d.length >= 12) out.lamports = u64le(d, 4);
        if (d.length >= 20) {
          const sl = Number(u64le(d, 12));
          if (20 + sl + 32 <= d.length) { out.seed = td.decode(d.subarray(20, 20 + sl)); out.owner = base58Encode(d.subarray(20 + sl, 52 + sl)); }
        }
        break;
      }
      default: out.kind = "system:other";
    }
    return out;
  }
  if (TOKEN_PROGRAMS.has(programId)) {
    out.program = programId === TOKEN_PROGRAM_ID ? "spl-token" : "token-2022";
    if (d.length < 1) { out.kind = out.program + ":malformed"; return out; }
    const tag = d[0];
    out.tag = tag;
    const p = out.program;
    switch (tag) {
      case 3: out.kind = p + ":transfer"; if (d.length >= 9) out.amount = u64le(d, 1); out.source = accounts[0] ?? null; out.destination = accounts[1] ?? null; out.mint = null; break;
      case 4: out.kind = p + ":approve"; if (d.length >= 9) out.amount = u64le(d, 1); out.source = accounts[0] ?? null; out.delegate = accounts[1] ?? null; out.drainer = true; break;
      case 5: out.kind = p + ":revoke"; break;
      case 6: {
        out.kind = p + ":setAuthority";
        out.drainer = true;
        out.account = accounts[0] ?? null;
        if (d.length >= 2) out.authorityType = d[1];
        if (d.length >= 3) {
          if (d[2] === 1 && d.length >= 35) out.newAuthority = base58Encode(d.subarray(3, 35));
          else if (d[2] === 0) out.newAuthority = null;
        }
        break;
      }
      case 7: out.kind = p + ":mintTo"; if (d.length >= 9) out.amount = u64le(d, 1); out.mint = accounts[0] ?? null; out.destination = accounts[1] ?? null; break;
      case 8: out.kind = p + ":burn"; if (d.length >= 9) out.amount = u64le(d, 1); out.account = accounts[0] ?? null; out.mint = accounts[1] ?? null; out.drainer = true; break;
      case 9: out.kind = p + ":closeAccount"; out.account = accounts[0] ?? null; out.destination = accounts[1] ?? null; out.owner = accounts[2] ?? null; break;
      case 12: out.kind = p + ":transferChecked"; if (d.length >= 9) out.amount = u64le(d, 1); if (d.length >= 10) out.decimals = d[9]; out.source = accounts[0] ?? null; out.mint = accounts[1] ?? null; out.destination = accounts[2] ?? null; break;
      case 13: out.kind = p + ":approveChecked"; if (d.length >= 9) out.amount = u64le(d, 1); if (d.length >= 10) out.decimals = d[9]; out.source = accounts[0] ?? null; out.mint = accounts[1] ?? null; out.delegate = accounts[2] ?? null; out.drainer = true; break;
      case 15: out.kind = p + ":burnChecked"; if (d.length >= 9) out.amount = u64le(d, 1); if (d.length >= 10) out.decimals = d[9]; out.account = accounts[0] ?? null; out.mint = accounts[1] ?? null; out.drainer = true; break;
      default: out.kind = p + ":other";
    }
    return out;
  }
  if (programId === COMPUTE_BUDGET_PROGRAM_ID) { out.program = "compute-budget"; out.kind = "compute-budget"; return out; }
  if (programId === MEMO_PROGRAM_ID || programId === MEMO_PROGRAM_V1_ID) { out.program = "memo"; out.kind = "memo"; out.memo = td.decode(d); return out; }
  return out;
}

/**
 * Parse a serialized Solana transaction/message or web3.js-style transaction object.
 * Throws TransactionParseError on malformed input.
 */
export function parseTransaction(tx, opts = {}) {
  const { messageBytes, kind } = toMessageBytes(tx);
  const res = parseMessageAt(messageBytes, 0);
  const m = res.message;
  const keys = m.accountKeys;
  let loadedWritable = 0, loadedReadonly = 0;
  for (const l of m.addressTableLookups) { loadedWritable += l.writableIndexes.length; loadedReadonly += l.readonlyIndexes.length; }
  const loadedCount = loadedWritable + loadedReadonly;
  const staticLen = keys.length;
  const flagsFor = (i) => {
    if (i >= staticLen + loadedCount) return { isSigner: false, isWritable: false, unresolved: true };
    if (i >= staticLen) {
      const off = i - staticLen;
      return { isSigner: false, isWritable: off < loadedWritable, unresolved: true };
    }
    const isSigner = i < m.header.numRequiredSignatures;
    const isWritable = isSigner
      ? i < m.header.numRequiredSignatures - m.header.numReadonlySignedAccounts
      : i < staticLen - m.header.numReadonlyUnsignedAccounts;
    return { isSigner, isWritable, unresolved: false };
  };
  const instructions = m.instructions.map((ix, index) => {
    const decoded = decodeInstruction(ix, keys, loadedCount);
    const accountFlags = ix.accountIndexes.map((i) => flagsFor(i));
    const writableSigners = [];
    for (let k = 0; k < ix.accountIndexes.length; k++) {
      const f = accountFlags[k];
      if (f.isSigner && f.isWritable) writableSigners.push(decoded.accounts[k]);
    }
    return { index, ...decoded, accountFlags, writableSigners, hasWritableSigner: writableSigners.length > 0 };
  });
  return {
    kind,
    version: m.version,
    header: m.header,
    accountKeys: keys.slice(),
    feePayer: keys[0],
    recentBlockhash: m.recentBlockhash,
    instructions,
    addressTableLookups: m.addressTableLookups,
    loadedAddressCount: loadedCount,
    usesAddressLookupTables: m.addressTableLookups.length > 0,
    messageBytes,
    messageHex: bytesToHex(messageBytes),
  };
}

// ---------------------------------------------------------------------------
// Tx-Sigil
// ---------------------------------------------------------------------------

export async function computeTxSigil(parsed) {
  const feePayer = base58Decode(parsed.feePayer);
  const blockhash = base58Decode(parsed.recentBlockhash);
  if (feePayer.length !== 32 || blockhash.length !== 32) throw new TransactionParseError("invalid fee payer or blockhash");
  const digest = await sha256(concatBytes([te.encode(TX_SIGIL_DOMAIN), feePayer, blockhash, parsed.messageBytes]));
  const hex = bytesToHex(digest);
  const word1 = SIGIL_WORDS[digest[0] & 63];
  const word2 = SIGIL_WORDS[digest[1] & 63];
  const tag = hex.slice(0, 6);
  return {
    version: TX_SIGIL_DOMAIN,
    hash: hex,
    words: [word1, word2],
    tag,
    short: word1 + "-" + word2 + "-" + tag,
    display: word1 + "-" + word2 + "-" + tag,
  };
}

// ---------------------------------------------------------------------------
// Policy evaluation
// ---------------------------------------------------------------------------

function toBig(v, label) {
  if (typeof v === "bigint") return v;
  if (typeof v === "number") {
    if (!Number.isFinite(v) || !Number.isInteger(v) || v < 0) throw new TypeError(label + " must be a non-negative integer");
    return BigInt(v);
  }
  if (typeof v === "string" && /^\d+$/.test(v.trim())) return BigInt(v.trim());
  throw new TypeError(label + " must be a bigint, integer or numeric string");
}

function toSet(list) {
  if (list == null) return null;
  const arr = list instanceof Set ? Array.from(list) : Array.isArray(list) ? list : [list];
  return new Set(arr.map(pubkeyToString));
}

function bigToJson(v) { return typeof v === "bigint" ? v.toString() : v; }

function jsonSafe(ix) {
  const o = {};
  for (const k of Object.keys(ix)) o[k] = bigToJson(ix[k]);
  return o;
}

/**
 * Evaluate a transaction against a pre-sign policy. Fail-closed: any parse
 * error, unresolved lookup, or policy breach yields allowed=false.
 */
export async function evaluateTransactionPolicy(tx, policy = {}, opts = {}) {
  policy = policy || {};
  const violations = [];
  const warnings = [];
  const violate = (code, message, extra = {}) => violations.push({ code, message, ...extra });

  let parsed = null;
  let messageBytes = null;
  try {
    parsed = parseTransaction(tx, opts);
    messageBytes = parsed.messageBytes;
  } catch (e) {
    violate("PARSE_ERROR", "transaction could not be parsed: " + (e && e.message ? e.message : String(e)));
    try { messageBytes = toMessageBytes(tx).messageBytes; } catch (_) { messageBytes = new Uint8Array(0); }
  }

  let txSigil = null;
  if (parsed) {
    try { txSigil = await computeTxSigil(parsed); } catch (e) { violate("SIGIL_ERROR", "could not compute Tx-Sigil"); }
  } else {
    const digest = await sha256(concatBytes([te.encode(TX_SIGIL_DOMAIN), new Uint8Array(64), messageBytes]));
    const hex = bytesToHex(digest);
    txSigil = { version: TX_SIGIL_DOMAIN, hash: hex, words: [SIGIL_WORDS[digest[0] & 63], SIGIL_WORDS[digest[1] & 63]], tag: hex.slice(0, 6), unparsed: true };
    txSigil.short = txSigil.words[0] + "-" + txSigil.words[1] + "-" + txSigil.tag;
    txSigil.display = txSigil.short;
  }

  const summary = {
    version: parsed ? parsed.version : null,
    feePayer: parsed ? parsed.feePayer : null,
    recentBlockhash: parsed ? parsed.recentBlockhash : null,
    instructionCount: parsed ? parsed.instructions.length : 0,
    programs: [],
    solLamportsOut: "0",
    splOutByMint: {},
    transfers: [],
    instructions: [],
    usesAddressLookupTables: parsed ? parsed.usesAddressLookupTables : false,
  };

  if (parsed) {
    const allowUnresolvedAlt = policy.allowUnresolvedAlt === true || opts.allowUnresolvedAlt === true;
    if (parsed.usesAddressLookupTables) {
      if (!allowUnresolvedAlt) {
        violate("UNRESOLVED_ALT", "versioned v0 message uses address lookup tables whose loaded addresses are not resolved");
      } else {
        warnings.push({ code: "UNRESOLVED_ALT_ALLOWED", message: "address lookup tables unresolved; allowed by explicit allowUnresolvedAlt" });
      }
    }

    let maxSol = null, maxSpl = null, allowedRecipients = null, blockedRecipients = null, allowedPrograms = null, blockedPrograms = null;
    try {
      if (policy.maxSolLamportsPerTx != null) maxSol = toBig(policy.maxSolLamportsPerTx, "maxSolLamportsPerTx");
      if (policy.maxSplAmountByMint != null) {
        maxSpl = new Map();
        const entries = policy.maxSplAmountByMint instanceof Map ? Array.from(policy.maxSplAmountByMint.entries()) : Object.entries(policy.maxSplAmountByMint);
        for (const [mint, cap] of entries) maxSpl.set(pubkeyToString(mint), toBig(cap, "maxSplAmountByMint[" + mint + "]"));
      }
      allowedRecipients = toSet(policy.allowedRecipients);
      blockedRecipients = toSet(policy.blockedRecipients);
      allowedPrograms = toSet(policy.allowedPrograms);
      blockedPrograms = toSet(policy.blockedPrograms);
    } catch (e) {
      violate("INVALID_POLICY", e.message);
    }
    const blockDrainers = policy.blockDrainerInstructions !== false;
    const blockNonce = policy.blockDurableNonce !== false;
    const allowedDrainerKinds = new Set(Array.isArray(policy.allowedDrainerInstructions) ? policy.allowedDrainerInstructions : []);

    if (policy.expectedFeePayer != null && pubkeyToString(policy.expectedFeePayer) !== parsed.feePayer) {
      violate("FEE_PAYER_MISMATCH", "fee payer " + parsed.feePayer + " does not match expected " + pubkeyToString(policy.expectedFeePayer));
    }
    if (policy.expectedRecentBlockhash != null && pubkeyToString(policy.expectedRecentBlockhash) !== parsed.recentBlockhash) {
      violate("BLOCKHASH_MISMATCH", "recent blockhash does not match expected blockhash");
    }

    let solOut = 0n;
    const splOut = new Map();
    const programs = new Set();

    const checkRecipient = (recipient, ix, label) => {
      if (recipient == null) {
        if (allowedRecipients || blockedRecipients) violate("UNRESOLVED_RECIPIENT", label + " recipient could not be resolved", { instruction: ix.index });
        return;
      }
      if (blockedRecipients && blockedRecipients.has(recipient)) violate("BLOCKED_RECIPIENT", label + " recipient " + recipient + " is blocked", { instruction: ix.index, recipient });
      if (allowedRecipients && !allowedRecipients.has(recipient)) violate("RECIPIENT_NOT_ALLOWED", label + " recipient " + recipient + " is not in allowedRecipients", { instruction: ix.index, recipient });
    };

    for (const ix of parsed.instructions) {
      summary.instructions.push(jsonSafe(ix));
      const pid = ix.programId;
      if (pid == null) {
        violate("UNRESOLVED_PROGRAM", "instruction " + ix.index + " program id is an unresolved lookup address", { instruction: ix.index });
        continue;
      }
      programs.add(pid);
      if (blockedPrograms && blockedPrograms.has(pid)) violate("BLOCKED_PROGRAM", "program " + pid + " is blocked", { instruction: ix.index, programId: pid });
      if (allowedPrograms && !allowedPrograms.has(pid) && !BENIGN_PROGRAMS.has(pid)) violate("PROGRAM_NOT_ALLOWED", "program " + pid + " is not in allowedPrograms", { instruction: ix.index, programId: pid });
      if (ix.kind.endsWith(":malformed")) violate("MALFORMED_INSTRUCTION", "instruction " + ix.index + " data is malformed", { instruction: ix.index });

      if (ix.durableNonce && blockNonce) violate("DURABLE_NONCE", "durable nonce (System.AdvanceNonceAccount) detected; transaction could be held and landed later", { instruction: ix.index });
      else if (ix.durableNonce && blockDrainers && !allowedDrainerKinds.has(ix.kind)) {
        violate("DRAINER_INSTRUCTION", "high-risk instruction " + ix.kind + " is blocked by default", { instruction: ix.index, kind: ix.kind });
      }

      const builtinProgram = pid === SYSTEM_PROGRAM_ID || TOKEN_PROGRAMS.has(pid) || BENIGN_PROGRAMS.has(pid);
      const explicitlyAllowed = allowedPrograms != null && allowedPrograms.has(pid);
      if (!builtinProgram && !explicitlyAllowed && ix.hasWritableSigner) {
        if (blockDrainers && !allowedDrainerKinds.has("UNKNOWN_PROGRAM_WITH_WRITABLE_SIGNER")) {
          violate("UNKNOWN_PROGRAM_WITH_WRITABLE_SIGNER", "unallowlisted program " + pid + " is passed a writable signer account; it could drain via CPI", { instruction: ix.index, programId: pid, writableSigners: ix.writableSigners });
        } else {
          warnings.push({ code: "UNKNOWN_PROGRAM_WITH_WRITABLE_SIGNER_ALLOWED", message: "unallowlisted program " + pid + " with writable signer allowed by policy", instruction: ix.index });
        }
      }

      if (ix.drainer && blockDrainers && !allowedDrainerKinds.has(ix.kind)) {
        violate("DRAINER_INSTRUCTION", "high-risk instruction " + ix.kind + " is blocked by default", { instruction: ix.index, kind: ix.kind });
      } else if (ix.drainer) {
        warnings.push({ code: "DRAINER_INSTRUCTION_ALLOWED", message: ix.kind + " allowed by policy", instruction: ix.index });
      }

      const isSolTransfer = ix.kind === "system:transfer" || ix.kind === "system:transferWithSeed" || ix.kind === "system:withdrawNonceAccount" || ix.kind === "system:createAccount" || ix.kind === "system:createAccountWithSeed";
      if (isSolTransfer) {
        if (ix.lamports == null && (ix.kind === "system:transfer" || ix.kind === "system:transferWithSeed")) violate("MALFORMED_INSTRUCTION", ix.kind + " missing lamports", { instruction: ix.index });
        if (ix.lamports != null) solOut += ix.lamports;
        if (ix.kind !== "system:createAccountWithSeed") checkRecipient(ix.destination, ix, "SOL");
        summary.transfers.push({ instruction: ix.index, kind: ix.kind, destination: ix.destination ?? null, lamports: ix.lamports != null ? ix.lamports.toString() : null });
      }

      const isSplTransfer = ix.kind.endsWith(":transfer") && ix.program !== "system" || ix.kind.endsWith(":transferChecked");
      if (isSplTransfer && ix.program !== "system") {
        if (ix.amount == null) violate("MALFORMED_INSTRUCTION", ix.kind + " missing amount", { instruction: ix.index });
        checkRecipient(ix.destination, ix, "SPL");
        const mintKey = ix.mint ?? ("unknown-mint:" + (ix.source ?? "?"));
        if (ix.amount != null) splOut.set(mintKey, (splOut.get(mintKey) || 0n) + ix.amount);
        if (maxSpl && ix.mint == null && ix.amount != null) {
          // Unchecked SPL Transfer does not carry the mint. Enforce conservatively:
          // block if the amount exceeds ANY configured mint cap only if policy demands mint resolution.
          if (policy.requireMintForSplCaps !== false) {
            violate("SPL_MINT_UNKNOWN", "SPL Transfer without mint (use TransferChecked) cannot be checked against maxSplAmountByMint", { instruction: ix.index });
          }
        }
        summary.transfers.push({ instruction: ix.index, kind: ix.kind, mint: ix.mint ?? null, destination: ix.destination ?? null, amount: ix.amount != null ? ix.amount.toString() : null });
      }
      if ((ix.kind.endsWith(":approve") || ix.kind.endsWith(":approveChecked")) && ix.delegate != null) {
        if (blockedRecipients && blockedRecipients.has(ix.delegate)) violate("BLOCKED_RECIPIENT", "delegate " + ix.delegate + " is blocked", { instruction: ix.index });
      }
      if (ix.kind.endsWith(":closeAccount")) {
        warnings.push({ code: "CLOSE_ACCOUNT", message: "token account close detected", instruction: ix.index });
        checkRecipient(ix.destination, ix, "CloseAccount destination");
        const ownerKnown = ix.owner != null;
        const expectedDest = ownerKnown ? ix.owner : parsed.feePayer;
        const dest = ix.destination;
        const foreign = dest == null || expectedDest == null || dest !== expectedDest;
        if (foreign) {
          const explicit = policy.allowCloseAccountToNonOwner === true || allowedDrainerKinds.has(ix.kind) || (allowedRecipients != null && dest != null && allowedRecipients.has(dest));
          if (blockDrainers && !explicit) {
            violate("CLOSE_ACCOUNT_DESTINATION_NOT_OWNER", "CloseAccount destination " + (dest ?? "unresolved") + " is not the account owner " + (expectedDest ?? "unknown") + (ownerKnown ? "" : " (owner unknown; compared to fee payer)"), { instruction: ix.index, destination: dest ?? null, owner: expectedDest ?? null });
          } else {
            warnings.push({ code: "CLOSE_ACCOUNT_FOREIGN_DESTINATION_ALLOWED", message: "CloseAccount to non-owner destination allowed by policy", instruction: ix.index });
          }
        }
      }
      if (ix.program === "unknown") warnings.push({ code: "UNKNOWN_PROGRAM", message: "program " + pid + " is not decoded by the firewall", instruction: ix.index });
    }

    if (maxSol != null && solOut > maxSol) violate("SOL_CAP_EXCEEDED", "SOL outflow " + solOut + " lamports exceeds cap " + maxSol);
    if (maxSpl) {
      for (const [mint, cap] of maxSpl.entries()) {
        const spent = splOut.get(mint) || 0n;
        if (spent > cap) violate("SPL_CAP_EXCEEDED", "SPL outflow " + spent + " for mint " + mint + " exceeds cap " + cap, { mint });
      }
    }
    summary.programs = Array.from(programs);
    summary.solLamportsOut = solOut.toString();
    for (const [k, v] of splOut.entries()) summary.splOutByMint[k] = v.toString();
  }

  return { allowed: violations.length === 0, violations, warnings, summary, txSigil, messageBytes, rawTxMessageBytes: messageBytes };
}

// ---------------------------------------------------------------------------
// Wallet provider wrapper
// ---------------------------------------------------------------------------

function snapshotBytes(tx) {
  try { return toMessageBytes(tx).messageBytes; } catch (_) { return null; }
}

/**
 * Wrap a Phantom / Solflare / wallet-adapter provider so every transaction is
 * evaluated before it reaches the wallet.
 */
export function wrapWalletProvider(provider, policy = {}, opts = {}) {
  if (!provider || typeof provider !== "object") throw new TypeError("provider must be an object");
  let currentPolicy = policy || {};
  const stats = { evaluated: 0, blocked: 0, forwarded: 0 };

  async function guardOne(tx, index, method) {
    const before = snapshotBytes(tx);
    const evaluation = await evaluateTransactionPolicy(tx, typeof currentPolicy === "function" ? await currentPolicy(tx) : currentPolicy, opts);
    stats.evaluated++;
    if (!evaluation.allowed) {
      stats.blocked++;
      throw new PreSignFirewallError("Pre-sign firewall blocked transaction" + (index != null ? " #" + index : "") + " before wallet " + method, {
        code: "PRESIGN_BLOCKED", violations: evaluation.violations, warnings: evaluation.warnings, txSigil: evaluation.txSigil, evaluation, index,
      });
    }
    if (typeof opts.onBeforeSign === "function") {
      await opts.onBeforeSign(tx, evaluation, { method, index });
      const after = snapshotBytes(tx);
      if (!before || !after || !bytesEqual(before, after)) {
        stats.blocked++;
        const reEval = await evaluateTransactionPolicy(tx, typeof currentPolicy === "function" ? await currentPolicy(tx) : currentPolicy, opts);
        throw new PreSignFirewallError("Transaction bytes changed after policy evaluation (possible TOCTOU swap)", {
          code: "PRESIGN_TOCTOU", violations: [{ code: "TOCTOU_MUTATION", message: "serialized message differs from evaluated bytes" }, ...reEval.violations], warnings: reEval.warnings, txSigil: evaluation.txSigil, evaluation: reEval, index,
        });
      }
      // Re-evaluate identical bytes defensively (policy getter could be dynamic).
      const again = await evaluateTransactionPolicy(tx, typeof currentPolicy === "function" ? await currentPolicy(tx) : currentPolicy, opts);
      if (!again.allowed) {
        stats.blocked++;
        throw new PreSignFirewallError("Transaction failed re-evaluation before wallet " + method, { code: "PRESIGN_BLOCKED", violations: again.violations, warnings: again.warnings, txSigil: again.txSigil, evaluation: again, index });
      }
    }
    if (typeof opts.onEvaluated === "function") await opts.onEvaluated(evaluation, { method, index, tx });
    return evaluation;
  }

  const wrapped = Object.create(Object.getPrototypeOf(provider) || Object.prototype);
  Object.assign(wrapped, provider);
  for (const k of Object.keys(provider)) wrapped[k] = provider[k];

  if (typeof provider.signTransaction === "function") {
    wrapped.signTransaction = async function signTransaction(tx, ...rest) {
      await guardOne(tx, null, "signTransaction");
      stats.forwarded++;
      return provider.signTransaction.call(provider, tx, ...rest);
    };
  }
  if (typeof provider.signAllTransactions === "function") {
    wrapped.signAllTransactions = async function signAllTransactions(txs, ...rest) {
      if (!Array.isArray(txs)) throw new PreSignFirewallError("signAllTransactions expects an array", { code: "PRESIGN_BAD_INPUT" });
      for (let i = 0; i < txs.length; i++) await guardOne(txs[i], i, "signAllTransactions");
      stats.forwarded += txs.length;
      return provider.signAllTransactions.call(provider, txs, ...rest);
    };
  }
  if (typeof provider.signAndSendTransaction === "function") {
    wrapped.signAndSendTransaction = async function signAndSendTransaction(tx, ...rest) {
      await guardOne(tx, null, "signAndSendTransaction");
      stats.forwarded++;
      return provider.signAndSendTransaction.call(provider, tx, ...rest);
    };
  }
  Object.defineProperty(wrapped, "__preSignFirewall", {
    enumerable: false,
    value: {
      stats,
      setPolicy(p) { currentPolicy = p || {}; },
      getPolicy() { return currentPolicy; },
      evaluate: (tx) => evaluateTransactionPolicy(tx, currentPolicy, opts),
    },
  });
  return wrapped;
}

// ---------------------------------------------------------------------------
// Policy hash + ML-DSA-65 receipts
// ---------------------------------------------------------------------------

function canonicalJson(v) {
  if (v === null || typeof v !== "object") {
    if (typeof v === "bigint") return JSON.stringify(v.toString());
    if (typeof v === "function" || typeof v === "undefined") return "null";
    return JSON.stringify(v);
  }
  if (typeof v.toBase58 === "function") return JSON.stringify(v.toBase58());
  if (v instanceof Set) return canonicalJson(Array.from(v).map(pubkeyToString).sort());
  if (v instanceof Map) return canonicalJson(Object.fromEntries(Array.from(v.entries()).map(([k, x]) => [pubkeyToString(k), x])));
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(v).filter((k) => typeof v[k] !== "function" && typeof v[k] !== "undefined").sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
}

export async function computePolicyHash(policy = {}) {
  const digest = await sha256(concatBytes([te.encode(POLICY_DOMAIN), te.encode(canonicalJson(policy || {}))]));
  return bytesToHex(digest);
}

async function resolveMlDsa65(provider) {
  if (provider) return provider.ml_dsa65 || provider;
  const mod = await import("@noble/post-quantum/ml-dsa.js");
  return mod.ml_dsa65;
}

function timestampLE(ms) {
  const b = new Uint8Array(8);
  let v = toBig(ms, "timestampMs");
  for (let i = 0; i < 8; i++) { b[i] = Number(v & 0xffn); v >>= 8n; }
  return b;
}

function resolveChainId(v) {
  if (v == null) return CHAIN_ID_MAINNET;
  if (typeof v === "string") {
    const s = v.trim().toLowerCase();
    if (s === "mainnet" || s === "mainnet-beta" || s === "1") return CHAIN_ID_MAINNET;
    if (s === "devnet" || s === "2") return CHAIN_ID_DEVNET;
    if (/^\d+$/.test(s)) v = Number(s);
    else throw new TypeError("unknown chainId");
  }
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > 255) throw new TypeError("chainId must be a byte");
  return v;
}

function resolveRawMessageBytes(src) {
  if (src == null) return null;
  if (typeof src === "string" && /^[0-9a-fA-F]*$/.test(src) && src.length % 2 === 0 && src.length > 0) {
    // hex only if it is not also valid base58? Prefer explicit bytes. Hex strings are accepted when marked by even hex and caller passes hex.
  }
  const direct = toBytes(src);
  if (direct) {
    // Could be a full transaction or a bare message. Normalize to message bytes.
    try { return toMessageBytes(direct).messageBytes; } catch (_) { return direct; }
  }
  if (typeof src === "object") {
    try { return toMessageBytes(src).messageBytes; } catch (_) { return null; }
  }
  return null;
}

function pickRawMessage(input, opts) {
  const candidates = [
    input && input.rawTxMessageBytes,
    opts && opts.rawTxMessageBytes,
    input && input.transaction,
    input && input.tx,
    opts && opts.transaction,
    input && input.evaluation && input.evaluation.rawTxMessageBytes,
    input && input.evaluation && input.evaluation.messageBytes,
    input && input.rawTxMessageBytes,
  ];
  for (const c of candidates) {
    if (c == null) continue;
    if (typeof c === "string") {
      try { return toMessageBytes(hexToBytes(c)).messageBytes; } catch (_) { continue; }
    }
    const b = resolveRawMessageBytes(c);
    if (b && b.length) return b;
  }
  return null;
}

/**
 * SHA-256("QS-PRESIGN-MLDSA65-v1" || chainIdByte || rawTxMessageBytes || policyHash32 || timestampMsU64LE)
 */
async function receiptDigestV2(chainId, rawTxMessageBytes, policyHashHex, timestampMs, allowed) {
  const policyHash = hexToBytes(policyHashHex);
  if (policyHash.length !== 32) throw new TypeError("policy hash must be 32 bytes");
  if (!rawTxMessageBytes || rawTxMessageBytes.length === 0) throw new TypeError("rawTxMessageBytes required");
  const cid = resolveChainId(chainId);
  // Spec preimage, plus the decision bit so a blocked receipt cannot be flipped to allowed.
  return sha256(concatBytes([
    te.encode(MLDSA65_RECEIPT_DOMAIN),
    new Uint8Array([cid]),
    rawTxMessageBytes,
    policyHash,
    timestampLE(timestampMs),
    new Uint8Array([allowed ? 1 : 0]),
  ]));
}

export const ML_DSA_65_SIGNATURE_LENGTH = 3309;
export const ML_DSA_65_PUBLIC_KEY_LENGTH = 1952;

/**
 * Sign a policy receipt with NIST FIPS 204 ML-DSA-65, bound to the raw
 * serialized Solana transaction message bytes.
 * input: { evaluation } and/or { rawTxMessageBytes | transaction }, plus { policy } or { policyHash }.
 * chainId defaults to 1 (mainnet); 2 = devnet.
 */
export async function signPolicyReceipt(input, secretKey, opts = {}) {
  input = input || {};
  const ml = await resolveMlDsa65(opts.mlDsa65);
  const ev = input.evaluation || input;
  const txSigil = ev.txSigil;
  const txSigilHash = typeof txSigil === "string" ? txSigil : txSigil && txSigil.hash;
  if (!txSigilHash) throw new TypeError("txSigil hash required");
  const allowed = Boolean(ev.allowed);
  const policyHash = input.policyHash || (await computePolicyHash(input.policy || {}));
  const timestampMs = input.timestampMs != null ? Number(input.timestampMs) : Date.now();
  const chainId = resolveChainId(input.chainId != null ? input.chainId : opts.chainId);
  const raw = pickRawMessage(input, opts);
  if (!raw) throw new TypeError("rawTxMessageBytes or transaction required to bind ML-DSA-65 receipt");
  const digest = await receiptDigestV2(chainId, raw, policyHash, timestampMs, allowed);
  const sk = toBytes(secretKey);
  if (!sk) throw new TypeError("secretKey must be bytes");
  const signature = toBytes(await ml.sign(digest, sk));
  const receipt = {
    type: MLDSA65_RECEIPT_DOMAIN,
    algorithm: "ML-DSA-65",
    chainId,
    rawTxMessageBytes: bytesToHex(raw),
    txSigilHash: txSigilHash.toLowerCase(),
    txSigilShort: typeof txSigil === "object" && txSigil ? txSigil.short : undefined,
    policyHash: policyHash.toLowerCase(),
    allowed,
    timestampMs,
    messageHash: bytesToHex(digest),
    signature: bytesToHex(signature),
  };
  if (input.publicKey) receipt.publicKey = bytesToHex(toBytes(input.publicKey));
  return receipt;
}

/**
 * Verify a policy receipt. Fail-closed: returns { valid:false, reason } on any problem.
 * Recomputes the digest from the receipt's raw message bytes (or opts.rawTxMessageBytes /
 * opts.transaction, which must match the receipt when both are present).
 */
export async function verifyPolicyReceipt(receipt, publicKey, opts = {}) {
  const fail = (reason) => ({ valid: false, reason });
  try {
    if (!receipt || typeof receipt !== "object") return fail("missing receipt");
    if (receipt.type !== MLDSA65_RECEIPT_DOMAIN) return fail("unknown receipt type");
    if (receipt.algorithm !== "ML-DSA-65") return fail("unknown algorithm");
    if (typeof receipt.allowed !== "boolean") return fail("allowed must be boolean");
    if (!Number.isSafeInteger(receipt.timestampMs) || receipt.timestampMs < 0) return fail("invalid timestamp");
    const pk = toBytes(publicKey) || (typeof publicKey === "string" ? hexToBytes(publicKey) : null);
    if (!pk || pk.length !== ML_DSA_65_PUBLIC_KEY_LENGTH) return fail("invalid public key length");
    const sig = typeof receipt.signature === "string" ? hexToBytes(receipt.signature) : toBytes(receipt.signature);
    if (!sig || sig.length !== ML_DSA_65_SIGNATURE_LENGTH) return fail("malformed signature length");

    let chainId;
    try { chainId = resolveChainId(receipt.chainId); } catch (_) { return fail("invalid chainId"); }
    if (opts.chainId != null) {
      let expected;
      try { expected = resolveChainId(opts.chainId); } catch (_) { return fail("invalid expected chainId"); }
      if (expected !== chainId) return fail("chainId mismatch");
    }

    let raw = null;
    if (typeof receipt.rawTxMessageBytes === "string") {
      try { raw = hexToBytes(receipt.rawTxMessageBytes); } catch (_) { return fail("malformed rawTxMessageBytes"); }
    } else {
      raw = toBytes(receipt.rawTxMessageBytes);
    }
    if (!raw || raw.length === 0) return fail("missing rawTxMessageBytes");

    const external = opts.rawTxMessageBytes != null ? opts.rawTxMessageBytes : (opts.transaction != null ? opts.transaction : null);
    if (external != null) {
      let extBytes = null;
      if (typeof external === "string") {
        try { extBytes = toMessageBytes(hexToBytes(external)).messageBytes; } catch (_) { return fail("malformed expected transaction bytes"); }
      } else {
        try { extBytes = toMessageBytes(external).messageBytes; } catch (_) { extBytes = toBytes(external); }
      }
      if (!extBytes || !bytesEqual(extBytes, raw)) return fail("rawTxMessageBytes mismatch");
    }

    let digest;
    try { digest = await receiptDigestV2(chainId, raw, receipt.policyHash, receipt.timestampMs, receipt.allowed); } catch (_) { return fail("malformed receipt fields"); }
    if (receipt.messageHash != null && String(receipt.messageHash).toLowerCase() !== bytesToHex(digest)) return fail("receipt message hash mismatch");

    if (receipt.txSigilHash != null) {
      try {
        const parsed = parseTransaction(raw);
        const sigil = await computeTxSigil(parsed);
        if (sigil.hash !== String(receipt.txSigilHash).toLowerCase()) return fail("txSigil mismatch");
      } catch (_) {
        return fail("receipt rawTxMessageBytes could not be parsed for txSigil");
      }
    }
    if (opts.expectedTxSigil) {
      const exp = typeof opts.expectedTxSigil === "string" ? opts.expectedTxSigil : opts.expectedTxSigil.hash;
      if (String(exp).toLowerCase() !== String(receipt.txSigilHash).toLowerCase()) return fail("txSigil mismatch");
    }
    if (opts.expectedPolicy) {
      const exp = await computePolicyHash(opts.expectedPolicy);
      if (exp !== String(receipt.policyHash).toLowerCase()) return fail("policy mismatch");
    }
    if (opts.transaction && (opts.expectedPolicy || opts.policy)) {
      const ev = await evaluateTransactionPolicy(opts.transaction, opts.expectedPolicy || opts.policy || {});
      if (Boolean(ev.allowed) !== receipt.allowed) return fail("allowed flag does not match transaction evaluation");
    }
    const ml = await resolveMlDsa65(opts.mlDsa65);
    const ok = await ml.verify(sig, digest, pk);
    return ok === true ? { valid: true, reason: null } : fail("signature verification failed");
  } catch (e) {
    return fail("verification error: " + (e && e.message ? e.message : String(e)));
  }
}

export default {
  parseTransaction,
  evaluateTransactionPolicy,
  computeTxSigil,
  wrapWalletProvider,
  signPolicyReceipt,
  verifyPolicyReceipt,
  computePolicyHash,
  PreSignFirewallError,
};
