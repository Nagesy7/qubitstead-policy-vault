// QubitStead Policy-Vault v3 — 0x1d in-vault Jupiter v6 swap builder + guard (SDK 1.6.2)
// Zero-dependency, browser-safe. Fail-closed: min_out_net must be > 0.
// Wire layout (program/src/lib.rs, ix_pq_jupiter_swap):
//   [0x1d] | max_in(8) | min_out_net(8) | fee_bps(2) | expiry_slot(8) | expected_nonce(8)
//          | route_hash(32) | route_len(2) | route_data(route_len) | sig(..)
// Signing digest: sha256("QBTSTD:SWAP:v23" || program_id || vault || nonce || in_mint || out_mint
//          || max_in || min_out_net || fee_bps || expiry_slot || route_hash)
// Status: Developer-reviewed, not independently audited.

import { sha256Bytes, decodeBase58, utf8, concatBytes, toHex } from "./bytes.mjs";

export const IX_PQ_JUPITER_SWAP = 0x1d;
export const SWAP_DOMAIN = "QBTSTD:SWAP:v23";
export const MIN_SWAP_FEE_BPS = 15;
export const MAX_SWAP_FEE_BPS = 20;
export const MAX_JUPITER_REMAINING_ACCOUNTS = 32;
export const POLICY_VAULT_V3_MAINNET_PROGRAM_ID = "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa";

export class JupiterSwapGuardError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "JupiterSwapGuardError";
    this.code = code;
  }
}

const U64_MAX = (1n << 64n) - 1n;

function toU64(value, label) {
  let v;
  if (typeof value === "bigint") v = value;
  else if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new JupiterSwapGuardError(`${label} must be a safe integer, bigint, or decimal string`, "BAD_U64");
    }
    v = BigInt(value);
  } else if (typeof value === "string" && /^[0-9]+$/.test(value.trim())) v = BigInt(value.trim());
  else throw new JupiterSwapGuardError(`${label} is required and must be an unsigned integer`, "BAD_U64");
  if (v < 0n || v > U64_MAX) throw new JupiterSwapGuardError(`${label} is out of u64 range`, "BAD_U64");
  return v;
}

function u64le(v) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

function u16le(v) {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, v, true);
  return b;
}

function key32(value, label) {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) throw new JupiterSwapGuardError(`${label} must be 32 bytes`, "BAD_PUBKEY");
    return value;
  }
  if (typeof value === "string") {
    try {
      return decodeBase58(value, 32);
    } catch {
      throw new JupiterSwapGuardError(`${label} must be a base58 32-byte public key`, "BAD_PUBKEY");
    }
  }
  throw new JupiterSwapGuardError(`${label} is required (base58 string or 32-byte Uint8Array)`, "BAD_PUBKEY");
}

/**
 * Fail-closed min_out_net check. The deployed v3 program accepts min_out_net = 0
 * (it only checks net_received >= min_out_net), which removes all slippage
 * protection from a swap. The SDK refuses to build or sign such a swap.
 */
export function assertPositiveMinOutNet(minOutNet) {
  if (minOutNet === undefined || minOutNet === null) {
    throw new JupiterSwapGuardError(
      "min_out_net is required and must be > 0: refusing to build a Jupiter swap with no minimum output",
      "MIN_OUT_NET_REQUIRED",
    );
  }
  const v = toU64(minOutNet, "min_out_net");
  if (v <= 0n) {
    throw new JupiterSwapGuardError(
      "min_out_net must be > 0: a zero minimum output disables slippage protection and lets the swap output be drained",
      "MIN_OUT_NET_NOT_POSITIVE",
    );
  }
  return v;
}

function normalizeSwap(args = {}) {
  const minOutNet = assertPositiveMinOutNet(args.minOutNet ?? args.min_out_net);
  const maxIn = toU64(args.maxIn ?? args.max_in, "max_in");
  if (maxIn === 0n) throw new JupiterSwapGuardError("max_in must be > 0", "MAX_IN_NOT_POSITIVE");
  const feeBps = Number(args.feeBps ?? args.fee_bps ?? MIN_SWAP_FEE_BPS);
  if (!Number.isInteger(feeBps) || feeBps < MIN_SWAP_FEE_BPS || feeBps > MAX_SWAP_FEE_BPS) {
    throw new JupiterSwapGuardError(
      `fee_bps must be an integer between ${MIN_SWAP_FEE_BPS} and ${MAX_SWAP_FEE_BPS}`,
      "BAD_FEE_BPS",
    );
  }
  const expirySlot = toU64(args.expirySlot ?? args.expiry_slot, "expiry_slot");
  const nonce = toU64(args.nonce ?? args.expectedNonce ?? args.expected_nonce, "expected_nonce");
  const programId = key32(args.programId ?? POLICY_VAULT_V3_MAINNET_PROGRAM_ID, "programId");
  const vault = key32(args.vault, "vault");
  const inMint = key32(args.inMint ?? args.inputMint, "inMint");
  const outMint = key32(args.outMint ?? args.outputMint, "outMint");
  if (toHex(inMint) === toHex(outMint)) {
    throw new JupiterSwapGuardError("inMint and outMint must differ", "SELF_SWAP");
  }
  const routeData = args.routeData ?? args.route_data ?? new Uint8Array(0);
  if (!(routeData instanceof Uint8Array)) {
    throw new JupiterSwapGuardError("routeData must be a Uint8Array", "BAD_ROUTE_DATA");
  }
  if (routeData.length > 0xffff) throw new JupiterSwapGuardError("routeData exceeds u16 length", "BAD_ROUTE_DATA");
  return { minOutNet, maxIn, feeBps, expirySlot, nonce, programId, vault, inMint, outMint, routeData };
}

/** Canonical 0x1d signing digest. Throws if min_out_net <= 0. */
export function buildJupiterSwapDigest(args) {
  const s = normalizeSwap(args);
  const routeHash = sha256Bytes(s.routeData);
  const digest = sha256Bytes(concatBytes(
    utf8(SWAP_DOMAIN),
    s.programId,
    s.vault,
    u64le(s.nonce),
    s.inMint,
    s.outMint,
    u64le(s.maxIn),
    u64le(s.minOutNet),
    u16le(s.feeBps),
    u64le(s.expirySlot),
    routeHash,
  ));
  return { digest, routeHash, minOutNet: s.minOutNet };
}

/**
 * Build the 0x1d instruction data. `signature` is the PQ authority signature
 * bytes (algorithm-agnostic: Falcon-512, ML-DSA-44, XMSS-WOTS+, ... as selected
 * by the vault's verifier_id); omit it to get the unsigned prefix.
 * Throws if min_out_net <= 0 or missing.
 */
export function buildJupiterSwapData(args) {
  const s = normalizeSwap(args);
  const routeHash = sha256Bytes(s.routeData);
  const sig = args.signature;
  if (sig !== undefined && !(sig instanceof Uint8Array)) {
    throw new JupiterSwapGuardError("signature must be a Uint8Array", "BAD_SIGNATURE");
  }
  return concatBytes(
    new Uint8Array([IX_PQ_JUPITER_SWAP]),
    u64le(s.maxIn),
    u64le(s.minOutNet),
    u16le(s.feeBps),
    u64le(s.expirySlot),
    u64le(s.nonce),
    routeHash,
    u16le(s.routeData.length),
    s.routeData,
    sig ?? new Uint8Array(0),
  );
}

/**
 * Decode 0x1d instruction data (e.g. before co-signing or relaying) and report
 * whether it passes the SDK guard. Never throws on malformed input.
 */
export function inspectJupiterSwapData(data) {
  if (!(data instanceof Uint8Array) || data.length < 69 || data[0] !== IX_PQ_JUPITER_SWAP) {
    return { ok: false, code: "NOT_JUPITER_SWAP", reason: "not a 0x1d Jupiter swap instruction" };
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const maxIn = dv.getBigUint64(1, true);
  const minOutNet = dv.getBigUint64(9, true);
  const feeBps = dv.getUint16(17, true);
  const expirySlot = dv.getBigUint64(19, true);
  const nonce = dv.getBigUint64(27, true);
  const routeHash = data.slice(35, 67);
  const routeLen = dv.getUint16(67, true);
  if (data.length < 69 + routeLen) {
    return { ok: false, code: "TRUNCATED", reason: "route_data shorter than route_len" };
  }
  const routeData = data.slice(69, 69 + routeLen);
  const routeHashValid = toHex(sha256Bytes(routeData)) === toHex(routeHash);
  const base = { maxIn, minOutNet, feeBps, expirySlot, nonce, routeHash, routeLen, routeHashValid };
  if (minOutNet <= 0n) {
    return { ...base, ok: false, code: "MIN_OUT_NET_NOT_POSITIVE", reason: "min_out_net must be > 0" };
  }
  if (!routeHashValid) return { ...base, ok: false, code: "BAD_ROUTE_HASH", reason: "route_hash does not match route_data" };
  if (feeBps < MIN_SWAP_FEE_BPS || feeBps > MAX_SWAP_FEE_BPS) {
    return { ...base, ok: false, code: "BAD_FEE_BPS", reason: "fee_bps outside 15..20" };
  }
  return { ...base, ok: true, code: "OK" };
}

/**
 * Advisory for callers assembling the Jupiter CPI account list: the deployed v3
 * program binds route_hash (the route instruction data) but not the remaining
 * account list passed to the Jupiter CPI. Verify every remaining account
 * client-side before signing or relaying.
 */
export const JUPITER_REMAINING_ACCOUNTS_ADVISORY =
  "Deployed v3 binds route_hash but not the Jupiter CPI remaining-account list; verify vault output ATA, mints and fee ATA client-side before signing or relaying a 0x1d swap.";
