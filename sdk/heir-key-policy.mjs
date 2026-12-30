// QubitStead Policy-Vault v3 — heir key policy (SDK 1.10.1)
// Only XMSS-WOTS+ (verifier id 2) is usable on deployed Policy-Vault v3.
// Falcon-512 (0) and ML-DSA-44 (1) are refused because their external verifiers
// are not available to the deployed program. The stateful opt-in is kept.
// Dispatch stays algorithm-agnostic through pq-verifier-registry.mjs verifier IDs.
// Status: Developer-reviewed, not independently audited.

import { getScheme, PQ_SCHEMES } from "./pq-verifier-registry.mjs";
import { sha256Bytes, decodeBase58, utf8, concatBytes, toHex } from "./bytes.mjs";

export const IX_CONFIG_HEIR_OR_HEARTBEAT = 0x19;
export const HEARTBEAT_DOMAIN = "QBTSTD:HEARTBEAT:v23";
export const DEFAULT_HEIR_SCHEME = "xmss-wots-sha256";
/** Stateless heir schemes usable on deployed v3. Empty since SDK 1.10.1; kept for API compatibility. */
export const STATELESS_HEIR_SCHEMES = Object.freeze([]);
// Deployed v3 stores verifier ids 0..2, but only 2 (XMSS-WOTS+) can actually be verified.
export const V3_ACTIVE_HEIR_VERIFIER_IDS = Object.freeze([2]);
const UNAVAILABLE_HEIR_VERIFIER_IDS = Object.freeze([0, 1]);
const UNAVAILABLE_HEIR_REASON =
  "Falcon-512 and ML-DSA-44 signatures cannot be verified by deployed Policy-Vault v3, so an heir using one cannot claim. Use XMSS-WOTS+ (verifier id 2).";
export const MIN_HEIR_WINDOW_SECS = 2_592_000n;
export const MAX_HEIR_WINDOW_SECS = 31_536_000n;
export const MIN_HEIR_TIMELOCK_SECS = 2_592_000n;
export const MAX_HEIR_TIMELOCK_SECS = 7_776_000n;
export const POLICY_VAULT_V3_MAINNET_PROGRAM_ID = "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa";

export const STATEFUL_HEIR_WARNING =
  "Stateful XMSS-WOTS+ heir key: every one-time leaf must sign at most once. Repeated heir-claim initiate/veto cycles or leaves already spent by the primary authority can reuse a leaf and weaken the signature. Switching from heir A to B and back to A resets A's on-chain leaf counter. Use a dedicated heir tree, never reinstall an earlier one, and track every spent leaf durably.";

export class HeirKeyPolicyError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "HeirKeyPolicyError";
    this.code = code;
  }
}

function isStateful(scheme) {
  return typeof scheme.family === "string" && scheme.family.includes("stateful");
}

/**
 * Resolve the heir verifier. With no scheme, defaults to XMSS-WOTS+.
 * Stateful XMSS-WOTS+ still requires allowStatefulHeir === true, and even
 * then a warning is returned. Schemes not usable on deployed v3 fail closed.
 */
export function resolveHeirScheme(scheme, opts = {}) {
  const requested = scheme === undefined || scheme === null || scheme === "" ? DEFAULT_HEIR_SCHEME : scheme;
  const meta = getScheme(requested);
  if (!meta) throw new HeirKeyPolicyError(`Unknown heir signature scheme: ${String(requested)}`, "UNKNOWN_SCHEME");
  if (!meta.pqSafe || meta.deprecated) {
    throw new HeirKeyPolicyError(`Heir scheme ${meta.algId} is not an active post-quantum scheme`, "NOT_PQ");
  }
  if (UNAVAILABLE_HEIR_VERIFIER_IDS.includes(meta.verifierId)) {
    throw new HeirKeyPolicyError(`Heir scheme ${meta.algId} (verifier_id ${meta.verifierId}) is not usable. ${UNAVAILABLE_HEIR_REASON}`, "VERIFIER_NOT_ACTIVE_ON_V3");
  }
  if (!V3_ACTIVE_HEIR_VERIFIER_IDS.includes(meta.verifierId)) {
    throw new HeirKeyPolicyError(
      `Heir scheme ${meta.algId} (verifier_id ${meta.verifierId}) is not active on deployed Policy-Vault v3; use XMSS-WOTS+ (verifier id 2)`,
      "VERIFIER_NOT_ACTIVE_ON_V3",
    );
  }
  const stateful = isStateful(meta);
  const warnings = [];
  if (stateful) {
    if (opts.allowStatefulHeir !== true) {
      throw new HeirKeyPolicyError(
        `Refusing stateful heir scheme ${meta.algId}. ${STATEFUL_HEIR_WARNING} Pass allowStatefulHeir: true only if the heir can guarantee one-time leaf discipline.`,
        "STATEFUL_HEIR_KEY",
      );
    }
    warnings.push(STATEFUL_HEIR_WARNING);
  }
  return {
    algId: meta.algId,
    verifierId: meta.verifierId,
    stateful,
    isDefault: requested === DEFAULT_HEIR_SCHEME && (scheme === undefined || scheme === null || scheme === ""),
    warnings,
  };
}

/** Inspect an heir verifier_id already stored on-chain (e.g. from vault state byte OFF_HEIR_VID). */
export function inspectHeirVerifierId(verifierId) {
  const meta = getScheme(verifierId);
  if (!meta) return { ok: false, code: "UNKNOWN_VERIFIER_ID", warnings: [] };
  const stateful = isStateful(meta);
  return {
    ok: V3_ACTIVE_HEIR_VERIFIER_IDS.includes(meta.verifierId),
    algId: meta.algId,
    verifierId: meta.verifierId,
    stateful,
    recommended: STATELESS_HEIR_SCHEMES.includes(meta.algId),
    warnings: stateful ? [STATEFUL_HEIR_WARNING] : UNAVAILABLE_HEIR_VERIFIER_IDS.includes(meta.verifierId) ? [UNAVAILABLE_HEIR_REASON] : [],
  };
}

function key32(value, label, allowZero = false) {
  let b;
  if (value instanceof Uint8Array) b = value;
  else if (typeof value === "string") {
    try { b = decodeBase58(value, 32); } catch { throw new HeirKeyPolicyError(`${label} must be a base58 32-byte value`, "BAD_BYTES32"); }
  } else if (allowZero && (value === undefined || value === null)) b = new Uint8Array(32);
  else throw new HeirKeyPolicyError(`${label} is required (32-byte Uint8Array or base58)`, "BAD_BYTES32");
  if (b.length !== 32) throw new HeirKeyPolicyError(`${label} must be 32 bytes`, "BAD_BYTES32");
  if (!allowZero && b.every((x) => x === 0)) throw new HeirKeyPolicyError(`${label} must not be all zeros`, "BAD_BYTES32");
  return b;
}

function i64(value, label, min, max) {
  let v;
  try { v = BigInt(value); } catch { throw new HeirKeyPolicyError(`${label} must be an integer`, "BAD_I64"); }
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new HeirKeyPolicyError(`${label} must be a safe integer`, "BAD_I64");
  if (v < min || v > max) throw new HeirKeyPolicyError(`${label} must be between ${min} and ${max} seconds`, "OUT_OF_RANGE");
  return v;
}

function u64(value, label) {
  let v;
  try { v = BigInt(value); } catch { throw new HeirKeyPolicyError(`${label} must be an unsigned integer`, "BAD_U64"); }
  if (v < 0n || v > (1n << 64n) - 1n) throw new HeirKeyPolicyError(`${label} out of u64 range`, "BAD_U64");
  return v;
}

function le(v, n) {
  const b = new Uint8Array(n);
  const dv = new DataView(b.buffer);
  if (n === 8) dv.setBigUint64(0, BigInt.asUintN(64, v), true);
  return b;
}

/**
 * Build the 0x19 heir-config signing digest and unsigned instruction data.
 * Layout: [0x19] | set_config(1)=1 | heir_vid(1) | heir_pq_root(32) | heir_kill_root(32)
 *         | inactivity_secs(8) | timelock_secs(8) | expected_nonce(8) | sig(..)
 * Digest: sha256("QBTSTD:HEARTBEAT:v23" || program_id || vault || nonce || [1, heir_vid]
 *         || heir_pq_root || heir_kill_root || inactivity_secs || timelock_secs)
 */
export function buildHeirConfig(args = {}) {
  if (args.heirScheme != null && args.heirVerifierId != null && getScheme(args.heirScheme)?.verifierId !== getScheme(args.heirVerifierId)?.verifierId) {
    throw new HeirKeyPolicyError("heirScheme and heirVerifierId disagree", "SCHEME_MISMATCH");
  }
  const heir = resolveHeirScheme(args.heirScheme ?? args.heirVerifierId, { allowStatefulHeir: args.allowStatefulHeir });
  const programId = key32(args.programId ?? POLICY_VAULT_V3_MAINNET_PROGRAM_ID, "programId");
  const vault = key32(args.vault, "vault");
  const heirPqRoot = key32(args.heirPqRoot, "heirPqRoot");
  const heirKillRoot = key32(args.heirKillRoot, "heirKillRoot", true);
  const inactivity = i64(args.inactivitySecs, "inactivitySecs", MIN_HEIR_WINDOW_SECS, MAX_HEIR_WINDOW_SECS);
  const timelock = i64(args.timelockSecs, "timelockSecs", MIN_HEIR_TIMELOCK_SECS, MAX_HEIR_TIMELOCK_SECS);
  const nonce = u64(args.nonce ?? args.expectedNonce, "expected_nonce");
  const digest = sha256Bytes(concatBytes(
    utf8(HEARTBEAT_DOMAIN),
    programId,
    vault,
    le(nonce, 8),
    new Uint8Array([1, heir.verifierId]),
    heirPqRoot,
    heirKillRoot,
    le(inactivity, 8),
    le(timelock, 8),
  ));
  const sig = args.signature;
  if (sig !== undefined && !(sig instanceof Uint8Array)) throw new HeirKeyPolicyError("signature must be a Uint8Array", "BAD_SIGNATURE");
  const data = concatBytes(
    new Uint8Array([IX_CONFIG_HEIR_OR_HEARTBEAT, 1, heir.verifierId]),
    heirPqRoot,
    heirKillRoot,
    le(inactivity, 8),
    le(timelock, 8),
    le(nonce, 8),
    sig ?? new Uint8Array(0),
  );
  return { data, digest, digestHex: toHex(digest), heirScheme: heir.algId, heirVerifierId: heir.verifierId, stateful: heir.stateful, warnings: heir.warnings };
}

export { PQ_SCHEMES };
