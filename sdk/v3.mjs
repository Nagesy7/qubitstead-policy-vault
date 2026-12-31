// QubitStead Policy-Vault v3 (immutable Mainnet G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa)
// PDA helpers + instruction-data / instruction builders for opcodes 0x0f..0x21.
// Layouts verified against program/src/lib.rs (read-only). PQ signatures are produced by the
// caller's signer and appended; builders never hold secret keys.
// Developer-reviewed, not independently audited.

import { decodeBase58, encodeBase58, concatBytes, utf8 } from "./bytes.mjs";
import { findProgramAddress } from "./pda.mjs";
import {
  MAINNET_V3_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  IX_V3_INIT,
  IX_PROPOSE_ROTATION,
  IX_WOTS_KILL_SWITCH,
  IX_BATCH_SEAL,
  IX_EXEC_BATCH_LEAF,
  IX_EXECUTE_ROTATION,
  IX_INIT_TOMBSTONE,
  IX_REDEEM_HEIST_VOUCHER,
  IX_WOTS_UNFREEZE_RECOVER,
  IX_STAKE_ACTION,
  IX_INITIATE_HEIR_CLAIM,
  IX_VETO_HEIR_CLAIM,
  IX_FINALIZE_HEIR_CLAIM,
  IX_TOKEN_VOUCHER_CLAIM,
  IX_CONFIG_GUARDIAN,
  IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL,
  IX_GUARDIAN_CANCEL,
} from "./constants.mjs";
import { IX_CONFIG_HEIR_OR_HEARTBEAT, resolveHeirScheme } from "./heir-key-policy.mjs";
import { getScheme } from "./pq-verifier-registry.mjs";
import { SPL_TOKEN_ID } from "./constants.mjs";
import { IX_PQ_JUPITER_SWAP, buildJupiterSwapData } from "./jupiter-swap-guard.mjs";

export {
  MAINNET_V3_PROGRAM_ID,
  IX_V3_INIT,
  IX_PROPOSE_ROTATION,
  IX_WOTS_KILL_SWITCH,
  IX_BATCH_SEAL,
  IX_EXEC_BATCH_LEAF,
  IX_EXECUTE_ROTATION,
  IX_INIT_TOMBSTONE,
  IX_REDEEM_HEIST_VOUCHER,
  IX_WOTS_UNFREEZE_RECOVER,
  IX_STAKE_ACTION,
  IX_CONFIG_HEIR_OR_HEARTBEAT,
  IX_INITIATE_HEIR_CLAIM,
  IX_VETO_HEIR_CLAIM,
  IX_FINALIZE_HEIR_CLAIM,
  IX_PQ_JUPITER_SWAP,
  IX_TOKEN_VOUCHER_CLAIM,
  IX_CONFIG_GUARDIAN,
  IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL,
  IX_GUARDIAN_CANCEL,
};

export const V3_TOMBSTONE_SEED = "QSTOMB22";
export const V3_VAULT_AUTH_SEED = "QSVAULTAUTH";
export const V3_SYSVAR_INSTRUCTIONS = "Sysvar1nstructions1111111111111111111111111";
// Salted XMSS signature used by deployed v3 (Mainnet G23M..., Devnet Hqtpsu..., ELF SHA-256 430ef59c...391fcf):
// salt(16) || WOTS+(560) || depth-6 auth path(192) = 768 B.
export const V3_XMSS_SIG_LEN = 768;
// Older unsalted layout (WOTS+(560) || auth path(192)) used by v2.3.1 Mainnet 7VJJ... (ELF SHA-256 ee6bff60...f802).
export const V3_XMSS_SIG_LEN_LEGACY = 752;
export {
  V3_XMSS_SALT_LEN,
  V3_XMSS_FORMAT_SALTED_768,
  V3_XMSS_FORMAT_LEGACY_752,
  v3XmssFormatForProgram,
  v3XmssSigLenForFormat,
  deriveV3XmssTree,
  signV3XmssRaw,
  verifyV3Xmss,
  createV3XmssSigner,
  createMemoryLeafStore,
  createTestOnlyMemoryLeafStore,
  decodeV3XmssTombstoneBitmaps,
  V3_XMSS_TOMBSTONE_KILL_BITMAP_OFFSET,
  V3_XMSS_TOMBSTONE_VOUCHER_BITMAP_OFFSET,
  createKeyValueLeafStore,
  createNodeFileLeafStore,
  preflightV3XmssSpend,
} from "./src/v3-xmss.mjs";
import { v3XmssFormatForProgram, v3XmssSigLenForFormat, V3_XMSS_SALTED_768_PROGRAMS, V3_XMSS_LEGACY_752_PROGRAMS } from "./src/v3-xmss.mjs";
export const V3_VAULT_STATE_LEN = 480;
export const V3_TOMBSTONE_STATE_LEN = 80;

// Usable verifier IDs on deployed v3. The program stores 0..2, but only 2 (XMSS-WOTS+)
// can be verified: the external Falcon-512 (0) and ML-DSA-44 (1) verifiers are unavailable.
export const V3_ACTIVE_VERIFIER_IDS = Object.freeze([2]);
export const V3_DEFAULT_VERIFIER_ID = 2;
export const V3_JUPITER_V6_PROGRAM_ID = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
export const V3_MAX_JUPITER_REMAINING_ACCOUNTS = 32;
/** Fail-closed: verifier id must name a PQ scheme usable on deployed v3 (only 2 = XMSS-WOTS+). */
export function assertV3ActiveVerifierId(value, label = "verifierId") {
  const v = typeof value === "number" || (typeof value === "string" && /^[0-9]+$/.test(value)) ? Number(value) : NaN;
  if (v === 0 || v === 1) {
    throw new Error(label + " " + v + " (" + (v === 0 ? "Falcon-512" : "ML-DSA-44") + ") is not usable on deployed Policy-Vault v3: its external verifier is unavailable, so the key cannot sign. Use 2 (XMSS-WOTS+).");
  }
  const scheme = Number.isInteger(v) ? getScheme(v) : null;
  if (!scheme || !scheme.pqSafe || scheme.deprecated || !V3_ACTIVE_VERIFIER_IDS.includes(v)) {
    throw new Error(label + " must be an active Policy-Vault v3 verifier id (2 = XMSS-WOTS+)");
  }
  return v;
}
function verifierOrDefault(value, label) {
  return assertV3ActiveVerifierId(value === undefined ? V3_DEFAULT_VERIFIER_ID : value, label);
}

function key32(value, label) {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) throw new Error(label + " must be 32 bytes");
    return value;
  }
  if (typeof value !== "string") throw new Error(label + " is required");
  return decodeBase58(value, 32);
}
function b58(value, label) { return encodeBase58(key32(value, label)); }
function bytesOf(value, len, label) {
  let b;
  if (value instanceof Uint8Array) b = value;
  else if (typeof value === "string" && /^[0-9a-fA-F]*$/.test(value) && value.length % 2 === 0) {
    b = new Uint8Array(value.length / 2);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  } else throw new Error(label + " must be bytes or hex");
  if (len !== null && b.length !== len) throw new Error(label + " must be " + len + " bytes");
  return b;
}
function u64le(value, label) {
  let v;
  if (typeof value === "bigint") v = value;
  else if (typeof value === "number" && Number.isSafeInteger(value)) v = BigInt(value);
  else if (typeof value === "string" && /^[0-9]+$/.test(value)) v = BigInt(value);
  else throw new Error(label + " must be an unsigned integer");
  if (v < 0n || v > (1n << 64n) - 1n) throw new Error(label + " out of u64 range");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, true);
  return out;
}
function i64le(value, label) {
  let v = typeof value === "bigint" ? value : BigInt(value);
  if (v < -(1n << 63n) || v > (1n << 63n) - 1n) throw new Error(label + " out of i64 range");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigInt64(0, v, true);
  return out;
}
function u32le(value, label) {
  const v = Number(value);
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new Error(label + " out of u32 range");
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, v, true);
  return out;
}
function u8(value, label) {
  const v = Number(value);
  if (!Number.isInteger(v) || v < 0 || v > 255) throw new Error(label + " out of u8 range");
  return new Uint8Array([v]);
}
function sig(value, label = "signature") {
  if (value === undefined || value === null) return new Uint8Array(0);
  if (!(value instanceof Uint8Array)) throw new Error(label + " must be Uint8Array");
  return value;
}
function meta(pubkey, isSigner, isWritable, label) {
  return { pubkey: b58(pubkey, label), isSigner, isWritable };
}
function ix(keys, data, programId) {
  return { programId: b58(programId ?? MAINNET_V3_PROGRAM_ID, "programId"), keys, data };
}
const opt = (a) => a || {};

// ---------------- PDAs ----------------
/** Canonical tombstone PDA: ["QSTOMB22", vault] (lib.rs ix_init_v22 / OFF_TOMB_ADDR). */
export function findV3TombstonePda(vault, programId = MAINNET_V3_PROGRAM_ID) {
  const f = findProgramAddress([utf8(V3_TOMBSTONE_SEED), key32(vault, "vault")], programId);
  return { pda: f.address, pdaB58: f.addressB58, bump: f.bump };
}
/** Vault signer PDA: ["QSVAULTAUTH", vault] (lib.rs VAULT_AUTH_SEED; used by 0x18, 0x1d, 0x1e). */
export function findV3VaultAuthPda(vault, programId = MAINNET_V3_PROGRAM_ID) {
  const f = findProgramAddress([utf8(V3_VAULT_AUTH_SEED), key32(vault, "vault")], programId);
  return { pda: f.address, pdaB58: f.addressB58, bump: f.bump };
}

// ---------------- 0x0f init ----------------
// Data: primary_vid(1) | kill_vid(1) | primary_pkh(32) | kill_root(32) | voucher_root(32) | per_tx_cap(8) | max_win_ops(4) | max_win_lamports(8) = 118 B
export function buildV3InitData(a) {
  a = opt(a);
  const primaryVid = verifierOrDefault(a.primaryVerifierId, "primaryVerifierId");
  const killVid = a.killVerifierId ?? 2;
  if (killVid !== 2) throw new Error("killVerifierId must be 2 (VERIFIER_WOTS16_SHA256)");
  const body = concatBytes(
    u8(primaryVid, "primaryVerifierId"), u8(killVid, "killVerifierId"),
    bytesOf(a.primaryPkHash, 32, "primaryPkHash"), bytesOf(a.killRoot, 32, "killRoot"), bytesOf(a.voucherRoot, 32, "voucherRoot"),
    u64le(a.perTxCap, "perTxCap"), u32le(a.maxWinOps, "maxWinOps"), u64le(a.maxWinLamports, "maxWinLamports"),
  );
  if (body.length !== 118) throw new Error("init payload length mismatch");
  return concatBytes(new Uint8Array([IX_V3_INIT]), body);
}
export function buildV3InitIx(a) {
  a = opt(a);
  return ix([meta(a.vault, Boolean(a.vaultIsSigner), true, "vault")], buildV3InitData(a), a.programId);
}

// ---------------- 0x10 propose rotation ----------------
// Data: new_vid(1) | new_pkh(32) | expected_nonce(8) | sig(..)
export function buildV3ProposeRotationData(a) {
  a = opt(a);
  const newVid = assertV3ActiveVerifierId(a.newVerifierId, "newVerifierId");
  return concatBytes(new Uint8Array([IX_PROPOSE_ROTATION]), u8(newVid, "newVerifierId"), bytesOf(a.newPkHash, 32, "newPkHash"), u64le(a.expectedNonce, "expectedNonce"), sig(a.signature));
}
export function buildV3ProposeRotationIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3ProposeRotationData(a), a.programId);
}

// ---------------- 0x14 execute rotation (no data beyond opcode) ----------------
// Optional a.pendingVerifierId (read from vault state) is checked so a non-XMSS pending key is not committed.
export function buildV3ExecuteRotationData(a) {
  a = opt(a);
  if (a.pendingVerifierId !== undefined) assertV3ActiveVerifierId(a.pendingVerifierId, "pendingVerifierId");
  return new Uint8Array([IX_EXECUTE_ROTATION]);
}
export function buildV3ExecuteRotationIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault")], buildV3ExecuteRotationData(a), a.programId);
}

// Expected XMSS length follows the target program: v3 -> 768 salted, v2.3.1 -> 752 legacy.
// a.programId may be base58 or 32 bytes. a.elfSha256 must agree with a known programId;
// for a custom programId it selects the format. a.legacyUnsalted752 === true selects 752
// but is refused for a known v3 program or ELF.
function xmssSig(a, label) {
  const name = label || "xmssSignature";
  const has = (v) => v !== undefined && v !== null;
  const pid = has(a.programId) ? b58(a.programId, "programId") : null;
  const known = pid !== null && (Object.hasOwn(V3_XMSS_SALTED_768_PROGRAMS, pid) || Object.hasOwn(V3_XMSS_LEGACY_752_PROGRAMS, pid));
  const elf = has(a.elfSha256) ? a.elfSha256 : null;
  let expected = V3_XMSS_SIG_LEN;
  if (known || elf !== null) {
    expected = v3XmssSigLenForFormat(v3XmssFormatForProgram({ programId: known ? pid : null, elfSha256: elf }));
    if (a.legacyUnsalted752 === true && expected !== V3_XMSS_SIG_LEN_LEGACY) {
      throw new Error("legacyUnsalted752 cannot be used with deployed v3, which requires a 768-byte XMSS signature");
    }
  } else if (a.legacyUnsalted752 === true) expected = V3_XMSS_SIG_LEN_LEGACY;
  else if (pid !== null) {
    throw new Error("unknown target program for XMSS format selection: " + pid + ". Pass elfSha256 of a known deployment, or legacyUnsalted752: true for a 752-byte deployment.");
  }
  const b = bytesOf(a.xmssSignature, null, name);
  if (b.length !== expected) {
    const hint = expected === V3_XMSS_SIG_LEN
      ? " (deployed v3 uses salted 768-byte signatures; for v2.3.1 or Devnet v2.2 pass that programId, or legacyUnsalted752: true)"
      : " (legacy 752-byte target selected by programId, elfSha256 or legacyUnsalted752)";
    throw new Error(name + " must be " + expected + " bytes" + hint);
  }
  return b;
}

// ---------------- 0x11 kill switch ----------------
// Data: leaf_index(1) | expected_epoch(8) | sig_768 = 777 B (legacy 752 -> 761 B)
export function buildV3KillSwitchData(a) {
  a = opt(a);
  return concatBytes(new Uint8Array([IX_WOTS_KILL_SWITCH]), u8(a.leafIndex, "leafIndex"), u64le(a.expectedEpoch, "expectedEpoch"), xmssSig(a));
}
export function buildV3KillSwitchIx(a) {
  a = opt(a);
  const tomb = a.tombstone ?? findV3TombstonePda(a.vault, a.programId ?? MAINNET_V3_PROGRAM_ID).pdaB58;
  return ix([meta(a.vault, false, true, "vault"), meta(tomb, false, true, "tombstone")], buildV3KillSwitchData(a), a.programId);
}

// ---------------- 0x17 unfreeze / recover ----------------
// Data: leaf_index(1) | expected_epoch(8) | new_primary_vid(1) | new_primary_pkh(32) | sig_768 = 810 B (legacy 752 -> 794 B)
export function buildV3UnfreezeRecoverData(a) {
  a = opt(a);
  const newVid = assertV3ActiveVerifierId(a.newPrimaryVerifierId, "newPrimaryVerifierId");
  return concatBytes(new Uint8Array([IX_WOTS_UNFREEZE_RECOVER]), u8(a.leafIndex, "leafIndex"), u64le(a.expectedEpoch, "expectedEpoch"), u8(newVid, "newPrimaryVerifierId"), bytesOf(a.newPrimaryPkHash, 32, "newPrimaryPkHash"), xmssSig(a));
}
export function buildV3UnfreezeRecoverIx(a) {
  a = opt(a);
  const tomb = a.tombstone ?? findV3TombstonePda(a.vault, a.programId ?? MAINNET_V3_PROGRAM_ID).pdaB58;
  return ix([meta(a.vault, false, true, "vault"), meta(tomb, false, true, "tombstone")], buildV3UnfreezeRecoverData(a), a.programId);
}

// ---------------- 0x12 batch seal ----------------
// Data: batch_root(32) | batch_cap(8) | slot_expiry(8) | num_leaves(1) | expected_nonce(8) | sig(..)
export function buildV3BatchSealData(a) {
  a = opt(a);
  const n = Number(a.numLeaves);
  if (!Number.isInteger(n) || n < 1 || n > 32) throw new Error("numLeaves must be 1..32");
  return concatBytes(new Uint8Array([IX_BATCH_SEAL]), bytesOf(a.batchRoot, 32, "batchRoot"), u64le(a.batchCap, "batchCap"), u64le(a.slotExpiry, "slotExpiry"), u8(n, "numLeaves"), u64le(a.expectedNonce, "expectedNonce"), sig(a.signature));
}
export function buildV3BatchSealIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3BatchSealData(a), a.programId);
}

// ---------------- 0x13 exec batch leaf ----------------
// Data: leaf_index(1) | amount(8) | tag(32) | proof_len(1) | proof(proof_len*32), proof_len <= 6
export function buildV3ExecBatchLeafData(a) {
  a = opt(a);
  const proof = a.proof ?? [];
  if (!Array.isArray(proof) || proof.length > 6) throw new Error("proof must be an array of at most 6 nodes");
  return concatBytes(new Uint8Array([IX_EXEC_BATCH_LEAF]), u8(a.leafIndex, "leafIndex"), u64le(a.amount, "amount"), bytesOf(a.tag, 32, "tag"), u8(proof.length, "proofLen"), ...proof.map((p, i) => bytesOf(p, 32, "proof[" + i + "]")));
}
export function buildV3ExecBatchLeafIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault"), meta(a.destination, false, true, "destination"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3ExecBatchLeafData(a), a.programId);
}

// ---------------- 0x15 init tombstone ----------------
export function buildV3InitTombstoneData() { return new Uint8Array([IX_INIT_TOMBSTONE]); }
export function buildV3InitTombstoneIx(a) {
  a = opt(a);
  const tomb = a.tombstone ?? findV3TombstonePda(a.vault, a.programId ?? MAINNET_V3_PROGRAM_ID).pdaB58;
  return ix([meta(tomb, false, true, "tombstone"), meta(a.vault, false, false, "vault"), meta(a.payer, true, true, "payer"), meta(SYSTEM_PROGRAM_ID, false, false, "system")], buildV3InitTombstoneData(), a.programId);
}

// ---------------- 0x16 heist voucher ----------------
// Data: leaf_index(1) | voucher_id(8) | expiry_slot(8) | amount(8) | clue_hash(32) | sig_768 = 825 B (legacy 752 -> 809 B)
export function buildV3RedeemHeistVoucherData(a) {
  a = opt(a);
  return concatBytes(new Uint8Array([IX_REDEEM_HEIST_VOUCHER]), u8(a.leafIndex, "leafIndex"), u64le(a.voucherId, "voucherId"), u64le(a.expirySlot, "expirySlot"), u64le(a.amount, "amount"), bytesOf(a.clueHash, 32, "clueHash"), xmssSig(a));
}
export function buildV3RedeemHeistVoucherIx(a) {
  a = opt(a);
  const tomb = a.tombstone ?? findV3TombstonePda(a.vault, a.programId ?? MAINNET_V3_PROGRAM_ID).pdaB58;
  return ix([meta(a.vault, false, true, "vault"), meta(tomb, false, true, "tombstone"), meta(a.recipient, false, true, "recipient")], buildV3RedeemHeistVoucherData(a), a.programId);
}

// ---------------- 0x18 stake action ----------------
// Data: sub_op(1: 0=Init, 1=Delegate, 2=Deactivate, 3=Withdraw) | expected_nonce(8) | amount(8) | sig(..)
export function buildV3StakeActionData(a) {
  a = opt(a);
  const sub = Number(a.subOp);
  if (!Number.isInteger(sub) || sub < 0 || sub > 3) throw new Error("subOp must be 0..3");
  return concatBytes(new Uint8Array([IX_STAKE_ACTION]), u8(sub, "subOp"), u64le(a.expectedNonce, "expectedNonce"), u64le(a.amount ?? 0, "amount"), sig(a.signature));
}
export function buildV3StakeActionIx(a) {
  a = opt(a);
  const auth = a.vaultAuth ?? findV3VaultAuthPda(a.vault, a.programId ?? MAINNET_V3_PROGRAM_ID).pdaB58;
  const rest = (a.stakeAccounts ?? []).map((k, i) => (k && typeof k === "object" && "pubkey" in k ? meta(k.pubkey, Boolean(k.isSigner), Boolean(k.isWritable), "stakeAccounts[" + i + "]") : meta(k, false, false, "stakeAccounts[" + i + "]")));
  return ix([meta(a.vault, false, true, "vault"), meta(auth, false, true, "vaultAuth"), meta(a.stakeAccount, false, true, "stakeAccount"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar"), meta(a.stakeProgram ?? "Stake11111111111111111111111111111111111111", false, false, "stakeProgram"), ...rest], buildV3StakeActionData(a), a.programId);
}

// ---------------- 0x19 heir / heartbeat config ----------------
// Data: set_config(1) | heir_vid(1) | heir_pq_root(32) | heir_kill_root(32) | inactivity_secs(8) | timelock_secs(8) | expected_nonce(8) | sig(..) = 90+ B
export function buildV3ConfigHeirOrHeartbeatData(a) {
  a = opt(a);
  const setConfig = a.setConfig === undefined ? 1 : Number(a.setConfig);
  if (setConfig !== 0 && setConfig !== 1) throw new Error("setConfig must be 0 or 1");
  let heirVid;
  if (setConfig === 1) {
    // Heir guardrail: delegate to heir-key-policy.mjs (XMSS-WOTS+ only, explicit opt-in).
    if (a.heirVerifierId != null && a.heirScheme != null && getScheme(a.heirVerifierId)?.verifierId !== getScheme(a.heirScheme)?.verifierId) throw new Error("heirVerifierId and heirScheme disagree");
    const heir = resolveHeirScheme(a.heirVerifierId ?? a.heirScheme ?? undefined, { allowStatefulHeir: a.allowUnsafeStatefulHeir === true || a.allowStatefulHeir === true });
    heirVid = heir.verifierId;
  } else {
    // Heartbeat-only (set_config = 0): the program ignores heir fields, so no key is set.
    // The byte is still part of the signed digest, so keep the historical default of 0.
    heirVid = a.heirVerifierId === undefined ? 0 : Number(a.heirVerifierId);
    if (![0, 1, 2].includes(heirVid)) throw new Error("heirVerifierId must be 0, 1 or 2 for a heartbeat-only update");
  }
  return concatBytes(new Uint8Array([IX_CONFIG_HEIR_OR_HEARTBEAT]), u8(setConfig, "setConfig"), u8(heirVid, "heirVerifierId"), bytesOf(a.heirPqRoot ?? new Uint8Array(32), 32, "heirPqRoot"), bytesOf(a.heirKillRoot ?? new Uint8Array(32), 32, "heirKillRoot"), i64le(a.inactivitySecs ?? 0, "inactivitySecs"), i64le(a.timelockSecs ?? 0, "timelockSecs"), u64le(a.expectedNonce, "expectedNonce"), sig(a.signature));
}
export function buildV3ConfigHeirOrHeartbeatIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3ConfigHeirOrHeartbeatData(a), a.programId);
}

// ---------------- 0x1a / 0x1b / 0x1c heir claim ----------------
export function buildV3InitiateHeirClaimData(a) {
  a = opt(a);
  if (a.heirVerifierId !== undefined) assertV3ActiveVerifierId(a.heirVerifierId, "heirVerifierId");
  return concatBytes(new Uint8Array([IX_INITIATE_HEIR_CLAIM]), u64le(a.expectedNonce, "expectedNonce"), u8(a.heirLeaf, "heirLeaf"), sig(a.signature));
}
export function buildV3InitiateHeirClaimIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3InitiateHeirClaimData(a), a.programId);
}
export function buildV3VetoHeirClaimData(a) {
  a = opt(a);
  return concatBytes(new Uint8Array([IX_VETO_HEIR_CLAIM]), u64le(a.expectedNonce, "expectedNonce"), sig(a.signature));
}
export function buildV3VetoHeirClaimIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3VetoHeirClaimData(a), a.programId);
}
export function buildV3FinalizeHeirClaimData(a) {
  a = opt(a);
  if (a.heirVerifierId !== undefined) assertV3ActiveVerifierId(a.heirVerifierId, "heirVerifierId");
  return concatBytes(new Uint8Array([IX_FINALIZE_HEIR_CLAIM]), u64le(a.expectedNonce, "expectedNonce"), u8(a.heirLeaf, "heirLeaf"), sig(a.signature));
}
export function buildV3FinalizeHeirClaimIx(a) {
  a = opt(a);
  const tomb = a.tombstone ?? findV3TombstonePda(a.vault, a.programId ?? MAINNET_V3_PROGRAM_ID).pdaB58;
  return ix([meta(a.vault, false, true, "vault"), meta(tomb, false, true, "tombstone"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3FinalizeHeirClaimData(a), a.programId);
}

// ---------------- 0x1d jupiter swap (delegates to the developer-reviewed 1.6.2 builder) ----------------
export function buildV3JupiterSwapData(a) { return buildJupiterSwapData(a); }
/**
 * 0x1d instruction. Accounts: [0] vault (w), [1] vault_auth PDA (w), [2] vault_in_ata (w), [3] vault_out_ata (w),
 * [4] input_mint, [5] output_mint, [6] fee_ata (w), [7] out_token_program, [8] jupiter_program, [9] sysvar_ixs,
 * [10..] jup_remaining_accounts (<= 32, passed through in caller order with their signer/writable flags).
 */
export function buildV3JupiterSwapIx(a) {
  a = opt(a);
  const pid = a.programId ?? MAINNET_V3_PROGRAM_ID;
  const auth = a.vaultAuth ?? findV3VaultAuthPda(a.vault, pid).pdaB58;
  const remaining = a.remainingAccounts ?? a.jupiterRemainingAccounts ?? [];
  if (!Array.isArray(remaining)) throw new Error("remainingAccounts must be an array");
  if (remaining.length > V3_MAX_JUPITER_REMAINING_ACCOUNTS) throw new Error("at most 32 Jupiter remaining accounts");
  const rest = remaining.map((k, i) => {
    if (k && typeof k === "object" && !(k instanceof Uint8Array) && "pubkey" in k) return meta(k.pubkey, Boolean(k.isSigner), Boolean(k.isWritable), "remainingAccounts[" + i + "]");
    return meta(k, false, false, "remainingAccounts[" + i + "]");
  });
  const data = buildJupiterSwapData({ ...a, programId: pid });
  return ix([
    meta(a.vault, false, true, "vault"), meta(auth, false, true, "vaultAuth"),
    meta(a.vaultInAta, false, true, "vaultInAta"), meta(a.vaultOutAta, false, true, "vaultOutAta"),
    meta(a.inputMint ?? a.inMint, false, false, "inputMint"), meta(a.outputMint ?? a.outMint, false, false, "outputMint"),
    meta(a.feeAta, false, true, "feeAta"), meta(a.outTokenProgram ?? SPL_TOKEN_ID, false, false, "outTokenProgram"),
    meta(a.jupiterProgram ?? V3_JUPITER_V6_PROGRAM_ID, false, false, "jupiterProgram"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar"),
    ...rest,
  ], data, a.programId);
}

// ---------------- 0x1e token voucher claim ----------------
// Data: leaf_index(1) | amount(8) | sig_768 = 777 B (legacy 752 -> 761 B)
export function buildV3TokenVoucherClaimData(a) {
  a = opt(a);
  return concatBytes(new Uint8Array([IX_TOKEN_VOUCHER_CLAIM]), u8(a.leafIndex, "leafIndex"), u64le(a.amount, "amount"), xmssSig(a));
}
export function buildV3TokenVoucherClaimIx(a) {
  a = opt(a);
  const pid = a.programId ?? MAINNET_V3_PROGRAM_ID;
  const tomb = a.tombstone ?? findV3TombstonePda(a.vault, pid).pdaB58;
  const auth = a.vaultAuth ?? findV3VaultAuthPda(a.vault, pid).pdaB58;
  return ix([
    meta(a.vault, false, true, "vault"), meta(tomb, false, true, "tombstone"), meta(auth, false, false, "vaultAuth"),
    meta(a.vaultTokenAta, false, true, "vaultTokenAta"), meta(a.recipientAta, false, true, "recipientAta"),
    meta(a.mint, false, false, "mint"), meta(a.tokenProgram, false, false, "tokenProgram"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar"),
  ], buildV3TokenVoucherClaimData(a), a.programId);
}

// ---------------- 0x1f guardian config ----------------
// Data: guardian_pubkey(32) | wd_timelock_secs(8) | expected_nonce(8) | sig(..) = 48+ B
export function buildV3ConfigGuardianData(a) {
  a = opt(a);
  return concatBytes(new Uint8Array([IX_CONFIG_GUARDIAN]), a.guardian ? key32(a.guardian, "guardian") : new Uint8Array(32), i64le(a.wdTimelockSecs, "wdTimelockSecs"), u64le(a.expectedNonce, "expectedNonce"), sig(a.signature));
}
export function buildV3ConfigGuardianIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3ConfigGuardianData(a), a.programId);
}

// ---------------- 0x20 large withdrawal queue / execute ----------------
// mode=0: 0 | amount(8) | expected_nonce(8) | sig(..) ; mode=1: 1
export function buildV3QueueLargeWithdrawalData(a) {
  a = opt(a);
  return concatBytes(new Uint8Array([IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL, 0]), u64le(a.amount, "amount"), u64le(a.expectedNonce, "expectedNonce"), sig(a.signature));
}
export function buildV3ExecuteLargeWithdrawalData() {
  return new Uint8Array([IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL, 1]);
}
export function buildV3QueueLargeWithdrawalIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault"), meta(a.destination, false, false, "destination"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3QueueLargeWithdrawalData(a), a.programId);
}
export function buildV3ExecuteLargeWithdrawalIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault"), meta(a.destination, false, true, "destination"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3ExecuteLargeWithdrawalData(), a.programId);
}

// ---------------- 0x21 guardian cancel ----------------
export function buildV3GuardianCancelData(a) {
  a = opt(a);
  const f = a.alsoFreeze ? 1 : 0;
  return new Uint8Array([IX_GUARDIAN_CANCEL, f]);
}
export function buildV3GuardianCancelIx(a) {
  a = opt(a);
  return ix([meta(a.vault, false, true, "vault"), meta(a.guardian, true, false, "guardian"), meta(V3_SYSVAR_INSTRUCTIONS, false, false, "sysvar")], buildV3GuardianCancelData(a), a.programId);
}
