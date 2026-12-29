import { decodeBase58, encodeBase58, concatBytes } from "./bytes.mjs";
import {
  POLICY_VAULT_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  IX_INITIALIZE_VAULT,
  IX_DELEGATE_EXECUTE_CPI,
  IX_ROOT_ACTION,
  IX_WATCHTOWER_FREEZE,
  IX_HEARTBEAT_CHECKIN,
  IX_DURESS_TRIGGER,
  IX_HEIR_RECOVER,
  IX_INIT_CASH_NOTE,
  IX_REDEEM_CASH_NOTE,
  IX_DELEGATE_TRANSFER_SOL,
  IX_RECLAIM_CASH_NOTE,
  ACTION_FREEZE,
  ACTION_UNFREEZE,
  ACTION_ROTATE_WATCHTOWER,
  ACTION_SET_POLICY_DIFF,
  ACTION_ROTATE_ROOT,
  ACTION_HEARTBEAT,
  WOTS_SIG_LEN,
  MAX_MERKLE_DEPTH,
  INITIALIZE_VAULT_DATA_LEN,
} from "./constants.mjs";

function pubkey(value, label) {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) throw new Error(label + " must be 32 bytes");
    return encodeBase58(value);
  }
  if (typeof value !== "string") throw new Error(label + " is required");
  decodeBase58(value, 32);
  return value;
}

function bytes32(value, label) {
  if (value instanceof Uint8Array) {
    if (value.length !== 32) throw new Error(label + " must be 32 bytes");
    return value;
  }
  if (typeof value === "string") return decodeBase58(value, 32);
  throw new Error(label + " must be 32 bytes or base58");
}

function u64le(value, label) {
  let v = typeof value === "bigint" ? value : BigInt(value);
  if (v < 0n || v > 0xffffffffffffffffn) throw new Error(label + " out of u64 range");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, true);
  return out;
}

function i64le(value, label) {
  let v = typeof value === "bigint" ? value : BigInt(value);
  if (v < -0x8000000000000000n || v > 0x7fffffffffffffffn) throw new Error(label + " out of i64 range");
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

function u16le(value, label) {
  const v = Number(value);
  if (!Number.isInteger(v) || v < 0 || v > 0xffff) throw new Error(label + " out of u16 range");
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, v, true);
  return out;
}

function meta(pubkeyValue, isSigner, isWritable, label) {
  return { pubkey: pubkey(pubkeyValue, label), isSigner, isWritable };
}

function ix(keys, data, programId = POLICY_VAULT_PROGRAM_ID) {
  return { programId, keys, data };
}

export function buildInitializeVault(args) {
  const dataBody = concatBytes(
    bytes32(args.vaultSeed, "vaultSeed"),
    new Uint8Array([args.bump & 0xff]),
    new Uint8Array([args.chainId & 0xff]),
    bytes32(args.rootCommitment, "rootCommitment"),
    bytes32(args.delegate, "delegate"),
    bytes32(args.watchtower, "watchtower"),
    bytes32(args.heartbeatKey, "heartbeatKey"),
    bytes32(args.heir, "heir"),
    bytes32(args.duressKey, "duressKey"),
    u64le(args.duressCap ?? 0n, "duressCap"),
    i64le(args.heartbeatIntervalSecs, "heartbeatIntervalSecs"),
    u64le(args.solMaxPerTx, "solMaxPerTx"),
    u64le(args.solEpochCap, "solEpochCap"),
    i64le(args.solEpochLenSecs, "solEpochLenSecs"),
  );
  if (dataBody.length !== INITIALIZE_VAULT_DATA_LEN) throw new Error("initialize vault payload length mismatch");
  if (BigInt(args.solEpochLenSecs) <= 0n || BigInt(args.heartbeatIntervalSecs) <= 0n) {
    throw new Error("epoch length and heartbeat interval must be positive");
  }
  if (BigInt(args.solMaxPerTx) > BigInt(args.solEpochCap)) throw new Error("solMaxPerTx exceeds solEpochCap");
  return ix(
    [
      meta(args.payer, true, true, "payer"),
      meta(args.vault, false, true, "vault"),
      meta(args.systemProgram ?? SYSTEM_PROGRAM_ID, false, false, "systemProgram"),
    ],
    concatBytes(new Uint8Array([IX_INITIALIZE_VAULT]), dataBody),
    args.programId ?? POLICY_VAULT_PROGRAM_ID,
  );
}

export function buildDelegateExecuteCpi(args) {
  const cpiData = args.cpiData instanceof Uint8Array ? args.cpiData : new Uint8Array(args.cpiData ?? []);
  const remaining = args.remainingAccounts ?? [];
  const flags = args.metaFlags instanceof Uint8Array ? args.metaFlags : Uint8Array.from(args.metaFlags ?? remaining.map(() => 0));
  if (flags.length !== remaining.length) throw new Error("metaFlags length must match remainingAccounts");
  const data = concatBytes(
    new Uint8Array([IX_DELEGATE_EXECUTE_CPI]),
    u16le(cpiData.length, "cpiData"),
    cpiData,
    flags,
  );
  const keys = [
    meta(args.vault, false, true, "vault"),
    meta(args.delegate, true, false, "delegate"),
    meta(args.targetProgram, false, false, "targetProgram"),
    ...remaining.map((a, i) => meta(a.pubkey ?? a, !!a.isSigner, !!a.isWritable, "remaining" + i)),
  ];
  return ix(keys, data, args.programId ?? POLICY_VAULT_PROGRAM_ID);
}

export function buildDelegateTransferSol(args) {
  return ix(
    [
      meta(args.vault, false, true, "vault"),
      meta(args.delegate, true, false, "delegate"),
      meta(args.destination, false, true, "destination"),
    ],
    concatBytes(new Uint8Array([IX_DELEGATE_TRANSFER_SOL]), u64le(args.amount, "amount")),
    args.programId ?? POLICY_VAULT_PROGRAM_ID,
  );
}

export const buildSpend = buildDelegateTransferSol;

export function buildWatchtowerFreeze(args) {
  return ix(
    [
      meta(args.vault, false, true, "vault"),
      meta(args.watchtower, true, false, "watchtower"),
    ],
    new Uint8Array([IX_WATCHTOWER_FREEZE]),
    args.programId ?? POLICY_VAULT_PROGRAM_ID,
  );
}

export function buildHeartbeatCheckIn(args) {
  return ix(
    [
      meta(args.vault, false, true, "vault"),
      meta(args.heartbeatKey, true, false, "heartbeatKey"),
    ],
    new Uint8Array([IX_HEARTBEAT_CHECKIN]),
    args.programId ?? POLICY_VAULT_PROGRAM_ID,
  );
}

export function buildDuressTrigger(args) {
  return ix(
    [
      meta(args.vault, false, true, "vault"),
      meta(args.duressKey, true, false, "duressKey"),
      meta(args.destination, false, true, "destination"),
    ],
    concatBytes(new Uint8Array([IX_DURESS_TRIGGER]), u64le(args.amount, "amount")),
    args.programId ?? POLICY_VAULT_PROGRAM_ID,
  );
}

export function buildHeirRecover(args) {
  return ix(
    [
      meta(args.vault, false, true, "vault"),
      meta(args.heir, true, true, "heir"),
    ],
    new Uint8Array([IX_HEIR_RECOVER]),
    args.programId ?? POLICY_VAULT_PROGRAM_ID,
  );
}

function buildRootAction(args, actionTag, payload) {
  const sig = args.wotsSig instanceof Uint8Array ? args.wotsSig : bytesOfSig(args.wotsSig);
  if (sig.length !== WOTS_SIG_LEN) throw new Error("wotsSig must be 688 bytes");
  const proof = args.merkleProof instanceof Uint8Array ? args.merkleProof : new Uint8Array(args.merkleProof ?? []);
  const depth = args.merkleDepth ?? (proof.length / 32);
  if (!Number.isInteger(depth) || depth < 0 || depth > MAX_MERKLE_DEPTH) throw new Error("merkleDepth out of range");
  if (proof.length !== depth * 32) throw new Error("merkleProof length must be depth * 32");
  const body = payload instanceof Uint8Array ? payload : new Uint8Array(payload ?? []);
  const data = concatBytes(
    new Uint8Array([IX_ROOT_ACTION]),
    u64le(args.rootNonce, "rootNonce"),
    new Uint8Array([actionTag]),
    u32le(args.leafIndex, "leafIndex"),
    new Uint8Array([depth]),
    sig,
    proof,
    u16le(body.length, "payload"),
    body,
  );
  const keys = [meta(args.vault, false, true, "vault")];
  for (const extra of args.extraAccounts ?? []) {
    keys.push(meta(extra.pubkey ?? extra, !!extra.isSigner, extra.isWritable !== false, "extra"));
  }
  return ix(keys, data, args.programId ?? POLICY_VAULT_PROGRAM_ID);
}

function bytesOfSig(value) {
  if (typeof value === "string" && /^[0-9a-fA-F]+$/.test(value) && value.length === WOTS_SIG_LEN * 2) {
    const out = new Uint8Array(WOTS_SIG_LEN);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  if (Array.isArray(value)) return Uint8Array.from(value);
  throw new Error("wotsSig must be 688 bytes");
}

export function buildRootFreeze(args) { return buildRootAction(args, ACTION_FREEZE, new Uint8Array()); }
export function buildFreeze(args) { return buildRootAction(args, ACTION_FREEZE, new Uint8Array()); }
export function buildUnfreeze(args) { return buildRootAction(args, ACTION_UNFREEZE, new Uint8Array()); }
export function buildRotateWatchtower(args) {
  return buildRootAction(args, ACTION_ROTATE_WATCHTOWER, bytes32(args.newWatchtower, "newWatchtower"));
}
export function buildRotateRoot(args) {
  return buildRootAction(args, ACTION_ROTATE_ROOT, bytes32(args.newRootCommitment, "newRootCommitment"));
}
export function buildRootHeartbeat(args) { return buildRootAction(args, ACTION_HEARTBEAT, new Uint8Array()); }

export function encodePolicyDiff(policy) {
  if (!policy || policy.version !== undefined && policy.version !== 1) {
    if (policy?.version !== undefined && policy.version !== 1) throw new Error("QS-Policy version must be 1");
  }
  const freezeMask = policy.freezeMask;
  if (freezeMask !== 1 && freezeMask !== 2) throw new Error("freezeMask must be 1 or 2");
  const hb = BigInt(policy.heartbeatSecs);
  if (hb <= 0n) throw new Error("heartbeatSecs must be positive");
  const mints = [...(policy.mintRules ?? [])];
  const progs = [...(policy.programs ?? [])];
  if (mints.length > 9) throw new Error("too many mint rules");
  if (progs.length > 8) throw new Error("too many programs");
  const mintBytes = mints.map((m) => ({
    mint: bytes32(m.mint, "mint"),
    maxPerTx: m.maxPerTx,
    epochCap: m.epochCap,
    epochLenSecs: m.epochLenSecs,
  }));
  mintBytes.sort((a, b) => compareBytes(a.mint, b.mint));
  for (let i = 1; i < mintBytes.length; i++) {
    if (compareBytes(mintBytes[i].mint, mintBytes[i - 1].mint) <= 0) throw new Error("mint rules must be unique");
  }
  const progBytes = progs.map((p) => bytes32(p, "program"));
  progBytes.sort((a, b) => compareBytes(a, b));
  for (let i = 1; i < progBytes.length; i++) {
    if (compareBytes(progBytes[i], progBytes[i - 1]) <= 0) throw new Error("programs must be unique");
  }
  const parts = [
    new Uint8Array([1, freezeMask]),
    u64le(hb, "heartbeatSecs"),
    new Uint8Array([mintBytes.length]),
  ];
  for (const m of mintBytes) {
    if (BigInt(m.epochLenSecs) <= 0n) throw new Error("epochLenSecs must be positive");
    if (BigInt(m.maxPerTx) > BigInt(m.epochCap)) throw new Error("maxPerTx exceeds epochCap");
    parts.push(m.mint, u64le(m.maxPerTx, "maxPerTx"), u64le(m.epochCap, "epochCap"), u64le(m.epochLenSecs, "epochLenSecs"));
  }
  parts.push(new Uint8Array([progBytes.length]), ...progBytes);
  return concatBytes(...parts);
}

function compareBytes(a, b) {
  for (let i = 0; i < 32; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

export function buildUpdatePolicy(args) {
  const payload = args.policyPayload instanceof Uint8Array ? args.policyPayload : encodePolicyDiff(args.policy);
  return buildRootAction(args, ACTION_SET_POLICY_DIFF, payload);
}

export function buildInitCashNote(args) {
  const commitment = bytes32(args.commitment, "commitment");
  const bump = args.bump;
  if (!Number.isInteger(bump) || bump < 0 || bump > 255) throw new Error("bump must be 0..255");
  const parts = [
    new Uint8Array([IX_INIT_CASH_NOTE]),
    commitment,
    new Uint8Array([bump]),
    u64le(args.amount, "amount"),
  ];
  if (args.expiresAt !== undefined && args.expiresAt !== null) {
    const exp = BigInt(args.expiresAt);
    if (exp < 0n) throw new Error("expiresAt must be >= 0");
    parts.push(i64le(exp, "expiresAt"));
  }
  const data = concatBytes(...parts);
  const payloadLen = data.length - 1;
  if (payloadLen !== 41 && payloadLen !== 49) throw new Error("InitCashNote payload must be 41 or 49 bytes");
  return ix(
    [
      meta(args.payer, true, true, "payer"),
      meta(args.notePda, false, true, "notePda"),
      meta(args.systemProgram ?? SYSTEM_PROGRAM_ID, false, false, "systemProgram"),
    ],
    data,
    args.programId ?? POLICY_VAULT_PROGRAM_ID,
  );
}

export function buildRedeemCashNote(args) {
  const sig = args.wotsSig instanceof Uint8Array ? args.wotsSig : bytesOfSig(args.wotsSig);
  if (sig.length !== WOTS_SIG_LEN) throw new Error("wotsSig must be 688 bytes");
  return ix(
    [
      meta(args.notePda, false, true, "notePda"),
      meta(args.recipient, false, true, "recipient"),
    ],
    concatBytes(new Uint8Array([IX_REDEEM_CASH_NOTE]), sig),
    args.programId ?? POLICY_VAULT_PROGRAM_ID,
  );
}

export function buildReclaimCashNote(args) {
  return ix(
    [
      meta(args.notePda, false, true, "notePda"),
      meta(args.creator, true, true, "creator"),
    ],
    new Uint8Array([IX_RECLAIM_CASH_NOTE]),
    args.programId ?? POLICY_VAULT_PROGRAM_ID,
  );
}
