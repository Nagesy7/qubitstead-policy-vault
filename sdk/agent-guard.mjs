/**
 * @qubitstead/agent-guard — Zero-dependency Solana AI-Agent Spend Guardrails
 * backed by the permanently immutable QubitStead Policy-Vault v1.2 program.
 *
 * Mainnet Program ID (Authority: none): 4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR
 * Devnet  Program ID:                   kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub
 */

export const MAINNET_PROGRAM_ID = "4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR";
export const DEVNET_PROGRAM_ID = "kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub";
export const BPF_LOADER_UPGRADEABLE_ID = "BPFLoaderUpgradeab1e11111111111111111111111";

export const NETWORKS = Object.freeze({
  mainnet: Object.freeze({
    chainId: 1,
    programId: MAINNET_PROGRAM_ID,
    rpcUrl: "https://api.mainnet-beta.solana.com",
  }),
  devnet: Object.freeze({
    chainId: 2,
    programId: DEVNET_PROGRAM_ID,
    rpcUrl: "https://api.devnet.solana.com",
  }),
});

export const VAULT_STATE_LEN = 1328;
export const VAULT_RENT_EXEMPT_LAMPORTS = 3_749_200n;
export const DOMAIN_TAG = "QS-PV-v1";

export const IX_INITIALIZE_VAULT = 0x00;
export const IX_DELEGATE_EXECUTE_CPI = 0x01;
export const IX_ROOT_ACTION = 0x02;
export const IX_WATCHTOWER_FREEZE = 0x03;
export const IX_HEARTBEAT_CHECKIN = 0x04;
export const IX_DURESS_TRIGGER = 0x05;
export const IX_HEIR_RECOVER = 0x06;
export const IX_INIT_CASH_NOTE = 0x07;
export const IX_REDEEM_CASH_NOTE = 0x08;
export const IX_DELEGATE_TRANSFER_SOL = 0x09;
export const IX_RECLAIM_CASH_NOTE = 0x0a;

export const STATUS_ACTIVE = 0;
export const STATUS_FROZEN = 1;

export const VAULT_ERRORS = Object.freeze({
  1: "InvalidInstruction",
  2: "InvalidVaultAccount",
  3: "Unauthorized",
  4: "VaultFrozen",
  5: "ReentrancyDetected",
  6: "ProgramNotAllowlisted",
  7: "DuplicateAccount",
  8: "ExceedsMaxPerTx",
  9: "ExceedsEpochCap",
  10: "DelegateApprovalForbidden",
  11: "AuthorityMutated",
  12: "RentBleedOrClose",
  13: "UnsafeToken2022Extension",
  14: "MintNotAllowlisted",
  15: "BadRootSignature",
  16: "BadRootNonce",
  17: "HeartbeatUnauthorized",
  18: "WatchtowerFreezeOnly",
  19: "HeirNotReady",
  20: "DuressAlreadyUsed",
  21: "DuressExceedsCap",
  22: "InvalidCashNote",
  23: "CashNoteAlreadyBurned",
  24: "MathOverflow",
  25: "LeafIndexReused",
  26: "CashNoteExpired",
  27: "CashNoteNotExpired",
});

// Exact byte offsets from policy_vault v1.2 program/src/lib.rs (lines 146..170)
const OFF_MAGIC = 0;
const OFF_VERSION = 8;
const OFF_BUMP = 9;
const OFF_STATUS = 10;
const OFF_BUSY = 11;
const OFF_CHAIN_ID = 12;
const OFF_MINT_COUNT = 13;
const OFF_PROG_COUNT = 14;
const OFF_FREEZE_MASK = 15;
const OFF_ROOT_NONCE = 16;
const OFF_VAULT_SEED = 24;
const OFF_L_ROOT = 56;
const OFF_DELEGATE = 88;
const OFF_WATCHTOWER = 120;
const OFF_HEARTBEAT_KEY = 152;
const OFF_HEIR = 184;
const OFF_DURESS_KEY = 216;
const OFF_DURESS_CAP = 248;
const OFF_DURESS_USED = 256;
const OFF_MIN_LEAF_INDEX = 260;
const OFF_HEARTBEAT_INTERVAL = 264;
const OFF_LAST_HEARTBEAT = 272;
const OFF_SOL_POLICY = 280; // 88-byte PolicySlot

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < B58_ALPHABET.length; i++) B58_MAP[B58_ALPHABET.charCodeAt(i)] = i;

export class AgentGuardError extends Error {
  constructor(code, message, details = undefined) {
    super(message);
    this.name = "AgentGuardError";
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

export function encodeBase58(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new AgentGuardError("INVALID_BYTES", "Expected Uint8Array");
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits = [0];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = "1".repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) out += B58_ALPHABET[digits[i]];
  return out;
}

export function decodeBase58(str, expectedLen = 32) {
  if (typeof str !== "string" || str.length === 0) {
    throw new AgentGuardError("INVALID_ADDRESS", "Expected non-empty base58 string");
  }
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;
  const bytes = [0];
  for (let i = zeros; i < str.length; i++) {
    const code = str.charCodeAt(i);
    const val = code < 128 ? B58_MAP[code] : -1;
    if (val < 0) throw new AgentGuardError("INVALID_ADDRESS", `Invalid base58 character at index ${i}`);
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
  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[zeros + i] = bytes[bytes.length - 1 - i];
  const trimmed = bytes.length === 1 && bytes[0] === 0 && zeros > 0 ? out.slice(0, zeros) : out;
  if (expectedLen !== null && trimmed.length !== expectedLen) {
    throw new AgentGuardError("INVALID_ADDRESS", `Expected ${expectedLen} bytes, got ${trimmed.length}`);
  }
  return trimmed;
}

function toHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}

function readU32LE(buf, off) {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

function readU64LE(buf, off) {
  const dv = new DataView(buf.buffer, buf.byteOffset + off, 8);
  return dv.getBigUint64(0, true);
}

function readI64LE(buf, off) {
  const dv = new DataView(buf.buffer, buf.byteOffset + off, 8);
  return dv.getBigInt64(0, true);
}

function writeU64LE(val) {
  const v = typeof val === "bigint" ? val : BigInt(val);
  if (v < 0n || v > 0xffff_ffff_ffff_ffffn) {
    throw new AgentGuardError("INVALID_AMOUNT", "Lamport amount must fit in u64");
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, true);
  return out;
}

function decodeBase64(b64) {
  if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(b64, "base64"));
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Decode a raw 1,328-byte PolicyVault v1.2 account buffer. */
export function decodeVaultState(raw) {
  const buf = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  if (buf.length !== VAULT_STATE_LEN) {
    throw new AgentGuardError("INVALID_VAULT_LEN", `Expected ${VAULT_STATE_LEN} bytes, got ${buf.length}`);
  }
  const magic = String.fromCharCode(...buf.slice(OFF_MAGIC, OFF_MAGIC + 8));
  if (magic !== DOMAIN_TAG) {
    throw new AgentGuardError("INVALID_VAULT_MAGIC", `Expected magic ${DOMAIN_TAG}, got ${magic}`);
  }
  const solPolicy = {
    maxPerTx: readU64LE(buf, OFF_SOL_POLICY + 32),
    epochCap: readU64LE(buf, OFF_SOL_POLICY + 40),
    epochLenSecs: readI64LE(buf, OFF_SOL_POLICY + 48),
    epochStart: readI64LE(buf, OFF_SOL_POLICY + 56),
    curSpent: readU64LE(buf, OFF_SOL_POLICY + 64),
    prevSpent: readU64LE(buf, OFF_SOL_POLICY + 72),
    flags: readU64LE(buf, OFF_SOL_POLICY + 80),
  };
  return {
    magic,
    version: buf[OFF_VERSION],
    bump: buf[OFF_BUMP],
    status: buf[OFF_STATUS],
    isFrozen: buf[OFF_STATUS] === STATUS_FROZEN,
    busy: buf[OFF_BUSY],
    chainId: buf[OFF_CHAIN_ID],
    freezeMask: buf[OFF_FREEZE_MASK],
    rootNonce: readU64LE(buf, OFF_ROOT_NONCE),
    minLeafIndex: readU32LE(buf, OFF_MIN_LEAF_INDEX),
    leavesRemaining: Math.max(0, 16 - readU32LE(buf, OFF_MIN_LEAF_INDEX)),
    lRootCommitmentHex: toHex(buf.slice(OFF_L_ROOT, OFF_L_ROOT + 32)),
    delegate: encodeBase58(buf.slice(OFF_DELEGATE, OFF_DELEGATE + 32)),
    watchtower: encodeBase58(buf.slice(OFF_WATCHTOWER, OFF_WATCHTOWER + 32)),
    heartbeatKey: encodeBase58(buf.slice(OFF_HEARTBEAT_KEY, OFF_HEARTBEAT_KEY + 32)),
    heir: encodeBase58(buf.slice(OFF_HEIR, OFF_HEIR + 32)),
    duressKey: encodeBase58(buf.slice(OFF_DURESS_KEY, OFF_DURESS_KEY + 32)),
    lastHeartbeat: readI64LE(buf, OFF_LAST_HEARTBEAT),
    heartbeatIntervalSecs: readI64LE(buf, OFF_HEARTBEAT_INTERVAL),
    duressHoneypotCap: readU64LE(buf, OFF_DURESS_CAP),
    duressUsed: buf[OFF_DURESS_USED] !== 0,
    solPolicy,
  };
}

/**
 * Exact BigInt mirror of lib.rs::check_and_debit_policy & PolicyVault.lean rolling 2-window math.
 * Returns effective rolling spend, remaining epoch budget, and exact allow/deny decision.
 */
export function evaluateRollingSpend(solPolicy, deltaLamports, nowUnixSecs) {
  const delta = typeof deltaLamports === "bigint" ? deltaLamports : BigInt(deltaLamports);
  const now = typeof nowUnixSecs === "bigint" ? nowUnixSecs : BigInt(Math.floor(nowUnixSecs));

  if (delta < 0n) {
    return { allowed: false, code: "INVALID_AMOUNT", reason: "Spend amount cannot be negative" };
  }
  if ((solPolicy.flags & 1n) === 0n) {
    return { allowed: false, code: "MintNotAllowlisted", reason: "Native SOL spending is disabled on this vault" };
  }
  if (solPolicy.epochLenSecs <= 0n) {
    return { allowed: false, code: "InvalidVaultAccount", reason: "Invalid epoch length" };
  }

  let epochStart = solPolicy.epochStart;
  let curSpent = solPolicy.curSpent;
  let prevSpent = solPolicy.prevSpent;
  const epochLen = solPolicy.epochLenSecs;

  if (now >= epochStart + epochLen) {
    const epochsPassed = (now - epochStart) / epochLen;
    if (epochsPassed === 1n) {
      prevSpent = curSpent;
      curSpent = 0n;
      epochStart = epochStart + epochLen;
    } else {
      prevSpent = 0n;
      curSpent = 0n;
      epochStart = epochStart + epochsPassed * epochLen;
    }
  }

  const elapsed = now <= epochStart ? 0n : now - epochStart >= epochLen ? epochLen : now - epochStart;
  const rem = epochLen - elapsed;
  const weightedPrev =
    prevSpent === 0n || rem === 0n ? 0n : (prevSpent * rem + epochLen - 1n) / epochLen;
  const effectiveSpentBefore = curSpent + weightedPrev;
  const remainingEpochLamports =
    solPolicy.epochCap > effectiveSpentBefore ? solPolicy.epochCap - effectiveSpentBefore : 0n;
  const effectiveMaxSpendNow =
    remainingEpochLamports < solPolicy.maxPerTx ? remainingEpochLamports : solPolicy.maxPerTx;

  if (delta === 0n) {
    return {
      allowed: true,
      code: "OK",
      reason: "Zero-lamport spend allowed",
      weightedPrev,
      effectiveSpentBefore,
      effectiveSpentAfter: effectiveSpentBefore,
      remainingEpochLamports,
      effectiveMaxSpendNow,
      epochEndsAt: epochStart + epochLen,
    };
  }

  if (delta > solPolicy.maxPerTx) {
    return {
      allowed: false,
      code: "ExceedsMaxPerTx",
      reason: `Requested ${delta} lamports exceeds max_per_tx (${solPolicy.maxPerTx})`,
      weightedPrev,
      effectiveSpentBefore,
      effectiveSpentAfter: effectiveSpentBefore + delta,
      remainingEpochLamports,
      effectiveMaxSpendNow,
      epochEndsAt: epochStart + epochLen,
    };
  }

  if (effectiveSpentBefore + delta > solPolicy.epochCap) {
    return {
      allowed: false,
      code: "ExceedsEpochCap",
      reason: `Rolling 2-window total (${effectiveSpentBefore + delta}) exceeds epoch_cap (${solPolicy.epochCap})`,
      weightedPrev,
      effectiveSpentBefore,
      effectiveSpentAfter: effectiveSpentBefore + delta,
      remainingEpochLamports,
      effectiveMaxSpendNow,
      epochEndsAt: epochStart + epochLen,
    };
  }

  return {
    allowed: true,
    code: "OK",
    reason: "Within per-tx and rolling 2-window epoch caps",
    weightedPrev,
    effectiveSpentBefore,
    effectiveSpentAfter: effectiveSpentBefore + delta,
    remainingEpochLamports: solPolicy.epochCap - (effectiveSpentBefore + delta),
    effectiveMaxSpendNow,
    epochEndsAt: epochStart + epochLen,
  };
}

/** Full vault pre-flight check including freeze status, rent floor, and rolling 2-window cap. */
export function simulateSolSpend(vaultState, vaultLamports, deltaLamports, nowUnixSecs) {
  const bal = typeof vaultLamports === "bigint" ? vaultLamports : BigInt(vaultLamports);
  const delta = typeof deltaLamports === "bigint" ? deltaLamports : BigInt(deltaLamports);
  if (vaultState.busy !== 0) {
    return { allowed: false, code: "ReentrancyDetected", reason: "Vault busy flag is set" };
  }
  if (vaultState.isFrozen) {
    return { allowed: false, code: "VaultFrozen", reason: "Vault is FROZEN — only offline PQ root can unfreeze" };
  }
  if (bal < delta || bal - delta < VAULT_RENT_EXEMPT_LAMPORTS) {
    const spendable = bal > VAULT_RENT_EXEMPT_LAMPORTS ? bal - VAULT_RENT_EXEMPT_LAMPORTS : 0n;
    return {
      allowed: false,
      code: "RentBleedOrClose",
      reason: `Insufficient spendable balance (${spendable} lamports above rent floor)`,
      spendableLamports: spendable,
    };
  }
  const rolling = evaluateRollingSpend(vaultState.solPolicy, delta, nowUnixSecs);
  return {
    ...rolling,
    spendableLamports: bal - VAULT_RENT_EXEMPT_LAMPORTS,
  };
}

/** Build raw instruction for 0x09 DelegateTransferSol (drop-in for @solana/web3.js / Solana Agent Kit). */
export function buildGuardedSolTransfer({
  vaultPda,
  delegate,
  destination,
  lamports,
  programId = MAINNET_PROGRAM_ID,
}) {
  decodeBase58(vaultPda, 32);
  decodeBase58(delegate, 32);
  decodeBase58(destination, 32);
  decodeBase58(programId, 32);
  if (destination === vaultPda) {
    throw new AgentGuardError("DuplicateAccount", "destination cannot equal vaultPda");
  }
  const data = new Uint8Array(9);
  data[0] = IX_DELEGATE_TRANSFER_SOL;
  data.set(writeU64LE(lamports), 1);
  return {
    programId,
    keys: [
      { pubkey: vaultPda, isSigner: false, isWritable: true },
      { pubkey: delegate, isSigner: true, isWritable: false },
      { pubkey: destination, isSigner: false, isWritable: true },
    ],
    data,
  };
}

/** Build raw instruction for 0x03 WatchtowerFreeze (strictly 1-way emergency kill-switch, ~400 CU). */
export function buildWatchtowerFreeze({
  vaultPda,
  watchtower,
  programId = MAINNET_PROGRAM_ID,
}) {
  decodeBase58(vaultPda, 32);
  decodeBase58(watchtower, 32);
  decodeBase58(programId, 32);
  return {
    programId,
    keys: [
      { pubkey: vaultPda, isSigner: false, isWritable: true },
      { pubkey: watchtower, isSigner: true, isWritable: false },
    ],
    data: new Uint8Array([IX_WATCHTOWER_FREEZE]),
  };
}

/** Build raw instruction for 0x04 HeartbeatCheckIn (Legacy Mode liveness ping). */
export function buildHeartbeatCheckIn({
  vaultPda,
  heartbeatKey,
  programId = MAINNET_PROGRAM_ID,
}) {
  decodeBase58(vaultPda, 32);
  decodeBase58(heartbeatKey, 32);
  decodeBase58(programId, 32);
  return {
    programId,
    keys: [
      { pubkey: vaultPda, isSigner: false, isWritable: true },
      { pubkey: heartbeatKey, isSigner: true, isWritable: false },
    ],
    data: new Uint8Array([IX_HEARTBEAT_CHECKIN]),
  };
}

/**
 * Create a live AI-Agent Spend Guardrail instance bound to an on-chain PolicyVault PDA.
 */
export function createAgentGuard({
  vaultPda,
  network = "mainnet",
  programId,
  rpcUrl,
  fetchImpl = globalThis.fetch,
} = {}) {
  const net = NETWORKS[network];
  if (!net) throw new AgentGuardError("INVALID_NETWORK", `Unknown network: ${network}`);
  const resolvedProgramId = programId ?? net.programId;
  const resolvedRpcUrl = rpcUrl ?? net.rpcUrl;
  decodeBase58(vaultPda, 32);
  decodeBase58(resolvedProgramId, 32);

  async function rpc(method, params) {
    const res = await fetchImpl(resolvedRpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (!res.ok) throw new AgentGuardError("RPC_HTTP_ERROR", `RPC HTTP ${res.status}`);
    const json = await res.json();
    if (json.error) throw new AgentGuardError("RPC_ERROR", json.error.message || "RPC error", json.error);
    return json.result;
  }

  /** Fetch live vault PDA state, lamport balance, and current rolling budget telemetry. */
  async function getVaultTelemetry(nowUnixSecs = Math.floor(Date.now() / 1000)) {
    const info = await rpc("getAccountInfo", [vaultPda, { encoding: "base64", commitment: "confirmed" }]);
    const val = info?.value;
    if (!val) throw new AgentGuardError("VAULT_NOT_FOUND", `Vault PDA ${vaultPda} not found on ${network}`);
    if (val.owner !== resolvedProgramId) {
      throw new AgentGuardError("WRONG_PROGRAM_OWNER", `Vault owner ${val.owner} != ${resolvedProgramId}`);
    }
    const raw = decodeBase64(val.data[0]);
    const state = decodeVaultState(raw);
    const lamports = BigInt(val.lamports);
    const budget = evaluateRollingSpend(state.solPolicy, 0n, nowUnixSecs);
    return {
      network,
      programId: resolvedProgramId,
      vaultPda,
      lamports,
      spendableLamports: lamports > VAULT_RENT_EXEMPT_LAMPORTS ? lamports - VAULT_RENT_EXEMPT_LAMPORTS : 0n,
      state,
      budget,
    };
  }

  /** Verify on-chain that the Policy-Vault program is executable and permanently immutable (Authority: none). */
  async function verifyProgramImmutable() {
    const progInfo = await rpc("getAccountInfo", [
      resolvedProgramId,
      { encoding: "base64", commitment: "confirmed" },
    ]);
    const pVal = progInfo?.value;
    if (!pVal || !pVal.executable || pVal.owner !== BPF_LOADER_UPGRADEABLE_ID) {
      return { immutable: false, reason: "Program missing or not BPFLoaderUpgradeable executable" };
    }
    const pBytes = decodeBase64(pVal.data[0]);
    // BPFLoaderUpgradeable Program account: u32 tag == 2, bytes 4..36 = programdata pubkey
    const tag = readU32LE(pBytes, 0);
    if (tag !== 2 || pBytes.length < 36) {
      return { immutable: false, reason: `Unexpected loader tag ${tag}` };
    }
    const programDataAddress = encodeBase58(pBytes.slice(4, 36));
    const pdInfo = await rpc("getAccountInfo", [
      programDataAddress,
      { encoding: "base64", commitment: "confirmed", dataSlice: { offset: 0, length: 45 } },
    ]);
    const pdVal = pdInfo?.value;
    if (!pdVal) return { immutable: false, programDataAddress, reason: "ProgramData account missing" };
    const pdBytes = decodeBase64(pdVal.data[0]);
    // ProgramData header: u32 tag == 3, u64 slot (4..12), u8 has_authority (12), [32B authority if 1]
    const pdTag = readU32LE(pdBytes, 0);
    const lastDeploySlot = readU64LE(pdBytes, 4);
    const hasAuthority = pdBytes[12] !== 0;
    const authority = hasAuthority && pdBytes.length >= 45 ? encodeBase58(pdBytes.slice(13, 45)) : null;
    return {
      immutable: pdTag === 3 && !hasAuthority,
      programId: resolvedProgramId,
      programDataAddress,
      lastDeploySlot,
      authority,
    };
  }

  /** Fail-closed pre-flight check before an AI agent signs a SOL transfer. */
  async function preflightSolSpend(lamports, nowUnixSecs = Math.floor(Date.now() / 1000)) {
    const telemetry = await getVaultTelemetry(nowUnixSecs);
    const decision = simulateSolSpend(telemetry.state, telemetry.lamports, lamports, nowUnixSecs);
    return { ...decision, telemetry };
  }

  /**
   * 1-line middleware wrapper for any AI-agent tool (Solana Agent Kit, MCP, Vercel AI SDK, LangChain).
   * Fail-closed: if the vault is frozen or the rolling 2-window cap would be exceeded, the tool never runs.
   */
  function guardTool(toolFn, { estimateLamports, onBlocked } = {}) {
    if (typeof toolFn !== "function") throw new AgentGuardError("INVALID_TOOL", "toolFn must be a function");
    if (typeof estimateLamports !== "function") {
      throw new AgentGuardError("INVALID_ESTIMATOR", "estimateLamports(args) function is required");
    }
    return async function guardedToolCall(args, ...rest) {
      const est = await estimateLamports(args);
      const check = await preflightSolSpend(est);
      if (!check.allowed) {
        if (typeof onBlocked === "function") await onBlocked(check, args);
        throw new AgentGuardError(check.code, `QubitStead Policy-Vault blocked agent spend: ${check.reason}`, check);
      }
      return toolFn(args, ...rest);
    };
  }

  return {
    network,
    programId: resolvedProgramId,
    vaultPda,
    getVaultTelemetry,
    verifyProgramImmutable,
    preflightSolSpend,
    guardTool,
    buildGuardedSolTransfer: ({ delegate, destination, lamports }) =>
      buildGuardedSolTransfer({ vaultPda, delegate, destination, lamports, programId: resolvedProgramId }),
    buildWatchtowerFreeze: ({ watchtower }) =>
      buildWatchtowerFreeze({ vaultPda, watchtower, programId: resolvedProgramId }),
    buildHeartbeatCheckIn: ({ heartbeatKey }) =>
      buildHeartbeatCheckIn({ vaultPda, heartbeatKey, programId: resolvedProgramId }),
  };
}
