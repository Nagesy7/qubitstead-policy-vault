import { sha256Bytes, toHex, base64ToBytes, encodeBase58, decodeBase58 } from "./bytes.mjs";
import {
  POLICY_VAULT_PROGRAM_ID,
  POLICY_VAULT_PROGRAM_SHA256,
  POLICY_VAULT_PROGRAM_BYTES,
  BPF_LOADER_UPGRADEABLE_ID,
  DEVNET_RPC_URL,
  MAINNET_RPC_URL,
  DEVNET_PROGRAM_ID,
  MAINNET_PROGRAM_ID,
  MAINNET_PROGRAM_DATA,
} from "./constants.mjs";

/** Public clusters that host Policy-Vault v1.2. */
export const CLUSTERS = Object.freeze({
  mainnet: Object.freeze({
    cluster: "mainnet",
    rpcUrl: MAINNET_RPC_URL,
    programId: MAINNET_PROGRAM_ID,
    programData: MAINNET_PROGRAM_DATA,
  }),
  devnet: Object.freeze({
    cluster: "devnet",
    rpcUrl: DEVNET_RPC_URL,
    programId: DEVNET_PROGRAM_ID,
    programData: null,
  }),
});

export const DEFAULT_CLUSTER = "mainnet";

/** Resolve "mainnet" | "devnet" (aliases: mainnet-beta, dev) to its RPC URL and program ID. */
export function resolveCluster(cluster = DEFAULT_CLUSTER) {
  const name = String(cluster ?? DEFAULT_CLUSTER).toLowerCase();
  const key = name === "mainnet-beta" || name === "mainnet" ? "mainnet" : name === "devnet" || name === "dev" ? "devnet" : null;
  if (!key) throw new Error("unknown cluster '" + cluster + "' (expected mainnet or devnet)");
  return CLUSTERS[key];
}

export const PROGRAM_VECTOR = Object.freeze({
  name: "qubitstead-policy-vault",
  version: "1.2.0",
  cluster: "devnet",
  programId: POLICY_VAULT_PROGRAM_ID,
  sha256: POLICY_VAULT_PROGRAM_SHA256,
  bytes: POLICY_VAULT_PROGRAM_BYTES,
  loader: BPF_LOADER_UPGRADEABLE_ID,
});

export function verifyProgramBytes(elf, expected = PROGRAM_VECTOR) {
  const bytes = elf instanceof Uint8Array ? elf : new Uint8Array(elf);
  const digest = toHex(sha256Bytes(bytes));
  const ok = digest === expected.sha256 && bytes.length === expected.bytes;
  return {
    ok,
    sha256: digest,
    bytes: bytes.length,
    expectedSha256: expected.sha256,
    expectedBytes: expected.bytes,
    programId: expected.programId,
  };
}

export function verifyProgramVector(vector) {
  const v = vector || PROGRAM_VECTOR;
  const knownIds = [POLICY_VAULT_PROGRAM_ID, DEVNET_PROGRAM_ID, MAINNET_PROGRAM_ID];
  const idsOk = knownIds.includes(v.programId)
    && (v.devnetProgramId === undefined || v.devnetProgramId === DEVNET_PROGRAM_ID)
    && (v.mainnetProgramId === undefined || v.mainnetProgramId === MAINNET_PROGRAM_ID)
    && (v.mainnetProgramData === undefined || v.mainnetProgramData === MAINNET_PROGRAM_DATA);
  const ok = idsOk
    && v.sha256 === POLICY_VAULT_PROGRAM_SHA256
    && Number(v.bytes) === POLICY_VAULT_PROGRAM_BYTES;
  return { ok, vector: v, expected: PROGRAM_VECTOR };
}

async function rpc(url, method, params, fetchImpl) {
  const doFetch = fetchImpl || globalThis.fetch;
  const res = await doFetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) throw new Error("RPC HTTP " + res.status);
  const json = await res.json();
  if (json.error) throw new Error(json.error.message || "RPC error");
  return json.result;
}

function accountBytes(value) {
  if (!value) return null;
  const data = value.data;
  if (Array.isArray(data) && data[1] === "base64") return base64ToBytes(data[0]);
  throw new Error("unexpected account encoding");
}

export async function fetchDevnetProgramElf(opts = {}) {
  const rpcUrl = opts.rpcUrl || DEVNET_RPC_URL;
  const programId = opts.programId || POLICY_VAULT_PROGRAM_ID;
  const info = await rpc(rpcUrl, "getAccountInfo", [programId, { encoding: "base64", commitment: "confirmed" }], opts.fetchImpl);
  const value = info?.value;
  if (!value) throw new Error("program account not found");
  const data = accountBytes(value);
  if (value.owner === BPF_LOADER_UPGRADEABLE_ID) {
    if (data.length < 36 || data[0] !== 2) throw new Error("unexpected upgradeable program account");
    const programData = encodeBase58(data.subarray(4, 36));
    const pd = await rpc(rpcUrl, "getAccountInfo", [programData, { encoding: "base64", commitment: "confirmed" }], opts.fetchImpl);
    const raw = accountBytes(pd?.value);
    if (!raw || raw.length < 13) throw new Error("programdata account missing");
    const tag = raw[0] | (raw[1] << 8) | (raw[2] << 16) | (raw[3] << 24);
    if (tag !== 3) throw new Error("unexpected programdata tag");
    // ProgramData metadata is a fixed 45 bytes (4 tag + 8 slot + 1 option + 32 authority),
    // including after the upgrade authority is revoked (option = 0, authority = none).
    if (raw.length < 45) throw new Error("programdata account too short");
    const upgradeAuthority = raw[12] === 1 ? "set" : "none";
    return { elf: raw.subarray(45), programData, owner: value.owner, upgradeAuthority };
  }
  return { elf: data, programData: null, owner: value.owner };
}

export async function verifyDevnetProgram(opts = {}) {
  const fetched = await fetchDevnetProgramElf(opts);
  const result = verifyProgramBytes(fetched.elf, opts.expected || PROGRAM_VECTOR);
  return {
    ...result,
    programId: opts.programId || POLICY_VAULT_PROGRAM_ID,
    programData: fetched.programData,
    owner: fetched.owner,
    upgradeAuthority: fetched.upgradeAuthority ?? null,
    source: "devnet",
  };
}

/**
 * Verify the live program bytecode on a cluster ("mainnet" by default, or "devnet").
 * Reports the ProgramData address and whether the upgrade authority is "none" (immutable).
 */
export async function verifyProgramOnCluster(opts = {}) {
  const c = resolveCluster(opts.cluster);
  const programId = opts.programId || c.programId;
  const fetched = await fetchDevnetProgramElf({ ...opts, rpcUrl: opts.rpcUrl || c.rpcUrl, programId });
  const result = verifyProgramBytes(fetched.elf, opts.expected || PROGRAM_VECTOR);
  return {
    ...result,
    programId,
    cluster: c.cluster,
    programData: fetched.programData,
    owner: fetched.owner,
    upgradeAuthority: fetched.upgradeAuthority ?? null,
    immutable: fetched.upgradeAuthority === "none",
    source: c.cluster,
  };
}

export async function fetchAccount(address, opts = {}) {
  decodeBase58(address, 32);
  const rpcUrl = opts.rpcUrl || DEVNET_RPC_URL;
  const info = await rpc(rpcUrl, "getAccountInfo", [address, { encoding: "base64", commitment: "confirmed" }], opts.fetchImpl);
  const value = info?.value;
  if (!value) return null;
  return { owner: value.owner, lamports: value.lamports, data: accountBytes(value), executable: value.executable };
}
