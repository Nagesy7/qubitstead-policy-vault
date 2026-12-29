/* QubitStead Read-Only Solana Chain & BPF Loader ProgramData Verifier.
   Zero-dependency, read-only JSON-RPC checks for:
   - BPF Loader Upgradeable ProgramData PDA derivation, upgrade-authority immutability check,
     and live deployed ELF SHA-256 verification (never labels upgradeable programs immutable).
   - Live Solana slot, SOL lamport balance, and SPL token balance checks for Timelock Capsules.
   - Devnet 0x22..0x27 Auction & Capsule PDA live account inspection (Hqtpsu...).
   Developer-reviewed, not independently audited. */

import { MAINNET_V3_PROGRAM_ID, DEVNET_PROGRAM_ID } from "./constants.mjs";
import { decodeBase58, encodeBase58 } from "./bytes.mjs";

export const BPF_LOADER_UPGRADEABLE_ID = "BPFLoaderUpgradeab1e11111111111111111111111";

export const MAINNET_V3_PINNED_ELF_SHA256 = "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf";
export const MAINNET_V3_ELF_SIZE = 93016;

export const RPC_ENDPOINTS = Object.freeze({
  "mainnet-beta": "https://api.mainnet-beta.solana.com",
  devnet: "https://api.devnet.solana.com",
  testnet: "https://api.testnet.solana.com",
  edgenet: "https://api.edgenet.solana.com",
});

function u8ToHex(u) {
  let s = "";
  for (let i = 0; i < u.length; i++) s += u[i].toString(16).padStart(2, "0");
  return s;
}

function base64ToU8(b64) {
  if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(b64, "base64"));
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function readU32LE(u, off) {
  return (u[off] | (u[off + 1] << 8) | (u[off + 2] << 16) | (u[off + 3] << 24)) >>> 0;
}

function readU64LE(u, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(u[off + i]);
  return v;
}

async function sha256Hex(bytes) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return u8ToHex(digest);
}

export async function rpcCall(rpcUrl, method, params = [], opts = {}) {
  const fetchImpl = opts.fetch || globalThis.fetch;
  if (typeof fetchImpl !== "function") throw new Error("fetch not available");
  const res = await fetchImpl(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) throw new Error(`RPC error ${data.error.code}: ${data.error.message}`);
  return data.result;
}

/**
 * Parse a BPF Loader Upgradeable Program account (tag=2, 36 bytes) -> ProgramData pubkey.
 */
export function parseUpgradeableProgramAccount(dataBytes) {
  if (!(dataBytes instanceof Uint8Array) || dataBytes.length < 36) {
    throw new Error("program account too short for BPF Loader Upgradeable");
  }
  const tag = readU32LE(dataBytes, 0);
  if (tag !== 2) throw new Error(`expected UpgradeableLoaderState::Program (tag 2), got tag ${tag}`);
  const programDataPubkey = encodeBase58(dataBytes.subarray(4, 36));
  return { tag, programDataPubkey };
}

/**
 * Parse a BPF Loader Upgradeable ProgramData account (tag=3, 45-byte header + ELF bytes).
 * Header layout: u32 tag (3), u64 slot, u8 option (0=None/immutable, 1=Some), [32B authority].
 */
export function parseProgramDataAccount(dataBytes) {
  if (!(dataBytes instanceof Uint8Array) || dataBytes.length < 45) {
    throw new Error("programData account too short (< 45 bytes)");
  }
  const tag = readU32LE(dataBytes, 0);
  if (tag !== 3) throw new Error(`expected UpgradeableLoaderState::ProgramData (tag 3), got tag ${tag}`);
  const lastDeploySlot = Number(readU64LE(dataBytes, 4));
  const optTag = dataBytes[12];
  if (optTag !== 0 && optTag !== 1) throw new Error(`invalid ProgramData Option tag: ${optTag}`);
  const hasAuthority = optTag === 1;
  const upgradeAuthority = hasAuthority ? encodeBase58(dataBytes.subarray(13, 45)) : null;
  const elfRaw = dataBytes.subarray(45);
  // Trim trailing zero padding to match deployed ELF size when exactSize is provided by caller
  return {
    tag,
    lastDeploySlot,
    immutable: !hasAuthority,
    upgradeAuthority,
    elfRaw,
  };
}

/**
 * Live 3-check BPF Loader ProgramData verification for any Solana program.
 * Checks: (1) executable & owned by BPFLoaderUpgradeable, (2) upgradeAuthority === null (immutable),
 * (3) live ELF SHA-256 match against expectedSha256 (at exactElfBytes or trimmed trailing zeros).
 */
export async function verifyProgramOnChain({
  programId = MAINNET_V3_PROGRAM_ID,
  cluster = "mainnet-beta",
  rpcUrl = null,
  expectedElfSha256 = null,
  expectedElfBytes = null,
  fetch = null,
} = {}) {
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(String(programId || ""))) {
    return { ok: false, programId, cluster, error: "invalid Solana base58 programId" };
  }
  const url = rpcUrl || RPC_ENDPOINTS[cluster] || RPC_ENDPOINTS["mainnet-beta"];
  const progInfo = await rpcCall(url, "getAccountInfo", [programId, { encoding: "base64", commitment: "finalized" }], { fetch });
  if (!progInfo || !progInfo.value) {
    return { ok: false, programId, cluster, error: "program account not found on-chain" };
  }
  const val = progInfo.value;
  if (!val.executable || val.owner !== BPF_LOADER_UPGRADEABLE_ID) {
    return {
      ok: false,
      programId,
      cluster,
      executable: Boolean(val.executable),
      owner: val.owner,
      error: "account is not an executable BPFLoaderUpgradeable program",
    };
  }
  const progBytes = base64ToU8(val.data[0]);
  const { programDataPubkey } = parseUpgradeableProgramAccount(progBytes);

  const pdInfo = await rpcCall(url, "getAccountInfo", [programDataPubkey, { encoding: "base64", commitment: "finalized" }], { fetch });
  if (!pdInfo || !pdInfo.value) {
    return { ok: false, programId, programDataPubkey, cluster, error: "ProgramData account not found" };
  }
  if (pdInfo.value.owner !== BPF_LOADER_UPGRADEABLE_ID) {
    return { ok: false, programId, programDataPubkey, cluster, owner: pdInfo.value.owner, error: "ProgramData account is not owned by BPFLoaderUpgradeable" };
  }
  const pdBytes = base64ToU8(pdInfo.value.data[0]);
  const pd = parseProgramDataAccount(pdBytes);

  // Compute SHA-256 over expectedElfBytes slice if provided, else trimmed trailing zeros, plus raw buffer
  let trimmedEnd = pd.elfRaw.length;
  while (trimmedEnd > 0 && pd.elfRaw[trimmedEnd - 1] === 0) trimmedEnd--;
  if (Number.isInteger(expectedElfBytes) && expectedElfBytes > 0 && trimmedEnd > expectedElfBytes) {
    return { ok: false, programId, programDataPubkey, cluster, error: `non-zero trailing ELF bytes beyond expectedElfBytes (${trimmedEnd} > ${expectedElfBytes})` };
  }
  const elfSlice = Number.isInteger(expectedElfBytes) && expectedElfBytes > 0 && expectedElfBytes <= pd.elfRaw.length
    ? pd.elfRaw.subarray(0, expectedElfBytes)
    : pd.elfRaw.subarray(0, trimmedEnd);

  const elfSha256 = await sha256Hex(elfSlice);
  const rawSha256 = await sha256Hex(pd.elfRaw);
  const expectedLower = expectedElfSha256 ? String(expectedElfSha256).trim().toLowerCase() : null;
  const shaMatch = expectedLower ? (elfSha256 === expectedLower || rawSha256 === expectedLower) : null;

  const checks = [
    { id: "bpf-executable", label: "Executable BPF Upgradeable Program", pass: true, detail: programId },
    {
      id: "immutability",
      label: "Upgrade Authority Revoked (Immutable)",
      pass: pd.immutable,
      detail: pd.immutable ? "Authority: none (permanently locked)" : `UPGRADEABLE — active authority: ${pd.upgradeAuthority}`,
    },
    {
      id: "elf-sha256",
      label: "Live On-Chain ELF SHA-256 Match",
      pass: expectedLower ? Boolean(shaMatch) : true,
      detail: expectedLower
        ? (shaMatch ? `MATCH (${elfSha256.slice(0, 16)}…)` : `MISMATCH (on-chain ${elfSha256.slice(0, 16)}… != expected ${expectedLower.slice(0, 16)}…)`)
        : `SHA-256 ${elfSha256.slice(0, 16)}… (${elfSlice.length} B)`,
    },
  ];

  return {
    ok: checks.every((c) => c.pass),
    programId,
    programDataPubkey,
    cluster,
    lastDeploySlot: pd.lastDeploySlot,
    immutable: pd.immutable,
    upgradeAuthority: pd.upgradeAuthority,
    elfBytes: elfSlice.length,
    elfRawBytes: pd.elfRaw.length,
    elfSha256,
    rawSha256,
    shaMatch,
    checks,
  };
}

export async function verifySlotCondition({ minSlot, cluster = "mainnet-beta", rpcUrl = null, fetch = null }) {
  const url = rpcUrl || RPC_ENDPOINTS[cluster] || RPC_ENDPOINTS["mainnet-beta"];
  const currentSlot = await rpcCall(url, "getSlot", [{ commitment: "finalized" }], { fetch });
  return {
    ok: Number(currentSlot) >= Number(minSlot),
    cluster,
    currentSlot: Number(currentSlot),
    minSlot: Number(minSlot),
  };
}

export async function verifyBalanceCondition({ pubkey, minLamports, cluster = "mainnet-beta", rpcUrl = null, fetch = null }) {
  decodeBase58(pubkey); // validate base58
  const url = rpcUrl || RPC_ENDPOINTS[cluster] || RPC_ENDPOINTS["mainnet-beta"];
  const res = await rpcCall(url, "getBalance", [pubkey, { commitment: "finalized" }], { fetch });
  const lamports = BigInt(res?.value ?? 0);
  const threshold = BigInt(minLamports);
  return {
    ok: lamports >= threshold,
    cluster,
    pubkey,
    lamports: lamports.toString(),
    minLamports: threshold.toString(),
  };
}

export async function verifySplBalanceCondition({ tokenAccount, minAmountAtomic, cluster = "mainnet-beta", rpcUrl = null, fetch = null }) {
  decodeBase58(tokenAccount);
  const url = rpcUrl || RPC_ENDPOINTS[cluster] || RPC_ENDPOINTS["mainnet-beta"];
  const res = await rpcCall(url, "getTokenAccountBalance", [tokenAccount, { commitment: "finalized" }], { fetch });
  const amount = BigInt(res?.value?.amount ?? "0");
  const threshold = BigInt(minAmountAtomic);
  return {
    ok: amount >= threshold,
    cluster,
    tokenAccount,
    amountAtomic: amount.toString(),
    minAmountAtomic: threshold.toString(),
    decimals: res?.value?.decimals ?? null,
  };
}

/**
 * Inspect a live Devnet 0x22..0x27 Auction or Capsule PDA on HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP.
 */
export async function inspectDevnetEscrowPda({ pda, programId = DEVNET_PROGRAM_ID, rpcUrl = null, fetch = null }) {
  decodeBase58(pda);
  const url = rpcUrl || RPC_ENDPOINTS.devnet;
  const info = await rpcCall(url, "getAccountInfo", [pda, { encoding: "base64", commitment: "confirmed" }], { fetch });
  if (!info || !info.value) {
    return { exists: false, pda, programId, cluster: "devnet" };
  }
  const data = base64ToU8(info.value.data[0]);
  return {
    exists: true,
    pda,
    programId,
    cluster: "devnet",
    owner: info.value.owner,
    ownerMatchesProgram: info.value.owner === programId,
    lamports: String(info.value.lamports),
    dataLen: data.length,
    dataSha256: await sha256Hex(data),
  };
}
