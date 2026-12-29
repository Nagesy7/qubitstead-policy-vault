/**
 * QubitStead Quantum-Safe Anti-Rug Launchpad SDK (100% Browser + Node Native)
 * Zero Buffer usage, zero Node-only imports, zero external dependencies.
 */
import {
  MAINNET_PROGRAM_ID,
  DEVNET_PROGRAM_ID,
  IX_INITIALIZE_VAULT,
  createAgentGuard,
  decodeBase58,
} from "./agent-guard.mjs";

export const V12_SCOPE_DISCLOSURE =
  "v1.2 hot delegate is hard-capped on-chain by immutable rolling 2-window limits; offline WOTS+ Root retains emergency authority until timelocked in v2.0.";

export const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";

export class LaunchpadGuardError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "LaunchpadGuardError";
    this.code = code;
  }
}

export function buildLaunchpadTreasuryVaultIx({
  payerPubkey,
  vaultPda,
  vaultSeedBytes,
  vaultBump,
  lRootCommitmentBytes,
  delegatePubkey,
  watchtowerPubkey,
  heartbeatPubkey,
  heirPubkey,
  duressPubkey,
  solMaxPerTxLamports,
  solEpochCapLamports,
  solEpochLenSecs = 86400,
  heartbeatIntervalSecs = 30 * 86400,
  duressHoneypotCapLamports = 100_000n,
  network = "mainnet",
  programId,
}) {
  const resolvedProg = programId ?? (network === "mainnet" ? MAINNET_PROGRAM_ID : DEVNET_PROGRAM_ID);
  const chainId = network === "mainnet" ? 1 : 2;

  decodeBase58(payerPubkey, 32);
  decodeBase58(vaultPda, 32);
  decodeBase58(resolvedProg, 32);
  const del = decodeBase58(delegatePubkey, 32);
  const wt = decodeBase58(watchtowerPubkey, 32);
  const hb = decodeBase58(heartbeatPubkey, 32);
  const heir = decodeBase58(heirPubkey, 32);
  const dur = decodeBase58(duressPubkey, 32);

  if (delegatePubkey === watchtowerPubkey) {
    throw new LaunchpadGuardError("SEPARATION_OF_DUTIES", "Launchpad watchtower must be distinct from hot delegate");
  }
  if (delegatePubkey === heartbeatPubkey) {
    throw new LaunchpadGuardError("SEPARATION_OF_DUTIES", "heartbeatKey must be distinct from delegate");
  }
  if (!(vaultSeedBytes instanceof Uint8Array) || vaultSeedBytes.length !== 32) {
    throw new LaunchpadGuardError("INVALID_SEED", "vaultSeedBytes must be 32 bytes");
  }
  if (!(lRootCommitmentBytes instanceof Uint8Array) || lRootCommitmentBytes.length !== 32) {
    throw new LaunchpadGuardError("INVALID_ROOT", "lRootCommitmentBytes must be 32 bytes");
  }

  const maxTx = BigInt(solMaxPerTxLamports);
  const cap = BigInt(solEpochCapLamports);
  const epochLen = BigInt(solEpochLenSecs);
  const hbInt = BigInt(heartbeatIntervalSecs);
  const durCap = BigInt(duressHoneypotCapLamports);
  if (maxTx <= 0n || cap <= 0n || maxTx > cap || epochLen <= 0n || hbInt <= 0n) {
    throw new LaunchpadGuardError("INVALID_CAPS", "Caps must be > 0 and solMaxPerTxLamports <= solEpochCapLamports");
  }

  const data = new Uint8Array(1 + 266);
  const dv = new DataView(data.buffer);
  data[0] = IX_INITIALIZE_VAULT;
  data.set(vaultSeedBytes, 1);
  data[33] = vaultBump & 0xff;
  data[34] = chainId;
  data.set(lRootCommitmentBytes, 35);
  data.set(del, 67);
  data.set(wt, 99);
  data.set(hb, 131);
  data.set(heir, 163);
  data.set(dur, 195);
  dv.setBigUint64(227, durCap, true);
  dv.setBigInt64(235, hbInt, true);
  dv.setBigUint64(243, maxTx, true);
  dv.setBigUint64(251, cap, true);
  dv.setBigInt64(259, epochLen, true);

  return {
    programId: resolvedProg,
    keys: [
      { pubkey: payerPubkey, isSigner: true, isWritable: true },
      { pubkey: vaultPda, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  };
}

export async function verifyAntiRugBadge({
  vaultPda,
  treasuryRecipientPubkey,
  communityWatchtowers = [],
  network = "mainnet",
  programId,
  rpcUrl,
  fetchImpl = globalThis.fetch,
}) {
  const guard = createAgentGuard({ vaultPda, network, programId, rpcUrl, fetchImpl });
  const [imm, tel] = await Promise.all([
    guard.verifyProgramImmutable(),
    guard.getVaultTelemetry(),
  ]);

  const treasuryIsVaultPda = treasuryRecipientPubkey === vaultPda;
  const watchtowerDistinctFromDelegate = tel.state.watchtower !== tel.state.delegate;
  const watchtowerInCommunitySet =
    Array.isArray(communityWatchtowers) && communityWatchtowers.includes(tel.state.watchtower);
  const independentWatchtower = watchtowerDistinctFromDelegate && watchtowerInCommunitySet;

  const solCap = tel.state.solPolicy.epochCap;
  const solMaxTx = tel.state.solPolicy.maxPerTx;
  const epochSecs = tel.state.solPolicy.epochLenSecs;
  const spendable = tel.spendableLamports;
  const minDaysToDrain =
    solCap > 0n && epochSecs > 0n
      ? Number((spendable * epochSecs) / (solCap * 86400n))
      : null;

  const passedCore = imm.immutable && treasuryIsVaultPda && watchtowerDistinctFromDelegate && !tel.state.isFrozen;

  // Fail-closed tier assignment (no VERIFIED_* tier when unverified or frozen!)
  let tier;
  if (!imm.immutable || !treasuryIsVaultPda || !watchtowerDistinctFromDelegate) {
    tier = "UNVERIFIED";
  } else if (tel.state.isFrozen) {
    tier = "FROZEN";
  } else if (independentWatchtower) {
    tier = "VERIFIED_COMMUNITY_WATCHED";
  } else {
    tier = "VERIFIED_SELF_WATCHED";
  }

  return {
    badgeVersion: "qs-antirug-v1",
    tier,
    verified: passedCore,
    network,
    programId: guard.programId,
    programImmutable: imm.immutable,
    upgradeAuthority: imm.authority,
    vaultPda,
    treasuryIsVaultPda,
    treasuryRecipientPubkey,
    vaultStatus: tel.state.isFrozen ? "FROZEN" : "ACTIVE",
    totalLamports: tel.lamports.toString(),
    spendableLamports: spendable.toString(),
    solMaxPerTxLamports: solMaxTx.toString(),
    solEpochCapLamports: solCap.toString(),
    solEpochLenSecs: epochSecs.toString(),
    minDaysToDrainAtMaxCap: minDaysToDrain,
    delegate: tel.state.delegate,
    watchtower: tel.state.watchtower,
    watchtowerDistinctFromDelegate,
    independentWatchtower,
    recommendedWatchtowerPolicy: {
      freezeOnUnexpectedRootNonce: true,
      expectedRootNonce: tel.state.rootNonce.toString(),
    },
    lRootCommitmentHex: tel.state.lRootCommitmentHex,
    leavesRemaining: tel.state.leavesRemaining,
    scopeDisclosure: V12_SCOPE_DISCLOSURE,
  };
}
