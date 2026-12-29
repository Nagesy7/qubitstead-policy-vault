/**
 * QubitStead Auto-Freeze Watchtower Trigger (Wave 2 #2 — Audit-Hardened)
 * Pairs with @qubitstead/agent-guard + immutable Policy-Vault v1.2 (4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR).
 *
 * Security invariants:
 * 1. Dispatches 0x03 WatchtowerFreeze (~400 CU) BEFORE firing onAlert; onAlert errors never abort a freeze.
 * 2. In-flight + rootNonce-aware cooldown lock resets automatically if Root unfreezes the vault,
 *    so a second breach is never missed.
 */

import {
  MAINNET_PROGRAM_ID,
  createAgentGuard,
  buildWatchtowerFreeze,
  evaluateRollingSpend,
  AgentGuardError,
} from "./agent-guard.mjs";

export const DEFAULT_AUTOFREEZE_POLICY = Object.freeze({
  maxEpochUtilizationPct: 80,
  maxBlockedSpendsInWindow: 3,
  blockedWindowMs: 5 * 60 * 1000,
  freezeCooldownMs: 30 * 1000,     // Prevents rapid double-submit while tx confirms; resets on rootNonce advance
  freezeOnUnexpectedRootNonce: false,
});

export function evaluateFreezeTrigger({
  vaultState,
  nowUnixSecs,
  blockedAttemptsInWindow = 0,
  expectedRootNonce = null,
  policy = {},
}) {
  const cfg = { ...DEFAULT_AUTOFREEZE_POLICY, ...policy };
  if (vaultState.isFrozen) {
    return { shouldFreeze: false, alreadyFrozen: true, code: "ALREADY_FROZEN", reason: "Vault is already FROZEN", utilizationPct: 0 };
  }
  const rolling = evaluateRollingSpend(vaultState.solPolicy, 0n, nowUnixSecs);
  const cap = vaultState.solPolicy.epochCap;
  const used = rolling.effectiveSpentBefore ?? 0n;
  const utilizationPct = cap > 0n ? Number((used * 10_000n) / cap) / 100 : 0;

  if (utilizationPct >= cfg.maxEpochUtilizationPct) {
    return {
      shouldFreeze: true,
      alreadyFrozen: false,
      code: "EPOCH_UTILIZATION_BREACH",
      reason: `Rolling 2-window utilization ${utilizationPct.toFixed(2)}% >= ${cfg.maxEpochUtilizationPct}% threshold`,
      utilizationPct,
      usedLamports: used,
      epochCapLamports: cap,
    };
  }

  if (blockedAttemptsInWindow >= cfg.maxBlockedSpendsInWindow) {
    return {
      shouldFreeze: true,
      alreadyFrozen: false,
      code: "BLOCKED_SPEND_BURST",
      reason: `${blockedAttemptsInWindow} blocked delegate spend attempts in window (>= ${cfg.maxBlockedSpendsInWindow})`,
      utilizationPct,
      blockedAttemptsInWindow,
    };
  }

  if (
    cfg.freezeOnUnexpectedRootNonce &&
    expectedRootNonce !== null &&
    BigInt(vaultState.rootNonce) !== BigInt(expectedRootNonce)
  ) {
    return {
      shouldFreeze: true,
      alreadyFrozen: false,
      code: "UNEXPECTED_ROOT_NONCE",
      reason: `Vault rootNonce ${vaultState.rootNonce} != expected ${expectedRootNonce}`,
      utilizationPct,
    };
  }

  return {
    shouldFreeze: false,
    alreadyFrozen: false,
    code: "OK",
    reason: "Within watchtower thresholds",
    utilizationPct,
    usedLamports: used,
    epochCapLamports: cap,
  };
}

export function createAutoFreezeWatchtower({
  vaultPda,
  watchtowerPubkey,
  network = "mainnet",
  programId = MAINNET_PROGRAM_ID,
  rpcUrl,
  policy = {},
  expectedRootNonce = null,
  dryRun = true,
  submitFreezeIx = null,
  onAlert = null,
  fetchImpl = globalThis.fetch,
  nowMsFn = () => Date.now(),
} = {}) {
  const cfg = { ...DEFAULT_AUTOFREEZE_POLICY, ...policy };
  const guard = createAgentGuard({ vaultPda, network, programId, rpcUrl, fetchImpl });
  const blockedTimestamps = [];
  let inFlight = false;
  let lastFreezeMs = -Infinity;
  let lastFreezeRootNonce = null;

  function pruneBlocked(nowMs) {
    while (blockedTimestamps.length > 0 && nowMs - blockedTimestamps[0] > cfg.blockedWindowMs) {
      blockedTimestamps.shift();
    }
  }

  function recordBlockedAttempt(nowMs = nowMsFn()) {
    pruneBlocked(nowMs);
    blockedTimestamps.push(nowMs);
    return blockedTimestamps.length;
  }

  function fireAlertSafe(payload) {
    if (typeof onAlert !== "function") return;
    try {
      const p = onAlert(payload);
      if (p && typeof p.catch === "function") p.catch(() => {});
    } catch {
      // Never allow alert webhook failure to abort or mask an emergency freeze
    }
  }

  async function checkAndProtect() {
    const nowMs = nowMsFn();
    const nowSec = Math.floor(nowMs / 1000);
    pruneBlocked(nowMs);

    const telemetry = await guard.getVaultTelemetry(nowSec);
    if (telemetry.state.watchtower !== watchtowerPubkey) {
      throw new AgentGuardError(
        "WATCHTOWER_MISMATCH",
        `Configured watchtower ${watchtowerPubkey} != on-chain watchtower ${telemetry.state.watchtower}`
      );
    }

    // If Root unfroze the vault (rootNonce advanced), immediately clear any prior freeze cooldown!
    const curNonce = BigInt(telemetry.state.rootNonce);
    if (!telemetry.state.isFrozen && lastFreezeRootNonce !== null && curNonce > lastFreezeRootNonce) {
      lastFreezeMs = -Infinity;
      lastFreezeRootNonce = null;
    }

    const verdict = evaluateFreezeTrigger({
      vaultState: telemetry.state,
      nowUnixSecs: nowSec,
      blockedAttemptsInWindow: blockedTimestamps.length,
      expectedRootNonce,
      policy: cfg,
    });

    if (!verdict.shouldFreeze) {
      return { action: "NONE", verdict, telemetry };
    }

    if (inFlight || nowMs - lastFreezeMs < cfg.freezeCooldownMs) {
      return { action: "COOLDOWN", verdict, telemetry };
    }

    const freezeIx = buildWatchtowerFreeze({
      vaultPda,
      watchtower: watchtowerPubkey,
      programId: guard.programId,
    });

    if (dryRun) {
      fireAlertSafe({ verdict, telemetry, freezeIx, dryRun: true });
      return { action: "DRY_RUN_FREEZE", verdict, freezeIx, telemetry };
    }

    if (typeof submitFreezeIx !== "function") {
      throw new AgentGuardError("MISSING_SUBMITTER", "submitFreezeIx(freezeIx) is required when dryRun=false");
    }

    // Dispatch emergency 0x03 freeze FIRST; fire non-blocking onAlert AFTER!
    inFlight = true;
    try {
      const signature = await submitFreezeIx(freezeIx);
      lastFreezeMs = nowMsFn();
      lastFreezeRootNonce = curNonce;
      fireAlertSafe({ verdict, telemetry, freezeIx, signature, dryRun: false });
      return { action: "FROZEN", signature, verdict, freezeIx, telemetry };
    } finally {
      inFlight = false;
    }
  }

  return {
    vaultPda,
    watchtowerPubkey,
    programId: guard.programId,
    recordBlockedAttempt,
    checkAndProtect,
  };
}
