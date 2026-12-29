/**
 * QubitStead Verifiable Burn Flywheel Engine (Option 1: Additive 20% Build & Ops)
 * Zero-dependency ESM module (Node 20+ & browser compatible).
 *
 * Guardrails:
 * - Existing $QBTSTD Token-2022 CA only (never a second token).
 * - Zero unsolicited wallet dusting (Track B uses opt-in Token Cash Notes).
 * - Policy-Vault hard-caps Track A sweep slices (sol_max_per_tx & sol_epoch_cap).
 * - ATA-safe relayer: relayer pays tx fee only; never subsidizes fresh ATA rent.
 */

export const QBTSTD_MAINNET_MINT = "2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk";
export const HONEYPOT_MAINNET_VAULT = "33B1JN9nmzzXMDfCKhtzobt36DHAK9U79w8nuuuNtM9n";
export const POLICY_VAULT_MAINNET_V12 = "4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR";
export const POLICY_VAULT_DEVNET_V20 = "46pfUf6EufZ9tJSbV4eWiaLqWdpaUB8zozvrYNeFE7Vt";
export const SPL_MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";

export const OPTION1_BPS = Object.freeze({
  quantumHeist: 3500n, // 35% untouched
  training: 1500n,     // 15% untouched
  bugBounty: 2000n,    // 20% untouched
  flywheel: 2000n,     // 20% Build & Ops -> Verifiable Burn Flywheel
  reserve: 1000n,      // 10% untouched (+ integer division dust)
});

export const FLYWHEEL_DEFAULTS = Object.freeze({
  minSweepLamports: 50_000_000n,      // 0.05 SOL min sweep
  maxCurveSliceLamports: 150_000_000n, // 0.15 SOL max anti-MEV slice on bonding curve
  maxDexSliceLamports: 500_000_000n,   // 0.50 SOL max slice post-graduation
  maxSlippageBps: 300,                 // 3.00% hard slippage ceiling
  trackBActivationLamports: 250_000_000n, // 0.25 SOL flywheel slice before flipping 80/20
  minJitterSec: 45,
  maxJitterSec: 420,
  minSybilTxCount: 5,
  matchedBurnBps: 1000n,               // 10% matched micro-burn on Track B claims
});

const FLY_MEMO_RE = /^QUBITSTEAD:FLY:(\d+):(\d+):(phase1|phase2)$/;

/**
 * Compute exact BigInt Option 1 creator-fee split with zero rounding drift.
 * Preserves all 4 published public vaults and routes 20% Build & Ops into Flywheel.
 */
export function computeOption1Split(totalLamports, opts = {}) {
  const total = BigInt(totalLamports);
  if (total < 0n) throw new Error("totalLamports must be >= 0");

  const quantumHeist = (total * OPTION1_BPS.quantumHeist) / 10000n;
  const training = (total * OPTION1_BPS.training) / 10000n;
  const bugBounty = (total * OPTION1_BPS.bugBounty) / 10000n;
  const flywheel = (total * OPTION1_BPS.flywheel) / 10000n;
  const reserve = total - (quantumHeist + training + bugBounty + flywheel);

  const activationThreshold = BigInt(
    opts.trackBActivationLamports ?? FLYWHEEL_DEFAULTS.trackBActivationLamports
  );
  const forcePhase = opts.phase ?? null; // "phase1" | "phase2" | null (auto)
  const phase =
    forcePhase === "phase1" || forcePhase === "phase2"
      ? forcePhase
      : flywheel >= activationThreshold
        ? "phase2"
        : "phase1";

  const trackABuyBurn = phase === "phase1" ? flywheel : (flywheel * 8000n) / 10000n;
  const trackBCashNotes = flywheel - trackABuyBurn;

  return {
    totalLamports: total,
    quantumHeist,
    training,
    bugBounty,
    reserve,
    flywheel,
    phase,
    trackABuyBurn,
    trackBCashNotes,
  };
}

/**
 * Format & validate canonical Track A SPL Memo receipt tag.
 */
export function formatFlywheelMemo({ epoch, seq, phase }) {
  if (!Number.isInteger(epoch) || epoch < 1) throw new Error("epoch must be integer >= 1");
  if (!Number.isInteger(seq) || seq < 1) throw new Error("seq must be integer >= 1");
  if (phase !== "phase1" && phase !== "phase2") throw new Error("phase must be phase1 or phase2");
  return `QUBITSTEAD:FLY:${epoch}:${seq}:${phase}`;
}

export function parseFlywheelMemo(memo) {
  if (typeof memo !== "string") return null;
  const m = FLY_MEMO_RE.exec(memo.trim());
  if (!m) return null;
  return {
    epoch: Number(m[1]),
    seq: Number(m[2]),
    phase: m[3],
  };
}

/**
 * Plan a Policy-Vault-capped, anti-MEV Track A buy-and-burn sweep.
 * Fails closed if Policy-Vault caps, threshold, or slippage limits would be violated.
 */
export function planAntiMevSweep({
  availableLamports,
  vaultSolMaxPerTx,
  vaultRemainingEpochSol,
  venue = "pump_bonding_curve", // "pump_bonding_curve" | "jupiter_pumpswap"
  slippageBps = 150,
  epoch = 1,
  seq = 1,
  phase = "phase1",
  randomUnit = Math.random(),
}) {
  const avail = BigInt(availableLamports);
  const maxPerTx = BigInt(vaultSolMaxPerTx);
  const remEpoch = BigInt(vaultRemainingEpochSol);

  if (venue !== "pump_bonding_curve" && venue !== "jupiter_pumpswap") {
    return { ok: false, reason: "ERR_INVALID_VENUE" };
  }
  if (!Number.isInteger(slippageBps) || slippageBps < 1 || slippageBps > FLYWHEEL_DEFAULTS.maxSlippageBps) {
    return { ok: false, reason: "ERR_SLIPPAGE_EXCEEDS_CAP" };
  }
  if (maxPerTx <= 0n || remEpoch <= 0n) {
    return { ok: false, reason: "ERR_VAULT_CAP_EXHAUSTED" };
  }
  if (avail < FLYWHEEL_DEFAULTS.minSweepLamports) {
    return { ok: false, reason: "ERR_BELOW_MIN_SWEEP_THRESHOLD" };
  }

  const venueCap =
    venue === "pump_bonding_curve"
      ? FLYWHEEL_DEFAULTS.maxCurveSliceLamports
      : FLYWHEEL_DEFAULTS.maxDexSliceLamports;

  // Enforce minimum of: available balance, venue anti-MEV cap, Policy-Vault per-tx cap, Policy-Vault remaining epoch cap
  let sliceLamports = avail;
  if (sliceLamports > venueCap) sliceLamports = venueCap;
  if (sliceLamports > maxPerTx) sliceLamports = maxPerTx;
  if (sliceLamports > remEpoch) sliceLamports = remEpoch;

  if (sliceLamports < FLYWHEEL_DEFAULTS.minSweepLamports) {
    return { ok: false, reason: "ERR_CAPPED_SLICE_BELOW_MIN" };
  }

  const u = Math.max(0, Math.min(1, Number(randomUnit) || 0));
  const jitterDelaySec = Math.floor(
    FLYWHEEL_DEFAULTS.minJitterSec +
      u * (FLYWHEEL_DEFAULTS.maxJitterSec - FLYWHEEL_DEFAULTS.minJitterSec)
  );

  return {
    ok: true,
    venue,
    sliceLamports,
    slippageBps,
    jitterDelaySec,
    memo: formatFlywheelMemo({ epoch, seq, phase }),
    steps: [
      `policy_vault_spend(${sliceLamports.toString()} lamports)`,
      venue === "pump_bonding_curve" ? "pump_bonding_curve_buy($QBTSTD)" : "jupiter_pumpswap_buy($QBTSTD)",
      "token_2022_burn_checked($QBTSTD)",
      `spl_memo(${formatFlywheelMemo({ epoch, seq, phase })})`,
    ],
  };
}

/**
 * Evaluate Track B Opt-In Token Cash Note claim eligibility.
 * Enforces:
 * 1. Existing $QBTSTD CA only (expectedMint check).
 * 2. ATA Rent Trap guard (relayer NEVER pays fresh ATA rent).
 * 3. Anti-Sybil proof gate (Policy-Vault PDA OR wallet tx history OR invite proof).
 * 4. Per-epoch Token Cash Note budget cap.
 * 5. Optional closed-loop matched micro-burn calculation.
 */
export function evaluateCashNoteClaimEligibility({
  mint,
  expectedMint = QBTSTD_MAINNET_MINT,
  noteAmount,
  epochClaimedAmount = 0n,
  epochBudgetAmount,
  claimerHasAta,
  relayerPaysAtaRent = false,
  proof = {}, // { policyVaultPda?: string, walletTxCount?: number, merkleInviteValid?: boolean }
  trackAMatchReserve = 0n,
}) {
  if (mint !== expectedMint) {
    return { ok: false, reason: "ERR_WRONG_MINT_CA" };
  }
  const amt = BigInt(noteAmount);
  const claimed = BigInt(epochClaimedAmount);
  const budget = BigInt(epochBudgetAmount);
  if (amt <= 0n) {
    return { ok: false, reason: "ERR_INVALID_NOTE_AMOUNT" };
  }
  if (!claimerHasAta && relayerPaysAtaRent) {
    return { ok: false, reason: "ERR_RELAYER_ATA_RENT_FORBIDDEN" };
  }
  if (claimed + amt > budget) {
    return { ok: false, reason: "ERR_EPOCH_BUDGET_EXCEEDED" };
  }

  const hasVaultProof = typeof proof.policyVaultPda === "string" && proof.policyVaultPda.length >= 32;
  const hasHistoryProof = Number(proof.walletTxCount || 0) >= FLYWHEEL_DEFAULTS.minSybilTxCount;
  const hasInviteProof = proof.merkleInviteValid === true;

  if (!hasVaultProof && !hasHistoryProof && !hasInviteProof) {
    return { ok: false, reason: "ERR_SYBIL_PROOF_REQUIRED" };
  }

  const proofType = hasVaultProof
    ? "policy_vault_pda"
    : hasInviteProof
      ? "merkle_invite"
      : "wallet_history";

  const reserve = BigInt(trackAMatchReserve);
  const rawMatch = (amt * FLYWHEEL_DEFAULTS.matchedBurnBps) / 10000n;
  const matchedBurnAmount = rawMatch > reserve ? reserve : rawMatch;

  return {
    ok: true,
    proofType,
    ataMode: claimerHasAta ? "existing_ata_relayer_tx_only" : "claimer_funds_own_ata_rent",
    noteAmount: amt,
    matchedBurnAmount,
    remainingEpochBudget: budget - (claimed + amt),
  };
}

async function rpcPost(rpcUrl, method, params) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) throw new Error(`RPC ${method} error: ${JSON.stringify(data.error)}`);
  return data.result;
}

/**
 * Read-only live "Attacks Blocked" counter for /break-the-cap Honeypot & /receipts.
 * Counts failed on-chain transactions against the Honeypot PDA and verifies vault balance.
 */
export async function fetchHoneypotAttacksBlocked(
  rpcUrl,
  vaultPda = HONEYPOT_MAINNET_VAULT,
  { limit = 100, bountyFloorLamports = 20_000_000n } = {}
) {
  const [balanceRes, sigs] = await Promise.all([
    rpcPost(rpcUrl, "getBalance", [vaultPda, { commitment: "confirmed" }]),
    rpcPost(rpcUrl, "getSignaturesForAddress", [vaultPda, { limit, commitment: "confirmed" }]),
  ]);

  const balanceLamports = BigInt(balanceRes?.value ?? 0);
  const list = Array.isArray(sigs) ? sigs : [];
  const blocked = list.filter((s) => s.err !== null);
  const succeeded = list.filter((s) => s.err === null);

  return {
    vaultPda,
    vaultStillStanding: balanceLamports >= BigInt(bountyFloorLamports),
    balanceLamports,
    attacksBlocked: blocked.length,
    succeededTxs: succeeded.length,
    totalTxsInspected: list.length,
    recentBlockedSigs: blocked.slice(0, 10).map((s) => ({
      signature: s.signature,
      slot: s.slot,
      blockTime: s.blockTime ?? null,
    })),
  };
}

/**
 * Read-only Flywheel Burn Ledger scanner for /receipts.
 * Extracts verified QUBITSTEAD:FLY:<epoch>:<seq>:<phase> memo receipts from an address's tx history.
 */
export async function fetchFlywheelBurnLedger(rpcUrl, runnerOrVaultAddress, { limit = 50 } = {}) {
  const sigs = await rpcPost(rpcUrl, "getSignaturesForAddress", [
    runnerOrVaultAddress,
    { limit, commitment: "confirmed" },
  ]);
  const entries = [];
  for (const s of Array.isArray(sigs) ? sigs : []) {
    if (s.err !== null || !s.memo) continue;
    // Solana RPC prepends "[len] " to memo strings in getSignaturesForAddress
    const cleaned = String(s.memo).replace(/^\[\d+\]\s*/, "").trim();
    const parsed = parseFlywheelMemo(cleaned);
    if (parsed) {
      entries.push({
        signature: s.signature,
        slot: s.slot,
        blockTime: s.blockTime ?? null,
        memo: cleaned,
        ...parsed,
      });
    }
  }
  return {
    address: runnerOrVaultAddress,
    verifiedSweeps: entries.length,
    entries,
  };
}
