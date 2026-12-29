/**
 * Compute exact BigInt Option 1 creator-fee split with zero rounding drift.
 * Preserves all 4 published public vaults and routes 20% Build & Ops into Flywheel.
 */
export function computeOption1Split(totalLamports: any, opts?: {}): {
    totalLamports: bigint;
    quantumHeist: bigint;
    training: bigint;
    bugBounty: bigint;
    reserve: bigint;
    flywheel: bigint;
    phase: any;
    trackABuyBurn: bigint;
    trackBCashNotes: bigint;
};
/**
 * Format & validate canonical Track A SPL Memo receipt tag.
 */
export function formatFlywheelMemo({ epoch, seq, phase }: {
    epoch: any;
    seq: any;
    phase: any;
}): string;
export function parseFlywheelMemo(memo: any): {
    epoch: number;
    seq: number;
    phase: string;
};
/**
 * Plan a Policy-Vault-capped, anti-MEV Track A buy-and-burn sweep.
 * Fails closed if Policy-Vault caps, threshold, or slippage limits would be violated.
 */
export function planAntiMevSweep({ availableLamports, vaultSolMaxPerTx, vaultRemainingEpochSol, venue, slippageBps, epoch, seq, phase, randomUnit, }: {
    availableLamports: any;
    vaultSolMaxPerTx: any;
    vaultRemainingEpochSol: any;
    venue?: string;
    slippageBps?: number;
    epoch?: number;
    seq?: number;
    phase?: string;
    randomUnit?: number;
}): {
    ok: boolean;
    reason: string;
    venue?: undefined;
    sliceLamports?: undefined;
    slippageBps?: undefined;
    jitterDelaySec?: undefined;
    memo?: undefined;
    steps?: undefined;
} | {
    ok: boolean;
    venue: string;
    sliceLamports: bigint;
    slippageBps: number;
    jitterDelaySec: number;
    memo: string;
    steps: string[];
    reason?: undefined;
};
/**
 * Evaluate Track B Opt-In Token Cash Note claim eligibility.
 * Enforces:
 * 1. Existing $QBTSTD CA only (expectedMint check).
 * 2. ATA Rent Trap guard (relayer NEVER pays fresh ATA rent).
 * 3. Anti-Sybil proof gate (Policy-Vault PDA OR wallet tx history OR invite proof).
 * 4. Per-epoch Token Cash Note budget cap.
 * 5. Optional closed-loop matched micro-burn calculation.
 */
export function evaluateCashNoteClaimEligibility({ mint, expectedMint, noteAmount, epochClaimedAmount, epochBudgetAmount, claimerHasAta, relayerPaysAtaRent, proof, trackAMatchReserve, }: {
    mint: any;
    expectedMint?: string;
    noteAmount: any;
    epochClaimedAmount?: bigint;
    epochBudgetAmount: any;
    claimerHasAta: any;
    relayerPaysAtaRent?: boolean;
    proof?: {};
    trackAMatchReserve?: bigint;
}): {
    ok: boolean;
    reason: string;
    proofType?: undefined;
    ataMode?: undefined;
    noteAmount?: undefined;
    matchedBurnAmount?: undefined;
    remainingEpochBudget?: undefined;
} | {
    ok: boolean;
    proofType: string;
    ataMode: string;
    noteAmount: bigint;
    matchedBurnAmount: bigint;
    remainingEpochBudget: bigint;
    reason?: undefined;
};
/**
 * Read-only live "Attacks Blocked" counter for /break-the-cap Honeypot & /receipts.
 * Counts failed on-chain transactions against the Honeypot PDA and verifies vault balance.
 */
export function fetchHoneypotAttacksBlocked(rpcUrl: any, vaultPda?: string, { limit, bountyFloorLamports }?: {
    limit?: number;
    bountyFloorLamports?: bigint;
}): Promise<{
    vaultPda: string;
    vaultStillStanding: boolean;
    balanceLamports: bigint;
    attacksBlocked: number;
    succeededTxs: number;
    totalTxsInspected: number;
    recentBlockedSigs: {
        signature: any;
        slot: any;
        blockTime: any;
    }[];
}>;
/**
 * Read-only Flywheel Burn Ledger scanner for /receipts.
 * Extracts verified QUBITSTEAD:FLY:<epoch>:<seq>:<phase> memo receipts from an address's tx history.
 */
export function fetchFlywheelBurnLedger(rpcUrl: any, runnerOrVaultAddress: any, { limit }?: {
    limit?: number;
}): Promise<{
    address: any;
    verifiedSweeps: number;
    entries: {
        epoch: number;
        seq: number;
        phase: string;
        signature: any;
        slot: any;
        blockTime: any;
        memo: string;
    }[];
}>;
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
export const QBTSTD_MAINNET_MINT: "2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk";
export const HONEYPOT_MAINNET_VAULT: "33B1JN9nmzzXMDfCKhtzobt36DHAK9U79w8nuuuNtM9n";
export const POLICY_VAULT_MAINNET_V12: "4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR";
export const POLICY_VAULT_DEVNET_V20: "46pfUf6EufZ9tJSbV4eWiaLqWdpaUB8zozvrYNeFE7Vt";
export const SPL_MEMO_PROGRAM_ID: "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
export const OPTION1_BPS: Readonly<{
    quantumHeist: 3500n;
    training: 1500n;
    bugBounty: 2000n;
    flywheel: 2000n;
    reserve: 1000n;
}>;
export const FLYWHEEL_DEFAULTS: Readonly<{
    minSweepLamports: 50000000n;
    maxCurveSliceLamports: 150000000n;
    maxDexSliceLamports: 500000000n;
    maxSlippageBps: 300;
    trackBActivationLamports: 250000000n;
    minJitterSec: 45;
    maxJitterSec: 420;
    minSybilTxCount: 5;
    matchedBurnBps: 1000n;
}>;
