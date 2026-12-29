export function decodeBase58(str: any, expectedLen?: number): Uint8Array;
export function encodeBase58(bytes: any): string;
/**
 * Build a zero-dependency unsigned Solana legacy Transaction for permissionless
 * pump.fun collect_creator_fee_v2 targeting QubitStead's Falcon-512 Creator PDA.
 *
 * Returns { messageBytes, txBytes, txBase64, instructionDescriptor }.
 */
export function buildPermissionlessFlushTx({ feePayerBase58, recentBlockhash }: {
    feePayerBase58: any;
    recentBlockhash: any;
}): {
    messageBytes: Uint8Array;
    txBytes: Uint8Array;
    txBase64: any;
    instructionDescriptor: {
        programId: string;
        discriminatorHex: string;
        accounts: readonly {
            pubkey: string;
            isSigner: boolean;
            isWritable: boolean;
        }[];
    };
};
/**
 * Check live unclaimed pump.fun creator fees ready to flush into m5bm2f...5vEVH.
 */
export function fetchFlushableCreatorFees(rpcUrl: any, minFlushLamports?: bigint): Promise<{
    creatorVaultPda: string;
    destinationFalconSysPda: string;
    rawLamports: bigint;
    flushableLamports: bigint;
    flushableSol: string;
    readyToFlush: boolean;
}>;
/**
 * Decode $QBTSTD pump.fun bonding-curve account data and compute Milestone Ladder.
 */
export function decodeBondingCurveData(rawBytes: any): {
    bondingCurvePda: string;
    mint: string;
    creator: string;
    creatorMatchesFalconPda: boolean;
    complete: boolean;
    realSolReserves: bigint;
    realSolUi: string;
    virtualSolReserves: bigint;
    realTokenReserves: bigint;
    tokenTotalSupply: bigint;
    progressPct: number;
    milestones: {
        pct: number;
        reached: boolean;
    }[];
    nextMilestonePct: number;
};
export function fetchQbtstdBondingCurveProgress(rpcUrl: any): Promise<{
    bondingCurvePda: string;
    mint: string;
    creator: string;
    creatorMatchesFalconPda: boolean;
    complete: boolean;
    realSolReserves: bigint;
    realSolUi: string;
    virtualSolReserves: bigint;
    realTokenReserves: bigint;
    tokenTotalSupply: bigint;
    progressPct: number;
    milestones: {
        pct: number;
        reached: boolean;
    }[];
    nextMilestonePct: number;
}>;
/**
 * QubitStead Permissionless Pump.fun Creator-Fee Flush + Bonding-Curve Milestone Reader
 * Zero-dependency pure ESM (Node 20+ & browser compatible — no web3.js bundle required).
 *
 * Security invariants:
 * - Hardcodes the 10 verified immutable Mainnet accounts for $QBTSTD collect_creator_fee_v2.
 * - Zero signer privileges granted inside the instruction — caller is feePayer ONLY.
 * - Fees can ONLY land in QubitStead's Falcon-512 Creator PDA (m5bm2f...5vEVH).
 */
export const PUMP_PROGRAM_ID: "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P";
export const QBTSTD_MINT: "2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk";
export const QBTSTD_BONDING_CURVE_PDA: "AswCFcqA4DuRbcNaxLMPaqnzhDQJsh5RVKATPPLR5CgS";
export const QBTSTD_CREATOR_SYS_PDA: "m5bm2fNusktCZp6JazAC5UBVjTWAcFtDBsmXAp5vEVH";
export const QBTSTD_CREATOR_VAULT_PDA: "FcUENguPhGTyDSdFstvmDvMoqgHUufm4ZL5CWfueynxW";
export const COLLECT_CREATOR_FEE_V2_DISC_HEX: "cf118af204221338";
export const CREATOR_VAULT_RENT_FLOOR_LAMPORTS: 890880n;
export const INITIAL_REAL_TOKEN_RESERVES: 793100000000000n;
export const CURVE_MILESTONES_PCT: readonly number[];
export const COLLECT_CREATOR_FEE_V2_ACCOUNTS: readonly {
    pubkey: string;
    isSigner: boolean;
    isWritable: boolean;
}[];
