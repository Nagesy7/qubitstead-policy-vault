/**
 * Exact Falcon-512 HashToPoint (FIPS 206 / FN-DSA-512 draft):
 * Reads big-endian u16 values from SHAKE256(salt40 || msg); accepts val < 61445 (5 * 12289)
 * until 512 coefficients are collected.
 *
 * Returns exact bytes consumed, exact SHAKE256 output squeezes, total Keccak-f[1600]
 * permutations (absorb + squeeze), and the 512 coefficients mod 12289.
 */
export function analyzeFalcon512HashToPoint(salt40: any, msg: any): {
    bytesConsumed: number;
    candidatesDrawn: number;
    rejectedCount: number;
    absorbPerms: number;
    outputSqueezes: number;
    totalKeccakPerms: number;
    coeffs: Uint16Array;
};
/**
 * Predict exact Solana sBPF CU cost for a Falcon-512 verification BEFORE sending.
 */
export function predictFalcon512Cu(salt40: any, msg: any, model?: Readonly<{
    baseVerifyCuExcludingHash: 37029;
    perKeccakPermCu: 9805;
    safetyMarginCu: 2500;
}>): {
    outputSqueezes: number;
    totalKeccakPerms: number;
    bytesConsumed: number;
    estimatedVerifyCu: number;
    recommendedComputeUnitLimit: number;
    tier: string;
};
/**
 * Client-side 8-Squeeze Falcon-512 Salt Grinder:
 * Draws fresh 40-byte CSPRNG salts until HashToPoint(salt || msg) completes in <= targetSqueezes
 * (default: 8 SHAKE256 output blocks, saving ~9,805 CU vs a 9-squeeze spill).
 */
export function grindFalcon512Salt(msg: any, { targetSqueezes, maxAttempts }?: {
    targetSqueezes?: number;
    maxAttempts?: number;
}): {
    bytesConsumed: number;
    candidatesDrawn: number;
    rejectedCount: number;
    absorbPerms: number;
    outputSqueezes: number;
    totalKeccakPerms: number;
    coeffs: Uint16Array;
    ok: boolean;
    salt: any;
    attempts: number;
    elapsedMs: number;
};
export const FALCON512_N: 512;
export const FALCON512_Q: 12289;
export const FALCON512_REJ_BOUND: 61445;
export const FALCON512_SALT_LEN: 40;
export const SHAKE256_RATE_BYTES: 136;
export const DEFAULT_CU_MODEL: Readonly<{
    baseVerifyCuExcludingHash: 37029;
    perKeccakPermCu: 9805;
    safetyMarginCu: 2500;
}>;
