export declare const IX_PQ_JUPITER_SWAP: 0x1d;
export declare const SWAP_DOMAIN: "QBTSTD:SWAP:v23";
export declare const MIN_SWAP_FEE_BPS: 15;
export declare const MAX_SWAP_FEE_BPS: 20;
export declare const MAX_JUPITER_REMAINING_ACCOUNTS: 32;
export declare const POLICY_VAULT_V3_MAINNET_PROGRAM_ID: string;
export declare const JUPITER_REMAINING_ACCOUNTS_ADVISORY: string;

export type AtomicAmount = bigint | number | string;
export type KeyLike = string | Uint8Array;

export declare class JupiterSwapGuardError extends Error {
  code: string;
  constructor(message: string, code: string);
}

export interface JupiterSwapArgs {
  programId?: KeyLike;
  vault: KeyLike;
  inMint?: KeyLike;
  inputMint?: KeyLike;
  outMint?: KeyLike;
  outputMint?: KeyLike;
  maxIn?: AtomicAmount;
  max_in?: AtomicAmount;
  /** Must be > 0. Zero or missing values are rejected (fail closed). */
  minOutNet?: AtomicAmount;
  min_out_net?: AtomicAmount;
  feeBps?: number;
  fee_bps?: number;
  expirySlot?: AtomicAmount;
  expiry_slot?: AtomicAmount;
  nonce?: AtomicAmount;
  expectedNonce?: AtomicAmount;
  expected_nonce?: AtomicAmount;
  routeData?: Uint8Array;
  route_data?: Uint8Array;
  /** Algorithm-agnostic PQ signature bytes selected by the vault verifier_id. */
  signature?: Uint8Array;
}

export interface JupiterSwapInspection {
  ok: boolean;
  code: string;
  reason?: string;
  maxIn?: bigint;
  minOutNet?: bigint;
  feeBps?: number;
  expirySlot?: bigint;
  nonce?: bigint;
  routeHash?: Uint8Array;
  routeLen?: number;
  routeHashValid?: boolean;
}

export declare function assertPositiveMinOutNet(minOutNet: AtomicAmount | null | undefined): bigint;
export declare function buildJupiterSwapDigest(args: JupiterSwapArgs): { digest: Uint8Array; routeHash: Uint8Array; minOutNet: bigint };
export declare function buildJupiterSwapData(args: JupiterSwapArgs): Uint8Array;
export declare function inspectJupiterSwapData(data: Uint8Array): JupiterSwapInspection;
