// Type declarations for the QubitStead x402 / PQ-payment pre-sign policy guard (QS-X402 v1).
// Status: Developer-reviewed, not independently audited.

export declare const X402_DOMAIN: "QS-X402-V1";
export declare const X402_VERSION: 1;
export declare const POLICY_VAULT_V3_PROGRAM_ID: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa";
export declare const NATIVE_SOL_MINT: "So11111111111111111111111111111111111111112";
export declare const USDC_MAINNET_MINT: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export declare const USDC_DEVNET_MINT: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
export declare const U64_MAX: bigint;

export type AtomicAmount = bigint | number | string;

export interface PqSchemeDescriptor {
  algId: string;
  verifierId: number;
  securityLevelBits: number;
  pqSafe: boolean;
  deprecated: boolean;
  family?: string;
  nistStatus?: string;
  custom?: boolean;
}

export interface CustomPqScheme {
  algId: string;
  verifierId: number;
  securityLevelBits: number;
  pqSafe: boolean;
  deprecated?: boolean;
}

export interface X402Violation {
  code: string;
  message: string;
}

export interface X402Challenge {
  readonly x402Version: number | null;
  readonly network: string;
  readonly asset: string;
  readonly recipient: string;
  readonly amountAtomic: bigint;
  readonly expiresAt: bigint | null;
  readonly validUntilSlot: bigint | null;
  readonly resource: string | null;
  readonly memo: string | null;
  readonly requiredScheme: string | null;
  readonly verifierId: number | null;
  readonly nonce: string | null;
}

export interface X402AssetCap {
  maxAmountAtomic: AtomicAmount;
  windowCapAtomic?: AtomicAmount;
  spentInWindowAtomic?: AtomicAmount;
}

/** Policy object produced by qs-policy-compose.mjs (spendCap + timelock + guardian + killSwitch). */
export interface ComposedPolicy {
  kind: string;
  spendCap: bigint | null;
  hasSpendCap: boolean;
  unlockTs: bigint | null;
  guardianRequired: boolean;
  killSwitch: boolean;
  denyAll: boolean;
}

export interface X402Policy {
  /** Required for a single-asset policy unless assetCaps[mint].maxAmountAtomic is set. Ignored as a shared cap when allowedAssets has more than one mint. */
  maxAmountAtomic?: AtomicAmount;
  windowCapAtomic?: AtomicAmount;
  spentInWindowAtomic?: AtomicAmount;
  allowedAssets: string[];
  /** Required when allowedAssets lists more than one mint. Keys are canonical mints or asset aliases such as "sol". */
  assetCaps?: Record<string, X402AssetCap>;
  allowedRecipients?: string[];
  /** Explicit opt-in. Recipients are denied by default. Asset aliases are not expanded here. */
  allowAnyRecipient?: boolean;
  /** Required and non-empty. Omitting it denies with NO_ALLOWED_NETWORKS. */
  allowedNetworks: string[];
  /** Scheme names (canonical or alias) or verifier IDs. */
  allowedSchemes?: Array<string | number>;
  minSecurityLevel?: number;
  requireSignature?: boolean;
  /** When true, evaluation fails closed with VAULT_FROZEN. */
  killSwitch?: boolean;
  composedPolicy?: ComposedPolicy;
  composeHook?: (challenge: X402Challenge, policy: X402Policy, ctx: X402Context) => boolean | { allowed: boolean };
}

export interface X402Context {
  nowSec?: AtomicAmount;
  currentSlot?: AtomicAmount;
  spentInWindowAtomic?: AtomicAmount;
  spentInWindowByAsset?: Record<string, AtomicAmount>;
  scheme?: string;
  verifierId?: number;
  customSchemes?: CustomPqScheme[];
  vaultPda?: string;
  nonce?: string | number;
  vaultFrozen?: boolean;
  frozen?: boolean;
  guardianApproved?: boolean;
  composedPolicy?: ComposedPolicy;
  evaluateComposedPolicy?: (challenge: X402Challenge, policy: X402Policy, ctx: X402Context) => boolean | { allowed: boolean };
  policyVaultProgramId?: string;
  acceptIndex?: number;
  issuedAtSec?: AtomicAmount;
  signature?: Uint8Array | string;
  publicKey?: Uint8Array | string;
  expectedCommitmentHex?: string;
  verifySignature?: (
    envelopeBytes: Uint8Array,
    signature: Uint8Array | string,
    publicKey: Uint8Array | string,
    meta: { scheme: string; verifierId: number; commitmentHex: string }
  ) => boolean | Promise<boolean>;
}

export interface X402Envelope {
  readonly domain: "QS-X402-V1";
  readonly version: 1;
  readonly policyVaultProgramId: string;
  readonly vaultPda: string;
  readonly verifierId: number;
  readonly scheme: string;
  readonly network: string;
  readonly asset: string;
  readonly recipient: string;
  readonly amountAtomic: string;
  readonly expiresAt: string | null;
  readonly validUntilSlot: string | null;
  readonly resource: string | null;
  readonly memo: string | null;
  readonly nonce: string;
}

export declare class X402GuardError extends Error {
  readonly code: string;
  readonly details?: unknown;
  constructor(code: string, message: string, details?: unknown);
}

export declare function assertNoPollution(value: unknown, path?: string, depth?: number): void;
export declare function isSolanaAddress(s: unknown): boolean;
export declare function parseAtomicAmount(v: unknown, field?: string): bigint;
export declare function parseX402Challenge(
  input: unknown,
  opts?: { acceptIndex?: number; issuedAtSec?: AtomicAmount; nowSec?: AtomicAmount; currentSlot?: AtomicAmount }
): X402Challenge;
export declare function resolvePqScheme(
  ref: { scheme?: string | null; verifierId?: number | null },
  ctx?: { customSchemes?: CustomPqScheme[] }
): PqSchemeDescriptor | null;
export declare function evaluateX402Policy(
  challenge: X402Challenge,
  policy: X402Policy,
  ctx?: X402Context
): { allowed: boolean; violations: X402Violation[]; scheme: PqSchemeDescriptor | null };
export declare function buildX402SettlementEnvelope(
  challenge: X402Challenge,
  vaultCtx: X402Context & { vaultPda: string; resolvedScheme?: PqSchemeDescriptor }
): {
  envelope: X402Envelope;
  canonicalJson: string;
  envelopeBytes: Uint8Array;
  commitmentHex: string;
  policyVaultProgramId: string;
};
export declare function guardX402Payment(
  input: unknown,
  policy: X402Policy,
  ctx?: X402Context
): Promise<{
  allowed: boolean;
  violations: X402Violation[];
  challenge: X402Challenge | null;
  scheme: PqSchemeDescriptor | null;
  envelope: X402Envelope | null;
  commitmentHex: string | null;
  policyVaultProgramId: string;
}>;
export declare function createComposedX402Guard(options?: {
  composedPolicy?: ComposedPolicy;
  evaluateComposedPolicy?: (challenge: X402Challenge, policy: X402Policy, ctx: X402Context) => boolean | { allowed: boolean };
}): (
  input: unknown,
  policy?: X402Policy,
  ctx?: X402Context,
) => Promise<{
  allowed: boolean;
  violations: X402Violation[];
  challenge: X402Challenge | null;
  scheme: PqSchemeDescriptor | null;
  envelope: X402Envelope | null;
  commitmentHex: string | null;
  policyVaultProgramId: string;
}>;
