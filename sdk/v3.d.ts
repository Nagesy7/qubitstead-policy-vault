/** Target selection for builders that take xmssSignature. Default is deployed v3 (salted 768 bytes). */
export interface V3XmssTargetOptions {
    /** Base58 or 32 bytes. v2.3.1 (7VJJ...) and Devnet v2.2 (E7u4...) select 752 bytes. Pass it to *Data() builders too. */
    programId?: string | Uint8Array;
    /** SHA-256 of the deployed ELF. Must agree with a known programId; selects the format for a custom programId. */
    elfSha256?: string;
    /** Select the legacy unsalted 752-byte layout. Refused for a known v3 program or ELF. */
    legacyUnsalted752?: boolean;
    [key: string]: any;
}
/** Canonical tombstone PDA: ["QSTOMB22", vault] (lib.rs ix_init_v22 / OFF_TOMB_ADDR). */
export function findV3TombstonePda(vault: any, programId?: string): {
    pda: Uint8Array;
    pdaB58: string;
    bump: number;
};
/** Vault signer PDA: ["QSVAULTAUTH", vault] (lib.rs VAULT_AUTH_SEED; used by 0x18, 0x1d, 0x1e). */
export function findV3VaultAuthPda(vault: any, programId?: string): {
    pda: Uint8Array;
    pdaB58: string;
    bump: number;
};
/** Only verifier id 2 (XMSS-WOTS+) is accepted and is the default. Falcon-512 (0) and ML-DSA-44 (1) are rejected. */
export function buildV3InitData(a: any): Uint8Array;
/** Only verifier id 2 (XMSS-WOTS+) is accepted and is the default. Falcon-512 (0) and ML-DSA-44 (1) are rejected. */
export function buildV3InitIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
/** Only verifier id 2 (XMSS-WOTS+) is accepted and must be passed explicitly. Falcon-512 (0) and ML-DSA-44 (1) are rejected. */
export function buildV3ProposeRotationData(a: any): Uint8Array;
/** Only verifier id 2 (XMSS-WOTS+) is accepted and must be passed explicitly. Falcon-512 (0) and ML-DSA-44 (1) are rejected. */
export function buildV3ProposeRotationIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
/** Optional pendingVerifierId is checked and must be 2. */
export function buildV3ExecuteRotationData(a?: { pendingVerifierId?: number }): Uint8Array;
export function buildV3ExecuteRotationIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
/** xmssSignature is 768 bytes for v3. For 752-byte v2.3.1 / Devnet v2.2, pass programId or legacyUnsalted752: true. */
export function buildV3KillSwitchData(a: V3XmssTargetOptions): Uint8Array;
/** xmssSignature is 768 bytes for v3. For 752-byte v2.3.1 / Devnet v2.2, pass programId or legacyUnsalted752: true. */
export function buildV3KillSwitchIx(a: V3XmssTargetOptions): {
    programId: string;
    keys: any;
    data: any;
};
/** xmssSignature is 768 bytes for v3. For 752-byte v2.3.1 / Devnet v2.2, pass programId or legacyUnsalted752: true. */
/** Only verifier id 2 (XMSS-WOTS+) is accepted and must be passed explicitly. Falcon-512 (0) and ML-DSA-44 (1) are rejected. */
export function buildV3UnfreezeRecoverData(a: V3XmssTargetOptions): Uint8Array;
/** xmssSignature is 768 bytes for v3. For 752-byte v2.3.1 / Devnet v2.2, pass programId or legacyUnsalted752: true. */
/** Only verifier id 2 (XMSS-WOTS+) is accepted and must be passed explicitly. Falcon-512 (0) and ML-DSA-44 (1) are rejected. */
export function buildV3UnfreezeRecoverIx(a: V3XmssTargetOptions): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3BatchSealData(a: any): Uint8Array;
export function buildV3BatchSealIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3ExecBatchLeafData(a: any): Uint8Array;
export function buildV3ExecBatchLeafIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3InitTombstoneData(): Uint8Array;
export function buildV3InitTombstoneIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
/** xmssSignature is 768 bytes for v3. For 752-byte v2.3.1 / Devnet v2.2, pass programId or legacyUnsalted752: true. */
export function buildV3RedeemHeistVoucherData(a: V3XmssTargetOptions): Uint8Array;
/** xmssSignature is 768 bytes for v3. For 752-byte v2.3.1 / Devnet v2.2, pass programId or legacyUnsalted752: true. */
export function buildV3RedeemHeistVoucherIx(a: V3XmssTargetOptions): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3StakeActionData(a: any): Uint8Array;
export function buildV3StakeActionIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
/** Heir config accepts only XMSS-WOTS+ (2) and requires allowStatefulHeir: true. */
export function buildV3ConfigHeirOrHeartbeatData(a: any): Uint8Array;
/** Heir config accepts only XMSS-WOTS+ (2) and requires allowStatefulHeir: true. */
export function buildV3ConfigHeirOrHeartbeatIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3InitiateHeirClaimData(a: any): Uint8Array;
export function buildV3InitiateHeirClaimIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3VetoHeirClaimData(a: any): Uint8Array;
export function buildV3VetoHeirClaimIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3FinalizeHeirClaimData(a: any): Uint8Array;
export function buildV3FinalizeHeirClaimIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3JupiterSwapData(a: any): Uint8Array;
export function buildV3JupiterSwapIx(a: any): {
    programId: string;
    keys: {
        pubkey: string;
        isSigner: boolean;
        isWritable: boolean;
    }[];
    data: Uint8Array;
};
/** Throws unless value is 2 (XMSS-WOTS+), the only verifier usable on deployed v3. */
export function assertV3ActiveVerifierId(value: number, label?: string): number;
export const V3_ACTIVE_VERIFIER_IDS: readonly number[];
export const V3_DEFAULT_VERIFIER_ID: 2;
export const V3_JUPITER_V6_PROGRAM_ID: "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
export const V3_MAX_JUPITER_REMAINING_ACCOUNTS: 32;
/** xmssSignature is 768 bytes for v3. For 752-byte v2.3.1 / Devnet v2.2, pass programId or legacyUnsalted752: true. */
export function buildV3TokenVoucherClaimData(a: V3XmssTargetOptions): Uint8Array;
/** xmssSignature is 768 bytes for v3. For 752-byte v2.3.1 / Devnet v2.2, pass programId or legacyUnsalted752: true. */
export function buildV3TokenVoucherClaimIx(a: V3XmssTargetOptions): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3ConfigGuardianData(a: any): Uint8Array;
export function buildV3ConfigGuardianIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3QueueLargeWithdrawalData(a: any): Uint8Array;
export function buildV3ExecuteLargeWithdrawalData(): Uint8Array;
export function buildV3QueueLargeWithdrawalIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3ExecuteLargeWithdrawalIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3GuardianCancelData(a: any): Uint8Array;
export function buildV3GuardianCancelIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export const V3_TOMBSTONE_SEED: "QSTOMB22";
export const V3_VAULT_AUTH_SEED: "QSVAULTAUTH";
export const V3_SYSVAR_INSTRUCTIONS: "Sysvar1nstructions1111111111111111111111111";
/** Salted XMSS signature length for deployed v3 (ELF SHA-256 430ef59c...391fcf): salt(16) || WOTS+(560) || auth path(192). */
export const V3_XMSS_SIG_LEN: 768;
/** Legacy unsalted XMSS signature length (v2.3.1, ELF SHA-256 ee6bff60...f802). */
export const V3_XMSS_SIG_LEN_LEGACY: 752;
export type V3XmssFormat = "salted-768" | "legacy-752";
export const V3_XMSS_SALT_LEN: 16;
export const V3_XMSS_FORMAT_SALTED_768: "salted-768";
export const V3_XMSS_FORMAT_LEGACY_752: "legacy-752";
/** Fails closed on unknown programs/ELFs. v3 (G23M..., Hqtpsu...) -> salted-768; v2.3.1 (7VJJ...) and Devnet v2.2 (E7u4...) -> legacy-752. */
export function v3XmssFormatForProgram(target: { programId?: string; elfSha256?: string }): V3XmssFormat;
export function v3XmssSigLenForFormat(format: V3XmssFormat): 768 | 752;
/** Public tree data. The secret seed is held privately by the module. */
export interface V3XmssTree { programId: Uint8Array; vault: Uint8Array; treeDomain: number; levels: Uint8Array[][]; root: Uint8Array; }
export function deriveV3XmssTree(a: { seed: Uint8Array | string; programId: Uint8Array | string; vault: Uint8Array | string; treeDomain: number }): V3XmssTree;
/** On-chain used-leaf bitmap. v3 tombstone: little-endian u64 KILL_BITMAP at offset 48 and voucher bitmap at offset 64. Bit i = leaf i. */
export type V3XmssChainBitmap = bigint | number | Uint8Array;
export const V3_XMSS_TOMBSTONE_KILL_BITMAP_OFFSET: 48;
export const V3_XMSS_TOMBSTONE_VOUCHER_BITMAP_OFFSET: 64;
export function decodeV3XmssTombstoneBitmaps(tombstone: Uint8Array, vault?: Uint8Array | string): { killBitmap: bigint; voucherBitmap: bigint };
export interface V3XmssSignRequest {
    msgFull: Uint8Array | string;
    leafIndex?: number;
    /** Required on every primary-tree call. Read fresh from chain; there is no default. */
    chainNextLeaf?: number;
    /** Optional on-chain bitmap for kill (KILL_BITMAP) and voucher trees. */
    chainUsedBitmap?: V3XmssChainBitmap;
    sequential?: boolean;
    spend?: boolean;
    /** Primary-tree signing requires this or skipSpendPreflight: true. */
    preflight?: { policy: unknown; attempt: unknown; priorAttempts?: unknown[] };
    skipSpendPreflight?: boolean;
    /** Test only; requires __unsafeTestOnly: true. Always rejected on Mainnet. */
    testSalt?: Uint8Array | string;
    __unsafeTestOnly?: boolean;
}
/** Sign with a caller-chosen leaf. options.leafStore is required and records the leaf before signing. testSalt requires __unsafeTestOnly: true and is never accepted on Mainnet.
 * Each tree must have exactly one signer, because the key-value store is not atomic across browser tabs or machines. */
export function signV3XmssRaw(tree: V3XmssTree, leafIndex: number, msgFull: Uint8Array | string, options: { leafStore: V3XmssLeafStore; programId?: string; elfSha256?: string; format?: V3XmssFormat; chainNextLeaf?: number; chainUsedBitmap?: V3XmssChainBitmap; spend?: boolean; preflight?: V3XmssSignRequest["preflight"]; skipSpendPreflight?: boolean; testSalt?: Uint8Array | string; __unsafeTestOnly?: boolean }): Uint8Array;
export function verifyV3Xmss(sig: Uint8Array | string, a: { programId: Uint8Array | string; vault: Uint8Array | string; treeDomain: number; leafIndex: number; msgFull: Uint8Array | string; expectedRoot: Uint8Array | string; format?: V3XmssFormat }): boolean;
/** Pluggable local used-leaf record. markUsed must persist before it returns. */
export interface V3XmssLeafStore { kind?: string; getUsed(treeId: string): number[]; markUsed(treeId: string, leaf: number): void; }
/** TEST-ONLY: in-memory records are lost on exit. Requires explicit opt-in. Always refused for Mainnet programs and Mainnet ELFs. Use a persistent store for real keys. */
export function createTestOnlyMemoryLeafStore(options: { ephemeral: true; ephemeralUnsafe?: boolean } | { ephemeral?: boolean; ephemeralUnsafe: true }): V3XmssLeafStore;
/** @deprecated Test-only alias of createTestOnlyMemoryLeafStore. */
export function createMemoryLeafStore(options: { ephemeral: true; ephemeralUnsafe?: boolean } | { ephemeral?: boolean; ephemeralUnsafe: true }): V3XmssLeafStore;
/** Each tree must have exactly one signer: this key-value store is not atomic across browser tabs or machines. */
export function createKeyValueLeafStore(storage: { getItem(k: string): string | null; setItem(k: string, v: string): void }, prefix?: string): V3XmssLeafStore;
export function createNodeFileLeafStore(nodeFs: unknown, filePath: string): V3XmssLeafStore;
export function preflightV3XmssSpend(preflight: { policy: unknown; attempt: unknown; priorAttempts?: unknown[] }): { ok: boolean; errorName: string | null; errorCode: number | null; rule: string | null; reason: string | null };
/** Each tree must have exactly one signer, because the key-value store is not atomic across browser tabs or machines.
 * Every primary-tree sign() call requires chainNextLeaf and either preflight or skipSpendPreflight: true. */
export function createV3XmssSigner(a: { tree: V3XmssTree; programId?: string; elfSha256?: string; cluster?: string; /** Required. There is no default leaf store. */ leafStore: V3XmssLeafStore; format?: V3XmssFormat }): {
    treeId: string;
    format: V3XmssFormat;
    usedLeaves(chainUsedBitmap?: V3XmssChainBitmap): number[];
    nextSequentialLeaf(chainNextLeaf: number): number;
    sign(req: V3XmssSignRequest): { signature: Uint8Array; leafIndex: number; format: V3XmssFormat; treeId: string };
};
export const V3_VAULT_STATE_LEN: 480;
export const V3_TOMBSTONE_STATE_LEN: 80;
import { MAINNET_V3_PROGRAM_ID } from "./constants.mjs";
import { IX_V3_INIT } from "./constants.mjs";
import { IX_PROPOSE_ROTATION } from "./constants.mjs";
import { IX_WOTS_KILL_SWITCH } from "./constants.mjs";
import { IX_BATCH_SEAL } from "./constants.mjs";
import { IX_EXEC_BATCH_LEAF } from "./constants.mjs";
import { IX_EXECUTE_ROTATION } from "./constants.mjs";
import { IX_INIT_TOMBSTONE } from "./constants.mjs";
import { IX_REDEEM_HEIST_VOUCHER } from "./constants.mjs";
import { IX_WOTS_UNFREEZE_RECOVER } from "./constants.mjs";
import { IX_STAKE_ACTION } from "./constants.mjs";
import { IX_CONFIG_HEIR_OR_HEARTBEAT } from "./heir-key-policy.mjs";
import { IX_INITIATE_HEIR_CLAIM } from "./constants.mjs";
import { IX_VETO_HEIR_CLAIM } from "./constants.mjs";
import { IX_FINALIZE_HEIR_CLAIM } from "./constants.mjs";
import { IX_PQ_JUPITER_SWAP } from "./jupiter-swap-guard.mjs";
import { IX_TOKEN_VOUCHER_CLAIM } from "./constants.mjs";
import { IX_CONFIG_GUARDIAN } from "./constants.mjs";
import { IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL } from "./constants.mjs";
import { IX_GUARDIAN_CANCEL } from "./constants.mjs";
export { MAINNET_V3_PROGRAM_ID, IX_V3_INIT, IX_PROPOSE_ROTATION, IX_WOTS_KILL_SWITCH, IX_BATCH_SEAL, IX_EXEC_BATCH_LEAF, IX_EXECUTE_ROTATION, IX_INIT_TOMBSTONE, IX_REDEEM_HEIST_VOUCHER, IX_WOTS_UNFREEZE_RECOVER, IX_STAKE_ACTION, IX_CONFIG_HEIR_OR_HEARTBEAT, IX_INITIATE_HEIR_CLAIM, IX_VETO_HEIR_CLAIM, IX_FINALIZE_HEIR_CLAIM, IX_PQ_JUPITER_SWAP, IX_TOKEN_VOUCHER_CLAIM, IX_CONFIG_GUARDIAN, IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL, IX_GUARDIAN_CANCEL };
