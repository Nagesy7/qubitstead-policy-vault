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
export function buildV3InitData(a: any): Uint8Array;
export function buildV3InitIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3ProposeRotationData(a: any): Uint8Array;
export function buildV3ProposeRotationIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3ExecuteRotationData(): Uint8Array;
export function buildV3ExecuteRotationIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3KillSwitchData(a: any): Uint8Array;
export function buildV3KillSwitchIx(a: any): {
    programId: string;
    keys: any;
    data: any;
};
export function buildV3UnfreezeRecoverData(a: any): Uint8Array;
export function buildV3UnfreezeRecoverIx(a: any): {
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
export function buildV3RedeemHeistVoucherData(a: any): Uint8Array;
export function buildV3RedeemHeistVoucherIx(a: any): {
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
export function buildV3ConfigHeirOrHeartbeatData(a: any): Uint8Array;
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
export function assertV3ActiveVerifierId(value: number, label?: string): number;
export const V3_ACTIVE_VERIFIER_IDS: readonly number[];
export const V3_JUPITER_V6_PROGRAM_ID: "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
export const V3_MAX_JUPITER_REMAINING_ACCOUNTS: 32;
export function buildV3TokenVoucherClaimData(a: any): Uint8Array;
export function buildV3TokenVoucherClaimIx(a: any): {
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
export const V3_XMSS_SIG_LEN: 752;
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
