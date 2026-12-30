export type BytesLike = Uint8Array | string | number[];

export interface AccountMeta {
  pubkey: string;
  isSigner: boolean;
  isWritable: boolean;
}

export interface Instruction {
  programId: string;
  keys: AccountMeta[];
  data: Uint8Array;
}

export declare const POLICY_VAULT_PROGRAM_ID: "kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub";
export declare const DEVNET_PROGRAM_ID: "kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub";
export declare const MAINNET_PROGRAM_ID: "4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR";
export declare const MAINNET_PROGRAM_DATA: "6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne";
export declare const MAINNET_UPGRADE_AUTHORITY: "none";
export declare const POLICY_VAULT_PROGRAM_SHA256: string;
export declare const POLICY_VAULT_PROGRAM_BYTES: 54136;
export declare const POLICY_VAULT_VERSION: string;
export declare const DOMAIN_TAG: string;
export declare const CASH_NOTE_MAGIC: string;
export declare const CASH_NOTE_SIGN_DOMAIN: string;
export declare const VAULT_SEED_PREFIX: string;
export declare const NOTE_SEED_PREFIX: string;
export declare const SYSTEM_PROGRAM_ID: string;
export declare const SPL_TOKEN_ID: string;
export declare const TOKEN_2022_ID: string;
export declare const BPF_LOADER_UPGRADEABLE_ID: string;
export declare const DEVNET_RPC_URL: string;
export declare const MAINNET_RPC_URL: "https://api.mainnet-beta.solana.com";
export declare const DEFAULT_CLAIM_ENDPOINT: string;
export declare const STATUS_ACTIVE: 0;
export declare const STATUS_FROZEN: 1;
export declare const WOTS_SIG_LEN: 688;
export declare const WOTS_CHAINS: 43;
export declare const IX_INITIALIZE_VAULT: 0x00;
export declare const IX_DELEGATE_EXECUTE_CPI: 0x01;
export declare const IX_ROOT_ACTION: 0x02;
export declare const IX_WATCHTOWER_FREEZE: 0x03;
export declare const IX_HEARTBEAT_CHECKIN: 0x04;
export declare const IX_DURESS_TRIGGER: 0x05;
export declare const IX_HEIR_RECOVER: 0x06;
export declare const IX_INIT_CASH_NOTE: 0x07;
export declare const IX_REDEEM_CASH_NOTE: 0x08;
export declare const IX_DELEGATE_TRANSFER_SOL: 0x09;
export declare const IX_RECLAIM_CASH_NOTE: 0x0a;
export declare const INSTRUCTION_OPCODES: Readonly<Record<string, number>>;
export declare const ACTION_FREEZE: 1;
export declare const ACTION_UNFREEZE: 2;
export declare const ACTION_SET_POLICY_DIFF: 4;
export declare const VAULT_STATE_LEN: 1328;
export declare const CASH_NOTE_LEN: 89;
export declare const CASH_NOTE_LEN_V11: 49;
export declare const INIT_CASH_NOTE_V11_LEN: 41;
export declare const INIT_CASH_NOTE_V12_LEN: 49;
export declare const VAULT_ERRORS: Readonly<Record<number, string>>;
export declare const CASH_NOTE_OFFSETS: Readonly<Record<string, number>>;
export declare const VAULT_OFFSETS: Readonly<Record<string, number>>;
export declare function vaultErrorName(code: number): string | null;

export declare function sha256(...parts: Uint8Array[]): Uint8Array;
export declare function sha256Bytes(data: Uint8Array): Uint8Array;
export declare function toHex(bytes: Uint8Array): string;
export declare function fromHex(hex: string): Uint8Array;
export declare function encodeBase58(bytes: Uint8Array): string;
export declare function decodeBase58(str: string, expectedLen?: number): Uint8Array;
export declare function concatBytes(...parts: Uint8Array[]): Uint8Array;
export declare function equalBytes(a: Uint8Array, b: Uint8Array): boolean;

export declare function isOnEd25519Curve(bytes32: Uint8Array): boolean;
export declare function findProgramAddress(seeds: Array<Uint8Array | string>, programId?: string): { address: Uint8Array; addressB58: string; bump: number };
export declare function findVaultPda(vaultSeed: BytesLike, programId?: string): { pda: Uint8Array; pdaB58: string; bump: number };
export declare function findCashNotePda(commitment: BytesLike, programId?: string): { pda: Uint8Array; pdaB58: string; bump: number };
export declare function createProgramAddress(seeds: Array<Uint8Array | string>, programId?: string): Uint8Array;

export interface CashNoteKey {
  seed: Uint8Array;
  sk: Uint8Array;
  commitment: Uint8Array;
  commitmentHex: string;
  notePda: Uint8Array;
  notePdaB58: string;
  bump: number;
}
export declare function cashNoteDigest(notePda: BytesLike, recipient: BytesLike): Uint8Array;
export declare function digestToNibbles(digest: Uint8Array): Uint8Array;
export declare function wotsNoteKeygen(seed?: BytesLike | null): CashNoteKey;
export declare function wotsNoteSign(sk: BytesLike, notePda: BytesLike, recipient: BytesLike): Uint8Array;
export declare function verifyCashNoteWots(commitment: BytesLike, notePda: BytesLike, recipient: BytesLike, sig: BytesLike): boolean;

export declare function buildInitializeVault(args: Record<string, unknown>): Instruction;
export declare function buildDelegateExecuteCpi(args: Record<string, unknown>): Instruction;
export declare function buildDelegateTransferSol(args: Record<string, unknown>): Instruction;
export declare function buildSpend(args: Record<string, unknown>): Instruction;
export declare function buildWatchtowerFreeze(args: Record<string, unknown>): Instruction;
export declare function buildHeartbeatCheckIn(args: Record<string, unknown>): Instruction;
export declare function buildDuressTrigger(args: Record<string, unknown>): Instruction;
export declare function buildHeirRecover(args: Record<string, unknown>): Instruction;
export declare function buildRootFreeze(args: Record<string, unknown>): Instruction;
export declare function buildFreeze(args: Record<string, unknown>): Instruction;
export declare function buildUnfreeze(args: Record<string, unknown>): Instruction;
export declare function buildUpdatePolicy(args: Record<string, unknown>): Instruction;
export declare function buildRotateWatchtower(args: Record<string, unknown>): Instruction;
export declare function buildRotateRoot(args: Record<string, unknown>): Instruction;
export declare function buildRootHeartbeat(args: Record<string, unknown>): Instruction;
export declare function encodePolicyDiff(policy: Record<string, unknown>): Uint8Array;
export declare function buildInitCashNote(args: Record<string, unknown>): Instruction;
export declare function buildRedeemCashNote(args: Record<string, unknown>): Instruction;
export declare function buildReclaimCashNote(args: Record<string, unknown>): Instruction;

export declare const LOCK_VERSION: 1;
export declare const LOCK_PREFIX: "locked.";
export declare const DEFAULT_ITERATIONS: 210000;
export declare class CashNoteLockError extends Error { code: string; }
export declare function isLockedCashNoteFragment(fragment: string): boolean;
export declare function extractNoteFragment(urlOrHash: string): string;
export declare function buildLockedClaimUrl(baseUrl: string, lockedFragment: string): string;
export declare function lockCashNotePayload(rawFragment: string, passcode: string, opts?: { notePda?: string; iterations?: number }): Promise<{ lockedFragment: string; version: 1; iterations: number; isLocked: true }>;
export declare function unlockCashNotePayload(fragment: string, passcode: string, opts?: { notePda?: string }): Promise<{ rawFragment: string; wasLocked: boolean }>;

export declare class CashNoteClaimError extends Error { code: string; status: number; }
export declare function claimCashNoteGasless(args: { notePda: string; recipient: string; wotsSig: BytesLike; endpoint?: string; fetchImpl?: typeof fetch; submit?: boolean }): Promise<Record<string, unknown>>;

export declare function decodeCashNoteAccount(data: Uint8Array, lamports?: number | string | null): Record<string, unknown>;
export declare function decodeVaultAccount(data: Uint8Array): Record<string, unknown>;

export declare const PROGRAM_VECTOR: Readonly<{
  name: string;
  version: string;
  cluster: string;
  programId: string;
  sha256: string;
  bytes: number;
  loader: string;
}>;
export declare function verifyProgramBytes(elf: Uint8Array, expected?: typeof PROGRAM_VECTOR): Record<string, unknown>;
export declare function verifyProgramVector(vector?: Record<string, unknown>): Record<string, unknown>;
export type ClusterName = "mainnet" | "mainnet-beta" | "devnet" | "dev";
export interface ClusterInfo {
  cluster: "mainnet" | "devnet";
  rpcUrl: string;
  programId: string;
  programData: string | null;
}
export declare const CLUSTERS: Readonly<{ mainnet: Readonly<ClusterInfo>; devnet: Readonly<ClusterInfo> }>;
export declare const DEFAULT_CLUSTER: "mainnet";
export declare function resolveCluster(cluster?: ClusterName | string): Readonly<ClusterInfo>;

export declare function fetchDevnetProgramElf(opts?: { rpcUrl?: string; programId?: string; fetchImpl?: typeof fetch }): Promise<{ elf: Uint8Array; programData: string | null; owner: string; upgradeAuthority?: "set" | "none" }>;
export declare function verifyDevnetProgram(opts?: { rpcUrl?: string; programId?: string; fetchImpl?: typeof fetch }): Promise<Record<string, unknown>>;
export declare function verifyProgramOnCluster(opts?: { cluster?: ClusterName | string; rpcUrl?: string; programId?: string; fetchImpl?: typeof fetch; expected?: typeof PROGRAM_VECTOR }): Promise<Record<string, unknown>>;
export declare function fetchAccount(address: string, opts?: { rpcUrl?: string; fetchImpl?: typeof fetch }): Promise<{ owner: string; lamports: number; data: Uint8Array; executable: boolean } | null>;
export {
  AgentGuardError,
  evaluateRollingSpend,
  simulateSolSpend,
  buildGuardedSolTransfer,
  createAgentGuard,
} from "./agent-guard.js";

export {
  DEFAULT_AUTOFREEZE_POLICY,
  evaluateFreezeTrigger,
  createAutoFreezeWatchtower,
} from "./watchtower-autofreeze.js";

export {
  CAPSULE_SCHEMA,
  CAPSULE_PRESETS,
  CapsuleError,
  createSolCapsule,
  buildInitSolCapsuleIx,
  buildRedeemSolCapsuleIx,
  buildReclaimSolCapsuleIx,
  encodeCapsuleFragment,
  decodeCapsuleFragment,
} from "./capsules.js";

export {
  V12_SCOPE_DISCLOSURE,
  LaunchpadGuardError,
  buildLaunchpadTreasuryVaultIx,
  verifyAntiRugBadge,
} from "./launchpad-guard.js";

export {
  PQ_SCHEMES,
  getScheme,
  buildAgilePreimage,
  createVerifierRegistry,
} from "./pq-verifier-registry.js";
export type { PqSchemeInfo, PqBackend } from "./pq-verifier-registry.js";

export {
  X402_DOMAIN,
  X402_VERSION,
  POLICY_VAULT_V3_PROGRAM_ID,
  NATIVE_SOL_MINT,
  USDC_MAINNET_MINT,
  USDC_DEVNET_MINT,
  X402GuardError,
  parseX402Challenge,
  resolvePqScheme,
  evaluateX402Policy,
  buildX402SettlementEnvelope,
  guardX402Payment,
  createComposedX402Guard,
} from "./x402-policy-guard.js";
export type {
  AtomicAmount,
  PqSchemeDescriptor,
  CustomPqScheme,
  X402Violation,
  X402Challenge,
  X402Policy,
  X402Context,
  X402Envelope,
  X402AssetCap,
  ComposedPolicy,
} from "./x402-policy-guard.js";

export {
  IX_PQ_JUPITER_SWAP,
  SWAP_DOMAIN,
  MIN_SWAP_FEE_BPS,
  MAX_SWAP_FEE_BPS,
  JUPITER_REMAINING_ACCOUNTS_ADVISORY,
  JupiterSwapGuardError,
  assertPositiveMinOutNet,
  buildJupiterSwapDigest,
  buildJupiterSwapData,
  inspectJupiterSwapData,
} from "./jupiter-swap-guard.js";
export type { JupiterSwapArgs, JupiterSwapInspection } from "./jupiter-swap-guard.js";

export {
  IX_CONFIG_HEIR_OR_HEARTBEAT,
  DEFAULT_HEIR_SCHEME,
  STATELESS_HEIR_SCHEMES,
  STATEFUL_HEIR_WARNING,
  HeirKeyPolicyError,
  resolveHeirScheme,
  inspectHeirVerifierId,
  buildHeirConfig,
} from "./heir-key-policy.js";
export type { HeirSchemeResolution, HeirConfigArgs, HeirConfigResult } from "./heir-key-policy.js";

// ---- Policy-Vault v3 (immutable Mainnet) — SDK 1.7.0 ----
export * from "./v3.js";
export declare const MAINNET_V3_PROGRAM_ID: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa";
export declare const MAINNET_V3_PROGRAM_BYTES: 93016;
export declare const MAINNET_V3_PROGRAM_SHA256: "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf";
export declare const MAINNET_V3_UPGRADE_AUTHORITY: "none";
export declare const MAINNET_V231_PROGRAM_ID: "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH";
export declare const QUBIT_LOOP_FEE_PDA: "74AFGNxvfyuquCYXnN1dqBJeVfjZKfKpFyGZaJyUtbGJ";
export declare const QBTSTD_MINT: "2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk";
export declare const V3_INSTRUCTION_OPCODES: Readonly<Record<string, number>>;
export declare function findV3TombstonePda(vault: string | Uint8Array, programId?: string): { pda: Uint8Array; pdaB58: string; bump: number };
export declare function findV3VaultAuthPda(vault: string | Uint8Array, programId?: string): { pda: Uint8Array; pdaB58: string; bump: number };

export declare function buildV3JupiterSwapIx(a: any): { programId: string; keys: { pubkey: string; isSigner: boolean; isWritable: boolean }[]; data: Uint8Array };
export declare function assertV3ActiveVerifierId(value: number, label?: string): number;
/** Only 2 (XMSS-WOTS+) is usable on deployed v3. */
export declare const V3_ACTIVE_VERIFIER_IDS: readonly number[];
export declare const V3_DEFAULT_VERIFIER_ID: 2;
export type { V3XmssTargetOptions } from "./v3.mjs";

export {
  DEVNET_V3_PROGRAM_ID,
  KNOWN_V3_PROGRAM_IDS,
  AGENT_SCHEMA_V2,
  ELF_SCHEMA_V2,
  CAPSULE_SCHEMA_V2,
  BID_SCHEMA_V2,
  AUCTION_PROOF_SCHEMA,
  EDGENET_MLDSA44_UPGRADE_GUIDE,
  resolveAgileSignScheme,
  signAgentMessage,
  verifyAgentMessage,
  runAgentTamperSuite,
  checkElfBytes,
  checkTxBytes,
  signDeployManifest,
  verifyDeployManifest,
  buildPqDeployGithubActionYaml,
  deriveCapsulePda,
  sealCapsule,
  verifyCapsule,
  openCapsule,
  revealBondLamports,
  bidCommitmentHash,
  deriveAuctionPda,
  sealBid,
  verifyCommitment,
  verifyReveal,
  settleBond,
  parseRevealBatch,
  rankReveals,
  buildAuctionSettlementProof,
  verifyAuctionSettlementProof,
} from "./pq-expansion-core";

export {
  MAGIC_MSG_V2,
  MAGIC_DD_V2,
  KEM_PROFILES,
  DEFAULT_SCRYPT_PARAMS,
  PQMessagingError,
  resolveKemProfile,
  resolveMsgSignScheme,
  validateScryptParams,
  encryptSignMessageV2,
  parseMessageWireV2,
  decryptVerifyMessageV2,
  sealDeadDropV2,
  parseDeadDropV2,
  parseDeadDropFileV2,
  openDeadDropV2,
} from "./pq-messaging";
export * from "./tlock-drand";
export * from "./chain-verify";
export * from "./webauthn-prf";
export * from "./mcp-server";
