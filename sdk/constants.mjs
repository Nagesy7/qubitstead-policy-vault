// QubitStead Policy-Vault v1.2 public constants.
// Layouts match program/src/lib.rs in the public Policy-Vault repository.

export const POLICY_VAULT_PROGRAM_ID = "kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub";
// Cluster-specific deployments of the same v1.2 bytecode (SHA-256 c9b56290...9e20, 54,136 bytes).
// Mainnet is permanently immutable: its upgrade authority has been revoked (Authority: none).
export const DEVNET_PROGRAM_ID = POLICY_VAULT_PROGRAM_ID;
export const MAINNET_PROGRAM_ID = "4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR";
export const MAINNET_PROGRAM_DATA = "6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne";
export const MAINNET_UPGRADE_AUTHORITY = "none";
export const POLICY_VAULT_PROGRAM_SHA256 = "c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20";
export const POLICY_VAULT_PROGRAM_BYTES = 54136;
export const POLICY_VAULT_VERSION = "1.2.0";
// Policy-Vault v2.0 Devnet deployment (SPL/Token-2022 Cash Notes 0x0b-0x0d + 24-72h Root Timelock 0x0e-0x0f).
export const DEVNET_V2_PROGRAM_ID = "46pfUf6EufZ9tJSbV4eWiaLqWdpaUB8zozvrYNeFE7Vt";
export const DEVNET_V2_PROGRAM_DATA = "DkmSx8r762zcpane5mBZ1NF2CR1CPfEFcRAHsJYi4K6W";
export const DEVNET_V2_PROGRAM_SHA256 = "f80c9f7fe123525bd3f18256b9f5b9399a89485e9b73970f30eb63fa8ffda10d";
export const DEVNET_V2_PROGRAM_BYTES = 73952;
export const IX_INIT_TOKEN_CASH_NOTE = 0x0b;
export const IX_REDEEM_TOKEN_CASH_NOTE = 0x0c;
export const IX_RECLAIM_TOKEN_CASH_NOTE = 0x0d;
export const IX_QUEUE_POLICY_INCREASE = 0x0e;
export const IX_EXECUTE_POLICY_INCREASE = 0x0f;

export const DOMAIN_TAG = "QS-PV-v1";
export const CASH_NOTE_MAGIC = "QS-CN-v1";
export const CASH_NOTE_SIGN_DOMAIN = "QS-NOTE-v1";
export const VAULT_SEED_PREFIX = "qs-pv-v1";
export const NOTE_SEED_PREFIX = "qs-note-v1";

export const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";
export const SPL_TOKEN_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const BPF_LOADER_UPGRADEABLE_ID = "BPFLoaderUpgradeab1e11111111111111111111111";

export const DEVNET_RPC_URL = "https://api.devnet.solana.com";
export const MAINNET_RPC_URL = "https://api.mainnet-beta.solana.com";
export const DEFAULT_CLAIM_ENDPOINT = "https://qubitstead.com/api/claim-cash-note";

export const STATUS_ACTIVE = 0;
export const STATUS_FROZEN = 1;

export const WOTS_ELEM_LEN = 16;
export const WOTS_DATA_CHAINS = 40;
export const WOTS_CSUM_CHAINS = 3;
export const WOTS_CHAINS = 43;
export const WOTS_SIG_LEN = 688;
export const MAX_MERKLE_DEPTH = 16;

export const IX_INITIALIZE_VAULT = 0x00;
export const IX_DELEGATE_EXECUTE_CPI = 0x01;
export const IX_ROOT_ACTION = 0x02;
export const IX_WATCHTOWER_FREEZE = 0x03;
export const IX_HEARTBEAT_CHECKIN = 0x04;
export const IX_DURESS_TRIGGER = 0x05;
export const IX_HEIR_RECOVER = 0x06;
export const IX_INIT_CASH_NOTE = 0x07;
export const IX_REDEEM_CASH_NOTE = 0x08;
export const IX_DELEGATE_TRANSFER_SOL = 0x09;
export const IX_RECLAIM_CASH_NOTE = 0x0a;

export const INSTRUCTION_OPCODES = Object.freeze({
  InitializeVault: 0x00,
  DelegateExecuteCpi: 0x01,
  RootAction: 0x02,
  WatchtowerFreeze: 0x03,
  HeartbeatCheckIn: 0x04,
  DuressTrigger: 0x05,
  HeirRecover: 0x06,
  InitCashNote: 0x07,
  RedeemCashNote: 0x08,
  DelegateTransferSol: 0x09,
  ReclaimCashNote: 0x0a,
});

export const ACTION_FREEZE = 1;
export const ACTION_UNFREEZE = 2;
export const ACTION_ROTATE_WATCHTOWER = 3;
export const ACTION_SET_POLICY_DIFF = 4;
export const ACTION_ROTATE_ROOT = 5;
export const ACTION_HEARTBEAT = 6;

export const VAULT_STATE_LEN = 1328;
export const MINT_POLICY_LEN = 88;
export const CASH_NOTE_LEN = 89;
export const CASH_NOTE_LEN_V11 = 49;
export const INIT_CASH_NOTE_V11_LEN = 41;
export const INIT_CASH_NOTE_V12_LEN = 49;
export const INITIALIZE_VAULT_DATA_LEN = 266;

export const CASH_NOTE_OFFSETS = Object.freeze({
  magic: 0,
  commitment: 8,
  amount: 40,
  burned: 48,
  creator: 49,
  expiresAt: 81,
});

export const VAULT_OFFSETS = Object.freeze({
  magic: 0,
  version: 8,
  bump: 9,
  status: 10,
  busy: 11,
  chainId: 12,
  mintCount: 13,
  progCount: 14,
  freezeMask: 15,
  rootNonce: 16,
  vaultSeed: 24,
  rootCommit: 56,
  delegate: 88,
  watchtower: 120,
  heartbeatKey: 152,
  heir: 184,
  duressKey: 216,
  duressCap: 248,
  duressUsed: 256,
  minLeafIndex: 260,
  heartbeatInterval: 264,
  lastHeartbeat: 272,
  solPolicy: 280,
  mintPolicies: 368,
  allowProgs: 1072,
});

export const VAULT_ERRORS = Object.freeze({
  0: "Success",
  1: "InvalidInstruction",
  2: "InvalidVaultAccount",
  3: "Unauthorized",
  4: "VaultFrozen",
  5: "ReentrancyDetected",
  6: "ProgramNotAllowlisted",
  7: "DuplicateAccount",
  8: "ExceedsMaxPerTx",
  9: "ExceedsEpochCap",
  10: "DelegateApprovalForbidden",
  11: "AuthorityMutated",
  12: "RentBleedOrClose",
  13: "UnsafeToken2022Extension",
  14: "MintNotAllowlisted",
  15: "BadRootSignature",
  16: "BadRootNonce",
  17: "HeartbeatUnauthorized",
  18: "WatchtowerFreezeOnly",
  19: "HeirNotReady",
  20: "DuressAlreadyUsed",
  21: "DuressExceedsCap",
  22: "InvalidCashNote",
  23: "CashNoteAlreadyBurned",
  24: "MathOverflow",
  25: "LeafIndexReused",
  26: "CashNoteExpired",
  27: "CashNoteNotExpired",
  28: "CashNoteNoExpiry",
});

export function vaultErrorName(code) {
  return VAULT_ERRORS[code] ?? null;
}

// ---------------------------------------------------------------------------
// Policy-Vault v3 — immutable Solana Mainnet (program/src/lib.rs in the public repo).
// Upgrade authority revoked (Authority: none). Developer-reviewed, not independently audited.
// Existing v1.2 / v2.0 exports above are unchanged.
// ---------------------------------------------------------------------------
export const MAINNET_V3_PROGRAM_ID = "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa";
export const MAINNET_V3_PROGRAM_BYTES = 93016;
export const MAINNET_V3_PROGRAM_SHA256 = "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf";
export const MAINNET_V3_UPGRADE_AUTHORITY = "none";
export const MAINNET_V231_PROGRAM_ID = "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH";
export const QUBIT_LOOP_FEE_PDA = "74AFGNxvfyuquCYXnN1dqBJeVfjZKfKpFyGZaJyUtbGJ";
export const QBTSTD_MINT = "2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk";

// v3 opcodes 0x0f..0x21 (exact names from program/src/lib.rs).
export const IX_V3_INIT = 0x0f; // lib.rs: IX_INIT_V22
export const IX_PROPOSE_ROTATION = 0x10;
export const IX_WOTS_KILL_SWITCH = 0x11;
export const IX_BATCH_SEAL = 0x12;
export const IX_EXEC_BATCH_LEAF = 0x13;
export const IX_EXECUTE_ROTATION = 0x14;
export const IX_INIT_TOMBSTONE = 0x15;
export const IX_REDEEM_HEIST_VOUCHER = 0x16;
export const IX_WOTS_UNFREEZE_RECOVER = 0x17;
export const IX_STAKE_ACTION = 0x18;
// IX_CONFIG_HEIR_OR_HEARTBEAT = 0x19 and IX_PQ_JUPITER_SWAP = 0x1d are already exported by
// heir-key-policy.mjs / jupiter-swap-guard.mjs through index.mjs (same values).
export const IX_INITIATE_HEIR_CLAIM = 0x1a;
export const IX_VETO_HEIR_CLAIM = 0x1b;
export const IX_FINALIZE_HEIR_CLAIM = 0x1c;
export const IX_TOKEN_VOUCHER_CLAIM = 0x1e;
export const IX_CONFIG_GUARDIAN = 0x1f;
export const IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL = 0x20;
export const IX_GUARDIAN_CANCEL = 0x21;

export const V3_INSTRUCTION_OPCODES = Object.freeze({
  InitV22: 0x0f,
  ProposeRotation: 0x10,
  WotsKillSwitch: 0x11,
  BatchSeal: 0x12,
  ExecBatchLeaf: 0x13,
  ExecuteRotation: 0x14,
  InitTombstone: 0x15,
  RedeemHeistVoucher: 0x16,
  WotsUnfreezeRecover: 0x17,
  StakeAction: 0x18,
  ConfigHeirOrHeartbeat: 0x19,
  InitiateHeirClaim: 0x1a,
  VetoHeirClaim: 0x1b,
  FinalizeHeirClaim: 0x1c,
  PqJupiterSwap: 0x1d,
  TokenVoucherClaim: 0x1e,
  ConfigGuardian: 0x1f,
  QueueOrExecLargeWithdrawal: 0x20,
  GuardianCancel: 0x21,
});
