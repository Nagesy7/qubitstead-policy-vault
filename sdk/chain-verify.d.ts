export declare const BPF_LOADER_UPGRADEABLE_ID: string;
export declare const MAINNET_V3_PINNED_ELF_SHA256: string;
export declare const MAINNET_V3_ELF_SIZE: number;
export declare const RPC_ENDPOINTS: Readonly<Record<string, string>>;
export declare function rpcCall(rpcUrl: string, method: string, params?: unknown[], opts?: { fetch?: typeof fetch }): Promise<any>;
export declare function parseUpgradeableProgramAccount(dataBytes: Uint8Array): { tag: number; programDataPubkey: string };
export declare function parseProgramDataAccount(dataBytes: Uint8Array): {
  tag: number;
  lastDeploySlot: number;
  immutable: boolean;
  upgradeAuthority: string | null;
  elfRaw: Uint8Array;
};
export declare function verifyProgramOnChain(opts?: {
  programId?: string;
  cluster?: string;
  rpcUrl?: string | null;
  expectedElfSha256?: string | null;
  expectedElfBytes?: number | null;
  fetch?: typeof fetch | null;
}): Promise<any>;
export declare function verifySlotCondition(opts: { minSlot: number; cluster?: string; rpcUrl?: string | null; fetch?: typeof fetch | null }): Promise<any>;
export declare function verifyBalanceCondition(opts: { pubkey: string; minLamports: number | bigint | string; cluster?: string; rpcUrl?: string | null; fetch?: typeof fetch | null }): Promise<any>;
export declare function verifySplBalanceCondition(opts: { tokenAccount: string; minAmountAtomic: number | bigint | string; cluster?: string; rpcUrl?: string | null; fetch?: typeof fetch | null }): Promise<any>;
export declare function inspectDevnetEscrowPda(opts: { pda: string; programId?: string; rpcUrl?: string | null; fetch?: typeof fetch | null }): Promise<any>;
