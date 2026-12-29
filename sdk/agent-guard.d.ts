export declare class AgentGuardError extends Error {
  readonly code: string;
  readonly details?: Record<string, unknown>;
  constructor(code: string, message: string, details?: Record<string, unknown>);
}
export declare function evaluateRollingSpend(
  solPolicy: { maxPerTx: bigint; epochCap: bigint; epochLenSecs: bigint; curEpochStart: bigint; curSpent: bigint; prevSpent: bigint },
  deltaLamports: bigint,
  nowUnixSecs?: number | bigint
): { allowed: boolean; reason?: string; effectiveSpent: bigint; remaining: bigint };
export declare function simulateSolSpend(
  vaultState: Record<string, unknown>,
  vaultLamports: bigint | number,
  deltaLamports: bigint | number,
  nowUnixSecs?: number | bigint
): { allowed: boolean; code?: string; reason?: string; remaining?: bigint };
export declare function buildGuardedSolTransfer(opts: {
  vaultPda: string;
  delegate: string;
  destination: string;
  lamports: bigint | number;
  programId?: string;
}): { programId: string; keys: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>; data: Uint8Array };
export declare function buildWatchtowerFreeze(opts: {
  vaultPda: string;
  watchtower: string;
  programId?: string;
}): { programId: string; keys: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>; data: Uint8Array };
export declare function buildHeartbeatCheckIn(opts: {
  vaultPda: string;
  heartbeat: string;
  programId?: string;
}): { programId: string; keys: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>; data: Uint8Array };
export declare function createAgentGuard(opts: {
  vaultPda: string;
  cluster?: "mainnet" | "devnet";
  rpcUrl?: string;
  programId?: string;
  fetch?: typeof globalThis.fetch;
}): {
  cluster: string;
  programId: string;
  vaultPda: string;
  verifyProgramImmutable(): Promise<{ immutable: boolean; authority: string | null; deploySlot: number | null; programId: string; programData: string }>;
  getVaultTelemetry(nowUnixSecs?: number | bigint): Promise<Record<string, unknown>>;
  checkSolSpend(lamports: bigint | number, nowUnixSecs?: number | bigint): Promise<Record<string, unknown>>;
  guardTool<T extends (...args: unknown[]) => unknown>(
    toolFn: T,
    opts: { estimateLamports: (...args: Parameters<T>) => bigint | number | Promise<bigint | number> }
  ): (...args: Parameters<T>) => Promise<Awaited<ReturnType<T>>>;
};
