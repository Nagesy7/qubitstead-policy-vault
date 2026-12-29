export declare const DEFAULT_AUTOFREEZE_POLICY: Readonly<{
  epochUtilizationThreshold: number;
  blockedAttemptThreshold: number;
  blockedWindowMs: number;
  freezeOnUnexpectedRootNonce: boolean;
  cooldownMs: number;
}>;

export declare function evaluateFreezeTrigger(args: {
  telemetry: Record<string, unknown>;
  blockedAttempts?: number;
  expectedRootNonce?: bigint | number;
  policy?: Partial<typeof DEFAULT_AUTOFREEZE_POLICY>;
}): { shouldFreeze: boolean; reasons: string[]; utilization: number };

export declare function createAutoFreezeWatchtower(config: {
  vaultPda: string;
  watchtowerPubkey: string;
  rpcUrl?: string;
  programId?: string;
  policy?: Partial<typeof DEFAULT_AUTOFREEZE_POLICY>;
  dryRun?: boolean;
  submitFreezeIx?: (ix: unknown, meta: unknown) => Promise<unknown>;
  onAlert?: (event: unknown) => Promise<void> | void;
}): {
  recordBlockedAttempt(ts?: number): void;
  tick(): Promise<Record<string, unknown>>;
  start(intervalMs?: number): () => void;
};
