export declare const V12_SCOPE_DISCLOSURE: string;
export declare class LaunchpadGuardError extends Error { code: string; }
export declare function buildLaunchpadTreasuryVaultIx(opts: Record<string, unknown>): Record<string, unknown>;
export declare function verifyAntiRugBadge(opts: {
  vaultPda: string;
  treasuryRecipientPubkey: string;
  rpcUrl?: string;
  programId?: string;
  knownCommunityWatchtowers?: string[];
}): Promise<Record<string, unknown>>;
