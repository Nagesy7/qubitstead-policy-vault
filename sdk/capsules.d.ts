export declare const CAPSULE_SCHEMA: "qubitstead-capsule-v1";
export declare const ALLOWED_NETWORKS: readonly ["mainnet", "devnet"];
export declare const CAPSULE_PRESETS: Record<string, { label: string; ttlSecs: number }>;
export declare class CapsuleError extends Error { code: string; }
export declare function createSolCapsule(opts: {
  amountLamports: bigint | number;
  preset?: string;
  ttlSecs?: number;
  network?: "mainnet" | "devnet";
  programId?: string;
}): Record<string, unknown>;
export declare function buildInitSolCapsuleIx(opts: Record<string, unknown>): Record<string, unknown>;
export declare function buildRedeemSolCapsuleIx(opts: Record<string, unknown>): Record<string, unknown>;
export declare function buildReclaimSolCapsuleIx(opts: Record<string, unknown>): Record<string, unknown>;
export declare function encodeCapsuleFragment(opts: {
  seedHex: string;
  notePda: string;
  network?: "mainnet" | "devnet";
  programId?: string;
}): string;
export declare function decodeCapsuleFragment(hashStr: string): {
  seedHex: string;
  notePda: string;
  network: "mainnet" | "devnet";
  programId: string;
};
