export declare const IX_CONFIG_HEIR_OR_HEARTBEAT: 0x19;
export declare const HEARTBEAT_DOMAIN: "QBTSTD:HEARTBEAT:v23";
export declare const DEFAULT_HEIR_SCHEME: "xmss-wots-sha256";
export declare const STATELESS_HEIR_SCHEMES: readonly string[];
export declare const V3_ACTIVE_HEIR_VERIFIER_IDS: readonly number[];
export declare const STATEFUL_HEIR_WARNING: string;
export declare const POLICY_VAULT_V3_MAINNET_PROGRAM_ID: string;

export declare class HeirKeyPolicyError extends Error {
  code: string;
  constructor(message: string, code: string);
}

export interface HeirSchemeResolution {
  algId: string;
  verifierId: number;
  stateful: boolean;
  isDefault: boolean;
  warnings: string[];
}

export interface HeirConfigArgs {
  programId?: string | Uint8Array;
  vault: string | Uint8Array;
  heirPqRoot: string | Uint8Array;
  heirKillRoot?: string | Uint8Array | null;
  /** Defaults to "xmss-wots-sha256", the only usable scheme. Requires allowStatefulHeir: true. Falcon-512 and ML-DSA-44 are rejected. */
  heirScheme?: string;
  heirVerifierId?: number;
  allowStatefulHeir?: boolean;
  inactivitySecs: bigint | number | string;
  timelockSecs: bigint | number | string;
  nonce?: bigint | number | string;
  expectedNonce?: bigint | number | string;
  signature?: Uint8Array;
}

export interface HeirConfigResult {
  data: Uint8Array;
  digest: Uint8Array;
  digestHex: string;
  heirScheme: string;
  heirVerifierId: number;
  stateful: boolean;
  warnings: string[];
}

export declare function resolveHeirScheme(scheme?: string | number | null, opts?: { allowStatefulHeir?: boolean }): HeirSchemeResolution;
export declare function inspectHeirVerifierId(verifierId: number): { ok: boolean; code?: string; algId?: string; verifierId?: number; stateful?: boolean; recommended?: boolean; warnings: string[] };
export declare function buildHeirConfig(args: HeirConfigArgs): HeirConfigResult;
