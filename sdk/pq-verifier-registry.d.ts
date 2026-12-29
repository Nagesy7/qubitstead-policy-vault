// Type declarations for pq-verifier-registry.mjs (r3). Metadata only; logic unchanged.
export interface PqSchemeInfo {
  readonly algId: string;
  readonly verifierId: number;
  readonly family: string;
  readonly nistStatus: string;
  readonly pkBytes: number;
  readonly skBytes: number;
  readonly sigBytesMin: number;
  readonly sigBytesMax: number;
  readonly sigBytes: number;
  readonly securityLevelBits: number;
  readonly pqSafe: boolean;
  readonly deprecated: boolean;
}
export declare const PQ_SCHEMES: Readonly<Record<string, PqSchemeInfo>>;
export declare function getScheme(algIdOrVid: string | number): PqSchemeInfo | null;
export declare function buildAgilePreimage(domainTag: string, scheme: { algId: string; verifierId: number }, payloadBytes: Uint8Array): Uint8Array;
export interface PqBackend {
  verify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array): boolean | Promise<boolean>;
  sign?(preimage: Uint8Array, sk: Uint8Array): Uint8Array | Promise<Uint8Array>;
}
export declare function createVerifierRegistry(initialBackends?: Record<string, PqBackend>): {
  register(algId: string, backend: PqBackend): void;
  signEnvelope(args: { algId: string; domainTag: string; payloadBytes: Uint8Array; secretKey: Uint8Array; publicKey: Uint8Array }): Promise<Record<string, unknown>>;
  verifyEnvelope(envelope: Record<string, unknown>, payloadBytes: Uint8Array, opts?: { minSecurityBits?: number; allowedAlgs?: string[]; expectedDomainTag?: string; expectedPinHex?: string }): Promise<{ ok: boolean; error?: string; algId?: string; verifierId?: number; signerPinHex?: string }>;
  listRegistered(): string[];
};
