export declare const DRAND_QUICKNET: Readonly<{
  chainHash: string;
  publicKeyHex: string;
  schemeId: string;
  dst: string;
  genesisTime: number;
  periodSec: number;
  endpoints: readonly string[];
}>;
export declare const TLOCK_SCHEMA: "QBTSTD:TLOCK-DRAND:v1";
export interface TlockEnvelope {
  schema: "QBTSTD:TLOCK-DRAND:v1";
  chainHash: string;
  schemeId: string;
  round: number;
  unlockUnixSec: number;
  uHex: string;
  vHex: string;
  wHex: string;
}
export declare function roundAtTime(unixSec: number, chain?: typeof DRAND_QUICKNET): number;
export declare function timeOfRound(round: number, chain?: typeof DRAND_QUICKNET): number;
export declare function drandRoundDigest(round: number): Promise<Uint8Array>;
export declare function createNobleBls12381Adapter(bls12_381: any): any;
export declare function tlockEncrypt(params: {
  secretBytes: Uint8Array;
  round: number;
  chain?: typeof DRAND_QUICKNET;
  blsAdapter: any;
  sigmaBytes?: Uint8Array | null;
}): Promise<TlockEnvelope>;
export declare function verifyDrandBeacon(params: {
  round: number;
  signatureHex: string;
  chain?: typeof DRAND_QUICKNET;
  blsAdapter: any;
}): Promise<boolean>;
export declare function tlockDecrypt(params: {
  tlock: TlockEnvelope;
  beaconSignatureHex: string;
  chain?: typeof DRAND_QUICKNET;
  blsAdapter: any;
}): Promise<Uint8Array>;
export declare function fetchDrandBeacon(round?: number | "latest", opts?: { chain?: typeof DRAND_QUICKNET; fetch?: typeof fetch }): Promise<{
  round: number;
  signatureHex: string;
  randomnessHex: string | null;
  unlockUnixSec: number;
}>;
