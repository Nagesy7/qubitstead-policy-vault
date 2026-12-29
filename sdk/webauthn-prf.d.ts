export declare const WEBAUTHN_PRF_SCHEMA: "QBTSTD:WEBAUTHN-PRF-WRAP:v1";
export interface WebAuthnPrfWrappedKey {
  schema: "QBTSTD:WEBAUTHN-PRF-WRAP:v1";
  algId: string;
  credentialIdB64u: string;
  label: string;
  saltB64u: string;
  ivB64u: string;
  ctB64u: string;
}
export declare function isWebAuthnPrfSupported(env?: any): boolean;
export declare function derivePrfWrappingKey(prfOutputBytes: Uint8Array, saltBytes: Uint8Array): Promise<CryptoKey>;
export declare function wrapPqSecretWithPrf(params: {
  secretBytes: Uint8Array;
  prfOutputBytes: Uint8Array;
  algId?: string;
  credentialIdB64u?: string;
  label?: string;
}): Promise<WebAuthnPrfWrappedKey>;
export declare function unwrapPqSecretWithPrf(params: {
  wrapped: WebAuthnPrfWrappedKey;
  prfOutputBytes: Uint8Array;
}): Promise<{ algId: string; label: string; secretBytes: Uint8Array }>;
