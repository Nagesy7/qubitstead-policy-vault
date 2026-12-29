export declare const MLKEM1024_DOMAIN: "QS-MLKEM1024-v1";
export declare const QR_DENSITY_WARNING: string;
export declare class MlKemLockError extends Error { code: string; }
export declare function validateMlKem1024PublicKey(ek: Uint8Array): void;
export declare function generateRecipientKeypair(seed64?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
export declare function lockPayloadForRecipient(opts: {
  plaintext: Uint8Array | string;
  recipientPublicKey: Uint8Array;
  notePda: string;
}): Promise<{ encoded: string; isQrPrintable: false; warning: string }>;
export declare function unlockPayloadForRecipient(opts: {
  fragmentOrEncoded: string;
  recipientSecretKey: Uint8Array;
  notePda: string;
}): Promise<Uint8Array>;
