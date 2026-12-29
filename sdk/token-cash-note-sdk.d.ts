export declare const TOKEN_CASH_NOTE_MAGIC: Buffer;
export declare const TOKEN_CASH_NOTE_SIGN_DOMAIN: Buffer;
export declare const TOKEN_CASH_NOTE_LEN: 154;
export declare const DEVNET_V2_PROGRAM_ID: string;
export declare const DEVNET_V2_PROGRAM_SHA256: string;
export declare const SPL_TOKEN_PROGRAM_ID: string;
export declare const TOKEN_2022_PROGRAM_ID: string;
export declare const ALLOWED_TOKEN_2022_EXTENSIONS: readonly number[];
export declare const IX_INIT_TOKEN_CASH_NOTE: 0x0b;
export declare const IX_REDEEM_TOKEN_CASH_NOTE: 0x0c;
export declare const IX_RECLAIM_TOKEN_CASH_NOTE: 0x0d;

export interface TokenCashNoteDigestParams {
  chainId: number;
  programId: string | Uint8Array;
  notePda: string | Uint8Array;
  mint: string | Uint8Array;
  recipientAta: string | Uint8Array;
  rentRecipient: string | Uint8Array;
}

export interface DecodedTokenCashNote {
  commitment: Buffer;
  mint: string;
  tokenProgram: string;
  amount: bigint;
  decimals: number;
  burned: boolean;
  creator: string;
  expiresAt: bigint;
}

export declare function tokenCashNoteDigest(params: TokenCashNoteDigestParams): Buffer;
export declare function generateTokenCashNoteKeys(seed32?: Uint8Array): { sk: Uint8Array; pk: Uint8Array; commitment: Uint8Array };
export declare function signTokenCashNoteRedeem(sk: Uint8Array, params: TokenCashNoteDigestParams): { sig: Buffer; digest: Buffer };
export declare function verifyTokenCashNoteRedeem(commitment32: string | Uint8Array, params: TokenCashNoteDigestParams, sig688: Uint8Array): boolean;
export declare function encodeInitTokenCashNoteData(params: {
  commitment: string | Uint8Array;
  noteBump: number;
  escrowBump: number;
  amount: bigint | number;
  decimals: number;
  expiresAt?: bigint | number;
}): Buffer;
export declare function decodeTokenCashNote(raw: Uint8Array | Buffer): DecodedTokenCashNote;
export declare function encodeRedeemTokenCashNoteData(params: { wotsSig: Uint8Array; chainId?: number }): Buffer;
