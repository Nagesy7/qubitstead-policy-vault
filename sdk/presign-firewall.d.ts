export declare const SYSTEM_PROGRAM_ID: string;
export declare const TOKEN_PROGRAM_ID: string;
export declare const TOKEN_2022_PROGRAM_ID: string;
export declare const COMPUTE_BUDGET_PROGRAM_ID: string;
export declare const MEMO_PROGRAM_ID: string;
export declare const MEMO_PROGRAM_V1_ID: string;
export declare const TX_SIGIL_DOMAIN: string;
export declare const RECEIPT_DOMAIN: string;
export declare const POLICY_DOMAIN: string;
export declare const MLDSA65_RECEIPT_DOMAIN: string;
export declare const CHAIN_ID_MAINNET: 1;
export declare const CHAIN_ID_DEVNET: 2;
export declare const SIGIL_WORDS: readonly string[];
export declare const ML_DSA_65_SIGNATURE_LENGTH: 3309;
export declare const ML_DSA_65_PUBLIC_KEY_LENGTH: 1952;

export declare class PreSignFirewallError extends Error {
  code: string;
  details: Record<string, unknown>;
}
export declare class TransactionParseError extends Error {
  code: string;
}

export declare function bytesToHex(bytes: Uint8Array): string;
export declare function hexToBytes(hex: string): Uint8Array;
export declare function base58Encode(bytes: Uint8Array): string;
export declare function base58Decode(str: string): Uint8Array;
export declare function toMessageBytes(tx: unknown): Uint8Array;
export declare function parseTransaction(tx: unknown, opts?: Record<string, unknown>): Record<string, unknown>;
export declare function computeTxSigil(parsed: Record<string, unknown>): Promise<Record<string, unknown>>;
export declare function evaluateTransactionPolicy(tx: unknown, policy?: Record<string, unknown>, opts?: Record<string, unknown>): Promise<Record<string, unknown>>;
export declare function wrapWalletProvider<T extends Record<string, unknown>>(provider: T, policy?: Record<string, unknown>, opts?: Record<string, unknown>): T;
export declare function computePolicyHash(policy?: Record<string, unknown>): Promise<string>;
export declare function signPolicyReceipt(input: Record<string, unknown>, secretKey: Uint8Array, opts?: Record<string, unknown>): Promise<Record<string, unknown>>;
export declare function verifyPolicyReceipt(receipt: Record<string, unknown>, publicKey: Uint8Array, opts?: Record<string, unknown>): Promise<boolean>;
