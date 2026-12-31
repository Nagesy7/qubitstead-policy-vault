const SIGNATURE_LENGTH = 64;
export const RETRY_MS = 2420;
export function check(sig: Uint8Array) { if (sig.byteLength !== SIGNATURE_LENGTH) throw new Error("bad sig"); }
export function check2(signature: Uint8Array) { if (signature.byteLength !== 64) throw new Error("bad sig"); }
