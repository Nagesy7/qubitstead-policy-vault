import { PublicKey } from "@solana/web3.js";
export const ata = PublicKey.findProgramAddressSync([], PublicKey.default);
export function check(k) { assert(PublicKey.isOnCurve(k.toBytes())); }
export function check2(k) { if (PublicKey.isOnCurve(k) === false) throw new Error("bad"); }
