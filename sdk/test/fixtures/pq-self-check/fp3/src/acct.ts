import { PublicKey, getAssociatedTokenAddressSync } from "@solana/web3.js";
export function assertSigner(a: PublicKey) { if (PublicKey.isOnCurve(a.toBytes()) === false) throw new Error("bad signer"); }
export const ata = (m: PublicKey, o: PublicKey) => getAssociatedTokenAddressSync(m, o);
