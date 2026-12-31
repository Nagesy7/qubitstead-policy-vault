import { MAX_TX } from "./consts";
export function send(raw: Uint8Array) { if (raw.length > MAX_TX) throw new Error("too big"); }
