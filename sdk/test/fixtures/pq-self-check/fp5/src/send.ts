export const MAX_V1 = 8192;
export function send(raw: Uint8Array) {
  if (raw.length > 1232) throw new Error("too big"); // pq-self-check-ignore
}
