import { decodeBase58 } from "./bytes.mjs";
import { DEFAULT_CLAIM_ENDPOINT, WOTS_SIG_LEN } from "./constants.mjs";

export class CashNoteClaimError extends Error {
  constructor(message, code, status) {
    super(message);
    this.name = "CashNoteClaimError";
    this.code = code;
    this.status = status;
  }
}

function sigToHex(sig) {
  let bytes;
  if (sig instanceof Uint8Array) bytes = sig;
  else if (Array.isArray(sig)) bytes = Uint8Array.from(sig);
  else if (typeof sig === "string") return sig;
  else throw new CashNoteClaimError("wotsSig is required", "BAD_WOTS_SIG", 400);
  if (bytes.length !== WOTS_SIG_LEN) throw new CashNoteClaimError("wotsSig must be 688 bytes", "BAD_WOTS_SIG", 400);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
  return hex;
}

/**
 * Ask the public devnet gasless relayer to redeem a cash note.
 * The recipient does not pay SOL. Defaults to https://qubitstead.com/api/claim-cash-note.
 */
export async function claimCashNoteGasless({ notePda, recipient, wotsSig, endpoint, fetchImpl, submit } = {}) {
  if (typeof notePda !== "string") throw new CashNoteClaimError("notePda must be a base58 string", "BAD_REQUEST", 400);
  if (typeof recipient !== "string") throw new CashNoteClaimError("recipient must be a base58 string", "BAD_REQUEST", 400);
  decodeBase58(notePda, 32);
  decodeBase58(recipient, 32);
  const url = endpoint || DEFAULT_CLAIM_ENDPOINT;
  const body = { notePda, recipient, wotsSig: sigToHex(wotsSig) };
  if (submit === false) body.submit = false;
  const doFetch = fetchImpl || globalThis.fetch;
  if (typeof doFetch !== "function") throw new CashNoteClaimError("fetch is not available", "NO_FETCH", 500);
  const res = await doFetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  let json;
  const text = await res.text();
  try { json = JSON.parse(text); } catch { json = { ok: false, code: "BAD_RESPONSE", error: text.slice(0, 200) }; }
  if (!res.ok || json.ok === false) {
    throw new CashNoteClaimError(json.error || ("claim failed with HTTP " + res.status), json.code || "CLAIM_FAILED", res.status);
  }
  return json;
}

