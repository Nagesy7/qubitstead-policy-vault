// QubitStead Collapse Cash Notes — optional passcode / PIN lock for #note= links (Wave 2, #2).
// Zero runtime dependencies: standard WebCrypto only (globalThis.crypto.subtle + getRandomValues),
// so the same ESM module runs identically in browsers and Node 18+.
//
// Envelope (binary): [version=1 (1B), iter_k (2B BE, iterations/1000), salt (16B), iv (12B), ciphertext+tag (16B tag)]
// Fragment form:     "locked." + base64url(envelope)
// Key:               PBKDF2-SHA256(passcode, salt, iterations) -> AES-256-GCM
// AAD:               UTF8("QS-CASH-NOTE-LOCK-V1|" + (notePda ?? ""))

export const LOCK_VERSION = 1;
export const LOCK_PREFIX = "locked.";
export const LOCK_AAD_DOMAIN = "QS-CASH-NOTE-LOCK-V1|";
export const DEFAULT_ITERATIONS = 210_000;
export const MIN_ITERATIONS = 100_000;
export const MAX_ITERATIONS = 10_000_000;
export const MIN_PASSCODE_LENGTH = 4;
export const MAX_PASSCODE_LENGTH = 1024;
export const MAX_FRAGMENT_LENGTH = 4096;

const SALT_LEN = 16;
const IV_LEN = 12;
const TAG_LEN = 16;
const HEADER_LEN = 1 + 2 + SALT_LEN + IV_LEN; // 31
const MIN_ENVELOPE_LEN = HEADER_LEN + TAG_LEN + 1; // at least 1 plaintext byte
const MAX_ENVELOPE_LEN = HEADER_LEN + TAG_LEN + MAX_FRAGMENT_LENGTH * 4;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const ENC = new TextEncoder();
const DEC = new TextDecoder("utf-8", { fatal: true });

export class CashNoteLockError extends Error {
  /**
   * @param {string} message
   * @param {"WRONG_PASSCODE"|"MALFORMED"|"INVALID_INPUT"} code
   */
  constructor(message, code) {
    super("cash-note-lock: " + message);
    this.name = "CashNoteLockError";
    this.code = code;
  }
}

function fail(code, msg) { throw new CashNoteLockError(msg, code); }

function subtle() {
  const c = globalThis.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== "function") fail("INVALID_INPUT", "WebCrypto (crypto.subtle) is not available in this environment");
  return c;
}

function toBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x2000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x2000));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(s) {
  if (typeof s !== "string" || !s.length || !B64URL_RE.test(s) || s.length % 4 === 1) return null;
  const t = s.replace(/-/g, "+").replace(/_/g, "/");
  let bin;
  try { bin = atob(t + "=".repeat((4 - (t.length % 4)) % 4)); } catch { return null; }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  // reject non-canonical encodings (non-zero trailing bits)
  if (toBase64Url(out) !== s) return null;
  return out;
}

function checkOpts(opts) {
  if (opts === undefined || opts === null) return {};
  if (typeof opts !== "object" || Array.isArray(opts)) fail("INVALID_INPUT", "opts must be an object");
  if (opts.notePda !== undefined && opts.notePda !== null) {
    if (typeof opts.notePda !== "string") fail("INVALID_INPUT", "opts.notePda must be a string");
    if (opts.notePda.length > 128) fail("INVALID_INPUT", "opts.notePda is too long");
    if (/[|\s\u0000-\u001f\u007f]/.test(opts.notePda)) fail("INVALID_INPUT", "opts.notePda contains whitespace, control characters or '|'");
  }
  return opts;
}

function aadFor(opts) {
  return ENC.encode(LOCK_AAD_DOMAIN + ((opts && opts.notePda) || ""));
}

function checkPasscode(passcode) {
  if (typeof passcode !== "string") fail("INVALID_INPUT", "passcode must be a string");
  const n = [...passcode].length;
  if (n < MIN_PASSCODE_LENGTH) fail("INVALID_INPUT", "passcode must be at least " + MIN_PASSCODE_LENGTH + " characters");
  if (n > MAX_PASSCODE_LENGTH) fail("INVALID_INPUT", "passcode is too long");
  return passcode.normalize("NFKC");
}

function checkIterations(v) {
  const it = v === undefined || v === null ? DEFAULT_ITERATIONS : v;
  if (typeof it !== "number" || !Number.isInteger(it)) fail("INVALID_INPUT", "opts.iterations must be an integer");
  if (it < MIN_ITERATIONS) fail("INVALID_INPUT", "opts.iterations must be at least " + MIN_ITERATIONS);
  if (it > MAX_ITERATIONS) fail("INVALID_INPUT", "opts.iterations must be at most " + MAX_ITERATIONS);
  if (it % 1000 !== 0) fail("INVALID_INPUT", "opts.iterations must be a multiple of 1000");
  return it;
}

async function deriveKey(passcode, salt, iterations, usage) {
  const s = subtle().subtle;
  const base = await s.importKey("raw", ENC.encode(passcode), "PBKDF2", false, ["deriveKey"]);
  return s.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    [usage],
  );
}

/** True when the fragment (or the #note= value inside a URL/hash) is a passcode-locked payload. */
export function isLockedCashNoteFragment(fragment) {
  if (typeof fragment !== "string") return false;
  let s = fragment.trim();
  const i = s.indexOf("#note=");
  if (i >= 0) s = s.slice(i + 6);
  else if (s.startsWith("note=")) s = s.slice(5);
  return s.startsWith(LOCK_PREFIX);
}

/**
 * Extract the raw #note= value from a full claim URL, a "#note=..." hash, "note=...", or a bare fragment.
 * Returns the value exactly as encoded (locked or unlocked). Throws INVALID_INPUT if missing/empty.
 */
export function extractNoteFragment(urlOrHash) {
  if (typeof urlOrHash !== "string") fail("INVALID_INPUT", "urlOrHash must be a string");
  let s = urlOrHash.trim();
  if (!s) fail("INVALID_INPUT", "urlOrHash is empty");
  const i = s.indexOf("#note=");
  if (i >= 0) s = s.slice(i + 6);
  else if (s.startsWith("#")) s = s.slice(1);
  if (s.startsWith("note=")) s = s.slice(5);
  const amp = s.indexOf("&");
  if (amp >= 0) s = s.slice(0, amp);
  if (!s) fail("INVALID_INPUT", "no #note= fragment found");
  if (s.length > MAX_FRAGMENT_LENGTH * 2 + 16) fail("INVALID_INPUT", "fragment is too long");
  if (!/^[A-Za-z0-9_.=-]+$/.test(s)) fail("INVALID_INPUT", "fragment contains invalid characters");
  return s;
}

/**
 * Build an https claim URL carrying the (locked or unlocked) fragment: "<base>#note=<fragment>".
 * Any existing hash on baseUrl is replaced.
 */
export function buildLockedClaimUrl(baseUrl, lockedFragment) {
  if (typeof baseUrl !== "string" || !baseUrl.trim()) fail("INVALID_INPUT", "baseUrl must be a non-empty string");
  if (typeof lockedFragment !== "string" || !lockedFragment) fail("INVALID_INPUT", "lockedFragment must be a non-empty string");
  const base = baseUrl.trim();
  if (!/^https:\/\/[^\s#]+$/i.test(base.split("#")[0]) ) fail("INVALID_INPUT", "baseUrl must be an https:// URL");
  const frag = extractNoteFragment(lockedFragment);
  return base.split("#")[0] + "#note=" + frag;
}

/**
 * Encrypt a raw #note= fragment under a passcode.
 * @returns {Promise<{ lockedFragment: string, version: 1, iterations: number, isLocked: true }>}
 */
export async function lockCashNotePayload(rawFragment, passcode, opts) {
  const o = checkOpts(opts);
  if (typeof rawFragment !== "string") fail("INVALID_INPUT", "rawFragment must be a string");
  if (!rawFragment.length) fail("INVALID_INPUT", "rawFragment is empty");
  if (rawFragment.length > MAX_FRAGMENT_LENGTH) fail("INVALID_INPUT", "rawFragment is too long");
  if (rawFragment.startsWith(LOCK_PREFIX)) fail("INVALID_INPUT", "rawFragment is already locked");
  const pc = checkPasscode(passcode);
  const iterations = checkIterations(o.iterations);

  const c = subtle();
  const salt = c.getRandomValues(new Uint8Array(SALT_LEN));
  const iv = c.getRandomValues(new Uint8Array(IV_LEN));
  const key = await deriveKey(pc, salt, iterations, "encrypt");
  const ct = new Uint8Array(await c.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aadFor(o), tagLength: TAG_LEN * 8 },
    key,
    ENC.encode(rawFragment),
  ));

  const env = new Uint8Array(HEADER_LEN + ct.length);
  env[0] = LOCK_VERSION;
  const k = iterations / 1000;
  env[1] = (k >> 8) & 0xff;
  env[2] = k & 0xff;
  env.set(salt, 3);
  env.set(iv, 3 + SALT_LEN);
  env.set(ct, HEADER_LEN);
  return { lockedFragment: LOCK_PREFIX + toBase64Url(env), version: LOCK_VERSION, iterations, isLocked: true };
}

function parseEnvelope(frag) {
  const body = frag.slice(LOCK_PREFIX.length);
  const env = fromBase64Url(body);
  if (!env) fail("MALFORMED", "locked fragment is not valid base64url");
  if (env.length < MIN_ENVELOPE_LEN || env.length > MAX_ENVELOPE_LEN) fail("MALFORMED", "locked fragment has an invalid length");
  if (env[0] !== LOCK_VERSION) fail("MALFORMED", "unsupported locked fragment version");
  const iterations = ((env[1] << 8) | env[2]) * 1000;
  if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) fail("MALFORMED", "locked fragment declares out-of-range PBKDF2 iterations");
  return {
    iterations,
    salt: env.subarray(3, 3 + SALT_LEN),
    iv: env.subarray(3 + SALT_LEN, HEADER_LEN),
    ct: env.subarray(HEADER_LEN),
  };
}

/**
 * Decrypt a locked fragment. Unlocked fragments pass straight through (backward compatible).
 * Accepts a bare fragment, "#note=...", or a full claim URL.
 * @returns {Promise<{ rawFragment: string, wasLocked: boolean }>}
 */
export async function unlockCashNotePayload(fragment, passcode, opts) {
  if (typeof fragment !== "string") fail("INVALID_INPUT", "fragment must be a string");
  if (!fragment.length) fail("INVALID_INPUT", "fragment is empty");
  if (!isLockedCashNoteFragment(fragment)) return { rawFragment: fragment, wasLocked: false };

  const o = checkOpts(opts);
  let frag;
  try { frag = extractNoteFragment(fragment); }
  catch (e) { if (e instanceof CashNoteLockError) fail("MALFORMED", "locked fragment is malformed"); throw e; }
  if (!frag.startsWith(LOCK_PREFIX)) fail("MALFORMED", "locked fragment is malformed");
  const env = parseEnvelope(frag);

  // Only demand a passcode once we know the fragment is locked; validate its shape as input.
  const pc = checkPasscode(passcode);
  const c = subtle();
  const key = await deriveKey(pc, env.salt, env.iterations, "decrypt");
  let pt;
  try {
    pt = await c.subtle.decrypt(
      { name: "AES-GCM", iv: env.iv, additionalData: aadFor(o), tagLength: TAG_LEN * 8 },
      key,
      env.ct,
    );
  } catch {
    fail("WRONG_PASSCODE", "could not unlock: wrong passcode, tampered link, or different note");
  }
  let raw;
  try { raw = DEC.decode(pt); } catch { fail("MALFORMED", "unlocked payload is not valid UTF-8"); }
  return { rawFragment: raw, wasLocked: true };
}
