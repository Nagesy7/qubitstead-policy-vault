// QubitStead x402 / PQ-payment pre-sign policy guard (QS-X402 v1)
// Zero-dependency, crypto-agile. Fail-closed by default.
// Scheme metadata comes from pq-verifier-registry.mjs (r3); no single algorithm is hardcoded.
// Status: Developer-reviewed, not independently audited.

import { decodeBase58, base64ToBytes, sha256Bytes, toHex, utf8 } from "./bytes.mjs";
import { PQ_SCHEMES, getScheme } from "./pq-verifier-registry.mjs";

export const X402_DOMAIN = "QS-X402-V1";
export const X402_VERSION = 1;
export const POLICY_VAULT_V3_PROGRAM_ID = "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa";
export const NATIVE_SOL_MINT = "So11111111111111111111111111111111111111112";
export const USDC_MAINNET_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export const USDC_DEVNET_MINT = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
export const U64_MAX = (1n << 64n) - 1n;

const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_DEPTH = 16;
const MAX_TEXT = 65536;

// Display aliases only. Resolution always ends at a canonical registry entry.
const SCHEME_ALIASES = Object.freeze(Object.assign(Object.create(null), {
  "xmss-wots-plus": "xmss-wots-sha256",
  "xmss-wots+": "xmss-wots-sha256",
  "xmss": "xmss-wots-sha256",
  "slh-dsa": "slh-dsa-sha2-128s",
  "falcon512": "falcon-512",
  "mldsa44": "ml-dsa-44",
  "mldsa65": "ml-dsa-65",
}));

const ASSET_ALIASES = Object.freeze(Object.assign(Object.create(null), {
  sol: NATIVE_SOL_MINT,
  "native-sol": NATIVE_SOL_MINT,
  wsol: NATIVE_SOL_MINT,
}));

function aliasOf(table, key) {
  return typeof key === "string" && Object.hasOwn(table, key) ? table[key] : undefined;
}

export class X402GuardError extends Error {
  constructor(code, message, details) {
    super(message);
    this.name = "X402GuardError";
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

function fail(code, message, details) {
  throw new X402GuardError(code, message, details);
}

function isPlainObject(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/** Reject __proto__ / constructor / prototype keys anywhere in a parsed structure. */
export function assertNoPollution(value, path = "$", depth = 0) {
  if (depth > MAX_DEPTH) fail("TOO_DEEP", `Input nested deeper than ${MAX_DEPTH} at ${path}`);
  if (value === null || typeof value !== "object") return;
  if (value instanceof Uint8Array) return;
  if (!Array.isArray(value) && !isPlainObject(value)) {
    // Maps, class instances, etc. are not accepted as policy/challenge input.
    if (!(value instanceof Uint8Array)) fail("NOT_PLAIN", `Non-plain object at ${path}`);
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (DANGEROUS_KEYS.has(key)) fail("PROTOTYPE_POLLUTION", `Forbidden key "${key}" at ${path}`);
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (desc && (desc.get || desc.set)) fail("ACCESSOR", `Accessor property at ${path}.${key}`);
    assertNoPollution(desc ? desc.value : undefined, Array.isArray(value) ? `${path}[${key}]` : `${path}.${key}`, depth + 1);
  }
}

function own(obj, key) {
  return obj && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

function firstDefined(obj, keys) {
  for (const k of keys) {
    const v = own(obj, k);
    if (v !== undefined && v !== null) return { key: k, value: v };
  }
  return undefined;
}

function decodeInput(input) {
  if (typeof input === "string") {
    const s = input.trim();
    if (!s) fail("EMPTY", "Empty x402 payload");
    if (s.length > MAX_TEXT) fail("TOO_LARGE", "x402 payload too large");
    if (s.startsWith("{") || s.startsWith("[")) {
      try { return JSON.parse(s); } catch { fail("BAD_JSON", "x402 payload is not valid JSON"); }
    }
    // Base64 / base64url encoded JSON header (e.g. PAYMENT-REQUIRED)
    let b = s.replace(/-/g, "+").replace(/_/g, "/");
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b)) fail("BAD_ENCODING", "x402 payload is neither JSON nor base64 JSON");
    while (b.length % 4) b += "=";
    let text;
    try { text = new TextDecoder("utf-8", { fatal: true }).decode(base64ToBytes(b)); } catch { fail("BAD_ENCODING", "x402 header is not valid base64 UTF-8"); }
    try { return JSON.parse(text); } catch { fail("BAD_JSON", "Decoded x402 header is not valid JSON"); }
  }
  if (input instanceof Uint8Array) {
    if (input.length > MAX_TEXT) fail("TOO_LARGE", "x402 payload too large");
    let text;
    try { text = new TextDecoder("utf-8", { fatal: true }).decode(input); } catch { fail("BAD_ENCODING", "x402 bytes are not UTF-8"); }
    return decodeInput(text);
  }
  if (isPlainObject(input)) {
    // Fetch-like wrapper: { status, headers, body }
    const headers = own(input, "headers");
    if (headers && !own(input, "accepts") && !own(input, "payTo") && !own(input, "recipient")) {
      let hv;
      if (typeof Headers !== "undefined" && headers instanceof Headers) {
        hv = headers.get("payment-required") || headers.get("x-payment-required");
      } else if (isPlainObject(headers)) {
        for (const k of Object.getOwnPropertyNames(headers)) {
          const lk = k.toLowerCase();
          if (lk === "payment-required" || lk === "x-payment-required") hv = headers[k];
        }
      }
      if (typeof hv === "string") return decodeInput(hv);
      const body = own(input, "body");
      if (body !== undefined) return decodeInput(body);
    }
    return input;
  }
  fail("BAD_INPUT", "x402 input must be an object, JSON string, base64 header, or UTF-8 bytes");
}

export function isSolanaAddress(s) {
  if (typeof s !== "string" || s.length < 32 || s.length > 44) return false;
  try { return decodeBase58(s, 32).length === 32; } catch { return false; }
}

function address(v, field) {
  if (!isSolanaAddress(v)) fail("INVALID_ADDRESS", `${field} is not a valid Solana base58 address`);
  return v;
}

/** Parse a uint64 atomic amount. Accepts bigint, safe-integer number, or decimal digit string. Must be > 0 and <= u64::MAX. */
export function parseAtomicAmount(v, field = "amountAtomic") {
  let n;
  if (typeof v === "bigint") n = v;
  else if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) fail("INVALID_AMOUNT", `${field} number must be a safe integer`);
    n = BigInt(v);
  } else if (typeof v === "string") {
    if (!/^(0|[1-9][0-9]{0,19})$/.test(v)) fail("INVALID_AMOUNT", `${field} must be a decimal uint64 string`);
    n = BigInt(v);
  } else fail("INVALID_AMOUNT", `${field} is missing or has an unsupported type`);
  if (n <= 0n) fail("INVALID_AMOUNT", `${field} must be positive`);
  if (n > U64_MAX) fail("AMOUNT_OVERFLOW", `${field} exceeds u64::MAX`);
  return n;
}

function parseNonNegativeU64(v, field) {
  let n;
  if (typeof v === "bigint") n = v;
  else if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) fail("INVALID_NUMBER", `${field} must be a non-negative safe integer`);
    n = BigInt(v);
  } else if (typeof v === "string" && /^(0|[1-9][0-9]{0,19})$/.test(v)) n = BigInt(v);
  else fail("INVALID_NUMBER", `${field} must be a non-negative uint64`);
  if (n < 0n) fail("INVALID_NUMBER", `${field} must be non-negative`);
  if (n > U64_MAX) fail("INVALID_NUMBER", `${field} exceeds u64::MAX`);
  return n;
}


/** Nonce must be a non-empty, non-whitespace string or a safe integer. Objects are never coerced. */
function normalizeNonce(v, field = "nonce") {
  let s;
  if (typeof v === "string") s = v;
  else if (typeof v === "number" && Number.isSafeInteger(v)) s = String(v);
  else fail("INVALID_NONCE", `${field} must be a string or a safe integer`);
  if (!s.trim()) fail("INVALID_NONCE", `${field} is empty or whitespace`);
  if (s.length > 256) fail("INVALID_NONCE", `${field} is too long`);
  return s;
}

function networkClass(network) {
  const n = String(network || "").trim().toLowerCase();
  if (!n) return "unknown";
  if (n.includes("devnet") || n.includes("testnet")) return "devnet";
  if (n.includes("etwtrabzayq6imfeykouru166vu2xqa1")) return "devnet"; // CAIP-2 devnet
  if (n.includes("4uhcvjy")) return "devnet"; // CAIP-2 testnet prefix
  if (n === "solana" || n.includes("mainnet") || n.includes("5eykt4usfv8p8njdtrepy1vzqkqzkvdp")) return "mainnet";
  return "unknown";
}

function normalizeAsset(v) {
  if (typeof v !== "string" || !v.trim()) fail("MISSING_FIELD", "asset is required");
  const alias = aliasOf(ASSET_ALIASES, v.trim().toLowerCase());
  return address(alias || v.trim(), "asset");
}

function normalizeNetwork(v) {
  if (typeof v !== "string" || !v.trim() || v.length > 128) fail("MISSING_FIELD", "network is required");
  return v.trim().toLowerCase();
}

function textField(v, field, required) {
  if (v === undefined || v === null) {
    if (required) fail("MISSING_FIELD", `${field} is required`);
    return null;
  }
  if (typeof v !== "string") fail("INVALID_FIELD", `${field} must be a string`);
  if (v.length > 1024) fail("INVALID_FIELD", `${field} is too long`);
  if (required && !v.trim()) fail("MISSING_FIELD", `${field} is required`);
  return v;
}

/**
 * Parse an HTTP 402 / x402 / PQ402 challenge (object, JSON string, base64 header, bytes, or fetch-like wrapper).
 * Throws X402GuardError on any malformed, missing, expired, or polluted input.
 */
export function parseX402Challenge(input, opts = {}) {
  const root = decodeInput(input);
  assertNoPollution(root);
  if (opts && typeof opts === "object") assertNoPollution(opts, "$opts");
  if (!isPlainObject(root)) fail("BAD_INPUT", "x402 payload must be a JSON object");

  let req = root;
  const accepts = own(root, "accepts");
  if (accepts !== undefined) {
    if (!Array.isArray(accepts) || accepts.length === 0) fail("BAD_ACCEPTS", "accepts must be a non-empty array");
    const idx = own(opts, "acceptIndex");
    if (accepts.length > 1 && idx === undefined) fail("AMBIGUOUS_ACCEPTS", "Multiple payment options; pass acceptIndex explicitly");
    const i = idx === undefined ? 0 : idx;
    if (!Number.isInteger(i) || i < 0 || i >= accepts.length) fail("BAD_ACCEPTS", "acceptIndex out of range");
    if (!isPlainObject(accepts[i])) fail("BAD_ACCEPTS", "accepts entry must be an object");
    req = accepts[i];
  }
  const extraRaw = own(req, "extra");
  if (extraRaw !== undefined && !isPlainObject(extraRaw)) fail("INVALID_EXTRA", "extra must be a plain object when present");
  const extra = isPlainObject(extraRaw) ? extraRaw : {};

  const network = normalizeNetwork(own(req, "network"));
  const asset = normalizeAsset(own(req, "asset") ?? own(extra, "asset"));
  const recipientRaw = firstDefined(req, ["recipient", "payTo", "pay_to"]);
  if (!recipientRaw) fail("MISSING_FIELD", "recipient is required");
  const recipient = address(recipientRaw.value, "recipient");

  const amountRaw = firstDefined(req, ["amountAtomic", "maxAmountRequired", "amount"]);
  if (!amountRaw) fail("MISSING_FIELD", "amountAtomic is required");
  const amountAtomic = parseAtomicAmount(amountRaw.value);

  const expRaw = firstDefined(req, ["expiresAt", "expiresAtSec"]) ?? firstDefined(extra, ["expiresAt"]);
  const slotRaw = firstDefined(req, ["validUntilSlot"]) ?? firstDefined(extra, ["validUntilSlot"]);
  if (!expRaw && !slotRaw) {
    // x402 relative timeout: maxTimeoutSeconds requires a reference time from the caller.
    const rel = firstDefined(req, ["maxTimeoutSeconds"]);
    const issued = own(opts, "issuedAtSec");
    if (rel && issued !== undefined) {
      const secs = parseNonNegativeU64(rel.value, "maxTimeoutSeconds");
      if (secs === 0n) fail("INVALID_EXPIRY", "maxTimeoutSeconds must be positive");
      req = { ...req, __derivedExpiry: parseNonNegativeU64(issued, "issuedAtSec") + secs };
    } else {
      fail("MISSING_FIELD", "expiresAt or validUntilSlot is required");
    }
  }
  let expiresAt = null;
  if (expRaw) expiresAt = parseNonNegativeU64(expRaw.value, "expiresAt");
  else if (own(req, "__derivedExpiry") !== undefined) expiresAt = req.__derivedExpiry;
  if (expiresAt !== null && expiresAt > 100000000000n) fail("INVALID_EXPIRY", "expiresAt must be unix seconds, not milliseconds");
  const validUntilSlot = slotRaw ? parseNonNegativeU64(slotRaw.value, "validUntilSlot") : null;

  const nowSec = own(opts, "nowSec");
  if (expiresAt !== null && nowSec !== undefined) {
    if (parseNonNegativeU64(nowSec, "nowSec") > expiresAt) fail("EXPIRED", "Challenge has expired");
  }
  const currentSlot = own(opts, "currentSlot");
  if (validUntilSlot !== null && currentSlot !== undefined) {
    if (parseNonNegativeU64(currentSlot, "currentSlot") > validUntilSlot) fail("EXPIRED", "Challenge slot deadline has passed");
  }

  const resource = textField(own(req, "resource") ?? own(req, "memo"), "resource", false);
  const memo = textField(own(req, "memo"), "memo", false);

  const schemeRaw = firstDefined(req, ["requiredScheme", "pqScheme"]) ?? firstDefined(extra, ["requiredScheme", "pqScheme", "scheme"]);
  // Top-level x402 "scheme" is a payment scheme ("exact"), not a PQ algorithm; only treat it as PQ when explicitly named.
  const topScheme = own(req, "scheme");
  let requiredScheme = schemeRaw ? schemeRaw.value : null;
  if (requiredScheme === null && typeof topScheme === "string" && topScheme !== "exact") requiredScheme = topScheme;
  if (requiredScheme !== null && (typeof requiredScheme !== "string" || requiredScheme.length > 64)) fail("INVALID_SCHEME", "requiredScheme must be a short string");

  const vidRaw = firstDefined(req, ["verifierId", "vid"]) ?? firstDefined(extra, ["verifierId", "vid"]);
  let verifierId = null;
  if (vidRaw) {
    const v = vidRaw.value;
    if (typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 255) verifierId = v;
    else if (typeof v === "string" && /^(0|[1-9][0-9]{0,2})$/.test(v) && Number(v) <= 255) verifierId = Number(v);
    else fail("INVALID_VERIFIER_ID", "verifierId must be an integer 0..255");
  }

  const nonceRaw = firstDefined(req, ["nonce"]) ?? firstDefined(extra, ["nonce"]);
  const nonce = nonceRaw ? normalizeNonce(nonceRaw.value, "nonce") : null;

  const x402Version = own(root, "x402Version");
  return Object.freeze({
    x402Version: Number.isInteger(x402Version) ? x402Version : null,
    network,
    asset,
    recipient,
    amountAtomic,
    expiresAt,
    validUntilSlot,
    resource,
    memo,
    requiredScheme,
    verifierId,
    nonce,
  });
}

function customSchemes(ctx) {
  const list = own(ctx, "customSchemes");
  if (list === undefined) return [];
  if (!Array.isArray(list)) fail("BAD_CUSTOM_SCHEMES", "customSchemes must be an array");
  const out = [];
  const vids = new Set(Object.values(PQ_SCHEMES).map((s) => s.verifierId));
  const ids = new Set(Object.keys(PQ_SCHEMES));
  for (const c of list) {
    if (!isPlainObject(c)) fail("BAD_CUSTOM_SCHEMES", "custom scheme must be an object");
    const algId = typeof c.algId === "string" ? c.algId.trim().toLowerCase() : "";
    if (!/^[a-z0-9][a-z0-9._+-]{0,63}$/.test(algId)) fail("BAD_CUSTOM_SCHEMES", "custom scheme algId invalid");
    if (!Number.isInteger(c.verifierId) || c.verifierId < 0 || c.verifierId > 255) fail("BAD_CUSTOM_SCHEMES", "custom scheme verifierId invalid");
    if (!Number.isInteger(c.securityLevelBits) || c.securityLevelBits <= 0) fail("BAD_CUSTOM_SCHEMES", "custom scheme securityLevelBits invalid");
    if (ids.has(algId) || vids.has(c.verifierId) || aliasOf(SCHEME_ALIASES, algId) !== undefined) fail("CUSTOM_SCHEME_COLLISION", `custom scheme ${algId} collides with a registered scheme`);
    ids.add(algId); vids.add(c.verifierId);
    out.push(Object.freeze({ algId, verifierId: c.verifierId, securityLevelBits: c.securityLevelBits, pqSafe: c.pqSafe === true, deprecated: c.deprecated === true, custom: true }));
  }
  return out;
}

/** Resolve a scheme by name (canonical or alias) and/or verifierId. Returns the canonical descriptor or null. */
export function resolvePqScheme({ scheme, verifierId } = {}, ctx = {}) {
  const custom = customSchemes(ctx);
  const byName = (name) => {
    if (typeof name !== "string") return null;
    const k0 = name.trim().toLowerCase();
    const aliased = aliasOf(SCHEME_ALIASES, k0);
    const k = aliased !== undefined ? aliased : k0;
    const reg = getScheme(k);
    if (reg) return reg;
    return custom.find((c) => c.algId === k) || null;
  };
  const byVid = (vid) => {
    if (!Number.isInteger(vid)) return null;
    return getScheme(vid) || custom.find((c) => c.verifierId === vid) || null;
  };
  const hasName = scheme !== undefined && scheme !== null;
  const hasVid = verifierId !== undefined && verifierId !== null;
  if (!hasName && !hasVid) return null;
  const a = hasName ? byName(scheme) : null;
  const b = hasVid ? byVid(verifierId) : null;
  if (hasName && !a) return null;
  if (hasVid && !b) return null;
  if (a && b && (a.algId !== b.algId || a.verifierId !== b.verifierId)) return null;
  return a || b;
}

function listAddresses(v, field, violations, code, allowAliases = false) {
  if (v === undefined) return null;
  if (!Array.isArray(v)) { violations.push({ code, message: `${field} must be an array` }); return []; }
  const out = [];
  for (const a of v) {
    let norm = a;
    if (typeof a === "string") {
      const trimmed = a.trim();
      const alias = allowAliases ? aliasOf(ASSET_ALIASES, trimmed.toLowerCase()) : undefined;
      norm = alias !== undefined ? alias : trimmed;
    }
    if (!isSolanaAddress(norm)) { violations.push({ code, message: `${field} contains an invalid address` }); continue; }
    out.push(norm);
  }
  return out;
}

function lookupAssetCap(assetCaps, mint, violations) {
  if (!isPlainObject(assetCaps)) {
    violations.push({ code: "MULTI_ASSET_CAP_REQUIRED", message: "policy.assetCaps must be an object keyed by mint" });
    return null;
  }
  let found;
  for (const key of Object.getOwnPropertyNames(assetCaps)) {
    let canon = key;
    if (typeof key === "string") {
      const alias = aliasOf(ASSET_ALIASES, key.trim().toLowerCase());
      canon = alias !== undefined ? alias : key.trim();
    }
    if (canon === mint) {
      found = assetCaps[key];
      break;
    }
  }
  if (found === undefined) return undefined;
  if (!isPlainObject(found)) {
    violations.push({ code: "BAD_ASSET_CAP", message: "assetCaps entry must be an object" });
    return null;
  }
  return found;
}

function applyAmountCaps(challenge, policy, ctx, assets, add, violations) {
  const multi = Array.isArray(assets) && assets.length > 1;
  let maxRaw;
  let windowRaw;
  let spentRaw;
  let capsKnown = true;

  if (multi) {
    if (policy.assetCaps === undefined) {
      add("MULTI_ASSET_CAP_REQUIRED", "policy.assetCaps is required when allowedAssets lists more than one mint");
      capsKnown = false;
    } else {
      const entry = lookupAssetCap(policy.assetCaps, challenge.asset, violations);
      if (entry === undefined) {
        add("MULTI_ASSET_CAP_REQUIRED", "policy.assetCaps has no entry for the challenge asset");
        capsKnown = false;
      } else if (entry === null) {
        capsKnown = false;
      } else {
        if (entry.maxAmountAtomic === undefined) {
          add("MULTI_ASSET_CAP_REQUIRED", "assetCaps entry must set maxAmountAtomic for this mint");
          capsKnown = false;
        } else maxRaw = entry.maxAmountAtomic;
        windowRaw = entry.windowCapAtomic;
        spentRaw = entry.spentInWindowAtomic;
      }
    }
  } else if (policy.assetCaps !== undefined) {
    const entry = lookupAssetCap(policy.assetCaps, challenge.asset, violations);
    if (entry === undefined) {
      if (policy.maxAmountAtomic === undefined) {
        add("NO_PER_TX_CAP", "policy.maxAmountAtomic or policy.assetCaps[mint] is required");
        capsKnown = false;
      } else {
        maxRaw = policy.maxAmountAtomic;
        windowRaw = policy.windowCapAtomic;
      }
    } else if (entry === null) {
      capsKnown = false;
    } else {
      if (entry.maxAmountAtomic === undefined) {
        add("NO_PER_TX_CAP", "assetCaps entry must set maxAmountAtomic");
        capsKnown = false;
      } else maxRaw = entry.maxAmountAtomic;
      windowRaw = entry.windowCapAtomic !== undefined ? entry.windowCapAtomic : policy.windowCapAtomic;
      spentRaw = entry.spentInWindowAtomic;
    }
  } else {
    if (policy.maxAmountAtomic === undefined) {
      add("NO_PER_TX_CAP", "policy.maxAmountAtomic is required");
      capsKnown = false;
    } else maxRaw = policy.maxAmountAtomic;
    windowRaw = policy.windowCapAtomic;
  }

  if (capsKnown && maxRaw !== undefined) {
    let cap = null;
    try { cap = parseNonNegativeU64(maxRaw, "maxAmountAtomic"); } catch { add("BAD_PER_TX_CAP", "per-transaction cap invalid"); }
    if (typeof challenge.amountAtomic !== "bigint" || challenge.amountAtomic <= 0n || challenge.amountAtomic > U64_MAX) add("INVALID_AMOUNT", "challenge amount invalid");
    else if (cap !== null && challenge.amountAtomic > cap) add("OVER_PER_TX_CAP", "amount exceeds per-transaction cap");
  } else if (typeof challenge.amountAtomic !== "bigint" || challenge.amountAtomic <= 0n || challenge.amountAtomic > U64_MAX) {
    add("INVALID_AMOUNT", "challenge amount invalid");
  }

  if (windowRaw !== undefined) {
    let wcap = null, spent = null;
    try { wcap = parseNonNegativeU64(windowRaw, "windowCapAtomic"); } catch { add("BAD_WINDOW_CAP", "windowCapAtomic invalid"); }
    const spentCandidate = spentRaw ?? ctx.spentInWindowAtomic ?? policy.spentInWindowAtomic;
    const byAsset = ctx.spentInWindowByAsset;
    let spentValue = spentCandidate;
    if (spentRaw === undefined && isPlainObject(byAsset) && typeof challenge.asset === "string" && Object.hasOwn(byAsset, challenge.asset)) {
      spentValue = byAsset[challenge.asset];
    }
    if (spentValue === undefined) add("WINDOW_SPEND_UNKNOWN", "spentInWindowAtomic is required when windowCapAtomic is set");
    else { try { spent = parseNonNegativeU64(spentValue, "spentInWindowAtomic"); } catch { add("BAD_WINDOW_SPEND", "spentInWindowAtomic invalid"); } }
    if (wcap !== null && spent !== null && typeof challenge.amountAtomic === "bigint" && spent + challenge.amountAtomic > wcap) {
      add("OVER_WINDOW_CAP", "amount exceeds rolling window cap");
    }
  }
}

function isComposedPolicy(p) {
  return isPlainObject(p) && typeof p.kind === "string" && typeof p.denyAll === "boolean";
}

function asComposeU64(v) {
  if (typeof v === "bigint") {
    if (v < 0n || v > U64_MAX) return null;
    return v;
  }
  if (typeof v === "number" && Number.isInteger(v) && v >= 0 && Number.isSafeInteger(v)) return BigInt(v);
  if (typeof v === "string" && /^(0|[1-9][0-9]{0,19})$/.test(v)) {
    const n = BigInt(v);
    return n <= U64_MAX ? n : null;
  }
  return null;
}

/** Local, zero-dependency evaluation matching qs-policy-compose.mjs evaluate(). */
function evaluateComposedLocal(composed, challenge, ctx) {
  if (!isComposedPolicy(composed) || composed.denyAll) return false;
  const amount = asComposeU64(challenge.amountAtomic);
  const now = ctx.nowSec === undefined ? null : asComposeU64(ctx.nowSec);
  if (amount === null || now === null) return false;
  if (ctx.vaultFrozen !== undefined && typeof ctx.vaultFrozen !== "boolean") return false;
  if (ctx.frozen !== undefined && typeof ctx.frozen !== "boolean") return false;
  if (ctx.guardianApproved !== undefined && typeof ctx.guardianApproved !== "boolean") return false;
  const frozen = ctx.vaultFrozen === true || ctx.frozen === true;
  const guardianApproved = ctx.guardianApproved === true;
  if (composed.hasSpendCap && amount > composed.spendCap) return false;
  if (composed.unlockTs !== null && composed.unlockTs !== undefined && now < composed.unlockTs) return false;
  if (composed.guardianRequired && !guardianApproved) return false;
  if (composed.killSwitch && frozen) return false;
  return true;
}

function applyComposedBridge(challenge, policy, ctx, add) {
  const composed = policy.composedPolicy !== undefined ? policy.composedPolicy : ctx.composedPolicy;
  if (composed !== undefined) {
    if (typeof composed === "function") {
      let ok = false;
      try {
        const out = composed(challenge, policy, ctx);
        if (out && typeof out.then === "function") ok = false;
        else ok = out === true || (isPlainObject(out) && out.allowed === true);
      } catch { ok = false; }
      if (!ok) add("COMPOSED_POLICY_DENIED", "composed policy hook denied the payment");
    } else if (!evaluateComposedLocal(composed, challenge, ctx)) {
      add("COMPOSED_POLICY_DENIED", "composed policy denied the payment");
    }
  }
  const hook = ctx.evaluateComposedPolicy !== undefined ? ctx.evaluateComposedPolicy : policy.composeHook;
  if (hook !== undefined) {
    if (typeof hook !== "function") add("COMPOSED_POLICY_DENIED", "evaluateComposedPolicy must be a function");
    else {
      let ok = false;
      try {
        const out = hook(challenge, policy, ctx);
        if (out && typeof out.then === "function") ok = false;
        else ok = out === true || (isPlainObject(out) && out.allowed === true);
      } catch { ok = false; }
      if (!ok) add("COMPOSED_POLICY_DENIED", "composed policy hook denied the payment");
    }
  }
}

/**
 * Deterministic, fail-closed policy evaluation. Never throws on bad policy; returns violations instead.
 */
export function evaluateX402Policy(challenge, policy, ctx = {}) {
  const violations = [];
  const add = (code, message) => violations.push({ code, message });
  let scheme = null;
  try {
    assertNoPollution(policy, "$policy");
    assertNoPollution(ctx, "$ctx");
    if (!isPlainObject(challenge)) { add("NO_CHALLENGE", "challenge missing"); return done(); }
    if (!isPlainObject(policy)) { add("NO_POLICY", "policy missing"); return done(); }
    if (!isPlainObject(ctx)) { add("BAD_CTX", "ctx must be an object"); return done(); }

    if (policy.killSwitch === true || ctx.vaultFrozen === true) add("VAULT_FROZEN", "vault kill-switch is armed or vault is frozen");
    if (policy.killSwitch !== undefined && typeof policy.killSwitch !== "boolean") add("VAULT_FROZEN", "policy.killSwitch must be boolean");
    if (ctx.vaultFrozen !== undefined && typeof ctx.vaultFrozen !== "boolean") add("VAULT_FROZEN", "ctx.vaultFrozen must be boolean");

    // Assets first so caps can be selected per mint
    const assets = listAddresses(policy.allowedAssets, "allowedAssets", violations, "BAD_ALLOWED_ASSETS", true);
    if (assets === null || assets.length === 0) add("NO_ALLOWED_ASSETS", "policy.allowedAssets must list at least one asset");
    else if (!assets.includes(challenge.asset)) add("ASSET_NOT_ALLOWED", "asset is not in allowedAssets");

    applyAmountCaps(challenge, policy, ctx, assets, add, violations);

    // Recipients: default deny. Asset aliases are never expanded here.
    if (policy.allowAnyRecipient === true) {
      // explicit opt-in
    } else {
      const recips = listAddresses(policy.allowedRecipients, "allowedRecipients", violations, "BAD_ALLOWED_RECIPIENTS", false);
      if (recips === null || recips.length === 0) add("NO_ALLOWED_RECIPIENTS", "no allowedRecipients and allowAnyRecipient is not true");
      else if (!recips.includes(challenge.recipient)) add("RECIPIENT_NOT_ALLOWED", "recipient is not in allowedRecipients");
    }
    if (policy.allowAnyRecipient !== undefined && typeof policy.allowAnyRecipient !== "boolean") add("BAD_ALLOW_ANY", "allowAnyRecipient must be boolean");

    // Networks: required, non-empty, default deny
    if (!Array.isArray(policy.allowedNetworks) || policy.allowedNetworks.length === 0) {
      add("NO_ALLOWED_NETWORKS", "policy.allowedNetworks must list at least one network");
    } else if (!policy.allowedNetworks.map((n) => String(n).toLowerCase()).includes(challenge.network)) {
      add("NETWORK_NOT_ALLOWED", "network is not in allowedNetworks");
    }

    const nClass = networkClass(challenge.network);
    if (challenge.asset === USDC_MAINNET_MINT && nClass === "devnet") {
      add("ASSET_NETWORK_MISMATCH", "mainnet USDC mint is not valid on a devnet/testnet network");
    }
    if (challenge.asset === USDC_DEVNET_MINT && nClass === "mainnet") {
      add("ASSET_NETWORK_MISMATCH", "devnet USDC mint is not valid on a mainnet network");
    }

    applyComposedBridge(challenge, policy, ctx, add);

    // Freshness
    if (challenge.expiresAt === null && challenge.validUntilSlot === null) add("NO_DEADLINE", "challenge has no expiry");
    if (challenge.expiresAt !== null && challenge.expiresAt !== undefined) {
      if (ctx.nowSec === undefined) add("NOW_UNKNOWN", "ctx.nowSec is required to check expiresAt");
      else {
        let now = null;
        try { now = parseNonNegativeU64(ctx.nowSec, "nowSec"); } catch { add("BAD_NOW", "ctx.nowSec invalid"); }
        if (now !== null && now > challenge.expiresAt) add("EXPIRED", "challenge timestamp expired");
      }
    }
    if (challenge.validUntilSlot !== null && challenge.validUntilSlot !== undefined) {
      if (ctx.currentSlot === undefined) add("SLOT_UNKNOWN", "ctx.currentSlot is required to check validUntilSlot");
      else {
        let slot = null;
        try { slot = parseNonNegativeU64(ctx.currentSlot, "currentSlot"); } catch { add("BAD_SLOT", "ctx.currentSlot invalid"); }
        if (slot !== null && slot > challenge.validUntilSlot) add("SLOT_EXPIRED", "challenge slot deadline passed");
      }
    }

    // Crypto-agile scheme check
    const cScheme = challenge.requiredScheme ?? null;
    const cVid = challenge.verifierId ?? null;
    const xScheme = ctx.scheme ?? null;
    const xVid = ctx.verifierId ?? null;
    if (cScheme === null && cVid === null && xScheme === null && xVid === null) {
      add("NO_SCHEME", "no PQ scheme or verifierId specified");
    } else {
      const fromChallenge = (cScheme !== null || cVid !== null) ? resolvePqScheme({ scheme: cScheme, verifierId: cVid }, ctx) : undefined;
      const fromCtx = (xScheme !== null || xVid !== null) ? resolvePqScheme({ scheme: xScheme, verifierId: xVid }, ctx) : undefined;
      if (fromChallenge === null || fromCtx === null) add("UNKNOWN_SCHEME", "unknown PQ scheme or verifierId");
      else if (fromChallenge && fromCtx && fromChallenge.algId !== fromCtx.algId) add("SCHEME_MISMATCH", "challenge and context disagree on PQ scheme");
      else scheme = fromChallenge || fromCtx;
      if (scheme) {
        if (scheme.pqSafe !== true || scheme.deprecated === true) { add("SCHEME_NOT_PQ_SAFE", `scheme ${scheme.algId} is not PQ-safe or is deprecated`); }
        if (policy.allowedSchemes !== undefined) {
          if (!Array.isArray(policy.allowedSchemes)) add("BAD_ALLOWED_SCHEMES", "allowedSchemes must be an array");
          else {
            const allowed = policy.allowedSchemes.map((s) => {
              const r = typeof s === "number" ? resolvePqScheme({ verifierId: s }, ctx) : resolvePqScheme({ scheme: s }, ctx);
              return r ? r.algId : null;
            });
            if (!allowed.includes(scheme.algId)) add("SCHEME_NOT_ALLOWED", `scheme ${scheme.algId} not in allowedSchemes`);
          }
        }
        if (policy.minSecurityLevel !== undefined) {
          const min = policy.minSecurityLevel;
          if (!Number.isInteger(min) || min < 0) add("BAD_MIN_SECURITY", "minSecurityLevel must be a non-negative integer");
          else if (!(scheme.securityLevelBits >= min)) add("SCHEME_BELOW_MIN_SECURITY", `scheme ${scheme.algId} below minSecurityLevel`);
        }
      }
    }
  } catch (err) {
    add(err instanceof X402GuardError ? err.code : "EVAL_ERROR", err?.message || "policy evaluation error");
    scheme = null;
  }
  return done();

  function done() {
    return { allowed: violations.length === 0, violations, scheme: violations.length === 0 ? scheme : scheme };
  }
}

function canonicalJson(obj) {
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + JSON.stringify(obj[k])).join(",") + "}";
}


function descriptorRef(desc) {
  if (!isPlainObject(desc)) return null;
  const scheme = typeof desc.algId === "string" ? desc.algId : (typeof desc.scheme === "string" ? desc.scheme : null);
  const verifierId = desc.verifierId === undefined ? null : desc.verifierId;
  if (scheme === null && (verifierId === null || verifierId === undefined)) return null;
  return { scheme, verifierId };
}

/** Resolve the envelope scheme from resolvedScheme, vaultCtx.scheme/verifierId, and the challenge. */
function resolveEnvelopeScheme(challenge, vaultCtx) {
  const found = [];
  if (vaultCtx.resolvedScheme !== undefined && vaultCtx.resolvedScheme !== null) {
    const ref = descriptorRef(vaultCtx.resolvedScheme);
    const r = ref ? resolvePqScheme(ref, vaultCtx) : null;
    if (!r) fail("UNKNOWN_SCHEME", "cannot resolve PQ scheme for envelope");
    found.push(r);
  }
  const xScheme = vaultCtx.scheme ?? null;
  const xVid = vaultCtx.verifierId ?? null;
  if (xScheme !== null || xVid !== null) {
    const r = resolvePqScheme({ scheme: xScheme, verifierId: xVid }, vaultCtx);
    if (!r) fail("UNKNOWN_SCHEME", "cannot resolve PQ scheme for envelope");
    found.push(r);
  }
  const cScheme = challenge.requiredScheme ?? null;
  const cVid = challenge.verifierId ?? null;
  if (cScheme !== null || cVid !== null) {
    const r = resolvePqScheme({ scheme: cScheme, verifierId: cVid }, vaultCtx);
    if (!r) fail("UNKNOWN_SCHEME", "cannot resolve PQ scheme for envelope");
    found.push(r);
  }
  if (found.length === 0) fail("UNKNOWN_SCHEME", "cannot resolve PQ scheme for envelope");
  if (found.some((s) => s.algId !== found[0].algId || s.verifierId !== found[0].verifierId)) {
    fail("SCHEME_MISMATCH", "envelope scheme sources disagree");
  }
  const scheme = found[0];
  if (scheme.pqSafe !== true || scheme.deprecated === true) {
    fail("SCHEME_NOT_PQ_SAFE", `scheme ${scheme.algId} is not PQ-safe or is deprecated`);
  }
  return scheme;
}

/**
 * Build the versioned, domain-separated QS-X402-V1 settlement envelope and its SHA-256 commitment.
 */
export function buildX402SettlementEnvelope(challenge, vaultCtx = {}) {
  assertNoPollution(challenge, "$challenge");
  assertNoPollution(vaultCtx, "$vaultCtx");
  if (!isPlainObject(challenge)) fail("NO_CHALLENGE", "challenge missing");
  const vaultPda = address(vaultCtx.vaultPda, "vaultPda");
  const programId = vaultCtx.policyVaultProgramId ?? POLICY_VAULT_V3_PROGRAM_ID;
  address(programId, "policyVaultProgramId");
  const scheme = resolveEnvelopeScheme(challenge, vaultCtx);
  const challengeNonce = challenge.nonce === undefined || challenge.nonce === null ? null : normalizeNonce(challenge.nonce, "challenge.nonce");
  const ctxNonce = vaultCtx.nonce === undefined || vaultCtx.nonce === null ? null : normalizeNonce(vaultCtx.nonce, "vaultCtx.nonce");
  if (challengeNonce !== null && ctxNonce !== null && challengeNonce !== ctxNonce) fail("NONCE_MISMATCH", "challenge.nonce and vaultCtx.nonce disagree");
  const nonce = ctxNonce ?? challengeNonce;
  if (typeof nonce !== "string" || !nonce.trim() || nonce.length > 256) fail("MISSING_NONCE", "a non-empty nonce is required to bind the envelope");
  const amount = parseAtomicAmount(challenge.amountAtomic);
  const body = {
    domain: X402_DOMAIN,
    version: X402_VERSION,
    policyVaultProgramId: programId,
    vaultPda,
    verifierId: scheme.verifierId,
    scheme: scheme.algId,
    network: normalizeNetwork(challenge.network),
    asset: address(challenge.asset, "asset"),
    recipient: address(challenge.recipient, "recipient"),
    amountAtomic: amount.toString(),
    expiresAt: challenge.expiresAt === null || challenge.expiresAt === undefined ? null : parseNonNegativeU64(challenge.expiresAt, "expiresAt").toString(),
    validUntilSlot: challenge.validUntilSlot === null || challenge.validUntilSlot === undefined ? null : parseNonNegativeU64(challenge.validUntilSlot, "validUntilSlot").toString(),
    resource: challenge.resource ?? null,
    memo: challenge.memo ?? null,
    nonce,
  };
  const canonical = canonicalJson(body);
  const envelopeBytes = utf8(canonical);
  const commitmentHex = toHex(sha256Bytes(envelopeBytes));
  return { envelope: Object.freeze(body), canonicalJson: canonical, envelopeBytes, commitmentHex, policyVaultProgramId: programId };
}

/**
 * One-call drop-in guard for AI agents / x402 clients.
 * parse -> policy evaluation -> canonical envelope + commitment -> optional signature verification.
 * Always resolves (never throws); any error becomes a violation and allowed=false.
 */
export async function guardX402Payment(input, policy, ctx = {}) {
  const violations = [];
  let challenge = null, scheme = null, envelope = null, commitmentHex = null;
  const programId = (isPlainObject(ctx) && typeof ctx.policyVaultProgramId === "string") ? ctx.policyVaultProgramId : POLICY_VAULT_V3_PROGRAM_ID;
  try {
    if (!isPlainObject(ctx)) fail("BAD_CTX", "ctx must be an object");
    assertNoPollution(ctx, "$ctx");
    const parseOpts = {};
    if (ctx.acceptIndex !== undefined) parseOpts.acceptIndex = ctx.acceptIndex;
    if (ctx.issuedAtSec !== undefined) parseOpts.issuedAtSec = ctx.issuedAtSec;
    challenge = parseX402Challenge(input, parseOpts);
    const evalRes = evaluateX402Policy(challenge, policy, ctx);
    scheme = evalRes.scheme;
    violations.push(...evalRes.violations);
    if (evalRes.allowed) {
      const built = buildX402SettlementEnvelope(challenge, { ...ctx, resolvedScheme: scheme });
      envelope = built.envelope;
      commitmentHex = built.commitmentHex;
      if (ctx.expectedCommitmentHex !== undefined && String(ctx.expectedCommitmentHex).toLowerCase() !== commitmentHex) {
        violations.push({ code: "COMMITMENT_MISMATCH", message: "envelope commitment does not match expected commitment" });
      }
      const wantsVerify = ctx.signature !== undefined || ctx.verifySignature !== undefined || policy?.requireSignature === true;
      if (wantsVerify) {
        if (typeof ctx.verifySignature !== "function") violations.push({ code: "NO_VERIFIER", message: "signature verification requested but no verifySignature hook" });
        else if (ctx.signature === undefined || ctx.publicKey === undefined) violations.push({ code: "MISSING_SIGNATURE", message: "signature and publicKey are required" });
        else {
          let ok = false;
          try { ok = (await ctx.verifySignature(built.envelopeBytes, ctx.signature, ctx.publicKey, { scheme: scheme.algId, verifierId: scheme.verifierId, commitmentHex })) === true; }
          catch { ok = false; }
          if (!ok) violations.push({ code: "SIGNATURE_INVALID", message: "signature verification failed" });
        }
      }
    }
  } catch (err) {
    violations.push({ code: err instanceof X402GuardError ? err.code : "GUARD_ERROR", message: err?.message || "guard error" });
  }
  const allowed = violations.length === 0 && envelope !== null;
  return {
    allowed,
    violations,
    challenge,
    scheme: allowed ? scheme : scheme,
    envelope: allowed ? envelope : null,
    commitmentHex: allowed ? commitmentHex : null,
    policyVaultProgramId: programId,
  };
}

/**
 * Optional bridge to qs-policy-compose.mjs policies (spendCap + timelock + guardian + killSwitch).
 * Zero-dependency: evaluates the composed policy object locally with the same fail-closed rules.
 */
export function createComposedX402Guard(options = {}) {
  const composedPolicy = isPlainObject(options) ? options.composedPolicy : undefined;
  const evaluateComposedPolicy = isPlainObject(options) ? options.evaluateComposedPolicy : undefined;
  return async function composedX402Guard(input, policy = {}, ctx = {}) {
    const p = isPlainObject(policy) ? { ...policy } : policy;
    const c = isPlainObject(ctx) ? { ...ctx } : ctx;
    if (isPlainObject(p) && composedPolicy !== undefined && p.composedPolicy === undefined) p.composedPolicy = composedPolicy;
    if (isPlainObject(c) && evaluateComposedPolicy !== undefined && c.evaluateComposedPolicy === undefined) c.evaluateComposedPolicy = evaluateComposedPolicy;
    return guardX402Payment(input, p, c);
  };
}
