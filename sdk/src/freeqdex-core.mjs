/* QubitStead Wave 7 — FreeQ DEX Core (Free Profiles, Crypto-Agile Verification & Honest Organic Baseline)
   Zero external dependencies; runs identically in Node and browser.
   Enforces:
   - QBTSTD:FREEQDEX-PROFILE:v1 canonical preimage binding chain, mint, badgeType, algId, verifierId,
     signerPubkey/pkHash, updatedAtSec, strict u64 seq, and canonical metadata SHA-256.
   - Strict separation between classical Deployer-Signed (Ed25519) and PQ-Signed (Falcon-512 / ML-DSA-44 / ML-DSA-65).
   - Strict https:// URL allowlisting (blocks javascript:, data:, http:, SVG banners, and control chars).
   - Fail-closed containsSecretKey guard (depth > 8 + case/separator normalized).
   Developer-reviewed, not independently audited. */

import { PQ_SCHEMES } from "./pq-verifier-registry.mjs";

export const QDEX_PROFILE_DOMAIN = "QBTSTD:QDEX-PROFILE:v1";
export const QDEX_PROFILE_SCHEMA = "QBTSTD:QDEX-PROFILE:v1";
export const LEGACY_FREEQDEX_PROFILE_DOMAIN = "QBTSTD:FREEQDEX-PROFILE:v1";
export const ACCEPTED_QDEX_PROFILE_DOMAINS = Object.freeze([
  QDEX_PROFILE_DOMAIN,
  LEGACY_FREEQDEX_PROFILE_DOMAIN,
]);
export const FREEQDEX_PROFILE_DOMAIN = LEGACY_FREEQDEX_PROFILE_DOMAIN;
export const FREEQDEX_PROFILE_SCHEMA = LEGACY_FREEQDEX_PROFILE_DOMAIN;
export const QBTSTD_DECIMALS = 6;
export const QDEX_HOLDER_MIN_TOKENS = 1;
export const QDEX_HOLDER_MIN_ATOMIC = 1_000_000n;
export const QDEX_LOCK_PROOF_DOMAIN = "QBTSTD:QDEX-LOCK-PROOF:v1";
export const CANONICAL_PQ_VAULT_PROGRAMS = Object.freeze([
  "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
  "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH",
]);
export const CANONICAL_LOCK_PROGRAMS = Object.freeze({
  jupiterLock: "LocpQgucEQHbqNABEYvBvwoxCPsSbG91A1QaQhQQqjn",
  streamflow: "strmRqUCoQUgGUan5YhzUZa6KqdzwX5L6FpUxfmKg5m",
});
export const CANONICAL_LP_PROGRAMS = Object.freeze([
  "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P",
  "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA",
  "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8",
  "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C",
  "CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK",
  "LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo",
  "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc",
]);
export const CANONICAL_BURN_OWNERS = Object.freeze([
  "1nc1nerator11111111111111111111111111111111",
  "11111111111111111111111111111111",
]);

export function isAcceptedQdexProfileDomain(domain) {
  return ACCEPTED_QDEX_PROFILE_DOMAINS.includes(String(domain || "").trim());
}
export const FREEQDEX_MAX_PROFILE_BYTES = 64 * 1024;
export const QBTSTD_MINT = "2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk";

export const FREEQDEX_PQ_ALG_IDS = Object.freeze(["falcon-512", "ml-dsa-44", "ml-dsa-65"]);

export const FREEQDEX_BOOST_TIERS = Object.freeze([
  Object.freeze({ id: "tier-10x", label: "10x Visibility Boost", durationHours: 12, priceUsd: 19, competitorRefUsd: 99, status: "preview-not-live" }),
  Object.freeze({ id: "tier-30x", label: "30x Visibility Boost", durationHours: 24, priceUsd: 49, competitorRefUsd: 249, status: "preview-not-live" }),
  Object.freeze({ id: "tier-100x", label: "100x Visibility Boost", durationHours: 24, priceUsd: 149, competitorRefUsd: 899, status: "preview-not-live" }),
  Object.freeze({ id: "tier-500x", label: "500x Visibility Boost", durationHours: 48, priceUsd: 499, competitorRefUsd: 3999, status: "preview-not-live" }),
]);

const B58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const UINT_RE = /^\d+$/;
const MAX_U64 = 0xffffffffffffffffn;
const ALLOWED_CHAINS = new Set(["solana-mainnet"]);
const SECRET_KEY_TOKENS = new Set([
  "secretkey",
  "secretkeyhex",
  "privatekey",
  "privatekeyhex",
  "sk",
  "skhex",
  "seed",
  "seedhex",
  "mnemonic",
  "passphrase",
  "password",
  "recoveryphrase",
  "privkey",
]);
const te = new TextEncoder();

function u8ToHex(u) {
  let s = "";
  for (let i = 0; i < u.length; i++) s += u[i].toString(16).padStart(2, "0");
  return s;
}

export function assertSolanaAddress(val, label = "address") {
  const s = String(val || "").trim();
  if (!B58_RE.test(s)) throw new Error(`${label} must be a valid Solana Base58 address`);
  return s;
}

export function parseStrictU64(val, label = "seq") {
  if (typeof val === "bigint") {
    if (val < 0n || val > MAX_U64) throw new Error(`${label} must be a valid u64`);
    return val;
  }
  if (typeof val === "number") {
    if (!Number.isSafeInteger(val) || val < 0) throw new Error(`${label} must be a non-negative integer`);
    return BigInt(val);
  }
  if (typeof val === "string") {
    const s = val.trim();
    if (!UINT_RE.test(s)) throw new Error(`${label} must be a base-10 unsigned integer`);
    const n = BigInt(s);
    if (n > MAX_U64) throw new Error(`${label} exceeds u64 max`);
    return n;
  }
  throw new Error(`${label} must be a u64 integer`);
}

export function validateHttpsUrl(raw, label = "URL", { allowEmpty = true, blockSvg = false } = {}) {
  const s = String(raw || "").trim();
  if (!s) {
    if (allowEmpty) return "";
    throw new Error(`${label} is required`);
  }
  if (s.length > 512) throw new Error(`${label} exceeds 512 characters`);
  if (/[\x00-\x1f\x7f|]/.test(s)) throw new Error(`${label} contains forbidden control or delimiter characters`);
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error(`${label} is not a valid URL`);
  }
  if (u.protocol !== "https:") throw new Error(`${label} must use https:// (blocked ${u.protocol})`);
  if (u.username || u.password) throw new Error(`${label} must not embed credentials`);
  if (blockSvg) {
    const lowerPath = (u.pathname + u.search).toLowerCase();
    if (lowerPath.endsWith(".svg") || lowerPath.includes(".svg?") || lowerPath.includes("svg+xml")) {
      throw new Error(`${label} cannot reference SVG images (raster PNG/JPG/WebP only)`);
    }
  }
  return u.toString();
}

export function containsSecretKey(obj, depth = 0) {
  if (depth > 8) return true; // Fail closed on deeply nested objects
  if (!obj || typeof obj !== "object") return false;
  if (Array.isArray(obj)) {
    for (const item of obj) {
      if (containsSecretKey(item, depth + 1)) return true;
    }
    return false;
  }
  for (const [k, v] of Object.entries(obj)) {
    const norm = String(k).toLowerCase().replace(/[^a-z0-9]/g, "");
    if (SECRET_KEY_TOKENS.has(norm)) return true;
    if (v && typeof v === "object" && containsSecretKey(v, depth + 1)) return true;
  }
  return false;
}

const GITHUB_REPO_PATH_RE = /^\/([A-Za-z0-9_.-]{1,64})\/([A-Za-z0-9_.-]{1,100})(\/[A-Za-z0-9_.\/-]{1,120})?$/;
const HEX40_RE = /^[0-9a-fA-F]{40}$/;
const ALLOWED_PROOF_BUNDLE_KEYS = new Set(["repoUrl", "commitSha", "elfSha256", "axiomAudit"]);

/* Wave 7.11 — Optional Lean 4 Formal Proof Bundle validator (fail-closed, strict https://github.com/ + hex SHAs) */
export function sanitizeProofBundle(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("proofBundle must be a plain object");
  }
  if (containsSecretKey(raw)) {
    throw new Error("proofBundle rejected: secret/private key field detected");
  }
  for (const k of Object.keys(raw)) {
    if (!ALLOWED_PROOF_BUNDLE_KEYS.has(k)) {
      throw new Error(`Unexpected field in proofBundle: "${k}"`);
    }
  }
  const repoRaw = String(raw.repoUrl || "").trim();
  if (!repoRaw || repoRaw.length > 256 || /[\x00-\x1f\x7f]/.test(repoRaw)) {
    throw new Error("proofBundle.repoUrl must be a valid https://github.com/<owner>/<repo> URL");
  }
  let u;
  try { u = new URL(repoRaw); } catch { throw new Error("proofBundle.repoUrl is not a valid URL"); }
  if (u.protocol !== "https:" || u.hostname.toLowerCase() !== "github.com" || u.username || u.password || u.search || u.hash) {
    throw new Error("proofBundle.repoUrl must be a clean https://github.com/<owner>/<repo> URL");
  }
  const cleanPath = u.pathname.replace(/\/+$/, "");
  if (cleanPath.includes("..")) throw new Error("proofBundle.repoUrl must not contain path traversal");
  const m = GITHUB_REPO_PATH_RE.exec(cleanPath);
  if (!m) throw new Error("proofBundle.repoUrl must match https://github.com/<owner>/<repo>");

  const commitSha = String(raw.commitSha || "").trim().toLowerCase();
  if (!HEX40_RE.test(commitSha)) throw new Error("proofBundle.commitSha must be a 40-character hex git SHA");

  const elfSha256 = String(raw.elfSha256 || "").trim().toLowerCase();
  if (!HEX64_RE.test(elfSha256)) throw new Error("proofBundle.elfSha256 must be a 64-character hex SHA-256");

  const axiomAudit = String(raw.axiomAudit || "").replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 160);
  const owner = m[1];
  const repo = m[2];
  const repoUrl = `https://github.com/${owner}/${repo}${m[3] || ""}`;
  const verifyCommitUrl = `https://github.com/${owner}/${repo}/tree/${commitSha}`;

  return {
    repoUrl,
    commitSha,
    elfSha256,
    axiomAudit,
    verifyCommitUrl,
  };
}

export function sanitizeProfileMetadata(meta = {}) {
  if (!meta || typeof meta !== "object") throw new Error("metadata must be an object");
  if (containsSecretKey(meta)) throw new Error("metadata contains forbidden secret/private key fields");

  const name = String(meta.name || "").trim().slice(0, 64);
  const symbol = String(meta.symbol || "").trim().slice(0, 16);
  const description = String(meta.description || "").trim().slice(0, 400);
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(name + symbol + description)) {
    throw new Error("metadata text contains forbidden control characters");
  }

  return {
    name,
    symbol,
    description,
    bannerUrl: validateHttpsUrl(meta.bannerUrl, "bannerUrl", { allowEmpty: true, blockSvg: true }),
    logoUrl: validateHttpsUrl(meta.logoUrl, "logoUrl", { allowEmpty: true, blockSvg: true }),
    website: validateHttpsUrl(meta.website, "website", { allowEmpty: true }),
    x: validateHttpsUrl(meta.x, "x", { allowEmpty: true }),
    telegram: validateHttpsUrl(meta.telegram, "telegram", { allowEmpty: true }),
    discord: validateHttpsUrl(meta.discord, "discord", { allowEmpty: true }),
  };
}

export function resolveProfileBadgeScheme(badgeType, algId) {
  const bt = String(badgeType || "").trim().toLowerCase();
  if (bt === "deployer-ed25519") {
    const a = String(algId || "ed25519").trim().toLowerCase();
    if (a !== "ed25519") throw new Error("deployer-ed25519 badge must use algId 'ed25519'");
    return {
      badgeType: "deployer-ed25519",
      algId: "ed25519",
      verifierId: null,
      isPostQuantum: false,
      badgeLabel: "Deployer-Signed (Ed25519 · Classical)",
    };
  }
  if (bt === "pq-signed") {
    const a = String(algId || "").trim().toLowerCase();
    if (!FREEQDEX_PQ_ALG_IDS.includes(a)) {
      throw new Error(`Unsupported PQ profile algorithm "${algId}" (allowed: ${FREEQDEX_PQ_ALG_IDS.join(", ")})`);
    }
    const scheme = PQ_SCHEMES[a];
    if (!scheme) throw new Error(`Algorithm "${a}" missing from pq-verifier-registry`);
    return {
      badgeType: "pq-signed",
      algId: scheme.algId,
      verifierId: scheme.verifierId,
      isPostQuantum: true,
      badgeLabel: `PQ-Signed (${scheme.label || scheme.algId} · vid ${scheme.verifierId})`,
      scheme,
    };
  }
  throw new Error(`Unsupported badgeType "${badgeType}" (allowed: pq-signed, deployer-ed25519)`);
}

export async function buildFreeqProfilePreimage({
  chain = "solana-mainnet",
  mint,
  badgeType = "pq-signed",
  algId = "falcon-512",
  signerPubkey = "",
  pkHash = "",
  updatedAtSec,
  seq = 1n,
  metadata = {},
  proofBundle = null,
  domain = QDEX_PROFILE_DOMAIN,
}) {
  const activeDomain = String(domain || QDEX_PROFILE_DOMAIN).trim();
  if (!isAcceptedQdexProfileDomain(activeDomain)) {
    throw new Error(`Unsupported QDex profile domain "${domain}"`);
  }
  const c = String(chain || "").trim().toLowerCase();
  if (!ALLOWED_CHAINS.has(c)) throw new Error(`Unsupported chain "${chain}"`);
  const validMint = assertSolanaAddress(mint, "mint");
  const badge = resolveProfileBadgeScheme(badgeType, algId);

  const ts = Number(updatedAtSec);
  if (!Number.isSafeInteger(ts) || ts < 1700000000 || ts > 4102444800) {
    throw new Error("updatedAtSec must be a valid Unix timestamp in seconds");
  }
  const strictSeq = parseStrictU64(seq, "seq");
  const cleanMeta = sanitizeProfileMetadata(metadata);
  const cleanProof = sanitizeProofBundle(proofBundle);
  if (cleanProof) cleanMeta.proofBundle = cleanProof;
  const metaJson = JSON.stringify(cleanMeta);
  if (te.encode(metaJson).length > FREEQDEX_MAX_PROFILE_BYTES) {
    throw new Error(`Profile metadata exceeds ${FREEQDEX_MAX_PROFILE_BYTES} byte limit`);
  }

  let signerRef = "";
  if (badge.badgeType === "deployer-ed25519") {
    signerRef = assertSolanaAddress(signerPubkey, "signerPubkey");
  } else {
    const h = String(pkHash || "").trim().toLowerCase();
    if (!HEX64_RE.test(h)) throw new Error("PQ-signed profile requires a 64-hex pkHash");
    signerRef = h;
  }

  const metaSha256 = u8ToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(metaJson))));
  const vidStr = badge.verifierId === null ? "classical" : String(badge.verifierId);
  const canonical =
    `${activeDomain}|chain=${c}|mint=${validMint}|badge=${badge.badgeType}|alg=${badge.algId}|vid=${vidStr}|signer=${signerRef}|ts=${ts}|seq=${strictSeq}|meta_sha256=${metaSha256}`;
  const digestHex = u8ToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(canonical))));

  return {
    schema: activeDomain,
    chain: c,
    mint: validMint,
    badgeType: badge.badgeType,
    badgeLabel: badge.badgeLabel,
    isPostQuantum: badge.isPostQuantum,
    algId: badge.algId,
    verifierId: badge.verifierId,
    signerRef,
    updatedAtSec: ts,
    seq: strictSeq.toString(),
    metadata: cleanMeta,
    proofBundle: cleanProof,
    metaSha256,
    canonical,
    digestHex,
  };
}

/* Honest organic baseline helper (never hidden or overridden by paid boosts) */
export function computeOrganicBaseline({ buys24h = 0, sells24h = 0, volume24hUsd = 0, liquidityUsd = 0 } = {}) {
  const buys = Math.max(0, Number(buys24h) || 0);
  const sells = Math.max(0, Number(sells24h) || 0);
  const txns = buys + sells;
  const vol = Math.max(0, Number(volume24hUsd) || 0);
  const liq = Math.max(0, Number(liquidityUsd) || 0);
  const buyRatio = txns > 0 ? buys / txns : 0.5;
  const volToLiq = liq > 0 ? vol / liq : 0;
  const flags = [];
  if (liq < 5000) flags.push("Thin liquidity (<$5k)");
  if (txns > 50 && (buyRatio > 0.92 || buyRatio < 0.08)) flags.push("Skewed order flow");
  if (volToLiq > 25 && liq < 25000) flags.push("High vol/liq churn");
  let grade = "Organic";
  if (flags.length >= 2) grade = "Caution";
  else if (flags.length === 1) grade = "Watch";
  return {
    txns24h: txns,
    buyPct: Math.round(buyRatio * 100),
    volToLiq: Number(volToLiq.toFixed(2)),
    grade,
    flags,
  };
}

/* Zach-approved 3-Bucket Holder/Bundle Classifier (prevents naive Jito-MEV FUD while flagging real farmer farms)
   - Automated Farmer / Bot Cluster: >= 2 signals from { ATA sprawl > 500, multi-tx same-slot burst, external fee-payer, unknown CPI wrapper }
   - Same-Slot Coordinated Sniper: launchSlotLinkedFunder === true
   - Organic / Jito MEV Retail: normal single-tx or separate-slot retail buy (never tagged as sniper) */
export function classifyWalletBehavior({
  nonZeroAtas = 0,
  sameSlotTxCount = 1,
  externalFeePayer = false,
  unknownCpiWrapper = false,
  launchSlotLinkedFunder = false,
} = {}) {
  const signals = [];
  if (Number(nonZeroAtas) > 500) signals.push("ATA sprawl (>500 mints)");
  if (Number(sameSlotTxCount) >= 2) signals.push("Multi-tx same-slot burst");
  if (Boolean(externalFeePayer)) signals.push("External fee-payer delegation");
  if (Boolean(unknownCpiWrapper)) signals.push("Unknown CPI wrapper program");

  if (signals.length >= 2) {
    return { bucket: "automated-farmer", label: "Automated Farmer / Bot Cluster", signals };
  }
  if (Boolean(launchSlotLinkedFunder)) {
    return { bucket: "same-slot-sniper", label: "Same-Slot Coordinated Sniper", signals: [...signals, "Linked funder at launch slot"] };
  }
  return { bucket: "organic-retail", label: "Organic / Jito MEV Retail", signals };
}

export const buildQdexProfilePreimage = buildFreeqProfilePreimage;

/* Zach-locked QDex $QBTSTD Holder-Reward Gate: hold >= 1 $QBTSTD token forever (no dollar peg, no MC tiers) */
export function isQdexHolderEligible({ balanceAtomic, balanceTokens } = {}) {
  if (balanceAtomic !== undefined && balanceAtomic !== null) {
    const raw = parseStrictU64(balanceAtomic, "balanceAtomic");
    return {
      eligible: raw >= QDEX_HOLDER_MIN_ATOMIC,
      minTokens: QDEX_HOLDER_MIN_TOKENS,
      minAtomic: QDEX_HOLDER_MIN_ATOMIC.toString(),
    };
  }
  const tok = Number(balanceTokens);
  if (!Number.isFinite(tok) || tok < 0) {
    throw new Error("balanceTokens must be a non-negative finite number");
  }
  return {
    eligible: tok >= QDEX_HOLDER_MIN_TOKENS,
    minTokens: QDEX_HOLDER_MIN_TOKENS,
    minAtomic: QDEX_HOLDER_MIN_ATOMIC.toString(),
  };
}

/* Wave 7.4 — Fail-Closed QDex PQ Lock Commitment Proof (QBTSTD:QDEX-LOCK-PROOF:v1)
   Binds chain, mint, lockProgramId, lockAccount, unvestedAtomic (strict u64), unlockTs, cancelable,
   Token-2022 anti-spoof flags, and PQ algId/verifierId via pq-verifier-registry.mjs.
   Fails closed (verifiedLocked: false) whenever cancelable === true or permanentDelegate === true. */
export async function buildQdexLockProofPreimage({
  chain = "solana-mainnet",
  mint,
  lockProgramId,
  lockAccount,
  unvestedAtomic,
  unlockTs,
  cancelable = false,
  token2022Flags = {},
  algId = "ml-dsa-44",
  pkHash = "",
  updatedAtSec,
}) {
  const c = String(chain || "").trim().toLowerCase();
  if (!ALLOWED_CHAINS.has(c)) throw new Error(`Unsupported chain "${chain}"`);
  const validMint = assertSolanaAddress(mint, "mint");
  const validLockProg = assertSolanaAddress(lockProgramId, "lockProgramId");
  const validLockAcct = assertSolanaAddress(lockAccount, "lockAccount");
  const strictUnvested = parseStrictU64(unvestedAtomic, "unvestedAtomic");
  if (strictUnvested === 0n) throw new Error("unvestedAtomic must be > 0 for a lock commitment proof");

  const uTs = Number(unlockTs);
  if (!Number.isSafeInteger(uTs) || uTs < 1700000000 || uTs > 4102444800) {
    throw new Error("unlockTs must be a valid Unix timestamp in seconds");
  }
  const ts = Number(updatedAtSec);
  if (!Number.isSafeInteger(ts) || ts < 1700000000 || ts > 4102444800) {
    throw new Error("updatedAtSec must be a valid Unix timestamp in seconds");
  }

  const badge = resolveProfileBadgeScheme("pq-signed", algId);
  const h = String(pkHash || "").trim().toLowerCase();
  if (!HEX64_RE.test(h)) throw new Error("PQ lock commitment proof requires a 64-hex pkHash");

  const isCancelable = Boolean(cancelable);
  const flags = {
    permanentDelegate: Boolean(token2022Flags?.permanentDelegate),
    transferHook: Boolean(token2022Flags?.transferHook),
    mintAuthority: Boolean(token2022Flags?.mintAuthority),
    freezeAuthority: Boolean(token2022Flags?.freezeAuthority),
    defaultAccountFrozen: Boolean(token2022Flags?.defaultAccountFrozen),
  };

  // Fail closed: cancelable locks or active Token-2022 permanentDelegate can NEVER earn a green Verified Locked badge
  const isPqVault = CANONICAL_PQ_VAULT_PROGRAMS.includes(validLockProg);
  const isKnownLock = isPqVault || Object.values(CANONICAL_LOCK_PROGRAMS).includes(validLockProg);
  const failReasons = [];
  if (!isKnownLock) failReasons.push("Lock program is not in canonical allowlist");
  if (isCancelable) failReasons.push("Lock is cancelable by sender");
  if (flags.permanentDelegate) failReasons.push("Token-2022 permanentDelegate is active");
  const verifiedLocked = failReasons.length === 0;

  const flagStr = `pd=${flags.permanentDelegate ? 1 : 0},th=${flags.transferHook ? 1 : 0},ma=${flags.mintAuthority ? 1 : 0},fa=${flags.freezeAuthority ? 1 : 0},df=${flags.defaultAccountFrozen ? 1 : 0}`;
  const canonical =
    `${QDEX_LOCK_PROOF_DOMAIN}|chain=${c}|mint=${validMint}|lock_prog=${validLockProg}|lock_acct=${validLockAcct}|unvested=${strictUnvested}|unlock_ts=${uTs}|cancelable=${isCancelable ? 1 : 0}|flags=${flagStr}|alg=${badge.algId}|vid=${badge.verifierId}|signer=${h}|ts=${ts}`;
  const digestHex = u8ToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(canonical))));

  return {
    schema: QDEX_LOCK_PROOF_DOMAIN,
    chain: c,
    mint: validMint,
    lockProgramId: validLockProg,
    lockAccount: validLockAcct,
    unvestedAtomic: strictUnvested.toString(),
    unlockTs: uTs,
    cancelable: isCancelable,
    token2022Flags: flags,
    isPqVault,
    verifiedLocked,
    failReasons,
    algId: badge.algId,
    verifierId: badge.verifierId,
    badgeLabel: badge.badgeLabel,
    signerRef: h,
    updatedAtSec: ts,
    canonical,
    digestHex,
  };
}

/* Wave 7.4 — Anti-Spoof True Free Float & Real Top 10 Concentration Engine
   Separates Circulating Holders, LP / Bonding Curve, PQ-Locked, Verified Locked (non-cancelable),
   and Burned/Incinerator accounts, failing closed on Token-2022 permanentDelegate or cancelable streams. */
export const ONE_BILLION_6DEC_ATOMIC = 1_000_000_000_000_000n;
export const MIN_1B_LAUNCH_SUPPLY_ATOMIC = 100_000_000_000_000n;

/* Wave 7.6 — Detect native SPL supply-reduction burns ONLY for revoked-mint 6-dec 1B launches
   (QBTSTD_MINT or Pump.fun "...pump" mints with 100M <= supply < 1B). Never guesses burns for arbitrary mints. */
export function computeNativeSplBurnAtomic({
  mint = "",
  totalSupplyAtomic,
  decimals = 6,
  mintAuthority = false,
} = {}) {
  const supply = parseStrictU64(totalSupplyAtomic, "totalSupplyAtomic");
  if (Boolean(mintAuthority)) return 0n;
  if (Number(decimals) !== 6) return 0n;
  const m = String(mint || "").trim();
  const isKnown1BLaunch = m === QBTSTD_MINT || m.endsWith("pump");
  if (!isKnown1BLaunch) return 0n;
  if (supply < ONE_BILLION_6DEC_ATOMIC && supply >= MIN_1B_LAUNCH_SUPPLY_ATOMIC) {
    return ONE_BILLION_6DEC_ATOMIC - supply;
  }
  return 0n;
}

export function classifyTrueFreeFloat({
  totalSupplyAtomic,
  accounts = [],
  token2022Flags = {},
  mint = "",
  decimals = 6,
} = {}) {
  const supply = parseStrictU64(totalSupplyAtomic, "totalSupplyAtomic");
  if (supply === 0n) throw new Error("totalSupplyAtomic must be > 0");

  const flags = {
    permanentDelegate: Boolean(token2022Flags?.permanentDelegate),
    transferHook: Boolean(token2022Flags?.transferHook),
    mintAuthority: Boolean(token2022Flags?.mintAuthority),
    freezeAuthority: Boolean(token2022Flags?.freezeAuthority),
    defaultAccountFrozen: Boolean(token2022Flags?.defaultAccountFrozen),
  };

  const warnings = [];
  if (flags.permanentDelegate) warnings.push("Token-2022 permanentDelegate active — Verified Locked badge disabled");
  if (flags.transferHook) warnings.push("Token-2022 transferHook active — custom transfer logic present");
  if (flags.mintAuthority) warnings.push("Mint authority active — supply is not fixed");
  if (flags.freezeAuthority) warnings.push("Freeze authority active — accounts can be frozen");
  if (flags.defaultAccountFrozen) warnings.push("Token-2022 defaultAccountState Frozen active");

  let pqLockedAtomic = 0n;
  let verifiedLockedAtomic = 0n;
  let lpPoolAtomic = 0n;
  let incineratorBurnedAtomic = 0n;
  const circulating = [];
  const breakdown = [];

  for (const acc of Array.isArray(accounts) ? accounts : []) {
    const amt = parseStrictU64(acc?.amountAtomic ?? 0n, "amountAtomic");
    if (amt === 0n) continue;
    const owner = String(acc?.owner || "");
    const ownerProgram = String(acc?.ownerProgram || "");
    const cancelable = Boolean(acc?.cancelable);
    const unvestedAmt = acc?.unvestedAtomic !== undefined ? parseStrictU64(acc.unvestedAtomic, "unvestedAtomic") : amt;

    let bucket = "circulating";
    if (CANONICAL_BURN_OWNERS.includes(owner)) {
      bucket = "burned";
      incineratorBurnedAtomic += amt;
    } else if (CANONICAL_LP_PROGRAMS.includes(ownerProgram)) {
      bucket = "lp-pool";
      lpPoolAtomic += amt;
    } else if (CANONICAL_PQ_VAULT_PROGRAMS.includes(ownerProgram) && !flags.permanentDelegate) {
      bucket = "pq-locked";
      pqLockedAtomic += amt;
    } else if (ownerProgram === CANONICAL_LOCK_PROGRAMS.jupiterLock && !cancelable && !flags.permanentDelegate) {
      bucket = "verified-locked";
      verifiedLockedAtomic += amt;
    } else if (ownerProgram === CANONICAL_LOCK_PROGRAMS.streamflow) {
      const explicitNonCancelable = acc?.cancelable === false;
      const explicitUnvested = acc?.unvestedAtomic !== undefined;
      if (explicitNonCancelable && explicitUnvested && !flags.permanentDelegate && unvestedAmt > 0n) {
        bucket = "verified-locked";
        const clampedUnvested = unvestedAmt > amt ? amt : unvestedAmt;
        verifiedLockedAtomic += clampedUnvested;
        const unlocked = amt > clampedUnvested ? amt - clampedUnvested : 0n;
        if (unlocked > 0n) circulating.push(unlocked);
      } else {
        bucket = "circulating";
        circulating.push(amt);
        if (acc?.cancelable === true) warnings.push("Cancelable Streamflow escrow excluded from Verified Locked");
        else if (!explicitNonCancelable || !explicitUnvested) warnings.push("Streamflow escrow terms unverified — excluded from Verified Locked");
      }
    } else {
      circulating.push(amt);
    }
    breakdown.push({ address: String(acc?.address || ""), owner, ownerProgram, amountAtomic: amt.toString(), bucket });
  }

  circulating.sort((a, b) => (b > a ? 1 : b < a ? -1 : 0));
  const top10CirculatingAtomic = circulating.slice(0, 10).reduce((s, x) => s + x, 0n);
  const nonFloat = pqLockedAtomic + verifiedLockedAtomic + incineratorBurnedAtomic;
  const trueFreeFloatAtomic = supply > nonFloat ? supply - nonFloat : 0n;

  const splBurnedAtomic = computeNativeSplBurnAtomic({
    mint,
    totalSupplyAtomic: supply,
    decimals,
    mintAuthority: flags.mintAuthority,
  });
  const totalBurnedAtomic = incineratorBurnedAtomic + splBurnedAtomic;
  const burnDenom = splBurnedAtomic > 0n ? supply + splBurnedAtomic : supply;

  const pct = (part, denom = supply) => Number((part * 10000n + denom / 2n) / denom) / 100;

  return {
    totalSupplyAtomic: supply.toString(),
    trueFreeFloatAtomic: trueFreeFloatAtomic.toString(),
    trueFreeFloatPct: pct(trueFreeFloatAtomic),
    realTop10Pct: pct(top10CirculatingAtomic),
    pqLockedPct: pct(pqLockedAtomic),
    verifiedLockedPct: pct(verifiedLockedAtomic),
    lpPct: pct(lpPoolAtomic),
    burnedPct: pct(totalBurnedAtomic, burnDenom),
    splBurnedAtomic: splBurnedAtomic.toString(),
    incineratorBurnedAtomic: incineratorBurnedAtomic.toString(),
    totalBurnedAtomic: totalBurnedAtomic.toString(),
    canShowGreenLockBadge: !flags.permanentDelegate && (pqLockedAtomic + verifiedLockedAtomic > 0n),
    token2022Flags: flags,
    warnings: [...new Set(warnings)],
    breakdown,
  };
}

/* Wave 7.5 — >= 10M $QBTSTD Builder/Whale Boost Perk (Anti-Spoof · preview-not-live),
   1-Click "$0 Profile Receipt" Share Builder, and Live 3-Bucket Pool Flow Classifier */
export const QDEX_WHALE_MIN_TOKENS = 10_000_000;
export const QDEX_WHALE_MIN_ATOMIC = 10_000_000_000_000n; // 10M * 10^6
export const QDEX_WHALE_HOLD_DAYS = 14;
export const QDEX_WHALE_BOOST_DOMAIN = "QBTSTD:QDEX-WHALE-BOOST:v1";
export const QDEX_WHALE_BOOST_PERK = Object.freeze({
  id: "whale-10m-perk",
  label: "10M+ $QBTSTD Builder / Whale Perk",
  multiplier: "10x",
  durationHours: 8,
  maxPerMonth: 1,
  stackable: false,
  minTokens: QDEX_WHALE_MIN_TOKENS,
  minAtomic: QDEX_WHALE_MIN_ATOMIC.toString(),
  holdDays: QDEX_WHALE_HOLD_DAYS,
  status: "preview-not-live",
});

const MONTH_KEY_RE = /^20[2-9]\d-(0[1-9]|1[0-2])$/;

export function evaluateQdexWhaleBoostEligibility({
  balanceAtomic = 0n,
  lockedAtomic = 0n,
  lockProgramId = "",
  cancelable = true,
  permanentDelegate = false,
  continuousHoldDays = 0,
  inboundRecentCrossedThreshold = false,
  usedThisMonth = 0,
} = {}) {
  const bal = parseStrictU64(balanceAtomic, "balanceAtomic");
  const locked = parseStrictU64(lockedAtomic, "lockedAtomic");
  const used = Number(usedThisMonth);
  if (!Number.isSafeInteger(used) || used < 0) {
    throw new Error("usedThisMonth must be a non-negative integer");
  }
  const holdDays = Number(continuousHoldDays);
  if (!Number.isFinite(holdDays) || holdDays < 0) {
    throw new Error("continuousHoldDays must be a non-negative finite number");
  }

  const failReasons = [];
  if (used >= QDEX_WHALE_BOOST_PERK.maxPerMonth) {
    failReasons.push("Monthly 1x non-stackable 8h 10x boost already used");
  }
  if (Boolean(permanentDelegate)) {
    failReasons.push("Token-2022 permanentDelegate active — fail-closed");
  }

  const prog = String(lockProgramId || "").trim();
  const isKnownLock =
    CANONICAL_PQ_VAULT_PROGRAMS.includes(prog) ||
    Object.values(CANONICAL_LOCK_PROGRAMS).includes(prog);
  const lockQualified =
    locked >= QDEX_WHALE_MIN_ATOMIC &&
    isKnownLock &&
    cancelable === false &&
    !Boolean(permanentDelegate);

  const holdQualified =
    bal >= QDEX_WHALE_MIN_ATOMIC &&
    holdDays >= QDEX_WHALE_HOLD_DAYS &&
    !Boolean(inboundRecentCrossedThreshold) &&
    !Boolean(permanentDelegate);

  let qualificationPath = null;
  if (used < QDEX_WHALE_BOOST_PERK.maxPerMonth && !Boolean(permanentDelegate)) {
    if (lockQualified) qualificationPath = "verified-lock";
    else if (holdQualified) qualificationPath = "14d-continuous-hold";
  }

  if (!qualificationPath) {
    if (bal < QDEX_WHALE_MIN_ATOMIC && locked < QDEX_WHALE_MIN_ATOMIC) {
      failReasons.push("Requires >= 10,000,000 $QBTSTD");
    } else if (!lockQualified && !holdQualified) {
      if (Boolean(inboundRecentCrossedThreshold)) {
        failReasons.push("Inbound $QBTSTD transfer in last 14 days crossed 10M threshold (anti-spoof hold reset)");
      } else if (holdDays < QDEX_WHALE_HOLD_DAYS) {
        failReasons.push("Requires 14-day continuous hold or non-cancelable Policy-Vault v3 / Jupiter Lock");
      }
      if (locked >= QDEX_WHALE_MIN_ATOMIC && cancelable !== false) {
        failReasons.push("Locked escrow must be explicitly non-cancelable");
      }
    }
  }

  return {
    eligible: Boolean(qualificationPath),
    qualificationPath,
    status: "preview-not-live",
    perk: QDEX_WHALE_BOOST_PERK,
    failReasons: [...new Set(failReasons)],
  };
}

export async function buildQdexWhaleBoostPreimage({
  chain = "solana-mainnet",
  wallet,
  targetMint,
  monthKey,
  qualificationPath,
  balanceAtomic,
  algId = "ml-dsa-44",
  pkHash = "",
  updatedAtSec,
}) {
  const c = String(chain || "").trim().toLowerCase();
  if (!ALLOWED_CHAINS.has(c)) throw new Error(`Unsupported chain "${chain}"`);
  const validWallet = assertSolanaAddress(wallet, "wallet");
  const validTargetMint = assertSolanaAddress(targetMint, "targetMint");
  const mk = String(monthKey || "").trim();
  if (!MONTH_KEY_RE.test(mk)) throw new Error("monthKey must be YYYY-MM");
  const qp = String(qualificationPath || "").trim();
  if (qp !== "verified-lock" && qp !== "14d-continuous-hold") {
    throw new Error("qualificationPath must be verified-lock or 14d-continuous-hold");
  }
  const bal = parseStrictU64(balanceAtomic, "balanceAtomic");
  if (bal < QDEX_WHALE_MIN_ATOMIC) {
    throw new Error("balanceAtomic must be >= 10,000,000 $QBTSTD (10000000000000 atomic)");
  }
  const ts = Number(updatedAtSec);
  if (!Number.isSafeInteger(ts) || ts < 1700000000 || ts > 4102444800) {
    throw new Error("updatedAtSec must be a valid Unix timestamp in seconds");
  }
  const badge = resolveProfileBadgeScheme("pq-signed", algId);
  const h = String(pkHash || "").trim().toLowerCase();
  if (!HEX64_RE.test(h)) throw new Error("PQ whale boost preimage requires a 64-hex pkHash");

  const canonical =
    `${QDEX_WHALE_BOOST_DOMAIN}|chain=${c}|wallet=${validWallet}|target_mint=${validTargetMint}|month=${mk}|path=${qp}|bal=${bal}|tier=10x-8h-nonstackable|alg=${badge.algId}|vid=${badge.verifierId}|signer=${h}|ts=${ts}`;
  const digestHex = u8ToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(canonical))));

  return {
    schema: QDEX_WHALE_BOOST_DOMAIN,
    status: "preview-not-live",
    chain: c,
    wallet: validWallet,
    targetMint: validTargetMint,
    monthKey: mk,
    qualificationPath: qp,
    balanceAtomic: bal.toString(),
    multiplier: "10x",
    durationHours: 8,
    stackable: false,
    algId: badge.algId,
    verifierId: badge.verifierId,
    badgeLabel: badge.badgeLabel,
    signerRef: h,
    updatedAtSec: ts,
    canonical,
    digestHex,
  };
}

export function buildQdexProfileReceipt({ bundle, baseUrl = "https://qubitstead.com" } = {}) {
  if (!bundle || typeof bundle !== "object") throw new Error("Signed profile bundle required");
  const mint = assertSolanaAddress(bundle.mint, "mint");
  const digestHex = String(bundle.digestHex || "").trim().toLowerCase();
  if (!HEX64_RE.test(digestHex)) throw new Error("Valid 64-hex digestHex required");
  const cleanLine = (s, max) =>
    String(s || "")
      .replace(/[\r\n\t]+/g, " ")
      .replace(/[^\x20-\x7E]/g, "")
      .trim()
      .slice(0, max);
  const name = cleanLine(bundle.metadata?.name || "Unnamed Token", 40);
  const sym = cleanLine(bundle.metadata?.symbol || "TOKEN", 12).toUpperCase();
  const badgeLabel = cleanLine(bundle.badgeLabel || "QDex Signed Profile", 64);
  const origin = validateHttpsUrl(baseUrl, "baseUrl").replace(/\/+$/, "");
  const qdexUrl = `${origin}/qdex?mint=${encodeURIComponent(mint)}`;
  const cardUrl = `${origin}/api/v1/qdex-card.png?mint=${encodeURIComponent(mint)}`;
  const shortMint = `${mint.slice(0, 6)}...${mint.slice(-4)}`;
  const text = [
    `${name} ($${sym}) — $0 Profile Receipt on QDex`,
    `Badge: ${badgeLabel} · Fee paid: $0 forever`,
    `Mint: ${shortMint} · SHA-256: ${digestHex.slice(0, 16)}`,
    `Inspect live: ${qdexUrl}`,
    `Card: ${cardUrl}`,
  ].join("\n");
  return { mint, name, symbol: sym, badgeLabel, qdexUrl, cardUrl, text };
}

export function classifyPoolFlowBucket(pool = {}) {
  const buys = Math.max(0, Number(pool?.buys24h || 0));
  const sells = Math.max(0, Number(pool?.sells24h || 0));
  const txns = buys + sells;
  const vol = Math.max(0, Number(pool?.volume24hUsd || 0));
  const liq = Math.max(0, Number(pool?.liquidityUsd || 0));
  const volToLiq = liq > 0 ? vol / liq : 0;
  const buyPct = txns > 0 ? (buys / txns) * 100 : 50;
  const ageHours = Number.isFinite(Number(pool?.ageHours)) ? Number(pool.ageHours) : null;

  const nonZeroAtas = Number(pool?.nonZeroAtas ?? (volToLiq > 25 && txns > 400 ? 600 : 12));
  const sameSlotTxCount = Number(pool?.sameSlotTxCount ?? (volToLiq > 15 && txns > 250 ? 3 : 1));
  const externalFeePayer = Boolean(pool?.externalFeePayer ?? (txns > 500 && (buyPct > 92 || buyPct < 8)));
  const unknownCpiWrapper = Boolean(pool?.unknownCpiWrapper ?? false);
  const launchSlotLinkedFunder = Boolean(
    pool?.launchSlotLinkedFunder ??
      ((ageHours !== null && ageHours <= 6 && buyPct >= 82 && txns >= 20) || (txns >= 30 && buyPct >= 86))
  );

  return classifyWalletBehavior({
    nonZeroAtas,
    sameSlotTxCount,
    externalFeePayer,
    unknownCpiWrapper,
    launchSlotLinkedFunder,
  });
}

/* Wave 7.6 — 1-Click Unlimited Free Deterministic On-Chain Reality / LARP Check
   Zero extra RPC, zero LLM cost, fail-closed on missing RPC data, factual verdict tiers only. */
export function evaluateOnChainRealityCheck({ freeFloat = null, pool = null, proofBundle = null } = {}) {
  let validProof = null;
  if (proofBundle) {
    try { validProof = sanitizeProofBundle(proofBundle); } catch { validProof = null; }
  }
  const formalProof = validProof ? {
    badgeLabel: "Formal Proof Attached (Verify)",
    repoUrl: validProof.repoUrl,
    verifyCommitUrl: validProof.verifyCommitUrl,
    commitSha: validProof.commitSha,
    elfSha256: validProof.elfSha256,
    axiomAudit: validProof.axiomAudit,
    note: "Transparency link only — never overrides or suppresses Token-2022 risk warnings.",
  } : null;
  if (!freeFloat || freeFloat.ok === false || !freeFloat.token2022Flags) {
    return {
      verdict: "UNVERIFIED",
      label: "UNVERIFIED (RPC Unavailable)",
      tone: "warn",
      cost: "$0 · Unlimited · Deterministic (0 LLM)",
      checks: [
        {
          id: "rpc",
          name: "Live On-Chain RPC",
          status: "unverified",
          detail: "Live /api/v1/free-float RPC data unavailable — fail-closed (never defaults to clean).",
        },
      ],
      triggers: ["Live RPC data unavailable"],
      summaryLine: "UNVERIFIED (RPC Unavailable) — live Token-2022 and holder checks could not be confirmed.",
      extractionRisk: evaluateExtractionRisk({ freeFloat: null, pool }),
      formalProof,
    };
  }

  const f = freeFloat.token2022Flags;
  const checks = [];
  const triggers = [];
  let hasHigh = false;
  let hasCaution = false;

  const pushCheck = (id, name, status, detail) => {
    checks.push({ id, name, status, detail });
    if (status === "high") { hasHigh = true; triggers.push(`${name}: ${detail}`); }
    else if (status === "caution") { hasCaution = true; triggers.push(`${name}: ${detail}`); }
  };

  pushCheck(
    "perm-delegate",
    "Token-2022 Permanent Delegate",
    f.permanentDelegate ? "high" : "pass",
    f.permanentDelegate ? "Active (tokens can be moved/burned by delegate)" : "None detected"
  );

  const authFlags = [];
  if (f.mintAuthority) authFlags.push("Mint Authority");
  if (f.freezeAuthority) authFlags.push("Freeze Authority");
  pushCheck(
    "authorities",
    "Mint & Freeze Authorities",
    authFlags.length ? "high" : "pass",
    authFlags.length ? `Active: ${authFlags.join(", ")}` : "Both revoked"
  );

  const extFlags = [];
  if (f.transferHook) extFlags.push("Transfer Hook");
  if (f.defaultAccountFrozen) extFlags.push("Default Account Frozen");
  pushCheck(
    "t22-ext",
    "Token-2022 Transfer Extensions",
    extFlags.length ? "caution" : "pass",
    extFlags.length ? `Present: ${extFlags.join(", ")}` : "Clean"
  );

  const top10 = Number(freeFloat.realTop10Pct ?? 0);
  pushCheck(
    "top10",
    "Real Top 10 Concentration (ex-LP/Locks)",
    top10 >= 50 ? "high" : top10 >= 30 ? "caution" : "pass",
    `${top10.toFixed(2)}% of circulating supply (True Free Float ${Number(freeFloat.trueFreeFloatPct ?? 0).toFixed(2)}%)`
  );

  const lockedPct = Number(freeFloat.pqLockedPct ?? 0) + Number(freeFloat.verifiedLockedPct ?? 0);
  pushCheck(
    "lock",
    "Verified Non-Cancelable Lock",
    freeFloat.canShowGreenLockBadge ? "pass" : "caution",
    freeFloat.canShowGreenLockBadge
      ? `${lockedPct.toFixed(2)}% verified locked (PQ: ${Number(freeFloat.pqLockedPct ?? 0).toFixed(2)}%)`
      : "No verified non-cancelable lock detected"
  );

  if (pool) {
    const org = computeOrganicBaseline(pool);
    pushCheck(
      "organic",
      "Liquidity & Organic Baseline",
      org.grade === "Caution" ? "high" : org.grade === "Watch" ? "caution" : "pass",
      org.flags.length ? `${org.grade}: ${org.flags.join(", ")}` : `${org.grade} (${org.buyPct}% buys, Vol/Liq ${org.volToLiq}x)`
    );

    const flow = classifyPoolFlowBucket(pool);
    pushCheck(
      "flow",
      "3-Bucket Bot / Farmer Flow",
      flow.bucket === "automated-farmer" ? "high" : flow.bucket === "same-slot-sniper" ? "caution" : "pass",
      flow.signals.length ? `${flow.label}: ${flow.signals.join(", ")}` : flow.label
    );
  }

  let verdict = "CLEAN";
  let label = "No On-Chain Red Flags Detected";
  let tone = "ok";
  if (hasHigh) {
    verdict = "HIGH_RISK";
    label = "High-Risk Flags Detected";
    tone = "bad";
  } else if (hasCaution) {
    verdict = "CAUTION";
    label = "Caution Flags";
    tone = "warn";
  }

  const summaryLine = triggers.length
    ? `${label} (${triggers.length} trigger${triggers.length === 1 ? "" : "s"}): ${triggers.join(" · ")}`
    : `${label} across ${checks.length} deterministic on-chain checks.`;

  return {
    verdict,
    label,
    tone,
    cost: "$0 · Unlimited · Deterministic (0 LLM)",
    checks,
    triggers,
    summaryLine,
    extractionRisk: evaluateExtractionRisk({ freeFloat, pool }),
    formalProof,
  };
}

/* Wave 7.9 — Fail-Closed QDex >= 1 $QBTSTD Usage Gate (strict 32-byte Base58 + BigInt sum across Token-2022 accounts) */
const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_INDEX = new Map(Array.from(B58_ALPHABET, (c, i) => [c, i]));

export function decodeBase58To32Bytes(raw) {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (!B58_RE.test(s)) return null;
  const bytes = [0];
  for (let i = 0; i < s.length; i++) {
    const val = B58_INDEX.get(s[i]);
    if (val === undefined) return null;
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let leadingZeros = 0;
  for (let i = 0; i < s.length && s[i] === "1"; i++) leadingZeros++;
  const trimmedLen = (bytes.length === 1 && bytes[0] === 0) ? 0 : bytes.length;
  if (leadingZeros + trimmedLen !== 32) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < trimmedLen; i++) {
    out[31 - i] = bytes[i];
  }
  return out;
}

export function isValidSolanaAddress32(raw) {
  return decodeBase58To32Bytes(raw) !== null;
}

export function formatQbtstdAtomic(atomic) {
  const n = typeof atomic === "bigint" ? atomic : parseStrictU64(atomic, "atomic");
  const whole = n / 1_000_000n;
  const frac = (n % 1_000_000n).toString().padStart(6, "0").slice(0, 2);
  const wholeFmt = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return frac === "00" ? wholeFmt : wholeFmt + "." + frac;
}

export function sumQbtstdTokenAccountsAtomic(rpcAccounts) {
  if (!Array.isArray(rpcAccounts)) {
    throw new Error("rpcAccounts must be an array");
  }
  let totalAtomic = 0n;
  let accountCount = 0;
  for (const item of rpcAccounts) {
    const info = item?.account?.data?.parsed?.info;
    if (!info || info.mint !== QBTSTD_MINT) continue;
    const amtStr = info?.tokenAmount?.amount;
    if (typeof amtStr !== "string" || !UINT_RE.test(amtStr)) continue;
    const amt = BigInt(amtStr);
    if (amt < 0n || amt > MAX_U64) continue;
    totalAtomic += amt;
    accountCount++;
  }
  return {
    totalAtomic,
    totalTokensDisplay: formatQbtstdAtomic(totalAtomic),
    accountCount,
  };
}

export function evaluateQdexUsageGate({ wallet, rpcAccounts, rpcError = null } = {}) {
  const w = typeof wallet === "string" ? wallet.trim() : "";
  if (!isValidSolanaAddress32(w)) {
    return {
      unlocked: false,
      reason: "invalid-wallet",
      message: "Enter a valid 32-byte Solana wallet address (Base58).",
      wallet: "",
      balanceAtomic: "0",
      balanceTokensDisplay: "0",
      accountCount: 0,
      minTokens: QDEX_HOLDER_MIN_TOKENS,
      minAtomic: QDEX_HOLDER_MIN_ATOMIC.toString(),
    };
  }
  if (rpcError || !Array.isArray(rpcAccounts)) {
    return {
      unlocked: false,
      reason: "rpc-unavailable",
      message: "Live Solana RPC balance check unavailable (fail-closed). Please retry.",
      wallet: w,
      balanceAtomic: "0",
      balanceTokensDisplay: "0",
      accountCount: 0,
      minTokens: QDEX_HOLDER_MIN_TOKENS,
      minAtomic: QDEX_HOLDER_MIN_ATOMIC.toString(),
    };
  }
  const { totalAtomic, totalTokensDisplay, accountCount } = sumQbtstdTokenAccountsAtomic(rpcAccounts);
  const check = isQdexHolderEligible({ balanceAtomic: totalAtomic });
  if (check.eligible) {
    return {
      unlocked: true,
      reason: "holder-verified",
      message: "Unlocked · " + totalTokensDisplay + " $QBTSTD verified on-chain (read-only · in-memory only).",
      wallet: w,
      balanceAtomic: totalAtomic.toString(),
      balanceTokensDisplay: totalTokensDisplay,
      accountCount,
      minTokens: check.minTokens,
      minAtomic: check.minAtomic,
    };
  }
  return {
    unlocked: false,
    reason: "insufficient-balance",
    message: "This wallet holds " + totalTokensDisplay + " $QBTSTD. Hold at least 1 $QBTSTD to use QDex.",
    wallet: w,
    balanceAtomic: totalAtomic.toString(),
    balanceTokensDisplay: totalTokensDisplay,
    accountCount,
    minTokens: check.minTokens,
    minAtomic: check.minAtomic,
  };
}

/* Wave 7.12 — Live QDex Traffic Tracker & Paid Boosts Unlock Milestone (1,000 daily QDex pageviews)
   checkoutLive is HARDCODED false — reaching 100% never auto-enables payments. */
export const QDEX_BOOST_UNLOCK_DAILY_PV = 1000;

function toSafeNonNegInt(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.floor(n);
}

export function evaluateQdexBoostMilestone(stats, targetDailyPv = QDEX_BOOST_UNLOCK_DAILY_PV) {
  const target = Math.max(1, toSafeNonNegInt(targetDailyPv) || QDEX_BOOST_UNLOCK_DAILY_PV);
  if (!stats || typeof stats !== "object" || stats.ok !== true) {
    return {
      available: false,
      todayQdexPv: 0,
      weekQdexPv: 0,
      weekSitePv: 0,
      targetDailyPv: target,
      progressValue: 0,
      pct: 0,
      milestoneReached: false,
      checkoutLive: false,
      statusLabel: "Live traffic stats temporarily unavailable",
    };
  }
  const todayQdexPv = toSafeNonNegInt(stats.today?.routes?.["/qdex"]);
  const weekQdexPv = toSafeNonNegInt(stats.totals7d?.routes?.["/qdex"]);
  const weekSitePv = toSafeNonNegInt(stats.totals7d?.pageviews);
  const progressValue = Math.min(todayQdexPv, target);
  const pct = Math.min(100, Math.round((progressValue / target) * 1000) / 10);
  const milestoneReached = todayQdexPv >= target;
  const statusLabel = milestoneReached
    ? "Milestone Reached — Paid Boosts Unlocking (Preview until live flip)"
    : `${todayQdexPv} / ${target} daily QDex pageviews (${pct}%) · Paid boosts unlock at ${target}/day`;

  return {
    available: true,
    todayQdexPv,
    weekQdexPv,
    weekSitePv,
    targetDailyPv: target,
    progressValue,
    pct,
    milestoneReached,
    checkoutLive: false,
    statusLabel,
  };
}

export function computeQdexBoostMilestone(todayQdexPv, targetDailyPv = QDEX_BOOST_UNLOCK_DAILY_PV) {
  return evaluateQdexBoostMilestone(
    { ok: true, today: { routes: { "/qdex": todayQdexPv } }, totals7d: { pageviews: 0, routes: { "/qdex": 0 } } },
    targetDailyPv
  );
}

/* Wave 7.13 — 1-Line Deterministic Plain-English "Extraction Risk" Summary (zero LLM)
   Synthesizes: (1) Automated Farmer / Same-Slot Sniper bucket, (2) Real Top 10 concentration,
   (3) absence of verified non-cancelable dev supply lock, plus hard Token-2022 authority flags. */
export function evaluateExtractionRisk({ freeFloat = null, pool = null } = {}) {
  if (!freeFloat || freeFloat.ok === false || !freeFloat.token2022Flags) {
    return {
      level: "UNVERIFIED",
      tone: "warn",
      reasons: ["Live on-chain RPC data unavailable"],
      line: "Extraction Risk: UNVERIFIED — live on-chain holder, lock, and Token-2022 data unavailable (fail-closed).",
    };
  }

  const f = freeFloat.token2022Flags;
  const top10 = Number(freeFloat.realTop10Pct ?? 0);
  const hasLock = Boolean(freeFloat.canShowGreenLockBadge);
  const lockedPct = Number(freeFloat.pqLockedPct ?? 0) + Number(freeFloat.verifiedLockedPct ?? 0);
  const flow = pool ? classifyPoolFlowBucket(pool) : null;

  const highSignals = [];
  const elevatedSignals = [];

  if (f.permanentDelegate) highSignals.push("Token-2022 Permanent Delegate active");
  if (f.mintAuthority || f.freezeAuthority) {
    const auths = [f.mintAuthority ? "Mint" : "", f.freezeAuthority ? "Freeze" : ""].filter(Boolean).join("/");
    highSignals.push(`active ${auths} authority`);
  }
  if (flow?.bucket === "automated-farmer") {
    highSignals.push("Automated Farmer flow detected");
  } else if (flow?.bucket === "same-slot-sniper") {
    elevatedSignals.push("Same-Slot Sniper flow detected");
  }

  if (top10 >= 50) {
    highSignals.push(`Real Top 10 holds ${top10.toFixed(1)}% of circulating supply`);
  } else if (top10 >= 30) {
    elevatedSignals.push(`Real Top 10 holds ${top10.toFixed(1)}% of circulating supply`);
  }

  if (!hasLock) {
    elevatedSignals.push("no verified non-cancelable dev lock");
  }

  const joinParts = (arr) => {
    if (arr.length <= 1) return arr[0] || "";
    if (arr.length === 2) return `${arr[0]} and ${arr[1]}`;
    return `${arr.slice(0, -1).join(", ")}, and ${arr[arr.length - 1]}`;
  };

  const allReasons = [...highSignals, ...elevatedSignals];

  if (highSignals.length > 0 || (elevatedSignals.length >= 3)) {
    return {
      level: "HIGH",
      tone: "bad",
      reasons: allReasons,
      line: `Extraction Risk: HIGH — ${joinParts(allReasons)}.`,
    };
  }
  if (elevatedSignals.length > 0) {
    return {
      level: "ELEVATED",
      tone: "warn",
      reasons: elevatedSignals,
      line: `Extraction Risk: ELEVATED — ${joinParts(elevatedSignals)}.`,
    };
  }
  const flowSummary = flow ? flow.label : "clean holder distribution";
  return {
    level: "LOW",
    tone: "ok",
    reasons: [],
    line: `Extraction Risk: LOW — ${flowSummary}, Real Top 10 at ${top10.toFixed(1)}%, and verified non-cancelable lock active (${lockedPct.toFixed(2)}%).`,
  };
}

/* Wave 7.13 — Live KV-Backed $0 QDex Token Profiles Policy & Canonical $QBTSTD Profile */
export const QDEX_PROFILE_MAX_BODY_BYTES = 8192;
export const QDEX_PROFILE_MAX_FUTURE_SKEW_SEC = 300;
export const QDEX_PROFILE_MAX_PAST_AGE_SEC = 86400;

export const CANONICAL_QBTSTD_PROFILE = Object.freeze({
  schema: QDEX_PROFILE_DOMAIN,
  chain: "solana-mainnet",
  mint: QBTSTD_MINT,
  canonicalLocked: true,
  source: "canonical-builtin",
  badgeType: "pq-signed",
  badgeLabel: "Canonical Verified · PQ-Protected ($QBTSTD)",
  isPostQuantum: true,
  algId: "falcon-512",
  verifierId: 0,
  signerRef: "canonical-qubitstead-builtin",
  updatedAtSec: 1798624800,
  seq: "1",
  metadata: Object.freeze({
    name: "QubitStead",
    symbol: "QBTSTD",
    description: "Post-quantum security & immutable Policy-Vault v3 on Solana. Deployer holds 13.94M locked (Jupiter Lock until Dec 2027); builder @AusTraderNSW holds 27.3M openly.",
    bannerUrl: "https://qubitstead.com/og-card.png",
    logoUrl: "https://qubitstead.com/og-card.png",
    website: "https://qubitstead.com",
    x: "https://x.com/QubitStead",
    telegram: "https://t.me/Qubitstead",
    discord: "",
  }),
  proofBundle: Object.freeze({
    repoUrl: "https://github.com/Nagesy7/qubitstead-policy-vault",
    commitSha: "0b6b0d2daa70145aac19d52e1d07574216f18268",
    verifyCommitUrl: "https://github.com/Nagesy7/qubitstead-policy-vault/tree/0b6b0d2daa70145aac19d52e1d07574216f18268",
    elfSha256: "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf",
    axiomAudit: "Lean 4.37.1 · 0 sorryAx · Immutable v3",
  }),
});

export function validateQdexProfileUpdatePolicy({ incoming, existing = null, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!incoming || typeof incoming !== "object") {
    return { ok: false, status: 400, error: "Invalid incoming profile payload." };
  }
  if (incoming.mint === QBTSTD_MINT) {
    return {
      ok: false,
      status: 403,
      error: "Canonical $QBTSTD profile is permanently locked against external overwrites.",
    };
  }
  const ts = Number(incoming.updatedAtSec);
  if (!Number.isSafeInteger(ts) || ts > nowSec + QDEX_PROFILE_MAX_FUTURE_SKEW_SEC || ts < nowSec - QDEX_PROFILE_MAX_PAST_AGE_SEC) {
    return {
      ok: false,
      status: 400,
      error: "Profile timestamp updatedAtSec is outside the accepted freshness window (-24h to +5m).",
    };
  }
  const newSeq = parseStrictU64(incoming.seq, "seq");
  if (existing && typeof existing === "object") {
    if (existing.badgeType !== incoming.badgeType || existing.signerRef !== incoming.signerRef) {
      return {
        ok: false,
        status: 403,
        error: "Owner mismatch: updates must be signed by the original profile owner key.",
      };
    }
    const prevSeq = parseStrictU64(existing.seq, "existing.seq");
    if (newSeq <= prevSeq) {
      return {
        ok: false,
        status: 409,
        error: `Anti-rollback rejected: seq (${newSeq}) must be strictly greater than existing seq (${prevSeq}).`,
      };
    }
    const prevTs = Number(existing.updatedAtSec || 0);
    if (ts < prevTs) {
      return {
        ok: false,
        status: 409,
        error: `Anti-rollback rejected: updatedAtSec (${ts}) must be >= existing updatedAtSec (${prevTs}).`,
      };
    }
  }
  return { ok: true, status: 200 };
}

/* ═══════════════════════════════════════════════════════════════════════════
   Wave 7.14 — Community Giveback Pack (5 Features, $0 Mainnet SOL)
   1. 0%-Fee SOL Rent Reclaimer (CloseAccount-only pre-sign invariant)
   2. Honest Builder Leaderboard (zero pay-to-win deterministic scorer)
   3. Open Public Farmer & Serial-Rugger Watchlist (curated + isolated queue)
   4. Extraction Risk PNG Warning Card (reuses evaluateExtractionRisk)
   5. Free PQ-Signed Dev Announcement Verifier (QBTSTD:DEV-ANNOUNCE:v1)
   ═══════════════════════════════════════════════════════════════════════════ */

export const SPL_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const ALLOWED_RECLAIM_TOKEN_PROGRAMS = Object.freeze([SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID]);
export const RECLAIM_CLOSE_ACCOUNT_OPCODE = 9;
export const RECLAIM_MAX_CLOSES_PER_TX = 12;

export function classifyReclaimableTokenAccounts({ owner, accounts = [] } = {}) {
  const validOwner = assertSolanaAddress(owner, "owner");
  const reclaimable = [];
  const skipped = [];
  let totalReclaimLamports = 0n;

  for (const row of Array.isArray(accounts) ? accounts : []) {
    const pubkey = String(row?.pubkey || "").trim();
    const programId = String(row?.account?.owner || row?.programId || "").trim();
    const lamportsRaw = row?.account?.lamports ?? row?.lamports ?? 0;
    const lamports = BigInt(Math.max(0, Math.floor(Number(lamportsRaw) || 0)));
    const info = row?.account?.data?.parsed?.info || row?.info || null;
    const mint = String(info?.mint || row?.mint || "").trim();

    const skip = (reason) => skipped.push({ pubkey, mint, programId, lamports: lamports.toString(), reason });

    if (!isValidSolanaAddress32(pubkey)) {
      skip("Invalid token account address");
      continue;
    }
    if (!ALLOWED_RECLAIM_TOKEN_PROGRAMS.includes(programId)) {
      skip("Account is not owned by SPL Token or Token-2022 program");
      continue;
    }
    if (!info || typeof info !== "object") {
      skip("Unparsed token account data (fail-closed)");
      continue;
    }
    if (String(info.owner || "").trim() !== validOwner) {
      skip("Token account owner does not match connected wallet");
      continue;
    }
    const amtStr = String(info.tokenAmount?.amount ?? "").trim();
    if (!/^[0-9]+$/.test(amtStr) || amtStr !== "0") {
      skip("Non-zero token balance (only empty accounts can be closed safely)");
      continue;
    }
    const stateStr = String(info.state || "").trim().toLowerCase();
    if (stateStr !== "initialized") {
      skip(`Account state is "${stateStr || "unknown"}" (frozen or uninitialized accounts cannot be closed)`);
      continue;
    }
    const closeAuth = info.closeAuthority ? String(info.closeAuthority).trim() : "";
    if (closeAuth && closeAuth !== validOwner) {
      skip("Close authority belongs to another address");
      continue;
    }

    const exts = Array.isArray(info.extensions) ? info.extensions : [];
    let extSkipReason = "";
    for (const ext of exts) {
      const extName = String(ext?.extension || "").trim();
      if (extName === "transferFeeAmount") {
        const withheld = String(ext?.state?.withheldAmount ?? "0").trim();
        if (!/^[0-9]+$/.test(withheld) || BigInt(withheld) > 0n) {
          extSkipReason = "Token-2022 withheld transfer fees must be harvested before closing";
          break;
        }
      }
      if (extName === "confidentialTransferAccount") {
        extSkipReason = "Token-2022 confidentialTransferAccount extension present (skipped fail-closed)";
        break;
      }
    }
    if (extSkipReason) {
      skip(extSkipReason);
      continue;
    }

    totalReclaimLamports += lamports;
    reclaimable.push({
      pubkey,
      mint,
      programId,
      isToken2022: programId === TOKEN_2022_PROGRAM_ID,
      lamports: lamports.toString(),
      sol: Number(lamports) / 1e9,
    });
  }

  return {
    owner: validOwner,
    reclaimable,
    skipped,
    totalReclaimLamports: totalReclaimLamports.toString(),
    totalReclaimSol: Number(totalReclaimLamports) / 1e9,
    feePct: 0,
  };
}

export function buildZeroFeeCloseAccountInstruction({ tokenAccount, owner, programId }) {
  const acct = assertSolanaAddress(tokenAccount, "tokenAccount");
  const own = assertSolanaAddress(owner, "owner");
  const prog = String(programId || "").trim();
  if (!ALLOWED_RECLAIM_TOKEN_PROGRAMS.includes(prog)) {
    throw new Error(`Forbidden programId "${prog}" in 0%-fee CloseAccount builder`);
  }
  return {
    programId: prog,
    keys: [
      { pubkey: acct, isSigner: false, isWritable: true },
      { pubkey: own, isSigner: false, isWritable: true },
      { pubkey: own, isSigner: true, isWritable: false },
    ],
    data: new Uint8Array([RECLAIM_CLOSE_ACCOUNT_OPCODE]),
  };
}

export function assertZeroFeeReclaimBatchInvariant({ owner, instructions }) {
  const validOwner = assertSolanaAddress(owner, "owner");
  if (!Array.isArray(instructions) || instructions.length === 0) {
    throw new Error("Reclaim batch must contain at least one CloseAccount instruction");
  }
  if (instructions.length > RECLAIM_MAX_CLOSES_PER_TX) {
    throw new Error(`Reclaim batch exceeds max ${RECLAIM_MAX_CLOSES_PER_TX} closes per transaction`);
  }
  const seenAccounts = new Set();
  for (let i = 0; i < instructions.length; i++) {
    const ix = instructions[i];
    if (!ix || !ALLOWED_RECLAIM_TOKEN_PROGRAMS.includes(ix.programId)) {
      throw new Error(`Invariant violation at ix[${i}]: non-token programId "${ix?.programId}" (zero fee transfers allowed)`);
    }
    if (!(ix.data instanceof Uint8Array) || ix.data.length !== 1 || ix.data[0] !== RECLAIM_CLOSE_ACCOUNT_OPCODE) {
      throw new Error(`Invariant violation at ix[${i}]: instruction data must be strictly CloseAccount opcode [9]`);
    }
    if (!Array.isArray(ix.keys) || ix.keys.length !== 3) {
      throw new Error(`Invariant violation at ix[${i}]: CloseAccount must have exactly 3 account metas`);
    }
    const [acctMeta, destMeta, authMeta] = ix.keys;
    if (!isValidSolanaAddress32(acctMeta?.pubkey) || !acctMeta.isWritable || acctMeta.isSigner) {
      throw new Error(`Invariant violation at ix[${i}]: invalid tokenAccount meta`);
    }
    if (seenAccounts.has(acctMeta.pubkey)) {
      throw new Error(`Invariant violation at ix[${i}]: duplicate tokenAccount in batch`);
    }
    seenAccounts.add(acctMeta.pubkey);
    if (destMeta?.pubkey !== validOwner || !destMeta.isWritable) {
      throw new Error(`Invariant violation at ix[${i}]: destination MUST equal owner (0.00% fee invariant)`);
    }
    if (authMeta?.pubkey !== validOwner || !authMeta.isSigner) {
      throw new Error(`Invariant violation at ix[${i}]: authority MUST equal owner signer`);
    }
  }
  return { ok: true, count: instructions.length, feePct: 0 };
}

export function batchZeroFeeReclaimInstructions({ owner, reclaimableAccounts = [], maxPerTx = RECLAIM_MAX_CLOSES_PER_TX } = {}) {
  const validOwner = assertSolanaAddress(owner, "owner");
  const size = Math.max(1, Math.min(RECLAIM_MAX_CLOSES_PER_TX, Math.floor(Number(maxPerTx) || RECLAIM_MAX_CLOSES_PER_TX)));
  const batches = [];
  for (let i = 0; i < reclaimableAccounts.length; i += size) {
    const slice = reclaimableAccounts.slice(i, i + size);
    const instructions = slice.map((a) => buildZeroFeeCloseAccountInstruction({
      tokenAccount: a.pubkey,
      owner: validOwner,
      programId: a.programId,
    }));
    assertZeroFeeReclaimBatchInvariant({ owner: validOwner, instructions });
    const batchLamports = slice.reduce((acc, a) => acc + BigInt(a.lamports || "0"), 0n);
    batches.push({
      index: batches.length + 1,
      accounts: slice,
      instructions,
      lamports: batchLamports.toString(),
      sol: Number(batchLamports) / 1e9,
    });
  }
  return batches;
}

/* ── Feature 2: Honest Builder Leaderboard (Zero Pay-to-Win Deterministic Scorer) ── */
export function scoreHonestBuilderToken({
  mint,
  name = "",
  symbol = "",
  freeFloat = null,
  pool = null,
  proofBundle = null,
  watchlisted = false,
} = {}) {
  let validProof = null;
  if (proofBundle) {
    try { validProof = sanitizeProofBundle(proofBundle); } catch { validProof = null; }
  }
  if (!freeFloat || freeFloat.ok === false || !freeFloat.token2022Flags) {
    return {
      mint: String(mint || ""),
      name: String(name || symbol || "Unknown"),
      symbol: String(symbol || ""),
      score: 0,
      grade: "UNVERIFIED",
      capped: true,
      flags: ["Live RPC unavailable (fail-closed)"],
      factors: [{ name: "Live RPC", pts: 0, maxPts: 100, detail: "Unavailable" }],
      trueFreeFloatPct: 0,
      proofBundle: validProof,
      payToWinWeight: 0,
    };
  }

  const f = freeFloat.token2022Flags;
  const lockedPct = Number(freeFloat.pqLockedPct ?? 0) + Number(freeFloat.verifiedLockedPct ?? 0);
  const tff = Number(freeFloat.trueFreeFloatPct ?? 0);
  const top10 = Number(freeFloat.realTop10Pct ?? 0);
  const flow = pool ? classifyPoolFlowBucket(pool) : null;

  const factors = [];
  const flags = [];

  // 1. Verified non-cancelable lock (0..30)
  const lockPts = freeFloat.canShowGreenLockBadge
    ? (Number(freeFloat.pqLockedPct ?? 0) > 0 ? 30 : 25)
    : 0;
  factors.push({
    name: "Non-Cancelable Lock",
    pts: lockPts,
    maxPts: 30,
    detail: freeFloat.canShowGreenLockBadge ? `${lockedPct.toFixed(2)}% verified locked` : "No verified lock",
  });

  // 2. True Free Float & Top 10 distribution (0..25)
  const distPts = top10 < 20 && tff >= 60 ? 25 : top10 < 30 && tff >= 45 ? 18 : top10 < 50 ? 10 : 0;
  factors.push({
    name: "Free Float & Distribution",
    pts: distPts,
    maxPts: 25,
    detail: `TFF ${tff.toFixed(1)}% · Top10 ${top10.toFixed(1)}%`,
  });

  // 3. Token-2022 & Authorities (0..25)
  const hardT22 = Boolean(f.permanentDelegate || f.mintAuthority || f.freezeAuthority);
  const softT22 = Boolean(f.transferHook || f.defaultAccountFrozen);
  const t22Pts = hardT22 ? 0 : softT22 ? 12 : 25;
  if (f.permanentDelegate) flags.push("Permanent Delegate active");
  if (f.mintAuthority) flags.push("Mint Authority active");
  if (f.freezeAuthority) flags.push("Freeze Authority active");
  factors.push({
    name: "Token-2022 & Authorities",
    pts: t22Pts,
    maxPts: 25,
    detail: hardT22 ? "Active authority/delegate" : softT22 ? "Transfer extension present" : "Clean & revoked",
  });

  // 4. Organic / Low Farmer Flow (0..20)
  const flowPts = !flow ? 10 : flow.bucket === "organic-retail" ? 20 : flow.bucket === "same-slot-sniper" ? 10 : 0;
  if (flow?.bucket === "automated-farmer") flags.push("Automated Farmer flow");
  factors.push({
    name: "Organic Flow",
    pts: flowPts,
    maxPts: 20,
    detail: flow ? flow.label : "No pool flow",
  });

  let score = lockPts + distPts + t22Pts + flowPts;
  let capped = false;
  if (hardT22 && score > 25) {
    score = 25;
    capped = true;
  }
  if (watchlisted) {
    flags.push("Watchlisted Farmer/Rugger match");
    score = Math.min(score, 15);
    capped = true;
  }

  const grade = score >= 80 ? "A" : score >= 60 ? "B" : score >= 40 ? "C" : "D";
  return {
    mint: String(mint || ""),
    name: String(name || symbol || "Token"),
    symbol: String(symbol || ""),
    score,
    grade,
    capped,
    flags,
    factors,
    trueFreeFloatPct: tff,
    proofBundle: validProof,
    payToWinWeight: 0,
  };
}

export function rankHonestBuilderLeaderboard(entries = []) {
  return [...entries].sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    if ((b.trueFreeFloatPct || 0) !== (a.trueFreeFloatPct || 0)) return (b.trueFreeFloatPct || 0) - (a.trueFreeFloatPct || 0);
    return String(a.mint || "").localeCompare(String(b.mint || ""));
  });
}

/* ── Feature 3: Open Public Farmer & Serial-Rugger Watchlist ── */
export const FARMER_WATCHLIST_SCHEMA = "QBTSTD:FARMER-WATCHLIST:v1";
export const FARMER_WATCHLIST_MAX_BODY_BYTES = 2048;

export const SEEDED_FARMER_WATCHLIST = Object.freeze([
  Object.freeze({
    address: "5ZuV8eqkvzYFVEKbLvGBdexL2tFv7E5BCd2HZpjqbdg",
    category: "automated-farmer",
    evidenceTx: "on-chain-verified-qdex-seed",
    reason: "Verified repeat automated farmer / extractive dump wallet flagged during QubitStead on-chain monitoring.",
    verifiedAtUtc: "2026-12-30T00:00:00Z",
    source: "qubitstead-curated-seed",
  }),
]);

export function decodeBase58ToBytes(raw, expectedLen) {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (!s || s.length > 128) return null;
  const bytes = [0];
  for (let i = 0; i < s.length; i++) {
    const val = B58_INDEX.get(s[i]);
    if (val === undefined) return null;
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let leadingZeros = 0;
  for (let i = 0; i < s.length && s[i] === "1"; i++) leadingZeros++;
  const trimmedLen = (bytes.length === 1 && bytes[0] === 0) ? 0 : bytes.length;
  if (leadingZeros + trimmedLen !== expectedLen) return null;
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < trimmedLen; i++) out[expectedLen - 1 - i] = bytes[i];
  return out;
}

export function isValidSolanaSignature64(raw) {
  return decodeBase58ToBytes(raw, 64) !== null;
}

const ALLOWED_WATCHLIST_CATEGORIES = new Set(["automated-farmer", "serial-rugger", "bundle-extractor", "drainer"]);

export function validateWatchlistSubmission(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "Submission body must be a JSON object." };
  }
  if (containsSecretKey(body)) {
    return { ok: false, error: "Rejected: secret or private key field detected." };
  }
  const address = String(body.address || "").trim();
  if (!isValidSolanaAddress32(address)) {
    return { ok: false, error: "Valid 32-byte Base58 Solana wallet address is required." };
  }
  const evidenceTx = String(body.evidenceTx || "").trim();
  if (!isValidSolanaSignature64(evidenceTx)) {
    return { ok: false, error: "Valid 64-byte Base58 on-chain Solana transaction signature (evidenceTx) is required." };
  }
  const category = String(body.category || "automated-farmer").trim().toLowerCase();
  if (!ALLOWED_WATCHLIST_CATEGORIES.has(category)) {
    return { ok: false, error: `Unsupported category "${category}".` };
  }
  const reason = String(body.reason || "").replace(/[\x00-\x1f\x7f]/g, " ").trim();
  if (reason.length < 10 || reason.length > 280) {
    return { ok: false, error: "Plain-text reason must be between 10 and 280 characters." };
  }
  return { ok: true, submission: { address, evidenceTx, category, reason } };
}

export function matchFarmerWatchlist(addresses = [], watchlist = SEEDED_FARMER_WATCHLIST) {
  const byAddr = new Map();
  for (const e of Array.isArray(watchlist) ? watchlist : []) {
    if (e?.address) byAddr.set(String(e.address).trim(), e);
  }
  const hits = [];
  const seen = new Set();
  for (const a of Array.isArray(addresses) ? addresses : []) {
    const s = String(a || "").trim();
    if (!s || seen.has(s)) continue;
    const hit = byAddr.get(s);
    if (hit) {
      seen.add(s);
      hits.push(hit);
    }
  }
  return hits;
}

/* ── Feature 5: Free PQ-Signed Dev Announcement Verifier (QBTSTD:DEV-ANNOUNCE:v1) ── */
export const DEV_ANNOUNCE_DOMAIN = "QBTSTD:DEV-ANNOUNCE:v1";
export const DEV_ANNOUNCE_MAX_TEXT_CHARS = 280;
const DEV_ANNOUNCE_PQ_ALGS = Object.freeze(["falcon-512", "ml-dsa-44", "ml-dsa-65", "xmss-wots-plus"]);

export function sanitizeDevAnnouncementText(raw) {
  const clean = String(raw || "").replace(/[\x00-\x1f\x7f]/g, " ").replace(/\s+/g, " ").trim();
  if (!clean) throw new Error("Dev announcement message cannot be empty.");
  if (clean.length > DEV_ANNOUNCE_MAX_TEXT_CHARS) {
    throw new Error(`Dev announcement message exceeds ${DEV_ANNOUNCE_MAX_TEXT_CHARS} characters.`);
  }
  return clean;
}

export async function buildDevAnnouncementPreimage({
  chain = "solana-mainnet",
  mint,
  badgeType = "pq-signed",
  algId = "ml-dsa-44",
  signerPubkey = "",
  pkHash = "",
  issuedAtSec,
  seq = 1n,
  message = "",
}) {
  const c = String(chain || "").trim().toLowerCase();
  if (!ALLOWED_CHAINS.has(c)) throw new Error(`Unsupported chain "${chain}"`);
  const validMint = assertSolanaAddress(mint, "mint");
  const bt = String(badgeType || "").trim().toLowerCase();
  const a = String(algId || "").trim().toLowerCase();

  let verifierId = null;
  let isPostQuantum = false;
  let badgeLabel = "";
  let signerRef = "";

  if (bt === "deployer-ed25519") {
    if (a !== "ed25519") throw new Error("deployer-ed25519 announcement must use algId 'ed25519'");
    signerRef = assertSolanaAddress(signerPubkey, "signerPubkey");
    badgeLabel = "Verified Dev Announcement · Deployer Ed25519";
  } else if (bt === "pq-signed") {
    if (!DEV_ANNOUNCE_PQ_ALGS.includes(a)) {
      throw new Error(`Unsupported PQ announcement algorithm "${algId}" (allowed: ${DEV_ANNOUNCE_PQ_ALGS.join(", ")})`);
    }
    const scheme = PQ_SCHEMES[a];
    if (!scheme) throw new Error(`Algorithm "${a}" missing from pq-verifier-registry`);
    const h = String(pkHash || "").trim().toLowerCase();
    if (!HEX64_RE.test(h)) throw new Error("PQ-signed announcement requires a 64-hex pkHash");
    verifierId = scheme.verifierId;
    isPostQuantum = true;
    signerRef = h;
    badgeLabel = `Verified Dev Announcement · ${scheme.label || scheme.algId}`;
  } else {
    throw new Error(`Unsupported badgeType "${badgeType}"`);
  }

  const ts = Number(issuedAtSec);
  if (!Number.isSafeInteger(ts) || ts < 1700000000 || ts > 4102444800) {
    throw new Error("issuedAtSec must be a valid Unix timestamp in seconds");
  }
  const strictSeq = parseStrictU64(seq, "seq");
  const cleanMessage = sanitizeDevAnnouncementText(message);
  const msgSha256 = u8ToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(cleanMessage))));
  const vidStr = verifierId === null ? "classical" : String(verifierId);
  const canonical =
    `${DEV_ANNOUNCE_DOMAIN}|chain=${c}|mint=${validMint}|badge=${bt}|alg=${a}|vid=${vidStr}|signer=${signerRef}|ts=${ts}|seq=${strictSeq}|msg_sha256=${msgSha256}`;
  const digestHex = u8ToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(canonical))));

  return {
    schema: DEV_ANNOUNCE_DOMAIN,
    chain: c,
    mint: validMint,
    badgeType: bt,
    badgeLabel,
    isPostQuantum,
    algId: a,
    verifierId,
    signerRef,
    issuedAtSec: ts,
    seq: strictSeq.toString(),
    message: cleanMessage,
    msgSha256,
    canonical,
    digestHex,
  };
}

export function validateDevAnnouncementPolicy({
  incoming,
  existingProfile = null,
  existingAnnounce = null,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  if (!incoming || typeof incoming !== "object") {
    return { ok: false, status: 400, error: "Invalid announcement payload." };
  }
  if (incoming.mint === QBTSTD_MINT) {
    return { ok: false, status: 403, error: "Canonical $QBTSTD profile announcements are permanently locked." };
  }
  if (!existingProfile || typeof existingProfile !== "object") {
    return { ok: false, status: 404, error: "Publish a live $0 QDex token profile before posting a verified dev announcement." };
  }
  if (existingProfile.badgeType !== incoming.badgeType || existingProfile.signerRef !== incoming.signerRef) {
    return { ok: false, status: 403, error: "Owner mismatch: dev announcements must be signed by the token profile's verified owner key." };
  }
  const ts = Number(incoming.issuedAtSec);
  if (!Number.isSafeInteger(ts) || ts > nowSec + QDEX_PROFILE_MAX_FUTURE_SKEW_SEC || ts < nowSec - QDEX_PROFILE_MAX_PAST_AGE_SEC) {
    return { ok: false, status: 400, error: "Announcement issuedAtSec is outside the accepted freshness window (-24h to +5m)." };
  }
  const newSeq = parseStrictU64(incoming.seq, "seq");
  if (existingAnnounce && typeof existingAnnounce === "object") {
    const prevSeq = parseStrictU64(existingAnnounce.seq, "existingAnnounce.seq");
    if (newSeq <= prevSeq) {
      return { ok: false, status: 409, error: `Anti-replay rejected: announcement seq (${newSeq}) must be > existing (${prevSeq}).` };
    }
    const prevTs = Number(existingAnnounce.issuedAtSec || 0);
    if (ts < prevTs) {
      return { ok: false, status: 409, error: `Anti-replay rejected: issuedAtSec (${ts}) must be >= existing (${prevTs}).` };
    }
  }
  return { ok: true, status: 200 };
}

/* ═══════════════════════════════════════════════════════════════════════════
   Wave 7.15 — Staked-SOL Quantum Exposure & Multi-Wallet Trapped-Rent Parser
   ═══════════════════════════════════════════════════════════════════════════ */
export const SOLANA_STAKE_PROGRAM_ID = "Stake11111111111111111111111111111111111111";
export const STAKE_ACCOUNT_DATA_SIZE = 200;
export const STAKE_WITHDRAWER_MEMCMP_OFFSET = 44;
export const RECLAIM_MAX_MULTI_WALLETS = 10;

const SECRET_HINT_RE = /(mnemonic|seed\s*phrase|private\s*key|secret\s*key|secretkey|privkey|\[\s*\d+\s*,\s*\d+)/i;
const SEED_WORD_RE = /^[a-z]{2,12}$/;

export function parsePublicSolanaAddressList(raw, maxAddresses = RECLAIM_MAX_MULTI_WALLETS) {
  const limit = Math.max(1, Math.min(RECLAIM_MAX_MULTI_WALLETS, Math.floor(Number(maxAddresses) || RECLAIM_MAX_MULTI_WALLETS)));
  const text = String(raw || "").trim();
  if (!text) {
    return { ok: false, secretDetected: false, addresses: [], error: "Paste 1 to 10 public Solana wallet addresses." };
  }
  // 1. Hard-reject JSON keypair arrays or explicit secret/mnemonic labels locally before any RPC call
  if (SECRET_HINT_RE.test(text)) {
    return {
      ok: false,
      secretDetected: true,
      addresses: [],
      error: "Public Solana addresses only — never paste seed phrases or private keys.",
    };
  }
  if (text.startsWith("[") && text.endsWith("]")) {
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed) && parsed.length >= 16 && parsed.every((n) => typeof n === "number")) {
        return {
          ok: false,
          secretDetected: true,
          addresses: [],
          error: "Public Solana addresses only — never paste seed phrases or private keys.",
        };
      }
    } catch {}
  }

  const tokens = text.split(/[\s,;]+/).map((t) => t.trim()).filter(Boolean);
  if (tokens.length === 0) {
    return { ok: false, secretDetected: false, addresses: [], error: "Paste 1 to 10 public Solana wallet addresses." };
  }

  // 2. Hard-reject 12+ lowercase English seed-phrase words
  const seedLikeCount = tokens.filter((t) => SEED_WORD_RE.test(t)).length;
  if (tokens.length >= 12 && seedLikeCount >= 12) {
    return {
      ok: false,
      secretDetected: true,
      addresses: [],
      error: "Public Solana addresses only — never paste seed phrases or private keys.",
    };
  }

  const unique = [];
  const seen = new Set();
  for (const tok of tokens) {
    // 3. Hard-reject 64-byte Base58 private keys and 128-hex-char (64-byte) hex private keys
    if (decodeBase58ToBytes(tok, 64) !== null || /^(0x)?[0-9a-fA-F]{128}$/.test(tok)) {
      return {
        ok: false,
        secretDetected: true,
        addresses: [],
        error: "Public Solana addresses only — never paste seed phrases or private keys.",
      };
    }
    if (!isValidSolanaAddress32(tok)) {
      return {
        ok: false,
        secretDetected: false,
        addresses: [],
        error: `Invalid Solana public address: "${tok.slice(0, 16)}" (expected 32-byte Base58).`,
      };
    }
    if (!seen.has(tok)) {
      seen.add(tok);
      unique.push(tok);
    }
  }

  if (unique.length > limit) {
    return {
      ok: false,
      secretDetected: false,
      addresses: [],
      error: `Maximum ${limit} unique public Solana addresses per scan (got ${unique.length}).`,
    };
  }

  return { ok: true, secretDetected: false, addresses: unique };
}

export function summarizeStakedSolExposure({ liquidLamports = 0, stakeAccounts = null } = {}) {
  const liq = BigInt(Math.max(0, Math.floor(Number(liquidLamports) || 0)));
  if (!Array.isArray(stakeAccounts)) {
    return {
      available: false,
      stakeAccountCount: 0,
      stakedLamports: 0,
      stakedSol: 0,
      totalExposedSol: Number(liq) / 1e9,
      accounts: [],
      coldStakeProgramId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
      coldStakeOpcode: "0x18",
    };
  }
  let staked = 0n;
  let validCount = 0;
  const accounts = [];
  for (const row of stakeAccounts) {
    if (row?.stateDiscriminant !== undefined && row.stateDiscriminant !== 1 && row.stateDiscriminant !== 2) {
      continue; // Skip Uninitialized (0) and RewardsPool (3) accounts
    }
    const lam = BigInt(Math.max(0, Math.floor(Number(row?.account?.lamports ?? row?.lamports ?? 0) || 0)));
    staked += lam;
    validCount += 1;
    if (accounts.length < 10 && row?.pubkey) {
      accounts.push({
        pubkey: String(row.pubkey),
        lamports: Number(lam),
        sol: Number(lam) / 1e9,
        state: row?.stateDiscriminant === 2 ? "delegated" : row?.stateDiscriminant === 1 ? "initialized" : "unknown",
      });
    }
  }
  return {
    available: true,
    stakeAccountCount: validCount,
    stakedLamports: Number(staked),
    stakedSol: Number(staked) / 1e9,
    totalExposedSol: Number(liq + staked) / 1e9,
    accounts,
    coldStakeProgramId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa",
    coldStakeOpcode: "0x18",
  };
}

/* ── Wave 7.16: "Survives Frontend Shutdown" Offline Direct-to-RPC Vault Recovery Kit ── */
export const VAULT_RECOVERY_RECEIPT_DOMAIN = "QBTSTD:VAULT-RECEIPT:v1";

export const RECOVERY_CLUSTER_ALLOWLIST = Object.freeze({
  "mainnet-beta": Object.freeze({
    cluster: "mainnet-beta",
    defaultRpc: "https://api.mainnet-beta.solana.com",
    programs: Object.freeze({
      G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa: Object.freeze({
        label: "Policy-Vault v3 (Immutable, Authority: none)",
        elfSha256: "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf",
      }),
      "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH": Object.freeze({
        label: "Policy-Vault v2.3.1 (Immutable, Authority: none)",
        elfSha256: "ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802",
      }),
    }),
  }),
  devnet: Object.freeze({
    cluster: "devnet",
    defaultRpc: "https://api.devnet.solana.com",
    programs: Object.freeze({
      HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP: Object.freeze({
        label: "Policy-Vault v3 Devnet",
        elfSha256: null,
      }),
    }),
  }),
  localnet: Object.freeze({
    cluster: "localnet",
    defaultRpc: "http://127.0.0.1:8899",
    programs: Object.freeze({
      G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa: Object.freeze({
        label: "Policy-Vault v3 (Local Validator)",
        elfSha256: "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf",
      }),
      HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP: Object.freeze({
        label: "Policy-Vault v3 Devnet ID (Local Validator)",
        elfSha256: null,
      }),
    }),
  }),
});

// Shell-safe RPC URL allowlist: no whitespace, quotes, backticks, $, ;, &, |, <, >, (, ), {, }, [, ], or backslash.
// '&' is excluded so emitted copy-paste commands can never background or chain a process.
const RPC_URL_SHELL_SAFE_RE = /^[A-Za-z0-9._~:/?=%-]+$/;

/** Value-level secret detection (seed phrases, JSON byte arrays, 64-byte Base58 keys, 128-hex keys, secret labels). */
export function looksLikeSecretValue(v) {
  if (v === undefined || v === null) return false;
  if (typeof v === "object") return true; // recovery inputs are strings only; fail closed
  const t = String(v).trim();
  if (!t) return false;
  if (SECRET_HINT_RE.test(t)) return true;
  if (/^\[\s*\d+(\s*,\s*\d+){15,}\s*\]$/.test(t)) return true;
  const words = t.split(/\s+/).filter(Boolean);
  if (words.length >= 12 && words.filter((w) => SEED_WORD_RE.test(w)).length >= 12) return true;
  for (const tok of words) {
    if (decodeBase58ToBytes(tok, 64) !== null) return true;
    if (/^(0x)?[0-9a-fA-F]{128}$/.test(tok)) return true;
  }
  return false;
}

const VAULT_RECEIPT_ALLOWED_KEYS = new Set([
  "domain", "cluster", "programId", "elfSha256", "vaultAddress", "vaultAuthPda", "scheme",
  "pqPubkeyHashHex", "rpcUrl", "createdAtSec", "programLabel", "containsPrivateKeys", "receiptSha256",
]);

const ALLOWED_RECOVERY_SCHEMES = new Set([
  "falcon-512",
  "ml-dsa-44",
  "ml-dsa-65",
  "xmss-wots-plus",
]);

/**
 * Hard fail-closed cluster <-> programId <-> rpcUrl isolation guard.
 * Prevents devnet/localnet test runs from ever silently falling back to Mainnet real SOL
 * or pairing a Mainnet program ID with a Devnet RPC (and vice versa).
 */
export function validateRecoveryClusterIsolation({
  cluster,
  programId,
  rpcUrl,
  vaultAddress,
  destinationAddress,
} = {}) {
  const errors = [];
  const inputObj = { cluster, programId, rpcUrl, vaultAddress, destinationAddress };
  if (containsSecretKey(inputObj) || Object.values(inputObj).some((v) => looksLikeSecretValue(v))) {
    return {
      ok: false,
      errors: ["Secret key or seed phrase material detected. Never paste private keys or seed phrases."],
      programInfo: null,
    };
  }

  const c = String(cluster || "").trim();
  const cfg = RECOVERY_CLUSTER_ALLOWLIST[c];
  if (!cfg) {
    errors.push("Explicit cluster is required: must be 'mainnet-beta', 'devnet', or 'localnet' (no silent fallback).");
    return { ok: false, errors, programInfo: null };
  }

  const pid = String(programId || "").trim();
  if (!isValidSolanaAddress32(pid)) {
    errors.push("Invalid programId: must be a 32-byte Base58 Solana address.");
  } else if (!cfg.programs[pid]) {
    errors.push(`Program ID ${pid} is not allowlisted for cluster '${c}' (fail-closed cluster isolation).`);
  }

  const rpc = String(rpcUrl || "").trim();
  if (!rpc) {
    errors.push("Explicit rpcUrl is required (no silent Mainnet fallback).");
  } else {
    let parsed = null;
    try {
      parsed = new URL(rpc);
    } catch {
      errors.push("Invalid rpcUrl format.");
    }
    if (parsed && !RPC_URL_SHELL_SAFE_RE.test(rpc)) {
      errors.push("rpcUrl contains whitespace, quotes, or shell metacharacters (only A-Z a-z 0-9 . _ ~ : / ? = % - are allowed).");
      parsed = null;
    }
    if (parsed && (parsed.username || parsed.password)) {
      errors.push("rpcUrl must not embed credentials (user:pass@).");
      parsed = null;
    }
    if (parsed) {
      const proto = parsed.protocol.toLowerCase();
      const host = parsed.hostname.toLowerCase();
      const fullLower = rpc.toLowerCase();
      const isLocalHost = host === "127.0.0.1" || host === "localhost" || host === "::1";
      if (c === "localnet") {
        if ((proto !== "http:" && proto !== "https:") || !isLocalHost) {
          errors.push("Cluster 'localnet' only permits http(s)://127.0.0.1 or localhost RPC URLs.");
        }
      } else {
        if (proto !== "https:") {
          errors.push(`Cluster '${c}' requires an https:// RPC URL.`);
        }
        if (isLocalHost) {
          errors.push(`Cluster '${c}' cannot use a localhost RPC URL.`);
        }
        if (c === "devnet" && /mainnet/i.test(fullLower)) {
          errors.push("Cluster 'devnet' cannot target a mainnet RPC URL (fail-closed isolation).");
        }
        if (c === "mainnet-beta" && /(devnet|testnet)/i.test(fullLower)) {
          errors.push("Cluster 'mainnet-beta' cannot target a devnet/testnet RPC URL (fail-closed isolation).");
        }
      }
    }
  }

  if (vaultAddress !== undefined && vaultAddress !== null && String(vaultAddress).trim() !== "") {
    if (!isValidSolanaAddress32(String(vaultAddress).trim())) {
      errors.push("Invalid vaultAddress: must be a 32-byte Base58 Solana address.");
    }
  }
  if (destinationAddress !== undefined && destinationAddress !== null && String(destinationAddress).trim() !== "") {
    if (!isValidSolanaAddress32(String(destinationAddress).trim())) {
      errors.push("Invalid destinationAddress: must be a 32-byte Base58 Solana address.");
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    programInfo: cfg.programs[pid] || null,
  };
}

async function sha256HexUtf8(text) {
  const bytes = new TextEncoder().encode(String(text));
  const hashBuf = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function canonicalVaultReceiptPayload(fields) {
  return JSON.stringify({
    domain: VAULT_RECOVERY_RECEIPT_DOMAIN,
    cluster: fields.cluster,
    programId: fields.programId,
    elfSha256: fields.elfSha256 ?? null,
    vaultAddress: fields.vaultAddress,
    vaultAuthPda: fields.vaultAuthPda || null,
    scheme: fields.scheme,
    pqPubkeyHashHex: fields.pqPubkeyHashHex,
    rpcUrl: fields.rpcUrl,
    createdAtSec: fields.createdAtSec,
  });
}

/**
 * Build a portable, offline-verifiable Vault Recovery Receipt JSON (zero private keys).
 * Designed to outlive qubitstead.com so a user can recover directly against any Solana RPC.
 */
export async function buildVaultRecoveryReceipt({
  cluster,
  programId,
  rpcUrl,
  vaultAddress,
  vaultAuthPda = null,
  scheme = "falcon-512",
  pqPubkeyHashHex,
  createdAtSec = Math.floor(Date.now() / 1000),
} = {}) {
  const iso = validateRecoveryClusterIsolation({ cluster, programId, rpcUrl, vaultAddress });
  if (!iso.ok) {
    throw new Error(iso.errors.join(" "));
  }
  const va = String(vaultAddress || "").trim();
  if (!isValidSolanaAddress32(va)) {
    throw new Error("vaultAddress is required and must be a valid 32-byte Base58 Solana address.");
  }
  const pda = vaultAuthPda ? String(vaultAuthPda).trim() : null;
  if (pda && !isValidSolanaAddress32(pda)) {
    throw new Error("vaultAuthPda must be a valid 32-byte Base58 Solana address when provided.");
  }
  const sch = String(scheme || "").trim().toLowerCase();
  if (!ALLOWED_RECOVERY_SCHEMES.has(sch)) {
    throw new Error(`Unsupported PQ scheme '${sch}'.`);
  }
  const pkHash = String(pqPubkeyHashHex || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pkHash)) {
    throw new Error("pqPubkeyHashHex must be a 64-character lowercase hex SHA-256 digest.");
  }
  const ts = Math.floor(Number(createdAtSec));
  if (!Number.isFinite(ts) || ts <= 0) {
    throw new Error("createdAtSec must be a positive Unix timestamp.");
  }

  const fields = {
    cluster: String(cluster).trim(),
    programId: String(programId).trim(),
    elfSha256: iso.programInfo?.elfSha256 ?? null,
    vaultAddress: va,
    vaultAuthPda: pda,
    scheme: sch,
    pqPubkeyHashHex: pkHash,
    rpcUrl: String(rpcUrl).trim(),
    createdAtSec: ts,
  };
  const canonical = canonicalVaultReceiptPayload(fields);
  const receiptSha256 = await sha256HexUtf8(canonical);
  return {
    domain: VAULT_RECOVERY_RECEIPT_DOMAIN,
    ...fields,
    programLabel: iso.programInfo?.label || "Policy-Vault",
    containsPrivateKeys: false,
    receiptSha256,
  };
}

/**
 * Offline verification of a portable QBTSTD:VAULT-RECEIPT:v1 JSON.
 * Verifies canonical SHA-256 integrity, zero secret keys, and cluster <-> programId <-> ELF pin.
 */
export async function verifyVaultRecoveryReceipt(receipt) {
  const errors = [];
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return { ok: false, errors: ["Receipt must be a JSON object."] };
  }
  const unknownKeys = Object.keys(receipt).filter((k) => !VAULT_RECEIPT_ALLOWED_KEYS.has(k));
  if (unknownKeys.length > 0) {
    return { ok: false, errors: ["Unknown receipt field(s) outside the QBTSTD:VAULT-RECEIPT:v1 schema: " + unknownKeys.slice(0, 5).map((k) => String(k).slice(0, 32)).join(", ")] };
  }
  if (containsSecretKey(receipt) || Object.values(receipt).some((v) => looksLikeSecretValue(v))) {
    return { ok: false, errors: ["Secret key material detected inside receipt JSON."] };
  }
  if (receipt.containsPrivateKeys !== false) {
    errors.push("Receipt must explicitly declare containsPrivateKeys: false.");
  }
  if (receipt.domain !== VAULT_RECOVERY_RECEIPT_DOMAIN) {
    errors.push(`Invalid domain: expected ${VAULT_RECOVERY_RECEIPT_DOMAIN}.`);
  }
  const iso = validateRecoveryClusterIsolation({
    cluster: receipt.cluster,
    programId: receipt.programId,
    rpcUrl: receipt.rpcUrl,
    vaultAddress: receipt.vaultAddress,
  });
  if (!iso.ok) {
    errors.push(...iso.errors);
  }
  if (!isValidSolanaAddress32(String(receipt.vaultAddress || ""))) {
    errors.push("Missing or invalid vaultAddress.");
  }
  if (receipt.vaultAuthPda && !isValidSolanaAddress32(String(receipt.vaultAuthPda))) {
    errors.push("Invalid vaultAuthPda.");
  }
  const sch = String(receipt.scheme || "").toLowerCase();
  if (!ALLOWED_RECOVERY_SCHEMES.has(sch)) {
    errors.push(`Unsupported PQ scheme '${sch}'.`);
  }
  const pkHash = String(receipt.pqPubkeyHashHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pkHash)) {
    errors.push("Invalid pqPubkeyHashHex (expected 64-char hex).");
  }
  const expectedElf = iso.programInfo?.elfSha256 ?? null;
  if (expectedElf && receipt.elfSha256 !== expectedElf) {
    errors.push("Pinned immutable ELF SHA-256 does not match the canonical program binary.");
  }
  const ts = Math.floor(Number(receipt.createdAtSec));
  if (!Number.isFinite(ts) || ts <= 0) {
    errors.push("Invalid createdAtSec.");
  }

  const canonical = canonicalVaultReceiptPayload({
    cluster: String(receipt.cluster || "").trim(),
    programId: String(receipt.programId || "").trim(),
    elfSha256: receipt.elfSha256 ?? null,
    vaultAddress: String(receipt.vaultAddress || "").trim(),
    vaultAuthPda: receipt.vaultAuthPda ? String(receipt.vaultAuthPda).trim() : null,
    scheme: sch,
    pqPubkeyHashHex: pkHash,
    rpcUrl: String(receipt.rpcUrl || "").trim(),
    createdAtSec: ts,
  });
  const computedSha256 = await sha256HexUtf8(canonical);
  if (String(receipt.receiptSha256 || "").toLowerCase() !== computedSha256) {
    errors.push("Receipt integrity mismatch: receiptSha256 does not match canonical payload.");
  }

  return {
    ok: errors.length === 0,
    errors,
    computedSha256,
    programLabel: iso.programInfo?.label || null,
  };
}

/**
 * Generates zero-backend direct-to-RPC recovery commands for Solana CLI + @qubitstead/policy-vault.
 * Enforces explicit cluster, programId, and RPC URL so devnet tests can never hit Mainnet.
 */
export function buildOfflineDirectRpcCommands({
  cluster,
  programId,
  rpcUrl,
  vaultAddress,
  destinationAddress = "",
} = {}) {
  const iso = validateRecoveryClusterIsolation({
    cluster,
    programId,
    rpcUrl,
    vaultAddress,
    destinationAddress: destinationAddress || undefined,
  });
  if (!iso.ok) {
    throw new Error(iso.errors.join(" "));
  }
  const c = String(cluster).trim();
  const pid = String(programId).trim();
  const rpc = String(rpcUrl).trim();
  const va = String(vaultAddress || "").trim();
  if (!isValidSolanaAddress32(va)) {
    throw new Error("vaultAddress must be a valid 32-byte Base58 Solana address.");
  }
  const isV3 = pid === "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa" || pid === "HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP";
  const pinnedElf = iso.programInfo?.elfSha256 || null;
  // Every value below is validated (32-byte Base58 or shell-safe URL) and additionally single-quoted.
  const q = (x) => "'" + x + "'";
  const commands = [
    {
      step: "1. Show the on-chain program and confirm Authority: none (direct RPC, zero QubitStead servers)",
      cmd: `solana program show ${q(pid)} --url ${q(rpc)}`,
    },
    {
      step: pinnedElf
        ? "2. Dump the live program binary and compare its SHA-256 to the pinned immutable hash " + pinnedElf
        : "2. Dump the live program binary and record its SHA-256 (no mainnet pin for this cluster)",
      cmd: `solana program dump ${q(pid)} policy-vault.so --url ${q(rpc)} && sha256sum policy-vault.so`,
    },
    {
      step: "3. Read your vault account state directly from Solana RPC",
      cmd: `solana account ${q(va)} --url ${q(rpc)} --output json`,
    },
  ];
  if (isV3) {
    commands.push({
      step: "4. Derive your vault's signer PDA offline with the published @qubitstead/policy-vault/v3 SDK (no network)",
      cmd: `node --input-type=module -e "import('@qubitstead/policy-vault/v3').then(m => console.log(m.findV3VaultAuthPda('${va}', '${pid}').pdaB58))"`,
    });
  }
  return {
    cluster: c,
    programId: pid,
    rpcUrl: rpc,
    destinationAddress: destinationAddress ? String(destinationAddress).trim() : null,
    commands,
    note: "Moving funds out still requires a PQ signature from your offline PQ key. Build that transaction with the @qubitstead/policy-vault/v3 instruction builders and submit it to the same RPC; there is no one-line spend command.",
  };
}

// ============================================================================
// Wave 7.17 — Local Policy-Vault v3 Rule Simulator (agent spending-limit sandbox)
// Pure, deterministic, BigInt lamports, no network, no storage.
// Mirrors the spend checks of the public Policy-Vault v3 program source
// (program/src/lib.rs): 0x13 execute batch leaf per-tx cap + batch remaining,
// Gate 3 velocity circuit-breaker (9,000-slot window), frozen status set by the
// 0x11 kill switch, and the self-transfer guard. Policy-Vault v3 has NO
// destination allowlist; the allowlist below is evaluated AGENT-SIDE ONLY and is
// never reported as a v3 program rejection.
// This is a browser-side simulation of those rules. It is not on-chain.
// Developer-reviewed, not independently audited.
// ============================================================================

export const V3_SIM_LABEL = "Local Policy-Vault v3 Rule Simulator";
// Pinned public commit for the Lean proof links only. The public repo is a reviewed subset of the deployed
// Mainnet v3 program, so no lib.rs line links are emitted; rule references point to the Mainnet program on Solscan.
export const V3_SIM_SOURCE_COMMIT = "d15a6e4f883602feb1407cc10fa8eaa26e94ad73";
export const V3_SIM_REPO_BLOB = "https://github.com/Nagesy7/qubitstead-policy-vault/blob/" + V3_SIM_SOURCE_COMMIT + "/";
export const V3_SIM_VELOCITY_WINDOW_SLOTS = 9000n; // lib.rs: pub const VELOCITY_WINDOW_SLOTS: u64 = 9_000;
export const V3_SIM_U64_MAX = (1n << 64n) - 1n;
export const V3_SIM_U32_MAX = (1n << 32n) - 1n;
export const V3_SIM_MAX_ALLOWLIST = 16;
export const V3_SIM_MAX_ATTEMPTS = 64;

/** Custom error codes exactly as declared in program/src/lib.rs. */
export const V3_SIM_ERRORS = Object.freeze({
  ERR_FROZEN: 101,
  ERR_CAP_EXCEEDED: 109,
  ERR_VELOCITY_CAP_EXCEEDED: 121,
  ERR_SELF_TRANSFER: 122,
});

const V3_SIM_LINKS = Object.freeze({
  frozen: Object.freeze([
    Object.freeze({ label: "Frozen vault → ERR_FROZEN (101) · ELF SHA-256 430ef59c… is the source of truth", url: "https://solscan.io/account/G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa"  }),
    Object.freeze({ label: "0x11 kill switch sets the frozen status · ELF SHA-256 430ef59c… is the source of truth", url: "https://solscan.io/account/G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa"  }),
    Object.freeze({ label: "Lean 4: frozen_vault_blocks_spend (checked against the public subset)", url: V3_SIM_REPO_BLOB + "formal-proofs/PolicyVaultV3.lean#L76" }),
    Object.freeze({ label: "Lean 4: never_spend_when_frozen (checked against the public subset)", url: V3_SIM_REPO_BLOB + "formal-proofs/Audit/Never.lean#L24" }),
  ]),
  perTxCap: Object.freeze([
    Object.freeze({ label: "0x13 execute batch leaf: amount > per_tx_cap → ERR_CAP_EXCEEDED (109) · ELF SHA-256 430ef59c… is the source of truth", url: "https://solscan.io/account/G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa"  }),
    Object.freeze({ label: "Lean 4: spend_respects_per_tx_cap (checked against the public subset)", url: V3_SIM_REPO_BLOB + "formal-proofs/PolicyVaultV3.lean#L66" }),
    Object.freeze({ label: "Lean 4: spending_cap_rejects_over_per_tx_cap (checked against the public subset)", url: V3_SIM_REPO_BLOB + "formal-proofs/lean4/PolicyVaultV3Invariants.lean#L241" }),
  ]),
  batchRemaining: Object.freeze([
    Object.freeze({ label: "0x13 execute batch leaf: amount > batch remaining → ERR_CAP_EXCEEDED (109) · ELF SHA-256 430ef59c… is the source of truth", url: "https://solscan.io/account/G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa"  }),
  ]),
  windowLamports: Object.freeze([
    Object.freeze({ label: "Window spent + amount > max_win_lamports → ERR_VELOCITY_CAP_EXCEEDED (121) · ELF SHA-256 430ef59c… is the source of truth", url: "https://solscan.io/account/G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa"  }),
    Object.freeze({ label: "Lean 4: spend_respects_window_cap (checked against the public subset)", url: V3_SIM_REPO_BLOB + "formal-proofs/PolicyVaultV3.lean#L71" }),
    Object.freeze({ label: "Lean 4: spending_cap_conserved (checked against the public subset)", url: V3_SIM_REPO_BLOB + "formal-proofs/lean4/PolicyVaultV3Invariants.lean#L113" }),
  ]),
  windowOps: Object.freeze([
    Object.freeze({ label: "Window ops + 1 > max_win_ops → ERR_VELOCITY_CAP_EXCEEDED (121) · ELF SHA-256 430ef59c… is the source of truth", url: "https://solscan.io/account/G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa"  }),
    Object.freeze({ label: "Lean 4: spending_cap_conserved (checked against the public subset)", url: V3_SIM_REPO_BLOB + "formal-proofs/lean4/PolicyVaultV3Invariants.lean#L113" }),
  ]),
  selfTransfer: Object.freeze([
    Object.freeze({ label: "Destination == vault → ERR_SELF_TRANSFER (122) · ELF SHA-256 430ef59c… is the source of truth", url: "https://solscan.io/account/G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa"  }),
  ]),
});

export function v3SimLinksFor(rule) {
  const l = V3_SIM_LINKS[rule];
  return l ? l.map((x) => ({ label: x.label, url: x.url })) : [];
}

function v3SimFail(reason) {
  return { ok: false, error: reason };
}

/** Strict lamport parser: BigInt, safe non-negative integer, or decimal digit string. Fails closed otherwise. */
export function parseV3SimLamports(v, label = "amount") {
  if (typeof v === "bigint") {
    if (v < 0n || v > V3_SIM_U64_MAX) return v3SimFail(label + " must be between 0 and 2^64-1 lamports");
    return { ok: true, value: v };
  }
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) return v3SimFail(label + " must be a whole, non-negative number of lamports");
    return { ok: true, value: BigInt(v) };
  }
  if (typeof v === "string") {
    if (looksLikeSecretValue(v)) return v3SimFail(label + " looks like secret key material and was rejected");
    const t = v.trim();
    if (!/^[0-9]{1,20}$/.test(t)) return v3SimFail(label + " must be a whole number of lamports");
    const b = BigInt(t);
    if (b > V3_SIM_U64_MAX) return v3SimFail(label + " is larger than 2^64-1 lamports");
    return { ok: true, value: b };
  }
  return v3SimFail(label + " is missing or not a number");
}

/** Parse a SOL amount typed by a user ("0.05") into lamports without floating point. */
export function parseV3SimSolToLamports(v, label = "amount") {
  if (typeof v !== "string" && typeof v !== "number" && typeof v !== "bigint") return v3SimFail(label + " is missing");
  if (typeof v === "bigint") return parseV3SimLamports(v * 1000000000n, label);
  if (typeof v === "number" && !Number.isFinite(v)) return v3SimFail(label + " must be a finite number");
  const t = String(v).trim();
  if (looksLikeSecretValue(t)) return v3SimFail(label + " looks like secret key material and was rejected");
  const m = /^([0-9]{1,11})(?:\.([0-9]{1,9}))?$/.exec(t);
  if (!m) return v3SimFail(label + " must be a SOL amount like 0.05 (up to 9 decimals, no minus sign)");
  const whole = BigInt(m[1]);
  const frac = BigInt((m[2] || "").padEnd(9, "0") || "0");
  const lamports = whole * 1000000000n + frac;
  if (lamports > V3_SIM_U64_MAX) return v3SimFail(label + " is too large");
  return { ok: true, value: lamports };
}

export function formatV3SimSol(lamports) {
  const v = BigInt(lamports);
  const whole = v / 1000000000n;
  const frac = (v % 1000000000n).toString().padStart(9, "0").replace(/0+$/, "");
  return frac ? whole.toString() + "." + frac : whole.toString();
}

function v3SimCheckAddress(v, label) {
  if (typeof v !== "string") return v3SimFail(label + " must be a public Solana address");
  if (looksLikeSecretValue(v)) return v3SimFail(label + " looks like secret key material and was rejected");
  if (!isValidSolanaAddress32(v)) return v3SimFail(label + " is not a valid 32-byte Solana address");
  return { ok: true, value: v.trim() };
}

/**
 * Validate and normalise a simulator policy. Fails closed on any bad input.
 * policy = { perTxCapLamports, maxWinLamports, maxWinOps, allowlist?: string[], vaultAddress?: string, frozen?: boolean }
 * A window limit of 0 means "off", exactly as in lib.rs (a limit is only enforced when > 0;
 * if both window limits are 0 the velocity check is skipped).
 */
export function normalizeV3SimPolicy(policy) {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) return v3SimFail("policy must be an object");
  const perTx = parseV3SimLamports(policy.perTxCapLamports, "per-transaction cap");
  if (!perTx.ok) return perTx;
  const winL = parseV3SimLamports(policy.maxWinLamports, "window cap");
  if (!winL.ok) return winL;
  const opsRaw = policy.maxWinOps === undefined || policy.maxWinOps === null ? 0 : policy.maxWinOps;
  const ops = parseV3SimLamports(opsRaw, "window operation limit");
  if (!ops.ok) return ops;
  if (ops.value > V3_SIM_U32_MAX) return v3SimFail("window operation limit must fit in 32 bits");
  let vaultAddress = null;
  if (policy.vaultAddress !== undefined && policy.vaultAddress !== null && policy.vaultAddress !== "") {
    const va = v3SimCheckAddress(policy.vaultAddress, "vault address");
    if (!va.ok) return va;
    vaultAddress = va.value;
  }
  const allowlist = [];
  if (policy.allowlist !== undefined && policy.allowlist !== null) {
    if (!Array.isArray(policy.allowlist)) return v3SimFail("allowlist must be a list of public addresses");
    if (policy.allowlist.length > V3_SIM_MAX_ALLOWLIST) return v3SimFail("allowlist can hold at most " + V3_SIM_MAX_ALLOWLIST + " addresses");
    for (let i = 0; i < policy.allowlist.length; i++) {
      const a = v3SimCheckAddress(policy.allowlist[i], "allowlist entry " + (i + 1));
      if (!a.ok) return a;
      if (!allowlist.includes(a.value)) allowlist.push(a.value);
    }
  }
  if (policy.frozen !== undefined && typeof policy.frozen !== "boolean") return v3SimFail("frozen must be true or false");
  let batchRemaining = null;
  if (policy.batchRemainingLamports !== undefined && policy.batchRemainingLamports !== null) {
    const br = parseV3SimLamports(policy.batchRemainingLamports, "batch remaining");
    if (!br.ok) return br;
    batchRemaining = br.value;
  }
  return {
    ok: true,
    policy: {
      perTxCapLamports: perTx.value,
      maxWinLamports: winL.value,
      maxWinOps: ops.value,
      allowlist,
      vaultAddress,
      frozen: policy.frozen === true,
      batchRemainingLamports: batchRemaining,
    },
  };
}

function v3SimReject(base, rule, name, reason, enforcedBy) {
  return {
    ...base,
    ok: false,
    rule,
    errorName: name,
    errorCode: name && V3_SIM_ERRORS[name] !== undefined ? V3_SIM_ERRORS[name] : null,
    reason,
    enforcedBy,
    linkRefs: enforcedBy === "policy-vault-v3" ? v3SimLinksFor(rule) : [],
  };
}

/**
 * Simulate an AI agent making a sequence of spends against Policy-Vault v3 rules.
 * attempts: [{ amountLamports, destination, slot?, freezeBefore?: boolean }]
 * Returns { ok, label, error?, policy?, results: [...], finalState }.
 * Each result: { index, amountLamports, destination, slot, ok, rule, errorName, errorCode, reason,
 *                enforcedBy: "policy-vault-v3" | "agent-side-only" | "input-check" | null,
 *                agentSideAllowlist: "allowed" | "not-listed" | "not-configured",
 *                linkRefs, windowSpentAfter, windowOpsAfter, frozen }
 */
export function simulateV3AgentSpend(policy, attempts) {
  const np = normalizeV3SimPolicy(policy);
  if (!np.ok) return { ok: false, label: V3_SIM_LABEL, error: np.error, results: [] };
  const p = np.policy;
  if (!Array.isArray(attempts)) return { ok: false, label: V3_SIM_LABEL, error: "attempts must be a list", results: [] };
  if (attempts.length > V3_SIM_MAX_ATTEMPTS) return { ok: false, label: V3_SIM_LABEL, error: "too many attempts", results: [] };

  let frozen = p.frozen;
  let winStart = 0n;
  let winOps = 0n;
  let winSpent = 0n;
  let batchRem = p.batchRemainingLamports;
  const results = [];

  for (let i = 0; i < attempts.length; i++) {
    const a = attempts[i];
    const base = { index: i + 1, amountLamports: null, destination: null, slot: null, frozenBefore: frozen };
    if (!a || typeof a !== "object" || Array.isArray(a)) {
      results.push(v3SimReject(base, "invalidInput", null, "attempt " + (i + 1) + " is not an object", "input-check"));
      continue;
    }
    if (a.freezeBefore === true) frozen = true;
    const amt = parseV3SimLamports(a.amountLamports, "attempt " + (i + 1) + " amount");
    const slotP = parseV3SimLamports(a.slot === undefined || a.slot === null ? 1 : a.slot, "attempt " + (i + 1) + " slot");
    let dest = null;
    let destErr = null;
    if (a.destination !== undefined && a.destination !== null && a.destination !== "") {
      const d = v3SimCheckAddress(a.destination, "attempt " + (i + 1) + " destination");
      if (d.ok) dest = d.value; else destErr = d.error;
    }
    base.amountLamports = amt.ok ? amt.value : null;
    base.destination = dest;
    base.slot = slotP.ok ? slotP.value : null;
    base.frozenBefore = frozen;
    const listed = p.allowlist.length === 0 ? "not-configured" : (dest && p.allowlist.includes(dest) ? "allowed" : "not-listed");
    base.agentSideAllowlist = listed;

    if (!amt.ok || !slotP.ok || destErr) {
      results.push(v3SimReject(base, "invalidInput", null, !amt.ok ? amt.error : (!slotP.ok ? slotP.error : destErr), "input-check"));
      continue;
    }
    const amount = amt.value;
    const slot = slotP.value;

    // Agent-side only allowlist: the agent's own code refuses BEFORE it would ever submit a transaction,
    // so it runs ahead of every on-chain check (an unlisted destination never reaches the program).
    if (listed === "not-listed") {
      results.push(v3SimReject(base, "agentAllowlist", null, "The agent refused to submit: this destination is not on its allowlist. This check lives only in the agent's own code. Policy-Vault v3 has no destination allowlist, so the program itself would not reject this payment for its destination.", "agent-side-only"));
      continue;
    }

    // 0x13 order: self-transfer guard, then frozen status, then caps, then velocity.
    if (p.vaultAddress && dest && dest === p.vaultAddress) {
      results.push(v3SimReject(base, "selfTransfer", "ERR_SELF_TRANSFER", "The destination is the vault itself.", "policy-vault-v3"));
      continue;
    }
    if (frozen) {
      results.push(v3SimReject(base, "frozen", "ERR_FROZEN", "The vault is frozen by the kill switch, so every spend is rejected.", "policy-vault-v3"));
      continue;
    }
    if (amount > p.perTxCapLamports) {
      results.push(v3SimReject(base, "perTxCap", "ERR_CAP_EXCEEDED", "Amount " + formatV3SimSol(amount) + " SOL is above the per-transaction cap of " + formatV3SimSol(p.perTxCapLamports) + " SOL.", "policy-vault-v3"));
      continue;
    }
    if (batchRem !== null && amount > batchRem) {
      results.push(v3SimReject(base, "batchRemaining", "ERR_CAP_EXCEEDED", "Amount is above what remains of the sealed batch cap.", "policy-vault-v3"));
      continue;
    }

    // Gate 3 velocity circuit-breaker (lib.rs check_and_update_velocity).
    let nStart = winStart, nOps = winOps, nSpent = winSpent;
    if (!(p.maxWinOps === 0n && p.maxWinLamports === 0n)) {
      if (winStart === 0n || slot >= winStart + V3_SIM_VELOCITY_WINDOW_SLOTS) {
        nStart = slot; nOps = 0n; nSpent = 0n;
      }
      const nextOps = nOps + 1n;
      const nextSpent = nSpent + amount;
      if (nextOps > V3_SIM_U32_MAX || nextSpent > V3_SIM_U64_MAX) {
        results.push(v3SimReject(base, "windowOverflow", "ERR_VELOCITY_CAP_EXCEEDED", "Window counter overflow.", "policy-vault-v3"));
        continue;
      }
      if (p.maxWinOps > 0n && nextOps > p.maxWinOps) {
        results.push(v3SimReject(base, "windowOps", "ERR_VELOCITY_CAP_EXCEEDED", "This would be spend number " + nextOps.toString() + " in the current ~1 hour window, above the limit of " + p.maxWinOps.toString() + ".", "policy-vault-v3"));
        continue;
      }
      if (p.maxWinLamports > 0n && nextSpent > p.maxWinLamports) {
        results.push(v3SimReject(base, "windowLamports", "ERR_VELOCITY_CAP_EXCEEDED", "Window spending would reach " + formatV3SimSol(nextSpent) + " SOL, above the window cap of " + formatV3SimSol(p.maxWinLamports) + " SOL.", "policy-vault-v3"));
        continue;
      }
      nOps = nextOps; nSpent = nextSpent;
      winStart = nStart; winOps = nOps; winSpent = nSpent;
    }
    if (batchRem !== null) batchRem -= amount;
    results.push({
      ...base,
      ok: true,
      rule: null,
      errorName: null,
      errorCode: null,
      reason: "Within the per-transaction cap and the window limits.",
      enforcedBy: null,
      linkRefs: [],
      windowSpentAfter: winSpent,
      windowOpsAfter: winOps,
      frozen,
    });
  }
  for (const r of results) {
    if (r.windowSpentAfter === undefined) { r.windowSpentAfter = winSpent; r.windowOpsAfter = winOps; }
    if (r.frozen === undefined) r.frozen = frozen;
  }
  return {
    ok: true,
    label: V3_SIM_LABEL,
    policy: p,
    results,
    finalState: { frozen, winStartSlot: winStart, winOps, winSpentLamports: winSpent },
  };
}

/**
 * Build the demo agent script for the sandbox: purchases sized from the policy so that,
 * with the default limits, attempts 1 and 2 pass and attempt 3 is rejected by a v3 rule.
 * Returns { attempts, plannedRejectRule } — plannedRejectRule is informational only.
 */
export function buildV3AgentDemoAttempts(policy, destinations) {
  const np = normalizeV3SimPolicy(policy);
  if (!np.ok) return { ok: false, error: np.error, attempts: [] };
  const p = np.policy;
  const dests = Array.isArray(destinations) && destinations.length ? destinations : p.allowlist;
  const pick = (i) => (dests.length ? dests[i % dests.length] : undefined);
  const P = p.perTxCapLamports;
  const W = p.maxWinLamports;
  // Prefer a window-cap rejection on attempt 3: two purchases of floor(W/2) fit, three do not.
  let amount = P / 2n;
  let rule = "perTxCap";
  if (W > 0n) {
    const half = W / 2n;
    const cand = P > 0n ? (half < P ? half : P) : half;
    if (cand > 0n && 2n * cand <= W && 3n * cand > W && (p.maxWinOps === 0n || p.maxWinOps >= 3n)) {
      amount = cand;
      rule = "windowLamports";
    }
  }
  if (amount === 0n) amount = 1n;
  if (p.maxWinOps === 2n && (P === 0n || amount <= P)) rule = "windowOps";
  const attempts = [0, 1, 2].map((i) => ({ amountLamports: amount, destination: pick(i), slot: 1 }));
  if (rule === "perTxCap" && P < V3_SIM_U64_MAX) attempts[2] = { amountLamports: P + 1n, destination: pick(2), slot: 0 };
  return { ok: true, attempts, plannedRejectRule: rule, purchaseLamports: amount };
}
