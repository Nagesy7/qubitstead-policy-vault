/* QubitStead Wave 6 — PDA Upgrade-Authority PQ-Gated Deployment Workflow
   Builds exact Solana BPFLoaderUpgradeable governance instructions (SetAuthority=4, Upgrade=3)
   and canonical QBTSTD:PQ-UPGRADE:v1 approval digests binding a Policy-Vault v3 PDA as the
   program's UpgradeAuthority — moving /pq-deploy beyond attestation-only.
   Zero external dependencies; runs identically in Node and browser (connect-src 'none').
   Developer-reviewed, not independently audited. */

import { PQ_SCHEMES } from "./pq-verifier-registry.mjs";

export const BPF_LOADER_UPGRADEABLE_PROGRAM_ID = "BPFLoaderUpgradeab1e11111111111111111111111";
export const PQ_UPGRADE_DOMAIN = "QBTSTD:PQ-UPGRADE:v1";

const B58_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const UINT_RE = /^\d+$/;
const MAX_U64 = 0xffffffffffffffffn;
const te = new TextEncoder();

const ALLOWED_NETWORKS = new Set(["mainnet", "mainnet-beta", "devnet", "edgenet"]);

function assertBase58(val, label) {
  const s = String(val || "").trim();
  if (!B58_RE.test(s)) throw new Error(`${label} must be a valid Solana Base58 address`);
  return s;
}

export function normalizeNetwork(network = "devnet") {
  const raw = String(network || "").trim().toLowerCase();
  const stripped = raw.startsWith("solana-") ? raw.slice("solana-".length) : raw;
  if (!ALLOWED_NETWORKS.has(stripped)) {
    throw new Error(`Unsupported network "${network}" (allowed: mainnet, mainnet-beta, devnet, edgenet)`);
  }
  return stripped === "mainnet-beta" ? "mainnet" : stripped;
}

export function parseStrictU64Nonce(val) {
  if (typeof val === "bigint") {
    if (val < 0n || val > MAX_U64) throw new Error("expectedNonce must be a valid u64 (0..2^64-1)");
    return val;
  }
  if (typeof val === "number") {
    if (!Number.isSafeInteger(val) || val < 0) throw new Error("expectedNonce must be a non-negative integer");
    return BigInt(val);
  }
  if (typeof val === "string") {
    const s = val.trim();
    if (!UINT_RE.test(s)) throw new Error("expectedNonce must be a base-10 unsigned integer string");
    const n = BigInt(s);
    if (n > MAX_U64) throw new Error("expectedNonce exceeds u64 max");
    return n;
  }
  throw new Error("expectedNonce must be a u64 integer");
}

function u32le(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

function u8ToHex(u) {
  let s = "";
  for (let i = 0; i < u.length; i++) s += u[i].toString(16).padStart(2, "0");
  return s;
}

function u8ToB64(u) {
  let s = "";
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  if (typeof btoa === "function") return btoa(s);
  return Buffer.from(u).toString("base64");
}

export const EDGENET_VERIFIER_PATHS = Object.freeze({
  "falcon-512": Object.freeze({
    verifierId: 0,
    algId: "falcon-512",
    standard: "NIST FN-DSA (Draft)",
    mainnetReady: true,
    devnetReady: true,
    edgenetReady: true,
    cpiSlot: "primary-sbf",
    notes: "Active on immutable Mainnet Policy-Vault v3 (G23M...) and Devnet reference (Hqtpsu...).",
  }),
  "ml-dsa-44": Object.freeze({
    verifierId: 1,
    algId: "ml-dsa-44",
    standard: "NIST FIPS 204",
    mainnetReady: false,
    devnetReady: true,
    edgenetReady: true,
    cpiSlot: "edgenet-mldsa44-syscall-or-cpi",
    notes: "Ready for Solana Edgenet / Devnet V2 ML-DSA-44 CPI & native precompile migration.",
  }),
  "slh-dsa-sha2-128s": Object.freeze({
    verifierId: 3,
    algId: "slh-dsa-sha2-128s",
    standard: "NIST FIPS 205",
    mainnetReady: false,
    devnetReady: true,
    edgenetReady: true,
    cpiSlot: "hash-based-stateless-cpi",
    notes: "Conservative stateless hash-based fallback path (zero lattice assumptions) for Devnet/Edgenet.",
  }),
});

export function resolveOnChainVerifierPath(algId, network = "devnet") {
  const key = String(algId || "").trim().toLowerCase();
  const net = normalizeNetwork(network);
  const entry = EDGENET_VERIFIER_PATHS[key];
  if (!entry) throw new Error(`No on-chain verifier path registered for algorithm "${algId}"`);
  const ready =
    net === "mainnet"
      ? entry.mainnetReady
      : net === "edgenet"
        ? entry.edgenetReady
        : entry.devnetReady;
  return { ...entry, network: net, ready };
}

/* Exact Solana UpgradeableLoaderInstruction::SetAuthority (discriminant = 4, u32 LE) */
export function buildSetUpgradeAuthorityData() {
  return u32le(4);
}

/* Exact Solana UpgradeableLoaderInstruction::Upgrade (discriminant = 3, u32 LE) */
export function buildUpgradeProgramData() {
  return u32le(3);
}

/* Canonical SHA-256 digest that a PQ root/guardian key signs to authorize a PDA-gated program upgrade */
export async function buildPqUpgradeApprovalDigest({
  programId,
  programDataAddress,
  bufferAddress,
  vaultAuthorityPda,
  spillAddress,
  elfSha256Hex,
  expectedNonce = 0n,
  network = "solana-devnet",
  algId = "falcon-512",
}) {
  const pid = assertBase58(programId, "programId");
  const pda = assertBase58(programDataAddress, "programDataAddress");
  const buf = assertBase58(bufferAddress, "bufferAddress");
  const vault = assertBase58(vaultAuthorityPda, "vaultAuthorityPda");
  const spill = assertBase58(spillAddress || vault, "spillAddress");
  if (pid === pda) throw new Error("programId and programDataAddress must be distinct");
  if (buf === pid || buf === pda) throw new Error("bufferAddress must be distinct from programId and programDataAddress");
  const elf = String(elfSha256Hex || "").trim().toLowerCase();
  if (!HEX64_RE.test(elf)) throw new Error("elfSha256Hex must be a 64-character SHA-256 hex digest");
  const nonce = parseStrictU64Nonce(expectedNonce);
  const verifierInfo = resolveOnChainVerifierPath(algId, network);
  if (!verifierInfo.ready) {
    throw new Error(`Verifier "${verifierInfo.algId}" (vid ${verifierInfo.verifierId}) is not ready on "${verifierInfo.network}"`);
  }

  const canonical = `${PQ_UPGRADE_DOMAIN}|net=${verifierInfo.network}|alg=${verifierInfo.algId}|vid=${verifierInfo.verifierId}|prog=${pid}|progdata=${pda}|buf=${buf}|vault_pda=${vault}|spill=${spill}|elf=${elf}|nonce=${nonce}`;
  const dig = new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(canonical)));
  return {
    domain: PQ_UPGRADE_DOMAIN,
    network: verifierInfo.network,
    algId: verifierInfo.algId,
    verifierId: verifierInfo.verifierId,
    canonical,
    digestHex: u8ToHex(dig),
  };
}

/* Build complete PDA-gated upgrade governance proposal (SetAuthority + Upgrade + CLI commands) */
export async function buildPqGatedUpgradeProposal({
  programId,
  programDataAddress,
  bufferAddress,
  vaultAuthorityPda,
  spillAddress,
  elfSha256Hex,
  expectedNonce = 0n,
  network = "solana-devnet",
  algId = "falcon-512",
}) {
  const pid = assertBase58(programId, "programId");
  const pda = assertBase58(programDataAddress, "programDataAddress");
  const buf = assertBase58(bufferAddress, "bufferAddress");
  const vault = assertBase58(vaultAuthorityPda, "vaultAuthorityPda");
  const spill = assertBase58(spillAddress || vault, "spillAddress");
  const verifierInfo = resolveOnChainVerifierPath(algId, network);

  const approval = await buildPqUpgradeApprovalDigest({
    programId: pid,
    programDataAddress: pda,
    bufferAddress: buf,
    vaultAuthorityPda: vault,
    spillAddress: spill,
    elfSha256Hex,
    expectedNonce,
    network: verifierInfo.network,
    algId: verifierInfo.algId,
  });

  const setAuthBytes = buildSetUpgradeAuthorityData();
  const upgradeBytes = buildUpgradeProgramData();

  return {
    schema: "QBTSTD:PQ-UPGRADE-PROPOSAL:v1",
    network: verifierInfo.network,
    loaderProgramId: BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
    programId: pid,
    programDataAddress: pda,
    bufferAddress: buf,
    vaultAuthorityPda: vault,
    spillAddress: spill,
    elfSha256Hex: String(elfSha256Hex).trim().toLowerCase(),
    algId: verifierInfo.algId,
    verifierId: verifierInfo.verifierId,
    verifierPath: verifierInfo,
    approval,
    step1_transferAuthorityToVaultPda: {
      instruction: "BPFLoaderUpgradeable::SetAuthority",
      discriminantU32Le: 4,
      dataHex: u8ToHex(setAuthBytes),
      dataBase64: u8ToB64(setAuthBytes),
      accounts: [
        { role: "programData", pubkey: pda, isWritable: true, isSigner: false },
        { role: "currentAuthority", pubkey: "<CURRENT_UPGRADE_AUTHORITY>", isWritable: false, isSigner: true },
        { role: "newAuthorityVaultPda", pubkey: vault, isWritable: false, isSigner: false },
      ],
      cli: `solana program set-upgrade-authority ${pid} --new-upgrade-authority ${vault} --skip-new-upgrade-authority-signer-check`,
    },
    step2_pqGatedUpgradeViaVaultCpi: {
      instruction: "BPFLoaderUpgradeable::Upgrade",
      discriminantU32Le: 3,
      dataHex: u8ToHex(upgradeBytes),
      dataBase64: u8ToB64(upgradeBytes),
      accounts: [
        { role: "programData", pubkey: pda, isWritable: true, isSigner: false },
        { role: "program", pubkey: pid, isWritable: true, isSigner: false },
        { role: "buffer", pubkey: buf, isWritable: true, isSigner: false },
        { role: "spill", pubkey: spill, isWritable: true, isSigner: false },
        { role: "rentSysvar", pubkey: "SysvarRent111111111111111111111111111111111", isWritable: false, isSigner: false },
        { role: "clockSysvar", pubkey: "SysvarC1ock11111111111111111111111111111111", isWritable: false, isSigner: false },
        { role: "vaultAuthorityPdaSigner", pubkey: vault, isWritable: false, isSigner: true },
      ],
    },
  };
}

/* Wave 7.10 r2 — QBTSTD:CI-ATTEST:v1 (Registry-Dispatched PQ CI Attestation Receipts + N-of-M Quorum) */
export const CI_ATTEST_DOMAIN = "QBTSTD:CI-ATTEST:v1";

function resolveCiAttestScheme(algId) {
  const key = String(algId || "").trim().toLowerCase();
  const byId = Object.prototype.hasOwnProperty.call(PQ_SCHEMES, key) ? PQ_SCHEMES[key] : null;
  if (!byId || !byId.pqSafe || byId.deprecated || !Number.isInteger(byId.verifierId)) {
    throw new Error(`Unsupported or deprecated CI attestation PQ scheme "${algId}"`);
  }
  return { algId: String(byId.algId).toLowerCase(), verifierId: byId.verifierId };
}

export const CI_ATTEST_ALLOWED_ALGS = Object.freeze(
  Object.values(PQ_SCHEMES)
    .filter((s) => s && s.pqSafe && !s.deprecated && Number.isInteger(s.verifierId))
    .map((s) => String(s.algId).toLowerCase())
);

const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const COMMIT_RE = /^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$/;
const SIGNER_ID_RE = /^[A-Za-z0-9._:@/-]{1,64}$/;
const CHECK_RE = /^[A-Za-z0-9._:=+\/-]{1,96}$/;
const PUBKEY_HEX_RE = /^[0-9a-fA-F]{64,8192}$/;
const MAX_CI_ATTEST_TTL_SEC = 30 * 24 * 3600;
const ALLOWED_ATTEST_KEYS = new Set([
  "repo", "commitSha", "manifestSha256", "checks", "changedPaths",
  "exitCode", "signerId", "algId", "pkHash", "signerPubkeyHex",
  "issuedAtSec", "expiresAtSec",
]);

const SAFE_REL_PATH_RE = /^[A-Za-z0-9._\/-]+$/;
function sanitizeRelPath(p) {
  const s = String(p || "").trim();
  if (!s || s.length > 256 || s.startsWith("/") || s.includes("..") || !SAFE_REL_PATH_RE.test(s)) {
    throw new Error(`Invalid relative path: "${s}"`);
  }
  return s;
}

export async function buildCiAttestationPreimage(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("CI attestation input must be a plain object");
  }
  for (const k of Object.keys(input)) {
    if (!ALLOWED_ATTEST_KEYS.has(k)) {
      throw new Error(`Unexpected field in CI attestation input: "${k}"`);
    }
  }
  const {
    repo,
    commitSha,
    manifestSha256,
    checks = [],
    changedPaths = [],
    exitCode = 0,
    signerId,
    algId = "ml-dsa-44",
    pkHash,
    signerPubkeyHex = "",
    issuedAtSec,
    expiresAtSec,
  } = input;

  if (exitCode !== 0) throw new Error("CI attestation requires exitCode === 0 (fail-closed)");
  const r = String(repo || "").trim();
  if (!REPO_RE.test(r)) throw new Error("repo must be in owner/name format");
  const commit = String(commitSha || "").trim().toLowerCase();
  if (!COMMIT_RE.test(commit)) throw new Error("commitSha must be a 40- or 64-character hex SHA");
  const manifest = String(manifestSha256 || "").trim().toLowerCase();
  if (!HEX64_RE.test(manifest)) throw new Error("manifestSha256 must be a 64-character hex SHA-256");
  const sid = String(signerId || "").trim();
  if (!SIGNER_ID_RE.test(sid)) throw new Error("signerId must be a safe 1..64 char identifier");
  const { algId: alg, verifierId } = resolveCiAttestScheme(algId);
  const pk = String(pkHash || "").trim().toLowerCase();
  if (!HEX64_RE.test(pk)) throw new Error("pkHash must be a 64-character hex SHA-256");
  const pkHex = String(signerPubkeyHex || "").trim().toLowerCase();
  if (pkHex && (!PUBKEY_HEX_RE.test(pkHex) || pkHex.length % 2 !== 0)) {
    throw new Error("signerPubkeyHex must be valid even-length hex when provided");
  }
  if (!Number.isSafeInteger(issuedAtSec) || issuedAtSec < 0) throw new Error("issuedAtSec must be a non-negative integer");
  if (!Number.isSafeInteger(expiresAtSec) || expiresAtSec < issuedAtSec) throw new Error("expiresAtSec must be >= issuedAtSec");
  if (expiresAtSec - issuedAtSec > MAX_CI_ATTEST_TTL_SEC) throw new Error("CI attestation TTL exceeds 30-day maximum");
  if (!Array.isArray(checks) || !Array.isArray(changedPaths)) throw new Error("checks and changedPaths must be arrays");

  const normChecks = Array.from(new Set(checks.map((c) => {
    const s = String(c || "").trim();
    if (!CHECK_RE.test(s)) throw new Error(`Invalid check entry "${s}"`);
    return s;
  }))).sort();

  const normPaths = Array.from(new Set(changedPaths.map(sanitizeRelPath))).sort();

  const canonicalObj = {
    algId: alg,
    changedPaths: normPaths,
    checks: normChecks,
    commitSha: commit,
    domain: CI_ATTEST_DOMAIN,
    exitCode: 0,
    expiresAtSec,
    issuedAtSec,
    manifestSha256: manifest,
    pkHash: pk,
    repo: r,
    signerId: sid,
    signerPubkeyHex: pkHex,
    verifierId,
  };
  const canonical = JSON.stringify(canonicalObj);
  const digestBuf = await crypto.subtle.digest("SHA-256", te.encode(canonical));
  const digestHex = u8ToHex(new Uint8Array(digestBuf));

  return {
    schema: CI_ATTEST_DOMAIN,
    repo: r,
    commitSha: commit,
    manifestSha256: manifest,
    checks: normChecks,
    changedPaths: normPaths,
    exitCode: 0,
    signerId: sid,
    algId: alg,
    verifierId,
    pkHash: pk,
    signerPubkeyHex: pkHex,
    issuedAtSec,
    expiresAtSec,
    canonical,
    digestHex,
  };
}

export async function evaluateCiAttestationQuorum({
  receipts,
  requiredQuorum = 1,
  allowedSigners = null,
  expectedRepo,
  expectedCommitSha,
  expectedManifestSha256,
  nowSec = Math.floor(Date.now() / 1000),
  verifyFn,
} = {}) {
  if (!Number.isSafeInteger(requiredQuorum) || requiredQuorum < 1) {
    throw new Error("requiredQuorum must be a positive integer");
  }
  if (typeof verifyFn !== "function") {
    return { ok: false, validCount: 0, requiredQuorum, validSigners: [], rejected: ["missing-verifyFn"] };
  }
  if (!Array.isArray(receipts)) {
    return { ok: false, validCount: 0, requiredQuorum, validSigners: [], rejected: ["invalid-receipts-array"] };
  }
  const allowSet = allowedSigners
    ? new Set(Array.from(allowedSigners, (s) => String(s).trim()))
    : null;
  const expRepo = String(expectedRepo || "").trim();
  const expCommit = String(expectedCommitSha || "").trim().toLowerCase();
  const expManifest = String(expectedManifestSha256 || "").trim().toLowerCase();

  const seenSigners = new Set();
  const seenPkHashes = new Set();
  const seenPubkeyHex = new Set();
  const validSigners = [];
  const rejected = [];

  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    try {
      if (!r || typeof r !== "object" || r.schema !== CI_ATTEST_DOMAIN) {
        rejected.push(`#${i}:invalid-schema`);
        continue;
      }
      const rebuilt = await buildCiAttestationPreimage({
        repo: r.repo,
        commitSha: r.commitSha,
        manifestSha256: r.manifestSha256,
        checks: r.checks || [],
        changedPaths: r.changedPaths || [],
        exitCode: r.exitCode ?? 0,
        signerId: r.signerId,
        algId: r.algId,
        pkHash: r.pkHash,
        signerPubkeyHex: r.signerPubkeyHex || "",
        issuedAtSec: r.issuedAtSec,
        expiresAtSec: r.expiresAtSec,
      });
      if (String(r.digestHex || "").toLowerCase() !== rebuilt.digestHex) {
        rejected.push(`#${i}:digest-mismatch`);
        continue;
      }
      if (rebuilt.repo !== expRepo || rebuilt.commitSha !== expCommit || rebuilt.manifestSha256 !== expManifest) {
        rejected.push(`#${i}:target-mismatch`);
        continue;
      }
      if (nowSec < rebuilt.issuedAtSec || nowSec > rebuilt.expiresAtSec) {
        rejected.push(`#${i}:outside-validity-window`);
        continue;
      }
      if (allowSet && !allowSet.has(rebuilt.signerId) && !allowSet.has(`${rebuilt.signerId}:${rebuilt.pkHash}`)) {
        rejected.push(`#${i}:unauthorized-signer`);
        continue;
      }
      if (
        seenSigners.has(rebuilt.signerId) ||
        seenPkHashes.has(rebuilt.pkHash) ||
        (rebuilt.signerPubkeyHex && seenPubkeyHex.has(rebuilt.signerPubkeyHex))
      ) {
        rejected.push(`#${i}:duplicate-signer-or-key`);
        continue;
      }
      const sigOk = await verifyFn({
        receipt: r,
        canonical: rebuilt.canonical,
        digestHex: rebuilt.digestHex,
        algId: rebuilt.algId,
        verifierId: rebuilt.verifierId,
      });
      if (sigOk !== true) {
        rejected.push(`#${i}:invalid-signature`);
        continue;
      }
      seenSigners.add(rebuilt.signerId);
      seenPkHashes.add(rebuilt.pkHash);
      if (rebuilt.signerPubkeyHex) seenPubkeyHex.add(rebuilt.signerPubkeyHex);
      validSigners.push({ signerId: rebuilt.signerId, algId: rebuilt.algId, verifierId: rebuilt.verifierId, pkHash: rebuilt.pkHash });
    } catch (err) {
      rejected.push(`#${i}:${err?.message || "malformed"}`);
    }
  }

  return {
    ok: validSigners.length >= requiredQuorum,
    validCount: validSigners.length,
    requiredQuorum,
    validSigners,
    rejected,
  };
}

export function buildCiAttestGithubActionYaml({
  manifestPath = "manifest.sha256",
  receiptsDir = ".ci-attest",
  quorum = 2,
} = {}) {
  const m = sanitizeRelPath(manifestPath);
  const d = sanitizeRelPath(receiptsDir);
  const q = Number.isSafeInteger(quorum) && quorum >= 1 ? quorum : 2;
  return [
    "name: QBTSTD PQ CI Attestation Gate",
    "on:",
    "  push:",
    "    branches: [main]",
    "  pull_request:",
    "    branches: [main]",
    "jobs:",
    "  verify-pq-attestations:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      - uses: actions/setup-node@v4",
    "        with:",
    "          node-version: \"22\"",
    "      - name: Verify local manifest SHA-256",
    `        run: sha256sum -c ${m}`,
    `      - name: Verify ${q}-of-M QBTSTD:CI-ATTEST:v1 receipts`,
    `        run: node scripts/verify-ci-attest.mjs --manifest ${m} --receipts ${d} --quorum ${q}`,
    "",
  ].join("\n");
}
