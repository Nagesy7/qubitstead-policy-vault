// Policy-Vault v3 XMSS-64 / WOTS+ signer and verifier, salted 768-byte format.
//
// Signature format, selected by the TARGET PROGRAM (see v3XmssFormatForProgram):
//   salted-768 (v3 Mainnet G23M... and v3 Devnet Hqtpsu..., ELF SHA-256 430ef59c...391fcf):
//     salt(16) || wots_sig(35 * 16 = 560) || auth_path(6 * 32 = 192) = 768 bytes
//     rmsg   = sha256("QS-RMSG" || salt || program_id || vault || [tree_domain, leaf_index] || msg_full)
//     digits = 32 base-16 digits of rmsg[0..16], then 3 checksum digits
//   legacy-752 (v2.3.1 Mainnet 7VJJ..., ELF SHA-256 ee6bff60...f802; Devnet v2.2 E7u4...):
//     wots_sig(560) || auth_path(192) = 752 bytes, digits taken from msg_full[0..16]
//   Shared:
//     sk[c]    = sha256("QS-WOTS22-SK" || seed || [domain, leaf, c])[0..16]
//     chain    = sha256("QS-WOTS22" || program_id || vault || [domain, leaf, c, step] || cur)[0..16]
//     leaf_pk  = sha256("QS-WOTSPK22" || program_id || vault || [domain, leaf] || tips)
//     node     = sha256("QS-XMSS22" || program_id || vault || [domain, level] || left || right)
//
// One-time leaf safety:
//   A leaf counts as spent the moment its signature is produced, even if the transaction
//   later fails or is never broadcast. The signer records the leaf in a LOCAL store BEFORE
//   returning the signature, refuses any leaf already recorded (whatever the chain says),
//   and picks the next sequential leaf as max(local next, on-chain next).
//   Each tree must have exactly one signer: the key-value store is not atomic across
//   browser tabs or machines.
//
// Zero dependencies beyond this package. Works in browsers and Node >= 18.

import { sha256, concatBytes, utf8, encodeBase58 } from "../bytes.mjs";
import { simulateV3AgentSpend } from "./freeqdex-core.mjs";

const WOTS_N = 16;
const WOTS_CHAINS = 35;
const WOTS_SIG_LEN = WOTS_CHAINS * WOTS_N; // 560
const XMSS_DEPTH = 6;
const XMSS_LEAVES = 64;
const AUTH_LEN = XMSS_DEPTH * 32; // 192

export const V3_XMSS_SALT_LEN = 16;
export const V3_XMSS_SIG_LEN = V3_XMSS_SALT_LEN + WOTS_SIG_LEN + AUTH_LEN; // 768
export const V3_XMSS_SIG_LEN_LEGACY = WOTS_SIG_LEN + AUTH_LEN; // 752

export const XMSS_TREE_PRIMARY = 0;
export const XMSS_TREE_KILL = 1;
export const XMSS_TREE_VOUCHER = 2;

export const V3_XMSS_FORMAT_SALTED_768 = "salted-768";
export const V3_XMSS_FORMAT_LEGACY_752 = "legacy-752";

/** Programs whose CURRENT deployed ELF uses the salted 768-byte XMSS signature. */
export const V3_XMSS_SALTED_768_PROGRAMS = Object.freeze({
  G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa: "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf",
  HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP: "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf",
});
/** Programs whose deployed ELF uses the older unsalted 752-byte XMSS signature. */
export const V3_XMSS_LEGACY_752_PROGRAMS = Object.freeze({
  "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH": "ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802",
  E7u4h2sCLr5qQrfS1A8kBoJpjPzSD7aJiCRwsfMRtCzJ: "3e0a27692ac31a8dd612e364d0051d1154c5f75a4149ca8a93297f9835bbd5bf",
});

const ELF_FORMATS = Object.freeze({
  "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf": V3_XMSS_FORMAT_SALTED_768,
  "ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802": V3_XMSS_FORMAT_LEGACY_752,
  "3e0a27692ac31a8dd612e364d0051d1154c5f75a4149ca8a93297f9835bbd5bf": V3_XMSS_FORMAT_LEGACY_752,
});

/**
 * Pick the XMSS signature format for a target program id and/or ELF SHA-256.
 * Unknown targets fail closed (throw) rather than guessing a format.
 */
export function v3XmssFormatForProgram({ programId, elfSha256 } = {}) {
  let byProgram = null;
  let byElf = null;
  if (programId !== undefined && programId !== null) {
    if (V3_XMSS_SALTED_768_PROGRAMS[programId]) byProgram = V3_XMSS_FORMAT_SALTED_768;
    else if (V3_XMSS_LEGACY_752_PROGRAMS[programId]) byProgram = V3_XMSS_FORMAT_LEGACY_752;
    else throw new Error("unknown target program for XMSS format selection: " + String(programId));
  }
  if (elfSha256 !== undefined && elfSha256 !== null) {
    byElf = ELF_FORMATS[String(elfSha256).toLowerCase()] ?? null;
    if (!byElf) throw new Error("unknown target ELF SHA-256 for XMSS format selection");
  }
  if (byProgram && byElf && byProgram !== byElf) throw new Error("program id and ELF SHA-256 disagree on XMSS format");
  const fmt = byProgram ?? byElf;
  if (!fmt) throw new Error("programId or elfSha256 is required to select the XMSS format");
  return fmt;
}

export function v3XmssSigLenForFormat(format) {
  if (format === V3_XMSS_FORMAT_SALTED_768) return V3_XMSS_SIG_LEN;
  if (format === V3_XMSS_FORMAT_LEGACY_752) return V3_XMSS_SIG_LEN_LEGACY;
  throw new Error("unknown XMSS format: " + String(format));
}

function asBytes(v, len, label) {
  let b = v;
  if (typeof v === "string" && /^[0-9a-fA-F]*$/.test(v) && v.length % 2 === 0) {
    b = new Uint8Array(v.length / 2);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(v.slice(i * 2, i * 2 + 2), 16);
  }
  if (!(b instanceof Uint8Array)) throw new Error(label + " must be bytes or hex");
  if (len !== null && b.length !== len) throw new Error(label + " must be " + len + " bytes");
  return b;
}

function checkDomain(d) {
  const n = Number(d);
  if (!Number.isInteger(n) || n < 0 || n > 255) throw new Error("treeDomain must be a byte");
  return n;
}
function checkLeaf(i) {
  const n = Number(i);
  if (!Number.isInteger(n) || n < 0 || n >= XMSS_LEAVES) throw new Error("leafIndex must be 0..63");
  return n;
}

const TAG_SK = utf8("QS-WOTS22-SK");
const TAG_CHAIN = utf8("QS-WOTS22");
const TAG_LEAF = utf8("QS-WOTSPK22");
const TAG_NODE = utf8("QS-XMSS22");
const TAG_RMSG = utf8("QS-RMSG");

function chainStep(programId, vault, domain, leaf, chain, step, cur) {
  return sha256(TAG_CHAIN, programId, vault, new Uint8Array([domain, leaf, chain, step]), cur).subarray(0, WOTS_N);
}

function leafSecret(seed, domain, leaf, chain) {
  return sha256(TAG_SK, seed, new Uint8Array([domain, leaf, chain])).subarray(0, WOTS_N);
}

function leafPublicKey(seed, programId, vault, domain, leaf) {
  const tips = new Uint8Array(WOTS_SIG_LEN);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = leafSecret(seed, domain, leaf, c);
    for (let step = 0; step < 15; step++) cur = chainStep(programId, vault, domain, leaf, c, step, cur);
    tips.set(cur, c * WOTS_N);
  }
  return sha256(TAG_LEAF, programId, vault, new Uint8Array([domain, leaf]), tips);
}

// Secret seeds live only here, never as a property of the tree object.
const treeSeeds = new WeakMap();
function seedOf(tree) {
  const s = tree && typeof tree === "object" ? treeSeeds.get(tree) : undefined;
  if (!(s instanceof Uint8Array)) throw new Error("tree from deriveV3XmssTree is required");
  return s;
}

/**
 * Derive a 64-leaf XMSS tree from a 32-byte seed. The seed is secret: keep it offline.
 * Returns public data only: { programId, vault, treeDomain, levels, root }.
 * The seed is copied into a private WeakMap and is not reachable from the returned object.
 */
export function deriveV3XmssTree({ seed, programId, vault, treeDomain }) {
  const s = new Uint8Array(asBytes(seed, 32, "seed"));
  const p = asBytes(programId, 32, "programId");
  const v = asBytes(vault, 32, "vault");
  const d = checkDomain(treeDomain);
  const leaves = [];
  for (let i = 0; i < XMSS_LEAVES; i++) leaves.push(leafPublicKey(s, p, v, d, i));
  const levels = [leaves];
  for (let lvl = 0; lvl < XMSS_DEPTH; lvl++) {
    const prev = levels[lvl];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(sha256(TAG_NODE, p, v, new Uint8Array([d, lvl]), prev[i], prev[i + 1]));
    }
    levels.push(next);
  }
  const tree = { programId: p, vault: v, treeDomain: d, levels, root: levels[XMSS_DEPTH][0] };
  treeSeeds.set(tree, s);
  return tree;
}

function digitsFor(msg16) {
  const digits = new Uint8Array(WOTS_CHAINS);
  let csum = 0;
  for (let i = 0; i < 16; i++) {
    const hi = (msg16[i] >> 4) & 0x0f;
    const lo = msg16[i] & 0x0f;
    digits[2 * i] = hi;
    digits[2 * i + 1] = lo;
    csum += (15 - hi) + (15 - lo);
  }
  digits[32] = (csum >> 8) & 0x0f;
  digits[33] = (csum >> 4) & 0x0f;
  digits[34] = csum & 0x0f;
  return digits;
}

function saltedMessage16(salt, programId, vault, domain, leaf, msgFull) {
  return sha256(TAG_RMSG, salt, programId, vault, new Uint8Array([domain, leaf]), msgFull).subarray(0, 16);
}

function wotsSign(tree, leaf, digits) {
  const { programId, vault, treeDomain } = tree;
  const seed = seedOf(tree);
  const out = new Uint8Array(WOTS_SIG_LEN);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = leafSecret(seed, treeDomain, leaf, c);
    for (let step = 0; step < digits[c]; step++) cur = chainStep(programId, vault, treeDomain, leaf, c, step, cur);
    out.set(cur, c * WOTS_N);
  }
  return out;
}

function authPath(tree, leaf) {
  const out = new Uint8Array(AUTH_LEN);
  let pos = leaf;
  for (let lvl = 0; lvl < XMSS_DEPTH; lvl++) {
    out.set(tree.levels[lvl][pos ^ 1], lvl * 32);
    pos >>= 1;
  }
  return out;
}

function randomSalt() {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== "function") throw new Error("crypto.getRandomValues is required to generate the XMSS salt");
  return c.getRandomValues(new Uint8Array(V3_XMSS_SALT_LEN));
}

function signRaw(tree, leafIndex, msgFull, options = {}) {
  seedOf(tree);
  const leaf = checkLeaf(leafIndex);
  const msg = asBytes(msgFull, 32, "msgFull");
  const format = options.format ?? V3_XMSS_FORMAT_SALTED_768;
  if (format === V3_XMSS_FORMAT_LEGACY_752) {
    if (options.testSalt !== undefined) throw new Error("testSalt is not used by the legacy 752-byte format");
    return concatBytes(wotsSign(tree, leaf, digitsFor(msg.subarray(0, 16))), authPath(tree, leaf));
  }
  if (format !== V3_XMSS_FORMAT_SALTED_768) throw new Error("unknown XMSS format: " + String(format));
  const salt = options.testSalt !== undefined ? asBytes(options.testSalt, V3_XMSS_SALT_LEN, "testSalt") : randomSalt();
  const digits = digitsFor(saltedMessage16(salt, tree.programId, tree.vault, tree.treeDomain, leaf, msg));
  return concatBytes(salt, wotsSign(tree, leaf, digits), authPath(tree, leaf));
}

/**
 * Sign with a caller-chosen leaf. options.leafStore is REQUIRED: the leaf is persisted
 * there before signing, and a leaf already recorded is refused.
 * format defaults to salted-768. A deterministic salt is accepted only for tests
 * (options.testSalt together with options.__unsafeTestOnly === true), never on Mainnet.
 * Otherwise the salt comes from crypto.getRandomValues.
 * Primary trees require options.chainNextLeaf and either options.preflight or
 * options.skipSpendPreflight === true on every call.
 * Each tree must have exactly one signer, because the key-value store is not atomic
 * across browser tabs or machines.
 */
export function signV3XmssRaw(tree, leafIndex, msgFull, options = {}) {
  const store = options ? options.leafStore : undefined;
  assertStore(store);
  const signer = createV3XmssSigner({ tree, leafStore: store, programId: options.programId, elfSha256: options.elfSha256, format: options.format ?? (options.programId || options.elfSha256 ? undefined : V3_XMSS_FORMAT_SALTED_768) });
  const sequential = tree.treeDomain === XMSS_TREE_PRIMARY;
  return signer.sign({
    msgFull,
    leafIndex: checkLeaf(leafIndex),
    sequential,
    chainNextLeaf: options.chainNextLeaf,
    chainUsedBitmap: options.chainUsedBitmap,
    spend: options.spend,
    preflight: options.preflight,
    skipSpendPreflight: options.skipSpendPreflight,
    testSalt: options.testSalt,
    __unsafeTestOnly: options.__unsafeTestOnly,
  }).signature;
}

/**
 * Verify an XMSS-64 signature. format defaults to salted-768; pass
 * format: "legacy-752" explicitly to verify the older unsalted layout.
 */
export function verifyV3Xmss(sigAndAuth, { programId, vault, treeDomain, leafIndex, msgFull, expectedRoot, format = V3_XMSS_FORMAT_SALTED_768 }) {
  try {
    const p = asBytes(programId, 32, "programId");
    const v = asBytes(vault, 32, "vault");
    const d = checkDomain(treeDomain);
    const leaf = checkLeaf(leafIndex);
    const msg = asBytes(msgFull, 32, "msgFull");
    const root = asBytes(expectedRoot, 32, "expectedRoot");
    const sigAll = asBytes(sigAndAuth, null, "signature");
    if (root.every((b) => b === 0)) return false;
    let salt = null, sig, auth;
    if (format === V3_XMSS_FORMAT_SALTED_768) {
      if (sigAll.length !== V3_XMSS_SIG_LEN) return false;
      salt = sigAll.subarray(0, V3_XMSS_SALT_LEN);
      sig = sigAll.subarray(V3_XMSS_SALT_LEN, V3_XMSS_SALT_LEN + WOTS_SIG_LEN);
      auth = sigAll.subarray(V3_XMSS_SALT_LEN + WOTS_SIG_LEN);
    } else if (format === V3_XMSS_FORMAT_LEGACY_752) {
      if (sigAll.length !== V3_XMSS_SIG_LEN_LEGACY) return false;
      sig = sigAll.subarray(0, WOTS_SIG_LEN);
      auth = sigAll.subarray(WOTS_SIG_LEN);
    } else {
      return false;
    }
    const digits = digitsFor(salt ? saltedMessage16(salt, p, v, d, leaf, msg) : msg.subarray(0, 16));
    const tips = new Uint8Array(WOTS_SIG_LEN);
    for (let c = 0; c < WOTS_CHAINS; c++) {
      let cur = sig.subarray(c * WOTS_N, (c + 1) * WOTS_N);
      for (let step = digits[c]; step < 15; step++) cur = chainStep(p, v, d, leaf, c, step, cur);
      tips.set(cur, c * WOTS_N);
    }
    let node = sha256(TAG_LEAF, p, v, new Uint8Array([d, leaf]), tips);
    let pos = leaf;
    for (let lvl = 0; lvl < XMSS_DEPTH; lvl++) {
      const sib = auth.subarray(lvl * 32, (lvl + 1) * 32);
      const lmeta = new Uint8Array([d, lvl]);
      node = (pos & 1) === 0
        ? sha256(TAG_NODE, p, v, lmeta, node, sib)
        : sha256(TAG_NODE, p, v, lmeta, sib, node);
      pos >>= 1;
    }
    let diff = 0;
    for (let i = 0; i < 32; i++) diff |= node[i] ^ root[i];
    return diff === 0;
  } catch {
    return false;
  }
}

// ---------------- one-time leaf stores ----------------

function validateLeafList(list) {
  if (!Array.isArray(list)) throw new Error("leaf store record must be an array");
  return list.map((n) => checkLeaf(n));
}

const memoryStores = new WeakSet();

/**
 * TEST-ONLY in-memory leaf store. Records are lost when the process or page ends.
 * Requires the explicit opt-in { ephemeral: true } or its alias { ephemeralUnsafe: true }.
 * Never use it with real keys: use createNodeFileLeafStore or createKeyValueLeafStore instead.
 * Signers always refuse this store for Mainnet programs and Mainnet ELFs.
 */
export function createTestOnlyMemoryLeafStore(options = {}) {
  if (!options || (options.ephemeral !== true && options.ephemeralUnsafe !== true)) {
    throw new Error("test-only in-memory leaf store requires { ephemeral: true } or { ephemeralUnsafe: true }; use a persistent leaf store for real keys");
  }
  const used = new Map();
  const store = {
    kind: "test-only-memory",
    ephemeral: true,
    getUsed(treeId) { return [...(used.get(treeId) ?? [])]; },
    markUsed(treeId, leaf) {
      const set = used.get(treeId) ?? new Set();
      set.add(checkLeaf(leaf));
      used.set(treeId, set);
    },
  };
  memoryStores.add(store);
  return store;
}

/**
 * Kept for callers of the earlier name. Test-only; also requires { ephemeral: true }.
 * @deprecated Use createTestOnlyMemoryLeafStore in tests, or a persistent store.
 */
export function createMemoryLeafStore(options = {}) {
  return createTestOnlyMemoryLeafStore(options);
}

/**
 * Persistent adapter over any key-value storage with getItem/setItem
 * (for example browser localStorage). Records only public leaf indexes.
 * Writes are read back and verified before markUsed returns.
 * WARNING: each tree must have exactly one signer. This key-value store is not atomic
 * across browser tabs or machines, so concurrent signers can reuse a one-time leaf.
 */
export function createKeyValueLeafStore(storage, prefix = "qubitstead:xmss-used-leaves:") {
  if (!storage || typeof storage.getItem !== "function" || typeof storage.setItem !== "function") {
    throw new Error("storage must provide getItem and setItem");
  }
  const read = (treeId) => {
    const raw = storage.getItem(prefix + treeId);
    if (raw === null || raw === undefined) return [];
    return validateLeafList(JSON.parse(raw));
  };
  return {
    kind: "key-value",
    getUsed(treeId) { return read(treeId); },
    markUsed(treeId, leaf) {
      const set = new Set(read(treeId));
      set.add(checkLeaf(leaf));
      const expected = JSON.stringify([...set].sort((a, b) => a - b));
      const w = storage.setItem(prefix + treeId, expected);
      if (w && typeof w.then === "function") throw new Error("leaf store must write synchronously");
      const back = storage.getItem(prefix + treeId);
      if (back !== expected) throw new Error("leaf store write was not persisted");
    },
  };
}

function directoryOf(filePath) {
  const i = Math.max(filePath.lastIndexOf("/"), filePath.lastIndexOf("\\"));
  if (i < 0) return ".";
  if (i === 0) return filePath.slice(0, 1);
  return filePath.slice(0, i);
}

/**
 * Persistent Node.js file adapter. The file holds { [treeId]: number[] } of public
 * leaf indexes only. Each write goes to a temp file, is fsync'd, renamed over the
 * target, and then the containing directory is fsync'd.
 * nodeFs must be the "node:fs" module. The containing directory must exist.
 */
export function createNodeFileLeafStore(nodeFs, filePath) {
  if (!nodeFs || typeof nodeFs.readFileSync !== "function") throw new Error("nodeFs must be the node:fs module");
  if (typeof filePath !== "string" || filePath.length === 0) throw new Error("filePath is required");
  const readAll = () => {
    let raw;
    try {
      raw = nodeFs.readFileSync(filePath, "utf8");
    } catch (e) {
      if (e && e.code === "ENOENT") return Object.create(null);
      throw e;
    }
    const obj = JSON.parse(raw);
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) throw new Error("leaf store file is malformed");
    return obj;
  };
  const listFor = (all, treeId) => Object.prototype.hasOwnProperty.call(all, treeId) ? validateLeafList(all[treeId]) : [];
  return {
    kind: "node-file",
    getUsed(treeId) { return listFor(readAll(), treeId); },
    markUsed(treeId, leaf) {
      const current = readAll();
      const all = Object.assign(Object.create(null), current);
      const set = new Set(listFor(all, treeId));
      set.add(checkLeaf(leaf));
      all[treeId] = [...set].sort((a, b) => a - b);
      const expected = JSON.stringify(all);
      const tmp = filePath + ".tmp";
      let fd = null;
      try {
        fd = nodeFs.openSync(tmp, "w", 0o600);
        nodeFs.writeFileSync(fd, expected);
        nodeFs.fsyncSync(fd);
        const closing = fd;
        fd = null;
        nodeFs.closeSync(closing);
        nodeFs.renameSync(tmp, filePath);
      } catch (e) {
        if (fd !== null) { try { nodeFs.closeSync(fd); } catch { /* keep original error */ } }
        try { if (typeof nodeFs.unlinkSync === "function") nodeFs.unlinkSync(tmp); } catch { /* keep original error */ }
        throw e;
      }
      const dirFd = nodeFs.openSync(directoryOf(filePath), "r");
      try {
        nodeFs.fsyncSync(dirFd);
      } finally {
        nodeFs.closeSync(dirFd);
      }
      if (nodeFs.readFileSync(filePath, "utf8") !== expected) throw new Error("leaf store write was not persisted");
    },
  };
}

function assertStore(store) {
  if (!store || typeof store.getUsed !== "function" || typeof store.markUsed !== "function") {
    throw new Error("leafStore is required: pass an explicit persistent store with getUsed(treeId) and markUsed(treeId, leaf)");
  }
  if ((store.kind === "test-only-memory" || store.kind === "memory" || store.ephemeral !== undefined) && !memoryStores.has(store)) {
    throw new Error("ephemeral leaf stores must be created with createTestOnlyMemoryLeafStore({ ephemeral: true })");
  }
}

function treeIdOf(tree) {
  return [...tree.programId, ...tree.vault, tree.treeDomain].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const MAINNET_PROGRAMS = new Set([
  "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa", // v3
  "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH", // v2.3.1
]);
const MAINNET_ELFS = new Set([
  "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf",
  // trimmed-padding hash of the same v3 ELF
  "3344d712082a96ea9ed8074d2dc7890ec9c518a430ad9d11323f9f0af5d52eac",
  "ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802",
]);

// The tree's own program id always counts, so a caller cannot relabel a Mainnet tree.
// An explicitly supplied Mainnet ELF also counts, even though the Devnet v3 program
// currently runs the same ELF: only declare that ELF for Devnet if using persistent storage.
function isMainnetTarget(tree, options) {
  const ids = [encodeBase58(tree.programId), options.programId].filter((x) => x !== undefined && x !== null).map((x) =>
    x instanceof Uint8Array ? encodeBase58(x) : String(x));
  if (ids.some((id) => MAINNET_PROGRAMS.has(id))) return true;
  if (options.elfSha256 !== undefined && options.elfSha256 !== null && MAINNET_ELFS.has(String(options.elfSha256).toLowerCase())) return true;
  if (options.cluster === "mainnet" || options.cluster === "mainnet-beta") return true;
  return false;
}

/** Tombstone offsets (80-byte QSTOMB22 account). Both bitmaps are little-endian u64. */
export const V3_XMSS_TOMBSTONE_KILL_BITMAP_OFFSET = 48;
export const V3_XMSS_TOMBSTONE_VOUCHER_BITMAP_OFFSET = 64;

/**
 * Decode the on-chain used-leaf bitmaps from a v3 tombstone account.
 * If vault is given, the tombstone must be bound to that vault.
 */
export function decodeV3XmssTombstoneBitmaps(tombstone, vault) {
  if (!(tombstone instanceof Uint8Array) || tombstone.length < 80) throw new Error("tombstone must be at least 80 bytes");
  const magic = utf8("QSTOMB22");
  for (let i = 0; i < 8; i++) if (tombstone[i] !== magic[i]) throw new Error("tombstone magic mismatch");
  if (vault !== undefined) {
    const v = asBytes(vault, 32, "vault");
    for (let i = 0; i < 32; i++) if (tombstone[8 + i] !== v[i]) throw new Error("tombstone is bound to a different vault");
  }
  const dv = new DataView(tombstone.buffer, tombstone.byteOffset, tombstone.byteLength);
  return {
    killBitmap: dv.getBigUint64(V3_XMSS_TOMBSTONE_KILL_BITMAP_OFFSET, true),
    voucherBitmap: dv.getBigUint64(V3_XMSS_TOMBSTONE_VOUCHER_BITMAP_OFFSET, true),
  };
}

// Bit i of the bitmap (least significant bit first) means leaf i is used on chain.
function bitmapLeaves(bitmap) {
  if (bitmap === undefined) return [];
  let bytes;
  if (bitmap instanceof Uint8Array) {
    if (bitmap.length < 8) throw new Error("chainUsedBitmap byte array must be at least 8 bytes");
    bytes = bitmap;
  } else {
    let v;
    if (typeof bitmap === "bigint") v = bitmap;
    else if (typeof bitmap === "number" && Number.isSafeInteger(bitmap)) v = BigInt(bitmap);
    else throw new Error("chainUsedBitmap must be a u64 bigint, a non-negative safe integer, or a little-endian byte array (use bigint above Number.MAX_SAFE_INTEGER)");
    if (v < 0n || v >= (1n << 64n)) throw new Error("chainUsedBitmap must fit in a u64");
    bytes = new Uint8Array(8);
    for (let i = 0; i < 8; i++) bytes[i] = Number((v >> BigInt(i * 8)) & 0xffn);
  }
  const out = [];
  for (let i = 0; i < XMSS_LEAVES; i++) if ((bytes[i >> 3] >> (i & 7)) & 1) out.push(i);
  return out;
}

// ---------------- spend pre-flight ----------------

/**
 * Run simulateV3AgentSpend against fresh vault state before signing a spend.
 * preflight = { policy, attempt, priorAttempts?: [...] }.
 * priorAttempts replay earlier spends in the same window so the window totals are current.
 * Returns { ok, errorName, errorCode, rule, reason }.
 */
export function preflightV3XmssSpend(preflight) {
  if (!preflight || typeof preflight !== "object") return { ok: false, errorName: "PREFLIGHT_MISSING", errorCode: null, rule: "preflight", reason: "spend pre-flight policy and attempt are required" };
  const prior = Array.isArray(preflight.priorAttempts) ? preflight.priorAttempts : [];
  const sim = simulateV3AgentSpend(preflight.policy, [...prior, preflight.attempt]);
  if (!sim.ok) return { ok: false, errorName: "PREFLIGHT_INVALID", errorCode: null, rule: "input-check", reason: sim.error };
  const last = sim.results[sim.results.length - 1];
  return { ok: last.ok === true, errorName: last.errorName ?? null, errorCode: last.errorCode ?? null, rule: last.rule ?? null, reason: last.reason ?? null };
}

// ---------------- guarded signer ----------------

/**
 * Create a signer bound to one tree, one local leaf store and one target program.
 *
 * WARNING: each tree must have exactly one signer. The key-value store is not atomic
 * across browser tabs or machines.
 *
 * sign({ msgFull, leafIndex?, chainNextLeaf?, chainUsedBitmap?, sequential?, spend?, preflight?, skipSpendPreflight?, testSalt?, __unsafeTestOnly? })
 *  - The leaf is marked used in the local store BEFORE the signature is returned.
 *  - Any locally recorded leaf is refused, regardless of on-chain state.
 *  - Primary tree: every call must pass chainNextLeaf, read fresh from the vault
 *    (byte 191 of the vault account). next leaf = max(local next, chainNextLeaf).
 *    A lower explicit leafIndex is refused.
 *  - Primary tree: every call must also pass preflight, or explicitly pass
 *    skipSpendPreflight: true (for example for non-spend actions such as configuring a guardian).
 *  - Kill and voucher trees: optional chainUsedBitmap is the on-chain tombstone bitmap
 *    (KILL_BITMAP at offset 48, voucher bitmap at offset 64). Its set bits are treated as used.
 *  - A spend rejected by the simulator is not signed and burns no leaf.
 *  - Mainnet targets refuse the test-only memory store and testSalt.
 */
export function createV3XmssSigner(options = {}) {
  const opts = options ?? {};
  const { tree, programId, leafStore, format, elfSha256 } = opts;
  assertStore(leafStore);
  seedOf(tree);
  if (!tree.levels) throw new Error("tree from deriveV3XmssTree is required");
  const store = leafStore;
  if (programId !== undefined && programId !== null) {
    const given = programId instanceof Uint8Array ? programId : null;
    const treeIdB58 = encodeBase58(tree.programId);
    const givenB58 = given ? encodeBase58(given) : String(programId);
    if (givenB58 !== treeIdB58) throw new Error("programId does not match the program this XMSS tree was derived for");
  }
  const fmt = format ?? ((programId || elfSha256)
    ? v3XmssFormatForProgram({ programId: programId instanceof Uint8Array ? encodeBase58(programId) : programId, elfSha256 })
    : V3_XMSS_FORMAT_SALTED_768);
  v3XmssSigLenForFormat(fmt);
  const mainnet = isMainnetTarget(tree, opts);
  const assertStoreAllowed = () => {
    assertStore(store);
    if (mainnet && (memoryStores.has(store) || store.ephemeral || store.ephemeralUnsafe || store.kind === "test-only-memory" || store.kind === "memory")) {
      throw new Error("in-memory leaf stores are forbidden for Mainnet; use a persistent leaf store");
    }
  };
  assertStoreAllowed();
  const treeId = treeIdOf(tree);
  const highWater = new Map(); // process-local guard against a store that loses records

  const usedSet = (chainUsedBitmap) => {
    const set = new Set(validateLeafList(store.getUsed(treeId)));
    for (const l of highWater.get(treeId) ?? []) set.add(l);
    for (const l of bitmapLeaves(chainUsedBitmap)) set.add(l);
    return set;
  };

  const nextLeaf = (chainNextLeaf, used, required) => {
    let localNext = 0;
    for (const l of used) localNext = Math.max(localNext, l + 1);
    if (chainNextLeaf === undefined || chainNextLeaf === null) {
      if (required) throw new Error("chainNextLeaf is required for primary-tree signing: read the fresh on-chain next leaf");
      chainNextLeaf = 0;
    }
    if (typeof chainNextLeaf !== "number" || !Number.isSafeInteger(chainNextLeaf) || chainNextLeaf < 0) {
      throw new Error("chainNextLeaf must be a non-negative integer");
    }
    return Math.max(localNext, chainNextLeaf);
  };

  return {
    treeId,
    format: fmt,
    usedLeaves(chainUsedBitmap) { return [...usedSet(chainUsedBitmap)].sort((a, b) => a - b); },
    nextSequentialLeaf(chainNextLeaf) {
      return nextLeaf(chainNextLeaf, usedSet(), tree.treeDomain === XMSS_TREE_PRIMARY);
    },
    sign(req = {}) {
      assertStoreAllowed();
      const primary = tree.treeDomain === XMSS_TREE_PRIMARY;
      // Primary leaves are always sequential on chain; callers cannot switch that off.
      if (primary && req.sequential === false) throw new Error("primary-tree signing must be sequential");
      const sequential = primary || req.sequential === true;

      if (primary && (req.chainNextLeaf === undefined || req.chainNextLeaf === null)) {
        throw new Error("chainNextLeaf is required for primary-tree signing: read the fresh on-chain next leaf");
      }

      if ("testSalt" in req && req.testSalt !== undefined) {
        if (mainnet) throw new Error("testSalt is forbidden for Mainnet");
        if (req.__unsafeTestOnly !== true) throw new Error("testSalt requires __unsafeTestOnly: true");
      }

      const hasPreflight = req.preflight !== undefined && req.preflight !== null;
      if (primary && !hasPreflight && req.skipSpendPreflight !== true) {
        const pf = preflightV3XmssSpend(undefined);
        const err = new Error("spend pre-flight refused signing: primary-tree signing requires preflight or skipSpendPreflight: true; no leaf was used");
        err.preflight = pf;
        throw err;
      }
      const runPreflight = hasPreflight
        ? !(req.skipSpendPreflight === true && !primary)
        : (req.spend === true && req.skipSpendPreflight !== true);
      if (runPreflight) {
        const pf = preflightV3XmssSpend(req.preflight);
        if (!pf.ok) {
          const err = new Error("spend pre-flight refused signing: " + (pf.errorName ?? "rejected") + (pf.errorCode ? " (" + pf.errorCode + ")" : "") + "; no leaf was used");
          err.preflight = pf;
          throw err;
        }
      }

      const chainLeaves = bitmapLeaves(req.chainUsedBitmap);
      const used = usedSet(req.chainUsedBitmap);
      let leaf;
      if (sequential) {
        const next = nextLeaf(req.chainNextLeaf, used, primary);
        leaf = req.leafIndex === undefined ? next : checkLeaf(req.leafIndex);
        if (leaf < next) throw new Error("leaf " + leaf + " is behind the next safe leaf " + next + " (max of local record and chain)");
      } else {
        if (req.leafIndex === undefined) throw new Error("leafIndex is required for non-sequential trees");
        leaf = checkLeaf(req.leafIndex);
      }
      if (leaf >= XMSS_LEAVES) throw new Error("XMSS tree is exhausted");
      if (used.has(leaf)) {
        // Remember on-chain use locally too, so the leaf stays refused later.
        const hw = highWater.get(treeId) ?? new Set();
        for (const l of chainLeaves) hw.add(l);
        highWater.set(treeId, hw);
        throw new Error("leaf " + leaf + " was already used locally or on chain; refusing to sign again");
      }

      // Validate inputs before burning a leaf.
      asBytes(req.msgFull, 32, "msgFull");
      if (fmt === V3_XMSS_FORMAT_LEGACY_752 && req.testSalt !== undefined) throw new Error("testSalt is not used by the legacy 752-byte format");
      if (req.testSalt !== undefined) asBytes(req.testSalt, V3_XMSS_SALT_LEN, "testSalt");

      // Persist used BEFORE producing/returning the signature.
      const hw = highWater.get(treeId) ?? new Set();
      for (const l of chainLeaves) hw.add(l);
      hw.add(leaf);
      highWater.set(treeId, hw);
      try {
        for (const l of [...chainLeaves, leaf]) {
          if (l !== leaf && store.getUsed(treeId).includes(l)) continue;
          const w = store.markUsed(treeId, l);
          if (w && typeof w.then === "function") throw new Error("leaf store must write synchronously");
        }
        const after = new Set(validateLeafList(store.getUsed(treeId)));
        if (!after.has(leaf)) throw new Error("leaf store did not record leaf " + leaf);
        for (const prev of used) if (!after.has(prev)) throw new Error("leaf store lost previously recorded leaf " + prev);
      } catch (e) {
        throw new Error("failed to persist leaf " + leaf + "; no signature was produced: " + (e && e.message ? e.message : String(e)), { cause: e });
      }

      const signature = signRaw(tree, leaf, req.msgFull, { format: fmt, testSalt: req.testSalt });
      return { signature, leafIndex: leaf, format: fmt, treeId };
    },
  };
}
