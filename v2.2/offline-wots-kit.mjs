#!/usr/bin/env node
/**
 * Gate 4: Air-Gapped Offline XMSS-64 (64-Leaf WOTS+) Emergency Freeze, Unfreeze & Voucher Kit (v2.2)
 * Zero external dependencies — uses only node:crypto.
 *
 * Tree domains: 0 = Primary, 1 = Kill/Unfreeze, 2 = Voucher.
 *
 * Usage:
 *   node offline-wots-kit.mjs --self-test
 */
import { createHash, randomBytes } from "node:crypto";

const WOTS_N = 16;
const WOTS_CHAINS = 35;
const XMSS_DEPTH = 6;
const XMSS_LEAVES = 1 << XMSS_DEPTH; // 64

export const TREE_PRIMARY = 0;
export const TREE_KILL = 1;
export const TREE_VOUCHER = 2;

function sha256Parts(parts) {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
}

function u64le(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n), 0);
  return b;
}

function wotsLeafKeygen(seed32, programId32, vault32, treeDomain, leafIndex) {
  const sk = [];
  const tips = Buffer.alloc(WOTS_CHAINS * WOTS_N);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    const s = sha256Parts([Buffer.from("QS-WOTS22-SK"), seed32, Buffer.from([treeDomain, leafIndex, c])]).subarray(0, WOTS_N);
    sk.push(Buffer.from(s));
    let cur = Buffer.from(s);
    for (let step = 0; step < 15; step++) {
      const meta = Buffer.from([treeDomain, leafIndex, c, step]);
      cur = sha256Parts([Buffer.from("QS-WOTS22"), programId32, vault32, meta, cur]).subarray(0, WOTS_N);
    }
    cur.copy(tips, c * WOTS_N);
  }
  const leafPk = sha256Parts([Buffer.from("QS-WOTSPK22"), programId32, vault32, Buffer.from([treeDomain, leafIndex]), tips]);
  return { sk, leafPk };
}

export function xmss64Keygen(seed32, programId32, vault32, treeDomain) {
  const leaves = [];
  const sks = [];
  for (let idx = 0; idx < XMSS_LEAVES; idx++) {
    const { sk, leafPk } = wotsLeafKeygen(seed32, programId32, vault32, treeDomain, idx);
    sks.push(sk);
    leaves.push(leafPk);
  }
  const levels = [leaves];
  for (let lvl = 0; lvl < XMSS_DEPTH; lvl++) {
    const prev = levels[lvl];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(
        sha256Parts([Buffer.from("QS-XMSS22"), programId32, vault32, Buffer.from([treeDomain, lvl]), prev[i], prev[i + 1]])
      );
    }
    levels.push(next);
  }
  return { root: levels[XMSS_DEPTH][0], levels, sks, treeDomain };
}

export function xmss64Sign(tree, programId32, vault32, leafIndex, msg16) {
  const sk = tree.sks[leafIndex];
  const treeDomain = tree.treeDomain;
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

  const sig = Buffer.alloc(WOTS_CHAINS * WOTS_N + XMSS_DEPTH * 32);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = Buffer.from(sk[c]);
    for (let step = 0; step < digits[c]; step++) {
      const meta = Buffer.from([treeDomain, leafIndex, c, step]);
      cur = sha256Parts([Buffer.from("QS-WOTS22"), programId32, vault32, meta, cur]).subarray(0, WOTS_N);
    }
    cur.copy(sig, c * WOTS_N);
  }
  let pos = leafIndex;
  for (let lvl = 0; lvl < XMSS_DEPTH; lvl++) {
    const sib = tree.levels[lvl][pos ^ 1];
    sib.copy(sig, WOTS_CHAINS * WOTS_N + lvl * 32);
    pos >>= 1;
  }
  return sig;
}

export function xmss64Verify(sigAndAuth, programId32, vault32, treeDomain, leafIndex, msg16, expectedRoot) {
  if (sigAndAuth.length !== WOTS_CHAINS * WOTS_N + XMSS_DEPTH * 32 || leafIndex >= 64) return false;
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

  const tips = Buffer.alloc(WOTS_CHAINS * WOTS_N);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    let cur = Buffer.from(sigAndAuth.subarray(c * WOTS_N, (c + 1) * WOTS_N));
    for (let step = digits[c]; step < 15; step++) {
      const meta = Buffer.from([treeDomain, leafIndex, c, step]);
      cur = sha256Parts([Buffer.from("QS-WOTS22"), programId32, vault32, meta, cur]).subarray(0, WOTS_N);
    }
    cur.copy(tips, c * WOTS_N);
  }
  let node = sha256Parts([Buffer.from("QS-WOTSPK22"), programId32, vault32, Buffer.from([treeDomain, leafIndex]), tips]);
  let pos = leafIndex;
  for (let lvl = 0; lvl < XMSS_DEPTH; lvl++) {
    const sib = sigAndAuth.subarray(WOTS_CHAINS * WOTS_N + lvl * 32, WOTS_CHAINS * WOTS_N + (lvl + 1) * 32);
    const lmeta = Buffer.from([treeDomain, lvl]);
    node = (pos & 1) === 0
      ? sha256Parts([Buffer.from("QS-XMSS22"), programId32, vault32, lmeta, node, sib])
      : sha256Parts([Buffer.from("QS-XMSS22"), programId32, vault32, lmeta, sib, node]);
    pos >>= 1;
  }
  return node.equals(expectedRoot);
}

if (process.argv.includes("--self-test")) {
  const prog = randomBytes(32);
  const vault = randomBytes(32);
  const killTree = xmss64Keygen(randomBytes(32), prog, vault, TREE_KILL);
  const voucherTree = xmss64Keygen(randomBytes(32), prog, vault, TREE_VOUCHER);

  const killMsg0 = sha256Parts([Buffer.from("QBTSTD:KILL:v22"), prog, vault, u64le(0), Buffer.from([0])]).subarray(0, 16);
  const sigKill0 = xmss64Sign(killTree, prog, vault, 0, killMsg0);
  const okKill0 = xmss64Verify(sigKill0, prog, vault, TREE_KILL, 0, killMsg0, killTree.root);

  const unfreezeMsg1 = sha256Parts([Buffer.from("QBTSTD:UNFREEZE:v22"), prog, vault, u64le(1), Buffer.from([1, 0]), randomBytes(32)]).subarray(0, 16);
  const sigUnfreeze1 = xmss64Sign(killTree, prog, vault, 1, unfreezeMsg1);
  const okUnfreeze1 = xmss64Verify(sigUnfreeze1, prog, vault, TREE_KILL, 1, unfreezeMsg1, killTree.root);

  const crossDomainFail = xmss64Verify(sigKill0, prog, vault, TREE_VOUCHER, 0, killMsg0, voucherTree.root);

  if (!okKill0 || !okUnfreeze1 || crossDomainFail) {
    console.error("OFFLINE_XMSS64_KIT_FAIL");
    process.exit(1);
  }
  console.log(JSON.stringify({
    status: "PASS",
    leaves: XMSS_LEAVES,
    sigBytes: sigKill0.length,
    killRootHex: killTree.root.toString("hex"),
    voucherRootHex: voucherTree.root.toString("hex"),
    multiLeafAndDomainSeparationCheck: "PASS"
  }));
}
