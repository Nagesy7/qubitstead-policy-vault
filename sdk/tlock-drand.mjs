/* QubitStead drand Quicknet tlock (Boneh-Franklin IBE over BLS12-381).
   Zero-dependency core: callers pass a BLS12-381 adapter (e.g. @noble/curves/bls12-381),
   giving true cryptographic timelock encryption mathematically unopenable before drand round R.
   Developer-reviewed, not independently audited. */

const te = new TextEncoder();

export const DRAND_QUICKNET = Object.freeze({
  chainHash: "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
  // 96-byte compressed G2 public key? Quicknet uses unchained scheme bls-unchained-g1-rfc9380:
  // public key is on G2 (96 bytes), signatures are on G1 (48 bytes).
  publicKeyHex:
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a",
  schemeId: "bls-unchained-g1-rfc9380",
  dst: "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_",
  genesisTime: 1692803367,
  periodSec: 3,
  endpoints: Object.freeze([
    "https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
    "https://drand.cloudflare.com/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
  ]),
});

export const TLOCK_SCHEMA = "QBTSTD:TLOCK-DRAND:v1";

function u8ToHex(u) {
  let s = "";
  for (let i = 0; i < u.length; i++) s += u[i].toString(16).padStart(2, "0");
  return s;
}

function hexToU8(hex) {
  const clean = String(hex || "").trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) throw new Error("invalid hex");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u64be(n) {
  const b = BigInt(n);
  if (b < 0n) throw new Error("round must be non-negative");
  const out = new Uint8Array(8);
  let v = b;
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function xorBytes(a, b) {
  if (a.length !== b.length) throw new Error("xor length mismatch");
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function ctEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function roundAtTime(unixSec, chain = DRAND_QUICKNET) {
  const ts = Math.floor(Number(unixSec));
  if (!Number.isFinite(ts) || ts < chain.genesisTime) return 1;
  return Math.floor((ts - chain.genesisTime) / chain.periodSec) + 1;
}

export function timeOfRound(round, chain = DRAND_QUICKNET) {
  const r = Math.floor(Number(round));
  if (!Number.isInteger(r) || r < 1) throw new Error("round must be integer >= 1");
  return chain.genesisTime + (r - 1) * chain.periodSec;
}

export async function drandRoundDigest(round) {
  return sha256(u64be(round));
}

// H1..H4 domain-separated hashes matching drand tlock / IBE-BLS12-381-G2PK-G1SIG
async function h2Mask(gtBytes) {
  return sha256(concatBytes(te.encode("IBE-H2"), gtBytes));
}

async function h3Scalar(sigma, msg, curveOrder) {
  const digest = await sha256(concatBytes(te.encode("IBE-H3"), sigma, msg));
  // Expand to 64 bytes for uniform reduction mod Fr
  const d2 = await sha256(concatBytes(te.encode("IBE-H3-EXT"), digest));
  const wide = concatBytes(digest, d2);
  let x = 0n;
  for (let i = 0; i < wide.length; i++) x = (x << 8n) | BigInt(wide[i]);
  return (x % (curveOrder - 1n)) + 1n;
}

async function h4Stream(sigma, len) {
  const out = new Uint8Array(len);
  let off = 0;
  let ctr = 0;
  while (off < len) {
    const blk = await sha256(concatBytes(te.encode("IBE-H4"), sigma, new Uint8Array([ctr & 0xff, (ctr >> 8) & 0xff])));
    const take = Math.min(blk.length, len - off);
    out.set(blk.subarray(0, take), off);
    off += take;
    ctr++;
  }
  return out;
}

function serializeFp12(fp12) {
  // Deterministic canonical serialization of BLS12-381 Fp12 pairing output
  // Supports @noble/curves bls12_381.fields.Fp12.toBytes(fp12)
  if (fp12 instanceof Uint8Array) return fp12;
  throw new Error("blsAdapter.serializeGt must return Uint8Array");
}

/**
 * Create a BLS12-381 adapter from @noble/curves/bls12-381's `bls12_381` export.
 */
export function createNobleBls12381Adapter(bls12_381) {
  if (!bls12_381 || !bls12_381.G1 || !bls12_381.G2 || !bls12_381.pairing) {
    throw new Error("valid @noble/curves/bls12-381 bls12_381 export required");
  }
  const G1Pt = bls12_381.G1.Point || bls12_381.G1.ProjectivePoint;
  const G2Pt = bls12_381.G2.Point || bls12_381.G2.ProjectivePoint;
  const order = bls12_381.fields.Fr.ORDER;
  const toBytes = (pt) => (typeof pt.toBytes === "function" ? pt.toBytes(true) : pt.toRawBytes(true));
  return {
    order,
    hashToG1(msgBytes, dst = DRAND_QUICKNET.dst) {
      return bls12_381.G1.hashToCurve(msgBytes, { DST: dst });
    },
    g2FromHex(hex) {
      return G2Pt.fromHex(hex);
    },
    g1FromHex(hex) {
      return G1Pt.fromHex(hex);
    },
    g2BaseMul(scalar) {
      return G2Pt.BASE.multiply(scalar);
    },
    g2ToBytes(pt) {
      return toBytes(pt);
    },
    g2Equal(a, b) {
      return a.equals(b);
    },
    pairing(g1Pt, g2Pt) {
      return bls12_381.pairing(g1Pt, g2Pt);
    },
    gtPow(gt, scalar) {
      return bls12_381.fields.Fp12.pow(gt, scalar);
    },
    serializeGt(gt) {
      return serializeFp12(bls12_381.fields.Fp12.toBytes(gt));
    },
    verifyBeacon(sigHex, msgBytes, pkHex = DRAND_QUICKNET.publicKeyHex, dst = DRAND_QUICKNET.dst) {
      const sig = G1Pt.fromHex(sigHex);
      const pk = G2Pt.fromHex(pkHex);
      const qid = bls12_381.G1.hashToCurve(msgBytes, { DST: dst });
      const lhs = bls12_381.pairing(sig, G2Pt.BASE);
      const rhs = bls12_381.pairing(qid, pk);
      return bls12_381.fields.Fp12.eql(lhs, rhs);
    },
  };
}

/**
 * Cryptographically timelock-encrypt `secretBytes` (e.g. a 32-byte AES content key)
 * to drand Quicknet round `round`. Mathematically unopenable until drand publishes
 * the BLS12-381 G1 threshold signature for `round`.
 */
export async function tlockEncrypt({
  secretBytes,
  round,
  chain = DRAND_QUICKNET,
  blsAdapter,
  sigmaBytes = null,
}) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length < 1 || secretBytes.length > 4096) {
    throw new Error("secretBytes must be 1..4096 bytes");
  }
  const rNum = Math.floor(Number(round));
  if (!Number.isInteger(rNum) || rNum < 1) throw new Error("round must be integer >= 1");
  if (!blsAdapter) throw new Error("blsAdapter is required (use createNobleBls12381Adapter)");

  const sigma = sigmaBytes instanceof Uint8Array && sigmaBytes.length === 32
    ? new Uint8Array(sigmaBytes)
    : crypto.getRandomValues(new Uint8Array(32));
  let gidBytes = null, h2 = null, h4 = null;
  try {
    const rScalar = await h3Scalar(sigma, secretBytes, blsAdapter.order);
    const uPt = blsAdapter.g2BaseMul(rScalar);
    const uBytes = blsAdapter.g2ToBytes(uPt);

    const roundMsg = await drandRoundDigest(rNum);
    const qId = blsAdapter.hashToG1(roundMsg, chain.dst);
    const pkPt = blsAdapter.g2FromHex(chain.publicKeyHex);
    const gid = blsAdapter.gtPow(blsAdapter.pairing(qId, pkPt), rScalar);
    gidBytes = blsAdapter.serializeGt(gid);

    h2 = await h2Mask(gidBytes);
    const vBytes = xorBytes(sigma, h2);
    h4 = await h4Stream(sigma, secretBytes.length);
    const wBytes = xorBytes(secretBytes, h4);

    return {
    schema: TLOCK_SCHEMA,
    chainHash: chain.chainHash,
    schemeId: chain.schemeId,
    round: rNum,
    unlockUnixSec: timeOfRound(rNum, chain),
    uHex: u8ToHex(uBytes),
    vHex: u8ToHex(vBytes),
      wHex: u8ToHex(wBytes),
    };
  } finally {
    sigma.fill(0);
    if (gidBytes) gidBytes.fill(0);
    if (h2) h2.fill(0);
    if (h4) h4.fill(0);
  }
}

/**
 * Verify a drand Quicknet beacon signature against the chain's BLS12-381 G2 public key.
 */
export async function verifyDrandBeacon({ round, signatureHex, chain = DRAND_QUICKNET, blsAdapter }) {
  if (!blsAdapter) throw new Error("blsAdapter is required");
  const roundMsg = await drandRoundDigest(round);
  return blsAdapter.verifyBeacon(signatureHex, roundMsg, chain.publicKeyHex, chain.dst);
}

/**
 * Decrypt a `tlock` ciphertext using the published drand Quicknet beacon signature for `tlock.round`.
 * Verifies the beacon signature AND the Fujisaki-Okamoto CCA2 check (U == r * G2) fail-closed.
 */
export async function tlockDecrypt({ tlock, beaconSignatureHex, chain = DRAND_QUICKNET, blsAdapter }) {
  if (!tlock || tlock.schema !== TLOCK_SCHEMA) throw new Error("invalid tlock envelope schema");
  if (tlock.chainHash !== chain.chainHash) throw new Error("drand chainHash mismatch");
  if (!blsAdapter) throw new Error("blsAdapter is required");

  const validBeacon = await verifyDrandBeacon({
    round: tlock.round,
    signatureHex: beaconSignatureHex,
    chain,
    blsAdapter,
  });
  if (!validBeacon) throw new Error("drand beacon BLS12-381 signature verification FAILED");

  const vBytes = hexToU8(tlock.vHex);
  const wBytes = hexToU8(tlock.wHex);
  if (vBytes.length !== 32) throw new Error("invalid tlock vHex length (must be 32 bytes)");
  if (wBytes.length < 1 || wBytes.length > 4096) throw new Error("invalid tlock wHex length (must be 1..4096 bytes)");

  const uPt = blsAdapter.g2FromHex(tlock.uHex);
  const sigPt = blsAdapter.g1FromHex(beaconSignatureHex);

  let gidBytes = null, h2 = null, h4 = null, sigma = null;
  try {
    const gid = blsAdapter.pairing(sigPt, uPt);
    gidBytes = blsAdapter.serializeGt(gid);
    h2 = await h2Mask(gidBytes);
    sigma = xorBytes(vBytes, h2);
    h4 = await h4Stream(sigma, wBytes.length);
    const secretBytes = xorBytes(wBytes, h4);

    // Fujisaki-Okamoto CCA2 verification: recompute r = H3(sigma, msg) and verify r * G2 == U
    const rCheck = await h3Scalar(sigma, secretBytes, blsAdapter.order);
    const uCheck = blsAdapter.g2BaseMul(rCheck);
    const uOk = blsAdapter.g2Equal(uPt, uCheck);
    if (!uOk) {
      secretBytes.fill(0);
      throw new Error("tlock CCA2 check FAILED (tampered ciphertext or wrong round signature)");
    }
    return secretBytes;
  } finally {
    if (sigma) sigma.fill(0);
    if (gidBytes) gidBytes.fill(0);
    if (h2) h2.fill(0);
    if (h4) h4.fill(0);
  }
}

/**
 * Fetch a published drand Quicknet beacon for `round` (or "latest") from public drand HTTP endpoints.
 * Opt-in network helper — offline callers never need to call this.
 */
export async function fetchDrandBeacon(round = "latest", opts = {}) {
  const chain = opts.chain || DRAND_QUICKNET;
  const fetchImpl = opts.fetch || globalThis.fetch;
  if (typeof fetchImpl !== "function") throw new Error("fetch not available");
  const suffix = round === "latest" ? "/public/latest" : `/public/${Math.floor(Number(round))}`;
  let lastErr = null;
  for (const base of chain.endpoints) {
    try {
      const res = await fetchImpl(base + suffix, { headers: { accept: "application/json" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (!data || !Number.isInteger(data.round) || typeof data.signature !== "string") {
        throw new Error("malformed drand beacon response");
      }
      if (round !== "latest" && data.round !== Math.floor(Number(round))) {
        throw new Error(`drand round mismatch: expected ${Math.floor(Number(round))}, got ${data.round}`);
      }
      return {
        round: data.round,
        signatureHex: data.signature,
        randomnessHex: data.randomness || null,
        unlockUnixSec: timeOfRound(data.round, chain),
      };
    } catch (e) {
      lastErr = e;
    }
  }
  throw new Error(`failed to fetch drand beacon (${round}): ${lastErr?.message || "unknown"}`);
}

export const TLOCK_SECURITY_NOTE =
  "drand Quicknet tlock (BLS12-381 IBE) enforces a classical cryptographic timelock; post-quantum confidentiality comes from combining with a PQ hashlock or KEM layer.";

export function tlockCapsuleAad(chainHash = DRAND_QUICKNET.chainHash, round) {
  const rNum = Math.floor(Number(round));
  if (!Number.isInteger(rNum) || rNum < 1) throw new Error("round must be integer >= 1");
  return concatBytes(te.encode("QBTSTD:TLOCK-AAD:v1:" + String(chainHash) + ":"), u64be(rNum));
}
