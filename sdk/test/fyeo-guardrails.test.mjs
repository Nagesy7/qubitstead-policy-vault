import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  buildJupiterSwapData,
  buildJupiterSwapDigest,
  inspectJupiterSwapData,
  assertPositiveMinOutNet,
  JupiterSwapGuardError,
  IX_PQ_JUPITER_SWAP,
} from "../jupiter-swap-guard.mjs";
import {
  resolveHeirScheme,
  inspectHeirVerifierId,
  buildHeirConfig,
  HeirKeyPolicyError,
  DEFAULT_HEIR_SCHEME,
} from "../heir-key-policy.mjs";
import { decodeBase58 } from "../bytes.mjs";

const PROGRAM = "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa";
const VAULT = "GfzxVs55ifvXkzBEk9sjT4vo8Zccekk9q8SZk56dLjxy";
const WSOL = "So11111111111111111111111111111111111111112";
const USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

const base = {
  vault: VAULT,
  inMint: WSOL,
  outMint: USDC,
  maxIn: 1_000_000n,
  minOutNet: 950_000n,
  feeBps: 15,
  expirySlot: 500_000_000n,
  nonce: 7n,
  routeData: new Uint8Array([1, 2, 3, 4]),
};

test("swap builder accepts min_out_net > 0 and matches the on-chain digest layout", () => {
  const { digest, routeHash } = buildJupiterSwapDigest(base);
  const u64 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
  const u16 = (v) => { const b = Buffer.alloc(2); b.writeUInt16LE(Number(v)); return b; };
  const rh = createHash("sha256").update(base.routeData).digest();
  const expected = createHash("sha256")
    .update("QBTSTD:SWAP:v23")
    .update(decodeBase58(PROGRAM, 32))
    .update(decodeBase58(VAULT, 32))
    .update(u64(base.nonce))
    .update(decodeBase58(WSOL, 32))
    .update(decodeBase58(USDC, 32))
    .update(u64(base.maxIn))
    .update(u64(base.minOutNet))
    .update(u16(base.feeBps))
    .update(u64(base.expirySlot))
    .update(rh)
    .digest();
  assert.equal(Buffer.from(digest).toString("hex"), expected.toString("hex"));
  assert.equal(Buffer.from(routeHash).toString("hex"), rh.toString("hex"));

  const data = buildJupiterSwapData({ ...base, signature: new Uint8Array(3).fill(9) });
  assert.equal(data[0], IX_PQ_JUPITER_SWAP);
  assert.equal(data.length, 1 + 68 + base.routeData.length + 3);
  const dv = new DataView(data.buffer, data.byteOffset);
  assert.equal(dv.getBigUint64(9, true), base.minOutNet);
});

for (const bad of [0, 0n, "0"]) {
  test(`swap builder rejects min_out_net = ${String(bad)} (${typeof bad})`, () => {
    assert.throws(() => buildJupiterSwapData({ ...base, minOutNet: bad }), (e) => e instanceof JupiterSwapGuardError && e.code === "MIN_OUT_NET_NOT_POSITIVE" && /min_out_net must be > 0/.test(e.message));
    assert.throws(() => buildJupiterSwapDigest({ ...base, minOutNet: bad }), /min_out_net must be > 0/);
  });
}

test("swap builder rejects missing or negative min_out_net", () => {
  const { minOutNet, ...noMin } = base;
  assert.throws(() => buildJupiterSwapData(noMin), (e) => e.code === "MIN_OUT_NET_REQUIRED");
  assert.throws(() => buildJupiterSwapData({ ...base, minOutNet: -1 }), JupiterSwapGuardError);
  assert.throws(() => buildJupiterSwapData({ ...base, minOutNet: -5n }), JupiterSwapGuardError);
  assert.throws(() => assertPositiveMinOutNet(1.5), JupiterSwapGuardError);
  assert.equal(assertPositiveMinOutNet("1"), 1n);
});

test("swap builder accepts snake_case min_out_net and rejects zero there too", () => {
  const { minOutNet, ...rest } = base;
  assert.ok(buildJupiterSwapData({ ...rest, min_out_net: 5n }).length > 0);
  assert.throws(() => buildJupiterSwapData({ ...rest, min_out_net: 0n }), /min_out_net must be > 0/);
});

test("swap builder validates fee bounds, max_in and distinct mints", () => {
  assert.throws(() => buildJupiterSwapData({ ...base, feeBps: 14 }), /fee_bps/);
  assert.throws(() => buildJupiterSwapData({ ...base, feeBps: 21 }), /fee_bps/);
  assert.throws(() => buildJupiterSwapData({ ...base, maxIn: 0n }), /max_in/);
  assert.throws(() => buildJupiterSwapData({ ...base, outMint: WSOL }), /differ/);
});

test("inspectJupiterSwapData flags a zero min_out_net built elsewhere", () => {
  const good = buildJupiterSwapData(base);
  const ok = inspectJupiterSwapData(good);
  assert.equal(ok.ok, true);
  assert.equal(ok.minOutNet, base.minOutNet);
  const zero = good.slice();
  zero.fill(0, 9, 17);
  const r = inspectJupiterSwapData(zero);
  assert.equal(r.ok, false);
  assert.equal(r.code, "MIN_OUT_NET_NOT_POSITIVE");
  assert.equal(inspectJupiterSwapData(new Uint8Array([0x1d])).ok, false);
  const tampered = good.slice();
  tampered[69] ^= 0xff;
  assert.equal(inspectJupiterSwapData(tampered).code, "BAD_ROUTE_HASH");
});

test("heir scheme defaults to XMSS-WOTS+ and still requires the stateful opt-in", () => {
  assert.throws(() => resolveHeirScheme(undefined), (e) => e.code === "STATEFUL_HEIR_KEY");
  const r = resolveHeirScheme(undefined, { allowStatefulHeir: true });
  assert.equal(DEFAULT_HEIR_SCHEME, "xmss-wots-sha256");
  assert.equal(r.algId, "xmss-wots-sha256");
  assert.equal(r.verifierId, 2);
  assert.equal(r.stateful, true);
  assert.equal(r.isDefault, true);
  assert.equal(r.warnings.length, 1);
});

test("heir scheme rejects Falcon-512 and ML-DSA-44 by name or verifier id", () => {
  for (const s of ["ml-dsa-44", 1, "falcon-512", 0]) {
    assert.throws(() => resolveHeirScheme(s, { allowStatefulHeir: true }), (e) => e.code === "VERIFIER_NOT_ACTIVE_ON_V3");
  }
});

test("heir scheme rejects stateful XMSS-WOTS+ unless explicitly allowed, and warns when allowed", () => {
  for (const s of ["xmss-wots-sha256", 2]) {
    assert.throws(() => resolveHeirScheme(s), (e) => e instanceof HeirKeyPolicyError && e.code === "STATEFUL_HEIR_KEY");
  }
  const allowed = resolveHeirScheme("xmss-wots-sha256", { allowStatefulHeir: true });
  assert.equal(allowed.stateful, true);
  assert.equal(allowed.warnings.length, 1);
  assert.match(allowed.warnings[0], /Stateful XMSS-WOTS\+/);
});

test("heir scheme fails closed on verifier ids not active on deployed v3 and unknown schemes", () => {
  assert.throws(() => resolveHeirScheme("slh-dsa-sha2-128s"), (e) => e.code === "VERIFIER_NOT_ACTIVE_ON_V3");
  assert.throws(() => resolveHeirScheme("ml-dsa-65"), (e) => e.code === "VERIFIER_NOT_ACTIVE_ON_V3");
  assert.throws(() => resolveHeirScheme("ed25519"), (e) => e.code === "UNKNOWN_SCHEME");
});

test("inspectHeirVerifierId warns on stored stateful heir keys", () => {
  const x = inspectHeirVerifierId(2);
  assert.equal(x.stateful, true);
  assert.equal(x.recommended, false);
  assert.equal(x.warnings.length, 1);
  const f = inspectHeirVerifierId(0);
  assert.equal(f.ok, false);
  assert.equal(f.recommended, false);
  assert.equal(f.warnings.length, 1);
});

test("buildHeirConfig encodes 0x19 with default XMSS-WOTS+ heir vid and matching digest", () => {
  const root = new Uint8Array(32).fill(5);
  const r = buildHeirConfig({
    vault: VAULT,
    heirPqRoot: root,
    inactivitySecs: 2_592_000,
    timelockSecs: 2_592_000,
    nonce: 3n,
    allowStatefulHeir: true,
  });
  assert.equal(r.heirScheme, "xmss-wots-sha256");
  assert.equal(r.data[0], 0x19);
  assert.equal(r.data[1], 1);
  assert.equal(r.data[2], 2);
  assert.equal(r.data.length, 91);
  const le = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
  const expected = createHash("sha256")
    .update("QBTSTD:HEARTBEAT:v23")
    .update(decodeBase58(PROGRAM, 32))
    .update(decodeBase58(VAULT, 32))
    .update(le(3n))
    .update(Buffer.from([1, 2]))
    .update(root)
    .update(Buffer.alloc(32))
    .update(le(2_592_000))
    .update(le(2_592_000))
    .digest("hex");
  assert.equal(r.digestHex, expected);

  assert.throws(() => buildHeirConfig({ vault: VAULT, heirPqRoot: root, heirScheme: "ml-dsa-44", inactivitySecs: 2_592_000, timelockSecs: 2_592_000, nonce: 3n }), /not usable/);
  assert.throws(() => buildHeirConfig({ vault: VAULT, heirPqRoot: root, heirScheme: "xmss-wots-sha256", inactivitySecs: 2_592_000, timelockSecs: 2_592_000, nonce: 3n }), /stateful/i);
  assert.throws(() => buildHeirConfig({ vault: VAULT, heirPqRoot: new Uint8Array(32), inactivitySecs: 2_592_000, timelockSecs: 2_592_000, nonce: 3n, allowStatefulHeir: true }), /zeros/);
  assert.throws(() => buildHeirConfig({ vault: VAULT, heirPqRoot: root, inactivitySecs: 10, timelockSecs: 2_592_000, nonce: 3n, allowStatefulHeir: true }), /inactivitySecs/);
});
