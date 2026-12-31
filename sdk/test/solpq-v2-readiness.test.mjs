// Solana transaction wire readiness: Legacy, v0, v1 and V2 decode + byte-for-byte re-serialise,
// version-aware size limits (1,232 B legacy/v0, 8,192 B Edgenet v1/v2, 12,288 B SIMD-0791 target),
// and ML-DSA-44 signing + verification with a byte-for-byte transaction round trip.
//
// Fixtures are the public SolPQ compatibility files from
// https://github.com/vardekxyz/solana-pq-readiness/tree/main/compat (wires, sizes, invalid, pq-vectors).
// The PQ vector seeds are public test-vector seeds only, never for production.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  decodeSolanaTransaction,
  encodeSolanaTransaction,
  LEGACY_PACKET_BYTES,
  V2_EDGENET_MTU_BYTES,
  V2_MAX_BYTES,
} from "../solana-v2-decoder.mjs";
import {
  checkTxBytes,
  transactionSizeLimit,
  transactionWireVersion,
  SOLANA_TX_MTU,
  SOLANA_V2_TX_MTU,
  SOLANA_V2_TX_TARGET_MTU,
} from "../pq-expansion-core.mjs";
import { checkTxBytes as gateCheckTxBytes, transactionWireVersion as gateTransactionWireVersion } from "../../scripts/ci-size-gate.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const load = (name) => JSON.parse(readFileSync(path.join(here, "vectors", name), "utf8"));
const wires = load("solpq-wires.json");
const sizes = load("solpq-sizes.json");
const invalid = load("solpq-invalid.json").vectors;
const pq = load("solpq-pq-vectors.json");
const b64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
const hex = (s) => new Uint8Array(Buffer.from(s, "hex"));
const same = (a, b) => Buffer.from(a).equals(Buffer.from(b));

let pqMod = null;
try {
  pqMod = await import("../solana-v2-mldsa44.mjs");
} catch (err) {
  if (err?.code !== "ERR_MODULE_NOT_FOUND") throw err;
}

test("size constants separate legacy, Edgenet and the 12 KiB target", () => {
  assert.equal(LEGACY_PACKET_BYTES, 1232);
  assert.equal(SOLANA_TX_MTU, 1232);
  assert.equal(SOLANA_V2_TX_MTU, 8192);
  assert.equal(V2_EDGENET_MTU_BYTES, 8192);
  assert.equal(SOLANA_V2_TX_TARGET_MTU, 12288);
  assert.equal(V2_MAX_BYTES, 12288);
});

test("decodeSolanaTransaction reads all 7 saved wires and encodeSolanaTransaction restores identical bytes", () => {
  assert.equal(wires.length, 7);
  const seen = {};
  for (const w of wires) {
    const bytes = b64(w.wire);
    assert.equal(bytes.length, w.bytes);
    const decoded = decodeSolanaTransaction(bytes);
    assert.equal(decoded.format, w.format, `${w.format} ${w.bytes}`);
    if (w.format === "v2") assert.ok(decoded.signatures.some((s) => s.scheme === "ml-dsa-44"));
    assert.ok(same(encodeSolanaTransaction(decoded), bytes), `round trip ${w.format} ${w.bytes}`);
    assert.ok(same(encodeSolanaTransaction(decodeSolanaTransaction(Buffer.from(bytes).toString("base64"))), bytes));
    seen[w.format] = (seen[w.format] || 0) + 1;
  }
  assert.deepEqual(seen, { legacy: 1, v0: 1, v1: 1, v2: 4 });
});

const simd0791 = { profile: "simd-0791" };

test("exact 8,192 B and 12,288 B signed V2 size fixtures round trip byte for byte", () => {
  assert.equal(sizes.length, 5);
  for (const s of sizes) {
    const bytes = b64(s.wire);
    assert.equal(bytes.length, s.bytes);
    const opts = s.bytes > V2_EDGENET_MTU_BYTES ? simd0791 : {};
    const decoded = decodeSolanaTransaction(bytes, opts);
    assert.equal(decoded.format, "v2");
    assert.equal(decoded.signatures.length, s.signers);
    assert.ok(same(encodeSolanaTransaction(decoded, opts), bytes), `${s.bytes} B / ${s.signers} signers`);
  }
});

test("decoder and encoder default to 8,192 B and allow 12,288 B only with simd-0791", () => {
  const legacy = b64(wires.find((w) => w.format === "legacy").wire);
  const bigLegacy = new Uint8Array(LEGACY_PACKET_BYTES + 1);
  bigLegacy.set(legacy);
  assert.throws(() => decodeSolanaTransaction(bigLegacy), /Legacy\/V0 transaction exceeds 1232 bytes/);
  assert.throws(() => decodeSolanaTransaction(bigLegacy, { ...simd0791, maxBytes: 20000 }), /Legacy\/V0 transaction exceeds 1232 bytes/);

  const over = b64(sizes.find((s) => s.bytes === 12288).wire);
  const decoded = decodeSolanaTransaction(over, simd0791);
  assert.equal(decoded.wireBytes, 12288);
  assert.ok(same(encodeSolanaTransaction(decoded, simd0791), over));

  assert.throws(() => decodeSolanaTransaction(over), /exceeds 8192 bytes/);
  assert.throws(() => encodeSolanaTransaction(decoded), /exceeds 8192 bytes/);
  assert.throws(() => decodeSolanaTransaction(over, { strictMtu: true }), /exceeds 8192 bytes/);
  assert.throws(() => encodeSolanaTransaction(decoded, { ...simd0791, strictMtu: true }), /exceeds 8192 bytes/);
  assert.throws(() => decodeSolanaTransaction(over, { profile: "unknown", maxBytes: 20000 }), /exceeds 8192 bytes/);
  assert.throws(() => decodeSolanaTransaction(over, { maxBytes: 20000 }), /exceeds 8192 bytes/);
  assert.throws(() => encodeSolanaTransaction(decoded, { maxBytes: 20000 }), /exceeds 8192 bytes/);

  const tooBig = new Uint8Array(V2_MAX_BYTES + 1);
  tooBig.set(over);
  assert.throws(() => decodeSolanaTransaction(tooBig, { ...simd0791, maxBytes: 20000 }), /exceeds 12288 bytes/);
  assert.equal(transactionSizeLimit(1, simd0791), 12288);
  assert.equal(transactionSizeLimit(2, { ...simd0791, maxBytes: 20000 }), 12288);
  assert.equal(transactionSizeLimit(2, { maxBytes: 20000 }), 8192);
  assert.equal(transactionSizeLimit(1, { maxBytes: 1000 }), 1000);
  assert.equal(transactionSizeLimit("legacy", { ...simd0791, maxBytes: 20000 }), 1232);
  assert.equal(checkTxBytes(over, 20000, { ...simd0791, maxBytes: 11000 }).limit, 11000);
});

test("explicit size overrides can only tighten every transaction format", () => {
  for (const w of wires) {
    const bytes = b64(w.wire);
    const decoded = decodeSolanaTransaction(bytes);
    assert.ok(same(encodeSolanaTransaction(decodeSolanaTransaction(bytes, { maxBytes: bytes.length }), { maxBytes: bytes.length }), bytes));
    const tighter = { maxBytes: bytes.length - 1 };
    assert.throws(() => decodeSolanaTransaction(bytes, tighter), /exceeds/);
    assert.throws(() => encodeSolanaTransaction(decoded, tighter), /exceeds/);

    const limit = w.format === "legacy" || w.format === "v0" ? 1232 : 8192;
    for (const opts of [{}, simd0791]) {
      const expected = opts === simd0791 && limit === 8192 ? 12288 : limit;
      assert.equal(checkTxBytes(bytes, 20000, opts).limit, expected);
      assert.equal(checkTxBytes(bytes, undefined, { ...opts, maxBytes: 20000 }).limit, expected);
      assert.equal(gateCheckTxBytes(bytes, 20000, opts).limit, expected);
      assert.equal(checkTxBytes(bytes, undefined, { ...opts, maxBytes: 100 }).limit, 100);
    }
  }

  const v2 = b64(wires.find((w) => w.format === "v2").wire);
  for (const invalidLimit of [0, -1, 1.5, NaN, Infinity, "100"]) {
    assert.throws(() => decodeSolanaTransaction(v2, { maxBytes: invalidLimit }), /maxBytes must be a positive integer/);
    assert.throws(() => encodeSolanaTransaction(decodeSolanaTransaction(v2), { maxBytes: invalidLimit }), /maxBytes must be a positive integer/);
    assert.throws(() => checkTxBytes(v2, invalidLimit), /maxTx must be a positive integer/);
    assert.throws(() => transactionSizeLimit(2, { maxBytes: invalidLimit }), /maxBytes must be a positive integer/);
    assert.throws(() => gateCheckTxBytes(v2, invalidLimit), /maxTx must be a positive integer/);
  }

  const legacy = decodeSolanaTransaction(b64(wires.find((w) => w.format === "legacy").wire));
  assert.throws(() => encodeSolanaTransaction({ ...decodeSolanaTransaction(v2), signedBytes: legacy.signedBytes }), /valid v2 header/);
  assert.throws(() => encodeSolanaTransaction({ ...decodeSolanaTransaction(v2), format: "v1", signatures: [{ scheme: "ed25519", signature: new Uint8Array(64) }] }), /valid v1 header/);

});

test("invalid vectors are rejected or accepted consistently by default and with simd-0791", () => {
  assert.equal(invalid.length, 46);
  const targetDiffs = [];
  for (const v of invalid) {
    const bytes = b64(v.wire);
    const expectValid = v.kind === "valid";
    const accepts = (opts) => {
      try { decodeSolanaTransaction(bytes, opts); return true; } catch { return false; }
    };
    assert.equal(accepts({}), expectValid, `default: ${v.format}: ${v.name}`);
    assert.equal(accepts({ strictMtu: true }), expectValid, `strictMtu: ${v.format}: ${v.name}`);
    if (accepts(simd0791) !== expectValid) targetDiffs.push(`${v.format}:${v.name}:${v.bytes}`);
  }
  assert.deepEqual(targetDiffs.sort(), [
    "v1:Larger than 8,192 bytes:8408",
    "v2:Larger than 8,192 bytes:12078",
  ]);
});

test("malformed version prefixes use the 1,232 B legacy limit", () => {
  const malformed = load("malformed-prefixes.json");
  assert.equal(malformed.length, 18);
  for (const v of malformed) {
    const bytes = b64(v.wire);
    assert.equal(bytes.length, v.bytes, v.name);
    assert.equal(transactionWireVersion(bytes), "legacy", v.name);
    assert.equal(gateTransactionWireVersion(bytes), "legacy", v.name);
    for (const opts of [{}, simd0791]) {
      for (const check of [checkTxBytes, gateCheckTxBytes]) {
        const r = check(bytes, 20000, opts);
        assert.equal(r.limit, 1232, v.name);
        assert.equal(r.pass, bytes.length <= 1232, v.name);
        const small = check(bytes.subarray(0, 40), undefined, opts);
        assert.equal(small.limit, 1232, v.name);
        assert.equal(small.pass, true, v.name);
      }
      assert.throws(() => decodeSolanaTransaction(bytes, opts), v.name);
    }
  }
});

test("checkTxBytes picks the limit from the wire version", () => {
  const byFormat = Object.fromEntries(wires.map((w) => [w.format, b64(w.wire)]));
  assert.equal(transactionWireVersion(byFormat.legacy), "legacy");
  assert.equal(transactionWireVersion(byFormat.v0), "legacy");
  assert.equal(transactionWireVersion(byFormat.v1), 1);
  assert.equal(transactionWireVersion(byFormat.v2), 2);

  assert.equal(transactionSizeLimit("legacy"), 1232);
  assert.equal(transactionSizeLimit(0), 1232);
  assert.equal(transactionSizeLimit(1), 8192);
  assert.equal(transactionSizeLimit(2), 8192);
  assert.equal(transactionSizeLimit(1, { profile: "simd-0791" }), 12288);
  assert.equal(transactionSizeLimit(2, { profile: "simd-0791" }), 12288);
  assert.equal(transactionSizeLimit("legacy", { profile: "simd-0791" }), 1232);

  for (const w of wires) {
    const r = checkTxBytes(b64(w.wire));
    assert.equal(r.pass, true, `${w.format} ${w.bytes}`);
    assert.equal(r.limit, w.format === "legacy" || w.format === "v0" ? 1232 : 8192);
  }
  for (const s of sizes) {
    const bytes = b64(s.wire);
    const edgenet = checkTxBytes(bytes);
    const target = checkTxBytes(bytes, undefined, { profile: "simd-0791" });
    assert.equal(edgenet.pass, s.bytes <= 8192, `edgenet ${s.bytes}`);
    assert.equal(target.limit, 12288);
    assert.equal(target.pass, true, `target ${s.bytes}`);
    assert.equal(gateCheckTxBytes(bytes, undefined, { profile: "simd-0791" }).pass, true);
  }

  // Legacy still fails above 1,232 B.
  const legacyBig = new Uint8Array(1233);
  legacyBig.set(byFormat.legacy);
  assert.equal(checkTxBytes(legacyBig).pass, false);
  assert.equal(checkTxBytes(legacyBig).limit, 1232);

  // An explicit maxTx can tighten but not raise the version limit.
  assert.equal(checkTxBytes(byFormat.legacy, 100).limit, 100);
  assert.equal(checkTxBytes(byFormat.v2, 20000).limit, 8192);
  // Old self-test expectations for zero-filled (legacy) buffers.
  assert.equal(checkTxBytes(new Uint8Array(1165), 1232).pass, true);
  assert.equal(checkTxBytes(new Uint8Array(1878), 1232).pass, false);
  assert.equal(checkTxBytes(new Uint8Array(900), 850).pass, false);
});

test("ML-DSA-44 signing and verification round trip on the saved PQ vectors", { skip: pqMod ? false : "@noble/post-quantum not installed" }, () => {
  const { mldsa44KeypairFromSeed, ed25519KeypairFromSeed, resignTransactionV2, verifyTransactionV2 } = pqMod;
  const seeds = pq.test_seeds_hex;
  const k1 = mldsa44KeypairFromSeed(hex(seeds.mldsa44_signer_1));
  const k2 = mldsa44KeypairFromSeed(hex(seeds.mldsa44_signer_2));
  const kWrong = mldsa44KeypairFromSeed(hex(seeds.mldsa44_wrong_signer));
  const ke = ed25519KeypairFromSeed(hex(seeds.ed25519_signer_1));
  const keysFor = {
    mldsa44_single_v2: [k1],
    mldsa44_two_signer_12kib: [k1, k2],
    mixed_ed25519_mldsa44_v2: [ke, k1],
  };
  assert.equal(pq.vectors.length, 6);
  let verified = 0;
  let rejected = 0;
  for (const v of pq.vectors) {
    const wire = hex(v.wire_hex);
    assert.equal(wire.length, v.bytes);
    const opts = wire.length > V2_EDGENET_MTU_BYTES ? simd0791 : {};
    if (wire.length > V2_EDGENET_MTU_BYTES) assert.equal(verifyTransactionV2(wire).valid, false);
    const result = verifyTransactionV2(wire, opts);
    if (v.expected === "verify") {
      assert.equal(result.valid, true, `${v.vector}: ${result.reason}`);
      assert.equal(result.roundTrip, true);
      const resigned = resignTransactionV2(wire, keysFor[v.vector], opts);
      assert.ok(same(resigned, wire), `${v.vector}: re-signed wire differs`);
      assert.equal(verifyTransactionV2(resigned, opts).valid, true);
      verified++;
    } else {
      assert.equal(result.valid, false, `${v.vector} should be rejected`);
      assert.equal(result.decoded, true, `${v.vector}: rejection must come from signature checks, not a decode error`);
      rejected++;
    }
  }
  assert.equal(verified, 3);
  assert.equal(rejected, 3);

  // Signing with a different key cannot reproduce or pass the original transaction.
  const single = hex(pq.vectors.find((v) => v.vector === "mldsa44_single_v2").wire_hex);
  assert.throws(() => resignTransactionV2(single, [kWrong]), /does not match/);

  // A freshly signed copy stays valid after a decode/encode round trip, and fails after one flipped signature byte.
  const resigned = resignTransactionV2(single, [k1]);
  const decoded = decodeSolanaTransaction(resigned);
  assert.ok(same(encodeSolanaTransaction(decoded), resigned));
  const forged = new Uint8Array(resigned);
  forged[forged.length - 1] ^= 0x01;
  assert.equal(verifyTransactionV2(forged).valid, false);
});

test("12,288 B signed size fixtures verify when PQ keys are available", { skip: pqMod ? false : "@noble/post-quantum not installed" }, () => {
  for (const s of sizes.filter((x) => x.bytes === 12288)) {
    const result = pqMod.verifyTransactionV2(b64(s.wire), simd0791);
    assert.equal(pqMod.verifyTransactionV2(b64(s.wire)).valid, false);
    assert.equal(result.valid, true, `${s.bytes}/${s.signers}: ${result.reason}`);
  }
});
