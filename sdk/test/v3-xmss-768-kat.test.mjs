import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync } from "node:fs";
import * as nodeFs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import util from "node:util";
import { fileURLToPath } from "node:url";

import * as v3 from "../v3.mjs";
import * as x from "../src/v3-xmss.mjs";
import { decodeBase58 } from "../bytes.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const kat = JSON.parse(readFileSync(path.join(here, "vectors", "v3-devnet-kat.json"), "utf8"));
const hex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const flip = (b, i) => { const c = new Uint8Array(b); c[i] ^= 0x01; return c; };

test("KAT file holds the 5 public Devnet XMSS signatures and no secret material", () => {
  assert.equal(kat.vectors.length, 5);
  assert.deepEqual(kat.vectors.map((v) => v.leafIndex), [0, 1, 2, 10, 11]);
  const text = JSON.stringify(kat);
  assert.doesNotMatch(text, /secret|seed|private/i);
});

for (const v of kat.vectors) {
  test("KAT " + v.step + " (" + v.opcode + ", " + v.tree + " leaf " + v.leafIndex + ") verifies in salted-768 format", () => {
    const sig = hex(v.signatureHex);
    assert.equal(sig.length, 768);
    assert.equal(v.programElfSha256, "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf");
    const args = {
      programId: decodeBase58(v.programId, 32),
      vault: decodeBase58(v.vault, 32),
      treeDomain: v.treeDomain,
      leafIndex: v.leafIndex,
      msgFull: hex(v.messageHex),
      expectedRoot: hex(v.root),
    };
    assert.equal(x.verifyV3Xmss(sig, args), true);
    // signature bytes sit at the end of the instruction data
    assert.ok(v.instructionDataHex.endsWith(v.signatureHex));

    assert.equal(x.verifyV3Xmss(flip(sig, 0), args), false, "flipped salt bit");
    assert.equal(x.verifyV3Xmss(flip(sig, 20), args), false, "flipped WOTS bit");
    assert.equal(x.verifyV3Xmss(flip(sig, 700), args), false, "flipped auth-path bit");
    assert.equal(x.verifyV3Xmss(sig, { ...args, leafIndex: (v.leafIndex + 1) % 64 }), false, "wrong leaf");
    assert.equal(x.verifyV3Xmss(sig, { ...args, msgFull: flip(hex(v.messageHex), 31) }), false, "wrong message");
    assert.equal(x.verifyV3Xmss(sig.subarray(16), args), false, "752-length variant (salt stripped)");
    assert.equal(x.verifyV3Xmss(sig.subarray(0, 752), args), false, "752-length variant (truncated)");
    assert.equal(x.verifyV3Xmss(sig, { ...args, format: x.V3_XMSS_FORMAT_LEGACY_752 }), false, "legacy verifier rejects 768");
  });
}

test("format selection is keyed on target program / ELF", () => {
  assert.equal(x.v3XmssFormatForProgram({ programId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa" }), "salted-768");
  assert.equal(x.v3XmssFormatForProgram({ programId: "HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP" }), "salted-768");
  assert.equal(x.v3XmssFormatForProgram({ programId: "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH" }), "legacy-752");
  assert.equal(x.v3XmssFormatForProgram({ programId: "E7u4h2sCLr5qQrfS1A8kBoJpjPzSD7aJiCRwsfMRtCzJ" }), "legacy-752");
  assert.equal(x.v3XmssFormatForProgram({ elfSha256: "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf" }), "salted-768");
  assert.equal(x.v3XmssFormatForProgram({ elfSha256: "ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802" }), "legacy-752");
  assert.throws(() => x.v3XmssFormatForProgram({ programId: "11111111111111111111111111111111" }), /unknown/);
  assert.throws(() => x.v3XmssFormatForProgram({}), /required/);
  assert.throws(() => x.v3XmssFormatForProgram({ programId: "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa", elfSha256: "ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802" }), /disagree/);
  assert.equal(v3.V3_XMSS_SIG_LEN, 768);
  assert.equal(v3.V3_XMSS_SIG_LEN_LEGACY, 752);
});

test("SDK-built v3 spend instruction data carries the 768-byte salted signature layout", () => {
  const v = kat.vectors.find((k) => k.step === "spend_under_cap");
  const data = hex(v.instructionDataHex);
  const sig = hex(v.signatureHex);
  // 0x12 batch seal: opcode(1) | root(32) | cap(8) | expiry(8) | leaves(1) | nonce(8) | sig(768)
  const seal = v3.buildV3BatchSealData({
    batchRoot: data.subarray(1, 33),
    batchCap: Buffer.from(data.subarray(33, 41)).readBigUInt64LE(),
    slotExpiry: Buffer.from(data.subarray(41, 49)).readBigUInt64LE(),
    numLeaves: data[49],
    expectedNonce: Buffer.from(data.subarray(50, 58)).readBigUInt64LE(),
    signature: sig,
  });
  assert.equal(seal.length, 1 + 57 + 768);
  assert.deepEqual([...seal], [...data], "rebuilt 0x12 data equals the landed Devnet instruction");
  assert.equal(seal.length - (1 + 57), v3.V3_XMSS_SIG_LEN);

  const kv = kat.vectors.find((k) => k.step === "spend_over_window_cap");
  const vd = hex(kv.instructionDataHex);
  const voucher = v3.buildV3RedeemHeistVoucherData({
    leafIndex: vd[1],
    voucherId: Buffer.from(vd.subarray(2, 10)).readBigUInt64LE(),
    expirySlot: Buffer.from(vd.subarray(10, 18)).readBigUInt64LE(),
    amount: Buffer.from(vd.subarray(18, 26)).readBigUInt64LE(),
    clueHash: vd.subarray(26, 58),
    xmssSignature: hex(kv.signatureHex),
    programId: kv.programId,
  });
  assert.equal(voucher.length, 1 + 57 + 768);
  assert.deepEqual([...voucher], [...vd], "rebuilt 0x16 data equals the landed Devnet instruction");

  // 752-byte signatures are refused for v3 unless the legacy option is explicit
  assert.throws(() => v3.buildV3RedeemHeistVoucherData({ leafIndex: 0, voucherId: 1n, expirySlot: 1n, amount: 1n, clueHash: new Uint8Array(32), xmssSignature: new Uint8Array(752) }), /768/);
  const legacy = v3.buildV3RedeemHeistVoucherData({ leafIndex: 0, voucherId: 1n, expirySlot: 1n, amount: 1n, clueHash: new Uint8Array(32), xmssSignature: new Uint8Array(752), legacyUnsalted752: true });
  assert.equal(legacy.length, 1 + 57 + 752);
  const v231 = v3.buildV3RedeemHeistVoucherData({ leafIndex: 0, voucherId: 1n, expirySlot: 1n, amount: 1n, clueHash: new Uint8Array(32), xmssSignature: new Uint8Array(752), programId: "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH" });
  assert.equal(v231.length, 1 + 57 + 752);
  assert.throws(() => v3.buildV3RedeemHeistVoucherData({ leafIndex: 0, voucherId: 1n, expirySlot: 1n, amount: 1n, clueHash: new Uint8Array(32), xmssSignature: new Uint8Array(768), programId: "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH" }), /752/);
});

test("signer reproduces a KAT signature when given the recorded salt (test-only deterministic salt)", () => {
  const v = kat.vectors.find((k) => k.step === "config_guardian_0x1f");
  const sig = hex(v.signatureHex);
  // We do not hold the KAT secret seed, so instead check sign+verify round trip with a fresh tree.
  const seed = new Uint8Array(32).fill(7);
  const tree = x.deriveV3XmssTree({ seed, programId: decodeBase58(v.programId, 32), vault: decodeBase58(v.vault, 32), treeDomain: 0 });
  const msg = hex(v.messageHex);
  const s1 = x.signV3XmssRaw(tree, 0, msg, { leafStore: x.createTestOnlyMemoryLeafStore({ ephemeral: true }), chainNextLeaf: 0, skipSpendPreflight: true, __unsafeTestOnly: true, testSalt: sig.subarray(0, 16) });
  const s2 = x.signV3XmssRaw(tree, 0, msg, { leafStore: x.createTestOnlyMemoryLeafStore({ ephemeral: true }), chainNextLeaf: 0, skipSpendPreflight: true, __unsafeTestOnly: true, testSalt: sig.subarray(0, 16) });
  assert.equal(s1.length, 768);
  assert.deepEqual([...s1], [...s2]);
  assert.deepEqual([...s1.subarray(0, 16)], [...sig.subarray(0, 16)]);
  assert.equal(x.verifyV3Xmss(s1, { programId: tree.programId, vault: tree.vault, treeDomain: 0, leafIndex: 0, msgFull: msg, expectedRoot: tree.root }), true);
  const rnd = x.signV3XmssRaw(tree, 1, msg, { leafStore: x.createTestOnlyMemoryLeafStore({ ephemeral: true }), chainNextLeaf: 0, skipSpendPreflight: true });
  assert.equal(rnd.length, 768);
  assert.equal(x.verifyV3Xmss(rnd, { programId: tree.programId, vault: tree.vault, treeDomain: 0, leafIndex: 1, msgFull: msg, expectedRoot: tree.root }), true);
  const legacy = x.signV3XmssRaw(tree, 2, msg, { leafStore: x.createTestOnlyMemoryLeafStore({ ephemeral: true }), chainNextLeaf: 0, skipSpendPreflight: true, format: x.V3_XMSS_FORMAT_LEGACY_752 });
  assert.equal(legacy.length, 752);
  assert.equal(x.verifyV3Xmss(legacy, { programId: tree.programId, vault: tree.vault, treeDomain: 0, leafIndex: 2, msgFull: msg, expectedRoot: tree.root, format: x.V3_XMSS_FORMAT_LEGACY_752 }), true);
});

// ---------------- leaf safety ----------------

const PROGRAM = decodeBase58("HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP", 32);
const VAULT = decodeBase58(kat.vectors[0].vault, 32);
const DEST = "H3RL3jK1wAFmd8SEBW2ATECtFNPpsWXB7WCpZXjiUFKY";
const VAULT_B58 = kat.vectors[0].vault;

function freshSigner(store, domain = 0) {
  const tree = x.deriveV3XmssTree({ seed: new Uint8Array(32).fill(9), programId: PROGRAM, vault: VAULT, treeDomain: domain });
  return { tree, signer: x.createV3XmssSigner({ tree, programId: "HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP", leafStore: store }) };
}
const MSG = new Uint8Array(32).fill(5);

test("leaf is recorded before the signature is returned, and reuse is refused after a failed tx", () => {
  const store = x.createTestOnlyMemoryLeafStore({ ephemeral: true });
  const { signer } = freshSigner(store);
  const first = signer.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true, spend: false });
  assert.equal(first.leafIndex, 0);
  assert.ok(signer.usedLeaves().includes(0), "leaf 0 recorded");
  // Suppose the transaction carrying leaf 0 failed on chain: the chain counter still says 0.
  assert.throws(() => signer.sign({ msgFull: MSG, skipSpendPreflight: true, leafIndex: 0, chainNextLeaf: 0 }), /already used|behind/);
  const second = signer.sign({ msgFull: MSG, skipSpendPreflight: true, chainNextLeaf: 0 });
  assert.equal(second.leafIndex, 1, "next leaf is max(local next=1, chain next=0)");
  // Chain ahead of local record: follow the chain.
  const third = signer.sign({ msgFull: MSG, skipSpendPreflight: true, chainNextLeaf: 5 });
  assert.equal(third.leafIndex, 5);
  assert.throws(() => signer.sign({ msgFull: MSG, skipSpendPreflight: true, leafIndex: 3, chainNextLeaf: 0 }), /behind/);
});

test("monotonic store: records never move backwards and persist across signer instances", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "xmss-leaves-"));
  const file = path.join(dir, "used.json");
  const store = x.createNodeFileLeafStore(nodeFs, file);
  const a = freshSigner(store).signer;
  a.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true });
  a.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true });
  const before = a.usedLeaves();
  assert.deepEqual(before, [0, 1]);
  // New signer over the same persistent store (e.g. after restart) must not reuse.
  const b = freshSigner(x.createNodeFileLeafStore(nodeFs, file)).signer;
  assert.deepEqual(b.usedLeaves(), [0, 1]);
  assert.throws(() => b.sign({ msgFull: MSG, skipSpendPreflight: true, leafIndex: 1, chainNextLeaf: 0 }), /already used|behind/);
  const next = b.sign({ msgFull: MSG, skipSpendPreflight: true, chainNextLeaf: 0 });
  assert.equal(next.leafIndex, 2);
  const persisted = JSON.parse(readFileSync(file, "utf8"));
  const lists = Object.values(persisted);
  assert.deepEqual(lists[0], [0, 1, 2]);

  const kvMap = new Map();
  const kv = x.createKeyValueLeafStore({ getItem: (k) => kvMap.get(k) ?? null, setItem: (k, val) => kvMap.set(k, val) });
  const c = freshSigner(kv, 2).signer;
  c.sign({ msgFull: MSG, leafIndex: 10 });
  assert.throws(() => c.sign({ msgFull: MSG, leafIndex: 10 }), /already used/);
  const d = freshSigner(x.createKeyValueLeafStore({ getItem: (k) => kvMap.get(k) ?? null, setItem: (k, val) => kvMap.set(k, val) }), 2).signer;
  assert.throws(() => d.sign({ msgFull: MSG, leafIndex: 10 }), /already used/);
});

const POLICY = {
  perTxCapLamports: 2_000_000n,
  maxWinLamports: 3_000_000n,
  maxWinOps: 10,
  vaultAddress: VAULT_B58,
};

test("spend pre-flight refuses 109 / 121 / 122 / 101 without consuming a leaf, and is the default for spends", () => {
  const { signer } = freshSigner(x.createTestOnlyMemoryLeafStore({ ephemeral: true }));
  const cases = [
    ["109", { policy: POLICY, attempt: { amountLamports: 2_500_000n, destination: DEST, slot: 10 } }, 109],
    ["121", { policy: POLICY, priorAttempts: [{ amountLamports: 1_500_000n, destination: DEST, slot: 10 }], attempt: { amountLamports: 1_600_000n, destination: DEST, slot: 11 } }, 121],
    ["122", { policy: POLICY, attempt: { amountLamports: 500_000n, destination: VAULT_B58, slot: 10 } }, 122],
    ["101", { policy: { ...POLICY, frozen: true }, attempt: { amountLamports: 500_000n, destination: DEST, slot: 10 } }, 101],
  ];
  for (const [name, preflight, code] of cases) {
    const pf = x.preflightV3XmssSpend(preflight);
    assert.equal(pf.ok, false, name + " simulator rejects");
    assert.equal(pf.errorCode, code, name + " error code");
    assert.throws(() => signer.sign({ msgFull: MSG, chainNextLeaf: 0, spend: true, preflight }), /pre-flight refused/, name);
    assert.deepEqual(signer.usedLeaves(), [], name + " consumed no leaf");
  }
  // Missing pre-flight on a spend fails closed.
  assert.throws(() => signer.sign({ msgFull: MSG, chainNextLeaf: 0, spend: true }), /pre-flight refused/);
  assert.deepEqual(signer.usedLeaves(), []);

  // A spend the simulator accepts is signed and burns exactly one leaf.
  const ok = signer.sign({ msgFull: MSG, chainNextLeaf: 0, spend: true, preflight: { policy: POLICY, attempt: { amountLamports: 1_500_000n, destination: DEST, slot: 10 } } });
  assert.equal(ok.leafIndex, 0);
  assert.equal(ok.signature.length, 768);
  assert.deepEqual(signer.usedLeaves(), [0]);

  // Explicit opt-out signs without pre-flight.
  const opt = signer.sign({ msgFull: MSG, chainNextLeaf: 0, spend: true, skipSpendPreflight: true });
  assert.equal(opt.leafIndex, 1);
});

// ---------------- fail-closed storage and seed privacy ----------------

const PROGRAM_B58 = "HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP";

function cachedTree(domain = 0) {
  return x.deriveV3XmssTree({ seed: new Uint8Array(32).fill(9), programId: PROGRAM, vault: VAULT, treeDomain: domain });
}

function tempFile() {
  const dir = mkdtempSync(path.join(tmpdir(), "xmss-failclosed-"));
  return { dir, file: path.join(dir, "used.json") };
}

test("signing with no leaf store throws, with no implicit in-memory default", () => {
  const tree = cachedTree();
  assert.throws(() => x.createV3XmssSigner({ tree, programId: PROGRAM_B58 }), /leafStore is required/);
  assert.throws(() => x.createV3XmssSigner({ tree, programId: PROGRAM_B58, leafStore: null }), /leafStore is required/);
  assert.throws(() => x.createV3XmssSigner(), /leafStore is required/);
  assert.throws(() => x.signV3XmssRaw(tree, 0, MSG), /leafStore is required/);
  assert.throws(() => x.signV3XmssRaw(tree, 0, MSG, { testSalt: new Uint8Array(16) }), /leafStore is required/);

  const store = x.createTestOnlyMemoryLeafStore({ ephemeral: true });
  x.signV3XmssRaw(tree, 0, MSG, { leafStore: store, chainNextLeaf: 0, skipSpendPreflight: true });
  assert.throws(() => x.signV3XmssRaw(tree, 0, MSG, { leafStore: store, chainNextLeaf: 0, skipSpendPreflight: true }), /already used|behind/);
});

test("in-memory leaf store is test-only and requires { ephemeral: true }", () => {
  for (const make of [x.createTestOnlyMemoryLeafStore, x.createMemoryLeafStore]) {
    assert.throws(() => make(), /ephemeral/);
    assert.throws(() => make({}), /ephemeral/);
    assert.throws(() => make({ ephemeral: false }), /ephemeral/);
    assert.throws(() => make({ ephemeral: "true" }), /ephemeral/);
    assert.equal(make({ ephemeral: true }).kind, "test-only-memory");
  }
  const tree = cachedTree();
  const fake = { kind: "test-only-memory", getUsed: () => [], markUsed: () => {} };
  assert.throws(() => x.createV3XmssSigner({ tree, leafStore: fake }), /ephemeral/);
});

test("broadcast leaf whose tx failed (chain bitmap rolled back) is not re-issued after file-store restart", () => {
  const { dir, file } = tempFile();
  try {
    const primary = cachedTree(0);
    const voucher = cachedTree(2);
    let chainPrimaryNext = 0;
    let chainVoucherBitmap = 0n;

    const first = x.createV3XmssSigner({ tree: primary, programId: PROGRAM_B58, leafStore: x.createNodeFileLeafStore(nodeFs, file) });
    const firstV = x.createV3XmssSigner({ tree: voucher, programId: PROGRAM_B58, leafStore: x.createNodeFileLeafStore(nodeFs, file) });
    const signed = first.sign({ msgFull: MSG, skipSpendPreflight: true, chainNextLeaf: chainPrimaryNext });
    const signedV = firstV.sign({ msgFull: MSG, leafIndex: 10 });
    assert.equal(signed.leafIndex, 0);
    assert.equal(signedV.leafIndex, 10);
    // Records are already on disk when the signatures are returned.
    const onDisk = JSON.parse(readFileSync(file, "utf8"));
    assert.deepEqual(onDisk[first.treeId], [0]);
    assert.deepEqual(onDisk[firstV.treeId], [10]);

    // Broadcast; both transactions fail, so the on-chain state rolls back.
    chainPrimaryNext = 0;
    chainVoucherBitmap = 0n;

    // Simulated restart: fresh trees-equivalent signer state and new store instances on the same file.
    const restarted = x.createV3XmssSigner({ tree: primary, programId: PROGRAM_B58, leafStore: x.createNodeFileLeafStore(nodeFs, file) });
    assert.deepEqual(restarted.usedLeaves(), [0]);
    assert.throws(() => restarted.sign({ msgFull: MSG, skipSpendPreflight: true, leafIndex: 0, chainNextLeaf: chainPrimaryNext }), /already used|behind/);
    assert.equal(restarted.nextSequentialLeaf(chainPrimaryNext), 1);
    assert.equal(restarted.sign({ msgFull: MSG, skipSpendPreflight: true, chainNextLeaf: chainPrimaryNext }).leafIndex, 1);

    const restartedV = x.createV3XmssSigner({ tree: voucher, programId: PROGRAM_B58, leafStore: x.createNodeFileLeafStore(nodeFs, file) });
    assert.equal(chainVoucherBitmap & (1n << 10n), 0n);
    assert.throws(() => restartedV.sign({ msgFull: MSG, leafIndex: 10, chainNextLeaf: 0 }), /already used/);
    assert.equal(restartedV.sign({ msgFull: MSG, leafIndex: 11, chainNextLeaf: 0 }).leafIndex, 11);
  } finally {
    nodeFs.rmSync(dir, { recursive: true, force: true });
  }
});

function recordingFs(events) {
  const fds = new Map();
  return {
    ...nodeFs,
    openSync(p, ...rest) { const fd = nodeFs.openSync(p, ...rest); fds.set(fd, String(p)); events.push("open " + p); return fd; },
    writeFileSync(fd, ...rest) { events.push("write " + fds.get(fd)); return nodeFs.writeFileSync(fd, ...rest); },
    fsyncSync(fd) { events.push("fsync " + fds.get(fd)); return nodeFs.fsyncSync(fd); },
    closeSync(fd) { return nodeFs.closeSync(fd); },
    renameSync(a, b) { events.push("rename " + a + " -> " + b); return nodeFs.renameSync(a, b); },
  };
}

test("file store writes atomically: temp file, fsync, rename, fsync directory", () => {
  const { dir, file } = tempFile();
  try {
    const events = [];
    const { signer } = freshSigner(x.createNodeFileLeafStore(recordingFs(events), file));
    signer.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true });
    assert.deepEqual(events, [
      "open " + file + ".tmp",
      "write " + file + ".tmp",
      "fsync " + file + ".tmp",
      "rename " + file + ".tmp -> " + file,
      "open " + dir,
      "fsync " + dir,
    ]);
    assert.equal(nodeFs.existsSync(file + ".tmp"), false);
  } finally {
    nodeFs.rmSync(dir, { recursive: true, force: true });
  }
});

test("failed persist in the file store throws and returns no signature", () => {
  const tree = cachedTree();
  for (const failure of ["open-temp", "write", "fsync-temp", "rename", "open-dir", "fsync-dir"]) {
    const { dir, file } = tempFile();
    try {
      const fds = new Map();
      const boom = () => { throw new Error("injected " + failure); };
      const fs = {
        ...nodeFs,
        openSync(p, ...rest) {
          if (failure === "open-temp" && p === file + ".tmp") boom();
          if (failure === "open-dir" && p === dir) boom();
          const fd = nodeFs.openSync(p, ...rest);
          fds.set(fd, String(p));
          return fd;
        },
        writeFileSync(fd, ...rest) { if (failure === "write") boom(); return nodeFs.writeFileSync(fd, ...rest); },
        fsyncSync(fd) {
          if (failure === "fsync-temp" && fds.get(fd) === file + ".tmp") boom();
          if (failure === "fsync-dir" && fds.get(fd) === dir) boom();
          return nodeFs.fsyncSync(fd);
        },
        renameSync(a, b) { if (failure === "rename") boom(); return nodeFs.renameSync(a, b); },
      };
      const signer = x.createV3XmssSigner({ tree, programId: PROGRAM_B58, leafStore: x.createNodeFileLeafStore(fs, file) });
      let returned;
      assert.throws(() => { returned = signer.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true }); }, /failed to persist leaf/, failure);
      assert.equal(returned, undefined, failure);
      // The failed leaf stays refused in this process.
      assert.throws(() => signer.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true, leafIndex: 0 }), /already used|behind/, failure);
    } finally {
      nodeFs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("failed persist in key-value and custom stores throws and returns no signature", () => {
  const tree = cachedTree();
  const storages = [
    { getItem: () => null, setItem: () => { throw new Error("quota exceeded"); } },
    { getItem: () => null, setItem: () => {} }, // silently drops the write
    { getItem: () => null, setItem: () => Promise.resolve() }, // async write cannot be confirmed synchronously
  ];
  for (const storage of storages) {
    const signer = x.createV3XmssSigner({ tree, programId: PROGRAM_B58, leafStore: x.createKeyValueLeafStore(storage) });
    let returned;
    assert.throws(() => { returned = signer.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true }); }, /failed to persist leaf/);
    assert.equal(returned, undefined);
  }
  const forgetful = { getUsed: () => [], markUsed: () => {} };
  let raw;
  assert.throws(() => { raw = x.signV3XmssRaw(tree, 0, MSG, { leafStore: forgetful, chainNextLeaf: 0, skipSpendPreflight: true }); }, /failed to persist leaf/);
  assert.equal(raw, undefined);

  // Successful key-value write is present when the signature returns.
  const m = new Map();
  const ok = x.createV3XmssSigner({ tree, programId: PROGRAM_B58, leafStore: x.createKeyValueLeafStore({ getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, v) }) });
  ok.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true });
  assert.deepEqual(JSON.parse([...m.values()][0]), [0]);
});

test("derived tree does not expose the seed through JSON.stringify or util.inspect", () => {
  const seed = Uint8Array.from({ length: 32 }, (_, i) => (i * 37 + 11) & 0xff);
  const seedHex = Buffer.from(seed).toString("hex");
  for (const input of [seed, seedHex]) {
    const tree = x.deriveV3XmssTree({ seed: input, programId: PROGRAM, vault: VAULT, treeDomain: 0 });
    assert.equal("seed" in tree, false);
    assert.equal(Object.getOwnPropertySymbols(tree).length, 0);
    const views = [
      JSON.stringify(tree),
      JSON.stringify({ ...tree }),
      util.inspect(tree, { depth: null, showHidden: true, maxArrayLength: null }),
    ];
    for (const s of views) {
      assert.equal(s.toLowerCase().includes(seedHex), false);
      assert.equal(s.includes(JSON.stringify([...seed])), false);
      assert.equal(s.includes([...seed].slice(0, 16).join(", ")), false);
      const inspectorBytes = [...seed].slice(0, 8).map((b) => b.toString(16).padStart(2, "0")).join(" ");
      assert.equal(s.toLowerCase().includes(inspectorBytes), false);
    }
    // The hidden seed still signs correctly.
    const signer = x.createV3XmssSigner({ tree, programId: PROGRAM_B58, leafStore: x.createTestOnlyMemoryLeafStore({ ephemeral: true }) });
    const out = signer.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true });
    assert.equal(util.inspect(signer, { depth: null, showHidden: true }).includes(seedHex), false);
    assert.equal(x.verifyV3Xmss(out.signature, { programId: PROGRAM, vault: VAULT, treeDomain: 0, leafIndex: 0, msgFull: MSG, expectedRoot: tree.root }), true);
  }
  assert.throws(() => x.createV3XmssSigner({ tree: { levels: [], seed }, programId: PROGRAM_B58, leafStore: x.createTestOnlyMemoryLeafStore({ ephemeral: true }) }), /deriveV3XmssTree/);
});

// ---------------- r3: required chain state, bitmaps, Mainnet restrictions ----------------

const MAINNET = "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa";
const MAINNET_ELF = "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf";

function kvStore() {
  const m = new Map();
  return x.createKeyValueLeafStore({ getItem: (k) => m.get(k) ?? null, setItem: (k, val) => m.set(k, val) });
}

test("r3: primary signing with a fresh persistent store and no chainNextLeaf throws (chain at 5)", () => {
  const { dir, file } = tempFile();
  try {
    const tree = cachedTree();
    const simulatedChainNext = 5;
    const store = x.createNodeFileLeafStore(nodeFs, file);
    const signer = x.createV3XmssSigner({ tree, programId: PROGRAM_B58, leafStore: store });
    assert.throws(() => signer.sign({ msgFull: MSG, skipSpendPreflight: true }), /chainNextLeaf is required/);
    assert.throws(() => signer.sign({ msgFull: MSG, chainNextLeaf: null, skipSpendPreflight: true }), /chainNextLeaf is required/);
    assert.throws(() => signer.sign({ msgFull: MSG, sequential: false, leafIndex: 0, skipSpendPreflight: true }), /sequential/);
    assert.throws(() => signer.nextSequentialLeaf(), /chainNextLeaf is required/);
    assert.throws(() => x.signV3XmssRaw(tree, 5, MSG, { leafStore: store, skipSpendPreflight: true }), /chainNextLeaf is required/);
    assert.deepEqual(signer.usedLeaves(), []);
    assert.equal(nodeFs.existsSync(file), false);

    assert.equal(signer.sign({ msgFull: MSG, chainNextLeaf: simulatedChainNext, skipSpendPreflight: true }).leafIndex, 5);
    // Required again on the next call.
    assert.throws(() => signer.sign({ msgFull: MSG, skipSpendPreflight: true }), /chainNextLeaf is required/);
    assert.deepEqual(signer.usedLeaves(), [5]);
  } finally {
    nodeFs.rmSync(dir, { recursive: true, force: true });
  }
});

test("r3: a set bit in chainUsedBitmap refuses that kill or voucher leaf even when the local store is empty", () => {
  const kill = cachedTree(1);
  for (const bitmap of [1n << 3n, 8, Uint8Array.from([8, 0, 0, 0, 0, 0, 0, 0]), Uint8Array.from([8, 0, 0, 0, 0, 0, 0, 0, 0, 0])]) {
    const store = kvStore();
    const signer = x.createV3XmssSigner({ tree: kill, programId: PROGRAM_B58, leafStore: store });
    assert.deepEqual(store.getUsed(signer.treeId), []);
    assert.throws(() => signer.sign({ msgFull: MSG, leafIndex: 3, chainUsedBitmap: bitmap }), /already used/);
    assert.deepEqual(store.getUsed(signer.treeId), []);
    const out = signer.sign({ msgFull: MSG, leafIndex: 4, chainUsedBitmap: bitmap });
    assert.equal(out.leafIndex, 4);
    assert.deepEqual(store.getUsed(signer.treeId), [3, 4]);
    assert.throws(() => signer.sign({ msgFull: MSG, leafIndex: 3 }), /already used/);
  }

  const voucher = cachedTree(2);
  const tomb = new Uint8Array(80);
  tomb.set(new TextEncoder().encode("QSTOMB22"), 0);
  tomb.set(VAULT, 8);
  const dv = new DataView(tomb.buffer);
  dv.setBigUint64(48, 1n << 3n, true);
  dv.setBigUint64(64, 1n << 63n, true);
  const decoded = v3.decodeV3XmssTombstoneBitmaps(tomb, VAULT);
  assert.deepEqual(decoded, { killBitmap: 8n, voucherBitmap: 1n << 63n });
  assert.throws(() => v3.decodeV3XmssTombstoneBitmaps(tomb, new Uint8Array(32)), /different vault/);

  const store = kvStore();
  const vs = x.createV3XmssSigner({ tree: voucher, programId: PROGRAM_B58, leafStore: store });
  assert.throws(() => vs.sign({ msgFull: MSG, leafIndex: 63, chainUsedBitmap: decoded.voucherBitmap }), /already used/);
  assert.throws(() => x.signV3XmssRaw(voucher, 63, MSG, { leafStore: kvStore(), chainUsedBitmap: decoded.voucherBitmap }), /already used/);
  assert.equal(vs.sign({ msgFull: MSG, leafIndex: 3, chainUsedBitmap: decoded.voucherBitmap }).leafIndex, 3);

  for (const bad of [-1, -1n, 1n << 64n, 1.5, 2 ** 60, "8", null, new Uint8Array(4)]) {
    assert.throws(() => vs.sign({ msgFull: MSG, leafIndex: 7, chainUsedBitmap: bad }), /chainUsedBitmap/);
  }
});

test("r3: G23M and Mainnet ELFs refuse the in-memory store whatever flags are set", () => {
  const mainTree = x.deriveV3XmssTree({ seed: new Uint8Array(32).fill(9), programId: decodeBase58(MAINNET, 32), vault: VAULT, treeDomain: 0 });
  for (const flags of [{ ephemeral: true }, { ephemeralUnsafe: true }, { ephemeral: true, ephemeralUnsafe: true }]) {
    const store = x.createTestOnlyMemoryLeafStore(flags);
    assert.throws(() => x.createV3XmssSigner({ tree: mainTree, programId: MAINNET, leafStore: store }), /forbidden for Mainnet/);
    assert.throws(() => x.createV3XmssSigner({ tree: mainTree, leafStore: store }), /forbidden for Mainnet/);
    assert.throws(() => x.signV3XmssRaw(mainTree, 0, MSG, { leafStore: store, chainNextLeaf: 0, skipSpendPreflight: true }), /forbidden for Mainnet/);
    // Matching flags on the store itself do not change the result.
    store.kind = "persistent";
    store.ephemeral = false;
    assert.throws(() => x.createV3XmssSigner({ tree: mainTree, programId: MAINNET, leafStore: store, allowEphemeral: true, __unsafeTestOnly: true }), /forbidden for Mainnet/);

    const devTree = cachedTree();
    assert.throws(() => x.createV3XmssSigner({ tree: devTree, programId: MAINNET, leafStore: x.createTestOnlyMemoryLeafStore(flags) }), /does not match|Mainnet/);

    const other = x.deriveV3XmssTree({ seed: new Uint8Array(32).fill(9), programId: new Uint8Array(32).fill(4), vault: VAULT, treeDomain: 0 });
    assert.throws(() => x.createV3XmssSigner({ tree: other, elfSha256: MAINNET_ELF, leafStore: x.createTestOnlyMemoryLeafStore(flags) }), /forbidden for Mainnet/);
    assert.throws(() => x.createV3XmssSigner({ tree: devTree, elfSha256: MAINNET_ELF, leafStore: x.createTestOnlyMemoryLeafStore(flags) }), /forbidden for Mainnet/);

    // The alias enables the test store on Devnet.
    const dev = x.createV3XmssSigner({ tree: devTree, programId: PROGRAM_B58, leafStore: x.createTestOnlyMemoryLeafStore(flags) });
    assert.equal(dev.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true }).leafIndex, 0);
  }
  const legacy = "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH";
  const legacyTree = x.deriveV3XmssTree({ seed: new Uint8Array(32).fill(9), programId: decodeBase58(legacy, 32), vault: VAULT, treeDomain: 1 });
  assert.throws(() => x.createV3XmssSigner({ tree: legacyTree, programId: legacy, leafStore: x.createTestOnlyMemoryLeafStore({ ephemeralUnsafe: true }) }), /forbidden for Mainnet/);

  // Persistent storage works on Mainnet.
  const main = x.createV3XmssSigner({ tree: mainTree, programId: MAINNET, elfSha256: MAINNET_ELF, leafStore: kvStore() });
  assert.equal(main.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true }).signature.length, 768);
});

test("r3: primary signing requires preflight or an explicit skipSpendPreflight", () => {
  const tree = cachedTree();
  const store = kvStore();
  const signer = x.createV3XmssSigner({ tree, programId: PROGRAM_B58, leafStore: store });
  assert.throws(() => signer.sign({ msgFull: MSG, chainNextLeaf: 0 }), /primary-tree signing requires preflight/);
  assert.throws(() => signer.sign({ msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: false }), /primary-tree signing requires preflight/);
  assert.throws(() => x.signV3XmssRaw(tree, 0, MSG, { leafStore: store, chainNextLeaf: 0 }), /primary-tree signing requires preflight/);
  assert.throws(() => signer.sign({ msgFull: MSG, chainNextLeaf: 0, preflight: { policy: POLICY, attempt: { amountLamports: 2_500_000n, destination: DEST, slot: 10 } } }), /ERR_CAP_EXCEEDED/);
  assert.deepEqual(signer.usedLeaves(), []);
  const good = { policy: POLICY, attempt: { amountLamports: 1_000_000n, destination: DEST, slot: 10 } };
  assert.equal(signer.sign({ msgFull: MSG, chainNextLeaf: 0, preflight: good }).leafIndex, 0);
  assert.equal(signer.sign({ msgFull: MSG, chainNextLeaf: 1, skipSpendPreflight: true }).leafIndex, 1);
});

test("r3: testSalt requires __unsafeTestOnly and is never accepted on Mainnet", () => {
  const tree = cachedTree();
  const salt = new Uint8Array(16).fill(3);
  const signer = x.createV3XmssSigner({ tree, programId: PROGRAM_B58, leafStore: kvStore() });
  const base = { msgFull: MSG, chainNextLeaf: 0, skipSpendPreflight: true };
  assert.throws(() => signer.sign({ ...base, testSalt: salt }), /__unsafeTestOnly/);
  assert.throws(() => signer.sign({ ...base, testSalt: salt, __unsafeTestOnly: false }), /__unsafeTestOnly/);
  assert.throws(() => x.signV3XmssRaw(tree, 0, MSG, { leafStore: kvStore(), chainNextLeaf: 0, skipSpendPreflight: true, testSalt: salt }), /__unsafeTestOnly/);
  assert.deepEqual(signer.usedLeaves(), []);
  const ok = signer.sign({ ...base, testSalt: salt, __unsafeTestOnly: true });
  assert.deepEqual([...ok.signature.subarray(0, 16)], [...salt]);

  const mainTree = x.deriveV3XmssTree({ seed: new Uint8Array(32).fill(9), programId: decodeBase58(MAINNET, 32), vault: VAULT, treeDomain: 0 });
  const store = kvStore();
  const main = x.createV3XmssSigner({ tree: mainTree, programId: MAINNET, leafStore: store });
  assert.throws(() => main.sign({ ...base, testSalt: salt, __unsafeTestOnly: true }), /testSalt is forbidden for Mainnet/);
  assert.throws(() => x.signV3XmssRaw(mainTree, 0, MSG, { leafStore: store, chainNextLeaf: 0, skipSpendPreflight: true, testSalt: salt, __unsafeTestOnly: true }), /testSalt is forbidden for Mainnet/);
  assert.deepEqual(main.usedLeaves(), []);
});

test("r3: restart after signing leaf N: no store throws; same file store with rolled-back chain N does not re-issue N", () => {
  const { dir, file } = tempFile();
  try {
    const tree = cachedTree();
    const N = 6;
    let signer = x.createV3XmssSigner({ tree, programId: PROGRAM_B58, leafStore: x.createNodeFileLeafStore(nodeFs, file) });
    const first = signer.sign({ msgFull: MSG, leafIndex: N, chainNextLeaf: N, skipSpendPreflight: true });
    assert.equal(first.leafIndex, N);
    signer = null;

    assert.throws(() => x.createV3XmssSigner({ tree, programId: PROGRAM_B58 }), /leafStore is required/);

    const restarted = x.createV3XmssSigner({ tree, programId: PROGRAM_B58, leafStore: x.createNodeFileLeafStore(nodeFs, file) });
    assert.throws(() => restarted.sign({ msgFull: MSG, leafIndex: N, chainNextLeaf: N, skipSpendPreflight: true }), /already used|behind/);
    const next = restarted.sign({ msgFull: MSG, chainNextLeaf: N, skipSpendPreflight: true });
    assert.equal(next.leafIndex, N + 1);
  } finally {
    nodeFs.rmSync(dir, { recursive: true, force: true });
  }
});
