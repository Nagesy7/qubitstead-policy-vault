import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as v3 from "../v3.mjs";
import { decodeBase58 } from "../bytes.mjs";
import { buildHeirConfig, inspectHeirVerifierId } from "../heir-key-policy.mjs";
import * as dep from "../src/pq-deploy-authority.mjs";

const G23M = "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa";
const V231 = "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH";
const CUSTOM = "4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR";
const ELF3 = "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf";
const ELF231 = "ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802";
const K = new Uint8Array(32).fill(9);
const S768 = new Uint8Array(768), S752 = new Uint8Array(752);
const init = { vault: CUSTOM, primaryPkHash: K, killRoot: K, voucherRoot: K, perTxCap: 1n, maxWinOps: 1, maxWinLamports: 1n };
const rot = { vault: CUSTOM, newPkHash: K, expectedNonce: 0n };
const rec = { vault: CUSTOM, leafIndex: 1, expectedEpoch: 1n, newPrimaryPkHash: K, xmssSignature: S768 };
const heir = { vault: CUSTOM, heirPqRoot: K, inactivitySecs: 2592000, timelockSecs: 2592000, expectedNonce: 0n, allowStatefulHeir: true };
const kill = (o) => v3.buildV3KillSwitchData({ leafIndex: 0, expectedEpoch: 0n, ...o });

test("every key path accepts only XMSS and rejects Falcon-512 and ML-DSA-44", () => {
  assert.deepEqual([...v3.V3_ACTIVE_VERIFIER_IDS], [2]);
  assert.equal(v3.buildV3InitIx(init).data[1], 2);
  assert.throws(() => v3.buildV3ProposeRotationIx(rot), /newVerifierId/);
  assert.throws(() => v3.buildV3UnfreezeRecoverIx(rec), /newPrimaryVerifierId/);
  assert.equal(v3.buildV3ProposeRotationIx({ ...rot, newVerifierId: 2 }).data[1], 2);
  assert.equal(v3.buildV3UnfreezeRecoverIx({ ...rec, newPrimaryVerifierId: 2 }).data[10], 2);
  assert.equal(v3.buildV3ConfigHeirOrHeartbeatIx(heir).data[2], 2);
  assert.equal(buildHeirConfig(heir).data[2], 2);
  for (const bad of [0, 1]) {
    for (const programId of [undefined, G23M, decodeBase58(G23M, 32)]) {
      for (const f of ["Data", "Ix"]) {
        assert.throws(() => v3["buildV3Init" + f]({ ...init, programId, primaryVerifierId: bad }), /not usable/);
        assert.throws(() => v3["buildV3ProposeRotation" + f]({ ...rot, programId, newVerifierId: bad }), /not usable/);
        assert.throws(() => v3["buildV3UnfreezeRecover" + f]({ ...rec, programId, newPrimaryVerifierId: bad }), /not usable/);
        assert.throws(() => v3["buildV3ConfigHeirOrHeartbeat" + f]({ ...heir, programId, heirVerifierId: bad }), /not usable/);
        assert.throws(() => v3["buildV3ExecuteRotation" + f]({ vault: CUSTOM, programId, pendingVerifierId: bad }), /not usable/);
        assert.throws(() => v3["buildV3InitiateHeirClaim" + f]({ vault: CUSTOM, programId, expectedNonce: 0n, heirLeaf: 0, heirVerifierId: bad }), /not usable/);
        assert.throws(() => v3["buildV3FinalizeHeirClaim" + f]({ vault: CUSTOM, programId, expectedNonce: 0n, heirLeaf: 0, heirVerifierId: bad }), /not usable/);
      }
      assert.throws(() => buildHeirConfig({ ...heir, programId, heirVerifierId: bad }), /not usable/);
    }
    assert.equal(inspectHeirVerifierId(bad).ok, false);
  }
  assert.throws(() => buildHeirConfig({ ...heir, heirScheme: "xmss-wots-sha256", heirVerifierId: 0 }), /disagree/);
  assert.throws(() => v3.buildV3InitData({ ...init, primaryVerifierId: null }), /verifier/i);
});

test("xmssSig normalises programId and honours elfSha256", () => {
  assert.equal(kill({ programId: decodeBase58(G23M, 32), xmssSignature: S768 }).length, 778);
  assert.equal(kill({ programId: decodeBase58(V231, 32), xmssSignature: S752 }).length, 762);
  assert.equal(kill({ programId: CUSTOM, elfSha256: ELF3, xmssSignature: S768 }).length, 778);
  assert.equal(kill({ programId: CUSTOM, elfSha256: ELF231, xmssSignature: S752 }).length, 762);
  assert.equal(kill({ legacyUnsalted752: true, xmssSignature: S752 }).length, 762);
  assert.throws(() => kill({ programId: G23M, elfSha256: ELF231, xmssSignature: S768 }), /disagree/);
  assert.throws(() => kill({ programId: G23M, legacyUnsalted752: true, xmssSignature: S752 }), /legacyUnsalted752/);
  assert.throws(() => kill({ programId: CUSTOM, xmssSignature: S768 }), /unknown target program/);
  assert.throws(() => kill({ xmssSignature: S752 }), /must be 768 bytes.*legacyUnsalted752/);
});

test("README signer example works with a byte programId", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "qs-"));
  try {
    const programId = decodeBase58("HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP", 32);
    const tree = v3.deriveV3XmssTree({ seed: K, programId, vault: K, treeDomain: 1 });
    const signer = v3.createV3XmssSigner({ tree, programId, leafStore: v3.createNodeFileLeafStore(fs, path.join(dir, "l.json")) });
    const { signature, leafIndex } = signer.sign({ msgFull: K, leafIndex: 0, chainUsedBitmap: 0n });
    assert.equal(v3.buildV3KillSwitchData({ programId, leafIndex, expectedEpoch: 0n, xmssSignature: signature }).length, 778);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("upgrade-authority handoff is disabled everywhere and emits no command", async () => {
  const off = { code: "PQ_UPGRADE_HANDOFF_DISABLED" };
  const a = { programId: CUSTOM, programDataAddress: V231, bufferAddress: G23M, vaultAuthorityPda: "2fkucWMR2ZasFqSr819qtThFcdeGd6oJuz4EqDMR8Ghn", elfSha256Hex: ELF3 };
  await assert.rejects(() => dep.buildPqGatedUpgradeProposal(a), off);
  await assert.rejects(() => dep.buildPqUpgradeApprovalDigest(a), off);
  assert.throws(() => dep.buildSetUpgradeAuthorityData(), off);
  assert.throws(() => dep.buildUpgradeProgramData(), off);
  for (const algId of Object.keys(dep.EDGENET_VERIFIER_PATHS)) {
    for (const network of ["mainnet", "mainnet-beta", "devnet", "edgenet"]) {
      assert.equal(dep.resolveOnChainVerifierPath(algId, network).ready, false);
      await assert.rejects(() => dep.buildPqGatedUpgradeProposal({ ...a, network, algId }), off);
    }
  }
  const bad = /set-upgrade-authority|skip-new-upgrade-authority/;
  assert.doesNotMatch(fs.readFileSync(new URL("../src/pq-deploy-authority.mjs", import.meta.url), "utf8"), bad);
});
