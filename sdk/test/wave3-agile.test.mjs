import test from "node:test";
import assert from "node:assert/strict";
import { createHmac, scryptSync } from "node:crypto";

import * as exp from "../pq-expansion-core.mjs";
import * as msg from "../pq-messaging.mjs";
import { createVerifierRegistry, getScheme } from "../pq-verifier-registry.mjs";

// Deterministic HMAC-backed mock PQ signer/verifier for zero-dep SDK unit tests
// (exact key sizes per scheme from pq-verifier-registry.mjs; browser/E2E tests use real Falcon-512 / ML-DSA-44 / ML-DSA-65).
function makeTestKeypair(algId) {
  const s = getScheme(algId);
  const sk = new Uint8Array(32);
  for (let i = 0; i < 32; i++) sk[i] = (i * 17 + s.verifierId + 1) & 0xff;
  const pk = new Uint8Array(s.pkBytes);
  for (let i = 0; i < pk.length; i++) pk[i] = (i * 29 + s.verifierId + 3) & 0xff;
  return { pk, sk, pkHex: exp.u82hex(pk), skHex: exp.u82hex(sk), scheme: s };
}

function makeTestRegistry() {
  const reg = createVerifierRegistry();
  const sign = (algId, message, sk) => {
    const s = getScheme(algId);
    const mac = createHmac("sha256", sk).update(algId).update(message).digest();
    const sig = new Uint8Array(s.sigBytesMin || s.sigBytes);
    sig.set(mac.subarray(0, 32), 0);
    return sig;
  };
  const keyMap = new Map();
  const verify = (algId, sig, message, pk) => {
    const sk = keyMap.get(exp.u82hex(pk));
    if (!sk) return false;
    const expected = sign(algId, message, sk);
    if (sig.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < sig.length; i++) diff |= sig[i] ^ expected[i];
    return diff === 0;
  };
  return {
    registerKey(kp) { keyMap.set(kp.pkHex, kp.sk); },
    sign,
    verify,
    reg,
  };
}

function makeTestKemAdapter() {
  return {
    encapsulate(kemName, recipientPk) {
      const p = msg.resolveKemProfile(kemName);
      const ct = new Uint8Array(p.ctBytes);
      for (let i = 0; i < ct.length; i++) ct[i] = (recipientPk[i % recipientPk.length] ^ (i & 0xff)) & 0xff;
      const ss = createHmac("sha256", recipientPk).update(kemName).update(ct).digest();
      return { cipherText: ct, sharedSecret: new Uint8Array(ss) };
    },
    decapsulate(kemName, ct, recipientSk) {
      // In mock adapter, recipientSk stores recipientPk for symmetric verification
      const ss = createHmac("sha256", recipientSk).update(kemName).update(ct).digest();
      return new Uint8Array(ss);
    },
  };
}

const nodeScrypt = (pw, salt, { N, r, p, dkLen }) =>
  new Uint8Array(scryptSync(pw, salt, dkLen, { N, r, p, maxmem: 128 * 1024 * 1024 }));

test("#4 Agent Messages v2: agile Falcon-512 / ML-DSA-44 / ML-DSA-65 + 1-click Tamper Suite", async () => {
  const adapter = makeTestRegistry();
  const now = Math.floor(Date.now() / 1000);

  for (const algId of ["falcon-512", "ml-dsa-44", "ml-dsa-65"]) {
    const kp = makeTestKeypair(algId);
    adapter.registerKey(kp);
    const pin = await exp.sha256hex(kp.pk);
    const signed = await exp.signAgentMessage(
      {
        schema: exp.AGENT_SCHEMA_V2,
        senderId: "agent:master-coder",
        targetAgent: "agent:ceo",
        sessionId: "ubl-wave3",
        nonce: "ab".repeat(16),
        issuedAtSec: now,
        expiresAtSec: now + 3600,
        payload: { wave: 3, algId },
      },
      kp.skHex,
      kp.pkHex,
      { algId, registry: adapter },
    );
    assert.equal(signed.signature.algId, algId);
    assert.equal(signed.signature.preimage, "QS-AGILE:v1");

    const suite = await exp.runAgentTamperSuite(signed, { pin, registry: adapter, nowSec: now });
    assert.equal(suite.ok, true, `tamper suite failed for ${algId}: ${JSON.stringify(suite.checks)}`);
    assert.equal(suite.checks.length, 5);
  }
});

test("#6 Timelock Capsules v2: full Header AAD tamper rejection + HKDF(contentKey||preimage) hashlock + Mainnet v3", async () => {
  const adapter = makeTestRegistry();
  const kp = makeTestKeypair("ml-dsa-44");
  adapter.registerKey(kp);
  const pin = await exp.sha256hex(kp.pk);
  const now = Math.floor(Date.now() / 1000);
  const preimageHex = "0123456789abcdef0123456789abcdef";

  const { capsule, contentKeyHex } = await exp.sealCapsule({
    plaintext: "QubitStead Wave 3 secret coordinates",
    condKind: exp.COND.hashlock,
    unlockTs: now - 10,
    expiryTs: now + 86400,
    preimageHex,
    programId: exp.MAINNET_V3_PROGRAM_ID,
    algId: "ml-dsa-44",
    secretKeyHex: kp.skHex,
    publicKeyHex: kp.pkHex,
    registry: adapter,
  });

  assert.equal(capsule.schema, exp.CAPSULE_SCHEMA_V2);
  assert.equal(capsule.programId, exp.MAINNET_V3_PROGRAM_ID);
  assert.equal(capsule.aadBound, true);
  assert.equal(capsule.hashlockKdf, exp.CAPSULE_HASHLOCK_INFO_V2);

  // Wrong preimage must fail
  const badPre = await exp.openCapsule(capsule, contentKeyHex, { nowTs: now, preimageHex: "ff".repeat(16) }, { pin, registry: adapter });
  assert.equal(badPre.ok, false);

  // Correct preimage succeeds
  const opened = await exp.openCapsule(capsule, contentKeyHex, { nowTs: now, preimageHex }, { pin, registry: adapter });
  assert.equal(opened.ok, true);
  assert.equal(opened.plaintext, "QubitStead Wave 3 secret coordinates");
  assert.equal(opened.aadBound, true);

  // Tampering a header field (expiryTs) fails verification AND AAD decryption
  const tampered = { ...capsule, expiryTs: capsule.expiryTs + 1 };
  const tamRes = await exp.openCapsule(tampered, contentKeyHex, { nowTs: now, preimageHex }, { pin, registry: adapter });
  assert.equal(tamRes.ok, false);
});

test("#5 Sealed-Bid Auctions v2: batch reveal import + Vickrey ranking + signed .qsproof transcript", async () => {
  const adapter = makeTestRegistry();
  const now = Math.floor(Date.now() / 1000);
  const b1 = makeTestKeypair("ml-dsa-44");
  const b2 = makeTestKeypair("falcon-512");
  adapter.registerKey(b1);
  adapter.registerKey(b2);
  const pin1 = await exp.sha256hex(b1.pk);
  const pin2 = await exp.sha256hex(b2.pk);

  const addr1 = "4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR";
  const addr2 = "GfzxVs55ifvXkzBEk9sjT4vo8Zccekk9q8SZk56dLjxy";
  const common = {
    vault: exp.MAINNET_V3_PROGRAM_ID,
    auctionId: 42,
    bondBps: 1000,
    commitEndTs: now - 120,
    revealEndTs: now - 60,
    mode: 1,
    reserveLamports: 5_000_000,
    programId: exp.MAINNET_V3_PROGRAM_ID,
    registry: adapter,
  };

  const s1 = await exp.sealBid({ ...common, bidder: addr1, bidLamports: 9_000_000, algId: "ml-dsa-44", secretKeyHex: b1.skHex, publicKeyHex: b1.pkHex });
  const s2 = await exp.sealBid({ ...common, bidder: addr2, bidLamports: 7_000_000, algId: "falcon-512", secretKeyHex: b2.skHex, publicKeyHex: b2.pkHex });

  const batchJson = JSON.stringify([
    { commitment: s1.commitment, reveal: s1.reveal, pin: pin1, revealedAtSec: now - 90 },
    { commitment: s2.commitment, reveal: s2.reveal, pin: pin2, revealedAtSec: now - 80 },
  ]);
  const entries = exp.parseRevealBatch(batchJson);
  const ranking = await exp.rankReveals(entries, { nowSec: now, registry: adapter });
  assert.equal(ranking.winner.bidder, addr1);
  assert.equal(ranking.winner.clearingLamports, 7_000_000);

  const proof = await exp.buildAuctionSettlementProof({
    ranking,
    algId: "ml-dsa-44",
    secretKeyHex: b1.skHex,
    publicKeyHex: b1.pkHex,
    registry: adapter,
  });
  assert.equal(proof.schema, "qs-proof-bundle-v2");
  const pv = await exp.verifyAuctionSettlementProof(proof, { pin: pin1, registry: adapter });
  assert.equal(pv.ok, true);
  assert.equal(pv.winner.clearingLamports, 7_000_000);
});

test("#7 PQ Deploy Gate v2: edgenet cluster + ML-DSA-44 manifest + GitHub Action YAML", async () => {
  const adapter = makeTestRegistry();
  const kp = makeTestKeypair("ml-dsa-44");
  adapter.registerKey(kp);
  const pin = await exp.sha256hex(kp.pk);
  const elf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 1, 2, 3, 4, 5, 6]);

  const manifest = await exp.signDeployManifest({
    elfBytes: elf,
    programId: exp.MAINNET_V3_PROGRAM_ID,
    cluster: "edgenet",
    maxElfBytes: 100_000,
    gitCommit: "wave3-r1",
    algId: "ml-dsa-44",
    secretKeyHex: kp.skHex,
    publicKeyHex: kp.pkHex,
    registry: adapter,
  });
  assert.equal(manifest.cluster, "edgenet");
  assert.equal(manifest.signature.algId, "ml-dsa-44");

  const vr = await exp.verifyDeployManifest(manifest, { pin, elfBytes: elf, expectCluster: "edgenet", registry: adapter });
  assert.equal(vr.ok, true);

  const yaml = exp.buildPqDeployGithubActionYaml({ programId: exp.MAINNET_V3_PROGRAM_ID, cluster: "edgenet", pinHex: pin });
  assert.ok(yaml.includes("npx --yes @qubitstead/policy-vault verify-deploy"));
  assert.ok(yaml.includes(exp.MAINNET_V3_PROGRAM_ID));
  assert.equal(exp.EDGENET_MLDSA44_UPGRADE_GUIDE.simd, "SIMD-0759");
});

test("#1 PQ Messages v2 (QSPQM2) & #2 Dead-Drop Notes v2 (QSDD02): X-Wing / ML-KEM-1024 + bounded scrypt + .qbs attachment", async () => {
  const adapter = makeTestRegistry();
  const kemAdapter = makeTestKemAdapter();

  for (const kemName of ["ml-kem-768", "ml-kem-1024", "x-wing"]) {
    const kemP = msg.resolveKemProfile(kemName);
    const recipientPk = new Uint8Array(kemP.pkBytes).fill(0x5a);
    const senderKp = makeTestKeypair("ml-dsa-65");
    adapter.registerKey(senderKp);

    const enc = await msg.encryptSignMessageV2({
      recipientKemPk: recipientPk,
      kemProfile: kemName,
      sender: { pk: senderKp.pk, sk: senderKp.sk },
      signerAlgId: "ml-dsa-65",
      plaintext: `Hello via ${kemName}`,
      kemAdapter,
      signAdapter: adapter,
    });
    const dec = await msg.decryptVerifyMessageV2({
      envelope: enc.armored,
      recipient: { kemPk: recipientPk, kemSk: recipientPk },
      kemAdapter,
      verifyAdapter: adapter,
    });
    assert.equal(dec.plaintext, `Hello via ${kemName}`);
    assert.equal(dec.kemName, kemName);
    assert.equal(dec.algId, "ml-dsa-65");
  }

  // QSDD02 passphrase mode with bounded scrypt + bound .qbs attachment
  const qbsBytes = new Uint8Array([0x51, 0x53, 0x56, 0x46, 0x01, 0x00, 0xaa, 0xbb, 0xcc]);
  const sealed = await msg.sealDeadDropV2({
    mode: msg.DD_MODE.PASSPHRASE,
    plaintext: "Vault backup attached",
    passphrase: "correct-horse-quantum-battery",
    scryptParams: { N: 16384, r: 8, p: 1 },
    qbsAttachment: { name: "recovery.qbs", bytes: qbsBytes },
    scryptAdapter: nodeScrypt,
  });
  const opened = await msg.openDeadDropV2({
    fileText: sealed.fileText,
    passphrase: "correct-horse-quantum-battery",
    scryptAdapter: nodeScrypt,
  });
  assert.equal(opened.plaintext, "Vault backup attached");
  assert.equal(opened.attachment.name, "recovery.qbs");
  assert.deepEqual(opened.attachment.bytes, qbsBytes);

  // Tampered .qbs attachment must fail closed
  const badAtt = new Uint8Array(qbsBytes);
  badAtt[badAtt.length - 1] ^= 0xff;
  await assert.rejects(
    () => msg.openDeadDropV2({ wire: sealed.wire, passphrase: "correct-horse-quantum-battery", qbsAttachmentBytes: badAtt, scryptAdapter: nodeScrypt }),
    /SHA-256 mismatch/,
  );

  // Unbounded scrypt N < 16384 or > 1048576 must fail closed
  assert.throws(() => msg.validateScryptParams(4096, 8, 1), /scrypt N/);
  assert.throws(() => msg.validateScryptParams(2097152, 8, 1), /scrypt N/);
});

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

test("Wave 3 r2 regression: openCapsule enforces unlockTs on non-time conditions (hashlock & slot)", async () => {
  const ctx = makeTestRegistry();
  const kp = makeTestKeypair("ml-dsa-44");
  ctx.registerKey(kp);
  const preimageHex = "0102030405060708090a0b0c0d0e0f10";
  const { capsule, contentKeyHex } = await exp.sealCapsule({
    plaintext: "r2 unlockTs test",
    condKind: exp.COND.hashlock,
    unlockTs: 1900000000,
    expiryTs: 1950000000,
    preimageHex,
    programId: exp.MAINNET_V3_PROGRAM_ID,
    algId: "ml-dsa-44",
    secretKeyHex: kp.skHex,
    publicKeyHex: kp.pkHex,
    registry: ctx,
  });
  const pin = createHash("sha256").update(kp.pk).digest("hex");
  const early = await exp.openCapsule(capsule, contentKeyHex, { nowTs: 1899999999, preimageHex }, { pin, registry: ctx });
  assert.equal(early.ok, false);
  assert.match(early.error, /still locked until unix 1900000000/);

  const onTime = await exp.openCapsule(capsule, contentKeyHex, { nowTs: 1900000001, preimageHex }, { pin, registry: ctx });
  assert.equal(onTime.ok, true);
  assert.equal(onTime.plaintext, "r2 unlockTs test");
});

test("Wave 3 r2 regression: parseDeadDropFileV2 rejects oversized Qbs-Attachment before base64 decode", async () => {
  const sealed = await msg.sealDeadDropV2({
    mode: msg.DD_MODE.LINK,
    plaintext: "tiny drop",
    expiry: 0,
  });
  const hugeLine = "A".repeat(23 * 1024 * 1024);
  const poisoned = sealed.fileText.replace("Link-Key:", "Qbs-Attachment: " + hugeLine + "\nLink-Key:");
  assert.throws(() => msg.parseDeadDropFileV2(poisoned), /16 MiB cap/);
});

test("Wave 3 r2 regression: verify-deploy CLI subcommand passes valid manifest+ELF and fails on tamper", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "qs-verify-deploy-"));
  try {
    const elf = new Uint8Array(600);
    elf[0] = 0x7f; elf[1] = 0x45; elf[2] = 0x4c; elf[3] = 0x46; elf[4] = 2; elf[5] = 1; elf[18] = 0x07; elf[19] = 0x01;
    const elfPath = path.join(tmpDir, "demo.so");
    fs.writeFileSync(elfPath, elf);
    const elfCheck = await exp.checkElfBytes(elf, 100000);
    assert.equal(elfCheck.pass, true);

    const ctx = makeTestRegistry();
    const kp = makeTestKeypair("ml-dsa-44");
    ctx.registerKey(kp);
    const pkSha = createHash("sha256").update(kp.pk).digest("hex");
    const manifest = await exp.signDeployManifest({
      elfBytes: elf,
      programId: exp.MAINNET_V3_PROGRAM_ID,
      cluster: "edgenet",
      maxElfBytes: 100000,
      gitCommit: "wave3-r2",
      algId: "ml-dsa-44",
      secretKeyHex: kp.skHex,
      publicKeyHex: kp.pkHex,
      registry: ctx,
    });
    const manifestPath = path.join(tmpDir, "manifest.json");
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    const verifierModPath = path.join(tmpDir, "mock-verifier.mjs");
    fs.writeFileSync(verifierModPath, `
      import { createHmac } from "node:crypto";
      const SK = Uint8Array.from([${Array.from(kp.sk).join(",")}]);
      export function createDefaultVerifier() {
        return {
          async verify(algId, sig, msg, pk) {
            const mac = createHmac("sha256", SK).update(algId).update(msg).digest();
            if (sig.length < 32) return false;
            for (let i = 0; i < 32; i++) if (sig[i] !== mac[i]) return false;
            return true;
          }
        };
      }
    `);

    const cli = new URL("../bin/qubitstead-vault.mjs", import.meta.url).pathname;
    const okOut = execFileSync(process.execPath, [
      cli, "verify-deploy",
      "--manifest", manifestPath,
      "--elf", elfPath,
      "--program", exp.MAINNET_V3_PROGRAM_ID,
      "--cluster", "edgenet",
      "--max-bytes", "100000",
      "--pin", pkSha,
      "--verifier-module", verifierModPath,
    ], { encoding: "utf8" });
    const parsedOk = JSON.parse(okOut);
    assert.equal(parsedOk.ok, true);

    // Tamper 1 byte of ELF -> must exit non-zero
    elf[500] ^= 0xff;
    fs.writeFileSync(elfPath, elf);
    let failed = false;
    try {
      execFileSync(process.execPath, [
        cli, "verify-deploy",
        "--manifest", manifestPath,
        "--elf", elfPath,
        "--verifier-module", verifierModPath,
      ], { encoding: "utf8", stdio: "pipe" });
    } catch (e) {
      failed = e.status === 1;
    }
    assert.equal(failed, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
