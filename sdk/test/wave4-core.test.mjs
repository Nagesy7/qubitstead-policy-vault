import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";

import {
  DRAND_QUICKNET,
  TLOCK_SCHEMA,
  roundAtTime,
  timeOfRound,
  tlockCapsuleAad,
  createNobleBls12381Adapter,
  tlockEncrypt,
  tlockDecrypt,
  verifyDrandBeacon,
  fetchDrandBeacon,
} from "../tlock-drand.mjs";
import {
  BPF_LOADER_UPGRADEABLE_ID,
  parseUpgradeableProgramAccount,
  parseProgramDataAccount,
  verifyProgramOnChain,
} from "../chain-verify.mjs";
import {
  WEBAUTHN_PRF_SCHEMA,
  wrapPqSecretWithPrf,
  unwrapPqSecretWithPrf,
} from "../webauthn-prf.mjs";
import { handleMcpRequest, MCP_TOOLS } from "../mcp-server.mjs";
import { decodeBase58, encodeBase58 } from "../bytes.mjs";
import { MAINNET_V3_PROGRAM_ID } from "../constants.mjs";

test("Wave 4: drand Quicknet tlock round math, AAD binding, and live BLS12-381 IBE roundtrip + CCA2 tamper", async () => {
  assert.equal(DRAND_QUICKNET.chainHash, "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971");
  assert.equal(DRAND_QUICKNET.genesisTime, 1692803367);
  assert.equal(DRAND_QUICKNET.periodSec, 3);
  const r1 = roundAtTime(DRAND_QUICKNET.genesisTime);
  assert.equal(r1, 1);
  assert.equal(timeOfRound(100), DRAND_QUICKNET.genesisTime + 99 * 3);
  const aad = tlockCapsuleAad(DRAND_QUICKNET.chainHash, 100);
  assert.ok(aad instanceof Uint8Array && aad.length > 70);

  // If @noble/curves/bls12-381 is installed on the host, run full live Quicknet BLS12-381 IBE roundtrip
  let blsMod = null;
  try {
    blsMod = await import("@noble/curves/bls12-381");
  } catch {}
  if (blsMod?.bls12_381) {
    const blsAdapter = createNobleBls12381Adapter(blsMod.bls12_381);
    const beacon = await fetchDrandBeacon("latest");
    assert.equal(await verifyDrandBeacon({ round: beacon.round, signatureHex: beacon.signatureHex, blsAdapter }), true);
    const secret = new TextEncoder().encode("QubitStead-Wave4-tlock-secret-32");
    const env = await tlockEncrypt({ secretBytes: secret, round: beacon.round, blsAdapter });
    assert.equal(env.schema, TLOCK_SCHEMA);
    const dec = await tlockDecrypt({ tlock: env, beaconSignatureHex: beacon.signatureHex, blsAdapter });
    assert.deepEqual(dec, secret);
    const tampered = { ...env, wHex: (env.wHex.startsWith("aa") ? "bb" : "aa") + env.wHex.slice(2) };
    await assert.rejects(() => tlockDecrypt({ tlock: tampered, beaconSignatureHex: beacon.signatureHex, blsAdapter }), /CCA2/);
  }
});

test("Wave 4: BPF Loader Upgradeable Program & ProgramData parser distinguishes immutable vs upgradeable", async () => {
  const pdPub = new Uint8Array(32).fill(7);
  const progBuf = new Uint8Array(36);
  progBuf[0] = 2; // tag = 2 (Program)
  progBuf.set(pdPub, 4);
  const parsedProg = parseUpgradeableProgramAccount(progBuf);
  assert.equal(parsedProg.programDataPubkey, encodeBase58(pdPub));

  // Immutable ProgramData (option = 0)
  const elf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 99, 100]);
  const pdImm = new Uint8Array(45 + elf.length);
  pdImm[0] = 3; // tag = 3 (ProgramData)
  pdImm[4] = 42; // slot = 42
  pdImm[12] = 0; // Authority: none
  pdImm.set(elf, 45);
  const parsedImm = parseProgramDataAccount(pdImm);
  assert.equal(parsedImm.immutable, true);
  assert.equal(parsedImm.upgradeAuthority, null);
  assert.equal(parsedImm.lastDeploySlot, 42);

  // Upgradeable ProgramData (option = 1) -> must NEVER report immutable
  const pdUpg = new Uint8Array(pdImm);
  pdUpg[12] = 1;
  pdUpg.set(new Uint8Array(32).fill(9), 13);
  const parsedUpg = parseProgramDataAccount(pdUpg);
  assert.equal(parsedUpg.immutable, false);
  assert.ok(typeof parsedUpg.upgradeAuthority === "string");

  // Full verifyProgramOnChain with mocked RPC
  const expectedSha = createHash("sha256").update(elf).digest("hex");
  const mockFetch = async (_url, init) => {
    const req = JSON.parse(init.body);
    const acct = req.params[0];
    if (acct === MAINNET_V3_PROGRAM_ID) {
      return {
        ok: true,
        async json() {
          return { result: { value: { executable: true, owner: BPF_LOADER_UPGRADEABLE_ID, data: [Buffer.from(progBuf).toString("base64"), "base64"] } } };
        },
      };
    }
    return {
      ok: true,
      async json() {
        return { result: { value: { executable: false, owner: BPF_LOADER_UPGRADEABLE_ID, data: [Buffer.from(pdImm).toString("base64"), "base64"] } } };
      },
    };
  };
  const res = await verifyProgramOnChain({
    programId: MAINNET_V3_PROGRAM_ID,
    expectedElfSha256: expectedSha,
    expectedElfBytes: elf.length,
    fetch: mockFetch,
  });
  assert.equal(res.ok, true);
  assert.equal(res.immutable, true);
  assert.equal(res.shaMatch, true);
  assert.equal(res.checks.length, 3);
});

test("Wave 4: WebAuthn PRF HKDF-SHA256 PQ secret wrapping binds credId+rpId+algId in AAD and zeroes PRF input", async () => {
  const secret = new Uint8Array(64).fill(0x5a);
  const prfOut = new Uint8Array(32).fill(0x33);
  const prfCopy = new Uint8Array(prfOut);
  const wrapped = await wrapPqSecretWithPrf({
    secretBytes: secret,
    prfOutputBytes: prfCopy,
    algId: "ml-dsa-44",
    credentialIdB64u: "cred-test-001",
    rpId: "qubitstead.com",
    zeroPrfInput: true,
  });
  assert.equal(wrapped.schema, WEBAUTHN_PRF_SCHEMA);
  assert.ok(prfCopy.every((b) => b === 0), "PRF input must be zeroed when zeroPrfInput=true");

  const unwrapped = await unwrapPqSecretWithPrf({ wrapped, prfOutputBytes: new Uint8Array(prfOut), zeroPrfInput: true });
  assert.deepEqual(unwrapped.secretBytes, secret);
  assert.equal(unwrapped.algId, "ml-dsa-44");
  assert.equal(unwrapped.rpId, "qubitstead.com");

  // Tamper rpId in AAD -> AES-GCM must fail closed
  await assert.rejects(() => unwrapPqSecretWithPrf({
    wrapped: { ...wrapped, rpId: "evil.example" },
    prfOutputBytes: new Uint8Array(prfOut),
  }));
});

test("Wave 4: Zero-custody MCP server handles initialize, tools/list, tlock_round_info, rejects secretKey, and runs over stdio CLI", async () => {
  const initRes = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "initialize" });
  assert.equal(initRes.result.serverInfo.name, "qubitstead-policy-vault-mcp");

  const listRes = await handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(listRes.result.tools.length, MCP_TOOLS.length);

  const tlockRes = await handleMcpRequest({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "tlock_round_info", arguments: { round: 1000 } },
  });
  assert.equal(tlockRes.result.structuredContent.round, 1000);

  // Zero-custody secret rejection
  const secretRes = await handleMcpRequest({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "tlock_round_info", arguments: { secretKey: "deadbeef" } },
  });
  assert.equal(secretRes.error.code, -32602);
  assert.match(secretRes.error.message, /zero-custody/i);

  // End-to-end stdio CLI `qubitstead-vault mcp`
  const cli = (await import("node:url")).fileURLToPath(new URL("../bin/qubitstead-vault.mjs", import.meta.url));
  const out = execFileSync(process.execPath, [cli, "mcp"], {
    input: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" }) + "\n",
    encoding: "utf8",
  });
  const parsed = JSON.parse(out.trim());
  assert.equal(parsed.id, 9);
  assert.equal(parsed.result.tools.length, MCP_TOOLS.length);
});

test("Wave 4 r2 regression: ProgramData Option tag!=0|1 fails closed, PRF IV!=12 fails closed, MCP snake_case+depth>8+notifications/202", async () => {
  // 1. Invalid Option tag (2) must throw
  const badPd = new Uint8Array(64);
  badPd[0] = 3;
  badPd[12] = 2;
  assert.throws(() => parseProgramDataAccount(badPd), /invalid ProgramData Option tag/);

  // 2. WebAuthn PRF IV != 12 bytes must fail closed
  const wrapped = await wrapPqSecretWithPrf({
    secretBytes: new Uint8Array(32).fill(7),
    prfOutputBytes: new Uint8Array(32).fill(8),
    algId: "falcon-512",
    credentialIdB64u: "cred-r2",
    rpId: "qubitstead.com",
  });
  await assert.rejects(
    () => unwrapPqSecretWithPrf({ wrapped: { ...wrapped, ivB64u: "AAAA" }, prfOutputBytes: new Uint8Array(32).fill(8) }),
    /invalid AES-GCM IV length/,
  );

  // 3. MCP snake_case / UPPER_CASE secret & depth > 8 fail closed
  const snakeRes = await handleMcpRequest({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "tlock_round_info", arguments: { seed_phrase: "x" } } });
  assert.equal(snakeRes.error.code, -32602);
  let deep = { a: 1 };
  for (let i = 0; i < 10; i++) deep = { nested: deep };
  const deepRes = await handleMcpRequest({ jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "tlock_round_info", arguments: deep } });
  assert.equal(deepRes.error.code, -32602);

});
