import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as constants from "../constants.mjs";
import * as v3 from "../v3.mjs";
import * as heir from "../heir-key-policy.mjs";
import * as jupiter from "../jupiter-swap-guard.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const rust = readFileSync(path.join(root, "../program/src/lib.rs"), "utf8");
const sdk = { ...constants, ...heir, ...jupiter, ...v3 };
const VAULT = "4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR";
const DEST = "GfzxVs55ifvXkzBEk9sjT4vo8Zccekk9q8SZk56dLjxy";
const H32 = "11".repeat(32);
const SIG = new Uint8Array(8).fill(7);
const XMSS = new Uint8Array(768).fill(3); // salted v3 XMSS signature (legacy 752 is opt-in)

test("v3 mainnet constants", () => {
  assert.equal(sdk.MAINNET_V3_PROGRAM_ID, "G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa");
  assert.equal(sdk.MAINNET_V3_PROGRAM_BYTES, 93016);
  assert.equal(sdk.MAINNET_V3_PROGRAM_SHA256, "430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf");
  assert.equal(sdk.MAINNET_V3_UPGRADE_AUTHORITY, "none");
  assert.equal(sdk.MAINNET_V231_PROGRAM_ID, "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH");
  assert.equal(sdk.QUBIT_LOOP_FEE_PDA, "74AFGNxvfyuquCYXnN1dqBJeVfjZKfKpFyGZaJyUtbGJ");
  assert.equal(sdk.QBTSTD_MINT, "2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk");
  // existing exports untouched
  assert.equal(sdk.MAINNET_PROGRAM_ID, "4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR");
  assert.equal(sdk.POLICY_VAULT_PROGRAM_ID, "kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub");
  assert.equal(sdk.DEVNET_V2_PROGRAM_ID, "46pfUf6EufZ9tJSbV4eWiaLqWdpaUB8zozvrYNeFE7Vt");
  const mainnet = readFileSync(path.join(root, "../MAINNET.md"), "utf8");
  assert.ok(mainnet.includes(sdk.MAINNET_V3_PROGRAM_ID));
  assert.ok(mainnet.includes(sdk.MAINNET_V3_PROGRAM_SHA256));
});

test("v3 opcodes 0x0f..0x21 match lib.rs exactly", () => {
  const pairs = [
    ["IX_INIT_V22", 0x0f, sdk.IX_V3_INIT],
    ["IX_PROPOSE_ROTATION", 0x10, sdk.IX_PROPOSE_ROTATION],
    ["IX_WOTS_KILL_SWITCH", 0x11, sdk.IX_WOTS_KILL_SWITCH],
    ["IX_BATCH_SEAL", 0x12, sdk.IX_BATCH_SEAL],
    ["IX_EXEC_BATCH_LEAF", 0x13, sdk.IX_EXEC_BATCH_LEAF],
    ["IX_EXECUTE_ROTATION", 0x14, sdk.IX_EXECUTE_ROTATION],
    ["IX_INIT_TOMBSTONE", 0x15, sdk.IX_INIT_TOMBSTONE],
    ["IX_REDEEM_HEIST_VOUCHER", 0x16, sdk.IX_REDEEM_HEIST_VOUCHER],
    ["IX_WOTS_UNFREEZE_RECOVER", 0x17, sdk.IX_WOTS_UNFREEZE_RECOVER],
    ["IX_STAKE_ACTION", 0x18, sdk.IX_STAKE_ACTION],
    ["IX_CONFIG_HEIR_OR_HEARTBEAT", 0x19, sdk.IX_CONFIG_HEIR_OR_HEARTBEAT],
    ["IX_INITIATE_HEIR_CLAIM", 0x1a, sdk.IX_INITIATE_HEIR_CLAIM],
    ["IX_VETO_HEIR_CLAIM", 0x1b, sdk.IX_VETO_HEIR_CLAIM],
    ["IX_FINALIZE_HEIR_CLAIM", 0x1c, sdk.IX_FINALIZE_HEIR_CLAIM],
    ["IX_PQ_JUPITER_SWAP", 0x1d, sdk.IX_PQ_JUPITER_SWAP],
    ["IX_TOKEN_VOUCHER_CLAIM", 0x1e, sdk.IX_TOKEN_VOUCHER_CLAIM],
    ["IX_CONFIG_GUARDIAN", 0x1f, sdk.IX_CONFIG_GUARDIAN],
    ["IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL", 0x20, sdk.IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL],
    ["IX_GUARDIAN_CANCEL", 0x21, sdk.IX_GUARDIAN_CANCEL],
  ];
  for (const [name, value, got] of pairs) {
    assert.match(rust, new RegExp("pub const " + name + ": u8 = 0x" + value.toString(16).padStart(2, "0") + ";"), name);
    assert.equal(got, value, name);
    assert.equal(v3[name === "IX_INIT_V22" ? "IX_V3_INIT" : name], value, "v3 subpath " + name);
  }
  assert.equal(Object.keys(sdk.V3_INSTRUCTION_OPCODES).length, 19);
});

test("v3 PDA seeds match lib.rs and solana CLI", () => {
  assert.match(rust, /TOMB_MAGIC: &\[u8; 8\] = b"QSTOMB22"/);
  assert.match(rust, /VAULT_AUTH_SEED: &\[u8\] = b"QSVAULTAUTH"/);
  const tomb = sdk.findV3TombstonePda(VAULT);
  const auth = sdk.findV3VaultAuthPda(VAULT);
  // Generated with Solana CLI 2.1.21 for MAINNET_V3_PROGRAM_ID and VAULT above.
  // Keep CI reproducible without installing the Solana CLI.
  const expected = {
    QSTOMB22: "BYQKCYz2GJnUQ9F5rHDkTUK7zxhQPsSKyJE3NVFEagHh",
    QSVAULTAUTH: "DKMUPRsvrMKepc7dBekYh7vnHLdZUqRYALV4YcZhTJW9",
  };
  const cli = (seed) => {
    try {
      const actual = execFileSync("solana", ["find-program-derived-address", sdk.MAINNET_V3_PROGRAM_ID, "string:" + seed, "pubkey:" + VAULT], { encoding: "utf8" }).trim().split(/\s+/)[0];
      assert.equal(actual, expected[seed]);
      return actual;
    } catch (err) {
      if (err.code === "ENOENT" && err.syscall === "spawnSync solana") return expected[seed];
      throw err;
    }
  };
  assert.equal(tomb.pdaB58, cli("QSTOMB22"));
  assert.equal(auth.pdaB58, cli("QSVAULTAUTH"));
  assert.notEqual(tomb.pdaB58, auth.pdaB58);
});

const le64 = (b, o) => new DataView(b.buffer, b.byteOffset, b.byteLength).getBigUint64(o, true);

test("v3 instruction data layouts", () => {
  const init = v3.buildV3InitData({ primaryVerifierId: 2, primaryPkHash: H32, killRoot: "22".repeat(32), voucherRoot: "33".repeat(32), perTxCap: 5n, maxWinOps: 2, maxWinLamports: 9n });
  assert.equal(init.length, 1 + 118);
  assert.equal(init[0], 0x0f);
  assert.equal(init[2], 2);

  const rot = v3.buildV3ProposeRotationData({ newVerifierId: 2, newPkHash: H32, expectedNonce: 7n, signature: SIG });
  assert.equal(rot[0], 0x10);
  assert.equal(rot.length, 1 + 41 + SIG.length);
  assert.equal(rot[1], 2);
  assert.equal(le64(rot, 1 + 33), 7n);

  assert.deepEqual([...v3.buildV3ExecuteRotationData()], [0x14]);
  assert.deepEqual([...v3.buildV3InitTombstoneData()], [0x15]);

  const kill = v3.buildV3KillSwitchData({ leafIndex: 4, expectedEpoch: 1n, xmssSignature: XMSS });
  assert.equal(kill.length, 1 + 777);
  assert.equal(kill[0], 0x11);

  const unf = v3.buildV3UnfreezeRecoverData({ leafIndex: 5, expectedEpoch: 1n, newPrimaryVerifierId: 2, newPrimaryPkHash: H32, xmssSignature: XMSS });
  assert.equal(unf.length, 1 + 810);
  assert.equal(unf[0], 0x17);

  const seal = v3.buildV3BatchSealData({ batchRoot: H32, batchCap: 100n, slotExpiry: 200n, numLeaves: 3, expectedNonce: 9n, signature: SIG });
  assert.equal(seal[0], 0x12);
  assert.equal(seal.length, 1 + 57 + SIG.length);
  assert.equal(seal[1 + 48], 3);
  assert.throws(() => v3.buildV3BatchSealData({ batchRoot: H32, batchCap: 1, slotExpiry: 1, numLeaves: 33, expectedNonce: 0 }), /numLeaves/);

  const leaf = v3.buildV3ExecBatchLeafData({ leafIndex: 0, amount: 10n, tag: H32, proof: [H32, "22".repeat(32)] });
  assert.equal(leaf[0], 0x13);
  assert.equal(leaf.length, 1 + 42 + 64);
  assert.equal(leaf[1 + 41], 2);

  const voucher = v3.buildV3RedeemHeistVoucherData({ leafIndex: 1, voucherId: 2n, expirySlot: 3n, amount: 4n, clueHash: H32, xmssSignature: XMSS });
  assert.equal(voucher.length, 1 + 825);
  assert.equal(voucher[0], 0x16);

  const stake = v3.buildV3StakeActionData({ subOp: 3, expectedNonce: 1n, amount: 2n, signature: SIG });
  assert.equal(stake[0], 0x18);
  assert.equal(stake.length, 1 + 17 + SIG.length);
  assert.throws(() => v3.buildV3StakeActionData({ subOp: 4, expectedNonce: 1n }), /subOp/);

  const heir = v3.buildV3ConfigHeirOrHeartbeatData({ setConfig: 1, heirVerifierId: 2, allowStatefulHeir: true, heirPqRoot: H32, heirKillRoot: H32, inactivitySecs: 2592000, timelockSecs: 2592000, expectedNonce: 1n, signature: SIG });
  assert.equal(heir[0], 0x19);
  assert.equal(heir.length, 1 + 90 + SIG.length);

  const initHeir = v3.buildV3InitiateHeirClaimData({ expectedNonce: 1n, heirLeaf: 0, signature: SIG });
  assert.equal(initHeir[0], 0x1a);
  assert.equal(initHeir.length, 1 + 9 + SIG.length);
  const veto = v3.buildV3VetoHeirClaimData({ expectedNonce: 1n, signature: SIG });
  assert.equal(veto[0], 0x1b);
  assert.equal(veto.length, 1 + 8 + SIG.length);
  const fin = v3.buildV3FinalizeHeirClaimData({ expectedNonce: 1n, heirLeaf: 1, signature: SIG });
  assert.equal(fin[0], 0x1c);
  assert.equal(fin.length, 1 + 9 + SIG.length);

  const tv = v3.buildV3TokenVoucherClaimData({ leafIndex: 2, amount: 50n, xmssSignature: XMSS });
  assert.equal(tv.length, 1 + 777);
  assert.equal(tv[0], 0x1e);

  const guard = v3.buildV3ConfigGuardianData({ guardian: DEST, wdTimelockSecs: 86400, expectedNonce: 1n, signature: SIG });
  assert.equal(guard[0], 0x1f);
  assert.equal(guard.length, 1 + 48 + SIG.length);

  const q = v3.buildV3QueueLargeWithdrawalData({ amount: 5n, expectedNonce: 1n, signature: SIG });
  assert.equal(q[0], 0x20);
  assert.equal(q[1], 0);
  assert.equal(q.length, 1 + 17 + SIG.length);
  assert.deepEqual([...v3.buildV3ExecuteLargeWithdrawalData()], [0x20, 1]);

  assert.deepEqual([...v3.buildV3GuardianCancelData({ alsoFreeze: true })], [0x21, 1]);
  assert.deepEqual([...v3.buildV3GuardianCancelData({})], [0x21, 0]);

  assert.throws(() => v3.buildV3KillSwitchData({ leafIndex: 1, expectedEpoch: 1, xmssSignature: new Uint8Array(10) }), /768/);
});

test("v3 instruction objects target immutable mainnet v3 and canonical PDAs", () => {
  const tomb = sdk.findV3TombstonePda(VAULT).pdaB58;
  const auth = sdk.findV3VaultAuthPda(VAULT).pdaB58;
  const kill = sdk.buildV3KillSwitchIx({ vault: VAULT, leafIndex: 0, expectedEpoch: 0, xmssSignature: XMSS });
  assert.equal(kill.programId, sdk.MAINNET_V3_PROGRAM_ID);
  assert.equal(kill.keys[1].pubkey, tomb);
  assert.equal(kill.keys[0].isWritable, true);

  const t = sdk.buildV3InitTombstoneIx({ vault: VAULT, payer: DEST });
  assert.equal(t.keys[0].pubkey, tomb);
  assert.equal(t.keys[2].isSigner, true);
  assert.equal(t.keys[3].pubkey, sdk.SYSTEM_PROGRAM_ID);

  const stake = sdk.buildV3StakeActionIx({ vault: VAULT, stakeAccount: DEST, subOp: 0, expectedNonce: 0, amount: 0 });
  assert.equal(stake.keys[1].pubkey, auth);

  const tv = sdk.buildV3TokenVoucherClaimIx({ vault: VAULT, vaultTokenAta: DEST, recipientAta: VAULT, mint: sdk.QBTSTD_MINT, tokenProgram: sdk.SPL_TOKEN_ID, leafIndex: 0, amount: 1, xmssSignature: XMSS });
  assert.equal(tv.keys.length, 8);
  assert.equal(tv.keys[1].pubkey, tomb);
  assert.equal(tv.keys[2].pubkey, auth);
  assert.equal(tv.keys[7].pubkey, sdk.V3_SYSVAR_INSTRUCTIONS);

  const cancel = sdk.buildV3GuardianCancelIx({ vault: VAULT, guardian: DEST, alsoFreeze: false });
  assert.equal(cancel.keys[1].isSigner, true);
  assert.equal(cancel.data[0], 0x21);

  const exec = sdk.buildV3ExecuteLargeWithdrawalIx({ vault: VAULT, destination: DEST });
  assert.equal(exec.keys[1].isWritable, true);
});

test("SDK 1.7.0 public v3 module and declaration files", async () => {
  const sub = await import("../v3.mjs");
  assert.equal(typeof sub.findV3VaultAuthPda, "function");
  const dts = readFileSync(path.join(root, "v3.d.ts"), "utf8");
  for (const name of ["MAINNET_V3_PROGRAM_ID", "findV3TombstonePda"]) {
    assert.ok(dts.includes(name), name);
  }
});

test("r2: stateful XMSS-WOTS+ heir (verifier id 2) is rejected unless explicitly opted in", () => {
  const args = { setConfig: 1, heirPqRoot: H32, heirKillRoot: H32, inactivitySecs: 2592000, timelockSecs: 2592000, expectedNonce: 1n, signature: SIG };
  assert.throws(() => v3.buildV3ConfigHeirOrHeartbeatData({ ...args, heirVerifierId: 2 }), /stateful/i);
  const ok = v3.buildV3ConfigHeirOrHeartbeatData({ ...args, heirVerifierId: 2, allowUnsafeStatefulHeir: true });
  assert.equal(ok[0], 0x19);
  assert.equal(ok[2], 2);
  assert.throws(() => v3.buildV3ConfigHeirOrHeartbeatData({ ...args, heirVerifierId: 0 }), /not usable/);
  assert.throws(() => v3.buildV3ConfigHeirOrHeartbeatData({ ...args, heirVerifierId: 1 }), /not usable/);
  assert.throws(() => v3.buildV3ConfigHeirOrHeartbeatData(args), /stateful/i);
  const dflt = v3.buildV3ConfigHeirOrHeartbeatData({ ...args, allowStatefulHeir: true });
  assert.equal(dflt[2], 2);
});

test("r2: verifier ids outside active on-chain ids fail closed on 0x0f/0x10/0x17/0x19", () => {
  for (const bad of [0, 1, 3, 4, 5, 255, -1]) {
    assert.throws(() => v3.buildV3InitData({ primaryVerifierId: bad, primaryPkHash: H32, killRoot: "22".repeat(32), voucherRoot: "33".repeat(32), perTxCap: 5n, maxWinOps: 2, maxWinLamports: 9n }), /verifier/i, "init " + bad);
    assert.throws(() => v3.buildV3ProposeRotationData({ newVerifierId: bad, newPkHash: H32, expectedNonce: 1n, signature: SIG }), /verifier/i, "rotate " + bad);
    assert.throws(() => v3.buildV3UnfreezeRecoverData({ leafIndex: 0, expectedEpoch: 0, newPrimaryVerifierId: bad, newPrimaryPkHash: H32, xmssSignature: XMSS }), /verifier/i, "unfreeze " + bad);
    assert.throws(() => v3.buildV3ConfigHeirOrHeartbeatData({ setConfig: 1, heirVerifierId: bad, heirPqRoot: H32, heirKillRoot: H32, inactivitySecs: 2592000, timelockSecs: 2592000, expectedNonce: 1n }), /./, "heir " + bad);
  }
  for (const good of [2]) {
    assert.equal(v3.buildV3InitData({ primaryVerifierId: good, primaryPkHash: H32, killRoot: "22".repeat(32), voucherRoot: "33".repeat(32), perTxCap: 5n, maxWinOps: 2, maxWinLamports: 9n })[1], good);
  }
});

test("r2: buildV3JupiterSwapIx builds 0x1d with fixed accounts and Jupiter remaining-account passthrough", () => {
  const swap = { vault: VAULT, vaultInAta: DEST, vaultOutAta: VAULT, inputMint: DEST, outputMint: VAULT, feeAta: DEST, maxIn: 1_000_000n, minOutNet: 950_000n, feeBps: 15, expirySlot: 500_000_000n, nonce: 7n, routeData: new Uint8Array([1, 2, 3, 4]), signature: SIG };
  const ix = sdk.buildV3JupiterSwapIx({ ...swap, remainingAccounts: [{ pubkey: DEST, isSigner: false, isWritable: true }, VAULT] });
  assert.equal(ix.programId, sdk.MAINNET_V3_PROGRAM_ID);
  assert.equal(ix.data[0], 0x1d);
  assert.deepEqual(ix.data, v3.buildV3JupiterSwapData(swap));
  assert.equal(ix.keys.length, 12);
  assert.equal(ix.keys[1].pubkey, v3.findV3VaultAuthPda(VAULT).pdaB58);
  assert.equal(ix.keys[8].pubkey, v3.V3_JUPITER_V6_PROGRAM_ID);
  assert.equal(ix.keys[9].pubkey, v3.V3_SYSVAR_INSTRUCTIONS);
  assert.equal(ix.keys[10].isWritable, true);
  assert.equal(ix.keys[11].pubkey, VAULT);
  assert.throws(() => sdk.buildV3JupiterSwapIx({ ...swap, remainingAccounts: new Array(33).fill(DEST) }), /32/);
});
