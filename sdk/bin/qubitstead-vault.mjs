#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import {
  verifyProgramOnCluster,
  resolveCluster,
  verifyProgramVector,
  verifyProgramBytes,
  PROGRAM_VECTOR,
  verifyCashNoteWots,
  wotsNoteKeygen,
  decodeCashNoteAccount,
  fetchAccount,
  POLICY_VAULT_PROGRAM_ID,
  DEVNET_PROGRAM_ID,
  MAINNET_V3_PROGRAM_ID,
  toHex,
  fromHex,
  encodeBase58,
  decodeBase58,
  checkElfBytes,
  verifyDeployManifest,
  EDGENET_MLDSA44_UPGRADE_GUIDE,
  buildPqDeployGithubActionYaml,
  parseDeadDropFileV2,
  handleMcpRequest,
} from "../index.mjs";

function usage() {
  return [
    "qubitstead-vault — QubitStead Policy-Vault v1.10.1 CLI",
    "",
    "Usage:",
    "  qubitstead-vault verify-program [--cluster mainnet|devnet] [--rpc <url>] [--vector <file>] [--offline] [--elf <file>]",
    "  qubitstead-vault verify-note --commitment <hex|b58> --note <pda> --recipient <pubkey> --sig <hex>",
    "  qubitstead-vault inspect-note <notePda> [--cluster mainnet|devnet] [--rpc <url>]",
    "  qubitstead-vault keygen-note [--seed <hex>]",
    "  qubitstead-vault check-elf <program.so> [--max-bytes <n>]",
    "  qubitstead-vault verify-deploy --manifest <file> --elf <program.so> [--program <id>] [--cluster <name>] [--max-bytes <n>] [--pin <hex>]",
    "  qubitstead-vault mcp                      (zero-custody read-only stdio MCP server)",
    "  qubitstead-vault github-action [--program <id>] [--cluster <c>] [--pin <hex>] [--max-bytes <n>]",
    "  qubitstead-vault edgenet-guide",
    "  qubitstead-vault inspect-drop <file.qdrop>",
    "",
    "  --cluster selects the deployment (default: mainnet for verify-program, devnet for inspect-note).",
    "",
    "Aliases: qs-vault",
  ].join("\n");
}

function arg(argv, name) {
  const i = argv.indexOf(name);
  if (i < 0) return undefined;
  return argv[i + 1];
}

function has(argv, name) { return argv.includes(name); }

function clusterFor(argv, fallback) {
  const explicit = arg(argv, "--cluster");
  if (explicit !== undefined && explicit.startsWith("--")) throw new Error("--cluster requires mainnet or devnet");
  return resolveCluster(explicit ?? fallback);
}

async function main(argv) {
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    console.log(usage());
    return 0;
  }
  if (cmd === "verify-program") {
    const vectorPath = arg(argv, "--vector");
    if (has(argv, "--offline") || vectorPath) {
      let vector = PROGRAM_VECTOR;
      if (vectorPath) vector = JSON.parse(await readFile(vectorPath, "utf8"));
      const result = verifyProgramVector(vector);
      console.log(JSON.stringify(result, null, 2));
      return result.ok ? 0 : 1;
    }
    const elfPath = arg(argv, "--elf");
    if (elfPath) {
      const bytes = new Uint8Array(await readFile(elfPath));
      const result = verifyProgramBytes(bytes);
      console.log(JSON.stringify(result, null, 2));
      return result.ok ? 0 : 1;
    }
    const c = clusterFor(argv, "mainnet");
    const result = await verifyProgramOnCluster({ cluster: c.cluster, rpcUrl: arg(argv, "--rpc") });
    console.log(JSON.stringify(result, null, 2));
    return result.ok ? 0 : 1;
  }
  if (cmd === "verify-note") {
    const commitment = arg(argv, "--commitment");
    const note = arg(argv, "--note");
    const recipient = arg(argv, "--recipient");
    const sig = arg(argv, "--sig");
    if (!commitment || !note || !recipient || !sig) {
      console.error("verify-note requires --commitment --note --recipient --sig");
      return 2;
    }
    const ok = verifyCashNoteWots(commitment, note, recipient, sig);
    console.log(JSON.stringify({ ok }, null, 2));
    return ok ? 0 : 1;
  }
  if (cmd === "inspect-note") {
    const notePda = argv[1];
    if (!notePda || notePda.startsWith("--")) {
      console.error("inspect-note requires <notePda>");
      return 2;
    }
    const c = clusterFor(argv, "devnet");
    const acc = await fetchAccount(notePda, { rpcUrl: arg(argv, "--rpc") || c.rpcUrl });
    if (!acc) {
      console.log(JSON.stringify({ ok: false, error: "account not found", notePda, cluster: c.cluster }, null, 2));
      return 1;
    }
    const decoded = decodeCashNoteAccount(acc.data, acc.lamports);
    const programId = c.cluster === "devnet" ? DEVNET_PROGRAM_ID : c.programId;
    console.log(JSON.stringify({ ok: true, notePda, cluster: c.cluster, owner: acc.owner, programId, ownerMatchesProgram: acc.owner === programId, ...decoded }, null, 2));
    return 0;
  }
  if (cmd === "keygen-note") {
    const seedHex = arg(argv, "--seed");
    const seed = seedHex ? fromHex(seedHex) : undefined;
    if (seed && seed.length !== 32) {
      console.error("--seed must be 32 bytes of hex");
      return 2;
    }
    const note = wotsNoteKeygen(seed);
    console.log(JSON.stringify({
      seedHex: toHex(note.seed),
      commitmentHex: note.commitmentHex,
      commitmentB58: encodeBase58(note.commitment),
      notePda: note.notePdaB58,
      programId: POLICY_VAULT_PROGRAM_ID,
      mainnetV3ProgramId: MAINNET_V3_PROGRAM_ID,
    }, null, 2));
    return 0;
  }
  if (cmd === "check-elf") {
    const elfPath = argv[1];
    if (!elfPath || elfPath.startsWith("--")) {
      console.error("check-elf requires <program.so>");
      return 2;
    }
    const maxBytes = Number(arg(argv, "--max-bytes") || 0);
    const bytes = new Uint8Array(await readFile(elfPath));
    const res = await checkElfBytes(bytes, Number.isInteger(maxBytes) && maxBytes > 0 ? maxBytes : 0);
    console.log(JSON.stringify(res, null, 2));
    return res.pass ? 0 : 1;
  }
  if (cmd === "verify-deploy") {
    const manifestPath = arg(argv, "--manifest");
    const elfPath = arg(argv, "--elf");
    if (!manifestPath || !elfPath) {
      console.error("verify-deploy requires --manifest <manifest.json> and --elf <program.so>");
      return 2;
    }
    const manifestRaw = await readFile(manifestPath, "utf8");
    const manifest = JSON.parse(manifestRaw);
    const elfBytes = new Uint8Array(await readFile(elfPath));
    const maxBytes = Number(arg(argv, "--max-bytes") || 0);
    const elfCheck = await checkElfBytes(elfBytes, Number.isInteger(maxBytes) && maxBytes > 0 ? maxBytes : 0);
    const expectedProgram = arg(argv, "--program");
    const expectedCluster = arg(argv, "--cluster");
    const pinHex = arg(argv, "--pin");
    const verifierModPath = arg(argv, "--verifier-module");
    const errors = [];
    if (!elfCheck.pass) errors.push("ELF check failed (size=" + elfCheck.bytes + ", maxElf=" + elfCheck.maxElf + ", elfMagic=" + elfCheck.elfMagic + ")");
    const mSha = manifest.elf?.sha256 ?? manifest.elfSha256;
    const mBytes = manifest.elf?.bytes ?? manifest.elfBytes ?? manifest.elfSize;
    if (mSha !== elfCheck.sha256) errors.push("ELF SHA-256 mismatch: manifest=" + mSha + " actual=" + elfCheck.sha256);
    if (Number.isInteger(mBytes) && mBytes !== elfCheck.bytes) errors.push("ELF size mismatch: manifest=" + mBytes + " actual=" + elfCheck.bytes);
    if (expectedProgram && manifest.programId !== expectedProgram) errors.push("programId mismatch: expected " + expectedProgram + ", got " + manifest.programId);
    if (expectedCluster && manifest.cluster !== expectedCluster) errors.push("cluster mismatch: expected " + expectedCluster + ", got " + manifest.cluster);

    let verifier = null;
    try {
      const modUrl = verifierModPath ? (await import("node:url")).pathToFileURL(verifierModPath).href : "@qubitstead/pq-vault-storage";
      const mod = await import(modUrl);
      verifier = typeof mod.createDefaultVerifier === "function" ? mod.createDefaultVerifier() : (mod.default || mod);
    } catch {
      errors.push("install @qubitstead/pq-vault-storage or pass --verifier-module for cryptographic signature verification");
    }

    let sigCheck = null;
    if (verifier) {
      sigCheck = await verifyDeployManifest(manifest, {
        elfBytes,
        pin: pinHex || undefined,
        expectCluster: expectedCluster || undefined,
        expectProgramId: expectedProgram || undefined,
        registry: verifier,
      });
      if (!sigCheck.ok) errors.push(sigCheck.error || "manifest signature verification failed");
    }
    const out = {
      ok: errors.length === 0,
      elfCheck,
      manifest: {
        schema: manifest.schema,
        algId: manifest.signature?.algId || manifest.algId || "falcon-512",
        programId: manifest.programId,
        cluster: manifest.cluster,
        elfSha256: mSha,
        elfBytes: mBytes,
      },
      sigCheck,
      errors,
    };
    console.log(JSON.stringify(out, null, 2));
    return out.ok ? 0 : 1;
  }
  if (cmd === "github-action") {
    const yaml = buildPqDeployGithubActionYaml({
      programId: arg(argv, "--program") || MAINNET_V3_PROGRAM_ID,
      cluster: arg(argv, "--cluster") || "mainnet-beta",
      pinHex: arg(argv, "--pin") || "<YOUR_64_HEX_SIGNER_PIN>",
      maxElfBytes: Number(arg(argv, "--max-bytes") || 100000),
    });
    console.log(yaml);
    return 0;
  }
  if (cmd === "edgenet-guide") {
    console.log(JSON.stringify(EDGENET_MLDSA44_UPGRADE_GUIDE, null, 2));
    return 0;
  }
  if (cmd === "mcp") {
    const readline = await import("node:readline");
    const rl = readline.createInterface({ input: process.stdin, terminal: false });
    for await (const line of rl) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let req;
      try { req = JSON.parse(trimmed); }
      catch {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n");
        continue;
      }
      const res = await handleMcpRequest(req);
      if (req.id !== undefined) process.stdout.write(JSON.stringify(res) + "\n");
    }
    return 0;
  }
  if (cmd === "inspect-drop") {
    const filePath = argv[1];
    if (!filePath || filePath.startsWith("--")) {
      console.error("inspect-drop requires <file.qdrop>");
      return 2;
    }
    const text = await readFile(filePath, "utf8");
    const parsed = parseDeadDropFileV2(text);
    console.log(JSON.stringify({
      version: parsed.version,
      mode: parsed.mode,
      expiry: parsed.expiry,
      kem: parsed.kem ? parsed.kem.name : null,
      scrypt: parsed.scrypt ? { N: parsed.scrypt.N, r: parsed.scrypt.r, p: parsed.scrypt.p } : null,
      hasLinkKey: Boolean(parsed.linkKeyBytes),
      hasQbsAttachment: Boolean(parsed.qbsAttachmentBytes),
      qbsAttachmentBytes: parsed.qbsAttachmentBytes ? parsed.qbsAttachmentBytes.length : 0,
    }, null, 2));
    return 0;
  }
  console.error("Unknown command:", cmd);
  console.error(usage());
  return 2;
}

main(process.argv.slice(2))
  .then((code) => process.exit(code))
  .catch((err) => {
    console.error(err?.message || err);
    process.exit(1);
  });
