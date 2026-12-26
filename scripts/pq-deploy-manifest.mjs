#!/usr/bin/env node
/* QubitStead · Feature #5: Post-Quantum Signed Solana Contract Deployment Manifest (Falcon-512 + CI Size Gate).
   Domain tag: "QBTSTD:ELF-MANIFEST:v1\n"
   Binds programId, cluster, elfSha256, elfBytes, rentLamports, maxElfBytes, gitCommit, issuedAtSec, and publicKeySha256.
   Usage:
     node scripts/pq-deploy-manifest.mjs --self-test [--elf <path.so>]
     node scripts/pq-deploy-manifest.mjs --sign --elf <path.so> --program-id <b58> --cluster <mainnet-beta|devnet> --secret-key <sk.hex> --public-key <pk.hex> [--max-elf <bytes>] [--git-commit <sha>] [--out manifest.json]
     node scripts/pq-deploy-manifest.mjs --verify <manifest.json> --pin <pk-sha256> [--elf <path.so>] [--expect-program <b58>] [--max-elf <bytes>]
*/
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { pathToFileURL, fileURLToPath } from "node:url";
import { checkElf } from "./ci-size-gate.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DOMAIN = "QBTSTD:ELF-MANIFEST:v1\n";
export const SCHEMA = "QBTSTD:ELF-MANIFEST:v1";
const PK_LEN = 897;
const SK_LEN = 1281;
const VALID_CLUSTERS = new Set(["mainnet-beta", "devnet", "testnet", "localnet"]);

async function loadFalcon() {
  const cands = [
    process.env.QS_NOBLE_PQ,
    path.join(HERE, "..", "node_modules/@noble/post-quantum/falcon.js"),
    path.join(HERE, "vendor/@noble/post-quantum/falcon.js"),
  ].filter(Boolean);
  for (const c of cands) {
    if (fs.existsSync(c)) return (await import(pathToFileURL(c).href)).falcon512;
  }
  throw new Error("@noble/post-quantum not found (install @noble/post-quantum or set QS_NOBLE_PQ=/path/to/falcon.js)");
}

const canonicalJson = (v) =>
  Array.isArray(v)
    ? "[" + v.map(canonicalJson).join(",") + "]"
    : v && typeof v === "object"
      ? "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}"
      : JSON.stringify(v);

const hex2u8 = (h) => {
  if (typeof h !== "string" || h.length === 0 || h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error("invalid hex");
  return Uint8Array.from(Buffer.from(h, "hex"));
};
const u82hex = (u) => Buffer.from(u).toString("hex");
const sha256hex = (u) => crypto.createHash("sha256").update(u).digest("hex");

function manifestSigningBytes(m, pkSha256) {
  const body = {
    schema: SCHEMA,
    programId: m.programId,
    cluster: m.cluster,
    elfSha256: m.elfSha256.toLowerCase(),
    elfBytes: m.elfBytes,
    rentLamports: m.rentLamports,
    maxElfBytes: m.maxElfBytes || null,
    gitCommit: m.gitCommit || "",
    issuedAtSec: m.issuedAtSec,
    publicKeySha256: pkSha256.toLowerCase(),
  };
  return new TextEncoder().encode(DOMAIN + canonicalJson(body));
}

export async function signDeployManifest({ elfPath, programId, cluster, maxElfBytes = 0, gitCommit = "", issuedAtSec, secretKeyHex, publicKeyHex }) {
  if (!VALID_CLUSTERS.has(cluster)) throw new Error("invalid cluster");
  if (typeof programId !== "string" || programId.length < 32 || programId.length > 44) throw new Error("invalid programId");
  const elf = checkElf(elfPath, maxElfBytes);
  if (!elf.pass) throw new Error(`ELF size gate failed: ${elf.bytes} > ${maxElfBytes}`);
  const falcon = await loadFalcon();
  const sk = hex2u8(secretKeyHex.trim());
  const pk = hex2u8(publicKeyHex.trim());
  if (sk.length !== SK_LEN || pk.length !== PK_LEN) throw new Error("invalid Falcon-512 key length");
  const pkSha = sha256hex(pk);
  const manifest = {
    schema: SCHEMA,
    programId,
    cluster,
    elfSha256: elf.sha256,
    elfBytes: elf.bytes,
    rentLamports: elf.rentLamports,
    maxElfBytes: maxElfBytes || null,
    gitCommit,
    issuedAtSec: Number.isInteger(issuedAtSec) ? issuedAtSec : Math.floor(Date.now() / 1000),
  };
  const sig = falcon.sign(manifestSigningBytes(manifest, pkSha), sk);
  sk.fill(0);
  return {
    ...manifest,
    signature: {
      algorithm: "Falcon-512",
      domain: SCHEMA,
      publicKeyHex: u82hex(pk),
      publicKeySha256: pkSha,
      signatureHex: u82hex(sig),
    },
  };
}

export async function verifyDeployManifest(manifest, opts = {}) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest) || manifest.schema !== SCHEMA) return { ok: false, error: `schema must be ${SCHEMA}` };
  if (!VALID_CLUSTERS.has(manifest.cluster)) return { ok: false, error: "invalid cluster" };
  if (typeof manifest.programId !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(manifest.programId)) return { ok: false, error: "invalid programId" };
  if (typeof manifest.elfSha256 !== "string" || !/^[0-9a-f]{64}$/i.test(manifest.elfSha256)) return { ok: false, error: "invalid elfSha256" };
  if (!Number.isInteger(manifest.elfBytes) || manifest.elfBytes <= 0) return { ok: false, error: "invalid elfBytes" };
  if (!Number.isInteger(manifest.rentLamports) || manifest.rentLamports < 0) return { ok: false, error: "invalid rentLamports" };
  if (!Number.isInteger(manifest.issuedAtSec) || manifest.issuedAtSec <= 0) return { ok: false, error: "invalid issuedAtSec" };
  if (typeof opts.pin !== "string" || !/^[0-9a-f]{64}$/i.test(opts.pin.trim())) {
    return { ok: false, error: "strict 64-hex --pin (publicKeySha256) is required" };
  }
  if (opts.expectProgram && manifest.programId !== opts.expectProgram) {
    return { ok: false, error: `programId mismatch (${manifest.programId} !== ${opts.expectProgram})` };
  }
  if (opts.expectCluster && manifest.cluster !== opts.expectCluster) {
    return { ok: false, error: `cluster mismatch (${manifest.cluster} !== ${opts.expectCluster})` };
  }
  if (opts.maxElfBytes && manifest.elfBytes > opts.maxElfBytes) {
    return { ok: false, error: `ELF exceeds CI budget (${manifest.elfBytes} > ${opts.maxElfBytes})` };
  }
  const s = manifest.signature;
  if (!s || s.algorithm !== "Falcon-512" || s.domain !== SCHEMA) return { ok: false, error: "invalid signature metadata" };
  let pk, sig;
  try { pk = hex2u8(s.publicKeyHex); sig = hex2u8(s.signatureHex); } catch (e) { return { ok: false, error: e.message }; }
  if (pk.length !== PK_LEN) return { ok: false, error: `publicKey length must be ${PK_LEN}` };
  const pkSha = sha256hex(pk);
  if (s.publicKeySha256?.toLowerCase() !== pkSha) return { ok: false, error: "publicKeySha256 mismatch" };
  if (pkSha !== opts.pin.trim().toLowerCase()) return { ok: false, error: "pubkey pin mismatch" };

  if (opts.elfPath) {
    const elf = checkElf(opts.elfPath, opts.maxElfBytes || manifest.maxElfBytes || 0);
    if (!elf.pass) return { ok: false, error: `ELF size gate failed (${elf.bytes} > ${elf.maxElf})` };
    if (elf.sha256 !== manifest.elfSha256.toLowerCase()) return { ok: false, error: `ELF SHA-256 mismatch (disk ${elf.sha256} !== manifest ${manifest.elfSha256})` };
    if (elf.bytes !== manifest.elfBytes) return { ok: false, error: "ELF byte-length mismatch" };
  }

  const falcon = await loadFalcon();
  if (!falcon.verify(sig, manifestSigningBytes(manifest, pkSha), pk)) {
    return { ok: false, error: "Falcon-512 manifest signature FAILED" };
  }
  return { ok: true, programId: manifest.programId, cluster: manifest.cluster, elfSha256: manifest.elfSha256, elfBytes: manifest.elfBytes, publicKeySha256: pkSha };
}

async function selfTest(elfPath) {
  const falcon = await loadFalcon();
  const kp = falcon.keygen(crypto.randomBytes(48));
  const pkHex = u82hex(kp.publicKey);
  const skHex = u82hex(kp.secretKey);
  const pin = sha256hex(kp.publicKey);

  // Use provided ELF or deterministic temp buffer
  let tmpElf = null;
  if (!elfPath) {
    tmpElf = "/tmp/qs-test-dummy.so";
    fs.writeFileSync(tmpElf, Buffer.from("QBTSTD-TEST-ELF-BYTES-V1"));
    elfPath = tmpElf;
  }
  const signed = await signDeployManifest({
    elfPath,
    programId: "HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP",
    cluster: "devnet",
    maxElfBytes: 80_000,
    gitCommit: "1a02a41",
    secretKeyHex: skHex,
    publicKeyHex: pkHex,
  });

  const r1 = await verifyDeployManifest(signed, { pin, elfPath, expectProgram: "HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP", expectCluster: "devnet", maxElfBytes: 80_000 });
  if (!r1.ok) throw new Error("valid manifest rejected: " + r1.error);
  const r2 = await verifyDeployManifest({ ...signed, elfSha256: "f".repeat(64) }, { pin });
  if (r2.ok) throw new Error("tampered sha accepted");
  const r3 = await verifyDeployManifest(signed, { pin, expectProgram: "7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH" });
  if (r3.ok) throw new Error("wrong programId accepted");
  const r4 = await verifyDeployManifest(signed, { pin, maxElfBytes: 10 });
  if (r4.ok) throw new Error("ELF budget overflow accepted");
  const r5 = await verifyDeployManifest(signed, { pin: "0".repeat(64) });
  if (r5.ok) throw new Error("wrong pin accepted");
  const r6 = await verifyDeployManifest(signed, { pin, expectCluster: "mainnet-beta" });
  if (r6.ok) throw new Error("devnet manifest accepted for mainnet-beta");

  if (tmpElf) fs.unlinkSync(tmpElf);
  console.log(JSON.stringify({ ok: true, feature: "#5 PQ-Signed Contract Deployments", tests: "6/6 PASS", elfBytes: signed.elfBytes, elfSha256: signed.elfSha256, publicKeySha256: pin }));
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const argv = process.argv.slice(2);
  const get = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : undefined; };
  if (argv.includes("--self-test")) {
    await selfTest(get("--elf"));
  } else if (argv.includes("--sign")) {
    const signed = await signDeployManifest({
      elfPath: get("--elf"),
      programId: get("--program-id"),
      cluster: get("--cluster") || "mainnet-beta",
      maxElfBytes: get("--max-elf") !== undefined ? (() => { const n = Number(get("--max-elf")); if (!Number.isInteger(n) || n <= 0) { console.error("invalid --max-elf"); process.exit(2); } return n; })() : 0,
      gitCommit: get("--git-commit") || "",
      secretKeyHex: fs.readFileSync(get("--secret-key"), "utf8").trim(),
      publicKeyHex: fs.readFileSync(get("--public-key"), "utf8").trim(),
    });
    const json = JSON.stringify(signed, null, 2);
    if (get("--out")) fs.writeFileSync(get("--out"), json, { flag: "wx" });
    else console.log(json);
  } else if (get("--verify")) {
    const m = JSON.parse(fs.readFileSync(get("--verify"), "utf8"));
    const res = await verifyDeployManifest(m, {
      pin: get("--pin"),
      elfPath: get("--elf"),
      expectProgram: get("--expect-program"),
      expectCluster: get("--expect-cluster"),
      maxElfBytes: get("--max-elf") !== undefined ? (() => { const n = Number(get("--max-elf")); if (!Number.isInteger(n) || n <= 0) { console.error("invalid --max-elf"); process.exit(2); } return n; })() : 0,
    });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  } else {
    console.error("Usage: pq-deploy-manifest.mjs --self-test | --sign --elf <so> --program-id <b58> --cluster <c> --secret-key <sk> --public-key <pk> | --verify <m.json> --pin <sha256>");
    process.exit(2);
  }
}
