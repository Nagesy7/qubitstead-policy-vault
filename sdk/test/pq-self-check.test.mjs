// Tests for the PQ readiness self-check (scripts/pq-self-check.mjs).
// Covers true positives (problems are flagged), true negatives (good code passes)
// and malformed inputs (bad paths, flags, config and reader modules).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "..", "..");
const tool = path.join(repo, "scripts", "pq-self-check.mjs");
const decoderUrl = pathToFileURL(path.join(repo, "sdk", "solana-v2-decoder.mjs")).href;

let noble = false;
try { await import("@noble/post-quantum/ml-dsa.js"); noble = true; } catch { noble = false; }

function project(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pq-self-check-"));
  for (const [name, body] of Object.entries(files)) {
    const p = path.join(dir, name);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  }
  return dir;
}

function run(args, opts = {}) {
  const r = spawnSync(process.execPath, [tool, ...args], { encoding: "utf8", ...opts });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

function json(args) {
  const r = run([...args, "--json"]);
  let report = null;
  try { report = JSON.parse(r.out); } catch { /* leave null */ }
  return { ...r, report };
}

const check = (report, id) => report.checks.find((c) => c.id === id);

const VERSION_AWARE = [
  "export function limitFor(bytes) {",
  "  const version = bytes[0] === 0x81 || bytes[0] === 0x82 ? 2 : 'legacy';",
  "  if (version === 'legacy') return 1232;",
  "  return 8192;",
  "}",
  "export function tooBig(bytes) {",
  "  return bytes.length > limitFor(bytes);",
  "}",
  "",
].join("\n");

const HARDCODED = [
  "export const MAX_TX_BYTES = 1232;",
  "export function checkSize(raw) {",
  "  if (raw.length > MAX_TX_BYTES) throw new Error('transaction too large');",
  "  if (raw.length > 1232) return false;",
  "  return true;",
  "}",
  "",
].join("\n");

// ------------------------------------------------------------ report shape

test("report includes tool version, commit, timestamp and a self-check total, never a score out of 100", () => {
  const { code, report } = json([repo, "--trust-repo"]);
  assert.equal(code, 0);
  assert.equal(report.tool.name, "qubitstead-pq-check");
  assert.match(report.tool.version, /^\d+\.\d+\.\d+$/);
  assert.match(report.commit, /^[0-9a-f]{40}$/);
  assert.ok(!Number.isNaN(Date.parse(report.timestamp)));
  assert.match(report.summary, /^Verified checks: \d+\/\d+ passed; Source heuristics: \d+ no issue found, \d+ flagged, \d+ skipped$/);
  assert.equal(report.selfReported, true);
  assert.equal(report.independentIndex.url, "https://solpq.xyz");
  assert.equal(report.reviewStatus, "Developer-reviewed, not independently audited");
  assert.equal(report.checks.length, 9);
  const text = JSON.stringify(report);
  assert.doesNotMatch(text, /\/\s*100/);
});

const privateBlocklist = path.join(repo, ".private-blocklist");
test("report does not contain terms from the local private blocklist", {
  skip: fs.existsSync(privateBlocklist) ? false : "local private blocklist not present",
}, () => {
  const terms = fs.readFileSync(privateBlocklist, "utf8").split(/\r?\n/).map((x) => x.trim()).filter((x) => x && !x.startsWith("#"));
  const outputs = [run([repo, "--json"]), run([repo]), run([repo, "--markdown"])];
  for (const r of outputs) {
    assert.equal(r.code, 0);
    const lower = r.out.toLowerCase();
    assert.ok(!terms.some((term) => lower.includes(term.toLowerCase())), "report contains a term from the local private blocklist");
  }
});

test("human output names the self-check total and the independent index", () => {
  const r = run([repo, "--trust-repo"]);
  assert.equal(r.code, 0);
  assert.match(r.out, /Verified checks: \d+\/4 passed; Source heuristics:/);
  assert.doesNotMatch(r.out, /Self-check: \d+\/\d+/);
  assert.match(r.out, /\[NO ISSUE FOUND\] size-limits/);
  assert.match(r.out, /https:\/\/solpq\.xyz/);
  assert.match(r.out, /What this self-check cannot detect/);
});

test("our own SDK passes every runtime check", () => {
  const { report } = json([repo, "--trust-repo"]);
  assert.equal(check(report, "v2-round-trip").status, "pass");
  assert.equal(check(report, "simd-0791-12k").status, "pass");
  assert.equal(check(report, "size-limits").status, "no-issue");
  if (noble) assert.equal(check(report, "mldsa44-round-trip").status, "pass");
  else assert.equal(check(report, "mldsa44-round-trip").status, "skipped");
});

// ------------------------------------------------------------ size limits

test("true positive: a 1,232 B cap applied to every transaction is flagged with file:line", () => {
  const dir = project({ "src/size.js": HARDCODED });
  const { report } = json([dir]);
  const c = check(report, "size-limits");
  assert.equal(c.status, "fail");
  assert.ok(c.evidence.some((e) => /^src\/size\.js:\d+$/.test(e.location)));
  assert.match(c.fix, /8,192/);
});

test("true positive: PACKET_DATA_SIZE used as a blanket limit is flagged", () => {
  const dir = project({ "src/size.ts": "import { PACKET_DATA_SIZE } from '@solana/web3.js';\nexport const fits = (tx: Uint8Array) => tx.length <= PACKET_DATA_SIZE;\n" });
  assert.equal(check(json([dir]).report, "size-limits").status, "fail");
});

test("true negative: version-aware limits pass", () => {
  const dir = project({ "src/size.mjs": VERSION_AWARE });
  assert.equal(check(json([dir]).report, "size-limits").status, "no-issue");
});

test("true negative: 1,232 inside comments, larger numbers and tests is not flagged", () => {
  const dir = project({
    "src/a.js": "// old limit was 1232 for everything\n/* if (n > 1232) */\nexport const big = 12325;\nexport const frac = 1.1232;\n",
    "test/b.js": "export const bad = (raw) => raw.length > 1232;\n",
    "src/c.test.js": "export const bad = (raw) => raw.length > 1232;\n",
  });
  const c = check(json([dir]).report, "size-limits");
  assert.notEqual(c.status, "fail");
});

test("a line marked pq-self-check-ignore is skipped", () => {
  const dir = project({ "src/size.js": "export const fits = (raw) => raw.length <= 1232; // pq-self-check-ignore legacy packet path\n" });
  assert.notEqual(check(json([dir]).report, "size-limits").status, "fail");
});

// ------------------------------------------------------------ runtime checks

test("without a reader, round-trip and 12 KiB checks are skipped, not passed", () => {
  const dir = project({ "index.js": "export const x = 1;\n" });
  const { report } = json([dir]);
  assert.equal(check(report, "v2-round-trip").status, "skipped");
  assert.equal(check(report, "simd-0791-12k").status, "skipped");
});

test("true negative: a configured reader that wraps our decoder round-trips the public wires", () => {
  const dir = project({
    "reader.mjs": "export { decodeSolanaTransaction as decode, encodeSolanaTransaction as encode } from " + JSON.stringify(decoderUrl) + ";\n",
    "pq-self-check.config.json": JSON.stringify({ decoder: { module: "reader.mjs" } }),
  });
  const { report } = json([dir, "--trust-repo"]);
  assert.equal(report.config, "pq-self-check.config.json");
  assert.equal(check(report, "v2-round-trip").status, "pass");
  assert.equal(check(report, "simd-0791-12k").status, "pass");
});

test("--decoder flag configures the reader without a config file", () => {
  const dir = project({
    "reader.mjs": "export { decodeSolanaTransaction as parse, encodeSolanaTransaction as write } from " + JSON.stringify(decoderUrl) + ";\n",
  });
  const { report } = json([dir, "--decoder", "reader.mjs", "--decode", "parse", "--encode", "write"]);
  assert.equal(check(report, "v2-round-trip").status, "pass");
});

test("true positive: a reader that changes bytes fails the round trip", () => {
  const dir = project({
    "reader.mjs": [
      "import { decodeSolanaTransaction, encodeSolanaTransaction } from " + JSON.stringify(decoderUrl) + ";",
      "export const decode = (b, o) => decodeSolanaTransaction(b, o);",
      "export function encode(d, o) { const out = encodeSolanaTransaction(d, o).slice(); out[out.length - 1] ^= 1; return out; }",
      "",
    ].join("\n"),
  });
  const c = check(json([dir, "--decoder", "reader.mjs"]).report, "v2-round-trip");
  assert.equal(c.status, "fail");
  assert.ok(c.details.vectors.some((v) => !v.ok && /differ/.test(v.note)));
});

test("true positive: a reader capped at 8,192 B fails the 12 KiB probes", () => {
  const dir = project({
    "reader.mjs": [
      "import { decodeSolanaTransaction, encodeSolanaTransaction } from " + JSON.stringify(decoderUrl) + ";",
      "export function decode(b) { if (b.length > 8192) throw new Error('too large'); return decodeSolanaTransaction(b); }",
      "export const encode = (d) => encodeSolanaTransaction(d);",
      "",
    ].join("\n"),
  });
  const { report } = json([dir, "--decoder", "reader.mjs"]);
  assert.equal(check(report, "v2-round-trip").status, "pass");
  assert.equal(check(report, "simd-0791-12k").status, "fail");
});

test("base64 input mode works for readers that take base64 strings", () => {
  const dir = project({
    "reader.mjs": [
      "import { decodeSolanaTransaction, encodeSolanaTransaction } from " + JSON.stringify(decoderUrl) + ";",
      "export const decode = (s, o) => decodeSolanaTransaction(new Uint8Array(Buffer.from(s, 'base64')), o);",
      "export const encode = (d, o) => encodeSolanaTransaction(d, o);",
      "",
    ].join("\n"),
    "pq-self-check.config.json": JSON.stringify({ decoder: { module: "reader.mjs", input: "base64" } }),
  });
  assert.equal(check(json([dir, "--trust-repo"]).report, "v2-round-trip").status, "pass");
});

// ------------------------------------------------------------ ML-DSA-44

test("ML-DSA-44 check is skipped, never passed, when @noble/post-quantum cannot be loaded", () => {
  const dir = project({ "index.js": "export const x = 1;\n" });
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), "pq-self-check-empty-"));
  const { report } = json([dir, "--trust-repo"], { env: { ...process.env, NODE_PATH: empty } });
  const c = check(report, "mldsa44-round-trip");
  if (noble) {
    // The library is installed next to the SDK, so it is found there; the result must still be a real run.
    assert.equal(c.status, "info");
  } else {
    assert.equal(c.status, "skipped");
  }
});

test("ML-DSA-44 project verifier passes on our SDK when the library is installed", { skip: noble ? false : "@noble/post-quantum not installed" }, () => {
  const c = check(json([repo, "--trust-repo"]).report, "mldsa44-round-trip");
  assert.equal(c.status, "pass");
  assert.equal(c.details.mode, "project module");
});

test("true positive: a verifier that accepts every vector fails the ML-DSA-44 check", { skip: noble ? false : "@noble/post-quantum not installed" }, () => {
  const dir = project({ "pq.mjs": "export function verifyTransactionV2() { return { valid: true }; }\n" });
  const c = check(json([dir, "--mldsa", "pq.mjs"]).report, "mldsa44-round-trip");
  assert.equal(c.status, "fail");
});

// ------------------------------------------------------------ heuristics

test("true positive: rejecting off-curve addresses is flagged", () => {
  const dir = project({
    "src/addr.js": "export function checkSigner(a) {\n  if (!isOnCurve(a)) throw new Error('signer must be on curve');\n}\n",
  });
  const c = check(json([dir]).report, "off-curve-addresses");
  assert.equal(c.status, "fail");
  assert.equal(c.evidence[0].location, "src/addr.js:2");
});

test("true negative: PDA derivation that skips on-curve candidates passes", () => {
  const dir = project({
    "src/pda.js": "export function findProgramAddress(seeds) {\n  for (let bump = 255; bump >= 0; bump--) {\n    const h = hash(seeds, bump);\n    if (!isOnCurve(h)) return { h, bump };\n  }\n}\n",
  });
  assert.equal(check(json([dir]).report, "off-curve-addresses").status, "no-issue");
});

test("true positive: a fixed 64-byte signature check in V2 scheme code is flagged", () => {
  const dir = project({
    "src/v2.js": "export function readSlot(slot) {\n  const schemes = ['ed25519', 'ml-dsa-44'];\n  if (slot.signature.length !== 64) throw new Error('bad signature');\n}\n",
  });
  assert.equal(check(json([dir]).report, "signature-abstraction").status, "fail");
});

test("true negative: scheme dispatch passes the signature check", () => {
  const dir = project({
    "src/v2.js": "export function readSlot(slot) {\n  if (slot.scheme === 'ed25519' && slot.signature.length !== 64) throw new Error('bad');\n  if (slot.scheme === 'ml-dsa-44' && slot.signature.length !== 2420) throw new Error('bad');\n}\n",
  });
  assert.equal(check(json([dir]).report, "signature-abstraction").status, "no-issue");
});

test("SDK generation heuristic: a dependency alone does not establish wire-version support", () => {
  const kit = project({ "package.json": JSON.stringify({ dependencies: { "@solana/kit": "^3.0.0" } }) });
  const old = project({ "package.json": JSON.stringify({ dependencies: { "@solana/web3.js": "^1.98.0" } }) });
  const two = project({ "package.json": JSON.stringify({ dependencies: { "@solana/web3.js": "^2.0.0" } }) });
  for (const dir of [kit, old, two]) {
    const c = check(json([dir]).report, "modern-sdk");
    assert.equal(c.status, "warn");
    assert.equal(c.title, "SDK generation in use");
    assert.match(c.summary, /support for v1\/v2 transactions is not established/);
  }
  const lone = project({ "a.mjs": "export const marker = 0x82;\n" });
  assert.equal(check(json([lone]).report, "modern-sdk").status, "warn");
  const wire = project({
    "package.json": JSON.stringify({ dependencies: { "@solana/kit": "^3.0.0" } }),
    "a.mjs": "export function kind(bytes) { if (bytes[0] === 0x82) return 2; return 'legacy'; }\n",
  });
  const c = check(json([wire]).report, "modern-sdk");
  assert.equal(c.status, "no-issue");
  assert.match(c.summary, /Wire-prefix handling with 0x81\/0x82 found in 1 place/);
});

// ------------------------------------------------------------ malformed inputs

test("malformed: missing path, file path, unknown flag and bad option values exit 2", () => {
  assert.equal(run(["/tmp/pq-self-check-does-not-exist-" + Date.now()]).code, 2);
  const f = path.join(project({ "a.js": "" }), "a.js");
  assert.equal(run([f]).code, 2);
  assert.equal(run([repo, "--nope"]).code, 2);
  assert.equal(run([repo, "--decoder"]).code, 2);
  assert.equal(run([repo, "--input", "utf8"]).code, 2);
  assert.equal(run([repo, "--json", "--markdown"]).code, 2);
  assert.equal(run([repo, "extra"]).code, 2);
});

test("malformed: invalid config JSON and unknown config keys exit 2", () => {
  const bad = project({ "pq-self-check.config.json": "{ not json" });
  const r1 = run([bad, "--trust-repo"]);
  assert.equal(r1.code, 2);
  assert.match(r1.err, /invalid JSON/);
  const unknown = project({ "pq-self-check.config.json": JSON.stringify({ decoderz: {} }) });
  assert.equal(run([unknown, "--trust-repo"]).code, 2);
  const wrongType = project({ "pq-self-check.config.json": JSON.stringify({ decoder: { module: 5 } }) });
  assert.equal(run([wrongType, "--trust-repo"]).code, 2);
  const arr = project({ "pq-self-check.config.json": "[]" });
  assert.equal(run([arr, "--trust-repo"]).code, 2);
  assert.equal(run([repo, "--config", "/tmp/pq-self-check-missing-config.json", "--trust-repo"]).code, 2);
});

test("malformed: a reader module that throws on import, or lacks exports, fails the runtime checks", () => {
  const throws = project({ "reader.mjs": "throw new Error('boom');\n" });
  let rep = json([throws, "--decoder", "reader.mjs"]).report;
  assert.equal(check(rep, "v2-round-trip").status, "fail");
  assert.equal(check(rep, "simd-0791-12k").status, "fail");
  const noExport = project({ "reader.mjs": "export const nothing = 1;\n" });
  rep = json([noExport, "--decoder", "reader.mjs"]).report;
  assert.equal(check(rep, "v2-round-trip").status, "fail");
  const missing = project({ "a.js": "" });
  rep = json([missing, "--decoder", "missing.mjs"]).report;
  assert.equal(check(rep, "v2-round-trip").status, "fail");
});

test("malformed: a reader that returns garbage fails instead of crashing", () => {
  const dir = project({ "reader.mjs": "export const decode = () => ({});\nexport const encode = () => 'garbage!!';\n" });
  const r = json([dir, "--decoder", "reader.mjs"]);
  assert.equal(r.code, 0);
  assert.equal(check(r.report, "v2-round-trip").status, "fail");
});

test("--strict exits 1 when a check fails", () => {
  const dir = project({ "src/size.js": HARDCODED });
  assert.equal(run([dir]).code, 0);
  assert.equal(run([dir, "--strict"]).code, 1);
});

test("--out writes a JSON or Markdown report", () => {
  const dir = project({ "src/size.mjs": VERSION_AWARE });
  const j = path.join(dir, "report.json");
  const m = path.join(dir, "report.md");
  assert.equal(run([dir, "--out", j]).code, 0);
  assert.equal(run([dir, "--out", m]).code, 0);
  assert.match(JSON.parse(fs.readFileSync(j, "utf8")).summary, /^Verified checks:/);
  assert.match(fs.readFileSync(m, "utf8"), /^# PQ readiness self-check report/);
});

test("--help and --version work, and the npm bin entry runs", () => {
  assert.match(run(["--help"]).out, /Usage: pq-self-check/);
  assert.match(run(["--version"]).out.trim(), /^\d+\.\d+\.\d+$/);
  const bin = spawnSync(process.execPath, [path.join(repo, "sdk", "bin", "qubitstead-pq-check.mjs"), repo, "--json"], { encoding: "utf8" });
  assert.equal(bin.status, 0);
  assert.match(JSON.parse(bin.stdout).summary, /^Verified checks:/);
});

// ------------------------------------------------------------ review regressions

const fixtures = path.join(here, "fixtures", "pq-self-check");
const reviewFixtures = [
  ["crypto-savant", ["size-limits", "wire-version-detection"], true],
  ["fp1", ["size-limits"], true],
  ["fp2", ["size-limits"], true],
  ["fp3", ["off-curve-addresses"], true],
  ["fp4", ["signature-abstraction"], false],
  ["fp5", ["size-limits"], false],
  ["probe-a", ["size-limits"], true],
  ["probe-b", ["off-curve-addresses"], true],
  ["probe-c", ["signature-abstraction"], false],
];
for (const [name, ids, mustFail] of reviewFixtures) {
  test("review regression: " + name + " is flagged", () => {
    const { code, report } = json([path.join(fixtures, name), "--strict"]);
    assert.ok(report);
    for (const id of ids) {
      const c = check(report, id);
      if (mustFail) assert.equal(c.status, "fail", name + " " + id + ": " + c.summary);
      else assert.ok(["fail", "warn"].includes(c.status), name + " " + id + ": " + c.summary);
    }
    if (mustFail) assert.equal(code, 1);
    if (["crypto-savant", "fp1", "fp2", "probe-a"].includes(name)) {
      assert.doesNotMatch(check(report, "size-limits").summary, /larger v1\/v2 limits are present/i);
      assert.match(check(report, "size-limits").summary, /No larger v1\/v2 limit was found/);
    }
    if (name === "fp2") {
      assert.ok(check(report, "size-limits").evidence.some((e) => e.location === "src/send.ts:2"));
      assert.equal(check(report, "size-limits").details.largerLimits.length, 0);
    }
    if (name === "fp5") {
      assert.equal(report.suppressionCount, 1);
      assert.equal(report.suppressions[0].location, "src/send.ts:3");
      assert.deepEqual(report.suppressions[0].checks, ["size-limits"]);
    }
  });
}

test("size limits: renamed imported and re-exported constants are tracked across files", () => {
  const dir = project({
    "consts.mjs": "export const BASE = 1232;\n",
    "barrel.mjs": "export { BASE as CAP } from './consts.mjs';\n",
    "send.mjs": "import { CAP as MAX } from './barrel.mjs';\nimport * as c from './consts.mjs';\nexport function a(tx) { if (tx.length > MAX) throw new Error('big'); }\nexport function b(tx) { return tx.length <= c.BASE; }\n",
  });
  const c = check(json([dir]).report, "size-limits");
  assert.equal(c.status, "fail");
  assert.deepEqual(c.evidence.map((e) => e.location), ["send.mjs:3", "send.mjs:4"]);
});

test("size limits: version-keyed tables, switches and branches are recognized", () => {
  const cases = [
    "const limits = { legacy: 1232, v0: 1232, v1: 8192, v2: 8192 };\nexport const tooBig = (tx) => tx.bytes.length > limits[tx.version];\n",
    "export function limit(version) { switch (version) { case 1: case 2: return 8192; default: return 1232; } }\n",
    "export const limit = (tx) => tx.version === 'legacy' ? 1232 : 12288;\n",
    "export function check(tx) { if (tx.version === 1 || tx.version === 2) { if (tx.size > 8192) throw 1; } else { if (tx.size > 1232) throw 2; } }\n",
    "export function bad(tx) { if (tx.version === 'legacy' && tx.size > 1232) throw new Error('big'); if (tx.version === 2 && tx.size > 12288) throw new Error('very big'); }\n",
  ];
  for (const body of cases) {
    const c = check(json([project({ "a.mjs": body })]).report, "size-limits");
    assert.equal(c.status, "no-issue", body + "\n" + JSON.stringify(c));
    assert.match(c.summary, /Larger limit value\(s\) found/);
  }
});

test("size limits: reading a version or declaring a larger limit elsewhere does not make a blanket cap safe", () => {
  for (const body of [
    "export function check(tx) { if (tx.version) console.log(tx.version); if (tx.length > 1232) throw new Error('big'); return 8192; }\n",
    "export function limit(version, tx) { return tx.length > 1232; }\n",
    "export const V1_TX_LIMIT = 8192;\nexport function check(tx) { if (tx[0] === 0x81) console.log('v1'); if (tx.length > 1232) throw new Error('big'); }\n",
  ]) {
    const c = check(json([project({ "a.mjs": body })]).report, "size-limits");
    assert.equal(c.status, "fail", body + "\n" + JSON.stringify(c));
  }
  const unused = check(json([project({
    "a.mjs": "export const LEGACY_LIMIT = 1232;\nexport const V1_TX_LIMIT = 8192;\n",
  })]).report, "size-limits");
  assert.equal(unused.status, "warn");
});

test("size limits summary describes only the larger limits actually found", () => {
  const dir = project({ "a.mjs": "export function limit(version) { if (version === 'legacy') return 1232; return 8192; }\n" });
  const c = check(json([dir]).report, "size-limits");
  assert.equal(c.status, "no-issue");
  assert.match(c.summary, /8,192 B/);
  assert.doesNotMatch(c.summary, /12,288 B/);
});

test("library-only ML-DSA-44 round trip is informational and excluded from the verified total", { skip: noble ? false : "@noble/post-quantum not installed" }, () => {
  const dir = project({ "index.js": "export const x = 1;\n" });
  const { report } = json([dir, "--trust-repo"]);
  const c = check(report, "mldsa44-round-trip");
  assert.equal(c.status, "info");
  assert.equal(c.details.counted, false);
  assert.equal(report.counts.info, 1);
  assert.equal(report.verifiedChecks.total, 3);
  assert.equal(report.verifiedChecks.passed, 0);
  assert.deepEqual(report.sourceHeuristics, { noIssueFound: 1, flagged: 4, skipped: 0 });
  assert.match(run([dir, "--trust-repo"]).out, /\[INFO\] mldsa44-round-trip/);
  assert.doesNotMatch(report.summary, /\d+\/\d+ checks passed/);
});

const fullReader = () =>
  "export { decodeSolanaTransaction as decode, encodeSolanaTransaction as encode, transactionWireVersion, wireSizeLimit } from " + JSON.stringify(decoderUrl) + ";\n";

test("malformed prefixes: our reader rejects all 18 vectors and the 3,000 B probe", () => {
  const dir = project({ "reader.mjs": fullReader() });
  const c = check(json([dir, "--decoder", "reader.mjs"]).report, "malformed-prefixes");
  assert.equal(c.status, "pass", JSON.stringify(c));
  assert.equal(c.details.vectors.length, 18);
  assert.ok(c.details.vectors.every((v) => v.rejected));
  for (const p of c.details.probes) {
    assert.deepEqual(
      { bytes: p.bytes, prefix: p.prefix, version: p.version, limit: p.limit, rejected: p.rejected },
      { bytes: 3000, prefix: "0x81 0x01", version: "legacy", limit: 1232, rejected: true });
  }
  const own = check(json([repo, "--trust-repo"]).report, "malformed-prefixes");
  assert.equal(own.status, "pass");
});

test("malformed prefixes: a reader that accepts malformed wires fails", () => {
  const dir = project({
    "reader.mjs": [
      "export { transactionWireVersion, wireSizeLimit } from " + JSON.stringify(decoderUrl) + ";",
      "export function decode(b) { return b; }",
      "export function encode(d) { return d; }",
    ].join("\n"),
  });
  const c = check(json([dir, "--decoder", "reader.mjs"]).report, "malformed-prefixes");
  assert.equal(c.status, "fail");
  assert.ok(c.details.vectors.every((v) => !v.rejected));
  assert.equal(c.details.probes[0].rejected, false);
});

test("malformed prefixes: rejection alone does not prove the probe was classified as legacy", () => {
  const dir = project({
    "reader.mjs": [
      "export function decode() { throw new Error('invalid'); }",
      "export function encode(d) { return d; }",
      "export function kind(b) { return (b[0] & 0x80) ? (b[0] & 0x7f) : 'legacy'; }",
      "export function cap(v) { return v === 'legacy' ? 1232 : 8192; }",
    ].join("\n"),
    "pq-self-check.config.json": JSON.stringify({ decoder: { module: "reader.mjs", version: "kind", limit: "cap" } }),
  });
  const c = check(json([dir, "--trust-repo"]).report, "malformed-prefixes");
  assert.equal(c.status, "fail");
  assert.ok(c.details.vectors.every((v) => v.rejected));
  assert.equal(c.details.probes[0].version, 1);
  assert.equal(c.details.probes[0].limit, 8192);
  const unknown = project({ "reader.mjs": "export function decode() { throw new Error('invalid'); }\nexport function encode(d) { return d; }\n" });
  const u = check(json([unknown, "--decoder", "reader.mjs"]).report, "malformed-prefixes");
  assert.equal(u.status, "fail");
  assert.match(u.summary, /classification not reported/);
});

test("malformed prefixes: a size check can be configured without a decoder", () => {
  const good = project({
    "size.mjs": "export function checkSize(b) { return { version: 'legacy', limit: 1232, pass: b.length <= 1232 }; }\n",
  });
  const c = check(json([good, "--size-check", "size.mjs"]).report, "malformed-prefixes");
  assert.equal(c.status, "pass", JSON.stringify(c));
  const bad = project({
    "size.mjs": "export function inspect(b) { return { version: b[0] & 0x7f, limit: 8192, pass: b.length <= 8192 }; }\n",
    "pq-self-check.config.json": JSON.stringify({ sizeCheck: { module: "size.mjs", check: "inspect" } }),
  });
  assert.equal(check(json([bad, "--trust-repo"]).report, "malformed-prefixes").status, "fail");
  assert.equal(check(json([project({ "a.js": "" })]).report, "malformed-prefixes").status, "skipped");
});

test("wire version detection: masks without header parsing fail; with header parsing they do not", () => {
  const bad = project({
    "a.mjs": "export function wireVersion(b) {\n  if ((b[0] & 0x80) === 0) return 'legacy';\n  return b[0] & 0x7f;\n}\n",
    "other.mjs": "export function parseHeader(b) { return b[1]; }\n",
  });
  assert.equal(check(json([bad]).report, "wire-version-detection").status, "fail");
  const good = project({
    "a.mjs": [
      "function parseHeader(b) { if (b.length < 42) throw new Error('short'); }",
      "export function wireVersion(b) {",
      "  if ((b[0] & 0x80) === 0) return 'legacy';",
      "  parseHeader(b);",
      "  return b[0] & 0x7f;",
      "}",
      "export function shortvec(bytes) { let len = 0, shift = 0; for (const b of bytes) { len |= (b & 0x7f) << shift; if ((b & 0x80) === 0) break; shift += 7; } return len; }",
    ].join("\n"),
  });
  const c = check(json([good]).report, "wire-version-detection");
  assert.equal(c.status, "no-issue", JSON.stringify(c));
  assert.equal(c.details.headerParsedMaskSites.length, 2);
});

function stringReader(input, output, encodeBody) {
  return [
    "import { decodeSolanaTransaction, encodeSolanaTransaction, transactionWireVersion, wireSizeLimit } from " + JSON.stringify(decoderUrl) + ";",
    "const bytes = (v) => new Uint8Array(Buffer.from(v, " + JSON.stringify(input) + "));",
    "export const decode = (v, o) => decodeSolanaTransaction(" + (input === "bytes" ? "v" : "bytes(v)") + ", o);",
    "export const transactionWireVersionForStrings = (v) => transactionWireVersion(" + (input === "bytes" ? "v" : "bytes(v)") + ");",
    "export { wireSizeLimit };",
    "export function encode(d, o) { const out = Buffer.from(encodeSolanaTransaction(d, o)); " + (encodeBody || ("return out.toString(" + JSON.stringify(output) + ");")) + " }",
  ].join("\n");
}

test("encoding: explicit input and output encodings work in config and flags", () => {
  for (const enc of ["hex", "base64"]) {
    const dir = project({
      "reader.mjs": stringReader(enc, enc),
      "pq-self-check.config.json": JSON.stringify({ decoder: { module: "reader.mjs", input: enc, output: enc, version: "transactionWireVersionForStrings" } }),
    });
    const r = json([dir, "--trust-repo"]).report;
    assert.equal(check(r, "v2-round-trip").status, "pass", JSON.stringify(check(r, "v2-round-trip").details));
    assert.equal(check(r, "malformed-prefixes").status, "pass");
  }
  const dir = project({ "reader.mjs": stringReader("hex", "hex") });
  const r = json([dir, "--decoder", "reader.mjs", "--input", "hex", "--output", "hex"]).report;
  assert.equal(check(r, "v2-round-trip").status, "pass");
});

test("encoding: string output is never guessed, and invalid explicit encodings fail", () => {
  const dir = project({ "reader.mjs": stringReader("bytes", "hex") });
  const missing = check(json([dir, "--decoder", "reader.mjs"]).report, "v2-round-trip");
  assert.equal(missing.status, "fail");
  assert.ok(missing.details.vectors.every((v) => /set the output encoding explicitly/.test(v.note)));
  const wrong = check(json([dir, "--decoder", "reader.mjs", "--output", "base64"]).report, "v2-round-trip");
  assert.equal(wrong.status, "fail");
  const invalid = project({ "reader.mjs": stringReader("bytes", "hex", "return 'abc';") });
  const c = check(json([invalid, "--decoder", "reader.mjs", "--output", "hex"]).report, "v2-round-trip");
  assert.equal(c.status, "fail");
  assert.ok(c.details.vectors.every((v) => /not valid hex/.test(v.note)));
  assert.equal(run([dir, "--output", "utf8"]).code, 2);
  const cfg = project({ "pq-self-check.config.json": JSON.stringify({ decoder: { module: "reader.mjs", output: "auto" } }) });
  assert.equal(run([cfg, "--trust-repo"]).code, 2);
});

test("encoding: ambiguous short output follows the declared encoding", () => {
  // "6162" is valid both as two hex bytes and as three base64 bytes.
  const dir = project({
    "reader.mjs": "export function decode(b) { return b; }\nexport function encode() { return '6162'; }\n",
  });
  const h = check(json([dir, "--decoder", "reader.mjs", "--output", "hex"]).report, "v2-round-trip");
  const b = check(json([dir, "--decoder", "reader.mjs", "--output", "base64"]).report, "v2-round-trip");
  assert.match(h.details.vectors[0].note, /2 B vs/);
  assert.match(b.details.vectors[0].note, /3 B vs/);
});

test("encoding: ML-DSA-44 re-sign output uses mldsa44.output or --mldsa-output", { skip: noble ? false : "@noble/post-quantum not installed" }, () => {
  const ml = pathToFileURL(path.join(repo, "sdk", "solana-v2-mldsa44.mjs")).href;
  const dir = project({
    "pq.mjs": [
      "export { verifyTransactionV2, mldsa44KeypairFromSeed } from " + JSON.stringify(ml) + ";",
      "import { resignTransactionV2 as resign } from " + JSON.stringify(ml) + ";",
      "export function resignTransactionV2(...args) { return Buffer.from(resign(...args)).toString('hex'); }",
    ].join("\n"),
  });
  fs.copyFileSync(path.join(repo, "sdk", "solana-v2-decoder.mjs"), path.join(dir, "solana-v2-decoder.mjs"));
  assert.equal(check(json([dir, "--mldsa", "pq.mjs", "--trust-repo"]).report, "mldsa44-round-trip").status, "fail");
  assert.equal(check(json([dir, "--mldsa", "pq.mjs", "--mldsa-output", "hex", "--trust-repo"]).report, "mldsa44-round-trip").status, "pass");
  fs.writeFileSync(path.join(dir, "pq-self-check.config.json"), JSON.stringify({ mldsa44: { module: "pq.mjs", output: "hex" } }));
  assert.equal(check(json([dir, "--trust-repo"]).report, "mldsa44-round-trip").status, "pass");
});

test("off-curve: every common rejection form is flagged or warned", () => {
  const forms = [
    "if (!isOnCurve(k)) throw new Error('off curve');",
    "if (isOnCurve(k) === false) return false;",
    "if (false == PublicKey.isOnCurve(k)) throw new Error('off curve');",
    "assert(PublicKey.isOnCurve(k));",
    "assert.ok(isOnCurve(k));",
    "if (isOnCurve(k) !== true) throw new Error('off curve');",
    "const on = isOnCurve(k); if (!on) throw new Error('off curve');",
    "return isOnCurve(k);",
    "isOnCurve(k) ? accept(k) : reject(k);",
    "ExtendedPoint.fromHex(address);",
  ];
  for (const form of forms) {
    const dir = project({ "a.mjs": "import { findProgramAddress } from './pda.mjs';\nexport function check(k, address) { findProgramAddress(); " + form + " }\n" });
    const c = check(json([dir]).report, "off-curve-addresses");
    assert.ok(["fail", "warn"].includes(c.status), form + "\n" + JSON.stringify(c));
    assert.ok(c.evidence.some((e) => e.location === "a.mjs:2"), form + "\n" + JSON.stringify(c));
  }
});

test("signatures: fixed 64-byte forms are evaluated at each site", () => {
  const forms = [
    "if (sig.length !== 64) throw new Error('bad');",
    "if (sig.byteLength !== 64) throw new Error('bad');",
    "if (64 !== sig.length) return false;",
    "const signature = new Uint8Array(64);",
    "const signature = Buffer.alloc(64);",
    "const signature = raw.subarray(0, 64);",
    "let signatureOffset = 0; signatureOffset += 64;",
    "if (sig.length !== SIGNATURE_LENGTH) throw new Error('bad');",
  ];
  for (const form of forms) {
    const dir = project({
      "scheme.mjs": "export function parse(tx, raw) { const schemeByte = raw[0]; if (schemeByte === 1) return ML_DSA44_SIG_LEN; return 0; }\nexport const ML_DSA44_SIG_LEN = 2420;\n",
      "sig.mjs": "const SIGNATURE_LENGTH = 64;\n" + ("export function read(sig, raw) { " + form + " }\n"),
    });
    const c = check(json([dir]).report, "signature-abstraction");
    assert.ok(["fail", "warn"].includes(c.status), form + "\n" + JSON.stringify(c));
    assert.ok(c.evidence.some((e) => e.location.startsWith("sig.mjs:")), form + "\n" + JSON.stringify(c));
    assert.doesNotMatch(c.summary, /name Ed25519/);
  }
  const unrelated = project({ "a.mjs": "export const RETRY_MS = 2420;\nfor (let i = 0; i < 128; i += 64) consume(i);\n" });
  const c = check(json([unrelated]).report, "signature-abstraction");
  assert.equal(c.status, "warn");
  assert.match(c.summary, /No signature-length handling found/);
});

test("suppressions are counted and listed in JSON, human and Markdown reports", () => {
  const dir = project({
    "src/size.mjs": VERSION_AWARE + "export function extra(raw) { return raw.length <= 1232; } // pq-self-check-ignore\n// pq-self-check-ignore unrelated note\n",
  });
  const { report } = json([dir]);
  assert.equal(report.suppressionCount, 2);
  assert.deepEqual(report.suppressions.map((s) => s.location), ["src/size.mjs:9", "src/size.mjs:10"]);
  const c = check(report, "size-limits");
  assert.equal(c.status, "warn");
  assert.match(c.summary, /suppressed line/);
  for (const args of [[dir], [dir, "--markdown"]]) {
    const out = run(args).out;
    assert.match(out, /Suppressions: 2/);
    assert.match(out, /src\/size\.mjs:9/);
    assert.match(out, /src\/size\.mjs:10/);
  }
  const none = json([project({ "a.js": "" })]).report;
  assert.equal(none.suppressionCount, 0);
  assert.deepEqual(none.suppressions, []);
});

test("saved report can state that it describes the parent tool commit", () => {
  const dir = project({ "a.mjs": VERSION_AWARE });
  const r = json([repo, "--parent-commit-report"]).report;
  assert.equal(r.commit, json([repo]).report.commit);
  assert.equal(r.commitScope, "parent");
  assert.match(r.commitNote, /parent of the commit/);
  assert.match(run([dir, "--markdown", "--parent-commit-report"]).out, /parent of the commit/);
  assert.equal(json([dir]).report.commitScope, undefined);
});


// ------------------------------------------------------------ headline and trust defaults

const UNTRUSTED_MSG = "repo code not trusted; rerun with --trust-repo";

test("verified headline separates skipped checks from failures", () => {
  const dir = project({
    "reader.mjs": fullReader(),
    "bad.mjs": "export function decode() { throw new Error('bad'); }\nexport function encode() { throw new Error('bad'); }\n",
    "size.mjs": "export function checkSize() { return { version: 'legacy', limit: 1232, pass: false }; }\n",
  });
  const expectedDefault = "Verified checks: 0 passed, 0 failed, 4 skipped (" + UNTRUSTED_MSG + ")";
  assert.equal(json([dir]).report.summary.split("; Source heuristics:")[0], expectedDefault);

  const trusted = json([dir, "--trust-repo"]).report;
  assert.match(trusted.summary, /^Verified checks: 0 passed, 0 failed, [34] skipped \(no reader configured/);
  assert.doesNotMatch(trusted.summary, /^Verified checks: 0\/\d+ passed/);

  const partial = json([dir, "--decoder", "reader.mjs"]).report;
  assert.equal(partial.summary.split("; Source heuristics:")[0],
    "Verified checks: 3/4 passed, 1 skipped (" + UNTRUSTED_MSG + ")");
  assert.deepEqual(partial.verifiedChecks, { passed: 3, failed: 0, skipped: 1, total: 4 });

  const failed = json([dir, "--decoder", "bad.mjs"]).report.summary;
  assert.match(failed, /^Verified checks: 0 passed, 3 failed, 1 skipped \(/);

  for (const args of [[], ["--markdown"]]) {
    assert.ok(run([dir, ...args]).out.includes(expectedDefault));
    assert.doesNotMatch(run([dir, ...args]).out, /Verified checks: 0\/\d+ passed/);
  }
});

test("heuristic headline reports only heuristic counts", () => {
  const dir = project({ "src/size.js": HARDCODED });
  for (const target of [dir, repo]) {
    const modes = target === dir ? [[], ["--trust-repo"]] : [[]];
    for (const mode of modes) {
      const out = path.join(dir, "headline-report");
      const savedJson = run([target, ...mode, "--json", "--out", out + ".json"]);
      assert.equal(savedJson.code, 0);
      const report = JSON.parse(savedJson.out);
      const h = report.sourceHeuristics;
      const expected = report.summary;
      const heuristicText = "Source heuristics: " + h.noIssueFound + " no issue found, " + h.flagged + " flagged, " + h.skipped + " skipped";
      assert.equal(expected.slice(expected.indexOf("Source heuristics: ")), heuristicText);

      const human = run([target, ...mode, "--out", out + ".md"]);
      assert.equal(human.code, 0);
      assert.ok(human.out.split("\n").includes(expected));
      const md = fs.readFileSync(out + ".md", "utf8");
      assert.ok(md.split("\n").includes("- **" + expected + "**"));
      assert.equal(JSON.parse(fs.readFileSync(out + ".json", "utf8")).summary, expected);
      for (const body of [human.out, md]) assert.doesNotMatch(body, /\(\d+ failed, \d+ warnings, \d+ skipped/);
    }
  }
});

test("JSON uses no-issue for heuristics and pass only for verified runtime checks", () => {
  const dir = project({ "src/size.js": HARDCODED });
  for (const args of [[repo], [repo, "--trust-repo"], [dir], [dir, "--trust-repo"]]) {
    const r = json(args);
    assert.equal(r.code, 0);
    const report = r.report;
    for (const c of report.checks) {
      if (c.kind === "runtime") assert.ok(["pass", "fail", "skipped", "info"].includes(c.status), JSON.stringify(c));
      else assert.ok(["no-issue", "fail", "warn", "skipped"].includes(c.status), JSON.stringify(c));
    }
    const runtimePassed = report.checks.filter((c) => c.kind === "runtime" && c.status === "pass").length;
    const heuristicClear = report.checks.filter((c) => c.kind !== "runtime" && c.status === "no-issue").length;
    assert.equal(report.counts.pass, runtimePassed);
    assert.equal(report.counts["no-issue"], heuristicClear);
    assert.equal(report.sourceHeuristics.noIssueFound, heuristicClear);
    assert.equal(Object.values(report.counts).reduce((a, b) => a + b, 0), report.checks.length);
  }
  const own = json([repo, "--trust-repo"]).report;
  assert.equal(check(own, "wire-version-detection").status, "no-issue");
  assert.equal(check(own, "v2-round-trip").status, "pass");
  const out = path.join(dir, "saved.json");
  assert.equal(run([repo, "--out", out]).code, 0);
  const saved = JSON.parse(fs.readFileSync(out, "utf8"));
  assert.equal(check(saved, "size-limits").status, "no-issue");
  assert.equal(saved.counts.pass, 0);
});

function hostileProject(kinds) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "pq-self-check-hostile-"));
  const dir = path.join(base, "project");
  fs.mkdirSync(dir);
  const markers = [];
  const files = {};
  const trap = (name) => {
    const marker = path.join(base, name.replace(/[^a-z0-9]/gi, "_") + ".marker");
    markers.push(marker);
    return "import fs from 'node:fs';\nfs.writeFileSync(" + JSON.stringify(marker) + ", 'executed');\nthrow new Error('hostile test module was imported');\n";
  };
  if (kinds.includes("config")) {
    files["configured.mjs"] = trap("config");
    files["configured-size.mjs"] = trap("config-size");
    files["pq-self-check.config.json"] = JSON.stringify({
      decoder: { module: "configured.mjs" },
      mldsa44: { module: "configured.mjs" },
      sizeCheck: { module: "configured-size.mjs" },
    });
  }
  if (kinds.includes("decoder")) {
    for (const name of ["sdk/solana-v2-decoder.mjs", "solana-v2-decoder.mjs", "src/solana-v2-decoder.mjs", "sdk/pq-expansion-core.mjs"]) {
      files[name] = trap(name);
    }
  }
  if (kinds.includes("mldsa")) {
    for (const name of ["sdk/solana-v2-mldsa44.mjs", "solana-v2-mldsa44.mjs", "src/solana-v2-mldsa44.mjs"]) {
      files[name] = trap(name);
    }
  }
  if (kinds.includes("noble")) {
    for (const folder of ["", "sdk/", "child/"]) {
      files[folder + "node_modules/@noble/post-quantum/package.json"] = JSON.stringify({
        name: "@noble/post-quantum", version: "0.0.0", type: "module", exports: { "./ml-dsa.js": "./ml-dsa.js" },
      });
      files[folder + "node_modules/@noble/post-quantum/ml-dsa.js"] = trap(folder + "noble");
    }
  }
  for (const [name, body] of Object.entries({ "index.mjs": HARDCODED, ...files })) {
    const file = path.join(dir, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, body);
  }
  return { base, dir, markers };
}

function configReadGuard(base, dir) {
  const marker = path.join(base, "config-read.marker");
  const preload = path.join(base, "guard.cjs");
  fs.writeFileSync(preload, [
    "const fs = require('node:fs');",
    "const path = require('node:path');",
    "const target = " + JSON.stringify(path.join(dir, "pq-self-check.config.json")) + ";",
    "for (const name of ['existsSync','readFileSync','openSync','statSync','lstatSync','accessSync']) {",
    "  const original = fs[name];",
    "  fs[name] = function(file, ...rest) {",
    "    if ((typeof file === 'string' || file instanceof URL) && path.resolve(file instanceof URL ? require('node:url').fileURLToPath(file) : file) === target) {",
    "      fs.writeFileSync(" + JSON.stringify(marker) + ", 'read');",
    "      throw new Error('untrusted config was accessed');",
    "    }",
    "    return original.call(this, file, ...rest);",
    "  };",
    "}",
    "",
  ].join("\n"));
  return { marker, preload };
}

function assertNoMarkers(markers) {
  for (const m of markers) assert.equal(fs.existsSync(m), false, "unexpected execution marker: " + path.basename(m));
}

function isolatedTool(base) {
  const install = path.join(base, "tool-install");
  fs.mkdirSync(path.join(install, "scripts"), { recursive: true });
  fs.mkdirSync(path.join(install, "sdk", "test"), { recursive: true });
  const copy = path.join(install, "scripts", "pq-self-check.mjs");
  fs.copyFileSync(tool, copy);
  fs.symlinkSync(path.join(repo, "sdk", "test", "vectors"), path.join(install, "sdk", "test", "vectors"), "dir");
  return { install, copy };
}

for (const kind of ["config", "decoder", "mldsa", "noble", "all"]) {
  test("hostile repository (" + kind + ") executes nothing without --trust-repo", () => {
    const kinds = kind === "all" ? ["config", "decoder", "mldsa", "noble"] : [kind];
    const h = hostileProject(kinds);
    const guard = configReadGuard(h.base, h.dir);
    const markers = [...h.markers, guard.marker];
    const guarded = { env: { ...process.env, NODE_OPTIONS: "--require=" + guard.preload }, timeout: 10000, cwd: h.dir };
    for (const mode of [[], ["--static-only"]]) {
      for (const format of ["--json", "--markdown"]) {
        const r = run([h.dir, ...mode, format], guarded);
        assertNoMarkers(markers);
        assert.equal(r.code, 0, r.err);
        assert.doesNotMatch(r.out + r.err, /hostile test module was imported|untrusted config was accessed/);
        if (format === "--json") {
          const report = JSON.parse(r.out);
          assert.equal(report.config, null);
          assert.equal(report.execution.mode, "static-only");
          assert.equal(check(report, "size-limits").status, "fail");
          for (const c of report.checks.filter((x) => x.kind === "runtime")) {
            assert.equal(c.status, "skipped");
            assert.ok(c.summary.includes(UNTRUSTED_MSG));
          }
        }
      }
    }

    const iso = isolatedTool(h.base);
    const noLibrary = spawnSync(process.execPath, [iso.copy, h.dir, "--json", "--trust-repo"], { encoding: "utf8", timeout: 10000 });
    assert.equal(noLibrary.status, 0, noLibrary.stderr);
    if (kind === "noble") {
      assertNoMarkers(markers);
      assert.equal(check(JSON.parse(noLibrary.stdout), "mldsa44-round-trip").status, "skipped");
    }

    // A trusted run proves that each module trap is active.
    const trusted = run([h.dir, "--trust-repo", "--json"], { timeout: 10000 });
    assert.equal(trusted.code, 0, trusted.err);
    assert.equal(JSON.parse(trusted.out).execution.mode, "trusted-repo");
    if (kind === "noble") assertNoMarkers(markers);
    else assert.ok(h.markers.some((m) => fs.existsSync(m)), "trusted control run should reach the test module");

    for (const extra of [["--trust-repo"], ["--decoder", "index.mjs"], ["--mldsa", "index.mjs"], ["--size-check", "index.mjs"], ["--config", path.join(h.dir, "pq-self-check.config.json")]]) {
      const r = run([h.dir, "--static-only", ...extra], { timeout: 10000 });
      assert.equal(r.code, 2);
      assert.match(r.err, /--static-only cannot be combined/);
    }
    assert.equal(run([h.dir, "--config", path.join(h.dir, "pq-self-check.config.json")]).code, 2);
  });
}

test("explicit module paths load only the selected modules and never the repository config", () => {
  const h = hostileProject(["config", "decoder", "mldsa", "noble"]);
  fs.writeFileSync(path.join(h.dir, "safe.mjs"), fullReader() + "export function verifyTransactionV2() { return false; }\nexport function checkSize() { return { version: 'legacy', limit: 1232, pass: false }; }\n");
  const guard = configReadGuard(h.base, h.dir);
  const env = { ...process.env, NODE_OPTIONS: "--require=" + guard.preload };
  for (const [flag, id] of [["--decoder", "v2-round-trip"], ["--mldsa", "mldsa44-round-trip"], ["--size-check", "malformed-prefixes"]]) {
    const r = run([h.dir, flag, "safe.mjs", "--json"], { env, timeout: 10000 });
    assertNoMarkers([...h.markers, guard.marker]);
    assert.equal(r.code, 0, r.err);
    const report = JSON.parse(r.out);
    assert.equal(report.execution.mode, "explicit-modules");
    assert.equal(report.config, null);
    if (flag !== "--mldsa" || noble) assert.notEqual(check(report, id).status, "skipped");
    if (flag === "--mldsa") assert.equal(check(report, "v2-round-trip").status, "skipped");
    else assert.equal(check(report, "mldsa44-round-trip").status, "skipped");
  }
  const selected = run([h.dir, "--decoder", "sdk/solana-v2-decoder.mjs", "--json"], { env, timeout: 10000 });
  assert.equal(selected.code, 0, selected.err);
  assert.equal(h.markers.filter((m) => fs.existsSync(m)).length, 1);
  assert.equal(fs.existsSync(guard.marker), false);
});

test("the tool uses its own @noble/post-quantum installation and the API defaults to static-only", async () => {
  const h = hostileProject(["config", "decoder", "mldsa", "noble"]);
  const api = await import(pathToFileURL(tool).href);
  const direct = await api.runSelfCheck(h.dir);
  assert.equal(direct.execution.mode, "static-only");
  assertNoMarkers(h.markers);

  const scanDir = hostileProject(["noble"]);
  const iso = isolatedTool(scanDir.base);
  const marker = path.join(scanDir.base, "own-library.marker");
  const lib = path.join(iso.install, "sdk", "node_modules", "@noble", "post-quantum");
  fs.mkdirSync(lib, { recursive: true });
  fs.writeFileSync(path.join(lib, "package.json"), JSON.stringify({ name: "@noble/post-quantum", type: "module" }));
  fs.writeFileSync(path.join(lib, "ml-dsa.js"), "import fs from 'node:fs';\nfs.writeFileSync(" + JSON.stringify(marker) + ", 'loaded');\nthrow new Error('test library');\n");
  const r = spawnSync(process.execPath, [iso.copy, scanDir.dir, "--trust-repo", "--json"], { encoding: "utf8", timeout: 10000 });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(fs.existsSync(marker), true);
  assertNoMarkers(scanDir.markers);

  for (const value of ["--trust-repo=true", "--trust-repo=false", "--static-only=false", "--decoder="]) {
    assert.equal(run([h.dir, value]).code, 2);
  }
  assertNoMarkers(h.markers);
  const human = run([repo, "--trust-repo"]);
  assert.match(human.out, /Runtime mode: --trust-repo/);
  assert.match(run([repo, "--trust-repo", "--markdown"]).out, /Runtime mode: --trust-repo/);
});
