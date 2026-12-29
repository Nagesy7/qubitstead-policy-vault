#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const file = path.join(root, "programs.json");
const data = JSON.parse(fs.readFileSync(file, "utf8"));

const B58 = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const MUTABLE_VECTOR_V3 = "7iEa8kGk4UJNYNunaSM4FWzkmknJ7TshqFWqpmXat1m8";

if (data.schema !== "QBTSTD:PROGRAMS-PIN:v1") throw new Error("Invalid programs.json schema");
if (!Array.isArray(data.immutablePrograms) || data.immutablePrograms.length < 2) {
  throw new Error("Expected at least 2 immutablePrograms entries");
}

const seen = new Set();
for (const p of data.immutablePrograms) {
  if (!B58.test(p.programId)) throw new Error(`Invalid Base58 programId: ${p.programId}`);
  if (p.programId === MUTABLE_VECTOR_V3) throw new Error("Mutable Vector v3 must NEVER appear in immutablePrograms");
  if (p.immutable !== true || p.upgradeAuthority !== "none") {
    throw new Error(`Program ${p.name} must be permanently immutable (upgradeAuthority: "none")`);
  }
  if (!Number.isSafeInteger(p.elfBytes) || p.elfBytes <= 0) throw new Error(`Invalid elfBytes for ${p.name}`);
  if (!HEX64.test(p.elfSha256)) throw new Error(`Invalid elfSha256 for ${p.name}`);
  if (seen.has(p.programId)) throw new Error(`Duplicate programId: ${p.programId}`);
  seen.add(p.programId);
}

const excluded = Array.isArray(data.excludedMutablePrograms) ? data.excludedMutablePrograms : [];
if (!excluded.some((e) => e.programId === MUTABLE_VECTOR_V3 && e.immutable === false)) {
  throw new Error("Mutable Vector v3 must be explicitly listed in excludedMutablePrograms");
}

console.log(`[programs.json] PASS (${data.immutablePrograms.length} immutable Mainnet programs pinned, mutable Vector v3 explicitly excluded)`);
