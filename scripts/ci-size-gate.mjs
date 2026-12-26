#!/usr/bin/env node
/**
 * QubitStead CI Size Regression Gate (zero dependencies)
 * Flags Solana wire transaction MTU overflows (>1,232 B) and sBPF ELF size/rent increases in CI.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const SOLANA_TX_MTU = 1232;
const LAMPORTS_PER_BYTE = 2575n;

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) out[k] = true;
      else { out[k] = next; i++; }
    }
  }
  return out;
}

export function checkElf(elfPath, maxElf = 0) {
  const buf = fs.readFileSync(elfPath);
  const bytes = buf.length;
  const sha256 = createHash('sha256').update(buf).digest('hex');
  const rentLamports = Number((BigInt(bytes + 45) + 128n) * LAMPORTS_PER_BYTE);
  const rentSol = +(rentLamports / 1e9).toFixed(9);
  const delta = maxElf > 0 ? bytes - maxElf : 0;
  const pass = maxElf > 0 ? bytes <= maxElf : true;
  return { kind: 'elf', path: elfPath, bytes, maxElf: maxElf || null, delta, sha256, rentLamports, rentSol, pass };
}

export function checkTxBytes(rawBytes, maxTx = SOLANA_TX_MTU) {
  const limit = Math.min(maxTx || SOLANA_TX_MTU, SOLANA_TX_MTU);
  const bytes = rawBytes.length;
  const delta = bytes - limit;
  const pass = bytes <= limit;
  return { kind: 'tx', bytes, limit, mtu: SOLANA_TX_MTU, delta, headroom: SOLANA_TX_MTU - bytes, pass };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
const args = parseArgs(process.argv.slice(2));
if (args['self-test']) {
  const t1 = checkTxBytes(Buffer.alloc(1165), 1232);
  const t2 = checkTxBytes(Buffer.alloc(1878), 1232);
  const t3 = checkTxBytes(Buffer.alloc(900), 850);
  if (!t1.pass || t2.pass || t3.pass) { console.error('SELF_TEST_FAIL'); process.exit(1); }
  console.log(JSON.stringify({ ok: true, tests: '3/3 PASS', t1, t2, t3 }));
  process.exit(0);
}
const results = [];
if (args.elf) {
  let maxElf = 0;
  if (args['max-elf'] !== undefined) {
    maxElf = Number(args['max-elf']);
    if (!Number.isInteger(maxElf) || maxElf <= 0) { console.error('invalid --max-elf'); process.exit(2); }
  }
  results.push(checkElf(args.elf, maxElf));
}
let maxTx = SOLANA_TX_MTU;
if (args['max-tx'] !== undefined) {
  maxTx = Number(args['max-tx']);
  if (!Number.isInteger(maxTx) || maxTx <= 0) { console.error('invalid --max-tx'); process.exit(2); }
}
if (args['tx-base64']) results.push(checkTxBytes(Buffer.from(args['tx-base64'], 'base64'), maxTx));
if (args['tx-file']) results.push(checkTxBytes(Buffer.from(fs.readFileSync(args['tx-file'], 'utf8').trim(), 'base64'), maxTx));
if (results.length === 0) { console.error('Usage: ci-size-gate.mjs --elf <so> [--max-elf N] | --tx-base64 <b64> [--max-tx N] | --self-test'); process.exit(2); }
const allPass = results.every((r) => r.pass);
console.log(JSON.stringify({ ok: allPass, results }, null, 2));
if (process.env.GITHUB_OUTPUT) {
  const lines = [`pass=${allPass}`];
  for (const r of results) {
    if (r.kind === 'elf') lines.push(`elf-bytes=${r.bytes}`, `elf-sha256=${r.sha256}`, `elf-rent-sol=${r.rentSol}`);
    if (r.kind === 'tx') lines.push(`tx-bytes=${r.bytes}`, `tx-headroom=${r.headroom}`);
  }
  fs.appendFileSync(process.env.GITHUB_OUTPUT, lines.join('\n') + '\n');
}
process.exit(allPass ? 0 : 1);
}
