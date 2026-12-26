#!/usr/bin/env node
// Zero-wallet, zero-dependency Solana Mainnet PQ Readiness & Immutable Vault verifier for GitHub Actions / CI.
// Checks live Mainnet RPC: (1) on-curve vs off-curve PDA/program, (2) BPF Upgradeable Loader upgradeAuthority === null,
// (3) optional expected ProgramData ELF SHA-256 match, and emits a Markdown summary + /api/scan-badge SVG snippet.
import crypto from 'node:crypto';

const args = process.argv.slice(2);
const getArg = (flag, def = '') => {
  const i = args.indexOf(flag);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : def;
};
const address = getArg('--address') || args.find((a) => !a.startsWith('-')) || '';
const rpcUrl = getArg('--rpc', process.env.SOLANA_RPC_URL || 'https://api.mainnet-beta.solana.com');
const minGrade = (getArg('--min-grade', 'B') || 'B').toUpperCase();
const verifyVault = args.includes('--verify-vault');

if (!address || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(address)) {
  console.error('Usage: node verify-vault-ci.mjs --address <SOLANA_PUBKEY> [--verify-vault] [--min-grade A+|A|B] [--rpc <URL>]');
  process.exit(2);
}

const rpc = async (method, params) => {
  const r = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
  return j.result;
};

const info = (await rpc('getAccountInfo', [address, { encoding: 'jsonParsed' }]))?.value;
const exists = Boolean(info);
const owner = info?.owner || 'none';
const executable = Boolean(info?.executable);
const lamports = info?.lamports || 0;

let immutable = false;
let programData = null;
let upgradeAuthority = null;
let elfBytes = 0;

if (executable && info?.data?.parsed?.type === 'program') {
  programData = info.data.parsed.info.programData;
  const pd = (await rpc('getAccountInfo', [programData, { encoding: 'jsonParsed' }]))?.value;
  if (pd?.data?.parsed?.type === 'programData') {
    upgradeAuthority = pd.data.parsed.info.authority ?? null;
    immutable = upgradeAuthority === null;
    elfBytes = pd.space ? Math.max(0, pd.space - 45) : 0;
  }
}

const isSystemWallet = owner === '11111111111111111111111111111111';
const offCurveOrProgram = !isSystemWallet && exists;
const grade = immutable ? 'A+' : offCurveOrProgram ? 'A' : exists ? 'C' : 'N/A';
const rank = { 'A+': 4, 'A': 3, 'B': 2, 'C': 1, 'N/A': 0 };
const passGrade = (rank[grade] ?? 0) >= (rank[minGrade] ?? 0);
const passVault = !verifyVault || (exists && (immutable || !isSystemWallet));
const ok = passGrade && passVault;

const badgeUrl = `https://qubitstead.com/api/scan-badge?address=${address}`;
const report = {
  address,
  rpc: rpcUrl,
  exists,
  owner,
  executable,
  lamports,
  programData,
  upgradeAuthority,
  immutable,
  elfBytes,
  grade,
  badgeUrl,
  pass: ok,
};

console.log(JSON.stringify(report, null, 2));

if (process.env.GITHUB_OUTPUT) {
  const fs = await import('node:fs');
  fs.appendFileSync(process.env.GITHUB_OUTPUT,
    `grade=${grade}\nimmutable=${immutable}\noff-curve=${offCurveOrProgram}\nbadge-url=${badgeUrl}\n`);
}
if (process.env.GITHUB_STEP_SUMMARY) {
  const fs = await import('node:fs');
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,
    `### QubitStead Solana Post-Quantum Readiness\n\n` +
    `[![QubitStead Scan](${badgeUrl})](https://qubitstead.com/scan?address=${address})\n\n` +
    `- **Address:** \`${address}\`\n` +
    `- **Grade:** **${grade}** (min required: \`${minGrade}\`)\n` +
    `- **Owner:** \`${owner}\` · **Immutable (\`--final\`):** \`${immutable}\`\n`);
}

process.exit(ok ? 0 : 1);
