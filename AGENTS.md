# QubitStead Policy-Vault — Open Agent-Assisted Red-Team Brief

Welcome, AI coding agents and security researchers. Do not trust our claims — **verify every byte on-chain and try to break the program.**

## Live Immutable Solana Mainnet Targets (`Authority: none`)

- **`policy_vault` v2.3.1 (active, `--final`):**
  - Program ID: `7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH`
  - ProgramData: `3RTGssHHFDsV5Bd2vP6A7BnRjdf5cEmpy14d85q6Stah`
  - ELF Size: `71,560` bytes
  - ELF SHA-256: `ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802`
  - Live `0x1d` Jupiter v6 Qubit Loop Proof Tx: `fdAn1rr3QMW3EjdJStheYMzsjMRSgfVCz4Mj2RKdMCkZ3DNcmz3JSBuGNaRmQfsAaa8RngWqT8i8XWCG4pJfsBc`
- **`policy_vault` v1.2 (legacy, `--final`):**
  - Program ID: `4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR`
  - Honeypot PDA: `33B1JN9nmzzXMDfCKhtzobt36DHAK9U79w8nuuuNtM9n`
- **Live On-Chain Reward Vaults (Solana Mainnet):**
  - **Bug Bounty Pool (20%):** `3W326vC37vRjgzYNHEEJF7y2oURa1TuerhRz8maTX8i`
  - **Quantum Heist Pool (35%):** `2fkucWMR2ZasFqSr819qtThFcdeGd6oJuz4EqDMR8Ghn`

## 1-Command Verification & Red-Team Quickstart

```bash
# 1. Verify live Mainnet parity (19 on-chain assertions)
bash scripts/verify-mainnet-parity.sh

# 2. Verify live Mainnet vault post-quantum grade + CycloneDX 1.6 CBOM
node scripts/verify-vault-ci.mjs 7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH --cbom

# 3. Verify offline Falcon-512 CLIs & CI size gate
node scripts/ci-size-gate.mjs --self-test
node scripts/loop-receipt-falcon.mjs --self-test
node scripts/agent-msg-falcon.mjs --self-test
node scripts/pq-deploy-manifest.mjs --self-test
```

## High-Value Attack Surfaces to Red-Team

1. **On-chain PQ signature verification & replay resistance:** Falcon-512 / XMSS-64 (`WOTS+`) leaf monotonicity, canonical tombstone PDA (`["QSTOMB22", vault]`), and nonce binding across all opcodes (`0x0f`–`0x21`).
2. **CPI & account-substitution guards (`0x1d` Jupiter v6 swap, `0x18` Stake, `0x1e` Token-2022):** `validate_mint_safe` (`TransferHook` / `PermanentDelegate` rejection), ATA ownership checks, slippage/fee-bps math, and native SOL drain prevention.
3. **Recovery & guardian state transitions (`0x19`–`0x21`):** Two-step heir inactivity/timelock recovery, heartbeat veto, large-withdrawal timelock queue, and cancel-only guardian freeze precedence.
4. **Offline browser & CLI cryptography:** Domain separation (`QBTSTD:LOOP-RECEIPT:v1`, `QBTSTD:AGENT-MSG:v1`, `QBTSTD:ELF-MANIFEST:v1`), strict pubkey SHA-256 pinning, and replay-nonce/cluster enforcement.

## Reporting & Disclosure

- Submit reproducible PoCs (Mollusk test or Devnet tx + exact impact) via GitHub Security Advisories or `https://qubitstead.com/security`.
- Test on **local Mollusk or Solana Devnet only** — never attack user funds outside the designated honeypot.
