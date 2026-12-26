# QubitStead Policy-Vault — Solana Mainnet Deployments

Both deployed Mainnet programs are **permanently immutable (`--final`, Upgrade Authority: `none`)**. No developer, multisig, or admin key can ever alter their bytecode.

> **Security status:** Developer-reviewed and tested with formal Lean 4 invariant checks, mutation testing, and composed multi-instruction tests; **not yet audited by an independent external human security firm.** Verify on-chain state and bytecode yourself before trusting any vault.

---

## Policy-Vault v2.3 (Current Mainnet — Immutable)

| Field | Value |
|---|---|
| **Program ID** | `FWxiARsAuRCEwjbBGvY6LCfAkmNxX86FCdW6NS5ke8zc` |
| **ProgramData Account** | `A3bgWXNx86nVvNkYdXEtuqbyb215B17eQek9zS3yusQa` |
| **Upgrade Authority** | `none` (`--final`, permanent) |
| **Deploy Transaction** | `4Zp2jNZgyJHfiir1XP4jcjTcUbMRYDK5ccKNHcPAD3qZFfCdBypTVxs1d1JyQZFUnm5Na5HCZL72WggVNbmRZekW` |
| **Deployed** | 26 Dec 2026 (17:27 AEDT) |
| **On-Chain ELF Size** | `71,560` bytes (sBPF v3, `opt-level = "s"`) |
| **ELF SHA-256** | `f9e92da4d852ce042355e74ea4f9277f53ac39b9bb93cbaaaf53142311e25ede` |
| **Live Readiness Badge** | [![QubitStead Scan](https://qubitstead.com/api/scan-badge?address=FWxiARsAuRCEwjbBGvY6LCfAkmNxX86FCdW6NS5ke8zc)](https://qubitstead.com/scan?address=FWxiARsAuRCEwjbBGvY6LCfAkmNxX86FCdW6NS5ke8zc) |

### Core Custody Invariants (v2.3)

1. **Standard `1,232`-Byte Mainnet MTU Compatibility:** All post-quantum operations (Falcon-512, XMSS-64 / WOTS+ hash-based fallback, and `762`-byte gasless `0x1e` Token-2022/USDC vouchers) execute in single standard Solana legacy/v0 transactions — zero TxV2 dependency.
2. **Strict Monotonic Replay Protection:** Every state-mutating vault instruction enforces a monotonic nonce, and every one-time kill-switch (`0x11`), recovery (`0x17`), or voucher (`0x16`/`0x1e`) leaf is permanently burned in a non-closeable Tombstone PDA bitmap.
3. **Per-Window Velocity Caps + Atomic Freeze:** Outflows accumulate against per-tx and rolling `9,000`-slot velocity ceilings; a Cancel-Only Guardian (`0x21`, `~456` CU) or hash-based WOTS+ Kill-Switch (`0x11`) immediately freezes the vault and atomically wipes any pending large withdrawal (`0x20`).
4. **Zero-Discretion Permissionless Relayers:** Gasless voucher settlement (`0x16`/`0x1e`) and post-timelock execution (`0x20` mode `1`) are permissionless cranks — *a crank, not a counterparty; its power is liveness, not discretion.*
5. **Cross-Handler Atomic Cleanup & Extension Safety:** Key rotation (`0x14`), recovery (`0x17`), and kill-switch (`0x11`) atomically clear pending withdrawals and batch roots; Token-2022 vouchers (`0x1e`) and Jupiter swaps (`0x1d`) reject unsafe mint extensions (`PermanentDelegate`, `TransferHook`, `DefaultAccountState`) and delegated/hijacked ATAs.

### Pre-Deploy Verification Gates Passed (v2.3)

- **Lean 4 Formal Invariants (`6/6` theorems PASS):** `0` `sorryAx`, `0` custom axioms, `8/8` trust-escape patterns absent (`native_decide`, `@[extern]`, `@[implemented_by]`, `unsafe`, `partial`, `axiom`), `3/3` definition-sensitivity checks killed.
- **Guard Mutation Testing:** `12/12` security guard mutants killed (`100%`).
- **Composed Multi-Instruction Invariants:** `6/6` chained cross-handler attack sequences passed (velocity cap + tombstone rollover, kill/freeze/recover, withdrawal + key rotation, heir + owner veto, cross-opcode `0x16`/`0x1e` replay, guardian vs. heir freeze race).
- **sBPF v3 Static ELF Audit:** `7/7` pinned program/PDA/domain constants verified, `0` leaked strings.
- **Live Devnet End-to-End (`HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP`):** `5/5` live transactions confirmed.

---

## Policy-Vault v1.2 (Legacy Mainnet — Immutable)

| Field | Value |
|---|---|
| **Program ID** | `4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR` |
| **ProgramData Account** | `6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne` |
| **Upgrade Authority** | `none` (`--final`, permanent) |
| **On-Chain ELF Size** | `54,136` bytes |
| **Live Plaintext-Key Honeypot Vault** | `33B1JN9nmzzXMDfCKhtzobt36DHAK9U79w8nuuuNtM9n` |

---

## Independently Verify Live Mainnet Bytecode (30 Seconds)

```bash
# 1. Confirm permanent immutability (Upgrade Authority: none)
solana program show FWxiARsAuRCEwjbBGvY6LCfAkmNxX86FCdW6NS5ke8zc --url mainnet-beta

# 2. Dump live Mainnet ELF and verify SHA-256
solana program dump FWxiARsAuRCEwjbBGvY6LCfAkmNxX86FCdW6NS5ke8zc /tmp/v23_mainnet.so --url mainnet-beta
sha256sum /tmp/v23_mainnet.so
# Expected: f9e92da4d852ce042355e74ea4f9277f53ac39b9bb93cbaaaf53142311e25ede  (71,560 bytes)

# 3. Zero-wallet CI readiness check
node scripts/verify-vault-ci.mjs --address FWxiARsAuRCEwjbBGvY6LCfAkmNxX86FCdW6NS5ke8zc --verify-vault --min-grade A+
```
