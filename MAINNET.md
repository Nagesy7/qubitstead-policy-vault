## Active Release: Policy-Vault v3 (`--final`, Immutable)

- **Program ID:** `G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa`
- **Upgrade Authority:** `none` (permanently immutable)
- **Deployed Slot:** `486418241`
- **Binary Size:** `93,016` bytes
- **Binary SHA-256:** `430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf`
- **Status:** Developer-reviewed, not independently audited.
- **Source:** the public repo is a reviewed subset of the deployed v3 program; the on-chain ELF (SHA-256 430ef59c…) is the source of truth.
- **Public Verification:** `https://qubitstead.com/tx-verify` · `https://qubitstead.com/api/v1/vault-stats`
- **npm Package:** `@qubitstead/policy-vault@1.10.1`
- **Supported Signature Scheme:** XMSS-64 (verifier id `2`) only. Falcon-512 and ML-DSA-44 keys cannot sign on deployed v3 because no compatible external verifier is available.

---

# QubitStead Policy-Vault — Solana Mainnet Deployments

All deployed Mainnet programs below are **permanently immutable (`--final`, Upgrade Authority: `none`)**. No developer, multisig, or admin key can ever alter their bytecode.

> **Security status:** Developer-reviewed and tested with formal Lean 4 invariant checks, mutation testing, and composed multi-instruction tests; **not yet audited by an independent external human security firm.** Verify on-chain state and bytecode yourself before trusting any vault.

---

## Policy-Vault v2.3.1 (Current Mainnet — Immutable)

| Field | Value |
|---|---|
| **Program ID** | `7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH` |
| **ProgramData Account** | `3RTGssHHFDsV5Bd2vP6A7BnRjdf5cEmpy14d85q6Stah` |
| **Upgrade Authority** | `none` (`--final`, permanent) |
| **Deploy Transaction** | `q6TYoGGiYfC53ZVLdEm3LpAbtxFmEXUAcQEnP5hNe3mJvqzFQ4KFdYYM1DgybWUSvvzUVCX7XaijmxmG3sHtW8d` (slot `486122441`) |
| **Deployed** | 26 Dec 2026 (19:03 AEDT) |
| **On-Chain ELF Size** | `71,560` bytes (sBPF v3, `opt-level = "s"`) |
| **ELF SHA-256** | `ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802` |
| **Live `0x1d` Qubit Loop Proof Tx** | `fdAn1rr3QMW3EjdJStheYMzsjMRSgfVCz4Mj2RKdMCkZ3DNcmz3JSBuGNaRmQfsAaa8RngWqT8i8XWCG4pJfsBc` (slot `486123552`, `143,226` CU, `1,165` B, `15` bps fee routed on-chain) |
| **Live Program-Owned Proof Vault** | `7JBsshPwJR3nV5jqFhqHCvJGac9pX7W1uxetVoMEAmPV` (init `59PjEjMAhgA9VtTWrJLZC718mgv5ngj61ESFQxZCqDauLVo2aTqVGaXLGLQ92D9RmuUo1NP3F1Mj3MWsMhJVLzRv`) |
| **Live Readiness Badge** | [![QubitStead Scan](https://qubitstead.com/api/scan-badge?address=7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH)](https://qubitstead.com/scan?address=7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH) |

### Core Custody Invariants (v2.3.1)

1. **Standard `1,232`-Byte Mainnet MTU Compatibility:** Post-quantum operations (XMSS-64 / WOTS+, `1,165`-byte v0 ALT Jupiter v6 `0x1d` swaps, and `762`-byte gasless `0x1e` Token-2022/USDC vouchers) execute in single standard Solana legacy/v0 transactions — zero TxV2 dependency. Falcon-512 and ML-DSA-44 keys cannot sign on v2.3.1, which relies on the same unavailable external verifiers as v3.
2. **Strict Monotonic Replay Protection:** Every state-mutating vault instruction enforces a monotonic nonce, and every one-time kill-switch (`0x11`), recovery (`0x17`), or voucher (`0x16`/`0x1e`) leaf is permanently burned in a non-closeable Tombstone PDA bitmap.
3. **Per-Window Velocity Caps + Atomic Freeze:** Checked outflow paths accumulate against per-tx and tumbling `9,000`-slot velocity ceilings (fixed window that resets as a whole; boundary spends can reach up to 2x the cap; `0x20` large withdrawals, `0x1e` token voucher claims and non-WSOL swap inputs are not velocity-checked); a Cancel-Only Guardian (`0x21`, `~456` CU) or hash-based WOTS+ Kill-Switch (`0x11`) immediately freezes the vault and atomically wipes any pending large withdrawal (`0x20`).
4. **Zero-Discretion Permissionless Relayers:** Gasless voucher settlement (`0x16`/`0x1e`) and post-timelock execution (`0x20` mode `1`) are permissionless cranks — *a crank, not a counterparty; its power is liveness, not discretion.*
5. **Cross-Handler Atomic Cleanup & Extension Safety:** Key rotation (`0x14`), recovery (`0x17`), and kill-switch (`0x11`) atomically clear pending withdrawals and batch roots; Token-2022 vouchers (`0x1e`) and Jupiter v6 swaps (`0x1d`) reject unsafe mint extensions (`PermanentDelegate`, `TransferHook`) and delegated/hijacked ATAs.

### Pre-Deploy Verification Gates Passed (v2.3.1)

- **Canonical Base58 Constant Verification (`9/9`):** Unit test + static ELF audit verify every pinned program ID and PDA directly against canonical base58 (`JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4`, `74AFGNxvfyuquCYXnN1dqBJeVfjZKfKpFyGZaJyUtbGJ`, `7iEa8kGk4UJNYNunaSM4FWzkmknJ7TshqFWqpmXat1m8`, etc.) in both source and compiled `.so`.
- **Lean 4 Formal Invariants (`6/6` theorems PASS):** `0` `sorryAx`, `0` custom axioms, `8/8` trust-escape patterns absent (`native_decide`, `@[extern]`, `@[implemented_by]`, `unsafe`, `partial`, `axiom`, `Lean.ofReduceBool`, `Lean.trustCompiler`), `3/3` definition-sensitivity checks killed.
- **Guard Mutation Testing:** `12/12` security guard mutants killed (`100%`).
- **Composed Multi-Instruction Invariants:** `6/6` chained cross-handler attack sequences passed (velocity cap + tombstone rollover, kill/freeze/recover, withdrawal + key rotation, heir + owner veto, cross-opcode `0x16`/`0x1e` replay, guardian vs. heir freeze race).
- **Live Devnet End-to-End (`HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP`):** `5/5` live transactions confirmed.

---

## Previous Immutable Mainnet Deployments

### Policy-Vault v2.3.0 (Superseded by v2.3.1 — Immutable)

| Field | Value |
|---|---|
| **Program ID** | `FWxiARsAuRCEwjbBGvY6LCfAkmNxX86FCdW6NS5ke8zc` |
| **ProgramData Account** | `A3bgWXNx86nVvNkYdXEtuqbyb215B17eQek9zS3yusQa` |
| **Upgrade Authority** | `none` (`--final`, permanent) |
| **ELF SHA-256** | `f9e92da4d852ce042355e74ea4f9277f53ac39b9bb93cbaaaf53142311e25ede` (`71,560` bytes) |
| **Note** | Superseded by `v2.3.1` after fixing two `[u8; 32]` base58 constants in `0x1d` (`JUPITER_V6_PROGRAM_ID` and `QBTSTD_FLYWHEEL_FEE_PDA`). |

### Policy-Vault v1.2 (Legacy Mainnet — Immutable)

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
solana program show 7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH --url mainnet-beta

# 2. Dump live Mainnet ELF and verify SHA-256
solana program dump 7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH /tmp/v231_mainnet.so --url mainnet-beta
sha256sum /tmp/v231_mainnet.so
# Expected: ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802  (71,560 bytes)

# 3. Zero-wallet CI readiness check + CycloneDX 1.6 CBOM
node scripts/verify-vault-ci.mjs --address 7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH --verify-vault --min-grade A+
node scripts/verify-vault-ci.mjs --address 7JBsshPwJR3nV5jqFhqHCvJGac9pX7W1uxetVoMEAmPV --cbom
```
