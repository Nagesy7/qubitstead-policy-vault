# QubitStead Policy-Vault v2.2 (Devnet Verified · Reproducible sBPF v3)

- **Solana Devnet Program ID:** `E7u4h2sCLr5qQrfS1A8kBoJpjPzSD7aJiCRwsfMRtCzJ`
- **sBPF v3 ELF Size:** `50` KB (`qubitstead_policy_vault_v22.so`)
- **Pinned ELF SHA-256:** `3e0a27692ac31a8dd612e364d0051d1154c5f75a4149ca8a93297f9835bbd5bf`
- **Formal Verification:** `proofs/V22Invariants.lean` (Lean 4, `0` `sorry`, `0` custom axioms)
- **Air-Gapped Signer:** `offline-wots-kit.mjs` (zero external dependencies, `node:crypto` only)

## Key Security Properties
1. **Canonical Non-Closeable Tombstone PDA (`0x15`):** Derived via `find_program_address(["QSTOMB22", vault], program_id)`, pinned in `VaultState`, created via anti-griefing 3-step `SystemProgram` CPI (`Transfer` + `Allocate` + `Assign` via `invoke_signed`). Zero close instructions anywhere in binary.
2. **Depth-6 XMSS-64 (64-Leaf WOTS+) Isolated Trees:** Separate Merkle roots for Primary (`TREE_PRIMARY=0`), Emergency Freeze/Unfreeze (`TREE_KILL=1`), and Quantum Heist Vouchers (`TREE_VOUCHER=2`), with `kill_root != voucher_root` enforced on init and isolated Tombstone bitmaps.
3. **Out-of-Order Burn-on-Redemption Vouchers (`0x16`):** Pre-signed XMSS-64 Vouchers redeem in any order while permanently burning their Tombstone leaf bit (`ERR_LEAF_ALREADY_USED` on replay).
4. **Authenticated Unfreeze & Key Recovery (`0x17`):** Consumes an unused `TREE_KILL` leaf to unfreeze a frozen vault and rotate primary to a fresh active PQ verifier.
5. **Velocity Circuit-Breaker & Hygiene:** Per-tx + 9,000-slot tumbling window spend/ops caps (window resets as a whole), rent-exempt floor enforcement, top-level sysvar check (CPI forbidden on seal/rotate), `ERR_SELF_TRANSFER`, `checked_add`, and fail-closed guard on inactive `SIMD-0759` verifier (`vid == 3`).

## Live Devnet E2E Verification Receipts (4/4 Confirmed)
- **Init Vault + Live `invoke_signed` Tombstone PDA CPI (`0x0f` + `0x15`):** `5Dz7VhmYQSZ3iTg7DQfaUqaW11zfSxkJxwfqUnDvxnJ37yFTiFz6PsfLcbXo7yKcPQufR8gyVigk1a8xbGXmYj11`
- **Out-of-Order XMSS-64 Voucher Redeem (`0x16`, leaf 12):** `5o5v8ZVyX9QJfQTQnR3WsUdYn18CVMVVSc6mRoM8SAQBxf3uwRD1BgaPhCB37wPucYjkwxcpnLAzbSwUaURmWdo2`
- **XMSS-64 Kill-Switch Freeze (`0x11`, leaf 0):** `3hnQxD2cdvKNgjkRrid3XXK8u1QWmnY7ZZHmRWQ7cNJYR4jZKk26pgW7Acfq3musgbpa7tYHstUGJgZvmbZAYY8o`
- **XMSS-64 Unfreeze & Rotate to Falcon-512 (`0x17`, leaf 1):** `3tRaXXhV24HcByXEeFjKTQXLfCRtFuzi9K8EUAHzYkxyVC6mQsi1SSc4TZ2jFAWVGgscstsLJxn1qe94sqRw8DkV`

## Independent 1-Command Verification
```bash
./verify-v22.sh E7u4h2sCLr5qQrfS1A8kBoJpjPzSD7aJiCRwsfMRtCzJ
node offline-wots-kit.mjs --self-test
```
