# Bounded Post-Quantum AI-Agent Vaults (Solana Mainnet `v2.3.1`)

AI agents holding a raw Solana Ed25519 private key have two fatal failure modes:
1. **Day-1 Quantum Exposure:** On Solana, an on-curve wallet address *is* the raw Ed25519 public key — rotating to a fresh unused address still exposes it immediately.
2. **Unbounded Hot-Key Drain:** One prompt injection or leaked key empties the entire balance in a single transaction.

**QubitStead Policy-Vault `v2.3.1`** (`7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH`, permanently immutable `--final`, `Upgrade Authority: none`) solves both on live Solana Mainnet today — inside standard `1,232`-byte transactions with zero custom L1 forks.

> **Security status:** Developer-reviewed and verified with Lean 4 formal invariants (`6/6` theorems, `8/8` zero-trust-escape), `12/12` guard mutation tests, and `6/6` composed multi-instruction attack chains; **not yet audited by an independent external human security firm.**

---

## Architecture: 5 Hard On-Chain Guardrails for Autonomous Agents

| Layer | Opcode | On-Chain Enforcement |
|---|---|---|
| **1. Off-Curve PQ Root** | `0x0f` | Funds live in a non-Ed25519 PDA (`isOnEd25519Curve == false`). Root authority is hash-based **XMSS-64 / WOTS+** (verifier id `2`), the only scheme usable on deployed v3. |
| **2. Tumbling Velocity Caps** | `0x0f` / `0x10` | Per-tx ceiling + tumbling `9,000`-slot (`~1h`) outflow window enforced inside the vault state machine (the window resets as a whole, so boundary spends can reach up to 2x the cap). |
| **3. Gasless Agent Vouchers (`x402`)** | `0x1e` | Agent or treasury signs a `762`-byte single-use Token-2022/USDC voucher bound to `(mint, recipient, amount, expiry_slot, leaf_index)`. Any relayer settles it (`0` SOL needed by payer), and the leaf is permanently burned in a non-closeable Tombstone bitmap. |
| **4. Bounded DEX Swaps (Qubit Loop)** | `0x1d` | Live Mainnet Jupiter v6 CPI (`1,165` B with v0 ALT, `143,226` CU) enforcing `route_hash`, `max_in`, `min_out_net`, `expiry_slot`, Token-2022 extension safety, and exact on-chain fee routing (`fdAn1rr3…pJfsBc`). |
| **5. `456`-CU Cancel-Only Guardian** | `0x21` | A separate watchdog (or SIMD-0759 typed signer on future Solana upgrades) can freeze the vault and wipe any pending large timelocked withdrawal (`0x20`) in `~456` CU — with **zero spend or unfreeze power**. |

---

## 60-Second Mainnet Verification (Zero Wallet Required)

```bash
# 1. Verify immutable v2.3.1 Mainnet program (Grade A+)
node scripts/verify-vault-ci.mjs \
  --address 7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH \
  --verify-vault --min-grade A+

# 2. Verify live v2.3.1 program-owned proof vault (Vault Auth PDA off-curve, Grade A + CycloneDX 1.6 CBOM)
node scripts/verify-vault-ci.mjs \
  --address 7JBsshPwJR3nV5jqFhqHCvJGac9pX7W1uxetVoMEAmPV \
  --cbom

# 3. Check any Solana address (even an unused 0-SOL address) for Day-1 Ed25519 exposure
node scripts/verify-vault-ci.mjs --address <ANY_SOLANA_ADDRESS>
```

## Live Mainnet References (`v2.3.1`)

- **Immutable Program ID:** `7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH` (`Authority: none`, `71,560` B, SHA-256 `ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802`)
- **Live Program-Owned Proof Vault:** `7JBsshPwJR3nV5jqFhqHCvJGac9pX7W1uxetVoMEAmPV`
- **Live `0x1d` Jupiter v6 Swap Proof:** `fdAn1rr3QMW3EjdJStheYMzsjMRSgfVCz4Mj2RKdMCkZ3DNcmz3JSBuGNaRmQfsAaa8RngWqT8i8XWCG4pJfsBc`
- **Live Plaintext-Key Honeypot (Try to Rob It):** `33B1JN9nmzzXMDfCKhtzobt36DHAK9U79w8nuuuNtM9n` (`v1.2`, immutable)
- **Web Scanner & Badge API:** `https://qubitstead.com/scan` · `https://qubitstead.com/api/scan-badge?address=<PUBKEY>`
