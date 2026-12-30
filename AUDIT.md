# QubitStead Policy-Vault v3 — Formal Verification & Audit Boundary Guide

> **Security Status:** **Developer-reviewed, not independently audited.**
> Do not treat internal team reviews, CI checks, or Lean 4 specification proofs as an independent third-party security audit.

---

## 1. 3-Page Lean 4 Audit Layout (`v4.37.1`)

The Lean 4 proofs below are checked against the public subset of the deployed Mainnet v3 program. Inspired by `aeyakovenko/percolator-lean`'s auditor-friendly promise split, Policy-Vault v3's machine-checked state-transition invariants are organized into three concise pages backed by `formal-proofs/PolicyVaultV3.lean`:

| Module | Role | Theorems Checked |
|---|---|---|
| [`formal-proofs/PolicyVaultV3.lean`](formal-proofs/PolicyVaultV3.lean) | Core 480-byte vault state model & 7 base invariants | `7` |
| [`formal-proofs/Audit/Headline.lean`](formal-proofs/Audit/Headline.lean) | **Headline** safety & conservation promises (per-tx cap, window cap, balance conservation, PQ verifier binding, `0x1d` positive `min_out_net`) | `5` |
| [`formal-proofs/Audit/Never.lean`](formal-proofs/Audit/Never.lean) | **Never** negative security properties (frozen spend, nonce replay, mismatched verifier ID, early heir claim, unopted stateful XMSS heir, zero `min_out_net` swap) | `6` |
| [`formal-proofs/Audit/Exit.lean`](formal-proofs/Audit/Exit.lean) | **Exit / Liveness** guarantees (owner spend liveness when unfrozen, heir recovery reachability, frozen vault retains heir recovery path) | `3` |
| [`scripts/AxiomAudit.lean`](scripts/AxiomAudit.lean) | **Kernel Axiom Audit Gate** (`Lean.collectAxioms` across all `21` theorems — fails hard on `sorryAx` or any axiom outside `{propext, Classical.choice, Quot.sound}`) | `21/21` |

---

## 2. Explicit Trust & Assumption Boundary (What IS and Is NOT Proved)

### Machine-Checked in Lean 4 (`0` `sorry`, `3` standard axioms only)
- Abstract vault policy state-transition rules (`spendAllowed`, `applySpend`, `heirClaimAllowed`, `heirConfigAllowed`, `swapMinOutValid`).
- Mathematical impossibility of per-tx/window cap bypass, balance underflow, nonce replay, frozen outflow, mismatched PQ verifier execution, early heir claim, unopted stateful XMSS heir acceptance, or zero `min_out_net` swap guards within the Lean model.
- Reachability of owner and heir recovery exits.

### Explicitly NOT Proved by Lean 4 (Verified Separately or Assumed)
1. **Source-to-Bytecode Equivalence (`Rust → sBPF`):** Policy-Vault v3 is written in Rust and compiled to sBPF. As also noted in `percolator-lean` (`lean-svm#173`), there is **no Lean theorem** tying these abstract state-machine proofs to the compiled sBPF ELF bytes on Solana Mainnet. Binary integrity is verified separately via reproducible builds, [`programs.json`](programs.json), and [`scripts/verify-mainnet-parity.sh`](scripts/verify-mainnet-parity.sh).
2. **Solana Runtime, BPF Loader & RPC Assumptions:** Assumes Solana Mainnet consensus, BPF Loader Upgradeable immutability (`Upgrade Authority: none`), PDA derivation, and accurate on-chain clock slots/timestamps.
3. **Cryptographic Primitives:** Assumes standard hardness of Falcon-512 (NIST FN-DSA), ML-DSA-44 / ML-DSA-65 (NIST FIPS 204), and SHA-256.
4. **Excluded Upgradeable Programs:** Mutable Vector v3 (`7iEa8kGk4UJNYNunaSM4FWzkmknJ7TshqFWqpmXat1m8`) is **intentionally excluded** from immutability claims and pinned in `programs.json` under `excludedMutablePrograms`.

---

## 3. Reproduce Every Check Locally (30 Seconds, `$0` SOL)

```bash
# 1. Machine-check all 21 Lean 4 theorems with -DwarningAsError=true + kernel AxiomAudit.lean
bash formal-proofs/verify-lean4.sh

# 2. Validate pinned immutable Mainnet ELF hashes & mutable Vector v3 exclusion
node scripts/verify-programs-json.mjs

# 3. Run zero-dependency SDK & Rust<->JS wire-parity test suite
cd sdk && node --test test/*.test.mjs

# 4. Verify live Mainnet bytecode parity against programs.json
bash scripts/verify-mainnet-parity.sh
```

## Content-Hashed `.olean` CI Cache & Kernel Verification Policy
- **Canonical blocking proof gate:** Stock official `leanprover/lean4:v4.37.1` (`-DwarningAsError=true`).
- **Strict cache key:** `.github/workflows/ci.yml` caches `.lean-cache` strictly by `hashFiles('formal-proofs/**/*.lean', 'formal-proofs/verify-lean4.sh', 'scripts/AxiomAudit.lean')` with **no broad `restore-keys`**, and **always** runs both the forbidden-keyword grep and `scripts/AxiomAudit.lean` fresh after cache restore so cached `.olean` files can never mask an axiom regression.
- **External kernel & toolchain roadmap:** Stock `lean4` remains canonical; optional non-blocking benchmarking of `slean` and independent external Lean Kernel Arena checkers (`lean4lean` / `nanoda_lib`, pinned by immutable commit SHA) are tracked for zero-cost multi-kernel assurance.
