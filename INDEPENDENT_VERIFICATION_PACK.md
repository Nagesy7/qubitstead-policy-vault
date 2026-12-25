# QubitStead — 60-Second Independent Dev Verification Pack

Zero marketing, zero trust assumptions. Any Solana or post-quantum engineer can verify all **7 vectors** against live Solana Mainnet and public source in under 60 seconds.

## 1. Run the 7 Self-Contained Verification Vectors (< 5 seconds, Node >= 20)

```bash
node verify-vectors.mjs
```

What the 7 vectors check live:
- **V1 — Live Mainnet Immutability & ELF Parity:** Fetches `6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne` (`4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR`), proves `Authority: none` and `54,136` B ELF SHA-256 `c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20`.
- **V2 — Live Mainnet `/break-the-cap` Honeypot:** Verifies on-chain `QS-PV-v1` state, rolling caps (`1000` / `2000` lamports per `86400s`), and funded bounty (`33B1JN9nmzzXMDfCKhtzobt36DHAK9U79w8nuuuNtM9n`).
- **V3 — Live `$QBTSTD` Token-2022 Closure:** Verifies `Mint Authority: NONE` and `Freeze Authority: NONE` on `2WPoQ2svfpR2rnYSp2uCRoUQTaVeonPrT4tr1rGw5vHk`.
- **V4 — QS-Policy v1 Bijection + ATK-15 Spoof Rejection:** Canonical encode/decode round-trip and invalid policy rejection.
- **V5 — NIST FIPS 203 ML-KEM-1024 Capsule Lock:** Zero-dep encapsulate/decapsulate round-trip + 1-bit ciphertext tamper rejection.
- **V6 — Zero-TDX Pre-Sign Tx Firewall:** Blocks unknown-program writable-signer CPI drainers (`UNKNOWN_PROGRAM_WITH_WRITABLE_SIGNER`) and computes deterministic Tx Sigil.
- **V7 — Reproducible Build + Lean 4 Hygiene:** Verifies `Dockerfile.reproducible` pins `c9b56290…` and `formal-proofs/PolicyVault.lean` has `0 sorry`.

## 2. Full Source-to-Mainnet-Bytecode Rebuild (Optional, ~60 seconds)

```bash
CHECK_MAINNET=1 ./verify.sh
# or hermetic Docker:
docker build -f Dockerfile.reproducible -t qubitstead-pv12-verify .
```

## 3. Public Ecosystem Receipts

- **npm SDK (`@qubitstead/policy-vault@1.5.0`):** `https://www.npmjs.com/package/@qubitstead/policy-vault`
- **Solana Quantum Readiness (`10/10` challenges, `8/8` boards):** `https://solana.com/quantum/readiness-challenges/u/qubitstead`
- **Upstream Solana Foundation PR:** `https://github.com/solana-foundation/pay-kit/pull/464`
- **Live Browser Receipts:** `https://qubitstead.com/receipts`

## Honest Scope Limits (No Hype)
- Developer-reviewed with Lean 4 proofs + Mollusk adversarial tests, **not yet independently audited by an external security firm**.
- Standard Solana wallets and `$QBTSTD` still use Ed25519 at L1; Policy-Vault adds app-layer spend caps, Watchtower freeze, offline WOTS+ Merkle recovery, and client-side FIPS 203/204 tooling on top.
