# Reproducible Source-to-Mainnet-Bytecode Verification (`policy_vault` v1.2)

This document lets any independent auditor compile `program/src/lib.rs` from scratch and prove **bit-for-bit SHA-256 parity** against the permanently immutable Solana Mainnet binary.

## Mainnet Targets

| Field | Value |
|---|---|
| Mainnet Program ID | `4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR` |
| Mainnet ProgramData PDA | `6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne` |
| Upgrade Authority | `none` (permanently immutable) |
| Exact ELF Size | `54,136` bytes |
| Expected ELF SHA-256 | `c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20` |

## Pinned Toolchain

- `cargo-build-sbf`: `4.5.0` (Agave `v4.5.0`)
- `platform-tools`: `v1.57`
- `rustc` (SBF): `1.95.0`
- Command: `cargo-build-sbf --arch v3 --sbf-out-dir <OUT_DIR> -- --locked`

## Option A — One-Command Local Build + Live Mainnet Parity

```bash
CHECK_MAINNET=1 ./verify.sh
```

This compiles `program/` into a clean temp directory, asserts the freshly built ELF matches `c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20`, fetches the live Mainnet ProgramData account over RPC (`getAccountInfo`), verifies `Authority: none` (byte `12 == 0x00`), verifies the live ELF SHA-256 matches the freshly compiled binary bit-for-bit, and runs the Mollusk adversarial suite, QS-Policy v1 codec tests, and Lean 4 formal proofs.

## Option B — Hermetic Docker Rebuild

```bash
docker build -f Dockerfile.reproducible -t qubitstead-pv12-verify .
```

The Docker build fails automatically if the compiled `qubitstead_policy_vault.so` does not equal `c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20`.

## Option C — No-Build Live Mainnet Audit (5 Seconds)

If you only want to audit the live Mainnet deployment (`Authority: none`, ELF hash, Honeypot caps, Relayer, `$QBTSTD` mint authority) without installing Rust:

```bash
./verify-mainnet-parity.sh
```
