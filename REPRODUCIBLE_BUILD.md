# Reproducible Source-to-Mainnet-Bytecode Verification (`policy_vault` v2.3.1)

This document lets any independent auditor compile `program/src/lib.rs` from scratch and prove **bit-for-bit SHA-256 parity** against the permanently immutable Solana Mainnet binary.

## Mainnet Targets

| Field | Value |
|---|---|
| Active Mainnet Program ID (v2.3.1) | `7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH` |
| Active Mainnet ProgramData PDA (v2.3.1) | `3RTGssHHFDsV5Bd2vP6A7BnRjdf5cEmpy14d85q6Stah` |
| Upgrade Authority | `none` (permanently immutable) |
| Exact ELF Size (v2.3.1) | `71,560` bytes |
| Expected ELF SHA-256 (v2.3.1) | `ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802` |
| Legacy Immutable Program ID (v1.2) | `4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR` (`54,136` B, `c9b56290…fda49e20`) |

## Pinned Toolchain

- `cargo-build-sbf`: `4.5.0` (Agave `v4.5.0`)
- `platform-tools`: `v1.57`
- `rustc` (SBF): `1.95.0`
- Command: `cargo-build-sbf --arch v3 --sbf-out-dir <OUT_DIR> -- --locked`

## Option A — One-Command Local Build + Live Mainnet Parity

```bash
CHECK_MAINNET=1 ./verify.sh
```

This compiles `program/` into a clean temp directory, asserts the freshly built ELF matches `ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802`, fetches the live Mainnet ProgramData account over RPC (`getAccountInfo`), verifies `Authority: none` (byte `12 == 0x00`), verifies the live ELF SHA-256 matches the freshly compiled binary bit-for-bit, and runs the Mollusk adversarial suite, QS-Policy v1 codec tests, and Lean 4 formal proofs.

## Option B — Hermetic Docker Rebuild

```bash
docker build -f Dockerfile.reproducible -t qubitstead-pv12-verify .
```

The Docker build fails automatically if the compiled `qubitstead_policy_vault.so` does not equal `c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20`.

## Option C — No-Build Live Mainnet Audit (5 Seconds)

If you only want to audit the live Mainnet deployment (`Authority: none`, ELF hash, Honeypot caps, Relayer, `$QBTSTD` mint authority) without installing Rust:

```bash
bash scripts/verify-mainnet-parity.sh
```
