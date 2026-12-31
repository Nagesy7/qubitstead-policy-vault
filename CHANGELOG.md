# Changelog

## Unreleased

- Transaction size limits are now version-aware in `checkTxBytes`, `transactionSizeLimit`, `decodeSolanaTransaction`, `encodeSolanaTransaction` and `scripts/ci-size-gate.mjs`. Legacy and v0 transactions remain limited to 1,232 bytes. v1 and v2 transactions are limited to 8,192 bytes by default, or 12,288 bytes only with `{ profile: "simd-0791" }`. Previously, the decoder and encoder allowed 12,288 bytes by default.
- `transactionWireVersion` reports v1 or v2 only when the version prefix is followed by a valid v1/v2 header. Other input is classified as legacy and gets the 1,232-byte limit.
- `maxBytes`, like `maxTx`, can only lower the applicable limit and must be a positive integer. `strictMtu` still caps v1 and v2 at 8,192 bytes.
- **Changed return values of `checkTxBytes`:** previously, `mtu` was always 1,232 and `headroom` was `1232 - bytes`. Now `mtu` is the effective limit for the transaction's version and profile, after any tightening override, and `headroom` is that effective limit minus the transaction length. `delta` remains the transaction length minus the effective limit. The result also includes `version` and, in the SDK, `profile`. Update callers that assumed a fixed 1,232-byte `mtu`.
- Added `encodeSolanaTransaction` and ML-DSA-44 signing and verification for V2 transactions in `sdk/solana-v2-mldsa44.mjs`.
