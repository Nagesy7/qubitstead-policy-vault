# QubitStead Policy-Vault

**Post-quantum policy-enforced Solana vault, Collapse Cash Notes, QS-Policy v1 DSL, and Lean 4 formal proofs. Live on Solana mainnet (permanently immutable) and devnet. Developer-reviewed, not independently audited.**

[![Mainnet v3 (immutable)](https://img.shields.io/badge/mainnet%20v3-G23Mrtrf%E2%80%A6kRZa%20%C2%B7%20immutable-14F195?logo=solana&logoColor=white)](https://explorer.solana.com/address/G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa)
[![npm @qubitstead/policy-vault](https://img.shields.io/badge/npm-%40qubitstead%2Fpolicy--vault%201.10.1-CB3837?logo=npm&logoColor=white)](https://www.npmjs.com/package/@qubitstead/policy-vault)
[![Devnet Program](https://img.shields.io/badge/devnet-kh9YtB1F%E2%80%A6NJub-9945FF?logo=solana&logoColor=white)](https://explorer.solana.com/address/kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub?cluster=devnet)
[![Lean 4 Verified](https://img.shields.io/badge/Lean%204-7%20theorems%20%C2%B7%200%20sorry-blue)](formal-proofs/PolicyVault.lean)
[![Mollusk Tests](https://img.shields.io/badge/Mollusk-25%2F25%20adversarial%20%2B%20control-success)](tests/tests/adversarial.rs)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Live Demos](https://img.shields.io/badge/live%20demos-qubitstead.com-orange)](https://qubitstead.com/vault-factory)

Live tools: [Vault Factory](https://qubitstead.com/vault-factory) · [Tx Verifier](https://qubitstead.com/tx-verify) · [Public REST API](https://qubitstead.com/api/v1/vault-stats) · [Break the Cap](https://qubitstead.com/break-the-cap) · [Collapse Cash Notes](https://qubitstead.com/cash-notes) · [Lean 4 proofs](https://qubitstead.com/security#lean4-badge) · Main release pack: [github.com/Nagesy7/qubitstead](https://github.com/Nagesy7/qubitstead)

Quantum-safe spend guardrails for Solana wallets and AI agents, enforced **on-chain** by a single sBPF program written in Rust (`pinocchio`, no allocator, `no_std`). This repository lets anyone independently rebuild the deployed bytecode, rerun the adversarial test suite and the policy codec tests, and check the formal proofs.

## Architecture

One program, three products:

| Product | How it works |
|---|---|
| **AI-Agent Spend Guardrails** | The owner keeps an offline post-quantum root key (WOTS+ one-time signatures under a Merkle tree). An AI agent or trading bot only receives a *delegate* key that can spend within on-chain limits: a per-transaction maximum and a rolling two-window epoch cap, per mint, plus an allowlist of target programs. The delegate can never raise its own caps, approve or re-assign token authorities, close accounts, or drain rent. An optional *watchtower* key can pause (freeze) the vault but can never move funds. |
| **One-Time Collapse Cash Notes** | A sender locks SOL in a note PDA committed to a one-time WOTS+ key. The recipient redeems it with a signature bound to their own recipient address, so a mempool front-runner cannot redirect the payout. The note is burned on redemption. |
| **Legacy Mode Heir Recovery** | The owner names an heir and a heartbeat interval. If the heartbeat lapses past the interval, the heir can recover the vault's SOL and SPL tokens, but only while the vault is active: on the deployed v3 program a frozen vault rejects both heir-claim steps (`0x1a` initiate and `0x1c` finalize return `ERR_FROZEN`) until the vault is unfrozen. |

### Instruction set

| Disc | Instruction | Who can call it |
|---|---|---|
| `0x00` | InitializeVault | Vault owner (sets the root commitment, delegate, watchtower, heir and policy) |
| `0x01` | DelegateExecuteCpi | Stored delegate, within per-tx and rolling epoch caps and the program allowlist |
| `0x02` | RootAction | Owner's offline WOTS+ root (freeze, unfreeze, policy changes, rotations) |
| `0x03` | WatchtowerFreeze | Stored watchtower (pause only; cannot move funds or unfreeze) |
| `0x04` | HeartbeatCheckIn | Stored heartbeat key (not the delegate); resets the Legacy Mode countdown |
| `0x05` | DuressTrigger | Stored duress key; one-time payout capped by the duress honeypot cap, then freezes the vault |
| `0x06` | HeirRecover | Named heir, only after the heartbeat has lapsed |
| `0x07` | InitCashNote | Note sender |
| `0x08` | RedeemCashNote | Note recipient, with a WOTS+ signature bound to the recipient address |
| `0x09` | DelegateTransferSol | Stored delegate, within the same caps |

Any other discriminator returns `InvalidInstruction` (`program/src/lib.rs` line 503).

## Deployments

### Solana Mainnet — Policy-Vault v3 (Active, Permanently Immutable)

Policy-Vault **v3** is the active **Solana Mainnet** deployment with upgrade authority permanently revoked (`--final`, `Authority: none`). It verifies **RFC 8391 XMSS-64** signatures on-chain inside Solana's `1,232 B` MTU and adds tumbling-window spending caps (a `9,000`-slot window that resets as a whole, not a rolling window), Jupiter v6 CPI swaps, guardian timelocks, kill-switch, and heir inheritance. Developer-reviewed, not independently audited.

**Supported v3 signature scheme:** XMSS-64 (verifier id `2`) only. The program also stores Falcon-512 (`0`) and ML-DSA-44 (`1`) ids, but no compatible external verifier is available to it, so keys of those types cannot sign. SDK `1.10.1` and later reject them, including for v2.3.1 and Devnet v2.2.

| Item | Value |
|---|---|
| Cluster | Solana mainnet-beta |
| Policy-Vault v3 Program ID | [`G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa`](https://explorer.solana.com/address/G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa) |
| Deployed at slot | 486,418,241 |
| Upgrade authority | `none` (permanently immutable, `--final`) |
| Binary SHA-256 | `430ef59c2a509cb767582c6e6525833d262ab441144ac23f1b00ee30b4391fcf` |
| Size | 93,016 bytes |
| Prior immutable v2.3.1 | [`7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH`](https://explorer.solana.com/address/7VJJANNdzUnh6cyvoNEPhD34NqBEGBT3jJBGNWUxjsVH) (71,560 B, SHA-256 `ee6bff604b8f38031148cbc355aa082774992e29daf923e7d9b82bebab42f802`) |
| npm SDK | [`@qubitstead/policy-vault`](https://www.npmjs.com/package/@qubitstead/policy-vault) (`1.10.1`) |
| Public Verification | [`qubitstead.com/tx-verify`](https://qubitstead.com/tx-verify) · [`qubitstead.com/api/v1/vault-stats`](https://qubitstead.com/api/v1/vault-stats) |
| Source | the public repo is a reviewed subset of the deployed v3 program; the on-chain ELF (SHA-256 430ef59c…) is the source of truth. |

### Solana Edgenet V2 — Native ML-DSA-44 Proofs (Zero Ed25519 Signers)

Verified live on `https://edgenet.solana.com` (SIMD-0742 `8,192 B` `TransactionV2` + SIMD-0759 native ML-DSA-44):

| Proof | Tx Signature | Wire Size | CU |
|---|---|---|---|
| 1. Init Policy-Vault + Tombstone | `6ba1532679c699ff4b8190418c37b670b0c874bdf8347fa901ca215623ef1a6c` | 4,194 B | 7,086 |
| 2. Under-Cap 0.05 SOL Spend (+ simulated over-cap `Custom: 109` reject in 734 CU) | `721cf08e4da18aec88aeb251d417d86b1cb6d0b30337b88fe3d780b2bdfa9d6b` | 4,777 B | 57,054 |
| 3. 2-Signer Pure ML-DSA-44 `TransactionV2` | `008f401abd49349ee5aa5bf40139ec48e9ed0e30d98a5f562c824b09998aff1b` | 7,954 B | 7,086 |
| 4. Full `0x1d` AMM Swap CPI + 0.20% Fee Routing | `f5413589000fef29918d87aad1adf172aed0f2cb17e124ba490bf6182eff8fa2` | 5,130 B | 71,006 |

### Solana Mainnet (Legacy v1.2, permanently immutable)

Policy-Vault v1.2 is deployed on **Solana mainnet**, and its upgrade authority has been revoked (`--final`), so the bytecode can never be changed. The mainnet bytecode is byte-for-byte identical to the devnet deployment and to the reproducible build of this repository.

| Item | Value |
|---|---|
| Cluster | Solana mainnet-beta |
| Policy-Vault program ID | [`4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR`](https://explorer.solana.com/address/4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR) |
| ProgramData account | [`6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne`](https://explorer.solana.com/address/6xZHjqokFEDjbHF1csMWeVuRinJ39pFz9QnRuL2Jmdne) |
| Deployed at slot | 485,577,551 |
| Upgrade authority | `none` (permanently immutable) |
| Binary SHA-256 | `c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20` |
| Size | 54,136 bytes |

Verify immutability and bytecode parity (read-only):

```bash
solana program show --url mainnet-beta 4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR
# Authority: none

solana program dump 4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR mainnet.so --url mainnet-beta
sha256sum mainnet.so
# c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20
```

Or let `verify.sh` do the mainnet dump and authority check: `CHECK_MAINNET=1 ./verify.sh` (see below).

### TypeScript SDK (npm)

```bash
npm install @qubitstead/policy-vault
npx qubitstead-vault verify-program --cluster mainnet
```

[`@qubitstead/policy-vault`](https://www.npmjs.com/package/@qubitstead/policy-vault) is a zero-dependency SDK and CLI. It exports `MAINNET_PROGRAM_ID`, `MAINNET_PROGRAM_DATA` and `DEVNET_PROGRAM_ID`, builds the public instruction layouts, derives vault and cash-note PDAs, and verifies WOTS+ cash-note signatures.

### Solana V2 wire decoder

[`sdk/solana-v2-decoder.mjs`](sdk/solana-v2-decoder.mjs) is a zero-dependency decoder for Solana Legacy, v0, v1 and V2 transaction wire bytes. Its public reader is `decodeSolanaTransaction`.

`encodeSolanaTransaction` writes a decoded transaction back to wire bytes, so a decode followed by an encode can be checked byte for byte. The decoder and encoder keep the 1,232 B packet limit for legacy and v0, accept v1 and v2 up to 8,192 B by default (Edgenet), and accept up to 12,288 B only with `{ profile: "simd-0791" }` (the proposed SIMD-0791 target). `opts.maxBytes` can only lower these limits.

`checkTxBytes` in [`sdk/pq-expansion-core.mjs`](sdk/pq-expansion-core.mjs) and [`scripts/ci-size-gate.mjs`](scripts/ci-size-gate.mjs) use the same limits. A transaction is treated as v1 or v2 only when its first byte is `0x81` or `0x82` and the v1/v2 header parses; otherwise the 1,232 B limit applies. `maxTx` can only lower the limit. See [CHANGELOG.md](CHANGELOG.md) for changes to the returned `mtu` and `headroom` fields.

[`sdk/solana-v2-mldsa44.mjs`](sdk/solana-v2-mldsa44.mjs) signs and verifies V2 transactions with ML-DSA-44 (FIPS 204) and Ed25519 through the optional `@noble/post-quantum` and `@noble/curves` packages. Signing is deterministic, and the tests re-sign the saved public test vectors and compare the result byte for byte. Developer-reviewed, not independently audited.

### On-chain devnet addresses

| Item | Value |
|---|---|
| Cluster | Solana devnet |
| Policy-Vault program ID | [`kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub`](https://explorer.solana.com/address/kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub?cluster=devnet) |
| Break the Cap honeypot vault PDA | [`9UtYQSiuMcbMTGw8J5TCLFaSwuKfa2rcRVMr167KzyX5`](https://explorer.solana.com/address/9UtYQSiuMcbMTGw8J5TCLFaSwuKfa2rcRVMr167KzyX5?cluster=devnet) |
| Public CTF delegate (Break the Cap) | `GfzxVs55ifvXkzBEk9sjT4vo8Zccekk9q8SZk56dLjxy` |
| Reproducible binary SHA-256 (`policy_vault.so`) | `c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20` |
| Size | 54,136 bytes |
| Toolchain | Agave `cargo-build-sbf` 4.5.0 (platform-tools v1.57), `--arch v3` |

The Break the Cap demo publishes this devnet delegate so anyone can try to drain the honeypot vault; the on-chain policy is what limits it.

### PQ readiness self-check

[`scripts/pq-self-check.mjs`](scripts/pq-self-check.mjs) is a self-reported, reproducible self-check that any Solana JS/TS project can run on its own source, and on its own transaction reader when one is configured. The independent index for Solana post-quantum readiness is [SolPQ](https://solpq.xyz); this self-check does not produce a SolPQ result.

```bash
node scripts/pq-self-check.mjs [path] [--json]
node sdk/bin/qubitstead-pq-check.mjs [path] --markdown
```

| Check | Type | What it looks for |
|---|---|---|
| `size-limits` | source heuristic | 1,232 B caps applied outside a version-dependent branch or a version-keyed limit. Constants are tracked across files. Version-aware limits are 1,232 B for legacy/v0, 8,192 B for v1/v2, and 12,288 B only with the SIMD-0791 profile. |
| `v2-round-trip` | runtime | Decodes and re-encodes the 7 saved public wires and compares bytes. Needs a reader (see below). |
| `simd-0791-12k` | runtime | Round-trips the 12,288 B V2 fixtures with `{ profile: "simd-0791" }`. |
| `malformed-prefixes` | runtime | Checks that the reader rejects 18 malformed-prefix vectors. A 3,000 B wire starting `0x81 0x01` must be classified as legacy with a 1,232 B limit and rejected. Runs with a decoder or a size check. |
| `mldsa44-round-trip` | runtime | ML-DSA-44 verification of the public PQ vectors with the project's verifier. Without a project verifier, a sign/verify round trip with `@noble/post-quantum` is shown as `info` and is not counted. Skipped, never passed, when the library cannot be loaded. |
| `off-curve-addresses` | source heuristic | Checks that require addresses to be on the Ed25519 curve (PDAs, ATAs and ML-DSA-44 signer addresses are off-curve). |
| `signature-abstraction` | source heuristic | Fixed 64-byte signature checks, allocations and slices that do not select a signature scheme. |
| `modern-sdk` | source heuristic | SDK generation in use: reports `@solana/kit` and web3.js dependencies and imports separately from actual v1/v2 (0x81/0x82) wire-prefix handling. A dependency or a lone 0x82 literal does not establish wire-version support. |
| `wire-version-detection` | source heuristic | Transaction version detection using `& 0x80` or `& 0x7f` without parsing the transaction header. |

Runtime checks report `pass`, `fail`, `skipped` or `info`. Source heuristics report `no-issue` (shown as "no issue found (heuristic)"), `fail` (flagged), `warn` or `skipped`. Only vector-backed runtime checks can report `pass`. Results include evidence as `file:line` and a plain-English fix. The headline keeps the two groups separate: "Verified checks: X/Y passed; Source heuristics: N no issue found, M flagged, K skipped". Only vector-backed runtime checks count as verified checks. Skipped verified checks are listed separately, for example "Verified checks: 0 passed, 0 failed, 4 skipped (repo code not trusted; rerun with --trust-repo)" or "Verified checks: 3/4 passed, 1 skipped (...)". The flagged heuristic count includes both failures and warnings. The heuristic headline contains only heuristic counts: no issue found, flagged and skipped.

The JSON report (`--json`) has these reporting fields:

- `checks[]`: `id`, `title`, `kind` (`runtime` or `source heuristic`), `status`, `summary`, `evidence` and `fix`. A runtime check uses `pass`, `fail`, `skipped` or `info`; a source heuristic uses `no-issue`, `fail`, `warn` or `skipped`.
- `counts`: the number of checks for each status (`pass`, `no-issue`, `fail`, `warn`, `skipped`, `info`). `counts.pass` counts only verified runtime checks.
- `verifiedChecks`: `passed`, `failed`, `skipped` and `total` for counted runtime checks. Informational results are excluded.
- `sourceHeuristics`: `noIssueFound`, `flagged` (failures and warnings) and `skipped`.
- `execution`: `mode` (`static-only`, `trusted-repo` or `explicit-modules`) and a descriptive `note`.

The JSON report also includes `summary`, the tool version, the commit SHA scanned and a timestamp. `--strict` exits 1 if any check fails.

By default, the tool is static-only: it reads source text and `package.json` dependency data, but it does not read the scanned repository's `pq-self-check.config.json`, auto-detect its modules or import any code from it. All runtime checks are then reported as skipped with "repo code not trusted; rerun with --trust-repo". `--static-only` selects this same mode explicitly and cannot be combined with options that enable runtime checks.

To run the runtime checks, pass `--trust-repo`. This reads the scanned repository's configuration, auto-detects its decoder and ML-DSA-44 modules, and imports configured or detected modules into the tool's own Node process. **Only use `--trust-repo` on code you trust.** The imported code runs with your permissions.

```bash
node scripts/pq-self-check.mjs [path] --trust-repo
```

Explicit `--decoder <module>`, `--mldsa <module>` and `--size-check <module>` paths also opt in, but only for the modules named on the command line. They do not read the repository's configuration or auto-detect other modules; the module you name can still load its own imports. Only name modules you trust. `--config <file>` requires `--trust-repo`.

The tool resolves `@noble/post-quantum` only from its own installation location, never from the scanned repository. Every report states which runtime mode was used.

With `--trust-repo`, to run the runtime checks on your own reader, add `pq-self-check.config.json` to the scanned project:

```json
{
  "decoder": { "module": "src/reader.mjs", "decode": "decode", "encode": "encode", "input": "bytes", "output": "bytes" },
  "mldsa44": { "module": "src/pq.mjs", "verify": "verifyTransactionV2" },
  "exclude": ["examples"]
}
```

`decode(bytes, opts)` must return a value that `encode(decoded, opts)` turns back into wire bytes. `decoder.input` is `bytes` (default), `base64` or `hex`. If the encoder returns a string, set `decoder.output` to `hex` or `base64`; the tool does not guess the encoding. The same applies to `mldsa44.output` when the ML-DSA-44 module re-signs.

The malformed-prefix check also needs to observe how the probe is classified. Optional `decoder.version` names a function `version(wire, opts)` that returns `legacy`, `v0`, 0, 1 or 2, and optional `decoder.limit` names a function `limit(version, opts)` that returns the size limit. Alternatively, optional `sizeCheck` takes `{ "module": "src/size.mjs", "check": "checkSize", "input": "bytes" }`; its function `checkSize(wire, opts)` returns `{ version, limit, pass }` and can be used without a decoder. If no classifier is exposed, the tool uses a structured error or a rejection message that states the legacy 1,232 B limit; otherwise the prefix check fails rather than assuming a result.

The same settings can be passed as `--decoder`, `--decode`, `--encode`, `--input`, `--output`, `--size-check`, `--size-check-export`, `--mldsa` and `--mldsa-output`. With `--trust-repo` and without a config, the tool auto-detects `sdk/solana-v2-decoder.mjs` and `sdk/solana-v2-mldsa44.mjs`, which is how it checks this SDK. The tool imports configured modules into its own Node process, so use `--trust-repo` or explicit module options only on code you trust.

The source heuristics inspect source text. They can miss limits written in an unusual way, built at runtime, or hidden in generated code, they do not scan Rust or other languages, and they skip tests, fixtures, docs, vendor and dependency folders. Lines marked `pq-self-check-ignore` are skipped, and each one is counted and listed in the report with its `file:line`. Each report ends with a list of what the self-check cannot detect.

Our own result is saved in [`docs/pq-self-check-report.md`](docs/pq-self-check-report.md) and [`docs/pq-self-check-report.json`](docs/pq-self-check-report.json). The saved report was generated with `--trust-repo` on this repository and states that runtime mode. It describes its parent commit, which contains the tool. To regenerate it from that commit, run `node scripts/pq-self-check.mjs . --trust-repo --parent-commit-report --out docs/pq-self-check-report.json` and repeat with `docs/pq-self-check-report.md`. The runtime checks use the public SolPQ compatibility vectors, MIT licensed; see [`sdk/test/vectors/NOTICE-solpq.md`](sdk/test/vectors/NOTICE-solpq.md). Developer-reviewed, not independently audited.

## Zero Admin Keys / Non-Custodial Verification

The program has **no global administrator, no hardcoded privileged key, and no hidden instruction**. Every key that can act on a vault is chosen by that vault's owner at initialization and stored inside that vault's own PDA.

Check it yourself in [`program/src/lib.rs`](program/src/lib.rs):

1. **The dispatch table is closed (lines 480-505).** `process_instruction` accepts exactly ten instruction discriminators (`0x00` to `0x09`): InitializeVault, DelegateExecuteCpi, RootAction, WatchtowerFreeze, HeartbeatCheckIn, DuressTrigger, HeirRecover, InitCashNote, RedeemCashNote, DelegateTransferSol. Any other discriminator returns `InvalidInstruction` (line 503).
2. **The owner's root is set by the owner (line 606).** At initialization the vault stores the `l_root_commitment`: the Merkle root of the owner's offline WOTS+ keys, supplied in the init instruction. No other key is compiled into the program.
3. **Privileged changes require that root (lines 937 and 951).** `ix_root_action` loads the vault's own `l_root_commitment` and verifies the WOTS+ Merkle signature against it. The signed digest is domain-separated by `"QS-PV-v1"`, chain id, program id, vault PDA, root nonce, action tag and payload, and nonces and leaf indices are strictly monotonic, so signatures cannot be replayed or reused across vaults.
4. **Only the root can unfreeze or change policy.** Freeze, unfreeze, watchtower rotation, policy changes and root rotation are all `RootAction` variants that pass the check in step 3.
5. **The watchtower can only pause (lines 1175-1200).** `ix_watchtower_freeze` requires the signer to equal the vault's stored watchtower (line 1194) and only sets `STATUS_FROZEN` (line 1199). It has no code path that moves funds or unfreezes.
6. **The delegate is bounded (lines 684 and 1577-1578).** Delegate spends must be signed by the vault's stored delegate and are checked against the per-transaction and rolling epoch caps. A frozen vault rejects delegate spends (ATK-12).
7. **No hardcoded addresses.** The only program addresses in the source are the public SPL Token and Token-2022 program IDs (lines 27-30).

> [!IMPORTANT]
> **The Solana mainnet deployment [`4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR`](https://explorer.solana.com/address/4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR) is permanently immutable (`Authority: none`).** The caveat below applies only to the devnet deployment.
>
> **Honest caveat, stated plainly: the Rust source code contains zero admin keys and zero backdoors, but the devnet deployment itself is still upgradeable.** The program account is owned by `BPFLoaderUpgradeab1e11111111111111111111111`, and its ProgramData account currently has an upgrade authority set. Whoever holds that authority could deploy different bytecode. You can check this on-chain:
>
> ```bash
> solana program show kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub --url devnet
> ```
>
> Once the upgrade authority is revoked (`solana program set-upgrade-authority --final`), the "Authority" field reads `none` and the bytecode becomes immutable. Until then, the zero-admin-key guarantee applies to the published bytecode verified below, not to future upgrades.

## Verify it in one command

```bash
git clone https://github.com/Nagesy7/qubitstead-policy-vault
cd qubitstead-policy-vault
./verify.sh
```

`verify.sh` runs four gates and exits non-zero if any fails:

| Gate | What it checks |
|---|---|
| 1. Reproducible build and binary parity | Builds `program/` with `cargo-build-sbf --arch v3` and checks that the SHA-256 of the result equals `c9b56290...9e20`. Optionally, `CHECK_MAINNET=1 ./verify.sh` dumps the live mainnet program, compares its hash, and checks that its upgrade authority is `none`; `CHECK_DEVNET=1 ./verify.sh` does the same dump comparison on devnet. |
| 2. Mollusk adversarial suite (`tests/`) | ATK-01..14 and ATK-16..20 must be rejected, and CTL-01..06 must pass, including Cash Note redemption. The suite builds `tests/mock-cpi`, a test-only mock SPL Token / reentrancy target. ATK-15 (QS-Policy canonical encoding) is covered in gate 3. |
| 3. QS-Policy v1 codec (`dsl/`) | Strict text/binary bijection plus 16 spoof and non-canonical vectors rejected. |
| 4. Lean 4 proofs (`formal-proofs/PolicyVault.lean`) | 7 top-level theorems, 0 `sorry`, standard axioms only. |

All build output goes to a temporary directory outside the repository (override with `PV_BUILD_DIR`), and any generated program keypair file is deleted immediately.

Check file integrity against [CHECKSUMS.sha256](CHECKSUMS.sha256):

```bash
sha256sum -c CHECKSUMS.sha256
```

### Requirements

- Agave / Solana `cargo-build-sbf` 4.5.0 with platform-tools v1.57 (other versions may produce a different binary hash)
- Rust stable with edition 2024 support (1.95 used here) for the Mollusk host tests
- Node.js 20+ for the QS-Policy tests
- Lean 4 (`lean` on `PATH` or via `elan`) for the proofs

### Compare against mainnet by hand

```bash
solana program dump 4TkF89QmsxWDSZgXp3r7K1hu43utKCVeVhJEMAsYrctR onchain-mainnet.so --url mainnet-beta
sha256sum onchain-mainnet.so
# expect c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20
```

### Compare against devnet by hand

```bash
solana program dump kh9YtB1Ff5cVVyBVy3UZeNN49DP5uaA3FGtUrEPNJub onchain.so --url devnet
sha256sum onchain.so
# expect c9b5629017931a1e73a23047034d964b377884af7a6b4acc7fca68b6fda49e20
```

## Repository layout

| Path | Contents |
|---|---|
| [`program/`](program/src/lib.rs) | On-chain sBPF program (Rust, pinocchio) |
| [`tests/`](tests/tests/adversarial.rs) | Mollusk SVM adversarial + control suite |
| [`tests/mock-cpi/`](tests/mock-cpi/src/lib.rs) | Test-only mock CPI target (not deployed) |
| [`formal-proofs/PolicyVault.lean`](formal-proofs/PolicyVault.lean) | Lean 4 proofs of the guardrail invariants |
| [`dsl/qs-policy.mjs`](dsl/qs-policy.mjs) | QS-Policy v1 canonical bijective codec |
| [`sdk/solana-v2-decoder.mjs`](sdk/solana-v2-decoder.mjs) | Zero-dependency Solana Legacy/v0/v1/V2 wire decoder (`decodeSolanaTransaction`) |
| [`sdk/v3.mjs`](sdk/v3.mjs) | SDK 1.7.0 immutable Mainnet v3 constants, PDAs, and instruction builders for opcodes 0x0f–0x21 (developer-reviewed, not independently audited) |
| [`sdk/pq-messaging.mjs`](sdk/pq-messaging.mjs) | SDK 1.8.0 crypto-agile encrypted messages and dead drops (developer-reviewed, not independently audited) |
| [`sdk/pq-expansion-core.mjs`](sdk/pq-expansion-core.mjs) | SDK 1.8.0 crypto-agile agent messages, sealed-bid auctions, capsules, and deployment manifests (developer-reviewed, not independently audited) |
| [`sdk/bin/qubitstead-vault.mjs`](sdk/bin/qubitstead-vault.mjs) | SDK 1.8.0 CLI, including the verify-deploy CI gate (developer-reviewed, not independently audited) |
| [`sdk/tlock-drand.mjs`](sdk/tlock-drand.mjs) | SDK classical drand Quicknet timelock encryption (developer-reviewed, not independently audited) |
| [`sdk/chain-verify.mjs`](sdk/chain-verify.mjs) | SDK read-only Solana program and chain verification (developer-reviewed, not independently audited) |
| [`sdk/webauthn-prf.mjs`](sdk/webauthn-prf.mjs) | SDK WebAuthn PRF key wrapping (developer-reviewed, not independently audited) |
| [`sdk/mcp-server.mjs`](sdk/mcp-server.mjs) | SDK zero-custody MCP server (developer-reviewed, not independently audited) |
| [`formal-proofs/PolicyVaultV3.lean`](formal-proofs/PolicyVaultV3.lean) | Lean 4 proofs for selected Policy-Vault v3 invariants, checked against the public subset (developer-reviewed, not independently audited) |
| [`dsl/qs-policy.test.mjs`](dsl/qs-policy.test.mjs) | Bijection + ATK-15 spoof rejection tests |
| [`verify.sh`](verify.sh) | One-command verification (optional mainnet and devnet dump parity) |
| [`CHECKSUMS.sha256`](CHECKSUMS.sha256) | SHA-256 of every tracked file in this repository |

## Formal proofs

`formal-proofs/PolicyVault.lean` proves seven theorems about a model of the on-chain state transitions:

1. `rolling_window_cap_bound`: accepted delegate spend keeps the rolling two-window total within the epoch cap.
2. `rolling_window_blocks_2x_boundary_burst`: the epoch boundary cannot be straddled to spend twice the cap.
3. `delegate_cannot_escalate_policy`: delegate spends never change the policy fields.
4. `delegate_trace_preserves_policy`: the same holds across any sequence of delegate spends.
5. `frozen_blocks_delegate_preserves_heir_recovery`: in the Lean 4 *model*, freezing blocks the delegate but never blocks heir recovery once the heartbeat has lapsed. This is a property of the v1.2-era model only; the deployed v3 program does **not** provide it (see "Deployed v3 behaviour notes" below).
6. `root_action_leaf_strictly_monotonic`: an accepted root action strictly advances the minimum leaf index.
7. `same_root_trace_leaf_strictly_increasing`: leaf indices strictly increase across a trace of accepted actions under the same root.

## Deployed v3 behaviour notes

These notes correct earlier documentation so it matches the deployed Policy-Vault v3 bytecode. They come from a developer review of the automated FYEO AI scan (an automated scan, not an independent audit). The mainnet program cannot be changed, so these are documentation clarifications plus SDK-side guardrails.

- **Frozen vaults block heir claims until unfrozen (FYEO #1, #6).** Both heir-claim steps, `ix_initiate_heir_claim` (`0x1a`) and `ix_finalize_heir_claim` (`0x1c`), require `STATUS_ACTIVE` and return `ERR_FROZEN` otherwise. A freeze by the cancel-only guardian (`0x21`) or the kill switch (`0x11`) therefore pauses heir recovery until the vault is unfrozen through the kill-tree unfreeze path (`0x17`). Keep the kill/unfreeze key available, and do not rely on heir recovery while a vault is frozen.
- **The `9,000`-slot velocity cap is a tumbling window, not a rolling window (FYEO #10, #11).** `check_and_update_velocity` resets its counters only once `current_slot >= win_start + 9,000`. Because the window resets as a whole, spends near the end of one window and the start of the next can total up to twice the per-window cap within a span shorter than `9,000` slots. The same applies to the v2.2 program variant. Size per-window caps with that boundary burst in mind.
- **Not every outflow path is velocity-checked (FYEO #3, #9, #16, #20).** The per-transaction ceiling and the velocity window are enforced on the paths that call them (for example batch-leaf execution `0x13`, SOL voucher redemption `0x16`, and WSOL-input swaps `0x1d`). The large-withdrawal queue/execute path (`0x20`), the token voucher claim (`0x1e`), and non-WSOL swap inputs are bounded by their own PQ authorization, timelock, nonce and voucher-leaf checks instead, and `0x1e` does not check an expiry slot. Treat voucher amounts and large-withdrawal amounts as limited by the signer that authorizes them.
- **Jupiter swaps accept `min_out_net = 0` on-chain (FYEO #13).** The program checks `net_received >= min_out_net` and binds `route_hash`, but it does not require a positive minimum and does not bind the Jupiter CPI remaining-account list to the signature. SDK `1.6.2` refuses to build or sign a `0x1d` swap unless `min_out_net > 0`, and callers should verify the remaining accounts client-side.
- **Heir keys must be XMSS-WOTS+.** A Falcon-512 or ML-DSA-44 heir cannot claim on deployed v3. Stateful XMSS-WOTS+ heir leaves must never sign twice (FYEO #7, #15). SDK `1.10.1` and later accept only XMSS-WOTS+ heir keys and require an explicit opt-in. Earlier SDK versions defaulted to Falcon-512.
- **Token-2022 mint filter scope (FYEO #21).** `validate_mint_safe` rejects the `PermanentDelegate` (12) and `TransferHook` (14) extensions. It does not reject a mint freeze authority or other extensions such as `TransferFeeConfig` or `DefaultAccountState`; only use mints you trust.

## Threat Model / Honest Scope

| Claim | Scope |
|---|---|
| Zero admin keys / zero backdoors | Applies to the published Rust source and the bytecode with SHA-256 `c9b56290...9e20`. The **mainnet** deployment is permanently immutable (upgrade authority `none`). The **devnet** deployment is still upgradeable until its upgrade authority is revoked (see the caveat above). |
| Delegate limits | Enforced on-chain for delegate instructions only. The owner's offline root can always change policy. |
| Post-quantum | The owner's root actions and cash-note redemptions use hash-based WOTS+ signatures. Delegate, watchtower and Solana transaction signatures are ordinary Ed25519 and are **not** post-quantum. |
| Formal proofs | The Lean 4 theorems prove properties of a model of the state transitions, not of the compiled sBPF bytecode. |
| Audit status | Developer-reviewed, **not independently audited**. The post-quantum constructions are novel. |

## License

MIT. See [LICENSE](LICENSE).

---
QubitStead is an experiment. Developer-reviewed, not independently audited.

## Formal Verification (Lean 4)

- **File:** [`formal-proofs/lean4/PolicyVaultV3Invariants.lean`](formal-proofs/lean4/PolicyVaultV3Invariants.lean) (`lakefile.toml`, `lean-toolchain`)
- **Result:** **8/8 core theorems PASS (`0 sorry`)**, verified with `#print axioms` showing only standard Lean 4 axioms (`propext`, `Classical.choice`, `Quot.sound`).
- **Scope:** Checked against the public subset. Models the state-machine rules and `0x0f` wire codec invariants of Policy-Vault v3 (spending caps, emergency XMSS-WOTS+ freeze, rent floor & lamport conservation, and `0x0f` codec injectivity). Formal specs model the rules in `lib.rs`, not the compiled sBPF binary or cryptographic signature math — they complement runtime tests and differential fuzzing.
- **Reproduce locally:** `cd formal-proofs/lean4 && lake build`

## Differential Fuzzing

- **File:** [`tests/diff-fuzz.mjs`](tests/diff-fuzz.mjs) — standalone, zero-dependency, deterministic (fixed PRNG seed), no network calls.
- **Result:** **2,784/2,784 cases PASS** across 4 suites:
  1. Falcon-512 `0x39` (666 B) differential fuzz vs. the reference verifier: 1,000 cases (includes the 667 B trailing-zero malleability check).
  2. Policy-Vault `0x0f`/`0x15` instruction encoders + Token-2022 TLV parser: 1,000 cases (fail-closed).
  3. Off-chain codecs: strict raw-UTF-8 JSON guard (duplicate keys, integers > 2^53-1), passkey-wrapped PQ key envelopes, and cold-signer Falcon-512 envelopes: 500 cases.
  4. Prime-boundary (Falcon-512 `q=12289`, ML-DSA-44 `q=8380417`, u64 edges) + Riemann zeta-zero low-discrepancy fuzz of the `0x0f` wire codec and the Solana V2 wire decoder: 284 cases.
- **Dependencies:** only relative repo files — [`sdk/solana-v2-decoder.mjs`](sdk/solana-v2-decoder.mjs) and the vendored copies in [`tests/vendor/`](tests/vendor/) (`falcon512-browser.bundle.mjs`, `v3-vault-onboarding.mjs`, `pq-passkey-gate.mjs`, `cold-signer-core.mjs`, snapshots taken from qubitstead.com before Mainnet v3 creation was paused there; `v3-vault-onboarding.mjs` and `cold-signer-core.mjs` are kept only as test fixtures and still use Falcon-512, which cannot sign on deployed v3).
- **Scope:** Differential fuzzing exercises the JavaScript reference decoders/encoders and off-chain codecs; it complements, and does not replace, the Lean 4 model proofs or the Mollusk SVM tests.
- **Reproduce locally:** `node tests/diff-fuzz.mjs` (Node.js 18+)
