/**
 * QubitStead Policy-Vault v3 (G23Mrtrf...) 1-Click Onboarding Builder
 * Byte-for-byte wire encoder for:
 *   - 0x0f (IX_INIT_V22): 119 bytes total (opcode 1 B + 118 B payload)
 *   - 0x15 (IX_INIT_TOMBSTONE): 1 byte ([0x15])
 *
 * Matches the Policy-Vault v3 program source (program/src/lib.rs)
 */

export const POLICY_VAULT_V3_MAINNET = 'G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa';
export const POLICY_VAULT_V3_DEVNET = 'HqtpsuE5y5VudyHSP7m2qCcLBv5bs4xDZ3Eagn3CG1GP';
export const VAULT_STATE_LEN = 480;
export const TOMB_STATE_LEN = 80;
export const VELOCITY_WINDOW_SLOTS = 9_000; // ~1 hour rolling window
export const LAMPORTS_PER_SOL = 1_000_000_000n;

export const IX_INIT_V22 = 0x0f;
export const IX_INIT_TOMBSTONE = 0x15;

export const VERIFIER_FALCON512_8SQ = 0;
export const VERIFIER_MLDSA44 = 1;
export const VERIFIER_WOTS16_SHA256 = 2;

export const V3_VAULT_PRESETS = Object.freeze({
  personal: Object.freeze({
    id: 'personal',
    name: 'Personal Quantum Vault',
    description: 'Daily-use post-quantum SOL & token vault with a 1.0 SOL per-tx cap and 5.0 SOL rolling-hour cap.',
    primaryVid: VERIFIER_FALCON512_8SQ,
    killVid: VERIFIER_WOTS16_SHA256,
    perTxCapLamports: 1_000_000_000n,      // 1.0 SOL
    maxWinOps: 10,
    maxWinLamports: 5_000_000_000n,        // 5.0 SOL / ~1h window
  }),
  agent: Object.freeze({
    id: 'agent',
    name: 'AI Agent Spending-Cap Wallet',
    description: 'Tightly bounded autonomous agent vault: 0.1 SOL per-tx cap, max 5 ops and 0.5 SOL per rolling hour.',
    primaryVid: VERIFIER_FALCON512_8SQ,
    killVid: VERIFIER_WOTS16_SHA256,
    perTxCapLamports: 100_000_000n,        // 0.1 SOL
    maxWinOps: 5,
    maxWinLamports: 500_000_000n,          // 0.5 SOL / ~1h window
  }),
});

function isZero32(b) {
  let acc = 0;
  for (let i = 0; i < 32; i++) acc |= b[i];
  return acc === 0;
}

function eq32(a, b) {
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function writeU64LE(buf, offset, valueBigInt) {
  let v = BigInt(valueBigInt);
  if (v < 0n || v > 0xffffffffffffffffn) throw new Error('u64 out of range.');
  for (let i = 0; i < 8; i++) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function writeU32LE(buf, offset, value) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error('u32 out of range.');
  buf[offset] = n & 0xff;
  buf[offset + 1] = (n >>> 8) & 0xff;
  buf[offset + 2] = (n >>> 16) & 0xff;
  buf[offset + 3] = (n >>> 24) & 0xff;
}

/**
 * Build the exact 119-byte 0x0f (IX_INIT_V22) instruction data for Policy-Vault v3.
 * Layout:
 *   [0]      0x0f opcode
 *   [1]      primary_vid (0=Falcon-512, 1=ML-DSA-44, 2=XMSS-64)
 *   [2]      kill_vid (must be 2 = VERIFIER_WOTS16_SHA256)
 *   [3..35]  primary_pkh (32 B)
 *   [35..67] kill_root (32 B, non-zero, != voucher_root)
 *   [67..99] voucher_root (32 B, != kill_root)
 *   [99..107] per_tx_cap (u64 LE)
 *   [107..111] max_win_ops (u32 LE)
 *   [111..119] max_win_lamports (u64 LE)
 */
export function buildInitVaultV3InstructionData({
  primaryVid = VERIFIER_FALCON512_8SQ,
  killVid = VERIFIER_WOTS16_SHA256,
  primaryPkh,
  killRoot,
  voucherRoot,
  perTxCapLamports,
  maxWinOps,
  maxWinLamports,
}) {
  if (primaryVid !== 0 && primaryVid !== 1 && primaryVid !== 2) {
    throw new Error(`Invalid primaryVid ${primaryVid} (must be 0, 1, or 2).`);
  }
  if (killVid !== VERIFIER_WOTS16_SHA256) {
    throw new Error('killVid must be VERIFIER_WOTS16_SHA256 (2) per on-chain ERR_KILL_MUST_BE_HASH.');
  }
  for (const [label, arr] of [['primaryPkh', primaryPkh], ['killRoot', killRoot], ['voucherRoot', voucherRoot]]) {
    if (!(arr instanceof Uint8Array) || arr.length !== 32) {
      throw new Error(`${label} must be a 32-byte Uint8Array.`);
    }
  }
  if (isZero32(primaryPkh)) throw new Error('primaryPkh cannot be all-zero.');
  if (isZero32(killRoot)) throw new Error('killRoot cannot be all-zero (ERR_BAD_AUTHORITY).');
  if (eq32(killRoot, voucherRoot)) throw new Error('killRoot and voucherRoot must be distinct (ERR_BAD_AUTHORITY).');

  const cap = BigInt(perTxCapLamports);
  const winCap = BigInt(maxWinLamports);
  if (cap <= 0n || winCap <= 0n) throw new Error('Spending caps must be > 0 lamports.');
  if (cap > winCap) throw new Error('perTxCapLamports cannot exceed maxWinLamports.');
  if (!Number.isInteger(maxWinOps) || maxWinOps <= 0) throw new Error('maxWinOps must be a positive integer.');

  const out = new Uint8Array(119);
  out[0] = IX_INIT_V22;
  out[1] = primaryVid;
  out[2] = killVid;
  out.set(primaryPkh, 3);
  out.set(killRoot, 35);
  out.set(voucherRoot, 67);
  writeU64LE(out, 99, cap);
  writeU32LE(out, 107, maxWinOps);
  writeU64LE(out, 111, winCap);
  return out;
}

/**
 * Build the 1-byte 0x15 (IX_INIT_TOMBSTONE) instruction data.
 */
export function buildInitTombstoneInstructionData() {
  return new Uint8Array([IX_INIT_TOMBSTONE]);
}

/**
 * Generate a complete 1-click preset plan (0x0f + 0x15 instruction bytes + metadata)
 * ready for wallet broadcast or offline signing.
 */
export function buildPresetVaultPlan({
  presetId = 'personal',
  network = 'mainnet-beta',
  primaryPkh,
  killRoot,
  voucherRoot,
}) {
  const preset = V3_VAULT_PRESETS[presetId];
  if (!preset) throw new Error(`Unknown preset "${presetId}".`);
  const programId = network === 'devnet' ? POLICY_VAULT_V3_DEVNET : POLICY_VAULT_V3_MAINNET;
  const initVaultData = buildInitVaultV3InstructionData({
    primaryVid: preset.primaryVid,
    killVid: preset.killVid,
    primaryPkh,
    killRoot,
    voucherRoot,
    perTxCapLamports: preset.perTxCapLamports,
    maxWinOps: preset.maxWinOps,
    maxWinLamports: preset.maxWinLamports,
  });
  return {
    programId,
    network,
    immutableMainnet: programId === POLICY_VAULT_V3_MAINNET,
    vaultStateBytes: VAULT_STATE_LEN,
    tombstoneStateBytes: TOMB_STATE_LEN,
    preset,
    initVaultData,
    initTombstoneData: buildInitTombstoneInstructionData(),
  };
}
