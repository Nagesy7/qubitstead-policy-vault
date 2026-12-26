#![no_std]

use core::mem::MaybeUninit;
use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::{Seed, Signer, invoke_signed},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{Sysvar, clock::Clock, rent::Rent},
};

pub const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0u8; 32]);

pinocchio::program_entrypoint!(process_instruction);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
pub const VAULT_MAGIC: &[u8; 8] = b"QS-PV23\0";
pub const VAULT_VERSION: u8 = 23;
pub const VAULT_STATE_LEN: usize = 480;
pub const TOMB_MAGIC: &[u8; 8] = b"QSTOMB22";
pub const TOMB_STATE_LEN: usize = 80;

pub const MIN_ROTATION_TIMELOCK_SECS: i64 = 86_400; // 24h mandatory delay
pub const VELOCITY_WINDOW_SLOTS: u64 = 9_000;       // ~1 hour rolling window

pub const STATUS_ACTIVE: u8 = 0;
pub const STATUS_FROZEN: u8 = 1;

// Pluggable Verifier Registry IDs (1 byte + 32-byte pubkey/root hash = 33 B slot)
pub const VERIFIER_FALCON512_8SQ: u8 = 0;
pub const VERIFIER_MLDSA44: u8 = 1;
pub const VERIFIER_WOTS16_SHA256: u8 = 2; // 64-leaf XMSS-WOTS+ Merkle root
pub const VERIFIER_SIMD0759_NATIVE: u8 = 3; // Reserved / fail-closed until SIMD-0759 activates
pub const MAX_ACTIVE_VERIFIER_ID: u8 = 2;
pub const MAX_VERIFIER_ID: u8 = 3;

// XMSS-64 Tree Domain Separation Tags
pub const TREE_PRIMARY: u8 = 0;
pub const TREE_KILL: u8 = 1;
pub const TREE_VOUCHER: u8 = 2;

// Hardcoded immutable PQ verifier program IDs (verified via top-level Instructions Sysvar)
pub const FALCON512_VERIFIER_PROGRAM_ID: Address = Address::new_from_array([
    0x63, 0xb6, 0x47, 0xa1, 0xc2, 0x87, 0x62, 0x6d, 0xfd, 0x5e, 0x21, 0x2d, 0xef, 0xd8, 0xac, 0x57,
    0xd8, 0x04, 0xcb, 0x4f, 0xa9, 0xd6, 0xf8, 0x9a, 0x06, 0xcc, 0xc5, 0x8a, 0x41, 0xa7, 0x12, 0x47,
]);
pub const MLDSA44_VERIFIER_PROGRAM_ID: Address = Address::new_from_array([
    0x5b, 0xe8, 0x6e, 0x26, 0xcc, 0xe3, 0x46, 0x30, 0x40, 0x6c, 0x38, 0xe6, 0x32, 0xdf, 0xdf, 0x64,
    0xd6, 0x85, 0xf2, 0x73, 0x60, 0xaf, 0x63, 0xf1, 0x42, 0xdf, 0x34, 0x4a, 0x76, 0x7e, 0xe0, 0x77,
]);
pub const FALCON512_PK_LEN: usize = 897;
pub const FALCON512_VERIFY_DISC: [u8; 8] = *b"FAL512V\x01";
pub const MLDSA44_VERIFY_DISC: [u8; 8] = [0x85, 0xa1, 0x8d, 0x30, 0x78, 0xc6, 0x58, 0x96];
pub const MLDSA44_SIG_LEN: usize = 2420;
pub const MLDSA44_VERIFY_IX_LEN: usize = 8 + 32 + MLDSA44_SIG_LEN; // 2460 B

// Tweaked n=16, w=16 SHA-256 WOTS+ (35 chains, 560 B sig) + Depth-6 XMSS-64 auth path (192 B)
pub const WOTS_N: usize = 16;
pub const WOTS_MSG_CHAINS: usize = 32;
pub const WOTS_CSUM_CHAINS: usize = 3;
pub const WOTS_CHAINS: usize = WOTS_MSG_CHAINS + WOTS_CSUM_CHAINS; // 35
pub const WOTS_SIG_LEN: usize = WOTS_CHAINS * WOTS_N; // 560 bytes
pub const XMSS_DEPTH: usize = 6; // 64 leaves
pub const XMSS_AUTH_LEN: usize = XMSS_DEPTH * 32; // 192 bytes
pub const XMSS_SIG_LEN: usize = WOTS_SIG_LEN + XMSS_AUTH_LEN; // 752 bytes

// Opcodes (NOTE: Zero close instructions for either Vault or Tombstone!)
pub const IX_INIT_V22: u8 = 0x0f;
pub const IX_PROPOSE_ROTATION: u8 = 0x10;
pub const IX_WOTS_KILL_SWITCH: u8 = 0x11;
pub const IX_BATCH_SEAL: u8 = 0x12;
pub const IX_EXEC_BATCH_LEAF: u8 = 0x13;
pub const IX_EXECUTE_ROTATION: u8 = 0x14;
pub const IX_INIT_TOMBSTONE: u8 = 0x15;
pub const IX_REDEEM_HEIST_VOUCHER: u8 = 0x16;
pub const IX_WOTS_UNFREEZE_RECOVER: u8 = 0x17;
// Play #1: Quantum Cold Stake + Two-Step Heir Recovery
pub const IX_STAKE_ACTION: u8 = 0x18;
pub const IX_CONFIG_HEIR_OR_HEARTBEAT: u8 = 0x19;
pub const IX_INITIATE_HEIR_CLAIM: u8 = 0x1a;
pub const IX_VETO_HEIR_CLAIM: u8 = 0x1b;
pub const IX_FINALIZE_HEIR_CLAIM: u8 = 0x1c;
// Play #4: In-Vault Jupiter Swaps + $QBTSTD Flywheel Fee
pub const IX_PQ_JUPITER_SWAP: u8 = 0x1d;
pub const IX_TOKEN_VOUCHER_CLAIM: u8 = 0x1e;
pub const IX_CONFIG_GUARDIAN: u8 = 0x1f;
pub const IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL: u8 = 0x20;
pub const IX_GUARDIAN_CANCEL: u8 = 0x21;

pub const MIN_HEIR_WINDOW_SECS: i64 = 2_592_000;  // 30 days
pub const MAX_HEIR_WINDOW_SECS: i64 = 31_536_000; // 365 days
pub const MIN_HEIR_TIMELOCK_SECS: i64 = 2_592_000;// 30 days
pub const MAX_HEIR_TIMELOCK_SECS: i64 = 7_776_000;// 90 days

pub const MIN_SWAP_FEE_BPS: u16 = 15; // 0.15%
pub const MAX_SWAP_FEE_BPS: u16 = 20; // 0.20%

// Stake11111111111111111111111111111111111111
pub const STAKE_PROGRAM_ID: Address = Address::new_from_array([
    0x06, 0xa1, 0xd8, 0x17, 0x91, 0x37, 0x54, 0x2a, 0x98, 0x34, 0x37, 0xbd, 0xfe, 0x2a, 0x7a, 0xb2,
    0x55, 0x7f, 0x53, 0x5c, 0x8a, 0x78, 0x72, 0x2b, 0x68, 0xa4, 0x9d, 0xc0, 0x00, 0x00, 0x00, 0x00,
]);
// TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
pub const SPL_TOKEN_PROGRAM_ID: Address = Address::new_from_array([
    0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
    0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
]);
// TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb
pub const TOKEN_2022_PROGRAM_ID: Address = Address::new_from_array([
    0x06, 0xdd, 0xf6, 0xe1, 0xee, 0x75, 0x8f, 0xde, 0x18, 0x42, 0x5d, 0xbc, 0xe4, 0x6c, 0xcd, 0xda,
    0xb6, 0x1a, 0xfc, 0x4d, 0x83, 0xb9, 0x0d, 0x27, 0xfe, 0xbd, 0xf9, 0x28, 0xd8, 0xa1, 0x8b, 0xfc,
]);
// So11111111111111111111111111111111111111112 (WSOL)
pub const WSOL_MINT: Address = Address::new_from_array([
    0x06, 0x9b, 0x88, 0x57, 0xfe, 0xab, 0x81, 0x84, 0xfb, 0x68, 0x7f, 0x63, 0x46, 0x18, 0xc0, 0x35,
    0xda, 0xc4, 0x39, 0xdc, 0x1a, 0xeb, 0x3b, 0x55, 0x98, 0xa0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x01,
]);
// JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4
pub const JUPITER_V6_PROGRAM_ID: Address = Address::new_from_array([
    0x04, 0x79, 0xd5, 0x5b, 0xf2, 0x31, 0xc0, 0x6e, 0xee, 0x74, 0xc5, 0x6e, 0xce, 0x68, 0x15, 0x07,
    0xfd, 0xb1, 0xb2, 0xde, 0xa3, 0xf4, 0x8e, 0x51, 0x02, 0xb1, 0xcd, 0xa2, 0x56, 0xbc, 0x13, 0x8f,
]);
// Hardcoded QubitStead Flywheel Fee Destination PDA (74AFGNxvfyuquCYXnN1dqBJeVfjZKfKpFyGZaJyUtbGJ)
pub const QBTSTD_FLYWHEEL_FEE_PDA: Address = Address::new_from_array([
    0x59, 0xf5, 0x51, 0x83, 0xaa, 0x5e, 0xe1, 0x7d, 0x44, 0x9f, 0x40, 0x39, 0xb7, 0x9f, 0x07, 0xd5,
    0xaa, 0x8f, 0xed, 0x3b, 0x43, 0x5c, 0xb7, 0xfb, 0x05, 0x05, 0xfe, 0x8e, 0xf0, 0x1d, 0x1e, 0xa7,
]);

// Solana Instructions Sysvar Address: Sysvar1nstructions1111111111111111111111111
pub const SYSVAR_INSTRUCTIONS_ID: Address = Address::new_from_array([
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0x7b, 0xd1, 0x66, 0x35, 0xda, 0xd4, 0x04, 0x55, 0xfd, 0xc2, 0xc0,
    0xc1, 0x24, 0xc6, 0x8f, 0x21, 0x56, 0x75, 0xa5, 0xdb, 0xba, 0xcb, 0x5f, 0x08, 0x00, 0x00, 0x00,
]);

// Custom Errors
pub const ERR_INVALID_STATE: u32 = 100;
pub const ERR_FROZEN: u32 = 101;
pub const ERR_INVALID_VERIFIER_ID: u32 = 102;
pub const ERR_KILL_MUST_BE_HASH: u32 = 103;
pub const ERR_BAD_WOTS_SIG: u32 = 104;
pub const ERR_BAD_SYSVAR: u32 = 105;
pub const ERR_NO_SEAL_IN_TX: u32 = 106;
pub const ERR_BATCH_SLOT_MISMATCH: u32 = 107;
pub const ERR_LEAF_ORDER_OR_SPENT: u32 = 108;
pub const ERR_CAP_EXCEEDED: u32 = 109;
pub const ERR_BAD_MERKLE_PROOF: u32 = 110;
pub const ERR_BAD_NONCE: u32 = 111;
pub const ERR_BAD_AUTHORITY: u32 = 112;
pub const ERR_CPI_FORBIDDEN: u32 = 113;
pub const ERR_BATCH_EXPIRED: u32 = 114;
pub const ERR_TIMELOCK_NOT_ELAPSED: u32 = 115;
pub const ERR_NO_PENDING_ROTATION: u32 = 116;
pub const ERR_VERIFIER_NOT_ACTIVE: u32 = 117;
pub const ERR_RENT_FLOOR_VIOLATED: u32 = 118;
pub const ERR_BAD_TOMBSTONE: u32 = 119;
pub const ERR_LEAF_ALREADY_USED: u32 = 120;
pub const ERR_VELOCITY_CAP_EXCEEDED: u32 = 121;
pub const ERR_SELF_TRANSFER: u32 = 122;
pub const ERR_NOT_FROZEN: u32 = 123;
pub const ERR_STAKE_AUTHORIZE_FORBIDDEN: u32 = 124;
pub const ERR_STAKE_POLICY_VIOLATION: u32 = 125;
pub const ERR_BAD_FEE_CONFIG: u32 = 126;
pub const ERR_UNSAFE_TOKEN2022_MINT: u32 = 127;
pub const ERR_FORBIDDEN_REMAINING_ACCOUNT: u32 = 128;
pub const ERR_NATIVE_SOL_DRAIN: u32 = 129;
pub const ERR_ATA_HIJACKED: u32 = 130;
pub const ERR_SLIPPAGE_EXCEEDED: u32 = 131;
pub const ERR_HEIR_NOT_CONFIGURED: u32 = 132;
pub const ERR_INACTIVITY_NOT_ELAPSED: u32 = 133;
pub const ERR_NO_ACTIVE_HEIR_CLAIM: u32 = 134;
pub const ERR_HEIR_CLAIM_ALREADY_ACTIVE: u32 = 135;
pub const ERR_BAD_ROUTE_HASH: u32 = 136;
pub const ERR_FEE_TRANSFER_MISMATCH: u32 = 137;
const VAULT_AUTH_SEED: &[u8] = b"QSVAULTAUTH";
pub const ERR_WD_ALREADY_ACTIVE: u32 = 138;
pub const ERR_NO_PENDING_WD: u32 = 139;
pub const ERR_GUARDIAN_NOT_SET: u32 = 140;
pub const MIN_WD_TIMELOCK_SECS: i64 = 3_600;       // 1 hour
pub const MAX_WD_TIMELOCK_SECS: i64 = 604_800;     // 7 days
pub const DEFAULT_WD_TIMELOCK_SECS: i64 = 86_400;  // 24 hours

// VaultState Offsets (288 bytes total)
const OFF_MAGIC: usize = 0;            // 8
const OFF_VERSION: usize = 8;          // 1
const OFF_STATUS: usize = 9;           // 1
const OFF_PRIMARY_VID: usize = 10;     // 1
const OFF_KILL_VID: usize = 11;        // 1
const OFF_PRIMARY_PKH: usize = 12;     // 32
const OFF_KILL_ROOT: usize = 44;       // 32 (XMSS-64 Merkle root for 0x11 / 0x17)
const OFF_NONCE: usize = 76;           // 8
const OFF_PER_TX_CAP: usize = 84;      // 8
const OFF_BATCH_ROOT: usize = 92;      // 32
const OFF_BATCH_SLOT: usize = 124;     // 8
const OFF_BATCH_REM: usize = 132;      // 8
const OFF_BATCH_MASK: usize = 140;     // 4
const OFF_BATCH_LEAVES: usize = 144;   // 1
const OFF_BATCH_NEXT: usize = 145;     // 1
const OFF_ROTATIONS: usize = 146;      // 2
const OFF_PEND_ACTIVE: usize = 148;    // 1
const OFF_PEND_VID: usize = 149;       // 1
const OFF_PEND_PKH: usize = 150;       // 32
const OFF_PEND_READY_TS: usize = 182;  // 8
const OFF_TOMB_BUMP: usize = 190;      // 1 (canonical PDA bump for ["QSTOMB22", vault])
const OFF_PRIM_XMSS_LEAF: usize = 191; // 1 (per-rotation XMSS-64 leaf index 0..63 when primary_vid==2)
// Gate 3: Velocity Circuit-Breaker (offsets 192..224)
const OFF_WIN_START_SLOT: usize = 192; // 8
const OFF_WIN_OPS: usize = 200;        // 4
const OFF_MAX_WIN_OPS: usize = 204;    // 4
const OFF_WIN_SPENT: usize = 208;      // 8
const OFF_MAX_WIN_LAMPORTS: usize = 216; // 8
// Audit Fixes 1 & 2: Separate Voucher XMSS-64 Root + Pinned Canonical Tombstone PDA (224..288)
const OFF_VOUCHER_ROOT: usize = 224;   // 32 (XMSS-64 Merkle root for 0x16; all-zero = disabled)
const OFF_TOMB_ADDR: usize = 256;      // 32 (canonical PDA: ["QSTOMB22", vault_addr])
// Play #1: Two-Step Heir Recovery State (offsets 288..386, total 400 B)
const OFF_HEIR_VID: usize = 288;          // 1 (validated active verifier != 3)
const OFF_HEIR_ACTIVE: usize = 289;       // 1 (0 = none, 1 = claim pending timelock)
const OFF_HEIR_PQ_ROOT: usize = 290;      // 32
const OFF_HEIR_KILL_ROOT: usize = 322;    // 32 (optional kill_root rotation on finalize)
const OFF_INACTIVITY_SECS: usize = 354;   // 8 (i64, 30d..=365d)
const OFF_HEIR_TIMELOCK_SECS: usize = 362;// 8 (i64, 30d..=90d)
const OFF_LAST_HEARTBEAT_TS: usize = 370; // 8 (i64)
const OFF_HEIR_READY_TS: usize = 378;     // 8 (i64)
// Pending Large-Withdrawal Timelock Queue + Cancel-Only Guardian (offsets 386..475, total 480 B)
const OFF_GUARDIAN_PUBKEY: usize = 386;   // 32 (Ed25519 cancel-only guardian pubkey; all-zero = disabled)
const OFF_WD_TIMELOCK_SECS: usize = 418;  // 8 (i64, 1h..=7d, default 24h)
const OFF_WD_ACTIVE: usize = 426;         // 1 (0 = none, 1 = pending large withdrawal)
const OFF_WD_DEST: usize = 427;           // 32 (destination pubkey)
const OFF_WD_AMOUNT: usize = 459;         // 8 (u64 lamports)
const OFF_WD_READY_TS: usize = 467;       // 8 (i64 unix_timestamp)

// Gate 1: Non-Closeable Monotonic Tombstone Account Offsets (80 bytes total)
const TOMB_OFF_MAGIC: usize = 0;          // 8 ("QSTOMB22")
const TOMB_OFF_VAULT: usize = 8;          // 32 (bound vault_pda)
const TOMB_OFF_KILL_EPOCH: usize = 40;    // 8 (strictly monotonic u64 for 0x11 / 0x17)
const TOMB_OFF_KILL_BITMAP: usize = 48;   // 8 (irreversible 64-leaf used bitmask for 0x11 / 0x17)
const TOMB_OFF_VOUCHER_EPOCH: usize = 56; // 8 (strictly monotonic u64 for 0x16)
const TOMB_OFF_VOUCHER_BITMAP: usize = 64;// 8 (irreversible 64-leaf used bitmask for 0x16)
const TOMB_OFF_VOUCHER_COUNT: usize = 72; // 8 (total vouchers redeemed)

#[inline(always)]
fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = MaybeUninit::<[u8; 32]>::uninit();
    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    unsafe {
        pinocchio::syscalls::sol_sha256(
            parts.as_ptr() as *const u8,
            parts.len() as u64,
            out.as_mut_ptr() as *mut u8,
        );
        out.assume_init()
    }
    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        let _ = (parts, out);
        unreachable!()
    }
}

#[inline(always)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[inline(always)]
fn is_zero_32(a: &[u8; 32]) -> bool {
    let mut acc: u8 = 0;
    let mut i = 0;
    while i < 32 {
        acc |= a[i];
        i += 1;
    }
    acc == 0
}

#[inline(always)]
fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline(always)]
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline(always)]
fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3],
        b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

#[inline(always)]
fn read_i64_le(b: &[u8], off: usize) -> i64 {
    i64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3],
        b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

#[inline(always)]
fn read_32(b: &[u8], off: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&b[off..off + 32]);
    out
}

#[inline(always)]
fn validate_active_verifier_id(vid: u8) -> Result<(), ProgramError> {
    if vid == VERIFIER_SIMD0759_NATIVE {
        return Err(ProgramError::Custom(ERR_VERIFIER_NOT_ACTIVE));
    }
    if vid > MAX_ACTIVE_VERIFIER_ID {
        return Err(ProgramError::Custom(ERR_INVALID_VERIFIER_ID));
    }
    Ok(())
}

/// Gate 3 helper: Velocity Circuit-Breaker on valid authenticated spends (zero griefing).
fn check_and_update_velocity(st: &mut [u8], current_slot: u64, amount: u64) -> Result<(), ProgramError> {
    let max_ops = read_u32_le(st, OFF_MAX_WIN_OPS);
    let max_lamports = read_u64_le(st, OFF_MAX_WIN_LAMPORTS);
    if max_ops == 0 && max_lamports == 0 {
        return Ok(());
    }
    let mut win_start = read_u64_le(st, OFF_WIN_START_SLOT);
    let mut win_ops = read_u32_le(st, OFF_WIN_OPS);
    let mut win_spent = read_u64_le(st, OFF_WIN_SPENT);

    if win_start == 0 || current_slot >= win_start.saturating_add(VELOCITY_WINDOW_SLOTS) {
        win_start = current_slot;
        win_ops = 0;
        win_spent = 0;
    }

    let next_ops = win_ops.checked_add(1).ok_or(ProgramError::Custom(ERR_VELOCITY_CAP_EXCEEDED))?;
    let next_spent = win_spent.checked_add(amount).ok_or(ProgramError::Custom(ERR_VELOCITY_CAP_EXCEEDED))?;

    if max_ops > 0 && next_ops > max_ops {
        return Err(ProgramError::Custom(ERR_VELOCITY_CAP_EXCEEDED));
    }
    if max_lamports > 0 && next_spent > max_lamports {
        return Err(ProgramError::Custom(ERR_VELOCITY_CAP_EXCEEDED));
    }

    st[OFF_WIN_START_SLOT..OFF_WIN_START_SLOT + 8].copy_from_slice(&win_start.to_le_bytes());
    st[OFF_WIN_OPS..OFF_WIN_OPS + 4].copy_from_slice(&next_ops.to_le_bytes());
    st[OFF_WIN_SPENT..OFF_WIN_SPENT + 8].copy_from_slice(&next_spent.to_le_bytes());
    Ok(())
}

/// Real Depth-6 XMSS-64 + Tweaked n=16, w=16 SHA-256 WOTS+ Verification (560 B sig + 192 B auth path = 752 B).
/// Leaf chain tweak is statically domain-separated by (program_id, vault_key, tree_domain, leaf_index, chain, step),
/// while the signed message binds the mutable monotonic epoch/nonce so all 64 leaves verify against one static root.
fn verify_xmss64_wots16(
    program_id: &[u8; 32],
    vault_key: &[u8; 32],
    tree_domain: u8,
    leaf_index: u8,
    msg_digest_16: &[u8; 16],
    sig_and_auth: &[u8],
    expected_root: &[u8; 32],
) -> bool {
    if leaf_index >= 64 || sig_and_auth.len() != XMSS_SIG_LEN || is_zero_32(expected_root) {
        return false;
    }
    let sig = &sig_and_auth[..WOTS_SIG_LEN];
    let auth_path = &sig_and_auth[WOTS_SIG_LEN..XMSS_SIG_LEN];

    let mut digits = [0u8; WOTS_CHAINS];
    let mut csum: u16 = 0;
    let mut i = 0;
    while i < 16 {
        let hi = (msg_digest_16[i] >> 4) & 0x0f;
        let lo = msg_digest_16[i] & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (15 - hi as u16) + (15 - lo as u16);
        i += 1;
    }
    digits[32] = ((csum >> 8) & 0x0f) as u8;
    digits[33] = ((csum >> 4) & 0x0f) as u8;
    digits[34] = (csum & 0x0f) as u8;

    let mut tips = [0u8; WOTS_SIG_LEN];
    let mut c = 0;
    while c < WOTS_CHAINS {
        let mut cur = [0u8; WOTS_N];
        let base = c * WOTS_N;
        cur.copy_from_slice(&sig[base..base + WOTS_N]);
        let mut step = digits[c];
        while step < 15 {
            let meta = [tree_domain, leaf_index, c as u8, step];
            let h = sha256(&[b"QS-WOTS22", program_id, vault_key, &meta, &cur]);
            cur.copy_from_slice(&h[..WOTS_N]);
            step += 1;
        }
        tips[base..base + WOTS_N].copy_from_slice(&cur);
        c += 1;
    }

    let mut node = sha256(&[b"QS-WOTSPK22", program_id, vault_key, &[tree_domain, leaf_index], &tips]);
    let mut pos = leaf_index as usize;
    let mut lvl = 0usize;
    while lvl < XMSS_DEPTH {
        let sib = &auth_path[lvl * 32..(lvl + 1) * 32];
        let lmeta = [tree_domain, lvl as u8];
        node = if (pos & 1) == 0 {
            sha256(&[b"QS-XMSS22", program_id, vault_key, &lmeta, &node, sib])
        } else {
            sha256(&[b"QS-XMSS22", program_id, vault_key, &lmeta, sib, &node])
        };
        pos >>= 1;
        lvl += 1;
    }

    ct_eq_32(&node, expected_root)
}

fn parse_sysvar_ix<'a>(
    data: &'a [u8],
    ix_index: usize,
) -> Result<(&'a [u8], &'a [u8], usize, &'a [u8]), ProgramError> {
    let mut off = read_u16_le(data, 2 + ix_index * 2) as usize;
    if off + 2 > data.len() {
        return Err(ProgramError::Custom(ERR_BAD_SYSVAR));
    }
    let num_accounts = read_u16_le(data, off) as usize;
    off += 2;
    let accounts_start = off;
    let accounts_bytes = num_accounts.checked_mul(33).ok_or(ProgramError::Custom(ERR_BAD_SYSVAR))?;
    off = off.checked_add(accounts_bytes).ok_or(ProgramError::Custom(ERR_BAD_SYSVAR))?;
    if off + 34 > data.len() {
        return Err(ProgramError::Custom(ERR_BAD_SYSVAR));
    }
    let ix_prog_id = &data[off..off + 32];
    off += 32;
    let ix_data_len = read_u16_le(data, off) as usize;
    off += 2;
    if off + ix_data_len > data.len() {
        return Err(ProgramError::Custom(ERR_BAD_SYSVAR));
    }
    let ix_data = &data[off..off + ix_data_len];
    let acc0_key = if num_accounts >= 1 {
        &data[accounts_start + 1..accounts_start + 33]
    } else {
        &[]
    };
    Ok((ix_prog_id, acc0_key, num_accounts, ix_data))
}

fn verify_top_level_ix(
    sysvar_ixs: &AccountView,
    program_id: &Address,
    expected_opcode: u8,
) -> Result<(usize, usize), ProgramError> {
    if sysvar_ixs.address() != &SYSVAR_INSTRUCTIONS_ID {
        return Err(ProgramError::Custom(ERR_BAD_SYSVAR));
    }
    let data = sysvar_ixs.try_borrow()?;
    if data.len() < 4 {
        return Err(ProgramError::Custom(ERR_BAD_SYSVAR));
    }
    let num_ixs = read_u16_le(&data, 0) as usize;
    let current_ix = read_u16_le(&data, data.len() - 2) as usize;
    if num_ixs == 0 || current_ix >= num_ixs || data.len() < 2 + num_ixs * 2 + 2 {
        return Err(ProgramError::Custom(ERR_BAD_SYSVAR));
    }
    let (cur_prog, _acc0, _nacc, cur_data) = parse_sysvar_ix(&data, current_ix)?;
    if cur_prog != program_id.as_ref() || cur_data.is_empty() || cur_data[0] != expected_opcode {
        return Err(ProgramError::Custom(ERR_CPI_FORBIDDEN));
    }
    Ok((num_ixs, current_ix))
}

fn verify_primary_pq_authority(
    program_id: &[u8; 32],
    vid: u8,
    vault_addr: &[u8; 32],
    prim_xmss_leaf: u8,
    expected_pkh: &[u8; 32],
    msg_full: &[u8; 32],
    inline_sig: &[u8],
    sysvar_ixs: &AccountView,
    current_ix: usize,
) -> Result<(), ProgramError> {
    match vid {
        VERIFIER_WOTS16_SHA256 => {
            if prim_xmss_leaf >= 64 {
                return Err(ProgramError::Custom(ERR_LEAF_ALREADY_USED));
            }
            let mut msg16 = [0u8; 16];
            msg16.copy_from_slice(&msg_full[..16]);
            if !verify_xmss64_wots16(
                program_id,
                vault_addr,
                TREE_PRIMARY,
                prim_xmss_leaf,
                &msg16,
                inline_sig,
                expected_pkh,
            ) {
                return Err(ProgramError::Custom(ERR_BAD_WOTS_SIG));
            }
            Ok(())
        }
        VERIFIER_FALCON512_8SQ => {
            let data = sysvar_ixs.try_borrow()?;
            let mut idx = 0usize;
            while idx < current_ix {
                let (ix_prog, _acc0, _nacc, ix_data) = parse_sysvar_ix(&data, idx)?;
                if ix_prog == FALCON512_VERIFIER_PROGRAM_ID.as_ref()
                    && ix_data.len() >= 8 + 32 + FALCON512_PK_LEN + 600
                    && &ix_data[0..8] == &FALCON512_VERIFY_DISC
                {
                    let ix_msg = read_32(ix_data, 8);
                    if ct_eq_32(&ix_msg, msg_full) {
                        let pk_hash = sha256(&[&ix_data[40..40 + FALCON512_PK_LEN]]);
                        if ct_eq_32(&pk_hash, expected_pkh) {
                            return Ok(());
                        }
                    }
                }
                idx += 1;
            }
            Err(ProgramError::Custom(ERR_BAD_AUTHORITY))
        }
        VERIFIER_MLDSA44 => {
            let data = sysvar_ixs.try_borrow()?;
            let mut idx = 0usize;
            while idx < current_ix {
                let (ix_prog, acc0_key, nacc, ix_data) = parse_sysvar_ix(&data, idx)?;
                if ix_prog == MLDSA44_VERIFIER_PROGRAM_ID.as_ref()
                    && nacc >= 1
                    && acc0_key.len() == 32
                    && ix_data.len() == MLDSA44_VERIFY_IX_LEN
                    && &ix_data[0..8] == &MLDSA44_VERIFY_DISC
                {
                    let ix_msg = read_32(ix_data, 8);
                    let acc0_arr = read_32(acc0_key, 0);
                    if ct_eq_32(&ix_msg, msg_full) && ct_eq_32(&acc0_arr, expected_pkh) {
                        return Ok(());
                    }
                }
                idx += 1;
            }
            Err(ProgramError::Custom(ERR_BAD_AUTHORITY))
        }
        VERIFIER_SIMD0759_NATIVE => Err(ProgramError::Custom(ERR_VERIFIER_NOT_ACTIVE)),
        _ => Err(ProgramError::Custom(ERR_INVALID_VERIFIER_ID)),
    }
}

fn verify_same_tx_batch_seal(
    sysvar_ixs: &AccountView,
    program_id: &Address,
    vault_key: &Address,
) -> Result<(), ProgramError> {
    let (_num_ixs, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_EXEC_BATCH_LEAF)?;
    let data = sysvar_ixs.try_borrow()?;
    let mut idx = 0usize;
    while idx < current_ix {
        let (ix_prog_id, acc0_key, num_accounts, ix_data) = parse_sysvar_ix(&data, idx)?;
        if ix_prog_id == program_id.as_ref()
            && num_accounts >= 1
            && !ix_data.is_empty()
            && ix_data[0] == IX_BATCH_SEAL
            && acc0_key == vault_key.as_ref()
        {
            return Ok(());
        }
        idx += 1;
    }
    Err(ProgramError::Custom(ERR_NO_SEAL_IN_TX))
}

#[inline(always)]
fn verify_canonical_tombstone(st: &[u8], tomb_addr: &[u8; 32], vault_addr: &[u8; 32], tb: &[u8]) -> Result<(), ProgramError> {
    let pinned_tomb = read_32(st, OFF_TOMB_ADDR);
    if !ct_eq_32(tomb_addr, &pinned_tomb) {
        return Err(ProgramError::Custom(ERR_BAD_TOMBSTONE));
    }
    if tb.len() < TOMB_STATE_LEN || &tb[TOMB_OFF_MAGIC..TOMB_OFF_MAGIC + 8] != TOMB_MAGIC {
        return Err(ProgramError::Custom(ERR_BAD_TOMBSTONE));
    }
    let tb_vault = read_32(tb, TOMB_OFF_VAULT);
    if !ct_eq_32(&tb_vault, vault_addr) {
        return Err(ProgramError::Custom(ERR_BAD_TOMBSTONE));
    }
    Ok(())
}

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    match instruction_data[0] {
        IX_INIT_V22 => ix_init_v22(program_id, accounts, &instruction_data[1..]),
        IX_PROPOSE_ROTATION => ix_propose_rotation(program_id, accounts, &instruction_data[1..]),
        IX_WOTS_KILL_SWITCH => ix_wots_kill_switch(program_id, accounts, &instruction_data[1..]),
        IX_BATCH_SEAL => ix_batch_seal(program_id, accounts, &instruction_data[1..]),
        IX_EXEC_BATCH_LEAF => ix_exec_batch_leaf(program_id, accounts, &instruction_data[1..]),
        IX_EXECUTE_ROTATION => ix_execute_rotation(program_id, accounts, &instruction_data[1..]),
        IX_INIT_TOMBSTONE => ix_init_tombstone(program_id, accounts, &instruction_data[1..]),
        IX_REDEEM_HEIST_VOUCHER => ix_redeem_heist_voucher(program_id, accounts, &instruction_data[1..]),
        IX_WOTS_UNFREEZE_RECOVER => ix_wots_unfreeze_recover(program_id, accounts, &instruction_data[1..]),
        IX_STAKE_ACTION => ix_stake_action(program_id, accounts, &instruction_data[1..]),
        IX_CONFIG_HEIR_OR_HEARTBEAT => ix_config_heir_or_heartbeat(program_id, accounts, &instruction_data[1..]),
        IX_INITIATE_HEIR_CLAIM => ix_initiate_heir_claim(program_id, accounts, &instruction_data[1..]),
        IX_VETO_HEIR_CLAIM => ix_veto_heir_claim(program_id, accounts, &instruction_data[1..]),
        IX_FINALIZE_HEIR_CLAIM => ix_finalize_heir_claim(program_id, accounts, &instruction_data[1..]),
        IX_PQ_JUPITER_SWAP => ix_pq_jupiter_swap(program_id, accounts, &instruction_data[1..]),
        IX_TOKEN_VOUCHER_CLAIM => ix_token_voucher_claim(program_id, accounts, &instruction_data[1..]),
        IX_CONFIG_GUARDIAN => ix_config_guardian(program_id, accounts, &instruction_data[1..]),
        IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL => ix_queue_or_exec_large_withdrawal(program_id, accounts, &instruction_data[1..]),
        IX_GUARDIAN_CANCEL => ix_guardian_cancel(program_id, accounts, &instruction_data[1..]),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// 0x0f: Initialize Policy-Vault v2.2 state in-place (288 B fixed account).
/// Data: primary_vid(1) | kill_vid(1) | primary_pkh(32) | kill_root(32) | voucher_root(32) | per_tx_cap(8) | max_win_ops(4) | max_win_lamports(8) = 118 B
#[inline(always)]
fn clear_pending_wd(st: &mut [u8]) {
    st[OFF_WD_ACTIVE] = 0;
    st[OFF_WD_DEST..OFF_WD_DEST + 32].fill(0);
    st[OFF_WD_AMOUNT..OFF_WD_AMOUNT + 8].fill(0);
    st[OFF_WD_READY_TS..OFF_WD_READY_TS + 8].fill(0);
}

fn ix_init_v22(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.is_empty() || data.len() != 118 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, _rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let rent = Rent::get()?;
    if vault.lamports() < rent.try_minimum_balance(VAULT_STATE_LEN)? {
        return Err(ProgramError::Custom(ERR_RENT_FLOOR_VIOLATED));
    }
    let primary_vid = data[0];
    let kill_vid = data[1];
    validate_active_verifier_id(primary_vid)?;
    if kill_vid != VERIFIER_WOTS16_SHA256 {
        return Err(ProgramError::Custom(ERR_KILL_MUST_BE_HASH));
    }
    let kill_root = read_32(data, 34);
    let voucher_root = read_32(data, 66);
    if is_zero_32(&kill_root) || ct_eq_32(&kill_root, &voucher_root) {
        return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
    }

    // Derive and pin canonical Tombstone PDA + bump: ["QSTOMB22", vault_addr]
    let (tomb_pda, tomb_bump) = Address::find_program_address(&[TOMB_MAGIC, vault.address().as_ref()], program_id);

    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN {
        return Err(ProgramError::AccountDataTooSmall);
    }
    if &st[OFF_MAGIC..OFF_MAGIC + 8] == VAULT_MAGIC {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    st[..VAULT_STATE_LEN].fill(0);
    st[OFF_MAGIC..OFF_MAGIC + 8].copy_from_slice(VAULT_MAGIC);
    st[OFF_VERSION] = VAULT_VERSION;
    st[OFF_STATUS] = STATUS_ACTIVE;
    st[OFF_PRIMARY_VID] = primary_vid;
    st[OFF_KILL_VID] = kill_vid;
    st[OFF_PRIMARY_PKH..OFF_PRIMARY_PKH + 32].copy_from_slice(&data[2..34]);
    st[OFF_KILL_ROOT..OFF_KILL_ROOT + 32].copy_from_slice(&kill_root);
    st[OFF_VOUCHER_ROOT..OFF_VOUCHER_ROOT + 32].copy_from_slice(&voucher_root);
    st[OFF_PER_TX_CAP..OFF_PER_TX_CAP + 8].copy_from_slice(&data[98..106]);
    st[OFF_MAX_WIN_OPS..OFF_MAX_WIN_OPS + 4].copy_from_slice(&data[106..110]);
    st[OFF_MAX_WIN_LAMPORTS..OFF_MAX_WIN_LAMPORTS + 8].copy_from_slice(&data[110..118]);
    st[OFF_TOMB_ADDR..OFF_TOMB_ADDR + 32].copy_from_slice(tomb_pda.as_ref());
    st[OFF_TOMB_BUMP] = tomb_bump;
    st[OFF_WD_TIMELOCK_SECS..OFF_WD_TIMELOCK_SECS + 8].copy_from_slice(&DEFAULT_WD_TIMELOCK_SECS.to_le_bytes());
    st[OFF_PRIM_XMSS_LEAF] = 0;
    let clock = Clock::get()?;
    st[OFF_LAST_HEARTBEAT_TS..OFF_LAST_HEARTBEAT_TS + 8].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
    Ok(())
}

/// 0x15: Gate 1 — Initialize Canonical Non-Closeable Monotonic Tombstone PDA (80 B).
/// Supports live Solana PDA creation via anti-griefing SystemProgram CPI (Transfer + Allocate + Assign via invoke_signed).
/// Accounts: [0] tombstone PDA (writable), [1] vault (readonly, initialized), [2] payer (signer, writable), [3] system_program (readonly)
fn ix_init_tombstone(program_id: &Address, accounts: &mut [AccountView], _data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let tomb = &mut first[0];
    let vault = &rest[0];
    if !tomb.is_writable() || !vault.owned_by(program_id) {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (pinned_tomb, tomb_bump) = {
        let st = vault.try_borrow()?;
        if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
            return Err(ProgramError::Custom(ERR_INVALID_STATE));
        }
        (read_32(&st, OFF_TOMB_ADDR), st[OFF_TOMB_BUMP])
    };
    if !ct_eq_32(tomb.address().as_array(), &pinned_tomb) {
        return Err(ProgramError::Custom(ERR_BAD_TOMBSTONE));
    }

    let rent = Rent::get()?;
    let min_rent = rent.try_minimum_balance(TOMB_STATE_LEN)?;

    // Live Solana PDA creation path (anti-griefing: handles pre-funded 1-lamport dust PDAs too)
    if !tomb.owned_by(program_id) {
        if rest.len() < 3 {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        let payer = &rest[1];
        let sys_prog = &rest[2];
        if !tomb.owned_by(&SYSTEM_PROGRAM_ID) || sys_prog.address() != &SYSTEM_PROGRAM_ID {
            return Err(ProgramError::IncorrectProgramId);
        }
        if !payer.is_signer() || !payer.is_writable() {
            return Err(ProgramError::MissingRequiredSignature);
        }

        // 1. Top up rent if needed (SystemProgram::Transfer opcode = 2u32)
        let cur_lamports = tomb.lamports();
        if cur_lamports < min_rent {
            let needed = min_rent - cur_lamports;
            let mut xfer_data = [0u8; 12];
            xfer_data[0..4].copy_from_slice(&2u32.to_le_bytes());
            xfer_data[4..12].copy_from_slice(&needed.to_le_bytes());
            let xfer_accs = [
                InstructionAccount::writable_signer(payer.address()),
                InstructionAccount::writable(tomb.address()),
            ];
            let xfer_ix = InstructionView {
                program_id: &SYSTEM_PROGRAM_ID,
                accounts: &xfer_accs,
                data: &xfer_data,
            };
            invoke_signed(&xfer_ix, &[payer, &*tomb], &[])?;
        }

        let bump_seed = [tomb_bump];
        let vault_addr = *vault.address().as_array();
        let seeds = [
            Seed::from(TOMB_MAGIC.as_slice()),
            Seed::from(vault_addr.as_slice()),
            Seed::from(bump_seed.as_slice()),
        ];
        let signer = [Signer::from(&seeds)];

        // 2. Allocate 80 bytes on PDA (SystemProgram::Allocate opcode = 8u32)
        let mut alloc_data = [0u8; 12];
        alloc_data[0..4].copy_from_slice(&8u32.to_le_bytes());
        alloc_data[4..12].copy_from_slice(&(TOMB_STATE_LEN as u64).to_le_bytes());
        let alloc_accs = [InstructionAccount::writable_signer(tomb.address())];
        let alloc_ix = InstructionView {
            program_id: &SYSTEM_PROGRAM_ID,
            accounts: &alloc_accs,
            data: &alloc_data,
        };
        invoke_signed(&alloc_ix, &[&*tomb], &signer)?;

        // 3. Assign PDA owner to program_id (SystemProgram::Assign opcode = 1u32)
        let mut assign_data = [0u8; 36];
        assign_data[0..4].copy_from_slice(&1u32.to_le_bytes());
        assign_data[4..36].copy_from_slice(program_id.as_ref());
        let assign_accs = [InstructionAccount::writable_signer(tomb.address())];
        let assign_ix = InstructionView {
            program_id: &SYSTEM_PROGRAM_ID,
            accounts: &assign_accs,
            data: &assign_data,
        };
        invoke_signed(&assign_ix, &[&*tomb], &signer)?;
    }

    if tomb.lamports() < min_rent {
        return Err(ProgramError::Custom(ERR_RENT_FLOOR_VIOLATED));
    }
    let mut tb = tomb.try_borrow_mut()?;
    if tb.len() < TOMB_STATE_LEN {
        return Err(ProgramError::AccountDataTooSmall);
    }
    if &tb[TOMB_OFF_MAGIC..TOMB_OFF_MAGIC + 8] == TOMB_MAGIC {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    tb[..TOMB_STATE_LEN].fill(0);
    tb[TOMB_OFF_MAGIC..TOMB_OFF_MAGIC + 8].copy_from_slice(TOMB_MAGIC);
    tb[TOMB_OFF_VAULT..TOMB_OFF_VAULT + 32].copy_from_slice(vault.address().as_ref());
    Ok(())
}

/// 0x10: Step 1 of Timelocked Verifier Rotation (33-byte slot proposal, 24h timelock).
fn ix_propose_rotation(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 41 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let sysvar_ixs = &rest[0];
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (_num, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_PROPOSE_ROTATION)?;

    let new_vid = data[0];
    validate_active_verifier_id(new_vid)?;
    let new_pkh = read_32(data, 1);
    if is_zero_32(&new_pkh) {
        return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
    }
    let expected_nonce = read_u64_le(data, 33);
    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();

    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    if st[OFF_STATUS] != STATUS_ACTIVE {
        return Err(ProgramError::Custom(ERR_FROZEN));
    }
    let cur_nonce = read_u64_le(&st, OFF_NONCE);
    if expected_nonce != cur_nonce {
        return Err(ProgramError::Custom(ERR_BAD_NONCE));
    }

    let cur_vid = st[OFF_PRIMARY_VID];
    let cur_pkh = read_32(&st, OFF_PRIMARY_PKH);
    let msg_full = sha256(&[
        b"QBTSTD:ROTATE:v22",
        &prog_addr,
        &vault_addr,
        &cur_nonce.to_le_bytes(),
        &[new_vid],
        &new_pkh,
    ]);
    let prim_leaf = st[OFF_PRIM_XMSS_LEAF];
    verify_primary_pq_authority(
        &prog_addr,
        cur_vid,
        &vault_addr,
        prim_leaf,
        &cur_pkh,
        &msg_full,
        &data[41..],
        sysvar_ixs,
        current_ix,
    )?;
    if cur_vid == VERIFIER_WOTS16_SHA256 {
        st[OFF_PRIM_XMSS_LEAF] = prim_leaf.saturating_add(1);
    }

    let clock = Clock::get()?;
    let ready_ts = clock.unix_timestamp.saturating_add(MIN_ROTATION_TIMELOCK_SECS);
    st[OFF_PEND_ACTIVE] = 1;
    st[OFF_PEND_VID] = new_vid;
    st[OFF_PEND_PKH..OFF_PEND_PKH + 32].copy_from_slice(&new_pkh);
    st[OFF_PEND_READY_TS..OFF_PEND_READY_TS + 8].copy_from_slice(&ready_ts.to_le_bytes());
    st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
    Ok(())
}

/// 0x14: Step 2 of Timelocked Verifier Rotation — commits pending 33-byte slot once 24h elapsed.
fn ix_execute_rotation(program_id: &Address, accounts: &mut [AccountView], _data: &[u8]) -> ProgramResult {
    if accounts.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, _rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    if st[OFF_STATUS] != STATUS_ACTIVE {
        return Err(ProgramError::Custom(ERR_FROZEN));
    }
    if st[OFF_PEND_ACTIVE] != 1 {
        return Err(ProgramError::Custom(ERR_NO_PENDING_ROTATION));
    }
    let clock = Clock::get()?;
    let ready_ts = read_i64_le(&st, OFF_PEND_READY_TS);
    if clock.unix_timestamp < ready_ts {
        return Err(ProgramError::Custom(ERR_TIMELOCK_NOT_ELAPSED));
    }

    let new_vid = st[OFF_PEND_VID];
    validate_active_verifier_id(new_vid)?;
    let new_pkh = read_32(&st, OFF_PEND_PKH);
    st[OFF_PRIMARY_VID] = new_vid;
    st[OFF_PRIMARY_PKH..OFF_PRIMARY_PKH + 32].copy_from_slice(&new_pkh);
    st[OFF_PRIM_XMSS_LEAF] = 0;
    st[OFF_PEND_ACTIVE] = 0;
    clear_pending_wd(&mut st);
    st[OFF_PEND_PKH..OFF_PEND_PKH + 32].fill(0);
    st[OFF_PEND_READY_TS..OFF_PEND_READY_TS + 8].fill(0);
    let rots = read_u16_le(&st, OFF_ROTATIONS).wrapping_add(1);
    st[OFF_ROTATIONS..OFF_ROTATIONS + 2].copy_from_slice(&rots.to_le_bytes());
    st[OFF_BATCH_ROOT..OFF_BATCH_ROOT + 32].fill(0);
    st[OFF_BATCH_REM..OFF_BATCH_REM + 8].fill(0);
    Ok(())
}

/// 0x11: Dual-Hardness Emergency Kill-Switch (64-leaf XMSS-WOTS+ Kill Root + Canonical Tombstone PDA).
/// Accounts: [0] vault (writable), [1] tombstone PDA (writable)
/// Data: leaf_index(1) | expected_epoch(8) | wots_sig(560) | auth_path(192) = 761 B
fn ix_wots_kill_switch(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() != 9 + XMSS_SIG_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let tomb = &mut rest[0];
    if !vault.owned_by(program_id) || !vault.is_writable() || !tomb.owned_by(program_id) || !tomb.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let leaf_index = data[0];
    if leaf_index >= 64 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let expected_epoch = read_u64_le(data, 1);
    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();

    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    let tomb_addr = *tomb.address().as_array();
    let mut tb = tomb.try_borrow_mut()?;
    verify_canonical_tombstone(&st, &tomb_addr, &vault_addr, &tb)?;

    let cur_epoch = read_u64_le(&tb, TOMB_OFF_KILL_EPOCH);
    if expected_epoch != cur_epoch {
        return Err(ProgramError::Custom(ERR_BAD_NONCE));
    }
    let bitmap = read_u64_le(&tb, TOMB_OFF_KILL_BITMAP);
    let bit = 1u64 << (leaf_index as u32);
    if (bitmap & bit) != 0 {
        return Err(ProgramError::Custom(ERR_LEAF_ALREADY_USED));
    }

    let kill_root = read_32(&st, OFF_KILL_ROOT);
    let msg_full = sha256(&[
        b"QBTSTD:KILL:v22",
        &prog_addr,
        &vault_addr,
        &cur_epoch.to_le_bytes(),
        &[leaf_index],
    ]);
    let mut msg16 = [0u8; 16];
    msg16.copy_from_slice(&msg_full[..16]);

    if !verify_xmss64_wots16(&prog_addr, &vault_addr, TREE_KILL, leaf_index, &msg16, &data[9..], &kill_root) {
        return Err(ProgramError::Custom(ERR_BAD_WOTS_SIG));
    }

    // Permanently burn leaf bit & advance monotonic kill epoch (non-closeable!)
    tb[TOMB_OFF_KILL_BITMAP..TOMB_OFF_KILL_BITMAP + 8].copy_from_slice(&(bitmap | bit).to_le_bytes());
    tb[TOMB_OFF_KILL_EPOCH..TOMB_OFF_KILL_EPOCH + 8].copy_from_slice(&(cur_epoch + 1).to_le_bytes());

    let cur_nonce = read_u64_le(&st, OFF_NONCE);
    st[OFF_STATUS] = STATUS_FROZEN;
    clear_pending_wd(&mut st);
    st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
    st[OFF_BATCH_ROOT..OFF_BATCH_ROOT + 32].fill(0);
    st[OFF_BATCH_REM..OFF_BATCH_REM + 8].fill(0);
    st[OFF_PEND_ACTIVE] = 0;
    st[OFF_PEND_PKH..OFF_PEND_PKH + 32].fill(0);
    st[OFF_HEIR_ACTIVE] = 0;
    st[OFF_HEIR_READY_TS..OFF_HEIR_READY_TS + 8].fill(0);
    Ok(())
}

/// 0x17: Authenticated XMSS-WOTS+ Unfreeze & Primary Key Recovery (prevents permanent freeze brick).
/// Accounts: [0] vault (writable), [1] tombstone PDA (writable)
/// Data: leaf_index(1) | expected_epoch(8) | new_primary_vid(1) | new_primary_pkh(32) | wots_sig(560) | auth_path(192) = 794 B
fn ix_wots_unfreeze_recover(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() != 42 + XMSS_SIG_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let tomb = &mut rest[0];
    if !vault.owned_by(program_id) || !vault.is_writable() || !tomb.owned_by(program_id) || !tomb.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let leaf_index = data[0];
    if leaf_index >= 64 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let expected_epoch = read_u64_le(data, 1);
    let new_primary_vid = data[9];
    validate_active_verifier_id(new_primary_vid)?;
    let new_primary_pkh = read_32(data, 10);
    if is_zero_32(&new_primary_pkh) {
        return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
    }

    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();

    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    if st[OFF_STATUS] != STATUS_FROZEN {
        return Err(ProgramError::Custom(ERR_NOT_FROZEN));
    }

    let tomb_addr = *tomb.address().as_array();
    let mut tb = tomb.try_borrow_mut()?;
    verify_canonical_tombstone(&st, &tomb_addr, &vault_addr, &tb)?;

    let cur_epoch = read_u64_le(&tb, TOMB_OFF_KILL_EPOCH);
    if expected_epoch != cur_epoch {
        return Err(ProgramError::Custom(ERR_BAD_NONCE));
    }
    let bitmap = read_u64_le(&tb, TOMB_OFF_KILL_BITMAP);
    let bit = 1u64 << (leaf_index as u32);
    if (bitmap & bit) != 0 {
        return Err(ProgramError::Custom(ERR_LEAF_ALREADY_USED));
    }

    let kill_root = read_32(&st, OFF_KILL_ROOT);
    let msg_full = sha256(&[
        b"QBTSTD:UNFREEZE:v22",
        &prog_addr,
        &vault_addr,
        &cur_epoch.to_le_bytes(),
        &[leaf_index],
        &[new_primary_vid],
        &new_primary_pkh,
    ]);
    let mut msg16 = [0u8; 16];
    msg16.copy_from_slice(&msg_full[..16]);

    if !verify_xmss64_wots16(&prog_addr, &vault_addr, TREE_KILL, leaf_index, &msg16, &data[42..], &kill_root) {
        return Err(ProgramError::Custom(ERR_BAD_WOTS_SIG));
    }

    // Burn recovery leaf & advance monotonic kill epoch
    tb[TOMB_OFF_KILL_BITMAP..TOMB_OFF_KILL_BITMAP + 8].copy_from_slice(&(bitmap | bit).to_le_bytes());
    tb[TOMB_OFF_KILL_EPOCH..TOMB_OFF_KILL_EPOCH + 8].copy_from_slice(&(cur_epoch + 1).to_le_bytes());

    let cur_nonce = read_u64_le(&st, OFF_NONCE);
    st[OFF_STATUS] = STATUS_ACTIVE;
    clear_pending_wd(&mut st);
    st[OFF_GUARDIAN_PUBKEY..OFF_GUARDIAN_PUBKEY + 32].fill(0);
    st[OFF_PRIMARY_VID] = new_primary_vid;
    st[OFF_PRIMARY_PKH..OFF_PRIMARY_PKH + 32].copy_from_slice(&new_primary_pkh);
    st[OFF_PRIM_XMSS_LEAF] = 0;
    st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
    let rots = read_u16_le(&st, OFF_ROTATIONS).wrapping_add(1);
    st[OFF_ROTATIONS..OFF_ROTATIONS + 2].copy_from_slice(&rots.to_le_bytes());
    st[OFF_BATCH_ROOT..OFF_BATCH_ROOT + 32].fill(0);
    st[OFF_BATCH_REM..OFF_BATCH_REM + 8].fill(0);
    st[OFF_PEND_ACTIVE] = 0;
    st[OFF_PEND_PKH..OFF_PEND_PKH + 32].fill(0);
    st[OFF_PEND_READY_TS..OFF_PEND_READY_TS + 8].fill(0);
    Ok(())
}

/// 0x12: 1-Signature Batch Seal — top-level ONLY (rejects CPI), domain-bound to (program_id, vault_addr, nonce).
fn ix_batch_seal(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 57 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let sysvar_ixs = &rest[0];
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (_num, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_BATCH_SEAL)?;

    let batch_root = read_32(data, 0);
    let batch_cap = read_u64_le(data, 32);
    let slot_expiry = read_u64_le(data, 40);
    let num_leaves = data[48];
    let expected_nonce = read_u64_le(data, 49);
    if num_leaves == 0 || num_leaves > 32 {
        return Err(ProgramError::InvalidInstructionData);
    }

    let clock = Clock::get()?;
    if clock.slot > slot_expiry {
        return Err(ProgramError::Custom(ERR_BATCH_EXPIRED));
    }

    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();
    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    if st[OFF_STATUS] != STATUS_ACTIVE {
        return Err(ProgramError::Custom(ERR_FROZEN));
    }
    let cur_nonce = read_u64_le(&st, OFF_NONCE);
    if expected_nonce != cur_nonce {
        return Err(ProgramError::Custom(ERR_BAD_NONCE));
    }

    let cur_vid = st[OFF_PRIMARY_VID];
    let cur_pkh = read_32(&st, OFF_PRIMARY_PKH);
    let msg_full = sha256(&[
        b"QBTSTD:BATCH:v22",
        &prog_addr,
        &vault_addr,
        &cur_nonce.to_le_bytes(),
        &slot_expiry.to_le_bytes(),
        &batch_root,
        &batch_cap.to_le_bytes(),
        &[num_leaves],
    ]);

    let prim_leaf = st[OFF_PRIM_XMSS_LEAF];
    verify_primary_pq_authority(
        &prog_addr,
        cur_vid,
        &vault_addr,
        prim_leaf,
        &cur_pkh,
        &msg_full,
        &data[57..],
        sysvar_ixs,
        current_ix,
    )?;
    if cur_vid == VERIFIER_WOTS16_SHA256 {
        st[OFF_PRIM_XMSS_LEAF] = prim_leaf.saturating_add(1);
    }

    st[OFF_BATCH_ROOT..OFF_BATCH_ROOT + 32].copy_from_slice(&batch_root);
    st[OFF_BATCH_SLOT..OFF_BATCH_SLOT + 8].copy_from_slice(&clock.slot.to_le_bytes());
    st[OFF_BATCH_REM..OFF_BATCH_REM + 8].copy_from_slice(&batch_cap.to_le_bytes());
    st[OFF_BATCH_MASK..OFF_BATCH_MASK + 4].fill(0);
    st[OFF_BATCH_LEAVES] = num_leaves;
    st[OFF_BATCH_NEXT] = 0;
    st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
    Ok(())
}

/// 0x13: Execute One Ordered Merkle Batch Leaf — bound to (program_id, vault_addr, sealed_nonce)
/// + Rent-Exempt Floor + Gate 3 Velocity Circuit-Breaker + Self-Transfer & Checked-Add Guards!
fn ix_exec_batch_leaf(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 3 || data.len() < 42 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let (second, tail) = rest.split_at_mut(1);
    let dest = &mut second[0];
    let sysvar_ixs = &tail[0];
    if !vault.owned_by(program_id) || !vault.is_writable() || !dest.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    if dest.address() == vault.address() {
        return Err(ProgramError::Custom(ERR_SELF_TRANSFER));
    }

    verify_same_tx_batch_seal(sysvar_ixs, program_id, vault.address())?;

    let leaf_index = data[0];
    let amount = read_u64_le(data, 1);
    let tag = read_32(data, 9);
    let proof_len = data[41] as usize;
    if proof_len > 6 || data.len() != 42 + proof_len * 32 {
        return Err(ProgramError::InvalidInstructionData);
    }

    let rent = Rent::get()?;
    let min_balance = rent.try_minimum_balance(VAULT_STATE_LEN)?;
    let v_lamports = vault.lamports();
    let after_lamports = v_lamports
        .checked_sub(amount)
        .ok_or(ProgramError::InsufficientFunds)?;
    if after_lamports < min_balance {
        return Err(ProgramError::Custom(ERR_RENT_FLOOR_VIOLATED));
    }
    let dest_after = dest
        .lamports()
        .checked_add(amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;

    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();

    {
        let mut st = vault.try_borrow_mut()?;
        if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
            return Err(ProgramError::Custom(ERR_INVALID_STATE));
        }
        if st[OFF_STATUS] != STATUS_ACTIVE {
            return Err(ProgramError::Custom(ERR_FROZEN));
        }
        let clock = Clock::get()?;
        if read_u64_le(&st, OFF_BATCH_SLOT) != clock.slot {
            return Err(ProgramError::Custom(ERR_BATCH_SLOT_MISMATCH));
        }
        let num_leaves = st[OFF_BATCH_LEAVES];
        let next_leaf = st[OFF_BATCH_NEXT];
        if leaf_index >= num_leaves || leaf_index != next_leaf {
            return Err(ProgramError::Custom(ERR_LEAF_ORDER_OR_SPENT));
        }
        let mask = read_u32_le(&st, OFF_BATCH_MASK);
        let bit = 1u32 << (leaf_index as u32);
        if (mask & bit) != 0 {
            return Err(ProgramError::Custom(ERR_LEAF_ORDER_OR_SPENT));
        }
        let per_tx_cap = read_u64_le(&st, OFF_PER_TX_CAP);
        let rem = read_u64_le(&st, OFF_BATCH_REM);
        if amount > per_tx_cap || amount > rem {
            return Err(ProgramError::Custom(ERR_CAP_EXCEEDED));
        }

        // Gate 3: Velocity Circuit-Breaker on valid authenticated spends
        check_and_update_velocity(&mut st, clock.slot, amount)?;

        // Gate 2: Domain-bind every Merkle leaf to (program_id, vault_addr, sealed_nonce)
        let sealed_nonce = read_u64_le(&st, OFF_NONCE).saturating_sub(1);
        let mut cur = sha256(&[
            b"QS-LEAF22",
            &prog_addr,
            &vault_addr,
            &sealed_nonce.to_le_bytes(),
            &[leaf_index],
            dest.address().as_ref(),
            &amount.to_le_bytes(),
            &tag,
        ]);
        let mut pos = leaf_index as usize;
        let mut lvl = 0usize;
        while lvl < proof_len {
            let sib = &data[42 + lvl * 32..42 + (lvl + 1) * 32];
            cur = if (pos & 1) == 0 {
                sha256(&[b"QS-NODE22", &cur, sib])
            } else {
                sha256(&[b"QS-NODE22", sib, &cur])
            };
            pos >>= 1;
            lvl += 1;
        }
        let active_root = read_32(&st, OFF_BATCH_ROOT);
        if !ct_eq_32(&cur, &active_root) {
            return Err(ProgramError::Custom(ERR_BAD_MERKLE_PROOF));
        }

        st[OFF_BATCH_MASK..OFF_BATCH_MASK + 4].copy_from_slice(&(mask | bit).to_le_bytes());
        st[OFF_BATCH_REM..OFF_BATCH_REM + 8].copy_from_slice(&(rem - amount).to_le_bytes());
        st[OFF_BATCH_NEXT] = next_leaf + 1;
    }

    vault.set_lamports(after_lamports);
    dest.set_lamports(dest_after);
    Ok(())
}

/// 0x16: Burn-on-Redemption Quantum Heist Voucher (Out-of-Order 64-leaf XMSS-WOTS+ Voucher Root + Canonical Tombstone PDA).
/// Accounts: [0] vault (writable), [1] tombstone PDA (writable), [2] recipient (writable)
/// Data: leaf_index(1) | voucher_id(8) | expiry_slot(8) | amount(8) | clue_hash(32) | wots_sig(560) | auth_path(192) = 809 B
fn ix_redeem_heist_voucher(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 3 || data.len() != 57 + XMSS_SIG_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let (second, tail) = rest.split_at_mut(1);
    let tomb = &mut second[0];
    let recipient = &mut tail[0];
    if !vault.owned_by(program_id)
        || !vault.is_writable()
        || !tomb.owned_by(program_id)
        || !tomb.is_writable()
        || !recipient.is_writable()
    {
        return Err(ProgramError::IncorrectProgramId);
    }
    if recipient.address() == vault.address() {
        return Err(ProgramError::Custom(ERR_SELF_TRANSFER));
    }

    let leaf_index = data[0];
    if leaf_index >= 64 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let voucher_id = read_u64_le(data, 1);
    let expiry_slot = read_u64_le(data, 9);
    let amount = read_u64_le(data, 17);
    let clue_hash = read_32(data, 25);

    let clock = Clock::get()?;
    if clock.slot > expiry_slot {
        return Err(ProgramError::Custom(ERR_BATCH_EXPIRED));
    }

    let rent = Rent::get()?;
    let min_balance = rent.try_minimum_balance(VAULT_STATE_LEN)?;
    let v_lamports = vault.lamports();
    let after_lamports = v_lamports
        .checked_sub(amount)
        .ok_or(ProgramError::InsufficientFunds)?;
    if after_lamports < min_balance {
        return Err(ProgramError::Custom(ERR_RENT_FLOOR_VIOLATED));
    }
    let recip_after = recipient
        .lamports()
        .checked_add(amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;

    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();
    let recip_addr = *recipient.address().as_array();

    {
        let mut st = vault.try_borrow_mut()?;
        if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
            return Err(ProgramError::Custom(ERR_INVALID_STATE));
        }
        if st[OFF_STATUS] != STATUS_ACTIVE {
            return Err(ProgramError::Custom(ERR_FROZEN));
        }
        let voucher_root = read_32(&st, OFF_VOUCHER_ROOT);
        if is_zero_32(&voucher_root) {
            return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
        }
        let per_tx_cap = read_u64_le(&st, OFF_PER_TX_CAP);
        if amount > per_tx_cap {
            return Err(ProgramError::Custom(ERR_CAP_EXCEEDED));
        }
        check_and_update_velocity(&mut st, clock.slot, amount)?;

        let tomb_addr = *tomb.address().as_array();
        let mut tb = tomb.try_borrow_mut()?;
        verify_canonical_tombstone(&st, &tomb_addr, &vault_addr, &tb)?;

        let bitmap = read_u64_le(&tb, TOMB_OFF_VOUCHER_BITMAP);
        let bit = 1u64 << (leaf_index as u32);
        if (bitmap & bit) != 0 {
            return Err(ProgramError::Custom(ERR_LEAF_ALREADY_USED));
        }

        let msg_full = sha256(&[
            b"QBTSTD:VOUCHER:v22",
            &prog_addr,
            &vault_addr,
            &[leaf_index],
            &voucher_id.to_le_bytes(),
            &expiry_slot.to_le_bytes(),
            &amount.to_le_bytes(),
            &clue_hash,
            &recip_addr,
        ]);
        let mut msg16 = [0u8; 16];
        msg16.copy_from_slice(&msg_full[..16]);

        if !verify_xmss64_wots16(&prog_addr, &vault_addr, TREE_VOUCHER, leaf_index, &msg16, &data[57..], &voucher_root) {
            return Err(ProgramError::Custom(ERR_BAD_WOTS_SIG));
        }

        // Burn-on-redemption: permanently flip isolated voucher bitmap & increment monotonic voucher counters
        let cur_epoch = read_u64_le(&tb, TOMB_OFF_VOUCHER_EPOCH);
        tb[TOMB_OFF_VOUCHER_BITMAP..TOMB_OFF_VOUCHER_BITMAP + 8].copy_from_slice(&(bitmap | bit).to_le_bytes());
        tb[TOMB_OFF_VOUCHER_EPOCH..TOMB_OFF_VOUCHER_EPOCH + 8].copy_from_slice(&(cur_epoch + 1).to_le_bytes());
        let redeemed = read_u64_le(&tb, TOMB_OFF_VOUCHER_COUNT).wrapping_add(1);
        tb[TOMB_OFF_VOUCHER_COUNT..TOMB_OFF_VOUCHER_COUNT + 8].copy_from_slice(&redeemed.to_le_bytes());
    }

    vault.set_lamports(after_lamports);
    recipient.set_lamports(recip_after);
    Ok(())
}

// ===========================================================================
// Play #1: Quantum Cold Stake (0x18) + Two-Step Heir Recovery (0x19..0x1c)
// ===========================================================================

/// 0x18: Quantum Cold Stake Action — hard-blocks StakeInstruction::Authorize & executes real invoke_signed StakeProgram CPIs.
/// Signer PDA: vault_auth = PDA([b"QSVAULTAUTH", vault], program_id).
/// Accounts: [0] vault (writable), [1] vault_auth (writable PDA), [2] stake_account (writable), [3] sysvar_ixs, [4] stake_program,
///           [5..] stake CPI accounts:
///             sub_op=0 (Initialize):    [5] rent_sysvar
///             sub_op=1 (DelegateStake): [5] vote_acc, [6] clock_sysvar, [7] stake_history, [8] stake_config
///             sub_op=2 (Deactivate):    [5] clock_sysvar
///             sub_op=3 (Withdraw):      [5] clock_sysvar, [6] stake_history (withdrawn SOL goes strictly to vault_auth!)
/// Data: sub_op(1: 0=Init, 1=Delegate, 2=Deactivate, 3=Withdraw, 4+=FORBIDDEN) | expected_nonce(8) | amount(8) | sig(..) = 17+ B
/// (Compact 17-byte header keeps all Stake CPIs + 752B XMSS-64 sig comfortably inside Solana's 1,232B tx MTU;
///  sub_op=0 unconditionally pins staker=withdrawer=vault_auth and lockup=0/custodian=0 on-chain!)
fn ix_stake_action(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 5 || data.len() < 17 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let sub_op = data[0];
    // Hard-block StakeInstruction::Authorize / AuthorizeWithSeed / Merge / Split or any unknown stake sub-opcode!
    if sub_op > 3 {
        return Err(ProgramError::Custom(ERR_STAKE_AUTHORIZE_FORBIDDEN));
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let vault_auth = &rest[0];
    let stake_acc = &rest[1];
    let sysvar_ixs = &rest[2];
    let stake_prog = &rest[3];
    if !vault.owned_by(program_id) || !vault.is_writable() || !vault_auth.is_writable() || !stake_acc.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !stake_acc.owned_by(&STAKE_PROGRAM_ID) || stake_prog.address() != &STAKE_PROGRAM_ID {
        return Err(ProgramError::Custom(ERR_STAKE_POLICY_VIOLATION));
    }
    let (_num, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_STAKE_ACTION)?;

    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();
    let (expected_auth, auth_bump) = Address::find_program_address(&[VAULT_AUTH_SEED, &vault_addr], program_id);
    if vault_auth.address() != &expected_auth {
        return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
    }

    let expected_nonce = read_u64_le(data, 1);
    let amount = read_u64_le(data, 9);

    {
        let mut st = vault.try_borrow_mut()?;
        if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
            return Err(ProgramError::Custom(ERR_INVALID_STATE));
        }
        if st[OFF_STATUS] != STATUS_ACTIVE {
            return Err(ProgramError::Custom(ERR_FROZEN));
        }
        let cur_nonce = read_u64_le(&st, OFF_NONCE);
        if expected_nonce != cur_nonce {
            return Err(ProgramError::Custom(ERR_BAD_NONCE));
        }

        let cur_vid = st[OFF_PRIMARY_VID];
        let cur_pkh = read_32(&st, OFF_PRIMARY_PKH);
        let prim_leaf = st[OFF_PRIM_XMSS_LEAF];
        let vote_acc_arr = if sub_op == 1 {
            if rest.len() < 8 {
                return Err(ProgramError::NotEnoughAccountKeys);
            }
            *rest[4].address().as_array()
        } else {
            [0u8; 32]
        };
        let msg_full = sha256(&[
            b"QBTSTD:STAKE:v23",
            &prog_addr,
            &vault_addr,
            &cur_nonce.to_le_bytes(),
            &[sub_op],
            stake_acc.address().as_ref(),
            &vote_acc_arr,
            &amount.to_le_bytes(),
        ]);
        verify_primary_pq_authority(
            &prog_addr,
            cur_vid,
            &vault_addr,
            prim_leaf,
            &cur_pkh,
            &msg_full,
            &data[17..],
            sysvar_ixs,
            current_ix,
        )?;
        if cur_vid == VERIFIER_WOTS16_SHA256 {
            st[OFF_PRIM_XMSS_LEAF] = prim_leaf.saturating_add(1);
        }

        let clock = Clock::get()?;
        st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
        st[OFF_LAST_HEARTBEAT_TS..OFF_LAST_HEARTBEAT_TS + 8].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
        st[OFF_HEIR_ACTIVE] = 0;
        st[OFF_HEIR_READY_TS..OFF_HEIR_READY_TS + 8].fill(0);
    }

    let bump_seed = [auth_bump];
    let seeds = [
        Seed::from(VAULT_AUTH_SEED),
        Seed::from(vault_addr.as_slice()),
        Seed::from(bump_seed.as_slice()),
    ];
    let signer = [Signer::from(&seeds)];

    match sub_op {
        0 => {
            // StakeInstruction::Initialize(Authorized { staker: vault_auth, withdrawer: vault_auth }, Lockup::default())
            if rest.len() < 5 {
                return Err(ProgramError::NotEnoughAccountKeys);
            }
            let rent_sysvar = &rest[4];
            let mut ix_data = [0u8; 116];
            ix_data[0..4].copy_from_slice(&0u32.to_le_bytes());
            ix_data[4..36].copy_from_slice(expected_auth.as_ref());
            ix_data[36..68].copy_from_slice(expected_auth.as_ref());
            // lockup_ts(8)=0, lockup_epoch(8)=0, custodian(32)=0 already zeroed
            let metas = [
                InstructionAccount::writable(stake_acc.address()),
                InstructionAccount::readonly(rent_sysvar.address()),
            ];
            let ix = InstructionView { program_id: &STAKE_PROGRAM_ID, accounts: &metas, data: &ix_data };
            invoke_signed(&ix, &[stake_acc, rent_sysvar], &[])?;
        }
        1 => {
            // StakeInstruction::DelegateStake (bincode tag = 2u32)
            if rest.len() < 8 {
                return Err(ProgramError::NotEnoughAccountKeys);
            }
            let vote_acc = &rest[4];
            let clock_sysvar = &rest[5];
            let stake_history = &rest[6];
            let stake_config = &rest[7];
            let ix_data = 2u32.to_le_bytes();
            let metas = [
                InstructionAccount::writable(stake_acc.address()),
                InstructionAccount::readonly(vote_acc.address()),
                InstructionAccount::readonly(clock_sysvar.address()),
                InstructionAccount::readonly(stake_history.address()),
                InstructionAccount::readonly(stake_config.address()),
                InstructionAccount::readonly_signer(vault_auth.address()),
            ];
            let ix = InstructionView { program_id: &STAKE_PROGRAM_ID, accounts: &metas, data: &ix_data };
            invoke_signed(&ix, &[stake_acc, vote_acc, clock_sysvar, stake_history, stake_config, vault_auth], &signer)?;
        }
        2 => {
            // StakeInstruction::Deactivate (bincode tag = 5u32)
            if rest.len() < 5 {
                return Err(ProgramError::NotEnoughAccountKeys);
            }
            let clock_sysvar = &rest[4];
            let ix_data = 5u32.to_le_bytes();
            let metas = [
                InstructionAccount::writable(stake_acc.address()),
                InstructionAccount::readonly(clock_sysvar.address()),
                InstructionAccount::readonly_signer(vault_auth.address()),
            ];
            let ix = InstructionView { program_id: &STAKE_PROGRAM_ID, accounts: &metas, data: &ix_data };
            invoke_signed(&ix, &[stake_acc, clock_sysvar, vault_auth], &signer)?;
        }
        3 => {
            // StakeInstruction::Withdraw(amount) (bincode tag = 4u32) — recipient strictly pinned to vault_auth!
            if rest.len() < 6 {
                return Err(ProgramError::NotEnoughAccountKeys);
            }
            let clock_sysvar = &rest[4];
            let stake_history = &rest[5];
            let mut ix_data = [0u8; 12];
            ix_data[0..4].copy_from_slice(&4u32.to_le_bytes());
            ix_data[4..12].copy_from_slice(&amount.to_le_bytes());
            let metas = [
                InstructionAccount::writable(stake_acc.address()),
                InstructionAccount::writable(vault.address()),
                InstructionAccount::readonly(clock_sysvar.address()),
                InstructionAccount::readonly(stake_history.address()),
                InstructionAccount::readonly_signer(vault_auth.address()),
            ];
            let ix = InstructionView { program_id: &STAKE_PROGRAM_ID, accounts: &metas, data: &ix_data };
            invoke_signed(&ix, &[stake_acc, &*vault, clock_sysvar, stake_history, vault_auth], &signer)?;
        }
        _ => return Err(ProgramError::Custom(ERR_STAKE_AUTHORIZE_FORBIDDEN)),
    }
    Ok(())
}

/// 0x19: Owner Heartbeat & Heir Recovery Config (cancels any active heir claim immediately).
/// Accounts: [0] vault (writable), [1] sysvar_ixs
/// Data: set_config(1) | heir_vid(1) | heir_pq_root(32) | heir_kill_root(32) | inactivity_secs(8) | timelock_secs(8) | expected_nonce(8) | sig(..) = 90+ B
fn ix_config_heir_or_heartbeat(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 90 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let sysvar_ixs = &rest[0];
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (_num, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_CONFIG_HEIR_OR_HEARTBEAT)?;

    let set_config = data[0];
    let heir_vid = data[1];
    let heir_pq_root = read_32(data, 2);
    let heir_kill_root = read_32(data, 34);
    let inactivity_secs = read_i64_le(data, 66);
    let timelock_secs = read_i64_le(data, 74);
    let expected_nonce = read_u64_le(data, 82);

    if set_config == 1 {
        validate_active_verifier_id(heir_vid)?;
        if is_zero_32(&heir_pq_root) {
            return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
        }
        if inactivity_secs < MIN_HEIR_WINDOW_SECS || inactivity_secs > MAX_HEIR_WINDOW_SECS {
            return Err(ProgramError::InvalidInstructionData);
        }
        if timelock_secs < MIN_HEIR_TIMELOCK_SECS || timelock_secs > MAX_HEIR_TIMELOCK_SECS {
            return Err(ProgramError::InvalidInstructionData);
        }
    }

    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();
    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    if st[OFF_STATUS] != STATUS_ACTIVE {
        return Err(ProgramError::Custom(ERR_FROZEN));
    }
    let cur_nonce = read_u64_le(&st, OFF_NONCE);
    if expected_nonce != cur_nonce {
        return Err(ProgramError::Custom(ERR_BAD_NONCE));
    }
    if set_config == 1 && !is_zero_32(&heir_kill_root) {
        let v_root = read_32(&st, OFF_VOUCHER_ROOT);
        if ct_eq_32(&heir_kill_root, &v_root) {
            return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
        }
    }

    let cur_vid = st[OFF_PRIMARY_VID];
    let cur_pkh = read_32(&st, OFF_PRIMARY_PKH);
    let prim_leaf = st[OFF_PRIM_XMSS_LEAF];
    let msg_full = sha256(&[
        b"QBTSTD:HEARTBEAT:v23",
        &prog_addr,
        &vault_addr,
        &cur_nonce.to_le_bytes(),
        &[set_config, heir_vid],
        &heir_pq_root,
        &heir_kill_root,
        &inactivity_secs.to_le_bytes(),
        &timelock_secs.to_le_bytes(),
    ]);
    verify_primary_pq_authority(
        &prog_addr,
        cur_vid,
        &vault_addr,
        prim_leaf,
        &cur_pkh,
        &msg_full,
        &data[90..],
        sysvar_ixs,
        current_ix,
    )?;
    if cur_vid == VERIFIER_WOTS16_SHA256 {
        st[OFF_PRIM_XMSS_LEAF] = prim_leaf.saturating_add(1);
    }

    let clock = Clock::get()?;
    if set_config == 1 {
        st[OFF_HEIR_VID] = heir_vid;
        st[OFF_HEIR_PQ_ROOT..OFF_HEIR_PQ_ROOT + 32].copy_from_slice(&heir_pq_root);
        st[OFF_HEIR_KILL_ROOT..OFF_HEIR_KILL_ROOT + 32].copy_from_slice(&heir_kill_root);
        st[OFF_INACTIVITY_SECS..OFF_INACTIVITY_SECS + 8].copy_from_slice(&inactivity_secs.to_le_bytes());
        st[OFF_HEIR_TIMELOCK_SECS..OFF_HEIR_TIMELOCK_SECS + 8].copy_from_slice(&timelock_secs.to_le_bytes());
    }
    st[OFF_LAST_HEARTBEAT_TS..OFF_LAST_HEARTBEAT_TS + 8].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
    st[OFF_HEIR_ACTIVE] = 0;
    st[OFF_HEIR_READY_TS..OFF_HEIR_READY_TS + 8].fill(0);
    st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
    Ok(())
}

/// 0x1a: Step 1 of Two-Step Heir Recovery — starts mandatory 30–90d timelock after owner inactivity.
/// Accounts: [0] vault (writable), [1] sysvar_ixs
/// Data: expected_nonce(8) | heir_leaf(1) | sig(..)
fn ix_initiate_heir_claim(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 9 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let sysvar_ixs = &rest[0];
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (_num, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_INITIATE_HEIR_CLAIM)?;

    let expected_nonce = read_u64_le(data, 0);
    let heir_leaf = data[8];
    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();

    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    if st[OFF_STATUS] != STATUS_ACTIVE {
        return Err(ProgramError::Custom(ERR_FROZEN));
    }
    if st[OFF_HEIR_ACTIVE] != 0 {
        return Err(ProgramError::Custom(ERR_HEIR_CLAIM_ALREADY_ACTIVE));
    }
    let heir_root = read_32(&st, OFF_HEIR_PQ_ROOT);
    if is_zero_32(&heir_root) {
        return Err(ProgramError::Custom(ERR_HEIR_NOT_CONFIGURED));
    }
    let cur_nonce = read_u64_le(&st, OFF_NONCE);
    if expected_nonce != cur_nonce {
        return Err(ProgramError::Custom(ERR_BAD_NONCE));
    }
    let clock = Clock::get()?;
    let last_hb = read_i64_le(&st, OFF_LAST_HEARTBEAT_TS);
    let inact = read_i64_le(&st, OFF_INACTIVITY_SECS);
    if clock.unix_timestamp < last_hb.saturating_add(inact) {
        return Err(ProgramError::Custom(ERR_INACTIVITY_NOT_ELAPSED));
    }

    let heir_vid = st[OFF_HEIR_VID];
    // Reserve XMSS-64 leaf 0 strictly for 0x1a so one-time WOTS+ leaves are never reused across 0x1a / 0x1c / primary spends
    if heir_vid == VERIFIER_WOTS16_SHA256 && heir_leaf != 0 {
        return Err(ProgramError::Custom(ERR_LEAF_ALREADY_USED));
    }
    let msg_full = sha256(&[
        b"QBTSTD:HEIR_INIT:v23",
        &prog_addr,
        &vault_addr,
        &cur_nonce.to_le_bytes(),
    ]);
    verify_primary_pq_authority(
        &prog_addr,
        heir_vid,
        &vault_addr,
        heir_leaf,
        &heir_root,
        &msg_full,
        &data[9..],
        sysvar_ixs,
        current_ix,
    )?;

    let timelock = read_i64_le(&st, OFF_HEIR_TIMELOCK_SECS);
    let ready_ts = clock.unix_timestamp.saturating_add(timelock);
    st[OFF_HEIR_ACTIVE] = 1;
    st[OFF_HEIR_READY_TS..OFF_HEIR_READY_TS + 8].copy_from_slice(&ready_ts.to_le_bytes());
    st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
    Ok(())
}

/// 0x1b: Owner / Watchtower Veto of an Active Heir Claim.
/// Accounts: [0] vault (writable), [1] sysvar_ixs
/// Data: expected_nonce(8) | sig(..)
fn ix_veto_heir_claim(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 8 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let sysvar_ixs = &rest[0];
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (_num, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_VETO_HEIR_CLAIM)?;

    let expected_nonce = read_u64_le(data, 0);
    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();

    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    let cur_nonce = read_u64_le(&st, OFF_NONCE);
    if expected_nonce != cur_nonce {
        return Err(ProgramError::Custom(ERR_BAD_NONCE));
    }
    let cur_vid = st[OFF_PRIMARY_VID];
    let cur_pkh = read_32(&st, OFF_PRIMARY_PKH);
    let prim_leaf = st[OFF_PRIM_XMSS_LEAF];
    let msg_full = sha256(&[
        b"QBTSTD:HEIR_VETO:v23",
        &prog_addr,
        &vault_addr,
        &cur_nonce.to_le_bytes(),
    ]);
    verify_primary_pq_authority(
        &prog_addr,
        cur_vid,
        &vault_addr,
        prim_leaf,
        &cur_pkh,
        &msg_full,
        &data[8..],
        sysvar_ixs,
        current_ix,
    )?;
    if cur_vid == VERIFIER_WOTS16_SHA256 {
        st[OFF_PRIM_XMSS_LEAF] = prim_leaf.saturating_add(1);
    }

    let clock = Clock::get()?;
    st[OFF_HEIR_ACTIVE] = 0;
    st[OFF_HEIR_READY_TS..OFF_HEIR_READY_TS + 8].fill(0);
    st[OFF_LAST_HEARTBEAT_TS..OFF_LAST_HEARTBEAT_TS + 8].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
    st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
    Ok(())
}

/// 0x1c: Step 2 of Two-Step Heir Recovery — blocked if STATUS_FROZEN or timelock not elapsed!
/// Rotates (primary_vid, primary_pkh) -> (heir_vid, heir_pq_root), reserves WOTS+ leaf 1 (starting primary at leaf 2),
/// and when heir_kill_root rotates OFF_KILL_ROOT, resets tomb kill_bitmap = 0 and bumps tomb kill_epoch += 1.
/// Accounts: [0] vault (writable), [1] tombstone PDA (writable), [2] sysvar_ixs
/// Data: expected_nonce(8) | heir_leaf(1) | sig(..)
fn ix_finalize_heir_claim(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 3 || data.len() < 9 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let (second, tail) = rest.split_at_mut(1);
    let tomb = &mut second[0];
    let sysvar_ixs = &tail[0];
    if !vault.owned_by(program_id) || !vault.is_writable() || !tomb.owned_by(program_id) || !tomb.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (_num, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_FINALIZE_HEIR_CLAIM)?;

    let expected_nonce = read_u64_le(data, 0);
    let heir_leaf = data[8];
    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();

    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    let pinned_tomb = read_32(&st, OFF_TOMB_ADDR);
    if !ct_eq_32(tomb.address().as_array(), &pinned_tomb) {
        return Err(ProgramError::Custom(ERR_BAD_TOMBSTONE));
    }
    // WOTS+ emergency freeze strictly blocks heir finalization!
    if st[OFF_STATUS] != STATUS_ACTIVE {
        return Err(ProgramError::Custom(ERR_FROZEN));
    }
    if st[OFF_HEIR_ACTIVE] != 1 {
        return Err(ProgramError::Custom(ERR_NO_ACTIVE_HEIR_CLAIM));
    }
    let clock = Clock::get()?;
    let ready_ts = read_i64_le(&st, OFF_HEIR_READY_TS);
    if clock.unix_timestamp < ready_ts {
        return Err(ProgramError::Custom(ERR_TIMELOCK_NOT_ELAPSED));
    }
    let cur_nonce = read_u64_le(&st, OFF_NONCE);
    if expected_nonce != cur_nonce {
        return Err(ProgramError::Custom(ERR_BAD_NONCE));
    }

    let heir_vid = st[OFF_HEIR_VID];
    validate_active_verifier_id(heir_vid)?;
    // Reserve XMSS-64 leaf 1 strictly for 0x1c; post-recovery primary spends start at leaf 2 (zero one-time leaf reuse!)
    if heir_vid == VERIFIER_WOTS16_SHA256 && heir_leaf != 1 {
        return Err(ProgramError::Custom(ERR_LEAF_ALREADY_USED));
    }
    let heir_root = read_32(&st, OFF_HEIR_PQ_ROOT);
    let msg_full = sha256(&[
        b"QBTSTD:HEIR_FINAL:v23",
        &prog_addr,
        &vault_addr,
        &cur_nonce.to_le_bytes(),
    ]);
    verify_primary_pq_authority(
        &prog_addr,
        heir_vid,
        &vault_addr,
        heir_leaf,
        &heir_root,
        &msg_full,
        &data[9..],
        sysvar_ixs,
        current_ix,
    )?;

    st[OFF_PRIMARY_VID] = heir_vid;
    st[OFF_PRIMARY_PKH..OFF_PRIMARY_PKH + 32].copy_from_slice(&heir_root);
    let heir_kill = read_32(&st, OFF_HEIR_KILL_ROOT);
    if !is_zero_32(&heir_kill) {
        let old_kill = read_32(&st, OFF_KILL_ROOT);
        st[OFF_KILL_ROOT..OFF_KILL_ROOT + 32].copy_from_slice(&heir_kill);
        if !ct_eq_32(&old_kill, &heir_kill) {
            let mut td = tomb.try_borrow_mut()?;
            if td.len() < TOMB_STATE_LEN || &td[TOMB_OFF_MAGIC..TOMB_OFF_MAGIC + 8] != TOMB_MAGIC {
                return Err(ProgramError::Custom(ERR_BAD_TOMBSTONE));
            }
            let cur_ke = read_u64_le(&td, TOMB_OFF_KILL_EPOCH);
            td[TOMB_OFF_KILL_EPOCH..TOMB_OFF_KILL_EPOCH + 8].copy_from_slice(&(cur_ke + 1).to_le_bytes());
            td[TOMB_OFF_KILL_BITMAP..TOMB_OFF_KILL_BITMAP + 8].fill(0);
        }
    }
    st[OFF_PRIM_XMSS_LEAF] = if heir_vid == VERIFIER_WOTS16_SHA256 { 2 } else { 0 };
    st[OFF_HEIR_ACTIVE] = 0;
    clear_pending_wd(&mut st);
    st[OFF_GUARDIAN_PUBKEY..OFF_GUARDIAN_PUBKEY + 32].fill(0);
    st[OFF_HEIR_READY_TS..OFF_HEIR_READY_TS + 8].fill(0);
    st[OFF_LAST_HEARTBEAT_TS..OFF_LAST_HEARTBEAT_TS + 8].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
    st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
    let rots = read_u16_le(&st, OFF_ROTATIONS).wrapping_add(1);
    st[OFF_ROTATIONS..OFF_ROTATIONS + 2].copy_from_slice(&rots.to_le_bytes());
    Ok(())
}

// ===========================================================================
// Play #4: In-Vault Jupiter Swaps + $QBTSTD Flywheel Fee Guard (0x1d)
// ===========================================================================

/// Inspect Token-2022 mint TLV extensions; reject PermanentDelegate (12) and TransferHook (14).
fn validate_mint_safe(mint: &AccountView) -> Result<(), ProgramError> {
    if mint.owned_by(&SPL_TOKEN_PROGRAM_ID) {
        return Ok(());
    }
    if !mint.owned_by(&TOKEN_2022_PROGRAM_ID) {
        return Err(ProgramError::IncorrectProgramId);
    }
    let data = mint.try_borrow()?;
    // Token-2022 Mint layout: 82 B base + padding to 165 B + 1 B AccountType (1=Mint) + TLV pairs
    if data.len() <= 166 {
        return Ok(());
    }
    if data[165] != 1 {
        return Err(ProgramError::Custom(ERR_UNSAFE_TOKEN2022_MINT));
    }
    let mut off = 166usize;
    while off + 4 <= data.len() {
        let ext_type = read_u16_le(&data, off);
        let ext_len = read_u16_le(&data, off + 2) as usize;
        if ext_type == 0 {
            break; // Uninitialized padding
        }
        // 12 = PermanentDelegate, 14 = TransferHook
        if ext_type == 12 || ext_type == 14 {
            return Err(ProgramError::Custom(ERR_UNSAFE_TOKEN2022_MINT));
        }
        off = off.checked_add(4 + ext_len).ok_or(ProgramError::Custom(ERR_UNSAFE_TOKEN2022_MINT))?;
    }
    Ok(())
}

/// Parse & assert standard 165-byte SPL / Token-2022 Account invariants:
/// owner == expected_owner, mint == expected_mint, delegate == None, close_authority == None, state == Initialized.
fn read_and_assert_clean_ata(
    ata: &AccountView,
    expected_mint: &[u8; 32],
    expected_owner: &[u8; 32],
) -> Result<u64, ProgramError> {
    if !ata.owned_by(&SPL_TOKEN_PROGRAM_ID) && !ata.owned_by(&TOKEN_2022_PROGRAM_ID) {
        return Err(ProgramError::Custom(ERR_ATA_HIJACKED));
    }
    let d = ata.try_borrow()?;
    if d.len() < 165 {
        return Err(ProgramError::Custom(ERR_ATA_HIJACKED));
    }
    let mint = read_32(&d, 0);
    let owner = read_32(&d, 32);
    let amount = read_u64_le(&d, 64);
    let delegate_opt = read_u32_le(&d, 72);
    let state = d[108];
    let close_auth_opt = read_u32_le(&d, 129);
    if !ct_eq_32(&mint, expected_mint)
        || !ct_eq_32(&owner, expected_owner)
        || delegate_opt != 0
        || close_auth_opt != 0
        || state != 1
    {
        return Err(ProgramError::Custom(ERR_ATA_HIJACKED));
    }
    Ok(amount)
}

/// 0x1d: In-Vault Jupiter Swap Guard + Real Jupiter v6 & Protocol Fee invoke_signed CPIs.
/// Signer PDA: vault_auth = PDA([b"QSVAULTAUTH", vault], program_id) owns vault_in_ata & vault_out_ata.
/// Accounts: [0] vault (writable), [1] vault_auth (writable PDA), [2] vault_in_ata (writable), [3] vault_out_ata (writable),
///           [4] input_mint, [5] output_mint, [6] fee_ata (writable, owner==QBTSTD_FLYWHEEL_FEE_PDA),
///           [7] out_token_program (SPL Token or Token-2022 matching output_mint.owner()),
///           [8] jupiter_program, [9] sysvar_ixs, [10..] jup_remaining_accounts (<= 32)
/// Data: max_in(8) | min_out_net(8) | fee_bps(2) | expiry_slot(8) | expected_nonce(8) | route_hash(32) | route_len(2) | route_data(route_len) | sig(..)
fn ix_pq_jupiter_swap(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    const MAX_JUP_ACCS: usize = 32;
    if accounts.len() < 10 || data.len() < 68 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let vault_auth = &rest[0];
    let vault_in_ata = &rest[1];
    let vault_out_ata = &rest[2];
    let input_mint = &rest[3];
    let output_mint = &rest[4];
    let fee_ata = &rest[5];
    let out_token_prog = &rest[6];
    let jup_prog = &rest[7];
    let sysvar_ixs = &rest[8];
    let jup_rem = &rest[9..];

    if jup_rem.is_empty() || jup_rem.len() > MAX_JUP_ACCS {
        return Err(ProgramError::InvalidInstructionData);
    }
    if !vault.owned_by(program_id) || !vault.is_writable() || !vault_auth.is_writable()
        || !vault_in_ata.is_writable() || !vault_out_ata.is_writable() || !fee_ata.is_writable()
    {
        return Err(ProgramError::IncorrectProgramId);
    }
    if jup_prog.address() != &JUPITER_V6_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if out_token_prog.address() != &SPL_TOKEN_PROGRAM_ID && out_token_prog.address() != &TOKEN_2022_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !output_mint.owned_by(out_token_prog.address()) {
        return Err(ProgramError::IncorrectProgramId);
    }
    if input_mint.address() == output_mint.address() {
        return Err(ProgramError::Custom(ERR_SELF_TRANSFER));
    }
    let (_num, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_PQ_JUPITER_SWAP)?;

    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();
    let (expected_auth, auth_bump) = Address::find_program_address(&[VAULT_AUTH_SEED, &vault_addr], program_id);
    if vault_auth.address() != &expected_auth {
        return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
    }
    let auth_arr = *expected_auth.as_array();

    let max_in = read_u64_le(data, 0);
    let min_out_net = read_u64_le(data, 8);
    let fee_bps = read_u16_le(data, 16);
    let expiry_slot = read_u64_le(data, 18);
    let expected_nonce = read_u64_le(data, 26);
    let route_hash = read_32(data, 34);
    let route_len = read_u16_le(data, 66) as usize;
    if data.len() < 68 + route_len {
        return Err(ProgramError::InvalidInstructionData);
    }
    let route_data = &data[68..68 + route_len];
    let sig_slice = &data[68 + route_len..];

    let computed_route_hash = sha256(&[route_data]);
    if !ct_eq_32(&computed_route_hash, &route_hash) {
        return Err(ProgramError::Custom(ERR_BAD_ROUTE_HASH));
    }
    if fee_bps < MIN_SWAP_FEE_BPS || fee_bps > MAX_SWAP_FEE_BPS {
        return Err(ProgramError::Custom(ERR_BAD_FEE_CONFIG));
    }
    let clock = Clock::get()?;
    if clock.slot > expiry_slot {
        return Err(ProgramError::Custom(ERR_BATCH_EXPIRED));
    }

    // Token-2022 TransferHook & PermanentDelegate guard on both mints
    validate_mint_safe(input_mint)?;
    validate_mint_safe(output_mint)?;
    let out_decimals = {
        let md = output_mint.try_borrow()?;
        if md.len() < 45 { return Err(ProgramError::InvalidAccountData); }
        md[44]
    };

    let in_mint_arr = *input_mint.address().as_array();
    let out_mint_arr = *output_mint.address().as_array();
    let fee_pda_arr = *QBTSTD_FLYWHEEL_FEE_PDA.as_array();

    // Pre-CPI ATA & Native SOL snapshots
    let fee_bal_before = read_and_assert_clean_ata(fee_ata, &out_mint_arr, &fee_pda_arr)?;
    let in_bal_before = read_and_assert_clean_ata(vault_in_ata, &in_mint_arr, &auth_arr)?;
    let out_bal_before = read_and_assert_clean_ata(vault_out_ata, &out_mint_arr, &auth_arr)?;
    let vault_lamports_before = vault.lamports();
    let auth_lamports_before = vault_auth.lamports();
    let rent = Rent::get()?;
    let min_rent = rent.try_minimum_balance(VAULT_STATE_LEN)?;

    let is_wsol_in = input_mint.address() == &WSOL_MINT;
    let pinned_tomb = {
        let mut st = vault.try_borrow_mut()?;
        if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
            return Err(ProgramError::Custom(ERR_INVALID_STATE));
        }
        if st[OFF_STATUS] != STATUS_ACTIVE {
            return Err(ProgramError::Custom(ERR_FROZEN));
        }
        let cur_nonce = read_u64_le(&st, OFF_NONCE);
        if expected_nonce != cur_nonce {
            return Err(ProgramError::Custom(ERR_BAD_NONCE));
        }
        if is_wsol_in {
            let per_tx_cap = read_u64_le(&st, OFF_PER_TX_CAP);
            if max_in > per_tx_cap {
                return Err(ProgramError::Custom(ERR_CAP_EXCEEDED));
            }
            check_and_update_velocity(&mut st, clock.slot, max_in)?;
        } else {
            check_and_update_velocity(&mut st, clock.slot, 0)?;
        }

        let cur_vid = st[OFF_PRIMARY_VID];
        let cur_pkh = read_32(&st, OFF_PRIMARY_PKH);
        let prim_leaf = st[OFF_PRIM_XMSS_LEAF];
        let msg_full = sha256(&[
            b"QBTSTD:SWAP:v23",
            &prog_addr,
            &vault_addr,
            &cur_nonce.to_le_bytes(),
            &in_mint_arr,
            &out_mint_arr,
            &max_in.to_le_bytes(),
            &min_out_net.to_le_bytes(),
            &fee_bps.to_le_bytes(),
            &expiry_slot.to_le_bytes(),
            &route_hash,
        ]);
        verify_primary_pq_authority(
            &prog_addr,
            cur_vid,
            &vault_addr,
            prim_leaf,
            &cur_pkh,
            &msg_full,
            sig_slice,
            sysvar_ixs,
            current_ix,
        )?;
        if cur_vid == VERIFIER_WOTS16_SHA256 {
            st[OFF_PRIM_XMSS_LEAF] = prim_leaf.saturating_add(1);
        }
        st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
        st[OFF_LAST_HEARTBEAT_TS..OFF_LAST_HEARTBEAT_TS + 8].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
        st[OFF_HEIR_ACTIVE] = 0;
        st[OFF_HEIR_READY_TS..OFF_HEIR_READY_TS + 8].fill(0);
        read_32(&st, OFF_TOMB_ADDR)
    };

    // Remaining-Accounts Firewall + Stack-Allocated CPI Account Builder (zero heap alloc!)
    let n_rem = jup_rem.len();
    let mut cpi_metas: [InstructionAccount; MAX_JUP_ACCS] = core::array::from_fn(|_| InstructionAccount::readonly(vault_auth.address()));
    let mut cpi_views: [&AccountView; MAX_JUP_ACCS] = [vault_auth; MAX_JUP_ACCS];
    let mut r_idx = 0usize;
    while r_idx < n_rem {
        let acc = &jup_rem[r_idx];
        if ct_eq_32(acc.address().as_array(), &pinned_tomb)
            || acc.owned_by(&STAKE_PROGRAM_ID)
            || acc.address() == vault.address()
            || (acc.owned_by(program_id) && acc.is_writable())
        {
            return Err(ProgramError::Custom(ERR_FORBIDDEN_REMAINING_ACCOUNT));
        }
        let is_pda_signer = acc.address() == &expected_auth;
        cpi_metas[r_idx] = match (acc.is_writable(), acc.is_signer() || is_pda_signer) {
            (true, true) => InstructionAccount::writable_signer(acc.address()),
            (true, false) => InstructionAccount::writable(acc.address()),
            (false, true) => InstructionAccount::readonly_signer(acc.address()),
            (false, false) => InstructionAccount::readonly(acc.address()),
        };
        cpi_views[r_idx] = acc;
        r_idx += 1;
    }

    let bump_seed = [auth_bump];
    let seeds = [
        Seed::from(VAULT_AUTH_SEED),
        Seed::from(vault_addr.as_slice()),
        Seed::from(bump_seed.as_slice()),
    ];
    let signer = [Signer::from(&seeds)];

    // 1. Real invoke_signed CPI into Jupiter v6 with route_data & validated remaining accounts
    let jup_ix = InstructionView {
        program_id: &JUPITER_V6_PROGRAM_ID,
        accounts: &cpi_metas[..n_rem],
        data: route_data,
    };
    pinocchio::cpi::invoke_signed_with_bounds::<MAX_JUP_ACCS, _>(&jup_ix, &cpi_views[..n_rem], &signer)?;

    // 2. Post-CPI Native SOL & ATA Invariant Verification
    let vault_lamports_after = vault.lamports();
    if vault_lamports_after < min_rent {
        return Err(ProgramError::Custom(ERR_RENT_FLOOR_VIOLATED));
    }
    if vault_lamports_after < vault_lamports_before {
        return Err(ProgramError::Custom(ERR_NATIVE_SOL_DRAIN));
    }
    let auth_lamports_after = vault_auth.lamports();
    let min_allowed_auth = if is_wsol_in {
        auth_lamports_before.saturating_sub(max_in)
    } else {
        auth_lamports_before
    };
    if auth_lamports_after < min_allowed_auth {
        return Err(ProgramError::Custom(ERR_NATIVE_SOL_DRAIN));
    }

    let in_bal_after = read_and_assert_clean_ata(vault_in_ata, &in_mint_arr, &auth_arr)?;
    let out_bal_after = read_and_assert_clean_ata(vault_out_ata, &out_mint_arr, &auth_arr)?;

    let spent = in_bal_before.saturating_sub(in_bal_after);
    let auth_sol_spent = auth_lamports_before.saturating_sub(auth_lamports_after);
    let total_in_spent = if is_wsol_in {
        spent.checked_add(auth_sol_spent).ok_or(ProgramError::Custom(ERR_CAP_EXCEEDED))?
    } else {
        spent
    };
    if total_in_spent > max_in {
        return Err(ProgramError::Custom(ERR_CAP_EXCEEDED));
    }
    let received = out_bal_after.saturating_sub(out_bal_before);
    let protocol_fee = ((received as u128).saturating_mul(fee_bps as u128) / 10_000u128) as u64;
    let net_received = received.saturating_sub(protocol_fee);
    if net_received < min_out_net {
        return Err(ProgramError::Custom(ERR_SLIPPAGE_EXCEEDED));
    }

    // 3. Real invoke_signed SPL Token / Token-2022 TransferChecked CPI for protocol_fee -> QBTSTD_FLYWHEEL_FEE_PDA!
    if protocol_fee > 0 {
        let mut xfer_data = [0u8; 10];
        xfer_data[0] = 12; // TokenInstruction::TransferChecked
        xfer_data[1..9].copy_from_slice(&protocol_fee.to_le_bytes());
        xfer_data[9] = out_decimals;
        let fee_metas = [
            InstructionAccount::writable(vault_out_ata.address()),
            InstructionAccount::readonly(output_mint.address()),
            InstructionAccount::writable(fee_ata.address()),
            InstructionAccount::readonly_signer(vault_auth.address()),
        ];
        let fee_ix = InstructionView {
            program_id: out_token_prog.address(),
            accounts: &fee_metas,
            data: &xfer_data,
        };
        invoke_signed(&fee_ix, &[vault_out_ata, output_mint, fee_ata, vault_auth], &signer)?;

        let fee_bal_after = read_and_assert_clean_ata(fee_ata, &out_mint_arr, &fee_pda_arr)?;
        if fee_bal_after != fee_bal_before.saturating_add(protocol_fee) {
            return Err(ProgramError::Custom(ERR_FEE_TRANSFER_MISMATCH));
        }
    }

    Ok(())
}


// ===========================================================================
// Gasless No-Deadline SPL / Token-2022 XMSS-64 Voucher Claim (0x1e)
// ===========================================================================

/// 0x1e: Gasless, No-Deadline SPL / Token-2022 Voucher Claim (relayer pays tx fee; 0-SOL recipient never signs).
/// Accounts: [0] vault (writable), [1] tombstone PDA (writable), [2] vault_auth PDA,
///           [3] vault_token_ata (writable, owner==vault_auth), [4] recipient_ata (writable, != vault_token_ata),
///           [5] mint (SPL Token or safe Token-2022), [6] token_program, [7] sysvar_ixs
/// Data: leaf_index(1) | amount(8) | sig_752(752) = 761 B
fn ix_token_voucher_claim(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 8 || data.len() != 9 + XMSS_SIG_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let (second, tail) = rest.split_at_mut(1);
    let tomb = &mut second[0];
    let vault_auth = &tail[0];
    let vault_token_ata = &tail[1];
    let recipient_ata = &tail[2];
    let mint = &tail[3];
    let token_prog = &tail[4];
    let sysvar_ixs = &tail[5];

    if !vault.owned_by(program_id) || !vault.is_writable() || !tomb.owned_by(program_id) || !tomb.is_writable()
        || !vault_token_ata.is_writable() || !recipient_ata.is_writable()
    {
        return Err(ProgramError::IncorrectProgramId);
    }
    if token_prog.address() != &SPL_TOKEN_PROGRAM_ID && token_prog.address() != &TOKEN_2022_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !mint.owned_by(token_prog.address()) || !vault_token_ata.owned_by(token_prog.address()) || !recipient_ata.owned_by(token_prog.address()) {
        return Err(ProgramError::IncorrectProgramId);
    }
    if vault_token_ata.address() == recipient_ata.address() {
        return Err(ProgramError::Custom(ERR_SELF_TRANSFER));
    }
    verify_top_level_ix(sysvar_ixs, program_id, IX_TOKEN_VOUCHER_CLAIM)?;
    validate_mint_safe(mint)?;

    let leaf_index = data[0];
    if leaf_index >= 64 {
        return Err(ProgramError::Custom(ERR_LEAF_ORDER_OR_SPENT));
    }
    let amount = read_u64_le(data, 1);
    if amount == 0 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let sig = &data[9..9 + XMSS_SIG_LEN];

    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();
    let mint_arr = *mint.address().as_array();
    let (expected_auth, auth_bump) = Address::find_program_address(&[VAULT_AUTH_SEED, &vault_addr], program_id);
    if vault_auth.address() != &expected_auth {
        return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
    }
    let auth_arr = *expected_auth.as_array();

    // Assert vault_token_ata is clean (owned by vault_auth, zero delegate/close_authority) and recipient_ata matches mint
    let _v_bal_before = read_and_assert_clean_ata(vault_token_ata, &mint_arr, &auth_arr)?;
    let recipient_owner = {
        let rd = recipient_ata.try_borrow()?;
        if rd.len() < 165 || !ct_eq_32(&read_32(&rd, 0), &mint_arr) || rd[108] != 1 {
            return Err(ProgramError::Custom(ERR_ATA_HIJACKED));
        }
        read_32(&rd, 32)
    };
    let decimals = {
        let md = mint.try_borrow()?;
        if md.len() < 45 { return Err(ProgramError::InvalidAccountData); }
        md[44]
    };

    let (voucher_root, pinned_tomb) = {
        let st = vault.try_borrow()?;
        if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
            return Err(ProgramError::Custom(ERR_INVALID_STATE));
        }
        if st[OFF_STATUS] != STATUS_ACTIVE {
            return Err(ProgramError::Custom(ERR_FROZEN));
        }
        (read_32(&st, OFF_VOUCHER_ROOT), read_32(&st, OFF_TOMB_ADDR))
    };
    if is_zero_32(&voucher_root) {
        return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
    }
    if !ct_eq_32(tomb.address().as_array(), &pinned_tomb) {
        return Err(ProgramError::Custom(ERR_BAD_TOMBSTONE));
    }

    // Irreversible out-of-order Tombstone bitmap check + burn BEFORE CPI
    {
        let mut td = tomb.try_borrow_mut()?;
        if td.len() < TOMB_STATE_LEN || &td[TOMB_OFF_MAGIC..TOMB_OFF_MAGIC + 8] != TOMB_MAGIC {
            return Err(ProgramError::Custom(ERR_BAD_TOMBSTONE));
        }
        let bm = read_u64_le(&td, TOMB_OFF_VOUCHER_BITMAP);
        let bit = 1u64 << (leaf_index as u32);
        if (bm & bit) != 0 {
            return Err(ProgramError::Custom(ERR_LEAF_ALREADY_USED));
        }
        let msg_full = sha256(&[
            b"QBTSTD:TOKVOUCH:v23",
            &prog_addr,
            &vault_addr,
            &mint_arr,
            token_prog.address().as_ref(),
            &[decimals],
            &recipient_owner,
            recipient_ata.address().as_ref(),
            &amount.to_le_bytes(),
            &[leaf_index],
        ]);
        let mut m16 = [0u8; 16];
        m16.copy_from_slice(&msg_full[..16]);
        if !verify_xmss64_wots16(&prog_addr, &vault_addr, TREE_VOUCHER, leaf_index, &m16, sig, &voucher_root) {
            return Err(ProgramError::Custom(ERR_BAD_WOTS_SIG));
        }
        td[TOMB_OFF_VOUCHER_BITMAP..TOMB_OFF_VOUCHER_BITMAP + 8].copy_from_slice(&(bm | bit).to_le_bytes());
        let cnt = read_u64_le(&td, TOMB_OFF_VOUCHER_COUNT).saturating_add(1);
        td[TOMB_OFF_VOUCHER_COUNT..TOMB_OFF_VOUCHER_COUNT + 8].copy_from_slice(&cnt.to_le_bytes());
    }

    // Real invoke_signed SPL Token / Token-2022 TransferChecked CPI signed by vault_auth
    let bump_seed = [auth_bump];
    let seeds = [
        Seed::from(VAULT_AUTH_SEED),
        Seed::from(vault_addr.as_slice()),
        Seed::from(bump_seed.as_slice()),
    ];
    let signer = [Signer::from(&seeds)];
    let mut xfer_data = [0u8; 10];
    xfer_data[0] = 12; // TokenInstruction::TransferChecked
    xfer_data[1..9].copy_from_slice(&amount.to_le_bytes());
    xfer_data[9] = decimals;
    let metas = [
        InstructionAccount::writable(vault_token_ata.address()),
        InstructionAccount::readonly(mint.address()),
        InstructionAccount::writable(recipient_ata.address()),
        InstructionAccount::readonly_signer(vault_auth.address()),
    ];
    let ix = InstructionView { program_id: token_prog.address(), accounts: &metas, data: &xfer_data };
    invoke_signed(&ix, &[vault_token_ata, mint, recipient_ata, vault_auth], &signer)?;

    // Post-CPI clean ATA invariant check
    let _v_bal_after = read_and_assert_clean_ata(vault_token_ata, &mint_arr, &auth_arr)?;
    Ok(())
}

// ===========================================================================
// Pending Large-Withdrawal Timelock Queue + Cancel-Only Guardian (0x1f..0x21)
// ===========================================================================

/// 0x1f: Configure Cancel-Only Guardian & Large-Withdrawal Timelock (Primary PQ Authority).
/// Accounts: [0] vault (writable), [1] sysvar_ixs
/// Data: guardian_pubkey(32, all-zero disables) | wd_timelock_secs(8: 1h..=7d) | expected_nonce(8) | sig(..) = 48+ B
fn ix_config_guardian(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 2 || data.len() < 48 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let sysvar_ixs = &rest[0];
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (_num, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_CONFIG_GUARDIAN)?;

    let guardian_pk = read_32(data, 0);
    let wd_timelock = read_i64_le(data, 32);
    let expected_nonce = read_u64_le(data, 40);
    if wd_timelock < MIN_WD_TIMELOCK_SECS || wd_timelock > MAX_WD_TIMELOCK_SECS {
        return Err(ProgramError::InvalidInstructionData);
    }

    let vault_addr = *vault.address().as_array();
    let prog_addr = *program_id.as_array();
    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    if st[OFF_STATUS] != STATUS_ACTIVE {
        return Err(ProgramError::Custom(ERR_FROZEN));
    }
    if st[OFF_WD_ACTIVE] != 0 {
        return Err(ProgramError::Custom(ERR_WD_ALREADY_ACTIVE));
    }
    let cur_guardian = read_32(&st, OFF_GUARDIAN_PUBKEY);
    if !is_zero_32(&cur_guardian) {
        // Stolen hot Primary key can NEVER remove/replace an active Guardian or shorten its timelock!
        // Only offline Kill-tree recovery (0x17) or Heir takeover (0x1c) resets OFF_GUARDIAN_PUBKEY.
        let cur_tlock = read_i64_le(&st, OFF_WD_TIMELOCK_SECS);
        if !ct_eq_32(&guardian_pk, &cur_guardian) || wd_timelock < cur_tlock {
            return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
        }
    }
    let cur_nonce = read_u64_le(&st, OFF_NONCE);
    if expected_nonce != cur_nonce {
        return Err(ProgramError::Custom(ERR_BAD_NONCE));
    }

    let cur_vid = st[OFF_PRIMARY_VID];
    let cur_pkh = read_32(&st, OFF_PRIMARY_PKH);
    let prim_leaf = st[OFF_PRIM_XMSS_LEAF];
    let msg_full = sha256(&[
        b"QBTSTD:GUARDCFG:v23",
        &prog_addr,
        &vault_addr,
        &cur_nonce.to_le_bytes(),
        &guardian_pk,
        &wd_timelock.to_le_bytes(),
    ]);
    verify_primary_pq_authority(
        &prog_addr, cur_vid, &vault_addr, prim_leaf, &cur_pkh, &msg_full, &data[48..], sysvar_ixs, current_ix,
    )?;
    if cur_vid == VERIFIER_WOTS16_SHA256 {
        st[OFF_PRIM_XMSS_LEAF] = prim_leaf.saturating_add(1);
    }
    let clock = Clock::get()?;
    st[OFF_GUARDIAN_PUBKEY..OFF_GUARDIAN_PUBKEY + 32].copy_from_slice(&guardian_pk);
    st[OFF_WD_TIMELOCK_SECS..OFF_WD_TIMELOCK_SECS + 8].copy_from_slice(&wd_timelock.to_le_bytes());
    st[OFF_LAST_HEARTBEAT_TS..OFF_LAST_HEARTBEAT_TS + 8].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
    st[OFF_HEIR_ACTIVE] = 0;
    st[OFF_HEIR_READY_TS..OFF_HEIR_READY_TS + 8].fill(0);
    st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
    Ok(())
}

/// 0x20: Queue (mode=0, PQ-signed) or Execute (mode=1, after timelock) a Large SOL Withdrawal.
/// Accounts: [0] vault (writable), [1] dest (writable on mode=1), [2] sysvar_ixs
/// Data:
///   mode=0: 0(1) | amount(8) | expected_nonce(8) | sig(..)
///   mode=1: 1(1)
fn ix_queue_or_exec_large_withdrawal(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 3 || data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let (second, tail) = rest.split_at_mut(1);
    let dest = &mut second[0];
    let sysvar_ixs = &tail[0];
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    if vault.address() == dest.address() {
        return Err(ProgramError::Custom(ERR_SELF_TRANSFER));
    }
    let (_num, current_ix) = verify_top_level_ix(sysvar_ixs, program_id, IX_QUEUE_OR_EXEC_LARGE_WITHDRAWAL)?;
    let clock = Clock::get()?;
    let mode = data[0];

    if mode == 0 {
        if data.len() < 17 {
            return Err(ProgramError::InvalidInstructionData);
        }
        let amount = read_u64_le(data, 1);
        let expected_nonce = read_u64_le(data, 9);
        if amount == 0 {
            return Err(ProgramError::InvalidInstructionData);
        }
        let vault_addr = *vault.address().as_array();
        let prog_addr = *program_id.as_array();
        let mut st = vault.try_borrow_mut()?;
        if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
            return Err(ProgramError::Custom(ERR_INVALID_STATE));
        }
        if st[OFF_STATUS] != STATUS_ACTIVE {
            return Err(ProgramError::Custom(ERR_FROZEN));
        }
        if st[OFF_WD_ACTIVE] != 0 {
            return Err(ProgramError::Custom(ERR_WD_ALREADY_ACTIVE));
        }
        let cur_nonce = read_u64_le(&st, OFF_NONCE);
        if expected_nonce != cur_nonce {
            return Err(ProgramError::Custom(ERR_BAD_NONCE));
        }
        let cur_vid = st[OFF_PRIMARY_VID];
        let cur_pkh = read_32(&st, OFF_PRIMARY_PKH);
        let prim_leaf = st[OFF_PRIM_XMSS_LEAF];
        let msg_full = sha256(&[
            b"QBTSTD:WDQUEUE:v23",
            &prog_addr,
            &vault_addr,
            &cur_nonce.to_le_bytes(),
            dest.address().as_ref(),
            &amount.to_le_bytes(),
        ]);
        verify_primary_pq_authority(
            &prog_addr, cur_vid, &vault_addr, prim_leaf, &cur_pkh, &msg_full, &data[17..], sysvar_ixs, current_ix,
        )?;
        if cur_vid == VERIFIER_WOTS16_SHA256 {
            st[OFF_PRIM_XMSS_LEAF] = prim_leaf.saturating_add(1);
        }
        let tlock = read_i64_le(&st, OFF_WD_TIMELOCK_SECS);
        let ready_ts = clock.unix_timestamp.saturating_add(tlock);
        st[OFF_WD_ACTIVE] = 1;
        st[OFF_WD_DEST..OFF_WD_DEST + 32].copy_from_slice(dest.address().as_ref());
        st[OFF_WD_AMOUNT..OFF_WD_AMOUNT + 8].copy_from_slice(&amount.to_le_bytes());
        st[OFF_WD_READY_TS..OFF_WD_READY_TS + 8].copy_from_slice(&ready_ts.to_le_bytes());
        st[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&(cur_nonce + 1).to_le_bytes());
        st[OFF_LAST_HEARTBEAT_TS..OFF_LAST_HEARTBEAT_TS + 8].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
        st[OFF_HEIR_ACTIVE] = 0;
        st[OFF_HEIR_READY_TS..OFF_HEIR_READY_TS + 8].fill(0);
        Ok(())
    } else if mode == 1 {
        if !dest.is_writable() {
            return Err(ProgramError::IncorrectProgramId);
        }
        let amount = {
            let mut st = vault.try_borrow_mut()?;
            if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
                return Err(ProgramError::Custom(ERR_INVALID_STATE));
            }
            if st[OFF_STATUS] != STATUS_ACTIVE {
                return Err(ProgramError::Custom(ERR_FROZEN));
            }
            if st[OFF_WD_ACTIVE] != 1 {
                return Err(ProgramError::Custom(ERR_NO_PENDING_WD));
            }
            let ready_ts = read_i64_le(&st, OFF_WD_READY_TS);
            if clock.unix_timestamp < ready_ts {
                return Err(ProgramError::Custom(ERR_TIMELOCK_NOT_ELAPSED));
            }
            let pinned_dest = read_32(&st, OFF_WD_DEST);
            if !ct_eq_32(dest.address().as_array(), &pinned_dest) {
                return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
            }
            let amt = read_u64_le(&st, OFF_WD_AMOUNT);
            st[OFF_WD_ACTIVE] = 0;
            st[OFF_WD_DEST..OFF_WD_DEST + 32].fill(0);
            st[OFF_WD_AMOUNT..OFF_WD_AMOUNT + 8].fill(0);
            st[OFF_WD_READY_TS..OFF_WD_READY_TS + 8].fill(0);
            amt
        };
        let rent = Rent::get()?;
        let min_rent = rent.try_minimum_balance(VAULT_STATE_LEN)?;
        let cur_lam = vault.lamports();
        if cur_lam < min_rent.saturating_add(amount) {
            return Err(ProgramError::Custom(ERR_RENT_FLOOR_VIOLATED));
        }
        vault.set_lamports(cur_lam - amount);
        dest.set_lamports(dest.lamports().checked_add(amount).ok_or(ProgramError::ArithmeticOverflow)?);
        Ok(())
    } else {
        Err(ProgramError::InvalidInstructionData)
    }
}

/// 0x21: Cancel-Only Guardian — cancels any in-flight large withdrawal and optionally freezes the vault.
/// ZERO spend path, ZERO key-rotation path, ZERO unfreeze path.
/// Accounts: [0] vault (writable), [1] guardian (signer), [2] sysvar_ixs
/// Data: also_freeze(1: 0=cancel only, 1=cancel + freeze)
fn ix_guardian_cancel(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 3 || data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (first, rest) = accounts.split_at_mut(1);
    let vault = &mut first[0];
    let guardian = &rest[0];
    let sysvar_ixs = &rest[1];
    if !vault.owned_by(program_id) || !vault.is_writable() {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !guardian.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    verify_top_level_ix(sysvar_ixs, program_id, IX_GUARDIAN_CANCEL)?;

    let also_freeze = data[0];
    let mut st = vault.try_borrow_mut()?;
    if st.len() < VAULT_STATE_LEN || &st[OFF_MAGIC..OFF_MAGIC + 8] != VAULT_MAGIC {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }
    let pinned_guardian = read_32(&st, OFF_GUARDIAN_PUBKEY);
    if is_zero_32(&pinned_guardian) {
        return Err(ProgramError::Custom(ERR_GUARDIAN_NOT_SET));
    }
    if !ct_eq_32(guardian.address().as_array(), &pinned_guardian) {
        return Err(ProgramError::Custom(ERR_BAD_AUTHORITY));
    }
    st[OFF_WD_ACTIVE] = 0;
    st[OFF_WD_DEST..OFF_WD_DEST + 32].fill(0);
    st[OFF_WD_AMOUNT..OFF_WD_AMOUNT + 8].fill(0);
    st[OFF_WD_READY_TS..OFF_WD_READY_TS + 8].fill(0);
    if also_freeze != 0 {
        st[OFF_STATUS] = STATUS_FROZEN;
    }
    Ok(())
}
