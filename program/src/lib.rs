#![no_std]

use core::mem::MaybeUninit;
use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::{Seed, Signer, invoke_signed_with_bounds},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{Sysvar, clock::Clock, rent::Rent},
};
use pinocchio_system::instructions::CreateAccount;

pinocchio::program_entrypoint!(process_instruction);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

// ---------------------------------------------------------------------------
// Constants & Program IDs
// ---------------------------------------------------------------------------

pub const DOMAIN_TAG: &[u8; 8] = b"QS-PV-v1";
pub const CASH_NOTE_MAGIC: &[u8; 8] = b"QS-CN-v1";
pub const CASH_NOTE_SIGN_DOMAIN: &[u8; 10] = b"QS-NOTE-v1";
pub const VAULT_SEED_PREFIX: &[u8] = b"qs-pv-v1";
pub const NOTE_SEED_PREFIX: &[u8] = b"qs-note-v1";

pub const SPL_TOKEN_ID: Address =
    Address::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const TOKEN_2022_ID: Address =
    Address::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");

pub const STATUS_ACTIVE: u8 = 0;
pub const STATUS_FROZEN: u8 = 1;

pub const MAX_MINTS: usize = 8;
pub const MAX_PROGS: usize = 8;
pub const MAX_CPI_REMAINING: usize = 16;

// Token-2022 extension IDs rejected by default in v1 (ATK-08)
const EXT_PERMANENT_DELEGATE: u16 = 12;
const EXT_TRANSFER_HOOK: u16 = 14;

// WOTS+ Merkle parameters (128-bit elements, 160-bit message digest + 3 checksum chains)
const WOTS_ELEM_LEN: usize = 16;
const WOTS_DATA_CHAINS: usize = 40;
const WOTS_CSUM_CHAINS: usize = 3;
const WOTS_CHAINS: usize = WOTS_DATA_CHAINS + WOTS_CSUM_CHAINS; // 43
const WOTS_SIG_LEN: usize = WOTS_CHAINS * WOTS_ELEM_LEN; // 688
const MAX_MERKLE_DEPTH: usize = 16;

// Instruction discriminators
pub const IX_INITIALIZE_VAULT: u8 = 0;
pub const IX_DELEGATE_EXECUTE_CPI: u8 = 1;
pub const IX_ROOT_ACTION: u8 = 2;
pub const IX_WATCHTOWER_FREEZE: u8 = 3;
pub const IX_HEARTBEAT_CHECKIN: u8 = 4;
pub const IX_DURESS_TRIGGER: u8 = 5;
pub const IX_HEIR_RECOVER: u8 = 6;
pub const IX_INIT_CASH_NOTE: u8 = 7;
pub const IX_REDEEM_CASH_NOTE: u8 = 8;
pub const IX_DELEGATE_TRANSFER_SOL: u8 = 9;
pub const IX_RECLAIM_CASH_NOTE: u8 = 10;

// RootAction tags
pub const ACTION_FREEZE: u8 = 1;
pub const ACTION_UNFREEZE: u8 = 2;
pub const ACTION_ROTATE_WATCHTOWER: u8 = 3;
pub const ACTION_SET_POLICY_DIFF: u8 = 4;
pub const ACTION_ROTATE_ROOT: u8 = 5;
pub const ACTION_HEARTBEAT: u8 = 6;

// ---------------------------------------------------------------------------
// Custom Error Codes (all fail-closed, deterministic for ATK-01..14)
// ---------------------------------------------------------------------------

#[repr(u32)]
pub enum VaultError {
    InvalidInstruction = 1,
    InvalidVaultAccount = 2,
    Unauthorized = 3,
    VaultFrozen = 4,               // ATK-12
    ReentrancyDetected = 5,        // ATK-07
    ProgramNotAllowlisted = 6,     // Allowlist enforcement
    DuplicateAccount = 7,          // ATK-06
    ExceedsMaxPerTx = 8,           // ATK-01, ATK-09
    ExceedsEpochCap = 9,           // ATK-01, ATK-09
    DelegateApprovalForbidden = 10,// ATK-03
    AuthorityMutated = 11,         // ATK-04
    RentBleedOrClose = 12,         // ATK-05
    UnsafeToken2022Extension = 13, // ATK-08
    MintNotAllowlisted = 14,       // Allowlist enforcement
    BadRootSignature = 15,         // ATK-13, ATK-14
    BadRootNonce = 16,             // ATK-13, CTL-05 replay
    HeartbeatUnauthorized = 17,    // ATK-10
    WatchtowerFreezeOnly = 18,     // ATK-11
    HeirNotReady = 19,             // CTL-04
    DuressAlreadyUsed = 20,        // CTL-03
    DuressExceedsCap = 21,         // CTL-03
    InvalidCashNote = 22,          // RedeemCashNote
    CashNoteAlreadyBurned = 23,    // RedeemCashNote
    MathOverflow = 24,
    LeafIndexReused = 25,          // ATK-19 monotonic WOTS+ leaf anti-reuse
    CashNoteExpired = 26,          // RedeemCashNote / InitCashNote past expiry
    CashNoteNotExpired = 27,       // ReclaimCashNote before expiry
    CashNoteNoExpiry = 28,         // ReclaimCashNote on forever bearer note
}

impl From<VaultError> for ProgramError {
    #[inline(always)]
    fn from(e: VaultError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

// ---------------------------------------------------------------------------
// Vault PDA Layout (1,328 bytes, fixed, zero-alloc)
// ---------------------------------------------------------------------------
// 0..8      : magic ("QS-PV-v1")
// 8         : version (1)
// 9         : bump
// 10        : status (0 = ACTIVE, 1 = FROZEN)
// 11        : busy (0 = IDLE, 1 = BUSY)
// 12        : chain_id (0 = devnet, 1 = mainnet, ...)
// 13        : mint_count (0..=8)
// 14        : allow_prog_count (0..=8)
// 15        : freeze_mask (1 = root_only, 2 = watchtower_or_root)
// 16..24    : root_nonce (u64 LE)
// 24..56    : vault_seed ([u8; 32])
// 56..88    : l_root_commitment ([u8; 32])
// 88..120   : delegate ([u8; 32])
// 120..152  : watchtower ([u8; 32])
// 152..184  : heartbeat_key ([u8; 32])
// 184..216  : heir ([u8; 32])
// 216..248  : duress_key ([u8; 32])
// 248..256  : duress_honeypot_cap (u64 LE)
// 256       : duress_used (u8)
// 257..260  : reserved
// 260..264  : min_leaf_index (u32 LE)
// 264..272  : heartbeat_interval_secs (i64 LE)
// 272..280  : last_heartbeat_ts (i64 LE)
// 280..368  : sol_policy (MintPolicy, 88 bytes)
// 368..1072 : mint_policies ([MintPolicy; 8], 704 bytes)
// 1072..1328: allow_progs ([[u8; 32]; 8], 256 bytes)

pub const MINT_POLICY_LEN: usize = 88;
pub const OFF_MAGIC: usize = 0;
pub const OFF_VERSION: usize = 8;
pub const OFF_BUMP: usize = 9;
pub const OFF_STATUS: usize = 10;
pub const OFF_BUSY: usize = 11;
pub const OFF_CHAIN_ID: usize = 12;
pub const OFF_MINT_COUNT: usize = 13;
pub const OFF_PROG_COUNT: usize = 14;
pub const OFF_FREEZE_MASK: usize = 15;
pub const OFF_ROOT_NONCE: usize = 16;
pub const OFF_VAULT_SEED: usize = 24;
pub const OFF_ROOT_COMMIT: usize = 56;
pub const OFF_DELEGATE: usize = 88;
pub const OFF_WATCHTOWER: usize = 120;
pub const OFF_HEARTBEAT_KEY: usize = 152;
pub const OFF_HEIR: usize = 184;
pub const OFF_DURESS_KEY: usize = 216;
pub const OFF_DURESS_CAP: usize = 248;
pub const OFF_DURESS_USED: usize = 256;
pub const OFF_MIN_LEAF_INDEX: usize = 260;
pub const OFF_HB_INTERVAL: usize = 264;
pub const OFF_LAST_HB: usize = 272;
pub const OFF_SOL_POLICY: usize = 280;
pub const OFF_MINT_POLICIES: usize = 368;
pub const OFF_ALLOW_PROGS: usize = 1072;
pub const VAULT_STATE_LEN: usize = 1328;

// Cash Note PDA layout (89 bytes)
// 0..8   : magic ("QS-CN-v1")
// 8..40  : commitment ([u8; 32])
// 40..48 : amount (u64 LE)
// 48     : burned (u8)
// 49..81 : creator ([u8; 32])
// 81..89 : expires_at (i64 LE; 0 = forever bearer note, >0 = unix timestamp)
pub const OFF_NOTE_BURNED: usize = 48;
pub const OFF_NOTE_CREATOR: usize = 49;
pub const OFF_NOTE_EXPIRES_AT: usize = 81;
pub const CASH_NOTE_LEN: usize = 89;

// ---------------------------------------------------------------------------
// Helpers: Byte read/write & SHA-256 syscall
// ---------------------------------------------------------------------------

#[inline(always)]
fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline(always)]
fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline(always)]
fn read_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline(always)]
fn read_i64(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline(always)]
fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline(always)]
fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline(always)]
fn write_i64(buf: &mut [u8], off: usize, v: i64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline(always)]
fn read_32(buf: &[u8], off: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&buf[off..off + 32]);
    out
}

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
        let _ = parts;
        let _ = out;
        unreachable!();
    }
}

#[inline(always)]
fn is_valid_vault(vault: &AccountView, program_id: &Address) -> Result<(), ProgramError> {
    if !vault.owned_by(program_id) || vault.data_len() != VAULT_STATE_LEN {
        return Err(VaultError::InvalidVaultAccount.into());
    }
    let data = vault.try_borrow()?;
    if &data[OFF_MAGIC..OFF_MAGIC + 8] != DOMAIN_TAG || data[OFF_VERSION] != 1 {
        return Err(VaultError::InvalidVaultAccount.into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// MintPolicy Layout (88 bytes)
// ---------------------------------------------------------------------------
// 0..32  : mint ([u8; 32], all zeros for native SOL)
// 32..40 : max_per_tx (u64)
// 40..48 : epoch_cap (u64)
// 48..56 : epoch_len_secs (i64)
// 56..64 : epoch_start_ts (i64)
// 64..72 : cur_epoch_spent (u64)
// 72..80 : prev_epoch_spent (u64)
// 80..88 : flags (u64, bit 0 = enabled)

fn check_and_debit_policy(
    buf: &mut [u8],
    off: usize,
    delta: u64,
    now: i64,
) -> Result<(), ProgramError> {
    if delta == 0 {
        return Ok(());
    }
    let flags = read_u64(buf, off + 80);
    if (flags & 1) == 0 {
        return Err(VaultError::MintNotAllowlisted.into());
    }
    let max_per_tx = read_u64(buf, off + 32);
    if delta > max_per_tx {
        return Err(VaultError::ExceedsMaxPerTx.into());
    }
    let epoch_cap = read_u64(buf, off + 40);
    let epoch_len = read_i64(buf, off + 48);
    if epoch_len <= 0 {
        return Err(VaultError::InvalidVaultAccount.into());
    }
    let mut epoch_start = read_i64(buf, off + 56);
    let mut cur_spent = read_u64(buf, off + 64);
    let mut prev_spent = read_u64(buf, off + 72);

    if now >= epoch_start.saturating_add(epoch_len) {
        let epochs_passed = (now - epoch_start) / epoch_len;
        if epochs_passed == 1 {
            prev_spent = cur_spent;
            cur_spent = 0;
            epoch_start = epoch_start.saturating_add(epoch_len);
        } else {
            prev_spent = 0;
            cur_spent = 0;
            epoch_start = epoch_start.saturating_add(epochs_passed.saturating_mul(epoch_len));
        }
    }

    let elapsed_i64 = if now <= epoch_start {
        0
    } else if now - epoch_start >= epoch_len {
        epoch_len
    } else {
        now - epoch_start
    };
    let len_u128 = epoch_len as u128;
    let rem_u128 = (epoch_len - elapsed_i64) as u128;

    // Ceiling integer division for rolling 2-window overlap:
    // cur_spent + delta + ceil(prev_spent * (epoch_len - elapsed) / epoch_len) <= epoch_cap
    let weighted_prev = if prev_spent == 0 || rem_u128 == 0 {
        0u128
    } else {
        let prod = (prev_spent as u128)
            .checked_mul(rem_u128)
            .ok_or(VaultError::MathOverflow)?;
        (prod + len_u128 - 1) / len_u128
    };

    let total = (cur_spent as u128)
        .checked_add(delta as u128)
        .and_then(|v| v.checked_add(weighted_prev))
        .ok_or(VaultError::MathOverflow)?;

    if total > (epoch_cap as u128) {
        return Err(VaultError::ExceedsEpochCap.into());
    }

    cur_spent = cur_spent
        .checked_add(delta)
        .ok_or(VaultError::MathOverflow)?;

    write_i64(buf, off + 56, epoch_start);
    write_u64(buf, off + 64, cur_spent);
    write_u64(buf, off + 72, prev_spent);
    Ok(())
}

fn find_mint_policy_offset(buf: &[u8], mint: &[u8; 32]) -> Option<usize> {
    let count = buf[OFF_MINT_COUNT] as usize;
    let capped = if count > MAX_MINTS { MAX_MINTS } else { count };
    for i in 0..capped {
        let off = OFF_MINT_POLICIES + i * MINT_POLICY_LEN;
        if &buf[off..off + 32] == mint {
            return Some(off);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Token-2022 Extension Guard (ATK-08)
// ---------------------------------------------------------------------------

fn check_token2022_mint_safe(mint_acc: &AccountView) -> Result<(), ProgramError> {
    if !mint_acc.owned_by(&TOKEN_2022_ID) {
        return Ok(());
    }
    let data = mint_acc.try_borrow()?;
    if data.len() <= 166 {
        return Ok(());
    }
    // Byte 165 is AccountType (1 = Mint)
    if data[165] != 1 {
        return Err(VaultError::UnsafeToken2022Extension.into());
    }
    let mut cursor = 166usize;
    while cursor + 4 <= data.len() {
        let ext_type = read_u16(&data, cursor);
        let ext_len = read_u16(&data, cursor + 2) as usize;
        if ext_type == 0 {
            break;
        }
        if ext_type == EXT_PERMANENT_DELEGATE || ext_type == EXT_TRANSFER_HOOK {
            return Err(VaultError::UnsafeToken2022Extension.into());
        }
        let next = cursor
            .checked_add(4)
            .and_then(|v| v.checked_add(ext_len))
            .ok_or(VaultError::UnsafeToken2022Extension)?;
        if next > data.len() {
            return Err(VaultError::UnsafeToken2022Extension.into());
        }
        cursor = next;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// WOTS+ Merkle Verification for Offline PQ L_root (ATK-13, ATK-14, CTL-02/04/05)
// ---------------------------------------------------------------------------

#[inline(never)]
fn verify_wots_merkle(
    expected_root: &[u8; 32],
    digest: &[u8; 32],
    leaf_index: u32,
    depth: usize,
    sig: &[u8],
    proof: &[u8],
) -> Result<(), ProgramError> {
    if sig.len() != WOTS_SIG_LEN || depth > MAX_MERKLE_DEPTH || proof.len() != depth * 32 {
        return Err(VaultError::BadRootSignature.into());
    }

    let mut nibbles = [0u8; WOTS_CHAINS];
    let mut csum: u16 = 0;
    for i in 0..20 {
        let b = digest[i];
        let hi = b >> 4;
        let lo = b & 0x0f;
        nibbles[2 * i] = hi;
        nibbles[2 * i + 1] = lo;
        csum += (15 - hi as u16) + (15 - lo as u16);
    }
    nibbles[40] = ((csum >> 8) & 0x0f) as u8;
    nibbles[41] = ((csum >> 4) & 0x0f) as u8;
    nibbles[42] = (csum & 0x0f) as u8;

    let leaf_idx_le = leaf_index.to_le_bytes();
    let mut pk_buf = [0u8; WOTS_SIG_LEN];
    for c in 0..WOTS_CHAINS {
        let mut cur = [0u8; WOTS_ELEM_LEN];
        cur.copy_from_slice(&sig[c * WOTS_ELEM_LEN..(c + 1) * WOTS_ELEM_LEN]);
        let start = nibbles[c];
        for step in start..15 {
            let tag = [c as u8, step];
            let h = sha256(&[b"QS-WOTS", &leaf_idx_le, &tag, &cur]);
            cur.copy_from_slice(&h[..WOTS_ELEM_LEN]);
        }
        pk_buf[c * WOTS_ELEM_LEN..(c + 1) * WOTS_ELEM_LEN].copy_from_slice(&cur);
    }

    let mut node = sha256(&[b"QS-LEAF", &pk_buf]);
    let mut idx = leaf_index;
    for lvl in 0..depth {
        let sib = &proof[lvl * 32..(lvl + 1) * 32];
        node = if (idx & 1) == 0 {
            sha256(&[b"QS-NODE", &node, sib])
        } else {
            sha256(&[b"QS-NODE", sib, &node])
        };
        idx >>= 1;
    }

    if &node != expected_root {
        return Err(VaultError::BadRootSignature.into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Entrypoint Dispatch
// ---------------------------------------------------------------------------

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.is_empty() {
        return Err(VaultError::InvalidInstruction.into());
    }
    match instruction_data[0] {
        IX_INITIALIZE_VAULT => ix_initialize_vault(program_id, accounts, &instruction_data[1..]),
        IX_DELEGATE_EXECUTE_CPI => {
            ix_delegate_execute_cpi(program_id, accounts, &instruction_data[1..])
        }
        IX_ROOT_ACTION => ix_root_action(program_id, accounts, &instruction_data[1..]),
        IX_WATCHTOWER_FREEZE => ix_watchtower_freeze(program_id, accounts),
        IX_HEARTBEAT_CHECKIN => ix_heartbeat_checkin(program_id, accounts),
        IX_DURESS_TRIGGER => ix_duress_trigger(program_id, accounts, &instruction_data[1..]),
        IX_HEIR_RECOVER => ix_heir_recover(program_id, accounts),
        IX_INIT_CASH_NOTE => ix_init_cash_note(program_id, accounts, &instruction_data[1..]),
        IX_REDEEM_CASH_NOTE => ix_redeem_cash_note(program_id, accounts, &instruction_data[1..]),
        IX_DELEGATE_TRANSFER_SOL => {
            ix_delegate_transfer_sol(program_id, accounts, &instruction_data[1..])
        }
        IX_RECLAIM_CASH_NOTE => ix_reclaim_cash_note(program_id, accounts, &instruction_data[1..]),
        _ => Err(VaultError::InvalidInstruction.into()),
    }
}

// ---------------------------------------------------------------------------
// 0x00: InitializeVault
// ---------------------------------------------------------------------------

#[inline(never)]
fn ix_initialize_vault(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // Expected data:
    // 0..32   : vault_seed
    // 32      : bump
    // 33      : chain_id
    // 34..66  : l_root_commitment
    // 66..98  : delegate
    // 98..130 : watchtower
    // 130..162: heartbeat_key
    // 162..194: heir
    // 194..226: duress_key
    // 226..234: duress_honeypot_cap (u64)
    // 234..242: heartbeat_interval_secs (i64)
    // 242..250: sol_max_per_tx (u64)
    // 250..258: sol_epoch_cap (u64)
    // 258..266: sol_epoch_len_secs (i64)
    if accounts.len() < 3 || data.len() < 266 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (payer_slice, rest) = accounts.split_at_mut(1);
    let payer = &payer_slice[0];
    let vault = &mut rest[0];
    if !payer.is_signer() || !vault.is_writable() {
        return Err(VaultError::Unauthorized.into());
    }

    let vault_seed = &data[0..32];
    let bump = data[32];
    let chain_id = data[33];
    let sol_max_per_tx = read_u64(data, 242);
    let sol_epoch_cap = read_u64(data, 250);
    let sol_epoch_len = read_i64(data, 258);
    let hb_interval = read_i64(data, 234);
    if sol_epoch_len <= 0 || hb_interval <= 0 || sol_max_per_tx > sol_epoch_cap {
        return Err(VaultError::InvalidInstruction.into());
    }
    // Reject delegate == heartbeat_key (would brick HeartbeatCheckIn)
    if &data[66..98] == &data[130..162] {
        return Err(VaultError::InvalidInstruction.into());
    }
    // Verify PDA derivation unconditionally (even if pre-allocated)
    let bump_arr = [bump];
    let expected_pda = Address::create_program_address(
        &[VAULT_SEED_PREFIX, vault_seed, &bump_arr],
        program_id,
    )
    .map_err(|_| ProgramError::from(VaultError::InvalidVaultAccount))?;
    if vault.address() != &expected_pda {
        return Err(VaultError::InvalidVaultAccount.into());
    }

    if vault.data_len() == 0 {
        let rent = Rent::get()?.try_minimum_balance(VAULT_STATE_LEN)?;
        let bump_arr = [bump];
        let seeds = [
            Seed::from(VAULT_SEED_PREFIX),
            Seed::from(vault_seed),
            Seed::from(&bump_arr),
        ];
        let signer = Signer::from(&seeds);
        CreateAccount {
            from: payer,
            to: vault,
            lamports: rent,
            space: VAULT_STATE_LEN as u64,
            owner: program_id,
        }
        .invoke_signed(&[signer])?;
    } else if !vault.owned_by(program_id) || vault.data_len() != VAULT_STATE_LEN {
        return Err(VaultError::InvalidVaultAccount.into());
    }

    let now = Clock::get()?.unix_timestamp;
    let mut state = vault.try_borrow_mut()?;
    if &state[OFF_MAGIC..OFF_MAGIC + 8] == DOMAIN_TAG {
        return Err(VaultError::InvalidVaultAccount.into());
    }

    state.fill(0);
    state[OFF_MAGIC..OFF_MAGIC + 8].copy_from_slice(DOMAIN_TAG);
    state[OFF_VERSION] = 1;
    state[OFF_BUMP] = bump;
    state[OFF_STATUS] = STATUS_ACTIVE;
    state[OFF_BUSY] = 0;
    state[OFF_CHAIN_ID] = chain_id;
    state[OFF_MINT_COUNT] = 0;
    state[OFF_PROG_COUNT] = 0;
    state[OFF_FREEZE_MASK] = 2; // watchtower | root
    write_u64(&mut state, OFF_ROOT_NONCE, 0);
    state[OFF_VAULT_SEED..OFF_VAULT_SEED + 32].copy_from_slice(vault_seed);
    state[OFF_ROOT_COMMIT..OFF_ROOT_COMMIT + 32].copy_from_slice(&data[34..66]);
    state[OFF_DELEGATE..OFF_DELEGATE + 32].copy_from_slice(&data[66..98]);
    state[OFF_WATCHTOWER..OFF_WATCHTOWER + 32].copy_from_slice(&data[98..130]);
    state[OFF_HEARTBEAT_KEY..OFF_HEARTBEAT_KEY + 32].copy_from_slice(&data[130..162]);
    state[OFF_HEIR..OFF_HEIR + 32].copy_from_slice(&data[162..194]);
    state[OFF_DURESS_KEY..OFF_DURESS_KEY + 32].copy_from_slice(&data[194..226]);
    write_u64(&mut state, OFF_DURESS_CAP, read_u64(data, 226));
    state[OFF_DURESS_USED] = 0;
    write_i64(&mut state, OFF_HB_INTERVAL, hb_interval);
    write_i64(&mut state, OFF_LAST_HB, now);

    // Native SOL MintPolicy (mint = [0u8; 32])
    write_u64(&mut state, OFF_SOL_POLICY + 32, read_u64(data, 242));
    write_u64(&mut state, OFF_SOL_POLICY + 40, read_u64(data, 250));
    write_i64(&mut state, OFF_SOL_POLICY + 48, sol_epoch_len);
    write_i64(&mut state, OFF_SOL_POLICY + 56, now);
    write_u64(&mut state, OFF_SOL_POLICY + 64, 0);
    write_u64(&mut state, OFF_SOL_POLICY + 72, 0);
    write_u64(&mut state, OFF_SOL_POLICY + 80, 1); // enabled
    Ok(())
}

// ---------------------------------------------------------------------------
// 0x01: DelegateExecuteCpi (Invariants 1, 2, 3, 4, 8)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct AtaSnapshot {
    rem_idx: usize,
    mint: [u8; 32],
    amount_before: u64,
    lamports_before: u64,
}

#[inline(never)]
fn ix_delegate_execute_cpi(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // Accounts: [vault_pda (w), delegate (s), target_program, ...remaining_accounts]
    // Data: cpi_data_len (u16 LE) | cpi_data | meta_flags (1 byte per remaining_account)
    if accounts.len() < 3 || data.len() < 2 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (head, remaining) = accounts.split_at_mut(3);
    let (v_slice, dt_slice) = head.split_at_mut(1);
    let vault = &mut v_slice[0];
    let delegate = &dt_slice[0];
    let target_program = &dt_slice[1];

    is_valid_vault(vault, program_id)?;
    if !vault.is_writable() {
        return Err(VaultError::InvalidVaultAccount.into());
    }
    if remaining.len() > MAX_CPI_REMAINING {
        return Err(VaultError::InvalidInstruction.into());
    }

    let cpi_len = read_u16(data, 0) as usize;
    if data.len() < 2 + cpi_len + remaining.len() {
        return Err(VaultError::InvalidInstruction.into());
    }
    let cpi_data = &data[2..2 + cpi_len];
    let meta_flags = &data[2 + cpi_len..2 + cpi_len + remaining.len()];

    // Read vault header & check reentrancy, frozen, delegate, allowlist
    let (vault_seed, bump) = {
        let state = vault.try_borrow()?;
        // Invariant 4: 1-byte CPI reentrancy lock (ATK-07)
        if state[OFF_BUSY] != 0 {
            return Err(VaultError::ReentrancyDetected.into());
        }
        // Invariant 8: FROZEN blocks delegate spends (ATK-12)
        if state[OFF_STATUS] == STATUS_FROZEN {
            return Err(VaultError::VaultFrozen.into());
        }
        // Delegate signer check (also blocks watchtower/others: ATK-11)
        if !delegate.is_signer() || delegate.address().as_ref() != &state[OFF_DELEGATE..OFF_DELEGATE + 32] {
            if delegate.is_signer()
                && delegate.address().as_ref() == &state[OFF_WATCHTOWER..OFF_WATCHTOWER + 32]
            {
                return Err(VaultError::WatchtowerFreezeOnly.into());
            }
            return Err(VaultError::Unauthorized.into());
        }
        // Never allow CPI targeting Policy-Vault itself (blocks direct self-reentrancy)
        if target_program.address() == program_id {
            return Err(VaultError::ProgramNotAllowlisted.into());
        }
        // Target program allowlist check
        let prog_count = state[OFF_PROG_COUNT] as usize;
        let capped = if prog_count > MAX_PROGS { MAX_PROGS } else { prog_count };
        let mut allowed = false;
        for i in 0..capped {
            let off = OFF_ALLOW_PROGS + i * 32;
            if target_program.address().as_ref() == &state[off..off + 32] {
                allowed = true;
                break;
            }
        }
        if !allowed {
            return Err(VaultError::ProgramNotAllowlisted.into());
        }
        (read_32(&state, OFF_VAULT_SEED), state[OFF_BUMP])
    };

    // Invariant 2: Upfront duplicate-account deduplication (ATK-06)
    for i in 0..remaining.len() {
        let ki = remaining[i].address();
        for j in (i + 1)..remaining.len() {
            if ki == remaining[j].address() {
                return Err(VaultError::DuplicateAccount.into());
            }
        }
    }

    // Invariant 2 & 4: Auto-snapshot every vault-owned SPL / Token-2022 account
    // and check any passed Token-2022 mints for forbidden extensions (ATK-08)
    let vault_lamports_before = vault.lamports();
    let mut snaps = [AtaSnapshot {
        rem_idx: 0,
        mint: [0u8; 32],
        amount_before: 0,
        lamports_before: 0,
    }; MAX_CPI_REMAINING];
    let mut snap_count = 0usize;

    {
        let state = vault.try_borrow()?;
        for (idx, acc) in remaining.iter().enumerate() {
            let is_spl = acc.owned_by(&SPL_TOKEN_ID);
            let is_t22 = acc.owned_by(&TOKEN_2022_ID);
            if is_t22 && acc.data_len() > 166 {
                // If it's a Token-2022 mint, verify no PermanentDelegate / TransferHook
                let acc_data = acc.try_borrow()?;
                if acc_data[165] == 1 {
                    drop(acc_data);
                    check_token2022_mint_safe(acc)?;
                    continue;
                }
            }
            if (is_spl || is_t22) && acc.data_len() >= 165 {
                let acc_data = acc.try_borrow()?;
                // Token account layout: 0..32 mint, 32..64 owner, 64..72 amount
                if &acc_data[32..64] == vault.address().as_ref() {
                    let mint = read_32(&acc_data, 0);
                    // Require allowlisted mint if writable
                    if acc.is_writable() && find_mint_policy_offset(&state, &mint).is_none() {
                        return Err(VaultError::MintNotAllowlisted.into());
                    }
                    snaps[snap_count] = AtaSnapshot {
                        rem_idx: idx,
                        mint,
                        amount_before: read_u64(&acc_data, 64),
                        lamports_before: acc.lamports(),
                    };
                    snap_count += 1;
                }
            }
        }
    }

    // Set BUSY = 1 BEFORE CPI (drop borrow before invoke_signed!)
    {
        let mut state = vault.try_borrow_mut()?;
        state[OFF_BUSY] = 1;
    }

    // Build InstructionAccount array on stack (zero-alloc)
    let mut ix_metas: [MaybeUninit<InstructionAccount>; MAX_CPI_REMAINING] =
        [const { MaybeUninit::uninit() }; MAX_CPI_REMAINING];
    for (i, acc) in remaining.iter().enumerate() {
        let flags = meta_flags[i];
        let is_writable = (flags & 1) != 0;
        let is_signer = (flags & 2) != 0 || acc.address() == vault.address();
        ix_metas[i].write(InstructionAccount::new(acc.address(), is_writable, is_signer));
    }
    let ix_accounts: &[InstructionAccount] =
        unsafe { core::slice::from_raw_parts(ix_metas.as_ptr() as *const InstructionAccount, remaining.len()) };

    let ix_view = InstructionView {
        program_id: target_program.address(),
        data: cpi_data,
        accounts: ix_accounts,
    };

    let bump_arr = [bump];
    let seeds = [
        Seed::from(VAULT_SEED_PREFIX),
        Seed::from(&vault_seed),
        Seed::from(&bump_arr),
    ];
    let signer = Signer::from(&seeds);

    invoke_signed_with_bounds::<MAX_CPI_REMAINING, _>(&ix_view, remaining, &[signer])?;

    // Post-CPI enforcement (Invariants 1, 2, 3, 4)
    let now = Clock::get()?.unix_timestamp;
    let rent_min = Rent::get()?.try_minimum_balance(VAULT_STATE_LEN)?;
    let vault_addr = vault.address().clone();
    let vault_lamports_after = vault.lamports();
    let mut state = vault.try_borrow_mut()?;

    // Check every snapshotted vault ATA
    for s in snaps.iter().take(snap_count) {
        let acc = &remaining[s.rem_idx];

        // Invariant 3 & ATK-05: lamports must not decrease, account must still be valid Token account
        if acc.lamports() < s.lamports_before {
            return Err(VaultError::RentBleedOrClose.into());
        }
        if !(acc.owned_by(&SPL_TOKEN_ID) || acc.owned_by(&TOKEN_2022_ID)) || acc.data_len() < 165 {
            return Err(VaultError::RentBleedOrClose.into());
        }

        let acc_data = acc.try_borrow()?;
        // Invariant 3 & ATK-04: owner must still be vault_pda
        if &acc_data[32..64] != vault_addr.as_ref() {
            return Err(VaultError::AuthorityMutated.into());
        }
        // Invariant 3 & ATK-03: delegate == None && delegated_amount == 0
        let delegate_opt = read_u32(&acc_data, 72);
        let delegated_amount = read_u64(&acc_data, 121);
        if delegate_opt != 0 || delegated_amount != 0 {
            return Err(VaultError::DelegateApprovalForbidden.into());
        }
        // Invariant 3 & ATK-04/05: close_authority == None || vault_pda
        let close_opt = read_u32(&acc_data, 129);
        if close_opt != 0 && &acc_data[133..165] != vault_addr.as_ref() {
            return Err(VaultError::AuthorityMutated.into());
        }
        // Account must remain Initialized (1)
        if acc_data[108] != 1 {
            return Err(VaultError::AuthorityMutated.into());
        }

        // Invariant 1 & 2 (ATK-01, ATK-09): net outflow = max(0, before - after)
        let amount_after = read_u64(&acc_data, 64);
        if amount_after < s.amount_before {
            let delta = s.amount_before - amount_after;
            let off = find_mint_policy_offset(&state, &s.mint)
                .ok_or(VaultError::MintNotAllowlisted)?;
            check_and_debit_policy(&mut state, off, delta, now)?;
        }
    }

    // Check vault_pda native SOL outflow & rent floor (ATK-05, ATK-01, ATK-09)
    if vault_lamports_after < rent_min {
        return Err(VaultError::RentBleedOrClose.into());
    }
    if vault_lamports_after < vault_lamports_before {
        let sol_delta = vault_lamports_before - vault_lamports_after;
        check_and_debit_policy(&mut state, OFF_SOL_POLICY, sol_delta, now)?;
    }

    // Release reentrancy lock
    state[OFF_BUSY] = 0;
    Ok(())
}

// ---------------------------------------------------------------------------
// 0x02: RootAction (Domain-Separated QS-PV-v1 PQ WOTS+ Merkle — Permissionless Relay)
// ---------------------------------------------------------------------------

#[inline(never)]
fn ix_root_action(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // Accounts: [vault_pda (w), ...optional mint accounts for Token-2022 guard]
    // Data:
    // 0..8   : root_nonce (u64 LE)
    // 8      : action_tag (u8)
    // 9..13  : leaf_index (u32 LE)
    // 13     : merkle_depth (u8)
    // 14..702: wots_sig (688 bytes)
    // 702..  : merkle_proof (depth * 32) | payload_len (u16 LE) | payload
    if accounts.is_empty() || data.len() < 14 + WOTS_SIG_LEN + 2 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (v_slice, extra_accounts) = accounts.split_at_mut(1);
    let vault = &mut v_slice[0];
    is_valid_vault(vault, program_id)?;
    if !vault.is_writable() {
        return Err(VaultError::InvalidVaultAccount.into());
    }

    let root_nonce = read_u64(data, 0);
    let action_tag = data[8];
    let leaf_index = read_u32(data, 9);
    let depth = data[13] as usize;
    if depth > MAX_MERKLE_DEPTH {
        return Err(VaultError::BadRootSignature.into());
    }
    let sig_start = 14;
    let proof_start = sig_start + WOTS_SIG_LEN;
    let payload_len_off = proof_start + depth * 32;
    if data.len() < payload_len_off + 2 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let payload_len = read_u16(data, payload_len_off) as usize;
    let payload_start = payload_len_off + 2;
    if data.len() != payload_start + payload_len {
        return Err(VaultError::InvalidInstruction.into());
    }

    let wots_sig = &data[sig_start..proof_start];
    let merkle_proof = &data[proof_start..payload_len_off];
    let payload = &data[payload_start..payload_start + payload_len];

    let vault_addr = vault.address().clone();
    let mut state = vault.try_borrow_mut()?;
    if state[OFF_BUSY] != 0 {
        return Err(VaultError::ReentrancyDetected.into());
    }

    // Strict monotonic root_nonce check (ATK-13, CTL-05 replay)
    let expected_nonce = read_u64(&state, OFF_ROOT_NONCE);
    if root_nonce != expected_nonce {
        return Err(VaultError::BadRootNonce.into());
    }

    // Strict monotonic WOTS+ leaf_index anti-reuse check (ATK-19)
    let min_leaf_index = read_u32(&state, OFF_MIN_LEAF_INDEX);
    if leaf_index < min_leaf_index {
        return Err(VaultError::LeafIndexReused.into());
    }

    let chain_id = state[OFF_CHAIN_ID];
    let expected_root = read_32(&state, OFF_ROOT_COMMIT);

    // Domain-separated hash:
    // SHA-256("QS-PV-v1" || chain_id || program_id || vault_pda || root_nonce || action_tag || payload)
    let digest = sha256(&[
        DOMAIN_TAG,
        &[chain_id],
        program_id.as_ref(),
        vault_addr.as_ref(),
        &root_nonce.to_le_bytes(),
        &[action_tag],
        payload,
    ]);

    verify_wots_merkle(&expected_root, &digest, leaf_index, depth, wots_sig, merkle_proof)?;

    // Increment root_nonce and advance min_leaf_index immediately after valid PQ signature verification
    let next_min_leaf = leaf_index.checked_add(1).ok_or(VaultError::MathOverflow)?;
    write_u64(&mut state, OFF_ROOT_NONCE, expected_nonce.wrapping_add(1));
    write_u32(&mut state, OFF_MIN_LEAF_INDEX, next_min_leaf);

    match action_tag {
        ACTION_FREEZE => {
            if !payload.is_empty() {
                return Err(VaultError::InvalidInstruction.into());
            }
            state[OFF_STATUS] = STATUS_FROZEN;
        }
        ACTION_UNFREEZE => {
            if !payload.is_empty() {
                return Err(VaultError::InvalidInstruction.into());
            }
            state[OFF_STATUS] = STATUS_ACTIVE;
        }
        ACTION_ROTATE_WATCHTOWER => {
            if payload.len() != 32 {
                return Err(VaultError::InvalidInstruction.into());
            }
            state[OFF_WATCHTOWER..OFF_WATCHTOWER + 32].copy_from_slice(payload);
        }
        ACTION_ROTATE_ROOT => {
            if payload.len() != 32 {
                return Err(VaultError::InvalidInstruction.into());
            }
            state[OFF_ROOT_COMMIT..OFF_ROOT_COMMIT + 32].copy_from_slice(payload);
            // Reset min_leaf_index ONLY on root rotation to a fresh WOTS+ Merkle tree
            write_u32(&mut state, OFF_MIN_LEAF_INDEX, 0);
        }
        ACTION_HEARTBEAT => {
            if !payload.is_empty() {
                return Err(VaultError::InvalidInstruction.into());
            }
            let now = Clock::get()?.unix_timestamp;
            write_i64(&mut state, OFF_LAST_HB, now);
        }
        ACTION_SET_POLICY_DIFF => {
            // Canonical QS-Policy v1 binary payload:
            // 0     : version (1)
            // 1     : freeze_mask (1 or 2)
            // 2..10 : heartbeat_secs (u64 LE, > 0)
            // 10    : mint_rule_count (0..=8)
            //   each mint rule (56 bytes): mint(32) | max_per_tx(8) | epoch_cap(8) | epoch_len_secs(8)
            //   strictly ascending by mint (no duplicates)
            // next  : prog_count (0..=8)
            //   each prog (32 bytes): program_id(32)
            //   strictly ascending by program_id (no duplicates)
            if payload.len() < 12 || payload[0] != 1 {
                return Err(VaultError::InvalidInstruction.into());
            }
            let freeze_mask = payload[1];
            if freeze_mask != 1 && freeze_mask != 2 {
                return Err(VaultError::InvalidInstruction.into());
            }
            let hb_secs = read_u64(payload, 2);
            if hb_secs == 0 || hb_secs > i64::MAX as u64 {
                return Err(VaultError::InvalidInstruction.into());
            }
            let mint_rule_count = payload[10] as usize;
            if mint_rule_count > MAX_MINTS + 1 {
                return Err(VaultError::InvalidInstruction.into());
            }
            let prog_count_off = 11 + mint_rule_count * 56;
            if payload.len() < prog_count_off + 1 {
                return Err(VaultError::InvalidInstruction.into());
            }
            let prog_count = payload[prog_count_off] as usize;
            if prog_count > MAX_PROGS {
                return Err(VaultError::InvalidInstruction.into());
            }
            if payload.len() != prog_count_off + 1 + prog_count * 32 {
                return Err(VaultError::InvalidInstruction.into());
            }

            // Snapshot old mint spend counters BEFORE overwriting so reordering never wipes active spend (ATK-18)
            #[derive(Copy, Clone)]
            struct OldMintSnap {
                mint: [u8; 32],
                epoch_start: i64,
                cur_spent: u64,
                prev_spent: u64,
            }
            let mut old_snaps = [OldMintSnap {
                mint: [0u8; 32],
                epoch_start: 0,
                cur_spent: 0,
                prev_spent: 0,
            }; MAX_MINTS];
            let old_count_raw = state[OFF_MINT_COUNT] as usize;
            let old_count = if old_count_raw > MAX_MINTS {
                MAX_MINTS
            } else {
                old_count_raw
            };
            for k in 0..old_count {
                let src_off = OFF_MINT_POLICIES + k * MINT_POLICY_LEN;
                old_snaps[k] = OldMintSnap {
                    mint: read_32(&state, src_off),
                    epoch_start: read_i64(&state, src_off + 56),
                    cur_spent: read_u64(&state, src_off + 64),
                    prev_spent: read_u64(&state, src_off + 72),
                };
            }

            let now = Clock::get()?.unix_timestamp;
            state[OFF_FREEZE_MASK] = freeze_mask;
            write_i64(&mut state, OFF_HB_INTERVAL, hb_secs as i64);

            // Clear SOL enabled flag before mint loop so omitting ALLOW SOL disables SOL on-chain (ATK-17)
            write_u64(&mut state, OFF_SOL_POLICY + 80, 0);

            // Apply canonical mint rules
            let mut spl_idx = 0usize;
            let mut prev_mint: Option<[u8; 32]> = None;
            for i in 0..mint_rule_count {
                let roff = 11 + i * 56;
                let mint = read_32(payload, roff);
                if let Some(pm) = prev_mint {
                    if mint <= pm {
                        return Err(VaultError::InvalidInstruction.into());
                    }
                }
                prev_mint = Some(mint);

                let max_per_tx = read_u64(payload, roff + 32);
                let epoch_cap = read_u64(payload, roff + 40);
                let epoch_len = read_u64(payload, roff + 48);
                if epoch_len == 0 || epoch_len > i64::MAX as u64 || max_per_tx > epoch_cap {
                    return Err(VaultError::InvalidInstruction.into());
                }

                if mint == [0u8; 32] {
                    write_u64(&mut state, OFF_SOL_POLICY + 32, max_per_tx);
                    write_u64(&mut state, OFF_SOL_POLICY + 40, epoch_cap);
                    write_i64(&mut state, OFF_SOL_POLICY + 48, epoch_len as i64);
                    write_u64(&mut state, OFF_SOL_POLICY + 80, 1);
                } else {
                    if spl_idx >= MAX_MINTS {
                        return Err(VaultError::InvalidInstruction.into());
                    }
                    // Fail-closed: EVERY non-SOL mint in payload MUST be passed in extra_accounts,
                    // owned by SPL_TOKEN_ID or TOKEN_2022_ID, and pass check_token2022_mint_safe (ATK-08 / ATK-16)
                    let mut found_mint_acc = false;
                    for acc in extra_accounts.iter() {
                        if acc.address().as_ref() == &mint {
                            if !acc.owned_by(&SPL_TOKEN_ID) && !acc.owned_by(&TOKEN_2022_ID) {
                                return Err(VaultError::UnsafeToken2022Extension.into());
                            }
                            check_token2022_mint_safe(acc)?;
                            found_mint_acc = true;
                            break;
                        }
                    }
                    if !found_mint_acc {
                        return Err(VaultError::UnsafeToken2022Extension.into());
                    }

                    let dst = OFF_MINT_POLICIES + spl_idx * MINT_POLICY_LEN;
                    state[dst..dst + 32].copy_from_slice(&mint);
                    write_u64(&mut state, dst + 32, max_per_tx);
                    write_u64(&mut state, dst + 40, epoch_cap);
                    write_i64(&mut state, dst + 48, epoch_len as i64);

                    let mut preserved = false;
                    for k in 0..old_count {
                        if old_snaps[k].mint == mint {
                            write_i64(&mut state, dst + 56, old_snaps[k].epoch_start);
                            write_u64(&mut state, dst + 64, old_snaps[k].cur_spent);
                            write_u64(&mut state, dst + 72, old_snaps[k].prev_spent);
                            preserved = true;
                            break;
                        }
                    }
                    if !preserved {
                        write_i64(&mut state, dst + 56, now);
                        write_u64(&mut state, dst + 64, 0);
                        write_u64(&mut state, dst + 72, 0);
                    }
                    write_u64(&mut state, dst + 80, 1);
                    spl_idx += 1;
                }
            }
            // Zero unused trailing mint policy slots
            for k in spl_idx..MAX_MINTS {
                let dst = OFF_MINT_POLICIES + k * MINT_POLICY_LEN;
                state[dst..dst + MINT_POLICY_LEN].fill(0);
            }
            state[OFF_MINT_COUNT] = spl_idx as u8;

            let mut prev_prog: Option<[u8; 32]> = None;
            for i in 0..prog_count {
                let poff = prog_count_off + 1 + i * 32;
                let prog = read_32(payload, poff);
                if let Some(pp) = prev_prog {
                    if prog <= pp {
                        return Err(VaultError::InvalidInstruction.into());
                    }
                }
                prev_prog = Some(prog);
                let dst = OFF_ALLOW_PROGS + i * 32;
                state[dst..dst + 32].copy_from_slice(&prog);
            }
            for k in prog_count..MAX_PROGS {
                let dst = OFF_ALLOW_PROGS + k * 32;
                state[dst..dst + 32].fill(0);
            }
            state[OFF_PROG_COUNT] = prog_count as u8;
        }
        _ => return Err(VaultError::InvalidInstruction.into()),
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 0x03: WatchtowerFreeze (Strictly 1-way freeze-only — Invariant 6, ATK-11)
// ---------------------------------------------------------------------------

#[inline(never)]
fn ix_watchtower_freeze(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    if accounts.len() < 2 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (v_slice, rest) = accounts.split_at_mut(1);
    let vault = &mut v_slice[0];
    let wt = &rest[0];
    is_valid_vault(vault, program_id)?;
    if !vault.is_writable() || !wt.is_signer() {
        return Err(VaultError::Unauthorized.into());
    }

    let mut state = vault.try_borrow_mut()?;
    if state[OFF_BUSY] != 0 {
        return Err(VaultError::ReentrancyDetected.into());
    }
    if state[OFF_FREEZE_MASK] != 2 {
        return Err(VaultError::Unauthorized.into());
    }
    if wt.address().as_ref() != &state[OFF_WATCHTOWER..OFF_WATCHTOWER + 32] {
        return Err(VaultError::Unauthorized.into());
    }

    // Strictly 1-way freeze only
    state[OFF_STATUS] = STATUS_FROZEN;
    Ok(())
}

// ---------------------------------------------------------------------------
// 0x04: HeartbeatCheckIn (Legacy Mode — Invariant 7, ATK-10)
// ---------------------------------------------------------------------------

#[inline(never)]
fn ix_heartbeat_checkin(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    if accounts.len() < 2 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (v_slice, rest) = accounts.split_at_mut(1);
    let vault = &mut v_slice[0];
    let authority = &rest[0];
    is_valid_vault(vault, program_id)?;
    if !vault.is_writable() || !authority.is_signer() {
        return Err(VaultError::HeartbeatUnauthorized.into());
    }

    let mut state = vault.try_borrow_mut()?;
    if state[OFF_BUSY] != 0 {
        return Err(VaultError::ReentrancyDetected.into());
    }
    // Explicitly reject delegate (ATK-10) and any non-heartbeat key
    if authority.address().as_ref() == &state[OFF_DELEGATE..OFF_DELEGATE + 32] {
        return Err(VaultError::HeartbeatUnauthorized.into());
    }
    if authority.address().as_ref() != &state[OFF_HEARTBEAT_KEY..OFF_HEARTBEAT_KEY + 32] {
        return Err(VaultError::HeartbeatUnauthorized.into());
    }

    let now = Clock::get()?.unix_timestamp;
    write_i64(&mut state, OFF_LAST_HB, now);
    Ok(())
}

// ---------------------------------------------------------------------------
// 0x05: DuressTrigger (Bounded honeypot + atomic FROZEN — CTL-03)
// ---------------------------------------------------------------------------

#[inline(never)]
fn ix_duress_trigger(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if accounts.len() < 3 || data.len() < 8 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (v_slice, rest) = accounts.split_at_mut(1);
    let (d_slice, dst_slice) = rest.split_at_mut(1);
    let vault = &mut v_slice[0];
    let duress = &d_slice[0];
    let dest = &mut dst_slice[0];
    is_valid_vault(vault, program_id)?;
    if !vault.is_writable() || !dest.is_writable() || !duress.is_signer() {
        return Err(VaultError::Unauthorized.into());
    }
    if dest.address() == vault.address() {
        return Err(VaultError::DuplicateAccount.into());
    }

    let amount = read_u64(data, 0);
    let rent_min = Rent::get()?.try_minimum_balance(VAULT_STATE_LEN)?;
    let cur_lamports = vault.lamports();

    {
        let mut state = vault.try_borrow_mut()?;
        if state[OFF_BUSY] != 0 {
            return Err(VaultError::ReentrancyDetected.into());
        }
        if duress.address().as_ref() != &state[OFF_DURESS_KEY..OFF_DURESS_KEY + 32] {
            return Err(VaultError::Unauthorized.into());
        }
        if state[OFF_DURESS_USED] != 0 {
            return Err(VaultError::DuressAlreadyUsed.into());
        }
        let cap = read_u64(&state, OFF_DURESS_CAP);
        if amount > cap {
            return Err(VaultError::DuressExceedsCap.into());
        }
        if cur_lamports.saturating_sub(amount) < rent_min {
            return Err(VaultError::RentBleedOrClose.into());
        }

        // Atomically mark used and FREEZE the main vault
        state[OFF_DURESS_USED] = 1;
        state[OFF_STATUS] = STATUS_FROZEN;
    }

    vault.set_lamports(vault.lamports() - amount);
    dest.set_lamports(dest.lamports().checked_add(amount).ok_or(VaultError::MathOverflow)?);
    Ok(())
}

// ---------------------------------------------------------------------------
// 0x06: HeirRecover (Legacy Mode — Invariant 7 & 8, CTL-04)
// ---------------------------------------------------------------------------

#[inline(never)]
fn ix_heir_recover(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    if accounts.len() < 3 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (head, remaining) = accounts.split_at_mut(3);
    if remaining.len() % 3 != 0 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (v_slice, rest) = head.split_at_mut(1);
    let (h_slice, dst_slice) = rest.split_at_mut(1);
    let vault = &mut v_slice[0];
    let heir = &h_slice[0];
    let dest = &mut dst_slice[0];
    is_valid_vault(vault, program_id)?;
    if !vault.is_writable() || !dest.is_writable() || !heir.is_signer() {
        return Err(VaultError::Unauthorized.into());
    }
    if dest.address() == vault.address() {
        return Err(VaultError::DuplicateAccount.into());
    }

    let now = Clock::get()?.unix_timestamp;
    let rent_min = Rent::get()?.try_minimum_balance(VAULT_STATE_LEN)?;

    let (vault_seed, bump) = {
        let state = vault.try_borrow()?;
        if state[OFF_BUSY] != 0 {
            return Err(VaultError::ReentrancyDetected.into());
        }
        if heir.address().as_ref() != &state[OFF_HEIR..OFF_HEIR + 32] {
            return Err(VaultError::Unauthorized.into());
        }
        // Invariant 8: FROZEN NEVER pauses or blocks Legacy Mode heir recovery!
        let last_hb = read_i64(&state, OFF_LAST_HB);
        let interval = read_i64(&state, OFF_HB_INTERVAL);
        let deadline = last_hb.saturating_add(interval);
        if now < deadline {
            return Err(VaultError::HeirNotReady.into());
        }
        (read_32(&state, OFF_VAULT_SEED), state[OFF_BUMP])
    };

    // 1) Sweep any SPL / Token-2022 ATAs BEFORE mutating vault/dest lamports
    //    (Solana runtime checks lamport balance across CPI boundary)
    if !remaining.is_empty() {
        let bump_arr = [bump];
        let seeds = [
            Seed::from(VAULT_SEED_PREFIX),
            Seed::from(&vault_seed[..]),
            Seed::from(&bump_arr),
        ];
        for chunk in remaining.chunks(3) {
            let vault_ata = &chunk[0];
            let heir_ata = &chunk[1];
            let token_prog = &chunk[2];

            let tp_addr = token_prog.address();
            if tp_addr != &SPL_TOKEN_ID && tp_addr != &TOKEN_2022_ID {
                return Err(VaultError::ProgramNotAllowlisted.into());
            }
            if !vault_ata.is_writable() || !heir_ata.is_writable() {
                return Err(VaultError::Unauthorized.into());
            }
            if vault_ata.address() == heir_ata.address() {
                return Err(VaultError::DuplicateAccount.into());
            }
            if !vault_ata.owned_by(tp_addr)
                || !heir_ata.owned_by(tp_addr)
                || vault_ata.data_len() < 165
                || heir_ata.data_len() < 165
            {
                return Err(VaultError::InvalidVaultAccount.into());
            }

            let amount = {
                let sb = vault_ata.try_borrow()?;
                let db = heir_ata.try_borrow()?;
                if &sb[32..64] != vault.address().as_ref() || &sb[0..32] != &db[0..32] {
                    return Err(VaultError::InvalidVaultAccount.into());
                }
                read_u64(&sb, 64)
            };

            if amount > 0 {
                // Real SPL Token / Token-2022 Transfer instruction: [3u8, amount_le8]
                let mut ix_data = [0u8; 9];
                ix_data[0] = 3;
                ix_data[1..9].copy_from_slice(&amount.to_le_bytes());
                let metas = [
                    InstructionAccount::writable(vault_ata.address()),
                    InstructionAccount::writable(heir_ata.address()),
                    InstructionAccount::readonly_signer(vault.address()),
                ];
                let ix = InstructionView {
                    program_id: tp_addr,
                    data: &ix_data,
                    accounts: &metas,
                };
                let signer = Signer::from(&seeds);
                let vault_ref: &AccountView = vault;
                invoke_signed_with_bounds::<3, _>(&ix, &[vault_ata, heir_ata, vault_ref], &[signer])?;
            }
        }
    }

    // 2) Sweep native SOL above rent_min
    let available = vault.lamports().saturating_sub(rent_min);
    if available > 0 {
        vault.set_lamports(vault.lamports() - available);
        dest.set_lamports(
            dest.lamports()
                .checked_add(available)
                .ok_or(VaultError::MathOverflow)?,
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 0x07 & 0x08: One-Time Collapse Cash Note (Init + Burn-on-Redemption)
// ---------------------------------------------------------------------------

#[inline(never)]
fn ix_init_cash_note(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // Accounts: [payer (s, w), note_pda (w), system_program]
    // Data: commitment (32B) | bump (1B) | amount (8B LE) | [optional expires_at (8B i64 LE)]
    if accounts.len() < 3 || (data.len() != 41 && data.len() != 49) {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (p_slice, rest) = accounts.split_at_mut(1);
    let payer = &p_slice[0];
    let note = &mut rest[0];
    if !payer.is_signer() || !note.is_writable() {
        return Err(VaultError::Unauthorized.into());
    }
    let commitment = &data[0..32];
    let bump = data[32];
    let amount = read_u64(data, 33);
    let expires_at: i64 = if data.len() == 49 {
        read_i64(data, 41)
    } else {
        0
    };
    if expires_at < 0 {
        return Err(VaultError::InvalidInstruction.into());
    }
    if expires_at > 0 {
        let now = Clock::get()?.unix_timestamp;
        if expires_at <= now {
            return Err(VaultError::CashNoteExpired.into());
        }
    }

    let rent = Rent::get()?.try_minimum_balance(CASH_NOTE_LEN)?;
    let total_lamports = rent.checked_add(amount).ok_or(VaultError::MathOverflow)?;

    if note.data_len() == 0 {
        let bump_arr = [bump];
        let seeds = [
            Seed::from(NOTE_SEED_PREFIX),
            Seed::from(commitment),
            Seed::from(&bump_arr),
        ];
        let signer = Signer::from(&seeds);
        CreateAccount {
            from: payer,
            to: note,
            lamports: total_lamports,
            space: CASH_NOTE_LEN as u64,
            owner: program_id,
        }
        .invoke_signed(&[signer])?;
    } else if !note.owned_by(program_id) || note.data_len() != CASH_NOTE_LEN {
        return Err(VaultError::InvalidCashNote.into());
    }

    let mut buf = note.try_borrow_mut()?;
    if &buf[0..8] == CASH_NOTE_MAGIC || buf[OFF_NOTE_BURNED] != 0 {
        return Err(VaultError::InvalidCashNote.into());
    }
    buf[0..8].copy_from_slice(CASH_NOTE_MAGIC);
    buf[8..40].copy_from_slice(commitment);
    write_u64(&mut buf, 40, amount);
    buf[OFF_NOTE_BURNED] = 0;
    buf[OFF_NOTE_CREATOR..OFF_NOTE_CREATOR + 32].copy_from_slice(payer.address().as_ref());
    write_i64(&mut buf, OFF_NOTE_EXPIRES_AT, expires_at);
    Ok(())
}

#[inline(never)]
fn ix_redeem_cash_note(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // Accounts: [note_pda (w), recipient (w)]
    // Data: 1-tx WOTS+ signature (688B) over SHA256("QS-NOTE-v1" || note_pda || recipient) (ATK-20)
    if accounts.len() < 2 || data.len() != WOTS_SIG_LEN {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (n_slice, rest) = accounts.split_at_mut(1);
    let note = &mut n_slice[0];
    let recipient = &mut rest[0];
    if recipient.address() == note.address() {
        return Err(VaultError::DuplicateAccount.into());
    }
    if !note.owned_by(program_id)
        || note.data_len() != CASH_NOTE_LEN
        || !note.is_writable()
        || !recipient.is_writable()
    {
        return Err(VaultError::InvalidCashNote.into());
    }

    let note_addr = note.address().clone();
    let rec_addr = recipient.address().clone();

    {
        let mut buf = note.try_borrow_mut()?;
        if buf[OFF_NOTE_BURNED] != 0 {
            return Err(VaultError::CashNoteAlreadyBurned.into());
        }
        if &buf[0..8] != CASH_NOTE_MAGIC {
            return Err(VaultError::InvalidCashNote.into());
        }
        let expires_at = read_i64(&buf, OFF_NOTE_EXPIRES_AT);
        if expires_at > 0 {
            let now = Clock::get()?.unix_timestamp;
            if now >= expires_at {
                return Err(VaultError::CashNoteExpired.into());
            }
        }
        let expected = read_32(&buf, 8);
        let digest = sha256(&[CASH_NOTE_SIGN_DOMAIN, note_addr.as_ref(), rec_addr.as_ref()]);
        verify_wots_merkle(&expected, &digest, 0, 0, data, &[])
            .map_err(|_| ProgramError::from(VaultError::InvalidCashNote))?;
        // Burn on redemption: zero commitment/creator/expiry & mark burned
        buf.fill(0);
        buf[OFF_NOTE_BURNED] = 1;
    }

    let payout = note.lamports();
    note.set_lamports(0);
    recipient.set_lamports(
        recipient
            .lamports()
            .checked_add(payout)
            .ok_or(VaultError::MathOverflow)?,
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 0x0a: ReclaimCashNote (Creator reclaims expired unclaimed Cash Note)
// ---------------------------------------------------------------------------

#[inline(never)]
fn ix_reclaim_cash_note(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // Accounts: [note_pda (w), creator (s, w)]
    // Data: empty
    if accounts.len() < 2 || !data.is_empty() {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (n_slice, rest) = accounts.split_at_mut(1);
    let note = &mut n_slice[0];
    let creator = &mut rest[0];
    if creator.address() == note.address() {
        return Err(VaultError::DuplicateAccount.into());
    }
    if !note.owned_by(program_id)
        || note.data_len() != CASH_NOTE_LEN
        || !note.is_writable()
    {
        return Err(VaultError::InvalidCashNote.into());
    }
    if !creator.is_signer() || !creator.is_writable() {
        return Err(VaultError::Unauthorized.into());
    }

    {
        let mut buf = note.try_borrow_mut()?;
        if buf[OFF_NOTE_BURNED] != 0 {
            return Err(VaultError::CashNoteAlreadyBurned.into());
        }
        if &buf[0..8] != CASH_NOTE_MAGIC {
            return Err(VaultError::InvalidCashNote.into());
        }
        let expires_at = read_i64(&buf, OFF_NOTE_EXPIRES_AT);
        if expires_at <= 0 {
            return Err(VaultError::CashNoteNoExpiry.into());
        }
        if creator.address().as_ref() != &buf[OFF_NOTE_CREATOR..OFF_NOTE_CREATOR + 32] {
            return Err(VaultError::Unauthorized.into());
        }
        let now = Clock::get()?.unix_timestamp;
        if now < expires_at {
            return Err(VaultError::CashNoteNotExpired.into());
        }
        // Burn on reclaim: zero all fields & mark burned
        buf.fill(0);
        buf[OFF_NOTE_BURNED] = 1;
    }

    let payout = note.lamports();
    note.set_lamports(0);
    creator.set_lamports(
        creator
            .lamports()
            .checked_add(payout)
            .ok_or(VaultError::MathOverflow)?,
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 0x09: DelegateTransferSol (Direct native SOL spend under rolling 2-window cap)
// ---------------------------------------------------------------------------

#[inline(never)]
fn ix_delegate_transfer_sol(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    // Accounts: [vault_pda (w), delegate (s), dest (w)]
    // Data: amount (u64 LE)
    if accounts.len() < 3 || data.len() != 8 {
        return Err(VaultError::InvalidInstruction.into());
    }
    let (v_slice, rest) = accounts.split_at_mut(1);
    let (d_slice, dst_slice) = rest.split_at_mut(1);
    let vault = &mut v_slice[0];
    let delegate = &d_slice[0];
    let dest = &mut dst_slice[0];

    is_valid_vault(vault, program_id)?;
    if !vault.is_writable() || !dest.is_writable() {
        return Err(VaultError::Unauthorized.into());
    }
    if dest.address() == vault.address() {
        return Err(VaultError::DuplicateAccount.into());
    }

    let amount = read_u64(data, 0);
    let now = Clock::get()?.unix_timestamp;
    let rent_min = Rent::get()?.try_minimum_balance(VAULT_STATE_LEN)?;
    let cur_lamports = vault.lamports();

    {
        let mut state = vault.try_borrow_mut()?;
        if state[OFF_BUSY] != 0 {
            return Err(VaultError::ReentrancyDetected.into());
        }
        if state[OFF_STATUS] == STATUS_FROZEN {
            return Err(VaultError::VaultFrozen.into());
        }
        if !delegate.is_signer()
            || delegate.address().as_ref() != &state[OFF_DELEGATE..OFF_DELEGATE + 32]
        {
            if delegate.is_signer()
                && delegate.address().as_ref() == &state[OFF_WATCHTOWER..OFF_WATCHTOWER + 32]
            {
                return Err(VaultError::WatchtowerFreezeOnly.into());
            }
            return Err(VaultError::Unauthorized.into());
        }
        if (read_u64(&state, OFF_SOL_POLICY + 80) & 1) == 0 {
            return Err(VaultError::MintNotAllowlisted.into());
        }
        if cur_lamports
            .checked_sub(amount)
            .is_none_or(|rem| rem < rent_min)
        {
            return Err(VaultError::RentBleedOrClose.into());
        }
        check_and_debit_policy(&mut state, OFF_SOL_POLICY, amount, now)?;
    }

    if amount > 0 {
        vault.set_lamports(vault.lamports() - amount);
        dest.set_lamports(
            dest.lamports()
                .checked_add(amount)
                .ok_or(VaultError::MathOverflow)?,
        );
    }
    Ok(())
}
