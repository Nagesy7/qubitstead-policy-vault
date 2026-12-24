#![no_std]

use pinocchio::{
    AccountView, Address, ProgramResult,
    cpi::invoke_with_bounds,
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
};

pinocchio::program_entrypoint!(process_instruction);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

// Test-only mock CPI target for Mollusk adversarial suite:
// mode 0: SPL Token transfer (accounts: [src_ata, dst_ata, owner], data: [0, amount_le8])
// mode 1: SPL Token Approve  (accounts: [src_ata, delegate, owner], data: [1, amount_le8])
// mode 2: SPL Token SetAuthority owner (accounts: [src_ata, new_owner, owner], data: [2, 0])
//         or SetAuthority close_auth   (accounts: [src_ata, new_close, owner], data: [2, 1])
// mode 3: SPL Token CloseAccount / rent-bleed (accounts: [src_ata, dest, owner], data: [3, drain_le8])
// mode 4: Reentrancy attack -> CPI back into policy_vault (accounts: [policy_vault_prog, vault_pda, delegate, target_prog])
// mode 5: Malicious un-checked SOL drain from vault_pda? (Note: only vault owner can debit vault lamports,
//         so mode 5 simulates a system transfer or lamport move on an owned account)

fn read_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    match data[0] {
        // Mode 0 or 3 (real SPL Token / Token-2022 Transfer discriminator): Transfer SPL tokens (src -> dst)
        0 | 3 => {
            if accounts.len() < 3 || data.len() < 9 {
                return Err(ProgramError::InvalidInstructionData);
            }
            let (s_sl, rest) = accounts.split_at_mut(1);
            let (d_sl, o_sl) = rest.split_at_mut(1);
            let src = &mut s_sl[0];
            let dst = &mut d_sl[0];
            let owner = &o_sl[0];
            if !owner.is_signer() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            let amount = read_u64(&data[1..9]);
            {
                let mut sb = src.try_borrow_mut()?;
                let cur = read_u64(&sb[64..72]);
                if cur < amount {
                    return Err(ProgramError::InsufficientFunds);
                }
                sb[64..72].copy_from_slice(&(cur - amount).to_le_bytes());
            }
            {
                let mut db = dst.try_borrow_mut()?;
                let cur = read_u64(&db[64..72]);
                db[64..72].copy_from_slice(&(cur + amount).to_le_bytes());
            }
            Ok(())
        }
        // Mode 1: Approve delegate (ATK-03, balance delta = 0)
        1 => {
            if accounts.len() < 3 || data.len() < 9 {
                return Err(ProgramError::InvalidInstructionData);
            }
            let (s_sl, rest) = accounts.split_at_mut(1);
            let src = &mut s_sl[0];
            let spender = &rest[0];
            let owner = &rest[1];
            if !owner.is_signer() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            let amount = read_u64(&data[1..9]);
            let mut sb = src.try_borrow_mut()?;
            sb[72..76].copy_from_slice(&1u32.to_le_bytes()); // COption::Some
            sb[76..108].copy_from_slice(spender.address().as_ref());
            sb[121..129].copy_from_slice(&amount.to_le_bytes());
            Ok(())
        }
        // Mode 2: SetAuthority (ATK-04, balance delta = 0)
        2 => {
            if accounts.len() < 3 || data.len() < 2 {
                return Err(ProgramError::InvalidInstructionData);
            }
            let (s_sl, rest) = accounts.split_at_mut(1);
            let src = &mut s_sl[0];
            let new_auth = &rest[0];
            let owner = &rest[1];
            if !owner.is_signer() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            let mut sb = src.try_borrow_mut()?;
            if data[1] == 0 {
                // Change ATA owner
                sb[32..64].copy_from_slice(new_auth.address().as_ref());
            } else {
                // Change close_authority
                sb[129..133].copy_from_slice(&1u32.to_le_bytes());
                sb[133..165].copy_from_slice(new_auth.address().as_ref());
            }
            Ok(())
        }
        // Mode 5: CloseAccount / Rent-bleed (ATK-05)
        5 => {
            if accounts.len() < 3 || data.len() < 9 {
                return Err(ProgramError::InvalidInstructionData);
            }
            let (s_sl, rest) = accounts.split_at_mut(1);
            let (d_sl, o_sl) = rest.split_at_mut(1);
            let src = &mut s_sl[0];
            let dest = &mut d_sl[0];
            let owner = &o_sl[0];
            if !owner.is_signer() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            let drain = read_u64(&data[1..9]);
            let cur = src.lamports();
            let actual = if drain > cur { cur } else { drain };
            src.set_lamports(cur - actual);
            dest.set_lamports(dest.lamports() + actual);
            Ok(())
        }
        // Mode 4: Reentrancy attack -> CPI back into policy_vault (ATK-07)
        4 => {
            if accounts.len() < 4 {
                return Err(ProgramError::InvalidInstructionData);
            }
            let pv_prog = &accounts[0];
            let vault = &accounts[1];
            let delegate = &accounts[2];
            let target = &accounts[3];
            // Try to re-enter DelegateExecuteCpi (discriminator 1, 0-len inner data)
            let reenter_data = [1u8, 0u8, 0u8];
            let metas = [
                InstructionAccount::writable(vault.address()),
                InstructionAccount::readonly_signer(delegate.address()),
                InstructionAccount::readonly(target.address()),
            ];
            let ix = InstructionView {
                program_id: pv_prog.address(),
                data: &reenter_data,
                accounts: &metas,
            };
            invoke_with_bounds::<4, _>(&ix, &[vault, delegate, target])
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
