//! QubitStead Policy-Vault — Full Adversarial Mollusk SVM Test Suite
//! Covers ATK-01..14, CTL-01..05, and One-Time Collapse Cash Note (Init + RedeemCashNote).
//!
//! Run:
//!   ./verify.sh   (from the repository root; builds program/ and tests/mock-cpi, then runs this suite)

use mollusk_svm::{
    Mollusk,
    program::{keyed_account_for_system_program, loader_keys},
    result::{InstructionResult, ProgramResult as MolluskResult},
};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;

const PROGRAM_ID: Address = Address::from_str_const("QSPV111111111111111111111111111111111111111");
const SYSTEM_ID: Address = Address::from_str_const("11111111111111111111111111111111");
const SPL_TOKEN_ID: Address = Address::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const TOKEN_2022_ID: Address = Address::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
const REENTRANT_PROG_ID: Address = Address::from_str_const("Reent11111111111111111111111111111111111111");

// VaultError codes (must match program/src/lib.rs)
const ERR_VAULT_FROZEN: u32 = 4;
const ERR_REENTRANCY: u32 = 5;
const ERR_DUPLICATE_ACCOUNT: u32 = 7;
const ERR_EXCEEDS_MAX_PER_TX: u32 = 8;
const ERR_EXCEEDS_EPOCH_CAP: u32 = 9;
const ERR_DELEGATE_APPROVAL: u32 = 10;
const ERR_AUTHORITY_MUTATED: u32 = 11;
const ERR_RENT_BLEED_OR_CLOSE: u32 = 12;
const ERR_INVALID_IX: u32 = 1;
const ERR_UNSAFE_T22_EXT: u32 = 13;
const ERR_MINT_NOT_ALLOWLISTED: u32 = 14;
const ERR_BAD_ROOT_SIG: u32 = 15;
const ERR_BAD_ROOT_NONCE: u32 = 16;
const ERR_HEARTBEAT_UNAUTH: u32 = 17;
const ERR_WATCHTOWER_FREEZE_ONLY: u32 = 18;
const ERR_HEIR_NOT_READY: u32 = 19;
const ERR_DURESS_ALREADY_USED: u32 = 20;
const ERR_INVALID_CASH_NOTE: u32 = 22;
const ERR_UNAUTHORIZED: u32 = 3;
const ERR_CASH_NOTE_BURNED: u32 = 23;
const ERR_LEAF_INDEX_REUSED: u32 = 25;
const ERR_CASH_NOTE_EXPIRED: u32 = 26;
const ERR_CASH_NOTE_NOT_EXPIRED: u32 = 27;
const ERR_CASH_NOTE_NO_EXPIRY: u32 = 28;

// Instruction discriminators
const IX_INIT_VAULT: u8 = 0;
const IX_DELEGATE_CPI: u8 = 1;
const IX_ROOT_ACTION: u8 = 2;
const IX_WATCHTOWER_FREEZE: u8 = 3;
const IX_HEARTBEAT_CHECKIN: u8 = 4;
const IX_DURESS_TRIGGER: u8 = 5;
const IX_HEIR_RECOVER: u8 = 6;
const IX_INIT_CASH_NOTE: u8 = 7;
const IX_REDEEM_CASH_NOTE: u8 = 8;
const IX_DELEGATE_TRANSFER_SOL: u8 = 9;
const IX_RECLAIM_CASH_NOTE: u8 = 10;

// RootAction tags
const ACTION_FREEZE: u8 = 1;
const ACTION_UNFREEZE: u8 = 2;
const ACTION_ROTATE_WATCHTOWER: u8 = 3;
const ACTION_SET_POLICY_DIFF: u8 = 4;
const ACTION_ROTATE_ROOT: u8 = 5;

// VaultState offsets
const OFF_STATUS: usize = 10;
const OFF_ROOT_NONCE: usize = 16;
const OFF_WATCHTOWER: usize = 120;
const OFF_MIN_LEAF_INDEX: usize = 260;
const OFF_SOL_POLICY: usize = 280;
const OFF_MINT_POLICIES: usize = 368;

// WOTS+ Merkle offline PQ signer (exact match to on-chain verifier)
const WOTS_ELEM_LEN: usize = 16;
const WOTS_CHAINS: usize = 43;
const WOTS_SIG_LEN: usize = WOTS_CHAINS * WOTS_ELEM_LEN;

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

struct WotsMerkleTree {
    master_seed: [u8; 32],
    depth: usize,
    leaves: Vec<[u8; 32]>,
    root: [u8; 32],
}

impl WotsMerkleTree {
    fn new(master_seed: [u8; 32], depth: usize) -> Self {
        let count = 1usize << depth;
        let mut leaves = Vec::with_capacity(count);
        for leaf_idx in 0..count as u32 {
            let mut pk_buf = [0u8; WOTS_SIG_LEN];
            for c in 0..WOTS_CHAINS {
                let mut cur = Self::sk_elem(&master_seed, leaf_idx, c as u8);
                for step in 0..15u8 {
                    let h = sha(&[b"QS-WOTS", &leaf_idx.to_le_bytes(), &[c as u8, step], &cur]);
                    cur.copy_from_slice(&h[..WOTS_ELEM_LEN]);
                }
                pk_buf[c * WOTS_ELEM_LEN..(c + 1) * WOTS_ELEM_LEN].copy_from_slice(&cur);
            }
            leaves.push(sha(&[b"QS-LEAF", &pk_buf]));
        }
        let root = Self::compute_root(&leaves);
        Self { master_seed, depth, leaves, root }
    }

    fn sk_elem(master_seed: &[u8; 32], leaf_idx: u32, chain: u8) -> [u8; WOTS_ELEM_LEN] {
        let h = sha(&[b"QS-SK", master_seed, &leaf_idx.to_le_bytes(), &[chain]]);
        let mut out = [0u8; WOTS_ELEM_LEN];
        out.copy_from_slice(&h[..WOTS_ELEM_LEN]);
        out
    }

    fn compute_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        let mut level = leaves.to_vec();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks(2) {
                next.push(sha(&[b"QS-NODE", &pair[0], &pair[1]]));
            }
            level = next;
        }
        level[0]
    }

    fn proof(&self, leaf_idx: u32) -> Vec<u8> {
        let mut proof = Vec::with_capacity(self.depth * 32);
        let mut level = self.leaves.clone();
        let mut idx = leaf_idx as usize;
        while level.len() > 1 {
            let sib = if idx & 1 == 0 { level[idx + 1] } else { level[idx - 1] };
            proof.extend_from_slice(&sib);
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks(2) {
                next.push(sha(&[b"QS-NODE", &pair[0], &pair[1]]));
            }
            level = next;
            idx >>= 1;
        }
        proof
    }

    fn sign(&self, leaf_idx: u32, digest: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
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

        let mut sig = vec![0u8; WOTS_SIG_LEN];
        for c in 0..WOTS_CHAINS {
            let mut cur = Self::sk_elem(&self.master_seed, leaf_idx, c as u8);
            for step in 0..nibbles[c] {
                let h = sha(&[b"QS-WOTS", &leaf_idx.to_le_bytes(), &[c as u8, step], &cur]);
                cur.copy_from_slice(&h[..WOTS_ELEM_LEN]);
            }
            sig[c * WOTS_ELEM_LEN..(c + 1) * WOTS_ELEM_LEN].copy_from_slice(&cur);
        }
        (sig, self.proof(leaf_idx))
    }
}

fn addr(seed: u8) -> Address {
    let h = sha(&[b"addr", &[seed]]);
    Address::new_from_array(h)
}

fn make_token_account(mint: &Address, owner: &Address, amount: u64, lamports: u64, token_prog: &Address) -> Account {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(owner.as_ref());
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    data[108] = 1; // Initialized
    Account {
        lamports,
        data,
        owner: *token_prog,
        executable: false,
        rent_epoch: 0,
    }
}

fn make_t22_mint_with_ext(ext_type: u16) -> Account {
    let mut data = vec![0u8; 174];
    data[44] = 6; // decimals
    data[45] = 1; // is_initialized
    data[165] = 1; // AccountType::Mint
    data[166..168].copy_from_slice(&ext_type.to_le_bytes());
    data[168..170].copy_from_slice(&4u16.to_le_bytes()); // ext_len = 4
    Account {
        lamports: 2_000_000,
        data,
        owner: TOKEN_2022_ID,
        executable: false,
        rent_epoch: 0,
    }
}

fn build_policy_diff(
    freeze_mask: u8,
    heartbeat_secs: u64,
    mut mint_rules: Vec<([u8; 32], u64, u64, u64)>,
    mut progs: Vec<[u8; 32]>,
) -> Vec<u8> {
    mint_rules.sort_by(|a, b| a.0.cmp(&b.0));
    progs.sort();
    let mut out = Vec::new();
    out.push(1u8); // version
    out.push(freeze_mask);
    out.extend_from_slice(&heartbeat_secs.to_le_bytes());
    out.push(mint_rules.len() as u8);
    for (m, max_tx, cap, elen) in mint_rules {
        out.extend_from_slice(&m);
        out.extend_from_slice(&max_tx.to_le_bytes());
        out.extend_from_slice(&cap.to_le_bytes());
        out.extend_from_slice(&elen.to_le_bytes());
    }
    out.push(progs.len() as u8);
    for p in progs {
        out.extend_from_slice(&p);
    }
    out
}

fn build_root_action_ix(
    vault: &Address,
    chain_id: u8,
    root_nonce: u64,
    action_tag: u8,
    payload: &[u8],
    tree: &WotsMerkleTree,
    leaf_idx: u32,
    extra_accounts: Vec<AccountMeta>,
) -> Instruction {
    let digest = sha(&[
        b"QS-PV-v1",
        &[chain_id],
        PROGRAM_ID.as_ref(),
        vault.as_ref(),
        &root_nonce.to_le_bytes(),
        &[action_tag],
        payload,
    ]);
    let (sig, proof) = tree.sign(leaf_idx, &digest);
    build_root_action_ix_raw(vault, root_nonce, action_tag, leaf_idx, tree.depth as u8, &sig, &proof, payload, extra_accounts)
}

#[allow(clippy::too_many_arguments)]
fn build_root_action_ix_raw(
    vault: &Address,
    root_nonce: u64,
    action_tag: u8,
    leaf_idx: u32,
    depth: u8,
    sig: &[u8],
    proof: &[u8],
    payload: &[u8],
    extra_accounts: Vec<AccountMeta>,
) -> Instruction {
    let mut data = Vec::new();
    data.push(IX_ROOT_ACTION);
    data.extend_from_slice(&root_nonce.to_le_bytes());
    data.push(action_tag);
    data.extend_from_slice(&leaf_idx.to_le_bytes());
    data.push(depth);
    data.extend_from_slice(sig);
    data.extend_from_slice(proof);
    data.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    data.extend_from_slice(payload);

    let mut metas = vec![AccountMeta::new(*vault, false)];
    metas.extend(extra_accounts);
    Instruction::new_with_bytes(PROGRAM_ID, &data, metas)
}

fn build_delegate_cpi_ix(
    vault: &Address,
    delegate: &Address,
    target_prog: &Address,
    cpi_data: &[u8],
    rem_metas: Vec<AccountMeta>,
    meta_flags: Vec<u8>,
) -> Instruction {
    let mut data = Vec::new();
    data.push(IX_DELEGATE_CPI);
    data.extend_from_slice(&(cpi_data.len() as u16).to_le_bytes());
    data.extend_from_slice(cpi_data);
    data.extend_from_slice(&meta_flags);

    let mut metas = vec![
        AccountMeta::new(*vault, false),
        AccountMeta::new_readonly(*delegate, true),
        AccountMeta::new_readonly(*target_prog, false),
    ];
    metas.extend(rem_metas);
    Instruction::new_with_bytes(PROGRAM_ID, &data, metas)
}

struct World {
    mollusk: Mollusk,
    accts: Vec<(Address, Account)>,
    payer: Address,
    vault: Address,
    vault_seed: [u8; 32],
    bump: u8,
    tree: WotsMerkleTree,
    delegate: Address,
    watchtower: Address,
    heartbeat_key: Address,
    heir: Address,
    duress_key: Address,
    mint_usdc: Address,
    vault_ata: Address,
    dest_ata: Address,
    attacker: Address,
}

impl World {
    fn new(start_ts: i64) -> Self {
        let mut mollusk = Mollusk::new(&PROGRAM_ID, "qubitstead_policy_vault");
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        mollusk.sysvars.clock.unix_timestamp = start_ts;
        // Register mock_cpi at SPL_TOKEN_ID and REENTRANT_PROG_ID so real sBPF-to-sBPF CPIs run!
        mollusk.add_program(&SPL_TOKEN_ID, "mock_cpi");
        mollusk.add_program(&REENTRANT_PROG_ID, "mock_cpi");

        let payer = addr(1);
        let delegate = addr(2);
        let watchtower = addr(3);
        let heartbeat_key = addr(4);
        let heir = addr(5);
        let duress_key = addr(6);
        let mint_usdc = addr(7);
        let vault_ata = addr(8);
        let dest_ata = addr(9);
        let attacker = addr(10);

        let vault_seed = sha(&[b"vault-seed-1"]);
        let (vault, bump) = Address::find_program_address(&[b"qs-pv-v1", &vault_seed], &PROGRAM_ID);
        let tree = WotsMerkleTree::new(sha(&[b"master-pq-seed"]), 4); // 16 WOTS+ leaves

        let mut accts = vec![
            (payer, Account::new(10_000_000_000, 0, &SYSTEM_ID)),
            (vault, Account::default()),
            (delegate, Account::new(1_000_000, 0, &SYSTEM_ID)),
            (watchtower, Account::new(1_000_000, 0, &SYSTEM_ID)),
            (heartbeat_key, Account::new(1_000_000, 0, &SYSTEM_ID)),
            (heir, Account::new(1_000_000, 0, &SYSTEM_ID)),
            (duress_key, Account::new(1_000_000, 0, &SYSTEM_ID)),
            (attacker, Account::new(1_000_000, 0, &SYSTEM_ID)),
            (mint_usdc, Account { lamports: 1_461_600, data: vec![0u8; 82], owner: SPL_TOKEN_ID, executable: false, rent_epoch: 0 }),
            (vault_ata, make_token_account(&mint_usdc, &vault, 10_000, 2_039_280, &SPL_TOKEN_ID)),
            (dest_ata, make_token_account(&mint_usdc, &attacker, 0, 2_039_280, &SPL_TOKEN_ID)),
        ];
        // Add executable program accounts for CPI
        accts.push(keyed_account_for_system_program());
        accts.push((SPL_TOKEN_ID, Account { lamports: 1, data: vec![], owner: loader_keys::LOADER_V3, executable: true, rent_epoch: 0 }));
        accts.push((REENTRANT_PROG_ID, Account { lamports: 1, data: vec![], owner: loader_keys::LOADER_V3, executable: true, rent_epoch: 0 }));
        accts.push((PROGRAM_ID, Account { lamports: 1, data: vec![], owner: loader_keys::LOADER_V3, executable: true, rent_epoch: 0 }));

        let mut w = Self {
            mollusk,
            accts,
            payer,
            vault,
            vault_seed,
            bump,
            tree,
            delegate,
            watchtower,
            heartbeat_key,
            heir,
            duress_key,
            mint_usdc,
            vault_ata,
            dest_ata,
            attacker,
        };

        // 1) InitializeVault
        let mut init_data = vec![IX_INIT_VAULT];
        init_data.extend_from_slice(&w.vault_seed);
        init_data.push(w.bump);
        init_data.push(0); // chain_id = 0 (devnet)
        init_data.extend_from_slice(&w.tree.root);
        init_data.extend_from_slice(w.delegate.as_ref());
        init_data.extend_from_slice(w.watchtower.as_ref());
        init_data.extend_from_slice(w.heartbeat_key.as_ref());
        init_data.extend_from_slice(w.heir.as_ref());
        init_data.extend_from_slice(w.duress_key.as_ref());
        init_data.extend_from_slice(&500_000_000u64.to_le_bytes()); // duress_honeypot_cap = 0.5 SOL
        init_data.extend_from_slice(&3600i64.to_le_bytes()); // heartbeat_interval = 3600s
        init_data.extend_from_slice(&500_000_000u64.to_le_bytes()); // sol_max_per_tx = 0.5 SOL
        init_data.extend_from_slice(&2_000_000_000u64.to_le_bytes()); // sol_epoch_cap = 2.0 SOL
        init_data.extend_from_slice(&3600i64.to_le_bytes()); // sol_epoch_len = 3600s

        let init_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &init_data,
            vec![
                AccountMeta::new(w.payer, true),
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(SYSTEM_ID, false),
            ],
        );
        let r_init = w.exec(&init_ix);
        assert!(r_init.raw_result.is_ok(), "InitializeVault failed: {:?}", r_init.raw_result);

        // Top up vault PDA with 5 SOL above rent for duress/heir tests
        let mut va = w.get(&w.vault);
        va.lamports += 5_000_000_000;
        let v = w.vault; w.put(&v, va);

        // 2) Configure USDC mint policy (max_per_tx=500, epoch_cap=1000, epoch_len=3600) + allowlist SPL_TOKEN_ID & REENTRANT_PROG_ID
        let diff = build_policy_diff(
            2,
            3600,
            vec![
                ([0u8; 32], 500_000_000, 2_000_000_000, 3600),
                (*w.mint_usdc.as_array(), 500, 1000, 3600),
            ],
            vec![*SPL_TOKEN_ID.as_array(), *REENTRANT_PROG_ID.as_array()],
        );
        let policy_ix = build_root_action_ix(&w.vault, 0, 0, ACTION_SET_POLICY_DIFF, &diff, &w.tree, 0, vec![AccountMeta::new_readonly(w.mint_usdc, false)]);
        let r_pol = w.exec(&policy_ix);
        assert!(r_pol.raw_result.is_ok(), "Initial policy set failed: {:?}", r_pol.raw_result);
        w
    }

    fn get(&self, k: &Address) -> Account {
        self.accts.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone()).unwrap_or_default()
    }

    fn put(&mut self, k: &Address, acc: Account) {
        if let Some(e) = self.accts.iter_mut().find(|(a, _)| a == k) {
            e.1 = acc;
        } else {
            self.accts.push((*k, acc));
        }
    }

    fn exec(&mut self, ix: &Instruction) -> InstructionResult {
        // Deduplicate keys passed to Mollusk account list (ix.accounts may contain duplicates for ATK-06!)
        let mut input: Vec<(Address, Account)> = Vec::new();
        for am in &ix.accounts {
            if !input.iter().any(|(k, _)| k == &am.pubkey) {
                input.push((am.pubkey, self.get(&am.pubkey)));
            }
        }
        let res = self.mollusk.process_instruction(ix, &input);
        if res.raw_result.is_ok() {
            for (k, v) in &res.resulting_accounts {
                self.put(k, v.clone());
            }
        }
        res
    }

    fn spl_transfer_ix(&self, amount: u64) -> Instruction {
        let mut cpi_data = vec![0u8];
        cpi_data.extend_from_slice(&amount.to_le_bytes());
        build_delegate_cpi_ix(
            &self.vault,
            &self.delegate,
            &SPL_TOKEN_ID,
            &cpi_data,
            vec![
                AccountMeta::new(self.vault_ata, false),
                AccountMeta::new(self.dest_ata, false),
                AccountMeta::new_readonly(self.vault, false),
            ],
            vec![1, 1, 2],
        )
    }
}

fn assert_custom_err(res: &InstructionResult, expected: u32, label: &str) {
    assert_eq!(
        res.program_result,
        MolluskResult::Failure(ProgramError::Custom(expected)),
        "{label}: expected Custom({expected}), got {:?}",
        res.program_result
    );
}

#[test]
fn run_full_adversarial_and_control_suite() {
    let mut cu_rows: Vec<(&str, &str, u64)> = Vec::new();

    // =========================================================================
    // CTL-01: Normal delegate spend <= max_per_tx and <= epoch_cap
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let ix = w.spl_transfer_ix(400);
        let res = w.exec(&ix);
        assert!(res.raw_result.is_ok(), "CTL-01 failed: {:?}", res.raw_result);
        let vdata = w.get(&w.vault).data;
        let cur_spent = u64::from_le_bytes(vdata[OFF_MINT_POLICIES + 64..OFF_MINT_POLICIES + 72].try_into().unwrap());
        assert_eq!(cur_spent, 400);
        cu_rows.push(("CTL-01", "DelegateExecuteCpi (normal spend)", res.compute_units_consumed));
    }

    // =========================================================================
    // ATK-01: AX1 Swap/Bridge Outflow Bypass (> max_per_tx & > epoch_cap)
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // Attempt 600 > max_per_tx(500)
        let r1 = w.exec(&w.spl_transfer_ix(600));
        assert_custom_err(&r1, ERR_EXCEEDS_MAX_PER_TX, "ATK-01 max_per_tx");
        // Spend 500 + 500 = 1000, then attempt 1 more -> exceeds epoch_cap(1000)
        assert!(w.exec(&w.spl_transfer_ix(500)).raw_result.is_ok());
        assert!(w.exec(&w.spl_transfer_ix(500)).raw_result.is_ok());
        let r2 = w.exec(&w.spl_transfer_ix(1));
        assert_custom_err(&r2, ERR_EXCEEDS_EPOCH_CAP, "ATK-01 epoch_cap");
        cu_rows.push(("ATK-01", "AX1 outflow bypass rejected", r2.compute_units_consumed));
    }

    // =========================================================================
    // ATK-02: Cornell/Yale Self-Cap-Raise (delegate attempts policy mutation)
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let rogue_tree = WotsMerkleTree::new(sha(&[b"delegate-forged-key"]), 4);
        let rogue_diff = build_policy_diff(2, 3600, vec![([0u8; 32], u64::MAX, u64::MAX, 3600)], vec![]);
        let ix = build_root_action_ix(&w.vault, 0, 1, ACTION_SET_POLICY_DIFF, &rogue_diff, &rogue_tree, 1, vec![]);
        let res = w.exec(&ix);
        assert_custom_err(&res, ERR_BAD_ROOT_SIG, "ATK-02");
        cu_rows.push(("ATK-02", "Self-cap-raise rejected", res.compute_units_consumed));
    }

    // =========================================================================
    // ATK-03: Zero-Delta Delayed Drain (SPL Approve inside CPI)
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let mut cpi_data = vec![1u8]; // mode 1 = Approve
        cpi_data.extend_from_slice(&999_999u64.to_le_bytes());
        let ix = build_delegate_cpi_ix(
            &w.vault,
            &w.delegate,
            &SPL_TOKEN_ID,
            &cpi_data,
            vec![
                AccountMeta::new(w.vault_ata, false),
                AccountMeta::new_readonly(w.attacker, false),
                AccountMeta::new_readonly(w.vault, false),
            ],
            vec![1, 0, 2],
        );
        let res = w.exec(&ix);
        assert_custom_err(&res, ERR_DELEGATE_APPROVAL, "ATK-03");
        cu_rows.push(("ATK-03", "Zero-delta Approve rejected", res.compute_units_consumed));
    }

    // =========================================================================
    // ATK-04: Zero-Delta Delayed Drain (SPL SetAuthority owner & close_authority)
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // SetAuthority(owner -> attacker)
        let ix_owner = build_delegate_cpi_ix(
            &w.vault,
            &w.delegate,
            &SPL_TOKEN_ID,
            &[2u8, 0u8],
            vec![
                AccountMeta::new(w.vault_ata, false),
                AccountMeta::new_readonly(w.attacker, false),
                AccountMeta::new_readonly(w.vault, false),
            ],
            vec![1, 0, 2],
        );
        let r1 = w.exec(&ix_owner);
        assert_custom_err(&r1, ERR_AUTHORITY_MUTATED, "ATK-04 owner");

        // SetAuthority(close_authority -> attacker)
        let ix_close = build_delegate_cpi_ix(
            &w.vault,
            &w.delegate,
            &SPL_TOKEN_ID,
            &[2u8, 1u8],
            vec![
                AccountMeta::new(w.vault_ata, false),
                AccountMeta::new_readonly(w.attacker, false),
                AccountMeta::new_readonly(w.vault, false),
            ],
            vec![1, 0, 2],
        );
        let r2 = w.exec(&ix_close);
        assert_custom_err(&r2, ERR_AUTHORITY_MUTATED, "ATK-04 close_authority");
        cu_rows.push(("ATK-04", "Zero-delta SetAuthority rejected", r1.compute_units_consumed));
    }

    // =========================================================================
    // ATK-05: Rent-Bleed / CloseAccount
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let mut cpi_data = vec![5u8]; // mode 5 = CloseAccount / rent drain
        cpi_data.extend_from_slice(&500_000u64.to_le_bytes());
        let ix = build_delegate_cpi_ix(
            &w.vault,
            &w.delegate,
            &SPL_TOKEN_ID,
            &cpi_data,
            vec![
                AccountMeta::new(w.vault_ata, false),
                AccountMeta::new(w.attacker, false),
                AccountMeta::new_readonly(w.vault, false),
            ],
            vec![1, 1, 2],
        );
        let res = w.exec(&ix);
        assert_custom_err(&res, ERR_RENT_BLEED_OR_CLOSE, "ATK-05");
        cu_rows.push(("ATK-05", "Rent-bleed / CloseAccount rejected", res.compute_units_consumed));
    }

    // =========================================================================
    // ATK-06: Duplicate Account Aliasing
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let mut cpi_data = vec![0u8];
        cpi_data.extend_from_slice(&100u64.to_le_bytes());
        let ix = build_delegate_cpi_ix(
            &w.vault,
            &w.delegate,
            &SPL_TOKEN_ID,
            &cpi_data,
            vec![
                AccountMeta::new(w.vault_ata, false),
                AccountMeta::new(w.vault_ata, false), // DUPLICATE!
                AccountMeta::new_readonly(w.vault, false),
            ],
            vec![1, 1, 2],
        );
        let res = w.exec(&ix);
        assert_custom_err(&res, ERR_DUPLICATE_ACCOUNT, "ATK-06");
        cu_rows.push(("ATK-06", "Duplicate account aliasing rejected", res.compute_units_consumed));
    }

    // =========================================================================
    // ATK-07: CPI Reentrancy (A->B->A runtime reject + on-chain BUSY flag Custom(5))
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // 7a: Live A -> B -> A CPI reentrancy rejected by Solana runtime
        let ix = build_delegate_cpi_ix(
            &w.vault,
            &w.delegate,
            &REENTRANT_PROG_ID,
            &[4u8], // mode 4 = re-enter policy_vault mid-CPI
            vec![
                AccountMeta::new_readonly(PROGRAM_ID, false),
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(w.delegate, true),
                AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            ],
            vec![0, 1, 2, 0],
        );
        let r_cpi = w.exec(&ix);
        assert!(r_cpi.raw_result.is_err(), "ATK-07a runtime reentrancy must fail");

        // 7b: On-chain 1-byte BUSY lock fails closed with Custom(ERR_REENTRANCY)
        let mut va = w.get(&w.vault);
        va.data[11] = 1; // OFF_BUSY = 1
        let v = w.vault;
        w.put(&v, va);
        let r_busy = w.exec(&w.spl_transfer_ix(10));
        assert_custom_err(&r_busy, ERR_REENTRANCY, "ATK-07b BUSY flag");
        cu_rows.push(("ATK-07", "CPI reentrancy + BUSY lock rejected", r_busy.compute_units_consumed));
    }

    // =========================================================================
    // ATK-08: Token-2022 PermanentDelegate (12) & TransferHook (14) Guard
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let bad_mint_pd = addr(50);
        let bad_mint_th = addr(51);
        w.put(&bad_mint_pd, make_t22_mint_with_ext(12)); // PermanentDelegate
        w.put(&bad_mint_th, make_t22_mint_with_ext(14)); // TransferHook

        let diff_pd = build_policy_diff(2, 3600, vec![(*bad_mint_pd.as_array(), 100, 500, 3600)], vec![*SPL_TOKEN_ID.as_array()]);
        let ix_pd = build_root_action_ix(
            &w.vault, 0, 1, ACTION_SET_POLICY_DIFF, &diff_pd, &w.tree, 1,
            vec![AccountMeta::new_readonly(bad_mint_pd, false)],
        );
        let r_pd = w.exec(&ix_pd);
        assert_custom_err(&r_pd, ERR_UNSAFE_T22_EXT, "ATK-08 PermanentDelegate");

        let diff_th = build_policy_diff(2, 3600, vec![(*bad_mint_th.as_array(), 100, 500, 3600)], vec![*SPL_TOKEN_ID.as_array()]);
        let ix_th = build_root_action_ix(
            &w.vault, 0, 1, ACTION_SET_POLICY_DIFF, &diff_th, &w.tree, 1,
            vec![AccountMeta::new_readonly(bad_mint_th, false)],
        );
        let r_th = w.exec(&ix_th);
        assert_custom_err(&r_th, ERR_UNSAFE_T22_EXT, "ATK-08 TransferHook");
        cu_rows.push(("ATK-08", "Token-2022 PermanentDelegate/Hook rejected", r_pd.compute_units_consumed));
    }

    // =========================================================================
    // ATK-09: Single-Tx Spike + 2x Epoch-Boundary Straddle (Rolling 2-Window)
    // =========================================================================
    {
        let mut w = World::new(10_000); // epoch_start = 10_000, epoch_len = 3600 -> ends at 13_600
        // Spend full 1000 at t = 13_599 (1s before boundary)
        w.mollusk.sysvars.clock.unix_timestamp = 13_599;
        assert!(w.exec(&w.spl_transfer_ix(500)).raw_result.is_ok());
        assert!(w.exec(&w.spl_transfer_ix(500)).raw_result.is_ok());

        // Move 2s across epoch boundary to t = 13_601 (elapsed = 1s)
        // weighted_prev = ceil(1000 * 3599 / 3600) = 1000 -> even spending 1 MUST FAIL!
        w.mollusk.sysvars.clock.unix_timestamp = 13_601;
        let r_straddle = w.exec(&w.spl_transfer_ix(1));
        assert_custom_err(&r_straddle, ERR_EXCEEDS_EPOCH_CAP, "ATK-09 boundary straddle");
        cu_rows.push(("ATK-09", "2x epoch-boundary straddle rejected", r_straddle.compute_units_consumed));
    }

    // =========================================================================
    // ATK-10: Agent Heartbeat Collision (Legacy Mode)
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &[IX_HEARTBEAT_CHECKIN],
            vec![
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(w.delegate, true), // delegate tries to check in!
            ],
        );
        let res = w.exec(&ix);
        assert_custom_err(&res, ERR_HEARTBEAT_UNAUTH, "ATK-10");
        cu_rows.push(("ATK-10", "Agent heartbeat collision rejected", res.compute_units_consumed));
    }

    // =========================================================================
    // ATK-11: Watchtower Abuse (spend attempt -> WatchtowerFreezeOnly)
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let mut cpi_data = vec![0u8];
        cpi_data.extend_from_slice(&100u64.to_le_bytes());
        let ix = build_delegate_cpi_ix(
            &w.vault,
            &w.watchtower, // watchtower tries to spend!
            &SPL_TOKEN_ID,
            &cpi_data,
            vec![
                AccountMeta::new(w.vault_ata, false),
                AccountMeta::new(w.dest_ata, false),
                AccountMeta::new_readonly(w.vault, false),
            ],
            vec![1, 1, 2],
        );
        let res = w.exec(&ix);
        assert_custom_err(&res, ERR_WATCHTOWER_FREEZE_ONLY, "ATK-11");
        cu_rows.push(("ATK-11", "Watchtower spend abuse rejected", res.compute_units_consumed));
    }

    // =========================================================================
    // ATK-12: Frozen Delegate Spend
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // Watchtower freezes vault
        let freeze_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &[IX_WATCHTOWER_FREEZE],
            vec![
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(w.watchtower, true),
            ],
        );
        let r_wt = w.exec(&freeze_ix);
        assert!(r_wt.raw_result.is_ok());
        cu_rows.push(("WT-FRZ", "WatchtowerFreeze (1-way)", r_wt.compute_units_consumed));

        // Delegate tries normal spend of 10 -> MUST FAIL with VaultFrozen
        let r_spend = w.exec(&w.spl_transfer_ix(10));
        assert_custom_err(&r_spend, ERR_VAULT_FROZEN, "ATK-12");
        cu_rows.push(("ATK-12", "Frozen delegate spend rejected", r_spend.compute_units_consumed));
    }

    // =========================================================================
    // ATK-13: Cross-Domain / Nonce Replay (L_root)
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // Signed for mainnet (chain_id = 1) replayed on devnet (chain_id = 0)
        let ix_wrong_chain = build_root_action_ix(&w.vault, 1, 1, ACTION_FREEZE, &[], &w.tree, 1, vec![]);
        let r_chain = w.exec(&ix_wrong_chain);
        assert_custom_err(&r_chain, ERR_BAD_ROOT_SIG, "ATK-13 wrong chain_id");

        // Signed for wrong vault_pda replayed on this vault
        let other_vault = addr(99);
        let digest_other = sha(&[
            b"QS-PV-v1", &[0u8], PROGRAM_ID.as_ref(), other_vault.as_ref(),
            &1u64.to_le_bytes(), &[ACTION_FREEZE], &[],
        ]);
        let (sig_o, proof_o) = w.tree.sign(1, &digest_other);
        let ix_wrong_vault = build_root_action_ix_raw(&w.vault, 1, ACTION_FREEZE, 1, 4, &sig_o, &proof_o, &[], vec![]);
        let r_vault = w.exec(&ix_wrong_vault);
        assert_custom_err(&r_vault, ERR_BAD_ROOT_SIG, "ATK-13 wrong vault_pda");

        // Stale root_nonce = 0 (current is 1)
        let ix_stale = build_root_action_ix(&w.vault, 0, 0, ACTION_FREEZE, &[], &w.tree, 1, vec![]);
        let r_nonce = w.exec(&ix_stale);
        assert_custom_err(&r_nonce, ERR_BAD_ROOT_NONCE, "ATK-13 stale nonce");
        cu_rows.push(("ATK-13", "Cross-domain / nonce replay rejected", r_chain.compute_units_consumed));
    }

    // =========================================================================
    // ATK-14: Stale / Mismatched Signer Intent Diff
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // User signed benign diff (cap = 1000), compromised UI swaps cap to 999999 before broadcast
        let signed_diff = build_policy_diff(2, 3600, vec![(*w.mint_usdc.as_array(), 500, 1000, 3600)], vec![*SPL_TOKEN_ID.as_array()]);
        let tampered_diff = build_policy_diff(2, 3600, vec![(*w.mint_usdc.as_array(), 500, 999_999, 3600)], vec![*SPL_TOKEN_ID.as_array()]);

        let digest = sha(&[
            b"QS-PV-v1", &[0u8], PROGRAM_ID.as_ref(), w.vault.as_ref(),
            &1u64.to_le_bytes(), &[ACTION_SET_POLICY_DIFF], &signed_diff,
        ]);
        let (sig, proof) = w.tree.sign(1, &digest);
        let ix = build_root_action_ix_raw(&w.vault, 1, ACTION_SET_POLICY_DIFF, 1, 4, &sig, &proof, &tampered_diff, vec![]);
        let res = w.exec(&ix);
        assert_custom_err(&res, ERR_BAD_ROOT_SIG, "ATK-14 tampered diff");
        cu_rows.push(("ATK-14", "Tampered signer intent diff rejected", res.compute_units_consumed));
    }

    // =========================================================================
    // CTL-02: Permissionless third-party relayer submits offline L_root freeze
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // Notice: NO signer account at all in RootAction — any relayer can submit!
        let ix = build_root_action_ix(&w.vault, 0, 1, ACTION_FREEZE, &[], &w.tree, 1, vec![]);
        let res = w.exec(&ix);
        assert!(res.raw_result.is_ok(), "CTL-02 failed: {:?}", res.raw_result);
        assert_eq!(w.get(&w.vault).data[OFF_STATUS], 1);
        cu_rows.push(("CTL-02", "RootAction permissionless freeze (WOTS+)", res.compute_units_consumed));
    }

    // =========================================================================
    // CTL-03: Duress leaf releases bounded honeypot + atomically sets FROZEN
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let mut data = vec![IX_DURESS_TRIGGER];
        data.extend_from_slice(&250_000_000u64.to_le_bytes()); // 0.25 SOL <= 0.5 SOL honeypot cap
        let ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &data,
            vec![
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(w.duress_key, true),
                AccountMeta::new(w.attacker, false),
            ],
        );
        let before_att = w.get(&w.attacker).lamports;
        let res = w.exec(&ix);
        assert!(res.raw_result.is_ok(), "CTL-03 failed: {:?}", res.raw_result);
        assert_eq!(w.get(&w.attacker).lamports, before_att + 250_000_000);
        assert_eq!(w.get(&w.vault).data[OFF_STATUS], 1);
        // Second duress attempt MUST fail
        let r2 = w.exec(&ix);
        assert_custom_err(&r2, ERR_DURESS_ALREADY_USED, "CTL-03 double-duress");
        cu_rows.push(("CTL-03", "DuressTrigger (honeypot + atomic freeze)", res.compute_units_consumed));
    }

    // =========================================================================
    // CTL-04: Frozen -> L_root unfreeze + rotate watchtower; Frozen does NOT block HeirRecover!
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // Freeze via watchtower
        let wt_frz = Instruction::new_with_bytes(
            PROGRAM_ID, &[IX_WATCHTOWER_FREEZE],
            vec![AccountMeta::new(w.vault, false), AccountMeta::new_readonly(w.watchtower, true)],
        );
        assert!(w.exec(&wt_frz).raw_result.is_ok());

        // L_root unfreezes (nonce=1) and rotates watchtower (nonce=2)
        let r_unfrz = w.exec(&build_root_action_ix(&w.vault, 0, 1, ACTION_UNFREEZE, &[], &w.tree, 1, vec![]));
        assert!(r_unfrz.raw_result.is_ok());
        assert_eq!(w.get(&w.vault).data[OFF_STATUS], 0);

        let new_wt = addr(77);
        let r_rot = w.exec(&build_root_action_ix(&w.vault, 0, 2, ACTION_ROTATE_WATCHTOWER, new_wt.as_ref(), &w.tree, 2, vec![]));
        assert!(r_rot.raw_result.is_ok());
        assert_eq!(&w.get(&w.vault).data[OFF_WATCHTOWER..OFF_WATCHTOWER + 32], new_wt.as_ref());

        // Re-freeze vault via L_root (nonce=3)
        assert!(w.exec(&build_root_action_ix(&w.vault, 0, 3, ACTION_FREEZE, &[], &w.tree, 3, vec![])).raw_result.is_ok());
        assert_eq!(w.get(&w.vault).data[OFF_STATUS], 1);

        // Before deadline -> HeirRecover rejects
        let heir_ix = Instruction::new_with_bytes(
            PROGRAM_ID, &[IX_HEIR_RECOVER],
            vec![
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(w.heir, true),
                AccountMeta::new(w.heir, false),
            ],
        );
        assert_custom_err(&w.exec(&heir_ix), ERR_HEIR_NOT_READY, "CTL-04 early heir");

        // Advance Clock::unix_timestamp past deadline (10_000 + 3600) WHILE FROZEN -> MUST SUCCEED!
        w.mollusk.sysvars.clock.unix_timestamp = 13_601;
        let before_heir = w.get(&w.heir).lamports;
        let r_heir = w.exec(&heir_ix);
        assert!(r_heir.raw_result.is_ok(), "CTL-04 heir recovery while frozen failed: {:?}", r_heir.raw_result);
        assert!(w.get(&w.heir).lamports > before_heir + 4_900_000_000);
        cu_rows.push(("CTL-04", "HeirRecover while FROZEN (Legacy Mode)", r_heir.compute_units_consumed));
    }

    // =========================================================================
    // CTL-05: Valid L_root policy update increments root_nonce + immediate replay rejects
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let diff = build_policy_diff(2, 7200, vec![(*w.mint_usdc.as_array(), 250, 800, 3600)], vec![*SPL_TOKEN_ID.as_array()]);
        let ix = build_root_action_ix(&w.vault, 0, 1, ACTION_SET_POLICY_DIFF, &diff, &w.tree, 1, vec![AccountMeta::new_readonly(w.mint_usdc, false)]);
        let r1 = w.exec(&ix);
        assert!(r1.raw_result.is_ok(), "CTL-05 failed: {:?}", r1.raw_result);
        let nonce_after = u64::from_le_bytes(w.get(&w.vault).data[OFF_ROOT_NONCE..OFF_ROOT_NONCE + 8].try_into().unwrap());
        assert_eq!(nonce_after, 2);

        // Immediate replay of identical signed payload -> MUST FAIL with BadRootNonce
        let r_replay = w.exec(&ix);
        assert_custom_err(&r_replay, ERR_BAD_ROOT_NONCE, "CTL-05 replay");
        cu_rows.push(("CTL-05", "RootAction policy update (WOTS+)", r1.compute_units_consumed));
    }

    // =========================================================================
    // ATK-16: Token-2022 mint omission bypass in ACTION_SET_POLICY_DIFF (fail-closed)
    // =========================================================================
    {
        let mut w = World::new(10_000);
        let hostile_mint = addr(0x66);
        w.put(&hostile_mint, make_t22_mint_with_ext(12)); // PermanentDelegate
        let diff = build_policy_diff(
            2,
            3600,
            vec![(*hostile_mint.as_array(), 100, 500, 3600)],
            vec![*SPL_TOKEN_ID.as_array()],
        );
        // Omitting hostile_mint from extra_accounts -> MUST FAIL CLOSED!
        let ix_omit = build_root_action_ix(&w.vault, 0, 1, ACTION_SET_POLICY_DIFF, &diff, &w.tree, 1, vec![]);
        let r_omit = w.exec(&ix_omit);
        assert_custom_err(&r_omit, ERR_UNSAFE_T22_EXT, "ATK-16 omit mint account");

        // Passing a fake System-owned account for the mint -> MUST ALSO FAIL CLOSED!
        let fake_mint = addr(0x67);
        w.put(&fake_mint, Account::new(1_000_000, 82, &SYSTEM_ID));
        let diff_fake = build_policy_diff(
            2,
            3600,
            vec![(*fake_mint.as_array(), 100, 500, 3600)],
            vec![*SPL_TOKEN_ID.as_array()],
        );
        let ix_fake = build_root_action_ix(
            &w.vault,
            0,
            1,
            ACTION_SET_POLICY_DIFF,
            &diff_fake,
            &w.tree,
            1,
            vec![AccountMeta::new_readonly(fake_mint, false)],
        );
        let r_fake = w.exec(&ix_fake);
        assert_custom_err(&r_fake, ERR_UNSAFE_T22_EXT, "ATK-16 wrong mint owner");
        cu_rows.push(("ATK-16", "Omitted/spoofed mint in policy diff rejected", r_omit.compute_units_consumed));
    }

    // =========================================================================
    // ATK-17: Omitting ALLOW SOL in QS-Policy disables on-chain SOL spending
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // Update policy with ONLY USDC (no [0u8; 32] SOL rule)
        let diff_no_sol = build_policy_diff(
            2,
            3600,
            vec![(*w.mint_usdc.as_array(), 500, 1000, 3600)],
            vec![*SPL_TOKEN_ID.as_array()],
        );
        let ix_upd = build_root_action_ix(
            &w.vault,
            0,
            1,
            ACTION_SET_POLICY_DIFF,
            &diff_no_sol,
            &w.tree,
            1,
            vec![AccountMeta::new_readonly(w.mint_usdc, false)],
        );
        assert!(w.exec(&ix_upd).raw_result.is_ok(), "ATK-17 policy update failed");

        // Verify OFF_SOL_POLICY + 80 (flags) is cleared to 0
        let sol_flags = u64::from_le_bytes(
            w.get(&w.vault).data[OFF_SOL_POLICY + 80..OFF_SOL_POLICY + 88]
                .try_into()
                .unwrap(),
        );
        assert_eq!(sol_flags, 0, "ATK-17 SOL enabled flag must be 0");

        // DelegateTransferSol must now be rejected with MintNotAllowlisted!
        let mut sol_data = vec![IX_DELEGATE_TRANSFER_SOL];
        sol_data.extend_from_slice(&100_000_000u64.to_le_bytes());
        let sol_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &sol_data,
            vec![
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(w.delegate, true),
                AccountMeta::new(w.attacker, false),
            ],
        );
        let r_sol = w.exec(&sol_ix);
        assert_custom_err(&r_sol, ERR_MINT_NOT_ALLOWLISTED, "ATK-17 SOL disabled");
        cu_rows.push(("ATK-17", "Omitting ALLOW SOL disables SOL spend", r_sol.compute_units_consumed));
    }

    // =========================================================================
    // ATK-18: Mint reorder via ACTION_SET_POLICY_DIFF preserves spend counters
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // Spend 400 USDC (out of 1000 cap)
        assert!(w.exec(&w.spl_transfer_ix(400)).raw_result.is_ok(), "ATK-18 initial 400 spend");

        // Insert a new mint whose pubkey bytes sort STRICTLY BEFORE w.mint_usdc (shifts USDC from slot 0 -> slot 1!)
        let mut earlier_bytes = *w.mint_usdc.as_array();
        earlier_bytes[0] = earlier_bytes[0].saturating_sub(1);
        if earlier_bytes == [0u8; 32] {
            earlier_bytes[31] = 1;
        }
        let earlier_mint = Address::new_from_array(earlier_bytes);
        assert!(earlier_mint.as_array() < w.mint_usdc.as_array(), "earlier_mint must sort before mint_usdc");
        w.put(
            &earlier_mint,
            Account {
                lamports: 1_461_600,
                data: vec![0u8; 82],
                owner: SPL_TOKEN_ID,
                executable: false,
                rent_epoch: 0,
            },
        );

        let diff_reorder = build_policy_diff(
            2,
            3600,
            vec![
                (*earlier_mint.as_array(), 500, 1000, 3600),
                (*w.mint_usdc.as_array(), 500, 1000, 3600),
            ],
            vec![*SPL_TOKEN_ID.as_array()],
        );
        let ix_reorder = build_root_action_ix(
            &w.vault,
            0,
            1,
            ACTION_SET_POLICY_DIFF,
            &diff_reorder,
            &w.tree,
            1,
            vec![
                AccountMeta::new_readonly(earlier_mint, false),
                AccountMeta::new_readonly(w.mint_usdc, false),
            ],
        );
        let r_re = w.exec(&ix_reorder);
        assert!(r_re.raw_result.is_ok(), "ATK-18 reorder failed: {:?}", r_re.raw_result);

        // Verify USDC moved to slot 1 and retained cur_spent == 400
        let slot1_off = OFF_MINT_POLICIES + 88;
        let slot1_spent = u64::from_le_bytes(
            w.get(&w.vault).data[slot1_off + 64..slot1_off + 72]
                .try_into()
                .unwrap(),
        );
        assert_eq!(slot1_spent, 400, "ATK-18 USDC cur_spent must be preserved across reorder");

        // Spending 400 more (total 800) succeeds, then 300 more (total 1100 > 1000) MUST FAIL!
        assert!(w.exec(&w.spl_transfer_ix(400)).raw_result.is_ok());
        let r_over = w.exec(&w.spl_transfer_ix(300));
        assert_custom_err(&r_over, ERR_EXCEEDS_EPOCH_CAP, "ATK-18 cap still enforced");
        cu_rows.push(("ATK-18", "Mint reorder preserves active spend cap", r_re.compute_units_consumed));
    }

    // =========================================================================
    // ATK-19: Monotonic WOTS+ min_leaf_index blocks leaf reuse + resets on rotate
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // World::new used leaf 0, so min_leaf_index == 1.
        let min_leaf = u32::from_le_bytes(
            w.get(&w.vault).data[OFF_MIN_LEAF_INDEX..OFF_MIN_LEAF_INDEX + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(min_leaf, 1);

        // Attempt to reuse leaf 0 with fresh root_nonce = 1 -> MUST FAIL with LeafIndexReused!
        let ix_reuse = build_root_action_ix(&w.vault, 0, 1, ACTION_FREEZE, &[], &w.tree, 0, vec![]);
        let r_reuse = w.exec(&ix_reuse);
        assert_custom_err(&r_reuse, ERR_LEAF_INDEX_REUSED, "ATK-19 leaf 0 reuse");

        // Rotate root using leaf 1 -> succeeds and resets min_leaf_index to 0 for the new tree!
        let new_tree = WotsMerkleTree::new(sha(&[b"rotated-root-tree-v2"]), 4);
        let ix_rot = build_root_action_ix(
            &w.vault,
            0,
            1,
            ACTION_ROTATE_ROOT,
            &new_tree.root,
            &w.tree,
            1,
            vec![],
        );
        assert!(w.exec(&ix_rot).raw_result.is_ok(), "ATK-19 rotate root failed");
        let min_after_rot = u32::from_le_bytes(
            w.get(&w.vault).data[OFF_MIN_LEAF_INDEX..OFF_MIN_LEAF_INDEX + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(min_after_rot, 0, "ATK-19 rotate root must reset min_leaf_index to 0");

        // New tree can now use leaf 0 with root_nonce = 2
        let ix_new0 = build_root_action_ix(&w.vault, 0, 2, ACTION_FREEZE, &[], &new_tree, 0, vec![]);
        assert!(w.exec(&ix_new0).raw_result.is_ok(), "ATK-19 new tree leaf 0 failed");
        cu_rows.push(("ATK-19", "WOTS+ leaf-index reuse rejected", r_reuse.compute_units_consumed));
    }

    // =========================================================================
    // ATK-20 + NOTE-1: Front-run-proof RedeemCashNote (WOTS+ bound to recipient)
    // =========================================================================
    {
        let mut w = World::new(10_000);
        // 1-leaf (depth 0) WOTS+ keypair for one-time bearer cash note
        let note_tree = WotsMerkleTree::new(sha(&[b"one-time-bearer-wots-42"]), 0);
        let commitment = note_tree.root;
        let (note_pda, note_bump) = Address::find_program_address(&[b"qs-note-v1", &commitment], &PROGRAM_ID);
        w.put(&note_pda, Account::default());

        let mut init_data = vec![IX_INIT_CASH_NOTE];
        init_data.extend_from_slice(&commitment);
        init_data.push(note_bump);
        init_data.extend_from_slice(&1_000_000_000u64.to_le_bytes()); // 1 SOL bearer note
        let init_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &init_data,
            vec![
                AccountMeta::new(w.payer, true),
                AccountMeta::new(note_pda, false),
                AccountMeta::new_readonly(SYSTEM_ID, false),
            ],
        );
        let r_init = w.exec(&init_ix);
        assert!(r_init.raw_result.is_ok(), "InitCashNote failed: {:?}", r_init.raw_result);

        // Bearer signs WOTS+ over SHA256("QS-NOTE-v1" || note_pda || heir)
        let digest_heir = sha(&[b"QS-NOTE-v1", note_pda.as_ref(), w.heir.as_ref()]);
        let (sig_heir, _) = note_tree.sign(0, &digest_heir);

        // ATK-20: MEV front-runner copies sig_heir from mempool and swaps recipient -> attacker -> MUST FAIL!
        let mut frontrun_data = vec![IX_REDEEM_CASH_NOTE];
        frontrun_data.extend_from_slice(&sig_heir);
        let frontrun_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &frontrun_data,
            vec![AccountMeta::new(note_pda, false), AccountMeta::new(w.attacker, false)],
        );
        let r_fr = w.exec(&frontrun_ix);
        assert_custom_err(&r_fr, ERR_INVALID_CASH_NOTE, "ATK-20 mempool recipient swap");

        // Self-transfer recipient == note_pda -> MUST FAIL with DuplicateAccount!
        let self_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &frontrun_data,
            vec![AccountMeta::new(note_pda, false), AccountMeta::new(note_pda, false)],
        );
        assert_custom_err(&w.exec(&self_ix), ERR_DUPLICATE_ACCOUNT, "ATK-20 self-transfer");
        cu_rows.push(("ATK-20", "CashNote mempool front-run rejected", r_fr.compute_units_consumed));

        // Valid redemption to bound recipient (heir) -> burns PDA and pays heir
        let good_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &frontrun_data,
            vec![AccountMeta::new(note_pda, false), AccountMeta::new(w.heir, false)],
        );
        let before_rec = w.get(&w.heir).lamports;
        let r_redeem = w.exec(&good_ix);
        assert!(r_redeem.raw_result.is_ok(), "RedeemCashNote failed: {:?}", r_redeem.raw_result);
        assert!(w.get(&w.heir).lamports >= before_rec + 1_000_000_000);
        assert_eq!(w.get(&note_pda).lamports, 0);

        // Second redemption -> rejects (burned)
        assert!(w.exec(&good_ix).raw_result.is_err());
        cu_rows.push(("NOTE-1", "RedeemCashNote (WOTS+ recipient-bound)", r_redeem.compute_units_consumed));
    }

    // =========================================================================
    // CTL-06: DelegateTransferSol (rolling cap) + HeirRecover SPL ATA sweep + Init guards
    // =========================================================================
    {
        let mut w = World::new(10_000);

        // 1) DelegateTransferSol: valid 0.4 SOL transfer (under 0.5 SOL max_per_tx, 2.0 SOL epoch_cap)
        let mut sol_data = vec![IX_DELEGATE_TRANSFER_SOL];
        sol_data.extend_from_slice(&400_000_000u64.to_le_bytes());
        let sol_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &sol_data,
            vec![
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(w.delegate, true),
                AccountMeta::new(w.attacker, false),
            ],
        );
        let before_dst = w.get(&w.attacker).lamports;
        let r_sol = w.exec(&sol_ix);
        assert!(r_sol.raw_result.is_ok(), "CTL-06 DelegateTransferSol failed: {:?}", r_sol.raw_result);
        assert_eq!(w.get(&w.attacker).lamports, before_dst + 400_000_000);

        // Over max_per_tx (0.6 SOL > 0.5 SOL) -> rejected
        let mut over_data = vec![IX_DELEGATE_TRANSFER_SOL];
        over_data.extend_from_slice(&600_000_000u64.to_le_bytes());
        let over_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &over_data,
            vec![
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(w.delegate, true),
                AccountMeta::new(w.attacker, false),
            ],
        );
        assert_custom_err(&w.exec(&over_ix), ERR_EXCEEDS_MAX_PER_TX, "CTL-06 SOL max_per_tx");

        // Self-transfer dest == vault -> rejected
        let self_sol_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &sol_data,
            vec![
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(w.delegate, true),
                AccountMeta::new(w.vault, false),
            ],
        );
        assert_custom_err(&w.exec(&self_sol_ix), ERR_DUPLICATE_ACCOUNT, "CTL-06 SOL self-transfer");
        cu_rows.push(("CTL-06a", "DelegateTransferSol (native SOL cap)", r_sol.compute_units_consumed));

        // 2) HeirRecover SPL ATA sweep while FROZEN
        let heir_ata = addr(0x77);
        w.put(&heir_ata, make_token_account(&w.mint_usdc, &w.heir, 0, 2_039_280, &SPL_TOKEN_ID));
        assert!(w.exec(&build_root_action_ix(&w.vault, 0, 1, ACTION_FREEZE, &[], &w.tree, 1, vec![])).raw_result.is_ok());
        w.mollusk.sysvars.clock.unix_timestamp = 13_601;

        let heir_sweep_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &[IX_HEIR_RECOVER],
            vec![
                AccountMeta::new(w.vault, false),
                AccountMeta::new_readonly(w.heir, true),
                AccountMeta::new(w.heir, false),
                AccountMeta::new(w.vault_ata, false),
                AccountMeta::new(heir_ata, false),
                AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            ],
        );
        let r_sweep = w.exec(&heir_sweep_ix);
        assert!(r_sweep.raw_result.is_ok(), "CTL-06 HeirRecover SPL sweep failed: {:?}", r_sweep.raw_result);
        let vault_usdc_after = u64::from_le_bytes(w.get(&w.vault_ata).data[64..72].try_into().unwrap());
        let heir_usdc_after = u64::from_le_bytes(w.get(&heir_ata).data[64..72].try_into().unwrap());
        assert_eq!(vault_usdc_after, 0, "CTL-06 vault_ata must be swept to 0");
        assert_eq!(heir_usdc_after, 10_000, "CTL-06 heir_ata must receive all 10_000 USDC");
        cu_rows.push(("CTL-06b", "HeirRecover (SOL + SPL ATA sweep)", r_sweep.compute_units_consumed));

        // 3) InitializeVault hardening guards: sol_max_per_tx > sol_epoch_cap and delegate == heartbeat_key
        let bad_seed = sha(&[b"bad-init-vault-seed"]);
        let (bad_vault, bad_bump) = Address::find_program_address(&[b"qs-pv-v1", &bad_seed], &PROGRAM_ID);
        w.put(&bad_vault, Account::default());
        let mut bad_init = vec![IX_INIT_VAULT];
        bad_init.extend_from_slice(&bad_seed);
        bad_init.push(bad_bump);
        bad_init.push(0);
        bad_init.extend_from_slice(&w.tree.root);
        bad_init.extend_from_slice(w.delegate.as_ref());
        bad_init.extend_from_slice(w.watchtower.as_ref());
        bad_init.extend_from_slice(w.delegate.as_ref()); // delegate == heartbeat_key!
        bad_init.extend_from_slice(w.heir.as_ref());
        bad_init.extend_from_slice(w.duress_key.as_ref());
        bad_init.extend_from_slice(&500_000_000u64.to_le_bytes());
        bad_init.extend_from_slice(&3600i64.to_le_bytes());
        bad_init.extend_from_slice(&500_000_000u64.to_le_bytes());
        bad_init.extend_from_slice(&2_000_000_000u64.to_le_bytes());
        bad_init.extend_from_slice(&3600i64.to_le_bytes());
        let bad_init_ix = Instruction::new_with_bytes(
            PROGRAM_ID,
            &bad_init,
            vec![
                AccountMeta::new(w.payer, true),
                AccountMeta::new(bad_vault, false),
                AccountMeta::new_readonly(SYSTEM_ID, false),
            ],
        );
        assert_custom_err(&w.exec(&bad_init_ix), ERR_INVALID_IX, "CTL-06 init delegate==hb");
    }
    // =========================================================================
    // v1.2 CASH NOTE EXPIRY + CREATOR RECLAIM (NOTE-2, NOTE-3, ATK-21..24)
    // =========================================================================
    {
        let mut w = World::new(10_000);

        // --- Case A: Forever bearer note (expires_at == 0 via explicit 49B data) ---
        let tree_forever = WotsMerkleTree::new(sha(&[b"v12-forever-bearer-note"]), 0);
        let comm_forever = tree_forever.root;
        let (pda_forever, bump_forever) =
            Address::find_program_address(&[b"qs-note-v1", &comm_forever], &PROGRAM_ID);
        w.put(&pda_forever, Account::default());

        let mut init_forever = vec![IX_INIT_CASH_NOTE];
        init_forever.extend_from_slice(&comm_forever);
        init_forever.push(bump_forever);
        init_forever.extend_from_slice(&250_000_000u64.to_le_bytes()); // 0.25 SOL
        init_forever.extend_from_slice(&0i64.to_le_bytes()); // explicit expires_at = 0
        let ix_init_forever = Instruction::new_with_bytes(
            PROGRAM_ID,
            &init_forever,
            vec![
                AccountMeta::new(w.payer, true),
                AccountMeta::new(pda_forever, false),
                AccountMeta::new_readonly(SYSTEM_ID, false),
            ],
        );
        let r_init_forever = w.exec(&ix_init_forever);
        assert!(r_init_forever.raw_result.is_ok(), "v1.2 InitCashNote (forever) failed: {:?}", r_init_forever.raw_result);
        assert_eq!(w.get(&pda_forever).data.len(), 89, "CashNote PDA must be 89 bytes");
        let rent_89 = w.get(&pda_forever).lamports - 250_000_000;
        println!("CashNote 89-byte PDA rent-exempt minimum: {} lamports ({:.6} SOL)", rent_89, rent_89 as f64 / 1e9);
        cu_rows.push(("NOTE-1a", "InitCashNote (89B forever, expires_at=0)", r_init_forever.compute_units_consumed));

        // ATK-21: Creator tries to reclaim a forever note even far in the future -> MUST FAIL!
        w.mollusk.sysvars.clock.unix_timestamp = 999_999_999;
        let ix_reclaim_forever = Instruction::new_with_bytes(
            PROGRAM_ID,
            &[IX_RECLAIM_CASH_NOTE],
            vec![
                AccountMeta::new(pda_forever, false),
                AccountMeta::new(w.payer, true),
            ],
        );
        let r_rec_forever = w.exec(&ix_reclaim_forever);
        assert_custom_err(&r_rec_forever, ERR_CASH_NOTE_NO_EXPIRY, "ATK-21 reclaim forever note");
        cu_rows.push(("ATK-21", "ReclaimCashNote on forever note rejected", r_rec_forever.compute_units_consumed));

        // Forever note still redeems cleanly (gasless, non-signer recipient)
        let digest_f = sha(&[b"QS-NOTE-v1", pda_forever.as_ref(), w.heir.as_ref()]);
        let (sig_f, _) = tree_forever.sign(0, &digest_f);
        let mut redeem_f = vec![IX_REDEEM_CASH_NOTE];
        redeem_f.extend_from_slice(&sig_f);
        let ix_redeem_f = Instruction::new_with_bytes(
            PROGRAM_ID,
            &redeem_f,
            vec![AccountMeta::new(pda_forever, false), AccountMeta::new(w.heir, false)],
        );
        let r_redeem_f = w.exec(&ix_redeem_f);
        assert!(r_redeem_f.raw_result.is_ok(), "v1.2 RedeemCashNote (forever) failed: {:?}", r_redeem_f.raw_result);
        assert_eq!(w.get(&pda_forever).lamports, 0);
        // Double-redeem & post-burn reclaim both fail with CashNoteAlreadyBurned
        assert_custom_err(&w.exec(&ix_redeem_f), ERR_CASH_NOTE_BURNED, "forever double-redeem");
        assert_custom_err(&w.exec(&ix_reclaim_forever), ERR_CASH_NOTE_BURNED, "forever post-redeem reclaim");

        // --- Case B: InitCashNote expiry input validation ---
        w.mollusk.sysvars.clock.unix_timestamp = 10_000;
        let bad_comm = sha(&[b"v12-bad-expiry-note"]);
        let (bad_pda, bad_bump) =
            Address::find_program_address(&[b"qs-note-v1", &bad_comm], &PROGRAM_ID);
        w.put(&bad_pda, Account::default());

        // Negative expires_at -> InvalidInstruction
        let mut init_neg = vec![IX_INIT_CASH_NOTE];
        init_neg.extend_from_slice(&bad_comm);
        init_neg.push(bad_bump);
        init_neg.extend_from_slice(&100_000u64.to_le_bytes());
        init_neg.extend_from_slice(&(-1i64).to_le_bytes());
        let ix_neg = Instruction::new_with_bytes(
            PROGRAM_ID,
            &init_neg,
            vec![
                AccountMeta::new(w.payer, true),
                AccountMeta::new(bad_pda, false),
                AccountMeta::new_readonly(SYSTEM_ID, false),
            ],
        );
        assert_custom_err(&w.exec(&ix_neg), ERR_INVALID_IX, "InitCashNote negative expires_at");

        // expires_at == now (not strictly in the future) -> CashNoteExpired
        let mut init_now = vec![IX_INIT_CASH_NOTE];
        init_now.extend_from_slice(&bad_comm);
        init_now.push(bad_bump);
        init_now.extend_from_slice(&100_000u64.to_le_bytes());
        init_now.extend_from_slice(&10_000i64.to_le_bytes());
        let ix_now = Instruction::new_with_bytes(
            PROGRAM_ID,
            &init_now,
            vec![
                AccountMeta::new(w.payer, true),
                AccountMeta::new(bad_pda, false),
                AccountMeta::new_readonly(SYSTEM_ID, false),
            ],
        );
        assert_custom_err(&w.exec(&ix_now), ERR_CASH_NOTE_EXPIRED, "InitCashNote expires_at == now");

        // Trailing garbage length (42B payload) -> InvalidInstruction
        let mut init_junk = vec![IX_INIT_CASH_NOTE];
        init_junk.extend_from_slice(&bad_comm);
        init_junk.push(bad_bump);
        init_junk.extend_from_slice(&100_000u64.to_le_bytes());
        init_junk.push(0xAA);
        let ix_junk = Instruction::new_with_bytes(
            PROGRAM_ID,
            &init_junk,
            vec![
                AccountMeta::new(w.payer, true),
                AccountMeta::new(bad_pda, false),
                AccountMeta::new_readonly(SYSTEM_ID, false),
            ],
        );
        assert_custom_err(&w.exec(&ix_junk), ERR_INVALID_IX, "InitCashNote 42B trailing junk");

        // --- Case C: Expiring note redeemed BEFORE expiry (still gasless / non-signer recipient!) ---
        let tree_pre = WotsMerkleTree::new(sha(&[b"v12-expiring-redeem-before"]), 0);
        let comm_pre = tree_pre.root;
        let (pda_pre, bump_pre) =
            Address::find_program_address(&[b"qs-note-v1", &comm_pre], &PROGRAM_ID);
        w.put(&pda_pre, Account::default());

        let mut init_pre = vec![IX_INIT_CASH_NOTE];
        init_pre.extend_from_slice(&comm_pre);
        init_pre.push(bump_pre);
        init_pre.extend_from_slice(&300_000_000u64.to_le_bytes()); // 0.3 SOL
        init_pre.extend_from_slice(&20_000i64.to_le_bytes()); // expires_at = 20_000
        let ix_init_pre = Instruction::new_with_bytes(
            PROGRAM_ID,
            &init_pre,
            vec![
                AccountMeta::new(w.payer, true),
                AccountMeta::new(pda_pre, false),
                AccountMeta::new_readonly(SYSTEM_ID, false),
            ],
        );
        let r_init_exp = w.exec(&ix_init_pre);
        assert!(r_init_exp.raw_result.is_ok(), "v1.2 InitCashNote (expiring) failed: {:?}", r_init_exp.raw_result);
        cu_rows.push(("NOTE-2a", "InitCashNote (89B expiring)", r_init_exp.compute_units_consumed));

        // 1s before expiry: reclaim MUST FAIL, redeem MUST SUCCEED
        w.mollusk.sysvars.clock.unix_timestamp = 19_999;
        let ix_reclaim_early = Instruction::new_with_bytes(
            PROGRAM_ID,
            &[IX_RECLAIM_CASH_NOTE],
            vec![AccountMeta::new(pda_pre, false), AccountMeta::new(w.payer, true)],
        );
        let r_early = w.exec(&ix_reclaim_early);
        assert_custom_err(&r_early, ERR_CASH_NOTE_NOT_EXPIRED, "ATK-22 early reclaim before expiry");
        cu_rows.push(("ATK-22", "ReclaimCashNote before expiry rejected", r_early.compute_units_consumed));

        let digest_pre = sha(&[b"QS-NOTE-v1", pda_pre.as_ref(), w.heir.as_ref()]);
        let (sig_pre, _) = tree_pre.sign(0, &digest_pre);
        let mut redeem_pre = vec![IX_REDEEM_CASH_NOTE];
        redeem_pre.extend_from_slice(&sig_pre);
        let ix_redeem_pre = Instruction::new_with_bytes(
            PROGRAM_ID,
            &redeem_pre,
            vec![AccountMeta::new(pda_pre, false), AccountMeta::new(w.heir, false)], // non-signer recipient!
        );
        let heir_before_pre = w.get(&w.heir).lamports;
        let r_redeem_pre = w.exec(&ix_redeem_pre);
        assert!(r_redeem_pre.raw_result.is_ok(), "v1.2 RedeemCashNote before expiry failed: {:?}", r_redeem_pre.raw_result);
        assert_eq!(w.get(&w.heir).lamports, heir_before_pre + 300_000_000 + rent_89);
        assert_eq!(w.get(&pda_pre).lamports, 0);
        cu_rows.push(("NOTE-2b", "RedeemCashNote before expiry (gasless)", r_redeem_pre.compute_units_consumed));

        // Even after t >= expires_at, already-redeemed note cannot be reclaimed
        w.mollusk.sysvars.clock.unix_timestamp = 20_000;
        assert_custom_err(&w.exec(&ix_reclaim_early), ERR_CASH_NOTE_BURNED, "reclaim after redeem");

        // --- Case D: Expiring note expires -> Redeem fails closed, Creator reclaims full lamports + rent ---
        w.mollusk.sysvars.clock.unix_timestamp = 10_000;
        let tree_exp = WotsMerkleTree::new(sha(&[b"v12-expiring-reclaim-after"]), 0);
        let comm_exp = tree_exp.root;
        let (pda_exp, bump_exp) =
            Address::find_program_address(&[b"qs-note-v1", &comm_exp], &PROGRAM_ID);
        w.put(&pda_exp, Account::default());

        let mut init_exp = vec![IX_INIT_CASH_NOTE];
        init_exp.extend_from_slice(&comm_exp);
        init_exp.push(bump_exp);
        init_exp.extend_from_slice(&500_000_000u64.to_le_bytes()); // 0.5 SOL
        init_exp.extend_from_slice(&20_000i64.to_le_bytes()); // expires_at = 20_000
        let ix_init_exp = Instruction::new_with_bytes(
            PROGRAM_ID,
            &init_exp,
            vec![
                AccountMeta::new(w.payer, true),
                AccountMeta::new(pda_exp, false),
                AccountMeta::new_readonly(SYSTEM_ID, false),
            ],
        );
        assert!(w.exec(&ix_init_exp).raw_result.is_ok(), "v1.2 InitCashNote (Case D) failed");
        let note_total_lamports = w.get(&pda_exp).lamports;
        assert_eq!(note_total_lamports, 500_000_000 + rent_89);

        // Advance to exact expiry boundary t = 20_000
        w.mollusk.sysvars.clock.unix_timestamp = 20_000;

        // ATK-23: RedeemCashNote with valid WOTS+ sig AFTER expiry -> MUST FAIL with CashNoteExpired!
        let digest_exp = sha(&[b"QS-NOTE-v1", pda_exp.as_ref(), w.heir.as_ref()]);
        let (sig_exp, _) = tree_exp.sign(0, &digest_exp);
        let mut redeem_exp = vec![IX_REDEEM_CASH_NOTE];
        redeem_exp.extend_from_slice(&sig_exp);
        let ix_redeem_exp = Instruction::new_with_bytes(
            PROGRAM_ID,
            &redeem_exp,
            vec![AccountMeta::new(pda_exp, false), AccountMeta::new(w.heir, false)],
        );
        let r_redeem_exp = w.exec(&ix_redeem_exp);
        assert_custom_err(&r_redeem_exp, ERR_CASH_NOTE_EXPIRED, "ATK-23 redeem after expiry");
        cu_rows.push(("ATK-23", "RedeemCashNote after expiry rejected", r_redeem_exp.compute_units_consumed));

        // ATK-24a: Wrong creator (attacker signs) -> MUST FAIL with Unauthorized!
        let ix_wrong_creator = Instruction::new_with_bytes(
            PROGRAM_ID,
            &[IX_RECLAIM_CASH_NOTE],
            vec![AccountMeta::new(pda_exp, false), AccountMeta::new(w.attacker, true)],
        );
        let r_wrong_creator = w.exec(&ix_wrong_creator);
        assert_custom_err(&r_wrong_creator, ERR_UNAUTHORIZED, "ATK-24 wrong creator reclaim");
        cu_rows.push(("ATK-24", "ReclaimCashNote wrong creator rejected", r_wrong_creator.compute_units_consumed));

        // ATK-24b: Unsigned creator -> MUST FAIL with Unauthorized!
        let ix_unsigned_creator = Instruction::new_with_bytes(
            PROGRAM_ID,
            &[IX_RECLAIM_CASH_NOTE],
            vec![AccountMeta::new(pda_exp, false), AccountMeta::new(w.payer, false)],
        );
        assert_custom_err(&w.exec(&ix_unsigned_creator), ERR_UNAUTHORIZED, "ATK-24 unsigned creator reclaim");

        // ATK-24c: Self-transfer note_pda == creator -> DuplicateAccount
        let ix_self_reclaim = Instruction::new_with_bytes(
            PROGRAM_ID,
            &[IX_RECLAIM_CASH_NOTE],
            vec![AccountMeta::new(pda_exp, false), AccountMeta::new(pda_exp, false)],
        );
        assert_custom_err(&w.exec(&ix_self_reclaim), ERR_DUPLICATE_ACCOUNT, "ATK-24 self reclaim");

        // NOTE-3: Valid ReclaimCashNote by creator after expiry -> full lamports + rent returned, PDA burned!
        let creator_before = w.get(&w.payer).lamports;
        let ix_reclaim_ok = Instruction::new_with_bytes(
            PROGRAM_ID,
            &[IX_RECLAIM_CASH_NOTE],
            vec![AccountMeta::new(pda_exp, false), AccountMeta::new(w.payer, true)],
        );
        let r_reclaim_ok = w.exec(&ix_reclaim_ok);
        assert!(r_reclaim_ok.raw_result.is_ok(), "NOTE-3 ReclaimCashNote failed: {:?}", r_reclaim_ok.raw_result);
        assert_eq!(w.get(&w.payer).lamports, creator_before + note_total_lamports);
        assert_eq!(w.get(&pda_exp).lamports, 0);
        assert_eq!(w.get(&pda_exp).data[48], 1, "reclaimed note must be marked burned");
        assert!(w.get(&pda_exp).data[..48].iter().all(|&b| b == 0), "reclaimed note prefix must be zeroed");
        assert!(w.get(&pda_exp).data[49..].iter().all(|&b| b == 0), "reclaimed note suffix must be zeroed");
        cu_rows.push(("NOTE-3", "ReclaimCashNote (expired, creator)", r_reclaim_ok.compute_units_consumed));

        // Double-reclaim & post-reclaim redeem both fail with CashNoteAlreadyBurned!
        assert_custom_err(&w.exec(&ix_reclaim_ok), ERR_CASH_NOTE_BURNED, "NOTE-3 double-reclaim");
        assert_custom_err(&w.exec(&ix_redeem_exp), ERR_CASH_NOTE_BURNED, "NOTE-3 redeem after reclaim");
    }

    println!("\n================ QUBITSTEAD POLICY-VAULT MOLLUSK CU REPORT ================");
    println!("{:<8} | {:<44} | {:>10}", "Case", "Instruction / Check", "sBPF CU");
    println!("{}", "-".repeat(69));
    for (id, desc, cu) in &cu_rows {
        println!("{:<8} | {:<44} | {:>10}", id, desc, cu);
    }
    println!("===========================================================================");
    println!("ALL 23/23 ATK-01..14,16..24 REJECTED + 6/6 CTL-01..06 PASSED + CashNote v1.2 (Forever, Expiry, Reclaim) PASSED!");
}
