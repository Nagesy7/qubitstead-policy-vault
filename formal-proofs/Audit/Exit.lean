/-
  QubitStead Policy-Vault v3 — Audit Page 3: Liveness & Recovery Exit Guarantees
  Target Program: G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa (Solana Mainnet-Beta, Authority: none)
  Scope: Machine-checked Lean 4 state-transition liveness proofs (not a compiled-ELF equivalence proof).
  Developer-reviewed, not independently audited.
-/

import PolicyVaultV3

namespace QubitStead.Audit.Exit

open QubitStead.PolicyVaultV3

/-- Promise E1 (Owner Spend Liveness): Whenever a vault is unfrozen with positive balance,
    positive perTxCap, and remaining window headroom, a valid 1-unit owner spend always exists. -/
theorem exit_owner_can_spend_when_unfrozen (s : VaultState) (nowTs : Nat)
    (hUnfrozen : s.frozen = false)
    (hBal : s.balance ≥ 1)
    (hCap : s.perTxCap ≥ 1)
    (hWin : s.windowSpent + 1 ≤ s.windowCap) :
    ∃ r : SpendReq, spendAllowed s r := by
  refine ⟨{ amount := 1, reqNonce := s.nonce, nowTs := nowTs, vid := s.verifierId }, ?_⟩
  exact ⟨hUnfrozen, rfl, rfl, Nat.zero_lt_one, hBal, hCap, hWin⟩

/-- Promise E2 (Heir Recovery Liveness): Whenever heirDelaySec > 0, there always exists
    a future timestamp at which the configured heir can legally claim recovery. -/
theorem exit_heir_eventually_can_claim (s : VaultState)
    (hDelay : s.heirDelaySec > 0) :
    ∃ t : Nat, heirClaimAllowed s t :=
  ⟨s.lastActiveTs + s.heirDelaySec, hDelay, Nat.le_refl _⟩

/-- Promise E3 (No Permanent Lockout Under Freeze): Even if a vault is frozen (`s.frozen = true`),
    a configured heir delay (`s.heirDelaySec > 0`) still guarantees a reachable recovery exit time. -/
theorem exit_frozen_vault_retains_heir_recovery (s : VaultState)
    (_hFrozen : s.frozen = true)
    (hDelay : s.heirDelaySec > 0) :
    ∃ t : Nat, heirClaimAllowed s t :=
  exit_heir_eventually_can_claim s hDelay

end QubitStead.Audit.Exit
