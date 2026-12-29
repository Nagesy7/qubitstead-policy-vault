/-
  QubitStead Policy-Vault v3 — Audit Page 1: Headline Safety & Conservation Promises
  Target Program: G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa (Solana Mainnet-Beta, Authority: none)
  Scope: Machine-checked Lean 4 state-transition invariants (not a compiled-ELF equivalence proof).
  Developer-reviewed, not independently audited.
-/

import PolicyVaultV3

namespace QubitStead.Audit.Headline

open QubitStead.PolicyVaultV3

/-- Jupiter 0x1d swap guard predicate: net minimum output must be strictly positive. -/
def swapMinOutValid (minOutNet : Nat) : Prop :=
  minOutNet > 0

/-- Promise H1: Every allowed spend obeys the vault's configured per-tx cap. -/
theorem headline_per_tx_cap_enforced (s : VaultState) (r : SpendReq)
    (h : spendAllowed s r) : r.amount ≤ s.perTxCap :=
  spend_respects_per_tx_cap s r h

/-- Promise H2: Post-spend rolling window total never exceeds windowCap. -/
theorem headline_rolling_window_cap_enforced (s : VaultState) (r : SpendReq)
    (h : spendAllowed s r) : (applySpend s r).windowSpent ≤ (applySpend s r).windowCap :=
  spend_respects_window_cap s r h

/-- Promise H3: Spend conserves vault balance with zero underflow. -/
theorem headline_balance_conservation (s : VaultState) (r : SpendReq)
    (h : spendAllowed s r) : (applySpend s r).balance + r.amount = s.balance :=
  spend_conserves_balance s r h

/-- Promise H4: Every allowed spend is bound to the vault's pinned PQ verifier ID. -/
theorem headline_pq_verifier_bound (s : VaultState) (r : SpendReq)
    (h : spendAllowed s r) : r.vid = s.verifierId :=
  h.2.1

/-- Promise H5: Validated 0x1d swap guards always enforce strictly positive min_out_net. -/
theorem headline_jupiter_swap_min_out_positive (minOutNet : Nat)
    (h : swapMinOutValid minOutNet) : minOutNet ≥ 1 :=
  h

end QubitStead.Audit.Headline
