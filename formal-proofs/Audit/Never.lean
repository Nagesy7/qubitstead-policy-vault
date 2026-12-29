/-
  QubitStead Policy-Vault v3 — Audit Page 2: "Never" Security Invariants
  Target Program: G23Mrtrfh6KZGwHFALrZavwtYdwd5oQ4JWH9dVrkkRZa (Solana Mainnet-Beta, Authority: none)
  Scope: Machine-checked Lean 4 state-transition invariants (not a compiled-ELF equivalence proof).
  Developer-reviewed, not independently audited.
-/

import PolicyVaultV3
import Audit.Headline

namespace QubitStead.Audit.Never

open QubitStead.PolicyVaultV3
open QubitStead.Audit.Headline

/-- Heir verifier configuration policy: stateful XMSS-WOTS+ (vid 2) requires explicit opt-in. -/
def heirConfigAllowed (vid : VerifierId) (explicitStatefulOptIn : Bool) : Prop :=
  match vid with
  | VerifierId.falcon512 => True
  | VerifierId.mlDsa44   => True
  | VerifierId.xmssWots  => explicitStatefulOptIn = true

/-- Promise N1: A frozen vault NEVER admits a valid spend transition. -/
theorem never_spend_when_frozen (s : VaultState) (r : SpendReq)
    (hfrozen : s.frozen = true) : ¬ spendAllowed s r :=
  frozen_vault_blocks_spend s r hfrozen

/-- Promise N2: An accepted spend request can NEVER be replayed in the resulting state. -/
theorem never_replay_nonce (s : VaultState) (r : SpendReq)
    (h : spendAllowed s r) : ¬ spendAllowed (applySpend s r) r :=
  spend_prevents_nonce_replay s r h

/-- Promise N3: A request signed under a mismatched PQ verifier ID is NEVER accepted. -/
theorem never_spend_mismatched_verifier (s : VaultState) (r : SpendReq)
    (hNe : r.vid ≠ s.verifierId) : ¬ spendAllowed s r :=
  mismatched_verifier_rejected s r hNe

/-- Promise N4: An heir claim is NEVER allowed before lastActiveTs + heirDelaySec. -/
theorem never_heir_claim_before_delay (s : VaultState) (nowTs : Nat)
    (hEarly : nowTs < s.lastActiveTs + s.heirDelaySec) : ¬ heirClaimAllowed s nowTs :=
  heir_blocked_before_timelock s nowTs hEarly

/-- Promise N5: Stateful XMSS-WOTS+ heir keys are NEVER accepted without explicit opt-in. -/
theorem never_unopted_stateful_xmss_heir :
    ¬ heirConfigAllowed VerifierId.xmssWots false := by
  intro h
  exact Bool.noConfusion h

/-- Promise N6: A 0x1d Jupiter swap with min_out_net = 0 is NEVER valid. -/
theorem never_zero_min_out_swap : ¬ swapMinOutValid 0 := by
  intro h
  exact Nat.lt_irrefl 0 h

end QubitStead.Audit.Never
