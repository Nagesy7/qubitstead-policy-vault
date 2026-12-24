/-
  QubitStead Policy-Vault — Formal Proof Module 8: On-Chain Guardrail Invariants
  ===============================================================================
  Mirrors production sBPF v3 constants and state transitions in:
    - program/src/lib.rs
      (check_and_debit_policy, ix_delegate_execute_cpi, ix_delegate_transfer_sol,
       ix_root_action, ix_watchtower_freeze, ix_heir_recover)

  Proves 7 top-level theorems (complete proofs, standard axioms only):
    1. rolling_window_cap_bound
    2. rolling_window_blocks_2x_boundary_burst
    3. delegate_cannot_escalate_policy
    4. delegate_trace_preserves_policy
    5. frozen_blocks_delegate_preserves_heir_recovery
    6. root_action_leaf_strictly_monotonic
    7. same_root_trace_leaf_strictly_increasing
-/

namespace QubitStead.PolicyVault

/-- Vault operational status mirroring STATUS_ACTIVE (0) and STATUS_FROZEN (1). -/
inductive VaultStatus where
  | active
  | frozen
  deriving DecidableEq, Repr

/-- Vault state model mirroring VaultState PDA fields in program/src/lib.rs. -/
structure VaultState where
  status : VaultStatus
  epochCap : Nat
  maxPerTx : Nat
  epochLen : Nat
  curSpent : Nat
  prevSpent : Nat
  rootCommitment : Nat
  rootNonce : Nat
  minLeafIndex : Nat
  lastHeartbeatTs : Nat
  legacyTimeoutSecs : Nat
  deriving DecidableEq, Repr

/-- Ceiling integer division matching (prod + len - 1) / len in check_and_debit_policy. -/
def ceilDiv (a b : Nat) : Nat :=
  if a == 0 || b == 0 then 0 else (a + b - 1) / b

/-- Weighted carry-over from prior epoch matching weighted_prev in lib.rs:325-332. -/
def weightedPrev (prevSpent epochLen elapsed : Nat) : Nat :=
  if prevSpent == 0 || epochLen ≤ elapsed then 0
  else ceilDiv (prevSpent * (epochLen - elapsed)) epochLen

/-- Rolling 2-window acceptance predicate matching check_and_debit_policy. -/
def rollingAccepted
    (curSpent prevSpent spend epochCap maxPerTx epochLen elapsed : Nat) : Bool :=
  decide (epochLen > 0) &&
  decide (elapsed ≤ epochLen) &&
  decide (spend ≤ maxPerTx) &&
  decide (curSpent + spend + weightedPrev prevSpent epochLen elapsed ≤ epochCap)

/-- Delegate-authorized spend transition (DelegateExecuteCpi / DelegateTransferSol). -/
def delegateSpendStep (st : VaultState) (spend elapsed : Nat) : Bool × VaultState :=
  match st.status with
  | .frozen => (false, st)
  | .active =>
      if rollingAccepted st.curSpent st.prevSpent spend st.epochCap st.maxPerTx st.epochLen elapsed then
        (true, { st with curSpent := st.curSpent + spend })
      else
        (false, st)

/-- Execute an arbitrary finite sequence of delegate spend attempts. -/
def runDelegateTrace (st : VaultState) : List (Nat × Nat) → VaultState
  | [] => st
  | (spend, elapsed) :: rest => runDelegateTrace (delegateSpendStep st spend elapsed).2 rest

/-- Legacy Mode heir recovery readiness (Invariant 8: independent of status == frozen). -/
def heirCanRecover (st : VaultState) (now : Nat) : Bool :=
  decide (now ≥ st.lastHeartbeatTs + st.legacyTimeoutSecs)

/-- RootAction variants mirroring ACTION_* tags in lib.rs. -/
inductive RootActionKind where
  | freeze
  | unfreeze
  | setPolicyDiff (newCap newMaxPerTx : Nat)
  | rotateRoot (newCommitment : Nat)
  deriving DecidableEq, Repr

/-- Non-rotating RootAction predicate (preserves rootCommitment). -/
def isSameRootAction : RootActionKind → Bool
  | .rotateRoot _ => false
  | _ => true

/-- PQ-authenticated RootAction transition mirroring ix_root_action in lib.rs. -/
def rootActionStep (st : VaultState) (leafIndex : Nat) (sigValid : Bool) (act : RootActionKind) :
    Bool × VaultState :=
  if !sigValid || leafIndex < st.minLeafIndex then
    (false, st)
  else
    let stNonce := { st with rootNonce := st.rootNonce + 1 }
    match act with
    | .freeze =>
        (true, { stNonce with status := .frozen, minLeafIndex := leafIndex + 1 })
    | .unfreeze =>
        (true, { stNonce with status := .active, minLeafIndex := leafIndex + 1 })
    | .setPolicyDiff newCap newMaxPerTx =>
        (true, { stNonce with epochCap := newCap, maxPerTx := newMaxPerTx, minLeafIndex := leafIndex + 1 })
    | .rotateRoot newCommit =>
        (true, { stNonce with rootCommitment := newCommit, minLeafIndex := 0 })

/-- Same-root mixed transition (either a delegate spend or a non-rotating RootAction). -/
inductive SameRootOp where
  | delegateSpend (spend elapsed : Nat)
  | rootAction (leafIndex : Nat) (sigValid : Bool) (act : RootActionKind) (hSame : isSameRootAction act = true)

/-- Execute a single same-root operation. -/
def applySameRootOp (st : VaultState) : SameRootOp → VaultState
  | .delegateSpend spend elapsed => (delegateSpendStep st spend elapsed).2
  | .rootAction leafIndex sigValid act _ => (rootActionStep st leafIndex sigValid act).2

/-- Execute a finite sequence of same-root operations. -/
def runSameRootTrace (st : VaultState) : List SameRootOp → VaultState
  | [] => st
  | op :: rest => runSameRootTrace (applySameRootOp st op) rest

-- ============================================================================
-- HELPER LEMMAS
-- ============================================================================

private theorem floor_le_ceilDiv (a b : Nat) (hb : b > 0) : a / b ≤ ceilDiv a b := by
  unfold ceilDiv
  by_cases ha : a = 0
  · subst ha
    simp
  · have hcond : (a == 0 || b == 0) = false := by
      have ha' : (a == 0) = false := beq_false_of_ne ha
      have hb' : (b == 0) = false := beq_false_of_ne (Nat.ne_of_gt hb)
      simp [ha', hb']
    rw [hcond]
    simp only [Bool.false_eq_true, ↓reduceIte]
    have hle : a ≤ a + b - 1 := by omega
    exact Nat.div_le_div_right hle

private theorem floor_weighted_le_weightedPrev (prevSpent epochLen elapsed : Nat) (hlen : epochLen > 0) :
    (prevSpent * (epochLen - elapsed)) / epochLen ≤ weightedPrev prevSpent epochLen elapsed := by
  unfold weightedPrev
  by_cases hzero : prevSpent = 0
  · subst hzero
    simp
  · by_cases hel : epochLen ≤ elapsed
    · have hsub : epochLen - elapsed = 0 := Nat.sub_eq_zero_of_le hel
      simp [hel, hsub]
    · have hcond : (prevSpent == 0 || decide (epochLen ≤ elapsed)) = false := by
        have hp : (prevSpent == 0) = false := beq_false_of_ne hzero
        have he : decide (epochLen ≤ elapsed) = false := decide_eq_false hel
        simp [hp, he]
      rw [hcond]
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact floor_le_ceilDiv (prevSpent * (epochLen - elapsed)) epochLen hlen

private theorem same_root_op_preserves_monotonic_min_leaf (st : VaultState) (op : SameRootOp) :
    st.minLeafIndex ≤ (applySameRootOp st op).minLeafIndex ∧
    (applySameRootOp st op).rootCommitment = st.rootCommitment := by
  cases op with
  | delegateSpend spend elapsed =>
      unfold applySameRootOp delegateSpendStep
      cases st.status with
      | frozen => simp
      | active =>
          by_cases h : rollingAccepted st.curSpent st.prevSpent spend st.epochCap st.maxPerTx st.epochLen elapsed = true
          · simp [h]
          · simp [h]
  | rootAction leafIndex sigValid act hSame =>
      unfold applySameRootOp rootActionStep
      by_cases hrej : (!sigValid || decide (leafIndex < st.minLeafIndex)) = true
      · simp [hrej]
      · simp only [hrej, Bool.false_eq_true, ↓reduceIte]
        have hge : ¬ (leafIndex < st.minLeafIndex) := by
          intro hlt
          apply hrej
          simp [hlt]
        cases act with
        | freeze =>
            simp only [and_true]
            omega
        | unfreeze =>
            simp only [and_true]
            omega
        | setPolicyDiff newCap newMax =>
            simp only [and_true]
            omega
        | rotateRoot newC =>
            simp [isSameRootAction] at hSame

private theorem same_root_trace_preserves_monotonic_min_leaf (st : VaultState) (ops : List SameRootOp) :
    st.minLeafIndex ≤ (runSameRootTrace st ops).minLeafIndex ∧
    (runSameRootTrace st ops).rootCommitment = st.rootCommitment := by
  induction ops generalizing st with
  | nil =>
      simp [runSameRootTrace]
  | cons op rest ih =>
      simp only [runSameRootTrace]
      have h1 := same_root_op_preserves_monotonic_min_leaf st op
      have h2 := ih (applySameRootOp st op)
      exact ⟨Nat.le_trans h1.1 h2.1, h2.2.trans h1.2⟩

-- ============================================================================
-- TOP-LEVEL THEOREMS
-- ============================================================================

/-- Theorem 1 (Rolling 2-Window Ceiling Bound):
    Any accepted spend satisfies both the single-epoch cap AND the rolling 2-window
    weighted overlap cap (eliminating the 2x epoch-boundary burst). -/
theorem rolling_window_cap_bound
    (curSpent prevSpent spend epochCap maxPerTx epochLen elapsed : Nat)
    (hAcc : rollingAccepted curSpent prevSpent spend epochCap maxPerTx epochLen elapsed = true) :
    curSpent + spend ≤ epochCap ∧
    curSpent + spend + (prevSpent * (epochLen - elapsed)) / epochLen ≤ epochCap := by
  unfold rollingAccepted at hAcc
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hAcc
  rcases hAcc with ⟨⟨⟨hlen, _hel⟩, _hmax⟩, hcap⟩
  have hfloor := floor_weighted_le_weightedPrev prevSpent epochLen elapsed hlen
  omega

/-- Theorem 2 (Zero 2x Epoch-Boundary Straddle):
    If the previous epoch exhausted epochCap, then at the start of the new epoch
    (elapsed = 0, curSpent = 0), any positive spend is rejected fail-closed. -/
theorem rolling_window_blocks_2x_boundary_burst
    (spend epochCap maxPerTx epochLen : Nat)
    (hlen : epochLen > 0) (hspend : spend > 0) (hcapPos : epochCap > 0) :
    rollingAccepted 0 epochCap spend epochCap maxPerTx epochLen 0 = false := by
  have hwp : weightedPrev epochCap epochLen 0 = epochCap := by
    unfold weightedPrev ceilDiv
    have hcapNe : (epochCap == 0) = false := beq_false_of_ne (Nat.ne_of_gt hcapPos)
    have hlenNotLe : decide (epochLen ≤ 0) = false := decide_eq_false (by omega)
    have hprodNe : (epochCap * epochLen == 0) = false :=
      beq_false_of_ne (Nat.ne_of_gt (Nat.mul_pos hcapPos hlen))
    have hlenNe : (epochLen == 0) = false := beq_false_of_ne (Nat.ne_of_gt hlen)
    simp only [hcapNe, hlenNotLe, Bool.or_self, Bool.false_eq_true, ↓reduceIte, Nat.sub_zero,
               hprodNe, hlenNe]
    have hdiv : (epochCap * epochLen + epochLen - 1) / epochLen = epochCap := by
      have h1 : epochCap * epochLen + epochLen - 1 = (epochLen - 1) + epochCap * epochLen := by omega
      rw [h1, Nat.add_mul_div_right _ _ hlen]
      have h2 : (epochLen - 1) / epochLen = 0 := Nat.div_eq_of_lt (by omega)
      omega
    exact hdiv
  unfold rollingAccepted
  rw [hwp]
  simp
  omega

/-- Theorem 3 (Zero Delegate Policy-Escalation — Single Step):
    A delegate-authorized spend never modifies epochCap, maxPerTx, rootCommitment,
    minLeafIndex, lastHeartbeatTs, or legacyTimeoutSecs. -/
theorem delegate_cannot_escalate_policy (st : VaultState) (spend elapsed : Nat) :
    let st' := (delegateSpendStep st spend elapsed).2
    st'.epochCap = st.epochCap ∧
    st'.maxPerTx = st.maxPerTx ∧
    st'.rootCommitment = st.rootCommitment ∧
    st'.minLeafIndex = st.minLeafIndex ∧
    st'.lastHeartbeatTs = st.lastHeartbeatTs ∧
    st'.legacyTimeoutSecs = st.legacyTimeoutSecs := by
  unfold delegateSpendStep
  cases st.status with
  | frozen => simp
  | active =>
      by_cases h : rollingAccepted st.curSpent st.prevSpent spend st.epochCap st.maxPerTx st.epochLen elapsed = true
      · simp [h]
      · simp [h]

/-- Theorem 4 (Zero Delegate Policy-Escalation — Arbitrary Finite Trace):
    No finite sequence of delegate spend attempts can ever alter epochCap, maxPerTx,
    rootCommitment, minLeafIndex, lastHeartbeatTs, or legacyTimeoutSecs. -/
theorem delegate_trace_preserves_policy (st : VaultState) (trace : List (Nat × Nat)) :
    let st' := runDelegateTrace st trace
    st'.epochCap = st.epochCap ∧
    st'.maxPerTx = st.maxPerTx ∧
    st'.rootCommitment = st.rootCommitment ∧
    st'.minLeafIndex = st.minLeafIndex ∧
    st'.lastHeartbeatTs = st.lastHeartbeatTs ∧
    st'.legacyTimeoutSecs = st.legacyTimeoutSecs := by
  induction trace generalizing st with
  | nil =>
      simp [runDelegateTrace]
  | cons hd tl ih =>
      rcases hd with ⟨spend, elapsed⟩
      simp only [runDelegateTrace]
      have h1 := delegate_cannot_escalate_policy st spend elapsed
      have h2 := ih (delegateSpendStep st spend elapsed).2
      exact ⟨h2.1.trans h1.1, h2.2.1.trans h1.2.1, h2.2.2.1.trans h1.2.2.1,
             h2.2.2.2.1.trans h1.2.2.2.1, h2.2.2.2.2.1.trans h1.2.2.2.2.1,
             h2.2.2.2.2.2.trans h1.2.2.2.2.2⟩

/-- Theorem 5 (Freeze-Legacy Liveness):
    When status == FROZEN, every delegate spend is blocked (state unchanged),
    while Legacy Mode heir recovery remains live whenever now >= lastHeartbeatTs + legacyTimeoutSecs. -/
theorem frozen_blocks_delegate_preserves_heir_recovery
    (st : VaultState) (spend elapsed now : Nat)
    (hFrozen : st.status = .frozen)
    (hDeadline : now ≥ st.lastHeartbeatTs + st.legacyTimeoutSecs) :
    delegateSpendStep st spend elapsed = (false, st) ∧
    heirCanRecover st now = true := by
  constructor
  · unfold delegateSpendStep
    rw [hFrozen]
  · unfold heirCanRecover
    exact decide_eq_true hDeadline

/-- Theorem 6 (Monotonic WOTS+ Leaf Anti-Reuse — Consecutive RootActions):
    Any accepted non-rotating RootAction at leaf1 forces any subsequent accepted
    RootAction at leaf2 to satisfy leaf1 < leaf2 (and hence leaf1 != leaf2). -/
theorem root_action_leaf_strictly_monotonic
    (st0 : VaultState) (leaf1 leaf2 : Nat) (sig1 sig2 : Bool)
    (act1 act2 : RootActionKind)
    (hSame1 : isSameRootAction act1 = true)
    (hAcc1 : (rootActionStep st0 leaf1 sig1 act1).1 = true)
    (hAcc2 : (rootActionStep (rootActionStep st0 leaf1 sig1 act1).2 leaf2 sig2 act2).1 = true) :
    leaf1 < leaf2 ∧ leaf1 ≠ leaf2 := by
  unfold rootActionStep at hAcc1
  by_cases hrej1 : (!sig1 || decide (leaf1 < st0.minLeafIndex)) = true
  · simp [hrej1] at hAcc1
  · have hmin1 : (rootActionStep st0 leaf1 sig1 act1).2.minLeafIndex = leaf1 + 1 := by
      unfold rootActionStep
      simp only [hrej1, Bool.false_eq_true, ↓reduceIte]
      cases act1 with
      | freeze => rfl
      | unfreeze => rfl
      | setPolicyDiff _ _ => rfl
      | rotateRoot _ => simp [isSameRootAction] at hSame1
    generalize hst1Eq : (rootActionStep st0 leaf1 sig1 act1).2 = st1 at hAcc2 hmin1
    unfold rootActionStep at hAcc2
    by_cases hrej2 : (!sig2 || decide (leaf2 < st1.minLeafIndex)) = true
    · simp [hrej2] at hAcc2
    · rw [hmin1] at hrej2
      have hge : ¬ (leaf2 < leaf1 + 1) := by
        intro hlt
        apply hrej2
        simp [hlt]
      omega

/-- Theorem 7 (Monotonic WOTS+ Leaf Anti-Reuse — Arbitrary Same-Root Trace):
    Across any finite sequence of delegate spends and non-rotating RootActions under
    the same rootCommitment, two accepted RootActions at leaf1 and leaf2 must have
    strictly increasing leaf indices (leaf1 < leaf2 and leaf1 != leaf2). -/
theorem same_root_trace_leaf_strictly_increasing
    (st0 : VaultState) (leaf1 leaf2 : Nat) (sig1 sig2 : Bool)
    (act1 act2 : RootActionKind) (midOps : List SameRootOp)
    (hSame1 : isSameRootAction act1 = true)
    (hAcc1 : (rootActionStep st0 leaf1 sig1 act1).1 = true)
    (hAcc2 : (rootActionStep (runSameRootTrace (rootActionStep st0 leaf1 sig1 act1).2 midOps) leaf2 sig2 act2).1 = true) :
    leaf1 < leaf2 ∧ leaf1 ≠ leaf2 ∧
    (runSameRootTrace (rootActionStep st0 leaf1 sig1 act1).2 midOps).rootCommitment = st0.rootCommitment := by
  unfold rootActionStep at hAcc1
  by_cases hrej1 : (!sig1 || decide (leaf1 < st0.minLeafIndex)) = true
  · simp [hrej1] at hAcc1
  · have hst1 : (rootActionStep st0 leaf1 sig1 act1).2.minLeafIndex = leaf1 + 1 ∧
                (rootActionStep st0 leaf1 sig1 act1).2.rootCommitment = st0.rootCommitment := by
      unfold rootActionStep
      simp only [hrej1, Bool.false_eq_true, ↓reduceIte]
      cases act1 with
      | freeze => exact ⟨rfl, rfl⟩
      | unfreeze => exact ⟨rfl, rfl⟩
      | setPolicyDiff _ _ => exact ⟨rfl, rfl⟩
      | rotateRoot _ => simp [isSameRootAction] at hSame1
    have hmid := same_root_trace_preserves_monotonic_min_leaf (rootActionStep st0 leaf1 sig1 act1).2 midOps
    generalize hstMidEq : runSameRootTrace (rootActionStep st0 leaf1 sig1 act1).2 midOps = stMid at hAcc2 hmid ⊢
    unfold rootActionStep at hAcc2
    by_cases hrej2 : (!sig2 || decide (leaf2 < stMid.minLeafIndex)) = true
    · simp [hrej2] at hAcc2
    · have hge : ¬ (leaf2 < stMid.minLeafIndex) := by
        intro hlt
        apply hrej2
        simp [hlt]
      have hminLe : leaf1 + 1 ≤ stMid.minLeafIndex := by
        rw [← hst1.1]
        exact hmid.1
      exact ⟨by omega, by omega, hmid.2.trans hst1.2⟩

end QubitStead.PolicyVault
