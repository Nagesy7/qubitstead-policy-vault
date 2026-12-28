/-
  QubitStead QS-Policy v1 — Composable Policy Morphisms
  =====================================================
  Scope: This file models composition of Policy-Vault v3 policy rules
  (spend cap, time lock, guardian gate, XMSS-WOTS+ kill switch) as a monoid
  under fail-closed intersection. It models the rules, NOT the compiled
  Rust/sBPF binary or signature math. Compatible with the 0x0f (119 B) init
  codec in the sense that a decoded per-tx cap is one spend-cap morphism,
  and 0 means the cap is disabled.

  Theorems (no admitted goals, standard axioms only):
    policy_compose_assoc
    policy_compose_left_id
    policy_compose_right_id
    policy_compose_fail_closed
-/

namespace QubitStead.PolicyCompose

/-- A policy is a constraint record. `none` on an axis means unconstrained. -/
structure Policy where
  spendCap : Option Nat
  unlockTs : Option Nat
  guardianRequired : Bool
  killSwitch : Bool
  denyAll : Bool
  deriving DecidableEq, Repr

structure Request where
  amount : Nat
  now : Nat
  frozen : Bool
  guardianApproved : Bool
  deriving DecidableEq, Repr

def identityPolicy : Policy :=
  { spendCap := none, unlockTs := none, guardianRequired := false, killSwitch := false, denyAll := false }

def minCap : Option Nat → Option Nat → Option Nat
  | none, b => b
  | a, none => a
  | some a, some b => some (Nat.min a b)

def maxUnlock : Option Nat → Option Nat → Option Nat
  | none, b => b
  | a, none => a
  | some a, some b => some (Nat.max a b)

/-- Fail-closed intersection of two policies. -/
def compose (p q : Policy) : Policy :=
  { spendCap := minCap p.spendCap q.spendCap
    unlockTs := maxUnlock p.unlockTs q.unlockTs
    guardianRequired := p.guardianRequired || q.guardianRequired
    killSwitch := p.killSwitch || q.killSwitch
    denyAll := p.denyAll || q.denyAll }

def capAllows (cap : Option Nat) (amount : Nat) : Bool :=
  match cap with
  | none => true
  | some c => decide (amount ≤ c)

def unlockAllows (unlock : Option Nat) (now : Nat) : Bool :=
  match unlock with
  | none => true
  | some t => decide (t ≤ now)

def evaluate (p : Policy) (r : Request) : Bool :=
  (!p.denyAll) &&
  capAllows p.spendCap r.amount &&
  unlockAllows p.unlockTs r.now &&
  (!(p.guardianRequired && !r.guardianApproved)) &&
  (!(p.killSwitch && r.frozen))

theorem minCap_assoc (a b c : Option Nat) :
    minCap (minCap a b) c = minCap a (minCap b c) := by
  cases a <;> cases b <;> cases c <;> simp [minCap, Nat.min_assoc]

theorem maxUnlock_assoc (a b c : Option Nat) :
    maxUnlock (maxUnlock a b) c = maxUnlock a (maxUnlock b c) := by
  cases a <;> cases b <;> cases c <;> simp [maxUnlock, Nat.max_assoc]

theorem minCap_none_left (a : Option Nat) : minCap none a = a := by
  cases a <;> rfl

theorem minCap_none_right (a : Option Nat) : minCap a none = a := by
  cases a <;> rfl

theorem maxUnlock_none_left (a : Option Nat) : maxUnlock none a = a := by
  cases a <;> rfl

theorem maxUnlock_none_right (a : Option Nat) : maxUnlock a none = a := by
  cases a <;> rfl

theorem policy_compose_assoc (p q r : Policy) :
    compose (compose p q) r = compose p (compose q r) := by
  cases p; cases q; cases r
  simp [compose, minCap_assoc, maxUnlock_assoc, Bool.or_assoc]

theorem policy_compose_left_id (p : Policy) :
    compose identityPolicy p = p := by
  cases p
  simp [compose, identityPolicy, minCap_none_left, maxUnlock_none_left]

theorem policy_compose_right_id (p : Policy) :
    compose p identityPolicy = p := by
  cases p
  simp [compose, identityPolicy, minCap_none_right, maxUnlock_none_right]

theorem capAllows_minCap (a b : Option Nat) (amount : Nat) :
    capAllows (minCap a b) amount = (capAllows a amount && capAllows b amount) := by
  cases a with
  | none => cases b <;> simp [minCap, capAllows]
  | some x =>
    cases b with
    | none => simp [minCap, capAllows]
    | some y =>
      simp [minCap, capAllows, Nat.le_min]

theorem unlockAllows_maxUnlock (a b : Option Nat) (now : Nat) :
    unlockAllows (maxUnlock a b) now = (unlockAllows a now && unlockAllows b now) := by
  cases a with
  | none => cases b <;> simp [maxUnlock, unlockAllows]
  | some x =>
    cases b with
    | none => simp [maxUnlock, unlockAllows]
    | some y =>
      simp [maxUnlock, unlockAllows, Nat.max_le]

theorem evaluate_compose (p q : Policy) (r : Request) :
    evaluate (compose p q) r = (evaluate p r && evaluate q r) := by
  simp [evaluate, compose, capAllows_minCap, unlockAllows_maxUnlock]
  cases p.denyAll <;> cases q.denyAll <;>
    cases p.guardianRequired <;> cases q.guardianRequired <;>
    cases r.guardianApproved <;>
    cases p.killSwitch <;> cases q.killSwitch <;>
    cases r.frozen <;> simp [Bool.and_assoc, Bool.and_comm, Bool.and_left_comm]

/-- If either component denies a request, the composition denies it. -/
theorem policy_compose_fail_closed (p q : Policy) (r : Request)
    (h : evaluate p r = false ∨ evaluate q r = false) :
    evaluate (compose p q) r = false := by
  rw [evaluate_compose]
  cases h with
  | inl hp => simp [hp]
  | inr hq => simp [hq]

#print axioms policy_compose_assoc
#print axioms policy_compose_left_id
#print axioms policy_compose_right_id
#print axioms policy_compose_fail_closed


/-- If either policy enables the XMSS-WOTS+ kill switch and the vault is frozen, the composition always denies. -/
theorem freeze_dominates_composition (p q : Policy) (r : Request)
    (hk : p.killSwitch = true ∨ q.killSwitch = true) (hf : r.frozen = true) :
    evaluate (compose p q) r = false := by
  simp only [evaluate, compose, hf]
  cases hk with
  | inl hp => simp [hp]
  | inr hq => simp [hq]

/-- Composing any policy with a spend-cap policy can only tighten (never loosen) allowed amounts. -/
theorem spend_cap_monotonic (p q : Policy) (r : Request) (c : Nat)
    (hc : p.spendCap = some c ∨ q.spendCap = some c) (hover : c < r.amount) :
    evaluate (compose p q) r = false := by
  rw [evaluate_compose]
  have hnot : decide (r.amount ≤ c) = false := by
    simp [Nat.not_le_of_gt hover]
  cases hc with
  | inl hp =>
    have hpe : evaluate p r = false := by simp [evaluate, hp, capAllows, hnot]
    simp [hpe]
  | inr hq =>
    have hqe : evaluate q r = false := by simp [evaluate, hq, capAllows, hnot]
    simp [hqe]

/-- Composing a policy with itself is idempotent (bounded meet-semilattice). -/
theorem policy_compose_idempotent (p : Policy) :
    compose p p = p := by
  cases p with
  | mk sc ut gr ks da =>
    cases sc <;> cases ut <;> simp [compose, minCap, maxUnlock]

#print axioms freeze_dominates_composition
#print axioms spend_cap_monotonic
#print axioms policy_compose_idempotent

end QubitStead.PolicyCompose
