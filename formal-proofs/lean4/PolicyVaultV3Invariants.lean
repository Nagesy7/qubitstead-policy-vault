/-
  QubitStead Policy-Vault v3 / v3.1 — Bounded State-Machine & Codec Invariants
  ============================================================================
  Scope: This file formally models and proves the state-machine rules and wire-codec
  invariants of `program/src/lib.rs` — NOT the compiled Rust/sBPF binary or underlying
  cryptographic signature math (Falcon-512 / XMSS-WOTS+). Formal proofs complement,
  and do not replace, runtime tests and differential fuzzing (zero `sorry`, standard axioms only):
    1. XMSS-64 no-reuse & monotonic leaf / kill_epoch progression
    2. 9,000-slot rolling spending-cap conservation & u64 overflow freedom
    3. 0x0f (119 B) canonical init codec injectivity & length rejection
    4. QubitLaunch (v3.1) lamport conservation & 100% zero-token refund
-/

namespace QubitStead.PolicyVaultV3

def U64_MAX : Nat := 2 ^ 64 - 1
def WINDOW_SLOTS : Nat := 9000
abbrev INIT_V3_LEN : Nat := 119
def INIT_V3_DISC : UInt8 := 0x0f

-- ============================================================================
-- 1. XMSS-64 No-Reuse & Monotonic Leaf / kill_epoch Invariant
-- ============================================================================

structure XmssState where
  leaf : Nat
  usedMask : Nat
  killEpoch : Nat
  deriving DecidableEq, Repr

def isLeafUsed (mask i : Nat) : Bool :=
  (mask / (2 ^ i)) % 2 == 1

def setLeafBit (mask i : Nat) : Nat :=
  if isLeafUsed mask i then mask else mask + 2 ^ i

def xmssStep (st : XmssState) (idx : Nat) (bumpKill : Bool) : Option XmssState :=
  if idx < 64 && idx == st.leaf && !(isLeafUsed st.usedMask idx) then
    some {
      leaf := st.leaf + 1
      usedMask := setLeafBit st.usedMask idx
      killEpoch := if bumpKill then st.killEpoch + 1 else st.killEpoch
    }
  else
    none

theorem setLeafBit_sets_bit (mask i : Nat) :
    isLeafUsed (setLeafBit mask i) i = true := by
  unfold setLeafBit isLeafUsed
  split
  · next h => exact h
  · next h =>
    have hpos : 0 < 2 ^ i := Nat.two_pow_pos i
    have h0 : (mask / 2 ^ i) % 2 = 0 := by
      have hne : (mask / 2 ^ i) % 2 ≠ 1 := by
        intro heq
        exact h (by simp [heq])
      omega
    have hdiv : (mask + 2 ^ i) / 2 ^ i = mask / 2 ^ i + 1 := by
      rw [Nat.add_div_right _ hpos]
    simp only [hdiv, beq_iff_eq]
    omega

theorem xmss_no_reuse_and_monotonic
    (st st' : XmssState) (idx : Nat) (bumpKill : Bool)
    (h : xmssStep st idx bumpKill = some st') :
    isLeafUsed st'.usedMask idx = true ∧
    st'.leaf = st.leaf + 1 ∧
    st.killEpoch ≤ st'.killEpoch ∧
    ∀ b2, xmssStep st' idx b2 = none := by
  unfold xmssStep at h
  split at h
  · injection h with hst
    subst hst
    have hused : isLeafUsed (setLeafBit st.usedMask idx) idx = true := setLeafBit_sets_bit st.usedMask idx
    refine ⟨hused, rfl, ?_, ?_⟩
    · cases bumpKill <;> simp
    · intro b2
      unfold xmssStep
      simp [hused]
  · contradiction

-- ============================================================================
-- 2. 9,000-Slot Spending-Cap Conservation & Zero u64 Overflow
-- ============================================================================

structure CapState where
  windowStart : Nat
  winSpent : Nat
  winOps : Nat
  perTxCap : Nat
  maxWinLamports : Nat
  maxWinOps : Nat
  deriving DecidableEq, Repr

def spendStep (st : CapState) (slot amount : Nat) : Option CapState :=
  let inWindow := slot < st.windowStart + WINDOW_SLOTS
  let curSpent := if inWindow then st.winSpent else 0
  let curOps := if inWindow then st.winOps else 0
  let nextStart := if inWindow then st.windowStart else slot
  if amount ≤ st.perTxCap &&
     st.maxWinLamports ≤ U64_MAX &&
     curSpent + amount ≤ st.maxWinLamports &&
     curOps + 1 ≤ st.maxWinOps then
    some {
      st with
      windowStart := nextStart
      winSpent := curSpent + amount
      winOps := curOps + 1
    }
  else
    none

theorem spending_cap_conserved
    (st st' : CapState) (slot amount : Nat)
    (h : spendStep st slot amount = some st') :
    amount ≤ st.perTxCap ∧
    st'.winSpent ≤ st.maxWinLamports ∧
    st'.winSpent ≤ U64_MAX ∧
    st'.winOps ≤ st.maxWinOps := by
  unfold spendStep at h
  dsimp only at h
  by_cases hwin : slot < st.windowStart + WINDOW_SLOTS
  · simp only [hwin, ↓reduceIte] at h
    split at h
    · next hcond =>
      injection h with hst; subst hst
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
      rcases hcond with ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩
      exact ⟨h1, h3, Nat.le_trans h3 h2, h4⟩
    · contradiction
  · simp only [hwin, ↓reduceIte] at h
    split at h
    · next hcond =>
      injection h with hst; subst hst
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
      rcases hcond with ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩
      exact ⟨h1, h3, Nat.le_trans h3 h2, h4⟩
    · contradiction

-- ============================================================================
-- 3. 0x0f (119 B) Canonical Init Codec Injectivity & Strict Length Check
-- ============================================================================

structure InitV3Cfg where
  body : Array UInt8
  hLen : body.size = 118
  deriving DecidableEq

def encodeInitV3 (cfg : InitV3Cfg) : Array UInt8 :=
  #[INIT_V3_DISC] ++ cfg.body

def decodeInitV3 (bs : Array UInt8) : Option InitV3Cfg :=
  if h1 : bs.size = INIT_V3_LEN then
    if bs[0]'(by rw [h1]; decide) == INIT_V3_DISC then
      let rest := bs.extract 1 INIT_V3_LEN
      if h2 : rest.size = 118 then
        some ⟨rest, h2⟩
      else
        none
    else
      none
  else
    none

theorem encodeInitV3_size (cfg : InitV3Cfg) :
    (encodeInitV3 cfg).size = INIT_V3_LEN := by
  unfold encodeInitV3
  simp [cfg.hLen]

theorem init_v3_codec_rejects_bad_len (bs : Array UInt8) (hne : bs.size ≠ INIT_V3_LEN) :
    decodeInitV3 bs = none := by
  unfold decodeInitV3
  simp [hne]

theorem init_v3_codec_roundtrip (cfg : InitV3Cfg) :
    decodeInitV3 (encodeInitV3 cfg) = some cfg := by
  unfold decodeInitV3 encodeInitV3
  have hsz : (#[INIT_V3_DISC] ++ cfg.body).size = INIT_V3_LEN := by
    simp [cfg.hLen]
  have h0 : (#[INIT_V3_DISC] ++ cfg.body)[0]'(by rw [hsz]; decide) = INIT_V3_DISC := by
    simp
  have hext : (#[INIT_V3_DISC] ++ cfg.body).extract 1 INIT_V3_LEN = cfg.body := by
    apply Array.ext
    · simp [cfg.hLen]
    · intro i hi1 hi2
      simp [Array.getElem_extract]
  simp [hsz, h0, hext, cfg.hLen]

-- ============================================================================
-- 4. QubitLaunch (v3.1) Lamport Conservation & Zero-Token Full Refund
-- ============================================================================

structure LaunchSettlement where
  refund : Nat
  fee : Nat
  netToPool : Nat
  deriving DecidableEq, Repr

def settleQubitLaunch (deposit tokensOut feeBps : Nat) : Option LaunchSettlement :=
  if feeBps ≤ 10000 then
    if tokensOut == 0 then
      some { refund := deposit, fee := 0, netToPool := 0 }
    else
      let fee := (deposit * feeBps) / 10000
      some { refund := 0, fee := fee, netToPool := deposit - fee }
  else
    none

theorem qubitlaunch_zero_tokens_full_refund (deposit feeBps : Nat) (hbps : feeBps ≤ 10000) :
    settleQubitLaunch deposit 0 feeBps = some { refund := deposit, fee := 0, netToPool := 0 } := by
  unfold settleQubitLaunch
  simp [hbps]

theorem qubitlaunch_lamport_conserved
    (deposit tokensOut feeBps : Nat) (s : LaunchSettlement)
    (h : settleQubitLaunch deposit tokensOut feeBps = some s) :
    s.refund + s.fee + s.netToPool = deposit ∧ s.fee ≤ deposit := by
  unfold settleQubitLaunch at h
  split at h
  · next hbps =>
    split at h
    · injection h with hs; subst hs; simp
    · injection h with hs; subst hs
      have hfee : (deposit * feeBps) / 10000 ≤ deposit := by
        have hmul : deposit * feeBps ≤ deposit * 10000 := Nat.mul_le_mul_left deposit hbps
        exact Nat.div_le_of_le_mul (by simpa [Nat.mul_comm] using hmul)
      dsimp only
      omega
  · contradiction

#print axioms xmss_no_reuse_and_monotonic
#print axioms spending_cap_conserved
#print axioms init_v3_codec_roundtrip
#print axioms init_v3_codec_rejects_bad_len
#print axioms qubitlaunch_zero_tokens_full_refund
#print axioms qubitlaunch_lamport_conserved

end QubitStead.PolicyVaultV3

-- ============================================================================
-- 5. Rent-Floor Conservation, Frozen-Vault Zero-Mutation & Codec Injectivity
-- ============================================================================

namespace QubitStead.PolicyVaultV3

inductive VaultStatus where
  | active
  | frozen
  deriving DecidableEq, Repr

structure VaultBalance where
  status : VaultStatus
  balance : Nat
  rentFloor : Nat
  deriving DecidableEq, Repr

def vaultWithdraw (v : VaultBalance) (amount : Nat) : Option VaultBalance :=
  if v.status == VaultStatus.active && v.rentFloor ≤ v.balance && amount ≤ v.balance - v.rentFloor then
    some { v with balance := v.balance - amount }
  else
    none

theorem vault_rent_floor_and_balance_conserved
    (v v' : VaultBalance) (amount : Nat)
    (h : vaultWithdraw v amount = some v') :
    v'.rentFloor ≤ v'.balance ∧
    v'.balance + amount = v.balance ∧
    v'.status = VaultStatus.active := by
  unfold vaultWithdraw at h
  split at h
  · next hcond =>
    injection h with hv; subst hv
    simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hcond
    rcases hcond with ⟨⟨hst, hrent⟩, hamt⟩
    dsimp only
    refine ⟨by omega, by omega, hst⟩
  · contradiction

theorem frozen_vault_rejects_all_withdrawals
    (v : VaultBalance) (amount : Nat) (hfrozen : v.status = VaultStatus.frozen) :
    vaultWithdraw v amount = none := by
  unfold vaultWithdraw
  simp [hfrozen]

theorem spending_cap_rejects_over_per_tx_cap
    (st : CapState) (slot amount : Nat) (hover : st.perTxCap < amount) :
    spendStep st slot amount = none := by
  unfold spendStep
  dsimp only
  have hnot : ¬(amount ≤ st.perTxCap) := Nat.not_le_of_gt hover
  simp [hnot]

theorem init_v3_codec_injective (a b : InitV3Cfg)
    (h : encodeInitV3 a = encodeInitV3 b) : a = b := by
  have hrt := congrArg decodeInitV3 h
  rw [init_v3_codec_roundtrip a, init_v3_codec_roundtrip b] at hrt
  exact Option.some.inj hrt

#print axioms vault_rent_floor_and_balance_conserved
#print axioms frozen_vault_rejects_all_withdrawals
#print axioms spending_cap_rejects_over_per_tx_cap
#print axioms init_v3_codec_injective

end QubitStead.PolicyVaultV3
