/-
  QubitStead Policy-Vault v3 — Crypto-Agility & Verifier Rotation Invariants
  ==========================================================================
  Scope: Formally models safe primary verifier rotation (`primary_vid`) and
  domain-bound algorithm dispatch on top of Policy-Vault v3 state rules.
  Models the state-machine rules, NOT compiled sBPF or underlying PQ math.
  Zero `sorry`, standard Lean 4 axioms only.
-/

namespace QubitStead.CryptoAgility

inductive VerifierId where
  | falcon512        -- vid 0 (FN-DSA / lattice)
  | mldsa44          -- vid 1 (FIPS 204 / lattice)
  | xmssWotsSha256   -- vid 2 (RFC 8391 / pure SHA-256)
  | slhDsaSha2_128s  -- vid 3 (FIPS 205 / stateless SHA-256)
  deriving DecidableEq, Repr

def isActivePqVerifier : VerifierId → Bool
  | .falcon512 => true
  | .mldsa44 => true
  | .xmssWotsSha256 => true
  | .slhDsaSha2_128s => true

structure AgileVault where
  primaryVid : VerifierId
  killVid : VerifierId
  frozen : Bool
  perTxCap : Nat
  maxWinLamports : Nat
  winSpent : Nat
  killEpoch : Nat
  deriving DecidableEq, Repr

/-- Rotate primary_vid authorized by the independent SHA-256 XMSS-WOTS+ kill/recovery root. -/
def rotatePrimaryVerifier (v : AgileVault) (newVid : VerifierId) (killAuthValid : Bool) : Option AgileVault :=
  if killAuthValid && !v.frozen && v.killVid == VerifierId.xmssWotsSha256 && isActivePqVerifier newVid && newVid != v.killVid && newVid != v.primaryVid then
    some { v with primaryVid := newVid, killEpoch := v.killEpoch + 1 }
  else
    none

/-- Rotating primary_vid NEVER weakens spending caps, winSpent, or killVid, and monotonically bumps killEpoch. -/
theorem rotate_primary_vid_preserves_caps_and_kill
    (v v' : AgileVault) (newVid : VerifierId) (auth : Bool)
    (h : rotatePrimaryVerifier v newVid auth = some v') :
    v'.primaryVid = newVid ∧
    v'.killVid = VerifierId.xmssWotsSha256 ∧
    v'.perTxCap = v.perTxCap ∧
    v'.maxWinLamports = v.maxWinLamports ∧
    v'.winSpent = v.winSpent ∧
    v'.killEpoch = v.killEpoch + 1 := by
  unfold rotatePrimaryVerifier at h
  split at h
  · next hcond =>
    injection h with hv; subst hv
    simp only [Bool.and_eq_true, beq_iff_eq] at hcond
    rcases hcond with ⟨⟨⟨⟨⟨_, _⟩, hkill⟩, _⟩, _⟩, _⟩
    exact ⟨rfl, hkill, rfl, rfl, rfl, rfl⟩
  · contradiction

/-- A frozen vault cannot rotate its primary verifier (zero state mutation on frozen vaults). -/
theorem rotate_primary_vid_blocked_when_frozen
    (v : AgileVault) (newVid : VerifierId) (auth : Bool) (hf : v.frozen = true) :
    rotatePrimaryVerifier v newVid auth = none := by
  unfold rotatePrimaryVerifier
  simp [hf]

/-- Unauthorized rotation (killAuthValid = false) always fails closed. -/
theorem rotate_primary_vid_requires_kill_auth
    (v : AgileVault) (newVid : VerifierId) :
    rotatePrimaryVerifier v newVid false = none := by
  unfold rotatePrimaryVerifier
  simp

/-- Domain-bound agile envelope: matching algId and verifierId prevents cross-algorithm confusion. -/
def envelopeDomainMatches (declaredAlg declaredVid expectedAlg : VerifierId) : Bool :=
  declaredAlg == declaredVid && declaredAlg == expectedAlg

theorem envelope_alg_binding_no_confusion
    (declaredAlg declaredVid expectedAlg : VerifierId)
    (h : envelopeDomainMatches declaredAlg declaredVid expectedAlg = true) :
    declaredAlg = expectedAlg ∧ declaredVid = expectedAlg := by
  unfold envelopeDomainMatches at h
  simp only [Bool.and_eq_true, beq_iff_eq] at h
  rcases h with ⟨h1, h2⟩
  exact ⟨h2, h1.symm.trans h2⟩

#print axioms rotate_primary_vid_preserves_caps_and_kill
#print axioms rotate_primary_vid_blocked_when_frozen
#print axioms rotate_primary_vid_requires_kill_auth
#print axioms envelope_alg_binding_no_confusion

end QubitStead.CryptoAgility
