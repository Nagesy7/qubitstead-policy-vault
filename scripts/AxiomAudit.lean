/-
  QubitStead Policy-Vault v3 — Kernel Axiom Audit Gate (Lean 4)
  Inspired by aeyakovenko/percolator-lean scripts/AxiomAudit.lean.
  Enumerates EVERY declaration across PolicyVaultV3 and Audit.{Headline,Never,Exit} AND
  verifies all 21 required theorems exist in the compiled environment, checking via
  Lean.collectAxioms that every declaration depends ONLY on Lean's 3 standard axioms
  {propext, Classical.choice, Quot.sound} — failing hard on sorryAx or any custom axiom.
-/

import Lean
import Lean.Util.CollectAxioms
import PolicyVaultV3
import Audit.Headline
import Audit.Never
import Audit.Exit

open Lean

def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

def targetModules : List Name :=
  [`PolicyVaultV3, `Audit.Headline, `Audit.Never, `Audit.Exit]

def requiredTheorems : List Name :=
  [ ``QubitStead.PolicyVaultV3.spend_respects_per_tx_cap,
    ``QubitStead.PolicyVaultV3.spend_respects_window_cap,
    ``QubitStead.PolicyVaultV3.frozen_vault_blocks_spend,
    ``QubitStead.PolicyVaultV3.spend_conserves_balance,
    ``QubitStead.PolicyVaultV3.spend_prevents_nonce_replay,
    ``QubitStead.PolicyVaultV3.heir_blocked_before_timelock,
    ``QubitStead.PolicyVaultV3.mismatched_verifier_rejected,
    ``QubitStead.Audit.Headline.headline_per_tx_cap_enforced,
    ``QubitStead.Audit.Headline.headline_rolling_window_cap_enforced,
    ``QubitStead.Audit.Headline.headline_balance_conservation,
    ``QubitStead.Audit.Headline.headline_pq_verifier_bound,
    ``QubitStead.Audit.Headline.headline_jupiter_swap_min_out_positive,
    ``QubitStead.Audit.Never.never_spend_when_frozen,
    ``QubitStead.Audit.Never.never_replay_nonce,
    ``QubitStead.Audit.Never.never_spend_mismatched_verifier,
    ``QubitStead.Audit.Never.never_heir_claim_before_delay,
    ``QubitStead.Audit.Never.never_unopted_stateful_xmss_heir,
    ``QubitStead.Audit.Never.never_zero_min_out_swap,
    ``QubitStead.Audit.Exit.exit_owner_can_spend_when_unfrozen,
    ``QubitStead.Audit.Exit.exit_heir_eventually_can_claim,
    ``QubitStead.Audit.Exit.exit_frozen_vault_retains_heir_recovery ]

def main : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules
    #[{ module := `PolicyVaultV3 },
      { module := `Audit.Headline },
      { module := `Audit.Never },
      { module := `Audit.Exit }]
    {}
  let mut failures : Nat := 0
  let mut checkedDecls : Nat := 0

  -- 1. Verify all required headline/never/exit/core theorems exist
  for thm in requiredTheorems do
    if (env.find? thm).isNone then
      IO.eprintln s!"FAIL: missing required theorem {thm}"
      failures := failures + 1

  -- 2. Enumerate EVERY declaration in all 4 audited modules (catches any newly added sorry/axiom)
  for modName in targetModules do
    match env.getModuleIdx? modName with
    | none =>
      IO.eprintln s!"FAIL: module {modName} not loaded"
      failures := failures + 1
    | some idx =>
      let modData := env.header.moduleData[idx.toNat]!
      for declName in modData.constNames do
        if declName.isInternal then continue
        checkedDecls := checkedDecls + 1
        let (axiomsArr, _) ← Core.CoreM.toIO (Lean.collectAxioms declName)
          { fileName := "<AxiomAudit>", fileMap := default }
          { env := env }
        let axioms := axiomsArr.toList
        let bad := axioms.filter fun ax => !(allowedAxioms.contains ax)
        if !bad.isEmpty then
          IO.eprintln s!"FAIL {declName}: disallowed axioms {bad}"
          failures := failures + 1

  if failures > 0 then
    IO.eprintln s!"[AxiomAudit] FAILED ({failures} violation(s))"
    return 1
  IO.println s!"[AxiomAudit] PASS ({requiredTheorems.length}/{requiredTheorems.length} required theorems + {checkedDecls} total declarations across 4 modules; 0 sorryAx, 0 custom axioms)"
  return 0
