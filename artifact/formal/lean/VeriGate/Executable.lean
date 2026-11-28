import VeriGate.BudgetLifecycle

set_option autoImplicit false

namespace VeriGate

/-!
Executable actions for lifecycle traces.  This layer is intentionally defined
as a function and then proved sound with respect to the inductive `Step`
relation in `BudgetLifecycle.lean`.
-/
inductive Action (Permit : Type) where
  | reserve (permit : Permit)
  | execute (permit : Permit)
  | abort (permit : Permit)
  | crash (permit : Permit)
  | commit (permit : Permit)
  | resolveCommitted (permit : Permit)
  | resolveFailed (permit : Permit)
  | revoke
  deriving DecidableEq, Repr

def applyAction {Permit : Type} [DecidableEq Permit]
    (s : State Permit) : Action Permit -> Option (State Permit)
  | .reserve permit =>
      if s.revoked = false then
        if s.phase permit = Phase.available then
          some (s.setPhase permit Phase.reserved)
        else none
      else none
  | .execute permit =>
      if s.phase permit = Phase.reserved then
        some { (s.setPhase permit Phase.effected) with
          effects := permit :: s.effects }
      else none
  | .abort permit =>
      if s.phase permit = Phase.reserved then
        if s.revoked = false then
          some (s.setPhase permit Phase.available)
        else
          some (s.setPhase permit Phase.retired)
      else none
  | .crash permit =>
      if s.phase permit = Phase.effected then
        some (s.setPhase permit Phase.unknown)
      else none
  | .commit permit =>
      if s.phase permit = Phase.effected then
        some { (s.setPhase permit Phase.committed) with
          audit := permit :: s.audit }
      else none
  | .resolveCommitted permit =>
      if s.phase permit = Phase.unknown then
        some { (s.setPhase permit Phase.committed) with
          audit := permit :: s.audit }
      else none
  | .resolveFailed permit =>
      if s.phase permit = Phase.unknown then
        some (s.setPhase permit Phase.retired)
      else none
  | .revoke =>
      if s.revoked = false then some { s with revoked := true }
      else none

theorem applyAction_sound {Permit : Type} [DecidableEq Permit]
    {s next : State Permit} {action : Action Permit}
    (accepted : applyAction s action = some next) :
    Step s next := by
  cases action with
  | reserve permit =>
      simp [applyAction] at accepted
      rcases accepted with ⟨notRevoked, available, rfl⟩
      exact Step.reserve s permit notRevoked available
  | execute permit =>
      simp [applyAction] at accepted
      rcases accepted with ⟨reserved, rfl⟩
      exact Step.execute s permit reserved
  | abort permit =>
      by_cases reserved : s.phase permit = Phase.reserved
      · by_cases notRevoked : s.revoked = false
        · simp [applyAction, reserved, notRevoked] at accepted
          subst next
          exact Step.abortReusable s permit reserved notRevoked
        · have revoked : s.revoked = true := by
            cases h : s.revoked <;> simp_all
          simp [applyAction, reserved, notRevoked] at accepted
          subst next
          exact Step.abortRetired s permit reserved revoked
      · simp [applyAction, reserved] at accepted
  | crash permit =>
      simp [applyAction] at accepted
      rcases accepted with ⟨effected, rfl⟩
      exact Step.crash s permit effected
  | commit permit =>
      simp [applyAction] at accepted
      rcases accepted with ⟨effected, rfl⟩
      exact Step.commitEffected s permit effected
  | resolveCommitted permit =>
      simp [applyAction] at accepted
      rcases accepted with ⟨unknown, rfl⟩
      exact Step.resolveUnknownCommitted s permit unknown
  | resolveFailed permit =>
      simp [applyAction] at accepted
      rcases accepted with ⟨unknown, rfl⟩
      exact Step.resolveUnknownFailed s permit unknown
  | revoke =>
      simp [applyAction] at accepted
      rcases accepted with ⟨notRevoked, rfl⟩
      exact Step.revoke s notRevoked

theorem applyAction_complete {Permit : Type} [DecidableEq Permit]
    {s next : State Permit} (step : Step s next) :
    ∃ action, applyAction s action = some next := by
  cases step with
  | reserve permit notRevoked available =>
      exact ⟨.reserve permit, by simp [applyAction, notRevoked, available]⟩
  | execute permit reserved =>
      exact ⟨.execute permit, by simp [applyAction, reserved]⟩
  | abortReusable permit reserved notRevoked =>
      exact ⟨.abort permit, by
        simp [applyAction, reserved, notRevoked]⟩
  | abortRetired permit reserved revoked =>
      exact ⟨.abort permit, by simp [applyAction, reserved, revoked]⟩
  | crash permit effected =>
      exact ⟨.crash permit, by simp [applyAction, effected]⟩
  | commitEffected permit effected =>
      exact ⟨.commit permit, by simp [applyAction, effected]⟩
  | resolveUnknownCommitted permit unknown =>
      exact ⟨.resolveCommitted permit, by simp [applyAction, unknown]⟩
  | resolveUnknownFailed permit unknown =>
      exact ⟨.resolveFailed permit, by simp [applyAction, unknown]⟩
  | revoke notRevoked =>
      exact ⟨.revoke, by simp [applyAction, notRevoked]⟩

def run {Permit : Type} [DecidableEq Permit] :
    State Permit -> List (Action Permit) -> Option (State Permit)
  | s, [] => some s
  | s, action :: rest =>
      match applyAction s action with
      | none => none
      | some next => run next rest

theorem run_append {Permit : Type} [DecidableEq Permit]
    (start : State Permit) (first second : List (Action Permit)) :
    run start (first ++ second) =
      match run start first with
      | none => none
      | some middle => run middle second := by
  induction first generalizing start with
  | nil => simp [run]
  | cons action rest ih =>
      simp only [List.cons_append, run]
      cases stepResult : applyAction start action <;>
        simp [ih]

theorem run_sound {Permit : Type} [DecidableEq Permit]
    {start finish : State Permit} {actions : List (Action Permit)}
    (startReachable : Reachable start)
    (accepted : run start actions = some finish) :
    Reachable finish := by
  induction actions generalizing start with
  | nil =>
      simp [run] at accepted
      subst finish
      exact startReachable
  | cons action rest ih =>
      cases stepResult : applyAction start action with
      | none => simp [run, stepResult] at accepted
      | some next =>
          apply ih (Reachable.tail startReachable
            (applyAction_sound stepResult))
          simpa [run, stepResult] using accepted

theorem run_from_initial_sound {Permit : Type} [DecidableEq Permit]
    {finish : State Permit} {actions : List (Action Permit)}
    (accepted :
      run (State.initial : State Permit) actions = some finish) :
    Reachable finish :=
  run_sound Reachable.initial accepted

theorem reachable_run_complete {Permit : Type} [DecidableEq Permit]
    {finish : State Permit} (reachable : Reachable finish) :
    ∃ actions,
      run (State.initial : State Permit) actions = some finish := by
  induction reachable with
  | initial => exact ⟨[], rfl⟩
  | tail reachable step ih =>
      rcases ih with ⟨actions, actionsAccepted⟩
      rcases applyAction_complete step with ⟨action, actionAccepted⟩
      refine ⟨actions ++ [action], ?_⟩
      rw [run_append, actionsAccepted]
      simp [run, actionAccepted]

theorem reachable_iff_run {Permit : Type} [DecidableEq Permit]
    {finish : State Permit} :
    Reachable finish ↔
      ∃ actions,
        run (State.initial : State Permit) actions = some finish := by
  constructor
  · exact reachable_run_complete
  · rintro ⟨actions, accepted⟩
    exact run_from_initial_sound accepted

theorem run_budget_safety {Permit : Type}
    [DecidableEq Permit] [BEq Permit] [LawfulBEq Permit]
    (permits : PermitUniverse Permit)
    {finish : State Permit} {actions : List (Action Permit)}
    (accepted :
      run (State.initial : State Permit) actions = some finish) :
    finish.effects.length <= permits.entries.length :=
  budget_safety permits (run_from_initial_sound accepted)

/-! A duplicate-free complete enumeration for the runtime permit type `Fin n`. -/
theorem finRange_nodup (n : Nat) : (List.finRange n).Nodup := by
  induction n with
  | zero => simp
  | succ n ih =>
      rw [List.finRange_succ]
      apply List.nodup_cons.mpr
      constructor
      · intro zeroMem
        rcases List.mem_map.mp zeroMem with ⟨original, _, succEqZero⟩
        have impossible := congrArg Fin.val succEqZero
        simp at impossible
      · exact ih.map Fin.succ
          (by intro a b different equal; exact different (Fin.succ_inj.mp equal))

def finUniverse (n : Nat) : PermitUniverse (Fin n) where
  entries := List.finRange n
  nodup := finRange_nodup n
  complete := List.mem_finRange

theorem run_fin_budget_safety {n : Nat}
    {finish : State (Fin n)} {actions : List (Action (Fin n))}
    (accepted :
      run (State.initial : State (Fin n)) actions = some finish) :
    finish.effects.length <= n := by
  simpa [finUniverse] using run_budget_safety (finUniverse n) accepted

end VeriGate
