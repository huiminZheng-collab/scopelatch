import VeriGate.Executable

set_option autoImplicit false

namespace VeriGate

/-!
Crash-conservative recovery for a durably prepared permit.

The existing lifecycle already sends an effected permit to `unknown` after a
crash.  A persistent adapter has one additional safe recovery transition: a
permit that was durably prepared (`reserved` in the abstract kernel) may also
be quarantined as `unknown`, because a restarted process cannot know whether
the external call began before it disappeared.  There is intentionally no
recovery transition back to `available`.
-/

inductive DurableStep {Permit : Type} [DecidableEq Permit] :
    State Permit -> State Permit -> Prop where
  | lifecycle {before after : State Permit} :
      Step before after -> DurableStep before after
  | recoverPrepared (s : State Permit) (permit : Permit)
      (prepared : s.phase permit = Phase.reserved) :
      DurableStep s (s.setPhase permit Phase.unknown)

theorem durableStep_preserves_safe {Permit : Type} [DecidableEq Permit]
    {before after : State Permit}
    (safeBefore : Safe before)
    (step : DurableStep before after) :
    Safe after := by
  cases step with
  | lifecycle lifecycleStep =>
      exact step_preserves_safe safeBefore lifecycleStep
  | recoverPrepared permit _ =>
      apply safe_setPhase safeBefore permit Phase.unknown
      simp

inductive DurableReachable {Permit : Type} [DecidableEq Permit] :
    State Permit -> Prop where
  | initial : DurableReachable (State.initial : State Permit)
  | tail {before after : State Permit} :
      DurableReachable before ->
      DurableStep before after ->
      DurableReachable after

theorem durable_reachable_safe {Permit : Type} [DecidableEq Permit]
    {s : State Permit} (reachable : DurableReachable s) : Safe s := by
  induction reachable with
  | initial => exact initial_safe
  | tail _ step ih => exact durableStep_preserves_safe ih step

theorem durable_budget_safety {Permit : Type}
    [DecidableEq Permit] [BEq Permit] [LawfulBEq Permit]
    (permits : PermitUniverse Permit)
    {s : State Permit}
    (reachable : DurableReachable s) :
    s.effects.length <= permits.entries.length := by
  apply nodup_subset_length (durable_reachable_safe reachable).effectsNodup
  intro permit _
  exact permits.complete permit

theorem durable_fin_budget_safety {n : Nat}
    {s : State (Fin n)}
    (reachable : DurableReachable s) :
    s.effects.length <= n := by
  simpa [finUniverse] using
    durable_budget_safety (finUniverse n) reachable

namespace RecoveryExample

abbrev OnePermit := Fin 1

def initial : State OnePermit := State.initial
def prepared : State OnePermit :=
  initial.setPhase 0 Phase.reserved
def recoveredBeforeEffect : State OnePermit :=
  prepared.setPhase 0 Phase.unknown
def effected : State OnePermit :=
  { (prepared.setPhase 0 Phase.effected) with effects := [0] }
def recoveredAfterEffect : State OnePermit :=
  effected.setPhase 0 Phase.unknown

theorem recovered_before_effect_reachable :
    DurableReachable recoveredBeforeEffect := by
  apply DurableReachable.tail
  · apply DurableReachable.tail
    · exact DurableReachable.initial
    · exact DurableStep.lifecycle
        (Step.reserve initial 0 (by rfl) (by rfl))
  · exact DurableStep.recoverPrepared prepared 0 (by rfl)

theorem recovered_after_effect_reachable :
    DurableReachable recoveredAfterEffect := by
  apply DurableReachable.tail
  · apply DurableReachable.tail
    · apply DurableReachable.tail
      · exact DurableReachable.initial
      · exact DurableStep.lifecycle
          (Step.reserve initial 0 (by rfl) (by rfl))
    · exact DurableStep.lifecycle
        (Step.execute prepared 0 (by rfl))
  · exact DurableStep.lifecycle
      (Step.crash effected 0 (by rfl))

/-!
Both crash windows recover to the same durable phase, although only one
semantic history contains an external effect.  A local store therefore
cannot safely infer "no effect" from that phase alone.
-/
theorem ambiguous_recovery :
    recoveredBeforeEffect.phase 0 = Phase.unknown /\
    recoveredAfterEffect.phase 0 = Phase.unknown /\
    recoveredBeforeEffect.effects = [] /\
    recoveredAfterEffect.effects = [0] := by
  decide

theorem both_windows_respect_one_permit_budget :
    recoveredBeforeEffect.effects.length <= 1 /\
    recoveredAfterEffect.effects.length <= 1 := by
  exact
    ⟨durable_fin_budget_safety recovered_before_effect_reachable,
      durable_fin_budget_safety recovered_after_effect_reachable⟩

end RecoveryExample

end VeriGate
