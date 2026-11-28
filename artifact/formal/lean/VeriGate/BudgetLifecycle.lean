import Std

set_option autoImplicit false

namespace VeriGate

/-!
An unbounded safety kernel for the budgeted approval lifecycle.

The transition relation is defined independently of the safety predicate.
In particular, `Step.execute` checks only that a permit is reserved; the fact
that the permit has not already produced an effect is derived from the phase
invariant.  This avoids assuming the at-most-once conclusion as an execution
guard.
-/

inductive Phase where
  | available
  | reserved
  | effected
  | unknown
  | committed
  | retired
  deriving DecidableEq, Repr

structure State (Permit : Type) where
  phase : Permit -> Phase
  effects : List Permit
  audit : List Permit
  revoked : Bool

namespace State

def initial {Permit : Type} : State Permit where
  phase := fun _ => Phase.available
  effects := []
  audit := []
  revoked := false

def setPhase {Permit : Type} [DecidableEq Permit]
    (s : State Permit) (permit : Permit) (next : Phase) : State Permit :=
  { s with phase := fun candidate =>
      if candidate = permit then next else s.phase candidate }

end State

/-!
`Step` is the repaired operational semantics.  Revocation prevents a new
reservation, but a permit reserved before revocation may still execute and
finish.  A permit with an unknown external outcome can only be committed or
retired; there is deliberately no transition from `unknown` to `reserved`.
-/
inductive Step {Permit : Type} [DecidableEq Permit] :
    State Permit -> State Permit -> Prop where
  | reserve (s : State Permit) (permit : Permit)
      (notRevoked : s.revoked = false)
      (available : s.phase permit = Phase.available) :
      Step s (s.setPhase permit Phase.reserved)
  | execute (s : State Permit) (permit : Permit)
      (reserved : s.phase permit = Phase.reserved) :
      Step s { (s.setPhase permit Phase.effected) with
        effects := permit :: s.effects }
  | abortReusable (s : State Permit) (permit : Permit)
      (reserved : s.phase permit = Phase.reserved)
      (notRevoked : s.revoked = false) :
      Step s (s.setPhase permit Phase.available)
  | abortRetired (s : State Permit) (permit : Permit)
      (reserved : s.phase permit = Phase.reserved)
      (revoked : s.revoked = true) :
      Step s (s.setPhase permit Phase.retired)
  | crash (s : State Permit) (permit : Permit)
      (effected : s.phase permit = Phase.effected) :
      Step s (s.setPhase permit Phase.unknown)
  | commitEffected (s : State Permit) (permit : Permit)
      (effected : s.phase permit = Phase.effected) :
      Step s { (s.setPhase permit Phase.committed) with
        audit := permit :: s.audit }
  | resolveUnknownCommitted (s : State Permit) (permit : Permit)
      (unknown : s.phase permit = Phase.unknown) :
      Step s { (s.setPhase permit Phase.committed) with
        audit := permit :: s.audit }
  | resolveUnknownFailed (s : State Permit) (permit : Permit)
      (unknown : s.phase permit = Phase.unknown) :
      Step s (s.setPhase permit Phase.retired)
  | revoke (s : State Permit) (notRevoked : s.revoked = false) :
      Step s { s with revoked := true }

/-!
The invariant has two independent clauses.  The effect log contains no
duplicate permit, and a permit in a reusable phase has not previously crossed
the external-effect boundary.
-/
structure Safe {Permit : Type} [DecidableEq Permit]
    (s : State Permit) : Prop where
  effectsNodup : s.effects.Nodup
  reusableNotEffected : forall permit,
    s.phase permit = Phase.available \/
      s.phase permit = Phase.reserved ->
    permit ∉ s.effects

theorem initial_safe {Permit : Type} [DecidableEq Permit] :
    Safe (State.initial : State Permit) := by
  constructor <;> simp [State.initial]

theorem safe_setPhase {Permit : Type} [DecidableEq Permit]
    {s : State Permit}
    (safe : Safe s)
    (permit : Permit)
    (next : Phase)
    (nextReusableSafe :
      next = Phase.available \/ next = Phase.reserved ->
        permit ∉ s.effects) :
    Safe (s.setPhase permit next) := by
  constructor
  · exact safe.effectsNodup
  · intro candidate candidateReusable
    by_cases same : candidate = permit
    · subst candidate
      apply nextReusableSafe
      simpa [State.setPhase] using candidateReusable
    · apply safe.reusableNotEffected candidate
      simpa [State.setPhase, same] using candidateReusable

theorem step_preserves_safe {Permit : Type} [DecidableEq Permit]
    {before after : State Permit}
    (safeBefore : Safe before)
    (step : Step before after) :
    Safe after := by
  cases step with
  | reserve permit _ available =>
      apply safe_setPhase safeBefore permit Phase.reserved
      intro _
      exact safeBefore.reusableNotEffected permit (Or.inl available)
  | execute permit reserved =>
      constructor
      · exact List.nodup_cons.mpr
          ⟨safeBefore.reusableNotEffected permit (Or.inr reserved),
            safeBefore.effectsNodup⟩
      · intro candidate candidateReusable
        by_cases same : candidate = permit
        · subst candidate
          have impossible : False := by
            simp [State.setPhase] at candidateReusable
          exact impossible.elim
        · have oldReusable :
              before.phase candidate = Phase.available \/
                before.phase candidate = Phase.reserved := by
            simpa [State.setPhase, same] using candidateReusable
          have notInOld :=
            safeBefore.reusableNotEffected candidate oldReusable
          simpa [same] using notInOld
  | abortReusable permit reserved _ =>
      apply safe_setPhase safeBefore permit Phase.available
      intro _
      exact safeBefore.reusableNotEffected permit (Or.inr reserved)
  | abortRetired permit _ _ =>
      apply safe_setPhase safeBefore permit Phase.retired
      simp
  | crash permit _ =>
      apply safe_setPhase safeBefore permit Phase.unknown
      simp
  | commitEffected permit _ =>
      have phaseSafe : Safe (before.setPhase permit Phase.committed) := by
        apply safe_setPhase safeBefore permit Phase.committed
        simp
      constructor
      · exact phaseSafe.effectsNodup
      · exact phaseSafe.reusableNotEffected
  | resolveUnknownCommitted permit _ =>
      have phaseSafe : Safe (before.setPhase permit Phase.committed) := by
        apply safe_setPhase safeBefore permit Phase.committed
        simp
      constructor
      · exact phaseSafe.effectsNodup
      · exact phaseSafe.reusableNotEffected
  | resolveUnknownFailed permit _ =>
      apply safe_setPhase safeBefore permit Phase.retired
      simp
  | revoke _ =>
      constructor
      · exact safeBefore.effectsNodup
      · exact safeBefore.reusableNotEffected

inductive Reachable {Permit : Type} [DecidableEq Permit] :
    State Permit -> Prop where
  | initial : Reachable (State.initial : State Permit)
  | tail {before after : State Permit} :
      Reachable before -> Step before after -> Reachable after

theorem reachable_safe {Permit : Type} [DecidableEq Permit]
    {s : State Permit} (reachable : Reachable s) : Safe s := by
  induction reachable with
  | initial => exact initial_safe
  | tail reachable step ih => exact step_preserves_safe ih step

/-!
The next lemma is a small cardinality result proved from lists alone, so this
development needs no Mathlib dependency.  A duplicate-free list included in
another list cannot be longer than that list.
-/
theorem nodup_subset_length {alpha : Type} [BEq alpha] [LawfulBEq alpha] :
    forall {xs ys : List alpha},
      xs.Nodup ->
      (forall x, x ∈ xs -> x ∈ ys) ->
      xs.length <= ys.length
  | [], _, _, _ => by simp
  | a :: xs, ys, nodup, subset => by
      have aMem : a ∈ ys := subset a (by simp)
      have nodupParts := List.nodup_cons.mp nodup
      have tailSubset : forall x, x ∈ xs -> x ∈ ys.erase a := by
        intro x xMem
        have xNeA : x ≠ a := by
          intro xEqA
          subst x
          exact nodupParts.1 xMem
        exact (List.mem_erase_of_ne xNeA).2 (subset x (by simp [xMem]))
      have tailBound : xs.length <= (ys.erase a).length :=
        nodup_subset_length nodupParts.2 tailSubset
      have ysPositive : 0 < ys.length := List.length_pos_of_mem aMem
      rw [List.length_erase_of_mem aMem] at tailBound
      simp only [List.length_cons]
      omega

structure PermitUniverse (Permit : Type) where
  entries : List Permit
  nodup : entries.Nodup
  complete : forall permit, permit ∈ entries

theorem budget_safety {Permit : Type}
    [DecidableEq Permit] [BEq Permit] [LawfulBEq Permit]
    (permits : PermitUniverse Permit)
    {s : State Permit}
    (reachable : Reachable s) :
    s.effects.length <= permits.entries.length := by
  apply nodup_subset_length (reachable_safe reachable).effectsNodup
  intro permit _
  exact permits.complete permit

/-!
Unsafe ablation.  Adding the single `retryUnknown` rule admits a concrete
five-transition trace in which one permit produces two external effects.
-/
inductive UnsafeStep {Permit : Type} [DecidableEq Permit] :
    State Permit -> State Permit -> Prop where
  | repaired {before after : State Permit} :
      Step before after -> UnsafeStep before after
  | retryUnknown (s : State Permit) (permit : Permit)
      (unknown : s.phase permit = Phase.unknown) :
      UnsafeStep s (s.setPhase permit Phase.reserved)

inductive UnsafeReachable {Permit : Type} [DecidableEq Permit] :
    State Permit -> Prop where
  | initial : UnsafeReachable (State.initial : State Permit)
  | tail {before after : State Permit} :
      UnsafeReachable before ->
      UnsafeStep before after ->
      UnsafeReachable after

namespace UnsafeExample

abbrev OnePermit := Unit

def s0 : State OnePermit := State.initial
def s1 : State OnePermit := s0.setPhase () Phase.reserved
def s2 : State OnePermit :=
  { (s1.setPhase () Phase.effected) with effects := [()] }
def s3 : State OnePermit := s2.setPhase () Phase.unknown
def s4 : State OnePermit := s3.setPhase () Phase.reserved
def s5 : State OnePermit :=
  { (s4.setPhase () Phase.effected) with effects := [(), ()] }

theorem trace : UnsafeReachable s5 := by
  apply UnsafeReachable.tail
  · apply UnsafeReachable.tail
    · apply UnsafeReachable.tail
      · apply UnsafeReachable.tail
        · apply UnsafeReachable.tail
          · exact UnsafeReachable.initial
          · exact UnsafeStep.repaired
              (Step.reserve s0 () (by rfl) (by rfl))
        · exact UnsafeStep.repaired
            (Step.execute s1 () (by simp [s1, s0, State.setPhase]))
      · exact UnsafeStep.repaired
          (Step.crash s2 () (by simp [s2, s1, s0, State.setPhase]))
    · exact UnsafeStep.retryUnknown s3 ()
        (by simp [s3, s2, s1, s0, State.setPhase])
  · exact UnsafeStep.repaired
      (Step.execute s4 ()
        (by simp [s4, s3, s2, s1, s0, State.setPhase]))

theorem one_permit_two_effects :
    UnsafeReachable s5 /\
      s5.effects.length = 2 /\
      s5.effects.length > ([()] : List OnePermit).length := by
  exact ⟨trace, by rfl, by decide⟩

end UnsafeExample

end VeriGate
