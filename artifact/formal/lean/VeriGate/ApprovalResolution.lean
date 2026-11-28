/-
Copyright (c) 2026 VeriGate contributors.
Released under the MIT license.

Approval timeout is not approval.  This transition system contrasts a legacy
timeout-compatibility predicate with a strict receipt lifecycle.  Only an
explicit allow-once resolution moves a pending request to ready; all other
resolutions close it.  A ready receipt binds one digest, and its first dispatch
either emits that digest and becomes consumed or closes without an effect.
-/

namespace VeriGate.ApprovalResolution

inductive Resolution where
  | allowOnce
  | allowAlways
  | deny
  | timeout
  | cancelled
  deriving Repr, DecidableEq

inductive TimeoutBehavior where
  | allow
  | deny
  deriving Repr, DecidableEq

def legacyAllows : Resolution → TimeoutBehavior → Bool
  | .allowOnce, _ => true
  | .allowAlways, _ => true
  | .timeout, .allow => true
  | _, _ => false

theorem legacy_timeout_allow_counterexample :
    legacyAllows .timeout .allow = true := by
  rfl

theorem legacy_timeout_deny_is_denied :
    legacyAllows .timeout .deny = false := by
  rfl

inductive Phase where
  | pending
  | ready
  | consumed
  | closed
  deriving Repr, DecidableEq

structure State where
  phase : Phase
  bound : Option Nat
  effects : List Nat
  deriving Repr, DecidableEq

inductive Action where
  | resolve (resolution : Resolution) (digest : Nat)
  | dispatch (digest : Nat)
  deriving Repr, DecidableEq

def step (state : State) (action : Action) : State :=
  match state.phase, action with
  | .pending, .resolve .allowOnce digest =>
      { state with phase := .ready, bound := some digest }
  | .pending, .resolve _ _ =>
      { state with phase := .closed }
  | .ready, .dispatch digest =>
      if state.bound = some digest then
        { state with
            phase := .consumed
            effects := digest :: state.effects }
      else
        { state with phase := .closed }
  | _, _ => state

def run : State → List Action → State
  | state, [] => state
  | state, action :: rest => run (step state action) rest

def initial : State :=
  { phase := .pending, bound := none, effects := [] }

def Safe (state : State) : Prop :=
  state.effects.length ≤ 1 ∧
  ((state.phase = .pending ∨ state.phase = .ready) →
    state.effects = []) ∧
  ∀ digest ∈ state.effects, state.bound = some digest

theorem initial_safe : Safe initial := by
  simp [Safe, initial]

theorem step_safe (state : State) (action : Action)
    (safe : Safe state) : Safe (step state action) := by
  rcases safe with ⟨bounded, preEffectFree, effectsBound⟩
  cases phase : state.phase with
  | pending =>
      have empty : state.effects = [] :=
        preEffectFree (Or.inl phase)
      cases action with
      | resolve resolution digest =>
          cases resolution <;>
            simp [step, phase, Safe, empty]
      | dispatch digest =>
          simpa [step, phase, Safe] using
            And.intro bounded (And.intro preEffectFree effectsBound)
  | ready =>
      have empty : state.effects = [] :=
        preEffectFree (Or.inr phase)
      cases action with
      | resolve resolution digest =>
          simpa [step, phase, Safe] using
            And.intro bounded (And.intro preEffectFree effectsBound)
      | dispatch digest =>
          by_cases sameDigest : state.bound = some digest
          · simp [step, phase, sameDigest, Safe, empty]
          · simp [step, phase, sameDigest, Safe, empty]
  | consumed =>
      simpa [step, phase, Safe] using
        And.intro bounded (And.intro preEffectFree effectsBound)
  | closed =>
      simpa [step, phase, Safe] using
        And.intro bounded (And.intro preEffectFree effectsBound)

theorem run_safe (actions : List Action) {state : State}
    (safe : Safe state) : Safe (run state actions) := by
  induction actions generalizing state with
  | nil =>
      exact safe
  | cons action rest inductionHypothesis =>
      exact inductionHypothesis (step_safe state action safe)

theorem strict_timeout_closes (digest : Nat) :
    step initial (.resolve .timeout digest) =
      { initial with phase := .closed } := by
  rfl

theorem strict_allowAlways_closes (digest : Nat) :
    step initial (.resolve .allowAlways digest) =
      { initial with phase := .closed } := by
  rfl

theorem strict_digest_mismatch_has_no_effect
    {approved candidate : Nat} (different : approved ≠ candidate) :
    (run initial
      [.resolve .allowOnce approved, .dispatch candidate]).effects = [] := by
  simp [run, step, initial, different]

theorem strict_allow_once_effect_once (digest : Nat) :
    (run initial
      [.resolve .allowOnce digest, .dispatch digest,
       .dispatch digest]).effects = [digest] := by
  simp [run, step, initial]

theorem strict_run_emits_at_most_one (actions : List Action) :
    (run initial actions).effects.length ≤ 1 := by
  exact (run_safe actions initial_safe).1

theorem strict_run_effect_matches_receipt (actions : List Action) :
    ∀ digest ∈ (run initial actions).effects,
      (run initial actions).bound = some digest := by
  exact (run_safe actions initial_safe).2.2

end VeriGate.ApprovalResolution
