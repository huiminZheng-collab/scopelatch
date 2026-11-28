import VeriGate.ApprovalResolution

set_option autoImplicit false
set_option linter.unusedSimpArgs false

namespace VeriGate.PublishedBoundary

/-!
An end-to-end single-action model for the published-package integration.

The phase combines the real boundary's security-relevant order: an approval
must resolve explicitly to allow-once, the returned parameters must match the
receipt, one durable permit must be reserved, and only then may an effect be
recorded.  A crash before or after the effect reaches the same `unknown` phase;
there is intentionally no transition from `unknown` back to `available`.

This is a theorem about the composition protocol, not about the imported
OpenClaw JavaScript, CPython, SQLite, or operating-system descriptors.
-/

abbrev Resolution := VeriGate.ApprovalResolution.Resolution

inductive Phase where
  | pending
  | ready
  | available
  | reserved
  | effected
  | committed
  | unknown
  | retired
  | closed
  deriving Repr, DecidableEq

structure State where
  phase : Phase
  bound : Option Nat
  explicitAllowOnce : Bool
  effects : List Nat
  deriving Repr, DecidableEq

inductive Action where
  | resolve (resolution : Resolution) (digest : Nat)
  | authorize (digest : Nat)
  | reserve
  | execute
  | abort
  | crash
  | commit
  | retryUnknown
  deriving Repr, DecidableEq

def step (state : State) (action : Action) : State :=
  match state.phase, action with
  | .pending, .resolve .allowOnce digest =>
      { state with
          phase := .ready
          bound := some digest
          explicitAllowOnce := true }
  | .pending, .resolve _ _ =>
      { state with phase := .closed }
  | .ready, .authorize digest =>
      if state.bound = some digest then
        { state with phase := .available }
      else
        { state with phase := .closed }
  | .available, .reserve =>
      { state with phase := .reserved }
  | .reserved, .execute =>
      match state.bound with
      | some digest =>
          { state with
              phase := .effected
              effects := digest :: state.effects }
      | none =>
          { state with phase := .closed }
  | .reserved, .abort =>
      { state with phase := .retired }
  | .reserved, .crash =>
      { state with phase := .unknown }
  | .effected, .commit =>
      { state with phase := .committed }
  | .effected, .crash =>
      { state with phase := .unknown }
  | _, _ => state

def run : State → List Action → State
  | state, [] => state
  | state, action :: rest => run (step state action) rest

def initial : State :=
  { phase := .pending
    bound := none
    explicitAllowOnce := false
    effects := [] }

def Safe (state : State) : Prop :=
  state.effects.length ≤ 1 ∧
  ((state.phase = .pending ∨ state.phase = .ready ∨
      state.phase = .available ∨ state.phase = .reserved) →
    state.effects = []) ∧
  (∀ digest ∈ state.effects, state.bound = some digest) ∧
  ((state.phase ≠ .pending ∧ state.phase ≠ .closed) →
    state.explicitAllowOnce = true) ∧
  (state.effects ≠ [] → state.explicitAllowOnce = true)

theorem initial_safe : Safe initial := by
  simp [Safe, initial]

theorem step_safe (state : State) (action : Action)
    (safe : Safe state) : Safe (step state action) := by
  rcases safe with
    ⟨bounded, preEffectFree, effectsBound, postExplicit, effectExplicit⟩
  cases phase : state.phase with
  | pending =>
      have empty : state.effects = [] :=
        preEffectFree (Or.inl phase)
      cases action with
      | resolve resolution digest =>
          cases resolution <;> simp [step, phase, Safe, empty]
      | authorize digest =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
      | reserve =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
      | execute =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
      | abort =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
      | crash =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
      | commit =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
      | retryUnknown =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
  | ready =>
      have empty : state.effects = [] :=
        preEffectFree (Or.inr (Or.inl phase))
      have explicit : state.explicitAllowOnce = true :=
        postExplicit (by simp [phase])
      cases action with
      | authorize digest =>
          by_cases same : state.bound = some digest
          · simp [step, phase, same, Safe, empty, explicit]
          · simp [step, phase, same, Safe, empty, explicit]
      | resolve resolution digest =>
          simpa [step, phase, Safe] using
            And.intro bounded
              (And.intro preEffectFree
                (And.intro effectsBound
                  (And.intro postExplicit effectExplicit)))
      | reserve =>
          simpa [step, phase, Safe] using
            And.intro bounded
              (And.intro preEffectFree
                (And.intro effectsBound
                  (And.intro postExplicit effectExplicit)))
      | execute =>
          simpa [step, phase, Safe] using
            And.intro bounded
              (And.intro preEffectFree
                (And.intro effectsBound
                  (And.intro postExplicit effectExplicit)))
      | abort =>
          simpa [step, phase, Safe] using
            And.intro bounded
              (And.intro preEffectFree
                (And.intro effectsBound
                  (And.intro postExplicit effectExplicit)))
      | crash =>
          simpa [step, phase, Safe] using
            And.intro bounded
              (And.intro preEffectFree
                (And.intro effectsBound
                  (And.intro postExplicit effectExplicit)))
      | commit =>
          simpa [step, phase, Safe] using
            And.intro bounded
              (And.intro preEffectFree
                (And.intro effectsBound
                  (And.intro postExplicit effectExplicit)))
      | retryUnknown =>
          simpa [step, phase, Safe] using
            And.intro bounded
              (And.intro preEffectFree
                (And.intro effectsBound
                  (And.intro postExplicit effectExplicit)))
  | available =>
      have empty : state.effects = [] :=
        preEffectFree (Or.inr (Or.inr (Or.inl phase)))
      have explicit : state.explicitAllowOnce = true :=
        postExplicit (by simp [phase])
      cases action <;>
        simp [step, phase, Safe, empty, explicit, bounded, preEffectFree,
          effectsBound, postExplicit, effectExplicit]
  | reserved =>
      have empty : state.effects = [] :=
        preEffectFree (Or.inr (Or.inr (Or.inr phase)))
      have explicit : state.explicitAllowOnce = true :=
        postExplicit (by simp [phase])
      cases action with
      | execute =>
          cases bound : state.bound <;>
            simp [step, phase, bound, Safe, empty, explicit]
      | abort =>
          simp [step, phase, Safe, empty, explicit]
      | crash =>
          simp [step, phase, Safe, empty, explicit]
      | resolve resolution digest =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
      | authorize digest =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
      | reserve =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
      | commit =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
      | retryUnknown =>
          simp [step, phase, Safe, bounded, preEffectFree, effectsBound,
            postExplicit, effectExplicit]
  | effected =>
      have explicit : state.explicitAllowOnce = true :=
        postExplicit (by simp [phase])
      have rebuilt : Safe state :=
        ⟨bounded, preEffectFree, effectsBound, postExplicit, effectExplicit⟩
      cases action with
      | commit =>
          rw [show step state Action.commit = { state with phase := .committed } by
            simp [step, phase]]
          refine ⟨bounded, ?_, effectsBound, ?_, effectExplicit⟩
          · intro pre
            simp at pre
          · intro _
            exact explicit
      | crash =>
          rw [show step state Action.crash = { state with phase := .unknown } by
            simp [step, phase]]
          refine ⟨bounded, ?_, effectsBound, ?_, effectExplicit⟩
          · intro pre
            simp at pre
          · intro _
            exact explicit
      | resolve resolution digest =>
          simpa [step, phase] using rebuilt
      | authorize digest =>
          simpa [step, phase] using rebuilt
      | reserve =>
          simpa [step, phase] using rebuilt
      | execute =>
          simpa [step, phase] using rebuilt
      | abort =>
          simpa [step, phase] using rebuilt
      | retryUnknown =>
          simpa [step, phase] using rebuilt
  | committed =>
      have rebuilt : Safe state :=
        ⟨bounded, preEffectFree, effectsBound, postExplicit, effectExplicit⟩
      cases action <;> simpa [step, phase] using rebuilt
  | unknown =>
      have rebuilt : Safe state :=
        ⟨bounded, preEffectFree, effectsBound, postExplicit, effectExplicit⟩
      cases action <;> simpa [step, phase] using rebuilt
  | retired =>
      have rebuilt : Safe state :=
        ⟨bounded, preEffectFree, effectsBound, postExplicit, effectExplicit⟩
      cases action <;> simpa [step, phase] using rebuilt
  | closed =>
      have rebuilt : Safe state :=
        ⟨bounded, preEffectFree, effectsBound, postExplicit, effectExplicit⟩
      cases action <;> simpa [step, phase] using rebuilt

theorem run_safe (actions : List Action) {state : State}
    (safe : Safe state) : Safe (run state actions) := by
  induction actions generalizing state with
  | nil => exact safe
  | cons action rest inductionHypothesis =>
      exact inductionHypothesis (step_safe state action safe)

theorem effects_at_most_once (actions : List Action) :
    (run initial actions).effects.length ≤ 1 := by
  exact (run_safe actions initial_safe).1

theorem effects_match_approved_digest (actions : List Action) :
    ∀ digest ∈ (run initial actions).effects,
      (run initial actions).bound = some digest := by
  exact (run_safe actions initial_safe).2.2.1

theorem effects_require_explicit_allow_once (actions : List Action) :
    (run initial actions).effects ≠ [] →
      (run initial actions).explicitAllowOnce = true := by
  exact (run_safe actions initial_safe).2.2.2.2

theorem timeout_has_no_effect (digest : Nat) :
    (run initial
      [.resolve .timeout digest, .authorize digest, .reserve,
       .execute]).effects = [] := by
  rfl

theorem allow_always_has_no_effect (digest : Nat) :
    (run initial
      [.resolve .allowAlways digest, .authorize digest, .reserve,
       .execute]).effects = [] := by
  rfl

theorem mismatch_retires_authority {approved candidate : Nat}
    (different : approved ≠ candidate) :
    (run initial
      [.resolve .allowOnce approved, .authorize candidate, .reserve,
       .execute]).effects = [] := by
  simp [run, step, initial, different]

theorem crash_unknown_does_not_retry (digest : Nat) :
    (run initial
      [.resolve .allowOnce digest, .authorize digest, .reserve,
       .execute, .crash, .retryUnknown, .reserve, .execute]).effects =
      [digest] := by
  simp [run, step, initial]

theorem pre_effect_crash_is_ambiguous (digest : Nat) :
    (run initial
      [.resolve .allowOnce digest, .authorize digest, .reserve,
       .crash]).phase = .unknown ∧
    (run initial
      [.resolve .allowOnce digest, .authorize digest, .reserve,
       .execute, .crash]).phase = .unknown ∧
    (run initial
      [.resolve .allowOnce digest, .authorize digest, .reserve,
       .crash]).effects = [] ∧
    (run initial
      [.resolve .allowOnce digest, .authorize digest, .reserve,
       .execute, .crash]).effects = [digest] := by
  simp [run, step, initial]

end VeriGate.PublishedBoundary
