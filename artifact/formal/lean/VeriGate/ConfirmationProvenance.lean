import VeriGate.ApprovalResolution

set_option autoImplicit false
set_option linter.unusedSimpArgs false

namespace VeriGate.ConfirmationProvenance

/-!
This module models the authority boundary immediately before receipt issuance.
An authenticated `allowOnce` response can confirm one pending broker request.
Every other response closes it, and neither a late unauthenticated allow,
restart, replan, nor a later response can revive a terminal request.

The stable confirmation identity and digest then govern three counters:
issued permits, admitted calls, and external effects.  Their invariant is the
CapLease-style chain `N_effect <= N_admit <= N_issue <= budget`.  This is a
protocol theorem; authentication, persistence, and the OpenClaw runtime remain
assumptions outside this functional model.
-/

abbrev Resolution := VeriGate.ApprovalResolution.Resolution

inductive Phase where
  | pending
  | confirmed
  | terminal
  deriving Repr, DecidableEq

structure State where
  phase : Phase
  event : Option Nat
  digest : Option Nat
  budget : Nat
  issued : Nat
  admitted : Nat
  effects : Nat
  deriving Repr, DecidableEq

inductive Action where
  | resolve (resolution : Resolution) (event digest : Nat)
  | lateAllow (event digest : Nat)
  | issue (event digest : Nat)
  | accept
  | effect
  | restart
  | replan
  deriving Repr, DecidableEq

def step (state : State) (action : Action) : State :=
  match state.phase, action with
  | .pending, .resolve .allowOnce event digest =>
      { state with
          phase := .confirmed
          event := some event
          digest := some digest }
  | .pending, .resolve _ _ _ =>
      { state with phase := .terminal }
  | .confirmed, .issue event digest =>
      if state.event = some event /\ state.digest = some digest /\
          state.issued < state.budget then
        { state with issued := state.issued + 1 }
      else
        state
  | .confirmed, .accept =>
      if state.admitted < state.issued then
        { state with admitted := state.admitted + 1 }
      else
        state
  | .confirmed, .effect =>
      if state.effects < state.admitted then
        { state with effects := state.effects + 1 }
      else
        state
  | _, _ => state

def run : State -> List Action -> State
  | state, [] => state
  | state, action :: rest => run (step state action) rest

def initial (budget : Nat) : State :=
  { phase := .pending
    event := none
    digest := none
    budget := budget
    issued := 0
    admitted := 0
    effects := 0 }

def Safe (state : State) : Prop :=
  state.effects <= state.admitted /\
  state.admitted <= state.issued /\
  state.issued <= state.budget /\
  (state.issued > 0 -> state.phase = .confirmed) /\
  (state.phase = .confirmed ->
    state.event.isSome = true /\ state.digest.isSome = true)

theorem initial_safe (budget : Nat) : Safe (initial budget) := by
  simp [Safe, initial]

theorem step_safe (state : State) (action : Action)
    (safe : Safe state) : Safe (step state action) := by
  rcases safe with ⟨effectsAdmitted, admittedIssued, issuedBudget,
    issuedConfirmed, binding⟩
  cases phase : state.phase with
  | pending =>
      have issuedZero : state.issued = 0 := by
        apply Nat.eq_zero_of_not_pos
        intro positive
        have impossible := issuedConfirmed positive
        simp [phase] at impossible
      have admittedZero : state.admitted = 0 := by omega
      have effectsZero : state.effects = 0 := by omega
      cases action with
      | resolve resolution event digest =>
          cases resolution <;>
            simp [step, phase, Safe, issuedZero, admittedZero, effectsZero]
      | lateAllow event digest =>
          simp [step, phase, Safe, effectsAdmitted, admittedIssued,
            issuedBudget, issuedConfirmed, binding, issuedZero,
            admittedZero, effectsZero]
      | issue event digest =>
          simp [step, phase, Safe, effectsAdmitted, admittedIssued,
            issuedBudget, issuedConfirmed, binding, issuedZero,
            admittedZero, effectsZero]
      | accept =>
          simp [step, phase, Safe, effectsAdmitted, admittedIssued,
            issuedBudget, issuedConfirmed, binding, issuedZero,
            admittedZero, effectsZero]
      | effect =>
          simp [step, phase, Safe, effectsAdmitted, admittedIssued,
            issuedBudget, issuedConfirmed, binding, issuedZero,
            admittedZero, effectsZero]
      | restart =>
          simp [step, phase, Safe, effectsAdmitted, admittedIssued,
            issuedBudget, issuedConfirmed, binding, issuedZero,
            admittedZero, effectsZero]
      | replan =>
          simp [step, phase, Safe, effectsAdmitted, admittedIssued,
            issuedBudget, issuedConfirmed, binding, issuedZero,
            admittedZero, effectsZero]
  | confirmed =>
      have confirmed : state.phase = .confirmed := phase
      have bound := binding confirmed
      cases action with
      | issue event digest =>
          by_cases allowed :
              state.event = some event /\ state.digest = some digest /\
                state.issued < state.budget
          · simp [step, phase, allowed, Safe, bound]
            omega
          · simpa [step, phase, allowed, Safe] using
              And.intro effectsAdmitted
                (And.intro admittedIssued
                  (And.intro issuedBudget
                    (And.intro issuedConfirmed binding)))
      | accept =>
          by_cases allowed : state.admitted < state.issued
          · simp [step, phase, allowed, Safe, bound]
            omega
          · simpa [step, phase, allowed, Safe] using
              And.intro effectsAdmitted
                (And.intro admittedIssued
                  (And.intro issuedBudget
                    (And.intro issuedConfirmed binding)))
      | effect =>
          by_cases allowed : state.effects < state.admitted
          · simp [step, phase, allowed, Safe, bound]
            omega
          · simpa [step, phase, allowed, Safe] using
              And.intro effectsAdmitted
                (And.intro admittedIssued
                  (And.intro issuedBudget
                    (And.intro issuedConfirmed binding)))
      | resolve resolution event digest =>
          simpa [step, phase, Safe] using
            And.intro effectsAdmitted
              (And.intro admittedIssued
                (And.intro issuedBudget
                  (And.intro issuedConfirmed binding)))
      | lateAllow event digest =>
          simpa [step, phase, Safe] using
            And.intro effectsAdmitted
              (And.intro admittedIssued
                (And.intro issuedBudget
                  (And.intro issuedConfirmed binding)))
      | restart =>
          simpa [step, phase, Safe] using
            And.intro effectsAdmitted
              (And.intro admittedIssued
                (And.intro issuedBudget
                  (And.intro issuedConfirmed binding)))
      | replan =>
          simpa [step, phase, Safe] using
            And.intro effectsAdmitted
              (And.intro admittedIssued
                (And.intro issuedBudget
                  (And.intro issuedConfirmed binding)))
  | terminal =>
      have rebuilt : Safe state :=
        ⟨effectsAdmitted, admittedIssued, issuedBudget,
          issuedConfirmed, binding⟩
      cases action <;> simpa [step, phase] using rebuilt

theorem run_safe (actions : List Action) {state : State}
    (safe : Safe state) : Safe (run state actions) := by
  induction actions generalizing state with
  | nil => exact safe
  | cons action rest inductionHypothesis =>
      exact inductionHypothesis (step_safe state action safe)

theorem step_budget_constant (state : State) (action : Action) :
    (step state action).budget = state.budget := by
  rcases state with ⟨phase, event, digest, budget, issued, admitted, effects⟩
  cases phase with
  | pending =>
      cases action with
      | resolve resolution responseEvent responseDigest =>
          cases resolution <;> rfl
      | lateAllow responseEvent responseDigest => rfl
      | issue responseEvent responseDigest => rfl
      | accept => rfl
      | effect => rfl
      | restart => rfl
      | replan => rfl
  | confirmed =>
      cases action with
      | issue responseEvent responseDigest =>
          simp only [step]
          split <;> rfl
      | accept =>
          simp only [step]
          split <;> rfl
      | effect =>
          simp only [step]
          split <;> rfl
      | resolve resolution responseEvent responseDigest => rfl
      | lateAllow responseEvent responseDigest => rfl
      | restart => rfl
      | replan => rfl
  | terminal =>
      cases action <;> rfl

theorem run_budget_constant (state : State) (actions : List Action) :
    (run state actions).budget = state.budget := by
  induction actions generalizing state with
  | nil => rfl
  | cons action rest inductionHypothesis =>
      rw [run, inductionHypothesis, step_budget_constant]

theorem full_budget_chain (budget : Nat) (actions : List Action) :
    let finish := run (initial budget) actions
    finish.effects <= finish.admitted /\
      finish.admitted <= finish.issued /\
      finish.issued <= budget := by
  have safe := run_safe actions (initial_safe budget)
  have preserved := run_budget_constant (initial budget) actions
  have preserved' : (run (initial budget) actions).budget = budget := by
    simpa [initial] using preserved
  exact ⟨safe.1, safe.2.1, calc
    (run (initial budget) actions).issued <=
        (run (initial budget) actions).budget := safe.2.2.1
    _ = budget := preserved'⟩

def authorityCapacity (state : State) : Nat :=
  if state.phase = .confirmed then state.budget - state.issued else 0

def isAuthenticatedConfirmation : Action -> Bool
  | .resolve .allowOnce _ _ => true
  | _ => false

theorem capacity_nonincreasing_without_confirmation
    (state : State) (action : Action)
    (notConfirmation : isAuthenticatedConfirmation action = false) :
    authorityCapacity (step state action) <= authorityCapacity state := by
  rcases state with ⟨phase, boundEvent, boundDigest, budget, issued,
    admitted, effects⟩
  cases phase with
  | pending =>
      cases action with
      | resolve resolution event digest =>
          cases resolution <;>
            simp [isAuthenticatedConfirmation, authorityCapacity, step] at *
      | lateAllow event digest =>
          simp [isAuthenticatedConfirmation, authorityCapacity, step]
      | issue event digest =>
          simp [isAuthenticatedConfirmation, authorityCapacity, step]
      | accept =>
          simp [isAuthenticatedConfirmation, authorityCapacity, step]
      | effect =>
          simp [isAuthenticatedConfirmation, authorityCapacity, step]
      | restart =>
          simp [isAuthenticatedConfirmation, authorityCapacity, step]
      | replan =>
          simp [isAuthenticatedConfirmation, authorityCapacity, step]
  | confirmed =>
      cases action with
      | issue event digest =>
          simp only [step]
          split
          · simp [authorityCapacity]
            omega
          · simp [authorityCapacity]
      | accept =>
          simp only [step]
          split <;> simp [authorityCapacity]
      | effect =>
          simp only [step]
          split <;> simp [authorityCapacity]
      | resolve resolution event digest =>
          simp [authorityCapacity, step]
      | lateAllow event digest =>
          simp [authorityCapacity, step]
      | restart =>
          simp [authorityCapacity, step]
      | replan =>
          simp [authorityCapacity, step]
  | terminal =>
      cases action <;> simp [authorityCapacity, step]

theorem terminal_step_stutters (state : State)
    (terminal : state.phase = .terminal) (action : Action) :
    step state action = state := by
  cases action <;> simp [step, terminal]

theorem terminal_nonrevival (state : State)
    (terminal : state.phase = .terminal) (actions : List Action) :
    run state actions = state := by
  induction actions with
  | nil => rfl
  | cons action rest inductionHypothesis =>
      simp [run, terminal_step_stutters state terminal action,
        inductionHypothesis]

theorem timeout_then_late_allow_has_no_authority
    (budget event digest : Nat) :
    run (initial budget)
      [.resolve .timeout event digest,
       .lateAllow event digest,
       .resolve .allowOnce event digest,
       .issue event digest, .accept, .effect] =
      { initial budget with phase := .terminal } := by
  rfl

theorem restart_and_replan_cannot_confirm
    (budget event digest : Nat) :
    (run (initial budget)
      [.restart, .replan, .lateAllow event digest]).phase = .pending := by
  rfl

theorem two_budget_rejects_third_issue (event digest : Nat) :
    let finish := run (initial 2)
      [.resolve .allowOnce event digest,
       .issue event digest, .issue event digest, .issue event digest]
    finish.issued = 2 /\ authorityCapacity finish = 0 := by
  simp [run, step, initial, authorityCapacity]

end VeriGate.ConfirmationProvenance
