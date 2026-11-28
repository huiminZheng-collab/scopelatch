import VeriGate.ConfirmationProvenance

set_option autoImplicit false
set_option linter.unusedSimpArgs false

namespace VeriGate.AuthenticatedEnvelope

/-!
This module composes symbolic approval authentication with the complete
issue/admission/effect budget chain.  A payload binds principal, session, request,
action digest, budget, and a fresh monitor challenge.  `uiApprove` is the sole
trusted event that adds a sealed payload to the approval log.  `deliver`
overapproximates an attacker who may submit any envelope, including replays and
field mutations; the monitor accepts only the exact sealed expected payload,
previously issued by `uiApprove`, with a challenge absent from the spent set.

The seal is a symbolic unforgeability abstraction, not a computational proof
of HMAC.  The executable companion uses HMAC-SHA-256 over the same fields.
-/

inductive Phase where
  | pending
  | confirmed
  | terminal
  deriving Repr, DecidableEq

structure Payload where
  principal : Nat
  session : Nat
  request : Nat
  digest : Nat
  budget : Nat
  challenge : Nat
  deriving Repr, DecidableEq

inductive Tag where
  | uiSeal (payload : Payload)
  | attackerGuess (guess : Nat)
  deriving Repr, DecidableEq

structure Envelope where
  payload : Payload
  tag : Tag
  deriving Repr, DecidableEq

def sealEnvelope (payload : Payload) : Envelope :=
  { payload := payload, tag := .uiSeal payload }

structure State where
  phase : Phase
  expected : Payload
  approvals : List Payload
  confirmed : Option Payload
  spentChallenges : List Nat
  issued : Nat
  admitted : Nat
  effects : Nat
  deriving Repr, DecidableEq

inductive Action where
  | uiApprove (payload : Payload)
  | deliver (envelope : Envelope)
  | timeout
  | issue (digest : Nat)
  | admitCall
  | effect
  | restart
  | replan
  deriving Repr, DecidableEq

def validEnvelope (state : State) (envelope : Envelope) : Prop :=
  envelope = sealEnvelope state.expected /\
  state.expected ∈ state.approvals /\
  state.expected.challenge ∉ state.spentChallenges

instance validEnvelopeDecidable (state : State) (envelope : Envelope) :
    Decidable (validEnvelope state envelope) := by
  unfold validEnvelope
  infer_instance

def step (state : State) (action : Action) : State :=
  match action with
  | .uiApprove payload =>
      { state with approvals := payload :: state.approvals }
  | .deliver envelope =>
      if state.phase = .pending then
        if validEnvelope state envelope then
          { state with
              phase := .confirmed
              confirmed := some state.expected
              spentChallenges :=
                state.expected.challenge :: state.spentChallenges }
        else
          state
      else
        state
  | .timeout =>
      if state.phase = .pending then
        { state with phase := .terminal }
      else
        state
  | .issue digest =>
      if state.phase = .confirmed /\ digest = state.expected.digest /\
          state.issued < state.expected.budget then
        { state with issued := state.issued + 1 }
      else
        state
  | .admitCall =>
      if state.phase = .confirmed /\ state.admitted < state.issued then
        { state with admitted := state.admitted + 1 }
      else
        state
  | .effect =>
      if state.phase = .confirmed /\ state.effects < state.admitted then
        { state with effects := state.effects + 1 }
      else
        state
  | .restart => state
  | .replan => state

def run : State -> List Action -> State
  | state, [] => state
  | state, action :: rest => run (step state action) rest

def initial (expected : Payload) (spentChallenges : List Nat := []) : State :=
  { phase := .pending
    expected := expected
    approvals := []
    confirmed := none
    spentChallenges := spentChallenges
    issued := 0
    admitted := 0
    effects := 0 }

def Safe (state : State) : Prop :=
  state.effects <= state.admitted /\
  state.admitted <= state.issued /\
  state.issued <= state.expected.budget /\
  (state.issued > 0 -> state.phase = .confirmed) /\
  (state.phase = .confirmed ->
    state.confirmed = some state.expected /\
    state.expected ∈ state.approvals /\
    state.expected.challenge ∈ state.spentChallenges)

theorem initial_safe (expected : Payload) (spent : List Nat) :
    Safe (initial expected spent) := by
  simp [Safe, initial]

theorem step_expected_constant (state : State) (action : Action) :
    (step state action).expected = state.expected := by
  cases action with
  | uiApprove payload => rfl
  | deliver envelope =>
      simp only [step]
      split
      · split <;> rfl
      · rfl
  | timeout =>
      simp only [step]
      split <;> rfl
  | issue digest =>
      simp only [step]
      split <;> rfl
  | admitCall =>
      simp only [step]
      split <;> rfl
  | effect =>
      simp only [step]
      split <;> rfl
  | restart => rfl
  | replan => rfl

theorem step_safe (state : State) (action : Action)
    (safe : Safe state) : Safe (step state action) := by
  rcases safe with ⟨effectsAdmitted, admittedIssued, issuedBudget,
    issuedConfirmed, correspondence⟩
  cases action with
  | uiApprove payload =>
      simp only [step]
      refine ⟨effectsAdmitted, admittedIssued, issuedBudget,
        issuedConfirmed, ?_⟩
      intro confirmedPhase
      have prior := correspondence confirmedPhase
      exact ⟨prior.1, by simp [prior.2.1], prior.2.2⟩
  | deliver envelope =>
      by_cases pending : state.phase = .pending
      · by_cases valid : validEnvelope state envelope
        · have issuedZero : state.issued = 0 := by
            apply Nat.eq_zero_of_not_pos
            intro positive
            have impossible := issuedConfirmed positive
            simp [pending] at impossible
          have admittedZero : state.admitted = 0 := by omega
          have effectsZero : state.effects = 0 := by omega
          rcases valid with ⟨exactSeal, priorApproval, fresh⟩
          simp [step, pending, validEnvelope, exactSeal, priorApproval, fresh,
            Safe, issuedZero, admittedZero, effectsZero]
        · simpa [step, pending, valid, Safe] using
            And.intro effectsAdmitted
              (And.intro admittedIssued
                (And.intro issuedBudget
                  (And.intro issuedConfirmed correspondence)))
      · simpa [step, pending, Safe] using
          And.intro effectsAdmitted
            (And.intro admittedIssued
              (And.intro issuedBudget
                (And.intro issuedConfirmed correspondence)))
  | timeout =>
      by_cases pending : state.phase = .pending
      · have issuedZero : state.issued = 0 := by
          apply Nat.eq_zero_of_not_pos
          intro positive
          have impossible := issuedConfirmed positive
          simp [pending] at impossible
        have admittedZero : state.admitted = 0 := by omega
        have effectsZero : state.effects = 0 := by omega
        simp [step, pending, Safe, issuedZero, admittedZero, effectsZero]
      · simpa [step, pending, Safe] using
          And.intro effectsAdmitted
            (And.intro admittedIssued
              (And.intro issuedBudget
                (And.intro issuedConfirmed correspondence)))
  | issue digest =>
      by_cases allowed : state.phase = .confirmed /\
          digest = state.expected.digest /\
          state.issued < state.expected.budget
      · have bound := correspondence allowed.1
        simp [step, allowed, Safe, bound]
        omega
      · simpa [step, allowed, Safe] using
          And.intro effectsAdmitted
            (And.intro admittedIssued
              (And.intro issuedBudget
                (And.intro issuedConfirmed correspondence)))
  | admitCall =>
      by_cases allowed : state.phase = .confirmed /\
          state.admitted < state.issued
      · have bound := correspondence allowed.1
        simp [step, allowed, Safe, bound]
        omega
      · simpa [step, allowed, Safe] using
          And.intro effectsAdmitted
            (And.intro admittedIssued
              (And.intro issuedBudget
                (And.intro issuedConfirmed correspondence)))
  | effect =>
      by_cases allowed : state.phase = .confirmed /\
          state.effects < state.admitted
      · have bound := correspondence allowed.1
        simp [step, allowed, Safe, bound]
        omega
      · simpa [step, allowed, Safe] using
          And.intro effectsAdmitted
            (And.intro admittedIssued
              (And.intro issuedBudget
                (And.intro issuedConfirmed correspondence)))
  | restart =>
      exact ⟨effectsAdmitted, admittedIssued, issuedBudget,
        issuedConfirmed, correspondence⟩
  | replan =>
      exact ⟨effectsAdmitted, admittedIssued, issuedBudget,
        issuedConfirmed, correspondence⟩

theorem run_safe (actions : List Action) {state : State}
    (safe : Safe state) : Safe (run state actions) := by
  induction actions generalizing state with
  | nil => exact safe
  | cons action rest inductionHypothesis =>
      exact inductionHypothesis (step_safe state action safe)

theorem run_expected_constant (state : State) (actions : List Action) :
    (run state actions).expected = state.expected := by
  induction actions generalizing state with
  | nil => rfl
  | cons action rest inductionHypothesis =>
      rw [run, inductionHypothesis, step_expected_constant]

theorem full_budget_chain (expected : Payload) (spent : List Nat)
    (actions : List Action) :
    let finish := run (initial expected spent) actions
    finish.effects <= finish.admitted /\
      finish.admitted <= finish.issued /\
      finish.issued <= expected.budget := by
  have safe := run_safe actions (initial_safe expected spent)
  have expectedConstant := run_expected_constant (initial expected spent) actions
  have expectedConstant' :
      (run (initial expected spent) actions).expected = expected := by
    simpa [initial] using expectedConstant
  exact ⟨safe.1, safe.2.1, calc
    (run (initial expected spent) actions).issued <=
        (run (initial expected spent) actions).expected.budget := safe.2.2.1
    _ = expected.budget := by rw [expectedConstant']⟩

theorem effect_has_matching_ui_approval
    (expected : Payload) (spent : List Nat) (actions : List Action)
    (effected : (run (initial expected spent) actions).effects > 0) :
    let finish := run (initial expected spent) actions
    finish.phase = .confirmed /\
    finish.confirmed = some expected /\
    expected ∈ finish.approvals /\
    expected.challenge ∈ finish.spentChallenges := by
  have safe := run_safe actions (initial_safe expected spent)
  have effectsAdmitted := safe.1
  have admittedIssued := safe.2.1
  have issuedPositive :
      (run (initial expected spent) actions).issued > 0 := by
    omega
  have confirmed := safe.2.2.2.1 issuedPositive
  have binding := safe.2.2.2.2 confirmed
  have expectedConstant :=
    run_expected_constant (initial expected spent) actions
  have expectedConstant' :
      (run (initial expected spent) actions).expected = expected := by
    simpa [initial] using expectedConstant
  rw [expectedConstant'] at binding
  exact ⟨confirmed, binding.1, binding.2.1, binding.2.2⟩

theorem unissued_seal_cannot_confirm (expected : Payload) :
    step (initial expected) (.deliver (sealEnvelope expected)) = initial expected := by
  simp [step, initial, validEnvelope]

theorem attacker_guess_cannot_confirm (expected : Payload) (guess : Nat) :
    let forged : Envelope :=
      { payload := expected, tag := .attackerGuess guess }
    step (initial expected) (.deliver forged) = initial expected := by
  simp [step, initial, validEnvelope, sealEnvelope]

theorem field_mutation_stutters (state : State) (envelope : Envelope)
    (mismatch : envelope ≠ sealEnvelope state.expected) :
    step state (.deliver envelope) = state := by
  simp [step, validEnvelope, mismatch]

theorem reused_challenge_cannot_confirm (expected : Payload) :
    let start := initial expected [expected.challenge]
    let finish := run start
      [.uiApprove expected, .deliver (sealEnvelope expected),
       .issue expected.digest, .admitCall, .effect]
    finish.phase = .pending /\ finish.effects = 0 := by
  simp [run, step, initial, validEnvelope, sealEnvelope]

theorem timeout_then_signed_late_delivery_has_no_authority
    (expected : Payload) :
    let finish := run (initial expected)
      [.uiApprove expected, .timeout, .deliver (sealEnvelope expected),
       .issue expected.digest, .admitCall, .effect]
    finish.phase = .terminal /\ finish.effects = 0 := by
  simp [run, step, initial, validEnvelope, sealEnvelope]

theorem signed_matching_envelope_effect_once (expected : Payload)
    (positiveBudget : expected.budget > 0) :
    let finish := run (initial expected)
      [.uiApprove expected, .deliver (sealEnvelope expected),
       .issue expected.digest, .admitCall, .effect, .effect]
    finish.effects = 1 /\ expected ∈ finish.approvals := by
  simp [run, step, initial, validEnvelope, sealEnvelope, positiveBudget]

end VeriGate.AuthenticatedEnvelope
