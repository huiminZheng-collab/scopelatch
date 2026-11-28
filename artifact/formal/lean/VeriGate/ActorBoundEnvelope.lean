import VeriGate.AuthenticatedEnvelope

set_option autoImplicit false
set_option linter.unusedSimpArgs false

namespace VeriGate.ActorBoundEnvelope

/-!
This module strengthens the authenticated-envelope model with an actor at the
admission and effect boundaries.  A deterministic symbolic permit carries the
complete approved payload and a slot number.  The repaired transition checks
that the host-authenticated actor equals the approved principal every time the
permit crosses a protected boundary.

The seal and permit tags are symbolic authenticity abstractions.  This is not
a proof of HMAC, host identity, OpenClaw, Python, or secure permit storage.
-/

abbrev Phase := VeriGate.AuthenticatedEnvelope.Phase
abbrev Payload := VeriGate.AuthenticatedEnvelope.Payload
abbrev Envelope := VeriGate.AuthenticatedEnvelope.Envelope
abbrev sealEnvelope := VeriGate.AuthenticatedEnvelope.sealEnvelope

inductive PermitTag where
  | monitorIssue (payload : Payload) (slot : Nat)
  | attackerGuess (guess : Nat)
  deriving Repr, DecidableEq

structure Permit where
  payload : Payload
  slot : Nat
  actor : Nat
  tag : PermitTag
  deriving Repr, DecidableEq

def mintPermit (payload : Payload) (slot : Nat) : Permit :=
  { payload := payload
    slot := slot
    actor := payload.principal
    tag := .monitorIssue payload slot }

structure Effect where
  actor : Nat
  permit : Permit
  deriving Repr, DecidableEq

structure State where
  phase : Phase
  expected : Payload
  approvals : List Payload
  confirmed : Option Payload
  spentChallenges : List Nat
  issued : Nat
  admitted : Nat
  effects : Nat
  admittedSlots : List Nat
  effectLog : List Effect
  deriving Repr, DecidableEq

inductive Action where
  | uiApprove (payload : Payload)
  | deliver (envelope : Envelope)
  | timeout
  | issue (actor digest : Nat)
  | admitCall (actor : Nat) (permit : Permit)
  | effect (actor : Nat) (permit : Permit)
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

def validPermit (state : State) (permit : Permit) : Prop :=
  permit = mintPermit state.expected permit.slot /\
  permit.slot < state.issued

instance validPermitDecidable (state : State) (permit : Permit) :
    Decidable (validPermit state permit) := by
  unfold validPermit
  infer_instance

def effectSlots (state : State) : List Nat :=
  state.effectLog.map (fun event => event.permit.slot)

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
        else state
      else state
  | .timeout =>
      if state.phase = .pending then
        { state with phase := .terminal }
      else state
  | .issue actor digest =>
      if state.phase = .confirmed /\
          actor = state.expected.principal /\
          digest = state.expected.digest /\
          state.issued < state.expected.budget then
        { state with issued := state.issued + 1 }
      else state
  | .admitCall actor permit =>
      if state.phase = .confirmed /\
          actor = state.expected.principal /\
          validPermit state permit /\
          permit.slot ∉ state.admittedSlots /\
          state.admitted < state.issued then
        { state with
            admitted := state.admitted + 1
            admittedSlots := permit.slot :: state.admittedSlots }
      else state
  | .effect actor permit =>
      if state.phase = .confirmed /\
          actor = state.expected.principal /\
          validPermit state permit /\
          permit.slot ∈ state.admittedSlots /\
          permit.slot ∉ effectSlots state /\
          state.effects < state.admitted then
        { state with
            effects := state.effects + 1
            effectLog := { actor := actor, permit := permit } :: state.effectLog }
      else state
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
    effects := 0
    admittedSlots := []
    effectLog := [] }

def Safe (state : State) : Prop :=
  state.effects <= state.admitted /\
  state.admitted <= state.issued /\
  state.issued <= state.expected.budget /\
  state.effectLog.length = state.effects /\
  (∀ event, event ∈ state.effectLog ->
    event.actor = state.expected.principal /\
    event.permit.payload = state.expected /\
    event.permit.actor = state.expected.principal /\
    event.permit.payload.digest = state.expected.digest) /\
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
  cases action <;> simp only [step] <;>
    repeat' first | split | rfl

theorem step_safe (state : State) (action : Action)
    (safe : Safe state) : Safe (step state action) := by
  rcases safe with ⟨effectsAdmitted, admittedIssued, issuedBudget,
    logLength, actorBinding, issuedConfirmed, correspondence⟩
  cases action with
  | uiApprove payload =>
      simp only [step]
      refine ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
        ?_, issuedConfirmed, ?_⟩
      · intro event member
        simpa using actorBinding event member
      · intro confirmedPhase
        have prior := correspondence confirmedPhase
        exact ⟨prior.1, by simp [prior.2.1], prior.2.2⟩
  | deliver envelope =>
      by_cases pending : state.phase = .pending
      · by_cases valid : validEnvelope state envelope
        · rcases valid with ⟨exactSeal, priorApproval, fresh⟩
          rw [show step state (.deliver envelope) =
              { state with
                phase := .confirmed
                confirmed := some state.expected
                spentChallenges :=
                  state.expected.challenge :: state.spentChallenges } by
            simp [step, pending, validEnvelope, exactSeal, priorApproval, fresh]]
          refine ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
            actorBinding, ?_, ?_⟩
          · intro _
            rfl
          · intro _
            exact ⟨rfl, priorApproval, by simp⟩
        · rw [show step state (.deliver envelope) = state by
            simp [step, pending, valid]]
          exact ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
            actorBinding, issuedConfirmed, correspondence⟩
      · rw [show step state (.deliver envelope) = state by
          simp [step, pending]]
        exact ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
          actorBinding, issuedConfirmed, correspondence⟩
  | timeout =>
      by_cases pending : state.phase = .pending
      · have issuedZero : state.issued = 0 := by
          apply Nat.eq_zero_of_not_pos
          intro positive
          have impossible := issuedConfirmed positive
          simp [pending] at impossible
        rw [show step state .timeout = { state with phase := .terminal } by
          simp [step, pending]]
        simp only [Safe]
        refine ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
          actorBinding, ?_, ?_⟩
        · intro positive
          omega
        · intro impossible
          simp at impossible
      · rw [show step state .timeout = state by simp [step, pending]]
        exact ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
          actorBinding, issuedConfirmed, correspondence⟩
  | issue actor digest =>
      by_cases allowed : state.phase = .confirmed /\
          actor = state.expected.principal /\
          digest = state.expected.digest /\
          state.issued < state.expected.budget
      · have bound := correspondence allowed.1
        rw [show step state (.issue actor digest) =
            { state with issued := state.issued + 1 } by
          simp [step, allowed]]
        simp only [Safe]
        refine ⟨effectsAdmitted, by omega, by omega, logLength,
          actorBinding, ?_, ?_⟩
        · intro _
          exact allowed.1
        · intro _
          exact bound
      · rw [show step state (.issue actor digest) = state by
          simp [step, allowed]]
        exact ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
          actorBinding, issuedConfirmed, correspondence⟩
  | admitCall actor permit =>
      by_cases allowed : state.phase = .confirmed /\
          actor = state.expected.principal /\
          validPermit state permit /\
          permit.slot ∉ state.admittedSlots /\
          state.admitted < state.issued
      · have bound := correspondence allowed.1
        rw [show step state (.admitCall actor permit) =
            { state with
              admitted := state.admitted + 1
              admittedSlots := permit.slot :: state.admittedSlots } by
          simp [step, allowed]]
        simp only [Safe]
        refine ⟨by omega, by omega, issuedBudget, logLength,
          actorBinding, ?_, ?_⟩
        · intro _
          exact allowed.1
        · intro _
          exact bound
      · rw [show step state (.admitCall actor permit) = state by
          simp [step, allowed]]
        exact ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
          actorBinding, issuedConfirmed, correspondence⟩
  | effect actor permit =>
      by_cases allowed : state.phase = .confirmed /\
          actor = state.expected.principal /\
          validPermit state permit /\
          permit.slot ∈ state.admittedSlots /\
          permit.slot ∉ effectSlots state /\
          state.effects < state.admitted
      · have allowedCopy := allowed
        rcases allowed with ⟨confirmedPhase, actorMatches, permitValid,
          admittedSlot, unusedSlot, effectsBelow⟩
        rcases permitValid with ⟨permitExact, permitSlot⟩
        have bound := correspondence confirmedPhase
        have permitPayload : permit.payload = state.expected := by
          rw [permitExact]
          rfl
        have permitActor : permit.actor = state.expected.principal := by
          rw [permitExact]
          rfl
        have permitDigest :
            permit.payload.digest = state.expected.digest := by
          rw [permitPayload]
        rw [show step state (.effect actor permit) =
            { state with
              effects := state.effects + 1
              effectLog :=
                { actor := actor, permit := permit } :: state.effectLog } by
          simp [step, allowedCopy]]
        simp only [Safe]
        refine ⟨by omega, admittedIssued, issuedBudget, by simp [logLength],
          ?_, ?_, ?_⟩
        · intro event member
          simp only [List.mem_cons] at member
          rcases member with eventIsNew | oldMember
          · subst event
            exact ⟨actorMatches, permitPayload, permitActor, permitDigest⟩
          · exact actorBinding event oldMember
        · intro _
          exact confirmedPhase
        · intro _
          exact bound
      · rw [show step state (.effect actor permit) = state by
          simp [step, allowed]]
        exact ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
          actorBinding, issuedConfirmed, correspondence⟩
  | restart =>
      exact ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
        actorBinding, issuedConfirmed, correspondence⟩
  | replan =>
      exact ⟨effectsAdmitted, admittedIssued, issuedBudget, logLength,
        actorBinding, issuedConfirmed, correspondence⟩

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
  dsimp
  have safe := run_safe actions (initial_safe expected spent)
  have expectedConstant := run_expected_constant (initial expected spent) actions
  have expectedConstant' :
      (run (initial expected spent) actions).expected = expected := by
    simpa [initial] using expectedConstant
  exact ⟨safe.1, safe.2.1, calc
    (run (initial expected spent) actions).issued <=
        (run (initial expected spent) actions).expected.budget := safe.2.2.1
    _ = expected.budget := by rw [expectedConstant']⟩

theorem effect_actor_matches_approved_principal
    (expected : Payload) (spent : List Nat) (actions : List Action) :
    let finish := run (initial expected spent) actions
    ∀ event, event ∈ finish.effectLog ->
      event.actor = expected.principal /\
      event.permit.payload = expected /\
      event.permit.actor = expected.principal /\
      event.permit.payload.digest = expected.digest := by
  dsimp
  have safe := run_safe actions (initial_safe expected spent)
  have expectedConstant := run_expected_constant (initial expected spent) actions
  have expectedConstant' :
      (run (initial expected spent) actions).expected = expected := by
    simpa [initial] using expectedConstant
  intro event member
  have binding := safe.2.2.2.2.1 event member
  simpa [expectedConstant'] using binding

theorem effect_has_exact_field_ui_approval
    (expected : Payload) (spent : List Nat) (actions : List Action)
    (effected : (run (initial expected spent) actions).effects > 0) :
    let finish := run (initial expected spent) actions
    finish.phase = .confirmed /\
    finish.confirmed = some expected /\
    expected ∈ finish.approvals /\
    expected.challenge ∈ finish.spentChallenges := by
  dsimp
  have safe := run_safe actions (initial_safe expected spent)
  have effectsAdmitted := safe.1
  have admittedIssued := safe.2.1
  have issuedPositive :
      (run (initial expected spent) actions).issued > 0 := by
    omega
  have confirmed := safe.2.2.2.2.2.1 issuedPositive
  have binding := safe.2.2.2.2.2.2 confirmed
  have expectedConstant := run_expected_constant (initial expected spent) actions
  have expectedConstant' :
      (run (initial expected spent) actions).expected = expected := by
    simpa [initial] using expectedConstant
  rw [expectedConstant'] at binding
  exact ⟨confirmed, binding.1, binding.2.1, binding.2.2⟩

/-!
Unsafe ablation: admission and effect still require a valid monitor-minted
permit, but they omit the actual-actor comparison.  A permit approved for
principal A can then be consumed by principal B without violating the numeric
budget chain.
-/

def unsafeStep (state : State) (action : Action) : State :=
  match action with
  | .admitCall _ permit =>
      if state.phase = .confirmed /\
          validPermit state permit /\
          permit.slot ∉ state.admittedSlots /\
          state.admitted < state.issued then
        { state with
            admitted := state.admitted + 1
            admittedSlots := permit.slot :: state.admittedSlots }
      else state
  | .effect actor permit =>
      if state.phase = .confirmed /\
          validPermit state permit /\
          permit.slot ∈ state.admittedSlots /\
          permit.slot ∉ effectSlots state /\
          state.effects < state.admitted then
        { state with
            effects := state.effects + 1
            effectLog := { actor := actor, permit := permit } :: state.effectLog }
      else state
  | other => step state other

def unsafeRun : State -> List Action -> State
  | state, [] => state
  | state, action :: rest => unsafeRun (unsafeStep state action) rest

namespace UnsafeActorExample

def approvedPrincipal : Nat := 1
def colludingPrincipal : Nat := 2

def payload : Payload :=
  { principal := approvedPrincipal
    session := 10
    request := 11
    digest := 12
    budget := 1
    challenge := 13 }

def permit : Permit := mintPermit payload 0

def trace : List Action :=
  [ .uiApprove payload
  , .deliver (sealEnvelope payload)
  , .issue approvedPrincipal payload.digest
  , .admitCall colludingPrincipal permit
  , .effect colludingPrincipal permit
  ]

def finish : State := unsafeRun (initial payload) trace

theorem actor_check_removal_allows_cross_principal_effect :
    finish.effects = 1 /\
    finish.effects <= finish.admitted /\
    finish.admitted <= finish.issued /\
    finish.issued <= payload.budget /\
    finish.effectLog =
      [{ actor := colludingPrincipal, permit := permit }] /\
    colludingPrincipal ≠ approvedPrincipal := by
  decide

end UnsafeActorExample

end VeriGate.ActorBoundEnvelope
