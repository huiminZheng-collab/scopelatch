import VeriGate.Executable

set_option autoImplicit false

namespace VeriGate

/-!
An implementation-shaped, single-grant method layer.

Unlike the abstract kernel, this state records opaque attempt identifiers,
task/scope metadata, a freshness set, method decisions, and the emitted event
log.  A permit slot contains the attempt that currently owns it, so an older
handle becomes stale after abort and re-reservation.  The abstraction
`ImplState.project` intentionally forgets these implementation details.
-/

inductive Slot (Attempt : Type) where
  | available
  | reserved (attempt : Attempt)
  | effected (attempt : Attempt)
  | unknown (attempt : Attempt)
  | committed (attempt : Attempt)
  | retired (attempt : Attempt)
  deriving DecidableEq, Repr

namespace Slot

@[simp] def phase {Attempt : Type} : Slot Attempt -> Phase
  | .available => .available
  | .reserved _ => .reserved
  | .effected _ => .effected
  | .unknown _ => .unknown
  | .committed _ => .committed
  | .retired _ => .retired

@[simp] theorem phase_ite {Attempt : Type} (condition : Prop)
    [Decidable condition] (yes no : Slot Attempt) :
    (if condition then yes else no).phase =
      if condition then yes.phase else no.phase := by
  by_cases holds : condition <;> simp [holds]

end Slot

structure ImplState (Permit Attempt Scope : Type) where
  slot : Permit -> Slot Attempt
  usedAttempt : Attempt -> Bool
  effects : List Permit
  audit : List Permit
  revoked : Bool
  taskActive : Bool
  grantScope : Scope
  grantEpoch : Nat
  currentEpoch : Nat
  eventLog : List (Action Permit)

namespace ImplState

def initial {Permit Attempt Scope : Type} (scope : Scope) :
    ImplState Permit Attempt Scope where
  slot := fun _ => .available
  usedAttempt := fun _ => false
  effects := []
  audit := []
  revoked := false
  taskActive := true
  grantScope := scope
  grantEpoch := 0
  currentEpoch := 0
  eventLog := []

def setSlot {Permit Attempt Scope : Type} [DecidableEq Permit]
    (s : ImplState Permit Attempt Scope) (permit : Permit)
    (next : Slot Attempt) : ImplState Permit Attempt Scope :=
  { s with slot := fun candidate =>
      if candidate = permit then next else s.slot candidate }

def markAttemptUsed {Permit Attempt Scope : Type} [DecidableEq Attempt]
    (s : ImplState Permit Attempt Scope) (attempt : Attempt) :
    ImplState Permit Attempt Scope :=
  { s with usedAttempt := fun candidate =>
      if candidate = attempt then true else s.usedAttempt candidate }

def project {Permit Attempt Scope : Type}
    (s : ImplState Permit Attempt Scope) : State Permit where
  phase := fun permit => (s.slot permit).phase
  effects := s.effects
  audit := s.audit
  revoked := s.revoked

end ImplState

inductive PublicMethod (Permit Attempt Scope : Type) where
  | reserve
      (permit : Permit)
      (attempt : Attempt)
      (requestScope : Scope)
      (requestEpoch : Nat)
      (actionMatches : Bool)
  | execute (permit : Permit) (attempt : Attempt)
  | abort (permit : Permit) (attempt : Attempt)
  | crash (permit : Permit) (attempt : Attempt)
  | commit (permit : Permit) (attempt : Attempt)
  | resolveCommitted (permit : Permit) (attempt : Attempt)
  | resolveFailed (permit : Permit) (attempt : Attempt)
  | retryUnknown (permit : Permit) (attempt : Attempt)
  | revoke
  | endTask
  | restartTask
  deriving Repr

structure MethodResult (Permit Attempt Scope : Type) where
  allowed : Bool
  state : ImplState Permit Attempt Scope
  emitted : List (Action Permit)

def deny {Permit Attempt Scope : Type}
    (s : ImplState Permit Attempt Scope) :
    MethodResult Permit Attempt Scope where
  allowed := false
  state := s
  emitted := []

def acceptEvent {Permit Attempt Scope : Type}
    (s : ImplState Permit Attempt Scope) (action : Action Permit) :
    MethodResult Permit Attempt Scope where
  allowed := true
  state := { s with eventLog := s.eventLog ++ [action] }
  emitted := [action]

def acceptSilent {Permit Attempt Scope : Type}
    (s : ImplState Permit Attempt Scope) :
    MethodResult Permit Attempt Scope where
  allowed := true
  state := s
  emitted := []

def invoke {Permit Attempt Scope : Type}
    [DecidableEq Permit] [DecidableEq Attempt] [DecidableEq Scope]
    (s : ImplState Permit Attempt Scope) :
    PublicMethod Permit Attempt Scope -> MethodResult Permit Attempt Scope
  | .reserve permit attempt requestScope requestEpoch actionMatches =>
      if s.taskActive = true then
        if s.revoked = false then
          if requestScope = s.grantScope then
            if requestEpoch = s.grantEpoch then
              if s.grantEpoch = s.currentEpoch then
                if actionMatches = true then
                  if s.slot permit = .available then
                    if s.usedAttempt attempt = false then
                      acceptEvent
                        ((s.setSlot permit (.reserved attempt)).markAttemptUsed
                          attempt)
                        (.reserve permit)
                    else deny s
                  else deny s
                else deny s
              else deny s
            else deny s
          else deny s
        else deny s
      else deny s
  | .execute permit attempt =>
      if s.slot permit = .reserved attempt then
        acceptEvent
          { s.setSlot permit (.effected attempt) with
            effects := permit :: s.effects }
          (.execute permit)
      else deny s
  | .abort permit attempt =>
      if s.slot permit = .reserved attempt then
        if s.revoked = false then
          acceptEvent (s.setSlot permit .available) (.abort permit)
        else
          acceptEvent (s.setSlot permit (.retired attempt)) (.abort permit)
      else deny s
  | .crash permit attempt =>
      if s.slot permit = .effected attempt then
        acceptEvent (s.setSlot permit (.unknown attempt)) (.crash permit)
      else deny s
  | .commit permit attempt =>
      if s.slot permit = .effected attempt then
        acceptEvent
          { s.setSlot permit (.committed attempt) with
            audit := permit :: s.audit }
          (.commit permit)
      else deny s
  | .resolveCommitted permit attempt =>
      if s.slot permit = .unknown attempt then
        acceptEvent
          { s.setSlot permit (.committed attempt) with
            audit := permit :: s.audit }
          (.resolveCommitted permit)
      else deny s
  | .resolveFailed permit attempt =>
      if s.slot permit = .unknown attempt then
        acceptEvent (s.setSlot permit (.retired attempt))
          (.resolveFailed permit)
      else deny s
  | .retryUnknown _ _ => deny s
  | .revoke =>
      if s.revoked = false then
        acceptEvent { s with revoked := true } .revoke
      else deny s
  | .endTask =>
      let next := { s with
        taskActive := false
        currentEpoch := s.currentEpoch + 1 }
      if s.revoked = false then
        acceptEvent { next with revoked := true } .revoke
      else acceptSilent next
  | .restartTask =>
      let next := { s with
        taskActive := true
        currentEpoch := s.currentEpoch + 1 }
      if s.revoked = false then
        acceptEvent { next with revoked := true } .revoke
      else acceptSilent next

theorem project_initial {Permit Attempt Scope : Type} (scope : Scope) :
    ImplState.project (ImplState.initial scope :
      ImplState Permit Attempt Scope) = State.initial := by
  rfl

theorem project_setSlot {Permit Attempt Scope : Type} [DecidableEq Permit]
    (s : ImplState Permit Attempt Scope) (permit : Permit)
    (next : Slot Attempt) :
    ImplState.project (s.setSlot permit next) =
      (ImplState.project s).setPhase permit next.phase := by
  unfold ImplState.project ImplState.setSlot State.setPhase
  congr
  funext candidate
  by_cases same : candidate = permit <;> simp [same]

theorem project_markAttemptUsed {Permit Attempt Scope : Type}
    [DecidableEq Attempt]
    (s : ImplState Permit Attempt Scope) (attempt : Attempt) :
    ImplState.project (s.markAttemptUsed attempt) = ImplState.project s := by
  rfl

theorem invoke_refines {Permit Attempt Scope : Type}
    [DecidableEq Permit] [DecidableEq Attempt] [DecidableEq Scope]
    (s : ImplState Permit Attempt Scope)
    (method : PublicMethod Permit Attempt Scope) :
    let result := invoke s method
    run (ImplState.project s) result.emitted =
      some (ImplState.project result.state) := by
  cases method <;>
    simp only [invoke] <;>
    repeat' first | split | simp_all [deny, acceptEvent, acceptSilent, run,
      applyAction, ImplState.project, ImplState.setSlot,
      ImplState.markAttemptUsed, State.setPhase]
  all_goals
    funext candidate
    split <;> simp_all

theorem invoke_eventLog {Permit Attempt Scope : Type}
    [DecidableEq Permit] [DecidableEq Attempt] [DecidableEq Scope]
    (s : ImplState Permit Attempt Scope)
    (method : PublicMethod Permit Attempt Scope) :
    let result := invoke s method
    result.state.eventLog = s.eventLog ++ result.emitted := by
  cases method <;>
    simp only [invoke] <;>
    repeat' first | split | simp_all [deny, acceptEvent, acceptSilent,
      ImplState.setSlot, ImplState.markAttemptUsed]

theorem invoke_emits_at_most_one {Permit Attempt Scope : Type}
    [DecidableEq Permit] [DecidableEq Attempt] [DecidableEq Scope]
    (s : ImplState Permit Attempt Scope)
    (method : PublicMethod Permit Attempt Scope) :
    (invoke s method).emitted.length <= 1 := by
  cases method <;>
    simp only [invoke] <;>
    repeat' first | split | simp_all [deny, acceptEvent, acceptSilent]

theorem denied_stutters {Permit Attempt Scope : Type}
    [DecidableEq Permit] [DecidableEq Attempt] [DecidableEq Scope]
    (s : ImplState Permit Attempt Scope)
    (method : PublicMethod Permit Attempt Scope)
    (denied : (invoke s method).allowed = false) :
    (invoke s method).state = s /\ (invoke s method).emitted = [] := by
  cases method <;>
    simp only [invoke] at denied ⊢ <;>
    repeat' first | split | simp_all [deny, acceptEvent, acceptSilent]

structure HistoryResult (Permit Attempt Scope : Type) where
  state : ImplState Permit Attempt Scope
  emitted : List (Action Permit)
  decisions : List Bool

def runMethods {Permit Attempt Scope : Type}
    [DecidableEq Permit] [DecidableEq Attempt] [DecidableEq Scope] :
    ImplState Permit Attempt Scope ->
      List (PublicMethod Permit Attempt Scope) ->
      HistoryResult Permit Attempt Scope
  | s, [] =>
      { state := s, emitted := [], decisions := [] }
  | s, method :: rest =>
      let first := invoke s method
      let tail := runMethods first.state rest
      { state := tail.state
        emitted := first.emitted ++ tail.emitted
        decisions := first.allowed :: tail.decisions }

theorem runMethods_refines {Permit Attempt Scope : Type}
    [DecidableEq Permit] [DecidableEq Attempt] [DecidableEq Scope]
    (start : ImplState Permit Attempt Scope)
    (methods : List (PublicMethod Permit Attempt Scope)) :
    let result := runMethods start methods
    run (ImplState.project start) result.emitted =
      some (ImplState.project result.state) := by
  induction methods generalizing start with
  | nil => rfl
  | cons method rest ih =>
      simp only [runMethods]
      rw [run_append, invoke_refines]
      exact ih (invoke start method).state

theorem runMethods_eventLog {Permit Attempt Scope : Type}
    [DecidableEq Permit] [DecidableEq Attempt] [DecidableEq Scope]
    (start : ImplState Permit Attempt Scope)
    (methods : List (PublicMethod Permit Attempt Scope)) :
    let result := runMethods start methods
    result.state.eventLog = start.eventLog ++ result.emitted := by
  induction methods generalizing start with
  | nil => simp [runMethods]
  | cons method rest ih =>
      simp only [runMethods]
      rw [ih, invoke_eventLog]
      simp [List.append_assoc]

theorem runMethods_from_initial_reachable {Permit Attempt Scope : Type}
    [DecidableEq Permit] [DecidableEq Attempt] [DecidableEq Scope]
    (scope : Scope)
    (methods : List (PublicMethod Permit Attempt Scope)) :
    Reachable (ImplState.project
      (runMethods (ImplState.initial scope) methods).state) := by
  apply run_from_initial_sound
  simpa [project_initial] using
    runMethods_refines
      (ImplState.initial scope : ImplState Permit Attempt Scope) methods

theorem runMethods_budget_safety {Permit Attempt Scope : Type}
    [DecidableEq Permit] [BEq Permit] [LawfulBEq Permit]
    [DecidableEq Attempt] [DecidableEq Scope]
    (permits : PermitUniverse Permit)
    (scope : Scope)
    (methods : List (PublicMethod Permit Attempt Scope)) :
    (runMethods (ImplState.initial scope) methods).state.effects.length <=
      permits.entries.length := by
  exact budget_safety permits
    (runMethods_from_initial_reachable scope methods)

theorem runMethods_fin_budget_safety {n : Nat} {Attempt Scope : Type}
    [DecidableEq Attempt] [DecidableEq Scope]
    (scope : Scope)
    (methods : List (PublicMethod (Fin n) Attempt Scope)) :
    (runMethods (ImplState.initial scope) methods).state.effects.length <= n :=
  by
    simpa [finUniverse] using
      runMethods_budget_safety (finUniverse n) scope methods

namespace MethodExample

abbrev OnePermit := Fin 1
abbrev TwoAttempts := Fin 2
abbrev Scope := Bool

def permit : OnePermit := 0
def firstAttempt : TwoAttempts := 0
def secondAttempt : TwoAttempts := 1

def staleAttemptHistory : List (PublicMethod OnePermit TwoAttempts Scope) :=
  [ .reserve permit firstAttempt false 0 true
  , .abort permit firstAttempt
  , .reserve permit secondAttempt false 0 true
  , .execute permit firstAttempt
  , .execute permit secondAttempt
  , .commit permit secondAttempt
  ]

def staleAttemptResult : HistoryResult OnePermit TwoAttempts Scope :=
  runMethods (ImplState.initial false) staleAttemptHistory

theorem stale_attempt_is_denied :
    staleAttemptResult.decisions =
      [true, true, true, false, true, true] /\
    staleAttemptResult.emitted =
      [ .reserve permit
      , .abort permit
      , .reserve permit
      , .execute permit
      , .commit permit
      ] /\
    staleAttemptResult.state.effects = [permit] /\
    staleAttemptResult.state.audit = [permit] := by
  decide

theorem stale_attempt_history_budget :
    staleAttemptResult.state.effects.length <= 1 := by
  exact runMethods_fin_budget_safety false staleAttemptHistory

end MethodExample

end VeriGate
