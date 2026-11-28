/-
Copyright (c) 2026 VeriGate contributors.
Released under the MIT license.

An abstract pathname is mutable: checking that it names an approved object does
not keep it from being rebound before use.  A stable handle instead remembers
the approved object independently of later pathname changes.  This model does
not claim that Python or Windows provides such a handle to the prototype; it
records the condition a production executor must satisfy.
-/

namespace VeriGate.PathBinding

structure NameState (Object : Type) where
  current : Object
  checked : Bool
  effects : List Object
  deriving Repr, DecidableEq

inductive NameAction (Object : Type) where
  | verify (approved : Object)
  | replace (replacement : Object)
  | usePath
  deriving Repr

def nameStep {Object : Type} [DecidableEq Object]
    (state : NameState Object) (action : NameAction Object) :
    NameState Object :=
  match action with
  | .verify approved =>
      { state with checked := decide (state.current = approved) }
  | .replace replacement =>
      { state with current := replacement }
  | .usePath =>
      if state.checked then
        { state with effects := state.current :: state.effects }
      else
        state

def runNames {Object : Type} [DecidableEq Object] :
    NameState Object -> List (NameAction Object) -> NameState Object
  | state, [] => state
  | state, action :: rest => runNames (nameStep state action) rest

inductive ExampleObject where
  | approved
  | replacement
  deriving DecidableEq, Repr

theorem pathname_check_has_toctou_counterexample :
    runNames
      ({ current := ExampleObject.approved,
         checked := false,
         effects := [] } : NameState ExampleObject)
      [ .verify .approved, .replace .replacement, .usePath ] =
      { current := ExampleObject.replacement,
        checked := true,
        effects := [ExampleObject.replacement] } := by
  decide

def verifierAllows {Object : Type} [DecidableEq Object]
    (approved current : Object) : Bool :=
  decide (approved = current)

theorem changed_object_is_denied {Object : Type} [DecidableEq Object]
    {approved current : Object} (changed : approved ≠ current) :
    verifierAllows approved current = false := by
  simp [verifierAllows, changed]

structure HandleState (Object : Type) where
  pathname : Object
  handle : Object
  effects : List Object
  deriving Repr

inductive HandleAction (Object : Type) where
  | replaceName (replacement : Object)
  | useHandle
  deriving Repr

def handleStep {Object : Type}
    (state : HandleState Object) (action : HandleAction Object) :
    HandleState Object :=
  match action with
  | .replaceName replacement =>
      { state with pathname := replacement }
  | .useHandle =>
      { state with effects := state.handle :: state.effects }

def runHandles {Object : Type} :
    HandleState Object -> List (HandleAction Object) -> HandleState Object
  | state, [] => state
  | state, action :: rest => runHandles (handleStep state action) rest

def HandleSafe {Object : Type} (approved : Object)
    (state : HandleState Object) : Prop :=
  state.handle = approved ∧ ∀ object ∈ state.effects, object = approved

theorem handleStep_safe {Object : Type} {approved : Object}
    {state : HandleState Object} (action : HandleAction Object)
    (safe : HandleSafe approved state) :
    HandleSafe approved (handleStep state action) := by
  rcases safe with ⟨handleApproved, effectsApproved⟩
  cases action with
  | replaceName replacement =>
      exact ⟨handleApproved, effectsApproved⟩
  | useHandle =>
      constructor
      · exact handleApproved
      · intro object membership
        simp only [handleStep, List.mem_cons] at membership
        rcases membership with head | tail
        · simpa [head] using handleApproved
        · exact effectsApproved object tail

theorem runHandles_safe {Object : Type} {approved : Object}
    (actions : List (HandleAction Object)) {state : HandleState Object}
    (safe : HandleSafe approved state) :
    HandleSafe approved (runHandles state actions) := by
  induction actions generalizing state with
  | nil =>
      exact safe
  | cons action rest inductionHypothesis =>
      exact inductionHypothesis (handleStep_safe action safe)

def initialHandleState {Object : Type} (approved : Object) :
    HandleState Object :=
  { pathname := approved, handle := approved, effects := [] }

theorem stable_handle_uses_only_approved {Object : Type}
    (approved : Object) (actions : List (HandleAction Object)) :
    ∀ object ∈ (runHandles (initialHandleState approved) actions).effects,
      object = approved := by
  have initiallySafe : HandleSafe approved (initialHandleState approved) := by
    simp [HandleSafe, initialHandleState]
  exact (runHandles_safe actions initiallySafe).2

/- The cooperating executor adds the implementation's one-shot lifecycle:
an open handle may dispatch once, while consumed and closed handles stutter. -/

inductive ExecutorPhase where
  | available
  | consumed
  | closed
  deriving Repr, DecidableEq

structure ExecutorState (Object : Type) where
  pathname : Object
  handle : Object
  phase : ExecutorPhase
  effects : List Object
  deriving Repr

inductive ExecutorAction (Object : Type) where
  | replaceName (replacement : Object)
  | close
  | dispatch
  deriving Repr

def executorStep {Object : Type}
    (state : ExecutorState Object) (action : ExecutorAction Object) :
    ExecutorState Object :=
  match action with
  | .replaceName replacement =>
      { state with pathname := replacement }
  | .close =>
      { state with phase := .closed }
  | .dispatch =>
      match state.phase with
      | .available =>
          { state with
              phase := .consumed
              effects := state.handle :: state.effects }
      | .consumed | .closed => state

def runExecutor {Object : Type} :
    ExecutorState Object -> List (ExecutorAction Object) ->
      ExecutorState Object
  | state, [] => state
  | state, action :: rest => runExecutor (executorStep state action) rest

def ExecutorObjectSafe {Object : Type} (approved : Object)
    (state : ExecutorState Object) : Prop :=
  state.handle = approved ∧
    ∀ object ∈ state.effects, object = approved

def ExecutorBounded {Object : Type} (state : ExecutorState Object) : Prop :=
  state.effects.length ≤ 1 ∧
    (state.phase = .available → state.effects = [])

theorem executorStep_objectSafe {Object : Type} {approved : Object}
    {state : ExecutorState Object} (action : ExecutorAction Object)
    (safe : ExecutorObjectSafe approved state) :
    ExecutorObjectSafe approved (executorStep state action) := by
  rcases safe with ⟨handleApproved, effectsApproved⟩
  cases action with
  | replaceName replacement =>
      exact ⟨handleApproved, effectsApproved⟩
  | close =>
      exact ⟨handleApproved, effectsApproved⟩
  | dispatch =>
      cases phase : state.phase with
      | available =>
          constructor
          · simpa [executorStep, phase] using handleApproved
          · intro object membership
            simp only [executorStep, phase, List.mem_cons] at membership
            rcases membership with head | tail
            · simpa [head] using handleApproved
            · exact effectsApproved object tail
      | consumed =>
          simpa [ExecutorObjectSafe, executorStep, phase] using
            And.intro handleApproved effectsApproved
      | closed =>
          simpa [ExecutorObjectSafe, executorStep, phase] using
            And.intro handleApproved effectsApproved

theorem executorStep_bounded {Object : Type}
    {state : ExecutorState Object} (action : ExecutorAction Object)
    (bounded : ExecutorBounded state) :
    ExecutorBounded (executorStep state action) := by
  cases action with
  | replaceName replacement =>
      simpa [ExecutorBounded, executorStep] using bounded
  | close =>
      simpa [ExecutorBounded, executorStep] using bounded.1
  | dispatch =>
      cases phase : state.phase with
      | available =>
          have empty := bounded.2 phase
          simp [ExecutorBounded, executorStep, phase, empty]
      | consumed =>
          simpa [ExecutorBounded, executorStep, phase] using bounded
      | closed =>
          simpa [ExecutorBounded, executorStep, phase] using bounded

theorem runExecutor_safe {Object : Type} {approved : Object}
    (actions : List (ExecutorAction Object)) {state : ExecutorState Object}
    (safe : ExecutorObjectSafe approved state)
    (bounded : ExecutorBounded state) :
    ExecutorObjectSafe approved (runExecutor state actions) ∧
      ExecutorBounded (runExecutor state actions) := by
  induction actions generalizing state with
  | nil =>
      exact ⟨safe, bounded⟩
  | cons action rest inductionHypothesis =>
      exact inductionHypothesis
        (executorStep_objectSafe action safe)
        (executorStep_bounded action bounded)

def initialExecutorState {Object : Type} (approved : Object) :
    ExecutorState Object :=
  { pathname := approved
    handle := approved
    phase := .available
    effects := [] }

theorem stable_executor_uses_only_approved_once {Object : Type}
    (approved : Object) (actions : List (ExecutorAction Object)) :
    (∀ object ∈
        (runExecutor (initialExecutorState approved) actions).effects,
        object = approved) ∧
      (runExecutor
        (initialExecutorState approved) actions).effects.length ≤ 1 := by
  have safe : ExecutorObjectSafe approved (initialExecutorState approved) := by
    simp [ExecutorObjectSafe, initialExecutorState]
  have bounded : ExecutorBounded (initialExecutorState approved) := by
    simp [ExecutorBounded, initialExecutorState]
  have result := runExecutor_safe actions safe bounded
  exact ⟨result.1.2, result.2.1⟩

theorem closed_executor_dispatch_stutters {Object : Type}
    (state : ExecutorState Object) (closed : state.phase = .closed) :
    executorStep state .dispatch = state := by
  simp [executorStep, closed]

theorem consumed_executor_dispatch_stutters {Object : Type}
    (state : ExecutorState Object) (consumed : state.phase = .consumed) :
    executorStep state .dispatch = state := by
  simp [executorStep, consumed]

end VeriGate.PathBinding
