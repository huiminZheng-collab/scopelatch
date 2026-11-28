import VeriGate.ActorBoundEnvelope

set_option autoImplicit false

namespace VeriGate.MultiMonitor

/-!
Local authorization-budget safety does not compose across independent monitor
states.  The two monitors below accept the same exact UI-sealed payload and
maintain separate spent-challenge and issue/admission/effect counters.  Each
instance satisfies the repaired actor-bound model, yet their aggregate effects
exceed the one confirmation's budget.

This witness represents replicated or independently configured monitors that
share an approval domain without a linearizable shared slot ledger.  It is not
an attack on the single-state theorem.
-/

open VeriGate.ActorBoundEnvelope

/-!
A worker label records which untrusted subagent proposed an action.  The label
does not create another authorization state: `runOneRoot` erases labels and
routes every interleaving through one root monitor and one slot ledger.  Thus
the theorem below covers any finite number of subagents and any schedule.
-/

structure ScheduledAction where
  worker : Nat
  action : Action
  deriving Repr, DecidableEq

def rootScheduleActions (schedule : List ScheduledAction) : List Action :=
  schedule.map ScheduledAction.action

def runOneRoot (expected : Payload) (spent : List Nat)
    (schedule : List ScheduledAction) : State :=
  run (initial expected spent) (rootScheduleActions schedule)

theorem one_root_many_subagents_share_budget
    (expected : Payload) (spent : List Nat)
    (schedule : List ScheduledAction) :
    (runOneRoot expected spent schedule).effects <= expected.budget := by
  have chain :=
    full_budget_chain expected spent (rootScheduleActions schedule)
  dsimp at chain
  exact Nat.le_trans chain.1 (Nat.le_trans chain.2.1 chain.2.2)

theorem one_root_many_subagents_preserve_actor_binding
    (expected : Payload) (spent : List Nat)
    (schedule : List ScheduledAction) :
    forall event, event ∈ (runOneRoot expected spent schedule).effectLog ->
      event.actor = expected.principal := by
  intro event member
  have binding :=
    effect_actor_matches_approved_principal
      expected spent (rootScheduleActions schedule)
  dsimp at binding
  exact (binding event member).1

def principal : Nat := 1

def payload : Payload :=
  { principal := principal
    session := 20
    request := 21
    digest := 22
    budget := 1
    challenge := 23 }

def permit : Permit := mintPermit payload 0

def localTrace : List Action :=
  [ .uiApprove payload
  , .deliver (sealEnvelope payload)
  , .issue principal payload.digest
  , .admitCall principal permit
  , .effect principal permit
  ]

def firstMonitor : State := run (initial payload) localTrace
def secondMonitor : State := run (initial payload) localTrace

def localBudgetSafe (state : State) : Prop :=
  state.effects <= state.admitted /\
  state.admitted <= state.issued /\
  state.issued <= payload.budget

def globalEffects : Nat := firstMonitor.effects + secondMonitor.effects

theorem first_monitor_safe : Safe firstMonitor := by
  exact run_safe localTrace (initial_safe payload [])

theorem second_monitor_safe : Safe secondMonitor := by
  exact run_safe localTrace (initial_safe payload [])

theorem each_monitor_consumes_one_local_slot :
    firstMonitor.effects = 1 /\
    firstMonitor.admitted = 1 /\
    firstMonitor.issued = 1 /\
    secondMonitor.effects = 1 /\
    secondMonitor.admitted = 1 /\
    secondMonitor.issued = 1 := by
  decide

theorem local_budget_safe_not_globally_compositional :
    localBudgetSafe firstMonitor /\
    localBudgetSafe secondMonitor /\
    globalEffects = 2 /\
    globalEffects > payload.budget := by
  simp only [localBudgetSafe]
  decide

theorem two_independent_roots_can_duplicate_one_approval :
    localBudgetSafe firstMonitor /\
    localBudgetSafe secondMonitor /\
    firstMonitor.expected = secondMonitor.expected /\
    globalEffects > payload.budget := by
  simp only [localBudgetSafe]
  decide

theorem same_sealed_confirmation_has_two_effects :
    firstMonitor.confirmed = some payload /\
    secondMonitor.confirmed = some payload /\
    globalEffects > payload.budget := by
  decide

end VeriGate.MultiMonitor
