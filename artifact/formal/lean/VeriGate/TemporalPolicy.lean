import Std

set_option autoImplicit false

namespace VeriGate.TemporalPolicy

/-!
A non-renewing temporal approval window.

`burst` admits low- and medium-risk actions, `cooling` admits only low-risk
actions, and `expired` admits none.  The fixed deadlines are parameters rather
than mutable state, so neither dispatch nor elapsed-time steps can reset them.
-/

inductive Risk where
  | low
  | medium
  | high
  deriving DecidableEq, Repr

inductive Phase where
  | burst
  | cooling
  | expired
  deriving DecidableEq, Repr

namespace Risk

@[simp] def requiredCapacity : Risk -> Nat
  | .low => 1
  | .medium => 2
  | .high => 3

end Risk

namespace Phase

@[simp] def capacity : Phase -> Nat
  | .burst => 2
  | .cooling => 1
  | .expired => 0

end Phase

def phaseAt (burstEnd expires age : Nat) : Phase :=
  if age < burstEnd then .burst
  else if age < expires then .cooling
  else .expired

def Permitted (phase : Phase) (risk : Risk) : Prop :=
  risk.requiredCapacity <= phase.capacity

theorem phase_capacity_antitone
    (burstEnd expires earlier later : Nat)
    (ordered : earlier <= later) :
    (phaseAt burstEnd expires later).capacity <=
      (phaseAt burstEnd expires earlier).capacity := by
  by_cases laterBurst : later < burstEnd
  · have earlierBurst : earlier < burstEnd :=
      Nat.lt_of_le_of_lt ordered laterBurst
    simp [phaseAt, laterBurst, earlierBurst]
  · by_cases laterCooling : later < expires
    · by_cases earlierBurst : earlier < burstEnd
      · simp [phaseAt, laterBurst, laterCooling, earlierBurst]
      · have earlierCooling : earlier < expires :=
          Nat.lt_of_le_of_lt ordered laterCooling
        simp [phaseAt, laterBurst, laterCooling, earlierBurst,
          earlierCooling]
    · simp [phaseAt, laterBurst, laterCooling]

theorem permitted_later_implies_earlier
    (burstEnd expires earlier later : Nat)
    (risk : Risk)
    (ordered : earlier <= later)
    (allowedLater : Permitted (phaseAt burstEnd expires later) risk) :
    Permitted (phaseAt burstEnd expires earlier) risk := by
  exact Nat.le_trans allowedLater
    (phase_capacity_antitone burstEnd expires earlier later ordered)

structure State where
  age : Nat
  remaining : Nat
  deriving DecidableEq, Repr

inductive Step : State -> State -> Prop where
  | elapse (s : State) (delta : Nat) :
      Step s { s with age := s.age + delta }
  | consume (s : State) (positive : 0 < s.remaining) :
      Step s { s with remaining := s.remaining - 1 }

theorem step_age_monotone {before after : State}
    (step : Step before after) : before.age <= after.age := by
  cases step <;> simp

theorem step_budget_monotone {before after : State}
    (step : Step before after) : after.remaining <= before.remaining := by
  cases step <;> simp

inductive History : State -> State -> Prop where
  | refl (s : State) : History s s
  | tail {before middle after : State} :
      History before middle -> Step middle after -> History before after

theorem history_age_monotone {before after : State}
    (history : History before after) : before.age <= after.age := by
  induction history with
  | refl => simp
  | tail _ step ih => exact Nat.le_trans ih (step_age_monotone step)

theorem history_budget_monotone {before after : State}
    (history : History before after) :
    after.remaining <= before.remaining := by
  induction history with
  | refl => simp
  | tail _ step ih => exact Nat.le_trans (step_budget_monotone step) ih

theorem history_policy_tightens
    (burstEnd expires : Nat)
    {before after : State}
    (history : History before after) :
    (phaseAt burstEnd expires after.age).capacity <=
      (phaseAt burstEnd expires before.age).capacity := by
  exact phase_capacity_antitone burstEnd expires before.age after.age
    (history_age_monotone history)

theorem history_permission_does_not_appear
    (burstEnd expires : Nat)
    {before after : State}
    (risk : Risk)
    (history : History before after)
    (allowedAfter : Permitted (phaseAt burstEnd expires after.age) risk) :
    Permitted (phaseAt burstEnd expires before.age) risk := by
  exact permitted_later_implies_earlier
    burstEnd expires before.age after.age risk
    (history_age_monotone history) allowedAfter

/-!
Resetting age at the cooling boundary would reopen medium-risk authority.
The real transition system has no such reset rule.
-/
theorem resetting_age_would_reopen_medium :
    (¬ Permitted (phaseAt 10 30 10) Risk.medium) /\
    Permitted (phaseAt 10 30 0) Risk.medium := by
  simp [Permitted, phaseAt]

end VeriGate.TemporalPolicy
