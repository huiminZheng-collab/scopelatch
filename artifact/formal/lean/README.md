# Lean proof kernel

This directory contains the unbounded proof layer for the budgeted approval lifecycle. It uses Lean 4.32.2 and the bundled `Std` library only; Mathlib is not required.

## What is proved

`VeriGate/BudgetLifecycle.lean` defines the operational transition relation before defining safety. In particular, `Step.execute` requires only that a concrete permit is in the reserved phase. It does not assume that the permit is absent from the effect log.

The proof then establishes:

1. the initial state is safe;
2. every repaired transition preserves effect-log uniqueness and prevents an available or reserved permit from having an earlier effect;
3. every state reachable by an arbitrarily long finite trace is safe;
4. for any finite, duplicate-free, complete permit enumeration, the effect-log length is at most the number of permits; and
5. adding `unknown -> reserved` admits a checked five-transition trace with two effects from one permit.

`VeriGate/Executable.lean` then defines a deterministic `applyAction` function
and list interpreter `run`.  `applyAction_sound` proves that every accepted
action is a `Step`; `applyAction_complete` proves that every `Step` has an
accepted action witness.  Lifting both directions to traces yields
`reachable_iff_run`: abstract reachability is equivalent to the existence of
a successfully replayed action list.  `run_fin_budget_safety` specializes the
budget result to an executable `Fin n` permit universe.

The top-level results are `reachable_safe`, `budget_safety`,
`applyAction_sound`, `applyAction_complete`, `reachable_iff_run`,
`run_fin_budget_safety`, and
`UnsafeExample.one_permit_two_effects`.

`VeriGate/MethodRefinement.lean` defines a separate implementation-shaped
single-grant state.  Permit slots carry opaque attempt identifiers; used
identifiers cannot be recycled; reservation checks task activity, request
scope, grant/current epoch, and an abstracted action-digest match; results
record allow/deny and zero or one emitted event.  The file proves:

1. `invoke_refines`: every call's emitted events replay from its entry
   projection to its exact exit projection;
2. `denied_stutters`: every denied call leaves the full implementation state
   unchanged and emits no event;
3. `invoke_eventLog` and `invoke_emits_at_most_one`: event append is exact and
   each call has at most one abstract linearization event;
4. `runMethods_refines` and `runMethods_eventLog`: both properties compose for
   arbitrary finite method histories; and
5. `runMethods_fin_budget_safety`: every such history over `Fin n` has at most
   `n` effects.

`MethodExample.stale_attempt_is_denied` checks a six-call history in which a
permit is aborted, reserved under a fresh identifier, and then rejects the old
identifier before accepting the current one.

`VeriGate/PersistentRecovery.lean` adds the one recovery transition needed by
a crash-conservative persistent adapter: a durably prepared permit may move
from `reserved` to `unknown`, but never back to `available`.  The file proves:

1. `durable_reachable_safe`: ordinary lifecycle steps plus conservative
   recovery preserve the duplicate-free effect and non-reuse invariant;
2. `durable_budget_safety` and `durable_fin_budget_safety`: the effect count is
   bounded by the permit universe for arbitrary finite durable histories; and
3. `RecoveryExample.ambiguous_recovery`: a crash before the effect and a crash
   after the effect can expose the same recovered phase even though their
   semantic effect logs differ.

The last result is an epistemic limitation, not a storage-engine theorem: a
local database phase cannot prove whether an external effect occurred.

`VeriGate/TemporalPolicy.lean` models a fixed, non-renewing approval age.  Its
`burst` phase has capacity 2, `cooling` capacity 1, and `expired` capacity 0;
low, medium and high risks require capacities 1, 2 and 3.  It proves:

1. `phase_capacity_antitone`: policy capacity cannot increase at a later age;
2. `permitted_later_implies_earlier`: elapsed time cannot create permission;
3. `history_budget_monotone`: consumes cannot restore remaining budget;
4. `history_policy_tightens` and `history_permission_does_not_appear`: those
   facts compose over arbitrary finite elapsed-time/consume histories; and
5. `resetting_age_would_reopen_medium`: resetting the cooling boundary to age
   zero would re-enable medium risk, so the transition system omits reset.

`VeriGate/PathBinding.lean` distinguishes mutable pathnames from stable object
handles.  It checks a concrete `verify A; replace B; usePath` history whose
effect is B despite the earlier successful check.  `changed_object_is_denied`
states the pre-dispatch equality check, while
`stable_handle_uses_only_approved` proves for arbitrary finite name-replacement
and handle-use histories that every handle effect remains the approved object.
The post-acquisition refinement adds `available`, `consumed`, and `closed` phases.
`stable_executor_uses_only_approved_once` proves that arbitrary finite
replacement/close/dispatch histories both target only the approved object and
produce at most one effect. `closed_executor_dispatch_stutters` and
`consumed_executor_dispatch_stutters` establish fail-closed reuse.  These are
functional-model theorems, not proofs of CPython, Windows, or OpenClaw.

`VeriGate/ApprovalResolution.lean` models the approval-result boundary.  Its
separate `legacyAllows` predicate checks the concrete counterexample that a
timeout plus legacy allow-on-timeout policy returns true.  The strict state
machine moves from `pending` to `ready` only on `allowOnce`; timeout,
cancellation, denial and `allowAlways` close the request.  A ready receipt
either emits its bound digest once and becomes consumed, or closes on a digest
mismatch without an effect.  `strict_run_emits_at_most_one` and
`strict_run_effect_matches_receipt` prove those properties for arbitrary
finite resolution/dispatch histories.  This is a functional protocol theorem,
not a proof of OpenClaw's JavaScript implementation or approval UI.

`VeriGate/ConfirmationProvenance.lean` moves the theorem boundary one step
earlier, but still starts after an upstream component has authenticated the
response.  A pending broker request can acquire one stable confirmation event
and action digest only through the abstract `allowOnce` constructor; the model
does not verify a channel, principal, signature, or displayed-action binding.
Every negative result is terminal, and late allows, restart, replan, or a later
response cannot revive the same request.  The event governs issue, admission,
and effect counters.  For every natural-number budget and every finite action
history, `full_budget_chain` proves
`N_effect <= N_admit <= N_issue <= budget`.
`capacity_nonincreasing_without_confirmation` proves that a step without a
fresh authenticated confirmation cannot increase authority capacity, and
`terminal_nonrevival` proves that a terminal request absorbs every later
action.  Checked witnesses cover timeout followed by late allow, restart and
replan, and rejection of a third issue under budget two.  Authentication,
durable storage, and composition with the executable layers are assumptions,
not conclusions of this functional model.

`VeriGate/AuthenticatedEnvelope.lean` removes that abstract-authentication
starting point inside a new combined protocol.  A payload binds principal,
session, request, action digest, budget, and monitor challenge.  Only the
trusted `uiApprove` action adds a symbolic sealed payload to the issuance log;
an adversary may deliver any envelope.  `effect_has_matching_ui_approval`
proves for arbitrary finite histories that every effect corresponds to an
exactly matching prior UI approval and spent challenge.  `full_budget_chain`
simultaneously proves `N_effect <= N_admit <= N_issue <= budget`.  Checked
negative theorems cover unissued seals, attacker guesses, field mutation,
challenge reuse, and a valid signed envelope delivered after timeout.

The symbolic seal assumes unforgeability and is not a computational proof of
HMAC-SHA-256.  The executable companion performs the actual HMAC check, but
the Lean theorem is not source refinement and says nothing about UI display
fidelity or key protection.

`VeriGate/PublishedBoundary.lean` composes those boundary decisions with one
digest-bound receipt, a durable reservation and an abstract external effect.
For arbitrary finite histories it proves that effects occur at most once,
match the approved digest, and require an explicit `allowOnce` result.  Checked
witnesses show that timeout, `allowAlways` and digest mismatch produce no
effect, while either a pre-effect or post-effect crash reaches `unknown` and
the transition system provides no automatic retry.  This is the theorem-level
counterpart of the pinned published-package experiment; it does not prove the
downloaded JavaScript, SQLite or filesystem implementation correct.

## Reproduce

From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-lean.ps1
```

The wrapper rejects `sorry` and `admit`, builds the Lake project, and prints Lean's axiom audit. It uses a project-local official Lean 4.32.2 toolchain when present and otherwise accepts `lake` on `PATH`. The project-local toolchain is ignored by Git; `lean-toolchain` pins the version for an ordinary Elan installation.

The authenticated-envelope 2026-08-11 run is recorded in
`../results/authenticated-envelope-check-2026-08-11.txt`.

The repository also exports accepted Python monitor events and their complete
abstract after-state snapshots to a generated Lean action list.  The current
five-permit, 19-event regression covers all eight executable action kinds.
Lean replays every prefix and compares all permit phases, the exact effect and
audit logs, and the revocation bit before instantiating the general theorem.
In addition, a pure Python snapshot kernel is exhaustively explored for two
permits: 121 reachable states times 15 actions gives 1,815 accepted-or-rejected
cases.  A generated Lean file independently recomputes every result:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\check-refinement.ps1
```

Its successful run is recorded in
`../results/refinement-check-2026-08-10.txt`.

The same command also exercises the actual public lifecycle methods.  A
lock-held entry/exit contract replays every event emitted by a call and checks
the exact final projection; denied calls must stutter.  For two permits, a
bounded checker reconstructs one canonical monitor history for every one of
the 121 abstract snapshots and checks 1,831 representable public calls: 285
accepted exact successors and 1,546 rejected stutters.

## Boundary

The abstract kernel, implementation-shaped method model, published-boundary
composition and conservative
recovery relation are unbounded in permit count and finite history length.
The generated-trace and two-permit certificates connect selected Python
executions and the finite Python method graph to that semantics.  The method
model remains a Lean function, not the mutable Python program, while the new
recovery proof models the external effect log as semantic ghost state rather
than proving SQLite or filesystem durability.  Digest canonicalization,
wall-clock implementation, exclusive startup locking, CPython and downstream
service semantics remain outside the theorem.  The temporal file proves facts
about monotone discrete age and trusted risk classes, not Python's clock or a
risk classifier.  The path file proves an abstract stable-handle property and
also preserves the pathname TOCTOU counterexample; a pre-dispatch name check is
not a filesystem refinement proof.  The approval-resolution file proves a
strict one-shot receipt model but is not a refinement proof for OpenClaw's
approval broker, UI, or hook runner.  Consequently the result is
at-most-once authorization under complete mediation, not exactly-once external
effects.

## Actor-bound effects and multi-monitor composition boundary

`VeriGate/ActorBoundEnvelope.lean` strengthens the authenticated protocol at
the executor boundary.  A symbolic monitor-minted permit carries the complete
payload, slot, and approved actor; admission and effect actions additionally
carry the host-observed actual actor.  For arbitrary finite histories,
`effect_actor_matches_approved_principal` proves that every logged effect actor
equals the approved principal and preserves complete payload/digest binding.
`effect_has_exact_field_ui_approval` retains prior exact-field UI
correspondence, while `full_budget_chain` retains
`N_effect <= N_admit <= N_issue <= budget`.  An unsafe ablation deletes only
the actor checks: principal 2 consumes principal 1's otherwise valid permit,
even though the numeric one-use budget remains intact.

`VeriGate/MultiMonitor.lean` records both sides of the deployment rule.
`one_root_many_subagents_share_budget` and
`one_root_many_subagents_preserve_actor_binding` quantify over arbitrary
worker-labeled schedules routed through one root state, proving that subagent
interleavings preserve the global budget and actor binding.  In contrast, two
independent repaired monitor states each consume the same sealed confirmation
with budget one.  Both states satisfy the full local `Safe` predicate and have
one issue, admission, and effect, but their aggregate two effects exceed the
shared confirmation budget.  Local authorization accounting therefore does
not compose across replicas or independent ledgers without a shared
linearizable slot owner or a provably disjoint authorization-domain partition.

The actor-bound theorem assumes that the actor supplied at the protected
boundary is host-authenticated.  Explicit delegation, a distributed-ledger
implementation, authority flow between separately approved agents, and
noninterference remain outside these models.  The successful complete build
has 15 Lake jobs and is recorded in
`../results/actor-collusion-lean-check-2026-08-11.txt`.
