# Formal verification workspace

This directory now contains three related layers.

## Executable finite-state checker

`bounded_checker.py` exhausts a deliberately small universe: two workers, four request shapes, one grant and two task epochs.  It finds shortest counterexamples for a naive check-then-use cache and for weakened lifecycle variants, while the repaired model is expected to close its reachable graph without an invariant violation.

Run:

```powershell
python .\formal\bounded_checker.py --depth 12
```

The checker is transparent and useful as a regression oracle, but its result is only exhaustive for the stated finite abstraction.

## TLA+ specifications

- `NaiveApproval.tla` / `.cfg` formalize the racy check-then-use cache. TLC finds an `AtMostOnce` counterexample after four transitions.
- `ApprovalLifecycle.tla` / `.cfg` formalize reservation, effect, commit, abort, revocation, task epochs, crashes and stale-snapshot restoration.

Run the checked-in wrapper from the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-tlc.ps1 -Model fixed
powershell -ExecutionPolicy Bypass -File .\scripts\run-tlc.ps1 -Model naive
powershell -ExecutionPolicy Bypass -File .\scripts\run-tlc.ps1 -Model budget
powershell -ExecutionPolicy Bypass -File .\scripts\run-tlc.ps1 -Model budget-unsafe
```

The wrapper verifies the official v1.7.4 JAR checksum and locates Java on `PATH`, under `JAVA_HOME`, or inside an installed JetBrains IDE.  The JAR itself lives under the ignored `.tools/` directory.  On 2026-08-10, TLC 2.19 with JetBrains Runtime 17.0.11 completed the fixed state graph with 47 generated states, 29 distinct states and zero states left on the queue.  The naive run exits non-zero intentionally after producing the four-transition double-spend trace.  See `results/tlc-check-2026-08-10.txt`.

These TLC results agree with the Python checker's 29 reachable fixed states. They are exhaustive for the configured finite instance, not an unbounded theorem.

## Budgeted lifecycle

`BudgetedLifecycle.tla` replaces a scalar use counter with two concrete permits. Atomic reservation removes one permit from the available set before an adapter may act. A permit is then held, committed, retired, or quarantined as outcome-unknown; an effected permit is never silently returned to the budget.

With `AllowUnsafeRetry = FALSE`, TLC exhausts 317 distinct states (716 generated, depth 10) and leaves an empty queue without violating permit accounting, effect uniqueness, audit agreement, budget safety, scope confinement, or unknown-outcome quarantine. With the unsafe-retry configuration, TLC finds a seven-transition trace that produces three effects from two permits. See `results/tlc-budget-check-2026-08-10.txt`.

Crash recovery and external exactly-once effects remain separate: the monitor can guarantee at-most-once authorization, while exactly-once side effects require a transactional or idempotent tool adapter.

## Lean parameterized proof

`lean/VeriGate/BudgetLifecycle.lean` defines a repaired transition relation independently of its safety invariant. Lean 4.32.2 proves that safety is preserved by every transition and therefore by arbitrarily long finite traces. Given any finite, duplicate-free, complete list of concrete permits, `budget_safety` proves that the effect-log length cannot exceed the permit count.

The unsafe relation adds exactly one rule, `unknown -> reserved`. A machine-checked five-transition witness then produces two effects from one permit. This mirrors the TLC ablation while removing TLC's fixed two-worker/two-permit bound for the repaired safety theorem.

Run:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-lean.ps1
```

The proof uses Lean `Std` only, and the wrapper rejects `sorry`/`admit` placeholders before building and printing the axiom audit. See `lean/README.md` and `results/lean-check-2026-08-10.txt`. A universal refinement proof connecting Lean, TLA+, every Python execution, and a real adapter remains open.

`lean/VeriGate/Executable.lean` adds a deterministic action interpreter and
proves a bidirectional correspondence: accepted actions are inductive
transitions, and every inductive transition has an accepted action witness.
The Python monitor exports accepted lock-linearized events together with their
complete abstract after-state snapshots.  The command below replays every
prefix of a 19-event, all-action trace, compares every permit phase, both exact
logs and revocation state, and instantiates the general `Fin n` budget result.
It also explores all 121 states reachable in the two-permit pure Python kernel
and asks Lean to recompute all 1,815 state/action results, including 1,529
rejections:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\check-refinement.ps1
```

`lean/VeriGate/MethodRefinement.lean` adds an independent implementation-shaped
single-grant model with opaque attempt identifiers and freshness, task status,
scope and epoch checks, decisions, and an append-only event log.  For arbitrary
permit, attempt and scope types, `invoke_refines` proves that the zero-or-one
event emitted by every public call replays to its exact abstract post-state;
`denied_stutters` proves a denied call leaves the entire implementation state
unchanged.  `runMethods_refines` and `runMethods_eventLog` lift these facts to
arbitrarily long method histories, and `runMethods_fin_budget_safety` derives
the effect bound for any `Fin n` permit universe.  A checked six-call witness
reuses one permit with a fresh handle and denies the stale handle.

See `results/refinement-check-2026-08-10.txt`.  Each lifecycle call for a known
grant is additionally enclosed by a lock-held entry/exit contract: its emitted
events must replay from the entry projection to the exact exit projection, and
a rejected call must stutter without an event.  A bounded public-method checker
reconstructs a real monitor along one canonical witness path to every one of
the 121 two-permit snapshots.  It checks 1,831 representable calls: 285 exact
accepted successors and 1,546 rejected stutters.  Conflicting method races
also test a single successful lock-linearized event.

The Lean method theorem removes the permit-count and history-length bounds for
its functional model, while the Python bridge remains a finite-domain dynamic
result.  The Lean model abstracts digest comparison to a Boolean and omits
wall-clock expiry, persistence, canonicalization and operating-system lock
semantics; it is not a static proof of every Python execution, TLA+ behavior,
or real adapter.

## Crash-conservative persistence

`prototype/persistent_adapter.py` is a separate SQLite/WAL adapter.  A tool
call first claims one permit in a `BEGIN IMMEDIATE` transaction and commits a
`prepared` record with `synchronous=FULL`.  Only then is the external callback
invoked.  A normal result is durably committed; an exception is quarantined as
`unknown`.  After simulated abrupt loss, exclusive startup recovery converts
every remaining `prepared` record to `unknown`, never to `available`.

Twelve persistence regressions exercise crashes after durable prepare, after the external
effect and after durable commit, plus exception ambiguity, idempotent recovery,
failed/committed resolution, denial stuttering and 16-way concurrent permit
reservation.  The adapter also acquires an OS-held one-byte lease before it
opens SQLite.  A second live owner is rejected, explicit close releases the
lease, and a real subprocess-termination test confirms that the OS releases
the lock when its owner dies.  The complete Python suite at that stage
contained 49 tests.

`lean/VeriGate/PersistentRecovery.lean` extends the proved transition relation
with the conservative `reserved -> unknown` recovery step.  Lean proves that
the extension preserves safety and the arbitrary-`Fin n` budget bound.  Its
checked ambiguity witness reaches the same recovered phase both before and
after an effect while retaining different semantic effect logs.  This explains
why a local restart cannot safely restore the permit merely by inspecting the
database.

## Trace-only gateway

`prototype/trace_adapter.py` accepts a strict OpenClaw-style envelope and
passes its canonical request through the leased persistent adapter.  Its
callback can only append to an in-memory trace sink: apart from internal SQLite
authorization state, it never starts a shell, changes target files, uses the
network, or dispatches a plugin.  Tests treat
a destructive shell command as data, reject parameter tampering and untrusted
extra fields, bound 16 concurrent replays by two permits, and quarantine a
crash after tracing without replay.  A 100-task microbenchmark records 100
accepted calls and rejects all 100 replays; on the recorded Windows host its
P50/P95 dry-run latency is 6.342/18.218 ms.  See
`results/trace-adapter-benchmark-2026-08-10.json`.

## Monotonically tightening temporal policy

`prototype/temporal_policy.py` adds a process-local, non-renewing batch layer.
A trusted user action enumerates a finite set of same-task/session requests;
each digest can run automatically at most once.  The default `burst` phase
admits low and medium risk, `cooling` admits only low risk, and `expired`
requires a fresh approval.  Calls never update the issue time or deadlines.
Budget is reserved under a lock before durable issue and is not refunded after
a downstream failure.  Clock regression permanently invalidates the batch,
and process restart forgets it and therefore fails closed.

Fourteen regressions cover exact boundaries, frequency-based keepalive
attempts, action-set confinement, replay, 16-way budget competition, clock
rollback, restart, risk tiers, and fresh approval.  The complete Python suite
at that stage contained 63 tests.  `lean/VeriGate/TemporalPolicy.lean` proves
for arbitrary
finite histories of elapsed-time and consume steps that age never decreases,
remaining budget never increases, policy capacity never increases, and any
later permission was already present earlier.  Resetting cooling age to zero
is separately checked to reopen medium-risk authority, explaining why no such
transition exists.

The synthetic benchmark runs 100 burst calls, then 100 cooling calls split
evenly between low and medium risk.  It records 100 burst allows, 50 cooling
allows, 50 confirmation requirements, and 50 expiry denials on retry.  Host
P50/P95 is 16.540/19.433 ms for accepted calls and 0.016/0.056 ms for policy
denials.  Its 149 avoided prompts compare one batch approval with an artificial
per-successful-action prompt baseline and exclude the cost of reviewing 200
enumerated actions; this is not a user study.  See
`results/temporal-policy-benchmark-2026-08-10.json`.

## Pinned OpenClaw hook and path objects

`prototype/openclaw_adapter.py` targets OpenClaw 2026.8.1 at commit
`176716da74594b1cb44650a4db5f9d20b26ff683`.  It parses the documented
`before_tool_call` event/context fields, requires agent, session and run scope,
and binds host-authoritative tool discriminators, correlation identity and
canonical parameters into the existing trace-only request.  The serialized
two-argument fixture and provenance record live under `openclaw/`.

Official OpenClaw documentation calls `derivedPaths` best-effort and possibly
incomplete, so it is never an authorization input.  Every tool must instead
declare its top-level path parameters or be explicitly classified as unbound;
unknown tools fail closed.  Existing targets are bound to filesystem object
identity, type, change time and platform birth time when available, while an absent leaf is bound to its parent
object and continued absence.  Workspace escapes, missing parents, symbolic
links and Windows junction/reparse components are rejected.  Eleven tests
cover the pinned fixture, schema drift, scope/argument/tool-call mutation,
object replacement, raced creation and path escapes.  The complete suite now
contains 74 tests.

`lean/VeriGate/PathBinding.lean` separately checks the classic three-action
counterexample in which a pathname is verified while naming object A, replaced
to name B, and then used as B.  For an abstract stable handle, Lean proves over
arbitrary finite name-replacement/use histories that every effect still names
the approved object.

## Cooperating stable-handle executor

`prototype/stable_handle_executor.py` implements the preceding obligation for
a deliberately narrow boundary.  It accepts exactly one existing regular file
and only whole-file `read` or `write`.  Preparation seals the object binding and
request without keeping a descriptor open during human approval.  After the
one-use SQLite grant is issued but before reservation, acquisition opens
without create or truncate flags and checks device/file identity and type
against the approved binding.  The reserved effect callback uses only
`lseek`, `read`, `write`, `ftruncate`, and `fsync` on that same descriptor.
There is no pathname lookup in the effect callback.

Twelve tests cover exact reads and writes, event mutation after preparation,
replacement after issue but before acquire, replacement or deletion after open, closed
and wrong-token denial before reservation, parameter and size bounds, eight
concurrent dispatches, and crash-after-effect recovery.  The complete suite
now contains 86 tests.  On the recorded Windows host, replacement and deletion
after open were denied by the OS; portable branches also check the case where
the namespace change succeeds and the descriptor still targets the original
object.

The post-acquisition executor extension in `lean/VeriGate/PathBinding.lean` models an
`available`, `consumed`, or `closed` stable handle.  For arbitrary finite
replacement/close/dispatch histories, Lean proves that every effect names the
approved object and the effect list has length at most one.  Closed and
consumed dispatches separately stutter.

The adapter is still research code.  The byte-range lease assumes every local
database user follows the same lock-file protocol; it is neither a distributed
lease nor a filesystem proof.  Most crash points remain deterministic
exceptions rather than power cuts.  The hook parser is version-pinned, but it
does not load an installed OpenClaw runtime or execute a tool.  Neither the
Python tests nor
the Lean ghost-effect model prove the SQLite VFS, filesystem, hardware,
CPython, file-descriptor implementation, operating-system locks, or downstream
tool semantics.
The temporal theorem uses discrete monotone age and a trusted risk label; it
does not verify Python's clock, the risk classifier, trusted-UI provenance, or
the process-local implementation.  The cooperating executor is not wired into
an installed OpenClaw runtime; it excludes file creation, edits, directories,
special files, multiple operands, and large payloads.  Stable object identity
also does not freeze file contents or eliminate hard-link aliases.

## Published approval resolution and strict receipt

The pinned `2026.8.1` fixture is a source-contract target, not an npm release:
the registry returned `E404` for that version on 2026-08-10.  A separate audit
therefore examined the published stable package `2026.7.1-2`.  Its compiled
hook combiner already stops at `block: true`, keeps the first approval, and
freezes accumulated parameters against lower-priority rewrites from a
different plugin after approval.  We record that as a positive result rather
than claiming the imagined composition attack.

The same package's embedded-broker and Gateway approval paths both retain a
legacy branch that permits execution after an unresolved approval when
`timeoutBehavior` is `allow`, despite current official documentation marking
the field deprecated and stating that unresolved approvals always deny.
`prototype/approval_composition.py` makes that counterexample executable and
implements a strict replacement: only explicit `allow-once` can mint an atomic
receipt bound to the canonical tool/parameter digest; `allow-always`, timeout,
cancellation and denial mint nothing; a mismatch permanently retires the
receipt.  Eight simultaneous matching consumers yield one success.

Thirteen new regressions cover hook composition, the legacy counterexample,
all strict resolution outcomes, digest mismatch, replay and concurrency.  The
complete suite now contains 99 tests.  In a synthetic 100-task proxy where
every tenth first approval times out, legacy fail-open reports 100 completions
with 10 unresolved effects; strict no-retry reports 90 completions and no
unresolved effects; strict fresh retry restores 100 completions with 110
prompts and no unresolved effects.  Local strict decision P50/P95 is
0.0234/0.0259 ms.  These are deterministic counts plus local protocol cost,
not human response time, a live OpenClaw task benchmark, or a user study.  See
`results/approval-resolution-benchmark-2026-08-10.json` and
`results/approval-resolution-check-2026-08-10.txt`.

`lean/VeriGate/ApprovalResolution.lean` proves for arbitrary finite histories
that the strict machine emits at most one effect and every effect equals the
bound receipt digest.  It also checks timeout closure, persistent-approval
closure, digest-mismatch denial, one-shot success, and the legacy timeout-allow
counterexample.  This does not prove the audited JavaScript, broker delivery,
UI authenticity, or human liveness.

## Published-package broker bridge and composed theorem

`integration/openclaw_published_broker.mjs` loads the actual compiled embedded
approval broker from `openclaw@2026.7.1-2` after checking the package metadata,
the tarball SHA-256, and exact approval/hook module hashes.  Install scripts are
disabled.  The bridge drives explicit allow-once, allow-always, denial and
timeout decisions, but never starts a Gateway, model, channel or tool.  Its
strict Python consumer in `prototype/published_openclaw.py` accepts only an
exact explicit allow-once result and rejects schema, evidence or Boolean drift.

`prototype/published_openclaw_benchmark.py` routes the actual broker outcomes
for 50 reads and 50 writes through the digest receipt, SQLite reservation and
stable-handle executor.  Ten first requests time out under the legacy
allow-on-timeout option.  The published higher deferred-approval compatibility
path treats all 100 first calls as permitted, while the embedded broker itself
returns no decision for the ten timeouts; strict execution completes 90 and
leaves all ten timeout targets unchanged.
Ten fresh explicit approvals restore 100 completions, and all 100 replays are
denied.  See `results/published-openclaw-benchmark-2026-08-10.json`.

`lean/VeriGate/PublishedBoundary.lean` composes resolution, digest
authorization, durable reservation, effect, commit and outcome-unknown phases.
For arbitrary finite histories it proves that effects occur at most once,
match the approved digest, and require explicit allow-once.  Timeout,
allow-always and mismatch have checked no-effect witnesses; pre- and
post-effect crashes both reach unknown and no transition retries that state.
At that milestone the complete suite had 110 Python tests and the Lean build
had 11 jobs.

## Post-authentication confirmation lifecycle and broker terminal ordering

`ConfirmationIssuance.tla` moves the boundary one step earlier, after an
upstream component has authenticated an asynchronous approval response.  The
abstract `AuthenticatedAllowOnce` action records that trusted input; the model
does not verify the UI channel, user principal, or displayed-action binding.
The fixed model checks terminal non-revival, confirmation-event accounting, and
`N_effect <= N_admit <= N_issue <= budget` over its complete 80-state graph.
The deliberately unsafe configuration revives a timed-out request after
restart and is rejected by TLC.

`lean/VeriGate/ConfirmationProvenance.lean` proves the same budget chain and
terminal non-revival for arbitrary finite action lists.  The executable Python
monitor adds checked restart snapshots and stable response/event identities;
its caller is still responsible for response authentication.
`integration/openclaw_broker_races.mjs` then drives seven terminal-order
scenarios directly
through the hash-pinned compiled embedded broker from
`openclaw@2026.7.1-2`; it does not start a Gateway, channel, UI, model, plugin,
or tool dispatcher.  Duplicate/conflicting replies are sequential probes;
timeout, cancellation, and stop exercise asynchronous cleanup before a late
allow.  At that milestone the complete suite had 123 Python tests and the Lean
build had 12 jobs.  Response authentication, anti-rollback persistence, and an
end-to-end composition or source-level refinement proof remain outside the
claim.

## Authenticated approval envelope and budget composition

`prototype/authenticated_approval.py` removes the executable
`authenticated=True` label.  A monitor-generated 256-bit challenge and exact
allow-once decision are canonicalized with principal, session, request,
action digest, and budget, then authenticated with HMAC-SHA-256.  Verification
uses constant-time tag comparison and exact request equality before entering
the existing confirmation/budget monitor.  Exact redelivery is idempotent;
wrong keys, mutation of any field, post-signing tampering, cross-request replay,
challenge reuse, timeout followed by a valid late envelope, and forged
snapshots fail closed.  Twelve targeted tests cover these paths.

`lean/VeriGate/AuthenticatedEnvelope.lean` composes symbolic authentication
and consumption in one functional protocol.  `uiApprove` is the sole trusted
seal-issuance action; the attacker may deliver any envelope.  For arbitrary
finite histories, `effect_has_matching_ui_approval` gives prior-approval
correspondence and exact binding of principal/session/request/digest/budget/
challenge, while `full_budget_chain` preserves
`N_effect <= N_admit <= N_issue <= budget`.  Separate theorems reject an
unissued seal, an attacker guess, any field mutation, a spent challenge, and a
signed late delivery after timeout.  The current complete suite has 135 Python
tests and the Lean build has 13 jobs.

The Lean seal is a symbolic unforgeability abstraction, not a computational
HMAC proof.  The Python HMAC path is not installed into a live OpenClaw UI or
channel and does not prove display fidelity, key protection, anti-rollback
persistence, or source-level refinement.  Reproduction and archival status
are recorded in `../ARTIFACT.md` and
`results/authenticated-envelope-check-2026-08-11.txt`.

## Executable negative boundary evidence

`prototype/boundary_evidence.py` records assumptions rather than hiding them.
Corrupt and truncated databases both fail during construction and release the
OS lease.  In contrast, a raw SQLite writer that ignores the lease can erase
history and recycle a committed permit: the external witness sees two effects
while the database records one.  A hard-link writer can also alter the same
file after descriptor acquisition, so a stable read observes new content
without object-identity drift.  These are expected counterexamples outside
complete mediation.  See `results/boundary-evidence-2026-08-10.json`.

## Actor binding and multi-monitor non-composition

`lean/VeriGate/ActorBoundEnvelope.lean` carries the approved actor in each
symbolic permit and the actual actor in admission/effect actions.  It proves
for every finite history that all effect actors equal the approved principal,
the exact approval payload remains bound, and the full issue/admit/effect
budget chain still holds.  Deleting the actor comparisons admits a checked
two-principal trace in which principal 2 consumes principal 1's valid permit
without violating the numeric budget.

`lean/VeriGate/MultiMonitor.lean` checks a positive single-root theorem and a
negative two-root boundary.  Arbitrarily many worker-labeled subagent actions,
in any finite interleaving, remain globally budget-bounded and actor-bound when
one root monitor serializes them through one ledger.  Two independent safe
monitor states can instead consume the same exact budget-one sealed
confirmation; both are locally safe, while their aggregate effect count is
two.  A shared linearizable slot ledger or provably disjoint authorization
domains are therefore additional assumptions for a replicated deployment.
The complete Lean build has 15 jobs; the command,
theorem names, exact witness, and boundary are recorded in
`results/actor-collusion-lean-check-2026-08-11.txt`.
