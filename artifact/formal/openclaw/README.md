# Pinned OpenClaw hook contract

This directory records the external contract used by the ScopeLatch prototype.
It is not a vendored OpenClaw checkout.

- OpenClaw source-contract target: `2026.8.1`
- Source snapshot: `176716da74594b1cb44650a4db5f9d20b26ff683`
- Contract: plugin hook `before_tool_call`
- Retrieved: 2026-08-10
- Official source commit:
  <https://github.com/openclaw/openclaw/commit/176716da74594b1cb44650a4db5f9d20b26ff683>
- Official hook documentation:
  <https://docs.openclaw.ai/plugins/hooks#tool-call-policy>

At this snapshot the hook event carries `toolName`, `params`, and optional
host-derived discriminators and correlation fields including `toolKind`,
`toolInputKind`, `derivedPaths`, `runId`, and `toolCallId`.  Its context carries
scope fields including `agentId`, `sessionKey`, `sessionId`, and `runId`.
The hook can block, rewrite parameters, or require approval before execution.

The source-contract target must not be confused with an installable release.
On 2026-08-10, `npm view openclaw@2026.8.1` returned `E404`; the npm `latest`
tag instead resolved to `2026.7.1-2`.  The fixture therefore tests the pinned
source/API snapshot, while the audit below separately examines the published
stable package.  Neither result is described as a live OpenClaw deployment.

The fixture serializes the hook's two arguments under `event` and `context`.
That outer object is a ScopeLatch test container, not an OpenClaw wire message.
The parser requires the pinned version and commit and rejects unknown fields.
For task isolation, ScopeLatch additionally requires `context.runId`, even though
the upstream type treats several correlation fields as optional.

## Security boundary

OpenClaw documents `derivedPaths` as best-effort hints that can be incomplete
or over-approximate.  VeriGate records them as provenance but never treats them
as authorization facts.  Selected top-level path parameters are independently
resolved beneath a configured workspace root.  Link/reparse components and
workspace escapes are rejected, while existing targets are bound to device,
inode/file identity, type, change time, and platform birth time when available.  A nonexistent target is bound to
its parent object and to the fact that the leaf is absent.

Tool classification is also fail closed.  A deployment must list the path
parameters for a tool or explicitly classify that tool as pathless/unbound;
unknown tools do not silently bypass path binding.

Recomputing this binding before a trace-only dispatch detects changes that
happen before the check.  It does not make a later pathname-based tool use the
same object; the Lean model records the classic check--replace--use
counterexample explicitly.

The separate `prototype/stable_handle_executor.py` now supplies one minimal
cooperating boundary.  It binds the object and seals the request for approval
without holding a descriptor during the human wait.  After one-use issue but
before reservation, it opens the existing regular file, checks object identity,
and keeps that descriptor alive across durable reservation and read or write. It is
fed by the pinned hook projection but is not installed as an OpenClaw plugin
and does not invoke OpenClaw's ordinary pathname-based tool implementation.
The result therefore establishes a runnable integration pattern, not source
refinement of OpenClaw, Python, or the operating system.

## Published stable runtime audit

We also inspected the compiled JavaScript extracted from npm package
`openclaw@2026.7.1-2` (registry SHA-512 integrity
`ycF3yPcbjN6bUPeaUx6Mh6vze1hQWoD3CT/wWcmD7a8xaHHHRUaAlaq+lFxMHf1ssEgODVAwjlzYqp2twkYZ7g==`).
This was a source audit of package payloads, not a successfully started
Gateway.  Two findings shape the stage-14 model:

1. `hook-runner-global-BmIrGlLG.js` (SHA-256
   `c066170e97a2355603f0bdd3079a687bf835632856a741fa9a92683d7d4b2750`)
   makes `block: true` terminal, retains the first approval request, and, once
   approval exists, ignores parameter rewrites from a different lower-priority
   plugin.  The feared cross-plugin post-approval rewrite is therefore already
   mitigated in this stable runtime.
2. `agent-tools.before-tool-call-C95DXQXZ.js` (SHA-256
   `02e0b2199ad0ccdea06f7a7516642ca9b6265e8d05a2859816cd3497adb2c7c1`)
   contains two approval wait paths.  Both accept explicit `allow-once` and
   `allow-always`, but both also continue on an unresolved outcome when legacy
   `timeoutBehavior` is `allow`.  This conflicts with the current official
   type comment that unresolved approvals always deny.

`prototype/approval_composition.py` records both behaviors without executing
OpenClaw.  The proposed strict boundary omits the legacy timeout option,
rejects persistent `allow-always`, and creates a digest-bound atomic receipt
only after explicit `allow-once`.  A mismatch retires the receipt and exactly
one matching concurrent consumer can win.

The later published-package integration goes beyond this source audit.
`integration/openclaw_published_broker.mjs` verifies the tarball SHA-256
`5bb525f36f471a41239615d321c441778c7e1c007018ed6d84b795be77803276`
and both compiled-module hashes, imports the actual embedded broker export,
and returns its raw resolution outcome.  The bridge does not start a Gateway,
model, channel, approval UI, or tool.  The Python strict boundary routes only
explicit allow-once outcomes into the receipt/SQLite/stable-handle path.  Its
100-operation benchmark and limitations are recorded in
`../results/published-openclaw-benchmark-2026-08-10.json`.
