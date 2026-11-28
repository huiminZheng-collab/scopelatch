# ScopeLatch artifact manifest

Release: `v1.0.0`

Archive DOI: [10.5281/zenodo.21898079](https://doi.org/10.5281/zenodo.21898079)

This DOI is registered when the associated Zenodo draft is published.  The
release ZIP adds `REVISION.txt` with the complete source commit and
`SHA256SUMS` with hashes of every payload file.  The external SHA-256 of the
ZIP is reported on the Zenodo record and alongside the file delivered to the
deposit owner.

## Main claims and entry points

| Claim | Executable or proof entry point | Expected result |
|---|---|---|
| HMAC approval/actor binding and replay rejection | `scripts/check-authenticated-approval.ps1` | 16 targeted tests; 15 Lean jobs |
| Complete Python regression | `python -m unittest discover -s tests -v` | 139 tests |
| Optimization-safe Python regression | `python -O -m unittest discover -s tests -v` | 139 tests; corrupt state is rejected |
| All Lean proofs and axiom audit | `scripts/run-lean.ps1` | 15 jobs; no placeholder proofs |
| TLA+ finite checks and expected counterexamples | `scripts/run-tlc.ps1` | recorded finite closures/counterexamples |
| Python/Lean replay, contracts and finite kernel | `scripts/check-refinement.ps1` | replay and public-method checks pass |
| Published OpenClaw package boundary | `scripts/check-published-openclaw.ps1` | pinned-package audit and 100-operation benchmark |
| Confirmation terminal ordering | `scripts/check-confirmation-provenance.ps1` | 7 broker terminal-order scenarios |

The new authentication layer is implemented in
`prototype/authenticated_approval.py`, tested by
`tests/test_authenticated_approval.py`, and modeled in
`formal/lean/VeriGate/AuthenticatedEnvelope.lean` and
`formal/lean/VeriGate/ActorBoundEnvelope.lean`. The machine-readable run
summary is `formal/results/authenticated-envelope-check-2026-08-11.txt`.

## Runtime and pinned external package

- Lean is pinned by `formal/lean/lean-toolchain` to 4.32.2.
- TLC results were produced with TLA+ tools 2.19.
- Python tests use only the standard library plus repository code.
- The published OpenClaw target is `openclaw@2026.7.1-2`.
- npm tarball SHA-256:
  `5bb525f36f471a41239615d321c441778c7e1c007018ed6d84b795be77803276`.
- The compiled approval and hook modules are independently checked by
  `scripts/check-published-openclaw.ps1` before execution.
- Dependency install scripts are disabled for the pinned-package experiment.

Generated/build directories under `.tools/` and `tmp/` are intentionally not
part of the archive. The reproduction scripts explain how to supply the
official Lean toolchain and pinned npm package when they are absent.

## Security interpretation

The Python approval envelope uses HMAC-SHA-256 with constant-time tag
comparison over canonical JSON. Here `principal` means the execution principal
named by the trusted approval channel; authenticating the human who used that
channel is a separate deployment layer. The envelope binds that principal,
session, request, action digest, budget, and a fresh 256-bit monitor challenge.
The Lean model treats
the cryptographic seal symbolically: attackers may deliver arbitrary envelopes
but cannot add to the trusted UI-issuance log. Consequently, the theorem is a
protocol correspondence result under symbolic unforgeability, not a proof of
HMAC's computational security.

The executable protected boundary also requires a sealed `HostActorContext`
for issue, admission and effect recording, and returns a signed
`ActorBoundPermit` rather than a bare permit identifier. The trusted host must
authenticate the channel/process identity before invoking the actor signer and
must keep that signer and its key outside model/tool control. This reference
boundary does not implement identity authentication or delegation. Independent
authority domains also require disjoint grants or complete mediation through a
shared linearizable ledger; their local one-use counts do not automatically
compose into a global budget.

Production modules use explicit runtime exceptions rather than relying on
Python `assert` for invariant, refinement, parsing, persistence, or reference
trace checks, so optimized execution with `python -O` cannot silently remove
those checks or their side effects.

The artifact does not contain a live OpenClaw Gateway, approval UI, model,
channel, human-subject study, OS-enforced database isolation, rollback-secure
storage, or source-level refinement of Python/JavaScript/SQLite/filesystem
semantics. The broker harness calls a pinned compiled class in process. The
HMAC reference path is not installed into OpenClaw's real UI/channel path.

## Release layout

The public ZIP contains this manifest, `README.md`, `CITATION.cff`, `LICENSE`,
the `formal/`, `prototype/`, `integration/`, `scripts/`, and `tests/`
directories, plus the generated `REVISION.txt` and `SHA256SUMS`.  It excludes
paper PDFs and sources, the Chinese report, internal research notes, external
review reports, Git history, downloaded packages, runtime caches, and scratch
files.

For corrections that change files after publication, create a new Zenodo
version rather than silently replacing this snapshot.
