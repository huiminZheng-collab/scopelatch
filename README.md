# ScopeLatch

**Authenticated Approval Envelopes for Bounded LLM-Agent Tool Effects**

Research by **Huimin Zheng and Rui Li**, Anhui Science and Technology University.

**Accepted at ISAICS 2026**, the 2026 IEEE 3rd International Symposium on AI and Cybersecurity ([conference website](https://www.isaics.net/); November 20–22, 2026, Rizhao, China). Acceptance is recorded in the authors' project records. This repository does not assert that the proceedings paper is already published or indexed; a verified publisher citation will be added when available. The Zenodo DOI below identifies the **software artifact**, not the proceedings paper.

## What it does

ScopeLatch studies how a human approval for an LLM agent's tool use stays bound to the approved request, execution principal, action scope and finite budget under concurrent workers, duplicate delivery, retries and crashes.

It combines authenticated approval envelopes, actor-bound unit permits, shared admission/accounting state and conservative recovery: an uncertain external outcome remains `Unknown` rather than automatically returning its allowance for retry. The artifact includes Lean 4 models/proofs, TLA+ specifications, Python reference implementations/tests, recorded checks and a hash-pinned OpenClaw package-boundary harness.

These guarantees are conditional. Trusted approval and host identity, protected shared linearizable state without external rollback, and mediation of relevant effect paths remain deployment assumptions. The one-byte lease coordinates cooperating adapters; it is **not** protection against arbitrary SQLite writers. Finite checks and model-level proofs are not whole-program or host-wide verification. The reference artifact is not a production sandbox, an AgentOS, or a live approval UI.

## Dates and versions

| Date | Milestone |
| --- | --- |
| August 2026 | Original research and reproducibility artifact; the dated artifact records include work on August 10–12. |
| August 12, 2026 | Original conference submission recorded; artifact v1.0.0 released on Zenodo. |
| 2026 | Accepted at ISAICS 2026. No exact acceptance-notification date is inferred here. |
| October 14, 2026 | Local manuscript revision used as the later teaching-deck baseline. |
| November 11, 2026 | English web teaching deck prepared. |
| November 28, 2026 | This GitHub mirror and project introduction assembled. |

## Downloads and navigation

- **Archived artifact v1.0.0:** [Zenodo record](https://zenodo.org/records/21898079), version DOI [10.5281/zenodo.21898079](https://doi.org/10.5281/zenodo.21898079).
- **All artifact versions:** concept DOI [10.5281/zenodo.21898078](https://doi.org/10.5281/zenodo.21898078). Use the version DOI above when citing these exact bytes.
- **Original ZIP:** [ScopeLatch-artifact-v1.0.0.zip](releases/ScopeLatch-artifact-v1.0.0.zip), byte-identical to the publicly archived checksum.
- **Browsable code and formal models:** [artifact/](artifact/); begin with [ARTIFACT.md](artifact/ARTIFACT.md) for the original claim-to-command map and dependency requirements.
- **English slides — [Play online](https://huiminzheng-collab.github.io/scopelatch/slides/)** using GitHub Pages; [HTML source](slides/index.html); [usage notes](slides/README.md). The GitHub `blob` page displays HTML source; use the live Pages link to present. Offline use is still available by downloading the repository and opening `slides/index.html`.
- **Release identity and limitations:** [PROVENANCE.md](PROVENANCE.md), [RELEASE-MANIFEST.sha256](RELEASE-MANIFEST.sha256), [RIGHTS.md](RIGHTS.md).

The historical artifact and later teaching deck are deliberately separate versions. Original files and results have not been rewritten to imply later experiments were part of the August artifact. No new research campaign, dependency installation or proof rebuild was performed for this mirror.

## Reproduction

Read [artifact/ARTIFACT.md](artifact/ARTIFACT.md) first. It lists the pinned runtime/dependency versions, recorded commands and scope limits. Run original commands from the `artifact/` directory, not this repository root. Some optional OpenClaw checks acquire a pinned external package; inspect those requirements before running them. This mirror preserves historical receipts and does not claim a new independent replay on a different machine.

## Citation and rights

Use [CITATION.cff](CITATION.cff) for the software artifact. The original code/proofs are MIT-licensed; presentation media and third-party libraries have separate rights described in [RIGHTS.md](RIGHTS.md). This release was prepared with AI assistance; the slides also contain AI-assisted teaching material and a labeled AI-generated concept illustration.
