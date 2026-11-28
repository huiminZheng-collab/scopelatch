# ScopeLatch reproducibility artifact

This is the `v1.0.0` artifact for **ScopeLatch: Authenticated Approval
Envelopes for Bounded LLM-Agent Tool Effects**.

- DOI: [10.5281/zenodo.21898079](https://doi.org/10.5281/zenodo.21898079)
- Authors: Huimin Zheng (corresponding author) and Rui Li
- Affiliation: Anhui Science and Technology University
- License: MIT

The artifact contains Lean 4 proofs, TLA+ specifications and recorded checks,
Python reference implementations and tests, and a harness for a hash-pinned
OpenClaw package boundary.  It contains no live Gateway, model, approval UI,
credentials, or bundled copy of the OpenClaw npm package.

## Start here

Read `ARTIFACT.md` for the claim-to-command map, runtime versions, pinned
package hashes, and scope limitations.  The principal checks are:

```powershell
python -m unittest discover -s tests -v
python -O -m unittest discover -s tests -v
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run-lean.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run-tlc.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/check-refinement.ps1
```

The OpenClaw boundary checks download/install the pinned external package only
when invoked and disable npm install scripts.  See `ARTIFACT.md` before running
them.

## Integrity and version identity

`REVISION.txt` identifies the exact source commit used to assemble this ZIP.
`SHA256SUMS` covers every other file in the ZIP.  Verify the latter from the
unpacked artifact with:

```powershell
Get-Content SHA256SUMS | ForEach-Object {
  $hash, $path = $_ -split '  ', 2
  if ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower() -ne $hash) {
    throw "hash mismatch: $path"
  }
}
```

If the files change, cite a new Zenodo version instead of treating it as this
snapshot.
