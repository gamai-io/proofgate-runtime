# Changelog

## 0.3.17 — 2026-12-13

- **Release artefacts are signed and anchored, not only attested.** A `sign` job after publish writes keyless
  Sigstore bundles and stamps `SHA256SUMS` into the public OpenTimestamps calendars, so the digests exist in a
  Bitcoin block next to the PEP 740 provenance statement.


## 0.3.16 — 2026-12-13

- README carries `mcp-name: io.github.gamai-io/proofgate-runtime`, the line the official MCP registry
  checks against the PyPI package before it accepts an entry. No code change.


## 0.3.14 — 2026-12-03

- **`rc_zero` no longer accepts a boolean.** `int(False) == 0`, so a claim `{"predicate": "rc_zero",
  "observed": false}` was **confirmed** - a failure reported as success, which is the one thing this package
  exists to prevent. A bool is now `unverified` with a stated reason; `0` and `"0"` still pass.
- **`check_attested_ed25519`** (new, optional extra `[ed25519]`): verify a claim against an Ed25519 signature
  and a public key supplied by the verifier, so the private key never enters the verifier's process. The
  signature covers the canonical claim without its `attestation` field, so changing any observed value
  invalidates it. `cryptography` is imported lazily; the core stays stdlib-only.
- **`__version__`** was `0.2.1` while PyPI served `0.3.13`; it now matches `pyproject.toml`, with a test.

## 0.3.13 — 2026-12-03

- Metadata only: PyPI project links now include the writing (dev.to), X and the site.
  No code change; numbers identical to 0.3.12. Published through the API-token workflow, so this
  version carries no PEP 740 attestation; 0.3.12 remains the attested build.

## 0.3.12 — 2026-12-01 (forgery)

- **Verification trusted a subprocess exit code.** `ssh-keygen` resolved through `PATH`; a two-line fake binary
  that exits 0 turned every string into a valid signature and received the private key during signing
  (reproduced). The SSHSIG blob is now verified in process (`proofgate_runtime/sshverify.py`), the binary is an
  absolute path (`/usr/bin/ssh-keygen`, `PROOFGATE_SSH_KEYGEN` override must be absolute) and runs with a
  scrubbed environment. The subprocess remains only for what it is good at.

## 0.3.11 — 2026-12-01 (claims)

- "What this does not do" now states the gap that matters most: it cannot see work an agent never claimed, so a
  silent omission produces no claim and the report is all-`confirmed`.
- The page names the nearest NIST AI 600-1 risk (Confabulation) as a vocabulary, not a compliance claim.

## 0.3.10 — 2026-12-01 (documentation)

- `docs/CASE_NOTES.md`: public incident claims and the status this runtime assigns to them. The Government of
  Canada statement of 2026-11-30 (activity it attributes to "malicious cyber threat actors using AI-enabled
  tools") is `unverified`: no indicators, no sample, no per-record evidence — the same status this package returns
  when nothing in a trajectory said `ok:true`. Documentation only; no code change.

## 0.3.9 — 2026-12-01 (documentation)

- The page said **"Current release: 0.3.4"** while the package was at 0.3.8 — a number four releases stale, and a
  hard-coded version in prose drifts by construction. Both the version line and the tagline now take the version
  from the PyPI badge and `pyproject.toml` instead of repeating it.

## 0.3.8 — 2026-12-01 (release fix)

- 0.3.7 was published from the tag's first commit and the tag was then moved after a changelog fix, so its artifact
  carries the mangled line and `verify_pypi` reports two differing files. This is the third time this exact mistake
  has been made in the portfolio (mandate 1.0.41, proofgate 0.3.2, now 0.3.7); the rule stands: **a tag a workflow
  has run on is never moved**, a correction is a new version.

## 0.3.7 — 2026-12-01 (documentation)

- The README names the case study's result file (`case-study/realistic/RESULTS_TESSERACT.md`) so the one
  measured number on the page has an artefact. Documentation only; no code change.

## 0.3.6 — 2026-11-30 (test fix)

- **0.3.5 shipped tests that could not run in this project's CI.** They imported `pytest`, while the workflow runs
  `python -m unittest discover` without pytest installed, so both 3.10 and 3.11 jobs failed at import. The same
  six property tests are now plain `unittest` and run in both. 0.3.5 stays published — its artifact is fine, its
  tag's CI was red — and this release supersedes it, because a tag is not something to move.

## 0.3.5 — 2026-11-30

- **Property tests over canonicalization and the chain** (`tests/test_canonical_properties.py`, 6 tests, fixed
  seed): key order never changes the bytes; the same object hashes identically under three PYTHONHASHSEEDs; no
  two values in a 100-value population share a hash; a lone surrogate is refused instead of crashing the
  encoder; every receipt field is covered by the hash; and any single edit in a four-receipt chain breaks it.
  Before this, canonicalization had example tests only.
- The repository description said "ProofGate Runtime v0.2" while the package was 0.3.4 — corrected on GitHub.

## 0.3.4 — 2026-11-30

- Documentation only: the page said "PyPI 0.3.0 is available" while 0.3.3 was published, and a section still
  read "What v0.1 does not do" — two version numbers that had not moved with the package. No code change.

## 0.3.3 — 2026-11-29

- Documentation only: the README banner said 0.3.0 while the package was 0.3.2. 0.3.2 itself was published
  from the commit before that fix and its tag was then moved, so `verify_pypi` reports two differing files;
  a published artifact cannot be repaired, only superseded. This release is that supersession.

## 0.3.2 — 2026-11-29

- **The README contradicted itself**: the new Ed25519 section says receipts can be signed with SSH keys, while
  "Honest status" still said "no asymmetric signatures yet". A reader checking the package would have found
  two opposite statements about the same feature. Corrected in both places (the summary line and the status
  list); no code change.

## 0.3.1 — 2026-11-29

- **Conformance vectors** in `spec/vectors/`: a valid Ed25519 receipt, a tampered one, one signed by a key
  that is not in `allowed_signers`, and an HMAC receipt. `python3 spec/vectors/check.py` applies the four
  expected verdicts, and a test runs it, so an independent implementation can be checked without reading
  this package.

## 0.3.0 — 2026-11-29

- **Ed25519 receipts via ssh-keygen**, verified against an `allowed_signers` file: the same signature
  primitive `gama-mandate` and SIGIL use, so a receipt can be checked by a verifier that knows nothing about
  this package. HMAC stays the default; a receipt signed with Ed25519 and verified without a signers file
  fails closed (`E_NO_SIGNERS`).
- `docs/INTEROP.md`: what the four receipt implementations in this stack share (JCS, SHA-256, SSHSIG over the
  digest), what they do not (field schemas, namespace), and the order that removes the copies without
  breaking anyone.
- README version banner was two releases stale (0.2.0); it now matches the package.

## 0.2.4 — 2026-11-29

- Documentation only: the packaged README carries the shared stack block.

## 0.2.3 — 2026-11-29

- Documentation only: removed the older one-line stack sentence that the shared block replaces, so the PyPI page shows one list instead of two.

## 0.2.2 — 2026-11-29

- Documentation only: the README now carries the same stack block as every other package in the set.

## 0.2.0 — 2026-11-05

- **Breaking:** `verify_receipt()` requires a valid HMAC signature by default; use `require_signature=False`/`--allow-unsigned` only for legacy unsigned receipts.
- MCP `make_receipt` signs with `PROOFGATE_HMAC_KEY`; unsigned MCP receipts get `_warning` and fail verification by default.
- CLI `make-receipt` refuses unsigned receipts unless `--allow-unsigned`; `verify-receipt` exits non-zero on invalid.
- README/limitations updated.

## 0.1.0 — 2026-11-05

- Claim verification (`verify_claims`): confirmed/refuted/unverified, fail-closed,
  SHA-256-bound report; BHS/EU/US money formats.
- Signed receipts (`make_receipt`, `verify_receipt`): SHA-256 intent/result digests,
  optional HMAC-SHA256 signature.
- Lite lexical prompt-injection guard (`check_injection`).
- MCP stdio server (`proofgate-runtime` tools) and CLI (`proofgate`).
- Tests + CI (Python 3.10–3.12).
- Published to PyPI as `proofgate-runtime` 0.1.0.
- Extracted from `gamai-io/gamai-trust` proofgate (Apache-2.0).