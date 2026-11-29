# One receipt, four implementations — where the interoperability actually is

The portfolio audit (2026-11-29) found four receipt implementations: HMAC in `proofgate-runtime`, Ed25519 over
canonical JSON in `gama-mandate`, `sigil-profile` and `audit-evidence`, and a vendored copy of this package
inside `gamai-trust` that had already drifted by one line. A buyer cannot verify one chain across two
packages, which is a problem for the central promise rather than for a feature list.

## What is shared, and what is not

| layer | shared today | not shared |
|---|---|---|
| canonical form | JCS (sorted keys, no whitespace, UTF-8) | field names and nesting |
| digest | SHA-256 over the canonical payload | whether the digest covers `sig` |
| signature | **ssh-keygen SSHSIG over that digest** (0.3.0 and the rest of the stack) | namespace (`proofgate-receipt` vs `mandate`), and therefore the allowed_signers line |
| chain | `prev_hash` link, `GENESIS` for the first | where the head is anchored |

So the **primitive** is already one: a verifier that knows `ssh-keygen` and an `allowed_signers` file can
check any of them. The schemas differ, and that is the work.

## What 0.3.0 changes

`proofgate-runtime` can now sign `receipt_hash` with an SSH key and verify it against an `allowed_signers`
file (`sign_receipt_ed25519`, `verify_receipt(..., signers_path=...)`). HMAC remains the default for callers
who only need a shared secret; a receipt signed with Ed25519 **fails closed** when no signers file is given,
rather than silently passing.

That is the first step, not the finish: a mandate receipt and a proofgate receipt still have different
fields, so a common verifier needs a mapping, not just the same signature primitive.

## The order that does not break anyone

1. **Publish this envelope** (done): algorithm, namespace, what is signed, how verification fails.
2. **Add a conformance vector** — three receipts (valid, tampered, wrong signer) as fixed JSON, so an
   implementation can test against the envelope without reading code.
3. **Make `gama-mandate` emit a proofgate-compatible envelope** for its receipts (same field names for
   `receipt_hash`, `prev_hash`, `sig`), keeping its own fields under `meta`.
4. **Delete the copies**: `gamai-trust` depends on `proofgate-runtime==0.3.x` instead of vendoring, and
   `audit-evidence`'s `verify_chain.py` is replaced by this package's verifier.
5. Only then claim "verify any receipt offline with one tool".

Until step 3 the honest sentence is: *the same signature primitive, different payload schemas* — which is what
this page says, and what the READMEs should say.
