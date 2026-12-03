"""Attested claims: the verifier checks a signature it did not produce the key for.

The HMAC path (`attest_claims` in the harness tests) needs a shared secret, so it cannot separate two
organisations. This module verifies an **Ed25519** signature with a public key supplied to the verifier: the
private key never enters the verifier's process, which is the property the test
`test_ed25519_private_key_stays_outside_verifier` exists to pin.

Format, one claim:

    {"predicate": "eq_num", "expected": 4, "observed": 4, "source": "executor",
     "attestation": {"alg": "Ed25519", "value": "<base64 signature>"}}

The signature covers the canonical JSON of the claim *without* the `attestation` field, so changing any
observed value invalidates it.

`cryptography` is an optional dependency (`pip install proofgate-runtime[ed25519]`); the rest of the package
stays stdlib-only and this module imports it lazily.
"""
from __future__ import annotations

import base64
import hmac

from .claims import EvidenceError, _canon, check


def _public_key(pem: str | bytes):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise EvidenceError(
            "Ed25519 verification needs the optional dependency: "
            "pip install 'proofgate-runtime[ed25519]'") from exc
    raw = pem if isinstance(pem, (bytes, bytearray)) else str(pem).encode("utf-8")
    try:
        return serialization.load_pem_public_key(raw)
    except ValueError as exc:
        raise EvidenceError("public_key_pem is not a PEM public key: %s" % exc)
    except TypeError:  # older cryptography builds
        key = Ed25519PublicKey.from_public_bytes(raw)
        return key


def _body(claim: dict) -> bytes:
    return _canon({k: v for k, v in claim.items() if k != "attestation"}).encode("utf-8")


def verify_ed25519(claim: dict, public_key_pem: str | bytes) -> tuple[bool, str]:
    """True when the claim carries a valid signature over its own body."""
    attestation = claim.get("attestation") or {}
    if str(attestation.get("alg") or "") != "Ed25519":
        return False, "attestation alg is %r, expected Ed25519" % (attestation.get("alg"),)
    value = attestation.get("value")
    if not value:
        return False, "attestation value is empty"
    try:
        signature = base64.b64decode(str(value), validate=True)
    except Exception:  # noqa: BLE001
        return False, "attestation value is not base64"
    key = _public_key(public_key_pem)
    from cryptography.exceptions import InvalidSignature
    try:
        key.verify(signature, _body(claim))
        return True, "signature ok"
    except InvalidSignature:
        return False, "signature does not cover this claim (a field changed?)"


def check_attested_ed25519(claims: list[dict], *, public_key_pem: str | bytes,
                           source: str | None = None) -> dict:
    """Evaluate only claims whose Ed25519 signature verifies against `public_key_pem`.

    Any unsigned, mis-signed or source-mismatched claim makes the whole report `unverified`: a partial result
    would let an attacker mix one forged claim into a set of good ones.
    """
    if not isinstance(claims, list) or not claims:
        return {"ok": False, "status": "unverified", "reason": "no claims",
                "claims": [], "counts": {"confirmed": 0, "refuted": 0, "unverified": 0}}
    for claim in claims:
        if not isinstance(claim, dict):
            return {"ok": False, "status": "unverified", "reason": "claim is not an object",
                    "claims": [], "counts": {"confirmed": 0, "refuted": 0, "unverified": 0}}
        if source is not None and claim.get("source") not in (None, source):
            return {"ok": False, "status": "unverified",
                    "reason": "claim source not trusted/mismatched: %s" % claim.get("source"),
                    "claims": [], "counts": {"confirmed": 0, "refuted": 0, "unverified": 0}}
        ok, why = verify_ed25519(claim, public_key_pem)
        if not ok:
            return {"ok": False, "status": "unverified",
                    "reason": "claim attestation missing or invalid: %s" % why,
                    "claims": [], "counts": {"confirmed": 0, "refuted": 0, "unverified": 0}}
    report = check([{k: v for k, v in c.items() if k != "attestation"} for c in claims])
    report["attested"] = "Ed25519"
    report["source"] = source
    return report
