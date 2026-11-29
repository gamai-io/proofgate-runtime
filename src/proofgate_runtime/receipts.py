"""Signed receipts for evidence-first agent actions.

A receipt binds an intent to a result with SHA-256 digests. Two signature styles are supported:

* **HMAC-SHA256** (default): tamper-evident for parties that share a secret, stdlib only.
* **Ed25519 via ssh-keygen** (0.3.0): signed over the same `receipt_hash`, verified against an
  `allowed_signers` file — the same primitive `gama-mandate` and SIGIL use, so a receipt signed here can be
  checked by a verifier that knows nothing about this package.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any

VERSION = "1"
ALG = "HMAC-SHA256"
ED25519_ALG = "ssh-ed25519"


class SignatureError(RuntimeError):
    pass


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), default=str)


def sha256_hex(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def _key_bytes(key: str | bytes | None) -> bytes | None:
    if key is None:
        return None
    return key.encode("utf-8") if isinstance(key, str) else key


def _core(receipt: dict) -> dict:
    return {k: v for k, v in receipt.items() if k not in ("sig", "receipt_hash")}


def make_receipt(intent: Any, result: Any, key: str | bytes | None = None,
                 meta: dict | None = None, prev_hash: str = "GENESIS",
                 extra: dict | None = None) -> dict:
    """Create a receipt. If key is provided, add an HMAC-SHA256 signature.

    ``prev_hash`` links receipts into a tamper-evident chain (GENESIS for the
    first one). ``extra`` fields are merged before hashing so they are covered
    by both receipt_hash and the signature.
    """
    receipt = {
        "v": VERSION,
        "receipt_id": str(uuid.uuid4()),
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "intent": intent,
        "result": result,
        "intent_hash": sha256_hex(intent),
        "result_digest": sha256_hex(result),
        "prev_hash": prev_hash,
    }
    if meta:
        receipt["meta"] = meta
    if extra:
        receipt.update(extra)
    receipt["receipt_hash"] = sha256_hex(_core(receipt))
    kb = _key_bytes(key)
    if kb:
        receipt["sig"] = {
            "alg": ALG,
            "value": hmac.new(kb, receipt["receipt_hash"].encode("utf-8"),
                              hashlib.sha256).hexdigest(),
        }
    return receipt


def sign_receipt_ed25519(receipt: dict, key_path: str, signer: str,
                         namespace: str | None = None) -> dict:
    """Sign `receipt_hash` with an SSH key; the signature travels inside the receipt."""
    from . import ed25519
    namespace = namespace or ed25519.NAMESPACE
    if "receipt_hash" not in receipt:
        raise SignatureError("receipt has no receipt_hash")
    out = dict(receipt)
    out["sig"] = {"alg": "ssh-ed25519", "signer": signer, "namespace": namespace,
                  "value": ed25519.sign(str(receipt["receipt_hash"]), key_path, namespace)}
    return out


def verify_receipt(receipt: dict, key: str | bytes | None = None,
                   require_signature: bool = True, **kwargs) -> dict:
    """Verify hashes and, when present, the signature. Fail closed."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        return {"valid": False, "signed": False, "errors": ["E_NOT_OBJECT"]}
    for field in ("v", "receipt_id", "created", "intent_hash", "result_digest",
                  "receipt_hash"):
        if field not in receipt:
            errors.append("E_MISSING_" + field.upper())
    if "intent" not in receipt:
        errors.append("E_MISSING_INTENT")
    if "result" not in receipt:
        errors.append("E_MISSING_RESULT")
    if "intent" in receipt and receipt.get("intent_hash") != sha256_hex(receipt["intent"]):
        errors.append("E_INTENT_HASH")
    if "result" in receipt and receipt.get("result_digest") != sha256_hex(receipt["result"]):
        errors.append("E_RESULT_DIGEST")
    core = _core(receipt)
    if receipt.get("receipt_hash") != sha256_hex(core):
        errors.append("E_RECEIPT_HASH")
    signed = "sig" in receipt
    if signed and (receipt.get("sig") or {}).get("alg") == "ssh-ed25519":
        # Ed25519 receipts are verified against an allowed_signers file, not a shared secret
        signers_path = kwargs.get("signers_path")
        if not signers_path:
            errors.append("E_NO_SIGNERS")
        else:
            from . import ed25519
            sig = receipt.get("sig") or {}
            if not ed25519.verify(str(receipt.get("receipt_hash", "")),
                                  str(sig.get("signer") or ""), str(sig.get("value") or ""),
                                  signers_path, str(sig.get("namespace") or ed25519.NAMESPACE)):
                errors.append("E_SIGNATURE")
        return {"valid": not errors, "signed": True, "errors": errors,
                "receipt_hash": receipt.get("receipt_hash")}
    if require_signature and not signed:
        errors.append("E_UNSIGNED")
    if signed:
        sig = receipt.get("sig") or {}
        if sig.get("alg") != ALG:
            errors.append("E_SIG_ALG")
        kb = _key_bytes(key)
        if kb is None:
            errors.append("E_NO_KEY")
        else:
            want = hmac.new(kb, str(receipt.get("receipt_hash", "")).encode("utf-8"),
                            hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(sig.get("value", "")), want):
                errors.append("E_SIGNATURE")
    return {"valid": not errors, "signed": signed, "errors": errors,
            "receipt_hash": receipt.get("receipt_hash")}


def verify_chain(receipts: list[dict], key: str | bytes | None = None,
                 require_signature: bool = True) -> dict:
    """Verify a simple prev_hash chain (first prev_hash = GENESIS)."""
    errors: list[str] = []
    prev = "GENESIS"
    for i, rec in enumerate(receipts or []):
        if rec.get("prev_hash") != prev:
            errors.append("E_CHAIN_AT_%d" % i)
        res = verify_receipt(rec, key=key, require_signature=require_signature)
        if not res["valid"]:
            errors.extend("%s@%d" % (e, i) for e in res["errors"])
        prev = rec.get("receipt_hash", "")
    return {"valid": not errors, "count": len(receipts or []), "errors": errors}
