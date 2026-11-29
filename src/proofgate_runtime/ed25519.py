"""Ed25519 signatures over a receipt, with ssh-keygen — the same primitive `gama-mandate` and SIGIL use.

The portfolio had four receipt implementations and one shared idea: canonical JSON, a SHA-256 hash, and a
signature over that hash. HMAC (the default here) needs a shared secret, so two organisations cannot verify
each other. This module signs with an SSH key in a namespace and verifies against an `allowed_signers` file,
which is what the rest of the stack already does — the first step to one receipt format rather than four.
"""
from __future__ import annotations

import os
import subprocess
import tempfile

NAMESPACE = "proofgate-receipt"


class SignatureError(RuntimeError):
    pass


def _run(args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover - host without ssh-keygen
        raise SignatureError("ssh-keygen is required for Ed25519 receipts: %s" % exc) from exc


def sign(payload: str, key_path: str, namespace: str = NAMESPACE) -> str:
    """Sign a string with an SSH private key; returns the armored SSHSIG block."""
    if not key_path or not os.path.exists(key_path):
        raise SignatureError("private key not found: %s" % key_path)
    with tempfile.TemporaryDirectory() as tmp:
        data = os.path.join(tmp, "payload")
        with open(data, "w", encoding="utf-8") as fh:
            fh.write(payload)
        done = _run(["ssh-keygen", "-Y", "sign", "-f", key_path, "-n", namespace, data])
        if done.returncode != 0:
            raise SignatureError((done.stderr or done.stdout).strip()[:200])
        with open(data + ".sig", encoding="utf-8") as fh:
            return fh.read()


def verify(payload: str, signer: str, signature: str, allowed_signers: str,
           namespace: str = NAMESPACE) -> bool:
    """Verify an SSHSIG block against an allowed_signers file. False on any failure."""
    if not (signature and signer and allowed_signers and os.path.exists(allowed_signers)):
        return False
    with tempfile.TemporaryDirectory() as tmp:
        payload_path = os.path.join(tmp, "payload")
        sig_path = os.path.join(tmp, "payload.sig")
        with open(payload_path, "w", encoding="utf-8") as fh:
            fh.write(payload)
        with open(sig_path, "w", encoding="utf-8") as fh:
            fh.write(signature)
        done = _run(["ssh-keygen", "-Y", "verify", "-f", allowed_signers, "-I", signer,
                     "-n", namespace, "-s", sig_path], stdin=payload)
    return done.returncode == 0
