"""Ed25519 signatures over a receipt, with ssh-keygen — the same primitive `gama-mandate` and SIGIL use.

The portfolio had four receipt implementations and one shared idea: canonical JSON, a SHA-256 hash, and a
signature over that hash. HMAC (the default here) needs a shared secret, so two organisations cannot verify
each other. This module signs with an SSH key in a namespace and verifies against an `allowed_signers` file,
which is what the rest of the stack already does — the first step to one receipt format rather than four.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

from . import sshverify

NAMESPACE = "proofgate-receipt"


class SignatureError(RuntimeError):
    pass


def _keygen() -> str:
    """Absolute path; `PATH` lookup is what let a fake `ssh-keygen` return 0 for every signature (2026-12-01)."""
    override = os.environ.get("PROOFGATE_SSH_KEYGEN")
    if override:
        if not os.path.isabs(override):
            raise SignatureError("PROOFGATE_SSH_KEYGEN must be an absolute path")
        return override
    for candidate in ("/usr/bin/ssh-keygen", "/bin/ssh-keygen", "/usr/local/bin/ssh-keygen"):
        if os.path.exists(candidate):
            return candidate
    return shutil.which("ssh-keygen") or "ssh-keygen"


def _keygen_env() -> dict:
    return {"HOME": os.environ.get("HOME", "/tmp")}


def _run(args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=20,
                              env=_keygen_env())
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
        done = _run([_keygen(), "-Y", "sign", "-f", key_path, "-n", namespace, data])
        if done.returncode != 0:
            raise SignatureError((done.stderr or done.stdout).strip()[:200])
        with open(data + ".sig", encoding="utf-8") as fh:
            return fh.read()


def _allowed_key(allowed_signers: str, signer: str) -> bytes | None:
    """The Ed25519 key the signers file allows for `signer` (first match)."""
    try:
        with open(allowed_signers, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                tokens = line.split()
                if len(tokens) < 3 or not tokens[0].split(",")[0].endswith(signer):
                    continue
                key = sshverify.public_key_bytes(" ".join(tokens[-2:]))
                if key:
                    return key
    except OSError:
        return None
    return None


def verify(payload: str, signer: str, signature: str, allowed_signers: str,
           namespace: str = NAMESPACE) -> bool:
    """Verify an SSHSIG block against an allowed_signers file. False on any failure.

    The signature is checked in process first: the exit code of a binary resolved through `PATH` used to be the
    whole trust decision, so a fake `ssh-keygen` made every signature valid (reproduced 2026-12-01).
    """
    if not (signature and signer and allowed_signers and os.path.exists(allowed_signers)):
        return False
    key = _allowed_key(allowed_signers, signer)
    if key is not None and not sshverify.verify(payload, signature, namespace, key):
        return False
    with tempfile.TemporaryDirectory() as tmp:
        payload_path = os.path.join(tmp, "payload")
        sig_path = os.path.join(tmp, "payload.sig")
        with open(payload_path, "w", encoding="utf-8") as fh:
            fh.write(payload)
        with open(sig_path, "w", encoding="utf-8") as fh:
            fh.write(signature)
        done = _run([_keygen(), "-Y", "verify", "-f", allowed_signers, "-I", signer,
                     "-n", namespace, "-s", sig_path], stdin=payload)
    return done.returncode == 0
