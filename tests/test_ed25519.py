"""Ed25519 receipts: the signature must verify against an allowed_signers file, and nothing else."""
from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

from proofgate_runtime import ed25519
from proofgate_runtime.receipts import make_receipt, sign_receipt_ed25519, verify_receipt


def _keypair(tmp: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    key = tmp / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "approver",
                    "-f", str(key)], check=True)
    public = pathlib.Path(str(key) + ".pub").read_text().split()
    signers = tmp / "allowed_signers"
    signers.write_text('approver namespaces="proofgate-receipt" %s %s approver\n'
                       % (public[0], public[1]), encoding="utf-8")
    return key, signers


class Ed25519(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.key, self.signers = _keypair(self.dir)
        self.receipt = make_receipt({"task": "pay", "amount": 10}, {"ok": True})

    def tearDown(self):
        self.tmp.cleanup()

    def test_sign_then_verify(self):
        signed = sign_receipt_ed25519(self.receipt, str(self.key), "approver")
        out = verify_receipt(signed, require_signature=True, signers_path=str(self.signers))
        self.assertTrue(out["valid"], out)
        self.assertTrue(out["signed"])

    def test_a_tampered_receipt_fails(self):
        signed = sign_receipt_ed25519(self.receipt, str(self.key), "approver")
        signed["result"] = {"ok": False}
        out = verify_receipt(signed, require_signature=True, signers_path=str(self.signers))
        self.assertFalse(out["valid"])
        self.assertIn("E_RESULT_DIGEST", out["errors"])

    def test_a_different_signer_file_fails(self):
        other = self.dir / "other"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "x",
                        "-f", str(other)], check=True)
        pub = pathlib.Path(str(other) + ".pub").read_text().split()
        signers = self.dir / "other_signers"
        signers.write_text('approver namespaces="proofgate-receipt" %s %s\n' % (pub[0], pub[1]),
                           encoding="utf-8")
        signed = sign_receipt_ed25519(self.receipt, str(self.key), "approver")
        out = verify_receipt(signed, require_signature=True, signers_path=str(signers))
        self.assertFalse(out["valid"])

    def test_without_a_signers_file_it_fails_closed(self):
        signed = sign_receipt_ed25519(self.receipt, str(self.key), "approver")
        out = verify_receipt(signed, require_signature=True)
        self.assertFalse(out["valid"])
        self.assertIn("E_NO_SIGNERS", out["errors"])

    def test_hmac_still_works(self):
        legacy = make_receipt({"t": 1}, {"ok": True}, key="secret")
        out = verify_receipt(legacy, key="secret")
        self.assertTrue(out["valid"], out)


if __name__ == "__main__":
    unittest.main()
