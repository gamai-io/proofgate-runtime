"""Two holes this closes: a boolean accepted as exit code 0, and attestation with no verifier side.

Both were found by the harness's trust-gap suite, which skipped them because the functions did not exist.
"""
from __future__ import annotations

import base64
import pathlib
import re
import unittest

from proofgate_runtime import check, check_attested_ed25519
from proofgate_runtime.claims import _canon


class RcZeroBool(unittest.TestCase):
    def test_false_is_not_exit_code_zero(self):
        report = check([{"predicate": "rc_zero", "observed": False}])
        self.assertFalse(report["ok"], "bool False was coerced to int 0 and accepted as rc_zero")
        self.assertEqual(report["claims"][0]["status"], "unverified")

    def test_zero_is_still_zero(self):
        self.assertTrue(check([{"predicate": "rc_zero", "observed": 0}])["ok"])

    def test_string_zero_is_accepted(self):
        self.assertTrue(check([{"predicate": "rc_zero", "observed": "0"}])["ok"])

    def test_nonzero_is_refuted(self):
        report = check([{"predicate": "rc_zero", "observed": 1}])
        self.assertFalse(report["ok"])
        self.assertEqual(report["claims"][0]["status"], "refuted")


class Version(unittest.TestCase):
    def test_package_version_matches_pyproject(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        text = (root / "pyproject.toml").read_text(encoding="utf-8")
        declared = re.search(r'(?m)^version = "([^"]+)"', text).group(1)
        import proofgate_runtime
        self.assertEqual(proofgate_runtime.__version__, declared,
                         "__version__ drifted from pyproject (it said 0.2.1 while PyPI served 0.3.13)")


try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTO = False


@unittest.skipUnless(HAVE_CRYPTO, "needs the ed25519 extra")
class AttestedEd25519(unittest.TestCase):
    def setUp(self):
        self.priv = Ed25519PrivateKey.generate()
        self.pem = self.priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(self, claim):
        # the signature covers the claim as it is verified: source included, attestation excluded
        signed = dict(claim, source="executor")
        sig = self.priv.sign(_canon(signed).encode("utf-8"))
        return dict(signed, attestation={"alg": "Ed25519", "value": base64.b64encode(sig).decode()})

    def test_a_signed_claim_verifies(self):
        claim = self.sign({"predicate": "eq_num", "expected": 4, "observed": 4})
        report = check_attested_ed25519([claim], public_key_pem=self.pem, source="executor")
        self.assertTrue(report["ok"], report.get("reason"))
        self.assertEqual(report["attested"], "Ed25519")

    def test_a_changed_field_invalidates_the_signature(self):
        claim = self.sign({"predicate": "eq_num", "expected": 4, "observed": 4})
        claim["observed"] = 999
        report = check_attested_ed25519([claim], public_key_pem=self.pem, source="executor")
        self.assertFalse(report["ok"])
        self.assertIn("signature", report["reason"])

    def test_an_unsigned_claim_is_rejected(self):
        report = check_attested_ed25519([{"predicate": "eq_num", "expected": 4, "observed": 4}],
                                        public_key_pem=self.pem, source="executor")
        self.assertFalse(report["ok"])

    def test_a_claim_from_another_source_is_rejected(self):
        claim = self.sign({"predicate": "eq_num", "expected": 4, "observed": 4})
        report = check_attested_ed25519([claim], public_key_pem=self.pem, source="sor")
        self.assertFalse(report["ok"])

    def test_another_key_does_not_verify(self):
        claim = self.sign({"predicate": "eq_num", "expected": 4, "observed": 4})
        other = Ed25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertFalse(check_attested_ed25519([claim], public_key_pem=other)["ok"])


if __name__ == "__main__":
    unittest.main()
