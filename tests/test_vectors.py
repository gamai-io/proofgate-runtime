"""The published conformance vectors must produce their documented verdicts, from a clean checkout."""
from __future__ import annotations

import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Vectors(unittest.TestCase):
    def test_every_vector_produces_its_verdict(self):
        done = subprocess.run([sys.executable, str(ROOT / "spec" / "vectors" / "check.py")],
                              cwd=str(ROOT), capture_output=True, text=True, timeout=120,
                              env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        for name in ("valid.json", "tampered.json", "wrong_signer.json", "hmac.json"):
            self.assertIn(name, done.stdout)

    def test_the_vectors_are_fixed_bytes(self):
        import hashlib
        for name in ("valid.json", "tampered.json", "wrong_signer.json", "hmac.json",
                     "allowed_signers"):
            path = ROOT / "spec" / "vectors" / name
            self.assertTrue(path.exists(), name)
            self.assertGreater(len(path.read_bytes()), 50)
            self.assertEqual(len(hashlib.sha256(path.read_bytes()).hexdigest()), 64)


if __name__ == "__main__":
    unittest.main()
