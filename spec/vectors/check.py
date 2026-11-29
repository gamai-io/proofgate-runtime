#!/usr/bin/env python3
"""Apply the conformance vectors. Exit 0 only when every expected verdict is produced."""
from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
from proofgate_runtime.receipts import verify_receipt  # noqa: E402

CASES = [
    ("valid.json", {"signers_path": str(HERE / "allowed_signers")}, True, None),
    ("tampered.json", {"signers_path": str(HERE / "allowed_signers")}, False, "E_RESULT_DIGEST"),
    ("wrong_signer.json", {"signers_path": str(HERE / "allowed_signers")}, False, "E_SIGNATURE"),
    ("hmac.json", {"key": "conformance-secret"}, True, None),
]


def main() -> int:
    failures = 0
    for name, kwargs, want_valid, want_error in CASES:
        receipt = json.loads((HERE / name).read_text(encoding="utf-8"))
        result = verify_receipt(receipt, require_signature=True, **kwargs)
        ok = result["valid"] is want_valid and (want_error is None or want_error in result["errors"])
        failures += 0 if ok else 1
        print("%-18s valid=%-5s errors=%s %s"
              % (name, result["valid"], result["errors"] or "-", "ok" if ok else "FAIL"))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
