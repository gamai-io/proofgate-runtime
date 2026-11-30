"""Property tests over canonicalization and the receipt hash, because one byte decides everything.

The receipts are only as good as the rule that turns a Python object into bytes: if two encoders disagree, a
verifier rejects a valid receipt (false alarm) or, worse, two different objects hash the same. These tests use a
fixed seed so they are reproducible, and they exercise the shapes that actually appear in intents: unicode,
nested containers, numbers that look alike, empty containers and keys in another order.

Plain `unittest`: the project's CI runs `python -m unittest discover`, and a test that needs pytest to import
would fail there (which is exactly what 0.3.5's tag showed).
"""
from __future__ import annotations

import contextlib
import itertools
import random
import subprocess
import sys
import unittest

from proofgate_runtime.receipts import canonical_json, make_receipt, sha256_hex, verify_chain

SEED = 20261130


@contextlib.contextmanager
def raises(*errors):
    try:
        yield
    except errors:
        return
    raise AssertionError("expected one of %s" % (errors,))


def structures() -> list:
    """A small, deterministic population of JSON-ish values."""
    rng = random.Random(SEED)
    scalars = [None, True, False, 0, 1, -1, 1.5, -0.0, "", "x", "čćžšđ", "0", "1", "١٢٣", "🙂",
               "a" * 40, 10 ** 18, 2 ** 53 - 1]
    out = list(scalars)
    for _ in range(60):
        items = [rng.choice(out) for _ in range(rng.randint(0, 4))]
        if rng.random() < 0.5:
            out.append({("k%d" % i): v for i, v in enumerate(items)})
        else:
            out.append(items)
    return out


class CanonicalProperties(unittest.TestCase):
    def test_key_order_never_changes_the_bytes(self):
        for value in structures():
            if not isinstance(value, dict):
                continue
            shuffled = list(value.items())
            random.Random(SEED).shuffle(shuffled)
            self.assertEqual(canonical_json(dict(shuffled)), canonical_json(value), value)

    def test_the_same_object_hashes_the_same_across_processes(self):
        code = ("from proofgate_runtime.receipts import sha256_hex;"
                "print(sha256_hex({'b':[1,2,{'c':'č'}],'a':None}))")
        outs = {subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                               env={"PYTHONHASHSEED": seed, "PATH": "/usr/bin:/bin"}).stdout.strip()
                for seed in ("0", "1", "12345")}
        self.assertEqual(len(outs), 1, outs)

    def test_different_values_never_share_a_hash_in_the_population(self):
        seen: dict[str, object] = {}
        collisions = []
        for value in structures():
            digest = sha256_hex({"k": value})
            if digest in seen and canonical_json(seen[digest]) != canonical_json({"k": value}):
                collisions.append((seen[digest], value))
            seen[digest] = {"k": value}
        self.assertEqual(collisions, [])

    def test_unpaired_surrogates_do_not_crash_the_encoder(self):
        with raises(UnicodeEncodeError, ValueError):
            sha256_hex({"s": "\ud800"})

    def test_every_field_of_a_receipt_is_covered_by_the_hash(self):
        receipt = make_receipt({"task": "invoice"}, {"verdict": "confirmed"}, meta={"m": 1})
        original = receipt["receipt_hash"]
        for key in ("intent", "result", "meta", "created", "v"):
            tampered = dict(receipt)
            if isinstance(tampered[key], dict):
                tampered[key] = {**tampered[key], "injected": True}
            else:
                tampered[key] = "tampered"
            new = make_receipt(tampered["intent"], tampered["result"], meta=tampered["meta"])
            self.assertNotEqual(new["receipt_hash"], original, key)

    def test_the_chain_breaks_on_any_single_edit(self):
        receipts, prev = [], "GENESIS"
        for index in range(4):
            receipt = make_receipt({"n": index}, {"ok": True}, prev_hash=prev)
            prev = receipt["receipt_hash"]
            receipts.append(receipt)
        self.assertTrue(verify_chain(receipts, require_signature=False)["valid"])
        for index, field in itertools.product(range(4), ("intent", "result")):
            edited = [dict(r) for r in receipts]
            edited[index][field] = {**edited[index][field], "edited": True}
            self.assertFalse(verify_chain(edited, require_signature=False)["valid"], (index, field))


if __name__ == "__main__":
    unittest.main()
