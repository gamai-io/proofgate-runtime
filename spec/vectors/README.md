# Conformance vectors

Three fixed receipts + one allowed_signers file. An implementation is compatible with this envelope if it
returns the expected verdict on all four without reading this package's code.

| file | verdict |
|---|---|
| `valid.json` | valid, signed |
| `tampered.json` | `E_RESULT_DIGEST` (and `E_RECEIPT_HASH` if the hash is recomputed wrong) |
| `wrong_signer.json` | `E_SIGNATURE` — signed by a key that is not in `allowed_signers` |
| `hmac.json` | valid with `key = "conformance-secret"` |

Run them with `python3 spec/vectors/check.py`.
