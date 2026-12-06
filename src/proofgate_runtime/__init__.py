"""ProofGate Runtime — evidence-first claim verification and signed receipts."""
from .claims import evaluate, check, verify, demo, EvidenceError
from .guard import check_injection
from .receipts import make_receipt, verify_receipt, verify_chain, canonical_json, sha256_hex
from .attest import check_attested_ed25519, verify_ed25519

__version__ = "0.3.14"

__all__ = [
    "evaluate", "check", "verify", "demo", "EvidenceError",
    "check_injection", "make_receipt", "verify_receipt", "verify_chain",
    "canonical_json", "sha256_hex", "check_attested_ed25519", "verify_ed25519",
    "__version__",
]
