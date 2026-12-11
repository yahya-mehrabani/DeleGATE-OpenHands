"""Approval receipts for consequential actions.

The threat this closes: a worker (or anything that can write to DeleGATE's state) must
not be able to manufacture "a human approved this". A receipt is therefore bound to the
exact artifact it authorizes (the patch digest), the task and worker it belongs to, an
expiry, and a single-use nonce. Applying a patch consumes the receipt.

Identity is honest about what it can prove. With ``DELEGATE_APPROVAL_KEY`` set, the
receipt carries an HMAC over its own canonical bytes, so a process without the key
cannot forge or alter one; ``identity_verified`` is then true. Without the key the
receipt records the operator string it was given and marks ``identity_verified`` false —
policy can require the stronger form via ``policy.require_verified_approval``.

The key is read from the environment and is never written to the store, logs, events,
or the receipt itself.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from dataclasses import asdict, dataclass, replace

from .ids import new_id
from .strictjson import canonical_dumps

APPROVAL_KEY_ENV = "DELEGATE_APPROVAL_KEY"
DEFAULT_TTL_S = 3600.0


@dataclass(frozen=True)
class ApprovalReceipt:
    approval_id: str
    task_id: str
    worker_id: str
    patch_sha256: str
    operator: str
    issued_at: float
    expires_at: float
    nonce: str
    signature: str = ""
    identity_verified: bool = False

    def signing_payload(self) -> str:
        payload = asdict(self)
        payload.pop("signature", None)
        return canonical_dumps(payload)

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def expired(self) -> bool:
        return time.time() > self.expires_at


def patch_digest(diff_text: str) -> str:
    return hashlib.sha256(diff_text.encode("utf-8")).hexdigest()


def approval_key() -> bytes | None:
    raw = os.environ.get(APPROVAL_KEY_ENV, "")
    return raw.encode("utf-8") if raw else None


def sign_receipt(receipt: ApprovalReceipt, key: bytes) -> str:
    return hmac.new(key, receipt.signing_payload().encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(receipt: ApprovalReceipt, key: bytes) -> bool:
    if not receipt.signature:
        return False
    return hmac.compare_digest(receipt.signature, sign_receipt(receipt, key))


def issue(
    *,
    task_id: str,
    worker_id: str,
    diff_text: str,
    operator: str,
    ttl_s: float = DEFAULT_TTL_S,
    key: bytes | None = None,
    now: float | None = None,
) -> ApprovalReceipt:
    """Create a receipt for one patch. Refuses an empty or spoofing operator string."""
    operator = (operator or "").strip()
    if not operator:
        raise ValueError("an approval must name the operator (--by)")
    if operator.lower() in {"worker", "agent", "ai", "llm", "system", "delegate"}:
        raise ValueError(f"{operator!r} is not a person; name the human operator")

    now = time.time() if now is None else now
    receipt = ApprovalReceipt(
        approval_id=new_id("apr"),
        task_id=task_id,
        worker_id=worker_id,
        patch_sha256=patch_digest(diff_text),
        operator=operator,
        issued_at=now,
        expires_at=now + max(1.0, float(ttl_s)),
        nonce=secrets.token_hex(16),
        signature="",
        # Signed and verified are the same fact here, so the flag is set before the
        # signature is computed: otherwise the signature covers a different payload
        # than the one that is later verified.
        identity_verified=bool(key),
    )
    if key:
        receipt = replace(receipt, signature=sign_receipt(receipt, key))
    return receipt


class ApprovalError(Exception):
    """A receipt did not authorize the action it was presented for."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def check(
    receipt: ApprovalReceipt,
    *,
    task_id: str,
    worker_id: str,
    diff_text: str,
    require_verified_identity: bool,
    key: bytes | None,
    consumed: bool,
    now: float | None = None,
) -> None:
    """Raise ``ApprovalError`` unless this receipt authorizes exactly this patch."""
    now = time.time() if now is None else now
    if consumed:
        raise ApprovalError("APPROVAL_ALREADY_CONSUMED", "this receipt has already been used")
    if now > receipt.expires_at:
        raise ApprovalError("APPROVAL_EXPIRED", f"receipt expired at {receipt.expires_at:.0f}")
    if receipt.task_id != task_id or receipt.worker_id != worker_id:
        raise ApprovalError(
            "APPROVAL_SCOPE_MISMATCH",
            f"receipt is for {receipt.task_id}/{receipt.worker_id}, not {task_id}/{worker_id}",
        )
    if receipt.patch_sha256 != patch_digest(diff_text):
        raise ApprovalError("APPROVAL_ARTIFACT_MISMATCH", "the patch changed after it was approved")
    if receipt.signature:
        if key is None:
            raise ApprovalError("APPROVAL_KEY_MISSING", "receipt is signed but no approval key is configured")
        if not verify_signature(receipt, key):
            raise ApprovalError("APPROVAL_SIGNATURE_INVALID", "receipt signature does not verify")
    elif require_verified_identity:
        raise ApprovalError(
            "APPROVAL_IDENTITY_UNVERIFIED",
            "policy requires a signed receipt; set DELEGATE_APPROVAL_KEY and re-approve",
        )
