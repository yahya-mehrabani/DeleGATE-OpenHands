"""Approval receipts: bound to the patch, single use, optionally signed."""

from __future__ import annotations

import pytest

from delegate.approval import (
    ApprovalError,
    ApprovalReceipt,
    check,
    issue,
    patch_digest,
    sign_receipt,
    verify_signature,
)

DIFF = "diff --git a/a.py b/a.py\n+print('hi')\n"
OTHER = "diff --git a/a.py b/a.py\n+print('bye')\n"
KEY = b"operator-key-material"


def _receipt(**kw) -> ApprovalReceipt:
    base = dict(task_id="t1", worker_id="w1", diff_text=DIFF, operator="alice")
    base.update(kw)
    return issue(**base)


def _check(receipt: ApprovalReceipt, **kw) -> None:
    base = dict(
        task_id="t1",
        worker_id="w1",
        diff_text=DIFF,
        require_verified_identity=False,
        key=None,
        consumed=False,
    )
    base.update(kw)
    check(receipt, **base)


def test_receipt_authorizes_its_own_patch():
    _check(_receipt())


def test_operator_must_be_named_and_must_be_a_person():
    with pytest.raises(ValueError):
        _receipt(operator="  ")
    for spoof in ("worker", "agent", "AI", "system", "delegate"):
        with pytest.raises(ValueError):
            _receipt(operator=spoof)


def test_patch_changed_after_approval_is_refused():
    with pytest.raises(ApprovalError) as exc:
        _check(_receipt(), diff_text=OTHER)
    assert exc.value.code == "APPROVAL_ARTIFACT_MISMATCH"


def test_scope_mismatch_is_refused():
    with pytest.raises(ApprovalError) as exc:
        _check(_receipt(), worker_id="w2")
    assert exc.value.code == "APPROVAL_SCOPE_MISMATCH"
    with pytest.raises(ApprovalError) as exc:
        _check(_receipt(), task_id="t2")
    assert exc.value.code == "APPROVAL_SCOPE_MISMATCH"


def test_expired_receipt_is_refused():
    receipt = _receipt(ttl_s=10, now=1000.0)
    with pytest.raises(ApprovalError) as exc:
        check(
            receipt,
            task_id="t1",
            worker_id="w1",
            diff_text=DIFF,
            require_verified_identity=False,
            key=None,
            consumed=False,
            now=5000.0,
        )
    assert exc.value.code == "APPROVAL_EXPIRED"


def test_receipt_cannot_be_replayed():
    with pytest.raises(ApprovalError) as exc:
        _check(_receipt(), consumed=True)
    assert exc.value.code == "APPROVAL_ALREADY_CONSUMED"


def test_signed_receipt_requires_the_key():
    receipt = _receipt(key=KEY)
    assert receipt.identity_verified
    assert verify_signature(receipt, KEY)
    _check(receipt, key=KEY)

    with pytest.raises(ApprovalError) as exc:
        _check(receipt, key=None)
    assert exc.value.code == "APPROVAL_KEY_MISSING"

    with pytest.raises(ApprovalError) as exc:
        _check(receipt, key=b"wrong-key")
    assert exc.value.code == "APPROVAL_SIGNATURE_INVALID"


def test_tampered_receipt_fails_verification():
    receipt = _receipt(key=KEY)
    tampered = ApprovalReceipt(**{**receipt.to_dict(), "operator": "mallory"})
    with pytest.raises(ApprovalError) as exc:
        _check(tampered, key=KEY)
    assert exc.value.code == "APPROVAL_SIGNATURE_INVALID"


def test_policy_can_require_a_signed_receipt():
    with pytest.raises(ApprovalError) as exc:
        _check(_receipt(), require_verified_identity=True)
    assert exc.value.code == "APPROVAL_IDENTITY_UNVERIFIED"


def test_signature_does_not_leak_the_key():
    receipt = _receipt(key=KEY)
    assert KEY.decode() not in receipt.to_dict().values()
    assert patch_digest(DIFF) in receipt.patch_sha256
