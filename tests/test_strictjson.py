"""Strict JSON and canonical serialization.

Duplicate keys are the interesting case: ``{"network": "none", "network": "model_egress"}``
parses to the last value under the standard library, so a reviewed task file could mean
something else at runtime. The parser must refuse it instead.
"""

from __future__ import annotations

import json

import pytest

from delegate.strictjson import (
    Limits,
    StrictJSONError,
    canonical_digest,
    canonical_dumps,
    loads_strict,
    loads_strict_file,
)


def test_accepts_a_plain_document():
    assert loads_strict('{"a": 1, "b": [true, null]}') == {"a": 1, "b": [True, None]}


def test_duplicate_member_names_are_refused():
    with pytest.raises(StrictJSONError) as exc:
        loads_strict('{"network": "none", "network": "model_egress"}')
    assert exc.value.code == "DUPLICATE_KEY"


def test_trailing_data_is_refused():
    with pytest.raises(StrictJSONError):
        loads_strict('{"a": 1} {"b": 2}')


def test_nan_and_infinity_are_refused():
    for token in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(StrictJSONError) as exc:
            loads_strict(f'{{"a": {token}}}')
        assert exc.value.code == "NON_FINITE_NUMBER"


def test_invalid_utf8_is_refused():
    with pytest.raises(StrictJSONError) as exc:
        loads_strict(b'{"a": "\xff"}')
    assert exc.value.code == "INVALID_UTF8"


def test_unpaired_surrogate_is_refused():
    with pytest.raises(StrictJSONError) as exc:
        loads_strict('{"a": "\\ud800"}')
    assert exc.value.code == "INVALID_UNICODE"


def test_byte_and_depth_limits_apply():
    with pytest.raises(StrictJSONError) as exc:
        loads_strict('{"a": 1}', limits=Limits(max_bytes=4))
    assert exc.value.code == "MAX_BYTES_EXCEEDED"

    nested = "[" * 40 + "]" * 40
    with pytest.raises(StrictJSONError) as exc:
        loads_strict(nested, limits=Limits(max_depth=8))
    assert exc.value.code == "MAX_DEPTH_EXCEEDED"


def test_member_limit_applies():
    doc = json.dumps({f"k{i}": i for i in range(20)})
    with pytest.raises(StrictJSONError) as exc:
        loads_strict(doc, limits=Limits(max_members=5))
    assert exc.value.code == "MAX_MEMBERS_EXCEEDED"


def test_symlinked_files_are_refused(tmp_path):
    real = tmp_path / "real.json"
    real.write_text('{"a": 1}', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(StrictJSONError) as exc:
        loads_strict_file(link)
    assert exc.value.code == "NOT_A_REGULAR_FILE"


def test_canonical_form_is_order_independent():
    left = {"b": 1, "a": {"y": 2, "x": [3, 4]}}
    right = {"a": {"x": [3, 4], "y": 2}, "b": 1}
    assert canonical_dumps(left) == canonical_dumps(right)
    assert canonical_digest(left) == canonical_digest(right)


def test_canonical_form_rejects_non_finite():
    with pytest.raises(ValueError):
        canonical_dumps({"a": float("nan")})


def test_canonical_form_is_ascii_stable():
    assert canonical_dumps({"k": "é"}) == '{"k":"\\u00e9"}'
