from __future__ import annotations

from delegate.redact import Redactor

SECRET = "ghp_AbCdEf0123456789XyZ"


def test_secret_value_and_fragments_are_removed():
    r = Redactor()
    r.register(SECRET)
    text = f"token={SECRET} fragment={SECRET[4:20]}"
    out = r.redact_text(text)
    assert SECRET not in out
    assert SECRET[4:20] not in out
    assert "[REDACTED]" in out


def test_nested_structures_are_redacted():
    r = Redactor()
    r.register(SECRET)
    payload = {"a": [SECRET, {"b": f"prefix {SECRET} suffix"}], "n": 1}
    out = r.redact(payload)
    assert SECRET not in str(out)
    assert out["n"] == 1


def test_unrelated_text_is_untouched():
    r = Redactor()
    r.register(SECRET)
    assert r.redact_text("nothing secret here") == "nothing secret here"


def test_known_key_shapes_are_redacted_without_registration():
    r = Redactor()
    out = r.redact_text("key sk-proj-abcdefghijklmnopqrstuvwxyz0123456789 done")
    assert "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789" not in out


def test_empty_registration_is_ignored():
    r = Redactor()
    r.register("")
    assert r.redact_text("plain") == "plain"


def test_redaction_is_idempotent():
    r = Redactor()
    r.register(SECRET)
    once = r.redact_text(f"x {SECRET} y")
    assert r.redact_text(once) == once


def test_multiple_secrets_longest_first():
    r = Redactor()
    r.register("abcdef")
    r.register("abcdef123456")
    out = r.redact_text("value abcdef123456")
    assert "abcdef123456" not in out and "abcdef" not in out
