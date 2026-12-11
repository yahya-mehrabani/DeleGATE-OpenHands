"""Configuration parsing, especially the parts that decide what counts as a secret."""

from __future__ import annotations

import pytest

from delegate.config import Config
from delegate.errors import ConfigError


def test_secrets_env_accepts_names_only():
    cfg = Config.from_dict({"secrets_env": ["GITHUB_TOKEN", "_MY_KEY2"]})
    assert cfg.secrets_env == ("GITHUB_TOKEN", "_MY_KEY2")
    assert cfg.to_dict()["secrets_env"] == ["GITHUB_TOKEN", "_MY_KEY2"]


@pytest.mark.parametrize("bad", ["sk-live-abcdef012345", "MY KEY", "1ABC", "", "KEY=value"])
def test_secrets_env_rejects_anything_that_is_not_a_variable_name(bad):
    with pytest.raises(ConfigError):
        Config.from_dict({"secrets_env": [bad]})


def test_secrets_env_rejects_duplicates():
    with pytest.raises(ConfigError):
        Config.from_dict({"secrets_env": ["TOKEN", "TOKEN"]})


def test_unknown_top_level_key_is_still_rejected():
    with pytest.raises(ConfigError):
        Config.from_dict({"secretz_env": ["TOKEN"]})


def test_registered_secrets_reads_configured_names_and_skips_empty(monkeypatch):
    from delegate.cli import _registered_secrets

    monkeypatch.setenv("DELEGATE_TEST_TOKEN", "value-from-environment-123456")
    monkeypatch.setenv("DELEGATE_TEST_EMPTY", "")
    cfg = Config.from_dict({"secrets_env": ["DELEGATE_TEST_TOKEN", "DELEGATE_TEST_EMPTY"]})
    assert _registered_secrets(cfg) == ("value-from-environment-123456",)
