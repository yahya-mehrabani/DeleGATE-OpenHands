from __future__ import annotations

import pytest

from delegate.errors import ConfigError
from delegate.tasks import TaskSpec


def base(**kw):
    payload = {
        "title": "t",
        "stages": [{"id": "a", "prompt": "p", "agent_ids": ["x"]}],
    }
    payload.update(kw)
    return payload


def test_topological_order_respects_dependencies():
    spec = TaskSpec.from_dict(
        {
            "stages": [
                {"id": "c", "prompt": "p", "agent_ids": ["x"], "depends_on": ["b"]},
                {"id": "a", "prompt": "p", "agent_ids": ["x"]},
                {"id": "b", "prompt": "p", "agent_ids": ["x"], "depends_on": ["a"]},
            ]
        }
    )
    assert spec.topological_order() == ["a", "b", "c"]


def test_cycle_is_rejected():
    with pytest.raises(ConfigError, match="cycle"):
        TaskSpec.from_dict(
            {
                "stages": [
                    {"id": "a", "prompt": "p", "agent_ids": ["x"], "depends_on": ["b"]},
                    {"id": "b", "prompt": "p", "agent_ids": ["x"], "depends_on": ["a"]},
                ]
            }
        )


def test_unknown_dependency_is_rejected():
    with pytest.raises(ConfigError, match="unknown dependency"):
        TaskSpec.from_dict(
            {"stages": [{"id": "a", "prompt": "p", "agent_ids": ["x"], "depends_on": ["nope"]}]}
        )


def test_duplicate_stage_id_is_rejected():
    with pytest.raises(ConfigError, match="duplicate stage id"):
        TaskSpec.from_dict(
            {"stages": [
                {"id": "a", "prompt": "p", "agent_ids": ["x"]},
                {"id": "a", "prompt": "p", "agent_ids": ["x"]},
            ]}
        )


def test_unknown_keys_are_rejected():
    with pytest.raises(ConfigError, match="unknown key"):
        TaskSpec.from_dict(base(surprise=True))


def test_stage_requires_prompt_and_agents():
    with pytest.raises(ConfigError):
        TaskSpec.from_dict({"stages": [{"id": "a", "agent_ids": ["x"]}]})
    with pytest.raises(ConfigError):
        TaskSpec.from_dict({"stages": [{"id": "a", "prompt": "p", "agent_ids": []}]})


def test_validation_kind_is_checked():
    with pytest.raises(ConfigError, match="validation.kind"):
        TaskSpec.from_dict(
            {"stages": [{"id": "a", "prompt": "p", "agent_ids": ["x"],
                         "validation": [{"kind": "rm -rf"}]}]}
        )


def test_replicas_expand_to_multiple_workers_of_the_same_agent():
    spec = TaskSpec.from_dict(
        {"stages": [{"id": "a", "prompt": "p", "agent_ids": ["x"], "replicas": 2}]}
    )
    assert spec.stage("a").worker_agents() == ["x", "x"]


def test_mode_must_be_known():
    with pytest.raises(ConfigError, match="mode"):
        TaskSpec.from_dict({"stages": [{"id": "a", "prompt": "p", "agent_ids": ["x"], "mode": "magic"}]})


def test_roundtrip_to_dict():
    spec = TaskSpec.from_dict(base())
    again = TaskSpec.from_dict(spec.to_dict())
    assert again.to_dict() == spec.to_dict()
