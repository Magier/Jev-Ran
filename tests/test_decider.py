"""Another decision model is swapped in at one place, and it changes the question.

`JevDriver` puts nine framed questions to a model; only `system_one` leaves the
process. Framing a `Choice` over twelve actions is the harness's job and does
not change with who answers it.
"""

from __future__ import annotations

import json

import pytest

from jev_ran.brain.decider import (
    NEEDS_COMPACT_OPTIONS,
    UNBOUNDED,
    DecisionModel,
    StrandsDecider,
    TypeSafeDecider,
    decision_model,
)
from jev_ran.brain.jev import JevDriver
from jev_ran.brain.state import Candidate
from jev_ran.ran.models import TTP, Node


class Recorder:
    """A decision model that answers nothing and remembers what it was asked."""

    name = "recorder"

    def __init__(self, context_tokens: int) -> None:
        self.context_tokens = context_tokens
        self.asked: list[tuple[object, dict]] = []

    async def system_one(self, payload, questions):  # type: ignore[no-untyped-def]
        self.asked.append((payload, questions))
        raise RuntimeError("stop here: the payload is what this test is about")

    async def aclose(self) -> None:
        return None


def candidates(n: int) -> list[Candidate]:
    out = []
    for i in range(n):
        ttp = TTP.model_validate(
            {
                "id": f"act-{i}",
                "name": f"Action {i}",
                "status": "enabled",
                "tactic": "Discovery",
                "techniques": ["T1000", "Discovery Technique"],
                "description": "A long armory description. " * 30,
                "effects": ["k8s.podList"],
                "procedures": [{"id": "kubectl", "command": "kubectl get", "tool": "kubectl"}],
            }
        )
        node = Node.model_validate(
            {"id": f"pod/{i}", "name": f"pod-{i}", "kind": "Pod", "entityId": f"pod/{i}"}
        )
        out.append(Candidate(ttp=ttp, target=node, target_id=node.id))
    return out


def test_the_default_is_jev_itself():
    got = decision_model()
    assert isinstance(got, TypeSafeDecider)
    assert got.name == "typesafe" and got.context_tokens == UNBOUNDED
    assert isinstance(got, DecisionModel)


def test_an_unknown_name_fails_rather_than_falling_back():
    """A typo silently running the campaign on a different brain is worse than
    not starting."""
    with pytest.raises(ValueError, match="unknown decision model"):
        decision_model("gliner-2.5-decide")


async def test_a_small_context_is_asked_the_short_form_of_each_option():
    """`describe()` ran to a median 18,655 input tokens over 3,276 measured
    decisions. An 8K model cannot be asked that, and silently truncating it
    would cut an option in half."""
    small = Recorder(context_tokens=8192)
    driver = JevDriver(client=small)
    with pytest.raises(RuntimeError):
        await driver.decide({"turn": 1}, candidates(12))

    _, questions = small.asked[0]
    criteria = questions["action"].criteria
    assert len(criteria) == 12
    one = criteria["act-0->pod/0"]
    assert "mitre" not in one, "the short form drops the catalogue entry"
    assert "tactic" in one and "does" in one


async def test_a_large_context_still_gets_the_whole_option():
    big = Recorder(context_tokens=UNBOUNDED)
    driver = JevDriver(client=big)
    with pytest.raises(RuntimeError):
        await driver.decide({"turn": 1}, candidates(12))

    one = big.asked[0][1]["action"].criteria["act-0->pod/0"]
    assert "mitre" in one and "what_it_does" in one


async def test_the_short_form_is_substantially_smaller():
    small, big = Recorder(8192), Recorder(UNBOUNDED)
    for rec in (small, big):
        with pytest.raises(RuntimeError):
            await JevDriver(client=rec).decide({"turn": 1}, candidates(12))
    short = len(json.dumps(small.asked[0][1]["action"].criteria))
    full = len(json.dumps(big.asked[0][1]["action"].criteria))
    assert short * 3 < full, f"short={short} full={full}"


def test_strands_is_the_typesafe_client_pointed_at_a_local_server():
    """Same `/v1/systemone`, so no new client - but its own window and URL, and
    never the TypeSafe model name, which the local server does not know."""
    got = decision_model("strands", model="jev-latest", base_url="http://gpu:9000")
    assert isinstance(got, StrandsDecider) and isinstance(got, DecisionModel)
    assert got.context_tokens == 4096
    assert got.model == StrandsDecider.DEFAULT_MODEL
    client = got._ensure()
    assert client._config.base_url == "http://gpu:9000"


async def test_strands_is_asked_the_short_form():
    rec = Recorder(context_tokens=StrandsDecider.context_tokens)
    with pytest.raises(RuntimeError):
        await JevDriver(client=rec).decide({"turn": 1}, candidates(12))
    assert "mitre" not in rec.asked[0][1]["action"].criteria["act-0->pod/0"]


def test_the_threshold_sits_above_an_8k_window():
    """So an 8K model takes the short form and a hosted one does not."""
    assert 8192 < NEEDS_COMPACT_OPTIONS < UNBOUNDED
