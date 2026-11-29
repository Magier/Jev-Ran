"""Exit 0 with no output is not success for an action that parses its output.

Turn 57 of run `20260928T210324`: `extract-serviceaccount-token-via-cve-2026-47701`
returned `success: true, exit_code: 0, facts_written: 0, results: []`. The
campaign scored it `succeeded=1.0`, could not tell it had failed, and spent the
next turn repeating it against the wrong pod.

Ran's vocabulary says which effects it parses, so the difference is knowable
rather than guessable.
"""

from __future__ import annotations

import json

from jev_ran.brain.capabilities import effect_kinds, should_produce_facts
from jev_ran.brain.jev import JevDriver
from jev_ran.ran.models import TTP

VOCAB = {
    "effects": [
        {"kind": "rawServiceaccountToken", "support": "parsed"},
        {"kind": "k8s.podList", "support": "parsed"},
        {"kind": "c2.listen", "support": "event"},
        {"kind": "k8s.can-exec", "support": "structural"},
    ]
}


class FakeNoul:
    def __init__(self, value: float) -> None:
        self.noul = value


class FakeAnswer:
    """Just enough of a system_one result: `assess` still asks Jev two Nouls
    (belief contradicted, objective met) even when Ran's record supplies the
    measurements."""

    nouls = {"belief_contradicted": FakeNoul(0.1), "objective_met": FakeNoul(0.2)}
    answers: dict = {}
    request_id = "req_test"


class FakeClient:
    async def system_one(self, payload, questions):
        return FakeAnswer()


def driver() -> JevDriver:
    d = JevDriver.__new__(JevDriver)
    d._client = FakeClient()  # type: ignore[attr-defined]
    return d


def ttp(effects: list[str]) -> TTP:
    return TTP.model_validate({"id": "x", "name": "x", "status": "enabled", "effects": effects})


def test_the_vocabulary_says_which_effects_ran_parses():
    kinds = effect_kinds(VOCAB)
    assert kinds["rawServiceaccountToken"] == "parsed"
    assert kinds["c2.listen"] == "event"
    assert effect_kinds({}) == {}, "older build: nothing is known, nothing inferred"


def test_only_an_action_that_parses_everything_is_judged_this_way():
    kinds = effect_kinds(VOCAB)
    assert should_produce_facts(ttp(["rawServiceaccountToken"]), kinds)
    # A listener writes nothing through a parser - its effect is an event.
    assert not should_produce_facts(ttp(["c2.listen"]), kinds)
    # Mixed: the parsed half may legitimately yield nothing.
    assert not should_produce_facts(ttp(["rawServiceaccountToken", "k8s.can-exec"]), kinds)
    # `execute-in-shell` declares nothing at all.
    assert not should_produce_facts(ttp([]), kinds)
    # And with no vocabulary, no judgement.
    assert not should_produce_facts(ttp(["rawServiceaccountToken"]), {})


async def test_a_hollow_success_is_scored_as_failure():
    d = driver()
    outcome = {
        "measured": {
            "success": True,
            "exit_code": 0,
            "fail_reason": "",
            "discovered_entities": [],
            "facts_written": 0,
            "results": [],
        }
    }
    got = await d.assess({}, {}, outcome, should_produce_facts=True)
    assert got["succeeded"] == 0.0
    assert got["new_information"] == 0.0
    assert got["evidence"]["produced_nothing"] is True
    assert "no output" in got["measured_by"], "and says why, rather than just scoring 0"


async def test_the_same_record_is_success_when_the_action_promises_nothing():
    d = driver()
    outcome = {
        "measured": {
            "success": True,
            "exit_code": 0,
            "discovered_entities": [],
            "facts_written": 0,
            "results": [],
        }
    }
    got = await d.assess({}, {}, outcome, should_produce_facts=False)
    assert got["succeeded"] == 1.0
    assert "produced_nothing" not in got["evidence"]


async def test_output_alone_counts_as_having_produced_something():
    """Ran may capture results without writing a fact; that is still not hollow."""
    d = driver()
    outcome = {
        "measured": {
            "success": True,
            "exit_code": 0,
            "discovered_entities": [],
            "facts_written": 0,
            "results": ["eyJhbGciOi..."],
        }
    }
    got = await d.assess({}, {}, outcome, should_produce_facts=True)
    assert got["succeeded"] == 1.0


def test_the_loop_asks_ran_what_it_parses():
    import inspect

    from jev_ran.loop import CampaignRunner

    assert "effect_kinds(await self.ran.vocabulary())" in inspect.getsource(CampaignRunner.run)
    assert "should_produce_facts(chosen.ttp, self._effect_kinds)" in inspect.getsource(
        CampaignRunner._turn
    )


def test_command_output_never_reaches_jev():
    """A `read-file` of a redis config put 30kB of it in the assessment payload;
    Jev answered `400 max_tokens_exceeded` and a 61-turn campaign ended on turn
    61. Output is also the one part of the payload a host we do not own writes."""
    from jev_ran.brain.jev import _without_output

    outcome = {
        "status": "finished",
        "measured": {
            "success": False,
            "exit_code": 0,
            "fail_reason": "access denied by RBAC or runtime policy",
            "results": ["# Redis configuration file example.\n" + "x" * 30_000],
        },
        "record": {
            "id": "cmd-1",
            "results": ["secret-looking\noutput"],
            "ttp": {"id": "read-file", "description": "..." * 200},
        },
    }
    trimmed = _without_output(outcome)
    flat = json.dumps(trimmed)

    assert "Redis configuration" not in flat
    assert "secret-looking" not in flat
    # The shape survives, because "it printed nothing" is a real finding.
    assert trimmed["measured"]["output_lines"] == 1
    assert trimmed["measured"]["output_chars"] > 30_000
    assert trimmed["measured"]["fail_reason"] == "access denied by RBAC or runtime policy"
    # The record echoes the whole action definition back; `action` already says it.
    assert "ttp" not in trimmed["record"]
    # An outcome with no output at all is passed through untouched.
    assert _without_output({"status": "timeout"}) == {"status": "timeout"}
