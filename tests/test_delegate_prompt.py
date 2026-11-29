"""What the delegate is actually shown when it breaks a tie.

Measured on run `20260925T052511`, turn 14: the prompt was 17,998 characters,
of which the option set was `json.dumps(...)[:12000]` and the state was
`json.dumps(...)[:4000]`. Both were cut mid-token, so the model was reading
syntactically broken JSON. Across 25 options exactly one still carried its
`already_attempted` annotation, and `recent_actions` - which begins at character
13,469 of a 15,045-character state - was not in the prompt at all.

The delegate then chose `check-token-permissions` against the same service
account on turns 10, 11, 14 and 16, succeeding every time and learning nothing.
It had no way to know it had already been run.
"""

from __future__ import annotations

import json

from jev_ran.brain.delegate import adjudication_prompt
from jev_ran.brain.state import Candidate
from jev_ran.ran.models import TTP


def candidate(i: int, *, attempted: bool = False) -> Candidate:
    ttp = TTP.model_validate(
        {
            "id": f"act-{i}",
            "name": f"Action {i}",
            "tactic": "Discovery",
            "status": "enabled",
            "params": [{"name": "P", "type": "string", "required": True}],
        }
    )
    c = Candidate(ttp=ttp, target=None, target_id=f"target/{i}")
    # The bulk that used to push the annotations off the end.
    c.relations = [f"target/{i} --can-reach--> svc/{j}" for j in range(30)]
    if attempted:
        c.attempts, c.last_outcome = 2, "succeeded"
    return c


def big_state() -> dict:
    return {
        "directive": {"objective": "map the cluster"},
        "turn": 14,
        "known": {
            "entities": [
                {"id": f"e{i}", "kind": "Pod", "evidence": "x" * 300, "compromised": i < 2}
                for i in range(40)
            ]
        },
        "observed": {
            "recent_actions": [
                {"turn": 10, "ttp": "check-token-permissions", "target": "sa/x", "succeeded": 1.0}
            ],
            "actions_already_run": {
                "check-token-permissions->sa/x": {
                    "times": 1,
                    "last_turn": 10,
                    "outcome": "succeeded",
                },
                # Long past the recent window, and the one that got re-picked.
                "get-local-ip-address->pod/w": {"times": 1, "last_turn": 3, "outcome": "failed"},
            },
        },
    }


def sections(prompt: str) -> tuple[str, str]:
    """The two JSON blocks, however the Options header is labelled."""
    o, s = prompt.index("\nOptions"), prompt.rindex("State:")
    return prompt[prompt.index(":\n", o) + 2 : s].strip(), prompt[s + len("State:\n") :].strip()


def test_both_sections_are_valid_json():
    """Slicing a JSON dump leaves the model parsing a broken document."""
    prompt = adjudication_prompt(
        [candidate(i) for i in range(30)], {"choice_key": "act-0"}, big_state()
    )
    options, state = sections(prompt)
    assert json.loads(options), "option set must survive as parseable JSON"
    assert json.loads(state), "belief state must survive as parseable JSON"


def test_what_has_already_been_run_comes_first_and_is_never_trimmed():
    prompt = adjudication_prompt(
        [candidate(i) for i in range(30)], {"choice_key": "act-0"}, big_state()
    )
    assert prompt.index("Every action already run this campaign") < prompt.index("Options:")
    assert "check-token-permissions" in prompt
    # Not just the recent window: turn 3 has long scrolled out of it.
    assert "get-local-ip-address->pod/w" in prompt
    assert '"last_turn": 3' in prompt


def test_every_options_annotation_survives_the_budget():
    """One of 25 survived before. The annotation is the whole tie-break."""
    cands = [candidate(i, attempted=i < 8) for i in range(30)]
    options, _ = sections(adjudication_prompt(cands, {"choice_key": "act-0"}, big_state()))
    assert options.count("already_attempted") == 8
    parsed = json.loads(options)
    assert len(parsed) == 30, "no option is dropped off the end"


def test_the_option_set_carries_none_of_what_jev_already_used():
    """`describe()` exists so Jev can score an action from scratch. The delegate
    is handed options Jev has already scored - it does not need each one's MITRE
    ids and full armory description again, and restating them cost 12,001
    characters for seventeen options."""
    options, _ = sections(
        adjudication_prompt([candidate(0, attempted=True)], {"choice_key": "act-0"}, big_state())
    )
    for noise in ("mitre", "what_it_does", "target_connections", "assumes", "expected_effects"):
        assert noise not in options
    parsed = json.loads(options)["act-0->target/0"]
    assert parsed["tactic"] == "Discovery"
    assert parsed["already_attempted"]["last_outcome"] == "succeeded"


def test_bulk_is_shed_before_anything_that_decides():
    """A floor for an option set large enough to overflow even the brief view."""
    cands = [candidate(i, attempted=True) for i in range(400)]
    prompt = adjudication_prompt(cands, {"choice_key": "act-0"}, big_state())
    options, _ = sections(prompt)
    assert '"does"' not in options, "the prose goes before anything that decides"
    kept = json.loads(options)
    assert kept, "whole options are dropped, never half a document"
    assert all("tactic" in v and "already_attempted" in v for v in kept.values())
    # And the prompt says so rather than pretending it showed everything.
    assert f"({len(kept)} of 400, lowest-ranked omitted)" in prompt


def test_options_are_dropped_whole_not_sliced_in_half():
    """The last resort used to be `text[:budget]`, which handed the model a
    JSON document ending mid-string."""
    for count in (17, 30, 200, 400):
        cands = [candidate(i, attempted=True) for i in range(count)]
        options, state = sections(adjudication_prompt(cands, {"choice_key": "act-0"}, big_state()))
        assert json.loads(options), f"{count} options must parse"
        assert json.loads(state), f"state alongside {count} options must parse"


def test_a_state_with_nothing_left_to_drop_still_parses():
    huge = {
        "turn": 9,
        "known": {"entities": [{"id": f"e{i}", "blurb": "x" * 4000} for i in range(40)]},
        "observed": {"actions_already_run": {"a->b": {"times": 1}}},
    }
    _, state = sections(adjudication_prompt([candidate(0)], {"choice_key": "act-0"}, huge))
    parsed = json.loads(state)
    assert parsed["known"]["entities"] == []
    # What the campaign learned is what survives.
    assert parsed["observed"]["actions_already_run"] == {"a->b": {"times": 1}}


def test_the_campaign_state_gets_the_larger_share():
    """It used to be the other way round: options 12,000, state 4,000."""
    import inspect

    src = inspect.getsource(adjudication_prompt)
    assert "options_budget: int = 6000" in src
    assert "state_budget: int = 10000" in src


def test_the_state_keeps_what_is_compromised_when_it_has_to_shrink():
    _, state = sections(adjudication_prompt([candidate(0)], {"choice_key": "act-0"}, big_state()))
    known = json.loads(state)["known"]
    assert [e["id"] for e in known["entities"]] == ["e0", "e1"]
    assert known["entities_omitted"] == 38


def test_both_delegates_use_the_same_prompt():
    import inspect

    from jev_ran.brain.delegate import AnthropicDelegate, OpenAIDelegate

    assert "adjudication_prompt(" in inspect.getsource(AnthropicDelegate.adjudicate)
    assert "AnthropicDelegate.adjudicate" in inspect.getsource(OpenAIDelegate.adjudicate)
