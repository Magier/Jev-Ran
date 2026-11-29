"""The tie-break and the argument call could not see each other.

Adjudication wrote "installing redis-cli will unblock the failed Redis exploit"
while the argument call - a separate request, with no sight of that - asked for
the package providing `cat` and got `coreutils`. The displayed reasoning
described one action and the executed command did another.
"""

from __future__ import annotations

import inspect

from jev_ran.brain.delegate import AnthropicDelegate
from jev_ran.brain.state import Candidate
from jev_ran.loop import CampaignRunner
from jev_ran.ran.models import TTP


def test_the_chosen_reason_travels_to_the_argument_call():
    src = inspect.getsource(AnthropicDelegate.fill_params)
    assert 'state.get("chosen_because")' in src
    assert "Why this action was chosen:" in src
    # And it is binding, not decoration.
    assert "must serve the reason the action was chosen" in src
    assert "say so in `note` rather than filling them with something unrelated" in src


def test_it_is_only_added_when_a_tie_break_happened():
    """A confident Jev pick has no delegate rationale to carry."""
    src = inspect.getsource(AnthropicDelegate.fill_params)
    assert 'if because else ""' in src, "no empty scaffolding when there is no reason"

    turn = inspect.getsource(CampaignRunner._turn)
    assert "if chosen.chosen_because:" in turn


def test_the_reason_is_recorded_on_the_candidate_that_won():
    route = inspect.getsource(CampaignRunner._route)
    assert "picked.chosen_because = rationale" in route
    assert "picked.key == key" in route, "not when the delegate declined and Jev's pick stood"


def test_a_candidate_carries_no_reason_by_default():
    cand = Candidate(
        ttp=TTP.model_validate({"id": "x", "name": "x", "status": "enabled"}),
        target=None,
        target_id="pod/w",
    )
    assert cand.chosen_because == ""
