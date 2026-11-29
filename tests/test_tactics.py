"""Tactic criteria: ATT&CK's definition, and this harness's reading of it."""

from __future__ import annotations

import asyncio

from jev_ran.brain.jev import (
    CHARACTER_MEANING,
    MITRE_TACTICS,
    TACTIC_CHARACTER,
    TACTIC_GLOSSARY,
    describe_tactic,
)
from jev_ran.brain.state import Candidate, shortlist
from jev_ran.ran.client import RanClient
from jev_ran.ran.models import TTP


def test_every_tactic_carries_its_official_id_summary_and_description():
    entry = describe_tactic("Discovery", 14)
    assert entry["mitre_id"] == "TA0007"
    assert entry["mitre_summary"] == "The adversary is trying to figure out your environment."
    # The full ATT&CK paragraph, verbatim.
    assert entry["mitre_description"].startswith("Discovery consists of techniques")
    assert "post-compromise information-gathering objective" in entry["mitre_description"]
    # The harness's own reading is kept separate, so it is clear which is
    # authoritative and which is editorial.
    assert "in_this_campaign" in entry
    assert entry["in_this_campaign"] not in (entry["mitre_summary"], entry["mitre_description"])


def test_the_three_tables_cover_the_same_tactics():
    assert set(MITRE_TACTICS) == set(TACTIC_GLOSSARY) == set(TACTIC_CHARACTER)
    for name, (tid, summary, description) in MITRE_TACTICS.items():
        assert tid.startswith("TA0"), name
        assert summary.startswith("The adversary is trying to"), name
        # The paragraph explains the tactic rather than repeating the summary.
        assert len(description) > 300, name
        assert description.split()[0] in name.split() or name.split()[0] in description, name
    for character in TACTIC_CHARACTER.values():
        assert character in CHARACTER_MEANING


def test_an_unknown_tactic_degrades_rather_than_failing():
    """Ran may add a tactic this table has not seen."""
    entry = describe_tactic("Some Future Tactic", 3)
    assert entry == {"actions_available": 3}


async def test_every_tactic_ran_uses_is_described():
    """A tactic with no definition is one Jev has to guess at."""
    async with RanClient("http://localhost:8080") as client:
        if not await client.ping():
            import pytest

            pytest.skip("Ran is not running")
        armory = await client.armory()

    used = {t.tactic for t in armory if t.tactic and t.is_runnable}
    undescribed = used - set(MITRE_TACTICS)
    assert not undescribed, f"tactics in the armory with no MITRE entry: {sorted(undescribed)}"


def _pool(counts: dict[str, int]) -> list[Candidate]:
    out: list[Candidate] = []
    for tactic, n in counts.items():
        for i in range(n):
            ttp = TTP.model_validate(
                {
                    "id": f"{tactic}-{i}".lower().replace(" ", "-"),
                    "name": tactic,
                    "tactic": tactic,
                    "status": "enabled",
                }
            )
            out.append(Candidate(ttp=ttp, target=None, target_id=f"pod/{i % 3}"))
    return out


def test_a_small_tactic_shortens_the_list_rather_than_being_swamped():
    """Jev chose `Credential Access` out of `{Lateral Movement: 18,
    Execution: 11, Credential Access: 1}`; the shortlist came back 1 focused and
    11 others, and the action it then chose had nothing to do with the tactic it
    had just chosen. 53% of decisions looked like that."""
    pool = _pool({"Lateral Movement": 18, "Execution": 11, "Credential Access": 1})

    got = shortlist(pool, limit=12, focus_tactic="Credential Access", tactic_reserve=0.25)
    matched = [c for c in got if c.ttp.tactic == "Credential Access"]
    assert len(matched) == 1, "there is only one, and that is the honest answer"
    # The reserve is a ceiling: at most a quarter of the slots go elsewhere.
    assert len(got) - len(matched) <= 3
    assert len(got) < 12, "a short list, not a padded one"


def test_the_old_padding_is_one_flag_away():
    pool = _pool({"Lateral Movement": 18, "Execution": 11, "Credential Access": 1})
    got = shortlist(
        pool,
        limit=12,
        focus_tactic="Credential Access",
        tactic_reserve=0.25,
        strict_reserve=False,
    )
    assert len(got) == 12
    assert sum(1 for c in got if c.ttp.tactic == "Credential Access") == 1


def test_a_focus_with_plenty_of_options_is_unaffected():
    """The ceiling only bites when the focused set cannot fill its allocation."""
    pool = _pool({"Discovery": 20, "Execution": 11})
    strict = shortlist(pool, limit=12, focus_tactic="Discovery", tactic_reserve=0.25)
    loose = shortlist(
        pool, limit=12, focus_tactic="Discovery", tactic_reserve=0.25, strict_reserve=False
    )
    assert len(strict) == len(loose) == 12
    assert [c.key for c in strict] == [c.key for c in loose]


def test_a_tactic_that_yields_nothing_is_given_up_before_the_campaign_is():
    """Turn 26 of run `20261001T085221`: Jev chose `Credential Access`, which
    held 1 action of 77. The four-option shortlist scored 0.15-0.22 against a
    0.25 threshold, the campaign waited 300s for a world only it could change,
    and ended with 58 Discovery actions never offered."""
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._turn)
    assert 'action="widen"' in src
    # Outward only: the retry drops the focus rather than guessing another
    # tactic, so there is no ladder of guesses to walk down.
    assert "c.ttp.tactic != focus" in src
    assert src.count("await self._route(verdict, candidates, state)") == 2, "once, not a loop"


def test_running_out_of_patience_is_recorded_as_a_reason():
    """It ended with `reason: "ended", fault: false` - nothing to read."""
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._turn)
    assert "nothing worth doing for" in src
    assert "{self.settings.idle_timeout_seconds}s" in src
    assert "{len(pool)} action(s)" in src
