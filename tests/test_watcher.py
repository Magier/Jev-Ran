"""Ran pushes. The harness used to only pull.

`/events` was subscribed to solely while one of our own actions was in flight,
so everything Ran announced between turns was published to an empty subscriber
list and dropped.
"""

from __future__ import annotations

import asyncio

from jev_ran.ran.events import RanEvent, RanEventStream
from jev_ran.ran.watcher import CampaignWatcher, describe


def facts(entities: int = 1, relations: int = 0) -> RanEvent:
    return RanEvent(
        event="facts-changed",
        data={
            "type": "facts-changed",
            "data": {
                "new_entities": [{"id": f"e{i}"} for i in range(entities)],
                "new_relations": [{"id": f"r{i}"} for i in range(relations)],
            },
        },
    )


def session(name: str, state: str) -> RanEvent:
    return RanEvent(
        event="session-changed",
        data={"data": {"entity_name": name, "state": state}},
    )


def test_only_events_that_change_the_world_invalidate_the_state():
    w = CampaignWatcher(RanEventStream())
    for evt in (
        RanEvent(event="ping"),
        RanEvent(event="armory-loaded"),
        RanEvent(event="ttp-output", data={"data": {"stdout": "..."}}),
        RanEvent(event="ttp-dispatched", data={"data": {}}),
    ):
        w.observe(evt)
    assert w.take_changes() == []

    w.observe(facts(entities=2, relations=1))
    w.observe(session("agent-worker-hjkjd", "connected"))
    assert w.take_changes() == [
        "facts-changed: 2 new entities, 1 new relations",
        "session-changed: agent-worker-hjkjd is connected",
    ]
    assert w.take_changes() == [], "reporting clears"


def test_a_keepalive_is_not_counted_as_activity():
    """`ping` arrives every 15s; counting it would make a quiet campaign look busy."""
    w = CampaignWatcher(RanEventStream())
    w.observe(RanEvent(event="ping"))
    assert w.seen == 0


def test_the_baseline_discards_our_own_actions_aftermath():
    """Executing writes facts. Those arrive before the next turn reads the
    graph, so they are already in it - keeping them would rebuild the pool that
    was just built, every single turn."""
    w = CampaignWatcher(RanEventStream())
    w.observe(RanEvent(event="ttp-executed", data={"data": {"action_id": "get-pods"}}))
    w.observe(facts())
    w.baseline()
    assert w.take_changes() == []

    w.observe(session("agent-worker-hjkjd", "connected"))
    assert len(w.take_changes()) == 1


def test_a_reset_in_rans_own_ui_is_noticed():
    w = CampaignWatcher(RanEventStream())
    assert w.take_reset() is False
    w.observe(RanEvent(event="reset-campaign", data={"type": "reset-campaign"}))
    assert w.take_reset() is True
    assert w.take_reset() is False, "asking clears"


def test_a_reset_is_not_swallowed_by_the_baseline():
    """`baseline()` forgets what changed, but a reset is not a change to the
    world - it is a different world."""
    w = CampaignWatcher(RanEventStream())
    w.observe(RanEvent(event="reset-campaign"))
    w.baseline()
    assert w.take_reset() is True


def test_every_event_is_reported_once():
    """The verdict wait used to journal the same events the watcher now sees."""
    seen: list[str] = []
    w = CampaignWatcher(RanEventStream(), on_event=lambda e: seen.append(e.event))
    for evt in (
        RanEvent(event="ping"),
        facts(),
        RanEvent(event="ttp-output"),
        RanEvent(event="reset-campaign"),
    ):
        w.observe(evt)
    assert seen == ["facts-changed", "ttp-output", "reset-campaign"]


def test_camel_and_snake_payloads_both_read():
    """Ran's serialisation is not consistent across events."""
    camel = RanEvent(
        event="facts-changed", data={"data": {"newEntities": [1, 2], "newRelations": []}}
    )
    assert describe(camel) == "facts-changed: 2 new entities, 0 new relations"


async def test_the_watcher_drains_the_stream_in_the_background():
    stream = RanEventStream()
    w = CampaignWatcher(stream)
    await w.start()
    try:
        stream._publish(facts(entities=3))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert w.take_changes() == ["facts-changed: 3 new entities, 0 new relations"]
    finally:
        await w.stop()
    assert stream._subscribers == [], "stopping unsubscribes"


def test_the_loop_re_reads_when_ran_moved_during_a_pause():
    import inspect

    from jev_ran import loop as loop_module

    src = inspect.getsource(loop_module.CampaignRunner._turn)
    # The pool is read, the operator is held, and only then is staleness checked.
    assert src.index("await self._observe(turn)") < src.index('checkpoint(\n            "state"')
    assert src.index('checkpoint(\n            "state"') < src.index("take_changes()")
    assert "rebuilt=True" in src
    # A reset is absorbed before every read of Ran: the first one, the one after
    # the pause, and the one after waiting for an empty campaign to be set up.
    assert src.count("self._absorb_reset()") == 3


def test_a_reset_announced_by_ran_clears_the_harness_memory():
    import inspect

    from jev_ran import loop as loop_module

    src = inspect.getsource(loop_module.CampaignRunner._absorb_reset)
    assert "take_reset()" in src
    assert 'self.reset_memory(decided_by="ran")' in src


def test_what_ran_pushed_is_visible_in_the_log():
    from starlette.testclient import TestClient

    from jev_ran.web import WebDashboard

    with TestClient(WebDashboard().app()) as client:
        js = client.get("/static/app.js").text
    assert 'case "ran.event": return String(r.summary' in js
    assert "r.rebuilt ? `re-read after" in js


# --- an empty campaign is setup, not the end --------------------------------


def test_an_empty_pool_waits_instead_of_ending_the_campaign():
    """Resetting Ran empties the campaign, so no TTP grounds against anything
    and the pool comes back empty. Halting there ended the run at the moment the
    operator was about to set it up again - and once ended, every control was
    dead and Reset was the only button left, which could not bring it back."""
    import inspect

    from jev_ran import loop as loop_module

    turn = inspect.getsource(loop_module.CampaignRunner._turn)
    assert "while not pool:" in turn
    assert "await self._idle(turn" in turn

    idle = inspect.getsource(loop_module.CampaignRunner._idle)
    # The operator releases it exactly as they release the start.
    assert "await self.stepper.await_start(" in idle
    # Unattended, Ran itself releases it.
    assert "self.watcher.wait_for_change(" in idle
    assert "self.settings.idle_timeout_seconds" in idle


async def test_waiting_ends_as_soon_as_ran_announces_something():
    from jev_ran.ran.events import RanEventStream

    w = CampaignWatcher(RanEventStream())
    waiting = asyncio.ensure_future(w.wait_for_change(timeout=5))
    await asyncio.sleep(0)
    assert not waiting.done()
    w.observe(session("agent-worker-hjkjd", "connected"))
    assert await asyncio.wait_for(waiting, 0.5) is True


async def test_waiting_returns_at_once_when_something_is_already_pending():
    from jev_ran.ran.events import RanEventStream

    w = CampaignWatcher(RanEventStream())
    w.observe(facts())
    assert await asyncio.wait_for(w.wait_for_change(timeout=5), 0.1) is True


async def test_waiting_gives_up_so_an_unattended_run_does_not_hang_forever():
    from jev_ran.ran.events import RanEventStream

    w = CampaignWatcher(RanEventStream())
    assert await w.wait_for_change(timeout=0.01) is False


async def test_a_reset_alone_releases_the_wait():
    """Resetting Ran is exactly when the operator is about to set it up again."""
    from jev_ran.ran.events import RanEventStream

    w = CampaignWatcher(RanEventStream())
    waiting = asyncio.ensure_future(w.wait_for_change(timeout=5))
    await asyncio.sleep(0)
    w.observe(RanEvent(event="reset-campaign"))
    assert await asyncio.wait_for(waiting, 0.5) is True


# --- waiting is a move ------------------------------------------------------


def test_nothing_worth_doing_yet_waits_instead_of_ending_the_campaign():
    """Right after creating a listener there is no action that advances the
    campaign - the next thing an operator does is wait for a callback. Jev
    already reports that as a low `proceed`; it was being read as "this campaign
    is over" rather than "not yet", so the run ended and the only action left in
    the pool was creating a second listener."""
    import inspect

    from jev_ran.loop import CampaignRunner

    route = inspect.getsource(CampaignRunner._route)
    assert "self._waiting = True" in route
    assert "self._halt(" not in route.split("if verdict.proceed < s.proceed_threshold:")[1][:400]

    turn = inspect.getsource(CampaignRunner._turn)
    assert "if not self._waiting:" in turn
    assert "await self._idle(" in turn
    assert 'by="jev"' in turn, "the wait is Jev's call, not the harness's"


def test_the_wait_is_released_the_same_way_whatever_caused_it():
    """One waiting mechanism, two reasons to enter it."""
    import inspect

    from jev_ran.loop import CampaignRunner

    idle = inspect.getsource(CampaignRunner._idle)
    assert "await self.stepper.await_start(" in idle
    assert "self.watcher.wait_for_change(" in idle
    assert "self.settings.idle_timeout_seconds" in idle
    # The reason is carried through rather than hardcoded to the empty-pool one.
    assert "reason or" in idle


async def test_a_listener_coming_up_releases_the_wait():
    """`session-changed` is exactly the callback the operator is waiting for."""
    from jev_ran.ran.events import RanEventStream

    w = CampaignWatcher(RanEventStream())
    waiting = asyncio.ensure_future(w.wait_for_change(timeout=5))
    await asyncio.sleep(0)
    assert not waiting.done()
    w.observe(session("agent-worker-fxrdg", "connected"))
    assert await asyncio.wait_for(waiting, 0.5) is True


def test_waiting_does_not_spend_the_turn_budget():
    """A campaign holding for a callback would otherwise spend its whole
    allowance on doing nothing."""
    import inspect

    from jev_ran.loop import CampaignRunner

    run = inspect.getsource(CampaignRunner.run)
    assert "turn = spent = 0" in run
    assert "if budget and spent >= budget:" in run, "the budget bounds work, not turns"
    assert "spent += 0 if self._waited else 1" in run
    # The journal still numbers every turn, waits included.
    assert "turn += 1" in run and "self.journal.turn = turn" in run

    idle = inspect.getsource(CampaignRunner._idle)
    assert "self._waited = True" in idle
