"""The loop waits for Ran to finish before deciding the next action."""

from __future__ import annotations

import asyncio
import time

import httpx

from jev_ran.ran.client import RanClient


def client_over(handler) -> RanClient:
    c = RanClient("http://ran.test")
    c._http = httpx.AsyncClient(base_url="http://ran.test", transport=httpx.MockTransport(handler))
    return c


def record(**kw):
    base = {
        "id": "cmd-1",
        "ttp_id": "get-namespaces",
        "target_id": "k8s/cluster/x",
        "started_at_ms": 10_000,
        "success": True,
        "exit_code": 0,
        "parseAudits": [],
        "discovered_entities": [],
    }
    return {**base, **kw}


async def test_it_waits_until_the_record_is_complete():
    """Ran answers 200 while the command is still running, so the record exists
    before it is finished."""
    polls = {"n": 0}

    def handler(request):
        polls["n"] += 1
        # Unfinished for the first few polls, then complete.
        done = polls["n"] >= 3
        return httpx.Response(
            200,
            json=[record(completed_at_ms=10_500) if done else record()],
        )

    async with client_over(handler) as c:
        got = await c.await_record(
            "get-namespaces", "k8s/cluster/x", since_ms=0, timeout=5, poll=0.05
        )

    assert got is not None and got["completed_at_ms"] == 10_500
    assert polls["n"] >= 3, "it must keep polling while the action is in flight"


async def test_it_returns_promptly_when_already_finished():
    def handler(request):
        return httpx.Response(200, json=[record(completed_at_ms=10_500)])

    async with client_over(handler) as c:
        started = time.monotonic()
        got = await c.await_record(
            "get-namespaces", "k8s/cluster/x", since_ms=0, timeout=5, poll=0.5
        )
    assert got is not None
    assert time.monotonic() - started < 0.3, "no sleep when the work is already done"


async def test_it_gives_up_rather_than_blocking_forever():
    """A command that never completes must not stall the campaign."""

    def handler(request):
        return httpx.Response(200, json=[record()])  # never completes

    async with client_over(handler) as c:
        started = time.monotonic()
        got = await c.await_record(
            "get-namespaces", "k8s/cluster/x", since_ms=0, timeout=0.4, poll=0.05
        )
    elapsed = time.monotonic() - started
    assert 0.3 < elapsed < 3.0, f"should return near the timeout, took {elapsed:.1f}s"
    assert got is not None and not got.get("completed_at_ms"), "returns what it has"


async def test_no_record_at_all_is_tolerated():
    def handler(request):
        return httpx.Response(200, json=[])

    async with client_over(handler) as c:
        assert await c.await_record("a", "t", since_ms=0, timeout=0.2, poll=0.05) is None


def test_waiting_can_be_turned_off():
    import os

    from jev_ran.config import Settings

    assert Settings().await_completion is True
    os.environ["JEVRAN_AWAIT_COMPLETION"] = "false"
    try:
        assert Settings().await_completion is False
    finally:
        del os.environ["JEVRAN_AWAIT_COMPLETION"]


# --- a blocked action must not be re-selected forever -------------------


def test_a_blocked_action_is_given_up_on():
    """It was selected on 20 consecutive turns in 90 seconds.

    Being blocked means Ran cannot ground the action against that target, so
    nothing executes - and the circuit breaker was fed only by execution
    failures and post-hoc assessments, neither of which happen.
    """
    from jev_ran.brain.memory import FailureMemory

    m = FailureMemory()
    pair = ("read-service-account-token", "ns/agent-system/sa/agent-worker")
    reasons = ["Action prerequisites are not satisfied"]

    assert m.record_blocked(*pair, reasons) == 1
    assert m.give_up_reason(*pair, ["default"]) is None, "one block is not enough"

    assert m.record_blocked(*pair, reasons) == 2
    why = m.give_up_reason(*pair, ["default"])
    assert why is not None and "blocked 2 times" in why
    assert "prerequisites are not satisfied" in why


def test_blocking_is_action_level_not_per_procedure():
    """Unsatisfied prerequisites are a property of the (action, target) pair;
    recording them per procedure would never trip the give-up."""
    from jev_ran.brain.memory import FailureMemory

    m = FailureMemory()
    for _ in range(2):
        m.record_blocked("act", "target/a", ["no prerequisite"])

    # Trips even though the action declares procedures none of which "failed".
    assert m.give_up_reason("act", "target/a", ["p1", "p2", "p3"]) is not None
    assert m.dead_procedures("act", "target/a") == set()
    # Scoped to the target.
    assert m.give_up_reason("act", "target/b", ["p1"]) is None


def test_the_loop_records_blocks_before_abandoning():
    import inspect

    from jev_ran import loop as loop_module

    src = inspect.getsource(loop_module)
    assert "self.failures.record_blocked(" in src
    # And the journal says how many times, so a loop is visible while it forms.
    assert "times_blocked=times" in src


# --- Ran now names the record it created ------------------------------------


def test_the_execute_response_id_is_read_however_it_is_spelled():
    """Live shape: `202 {"id": "cmd-...", "cmdId": "cmd-...", "status": "queued"}`.

    The harness had been reading `taskId`, a name it guessed at and Ran never
    sent, so every execution was correlated by matching (action, target, time).
    """
    from jev_ran.ran.models import ExecutionResult

    live = ExecutionResult.model_validate(
        {
            "id": "cmd-1790532635178-2",
            "cmdId": "cmd-1790532635178-2",
            "success": True,
            "queued": True,
            "status": "queued",
        }
    )
    assert live.command_id == "cmd-1790532635178-2"
    assert live.status == "queued"

    assert ExecutionResult.model_validate({"taskId": "t-9"}).command_id == "t-9"
    assert ExecutionResult.model_validate({"status": ""}).command_id is None


def test_the_record_is_fetched_by_id_when_ran_gave_one():
    import inspect

    from jev_ran.loop import CampaignRunner
    from jev_ran.ran.client import RanClient

    measure = inspect.getsource(CampaignRunner._measure)
    assert "command_id=command_id" in measure
    assert "await self.ran.execution_record(command_id)" in measure

    wait = inspect.getsource(RanClient.await_record)
    assert "await self.execution_record(command_id)" in wait
    # And still matches on the pair when Ran named nothing.
    assert "else await self.latest_record(" in wait
