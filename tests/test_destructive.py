"""Taking something away is a different kind of move from gaining something.

Turn 72 of run `20260930T091752`: Jev ranked `stop-redirector` nowhere near the
top, decisiveness was 0.13, the tie went to the delegate, and it chose to tear
down the redirector - "safe housekeeping... reduces footprint". Every command
the campaign was sending travelled through it.

Ran publishes no way to tell building from demolishing: `c2.port-forward` and
`c2.stop-port-forward` are both `support: event`. Until it does, the harness
keeps its own registry.
"""

from __future__ import annotations

import json

from jev_ran.brain.destructive import cuts_our_access, destroys
from jev_ran.brain.state import Candidate, build_candidates
from jev_ran.ran.models import TTP


def ttp(**kw) -> TTP:
    return TTP.model_validate({"id": "x", "name": "X", "status": "enabled", **kw})


NATIVE = [{"id": "native", "command": "ran", "tool": "ranplant"}]

STOP_REDIRECTOR = ttp(
    id="stop-redirector",
    tactic="Resource Development",
    techniques=["Indicator Removal"],
    effects=["c2.stop-port-forward(${RedirectorID})"],
    procedures=NATIVE,
)
CREATE_REDIRECTOR = ttp(
    id="create-redirector",
    tactic="Resource Development",
    techniques=["Acquire Infrastructure"],
    effects=["c2.port-forward(${PLAY_ID}, ${RPORT})"],
    procedures=NATIVE,
)
KILL_SESSION = ttp(
    id="kill-session",
    tactic="Resource Development",
    techniques=["Indicator Removal"],
    procedures=NATIVE,
)
DELETE_POD = ttp(
    id="delete-pod",
    tactic="Impact",
    techniques=["Service Stop"],
    effects=["delete k8s.Pod"],
    procedures=[{"id": "kubectl", "command": "kubectl delete pod", "tool": "kubectl"}],
)


def test_building_and_demolishing_are_told_apart():
    assert destroys(STOP_REDIRECTOR)
    assert not destroys(CREATE_REDIRECTOR), "the pair differs only by effect kind"


def test_an_action_with_no_effects_falls_back_to_its_technique():
    """`kill-session` declares none, so the effect kind cannot decide it."""
    assert not KILL_SESSION.effects
    assert destroys(KILL_SESSION)
    assert cuts_our_access(KILL_SESSION), "a session is our access by definition"


def test_destroying_a_target_is_not_the_same_as_cutting_our_own_access():
    """Deleting a pod is destructive and may be exactly what is wanted. The
    distinction is whose infrastructure disappears."""
    assert destroys(DELETE_POD)
    assert not cuts_our_access(DELETE_POD)


async def test_the_pool_will_not_offer_tearing_down_our_own_route():
    from tests.test_action_resolution import FakeRan

    armory = [
        json.loads(t.model_dump_json(by_alias=True)) for t in (STOP_REDIRECTOR, CREATE_REDIRECTOR)
    ]
    node = {
        "id": "redirector/abc/1337",
        "name": "r",
        "kind": "Redirector",
        "entityId": "redirector/abc/1337",
    }
    async with FakeRan(armory=armory, target_aware=False, graph_nodes=[node]).client() as c:
        pool, graph = await build_candidates(c)

    offered = {x.ttp.id for x in pool}
    assert "stop-redirector" not in offered
    assert "own route" in graph.ungroundable["stop-redirector"]
    # Setting it up is still available; only the teardown is refused.
    assert "create-redirector" in offered


async def test_destroying_something_on_a_target_stays_available():
    from tests.test_action_resolution import FakeRan

    armory = [json.loads(DELETE_POD.model_dump_json(by_alias=True))]
    node = {"id": "ns/a/pod/w", "name": "w", "kind": "Pod", "entityId": "ns/a/pod/w"}
    async with FakeRan(armory=armory, target_aware=False, graph_nodes=[node]).client() as c:
        pool, _ = await build_candidates(c)

    assert "delete-pod" in {x.ttp.id for x in pool}


def test_both_deciders_are_told_it_removes_something():
    cand = Candidate(ttp=DELETE_POD, target=None, target_id="ns/a/pod/w")
    assert cand.brief()["this_removes_something"] is True
    assert "cannot be undone" in cand.describe()["this_removes_something"]
    # And an action that gains something says nothing of the sort.
    assert (
        "this_removes_something"
        not in Candidate(ttp=CREATE_REDIRECTOR, target=None, target_id="listener/tcp/1337").brief()
    )
