"""Execution monitoring: one named condition per dependency, one outcome.

The harness had accumulated a guard per surprise - reset, rename, blocked,
missing tool, empty pool, lost session - each written where it happened, all
answering the same question: has something changed that makes what I am about to
do wrong?
"""

from __future__ import annotations

from jev_ran.brain.aliases import EntityAliases
from jev_ran.brain.intent import Intent, Invariant, Monitor
from jev_ran.brain.state import Candidate
from jev_ran.ran.models import TTP, Graph

POD = "ns/agent-system/pod/agent-worker"


def chosen() -> Candidate:
    return Candidate(
        ttp=TTP.model_validate({"id": "get-pods", "name": "Get Pods", "status": "enabled"}),
        target=None,
        target_id=POD,
    )


def world(*, present: bool = True, broken: bool = False) -> Graph:
    return Graph.model_validate(
        {
            "nodes": [{"id": POD, "name": "w", "kind": "Pod", "entityId": POD}] if present else [],
            "edges": [
                {"sourceId": "c2/ran", "name": "c2.session", "targetId": POD, "broken": broken}
            ],
        }
    )


def test_a_valid_commitment_reports_nothing():
    m = Monitor()
    m.commit(Intent.to_execute(chosen()))
    assert m.check(world(), EntityAliases()) == []


def test_a_target_that_left_the_campaign_voids_it():
    m = Monitor()
    m.commit(Intent.to_execute(chosen()))
    broken = m.check(world(present=False), EntityAliases())
    assert broken and "no longer in the campaign" in broken[0]


def test_a_session_that_died_voids_it():
    """The condition is reachability, not sessions specifically - a dead session
    marks its exec-channel edge broken, which is what this reads."""
    m = Monitor()
    m.commit(Intent.to_execute(chosen()))
    broken = m.check(world(broken=True), EntityAliases())
    assert broken and "broken" in broken[0]


def test_a_renamed_target_is_followed_rather_than_voided():
    """Ran promoting an entity is not a reason to abandon the turn."""
    m = Monitor()
    m.commit(Intent.to_execute(chosen()))
    aliases = EntityAliases()
    aliases.learn({POD: "ns/agent-system/pod/agent-worker-promoted"})
    promoted = Graph.model_validate(
        {
            "nodes": [
                {
                    "id": "ns/agent-system/pod/agent-worker-promoted",
                    "name": "w",
                    "kind": "Pod",
                    "entityId": "ns/agent-system/pod/agent-worker-promoted",
                }
            ],
            "edges": [
                {
                    "sourceId": "c2/ran",
                    "name": "c2.session",
                    "targetId": "ns/agent-system/pod/agent-worker-promoted",
                }
            ],
        }
    )
    assert m.check(promoted, aliases) == []


def test_no_commitment_means_nothing_to_check():
    assert Monitor().check(world(), EntityAliases()) == []


def test_releasing_clears_it():
    m = Monitor()
    m.commit(Intent.to_execute(chosen()))
    m.release()
    assert m.check(world(present=False), EntityAliases()) == []


def test_an_unknown_condition_never_claims_to_be_broken():
    """Adding a condition kind without an evaluator must not void every turn."""
    inv = Invariant("something-new", POD, "unimplemented")
    assert inv.broken(world(), EntityAliases()) is None


def test_the_loop_commits_then_checks_before_executing():
    import inspect

    from jev_ran.loop import CampaignRunner

    turn = inspect.getsource(CampaignRunner._turn)
    assert "self.monitor.commit(Intent.to_execute(chosen))" in turn

    prepare = inspect.getsource(CampaignRunner._prepare)
    assert "void = self.monitor.check(graph, self.aliases)" in prepare
    assert 'action="invalidated"' in prepare
    # Cheap and local first; Ran's own recheck - a round trip - follows it.
    assert prepare.index("self.monitor.check") < prepare.index(
        "recheck = await self.ran.action_resolution"
    )
