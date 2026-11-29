"""A dead session leaves its edge in the graph, flagged rather than deleted.

Ran keeps `c2.session` after the session dies and marks it `broken: true`: the
edge is recoverable if the session reconnects, but path-finding will not
traverse it and `execute` answers `422 no viable execution channel`. On one
measured day that 422 was 81% of every rejection, because the client read the
relation and not the flag.
"""

from __future__ import annotations

from jev_ran.brain.state import describe_entity, unreachable
from jev_ran.ran.models import CampaignState, Graph, Node, Relation

POD = "ns/agent-system/pod/agent-worker-fxrdg"


def edge(name: str, target: str, broken: bool = False) -> dict:
    return {"sourceId": "c2/ran", "name": name, "targetId": target, "broken": broken}


def test_a_broken_exec_channel_makes_its_target_unreachable():
    graph = Graph.model_validate({"nodes": [], "edges": [edge("c2.session", POD, broken=True)]})
    assert unreachable(graph) == {POD: "the c2.session edge reaching it is broken"}


def test_another_live_channel_keeps_the_target_reachable():
    """A pod with a dead shell but a live kubelet path is still actionable."""
    graph = Graph.model_validate(
        {"nodes": [], "edges": [edge("c2.session", POD, broken=True), edge("kubelet-exec", POD)]}
    )
    assert unreachable(graph) == {}


def test_an_entity_that_never_had_a_channel_is_not_claimed_unreachable():
    """It may be reachable some way Ran has not modelled; saying otherwise
    would hide it."""
    graph = Graph.model_validate({"nodes": [], "edges": [edge("contains", "ns/agent-system")]})
    assert unreachable(graph) == {}


def test_a_structural_relation_is_not_an_execution_channel():
    graph = Graph.model_validate({"nodes": [], "edges": [edge("contains", POD, broken=True)]})
    assert unreachable(graph) == {}


def test_an_older_ran_without_the_flag_reports_nothing():
    """`broken` is absent there, and the edge simply lies. Nothing to do about
    it, but the harness must not invent unreachability."""
    graph = Graph.model_validate(
        {"nodes": [], "edges": [{"sourceId": "c2/ran", "name": "c2.session", "targetId": POD}]}
    )
    assert unreachable(graph) == {}


def test_the_relation_says_so_when_rendered():
    rel = Relation.model_validate(edge("c2.session", POD, broken=True))
    assert rel.is_exec_channel and not rel.traversable
    assert "BROKEN" in rel.triple()


def test_the_entity_says_it_cannot_be_acted_on():
    node = Node.model_validate({"id": POD, "name": "w", "kind": "Pod", "entityId": POD})
    node.unreachable_because = "the c2.session edge reaching it is broken"
    note = describe_entity(node)["cannot_be_acted_on"]
    assert "will be refused until a session reconnects" in note


async def test_actions_against_an_unreachable_target_leave_the_pool():
    from tests.test_action_resolution import FakeRan

    fake = FakeRan(
        armory=[
            {
                "id": "get-pods",
                "name": "Get Pods",
                "tactic": "Discovery",
                "status": "enabled",
                "procedures": [{"id": "kubectl", "command": "kubectl get pods"}],
            }
        ],
        target_aware=False,
        graph_nodes=[{"id": POD, "name": "w", "kind": "Pod", "entityId": POD}],
    )

    async def state_with(relations: list[dict]) -> CampaignState:
        return CampaignState.model_validate(
            {"entities": {POD: {"id": POD, "name": "w", "kind": "Pod"}}, "relations": relations}
        )

    from jev_ran.brain.state import build_candidates

    async with fake.client() as client:
        client.campaign_state = lambda: state_with([edge("c2.session", POD)])  # type: ignore[assignment]
        pool, _ = await build_candidates(client)
        assert {c.key for c in pool} == {f"get-pods->{POD}"}

        client.campaign_state = lambda: state_with([edge("c2.session", POD, broken=True)])  # type: ignore[assignment]
        pool, graph = await build_candidates(client)
        assert pool == [], "Ran would only answer 422"
        assert "cannot be reached" in graph.ungroundable["get-pods"]
