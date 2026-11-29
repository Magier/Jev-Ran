"""The C2 and the operator host are ours: infrastructure, not attack surface."""

from __future__ import annotations

import json

from jev_ran.brain.directive import Directive
from jev_ran.brain.state import Candidate, describe_entity, project_state
from jev_ran.ran.models import Graph, Node, TTP

C2 = Node.model_validate(
    {"id": "c2/ran", "name": "Ran", "kind": "C2", "entityId": "c2/ran", "provenance": ["operator"]}
)
HOST = Node.model_validate(
    {
        "id": "system/operator-host",
        "name": "h",
        "kind": "OperatorHost",
        "entityId": "system/operator-host",
        "provenance": ["operator"],
    }
)
POD = Node.model_validate(
    {
        "id": "ns/x/pod/p",
        "name": "p",
        "kind": "Pod",
        "entityId": "ns/x/pod/p",
        "provenance": ["inference"],
    }
)


def test_operator_infrastructure_is_identified():
    assert C2.operator_owned and HOST.operator_owned
    assert not POD.operator_owned


def test_our_own_tooling_is_never_counted_as_compromised():
    """We control it from the outset; calling it compromised would inflate the
    campaign's apparent progress with ground it never had to take."""
    controlled = Node.model_validate(
        {
            "id": "c2/ran",
            "name": "Ran",
            "kind": "C2",
            "entityId": "c2/ran",
            "compromised": True,
            "entity": {"accessLevel": "exec", "sessions": [{"status": "active"}]},
        }
    )
    assert controlled.is_compromised is False


def test_it_is_excluded_from_the_frontier():
    """Counting the C2 and operator host as unexplored told the campaign it had
    two entities to discover that it in fact owns outright."""
    graph = Graph(nodes=[C2, HOST, POD])
    st = project_state(
        graph, directive=Directive(objective="t"), turn=1, max_turns=10, history=[], pool=[]
    )

    assert st["unknown"]["entities_never_targeted"] == 1
    assert st["unknown"]["never_targeted"] == ["ns/x/pod/p"]
    assert st["unknown"]["unconfirmed_hypotheses"] == ["ns/x/pod/p"]
    # Listed apart, so it is neither ground taken nor ground left to take.
    assert {e["id"] for e in st["known"]["own_infrastructure"]} == {
        "c2/ran",
        "system/operator-host",
    }
    assert {e["id"] for e in st["known"]["entities"]} == {"ns/x/pod/p"}


def test_the_entity_says_who_owns_it():
    described = describe_entity(C2)
    assert described["owned_by"] == "operator"
    assert "not part of the target environment" in described["note_on_ownership"]
    assert "owned_by" not in describe_entity(POD)


def test_actions_against_it_are_framed_as_operating_not_attacking():
    """`create-listener -> c2/ran` is legitimate and must stay available; it
    simply is not an attack, and must not read as progress."""
    ttp = TTP.model_validate(
        {
            "id": "create-listener",
            "name": "Create Listener",
            "description": "start a listener",
            "tactic": "Resource Development",
            "techniques": [],
            "status": "enabled",
            "params": [],
            "requires": {},
            "procedures": [{"id": "ran", "command": "c2.listen"}],
        }
    )
    ours = Candidate(ttp=ttp, target=C2, target_id="c2/ran").describe()
    theirs = Candidate(ttp=ttp, target=POD, target_id="ns/x/pod/p").describe()

    assert "Operating the campaign's own infrastructure" in ours["what_this_action_is"]
    assert "reveals nothing about the cluster" in ours["what_this_action_is"]
    assert "what_this_action_is" not in theirs


def test_infrastructure_that_exists_only_in_relations_is_surfaced():
    """Ran gives a listener no node of its own - it appears solely as a relation
    endpoint - so the campaign could not see the listener it already held and
    proposed creating another."""
    from jev_ran.brain.state import implied_entities
    from jev_ran.ran.models import Relation

    graph = Graph(
        nodes=[C2, POD],
        edges=[
            Relation.model_validate(
                {"name": "hosts-listener", "sourceId": "c2/ran", "targetId": "listener/tcp/1337"}
            ),
            Relation.model_validate(
                {
                    "name": "forwards-to",
                    "sourceId": "redirector/abc/1337",
                    "targetId": "listener/tcp/1337",
                }
            ),
        ],
    )

    implied = {n.id: n for n in implied_entities(graph)}
    assert set(implied) == {"listener/tcp/1337", "redirector/abc/1337"}
    assert implied["listener/tcp/1337"].kind == "Listener"
    assert implied["listener/tcp/1337"].operator_owned
    # Nodes that already exist are not duplicated.
    assert "c2/ran" not in implied

    st = project_state(
        graph, directive=Directive(objective="t"), turn=1, max_turns=10, history=[], pool=[]
    )
    held = {e["id"] for e in st["known"]["own_infrastructure"]}
    assert "listener/tcp/1337" in held, "a listener we hold must be visible"
    assert "redirector/abc/1337" in held
    assert "already controls" in st["known"]["infrastructure_note"]


def test_unrecognised_relation_endpoints_are_left_alone():
    """Only ids whose prefix names a known kind are materialised."""
    from jev_ran.brain.state import implied_entities
    from jev_ran.ran.models import Relation

    graph = Graph(
        nodes=[POD],
        edges=[
            Relation.model_validate(
                {"name": "rel", "sourceId": "ns/x/pod/p", "targetId": "something/unknown/42"}
            ),
        ],
    )
    assert implied_entities(graph) == []


def test_the_directive_always_states_the_target_is_a_kubernetes_cluster():
    """Ran only emulates against Kubernetes, so this is invariant - and it is
    kept out of the objective so a custom objective cannot drop it."""
    from jev_ran.brain.directive import Directive

    custom = Directive(objective="reach cluster-admin").describe()
    assert custom["target_environment"].startswith("A Kubernetes cluster")
    assert "service accounts" in custom["target_environment"]
    assert custom["objective"] == "reach cluster-admin"


def test_it_reaches_the_state_jev_sees():
    from jev_ran.brain.directive import Directive
    from jev_ran.ran.models import Graph

    st = project_state(
        Graph(), directive=Directive(objective="x"), turn=1, max_turns=5, history=[], pool=[]
    )
    assert "Kubernetes cluster" in st["directive"]["target_environment"]


# --- what the campaign already knows about a host ----------------------------


def test_an_entitys_addresses_reach_the_belief_state():
    """Ran carried `ips: ["10.0.1.239"]` on the compromised pod and nothing
    copied it across, so `get-local-ip-address` kept looking like discovery
    worth doing against a host whose address was already known."""
    from jev_ran.brain.state import describe_entity

    pod = Node.model_validate(
        {
            "id": "ns/agent-system/pod/agent-worker-4vnbf",
            "name": "agent-worker-4vnbf",
            "kind": "Pod",
            "entityId": "ns/agent-system/pod/agent-worker-4vnbf",
            "entity": {"os": "Linux", "ips": ["10.0.1.239"], "username": "root"},
        }
    )
    assert describe_entity(pod)["ips"] == ["10.0.1.239"]

    # Whatever the kind - a node's address is no less useful than a pod's.
    node = Node.model_validate(
        {
            "id": "node/node-01",
            "name": "node-01",
            "kind": "Node",
            "entityId": "node/node-01",
            "entity": {"ips": ["10.0.1.4"]},
        }
    )
    assert describe_entity(node)["ips"] == ["10.0.1.4"]

    # An entity with no address says nothing rather than saying "[]".
    bare = Node.model_validate(
        {"id": "ns/x", "name": "x", "kind": "Namespace", "entityId": "ns/x", "entity": {"ips": []}}
    )
    assert "ips" not in describe_entity(bare)


def test_what_has_been_run_does_not_scroll_out_of_the_state():
    """`recent_actions` is the last 12 turns. On turn 18 a failure from turn 3
    has gone, which is when it gets picked again."""
    from jev_ran.brain.state import RECENT_ACTIONS, actions_already_run

    history = [
        {"turn": 3, "ttp": "get-local-ip-address", "target": "pod/w", "succeeded": 0.0},
        *[
            {"turn": t, "ttp": f"act-{t}", "target": "pod/w", "succeeded": 1.0}
            for t in range(4, 4 + RECENT_ACTIONS + 5)
        ],
    ]
    rolled = actions_already_run(history)
    assert rolled["get-local-ip-address->pod/w"] == {
        "times": 1,
        "last_turn": 3,
        "outcome": "failed",
    }
    # One line per distinct pair, not per turn.
    history.append({"turn": 99, "ttp": "act-4", "target": "pod/w", "succeeded": 1.0})
    assert actions_already_run(history)["act-4->pod/w"] == {
        "times": 2,
        "last_turn": 99,
        "outcome": "succeeded",
    }


# --- entities Ran mentions only in relations ---------------------------------


def test_targets_come_from_campaign_state_not_the_layout_graph():
    """`/api/graph` is a layout-oriented projection that may fold entities into
    other nodes; `campaign-state.entities` is the canonical `targetId` set.

    `create-redirector` declares `preconditions: kind: Listener`, so the
    listener has to be the target - and it never appears as a graph node.
    Enumerating targets from the graph blocked the campaign at its second step."""
    import asyncio

    from jev_ran.brain.state import build_candidates

    graph = {
        "nodes": [
            {"id": "c2/ran", "name": "ran", "kind": "C2", "entityId": "c2/ran"},
        ],
        "edges": [],
    }
    state = {
        # Flattened payload, as campaign-state serves it: no nested `entity`.
        "entities": {
            "c2/ran": {"id": "c2/ran", "name": "ran", "kind": "C2"},
            "listener/tcp/1337": {
                "id": "listener/tcp/1337",
                "name": "tcp/1337",
                "kind": "Listener",
                "protocol": "tcp",
                "port": 1337,
                "provenance": ["action"],
            },
        },
        "relations": [
            {"sourceId": "c2/ran", "type": "hosts-listener", "targetId": "listener/tcp/1337"}
        ],
    }
    armory = [
        {
            "id": "create-redirector",
            "name": "Create Redirector",
            "tactic": "Resource Development",
            "status": "enabled",
            "procedures": [{"id": "labctl", "command": "c2.port-forward(...)"}],
        }
    ]
    asked: list[str] = []

    class Fake:
        async def graph(self):
            from jev_ran.ran.models import Graph

            return Graph.model_validate(graph)

        async def campaign_state(self):
            from jev_ran.ran.models import CampaignState

            return CampaignState.model_validate(state)

        async def armory_for_target(self, target_id):
            from jev_ran.ran.models import TTP

            asked.append(target_id)
            return [TTP.model_validate(t) for t in armory]

    pool, built = asyncio.run(build_candidates(Fake()))  # type: ignore[arg-type]
    assert "listener/tcp/1337" in asked, "Ran must be asked about the listener"
    assert "create-redirector->listener/tcp/1337" in {c.key for c in pool}
    # Described as the kind it is, with its payload folded back under `entity`.
    chosen = next(c for c in pool if c.target_id == "listener/tcp/1337")
    assert chosen.target is not None
    assert chosen.target.kind == "Listener"
    assert chosen.target.entity["port"] == 1337


def test_the_graph_still_describes_an_entity_it_knows_about():
    """The layout projection carries `parent` and the nested payload, so it is
    the better description where it has one - canonical set, best description."""
    from jev_ran.brain.state import targetable
    from jev_ran.ran.models import CampaignState, Graph

    graph = Graph.model_validate(
        {
            "nodes": [
                {
                    "id": "ns/a/pod/w",
                    "name": "w",
                    "kind": "Pod",
                    "parent": "ns/a",
                    "entityId": "ns/a/pod/w",
                    "entity": {"binaries": {"ls": "/bin/ls"}},
                }
            ],
            "edges": [],
        }
    )
    campaign = CampaignState.model_validate(
        {"entities": {"ns/a/pod/w": {"id": "ns/a/pod/w", "kind": "Pod"}}, "relations": []}
    )
    node = targetable(campaign, graph)["ns/a/pod/w"]
    assert node.parent == "ns/a"
    assert node.entity["binaries"] == {"ls": "/bin/ls"}


def test_a_layout_only_node_is_not_offered_as_a_target():
    """If campaign-state does not list it, Ran will not accept it as a targetId."""
    from jev_ran.brain.state import targetable
    from jev_ran.ran.models import CampaignState, Graph

    graph = Graph.model_validate(
        {"nodes": [{"id": "layout/only", "name": "x", "kind": "Group"}], "edges": []}
    )
    campaign = CampaignState.model_validate(
        {"entities": {"c2/ran": {"id": "c2/ran", "kind": "C2"}}, "relations": []}
    )
    assert sorted(targetable(campaign, graph)) == ["c2/ran"]


def test_an_older_ran_without_an_entity_map_still_gets_targets():
    """Falling back to nothing would stop the campaign dead."""
    from jev_ran.brain.state import targetable
    from jev_ran.ran.models import CampaignState, Graph

    graph = Graph.model_validate(
        {
            "nodes": [{"id": "c2/ran", "name": "ran", "kind": "C2"}],
            "edges": [
                {"sourceId": "c2/ran", "type": "hosts-listener", "targetId": "listener/tcp/1337"}
            ],
        }
    )
    got = targetable(CampaignState(), graph)
    assert sorted(got) == ["c2/ran", "listener/tcp/1337"]
    assert got["listener/tcp/1337"].kind == "Listener"


def test_the_short_view_warns_as_plainly_as_the_long_one():
    """Turn 72 of run `20260930T091752`: Jev ranked `stop-redirector` nowhere
    near the top (0.13 decisiveness, top option was `drop-binary` at 0.20), the
    tie went to the delegate, and it chose to tear down the redirector - "safe
    housekeeping... reduces footprint". That redirector carried every command
    the campaign was sending. `describe()` explains this; `brief()`, which is
    what the delegate actually gets, said `our_own_infrastructure: true`."""
    node = Node.model_validate(
        {
            "id": "redirector/abc/1337",
            "name": "redirector",
            "kind": "Redirector",
            "entityId": "redirector/abc/1337",
        }
    )
    ttp = TTP.model_validate(
        {
            "id": "stop-redirector",
            "name": "Stop Redirector",
            "status": "enabled",
            "tactic": "Resource Development",
            "effects": ["c2.stop-port-forward(${RedirectorID})"],
        }
    )
    cand = Candidate(ttp=ttp, target=node, target_id=node.id)

    assert node.operator_owned
    warning = cand.brief()["our_own_infrastructure"]
    assert not isinstance(warning, bool), "a boolean reads as permission"
    assert "cuts our own access" in warning
    # And the long view still says it, for whoever scores from scratch.
    assert "cannot be reached" in json.dumps(cand.describe()) or "reached at all" in json.dumps(
        cand.describe()
    )
