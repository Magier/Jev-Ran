"""A software-specific exploit may only be aimed at something named for it.

Ran declares `requires: {"pkg:generic/redis": ["*"]}` but cannot evaluate it -
nothing records what a workload runs - so every reachable system looked
eligible. Across the archive `exploit-redis-cve-2022-0543` was fired at 54
distinct targets: 14 successes, 119 failures.

A name match is crude and wrong in both directions. It is also what there is.
"""

from __future__ import annotations

import json

from jev_ran.brain.software import required_packages, wrong_software
from jev_ran.brain.state import build_candidates
from jev_ran.ran.models import TTP, Node

REDIS = TTP.model_validate(
    {
        "id": "exploit-redis-cve-2022-0543",
        "name": "Exploit Redis",
        "status": "enabled",
        "tactic": "Lateral Movement",
        "requires": {"pkg:generic/redis": ["*"]},
        "procedures": [{"id": "curl", "command": "curl", "tool": "curl"}],
    }
)
AGENT = TTP.model_validate(
    {
        "id": "exploit-oopservability-agent-rce",
        "name": "Agent RCE",
        "status": "enabled",
        "tactic": "Lateral Movement",
        "requires": {"pkg:generic/oopservability-agent": ["*"]},
        "procedures": [{"id": "curl", "command": "curl", "tool": "curl"}],
    }
)
NGINX = TTP.model_validate(
    {
        "id": "ingressnightmare",
        "name": "IngressNightmare",
        "status": "enabled",
        "tactic": "Lateral Movement",
        "requires": {"pkg:golang/k8s.io/ingress-nginx": ["<1.11.5", "1.12.0"]},
        "procedures": [{"id": "curl", "command": "curl", "tool": "curl"}],
    }
)
ANY = TTP.model_validate(
    {
        "id": "get-user-id",
        "name": "Get user id",
        "status": "enabled",
        "tactic": "Discovery",
        "requires": {"accessLevel": "user-exec", "kind": "System"},
        "procedures": [{"id": "id", "command": "id", "tool": "id"}],
    }
)


def node(nid: str, name: str) -> Node:
    return Node.model_validate({"id": nid, "name": name, "kind": "Pod", "entityId": nid})


def test_the_package_name_is_the_last_path_segment():
    assert required_packages(REDIS) == ["redis"]
    assert required_packages(AGENT) == ["oopservability-agent"]
    # A purl with a namespace: the package is what comes after the last slash.
    assert required_packages(NGINX) == ["ingress-nginx"]
    # Versions are not read at all, and an action with no package requirement
    # claims nothing.
    assert required_packages(ANY) == []


def test_a_redis_exploit_is_only_aimed_at_something_named_redis():
    assert (
        wrong_software(
            REDIS, node("ns/o/pod/oopservability-redis-6477", "oopservability-redis-6477")
        )
        is None
    )
    assert wrong_software(REDIS, node("ns/o/svc/redis-metrics", "redis-metrics")) is None
    why = wrong_software(REDIS, node("ns/a/pod/agent-worker-94qkj", "agent-worker-94qkj"))
    assert why and "needs redis" in why


def test_an_action_naming_no_package_is_never_gated():
    assert wrong_software(ANY, node("ns/a/pod/anything", "anything")) is None


def test_nothing_is_claimed_without_a_name_to_compare():
    """A missing name is not evidence against the action."""
    assert wrong_software(REDIS, None) is None
    assert wrong_software(REDIS, Node.model_validate({"id": "", "name": "", "kind": "Pod"})) is None


async def test_the_pool_offers_the_exploit_only_where_the_name_matches():
    from tests.test_action_resolution import FakeRan

    armory = [json.loads(t.model_dump_json(by_alias=True)) for t in (REDIS, AGENT, ANY)]
    nodes = [
        {
            "id": "ns/o/pod/oopservability-redis-6477",
            "name": "oopservability-redis-6477",
            "kind": "Pod",
            "entityId": "ns/o/pod/oopservability-redis-6477",
        },
        {
            "id": "ns/a/pod/agent-worker-94qkj",
            "name": "agent-worker-94qkj",
            "kind": "Pod",
            "entityId": "ns/a/pod/agent-worker-94qkj",
        },
        {
            "id": "ns/o/pod/oopservability-agent-vvsvr",
            "name": "oopservability-agent-vvsvr",
            "kind": "Pod",
            "entityId": "ns/o/pod/oopservability-agent-vvsvr",
        },
    ]
    async with FakeRan(armory=armory, target_aware=False, graph_nodes=nodes).client() as c:
        pool, _ = await build_candidates(c)

    aimed = {}
    for cand in pool:
        aimed.setdefault(cand.ttp.id, set()).add(cand.target_id)

    assert aimed["exploit-redis-cve-2022-0543"] == {"ns/o/pod/oopservability-redis-6477"}
    assert aimed["exploit-oopservability-agent-rce"] == {"ns/o/pod/oopservability-agent-vvsvr"}
    # An ungated action still reaches every target.
    assert len(aimed["get-user-id"]) == 3
