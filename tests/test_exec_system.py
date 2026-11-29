"""Where a command runs, when the default route lacks the tool.

`check-token-permissions` offers `kubectl`, `curl` and `wget`. On a pod with
none of them it failed 20 times across the archive, while the operator host had
all three and the same check works from Ran's own UI. Ran accepts `execSystemId`
on execute; the harness had simply never set it.
"""

from __future__ import annotations

from jev_ran.brain.state import controls_tool
from jev_ran.ran.models import Graph

POD = "ns/agent-system/pod/agent-worker"
HOST = "system/operator-host"


def world(pod_bins: dict, host_bins: dict, broken: bool = False) -> Graph:
    return Graph.model_validate(
        {
            "nodes": [
                {
                    "id": POD,
                    "name": "w",
                    "kind": "Pod",
                    "entityId": POD,
                    "entity": {"binaries": pod_bins},
                },
                {
                    "id": HOST,
                    "name": "h",
                    "kind": "OperatorHost",
                    "entityId": HOST,
                    "entity": {"binaries": host_bins},
                },
            ],
            "edges": [
                {"sourceId": "c2/ran", "name": "c2.session", "targetId": POD, "broken": broken}
            ],
        }
    )


def present(*names: str) -> dict:
    return {n: {"status": "present", "path": f"/usr/bin/{n}"} for n in names}


def test_a_system_with_the_tool_is_found():
    graph = world(pod_bins=present("cat"), host_bins=present("kubectl", "curl"))
    assert controls_tool(graph, "kubectl") == HOST


def test_the_target_itself_is_preferred_when_it_has_the_tool():
    graph = world(pod_bins=present("kubectl"), host_bins=present("kubectl"))
    assert controls_tool(graph, "kubectl") == POD


def test_a_system_we_cannot_run_commands_on_is_not_offered():
    """No exec channel and not our own infrastructure - having the tool is
    irrelevant if we cannot run anything there."""
    graph = Graph.model_validate(
        {
            "nodes": [
                {
                    "id": "ns/x/pod/stranger",
                    "name": "s",
                    "kind": "Pod",
                    "entityId": "ns/x/pod/stranger",
                    "entity": {"binaries": present("kubectl")},
                }
            ],
            "edges": [],
        }
    )
    assert controls_tool(graph, "kubectl") is None


def test_a_broken_channel_does_not_count_as_control():
    graph = world(pod_bins=present("kubectl"), host_bins=present("cat"), broken=True)
    assert controls_tool(graph, "kubectl") is None


def test_nothing_has_it():
    assert controls_tool(world(present("cat"), present("ls")), "kubectl") is None


def test_the_override_is_only_used_where_ran_says_the_tool_is_absent():
    """Where Ran has not judged, its routing stands - the harness does not
    second-guess path-finding it cannot see."""
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._exec_system_for)
    assert "not readiness.reports_procedures" in src, "older builds: leave it to Ran"
    assert "procedure_id not in readiness.unavailable_procedures()" in src
    assert "elsewhere != chosen.target_id" in src, "no override to where it already runs"
    assert 'action="run-elsewhere"' in src

    prepare = inspect.getsource(CampaignRunner._prepare)
    assert "execSystemId=self._exec_system_for(chosen, procedure, graph)" in prepare
