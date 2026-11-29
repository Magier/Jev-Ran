"""Contract tests for Ran's target-aware readiness and two-stage argument API.

Ran is faked with httpx.MockTransport so every branch - including the two
compatibility paths for older servers - is exercised without a live server.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from jev_ran.brain.resolution import resolve_arguments, validate_candidate
from jev_ran.brain.state import Candidate, build_candidates
from jev_ran.ran.client import RanClient
from jev_ran.ran.models import TTP, ActionResolution

# --- fixtures ----------------------------------------------------------

TTP_BASE: dict[str, Any] = {
    "name": "NMap Host Scan",
    "description": "Scan a CIDR range",
    "tactic": "Discovery",
    "techniques": ["T1046"],
    "status": "enabled",
    "params": [],
    "requires": {},
    "procedures": [{"id": "nmap", "command": "nmap ${CIDR}"}],
}


def ttp(action_id: str, status: str | None = None, **counts: int) -> dict[str, Any]:
    out = {**TTP_BASE, "id": action_id}
    if status is not None:
        out["actionState"] = {
            "status": status,
            "reasons": [f"{action_id} is {status}"],
            "arguments": {
                "total": counts.get("total", 1),
                "resolved": counts.get("resolved", 1),
                "needsInput": counts.get("needsInput", 0),
                "needsChoice": counts.get("needsChoice", 0),
                "blocked": counts.get("blocked", 0),
            },
        }
    return out


def arg(name: str, status: str, **kw: Any) -> dict[str, Any]:
    return {
        "name": name,
        "type": kw.get("type", "string"),
        "required": kw.get("required", True),
        "status": status,
        "candidates": kw.get("candidates", []),
        **({"value": kw["value"]} if "value" in kw else {}),
        **({"reason": kw["reason"]} if "reason" in kw else {}),
    }


def cand(value: str, label: str = "", **src: Any) -> dict[str, Any]:
    return {"value": value, "label": label or value, "source": {"kind": "target_fact", **src}}


class FakeRan:
    """Records every request so tests can assert on call patterns."""

    def __init__(
        self,
        armory: list[dict[str, Any]] | None = None,
        resolutions: dict[str, dict[str, Any]] | None = None,
        *,
        target_aware: bool = True,
        resolution_endpoint: bool = True,
        graph_nodes: list[dict[str, Any]] | None = None,
    ) -> None:
        self.armory = armory or []
        self.resolutions = resolutions or {}
        self.target_aware = target_aware
        self.resolution_endpoint = resolution_endpoint
        self.graph_nodes = graph_nodes or [
            {"id": "system/a", "name": "a", "kind": "System", "entityId": "system/a"}
        ]
        self.requests: list[httpx.Request] = []

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]

    def client(self) -> RanClient:
        c = RanClient("http://ran.test")
        c._http = httpx.AsyncClient(
            base_url="http://ran.test", transport=httpx.MockTransport(self._handle)
        )
        return c

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        q = parse_qs(urlparse(str(request.url)).query)

        if path == "/api/graph":
            return httpx.Response(200, json={"nodes": self.graph_nodes, "edges": []})
        if path == "/api/campaign-state":
            return httpx.Response(200, json={"entities": {}, "relations": []})
        if path == "/api/armory":
            if "targetId" in q and not self.target_aware:
                return httpx.Response(404, json={"error": "unknown parameter"})
            body = (
                self.armory
                if "targetId" in q
                else [{k: v for k, v in t.items() if k != "actionState"} for t in self.armory]
            )
            return httpx.Response(200, json=body)
        if path == "/api/applicable-ttps":
            return httpx.Response(
                200,
                json=[{k: v for k, v in t.items() if k != "actionState"} for t in self.armory],
            )
        if path.startswith("/api/armory/") and path.endswith("/resolution"):
            if not self.resolution_endpoint:
                return httpx.Response(404, json={"error": "not found"})
            action_id = path[len("/api/armory/") : -len("/resolution")]
            from urllib.parse import unquote

            body = self.resolutions.get(unquote(action_id))
            if body is None:
                return httpx.Response(404, json={"error": "unknown action"})
            return httpx.Response(200, json=body)
        return httpx.Response(404, json={"error": f"unhandled {path}"})


class StubJev:
    """Returns a scripted answer for each argument Choice."""

    def __init__(self, answers: dict[str, str] | None = None) -> None:
        self.answers = answers or {}
        self.asked: list[tuple[str, list[str]]] = []

    async def pick_enum_param(self, state, candidate, param_name, description, options):
        self.asked.append((param_name, list(options)))
        return self.answers.get(param_name, options[0]), 0.9, {"probabilities": {}}

    async def pick_procedure(self, state, candidate):
        return candidate.ttp.procedures[0].id, 0.9, {}


class StubDelegate:
    name = "stub"

    def __init__(self, values: dict[str, str] | None = None) -> None:
        self.values = values or {}
        self.asked: list[list[str]] = []

    async def fill_params(self, candidate, params, state):
        self.asked.append([p.name for p in params])
        return {p.name: self.values.get(p.name, f"filled-{p.name}") for p in params}

    async def write_reasoning(self, candidate, verdict, state):
        return "because"


def make_candidate(action_id: str = "nmap-host-scan", **kw: Any) -> Candidate:
    return Candidate(
        ttp=TTP.model_validate(ttp(action_id, **kw)), target=None, target_id="system/a"
    )


async def resolve(body: dict[str, Any], jev=None, delegate=None):
    return await resolve_arguments(
        ActionResolution.model_validate(body),
        jev=jev or StubJev(),
        delegate=delegate or StubDelegate(),
        candidate=make_candidate(),
        state={},
        params={},
    )


# --- argument statuses --------------------------------------------------


async def test_fully_ready_action_uses_rans_values():
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "ready",
            "reasons": [],
            "arguments": [
                arg("CIDR", "resolved", value="10.0.0.5/24"),
                arg("THREADS", "defaulted", value="10"),
            ],
        }
    )
    assert r.args == {"CIDR": "10.0.0.5/24", "THREADS": "10"}
    assert not r.blocked
    assert {d["decided_by"] for d in r.diagnostics} == {"ran"}


async def test_needs_choice_asks_jev_and_uses_a_real_candidate():
    jev = StubJev({"CIDR": "10.0.0.9/24"})
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "needs_choice",
            "reasons": [],
            "arguments": [
                arg(
                    "CIDR",
                    "needs_choice",
                    candidates=[
                        cand("10.0.0.5/24", "10.0.0.5", entityId="e1", field="system.ips"),
                        cand("10.0.0.9/24", "10.0.0.9", entityId="e2", field="system.ips"),
                    ],
                )
            ],
        },
        jev=jev,
    )
    assert r.args == {"CIDR": "10.0.0.9/24"}
    assert jev.asked == [("CIDR", ["10.0.0.5/24", "10.0.0.9/24"])]
    d = next(x for x in r.diagnostics if x["argument"] == "CIDR")
    assert d["decided_by"] == "jev"
    assert "system.ips" in d["provenance"]


async def test_invented_candidate_is_rejected():
    jev = StubJev({"CIDR": "192.168.1.1/24"})  # not offered by Ran
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "needs_choice",
            "reasons": [],
            "arguments": [
                arg("CIDR", "needs_choice", candidates=[cand("10.0.0.5/24"), cand("10.0.0.9/24")])
            ],
        },
        jev=jev,
    )
    assert r.args["CIDR"] in ("10.0.0.5/24", "10.0.0.9/24")
    assert r.args["CIDR"] != "192.168.1.1/24"
    d = next(x for x in r.diagnostics if x["argument"] == "CIDR")
    assert d["rejected"] == "192.168.1.1/24"
    assert "not a candidate" in d["error"]


def test_validate_candidate_matches_value_or_label():
    a = ActionResolution.model_validate(
        {
            "actionId": "a",
            "targetId": "t",
            "status": "needs_choice",
            "reasons": [],
            "arguments": [arg("X", "needs_choice", candidates=[cand("v1", "Label One")])],
        }
    ).arguments[0]
    assert validate_candidate(a, "v1") == "v1"
    assert validate_candidate(a, "Label One") == "v1"
    assert validate_candidate(a, "made-up") is None


async def test_needs_input_goes_to_the_delegate():
    delegate = StubDelegate({"CMD": "id"})
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "needs_input",
            "reasons": [],
            "arguments": [arg("CMD", "needs_input", reason="operator must supply a command")],
        },
        delegate=delegate,
    )
    assert r.args == {"CMD": "id"}
    assert delegate.asked == [["CMD"]]
    d = next(x for x in r.diagnostics if x["argument"] == "CMD")
    assert d["decided_by"] == "stub"
    # TODO(needs_fact): flagged until Ran can distinguish input from missing facts.
    assert d["needs_fact_candidate"] is True
    assert d["reason"] == "operator must supply a command"


async def test_generated_at_execution_and_omitted_are_not_sent():
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "ready",
            "reasons": [],
            "arguments": [
                arg("PodName", "generated_at_execution"),
                arg("Unused", "omitted"),
                arg("Keep", "generated_at_execution", value="explicit-value"),
            ],
        }
    )
    assert "PodName" not in r.args
    assert "Unused" not in r.args
    assert r.args == {"Keep": "explicit-value"}  # concrete value preserved


async def test_blocked_action_is_not_executed():
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "blocked",
            "reasons": ["no listener exists"],
            "arguments": [],
        }
    )
    assert r.blocked
    assert r.args == {}
    assert "no listener exists" in r.blocking_reasons


async def test_blocked_argument_blocks_the_action():
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "needs_choice",
            "reasons": [],
            "arguments": [arg("LISTENER", "blocked", reason="no listener")],
        }
    )
    assert r.blocked
    assert any("no listener" in x for x in r.blocking_reasons)


async def test_needs_choice_without_candidates_blocks():
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "needs_choice",
            "reasons": [],
            "arguments": [arg("X", "needs_choice", candidates=[])],
        }
    )
    assert r.blocked


async def test_unknown_argument_status_is_left_to_ran():
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "ready",
            "reasons": [],
            "arguments": [arg("X", "some_future_status")],
        }
    )
    assert r.args == {}
    assert not r.blocked
    assert r.diagnostics[0]["unrecognised"] is True


# --- client / transport -------------------------------------------------


async def test_resolution_url_encodes_action_and_target():
    fake = FakeRan(
        resolutions={
            "exploit/cve-2022-0543": {
                "actionId": "exploit/cve-2022-0543",
                "targetId": "ns/?/pod/x",
                "status": "ready",
                "reasons": [],
                "arguments": [],
            }
        }
    )
    async with fake.client() as c:
        got = await c.action_resolution("exploit/cve-2022-0543", "ns/?/pod/x")
    assert got is not None
    req = fake.requests[-1]
    # url.path is httpx's *decoded* view; raw_path is what goes on the wire.
    # The slash inside the action id must stay escaped or it would change the route.
    assert req.url.raw_path.startswith(b"/api/armory/exploit%2Fcve-2022-0543/resolution")
    assert b"targetId=ns%2F%3F%2Fpod%2Fx" in req.url.raw_path
    assert req.url.params["targetId"] == "ns/?/pod/x"


async def test_target_aware_armory_reports_action_state():
    fake = FakeRan(armory=[ttp("a", "ready"), ttp("b", "needs_choice", needsChoice=1)])
    async with fake.client() as c:
        ttps = await c.armory_for_target("system/a")
    assert ttps is not None
    assert [t.action_state.status for t in ttps] == ["ready", "needs_choice"]


async def test_server_without_action_state_falls_back():
    fake = FakeRan(armory=[ttp("a"), ttp("b")], target_aware=True)
    async with fake.client() as c:
        assert await c.armory_for_target("system/a") is None


async def test_server_rejecting_target_id_falls_back():
    fake = FakeRan(armory=[ttp("a", "ready")], target_aware=False)
    async with fake.client() as c:
        assert await c.armory_for_target("system/a") is None


async def test_server_without_resolution_endpoint_returns_none():
    fake = FakeRan(armory=[ttp("a", "ready")], resolution_endpoint=False)
    async with fake.client() as c:
        assert await c.action_resolution("a", "system/a") is None


async def test_feature_negotiation_is_cached():
    fake = FakeRan(armory=[ttp("a")], target_aware=True)
    async with fake.client() as c:
        await c.armory_for_target("t1")
        await c.armory_for_target("t2")
        await c.armory_for_target("t3")
    assert fake.paths().count("/api/armory") == 1


# --- selection ----------------------------------------------------------


async def test_pool_excludes_inapplicable_and_blocked_but_keeps_them_explained():
    fake = FakeRan(
        armory=[
            ttp("ready-one", "ready"),
            ttp("choice-one", "needs_choice", needsChoice=1),
            ttp("input-one", "needs_input", needsInput=1),
            ttp("blocked-one", "blocked", blocked=1),
            ttp("inapplicable-one", "inapplicable"),
        ]
    )
    async with fake.client() as c:
        pool, graph = await build_candidates(c)
    ids = {cd.ttp.id for cd in pool}
    assert ids == {"ready-one", "choice-one", "input-one"}
    assert set(graph.ungroundable) == {"blocked-one", "inapplicable-one"}
    assert "blocked" in graph.ungroundable["blocked-one"]
    assert all(cd.readiness_from_ran for cd in pool)


async def test_resolution_is_fetched_only_for_the_selected_action():
    fake = FakeRan(
        armory=[ttp("a", "ready"), ttp("b", "ready"), ttp("c", "ready")],
        resolutions={
            "b": {
                "actionId": "b",
                "targetId": "system/a",
                "status": "ready",
                "reasons": [],
                "arguments": [],
            }
        },
    )
    async with fake.client() as c:
        pool, _ = await build_candidates(c)
        assert len(pool) == 3
        await c.action_resolution("b", "system/a")
    resolution_calls = [p for p in fake.paths() if p.endswith("/resolution")]
    assert resolution_calls == ["/api/armory/b/resolution"]


async def test_old_server_still_produces_a_pool():
    fake = FakeRan(armory=[ttp("a"), ttp("b")], target_aware=False)
    async with fake.client() as c:
        pool, _ = await build_candidates(c)
    assert {cd.ttp.id for cd in pool} == {"a", "b"}
    assert not any(cd.readiness_from_ran for cd in pool)


# --- change between selection and execution -----------------------------


def test_resolution_fingerprint_detects_candidate_change():
    before = ActionResolution.model_validate(
        {
            "actionId": "a",
            "targetId": "t",
            "status": "needs_choice",
            "reasons": [],
            "arguments": [arg("X", "needs_choice", candidates=[cand("v1")])],
        }
    )
    after = ActionResolution.model_validate(
        {
            "actionId": "a",
            "targetId": "t",
            "status": "needs_choice",
            "reasons": [],
            "arguments": [arg("X", "needs_choice", candidates=[cand("v1"), cand("v2")])],
        }
    )
    same = ActionResolution.model_validate(
        {
            "actionId": "a",
            "targetId": "t",
            "status": "needs_choice",
            "reasons": [],
            "arguments": [arg("X", "needs_choice", candidates=[cand("v1")])],
        }
    )
    assert before.fingerprint() != after.fingerprint()
    assert before.fingerprint() == same.fingerprint()


def test_resolution_fingerprint_detects_status_change():
    ready = ActionResolution.model_validate(
        {"actionId": "a", "targetId": "t", "status": "ready", "reasons": [], "arguments": []}
    )
    blocked = ActionResolution.model_validate(
        {"actionId": "a", "targetId": "t", "status": "blocked", "reasons": [], "arguments": []}
    )
    assert ready.fingerprint() != blocked.fingerprint()
    assert blocked.blocked


async def test_recheck_returning_blocked_prevents_execution():
    """The loop abandons an action whose recheck says blocked."""
    from jev_ran.brain.resolution import resolve_arguments as ra

    blocked = ActionResolution.model_validate(
        {
            "actionId": "a",
            "targetId": "t",
            "status": "blocked",
            "reasons": ["listener vanished"],
            "arguments": [],
        }
    )
    out = await ra(
        blocked,
        jev=StubJev(),
        delegate=StubDelegate(),
        candidate=make_candidate(),
        state={},
        params={},
    )
    assert out.blocked and out.args == {}


# --- resilience to a refused or unreachable Jev -------------------------


def waf_block() -> Exception:
    """The exact failure seen in the field: Cloudflare 403 on api.typesafe.ai."""
    import httpx2
    from typesafe_sdk import TypeSafeAPIError

    return TypeSafeAPIError(403, "<html>Sorry, you have been blocked</html>", httpx2.Headers({}))


class _Boom(Exception):
    """Sentinel for asserting on the request payload without a real round trip."""


async def test_procedure_choice_still_sends_commands_for_now():
    """Payload filtering is deferred until the WAF refusal is seen again.

    Recorded so the decision is explicit rather than an oversight: the option
    *key* carries the same signature as the command, so any future filtering has
    to cover both. See the TODO in JevDriver.pick_procedure.
    """
    from jev_ran.brain.jev import JevDriver

    captured: dict[str, Any] = {}

    class FakeClient:
        async def system_one(self, state, questions):
            captured["criteria"] = questions["procedure"].criteria
            raise _Boom("not reached")

    driver = JevDriver.__new__(JevDriver)
    driver._client = FakeClient()
    driver.last_request = {}

    ttp_with_procs = TTP.model_validate(
        {
            **TTP_BASE,
            "id": "read-environment-variables",
            "procedures": [
                {"id": "shell", "command": "env", "tool": "shell"},
                {"id": "read /proc/*/environ", "command": "cat /proc/self/environ", "tool": "cat"},
            ],
        }
    )
    cd = Candidate(ttp=ttp_with_procs, target=None, target_id="system/a")

    with pytest.raises(_Boom):
        await driver.pick_procedure({}, cd)

    blob = json.dumps(captured)
    assert "cat /proc/self/environ" in blob
    # The signature is in the option key too - filtering the command alone
    # would not be enough.
    assert "read /proc/*/environ" in captured["criteria"]


async def test_sub_questions_degrade_instead_of_crashing():
    """A refused optional question falls back and says so, loudly."""
    from jev_ran.brain.jev import JevDriver

    class RefusingClient:
        async def system_one(self, state, questions):
            raise waf_block()

    driver = JevDriver.__new__(JevDriver)
    driver._client = RefusingClient()
    driver.last_request = {}
    cd = make_candidate()

    value, conf, raw = await driver.pick_enum_param({}, cd, "SCAN_TYPES", "", ["sT", "sV"])
    assert value == "sT" and conf == 0.0
    assert raw["degraded"] is True and "TypeSafeAPIError" in raw["error"]

    flag, prob, raw2 = await driver.pick_bool_param({}, cd, "FAST_SCAN", "", "true")
    assert flag is True  # falls back to the armory default
    assert raw2["degraded"] is True

    pid, _, raw3 = await driver.pick_procedure({}, cd)
    assert pid == "nmap"  # the TTP's first procedure
    assert raw3["degraded"] is True


# --- required arguments must actually be supplied -----------------------


class EmptyDelegate:
    """NullDelegate's behaviour: returns only parameters that have a default."""

    name = "null"

    async def fill_params(self, candidate, params, state):
        return {p.name: p.default for p in params if p.default}

    async def write_reasoning(self, candidate, verdict, state):
        return "because"


async def test_unfilled_required_argument_blocks_execution():
    """The `bash -c " "` bug.

    `execute-in-shell` is `bash -c "${COMMAND} ${ARGS}"` with both arguments
    required and defaulted to the empty string. With no delegate configured they
    were silently dropped, Ran substituted nothing, and the no-op returned
    HTTP 200 - which the loop then recorded as a successful action.
    """
    r = await resolve(
        {
            "actionId": "execute-in-shell",
            "targetId": "system/a",
            "status": "needs_input",
            "reasons": [],
            "arguments": [
                arg("NAMESPACE", "resolved", value="ns/default"),
                arg("COMMAND", "needs_input", required=True),
                arg("ARGS", "needs_input", required=True),
                arg("BACKGROUND", "defaulted", value="false"),
            ],
        },
        delegate=EmptyDelegate(),
    )

    assert r.blocked, "an action missing required arguments must not execute"
    assert "COMMAND" in r.blocking_reasons[0]
    assert "ARGS" in r.blocking_reasons[0]


async def test_optional_unfilled_argument_does_not_block():
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "needs_input",
            "reasons": [],
            "arguments": [arg("EXTRA", "needs_input", required=False)],
        },
        delegate=EmptyDelegate(),
    )
    assert not r.blocked


async def test_arguments_ran_owns_are_not_treated_as_missing():
    """Ran grounds its own placeholders; their absence from `args` is correct."""
    r = await resolve(
        {
            "actionId": "a",
            "targetId": "system/a",
            "status": "ready",
            "reasons": [],
            "arguments": [
                arg("NAMESPACE", "resolved", required=True),  # settled, no value
                arg("PodName", "generated_at_execution", required=True),
                arg("Unused", "omitted", required=True),
            ],
        },
        delegate=EmptyDelegate(),
    )
    assert not r.blocked
    assert r.args == {}


async def test_filled_required_argument_executes():
    r = await resolve(
        {
            "actionId": "execute-in-shell",
            "targetId": "system/a",
            "status": "needs_input",
            "reasons": [],
            "arguments": [
                arg("COMMAND", "needs_input", required=True),
                arg("ARGS", "needs_input", required=True),
            ],
        },
        delegate=StubDelegate({"COMMAND": "id", "ARGS": "-u"}),
    )
    assert not r.blocked
    assert r.args == {"COMMAND": "id", "ARGS": "-u"}


# --- needs_input is only viable if the harness can satisfy it -----------


async def test_needs_input_excluded_when_no_delegate_can_supply_it():
    """Your `execute-in-shell` case, exactly as Ran reported it.

    Ran says needs_input with "COMMAND requires operator input". The spec allows
    selecting needs_input *when the agent can perform the second argument round*
    - with no text-generating delegate it cannot, so the action must not be
    offered at all.
    """
    fake = FakeRan(
        armory=[
            ttp("ready-one", "ready"),
            {
                **ttp("execute-in-shell", "needs_input", total=5, resolved=3, needsInput=2),
                "actionState": {
                    "status": "needs_input",
                    "reasons": ["COMMAND requires operator input", "ARGS requires operator input"],
                    "arguments": {
                        "total": 5,
                        "resolved": 3,
                        "needsInput": 2,
                        "needsChoice": 0,
                        "blocked": 0,
                    },
                },
            },
        ]
    )
    async with fake.client() as c:
        pool, graph = await build_candidates(c, can_supply_input=False)

    assert {cd.ttp.id for cd in pool} == {"ready-one"}
    why = graph.ungroundable["execute-in-shell"]
    assert "no delegate is configured" in why
    assert "COMMAND requires operator input" in why


async def test_needs_input_is_offered_when_a_delegate_can_supply_it():
    fake = FakeRan(
        armory=[
            ttp("ready-one", "ready"),
            ttp("execute-in-shell", "needs_input", total=5, resolved=3, needsInput=2),
        ]
    )
    async with fake.client() as c:
        pool, graph = await build_candidates(c, can_supply_input=True)

    assert {cd.ttp.id for cd in pool} == {"ready-one", "execute-in-shell"}
    assert "execute-in-shell" not in graph.ungroundable


async def test_needs_choice_stays_viable_without_a_delegate():
    """Jev handles candidate sets; that never needed the delegate."""
    fake = FakeRan(armory=[ttp("choice-one", "needs_choice", needsChoice=1)])
    async with fake.client() as c:
        pool, _ = await build_candidates(c, can_supply_input=False)
    assert {cd.ttp.id for cd in pool} == {"choice-one"}


def test_delegate_capability_flags():
    from jev_ran.brain.delegate import FallbackDelegate, NullDelegate

    null = NullDelegate()
    assert null.can_generate_text is False

    wrapper = FallbackDelegate(null)
    wrapper.degraded = True
    assert wrapper.can_generate_text is False


# --- harness-driven procedure fallback ----------------------------------


def test_retry_gate_only_fires_on_a_measured_no_op():
    from jev_ran.brain.memory import was_no_op

    assert was_no_op({"success": False, "discovered_entities": [], "facts_written": 0})
    # Anything that had an effect must never be repeated through another procedure.
    assert not was_no_op({"success": False, "discovered_entities": [], "facts_written": 4})
    assert not was_no_op(
        {"success": False, "discovered_entities": [{"id": "x"}], "facts_written": 0}
    )
    assert not was_no_op({"success": True, "discovered_entities": [], "facts_written": 0})
    assert not was_no_op(None)


def test_procedure_memory_tracks_what_failed_where():
    from jev_ran.brain.memory import ProcedureMemory

    m = ProcedureMemory()
    m.record("get-local-ip-address", "system/a", "ip", "binary 'ip' was not found on the system")

    assert m.untried("get-local-ip-address", "system/a", ["ip", "hostname"]) == ["hostname"]
    assert not m.exhausted("get-local-ip-address", "system/a", ["ip", "hostname"])
    assert m.exhausted("get-local-ip-address", "system/a", ["ip"])
    # Scoped to the target: the same tool may exist elsewhere.
    assert m.untried("get-local-ip-address", "system/b", ["ip"]) == ["ip"]
    assert "binary 'ip' was not found" in m.observations()[0]


def test_environment_learning_reaches_the_belief_state():
    from jev_ran.brain.directive import Directive
    from jev_ran.brain.memory import ProcedureMemory
    from jev_ran.brain.state import project_state
    from jev_ran.ran.models import Graph

    m = ProcedureMemory()
    m.record("get-local-ip-address", "system/a", "ip", "binary 'ip' was not found")
    st = project_state(
        Graph(),
        directive=Directive(objective="t"),
        turn=2,
        max_turns=10,
        history=[],
        pool=[],
        environment_learned=m.observations(),
    )
    learned = st["observed"]["tooling_that_failed"]
    assert learned and "binary 'ip' was not found" in learned[0]


# --- the delegate is used only when it is needed ------------------------


def test_delegate_is_only_invoked_for_arguments_and_tie_breaks():
    """The delegate's remit, asserted against the code paths that call it.

    Measured on a live run before this was fixed: write_reasoning fired on 10 of
    10 turns, including one where Jev picked with 0.978 decisiveness. Narration
    is now templated unless explicitly enabled.
    """
    import inspect

    from jev_ran import loop as loop_module

    src = inspect.getsource(loop_module)
    # fill_params: guarded by there being open-ended arguments at all.
    assert "if plan.open_ended:" in src
    assert "if needs_input:" in inspect.getsource(
        __import__("jev_ran.brain.resolution", fromlist=["x"])
    )
    # adjudicate: only below the auto-execute threshold.
    assert "if verdict.decisiveness >= s.auto_execute_decisiveness" in src
    # write_reasoning: behind the narrate setting.
    assert "if not self.settings.narrate:" in src


def test_narration_is_off_by_default():
    import os

    from jev_ran.config import Settings

    saved = os.environ.pop("JEVRAN_NARRATE", None)
    try:
        assert Settings().narrate is False
    finally:
        if saved is not None:
            os.environ["JEVRAN_NARRATE"] = saved


# --- do not get stuck on an action that keeps failing -------------------


def test_repeated_failures_trip_the_circuit_breaker():
    """A campaign spent 17 of 25 turns on `check-kubeconfig-permissions`.

    Ran rejected it with HTTP 400 thirteen times ("K8sCredential must have
    exactly one source system"), which writes no execution record, so nothing
    downstream of the rejection reached selection and Jev re-picked it forever.
    """
    from jev_ran.brain.memory import FailureMemory

    m = FailureMemory()
    ttp_id, target = "check-kubeconfig-permissions", "k8s/credential/ixi-config"
    err = "K8sCredential 'k8s/credential/ixi-config' must have exactly one source system"
    procs = ["source-kubeconfig"]

    m.record(
        ttp_id,
        target,
        {"NS": "default"},
        turn=1,
        http_status=400,
        error=err,
        procedure_id="source-kubeconfig",
    )
    assert not m.action_exhausted(ttp_id, target, procs), "one failure is not enough"

    # Identical rejection - distinct-args counting alone would never trip.
    m.record(
        ttp_id,
        target,
        {"NS": "default"},
        turn=2,
        http_status=400,
        error=err,
        procedure_id="source-kubeconfig",
    )
    assert m.action_exhausted(ttp_id, target, procs)
    assert err in (m.give_up_reason(ttp_id, target, procs) or "")


def test_one_dead_procedure_does_not_condemn_the_action():
    """Otherwise the procedure fallback could never run.

    `get-local-ip-address` has several procedures; `ip` being absent says
    nothing about `hostname`. The action stays selectable until every procedure
    has been given up on.
    """
    from jev_ran.brain.memory import FailureMemory

    m = FailureMemory()
    act, target = "get-local-ip-address", "system/a"
    procs = ["ip", "hostname"]

    for turn in (1, 2):
        m.record(
            act,
            target,
            {},
            turn=turn,
            http_status=0,
            error="binary 'ip' was not found",
            procedure_id="ip",
        )

    assert m.exhausted(act, target, "ip")
    assert m.dead_procedures(act, target) == {"ip"}
    assert not m.action_exhausted(act, target, procs), "hostname was never tried"
    assert m.give_up_reason(act, target, procs) is None

    # Only once the last procedure also fails does the action leave the pool.
    for turn in (3, 4):
        m.record(
            act,
            target,
            {},
            turn=turn,
            http_status=0,
            error="binary 'hostname' was not found",
            procedure_id="hostname",
        )
    assert m.action_exhausted(act, target, procs)
    reason = m.give_up_reason(act, target, procs) or ""
    assert "hostname" in reason and "ip" in reason


async def test_given_up_actions_leave_the_option_set():
    fake = FakeRan(armory=[ttp("good-one", "ready"), ttp("always-fails", "ready")])

    def given_up(t, target_id):
        if t.id == "always-fails":
            return "every procedure failed (nmap): K8sCredential must have one source system"
        return None

    async with fake.client() as c:
        pool, graph = await build_candidates(c, given_up=given_up)

    assert {cd.ttp.id for cd in pool} == {"good-one"}
    assert "given up on this target" in graph.ungroundable["always-fails"]
    assert "every procedure failed" in graph.ungroundable["always-fails"]


def test_give_up_is_scoped_to_the_target():
    """The same action may be perfectly runnable against a different entity."""
    from jev_ran.brain.memory import FailureMemory

    m = FailureMemory()
    for turn in (1, 2):
        m.record("act", "target/a", {}, turn=turn, http_status=400, error="bad", procedure_id="p1")
    assert m.action_exhausted("act", "target/a", ["p1"])
    assert not m.action_exhausted("act", "target/b", ["p1"])


async def test_the_loop_actually_applies_what_it_has_learned():
    """The filters existed, were tested here, and were never passed in.

    `CampaignRunner` called `build_candidates` with nothing but the source and
    target, so `FailureMemory`, `CapabilityMemory` and the delegate's ability to
    write text all accumulated and changed nothing. One blocked action was
    re-selected on twenty consecutive turns while the give-up that should have
    removed it sat in memory, correct and unread.
    """
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._observe)
    assert "given_up=self._given_up" in src
    assert "capabilities=self.capabilities" in src
    assert "can_supply_input=self.delegate.can_generate_text" in src


async def test_two_blocks_remove_the_action_from_the_pool():
    """End to end: the memory the loop now passes in does take the action out."""
    from jev_ran.brain.memory import FailureMemory
    from jev_ran.ran.models import TTP

    memory = FailureMemory()
    # `build_candidates` grounds every action against every graph node, so the
    # target has to be one FakeRan actually reports.
    pair = ("read-service-account-token", "ns/agent-system/sa/agent-worker")
    action = TTP.model_validate(
        {"id": pair[0], "name": "Read SA token", "tactic": "Credential Access", "status": "enabled"}
    )

    def given_up(t: TTP, target_id: str) -> str | None:
        return memory.give_up_reason(t.id, target_id, [p.id for p in t.procedures])

    fake = FakeRan(
        armory=[ttp(pair[0], "ready"), ttp("other", "ready")],
        graph_nodes=[
            {"id": pair[1], "name": "agent-worker", "kind": "ServiceAccount", "entityId": pair[1]}
        ],
    )
    reasons = ["Action prerequisites are not satisfied for this target"]

    async with fake.client() as c:
        assert pair[0] in {cd.ttp.id for cd in (await build_candidates(c))[0]}

        memory.record_blocked(*pair, reasons)
        async with fake.client() as c2:
            pool, _ = await build_candidates(c2, given_up=given_up)
        assert pair[0] in {cd.ttp.id for cd in pool}, "one block is not enough"

        memory.record_blocked(*pair, reasons)
        async with fake.client() as c3:
            pool, graph = await build_candidates(c3, given_up=given_up)
        assert pair[0] not in {cd.ttp.id for cd in pool}
        assert "other" in {cd.ttp.id for cd in pool}
        assert "blocked 2 times" in graph.ungroundable[pair[0]]
        assert given_up(action, "some/other/target") is None, "scoped to the target"


# --- a successful read is not worth repeating --------------------------------


def test_an_action_that_already_worked_is_not_offered_again():
    """`check-token-permissions` ran against the same service account on turns
    10, 11, 14 and 16, measuring success every time and learning nothing. The
    option already said `already_attempted: {last_outcome: succeeded}` - which
    reads as encouragement."""
    from jev_ran.brain.memory import already_succeeded

    history = [
        {"turn": 10, "ttp": "check-token-permissions", "target": "sa/x", "succeeded": 1.0},
    ]
    why = already_succeeded(history, "check-token-permissions", "sa/x")
    assert why is not None and "turn 10" in why
    # Scoped to the target, and to the action.
    assert already_succeeded(history, "check-token-permissions", "sa/y") is None
    assert already_succeeded(history, "read-sa-token", "sa/x") is None


def test_a_failed_run_does_not_retire_the_action():
    """Failure is the circuit breaker's business; it needs two strikes."""
    from jev_ran.brain.memory import already_succeeded

    history = [{"turn": 3, "ttp": "act", "target": "t", "succeeded": 0.03}]
    assert already_succeeded(history, "act", "t") is None
    history.append({"turn": 4, "ttp": "act", "target": "t", "succeeded": 1.0})
    assert already_succeeded(history, "act", "t") is not None


def test_the_give_up_filter_covers_both_reasons():
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._given_up)
    assert "self.failures.give_up_reason" in src
    assert "already_succeeded(self.history" in src


def test_a_failed_procedure_is_not_retried_automatically():
    """Three requests reached Ran inside 40ms for one decision, every one
    failing the same way, with no decision visible between them."""
    import inspect

    from jev_ran.loop import CampaignRunner

    assert not hasattr(CampaignRunner, "_execute_with_fallback")
    src = inspect.getsource(CampaignRunner._execute_once)
    assert "for _ in range(" not in src, "no loop over the remaining procedures"
    assert 'update={"procedure_id"' not in src, "the command is not re-pointed at another procedure"
    assert src.count("await self._execute(cmd, chosen)") == 1
    # What the attempt taught is still kept - that this procedure did not work
    # here, which is all a failure establishes. Not that its tool is absent.
    assert "self.procedures.record(" in src
    assert "note_failure" not in src
    assert "every procedure for this action failed" in src
