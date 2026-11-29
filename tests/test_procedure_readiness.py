"""Ran reports per-procedure tool readiness; the harness used to infer it.

The published vocabulary is explicit: "Tool readiness is target-aware and is
reported through `actionState.procedures`; clients should use each procedure's
`requiredTool` and status instead of deriving readiness from the binary map.
Unknown tool availability remains runnable."

Deriving it was what this harness did - the only option before the field
existed, and wrong once it did.
"""

from __future__ import annotations

import asyncio

from jev_ran.brain.capabilities import CapabilityMemory
from jev_ran.brain.memory import FailureMemory, ProcedureMemory
from jev_ran.brain.state import Candidate
from jev_ran.loop import CampaignRunner
from jev_ran.ran.models import TTP


def installer(procedures: list[dict] | None = None) -> TTP:
    return TTP.model_validate(
        {
            "id": "install-package",
            "name": "Install Package",
            "status": "enabled",
            "procedures": [
                {"id": "ubuntu", "command": "apt-get install", "tool": "apt-get"},
                {"id": "alpine", "command": "apk add", "tool": "apk"},
            ],
            **(
                {"actionState": {"status": "ready", "procedures": procedures}} if procedures else {}
            ),
        }
    )


def runner() -> CampaignRunner:
    r = CampaignRunner.__new__(CampaignRunner)
    r.procedures, r.failures = ProcedureMemory(), FailureMemory()
    r.capabilities = CapabilityMemory()
    r.journal = type("J", (), {"write": lambda *a, **k: None, "turn": 1})()
    return r


def pick(ttp: TTP, r: CampaignRunner) -> str | None:
    return asyncio.run(r._pick_procedure(Candidate(ttp=ttp, target=None, target_id="pod/w"), {}))


def test_rans_verdict_decides_which_procedure_runs():
    ttp = installer(
        [
            {"procedureId": "ubuntu", "status": "ready", "requiredTool": "apt-get"},
            {
                "procedureId": "alpine",
                "status": "unavailable",
                "requiredTool": "apk",
                "reason": "required tool 'apk' is known to be absent from the execution system",
            },
        ]
    )
    assert ttp.action_state is not None
    assert ttp.action_state.unavailable_procedures() == {
        "alpine": "required tool 'apk' is known to be absent from the execution system"
    }
    assert pick(ttp, runner()) == "ubuntu"


def test_unknown_availability_stays_runnable():
    """Never having probed for a tool is not evidence that it is absent."""
    ttp = installer(
        [
            {"procedureId": "ubuntu", "status": "unknown", "requiredTool": "apt-get"},
            {"procedureId": "alpine", "status": "unavailable", "requiredTool": "apk"},
        ]
    )
    assert ttp.action_state is not None
    assert list(ttp.action_state.unavailable_procedures()) == ["alpine"]
    assert pick(ttp, runner()) == "ubuntu"


def test_rans_verdict_beats_the_harness_inference():
    """Ran says apk is fine; our binary map disagrees. Ran is target-aware."""
    ttp = installer(
        [
            {"procedureId": "ubuntu", "status": "unavailable", "requiredTool": "apt-get"},
            {"procedureId": "alpine", "status": "ready", "requiredTool": "apk"},
        ]
    )
    r = runner()
    r.capabilities.record_missing("pod/w", "apk", "stale belief")
    assert pick(ttp, r) == "alpine"


def test_the_binary_map_is_still_used_when_ran_reports_nothing():
    """Older builds send no `actionState.procedures`; the inference is then the
    only thing there is."""
    r = runner()
    r.capabilities.record_missing("pod/w", "apk", "not found")
    assert pick(installer(), r) == "ubuntu"


def test_nothing_runnable_leaves_the_set_alone_rather_than_emptying_it():
    """A turn with no procedure to choose from is worse than one that tries."""
    import inspect

    ttp = installer(
        [
            {"procedureId": "ubuntu", "status": "unavailable", "requiredTool": "apt-get"},
            {"procedureId": "alpine", "status": "unavailable", "requiredTool": "apk"},
        ]
    )
    assert ttp.action_state is not None
    assert len(ttp.action_state.unavailable_procedures()) == 2

    # The filter only narrows when something survives it.
    src = inspect.getsource(CampaignRunner._pick_procedure)
    assert "if runnable and len(runnable) < len(procs):" in src


# --- action availability follows from procedure readiness --------------------


def state_with(procedures: list[dict]) -> TTP:
    return TTP.model_validate(
        {
            "id": "nmap-host-scan",
            "name": "Scan",
            "tactic": "Discovery",
            "status": "enabled",
            "procedures": [
                {"id": "nmap", "command": "nmap", "tool": "nmap"},
                {"id": "ip", "command": "ip", "tool": "ip"},
            ],
            "actionState": {"status": "ready", "procedures": procedures},
        }
    )


def test_ready_and_unknown_are_both_runnable():
    """Ran: "Both `ready` and `unknown` procedures are runnable. Only
    `unavailable`, which means explicit absence is known, excludes a procedure."
    """
    ttp = state_with(
        [
            {"procedureId": "nmap", "status": "unknown", "requiredTool": "nmap"},
            {"procedureId": "ip", "status": "unavailable", "requiredTool": "ip"},
        ]
    )
    assert ttp.action_state is not None
    assert ttp.action_state.any_procedure_runnable
    assert list(ttp.action_state.unavailable_procedures()) == ["ip"]


def test_an_action_survives_while_any_procedure_is_ready_or_unknown():
    for surviving in ("ready", "unknown"):
        ttp = state_with(
            [
                {"procedureId": "nmap", "status": surviving, "requiredTool": "nmap"},
                {"procedureId": "ip", "status": "unavailable", "requiredTool": "ip"},
            ]
        )
        assert ttp.action_state is not None and ttp.action_state.any_procedure_runnable, surviving


def test_an_action_is_only_excluded_when_every_procedure_is_unavailable():
    ttp = state_with(
        [
            {"procedureId": "nmap", "status": "unavailable", "requiredTool": "nmap"},
            {"procedureId": "ip", "status": "unavailable", "requiredTool": "ip"},
        ]
    )
    assert ttp.action_state is not None
    assert not ttp.action_state.any_procedure_runnable


async def test_rans_readiness_overrides_a_stale_binary_map():
    """The harness's map is a belief and can be wrong; vetoing an action Ran
    says is runnable is strictly worse than letting it try."""
    import json

    from tests.test_action_resolution import FakeRan

    from jev_ran.brain.state import build_candidates

    ttp = state_with(
        [
            {"procedureId": "nmap", "status": "unknown", "requiredTool": "nmap"},
            {"procedureId": "ip", "status": "unavailable", "requiredTool": "ip"},
        ]
    )
    fake = FakeRan(
        armory=[json.loads(ttp.model_dump_json(by_alias=True))],
        graph_nodes=[{"id": "pod/w", "name": "w", "kind": "Pod", "entityId": "pod/w"}],
    )
    cap = CapabilityMemory()
    cap.record_missing("pod/w", "nmap", "stale belief")

    async with fake.client() as client:
        pool, graph = await build_candidates(client, capabilities=cap)
    assert {c.key for c in pool} == {"nmap-host-scan->pod/w"}, "Ran said a procedure is runnable"


async def test_the_binary_map_still_decides_when_ran_reports_nothing():
    import json

    from tests.test_action_resolution import FakeRan

    from jev_ran.brain.state import build_candidates

    bare = TTP.model_validate(
        {
            "id": "nmap-host-scan",
            "name": "Scan",
            "tactic": "Discovery",
            "status": "enabled",
            "requires": {"sys.has-binary": "nmap"},
            "procedures": [{"id": "nmap", "command": "nmap", "tool": "nmap"}],
        }
    )
    fake = FakeRan(
        armory=[json.loads(bare.model_dump_json(by_alias=True))],
        target_aware=False,
        graph_nodes=[{"id": "pod/w", "name": "w", "kind": "Pod", "entityId": "pod/w"}],
    )
    cap = CapabilityMemory()
    cap.record_missing("pod/w", "nmap", "not found")

    async with fake.client() as client:
        pool, graph = await build_candidates(client, capabilities=cap)
    assert pool == []
    assert "not installed" in graph.ungroundable["nmap-host-scan"]


# --- what to install comes from Ran, not from belief --------------------------


async def test_what_is_blocking_comes_from_rans_per_procedure_verdict():
    """The harness inferred it from failures and its own binary map, and got it
    wrong repeatedly - `cat`, `ps`, `apk`, and ten installs of `curl`. Ran
    evaluates tool readiness per target and publishes it."""
    import json

    from tests.test_action_resolution import FakeRan

    from jev_ran.brain.capabilities import CapabilityMemory
    from jev_ran.brain.state import build_candidates

    scanner = TTP.model_validate(
        {
            "id": "nmap-host-scan",
            "name": "Scan",
            "tactic": "Discovery",
            "status": "enabled",
            "procedures": [{"id": "nmap", "command": "nmap", "tool": "nmap"}],
            "actionState": {
                "status": "blocked",
                "procedures": [
                    {
                        "procedureId": "nmap",
                        "status": "unavailable",
                        "requiredTool": "nmap",
                        "reason": "required tool 'nmap' is known to be absent",
                    }
                ],
            },
        }
    )
    installer = TTP.model_validate(
        {
            "id": "install-package",
            "name": "Install",
            "tactic": "Execution",
            "status": "enabled",
            "params": [{"name": "PKG", "type": "string", "required": True}],
            "effects": ["sys.has-binary(${PKG})"],
            "procedures": [{"id": "apt", "command": "apt-get install", "tool": "apt-get"}],
            "actionState": {
                "status": "ready",
                "procedures": [
                    {"procedureId": "apt", "status": "ready", "requiredTool": "apt-get"}
                ],
            },
        }
    )
    fake = FakeRan(
        armory=[json.loads(t.model_dump_json(by_alias=True)) for t in (scanner, installer)],
        graph_nodes=[{"id": "pod/w", "name": "w", "kind": "Pod", "entityId": "pod/w"}],
    )

    # The capability memory knows nothing at all - Ran alone drives this.
    async with fake.client() as c:
        pool, _ = await build_candidates(c, capabilities=CapabilityMemory())

    got = next(x for x in pool if x.ttp.id == "install-package")
    assert got.install_for == "nmap", "from Ran's requiredTool, not from a failure we saw"
    assert got.unblocks == {"nmap": ["nmap-host-scan"]}


async def test_an_alternative_ran_marks_unavailable_does_not_become_a_job():
    """An action Ran still calls runnable is not blocked, so its absent
    alternative is not something to install - the `apk`/`busybox` case."""
    import json

    from tests.test_action_resolution import FakeRan

    from jev_ran.brain.capabilities import CapabilityMemory
    from jev_ran.brain.state import build_candidates

    installer = TTP.model_validate(
        {
            "id": "install-package",
            "name": "Install",
            "tactic": "Execution",
            "status": "enabled",
            "params": [{"name": "PKG", "type": "string", "required": True}],
            "effects": ["sys.has-binary(${PKG})"],
            "procedures": [
                {"id": "ubuntu", "command": "apt-get", "tool": "apt-get"},
                {"id": "alpine", "command": "apk", "tool": "apk"},
            ],
            "actionState": {
                "status": "ready",
                "procedures": [
                    {"procedureId": "ubuntu", "status": "ready", "requiredTool": "apt-get"},
                    {"procedureId": "alpine", "status": "unavailable", "requiredTool": "apk"},
                ],
            },
        }
    )
    fake = FakeRan(
        armory=[json.loads(installer.model_dump_json(by_alias=True))],
        graph_nodes=[{"id": "pod/w", "name": "w", "kind": "Pod", "entityId": "pod/w"}],
    )
    async with fake.client() as c:
        pool, graph = await build_candidates(c, capabilities=CapabilityMemory())

    assert "install-package" not in {x.ttp.id for x in pool}
    assert "nothing is waiting" in graph.ungroundable["install-package"]


async def test_a_procedure_ran_has_seen_work_beats_one_it_has_not_probed():
    """`ready` and `unknown` are equally permitted, so both reached Jev and it
    chose between them blind - picking `apk` on a Debian pod, which returned
    `sh: 76: apk: not found`. Ran had already observed `apt` on that target."""
    from jev_ran.ran.models import ActionState

    state = ActionState.model_validate(
        {
            "status": "ready",
            "procedures": [
                {"procedureId": "ubuntu", "status": "ready", "requiredTool": "apt-get"},
                {"procedureId": "alpine", "status": "unknown", "requiredTool": "apk"},
                {"procedureId": "rhel", "status": "unavailable", "requiredTool": "dnf"},
            ],
        }
    )
    assert state.proven_procedures() == {"ubuntu"}
    # The unknown one is still *permitted* - that distinction is Ran's, and the
    # harness does not narrow the action away over it.
    assert state.any_procedure_runnable
    assert set(state.unavailable_procedures()) == {"rhel"}


async def test_with_nothing_proven_the_choice_is_unchanged():
    """A preference, not a filter. Every procedure unprobed is the common case -
    84% of procedure states in the live environment - and it must still offer
    all of them rather than narrowing to none."""
    from jev_ran.ran.models import ActionState

    state = ActionState.model_validate(
        {
            "status": "ready",
            "procedures": [
                {"procedureId": "ubuntu", "status": "unknown", "requiredTool": "apt-get"},
                {"procedureId": "alpine", "status": "unknown", "requiredTool": "apk"},
            ],
        }
    )
    assert state.proven_procedures() == set()
    assert state.any_procedure_runnable
