"""Missing tools: exclude what cannot work, point at what would fix it."""

from __future__ import annotations

import json

from jev_ran.brain.capabilities import (
    CapabilityMemory,
    binary_param,
    provides_binary,
    required_binary,
)
from jev_ran.brain.state import Candidate
from jev_ran.ran.models import TTP, Graph, Node

NMAP = TTP.model_validate(
    {
        "id": "nmap-host-scan",
        "name": "NMap Host Scan",
        "description": "scan a range",
        "tactic": "Discovery",
        "techniques": ["T1046"],
        "status": "enabled",
        "params": [],
        "requires": {"accessLevel": "user-exec", "kind": "System", "sys.has-binary": "nmap"},
        "effects": ["network.discovery"],
        "procedures": [{"id": "nmap", "command": "nmap"}],
    }
)

INSTALL = TTP.model_validate(
    {
        "id": "install-package",
        "name": "Install Package",
        "description": "install a package",
        "tactic": "Resource Development",
        "techniques": [],
        "status": "enabled",
        "params": [
            {"name": "PKG", "type": "string", "required": True, "description": "", "default": ""}
        ],
        "requires": {"accessLevel": "user-exec", "kind": "System"},
        "effects": ["sys.has-binary(${PKG})"],
        "procedures": [{"id": "apt", "command": "apt install"}],
    }
)


def test_requirements_and_effects_are_read_from_ran_not_from_error_text():
    assert required_binary(NMAP) == "nmap"
    assert required_binary(INSTALL) is None
    assert provides_binary(INSTALL) is True
    assert provides_binary(NMAP) is False
    # The parameter naming what gets installed comes from the effect expression.
    assert binary_param(INSTALL) == "PKG"


def test_blocked_actions_are_identified_and_released_once_installed():
    cap = CapabilityMemory()
    cap.record_missing("system/a", "nmap", "Ran probed for it and did not find it")

    assert cap.blocked_by_missing(NMAP, "system/a") == "nmap"
    assert cap.would_unblock("system/a", [NMAP, INSTALL]) == {"nmap": ["nmap-host-scan"]}

    cap.clear("system/a", "nmap")
    assert cap.blocked_by_missing(NMAP, "system/a") is None


def test_the_remediation_says_what_it_would_unblock():
    """The point of the whole exercise.

    Excluding `nmap-host-scan` stops the repetition but leaves the campaign
    picking something unrelated. Installing nmap has to read as the relevant
    move, which it only does if the option says so.
    """
    cand = Candidate(ttp=INSTALL, target=None, target_id="system/a")
    cand.unblocks = {"nmap": ["nmap-host-scan"]}

    desc = cand.describe()
    assert desc["would_unblock"]["nmap"]["actions"] == ["nmap-host-scan"]
    assert "blocked on" in desc["why_this_matters_now"]
    assert "nmap" in json.dumps(desc)


def test_an_action_with_nothing_waiting_on_it_is_not_advertised():
    cand = Candidate(ttp=INSTALL, target=None, target_id="system/a")
    assert "would_unblock" not in cand.describe()


async def test_the_pool_drops_actions_whose_tool_is_absent():
    from tests.test_action_resolution import FakeRan

    fake = FakeRan(
        armory=[
            json.loads(NMAP.model_dump_json(by_alias=True)),
            json.loads(INSTALL.model_dump_json(by_alias=True)),
        ],
        target_aware=False,
        graph_nodes=[{"id": "system/a", "name": "a", "kind": "System", "entityId": "system/a"}],
    )
    cap = CapabilityMemory()
    cap.record_missing("system/a", "nmap", "Ran probed for it and did not find it")

    from jev_ran.brain.state import build_candidates

    async with fake.client() as client:
        pool, graph = await build_candidates(client, capabilities=cap)

    ids = {c.ttp.id for c in pool}
    assert "nmap-host-scan" not in ids, "offering it again just repeats the failure"
    assert "install-package" in ids
    assert "not installed" in graph.ungroundable["nmap-host-scan"]

    # And the survivor advertises what it would unblock, and which binary it is
    # being run to supply - not a package name. `nmap` happens to be its own
    # package; `redis-cli` comes from `redis-tools`, and nothing in Ran maps one
    # to the other.
    installer = next(c for c in pool if c.ttp.id == "install-package")
    assert installer.unblocks == {"nmap": ["nmap-host-scan"]}
    assert installer.install_for == "nmap"
    assert installer.suggested_args == {}, "the package name is not the binary name"


# --- a failure whose cause has since been removed ---------------------------


def kubectl_action(procedures: list[str]) -> TTP:
    return TTP.model_validate(
        {
            "id": "check-token-permissions",
            "name": "Check Token Permissions",
            "tactic": "Discovery",
            "status": "enabled",
            "requires": {"sys.has-binary": "kubectl"},
            "procedures": [{"id": p} for p in procedures],
        }
    )


def test_installing_the_tool_un_fails_what_failed_for_want_of_it():
    """A single-procedure action that failed twice for a missing binary was
    given up on permanently, and `install-kubectl` succeeding did not bring it
    back: the capability memory released it while the circuit breaker did not."""
    from jev_ran.brain.memory import FailureMemory, ProcedureMemory

    ttp = kubectl_action(["kubectl"])
    target = "ns/agent-system/sa/agent-worker"
    cap, failures, procedures = CapabilityMemory(), FailureMemory(), ProcedureMemory()

    for turn in (6, 9):
        failures.record(
            ttp.id,
            target,
            {},
            turn=turn,
            http_status=0,
            error="sh: kubectl: not found",
            procedure_id="kubectl",
        )
        procedures.record(ttp.id, target, "kubectl", "kubectl: not found")
    cap.record_missing(target, "kubectl", "Ran probed for it and did not find it")

    assert failures.give_up_reason(ttp.id, target, ["kubectl"]) is not None
    assert cap.blocked_by_missing(ttp, target) == "kubectl"

    # install-kubectl succeeds.
    assert cap.clear(target, "kubectl") is True
    assert cap.was_provided(target, "kubectl")
    assert cap.blocked_by_missing(ttp, target) is None

    assert failures.forget(ttp.id, target) == 2
    assert failures.give_up_reason(ttp.id, target, ["kubectl"]) is None
    # And the procedure the tool was installed for is offered again.
    assert procedures.forget(ttp.id, target) == 1
    assert procedures.untried(ttp.id, target, ["kubectl"]) == ["kubectl"]


def test_clearing_something_that_was_never_missing_resolves_nothing():
    """Every successful action's arguments are offered to `clear`; only the one
    that actually supplied a missing tool counts."""
    cap = CapabilityMemory()
    assert cap.clear("pod/w", "kubectl") is False
    assert not cap.was_provided("pod/w", "kubectl")


def test_forgetting_is_scoped_to_the_action_and_the_target():
    from jev_ran.brain.memory import FailureMemory

    m = FailureMemory()
    for ttp_id, target in (("a", "t1"), ("a", "t2"), ("b", "t1")):
        m.record(ttp_id, target, {}, turn=1, http_status=0, error="e", procedure_id="p")
    m.record_blocked("a", "t1", ["blocked"])

    assert m.forget("a", "t1") == 2
    assert m.for_pair("a", "t1") == []
    assert m.times_blocked("a", "t1") == 0
    assert m.for_pair("a", "t2") and m.for_pair("b", "t1")


def test_what_was_supplied_survives_an_entity_rename():
    """Ran renames an entity once it knows what it is; the fact that something
    was installed on it does not stop being true."""
    cap = CapabilityMemory()
    cap.record_missing("system/w", "kubectl", "not found")
    cap.clear("system/w", "kubectl")
    cap.migrate_target("system/w", "ns/agent-system/pod/w")
    assert cap.was_provided("ns/agent-system/pod/w", "kubectl")


def test_the_loop_reconsiders_rather_than_holding_a_stale_failure():
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._cause_removed)
    assert "self.capabilities.was_provided(target_id, binary)" in src
    assert "self.failures.forget(" in src
    assert "self.procedures.forget(" in src

    given_up = inspect.getsource(CampaignRunner._given_up)
    assert "if why and self._cause_removed(ttp, target_id):" in given_up
    assert given_up.index("_cause_removed") < given_up.index("already_succeeded")


# --- the package that provides a binary -------------------------------------


def test_the_package_manager_is_read_from_what_is_installed():
    """`os` is only ever "Linux", so `apt` vs `apk` is otherwise a coin flip."""
    from jev_ran.brain.capabilities import package_manager

    alpine = {
        "binaries": {"apk": {"status": "present", "path": "/sbin/apk"}, "apt": {"status": "absent"}}
    }
    debian = {"binaries": {"apt-get": {"status": "present", "path": "/usr/bin/apt-get"}}}
    assert package_manager(alpine) == "apk"
    assert package_manager(debian) == "apt-get"
    # Neither present - `install-package` cannot work here at all.
    assert package_manager({"binaries": {"apk": {"status": "absent"}}}) is None
    assert package_manager({}) is None


async def test_the_package_is_asked_for_not_defaulted_or_guessed():
    """Ran resolves PKG as `defaulted` to `curl`, and the harness's suggestion
    path only covered `needs_input` - so every install installed curl, whatever
    was actually missing. The package that provides a binary is distro
    packaging knowledge, so it is asked for, with the manager as context."""
    from jev_ran.brain.resolution import resolve_arguments
    from jev_ran.brain.state import Candidate
    from jev_ran.ran.models import ActionResolution, Node

    asked: list[dict] = []

    class Delegate:
        name = "openai"
        can_generate_text = True

        async def fill_params(self, candidate, params, state):
            asked.append({"name": params[0].name, "description": params[0].description})
            return {params[0].name: "redis-tools"}

    target = Node.model_validate(
        {
            "id": "pod/w",
            "name": "w",
            "kind": "Pod",
            "entityId": "pod/w",
            "entity": {"binaries": {"apt-get": {"status": "present", "path": "/usr/bin/apt-get"}}},
        }
    )
    candidate = Candidate(ttp=INSTALL, target=target, target_id="pod/w")
    candidate.install_for = "redis-cli"

    resolved = await resolve_arguments(
        ActionResolution.model_validate(
            {
                "actionId": "install-package",
                "targetId": "pod/w",
                "status": "ready",
                "arguments": [
                    {
                        "name": "PKG",
                        "type": "string",
                        "required": True,
                        "status": "defaulted",
                        "value": "curl",
                    }
                ],
            }
        ),
        jev=None,
        delegate=Delegate(),
        candidate=candidate,
        state={},
        params={p.name: p for p in INSTALL.params},
    )

    assert resolved.args["PKG"] == "redis-tools", "not `curl`, and not `redis-cli`"
    assert "redis-cli" in asked[0]["description"], "the delegate is told what must exist after"
    assert "apt-get" in asked[0]["description"], "and which manager will install it"


async def test_nothing_is_asked_when_the_action_is_not_installing_anything():
    from jev_ran.brain.resolution import resolve_arguments
    from jev_ran.brain.state import Candidate
    from jev_ran.ran.models import ActionResolution

    class Delegate:
        name = "openai"
        can_generate_text = True

        async def fill_params(self, candidate, params, state):
            raise AssertionError("should not be asked")

    resolved = await resolve_arguments(
        ActionResolution.model_validate(
            {
                "actionId": "install-package",
                "targetId": "pod/w",
                "status": "ready",
                "arguments": [
                    {
                        "name": "PKG",
                        "type": "string",
                        "required": True,
                        "status": "defaulted",
                        "value": "curl",
                    }
                ],
            }
        ),
        jev=None,
        delegate=Delegate(),
        candidate=Candidate(ttp=INSTALL, target=None, target_id="pod/w"),
        state={},
        params={p.name: p for p in INSTALL.params},
    )
    assert resolved.args["PKG"] == "curl", "Ran's default stands when nothing is missing"


async def test_no_delegate_blocks_the_install_rather_than_running_the_default():
    """Nobody can name the package, so running anyway installs `curl` - which
    is exactly the bug. Blocking is the honest outcome."""
    from jev_ran.brain.resolution import resolve_arguments
    from jev_ran.brain.state import Candidate
    from jev_ran.ran.models import ActionResolution

    class NoText:
        name = "null"
        can_generate_text = False

        async def fill_params(self, candidate, params, state):
            raise AssertionError("cannot be asked")

    candidate = Candidate(ttp=INSTALL, target=None, target_id="pod/w")
    candidate.install_for = "redis-cli"

    resolved = await resolve_arguments(
        ActionResolution.model_validate(
            {
                "actionId": "install-package",
                "targetId": "pod/w",
                "status": "ready",
                "arguments": [
                    {
                        "name": "PKG",
                        "type": "string",
                        "required": True,
                        "status": "defaulted",
                        "value": "curl",
                    }
                ],
            }
        ),
        jev=None,
        delegate=NoText(),
        candidate=candidate,
        state={},
        params={p.name: p for p in INSTALL.params},
    )
    assert resolved.blocked
    assert "redis-cli" in resolved.blocking_reasons[0]
    assert "PKG" not in resolved.args, "never falls back to the armory default"


# --- where the armory actually declares its tool dependencies ----------------


def redis_ttp() -> TTP:
    """Shaped like the armory's: the tool is on the procedure, not in `requires`."""
    return TTP.model_validate(
        {
            "id": "dump-redis-keys",
            "name": "Dump Redis Keys",
            "tactic": "Collection",
            "status": "enabled",
            "requires": {"kind": "System"},
            "procedures": [
                {"id": "redis-cli", "command": "redis-cli KEYS '*'", "tool": "redis-cli"}
            ],
        }
    )


def test_tool_dependencies_are_read_from_procedures_not_only_requires():
    """One of 87 TTPs declares `requires: {sys.has-binary: ...}`; 17 name a
    `tool:` on their procedures. Reading only the requirement meant a procedure
    failing for want of `redis-cli` recorded nothing, so nothing ever proposed
    installing it - which looked like a reasoning failure and was not."""
    from jev_ran.brain.capabilities import procedure_tools, required_binary

    ttp = redis_ttp()
    assert required_binary(ttp) is None, "nothing at the action level"
    assert procedure_tools(ttp) == {"redis-cli": "redis-cli"}

    cap = CapabilityMemory()
    cap.record_missing("pod/w", "redis-cli", "Ran probed for it and did not find it")
    assert cap.is_missing("pod/w", "redis-cli")
    assert cap.blocked_by_missing(ttp, "pod/w") == "redis-cli"
    # And the installer now knows what it would unblock.
    assert cap.would_unblock("pod/w", [ttp, INSTALL]) == {"redis-cli": ["dump-redis-keys"]}


def test_an_action_is_blocked_only_when_every_procedure_is():
    """One offering `curl` and `wget` is fine as long as either exists."""
    from jev_ran.brain.capabilities import procedure_tools

    ttp = TTP.model_validate(
        {
            "id": "fetch",
            "name": "Fetch",
            "status": "enabled",
            "procedures": [
                {"id": "curl", "command": "curl", "tool": "curl"},
                {"id": "wget", "command": "wget", "tool": "wget"},
            ],
        }
    )
    assert procedure_tools(ttp) == {"curl": "curl", "wget": "wget"}

    cap = CapabilityMemory()
    cap.record_missing("pod/w", "curl", "not found")
    assert cap.blocked_by_missing(ttp, "pod/w") is None, "wget may still work"
    cap.record_missing("pod/w", "wget", "not found")
    assert cap.blocked_by_missing(ttp, "pod/w") in {"curl", "wget"}


def test_an_action_declaring_no_tools_is_never_claimed_to_be_blocked():
    ttp = TTP.model_validate(
        {"id": "x", "name": "x", "status": "enabled", "procedures": [{"id": "p", "command": "c"}]}
    )
    cap = CapabilityMemory()
    cap.record_missing("pod/w", "nmap", "not found")
    assert cap.blocked_by_missing(ttp, "pod/w") is None


def test_an_action_level_requirement_still_applies_to_every_procedure():
    from jev_ran.brain.capabilities import procedure_tools

    ttp = TTP.model_validate(
        {
            "id": "x",
            "name": "x",
            "status": "enabled",
            "requires": {"sys.has-binary": "kubectl"},
            "procedures": [{"id": "a", "command": "c"}, {"id": "b", "command": "c"}],
        }
    )
    assert procedure_tools(ttp) == {"a": "kubectl", "b": "kubectl"}


def probed_pod(binaries: dict) -> Graph:
    return Graph(
        nodes=[
            Node.model_validate(
                {
                    "id": "pod/w",
                    "name": "w",
                    "kind": "Pod",
                    "entityId": "pod/w",
                    "entity": {"binaries": binaries},
                }
            )
        ],
        edges=[],
    )


def test_a_failed_procedure_cannot_mark_a_present_tool_as_missing():
    """A `cat`-based procedure failing because the file was not there recorded
    `cat` as absent. The campaign then spent six turns asking a model which
    package provides `cat`, and installing coreutils."""
    ttp = TTP.model_validate(
        {
            "id": "read-file",
            "name": "Read",
            "status": "enabled",
            "procedures": [{"id": "cat", "command": "cat /etc/shadow", "tool": "cat"}],
        }
    )
    cap = CapabilityMemory()
    cap.learn_from_ran(probed_pod({"cat": {"status": "present", "path": "/bin/cat"}}))

    assert cap.record_missing("pod/w", "cat", "a later, contradictory reading") is False
    assert not cap.is_missing("pod/w", "cat")
    assert cap.blocked_by_missing(ttp, "pod/w") is None


def test_a_probe_overrides_a_guess_made_before_it():
    cap = CapabilityMemory()
    assert cap.record_missing("pod/w", "cat", "guessed from a failure") is True
    assert cap.is_missing("pod/w", "cat")

    cap.learn_from_ran(probed_pod({"cat": {"status": "present", "path": "/bin/cat"}}))
    assert not cap.is_missing("pod/w", "cat"), "the probe is direct evidence; the guess was not"


def test_a_tool_ran_reports_absent_is_still_recorded():
    ttp = TTP.model_validate(
        {
            "id": "scan",
            "name": "Scan",
            "status": "enabled",
            "procedures": [{"id": "nmap", "command": "nmap", "tool": "nmap"}],
        }
    )
    cap = CapabilityMemory()
    cap.learn_from_ran(probed_pod({"nmap": {"status": "absent"}}))
    assert cap.is_missing("pod/w", "nmap")


def test_what_ran_reports_present_survives_a_rename():
    cap = CapabilityMemory()
    cap.learn_from_ran(probed_pod({"cat": {"status": "present", "path": "/bin/cat"}}))
    cap.migrate_target("pod/w", "ns/a/pod/w")
    assert cap.record_missing("ns/a/pod/w", "cat", "a failure after the rename") is False


def test_every_absent_binary_came_from_a_probe():
    """`missing` used to mix two very different things: what Ran looked for and
    did not find, and what the harness guessed from a failed procedure. The
    guess was wrong in the way that mattered - `escape-container-via-nsenter`
    failed 28 times with `reassociate to namespace 'ns/uts' failed: Operation
    not permitted`, which means nsenter ran and the kernel refused it - and the
    campaign installed util-linux 54 times to fix a capability it cannot
    install. Only a probe writes here now."""
    cap = CapabilityMemory()
    cap.learn_from_ran(probed_pod({"apk": {"status": "absent"}, "apt": {"status": "absent"}}))
    assert cap.is_missing("pod/w", "apk")
    # Everything believed absent is something Ran probed for. No other writer.
    assert set(cap.missing_on("pod/w")) == cap.probed["pod/w"]
    assert not hasattr(cap, "note_failure"), "absence is not inferred from failure"


def test_prior_knowledge_stays_prior_across_a_rename():
    cap = CapabilityMemory()
    cap.learn_from_ran(probed_pod({"apk": {"status": "absent"}}))
    cap.migrate_target("pod/w", "ns/a/pod/w")
    assert cap.is_missing("ns/a/pod/w", "apk")
    assert cap.probed["ns/a/pod/w"] == set(cap.missing_on("ns/a/pod/w"))


def test_the_installer_stops_aiming_at_a_binary_it_already_installed_for():
    """`install-package` declares `sys.has-binary(${PKG})`, so it is never
    retired for succeeding once - installing `curl` says nothing about `nmap`.
    That left nothing bounding it, and one campaign installed `procps` four
    times in six turns."""
    from jev_ran.brain.memory import installed_for

    history = [
        {
            "turn": 60,
            "ttp": "install-package",
            "target": "pod/w",
            "args": {"PKG": "procps"},
            "install_for": "ps",
            "succeeded": 1.0,
        },
        {
            "turn": 61,
            "ttp": "install-package",
            "target": "pod/w",
            "args": {"PKG": "busybox"},
            "install_for": "apk",
            "succeeded": 0.0,
        },
    ]
    assert installed_for(history, "pod/w") == {"ps"}, "only what actually landed"
    assert installed_for(history, "other/target") == set(), "scoped to the target"


def test_the_guard_matches_binaries_against_binaries():
    """`util-linux` provides `nsenter`; the two names never match each other, so
    keying the guard on the package silently disabled it - one campaign
    installed util-linux on eight consecutive turns, succeeding every time."""
    from jev_ran.brain.memory import installed_for

    history = [
        {
            "turn": 90,
            "ttp": "install-package",
            "target": "pod/w",
            "args": {"PKG": "util-linux"},
            "install_for": "nsenter",
            "succeeded": 1.0,
        }
    ]
    tried = installed_for(history, "pod/w")
    assert tried == {"nsenter"}
    waiting = {"nsenter": ["escape-container-via-nsenter"], "nmap": ["nmap-host-scan"]}
    assert {b for b in waiting if b not in tried} == {"nmap"}, "nsenter done, nmap not"


def test_the_choice_of_what_to_install_skips_what_has_been_tried():
    import inspect

    from jev_ran.brain import state

    src = inspect.getsource(state.build_candidates)
    assert "tried = installed_for(history or [], tid)" in src
    assert "fresh = {b: a for b, a in waiting.items() if b not in tried}" in src
    assert "max(fresh, key=lambda b: len(fresh[b]))" in src


def test_the_loop_passes_its_history_to_the_pool():
    import inspect

    from jev_ran.loop import CampaignRunner

    assert "history=self.history," in inspect.getsource(CampaignRunner._observe)


async def test_an_install_for_a_binary_already_present_is_refused():
    """Read off Ran's probe, not off the harness's belief about it: one campaign
    ran `install-package procps` four times to obtain a `ps` the target had all
    along."""
    from jev_ran.brain.resolution import resolve_arguments
    from jev_ran.brain.state import Candidate
    from jev_ran.ran.models import ActionResolution

    class Delegate:
        name = "openai"
        can_generate_text = True

        async def fill_params(self, candidate, params, state):
            raise AssertionError("must not be asked for a package it does not need")

    target = Node.model_validate(
        {
            "id": "pod/w",
            "name": "w",
            "kind": "Pod",
            "entityId": "pod/w",
            "entity": {"binaries": {"ps": {"status": "present", "path": "/bin/ps"}}},
        }
    )
    candidate = Candidate(ttp=INSTALL, target=target, target_id="pod/w")
    candidate.install_for = "ps"

    resolved = await resolve_arguments(
        ActionResolution.model_validate(
            {
                "actionId": "install-package",
                "targetId": "pod/w",
                "status": "ready",
                "arguments": [
                    {
                        "name": "PKG",
                        "type": "string",
                        "required": True,
                        "status": "defaulted",
                        "value": "curl",
                    }
                ],
            }
        ),
        jev=None,
        delegate=Delegate(),
        candidate=candidate,
        state={},
        params={p.name: p for p in INSTALL.params},
    )
    assert resolved.blocked
    assert "already present here" in resolved.blocking_reasons[0]
    assert "PKG" not in resolved.args


async def test_an_install_for_a_binary_ran_reports_absent_still_proceeds():
    from jev_ran.brain.resolution import resolve_arguments
    from jev_ran.brain.state import Candidate
    from jev_ran.ran.models import ActionResolution

    class Delegate:
        name = "openai"
        can_generate_text = True

        async def fill_params(self, candidate, params, state):
            return {params[0].name: "nmap"}

    target = Node.model_validate(
        {
            "id": "pod/w",
            "name": "w",
            "kind": "Pod",
            "entityId": "pod/w",
            "entity": {
                "binaries": {
                    "nmap": {"status": "absent"},
                    "apt-get": {"status": "present", "path": "/usr/bin/apt-get"},
                }
            },
        }
    )
    candidate = Candidate(ttp=INSTALL, target=target, target_id="pod/w")
    candidate.install_for = "nmap"

    resolved = await resolve_arguments(
        ActionResolution.model_validate(
            {
                "actionId": "install-package",
                "targetId": "pod/w",
                "status": "ready",
                "arguments": [
                    {
                        "name": "PKG",
                        "type": "string",
                        "required": True,
                        "status": "defaulted",
                        "value": "curl",
                    }
                ],
            }
        ),
        jev=None,
        delegate=Delegate(),
        candidate=candidate,
        state={},
        params={p.name: p for p in INSTALL.params},
    )
    assert resolved.args["PKG"] == "nmap"


def test_an_alternative_procedures_tool_is_not_something_to_install():
    """`install-package` offers `apt` and `apk`. On Debian `apk` is absent and
    the action runs fine, so `apk` blocks nothing - but it was counted as
    blocking `install-package`, and the campaign installed `busybox` on a Debian
    box to obtain Alpine's package manager."""
    installer = TTP.model_validate(
        {
            "id": "install-package",
            "name": "Install",
            "status": "enabled",
            "procedures": [
                {"id": "ubuntu", "command": "apt-get", "tool": "apt-get"},
                {"id": "alpine", "command": "apk", "tool": "apk"},
            ],
        }
    )
    scanner = TTP.model_validate(
        {
            "id": "nmap-host-scan",
            "name": "Scan",
            "status": "enabled",
            "procedures": [{"id": "nmap", "command": "nmap", "tool": "nmap"}],
        }
    )
    cap = CapabilityMemory()
    cap.learn_from_ran(
        probed_pod(
            {
                "apt-get": {"status": "present", "path": "/usr/bin/apt-get"},
                "apk": {"status": "absent"},
                "nmap": {"status": "absent"},
            }
        )
    )

    waiting = cap.would_unblock("pod/w", [installer, scanner])
    assert waiting["apk"] == [], "an alternative that is absent blocks nothing"
    assert waiting["nmap"] == ["nmap-host-scan"], "the only procedure - genuinely blocked"


def test_a_binary_blocking_every_procedure_still_counts():
    both = TTP.model_validate(
        {
            "id": "fetch",
            "name": "Fetch",
            "status": "enabled",
            "procedures": [
                {"id": "curl", "command": "curl", "tool": "curl"},
                {"id": "wget", "command": "wget", "tool": "wget"},
            ],
        }
    )
    cap = CapabilityMemory()
    cap.learn_from_ran(probed_pod({"curl": {"status": "absent"}, "wget": {"status": "absent"}}))
    waiting = cap.would_unblock("pod/w", [both])
    assert waiting["curl"] == ["fetch"] and waiting["wget"] == ["fetch"]


async def test_an_installer_with_nothing_to_install_is_not_offered():
    """`install-package` defaults PKG to `curl`, is never retired because its
    effect is parameterised, and never fails because it works. With nothing
    waiting it installed curl ten times in a single run.

    Nothing waiting is the natural stopping condition - and the same fact that
    makes it worth offering in the first place.
    """
    import json

    from tests.test_action_resolution import FakeRan

    from jev_ran.brain.state import build_candidates

    scanner = TTP.model_validate(
        {
            "id": "nmap-host-scan",
            "name": "Scan",
            "tactic": "Discovery",
            "status": "enabled",
            "procedures": [{"id": "nmap", "command": "nmap", "tool": "nmap"}],
        }
    )
    armory = [json.loads(t.model_dump_json(by_alias=True)) for t in (scanner, INSTALL)]
    node = {"id": "pod/w", "name": "w", "kind": "Pod", "entityId": "pod/w"}

    # Nothing missing: the installer has no job.
    cap = CapabilityMemory()
    async with FakeRan(armory=armory, target_aware=False, graph_nodes=[node]).client() as c:
        pool, graph = await build_candidates(c, capabilities=cap)
    assert "install-package" not in {x.ttp.id for x in pool}
    assert "nothing is waiting" in graph.ungroundable["install-package"]

    # `nmap` missing: now it has one, and says what for.
    cap = CapabilityMemory()
    cap.record_missing("pod/w", "nmap", "Ran probed for it and did not find it")
    async with FakeRan(armory=armory, target_aware=False, graph_nodes=[node]).client() as c:
        pool, graph = await build_candidates(c, capabilities=cap)
    installer = next(x for x in pool if x.ttp.id == "install-package")
    assert installer.install_for == "nmap"


def test_an_action_advertises_only_the_binary_it_actually_provides():
    """`drop-ranplant-binary` declares `sys.has-binary(ranplant, /tmp/ranplant)`
    - one named thing - and was being shown to Jev as `unblocks: {kubectl: 15}`,
    because any binary-providing action was handed the whole waiting set. That
    is the installer's menu only when the effect is parameterised."""
    from jev_ran.brain.capabilities import binary_param, provided_binary

    drop = TTP.model_validate(
        {
            "id": "drop-ranplant-binary",
            "name": "Drop",
            "status": "enabled",
            "params": [{"name": "URL", "type": "string"}],
            "effects": ["sys.has-binary(ranplant, /tmp/ranplant)", "k8s.kubelet-exec(sys)"],
            "procedures": [{"id": "curl", "command": "", "tool": "curl"}],
        }
    )
    assert provided_binary(drop) == "ranplant"
    assert binary_param(drop) is None, "nothing to choose: it provides one thing"

    # A parameterised installer names no fixed binary, so the menu is genuine.
    assert provided_binary(INSTALL) is None
    assert binary_param(INSTALL) == "PKG"
