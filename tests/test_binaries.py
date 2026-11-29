"""Ran records three states for a binary, and the harness read only two.

    Present(path)  ->  "/usr/bin/kubectl"   found, at this path
    Absent         ->  ""                   probed for, and not there
    Unknown        ->  null                 never looked

`describe_entity` took `sorted(binaries)` - the keys, whatever the value - so a
binary Ran had probed for and *not* found was reported as available. The
delegate then overruled Jev's `install-kubectl` with "Kubectl is already present
in the pod, so installing it is unnecessary". It was reasoning correctly from
what the harness told it.
"""

from __future__ import annotations

from jev_ran.brain.capabilities import CapabilityMemory, binary_presence
from jev_ran.brain.state import describe_entity
from jev_ran.ran.models import Graph, Node

# As Ran serves it now: the three states are stated, not encoded in the value.
POD_BINARIES = {
    "cat": {"status": "present", "path": "/bin/cat"},
    "grep": {"status": "present", "path": "/bin/grep"},
    "hostname": {"status": "present", "path": "/bin/hostname"},
    "kubectl": {"status": "absent"},
    "ls": {"status": "present", "path": "/bin/ls"},
    "ps": {"status": "present", "path": "/bin/ps"},
    "whoami": {"status": "present", "path": "/usr/bin/whoami"},
}

# How older builds encoded the same thing: a path, `""` for absent, `null` for
# never looked. Kept so a campaign against either server behaves the same.
LEGACY_POD_BINARIES = {
    "cat": "cat",
    "grep": "grep",
    "hostname": "hostname",
    "kubectl": "",
    "ls": "ls",
    "ps": "ps",
    "whoami": "whoami",
}


def pod(binaries: dict | None = None) -> Node:
    return Node.model_validate(
        {
            "id": "ns/agent-system/pod/agent-worker-fxrdg",
            "name": "agent-worker-fxrdg",
            "kind": "Pod",
            "entityId": "ns/agent-system/pod/agent-worker-fxrdg",
            "entity": {"os": "Linux", "binaries": POD_BINARIES if binaries is None else binaries},
        }
    )


def test_ran_states_which_binaries_are_absent():
    present, absent = binary_presence({"binaries": POD_BINARIES})
    assert "kubectl" not in present
    assert absent == ["kubectl"]
    assert present == ["cat", "grep", "hostname", "ls", "ps", "whoami"]


def test_the_older_encoding_still_reads_the_same_way():
    """`""` meant absent on builds before Ran stated it."""
    assert binary_presence({"binaries": LEGACY_POD_BINARIES}) == (
        ["cat", "grep", "hostname", "ls", "ps", "whoami"],
        ["kubectl"],
    )


def test_never_having_looked_is_not_evidence_either_way():
    present, absent = binary_presence(
        {
            "binaries": {
                "nmap": {"status": "unknown"},
                "ls": {"status": "present", "path": "/bin/ls"},
            }
        }
    )
    assert present == ["ls"]
    assert absent == [], "Unknown is not Absent"
    # Same for the older spelling of unknown.
    assert binary_presence({"binaries": {"nmap": None, "ls": "ls"}}) == (["ls"], [])


def test_no_binaries_at_all_says_nothing():
    assert binary_presence({}) == ([], [])
    assert binary_presence({"binaries": None}) == ([], [])
    assert binary_presence({"binaries": []}) == ([], [])


def test_the_belief_state_states_absence_rather_than_implying_it():
    out = describe_entity(pod())
    assert "kubectl" not in out["binaries_available"]
    assert out["binaries_missing"] == ["kubectl"]

    # Absence must not be left to inference from a list that is itself truncated.
    many = {
        f"tool-{i:02d}": {"status": "present", "path": f"/usr/bin/tool-{i:02d}"} for i in range(14)
    }
    many["kubectl"] = {"status": "absent"}
    out = describe_entity(pod(many))
    assert out["binaries_available"][-1] == "+4 more"
    assert out["binaries_missing"] == ["kubectl"]


def test_an_entity_with_nothing_missing_says_nothing_about_it():
    out = describe_entity(pod({"ls": {"status": "present", "path": "/bin/ls"}}))
    assert out["binaries_available"] == ["ls"]
    assert "binaries_missing" not in out


def test_rans_probe_results_seed_the_capability_memory():
    """The same fact, otherwise learned by choosing an action, sending it and
    reading the failure."""
    cap = CapabilityMemory()
    assert cap.learn_from_ran(Graph(nodes=[pod()], edges=[])) == 1
    assert cap.is_missing("ns/agent-system/pod/agent-worker-fxrdg", "kubectl")
    assert not cap.is_missing("ns/agent-system/pod/agent-worker-fxrdg", "ls")
    # Idempotent: learning it again is not new.
    assert cap.learn_from_ran(Graph(nodes=[pod()], edges=[])) == 0


def test_the_pool_is_built_with_rans_probe_results():
    import inspect

    from jev_ran.brain import state

    src = inspect.getsource(state.build_candidates)
    assert "capabilities.learn_from_ran(graph)" in src
    assert src.index("learn_from_ran") < src.index("blocked_by_missing")


# --- a failure whose cause has since been removed ---------------------------


def test_a_stale_failure_says_it_is_worth_retrying():
    """`check-token-permissions` failed on turn 6 because kubectl was absent;
    `install-kubectl` succeeded on turn 7. By turn 16 the option still said only
    `last_outcome: failed`, and the delegate overruled Jev's pick of it -
    correctly citing the failure, wrongly concluding it still stood."""
    from jev_ran.brain.state import Candidate, annotate_history
    from jev_ran.ran.models import TTP

    ttp = TTP.model_validate(
        {
            "id": "check-token-permissions",
            "name": "Check Token Permissions",
            "tactic": "Discovery",
            "status": "enabled",
            "requires": {"sys.has-binary": "kubectl"},
            "procedures": [{"id": "kubectl", "command": "kubectl auth can-i --list"}],
        }
    )
    target = "ns/agent-system/sa/agent-worker"
    option = Candidate(ttp=ttp, target=None, target_id=target)
    history = [{"turn": 6, "ttp": ttp.id, "target": target, "succeeded": 0.0, "args": {"NS": "x"}}]

    # While kubectl is still absent, the failure stands.
    cap = CapabilityMemory()
    cap.record_missing(target, "kubectl", "not found")
    annotate_history([option], history, cap)
    assert option.last_outcome == "failed"
    assert option.retry_reason is None
    assert option.brief()["already_attempted"]["last_args"] == {"NS": "x"}

    # Once Ran reports it present, the option says the failure may not stand.
    option = Candidate(ttp=ttp, target=None, target_id=target)
    cap.clear(target, "kubectl")
    annotate_history([option], history, cap)
    assert option.retry_reason == "it needs `kubectl`, which is present now"
    assert option.brief()["already_attempted"]["worth_retrying"] == option.retry_reason


def test_a_successful_action_is_never_marked_worth_retrying():
    from jev_ran.brain.state import Candidate, annotate_history
    from jev_ran.ran.models import TTP

    ttp = TTP.model_validate(
        {"id": "act", "name": "A", "status": "enabled", "requires": {"sys.has-binary": "kubectl"}}
    )
    option = Candidate(ttp=ttp, target=None, target_id="t")
    annotate_history(
        [option], [{"turn": 1, "ttp": "act", "target": "t", "succeeded": 1.0}], CapabilityMemory()
    )
    assert option.last_outcome == "succeeded"
    assert option.retry_reason is None


def test_the_loop_passes_what_it_knows_about_tooling():
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._observe)
    assert "annotate_history(pool, self.history, self.capabilities)" in src
    # And the arguments an action ran with are recorded, so "list-files failed"
    # and "list-files /root failed" are distinguishable.
    assert '"args": dict(cmd.args),' in inspect.getsource(CampaignRunner._turn)


def test_the_option_says_why_it_failed_last_time():
    """`FailureMemory` recorded Ran's error and nothing read it back -
    `errors_for` was dead code - so both models were told an action had failed
    and never why. "It failed because kubectl was missing, and kubectl is here
    now" is not a conclusion anyone can reach from `last_outcome: failed`."""
    from jev_ran.brain.capabilities import CapabilityMemory
    from jev_ran.brain.state import Candidate, annotate_history
    from jev_ran.ran.models import TTP

    ttp = TTP.model_validate(
        {
            "id": "check-token-permissions",
            "name": "Check",
            "tactic": "Discovery",
            "status": "enabled",
            "requires": {"sys.has-binary": "kubectl"},
            "procedures": [{"id": "kubectl", "command": "kubectl", "tool": "kubectl"}],
        }
    )
    option = Candidate(ttp=ttp, target=None, target_id="sa/x")
    history = [
        {
            "turn": 9,
            "ttp": ttp.id,
            "target": "sa/x",
            "succeeded": 0.0,
            "args": {"NS": "agent-system"},
            "error": "sh: 52: kubectl: not found",
        }
    ]

    cap = CapabilityMemory()
    cap.record_missing("sa/x", "kubectl", "not found")
    annotate_history([option], history, cap)

    attempted = option.describe()["already_attempted"]
    assert attempted["last_outcome"] == "failed"
    assert attempted["last_error"] == "sh: 52: kubectl: not found"
    assert option.brief()["already_attempted"]["last_error"] == "sh: 52: kubectl: not found"

    # Once the tool arrives, the reason and the remedy sit side by side.
    cap.clear("sa/x", "kubectl")
    option = Candidate(ttp=ttp, target=None, target_id="sa/x")
    annotate_history([option], history, cap)
    attempted = option.describe()["already_attempted"]
    assert attempted["last_error"] == "sh: 52: kubectl: not found"
    assert attempted["worth_retrying"] == "it needs `kubectl`, which is present now"


def test_the_loop_records_what_ran_said():
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._turn)
    assert '"error": str(' in src
    assert 'get("fail_reason")' in src
