"""The tactic and action questions must read as an operator's, not an analyst's."""

from __future__ import annotations

import inspect

from jev_ran.brain.directive import Directive
from jev_ran.brain.jev import JevDriver
from jev_ran.brain.state import project_state, your_position
from jev_ran.ran.models import Graph, Node, Relation

HELD = Node.model_validate(
    {
        "id": "ns/x/pod/w",
        "name": "w",
        "kind": "Pod",
        "entityId": "ns/x/pod/w",
        "entity": {
            "accessLevel": "exec",
            "username": "root",
            "sessions": [{"status": "active"}],
            "binaries": {"cat": "", "ip": ""},
        },
    }
)
CRED = Node.model_validate(
    {
        "id": "k8s/credential/kubeconfig",
        "name": "kc",
        "kind": "K8sCredential",
        "entityId": "k8s/credential/kubeconfig",
        "entity": {
            "user_name": "admin",
            "auth_method": "client-cert",
            "endpoint": "https://10.96.0.1",
            "active": True,
        },
    }
)


def test_the_state_says_what_the_adversary_holds():
    """Everything else describes the environment; nothing said what could
    actually be done from where the campaign stands."""
    graph = Graph(
        nodes=[HELD, CRED],
        edges=[
            Relation.model_validate(
                {"name": "can-reach", "sourceId": "ns/x/pod/w", "targetId": "ns/x/svc/api"}
            ),
        ],
    )
    pos = your_position(graph)

    foothold = pos["footholds"][0]
    assert foothold["on"] == "ns/x/pod/w"
    assert foothold["access"] == "exec" and foothold["as_user"] == "root"
    assert foothold["live_sessions"] == 1
    assert "ip" in foothold["tools_present"]

    cred = pos["credentials_held"][0]
    assert cred["as"] == "admin" and cred["against"] == "https://10.96.0.1"

    # What the held things touch is the reach that position actually buys.
    assert any("can-reach" in r for r in pos["what_they_touch"])
    assert pos["nothing_held"] is False


def test_an_empty_position_says_so_rather_than_looking_like_an_omission():
    pos = your_position(Graph())
    assert pos["nothing_held"] is True
    assert pos["footholds"] == [] and pos["credentials_held"] == []


def test_position_reaches_the_state():
    st = project_state(
        Graph(nodes=[HELD]),
        directive=Directive(objective="x"),
        turn=1,
        max_turns=5,
        history=[],
        pool=[],
    )
    assert st["your_position"]["footholds"][0]["on"] == "ns/x/pod/w"


def test_both_questions_are_asked_from_the_adversary_position():
    tactic = inspect.getsource(JevDriver.pick_tactic)
    action = inspect.getsource(JevDriver.decide)

    for src in (tactic, action):
        assert "You are the adversary operating inside this Kubernetes cluster" in src
        assert "your_position" in src

    # The action question names the judgement criteria explicitly, and each one
    # maps to a field the option actually carries.
    assert "does it compound" in action
    assert "`assumes` lists preconditions" in action
    assert "already_attempted" in action
    assert "Loud actions can end the campaign" in action

    # The tactic question guards against textbook answers that the current
    # foothold cannot act on.
    assert "worth nothing if your current foothold cannot act on it" in tactic


def test_the_directive_says_where_the_campaign_acts_from():
    """`create-listener -> c2/ran` kept winning: nothing said the C2 is the
    origin rather than a target."""
    from jev_ran.brain.directive import Directive

    described = Directive(objective="x").describe()
    origin = described["campaign_origin"]
    assert "c2/ran" in origin
    assert "where the campaign acts *from*" in origin
    assert "never something to reach, compromise or count as progress" in origin


def test_a_tactic_whose_actions_only_touch_our_tooling_is_flagged():
    """Picking Resource Development *was* picking the C2 - every action of that
    tactic targeted it - and the criteria showed only a count."""
    from jev_ran.brain.jev import describe_tactic
    from jev_ran.brain.state import Candidate, tactic_breakdown
    from jev_ran.ran.models import TTP

    def mk(tactic, target):
        ttp = TTP.model_validate(
            {
                "id": f"{tactic}-x",
                "name": "x",
                "description": "",
                "tactic": tactic,
                "techniques": [],
                "status": "enabled",
                "params": [],
                "requires": {},
                "procedures": [{"id": "p", "command": "c"}],
            }
        )
        return Candidate(ttp=ttp, target=target, target_id=target.id)

    c2 = Node.model_validate({"id": "c2/ran", "name": "c2", "kind": "C2", "entityId": "c2/ran"})
    pod = Node.model_validate(
        {"id": "ns/x/pod/w", "name": "w", "kind": "Pod", "entityId": "ns/x/pod/w"}
    )

    breakdown = tactic_breakdown([mk("Resource Development", c2), mk("Discovery", pod)])
    assert breakdown["Resource Development"] == {"total": 1, "own_infrastructure": 1}
    assert breakdown["Discovery"] == {"total": 1, "own_infrastructure": 0}

    ours = describe_tactic("Resource Development", breakdown["Resource Development"])
    assert ours["of_those_against_our_own_infrastructure"] == 1
    assert "gains no access and reveals nothing about the target" in ours["warning"]

    theirs = describe_tactic("Discovery", breakdown["Discovery"])
    assert "warning" not in theirs
    assert "of_those_against_our_own_infrastructure" not in theirs


def test_narrowing_is_driven_by_the_context_budget_not_an_option_count():
    """Jev allows 32k tokens for state plus the longest question. Narrowing
    costs information - the tactic is chosen without seeing the actions it
    stands for - so it happens only when the flat question would not fit."""
    import copy

    from jev_ran.brain.state import (
        STATE_QUESTION_BUDGET_TOKENS,
        Candidate,
        should_narrow,
    )
    from jev_ran.ran.models import TTP

    assert STATE_QUESTION_BUDGET_TOKENS == 32_000

    ttp = TTP.model_validate(
        {
            "id": "deploy-container",
            "name": "Deploy Container",
            "description": "Create a pod that mounts the host filesystem." * 3,
            "tactic": "Execution",
            "techniques": ["T1609"],
            "status": "enabled",
            "params": [],
            "requires": {"accessLevel": "user-exec"},
            "effects": ["k8s.podCreated"],
            "procedures": [{"id": "kubectl", "command": "kubectl run"}],
        }
    )
    base = Candidate(ttp=ttp, target=None, target_id="ns/x/pod/w")

    def pool_of(n):
        out = []
        for i in range(n):
            c = copy.copy(base)
            c.target_id = f"ns/x/pod/w-{i}"  # distinct key, or the dict dedupes
            out.append(c)
        return out

    small, _ = should_narrow({"turn": 1}, pool_of(19))
    assert small is False, "a small pool fits; showing it whole is strictly better"

    large, budget = should_narrow({"turn": 1}, pool_of(400))
    assert large is True
    assert budget["estimated_tokens"] > budget["ceiling"]
    assert budget["options"] == 400


def test_a_small_pool_is_shown_in_full():
    from jev_ran.brain.state import Candidate, shortlist
    from jev_ran.ran.models import TTP

    def mk(i, tactic):
        return Candidate(
            ttp=TTP.model_validate(
                {
                    "id": f"a{i}",
                    "name": "x",
                    "description": "",
                    "tactic": tactic,
                    "techniques": [],
                    "status": "enabled",
                    "params": [],
                    "requires": {},
                    "procedures": [{"id": "p", "command": "c"}],
                }
            ),
            target=None,
            target_id=f"t{i % 3}",
        )

    pool = [mk(i, "Discovery" if i % 2 else "Execution") for i in range(19)]
    # No focus tactic and the limit set to the pool size: every option is shown.
    assert len(shortlist(pool, limit=len(pool))) == 19
    # With narrowing, it is cut down as before.
    assert len(shortlist(pool, limit=12, focus_tactic="Discovery")) == 12


# --- tearing down your own infrastructure is not a move ----------------------


def test_worth_doing_is_asked_with_the_action_in_hand():
    """Jev evaluates the questions in one call independently, so the
    campaign-level `proceed` could not see the option set. On turn 3 of one
    campaign it read 0.91 - "the environment is still partly unobserved", true -
    while the only two options were tearing down the listener and redirector the
    campaign had built on turns 1 and 2. It executed the teardown."""
    import inspect

    from jev_ran.brain.jev import JevDriver

    graded = inspect.getsource(JevDriver.grade_action)
    assert '"worth_doing": Noul(' in graded
    assert '"proposed_action": candidate.describe()' in graded
    # The criteria name the failure rather than leaving it to be inferred.
    assert "undo work the campaign has already done" in graded
    assert "dismantle" in graded
    assert "Only then is waiting better than acting" in graded
    # And setting something up is forward motion even though it reveals nothing.
    # Without this, `create-listener` - the only action available at the start of
    # a campaign - scored 0.07 and the campaign waited forever.
    assert "setting up what later work needs" in graded

    decide = inspect.getsource(JevDriver.decide)
    assert 'proceed=graded.get("worth_doing"' in decide, "the turn gates on the action"
    assert 'campaign_proceed=result.nouls["proceed"].noul' in decide


def test_the_campaign_level_question_no_longer_gates_the_turn():
    """Kept for the journal - it is a real question - but it cannot see the
    options, so it must not decide whether to act on them."""
    from jev_ran.brain.jev import JevVerdict

    verdict = JevVerdict(
        proceed=0.1,
        campaign_proceed=0.91,
        choice_key="stop-listener->listener/tcp/1337",
        confidence=0.71,
        probabilities={"stop-listener->listener/tcp/1337": 0.71},
        stance="explore",
        stance_confidence=0.71,
        information_gain=0.0,
        coverage=0.2,
        noise=1.0,
        noise_confidence=0.5,
    )
    assert verdict.should_stop, "a low worth_doing is what pauses the turn"
    assert verdict.campaign_proceed == 0.91, "and the campaign-level answer is still recorded"


def test_setting_up_infrastructure_is_described_as_a_precondition_not_a_waste():
    """The ownership note stopped at "reveals nothing about the cluster", and a
    model judging whether the action was worth taking read that as "worthless"."""
    from jev_ran.brain.state import Candidate
    from jev_ran.ran.models import TTP, Node

    c2 = Node.model_validate({"id": "c2/ran", "name": "ran", "kind": "C2", "entityId": "c2/ran"})
    cand = Candidate(
        ttp=TTP.model_validate(
            {
                "id": "create-listener",
                "name": "Create Listener",
                "tactic": "Resource Development",
                "status": "enabled",
            }
        ),
        target=c2,
        target_id="c2/ran",
    )
    note = cand.describe()["what_this_action_is"]
    assert "not an attack" in note, "it still must not read as progress in itself"
    assert "precondition for progress" in note
    assert "nothing inside the cluster can be reached at all" in note


def test_declining_the_same_option_set_forever_stops_instead():
    """A wait is only a move if it is waiting for something. Re-deciding on an
    unchanged option set gives the same answer, so the campaign sat pressing
    Step against `create-listener` and nothing ever happened."""
    import inspect

    from jev_ran.loop import IDLE_ON_UNCHANGED, CampaignRunner

    src = inspect.getsource(CampaignRunner._turn)
    assert "here = tuple(sorted(c.key for c in pool))" in src
    assert "self._idle_on = self._idle_on + 1 if here == self._waited_on else 1" in src
    assert "if self._idle_on > IDLE_ON_UNCHANGED:" in src
    assert "nothing worth doing and nothing changing" in src
    assert IDLE_ON_UNCHANGED == 3


def test_uncertainty_is_not_a_no():
    """A `Noul` is a probability. 0.47 means "unsure", and treating unsure as
    "no" stalled a campaign that had just installed kubectl and wanted to retry
    the action that needed it:

        t9   check-token-permissions  worth=0.87  executed, failed (no kubectl)
        t10  install-kubectl          worth=0.80  executed, succeeded
        t11  check-token-permissions  worth=0.47  waited
        t12  check-token-permissions  worth=0.47  waited

    Over that campaign the answers cluster at 0.07-0.08 (pointless), 0.47
    (uncertain retry) and 0.76-0.89 (clearly useful), with nothing in between.
    """
    import os
    from unittest import mock

    from jev_ran.config import Settings

    # The shipped default, not whatever the developer's .env pins.
    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("JEVRAN_PROCEED_THRESHOLD", None)
        wait_below = Settings().proceed_threshold
    assert wait_below == 0.25, "measured, not guessed - see the clusters above"

    pointless = [0.07, 0.08, 0.07, 0.08, 0.08]
    uncertain = [0.47, 0.47, 0.48]
    useful = [0.76, 0.77, 0.80, 0.87, 0.88, 0.89]

    assert all(v < wait_below for v in pointless), "these must wait"
    assert all(v >= wait_below for v in uncertain), "these must act"
    assert all(v >= wait_below for v in useful)


def test_acting_under_uncertainty_is_recorded_as_such():
    """The operator should not have to infer from a number why it acted."""
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._route)
    assert 'action="proceed-unsure"' in src
    assert "is uncertain, not a no" in src


def test_the_wait_says_what_it_was_measured_against():
    import inspect

    from jev_ran.loop import CampaignRunner

    # The numbers, not the prose: the wording has been shortened twice because
    # it read as a sentence where the UI wanted a label.
    src = inspect.getsource(CampaignRunner._turn)
    assert "{verdict.proceed:.2f}" in src
    assert "{self.settings.proceed_threshold:.2f}" in src


def test_a_worthless_top_pick_moves_down_the_ranking_instead_of_abstaining():
    """Turn 9 of one campaign: `read-service-account-token` against the service
    account ranked top at 0.24, and Jev graded it `information_gain = 0.22` -
    correctly, since the token had already been read from the pod. The harness
    had only two answers, act anyway or stop, and stopped - with 22 options on
    the table including `install-package` and `nmap-host-scan`.
    """
    import inspect

    from jev_ran.loop import NEXT_BEST_TRIES, CampaignRunner

    route = inspect.getsource(CampaignRunner._route)
    assert "better = await self._next_worth_doing(verdict, candidates, state)" in route
    assert route.index("_next_worth_doing") < route.index("self._waiting = True"), (
        "waiting is the fallback, not the first response"
    )

    nxt = inspect.getsource(CampaignRunner._next_worth_doing)
    # Jev already ranked everything; only the top one had been graded.
    assert "verdict.ranked(NEXT_BEST_TRIES + 1)[1:]" in nxt
    assert "await self.jev.grade_action(state, candidate)" in nxt
    assert 'action="next-best"' in nxt
    assert NEXT_BEST_TRIES == 3, "bounded - three pointless picks means it really is waiting"


def test_the_displaced_pick_is_named():
    """So the operator can see it moved down the list rather than sideways."""
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._next_worth_doing)
    assert "displaced=verdict.choice_key" in src
    assert "top pick was not worth doing" in src


def test_the_escape_hatch_is_ordered_below_dedicated_actions_not_discouraged():
    """`execute-in-shell` declares no `effects:`, so Ran folds nothing from its
    output into the campaign - it ran `bash -c "id && whoami && ... kubectl auth
    can-i --list"` when dedicated actions existed for both halves.

    But it is the escape hatch: it can do what Ran has no action for, and
    reaching for it is how the action space grows. The option states a
    preference order, not a prohibition."""
    from jev_ran.brain.state import Candidate
    from jev_ran.ran.models import TTP

    shell = Candidate(
        ttp=TTP.model_validate(
            {
                "id": "execute-in-shell",
                "name": "Execute in Shell",
                "tactic": "Execution",
                "status": "enabled",
                "effects": [],
            }
        ),
        target=None,
        target_id="pod/w",
    )
    note = shell.describe()["general_purpose_action"]
    assert "can do anything" in note, "it is not discouraged"
    assert "including things Ran has no dedicated action for" in note
    assert "Prefer a dedicated action when one covers what you want" in note
    assert "this is the right tool and worth using" in note

    # An action Ran can parse says nothing of the sort.
    dedicated = Candidate(
        ttp=TTP.model_validate(
            {
                "id": "get-user-id",
                "name": "Get User ID",
                "tactic": "Discovery",
                "status": "enabled",
                "effects": ["sys.userID"],
            }
        ),
        target=None,
        target_id="pod/w",
    )
    described = dedicated.describe()
    assert "general_purpose_action" not in described
    assert described["expected_effects"] == ["sys.userID"]


async def test_an_unset_optional_parameter_is_sent_empty_not_left_as_a_placeholder():
    """`bash -c "${COMMAND} ${ARGS}"` reached the cluster with `${ARGS}` intact,
    because ARGS is `required: false` with no default and Ran omits rather than
    substitutes."""
    from jev_ran.brain.resolution import resolve_arguments
    from jev_ran.brain.state import Candidate
    from jev_ran.ran.models import TTP, ActionResolution, TTPParam

    ttp = TTP.model_validate(
        {
            "id": "execute-in-shell",
            "name": "Execute in Shell",
            "status": "enabled",
            "params": [
                {"name": "COMMAND", "type": "string", "required": True},
                {"name": "ARGS", "type": "string", "required": False},
            ],
        }
    )

    class Delegate:
        name = "openai"
        can_generate_text = True

        async def fill_params(self, candidate, params, state):
            return {p.name: "id" for p in params}

    resolved = await resolve_arguments(
        ActionResolution.model_validate(
            {
                "actionId": "execute-in-shell",
                "targetId": "pod/w",
                "status": "needs_input",
                "arguments": [
                    {"name": "COMMAND", "type": "string", "required": True, "status": "needs_input"}
                ],
            }
        ),
        jev=None,
        delegate=Delegate(),
        candidate=Candidate(ttp=ttp, target=None, target_id="pod/w"),
        state={},
        params={p.name: p for p in ttp.params},
    )
    assert resolved.args["COMMAND"] == "id"
    assert resolved.args["ARGS"] == "", "sent explicitly empty, never left unset"


def test_reaching_for_the_escape_hatch_is_always_recorded():
    """Narration is off by default - it was 39% of wall clock and changes no
    decision. An action that declares no effects is the exception: Ran learns
    nothing from its output, so what it was *for* is the only record that the
    action space has a gap there."""
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._narrate)
    assert "if not self.settings.narrate and not chosen.ttp.effects:" in src
    assert 'action="narrate-escape-hatch"' in src
    assert "only record of a gap in the action space" in src


def test_an_action_is_not_rerun_with_arguments_that_already_worked():
    """Turns 87-101 of run `20260930T082702` read
    `/var/run/secrets/kubernetes.io/serviceaccount/token` from the same two pods
    fifteen times. `read-file` declares `file:content(${PATH})`, so the
    already-succeeded guard exempts it - correctly, since reading one file says
    nothing about the next. The exemption was read as "never check"."""
    from jev_ran.brain.memory import succeeded_with

    token = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    history = [
        {"ttp": "read-file", "target": "pod/a", "args": {"PATH": token}, "succeeded": 1.0},
        {"ttp": "read-file", "target": "pod/a", "args": {"PATH": "/etc/passwd"}, "succeeded": 1.0},
        # A failure is not a reason to stop: the next attempt may differ.
        {
            "ttp": "read-file",
            "target": "pod/a",
            "args": {"PATH": "/root/.ssh/id_rsa"},
            "succeeded": 0.0,
        },
        # Another target is another question.
        {"ttp": "read-file", "target": "pod/b", "args": {"PATH": token}, "succeeded": 1.0},
    ]
    done = succeeded_with(history, "read-file", "pod/a")
    assert {"PATH": token} in done
    assert {"PATH": "/etc/passwd"} in done
    assert {"PATH": "/root/.ssh/id_rsa"} not in done, "it failed; trying again may differ"
    assert len(done) == 2, "scoped to this target"

    # A different file on the same pod is still a new question.
    assert {"PATH": "/etc/shadow"} not in done


def test_the_duplicate_check_is_enforced_where_the_arguments_are_known():
    """Pool-building cannot do it - the arguments are not resolved yet - so the
    guard has to sit after resolution, and abandon rather than execute."""
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._resolve_args)
    assert "succeeded_with(" in src
    assert 'action="abandon"' in src
    # And returning None there has to abandon the turn, not fall through.
    prep = inspect.getsource(CampaignRunner._prepare)
    assert prep.count("if resolved is None:") == 2
