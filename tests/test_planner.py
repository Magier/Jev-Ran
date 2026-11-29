"""The plan layer: hold an objective, narrow the pool to serve it."""

from __future__ import annotations

from jev_ran.brain.planner import ACHIEVED_AT, STALLED_AFTER, Planner, effects_of
from jev_ran.brain.state import Candidate
from jev_ran.ran.models import TTP


def action(ttp_id: str, tactic: str, effects: list[str] | None = None) -> Candidate:
    return Candidate(
        ttp=TTP.model_validate(
            {
                "id": ttp_id,
                "name": ttp_id,
                "tactic": tactic,
                "status": "enabled",
                "effects": effects or [],
            }
        ),
        target=None,
        target_id="pod/w",
    )


def test_effect_kinds_ignore_their_arguments():
    """Ran writes `sys.has-binary(${PKG})`; the kind is what says whether this
    would tell us something we do not already hold."""
    assert effects_of(action("a", "Execution", ["sys.has-binary(${PKG})"])) == {"sys.has-binary"}
    assert effects_of(action("a", "Discovery", [])) == set()


# --- the progression --------------------------------------------------------


def everything() -> list[Candidate]:
    return [
        action("create-listener", "Resource Development"),
        action("get-pods", "Discovery"),
        action("scan", "Reconnaissance"),
        action("read-token", "Credential Access"),
        action("nsenter", "Privilege Escalation"),
        action("exploit", "Lateral Movement"),
        action("persist", "Persistence"),
    ]


def test_the_campaign_starts_by_standing_up_its_own_infrastructure():
    """With every objective offered at once, nothing stopped it committing to
    lateral movement before it had a foothold at all."""
    assert sorted(Planner().options(everything())) == ["establish-foothold"]


def test_each_rung_opens_the_next():
    p = Planner()
    pool = everything()

    p.begin("establish-foothold", 1)
    p.complete(0.9)
    assert sorted(p.options(pool)) == ["identify-position"]

    p.begin("identify-position", 1)
    p.complete(0.9)
    assert sorted(p.options(pool)) == ["enumerate-capabilities", "map-reachability"]

    p.begin("map-reachability", 3)
    p.complete(0.9)
    assert "move-laterally" in p.options(pool)
    assert "harvest-credentials" not in p.options(pool), "still needs capabilities"

    p.begin("enumerate-capabilities", 5)
    p.complete(0.9)
    assert sorted(p.options(pool)) == [
        "consolidate-access",
        "escalate-privileges",
        "harvest-credentials",
        "move-laterally",
    ]


def test_an_option_says_what_settling_it_opens():
    opened = Planner().options(everything())["establish-foothold"]["settling_this_opens"]
    assert opened == ["identify-position"]


def test_an_objective_is_dropped_when_it_stops_producing():
    """Not on a clock. A live objective yielded something every two to three
    turns in the campaigns that were working."""
    p = Planner()
    pool = everything()
    p.begin("establish-foothold", 1)

    for _ in range(STALLED_AFTER - 1):
        p.note_outcome(gained=set(), new_information=0.0)
        assert p.needs_choice(pool) == ("", False)

    p.note_outcome(gained=set(), new_information=0.0)
    why, settle = p.needs_choice(pool)
    assert "without producing anything" in why and settle is True


def test_a_turn_that_taught_us_something_resets_the_count():
    p = Planner()
    pool = everything()
    p.begin("establish-foothold", 1)
    for _ in range(STALLED_AFTER - 1):
        p.note_outcome(gained=set(), new_information=0.0)
    p.note_outcome(gained=set(), new_information=0.9)
    assert p.dry_turns == 0
    assert p.needs_choice(pool) == ("", False)

    # A new effect counts even when Jev rated the information low.
    for _ in range(STALLED_AFTER - 1):
        p.note_outcome(gained=set(), new_information=0.0)
    p.note_outcome(gained={"k8s.podList"}, new_information=0.0)
    assert p.dry_turns == 0


def test_a_stalled_objective_stops_blocking_the_run():
    """Or step one owns the campaign forever."""
    p = Planner()
    pool = everything()
    p.begin("establish-foothold", 1)
    for _ in range(STALLED_AFTER):
        p.note_outcome(gained=set(), new_information=0.0)

    _, settle = p.needs_choice(pool)
    p.complete(0.0, abandon=settle)
    assert p.settled["establish-foothold"] == "stalled"
    assert sorted(p.options(pool)) == ["identify-position"]


def test_having_no_action_right_now_does_not_settle_an_objective():
    """The actions may come back; giving up would unlock the ladder on nothing."""
    p = Planner()
    p.begin("map-reachability", 1)
    why, settle = p.needs_choice([action("read-token", "Credential Access")])
    assert why == "no applicable action serves it any more"
    assert settle is False


def test_the_loop_settles_a_stalled_objective_rather_than_re_picking_it():
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._plan)
    assert "why, give_up = self.planner.needs_choice(pool)" in src
    assert "self.planner.complete(0.0, abandon=give_up)" in src
    # And the loop tells it whether the turn produced anything.
    assert "self.planner.note_outcome(" in inspect.getsource(CampaignRunner._turn)


def test_only_objectives_with_actions_behind_them_are_offered():
    """Committing to one the armory cannot act on wastes the turns the
    commitment is meant to buy."""
    p = Planner()
    p.settled["establish-foothold"] = "achieved"
    options = p.options([action("get-pods", "Discovery"), action("get-roles", "Discovery")])
    assert options, "Discovery-only pool must still offer something"
    assert all(o["actions_available_now"] > 0 for o in options.values())
    for key, o in options.items():
        assert "Discovery" in o["served_by_tactics"], key

    assert p.options([]) == {}


def test_an_achieved_objective_is_not_offered_again():
    p = Planner()
    pool = [action("get-pods", "Discovery")]
    p.settled["establish-foothold"] = "achieved"
    p.begin("identify-position", turn=1)
    p.complete(ACHIEVED_AT)
    assert p.settled["identify-position"] == "achieved"
    assert "identify-position" not in p.options(pool)


def test_dropping_an_objective_is_not_finishing_it():
    """Nothing serving it any more is not the same as having achieved it, so it
    can be chosen again - and it does not unlock what comes after."""
    p = Planner()
    pool = [action("get-pods", "Discovery")]
    p.settled["establish-foothold"] = "achieved"
    p.begin("identify-position", turn=1)
    p.complete(0.0)
    assert "identify-position" in p.options(pool)
    assert p.settled == {"establish-foothold": "achieved"}


def test_narrowing_keeps_only_what_serves_the_objective():
    p = Planner()
    pool = [
        action("get-pods", "Discovery"),
        action("read-token", "Credential Access"),
        action("nsenter", "Privilege Escalation"),
    ]
    goal = p.begin("map-reachability", turn=1).subgoal
    serving = p.serving(pool, goal)
    assert [c.ttp.id for c in serving] == ["get-pods"]


def test_an_action_whose_every_effect_we_hold_is_dropped():
    p = Planner()
    pool = [
        action("get-pods", "Discovery", ["k8s.podList"]),
        action("get-nodes", "Discovery", ["k8s.nodeList"]),
    ]
    goal = p.begin("map-reachability", turn=1).subgoal
    assert len(p.serving(pool, goal)) == 2

    p.record_success(pool[0])
    assert [c.ttp.id for c in p.serving(pool, goal)] == ["get-nodes"]


def test_an_action_that_declares_nothing_is_kept():
    """Saying nothing about effects is not the same as promising nothing."""
    p = Planner()
    pool = [action("run-shell", "Discovery", [])]
    p.record_success(action("x", "Discovery", ["k8s.podList"]))
    goal = p.begin("map-reachability", turn=1).subgoal
    assert len(p.serving(pool, goal)) == 1


def test_narrowing_never_empties_the_pool():
    """An objective with actions, all of whose effects we hold, must still be
    actionable - the alternative is a turn with nothing to choose from."""
    p = Planner()
    pool = [action("get-pods", "Discovery", ["k8s.podList"])]
    p.record_success(pool[0])
    goal = p.begin("map-reachability", turn=1).subgoal
    assert len(p.serving(pool, goal)) == 1


def test_nothing_held_asks_for_a_choice():
    assert Planner().needs_choice([action("get-pods", "Discovery")]) == ("nothing held", False)


def test_switching_is_counted():
    p = Planner()
    p.begin("map-reachability", turn=1)
    assert p.switches == 0
    p.begin("harvest-credentials", turn=4)
    assert p.switches == 1
    assert p.summary()["working_towards"]["subgoal"] == "harvest-credentials"


# --- wiring -----------------------------------------------------------------


def test_the_layer_is_off_unless_asked_for():
    from jev_ran.config import Settings

    assert Settings().planner is False


def test_the_loop_falls_back_to_the_flat_pool_rather_than_stalling():
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._plan)
    assert "if not options:" in src
    assert "return pool" in src, "no objective to hold means the flat loop, not a halt"

    turn = inspect.getsource(CampaignRunner._turn)
    assert "if self.settings.planner:" in turn
    assert turn.index("self._plan(turn, pool, state)") < turn.index("should_narrow")


def test_what_worked_is_fed_back_as_effects_held():
    import inspect

    from jev_ran.loop import CampaignRunner

    assert "self.planner.record_success(chosen)" in inspect.getsource(CampaignRunner._turn)


def test_the_ladder_covers_the_start_of_a_campaign():
    """A fresh campaign offers only C2 setup - `create-listener` on `c2/ran`.
    With the first rung missing, no objective was open at all and the planner
    fell back to the flat loop at exactly the phase it exists for."""
    p = Planner()
    fresh = [action("create-listener", "Resource Development")]
    assert sorted(p.options(fresh)) == ["establish-foothold"]

    # And it is what gates the rest.
    p.begin("establish-foothold", 1)
    p.complete(0.9)
    assert sorted(p.options(everything())) == ["identify-position"]


def test_the_foothold_rung_covers_the_infrastructure_tactics():
    """Listener, redirector and session are Resource Development and Command
    And Control - none of which the orientation rungs serve."""
    from jev_ran.brain.objectives import BY_KEY

    served = set(BY_KEY["establish-foothold"].tactics)
    assert {"Resource Development", "Command And Control", "Initial Access"} <= served
