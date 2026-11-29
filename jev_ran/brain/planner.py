"""A plan layer above action selection.

Measured across six campaigns, Jev's median decisiveness on the flat action
choice was 0.21-0.31 and it cleared the 0.5 threshold on 6-29% of turns. The
delegate therefore broke the tie on 81-94% of them: the language model was
driving, which inverts the point of the harness.

The cause is the question, not the model. "Which of these twenty-seven actions"
has no defensible single answer, so the probability mass spreads. Jev is sharp
on questions that have one - *which objective*, *is it met* - and those are what
this layer asks.

It sits above the existing loop and changes nothing below it:

    pick_subgoal      Choice over 4-7 objectives, held across turns
    subgoal_achieved  Noul against the belief state, asked each turn
    narrow            the pool filtered to what serves the held objective

The filtering is where the option count collapses, and that is what should move
decisiveness. Everything after it - action choice, arguments, execution - is
untouched, so an A/B against the same campaign isolates this layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .objectives import BY_KEY, ActiveSubgoal, Subgoal, subgoals_for, unlocked_by
from .state import Candidate

# An objective is dropped when it stops producing, not after a fixed number of
# turns. Measured across the campaigns that were working, a live objective
# yields something - a new effect, or information Jev rates above 0.7 - every
# two to three turns, with the longest dry spells at 5 and 6.
#
# One guard, not two: a stall counter that resets on progress is the whole
# termination condition for holding an objective, and a second turn-count
# ceiling on top of it would only be a slower version of the same test.
STALLED_AFTER = 5

# What counts as a turn having taught us something, matching the threshold the
# rest of the harness uses for `new_information`.
LEARNED_AT = 0.7

# Above this, the objective is treated as met and a new one is chosen.
ACHIEVED_AT = 0.7


def effects_of(candidate: Candidate) -> set[str]:
    """The effect kinds an action declares, without their arguments.

    Ran writes them as `sys.has-binary(${PKG})` or `k8s.podList`; 73 of the
    armory's 87 TTPs declare at least one. The argument varies per invocation
    and the kind is what says whether this would tell us something new.
    """
    return {e.split("(")[0].strip() for e in candidate.ttp.effects if e.strip()}


@dataclass
class Planner:
    """Holds one objective across turns and narrows the pool to serve it."""

    active: ActiveSubgoal | None = None
    # Effect kinds the campaign has already obtained, from actions that worked.
    achieved_effects: set[str] = field(default_factory=set)
    # Rungs that are done with, and why: "achieved" or "stalled". Both stop
    # being offered and both stop blocking what comes after - an objective the
    # campaign cannot finish must not own the whole run.
    settled: dict[str, str] = field(default_factory=dict)
    # Consecutive turns the held objective has produced nothing.
    dry_turns: int = 0
    switches: int = 0

    # --- what Jev is asked to choose between ---------------------------

    def options(self, pool: list[Candidate]) -> dict[str, dict[str, Any]]:
        """The rungs open right now: prerequisites settled, actions available.

        Usually two or three. Jev chooses within a progression rather than
        across the whole campaign, which is the difference between holding an
        objective and working towards one.
        """
        by_tactic: dict[str, int] = {}
        for c in pool:
            by_tactic[c.ttp.tactic] = by_tactic.get(c.ttp.tactic, 0) + 1
        out: dict[str, dict[str, Any]] = {}
        for goal in subgoals_for(set(by_tactic), set(self.settled)):
            if goal.key in self.settled:
                continue
            available = sum(by_tactic.get(t, 0) for t in goal.tactics)
            if not available:
                continue
            described = goal.describe(available)
            opens = [k for k in unlocked_by(goal.key) if k not in self.settled]
            if opens:
                described["settling_this_opens"] = opens
            out[goal.key] = described
        return out

    def serving(self, pool: list[Candidate], goal: Subgoal) -> list[Candidate]:
        """The actions that serve this objective.

        Tactic first, because that is what the ladder declares. Then, among
        those, actions whose every declared effect the campaign already holds
        are dropped: re-running them returns what the state already contains.
        An action declaring no effects is kept - saying nothing is not the same
        as promising nothing.
        """
        wanted = set(goal.tactics)
        serving = [c for c in pool if c.ttp.tactic in wanted]
        novel = [
            c for c in serving if not (effects_of(c) and effects_of(c) <= self.achieved_effects)
        ]
        return novel or serving

    # --- what the loop tells it ----------------------------------------

    def record_success(self, candidate: Candidate) -> set[str]:
        """An action worked, so the campaign now holds whatever it declared."""
        gained = effects_of(candidate) - self.achieved_effects
        self.achieved_effects |= gained
        return gained

    def note_outcome(self, *, gained: set[str], new_information: float) -> None:
        """Whether the turn just taken moved the held objective at all."""
        self.dry_turns = 0 if (gained or new_information >= LEARNED_AT) else self.dry_turns + 1

    def begin(self, key: str, turn: int) -> ActiveSubgoal:
        if self.active is not None:
            self.switches += 1
        self.active = ActiveSubgoal(subgoal=BY_KEY[key], started_turn=turn)
        self.dry_turns = 0
        return self.active

    def complete(self, achieved: float, *, abandon: bool = False) -> str | None:
        """Retire the held objective. Returns its key, or None if none was held.

        `abandon` settles it without achieving it, for a rung that has stopped
        producing. Dropping one merely because nothing serves it right now
        settles nothing: the actions may come back.
        """
        if self.active is None:
            return None
        key = self.active.key
        if achieved >= ACHIEVED_AT:
            self.settled[key] = "achieved"
        elif abandon:
            self.settled[key] = "stalled"
        self.active = None
        return key

    def needs_choice(self, pool: list[Candidate]) -> tuple[str, bool]:
        """Why a new objective is needed, and whether this one is settled by it.

        Settled means it stops being offered *and* stops blocking the rungs
        behind it. An objective that has stopped producing is settled; one that
        merely has no applicable action right now is not - the actions may come
        back, and giving up on it would unlock the rest of the ladder on the
        strength of nothing.
        """
        if self.active is None:
            return "nothing held", False
        if self.dry_turns >= STALLED_AFTER:
            return f"{self.dry_turns} turns without producing anything", True
        if not self.serving(pool, self.active.subgoal):
            return "no applicable action serves it any more", False
        return "", False

    def summary(self) -> dict[str, Any]:
        return {
            "working_towards": self.active.summary() if self.active else None,
            "settled": dict(self.settled),
            "effects_held": len(self.achieved_effects),
            "turns_without_progress": self.dry_turns,
            "switches": self.switches,
        }
