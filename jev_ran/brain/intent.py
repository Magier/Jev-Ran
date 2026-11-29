"""What the loop is committed to, and what that commitment rests on.

The harness accumulated a guard per surprise: a reset, an entity rename, a
blocked action, an absent tool, an emptied pool, a lost session. Each was found
by a bug report and written where it happened, so there are ten branches in the
decision path answering the same question - *has something changed that makes
what I am about to do wrong?*

This is that question asked once. An `Intent` is a commitment plus the
conditions it depends on; when one stops holding, the commitment is void and the
turn re-decides. One mechanism, one outcome.

The conditions are not authored. They come from Ran: the action's own `requires`,
the target's existence, whether an execution channel still reaches it. Ran states
all of it, so there is nothing here to keep in step with the armory.

This is Shakey's triangle table, narrowly applied - Fikes, Hart & Nilsson (1972)
stored, per plan step, the conditions the remainder depended on, and resumed from
the highest one that still held. See docs/handoff-experiment.md for why the
robotics framing is the right one for this harness.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..ran.models import Graph
from .aliases import EntityAliases
from .state import Candidate, unreachable


@dataclass(frozen=True, slots=True)
class Invariant:
    """One condition a commitment rests on."""

    key: str
    subject: str
    why: str

    def broken(self, graph: Graph, aliases: EntityAliases) -> str | None:
        """The reason it no longer holds, or None."""
        subject = aliases.resolve(self.subject)
        known = {n.id for n in graph.nodes}
        if self.key == "entity":
            return None if subject in known else f"{subject} is no longer in the campaign"
        if self.key == "reachable":
            gone = unreachable(graph).get(subject)
            return f"{subject}: {gone}" if gone else None
        return None


@dataclass
class Intent:
    """A commitment the loop has made, and what would invalidate it."""

    what: str
    invariants: tuple[Invariant, ...] = ()

    @classmethod
    def to_execute(cls, chosen: Candidate) -> Intent:
        """Committing to run one action against one target.

        Two conditions, both read from Ran rather than declared here: the target
        still exists, and something can still reach it. An action needing a live
        session is covered by the second - a dead session marks its exec-channel
        edge broken, which is what `unreachable` reads.
        """
        return cls(
            what=f"execute {chosen.key}",
            invariants=(
                Invariant("entity", chosen.target_id, "the action targets it"),
                Invariant("reachable", chosen.target_id, "the command has to run somewhere"),
            ),
        )

    def broken(self, graph: Graph | None, aliases: EntityAliases) -> list[str]:
        """Conditions that stopped holding. Empty means still valid."""
        if graph is None:
            return []
        return [why for inv in self.invariants if (why := inv.broken(graph, aliases))]


@dataclass
class Monitor:
    """Holds the current commitment and reports when it is void."""

    intent: Intent | None = field(default=None)

    def commit(self, intent: Intent) -> Intent:
        self.intent = intent
        return intent

    def release(self) -> None:
        self.intent = None

    def check(self, graph: Graph | None, aliases: EntityAliases) -> list[str]:
        return self.intent.broken(graph, aliases) if self.intent else []
