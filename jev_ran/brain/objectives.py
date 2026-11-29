"""The subgoal ladder: an ordered progression, not a menu.

A campaign needs something to hold across turns. Choosing a single action per
turn from a flat menu gives a random walk: each turn is decided fresh, nothing
carries over, and the loop rediscovers the same options forever.

Holding one objective for several turns fixes that much. It is not enough on
its own - with every objective offered at once, nothing stops the campaign
committing to lateral movement before it knows what it is running on. So the
ladder is a directed graph: each rung names the rungs that must be settled
before it is offered at all.

    establish-foothold
      `-> identify-position
            |-> enumerate-capabilities -> harvest-credentials
            |                          -> escalate-privileges
            |                          -> consolidate-access
            `-> map-reachability       -> move-laterally

Jev still chooses - usually between two or three unlocked rungs - but it
chooses within a progression rather than across the whole campaign.

A rung is settled when Jev judges it achieved, or when it has been held long
enough without being achieved. The second case matters: without it an
objective the campaign cannot finish would block everything behind it forever,
and the run would stall on step one.

Each entry declares the tactics that serve it, which drives action narrowing,
and an `achieved_when` note that Jev evaluates against the belief state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class Subgoal:
    key: str
    description: str
    tactics: tuple[str, ...]
    achieved_when: str
    # Rungs that must be settled before this one is offered.
    after: tuple[str, ...] = ()
    # Broadly, where this sits in a campaign. Used only for reporting.
    phase: str = ""

    def describe(self, available: int) -> dict[str, Any]:
        return {
            "goal": self.description,
            "served_by_tactics": list(self.tactics),
            "counts_as_achieved_when": self.achieved_when,
            "actions_available_now": available,
        }


LADDER: tuple[Subgoal, ...] = (
    Subgoal(
        key="establish-foothold",
        phase="access",
        description="Get a usable position inside the cluster: stand up the C2 infrastructure "
        "the campaign needs - a listener, a redirector reaching it - and obtain a session or "
        "credential that runs somewhere other than the operator host.",
        tactics=("Resource Development", "Initial Access", "Command And Control", "Execution"),
        achieved_when="The campaign holds a session, execution capability or credential inside "
        "the cluster, rather than only on the operator host.",
    ),
    Subgoal(
        key="identify-position",
        after=("establish-foothold",),
        phase="orientation",
        description="Establish what the campaign is actually running on and as: the kind of "
        "workload, the identity it carries, and the access that identity already has.",
        tactics=("Discovery", "Execution"),
        achieved_when="The kind of the current foothold is known - pod, node or host - "
        "along with the user it runs as and the identity or token it carries.",
    ),
    Subgoal(
        key="enumerate-capabilities",
        phase="orientation",
        after=("identify-position",),
        description="Establish what this position is permitted to do: the permissions of the "
        "identity it holds, the volumes and capabilities of the workload, and the tooling "
        "present on it.",
        tactics=("Discovery", "Credential Access"),
        achieved_when="The permissions attached to the held identity are known, along with "
        "the workload's mounts and privileges.",
    ),
    Subgoal(
        key="map-reachability",
        phase="recon",
        after=("identify-position",),
        description="Establish what this position can reach: namespaces, workloads, services, "
        "nodes, and the network between them.",
        tactics=("Discovery", "Reconnaissance"),
        achieved_when="The reachable namespaces, services and workloads are enumerated, and "
        "further Discovery would mostly repeat what is already known.",
    ),
    Subgoal(
        key="harvest-credentials",
        phase="collection",
        after=("enumerate-capabilities",),
        description="Obtain additional credentials or tokens that grant access the campaign "
        "does not currently have.",
        tactics=("Credential Access", "Collection"),
        achieved_when="At least one new identity has been captured beyond the starting credential.",
    ),
    Subgoal(
        key="escalate-privileges",
        phase="escalation",
        after=("enumerate-capabilities",),
        description="Convert current access into materially higher permissions in the cluster "
        "or on a node.",
        tactics=("Privilege Escalation", "Defense Impairment"),
        achieved_when="The campaign holds an identity or position with substantially broader "
        "permissions than it started with.",
    ),
    Subgoal(
        key="move-laterally",
        phase="expansion",
        after=("map-reachability",),
        description="Reach a workload, node or namespace that the current position cannot "
        "currently touch, extending both access and what can be observed.",
        tactics=("Lateral Movement", "Execution", "Command And Control"),
        achieved_when="The campaign has execution or access on a system it could not reach "
        "from its previous position.",
    ),
    Subgoal(
        key="consolidate-access",
        phase="persistence",
        after=("enumerate-capabilities",),
        description="Make the access already obtained durable and controllable, so later work "
        "does not depend on a session that may be lost.",
        tactics=("Persistence", "Command And Control", "Stealth"),
        achieved_when="Access survives independently of the original foothold.",
    ),
)

BY_KEY = {s.key: s for s in LADDER}


def subgoals_for(tactics_available: set[str], settled: set[str] | None = None) -> list[Subgoal]:
    """The rungs that are both reachable now and actionable now.

    Two filters, and both matter. A rung whose prerequisites are unsettled is
    not offered, which is what makes this a progression rather than a menu -
    without it the campaign commits to lateral movement before it knows what it
    is running on. A rung with no applicable action behind it is not offered
    either: committing to it would waste the turns the commitment buys.

    `settled` is rungs achieved *or* given up on. Giving up has to count, or an
    objective the campaign cannot finish blocks everything behind it forever.
    """
    done = settled or set()
    return [
        s for s in LADDER if tactics_available & set(s.tactics) and all(p in done for p in s.after)
    ]


def unlocked_by(key: str) -> list[str]:
    """The rungs that becoming settled would open up. For reporting."""
    return [s.key for s in LADDER if key in s.after]


@dataclass
class ActiveSubgoal:
    """The subgoal currently held, and why it is still held."""

    subgoal: Subgoal
    started_turn: int
    turns_held: int = 0
    achieved: float = 0.0
    history: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return self.subgoal.key

    def expired(self, max_turns: int) -> bool:
        return self.turns_held >= max_turns

    def summary(self) -> dict[str, Any]:
        return {
            "subgoal": self.subgoal.key,
            "phase": self.subgoal.phase,
            "started_turn": self.started_turn,
            "turns_held": self.turns_held,
            "achieved_probability": round(self.achieved, 3),
        }
