"""Following Ran when it renames an entity.

Ran refines an entity's id as it learns what the thing actually is: a shell
that connects before anything is known about it is `system/agent-worker-4vnbf`,
and once the container is identified as a pod the same entity becomes
`ns/agent-system/pod/agent-worker-4vnbf`. Ran records the merge in
`entity_aliases` and resolves its own lookups through it.

Everything the harness knows is keyed on `(action, target_id)`: which actions
have run, which failed, which procedures are dead, which binaries are absent.
A rename orphans all of it - `get-local-ip-address` failed against the pod on
turn 3, the entity was promoted, and the action was re-selected against the new
id later with nothing connecting the two.

So the harness follows the rename rather than guessing it. Guessing would mean
matching on entity names or shared sessions, which is wrong the first time two
pods share a name prefix.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


class Rekeyable(Protocol):
    """A memory that can carry what it knows from one target id to another."""

    def migrate_target(self, old: str, new: str) -> int: ...


@dataclass
class EntityAliases:
    """Ran's stale-id -> canonical-id table, as far as this campaign has seen it."""

    # Only direct mappings, as reported. `resolve` walks the chain.
    direct: dict[str, str] = field(default_factory=dict)

    def resolve(self, entity_id: str) -> str:
        """The id Ran would use today. Follows a -> b -> c."""
        seen = {entity_id}
        current = entity_id
        while (nxt := self.direct.get(current)) is not None:
            # A cycle would mean Ran contradicted itself; stop rather than hang.
            if nxt in seen:
                break
            seen.add(nxt)
            current = nxt
        return current

    def learn(self, table: dict[str, str]) -> list[tuple[str, str]]:
        """Absorb a table from Ran. Returns the merges not seen before.

        Reported as (stale, canonical) pairs already resolved through the chain,
        so a caller migrating memory never has to do it twice.
        """
        fresh: list[tuple[str, str]] = []
        for stale, into in table.items():
            if not stale or not into or stale == into:
                continue
            if self.direct.get(stale) == into:
                continue
            self.direct[stale] = into
            fresh.append((stale, self.resolve(stale)))
        return fresh

    def learn_one(self, stale: str, into: str) -> tuple[str, str] | None:
        """One merge, as announced on the event feed."""
        got = self.learn({stale: into})
        return got[0] if got else None


def read_table(payload: Any) -> dict[str, str]:
    """Pull the alias table out of a campaign-state payload.

    Absent on a Ran that does not publish it, which is not an error - the
    harness simply cannot follow renames on that build.
    """
    if not isinstance(payload, dict):
        return {}
    raw = payload.get("entityAliases") or payload.get("entity_aliases") or {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if k and v}


def merged_pair(data: Any) -> tuple[str, str] | None:
    """The two ids in an `entity-merged` event, whichever envelope it arrives in."""
    if not isinstance(data, dict):
        return None
    nested = data.get("data")
    inner: dict[str, Any] = nested if isinstance(nested, dict) else data
    stale = inner.get("from") or inner.get("stale") or inner.get("fromId")
    into = inner.get("into") or inner.get("canonical") or inner.get("intoId")
    if not stale or not into or stale == into:
        return None
    return str(stale), str(into)
