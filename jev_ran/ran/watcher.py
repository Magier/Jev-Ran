"""A subscriber that stays on Ran's event feed for the whole campaign.

Ran pushes; the harness pulled. `/events` was subscribed to only while one of
our own actions was in flight, and `RanEventStream._publish` fans out to the
subscriber list - which was empty the rest of the time. Everything Ran announced
between turns went to nobody: a session coming up, entities appearing, the
campaign being reset from Ran's own UI.

The belief state was therefore only as fresh as the last turn boundary. In one
recorded run the gap between projecting the state and executing against it was
141 seconds, because the operator was paused at a checkpoint - ample time for
the cluster to become something else.

This watcher does not hold state of its own. It records that the world moved and
why, and the loop decides what to do about it.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..brain.aliases import merged_pair
from .events import RanEvent, RanEventStream

# Events that make a belief state built before them out of date.
#
# `ttp-output` is excluded: it is a chunk of an in-flight command's stdout, and
# whatever it eventually means arrives as `facts-changed` or `parse-audited`.
# `ping` and `armory-loaded` say nothing about the campaign.
INVALIDATING: frozenset[str] = frozenset(
    {"facts-changed", "session-changed", "ttp-executed", "parse-audited"}
)

RESET_EVENT = "reset-campaign"

# Ran renamed an entity: two ids turned out to be the same thing. Not an
# invalidation - the state is still true - but the harness keys what it has
# learned on the old id and has to carry it across. See `brain.aliases`.
MERGE_EVENT = "entity-merged"

# Says nothing about the campaign: a 15s keepalive, and the armory dump every
# subscriber is greeted with.
NOISE: frozenset[str] = frozenset({"ping", "armory-loaded"})


@dataclass
class CampaignWatcher:
    """Watches Ran for the whole run and reports what changed since last asked."""

    stream: RanEventStream
    on_event: Callable[[RanEvent], None] | None = None

    _queue: asyncio.Queue[RanEvent] | None = field(default=None, init=False)
    _task: asyncio.Task[None] | None = field(default=None, init=False)
    _changes: list[str] = field(default_factory=list, init=False)
    _resets: int = field(default=0, init=False)
    _moved: asyncio.Event = field(default_factory=asyncio.Event, init=False)
    _merges: list[tuple[str, str]] = field(default_factory=list, init=False)
    seen: int = field(default=0, init=False)

    async def start(self) -> None:
        if self._task is not None:
            return
        self._queue = self.stream.subscribe()
        self._task = asyncio.create_task(self._drain(), name="ran-watcher")

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        if self._queue is not None:
            self.stream.unsubscribe(self._queue)
            self._queue = None

    async def _drain(self) -> None:
        assert self._queue is not None
        while True:
            self.observe(await self._queue.get())

    def observe(self, evt: RanEvent) -> None:
        """Classify one event. Separate from `_drain` so it can be tested."""
        if evt.event in NOISE:
            return
        self.seen += 1
        if evt.event == MERGE_EVENT:
            pair = merged_pair(evt.data)
            if pair:
                self._merges.append(pair)
        elif evt.event == RESET_EVENT:
            self._resets += 1
            self._moved.set()
        elif evt.event in INVALIDATING:
            self._changes.append(describe(evt))
            self._moved.set()
        # Everything else - `ttp-dispatched`, `ttp-output`, the plan events - is
        # reported but changes nothing the harness believes.
        if self.on_event:
            self.on_event(evt)

    # --- asked by the loop ----------------------------------------------

    def baseline(self) -> None:
        """Forget what changed. Called right after reading Ran's state.

        Our own action's `ttp-executed` and `facts-changed` arrive before the
        next turn reads the graph, so without a baseline every turn would look
        stale immediately and rebuild the pool it had just built.
        """
        self._changes.clear()
        if not self._resets:
            self._moved.clear()

    def take_changes(self) -> list[str]:
        """What Ran announced since the baseline. Clears as it reports."""
        changes, self._changes = self._changes, []
        if not changes:
            self._moved.clear()
        return changes

    def take_merges(self) -> list[tuple[str, str]]:
        """Entity renames Ran announced since last asked, oldest first."""
        merges, self._merges = self._merges, []
        return merges

    async def wait_for_change(self, timeout: float) -> bool:
        """Block until Ran announces something, or the timeout expires.

        Returns immediately when something is already pending. This is what an
        unattended campaign waits on when Ran has nothing to offer yet.
        """
        if self._changes or self._resets:
            return True
        try:
            await asyncio.wait_for(self._moved.wait(), timeout)
        except TimeoutError:
            return False
        return True

    def take_reset(self) -> bool:
        """Whether the campaign was reset in Ran since last asked."""
        seen, self._resets = self._resets, 0
        return seen > 0


def describe(evt: RanEvent) -> str:
    """One line naming what moved, for the journal and the belief state."""
    data: dict[str, Any] = evt.data if isinstance(evt.data, dict) else {}
    inner = data.get("data")
    payload: dict[str, Any] = inner if isinstance(inner, dict) else data
    if evt.event == "facts-changed":
        entities = payload.get("new_entities") or payload.get("newEntities") or []
        relations = payload.get("new_relations") or payload.get("newRelations") or []
        return f"facts-changed: {len(entities)} new entities, {len(relations)} new relations"
    if evt.event == "session-changed":
        who = payload.get("entity_name") or payload.get("entityName") or payload.get("entity_id")
        return f"session-changed: {who or '?'} is {payload.get('state', '?')}"
    if evt.event == "ttp-executed":
        action = payload.get("action_id") or payload.get("actionId") or "?"
        return f"ttp-executed: {action}"
    if evt.event == MERGE_EVENT:
        pair = merged_pair(evt.data)
        return f"entity-merged: {pair[0]} -> {pair[1]}" if pair else MERGE_EVENT
    return evt.event


def summarise(changes: list[str]) -> dict[str, Any]:
    return {"count": len(changes), "changes": changes[:8]}
