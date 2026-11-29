"""Browser-driven pacing: step through decisions, or let the campaign run.

The terminal stepper blocks on `input()`. This one blocks on an asyncio.Event
set by an HTTP request, so the same checkpoints the TUI pauses at can be driven
from the dashboard.

Starting paused is the default for the web UI. Ran often needs setting up first -
a listener created, a session established, a plan loaded - and its own interface
is right there on the left. Beginning in `auto` would have the campaign spending
its early turns on a cluster that is not ready yet.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, Literal

Mode = Literal["paused", "step", "auto"]

# Every checkpoint the loop emits, in the order it reaches them, with a label
# for the operator. Which ones actually pause is chosen per session.
CHECKPOINTS: tuple[tuple[str, str], ...] = (
    ("state", "turn start"),
    ("jev.tactic", "tactic"),
    ("jev.action", "action"),
    ("jev.scores", "scores"),
    ("execute", "before executing"),
    ("observe", "outcome"),
)

# Two stops per turn: the turn boundary, and the moment before anything reaches
# the cluster.
#
# `execute` is the only irreversible step, so it always earns a stop. `state` is
# the turn boundary - chosen over `observe`, which sits immediately before it
# with nothing in between, so selecting both would cost two clicks for one
# boundary. Everything else renders in the panels and the journal as it happens
# without halting the loop.
DEFAULT_STEP_AT: frozenset[str] = frozenset({"state", "execute"})

# One Step means one checkpoint. See `WebStepper.permits`.
MAX_PERMITS = 1


def parse_stop_at(value: str) -> set[str]:
    """Parse a comma-separated list of checkpoint names from the CLI.

    `all` selects every checkpoint; `none` selects none, which is auto-mode
    pacing with the controls still present.
    """
    known = {name for name, _ in CHECKPOINTS}
    text = (value or "").strip().lower()
    if text == "all":
        return set(known)
    if text in ("", "none"):
        return set()
    names = {n.strip() for n in text.split(",") if n.strip()}
    unknown = names - known
    if unknown:
        raise ValueError(
            f"unknown checkpoint(s): {', '.join(sorted(unknown))}. "
            f"Choose from: {', '.join(sorted(known))}, or 'all' / 'none'."
        )
    return names


@dataclass
class WebStepper:
    """A `Stepper` whose pauses are released by the browser."""

    mode: Mode = "paused"
    step_at: set[str] = field(default_factory=lambda: set(DEFAULT_STEP_AT))
    # Notified whenever the pending checkpoint or the mode changes, so the
    # dashboard can render what the campaign is waiting on.
    on_change: Callable[[dict[str, Any]], None] | None = None
    manual: bool = True

    pending: dict[str, Any] | None = field(default=None, init=False)
    # True once the operator has released the campaign at least once. Before
    # that nothing has run, so there is nothing to pause or stop.
    started: bool = field(default=False, init=False)
    # A single permit to pass the next checkpoint, rather than an Event.
    #
    # An Event has to be cleared before each wait, which silently swallows a
    # Step pressed while the campaign is between checkpoints: the release is set
    # and then immediately cleared, and the button appears to do nothing. A
    # permit survives that gap, so Step always means "allow the next
    # checkpoint" whenever it is pressed.
    #
    # Capped at one, and deliberately. Letting it count meant every impatient
    # click banked another free pass: on one run twelve of them cashed in back
    # to back and the campaign ran twelve unattended turns, which is exactly
    # what stepping exists to prevent. A second click means the same as the
    # first, not twice as far.
    permits: int = field(default=0, init=False)
    # Why the campaign is deliberately doing nothing, if it is. Kept apart from
    # `pending`: that is a gate an operator releases, this is a wait on the
    # world, and conflating them would offer a Step button that frees nothing.
    idle: str | None = field(default=None, init=False)
    # The named gate the campaign is held at, if any. See `hold_gate`.
    gated: str | None = field(default=None, init=False)
    _wake: asyncio.Event = field(default_factory=asyncio.Event, init=False)
    _quit: bool = field(default=False, init=False)

    @property
    def quit_requested(self) -> bool:
        return self._quit

    # --- driven by the campaign -----------------------------------------

    async def checkpoint(
        self,
        name: str,
        title: str,
        *,
        detail: dict[str, Any] | None = None,
        render: Any = None,
    ) -> None:
        """Block until the operator advances, unless running in auto."""
        if name not in self.step_at:
            return
        await self._hold(name, title, detail)

    async def await_start(self, title: str = "ready to start", name: str = "start") -> bool:
        """Hold before the campaign does anything at all.

        The first turn reads Ran's graph and decides against it. On a cluster
        the operator is still setting up - no listener yet, the second host not
        connected - that decision is made about a world that is about to change,
        and `create-listener` is the only thing that ever looks sensible.

        Not one of the per-turn stops, so it cannot be switched off by accident.
        Auto starts immediately, as asking to run and then being asked to
        confirm would be the same click twice.

        Returns whether it actually held.
        """
        if self._quit or self.mode == "auto":
            return False
        await self._hold(name, title, None)
        return True

    async def _hold(self, name: str, title: str, detail: dict[str, Any] | None) -> None:
        if self._quit or self.mode == "auto":
            return

        if self.permits > 0:
            self.permits -= 1
            return

        self.pending = {"name": name, "title": title, "detail": detail or {}}
        self._publish()
        while self.permits <= 0 and not self._quit and self.mode != "auto":
            self._wake.clear()
            await self._wake.wait()
        if self.permits > 0:
            self.permits -= 1
        self.pending = None
        self._publish()

    # --- driven by the browser ------------------------------------------

    def control(self, action: str, payload: list[Any] | None = None) -> dict[str, Any]:
        """Apply a control action and report the resulting state."""
        if action == "step":
            # Allow one more checkpoint, whether the campaign is paused at one
            # now or still working toward the next.
            self.mode = "step"
            self.started = True
            self.permits = min(self.permits + 1, MAX_PERMITS)
            self._wake.set()
        elif action == "auto":
            self.mode = "auto"
            self.started = True
            self._wake.set()
        elif action == "pause":
            # Re-arms stepping at the next checkpoint rather than interrupting
            # the turn in flight. Unused permits are dropped, or the campaign
            # would sail past the next checkpoint after being told to stop.
            self.mode = "step"
            self.permits = 0
        elif action == "stop":
            self._quit = True
            self._wake.set()
        elif action == "stops":
            # Changing where it pauses must not strand a campaign already
            # waiting at a checkpoint that is no longer selected.
            #
            # Only a per-turn checkpoint can be stranded that way. The start
            # gate is not one, and it is never in `step_at`, so treating it the
            # same released it - and simply loading the page, which restores the
            # saved stop points, started the campaign.
            known = {name for name, _ in CHECKPOINTS}
            names = {str(n) for n in (payload or [])}
            self.step_at = names & known
            stranded = (
                self.pending is not None
                and self.pending["name"] in known
                and self.pending["name"] not in self.step_at
            )
            if stranded:
                self.permits = min(self.permits + 1, MAX_PERMITS)
                self._wake.set()
        else:
            raise ValueError(f"unknown control action: {action!r}")
        self._publish()
        return self.status()

    async def hold_gate(self, name: str, title: str) -> bool:
        """Hold at a named gate regardless of pacing mode. See the protocol.

        Deliberately not `_hold`: that one is skipped in auto and spends a Step
        permit. Neither is right here. Someone watching the dashboard is present
        whatever the mode, and Step means "one more checkpoint", which is not
        something this gate can give - only raising the budget frees it.
        """
        if self._quit:
            return False
        self.pending = {"name": name, "title": title, "detail": {}}
        self.gated = name
        self._publish()
        try:
            while self.gated == name and not self._quit:
                self._wake.clear()
                await self._wake.wait()
        finally:
            self.gated = None
            self.pending = None
            self._publish()
        return not self._quit

    @contextmanager
    def idling(self, why: str) -> Iterator[None]:
        """Announce a wait the operator cannot release. See the protocol."""
        self.idle = why
        self._publish()
        try:
            yield
        finally:
            self.idle = None
            self._publish()

    def release(self, name: str) -> bool:
        """Free one named gate, and only if that is where the campaign is held.

        Raising the turn budget from the dashboard should continue a campaign
        that stopped because of it, without also advancing a campaign that
        happens to be paused at an ordinary checkpoint.
        """
        if self.pending is None or self.pending["name"] != name:
            return False
        if self.gated == name:
            self.gated = None
        else:
            self.permits = min(self.permits + 1, MAX_PERMITS)
        self._wake.set()
        self._publish()
        return True

    def status(self) -> dict[str, Any]:
        """The full control state, including which actions are legal right now.

        Enablement is decided here rather than in the browser so every tab
        agrees, and so the rules live next to the behaviour they describe:

            ready    nothing has run yet   -> step, auto
            waiting  paused at a checkpoint -> step, auto, stop
            running  auto                   -> pause, stop
            stopped  finished or halted     -> nothing
        """
        if self._quit:
            phase = "stopped"
        elif self.gated:
            # Before `auto`. A campaign held for want of turns is not running,
            # and reporting it as running disabled every button on the panel -
            # including the one that says how to free it.
            phase = "waiting"
        elif self.mode == "auto":
            phase = "running"
        elif self.pending:
            # Before `started` too: the campaign now holds at a start gate, and
            # that is a stop the operator has to release like any other.
            phase = "waiting"
        elif not self.started:
            phase = "ready"
        else:
            phase = "between"
        stepping = not self._quit and (self.mode != "auto" or bool(self.gated))

        return {
            "mode": self.mode,
            "phase": phase,
            "started": self.started,
            "idle": self.idle,
            "waiting": self.pending["name"] if self.pending else None,
            "waitingTitle": self.pending["title"] if self.pending else None,
            "detail": self.pending["detail"] if self.pending else None,
            "stopped": self._quit,
            "permits": self.permits,
            "checkpoints": [
                {"name": name, "label": label, "enabled": name in self.step_at}
                for name, label in CHECKPOINTS
            ],
            "can": {
                # Always meaningful while stepping: it banks a permit even if
                # the campaign is mid-turn.
                "step": stepping,
                "auto": stepping,
                # Nothing to pause until something is running.
                "pause": phase == "running",
                # Nothing to stop until something has started.
                "stop": self.started and not self._quit,
            },
        }

    def _publish(self) -> None:
        if self.on_change:
            self.on_change({"kind": "control.status", **self.status()})
