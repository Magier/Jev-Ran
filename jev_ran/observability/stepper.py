"""Manual (step) mode: stop at every decision point and show the work.

Auto mode is a live dashboard, which is right for watching a campaign run but
wrong for interrogating one. In manual mode the loop halts before and after each
question put to Jev, prints the *exact* inputs - the state object, the criteria,
every option description - and waits. Nothing is summarised away, because the
point is to see what the model was actually asked.

Manual mode prints the status block at each checkpoint instead of running a live
display. That is deliberate.

An inline `Live` (which is what non-screen mode gives you) repaints by moving the
cursor up over its own region and erasing those lines. Interleaved with the long
step-detail panels this erases rows that hold printed output, leaving blank space
above the strip - the screen ends up looking empty at the top with the dashboard
stranded at the bottom. Using the alternate screen instead would be worse here:
it discards the scrollback that step mode exists to produce.

Since the campaign is paused while you read, nothing is changing and a *live*
display buys nothing. Printing the status once per checkpoint gives the same
information plus a permanent record of the state at each step.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass, field
from typing import Any, Protocol

from rich.console import Console, Group, RenderableType
from rich.json import JSON
from rich.live import Live
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from ..brain.directive import Directive


class Stepper(Protocol):
    manual: bool

    async def checkpoint(
        self,
        name: str,
        title: str,
        *,
        detail: dict[str, Any] | None = None,
        render: RenderableType | None = None,
    ) -> None: ...

    async def await_start(self, title: str = "ready to start", name: str = "start") -> bool:
        """Hold before the campaign touches Ran at all.

        Returns whether it actually held: an unattended run is released at once
        and has to wait on something else.
        """
        ...

    def release(self, name: str) -> bool:
        """Let a specific gate through, if that is where the campaign is held."""
        ...

    async def hold_gate(self, name: str, title: str) -> bool:
        """Hold until `release(name)` frees this specific gate, whatever the mode.

        Distinct from `await_start`, which auto skips. `auto` means "do not stop
        at checkpoints", not "do not stop when out of turns": an operator with
        the dashboard open is present regardless of the pacing mode. Skipping it
        ended the campaign, so `run()` had returned by the time the budget was
        raised - the journal shows `campaign.end: turn budget exhausted`
        immediately followed by `turn budget 50 -> 100, resumed: null`.

        A genuinely unattended stepper has nobody to ask and returns False.
        """
        ...

    def idling(self, why: str) -> AbstractContextManager[None]:
        """Announce a wait that no operator action releases.

        Distinct from `await_start`, which holds *for* the operator. This holds
        for the world: the campaign has decided to do nothing until Ran reports
        a change, and nobody can shorten it by pressing Step.

        It needs saying because an unattended run skips every gate, so a
        deliberate three-minute wait and the gap between two turns look exactly
        alike - the dashboard read `working...` throughout, and the campaign
        looked hung when it was doing precisely what it had decided to.
        """
        ...

    @property
    def quit_requested(self) -> bool: ...


@dataclass
class AutoStepper:
    """No-op. The loop runs uninterrupted."""

    manual: bool = False

    async def checkpoint(self, name, title, *, detail=None, render=None) -> None:  # type: ignore[no-untyped-def]
        return None

    async def await_start(self, title: str = "ready to start", name: str = "start") -> bool:
        return False

    def release(self, name: str) -> bool:
        return False

    async def hold_gate(self, name: str, title: str) -> bool:
        return False

    def idling(self, why: str) -> AbstractContextManager[None]:
        return nullcontext()

    @property
    def quit_requested(self) -> bool:
        return False


HELP = (
    "[bold]enter[/]=next  [bold]a[/]=run to end (auto)  [bold]j[/]=full JSON  "
    "[bold]s[/]=campaign state  [bold]g[/]=edit guidance  [bold]q[/]=stop campaign"
)


@dataclass
class ManualStepper:
    """Pause at each decision point until the operator advances."""

    console: Console = field(default_factory=Console)
    manual: bool = True
    # The dashboard's Live handle. Suspended around each pause so the step
    # detail lands in scrollback instead of being overwritten by the next
    # refresh, then resumed so the campaign summary stays on screen.
    live: Live | None = None
    # Rendered fresh at each checkpoint, rather than kept live. See module docs.
    status: Any = None
    # Held so the operator can retarget the campaign mid-run without restarting.
    directive: Directive | None = None
    _quit: bool = field(default=False, init=False)
    last_state: dict[str, Any] = field(default_factory=dict)
    steps: int = 0

    @property
    def quit_requested(self) -> bool:
        return self._quit

    async def await_start(self, title: str = "ready to start", name: str = "start") -> bool:
        """Hold before the first turn, so the cluster can be set up first."""
        if self._quit or not self.manual:
            return False
        await self.checkpoint(name, title)
        return True

    def release(self, name: str) -> bool:
        """The terminal stepper blocks on `input()`; nothing else can free it."""
        return False

    async def hold_gate(self, name: str, title: str) -> bool:
        """The terminal stepper has no out-of-band release; the run stops."""
        return False

    @contextmanager
    def idling(self, why: str) -> Iterator[None]:
        self.console.print(Text(f"waiting: {why}", style="dim"))
        yield

    async def checkpoint(
        self,
        name: str,
        title: str,
        *,
        detail: dict[str, Any] | None = None,
        render: RenderableType | None = None,
    ) -> None:
        if self._quit or not self.manual:
            return
        self.steps += 1
        detail = detail or {}
        if name == "state":
            self.last_state = detail.get("state", self.last_state)

        with self._suspended():
            self.console.print()
            if self.status is not None:
                # Full block only at a turn boundary; a single line elsewhere.
                # Step mode hits six checkpoints a turn, and repeating the whole
                # block at each one buries the step detail it exists to frame.
                self.console.print(
                    self.status.render() if name == "state" else self.status.status_line()
                )
            self.console.print(Rule(f"[bold cyan]{title}[/]  [grey50]({name})[/]", align="left"))
            if render is not None:
                self.console.print(render)
            elif detail:
                self.console.print(_compact(detail))

            while True:
                key = (await asyncio.to_thread(self._prompt)).strip().lower()
                if key in ("", "n", "next"):
                    return
                if key in ("a", "auto", "c"):
                    self.manual = False
                    self.console.print("[yellow]switching to auto - dashboard only[/]")
                    return
                if key in ("q", "quit"):
                    self._quit = True
                    self.console.print("[yellow]stopping after this step[/]")
                    return
                if key == "j":
                    self.console.print(JSON(json.dumps(detail, default=str, indent=2)))
                    continue
                if key == "g":
                    self._edit_guidance()
                    continue
                if key == "s":
                    self.console.print(
                        JSON(json.dumps(self.last_state, default=str, indent=2))
                        if self.last_state
                        else Text("no state captured yet", style="grey50")
                    )
                    continue
                self.console.print(HELP)

    @contextmanager
    def _suspended(self) -> Iterator[None]:
        """Drop the Live display for the duration of a pause, then restore it."""
        live = self.live
        running = live is not None and live.is_started
        if running:
            live.stop()  # type: ignore[union-attr]
        try:
            yield
        finally:
            if running:
                live.start(refresh=True)  # type: ignore[union-attr]

    def _edit_guidance(self) -> None:
        """Retarget the campaign mid-run.

        The operator often only learns what matters after watching a few turns -
        "focus on that unknown system, not the kubeconfig". Restarting to say so
        throws away the belief state that produced the insight.
        """
        d = self.directive
        if d is None:
            self.console.print("[grey50]no directive attached to this run[/]")
            return
        self.console.print(f"[grey62]current guidance:[/] {d.guidance or '(none)'}")
        self.console.print(f"[grey62]current focus:[/] {', '.join(d.focus_targets) or '(none)'}")
        text = input("  new guidance (blank = keep, '-' = clear) > ").strip()
        if text == "-":
            d.guidance = ""
        elif text:
            d.guidance = text
        targets = input(
            "  focus entity ids, comma separated (blank = keep, '-' = clear) > "
        ).strip()
        if targets == "-":
            d.focus_targets = []
        elif targets:
            d.focus_targets = [t.strip() for t in targets.split(",") if t.strip()]
        self.console.print(f"[green]directive now:[/] {d.summary()}")

    def _prompt(self) -> str:
        try:
            return input("  [enter]=next  a=auto  j=json  s=state  q=quit > ")
        except (EOFError, KeyboardInterrupt):
            self._quit = True
            return "q"


# --- renderables for the things worth inspecting ------------------------


def _compact(detail: dict[str, Any]) -> RenderableType:
    t = Table.grid(padding=(0, 2))
    t.add_column(style="grey70", overflow="fold")
    t.add_column(overflow="fold")
    for k, v in detail.items():
        if isinstance(v, (dict, list)):
            v = json.dumps(v, default=str)
        s = str(v)
        t.add_row(
            k,
            s if len(s) < 400 else s[:400] + f"  [grey50]… (+{len(s) - 400} chars, j for full)[/]",
        )
    return t


def _one_line(desc: Any) -> str:
    """The most identifying facts about one option, on a single row.

    The full criteria object is what Jev receives and is always available with
    `j`; rendering all of it here costs six wrapped lines per option, so a
    twelve-option question filled the screen and pushed the status block and the
    question itself out of view before you could read either.
    """
    if not isinstance(desc, dict):
        return str(desc) if desc is not None else "(undescribed)"
    bits: list[str] = []
    if desc.get("tactic"):
        bits.append(str(desc["tactic"]))
    what = str(desc.get("what_it_does") or desc.get("goal") or "").strip().replace("\n", " ")
    if what:
        bits.append(what[:90] + ("…" if len(what) > 90 else ""))
    for flag in ("already_attempted", "operator_focus", "identity_unresolved"):
        if desc.get(flag):
            bits.append(f"[{flag}]")
    return "  ".join(bits)


def render_question(
    kind: str, instructions: str, criteria: dict[str, Any], state: dict[str, Any]
) -> RenderableType:
    """What Jev is about to be asked. One row per option; `j` for the full payload."""
    head = Text()
    head.append(f"{kind}\n", style="bold magenta")
    head.append(instructions, style="white")

    opts = Table(box=None, show_header=True, header_style="grey50", pad_edge=False, padding=(0, 1))
    opts.add_column("#", style="grey50", width=3)
    opts.add_column("option", style="bold", overflow="ellipsis", no_wrap=True, max_width=46)
    opts.add_column("what Jev is told", overflow="ellipsis", no_wrap=True)
    for i, (label, desc) in enumerate(criteria.items(), 1):
        opts.add_row(str(i), label, _one_line(desc))

    size = len(json.dumps({"state": state, "criteria": criteria}, default=str))
    foot = Text.from_markup(
        f"\n{len(criteria)} options · state + criteria = {size:,} chars sent to Jev"
        "   ([bold]j[/] for the verbatim payload)",
        style="grey50",
    )
    return Panel(Group(head, Text(), opts, foot), border_style="magenta", title="question")


def render_answer(name: str, answer: dict[str, Any], chosen: str | None = None) -> RenderableType:
    """What Jev replied, with the whole distribution."""
    t = Table(box=None, show_header=False, pad_edge=False, padding=(0, 1))
    t.add_column(justify="right", style="grey70", width=8)
    t.add_column(overflow="fold")

    probs = answer.get("probabilities") or {}
    for k, v in sorted(probs.items(), key=lambda kv: -kv[1]):
        style = "bold white" if str(k) == str(chosen) else "grey58"
        bar = "━" * max(1, int(round(float(v) * 24)))
        t.add_row(f"{float(v):.3f}", Text(f"{bar}  {k}", style=style))

    head = Text()
    for field_name in ("choice", "score", "noul", "confidence"):
        if field_name in answer and answer[field_name] is not None:
            head.append(f"{field_name}=", style="grey70")
            val = answer[field_name]
            head.append(f"{val:.3f}  " if isinstance(val, float) else f"{val}  ", style="bold cyan")
    return Panel(Group(head, t) if probs else head, border_style="cyan", title=f"answer: {name}")


def render_command(cmd: dict[str, Any], prior_errors: list[str]) -> RenderableType:
    """Exactly what would be POSTed to Ran."""
    body = JSON(json.dumps(cmd, default=str, indent=2))
    parts: list[RenderableType] = [body]
    if prior_errors:
        warn = Text("\nRan previously rejected this action:\n", style="bold red")
        for e in prior_errors[-3:]:
            warn.append(f"  • {e[:200]}\n", style="red")
        parts.append(warn)
    return Panel(Group(*parts), border_style="blue", title="POST /api/action/execute")


def build_stepper(
    manual: bool,
    console: Console | None = None,
    live: Live | None = None,
    directive: Directive | None = None,
    status: Any = None,
) -> Stepper:
    if not manual:
        return AutoStepper()
    return ManualStepper(
        console=console or Console(), live=live, directive=directive, status=status
    )
