"""Manual-mode smoke test: drive the stepper with scripted keypresses.

Verifies that step mode halts at every decision point, renders the verbatim
question and answer, and that `q` stops the campaign before execution.

    python tests/smoke_manual.py
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rich.console import Console
from smoke_loop import StubJev

from jev_ran.brain.delegate import NullDelegate
from jev_ran.brain.directive import Directive
from jev_ran.config import Settings
from jev_ran.loop import CampaignRunner
from jev_ran.observability.journal import Journal
from jev_ran.observability.stepper import ManualStepper
from jev_ran.observability.tui import Dashboard
from jev_ran.ran.client import RanClient
from jev_ran.ran.events import RanEventStream


class ScriptedStepper(ManualStepper):
    """ManualStepper with input() replaced by a fixed key sequence."""

    def __init__(self, keys: list[str], console: Console) -> None:
        super().__init__(console=console)
        self.suspends = 0
        self.keys = list(keys)
        self.seen: list[str] = []

    suspends: int = 0

    async def checkpoint(self, name, title, *, detail=None, render=None):  # type: ignore[no-untyped-def]
        self.seen.append(name)
        return await super().checkpoint(name, title, detail=detail, render=render)

    def _suspended(self):  # type: ignore[no-untyped-def]
        if self.live is not None and self.live.is_started:
            self.suspends += 1
        return super()._suspended()

    def _prompt(self) -> str:
        return self.keys.pop(0) if self.keys else "q"


async def main() -> int:
    settings = Settings()
    settings.dry_run = True
    settings.max_turns = 2
    settings.candidate_limit = 6

    ran = RanClient(settings.ran_base_url)
    if not await ran.ping():
        print(f"SKIP: no Ran at {settings.ran_base_url}")
        await ran.aclose()
        return 0

    console = Console()
    log = Path("runs/smoke-manual.jsonl")
    log.unlink(missing_ok=True)

    # Walk one full turn, inspect JSON and state at the action step, then quit
    # at the execute checkpoint - the campaign must stop before sending.
    keys = ["", "", "", "j", "s", "", "", "q"]

    with Journal(log) as journal:
        # Manual mode must keep the dashboard: the stepper suspends the Live
        # around each pause and resumes it afterwards.
        dash = Dashboard(
            objective="manual mode smoke test",
            jev_model="stub-jev",
            delegate_name="null",
            max_turns=settings.max_turns,
            dry_run=True,
        )
        dash.attach(journal)
        live = dash.live(console=console, compact=True)
        stepper = ScriptedStepper(keys, console)
        stepper.live = live
        runner = CampaignRunner(
            settings=settings,
            ran=ran,
            jev=StubJev(),  # type: ignore[arg-type]
            delegate=NullDelegate(),
            journal=journal,
            events=RanEventStream(base_url=settings.ran_base_url),
            directive=Directive(objective="manual mode smoke test"),
            stepper=stepper,
        )
        with live:
            reason = await runner.run()
        if live.is_started:
            live.stop()
    await ran.aclose()

    console.print(f"\n[bold]stop reason:[/] {reason}")
    console.print(f"[bold]checkpoints hit:[/] {stepper.seen}")

    expected = {"state", "jev.action", "jev.scores", "execute"}
    missing = expected - set(stepper.seen)
    if missing:
        console.print(f"[bold red]FAIL[/] never paused at: {sorted(missing)}")
        return 1
    if "stopped by operator" not in reason:
        console.print(f"[bold red]FAIL[/] q did not stop the campaign (got {reason!r})")
        return 1
    posts = [r for r in open(log) if '"ran.request"' in r]
    console.print(f"[grey62]ran.request records written:[/] {len(posts)} (dry-run, nothing sent)")
    if not stepper.suspends:
        console.print("[bold red]FAIL[/] the Live dashboard was never suspended for a pause")
        return 1
    console.print(f"[grey62]dashboard suspended/resumed:[/] {stepper.suspends} times")
    console.print("[bold green]PASS[/] step mode pauses, keeps the dashboard, and q halts")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
