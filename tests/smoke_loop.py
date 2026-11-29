"""End-to-end smoke test with Jev and the delegate stubbed out.

Exercises the real Ran client, the real journal and the real dashboard against a
live `ran emulate` on :8080, in dry-run mode so nothing is executed. Verifies
the wiring without needing a TYPESAFE_API_KEY.

    python tests/smoke_loop.py
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rich.console import Console

from jev_ran.brain.delegate import NullDelegate
from jev_ran.brain.directive import Directive
from jev_ran.brain.jev import JevVerdict
from jev_ran.brain.state import Candidate
from jev_ran.config import Settings
from jev_ran.loop import CampaignRunner
from jev_ran.observability.journal import Journal, read_journal
from jev_ran.observability.tui import Dashboard
from jev_ran.ran.client import RanClient
from jev_ran.ran.events import RanEventStream


class StubJev:
    """Deterministic stand-in returning the shape the real driver returns."""

    def __init__(self) -> None:
        self.calls = 0
        self.steer_seen: list[bool] = []
        self.last_request: dict[str, Any] = {}

    def _record(self, kind, instructions, criteria, state):  # type: ignore[no-untyped-def]
        self.last_request = {
            "kind": kind,
            "instructions": instructions,
            "criteria": criteria,
            "state": state,
        }

    async def decide(self, state: dict[str, Any], candidates: list[Candidate], **kw) -> JevVerdict:
        """Returns a near-tie on purpose.

        This is the case that used to kill a campaign: two candidates at
        0.52/0.48 tripped a flat confidence floor and halted, even though a
        coin flip between two good exploration moves is the normal state of an
        early POMDP. The run must now continue via the tie-break branch.
        """
        self.calls += 1
        head, *rest = candidates
        self._record(
            "Choice: action", "which action?", {c.key: c.describe() for c in candidates}, state
        )
        probs = {head.key: 0.52}
        probs.update({c.key: 0.48 / max(len(rest), 1) for c in rest})
        return JevVerdict(
            proceed=0.88,
            choice_key=head.key,
            confidence=0.52,
            n_options=len(candidates),
            probabilities=probs,
            stance="explore",
            stance_confidence=0.52,
            information_gain=3.2,
            coverage=0.6,
            noise=1.4,
            noise_confidence=0.77,
            candidate=head,
            model="stub-jev",
            request_id="req_stub",
            usage={"input_tokens": 1200, "output_tokens": 40},
            raw={"action": {"type": "choice", "choice": head.key, "confidence": 0.91}},
        )

    async def pick_tactic(self, state, tactics, *, directive=None):
        self._record("Choice: tactic", "which tactic?", tactics, state)
        return next(iter(tactics)), 0.79, {"type": "choice", "probabilities": tactics}

    async def pick_procedure(self, state, candidate):
        return candidate.ttp.procedures[0].id, 0.8, {"type": "choice"}

    async def pick_enum_param(self, state, candidate, name, description, options):
        self._record("Choice: " + name, description, {o: None for o in options}, state)
        return (
            options[0],
            0.8,
            {"type": "choice", "probabilities": {o: 1 / len(options) for o in options}},
        )

    async def pick_bool_param(self, state, candidate, name, description, default):
        self._record("Noul: " + name, description, {"default": default}, state)
        return default.strip().lower() in ("true", "1", "yes"), 0.72, {"type": "noul", "noul": 0.72}

    async def assess(self, state, action, outcome):
        m = outcome.get("measured") or {}
        return {
            "succeeded": 1.0 if m.get("success") else 0.9,
            "new_information": 0.7,
            "belief_contradicted": 0.2,
            "objective_met": 0.1,
            "measured_by": "ran" if m else "jev (stub)",
            "raw": {},
            "request_id": "req_stub2",
        }

    async def aclose(self) -> None:
        return None


async def main() -> int:
    settings = Settings()
    settings.dry_run = True
    settings.max_turns = 3
    settings.candidate_limit = 8

    ran = RanClient(settings.ran_base_url)
    if not await ran.ping():
        print(f"SKIP: no Ran at {settings.ran_base_url} (start it with `ran emulate`)")
        await ran.aclose()
        return 0

    log_path = Path("runs/smoke.jsonl")
    log_path.unlink(missing_ok=True)
    console = Console()

    with Journal(log_path) as journal:
        dash = Dashboard(
            objective="smoke test",
            jev_model="stub-jev",
            delegate_name="null",
            max_turns=settings.max_turns,
            dry_run=True,
        )
        dash.attach(journal)
        runner = CampaignRunner(
            settings=settings,
            ran=ran,
            jev=StubJev(),  # type: ignore[arg-type]
            delegate=NullDelegate(),
            journal=journal,
            events=RanEventStream(base_url=settings.ran_base_url),
            directive=Directive(
                objective="smoke test",
                guidance="concentrate on the unknown system",
                focus_targets=["system/agent-worker-742cs"],
            ),
        )
        with dash.live(console=console):
            reason = await runner.run()
        await asyncio.sleep(0.3)

    await ran.aclose()

    records = list(read_journal(log_path))
    kinds = {r.kind for r in records}
    console.print(f"\n[bold]stop reason:[/] {reason}")
    console.print(
        f"[bold]journal:[/] {len(records)} records, {len(kinds)} kinds -> {sorted(kinds)}"
    )

    required = {
        "turn.start",
        "candidates.built",
        "state.projected",
        "jev.decision",
        "route.decision",
        "ran.request",
        "ran.response",
        "jev.assessment",
        "campaign.end",
    }
    missing = required - kinds
    if missing:
        console.print(f"[bold red]FAIL[/] missing record kinds: {sorted(missing)}")
        return 1

    # Regression: a near-tie must be broken and executed, never halted.
    routes = [r for r in records if r.kind == "route.decision"]
    halted = [r for r in routes if r.payload.get("action") == "halt"]
    executed = [r for r in routes if r.payload.get("action") == "execute"]
    if halted:
        console.print(f"[bold red]FAIL[/] halted on a near-tie: {halted[0].payload}")
        return 1
    if not executed:
        console.print("[bold red]FAIL[/] no action executed")
        return 1
    # Regression: stance must NOT be its own question any more - it is read off
    # the chosen action's tactic.
    st = [
        r for r in records if r.kind == "jev.subquestion" and r.payload.get("question") == "stance"
    ]
    if st:
        console.print("[bold red]FAIL[/] stance is still being asked as a separate Jev call")
        return 1
    console.print("[grey62]stance:[/] derived from tactic, not asked")

    dec = [r.payload.get("decisiveness") for r in records if r.kind == "jev.decision"]
    console.print(f"[grey62]near-tie decisiveness:[/] {dec[0]} -> tie-break, not halt")
    console.print("[bold green]PASS[/] loop, journal and dashboard wired; near-tie does not halt")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
