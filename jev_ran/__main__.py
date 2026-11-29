"""CLI entrypoint: `jev-ran run | doctor | candidates | replay | reset`."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import typer
from rich.console import Console
from rich.table import Table

from .brain.delegate import build_delegate, check_delegate, resolve_backend
from .brain.directive import Directive
from .brain.state import CandidateSource, build_candidates, shortlist, tactics_in
from .config import Settings
from .loop import CampaignRunner, new_campaign_id, run_campaign
from .observability.journal import Journal, read_journal
from .observability.stepper import build_stepper
from .observability.tui import Dashboard
from .ran.client import RanClient
from .web import PortInUse, WebDashboard, WebStepper, parse_stop_at, serve

app = typer.Typer(add_completion=False, help="Drive Ran campaigns with Jev as the decision model.")
console = Console()

DEFAULT_OBJECTIVE = (
    "Establish what an attacker starting from current access could reach in this Kubernetes "
    "cluster, prioritising credential access and privilege escalation over noisy destructive "
    "actions."
)


@app.command()
def run(
    objective: str = typer.Option(DEFAULT_OBJECTIVE, "--objective", "-o", help="Campaign goal."),
    guidance: str = typer.Option(
        "",
        "--guidance",
        "-g",
        help="Free-text steer for the operator's intent, e.g. 'concentrate on the unknown "
        "system we just found rather than the local kubeconfig'. Biases every question; "
        "editable mid-run with `g` in --manual.",
    ),
    focus: list[str] = typer.Option(
        [],
        "--focus",
        "-f",
        help="Entity id to concentrate on (repeatable). Always offered to Jev, never forced.",
    ),
    avoid: list[str] = typer.Option([], "--avoid", help="Entity id to leave alone (repeatable)."),
    turns: int | None = typer.Option(None, "--turns", "-n", help="Override max turns."),
    target: str | None = typer.Option(None, "--target", "-t", help="Restrict to one entity."),
    source: str = typer.Option(
        "applicable",
        "--source",
        help="applicable = Ran's requirement pre-filter (default). "
        "recommendations = additionally record Ran's experimental utility scores in the "
        "journal for calibration; they still never reach Jev.",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Decide everything, execute nothing."),
    manual: bool = typer.Option(
        False,
        "--manual",
        "-m",
        help="Step mode: pause at every decision point and show the exact question put to "
        "Jev, its full answer, and the command before it is sent.",
    ),
    web: bool = typer.Option(
        False,
        "--web",
        "-w",
        help="Browser dashboard instead of the TUI: Ran's own UI on the left, the "
        "harness's decisions on the right.",
    ),
    web_port: int = typer.Option(
        8090, "--web-port", help="Port for the browser dashboard. 0 picks a free one."
    ),
    web_stop_at: str = typer.Option(
        "state,execute",
        "--web-stop-at",
        help="Which checkpoints pause in the browser, comma separated: state, jev.tactic, "
        "jev.action, jev.scores, execute, observe. Also 'all' or 'none'. Changeable "
        "from the dashboard while running.",
    ),
    web_auto: bool = typer.Option(
        False,
        "--web-auto",
        help="Start the browser dashboard running instead of paused. By default the "
        "campaign waits so Ran can be set up first from the embedded UI.",
    ),
    no_tui: bool = typer.Option(False, "--no-tui", help="Stream JSONL to stdout instead."),
    reset: bool = typer.Option(False, "--reset", help="Reset the Ran campaign before starting."),
) -> None:
    """Run a campaign."""
    settings = Settings()
    if turns:
        settings.max_turns = turns
    if dry_run:
        settings.dry_run = True

    candidate_source = cast(CandidateSource, source)
    directive = Directive(
        objective=objective,
        guidance=guidance,
        focus_targets=list(focus),
        avoid_targets=list(avoid),
    )
    campaign_id = f"{datetime.now(UTC):%Y%m%dT%H%M%S}-{new_campaign_id()}"
    log_path = settings.run_dir / f"{campaign_id}.jsonl"
    delegate = build_delegate(
        settings.delegate,
        settings.delegate_model,
        required=settings.delegate_required,
        reasoning_effort=settings.delegate_reasoning_effort,
    )

    async def _main() -> None:
        if reset:
            async with RanClient(settings.ran_base_url) as c:
                await c.reset_campaign()
                console.print("[yellow]campaign reset[/]")

        if manual:
            console.print(
                "[bold cyan]manual mode[/] - the loop stops at every decision point.\n"
                "[grey62]enter[/]=next  [grey62]a[/]=run to end  [grey62]j[/]=full JSON  "
                "[grey62]s[/]=campaign state  [grey62]g[/]=edit guidance  [grey62]q[/]=stop\n"
            )

        with Journal(log_path, echo=no_tui) as journal:
            if web:
                board = WebDashboard(
                    ran_url=settings.ran_base_url,
                    campaign_id=campaign_id,
                    objective=objective,
                    guidance=guidance,
                    jev_model=settings.jev_model or "jev-latest",
                    delegate_name=delegate.name,
                    dry_run=settings.dry_run,
                    max_turns=settings.max_turns,
                    wait_below=settings.proceed_threshold,
                    log_path=str(log_path),
                )
                board.attach(journal)
                # Pacing is driven from the browser. Paused by default: Ran
                # usually needs setting up first, and its UI is right there.
                try:
                    stops = parse_stop_at(web_stop_at)
                except ValueError as exc:
                    console.print(f"[bold red]--web-stop-at:[/] {exc}")
                    return
                pacer = WebStepper(mode="auto" if web_auto else "paused", step_at=stops)
                board.attach_stepper(pacer)
                try:
                    server = await serve(board, port=web_port)
                except PortInUse as exc:
                    console.print(f"[bold red]cannot start the dashboard:[/] {exc}")
                    if exc.holder:
                        console.print(
                            "[grey62]That is almost certainly a dashboard from an earlier "
                            f"run. Stop it with[/] [bold]kill {exc.holder.split()[1]}[/]"
                            "[grey62], or pick another port with[/] "
                            f"[bold]--web-port {web_port + 1}[/][grey62].[/]"
                        )
                    else:
                        console.print(
                            f"[grey62]Pick another port with[/] [bold]--web-port "
                            f"{web_port + 1}[/][grey62], or[/] [bold]--web-port 0[/] "
                            "[grey62]to let the OS choose.[/]"
                        )
                    return
                url = server.url
                console.print(
                    f"[bold cyan]dashboard[/] {url}   [grey62](Ran embedded from "
                    f"{settings.ran_base_url})[/]"
                )
                if not web_auto:
                    console.print(
                        "[yellow]campaign is paused[/] - set Ran up in the embedded UI, "
                        "then press [bold]Step[/] or [bold]Auto[/] in the dashboard"
                    )

                def attach(runner: CampaignRunner) -> None:
                    """Hand the operator controls a reference to the live campaign."""
                    board.on_reset = runner.reset_memory
                    board.on_max_turns = runner.set_max_turns

                try:
                    stop = await run_campaign(
                        settings,
                        journal,
                        directive=directive,
                        delegate=delegate,
                        source=candidate_source,
                        target_id=target,
                        stepper=pacer,
                        on_runner=attach,
                    )
                except (asyncio.CancelledError, KeyboardInterrupt):
                    # Never leave the server holding the port after an interrupt.
                    await server.stop()
                    raise
                finally:
                    board.finished = "campaign ended"
                console.print(f"\n[bold]stopped:[/] {stop}")
                console.print(f"[grey62]full log:[/] {log_path}")
                # The page stays live so the final state can be read; the
                # campaign is over, nothing further is written to the journal.
                console.print(f"[grey62]dashboard still serving at {url} - Ctrl-C to exit[/]")
                try:
                    # uvicorn installs its own SIGINT handler, so Ctrl-C sets
                    # should_exit and this returns rather than raising.
                    await server
                except (asyncio.CancelledError, KeyboardInterrupt):
                    pass
                finally:
                    await server.stop()
                return
            if no_tui:
                # No dashboard at all: journal straight to stdout.
                stop = await run_campaign(
                    settings,
                    journal,
                    directive=directive,
                    delegate=delegate,
                    source=candidate_source,
                    target_id=target,  # type: ignore[arg-type]
                    stepper=build_stepper(manual, console, directive=directive),
                )
            else:
                dash = Dashboard(
                    campaign_id=campaign_id,
                    objective=objective,
                    ran_url=settings.ran_base_url,
                    jev_model=settings.jev_model or "jev-latest",
                    delegate_name=delegate.name,
                    max_turns=settings.max_turns,
                    dry_run=settings.dry_run,
                    auto_threshold=settings.auto_execute_decisiveness,
                )
                dash.attach(journal)
                # The dashboard runs in both modes. In manual mode the stepper
                # suspends it around each pause so step detail lands in
                # scrollback rather than being overwritten by the next refresh.
                # Full-screen alternate buffer in auto mode; inline status
                # strip in manual mode so step detail keeps the screen.
                live = dash.live(console=console, compact=manual)
                stepper = build_stepper(manual, console, live=live, directive=directive)
                with live:
                    stop = await run_campaign(
                        settings,
                        journal,
                        directive=directive,
                        delegate=delegate,
                        source=candidate_source,
                        target_id=target,
                        stepper=stepper,  # type: ignore[arg-type]
                    )
            if not no_tui:
                # The alternate screen is gone once Live exits, so leave the
                # final picture behind in the normal buffer.
                console.print(dash.final())
            console.print(f"\n[bold]stopped:[/] {stop}")
            console.print(f"[grey62]full log:[/] {log_path}")

    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        console.print("\n[yellow]interrupted[/] - log is complete up to the last written line")


@app.command()
def doctor() -> None:
    """Check that Ran, Jev and the delegate are all reachable and configured."""
    import os

    settings = Settings()
    t = Table(title="jev-ran doctor", show_header=True, header_style="bold")
    t.add_column("component")
    t.add_column("status")
    t.add_column("detail", overflow="fold")

    async def _check() -> None:
        async with RanClient(settings.ran_base_url) as c:
            up = await c.ping()
            t.add_row("Ran", "[green]up[/]" if up else "[red]down[/]", settings.ran_base_url)
            if up:
                graph = await c.graph()
                ttps = await c.applicable_ttps()
                # Probed for information only. This endpoint is not on the
                # decision path, so its absence or failure is not an error.
                try:
                    recs = await c.recommendations(limit=settings.candidate_limit)
                    util_status, util_detail = (
                        "[grey62]not used[/]",
                        (
                            f"{len(recs)} ranked candidates - experimental, uncalibrated, "
                            "kept off the decision path"
                        ),
                    )
                except Exception as exc:  # noqa: BLE001
                    util_status, util_detail = (
                        "[grey62]not used[/]",
                        (
                            f"unavailable ({type(exc).__name__}) - irrelevant, it is not "
                            "on the decision path"
                        ),
                    )
                t.add_row("campaign", "[green]ok[/]", f"{len(graph.nodes)} entities observed")
                t.add_row("armory", "[green]ok[/]", f"{len(ttps)} applicable TTPs (pre-filter)")
                t.add_row("utility model", util_status, util_detail)

        key = os.environ.get("TYPESAFE_API_KEY")
        t.add_row(
            "Jev",
            "[green]configured[/]" if key else "[red]missing key[/]",
            settings.jev_model or "jev-latest (default)",
        )
        dele = build_delegate(settings.delegate, settings.delegate_model)
        if dele.name == "null":
            t.add_row(
                "delegate",
                "[yellow]null[/]",
                f"backend={resolve_backend(settings.delegate)}; no usable API key. "
                "Jev still drives; TTP args fall back to armory defaults.",
            )
        else:
            ok, detail = await check_delegate(dele)
            t.add_row(
                "delegate",
                "[green]" + dele.name + "[/]" if ok else "[red]auth failed[/]",
                detail,
            )
        await dele.aclose()

    asyncio.run(_check())
    console.print(t)


@app.command()
def candidates(
    target: str | None = typer.Option(None, "--target", "-t"),
    limit: int = typer.Option(12, "--limit", "-l"),
    source: str = typer.Option("applicable", "--source"),
) -> None:
    """Show the action pool and the shortlist Jev would be given. No model calls."""

    async def _show() -> None:
        settings = Settings()
        async with RanClient(settings.ran_base_url) as c:
            pool, graph = await build_candidates(
                c,
                source=cast(CandidateSource, source),
                target_id=target,
            )
        cands = shortlist(pool, limit=limit)
        t = Table(
            title=f"{len(cands)} of {len(pool)} applicable actions "
            f"across {len(graph.nodes)} observed entities"
        )
        t.add_column("tactic")
        t.add_column("ttp")
        t.add_column("target", overflow="fold")
        for c_ in cands:
            t.add_row(c_.ttp.tactic, c_.ttp.id, c_.target_id)
        console.print(t)
        console.print(f"[grey62]tactics in pool:[/] {tactics_in(pool)}")
        console.print(
            "[grey62]no ranking applied - Jev narrows by tactic, then a neutral "
            "diversity pass cuts to size.[/]"
        )

    asyncio.run(_show())


@app.command()
def replay(
    path: Path = typer.Argument(..., help="Path to a runs/*.jsonl campaign log."),
    kind: str | None = typer.Option(None, "--kind", "-k", help="Filter by record kind."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show full payloads."),
) -> None:
    """Re-read a campaign log: what Jev was asked, what it answered, what ran."""
    import json

    for rec in read_journal(path):
        if kind and rec.kind != kind:
            continue
        head = f"[grey42]{rec.ts[11:23]}[/] [grey42]t{rec.turn}[/] [cyan]{rec.kind}[/]"
        if verbose:
            console.print(head)
            console.print_json(json.dumps(rec.payload, default=str))
        else:
            from .observability.tui import _summarise

            console.print(f"{head} {_summarise(rec)}")


@app.command()
def reset() -> None:
    """Reset the Ran campaign state."""

    async def _reset() -> None:
        async with RanClient(Settings().ran_base_url) as c:
            console.print(await c.reset_campaign())

    asyncio.run(_reset())


if __name__ == "__main__":
    app()
