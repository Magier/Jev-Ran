"""Live terminal dashboard.

It subscribes to the Journal, so it shows exactly what gets written to the log -
no separate code path, nothing rendered that is not also recorded.

The left pane is the whole point: every number Jev returned this turn, including
the probability mass it put on the actions it did *not* pick, and which routing
branch that confidence triggered.
"""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from rich.console import Console, Group, RenderableType
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import journal as J
from .journal import JournalRecord

BAR = "━"
EMPTY = "╌"  # distinct glyph so bars stay readable without colour


def _bar(value: float, maximum: float = 1.0, width: int = 18, style: str = "cyan") -> Text:
    frac = 0.0 if maximum <= 0 else max(0.0, min(1.0, value / maximum))
    filled = int(round(frac * width))
    out = Text()
    out.append(BAR * filled, style=style)
    out.append(EMPTY * (width - filled), style="grey30")
    return out


def _routing_style(decisiveness: float, auto: float) -> tuple[str, str]:
    """Low decisiveness is a tie to be broken, never a halt."""
    if decisiveness >= auto:
        return "bold green", "AUTO-EXECUTE"
    return "bold yellow", "DELEGATE (tie-break)"


@dataclass
class Dashboard:
    """Renderable view over a running campaign."""

    campaign_id: str = ""
    objective: str = ""
    guidance: str = ""
    focus_targets: list[str] = field(default_factory=list)
    ran_url: str = ""
    jev_model: str = "jev"
    delegate_name: str = "none"
    max_turns: int = 0
    dry_run: bool = False
    auto_threshold: float = 0.5

    turn: int = 0
    verdict: dict[str, Any] = field(default_factory=dict)
    route: dict[str, Any] = field(default_factory=dict)
    delegate_last: dict[str, Any] = field(default_factory=dict)
    assessment: dict[str, Any] = field(default_factory=dict)
    footprint: dict[str, Any] = field(default_factory=dict)
    unknown: dict[str, Any] = field(default_factory=dict)
    compromised: list[str] = field(default_factory=list)
    entities: dict[str, dict[str, Any]] = field(default_factory=dict)
    candidate_count: int = 0
    pool_size: int = 0
    focus_tactic: str = ""
    # The console actually being rendered into. Measuring a fresh Console()
    # reports the wrong size whenever output is redirected or a width is forced,
    # which is how the log panel came to overflow the screen.
    console: Console | None = None
    # Manual mode renders a short status block instead of a full-height layout:
    # the step detail below it is the thing being read, and a full dashboard
    # would push it off the screen.
    compact: bool = False
    log_lines: list[Text] = field(default_factory=list)
    totals: dict[str, int] = field(
        default_factory=lambda: {"executed": 0, "failed": 0, "halted": 0}
    )

    _live: Live | None = field(default=None, init=False, repr=False)

    # --- wiring ----------------------------------------------------------

    def attach(self, jrnl: J.Journal) -> None:
        jrnl.subscribe(self.ingest)

    def ingest(self, rec: JournalRecord) -> None:
        self.turn = rec.turn
        p = rec.payload
        if rec.kind == J.TURN_START:
            # The directive is editable mid-run, so read it from the journal
            # rather than caching whatever it was at startup.
            self.guidance = p.get("guidance") or ""
            self.focus_targets = p.get("focus_targets") or []
        elif rec.kind == J.STATE_PROJECTED:
            state = p.get("state", {})
            self.footprint = state.get("known", {})
            self.unknown = state.get("unknown", {})
            # `known.entities` holds the descriptions; the other lists are id
            # references into it, so resolve them here rather than in render.
            self.entities = {e["id"]: e for e in self.footprint.get("entities", [])}
            self.compromised = list(self.footprint.get("compromised", []))
        elif rec.kind == J.CANDIDATES:
            self.candidate_count = p.get("count", 0)
            self.pool_size = p.get("pool_size", 0)
            self.focus_tactic = p.get("focus_tactic") or ""
        elif rec.kind == J.JEV_DECISION:
            self.verdict = p
        elif rec.kind == J.ROUTE:
            self.route = p
            if p.get("action") == "execute":
                self.totals["executed"] += 1
            elif p.get("action") == "halt":
                self.totals["halted"] += 1
        elif rec.kind == J.DELEGATE_CALL:
            self.delegate_last = p
        elif rec.kind == J.JEV_ASSESSMENT:
            self.assessment = p
        elif rec.kind in (J.ERROR, J.RAN_RESPONSE) and p.get("error"):
            self.totals["failed"] += 1
        self._log(rec)
        if self._live:
            self._live.update(self.render())

    def _log(self, rec: JournalRecord) -> None:
        stamp = rec.ts[11:23] if len(rec.ts) > 23 else f"{rec.elapsed:8.2f}s"
        colour = {
            J.JEV_DECISION: "cyan",
            J.JEV_ASSESSMENT: "cyan",
            J.JEV_SUBQUESTION: "cyan",
            J.DELEGATE_CALL: "magenta",
            J.ROUTE: "yellow",
            J.RAN_REQUEST: "blue",
            J.RAN_RESPONSE: "blue",
            J.RAN_EVENT: "green",
            J.ERROR: "bold red",
        }.get(rec.kind, "grey62")
        line = Text()
        line.append(f"{stamp} ", style="grey42")
        line.append(f"t{rec.turn:<2} ", style="grey42")
        line.append(f"{rec.kind:<18} ", style=colour)
        line.append(_summarise(rec), style="white")
        self.log_lines.append(line)
        del self.log_lines[:-400]

    # --- rendering -------------------------------------------------------

    def render(self) -> RenderableType:
        if self.compact:
            return self._compact()
        # No explicit height on the root. In screen mode Rich already gives the
        # layout exactly the terminal's rows; forcing a size here makes the
        # render taller than the viewport whenever the detected size is stale or
        # off by a line, and the alternate screen then scrolls - which looks
        # like an empty top with only the bottom of the dashboard visible.
        width, height = self._size()
        header = 4 if (self.guidance or self.focus_targets) else 3

        # Size the body to what the panels actually need, and let the log panel
        # absorb everything left over. Giving the body the remainder instead
        # left a void between the header and the logs - 22 blank rows on a
        # 50-line terminal - which reads as an empty screen with the dashboard
        # stranded at the bottom.
        jev_panel = self._jev_panel()
        campaign_panel = self._campaign_panel()
        body_rows = max(
            self._measure(jev_panel, int(width * 0.6)),
            self._measure(campaign_panel, int(width * 0.4)),
        )
        available = max(height - header, 8)
        log_rows = max(4, available - body_rows - 2)
        if body_rows + log_rows + 2 > available:
            body_rows = max(6, available - log_rows - 2)

        layout = Layout()
        layout.split_column(
            Layout(self._header(), name="header", size=header),
            Layout(name="body", size=body_rows),
            Layout(self._logs(log_rows), name="logs", ratio=1),
        )
        layout["body"].split_row(
            Layout(jev_panel, name="jev", ratio=3),
            Layout(campaign_panel, name="campaign", ratio=2),
        )
        return layout

    def _header(self) -> Panel:
        mode = (
            Text("DRY RUN", style="bold yellow") if self.dry_run else Text("LIVE", style="bold red")
        )
        t = Table.grid(expand=True, padding=(0, 2))
        t.add_column(ratio=3)
        t.add_column(justify="right", ratio=2)
        left = Text()
        left.append("Jev", style="bold cyan")
        left.append(" drives ", style="grey62")
        left.append("Ran", style="bold green")
        left.append(f"   turn {self.turn}/{self.max_turns}   ", style="white")
        left.append(f"{self.objective}", style="italic grey70")
        if self.guidance or self.focus_targets:
            left.append("\nsteer: ", style="grey50")
            if self.guidance:
                left.append(f"{self.guidance[:70]}", style="bold yellow")
            if self.focus_targets:
                left.append(
                    f"  focus={','.join(t.split('/')[-1] for t in self.focus_targets)}",
                    style="bold yellow",
                )
        right = Text()
        right.append(f"{self.jev_model}", style="cyan")
        right.append(" | delegate ", style="grey62")
        right.append(f"{self.delegate_name}", style="magenta")
        right.append(" | ", style="grey62")
        right.append_text(mode)
        # Clip rather than wrap: a long objective used to consume the header's
        # second row and push the steer line out of view.
        left.no_wrap = True
        left.overflow = "ellipsis"
        right.no_wrap = True
        t.add_row(left, right)
        return Panel(t, border_style="grey35", padding=(0, 1))

    def _jev_panel(self) -> Panel:
        if not self.verdict:
            return Panel(
                Text("waiting for Jev...", style="grey50"),
                title="Jev's decision",
                border_style="cyan",
            )

        v = self.verdict
        conf = float(v.get("confidence", 0.0))
        dec = float(v.get("decisiveness", 0.0))
        style, branch = _routing_style(dec, self.auto_threshold)

        gauges = Table.grid(padding=(0, 1))
        gauges.add_column(style="grey70", width=9)
        gauges.add_column(width=20)
        gauges.add_column(style="white")
        proceed = float(v.get("proceed", 0.0))
        gauges.add_row(
            "proceed",
            _bar(proceed, 1.0, style="green" if proceed >= 0.5 else "red"),
            f"{proceed:.2f}  {'continue' if proceed >= 0.5 else 'stop'}",
        )
        info = float(v.get("information_gain", 0.0))
        gauges.add_row("info gain", _bar(info, 4.0, style="bright_magenta"), f"{info:.2f} / 4")
        coverage = float(v.get("coverage", 0.0))
        gauges.add_row("coverage", _bar(coverage, 3.0, style="blue"), f"{coverage:.2f} / 3")
        noise = float(v.get("noise", 0.0))
        noise_style = "green" if noise < 2 else "yellow" if noise < 3 else "red"
        gauges.add_row("noise", _bar(noise, 4.0, style=noise_style), f"{noise:.2f} / 4")

        stance = str(v.get("stance", ""))
        chosen = Text()
        if stance:
            # A stance Jev was not confident about did not steer anything, so it
            # must not be rendered as though it did.
            chosen.append("\nstance  ", style="grey70")
            chosen.append(
                stance, style="bold bright_magenta" if stance == "explore" else "bold blue"
            )
            src = v.get("stance_derived_from")
            chosen.append(f"  (from tactic: {src})" if src else "", style="grey62")
        chosen.append("\naction  ", style="grey70")
        chosen.append(str(v.get("choice_key", "-")), style="bold white")
        chosen.append("\ndecisive ", style="grey70")
        chosen.append(f"{dec:.2f}", style=style)
        chosen.append(f"  (conf {conf:.2f} over {v.get('n_options', 0)} options)", style="grey62")
        chosen.append("   -> ", style="grey62")
        chosen.append(branch, style=style)

        dist = Table(box=None, pad_edge=False, show_header=False, padding=(0, 1))
        dist.add_column(justify="right", style="grey70", width=6)
        dist.add_column(width=14)
        dist.add_column(overflow="ellipsis")
        probs: dict[str, float] = v.get("probabilities", {}) or {}
        top = sorted(probs.items(), key=lambda kv: -kv[1])[:6]
        for key, prob in top:
            mark = "bold white" if key == v.get("choice_key") else "grey58"
            dist.add_row(
                f"{prob:.3f}",
                _bar(prob, 1.0, width=12, style="cyan" if key == v.get("choice_key") else "grey30"),
                Text(key, style=mark),
            )

        body: list[RenderableType] = [
            gauges,
            chosen,
            Text("\nJev's distribution", style="grey50"),
            dist,
        ]

        if self.route:
            r = Text("\nrouted: ", style="grey70")
            r.append(str(self.route.get("action", "")), style="bold yellow")
            if self.route.get("reason"):
                r.append(f"  {self.route['reason']}", style="grey62")
            body.append(r)
        if self.delegate_last:
            d = Text("\ndelegate: ", style="grey70")
            d.append(str(self.delegate_last.get("purpose", "")), style="magenta")
            summary = self.delegate_last.get("summary")
            if summary:
                d.append(f"  {str(summary)[:120]}", style="grey62")
            body.append(d)

        title = f"Jev's decision  ({self.candidate_count} of {self.pool_size} actions"
        title += f", tactic: {self.focus_tactic})" if self.focus_tactic else ")"
        return Panel(Group(*body), title=title, border_style="cyan", padding=(0, 1))

    def _entity_row(self, entity_id: str, marker: str, style: str) -> tuple[Text, str]:
        ent = self.entities.get(entity_id, {})
        label = Text(f"{marker} {entity_id}", style=style)
        detail = ent.get("kind", "")
        if ent.get("access"):
            detail = f"{detail} {ent['access']}"
        return label, detail

    def _campaign_panel(self, entity_rows: int = 8, dense: bool = False) -> Panel:
        u = self.unknown
        never = u.get("tactics_never_attempted", []) or []

        if dense:
            # Two lines instead of seven, so the entity list gets the rows.
            t = Table.grid(padding=(0, 1))
            t.add_column(overflow="ellipsis", no_wrap=True)
            a = Text()
            a.append("observed ", style="grey70")
            a.append(f"{self.footprint.get('entities_observed', 0)}  ", style="white")
            a.append("compromised ", style="grey70")
            a.append(f"{self.footprint.get('compromised_count', 0)}  ", style="white")
            a.append("run ", style="grey70")
            a.append(f"{self.totals['executed']}  ", style="white")
            a.append("failed ", style="grey70")
            a.append(f"{self.totals['failed']}", style="white")
            b = Text()
            b.append("untargeted ", style="grey70")
            b.append(f"{u.get('entities_never_targeted', 0)}  ", style="white")
            b.append("untried ", style="grey70")
            b.append(f"{u.get('untried_actions_available', 0)}  ", style="white")
            b.append("tactics left ", style="grey70")
            b.append(f"{len(never)}", style="white")
            t.add_row(a)
            t.add_row(b)
            unk = None
        else:
            t = Table.grid(padding=(0, 2))
            t.add_column(style="grey70")
            t.add_column(style="white")
            t.add_row("observed", str(self.footprint.get("entities_observed", 0)))
            t.add_row("compromised", str(self.footprint.get("compromised_count", 0)))
            t.add_row("executed", str(self.totals["executed"]))
            t.add_row("failed", str(self.totals["failed"]))

            # The frontier is the decision-relevant half: what the campaign knows
            # it has not looked at yet.
            unk = Table.grid(padding=(0, 2))
            unk.add_column(style="grey70")
            unk.add_column(style="white")
            unk.add_row("untargeted", str(u.get("entities_never_targeted", 0)))
            unk.add_row("untried actions", str(u.get("untried_actions_available", 0)))
            unk.add_row("tactics unopened", f"{len(never)}")

        nodes = Table(box=None, show_header=False, pad_edge=False, padding=(0, 1))
        nodes.add_column(overflow="ellipsis", no_wrap=True)
        nodes.add_column(style="grey58", overflow="ellipsis", no_wrap=True)
        shown = 0
        for eid in self.compromised[: max(1, entity_rows // 2)]:
            nodes.add_row(*self._entity_row(eid, "●", "red"))
            shown += 1
        # Unconfirmed first: those are the campaign's open hypotheses.
        frontier = (u.get("unconfirmed_hypotheses") or []) + (u.get("never_targeted") or [])
        for eid in frontier:
            if shown >= entity_rows:
                break
            if eid in self.compromised:
                continue
            nodes.add_row(*self._entity_row(eid, "?", "yellow"))
            shown += 1
        if not shown:
            nodes.add_row(Text("nothing observed yet", style="grey50"), "")

        parts: list[RenderableType] = [t]
        if unk is not None:
            parts += [Text("\nfrontier (unobserved)", style="grey50"), unk]
        parts.append(nodes)
        if self.assessment and not dense:
            outcome = Table.grid(padding=(0, 2))
            outcome.add_column(style="grey70")
            outcome.add_column(style="white")
            for k in ("succeeded", "new_information", "belief_contradicted", "objective_met"):
                if k in self.assessment:
                    val = float(self.assessment[k])
                    outcome.add_row(k, f"{val:.2f}")
            parts += [Text("\nlast outcome (Jev)", style="grey50"), outcome]

        return Panel(Group(*parts), title="Campaign", border_style="green", padding=(0, 1))

    def _size(self) -> tuple[int, int]:
        con = self.console or Console()
        return con.size.width, con.size.height

    def _measure(self, renderable: RenderableType, width: int) -> int:
        """Natural height of a renderable at a given width."""
        buffer = io.StringIO()
        probe = Console(file=buffer, width=max(width, 20), height=400)
        probe.print(renderable)
        return len(buffer.getvalue().rstrip("\n").split("\n"))

    def _logs(self, rows: int) -> Panel:
        """Exactly `rows` single-line entries.

        Each record is clipped to one line rather than wrapped: a long delegate
        rationale used to occupy three rows, so N records were never N rows and
        the panel silently outgrew its region.
        """
        width = max(self._size()[0] - 6, 20)
        lines = []
        for line in self.log_lines[-rows:]:
            clipped = line.copy()
            clipped.no_wrap = True
            clipped.overflow = "ellipsis"
            clipped.truncate(width, overflow="ellipsis")
            lines.append(clipped)
        return Panel(
            Group(*lines),
            title="full log (also on disk)",
            border_style="grey35",
            padding=(0, 1),
        )

    # --- lifecycle -------------------------------------------------------

    def _compact(self) -> RenderableType:
        """A tight status block for step mode.

        Single column on purpose. Two panels side by side pad the shorter one to
        the height of the taller, which produced several blank rows every time
        the block was printed - and in step mode it is printed at every
        checkpoint, so the blanks stripe the whole session.
        """
        u = self.unknown
        v = self.verdict
        t = Table.grid(padding=(0, 1))
        t.add_column(overflow="ellipsis", no_wrap=True)

        a = Text()
        a.append("observed ", style="grey70")
        a.append(f"{self.footprint.get('entities_observed', 0)}  ", style="white")
        a.append("compromised ", style="grey70")
        a.append(f"{self.footprint.get('compromised_count', 0)}  ", style="white")
        a.append("run ", style="grey70")
        a.append(f"{self.totals['executed']}  ", style="white")
        a.append("failed ", style="grey70")
        a.append(f"{self.totals['failed']}  ", style="white")
        a.append("untargeted ", style="grey70")
        a.append(f"{u.get('entities_never_targeted', 0)}  ", style="white")
        a.append("untried ", style="grey70")
        a.append(f"{u.get('untried_actions_available', 0)}", style="white")
        t.add_row(a)

        for eid in self.compromised[:3]:
            label, detail = self._entity_row(eid, "●", "red")
            label.append(f"  {detail}", style="grey58")
            t.add_row(label)
        if v:
            b = Text()
            b.append(str(v.get("stance", "")), style="magenta")
            b.append(f"  {v.get('choice_key', '')}", style="bold white")
            b.append(
                f"  dec={v.get('decisiveness', 0):.2f} info={v.get('information_gain', 0):.2f} "
                f"noise={v.get('noise', 0):.2f}",
                style="grey62",
            )
            b.no_wrap = True
            b.overflow = "ellipsis"
            t.add_row(b)
        return Panel(t, title=self._title(), border_style="green", padding=(0, 1))

    def _title(self) -> str:
        bits = f"turn {self.turn}/{self.max_turns}"
        if self.dry_run:
            bits += " · DRY RUN"
        if self.guidance or self.focus_targets:
            bits += " · steered"
        return bits

    def status_line(self) -> RenderableType:
        """One line, for checkpoints between turn boundaries."""
        u = self.unknown
        line = Text()
        line.append(f" t{self.turn}", style="bold grey70")
        line.append(f"  observed {self.footprint.get('entities_observed', 0)}", style="grey62")
        line.append(f"  compromised {self.footprint.get('compromised_count', 0)}", style="grey62")
        line.append(f"  run {self.totals['executed']}", style="grey62")
        line.append(f"  failed {self.totals['failed']}", style="grey62")
        line.append(f"  untried {u.get('untried_actions_available', 0)}", style="grey62")
        if self.dry_run:
            line.append("  DRY RUN", style="yellow")
        line.no_wrap = True
        line.overflow = "ellipsis"
        return line

    def _last_decision(self, rows: int) -> Panel:
        """One-glance summary of where the loop got to."""
        v = self.verdict
        if not v:
            return Panel(
                Text("waiting for Jev...", style="grey50"),
                title="last decision",
                border_style="cyan",
                padding=(0, 1),
            )
        t = Table.grid(padding=(0, 1))
        t.add_column(style="grey70", width=8)
        t.add_column(overflow="ellipsis", no_wrap=True)
        t.add_row("stance", Text(str(v.get("stance", "")), style="magenta"))
        t.add_row("action", Text(str(v.get("choice_key", "")), style="bold white"))
        t.add_row("decisive", f"{v.get('decisiveness', 0):.2f} of {v.get('n_options', 0)} opts")
        t.add_row("info", f"{v.get('information_gain', 0):.2f} / 4")
        t.add_row("noise", f"{v.get('noise', 0):.2f} / 4")
        if self.route:
            t.add_row("routed", Text(str(self.route.get("action", "")), style="yellow"))
        if self.assessment:
            t.add_row("outcome", f"succeeded {float(self.assessment.get('succeeded', 0)):.2f}")
        return Panel(t, title="last decision", border_style="cyan", padding=(0, 1))

    def live(self, console: Console | None = None, compact: bool = False) -> Live:
        self.console = console or Console()
        self.compact = compact
        self._live = Live(
            self.render(),
            console=self.console,
            refresh_per_second=4 if compact else 8,
            # The full dashboard takes the alternate screen buffer: it owns the
            # viewport, so nothing scrolls and the top never rides off the top
            # of the terminal. Compact mode stays inline, because the step
            # detail printed beneath it is meant to accumulate in scrollback.
            screen=not compact,
            vertical_overflow="crop",
        )
        return self._live

    def final(self) -> RenderableType:
        """A short summary for after the Live exits and the screen is restored.

        Deliberately NOT the full dashboard. This prints into the normal buffer,
        where nothing constrains it: a full-height layout dumped there scrolls
        the terminal, leaving its header off the top of the screen and the log
        panel at the bottom - indistinguishable from the TUI itself breaking.
        """
        v = self.verdict
        t = Table.grid(padding=(0, 2))
        t.add_column(style="grey70")
        t.add_column(style="white", overflow="fold")
        t.add_row("turns", str(self.turn))
        t.add_row("observed", str(self.footprint.get("entities_observed", 0)))
        t.add_row("compromised", str(self.footprint.get("compromised_count", 0)))
        t.add_row("executed", str(self.totals["executed"]))
        t.add_row("failed", str(self.totals["failed"]))
        if v:
            t.add_row("last action", str(v.get("choice_key", "")))
            t.add_row("last stance", str(v.get("stance", "")))
        if self.unknown:
            t.add_row("still untargeted", str(self.unknown.get("entities_never_targeted", 0)))
            t.add_row("still untried", str(self.unknown.get("untried_actions_available", 0)))
        return Panel(t, title="campaign summary", border_style="green", padding=(0, 1))


def _summarise(rec: JournalRecord) -> str:
    p = rec.payload
    if rec.kind == J.JEV_DECISION:
        return (
            f"[{p.get('stance', '?')}] {p.get('choice_key', '?')} "
            f"dec={p.get('decisiveness', 0):.2f} conf={p.get('confidence', 0):.2f} "
            f"info={p.get('information_gain', 0):.2f} "
            f"coverage={p.get('coverage', 0):.2f} noise={p.get('noise', 0):.2f}"
        )
    if rec.kind == J.ROUTE:
        return f"{p.get('action', '')} {p.get('reason', '')}"
    if rec.kind == J.DELEGATE_CALL:
        return f"{p.get('purpose', '')} {str(p.get('summary', ''))[:90]}"
    if rec.kind == J.RAN_REQUEST:
        return f"POST execute {p.get('actionId', '')} -> {p.get('targetId', '')}"
    if rec.kind == J.RAN_RESPONSE:
        return (
            f"http={p.get('http_status', '')} status={p.get('status', '')} {p.get('error') or ''}"
        )
    if rec.kind == J.RAN_EVENT:
        return f"{p.get('event', '')} {str(p.get('summary', ''))[:90]}"
    if rec.kind == J.JEV_ASSESSMENT:
        return (
            f"succeeded={p.get('succeeded', 0):.2f} new_info={p.get('new_information', 0):.2f} "
            f"contradicted={p.get('belief_contradicted', 0):.2f} "
            f"objective={p.get('objective_met', 0):.2f}"
        )
    if rec.kind == J.CANDIDATES:
        focus = f" tactic={p['focus_tactic']}" if p.get("focus_tactic") else ""
        return f"{p.get('count', 0)}/{p.get('pool_size', 0)} actions{focus}"
    if rec.kind == J.JEV_SUBQUESTION:
        return f"{p.get('question', '')}={p.get('answer', '')} conf={p.get('confidence', 0):.2f}"
    if rec.kind == J.ERROR:
        return str(p.get("error", ""))[:120]
    if rec.kind == J.CAMPAIGN_END:
        return f"{p.get('reason', '')}"
    if rec.kind == J.TURN_START:
        return f"--- turn {rec.turn} at {datetime.now().strftime('%H:%M:%S')}"
    return ""
