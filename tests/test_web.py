"""The browser dashboard: meta, live stream, and static assets."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket

import httpx
import pytest
from starlette.testclient import TestClient

from jev_ran.observability.journal import Journal, JournalRecord
from jev_ran.web import WebDashboard, WebStepper


@contextlib.asynccontextmanager
async def running(dash: WebDashboard):
    """The dashboard on a real port, torn down afterwards."""
    from jev_ran.web import serve

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    task = await serve(dash, port=port)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        await task.stop()


async def events(base: str, want: int = 1) -> list[dict]:
    """Read `want` SSE payloads, then disconnect."""
    out: list[dict] = []
    async with httpx.AsyncClient(base_url=base, timeout=10) as c:
        async with c.stream("GET", "/api/stream") as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers["content-type"]
            async for line in resp.aiter_lines():
                if line.startswith("data: "):
                    out.append(json.loads(line[6:]))
                    if len(out) >= want:
                        return out
    return out


async def first_event(base: str) -> dict:
    return (await events(base, want=1))[0]


def make_record(kind: str, turn: int = 1, **payload):
    return JournalRecord(
        ts="2026-09-24T08:00:00.000", elapsed=1.0, turn=turn, kind=kind, payload=payload
    )


def test_meta_describes_the_campaign_and_where_ran_lives():
    dash = WebDashboard(
        ran_url="http://localhost:8080",
        objective="reach cluster-admin",
        jev_model="jev-latest",
        delegate_name="openai",
        dry_run=True,
        max_turns=25,
        guidance="focus on the unknown system",
    )
    with TestClient(dash.app()) as client:
        meta = client.get("/api/meta").json()
    assert meta["ranUrl"] == "http://localhost:8080"
    assert meta["objective"] == "reach cluster-admin"
    assert meta["dryRun"] is True
    assert meta["guidance"] == "focus on the unknown system"


def test_page_embeds_ran_and_serves_its_script():
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert "<iframe" in page.text and 'id="ran"' in page.text
        assert client.get("/static/app.js").status_code == 200


async def test_journal_records_reach_a_connected_browser():
    dash = WebDashboard()
    dash.ingest(
        make_record(
            "jev.decision",
            choice_key="get-namespaces->ns/kube-system",
            decisiveness=0.55,
            noise=1.4,
        )
    )
    async with running(dash) as base:
        rec = await first_event(base)
    assert rec["kind"] == "jev.decision"
    assert rec["choice_key"] == "get-namespaces->ns/kube-system"
    assert rec["decisiveness"] == 0.55


async def test_backlog_is_replayed_so_a_late_tab_is_not_blank():
    dash = WebDashboard()
    for i in range(3):
        dash.ingest(make_record("turn.start", turn=i + 1))
    assert len(dash._history) == 3

    async with running(dash) as base:
        seen = await events(base, want=3)
    assert [r["turn"] for r in seen] == [1, 2, 3]


async def test_a_record_written_while_connected_is_pushed_live():
    dash = WebDashboard()
    async with running(dash) as base:
        pushed = asyncio.create_task(events(base, want=1))
        await asyncio.sleep(0.2)  # let the client subscribe
        dash.ingest(make_record("route.decision", action="execute", reason="live push"))
        seen = await asyncio.wait_for(pushed, timeout=5)
    assert seen[0]["reason"] == "live push"


def test_dashboard_subscribes_to_the_same_journal_as_the_tui(tmp_path):
    """The web view must be a view: no separate source of truth."""
    dash = WebDashboard()
    with Journal(tmp_path / "c.jsonl") as journal:
        dash.attach(journal)
        journal.write("jev.decision", choice_key="x", decisiveness=0.9)

    assert len(dash._history) == 1
    on_disk = [json.loads(line) for line in (tmp_path / "c.jsonl").read_text().splitlines()]
    streamed = json.loads(dash._history[0])
    assert on_disk[0]["choice_key"] == streamed["choice_key"] == "x"


@pytest.mark.parametrize("kind", ["route.decision", "ran.response", "campaign.end"])
def test_arbitrary_record_kinds_are_serialisable(kind):
    dash = WebDashboard()
    dash.ingest(make_record(kind, action="execute", http_status=200, reason="done"))
    assert json.loads(dash._history[0])["kind"] == kind


async def test_server_binds_and_answers():
    import socket

    from jev_ran.web import serve

    with socket.socket() as probe:  # let the OS pick a free port
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    dash = WebDashboard(objective="live bind test")
    task = await serve(dash, port=port)
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=5) as c:
            assert (await c.get("/api/meta")).json()["objective"] == "live bind test"
            assert "<iframe" in (await c.get("/")).text
    finally:
        await task.stop()


# --- resizable split ----------------------------------------------------


def test_page_has_a_resize_handle_between_the_panels():
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        page = client.get("/").text
        js = client.get("/static/app.js").text

    # The handle sits between the iframe and the panel, in that order.
    assert page.index('id="ran"') < page.index('id="splitter"') < page.index("<aside>")
    assert 'role="separator"' in page and 'tabindex="0"' in page
    # The column is driven by a variable the script can set.
    assert "var(--aside,480px)" in page.replace(" ", "")
    # An iframe swallows pointer events mid-drag unless it is made transparent.
    assert "body.resizing iframe{pointer-events:none}" in page.replace("\n", "")
    # Pointer capture, persistence, and keyboard control.
    assert "setPointerCapture" in js
    assert "jev.asideWidth" in js
    assert "ArrowLeft" in js and "dblclick" in js


def test_width_is_clamped_to_sane_bounds():
    """Guards against dragging the panel off-screen or shrinking it to nothing."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text
    assert "ASIDE_MIN = 320" in js
    assert "ASIDE_MAX_FRACTION = 0.7" in js
    assert "Math.min(max, Math.max(ASIDE_MIN, px))" in js


# --- browser-driven pacing ----------------------------------------------


async def test_campaign_starts_paused_and_a_step_releases_one_checkpoint():
    """Ran often needs setting up before the agent should start acting."""
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    assert pacer.mode == "paused"

    reached: list[str] = []

    async def campaign():
        # Two turns. Only `execute` stops by default; the rest pass through.
        for turn in range(2):
            for name in ("state", "jev.tactic", "jev.action", "jev.scores", "execute", "observe"):
                await pacer.checkpoint(name, f"t{turn} {name}")
                reached.append(f"t{turn}.{name}")

    async def wait_at(name):
        async with asyncio.timeout(2):
            while pacer.status()["waiting"] != name:
                await asyncio.sleep(0.01)

    task = asyncio.create_task(campaign())
    await wait_at("state")
    assert reached == [], "stops at the turn boundary before anything happens"

    pacer.control("step")
    # One click carries the turn from its start to the command being sent.
    await wait_at("execute")
    assert reached == ["t0.state", "t0.jev.tactic", "t0.jev.action", "t0.jev.scores"]

    pacer.control("auto")
    await asyncio.wait_for(task, timeout=2)
    assert reached[-1] == "t1.observe"


async def test_auto_mode_never_blocks():
    from jev_ran.web import WebStepper

    pacer = WebStepper(mode="auto")
    await asyncio.wait_for(pacer.checkpoint("state", "x"), timeout=1)
    assert pacer.status()["waiting"] is None


async def test_stop_releases_the_campaign_and_latches():
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    done = asyncio.Event()

    async def campaign():
        await pacer.checkpoint("state", "x")
        done.set()

    task = asyncio.create_task(campaign())
    await asyncio.sleep(0.05)
    pacer.control("stop")
    await asyncio.wait_for(task, timeout=2)

    assert done.is_set() and pacer.quit_requested
    # Later checkpoints must not block a loop that is winding down.
    await asyncio.wait_for(pacer.checkpoint("execute", "y"), timeout=1)


async def test_step_pressed_while_working_is_not_swallowed():
    """The latent version of "clicking Step does nothing".

    Between checkpoints there is nothing waiting to be released. An Event set
    then is cleared by the next `checkpoint` before it is waited on, so the
    press vanishes. A permit survives the gap.
    """
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    pacer.control("step")  # pressed while nothing is waiting
    assert pacer.status()["permits"] == 1

    reached: list[str] = []

    pacer.control("stops", ["jev.action", "execute"])

    async def campaign():
        await pacer.checkpoint("jev.action", "first")
        reached.append("jev.action")
        await pacer.checkpoint("execute", "second")
        reached.append("execute")

    task = asyncio.create_task(campaign())
    await asyncio.sleep(0.05)
    assert reached == ["jev.action"], "the banked permit carried the first checkpoint"
    assert pacer.status()["waiting"] == "execute"

    pacer.control("stop")
    await asyncio.wait_for(task, timeout=2)


async def test_pause_drops_the_banked_permit():
    """Otherwise it would sail past the checkpoint it was just told to stop at."""
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    pacer.control("step")
    pacer.control("step")
    assert pacer.status()["permits"] == 1, "clicks must not accumulate"
    pacer.control("pause")
    assert pacer.status()["permits"] == 0


async def test_only_selected_checkpoints_pause():
    """The loop emits six per turn; stopping at all of them is tedious rather
    than informative."""
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    for name in ("jev.tactic", "jev.action", "jev.scores", "observe"):
        await asyncio.wait_for(pacer.checkpoint(name, "not a stop by default"), timeout=1)
    assert pacer.status()["waiting"] is None


async def test_stop_points_are_selectable():
    from jev_ran.web import WebStepper
    from jev_ran.web.control import CHECKPOINTS, DEFAULT_STEP_AT

    pacer = WebStepper()
    # The turn boundary and the irreversible step.
    assert pacer.step_at == set(DEFAULT_STEP_AT) == {"state", "execute"}

    pacer.control("stops", ["state", "observe", "nonsense"])
    assert pacer.step_at == {"state", "observe"}, "unknown names are ignored"

    # The status carries every checkpoint with its label, so the UI needs no
    # hard-coded list of its own.
    names = [c["name"] for c in pacer.status()["checkpoints"]]
    assert names == [name for name, _ in CHECKPOINTS]
    assert [c["enabled"] for c in pacer.status()["checkpoints"]] == [
        True,
        False,
        False,
        False,
        False,
        True,
    ]


async def test_deselecting_the_current_stop_releases_the_campaign():
    """Otherwise it waits forever at a checkpoint no longer selected."""
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    pacer.control("stops", ["jev.action"])
    done = asyncio.Event()

    async def campaign():
        await pacer.checkpoint("jev.action", "waiting here")
        done.set()

    task = asyncio.create_task(campaign())
    await asyncio.sleep(0.05)
    assert pacer.status()["waiting"] == "jev.action"

    pacer.control("stops", ["execute"])  # no longer a stop
    await asyncio.wait_for(task, timeout=2)
    assert done.is_set()


async def test_control_endpoint_drives_the_stepper():
    from jev_ran.web import WebStepper

    dash = WebDashboard()
    pacer = WebStepper()
    dash.attach_stepper(pacer)

    async with running(dash) as base, httpx.AsyncClient(base_url=base, timeout=5) as c:
        assert (await c.get("/api/status")).json()["mode"] == "paused"
        assert (await c.get("/api/meta")).json()["controllable"] is True

        assert (await c.post("/api/control", json={"action": "auto"})).json()["mode"] == "auto"
        assert pacer.mode == "auto"

        bad = await c.post("/api/control", json={"action": "fly"})
        assert bad.status_code == 400


async def test_a_read_only_dashboard_refuses_control():
    dash = WebDashboard()  # no stepper attached
    async with running(dash) as base, httpx.AsyncClient(base_url=base, timeout=5) as c:
        assert (await c.get("/api/meta")).json()["controllable"] is False
        assert (await c.get("/api/status")).json()["readOnly"] is True
        assert (await c.post("/api/control", json={"action": "step"})).status_code == 409


async def test_pacing_changes_are_pushed_to_connected_tabs():
    from jev_ran.web import WebStepper

    dash = WebDashboard()
    pacer = WebStepper()
    dash.attach_stepper(pacer)

    async with running(dash) as base:
        pushed = asyncio.create_task(events(base, want=1))
        await asyncio.sleep(0.2)
        pacer.control("auto")
        seen = await asyncio.wait_for(pushed, timeout=5)

    assert seen[0]["kind"] == "control.status"
    assert seen[0]["mode"] == "auto"


def test_button_enablement_follows_the_phase():
    """The complaint: in a fresh state every button was clickable.

    Nothing has run yet, so there is nothing to pause and nothing to stop.
    """
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    ready = pacer.status()
    assert ready["phase"] == "ready"
    assert ready["can"] == {"step": True, "auto": True, "pause": False, "stop": False}

    pacer.control("auto")
    running = pacer.status()
    assert running["phase"] == "running"
    # Stepping is meaningless while running; pausing and stopping are not.
    assert running["can"] == {"step": False, "auto": False, "pause": True, "stop": True}

    pacer.control("pause")
    assert pacer.status()["can"]["pause"] is False  # already paused
    assert pacer.status()["can"]["step"] is True

    pacer.control("stop")
    assert pacer.status()["can"] == dict.fromkeys(("step", "auto", "pause", "stop"), False)


def test_enablement_is_server_authoritative():
    """So every connected tab agrees, rather than each guessing from `mode`."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text
    assert "st.can" in js
    assert "!can.step" in js and "!can.pause" in js
    # The POST response is deliberately not rendered verbatim: for a step it
    # still describes the checkpoint being released.
    assert "busy(action)" in js


def test_page_has_no_top_bar_and_carries_status_in_the_sidebar():
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        page = client.get("/").text
    assert "<header>" not in page
    # The iframe is the first grid child, so it owns the full left column.
    assert page.index('id="ran"') < page.index("<aside>")
    for el in ('id="mode"', 'id="model"', 'id="delegate"', 'id="turn"', 'id="objective"'):
        assert page.index(el) > page.index("<aside>"), f"{el} should live in the sidebar"


def test_controls_are_present_in_the_page():
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        page = client.get("/").text
        js = client.get("/static/app.js").text
    for btn in ("btnStep", "btnAuto", "btnPause", "btnStop"):
        assert btn in page and btn in js
    assert "/api/control" in js
    assert 'id="waiting"' in page  # shows what the campaign is waiting at


# --- a stale page against a running server ------------------------------


def test_page_and_server_agree_on_the_api_version():
    """Guards the upgrade footgun.

    Static files are read from disk per request; routes are fixed when the
    process starts. A dashboard left running across an upgrade therefore serves
    the new page against the old API, the controls appear, and every POST 404s.
    """
    from jev_ran.web.server import API_VERSION

    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        assert client.get("/api/meta").json()["apiVersion"] == API_VERSION
        js = client.get("/static/app.js").text
    assert f"EXPECTED_API = {API_VERSION}" in js, (
        "bump EXPECTED_API in app.js whenever API_VERSION changes"
    )
    assert "restart jev-ran" in js


def test_a_failed_control_restores_the_buttons():
    """A control error must not leave every button disabled."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text
    # busy() disables while in flight; recover() puts them back from /api/status.
    assert "async function recover(" in js
    assert 'fetch("/api/status")' in js
    assert "await recover(" in js
    # A 404 is named explicitly, since it means a stale server rather than a bug.
    assert "control API missing" in js


async def test_control_rejects_unknown_actions_without_wedging_state():
    from jev_ran.web import WebStepper

    dash = WebDashboard()
    pacer = WebStepper()
    dash.attach_stepper(pacer)
    async with running(dash) as base, httpx.AsyncClient(base_url=base, timeout=5) as c:
        before = (await c.get("/api/status")).json()
        assert (await c.post("/api/control", json={"action": "nonsense"})).status_code == 400
        after = (await c.get("/api/status")).json()
    assert before["can"] == after["can"], "a rejected action must not change what is legal"


# --- port conflicts -----------------------------------------------------


async def test_a_taken_port_fails_fast_and_names_the_holder():
    """Otherwise uvicorn raises SystemExit(3) inside an 80-line traceback.

    In practice the holder is a dashboard from an earlier run, so the message
    has to say so rather than leaving the operator to work it out.
    """
    from jev_ran.web import PortInUse, serve

    first = WebDashboard()
    async with running(first) as base:
        port = int(base.rsplit(":", 1)[1])
        with pytest.raises(PortInUse) as caught:
            await serve(WebDashboard(), port=port)

    assert str(port) in str(caught.value)
    assert "already in use" in str(caught.value)


async def test_port_zero_picks_a_free_one():
    from jev_ran.web import serve

    dash = WebDashboard(objective="auto port")
    handle = await serve(dash, port=0)
    try:
        assert handle.url.rsplit(":", 1)[1] not in ("0", "")
        async with httpx.AsyncClient(base_url=handle.url, timeout=5) as c:
            assert (await c.get("/api/meta")).json()["objective"] == "auto port"
    finally:
        await handle.stop()


def test_check_port_accepts_a_free_port():
    import socket as sk

    from jev_ran.web.server import check_port

    with sk.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
    check_port("127.0.0.1", free)  # must not raise


# --- the CLI actually wires the browser controls ------------------------


def _run_cli(monkeypatch, argv):
    """Invoke `jev-ran run` with the network and the campaign stubbed out.

    Source-level assertions would not have caught the regression this guards:
    the wiring was silently replaced with the terminal stepper by an unrelated
    edit, and every existing test still passed because none of them exercised
    the CLI.
    """
    import asyncio as aio

    from typer.testing import CliRunner

    from jev_ran import __main__ as cli

    captured: dict = {}

    class FakeHandle:
        url = "http://127.0.0.1:9999"

        def __await__(self):
            async def done():
                return None

            return done().__await__()

        async def stop(self):
            return None

    async def fake_serve(board, host="127.0.0.1", port=8090):
        captured["board"] = board
        return FakeHandle()

    async def fake_campaign(settings, journal, **kw):
        captured.update(kw)
        return "stubbed"

    monkeypatch.setattr(cli, "serve", fake_serve)
    monkeypatch.setattr(cli, "run_campaign", fake_campaign)
    monkeypatch.setattr(aio, "run", lambda coro: aio.new_event_loop().run_until_complete(coro))

    result = CliRunner().invoke(cli.app, argv)
    return result, captured


def test_cli_web_mode_wires_the_browser_stepper(monkeypatch, tmp_path):
    from jev_ran.web import WebStepper

    monkeypatch.setenv("JEVRAN_RUN_DIR", str(tmp_path))
    monkeypatch.setenv("TYPESAFE_API_KEY", "test")
    result, captured = _run_cli(monkeypatch, ["run", "--web", "--dry-run"])

    assert result.exit_code == 0, result.output
    stepper = captured.get("stepper")
    assert isinstance(stepper, WebStepper), f"web mode must drive pacing, got {stepper!r}"
    assert stepper.mode == "paused", "the campaign must wait for Ran to be set up"
    assert captured["board"].stepper is stepper, "the dashboard must expose the controls"
    assert captured["board"].meta()["controllable"] is True


def test_cli_web_auto_starts_running(monkeypatch, tmp_path):
    monkeypatch.setenv("JEVRAN_RUN_DIR", str(tmp_path))
    monkeypatch.setenv("TYPESAFE_API_KEY", "test")
    _, captured = _run_cli(monkeypatch, ["run", "--web", "--web-auto", "--dry-run"])
    assert captured["stepper"].mode == "auto"


# --- the tactic narrowing that precedes the action ----------------------


def test_tactic_decision_is_rendered_before_the_action():
    """The loop narrows by tactic first; showing only the action hides why
    those particular options were on offer."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        page = client.get("/").text
        js = client.get("/static/app.js").text

    # Tactic sits directly above the action - they are consecutive steps of one
    # decision, and nothing informational belongs between them.
    assert page.index('id="tactic"') < page.index('id="action"')
    between = page[page.index('id="tactic"') : page.index('id="action"')]
    assert 'id="gauges"' not in between, "metrics must not interrupt tactic -> action"
    # Jev's scores follow the action they scored, inside the same card: reading
    # one decision should not mean reading three places.
    assert page.index('id="action"') < page.index('id="gauges"')
    assert "Jev" in page[page.index('id="dist"') : page.index('id="gauges"')]
    assert "renderTactic" in js
    # Fed by the tactic subquestion and the shortlist that followed it.
    assert 'r.question === "tactic"' in js
    assert 'case "candidates.built":' in js and "state.narrowing = r" in js
    # Cleared each turn so last turn's narrowing is never shown beside this
    # turn's action.
    assert 'case "turn.start":' in js and "state.tactic = null" in js
    # A pool small enough to show whole is never narrowed, so no tactic was
    # chosen. There is no decision to report and the row disappears - a line
    # explaining why a line is empty is worse than no line.
    assert "not narrowed" not in js


async def test_tactic_subquestion_reaches_the_browser():
    dash = WebDashboard()
    dash.ingest(
        make_record(
            "jev.subquestion",
            question="tactic",
            answer="Discovery",
            confidence=0.86,
            options={"Discovery": 127, "Credential Access": 28},
            detail={"probabilities": {"Discovery": 0.86, "Credential Access": 0.14}},
        )
    )
    async with running(dash) as base:
        rec = await first_event(base)

    assert rec["question"] == "tactic"
    assert rec["answer"] == "Discovery"
    assert rec["detail"]["probabilities"]["Discovery"] == 0.86


# --- shutdown -----------------------------------------------------------


async def test_an_open_stream_does_not_block_shutdown():
    """Ctrl-C used to hang forever with a browser tab connected.

    An SSE response never ends by itself, so uvicorn's graceful shutdown waited
    on it. uvicorn captures SIGINT, so hammering Ctrl-C did nothing either.
    """
    import time

    dash = WebDashboard()
    handle = await serve_free_port(dash)
    async with httpx.AsyncClient(base_url=handle.url, timeout=30) as client:
        async with client.stream("GET", "/api/stream") as resp:
            assert resp.status_code == 200
            started = time.monotonic()
            await asyncio.wait_for(handle.stop(), timeout=10)
            assert time.monotonic() - started < 6, "shutdown waited on the open stream"


async def test_sigint_path_also_releases_streams():
    """Ctrl-C reaches uvicorn directly and sets should_exit without calling
    stop(), so the streams have to watch that flag themselves."""
    dash = WebDashboard()
    handle = await serve_free_port(dash)
    async with httpx.AsyncClient(base_url=handle.url, timeout=30) as client:
        async with client.stream("GET", "/api/stream") as resp:
            assert resp.status_code == 200
            handle.server.should_exit = True  # what SIGINT does
            await asyncio.wait_for(handle.task, timeout=10)
    assert dash.should_stop is not None and dash.should_stop()


async def serve_free_port(dash):
    import socket as sk

    from jev_ran.web import serve

    with sk.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return await serve(dash, port=port)


# --- resetting harness state to match a reset campaign ------------------


def test_reset_memory_clears_everything_learned():
    """Ran's campaign can be reset from its own UI; the harness has no signal
    for that, so its accumulated knowledge has to be cleared explicitly."""
    from jev_ran.brain.capabilities import CapabilityMemory
    from jev_ran.brain.memory import FailureMemory, ProcedureMemory
    from jev_ran.loop import CampaignRunner

    runner = CampaignRunner.__new__(CampaignRunner)
    runner.history = [{"turn": 1, "ttp": "a", "target": "t"}]
    runner.failures = FailureMemory()
    runner.failures.record("a", "t", {}, turn=1, http_status=400, error="bad", procedure_id="p")
    runner.procedures = ProcedureMemory()
    runner.procedures.record("a", "t", "p", "binary missing")
    runner.capabilities = CapabilityMemory()
    runner.capabilities.record_missing("t", "nmap", "not found")
    runner.failures_seen = 3

    written = []
    runner.journal = type("J", (), {"turn": 1, "write": lambda self, k, **kw: written.append(kw)})()
    # A reset also frees a campaign held because the world stopped moving: it is
    # one of the few things an operator can do that makes the campaign viable
    # again, and ending there left nothing for it to resume.
    runner.stepper = WebStepper()

    cleared = runner.reset_memory()

    assert cleared == {
        "actions_in_history": 1,
        "given_up_pairs": 1,
        "failed_procedures": 1,
        "missing_tools": 1,
    }
    assert runner.history == []
    assert runner.failures.failures == {}
    assert runner.procedures.failures == {}
    assert runner.capabilities.missing == {}
    assert written and written[0]["action"] == "reset"
    assert "resumed" in written[0], "the reset says whether it restarted anything"


async def test_reset_endpoint_clears_and_tells_every_tab():
    dash = WebDashboard()
    calls = []

    def fake_reset():
        calls.append(1)
        return {
            "actions_in_history": 4,
            "given_up_pairs": 1,
            "failed_procedures": 2,
            "missing_tools": 1,
        }

    dash.on_reset = fake_reset

    async with running(dash) as base:
        listening = asyncio.create_task(events(base, want=1))
        await asyncio.sleep(0.2)
        async with httpx.AsyncClient(base_url=base, timeout=5) as c:
            body = (await c.post("/api/reset")).json()
        seen = await asyncio.wait_for(listening, timeout=5)

    assert calls == [1]
    assert body["cleared"]["actions_in_history"] == 4
    # Connected tabs must stop rendering totals for the discarded campaign.
    assert seen[0]["kind"] == "harness.reset"
    assert seen[0]["cleared"]["given_up_pairs"] == 1


async def test_reset_without_a_campaign_is_refused():
    dash = WebDashboard()  # no on_reset wired
    async with running(dash) as base, httpx.AsyncClient(base_url=base, timeout=5) as c:
        assert (await c.get("/api/meta")).json()["resettable"] is False
        assert (await c.post("/api/reset")).status_code == 409


def test_reset_button_is_present_and_clears_the_rendered_state():
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        page = client.get("/").text
        js = client.get("/static/app.js").text
    assert "btnReset" in page and "Reset harness state" in page
    # One control row: reset is an icon pushed right, not a row of its own.
    row = page[page.index('id="controls"') : page.index("</div>", page.index('id="controls"'))]
    assert "btnReset" in row, "reset belongs on the pacing row"
    assert "button.icon{margin-left:auto" in page.replace("\n", "").replace(" ", "")
    assert "/api/reset" in js
    assert "confirm(" in js, "destructive and irreversible; must be confirmed"
    assert 'case "harness.reset":' in js


def test_cli_wires_reset_to_the_running_campaign(monkeypatch, tmp_path):
    monkeypatch.setenv("JEVRAN_RUN_DIR", str(tmp_path))
    monkeypatch.setenv("TYPESAFE_API_KEY", "test")
    _, captured = _run_cli(monkeypatch, ["run", "--web", "--dry-run"])
    assert captured.get("on_runner") is not None, "the dashboard must reach the runner"


# --- the tactic leads the shortlist, it does not filter it --------------


def test_shortlist_keeps_slots_for_other_tactics():
    """Which is why the chosen action is sometimes not the chosen tactic."""
    from jev_ran.brain.state import Candidate, shortlist
    from jev_ran.ran.models import TTP

    def mk(i, tactic):
        return Candidate(
            ttp=TTP.model_validate(
                {
                    "id": f"{tactic}-{i}",
                    "name": "x",
                    "description": "",
                    "tactic": tactic,
                    "techniques": [],
                    "status": "enabled",
                    "params": [],
                    "requires": {},
                    "procedures": [{"id": "p", "command": "c"}],
                }
            ),
            target=None,
            target_id=f"t{i}",
        )

    pool = [mk(i, "Discovery") for i in range(20)] + [
        mk(i, "Privilege Escalation") for i in range(20, 26)
    ]
    picked = shortlist(pool, limit=12, focus_tactic="Discovery")
    tactics = [c.ttp.tactic for c in picked]

    assert len(picked) == 12
    assert tactics.count("Discovery") < 12, "the focus must not fill every slot"
    assert "Privilege Escalation" in tactics, "alternatives are deliberately kept"


def test_options_carry_their_tactic_and_divergence_is_flagged():
    """A Discovery narrowing followed by a Privilege Escalation action reads as
    a bug unless the options say which tactic each belongs to."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        page = client.get("/").text
        js = client.get("/static/app.js").text

    assert "state.tacticOf" in js, "each option needs its tactic"
    assert "tag other" in js or '"other"' in js
    assert ".tag.other" in page, "options outside the focus are styled differently"
    # The label must not claim the action came from the chosen tactic; when it
    # did not, the tactic it came from is named.
    assert "chosen within it" not in js
    assert '`action <span class="warn">· ${chosenTactic}</span>`' in js
    # The shortlist composition is given as numbers, not a sentence.
    assert "${inFocus} ${t.answer}, ${tactics.length - inFocus} other" in js


# --- a tie-break must name the model and its pick -----------------------


def test_tie_break_names_the_model_and_what_it_chose():
    """`tie-break by delegate` says neither which model nor what it picked -
    and the action already shown *is* the delegate's pick, so it reads as
    though Jev chose it."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text

    # The adjudication record is kept separately from argument-filling calls.
    assert 'r.purpose !== "adjudicate"' in js, "only the tie-break is a decision"
    assert "state.adjudication" in js
    # The pill shows the model name rather than the word "delegate", and sits on
    # the action line so attribution is immediate.
    assert "adj.model" in js
    assert "${badge}${chosen" in js, "the decider badge sits on the action line"
    # An override names only what it displaced: the chosen action is already
    # the headline, and repeating it there read as agreement.
    assert "overruled Jev's pick" in js
    assert "chose</span> <b>${adj.chosen}" not in js
    # Agreement does not repeat the action under itself.
    assert "approves this pick" in js
    assert "same as Jev's top pick" not in js
    # Cleared each turn.
    assert "state.adjudication = null" in js


def test_the_untried_pair_count_is_gone():
    """Two units in one row (entities vs action/target pairs) confused more
    than it explained."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text
    assert "untried_actions_available" not in js
    assert "untargeted" in js, "the entity count is still useful"


def test_journal_tail_attributes_decisions():
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text
    assert "by ${r.decided_by}" in js  # harness retry vs jev vs delegate
    assert "r.model ? ` (${r.model})`" in js


# --- stale browser assets ------------------------------------------------


def test_the_page_stamps_its_script_with_a_content_hash():
    """A cached app.js survives an upgrade and renders the old UI against new
    data - everything still works, it just shows what it used to show."""
    import re

    from jev_ran.web.server import asset_version

    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        page = client.get("/")

    stamped = re.search(r'src="/static/app\.js\?v=(\w+)"', page.text)
    assert stamped, "the script tag must carry a version"
    assert stamped.group(1) == asset_version()
    # The page itself must never be cached, or the stamp never changes either.
    assert page.headers["cache-control"] == "no-store"


def test_the_stamp_changes_when_the_assets_change(tmp_path, monkeypatch):
    from jev_ran.web import server as srv

    before = srv.asset_version()
    original = (srv.STATIC / "app.js").read_text(encoding="utf-8")
    try:
        (srv.STATIC / "app.js").write_text(original + "\n// touched\n", encoding="utf-8")
        assert srv.asset_version() != before
    finally:
        (srv.STATIC / "app.js").write_text(original, encoding="utf-8")
    assert srv.asset_version() == before


# --- the browser assets must actually parse -----------------------------


def test_app_js_is_syntactically_valid():
    """A syntax error takes the whole page down silently.

    `boot()` sets the iframe src, so an unparseable script leaves Ran's UI blank
    with no error anywhere the harness can see - it looks like the iframe broke.
    Caught in review only by luck; caught here by construction.
    """
    import shutil
    import subprocess

    from jev_ran.web.server import STATIC

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed; cannot syntax-check the browser assets")

    result = subprocess.run(
        [node, "--check", str(STATIC / "app.js")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"app.js does not parse:\n{result.stderr}"


def test_the_page_sets_the_iframe_from_meta():
    """The one thing that must survive: Ran's UI has to load."""
    dash = WebDashboard(ran_url="http://localhost:8080")
    with TestClient(dash.app()) as client:
        page = client.get("/").text
        js = client.get("/static/app.js").text
        assert client.get("/api/meta").json()["ranUrl"] == "http://localhost:8080"

    assert '<iframe id="ran"' in page
    assert '$("ran").src = state.meta.ranUrl' in js


def test_the_stance_is_not_shown_on_the_action():
    """It is a pure function of the chosen action's tactic - which the
    distribution already tags - and no decision reads it."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text
    assert "STANCE_MEANING" not in js
    assert "${badge}${chosen" in js


# --- vertical space in a narrow column ----------------------------------


def test_the_waiting_line_is_itself_the_disclosure():
    """One line, collapsed, that expands to the payload - rather than a status
    line with a second tiny label underneath it."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        page = client.get("/").text
        js = client.get("/static/app.js").text

    assert '<details id="waiting">' in page
    assert "<summary>waiting at" in page
    assert 'id="waitName"' in page
    # No `open` attribute: collapsed until asked for.
    head = page[page.index('id="waiting"') : page.index('id="waiting"') + 40]
    assert "open>" not in head
    assert '$("waiting").open = false' in js, "collapsed on load, every load"
    # The separate per-checkpoint sub-label is gone.
    assert "WAIT_DETAIL_LABEL" not in js


def test_the_objective_does_not_occupy_the_column():
    """Set once, read rarely; a tooltip is enough."""
    dash = WebDashboard(objective="reach cluster-admin", guidance="focus on the worker")
    with TestClient(dash.app()) as client:
        page = client.get("/").text
        js = client.get("/static/app.js").text

    assert 'id="objective" style="display:none"' in page
    assert '$("brand").title = state.meta.objective' in js
    # Operator guidance is different: short, intentional, and worth seeing.
    assert "state.meta.guidance" in js and '$("objective").style.display = ""' in js


def test_the_stop_selector_is_driven_by_the_server():
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        page = client.get("/").text
        js = client.get("/static/app.js").text

    # Behind a gear in the card's corner, not a disclosure in the flow: opening
    # it used to push the pacing buttons down, right where the cursor was.
    assert '<div id="stopsWrap" hidden>' in page and 'id="btnStops"' in page
    # Collapsed by default: it is a setting, not something read each turn.
    assert "open>" not in page[page.index("stopsWrap") : page.index("stopsWrap") + 40]
    # The list comes from status(), so the UI has no hard-coded checkpoint names.
    assert "renderStops(st.checkpoints)" in js
    assert 'control("stops"' in js
    assert "jev.stops" in js, "the choice should survive a reload"


async def test_selected_stops_round_trip_over_http():
    from jev_ran.web import WebStepper

    dash = WebDashboard()
    pacer = WebStepper()
    dash.attach_stepper(pacer)

    async with running(dash) as base, httpx.AsyncClient(base_url=base, timeout=5) as c:
        body = (
            await c.post("/api/control", json={"action": "stops", "stops": ["state", "execute"]})
        ).json()
    assert pacer.step_at == {"state", "execute"}
    enabled = {c["name"] for c in body["checkpoints"] if c["enabled"]}
    assert enabled == {"state", "execute"}


def test_a_paused_campaign_does_not_claim_to_be_waiting_for_jev():
    """It was reported as stuck: the panels said "waiting for Jev…" while the
    loop was in fact paused on the operator at a checkpoint."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text
        page = client.get("/").text

    assert "waiting for Jev" not in js and "waiting for Jev" not in page
    assert "paused — press Step" in js
    # Step becomes the highlighted affordance while paused.
    assert '$("btnStep").classList.toggle("on", phase === "waiting")' in js


def test_the_action_shown_is_the_one_that_will_run():
    """When the delegate overrules, the headline was Jev's pick under the
    delegate's badge - so the action that actually ran was never displayed, and
    the override line repeated the same name."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text

    # The executed action comes from the route decision, falling back to Jev's.
    assert "const chosen = r.chosen || (adj && adj.chosen) || v.choice_key" in js
    assert "${badge}${chosen ?? " in js
    # The distribution highlights what ran, not what Jev preferred.
    assert "const won = k === chosen" in js
    # And the tactic-divergence check judges the executed action.
    assert "state.tacticOf[chosen]" in js


# --- one Step is one checkpoint ---------------------------------------------


def test_step_clicks_do_not_bank_up():
    """Twelve turns ran unattended because twelve clicks had been banked.

    The operator clicked Step while a turn was in flight - turns that abandoned
    in under a second and showed nothing - and every click bought another free
    pass through a later checkpoint.
    """
    from jev_ran.web.control import WebStepper

    s = WebStepper()
    for _ in range(12):
        s.control("step")
    assert s.permits == 1


async def test_a_banked_permit_releases_exactly_one_checkpoint():
    from jev_ran.web.control import WebStepper

    s = WebStepper(step_at={"state"})
    s.control("step")  # pressed while the campaign is between checkpoints

    await asyncio.wait_for(s.checkpoint("state", "turn 1"), 0.5)
    assert s.permits == 0

    # The next turn must block until the operator says so again.
    blocked = asyncio.ensure_future(s.checkpoint("state", "turn 2"))
    await asyncio.sleep(0)
    assert not blocked.done()
    s.control("step")
    await asyncio.wait_for(blocked, 0.5)


async def test_deselecting_the_pending_stop_releases_it_once():
    from jev_ran.web.control import WebStepper

    s = WebStepper(step_at={"state"})
    waiting = asyncio.ensure_future(s.checkpoint("state", "turn 1"))
    await asyncio.sleep(0)
    s.control("stops", ["execute"])
    await asyncio.wait_for(waiting, 0.5)
    assert s.permits == 0, "releasing a deselected stop must not leave a spare permit"


def test_restoring_stop_points_does_not_disable_the_controls():
    """On a restart every button came back disabled.

    `boot()` restores the saved stop points before the EventSource is opened.
    Routed through the pacing path, that call greyed out all four buttons and
    then waited for a `control.status` nobody was subscribed to yet, so they
    never came back.
    """
    with TestClient(WebDashboard(stepper=WebStepper()).app()) as client:
        js = client.get("/static/app.js").text
    assert 'const pacing = action !== "stops"' in js
    assert "if (pacing) busy(action);" in js, "changing stop points must not blank the buttons"
    assert "if (!pacing) renderControls(await r.json());" in js, (
        "its response is authoritative; it must not depend on the SSE stream"
    )


def test_the_control_endpoint_answers_stops_with_the_full_status():
    """Because the browser now renders that response directly."""
    dash = WebDashboard(stepper=WebStepper())
    with TestClient(dash.app()) as client:
        body = client.post("/api/control", json={"action": "stops", "stops": ["execute"]}).json()
    assert body["can"] == {"step": True, "auto": True, "pause": False, "stop": False}
    assert [c["name"] for c in body["checkpoints"] if c["enabled"]] == ["execute"]


def test_an_abandoned_action_says_so_and_why():
    """A blocked action never reaches Ran, and the panel rendered it exactly
    like one about to run - the refusal existed only as one line in the log,
    with the reason truncated."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text
        css = client.get("/static/index.html").text

    assert 'const abandoned = r.action === "abandon"' in js
    assert '<span class="pill blocked">not run</span>' in js
    assert '(r.reasons || []).join("; ") || r.reason' in js, "show Ran's own reason, not a summary"
    assert ".pill.blocked{" in css and ".blocked-why{" in css


def test_executed_counts_what_reached_ran():
    """An abandoned turn emits `route.decision execute` before it is abandoned,
    so counting the routing counted actions that never ran."""
    dash = WebDashboard()
    with TestClient(dash.app()) as client:
        js = client.get("/static/app.js").text

    assert 'if (r.action === "execute") state.totals.executed++;' not in js
    assert 'case "ran.request":' in js
    assert "state.sentThisTurn = true; state.totals.executed++;" in js
    # A procedure fallback sends a second request for the same decision.
    assert "if (!state.sentThisTurn)" in js
    assert 'row("not run", t.abandoned' in js


# --- nothing happens until the operator says so ------------------------------


async def test_the_campaign_holds_before_it_reads_anything():
    """The first turn decided against a cluster still being set up - no
    listener, the second host not connected - so `create-listener` was the only
    action that ever looked sensible."""
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    gate = asyncio.ensure_future(pacer.await_start())
    await asyncio.sleep(0)
    assert not gate.done()

    st = pacer.status()
    assert st["waiting"] == "start"
    assert st["phase"] == "waiting", "Step is highlighted while it holds"
    assert st["can"] == {"step": True, "auto": True, "pause": False, "stop": False}

    pacer.control("step")
    await asyncio.wait_for(gate, 0.5)
    assert pacer.permits == 0, "the first Step opens the gate; it does not also buy a turn"


async def test_auto_starts_without_a_confirmation():
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    pacer.control("auto")
    await asyncio.wait_for(pacer.await_start(), 0.5)


async def test_the_start_gate_is_not_one_of_the_per_turn_stops():
    """Unticking every checkpoint must not make the campaign start by itself."""
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    pacer.control("stops", [])
    gate = asyncio.ensure_future(pacer.await_start())
    await asyncio.sleep(0)
    assert not gate.done()
    assert "start" not in [c["name"] for c in pacer.status()["checkpoints"]]
    pacer.control("stop")
    await asyncio.wait_for(gate, 0.5)


def test_the_gate_comes_before_anything_reads_ran():
    import inspect

    from jev_ran import loop as loop_module

    src = inspect.getsource(loop_module.CampaignRunner.run)
    gate = src.index("await self.stepper.await_start()")
    assert gate < src.index("await self.events.start()")
    assert gate < src.index("while True:")
    # Stopping at the gate ends the campaign rather than running turn 1.
    assert "stopped by operator before the first turn" in src


async def test_loading_the_page_does_not_start_the_campaign():
    """`boot()` restores the saved stop points on every load. The start gate is
    never in `step_at`, so the release meant for a de-selected checkpoint fired
    on it and the campaign began before anyone pressed anything."""
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    gate = asyncio.ensure_future(pacer.await_start())
    await asyncio.sleep(0)

    pacer.control("stops", ["state", "execute"])
    await asyncio.sleep(0)
    assert not gate.done(), "restoring stop points must not open the gate"
    assert pacer.permits == 0

    pacer.control("stops", [])  # every checkpoint unticked
    await asyncio.sleep(0)
    assert not gate.done()
    assert pacer.permits == 0

    pacer.control("step")
    await asyncio.wait_for(gate, 0.5)


def test_the_page_survives_a_reset_and_says_why_it_ends():
    """Driven in a stub DOM, because the bugs that shipped here - a duplicate
    `const` that blanked the page, a restore-on-load that disabled every button -
    are invisible to a test that greps the source."""
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")

    tests = Path(__file__).parent
    out = subprocess.run(
        [node, str(tests / "dom_harness.mjs"), str(tests.parent / "jev_ran/web/static/app.js")],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert out.returncode == 0, out.stderr
    lines = {
        line[:26].strip(): line[26:].strip()
        for line in out.stdout.splitlines()
        if not line.startswith("phase:")
    }
    live = "Step=on Auto=on Pause=OFF Stop=on Reset=on"
    assert lines["after boot"] == live
    assert lines["after reset click"] == live, "resetting must not kill the controls"
    assert lines["after harness.reset SSE"] == live
    # Ending genuinely does disable them - and now says so.
    assert lines["after campaign.end SSE"] == "Step=OFF Auto=OFF Pause=OFF Stop=OFF Reset=on"
    assert "restart jev-ran to run again" in out.stdout


# --- the turn budget is not a wall -------------------------------------------


def test_the_turn_budget_can_be_changed_while_the_campaign_runs():
    seen: list[int] = []
    dash = WebDashboard(max_turns=25)
    dash.on_max_turns = lambda n: (seen.append(n), {"maxTurns": n, "turn": 7})[1]

    with TestClient(dash.app()) as client:
        assert client.get("/api/meta").json()["turnsEditable"] is True
        body = client.post("/api/turns", json={"maxTurns": 80}).json()
        assert body == {"maxTurns": 80, "turn": 7}
        assert seen == [80]
        assert client.get("/api/meta").json()["maxTurns"] == 80

        # 0 lifts it entirely.
        assert client.post("/api/turns", json={"maxTurns": 0}).json()["maxTurns"] == 0
        # Negative is meaningless; it means the same as unlimited, not a wall.
        assert client.post("/api/turns", json={"maxTurns": -5}).json()["maxTurns"] == 0
        assert client.post("/api/turns", json={"maxTurns": "many"}).status_code == 400


def test_the_budget_endpoint_says_so_when_no_campaign_is_attached():
    with TestClient(WebDashboard().app()) as client:
        assert client.get("/api/meta").json()["turnsEditable"] is False
        assert client.post("/api/turns", json={"maxTurns": 5}).status_code == 409


def test_the_loop_reads_the_budget_every_turn():
    """`for turn in range(1, max_turns + 1)` evaluates the budget once, so
    raising it mid-campaign would have changed nothing."""
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner.run)
    assert "for turn in range(" not in src
    assert "budget = self.settings.max_turns" in src
    assert "if budget and spent >= budget:" in src, "0 means no budget"


def test_an_unlimited_campaign_reports_no_countdown():
    """`turns_remaining: 0` would read as the exact opposite of unlimited."""
    from jev_ran.brain.directive import Directive
    from jev_ran.brain.state import project_state
    from jev_ran.ran.models import Graph

    args = dict(
        graph=Graph(nodes=[], edges=[]),
        directive=Directive(objective="o"),
        history=[],
        pool=[],
        environment_learned=[],
        missing_tools={},
    )
    assert project_state(turn=3, max_turns=25, **args)["turns_remaining"] == 22
    assert project_state(turn=3, max_turns=0, **args)["turns_remaining"] == "unlimited"


def test_the_budget_input_is_wired():
    with TestClient(WebDashboard().app()) as client:
        js = client.get("/static/app.js").text
        html = client.get("/static/index.html").text
    assert 'id="maxTurns"' in html
    assert '$("maxTurns").onchange = setMaxTurns;' in js
    assert 'case "harness.turns":' in js, "other tabs follow the change"
    assert 'document.activeElement !== $("maxTurns")' in js, "do not fight what is being typed"


async def test_a_spent_turn_budget_is_a_pause_not_an_end():
    """Ending there made the budget unraisable: `run()` had returned, so
    raising `max turns` in the dashboard afterwards had nothing to resume."""
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    gate = asyncio.ensure_future(pacer.await_start("turn budget of 25 reached", "budget"))
    await asyncio.sleep(0)
    assert not gate.done()
    assert pacer.status()["waiting"] == "budget"
    assert pacer.status()["waitingTitle"] == "turn budget of 25 reached"

    # Raising the budget releases exactly this gate.
    assert pacer.release("budget") is True
    assert await asyncio.wait_for(gate, 0.5) is True


async def test_raising_the_budget_does_not_advance_an_ordinary_checkpoint():
    """It is not a Step. A campaign paused at `state` stays paused."""
    from jev_ran.web import WebStepper

    pacer = WebStepper(step_at={"state"})
    waiting = asyncio.ensure_future(pacer.checkpoint("state", "turn 4"))
    await asyncio.sleep(0)

    assert pacer.release("budget") is False
    await asyncio.sleep(0)
    assert not waiting.done()
    assert pacer.permits == 0

    pacer.control("step")
    await asyncio.wait_for(waiting, 0.5)


async def test_releasing_a_gate_nobody_is_at_banks_nothing():
    from jev_ran.web import WebStepper

    pacer = WebStepper()
    assert pacer.release("budget") is False
    assert pacer.permits == 0


def test_an_unattended_campaign_still_stops_at_its_budget():
    """A budget is only a budget if it holds when nobody is watching."""
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._hold_at_budget)
    assert "held and not self.stepper.quit_requested" in src

    run = inspect.getsource(CampaignRunner.run)
    assert "if not await self._hold_at_budget(spent, budget):" in run
    assert '"turn budget exhausted"' in run
    # Held, then re-checked rather than assumed raised - so holding again is
    # what happens if the operator did not raise it.
    assert run.index("_hold_at_budget") < run.index("continue")


def test_raising_the_budget_resumes_only_when_it_was_raised():
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner.set_max_turns)
    assert "raised = now == 0 or now > was" in src, "0 is unlimited, which is a raise"
    assert "self.stepper.release(BUDGET_GATE)" in src


def test_the_budget_hold_says_what_to_do_about_it():
    """Held at the budget, the pacing buttons alone do not say that the thing
    needed is a number rather than a Step."""
    with TestClient(WebDashboard().app()) as client:
        js = client.get("/static/app.js").text
    assert 'st.waiting === "budget" ? "raise max turns to continue"' in js


def test_the_prompt_behind_a_delegate_decision_is_inspectable():
    """Without it there is no way to tell a model reasoning badly from a model
    reasoning correctly about something the harness got wrong."""
    with TestClient(WebDashboard().app()) as client:
        js = client.get("/static/app.js").text
        css = client.get("/static/index.html").text
    assert "function sentToModel(adj)" in js
    assert "(adj.exchange || {}).prompt" in js
    assert "sentToModel(adj) +" in js, "rendered under the adjudication"
    # A JSON blob full of quotes and angle brackets must not become markup.
    assert "function esc(text)" in js
    assert "<pre>${esc(prompt)}</pre>" in js
    assert ".sent pre{" in css


def test_a_campaign_waiting_on_purpose_does_not_read_as_stuck():
    with TestClient(WebDashboard().app()) as client:
        js = client.get("/static/app.js").text
    assert 'st.waiting === "idle" ? st.waitingTitle' in js


def test_the_shortcuts_are_on_the_buttons_they_belong_to():
    """They were a separate line of text beside the controls, which is a row of
    UI explaining another row of UI."""
    with TestClient(WebDashboard().app()) as client:
        html = client.get("/static/index.html").text
    assert 'id="btnStep" class="primary" title="Advance one checkpoint (n)"' in html
    assert 'id="btnAuto" title="Run without stopping (a)"' in html
    assert 'id="btnPause" title="Stop at the next checkpoint (p)"' in html
    assert "cannot be resumed" in html, "Stop has no shortcut; say what it does"
    assert "<kbd>" not in html, "and the line it replaced is gone"


def test_a_decision_is_readable_in_one_place():
    """It was three cards - the checkpoint payload, the choice, and Jev's
    scores - so understanding one decision meant reading three."""
    with TestClient(WebDashboard().app()) as client:
        html = client.get("/static/index.html").text

    card = html[html.index("<h2>Current decision</h2>") : html.index("<h2>Campaign</h2>")]
    for part in ('id="waiting"', 'id="tactic"', 'id="action"', 'id="dist"', 'id="gauges"'):
        assert part in card, part
    assert "<h2>Metrics</h2>" not in html, "folded in, not left beside it"


def test_the_gauge_turns_red_where_the_loop_actually_waits():
    """It claimed 0.5 long after the threshold moved to 0.25."""
    dash = WebDashboard(wait_below=0.25)
    with TestClient(dash.app()) as client:
        assert client.get("/api/meta").json()["waitBelow"] == 0.25
        js = client.get("/static/app.js").text
    assert 'gauge("worth doing"' in js
    assert "state.meta.waitBelow ?? 0.25" in js


def test_the_target_is_named_in_its_own_line():
    """`action->target` is one string in every record; reading the target off
    the end of it is not the same as being told what is being aimed at."""
    with TestClient(WebDashboard().app()) as client:
        html = client.get("/static/index.html").text
        js = client.get("/static/app.js").text
    card = html[html.index("<h2>Current decision</h2>") : html.index("<h2>Campaign</h2>")]
    assert 'id="target"' in card
    assert card.index('id="target"') < card.index('id="action"'), "target leads the action"
    assert 'String(chosen || "").split("->")[1]' in js
    # And it says what is known about it, not just the id.
    assert "known.compromised" in js and "known.kind" in js


def test_a_fact_is_one_line_of_label_and_value():
    """`target` / `c2/ran` / `tactic` / `not narrowed · all 1 actions` was four
    lines to say two things, one of which said nothing."""
    with TestClient(WebDashboard().app()) as client:
        html = client.get("/static/index.html").text
        js = client.get("/static/app.js").text

    assert '<span class="k">target</span><span class="v" id="target">' in html
    assert '<span class="k">tactic</span>' in js
    assert ".fact{display:flex" in html
    # An un-narrowed pool has no tactic decision, so it shows nothing at all.
    assert "not narrowed" not in js
    assert 'box.innerHTML = "";' in js


def test_the_scores_are_separated_from_the_options_they_judge():
    with TestClient(WebDashboard().app()) as client:
        html = client.get("/static/index.html").text
        js = client.get("/static/app.js").text
    assert ".scores{margin-top:16px;padding-top:12px;border-top:" in html
    assert '<div class="scores">' in html
    # Five options; past that the tail is near-zero and reads as noise.
    assert "sort((a, b) => b[1] - a[1]).slice(0, 5)" in js


def test_a_new_turn_does_not_blank_the_decision_card():
    """Clearing at `turn.start` and refilling when Jev answers left the card
    empty for the whole call - seconds of flicker every turn. Each piece is
    replaced when its successor exists."""
    with TestClient(WebDashboard().app()) as client:
        js = client.get("/static/app.js").text

    # `summarise()` and `apply()` both switch on kind; the dispatcher is second.
    body = js[js.index("function apply(r)") :]
    start = body[body.index('case "turn.start":') : body.index('case "candidates.built":')]
    assert "state.verdict = null" not in start
    assert "state.tactic = null" not in start
    assert "state.sentThisTurn = false" in start, "per-turn counters still reset"

    decision = body[body.index('case "jev.decision":') : body.index('case "turn.start":')]
    assert "state.tactic.turn !== r.turn" in decision, "a stale tactic goes when the new one lands"
    assert "state.route = null" in decision and "state.adjudication = null" in decision


def test_an_outstanding_delegate_call_is_visible_while_it_is_outstanding():
    """It was journalled only on completion, so the dashboard sat on the last
    decision for seconds with no sign that anything was happening - or that
    what was happening was the language model rather than Jev."""
    with TestClient(WebDashboard().app()) as client:
        js = client.get("/static/app.js").text
        css = client.get("/static/index.html").text

    assert 'if (r.phase === "asked")' in js
    assert "waiting on the language model" in js
    # The number climbs rather than appearing once at the end.
    assert "function tickAsking()" in js and "setInterval" in js
    # And the completed call says what it cost.
    assert "cost ${adj.seconds}s of this turn" in js
    # Amber, because the wait is a cost rather than a status.
    assert ".asking{margin-top:6px;padding:6px 8px;border-left:2px solid var(--amber)" in css


def test_the_loop_announces_the_call_before_making_it():
    import inspect

    from jev_ran.loop import CampaignRunner

    src = inspect.getsource(CampaignRunner._route)
    asked = src.index('phase="asked"')
    assert asked < src.index("await self.delegate.adjudicate("), "announced first"
    assert 'phase="answered"' in src
    assert "seconds=round(time.monotonic() - asked_at, 1)" in src


def test_a_deliberate_wait_is_announced_even_with_nobody_stepping():
    """An unattended run passes straight through every gate, so a wait it chose
    to take looked exactly like the gap between two turns - the dashboard read
    `working...` for three and a half minutes while the campaign sat on
    `nothing worth doing yet`."""
    published: list[dict] = []
    s = WebStepper(on_change=published.append)
    s.mode = "auto"

    assert s.status()["idle"] is None
    with s.idling("nothing worth doing yet (0.23, below 0.25)"):
        assert s.status()["idle"] == "nothing worth doing yet (0.23, below 0.25)"
        # Still `running`, and still not offering a Step that frees nothing:
        # this is a wait on the world, not a gate an operator holds.
        assert s.status()["phase"] == "running"
        assert s.status()["waiting"] is None
    assert s.status()["idle"] is None
    assert [p["idle"] for p in published] == [
        "nothing worth doing yet (0.23, below 0.25)",
        None,
    ]


async def test_raising_the_budget_resumes_a_campaign_running_in_auto():
    """`auto` means "do not stop at checkpoints", not "do not stop when out of
    turns". The budget gate was skipped in auto, so the campaign ended and
    raising the limit had nothing left to resume - the journal reads
    `campaign.end: turn budget exhausted` then `turn budget 50 -> 100,
    resumed: null`."""
    import asyncio

    from jev_ran.web import WebStepper

    s = WebStepper()
    s.mode = "auto"
    s.started = True

    held = asyncio.ensure_future(s.hold_gate("budget", "turn budget of 50 reached"))
    await asyncio.sleep(0)

    st = s.status()
    assert st["phase"] == "waiting", "held for want of turns is not running"
    assert st["waiting"] == "budget"
    # The panel must not be dead: every button that could free it stays live.
    assert st["can"]["stop"] and st["can"]["step"] and st["can"]["auto"]

    assert s.release("budget") is True
    assert await held is True
    assert s.status()["phase"] == "running"
    # The release freed the gate rather than banking a permit nothing spends.
    assert s.permits == 0


async def test_a_gate_nobody_frees_is_not_released_by_stepping():
    """Step means "one more checkpoint", which is not something the budget gate
    can give. Only raising the limit frees it."""
    import asyncio

    from jev_ran.web import WebStepper

    s = WebStepper()
    s.mode = "step"
    s.started = True
    held = asyncio.ensure_future(s.hold_gate("budget", "turn budget of 50 reached"))
    await asyncio.sleep(0)

    s.control("step")
    await asyncio.sleep(0)
    assert not held.done(), "a Step does not conjure more turns"

    s.control("stop")
    assert await held is False


def test_the_pacing_buttons_never_move():
    """The phase line sized to its content, so every message appearing or
    vanishing shifted the buttons under the cursor - and the `stop at`
    disclosure sat directly below them, so the misclick landed on it."""
    from pathlib import Path

    css = Path("jev_ran/web/static/index.html").read_text()
    assert "#phase{min-height:30px;max-height:30px" in css, "the line is a fixed height"
    assert "line-clamp:2" in css, "a long reason is clamped, not allowed to grow"

    js = Path("jev_ran/web/static/app.js").read_text()
    # Nothing in that line restates the phase; the card title already says it.
    assert 'between: "",' in js
    assert '$("phase").title = why' in js, "the full text stays available on hover"


async def test_a_campaign_that_ran_out_of_patience_holds_instead_of_ending():
    """Run `20261001T085221` ended at 09:02:47 because nothing in Ran changed
    for 300s. The operator pressed Reset at 11:26 and every button stayed dead:
    `run()` had returned two and a half hours earlier, so Reset cleared memory
    for a loop that no longer existed."""
    import asyncio

    from jev_ran.web import WebStepper

    s = WebStepper()
    s.mode = "auto"
    s.started = True

    held = asyncio.ensure_future(s.hold_gate("idle-exhausted", "nothing worth doing"))
    await asyncio.sleep(0)

    st = s.status()
    assert st["phase"] == "waiting", "held, not finished"
    assert st["can"]["step"] and st["can"]["auto"] and st["can"]["stop"]

    # Reset is one of the few things that makes such a campaign viable again.
    assert s.release("idle-exhausted") is True
    assert await held is True


def test_the_idle_gate_is_what_reset_releases():
    import inspect

    from jev_ran.loop import IDLE_GATE, CampaignRunner

    assert IDLE_GATE != "budget", "a separate gate; raising turns is not the same cure"
    assert f"release(IDLE_GATE)" in inspect.getsource(CampaignRunner.reset_memory)
    # The hold now races the operator against Ran, so it lives one call down.
    assert "hold_gate(IDLE_GATE" in inspect.getsource(CampaignRunner._held_until_something_moves)


async def test_a_ran_change_frees_a_campaign_held_for_want_of_anything_to_do():
    """Run `20261004T085403` waited from 08:54, timed out at 08:59 into a hold
    the operator alone could free, and then sat through `entity-merged` and
    `facts-changed` at 09:05 - the machine it was waiting for - and through the
    two hours after. Waiting for a callback is exactly when nobody is watching.
    """
    import asyncio

    from jev_ran.loop import CampaignRunner
    from jev_ran.ran.watcher import CampaignWatcher
    from jev_ran.web import WebStepper

    runner = CampaignRunner.__new__(CampaignRunner)
    runner.stepper = WebStepper()
    runner.stepper.mode = "auto"
    runner.watcher = CampaignWatcher(stream=None)  # type: ignore[arg-type]

    held = asyncio.ensure_future(runner._held_until_something_moves("nothing worth doing"))
    for _ in range(5):  # let both sides of the race reach their waits
        await asyncio.sleep(0)
    assert runner.stepper.status()["phase"] == "waiting"

    # Ran announces something. Nobody clicked anything.
    runner.watcher.observe(type("E", (), {"event": "facts-changed", "data": {}})())
    assert await asyncio.wait_for(held, timeout=2) is True
    assert runner.stepper.status()["phase"] != "waiting", "the gate is cleared behind it"
