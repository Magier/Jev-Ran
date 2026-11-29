"""Browser dashboard: Ran's own UI beside the harness's reasoning.

The TUI shows what Jev decided; Ran's web UI shows what happened to the cluster.
Watching a campaign means correlating the two, which is awkward across a
terminal and a browser tab. This serves one page with Ran embedded on the left
and the harness's decisions on the right.

It is a *view*, not a controller. The campaign runs exactly as it does under the
TUI - this subscribes to the same Journal and renders the same records, so
nothing is shown here that is not also on disk. Ran is reached directly by the
browser rather than proxied, because Ran sets no frame-blocking headers and a
proxy would only add a way for the two views to disagree.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import hashlib
import json
import socket
import subprocess
from collections import deque
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from ..observability.journal import Journal, JournalRecord
from .control import WebStepper

STATIC = Path(__file__).parent / "static"

# Bumped whenever the browser-facing API changes shape. Static files are read
# from disk per request while routes are fixed at process start, so a server
# left running across an upgrade serves a new page against an old API - the
# buttons appear and every control POST 404s. The page checks this and says so
# instead of failing silently.
API_VERSION = 5


def asset_version() -> str:
    """Short content hash of the browser assets, used to bust the cache."""
    digest = hashlib.sha256()
    for name in sorted(p.name for p in STATIC.glob("*")):
        digest.update((STATIC / name).read_bytes())
    return digest.hexdigest()[:10]


@dataclass
class WebDashboard:
    """Fans Journal records out to every connected browser."""

    ran_url: str = "http://localhost:8080"
    campaign_id: str = ""
    objective: str = ""
    guidance: str = ""
    jev_model: str = ""
    delegate_name: str = ""
    dry_run: bool = False
    max_turns: int = 0
    # The threshold the loop waits below, so the gauge colours match the
    # decision rather than a number hardcoded in the page.
    wait_below: float = 0.25
    log_path: str = ""

    # Set when the dashboard also drives pacing rather than only observing.
    stepper: WebStepper | None = None
    # True once the server is winding down. An SSE stream never ends by itself,
    # so without this uvicorn's graceful shutdown waits on it forever and Ctrl-C
    # appears to do nothing - uvicorn captures SIGINT, so repeated presses do
    # not help either.
    should_stop: Callable[[], bool] | None = None
    # Clears the harness's accumulated campaign knowledge, for when Ran's own
    # campaign has been reset from the embedded UI.
    on_reset: Callable[[], dict[str, Any]] | None = None
    # Changes the turn budget while the campaign runs. 0 lifts it entirely.
    on_max_turns: Callable[[int], dict[str, Any]] | None = None

    _clients: list[asyncio.Queue[str]] = field(default_factory=list, init=False)
    # Replayed to a browser that connects mid-campaign, so a late tab is not
    # blank until the next turn.
    _history: deque[str] = field(default_factory=lambda: deque(maxlen=400), init=False)
    _closing: asyncio.Event = field(default_factory=asyncio.Event, init=False)
    finished: str = ""

    def begin_shutdown(self) -> None:
        """Release every open stream so the server can actually close."""
        self._closing.set()

    # --- wiring ---------------------------------------------------------

    def attach(self, journal: Journal) -> None:
        journal.subscribe(self.ingest)

    def attach_stepper(self, stepper: WebStepper) -> None:
        """Let the dashboard drive pacing, and mirror its state to every tab."""
        self.stepper = stepper
        stepper.on_change = self.push

    def ingest(self, rec: JournalRecord) -> None:
        self.push(
            {
                "ts": rec.ts,
                "elapsed": round(rec.elapsed, 2),
                "turn": rec.turn,
                "kind": rec.kind,
                **rec.payload,
            },
            remember=True,
        )

    def push(self, message: dict[str, Any], *, remember: bool = False) -> None:
        """Send one message to every connected tab.

        Control status is not remembered: replaying stale pacing state to a tab
        that connects later would show it a pause that has already been released.
        """
        payload = json.dumps(message, default=str)
        if remember:
            self._history.append(payload)
        for q in list(self._clients):
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(payload)

    def meta(self) -> dict[str, Any]:
        return {
            "ranUrl": self.ran_url,
            "campaignId": self.campaign_id,
            "objective": self.objective,
            "guidance": self.guidance,
            "jevModel": self.jev_model,
            "delegate": self.delegate_name,
            "dryRun": self.dry_run,
            "maxTurns": self.max_turns,
            "waitBelow": self.wait_below,
            "logPath": self.log_path,
            "finished": self.finished,
            "controllable": self.stepper is not None,
            "mode": self.stepper.mode if self.stepper else "auto",
            "apiVersion": API_VERSION,
            "assetVersion": asset_version(),
            "resettable": self.on_reset is not None,
            "turnsEditable": self.on_max_turns is not None,
        }

    # --- routes ---------------------------------------------------------

    async def _index(self, request: Request) -> HTMLResponse:
        """Serve the page with its script stamped by content hash.

        Without this the browser keeps a cached app.js across an upgrade and
        renders the old UI against the new data - the symptom is subtle, because
        everything still works, it just shows what it used to show.
        """
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        html = html.replace('src="/static/app.js"', f'src="/static/app.js?v={asset_version()}"')
        return HTMLResponse(html, headers={"Cache-Control": "no-store"})

    async def _meta(self, request: Request) -> JSONResponse:
        return JSONResponse(self.meta())

    async def _control(self, request: Request) -> JSONResponse:
        """Step, run, pause or stop the campaign from the browser."""
        if self.stepper is None:
            return JSONResponse({"error": "this dashboard is read-only"}, status_code=409)
        body = await request.json()
        try:
            return JSONResponse(
                self.stepper.control(str(body.get("action", "")), body.get("stops"))
            )
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def _reset(self, request: Request) -> JSONResponse:
        """Forget what the harness learned, to match a campaign reset in Ran."""
        if self.on_reset is None:
            return JSONResponse({"error": "no campaign attached"}, status_code=409)
        cleared = self.on_reset()
        # Tell every tab so their rendered totals do not keep describing the
        # campaign that was just discarded.
        self.push({"kind": "harness.reset", "cleared": cleared})
        return JSONResponse({"cleared": cleared})

    async def _set_turns(self, request: Request) -> JSONResponse:
        """Raise, lower or lift the turn budget without restarting."""
        if self.on_max_turns is None:
            return JSONResponse({"error": "no campaign attached"}, status_code=409)
        body = await request.json()
        try:
            turns = max(0, int(body.get("maxTurns", 0)))
        except (TypeError, ValueError):
            return JSONResponse({"error": "maxTurns must be a whole number"}, status_code=400)
        out = self.on_max_turns(turns)
        self.max_turns = turns
        # Every tab renders the budget beside the turn counter.
        self.push({"kind": "harness.turns", **out})
        return JSONResponse(out)

    async def _status(self, request: Request) -> JSONResponse:
        if self.stepper is None:
            return JSONResponse({"mode": "auto", "readOnly": True})
        return JSONResponse({**self.stepper.status(), "readOnly": False})

    async def _stream(self, request: Request) -> StreamingResponse:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=1000)
        backlog = list(self._history)
        self._clients.append(queue)

        async def events() -> AsyncIterator[bytes]:
            try:
                for item in backlog:
                    yield f"data: {item}\n\n".encode()
                ticks = 0
                while not self._closing.is_set():
                    if self.should_stop is not None and self.should_stop():
                        break
                    if await request.is_disconnected():
                        break
                    try:
                        # Short wait so shutdown is noticed promptly; a keepalive
                        # is only emitted every ~15s of genuine silence.
                        item = await asyncio.wait_for(queue.get(), timeout=1.0)
                    except TimeoutError:
                        ticks += 1
                        if ticks >= 15:
                            ticks = 0
                            yield b": keepalive\n\n"
                        continue
                    ticks = 0
                    yield f"data: {item}\n\n".encode()
            finally:
                with contextlib.suppress(ValueError):
                    self._clients.remove(queue)

        return StreamingResponse(
            events(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    def app(self) -> Starlette:
        return Starlette(
            routes=[
                Route("/", self._index),
                Route("/api/meta", self._meta),
                Route("/api/control", self._control, methods=["POST"]),
                Route("/api/reset", self._reset, methods=["POST"]),
                Route("/api/turns", self._set_turns, methods=["POST"]),
                Route("/api/status", self._status),
                Route("/api/stream", self._stream),
                # `?v=<hash>` makes each build a distinct URL, so a cached copy
                # is never reused after an edit.
                Mount("/static", StaticFiles(directory=STATIC), name="static"),
            ]
        )


class ServerHandle:
    """A running dashboard: awaitable, and shut down without a spurious traceback.

    Cancelling uvicorn mid-lifespan raises CancelledError out of its lifespan
    task and prints a traceback that reads like a crash. `stop()` asks it to
    exit instead.
    """

    def __init__(
        self,
        server: uvicorn.Server,
        task: asyncio.Task[None],
        url: str,
        dash: WebDashboard | None = None,
    ) -> None:
        self.server = server
        self.task = task
        self.url = url
        self.dash = dash

    async def stop(self) -> None:
        if self.dash is not None:
            self.dash.begin_shutdown()
        self.server.should_exit = True
        try:
            await asyncio.wait_for(asyncio.shield(self.task), timeout=5)
        except (TimeoutError, asyncio.CancelledError):
            # A stream that will not let go; do not hang the process for it.
            self.server.force_exit = True
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self.task

    def __await__(self) -> Any:
        return self.task.__await__()


class PortInUse(RuntimeError):
    """The dashboard port is taken, most often by an earlier dashboard."""

    def __init__(self, host: str, port: int, holder: str = "") -> None:
        self.host, self.port, self.holder = host, port, holder
        detail = f" (held by {holder})" if holder else ""
        super().__init__(f"{host}:{port} is already in use{detail}")


def _holder(port: int) -> str:
    """Describe whatever is listening, so the message names the culprit."""
    try:
        out = subprocess.run(
            ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fpc"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    pid = command = ""
    for line in out.splitlines():
        if line.startswith("p"):
            pid = line[1:]
        elif line.startswith("c"):
            command = line[1:]
    return f"pid {pid} ({command})" if pid else ""


def check_port(host: str, port: int) -> None:
    """Fail early and legibly rather than inside uvicorn's startup.

    Binding failure surfaces from uvicorn as SystemExit(3) wrapped in a long
    traceback, which buries the one useful fact: something else already has the
    port. Nearly always that something is a dashboard from a previous run.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((host, port))
        except OSError as exc:
            if exc.errno in (errno.EADDRINUSE, errno.EACCES):
                raise PortInUse(host, port, _holder(port)) from None
            raise


async def serve(dash: WebDashboard, host: str = "127.0.0.1", port: int = 8090) -> ServerHandle:
    """Start the dashboard in the background.

    `port=0` lets the OS choose a free one, which is the easy way out when a
    previous dashboard is still holding the default.
    """
    if port:
        check_port(host, port)
    config = uvicorn.Config(
        dash.app(),
        host=host,
        port=port,
        log_level="warning",
        access_log=False,
        # Backstop: never wait indefinitely on a connection that will not close.
        timeout_graceful_shutdown=3,
    )
    server = uvicorn.Server(config)
    # Ctrl-C reaches uvicorn's own signal handler, which sets should_exit
    # without going through stop(); the streams watch it directly.
    dash.should_stop = lambda: server.should_exit
    task = asyncio.create_task(server.serve(), name="jev-web")
    # Give uvicorn a moment to bind so the caller can print a working URL.
    for _ in range(100):
        if server.started or task.done():
            break
        await asyncio.sleep(0.05)
    if task.done() and task.exception() is not None:
        raise PortInUse(host, port, _holder(port)) from task.exception()

    bound = port
    if not bound and server.servers:
        bound = server.servers[0].sockets[0].getsockname()[1]
    return ServerHandle(server, task, f"http://{host}:{bound}", dash)
