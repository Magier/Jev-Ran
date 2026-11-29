"""Subscriber for Ran's SSE feed at GET /events.

Execution is asynchronous: POST /api/action/execute returns 202 and the real
verdict lands here as a `ttp-executed` event. The loop blocks on that.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass(slots=True)
class RanEvent:
    event: str
    data: Any = None
    raw: str = ""


TERMINAL_EVENTS = {"ttp-executed", "action-failed", "execution-failed"}


@dataclass
class RanEventStream:
    """Reads /events in the background and fans out to asyncio queues."""

    base_url: str = "http://localhost:8080"
    _subscribers: list[asyncio.Queue[RanEvent]] = field(default_factory=list, init=False)
    _task: asyncio.Task[None] | None = field(default=None, init=False)
    _stop: asyncio.Event = field(default_factory=asyncio.Event, init=False)

    async def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="ran-sse")

    async def stop(self) -> None:
        self._stop.set()
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    def subscribe(self) -> asyncio.Queue[RanEvent]:
        q: asyncio.Queue[RanEvent] = asyncio.Queue(maxsize=1000)
        self._subscribers.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[RanEvent]) -> None:
        with contextlib.suppress(ValueError):
            self._subscribers.remove(q)

    def _publish(self, evt: RanEvent) -> None:
        for q in self._subscribers:
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(evt)

    async def _run(self) -> None:
        url = f"{self.base_url.rstrip('/')}/events"
        backoff = 1.0
        while not self._stop.is_set():
            try:
                timeout = httpx.Timeout(connect=10.0, read=None, write=10.0, pool=10.0)
                async with (
                    httpx.AsyncClient(timeout=timeout) as http,
                    http.stream("GET", url, headers={"Accept": "text/event-stream"}) as r,
                ):
                    r.raise_for_status()
                    backoff = 1.0
                    async for evt in self._parse(r.aiter_lines()):
                        self._publish(evt)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the stream must survive anything
                self._publish(RanEvent(event="stream-error", data={"error": repr(exc)}))
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30.0)

    @staticmethod
    async def _parse(lines: AsyncIterator[str]) -> AsyncIterator[RanEvent]:
        name = "message"
        buf: list[str] = []
        async for line in lines:
            line = line.rstrip("\r")
            if line.startswith("event:"):
                name = line[6:].strip()
            elif line.startswith("data:"):
                buf.append(line[5:].lstrip())
            elif line == "":
                if buf:
                    raw = "\n".join(buf)
                    try:
                        payload = json.loads(raw)
                    except json.JSONDecodeError:
                        payload = raw
                    yield RanEvent(event=name, data=payload, raw=raw)
                name, buf = "message", []
