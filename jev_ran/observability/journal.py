"""The full campaign log.

Everything the loop does lands here as one JSON object per line: the state sent
to Jev, every question, every answer with its full probability distribution,
every delegate exchange, every Ran request and response, and every SSE event.

The same records drive the live dashboard, so what you watch and what you can
replay afterwards are the same thing by construction.
"""

from __future__ import annotations

import json
import time
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Record kinds, in rough turn order.
TURN_START = "turn.start"
STATE_PROJECTED = "state.projected"
CANDIDATES = "candidates.built"
PLAN = "plan.subgoal"
JEV_DECISION = "jev.decision"
JEV_SUBQUESTION = "jev.subquestion"
JEV_ASSESSMENT = "jev.assessment"
DELEGATE_CALL = "delegate.call"
ROUTE = "route.decision"
RAN_REQUEST = "ran.request"
RAN_RESPONSE = "ran.response"
RAN_EVENT = "ran.event"
TURN_END = "turn.end"
CAMPAIGN_END = "campaign.end"
ERROR = "error"


@dataclass(slots=True)
class JournalRecord:
    ts: str
    elapsed: float
    turn: int
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(
            {
                "ts": self.ts,
                "elapsed": round(self.elapsed, 3),
                "turn": self.turn,
                "kind": self.kind,
                **self.payload,
            },
            default=str,
        )


class Journal:
    """Append-only JSONL writer with an in-memory tail and live subscribers."""

    def __init__(self, path: Path, *, tail: int = 500, echo: bool = False) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("a", encoding="utf-8")
        self._start = time.monotonic()
        self._subscribers: list[Callable[[JournalRecord], None]] = []
        self.records: deque[JournalRecord] = deque(maxlen=tail)
        self.turn = 0
        self.echo = echo

    def subscribe(self, fn: Callable[[JournalRecord], None]) -> None:
        self._subscribers.append(fn)

    def write(self, kind: str, **payload: Any) -> JournalRecord:
        rec = JournalRecord(
            ts=datetime.now(UTC).isoformat(timespec="milliseconds"),
            elapsed=time.monotonic() - self._start,
            turn=self.turn,
            kind=kind,
            payload=payload,
        )
        line = rec.to_json()
        self._fh.write(line + "\n")
        self._fh.flush()  # a killed campaign must still leave a complete log
        self.records.append(rec)
        if self.echo:
            print(line, flush=True)
        for fn in self._subscribers:
            try:
                fn(rec)
            except Exception:  # noqa: BLE001 - observers never break the loop
                pass
        return rec

    def close(self) -> None:
        if not self._fh.closed:
            self._fh.close()

    def __enter__(self) -> Journal:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def read_journal(path: Path) -> Iterator[JournalRecord]:
    """Re-read a campaign log, for replay or post-hoc analysis."""
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            yield JournalRecord(
                ts=obj.pop("ts", ""),
                elapsed=obj.pop("elapsed", 0.0),
                turn=obj.pop("turn", 0),
                kind=obj.pop("kind", "unknown"),
                payload=obj,
            )
