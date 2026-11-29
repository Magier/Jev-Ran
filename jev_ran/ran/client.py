"""Async client for the Ran HTTP API.

Endpoint set mirrors /api/openapi.yaml as served by `ran emulate` on :8080.
"""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import quote

import httpx


class UnsupportedRanFeature(RuntimeError):
    """This Ran build does not implement an endpoint or parameter we asked for."""


from .models import (
    TTP,
    ActionResolution,
    AuthIdentity,
    CampaignState,
    ExecuteActionCmd,
    ExecutionResult,
    Graph,
    ScoredCandidate,
)


class RanClient:
    def __init__(self, base_url: str = "http://localhost:8080", timeout: float = 120.0) -> None:
        self.base_url = base_url.rstrip("/")
        self._http = httpx.AsyncClient(base_url=self.base_url, timeout=timeout)
        # Feature negotiation is per-server, not per-target. Without caching it,
        # a campaign with 30 entities refetches the whole armory 30 times a turn
        # just to rediscover that this build has no target-aware readiness.
        self._target_aware: bool | None = None
        self._resolution_endpoint: bool | None = None
        self._vocabulary: dict[str, Any] | None = None

    async def __aenter__(self) -> RanClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _get(self, path: str, **params: Any) -> Any:
        clean = {k: v for k, v in params.items() if v is not None}
        resp = await self._http.get(path, params=clean)
        resp.raise_for_status()
        return resp.json()

    # --- read ------------------------------------------------------------

    async def ping(self) -> bool:
        try:
            resp = await self._http.get("/api/ui-config", timeout=5.0)
            return resp.status_code < 500
        except httpx.HTTPError:
            return False

    async def graph(self) -> Graph:
        return Graph.model_validate(await self._get("/api/graph"))

    async def campaign_state(self) -> CampaignState:
        return CampaignState.model_validate(await self._get("/api/campaign-state"))

    async def vocabulary(self) -> dict[str, Any]:
        """The armory declaration contract: effect kinds and their support level.

        Cached for the process - it is a build-time artefact, not campaign
        state. Absent on builds that predate the endpoint, where callers get an
        empty mapping and must not infer anything from it.
        """
        if self._vocabulary is None:
            try:
                got = await self._get("/api/armory/vocabulary")
                self._vocabulary = got if isinstance(got, dict) else {}
            except (httpx.HTTPStatusError, ValueError):
                self._vocabulary = {}
        return self._vocabulary

    async def armory(self, tactic: str | None = None, target_id: str | None = None) -> list[TTP]:
        """The armory, optionally evaluated against one target.

        With `target_id`, a Ran build that supports target-aware readiness
        returns each TTP with an `actionState`. Older builds ignore the
        parameter or reject it; `armory_for_target` handles that negotiation.
        """
        raw = await self._get("/api/armory", tactic=tactic, targetId=target_id)
        if not isinstance(raw, list):
            raise UnsupportedRanFeature(f"/api/armory?targetId returned {type(raw).__name__}")
        return [TTP.model_validate(t) for t in raw]

    async def armory_for_target(self, target_id: str) -> list[TTP] | None:
        """Target-aware action space, or None when this Ran build lacks it.

        Returns None - rather than raising - for every "this server is older"
        signal, so callers can fall back to /api/applicable-ttps without
        inspecting HTTP details. A genuine 404 for a *target* is different from
        an unsupported endpoint, but Ran uses 404 for both, so an unknown target
        also degrades to the older workflow rather than failing the turn.
        """
        if self._target_aware is False:
            return None
        try:
            ttps = await self.armory(target_id=target_id)
        except (UnsupportedRanFeature, httpx.HTTPStatusError, ValueError):
            self._target_aware = False
            return None
        # A build that ignores `targetId` answers 200 with the whole armory and
        # no actionState anywhere. That is indistinguishable from support, so
        # treat "nothing reported readiness" as unsupported.
        if not any(t.action_state is not None for t in ttps):
            self._target_aware = False
            return None
        self._target_aware = True
        return ttps

    async def action_resolution(self, action_id: str, target_id: str) -> ActionResolution | None:
        """Full argument resolution for one action against one target.

        None when the endpoint is absent (older Ran) or the pair is unknown.
        Both ids are path/query encoded: entity ids contain slashes
        (`ns/?/pod/x`) and action ids may contain characters that would
        otherwise change the route.
        """
        if self._resolution_endpoint is False:
            return None
        path = f"/api/armory/{quote(action_id, safe='')}/resolution"
        try:
            raw = await self._get(path, targetId=target_id)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                # 404 covers both "no such endpoint" and "no such action/target".
                # Only latch the endpoint off when we have never seen it work.
                if self._resolution_endpoint is None:
                    self._resolution_endpoint = False
                return None
            raise
        self._resolution_endpoint = True
        if not isinstance(raw, dict) or "arguments" not in raw:
            return None
        return ActionResolution.model_validate(raw)

    async def applicable_ttps(self, target_id: str | None = None) -> list[TTP]:
        """The pre-filter: only TTPs whose requirements the target actually satisfies."""
        return [
            TTP.model_validate(t)
            for t in await self._get("/api/applicable-ttps", targetId=target_id)
        ]

    async def recommendations(
        self, target_id: str | None = None, limit: int | None = None
    ) -> list[ScoredCandidate]:
        """Ran's own utility ranking over grounded (TTP x target) pairs. Advisory only."""
        raw = await self._get("/api/recommendations", targetId=target_id, limit=limit)
        return [ScoredCandidate.model_validate(c) for c in raw]

    async def eligible_auth_identities(self, action_id: str, target_id: str) -> list[AuthIdentity]:
        raw = await self._get(
            "/api/eligible-auth-identities", actionId=action_id, targetId=target_id
        )
        return [AuthIdentity.model_validate(i) for i in raw]

    async def running_pods(self, namespace: str | None = None) -> list[dict[str, Any]]:
        return await self._get("/api/pods/running", namespace=namespace)

    async def execution_records(self) -> list[dict[str, Any]]:
        return await self._get("/api/execution-records")

    async def execution_record(self, record_id: str) -> dict[str, Any] | None:
        """One execution record by id, or None if this Ran cannot serve it.

        `POST /api/action/execute` now answers `202 {"id": "cmd-..."}`, so the
        record for what we just ran can be fetched directly rather than matched
        on (action, target, time). The endpoint has existed all along; the id to
        call it with did not.
        """
        try:
            got = await self._get(f"/api/execution-records/{record_id}")
        except (httpx.HTTPStatusError, ValueError):
            return None
        return got if isinstance(got, dict) else None

    async def latest_record(
        self, ttp_id: str, target_id: str, *, since_ms: int = 0
    ) -> dict[str, Any] | None:
        """The execution record for an action we just ran.

        `POST /api/action/execute` returns no id (see docs/ran-api-proposal.md),
        so the record has to be matched on (ttp, target, time). Safe here only
        because the loop executes strictly one action at a time.
        """
        try:
            records = await self.execution_records()
        except Exception:  # noqa: BLE001 - measurement is an enrichment
            return None
        matches = [
            r
            for r in records
            if r.get("ttp_id") == ttp_id
            and r.get("target_id") == target_id
            and int(r.get("started_at_ms") or 0) >= since_ms
        ]
        return max(matches, key=lambda r: r.get("started_at_ms") or 0) if matches else None

    async def await_record(
        self,
        ttp_id: str,
        target_id: str,
        *,
        since_ms: int,
        timeout: float,
        poll: float = 0.4,
        command_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Wait until Ran has finished running this action.

        `POST /api/action/execute` answers 200 while the command is still in
        flight, so returning at that point gives the loop no back-pressure: it
        would decide and submit the next action while the previous one runs,
        stacking work on Ran's queue and reading execution records that do not
        exist yet.

        A record is finished when it carries `completed_at_ms`.
        """
        deadline = asyncio.get_running_loop().time() + timeout
        wait = poll
        while True:
            record = (
                await self.execution_record(command_id)
                if command_id
                else await self.latest_record(ttp_id, target_id, since_ms=since_ms)
            )
            if record is not None and record.get("completed_at_ms"):
                return record
            if asyncio.get_running_loop().time() >= deadline:
                return record  # may be None, or started but unfinished
            await asyncio.sleep(min(wait, max(0.05, deadline - asyncio.get_running_loop().time())))
            wait = min(wait * 1.5, 2.0)

    async def flow(self) -> dict[str, Any]:
        return await self._get("/api/flow")

    # --- write -----------------------------------------------------------

    async def execute(self, cmd: ExecuteActionCmd) -> ExecutionResult:
        """Fire a TTP. 202 means queued - the verdict arrives over SSE."""
        resp = await self._http.post("/api/action/execute", json=cmd.wire())
        try:
            body = resp.json()
        except ValueError:
            body = {}
        if not isinstance(body, dict):
            body = {"status": str(body)}
        result = ExecutionResult.model_validate(body)
        result.http_status = resp.status_code
        if resp.status_code >= 400:
            result.error = body.get("message") or body.get("error") or resp.text[:500]
        return result

    async def reset_campaign(self) -> dict[str, Any]:
        resp = await self._http.post("/api/campaign/reset")
        resp.raise_for_status()
        return resp.json()

    async def list_plans(self) -> list[dict[str, Any]]:
        return await self._get("/api/plans/available")

    async def load_plan(self, name: str) -> dict[str, Any]:
        resp = await self._http.post("/api/plans/load", json={"name": name})
        resp.raise_for_status()
        return resp.json()
