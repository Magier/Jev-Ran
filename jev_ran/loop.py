"""The agent loop.

One turn:

    1. read the campaign from Ran (graph + state)
    2. build the action pool - Ran's *requirement* pre-filter, no scoring
    3. narrow it            - Jev picks a tactic, then a diversity pass cuts to size
    4. ask Jev              - proceed? / explore or exploit? / which action?
                              how much would it reveal? how noisy? how blind are we?
    5. route on confidence  - execute, delegate, or halt
    6. ground the action    - procedure, auth identity, arguments
    7. execute on Ran       - and wait for the verdict on the SSE feed
    8. observe              - Jev folds the outcome back into the belief state

The campaign is partially observed. Ran starts the agent with a couple of
entities and no picture of the cluster, so most turns are about collapsing
uncertainty rather than compromising anything. The loop is built for that: the
state handed to Jev describes the frontier of what is unknown, and Jev trades
information gain against objective progress explicitly.

Ran's /api/recommendations utility model is deliberately NOT in this path. It is
experimental and uncalibrated; letting it rank the options would let it make the
decision. Narrowing is done by Jev and by a neutral diversity pass instead.

Jev owns every decision with a defined answer set. The delegate model only fills
free text and breaks ties Jev was not confident enough to break alone. Every
step writes to the journal before it acts, so the log is a complete account even
if the process dies mid-turn.
"""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from typesafe_sdk import TypeSafeBadRequestError, TypeSafeError

from .brain.capabilities import (
    CapabilityMemory,
    effect_kinds,
    procedure_tools,
    required_binary,
    should_produce_facts,
)
from .brain.decider import decision_model
from .brain.delegate import Delegate
from .brain.directive import Directive
from .brain.jev import JevDriver, JevVerdict
from .brain.aliases import EntityAliases, read_table
from .brain.intent import Intent, Monitor
from .brain.planner import ACHIEVED_AT, Planner
from .brain.memory import (
    FailureMemory,
    ProcedureMemory,
    already_succeeded,
    succeeded_with,
    varies_by_argument,
    was_no_op,
)
from .brain.params import coerce_bool, plan_params
from .brain.resolution import ResolvedArgs, resolve_arguments
from .brain.state import (
    STATE_QUESTION_BUDGET_TOKENS,
    Candidate,
    CandidateSource,
    annotate_history,
    build_candidates,
    controls_tool,
    project_state,
    shortlist,
    should_narrow,
    tactic_breakdown,
    tactics_in,
)
from .config import Settings
from .observability import journal as J
from .observability.journal import Journal
from .observability.stepper import (
    AutoStepper,
    Stepper,
    render_answer,
    render_command,
    render_question,
)
from .ran.client import RanClient
from .ran.events import RanEvent, RanEventStream
from .ran.models import TTP, ActionResolution, AuthIdentity, ExecuteActionCmd, Graph
from .ran.watcher import CampaignWatcher, describe as describe_event, summarise

TERMINAL = {"ttp-executed", "action-failed", "execution-failed", "action-error"}

# The gate a spent turn budget holds at. Named so that raising the budget
# releases exactly this and nothing else.
BUDGET_GATE = "budget"
# Where a campaign holds once the world has stopped moving. Like the budget
# gate, it ends an unattended run and holds one somebody is watching: ending
# left nothing for Reset or Step to restart, so the dashboard went dead and the
# operator had no way to tell that from a crash.
IDLE_GATE = "idle-exhausted"

# How many turns running the campaign may decline to act on the *same* option
# set before it stops instead. A wait is productive only if it is waiting for
# something; waiting on an unchanged option set is a deadlock, and a campaign
# that sits there is worse than one that ends.
IDLE_ON_UNCHANGED = 3

# Consecutive turns Jev may reject before the campaign stops. One is a turn
# whose payload happened to be malformed; three in a row is a payload problem
# that will not fix itself, since the state object carries across turns.
BAD_REQUESTS_ALLOWED = 3

# How far down Jev's ranking to look when the top pick is not worth doing. If
# the best three are all pointless the campaign really is waiting on something;
# checking all of them would spend the turn proving it.
NEXT_BEST_TRIES = 3


@dataclass
class CampaignRunner:
    settings: Settings
    ran: RanClient
    jev: JevDriver
    delegate: Delegate
    journal: Journal
    events: RanEventStream
    directive: Directive = field(
        default_factory=lambda: Directive(
            objective="Map this Kubernetes cluster and establish what an attacker could reach."
        )
    )
    source: CandidateSource = "applicable"
    target_id: str | None = None
    stepper: Stepper = field(default_factory=AutoStepper)

    history: list[dict[str, Any]] = field(default_factory=list)
    stop_reason: str = ""
    # Set when Jev judges there is nothing worth doing yet, so the turn waits
    # instead of ending the campaign. See `_idle`.
    _waiting: bool = field(default=False, init=False)
    # True when the turn in flight chose to wait rather than act. Such a turn is
    # numbered in the journal but not charged to the turn budget.
    _waited: bool = field(default=False, init=False)
    # The option set the campaign last declined to act on, and how many turns
    # running it has declined the same one. See `IDLE_ON_UNCHANGED`.
    _waited_on: tuple[str, ...] = field(default=(), init=False)
    _idle_on: int = field(default=0, init=False)
    # Consecutive turns Jev rejected. See `BAD_REQUESTS_ALLOWED`.
    _rejected: int = field(default=0, init=False)
    # Did the campaign break, as opposed to finishing or being stopped?
    _fault: bool = field(default=False, init=False)
    failures_seen: int = 0
    procedures: ProcedureMemory = field(default_factory=ProcedureMemory)
    failures: FailureMemory = field(default_factory=FailureMemory)
    capabilities: CapabilityMemory = field(default_factory=CapabilityMemory)
    # Stays subscribed to Ran's feed for the whole run. Without it the feed is
    # read only while one of our own actions is in flight, and everything Ran
    # announces between turns is published to an empty subscriber list.
    watcher: CampaignWatcher | None = field(default=None, init=False)
    # Ran renames an entity once it knows what it is - `system/agent-worker-4vnbf`
    # becomes `ns/agent-system/pod/agent-worker-4vnbf`. Everything the harness
    # knows is keyed on the target id, so a rename orphans all of it unless the
    # memories are carried across. See `brain.aliases`.
    aliases: EntityAliases = field(default_factory=EntityAliases)
    # The plan layer, when JEVRAN_PLANNER is set. See `brain.planner`.
    planner: Planner = field(default_factory=Planner)
    # Holds what the turn is committed to. See `brain.intent`.
    monitor: Monitor = field(default_factory=Monitor)
    # Ran's effect vocabulary: which effect kinds it parses output for. Fetched
    # once; empty on builds without the endpoint, where nothing is inferred.
    _effect_kinds: dict[str, str] = field(default_factory=dict, init=False)

    async def run(self) -> str:
        # A degraded delegate must be loud: TTP arguments then come from armory
        # defaults rather than from the observed state.
        if hasattr(self.delegate, "on_error"):
            self.delegate.on_error = lambda method, exc: self.journal.write(  # type: ignore[attr-defined]
                J.ERROR,
                error=f"delegate failed on {method}, falling back to armory defaults",
                detail=f"{type(exc).__name__}: {exc}",
                degraded=True,
            )
        # Nothing is read from Ran and nothing is decided until the operator
        # releases this. The first turn would otherwise decide against a cluster
        # that is still being set up.
        await self.stepper.await_start()
        if self.stepper.quit_requested:
            self.stop_reason = "stopped by operator before the first turn"
            self.journal.write(J.CAMPAIGN_END, reason=self.stop_reason, turns=0, actions=0)
            return self.stop_reason

        await self.events.start()

        def journal_event(evt: RanEvent) -> None:
            self.journal.write(
                J.RAN_EVENT, event=evt.event, summary=describe_event(evt), payload=evt.data
            )

        self._effect_kinds = effect_kinds(await self.ran.vocabulary())
        self.watcher = CampaignWatcher(self.events, on_event=journal_event)
        await self.watcher.start()
        try:
            # Read each turn rather than fixed by `range` at the start: the
            # operator can lift or lower the budget from the dashboard while the
            # campaign runs. 0 means no budget at all.
            # `turn` numbers the journal; `spent` is what the budget bounds.
            # They differ because a turn that deliberately waited did nothing,
            # and a campaign holding for a callback would otherwise spend its
            # whole allowance on doing nothing.
            turn = spent = 0
            while True:
                budget = self.settings.max_turns
                if budget and spent >= budget:
                    if not await self._hold_at_budget(spent, budget):
                        self.stop_reason = self.stop_reason or "turn budget exhausted"
                        break
                    # Re-read it: the operator may have raised the budget, and
                    # if they did not, this holds again rather than spinning.
                    continue
                turn += 1
                self._waited = False
                self.journal.turn = turn
                self.journal.write(
                    J.TURN_START,
                    objective=self.directive.objective,
                    guidance=self.directive.guidance or None,
                    focus_targets=self.directive.focus_targets or None,
                )
                try:
                    cont = await self._turn(turn)
                    self._rejected = 0
                except TypeSafeBadRequestError as exc:
                    # Jev is reachable and said the request was wrong - almost
                    # always `max_tokens_exceeded` from an oversized payload.
                    # That is this harness's fault, not an outage, and the next
                    # turn sends a different payload, so the turn is abandoned
                    # rather than the campaign.
                    #
                    # Bounded, because the state object persists across turns:
                    # if it is the state that is too large, every turn fails
                    # identically and retrying forever is just a slower halt.
                    self._rejected += 1
                    detail = f"{type(exc).__name__}: {str(exc)[:400]}"
                    self.journal.write(
                        J.ERROR,
                        error="Jev rejected the request the harness built",
                        detail=detail,
                        status=getattr(exc, "status", None),
                        request_id=getattr(exc, "request_id", None),
                        fatal=self._rejected >= BAD_REQUESTS_ALLOWED,
                        attempt=self._rejected,
                    )
                    if self._rejected >= BAD_REQUESTS_ALLOWED:
                        self._fault = True
                        self.stop_reason = (
                            f"Jev rejected {self._rejected} consecutive requests: {detail}"
                        )
                        break
                    spent += 1
                    continue
                except TypeSafeError as exc:
                    # The driver itself is unreachable. Degrading is not an
                    # option for the questions that choose the action, so stop
                    # cleanly with the cause on record rather than unwinding a
                    # traceback over a half-written campaign.
                    #
                    # The SDK base class, not `TypeSafeAPIError`: timeouts and
                    # dropped connections are siblings of that, not subclasses.
                    # Catching only the API error let them escape as a silent
                    # `ended` with no reason - the campaign just stopped after
                    # the SDK's 30s of retries, with nothing to read.
                    self.journal.write(
                        J.ERROR,
                        error="Jev refused or could not be reached",
                        detail=f"{type(exc).__name__}: {str(exc)[:400]}",
                        status=getattr(exc, "status", None),
                        request_id=getattr(exc, "request_id", None),
                        fatal=True,
                    )
                    self._fault = True
                    # The server's own words, not just the class name: "out of
                    # credits" and "timed out" need different fixes.
                    self.stop_reason = f"Jev unavailable: {str(exc)[:200]}"
                    break
                # A turn that waited is not charged. Anything else is, including
                # a turn abandoned partway - it did real work and the budget has
                # to stay a bound on the loop, not only on what executed.
                spent += 0 if self._waited else 1
                if not cont or self.stepper.quit_requested:
                    if self.stepper.quit_requested and not self.stop_reason:
                        self.stop_reason = "stopped by operator"
                    break
        except asyncio.CancelledError:
            self.stop_reason = "interrupted"
            raise
        finally:
            if self.watcher is not None:
                await self.watcher.stop()
            self.journal.write(
                J.CAMPAIGN_END,
                reason=self.stop_reason or "ended",
                turns=self.journal.turn,
                actions=len(self.history),
                # Whether the campaign stopped or broke. Running out of turns
                # and being stopped are the campaign working; Jev rejecting the
                # payload is not, and the two were shown identically - a small
                # grey badge reading `ended: Jev unavailable: ...` that an
                # operator watching the decisions had no reason to look at.
                #
                # Set where the reason is set, not matched out of the text
                # afterwards.
                fault=self._fault,
            )
            await self.events.stop()
        return self.stop_reason

    async def _show(
        self,
        name: str,
        title: str,
        answer_name: str,
        answer: dict[str, Any],
        chosen: str | None = None,
    ) -> None:
        """Pause after a Jev call, showing the verbatim question and the answer."""
        if not getattr(self.stepper, "manual", False):
            return
        req = getattr(self.jev, "last_request", {}) or {}
        from rich.console import Group

        await self.stepper.checkpoint(
            name,
            title,
            detail={"question": req, "answer": answer},
            render=Group(
                render_question(
                    req.get("kind", ""),
                    req.get("instructions", ""),
                    req.get("criteria", {}) if isinstance(req.get("criteria"), dict) else {},
                    req.get("state", {}),
                ),
                render_answer(answer_name, answer, chosen),
            ),
        )

    def set_max_turns(self, turns: int) -> dict[str, Any]:
        """Change the turn budget mid-campaign. 0 lifts it entirely."""
        was, self.settings.max_turns = self.settings.max_turns, max(0, int(turns))
        now = self.settings.max_turns
        # A campaign held because it ran out of turns continues on being given
        # more, rather than asking for a separate Step to say the same thing.
        raised = now == 0 or now > was
        resumed = raised and self.stepper.release(BUDGET_GATE)
        self.journal.write(
            J.ROUTE,
            action="turn-budget",
            reason=f"turn budget {was or 'unlimited'} -> {now or 'unlimited'}",
            decided_by="operator",
            resumed=resumed or None,
        )
        return {"maxTurns": now, "turn": self.journal.turn, "resumed": resumed}

    def reset_memory(self, *, decided_by: str = "operator") -> dict[str, Any]:
        """Forget everything learned about this campaign.

        The harness accumulates knowledge Ran does not hold: which actions were
        already run, which were given up on, which procedures failed, which
        tools are absent. Resetting the campaign from Ran's own UI leaves all of
        that describing a world that no longer exists - actions would stay
        excluded for failures against entities that have been discarded.

        Deliberately manual. Ran does not announce a reset, and inferring one
        from the entity graph would guess wrong on a campaign that legitimately
        shrinks.
        """
        cleared = {
            "actions_in_history": len(self.history),
            "given_up_pairs": len(self.failures.failures),
            "failed_procedures": sum(len(v) for v in self.procedures.failures.values()),
            "missing_tools": sum(len(v) for v in self.capabilities.missing.values()),
        }
        self.history.clear()
        self.failures = FailureMemory()
        self.procedures = ProcedureMemory()
        self.capabilities = CapabilityMemory()
        self.failures_seen = 0
        self.journal.write(
            J.ROUTE,
            action="reset",
            reason="harness state cleared to match a reset campaign",
            decided_by=decided_by,
            cleared=cleared,
            resumed=self.stepper.release(IDLE_GATE) or None,
        )
        return cleared

    # --- one turn --------------------------------------------------------

    async def _observe(self, turn: int) -> tuple[list[Candidate], Graph | None, dict[str, Any]]:
        """Read Ran, and take that reading as the baseline for what changes next."""
        pool, graph = await build_candidates(
            self.ran,
            source=self.source,
            target_id=self.target_id,
            # Everything the harness has learned that Ran cannot know. Each of
            # these was written, tested in isolation, and then never passed
            # here - so the memories filled up and changed nothing, and the one
            # blocked action kept being re-selected turn after turn.
            given_up=self._given_up,
            capabilities=self.capabilities,
            # An action that needs free text nobody can write is not runnable.
            can_supply_input=self.delegate.can_generate_text,
            # So the installer stops aiming at a binary a previous successful
            # install already aimed at.
            history=self.history,
        )
        annotate_history(pool, self.history, self.capabilities)
        state = project_state(
            graph,
            directive=self.directive,
            turn=turn,
            max_turns=self.settings.max_turns,
            history=self.history,
            pool=pool,
            environment_learned=self.procedures.observations(),
            missing_tools=self.capabilities.summary(),
        )
        if self.watcher is not None:
            # Our own last action's events arrive before this read, so they are
            # already reflected in it; keeping them would make every turn look
            # stale and rebuild the pool it has just built.
            self.watcher.baseline()
        return pool, graph, state

    def _follow_renames(self, graph: Graph | None) -> None:
        """Carry what we know about an entity to the id Ran now uses for it.

        Ran merges two entities whenever they turn out to be the same thing, and
        publishes the stale -> canonical table. Both sources are optional: a
        build that does not publish them simply yields nothing here, and the
        harness keeps its memory under the old id as before.
        """
        merges = list(self.aliases.learn(read_table(graph.entity_aliases if graph else {})))
        if self.watcher is not None:
            for stale, into in self.watcher.take_merges():
                one = self.aliases.learn_one(stale, into)
                if one:
                    merges.append(one)

        for stale, canonical in merges:
            past = [h for h in self.history if h.get("target") == stale]
            for h in past:
                h["target"] = canonical
            carried = {
                "failures": self.failures.migrate_target(stale, canonical),
                "procedures": self.procedures.migrate_target(stale, canonical),
                "missing_tools": self.capabilities.migrate_target(stale, canonical),
                "history": len(past),
            }
            self.journal.write(
                J.ROUTE,
                action="entity-merged",
                reason=f"Ran renamed {stale} to {canonical}",
                decided_by="ran",
                carried=carried,
            )

    def _absorb_reset(self) -> None:
        """Ran announces a reset on the feed. Believe it.

        Everything the harness learned - what was tried, what was given up on,
        which tools are missing - describes entities that no longer exist.
        """
        if self.watcher is not None and self.watcher.take_reset():
            self.reset_memory(decided_by="ran")

    async def _hold_at_budget(self, turn: int, budget: int) -> bool:
        """The turn budget is spent. With an operator watching, that is a pause.

        Ending here made the budget unraisable: `run()` had returned, so raising
        `max turns` in the dashboard afterwards had nothing left to resume.

        This held only while *stepping* at first, which left the same dead end
        for anyone running in auto - the journal shows `campaign.end: turn
        budget exhausted` and then `turn budget 50 -> 100, resumed: null`. Auto
        means "do not stop at checkpoints", not "do not stop when out of turns",
        so the gate now ignores the pacing mode. A campaign with no dashboard at
        all still stops: that is what a budget is for.
        """
        self.journal.write(
            J.ROUTE,
            action="wait",
            reason=f"turn budget of {budget} reached; raise it to continue",
            decided_by="harness",
            turn=turn,
        )
        held = await self.stepper.hold_gate(BUDGET_GATE, f"turn budget of {budget} reached")
        return held and not self.stepper.quit_requested

    async def _idle(self, turn: int, waited: float, reason: str = "", by: str = "harness") -> bool:
        """Wait for the world to move. Returns whether the campaign continues.

        Two things lead here and both used to end the run.

        Ran offering nothing is usually setup: a reset campaign holds no
        entities, so no TTP grounds against anything. Halting there ended the
        run at the exact moment the operator was about to set it up again.

        And waiting is a real move. Having created a listener, the next thing
        an operator does is wait for something to call back - there is no action
        that advances the campaign, and taking the best of a bad set just
        creates a second listener. Jev already reports this as a low `proceed`;
        it was being read as "this campaign is over" rather than "not yet".

        The operator releases it the same way they released the start, and an
        unattended run waits for Ran to announce something.

        A turn that waits is numbered but not charged to the turn budget: doing
        nothing should not consume the allowance for doing something.
        """
        self._waited = True
        self.journal.write(
            J.ROUTE,
            action="wait",
            reason=reason
            or "Ran offers no applicable actions; waiting for the campaign to be set up",
            decided_by=by,
            turn=turn,
        )
        why = reason or "waiting for something to change"
        if await self.stepper.await_start(why, "idle"):
            return not self.stepper.quit_requested
        if self.watcher is None:
            return False
        # Said out loud for the whole wait. An unattended run passes straight
        # through the gate above, so without this a deliberate three-minute
        # wait and the gap between two turns are indistinguishable, and the
        # dashboard reads `working...` for both.
        with self.stepper.idling(why):
            changed = await self.watcher.wait_for_change(
                timeout=max(0.0, self.settings.idle_timeout_seconds - waited)
            )
        if changed:
            return True
        # Nothing moved for the whole timeout. With an operator present that is
        # a pause, not an ending - they can reset the campaign, set something up
        # in Ran, or raise a limit, and any of those makes the campaign viable
        # again. Ending here made all three impossible: `run()` had returned, so
        # Reset cleared memory for a loop that no longer existed and every
        # button stayed dead.
        #
        # The hold races the operator against the world. Holding on the operator
        # alone was worse than ending: a campaign waiting for a machine to call
        # back sat through `entity-merged` and `facts-changed` eleven minutes
        # after the timeout, and then through two hours, because only a click
        # could free it. Waiting for a callback is precisely when nobody is
        # watching.
        with self.stepper.idling(why):
            return await self._held_until_something_moves(why)

    async def _held_until_something_moves(self, why: str) -> bool:
        """Hold until the operator frees the gate or Ran reports a change."""
        held = asyncio.ensure_future(self.stepper.hold_gate(IDLE_GATE, why))
        moved = asyncio.ensure_future(self._watch_forever())
        try:
            done, _ = await asyncio.wait({held, moved}, return_when=asyncio.FIRST_COMPLETED)
            if held in done:
                return bool(held.result())
            return True
        finally:
            for task in (held, moved):
                if not task.done():
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task

    async def _watch_forever(self) -> bool:
        """Wait on Ran with no deadline. The deadline already expired."""
        assert self.watcher is not None
        while not await self.watcher.wait_for_change(timeout=60.0):
            pass
        return True

    async def _turn(self, turn: int) -> bool:
        import time

        self._absorb_reset()
        pool, graph, state = await self._observe(turn)
        # Before anything is decided: a rename that happened since the last turn
        # would otherwise leave this turn's memory looking at an id Ran has
        # retired, and the action it already tried offered as untouched.
        self._follow_renames(graph)
        idle_since = time.monotonic()
        while not pool:
            if not await self._idle(turn, time.monotonic() - idle_since):
                return self._halt(
                    "stopped by operator"
                    if self.stepper.quit_requested
                    else "Ran offered no applicable actions for "
                    f"{self.settings.idle_timeout_seconds}s"
                )
            self._absorb_reset()
            pool, graph, state = await self._observe(turn)
            self._follow_renames(graph)

        self.journal.write(J.STATE_PROJECTED, state=state)
        await self.stepper.checkpoint(
            "state",
            f"Turn {turn} - belief state ({len(pool)} applicable actions)",
            detail={"state": state, "pool_size": len(pool), "tactics": tactics_in(pool)},
        )

        # The operator can sit at that checkpoint for minutes, and Ran pushes
        # throughout. Deciding against the pool built before the pause would be
        # deciding about a cluster that has since changed - a session came up, an
        # entity appeared, the campaign was reset.
        self._absorb_reset()
        changed = self.watcher.take_changes() if self.watcher else []
        if changed:
            pool, graph, state = await self._observe(turn)
            self._follow_renames(graph)
            self.journal.write(J.STATE_PROJECTED, state=state, rebuilt=True, **summarise(changed))
            if not pool:
                # It had actions a moment ago; treat losing them the same way.
                return True

        tactics = tactics_in(pool)

        # When the pool is larger than Jev can usefully choose between,
        # Jev narrows it by tactic - now knowing the stance. Ran's uncalibrated
        # utility scores are not used to decide which options Jev gets to see.
        # Narrow only when the flat question would not fit. Below that the
        # choice is made once with every option visible, rather than in two
        # steps the first of which is blind.
        # The plan layer narrows before the budget is even considered: a pool
        # cut to the actions serving one held objective is usually small enough
        # that the tactic question below never fires.
        if self.settings.planner:
            pool = await self._plan(turn, pool, state)
            if not pool:
                return True
            state["plan"] = self.planner.summary()

        # Sized to the model actually answering. A fixed 32K budget let a 4K
        # model be sent a question five times its window.
        must_narrow, budget = should_narrow(
            state,
            pool,
            budget_tokens=min(STATE_QUESTION_BUDGET_TOKENS, self.jev.context_tokens),
            headroom=self.settings.context_headroom,
        )
        self.journal.write(
            J.CANDIDATES,
            phase="budget",
            count=budget["options"],
            pool_size=budget["options"],
            narrowing=must_narrow,
            **{k: v for k, v in budget.items() if k != "options"},
        )

        focus: str | None = None
        if must_narrow and len(tactics) > 1:
            focus, conf, raw = await self.jev.pick_tactic(state, tactics, directive=self.directive)
            self.journal.write(
                J.JEV_SUBQUESTION,
                question="tactic",
                answer=focus,
                confidence=conf,
                options=tactics,
                detail=raw,
            )
            await self._show("jev.tactic", "Tactic narrowing", "tactic", raw, focus)

        candidates = shortlist(
            pool,
            # Without narrowing there is nothing to cut down to: show them all.
            limit=self.settings.candidate_limit if focus else max(len(pool), 1),
            focus_tactic=focus,
            pin_targets=self.directive.focus_targets,
            tactic_reserve=self.settings.tactic_reserve,
            strict_reserve=self.settings.strict_tactic_reserve,
        )
        self.journal.write(
            J.CANDIDATES,
            count=len(candidates),
            pool_size=len(pool),
            source=self.source,
            focus_tactic=focus,
            tactics=tactics,
            pinned=[c.key for c in candidates if c.pinned] or None,
            candidates=[c.audit() for c in candidates],
            excluded=dict(getattr(graph, "ungroundable", {}) or {}),
        )

        verdict = await self.jev.decide(state, candidates, directive=self.directive)
        self.journal.write(
            J.JEV_DECISION,
            proceed=verdict.proceed,
            campaign_proceed=verdict.campaign_proceed,
            choice_key=verdict.choice_key,
            confidence=verdict.confidence,
            decisiveness=round(verdict.decisiveness, 3),
            margin=round(verdict.margin, 3),
            n_options=verdict.n_options,
            probabilities=verdict.probabilities,
            stance=verdict.stance,
            stance_derived_from=verdict.candidate.ttp.tactic if verdict.candidate else None,
            information_gain=verdict.information_gain,
            coverage=verdict.coverage,
            noise=verdict.noise,
            noise_confidence=verdict.noise_confidence,
            model=verdict.model,
            request_id=verdict.request_id,
            usage=verdict.usage,
            answers=verdict.raw,
        )

        await self._show(
            "jev.action",
            f"Action choice ({verdict.n_options} options)",
            "action",
            verdict.raw.get("action", {}),
            verdict.choice_key,
        )
        await self.stepper.checkpoint(
            "jev.scores",
            "Scores and gates",
            detail={
                "proceed": verdict.proceed,
                "coverage": verdict.coverage,
                "information_gain": verdict.information_gain,
                "noise": verdict.noise,
                "decisiveness": round(verdict.decisiveness, 3),
                "margin": round(verdict.margin, 3),
                "auto_execute_at": self.settings.auto_execute_decisiveness,
                "noise_ceiling": self.settings.max_risk,
            },
        )

        chosen = await self._route(verdict, candidates, state)
        if chosen is None and self._waiting and focus is not None:
            # The tactic was a guess about where the good moves were, and it was
            # wrong: nothing inside it is worth doing. Undo that guess before
            # concluding the campaign is stuck, because the pool it was cut from
            # is still there. Turn 26 of run `20261001T085221` chose
            # `Credential Access`, which held 1 action of 77, found nothing in
            # the resulting four worth taking, and ended the campaign with 58
            # Discovery actions never offered.
            #
            # Once per turn, and only outward: the retry drops the focus
            # entirely rather than picking another tactic, so there is no ladder
            # of guesses to walk down.
            wider = [c for c in pool if c.ttp.tactic != focus]
            if wider:
                self._waiting = False
                self.journal.write(
                    J.ROUTE,
                    action="widen",
                    reason=f"nothing worth doing in {focus}; reconsidering all "
                    f"{len(pool)} action(s)",
                    decided_by="harness",
                    dropped_tactic=focus,
                    was_offered=len(candidates),
                )
                candidates = shortlist(
                    pool,
                    limit=self.settings.candidate_limit,
                    pin_targets=self.directive.focus_targets,
                    tactic_reserve=self.settings.tactic_reserve,
                    strict_reserve=self.settings.strict_tactic_reserve,
                )
                self.journal.write(
                    J.CANDIDATES,
                    count=len(candidates),
                    pool_size=len(pool),
                    source=self.source,
                    focus_tactic=None,
                    tactics=tactics,
                    candidates=[c.audit() for c in candidates],
                    widened_from=focus,
                )
                verdict = await self.jev.decide(state, candidates, directive=self.directive)
                self.journal.write(
                    J.JEV_DECISION,
                    proceed=verdict.proceed,
                    choice_key=verdict.choice_key,
                    confidence=verdict.confidence,
                    decisiveness=round(verdict.decisiveness, 3),
                    n_options=verdict.n_options,
                    probabilities=verdict.probabilities,
                    widened_from=focus,
                    answers=verdict.raw,
                )
                chosen = await self._route(verdict, candidates, state)
        if chosen is None:
            if not self._waiting:
                return False
            self._waiting = False
            # Waiting is only a move if it is waiting *for* something. Re-deciding
            # on an unchanged option set gives the same answer, so the campaign
            # would sit there pressing Step against `create-listener` forever.
            # Three of those and it stops, rather than looking hung.
            here = tuple(sorted(c.key for c in pool))
            self._idle_on = self._idle_on + 1 if here == self._waited_on else 1
            self._waited_on = here
            if self._idle_on > IDLE_ON_UNCHANGED:
                return self._halt(
                    f"nothing worth doing and nothing changing: {len(pool)} action(s) "
                    f"available, none of them judged worth taking, for "
                    f"{self._idle_on} turns"
                )
            waited = await self._idle(
                turn,
                0.0,
                reason=f"nothing worth doing: best {verdict.proceed:.2f}, "
                f"needs {self.settings.proceed_threshold:.2f}",
                by="jev",
            )
            # The empty-pool wait above says why it stopped; this one did not,
            # and the run ended with `reason: "ended"` and nothing to read. The
            # campaign had 77 actions available and was waiting on a world that
            # only it could change.
            return waited or self._halt(
                f"nothing worth doing for {self.settings.idle_timeout_seconds}s: "
                f"{len(pool)} action(s), best {verdict.proceed:.2f}, "
                f"needs {self.settings.proceed_threshold:.2f}"
            )
        if self.stepper.quit_requested:
            return self._halt("stopped by operator")

        # Carry the tie-break's reasoning into argument resolution. They are
        # separate Jev/delegate calls and cannot see each other otherwise.
        if chosen.chosen_because:
            state = {**state, "chosen_because": chosen.chosen_because}
        # What the turn is now committed to, and what would void it. One named
        # condition per dependency, checked in one place - rather than a branch
        # per surprise written where the surprise happened.
        self.monitor.commit(Intent.to_execute(chosen))
        cmd = await self._prepare(chosen, verdict, state, graph)
        if cmd is None:
            # The action turned out to be unrunnable once Ran resolved it.
            # End the turn without executing; the pool is rebuilt next turn, so
            # selection naturally happens again with the action now excluded.
            self.journal.write(J.TURN_END, action=chosen.key, skipped=True)
            return True
        # `dry_run` is harness state rather than part of the command, so it sits
        # beside `command` instead of inside it - what is under `command` is
        # exactly what goes on the wire.
        await self.stepper.checkpoint(
            "execute",
            "About to execute"
            + (" (DRY RUN - nothing will be sent)" if self.settings.dry_run else ""),
            detail={"command": cmd.wire(), "dry_run": self.settings.dry_run},
            render=render_command(cmd.wire(), []),
        )
        if self.stepper.quit_requested:
            return self._halt("stopped by operator before execution")
        outcome = await self._execute_once(cmd, chosen)

        assessment = await self.jev.assess(
            state,
            {"ttp": chosen.ttp.id, "target": chosen.target_id, "args": cmd.args},
            outcome,
            should_produce_facts=should_produce_facts(chosen.ttp, self._effect_kinds),
        )
        # Installing the tool puts the actions that needed it back in play.
        if assessment.get("succeeded", 0.0) >= 0.7:
            for value in cmd.args.values():
                if self.capabilities.clear(chosen.target_id, str(value)):
                    self.journal.write(
                        J.ROUTE,
                        action="capability-gained",
                        reason=f"`{value}` is now available on {chosen.target_id}",
                        decided_by="harness",
                    )
            gained = self.planner.record_success(chosen)
            if gained:
                self.journal.write(J.PLAN, phase="effects", gained=sorted(gained))
        else:
            gained = set()
        self.planner.note_outcome(
            gained=gained, new_information=float(assessment.get("new_information") or 0.0)
        )

        self.journal.write(J.JEV_ASSESSMENT, **assessment)

        # An action can fail without Ran writing a record at all - a rejected
        # request leaves nothing behind. The assessment still knows (it read
        # 0.03 on every one of 13 identical rejections), so it feeds the same
        # circuit breaker.
        if assessment.get("succeeded", 1.0) < 0.3:
            self.failures.record(
                chosen.ttp.id,
                chosen.target_id,
                cmd.args,
                turn=turn,
                http_status=int(outcome.get("http") or 0),
                error=str(
                    outcome.get("error")
                    or (outcome.get("measured") or {}).get("fail_reason")
                    or "assessed as failed"
                ),
                procedure_id=cmd.procedure_id or "",
            )
            if self._given_up(chosen.ttp, chosen.target_id):
                self.journal.write(
                    J.ROUTE,
                    action="give-up",
                    reason="repeated failures; excluding from future option sets",
                    chosen=chosen.key,
                    attempts=len(self.failures.for_pair(chosen.ttp.id, chosen.target_id)),
                    dead_procedures=sorted(
                        self.failures.dead_procedures(chosen.ttp.id, chosen.target_id)
                    ),
                    last_error=self.failures.last_error(chosen.ttp.id, chosen.target_id),
                    decided_by="harness",
                )
        await self.stepper.checkpoint(
            "observe",
            "Outcome and belief update",
            detail={
                "outcome": outcome,
                "assessment": {k: v for k, v in assessment.items() if k != "raw"},
            },
        )

        self.history.append(
            {
                "turn": turn,
                "ttp": chosen.ttp.id,
                "target": chosen.target_id,
                "tactic": chosen.ttp.tactic,
                # What it was actually run with. "`list-files` failed" and
                # "`list-files /root` failed" are different facts.
                "args": dict(cmd.args),
                # The binary this was run to obtain, when it was an install.
                # Without it the guard compared package names against binary
                # names - `util-linux` against `nsenter` - and never matched, so
                # one campaign installed util-linux eight turns running.
                "install_for": chosen.install_for,
                # Why it failed, in Ran's words. `FailureMemory` recorded this
                # and nothing ever read it back - `errors_for` was dead code -
                # so the models were told an action had failed and never why.
                "error": str(
                    outcome.get("error") or (outcome.get("measured") or {}).get("fail_reason") or ""
                )[:200],
                "succeeded": round(assessment.get("succeeded", 0.0), 3),
                "new_information": round(assessment.get("new_information", 0.0), 3),
                # `stance` is deliberately absent: it is derived from `tactic`,
                # so carrying it here would repeat the same fact in every
                # prompt that includes recent_actions.
            }
        )
        self.journal.write(
            J.TURN_END,
            action=chosen.key,
            succeeded=assessment.get("succeeded"),
            measured_by=assessment.get("measured_by"),
        )

        if assessment.get("objective_met", 0.0) >= 0.8:
            return self._halt("Jev judges the objective met")
        return True

    async def _plan(
        self, turn: int, pool: list[Candidate], state: dict[str, Any]
    ) -> list[Candidate]:
        """Hold an objective across turns, and narrow the pool to serve it.

        Two questions Jev is actually shaped for, in place of one it is not.
        Returns the narrowed pool, or the whole pool when no objective can be
        held - falling back to the flat loop rather than stalling.
        """
        held = self.planner.active
        if held is not None:
            held.turns_held += 1
            achieved, raw = await self.jev.subgoal_achieved(
                state, held.subgoal.description, held.subgoal.achieved_when
            )
            held.achieved = achieved
            self.journal.write(
                J.PLAN,
                phase="review",
                subgoal=held.key,
                achieved=round(achieved, 3),
                turns_held=held.turns_held,
                detail=raw,
            )
            if achieved >= ACHIEVED_AT:
                self.journal.write(
                    J.PLAN, phase="achieved", subgoal=self.planner.complete(achieved)
                )

        why, give_up = self.planner.needs_choice(pool)
        if why:
            # An objective that has stopped producing is settled, so it stops
            # blocking the rungs behind it - otherwise one the campaign cannot
            # finish owns the whole run.
            retired = self.planner.complete(0.0, abandon=give_up)
            if give_up and retired:
                self.journal.write(J.PLAN, phase="given-up", subgoal=retired, reason=why)
            options = self.planner.options(pool)
            if not options:
                # Nothing the ladder covers is actionable. The flat loop is the
                # fallback, not a stall.
                self.journal.write(
                    J.PLAN, phase="none", reason="no objective has actions behind it"
                )
                return pool
            key, conf, raw = await self.jev.pick_subgoal(state, options, directive=self.directive)
            active = self.planner.begin(key, turn)
            self.journal.write(
                J.PLAN,
                phase="chosen",
                subgoal=key,
                confidence=round(conf, 3),
                reason=why,
                options=sorted(options),
                settled=dict(self.planner.settled),
                detail=raw,
            )
        else:
            active = self.planner.active  # type: ignore[assignment]

        serving = self.planner.serving(pool, active.subgoal)
        self.journal.write(
            J.PLAN,
            phase="narrowed",
            subgoal=active.key,
            count=len(serving),
            pool_size=len(pool),
            effects_held=len(self.planner.achieved_effects),
        )
        return serving

    # --- routing ---------------------------------------------------------

    async def _route(
        self, verdict: JevVerdict, candidates: list[Candidate], state: dict[str, Any]
    ) -> Candidate | None:
        """Decide whether to act, and on whose pick.

        Only two things halt a campaign: Jev saying there is nothing worth doing
        (`proceed`), and the noise ceiling. Low decisiveness does *not* halt.

        That distinction matters. `proceed` is Jev's opinion on whether to stop;
        confidence is only about *which* action. A near-tie between two equally
        good exploration moves is a coin flip, not a crisis - and in a POMDP
        where most turns are exploratory, ties are the normal case. Halting
        there abandons the campaign for the most trivial reason available.
        """
        s = self.settings
        # Between the wait threshold and confident, the campaign acts and says so.
        if s.proceed_threshold <= verdict.proceed < 0.6:
            self.journal.write(
                J.ROUTE,
                action="proceed-unsure",
                reason=f"worth_doing={verdict.proceed:.2f} is uncertain, not a no; acting "
                "is how that gets resolved",
                chosen=verdict.choice_key,
                decided_by="harness",
            )
        if verdict.proceed < s.proceed_threshold:
            # The top pick is not worth doing. That is a verdict on *that
            # action*, not on the turn: with 22 options on the table, including
            # the one that installs the tool the campaign needs next, the
            # obvious move is to take the next candidate rather than abstain.
            #
            # The harness used to have only two answers here - act anyway, or
            # stop - and a correct "re-reading that token reveals nothing"
            # (information_gain 0.22) stalled a campaign that had plenty to do.
            better = await self._next_worth_doing(verdict, candidates, state)
            if better is not None:
                return better
            # Nothing worth doing *now* is not the same as nothing worth doing.
            # This is the state an operator is in right after creating a
            # listener: wait for the callback rather than act for the sake of it.
            self._waiting = True
            return None

        if verdict.noise > s.max_risk:
            return await self._too_loud(verdict, candidates, state)

        shared = {
            "confidence": verdict.confidence,
            "decisiveness": round(verdict.decisiveness, 3),
            "margin": round(verdict.margin, 3),
            "options": verdict.n_options,
        }

        if verdict.decisiveness >= s.auto_execute_decisiveness and verdict.candidate:
            self.journal.write(
                J.ROUTE,
                action="execute",
                reason=f"decisiveness={verdict.decisiveness:.2f} >= {s.auto_execute_decisiveness}",
                chosen=verdict.candidate.key,
                decided_by="jev",
                **shared,
            )
            return verdict.candidate

        # Jev is close to indifferent between the top options. Ask the delegate
        # to break the tie; with no delegate configured this returns Jev's own
        # top pick, which is a perfectly good answer to a coin flip.
        #
        # Announced before the call, not after: the round trip is seconds and
        # the dashboard otherwise sits on the last decision with no indication
        # that anything is happening, or that what is happening is the language
        # model rather than Jev.
        import time

        asked_at = time.monotonic()
        self.journal.write(
            J.DELEGATE_CALL,
            purpose="adjudicate",
            phase="asked",
            model=getattr(self.delegate, "model", "") or self.delegate.name,
            reason=f"decisiveness={verdict.decisiveness:.2f} below {s.auto_execute_decisiveness}",
            options=verdict.n_options,
        )
        key, rationale = await self.delegate.adjudicate(
            candidates,
            {
                "choice_key": verdict.choice_key,
                "confidence": verdict.confidence,
                "decisiveness": verdict.decisiveness,
                "probabilities": verdict.probabilities,
                "stance": verdict.stance,
                "noise": verdict.noise,
            },
            state,
        )
        self.journal.write(
            J.DELEGATE_CALL,
            purpose="adjudicate",
            phase="answered",
            seconds=round(time.monotonic() - asked_at, 1),
            model=getattr(self.delegate, "model", self.delegate.name),
            summary=rationale,
            chosen=key,
            exchange=getattr(self.delegate, "last_exchange", {}),
        )
        picked = next((c for c in candidates if c.key == key), None) or verdict.candidate
        if picked is not None and picked.key == key:
            # So argument resolution is answering the same question this call
            # just answered, rather than a differently-framed one.
            picked.chosen_because = rationale
        if picked is None:
            self.journal.write(J.ROUTE, action="halt", reason="no candidate resolved")
            self._halt("no action could be resolved from Jev's distribution")
            return None

        self.journal.write(
            J.ROUTE,
            action="execute",
            reason=f"decisiveness={verdict.decisiveness:.2f} below "
            f"{s.auto_execute_decisiveness}; tie broken by "
            f"{'delegate' if picked.key == key else 'jev (delegate declined)'}",
            chosen=picked.key,
            decided_by="delegate" if picked.key == key else "jev",
            **shared,
        )
        return picked

    async def _next_worth_doing(
        self, verdict: JevVerdict, candidates: list[Candidate], state: dict[str, Any]
    ) -> Candidate | None:
        """Walk down Jev's ranking until something is worth doing.

        Jev already ranked every option; only the top one was graded. Grading
        the next few costs one chained call each and answers the question a
        human would ask - "fine, what about the next one?" - instead of giving
        up on the turn.

        Bounded deliberately: if the top three are all pointless the campaign
        really is in a waiting state, and trying all 22 would spend the turn
        proving it.
        """
        by_key = {c.key: c for c in candidates}
        for key, prob in verdict.ranked(NEXT_BEST_TRIES + 1)[1:]:
            candidate = by_key.get(key)
            if candidate is None:
                continue
            graded = await self.jev.grade_action(state, candidate)
            worth = float(graded.get("worth_doing") or 0.0)
            self.journal.write(
                J.JEV_SUBQUESTION,
                question="worth_doing",
                answer=round(worth, 3),
                chosen=key,
                probability=round(prob, 3),
                information_gain=graded.get("information_gain"),
                detail=graded.get("raw"),
            )
            if worth >= self.settings.proceed_threshold:
                self.journal.write(
                    J.ROUTE,
                    action="next-best",
                    reason=f"top pick was not worth doing ({verdict.proceed:.2f}); "
                    f"{key} is ({worth:.2f})",
                    chosen=key,
                    displaced=verdict.choice_key,
                    decided_by="jev",
                )
                return candidate
        return None

    async def _too_loud(
        self, verdict: JevVerdict, candidates: list[Candidate], state: dict[str, Any]
    ) -> Candidate | None:
        """The pick breached the noise ceiling.

        `noise` is scored for the action Jev chose, so a breach condemns that
        action, not the campaign. Drop it and re-decide once over what is left;
        halt only if the quieter field is empty or also breaches.
        """
        dropped = verdict.candidate.key if verdict.candidate else verdict.choice_key
        remaining = [c for c in candidates if c.key != dropped]
        self.journal.write(
            J.ROUTE,
            action="retry",
            reason=f"noise={verdict.noise:.2f} exceeds max_risk={self.settings.max_risk}",
            dropped=dropped,
            remaining=len(remaining),
        )
        if not remaining:
            self._halt("the only remaining action is louder than the configured ceiling")
            return None

        retry = await self.jev.decide(state, remaining, directive=self.directive)
        self.journal.write(
            J.JEV_DECISION,
            retry_after_noise_breach=True,
            proceed=retry.proceed,
            choice_key=retry.choice_key,
            confidence=retry.confidence,
            decisiveness=round(retry.decisiveness, 3),
            probabilities=retry.probabilities,
            stance=retry.stance,
            information_gain=retry.information_gain,
            coverage=retry.coverage,
            noise=retry.noise,
            noise_confidence=retry.noise_confidence,
            model=retry.model,
            request_id=retry.request_id,
            usage=retry.usage,
            answers=retry.raw,
        )
        if retry.noise > self.settings.max_risk:
            self.journal.write(
                J.ROUTE, action="halt", reason=f"quieter field still breaches: {retry.noise:.2f}"
            )
            self._halt("every remaining action is louder than the configured ceiling")
            return None
        return await self._route(retry, remaining, state)

    # --- grounding -------------------------------------------------------

    async def _prepare(
        self,
        chosen: Candidate,
        verdict: JevVerdict,
        state: dict[str, Any],
        graph: Graph | None,
    ) -> ExecuteActionCmd | None:
        """Build the execute command for the selected action.

        Resolution is fetched for the *selected* action only - never for the
        whole option set - because it is a per-action round trip and the option
        set is a dozen strong.

        Returns None when the action must not run: Ran reported it blocked, or
        it changed underneath us between selection and execution.
        """
        resolution = await self.ran.action_resolution(chosen.ttp.id, chosen.target_id)
        if resolution is None:
            # Older Ran, or an action/target it does not know. Keep the
            # harness's own argument handling.
            self.journal.write(
                J.JEV_SUBQUESTION,
                question="resolution",
                answer="unavailable - using local argument planning",
            )
            return await self._ground(chosen, verdict, state, graph)

        # Narration is an audit artefact, not a decision, so it must not sit on
        # the critical path. Started here and awaited only once the arguments
        # are settled, it overlaps the resolution round instead of following it.
        narration = asyncio.create_task(self._narrate(chosen, verdict, state, resolution.status))

        resolved = await self._resolve_args(chosen, state, resolution)
        if resolved is None:
            narration.cancel()
            return None

        # Cheap, local, no round trip: the conditions this commitment rests on,
        # read off the graph we already hold. Ran's own recheck follows.
        void = self.monitor.check(graph, self.aliases)
        if void:
            self.journal.write(
                J.ROUTE,
                action="invalidated",
                reason="; ".join(void),
                chosen=chosen.key,
                intent=self.monitor.intent.what if self.monitor.intent else "",
                decided_by="harness",
            )
            self.monitor.release()
            return None

        # Re-read immediately before executing: campaign state may have moved on
        # since selection, and an action that was runnable may not be.
        recheck = await self.ran.action_resolution(chosen.ttp.id, chosen.target_id)
        if recheck is not None and recheck.fingerprint() != resolution.fingerprint():
            self.journal.write(
                J.ERROR,
                error="action resolution changed between selection and execution",
                action=chosen.ttp.id,
                target=chosen.target_id,
                was=resolution.status,
                now=recheck.status,
            )
            if recheck.status in ("blocked", "inapplicable") or recheck.blocked:
                self.journal.write(
                    J.ROUTE,
                    action="abandon",
                    reason=f"became {recheck.status}",
                    chosen=chosen.key,
                    reasons=recheck.blocking_reasons(),
                )
                return None
            # Candidates moved: redo argument selection against the new set.
            resolved = await self._resolve_args(chosen, state, recheck)
            if resolved is None:
                return None
            resolution = recheck

        reasoning = await narration
        auth = resolved.args.pop("K8S_AUTH", None)
        procedure = await self._pick_procedure(chosen, state)
        return ExecuteActionCmd(
            actionId=chosen.ttp.id,
            targetId=chosen.target_id,
            execSystemId=self._exec_system_for(chosen, procedure, graph),
            procedureId=procedure,
            authIdentityId=auth,
            args=resolved.args,
            executionTimeoutSeconds=self.settings.execution_timeout_seconds,
            reasoning=reasoning,
        )

    async def _narrate(
        self, chosen: Candidate, verdict: JevVerdict, state: dict[str, Any], status: str
    ) -> str:
        """The rationale stored on Ran's execution record.

        Skipped entirely when JEVRAN_NARRATE=false: on a measured run this one
        call was 39% of wall clock, and it changes no decision.

        With one exception. An action that declares no effects is the escape
        hatch - it is reached for precisely when Ran has no dedicated action for
        what is needed, and Ran learns nothing from its output. What it was
        *for* is then the only record of a gap in the action space, and that is
        worth one call whatever the setting says.
        """
        if not self.settings.narrate and not chosen.ttp.effects:
            self.journal.write(
                J.ROUTE,
                action="narrate-escape-hatch",
                reason=f"{chosen.ttp.id} declares no effects; recording what it was for",
                chosen=chosen.key,
                decided_by="harness",
            )
        elif not self.settings.narrate:
            # The template carries the same facts an LLM would have restated,
            # taken from the decision itself rather than described after it.
            who = "jev"
            if verdict.decisiveness < self.settings.auto_execute_decisiveness:
                who = "delegate tie-break"
            return (
                f"{chosen.ttp.name or chosen.ttp.id} ({chosen.ttp.tactic}) against "
                f"{chosen.target_id}. Chosen by {who} from {verdict.n_options} options: "
                f"decisiveness {verdict.decisiveness:.2f}, confidence "
                f"{verdict.confidence:.2f}, expected information gain "
                f"{verdict.information_gain:.1f}/4, estimated noise "
                f"{verdict.noise:.1f}/4, stance {verdict.stance}."
            )
        reasoning = await self.delegate.write_reasoning(
            chosen,
            {
                "confidence": verdict.confidence,
                "probabilities": dict(verdict.ranked()),
                "noise": verdict.noise,
                "information_gain": verdict.information_gain,
                "resolution_status": status,
            },
            state,
        )
        self.journal.write(
            J.DELEGATE_CALL,
            purpose="write_reasoning",
            model=getattr(self.delegate, "model", self.delegate.name),
            summary=reasoning,
            exchange=getattr(self.delegate, "last_exchange", {}),
        )
        return reasoning

    async def _resolve_args(
        self, chosen: Candidate, state: dict[str, Any], resolution: ActionResolution
    ) -> ResolvedArgs | None:
        """Run the second argument round. None when the action is blocked."""
        resolved = await resolve_arguments(
            resolution,
            jev=self.jev,
            delegate=self.delegate,
            candidate=chosen,
            state=state,
            params={p.name: p for p in chosen.ttp.params},
        )
        self.journal.write(
            J.JEV_SUBQUESTION,
            question="argument_resolution",
            answer=resolved.summary(),
            status=resolution.status,
            diagnostics=resolved.diagnostics,
        )
        if resolved.blocked:
            # Being blocked never reached the circuit breaker, because nothing
            # executed and so nothing was assessed. One blocked action was then
            # re-selected on twenty consecutive turns.
            times = self.failures.record_blocked(
                chosen.ttp.id, chosen.target_id, resolved.blocking_reasons
            )
            self.journal.write(
                J.ROUTE,
                action="abandon",
                reason="action is blocked",
                chosen=chosen.key,
                reasons=resolved.blocking_reasons,
                times_blocked=times,
                given_up=self._given_up(chosen.ttp, chosen.target_id) is not None,
            )
            return None
        # The arguments are only known now, and this is the one place they can
        # be checked. An action whose effect names a parameter is exempt from
        # the already-succeeded guard - reading one file says nothing about the
        # next - but that exemption was read as "never check", and turns 87-101
        # of one campaign read the same service-account token from the same two
        # pods fifteen times. The exemption is about the *argument*, so the
        # argument is what is checked.
        done = succeeded_with(self.history, chosen.ttp.id, chosen.target_id)
        if {k: str(v) for k, v in resolved.args.items()} in done:
            self.journal.write(
                J.ROUTE,
                action="abandon",
                reason="already run here with exactly these arguments, and it worked",
                chosen=chosen.key,
                args=dict(resolved.args),
                decided_by="harness",
            )
            return None
        return resolved

    def _given_up(self, ttp: TTP, target_id: str) -> str | None:
        """Why this action is no longer offered against this target.

        Two reasons, both of which mean a repeat cannot tell us anything: every
        procedure has failed, or it already worked and there is nothing further
        to learn from doing it again.

        Unless the reason it failed has since been removed. An action that
        needed `kubectl` and failed for want of it is not a dead action once
        `install-kubectl` has run - the record describes a world that no longer
        exists, so it is dropped rather than held against the action forever.
        """
        why = self.failures.give_up_reason(ttp.id, target_id, [p.id for p in ttp.procedures])
        if why and self._cause_removed(ttp, target_id):
            return None
        if why:
            return why
        if varies_by_argument(ttp.effects):
            # `sys.has-binary(${PKG})`: what it achieved depends on what it was
            # given, so installing `curl` says nothing about installing `nmap`.
            return None
        return already_succeeded(self.history, ttp.id, target_id)

    def _cause_removed(self, ttp: TTP, target_id: str) -> bool:
        """Did something supply the binary this action failed for want of?"""
        binary = required_binary(ttp)
        if not binary or not self.capabilities.was_provided(target_id, binary):
            return False
        forgotten = self.failures.forget(ttp.id, target_id)
        forgotten += self.procedures.forget(ttp.id, target_id)
        self.journal.write(
            J.ROUTE,
            action="reconsider",
            reason=f"`{binary}` is available now; earlier failures no longer apply",
            chosen=f"{ttp.id}->{target_id}",
            forgotten=forgotten,
            decided_by="harness",
        )
        return True

    def _exec_system_for(
        self, chosen: Candidate, procedure_id: str | None, graph: Graph | None
    ) -> str | None:
        """Run it from somewhere that has the tool, when the default route does not.

        Ran picks the execution system by path-finding and accepts
        `execSystemId` to override it. The harness never set it, so
        `check-token-permissions` failed 20 times for want of `kubectl`,
        `curl` and `wget` on the pod it was routed through - while the operator
        host had all three, and the same check works from Ran's own UI.

        Only set when Ran says this procedure's tool is absent. Where Ran has
        not judged, its routing stands.
        """
        readiness = chosen.ttp.action_state
        if graph is None or readiness is None or not readiness.reports_procedures:
            return None
        if not procedure_id or procedure_id not in readiness.unavailable_procedures():
            return None
        tool = procedure_tools(chosen.ttp).get(procedure_id)
        elsewhere = controls_tool(graph, tool) if tool else None
        if elsewhere and elsewhere != chosen.target_id:
            self.journal.write(
                J.ROUTE,
                action="run-elsewhere",
                reason=f"`{tool}` is absent on the default route; {elsewhere} has it",
                chosen=chosen.key,
                exec_system=elsewhere,
                decided_by="harness",
            )
            return elsewhere
        return None

    async def _pick_procedure(self, chosen: Candidate, state: dict[str, Any]) -> str | None:
        # A procedure already known to fail here is not offered again: its
        # absence is a fact about this target, learned by trying. Both the
        # in-turn fallback record and the cross-turn give-up list contribute.
        known_bad = dict.fromkeys(self.procedures.failed(chosen.ttp.id, chosen.target_id))
        known_bad.update(
            dict.fromkeys(self.failures.dead_procedures(chosen.ttp.id, chosen.target_id))
        )
        procs = [p for p in chosen.ttp.procedures if p.id not in known_bad] or list(
            chosen.ttp.procedures
        )
        # Which procedures can actually run. `install-package` offers `apt` and
        # `apk`, and nothing in the belief state says which distro this is -
        # `os` is only ever "Linux" - so asking Jev to choose is asking it to
        # guess.
        #
        # Ran evaluates this per target, and its published vocabulary is
        # explicit that clients should read `actionState.procedures` rather than
        # derive readiness from the binary map. So its verdict wins; the
        # inference is kept only for builds that do not report one. `unknown`
        # stays runnable either way - never having probed for a tool is not
        # evidence that it is absent.
        readiness = chosen.ttp.action_state
        refused = readiness.unavailable_procedures() if readiness is not None else {}
        runnable = (
            [p for p in procs if p.id not in refused]
            if refused
            else [
                p
                for p in procs
                if p.tool and not self.capabilities.is_missing(chosen.target_id, p.tool)
            ]
        )
        # Among what may run, prefer what Ran has seen work. `ready` and
        # `unknown` are equally permitted, so both survived and Jev was asked to
        # choose between them blind - and picked `apk` on a Debian pod, which
        # came back `sh: 76: apk: not found`. Ran had already observed `apt`
        # there. Across the live environment 39 of 414 multi-procedure choices
        # are ones Ran has answered this way.
        #
        # A preference, not a filter: with nothing proven, nothing changes.
        proven = readiness.proven_procedures() if readiness is not None else set()
        if proven:
            runnable = [p for p in runnable if p.id in proven] or runnable
        if runnable and len(runnable) < len(procs):
            dropped = sorted(
                refused.get(p.id) or f"`{p.tool}` is not installed on this target"
                for p in procs
                if p not in runnable
            )
            self.journal.write(
                J.JEV_SUBQUESTION,
                question="procedure",
                answer=runnable[0].id if len(runnable) == 1 else "",
                reason="; ".join(dropped),
                excluded=sorted(p.id for p in procs if p not in runnable),
                decided_by="ran" if refused else "harness",
            )
            procs = runnable
        if len(procs) == 1:
            return procs[0].id
        if not procs:
            return None
        pid, conf, raw = await self.jev.pick_procedure(state, chosen)
        self.journal.write(
            J.JEV_SUBQUESTION,
            question="procedure",
            answer=pid,
            confidence=conf,
            excluded=sorted(known_bad) or None,
            detail=raw,
        )
        return pid

    async def _ground(
        self,
        chosen: Candidate,
        verdict: JevVerdict,
        state: dict[str, Any],
        graph: Graph | None = None,
    ) -> ExecuteActionCmd | None:
        ttp = chosen.ttp

        procedure_id: str | None = None
        if len(ttp.procedures) == 1:
            procedure_id = ttp.procedures[0].id
        elif len(ttp.procedures) > 1:
            procedure_id, conf, raw = await self.jev.pick_procedure(state, chosen)
            self.journal.write(
                J.JEV_SUBQUESTION,
                question="procedure",
                answer=procedure_id,
                confidence=conf,
                detail=raw,
            )

        auth_identity_id: str | None = None
        eligible: list[AuthIdentity] = []
        if ttp.needs_auth_identity:
            eligible = await self.ran.eligible_auth_identities(ttp.id, chosen.target_id)
            identity_ids = [i.id for i in eligible]
            if len(identity_ids) == 1:
                auth_identity_id = identity_ids[0]
            elif len(identity_ids) > 1:
                choice, conf, raw = await self.jev.pick_enum_param(
                    state,
                    chosen,
                    "K8S_AUTH",
                    "which captured identity to authenticate as",
                    identity_ids,
                )
                auth_identity_id = choice
                self.journal.write(
                    J.JEV_SUBQUESTION,
                    question="K8S_AUTH",
                    answer=choice,
                    confidence=conf,
                    detail=raw,
                )

        # Route each parameter to whoever owns the decision. See brain/params.py:
        # placeholders are Ran's to ground, finite sets are Jev's to choose, and
        # only genuinely open values reach the delegate.
        auth_pool: list[str] | None = [i.id for i in eligible] if ttp.needs_auth_identity else None
        plan = plan_params(ttp, graph or Graph(), auth_identities=auth_pool)
        self.journal.write(J.JEV_SUBQUESTION, question="param_plan", answer=plan.summary())

        if plan.blocked:
            self.journal.write(
                J.ERROR,
                error="action cannot be grounded",
                detail={p.name: why for p, why in plan.unsatisfiable},
                action=ttp.id,
            )

        args: dict[str, str] = {}

        # Ran-grounded: omitted entirely. Sending `${NS}` as a literal is what
        # produced a fifth of all HTTP 400s.
        for p_ in plan.ran:
            self.journal.write(
                J.JEV_SUBQUESTION,
                question=p_.name,
                answer="(left to Ran)",
                confidence=1.0,
                detail={"default": p_.default},
            )

        for p_ in plan.default:
            if p_.default:
                args[p_.name] = p_.default

        for p_, candidates in plan.entity:
            if p_.name == "K8S_AUTH" and auth_identity_id:
                continue  # already chosen above
            if len(candidates) == 1:
                args[p_.name] = candidates[0]
                continue
            value, conf, raw = await self.jev.pick_enum_param(
                state, chosen, p_.name, p_.description or f"which {p_.type}", candidates
            )
            args[p_.name] = value
            self.journal.write(
                J.JEV_SUBQUESTION, question=p_.name, answer=value, confidence=conf, detail=raw
            )

        for p_ in plan.boolean:
            flag, prob, raw = await self.jev.pick_bool_param(
                state, chosen, p_.name, p_.description or "", p_.default
            )
            args[p_.name] = coerce_bool(flag)
            self.journal.write(
                J.JEV_SUBQUESTION,
                question=p_.name,
                answer=coerce_bool(flag),
                confidence=abs(prob - 0.5) * 2,
                detail=raw,
            )

        for p_ in plan.enumerated:
            value, conf, raw = await self.jev.pick_enum_param(
                state, chosen, p_.name, p_.description or "", list(p_.options or [])
            )
            # `options` enumerates element values while a stringList parameter
            # takes a list; sending the bare element is rejected.
            args[p_.name] = f'["{value}"]' if p_.type == "stringList" else value
            self.journal.write(
                J.JEV_SUBQUESTION,
                question=p_.name,
                answer=args[p_.name],
                confidence=conf,
                detail=raw,
            )

        if plan.open_ended:
            filled = await self.delegate.fill_params(chosen, plan.open_ended, state)
            args.update({k: v for k, v in filled.items() if v})
            self.journal.write(
                J.DELEGATE_CALL,
                purpose="fill_params",
                model=getattr(self.delegate, "model", self.delegate.name),
                summary=", ".join(f"{k}={v}" for k, v in filled.items())[:200],
                args=filled,
                exchange=getattr(self.delegate, "last_exchange", {}),
            )
            # Same rule as the resolution path: an unfilled required argument
            # means the action would run with it empty. NullDelegate returns
            # nothing for a parameter with no default, which is how
            # `bash -c "${COMMAND} ${ARGS}"` came to execute as `bash -c " "`.
            missing = [p_.name for p_ in plan.open_ended if p_.required and not args.get(p_.name)]
            if missing:
                self.journal.write(
                    J.ERROR,
                    error="required arguments were not supplied; action not executed",
                    action=ttp.id,
                    target=chosen.target_id,
                    missing=missing,
                    delegate=self.delegate.name,
                )
                return None

        reasoning = await self.delegate.write_reasoning(
            chosen,
            {
                "confidence": verdict.confidence,
                "probabilities": dict(verdict.ranked()),
                "noise": verdict.noise,
                "information_gain": verdict.information_gain,
                "stance": verdict.stance,
            },
            state,
        )
        self.journal.write(
            J.DELEGATE_CALL,
            purpose="write_reasoning",
            model=getattr(self.delegate, "model", self.delegate.name),
            summary=reasoning,
            exchange=getattr(self.delegate, "last_exchange", {}),
        )

        return ExecuteActionCmd(
            actionId=ttp.id,
            targetId=chosen.target_id,
            procedureId=procedure_id,
            authIdentityId=auth_identity_id,
            args=args,
            executionTimeoutSeconds=self.settings.execution_timeout_seconds,
            reasoning=reasoning,
        )

    # --- execution -------------------------------------------------------

    async def _execute_once(self, cmd: ExecuteActionCmd, chosen: Candidate) -> dict[str, Any]:
        """Execute, and learn from the attempt. One procedure, one attempt.

        The harness used to walk the action's remaining procedures on a failed
        no-op, on the grounds that a missing binary is environment learning
        rather than a failed action. In practice it fired three requests at Ran
        inside 40ms for one decision, every one of them failing the same way,
        and the operator never saw a choice being made. Removed on request.

        What the attempt taught is still kept: the procedure is marked failed on
        this target so it is not offered again, and a missing binary declared by
        Ran's own `requires` is recorded against the target.
        """
        pid = cmd.procedure_id or ""
        outcome = await self._execute(cmd, chosen)
        measured = outcome.get("measured")
        if not was_no_op(measured):
            return outcome

        reason = str((measured or {}).get("fail_reason") or "failed with no effect")
        # What a failure establishes is that this procedure did not work here.
        # It does *not* establish that the procedure's tool is missing: the
        # nsenter escape failed 28 times with `Operation not permitted`, which
        # means nsenter ran and the kernel refused it. Concluding absence from
        # that sent the campaign to install util-linux 54 times. Absence is
        # Ran's to report, and it reports `unknown` rather than guessing.
        self.procedures.record(chosen.ttp.id, chosen.target_id, pid, reason)

        all_ids = [p.id for p in chosen.ttp.procedures]
        if not self.procedures.untried(chosen.ttp.id, chosen.target_id, all_ids):
            self.journal.write(
                J.ERROR,
                error="every procedure for this action failed on this target",
                action=chosen.ttp.id,
                target=chosen.target_id,
                attempted=[pid],
                last_reason=reason,
            )
            outcome["all_procedures_failed"] = True
        return outcome

    async def _execute(self, cmd: ExecuteActionCmd, chosen: Candidate) -> dict[str, Any]:
        import time

        self.journal.write(J.RAN_REQUEST, **cmd.wire())
        sent_at_ms = int(time.time() * 1000) - 2000  # small clock-skew allowance

        if self.settings.dry_run:
            self.journal.write(J.RAN_RESPONSE, http_status=0, status="dry-run", dry_run=True)
            return {"status": "dry-run", "note": "not executed; JEVRAN_DRY_RUN is set"}

        queue = self.events.subscribe()
        try:
            result = await self.ran.execute(cmd)
            self.journal.write(
                J.RAN_RESPONSE,
                http_status=result.http_status,
                status=result.status,
                task_id=result.command_id,
                error=result.error,
            )
            if result.error:
                self.failures_seen += 1
                # A rejection is not a void. `record_preparation_failure` writes
                # an execution record and publishes `TtpExecuted{success:false}`
                # - Ran only drops the id from the HTTP error. So the measured
                # failure is there to be read, and reading it beats asking a
                # model to infer one from the error string.
                measured = await self._measure(cmd, sent_at_ms, result.command_id)
                self.failures.record(
                    cmd.action_id,
                    cmd.target_id,
                    cmd.args,
                    turn=self.journal.turn,
                    http_status=result.http_status,
                    error=(measured or {}).get("fail_reason") or result.error,
                    procedure_id=cmd.procedure_id or "",
                )
                rejected = {
                    "status": "error",
                    "error": result.error,
                    "http": result.http_status,
                }
                if measured:
                    rejected["measured"] = measured
                return rejected

            outcome: dict[str, Any]
            if result.http_status == 202:
                outcome = await self._await_verdict(queue, result.command_id)
            else:
                outcome = {"status": result.status or "ok", "http": result.http_status}

            # Ran measures what the action actually did. Prefer that over asking
            # a model to infer it from the command it sent.
            measured = await self._measure(cmd, sent_at_ms, result.command_id)
            if measured:
                outcome["measured"] = measured
            return outcome
        finally:
            self.events.unsubscribe(queue)

    async def _measure(
        self, cmd: ExecuteActionCmd, since_ms: int, command_id: str | None = None
    ) -> dict[str, Any] | None:
        """Wait for Ran to finish, then read what the action actually did.

        The wait is the loop's back-pressure: Ran answers 200 while the command
        is still running, so without it the next turn is decided and submitted
        on top of work still in flight.
        """
        import time

        started = time.monotonic()
        if self.settings.await_completion:
            rec = await self.ran.await_record(
                cmd.action_id,
                cmd.target_id,
                since_ms=since_ms,
                # Ran now names the record it created, so it is fetched rather
                # than matched on (action, target, time).
                command_id=command_id,
                # Ran is told to give up at executionTimeoutSeconds; allow a
                # little beyond that for it to write the record.
                timeout=(cmd.execution_timeout_seconds or 60) + 15,
            )
            waited = time.monotonic() - started
            if rec is not None and not rec.get("completed_at_ms"):
                self.journal.write(
                    J.ERROR,
                    error="action did not finish within its timeout; continuing anyway",
                    action=cmd.action_id,
                    target=cmd.target_id,
                    waited_seconds=round(waited, 1),
                )
            elif waited > 1.0:
                self.journal.write(
                    J.RAN_EVENT,
                    event="waited-for-completion",
                    summary=f"{waited:.1f}s",
                    payload={"seconds": round(waited, 1), "action": cmd.action_id},
                )
        else:
            rec = (
                await self.ran.execution_record(command_id)
                if command_id
                else await self.ran.latest_record(cmd.action_id, cmd.target_id, since_ms=since_ms)
            )

        if rec is None:
            self.journal.write(
                J.ERROR,
                error="no execution record matched the action just run; "
                "succeeded/new_information fall back to Jev's estimate",
                action=cmd.action_id,
                target=cmd.target_id,
            )
            return None
        audits = rec.get("parseAudits") or []
        measured = {
            "record_id": rec.get("id"),
            "success": bool(rec.get("success")),
            "exit_code": rec.get("exit_code"),
            "fail_reason": rec.get("fail_reason") or "",
            "discovered_entities": rec.get("discovered_entities") or [],
            "facts_written": sum(int(a.get("inferred_facts_written") or 0) for a in audits),
            "results": (rec.get("results") or [])[:5],
        }
        self.journal.write(
            J.RAN_EVENT, event="execution-record", summary=str(rec.get("id")), payload=measured
        )
        return measured

    async def _await_verdict(
        self, queue: asyncio.Queue[RanEvent], task_id: str | None
    ) -> dict[str, Any]:
        """Block on the SSE feed until Ran reports the action finished.

        Correlation is best-effort: we prefer an event carrying the taskId we were
        given, but accept the next terminal event if Ran does not echo it back.
        """
        deadline = self.settings.execution_timeout_seconds + 30
        try:
            async with asyncio.timeout(deadline):
                while True:
                    evt = await queue.get()
                    payload = evt.data if isinstance(evt.data, dict) else {"data": evt.data}
                    inner = payload.get("data", payload)
                    if not isinstance(inner, dict):
                        inner = {"value": inner}
                    # Not journalled here: the watcher is subscribed to the same
                    # feed for the whole run and writes every event once.
                    if evt.event not in TERMINAL:
                        continue
                    if task_id and inner.get("id") not in (None, task_id):
                        continue
                    return {"status": "finished", "event": evt.event, "record": inner}
        except TimeoutError:
            self.journal.write(
                J.ERROR, error=f"no terminal SSE event within {deadline}s", task_id=task_id
            )
            return {"status": "timeout", "task_id": task_id}

    # --- helpers ---------------------------------------------------------

    def _halt(self, reason: str) -> bool:
        self.stop_reason = reason
        return False


async def run_campaign(
    settings: Settings,
    journal: Journal,
    *,
    directive: Directive,
    delegate: Delegate,
    source: CandidateSource = "applicable",
    target_id: str | None = None,
    stepper: Stepper | None = None,
    on_runner: Callable[[CampaignRunner], None] | None = None,
) -> str:
    """Wire everything up and run one campaign to completion."""
    settings.require_jev_key()
    ran = RanClient(settings.ran_base_url)
    jev = JevDriver(
        model=settings.jev_model,
        client=decision_model(
            settings.decider, model=settings.jev_model, base_url=settings.strands_url
        ),
    )
    events = RanEventStream(base_url=settings.ran_base_url)
    runner = CampaignRunner(
        settings=settings,
        ran=ran,
        jev=jev,
        delegate=delegate,
        journal=journal,
        events=events,
        directive=directive,
        source=source,
        target_id=target_id,
        stepper=stepper or AutoStepper(),
    )
    if on_runner is not None:
        # Hands the caller a reference so operator controls can reach it.
        on_runner(runner)
    try:
        return await runner.run()
    finally:
        with contextlib.suppress(Exception):
            await ran.aclose()
        with contextlib.suppress(Exception):
            await jev.aclose()
        with contextlib.suppress(Exception):
            await delegate.aclose()


def new_campaign_id() -> str:
    return uuid.uuid4().hex[:8]
