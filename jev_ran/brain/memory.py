"""Campaign memory: what failed, and whether the campaign is getting anywhere.

Both of these were missing, and their absence produced the random-walk failure:

  * Without failure memory the loop re-offered an action Ran had already
    rejected, with byte-identical arguments, turn after turn. Nothing read the
    error, so nothing learned from it.
  * Without stall detection the loop ran 50 turns while Jev reported new
    information on none of them. Every signal needed to notice was being
    collected and then thrown away.
"""

from __future__ import annotations

import hashlib
import json
from collections import deque
from dataclasses import dataclass, field
from typing import Any


def _args_key(args: dict[str, str]) -> str:
    return hashlib.sha1(json.dumps(args, sort_keys=True).encode()).hexdigest()[:12]


@dataclass(slots=True)
class Failure:
    turn: int
    args: dict[str, str]
    args_key: str
    http_status: int
    error: str
    procedure_id: str = ""


@dataclass
class FailureMemory:
    """Remembers rejected actions so they are not offered again unchanged."""

    # (ttp_id, target_id, procedure_id) -> failures
    #
    # Keyed on the procedure, not just the action. An action often carries
    # several procedures for the same effect, and one of them failing says
    # nothing about the others - giving up on the action because `kubectl` is
    # absent would skip the direct-API procedure that would have worked.
    # The action is abandoned only once every procedure has been exhausted.
    failures: dict[tuple[str, str, str], list[Failure]] = field(default_factory=dict)
    # How many failures of one procedure before that procedure is dropped.
    give_up_after: int = 2
    # (ttp_id, target_id) -> reasons it could not be grounded at all.
    #
    # Separate from `failures` because being blocked is a property of the
    # action against the target - unsatisfied prerequisites - not of any
    # procedure. Recording it per procedure would never trip the give-up, which
    # is how one blocked action came to be re-selected on twenty consecutive
    # turns without ever executing.
    blocked: dict[tuple[str, str], list[str]] = field(default_factory=dict)

    def record(
        self,
        ttp_id: str,
        target_id: str,
        args: dict[str, str],
        *,
        turn: int,
        http_status: int,
        error: str,
        procedure_id: str = "",
    ) -> None:
        """Remember a failed attempt.

        "Failed" deliberately includes the case where Ran rejects the request
        outright and writes no execution record: a campaign spent 17 of 25 turns
        re-selecting `check-kubeconfig-permissions` after 13 consecutive HTTP
        400s, because nothing downstream of the rejection fed back into
        selection.
        """
        self.failures.setdefault((ttp_id, target_id, procedure_id or ""), []).append(
            Failure(
                turn=turn,
                args=dict(args),
                args_key=_args_key(args),
                http_status=http_status,
                error=(error or "")[:500],
                procedure_id=procedure_id or "",
            )
        )

    def for_pair(
        self, ttp_id: str, target_id: str, procedure_id: str | None = None
    ) -> list[Failure]:
        """Failures for one procedure, or across all of them when unspecified."""
        if procedure_id is not None:
            return self.failures.get((ttp_id, target_id, procedure_id), [])
        return [
            f for (t, g, _), v in self.failures.items() if (t, g) == (ttp_id, target_id) for f in v
        ]

    def rejected_args(self, ttp_id: str, target_id: str) -> set[str]:
        """Argument sets Ran has already refused. Repeating one is pure waste."""
        return {f.args_key for f in self.for_pair(ttp_id, target_id)}

    def errors_for(self, ttp_id: str, target_id: str) -> list[str]:
        """Ran's own error text, handed to the delegate so it can repair args."""
        return [f.error for f in self.for_pair(ttp_id, target_id) if f.error]

    def record_blocked(self, ttp_id: str, target_id: str, reasons: list[str]) -> int:
        """Remember that Ran could not ground this action here at all."""
        seen = self.blocked.setdefault((ttp_id, target_id), [])
        seen.append("; ".join(reasons)[:300] or "blocked")
        return len(seen)

    def times_blocked(self, ttp_id: str, target_id: str) -> int:
        return len(self.blocked.get((ttp_id, target_id), []))

    def dead_procedures(self, ttp_id: str, target_id: str) -> set[str]:
        """Procedures of this action that have failed too often on this target."""
        return {
            proc
            for (t, g, proc), v in self.failures.items()
            if (t, g) == (ttp_id, target_id)
            and (len({f.args_key for f in v}) >= self.give_up_after or len(v) >= self.give_up_after)
        }

    def exhausted(self, ttp_id: str, target_id: str, procedure_id: str = "") -> bool:
        """True once ONE procedure keeps failing - stop using that procedure.

        Counts distinct argument sets *and* total attempts: an action rejected
        for a reason unrelated to its arguments (a malformed entity, a missing
        prerequisite) fails identically every time, so counting only distinct
        arguments would never trip.
        """
        fails = self.for_pair(ttp_id, target_id, procedure_id)
        return (
            len({f.args_key for f in fails}) >= self.give_up_after
            or len(fails) >= self.give_up_after
        )

    def action_exhausted(self, ttp_id: str, target_id: str, procedure_ids: list[str]) -> bool:
        """True only when EVERY procedure of this action has been given up on.

        This is the condition for removing an action from the option set. One
        procedure failing must not condemn the action - that is exactly the case
        the procedure fallback exists to handle, and keying the give-up on the
        action alone would stop the fallback from ever being tried.
        """
        if not procedure_ids:
            return self.exhausted(ttp_id, target_id, "")
        dead = self.dead_procedures(ttp_id, target_id)
        return all(p in dead for p in procedure_ids)

    def last_error(self, ttp_id: str, target_id: str) -> str:
        fails = self.for_pair(ttp_id, target_id)
        return fails[-1].error if fails else ""

    def give_up_reason(self, ttp_id: str, target_id: str, procedure_ids: list[str]) -> str | None:
        """Why this action is no longer offered here, or None if it still is."""
        # Blocked is action-level: Ran could not ground it against this target
        # at all, so no procedure will change that.
        blocked = self.blocked.get((ttp_id, target_id), [])
        if len(blocked) >= self.give_up_after:
            return f"blocked {len(blocked)} times: {blocked[-1]}"
        if not self.action_exhausted(ttp_id, target_id, procedure_ids):
            return None
        tried = sorted(self.dead_procedures(ttp_id, target_id)) or ["(single procedure)"]
        return f"every procedure failed ({', '.join(tried)}): {self.last_error(ttp_id, target_id)}"

    def would_repeat(self, ttp_id: str, target_id: str, args: dict[str, str]) -> bool:
        return _args_key(args) in self.rejected_args(ttp_id, target_id)

    def forget(self, ttp_id: str, target_id: str) -> int:
        """Drop what we know about this action here, cause and all.

        For when the reason it failed has since been removed - the binary it
        needed has been installed - so the record describes a world that no
        longer exists.
        """
        dropped = 0
        for key in [k for k in self.failures if k[:2] == (ttp_id, target_id)]:
            dropped += len(self.failures.pop(key))
        dropped += len(self.blocked.pop((ttp_id, target_id), []))
        return dropped

    def migrate_target(self, old: str, new: str) -> int:
        """Carry what failed here to the id Ran now uses. See `brain.aliases`."""
        moved = 0
        for store in (self.failures, self.blocked):
            for key in [k for k in store if k[1] == old]:
                moved += 1
                dest = (key[0], new, *key[2:])
                store.setdefault(dest, []).extend(store.pop(key))  # type: ignore[arg-type]
        return moved

    def summary(self) -> dict[str, Any]:
        return {
            "action_procedure_pairs_failed": len(self.failures),
            "procedures_given_up": sum(
                1 for (t, g, proc) in self.failures if self.exhausted(t, g, proc)
            ),
            "total_rejections": sum(len(v) for v in self.failures.values()),
        }


@dataclass
class StallDetector:
    """Is the campaign actually getting anywhere?

    Watches the observation signals Jev already produces. A campaign is stalled
    when, across a window of turns, it learned nothing new and gained nothing -
    regardless of how confident any individual decision looked.
    """

    window: int = 5
    new_info_threshold: float = 0.5
    _recent: deque[dict[str, float]] = field(default_factory=lambda: deque(maxlen=16))
    stalls: int = 0

    def observe(
        self, *, new_information: float, succeeded: float, compromised: int, coverage: float
    ) -> None:
        self._recent.append(
            {
                "new_information": new_information,
                "succeeded": succeeded,
                "compromised": float(compromised),
                "coverage": coverage,
            }
        )

    @property
    def ready(self) -> bool:
        return len(self._recent) >= self.window

    def stalled(self) -> tuple[bool, str]:
        """Returns (stalled, human-readable reason)."""
        if not self.ready:
            return False, ""
        recent = list(self._recent)[-self.window :]

        learned = max(r["new_information"] for r in recent)
        if learned >= self.new_info_threshold:
            return False, ""

        gained = recent[-1]["compromised"] > recent[0]["compromised"]
        if gained:
            return False, ""

        moved = recent[-1]["coverage"] - recent[0]["coverage"]
        if moved >= 0.5:
            return False, ""

        return True, (
            f"no new information in {self.window} turns "
            f"(best {learned:.2f} < {self.new_info_threshold}), "
            f"no new compromise, coverage moved {moved:+.2f}"
        )

    def mark_stall(self) -> int:
        self.stalls += 1
        self._recent.clear()
        return self.stalls

    def summary(self) -> dict[str, Any]:
        stalled, reason = self.stalled()
        return {"stalled": stalled, "reason": reason, "stalls_so_far": self.stalls}


@dataclass
class ProcedureMemory:
    """Which procedures have already failed, per (action, target).

    An action often carries several procedures for the same effect - kubectl or
    a direct API request, `ip` or `hostname`, `grep` or `find`. One failing
    because the tool is absent is not a failure of the action: it is a fact
    about the environment, and the next procedure may well work.

    Retrying belongs here rather than in another Jev round. The model has
    already decided *what* to do; which mechanism happens to exist on the host
    is an environment detail the harness discovers by trying, and asking a model
    to re-pick from the same menu it just picked from would be both slower and
    no better informed.
    """

    # (ttp_id, target_id) -> {procedure_id: reason}
    failures: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)

    def record(self, ttp_id: str, target_id: str, procedure_id: str, reason: str) -> None:
        self.failures.setdefault((ttp_id, target_id), {})[procedure_id] = reason[:300]

    def failed(self, ttp_id: str, target_id: str) -> dict[str, str]:
        return self.failures.get((ttp_id, target_id), {})

    def untried(self, ttp_id: str, target_id: str, procedure_ids: list[str]) -> list[str]:
        known = self.failed(ttp_id, target_id)
        return [p for p in procedure_ids if p not in known]

    def exhausted(self, ttp_id: str, target_id: str, procedure_ids: list[str]) -> bool:
        return bool(procedure_ids) and not self.untried(ttp_id, target_id, procedure_ids)

    def forget(self, ttp_id: str, target_id: str) -> int:
        """The procedure that failed for want of a tool is offered again once
        the tool is there. Blacklisting `kubectl` forever because `kubectl` was
        not installed yet is exactly backwards."""
        return len(self.failures.pop((ttp_id, target_id), {}))

    def migrate_target(self, old: str, new: str) -> int:
        moved = 0
        for key in [k for k in self.failures if k[1] == old]:
            moved += 1
            self.failures.setdefault((key[0], new), {}).update(self.failures.pop(key))
        return moved

    def observations(self) -> list[str]:
        """What has been learned about the environment, for the belief state."""
        return [
            f"{ttp} via {proc} on {target}: {reason}"
            for (ttp, target), procs in self.failures.items()
            for proc, reason in procs.items()
        ]

    def summary(self) -> dict[str, Any]:
        return {
            "pairs_with_failed_procedures": len(self.failures),
            "failed_procedures": sum(len(v) for v in self.failures.values()),
        }


def varies_by_argument(effects: list[str]) -> bool:
    """Does this action's outcome depend on what it is given?

    Ran writes an effect as `sys.has-binary(${PKG})` when the result *is* the
    argument. Installing `curl` therefore says nothing about installing `nmap` -
    and retiring `install-package` because it "already succeeded" left one
    campaign with two missing tools and no way to get either.
    """
    return any("${" in str(effect) for effect in effects or [])


def installed_for(history: list[dict[str, Any]], target_id: str) -> set[str]:
    """Binaries a successful install here has already been aimed at.

    `install-package` declares `sys.has-binary(${PKG})`, so it is never retired
    for having succeeded once - installing `curl` says nothing about `nmap`.
    That left nothing bounding it, and one campaign installed `procps` four
    times.

    Keyed on the *binary*, not the package. Keying on the package compared
    `util-linux` against `nsenter`, never matched, and the campaign installed
    util-linux on eight consecutive turns while the install reported success
    every time.
    """
    return {
        str(h.get("install_for") or "")
        for h in history
        if h.get("target") == target_id and float(h.get("succeeded") or 0.0) >= 0.7
    } - {""}


def succeeded_with(
    history: list[dict[str, Any]], ttp_id: str, target_id: str
) -> list[dict[str, str]]:
    """Argument sets this action has already run successfully with, here.

    An action whose effect names a parameter - `file:content(${PATH})`,
    `sys.has-binary(${PKG})` - is not retired by having worked once: reading one
    file says nothing about the next. That was read as "never check", which is
    a different claim, and turns 87-101 of one campaign read
    `/var/run/secrets/kubernetes.io/serviceaccount/token` fifteen times from the
    same two pods.

    What varies is the *argument*, so that is what the guard keys on.
    """
    out: list[dict[str, str]] = []
    for h in history:
        if h.get("ttp") != ttp_id or h.get("target") != target_id:
            continue
        if float(h.get("succeeded") or 0.0) < 0.7:
            continue
        args = {str(k): str(v) for k, v in (h.get("args") or {}).items()}
        if args and args not in out:
            out.append(args)
    return out


def already_succeeded(history: list[dict[str, Any]], ttp_id: str, target_id: str) -> str | None:
    """Has this action already worked here? Then running it again tells us nothing.

    Ran's actions are overwhelmingly reads, and a read against an unchanged
    target returns what the belief state already holds. Annotating the option
    with `already_attempted: {last_outcome: succeeded}` was not enough - it
    reads as encouragement, and one campaign ran `check-token-permissions`
    against the same service account on four separate turns, each time
    measuring success and learning nothing.

    Deliberately not re-admitted later. Every execution makes Ran emit
    `facts-changed`, so any "the world moved" rule would re-admit the action on
    the very next turn and the loop would come straight back.
    """
    wins = [
        h
        for h in history
        if h.get("ttp") == ttp_id
        and h.get("target") == target_id
        and float(h.get("succeeded") or 0.0) >= 0.7
    ]
    if not wins:
        return None
    turns = ", ".join(str(h.get("turn")) for h in wins)
    return f"already succeeded here (turn {turns}); its result is in the state"


def was_no_op(measured: dict[str, Any] | None) -> bool:
    """Did an execution fail without changing or revealing anything?

    The retry gate. Ran reports `success`, plus the entities discovered and the
    facts written by each parse audit. An attempt that failed *and* produced
    neither can be safely retried through a different procedure; one that
    produced either may have had a real effect, and repeating it could
    duplicate that effect.
    """
    if not measured:
        return False
    if measured.get("success"):
        return False
    return not measured.get("discovered_entities") and not int(measured.get("facts_written") or 0)
