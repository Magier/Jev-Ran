"""Pydantic mirrors of the Ran OpenAPI schemas (/api/openapi.yaml).

Every model allows extra fields: Ran evolves faster than this scaffold, and an
unknown key should never crash a campaign mid-flight.
"""

from __future__ import annotations

from typing import Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field


class _Base(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


# --- target-aware action readiness (newer Ran) -------------------------
#
# Ran can report, per (TTP x target), whether an action is runnable and how many
# of its arguments it has already resolved. Older servers omit `actionState`
# entirely, so every consumer of these types must tolerate `None`.

ActionStatus = Literal["ready", "needs_choice", "needs_input", "blocked", "inapplicable"]
ArgumentStatus = Literal[
    "resolved",
    "defaulted",
    "generated_at_execution",
    "needs_input",
    "needs_choice",
    "blocked",
    "omitted",
]

# Statuses a driver may still act on. `blocked` and `inapplicable` are excluded:
# the first cannot run, the second does not apply to this target at all.
VIABLE_STATUSES: frozenset[str] = frozenset({"ready", "needs_choice", "needs_input"})


class ArgumentCounts(_Base):
    total: int = 0
    resolved: int = 0
    needs_input: int = Field(default=0, alias="needsInput")
    needs_choice: int = Field(default=0, alias="needsChoice")
    blocked: int = 0


class ProcedureState(_Base):
    """Ran's readiness verdict for one procedure against one target.

    `unknown` stays executable - never having probed for a tool is not evidence
    it is absent - and only `unavailable` means the tool is known to be missing.
    """

    procedure_id: str = Field(default="", alias="procedureId")
    status: str = "unknown"
    required_tool: str = Field(default="", alias="requiredTool")
    reason: str = ""

    @property
    def runnable(self) -> bool:
        return self.status != "unavailable"


class ActionState(_Base):
    """Readiness summary carried on a TTP when fetched for a specific target."""

    status: str = "ready"
    reasons: list[str] = Field(default_factory=list)
    arguments: ArgumentCounts = Field(default_factory=ArgumentCounts)
    # Per-procedure tool readiness. Ran's vocabulary is explicit that clients
    # should read this rather than deriving readiness from the binary map, which
    # is what this harness did before the field existed. Empty on older builds,
    # where the inference is still the only option.
    procedures: list[ProcedureState] = Field(default_factory=list)
    recommended_procedure_id: str = Field(default="", alias="recommendedProcedureId")

    @property
    def reports_procedures(self) -> bool:
        """Whether this build answered per-procedure readiness at all."""
        return bool(self.procedures)

    @property
    def any_procedure_runnable(self) -> bool:
        """Ran: "the action remains available while any procedure is `ready` or
        `unknown`". Only explicit absence excludes one."""
        return any(p.runnable for p in self.procedures)

    def proven_procedures(self) -> set[str]:
        """Procedures whose tool Ran has actually observed on this target.

        `ready` and `unknown` are equally *permitted* - Ran is explicit about
        that - but they are not equally likely to work, and an unknown is an
        unprobed guess. Where Ran has both, it has already answered the
        question the harness would otherwise put to a model.
        """
        return {p.procedure_id for p in self.procedures if p.status == "ready"}

    def unavailable_procedures(self) -> dict[str, str]:
        """procedure id -> why Ran will not run it."""
        return {
            p.procedure_id: p.reason or f"`{p.required_tool}` is absent"
            for p in self.procedures
            if not p.runnable
        }

    @property
    def viable(self) -> bool:
        return self.status in VIABLE_STATUSES

    @property
    def fully_resolved(self) -> bool:
        return self.status == "ready"

    def summary(self) -> str:
        a = self.arguments
        return f"{self.status} ({a.resolved}/{a.total} arguments resolved)"


class ArgumentSource(_Base):
    """Where a candidate value came from. Provenance, for diagnostics."""

    kind: str = ""
    entity_id: str | None = Field(default=None, alias="entityId")
    field_name: str | None = Field(default=None, alias="field")
    expression: str | None = None

    def describe(self) -> str:
        bits = [b for b in (self.kind, self.entity_id, self.field_name, self.expression) if b]
        return " · ".join(bits)


class ArgumentCandidate(_Base):
    value: str = ""
    label: str = ""
    source: ArgumentSource = Field(default_factory=ArgumentSource)

    def describe(self) -> str:
        text = self.label or self.value
        prov = self.source.describe()
        return f"{text} ({prov})" if prov else text


class ArgumentResolution(_Base):
    """One argument of an action, as Ran resolved it against a target."""

    name: str
    type: str = "string"
    required: bool = False
    status: str = "needs_input"
    value: str | None = None
    description: str = ""
    reason: str = ""
    candidates: list[ArgumentCandidate] = Field(default_factory=list)
    source: ArgumentSource = Field(default_factory=ArgumentSource)

    @property
    def candidate_values(self) -> list[str]:
        return [c.value for c in self.candidates]

    def fingerprint(self) -> tuple[str, str, tuple[str, ...]]:
        """Identity for change detection between the two resolution fetches."""
        return (self.name, self.status, tuple(self.candidate_values))


class ActionResolution(_Base):
    """GET /api/armory/{actionId}/resolution?targetId=..."""

    action_id: str = Field(default="", alias="actionId")
    target_id: str = Field(default="", alias="targetId")
    status: str = "ready"
    reasons: list[str] = Field(default_factory=list)
    arguments: list[ArgumentResolution] = Field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.status in ("blocked", "inapplicable") or any(
            a.status == "blocked" for a in self.arguments
        )

    def blocking_reasons(self) -> list[str]:
        out = list(self.reasons)
        out += [
            f"{a.name}: {a.reason or 'blocked'}" for a in self.arguments if a.status == "blocked"
        ]
        return out

    def fingerprint(self) -> tuple[Any, ...]:
        return (self.status, tuple(a.fingerprint() for a in self.arguments))


class TTPParam(_Base):
    name: str
    type: str = ""
    description: str = ""
    required: bool = False
    default: str = ""
    options: list[str] | None = None


class Procedure(_Base):
    id: str
    command: str = ""
    tool: str | None = None
    is_local_command: bool | None = Field(default=None, alias="isLocalCommand")
    run_on_target: bool | None = Field(default=None, alias="runOnTarget")


class TTP(_Base):
    id: str
    name: str = ""
    description: str = ""
    tactic: str = ""
    techniques: list[str] = Field(default_factory=list)
    status: str = "enabled"
    params: list[TTPParam] = Field(default_factory=list)
    requires: dict[str, Any] = Field(default_factory=dict)
    effects: list[str] = Field(default_factory=list)
    procedures: list[Procedure] = Field(default_factory=list)
    # Present only when the TTP was fetched for a specific target on a Ran
    # build that supports it. `None` means "this server did not say".
    action_state: ActionState | None = Field(default=None, alias="actionState")

    @property
    def is_runnable(self) -> bool:
        return self.status == "enabled" and bool(self.procedures)

    def param(self, name: str) -> TTPParam | None:
        return next((p for p in self.params if p.name == name), None)

    @property
    def needs_auth_identity(self) -> bool:
        return any(p.name == "K8S_AUTH" for p in self.params)


# Entity kinds that are the operator's own tooling rather than part of the
# target environment. Actions against these *operate* infrastructure we control;
# they are not attacks, they are never objectives, and they are not unexplored
# surface waiting to be discovered.
OPERATOR_OWNED_KINDS: frozenset[str] = frozenset({"C2", "OperatorHost", "Listener", "Redirector"})


class Node(_Base):
    id: str
    name: str = ""
    kind: str = ""
    parent: str | None = None
    # Declared by Ran's schema but never populated on the node itself; the real
    # value lives at entity.accessLevel. Use `effective_access` instead.
    access_level: str | None = Field(default=None, alias="accessLevel")
    entity_id: str = Field(default="", alias="entityId")
    entity: dict[str, Any] = Field(default_factory=dict)
    compromised: bool = False
    is_running: bool | None = Field(default=None, alias="isRunning")
    provenance: list[str] = Field(default_factory=list)
    # Set by the harness from the graph's exec-channel edges, not by Ran.
    unreachable_because: str = ""

    # Ran leaves `compromised` unset on nodes it plainly controls - the initial
    # foothold reports compromised=None while carrying an active C2 session,
    # accessLevel "exec" and username "root". Trusting the flag alone reports a
    # campaign with a live shell as having compromised nothing.
    ACCESS_IMPLYING_CONTROL: ClassVar[tuple[str, ...]] = (
        "exec",
        "root",
        "admin",
        "user-exec",
        "code-exec",
    )

    @property
    def operator_owned(self) -> bool:
        """Our own infrastructure: the C2, the host running it, its listeners."""
        return self.kind in OPERATOR_OWNED_KINDS

    @property
    def is_compromised(self) -> bool:
        # We control our own tooling; calling it "compromised" would inflate the
        # campaign's apparent progress with things it started out holding.
        if self.operator_owned:
            return False
        if self.compromised:
            return True
        if self.active_sessions:
            return True
        access = (self.effective_access or "").lower()
        return any(a in access for a in self.ACCESS_IMPLYING_CONTROL)

    @property
    def compromise_evidence(self) -> list[str]:
        out: list[str] = []
        if self.compromised:
            out.append("Ran marked this entity compromised")
        if self.active_sessions:
            out.append(f"{len(self.active_sessions)} active session(s)")
        if self.effective_access:
            out.append(f"access level '{self.effective_access}'")
        user = self.entity.get("username")
        if user:
            out.append(f"running as {user}")
        return out

    @property
    def effective_access(self) -> str | None:
        """Access level, wherever Ran happens to have put it."""
        return self.access_level or self.entity.get("accessLevel") or None

    @property
    def active_sessions(self) -> list[dict[str, Any]]:
        sessions = self.entity.get("sessions") or []
        return [s for s in sessions if isinstance(s, dict) and s.get("status") == "active"]


# Relations that carry execution. An entity reachable by none of them - or only
# by broken ones - cannot be acted on, which `execute` reports as
# `422 no viable execution channel`.
EXEC_CHANNEL_RELATIONS: frozenset[str] = frozenset(
    {"c2.session", "k8s.can-exec", "rce.can-exec", "k8s.kubelet-exec", "kubelet-exec"}
)


class Relation(_Base):
    """A typed edge between two entities: contains, authenticates-to, c2.session, ..."""

    id: str = ""
    name: str = ""
    source_id: str = Field(default="", alias="sourceId")
    target_id: str = Field(default="", alias="targetId")
    session_id: str | None = Field(default=None, alias="sessionId")
    # True when the session backing this exec-channel edge has died. Ran keeps
    # the edge - a reconnect recovers it - but path-finding will not traverse
    # it, and `execute` answers 422 `no viable execution channel`. Absent on
    # builds that predate the flag, where the edge simply lies.
    broken: bool = False
    provenance: list[str] = Field(default_factory=list)

    @property
    def is_exec_channel(self) -> bool:
        """Does this edge carry execution, rather than describe structure?"""
        return self.name in EXEC_CHANNEL_RELATIONS

    @property
    def traversable(self) -> bool:
        return not self.broken

    def triple(self) -> str:
        return f"{self.source_id} --{self.name}--> {self.target_id}" + (
            " (BROKEN: the session behind it has died)" if self.broken else ""
        )


Edge = Relation


class Graph(_Base):
    nodes: list[Node] = Field(default_factory=list)
    edges: list[Relation] = Field(default_factory=list)
    # TTPs excluded from the option set because their required entity
    # parameters cannot be satisfied by the current campaign.
    ungroundable: dict[str, str] = Field(default_factory=dict)
    # Filled from campaign-state, not from /api/graph. See `brain.aliases`.
    entity_aliases: dict[str, str] = Field(default_factory=dict)


class CampaignState(_Base):
    entities: dict[str, Any] = Field(default_factory=dict)
    # Richer than Graph.edges: campaign-state carries `contains` and
    # `hosts-listener` relations the graph endpoint omits.
    relations: list[Relation] = Field(default_factory=list)
    # Stale entity id -> the id Ran merged it into. Empty on a build that does
    # not publish it, which is not an error: the harness simply cannot follow a
    # rename there. See `brain.aliases`.
    entity_aliases: dict[str, str] = Field(default_factory=dict, alias="entityAliases")


class ConsiderationScore(_Base):
    name: str
    kind: str = "utility"
    raw: float = 0.0
    curved: float = 0.0
    weight: float = 0.0
    veto: bool = False


class ScoredCandidate(_Base):
    ttp_id: str
    target_id: str
    utility: float = 0.0
    utility_score: float = 0.0
    success_probability: float = 0.0
    breakdown: list[ConsiderationScore] = Field(default_factory=list)


class AuthIdentity(_Base):
    id: str
    name: str = ""


class ExecuteActionCmd(_Base):
    action_id: str = Field(alias="actionId")
    target_id: str = Field(alias="targetId")
    exec_system_id: str | None = Field(default=None, alias="execSystemId")
    auth_identity_id: str | None = Field(default=None, alias="authIdentityId")
    procedure_id: str | None = Field(default=None, alias="procedureId")
    args: dict[str, str] = Field(default_factory=dict)
    execution_timeout_seconds: int | None = Field(default=None, alias="executionTimeoutSeconds")
    reasoning: str | None = None

    def wire(self) -> dict[str, Any]:
        """Serialise to the exact JSON body Ran expects, dropping unset fields."""
        return self.model_dump(by_alias=True, exclude_none=True)


class ExecutionResult(_Base):
    """Whatever /api/action/execute answered, plus the HTTP status we saw.

    Newer Ran answers `202 {"id": "cmd-...", "cmdId": "cmd-...",
    "status": "queued"}`. Older builds answered `{"status": ...}` with nothing
    to correlate on, and `taskId` was the name this harness had guessed at. All
    three spellings are accepted; `id` is the one Ran actually sends.
    """

    http_status: int = 0
    status: str = ""
    task_id: str | None = Field(default=None, alias="taskId")
    error: str | None = None

    @property
    def command_id(self) -> str | None:
        """The execution record this call created, if Ran named one."""
        for key in ("id", "cmdId", "cmd_id"):
            value = getattr(self, "__pydantic_extra__", {}).get(key)
            if value:
                return str(value)
        return self.task_id
