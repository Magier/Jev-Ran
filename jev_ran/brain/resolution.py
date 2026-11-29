"""Second-round argument resolution against Ran's action-resolution API.

Ran resolves what it can from campaign state and reports, per argument, whether
a value is settled, which candidates exist, or what is missing. That turns most
of `brain/params.py`'s inference into something authoritative: instead of
guessing from type names and `${...}` defaults, the harness is told.

Routing stays the same in spirit - who owns the decision:

    resolved / defaulted     Ran already decided. Use its value.
    needs_choice             A finite candidate set -> Jev `Choice`.
    needs_input              Genuinely open -> the delegate model.
    generated_at_execution   Ran fills it when it runs. Omit, unless a concrete
                             value was supplied that must be preserved.
    omitted                  Not sent at all.
    blocked                  The action cannot run.

A model-selected candidate is always validated against the values Ran returned.
An invented value is never sent: it would either be rejected downstream or,
worse, silently accepted as something the operator never authorised.

TODO(needs_fact): `needs_input` currently conflates two different things -
arguments a human must supply, and facts the campaign simply has not discovered
yet (an unknown `${TARGET.IP}`, for instance). Those want opposite responses:
the first needs input, the second needs a *prior action* to go and learn it.
Ran cannot yet distinguish them, and inferring it here would mean string
matching on reasons or hardcoding prerequisite actions - both brittle and both
wrong the moment the armory changes. Until a structured `needs_fact` contract
exists, every `needs_input` is treated as unresolved input and the reason text
is surfaced verbatim in diagnostics so an operator can see which kind it was.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from ..ran.models import ActionResolution, ArgumentResolution, TTPParam
from .capabilities import binary_param, binary_presence, package_manager

# Statuses whose value Ran has already settled.
SETTLED = ("resolved", "defaulted")


class _Jev(Protocol):
    async def pick_enum_param(
        self,
        state: dict[str, Any],
        candidate: Any,
        param_name: str,
        description: str,
        options: list[str],
    ) -> tuple[str, float, dict[str, Any]]: ...


@dataclass
class ResolvedArgs:
    """Outcome of resolving one action's arguments."""

    args: dict[str, str] = field(default_factory=dict)
    blocked: bool = False
    blocking_reasons: list[str] = field(default_factory=list)
    # Per-argument account of who decided what, for the journal and the operator.
    diagnostics: list[dict[str, Any]] = field(default_factory=list)

    def record(self, name: str, decided_by: str, value: str | None, **extra: Any) -> None:
        entry: dict[str, Any] = {"argument": name, "decided_by": decided_by}
        if value is not None:
            entry["value"] = value
        entry.update(extra)
        self.diagnostics.append(entry)

    def summary(self) -> dict[str, Any]:
        by: dict[str, list[str]] = {}
        for d in self.diagnostics:
            by.setdefault(d["decided_by"], []).append(d["argument"])
        return {"by": by, "blocked": self.blocked, "reasons": self.blocking_reasons}


def _cannot_name_package(
    out: ResolvedArgs, param: str, wanted: str, by: str, why: str
) -> ResolvedArgs:
    """Block the install rather than running it with the armory default.

    The default is `curl`. Falling back to it is how every install came to
    install curl, and an install that cannot install the thing that is missing
    is worse than not running: it reports success and changes nothing.
    """
    out.args.pop(param, None)
    out.blocked = True
    out.blocking_reasons.append(f"{param}: {why} - the package providing `{wanted}`")
    out.record(param, by, None, status="needs_input", reason=why)
    return out


def _describe_for_model(arg: ArgumentResolution, param: TTPParam | None) -> str:
    """Compact context for a model deciding this argument.

    Provenance is deliberately kept out of the prompt body and recorded in
    diagnostics instead: it is valuable for an operator reading the trail and
    mostly noise for the decision itself.
    """
    bits = [f"type={arg.type}", "required" if arg.required else "optional"]
    text = (param.description if param else "") or arg.description
    if text:
        bits.append(text.strip())
    if arg.reason:
        bits.append(f"Ran says: {arg.reason}")
    return "; ".join(bits)


def validate_candidate(arg: ArgumentResolution, chosen: str) -> str | None:
    """Return the matching candidate value, or None if it was invented.

    Matching is by exact value first, then by label, because a model shown
    labels may answer with one.
    """
    for c in arg.candidates:
        if chosen == c.value:
            return c.value
    for c in arg.candidates:
        if chosen == c.label or chosen == c.describe():
            return c.value
    return None


async def resolve_arguments(
    resolution: ActionResolution,
    *,
    jev: _Jev,
    delegate: Any,
    candidate: Any,
    state: dict[str, Any],
    params: dict[str, TTPParam] | None = None,
) -> ResolvedArgs:
    """Turn Ran's resolution into the `args` map for an execute call."""
    params = params or {}
    out = ResolvedArgs()

    if resolution.blocked:
        out.blocked = True
        out.blocking_reasons = resolution.blocking_reasons()
        return out

    needs_input: list[ArgumentResolution] = []

    for arg in resolution.arguments:
        param = params.get(arg.name)

        if arg.status in SETTLED:
            if arg.value is not None:
                out.args[arg.name] = arg.value
                out.record(
                    arg.name,
                    "ran",
                    arg.value,
                    status=arg.status,
                    provenance=arg.source.describe() or None,
                )
            else:
                # Settled but valueless: Ran means "send nothing".
                out.record(arg.name, "ran", None, status=arg.status, omitted=True)

        elif arg.status == "needs_choice":
            if not arg.candidates:
                # Ran wants a choice but offers nothing to choose between.
                out.blocked = True
                out.blocking_reasons.append(f"{arg.name}: needs_choice with no candidates")
                out.record(arg.name, "none", None, status=arg.status, error="no candidates")
                continue
            options = arg.candidate_values
            chosen, conf, raw = await jev.pick_enum_param(
                state, candidate, arg.name, _describe_for_model(arg, param), options
            )
            valid = validate_candidate(arg, chosen)
            if valid is None:
                # Never send a value Ran did not offer.
                fallback = options[0]
                out.args[arg.name] = fallback
                out.record(
                    arg.name,
                    "jev",
                    fallback,
                    status=arg.status,
                    confidence=conf,
                    rejected=chosen,
                    error="model returned a value that is not a candidate",
                    candidates=options,
                )
            else:
                out.args[arg.name] = valid
                out.record(
                    arg.name,
                    "jev",
                    valid,
                    status=arg.status,
                    confidence=conf,
                    candidates=options,
                    provenance=next(
                        (c.source.describe() for c in arg.candidates if c.value == valid), None
                    ),
                    detail=raw.get("probabilities"),
                )

        elif arg.status == "needs_input":
            needs_input.append(arg)

        elif arg.status == "generated_at_execution":
            # Ran fills this when it runs. Only keep a concrete value it handed
            # back, which would otherwise be lost.
            if arg.value:
                out.args[arg.name] = arg.value
                out.record(arg.name, "ran", arg.value, status=arg.status, preserved=True)
            else:
                out.record(arg.name, "ran", None, status=arg.status, omitted=True)

        elif arg.status == "omitted":
            out.record(arg.name, "ran", None, status=arg.status, omitted=True)

        elif arg.status == "blocked":
            out.blocked = True
            out.blocking_reasons.append(f"{arg.name}: {arg.reason or 'blocked'}")
            out.record(arg.name, "none", None, status=arg.status, reason=arg.reason)

        else:
            # Unknown status from a newer Ran: leave it to Ran rather than guess.
            out.record(arg.name, "ran", None, status=arg.status, unrecognised=True)

    if out.blocked:
        return out

    # An optional parameter nobody filled leaves its placeholder in the rendered
    # command: `bash -c "... ${ARGS}"` went to the cluster literally. Ran omits
    # them rather than substituting empty, so they are sent explicitly empty.
    for name, param in params.items():
        if name not in out.args and not param.required:
            out.args[name] = ""
            out.record(name, "harness", "", status="omitted", reason="optional, left unset")

    # The harness may already know a value the model would otherwise invent -
    # the package to install when exactly one tool is missing, for instance.
    suggested = dict(getattr(candidate, "suggested_args", {}) or {})
    if suggested:
        satisfied = [a for a in needs_input if a.name in suggested]
        for a in satisfied:
            out.args[a.name] = suggested[a.name]
            out.record(
                a.name,
                "harness",
                suggested[a.name],
                status=a.status,
                reason="determined by the campaign, not guessed",
            )
        needs_input = [a for a in needs_input if a.name not in suggested]

    # `install-package` defaults PKG to `curl`. Ran therefore reports it
    # `defaulted`, the suggestion above only covers `needs_input`, and every
    # install installed curl whatever was actually missing.
    #
    # A default that is a placeholder is not a decision. Which package provides
    # a binary is distro packaging knowledge - `redis-cli` comes from
    # `redis-tools` on Debian and `redis` on Alpine - so it is neither Ran's to
    # declare nor a table to keep here. It is free text about the world, which
    # is what the delegate is for, and Ran verifies the result: the procedure
    # only succeeds if the package produced executable files, so a wrong answer
    # fails visibly and is recorded with the arguments that produced it.
    wanted = getattr(candidate, "install_for", "")
    install_param = binary_param(candidate.ttp) if wanted else None
    # Read straight off Ran's probe rather than off the harness's belief about
    # it. An install aimed at a binary already present is a guaranteed no-op,
    # and one campaign ran `install-package procps` four times to obtain a `ps`
    # the target had all along.
    if install_param:
        here, _ = binary_presence((candidate.target.entity if candidate.target else None) or {})
        if wanted in here:
            return _cannot_name_package(
                out, install_param, wanted, "ran", f"`{wanted}` is already present here"
            )
    if install_param and not delegate.can_generate_text:
        # Nobody can name the package. Running anyway installs the armory
        # default, which is how every install came to install `curl`.
        return _cannot_name_package(out, install_param, wanted, "none", "no delegate can name it")
    if install_param:
        manager = package_manager((candidate.target.entity if candidate.target else None) or {})
        asked = TTPParam(
            name=install_param,
            type="string",
            required=True,
            description=(
                f"The package to install so that the `{wanted}` binary exists afterwards. "
                f"Name the package exactly as "
                + (
                    f"`{manager}` would install it"
                    if manager
                    else "this system's package manager would install it"
                )
                + f" - it is often not called `{wanted}`."
            ),
            default="",
        )
        filled = await delegate.fill_params(candidate, [asked], state)
        chosen = str(filled.get(install_param) or "").strip()
        if not chosen:
            return _cannot_name_package(
                out, install_param, wanted, delegate.name, "named no package"
            )
        out.args[install_param] = chosen
        out.record(
            install_param,
            delegate.name,
            chosen,
            status="needs_input",
            reason=f"package providing `{wanted}`" + (f" via {manager}" if manager else ""),
        )
        needs_input = [a for a in needs_input if a.name != install_param]

    if needs_input:
        # TODO(needs_fact): some of these are undiscovered facts, not operator
        # input. See the module docstring.
        pseudo = [
            TTPParam(
                name=a.name,
                type=a.type,
                required=a.required,
                description=_describe_for_model(a, params.get(a.name)),
                default=a.value or "",
            )
            for a in needs_input
        ]
        filled = await delegate.fill_params(candidate, pseudo, state)
        for a in needs_input:
            value = filled.get(a.name)
            if value:
                out.args[a.name] = str(value)
            out.record(
                a.name,
                getattr(delegate, "name", "delegate"),
                value,
                status=a.status,
                reason=a.reason or None,
                needs_fact_candidate=True,
            )

    _block_on_missing_required(resolution, out)
    return out


def _block_on_missing_required(resolution: ActionResolution, out: ResolvedArgs) -> None:
    """Refuse to execute an action whose required arguments were never filled.

    Without this an unfilled argument is simply absent from `args`, and Ran
    substitutes nothing. `execute-in-shell` is the clearest case: its procedure
    is `bash -c "${COMMAND} ${ARGS}"` with both required and defaulted to the
    empty string, so a campaign with no delegate configured ran `bash -c " "`,
    got HTTP 200, and recorded a successful action that did nothing at all.

    Only arguments the *harness* was supposed to supply are checked. Anything
    Ran owns - a placeholder it grounds, `generated_at_execution`, `omitted`, or
    a settled status it deliberately returned without a value - is left alone.
    """
    owed = ("needs_input", "needs_choice")
    missing = [
        a.name
        for a in resolution.arguments
        if a.required and a.status in owed and not out.args.get(a.name)
    ]
    if not missing:
        return
    out.blocked = True
    out.blocking_reasons.append(
        "required arguments were not supplied: "
        + ", ".join(missing)
        + " (no value from Jev or the delegate; executing would send the action "
        "with them empty)"
    )
    for name in missing:
        out.record(name, "none", None, error="required but unfilled")
