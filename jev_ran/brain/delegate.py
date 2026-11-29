"""The delegate model: the free-text work Jev structurally cannot do.

Jev returns typed answers over defined option sets. That covers *which* action,
*which* procedure and *which* enum value. It cannot invent a namespace name, a
CIDR, or a sentence of rationale. Those go to a general LLM.

The split is deliberate, and it is the point of this harness:

    Jev      decides   (choice / score / noul, with probabilities)
    Delegate composes  (free-text arguments, rationale, tie-breaks)

The delegate never overrides a confident Jev choice. It is invoked only when
Jev's confidence lands in the middle band, or when a value is genuinely
free-form.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
from collections.abc import Callable
from typing import Any, Protocol

from ..ran.models import TTP, TTPParam
from .state import Candidate

LOG = logging.getLogger("jev_ran.delegate")


class Delegate(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def can_generate_text(self) -> bool:
        """Whether this delegate can supply a value no option set contains.

        False means the harness cannot satisfy an action Ran marked
        `needs_input`, and such actions must not be offered for selection.
        """
        ...

    async def fill_params(
        self, candidate: Candidate, params: list[TTPParam], state: dict[str, Any]
    ) -> dict[str, str]: ...

    async def write_reasoning(
        self, candidate: Candidate, verdict_summary: dict[str, Any], state: dict[str, Any]
    ) -> str: ...

    async def adjudicate(
        self, candidates: list[Candidate], verdict_summary: dict[str, Any], state: dict[str, Any]
    ) -> tuple[str, str]: ...

    async def aclose(self) -> None: ...


class NullDelegate:
    """No second model. Uses armory defaults and a templated rationale."""

    @property
    def name(self) -> str:
        return "null"

    @property
    def can_generate_text(self) -> bool:
        # Returns armory defaults only; it invents nothing.
        return False

    async def fill_params(
        self, candidate: Candidate, params: list[TTPParam], state: dict[str, Any]
    ) -> dict[str, str]:
        return {p.name: p.default for p in params if p.default}

    async def write_reasoning(
        self, candidate: Candidate, verdict_summary: dict[str, Any], state: dict[str, Any]
    ) -> str:
        return (
            f"Selected by Jev with confidence {verdict_summary.get('confidence', 0):.2f} "
            f"against {candidate.target_id} at turn {state.get('turn')}."
        )

    async def adjudicate(
        self, candidates: list[Candidate], verdict_summary: dict[str, Any], state: dict[str, Any]
    ) -> tuple[str, str]:
        top = verdict_summary.get("choice_key", "")
        return top, "No delegate configured; kept Jev's top choice."

    async def aclose(self) -> None:
        return None


SYSTEM = """You support an authorized Kubernetes adversary-emulation exercise run through Ran.
A structured decision model (Jev) has already chosen the technique. You do the narrow
free-text work it cannot: concrete argument values, short rationales, and tie-breaks.

Rules:
- Only ever produce values that fit the declared parameter types and the observed cluster state.
- Never invent entity names that do not appear in the state you were given.
- Prefer the armory default when the state gives you nothing better.
- Be terse. Rationales are one or two sentences, written for an audit trail."""


# Keys dropped from every option, in this order, when a very large option set
# still does not fit. `Candidate.brief()` already leaves out the bulk, so this
# is a floor rather than the usual path - and the tie-break facts, `tactic` and
# `already_attempted` above all, are never in this list.
VERBOSE_OPTION_KEYS: tuple[str, ...] = ("does", "unblocks", "readiness")


def _fit_options(options: dict[str, Any], budget: int) -> tuple[str, int]:
    """Serialise the option set, shedding bulk rather than cutting mid-token.

    It used to be `json.dumps(options)[:12000]`, which in a measured campaign
    left the model 25 options of which exactly one still carried its
    `already_attempted` annotation - the rest had been sliced off the end, along
    with the closing braces. The model was reading broken JSON and could not
    see that half the options had already been run.
    """
    text = json.dumps(options, indent=2, default=str)
    for key in VERBOSE_OPTION_KEYS:
        if len(text) <= budget:
            return text, 0
        options = {k: {a: b for a, b in v.items() if a != key} for k, v in options.items()}
        text = json.dumps(options, indent=2, default=str)

    # Still too large. Drop whole options from the end - they arrive in
    # shortlist order, so the end is what Jev ranked lowest - rather than
    # slicing the document in half. The caller says how many went.
    kept = list(options)
    omitted = 0
    while len(kept) > 1 and len(text) > budget:
        kept.pop()
        omitted += 1
        text = json.dumps({k: options[k] for k in kept}, indent=2, default=str)
    return text, omitted


def _fit_state(state: dict[str, Any], budget: int) -> str:
    """Same, for the belief state: drop the entity dump, not the closing brace.

    The entity list is almost all of it - 15,045 characters of state, of which
    `recent_actions` began at character 13,469 and so never survived a 4,000
    character slice.
    """
    text = json.dumps(state, indent=2, default=str)
    if len(text) <= budget:
        return text
    trimmed = dict(state)
    known = dict(trimmed.get("known") or {})
    entities = list(known.get("entities") or [])
    kept = [e for e in entities if e.get("compromised")]
    known["entities"] = kept
    known["entities_omitted"] = len(entities) - len(kept)
    trimmed["known"] = known
    text = json.dumps(trimmed, indent=2, default=str)
    if len(text) <= budget:
        return text
    # Nothing structural left to drop; keep the sections that say what the
    # campaign has learned and let the entity list go entirely.
    known["entities"] = []
    return json.dumps(trimmed, indent=2, default=str)


def adjudication_prompt(
    candidates: list[Candidate],
    verdict_summary: dict[str, Any],
    state: dict[str, Any],
    *,
    # The campaign state gets the larger share. It used to be the other way
    # round, and seventeen options still overflowed 12,000 characters while what
    # the campaign had actually learned was cut to 4,000 at the very end.
    options_budget: int = 6000,
    state_budget: int = 10000,
) -> str:
    """The tie-break prompt. What has already been run comes first.

    `recent_actions` lives at the far end of the belief state, so it was the
    first thing a slice removed - and the delegate chose `check-token-permissions`
    against the same service account on four separate turns, each one succeeding
    and teaching nothing, because nothing in its prompt said it had been run.
    """
    options = {c.key: c.brief() for c in candidates}
    option_text, omitted = _fit_options(options, options_budget)
    shown = (
        f" ({len(options) - omitted} of {len(options)}, lowest-ranked omitted)" if omitted else ""
    )
    observed = state.get("observed") or {}
    # The roll-up, not the recent window: a failure from turn 3 has scrolled out
    # of `recent_actions` by turn 18, and that is exactly when it gets re-picked.
    history = observed.get("actions_already_run") or observed.get("recent_actions") or []
    return (
        "Jev was not confident enough to act alone. Its probability distribution and the "
        "shortlisted actions are below. Pick one, or return an empty key to stop the "
        "campaign.\n\n"
        "Every action already run this campaign, against which target, and how it went. "
        "Repeating one returns what the state already holds:\n"
        f"{json.dumps(history, default=str)}\n\n"
        f"Jev verdict: {json.dumps(verdict_summary, default=str)}\n"
        f"Options{shown}:\n{option_text}\n"
        f"State:\n{_fit_state(state, state_budget)}"
    )


class AnthropicDelegate:
    """Claude as the composer. Structured output via tool calls, not prose parsing."""

    @property
    def name(self) -> str:
        return "anthropic"

    @property
    def can_generate_text(self) -> bool:
        return True

    def __init__(self, model: str = "claude-sonnet-5", api_key: str | None = None) -> None:
        from anthropic import AsyncAnthropic

        self.model = model
        self._client = AsyncAnthropic(api_key=api_key or os.environ.get("ANTHROPIC_API_KEY"))
        self.last_exchange: dict[str, Any] = {}

    async def aclose(self) -> None:
        await self._client.close()

    async def _tool_call(
        self, prompt: str, tool_name: str, schema: dict[str, Any]
    ) -> dict[str, Any]:
        resp = await self._client.messages.create(
            model=self.model,
            max_tokens=1024,
            system=SYSTEM,
            tools=[
                {
                    "name": tool_name,
                    "description": f"Return the {tool_name}.",
                    "input_schema": schema,
                }
            ],
            tool_choice={"type": "tool", "name": tool_name},
            messages=[{"role": "user", "content": prompt}],
        )
        block = next((b for b in resp.content if b.type == "tool_use"), None)
        payload = dict(block.input) if block else {}
        self.last_exchange = {
            "model": self.model,
            "tool": tool_name,
            "prompt": prompt,
            "response": payload,
            "usage": {
                "input_tokens": resp.usage.input_tokens,
                "output_tokens": resp.usage.output_tokens,
            },
        }
        return payload

    async def fill_params(
        self, candidate: Candidate, params: list[TTPParam], state: dict[str, Any]
    ) -> dict[str, str]:
        if not params:
            return {}
        spec = [
            {
                "name": p.name,
                "type": p.type,
                "required": p.required,
                "default": p.default,
                "description": p.description,
            }
            for p in params
        ]
        # Why this action was chosen, if a tie-break chose it. The two calls are
        # independent, so without this the rationale can describe one thing and
        # the arguments do another: "installing redis-cli will unblock the Redis
        # exploit" was written by the adjudication while the argument call,
        # which never saw it, asked for the package providing `cat`.
        because = str(state.get("chosen_because") or "").strip()
        prompt = (
            f"Technique: {candidate.ttp.name} ({candidate.ttp.id})\n"
            f"What it does: {candidate.ttp.description}\n"
            f"Target: {candidate.target_id}\n"
            + (f"Why this action was chosen: {because}\n" if because else "")
            + f"Campaign state:\n{json.dumps(state, indent=2, default=str)[:6000]}\n\n"
            f"Fill these parameters:\n{json.dumps(spec, indent=2)}\n\n"
            "Return every parameter as a string. Use the default where you have no better basis."
            + (
                " The values must serve the reason the action was chosen; if they cannot, "
                "say so in `note` rather than filling them with something unrelated."
                if because
                else ""
            )
        )
        schema = {
            "type": "object",
            "properties": {
                "args": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Parameter name -> value, all values as strings.",
                },
                "note": {"type": "string", "description": "One line on how you chose these."},
            },
            "required": ["args"],
        }
        out = await self._tool_call(prompt, "ttp_arguments", schema)
        args = out.get("args") or {}
        merged = {p.name: p.default for p in params if p.default}
        merged.update({k: str(v) for k, v in args.items() if v is not None})
        return merged

    async def write_reasoning(
        self, candidate: Candidate, verdict_summary: dict[str, Any], state: dict[str, Any]
    ) -> str:
        prompt = (
            "Jev selected this action. Write the audit-trail rationale that will be stored on "
            "the execution record.\n\n"
            f"Action: {candidate.ttp.name} ({candidate.ttp.id}) against {candidate.target_id}\n"
            f"Tactic: {candidate.ttp.tactic}  MITRE: {', '.join(candidate.ttp.techniques)}\n"
            f"Jev verdict: {json.dumps(verdict_summary, default=str)}\n"
            f"State: {json.dumps(state, indent=2, default=str)[:4000]}\n\n"
            "Two sentences: why this technique, against this target, now."
        )
        schema = {
            "type": "object",
            "properties": {"reasoning": {"type": "string"}},
            "required": ["reasoning"],
        }
        out = await self._tool_call(prompt, "action_reasoning", schema)
        return str(out.get("reasoning", "")).strip() or "No rationale produced."

    async def adjudicate(
        self, candidates: list[Candidate], verdict_summary: dict[str, Any], state: dict[str, Any]
    ) -> tuple[str, str]:
        options = {c.key: c.describe() for c in candidates}
        prompt = adjudication_prompt(candidates, verdict_summary, state)
        schema = {
            "type": "object",
            "properties": {
                "key": {
                    "type": "string",
                    "enum": [*options.keys(), ""],
                    "description": "Chosen option key, or empty string to halt.",
                },
                "rationale": {"type": "string"},
            },
            "required": ["key", "rationale"],
        }
        out = await self._tool_call(prompt, "adjudication", schema)
        return str(out.get("key", "")), str(out.get("rationale", ""))


class OpenAIDelegate:
    """OpenAI as the composer. Same contract as AnthropicDelegate.

    Uses forced function calling rather than prose parsing, so the delegate
    returns structured values or nothing.
    """

    @property
    def name(self) -> str:
        return "openai"

    @property
    def can_generate_text(self) -> bool:
        return True

    def __init__(
        self,
        model: str = "gpt-5",
        api_key: str | None = None,
        reasoning_effort: str | None = "minimal",
    ) -> None:
        from openai import AsyncOpenAI

        self.model = model
        self.reasoning_effort = reasoning_effort
        self._client = AsyncOpenAI(
            api_key=api_key or os.environ.get("OPENAI_API_KEY"),
            base_url=os.environ.get("OPENAI_BASE_URL") or None,
        )
        self.last_exchange: dict[str, Any] = {}

    async def aclose(self) -> None:
        await self._client.close()

    async def _tool_call(
        self, prompt: str, tool_name: str, schema: dict[str, Any]
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        # Reasoning models default to high effort. Every delegate task here is a
        # short, schema-constrained value, so the deliberation is pure latency.
        if self.reasoning_effort and model_provider(self.model) == "openai":
            extra["reasoning_effort"] = self.reasoning_effort
        resp = await self._client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": prompt},
            ],
            **extra,
            tools=[
                {
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "description": f"Return the {tool_name}.",
                        "parameters": schema,
                    },
                }
            ],
            tool_choice={"type": "function", "function": {"name": tool_name}},
        )
        calls = resp.choices[0].message.tool_calls or []
        payload: dict[str, Any] = {}
        # Newer OpenAI SDKs union function calls with "custom" tool calls; only
        # the former carries `.function`.
        fn = next((c for c in calls if getattr(c, "type", "function") == "function"), None)
        if fn is not None:
            with contextlib.suppress(json.JSONDecodeError):
                payload = json.loads(fn.function.arguments)  # type: ignore[union-attr]
        usage = resp.usage
        self.last_exchange = {
            "model": self.model,
            "tool": tool_name,
            "prompt": prompt,
            "response": payload,
            "usage": {
                "input_tokens": getattr(usage, "prompt_tokens", None),
                "output_tokens": getattr(usage, "completion_tokens", None),
            },
        }
        return payload

    # The three composer methods build identical prompts and schemas for both
    # providers and differ only in transport, so they are defined once on
    # AnthropicDelegate and delegated to here.
    async def fill_params(
        self, candidate: Candidate, params: list[TTPParam], state: dict[str, Any]
    ) -> dict[str, str]:
        return await AnthropicDelegate.fill_params(self, candidate, params, state)  # type: ignore[arg-type]

    async def write_reasoning(
        self, candidate: Candidate, verdict_summary: dict[str, Any], state: dict[str, Any]
    ) -> str:
        return await AnthropicDelegate.write_reasoning(self, candidate, verdict_summary, state)  # type: ignore[arg-type]

    async def adjudicate(
        self,
        candidates: list[Candidate],
        verdict_summary: dict[str, Any],
        state: dict[str, Any],
    ) -> tuple[str, str]:
        return await AnthropicDelegate.adjudicate(self, candidates, verdict_summary, state)  # type: ignore[arg-type]


class FallbackDelegate:
    """Wraps a delegate so its failures degrade instead of ending the campaign.

    Jev is the driver; the delegate only composes free text. A bad API key, a
    rate limit or a transient 5xx on the delegate is not a reason to kill a run
    Jev is steering perfectly well. On failure this falls back to armory
    defaults and reports through `on_error`, loudly - never silently, because a
    degraded delegate means TTP arguments came from defaults rather than from
    the observed state.

    Set `required=True` (JEVRAN_DELEGATE_REQUIRED) to halt instead, for live
    runs where defaulted arguments are unacceptable.
    """

    def __init__(
        self,
        primary: Delegate,
        *,
        required: bool = False,
        on_error: Callable[[str, Exception], None] | None = None,
    ) -> None:
        self.primary = primary
        self.fallback = NullDelegate()
        self.required = required
        self.on_error = on_error
        self.degraded = False
        self.last_error: str = ""

    @property
    def name(self) -> str:
        return f"{self.primary.name} (degraded)" if self.degraded else self.primary.name

    @property
    def can_generate_text(self) -> bool:
        # Once degraded this is the NullDelegate, which cannot.
        return (not self.degraded) and self.primary.can_generate_text

    @property
    def model(self) -> str:
        return getattr(self.primary, "model", self.primary.name)

    @property
    def last_exchange(self) -> dict[str, Any]:
        return getattr(self.primary, "last_exchange", {})

    async def _try(self, method: str, *args: Any) -> Any:
        if not self.degraded:
            try:
                return await getattr(self.primary, method)(*args)
            except Exception as exc:
                if self.required:
                    raise
                self.degraded = True
                self.last_error = f"{type(exc).__name__}: {exc}"
                if self.on_error:
                    self.on_error(method, exc)
        return await getattr(self.fallback, method)(*args)

    async def fill_params(self, candidate, params, state):  # type: ignore[no-untyped-def]
        return await self._try("fill_params", candidate, params, state)

    async def write_reasoning(self, candidate, verdict_summary, state):  # type: ignore[no-untyped-def]
        return await self._try("write_reasoning", candidate, verdict_summary, state)

    async def adjudicate(self, candidates, verdict_summary, state):  # type: ignore[no-untyped-def]
        return await self._try("adjudicate", candidates, verdict_summary, state)

    async def aclose(self) -> None:
        with contextlib.suppress(Exception):
            await self.primary.aclose()


DEFAULT_MODELS = {"anthropic": "claude-sonnet-5", "openai": "gpt-5"}

# Model-name prefixes that clearly belong to one provider. Used only to catch a
# configuration left over from the other backend - an unrecognised prefix is
# passed through untouched, since gateways and fine-tunes use arbitrary names.
MODEL_PREFIXES = {
    "anthropic": ("claude-", "claude."),
    "openai": ("gpt-", "o1", "o3", "o4", "chatgpt-", "text-davinci"),
}


def article(word: str) -> str:
    return "an" if word[:1] in "aeiou" else "a"


def model_provider(model: str) -> str | None:
    """Which provider a model name obviously belongs to, or None if unclear."""
    for provider, prefixes in MODEL_PREFIXES.items():
        if any(model.startswith(pre) for pre in prefixes):
            return provider
    return None


def pick_model(backend: str, configured: str) -> tuple[str, str | None]:
    """Resolve the model for a backend, returning (model, note_if_overridden).

    A model left over from the other provider is replaced rather than sent.
    `JEVRAN_DELEGATE_MODEL=claude-sonnet-5` with an OpenAI key used to survive
    only because it equalled Anthropic's default; anything else - say
    `claude-opus-4` - went to OpenAI verbatim and failed at request time.
    """
    default = DEFAULT_MODELS.get(backend, configured)
    if not configured:
        return default, None
    owner = model_provider(configured)
    if owner is not None and owner != backend:
        return default, (
            f"ignoring JEVRAN_DELEGATE_MODEL={configured!r}: that is {article(owner)} {owner} model "
            f"and the delegate backend is {backend}; using {default!r}"
        )
    return configured, None


def resolve_backend(kind: str) -> str:
    """`auto` picks whichever provider actually has a key configured."""
    if kind != "auto":
        return kind
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "anthropic"
    if os.environ.get("OPENAI_API_KEY"):
        return "openai"
    return "null"


def build_delegate(
    kind: str,
    model: str,
    *,
    required: bool = False,
    reasoning_effort: str | None = "minimal",
) -> Delegate:
    backend = resolve_backend(kind)
    model, note = pick_model(backend, model)
    if note:
        LOG.warning(note)

    if backend == "anthropic" and os.environ.get("ANTHROPIC_API_KEY"):
        return FallbackDelegate(AnthropicDelegate(model=model), required=required)
    if backend == "openai" and os.environ.get("OPENAI_API_KEY"):
        return FallbackDelegate(
            OpenAIDelegate(model=model, reasoning_effort=reasoning_effort), required=required
        )
    return NullDelegate()


async def check_delegate(delegate: Delegate) -> tuple[bool, str]:
    """Actually exercise the delegate's credentials. Used by `jev-ran doctor`."""
    primary = getattr(delegate, "primary", delegate)
    if not isinstance(primary, (AnthropicDelegate, OpenAIDelegate)):
        return True, "armory defaults only"
    try:
        await primary._tool_call(
            "Reply with ok.", "ping", {"type": "object", "properties": {"ok": {"type": "string"}}}
        )
        return True, f"{primary.name}:{primary.model}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {str(exc)[:140]}"


def free_text_params(ttp: TTP) -> tuple[list[TTPParam], list[TTPParam]]:
    """Split a TTP's parameters into (enumerated -> Jev, free-form -> delegate)."""
    enum_params = [p for p in ttp.params if p.options]
    free = [p for p in ttp.params if not p.options and p.name != "K8S_AUTH"]
    return enum_params, free
