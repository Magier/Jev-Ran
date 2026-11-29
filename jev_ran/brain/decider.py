"""The model that answers Jev's typed questions, behind one interface.

`JevDriver` puts nine questions to a decision model and interprets the answers.
Everything else in `jev.py` is framing: what to ask, how to word the criteria,
what the numbers mean. Only one method actually leaves the process, so that is
where another model is swapped in.

The interface is deliberately the *primitive* call - a payload plus named typed
questions - not the nine framed methods. Framing a `Choice` over twelve actions
is the harness's job and does not change with the model answering it.

**Probabilities are not optional.** Routing is
`decisiveness = (p_top - 1/n) / (1 - 1/n)`, which decides whether Jev's pick
executes or the delegate breaks the tie, and `margin`, `ranked()` and
`_next_worth_doing` all read the distribution. A model that returns only a label
cannot drive this loop; it would leave the handoff gate permanently stuck.

**Context is declared, because it changes the question.** A `Choice` over twelve
options carries their descriptions, and those dominate the payload: measured
over 3,276 real decisions, the median was 18,655 input tokens, p90 23,071. A
model with an 8K window cannot be asked that question as written, so it is asked
the shorter form - `Candidate.brief()` rather than `describe()`, which is what
the delegate already receives. See `context_tokens`.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

# Stands for "no practical limit". A hosted model's window is far larger than
# anything the harness builds, so it is not worth tracking exactly.
UNBOUNDED = 1_000_000

# Below this, an option set described in full does not fit and the compact
# rendering is used instead. Set from the measurement above: the full form runs
# to ~19k tokens, the compact one to ~3k.
NEEDS_COMPACT_OPTIONS = 32_000


@runtime_checkable
class DecisionModel(Protocol):
    """Answers typed questions about a payload, with probabilities."""

    name: str
    # What the model can be asked in one call, in tokens. Read by `decide` to
    # choose how much of each option to send - not enforced here, because the
    # harness cannot count the model's tokens for it.
    context_tokens: int

    async def system_one(
        self, payload: Any, questions: dict[str, Any]
    ) -> Any:  # a response carrying .answers, .choices, .nouls, .usage
        ...

    async def aclose(self) -> None: ...


class TypeSafeDecider:
    """Jev itself: TypeSafe System One, the model this harness was built around."""

    name = "typesafe"
    context_tokens = UNBOUNDED

    def __init__(self, model: str | None = None) -> None:
        # Built on first use, not here. Naming a decision model is a
        # configuration question and must not require credentials: constructing
        # the client eagerly meant `decision_model()` could not be called to
        # check a name without an API key.
        self.model = model
        self._client: Any = None

    def _ensure(self) -> Any:
        if self._client is None:
            from typesafe_sdk import AsyncTypeSafeClient

            self._client = (
                AsyncTypeSafeClient(model=self.model) if self.model else AsyncTypeSafeClient()
            )
        return self._client

    async def system_one(self, payload: Any, questions: dict[str, Any]) -> Any:
        return await self._ensure().system_one(payload, questions)

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()


class StrandsDecider(TypeSafeDecider):
    """Strands Decider, a local 2B model served by `strands-decider serve`.

    Its server speaks the same `POST /v1/systemone` - same `Choice`, `Noul` and
    `Score`, same answer shapes - so it is the TypeSafe client pointed elsewhere.

    The window is 4,096 tokens, and by default the server *truncates* an
    over-long state rather than refusing it: Jev would answer about a cluster
    with the end cut off, and nothing here would know. Serve it with
    `--strict-window` so an oversized request comes back as a 422, which stops
    the campaign with the reason on record.
    """

    name = "strands"
    context_tokens = 4096

    DEFAULT_URL = "http://localhost:8000"
    DEFAULT_MODEL = "strands-decider-2B-hobson-v21"

    def __init__(self, model: str | None = None, base_url: str | None = None) -> None:
        super().__init__(model=model or self.DEFAULT_MODEL)
        self.base_url = base_url or self.DEFAULT_URL

    def _ensure(self) -> Any:
        if self._client is None:
            from typesafe_sdk import AsyncTypeSafeClient

            # No auth on a local server, but the SDK refuses to start without
            # a key, so it gets a placeholder rather than the real TypeSafe one.
            self._client = AsyncTypeSafeClient(
                api_key="local", base_url=self.base_url, model=self.model
            )
        return self._client


def decision_model(
    name: str = "", *, model: str | None = None, base_url: str | None = None
) -> DecisionModel:
    """Build the decision model named in `JEVRAN_DECIDER`.

    Unknown names fail here rather than falling back to the default: a typo
    silently running the campaign on a different brain is worse than not
    starting.
    """
    chosen = (name or "typesafe").strip().lower()
    if chosen == "typesafe":
        return TypeSafeDecider(model=model)
    if chosen == "strands":
        # Not `model`: that is a TypeSafe name (`TYPESAFE_DEFAULT_MODEL`), and
        # the local server only knows the checkpoint it was started with.
        return StrandsDecider(base_url=base_url)
    raise ValueError(
        f"unknown decision model {chosen!r}. Available: typesafe, strands. "
        "A local model needs an adapter implementing `DecisionModel`."
    )
