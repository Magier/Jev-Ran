"""Settings, all overridable from the environment or a .env file."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _f(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


def _i(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _b(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(slots=True)
class Settings:
    # Ran
    ran_base_url: str = field(
        default_factory=lambda: os.environ.get("RAN_BASE_URL", "http://localhost:8080")
    )

    # Jev (the driver). The SDK reads TYPESAFE_API_KEY / TYPESAFE_BASE_URL itself.
    jev_model: str | None = field(default_factory=lambda: os.environ.get("TYPESAFE_DEFAULT_MODEL"))
    # Which model answers Jev's typed questions. `typesafe` is Jev itself; the
    # name is resolved by `brain.decider.decision_model`, which refuses an
    # unknown one rather than quietly running the campaign on the default.
    #
    # A model declares what it can be asked in one call, and `decide` scales the
    # option descriptions to it - so swapping one in changes the payload as well
    # as the answerer. See `brain.decider`.
    decider: str = field(default_factory=lambda: os.environ.get("JEVRAN_DECIDER", "typesafe"))
    # Where `strands-decider serve` listens, when JEVRAN_DECIDER=strands.
    strands_url: str = field(
        default_factory=lambda: os.environ.get("JEVRAN_STRANDS_URL", "http://localhost:8000")
    )

    # Delegate LLM (free-text work Jev structurally cannot do)
    # "auto" picks whichever provider has a key set; or force "anthropic" /
    # "openai" / "null".
    delegate: str = field(default_factory=lambda: os.environ.get("JEVRAN_DELEGATE", "auto"))
    delegate_model: str = field(default_factory=lambda: os.environ.get("JEVRAN_DELEGATE_MODEL", ""))
    # When true, a delegate failure halts the campaign instead of falling back
    # to armory defaults for TTP arguments.
    # gpt-5 and friends are reasoning models; left on their default effort they
    # spend 8-18s on a tool call whose output is a short structured value. The
    # delegate's jobs here are narrow, so minimal effort is the right setting.
    delegate_reasoning_effort: str = field(
        default_factory=lambda: os.environ.get("JEVRAN_DELEGATE_REASONING", "minimal")
    )
    # LLM-composed narration for Ran's `reasoning` field. Off by default: it is
    # an audit artefact that changes no decision, and it was firing on every
    # turn - including ones where Jev picked with 0.98 decisiveness and needed
    # no help at all. The delegate is for populating arguments and for breaking
    # ties; a factual template covers the audit trail.
    narrate: bool = field(default_factory=lambda: _b("JEVRAN_NARRATE", False))
    delegate_required: bool = field(default_factory=lambda: _b("JEVRAN_DELEGATE_REQUIRED", False))

    # Loop policy
    max_turns: int = field(default_factory=lambda: _i("JEVRAN_MAX_TURNS", 50))
    candidate_limit: int = field(default_factory=lambda: _i("JEVRAN_CANDIDATE_LIMIT", 12))
    # Narrow by tactic only when the flat question would not fit Jev's context.
    #
    # Tiering trades information for size: the tactic is chosen without seeing
    # the actions it stands for, which is how "Resource Development" came to
    # mean "operate our own C2" invisibly. So it is driven by the real
    # constraint - Jev allows 32k tokens for state plus the longest question -
    # rather than an arbitrary option count. The fraction of that budget a flat
    # action question may occupy; the rest is headroom for the state growing as
    # the campaign discovers more.
    context_headroom: float = field(default_factory=lambda: _f("JEVRAN_CONTEXT_HEADROOM", 0.6))
    # Fraction of shortlist slots kept for tactics *other* than the one Jev
    # chose, so the narrowing leads rather than cages. 0 makes it a hard filter:
    # the action is then always from the chosen tactic, at the cost of Jev never
    # being able to reconsider within a turn.
    tactic_reserve: float = field(default_factory=lambda: _f("JEVRAN_TACTIC_RESERVE", 0.25))
    # Whether that reserve is a ceiling on other-tactic options or merely their
    # starting allocation. It was the latter, so whatever the focused set did
    # not use went to the other tactics too: with `Credential Access` chosen out
    # of `{Lateral Movement: 18, Execution: 11, Credential Access: 1}` the
    # shortlist came back 1 focused and 11 others, and the action Jev then chose
    # had nothing to do with the tactic it had just chosen. Over 927 tactic
    # choices, 30% were of a tactic with two or fewer actions.
    #
    # As a ceiling the list simply gets shorter when the focus is small, which
    # is the honest answer: there were only so many options. Set false to go
    # back to padding it out.
    strict_tactic_reserve: bool = field(
        default_factory=lambda: _b("JEVRAN_STRICT_TACTIC_RESERVE", True)
    )
    # Routing runs on *decisiveness* - confidence normalised against the number
    # of options - because raw confidence is not comparable across turns. See
    # JevVerdict.decisiveness. At or above this, act on Jev's pick directly;
    # below it, the delegate breaks the tie. Neither branch ever halts.
    # Measured over 748 adjudications, the delegate mostly agrees once Jev is
    # even moderately decisive:
    #
    #     decisiveness   asked   upheld Jev
    #            0.2      262          57%
    #            0.3      244          64%
    #            0.4      124          79%
    #            0.5       49          89%
    #
    # So above 0.4 the call is mostly ceremony, at a few seconds each. It is not
    # free to skip - when the delegate *does* overrule, outcomes are better
    # (succeeded 0.73 vs 0.64, new information 0.54 vs 0.41) - but at 0.4-0.5
    # that is ~31 picks out of 748 decisions against 173 calls avoided.
    #
    # Below 0.4 agreement falls to 57-64%, a coin flip, which is where a
    # tie-break earns its latency.
    auto_execute_decisiveness: float = field(
        default_factory=lambda: _f("JEVRAN_AUTO_EXECUTE_DECISIVENESS", 0.4)
    )
    # Below this, the chosen action is judged not worth taking and the turn
    # waits. It is deliberately low: `worth_doing` is a probability, and 0.47
    # means "unsure", not "no". Treating unsure as no stalled a campaign that
    # had just installed kubectl and wanted to retry the action that needed it.
    #
    # Measured over a campaign, the answers cluster: 0.07-0.08 for genuinely
    # pointless actions (tearing down a listener, creating a second one), 0.47
    # for a retry whose blocker had just been removed, 0.76-0.89 for clearly
    # useful work. Nothing landed in between, so the cut goes at 0.25.
    #
    # Acting under uncertainty is also the right default here: whether an action
    # is worth taking is itself resolved by taking it.
    proceed_threshold: float = field(default_factory=lambda: _f("JEVRAN_PROCEED_THRESHOLD", 0.25))
    max_risk: float = field(default_factory=lambda: _f("JEVRAN_MAX_RISK", 3.0))
    dry_run: bool = field(default_factory=lambda: _b("JEVRAN_DRY_RUN", False))

    # Where campaign journals land
    run_dir: Path = field(default_factory=lambda: Path(os.environ.get("JEVRAN_RUN_DIR", "runs")))

    # Wait for Ran to finish an action before deciding the next one. Without
    # this the loop submits while the previous command is still running, which
    # stacks work on Ran's queue and reads execution records that do not exist
    # yet. Turning it off restores fire-and-forget.
    await_completion: bool = field(default_factory=lambda: _b("JEVRAN_AWAIT_COMPLETION", True))
    execution_timeout_seconds: int = field(default_factory=lambda: _i("JEVRAN_EXEC_TIMEOUT", 60))
    # How long an unattended campaign waits when Ran has nothing to offer.
    # A reset campaign is empty until someone sets it up again, and that is
    # setup rather than the end of the run.
    idle_timeout_seconds: int = field(default_factory=lambda: _i("JEVRAN_IDLE_TIMEOUT", 300))
    # The plan layer: Jev picks an objective and holds it, and the action
    # pool is narrowed to what serves it. Off by default while it is being
    # measured against the flat loop. See `brain.planner`.
    planner: bool = field(default_factory=lambda: _b("JEVRAN_PLANNER", False))

    def require_jev_key(self) -> None:
        if not os.environ.get("TYPESAFE_API_KEY"):
            raise RuntimeError(
                "TYPESAFE_API_KEY is not set - Jev drives the loop and cannot be skipped."
            )
