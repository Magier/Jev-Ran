"""Jev (TypeSafe System One) as the campaign driver.

Jev does not write text. It answers typed questions about state and returns
probabilities, which is exactly the shape of the decisions this loop makes:

  * Noul   - "should the campaign continue?", "did that action succeed?"
  * Choice - "which tactic?", "which (TTP x target)?", "which procedure?"
  * Score  - "how much would this reveal?", "how noisy is it?"

The campaign is a POMDP
-----------------------
Ran starts the agent with almost nothing: a couple of entities and no idea what
the cluster actually contains. That is the problem, not a missing fixture. Most
of the environment is unobserved, and the only way to observe it is to act.

So the loop is built around belief, not conquest:

  * `project_state` hands Jev both what is known and what is *known to be
    unknown* - the frontier of untargeted entities, tactics never attempted,
    techniques applicable but untried.
  * Jev scores `information_gain` - how much an action would collapse that
    uncertainty - alongside objective progress, and trades them off explicitly
    via `stance` (explore vs exploit).
  * `coverage` measures how much of the environment the current belief explains,
    so an early campaign with two entities reads as "barely observed", not as
    "failing".

An action that compromises nothing but enumerates a namespace is a good move in
a POMDP. The rubrics below are written so Jev can say that.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from typesafe_sdk import Choice, Noul, Score, TypeSafeAPIError

from .decider import NEEDS_COMPACT_OPTIONS, DecisionModel, TypeSafeDecider
from .directive import Directive
from .state import Candidate

# How much an action is expected to collapse uncertainty about the environment.
INFO_GAIN_RUBRIC = [
    "Nothing: the outcome is already known or was established by an earlier action.",
    "Marginal: confirms something already strongly believed.",
    "Useful: enumerates one more facet of an entity already in the belief state.",
    "Substantial: reveals entities, credentials or reachability that are currently unobserved.",
    "Decisive: collapses a major unknown - opens a region of the cluster the campaign cannot otherwise see.",
]

# How much of the environment the current belief actually explains.
COVERAGE_RUBRIC = [
    "Blind: almost nothing observed; the belief state is essentially the starting assumption.",
    "Sparse: a foothold and its immediate surroundings are known, the wider cluster is not.",
    "Partial: several namespaces or identities observed, with obvious unexplored regions remaining.",
    "Broad: the reachable attack surface is largely enumerated; remaining unknowns are peripheral.",
]

# How loud an action is on a defended cluster.
NOISE_RUBRIC = [
    "Silent: read-only metadata access that any workload performs routinely.",
    "Quiet: enumeration that blends into normal control-plane traffic.",
    "Noticeable: unusual API verbs or access patterns a tuned rule would flag.",
    "Loud: privilege escalation, credential access, or workload creation that standard detections catch.",
    "Unmissable: destructive or cluster-wide change that triggers alerts immediately.",
]

# Explore/exploit character per tactic.
#
# This used to be a separate `stance` Choice asked before everything else. It
# was removed: across 57 logged turns it agreed with the chosen tactic's
# character 31 times against 3 disagreements, and its confidence sat at 0.52
# mean / 0.51 median - the coin-flip floor for a two-option Choice. Jev answers
# the concrete 12-way tactic question confidently and the abstract binary at
# chance, so the binary was a worse-posed restatement of it costing an extra
# call per turn.
#
# The tradeoff still matters, so it is stated per tactic where Jev can actually
# use it, and the stance is *derived* from whatever tactic is chosen.
TACTIC_CHARACTER: dict[str, str] = {
    "Reconnaissance": "explore",
    "Discovery": "explore",
    "Credential Access": "both",
    "Lateral Movement": "both",
    "Initial Access": "exploit",
    "Privilege Escalation": "exploit",
    "Persistence": "exploit",
    "Collection": "exploit",
    "Exfiltration": "exploit",
    "Impact": "exploit",
    "Execution": "enabling",
    "Resource Development": "enabling",
    "Command And Control": "enabling",
    "Defense Impairment": "enabling",
    "Stealth": "enabling",
}

CHARACTER_MEANING = {
    "explore": "reduces uncertainty; converts unknowns into knowns",
    "exploit": "acts on what is already believed; advances the objective",
    "both": "yields capability and reveals structure at the same time",
    "enabling": "neither on its own; it creates a precondition other actions need",
}


def stance_of(tactic: str) -> str:
    """The explore/exploit reading of a tactic, for the journal and dashboard."""
    return TACTIC_CHARACTER.get(tactic, "unknown")


# MITRE ATT&CK Enterprise tactic ids and their canonical definitions, verbatim
# from attack.mitre.org. Ran reports only a tactic *name*, so the id and the
# authoritative wording are supplied here.
#
# These are worth sending precisely because they are canonical: a model has read
# far more ATT&CK prose than anything written for this harness, so the official
# phrasing grounds the category at almost no cost in tokens.
#
# Each entry is (id, summary, description): ATT&CK's one-line framing plus its
# full explanatory paragraph, both verbatim.
MITRE_TACTICS: dict[str, tuple[str, str, str]] = {
    "Reconnaissance": (
        "TA0043",
        "The adversary is trying to gather information they can use to plan future operations.",
        "Reconnaissance consists of techniques that involve adversaries actively or passively "
        "gathering information that can be used to support targeting. Such information may "
        "include details of the victim organization, infrastructure, or staff/personnel. This "
        "information can be leveraged by the adversary to aid in other phases of the adversary "
        "lifecycle, such as using gathered information to plan and execute Initial Access, to "
        "scope and prioritize post-compromise objectives, or to drive and lead further "
        "Reconnaissance efforts.",
    ),
    "Resource Development": (
        "TA0042",
        "The adversary is trying to establish resources they can use to support operations.",
        "Resource Development consists of techniques that involve adversaries creating, "
        "purchasing, or compromising/stealing resources that can be used to support targeting. "
        "Such resources include infrastructure, accounts, or capabilities. These resources can "
        "be leveraged by the adversary to aid in other phases of the adversary lifecycle, such "
        "as using purchased domains to support Command and Control, email accounts for phishing "
        "as a part of Initial Access, or stealing code signing certificates to help with Defense "
        "Evasion.",
    ),
    "Initial Access": (
        "TA0001",
        "The adversary is trying to get into your network.",
        "Initial Access consists of techniques that use various entry vectors to gain their "
        "initial foothold within a network. Techniques used to gain a foothold include targeted "
        "spearphishing and exploiting weaknesses on public-facing web servers. Footholds gained "
        "through initial access may allow for continued access, like valid accounts and use of "
        "external remote services, or may be limited-use due to changing passwords.",
    ),
    "Execution": (
        "TA0002",
        "The adversary is trying to run malicious code.",
        "Execution consists of techniques that result in adversary-controlled code running on a "
        "local or remote system. Techniques that run malicious code are often paired with "
        "techniques from all other tactics to achieve broader goals, like exploring a network or "
        "stealing data. For example, an adversary might use a remote access tool to run a "
        "PowerShell script that does Remote System Discovery.",
    ),
    "Persistence": (
        "TA0003",
        "The adversary is trying to maintain their foothold.",
        "Persistence consists of techniques that adversaries use to keep access to systems "
        "across restarts, changed credentials, and other interruptions that could cut off their "
        "access. Techniques used for persistence include any access, action, or configuration "
        "changes that let them maintain their foothold on systems, such as replacing or "
        "hijacking legitimate code or adding startup code.",
    ),
    "Privilege Escalation": (
        "TA0004",
        "The adversary is trying to gain higher-level permissions.",
        "Privilege Escalation consists of techniques that adversaries use to gain higher-level "
        "permissions on a system or network. Adversaries can often enter and explore a network "
        "with unprivileged access but require elevated permissions to follow through on their "
        "objectives. Common approaches are to take advantage of system weaknesses, "
        "misconfigurations, and vulnerabilities. Examples of elevated access include: "
        "SYSTEM/root level; local administrator; user account with admin-like access; user "
        "accounts with access to specific system or perform specific function. These techniques "
        "often overlap with Persistence techniques, as OS features that let an adversary persist "
        "can execute in an elevated context.",
    ),
    "Stealth": (
        "TA0005",
        "The adversary is trying to hide and conceal their actions, appearing as normal behavior.",
        "Stealth consists of techniques that reduce the likelihood of detection by blending in "
        "with legitimate activity or minimizing observable signals. These techniques are "
        "characterized by concealment behaviors, such as avoiding, obfuscating, or mimicking "
        "normal operations, without modifying security controls or compromising collection and "
        "monitoring feeds. The goal is to remain indistinguishable from benign activity while "
        "leaving defensive systems intact.",
    ),
    "Defense Impairment": (
        "TA0112",
        "The adversary is trying to break security mechanisms, pipelines, and tooling so "
        "defenders can't see or trust what's happening.",
        "Defense Impairment consists of techniques that degrade, disable, or undermine the "
        "effectiveness and trustworthiness of security controls and monitoring mechanisms. These "
        "techniques are characterized by direct interference with defensive systems. The goal is "
        "to reduce defenders' ability to detect, interpret, or respond to adversary activity.",
    ),
    "Credential Access": (
        "TA0006",
        "The adversary is trying to steal account names and passwords.",
        "Credential Access consists of techniques for stealing credentials like account names "
        "and passwords. Techniques used to get credentials include keylogging or credential "
        "dumping. Using legitimate credentials can give adversaries access to systems, make them "
        "harder to detect, and provide the opportunity to create more accounts to help achieve "
        "their goals.",
    ),
    "Discovery": (
        "TA0007",
        "The adversary is trying to figure out your environment.",
        "Discovery consists of techniques an adversary may use to gain knowledge about the "
        "system and internal network. These techniques help adversaries observe the environment "
        "and orient themselves before deciding how to act. They also allow adversaries to "
        "explore what they can control and what's around their entry point in order to discover "
        "how it could benefit their current objective. Native operating system tools are often "
        "used toward this post-compromise information-gathering objective.",
    ),
    "Lateral Movement": (
        "TA0008",
        "The adversary is trying to move through your environment.",
        "Lateral Movement consists of techniques that adversaries use to enter and control "
        "remote systems on a network. Following through on their primary objective often "
        "requires exploring the network to find their target, then pivoting through multiple "
        "systems and accounts to gain access to it. Adversaries might install their own remote "
        "access tools to accomplish Lateral Movement or use legitimate credentials with native "
        "network and operating system tools, which may be stealthier.",
    ),
    "Collection": (
        "TA0009",
        "The adversary is trying to gather data of interest to their goal.",
        "Collection consists of techniques adversaries may use to gather information and the "
        "sources information is collected from that are relevant to following through on the "
        "adversary's objectives. Frequently, the next goal after collecting data is to either "
        "steal (exfiltrate) the data or to use the data to gain more information about the "
        "target environment. Common target sources include various drive types, browsers, audio, "
        "video, and email. Common collection methods include capturing screenshots and keyboard "
        "input.",
    ),
    "Command And Control": (
        "TA0011",
        "The adversary is trying to communicate with compromised systems to control them.",
        "Command and Control consists of techniques that adversaries may use to communicate with "
        "systems under their control within a victim network. Adversaries commonly attempt to "
        "mimic normal, expected traffic to avoid detection. There are many ways an adversary can "
        "establish command and control with various levels of stealth depending on the victim's "
        "network structure and defenses.",
    ),
    "Exfiltration": (
        "TA0010",
        "The adversary is trying to steal data.",
        "Exfiltration consists of techniques that adversaries may use to steal data from your "
        "network. Once they've collected data, adversaries often package it to avoid detection "
        "while removing it. This can include compression and encryption. Techniques for getting "
        "data out of a target network typically include transferring it over their command and "
        "control channel or an alternate channel and may also include putting size limits on the "
        "transmission.",
    ),
    "Impact": (
        "TA0040",
        "The adversary is trying to manipulate, interrupt, or destroy your systems and data.",
        "Impact consists of techniques that adversaries use to disrupt availability or "
        "compromise integrity by manipulating business and operational processes. Techniques "
        "used for impact can include destroying or tampering with data. In some cases, business "
        "processes can look fine, but may have been altered to benefit the adversaries' goals. "
        "These techniques might be used by adversaries to follow through on their end goal or to "
        "provide cover for a confidentiality breach.",
    ),
}


# What each tactic means *for this loop* - the decision-relevant reading that
# ATT&CK does not provide, because ATT&CK describes adversary behaviour rather
# than how to choose between categories under uncertainty.
#
# Written to be even-handed: each entry says what the tactic buys and what it
# costs, so Jev weighs them against the current belief state rather than
# inheriting a preference baked in here. The armory's own per-TTP descriptions
# carry the specifics; this only explains the category.
TACTIC_GLOSSARY: dict[str, str] = {
    "Reconnaissance": "Gather information about the target from outside it. Resolves "
    "uncertainty about what exists before any access is used. Cheap and quiet, but "
    "answers little about what is actually reachable.",
    "Resource Development": "Build or stage the attacker's own infrastructure - listeners, "
    "redirectors, payloads. Resolves nothing about the target; it creates capability that "
    "later actions depend on. Useless on its own, blocking if skipped when needed.",
    "Initial Access": "Obtain the first foothold in the environment. Converts an external "
    "position into an internal one; almost everything else is gated behind it.",
    "Execution": "Run attacker-controlled code on a system already reached. Turns access "
    "into action. Reveals little by itself but is the mechanism most other tactics need.",
    "Persistence": "Retain access across restarts, evictions or credential rotation. Buys "
    "durability, not new knowledge or new reach.",
    "Privilege Escalation": "Gain higher permissions on a system or in the cluster's RBAC. "
    "Converts limited access into broad access, typically unlocking a large set of "
    "previously impossible actions. Usually among the loudest options.",
    "Defense Impairment": "Degrade or disable the controls that would detect or block the "
    "campaign. Buys freedom for later actions at the cost of being conspicuous itself.",
    "Stealth": "Reduce the campaign's observable footprint. Buys survivability, not reach "
    "or knowledge.",
    "Credential Access": "Obtain tokens, kubeconfigs, service-account secrets or keys. "
    "Distinctively dual-purpose: credentials are both new capability and new information, "
    "since what an identity can do reveals how the cluster is structured.",
    "Discovery": "Enumerate what exists and what is reachable - namespaces, pods, nodes, "
    "identities, permissions. The primary way to convert unknowns into knowns. Compromises "
    "nothing on its own, and is usually the quietest option available.",
    "Lateral Movement": "Reach a system not previously reachable from the current position. "
    "Extends both access and the observable frontier, since a new vantage point exposes "
    "surface the old one could not see.",
    "Collection": "Gather data of interest from systems already reached. Advances an "
    "exfiltration-shaped objective; adds little reach.",
    "Command And Control": "Establish or use a channel to direct compromised systems. "
    "Infrastructure for sustained operations rather than a gain in itself.",
    "Exfiltration": "Move collected data out of the environment. Terminal for a data-theft "
    "objective; typically conspicuous.",
    "Impact": "Destroy, deny, or alter systems and data. Terminal and irreversible in "
    "effect, unmissable to defenders, and forecloses quieter options afterwards.",
}


def describe_tactic(name: str, count: int | dict[str, int]) -> dict[str, Any]:
    """Criterion for one tactic in the narrowing Choice.

    Three layers, kept distinct so it is clear which is authoritative:
    ATT&CK's own definition, this harness's reading of what the tactic is for
    here, and its explore/exploit character.
    """
    counts = count if isinstance(count, dict) else {"total": count, "own_infrastructure": 0}
    total = counts.get("total", 0)
    ours = counts.get("own_infrastructure", 0)

    entry: dict[str, Any] = {"actions_available": total}
    if ours:
        entry["of_those_against_our_own_infrastructure"] = ours
        if ours == total:
            entry["warning"] = (
                "Every action of this tactic targets the campaign's own tooling, not the "
                "cluster. Choosing it means operating infrastructure already under our "
                "control; it gains no access and reveals nothing about the target."
            )
    mitre = MITRE_TACTICS.get(name)
    if mitre:
        tactic_id, summary, description = mitre
        entry["mitre_id"] = tactic_id
        entry["mitre_summary"] = summary
        entry["mitre_description"] = description
    if name in TACTIC_GLOSSARY:
        entry["in_this_campaign"] = TACTIC_GLOSSARY[name]
    character = TACTIC_CHARACTER.get(name)
    if character:
        entry["explore_or_exploit"] = f"{character} - {CHARACTER_MEANING[character]}"
    return entry


def _degraded(exc: Exception, fallback: str) -> dict[str, Any]:
    """Record for a sub-question that could not be asked.

    Never silent: the journal shows the value came from a fallback and why, so
    a run degraded by a rate limit or a WAF block is not mistaken for a decision.
    """
    return {
        "type": "unavailable",
        "degraded": True,
        "fallback": fallback,
        "error": f"{type(exc).__name__}: {str(exc)[:200]}",
    }


def _capture(answer: Any) -> dict[str, Any]:
    """Flatten any Jev answer into a JSON record for the journal."""
    out: dict[str, Any] = {"type": getattr(answer, "type", answer.__class__.__name__)}
    for attr in ("noul", "choice", "score", "confidence", "probabilities", "legend"):
        if hasattr(answer, attr):
            val = getattr(answer, attr)
            out[attr] = dict(val) if isinstance(val, dict) else val
    return out


@dataclass(slots=True)
class JevVerdict:
    """One turn's worth of Jev decisions, with the evidence attached."""

    # Whether the chosen action is worth taking, asked with that action in the
    # payload. Below `proceed_threshold` the turn waits rather than acting.
    proceed: float
    choice_key: str
    confidence: float
    probabilities: dict[str, float]
    # Derived from the chosen action's tactic, not asked as its own question.
    stance: str
    stance_confidence: float
    information_gain: float
    coverage: float
    noise: float
    noise_confidence: float
    # The separate campaign-level question: is there anything left worth doing
    # at all? Kept for the journal; it cannot see the options, so it does not
    # gate the turn.
    campaign_proceed: float = 0.0
    n_options: int = 0
    candidate: Candidate | None = None
    model: str = ""
    request_id: str = ""
    usage: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def should_stop(self) -> bool:
        return self.proceed < 0.5

    def ranked(self, top: int = 5) -> list[tuple[str, float]]:
        return sorted(self.probabilities.items(), key=lambda kv: -kv[1])[:top]

    @property
    def top_two(self) -> tuple[float, float]:
        ps = sorted(self.probabilities.values(), reverse=True)
        return (ps[0] if ps else 0.0, ps[1] if len(ps) > 1 else 0.0)

    @property
    def margin(self) -> float:
        """Probability gap between the best and second-best action."""
        p1, p2 = self.top_two
        return p1 - p2

    @property
    def decisiveness(self) -> float:
        """How much better than a coin flip this choice is, given the option count.

        Raw confidence is not comparable across turns: with two candidates an
        uninformative answer sits at ~0.5, with twelve it sits at ~0.08. Routing
        on the raw number therefore treats a genuine two-way tie as if it were a
        crisis, and a decisive pick among twelve as if it were a guess.

        This normalises against the uniform baseline 1/n, so 0.0 always means
        "no better than chance" and 1.0 always means "certain", whatever n is.
        """
        n = self.n_options or len(self.probabilities) or 1
        if n <= 1:
            return 1.0
        p1, _ = self.top_two
        floor = 1.0 / n
        return max(0.0, (p1 - floor) / (1.0 - floor))


def _without_output(outcome: dict[str, Any]) -> dict[str, Any]:
    """The outcome with command output replaced by its shape.

    *How much* came back is worth knowing - an action that parses its output and
    printed nothing did not work. *What* came back is not. It is unbounded, it
    is written by a host we do not own, and nothing in the assessment reads it:
    every judgement below is over Ran's measurements.

    It arrives twice - once in what the harness measured, once in the raw
    `ttp-executed` record - so both are cut here, at the one place the outcome
    reaches Jev, rather than at each producer.

    A `read-file` of a redis config put 30kB of it in the payload. Jev answered
    `400 max_tokens_exceeded` and a 61-turn campaign ended on turn 61.
    """

    def shape(section: dict[str, Any]) -> dict[str, Any]:
        results = section.get("results")
        if results is None:
            return section
        lines = results if isinstance(results, list) else [results]
        out = {k: v for k, v in section.items() if k != "results"}
        out["output_lines"] = len(lines)
        out["output_chars"] = sum(len(str(x)) for x in lines)
        return out

    trimmed = dict(outcome)
    for key in ("measured", "record"):
        section = trimmed.get(key)
        if isinstance(section, dict):
            trimmed[key] = shape(section)
    # The record also echoes the whole action definition back. `action` in the
    # same payload already says what was run, so this is the same text twice.
    record = trimmed.get("record")
    if isinstance(record, dict) and "ttp" in record:
        trimmed["record"] = {k: v for k, v in record.items() if k != "ttp"}
    return trimmed


class JevDriver:
    """Thin, explicit wrapper over the TypeSafe async client."""

    def __init__(self, model: str | None = None, client: DecisionModel | None = None) -> None:
        # The model answering the questions is injected so another one can be
        # tried without touching the nine framed methods above it. See
        # `brain.decider`.
        self._client: DecisionModel = client or TypeSafeDecider(model=model)
        self.model = model
        # The last question put to Jev, verbatim. Manual mode renders this, so
        # what the operator inspects is the real payload rather than a summary
        # reconstructed after the fact.
        self.last_request: dict[str, Any] = {}

    def _record(self, kind: str, instructions: str, criteria: Any, state: Any) -> None:
        self.last_request = {
            "kind": kind,
            "instructions": instructions,
            "criteria": criteria,
            "state": state,
        }

    @property
    def context_tokens(self) -> int:
        """What the answering model can be asked in one call. See `brain.decider`."""
        return self._client.context_tokens

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> JevDriver:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    # --- narrowing the option set ---------------------------------------

    async def pick_tactic(
        self,
        state: dict[str, Any],
        tactics: dict[str, int],
        *,
        directive: Directive | None = None,
    ) -> tuple[str, float, dict[str, Any]]:
        """Stage one when the action pool is too large to present at once.

        Jev narrows the space itself. This deliberately replaces ranking the
        pool by Ran's experimental utility model, which is uncalibrated and
        must not decide which options the driver ever sees.

        Each tactic carries its explore/exploit character, so the tradeoff is
        made here - against concrete options - rather than as a separate
        abstract question asked beforehand.
        """
        criteria = {tactic: describe_tactic(tactic, count) for tactic, count in tactics.items()}
        base = (
            "You are the adversary operating inside this Kubernetes cluster, from the "
            "position described in `your_position`. Which MITRE tactic should the next "
            "action come from?\n"
            "Judge each by what it buys you from where you actually stand: what it would "
            "add to your access or your knowledge, what it costs in exposure, and what it "
            "sets up afterwards. A tactic that is textbook for an attacker in general is "
            "worth nothing if your current foothold cannot act on it.\n"
            "Each option states whether it reduces uncertainty or acts on what is already "
            "believed. With little of the cluster observed, resolving unknowns is usually "
            "worth more than committing to an objective-directed action on a thin belief "
            "state - but a foothold that is about to be lost argues the other way."
        )
        if directive:
            base += directive.instruction_suffix()
        self._record("Choice: tactic", base, criteria, state)
        result = await self._client.system_one(
            state, {"tactic": Choice(instructions=base, criteria=criteria)}
        )
        answer = result.choices["tactic"]
        return answer.choice, answer.confidence, _capture(answer)

    # --- the plan layer --------------------------------------------------

    async def pick_subgoal(
        self,
        state: dict[str, Any],
        options: dict[str, dict[str, Any]],
        *,
        directive: Directive | None = None,
    ) -> tuple[str, float, dict[str, Any]]:
        """Which objective the campaign should be working on now.

        Four to seven semantically distinct options, held across turns. This is
        the question Jev is shaped for, and the one the harness was never
        asking: choosing between twenty-seven near-equivalent actions produced a
        median decisiveness of 0.21-0.31, so the delegate broke the tie on
        81-94% of turns and the campaign was in fact driven by the language
        model rather than by Jev.
        """
        base = (
            "You are the adversary operating inside this Kubernetes cluster, from the "
            "position described in `your_position`. Which objective should the campaign "
            "pursue now?\n"
            "Choose by what your current position can actually achieve, not by what a "
            "campaign ought to do in the abstract. An objective already satisfied by what "
            "you know is worth nothing; one whose actions all need access you do not have "
            "is worth nothing yet. Each option says how many applicable actions serve it.\n"
            "You will hold this for several turns, so prefer the one that unlocks the most "
            "from here over the one that is merely next in a textbook order."
        )
        if directive:
            base += directive.instruction_suffix()
        self._record("Choice: subgoal", base, options, state)
        try:
            result = await self._client.system_one(
                state, {"subgoal": Choice(instructions=base, criteria=options)}
            )
        except TypeSafeAPIError as exc:
            first = next(iter(options), "")
            return first, 0.0, _degraded(exc, first)
        answer = result.choices["subgoal"]
        return answer.choice, answer.confidence, _capture(answer)

    async def subgoal_achieved(
        self, state: dict[str, Any], goal: str, achieved_when: str
    ) -> tuple[float, dict[str, Any]]:
        """Is the held objective done? A yes/no against the belief state.

        Asked of Jev rather than inferred from declared effects: an action's
        `effects` are what it claims it would do, and whether the campaign now
        knows the thing is a question about observations.
        """
        instructions = (
            f"The campaign has been working towards: {goal}\n"
            f"It counts as achieved when: {achieved_when}\n"
            "Judge only against what the state below actually records as observed. "
            "An action having been run is not the same as the objective being met."
        )
        self._record("Noul: subgoal_achieved", instructions, {"goal": goal}, state)
        try:
            result = await self._client.system_one(
                state, {"achieved": Noul(instructions=instructions)}
            )
        except TypeSafeAPIError as exc:
            return 0.0, _degraded(exc, "0.0")
        answer = result.nouls["achieved"]
        return answer.noul, _capture(answer)

    # --- the main turn decision -----------------------------------------

    async def decide(
        self,
        state: dict[str, Any],
        candidates: list[Candidate],
        *,
        directive: Directive | None = None,
    ) -> JevVerdict:
        """Ask the questions that drive one turn of a partially observed campaign.

        The explore/exploit stance is not asked here. It is read off whichever
        action wins, via its tactic's character - see TACTIC_CHARACTER.
        """
        if not candidates:
            raise ValueError("no candidates to choose between")

        action_instructions = (
            "You are the adversary operating inside this Kubernetes cluster. From the "
            "position described in `your_position`, which of these actions is the "
            "strongest next move toward the objective?\n"
            "Judge each on what it would actually add from where you stand, not on how "
            "characteristic it is of an attacker:\n"
            "- does it compound? A credential or access that unlocks further actions is "
            "worth more than a fact that leads nowhere.\n"
            "- what does it assume? `assumes` lists preconditions; one resting on "
            "something unverified is a gamble, not a plan.\n"
            "- what does it cost you? Loud actions can end the campaign; quiet ones "
            "rarely do.\n"
            "- has it already been tried here? `already_attempted` says so, and a repeat "
            "usually buys nothing.\n"
            "An action that compromises nothing but resolves a major unknown can be the "
            "strongest move available."
        )

        if directive:
            action_instructions += directive.instruction_suffix()

        # How much of each option the model is told. `describe()` runs to a
        # median 18,655 input tokens over 3,276 measured decisions; `brief()` -
        # what the delegate already gets - to roughly 3,000. A model that cannot
        # take the first is asked the second rather than being sent a payload it
        # will truncate silently in the middle of an option.
        full = getattr(self._client, "context_tokens", NEEDS_COMPACT_OPTIONS) >= (
            NEEDS_COMPACT_OPTIONS
        )
        criteria = {c.key: (c.describe() if full else c.brief()) for c in candidates}
        self._record("Choice: action (+ proceed, coverage)", action_instructions, criteria, state)
        # Mixed primitives in one call: Noul + Choice + Score.
        questions: dict[str, Any] = {
            "proceed": Noul(
                instructions="Is there anything left in this campaign worth doing at all? "
                "This is about the campaign, not about any particular action - whether the "
                "chosen action is worth taking is asked separately, with that action in hand.",
                criteria={
                    "true": "The environment is still partly unobserved, or a useful "
                    "objective-directed action remains.",
                    "false": "The objective is met, or every remaining action would reveal "
                    "nothing new and advance nothing.",
                },
            ),
            "action": Choice(instructions=action_instructions, criteria=criteria),
            "coverage": Score(
                instructions="How much of this cluster's reachable attack surface does the "
                "campaign's current belief state actually explain?",
                criteria=COVERAGE_RUBRIC,
            ),
        }

        result = await self._client.system_one(state, questions)
        action = result.choices["action"]
        by_key = {c.key: c for c in candidates}
        chosen = by_key.get(action.choice)

        # Second call, chained. `information_gain` and `noise` are properties of
        # the action that won, so they cannot be asked in the batch above:
        # questions in one call are answered independently and in parallel, and
        # "the best action above" does not exist from their point of view. They
        # would be scored against the state at large, and `noise` in particular
        # gates the risk ceiling - so that gate would be firing on a number that
        # was never about the action being executed.
        graded = await self.grade_action(state, chosen) if chosen else {}

        return JevVerdict(
            # Asked about the action, not beside it. Jev evaluates the questions
            # in one call independently, so the campaign-level `proceed` below
            # could not see the option set: on turn 3 of one campaign it read
            # 0.91 while the only two options were tearing down the listener and
            # redirector the campaign had just built.
            proceed=graded.get("worth_doing", result.nouls["proceed"].noul),
            campaign_proceed=result.nouls["proceed"].noul,
            choice_key=action.choice,
            confidence=action.confidence,
            probabilities=dict(action.probabilities),
            stance=stance_of(chosen.ttp.tactic) if chosen else "unknown",
            stance_confidence=action.confidence,
            information_gain=graded.get("information_gain", 0.0),
            coverage=result.scores["coverage"].score,
            noise=graded.get("noise", 0.0),
            noise_confidence=graded.get("noise_confidence", 0.0),
            n_options=len(candidates),
            candidate=chosen,
            model=result.model,
            request_id=result.request_id,
            usage={
                "input_tokens": result.usage.input_tokens,
                "output_tokens": result.usage.output_tokens,
            },
            raw={
                **{name: _capture(a) for name, a in result.answers.items()},
                **graded.get("raw", {}),
            },
        )

    async def grade_action(self, state: dict[str, Any], candidate: Candidate) -> dict[str, Any]:
        """Score the *specific* action Jev chose, with that action in the state.

        Split out from `decide` deliberately. Both scores are about one action,
        so the action has to be part of the input rather than something an
        instruction gestures at.
        """
        payload = {
            "state": state,
            "proposed_action": candidate.describe(),
        }
        self._record(
            "Noul: worth_doing + Score: information_gain + noise (conditioned on the action)",
            "Is the proposed action worth taking, how much would it reveal, and how "
            "detectable is it?",
            {"information_gain": INFO_GAIN_RUBRIC, "noise": NOISE_RUBRIC},
            payload,
        )
        result = await self._client.system_one(
            payload,
            {
                "worth_doing": Noul(
                    instructions="Is the proposed action worth taking now?",
                    criteria={
                        "true": "It moves the campaign forward from where it stands. That "
                        "includes setting up what later work needs - a listener, a "
                        "redirector, a tool - which reveals nothing by itself and is still "
                        "the right move when nothing can proceed without it. It also "
                        "includes revealing something not already known, or gaining access.",
                        "false": "It would undo work the campaign has already done, dismantle "
                        "infrastructure the campaign depends on, or repeat something already "
                        "done to no further effect. Only then is waiting better than acting.",
                    },
                ),
                "information_gain": Score(
                    instructions="How much would the proposed action reduce the campaign's "
                    "uncertainty about this cluster?",
                    criteria=INFO_GAIN_RUBRIC,
                ),
                "noise": Score(
                    instructions="If the proposed action were executed now, how detectable "
                    "would it be to a defender monitoring this cluster?",
                    criteria=NOISE_RUBRIC,
                ),
            },
        )
        info = result.scores["information_gain"]
        noise = result.scores["noise"]
        worth = result.nouls["worth_doing"]
        return {
            "worth_doing": worth.noul,
            "information_gain": info.score,
            "noise": noise.score,
            "noise_confidence": noise.confidence,
            "request_id": result.request_id,
            "raw": {name: _capture(a) for name, a in result.answers.items()},
        }

    # --- narrower questions ---------------------------------------------
    #
    # These are all *optional* refinements: the action is already chosen, and a
    # sane default exists for each. A transport failure here - a rate limit, a
    # WAF block, a 5xx - should degrade the turn, not abort the campaign.

    async def pick_procedure(
        self, state: dict[str, Any], candidate: Candidate
    ) -> tuple[str, float, dict[str, Any]]:
        """A TTP can carry several procedures. That is a Choice, so Jev owns it.

        TODO(waf-filtering): this payload can be refused by the API provider's
        WAF. A campaign died here with a Cloudflare 403 on api.typesafe.ai
        ("submitting a certain word or phrase") while choosing a procedure for
        `read-environment-variables`, whose two procedures are:

            id "shell"                 command "env"
            id "read /proc/*/environ"  command "cat /proc/self/environ"

        `/proc/self/environ` is a Local File Inclusion signature in the OWASP
        Core Rule Set, which Cloudflare's managed rules ship.

        Filtering is deliberately NOT done yet - see the failure again before
        deciding its shape. When it is done, note that the signature appears
        **twice**: in `command`, and in `p.id`, which is the Choice option key.
        Stripping only the command would leave the request just as blockable.

        Until then `_degraded` below keeps a refusal survivable: the turn falls
        back to the TTP's first procedure instead of ending the campaign.
        """
        criteria = {
            p.id: {
                "tool": p.tool or "shell",
                "command": p.command,
                "runs_on_target": p.run_on_target,
            }
            for p in candidate.ttp.procedures
        }
        fallback = candidate.ttp.procedures[0].id
        try:
            result = await self._client.system_one(
                {"state": state, "technique": candidate.ttp.name, "target": candidate.target_id},
                {
                    "procedure": Choice(
                        instructions="Which procedure is most likely to succeed against this "
                        "target given the tooling and access already observed?",
                        criteria=criteria,
                    )
                },
            )
        except TypeSafeAPIError as exc:
            return fallback, 0.0, _degraded(exc, fallback)
        answer = result.choices["procedure"]
        return answer.choice, answer.confidence, _capture(answer)

    async def pick_enum_param(
        self,
        state: dict[str, Any],
        candidate: Candidate,
        param_name: str,
        description: str,
        options: list[str],
    ) -> tuple[str, float, dict[str, Any]]:
        """Enumerated parameters are a defined option set - Jev's exact shape."""
        instructions = (
            f"Which value for `{param_name}` ({description}) best serves the objective "
            "given what has been observed so far?"
        )
        criteria: dict[str, Any] = {opt: None for opt in options}
        self._record("Choice: " + param_name, instructions, criteria, state)
        try:
            result = await self._client.system_one(
                {"state": state, "technique": candidate.ttp.name, "parameter": param_name},
                {param_name: Choice(instructions=instructions, criteria=criteria)},
            )
        except TypeSafeAPIError as exc:
            # Fall back to the first option, which is the armory's own ordering.
            return options[0], 0.0, _degraded(exc, options[0])
        answer = result.choices[param_name]
        return answer.choice, answer.confidence, _capture(answer)

    async def pick_bool_param(
        self,
        state: dict[str, Any],
        candidate: Candidate,
        name: str,
        description: str,
        default: str,
    ) -> tuple[bool, float, dict[str, Any]]:
        """A boolean parameter is a yes/no question - Jev's native primitive.

        These were going to a language model only because Ran leaves `options`
        empty on them. 28 of the armory's 202 parameters are booleans.
        """
        instructions = f"Should `{name}` be enabled for this action? ({description})"
        self._record("Noul: " + name, instructions, {"default": default}, state)
        try:
            result = await self._client.system_one(
                {"state": state, "technique": candidate.ttp.name, "target": candidate.target_id},
                {name: Noul(instructions=instructions)},
            )
        except TypeSafeAPIError as exc:
            fallback = str(default).strip().lower() in ("true", "1", "yes", "on")
            return fallback, 0.0, _degraded(exc, str(fallback))
        answer = result.nouls[name]
        return answer.noul >= 0.5, answer.noul, _capture(answer)

    async def assess(
        self,
        state: dict[str, Any],
        action: dict[str, Any],
        outcome: dict[str, Any],
        *,
        should_produce_facts: bool = False,
    ) -> dict[str, Any]:
        """The observation step: fold the result back into the belief state.

        Only the genuinely judgemental questions go to Jev. Whether an action
        succeeded, and whether it revealed anything, are *measurements* Ran
        already performs - `success`, `discovered_entities`,
        `inferred_facts_written` on the execution record. Asking a model to
        estimate them produced soft numbers like `succeeded: 0.8` for an action
        Ran recorded as `success: true, exit_code: 0`, and left the belief
        update resting on an opinion when a fact was available.

        When the record is missing, Jev is asked as a fallback and the result is
        labelled as such.
        """
        # Command output never reaches Jev. See `_without_output`.
        outcome = _without_output(outcome)
        measured = outcome.get("measured") or {}
        facts: dict[str, Any] = {}
        questions: dict[str, Any] = {
            "belief_contradicted": Noul(
                instructions="Did the outcome contradict what the campaign expected - "
                "meaning earlier assumptions should be treated as unreliable?"
            ),
            "objective_met": Noul(
                instructions="Has the campaign's stated objective now been achieved?"
            ),
        }

        if measured:
            discovered = measured.get("discovered_entities") or []
            written = int(measured.get("facts_written") or 0)
            # An action whose every declared effect Ran *parses* is supposed to
            # produce something. Exiting 0 and writing nothing is not success:
            # the CVE token extraction returned `success: true, exit_code: 0,
            # facts_written: 0, results: []` and the campaign read it as a win,
            # then spent the next turn repeating it against the wrong pod.
            produced = bool(discovered or written or measured.get("output_lines"))
            hollow = bool(should_produce_facts and measured.get("success") and not produced)
            facts = {
                "succeeded": 0.0 if hollow else (1.0 if measured.get("success") else 0.0),
                "new_information": 1.0 if (discovered or written) else 0.0,
                "measured_by": "ran (no output from an action that parses its output)"
                if hollow
                else "ran",
                "evidence": {
                    "exit_code": measured.get("exit_code"),
                    "fail_reason": measured.get("fail_reason") or None,
                    "entities_discovered": [e.get("id") for e in discovered],
                    "facts_written": written,
                    **({"produced_nothing": True} if hollow else {}),
                },
            }
        else:
            questions["succeeded"] = Noul(
                instructions="Did this action achieve its intended technical effect?",
                criteria={
                    "true": "The output shows the technique worked.",
                    "false": "It errored, was denied, or returned nothing useful.",
                },
            )
            questions["new_information"] = Noul(
                instructions="Did this action reveal anything the campaign did not already believe?"
            )

        result = await self._client.system_one(
            {"state": state, "action": action, "outcome": outcome}, questions
        )
        out: dict[str, Any] = {
            "belief_contradicted": result.nouls["belief_contradicted"].noul,
            "objective_met": result.nouls["objective_met"].noul,
            "raw": {name: _capture(a) for name, a in result.answers.items()},
            "request_id": result.request_id,
        }
        if facts:
            out.update(facts)
        else:
            out["succeeded"] = result.nouls["succeeded"].noul
            out["new_information"] = result.nouls["new_information"].noul
            out["measured_by"] = "jev (no execution record found)"
        return out
