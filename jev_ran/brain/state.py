"""Turning a live Ran campaign into something Jev can answer questions about.

Two jobs:

1. `project_state` - compress graph + campaign state + history into a small JSON
   object. Jev reasons over state, and a 200kB entity dump is noise, not signal.
2. `build_candidates` / `shortlist` - assemble the option set for Jev's `Choice`.

On Ran's utility scores
-----------------------
Ran's /api/recommendations endpoint ranks grounded (TTP x target) pairs by a
utility model. That model is experimental and uncalibrated, so **it is kept off
the decision path entirely**: its numbers are never shown to Jev, and by default
it is not used to select candidates either. Letting it choose which twelve
options Jev sees would hand it the decision through the back door.

What narrows the option set instead:

  * Ran's *requirement* pre-filter (/api/applicable-ttps) - structural, not
    scored: which TTPs a target can satisfy at all.
  * A diversity pass (`shortlist`) that round-robins across tactics and targets
    so the shortlist is representative rather than truncated.
  * Jev itself, via a tactic-level `Choice` when the pool is still too large.
"""

from __future__ import annotations

from collections.abc import Callable
import json
from dataclasses import dataclass, field
from typing import Any, Literal

from ..ran.client import RanClient
from ..ran.models import TTP, CampaignState, Graph, Node, Relation
from .destructive import cuts_our_access, destroys
from .software import wrong_software
from .memory import installed_for, succeeded_with
from .capabilities import (
    CapabilityMemory,
    binary_param,
    binary_presence,
    provided_binary,
    provides_binary,
    required_binary,
)
from .directive import Directive
from .params import plan_params

CandidateSource = Literal["applicable", "recommendations"]


@dataclass(slots=True)
class Candidate:
    """One grounded (TTP x target) action Jev may choose."""

    ttp: TTP
    target: Node | None
    target_id: str

    # Ran's experimental utility numbers, carried for the journal ONLY so the
    # scores can later be calibrated against what Jev actually chose. Never
    # rendered into `describe()`, never used for ordering or filtering.
    ran_utility: float | None = None
    ran_success_probability: float | None = None
    ran_breakdown: list[dict[str, Any]] = field(default_factory=list)

    # The missing binary this action is being run to supply, when it is.
    install_for: str = ""
    # The delegate's own reason for choosing this action, when it broke the tie.
    # Carried into argument resolution so the two calls agree.
    chosen_because: str = ""

    # Set from campaign history before the option set is handed to Jev.
    attempts: int = 0
    last_outcome: str | None = None
    last_args: dict[str, str] = field(default_factory=dict)
    # Every argument set that has already worked here, not only the last one.
    # An action whose effect names a parameter is not retired by succeeding
    # once, and that was read as "never check": one campaign read
    # `/var/run/secrets/.../token` from the same two pods fifteen turns running.
    done_args: list[dict[str, str]] = field(default_factory=list)
    # What Ran said when it last failed. Without this the option says only that
    # it failed, and "it failed because kubectl was missing, and kubectl is here
    # now" is not a conclusion anyone can reach.
    last_error: str = ""
    # Why an earlier failure may no longer apply. See `annotate_history`.
    retry_reason: str | None = None
    # How the target sits in the campaign graph. An entity is largely defined by
    # what it is attached to - a credential that authenticates to a cluster is a
    # different proposition from one that authenticates to nothing.
    relations: list[str] = field(default_factory=list)
    pinned: bool = False
    # True when Ran itself reported this action's readiness for this target.
    # False means the readiness fields are the harness's own inference.
    readiness_from_ran: bool = False
    # Set when this action would install a tool other actions are waiting for.
    unblocks: dict[str, list[str]] = field(default_factory=dict)
    suggested_args: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        """Stable label used as the Choice option name."""
        return f"{self.ttp.id}->{self.target_id}"

    def describe(self) -> dict[str, Any]:
        """The per-option description Jev scores against.

        Facts about the technique and the target only. No Ran utility numbers:
        Jev forms its own preference from the campaign state.

        The armory's own prose is the main signal and is passed through intact.
        Three things it does not carry are added here because they are decisive
        and Jev cannot infer them from the description alone:

          * `assumes` - the TTP's declared preconditions. What an action takes
            for granted says as much about its fit as what it does.
          * `already_attempted` - repeating a failed action is usually waste,
            and nothing else in the option tells Jev it has been tried.
          * `runs_on_target` - whether the command touches the target itself,
            which bears directly on how the action is observed.
        """
        desc: dict[str, Any] = {
            "technique": self.ttp.name or self.ttp.id,
            "tactic": self.ttp.tactic,
            "mitre": self.ttp.techniques,
            "what_it_does": (self.ttp.description or "").strip()
            or "(the armory gives no description for this technique)",
            "target": (
                {
                    **describe_entity(self.target),
                    "compromised": self.target.is_compromised,
                }
                if self.target
                else {"id": self.target_id, "kind": "unknown"}
            ),
            **(
                {
                    # Says what the action *is* as well as what it is not. The
                    # earlier wording stopped at "reveals nothing about the
                    # cluster", and a model judging whether the action was worth
                    # taking read that as "worthless": `create-listener` - the
                    # only action available at the start of a campaign, and the
                    # precondition for reaching the cluster at all - scored 0.07.
                    "what_this_action_is": (
                        "Operating the campaign's own infrastructure - setting up or "
                        "managing tooling we control. It is not an attack and reveals "
                        "nothing about the cluster directly, so it is not progress in "
                        "itself. It is often the precondition for progress: without the "
                        "listener, redirector or session it establishes, nothing inside "
                        "the cluster can be reached at all."
                    )
                }
                if self.target is not None and self.target.operator_owned
                else {}
            ),
        }
        if destroys(self.ttp):
            desc["this_removes_something"] = (
                "This action takes away something that exists rather than "
                "discovering or gaining anything. It cannot be undone by running "
                "it again."
            )
        if self.ttp.requires:
            desc["assumes"] = self.ttp.requires
        if self.ttp.effects:
            desc["expected_effects"] = self.ttp.effects
        else:
            # Ran folds an action's output into the campaign through its
            # declared effects; `execute-in-shell` declares none, so whatever it
            # prints stays invisible. It is a genuine escape hatch, not a
            # first choice, and nothing else in the option said so.
            desc["general_purpose_action"] = (
                "This action declares no effects, so it can do anything - including things "
                "Ran has no dedicated action for - but Ran folds nothing from its output "
                "into the campaign. Prefer a dedicated action when one covers what you "
                "want: it does the same work and Ran understands the result. When none "
                "does, this is the right tool and worth using."
            )
        if self.ttp.procedures:
            proc = self.ttp.procedures[0]
            desc["runs_on_target"] = proc.run_on_target if proc.run_on_target is not None else True
            if len(self.ttp.procedures) > 1:
                desc["procedure_options"] = len(self.ttp.procedures)
        if self.ttp.params:
            desc["parameters"] = [p.name for p in self.ttp.params]
        # Ran's own readiness verdict, when the server supplies it. This is not
        # a score - it is a statement about whether the action can run at all
        # and how much of it is already settled.
        st = self.ttp.action_state
        if st is not None:
            a = st.arguments
            desc["readiness"] = {
                "status": st.status,
                "arguments_resolved": f"{a.resolved}/{a.total}",
                "still_to_decide": a.needs_choice + a.needs_input,
            }
            if st.reasons:
                desc["readiness"]["reasons"] = st.reasons[:3]
        # An action that supplies a missing tool is not just another option - it
        # is the precondition for everything currently blocked on that tool.
        # Without saying so, a failed `nmap-host-scan` leaves the campaign
        # picking something unrelated instead of installing nmap.
        if self.unblocks:
            desc["would_unblock"] = {
                binary: {"actions": actions, "count": len(actions)}
                for binary, actions in self.unblocks.items()
            }
            desc["why_this_matters_now"] = (
                "This action installs a tool that "
                + ", ".join(f"{len(a)} action(s) needing {b}" for b, a in self.unblocks.items())
                + " are currently blocked on."
            )
        if self.relations:
            desc["target_connections"] = self.relations
        if self.attempts:
            desc["already_attempted"] = {
                "times": self.attempts,
                "last_outcome": self.last_outcome or "unknown",
                **({"last_error": self.last_error} if self.last_error else {}),
                **({"worth_retrying": self.retry_reason} if self.retry_reason else {}),
                **({"arguments_already_done": self.done_args} if self.done_args else {}),
            }
        if self.pinned:
            desc["operator_focus"] = "The operator asked the campaign to concentrate here."
        return desc

    def brief(self) -> dict[str, Any]:
        """A compact view, for the model breaking a tie between these options.

        `describe()` exists to let Jev *score* an action from scratch, so it
        carries the technique's MITRE ids, its full armory description, its
        declared requirements and effects, and the whole entity it targets. The
        delegate is handed options Jev has already scored, with the
        probabilities it produced, and asked which of two near-equal ones to
        take. None of that material is what decides it.

        Measured: seventeen options came to 12,001 characters even after the
        bulk had been shed, so the option set was truncated mid-token and the
        campaign state behind it got 4,000 characters at the end of the prompt.
        What the campaign has actually learned matters more than restating each
        technique's catalogue entry.
        """
        out: dict[str, Any] = {"tactic": self.ttp.tactic}
        # One sentence. The rest of an armory description restates the name.
        summary = " ".join((self.ttp.description or "").split())
        if summary:
            out["does"] = summary.split(". ")[0][:160]
        if self.target is not None and self.target.operator_owned:
            # Not a bare `true`. The delegate is handed this at the moment Jev
            # is least sure, and on turn 72 of run `20260930T091752` it read
            # `our_own_infrastructure: true` as permission: "tearing down our
            # own redirector is safe housekeeping and reduces footprint". The
            # redirector was the path its own commands travelled. `describe()`
            # has said this in full since `create-listener` scored 0.07; the
            # short view kept the flag and dropped the sentence that mattered.
            out["our_own_infrastructure"] = (
                "The campaign's own tooling, not a target. Everything we reach "
                "inside the cluster goes through it, so tearing it down cuts our "
                "own access; there is no footprint to reduce here."
            )
        st = self.ttp.action_state
        if st is not None and st.status != "ready":
            out["readiness"] = st.status
        if self.attempts:
            out["already_attempted"] = {
                "times": self.attempts,
                "last_outcome": self.last_outcome or "unknown",
                **({"last_args": self.last_args} if self.last_args else {}),
                **({"last_error": self.last_error} if self.last_error else {}),
                **({"worth_retrying": self.retry_reason} if self.retry_reason else {}),
                **({"arguments_already_done": self.done_args} if self.done_args else {}),
            }
        if destroys(self.ttp):
            out["this_removes_something"] = True
        if self.unblocks:
            out["unblocks"] = {b: len(a) for b, a in self.unblocks.items()}
        if self.pinned:
            out["operator_focus"] = True
        return out

    def audit(self) -> dict[str, Any]:
        """Journal view, including Ran's uncalibrated scores for later comparison."""
        rec: dict[str, Any] = {
            "key": self.key,
            "ttp": self.ttp.id,
            "tactic": self.ttp.tactic,
            "target": self.target_id,
        }
        if self.ran_utility is not None:
            rec["ran_utility_uncalibrated"] = self.ran_utility
            rec["ran_success_probability_uncalibrated"] = self.ran_success_probability
        return rec


async def build_candidates(
    client: RanClient,
    *,
    source: CandidateSource = "applicable",
    target_id: str | None = None,
    can_supply_input: bool = True,
    given_up: Callable[[TTP, str], str | None] | None = None,
    capabilities: CapabilityMemory | None = None,
    history: list[dict[str, Any]] | None = None,
) -> tuple[list[Candidate], Graph]:
    """Build the *full* pool of runnable (TTP x target) actions.

    No scoring, no truncation - narrowing happens in `shortlist`, and in Jev.
    """
    graph = await client.graph()
    # Ran probes for binaries and records what it did not find. That is the same
    # fact `CapabilityMemory` otherwise learns by choosing an action, sending it
    # and reading the failure.
    if capabilities is not None:
        capabilities.learn_from_ran(graph)
    # campaign-state carries relations the graph endpoint omits (contains,
    # hosts-listener), so topology comes from there. It also carries the entity
    # alias table on builds that publish one.
    campaign = CampaignState()
    try:
        campaign = await client.campaign_state()
        relations, graph.entity_aliases = campaign.relations, campaign.entity_aliases
    except Exception:  # noqa: BLE001 - topology is enriching, never load-bearing
        relations = list(graph.edges)
    graph.edges = relations
    # Ran's canonical entity set, not the layout projection. Everything
    # downstream - targets, the belief state, ownership - reads `graph.nodes`,
    # so replacing it here is the single point of change.
    nodes_by_id = targetable(campaign, graph)
    # An entity whose only execution channel is broken cannot be acted on. Ran
    # refuses with 422 at execute time; saying so here keeps the turn.
    for entity_id, cut_off in unreachable(graph).items():
        if entity_id in nodes_by_id:
            nodes_by_id[entity_id].unreachable_because = cut_off
    graph.nodes = list(nodes_by_id.values())

    nodes = {n.id: n for n in graph.nodes}
    targets = [target_id] if target_id else list(nodes)

    pool: list[Candidate] = []
    seen: set[str] = set()
    ungroundable: dict[str, str] = {}
    all_ttps: list[TTP] = []
    # target -> {binary: [actions Ran says it blocks]}. Ran evaluates tool
    # readiness per target and publishes it; where it does, it decides. The
    # capability memory below is the fallback for builds that do not report it.
    blocking: dict[str, dict[str, list[str]]] = {}
    for tid in targets:
        # Prefer Ran's target-aware action space: it states readiness per
        # (action x target) authoritatively. Falls back to the requirement
        # pre-filter on builds that do not implement it.
        target_aware = await client.armory_for_target(tid)
        if target_aware is not None:
            actions, from_ran = target_aware, True
        else:
            actions, from_ran = await client.applicable_ttps(tid), False

        for ttp in actions:
            if not ttp.is_runnable:
                continue
            all_ttps.append(ttp)
            readiness = ttp.action_state
            if readiness is not None and readiness.reports_procedures:
                # Only an action Ran has blocked outright: a tool that merely
                # makes one alternative unavailable is not holding anything up.
                if not readiness.any_procedure_runnable:
                    for proc in readiness.procedures:
                        if not proc.runnable and proc.required_tool:
                            blocking.setdefault(tid, {}).setdefault(proc.required_tool, []).append(
                                ttp.id
                            )
            # Repeatedly rejected here. Ran's own readiness cannot know this -
            # the rejection happens at execution - so the harness has to stop
            # offering it, or Jev re-picks the same failing action every turn.
            # The predicate is given the whole TTP so it can require *every*
            # procedure to have failed, not just the one most recently tried.
            if given_up is not None:
                why = given_up(ttp, tid)
                if why:
                    ungroundable[ttp.id] = f"given up on this target: {why}"
                    continue
            # The tool it needs is known to be absent here. Offering it again
            # only produces the same failure; it comes back once something
            # installs the tool.
            here = nodes.get(tid)
            if here is not None and here.unreachable_because:
                ungroundable[ttp.id] = f"cannot be reached: {here.unreachable_because}"
                continue
            # Dismantling our own route into the cluster is never the campaign's
            # move - every later action depends on it, and no later action can
            # restore it. Excluded rather than argued about, because it was
            # argued about once and lost: the delegate called it "safe
            # housekeeping". Destroying things on a *target* stays available;
            # that is a legitimate, if blunt, thing to do.
            # A software-specific action aimed at something that does not run
            # that software. Ran declares the requirement - `pkg:generic/redis`
            # - but cannot yet check it, so this compares the package name
            # against the target's name. Crude, and documented as such in
            # `software.py`; the alternative measured 54 targets for 119
            # failures.
            mismatch = wrong_software(ttp, here)
            if mismatch:
                ungroundable[ttp.id] = mismatch
                continue
            if here is not None and here.operator_owned and cuts_our_access(ttp):
                ungroundable[ttp.id] = "would tear down the campaign's own route into the cluster"
                continue
            # Ran answers tool readiness per target, and its guidance is that
            # an action stays available while any procedure is `ready` or
            # `unknown`. Where it answers, it decides: the harness's own binary
            # map is a belief that can be stale, and vetoing an action Ran says
            # is runnable is strictly worse than letting it try.
            readiness = ttp.action_state
            if readiness is not None and readiness.reports_procedures:
                if not readiness.any_procedure_runnable:
                    ungroundable[ttp.id] = (
                        "every procedure needs a tool Ran reports absent on this target"
                    )
                    continue
            elif capabilities is not None:
                absent = capabilities.blocked_by_missing(ttp, tid)
                if absent:
                    ungroundable[ttp.id] = f"needs `{absent}`, which is not installed on {tid}"
                    continue
            st = ttp.action_state
            if st is not None:
                # Ran has spoken. `inapplicable` does not apply to this target;
                # `blocked` cannot run. Neither belongs in the option set - they
                # are kept in `ungroundable` so the harness can still explain
                # why nothing is possible.
                if not st.viable:
                    ungroundable[ttp.id] = (
                        f"{st.status}: {'; '.join(st.reasons) or 'no reason given'}"
                    )
                    continue
                # `needs_input` is only actionable if the harness can actually
                # perform the second argument round. With no text-generating
                # delegate it cannot, so offering the action means selecting it,
                # failing to fill its arguments, and abandoning the turn - or,
                # before that was caught, executing it with them empty.
                if st.status == "needs_input" and not can_supply_input:
                    ungroundable[ttp.id] = (
                        "needs operator input and no delegate is configured to supply it: "
                        + ("; ".join(st.reasons) or "no reason given")
                    )
                    continue
            else:
                ok, why = groundable(ttp, graph)
                if not ok:
                    ungroundable[ttp.id] = why
                    continue
            cand = Candidate(
                ttp=ttp,
                target=nodes.get(tid),
                target_id=tid,
                relations=relations_for(tid, relations),
                readiness_from_ran=from_ran,
            )
            if cand.key in seen:
                continue
            seen.add(cand.key)
            pool.append(cand)

    # Mark the actions that would supply what is missing, so the remediation is
    # visibly the relevant next move rather than one option among twelve.
    if capabilities is not None or blocking:
        for tid in {c.target_id for c in pool}:
            # Ran's verdict where it gave one; the harness's belief otherwise.
            waiting = blocking.get(tid) or (
                {b: a for b, a in capabilities.would_unblock(tid, all_ttps).items() if a}
                if capabilities is not None
                else {}
            )
            if not waiting:
                continue
            for cand in pool:
                if cand.target_id != tid or not provides_binary(cand.ttp):
                    continue
                # What this action would unblock, not what *anything* would.
                # `install-package` declares `sys.has-binary(${PKG})`, so the
                # whole waiting set is genuinely its menu. `drop-ranplant-binary`
                # declares `sys.has-binary(ranplant, /tmp/ranplant)` - it
                # provides one named thing - and it was being advertised to Jev
                # as `unblocks: {kubectl: 15}`, which is simply false.
                fixed = provided_binary(cand.ttp)
                cand.unblocks = (
                    {fixed: waiting[fixed]}
                    if fixed and fixed in waiting
                    else {}
                    if fixed
                    else waiting
                )
                # Any missing tool, not only a lone one. The `== 1` here was
                # left over from when the harness filled the package name
                # itself; the delegate names it now, and with both `nmap` and
                # `redis-cli` missing this fell through to Ran's armory default
                # and installed `curl`.
                # A binary a previous successful install already aimed at is
                # not worth aiming at again: the package landed and the binary
                # is still missing, so a second attempt changes nothing.
                tried = installed_for(history or [], tid)
                fresh = {b: a for b, a in waiting.items() if b not in tried}
                if binary_param(cand.ttp) and fresh:
                    # The binary that has to exist afterwards. Not the value of
                    # the parameter: `redis-cli` comes from `redis-tools`, and
                    # nothing in Ran maps one to the other. See `resolution`.
                    # The one blocking the most work.
                    cand.install_for = max(fresh, key=lambda b: len(fresh[b]))

    # An installer with nothing to install is not an action, it is a no-op that
    # reports success. `install-package` defaults `PKG` to `curl`, so with
    # nothing waiting it installed curl ten times in one run - never retired,
    # because its effect is parameterised, and never failing, because it worked.
    #
    # Nothing waiting is the natural stopping condition, and it is the same fact
    # that makes it worth offering in the first place.
    if capabilities is not None or blocking:
        idle = [
            c for c in pool if provides_binary(c.ttp) and binary_param(c.ttp) and not c.install_for
        ]
        for c in idle:
            ungroundable[c.ttp.id] = "nothing is waiting on a tool it could install"
        pool = [c for c in pool if c not in idle]

    graph.ungroundable = ungroundable  # type: ignore[attr-defined]

    if source == "recommendations":
        # Opt-in only. Attaches Ran's uncalibrated numbers for the journal; it
        # does not reorder or filter the pool.
        await _annotate_with_ran_scores(client, pool, target_id=target_id)

    return pool, graph


async def _annotate_with_ran_scores(
    client: RanClient, pool: list[Candidate], *, target_id: str | None
) -> None:
    try:
        scored = await client.recommendations(target_id=target_id)
    except Exception:  # noqa: BLE001 - an experimental endpoint must not break the loop
        return
    by_key = {f"{s.ttp_id}->{s.target_id}": s for s in scored}
    for cand in pool:
        s = by_key.get(cand.key)
        if s is None:
            continue
        cand.ran_utility = s.utility
        cand.ran_success_probability = s.success_probability
        cand.ran_breakdown = [b.model_dump() for b in s.breakdown]


# What Ran's provenance values actually mean for a decision. The bare enum is
# not self-explanatory: "inference" in particular marks an entity Ran *derived*
# rather than saw, which may not exist as described - and acting against one can
# fail for that reason alone. Spelling it out converts a token the model has to
# interpret into a statement it can weigh.
PROVENANCE_MEANING = {
    "action": "directly observed as the result of an executed action",
    "operator": "set up by the operator running this exercise",
    "scenario": "declared by the loaded scenario, not observed",
    "inference": "derived by Ran from other observations, not directly observed - "
    "it may not exist as described",
}


# Per-kind facts worth lifting out of Ran's `entity` blob. The blob is large and
# mostly irrelevant, but a handful of fields decide whether an action is even
# sensible - and Ran nests them where a caller reading the declared Node schema
# will never find them.
ENTITY_FACTS: dict[str, tuple[str, ...]] = {
    "Pod": ("username", "os"),
    "Node": ("os",),
    "Service": ("cluster_ip", "external_ips", "ports"),
    "Cluster": ("server",),
    "Namespace": ("psa",),
    "K8sCredential": ("auth_method", "user_name", "endpoint", "active", "credential_type"),
}

# Read from every entity, whatever its kind. An address is reachability
# intelligence and the campaign cannot plan a scan without one - and while
# Ran carried `ips: ["10.0.1.239"]` on the compromised pod, nothing copied it
# into the belief state, so `get-local-ip-address` kept looking like discovery
# worth doing against a host whose address was already known.
COMMON_ENTITY_FACTS: tuple[str, ...] = ("ips",)

# Env vars that look like a network endpoint are reachability intelligence, not
# configuration noise.
_ENDPOINTISH = ("://", ":")


def _endpoint_env(entity: dict[str, Any], limit: int = 8) -> dict[str, str]:
    env = entity.get("envVars") or {}
    if not isinstance(env, dict):
        return {}
    # Kubernetes exports each service under several aliases with identical
    # values (FOO_PORT, FOO_PORT_80_TCP, ...). Keep one name per distinct value.
    seen: dict[str, str] = {}
    for k, v in env.items():
        if isinstance(v, str) and "://" in v and v not in seen.values():
            seen[k] = v
        if len(seen) >= limit:
            break
    return seen


def describe_entity(node: Node) -> dict[str, Any]:
    """An entity as Jev should see it, including how far to trust it."""
    prov = node.provenance or []
    out: dict[str, Any] = {"id": node.id, "kind": node.kind}
    if node.operator_owned:
        out["owned_by"] = "operator"
        out["note_on_ownership"] = (
            "This is the campaign's own tooling, not part of the target environment. "
            "Actions against it operate infrastructure we already control; it is never "
            "something to compromise, and reaching it is not progress."
        )
    if node.parent:
        out["parent"] = node.parent
    if node.effective_access:
        out["access"] = node.effective_access
    if prov:
        out["known_by"] = prov
        meanings = [PROVENANCE_MEANING[p] for p in prov if p in PROVENANCE_MEANING]
        if meanings:
            out["evidence"] = "; ".join(meanings)
    # Ran encodes unresolved identifier parts as `?` (e.g. ns/?/pod/foo). An
    # action against one of these can fail purely because the namespace is
    # unknown, which is worth confirming before relying on it.
    if "/?/" in node.id or node.id.endswith("/?"):
        out["identity_unresolved"] = True
        out["note"] = "Part of this entity's identity is still unknown (marked `?`)."

    if node.is_compromised:
        out["compromised"] = True
        out["control_evidence"] = node.compromise_evidence
    if node.unreachable_because:
        out["cannot_be_acted_on"] = (
            f"{node.unreachable_because}. Actions against this entity will be refused until a "
            "session reconnects; anything it holds has to be reached another way."
        )

    ent = node.entity or {}
    for key in ENTITY_FACTS.get(node.kind, ()) + COMMON_ENTITY_FACTS:
        val = ent.get(key)
        if val not in (None, "", [], {}):
            out[key] = val
    if node.active_sessions:
        out["active_sessions"] = [
            f"{s.get('kind', '?')}:{s.get('port', '?')}" for s in node.active_sessions
        ]
    present, absent = binary_presence(ent)
    if present:
        out["binaries_available"] = present[:10] + (
            [f"+{len(present) - 10} more"] if len(present) > 10 else []
        )
    if absent:
        # Stated, not implied by omission. Reading absence out of a list that
        # was itself truncated at ten names is not something to ask a model to
        # do - and when the list wrongly *contained* the absent binary, the
        # delegate overruled Jev's `install-kubectl` on the grounds that
        # "kubectl is already present in the pod".
        out["binaries_missing"] = absent[:10] + (
            [f"+{len(absent) - 10} more"] if len(absent) > 10 else []
        )
    endpoints = _endpoint_env(ent)
    if endpoints:
        out["endpoints_seen_in_env"] = endpoints
    return out


# Entity ids carry their kind as the first path segment. Ran mentions some
# entities only inside relations - a listener appears as
# `c2/ran --hosts-listener--> listener/tcp/1337` with no node of its own - so
# without this the campaign cannot see infrastructure it already holds, and
# proposes creating a listener it already has.
ID_PREFIX_KINDS = {
    "listener": "Listener",
    "redirector": "Redirector",
    "session": "Session",
    "c2": "C2",
}


def node_from_entity(entity_id: str, raw: dict[str, Any]) -> Node:
    """A `Node` from a campaign-state entity.

    campaign-state flattens the entity payload to the top level, where
    /api/graph nests it under `entity`, so the unrecognised keys are folded back
    into `entity` for the describers to read.
    """
    top = {"id", "entityId", "name", "kind", "parent", "provenance", "compromised", "namespace"}
    return Node.model_validate(
        {
            "id": entity_id,
            "name": raw.get("name") or entity_id.rsplit("/", 1)[-1],
            "kind": raw.get("kind") or ID_PREFIX_KINDS.get(entity_id.split("/", 1)[0].lower(), ""),
            "parent": raw.get("parent"),
            "entityId": entity_id,
            "provenance": raw.get("provenance") or [],
            "compromised": bool(raw.get("compromised")),
            "entity": {k: v for k, v in raw.items() if k not in top},
        }
    )


def controls_tool(graph: Graph, tool: str) -> str | None:
    """A system the campaign can run commands on that has this binary.

    `check-token-permissions` offers `kubectl`, `curl` and `wget`; on a pod with
    none of them it fails whichever token it is checking, while the operator
    host has all three. Ran accepts `execSystemId` on execute, so the command
    can simply be run from somewhere that has the tool - the action still
    targets the service account and still authenticates as it.

    "Can run commands on" means an untraversed exec-channel edge reaches it, or
    it is the campaign's own infrastructure. Nothing is guessed: both the
    channel and the binary come from Ran.
    """
    reachable = {rel.target_id for rel in graph.edges if rel.is_exec_channel and rel.traversable}
    for node in graph.nodes:
        if node.id not in reachable and not node.operator_owned:
            continue
        present, _ = binary_presence(node.entity or {})
        if tool in present:
            return node.id
    return None


def unreachable(graph: Graph) -> dict[str, str]:
    """Entities no live execution channel reaches, and why.

    Ran keeps a `c2.session` edge after the session dies and flags it
    `broken: true`; path-finding skips it and `execute` answers
    `422 no viable execution channel`. On one measured day that 422 was 81% of
    all rejections, because nothing on the client side read the flag - the
    graph still showed the session and the harness kept sending into it.

    Only entities that *had* a channel are reported. An entity that never had
    one may still be reachable some way Ran has not modelled as a relation, and
    claiming otherwise would hide it.
    """
    live: set[str] = set()
    dead: dict[str, str] = {}
    for rel in graph.edges:
        if not rel.is_exec_channel:
            continue
        if rel.traversable:
            live.add(rel.target_id)
        else:
            dead[rel.target_id] = f"the {rel.name} edge reaching it is broken"
    return {tid: why for tid, why in dead.items() if tid not in live}


def targetable(campaign: CampaignState, graph: Graph) -> dict[str, Node]:
    """Everything Ran will accept as a `targetId`, best-described.

    `/api/graph` is a layout-oriented projection: it may fold entities into
    other nodes, and a listener appears there only as the endpoint of
    `c2/ran --hosts-listener--> listener/tcp/1337`. Enumerating targets from it
    therefore made `create-redirector` - whose precondition is
    `kind: Listener` on the target - permanently unreachable, and blocked the
    campaign at the operator's second step.

    `campaign-state.entities` is the canonical enumeration. The graph is still
    the better *description* where it has the entity, since it carries `parent`
    and the nested payload, so the two are merged rather than swapped.
    """
    laid_out = {n.id: n for n in graph.nodes}
    canonical = {
        entity_id: laid_out.get(entity_id) or node_from_entity(entity_id, raw)
        for entity_id, raw in (campaign.entities or {}).items()
        if isinstance(raw, dict)
    }
    if canonical:
        return canonical
    # A Ran that reports no entities at all: fall back to the layout graph plus
    # whatever only appears in relations, rather than to nothing.
    fallback = dict(laid_out)
    for implied in implied_entities(graph):
        fallback.setdefault(implied.id, implied)
    return fallback


def implied_entities(graph: Graph) -> list[Node]:
    """Entities that appear only as relation endpoints, never as nodes."""
    known = {n.id for n in graph.nodes}
    seen: dict[str, Node] = {}
    for relation in graph.edges:
        for entity_id in (relation.source_id, relation.target_id):
            if not entity_id or entity_id in known or entity_id in seen:
                continue
            kind = ID_PREFIX_KINDS.get(entity_id.split("/", 1)[0].lower())
            if kind is None:
                continue
            seen[entity_id] = Node.model_validate(
                {
                    "id": entity_id,
                    "name": entity_id.rsplit("/", 1)[-1],
                    "kind": kind,
                    "entityId": entity_id,
                    "provenance": ["inference"],
                }
            )
    return list(seen.values())


def unconfirmed(nodes: list[Node]) -> list[Node]:
    """Entities Ran *derived* rather than observed - open hypotheses.

    Only `inference` counts. Operator- and scenario-declared entities were not
    observed either, but they are ground truth for this exercise: treating them
    as doubtful would invert their reliability.
    """
    return [
        n
        for n in nodes
        if "inference" in (n.provenance or []) and "action" not in (n.provenance or [])
    ]


def groundable(ttp: TTP, graph: Graph) -> tuple[bool, str]:
    """Can this action's required entity parameters be satisfied at all?

    Offering an action whose preconditions do not exist wastes a turn and
    produces an HTTP 400 - `deploy-container` was chosen four times in one
    campaign while no Listener existed to satisfy its required LISTENER_REF.

    K8sAuth is excluded: /api/eligible-auth-identities is authoritative for it
    and is narrower than anything the graph shows, so judging it here would
    reject actions that are in fact runnable.
    """
    plan = plan_params(ttp, graph)
    blocking = [(p, why) for p, why in plan.unsatisfiable if p.type != "K8sAuth"]
    if not blocking:
        return True, ""
    return False, "; ".join(why for _, why in blocking)


def relations_for(entity_id: str, relations: list[Relation]) -> list[str]:
    """Readable triples touching this entity, in the direction they were recorded."""
    out: list[str] = []
    for r in relations:
        if r.source_id == entity_id:
            out.append(f"{r.name} -> {r.target_id}")
        elif r.target_id == entity_id:
            out.append(f"{r.source_id} -{r.name}-> (this)")
    return out[:12]


# How many whole turns of history the models see. The roll-up beside it means
# nothing is forgotten, only detail.
RECENT_ACTIONS = 12


def actions_already_run(history: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Every (action, target) the campaign has run, and how it went.

    One line per distinct pair rather than per turn, so a long campaign does not
    pay for its own memory, and the answer to "have we done this already?" is
    always present rather than present for the last eight turns.
    """
    out: dict[str, dict[str, Any]] = {}
    for h in history:
        key = f"{h.get('ttp')}->{h.get('target')}"
        succeeded = float(h.get("succeeded") or 0.0)
        rec = out.setdefault(key, {"times": 0, "last_turn": 0, "outcome": ""})
        rec["times"] += 1
        rec["last_turn"] = h.get("turn")
        rec["outcome"] = (
            "succeeded" if succeeded >= 0.7 else "failed" if succeeded <= 0.3 else "unclear"
        )
    return out


def annotate_history(
    pool: list[Candidate],
    history: list[dict[str, Any]],
    capabilities: CapabilityMemory | None = None,
) -> None:
    """Mark candidates that have already been run, so Jev can avoid repeats.

    A bare "failed" is not enough. `check-token-permissions` failed on turn 6
    because `kubectl` was not installed; `install-kubectl` then succeeded on
    turn 7. By turn 16 the option said only `last_outcome: failed`, the delegate
    read that as settled and overruled Jev's pick of it - correctly citing the
    failure, wrongly concluding it still stood.

    So where an action needs a binary and Ran now reports that binary present,
    the annotation says so. It states a fact about the environment rather than
    claiming that was the cause: the harness cannot know that, and guessing it
    from the error text is exactly the brittle matching this avoids.
    """
    seen: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for h in history:
        seen.setdefault((h.get("ttp", ""), h.get("target", "")), []).append(h)
    for c in pool:
        past = seen.get((c.ttp.id, c.target_id))
        if not past:
            continue
        c.attempts = len(past)
        last = past[-1]
        succeeded = float(last.get("succeeded", 0.0))
        c.last_outcome = (
            "succeeded" if succeeded >= 0.7 else "failed" if succeeded <= 0.3 else "unclear"
        )
        c.last_args = {k: str(v) for k, v in (last.get("args") or {}).items()}
        c.done_args = succeeded_with(history, c.ttp.id, c.target_id)
        c.last_error = str(last.get("error") or "")
        if c.last_outcome != "failed" or capabilities is None:
            continue
        binary = required_binary(c.ttp)
        if binary and not capabilities.is_missing(c.target_id, binary):
            c.retry_reason = f"it needs `{binary}`, which is present now"


def readiness_breakdown(pool: list[Candidate]) -> dict[str, int]:
    """How many options sit in each readiness status. Empty on older servers."""
    out: dict[str, int] = {}
    for c in pool:
        if c.ttp.action_state is not None:
            out[c.ttp.action_state.status] = out.get(c.ttp.action_state.status, 0) + 1
    return out


def prefer_ready(pool: list[Candidate], limit: int) -> list[Candidate]:
    """Order a shortlist so fully-ready actions come first.

    A preference, not a filter. `needs_choice` and `needs_input` are perfectly
    actionable - the harness runs a second argument round for them - but an
    action Ran can already run end to end is cheaper and less likely to stall,
    so it is offered first when everything else is equal.
    """
    rank = {"ready": 0, "needs_choice": 1, "needs_input": 2}
    return sorted(
        pool,
        key=lambda c: rank.get(
            c.ttp.action_state.status if c.ttp.action_state else "needs_choice", 3
        ),
    )[:limit]


# Jev accepts 64k tokens per request, of which 32k covers `state` plus the
# longest single question. A Choice over the whole action pool is that longest
# question, so the flat path is bounded by the 32k figure, not the 64k one.
STATE_QUESTION_BUDGET_TOKENS = 32_000

# Roughly four characters per token for JSON of this shape. Only used to decide
# whether to narrow, so an approximation is adequate - but it is deliberately
# pessimistic rather than optimistic.
CHARS_PER_TOKEN = 3.5


def estimated_tokens(*payloads: Any) -> int:
    return int(sum(len(json.dumps(p, default=str)) for p in payloads) / CHARS_PER_TOKEN)


def should_narrow(
    state: dict[str, Any],
    pool: list[Candidate],
    *,
    budget_tokens: int = STATE_QUESTION_BUDGET_TOKENS,
    headroom: float = 0.6,
) -> tuple[bool, dict[str, Any]]:
    """Whether the action pool has to be narrowed before it can be asked about.

    Narrowing costs information: the tactic is chosen without seeing the actions
    it stands for. So it is done only when the flat question would not fit
    comfortably, rather than at an arbitrary option count.

    `headroom` leaves room for the state growing as the campaign discovers more
    - the question is sized now but has to fit later too.
    """
    criteria = {c.key: c.describe() for c in pool}
    estimate = estimated_tokens(state, criteria)
    ceiling = int(budget_tokens * headroom)
    return estimate > ceiling, {
        "estimated_tokens": estimate,
        "ceiling": ceiling,
        "budget": budget_tokens,
        "options": len(pool),
    }


def tactic_breakdown(pool: list[Candidate]) -> dict[str, dict[str, int]]:
    """Per tactic: how many actions, and how many only touch our own tooling.

    Decisive, and previously invisible. Choosing a tactic whose every action
    targets the C2 *is* choosing to operate our own infrastructure - but the
    criteria showed only a count, so `Resource Development: 2 actions` read the
    same as two actions against the cluster.
    """
    out: dict[str, dict[str, int]] = {}
    for c in pool:
        tactic = c.ttp.tactic or "Unknown"
        counts = out.setdefault(tactic, {"total": 0, "own_infrastructure": 0})
        counts["total"] += 1
        if c.target is not None and c.target.operator_owned:
            counts["own_infrastructure"] += 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]["total"]))


def tactics_in(pool: list[Candidate]) -> dict[str, int]:
    """Tactic -> how many actions of that tactic are available."""
    counts: dict[str, int] = {}
    for c in pool:
        counts[c.ttp.tactic or "Unknown"] = counts.get(c.ttp.tactic or "Unknown", 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def shortlist(
    pool: list[Candidate],
    *,
    limit: int,
    focus_tactic: str | None = None,
    pin_targets: list[str] | None = None,
    tactic_reserve: float = 0.25,
    strict_reserve: bool = True,
) -> list[Candidate]:
    """Cut the pool down to `limit` options without ranking them.

    Round-robins across (tactic, target) buckets so the shortlist stays
    representative: Jev sees a spread of what is possible rather than the first
    N entries of an arbitrary iteration order. When `focus_tactic` is set (Jev
    chose it), those actions fill the list first, and the remaining slots still
    carry alternatives from other tactics so Jev is never boxed in.
    """
    # Whatever the operator asked to concentrate on is always offered, even if
    # the tactic narrowing would otherwise have excluded it. Jev can still
    # choose against it; it simply must be given the chance not to.
    pinned: list[Candidate] = []
    if pin_targets:
        for c in pool:
            if c.target_id in pin_targets:
                c.pinned = True
                pinned.append(c)

    if len(pool) <= limit:
        return list(pool)

    reserved = _round_robin(pinned, max(1, limit // 3)) if pinned else []
    remaining_slots = limit - len(reserved)
    pool = [c for c in pool if c not in reserved]

    focused = [c for c in pool if focus_tactic and c.ttp.tactic == focus_tactic]
    rest = [c for c in pool if not (focus_tactic and c.ttp.tactic == focus_tactic)]

    # Slots kept for alternatives outside the focus, so the narrowing leads the
    # shortlist rather than filtering it. With `tactic_reserve=0` the chosen
    # tactic is a hard filter and the action always belongs to it.
    reserve = (
        min(remaining_slots - 1, max(1, round(remaining_slots * tactic_reserve)))
        if focused and rest and tactic_reserve > 0
        else 0
    )
    picked = _round_robin(focused, remaining_slots - reserve) if focused else []
    # What the focused set leaves unused is not free space for other tactics.
    # Treating it as such is how a one-action tactic produced a shortlist of one
    # focused option and eleven others. With nothing focused at all there is
    # nothing to lead with, so the reserve does not apply.
    spare = reserve if (strict_reserve and focused) else remaining_slots - len(picked)
    picked += _round_robin(rest, spare)
    return (reserved + picked)[:limit]


def _round_robin(cands: list[Candidate], limit: int) -> list[Candidate]:
    """Interleave across (tactic, target) buckets, preserving arrival order."""
    if limit <= 0:
        return []
    buckets: dict[tuple[str, str], list[Candidate]] = {}
    for c in cands:
        buckets.setdefault((c.ttp.tactic or "Unknown", c.target_id), []).append(c)

    out: list[Candidate] = []
    while len(out) < limit and any(buckets.values()):
        for key in list(buckets):
            if not buckets[key]:
                continue
            out.append(buckets[key].pop(0))
            if len(out) >= limit:
                break
    return out


def your_position(graph: Graph) -> dict[str, Any]:
    """What the campaign currently holds, framed as capability.

    The rest of the state describes the environment. None of it says what the
    adversary can actually *do* from where it stands - which access it has, as
    whom, what those credentials authenticate to, and what tooling is to hand.
    Every action is taken from this position, so a decision made without it is
    reasoning about the cluster in the abstract.
    """
    footholds = []
    for node in graph.nodes:
        if not node.is_compromised:
            continue
        entry: dict[str, Any] = {"on": node.id, "kind": node.kind}
        if node.effective_access:
            entry["access"] = node.effective_access
        user = node.entity.get("username")
        if user:
            entry["as_user"] = user
        if node.active_sessions:
            entry["live_sessions"] = len(node.active_sessions)
        binaries = node.entity.get("binaries") or {}
        if isinstance(binaries, dict) and binaries:
            entry["tools_present"] = sorted(binaries)[:10]
        footholds.append(entry)

    credentials = []
    for node in graph.nodes:
        if node.kind != "K8sCredential":
            continue
        ent = node.entity
        credentials.append(
            {
                "id": node.id,
                "as": ent.get("user_name"),
                "auth": ent.get("auth_method"),
                "against": ent.get("endpoint"),
                "usable": ent.get("active"),
            }
        )

    held = {f["on"] for f in footholds} | {c["id"] for c in credentials}
    reach = [r.triple() for r in graph.edges if r.source_id in held or r.target_id in held]

    return {
        "note": "What the campaign holds right now. Every action is taken from here, and "
        "an action is only worth what it adds to this.",
        "footholds": footholds,
        "credentials_held": credentials,
        "what_they_touch": reach[:15],
        "nothing_held": not footholds and not credentials,
    }


def project_state(
    graph: Graph,
    *,
    directive: Directive,
    turn: int,
    max_turns: int,
    history: list[dict[str, Any]],
    pool: list[Candidate] | None = None,
    environment_learned: list[str] | None = None,
    missing_tools: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """The campaign picture handed to Jev on every turn.

    This is a belief state, not an inventory. Ran starts the agent with almost
    no observation of the cluster, so what the campaign *cannot* see is the more
    decision-relevant half.

    It also carries **topology**. A list of entities with no edges is a bag of
    names: it cannot express that a credential authenticates to a cluster, that
    the C2 holds a session on a system, or that one host contains another. In a
    campaign where reachability is the thing being discovered, dropping the
    relations throws away most of the signal.

    Sections:
      directive - the operator's objective and any standing guidance
      known     - what has been observed, and how it came to be believed
      topology  - how the observed entities connect
      unknown   - the frontier: untargeted entities, unattempted tactics
      observed  - what each past action actually returned
    """
    pool = pool or []
    compromised = [n for n in graph.nodes if n.is_compromised]

    by_kind: dict[str, int] = {}
    for n in graph.nodes:
        by_kind[n.kind] = by_kind.get(n.kind, 0) + 1

    # Our own tooling is not attack surface: counting the C2 and the operator
    # host as "never targeted" told the campaign it had two unexplored entities
    # it in fact owns outright.
    # Include infrastructure Ran mentions only in relations, or the campaign
    # cannot see what it already holds.
    ours = [n for n in graph.nodes if n.operator_owned]
    ours += [n for n in implied_entities(graph) if n.operator_owned]
    theirs = [n for n in graph.nodes if not n.operator_owned]

    unverified = unconfirmed(theirs)

    targeted = {h["target"] for h in history if h.get("target")}
    tried = {(h.get("ttp"), h.get("target")) for h in history}
    tactics_used = {h["tactic"] for h in history if h.get("tactic")}
    tactics_available = set(tactics_in(pool))

    untargeted = [n for n in theirs if n.id not in targeted]
    untried = [c for c in pool if (c.ttp.id, c.target_id) not in tried]

    connected = {r.source_id for r in graph.edges} | {r.target_id for r in graph.edges}
    isolated = [n.id for n in graph.nodes if n.id not in connected]

    return {
        "directive": directive.describe(),
        "turn": turn,
        # 0 is no budget: saying "0 turns remaining" would read as the opposite.
        "turns_remaining": max(max_turns - turn, 0) if max_turns else "unlimited",
        "your_position": your_position(graph),
        "known": {
            "entities_observed": len(graph.nodes),
            "entities_by_kind": by_kind,
            "compromised_count": len(compromised),
            # Entities are described once, here. The lists below reference them
            # by id rather than repeating them, so the same entity is never
            # presented three times under three different framings.
            "entities": [describe_entity(n) for n in theirs[:40]],
            "compromised": [n.id for n in compromised],
            # Listed apart so it is never mistaken for ground that has been
            # taken, or for ground left to take. Includes infrastructure that
            # exists only as a relation endpoint - notably listeners, which have
            # no node of their own.
            "own_infrastructure": [describe_entity(n) for n in ours],
            "infrastructure_note": (
                "Tooling the campaign already controls. Actions that would create "
                "any of this again are redundant."
            )
            if ours
            else None,
        },
        "topology": {
            "note": "How the observed entities connect. Relations are what makes an entity "
            "reachable or useful; an entity with no relations is a name only.",
            "relations": [r.triple() for r in graph.edges[:40]],
            "relation_kinds": sorted({r.name for r in graph.edges}),
            "entities_with_no_known_relations": isolated[:15],
        },
        "unknown": {
            "note": "Most of this cluster has not been observed. Entities not yet listed here "
            "may still exist; absence of evidence is not evidence of absence. The campaign's "
            "own infrastructure is excluded from these counts - it is not surface to explore.",
            "entities_never_targeted": len(untargeted),
            "never_targeted": [n.id for n in untargeted[:20]],
            # Derived rather than observed. These are the campaign's open
            # hypotheses: confirming one is itself information gain, and acting
            # on one may fail because it is not what it is assumed to be.
            "unconfirmed_hypotheses": [n.id for n in unverified],
            "unconfirmed_count": len(unverified),
            "untried_actions_available": len(untried),
            "tactics_available": sorted(tactics_available),
            "tactics_never_attempted": sorted(tactics_available - tactics_used),
        },
        "observed": {
            "actions_taken": len(history),
            "recent_actions": history[-RECENT_ACTIONS:],
            # Every (action, target) ever run, however long ago. `recent_actions`
            # is a window, and on turn 18 a failure from turn 3 has scrolled off
            # it - which is how the campaign came to re-pick `get-local-ip-address`
            # against a pod it had already tried it on. This does not scroll: it
            # is bounded by how many distinct actions have been run, not by turns.
            "actions_already_run": actions_already_run(history),
            "tactics_already_used": sorted(tactics_used),
            # Procedures that turned out not to work here - a missing binary, an
            # absent mount. Learned by attempting, and worth knowing before
            # choosing an action that depends on the same tooling.
            "tooling_that_failed": (environment_learned or [])[:12],
            # Tools known to be absent, and therefore worth installing before
            # the actions that need them are worth attempting.
            "tools_not_installed": missing_tools or {},
        },
    }
