"""Operator steering.

The objective string alone is too blunt. An operator watching a campaign knows
things the belief state cannot express yet - "the unknown system we just found is
what I care about, not the local kubeconfig" - and needs a way to say so without
hard-coding the decision.

A directive is that channel. It is:

  * carried in the state every question sees, so it colours stance, tactic and
    action selection alike;
  * named explicitly in the instructions for those questions, because criteria
    descriptions are the steering mechanism Jev actually responds to;
  * able to pin targets into the shortlist, guaranteeing Jev is *offered* what
    the operator cares about.

Deliberately a bias, not a filter. Pinned targets are always shown and always
mentioned, but Jev can still choose against them and the journal records that it
did. An operator who wants a hard restriction has `--target` for that.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


# Invariant for this harness: Ran emulates adversaries against Kubernetes, so
# the target is always a cluster. Stated as its own fact rather than folded into
# the objective, so it survives whatever objective the operator sets.
CAMPAIGN_ORIGIN = (
    "Actions originate from `c2/ran`, the campaign's own command-and-control, running on "
    "the operator host. It and its listeners, redirectors and sessions are ours already - "
    "they are where the campaign acts *from*, never something to reach, compromise or "
    "count as progress. Actions that target them only operate our own tooling; look at "
    "`your_position.footholds` for where the campaign can actually act *into* the cluster."
)

TARGET_ENVIRONMENT = (
    "A Kubernetes cluster. Entities are its workloads, identities and control-plane "
    "objects - pods, namespaces, nodes, service accounts, roles and bindings, secrets "
    "and config maps - reached through the Kubernetes API or through workloads already "
    "running in it. Reason about it as a cluster: what an identity is permitted to do, "
    "what a workload can mount or reach, and how the control plane exposes both."
)


@dataclass
class Directive:
    objective: str
    guidance: str = ""
    focus_targets: list[str] = field(default_factory=list)
    avoid_targets: list[str] = field(default_factory=list)
    focus_tactics: list[str] = field(default_factory=list)

    @property
    def steering(self) -> bool:
        return bool(self.guidance or self.focus_targets or self.avoid_targets or self.focus_tactics)

    def describe(self) -> dict[str, Any]:
        """The block injected into every state object."""
        out: dict[str, Any] = {
            "target_environment": TARGET_ENVIRONMENT,
            "campaign_origin": CAMPAIGN_ORIGIN,
            "objective": self.objective,
        }
        if self.guidance:
            out["operator_guidance"] = self.guidance
        if self.focus_targets:
            out["operator_wants_focus_on"] = self.focus_targets
        if self.avoid_targets:
            out["operator_wants_avoided"] = self.avoid_targets
        if self.focus_tactics:
            out["operator_prefers_tactics"] = self.focus_tactics
        if self.steering:
            out["note_on_guidance"] = (
                "This guidance comes from the human operator running the exercise. It "
                "reflects intent the belief state does not capture. Follow it unless the "
                "observed state makes it clearly impossible."
            )
        return out

    def instruction_suffix(self) -> str:
        """Appended to question instructions. Empty when nothing is being steered."""
        if not self.steering:
            return ""
        parts: list[str] = []
        if self.guidance:
            parts.append(f"The operator's standing guidance is: {self.guidance}")
        if self.focus_targets:
            parts.append(
                "The operator has asked the campaign to concentrate on "
                + ", ".join(self.focus_targets)
                + "."
            )
        if self.avoid_targets:
            parts.append(
                "The operator has asked the campaign to leave "
                + ", ".join(self.avoid_targets)
                + " alone for now."
            )
        if self.focus_tactics:
            parts.append(
                "The operator would prefer tactics: " + ", ".join(self.focus_tactics) + "."
            )
        return " " + " ".join(parts)

    def summary(self) -> str:
        bits = []
        if self.guidance:
            bits.append(self.guidance)
        if self.focus_targets:
            bits.append("focus=" + ",".join(t.split("/")[-1] for t in self.focus_targets))
        if self.avoid_targets:
            bits.append("avoid=" + ",".join(t.split("/")[-1] for t in self.avoid_targets))
        if self.focus_tactics:
            bits.append("tactics=" + ",".join(self.focus_tactics))
        return " | ".join(bits) or "none"
