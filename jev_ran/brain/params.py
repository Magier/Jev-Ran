"""Routing a TTP's parameters to whoever should actually decide them.

The rule is **who owns the decision**, not who finds it easiest to produce a
string. Measured across the 202 parameters of the 67 enabled TTPs in the armory:

    32 (16%)  pure placeholder default (${TARGET} x17, ${NS} x24, ${RANDOM})
    65 (32%)  entity-typed (K8sAuth x35, Namespace x20, Pod, Listener, Role...)
    28 (14%)  boolean
     2 ( 1%)  enumerated via `options`
    60 (30%)  free string carrying a usable default
    15 ( 7%)  free string with no default

So 63% of parameters should never reach a language model, and once defaults are
taken where nothing hinges on them the genuine residual is about 7%.

  RAN      Placeholders reference campaign state Ran owns - `${TARGET}` is
           literally the targetId already in the request. There is no decision
           here, so a model can only introduce error. These are omitted from
           `args` entirely and left for Ran to ground.

  JEV      A finite option set is Jev's exact shape. Entity references and
           enumerations are `Choice`; a boolean is a `Noul`, which is the
           primitive it already speaks. This is the largest decision-bearing
           group and it was previously being handed to an LLM purely because
           Ran leaves `options` empty.

  DEFAULT  A free string with a sensible default and no bearing on the outcome
           (`PORT=1337`, `PROTOCOL=tcp`) needs nobody's opinion.

  LLM      Only genuinely open values - a command line, an image reference, a
           CIDR that cannot be derived. Last resort, and narrow.

The LLM must never be the fallback for "Ran did not say". That is what produced
literal `${NS}` and `${LISTENER}` in execute calls and a fifth of all executions
rejected with HTTP 400.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..ran.models import TTP, Graph, TTPParam

PLACEHOLDER = re.compile(r"\$\{[^}]+\}")

# Parameter types that name a campaign entity. Ran knows the candidate set for
# each of these, even where it does not currently publish it as `options`.
ENTITY_TYPES = {
    "K8sAuth": ("K8sCredential", "ServiceAccount"),
    "Namespace": ("Namespace",),
    "Pod": ("Pod",),
    "ServiceAccount": ("ServiceAccount",),
    "Role": ("Role", "ClusterRole"),
    "Listener": ("Listener",),
    "Redirector": ("Redirector",),
}

TRUE_VALUES = {"true", "1", "yes", "on"}


@dataclass
class ParamPlan:
    """How each parameter of one action will be filled."""

    ran: list[TTPParam] = field(default_factory=list)
    entity: list[tuple[TTPParam, list[str]]] = field(default_factory=list)
    boolean: list[TTPParam] = field(default_factory=list)
    enumerated: list[TTPParam] = field(default_factory=list)
    default: list[TTPParam] = field(default_factory=list)
    open_ended: list[TTPParam] = field(default_factory=list)
    unsatisfiable: list[tuple[TTPParam, str]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "ran_grounds": [p.name for p in self.ran],
            "jev_entity_choice": {p.name: len(c) for p, c in self.entity},
            "jev_boolean": [p.name for p in self.boolean],
            "jev_enumerated": [p.name for p in self.enumerated],
            "armory_default": [p.name for p in self.default],
            "delegate_open": [p.name for p in self.open_ended],
            "unsatisfiable": {p.name: why for p, why in self.unsatisfiable},
        }

    @property
    def blocked(self) -> bool:
        return bool(self.unsatisfiable)


def is_placeholder_default(param: TTPParam) -> bool:
    """A default that is nothing but campaign-state references."""
    return bool(param.default) and bool(PLACEHOLDER.search(param.default))


def entity_candidates(param: TTPParam, graph: Graph) -> list[str]:
    """Entity ids from the campaign graph that could satisfy this parameter."""
    kinds = ENTITY_TYPES.get(param.type, ())
    if not kinds:
        return []
    return [n.id for n in graph.nodes if n.kind in kinds]


def plan_params(ttp: TTP, graph: Graph, *, auth_identities: list[str] | None = None) -> ParamPlan:
    """Decide, per parameter, who fills it.

    `auth_identities` comes from /api/eligible-auth-identities, which is
    authoritative for K8S_AUTH and narrower than anything derivable from the
    graph, so it wins where available.
    """
    plan = ParamPlan()
    for p in ttp.params:
        if p.type in ENTITY_TYPES:
            candidates = (
                auth_identities
                if p.type == "K8sAuth" and auth_identities is not None
                else entity_candidates(p, graph)
            )
            if len(candidates) > 1 or len(candidates) == 1:
                plan.entity.append((p, candidates))
            elif is_placeholder_default(p):
                # e.g. ListenerID defaulting to ${TARGET}: Ran resolves it.
                plan.ran.append(p)
            elif p.required:
                plan.unsatisfiable.append(
                    (p, f"no {p.type} exists in the campaign to satisfy this parameter")
                )
            continue

        if is_placeholder_default(p):
            plan.ran.append(p)
        elif p.type == "bool":
            plan.boolean.append(p)
        elif p.options:
            plan.enumerated.append(p)
        elif p.default:
            plan.default.append(p)
        elif p.required:
            plan.open_ended.append(p)
        else:
            plan.default.append(p)
    return plan


def coerce_bool(value: bool) -> str:
    return "true" if value else "false"


def parse_bool(text: str) -> bool:
    return str(text).strip().lower() in TRUE_VALUES
