"""Which target a software-specific action may be aimed at, by name.

A deliberate stopgap, and a crude one. `exploit-redis-cve-2022-0543` declares

    requires: {"pkg:generic/redis": ["*"]}

and Ran cannot yet evaluate that: nothing records what software a workload runs,
so the precondition is unverifiable and every reachable system looks eligible.
Across the archive that exploit was fired at 54 distinct targets for 14 successes
and 119 failures, and the last campaign spent eight consecutive turns probing
port 6379 across the whole namespace.

So until a software fact exists, the package name is compared against the
target's name. `pkg:generic/redis` may only be aimed at something with `redis`
in its name.

This is a name match and it is wrong in both directions: a Redis running as
`cache-01` is missed, and anything called `redis-backup` is eligible. It is
better than firing at everything, and it is one file so it can be deleted whole
once `requires` can be evaluated against an observed fact.

Versions are ignored. The value (`["*"]`, `["<1.11.5"]`) is not read at all.
"""

from __future__ import annotations

from ..ran.models import TTP, Node

# The precondition prefix Ran uses for a package requirement. Everything after
# it is the package name, per the package-url spec: `pkg:generic/redis`,
# `pkg:golang/k8s.io/ingress-nginx`.
PKG = "pkg:"


def required_packages(ttp: TTP) -> list[str]:
    """Package names this action's preconditions name, ignoring versions."""
    out: list[str] = []
    for key in ttp.requires or {}:
        text = str(key)
        if not text.startswith(PKG):
            continue
        # `pkg:generic/redis` -> `redis`; `pkg:golang/k8s.io/ingress-nginx` ->
        # `ingress-nginx`. The last path segment is the package's own name.
        name = text.split("/")[-1].strip()
        if name:
            out.append(name)
    return out


def wrong_software(ttp: TTP, target: Node | None) -> str | None:
    """Why this action must not be aimed here, or None if it may be.

    Absent a target, or a target with no name to compare, nothing is claimed -
    a missing name is not evidence against the action.
    """
    wanted = required_packages(ttp)
    if not wanted:
        return None
    name = (getattr(target, "name", "") or getattr(target, "id", "") or "").lower()
    if not name:
        return None
    missing = [p for p in wanted if p.lower() not in name]
    if not missing:
        return None
    return f"needs {', '.join(missing)}, and nothing in this target's name says it runs it"
