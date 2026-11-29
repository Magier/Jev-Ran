"""Which actions take something away, and which of those take *our* access away.

A stopgap. Ran does not publish this: `c2.port-forward` and
`c2.stop-port-forward` are both `support: event`, and the only difference it
states is prose in `processing` ("redirector-started event" against
"redirector-stopped event"). So the harness cannot tell building from
demolishing, and on turn 72 of run `20260930T091752` it did not: Jev was
near-indifferent (decisiveness 0.13), the tie went to the delegate, and the
delegate chose `stop-redirector` - "tearing down our own redirector is safe
housekeeping and reduces footprint". That redirector carried every command the
campaign was sending.

Two deliberate choices here.

*Keyed on Ran's declarations, not on names.* The registry maps effect **kinds**
and MITRE **technique** names, both of which are controlled vocabularies Ran
publishes. Matching a `stop-` prefix on an action id would catch these three and
break the first time something is renamed.

*Techniques are the fallback, not the primary.* An effect says what happens; a
technique says what it is called. `kill-session` declares no effects at all, so
for actions like it the technique is all there is.

Delete this module when Ran marks removal on the effect itself. Until then, a
new teardown action is invisible to it until someone adds the kind - which is
the honest weakness of a registry, and the reason it is one file with one list
rather than rules spread through the loop.
"""

from __future__ import annotations

from ..ran.models import TTP

# Effect kinds that remove something that existed. Kind only - the argument
# expression is stripped, as `should_produce_facts` does.
DESTRUCTIVE_EFFECTS: frozenset[str] = frozenset(
    {
        "c2.stop-listener",
        "c2.stop-port-forward",
        "delete k8s.Pod",
        "delete k8s.ServiceAccount",
        "delete k8s.deployment",
    }
)

# MITRE techniques whose whole meaning is removal, for actions declaring no
# effects. `kill-session` is the reason this exists.
DESTRUCTIVE_TECHNIQUES: frozenset[str] = frozenset(
    {
        "Indicator Removal",
        "Service Stop",
        "Account Access Removal",
    }
)

# Effect kinds that establish the campaign's own route into the cluster. An
# action that removes one of these is cutting the branch we are sitting on,
# which is a different thing from destroying something on a target.
OUR_ACCESS: frozenset[str] = frozenset({"c2.stop-listener", "c2.stop-port-forward"})


def _kinds(ttp: TTP) -> set[str]:
    return {str(e).split("(")[0].strip() for e in (ttp.effects or []) if str(e).strip()}


def destroys(ttp: TTP) -> bool:
    """Does this action remove something that currently exists?"""
    if _kinds(ttp) & DESTRUCTIVE_EFFECTS:
        return True
    return bool(set(ttp.techniques or []) & DESTRUCTIVE_TECHNIQUES)


def cuts_our_access(ttp: TTP) -> bool:
    """Would this remove part of the path our own commands travel?

    Separate from `destroys`: deleting a pod is destructive and may be exactly
    what the campaign wants. Stopping our own redirector is never something it
    wants, because every later action depends on it.

    An action with no declared effects is judged by its technique alone, which
    cannot say *whose* infrastructure it removes - so `kill-session` lands here
    too. That is the right way round: a session is our access by definition.
    """
    if _kinds(ttp) & OUR_ACCESS:
        return True
    return not ttp.effects and bool(set(ttp.techniques or []) & DESTRUCTIVE_TECHNIQUES)
