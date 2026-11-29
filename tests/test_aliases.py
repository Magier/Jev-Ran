"""Ran renames an entity once it knows what it is.

A shell that connects before anything is known is `system/agent-worker-4vnbf`;
once the container is identified the same entity becomes
`ns/agent-system/pod/agent-worker-4vnbf`. Everything the harness knows is keyed
on the target id, so without following the rename all of it is orphaned:
`get-local-ip-address` failed against the pod on turn 3, the entity was
promoted, and the action was offered again as if it had never been tried.
"""

from __future__ import annotations

from jev_ran.brain.aliases import EntityAliases, merged_pair, read_table
from jev_ran.brain.capabilities import CapabilityMemory
from jev_ran.brain.memory import FailureMemory, ProcedureMemory

OLD = "system/agent-worker-4vnbf"
NEW = "ns/agent-system/pod/agent-worker-4vnbf"


def test_a_rename_is_followed_through_a_chain():
    a = EntityAliases()
    assert a.learn({"a": "b"}) == [("a", "b")]
    # b is later folded into c, which makes a a c as well.
    assert a.learn({"b": "c"}) == [("b", "c")]
    assert a.resolve("a") == "c"
    assert a.resolve("untouched") == "untouched"


def test_learning_the_same_table_twice_reports_nothing_new():
    a = EntityAliases()
    assert a.learn({OLD: NEW})
    assert a.learn({OLD: NEW}) == []


def test_nonsense_mappings_are_ignored():
    a = EntityAliases()
    assert a.learn({"x": "x", "": "y", "z": ""}) == []
    assert a.direct == {}


def test_a_cycle_does_not_hang():
    """It would mean Ran contradicted itself, but it must not spin."""
    a = EntityAliases()
    a.learn({"a": "b"})
    a.learn({"b": "a"})
    assert a.resolve("a") in {"a", "b"}


def test_the_table_is_read_from_either_spelling_and_absence_is_not_an_error():
    assert read_table({"entityAliases": {OLD: NEW}}) == {OLD: NEW}
    assert read_table({"entity_aliases": {OLD: NEW}}) == {OLD: NEW}
    # A Ran that does not publish it. The harness simply cannot follow renames.
    assert read_table({"entities": {}, "relations": []}) == {}
    assert read_table(None) == {}


def test_the_merge_event_is_read_whatever_envelope_it_arrives_in():
    assert merged_pair({"data": {"from": OLD, "into": NEW}}) == (OLD, NEW)
    assert merged_pair({"from": OLD, "into": NEW}) == (OLD, NEW)
    assert merged_pair({"data": {"stale": OLD, "canonical": NEW}}) == (OLD, NEW)
    assert merged_pair({"data": {"from": OLD}}) is None
    assert merged_pair("nonsense") is None


# --- the memories carry across ----------------------------------------------


def test_failures_and_blocks_follow_the_entity():
    m = FailureMemory()
    m.record(
        "get-local-ip-address",
        OLD,
        {},
        turn=3,
        http_status=0,
        error="ip not found",
        procedure_id="ip",
    )
    m.record_blocked("read-sa-token", OLD, ["prerequisites not satisfied"])
    m.record("other", "node/node-01", {}, turn=4, http_status=0, error="x", procedure_id="p")

    assert m.migrate_target(OLD, NEW) == 2
    assert m.for_pair("get-local-ip-address", NEW, "ip")
    assert m.for_pair("get-local-ip-address", OLD, "ip") == []
    assert m.times_blocked("read-sa-token", NEW) == 1
    # An unrelated target is untouched.
    assert m.for_pair("other", "node/node-01", "p")


def test_two_strikes_still_count_when_they_span_a_rename():
    """One block under the old id and one under the new must still trip it."""
    m = FailureMemory()
    m.record_blocked("read-sa-token", OLD, ["prerequisites not satisfied"])
    m.migrate_target(OLD, NEW)
    m.record_blocked("read-sa-token", NEW, ["prerequisites not satisfied"])
    assert m.give_up_reason("read-sa-token", NEW, []) is not None


def test_dead_procedures_and_missing_binaries_follow_the_entity():
    p = ProcedureMemory()
    p.record("get-local-ip-address", OLD, "ip", "binary 'ip' was not found")
    assert p.migrate_target(OLD, NEW) == 1
    assert p.untried("get-local-ip-address", NEW, ["ip", "hostname"]) == ["hostname"]

    c = CapabilityMemory()
    c.record_missing(OLD, "nmap", "not found")
    assert c.migrate_target(OLD, NEW) == 1
    assert "nmap" in c.missing[NEW]
    assert OLD not in c.missing
    assert c.migrate_target("never/seen", NEW) == 0


def test_merging_into_a_target_that_already_has_memory_keeps_both():
    m = FailureMemory()
    m.record("act", OLD, {"a": "1"}, turn=1, http_status=400, error="e", procedure_id="p")
    m.record("act", NEW, {"a": "2"}, turn=2, http_status=400, error="e", procedure_id="p")
    m.migrate_target(OLD, NEW)
    assert len(m.for_pair("act", NEW, "p")) == 2


# --- the loop does it before deciding ---------------------------------------


def test_the_loop_follows_renames_before_it_decides():
    import inspect

    from jev_ran.loop import CampaignRunner

    turn = inspect.getsource(CampaignRunner._turn)
    assert turn.index("self._follow_renames(graph)") < turn.index("J.STATE_PROJECTED")

    src = inspect.getsource(CampaignRunner._follow_renames)
    for memory in ("self.failures", "self.procedures", "self.capabilities"):
        assert f"{memory}.migrate_target(stale, canonical)" in src
    assert 'h["target"] = canonical' in src, "the history roll-up is keyed on it too"
    # Both sources: the table on campaign-state, and the event on the feed.
    assert "read_table(" in src
    assert "self.watcher.take_merges()" in src


def test_the_watcher_reports_a_merge_without_invalidating_the_state():
    """A rename does not make what we believe untrue, so it is not a re-read."""
    from jev_ran.ran.events import RanEvent, RanEventStream
    from jev_ran.ran.watcher import CampaignWatcher, describe

    w = CampaignWatcher(RanEventStream())
    evt = RanEvent(event="entity-merged", data={"data": {"from": OLD, "into": NEW}})
    w.observe(evt)
    assert w.take_merges() == [(OLD, NEW)]
    assert w.take_changes() == []
    assert describe(evt) == f"entity-merged: {OLD} -> {NEW}"
    assert w.take_merges() == [], "reporting clears"
