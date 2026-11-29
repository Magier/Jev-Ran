"""Missing tools, and the actions that would supply them.

An action can fail simply because its tool is not installed - `nmap-host-scan`
against a host without nmap. Excluding it afterwards stops the repetition, but
on its own it leaves the campaign wandering: the obvious follow-up is to install
nmap and scan, and nothing was pointing at that.

The connection is entirely declared by Ran, so none of this parses error text:

    nmap-host-scan   requires: {"sys.has-binary": "nmap"}
    install-package  effects:  ["sys.has-binary(${PKG})"]   params: ["PKG"]

So a failure tells us which capability is absent (from the *requirement*, not
the message), and the armory tells us which actions would provide it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..ran.models import TTP, Graph


def binary_presence(entity: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Split Ran's binary map into what is there and what is known not to be.

    Ran states the three cases explicitly:

        {"bash": {"status": "present", "path": "/bin/bash"},
         "apk":  {"status": "absent"},
         "nmap": {"status": "unknown"}}

    Older builds encoded the same three in the value alone - a path for present,
    `""` for absent, `null` for never looked - which read as "these are the
    binaries you have" and was wrong about the one that mattered. Both shapes
    are accepted so a campaign against either server behaves the same.

    Unknown stays unreported either way: never having looked is not evidence.
    """
    binaries = entity.get("binaries")
    if not isinstance(binaries, dict):
        return [], []
    present: list[str] = []
    absent: list[str] = []
    for name, value in binaries.items():
        if isinstance(value, dict):
            status = str(value.get("status", "")).lower()
            if status == "present":
                present.append(name)
            elif status == "absent":
                absent.append(name)
        elif isinstance(value, str):
            (present if value else absent).append(name)
    return sorted(present), sorted(absent)


# The package managers a procedure might run. Bounded and small - unlike the
# set of package *names*, which is distro-specific world knowledge and belongs
# nowhere in this codebase.
PACKAGE_MANAGERS: tuple[str, ...] = ("apt-get", "apt", "apk", "dnf", "yum", "pacman", "zypper")

# Support levels, from Ran's published vocabulary. `parsed` means Ran has an
# output parser for the effect: running the action is supposed to *produce*
# something. An action whose every declared effect is parsed, which exits 0 and
# writes nothing, did not do what it claimed - the CVE token extraction returned
# `success: true, exit_code: 0, facts_written: 0, results: []` and the campaign
# read it as a win.
PRODUCES_FACTS: frozenset[str] = frozenset({"parsed"})


def effect_kinds(vocabulary: dict[str, Any]) -> dict[str, str]:
    """effect kind -> support level, from `GET /api/armory/vocabulary`."""
    entries = vocabulary.get("effects")
    if not isinstance(entries, list):
        return {}
    return {
        str(e.get("kind") or e.get("name") or ""): str(e.get("support") or "")
        for e in entries
        if isinstance(e, dict)
    }


def should_produce_facts(ttp: TTP, kinds: dict[str, str]) -> bool:
    """Would this action, done properly, leave something behind in the campaign?

    True only when every declared effect is one Ran parses. An action mixing a
    parsed effect with a structural or event one can legitimately write nothing
    through the parser, so it is not judged this way.
    """
    declared = [str(e).split("(")[0].strip() for e in (ttp.effects or []) if str(e).strip()]
    if not declared or not kinds:
        return False
    return all(kinds.get(kind) in PRODUCES_FACTS for kind in declared)


def package_manager(entity: dict[str, Any]) -> str | None:
    """Which package manager this target actually has, per Ran's own probe."""
    present, _ = binary_presence(entity)
    return next((m for m in PACKAGE_MANAGERS if m in present), None)


# `sys.has-binary(${PKG})`, `sys.hasBinary`, ...
PROVIDES = re.compile(r"sys\.has[_-]?binary", re.IGNORECASE)


def required_binary(ttp: TTP) -> str | None:
    """The binary this action declares it needs at the action level, if any.

    Exactly one of the armory's 87 TTPs uses `requires: {sys.has-binary: ...}`.
    The dependency is really declared per procedure, as `tool:` - see
    `procedure_tools`.
    """
    value = (ttp.requires or {}).get("sys.has-binary")
    return str(value) if value else None


def procedure_tools(ttp: TTP) -> dict[str, str]:
    """procedure id -> the binary it runs, as the armory declares it.

    17 TTPs name a tool this way - `redis-cli`, `nmap`, `ip`, `wget`, `curl` -
    against the one that declares it as a requirement. Reading only the
    requirement meant a procedure failing for want of `redis-cli` recorded
    nothing, so nothing ever proposed installing it.
    """
    out = {p.id: str(p.tool) for p in ttp.procedures if p.tool}
    binary = required_binary(ttp)
    if binary:
        # An action-level requirement applies to every procedure.
        for proc in ttp.procedures:
            out.setdefault(proc.id, binary)
    return out


def provides_binary(ttp: TTP) -> bool:
    """Whether running this action would install a binary."""
    return any(PROVIDES.search(str(effect)) for effect in (ttp.effects or []))


def provided_binary(ttp: TTP) -> str | None:
    """The concrete binary this action installs, when the effect names one.

    `install-package` declares `sys.has-binary(${PKG})` - what it provides
    depends on the argument. `drop-ranplant-binary` declares
    `sys.has-binary(ranplant, /tmp/ranplant)` - it provides exactly one thing,
    and it is knowable before running it.
    """
    for effect in ttp.effects or []:
        found = re.search(r"sys\.has[_-]?binary\(\s*([\w.+-]+)", str(effect), re.IGNORECASE)
        if found:
            return found.group(1)
    return None


def binary_param(ttp: TTP) -> str | None:
    """The parameter naming what gets installed, so it can be suggested.

    Read off the effect expression (`sys.has-binary(${PKG})`) rather than
    guessed from parameter names.
    """
    for effect in ttp.effects or []:
        found = re.search(r"sys\.has[_-]?binary\(\$\{(\w+)\}\)", str(effect), re.IGNORECASE)
        if found:
            name = found.group(1)
            if any(p.name == name for p in ttp.params):
                return name
    # Effect declares no placeholder; fall back to a single obvious parameter.
    candidates = [p.name for p in ttp.params if p.name.upper() in ("PKG", "PACKAGE", "BINARY")]
    return candidates[0] if len(candidates) == 1 else None


@dataclass
class CapabilityMemory:
    """Which binaries are known to be absent, per target."""

    # target_id -> {binary: why}
    missing: dict[str, dict[str, str]] = field(default_factory=dict)
    # target_id -> binaries Ran reports present. A failure must not be allowed
    # to contradict a probe: a `cat`-based procedure failing because the file
    # was not there recorded `cat` as missing, and the campaign then spent six
    # turns asking a model which package provides `cat` and installing
    # coreutils.
    present: dict[str, set[str]] = field(default_factory=dict)
    # target_id -> binaries Ran had already probed when the campaign started.
    # Kept apart from what this campaign learned by acting: on turn one, before
    # anything had happened, "learned" listed twelve of Ran's probe results.
    probed: dict[str, set[str]] = field(default_factory=dict)
    # target_id -> binaries that were absent and have since been supplied.
    # Remembered because the failures they caused have to be forgiven, and
    # "never missing" and "missing, then installed" need telling apart.
    provided: dict[str, set[str]] = field(default_factory=dict)

    def record_missing(self, target_id: str, binary: str, why: str = "") -> bool:
        """Remember a binary Ran probed for and did not find.

        Only Ran's probe writes here. The harness used to infer absence from a
        failed procedure, and that inference was wrong in the way that matters:
        `escape-container-via-nsenter` failed 28 times with `nsenter:
        reassociate to namespace 'ns/uts' failed: Operation not permitted` -
        which means nsenter *ran*, and the kernel refused the syscall because
        the container has no such capability. The harness read it as "nsenter is
        missing", made it the most-blocking tool on the target, and installed
        util-linux 54 times to fix a permission it cannot install.

        Ran is careful about this distinction and says `unknown` - "required
        tool has not been observed" - where it has not probed. Manufacturing
        `absent` out of a failure threw that care away. What a failure does
        establish is that the procedure did not work here, and `ProcedureMemory`
        already records exactly that.
        """
        if binary in self.present.get(target_id, set()):
            return False
        self.missing.setdefault(target_id, {})[binary] = why[:200] or "Ran did not find it"
        self.probed.setdefault(target_id, set()).add(binary)
        return True

    def migrate_target(self, old: str, new: str) -> int:
        self.present.setdefault(new, set()).update(self.present.pop(old, set()))
        self.probed.setdefault(new, set()).update(self.probed.pop(old, set()))
        self.provided.setdefault(new, set()).update(self.provided.pop(old, set()))
        absent = self.missing.pop(old, None)
        if not absent:
            return 0
        self.missing.setdefault(new, {}).update(absent)
        return len(absent)

    def clear(self, target_id: str, binary: str) -> bool:
        """Called once something has provided it; the blocked actions return.

        Returns whether this actually resolved a known absence, which is the
        signal to forgive the failures it caused.
        """
        if self.missing.get(target_id, {}).pop(binary, None) is None:
            return False
        self.provided.setdefault(target_id, set()).add(binary)
        return True

    def was_provided(self, target_id: str, binary: str) -> bool:
        """Was this binary absent here, and has something since supplied it?"""
        return binary in self.provided.get(target_id, set())

    def is_missing(self, target_id: str, binary: str) -> bool:
        return binary in self.missing.get(target_id, {})

    def missing_on(self, target_id: str) -> dict[str, str]:
        return dict(self.missing.get(target_id, {}))

    def learn_from_ran(self, graph: Graph) -> int:
        """Take Ran's own probe results rather than waiting to fail.

        Ran records a binary it looked for and did not find as `""`, distinct
        from one it never looked for (`null`). That is the same fact this memory
        otherwise learns the expensive way - by choosing an action, sending it,
        and reading the failure - so there is no reason to wait for it.
        """
        learned = 0
        for node in graph.nodes:
            here, absent = binary_presence(node.entity or {})
            # Recorded first, so a probe can override a guess made earlier.
            if here:
                self.present.setdefault(node.id, set()).update(here)
                for binary in here:
                    self.missing.get(node.id, {}).pop(binary, None)
            for binary in absent:
                if not self.is_missing(node.id, binary):
                    learned += 1
                self.record_missing(node.id, binary, "Ran probed for it and did not find it")
        return learned

    def blocked_by_missing(self, ttp: TTP, target_id: str) -> str | None:
        """The absent binary that makes this action pointless to try, if any.

        An action is only blocked when *every* procedure's tool is missing: one
        offering `curl` and `wget` is fine as long as either exists. With no
        tools declared anywhere, nothing is claimed.
        """
        binary = required_binary(ttp)
        if binary and self.is_missing(target_id, binary):
            return binary
        tools = procedure_tools(ttp)
        if not tools:
            return None
        absent = [t for t in tools.values() if self.is_missing(target_id, t)]
        return absent[0] if len(absent) == len(tools) else None

    def would_unblock(self, target_id: str, pool: list[TTP]) -> dict[str, list[str]]:
        """binary -> actions on this target that are actually blocked without it.

        Naming a binary is not the same as being blocked by it. `install-package`
        offers an `apt` procedure and an `apk` one; on a Debian target `apk` is
        absent and the action runs perfectly well. Counting it as "blocking
        install-package" is how the campaign came to install `busybox` on a
        Debian box in order to obtain Alpine's package manager.

        So only an action every procedure of which is unavailable counts - which
        is Ran's own rule: "an action remains runnable while any alternative
        procedure is present or has unknown availability".
        """
        wanted = self.missing_on(target_id)
        out: dict[str, list[str]] = {b: [] for b in wanted}
        for ttp in pool:
            blocking = self.blocked_by_missing(ttp, target_id)
            if not blocking:
                continue
            for binary in {*procedure_tools(ttp).values(), required_binary(ttp) or ""}:
                if binary in out and ttp.id not in out[binary]:
                    out[binary].append(ttp.id)
        return out

    def summary(self) -> dict[str, Any]:
        return {target: sorted(binaries) for target, binaries in self.missing.items() if binaries}
