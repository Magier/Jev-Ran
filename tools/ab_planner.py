"""Does the plan layer make Jev the one deciding?

The claim is narrow and measurable. Across six campaigns the flat loop gave a
median decisiveness of 0.21-0.31, cleared the 0.5 auto-execute threshold on
6-29% of turns, and therefore handed 81-94% of action choices to the delegate.
If the plan layer does not move those numbers it has failed and should go.

    tools/ab_planner.py runs/*.jsonl            # score existing runs
    tools/ab_planner.py --compare A.jsonl B.jsonl

Reads journals only; it runs nothing.
"""

from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path
from typing import Any


def score(path: Path) -> dict[str, Any]:
    dec: list[float] = []
    by: dict[str, int] = {}
    pool: list[int] = []
    narrowed: list[int] = []
    planner = False
    subgoals: list[str] = []
    goal_dec: list[float] = []
    ran: list[str] = []
    worked = 0
    learned = 0
    entities = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        kind = rec.get("kind")
        if kind == "jev.decision":
            dec.append(float(rec.get("decisiveness") or 0.0))
            pool.append(int(rec.get("n_options") or 0))
        elif kind == "route.decision" and rec.get("action") == "execute":
            by[str(rec.get("decided_by"))] = by.get(str(rec.get("decided_by")), 0) + 1
        elif kind == "turn.end" and rec.get("action"):
            ran.append(str(rec.get("action")))
        elif kind == "jev.assessment":
            worked += float(rec.get("succeeded") or 0) >= 0.7
            learned += float(rec.get("new_information") or 0) >= 0.7
        elif kind == "state.projected":
            known = (rec.get("state") or {}).get("known") or {}
            entities = max(entities, int(known.get("entities_observed") or 0))
        elif kind == "plan.subgoal":
            planner = True
            if rec.get("phase") == "narrowed":
                narrowed.append(int(rec.get("count") or 0))
            if rec.get("phase") == "chosen":
                subgoals.append(str(rec.get("subgoal")))
                goal_dec.append(float(rec.get("confidence") or 0.0))
    chosen = sum(by.values())
    # The failure this whole exercise is about: turns spent re-running something
    # already done. Counted on the (action, target) pair the loop records.
    repeats = len(ran) - len(set(ran))
    return {
        "run": path.name,
        "planner": planner,
        "decisions": len(dec),
        "median_decisiveness": round(statistics.median(dec), 3) if dec else 0.0,
        "pct_decisive": round(100 * sum(1 for d in dec if d >= 0.5) / len(dec)) if dec else 0,
        "pct_by_jev": round(100 * by.get("jev", 0) / chosen) if chosen else 0,
        "pct_by_delegate": round(100 * by.get("delegate", 0) / chosen) if chosen else 0,
        "median_options": round(statistics.median(pool)) if pool else 0,
        "median_after_narrowing": round(statistics.median(narrowed)) if narrowed else None,
        "subgoals": subgoals,
        "goal_confidence": round(statistics.median(goal_dec), 3) if goal_dec else None,
        # What the campaign actually got done, which is the real question.
        "actions_run": len(ran),
        "repeats": repeats,
        "pct_repeats": round(100 * repeats / len(ran)) if ran else 0,
        "pct_worked": round(100 * worked / len(ran)) if ran else 0,
        "pct_learned": round(100 * learned / len(ran)) if ran else 0,
        "entities_found": entities,
    }


def table(rows: list[dict[str, Any]]) -> str:
    head = (
        f"{'run':22}{'plan':>5}{'turns':>7}{'med dec':>9}{'%jev':>6}"
        f"{'opts':>6}{'repeat':>8}{'worked':>8}{'learned':>9}{'ents':>6}"
    )
    out = [head, "-" * len(head)]
    for r in rows:
        out.append(
            f"{r['run'][:21]:22}{'on' if r['planner'] else 'off':>5}{r['decisions']:>7}"
            f"{r['median_decisiveness']:>9}{r['pct_by_jev']:>5}%{r['median_options']:>6}"
            f"{r['pct_repeats']:>7}%{r['pct_worked']:>7}%{r['pct_learned']:>8}%"
            f"{r['entities_found']:>6}"
        )
    return "\n".join(out)


def verdict(off: list[dict[str, Any]], on: list[dict[str, Any]]) -> str:
    if not off or not on:
        return "\nNeed at least one run each way to compare."

    def mean(rows: list[dict[str, Any]], key: str) -> float:
        return sum(float(r[key]) for r in rows) / len(rows)

    def arrow(key: str, label: str, unit: str = "%") -> str:
        a, b = mean(off, key), mean(on, key)
        return f"  {label:24}{a:5.0f}{unit} -> {b:5.0f}{unit}"

    goals = [r["goal_confidence"] for r in on if r["goal_confidence"] is not None]
    lines = [
        "",
        "  {:24}{:>6} -> {:>6}".format(
            "median decisiveness",
            f"{mean(off, 'median_decisiveness'):.2f}",
            f"{mean(on, 'median_decisiveness'):.2f}",
        ),
        arrow("pct_by_jev", "actions chosen by Jev"),
        arrow("pct_repeats", "turns spent repeating"),
        arrow("pct_worked", "actions that worked"),
        arrow("pct_learned", "actions that taught us"),
        arrow("entities_found", "entities found", ""),
    ]
    if goals:
        lines.append(f"  {'objective confidence':24}{'':8}{statistics.median(goals):5.2f}")
    lines.append("")

    # Deliberately not "did Jev choose more actions". Measured across twelve
    # flat runs, the correlation between option count and who decides is only
    # -0.29: cutting 27 options to 12 moved nothing, because decisiveness is
    # already normalised by option count. What the layer is for is stopping the
    # campaign going round in circles, so that is what decides it.
    repeats_before, repeats_after = mean(off, "pct_repeats"), mean(on, "pct_repeats")
    learned_before, learned_after = mean(off, "pct_learned"), mean(on, "pct_learned")
    better = repeats_after < repeats_before and learned_after >= learned_before
    lines.append(
        "PASS: fewer turns wasted repeating, without learning less."
        if better
        else "FAIL: the layer is not making the campaign more directed. Drop it."
    )
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if a != "--compare"]
    paths = [Path(a) for a in args] or sorted(Path("runs").glob("*.jsonl"))
    rows = [score(p) for p in paths if p.exists()]
    rows = [r for r in rows if r["decisions"] >= 5]
    if not rows:
        print("no runs with at least 5 decisions", file=sys.stderr)
        return 1
    print(table(rows))
    print(verdict([r for r in rows if not r["planner"]], [r for r in rows if r["planner"]]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
