# Finding the Jev/delegate handoff point

Not yet built. Written down while the reasoning is fresh, because the obvious
way to do it produces a confident wrong answer.

## What we have

`auto_execute_decisiveness` decides who acts: at or above it Jev's pick runs,
below it the delegate breaks the tie. It is currently **0.4**, set from 748
adjudications in `runs/`:

| decisiveness | asked | upheld Jev |
|---|---|---|
| 0.2 | 262 | 57% |
| 0.3 | 244 | 64% |
| 0.4 | 124 | 79% |
| 0.5 | 49 | 89% |

and, over the same archive:

| who chose | n | mean succeeded | mean new_information |
|---|---|---|---|
| jev alone | 313 | 0.68 | 0.39 |
| llm upheld | 429 | 0.64 | 0.41 |
| llm overruled | 221 | 0.73 | 0.54 |

## Why more of the same will not answer it

**The threshold selects the population it is measured on.** A decision only
reaches the delegate because Jev was indecisive; it is only recorded as
"overruled" because the delegate was confident enough to disagree. So the
overruled rows are not a random sample of anything, and their better outcomes
are partly selection rather than the delegate being better.

Running several thresholds and comparing these tables reproduces that bias at
each cut point. It would look like evidence and would not be.

A second problem: the two arms never face the same decision. Different
thresholds send campaigns down different paths from turn one, so run-level
outcomes are not comparable either.

## The experiment that would work

**Randomise the handoff inside a band.** For decisions with decisiveness in,
say, 0.2-0.6, flip a coin: half execute Jev's pick, half the delegate's. Record
the arm, both picks, and whether they agreed.

That gives matched pairs on the *same* decision state, so the comparison is
causal rather than correlational, and disagreements are sampled rather than
self-selected. Outside the band, behave normally - there is nothing to learn
where they agree 89% of the time.

Roughly:

```
JEVRAN_HANDOFF_EXPERIMENT=0.2:0.6     # band to randomise within
```

journalling `arm`, `jev_pick`, `delegate_pick`, `agreed` on the routing record.

**Shadow mode is not enough.** Asking the delegate and ignoring it gives the
agreement rate for free, but where they disagree only one outcome ever happens,
so it cannot compare them. Agreement is the cheap half of the question.

## It is a search, not a comparison

The threshold is a parameter to optimise, so the randomised band is the
*baseline* - the thing that makes a search possible - not the experiment
itself.

**One randomised dataset evaluates every threshold.** Because we choose the arm
with a known probability, a threshold policy can be scored offline against logs
it did not generate: weight each logged decision by how likely the candidate
policy was to have taken the arm that was actually taken. That is standard
off-policy evaluation, and it means the sweep costs no extra runs at all. Ten
thresholds, one dataset.

So the shape is:

1. **Collect** with randomised handoff in a band, logging the arm, the
   probability it was chosen with, both picks, and the outcome.
2. **Evaluate offline** across a grid of thresholds. This is cheap and
   repeatable, and can be re-run whenever the harness changes.
3. **Refine** the band where the estimate is flattest or noisiest, and collect
   again. With one scalar parameter, noisy evaluations and a real cost per
   sample, Bayesian optimisation over the grid is the fitting tool; a bandit
   over a handful of candidate thresholds is the simpler one and probably
   enough.

**The scalar is a crude policy.** "Consult above/below a number" ignores
everything else known at the moment of the decision: how many options there
are, the margin between the top two, the tactic, whether the campaign is
exploring or exploiting, how long the delegate has been taking. The same logged
data supports fitting *when to consult* as a function of those, and evaluating
it off-policy against the scalar. The threshold is then a baseline to beat
rather than the object of the search.

**The hard part is the reward, not the search.** Off-policy evaluation needs a
per-decision outcome, and the honest one here is delayed: an action's value
often shows up several turns later, when something it unblocked finally works.
`new_information` on the next assessment is the immediate proxy and it is
weak - `install-package` scores 0 and may be the most valuable move of the run.

Options, none free:

* score a decision by what happened over the following *k* turns, accepting the
  contamination from intervening decisions;
* score only decisions whose effect Ran records structurally - a credential
  gained, an entity discovered, a channel opened - and drop the rest;
* score at the objective level, which needs the planner's held subgoal to say
  what the campaign was trying to do at the time.

The third is the principled one and is the strongest argument yet for finishing
the plan layer: without a goal, there is nothing to credit a decision against.

## What to measure

Not `succeeded` alone. It rewards safe actions, and the delegate may simply
pick safer ones - a campaign that succeeds at nothing useful scores well.

Better, in order:

1. `new_information` per turn, and turns with none
2. entities and credentials gained per turn
3. repeats - turns spent on an (action, target) already done
4. seconds per turn, which is what the handoff costs

## When

After the loop is stable. Every threshold change today would be measured
against a harness that is still changing underneath it, and the archive already
shows how badly that misleads: the failure profile turned over completely
between 26 and 27 September while the aggregate rate barely moved.

Volume needed is in the order of the existing archive - tens of runs - so it is
a background exercise, not a sitting.
