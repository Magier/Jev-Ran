# jev-ran

An agent loop that drives [Ran](https://github.com/Magier/Ran) adversary-emulation
campaigns against a Kubernetes cluster, with **Jev** ([TypeSafe System One](https://docs.typesafe.ai/introduction))
as the decision model and a general LLM as a delegate for the parts Jev
structurally cannot do.

## The split

Jev doesn't generate text. It answers typed questions about state — `Choice`,
`Score`, `Noul` — and returns probabilities. That is exactly the shape of this
loop's decisions, so Jev drives:

| decision | primitive | who |
|---|---|---|
| Continue the campaign? | `Noul` | **Jev** |
| Which tactic to narrow to? | `Choice` over tactics, each labelled explore/exploit | **Jev** |
| Which (TTP × target) next? | `Choice` over the shortlist | **Jev** |
| How much would that reveal? | `Score` (0–4 information-gain rubric) | **Jev** |
| How much can we currently explain? | `Score` (0–3 coverage rubric) | **Jev** |
| How detectable is that action? | `Score` (0–4 noise rubric) | **Jev** |
| Which procedure for this TTP? | `Choice` | **Jev** |
| Which auth identity / enum param? | `Choice` | **Jev** |
| Did it succeed? Reveal anything? Contradict us? Objective met? | `Noul` ×4 | **Jev** |
| Free-form TTP arguments (namespace, CIDR, …) | free text | delegate |
| The `reasoning` stored on the execution record | free text | delegate |
| Tie-break when Jev's confidence is mid-band | free text + pick | delegate |

The delegate **never overrides a confident Jev choice**. It is invoked only for
genuinely free-form values, or when Jev lands in the middle confidence band.

### Delegate backends

Either provider works — `JEVRAN_DELEGATE=auto` (the default) picks whichever key
is actually set:

| `JEVRAN_DELEGATE` | needs | default model |
|---|---|---|
| `auto` | either key below | provider default |
| `openai` | `OPENAI_API_KEY` (+ optional `OPENAI_BASE_URL`) | `gpt-5` |
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-5` |
| `null` | nothing | armory defaults, no second model |

Override the model with `JEVRAN_DELEGATE_MODEL`. Both backends use forced
function/tool calling, so the delegate returns structured values or nothing.

**A delegate failure does not end the campaign.** Jev is the driver; a bad key or
a rate limit degrades the delegate to armory defaults and writes a loud
`error` record with `degraded: true` — it does not kill a run Jev is steering
fine. Set `JEVRAN_DELEGATE_REQUIRED=true` to halt instead, for live runs where
defaulted TTP arguments are unacceptable.

`jev-ran doctor` actually exercises the delegate credentials rather than just
checking that a variable is set.

### Decision model backends

Jev is the default. `JEVRAN_DECIDER` swaps in another model that speaks the same
`POST /v1/systemone` (`Choice`, `Noul`, `Score`, with probabilities):

| `JEVRAN_DECIDER` | needs | window |
|---|---|---|
| `typesafe` (default) | `TYPESAFE_API_KEY` | unbounded |
| `strands` | a local `strands-decider serve`, at `JEVRAN_STRANDS_URL` (default `http://localhost:8000`) | 4,096 tokens |

[Strands Decider](https://github.com/strands-labs/strands-decider) is a 2B model
from Strands Labs (the experimental arm of AWS's open-source Strands Agents). It
runs on your machine and is downloaded from Hugging Face. There is no AWS
account, API key or credit balance involved.

```sh
pip install strands-decider
strands-decider serve StrandsAgents/strands-decider-2B-hobson-v21 --port 8000 --strict-window
JEVRAN_DECIDER=strands jev-ran run --dry-run
```

**Always pass `--strict-window`.** Without it the server silently cuts an
over-long state down to fit, and Jev decides on a partial picture with nothing
on record. With it, an oversized request comes back as a 422 and the campaign
stops with the reason in the journal.

Expect short runs. The window is 4K tokens and real decisions measured a median
of ~18.6K with Jev, so each option is sent in its short form and the option set
is narrowed against the 4K window. Once the belief state alone outgrows it,
the run stops on that 422.

## Routing on decisiveness, not raw confidence

Raw confidence is **not comparable across turns**. With 2 candidates an
uninformative answer sits at ~0.5; with 12 it sits at ~0.08. A flat threshold
therefore treats a genuine two-way tie as a crisis and a decisive pick among
twelve as a guess.

So routing uses *decisiveness* — confidence normalised against the option count:

```
decisiveness = (p_top - 1/n) / (1 - 1/n)     # 0.0 = no better than chance, 1.0 = certain
```

```
decisiveness >= JEVRAN_AUTO_EXECUTE_DECISIVENESS (0.5)  -> act on Jev's pick
otherwise                                               -> delegate breaks the tie
```

**Neither branch halts.** Only two things end a campaign: `proceed` below
`JEVRAN_PROCEED_THRESHOLD` (Jev's own opinion on whether to stop), and the noise
ceiling. Low decisiveness means "hard to choose", not "stop" — and in a POMDP
where most turns are exploratory, near-ties between equally good enumeration
moves are the *normal* case, not a failure. With no delegate configured, a tie
falls back to Jev's own top pick, which is a fine answer to a coin flip.

A `noise` score above `JEVRAN_MAX_RISK` condemns *that action*, not the
campaign: the offending candidate is dropped and the turn is re-decided once
over the quieter field, halting only if nothing survives.

## This is a POMDP, and the loop is built for it

Ran starts the agent with a couple of entities and no picture of the cluster.
That is the problem, not a missing fixture: the environment is mostly
unobserved, and the only way to observe it is to act.

So the loop is organised around belief, not conquest:

- **The state Jev receives has an `unknown` section** as well as a `known` one —
  the frontier of untargeted entities, tactics never attempted, applicable-but-
  untried techniques, and how each existing belief was acquired (`action` is
  observation; `inference` is weaker evidence). It carries an explicit note that
  absence of evidence is not evidence of absence.
- **Jev scores `information_gain`**, so an action that compromises nothing but
  enumerates a namespace can be the strongest move on the board.
- **The explore/exploit tradeoff lives in the tactic choice**, not in a separate
  question. Each tactic criterion carries its character (`Discovery` →
  *explore*, `Privilege Escalation` → *exploit*, `Credential Access` → *both*),
  so the tradeoff is made against concrete options. The stance is then read off
  whichever tactic wins.

  This replaced a standalone `stance` Choice asked before narrowing. Across 57
  logged turns that question agreed with the chosen tactic's character 31 times
  against 3 disagreements, and its confidence sat at 0.52 mean / 0.51 median —
  the coin-flip floor for a two-option Choice. Jev answers the concrete 12-way
  question confidently and the abstract binary at chance, so the binary was a
  worse-posed restatement costing an extra call per turn.
- **`coverage`** reads an early campaign as "barely observed" rather than
  "failing", so the loop doesn't halt for lack of conquest.
- **`assess` is the observation step**, including `belief_contradicted` — did
  the outcome invalidate what we assumed?

## Narrowing the option set

The armory holds ~67 TTPs across the known entities. Jev never sees all of them.
The pool is cut down in three neutral steps:

1. **Ran's requirement pre-filter** — `GET /api/applicable-ttps?targetId=…`,
   which TTPs a target can structurally satisfy at all. Not a score.
2. **Jev picks a tactic** when the pool still exceeds `candidate_limit`.
3. **A diversity pass** round-robins across (tactic, target) buckets so the
   shortlist is representative rather than the first N of an arbitrary order,
   and reserves ~a quarter of the slots for actions outside Jev's chosen tactic
   so it is never boxed in.

## Steering a run

The objective string alone is too blunt. An operator watching a campaign knows
things the belief state cannot express - *"the unknown system we just found is
what I care about, not the local kubeconfig"* - and needs to say so without
hard-coding the decision.

```sh
jev-ran run \
  -o "Establish what an attacker could reach" \
  -g "Concentrate on the unknown system we just found; the local kubeconfig can wait" \
  -f system/agent-worker-742cs
```

`--guidance/-g` is free text. `--focus/-f` (repeatable) pins entities; `--avoid`
is its inverse. All three:

- appear in the `directive` block of the state every question sees;
- are appended to the instructions for stance, tactic and action selection,
  since criteria and instructions are what Jev actually responds to;
- reserve shortlist slots, so a pinned target is **always offered** even when
  tactic narrowing would have dropped it.

It is a bias, not a filter. Jev can still choose against the guidance and the
journal records that it did. For a hard restriction use `--target`.

In `--manual`, press `g` to rewrite the guidance or focus list **mid-run**.
Operators usually only learn what matters after watching a few turns, and
restarting to say so throws away the belief state that produced the insight.

## Topology

The state carries relations, not just entities. A list of names cannot express
that a credential authenticates to a cluster, or that the C2 holds a session on
a system - and in a campaign where reachability *is* the thing being discovered,
that is most of the signal:

```json
"topology": {
  "relations": [
    "system/operator-host --contains--> c2/ran",
    "c2/ran --hosts-listener--> listener/tcp/1337",
    "c2/ran --c2.session--> system/agent-worker-742cs",
    "k8s/credential/... --authenticates-to--> k8s/cluster/kubernetes"
  ],
  "relation_kinds": ["authenticates-to", "c2.session", "contains", "hosts-listener"],
  "entities_with_no_known_relations": []
}
```

Relations come from `/api/campaign-state`, which carries `contains` and
`hosts-listener` that `/api/graph` omits. Each option also carries its target's
own connections as `target_connections`, so Jev can see *why* a target is
reachable.

## What Jev is told about each option

Criteria descriptions are the steering mechanism, so they carry real content.

## Parallel within a call, hierarchical across calls

From the TypeSafe docs:

> "Questions are evaluated independently and in parallel. One primitive's result
> does not become hidden context that changes another primitive's result."

So there is **no hierarchy inside a `system_one` call** — questions are flat, and
an instruction that gestures at another question's answer ("the best action
above") is answering against the state at large, not against that answer.
Hierarchy exists only where the *code* builds it, by feeding one call's answer
into the next call's instructions or criteria.

This loop therefore chains deliberately:

```
call 1  pick_tactic(state, tactics)            -> focus tactic        [if pool > limit]
        shortlist(pool, focus)                    pure code, no model
call 2  decide(state, candidates)             -> proceed, action, coverage   (parallel, all state-level)
call 3  grade_action(state + chosen_action)   -> information_gain, noise     (conditioned on the winner)
call 4  pick_procedure / pick_enum_param      -> grounding            [as needed]
   ...  execute on Ran, then read its execution record
call 5  assess(state, action, outcome)        -> belief_contradicted, objective_met
                                                 (succeeded / new_information come from Ran)
```

Questions are batched together **only where they are genuinely independent of
each other** — `proceed`, `action` and `coverage` all ask about the state; the
four `assess` nouls all ask about the same outcome. Anything that is a property
of the chosen action gets its own call with that action in the input.

`information_gain` and `noise` are the clearest case: both are about one
specific action, so they cannot be batched with the choice that produces it.
`noise` in particular gates the risk ceiling, so batching it meant that gate
fired on a number that was never about the action being executed.

The turn order is therefore: **tactic → shortlist → action → grade → ground →
execute → observe**, each step receiving the last.

**Tactics** (`TACTIC_GLOSSARY` in `brain/jev.py`) — each of the 15 MITRE tactics
is described by what it accomplishes *and what kind of uncertainty it resolves*,
written even-handedly so each entry states both what the tactic buys and what it
costs. Jev weighs them against the belief state rather than inheriting a
preference hard-coded here.

**Actions** — the armory's own prose is the main signal and is passed through
intact. Three things it does not carry are added, because they are decisive and
cannot be inferred from the description:

- `assumes` — the TTP's declared preconditions (`requires`). What an action
  takes for granted says as much about its fit as what it does.
- `already_attempted` — times run against this target and the last outcome.
  Repeating a failed action is waste, and nothing else tells Jev it was tried.
- `runs_on_target` — whether the command touches the target itself, which bears
  directly on how the action is observed.

Roughly 400–800 characters per option, ~7kB for a full twelve-option shortlist.

### Ran's utility scores are not used

`GET /api/recommendations` ranks actions with an experimental, **uncalibrated**
utility model. It is kept off the decision path entirely:

- its numbers are **never** rendered into the option descriptions Jev sees;
- it **never** orders or filters the pool — letting it choose which twelve
  options Jev is shown would hand it the decision through the back door.

`--source recommendations` is opt-in and does one thing only: it attaches those
numbers to the `candidates.built` journal records as
`ran_utility_uncalibrated`, so you can later compare what the utility model
would have picked against what Jev actually picked. That is the data you need to
calibrate it. It still does not influence the run.

## Install

Requires Python 3.11+ and a running Ran (`ran emulate`, listening on :8080).

```sh
uv venv --python 3.13
uv pip install -e .
cp .env.example .env    # then fill in TYPESAFE_API_KEY and ANTHROPIC_API_KEY
```

## Use

```sh
jev-ran doctor                      # check Ran, Jev and the delegate
jev-ran candidates                  # the action pool and shortlist (no model calls, no ranking)
jev-ran run --dry-run               # decide everything, execute nothing
jev-ran run -o "Reach cluster-admin from the initial pod" -n 15
jev-ran replay runs/<id>.jsonl -v   # full post-hoc account
jev-ran reset                       # reset Ran's campaign state
```

`--no-tui` streams the JSONL journal to stdout instead of drawing the dashboard.

## Three modes

**Auto** (default) — the live dashboard, for watching a campaign run.

**Web** (`--web` / `-w`) — a browser dashboard at `127.0.0.1:8090`: Ran's own UI
embedded on the left, the harness's reasoning on the right. Useful when you want
to watch the cluster change and the decision that caused it side by side, which
is awkward across a terminal and a browser tab.

It is a *view*, not a controller — it subscribes to the same Journal the TUI
does, so nothing is shown that is not also on disk. Ran is loaded directly by
the browser rather than proxied (Ran sets no frame-blocking headers, and a proxy
would only add a way for the two views to disagree). The page survives the end
of the campaign so the final state can be read; Ctrl-C exits.

The right-hand column shows the current decision with its full distribution, the
gauges and their gates, the campaign footprint, the frontier, **what the harness
learned** (procedures that failed, actions given up on), and the journal tail.

**Manual** (`--manual` / `-m`) — step mode, for interrogating one. The loop stops
at every decision point and prints the *exact* payload, not a summary:

| checkpoint | what it shows |
|---|---|
| `state` | the full belief state object, pool size, tactic breakdown |
| `jev.stance` | the verbatim stance question and Jev's distribution |
| `jev.tactic` | the tactic criteria, with the glossary text Jev actually receives |
| `jev.action` | **every option description, in full**, then the answer distribution |
| `jev.scores` | proceed / coverage / information_gain / noise against their gates |
| `execute` | the exact `ExecuteActionCmd` — **before** it is sent |
| `observe` | Ran's outcome and Jev's belief update |

Keys: `enter` next · `a` run to end · `j` full JSON of this step · `s` campaign
state · `q` stop (before executing, if you stop at that checkpoint).

**Manual mode keeps the dashboard.** At each checkpoint the Live display is
suspended, the step detail is printed into scrollback, input is taken, and the
dashboard resumes underneath. So you get both: the running campaign summary on
screen, and a permanent record of every question you paged through.

The questions rendered come from `JevDriver.last_request`, captured at call
time, so what you inspect is the real payload rather than a reconstruction.

`--no-tui` drops the dashboard in either mode, if you want step detail alone.

## Watching it decide

The live dashboard shows, every turn: the `proceed` / `information gain` /
`coverage` / `noise` gauges, the explore-vs-exploit stance, the chosen action,
its confidence with the routing branch that confidence triggered, and **the full
probability distribution over the actions Jev did not pick** — beside the
frontier of what the campaign has *not* observed, and a scrolling log tail.

```
╭─── Jev's decision  (12 of 74 actions, tactic: Discovery) ───╮╭─── Campaign ───╮
│ proceed   ━━━━━━━━━━━━━━━━╌╌   0.88 continue                ││ observed    41 │
│ info gain ━━━━━━━━━━━━━━╌╌╌╌   3.20 / 4                     ││ compromised  3 │
│ coverage  ━━━━╌╌╌╌╌╌╌╌╌╌╌╌╌╌   0.60 / 3                     ││ executed     7 │
│ noise     ━━━━━━╌╌╌╌╌╌╌╌╌╌╌╌   1.40 / 4                     ││                │
│                                                             ││ frontier       │
│ stance  explore  (conf 0.82)                                ││ untargeted  38 │
│ action  get-serviceaccounts->pod/default/web-7f             ││ untried     61 │
│ confid. 0.91   -> AUTO-EXECUTE                              ││ tactics      4 │
│                                                             ││ ? node/ip-10…  │
│ Jev's distribution                                          ││ ● pod/defaul…  │
│  0.910  ━━━━━━━━━━━╌  get-serviceaccounts->pod/default/web… ││                │
│  0.061  ━╌╌╌╌╌╌╌╌╌╌╌  get-namespaces->pod/default/web-7f    ││ last outcome   │
╰─────────────────────────────────────────────────────────────╯╰────────────────╯
```

The dashboard subscribes to the journal, so nothing is displayed that isn't also
on disk.

## The log

`runs/<timestamp>-<id>.jsonl`, one JSON object per line, flushed on every write
so a killed campaign still leaves a complete record:

| kind | what it holds |
|---|---|
| `state.projected` | the exact belief state sent to Jev, `known` and `unknown` |
| `candidates.built` | the shortlist, the pool size it was cut from, and the tactic Jev focused on |
| `jev.decision` | every answer verbatim — **full probability distributions**, confidence, decisiveness, margin, option count, stance, model, request id, token usage |
| `jev.subquestion` | tactic / procedure / auth identity / enum-param choices |
| `route.decision` | which branch fired, why, and who decided (`jev` or `delegate`) |
| `delegate.call` | purpose, model, prompt, structured response, usage |
| `ran.request` / `ran.response` | the exact `ExecuteActionCmd` body and Ran's reply |
| `ran.event` | every SSE event off `/events` |
| `jev.assessment` | the observation step: succeeded / new_information / belief_contradicted / objective_met |

`request_id` on each Jev record correlates to TypeSafe's side; `taskId` and the
execution-record `id` correlate to Ran's.

## Execution flow

`POST /api/action/execute` returns **202** and runs asynchronously — the verdict
arrives as a `ttp-executed` event on Ran's SSE feed at `GET /events`. The loop
subscribes *before* posting and blocks on that event. Correlation prefers the
returned `taskId` and falls back to the next terminal event, since Ran does not
always echo the id back.

## Layout

```
jev_ran/
  config.py              settings, all env-overridable
  loop.py                the agent loop: decide -> route -> ground -> execute -> assess
  ran/
    models.py            pydantic mirrors of /api/openapi.yaml (extra fields allowed)
    client.py            async Ran HTTP client
    events.py            SSE subscriber with reconnect/backoff
  brain/
    state.py             belief-state projection + neutral candidate narrowing
    jev.py               the Jev driver: every typed question the loop asks
    delegate.py          the delegate LLM: free text, args, tie-breaks
  observability/
    journal.py           JSONL log + in-memory tail + live subscribers
    tui.py               Rich dashboard
tests/smoke_loop.py      end-to-end with Jev stubbed; skips if Ran is down
```

## Security scan

`.github/workflows/security-scan.yml` is an on-demand, read-only scan. It runs
only when started by hand, has a `contents: read` token, and never pushes,
comments or writes statuses. It needs no hosted service or API keys.

**Run it:** Actions → *security-scan* → *Run workflow*, pick a branch, or

```sh
gh workflow run security-scan.yml --ref <branch>
```

Leave *verify_secrets* off unless you want TruffleHog to send candidate
secrets to their providers for live verification.

Seven checks run in parallel and do not block each other:

| Job | Tool | Scans |
|---|---|---|
| Secrets | TruffleHog | all git history reachable from the branch, including deleted secrets; detections are labelled unverified |
| Code security | Semgrep + pinned `semgrep-rules` (security category only) | Python and JS/TS application code and tests |
| Vulnerable dependencies | OSV-Scanner, offline databases | manifests and lockfiles; files it cannot analyze are listed as coverage gaps |
| Privacy | built-in (`.github/security-scan/privacy_scan.py`) | every tracked text file for personal data, and dataset values copied into code or tests |
| Python lint | ruff | Python code and tests, using the `[tool.ruff]` config in `pyproject.toml`; never runs `--fix` |
| Python security lint | bandit | Python code and tests; `assert` in tests is ignored and counted, and `# nosec` suppressions are counted |
| JavaScript lint | oxlint | JS/TS code and tests with oxlint's default correctness rules, or `.oxlintrc.json` if present |

**Find the report:** the run's *Summary* page shows the Markdown report. The
artifact **`security-report`** contains `security-report.json`, which is the
machine-readable version for a coding agent. Download it with
`gh run download <run-id> -n security-report`. Every finding has a rule ID,
severity/confidence, repo-relative location, explanation and remediation. No
secret, personal value or source snippet is ever included.

**What fails the run:** findings are advisory for now. The run fails only if a
scanner crashes, times out, or leaves a missing or malformed result. That
scanner is named in the report and everything else is still published.

Scanner versions and checksums are pinned in the workflow's `env:` block;
semgrep's and bandit's Python dependencies are hash-locked in
`.github/security-scan/semgrep-requirements.txt` and `bandit-requirements.txt`. Tests for the result
handling: `python3 -m unittest discover -s .github/security-scan/tests`.

## Scope

This drives an authorized adversary-emulation tool against a cluster you
control. Ran executes real techniques — run `--dry-run` first, and keep
`JEVRAN_MAX_RISK` set to a noise ceiling you're comfortable with.
