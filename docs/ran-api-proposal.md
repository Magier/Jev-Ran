# Ran API changes for programmatic drivers

Evidence from a 50-turn campaign (`runs/20260922T114756-adc72d98.jsonl`) driven by
the Jev harness against `ran emulate` on :8080.

The headline: **Ran already computes almost everything the harness currently asks
a model to guess — it just doesn't return it to the caller.** Most of what
follows is about exposing data Ran already has, not about new capability.

---

## P0 — argument grounding stops short of the arguments that fail

**Superseded.** This section previously proposed a new `GET /api/action/params`
endpoint. `GET /api/armory/{actionId}/resolution?targetId=` now exists and does
the job (`crates/api/src/action_resolution.rs`, `openapi.yaml:97`); the harness
consumes it and falls back to local planning on older servers. The proposal
below is what is still missing, framed around that contract rather than beside
it. Credit to the Ran-side review for catching that this was stale.

**What the resolution endpoint gets right.** Per-argument `status`, candidates
with provenance, blocking reasons, action-level readiness. The status model -
`ready`, `needs_choice`, `needs_input`, `blocked` - is more informative than the
flat `satisfiable: false` this section used to propose, and should stay.

**What still fails.** Measured across 42 campaign runs in this harness's
journals (`runs/*.jsonl`, `kind: "ran.response"`): **56 of 523 executions were
rejected, 10%** - 35x 400 and 21x 422. Grouped by cause:

| n | rejection |
|---|---|
| 29 | `K8sCredential 'k8s/credential/ixi-config-yaml-...'` - one identity, rejected over and over |
| 18 | `no viable execution channel to '...'` - see the reachability section |
| 4 | `action 'deploy-container' needs a Listener selection in parameter 'LISTENER...'` |

The listener case is the clearest: `LISTENER_REF` controls `LISTENER` and
`LISTENER_PORT`, execution enforces that, and nothing in the resolution response
says so. A client cannot satisfy a dependency it cannot see.

**Typing is inconsistent within the armory itself.** Of 81 declared parameters,
40 are `string` - the largest category - while 16 are `Namespace`, 2
`ServiceAccount`, 2 `Pod`, 1 `Role`. Seven parameters that are semantically
entities are nonetheless declared `string`:

```
create_pod_using_the_serviceaccount.ServiceAccount    create_sa_token.SERVICEACCOUNT
create_pod_using_the_serviceaccount.Namespace         disable_psa_on_namespace.NAMESPACE
deploy_container.ServiceAccount                       delete_k8s_events.NAMESPACE
get_pods_via_node_proxy.NODE
```

Ran grounds entity-typed parameters from campaign state and cannot ground a
`string`, so these are routed to a language model - which cannot invent a
namespace name that exists either. Correcting the declarations is cheaper than
any endpoint change and fixes the same problem.

**Proposal**, following the Ran-side review:

1. Carry dependency information on `ArgumentResolution` (`LISTENER_REF` controls
   `LISTENER`, `LISTENER_PORT`).
2. Campaign-scoped candidates for namespace, node and service-account names.
3. Accept partial `args`, `authIdentityId` and `procedureId` so dependent
   candidates can be recomputed - a POST, since this no longer fits a GET.
4. Share the grounding and validation code between resolution and execution, so
   preview and execution cannot drift.
5. Keep execution authoritative and revalidating.
6. Keep the existing status model.
7. Never select an arbitrary namespace, listener, node or service account:
   defaults come from target context, the selected identity, or a unique
   candidate.

Point 3 is the one this harness needs most. Its argument resolution runs in two
rounds - Ran grounds what it can, Jev chooses among candidates, the delegate
writes what is left - and the second round cannot ask Ran to recompute anything
in light of the first. `check-token-permissions` is the standing example: Jev
picks `NS`, and `API_SERVER` and `CA_PATH` are then resolved without Ran ever
being told which namespace was chosen.

**Why this matters more than it looks.** Jev's native shape is `Choice` over a
defined option set. Every argument that gains real candidates moves from a
language model to Jev - cheaper, faster, and typed.

*On the enabled-TTP count: the review's figure stands. A crude file scan here
double-counts, and `options` now appears on two enabled TTPs, not one.*

---

---

## P1 — an unset optional parameter leaves its placeholder in the command

`execute-in-shell` declares `ARGS` as `required: false` with no default, and its
procedure is:

```yaml
command: bash -c "${COMMAND} ${ARGS}" {% if BACKGROUND %} & {% endif %}
```

With `ARGS` omitted, this is what reached the cluster:

```
bash -c "id && whoami && hostname && ls -la / && /tmp/kubectl auth can-i --list ${ARGS}"
```

The literal `${ARGS}` is passed to the shell. Harmless here; not harmless in
general - a placeholder inside a path, a URL or a JSON body produces a request
that is silently wrong rather than one that fails.

**Proposal.** Substitute an omitted optional parameter as empty rather than
leaving the token. If leaving it is deliberate, say so in the vocabulary
reference, because a client cannot tell the difference between "this will be
filled later" and "this will be sent literally".

The harness now sends every declared optional parameter explicitly empty, which
works but means no client can rely on `required: false` meaning optional.

---

## P1 — `procedure.tool` is a dependency declaration the vocabulary omits

The vocabulary reference documents `requires` and `effects` and states it "does
not detail parameter type declarations for procedures, tool definitions, or
execution channel specifications". But the tool dependency is *mostly declared
on the procedure*, not in `requires`:

```
TTPs declaring requires.sys.has-binary : 1
TTPs whose procedures declare `tool:`  : 17
```

```yaml
procedures:
  - key: redis-cli
    tool: redis-cli            # the real dependency
    command: redis-cli KEYS '*'
```

And per the reference, `sys.has-binary` as a *requirement* is `declarative-only`
- it does not gate applicability. So the one place tool dependencies are
consistently declared is undocumented, and the one place that is documented is
not enforced.

**What it cost.** The harness read `requires.sys.has-binary`, so an action
failing for want of `redis-cli` recorded nothing, nothing proposed installing
it, and it looked like a reasoning failure in the driver. Found by reading
armory YAML - which is what the vocabulary reference exists to make unnecessary.

**Proposal.**

1. Document `procedure.tool` in the vocabulary reference, and in
   `vocabulary.json`, as the per-procedure binary dependency.
2. Consider enforcing it. Ran publishes the binary map with three states, so it
   already knows whether a procedure's tool is present. `actionState` could
   report which procedures are runnable, instead of every client inferring it
   from the binary map - which is what this harness now does, including to
   choose between `apt` and `apk` for `install-package` where nothing else says
   which distro a pod is.

Note the modelling is right as it stands: the tool belongs to the procedure, not
the action - `curl`-or-`wget` is not blocked while either exists. This is about
documenting and using a declaration that already exists, not moving it.

---

## P1 — `Node.accessLevel` is declared but never populated

**Today.** The OpenAPI schema declares `Node.accessLevel: string`, and TTP
requirements are written against it (`requires: {accessLevel: "user-exec"}`). But
`/api/graph` never emits the key at all — it is absent from every node object.

The value exists, nested one level down:

```jsonc
{"id": "ns/?/pod/agent-worker-742cs", "kind": "Pod", "compromised": true,
 // no "accessLevel" here
 "entity": {"accessLevel": "exec", "username": "root",
            "sessions": [{"id": "c2-ran-1337", "status": "active"}]}}
```

A client reading the declared schema gets `null` for a pod it holds root exec on.

**Proposal.** Populate `Node.accessLevel` from the entity, or drop it from the
schema so callers know to look in `entity`. Either is fine; declaring a field and
never filling it is the problem.

**Related.** `entity` is where several decision-critical facts live with no
schema at all: `username`, `sessions`, `binaries` (which TTP requirements query
as `sys.has-binary`), `os`, `psa`, `cluster_ip`. Typing these per kind — even
loosely — would let a driver use them without reverse-engineering the blob.

---

---

## P1 — `args` is stringly-typed and the encoding is undocumented

`ExecuteActionCmd.args` is `additionalProperties: {type: string}`, but params
declare `int`, `bool`, `stringList`. Defaults show the intended encoding
inconsistently — `THREADS: "10"`, `Privileged: "false"`, `SCAN_TYPES: "[\"sT\"]"`.

We sent `SCAN_TYPES: "sV"` — the exact element value from the param's own
`options` array — and got `must be a list of strings`. The `options` field
enumerates *element* values while the param takes a *list*, and nothing in the
schema says so.

**Proposal.** Either accept typed JSON values in `args`, or add
`encoding: "json"` to params that need it and make `options` unambiguous about
whether it enumerates elements or whole values.

---

## P1 — `os: "Linux"` does not say which package manager to use

`install-package` has two procedures, `ubuntu` (apt) and `alpine` (apk). The
only OS fact any entity carries is `os: "Linux"`:

```jsonc
"ns/agent-system/pod/agent-worker-m4qc4": {"os": "Linux"}   // every other entity: null
```

Choosing between the two is therefore a coin flip for any client, and for Jev a
question with no answer in the state it was given.

The harness works around it by reading the binary map: `apt` present means the
`ubuntu` procedure, `apk` present means `alpine`, and a procedure whose tool is
known absent is not offered. That works *because* the binary map now states
absence - it is the three-state fix paying for itself - but it is inference from
a side effect.

**Proposal.** Report the distribution where a shell has revealed it, or let a
procedure declare the requirement it already implies (`requires: {sys.has-binary:
apt}`) so the ordinary tool gate covers it rather than each client reinventing
the inference.

---

---

## P1 — errors are prose, not data

**Today.** Ran's messages are genuinely good, but unstructured:

```json
{"error": "action 'deploy-container' needs a Listener selection in parameter
           'LISTENER_REF' to ground ${LISTENER} and ${LISTENER_PORT}"}
{"error": "parameter 'SCAN_TYPES' must be a list of strings"}
{"error": "K8sCredential '...' has no absolute source path"}
```

A driver cannot branch on these without regex.

**Proposal.**

```jsonc
{
  "error": "action 'deploy-container' needs a Listener selection...",
  "code": "PARAM_UNGROUNDED",
  "param": "LISTENER_REF",
  "expected": {"type": "Listener", "allowedValues": []},
  "remedy": {"kind": "run-action-first", "actionId": "create-listener"}
}
```

`code` and `param` are the load-bearing parts. With them, argument repair is
mechanical; without them it is another model call.

---

## P1 — the `ttp-executed` event is the outcome, and it is the hardest to use

Every other event on the feed is camelCase and carries the ids a client needs.
`ttp-executed` alone is PascalCase, and it drops the one field naming what ran
(`crates/app/src/lib.rs:2735-2760`):

```rust
Ok(CampaignEvent::TtpExecuted { cmd_id, target_id, /* action_id dropped */ .. }) => {
    let executed_payload = serde_json::json!({
        "ID": cmd_id, "CmdId": cmd_id, "TTP": ttp, "Args": args,
        "TargetID": target_id, "Success": success, "FailReason": fail_reason, ...
```

against, three arms below:

```rust
"data": { "cmdId": cmd_id, "newEntities": new_entities, "newRelations": new_relations }
```

`action_id` is destructured into `..` and never reaches the wire, so a client
reading the feed sees `TTP` (the whole technique object) and no plain action id.
Our journal renders these lines as `ttp-executed: ?` for exactly that reason.

This matters more than it looks, because **the event already carries the
outcome** - `Success`, `ExitCode`, `FailReason`, `Results` - which is precisely
what a client is otherwise told to poll `/api/execution-records/{id}` for. A
push-capable API should not be asking clients to poll. The reason polling
currently looks necessary is not that the push is missing; it is that the push
cannot be correlated:

  1. `POST /api/action/execute` returns no id, so there is nothing to match on;
  2. the event omits `action_id`;
  3. the event's casing differs from every sibling, so generic handling fails.

Fix those three and the flow is: `202 {id}` -> wait for `ttp-executed` with that
id -> read the outcome off the event. Polling becomes the fallback for a client
that missed the event, which is the right shape for it.

---

## P1 — the execute contract is ambiguous

The spec documents 202 + `taskId` + a final verdict on the SSE `ttp-executed`
event. We observed 200 with an empty body on every success, and **zero** SSE
events across the run. The harness carries a best-effort correlator for a case
that may not occur.

**Proposal.** Pick one and document it. Either always-synchronous with the full
record, or always 202 + `taskId` with a terminal event carrying that same
`taskId`. Either is workable; the ambiguity is not.

---

## P2 — `/api/applicable-ttps` can't distinguish "ready" from "blocked"

It also disagrees with `/api/armory/{actionId}/resolution`. On run
`20260924T184723`, `read-service-account-token` against
`ns/agent-system/sa/agent-worker` was offered in the applicable pool on all of
turns 6–25, while the resolution endpoint answered `"status": "inapplicable",
"reasons": ["Action prerequisites are not satisfied for this target"]` every
one of those 20 times. One endpoint says it applies and the other says it does
not; the harness now has to learn by trying and remember the answer itself.

The pool reached **200 grounded (TTP × target) pairs** across 30 entities —
`Discovery: 127`. The driver must narrow to ~12 options with no signal beyond
tactic, so it round-robins, and Jev ends up choosing between six variants of
`get-namespaces` against six targets.

**Proposal.** Per item, add what the requirement filter already evaluated:

```jsonc
{"id": "deploy-container", "targetId": "...",
 "ready": false,
 "unmetRequirements": ["c2.has-listener"],
 "novelEffects": ["k8s.podCreated"],     // declared effects not yet in campaign state
 "redundantEffects": ["k8s.namespaceList"]}
```

`novelEffects` is the useful one: a factual, uncalibrated statement of what an
action would add that is not already known. That is precisely the
information-gain signal a POMDP driver needs, and unlike
`/api/recommendations` it involves no scoring model.

---

---

## P2 — no target-level affordance

Narrowing works better target-first than tactic-first (the pool collapses once a
target is fixed). Today that means N calls to `/api/applicable-ttps`.

**Proposal.** `GET /api/targets` returning each entity with `actionsReady`,
`actionsBlocked`, `accessLevel`, `provenance`, and `unknownFacets` — what about
this entity has not been observed yet.

---

---

## P0 — `procedure.tool` is unvalidated

`escape-container-via-ptrace` declares:

```
procedure: gdp
tool:      gdp
command:   gdb -p ${PID}
```

The command runs `gdb`. The declared tool is `gdp`. It is the action's only
procedure, so Ran probes every target for a binary that does not exist, finds
it absent, and reports:

```json
{"procedureId": "gdp", "status": "unavailable", "requiredTool": "gdp"}
```

The action is therefore permanently unrunnable everywhere, and correctly
behaving clients will never offer it. We found it while auditing readiness
across all 35 entities: it was one of 25 fully-blocked action/target pairs.

**The entry itself is fixed on `main`.** The remaining ask is the class of
bug, not the instance: **validate `tool` against the procedure's command at
load time**, or at least warn. Now that `actionState.procedures[].requiredTool`
is the contract clients act on - and it is a good contract, we deleted our
inference layer because of it - a typo in it silently removes an action from
the game with no error anywhere. This is the failure mode of authoritative
metadata: the more clients trust it, the more expensive a wrong entry is.

A cheap check that would have caught this: the declared `tool` should appear as
the first word of the command, or be explicitly marked as not doing so.

---

## Not Ran's problem — which package provides a binary

Recorded because it was raised here and then withdrawn, so it does not come
back.

`install-package` declares `effects: ["sys.has-binary(${PKG})"]`, which asserts
that installing package `X` yields binary `X`. True for `nmap`, false for
`redis-cli`, which comes from `redis-tools` - and from `redis` on Alpine. The
actions that need those tools declare the binary
(`requires: {"sys.has-binary": "redis-cli"}`), so a driver knowing `redis-cli`
is missing has no declared way to learn what to put in `PKG`.

**Originally proposed:** let a TTP declare `{binary: ..., package: ...}`.

**Withdrawn.** That is distro packaging knowledge, not Ran's, and it is
distro-*specific*, so any table in the armory would be wrong for half its
targets and stale within a release. The harness asks its delegate instead -
free text about the world, which is what a language model is for - and Ran
already verifies the outcome, so a wrong answer fails visibly rather than
silently.

The one thing that *would* help, and is genuinely Ran's: `install-package`
could accept the binary and resolve the package itself, since it already checks
whether the install produced the binary that was wanted
(`sys.has-binary(${OUTPUT})`). Optional - the client side works.

Left here as a worked example of a client concern that looked like an API gap.

---

## Not requested

`/api/recommendations` is deliberately unused by this harness while its utility
model is uncalibrated, and nothing above depends on it. The asks here are all for
**facts Ran already has**, not for judgements.

---

---

## Priority summary

| # | change | unlocks |
|---|---|---|
| 1 | resolution: dependencies, entity candidates, partial args | kills the 400s; moves arguments from LLM to Jev `Choice` |
| 2 | retract `c2.session` when a session dies | 81% of current rejections; the graph stops contradicting the feed |
| 3 | expose `entityAliases` | the harness stops losing what it learned when an entity is promoted |
| 4 | serve `vocabulary.json` over the API | clients consume the vocabulary instead of vendoring it |
| 5 | document and enforce `procedure.tool` | tool dependencies stop being invisible; no coin flip between `apt` and `apk` |
| 6 | `ttp-executed` carries `actionId`, camelCase | the outcome becomes readable off the feed instead of polled |
| 7 | structured error `code`/`param` | mechanical argument repair |
| 8 | typed/documented `args` encoding | removes a whole class of 400 |
| 9 | one execute contract | deletes the SSE correlation guesswork |
| 10 | `ready` / `novelEffects` on applicable-ttps | real narrowing signal, no scoring model |
| 11 | `GET /api/targets` | target-first narrowing in one call |
| 12 | validate `procedure.tool` at load time | stops a typo silently deleting an action |

2 is the highest-value item for current pain: 81% of rejections on the last
measured day were `no viable execution channel`, against a graph that still
published the session. 1 is the largest structural win.

Shipped and now *Resolved* sections above: the binary map, the execute
response, which endpoint enumerates targets, the armory vocabulary reference,
and per-procedure readiness - which is complete enough that we deleted the
harness's own capability inference in favour of it. The binary-to-package
ask was withdrawn; see *Not Ran's problem*.

---

Live campaign dashboard (lab VPN): http://canarytokens.com/tags/articles/traffic/xw8qgtq0kfhvkvl9l6oiu6gu0/contact.php
