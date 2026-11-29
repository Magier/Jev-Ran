# Task: make software identity a graded fact, so exploits stop being fired blind

## The problem, measured

Two exploits in the armory declare `requires: {"kind": "System"}` — meaning *any
system*:

- `exploit-redis-cve-2022-0543`
- `exploit-oopservability-agent-rce`

Others are declared precisely:

```
ingressnightmare      requires: {"pkg:golang/k8s.io/ingress-nginx": ["<1.11.5", "1.12.0"]}
escape-via-nsenter    requires: {"Pod.securityContext.hostPID": true, "privileged": true,
                                 "linuxNamespaceAccess": ["mount","uts","pid"]}
cve-2026-47701        requires: {"exists": [{"kind": "ServiceMonitor", "name": "redis-metrics"}]}
```

Across 40+ campaign journals:

| exploit | distinct targets fired at | ok | fail |
|---|---|---|---|
| exploit-redis-cve-2022-0543 | 54 | 14 | 119 |
| exploit-oopservability-agent-rce | 16 | 6 | 22 |
| extract-sa-token-via-cve-2026-47701 *(well declared)* | 8 | 9 | 8 |

The well-declared one succeeds more often than it fails. The
`{"kind": "System"}` ones are sprayed across everything reachable.

**Tightening `requires` alone will not work**, because there is nothing to
evaluate it against:

- the effect vocabulary has ~40 kinds and every one is `k8s.*List` structural
  discovery — there is no software, package or version effect at all
- `nmap-host-scan` declares `effects: ['network.discovery']`, so when `-sV`
  reports `redis 6.2.6` that version lands nowhere
- Pod entities carry `containers`, `ports`, `binaries` — no image, no version
- so `ingressnightmare`'s purl requirement can never be satisfied by anything
  discovered at runtime

## The design

Ran already grades belief about *names*. From a live campaign:

```
entity provenance   : {operator: 2, inference: 5, action+inference: 2, action: 4}
meta.name_confidence: {derived: 4, authoritative: 1}
```

Extend the same idea to software identity. Three pieces.

### 1. A software fact on entities

```
software: [{purl, version, confidence, provenance, source}]
```

- `purl` per the package-url spec (`pkg:generic/redis@6.2.6`)
- `version` optional — absent is a real state, not an error
- `provenance` reuses the existing enum (`operator` | `inference` | `action`)
- `confidence` graded like `name_confidence`:
  - `derived` — inferred from a name, a port, or an image tag
  - `authoritative` — the service self-reported, or it was read from a spec

### 2. Effect kinds that write it

Add to the vocabulary, with support levels as the armory-vocabulary reference
does for existing kinds:

- `sys.software` — *parsed*, from stdout: `nmap -sV` output, a banner, an `INFO`
  response
- `k8s.workloadImage` — *parsed*, from container image references in the pod and
  deployment JSON already fetched and currently discarded

Attach them:

- `nmap-host-scan` gains `sys.software` alongside `network.discovery`
- `get-pods` / `get-deployments` gain `k8s.workloadImage`
- a new low-cost `fingerprint-service` action (banner grab / protocol probe)
  writes `sys.software` at `authoritative` confidence

**An image tag lands at `derived`, not `authoritative`.** `redis:6.2.6` is the
operator's assertion about an image, not an observation of what is running.

A port-to-service mapping may also write `sys.software` at `derived`. It must be
a *fact writer*, not a hidden rule inside applicability, so the guess is visible
and can be contradicted by better evidence.

### 3. Three-valued `requires`, matching `procedures[].status`

This is the part that lets clients act without inventing heuristics.

Ran already publishes per-procedure readiness as `ready` | `unknown` |
`unavailable` with a `reason`, and documents that `unknown` stays runnable.
Apply the same shape to a requirement whose supporting fact is absent or weak:

```json
"actionState": {
  "requirements": [
    {"key": "pkg:generic/redis",
     "status": "ready | unverified | excluded",
     "reason": "no software fact for this target",
     "evidence": {"confidence": "derived", "provenance": ["inference"]}}
  ]
}
```

- `ready` — fact present at `authoritative` confidence and the constraint matches
- `unverified` — fact absent, or present only at `derived` confidence
- `excluded` — fact present at `authoritative` confidence and it does not match

**`unverified` must not remove the action from the pool**, exactly as `unknown`
does not for procedures. It marks it, so a client can see that confirming is
cheaper than firing.

## Then retighten the two loose entries

```
exploit-redis-cve-2022-0543
  requires: {"kind": "System", "pkg:generic/redis": ["<6.2.7", ">=7.0.0 <7.0.1"]}
exploit-oopservability-agent-rce
  requires: {"exists": [{"kind": "AppService", "name": "oopservability-agent"}]}
```

(Use the genuinely affected ranges.) After this they are `unverified` on an
unfingerprinted target and `excluded` once a fingerprint says otherwise.

## Constraints

- **Reuse existing vocabulary.** `provenance` and `name_confidence` already
  exist; do not invent a parallel confidence scale.
- **`unverified` and `unknown` are never "false".** The armory-vocabulary
  reference already says this for procedures — extend that wording rather than
  restating it elsewhere.
- **Document new effect kinds** in `docs/book/src/reference/armory-vocabulary.md`
  with their support level, as existing kinds are.
- **Applicability rules never go in descriptions.** Descriptions are prose for
  humans; clients must not have to parse them.
- **Backwards compatible.** A client that ignores `actionState.requirements`
  behaves exactly as today.

## Small fixes worth making while in the armory

1. `install-package`'s `ubuntu` procedure declares `tool: apt` but runs
   `apt-get`.
2. `ranplant` vs `ran-implant`: `execute-via-get-node-proxy`,
   `start-ranplant-session` and `drop-ranplant-binary` use `ranplant`;
   `escape-container-via-copyfail-cve-2026-31431` uses `ran-implant` for the
   same tool. Unify. Ran has probed and recorded `ran-implant: absent`, so that
   procedure stays unavailable forever otherwise.
3. **Validate `procedure.tool` against the procedure's command at load time**
   (warn at minimum). `escape-container-via-ptrace` declared `tool: gdp` while
   running `gdb` — fixed on main, but a typo there silently removes an action
   from the game with no error anywhere, and clients now act on `requiredTool`.
4. `start-ranplant-session` declares `effects: None`. The action whose whole
   purpose is upgrading the session tells clients it achieves nothing, so
   nothing ever chooses it. Give it its session / exec-channel effect. (15 of 88
   actions declare no effects; this is the one that matters most.)
5. Probe `apt-get`, `apk`, `dnf`, `yum` during session bootstrap alongside
   `hostname`/`whoami`/`uname`. `install-package`'s procedures are `unknown` on
   every pod today, so choosing between `apt` and `apk` is a coin flip —
   `sh: 76: apk: not found` on a Debian pod. This is more reliable than reading
   `/etc/os-release`, which can be missing (scratch/distroless), at
   `/usr/lib/os-release` instead, unreadable without a shell, or simply wrong
   (a hardened image reporting `ID=debian` with apt stripped out).

## Technique and tactic disagree on five techniques

A technique determines its tactic, so a technique appearing under two tactics is
an inconsistency. Five of 33 distinct techniques in the armory do:

```
Indicator Removal      Resource Development (stop-listener, stop-redirector, kill-session)
                       Stealth              (delete-kubernetes-events)
Deploy Container       Execution / Credential Access
Ingress Tool Transfer  Command And Control / Lateral Movement
Create Account         Persistence / Credential Access
Unsecured Credentials  Credential Access / Discovery
```

Please resolve all five. `Indicator Removal` is the one with a measured cost, so
it is spelled out here; the others are listed so they are not missed.

### Indicator Removal — a decision, not a bug report

One of the two sides must move. Either is internally consistent:

**(a) Drop the technique from the three teardowns**, keeping
`Resource Development`. T1070's sub-techniques are all victim-side artifacts -
clearing logs, deleting dropped files, clearing command history.
`stop-redirector` changes nothing on the cluster and is not observable there. It
is the other end of the lifecycle that `create-listener` and `create-redirector`
begin, and those are already `Resource Development` / `Acquire Infrastructure`.

**(b) Keep the technique and move the three to `Stealth`**, alongside
`delete-kubernetes-events`. Defensible if a live C2 channel counts as an
observable indicator, so removing it is removal of that indicator.

Be aware of what (b) costs. Clients narrow by tactic, and the label then asserts
that tearing down our own access reduces detection risk on the target. On turn
72 of run `20260930T091752` a campaign chose `stop-redirector` over its
remaining work, reasoning "tearing down our own redirector is safe housekeeping
and reduces footprint", and cut the path its own commands were travelling. (b)
makes that reasoning correct according to the armory.

If (b) is chosen, the destructive-effect flag below stops being a nice-to-have.

## Nothing marks an effect as destructive

`c2.port-forward` and `c2.stop-port-forward` are both `support: event`, and the
only published difference between building and destroying is prose in
`processing` ("redirector-started event" / "redirector-stopped event").
`delete k8s.Pod` gets closer with `processing: "target removal"`, but that is
still prose.

A machine-readable property on the effect - `removes: true`, or similar - would
let a client refuse to destroy live infrastructure it depends on. Today the only
way to tell is to match a `stop-` prefix on the effect name, which is exactly
the kind of inference that breaks silently. This is the change that would have
prevented turn 72; the technique fix above only stops a client being actively
misled.

## Acceptance

- `GET /api/armory?targetId=<pod that is not redis>` returns
  `exploit-redis-cve-2022-0543` with its requirement `unverified` before
  fingerprinting and `excluded` after.
- A target running a redis image shows a `software` fact at `derived`
  confidence after `get-pods`, and `authoritative` after `fingerprint-service`.
- Clients reading only `actionState.status` and `procedures[]` see no
  behavioural change.
- No technique appears under two different tactics.
- An effect that removes something says so in a field, not in prose.
