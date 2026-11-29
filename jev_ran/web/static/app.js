// Renders Journal records streamed from the harness. Mirrors the TUI: nothing is
// shown here that is not also written to the campaign log on disk.
const $ = (id) => document.getElementById(id);

// Must match server.API_VERSION. A dashboard process started before an upgrade
// serves this file from disk while its routes are the old ones, so the page has
// to notice rather than 404 on every click.
const EXPECTED_API = 5;

const state = {
  meta: {}, turn: 0, asking: null, askedAt: 0, verdict: null, route: null, known: {}, unknown: {}, control: null, ended: false,
  tactic: null, narrowing: null, tacticOf: {}, adjudication: null,
  totals: { executed: 0, failed: 0, abandoned: 0, givenUp: 0 },
  learned: [], entities: {},
};

const fmt = (n, d = 2) => (n === undefined || n === null ? "–" : Number(n).toFixed(d));

function bar(value, max, colour) {
  const pct = Math.max(0, Math.min(100, (Number(value) / max) * 100));
  return `<div class="bar"><i style="width:${pct}%;background:${colour}"></i></div>`;
}

function gauge(label, value, max, colour, suffix) {
  return `<div class="gauge"><span class="lbl">${label}</span>${bar(value, max, colour)}
          <span class="v">${fmt(value)}${suffix || ""}</span></div>`;
}

function placeholder() {
  return (state.control || {}).phase === "waiting"
    ? '<span class="muted">paused — press Step</span>'
    : '<span class="muted">…</span>';
}

function renderGauges() {
  const v = state.verdict;
  if (!v) { $("gauges").innerHTML = placeholder(); return; }
  const noiseColour = v.noise < 2 ? "var(--green)" : v.noise < 3 ? "var(--amber)" : "var(--red)";
  $("gauges").innerHTML =
    // Red below the threshold the loop actually waits at, which is 0.25 - not
    // 0.5, which is what it used to be and what this gauge still claimed.
    gauge("worth doing", v.proceed, 1,
          v.proceed >= (state.meta.waitBelow ?? 0.25) ? "var(--green)" : "var(--red)", "") +
    gauge("info gain", v.information_gain, 4, "var(--violet)", " /4") +
    gauge("coverage", v.coverage, 3, "var(--blue)", " /3") +
    gauge("noise", v.noise, 4, noiseColour, " /4") +
    gauge("decisive", v.decisiveness, 1, "var(--cyan)", "");
}

// The loop decides tactic first, then the action within it. Showing only the
// action hides why those twelve options were the ones on offer.
function renderTactic() {
  const box = $("tactic");
  const t = state.tactic, n = state.narrowing;
  if (!t && !n) { box.classList.remove("show"); return; }
  box.classList.add("show");

  if (!t) {
    // A pool small enough to show whole is never narrowed, so no tactic was
    // chosen and there is no decision to report. A row explaining why a row is
    // empty is worse than no row.
    box.classList.remove("show");
    box.innerHTML = "";
    return;
  }

  const probs = Object.entries((t.detail || {}).probabilities || {})
    .sort((a, b) => b[1] - a[1]).slice(0, 5);
  // How the shortlist actually broke down, since the tactic leads it rather
  // than filtering it.
  const tactics = Object.values(state.tacticOf);
  const inFocus = tactics.filter((x) => x === t.answer).length;
  const composition = tactics.length
    ? ` · ${inFocus} ${t.answer}, ${tactics.length - inFocus} other`
    : "";
  const narrowed = n && n.pool_size ? `${n.pool_size} → ${n.count}${composition}` : "";

  box.innerHTML =
    `<div class="fact"><span class="k">tactic</span>
       <span class="v">${t.answer}</span>
       <span class="muted">conf ${fmt(t.confidence)}</span>
       <span class="narrowed">${narrowed}</span></div>` +
    probs.map(([k, p]) =>
      `<div class="dist"><span class="p">${p.toFixed(3)}</span>
         <span class="n ${k === t.answer ? "win" : ""}" title="${k}">
           ${bar(p, 1, k === t.answer ? "var(--green)" : "#39405400")}${k}</span></div>`).join("");
}

function renderDecision() {
  const v = state.verdict;
  $("actionLabel").style.display = v ? "flex" : "none";
  if (!v) { $("action").innerHTML = placeholder(); $("route").innerHTML = "";
            $("dist").innerHTML = ""; return; }

  const r = state.route || {};
  const auto = r.decided_by === "jev";
  const cls = auto ? "exec" : "tie";
  const adj = state.adjudication;

  // Name the model and its pick. "tie-break by delegate" says neither, and the
  // action shown is already the delegate's choice, so it reads as if Jev chose.
  // Who chose this action, on the same line as the action itself.
  const who = auto ? "jev" : (adj && adj.model ? adj.model : (r.decided_by || "delegate"));
  // An abandoned action never reaches Ran. Without saying so the panel renders
  // it exactly like one about to run, and the only trace is a line in the log.
  const abandoned = r.action === "abandon";
  const badge = abandoned
    ? `<span class="pill blocked">not run</span> `
    : r.action === "execute" ? `<span class="pill ${cls}">${who}</span> ` : "";
  // The action that is actually going to run. When the delegate overrules,
  // that is *its* pick, not Jev's - showing `v.choice_key` here put Jev's
  // choice under the delegate's badge and hid what really ran.
  const chosen = r.chosen || (adj && adj.chosen) || v.choice_key;
  // What the action is being aimed at. `action->target` is one string in every
  // journal record, and reading the target off the end of it is not the same as
  // being told what the campaign is currently working on.
  const target = String(chosen || "").split("->")[1] || "";
  const known = state.entities[target] || {};
  $("target").innerHTML = target
    ? `${target}<span class="muted">${known.kind ? " · " + known.kind : ""}` +
      `${known.compromised ? " · compromised" : ""}` +
      `${known.access ? " · " + known.access : ""}</span>`
    : "–";
  $("action").innerHTML =
    `${badge}${chosen ?? "–"}` +
    `<span class="muted"> · ${v.n_options ?? "?"} options</span>`;

  let html = "";
  if (abandoned) {
    const why = (r.reasons || []).join("; ") || r.reason || "";
    html += `<div class="blocked-why">${why}</div>`;
  }

  // The call is announced before it is made, so the seconds it costs are
  // visible as they pass rather than appearing afterwards. Jev answered in
  // milliseconds; this is the part that makes a turn feel slow.
  if (state.asking) {
    const waited = ((Date.now() - state.askedAt) / 1000).toFixed(1);
    html += `<div class="asking"><span class="pill tie">${state.asking.model || "delegate"}</span>` +
      ` waiting on the language model · <b>${waited}s</b>` +
      `<div class="why">${state.asking.reason || ""}</div></div>`;
  }

  if (!auto && adj) {
    const jevTop = Object.entries(v.probabilities || {}).sort((a, b) => b[1] - a[1])[0];
    const overruled = jevTop && adj.chosen && jevTop[0] !== adj.chosen;
    // The action shown above is already the delegate's choice, so naming it
    // again here reads as though the two agreed. Only the displaced pick needs
    // stating.
    html += `<div class="adj">` +
      (overruled
        ? `<div><span class="muted">overruled Jev's pick</span> ` +
          `<b>${jevTop[0]}</b> <span class="muted">(${jevTop[1].toFixed(2)})</span></div>`
        : `<div>approves this pick</div>`) +
      (adj.seconds ? `<div class="why">cost ${adj.seconds}s of this turn</div>` : "") +
      (adj.summary ? `<div class="why">${adj.summary}</div>` : "") +
      // Verbatim, so an argument like "kubectl is already present in the pod"
      // can be checked against what was actually sent rather than guessed at.
      sentToModel(adj) +
      `</div>`;
  }
  $("route").innerHTML = html;

  const focus = (state.tactic || {}).answer;
  // Five. Beyond that the tail is all near-zero and reads as noise.
  const probs = Object.entries(v.probabilities || {}).sort((a, b) => b[1] - a[1]).slice(0, 5);
  $("dist").innerHTML = probs.map(([k, p]) => {
    const t = state.tacticOf[k];
    // Mark options from outside the chosen tactic: without this a Discovery
    // narrowing followed by a Privilege Escalation action looks like a bug.
    const tag = t
      ? `<span class="tag ${focus && t !== focus ? "other" : ""}">${t}</span>`
      : "";
    const won = k === chosen;
    return `<div class="dist"><span class="p">${p.toFixed(3)}</span>
       <span class="n ${won ? "win" : ""}" title="${k}">
         ${bar(p, 1, won ? "var(--cyan)" : "#39405400")}${tag}${k}</span>
     </div>`;
  }).join("");

  // State plainly when the winner came from the reserved slots.
  const chosenTactic = state.tacticOf[chosen];
  const stepLabel = $("actionKey");
  if (focus && chosenTactic && chosenTactic !== focus) {
    stepLabel.innerHTML = `action <span class="warn">· ${chosenTactic}</span>`;
  } else {
    stepLabel.textContent = "action";
  }
}

// Redraws while a delegate call is outstanding, so the number climbs instead of
// appearing once at the end.
let askingTimer = null;
function tickAsking() {
  clearInterval(askingTimer);
  askingTimer = setInterval(() => {
    if (!state.asking) { clearInterval(askingTimer); return; }
    renderDecision();
  }, 200);
}

function esc(text) {
  return String(text).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]);
}

// The exact prompt the delegate was given. It has always been in the journal;
// without it on screen there is no way to tell a model reasoning badly from a
// model reasoning correctly about something the harness got wrong - which is
// what "kubectl is already present in the pod" turned out to be.
function sentToModel(adj) {
  const prompt = (adj.exchange || {}).prompt;
  if (!prompt) return "";
  return `<details class="sent"><summary>what ${adj.model || "the delegate"} was sent` +
    ` <span class="muted">${prompt.length.toLocaleString()} chars</span></summary>` +
    `<pre>${esc(prompt)}</pre></details>`;
}

function renderCampaign() {
  const k = state.known, u = state.unknown, t = state.totals;
  const row = (key, val, cls) => `<div class="row"><span class="k">${key}</span><span class="v ${cls || ""}">${val}</span></div>`;
  $("campaign").innerHTML =
    row("observed", k.entities_observed ?? 0) +
    row("compromised", k.compromised_count ?? 0, (k.compromised_count ? "good" : "")) +
    row("executed", t.executed) +
    row("failed", t.failed, t.failed ? "bad" : "") +
    row("not run", t.abandoned, t.abandoned ? "warn" : "") +
    row("actions given up", t.givenUp, t.givenUp ? "warn" : "");

  const frontier = [...(u.unconfirmed_hypotheses || []), ...(u.never_targeted || [])];
  const ents = u.entities_never_targeted ?? 0;
  $("frontierCount").textContent = `${ents} entit${ents === 1 ? "y" : "ies"} untargeted`;
  const items = [];
  for (const id of (k.compromised || []).slice(0, 4)) {
    const e = state.entities[id] || {};
    items.push(`<li><span class="bad">●</span> ${id} <span class="muted">${e.kind || ""} ${e.access || ""}</span></li>`);
  }
  for (const id of frontier.slice(0, 10)) {
    if ((k.compromised || []).includes(id)) continue;
    const e = state.entities[id] || {};
    items.push(`<li><span class="warn">?</span> ${id} <span class="muted">${e.kind || ""}</span></li>`);
  }
  $("frontier").innerHTML = items.join("") || `<li class="muted">nothing observed yet</li>`;
}

function renderLearned() {
  $("learned").innerHTML = state.learned.length
    ? state.learned.slice(-12).map((l) => `<li>${l}</li>`).join("")
    : `<li class="muted">nothing yet</li>`;
}

const KIND_COLOUR = {
  "jev.decision": "var(--cyan)", "jev.subquestion": "var(--cyan)", "jev.assessment": "var(--cyan)",
  "delegate.call": "var(--violet)", "route.decision": "var(--amber)",
  "ran.request": "var(--blue)", "ran.response": "var(--blue)", "ran.event": "var(--green)",
  "error": "var(--red)",
};

function summarise(r) {
  switch (r.kind) {
    case "jev.decision":
      return `[${r.stance ?? "?"}] ${r.choice_key} dec=${fmt(r.decisiveness)} info=${fmt(r.information_gain, 1)} noise=${fmt(r.noise, 1)}`;
    case "route.decision":
      return `${r.action}${r.decided_by ? ` by ${r.decided_by}` : ""} ${r.reason ?? ""}`;
    case "delegate.call":
      return `${r.purpose}${r.model ? ` (${r.model})` : ""}` +
        `${r.chosen ? ` → ${r.chosen}` : ""} ${(r.summary ?? "").slice(0, 80)}`;
    case "ran.request": return `POST execute ${r.actionId} -> ${r.targetId}`;
    case "ran.response": return `http=${r.http_status} ${r.error ?? ""}`;
    case "jev.assessment":
      return `succeeded=${fmt(r.succeeded)} new_info=${fmt(r.new_information)} (${r.measured_by ?? "?"})`;
    case "candidates.built":
      return `${r.count}/${r.pool_size} actions${r.focus_tactic ? " tactic=" + r.focus_tactic : ""}`;
    case "jev.subquestion": return `${r.question}=${JSON.stringify(r.answer).slice(0, 70)}`;
    // What Ran pushed. Everything here happened without the harness asking.
    case "ran.event": return String(r.summary ?? r.event ?? "").slice(0, 110);
    // Only the re-read is worth a line; the first read of a turn is implied by
    // the turn itself.
    case "state.projected":
      return r.rebuilt ? `re-read after ${(r.changes || []).join(", ")}` : "";
    case "error": return String(r.error ?? "").slice(0, 110);
    case "campaign.end": return r.reason ?? "";
    default: return "";
  }
}

function log(r) {
  const el = document.createElement("div");
  const colour = KIND_COLOUR[r.kind] || "#6b7285";
  el.innerHTML = `<span class="t">${(r.ts || "").slice(11, 23)} t${r.turn}</span>
                  <span class="kind" style="color:${colour}"> ${r.kind}</span> ${summarise(r)}`;
  const box = $("log");
  const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 20;
  box.appendChild(el);
  while (box.childElementCount > 400) box.removeChild(box.firstChild);
  if (atBottom) box.scrollTop = box.scrollHeight;
}

function apply(r) {
  if (r.turn) { state.turn = r.turn; renderTurn(); }
  switch (r.kind) {
    case "state.projected": {
      const s = r.state || {};
      state.known = s.known || {};
      state.unknown = s.unknown || {};
      state.entities = Object.fromEntries((state.known.entities || []).map((e) => [e.id, e]));
      state.learned = (s.observed || {}).tooling_that_failed || state.learned;
      break;
    }
    case "jev.decision":
      // The new decision is here, so anything belonging to an older turn goes
      // now rather than at the start of the turn.
      if (state.tactic && state.tactic.turn !== r.turn) state.tactic = null;
      state.verdict = r;
      state.route = null;
      state.adjudication = null;
      break;
    case "turn.start":
      // Deliberately does not clear the decision. Blanking here and refilling
      // when Jev answers leaves the card empty for the whole call - seconds of
      // flicker, every turn. Each piece is replaced when its successor exists;
      // until then the previous turn's decision stays on screen, which is what
      // it describes.
      state.sentThisTurn = false;
      break;
    case "candidates.built":
      // Arrives with this turn's numbers, so it replaces rather than blanks.
      state.narrowing = r;
      // The shortlist is led by the chosen tactic but deliberately keeps slots
      // for others, so each option has to say which tactic it belongs to.
      state.tacticOf = Object.fromEntries((r.candidates || []).map((c) => [c.key, c.tactic]));
      break;
    case "jev.subquestion":
      if (r.question === "tactic") state.tactic = r;
      break;
    case "delegate.call":
      // Only the tie-break is a decision; the others fill arguments or narrate.
      if (r.purpose !== "adjudicate") break;
      if (r.phase === "asked") { state.asking = r; state.askedAt = Date.now(); tickAsking(); }
      else { state.asking = null; state.adjudication = r; }
      break;
    case "route.decision":
      state.route = r;
      // `executed` counts what reached Ran, not what was routed towards it: a
      // routed action can still be abandoned before anything is sent, and
      // counting the routing inflated the number by every blocked turn.
      if (r.action === "give-up") state.totals.givenUp++;
      if (r.action === "abandon") state.totals.abandoned++;
      break;
    case "ran.request":
      // Once per turn: a procedure fallback sends a second request for the
      // same decision.
      if (!state.sentThisTurn) { state.sentThisTurn = true; state.totals.executed++; }
      break;
    case "ran.response": if (r.error) state.totals.failed++; break;
    case "campaign.end":
      $("mode").textContent = r.fault ? "broke" : "ended";
      $("mode").className = r.fault ? "badge live" : "badge";
      state.ended = true;
      renderControls(state.control || {});
      // After renderControls, which writes its own phase text. Without this the
      // controls simply go dead and nothing says why, or what to do about it.
      //
      // A campaign that broke says so where the operator is already looking -
      // at the decisions - rather than in a grey badge in the corner. `ended:
      // Jev unavailable: TypeSafeBadRequestError` sat there unread.
      $("phase").innerHTML = r.fault
        ? `<span class="bad">${esc(r.reason || "stopped unexpectedly")}</span>`
        : `<span class="muted">${esc(r.reason || "ended")} — restart jev-ran to run again</span>`;
      break;
    case "control.status":
      renderControls(r);
      if (!state.verdict) { renderGauges(); renderDecision(); }
      return;   // pacing state is not a journal record; nothing else to redraw
    case "harness.turns":
      applyMaxTurns(r.maxTurns);
      return;   // not a journal record; nothing else to redraw
    case "harness.reset":
      // Everything on screen described the discarded campaign.
      state.verdict = null; state.route = null; state.tactic = null;
      state.narrowing = null; state.learned = [];
      state.known = {}; state.unknown = {}; state.entities = {};
      state.totals = { executed: 0, failed: 0, abandoned: 0, givenUp: 0 };
      break;
  }
  renderTactic(); renderGauges(); renderDecision(); renderCampaign(); renderLearned(); log(r);
}

// --- pacing controls -------------------------------------------------------
// The campaign starts paused: Ran often needs setting up first, and its own UI
// is right there on the left.
async function setStops() {
  const names = [...document.querySelectorAll("#stops input:checked")].map((i) => i.value);
  try { localStorage.setItem("jev.stops", JSON.stringify(names)); } catch { /* private */ }
  await control("stops", names);
}

function renderStops(checkpoints) {
  if (!checkpoints) return;
  const box = $("stops");
  // Rebuild only when the set changes, or typing a checkbox would fight the
  // stream of status updates.
  const signature = checkpoints.map((c) => `${c.name}:${c.enabled}`).join("|");
  if (box.dataset.sig === signature) return;
  box.dataset.sig = signature;
  box.innerHTML = checkpoints.map((c) =>
    `<label><input type="checkbox" value="${c.name}" ${c.enabled ? "checked" : ""}>` +
    `${c.label}</label>`).join("");
  box.querySelectorAll("input").forEach((i) => i.addEventListener("change", setStops));
}

async function control(action, stops) {
  // Changing where it stops is not pacing: it must not blank the buttons, and
  // its response is authoritative immediately. Restoring saved stop points runs
  // before the EventSource exists, so a pacing-style handoff to SSE left every
  // button disabled for the rest of the session.
  const pacing = action !== "stops";
  // Show the request landing straight away. The POST response reports the state
  // at the moment it was handled, which for a step is still the checkpoint being
  // released - rendering it verbatim redraws the same "waiting at ..." and looks
  // as though the click did nothing. The authoritative update arrives over SSE
  // once the campaign actually wakes.
  if (pacing) busy(action);
  try {
    const r = await fetch("/api/control", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(stops ? { action, stops } : { action }),
    });
    if (!r.ok) {
      const e = await r.json().catch(() => ({}));
      await recover(
        r.status === 404
          ? "control API missing — restart jev-ran"
          : e.error || `control failed: HTTP ${r.status}`
      );
      return;
    }
    if (!pacing) renderControls(await r.json());
  } catch (err) { await recover(String(err)); }
}

function busy(action) {
  const said = { step: "stepping…", auto: "starting…", pause: "pausing…", stop: "stopping…" };
  $("phase").textContent = said[action] || "";
  for (const id of ["btnStep", "btnAuto", "btnPause", "btnStop"]) $(id).disabled = true;
}

// A failed control must never leave the panel dead: re-read the authoritative
// state and put the buttons back.
async function recover(message) {
  $("phase").innerHTML = `<span class="bad">${message}</span>`;
  try {
    renderControls(await (await fetch("/api/status")).json());
  // Restore the operator's chosen stop points for this browser.
  try {
    const saved = JSON.parse(localStorage.getItem("jev.stops") || "null");
    if (Array.isArray(saved)) await control("stops", saved);
  } catch { /* private mode, or nothing saved */ }
  $("btnReset").disabled = !state.meta.resettable;
  } catch {
    for (const id of ["btnStep", "btnAuto", "btnPause", "btnStop"]) $(id).disabled = false;
  }
  $("phase").innerHTML = `<span class="bad">${message}</span>`;
}

// Nothing here restates the phase: the card's own title already reads
// "Pacing · between". Only what the title cannot say belongs in this line, and
// on most turns that is nothing at all.
const PHASE_TEXT = {
  ready: "", waiting: "", between: "", running: "", stopped: "",
};

function renderControls(st) {
  if (!state.meta.controllable) { $("controlCard").style.display = "none"; return; }
  state.control = st;
  const phase = state.ended ? "stopped" : (st.phase || "ready");
  // Enablement comes from the server so every tab agrees and the rules live
  // next to the behaviour they describe.
  const can = state.ended ? {} : (st.can || {});

  $("modeLabel").textContent = `· ${phase}`;
  // A campaign held because it ran out of turns needs a number, not a Step, and
  // the pacing buttons alone do not say that.
  // A campaign waiting on purpose must not read as a campaign stuck. The
  // budget needs a number rather than a Step; waiting needs the world to move.
  // `idle` outranks the phase: an unattended run holds no gate, so the phase
  // says `running` throughout a wait the campaign chose to take.
  // The reason already says it is waiting; prefixing it said so twice. Clamped
  // to two lines, with the whole of it on hover, so a long one cannot push the
  // buttons down.
  const why =
    st.waiting === "budget" ? "raise max turns to continue"
    : st.waiting === "idle" ? st.waitingTitle || "waiting for something to change"
    : st.idle || PHASE_TEXT[phase] || "";
  $("phase").textContent = why;
  $("phase").title = why;
  $("btnStops").classList.toggle("on", !$("stopsWrap").hidden);
  $("phase").classList.toggle("idle", Boolean(st.idle) || st.waiting === "idle");
  $("btnAuto").classList.toggle("on", phase === "running");
  $("btnStep").classList.toggle("on", phase === "waiting");
  renderStops(st.checkpoints);

  $("btnStep").disabled = !can.step;
  $("btnAuto").disabled = !can.auto;
  $("btnPause").disabled = !can.pause;
  $("btnStop").disabled = !can.stop;

  const box = $("waiting");
  if (st.waiting && phase === "waiting") {
    box.classList.add("show");
    // The gate's name, not its explanation. `waiting at nothing worth doing yet
    // (worth_doing=0.20, below 0.25); waiting for something to change` is a
    // sentence where a label belongs, and the phase line above already carries
    // the reason.
    $("waitName").textContent = st.waiting;
    $("waitName").title = st.waitingTitle || "";
    $("waitDetail").textContent = st.detail ? JSON.stringify(st.detail, null, 2).slice(0, 4000) : "";
  } else {
    box.classList.remove("show");
    box.open = false;
  }
}

// Ran's campaign can be reset from the embedded UI, which leaves the harness
// holding knowledge about entities that no longer exist. There is no signal for
// that, so the sync is explicit.
async function resetHarness() {
  if (!confirm("Reset harness state? History, given-up actions, failed procedures "
               + "and missing tools are forgotten.")) return;
  try {
    const r = await fetch("/api/reset", { method: "POST" });
    if (!r.ok) { await recover(`reset failed: HTTP ${r.status}`); return; }
    const { cleared } = await r.json();
    // Report into the phase line rather than a dedicated row; it is transient.
    $("phase").innerHTML =
      `<span class="good">reset · ${cleared.actions_in_history} actions, ` +
      `${cleared.given_up_pairs} given up, ${cleared.failed_procedures} procedures, ` +
      `${cleared.missing_tools} tools</span>`;
  } catch (err) { await recover(String(err)); }
}

// Blank means no limit. A campaign should not end because of a number nobody
// chose, so the budget is editable while it runs and `0` lifts it.
async function setMaxTurns() {
  const raw = $("maxTurns").value.trim();
  const turns = raw === "" ? 0 : Math.max(0, parseInt(raw, 10) || 0);
  try {
    const r = await fetch("/api/turns", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ maxTurns: turns }),
    });
    if (!r.ok) { await recover(`turn budget failed: HTTP ${r.status}`); return; }
    applyMaxTurns((await r.json()).maxTurns);
  } catch (err) { await recover(String(err)); }
}

function applyMaxTurns(turns) {
  state.meta.maxTurns = turns;
  // Not while it is focused, or the value fights what is being typed.
  if (document.activeElement !== $("maxTurns")) $("maxTurns").value = turns || "";
  renderTurn();
}

function renderTurn() {
  const t = state.turn;
  if (t) $("turn").textContent = `turn ${t}${state.meta.maxTurns ? "/" + state.meta.maxTurns : ""}`;
}

function initControls() {
  $("btnReset").onclick = resetHarness;
  $("maxTurns").onchange = setMaxTurns;
  // Always collapsed on load: the payload is for the occasional look, and the
  // decision panels below it are what the screen is for.
  $("waiting").open = false;
  // Behind a gear rather than a disclosure in the flow: expanding it used to
  // push the pacing buttons down, and it sat right where the cursor already
  // was, so it got opened by accident far more often than on purpose.
  $("btnStops").onclick = () => {
    const box = $("stopsWrap");
    box.hidden = !box.hidden;
    $("btnStops").classList.toggle("on", !box.hidden);
  };
  $("btnStep").onclick = () => control("step");
  $("btnAuto").onclick = () => control("auto");
  $("btnPause").onclick = () => control("pause");
  $("btnStop").onclick = () => {
    if (confirm("Stop the campaign? It cannot be resumed.")) control("stop");
  };
  document.addEventListener("keydown", (e) => {
    if (e.target.tagName === "INPUT" || e.metaKey || e.ctrlKey || e.altKey) return;
    const can = (state.control || {}).can || {};
    if (e.key === "n" && can.step) control("step");
    else if (e.key === "a" && can.auto) control("auto");
    else if (e.key === "p" && can.pause) control("pause");
  });
}

// --- resizable split -------------------------------------------------------
// The iframe swallows pointer events once the cursor crosses into it, so the
// drag is tracked with pointer capture on the handle and the iframe is made
// pointer-transparent for the duration.
const ASIDE_MIN = 320, ASIDE_MAX_FRACTION = 0.7, ASIDE_DEFAULT = 480;

function setAside(px) {
  const max = Math.max(ASIDE_MIN, window.innerWidth * ASIDE_MAX_FRACTION);
  const width = Math.round(Math.min(max, Math.max(ASIDE_MIN, px)));
  document.documentElement.style.setProperty("--aside", width + "px");
  return width;
}

function initSplitter() {
  const handle = $("splitter");
  let saved = Number(localStorage.getItem("jev.asideWidth"));
  setAside(Number.isFinite(saved) && saved > 0 ? saved : ASIDE_DEFAULT);

  const save = (px) => {
    try { localStorage.setItem("jev.asideWidth", String(px)); } catch { /* private mode */ }
  };

  handle.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    handle.setPointerCapture(e.pointerId);
    handle.classList.add("dragging");
    document.body.classList.add("resizing");
  });

  handle.addEventListener("pointermove", (e) => {
    if (!handle.hasPointerCapture(e.pointerId)) return;
    setAside(window.innerWidth - e.clientX);
  });

  const end = (e) => {
    if (!handle.hasPointerCapture?.(e.pointerId)) return;
    handle.releasePointerCapture(e.pointerId);
    handle.classList.remove("dragging");
    document.body.classList.remove("resizing");
    save(parseInt(getComputedStyle(document.documentElement).getPropertyValue("--aside"), 10));
  };
  handle.addEventListener("pointerup", end);
  handle.addEventListener("pointercancel", end);

  handle.addEventListener("dblclick", () => save(setAside(ASIDE_DEFAULT)));

  handle.addEventListener("keydown", (e) => {
    const step = e.shiftKey ? 48 : 16;
    const current = parseInt(getComputedStyle(document.documentElement).getPropertyValue("--aside"), 10);
    if (e.key === "ArrowLeft") save(setAside(current + step));
    else if (e.key === "ArrowRight") save(setAside(current - step));
    else if (e.key === "Home") save(setAside(ASIDE_DEFAULT));
    else return;
    e.preventDefault();
  });

  // Keep the panel within bounds when the window shrinks.
  window.addEventListener("resize", () => {
    setAside(parseInt(getComputedStyle(document.documentElement).getPropertyValue("--aside"), 10));
  });
}

async function boot() {
  initSplitter();
  initControls();
  state.meta = await (await fetch("/api/meta")).json();
  if ((state.meta.apiVersion || 1) !== EXPECTED_API) {
    await recover(`page v${EXPECTED_API}, server v${state.meta.apiVersion || 1} — `
                  + "restart jev-ran");
  }
  $("ran").src = state.meta.ranUrl;
  // The objective is set once and read rarely; a tooltip keeps it without
  // spending three lines of a narrow column on it.
  $("brand").title = state.meta.objective || "";
  if (state.meta.guidance) {
    $("objective").style.display = "";
    $("objective").innerHTML = `<span class="steer">steer: ${state.meta.guidance}</span>`;
  }
  $("model").textContent = state.meta.jevModel;
  $("delegate").textContent = `delegate: ${state.meta.delegate}`;
  $("mode").textContent = state.meta.dryRun ? "DRY RUN" : "LIVE";
  $("mode").className = "badge " + (state.meta.dryRun ? "dry" : "live");
  $("logPath").textContent = state.meta.logPath || "";
  renderControls(await (await fetch("/api/status")).json());
  // Restore the operator's chosen stop points for this browser.
  try {
    const saved = JSON.parse(localStorage.getItem("jev.stops") || "null");
    if (Array.isArray(saved)) await control("stops", saved);
  } catch { /* private mode, or nothing saved */ }
  $("btnReset").disabled = !state.meta.resettable;
  $("maxTurns").disabled = !state.meta.turnsEditable;
  applyMaxTurns(state.meta.maxTurns || 0);

  const es = new EventSource("/api/stream");
  es.onmessage = (e) => { try { apply(JSON.parse(e.data)); } catch (err) { console.error(err, e.data); } };
  es.onerror = () => { $("turn").textContent = "disconnected"; };
}
boot();
