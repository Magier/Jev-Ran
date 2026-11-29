// A stub DOM just real enough to run app.js end to end.
//
// Three UI bugs shipped that no Python test could see: a duplicate `const` that
// blanked the page, a restore-on-load that disabled every button, and controls
// going dead with nothing saying why. Grepping the source catches none of them.
// Prints one line per stage; the Python test asserts on the output.
import fs from "node:fs";
import vm from "node:vm";

const els = new Map();
function el(id) {
  if (!els.has(id)) els.set(id, {
    id, textContent: "", innerHTML: "", disabled: false, open: false,
    style: {}, dataset: {}, onclick: null,
    classList: { add(){}, remove(){}, toggle(){} },
    querySelectorAll: () => [], addEventListener(){}, appendChild(){},
    removeChild(){}, childElementCount: 0, scrollTop: 0, clientHeight: 0, scrollHeight: 0,
  });
  return els.get(id);
}
const status0 = {
  mode: "paused", phase: "waiting", started: false, waiting: "start",
  waitingTitle: "ready to start", detail: {}, stopped: false, permits: 0,
  checkpoints: [{ name: "state", label: "turn start", enabled: true },
                { name: "execute", label: "before executing", enabled: true }],
  can: { step: true, auto: true, pause: false, stop: true }, readOnly: false,
};
const routes = {
  "/api/meta": { apiVersion: 4, ranUrl: "http://x", objective: "o", jevModel: "m",
                 delegate: "d", dryRun: false, logPath: "l", controllable: true,
                 resettable: true, maxTurns: 50 },
  "/api/status": status0,
  "/api/reset": { cleared: { actions_in_history: 3, given_up_pairs: 1,
                             failed_procedures: 0, missing_tools: 0 } },
  "/api/control": status0,
};
let esHandle = null;
const sandbox = {
  console,
  document: {
    getElementById: el,
    documentElement: { style: { setProperty(){}, getPropertyValue: () => "360px" } },
    body: el("body"),
    querySelectorAll: () => [],
    addEventListener(){}, createElement: () => el("tmp"),
  },
  window: { addEventListener(){} },
  localStorage: {
    store: { "jev.stops": JSON.stringify(["state", "execute"]) },
    getItem(k){ return this.store[k] ?? null; }, setItem(k,v){ this.store[k]=v; },
  },
  confirm: () => true,
  EventSource: class { constructor(){ esHandle = this; } },
  fetch: async (url) => {
    const path = url.split("?")[0];
    if (path === "/api/reset" && globalThis.RESET_FAILS)
      return { ok: false, status: 500, json: async () => ({ error: "boom" }) };
    return { ok: true, status: 200, json: async () => routes[path] };
  },
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), sandbox);

const BTN = ["btnStep", "btnAuto", "btnPause", "btnStop", "btnReset"];
const snap = (label) =>
  console.log(label.padEnd(26), BTN.map((b) => `${b.slice(3)}=${el(b).disabled ? "OFF" : "on"}`).join(" "));

await new Promise((r) => setTimeout(r, 30));
snap("after boot");
await el("btnReset").onclick();
snap("after reset click");
esHandle.onmessage({ data: JSON.stringify({ kind: "harness.reset", cleared: routes["/api/reset"].cleared }) });
await new Promise((r) => setTimeout(r, 10));
snap("after harness.reset SSE");
esHandle.onmessage({ data: JSON.stringify({ kind: "campaign.end", reason: "Ran offers no applicable actions for the current state" }) });
await new Promise((r) => setTimeout(r, 10));
snap("after campaign.end SSE");
console.log("phase:", el("phase").innerHTML || el("phase").textContent);

// A campaign that broke must not look like one that finished. `ended: Jev
// unavailable: TypeSafeBadRequestError` was a grey badge in the corner.
esHandle.onmessage({ data: JSON.stringify({ kind: "campaign.end", fault: true,
  reason: "Jev rejected 3 consecutive requests: TypeSafeBadRequestError" }) });
await new Promise((r) => setTimeout(r, 10));
console.log("fault mode: ", el("mode").textContent, "|", el("mode").className);
console.log("fault phase:", el("phase").innerHTML || el("phase").textContent);
