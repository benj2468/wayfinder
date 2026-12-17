/*
 * The sandbox page (design 42 §3.4). Loads a preset, or a scenario from a
 * share link (`#s=…`, share.js), into the worker, steps it one animation frame
 * at a time, and draws each snapshot as a live view and two live charts. The
 * scenario on screen can be shared as a link or exported as a file. What is
 * drawn is computed by model.js; this file is the DOM half.
 *
 * Marks follow the lab's (lab.js): 2px series lines on hairline gridlines,
 * the setup diagram's blue for a live path and red for a dead node, text in
 * ink tokens only.
 */

import {
  PRESETS,
  SPEEDS,
  createHistory,
  createJamWatch,
  linkView,
  nextTarget,
  pathEdges,
  project,
} from "./model.js";
import {
  decodeShare,
  encodeShare,
  exportFile,
  opensOnHashChange,
} from "./share.js";

const NS = "http://www.w3.org/2000/svg";
const SERIES = ["#2a78d6", "#1baf7a", "#eda100", "#4a3aa7"];
const VIEW_W = 640;
const VIEW_PAD = 40;

const $ = (id) => document.getElementById(id);
const ui = {
  preset: $("sb-preset"),
  blurb: $("sb-blurb"),
  play: $("sb-play"),
  restart: $("sb-restart"),
  speed: $("sb-speed"),
  seed: $("sb-seed"),
  clock: $("sb-clock"),
  status: $("sb-status"),
  share: $("sb-share"),
  export: $("sb-export"),
  view: $("sb-view"),
  delivery: $("sb-delivery"),
  frames: $("sb-frames"),
};

function svg(tag, attrs = {}, text) {
  const node = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  if (text !== undefined) node.textContent = text;
  return node;
}

/* ------------------------------------------------------------- state -- */

const worker = new Worker(new URL("./worker.js", import.meta.url), {
  type: "module",
});

const state = {
  scenario: null, // the parsed preset or shared scenario
  json: null, // its text, as sent to the worker
  slug: null, // the preset's id, or "shared" for a scenario from a link
  inflight: null, // the type of the message with the worker
  note: null, // why a shared link was not opened, shown once the fallback loads
  endMs: 0,
  nowMs: 0,
  playing: false,
  pending: false, // a message is with the worker; send nothing more until it answers
  lastWall: null,
  history: null,
  view: null, // the static parts of the live view, built once per load
  jam: null, // which nodes a jammer is costing receptions (model.js)
  reload: false, // a load asked for while the worker was busy
  playAfterLoad: false, // Replay: start as soon as the reload answers
};

function setStatus(text, isError = false) {
  ui.status.textContent = text;
  ui.status.classList.toggle("sb-status--error", isError);
}

function setPlaying(on) {
  state.playing = on;
  state.lastWall = null;
  ui.play.textContent = on
    ? "Pause"
    : state.nowMs >= state.endMs && state.endMs
      ? "Replay"
      : "Run";
  ui.play.setAttribute("aria-pressed", String(on));
}

function send(msg) {
  state.pending = true;
  state.inflight = msg.type;
  worker.postMessage(msg);
}

function load() {
  if (!state.json) return;
  setPlaying(false);
  // One message in flight at a time, so a reply is always the answer to the
  // last thing sent; a load during a step waits for the step's reply.
  if (state.pending) {
    state.reload = true;
    return;
  }
  const seed = ui.seed.value.trim() === "" ? null : Number(ui.seed.value);
  if (
    seed !== null &&
    !(Number.isInteger(seed) && seed >= 0 && seed <= 0xffffffff)
  ) {
    // Refused: a Replay that asked for this load must not start the next one.
    state.playAfterLoad = false;
    setStatus("The seed must be a whole number from 0 to 4294967295.", true);
    return;
  }
  setStatus("Loading…");
  send({ type: "load", json: state.json, seed });
}

/** The seed the visitor chose, the file's when the box is empty, or
 * `undefined` when what is typed is not a seed. */
function chosenSeed() {
  const text = ui.seed.value.trim();
  if (text === "") return state.scenario.seed;
  const seed = Number(text);
  return Number.isInteger(seed) && seed >= 0 && seed <= 0xffffffff
    ? seed
    : undefined;
}

/** Drop a share link from the address bar once the page shows something
 * else, so the URL never names a scenario that is not on screen. */
function clearShareHash() {
  if (location.hash)
    history.replaceState(null, "", location.pathname + location.search);
}

const SHARED_OPTION = new Option("Shared link", "shared");

async function choosePreset(id) {
  const preset = PRESETS.find((p) => p.id === id) ?? PRESETS[0];
  SHARED_OPTION.remove();
  ui.preset.value = preset.id;
  state.slug = preset.id;
  ui.blurb.textContent = preset.blurb;
  setPlaying(false);
  setStatus("Loading…");
  try {
    const res = await fetch(`presets/${preset.id}.json`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    state.json = await res.text();
    state.scenario = JSON.parse(state.json);
  } catch (e) {
    setStatus(`Could not load the preset (${e.message}).`, true);
    return;
  }
  ui.seed.placeholder = String(state.scenario.seed);
  load();
}

/** Open the scenario a share link carries, or the default preset (with a
 * note saying why) when it carries one this page cannot open. */
async function openFromHash() {
  const shared = await decodeShare(location.hash);
  if (shared === null) return choosePreset(PRESETS[0].id);
  if (!shared.ok) return fallBack(shared.reason);
  setPlaying(false);
  ui.preset.append(SHARED_OPTION);
  ui.preset.value = "shared";
  state.slug = "shared";
  // The shared names and numbers are drawn with textContent only (§6).
  ui.blurb.textContent =
    "A scenario from a shared link. Press Run to play it, or pick a preset to leave it.";
  state.json = shared.json;
  state.scenario = shared.scenario;
  ui.seed.value = "";
  ui.seed.placeholder = String(state.scenario.seed);
  load();
}

function fallBack(reason) {
  clearShareHash();
  state.note = `${reason} Showing the default preset instead.`;
  return choosePreset(PRESETS[0].id);
}

async function share() {
  if (!state.scenario) return;
  const seed = chosenSeed();
  if (seed === undefined) {
    setStatus("The seed must be a whole number from 0 to 4294967295.", true);
    return;
  }
  const hash = await encodeShare({ ...state.scenario, seed });
  history.replaceState(null, "", hash);
  try {
    await navigator.clipboard.writeText(location.href);
    setStatus("Link copied. It holds the whole scenario and its seed.");
  } catch {
    setStatus("The link is in the address bar: copy it from there.");
  }
}

function exportScenario() {
  if (!state.scenario) return;
  const seed = chosenSeed();
  if (seed === undefined) {
    setStatus("The seed must be a whole number from 0 to 4294967295.", true);
    return;
  }
  const file = exportFile({ ...state.scenario, seed }, state.slug);
  const url = URL.createObjectURL(new Blob([file.text], { type: file.type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = file.name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
  setStatus(
    `Saved ${file.name}. wayfinder_sim.sandbox.load runs it in the full simulator.`,
  );
}

worker.onmessage = ({ data }) => {
  state.pending = false;
  const answered = state.inflight;
  state.inflight = null;
  if (state.reload) {
    // Superseded: whatever this answers is about the run being replaced.
    state.reload = false;
    load();
    return;
  }
  if (data.type === "error") {
    if (answered === "load" && state.slug === "shared") {
      // The engine refused the shared scenario (a §3.4 limit, an unknown
      // field): say why, and show the default rather than an empty page.
      fallBack(`The shared link could not be opened: ${data.reason}.`);
      return;
    }
    state.playAfterLoad = false;
    setPlaying(false);
    setStatus(data.reason, true);
    return;
  }
  if (data.type === "loaded") {
    state.endMs = data.endMs;
    state.history = createHistory(state.scenario);
    state.view = buildView(state.scenario);
    state.jam = createJamWatch();
    // The clock is back at zero: relabel, or a finished run's "Replay" stays.
    state.nowMs = data.snapshot.t_ms;
    setPlaying(false);
    setStatus(state.note ?? "Ready. Press Run.", state.note !== null);
    state.note = null;
    if (state.playAfterLoad) {
      state.playAfterLoad = false;
      setPlaying(true);
      setStatus("Running.");
    }
  }
  const snap = data.snapshot;
  state.nowMs = snap.t_ms;
  const sampled = state.history.push(snap);
  drawView(snap);
  if (sampled || data.type === "loaded") drawCharts();
  ui.clock.textContent = `${(snap.t_ms / 1000).toFixed(1)} s / ${(state.endMs / 1000).toFixed(0)} s`;
  if (data.finished) {
    setPlaying(false);
    setStatus("Run finished.");
  }
};

worker.onerror = (e) => {
  state.pending = false;
  setPlaying(false);
  setStatus(
    `The simulator stopped: ${e.message || "it failed to start"}.`,
    true,
  );
};

function frame(wall) {
  if (state.playing && !state.pending) {
    const dt = state.lastWall === null ? 0 : wall - state.lastWall;
    const speed = Number(ui.speed.value);
    const target = Math.min(nextTarget(state.nowMs, dt, speed), state.endMs);
    if (target > state.nowMs) send({ type: "run", tMs: target });
  }
  if (state.playing) state.lastWall = wall;
  requestAnimationFrame(frame);
}

/* --------------------------------------------------------- live view -- */

function buildView(scenario) {
  const all = scenario.nodes.concat(scenario.jammers ?? []);
  const p = project(all, VIEW_W, VIEW_PAD);
  const pos = new Map(
    scenario.nodes.map((n) => [n.name, { x: p.x(n), y: p.y(n) }]),
  );
  const root = svg("svg", {
    viewBox: `0 0 ${p.width} ${p.height}`,
    class: "lab-svg sb-view",
    role: "img",
    "aria-label": `${scenario.nodes.length} radios`,
  });
  const links = svg("g");
  const paths = svg("g");
  const marks = svg("g");
  root.append(links, paths, marks);

  const jammers = (scenario.jammers ?? []).map((j) => {
    const g = svg("g", { class: "sb-jammer" });
    const [cx, cy] = [p.x(j), p.y(j)];
    g.append(
      svg("circle", { class: "sb-jammer__ring", cx, cy, r: 16 }),
      svg("path", {
        class: "sb-jammer__mark",
        d: `M${cx} ${cy - 8}l7 13h-14z`,
      }),
    );
    marks.append(g);
    return {
      g,
      on: j.on_s * 1000,
      off: j.off_s === null ? Infinity : j.off_s * 1000,
    };
  });

  const nodes = new Map();
  for (const n of scenario.nodes) {
    const { x, y } = pos.get(n.name);
    const g = svg("g", { class: "sb-node" });
    g.append(
      svg("circle", { class: "lab-node", cx: x, cy: y, r: 7 }),
      svg("path", {
        class: "sb-node__x",
        d: `M${x - 4} ${y - 4}l8 8M${x + 4} ${y - 4}l-8 8`,
      }),
      svg(
        "text",
        { class: "lab-node__label", x, y: y + 26, "text-anchor": "middle" },
        n.name,
      ),
    );
    marks.append(g);
    nodes.set(n.name, g);
  }
  // The stream ends are the story's protagonists: draw them like the lab's
  // hq and team.
  for (const s of scenario.streams) {
    nodes.get(s.src)?.classList.add("sb-node--end");
    nodes.get(s.dst)?.classList.add("sb-node--end");
  }

  ui.view.replaceChildren(root);
  return { pos, links, paths, nodes, jammers };
}

function drawView(snap) {
  const v = state.view;
  const line = (a, b, attrs) => {
    const [p, q] = [v.pos.get(a), v.pos.get(b)];
    return p && q
      ? svg("line", { x1: p.x, y1: p.y, x2: q.x, y2: q.y, ...attrs })
      : null;
  };

  v.links.replaceChildren(
    ...linkView(snap)
      .map((l) =>
        line(l.a, l.b, {
          class: "sb-link",
          // Unmeasured links are drawn faint rather than hidden: the router
          // knows the neighbour, it just has no estimate yet.
          "stroke-opacity": (0.15 + 0.85 * (l.quality ?? 0)).toFixed(2),
        }),
      )
      .filter(Boolean),
  );
  v.paths.replaceChildren(
    ...[...pathEdges(snap)]
      .map((k) =>
        line(...k.split("|"), { class: "lab-route lab-route--after" }),
      )
      .filter(Boolean),
  );

  // A node is "jammed" while its jammed-reception counter has risen within
  // the charts' 2 s window: the footprint is where the jammer is actually
  // costing receptions, not a circle the radio model does not have.
  const jammed = state.jam.update(snap);
  for (const n of snap.nodes) {
    const g = v.nodes.get(n.name);
    g.classList.toggle("sb-node--dead", !n.up);
    g.classList.toggle("sb-node--jammed", jammed.has(n.name));
  }
  for (const j of v.jammers)
    j.g.classList.toggle(
      "sb-jammer--on",
      snap.t_ms >= j.on && snap.t_ms < j.off,
    );
}

/* ------------------------------------------------------------ charts -- */

function eventTimes(scenario) {
  const t = (scenario.events ?? []).map((e) => e.at_s);
  for (const j of scenario.jammers ?? []) {
    t.push(j.on_s);
    if (j.off_s !== null) t.push(j.off_s);
  }
  return t;
}

function lineChart(host, { series, yMax, yFmt, title }) {
  const W = Math.max(host.clientWidth, 280);
  const H = 200;
  const m = { l: 44, r: 12, t: 10, b: 28 };
  const xMax = state.endMs / 1000;
  const sx = (t) => m.l + (t / xMax) * (W - m.l - m.r);
  const sy = (v) => H - m.b - (v / yMax) * (H - m.t - m.b);
  const root = svg("svg", {
    width: W,
    height: H,
    class: "lab-svg",
    role: "img",
    "aria-label": title,
  });

  for (let i = 0; i <= 4; i++) {
    const v = (yMax * i) / 4;
    root.append(
      svg("line", {
        class: "sb-gridline",
        x1: m.l,
        x2: W - m.r,
        y1: sy(v),
        y2: sy(v),
      }),
      svg(
        "text",
        { class: "sb-tick", x: m.l - 6, y: sy(v) + 4, "text-anchor": "end" },
        yFmt(v),
      ),
    );
  }
  const step = xMax > 300 ? 60 : xMax > 120 ? 30 : 15;
  for (let t = 0; t <= xMax; t += step) {
    root.append(
      svg(
        "text",
        { class: "sb-tick", x: sx(t), y: H - 8, "text-anchor": "middle" },
        `${t} s`,
      ),
    );
  }
  for (const t of eventTimes(state.scenario)) {
    root.append(
      svg("line", {
        class: "sb-event",
        x1: sx(t),
        x2: sx(t),
        y1: m.t,
        y2: H - m.b,
      }),
    );
  }
  for (const s of series) {
    // A null breaks the line: no ratio is not a ratio of zero.
    let d = "";
    let pen = "M";
    for (const [t, v] of s.points) {
      if (v === null) {
        pen = "M";
        continue;
      }
      d += `${pen}${sx(t).toFixed(1)} ${sy(Math.min(v, yMax)).toFixed(1)}`;
      pen = "L";
    }
    root.append(
      svg("path", {
        class: s.cls ?? "sb-series",
        d,
        stroke: s.color ?? "none",
      }),
    );
  }
  host.replaceChildren(root);
}

function legend(host, items) {
  const ul = document.createElement("ul");
  ul.className = "lab-legend";
  for (const { label, color, cls } of items) {
    const li = document.createElement("li");
    const key = document.createElement("span");
    key.className = `lab-key ${cls ?? ""}`;
    if (color) key.style.background = color;
    li.append(key, document.createTextNode(label));
    ul.append(li);
  }
  host.append(ul);
}

function drawCharts() {
  const delivery = state.history
    .delivery()
    .map((s, i) => ({ ...s, color: SERIES[i % SERIES.length] }));
  lineChart(ui.delivery, {
    series: delivery,
    yMax: 1,
    yFmt: (v) => `${Math.round(v * 100)}%`,
    title: "Delivery ratio per stream over the last 2 s",
  });
  if (delivery.length > 1) legend(ui.delivery, delivery);

  // Twelve nodes would be twelve colours nobody can tell apart: each node is
  // a thin ink line, and the mean across nodes carries the series colour.
  const nodes = state.history.frames();
  const mean = {
    label: "mean",
    color: SERIES[0],
    points:
      nodes[0]?.points.map(([t], i) => {
        const vs = nodes.map((n) => n.points[i][1]).filter((v) => v !== null);
        return [
          t,
          vs.length ? vs.reduce((a, b) => a + b, 0) / vs.length : null,
        ];
      }) ?? [],
  };
  const peak = Math.max(
    1,
    ...nodes.flatMap((n) => n.points.map(([, v]) => v ?? 0)),
  );
  const yMax = Math.ceil(peak / 5) * 5;
  lineChart(ui.frames, {
    series: nodes
      .map((n) => ({ ...n, cls: "sb-series sb-series--node" }))
      .concat([mean]),
    yMax,
    yFmt: (v) => String(Math.round(v)),
    title: "Frames sent per second, each node and the mean",
  });
  legend(ui.frames, [
    { label: "each node", cls: "sb-key--node" },
    { label: "mean of nodes", color: SERIES[0] },
  ]);
}

/* -------------------------------------------------------------- wire -- */

for (const p of PRESETS) ui.preset.append(new Option(p.label, p.id));
for (const s of SPEEDS)
  ui.speed.append(new Option(`${s}×`, String(s), s === 10, s === 10));

ui.preset.addEventListener("change", () => {
  clearShareHash();
  choosePreset(ui.preset.value);
});
ui.share.addEventListener("click", share);
ui.export.addEventListener("click", exportScenario);
// A share link pasted into the address bar of an open sandbox. Any other
// fragment (the skip link's `#main`) leaves the page alone.
addEventListener("hashchange", () => {
  if (opensOnHashChange(location.hash)) openFromHash();
});
ui.seed.addEventListener("change", load);
ui.restart.addEventListener("click", load);
ui.play.addEventListener("click", () => {
  if (!state.history) return;
  if (state.nowMs >= state.endMs) {
    state.playAfterLoad = true;
    load();
    return;
  }
  setPlaying(!state.playing);
  setStatus(state.playing ? "Running." : "Paused.");
});
addEventListener("resize", () => state.history && drawCharts());

openFromHash();
requestAnimationFrame(frame);
