/*
 * The sandbox page (design 42 §3.4). Loads a preset, or a scenario from a
 * share link (`#s=…`, share.js), into the worker, steps it one animation frame
 * at a time, and draws each snapshot as a live view and two live charts. The
 * scenario on screen can be shared as a link or exported as a file, and
 * edited on the field: nodes and jammers placed, dragged and deleted,
 * streams drawn between two nodes, and a node's kill/revive events or a
 * jammer's on/off times set in the inspector (edit.js decides what each edit
 * does). What is drawn is computed by
 * model.js; this file is the DOM half.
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
  withinView,
} from "./model.js";
import {
  decodeShare,
  encodeShare,
  exportFile,
  labScenario,
  labSource,
  opensOnHashChange,
} from "./share.js";
import {
  BLANK,
  addEvent,
  addJammer,
  addNode,
  addStream,
  blankScenario,
  deleteItem,
  editGate,
  moveItem,
  nodeDetails,
  parseSeed,
  parseTime,
  removeEvent,
  removeStream,
  SEED_ERROR,
  setJammerTimes,
} from "./edit.js";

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
  tools: document.querySelectorAll('input[name="sb-tool"]'),
  inspect: $("sb-inspect"),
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
  slug: null, // the preset's id, "shared" for a scenario from a link, the lab's slug for a lab result, "custom" once edited
  link: null, // "The shared link" or "The lab link" while the scenario on screen came from one
  inflight: null, // the type of the message with the worker
  note: null, // { text, error } to show once the next load answers
  tool: "select", // the editor's tool: select (drag), node, jammer, stream, delete
  streamFrom: null, // the Add stream tool's first node, until the second is clicked
  inspect: null, // the mark the inspector is open on: { kind: "node", name } or { kind: "jammer", index }
  keepFrame: false, // the next load is an edit: keep the view's frame if it fits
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
  const seed = parseSeed(ui.seed.value);
  if (seed === undefined) {
    // Refused: a Replay that asked for this load must not start the next one.
    state.playAfterLoad = false;
    setStatus(SEED_ERROR, true);
    return;
  }
  setStatus("Loading…");
  send({ type: "load", json: state.json, seed });
}

/** The seed the visitor chose, the file's when the box is empty, or
 * `undefined` when what is typed is not a seed. */
function chosenSeed() {
  const seed = parseSeed(ui.seed.value);
  return seed === null ? state.scenario.seed : seed;
}

/** Drop a share link or a lab link from the address bar once the page
 * shows something else, so the URL never names a scenario that is not on
 * screen. */
function clearShareHash() {
  const params = new URLSearchParams(location.search);
  if (!location.hash && !params.has("lab")) return;
  params.delete("lab");
  const search = params.toString();
  history.replaceState(
    null,
    "",
    location.pathname + (search ? `?${search}` : ""),
  );
}

const SHARED_OPTION = new Option("Shared link", "shared");
const LAB_OPTION = new Option("From the lab", "lab");
const EDITED_OPTION = new Option("Your design", "custom");

async function choosePreset(id) {
  const preset =
    id === BLANK.id ? BLANK : (PRESETS.find((p) => p.id === id) ?? PRESETS[0]);
  SHARED_OPTION.remove();
  LAB_OPTION.remove();
  EDITED_OPTION.remove();
  ui.preset.value = preset.id;
  state.slug = preset.id;
  state.link = null;
  ui.blurb.textContent = preset.blurb;
  state.keepFrame = false; // a preset gets its own frame, not an edit's
  state.inspect = null;
  state.streamFrom = null;
  setPlaying(false);
  setStatus("Loading…");
  try {
    // Blank is the default preset's radio and router with nothing on it.
    const file = preset === BLANK ? PRESETS[0].id : preset.id;
    const res = await fetch(`presets/${file}.json`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    state.scenario =
      preset === BLANK ? blankScenario(JSON.parse(text)) : JSON.parse(text);
    state.json = preset === BLANK ? JSON.stringify(state.scenario) : text;
  } catch (e) {
    setStatus(`Could not load the preset (${e.message}).`, true);
    return;
  }
  ui.seed.placeholder = String(state.scenario.seed);
  load();
}

/** Put an edited scenario on screen: it becomes "Your design", any share
 * link in the address bar no longer describes it, and the run restarts. */
function commit(scenario, message) {
  state.scenario = scenario;
  state.json = JSON.stringify(scenario);
  if (state.slug !== "custom") {
    state.slug = "custom";
    state.link = null;
    SHARED_OPTION.remove();
    LAB_OPTION.remove();
    ui.preset.append(EDITED_OPTION);
    ui.preset.value = "custom";
    ui.blurb.textContent =
      "Your design. Every edit restarts the run; Share link or Export JSON keeps it.";
  }
  clearShareHash();
  state.note = { text: message, error: false };
  state.keepFrame = true;
  load();
}

/** Open the scenario a share link carries, else the lab result a `?lab=`
 * link names, else the default preset; with a note saying why when the
 * link names one this page cannot open. A share link wins over a lab link:
 * it is the newer of the two in the address bar. */
async function openFromHash() {
  const shared = await decodeShare(location.hash);
  if (shared === null) return openFromLab();
  if (!shared.ok) return fallBack(shared.reason);
  // The shared names and numbers are drawn with textContent only (§6).
  openLinked({
    option: SHARED_OPTION,
    slug: "shared",
    link: "The shared link",
    blurb:
      "A scenario from a shared link. Press Run to play it, or pick a preset to leave it.",
    ...shared,
  });
}

/** Open the scenario a lab result published (design 42 §3.3, lab →
 * sandbox), fetched from this origin's `/sim/data/` only (`labSource`). */
async function openFromLab() {
  const source = labSource(location.search);
  if (source === null) return choosePreset(PRESETS[0].id);
  if (!source.ok) return fallBack(source.reason);
  setStatus("Loading…");
  let lab;
  try {
    const res = await fetch(source.url);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    lab = labScenario(await res.json());
  } catch (e) {
    return fallBack(`The lab link could not be opened (${e.message}).`);
  }
  if (!lab.ok) return fallBack(lab.reason);
  openLinked({
    option: LAB_OPTION,
    slug: source.slug,
    link: "The lab link",
    blurb: `From the lab: ${lab.title}. The real router over the sandbox's simpler radio, so the run differs in detail from the lab's. Press Run to play it, or pick a preset to leave it.`,
    ...lab,
  });
}

/** Put a scenario from a link on screen, under its own menu entry. */
function openLinked({ option, slug, link, blurb, json, scenario }) {
  setPlaying(false);
  EDITED_OPTION.remove();
  SHARED_OPTION.remove();
  LAB_OPTION.remove();
  ui.preset.append(option);
  ui.preset.value = option.value;
  state.slug = slug;
  state.link = link;
  ui.blurb.textContent = blurb;
  state.json = json;
  state.scenario = scenario;
  state.keepFrame = false;
  ui.seed.value = "";
  ui.seed.placeholder = String(state.scenario.seed);
  load();
}

function fallBack(reason) {
  clearShareHash();
  state.note = {
    text: `${reason} Showing the default preset instead.`,
    error: true,
  };
  return choosePreset(PRESETS[0].id);
}

async function share() {
  if (!state.scenario) return;
  const seed = chosenSeed();
  if (seed === undefined) {
    setStatus(SEED_ERROR, true);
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
    setStatus(SEED_ERROR, true);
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
    if (answered === "load" && state.link) {
      // The engine refused the linked scenario (a §3.4 limit, an unknown
      // field): say why, and show the default rather than an empty page.
      fallBack(`${state.link} could not be opened: ${data.reason}.`);
      return;
    }
    state.playAfterLoad = false;
    state.note = null;
    setPlaying(false);
    setStatus(data.reason, true);
    return;
  }
  if (data.type === "loaded") {
    state.endMs = data.endMs;
    state.history = createHistory(state.scenario);
    state.view = buildView(
      state.scenario,
      state.keepFrame ? state.view?.proj : null,
    );
    state.keepFrame = false;
    state.jam = createJamWatch();
    // The view was rebuilt, so a half-drawn stream's highlight is gone; and
    // the inspector shows the scenario now loaded, or closes if its mark went.
    state.streamFrom = null;
    renderInspector();
    // The clock is back at zero: relabel, or a finished run's "Replay" stays.
    state.nowMs = data.snapshot.t_ms;
    setPlaying(false);
    setStatus(state.note?.text ?? "Ready. Press Run.", !!state.note?.error);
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

/** The live view's static parts. `frame` is the projection to keep (after
 * an edit), used only while every mark still fits in it. */
function buildView(scenario, frame = null) {
  const all = scenario.nodes.concat(scenario.jammers ?? []);
  // At least one radio range across, so a lone node leaves room to place
  // the next one within reach of it. An empty field (Blank) is 2.5 ranges
  // across, so the range ring of the first node placed fits in the view;
  // the frame then stays put while the design grows inside it.
  const range = scenario.radio.max_range_m;
  const p =
    frame && withinView(frame, all)
      ? frame
      : project(all, VIEW_W, VIEW_PAD, {
          minSpan: all.length ? range : 2.5 * range,
        });
  const pos = new Map(
    scenario.nodes.map((n) => [n.name, { x: p.x(n), y: p.y(n) }]),
  );
  const root = svg("svg", {
    viewBox: `0 0 ${p.width} ${p.height}`,
    class: "lab-svg sb-view",
    role: "img",
    "aria-label": `${scenario.nodes.length} radios`,
    "data-tool": state.tool,
  });
  const rings = svg("g");
  const links = svg("g");
  const paths = svg("g");
  const marks = svg("g");
  root.append(rings, links, paths, marks);
  if (scenario.nodes.length === 0) {
    root.append(
      svg(
        "text",
        {
          class: "sb-hint",
          x: p.width / 2,
          y: p.height / 2,
          "text-anchor": "middle",
        },
        "Pick Add node, then click here to place a radio.",
      ),
    );
  }

  const jammers = (scenario.jammers ?? []).map((j, i) => {
    const g = svg("g", { class: "sb-jammer", "data-jammer": i });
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
    const g = svg("g", { class: "sb-node", "data-node": n.name });
    // A node's radio range on hover, to place the next one within reach.
    g.addEventListener("pointerenter", () =>
      rings.replaceChildren(
        svg("circle", {
          class: "sb-range",
          cx: x,
          cy: y,
          r: scenario.radio.max_range_m * p.scale,
        }),
      ),
    );
    g.addEventListener("pointerleave", () => rings.replaceChildren());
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
  // `scenario` is what these marks draw: editGate compares it with
  // state.scenario before an edit reads a mark off this view.
  return { scenario, root, proj: p, pos, links, paths, nodes, jammers };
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

/* ------------------------------------------------------------ editor -- */

/** The view's own coordinates (its viewBox) under a pointer event. */
function viewPoint(e) {
  const m = state.view.root.getScreenCTM();
  if (!m) return null;
  const pt = new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse());
  return { x: pt.x, y: pt.y };
}

/** Whether an edit may act now; says why on the status line if not. */
function mayEdit() {
  const gate = editGate({
    view: state.view,
    scenario: state.scenario,
    seedText: ui.seed.value,
  });
  if (!gate.ok) setStatus(gate.reason, true);
  return gate.ok;
}

/** The node or jammer a pointer event landed on, as an edit.js ref. */
function itemAt(e) {
  const g = e.target.closest?.("[data-node],[data-jammer]");
  if (!g) return null;
  return g.dataset.node !== undefined
    ? { kind: "node", name: g.dataset.node, g }
    : { kind: "jammer", index: Number(g.dataset.jammer), g };
}

let drag = null; // { ref, from, pointerId, view } while a mark is being dragged

function onPointerDown(e) {
  if (!state.view || !state.scenario || e.button > 0) return;
  // The select tool's plain click changes nothing, so only a press that would
  // edit (any press with another tool, or on a mark) is gated.
  if ((state.tool !== "select" || itemAt(e)) && !mayEdit()) return;
  const at = viewPoint(e);
  if (!at) return;
  const item = itemAt(e);
  const world = state.view.proj.toWorld(at.x, at.y);

  if (state.tool === "delete") {
    if (!item) return;
    const out = deleteItem(state.scenario, item);
    // A jammer's index is its place in the list, which a delete shifts.
    if (item.kind === "jammer" && state.inspect?.kind === "jammer")
      state.inspect = null;
    const what = item.kind === "node" ? item.name : "the jammer";
    const count = (k, word) => `${k} ${word}${k === 1 ? "" : "s"}`;
    const also = [
      out.dropped.streams && count(out.dropped.streams, "stream"),
      out.dropped.events && count(out.dropped.events, "event"),
    ].filter(Boolean);
    commit(
      out.scenario,
      also.length
        ? `Deleted ${what}, and the ${also.join(" and ")} that named it.`
        : `Deleted ${what}.`,
    );
    return;
  }
  if (state.tool === "stream") {
    pickStreamEnd(item?.kind === "node" ? item : null);
    return;
  }
  if (state.tool === "node" || state.tool === "jammer") {
    if (item) return; // a click on a mark is not a place on the field
    const out =
      state.tool === "node"
        ? addNode(state.scenario, world)
        : addJammer(state.scenario, world);
    if (!out.ok) {
      setStatus(out.reason, true);
      return;
    }
    commit(
      out.scenario,
      state.tool === "node"
        ? `Placed ${out.name}. Press Run to see it join the mesh.`
        : "Placed a jammer, on for the whole run.",
    );
    return;
  }
  if (!item) return;
  e.preventDefault();
  state.view.root.setPointerCapture(e.pointerId);
  drag = { ref: item, from: at, pointerId: e.pointerId, view: state.view };
}

function onPointerMove(e) {
  if (!drag || e.pointerId !== drag.pointerId) return;
  const at = viewPoint(e);
  if (!at) return;
  drag.ref.g.setAttribute(
    "transform",
    `translate(${at.x - drag.from.x} ${at.y - drag.from.y})`,
  );
}

function onPointerUp(e) {
  if (!drag || e.pointerId !== drag.pointerId) return;
  const { ref, from, view } = drag;
  drag = null;
  // The view was rebuilt under the drag (a run reloaded): the mark being
  // dragged is gone from the screen, and its ref may name something else.
  if (view !== state.view) {
    ref.g.removeAttribute("transform");
    return;
  }
  const at = viewPoint(e);
  // A press without a move is a click, not a drag: leave the scenario alone
  // and open the inspector on the mark.
  if (at && Math.hypot(at.x - from.x, at.y - from.y) < 3) {
    ref.g.removeAttribute("transform");
    state.inspect =
      ref.kind === "node"
        ? { kind: "node", name: ref.name }
        : { kind: "jammer", index: ref.index };
    renderInspector();
    return;
  }
  if (!at || !mayEdit()) {
    ref.g.removeAttribute("transform");
    return;
  }
  // Where the mark was in metres, plus how far the pointer went in metres:
  // grabbing a mark off its centre does not make it jump.
  const p = state.view.proj;
  const was =
    ref.kind === "node"
      ? state.scenario.nodes.find((n) => n.name === ref.name)
      : state.scenario.jammers[ref.index];
  const to = {
    x: was.x + (at.x - from.x) / p.scale,
    y: was.y - (at.y - from.y) / p.scale,
  };
  const ref2 =
    ref.kind === "node"
      ? { kind: "node", name: ref.name }
      : { kind: "jammer", index: ref.index };
  commit(
    moveItem(state.scenario, ref2, to),
    ref.kind === "node" ? `Moved ${ref.name}.` : "Moved the jammer.",
  );
}

function setTool(tool) {
  state.tool = tool;
  pickStreamEnd(null);
  if (state.view) state.view.root.dataset.tool = tool;
}

/** The Add stream tool's click: the first node is the source, the second
 * the destination. A click on the source again, or off a node, starts over. */
function pickStreamEnd(item) {
  const from = state.streamFrom;
  state.view?.nodes.get(from)?.classList.remove("sb-node--picked");
  state.streamFrom = null;
  if (!item || item.name === from) {
    if (from && state.tool === "stream") setStatus("Stream cancelled.");
    return;
  }
  if (!from) {
    state.streamFrom = item.name;
    item.g.classList.add("sb-node--picked");
    setStatus(`Stream from ${item.name}: click the node it sends to.`);
    return;
  }
  const out = addStream(state.scenario, from, item.name);
  if (!out.ok) {
    setStatus(out.reason, true);
    return;
  }
  const s = out.scenario.streams.at(-1);
  commit(
    out.scenario,
    `${from} now sends ${s.rate_hz} packets a second to ${item.name} from ${s.start_s} s.`,
  );
}

/* --------------------------------------------------------- inspector -- */

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "onclick") node.addEventListener("click", v);
    else node.setAttribute(k, String(v));
  }
  node.append(...children);
  return node;
}

/** Apply an inspector edit: refused edits say why and change nothing. */
function inspectorEdit(out, message) {
  if (!mayEdit()) return;
  if (!out.ok) {
    setStatus(out.reason, true);
    return;
  }
  commit(out.scenario, message);
}

const fmtS = (t) => `${Number(t.toFixed(3))} s`;

/** A seconds box with its label. */
function timeBox(label, value, placeholder) {
  const input = el("input", {
    type: "number",
    min: 0,
    max: state.scenario.duration_s,
    step: "any",
    inputmode: "decimal",
    placeholder,
  });
  if (value !== null && value !== undefined) input.value = String(value);
  return [
    el("label", { class: "sb-field" }, el("span", {}, label), input),
    input,
  ];
}

/** Draw the inspector for `state.inspect`, or close it when there is none or
 * its mark has gone from the scenario. */
function renderInspector() {
  const ref = state.inspect;
  const sc = state.scenario;
  const jammer = ref?.kind === "jammer" ? sc?.jammers?.[ref.index] : null;
  const node =
    ref?.kind === "node" ? sc?.nodes.find((n) => n.name === ref.name) : null;
  if (!node && !jammer) {
    state.inspect = null;
    ui.inspect.hidden = true;
    ui.inspect.replaceChildren();
    return;
  }
  const close = el(
    "button",
    {
      type: "button",
      class: "btn btn--sm sb-inspect__close",
      "aria-label": "Close the inspector",
      onclick: () => {
        state.inspect = null;
        renderInspector();
      },
    },
    "Close",
  );
  const dur = sc.duration_s;
  const bad = () =>
    setStatus(
      `A time must be a number of seconds from 0 to ${dur}, the run's length.`,
      true,
    );
  const body = [];

  if (jammer) {
    body.push(
      el("h3", { class: "sb-inspect__title" }, `Jammer ${ref.index + 1}`),
    );
    const [onL, onBox] = timeBox("On at (s)", jammer.on_s, "0");
    const [offL, offBox] = timeBox("Off at (s)", jammer.off_s, "never");
    const apply = el(
      "button",
      {
        type: "button",
        class: "btn btn--sm",
        onclick: () => {
          const on = parseTime(onBox.value, dur);
          const off = parseTime(offBox.value, dur);
          if (on === undefined || off === undefined) return bad();
          inspectorEdit(
            setJammerTimes(sc, ref.index, on ?? 0, off),
            off === null
              ? `The jammer is on from ${fmtS(on ?? 0)} to the end of the run.`
              : `The jammer is on from ${fmtS(on ?? 0)} to ${fmtS(off)}.`,
          );
        },
      },
      "Apply",
    );
    body.push(
      el(
        "p",
        { class: "sb-inspect__note" },
        `${jammer.power_dbm} dBm. Leave Off blank to keep it on to the end.`,
      ),
      el("div", { class: "sb-inspect__row" }, onL, offL, apply),
    );
  } else {
    const d = nodeDetails(sc, node.name);
    body.push(el("h3", { class: "sb-inspect__title" }, node.name));

    const events = el("ul", { class: "sb-inspect__list" });
    for (const e of d.events)
      events.append(
        el(
          "li",
          {},
          `${e.kind === "kill" ? "Powered off" : "Powered on"} at ${fmtS(e.at_s)} `,
          el(
            "button",
            {
              type: "button",
              class: "btn btn--sm",
              onclick: () =>
                inspectorEdit(
                  { ok: true, scenario: removeEvent(sc, e.index) },
                  `Removed ${node.name}'s ${e.kind} at ${fmtS(e.at_s)}.`,
                ),
            },
            "Remove",
          ),
        ),
      );
    if (!d.events.length)
      events.append(
        el(
          "li",
          { class: "sb-inspect__none" },
          "No events: on for the whole run.",
        ),
      );
    const kind = el(
      "select",
      { "aria-label": "Event" },
      new Option("Power off", "kill"),
      new Option("Power on", "revive"),
    );
    const [atL, atBox] = timeBox("at (s)", null, "60");
    const add = el(
      "button",
      {
        type: "button",
        class: "btn btn--sm",
        onclick: () => {
          const at = parseTime(atBox.value, dur);
          if (at === undefined || at === null) return bad();
          inspectorEdit(
            addEvent(sc, node.name, kind.value, at),
            `${node.name} ${kind.value === "kill" ? "powers off" : "powers on"} at ${fmtS(at)}.`,
          );
        },
      },
      "Add",
    );
    body.push(
      el("h4", { class: "sb-inspect__head" }, "Events"),
      events,
      el("div", { class: "sb-inspect__row" }, kind, atL, add),
    );

    const streams = el("ul", { class: "sb-inspect__list" });
    for (const s of d.streams)
      streams.append(
        el(
          "li",
          {},
          `${s.src} → ${s.dst}, ${s.rate_hz}/s from ${fmtS(s.start_s)} `,
          el(
            "button",
            {
              type: "button",
              class: "btn btn--sm",
              onclick: () =>
                inspectorEdit(
                  { ok: true, scenario: removeStream(sc, s.index) },
                  `Removed the stream ${s.src} → ${s.dst}.`,
                ),
            },
            "Remove",
          ),
        ),
      );
    if (!d.streams.length)
      streams.append(
        el(
          "li",
          { class: "sb-inspect__none" },
          "None. Draw one with Add stream.",
        ),
      );
    body.push(el("h4", { class: "sb-inspect__head" }, "Streams"), streams);
  }
  ui.inspect.replaceChildren(close, ...body);
  ui.inspect.hidden = false;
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
ui.preset.append(new Option(BLANK.label, BLANK.id));
for (const s of SPEEDS)
  ui.speed.append(new Option(`${s}×`, String(s), s === 10, s === 10));

ui.preset.addEventListener("change", () => {
  clearShareHash();
  choosePreset(ui.preset.value);
});
ui.share.addEventListener("click", share);
for (const t of ui.tools)
  t.addEventListener("change", () => t.checked && setTool(t.value));
// The view is rebuilt on every load, so its pointer handlers live on the
// container and find the current svg through state.view.
ui.view.addEventListener("pointerdown", onPointerDown);
ui.view.addEventListener("pointermove", onPointerMove);
ui.view.addEventListener("pointerup", onPointerUp);
ui.view.addEventListener("pointercancel", (e) => {
  if (drag && e.pointerId === drag.pointerId) {
    drag.ref.g.removeAttribute("transform");
    drag = null;
  }
});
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
addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  if (state.streamFrom) pickStreamEnd(null);
  else if (state.inspect) {
    state.inspect = null;
    renderInspector();
  }
});

openFromHash();
requestAnimationFrame(frame);
