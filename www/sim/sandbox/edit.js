/*
 * The sandbox editor's model (design 42 §3.4, phase 4): what placing,
 * moving and deleting a node or a jammer does to a scenario. No DOM, so
 * `libs/wayfinder-sandbox/web/edit.test.mjs` tests it under node; sandbox.js
 * turns pointer events into these calls.
 *
 * Every function returns a new scenario and leaves its argument alone, and
 * every edit either keeps the scenario inside `Scenario::validate`'s bounds
 * (libs/wayfinder-sandbox/src/scenario.rs) or refuses with the reason the
 * page shows. Streams are drawn between two clicked nodes; a node's
 * kill/revive events and a jammer's on/off times are set in the inspector
 * the Move tool opens on a click.
 */

/** The §3.4 limits an edit can reach: `MAX_NODES`, `MAX_JAMMERS` and
 * `MAX_STREAMS`. `eventsPerNode` is the editor's share of `MAX_EVENTS`
 * (`4 * MAX_NODES`): holding each node to 4 keeps any field under the
 * engine's total, and says which node is full rather than that the field is. */
export const LIMITS = { nodes: 64, jammers: 8, streams: 8, eventsPerNode: 4 };

/** A drawn stream's rate and start: the presets' 10 packets a second,
 * starting once the mesh has had 20 s to converge. */
export const STREAM_DEFAULTS = { rate_hz: 10, start_s: 20 };

/** The largest coordinate the format accepts (`MAX_COORD_M`), in metres. */
export const MAX_COORD_M = 100_000;

/** A placed jammer's power. The presets' jammer is 20 dBm against 24 dBm
 * radios: strong enough to cost receptions near it, not the whole field. */
export const JAMMER_POWER_DBM = 20;

/** The blank field's menu entry. Not one of `PRESETS`: those are files, each
 * a story the Rust and Python tests check, and an empty field tells none. */
export const BLANK = {
  id: "blank",
  label: "Blank",
  blurb:
    "An empty field with the default preset's radios. Pick Add node and click the field to place radios, then Add stream and click a source and a destination. Click a node with Move to power it off and on during the run; Add jammer places a jammer, and clicking it sets when it jams.",
};

/** An empty field to design on: `base`'s radio, router, length and seed,
 * with no nodes, jammers, streams or events. */
export function blankScenario(base) {
  return {
    schema: 1,
    seed: base.seed,
    duration_s: base.duration_s,
    radio: structuredClone(base.radio),
    router: structuredClone(base.router),
    nodes: [],
    jammers: [],
    streams: [],
    events: [],
  };
}

/** What the page says when the seed box holds something that is not a seed. */
export const SEED_ERROR =
  "The seed must be a whole number from 0 to 4294967295.";

/** The seed box's text as a seed: a number, `null` for an empty box (the
 * file's own seed), or `undefined` when what is typed is not a seed. */
export function parseSeed(text) {
  const t = String(text).trim();
  if (t === "") return null;
  const seed = Number(t);
  return Number.isInteger(seed) && seed >= 0 && seed <= 0xffffffff
    ? seed
    : undefined;
}

/** Whether an edit may act now. An edit reads its marks off `view` (what
 * `buildView` drew, which records the `scenario` it drew) and its positions
 * off `scenario`, so the two must be the same object; between an edit and
 * the reply to its load, or while a preset is fetched, they are not, and a
 * mark on screen can name a node or a jammer index that is no longer there.
 * An edit whose load cannot go out (a bad seed) is refused too, or it would
 * change a scenario the view never shows. Returns `{ ok: true }` or `{ ok:
 * false, reason }`. */
export function editGate({ view, scenario, seedText }) {
  if (!scenario || !view || view.scenario !== scenario)
    return { ok: false, reason: "Wait for the run to load, then edit it." };
  if (parseSeed(seedText) === undefined)
    return { ok: false, reason: SEED_ERROR };
  return { ok: true };
}

/** Whole metres, inside the format's bound; `null` if not a position. */
function place(at) {
  if (!Number.isFinite(at?.x) || !Number.isFinite(at?.y)) return null;
  const clamp = (v) =>
    Math.min(Math.max(Math.round(v), -MAX_COORD_M), MAX_COORD_M);
  return { x: clamp(at.x), y: clamp(at.y) };
}

/** `n1`, `n2`, … : the first not already a node's name. */
function freeName(nodes) {
  const taken = new Set(nodes.map((n) => n.name));
  let k = 1;
  while (taken.has(`n${k}`)) k++;
  return `n${k}`;
}

const NOT_A_POSITION = "That is not a position on the field.";

/** Place a node at `at` (metres). Returns `{ ok, scenario, name }`, or
 * `{ ok: false, reason }` at the node limit. */
export function addNode(scenario, at) {
  if (scenario.nodes.length >= LIMITS.nodes)
    return {
      ok: false,
      reason: `The sandbox runs up to ${LIMITS.nodes} nodes; delete one to place another.`,
    };
  const p = place(at);
  if (!p) return { ok: false, reason: NOT_A_POSITION };
  const name = freeName(scenario.nodes);
  return {
    ok: true,
    name,
    scenario: { ...scenario, nodes: [...scenario.nodes, { name, ...p }] },
  };
}

/** Place a jammer at `at` (metres), on for the whole run. Returns `{ ok,
 * scenario, index }`, or `{ ok: false, reason }` at the jammer limit. */
export function addJammer(scenario, at) {
  const jammers = scenario.jammers ?? [];
  if (jammers.length >= LIMITS.jammers)
    return {
      ok: false,
      reason: `The sandbox runs up to ${LIMITS.jammers} jammers; delete one to place another.`,
    };
  const p = place(at);
  if (!p) return { ok: false, reason: NOT_A_POSITION };
  const jammer = { ...p, power_dbm: JAMMER_POWER_DBM, on_s: 0, off_s: null };
  return {
    ok: true,
    index: jammers.length,
    scenario: { ...scenario, jammers: [...jammers, jammer] },
  };
}

/** Move the node `{ kind: "node", name }` or jammer `{ kind: "jammer",
 * index }` to `at`. Anything else, or a position that is not one, returns
 * the scenario unchanged. */
export function moveItem(scenario, ref, at) {
  const p = place(at);
  if (!p) return scenario;
  if (ref.kind === "node") {
    if (!scenario.nodes.some((n) => n.name === ref.name)) return scenario;
    return {
      ...scenario,
      nodes: scenario.nodes.map((n) =>
        n.name === ref.name ? { ...n, ...p } : n,
      ),
    };
  }
  if (ref.kind === "jammer") {
    const jammers = scenario.jammers ?? [];
    if (!jammers[ref.index]) return scenario;
    return {
      ...scenario,
      jammers: jammers.map((j, i) => (i === ref.index ? { ...j, ...p } : j)),
    };
  }
  return scenario;
}

/** Delete a node or a jammer. A node takes with it every stream it is an
 * end of and every event that names it, since the engine refuses a scenario
 * that names a node it does not have; `dropped` counts them so the page can
 * say what else went. */
export function deleteItem(scenario, ref) {
  if (ref.kind === "node") {
    const names = (s) => s.src === ref.name || s.dst === ref.name;
    const about = (e) => e.kill === ref.name || e.revive === ref.name;
    const streams = scenario.streams.filter((s) => !names(s));
    const events = (scenario.events ?? []).filter((e) => !about(e));
    return {
      scenario: {
        ...scenario,
        nodes: scenario.nodes.filter((n) => n.name !== ref.name),
        streams,
        events,
      },
      dropped: {
        streams: scenario.streams.length - streams.length,
        events: (scenario.events ?? []).length - events.length,
      },
    };
  }
  return {
    scenario: {
      ...scenario,
      jammers: (scenario.jammers ?? []).filter((_, i) => i !== ref.index),
    },
    dropped: { streams: 0, events: 0 },
  };
}

/** Add a stream from `src` to `dst` at `STREAM_DEFAULTS` (its start pulled
 * to half the run on a field shorter than 40 s, so it still sends). Returns
 * `{ ok, scenario }` or `{ ok: false, reason }`. */
export function addStream(scenario, src, dst) {
  const has = (n) => scenario.nodes.some((x) => x.name === n);
  if (!has(src) || !has(dst))
    return {
      ok: false,
      reason: "A stream runs between two nodes on the field.",
    };
  if (src === dst)
    return { ok: false, reason: "A stream needs two different nodes." };
  if (scenario.streams.some((s) => s.src === src && s.dst === dst))
    return { ok: false, reason: `${src} already sends a stream to ${dst}.` };
  if (scenario.streams.length >= LIMITS.streams)
    return {
      ok: false,
      reason: `The sandbox runs up to ${LIMITS.streams} streams; remove one to draw another.`,
    };
  const start_s = Math.min(STREAM_DEFAULTS.start_s, scenario.duration_s / 2);
  const stream = { src, dst, rate_hz: STREAM_DEFAULTS.rate_hz, start_s };
  return {
    ok: true,
    scenario: { ...scenario, streams: [...scenario.streams, stream] },
  };
}

/** Remove the stream at `index`; an index that is not there returns the
 * scenario unchanged. */
export function removeStream(scenario, index) {
  if (!scenario.streams[index]) return scenario;
  return {
    ...scenario,
    streams: scenario.streams.filter((_, i) => i !== index),
  };
}

/** A time box's text as seconds into a run of `duration_s`: a number in
 * `[0, duration_s]`, `null` for an empty box, or `undefined` otherwise. */
export function parseTime(text, duration_s) {
  const t = String(text).trim();
  if (t === "") return null;
  const v = Number(t);
  return Number.isFinite(v) && v >= 0 && v <= duration_s ? v : undefined;
}

const inRun = (scenario, t) =>
  typeof t === "number" &&
  Number.isFinite(t) &&
  t >= 0 &&
  t <= scenario.duration_s;

const timeError = (scenario) =>
  `A time must be a number of seconds from 0 to ${scenario.duration_s}, the run's length.`;

/** Schedule `kind` ("kill" or "revive") of node `name` at `at_s`. It goes
 * after every event at or before that time, so a tie keeps the order the
 * events were added in, which is how the engine breaks one. Returns
 * `{ ok, scenario }` or `{ ok: false, reason }`. */
export function addEvent(scenario, name, kind, at_s) {
  if (!scenario.nodes.some((n) => n.name === name))
    return { ok: false, reason: `There is no node ${name} on the field.` };
  if (kind !== "kill" && kind !== "revive")
    return { ok: false, reason: "An event is a kill or a revive." };
  if (!inRun(scenario, at_s)) return { ok: false, reason: timeError(scenario) };
  const events = scenario.events ?? [];
  const about = events.filter((e) => e.kill === name || e.revive === name);
  if (about.some((e) => e[kind] === name && e.at_s === at_s))
    return {
      ok: false,
      reason: `${name} already has that ${kind} at ${at_s} s.`,
    };
  if (about.length >= LIMITS.eventsPerNode)
    return {
      ok: false,
      reason: `A node takes up to ${LIMITS.eventsPerNode} events; remove one of ${name}'s to add another.`,
    };
  let at = events.length;
  while (at > 0 && events[at - 1].at_s > at_s) at--;
  const event = { at_s, [kind]: name };
  return {
    ok: true,
    scenario: {
      ...scenario,
      events: [...events.slice(0, at), event, ...events.slice(at)],
    },
  };
}

/** Remove the event at `index`; an index that is not there returns the
 * scenario unchanged. */
export function removeEvent(scenario, index) {
  const events = scenario.events ?? [];
  if (!events[index]) return scenario;
  return { ...scenario, events: events.filter((_, i) => i !== index) };
}

/** What the inspector lists for node `name`: its events (`{ index, kind,
 * at_s }`) and the streams it is an end of (each stream plus its `index`),
 * indexes into the scenario's own arrays so a Remove button can name one. */
export function nodeDetails(scenario, name) {
  const events = [];
  (scenario.events ?? []).forEach((e, index) => {
    if (e.kill === name) events.push({ index, kind: "kill", at_s: e.at_s });
    else if (e.revive === name)
      events.push({ index, kind: "revive", at_s: e.at_s });
  });
  const streams = [];
  scenario.streams.forEach((s, index) => {
    if (s.src === name || s.dst === name) streams.push({ index, ...s });
  });
  return { events, streams };
}

/** Set jammer `index` on at `on_s` and off at `off_s` (`null`: on to the
 * end). Both inside the run, and off after on, since the engine refuses a
 * jammer that turns off before it turns on. Returns `{ ok, scenario }` or
 * `{ ok: false, reason }`. */
export function setJammerTimes(scenario, index, on_s, off_s) {
  const jammers = scenario.jammers ?? [];
  if (!jammers[index]) return { ok: false, reason: "That jammer is gone." };
  if (!inRun(scenario, on_s) || (off_s !== null && !inRun(scenario, off_s)))
    return { ok: false, reason: timeError(scenario) };
  if (off_s !== null && off_s <= on_s)
    return { ok: false, reason: "A jammer must turn off after it turns on." };
  return {
    ok: true,
    scenario: {
      ...scenario,
      jammers: jammers.map((j, i) => (i === index ? { ...j, on_s, off_s } : j)),
    },
  };
}
