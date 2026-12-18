/*
 * The sandbox editor's model (design 42 §3.4, phase 4): what placing,
 * moving and deleting a node or a jammer does to a scenario. No DOM, so
 * `libs/wayfinder-sandbox/web/edit.test.mjs` tests it under node; sandbox.js
 * turns pointer events into these calls.
 *
 * Every function returns a new scenario and leaves its argument alone, and
 * every edit either keeps the scenario inside `Scenario::validate`'s bounds
 * (libs/wayfinder-sandbox/src/scenario.rs) or refuses with the reason the
 * page shows. Streams and kill/revive events are set from popovers in the
 * editor's next slice; this one only removes them, with the node they name.
 */

/** The §3.4 limits an edit can reach: `MAX_NODES` and `MAX_JAMMERS`. */
export const LIMITS = { nodes: 64, jammers: 8 };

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
    "An empty field with the default preset's radios. Pick Add node and click the field to place radios; Add jammer places a jammer that is on for the whole run.",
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
