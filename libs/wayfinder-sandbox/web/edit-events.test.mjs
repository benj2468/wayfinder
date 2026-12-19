// The sandbox editor's third slice (design 42 §3.4, phase 4): streams between
// two nodes, a node's kill/revive events, and a jammer's on/off times. Like
// edit.test.mjs, this drives edit.js's DOM-free half; sandbox.js only turns
// clicks and the inspector's inputs into these calls.
//
// Every edit must leave a scenario `Scenario::validate` accepts, or refuse
// with the reason the page shows. The last test loads edited scenarios
// through the real module to show that.
//
// Run: node --test libs/wayfinder-sandbox/web/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  LIMITS,
  STREAM_DEFAULTS,
  addEvent,
  addJammer,
  addNode,
  addStream,
  blankScenario,
  nodeDetails,
  parseTime,
  removeEvent,
  removeStream,
  setJammerTimes,
} from "../../../www/sim/sandbox/edit.js";
import { createHandler } from "../../../www/sim/sandbox/worker-core.js";

const GRID = JSON.parse(
  readFileSync(
    fileURLToPath(
      new URL(
        "../../../www/sim/sandbox/presets/kill-a-relay.json",
        import.meta.url,
      ),
    ),
    "utf8",
  ),
);

const frozen = (s) => JSON.parse(JSON.stringify(s));

/** A blank field with `k` nodes, n1…nk. */
function field(k) {
  let s = blankScenario(GRID);
  for (let i = 0; i < k; i++) s = addNode(s, { x: i * 200, y: 0 }).scenario;
  return s;
}

test("a stream runs from the first node clicked to the second, at the presets' rate", () => {
  const s = field(3);
  const before = frozen(s);
  const out = addStream(s, "n1", "n3");
  assert.equal(out.ok, true);
  assert.deepEqual(out.scenario.streams, [
    { src: "n1", dst: "n3", ...STREAM_DEFAULTS },
  ]);
  assert.deepEqual(s, before, "the input is not mutated");
  // The presets' streams: 10 packets a second, starting once the mesh has
  // had 20 s to converge.
  assert.deepEqual(STREAM_DEFAULTS, { rate_hz: 10, start_s: 20 });

  // The other direction is a different stream.
  assert.equal(addStream(out.scenario, "n3", "n1").ok, true);
});

test("a stream needs two different nodes the scenario has, once each, under the limit", () => {
  const s = field(3);
  for (const [src, dst] of [
    ["n1", "n1"],
    ["n1", "nope"],
    ["nope", "n1"],
  ]) {
    const out = addStream(s, src, dst);
    assert.equal(out.ok, false, `${src} → ${dst}`);
    assert.ok(out.reason);
  }
  const once = addStream(s, "n1", "n2").scenario;
  const again = addStream(once, "n1", "n2");
  assert.equal(again.ok, false);
  assert.match(again.reason, /n1.*n2/);

  // The §3.4 limit is 8 streams.
  let full = field(9);
  for (let i = 2; i <= LIMITS.streams + 1; i++)
    full = addStream(full, "n1", `n${i}`).scenario;
  assert.equal(full.streams.length, LIMITS.streams);
  const over = addStream(full, "n2", "n1");
  assert.equal(over.ok, false);
  assert.match(over.reason, /8 streams/);
});

test("a field shorter than the default start still gets a stream that runs", () => {
  const short = { ...field(2), duration_s: 10 };
  const out = addStream(short, "n1", "n2");
  assert.ok(out.scenario.streams[0].start_s < short.duration_s);
});

test("removing a stream takes only that one", () => {
  let s = field(3);
  s = addStream(s, "n1", "n2").scenario;
  s = addStream(s, "n2", "n3").scenario;
  const out = removeStream(s, 0);
  assert.deepEqual(out.streams, [{ src: "n2", dst: "n3", ...STREAM_DEFAULTS }]);
  assert.equal(removeStream(s, 7), s, "an index that is not there changes nothing");
});

test("a time box parses to seconds inside the run, to blank (null), or to not-a-time (undefined)", () => {
  assert.equal(parseTime("", 180), null);
  assert.equal(parseTime("  ", 180), null);
  assert.equal(parseTime("0", 180), 0);
  assert.equal(parseTime(" 60 ", 180), 60);
  assert.equal(parseTime("12.5", 180), 12.5);
  assert.equal(parseTime("180", 180), 180);
  for (const bad of ["181", "-1", "abc", "1e400", "NaN", "Infinity"])
    assert.equal(parseTime(bad, 180), undefined, bad);
});

test("a kill or revive is added in time order and names a node the scenario has", () => {
  const s = field(2);
  const before = frozen(s);
  let out = addEvent(s, "n1", "kill", 60);
  assert.equal(out.ok, true);
  assert.deepEqual(out.scenario.events, [{ at_s: 60, kill: "n1" }]);
  assert.deepEqual(s, before, "the input is not mutated");

  out = addEvent(out.scenario, "n1", "revive", 120);
  out = addEvent(out.scenario, "n2", "kill", 30);
  assert.deepEqual(out.scenario.events, [
    { at_s: 30, kill: "n2" },
    { at_s: 60, kill: "n1" },
    { at_s: 120, revive: "n1" },
  ]);
  // Same instant: after the ones already there, which is how the engine
  // breaks the tie (file order).
  out = addEvent(out.scenario, "n2", "revive", 60);
  assert.deepEqual(out.scenario.events[2], { at_s: 60, revive: "n2" });

  for (const [name, kind, at] of [
    ["nope", "kill", 10],
    ["n1", "explode", 10],
    ["n1", "kill", -1],
    ["n1", "kill", s.duration_s + 1],
    ["n1", "kill", NaN],
    ["n1", "kill", undefined],
  ]) {
    const bad = addEvent(s, name, kind, at);
    assert.equal(bad.ok, false, `${name} ${kind} ${at}`);
    assert.ok(bad.reason);
  }
  // The same event twice is refused rather than doubled.
  const twice = addEvent(addEvent(s, "n1", "kill", 60).scenario, "n1", "kill", 60);
  assert.equal(twice.ok, false);
});

test("a node takes up to 4 events, the engine's per-node share of its event limit", () => {
  let s = field(1);
  for (let i = 0; i < LIMITS.eventsPerNode; i++)
    s = addEvent(s, "n1", i % 2 ? "revive" : "kill", 10 * (i + 1)).scenario;
  assert.equal(s.events.length, 4);
  const over = addEvent(s, "n1", "kill", 100);
  assert.equal(over.ok, false);
  assert.match(over.reason, /4 events/);
});

test("removing an event takes only that one", () => {
  let s = field(1);
  s = addEvent(s, "n1", "kill", 10).scenario;
  s = addEvent(s, "n1", "revive", 20).scenario;
  assert.deepEqual(removeEvent(s, 0).events, [{ at_s: 20, revive: "n1" }]);
  assert.equal(removeEvent(s, 9), s);
});

test("a node's details list its events and the streams it is an end of, with their indexes", () => {
  let s = field(3);
  s = addStream(s, "n1", "n2").scenario;
  s = addStream(s, "n2", "n3").scenario;
  s = addEvent(s, "n3", "kill", 10).scenario;
  s = addEvent(s, "n2", "kill", 50).scenario;
  s = addEvent(s, "n2", "revive", 90).scenario;
  const d = nodeDetails(s, "n2");
  assert.deepEqual(d.events, [
    { index: 1, kind: "kill", at_s: 50 },
    { index: 2, kind: "revive", at_s: 90 },
  ]);
  assert.deepEqual(
    d.streams.map((x) => [x.index, x.src, x.dst]),
    [
      [0, "n1", "n2"],
      [1, "n2", "n3"],
    ],
  );
  assert.deepEqual(nodeDetails(s, "n1").events, []);
});

test("a jammer's on and off times stay inside the run, off after on or never", () => {
  const s = addJammer(field(1), { x: 0, y: 0 }).scenario;
  const before = frozen(s);
  let out = setJammerTimes(s, 0, 30, 90);
  assert.equal(out.ok, true);
  assert.deepEqual(
    { on_s: out.scenario.jammers[0].on_s, off_s: out.scenario.jammers[0].off_s },
    { on_s: 30, off_s: 90 },
  );
  assert.deepEqual(s, before, "the input is not mutated");
  out = setJammerTimes(s, 0, 30, null);
  assert.equal(out.scenario.jammers[0].off_s, null);

  for (const [on, off] of [
    [30, 30],
    [30, 10],
    [-1, null],
    [s.duration_s + 1, null],
    [0, s.duration_s + 1],
    [NaN, null],
    [undefined, null],
  ]) {
    const bad = setJammerTimes(s, 0, on, off);
    assert.equal(bad.ok, false, `${on}–${off}`);
    assert.ok(bad.reason);
  }
  assert.equal(setJammerTimes(s, 3, 0, null).ok, false, "no such jammer");
});

test("scenarios with every stream, event and jammer time load in the real module", async (t) => {
  const dir = process.env.SANDBOX_DIR
    ? resolve(process.env.SANDBOX_DIR)
    : join(fileURLToPath(new URL("../../../", import.meta.url)), "dist", "sandbox");
  let g;
  try {
    g = await import(pathToFileURL(join(dir, "wayfinder_sandbox.js")).href);
    await g.default({
      module_or_path: readFileSync(join(dir, "wayfinder_sandbox_bg.wasm")),
    });
  } catch {
    t.skip(`no wasm build in ${dir}; run \`just sandbox-wasm\``);
    return;
  }
  const handle = createHandler(g);
  const loads = (s, what) => {
    const reply = handle({ type: "load", json: JSON.stringify(s), seed: null });
    assert.equal(reply.type, "loaded", `${what}: ${reply.reason}`);
  };

  // Every node at its event share, every stream, every jammer timed: the
  // editor's limits are inside the engine's.
  let s = field(LIMITS.nodes);
  for (let i = 1; i <= LIMITS.nodes; i++)
    for (let k = 0; k < LIMITS.eventsPerNode; k++)
      s = addEvent(s, `n${i}`, k % 2 ? "revive" : "kill", 10 + k * 20).scenario;
  for (let i = 2; i <= LIMITS.streams + 1; i++)
    s = addStream(s, "n1", `n${i}`).scenario;
  for (let j = 0; j < LIMITS.jammers; j++) {
    s = addJammer(s, { x: j * 100, y: 500 }).scenario;
    s = setJammerTimes(s, j, j * 10, j % 2 ? null : s.duration_s).scenario;
  }
  assert.equal(s.events.length, LIMITS.nodes * LIMITS.eventsPerNode);
  loads(s, "every limit");

  // The grid's own events and stream, edited.
  let g2 = removeEvent(GRID, 0);
  g2 = addEvent(g2, "n12", "kill", 0).scenario;
  g2 = addStream(g2, "hq", "team").scenario;
  loads(g2, "grid, edited");
});
