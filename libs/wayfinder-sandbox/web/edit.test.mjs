// The sandbox editor's pure half (design 42 §3.4, phase 4): placing, moving
// and deleting nodes and jammers, and the blank field a design starts from.
// sandbox.js turns pointer events into these calls; everything that decides
// what the scenario becomes is here, with no DOM, so it runs under node.
//
// Every edit must leave a scenario `Scenario::validate` accepts, or refuse
// with the reason the page shows. The last test runs edited scenarios through
// the real module to show that.
//
// Run: node --test libs/wayfinder-sandbox/web/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  BLANK,
  LIMITS,
  MAX_COORD_M,
  addJammer,
  addNode,
  blankScenario,
  deleteItem,
  editGate,
  moveItem,
  parseSeed,
  SEED_ERROR,
} from "../../../www/sim/sandbox/edit.js";
import { PRESETS } from "../../../www/sim/sandbox/model.js";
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

/** A deep copy, to show an edit never touches the scenario it was given. */
const frozen = (s) => JSON.parse(JSON.stringify(s));

test("the blank field keeps the default preset's radio and router, and nothing else", () => {
  const blank = blankScenario(GRID);
  assert.deepEqual(blank.radio, GRID.radio);
  assert.deepEqual(blank.router, GRID.router);
  assert.equal(blank.schema, 1);
  assert.equal(blank.duration_s, GRID.duration_s);
  assert.deepEqual(blank.nodes, []);
  assert.deepEqual(blank.jammers, []);
  assert.deepEqual(blank.streams, []);
  assert.deepEqual(blank.events, []);
  // Blank is a menu entry, not a preset file: the preset files are the
  // stories the Rust and Python tests check, and an empty field tells none.
  assert.ok(!PRESETS.some((p) => p.id === BLANK.id));
  assert.ok(BLANK.label && BLANK.blurb);
});

test("a placed node gets the first free name and whole-metre coordinates", () => {
  const before = frozen(GRID);
  const a = addNode(GRID, { x: 10.4, y: -3.6 });
  assert.equal(a.ok, true);
  assert.equal(a.name, "n1");
  assert.deepEqual(a.scenario.nodes.at(-1), { name: "n1", x: 10, y: -4 });
  assert.equal(a.scenario.nodes.length, GRID.nodes.length + 1);
  assert.deepEqual(GRID, before, "the input is not mutated");

  const b = addNode(a.scenario, { x: 0, y: 0 });
  assert.equal(b.name, "n2");

  // A name already taken is skipped, not duplicated.
  const taken = { ...blankScenario(GRID), nodes: [{ name: "n1", x: 0, y: 0 }, { name: "n3", x: 1, y: 1 }] };
  assert.equal(addNode(taken, { x: 5, y: 5 }).name, "n2");
  const full = addNode(addNode(taken, { x: 5, y: 5 }).scenario, { x: 6, y: 6 });
  assert.equal(full.name, "n4");
});

test("a position past the format's bound is pulled back inside it", () => {
  const a = addNode(blankScenario(GRID), { x: 2e6, y: -2e6 });
  assert.deepEqual(a.scenario.nodes[0], { name: "n1", x: MAX_COORD_M, y: -MAX_COORD_M });
  const j = addJammer(blankScenario(GRID), { x: -Infinity, y: NaN });
  assert.equal(j.ok, false, "a non-finite position is refused, not placed");
});

test("the node and jammer limits refuse with the page's reason", () => {
  let s = blankScenario(GRID);
  for (let i = 0; i < LIMITS.nodes; i++) s = addNode(s, { x: i, y: 0 }).scenario;
  assert.equal(s.nodes.length, 64);
  const over = addNode(s, { x: 0, y: 1 });
  assert.equal(over.ok, false);
  assert.match(over.reason, /64 nodes/);

  let t = blankScenario(GRID);
  for (let i = 0; i < LIMITS.jammers; i++) t = addJammer(t, { x: i, y: 0 }).scenario;
  assert.equal(t.jammers.length, 8);
  const jover = addJammer(t, { x: 0, y: 1 });
  assert.equal(jover.ok, false);
  assert.match(jover.reason, /8 jammers/);
});

test("a placed jammer is on for the whole run, at a stated power", () => {
  const before = frozen(GRID);
  const j = addJammer(GRID, { x: 100.2, y: 50.7 });
  assert.equal(j.ok, true);
  assert.equal(j.index, GRID.jammers.length);
  assert.deepEqual(j.scenario.jammers.at(-1), {
    x: 100,
    y: 51,
    power_dbm: 20,
    on_s: 0,
    off_s: null,
  });
  assert.deepEqual(GRID, before);
});

test("moving a node or a jammer changes only its position", () => {
  const before = frozen(GRID);
  const moved = moveItem(GRID, { kind: "node", name: "n12" }, { x: 1.6, y: 2.4 });
  const n12 = moved.nodes.find((n) => n.name === "n12");
  assert.deepEqual(n12, { name: "n12", x: 2, y: 2 });
  assert.deepEqual(
    moved.nodes.filter((n) => n.name !== "n12"),
    GRID.nodes.filter((n) => n.name !== "n12"),
  );
  assert.deepEqual(moved.streams, GRID.streams);
  assert.deepEqual(moved.events, GRID.events);
  assert.deepEqual(GRID, before);

  const withJ = addJammer(GRID, { x: 0, y: 0 }).scenario;
  const mj = moveItem(withJ, { kind: "jammer", index: 0 }, { x: -5, y: 7 });
  assert.equal(mj.jammers[0].x, -5);
  assert.equal(mj.jammers[0].y, 7);
  assert.equal(mj.jammers[0].power_dbm, 20);

  // A move to nowhere, or of something that is not there, changes nothing.
  assert.deepEqual(moveItem(GRID, { kind: "node", name: "n12" }, { x: NaN, y: 0 }), GRID);
  assert.deepEqual(moveItem(GRID, { kind: "node", name: "nope" }, { x: 0, y: 0 }), GRID);
});

test("deleting a node takes the streams and events that name it with it", () => {
  const before = frozen(GRID);
  // n12 is the relay the grid kills and revives: two events, no stream.
  const relay = deleteItem(GRID, { kind: "node", name: "n12" });
  assert.ok(!relay.scenario.nodes.some((n) => n.name === "n12"));
  assert.equal(relay.scenario.nodes.length, GRID.nodes.length - 1);
  assert.deepEqual(relay.dropped, { streams: 0, events: 2 });
  assert.deepEqual(relay.scenario.events, []);
  assert.deepEqual(relay.scenario.streams, GRID.streams);

  // A stream end: the stream goes, the relay's events stay.
  const src = GRID.streams[0].src;
  const end = deleteItem(GRID, { kind: "node", name: src });
  assert.deepEqual(end.dropped, { streams: 1, events: 0 });
  assert.deepEqual(end.scenario.streams, []);
  assert.deepEqual(end.scenario.events, GRID.events);
  assert.deepEqual(GRID, before);
});

test("deleting a jammer removes only that jammer", () => {
  let s = addJammer(GRID, { x: 1, y: 1 }).scenario;
  s = addJammer(s, { x: 2, y: 2 }).scenario;
  const out = deleteItem(s, { kind: "jammer", index: 0 });
  assert.deepEqual(out.scenario.jammers, [s.jammers[1]]);
  assert.deepEqual(out.dropped, { streams: 0, events: 0 });
  assert.deepEqual(out.scenario.nodes, s.nodes);
});

const dir = process.env.SANDBOX_DIR && resolve(process.env.SANDBOX_DIR);
const skip = dir ? false : "SANDBOX_DIR is not set (run `just sandbox-wasm`)";

test("every edit leaves a scenario the engine loads", { skip }, async () => {
  const g = await import(pathToFileURL(join(dir, "wayfinder_sandbox.js")).href);
  g.initSync({ module: readFileSync(join(dir, "wayfinder_sandbox_bg.wasm")) });
  const handle = createHandler(g);
  const loads = (s, what) => {
    const reply = handle({ type: "load", json: JSON.stringify(s), seed: null });
    assert.equal(reply.type, "loaded", `${what}: ${reply.reason}`);
  };

  // The blank field, and one designed from it to every limit at the edge.
  let s = blankScenario(GRID);
  loads(s, "blank");
  for (let i = 0; i < LIMITS.nodes; i++)
    s = addNode(s, { x: (i % 8) * 300, y: Math.floor(i / 8) * 300 }).scenario;
  for (let i = 0; i < LIMITS.jammers; i++)
    s = addJammer(s, { x: 1e9, y: -1e9 }).scenario;
  loads(s, "every limit, far corner");

  // The grid with its stream end and its killed relay deleted.
  let g2 = deleteItem(GRID, { kind: "node", name: GRID.streams[0].dst }).scenario;
  g2 = deleteItem(g2, { kind: "node", name: "n12" }).scenario;
  g2 = moveItem(g2, { kind: "node", name: "n01" }, { x: -MAX_COORD_M * 3, y: 0 });
  loads(g2, "grid, edited");
});

test("a seed box parses to a seed, to the file's (null), or to not-a-seed (undefined)", () => {
  assert.equal(parseSeed(""), null);
  assert.equal(parseSeed("   "), null);
  assert.equal(parseSeed("0"), 0);
  assert.equal(parseSeed(" 42 "), 42);
  assert.equal(parseSeed("4294967295"), 0xffffffff);
  assert.equal(parseSeed("4294967296"), undefined);
  assert.equal(parseSeed("-1"), undefined);
  assert.equal(parseSeed("1.5"), undefined);
  assert.equal(parseSeed("abc"), undefined);
});

// An edit reads marks off the view and positions off the scenario, so it may
// only act while the view on screen draws the scenario it would edit, and
// only when the load that shows the result can go out (PR #382 review: with
// `abc` in the seed box, deleting n3 left it drawn, and dragging it threw).
test("an edit is refused unless the view draws the scenario and the seed is valid", () => {
  const view = { scenario: GRID };
  assert.deepEqual(editGate({ view, scenario: GRID, seedText: "" }), { ok: true });
  assert.deepEqual(editGate({ view, scenario: GRID, seedText: "7" }), { ok: true });

  // A bad seed: the edit would not be loaded, so it is not made.
  const bad = editGate({ view, scenario: GRID, seedText: "abc" });
  assert.equal(bad.ok, false);
  assert.equal(bad.reason, SEED_ERROR);

  // No view yet, or a view of another scenario (a load in flight, a preset
  // being fetched): marks on screen do not name what is in the scenario.
  const deleted = deleteItem(GRID, { kind: "node", name: GRID.nodes[0].name }).scenario;
  for (const v of [null, undefined, view]) {
    const out = editGate({ view: v, scenario: deleted, seedText: "" });
    assert.equal(out.ok, false);
    assert.ok(out.reason);
  }
  assert.equal(editGate({ view: { scenario: deleted }, scenario: deleted, seedText: "" }).ok, true);
  assert.equal(editGate({ view, scenario: null, seedText: "" }).ok, false);
});
