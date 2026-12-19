// The sandbox page's pure half (design 42 §3.4): everything the page computes
// from a scenario and its snapshots, with no DOM and no wasm, so it runs here
// under `node --test` rather than only in a browser.
//
// Run: node --test libs/wayfinder-sandbox/web/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

import {
  MAX_FRAME_MS,
  PRESETS,
  SPEEDS,
  createHistory,
  createJamWatch,
  linkView,
  nextTarget,
  pathEdges,
  project,
  rateAxisMax,
  withinView,
} from "../../../www/sim/sandbox/model.js";

const PRESET_DIR = fileURLToPath(new URL("../../../www/sim/sandbox/presets/", import.meta.url));

// A snapshot with only what the model reads; counters cumulative, as the
// engine's are.
function snap(t_ms, { sent = [], delivered = [], tx = [], paths = [] } = {}) {
  return {
    t_ms,
    nodes: tx.map((n, i) => ({ name: `n${i}`, up: true, tx_frames: n })),
    links: [],
    streams: sent.map((s, i) => ({
      src: "a",
      dst: "b",
      sent: s,
      delivered: delivered[i],
      path: paths[i] ?? null,
    })),
  };
}

const SCENARIO = {
  nodes: [
    { name: "n0", x: 0, y: 0 },
    { name: "n1", x: 1000, y: 0 },
  ],
  streams: [{ src: "n0", dst: "n1" }],
};

test("every preset the page offers is a file, and every file is offered", () => {
  const files = readdirSync(PRESET_DIR)
    .filter((f) => f.endsWith(".json"))
    .map((f) => f.replace(/\.json$/, ""))
    .sort();
  assert.deepEqual(PRESETS.map((p) => p.id).sort(), files);
  // The failover grid opens the page (§3.4), so a first visit is one click
  // from the headline behaviour.
  assert.equal(PRESETS[0].id, "kill-a-relay");
  for (const p of PRESETS) assert.ok(p.label && p.blurb, `${p.id} needs a label and a blurb`);
});

test("speeds span 1x to 100x", () => {
  assert.equal(SPEEDS[0], 1);
  assert.equal(SPEEDS.at(-1), 100);
});

test("the clock advances by wall time times speed", () => {
  assert.equal(nextTarget(5000, 16, 10), 5160);
});

test("a long frame gap (a background tab) advances by one capped frame, not the gap", () => {
  assert.equal(nextTarget(0, 60_000, 100), MAX_FRAME_MS * 100);
});

test("a negative or non-finite wall delta does not move the clock backwards", () => {
  assert.equal(nextTarget(1000, -5, 10), 1000);
  assert.equal(nextTarget(1000, NaN, 10), 1000);
});

test("delivery ratio is taken over the trailing window, not since the start", () => {
  const h = createHistory(SCENARIO, { windowMs: 2000, sampleMs: 1000 });
  // 10 sent and 10 delivered per second for 4 s, then 10 sent and none
  // delivered for 2 s: the window after the failure must read 0, where a
  // since-the-start ratio would still read two thirds.
  for (let s = 0; s <= 4; s++) h.push(snap(s * 1000, { sent: [10 * s], delivered: [10 * s], tx: [0, 0] }));
  h.push(snap(5000, { sent: [50], delivered: [40], tx: [0, 0] }));
  h.push(snap(6000, { sent: [60], delivered: [40], tx: [0, 0] }));
  const pts = h.delivery()[0].points;
  assert.deepEqual(pts.at(-1), [6, 0]);
  assert.deepEqual(pts.at(-3), [4, 1]);
});

test("a window in which nothing was sent has no ratio, not a ratio of zero", () => {
  const h = createHistory(SCENARIO, { windowMs: 2000, sampleMs: 1000 });
  h.push(snap(0, { sent: [0], delivered: [0], tx: [0, 0] }));
  h.push(snap(1000, { sent: [0], delivered: [0], tx: [0, 0] }));
  assert.equal(h.delivery()[0].points.at(-1)[1], null);
});

test("streams are labelled source to destination", () => {
  const h = createHistory(SCENARIO);
  assert.equal(h.delivery()[0].label, "n0 → n1");
});

test("frames per second is each node's transmissions over the window", () => {
  const h = createHistory(SCENARIO, { windowMs: 2000, sampleMs: 1000 });
  h.push(snap(0, { sent: [0], delivered: [0], tx: [0, 0] }));
  h.push(snap(1000, { sent: [0], delivered: [0], tx: [5, 1] }));
  h.push(snap(2000, { sent: [0], delivered: [0], tx: [10, 2] }));
  h.push(snap(3000, { sent: [0], delivered: [0], tx: [30, 2] }));
  const [n0, n1] = h.frames();
  assert.equal(n0.label, "n0");
  assert.deepEqual(n0.points.at(-1), [3, 12.5]);
  assert.deepEqual(n1.points.at(-1), [3, 0.5]);
});

test("snapshots closer together than the sample spacing add one point, not one each", () => {
  const h = createHistory(SCENARIO, { windowMs: 2000, sampleMs: 1000 });
  for (const t of [0, 100, 200, 900, 1000, 1500]) {
    h.push(snap(t, { sent: [0], delivered: [0], tx: [0, 0] }));
  }
  assert.deepEqual(
    h.frames()[0].points.map(([t]) => t),
    [0, 1],
  );
});

test("the first sample has no window behind it, so it has no rate", () => {
  const h = createHistory(SCENARIO);
  h.push(snap(0, { sent: [0], delivered: [0], tx: [3, 3] }));
  assert.deepEqual(h.frames()[0].points, [[0, null]]);
});

test("links are drawn once per pair, at the better of the two routers' estimates", () => {
  const links = linkView({
    links: [
      { node: "a", neighbour: "b", quality: 51 },
      { node: "b", neighbour: "a", quality: 255 },
      { node: "b", neighbour: "c", quality: null },
    ],
  });
  assert.deepEqual(links, [
    { a: "a", b: "b", quality: 1 },
    { a: "b", b: "c", quality: null },
  ]);
});

test("a stream's path becomes its hops, keyed by unordered pair", () => {
  const edges = pathEdges({ streams: [{ path: ["c", "b", "a"] }, { path: null }] });
  assert.deepEqual([...edges].sort(), ["a|b", "b|c"]);
});

test("the view fits the field to the width and puts north up", () => {
  const p = project(SCENARIO.nodes.concat([{ name: "n2", x: 0, y: 500 }]), 600, 50);
  assert.equal(p.width, 600);
  assert.equal(p.x({ x: 0 }), 50);
  assert.equal(p.x({ x: 1000 }), 550);
  // Larger y draws higher, i.e. at a smaller SVG y.
  assert.ok(p.y({ y: 500 }) < p.y({ y: 0 }));
  assert.equal(p.height, 500 * 0.5 + 100);
});

test("a single node still projects to a finite point", () => {
  const p = project([{ name: "only", x: 7, y: 7 }], 400, 40);
  assert.ok(Number.isFinite(p.x({ x: 7 })) && Number.isFinite(p.y({ y: 7 })));
});

test("a point on the view maps back to the metres it came from", () => {
  // The editor places a node where the pointer is: the inverse of the view.
  const p = project([{ x: -200, y: 30 }, { x: 900, y: 450 }], 640, 40);
  for (const q of [{ x: -200, y: 30 }, { x: 0, y: 0 }, { x: 812.5, y: 401 }]) {
    const back = p.toWorld(p.x(q), p.y(q));
    assert.ok(Math.abs(back.x - q.x) < 1e-9 && Math.abs(back.y - q.y) < 1e-9, JSON.stringify(q));
  }
});

test("an empty field projects to a square of minSpan around the origin", () => {
  // The blank preset: nothing to fit, but somewhere to place the first node.
  const p = project([], 640, 40, { minSpan: 700 });
  assert.equal(p.height, 640);
  assert.equal(p.x({ x: 0 }), 320);
  assert.equal(p.y({ y: 0 }), 320);
  assert.equal(p.scale, (640 - 80) / 700);
});

test("minSpan widens a small field around its centre and leaves a large one alone", () => {
  const one = project([{ x: 100, y: 100 }], 640, 40, { minSpan: 700 });
  assert.equal(one.x({ x: 100 }), 320);
  assert.equal(one.y({ y: 100 }), 320);

  const pts = [{ x: 0, y: 0 }, { x: 1800, y: 900 }];
  const wide = project(pts, 640, 40, { minSpan: 700 });
  const plain = project(pts, 640, 40);
  assert.equal(wide.height, plain.height);
  assert.equal(wide.x({ x: 450 }), plain.x({ x: 450 }));
  assert.equal(wide.y({ y: 450 }), plain.y({ y: 450 }));
});

test("an edit keeps the frame while every mark still fits in it", () => {
  // Re-fitting after each placement would slide the field under the
  // pointer; the editor keeps the frame until something leaves it.
  const p = project([{ x: 0, y: 0 }], 640, 40, { minSpan: 700 });
  assert.equal(withinView(p, [{ x: 0, y: 0 }, { x: 300, y: -300 }]), true);
  assert.equal(withinView(p, [{ x: 0, y: 0 }, { x: 380, y: 0 }]), true, "the pad is still the view");
  assert.equal(withinView(p, [{ x: 0, y: 0 }, { x: 500, y: 0 }]), false);
  assert.equal(withinView(p, [{ x: 0, y: -500 }]), false);
  assert.equal(withinView(p, []), true);
});

// A snapshot carrying only the nodes' jammed-reception counters.
function jamSnap(t_ms, jammed, up = jammed.map(() => true)) {
  return {
    t_ms,
    nodes: jammed.map((j, i) => ({ name: `n${i}`, up: up[i], jammed: j })),
  };
}

// The trace both step-size tests replay: n0's counter rises once a second
// from 1 s to 10 s and then stops; n1's never moves.
function jamTrace(stepMs) {
  const out = [];
  for (let t = 0; t <= 20_000; t += stepMs) {
    const rises = Math.min(Math.max(Math.floor(t / 1000), 0), 10);
    out.push(jamSnap(t, [rises, 0]));
  }
  return out;
}

for (const stepMs of [16, 160, 1600]) {
  test(`a counter that rose within the window flags its node at every step (${stepMs} ms steps)`, () => {
    const w = createJamWatch({ windowMs: 2000 });
    for (const s of jamTrace(stepMs)) {
      const jammed = w.update(s);
      // Mid-attack, between rises: the frame-to-frame view would flicker
      // off here, the window does not.
      if (s.t_ms >= 2000 && s.t_ms <= 10_000) assert.ok(jammed.has("n0"), `n0 at ${s.t_ms} ms`);
      assert.ok(!jammed.has("n1"), `n1 at ${s.t_ms} ms`);
    }
  });

  test(`a counter that has not risen for a full window does not flag its node (${stepMs} ms steps)`, () => {
    const w = createJamWatch({ windowMs: 2000 });
    for (const s of jamTrace(stepMs)) {
      const jammed = w.update(s);
      // The last rise is at 10 s, but a snapshot only learns of it at the
      // first step past it: a window plus one step later, n0 is clear.
      if (s.t_ms >= 12_000 + stepMs) assert.ok(!jammed.has("n0"), `n0 at ${s.t_ms} ms`);
    }
  });
}

test("the first snapshot is a baseline, not a rise", () => {
  const w = createJamWatch();
  assert.equal(w.update(jamSnap(0, [50, 0])).size, 0);
});

test("a dead node is never flagged jammed", () => {
  const w = createJamWatch();
  w.update(jamSnap(0, [0]));
  assert.equal(w.update(jamSnap(100, [5], [false])).size, 0);
});

// The frames/s chart draws four equal steps from 0 to its top and labels each
// with a whole number. With a top of 5 the steps fell on 1.25, 2.5 and 3.75,
// which read as "1", "3" and "4": a gridline labelled with a value it is not
// at, and the axis 5, 4, 3, 1, 0 that skips 2.
test("every frames/s gridline sits on the whole number it is labelled", () => {
  for (const peak of [0, 0.2, 1, 1.5, 3, 4, 4.01, 5, 7, 9.9, 12, 17, 33, 48, 99, 140, 1234]) {
    const top = rateAxisMax(peak);
    assert.ok(top >= Math.max(peak, 1), `peak ${peak}: top ${top} is below it`);
    for (let i = 0; i <= 4; i++) {
      const v = (top * i) / 4;
      assert.ok(Number.isInteger(v), `peak ${peak}: gridline ${i} at ${v}`);
    }
  }
});

test("the frames/s axis is no taller than one step size up", () => {
  // A step of 1, 2 or 5 times a power of ten, so a near-empty field keeps a
  // low axis rather than one drawn for a busy field.
  assert.equal(rateAxisMax(0), 4);
  assert.equal(rateAxisMax(1), 4);
  assert.equal(rateAxisMax(4), 4);
  assert.equal(rateAxisMax(4.01), 8);
  assert.equal(rateAxisMax(5), 8);
  assert.equal(rateAxisMax(9), 20);
  assert.equal(rateAxisMax(20), 20);
  assert.equal(rateAxisMax(21), 40);
  assert.equal(rateAxisMax(140), 200);
});
