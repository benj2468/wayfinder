// The sandbox page's worker protocol (design 42 §3.4), driven against the real
// wasm module `just sandbox-wasm` builds: the message the page sends, the reply
// it reads, and the kill-a-relay preset's reroute seen through them.
//
// Run: SANDBOX_DIR=dist/sandbox node --test libs/wayfinder-sandbox/web/*.test.mjs
// (`just sandbox-wasm` does). Without SANDBOX_DIR these tests skip: the
// module is a build output, not a checked-in file.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";

import { createHandler } from "../../../www/sim/sandbox/worker-core.js";

const dir = process.env.SANDBOX_DIR && resolve(process.env.SANDBOX_DIR);
const skip = dir ? false : "SANDBOX_DIR is not set (run `just sandbox-wasm`)";

const PRESET = readFileSync(
  fileURLToPath(new URL("../../../www/sim/sandbox/presets/kill-a-relay.json", import.meta.url)),
  "utf8",
);

async function glue() {
  const g = await import(pathToFileURL(join(dir, "wayfinder_sandbox.js")).href);
  g.initSync({ module: readFileSync(join(dir, "wayfinder_sandbox_bg.wasm")) });
  return g;
}

test("load replies with the run's end and its first snapshot", { skip }, async () => {
  const handle = createHandler(await glue());
  const reply = handle({ type: "load", json: PRESET, seed: 3 });
  assert.equal(reply.type, "loaded");
  assert.equal(reply.endMs, 180_000);
  assert.equal(reply.snapshot.t_ms, 0);
  assert.equal(reply.snapshot.nodes.length, 12);
});

test("run advances the clock and reports when the run is over", { skip }, async () => {
  const handle = createHandler(await glue());
  handle({ type: "load", json: PRESET, seed: 3 });
  const mid = handle({ type: "run", tMs: 30_000 });
  assert.equal(mid.type, "snapshot");
  assert.equal(mid.snapshot.t_ms, 30_000);
  assert.equal(mid.finished, false);
  const end = handle({ type: "run", tMs: Infinity });
  assert.equal(end.snapshot.t_ms, 180_000);
  assert.equal(end.finished, true);
});

test("the kill-a-relay preset reroutes around n12 through the worker", { skip }, async () => {
  const handle = createHandler(await glue());
  // Seed 1 is the file's own: the one the page opens with.
  handle({ type: "load", json: PRESET, seed: null });
  const before = handle({ type: "run", tMs: 59_000 }).snapshot.streams[0];
  const after = handle({ type: "run", tMs: 100_000 }).snapshot;
  assert.ok(before.delivered > 0, "the stream delivers before the kill");
  assert.equal(after.nodes.find((n) => n.name === "n12").up, false);
  assert.ok(after.streams[0].path, "the stream has a path after the kill");
  assert.ok(!after.streams[0].path.includes("n12"), "and it avoids the dead relay");
});

test("a scenario the engine refuses comes back as its reason", { skip }, async () => {
  const handle = createHandler(await glue());
  const reply = handle({ type: "load", json: "{ not json", seed: null });
  assert.equal(reply.type, "error");
  assert.match(reply.reason, /^not a valid scenario/);
});

test("run before any load is an error, not a throw that kills the worker", { skip }, async () => {
  const handle = createHandler(await glue());
  const reply = handle({ type: "run", tMs: 1000 });
  assert.equal(reply.type, "error");
});

test("a second load replaces the first run", { skip }, async () => {
  const handle = createHandler(await glue());
  handle({ type: "load", json: PRESET, seed: 3 });
  handle({ type: "run", tMs: 50_000 });
  const reply = handle({ type: "load", json: PRESET, seed: 4 });
  assert.equal(reply.snapshot.t_ms, 0);
});

test("an unknown message is an error", { skip }, async () => {
  const handle = createHandler(await glue());
  assert.equal(handle({ type: "bogus" }).type, "error");
});
