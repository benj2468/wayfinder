// Lab → sandbox (design 42 §3.3, phase 5): the lab links a scenario that fits
// the sandbox's format to `/sim/sandbox/?lab=<slug>`, and the page opens the
// scenario that result published (`sandbox` in `/sim/data/<slug>.json`).
//
// The query string is anyone's to write, so `labSource` decides what the page
// may fetch from it: only a lab slug, only from `/sim/data/`. What the file
// holds is checked by `labScenario` as far as "a schema-1 object", and past
// that by the engine's `Scenario::validate`, as for a share link.
//
// Run: node --test libs/wayfinder-sandbox/web/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { labScenario, labSource } from "../../../www/sim/sandbox/share.js";
import { createHandler } from "../../../www/sim/sandbox/worker-core.js";

const DATA_DIR = fileURLToPath(
  new URL("../../../www/sim/data/", import.meta.url),
);
const published = readdirSync(DATA_DIR)
  .filter((f) => f.endsWith(".json"))
  .map((f) => JSON.parse(readFileSync(join(DATA_DIR, f), "utf8")));
const linked = published.filter((d) => d.sandbox);

test("a page with no lab in its query opens as it always did", () => {
  for (const search of ["", "?", "?seed=3", "?labs=failover"])
    assert.equal(labSource(search), null, JSON.stringify(search));
});

test("a lab slug names its published result, and nothing else", () => {
  assert.deepEqual(labSource("?lab=failover"), {
    ok: true,
    slug: "failover",
    url: "/sim/data/failover.json",
  });
  assert.equal(labSource("?x=1&lab=kill-a-relay").url, "/sim/data/kill-a-relay.json");
});

test("a lab parameter that is not a slug is refused, never fetched", () => {
  for (const bad of [
    "?lab=",
    "?lab=../../secret",
    "?lab=%2e%2e%2fx",
    "?lab=https://evil.example/x",
    "?lab=Failover",
    "?lab=a--b",
    "?lab=-a",
    `?lab=${"a".repeat(65)}`,
  ]) {
    const out = labSource(bad);
    assert.equal(out.ok, false, bad);
    assert.match(out.reason, /lab/, bad);
    assert.equal(out.url, undefined, bad);
  }
});

test("a published result yields its scenario, its text and its title", () => {
  const doc = {
    schema: 1,
    title: "Kill a relay",
    sandbox: { schema: 1, seed: 0, nodes: [] },
  };
  const out = labScenario(doc);
  assert.equal(out.ok, true);
  assert.deepEqual(out.scenario, doc.sandbox);
  assert.deepEqual(JSON.parse(out.json), doc.sandbox);
  assert.equal(out.title, "Kill a relay");
});

test("a result with no scenario, or not a schema-1 one, is refused", () => {
  for (const doc of [
    null,
    [],
    "x",
    { schema: 1, title: "t" },
    { schema: 1, title: "t", sandbox: null },
    { schema: 1, title: "t", sandbox: [] },
    { schema: 1, title: "t", sandbox: { schema: 2 } },
    { schema: 1, title: "t", sandbox: { schema: "1" } },
    { schema: 2, title: "t", sandbox: { schema: 1 } },
  ]) {
    const out = labScenario(doc);
    assert.equal(out.ok, false, JSON.stringify(doc));
    assert.equal(typeof out.reason, "string");
  }
});

test("a result with no usable title still opens, under a plain name", () => {
  const out = labScenario({ schema: 1, sandbox: { schema: 1 } });
  assert.equal(out.ok, true);
  assert.equal(out.title, "a lab scenario");
});

test("the lab publishes a sandbox scenario, and every one it publishes opens", () => {
  assert.ok(
    linked.some((d) => d.slug === "failover"),
    "failover's result carries its sandbox scenario",
  );
  for (const d of linked) {
    assert.equal(labSource(`?lab=${d.slug}`).ok, true, d.slug);
    assert.equal(labScenario(d).ok, true, d.slug);
  }
});

const dir = process.env.SANDBOX_DIR && resolve(process.env.SANDBOX_DIR);
const skip = dir ? false : "SANDBOX_DIR is not set (run `just sandbox-wasm`)";

test("every published sandbox scenario loads in the engine", { skip }, async () => {
  const g = await import(pathToFileURL(join(dir, "wayfinder_sandbox.js")).href);
  g.initSync({ module: readFileSync(join(dir, "wayfinder_sandbox_bg.wasm")) });
  const handle = createHandler(g);
  for (const d of linked) {
    const out = handle({ type: "load", json: labScenario(d).json, seed: null });
    assert.equal(out.type, "loaded", `${d.slug}: ${out.reason}`);
  }
});
