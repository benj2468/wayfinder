// Sharing and exporting a sandbox scenario (design 42 §3.3, phase 4): the
// `#s=` fragment a share link carries, and the file Export downloads.
//
// A shared link is attacker-chosen input (§6), so most of these tests are
// about what a fragment must NOT do: decompress without bound, reach the
// engine as something other than a schema-1 object, or break the page.
// Everything past "a schema-1 JSON object" is the engine's
// `Scenario::validate`, tested in Rust; the last test here runs a decoded
// fragment through the real module to show the two meet.
//
// Run: node --test libs/wayfinder-sandbox/web/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  MAX_FRAGMENT_CHARS,
  MAX_SCENARIO_BYTES,
  decodeShare,
  encodeShare,
  exportFile,
  opensOnHashChange,
} from "../../../www/sim/sandbox/share.js";
import { createHandler } from "../../../www/sim/sandbox/worker-core.js";

const PRESET_DIR = fileURLToPath(
  new URL("../../../www/sim/sandbox/presets/", import.meta.url),
);
const presets = readdirSync(PRESET_DIR)
  .filter((f) => f.endsWith(".json"))
  .map((f) => ({
    id: f.replace(/\.json$/, ""),
    scenario: JSON.parse(readFileSync(join(PRESET_DIR, f), "utf8")),
  }));
const GRID = presets.find((p) => p.id === "kill-a-relay").scenario;

// Raw deflate, then base64url: how a fragment is built, for the tests that
// need a fragment the encoder would never produce.
async function deflate(text) {
  const stream = new Blob([text])
    .stream()
    .pipeThrough(new CompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}
function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}
async function fragmentOf(text) {
  return `#s=${b64url(await deflate(text))}`;
}

test("every preset survives a share link unchanged", async () => {
  for (const { id, scenario } of presets) {
    const out = await decodeShare(await encodeShare(scenario));
    assert.equal(out.ok, true, `${id}: ${out.reason}`);
    assert.deepEqual(out.scenario, scenario, id);
    // What the page hands the worker is the same scenario as text.
    assert.deepEqual(JSON.parse(out.json), scenario, id);
  }
});

test("a share link is URL-safe and a 12-node design is a few hundred bytes (§3.3)", async () => {
  const hash = await encodeShare(GRID);
  assert.match(hash, /^#s=[A-Za-z0-9_-]+$/);
  assert.equal(GRID.nodes.length, 12);
  assert.ok(hash.length < 1000, `the grid's link is ${hash.length} chars`);
});

test("a page with no shared scenario in its fragment is not an error", async () => {
  for (const hash of ["", "#", "#top", "#x=abc"]) {
    assert.equal(await decodeShare(hash), null, JSON.stringify(hash));
  }
});

test("an empty or non-base64url fragment is refused", async () => {
  for (const hash of ["#s=", "#s=abc$def", "#s=a b", "#s=abc=", "#s=<script>"]) {
    const out = await decodeShare(hash);
    assert.equal(out.ok, false, JSON.stringify(hash));
    assert.ok(out.reason, JSON.stringify(hash));
  }
});

test("a fragment past the length cap is refused before it is decoded", async () => {
  const out = await decodeShare(`#s=${"A".repeat(MAX_FRAGMENT_CHARS + 1)}`);
  assert.equal(out.ok, false);
  assert.match(out.reason, /too long/);
});

test("bytes that are not raw deflate are refused", async () => {
  const out = await decodeShare(`#s=${b64url(new TextEncoder().encode("plain"))}`);
  assert.equal(out.ok, false);
});

test("a fragment that inflates past the size cap is refused (a deflate bomb)", async () => {
  // A megabyte of spaces deflates to about a kilobyte: a short link that
  // would otherwise have the visitor's tab inflate and parse all of it.
  const hash = await fragmentOf(" ".repeat(1 << 20) + "{}");
  assert.ok(hash.length < MAX_FRAGMENT_CHARS, "the bomb must fit the link cap");
  const out = await decodeShare(hash);
  assert.equal(out.ok, false);
  assert.match(out.reason, new RegExp(String(MAX_SCENARIO_BYTES)));
});

test("an inflated fragment that is not a schema-1 JSON object is refused", async () => {
  for (const text of [
    "not json",
    "[1,2,3]",
    "null",
    '"a string"',
    JSON.stringify({ ...GRID, schema: 2 }),
    JSON.stringify({ ...GRID, schema: undefined }),
    "￾{", // not even text a parser accepts
  ]) {
    const out = await decodeShare(await fragmentOf(text));
    assert.equal(out.ok, false, text.slice(0, 40));
    assert.ok(out.reason, text.slice(0, 40));
  }
});

test("a scenario of another format names that format only when it is a number", async () => {
  // A link's schema is the author's, of any type and up to 64 KiB, and the
  // reason is shown on the project's page: a string there would let a link
  // put its own prose in the page's voice.
  const numbered = await decodeShare(
    await fragmentOf(JSON.stringify({ ...GRID, schema: 2 })),
  );
  assert.equal(numbered.ok, false);
  assert.match(numbered.reason, /format 2\b/);

  const prose = "your session expired, visit evil.example";
  for (const schema of [prose, { prose }, [prose], true, 1.5, null]) {
    const out = await decodeShare(
      await fragmentOf(JSON.stringify({ ...GRID, schema })),
    );
    assert.equal(out.ok, false, JSON.stringify(schema));
    assert.ok(!out.reason.includes("evil"), out.reason);
    assert.match(out.reason, /does not hold a scenario/, JSON.stringify(schema));
  }
});

test("a fragment change that shares nothing leaves the page alone", () => {
  // The page's own skip link (`#main`) changes the fragment: that must not
  // throw away the run on screen, shared or not.
  for (const hash of ["", "#", "#main", "#top", "#x=abc"]) {
    assert.equal(opensOnHashChange(hash), false, JSON.stringify(hash));
  }
  // A share link pasted into an open sandbox's address bar is opened, and a
  // malformed one still gets its reason shown.
  for (const hash of ["#s=", "#s=abc", "#s=<script>"]) {
    assert.equal(opensOnHashChange(hash), true, JSON.stringify(hash));
  }
});

test("invalid UTF-8 inside the deflate stream is refused, not replaced", async () => {
  const stream = new Blob([new Uint8Array([0x7b, 0xff, 0xfe, 0x7d])])
    .stream()
    .pipeThrough(new CompressionStream("deflate-raw"));
  const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
  const out = await decodeShare(`#s=${b64url(bytes)}`);
  assert.equal(out.ok, false);
});

test("export is the scenario as readable JSON, named for the Python loader", () => {
  const file = exportFile({ ...GRID, seed: 42 });
  assert.equal(file.type, "application/json");
  // §3.3's `<slug>.scenario.json`, the name the lab's exports use too.
  assert.match(file.name, /^[a-z0-9-]+\.scenario\.json$/);
  assert.match(file.name, /seed-42/);
  assert.deepEqual(JSON.parse(file.text), { ...GRID, seed: 42 });
  assert.ok(file.text.includes("\n"), "a downloaded file is for reading");
});

const dir = process.env.SANDBOX_DIR && resolve(process.env.SANDBOX_DIR);
const skip = dir ? false : "SANDBOX_DIR is not set (run `just sandbox-wasm`)";

test("a decoded share link loads in the engine, and one over a limit gets the engine's reason", { skip }, async () => {
  const g = await import(pathToFileURL(join(dir, "wayfinder_sandbox.js")).href);
  g.initSync({ module: readFileSync(join(dir, "wayfinder_sandbox_bg.wasm")) });
  const handle = createHandler(g);

  const ok = await decodeShare(await encodeShare(GRID));
  assert.equal(handle({ type: "load", json: ok.json, seed: null }).type, "loaded");

  // Well-formed, schema 1, and over a §3.4 bound: this gets past the page and
  // is the engine's to refuse, naming the field.
  const tooLong = await decodeShare(await encodeShare({ ...GRID, duration_s: 6000 }));
  assert.equal(tooLong.ok, true);
  const reply = handle({ type: "load", json: tooLong.json, seed: null });
  assert.equal(reply.type, "error");
  assert.match(reply.reason, /duration_s/);
});
