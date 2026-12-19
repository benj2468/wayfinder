/*
 * Sharing and exporting a sandbox scenario (design 42 §3.3, phase 4), with no
 * DOM in reach so `libs/wayfinder-sandbox/web/share.test.mjs` tests it under
 * node.
 *
 * A share link carries the scenario in the URL fragment, `#s=<base64url of
 * the raw-deflated JSON>`. The fragment never reaches the server, so sharing
 * sends nothing anywhere.
 *
 * A fragment is attacker-chosen (§6). This file checks only what it must
 * before handing it on: a bounded length, a bounded inflated size (a short
 * link can otherwise inflate to anything), strict UTF-8, and a JSON object
 * with `schema: 1`. Every other bound is the engine's `Scenario::validate`,
 * which names the field it refuses; the page shows that reason and falls
 * back to the default preset.
 */

/** The fragment's prefix. Any other fragment is not a shared scenario. */
export const SHARE_PREFIX = "#s=";

/** The longest fragment decoded, in characters after the prefix. A scenario
 * at every §3.4 limit (64 nodes, 8 jammers, 8 streams, 256 events) is about
 * 14 KB of compact JSON and a 3.5 KB link, so this is room to spare,
 * and anything longer is refused before any work is done on it. */
export const MAX_FRAGMENT_CHARS = 16 * 1024;

/** The most bytes a fragment may inflate to. Five times the largest valid
 * scenario; a deflate bomb is cut off here, mid-stream. */
export const MAX_SCENARIO_BYTES = 64 * 1024;

/** The schema version this page writes and reads (`SCHEMA_VERSION` in
 * `libs/wayfinder-sandbox/src/scenario.rs`). */
const SCHEMA = 1;

function toBase64url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(text) {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function deflate(text) {
  const stream = new Blob([new TextEncoder().encode(text)])
    .stream()
    .pipeThrough(new CompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** Inflate `bytes`, stopping (and returning null) once the output passes
 * `limit` bytes rather than after it has all been produced. */
async function inflateAtMost(bytes, limit) {
  const reader = new Blob([bytes])
    .stream()
    .pipeThrough(new DecompressionStream("deflate-raw"))
    .getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

/** The fragment (`#s=…`) that shares `scenario`, written as compact JSON. */
export async function encodeShare(scenario) {
  return SHARE_PREFIX + toBase64url(await deflate(JSON.stringify(scenario)));
}

/**
 * Whether a `hashchange` to `hash` should open what it carries. Only a share
 * fragment (even a malformed one, whose reason is then shown) does: any other
 * fragment, such as the page's own `#main` skip link, leaves the scenario on
 * screen alone. The page's first load is different, and opens the default
 * preset when the fragment shares nothing.
 */
export function opensOnHashChange(hash) {
  return typeof hash === "string" && hash.startsWith(SHARE_PREFIX);
}

/**
 * Read a shared scenario out of a URL fragment (`location.hash`).
 *
 * Returns `null` when the fragment shares nothing (no `#s=`), so the page
 * opens its default preset with no note. Otherwise `{ ok: true, scenario,
 * json }`, where `json` is the inflated text to hand the worker, or
 * `{ ok: false, reason }` with a reason fit to show the visitor.
 */
export async function decodeShare(hash) {
  if (typeof hash !== "string" || !hash.startsWith(SHARE_PREFIX)) return null;
  const body = hash.slice(SHARE_PREFIX.length);
  const refuse = (why) => ({
    ok: false,
    reason: `The shared link could not be opened: ${why}.`,
  });

  if (body.length === 0) return refuse("it holds no scenario");
  if (body.length > MAX_FRAGMENT_CHARS)
    return refuse(`it is too long (over ${MAX_FRAGMENT_CHARS} characters)`);
  if (!/^[A-Za-z0-9_-]+$/.test(body))
    return refuse("it is not in the sandbox's link format");

  let bytes;
  try {
    bytes = await inflateAtMost(fromBase64url(body), MAX_SCENARIO_BYTES);
  } catch {
    return refuse("it is damaged (it does not decompress)");
  }
  if (bytes === null)
    return refuse(`it expands past ${MAX_SCENARIO_BYTES} bytes`);

  let json;
  let scenario;
  try {
    json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    scenario = JSON.parse(json);
  } catch {
    return refuse("it does not hold a scenario");
  }
  if (
    scenario === null ||
    typeof scenario !== "object" ||
    Array.isArray(scenario)
  )
    return refuse("it does not hold a scenario");
  // The schema is the link author's, of any type: name it only when it is a
  // format number, so a link cannot put its own prose on the page.
  if (Number.isInteger(scenario.schema) && scenario.schema !== SCHEMA)
    return refuse(
      `it is for scenario format ${scenario.schema}, and this page reads format ${SCHEMA}`,
    );
  if (scenario.schema !== SCHEMA) return refuse("it does not hold a scenario");
  return { ok: true, scenario, json };
}

/**
 * The file Export downloads: the scenario as indented JSON, named
 * `<slug>.scenario.json` like the lab's exports (§3.3). It is the file
 * `wayfinder_sim.sandbox.load` reads, so a design can be re-run at full
 * fidelity in the Python simulator.
 * `slug` names it (a preset id, or "shared"); anything but `[a-z0-9-]` is
 * dropped, since a shared scenario's names are not the page's to trust.
 */
export function exportFile(scenario, slug = "sandbox") {
  const safe =
    String(slug)
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "") || "sandbox";
  const seed = Number.isInteger(scenario.seed) ? `-seed-${scenario.seed}` : "";
  return {
    name: `${safe}${seed}.scenario.json`,
    type: "application/json",
    text: `${JSON.stringify(scenario, null, 2)}\n`,
  };
}

/** The longest lab slug `labSource` reads; the lab's are a word or three. */
export const MAX_LAB_SLUG = 64;
const LAB_SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

/**
 * Which published lab result a `?lab=<slug>` query asks to open (design 42
 * §3.3, lab → sandbox). The lab links a scenario that fits the sandbox's
 * format there, and the page fetches that result's `sandbox` scenario.
 *
 * The query is anyone's to write, so only a slug in the lab's own form
 * (`showcase.py`'s `_SLUG`) names a file, and only under `/sim/data/`: no
 * path, no host, nothing percent-decoded into one.
 *
 * Returns `null` when the query names no lab result, `{ ok: true, slug, url }`
 * for one to fetch, or `{ ok: false, reason }` with a reason fit to show.
 */
export function labSource(search) {
  const slug = new URLSearchParams(search).get("lab");
  if (slug === null) return null;
  if (slug.length > MAX_LAB_SLUG || !LAB_SLUG.test(slug))
    return {
      ok: false,
      reason:
        "The lab link could not be opened: it does not name a lab result.",
    };
  return { ok: true, slug, url: `/sim/data/${slug}.json` };
}

/**
 * The sandbox scenario a published lab result carries (`Showcase.sandbox`),
 * checked as far as a share link is (a schema-1 object); everything past
 * that is the engine's `Scenario::validate`.
 *
 * Returns `{ ok: true, scenario, json, title }`, where `title` is the
 * result's, for the page to show as text, or `{ ok: false, reason }`.
 */
export function labScenario(doc) {
  const refuse = (why) => ({
    ok: false,
    reason: `The lab link could not be opened: ${why}.`,
  });
  const isObject = (v) =>
    v !== null && typeof v === "object" && !Array.isArray(v);
  if (!isObject(doc) || doc.schema !== 1)
    return refuse("its result is not one this page reads");
  const scenario = doc.sandbox;
  if (!isObject(scenario) || scenario.schema !== SCHEMA)
    return refuse("its result has no sandbox scenario");
  const title =
    typeof doc.title === "string" && doc.title.trim()
      ? doc.title
      : "a lab scenario";
  return { ok: true, scenario, json: JSON.stringify(scenario), title };
}
