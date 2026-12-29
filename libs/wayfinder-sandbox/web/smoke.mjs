// Load the built sandbox module the way the page will and run one scenario
// through it (design 42 §3.6). The host tests drive `web::Sandbox` as Rust;
// only this proves the wasm-bindgen glue, wasm-opt's output and the exported
// names the page calls actually work together.
//
// Usage: node smoke.mjs <dir holding wayfinder_sandbox.js and _bg.wasm>

import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const dir = resolve(process.argv[2] ?? "dist/sandbox");
const glue = await import(pathToFileURL(join(dir, "wayfinder_sandbox.js")).href);
glue.initSync({ module: readFileSync(join(dir, "wayfinder_sandbox_bg.wasm")) });

const fail = (why) => {
  console.error(`sandbox smoke: ${why}`);
  process.exit(1);
};

// Three nodes on a line, a stream end to end, the middle one killed at 6 s.
const scenario = JSON.stringify({
  schema: 1, seed: 1, duration_s: 10,
  radio: { tx_power_dbm: 20, max_range_m: 300, freq_hz: 2.4e9, bitrate_bps: 250000, capture_db: 6 },
  router: { trickle_ms: [200, 2000], keepalive_ms: null },
  nodes: [{ name: "a", x: 0, y: 0 }, { name: "b", x: 200, y: 0 }, { name: "c", x: 400, y: 0 }],
  streams: [{ src: "a", dst: "c", rate_hz: 10, start_s: 2 }],
  events: [{ at_s: 6, kill: "b" }],
});

const sandbox = new glue.Sandbox(scenario, 3);
if (sandbox.endMs() !== 10000) fail(`endMs() is ${sandbox.endMs()}, not 10000`);
sandbox.runUntil(5000);
const before = JSON.parse(sandbox.snapshot());
if (before.t_ms !== 5000) fail(`snapshot at 5 s says t_ms ${before.t_ms}`);
if (before.streams[0].delivered === 0) fail("nothing delivered over a live relay");
sandbox.runUntil(Infinity);
const after = JSON.parse(sandbox.snapshot());
if (!sandbox.finished()) fail("runUntil(Infinity) did not finish the run");
if (after.nodes[1].up) fail("the relay is still up after its kill");
sandbox.free();

// The same run signed, with an attacker jamming the relay from 4 s to 5 s and
// sending it junk after. A certificate check, an alarm or a random draw that
// needs something this target lacks traps here and nowhere else. It is held
// against the same signed run left alone: a signed and an unsigned run have
// different addresses, so they draw differently and deliver differently.
const clean = glue.Sandbox.signed(scenario, "07".repeat(32));
clean.runUntil(Infinity);
const unjammed = JSON.parse(clean.snapshot()).streams[0].delivered;
clean.free();
const signed = glue.Sandbox.signed(scenario, "07".repeat(32));
const attacker = signed.addAttacker(200, 20, 20);
signed.runUntil(4000);
const heard = JSON.parse(signed.takeHeard(attacker));
if (heard.length === 0) fail("the attacker heard nothing");
if (!signed.attackerJam(attacker, 1000)) fail("the attacker could not jam");
if (signed.attackerSend(attacker, new Uint8Array(20)) !== 0) fail("it sent while jamming");
signed.runUntil(5000);
const bytes = Uint8Array.from(heard[0][2].match(/../g), (pair) => parseInt(pair, 16));
if (signed.attackerSend(attacker, bytes) !== bytes.length * 32) fail("a replay took the wrong airtime");
signed.moveAttacker(attacker, 0, 0);
signed.runUntil(Infinity);
const jammed = JSON.parse(signed.snapshot()).streams[0].delivered;
if (jammed === 0 || jammed >= unjammed) fail(`${jammed} delivered past the jammer, ${unjammed} without it`);
signed.free();

let refused = null;
try {
  new glue.Sandbox("{ not json", undefined);
} catch (e) {
  refused = e;
}
if (typeof refused !== "string" || !refused.startsWith("not a valid scenario")) {
  fail(`a bad scenario threw ${JSON.stringify(refused)}, not the engine's reason`);
}

const s = before.streams[0];
console.log(`sandbox smoke: ok (${s.delivered}/${s.sent} delivered by 5 s)`);
