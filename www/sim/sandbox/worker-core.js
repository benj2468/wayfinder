/*
 * The sandbox worker's message protocol (design 42 §3.4), apart from the
 * worker itself so `libs/wayfinder-sandbox/web/worker.test.mjs` can drive it
 * under node against the real wasm module.
 *
 * Page → worker:
 *   { type: "load", json, seed }   build a run (seed: a u32, or null for the file's)
 *   { type: "run", tMs }           advance the clock to tMs (capped at the end)
 * Worker → page:
 *   { type: "loaded", endMs, snapshot }
 *   { type: "snapshot", snapshot, finished }
 *   { type: "error", reason }       the engine's reason, shown as-is
 *
 * One reply per message, so the page sends the next `run` only once the last
 * one is answered and a slow frame never queues up behind itself.
 */

/** A handler over the wasm-bindgen glue (`Sandbox`), returning each reply. */
export function createHandler(glue) {
  let sandbox = null;

  const snapshot = () => JSON.parse(sandbox.snapshot());

  return function handle(msg) {
    try {
      switch (msg.type) {
        case "load": {
          const next = new glue.Sandbox(msg.json, msg.seed ?? undefined);
          if (sandbox) sandbox.free();
          sandbox = next;
          return {
            type: "loaded",
            endMs: sandbox.endMs(),
            snapshot: snapshot(),
          };
        }
        case "run":
          if (!sandbox)
            return { type: "error", reason: "no scenario is loaded" };
          sandbox.runUntil(msg.tMs);
          return {
            type: "snapshot",
            snapshot: snapshot(),
            finished: sandbox.finished(),
          };
        default:
          return {
            type: "error",
            reason: `unknown message ${JSON.stringify(msg.type)}`,
          };
      }
    } catch (e) {
      // The bindings throw the engine's reason as a string; anything else
      // (a trap) is reported rather than left to kill the worker silently.
      return {
        type: "error",
        reason: typeof e === "string" ? e : String(e?.message ?? e),
      };
    }
  };
}
