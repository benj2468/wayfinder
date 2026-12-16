/*
 * The sandbox's Web Worker (design 42 §3.4): owns the wasm engine so a long
 * step never blocks the page's drawing. The protocol is worker-core.js; this
 * file only loads the module and wires it to postMessage.
 *
 * wayfinder_sandbox.js and its _bg.wasm are `just sandbox-wasm`'s output,
 * copied here by scripts/build-site.sh; they are not checked in.
 */

import init, * as glue from "./wayfinder_sandbox.js";
import { createHandler } from "./worker-core.js";

// Fetched relative to the glue's own URL and compiled while streaming, which
// is why the site's CSP needs connect-src 'self' and 'wasm-unsafe-eval'
// (design 42 §3.5).
const ready = init().then(() => createHandler(glue));

self.onmessage = async (event) => {
  let handle;
  try {
    handle = await ready;
  } catch (e) {
    self.postMessage({
      type: "error",
      reason: `the simulator did not load: ${e?.message ?? e}`,
    });
    return;
  }
  self.postMessage(handle(event.data));
};
