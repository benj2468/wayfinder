/*
 * The sandbox page's model (design 42 §3.4): everything the page derives
 * from a scenario and the engine's snapshots, with no DOM and no wasm in
 * reach, so `libs/wayfinder-sandbox/web/model.test.mjs` tests it under node.
 * sandbox.js draws what this computes.
 *
 * A snapshot's counters are cumulative from the start of the run
 * (`wayfinder_sandbox::Snapshot`); every rate here is the difference of two
 * snapshots over a trailing window.
 */

/** The page's presets, in menu order. The first is the default: the failover
 * grid, so a first visit is one press of Run from the headline behaviour.
 * Each `id` is a file under presets/. */
export const PRESETS = [
  {
    id: "kill-a-relay",
    label: "Kill a relay",
    blurb:
      "Twelve radios on a grid. team streams to hq; at 60 s the relay carrying it (n12) loses power, and comes back at 120 s. Watch the path move.",
  },
  {
    id: "jam-the-gateway",
    label: "Jam the gateway",
    blurb:
      "The same grid, with a jammer beside hq switched on from 60 s to 120 s. No route avoids a jammed receiver: delivery falls, then recovers.",
  },
  {
    id: "line-of-relays",
    label: "Line of relays",
    blurb:
      "Six radios in a line, so every packet crosses every relay. r2 dies at 30 s and is revived at 60 s: with no detour, the stream stops until it returns.",
  },
];

/** The speed menu: virtual seconds per wall-clock second. */
export const SPEEDS = [1, 2, 5, 10, 20, 50, 100];

/** The most wall-clock time one animation frame may advance by. A tab in the
 * background gets no frames for a while, and the gap must not come back as
 * one enormous step that freezes the worker. */
export const MAX_FRAME_MS = 100;

/** Where the virtual clock should be after `wallDtMs` of wall-clock time at
 * `speed`, from `nowMs`. Never backwards, never more than one capped frame. */
export function nextTarget(nowMs, wallDtMs, speed) {
  const dt = Number.isFinite(wallDtMs)
    ? Math.min(Math.max(wallDtMs, 0), MAX_FRAME_MS)
    : 0;
  return nowMs + dt * speed;
}

/**
 * The top of the frames/s chart's axis for a series that peaks at `peak`.
 *
 * The chart draws four equal steps from 0 and labels each with a whole
 * number, so the top is four times a step of 1, 2 or 5 times a power of
 * ten: the smallest such step whose four steps reach the peak (and at least
 * 1). Every gridline then sits on the number it is labelled with.
 */
export function rateAxisMax(peak) {
  const need = Math.max(Number.isFinite(peak) ? peak : 0, 1) / 4;
  for (let decade = 1; ; decade *= 10) {
    for (const m of [1, 2, 5]) {
      if (m * decade >= need) return 4 * m * decade;
    }
  }
}

/**
 * The two live charts' series, built up from snapshots as they arrive.
 *
 * Snapshots come at whatever virtual times the animation reaches (1.6 s
 * apart at 100x), so a sample is kept only when `sampleMs` has passed since
 * the last one; a 600 s run then holds at most 1200 samples. Each sample's
 * rate is measured back to the newest sample at least `windowMs` older
 * (the oldest one, early in the run), the reroute sweep's 2 s window by
 * default.
 */
export function createHistory(
  scenario,
  { windowMs = 2000, sampleMs = 500 } = {},
) {
  const samples = [];
  const streamLabels = scenario.streams.map((s) => `${s.src} → ${s.dst}`);
  const nodeLabels = scenario.nodes.map((n) => n.name);

  function base(i) {
    const t = samples[i].t;
    let b = null;
    for (let j = i - 1; j >= 0; j--) {
      b = j;
      if (samples[j].t <= t - windowMs) break;
    }
    return b;
  }

  function series(labels, rate) {
    return labels.map((label, k) => ({
      label,
      points: samples.map((s, i) => {
        const b = base(i);
        return [s.t / 1000, b === null ? null : rate(samples[b], s, k)];
      }),
    }));
  }

  return {
    /** Record a snapshot; returns whether it became a sample. */
    push(snapshot) {
      const last = samples.at(-1);
      if (last && snapshot.t_ms < last.t + sampleMs) return false;
      samples.push({
        t: snapshot.t_ms,
        sent: snapshot.streams.map((s) => s.sent),
        delivered: snapshot.streams.map((s) => s.delivered),
        tx: snapshot.nodes.map((n) => n.tx_frames),
      });
      return true;
    },
    /** Delivery ratio (0..1) per stream; `null` where nothing was sent. */
    delivery() {
      return series(streamLabels, (a, b, k) => {
        const sent = b.sent[k] - a.sent[k];
        return sent > 0 ? (b.delivered[k] - a.delivered[k]) / sent : null;
      });
    },
    /** Frames each node put on the air, per second. */
    frames() {
      return series(
        nodeLabels,
        (a, b, k) => (b.tx[k] - a.tx[k]) / ((b.t - a.t) / 1000),
      );
    },
  };
}

/**
 * Which nodes a jammer is costing receptions, judged over virtual time.
 *
 * A node is flagged while its cumulative `jammed` counter rose within the
 * trailing `windowMs` (the charts' 2 s window by default). A rise is dated
 * at the snapshot that first shows it, so a node clears one window after the
 * last rise the page saw. Comparing only consecutive snapshots instead would
 * make the footprint a property of the frame rate: at 1x a frame is 16 ms of
 * virtual time, too short to hold a reception most of the time, and the
 * flag strobes; at 100x every frame holds one.
 */
export function createJamWatch({ windowMs = 2000 } = {}) {
  const last = new Map(); // name -> { jammed, roseAt }
  return {
    /** Fold in a snapshot; returns the names of the nodes flagged jammed. */
    update(snapshot) {
      const out = new Set();
      for (const n of snapshot.nodes) {
        const seen = last.get(n.name);
        let roseAt = seen?.roseAt ?? -Infinity;
        if (seen && n.jammed > seen.jammed) roseAt = snapshot.t_ms;
        last.set(n.name, { jammed: n.jammed, roseAt });
        if (n.up && snapshot.t_ms - roseAt < windowMs) out.add(n.name);
      }
      return out;
    },
  };
}

/** Each pair of neighbours once, at the better of the two routers' link
 * quality estimates scaled to 0..1 (`null` if neither has measured it). The
 * better one, because a link either side still rates is one the mesh can
 * still use. In first-seen order. */
export function linkView(snapshot) {
  const pairs = new Map();
  for (const l of snapshot.links) {
    const [a, b] =
      l.node < l.neighbour ? [l.node, l.neighbour] : [l.neighbour, l.node];
    const key = `${a}|${b}`;
    const q = l.quality === null ? null : l.quality / 255;
    const seen = pairs.get(key);
    if (!seen) pairs.set(key, { a, b, quality: q });
    else if (q !== null && (seen.quality === null || q > seen.quality))
      seen.quality = q;
  }
  return [...pairs.values()];
}

/** Every hop on a stream's current path, as an unordered `a|b` key. */
export function pathEdges(snapshot) {
  const edges = new Set();
  for (const s of snapshot.streams) {
    const p = s.path;
    if (!p) continue;
    for (let i = 1; i < p.length; i++) {
      edges.add(
        p[i - 1] < p[i] ? `${p[i - 1]}|${p[i]}` : `${p[i]}|${p[i - 1]}`,
      );
    }
  }
  return edges;
}

/** Fit the field into `width` pixels with `pad` around it, north up: the
 * lab's setup diagram's projection.
 *
 * `minSpan` (metres) is the smallest field the view shows. An axis narrower
 * than it is widened around its centre, so the editor has room to place a
 * node beside a lone one, and an empty field (the blank preset) is a
 * `minSpan` square around the origin. A field wider than `minSpan` on both
 * axes is drawn exactly as without it. `toWorld` inverts the projection:
 * the metres under a point of the view. */
export function project(points, width, pad, { minSpan = 0 } = {}) {
  const xs = points.length ? points.map((p) => p.x) : [0];
  const ys = points.length ? points.map((p) => p.y) : [0];
  const widen = (lo, hi) => {
    const grow = Math.max(minSpan - (hi - lo), 0) / 2;
    return [lo - grow, hi + grow];
  };
  const [x0, x1] = widen(Math.min(...xs), Math.max(...xs));
  const [y0, y1] = widen(Math.min(...ys), Math.max(...ys));
  const span = Math.max(x1 - x0, y1 - y0, 1);
  const k = (width - 2 * pad) / span;
  return {
    width,
    height: Math.round((y1 - y0) * k + 2 * pad),
    scale: k,
    x: (p) => pad + (p.x - x0) * k,
    y: (p) => pad + (y1 - p.y) * k,
    toWorld: (px, py) => ({ x: x0 + (px - pad) / k, y: y1 - (py - pad) / k }),
  };
}

/** Whether every point lands inside projection `p`'s view, padding
 * included. The editor keeps a frame across edits while this holds, so the
 * field does not slide under the pointer after each placement, and re-fits
 * only once a mark is dragged out of it. */
export function withinView(p, points) {
  return points.every((q) => {
    const [x, y] = [p.x(q), p.y(q)];
    return x >= 0 && x <= p.width && y >= 0 && y <= p.height;
  });
}
