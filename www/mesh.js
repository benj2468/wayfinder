/*
 * The landing page's one script: the hero diagram, plus the page behaviours
 * (the nav's edge, and reveal-on-scroll). No dependencies, no build step.
 *
 * The diagram runs a real (tiny) shortest-path search over a real link graph
 * rather than replaying a scripted animation: a stream of frames, each node
 * forwarding by its own table. When a link goes down, frames on it are lost
 * (never re-sent), and once the tables converge the stream takes the
 * next-best path through the remaining edges —
 * which is also why a scripted version would have been more code, not less:
 * the failure sequence would have to be authored per edge. Beside it, a node
 * with no membership certificate keeps trying to join and is refused, which is
 * the other half of what the page sells.
 */

(() => {
  "use strict";

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* ------------------------------------------------------------ page bits */

  /* First, because the diagram below returns early when it is absent and
   * under reduced motion. */

  /* Reveal-on-scroll is progressive enhancement: nothing is hidden until this
   * class exists, so with scripts off the page is simply all there. */
  document.documentElement.classList.add("js");

  const nav = document.getElementById("nav");
  if (nav) {
    const onScroll = () => nav.classList.toggle("is-stuck", window.scrollY > 8);
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  const reveals = Array.from(document.querySelectorAll("[data-reveal]"));
  for (const el of reveals) {
    /* data-i is the template's 1-based item index ("01"); the CSS stagger
     * wants 0-based. Set through the CSSOM, which the CSP allows. */
    const i = parseInt(el.dataset.i, 10);
    if (i > 0) el.style.setProperty("--i", String(i - 1));
  }
  if (reduced || !("IntersectionObserver" in window)) {
    for (const el of reveals) el.classList.add("is-in");
  } else {
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (!e.isIntersecting) continue;
          e.target.classList.add("is-in");
          io.unobserve(e.target);
        }
      },
      { rootMargin: "0px 0px -12% 0px", threshold: 0.12 },
    );
    for (const el of reveals) io.observe(el);
  }

  const svg = document.getElementById("mesh");
  if (!svg) return;

  const NS = "http://www.w3.org/2000/svg";

  /* ------------------------------------------------------------- topology */

  /* Hand-placed rather than force-laid-out: the composition has to read at a
   * glance in a fixed 760x560 box, and a layout run would put nodes wherever
   * it liked each load. Positions are viewBox units. */
  const nodes = [
    { x: 70, y: 290, label: "drone" }, // 0 — source
    { x: 178, y: 150 },
    { x: 196, y: 300 },
    { x: 168, y: 438 },
    { x: 306, y: 214 },
    { x: 318, y: 362 },
    { x: 296, y: 492 },
    { x: 440, y: 118 },
    { x: 452, y: 274 },
    { x: 462, y: 420 },
    { x: 580, y: 190 },
    { x: 588, y: 344 },
    { x: 694, y: 268, label: "operator" }, // 12 — destination
  ];

  /* Every edge is bidirectional. Grouped by source node so the graph is
   * readable as a topology rather than a list of pairs. */
  // prettier-ignore
  const edges = [
    [0, 1], [0, 2], [0, 3],
    [1, 2], [1, 4], [1, 7],
    [2, 4], [2, 5],
    [3, 5], [3, 6],
    [4, 5], [4, 7], [4, 8],
    [5, 6], [5, 8], [5, 9],
    [6, 9],
    [7, 8], [7, 10],
    [8, 10], [8, 11],
    [9, 11],
    [10, 11], [10, 12],
    [11, 12],
  ];

  const SRC = 0;
  const DST = 12;

  /* The node that holds no certificate. It is in radio range of the mesh,
   * which is the point: range is not membership. */
  const ROGUE = { x: 682, y: 478 };

  const dist = (a, b) =>
    Math.hypot(nodes[a].x - nodes[b].x, nodes[a].y - nodes[b].y);

  /* Edge indices currently considered down, oldest first. */
  const down = [];
  const isDown = (i) => down.includes(i);

  /* Dijkstra over the up edges. Thirteen nodes — an adjacency scan per step
   * is cheaper than any structure that would make it asymptotically better. */
  function route(exclude = -1, from = SRC) {
    const n = nodes.length;
    const best = new Array(n).fill(Infinity);
    const prev = new Array(n).fill(-1);
    const seen = new Array(n).fill(false);
    best[from] = 0;

    for (;;) {
      let u = -1;
      for (let i = 0; i < n; i++) {
        if (!seen[i] && best[i] < (u === -1 ? Infinity : best[u])) u = i;
      }
      if (u === -1) break;
      seen[u] = true;

      edges.forEach(([a, b], i) => {
        if (i === exclude || isDown(i)) return;
        const v = a === u ? b : b === u ? a : -1;
        if (v === -1) return;
        const alt = best[u] + dist(a, b);
        if (alt < best[v]) {
          best[v] = alt;
          prev[v] = u;
        }
      });
    }

    if (best[DST] === Infinity) return null;
    const path = [];
    for (let at = DST; at !== -1; at = prev[at]) path.unshift(at);
    return path;
  }

  /* --------------------------------------------------------------- render */

  const el = (name, attrs) => {
    const e = document.createElementNS(NS, name);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  };

  const gRange = el("g", {});
  const gLinks = el("g", {});
  const gProbe = el("g", {});
  const gRoute = el("g", {});
  const gNodes = el("g", {});
  const gText = el("g", {});
  svg.append(gRange, gLinks, gProbe, gRoute, gNodes, gText);

  /* A faint radio-range ring per node: the field this mesh lives in is
   * coverage, not cabling. */
  nodes.forEach((nd) => {
    gRange.append(
      el("circle", { class: "mesh-range", cx: nd.x, cy: nd.y, r: 62 }),
    );
  });

  const linkEls = edges.map(([a, b]) => {
    const line = el("line", {
      class: "mesh-link",
      x1: nodes[a].x,
      y1: nodes[a].y,
      x2: nodes[b].x,
      y2: nodes[b].y,
    });
    gLinks.append(line);
    return line;
  });

  const routeEl = el("polyline", { class: "mesh-route", points: "" });
  gRoute.append(routeEl);

  const label = (x, y, text, extra = "") => {
    const t = el("text", {
      class: "mesh-label" + extra,
      x,
      y,
      "text-anchor": "middle",
    });
    t.textContent = text;
    gText.append(t);
  };

  nodes.forEach((nd, i) => {
    const endpoint = i === SRC || i === DST;
    gNodes.append(
      el("rect", {
        class: "mesh-node" + (endpoint ? " is-endpoint" : ""),
        x: nd.x - (endpoint ? 8 : 6),
        y: nd.y - (endpoint ? 8 : 6),
        width: endpoint ? 16 : 12,
        height: endpoint ? 16 : 12,
      }),
    );
    // The operator's label goes above it: routes arrive from below-left.
    if (nd.label) label(nd.x, nd.y + (i === DST ? -20 : 32), nd.label);
  });

  gNodes.append(
    el("rect", {
      class: "mesh-rogue",
      x: ROGUE.x - 7,
      y: ROGUE.y - 7,
      width: 14,
      height: 14,
    }),
  );
  label(ROGUE.x, ROGUE.y + 32, "unsigned", " mesh-label--rogue");

  /* ----------------------------------------------------------------- rogue */

  /* Nearest members first: the rogue tries whoever it can hear best. */
  const rogueTargets = nodes
    .map((nd, i) => ({ i, d: Math.hypot(nd.x - ROGUE.x, nd.y - ROGUE.y) }))
    .sort((a, b) => a.d - b.d)
    .slice(0, 3)
    .map((t) => t.i);

  /* A join attempt: a probe reaches toward a member, which checks for a
   * certificate signed by the mesh's root, finds none, and refuses. */
  function probe(target, animate) {
    const nd = nodes[target];
    const line = el("line", {
      class: "mesh-probe",
      x1: ROGUE.x,
      y1: ROGUE.y,
      x2: ROGUE.x,
      y2: ROGUE.y,
    });
    const mx = ROGUE.x + (nd.x - ROGUE.x) * 0.62;
    const my = ROGUE.y + (nd.y - ROGUE.y) * 0.62;
    const x = el("path", {
      class: "mesh-x",
      d: `M${mx - 6} ${my - 6}L${mx + 6} ${my + 6}M${mx + 6} ${my - 6}L${mx - 6} ${my + 6}`,
      opacity: 0,
    });
    gProbe.append(line, x);

    const refuse = () => {
      line.setAttribute("x2", mx);
      line.setAttribute("y2", my);
      line.classList.add("is-refused");
      x.setAttribute("opacity", 1);
    };

    if (!animate) {
      refuse();
      return;
    }

    const start = performance.now();
    const reach = (now) => {
      const p = Math.min((now - start) / 700, 1);
      line.setAttribute("x2", ROGUE.x + (mx - ROGUE.x) * p);
      line.setAttribute("y2", ROGUE.y + (my - ROGUE.y) * p);
      if (p < 1) {
        requestAnimationFrame(reach);
        return;
      }
      refuse();
      setTimeout(() => {
        line.setAttribute("opacity", 0);
        x.setAttribute("opacity", 0);
        setTimeout(() => {
          line.remove();
          x.remove();
        }, 700);
      }, 1500);
    };
    requestAnimationFrame(reach);
  }

  /* --------------------------------------------------------------- flow */

  /* What the diagram shows is a *stream*, not one frame: the source emits a
   * frame every EMIT ms and each one is forwarded hop by hop, every node
   * choosing its own next hop from its own table. No node holds the path.
   *
   * Two things a real BATMAN mesh does that the diagram keeps honest:
   *
   * - A frame on a link that fails is lost. Nothing re-sends it; recovering
   *   it is the transport's job (TCP, or the application), not the router's.
   * - Nodes do not learn of a failure the instant it happens. They keep
   *   forwarding into the dead link until its originator messages stop
   *   arriving, so frames sent in that window are lost too. Then every table
   *   switches, and the stream bends onto the new path by itself.
   *
   * `down` is what is true; `believed` is what the tables have caught up
   * with, CONVERGE ms later. */
  const EMIT = 190; // ms between frames from the source
  const SPEED = 150; // viewBox units per second
  const CONVERGE = 1300; // ms before the tables notice a change
  const believed = [];
  const isBelievedDown = (i) => believed.includes(i);

  /* Each node's next hop toward DST under what the tables believe. */
  let table = [];
  function learn() {
    const saved = down.splice(0, down.length, ...believed);
    table = nodes.map((_, i) => {
      if (i === DST) return null;
      const p = route(-1, i);
      return p && p.length > 1 ? p[1] : null;
    });
    down.splice(0, down.length, ...saved);
  }

  const edgeIndex = (u, v) =>
    edges.findIndex(([a, b]) => (a === u && b === v) || (a === v && b === u));

  /* The path the stream is taking right now, read off the tables. */
  function believedPath() {
    const p = [SRC];
    for (let at = SRC, guard = 0; at !== DST && guard < nodes.length; guard++) {
      at = table[at];
      if (at === null) return null;
      p.push(at);
    }
    return p;
  }

  function drawLinks() {
    linkEls.forEach((l, i) => l.classList.toggle("is-down", isDown(i)));
  }

  const showPath = (p) =>
    routeEl.setAttribute(
      "points",
      p ? p.map((i) => `${nodes[i].x},${nodes[i].y}`).join(" ") : "",
    );

  drawLinks();
  learn();

  if (reduced) {
    /* No motion to carry the story, so show the settled result instead: the
     * path the stream takes, and the rogue already refused. */
    const p = believedPath();
    showPath(p);
    probe(rogueTargets[0], false);
    return;
  }

  routeEl.classList.add("is-flow");

  /* --------------------------------------------------------- the frames */

  const gFlow = el("g", {});
  gNodes.before(gFlow);
  const frames = [];

  function spawn() {
    const to = table[SRC];
    if (to === null) return;
    const dot = el("circle", {
      class: "mesh-packet",
      cx: nodes[SRC].x,
      cy: nodes[SRC].y,
      r: 3.4,
    });
    gFlow.append(dot);
    frames.push({ at: SRC, to, p: 0, dot });
  }

  /* A frame that hit a dead link: it stops where it is, flashes, and is gone.
   * It is not re-sent. */
  function lose(f) {
    f.dot.classList.add("is-lost");
    f.dot.setAttribute("r", 6);
    setTimeout(() => f.dot.remove(), 650);
  }

  let last = 0;
  let nextEmit = 0;
  function step(now) {
    if (!last) last = now;
    const dt = Math.min((now - last) / 1000, 0.05); // clamp after a tab switch
    last = now;

    if (now >= nextEmit) {
      spawn();
      nextEmit = now + EMIT;
    }

    for (let k = frames.length - 1; k >= 0; k--) {
      const f = frames[k];
      const a = nodes[f.at];
      const b = nodes[f.to];
      f.p += (SPEED * dt) / Math.hypot(b.x - a.x, b.y - a.y);

      /* A dead link carries nothing: the frame gets partway out and dies. */
      if (isDown(edgeIndex(f.at, f.to)) && f.p >= 0.45) {
        frames.splice(k, 1);
        lose(f);
        continue;
      }

      if (f.p >= 1) {
        /* Arrived at the next hop, which decides for itself from its own
         * table, knowing nothing about where the frame has been. */
        f.at = f.to;
        f.p -= 1;
        const nxt = f.at === DST ? null : table[f.at];
        if (nxt === null) {
          frames.splice(k, 1);
          f.dot.remove();
          continue;
        }
        f.to = nxt;
      }

      const c = nodes[f.at];
      const d = nodes[f.to];
      f.dot.setAttribute("cx", c.x + (d.x - c.x) * f.p);
      f.dot.setAttribute("cy", c.y + (d.y - c.y) * f.p);
    }

    requestAnimationFrame(step);
  }

  /* --------------------------------------------------------- link failure */

  /* Take down a link the stream is using — a failure on a link nothing was
   * carrying demonstrates nothing. Never one whose loss would strand either
   * endpoint, since a partition is a different story than this one. */
  function dropLink() {
    const path = believedPath();
    if (!path) return;
    const candidates = [];
    for (let i = 0; i < path.length - 1; i++) {
      const idx = edgeIndex(path[i], path[i + 1]);
      if (idx === -1 || isDown(idx)) continue;
      if (route(idx, SRC)) candidates.push(idx);
    }
    if (!candidates.length) return;

    const idx = candidates[Math.floor(Math.random() * candidates.length)];
    down.push(idx);
    if (down.length > 2) down.shift(); // heal the oldest failure
    drawLinks();

    /* Frames already on that link are lost where they are. */
    for (let k = frames.length - 1; k >= 0; k--) {
      if (edgeIndex(frames[k].at, frames[k].to) === idx) {
        lose(frames[k]);
        frames.splice(k, 1);
      }
    }

    /* The tables catch up a moment later; from then on the stream simply
     * takes the other path. */
    setTimeout(() => {
      believed.splice(0, believed.length, ...down);
      learn();
      const p = believedPath();
      showPath(p);
    }, CONVERGE);
  }

  showPath(believedPath());
  requestAnimationFrame(step);

  /* The failure is the whole point of the diagram, so land the first one while
   * the visitor is still watching rather than a full interval in. The rogue's
   * attempts interleave with the failures so the two never share a moment. */
  setTimeout(() => {
    dropLink();
    setInterval(dropLink, 6400);
  }, 2400);

  let tries = 0;
  setTimeout(() => {
    const attempt = () =>
      probe(rogueTargets[tries++ % rogueTargets.length], true);
    attempt();
    setInterval(attempt, 6400);
  }, 5600);
})();
