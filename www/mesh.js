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

  /* One frame on one route through the whole page, driven by the scroll and
   * nothing else: no clock, no looping, and scrolling back runs it back.
   *
   * The route runs down the spine in the left gutter (styles.css). Where the
   * network band's wire spans the page, it turns along the wire, crosses it,
   * and comes down the right gutter, where the checklist's boxes hang on
   * desktop; stacked, the network nodes and the boxes all hang on the spine,
   * so the route never leaves it. Either way it goes into each box at its
   * top edge and out at its bottom, arming the box as it enters and
   * disarming it as it backs out, and runs on to the foot of the footer.
   *
   * Each turn is reached when it crosses READ of the way down the window, so
   * everything the frame does happens on screen; a stretch across the page
   * is given a little scroll of its own to cross in. Corners are rounded and
   * the trail follows the route, so a turn reads as one motion. */
  if (!reduced && document.body.classList.contains("has-spine")) {
    const SVGNS = "http://www.w3.org/2000/svg";
    const READ = 0.55; // of the window's height
    const ACROSS = 0.6; // px of scroll per px of travel across the page,
    const ACROSS_MAX = 0.3; // but never more than this many windows of it
    const ALONG = 0.25; // px of scroll per px down, where the turns allow
    const INSET = 28; // px, the route's ends from the page's ends
    const RADIUS = 28; // px, of a rounded corner
    const CURVE = 12; // straight pieces a corner is drawn with
    const TRAIL = 64; // px of route the trail covers behind the frame
    const TRAIL_PIECES = 12;

    const layer = document.createElement("div");
    layer.className = "spine";
    layer.setAttribute("aria-hidden", "true");
    const wireSvg = document.createElementNS(SVGNS, "svg");
    wireSvg.setAttribute("class", "spine__wire");
    const trail = document.createElementNS(SVGNS, "g");
    trail.setAttribute("class", "spine__trail");
    const trailPieces = Array.from({ length: TRAIL_PIECES }, (_, k) => {
      const l = document.createElementNS(SVGNS, "line");
      l.setAttribute("stroke-opacity", String(0.9 * (1 - k / TRAIL_PIECES)));
      trail.append(l);
      return l;
    });
    const pkt = document.createElement("span");
    pkt.className = "spine__pkt";
    layer.append(wireSvg, pkt);
    document.body.append(layer);
    document.body.classList.add("has-route");

    const ctls = Array.from(document.querySelectorAll(".sec__list .ctl"));
    let pts = []; // the route's turns, page px
    let ts = []; // the scroll at which the frame reaches each
    let poly = []; // the route as drawn, corners rounded: [x, y, length]
    let turnL = []; // length along poly at which each turn falls
    let boxes = []; // [enter, leave] lengths along poly, one per control
    let rules = []; // rules that light as the frame passes: { el, cls, L }
    let reds = []; // page y ranges of the red band
    let lastL = -1;
    let dir = 1;

    /* Offsets rather than bounding rects: an element not yet revealed is
     * still translated, and the network wire is scaled to nothing. */
    const absTop = (el) => {
      let y = 0;
      for (let e = el; e; e = e.offsetParent) y += e.offsetTop;
      return y;
    };
    const absLeft = (el) => {
      let x = 0;
      for (let e = el; e; e = e.offsetParent) x += e.offsetLeft;
      return x;
    };
    /* Where a rule the route runs along is painted. Bounding rects keep the
     * fraction offsets round away, which would put the route a pixel off the
     * rule; used only on elements that are never translated. */
    const ruleY = (el) => el.getBoundingClientRect().top + window.scrollY;
    /* The box is an <svg>, which has no offsets; its place within its row is
     * unaffected by the row's own transform. */
    const boxCentre = (ctl) => {
      const box = ctl.querySelector(".ctl__box");
      const b = box.getBoundingClientRect();
      const r = ctl.getBoundingClientRect();
      return {
        x: absLeft(ctl) + b.left - r.left + b.width / 2,
        y: absTop(ctl) + b.top - r.top + b.height / 2,
        /* From the stylesheet, not the rect: the box scales as it is hit. */
        h: parseFloat(getComputedStyle(box).height) / 2,
      };
    };
    const crisp = (v) => Math.round(v) + 0.5;

    /* The point at length L along the drawn route. */
    const at = (L) => {
      let lo = 0;
      let hi = poly.length - 1;
      while (hi - lo > 1) {
        const mid = (lo + hi) >> 1;
        if (poly[mid][2] <= L) lo = mid;
        else hi = mid;
      }
      const a = poly[lo];
      const b = poly[hi];
      const span = b[2] - a[2];
      const f = span > 0 ? Math.min(1, Math.max(0, (L - a[2]) / span)) : 0;
      return [a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f];
    };
    const inBox = (L) => boxes.some(([a, b]) => L > a && L < b);
    /* The length along the route at which it first comes level with page
     * height y. The route only ever runs down or across, so poly's heights
     * never fall and a binary search finds it. */
    const levelWith = (y) => {
      let lo = 0;
      let hi = poly.length - 1;
      if (poly[hi][1] < y) return Infinity;
      while (hi - lo > 1) {
        const mid = (lo + hi) >> 1;
        if (poly[mid][1] < y) lo = mid;
        else hi = mid;
      }
      const a = poly[lo];
      const b = poly[hi];
      if (b[1] === a[1]) return b[2];
      return a[2] + ((y - a[1]) / (b[1] - a[1])) * (b[2] - a[2]);
    };

    const measure = () => {
      const W = document.documentElement.clientWidth;
      const hero = document.querySelector(".hero");
      const end =
        document.querySelector(".foot") || document.querySelector("main");
      if (!hero || !end) return;
      const sx = crisp(parseFloat(getComputedStyle(hero, "::after").left));
      const H = absTop(end) + end.offsetHeight;
      layer.style.height = `${H}px`;

      /* The turns. The boxes' gutter is the right one on desktop and the
       * spine itself when stacked; the stylesheet decides which. */
      pts = [[sx, INSET]];
      const enter = [];
      const bx = crisp(ctls.length ? boxCentre(ctls[0]).x : sx);
      const wire = document.querySelector(".net__wire");
      if (bx !== sx) {
        if (wire && getComputedStyle(wire).display !== "none") {
          const yb = crisp(ruleY(wire)); // scaled across only, never down
          pts.push([sx, yb], [bx, yb]);
        } else {
          const y0 = crisp(ruleY(ctls[0].parentElement)); // the first rule
          pts.push([sx, y0], [bx, y0]);
        }
      }
      for (const c of ctls) {
        const b = boxCentre(c);
        enter.push(pts.length);
        pts.push([bx, b.y - b.h], [bx, b.y + b.h]);
      }
      pts.push([pts[pts.length - 1][0], H - INSET]);

      /* The scroll at which each turn is reached. */
      const vh = window.innerHeight;
      const room = Math.max(1, document.documentElement.scrollHeight - vh);
      ts = [0];
      for (let i = 1; i < pts.length; i++) {
        const dx = Math.abs(pts[i][0] - pts[i - 1][0]);
        const dy = Math.abs(pts[i][1] - pts[i - 1][1]);
        const own = Math.min(dx * ACROSS, ACROSS_MAX * vh) + dy * ALONG;
        ts.push(Math.max(ts[i - 1] + own, pts[i][1] - READ * vh));
      }
      /* The last turn is the bottom of the page, reached at the bottom of
       * the scroll; squeeze the rest in ahead of it if they overrun. */
      const n = ts.length - 1;
      if (n > 1 && ts[n - 1] > room * 0.97) {
        const k = (room * 0.97) / ts[n - 1];
        for (let i = 0; i < n; i++) ts[i] *= k;
      }
      ts[n] = room;

      /* The drawn route: the turns joined straight, each corner rounded
       * with a quadratic curve through it, its turn falling mid-curve. */
      poly = [];
      turnL = [];
      const put = (x, y) => {
        const last = poly[poly.length - 1];
        const L = last ? last[2] + Math.hypot(x - last[0], y - last[1]) : 0;
        poly.push([x, y, L]);
        return L;
      };
      turnL.push(put(pts[0][0], pts[0][1]));
      for (let i = 1; i < n; i++) {
        const [ax, ay] = pts[i - 1];
        const [px, py] = pts[i];
        const [cx, cy] = pts[i + 1];
        const l1 = Math.hypot(px - ax, py - ay);
        const l2 = Math.hypot(cx - px, cy - py);
        const cross = (px - ax) * (cy - py) - (py - ay) * (cx - px);
        if (!l1 || !l2 || Math.abs(cross) < 1e-6) {
          turnL.push(put(px, py));
          continue;
        }
        const r = Math.min(RADIUS, l1 / 2, l2 / 2);
        const inX = px - ((px - ax) / l1) * r;
        const inY = py - ((py - ay) / l1) * r;
        const outX = px + ((cx - px) / l2) * r;
        const outY = py + ((cy - py) / l2) * r;
        put(inX, inY);
        let mid = 0;
        for (let k = 1; k <= CURVE; k++) {
          const t = k / CURVE;
          const u = 1 - t;
          const L = put(
            u * u * inX + 2 * u * t * px + t * t * outX,
            u * u * inY + 2 * u * t * py + t * t * outY,
          );
          if (k === CURVE / 2) mid = L;
        }
        turnL.push(mid);
      }
      turnL.push(put(pts[n][0], pts[n][1]));
      boxes = enter.map((e) => [turnL[e], turnL[e + 1]]);

      /* The rules of the two lists below the network band, each lit when
       * the frame comes level with it: the checklist's rows, top and the
       * last one's foot, and the applications' rows, the list's top and
       * each row's foot. Lit by position, so a rule stays lit all the way
       * down and goes out only when the reader scrolls back above it. */
      const rule = (el, cls, y) => rules.push({ el, cls, L: levelWith(y) });
      rules = [];
      ctls.forEach((c) => rule(c, "is-lit", absTop(c)));
      const lastCtl = ctls[ctls.length - 1];
      if (lastCtl) {
        rule(lastCtl, "is-lit-end", absTop(lastCtl) + lastCtl.offsetHeight);
      }
      const apps = document.querySelector(".apps");
      if (apps) {
        rule(apps, "is-lit", absTop(apps));
        for (const a of apps.querySelectorAll(".app")) {
          rule(a, "is-lit", absTop(a) + a.offsetHeight);
        }
      }

      /* Draw it a piece per band, in that band's ink, leaving out the
       * stretches inside the boxes. */
      const bands = Array.from(
        document.querySelectorAll(".hero, .band, .foot"),
        (el) => ({
          top: absTop(el),
          bottom: absTop(el) + el.offsetHeight,
          ink: getComputedStyle(el).color,
          red: el.classList.contains("band--red"),
        }),
      );
      reds = bands.filter((b) => b.red);
      wireSvg.setAttribute("width", String(W));
      wireSvg.setAttribute("height", String(H));
      wireSvg.replaceChildren();
      const draw = (x1, y1, x2, y2) => {
        const my = (y1 + y2) / 2;
        const band = bands.find((b) => my >= b.top && my < b.bottom);
        if (!band) return;
        const line = document.createElementNS(SVGNS, "line");
        line.setAttribute("x1", String(x1));
        line.setAttribute("y1", String(y1));
        line.setAttribute("x2", String(x2));
        line.setAttribute("y2", String(y2));
        line.setAttribute("stroke", band.ink);
        line.setAttribute("stroke-opacity", "0.24");
        if (x1 === x2 || y1 === y2) {
          line.setAttribute("shape-rendering", "crispEdges");
        }
        wireSvg.append(line);
      };
      for (let i = 1; i < poly.length; i++) {
        const [x1, y1, L1] = poly[i - 1];
        const [x2, y2, L2] = poly[i];
        if (inBox((L1 + L2) / 2)) continue;
        /* A long run down the page crosses bands: cut it at each edge. */
        const cuts = [y1];
        for (const b of bands) {
          for (const e of [b.top, b.bottom]) {
            if (e > Math.min(y1, y2) && e < Math.max(y1, y2)) cuts.push(e);
          }
        }
        cuts.push(y2);
        cuts.sort((a, b) => (y2 >= y1 ? a - b : b - a));
        for (let k = 1; k < cuts.length; k++) {
          const f1 = y2 === y1 ? 0 : (cuts[k - 1] - y1) / (y2 - y1);
          const f2 = y2 === y1 ? 1 : (cuts[k] - y1) / (y2 - y1);
          draw(x1 + (x2 - x1) * f1, cuts[k - 1], x1 + (x2 - x1) * f2, cuts[k]);
        }
      }
      wireSvg.append(trail);
      lastL = -1;
    };

    /* Length along the route for a scroll position. */
    const locate = (s) => {
      let i = 0;
      while (i < ts.length - 2 && s >= ts[i + 1]) i++;
      const span = ts[i + 1] - ts[i];
      const f = span > 0 ? Math.min(1, Math.max(0, (s - ts[i]) / span)) : 1;
      return turnL[i] + (turnL[i + 1] - turnL[i]) * f;
    };

    const update = () => {
      if (poly.length < 2) return;
      const L = locate(window.scrollY);
      if (lastL >= 0 && L !== lastL) dir = L > lastL ? 1 : -1;
      lastL = L;
      const [x, y] = at(L);
      pkt.style.transform = `translate(${x}px, ${y}px)`;

      /* In a box, the frame is out of sight: the box has taken it. */
      const hidden = inBox(L);
      pkt.style.opacity = hidden ? "0" : "";
      trail.style.display = hidden ? "none" : "";

      /* The trail lies along the route behind the frame, back the way it
       * came, and stops where that way comes out of a box or off the end. */
      const total = poly[poly.length - 1][2];
      let room = dir > 0 ? L : total - L;
      for (const [a, b] of boxes) {
        if (dir > 0 && b <= L) room = Math.min(room, L - b);
        if (dir < 0 && a >= L) room = Math.min(room, a - L);
      }
      const reach = Math.min(TRAIL, room);
      const onRed = reds.some((b) => y >= b.top && y < b.bottom);
      trail.setAttribute(
        "class",
        onRed ? "spine__trail is-on-red" : "spine__trail",
      );
      let prev = [x, y];
      trailPieces.forEach((piece, k) => {
        const next = at(L - (dir * (reach * (k + 1))) / TRAIL_PIECES);
        piece.setAttribute("x1", String(prev[0]));
        piece.setAttribute("y1", String(prev[1]));
        piece.setAttribute("x2", String(next[0]));
        piece.setAttribute("y2", String(next[1]));
        prev = next;
      });
      pkt.classList.toggle("is-on-red", onRed);
      for (const r of rules) r.el.classList.toggle(r.cls, L >= r.L);
      ctls.forEach((c, k) => {
        c.classList.toggle("is-checked", !!boxes[k] && L >= boxes[k][0]);
      });
    };

    let queued = false;
    const queue = () => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(() => {
        queued = false;
        update();
      });
    };
    window.addEventListener("scroll", queue, { passive: true });
    new ResizeObserver(() => {
      measure();
      queue();
    }).observe(document.body);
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
