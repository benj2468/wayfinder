---
# wf-vpi1
title: 'fix(sandbox): the sandbox page jumps from h1 to h3'
status: completed
type: bug
priority: low
tags:
    - area::sim
created_at: 2026-12-21T00:57:17Z
updated_at: 2026-12-21T04:23:06Z
---

Found by the M.4 Lighthouse pass (2026-12-21, mobile, local build of ec0a2e0 served with the production CSP): the sandbox's accessibility score is 98, failing `heading-order`.

`www/sim/sandbox/index.html` has its `<h1 class="lab-hero__title">` and then three `<h3 class="lab-chart__title">` (the mesh, the delivery ratio, frames per second) with no `<h2>` between them. A screen-reader user moving through the page by headings sees the charts as sub-sections of a section that does not exist.

Fix: add an `<h2>` for the section the charts sit in (it can be visually hidden if the design has no place for one), or make the chart titles `<h2>`. The lab (`www/sim/index.html`) passes the same audit and can serve as the model.

The page is the ml-engineer's (`www/sim/`). Done when Lighthouse shows `heading-order` passing on /sim/sandbox/.

## Summary of Changes

The sandbox's three chart titles are now `<h2>` (they were `<h3>` straight under the page's `<h1>`); the class carries all their styling, so nothing renders differently. `libs/wayfinder-sandbox/web/page.test.mjs` fails either sim page on a heading that skips a level going down.
