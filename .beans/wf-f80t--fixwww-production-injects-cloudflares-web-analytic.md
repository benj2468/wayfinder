---
# wf-f80t
title: 'fix(www): production injects cloudflare''s web analytics beacon, which the csp blocks'
status: todo
type: bug
priority: normal
tags:
    - area::www
created_at: 2026-12-21T00:57:17Z
updated_at: 2026-12-21T00:57:17Z
---

Found by the M.4 Lighthouse pass (2026-12-21) against https://wayfndr.dev/.

Cloudflare adds a `<script src="https://static.cloudflareinsights.com/beacon.min.js/…" data-cf-beacon=…>` tag to every HTML response it serves a browser (it shows up for a `text/html` Accept header, not for a bare fetch). That is Cloudflare Web Analytics' automatic setup, switched on for the Pages project or the zone in the dashboard. Nothing in `infra/` or `www/` adds it.

Two consequences:

- The CSP (`script-src 'self' 'wasm-unsafe-eval'`) blocks it, so every page view logs a CSP violation in the console, and Lighthouse's best-practices score on production is 93 where the same build served locally scores 100 (`errors-in-console`, `inspector-issues`).
- It contradicts `www/_headers`' own comment ("no forms, no cookies and no analytics") and the marketing rule of no trackers. The CSP stops it collecting anything today, but that holds only while nobody loosens `script-src`.

Fix (Ben's, the Cloudflare dashboard): turn off Web Analytics' automatic setup for the `wayfinder-site` Pages project (Workers & Pages → wayfinder-site → Metrics → Web Analytics) or for the zone. Recommended over allowing the beacon in the CSP, which would add a third-party script to every page. Pages' own server-side request metrics stay available without the beacon.

Done when a browser-Accept fetch of https://wayfndr.dev/ has no `cloudflareinsights` script and Lighthouse on production shows no console errors.
