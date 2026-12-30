---
# wf-f80t
title: 'fix(www): cloudflare rewrites the contact address and injects a beacon the csp blocks'
status: todo
type: bug
priority: normal
tags:
    - area::www
created_at: 2026-12-21T00:57:17Z
updated_at: 2026-12-25T19:11:26Z
---

Found by the M.4 Lighthouse pass (2026-12-21) against https://wayfndr.dev/.

Cloudflare adds a `<script src="https://static.cloudflareinsights.com/beacon.min.js/…" data-cf-beacon=…>` tag to every HTML response it serves a browser (it shows up for a `text/html` Accept header, not for a bare fetch). That is Cloudflare Web Analytics' automatic setup, switched on for the Pages project or the zone in the dashboard. Nothing in `infra/` or `www/` adds it.

Two consequences:

- The CSP (`script-src 'self' 'wasm-unsafe-eval'`) blocks it, so every page view logs a CSP violation in the console, and Lighthouse's best-practices score on production is 93 where the same build served locally scores 100 (`errors-in-console`, `inspector-issues`).
- It contradicts `www/_headers`' own comment ("no forms, no cookies and no analytics") and the marketing rule of no trackers. The CSP stops it collecting anything today, but that holds only while nobody loosens `script-src`.

Fix (Ben's, the Cloudflare dashboard): turn off Web Analytics' automatic setup for the `wayfinder-site` Pages project (Workers & Pages → wayfinder-site → Metrics → Web Analytics) or for the zone. Recommended over allowing the beacon in the CSP, which would add a third-party script to every page. Pages' own server-side request metrics stay available without the beacon.

## 2026-12-25: the email addresses too, and a fix from the repo's side

The zone also rewrites every `info@wayfndr.dev`. The visible address becomes
`[email protected]` and its `mailto:` link becomes `/cdn-cgi/l/email-protection#…`,
which answers 404. Only a script Cloudflare adds puts them back, so a reader
without JavaScript cannot get the page's only contact address. Live on
2026-12-25: three such links on `/`, one each on `/sim/`, `/sim/sandbox/` and
the 404 page.

`www/_headers` now sends `Cache-Control: no-transform` on `/`, `/sim/` and
`/sim/sandbox/`, which should stop both rewrites. That is untested: only the live
zone rewrites, and the previews sit behind a Cloudflare Access login.

**Check after the deploy** (the marketing lead's next run once the PR is merged).
Fetch `/`, `/sim/` and `/sim/sandbox/` with `Accept: text/html` and
`Accept-Encoding: br, gzip`:

| Check | If it fails |
|---|---|
| The response's `Cache-Control` has `no-transform` | The deploy has not landed, or the zone overrides the header. The other checks mean nothing until this passes. |
| `content-encoding` is `br` or `gzip` | **Take the three `no-transform` rules back out**, whatever the other checks say, and leave both rewrites to the dashboard. |
| No `email-protection` in the decoded body | Ben turns off Email Address Obfuscation for the zone (Scrape Shield). |
| No `cloudflareinsights` in the decoded body | Ben turns off Web Analytics' automatic setup, as above. |

Why compression wins: Cloudflare documents that `no-transform` turns off its own
compression, and that a response already compressed at the origin stays so. It
does not say which a Pages site is. Uncompressed, `/` goes from 7.7 KB to 28 KB
for every visitor, while the dashboard fixes both rewrites at no cost.

Done when all three pages pass the last three checks, whether through the header
or the dashboard, and Lighthouse on production shows no console errors. The 404
page is not part of that: the header rules do not cover it, only the dashboard
settings would.

## 2026-12-26: the check failed on compression, so the header is out

Fetched live at 04:00 UTC, eight hours after #580 deployed. `no-transform` reached
the browser and both rewrites stopped on all three pages, but none of them was
compressed any more: `/` was 28,477 bytes on the wire. The 404 page, which has no
such rule, was still gzipped. As the table says, the three rules come back out.

In their place, each contact link on the four pages (the 404 included) is wrapped
in `<!--email_off-->` … `<!--/email_off-->`. Cloudflare documents the marker for an
address; it does not say whether it covers a `mailto:` link, and only the live zone
can show it.

This replaces the table above. **Check after the deploy** (marketing lead), on `/`,
`/sim/`, `/sim/sandbox/` and an address that does not exist:

| Check | If it fails |
|---|---|
| `content-encoding` is `br` or `gzip` | The deploy has not landed, or something else turned compression off. |
| No `email-protection` in the decoded body | Ben turns off Email Address Obfuscation for the zone (Scrape Shield). |
| No `cloudflareinsights` in the decoded body | Expected to fail until Ben turns off Web Analytics' automatic setup, as above. Nothing in `www/` can do it without losing compression. |

Done when all four pages pass all three checks and Lighthouse on production shows
no console errors.

## 2026-12-30: the markers work; only the beacon is left

Fetched live at about 15:30 UTC with `Accept: text/html` and
`Accept-Encoding: gzip`, after #595 deployed:

| Page | Status | `content-encoding` | Bytes on the wire | `email-protection` | `cloudflareinsights` |
|---|---|---|---|---|---|
| `/` | 200 | gzip | 7,345 | 0 | 1 |
| `/sim/` | 200 | gzip | 2,541 | 0 | 1 |
| `/sim/sandbox/` | 200 | gzip | 2,523 | 0 | 1 |
| `/nope-xyz` (404 page) | 404 | gzip | 1,325 | 0 | 1 |

Compression is back, and the `<!--email_off-->` markers stopped the email
rewriting on all four pages, `mailto:` links included (the zone strips the
markers themselves, which is how it shows it read them). The contact address
is now plain `info@wayfndr.dev` in every page.

What is left needs the Cloudflare dashboard, and so needs Ben: turn off Web
Analytics' automatic setup for the `wayfinder-site` Pages project or the zone.
Nothing in `www/` can remove the beacon without losing compression. Once that
is done, the marketing lead fetches the four pages again and checks Lighthouse
on production for console errors, and this bean can close.
