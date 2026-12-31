# wayfndr.dev — the public landing page

A hand-authored static site. No framework, no bundler, no build step: `www/` is
already the site, and `scripts/build-site.sh` only assembles it with the logo.

That is a deliberate choice rather than an omission. A marketing page is three
files that change a few times a year; a toolchain around them would be a second
thing to keep alive, would put a `node_modules` in the dependency graph of a
repo whose entire point is a `no_std` core, and would make the page's build the
slowest part of a pipeline that otherwise compiles Rust for four targets. If
this ever grows into a docs site with many pages, that is the moment to
reconsider — not before.

## Layout

| File                        | What it is                                                                                            |
| --------------------------- | ----------------------------------------------------------------------------------------------------- |
| `content.md`                | **Every word on the landing page.** Edit this, not the HTML. See "Editing the copy" below.            |
| `index.template.html`       | The landing page's markup, with a placeholder for each piece of copy in `content.md`.                 |
| `styles.css`                | All styling, driven by the token block at the top.                                                    |
| `mesh.js`                   | The hero diagram, plus two small page behaviours. No dependencies.                                    |
| `og.html`                   | 1200×630 source for the social card. **Not published** — the build script deletes it from the output. |
| `sim/`                      | The simulation lab (`/sim/`): `index.html`, `lab.css`, `lab.js`, and `data/*.json` exported by the scenarios. |
| `fonts/`                    | Inter, JetBrains Mono and Space Grotesk, self-hosted (see below), with their OFL licences. |
| `_headers`                  | Cloudflare Pages security headers + cache policy.                                                     |
| `404.html`                  | Served, with a 404 status, for any address that does not exist. Without this file Cloudflare Pages answers those with `index.html` and a 200. |
| `robots.txt`, `sitemap.xml` | Standard.                                                                                             |

The logo is **not** in this directory. `assets/logo/` is the repo's single
source of truth for the mark (see its own `README.md`), and the build script
copies the three files in at assemble time — so the page cannot drift from the
dashboard's copy of the mark.

**Stylesheet and script links get a content hash at build time.** Write them
plain (`href="/styles.css"`); `scripts/stamp-assets.py` rewrites each to
`/styles.css?v=<hash>` in the built site. Cloudflare's edge keeps CSS and JS,
but not HTML, across a deploy for as long as `_headers` allows, so without the
hash a deploy served the new page with the old stylesheet. A link to an asset
that is not in the build fails it. Keep the zone's caching level at Standard
(`aggressive` in the API): the lower levels ignore query strings, which would
undo the hash. The modules the sandbox loads from its own scripts are not reached by it, so
`_headers` serves `/sim/sandbox/*` with `no-cache` instead.

**The fonts are self-hosted, so a visit contacts no one but this origin.**
`fonts/` holds one variable `woff2` per family, Google Fonts' latin subset
(the same bytes `fonts.gstatic.com` served), and `styles.css` declares them;
every page, the lab and sandbox included, loads that stylesheet. The latin
`unicode-range` covers every character the pages use except `→`, which no
subset of these families ever covered. A character outside the range falls
back to the system font, so copy in another script needs its subset added
here first. The CSP's `font-src 'self'` would block any other host anyway.

## Editing the copy

The landing page's prose lives in `content.md`, apart from its markup, so the
words can be changed without opening HTML. `scripts/render-site.py` (standard
library only) joins it to `index.template.html` at build time; the header
comment in `content.md` explains the format for the editor, and the script's
docstring the template syntax. Neither source file is published.

The renderer fails the build on any mismatch in either direction: a
placeholder with no copy behind it, or copy that no placeholder shows. So a
typo'd key in `content.md` stops the build rather than silently disappearing
from the page. `scripts/tests/test_render_site.py` covers the renderer and
renders the real page, so CI's pytest job catches a mismatch before merge.

The other pages (`sim/`, `404.html`) are still hand-written HTML.

**`just site-dev` is the editing loop**: leave the page open, save
`content.md`, and the tab reloads with the result. A build error keeps the last
good page up and shows the error in a banner. The reload hook is injected by
`scripts/site-dev.py` only, never written into the built site, whose CSP would
refuse an inline script anyway.

**The landing page has no top bar**, on purpose: the hero carries the name, and
the simulation lab and sandbox are small links in the footer (the sandbox also
has its own call to action). The lab and sandbox pages keep their bar, since a
long results page needs a way home.

## Working on it

```bash
just site-dev        # serve at http://127.0.0.1:8899, rebuild + reload on every save
just site-build      # assemble into dist/site
just site-serve      # assemble and serve at http://127.0.0.1:8899
nix fmt              # prettier formats www/*.{html,css,js}; treefmt owns the rest
```

There is no test suite. What there is instead: the build script fails if any
required file is missing from the output, so a renamed stylesheet cannot ship as
a 404.

## Design notes

The palette is the logo's: near-black ink, warm paper, and the mark's red as
the one accent. Rhythm comes from full-bleed bands that alternate dark and
paper (`.section--ink` re-points the shared tokens rather than overriding every
descendant rule), with one red band for the call to action. The landing page
is mostly dark; the simulation lab stays on paper, because its chart palette
was validated against that surface. The nav and footer are dark everywhere,
which is what ties the two together.

Scroll animations (reveal, stagger, the Network wire drawing in, the Security
checks ticking) are progressive enhancement: `mesh.js` marks `<html>` before
anything is hidden, so with JavaScript off every word is visible, and
`prefers-reduced-motion` shows everything settled at once.

- **The footer mark is a CSS `mask`, not an `<img>`.** `wayfinder-mark-mono.svg`
  is `fill="currentColor"`, which does not resolve through a referenced SVG —
  as an `<img>` it renders black on the black footer. `assets/logo/README.md`
  covers this; the mask keys off alpha and takes its colour from
  `background-color`.
- **Red text is `--red-text`, never `--red`.** The mark's red is under WCAG
  AA (4.5:1) on every paper surface, and `--red-ink` is under it on the ink
  section's cards, so red _copy_ takes a darker shade on paper and a lighter
  one on ink (`.section--ink` re-points the token). `--red` and `--red-ink`
  stay for fills, strokes and rules, where the bar is 3:1. Lighthouse does
  not catch every case: its pass did not flag the `01`–`04` labels, which
  failed.

The hero diagram runs a real Dijkstra over a real link graph rather than
replaying a scripted animation, because the failure sequence would otherwise
have to be authored per edge — more code, not less. It respects
`prefers-reduced-motion` by rendering the converged graph and stopping. The
hero animation has no pause button; that is Ben's decision (#547).

### Regenerating the social card

Open Graph consumers will not render SVG, so `og.png` has to be a raster. It is
rendered from `og.html` so it stays in sync with the site's own type and
palette:

```bash
just site-build
cp www/og.html dist/site/          # build-site.sh strips it from the output
npx --yes playwright screenshot \
  --viewport-size=1200,630 --wait-for-timeout=1200 \
  dist/site/og.html www/og.png
```

Commit the resulting `www/og.png`. Until it exists the `og:image` meta tag
points at a URL that 404s, which degrades to a link preview with no image —
harmless, but worth doing before the link is shared anywhere.

## Deployment

Cloudflare Pages, uploaded by `.github/workflows/site.yml` on every merge to
`main` that touches `www/`, `assets/logo/` or the build script. Nothing to run
by hand; `scripts/wayfinder-ca.sh site` remains as a fallback.

**Why from CI and not with the CA rollout.** It used to ride with
`wayfinder-ca.sh update`, on the argument that the page describes what the
deployment is running and must not announce a change the box has not taken.
That stopped holding once the page became a general open-source project page
rather than a description of one deployment — and a rollout run from a stale
checkout would silently roll the page back. So it ships when its own source
merges, and `update` no longer publishes it.

**Why Direct Upload and not Cloudflare's Git integration:** the workflow already
gives deploy-on-merge, from the same `build-site.sh` the preview uses; the Git
integration would be a second build definition living in Cloudflare's
dashboard rather than this repo.

**The token is an environment secret.** `CLOUDFLARE_API_TOKEN` lives on the
`site` environment, whose deployment branches are limited to `main`, so it is
released only to a run from merged code — never to a pull request or a pushed
branch. Scope it to `Account:Cloudflare Pages:Edit` alone; the workflow's header
lists the variables it also needs.

### One-time setup

The Pages project, its production branch and both custom domains are
**provisioned by OpenTofu**, in `infra/oracle/site.tf` — they used to be a
click-through in the Cloudflare dashboard, which is the kind of state that is
invisible until someone has to rebuild it. Two steps remain, and only one of
them is on Cloudflare's website.

1. **Mint an API token.** _My Profile → API Tokens → Create Token → Custom_:

   |                   |                                                       |
   | ----------------- | ----------------------------------------------------- |
   | Permission        | `Account` → `Cloudflare Pages` → `Edit`               |
   | Permission        | `Zone` → `DNS` → `Edit` (the two custom-domain CNAMEs) |
   | Permission        | `Zone` → `Zone` → `Read` (to resolve the zone's name)  |
   | Account resources | Include → your account                                |
   | Zone resources    | Include → your zone                                   |

   `wayfinder-ca.sh` reuses **one** token for the publish, the DNS records, the
   tunnel and the cache purge, so these are *added to* the scopes the rest of
   that script already needs — see `infra/oracle/README.md` for the full list.
   Put it in `~/.cf-token` (mode `0600`, the token and nothing else), or
   wherever `CA_CF_TOKEN_FILE` points.

2. **Turn the site on and apply.** In `infra/oracle/terraform.tfvars`:

   ```hcl
   manage_site           = true
   cloudflare_account_id = "..."
   cloudflare_zone_id    = "..."
   # site_project_name   = "wayfinder-site"   # the default
   ```

   ```bash
   ./scripts/wayfinder-ca.sh provision   # tofu apply
   ./scripts/wayfinder-ca.sh site        # first deployment (or: run the site workflow)
   ```

   The apply creates a **Direct Upload** project (no Git integration, for the
   reason above), sets its production branch to `main`, and attaches `wayfndr.dev` and
   `www.wayfndr.dev` along with the proxied `CNAME` for each. Between the two
   commands the project exists and is empty, and the domain answers a Cloudflare
   placeholder; that is the expected intermediate state. `.dev` is on the HSTS
   preload list, so the name is HTTPS-only from the first request — there is no
   HTTP fallback to test.

   The project name lives in `terraform.tfvars` and `wayfinder-ca.sh` reads it
   from there. The `just site-deploy` preview recipe hard-codes the default;
   change it there too if you rename.

**If the project already exists** — made by hand before `site.tf` did, or in
another account — `manage_site = true` tries to create it a second time and
fails on the name rather than adopting it. Import the four objects first;
`infra/oracle/README.md`, "Adopting an existing Pages project", has the
commands.

### Deploying

- **Automatically**: merge to `main`. The `site` workflow publishes it; re-run
  it from the Actions tab (`workflow_dispatch`) to publish `main` again.
- **By hand**: `./scripts/wayfinder-ca.sh site`, from an up-to-date `main` — it
  publishes your checkout, so a stale one rolls the live page back.
- **Preview**: `just site-deploy my-branch` publishes to
  `<branch>.wayfinder-site.pages.dev` without touching the live site.
- **What Cloudflare adds**: the zone rewrites HTML as it serves it (email
  addresses, an analytics script). Each contact link sits between
  `<!--email_off-->` and `<!--/email_off-->`, Cloudflare's marker for leaving an
  address alone, so wrap any new one too. The analytics script is a dashboard
  setting (wf-f80t). Don't send `no-transform` to stop either: Cloudflare then
  serves the page uncompressed.

Rollback is instant and needs none of the above: _Pages project → Deployments →
⋯ → Rollback_ on any previous deployment.

## The simulation lab (`/sim/`)

An engineering-forward page of results from the physics simulator
(`sim/`): failover, a captured radio, jammers, relays in mountain terrain, a
satellite constellation, relay coverage, battery life, a crowded LoRa channel
and scale. Every chart is drawn by `sim/lab.js` from
`sim/data/<slug>.json`, which the scenario scripts write
(`wayfinder_sim.showcase`); no result on the page is typed in by hand. (The
"What it found" cards in `sim/index.html` are prose about the router fixes, with
the figures measured while making them — the 40-copy storm and the 33 s
convergence are in the tests' doc comments that pin each fix.)

- **Refreshing the numbers** is re-running the scenarios: `just sim-export`
  (15-25 minutes). It reinstalls the compiled router first, because the sim's
  Python extension does not rebuild itself and a stale one silently shows the
  last build's behaviour.
- **Stale results are never published.** A complete `just sim-export` stamps
  `data/inputs.sha256` with a hash of everything that can move a result
  (`scripts/sim-inputs-hash.py`: the router crates, the simulator, the
  scenarios, the lockfiles). `build-site.sh` refuses to build when the tree no
  longer matches it — `SIM_ALLOW_STALE=1` overrides for a throwaway preview —
  and the `site` workflow, which also runs when those inputs change on `main`,
  regenerates the results in the devShell before building instead of failing.
  Regenerated results are published but not committed; commit a local
  `just sim-export` to bring the repository's copy back in step.
- **The data ships as a script, not a fetch**, though the CSP has allowed
  first-party fetches since the sandbox (`connect-src 'self'`).
  `build-site.sh` concatenates `data/*.json` into `/sim/data.js`
  (`window.WF_SIM`). The JSON files are published as well — each section links
  its raw results — but nothing fetches them.
- **The schema is versioned** (`schema: 1`); `lab.js` ignores files it does not
  understand rather than mis-drawing them. Chart kinds: line, step, scatter,
  bar, plus a heatmap with an overlay. A scenario may also export a `setup`
  diagram (its radios at their real positions, links, and the route before
  and after the event), drawn beside the lead chart.
- **Pictures first, prose capped.** Each scenario shows its numbers, a
  takeaway of at most `MAX_SUMMARY_WORDS`, and two figures; any further
  charts fold under "N more charts", so a scenario orders its charts
  lead-first. Captions are capped at `MAX_CAPTION_WORDS`. Both caps are
  enforced in `showcase.py`, so the prose cannot quietly grow back —
  explanation that does not fit belongs in `method`, which the page folds
  away.
- **No inline styles.** The CSP has no `'unsafe-inline'` for `style-src`, so a
  `style="…"` attribute is silently dropped in production — and only there,
  because `just site-serve` sends no headers. `lab.js` sets per-element colour
  through the CSSOM (`el.style.setProperty`), which the CSP does not restrict.
  Check a change on a `just site-deploy <branch>` preview, where `_headers`
  applies, before trusting a local look.
- **Chart colour** is the simulator's validated palette
  (`sim/src/wayfinder_sim/palette.py`), checked against the chart surface with
  the dataviz validator. Two of its hues are under 3:1 there, which is why
  every multi-series chart has a legend and every chart a data table.

## Content that will need revisiting

The page points people at the **open-source repository**
(`github.com/benj2468/wayfinder`) — the nav, the closing card and the footer all
link there. A few things should be changed deliberately, not left to rot:

- **`info@wayfndr.dev`** is `footer.email` in `content.md`. It needs a mailbox behind it; Cloudflare Email Routing will
  forward it to a real address without hosting mail.
- **No claims on the landing page carry numbers.** (The simulation lab does,
  because each comes with its model, parameters and the command that
  reproduces it — and is labelled as simulation, not field measurement.)
  Every technical statement on the landing page is
  qualitative (`no_std`, "zero allocation on the packet path") because those are
  verifiable from the repo. Adding a throughput, range or latency figure means
  having a measurement to point at — the benchmarks in `libs/wayfinder-bench`
  are timings on a developer laptop, not field numbers, and must not be quoted
  as if they were.
- **Media are named as examples, never as the definition.** The page sells the
  `LinkT` seam — any medium that carries a frame, and a new one is a driver
  rather than a change to the router. The original rule here was to name no
  medium at all, so the page would not date every time a driver landed; that
  was reversed, because "any medium that can carry a frame" reads to a buyer as
  a tautology rather than a capability, and because nobody searches for "frame
  carrier" — they search for the radio they own. So LoRa, IEEE 802.15.4, Bluetooth LE,
  raw Ethernet, raw IP and UDP are named, as an illustration of the seam.

  Two things that follow. **Only name a leg that actually ships**, meaning a
  board or a config in `main` uses it, not merely that a driver crate exists
  and is tested. 802.15.4 stayed off the page on that rule until the nRF52840
  boards started meshing over it (`libs/wayfinder-nrf/src/node.rs`). The same
  rule keeps the ESP32 boards off the relay list until they have a medium. And
  **keep the naming in one place**, the "Any link, all at once" diagram in How
  it works, so a new driver is a one-line edit rather than a hunt.
