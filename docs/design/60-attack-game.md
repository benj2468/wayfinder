# Design: a public game where players attack the mesh

**Status:** Proposed (bean wf-g4me). Merging this accepts the recommendation of
every decision in §9.

**Scope:** what each of the four phases builds, the bot interface, where
strangers' code runs, the Cloudflare infrastructure, and what happens to a
winning attack. It adds, over time: a page and a Worker under a new `game/`
directory, attacker support in `libs/wayfinder-sandbox`, a bot runner, a
`game.yml` workflow, `infra/game/` and one NixOS machine. **Not touched:** the router, the wire
formats, the existing site and sandbox pages, `infra/oracle/`, and any real
node. This PR contains no code.

## 1. Motivation

Our attack scenarios are the ones we thought of. The game asks other people to
think of more, against the shipped routing code, and keeps the ones that work
as regression scenarios (§5). The engine exists: `libs/wayfinder-sandbox`
already runs real routers in a browser, seeded and reproducible (design 42).

Four measurements shaped this design. They come from a throwaway harness on the
engine at `9c576abc`: random maps of 18 nodes on 1900 × 1300 m with three
10-packet/s streams, a 120 s match, the presets' radio, and two jammers of 30 s
each. "Score" is the delivery lost, in percentage points, against the same seed
unattacked. "Searched" is the best of 30 random placements plus 30 hill-climbing
steps, on one seed.

**M1. The obvious rules do not make a puzzle.** At the presets' 20 dBm, one
jammer after the other in the middle of the map scores 49–61 on the four maps,
and the search does no more than 7 points better on fresh seeds. At 10 and
0 dBm, sitting on two receivers scores 20–21 on every map, whatever the map
is. Forbidding placements near stream endpoints and tuning the power removes
both, but **not on every map**:

| Rules (keep-out 250 m) | Map | Searched, fresh seeds | Best no-thought placement |
|---|---|---|---|
| 10 dBm | 0 | 16.5 | 14.2 |
| | 1 | 17.4 | 13.6 |
| | 2 | 16.2 | **24.0** |
| | 3 | 14.7 | 5.2 |
| 13 dBm | 0 | 25.4 | 22.0 |
| | 1 | 23.4 | 21.8 |
| | 2 | 33.2 | **39.9** |
| | 3 | 21.6 | 20.7 |
| 10 dBm, plus two 30 s node kills | 0 | 15.1 | 14.2 |
| | 1 | 22.6 | 13.6 |
| | 2 | 23.7 | 24.0 |
| | 3 | 10.5 | 5.2 |

So maps must be vetted (§3.1). Sixty tries is a weak search, so the "searched"
column is a floor, and four maps are a small sample.

**M2. One seed rewards luck.** An attack tuned on one seed loses up to about 8 points
on ten fresh ones (24.5 to 16.2, 20.6 to 14.7). The score of a fixed attack
varies by up to 5 points (one standard deviation) from seed to seed.

**M3. Signed nodes are about 25 times as expensive in WebAssembly.** One match
in the wasm build under node takes 0.5–0.6 s unauthenticated and 13–14 s with
every node holding a certificate (natively: 0.3 s and 4.7 s). Memory stays under
3 MiB. The signed run gives the same delivery natively and in wasm on both maps
compared.

**M4. A bot can run in an interpreter.** `wasmi` 2.0.6, itself compiled to wasm
inside the engine's module, ran 120 million fuel units of a bot loop in 0.66 s.

## 2. Goals / non-goals

**Goals**

- Find out cheaply whether it is fun before building a backend.
- Every defending node is the real router; from phase 2, a signed one.
- A ranked score nobody can forge, from a run anyone can later check.
- A stranger's code can reach nothing but its own match.
- **It costs nothing to run**, in every phase, and cannot run up a bill (Ben,
  2026-12-23).

**Non-goals**

- Bot against bot, teams, prizes, or a live multiplayer match.
- Attacking a real node, or an endpoint that accepts traffic for one.
- Router changes. A weakness gets its own bean in its own lane.
- Captured-node (insider) attackers in the first version of phase 2. They need a
  way to alter a node's forwarding, and suit a later "season" (§3.3).

## 3. Design

### 3.1 Phase 1: the daily challenge

A static page. The player gets the day's map, places jammers and node kills,
presses Run, and shares a result line and a replay link.

**Rules:** two jammers of 30 s each and two kills of 30 s each (the node reboots
afterwards), nothing within 250 m of a stream endpoint, endpoints cannot be
killed. Jammer power is 10–13 dBm, set per map. Placements use the existing
scenario format, so a share link and `wayfinder_sim.sandbox.load` work as they do
today.

**Score:** the mean delivery lost over **five fixed seeds**, not the bean's one
(M2). The page animates the first seed and computes the rest in the worker, about
3 s in total. The five unattacked baselines are computed when the map is made and
ship with it. The page shows par, which is the search's score.

**Map vetting.** `game/tools/make_maps` generates candidates offline and keeps a
map only if a search of at least 1 000 tries beats every no-thought placement (on
the endpoints' keep-out edge, on the centre, on the busiest relay) by at least 5
points on fresh seeds. The tool prints its rejection rate. Maps are committed a
month at a time, so tomorrow's is readable in the repository; without a ranking
that harms nobody.

A score is a function of the engine, so each map file names the engine build
(a hash of the module) its baselines came from, and the build fails if they no
longer reproduce. A router change therefore means re-running the tool for
unplayed days, and an old share link says it was made on another version.

**The fun test.** Phase 1 has no accounts and, like the site, no analytics.
Ben and about ten invited players play for two weeks. It passes if at least half
of them still play in the second week without being reminded. Otherwise the
later phases are dropped and the bean records why.

### 3.2 Phase 2: bots

**Authenticated nodes come first**, as their own PR, because forged frames win
trivially without them. A scenario gains an optional `auth` field; absent means
today's behaviour. With it each node has a keypair, a MAC derived from it, a
certificate from a per-match root, a fixed wall-clock epoch and a session entropy
(design 51), as `scenario.py`'s `_build_driver` and `_install_credential` do.

**Keys never come from the match seed.** That seed is 64 bits and drives an
invertible generator (`rng.rs`), and a bot can observe some of its draws, such as
fading. So `auth` carries its own 32-byte **match secret**. The root, every node's
key and every session entropy come from it through a keyed hash with a separate
label per use, as `security.py` does. Session entropy is also keyed on the node's
boot count, because a killed node reboots and must not repeat its challenge
nonces. A practice match's secret may be public.

Two problems found while prototyping it:

- **The router traps in wasm.** The first alarm an authenticated node raises
  calls `wayfinder_log::uptime_ms`, which reads `std::time::Instant`. That is not
  implemented on `wasm32-unknown-unknown`, so it aborts the module. Today's
  sandbox never raises one. The clock needs a wasm32 branch, and each node needs
  its own alarm board (`with_board`, as `wayfinder-py` uses).
- **Certificate minting is behind `wayfinder-auth`'s `std` feature**, which pulls
  in `getrandom` 0.2, which does not compile for that target without its `js`
  feature. Enable that in the sandbox's wasm32 dependencies. Nothing calls it,
  since every key comes from the match secret.

**The attacker.** The engine gains a second kind of transmitter that is not a
node: three attacker radios, each with a position, going through the same
`Medium` as the nodes. It ports `adversary.py`'s model, including its transmit
energy budget.

**The bot** is a wasm module that the engine runs in `wasmi`. It has no imports,
so it has no clock, no random source, no network and no way to call out. It
exports its memory and two functions:

```
init(ptr, len)          once: the rules, its radios' positions, a 32-byte random seed
tick(ptr, len) -> i64   every 20 ms of match time: observations in, actions out
                        (the result packs the output's offset and length)
```

| | Contents |
|---|---|
| **Observes**, per radio | its own position and remaining energy; each frame it decoded since the last tick (bytes, signal strength, time); how long the channel was busy; whether it was itself transmitting, and so deaf |
| **Is not told** | node positions, names or count, routes, delivery so far, the score, the match seed or secret, or frames its radios lost or could not hear |
| **May do**, per radio | `move` (up to 15 m/s), `jam` (power, up to 1 s), `transmit` (any bytes up to the link's maximum frame, with any source address), or nothing |

Both directions are a versioned little-endian record format, bounded to 64 KiB a
tick. A bad action is ignored and counted, and the count is shown to the player.

**Limits:** module 512 KiB, memory 4 MiB, 5 million fuel units a tick and 500
million a match (about 3 s, M4). Fuel is counted in instructions, not time, so a
bot runs out at the same instruction everywhere. `wasmi` does not charge fuel for
loading a module, so its stack and table limits are set explicitly too. Running out, or trapping, ends
the bot's turn for the rest of the match and the score stands.

**Determinism.** The engine's own floats already go through `libm`. Bots may use
floats; the one difference a bot could observe between machines is the bit
pattern of a NaN. Relaxed SIMD is turned off. The ranked server's result is the
official one, and it stores **the action log**: every action with its time. A
replay plays the log back, so it never needs the bot.

**Practice** runs in the browser, in a worker, and from a small native command
(`just game-play bot.wasm`) for people who write bots in an editor. Phase 2 ships
an example bot in Rust. A signed match takes about 13 s in a browser (M3), so
phase 2 uses 60 s matches and reports what it measured.

### 3.3 Phase 3: accounts and ranked runs

```
 browser ── game.wayfndr.dev ──► Worker "wayfinder-game" ── D1 (players,
                                 page, sign-in, API         entries, results)
                                   ▲
                                   │ HTTPS, always opened by the runner:
                                   │ "next entry?" … "here is its result"
                                   │
                                 runner: a second free Oracle VM
                                   engine (native) ─ wasmi ─ bot
```

- **The server runs every ranked entry.** The client sends a bot, never a score.
- **Hidden seeds.** A season (about a month) has one map set and ten seeds,
  each with its own match secret (§3.2), all derived from a server secret. Every
  seed gets a new process and a new bot instance, so a bot carries nothing from
  one match into the next. The same ten serve every entry, so scores compare.
  Only the mean is returned: per-seed scores would let a player probe. Seeds, and
  the action logs that are cleared (§5), are
  published when the season closes, so
  anyone can check the board.
- **The runner pulls.** Every 30 s it asks the Worker for the oldest waiting
  entry, which it holds on a lease, so a runner that dies loses nothing. D1 is
  the queue. The VM opens no port for the game (only SSH, to
  Ben's address) and holds no Cloudflare credential, only a key for those two
  endpoints.
- **Limits:** three ranked entries per player per day, 50 a day overall, one
  running per player. Practice is unlimited because it runs on the player's own
  machine. The 512 KiB module limit keeps an entry
  inside D1's 2 MB row.
- **Engine versions.** A season is pinned to one engine build, so a router fix
  does not move the board mid-season. The runner has that build natively, and the
  page has the same source as wasm for replays. Builds are kept as static files,
  under their hash, as long as any stored result refers to them.
- **Storage.** D1 keeps the current season's bots and action logs. The runner
  keeps every entry on its own disk, and the Worker drops the large columns when
  a season closes, to stay inside D1's 500 MB.

**Sign-in** is GitHub OAuth with no scopes requested. We store the numeric GitHub
ID and a display name the player picks, never an email address. It is separate
from the mesh's accounts, certificate provider and dashboard: no shared secret,
database or hostname.

### 3.4 Phase 4: the MCP server

`/mcp` on the same Worker, so an agent can play. Cloudflare's
`workers-oauth-provider` library handles the MCP sign-in and sends the player to
the same GitHub login. Four tools: `read_rules`, `submit_bot` (the same endpoint
and daily limits as the page), `practice` (one public seed, at most 5 a day, run by
the runner behind the ranked entries) and `get_replay` (the player's
own: practice at once, ranked when the season closes). Text a player wrote, such
as a display name, is returned in a separate field marked as untrusted, because
another player's agent will read it.

## 4. Infrastructure

### 4.1 What each phase needs

| Phase | Resources | Cost | Secrets |
|---|---|---|---|
| 1 | Worker `wayfinder-game` serving only static files, on `game.wayfndr.dev` | free | none on the Worker |
| 2 | nothing new | free | none |
| 3 | + a D1 database, and a second Always Free Oracle VM as the runner | free | Worker: GitHub client secret, session key, runner key. VM: runner key, season seed secret |
| 4 | + a KV namespace for the OAuth library's tokens | free | none new |

None of it exists yet. The domain's zone is already on Cloudflare, but the
existing deploys only use Pages.

**Why a Worker and not the existing Pages project:** phase 3 needs an API on the
same origin. Cloudflare's documentation recommends Workers with static assets
over Pages for full-stack applications, and requests for static files are free
and unlimited there too. Its own hostname also keeps the game's sign-in cookie
and content security policy away from the main site.

**Why matches do not run on the Worker:** the free plan allows 10 ms of CPU per
request, and one signed match needs about 13 s. Everything the Worker does itself
(sign-in, storing an entry, reading the board) has to fit in 10 ms. Waiting for
GitHub or D1 does not count, but phase 3 measures sign-in and a 512 KiB upload
before building on it.

**Why a second VM and not the one we have:** the existing one is the mesh's
certificate authority and may not run strangers' code (§6). Oracle's Always Free
allowance covers two `E2.1.Micro` machines, plus 2 Ampere cores with 12 GB, and
the authority uses part of it. The runner takes a second `E2.1.Micro` by
default, since Ampere capacity is often unobtainable (`infra/oracle/README.md`).

### 4.2 Who owns what, and how it deploys

This follows the split in `infra/oracle/site.tf`: OpenTofu creates the
containers, `wrangler` fills them.

- **`infra/game/`** is a new OpenTofu root with its own state: D1, KV, and the
  runner VM in a network of its own, with no route to the authority's. Not a file
  in `infra/oracle/`, because a `tofu apply` for the game should not be able to
  touch the certificate authority. Like that root, it refuses any shape or size
  outside Always Free.
- **`nix/machines/game-runner`** is the VM, built by `mkCloudSystem` and installed
  the way the authority is.
- **`game/wrangler.toml`** declares the Worker, its bindings and the custom
  domain, which Cloudflare gives a DNS record when it is attached.
- **`.github/workflows/game.yml`** builds the module and deploys on merges to
  `main`, from a `game` environment limited to that branch. Its API token is new
  and can edit only Workers scripts, D1 and the zone's Workers routes. The `site`
  token stays Pages-only.
- **Ben does by hand:** create the token and the environment, and in phase 3 run
  `tofu apply` and the VM install, register the GitHub OAuth app, and set the
  secrets.

A preview deploy of the Worker gives each phase a URL to try before the hostname
points at it.

### 4.3 Staying free

Limits as published on 2026-12-22 (sources in §8). On Cloudflare's free plan, going
over a limit returns errors until midnight UTC. It is never billed.

| | Free allowance | The game at its caps |
|---|---|---|
| Static files | unlimited | the page, the engine, the maps |
| Worker requests | 100 000 a day | 2 880 from the runner's polling, plus players |
| D1 | 5 million rows read and 100 000 written a day; 500 MB a database | 50 entries a day |
| KV | 1 000 writes a day | MCP sign-ins only |
| Oracle compute | two `E2.1.Micro`, and 2 Ampere cores with 12 GB | the second `E2.1.Micro` |

- **No R2 and no Queues.** R2 bills past its free 10 GB instead of stopping, and
  D1 already does the queue's job.
- **Do not move the account to Workers Paid** for this. That is what turns limits
  into charges.
- **Capacity.** A native signed match took 4.7 s here. An `E2.1.Micro` is an
  eighth of a core, so this assumes eight times that: about 40 s a seed, 7 minutes an
  entry, and 50 entries in 6 hours. Phase 3 measures it first and sets the cap from
  the result.
- **What free costs us.** Ranked results take minutes, not seconds. Oracle may
  reclaim a machine that has been idle for a week, which a quiet game is. Entries
  then wait in D1, the page says ranked play is paused, and the VM is rebuilt from
  the repository. Its archive of old entries would be lost, but not a finding: a
  reproduced attack is in the repository as a scenario by then (§5).

## 5. From a winning entry to a better router

1. **Keep the inputs.** Every ranked entry stores its season, bot hash, engine
   build hash (which names the router commit), action log and results.
2. **Triage.** An entry is looked at if it beats the season's best jam-and-move
   reference bot, or if it transmitted frames and a rerun with those frames
   removed scores at least 5 points less. The second test finds protocol attacks,
   which is what we are after: jamming is expected to hurt.
3. **Reproduce it in the Python simulator.** Jamming and movement replay from the
   action log through `Adversary` and `Simulation.jam`. An attack that transmits
   depends on what it heard, so its frames mean nothing in a different run: the
   simulator runs the bot itself, through a `wayfinder-py` binding to the same
   `wasmi` host. **That happens only on the runner VM, inside the same process
   sandbox as a ranked match (§6)**, never on a team machine or in CI. An attack that works only in the sandbox is an engine bug, filed
   as one.
4. **File it.** A reproduced attack becomes a scenario. Its case in the
   `red_team.py` battery is the security engineer's to add, and a router weakness
   gets its own bean. **A player's `.wasm` never enters the repository.** The
   scenario's bot is source that a team member wrote or has read, built in the
   pull request that adds it.
5. **Training last**, only on reproduced attacks, at most a fixed number per
   player, with whole players and whole seasons held out for testing.

**Disclosure.** A ranked bot and its replay are private by default. The board
shows a name and a score. A jam-only entry can be published by its player at any
time. One that transmits frames stays private until triage clears it, or until a
fix has shipped. The player is told which applies when they submit, and the terms
say so.

**Personal data.** The GitHub ID, the display name and what the player submits.
Deleting an account removes the row, the bots and the logs, and leaves the board
entry nameless. A regression scenario already in the repository stays, without a
name. The terms must say this, and that entries are stored and used for testing
and training. Ben approves the wording before phase 3 opens.

## 6. Security

The new trust boundary is phase 3's: a stranger's code on our account. The
security-engineer reviews phases 2 and 3.

| A player might | What stops it |
|---|---|
| Read or change the engine, to forge a score | The bot is interpreted by `wasmi`, with its own memory and no imports. |
| Escape `wasmi` | Each match runs in its own process on the VM: an unprivileged user, no network, a read-only filesystem, a memory limit and a system-call filter. The worst case is a wrong score for that match. The parent process does the talking. |
| Escape that too | The VM is not the certificate authority, shares no network or secret with it, and accepts only Ben's SSH. It holds the runner key and the season secret, so the attacker could forge scores and read the season's bots. It is then rebuilt and both are changed. |
| Run for ever, or exhaust memory | Fuel, memory and module limits, then a time limit on the match's process, which covers loading the module. |
| Run up a bill | Nothing is billed: free-plan limits stop, and the VM is a fixed size (§4.3). |
| Learn the hidden seeds | The bot is given its own random seed, not the match's. Only the mean score is returned, and a ranked replay, which needs the seed, opens when the season closes. |
| Work out a node's key, and pass it off as a protocol attack | Keys come from the 32-byte match secret, never from the match seed (§3.2). Knowing the seed gives no key. |
| Replay one match's signed frames in another | Each seed has its own root and a fresh bot instance (§3.3). |
| Reach a team machine through triage | Their bot runs only on the runner VM, and their binary never enters the repository (§5). |
| Send a poisoned dataset | §5, step 5. |
| Attack the page | Names are drawn with `textContent`, under the site's content security policy. |

**Whoever holds a match secret holds every node's key.** That is fine for
practice, where only the player loses. It is why ranked secrets, like the seeds,
stay on the runner until the season ends.

The runner pins its `wasmi` version, and an advisory against it closes ranked
play until it is updated.

## 7. Observability

The runner records, per run: engine build, CPU time, fuel used, ignored actions
and how the bot ended. A `/status` page shows queue depth, entries today against
the cap, when the runner was last heard from, and whether ranked play is open. An
entry whose lease expires three times is shown as "could not run", never as a
score. If a match needs a router signal that does not exist, it goes into
`CentralRouter` through the `add-metric` skill, not into the game.

## 8. Alternatives considered

- **Running matches on Cloudflare (Workers Paid).** The first draft of this doc:
  results in seconds and no machine to look after, for about $14 a month at 100
  entries a day. Rejected by Ben, who does not want to spend money on it. The
  runner is ordinary Rust, so moving it there later is a new shell, not a rewrite.
- **The Oracle machine we already have.** It holds the mesh root of trust, so
  strangers' code does not go there, however well contained. A second machine is
  just as free.
- **A GitHub Actions job as the runner.** Free for a public repository, but it is
  meant for building this project, not for serving a game, and puts strangers'
  code beside the repository's workflows.
- **The players' browsers re-running each other's entries.** No server at all, but
  the hidden seeds would not be hidden and a score could be forged by agreement.
- **`wasmtime` in place of `wasmi` on the VM.** Faster, with the same fuel idea,
  but it does not run in the browser, so practice and ranked play would differ. At
  the budgets in §3.2 speed does not matter.
- **JavaScript or Python bots.** Easier to start with, but far harder to bound
  and to make repeatable. Anything that compiles to wasm without imports works.
- **A new seed set per entry.** Harder to tune against, but scores would no
  longer compare: the seed-to-seed spread (M2) is as big as the gaps on the board.
- **Unauthenticated bots first.** Quicker and 25 times cheaper, but forged route
  announcements win and teach nothing.

Sources: [Workers limits](https://developers.cloudflare.com/workers/platform/limits/),
[Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/),
[static assets billing](https://developers.cloudflare.com/workers/static-assets/billing-and-limitations/),
[D1 limits](https://developers.cloudflare.com/d1/platform/limits/),
[Oracle Always Free](https://docs.oracle.com/en-us/iaas/Content/FreeTier/resourceref.htm),
[MCP authorization](https://developers.cloudflare.com/agents/model-context-protocol/protocol/authorization/).

## 9. Decisions

Ben's, each with the recommendation this doc is written to:

1. **Host:** Cloudflare Workers on `game.wayfndr.dev`, from phase 1 (§4.1).
2. **Spend: none** (Ben, 2026-12-23). The recommendation that follows from it:
   ranked matches run on a second Always Free Oracle VM, never on the certificate
   authority's (§4.1).
3. **Sign-in:** GitHub only (§3.3).
4. **The gate:** phases 3 and 4 do not start unless phase 1 passes its fun test
   (§3.1). Phase 2's authenticated nodes may start earlier, since the sandbox can
   use them anyway.
5. **Disclosure:** entries private by default (§5).

For the implementing session:

6. The per-map jammer power and the 5-point vetting margin, once
   `make_maps` has run on a few hundred maps.
7. The attacker's energy budget and speed, tuned so the reference bot scores
   roughly 20–40.
8. Whether to speed up signed matches first. Signature checks are the likely
   cost, but M3 did not profile it.

## 10. File map

- `libs/wayfinder-sandbox/src/engine.rs`: `Engine::new` and `fresh_driver`
  (authenticated nodes), `handle` (the attacker's events).
- `libs/wayfinder-sandbox/src/radio.rs`: `Medium`, which must accept a
  transmitter that is not a node, and one that moves.
- `libs/wayfinder-sandbox/src/scenario.rs` and `sim/src/wayfinder_sim/sandbox.py`:
  the `auth` field. A change to one is a change to both.
- `libs/wayfinder-log/src/clock.rs`: the wasm32 clock.
- `libs/wayfinder-tick-driver/src/lib.rs`: `router_mut().set_auth`,
  `set_epoch_unix`.
- `sim/src/wayfinder_sim/scenario.py`: `_build_driver`, `_install_credential`,
  `_session_entropy`, `inject`, `jam`.
- `sim/src/wayfinder_sim/adversary.py`: the attacker being ported.
- `www/sim/sandbox/`: the editor, playback, sharing and worker phase 1 reuses.
- `infra/oracle/`, `nix/machines/wayfinder-ca/`, `flake.nix` (`mkCloudSystem`):
  the patterns for the runner VM.
- `infra/oracle/site.tf`, `.github/workflows/site.yml`: the patterns `infra/game/`
  and `game.yml` follow. `.github/` is Ben's, so the workflow is proposed in its
  phase's PR for Ben to add.
