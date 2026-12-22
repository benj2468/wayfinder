# Wayfinder mesh simulation (docker-compose)

A throwaway multi-node mesh you can stand up locally to watch BATMAN routing
converge and inspect it with the `wayfinder-tui` dashboard.

For a physics-driven, single-process simulation instead of real containers
and sockets — e.g. modeling a moving node's radio link quality as a function
of distance and watching BATMAN's next-hop selection react — see
[`sim/scenarios/`](./scenarios/), built on the `wayfinder-sim` package in
[`sim/src/wayfinder_sim/`](./src/wayfinder_sim/): a small SimPy-scheduled
harness that drives real `wayfinder-py` `PyDriver`s (the PyO3 binding over
the tick-based mesh driver) against Python-side `Mobility`/`Channel` models,
so a scenario only has to describe topology, channel tuning, and what to
record — not tick/delivery bookkeeping.

`wayfinder-sim` is a uv workspace member and a dependency of the root
`wayfinder-dev` project, so a plain `uv sync` installs it (editable) and
`import wayfinder_sim` resolves from anywhere — no `PYTHONPATH`, no
`sys.path` insert at the top of a scenario. The `sim` dependency group adds
only its `plot` extra (matplotlib), which the charts need and a headless
sweep does not.

```bash
uv sync --group sim
uv run --group sim python sim/scenarios/drone_relay.py
```

### Writing a scenario

A scenario builds a `Node`/`Link` topology (via `wayfinder_sim.topology`'s
`pair`/`path`/`complete_graph`/`shared_lan`/`diamond`/`star`, mirroring
`scripts/topology.py`'s docker-topology vocabulary), wires it into a
`Simulation`, registers what to record, and runs it:

```python
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import pair

nodes = [Node("a"), Node("b")]
links = [pair("a", "b", FreeSpacePathLoss())]
sim = Simulation(nodes, links, seed=0)
sim.record("route", lambda s: s.route_via("a", "b"))

rec = sim.run(until_s=10.0)
print(rec.transitions("route"))
```

Scenarios stay plain scripts rather than package modules — each is runnable
on its own, and `wayfinder-ml generate` takes one by path.

See `sim/scenarios/drone_relay.py` for a full example (mobility, multiple
channels, a switch summary, and a chart via `wayfinder_sim.plotting`), and
`sim/tests/` for the engine's own pure-logic + integration tests
(`uv run pytest sim/tests/`).

### A field drawn from a seed

Every showcase scenario fixes its geometry, so its seed varies only the
channel's per-frame draws. `wayfinder_sim.randomise.draw_field(seed, ranges)`
draws the geometry too: node count, placement over a square field, which
radios move and how fast, and the radio's power, noise and waterfall width,
each uniformly from a `FieldRanges` interval (pin one by giving equal bounds).
It returns a `FieldDraw` of the values drawn, and `build_simulation()` turns
that into a `Simulation` seeded the same, so an episode is reproducible from
its seed alone. Placement is redrawn until every radio reaches every other at
t = 0 over links with a noiseless delivery probability of at least one half;
a range that cannot connect raises `ValueError` rather than looping.
The defaults lean shallow: over seeds 0-199, 92 fields have a start-time hop
diameter of 1, 73 of 2 and 35 of 3 to 5, and 86% of radio pairs are direct
links. Lower `tx_power_dbm` or raise `side_m` for a deeper mix.
`sim/scenarios/random_field.py` wraps the defaults for `wayfinder-ml
generate`, so `--episodes 50` sweeps fifty fields rather than fifty runs of
one. `draw_field(seed, attack=AttackRanges())` also captures radios
(uniformly, at least two left honest) and gives each an `Insider` behaviour,
strength and onset, listed in `FieldDraw.insiders` and applied by
`build_simulation()`. The attack comes from its own stream of the seed, so the
attacked draw has exactly the clean draw's field, and the two episodes are a
paired comparison; `random_field.py:build_attacked_simulation` is that twin.
`draw_field(seed, attack=..., traffic=TrafficRanges())` also starts a few data
streams (`FieldDraw.streams`, their flows in `Simulation.flows`) between honest
radios whose best start-time path relays through an insider
(`best_path_relays`), or between any honest radios when none does. Without
them a selective forwarder or grayhole has nothing to withhold. Traffic has its
own stream of the seed too, so it moves neither the field nor the attack; the
attacked field's honest twin is then `dataclasses.replace(draw, insiders=())`,
which keeps the same streams. `build_simulation(delivery_seed=...)` re-rolls
only the channel's per-frame draws (fading, drops, transmit jitter) and keeps
the tick phases, insiders and streams, so the same field on other dice is a
placebo for such a paired comparison (`ml/src/wayfinder_ml/insider_signal.py`).
`FieldDraw.delivery_at` and `FieldDraw.reaches` answer the planner's questions
about a drawn field at any time (a link's noiseless delivery; whether two radios
connect, optionally without some), and `build_simulation(keepalive_ms=...)`
gives every radio a keep-alive heartbeat. `sim/scenarios/reroute_sweep.py`
uses all three to kill the relay a flow is crossing on each of 40 fields and
time the reroute, comparing keep-alive settings on the fields measured under
every one. 
every one. It charges every packet lost before the failure, and after each
reroute's first clean 2 s, to a cause (a loop, a marginal or a strong link,
the dead relay), and records the best noiseless detour around the victim, so
a reroute that does not hold says whether the field or the route was to
blame. `sim/scenarios/jammer_sweep.py` streams every radio of 20 static
fields to one gateway and tries a jammer beside the gateway, beside the
relay the most gateway-bound paths cross (`relay_load(towards=...)`), at stand-off distances from the gateway and on
a grid, to find the worst placement and how far from the gateway it still
works. `sim/scenarios/jam_detect_sweep.py` asks the defender's side of it:
whether a radio can tell from its router's own neighbour timestamps that it
is jammed rather than that one neighbour powered off, scoring a "most
neighbours silent for a window" alarm against the geometry's truth on 40
fields, each run quiet, with a radio powered off, and with a jammer beside
it. `sim/scenarios/convergence_sweep.py` powers on 40 static fields
under three Trickle schedules and times how long until every radio holds a
route to every other, binned by the field's hop diameter at power-on
(`FieldDraw.hop_diameter`), and how often a route is lost again before
coverage settles. `sim/scenarios/mobility_sweep.py` is its moving half:
40 seeds of the default fields and of a deep (3 to 7 hop) population, with
half the radios on waypoint routes at 2 to 20 m/s (and each field's static
twin), judging every pair's route every 0.5 s by walking it hop by hop against
the geometry: working, missing, over a weak (grey-zone) link, over a gone link
(a neighbour out of earshot), a dead end or a loop. Gone links, dead ends and
loops together are what movement costs; on the default fields loops were
most of it.
Terrain and a contended medium are not drawn yet.

### A browser-sandbox scenario file

`wayfinder_sim.sandbox.load(path)` reads a scenario file in the format the
browser sandbox uses (design 42 §3.3, `libs/wayfinder-sandbox`) and builds a
`Simulation` from it, so a design exported from the sandbox can be re-run
here. It returns a `SandboxRun`: `.simulation`, one `Flow` per stream in
`.flows`, and `.run()` to the file's `duration_s`. The radio becomes one
`FreeSpacePathLoss` channel on one shared `Link` contended by a fixed-rate
`Medium`, with the radio's `tx_delay_ms` (default 10) as `Link.tx_delay_s`;
jammers are continuous and wideband, and kill/revive events become
`fail_node` windows (a revive of a live node is a reboot, as in the sandbox).
It runs under `timing="arrival"`, the sandbox's only timing (below).
The loader refuses what the sandbox's `Scenario::validate` refuses: unknown
fields, non-finite numbers and the same bounds. `loads(text)` and
`parse(dict)` take the document directly.

### Real programs over the simulated radios

`wayfinder_sim.live` runs a scenario at wall-clock speed and gives each node a
host port, so an unmodified program sends its packets through the real routing
code and the scenario's radios: airtime, collisions, terrain, movement, jammers
and failures included. `TapPort` is that port on Linux: a network namespace
whose only way out is one simulated node.

```python
sim = Simulation(nodes, links, timing="arrival")   # the only timing it takes
sim.run(until_s=20)                                # converge first, at full speed
with (
    TapPort("wf-base", sim.mac("base"), "10.77.0.1/24") as base,
    TapPort("wf-scout", sim.mac("scout"), "10.77.0.3/24") as scout,
):
    print(LiveRun(sim, {"base": base, "scout": scout}).run(60).summary())
```

`sim/scenarios/live_mesh.py` is a worked example: a scout drives over a ridge
and its traffic moves to the relay on the crest. It needs root and iproute2:

```bash
sudo .venv/bin/python sim/scenarios/live_mesh.py --run scout "ping 10.77.0.1"
```

Four limits to keep in mind:

- **It does not repeat exactly.** Programs' packets arrive when the kernel
  schedules them. A number that must be reproducible comes from `stream`.
- **The machine has to keep up.** The report counts events handled over 10 ms
  late, and `kept_up` is false when more than 1% were; the delay the programs
  saw was then partly the machine's. A run cannot be slowed down to fit.
- **The medium has no carrier sense and no link-layer retries**, so two
  programs talking at once lose more than they would on Wi-Fi. A `tx_delay_s`
  of a few milliseconds stands in for it, at the price of throughput.
- **Multicast is always flooded.** A real node also learns which hosts joined
  a group and sends to those alone; no simulated node announces its groups.

### Managing a simulated node

A live node answers the management API a real one serves, so `wayfinderctl`,
`wayfinder-tui` and `wayfinder-web` work on it. `live_mesh.py --manage` serves
every node on this machine from port 7700 up and prints the arguments to pass:

```bash
sudo .venv/bin/python sim/scenarios/live_mesh.py --manage
# base: `wayfinderctl --connect 127.0.0.1:7700 --identity /tmp/…/base.seed routes`
```

In your own scenario, `ManagementPort` is that listener. It needs neither root
nor Linux namespaces, and `LiveRun` may have no host ports at all:

```python
with ManagementPort(sim, "base", "127.0.0.1:7700") as api:
    print(api.client_args)
    LiveRun(sim, {}, management={"base": api}).run(600)
```

Requests are answered from the node's router at that moment, so changes count
too: `link disable --iface 0` silences the simulated radio. A powered-off node drops its
clients, and a rebooted one has forgotten what they changed. The exception is a
new identity seed installed with `SetAuth`: the management port keeps expecting
it, while the rebooted node is back on its old one.

What a simulated node cannot answer:

- **It is never a certificate authority**, so there are no accounts, sign-ins,
  enrollment queue or VPN peers. Run a real `wayfinder-tap` for those.
- **Its logs are empty.** All the nodes share one process, and so one log.
- **A certificate can be installed (`csr install`) only on a node the scenario
  gave a `Credential`**, enrolled or not. Its dates are judged by the
  simulation's clock (`Mesh(epoch_unix=…)`).

### Terrain

`wayfinder_sim.terrain` makes the ground a first-class part of the model, so
connectivity stops being a pure function of distance. A `Terrain` answers
"how high is the ground at (x, y)?" — either analytically (`MountainRange`, a
base elevation plus a sum of `GaussianPeak`s) or from gridded data
(`Heightmap`, bilinearly interpolated, the shape a real DEM arrives in).

Everything else builds on that:

* `elevation_profile` / `has_line_of_sight` sample the ground under the
  straight line between two nodes.
* `max_fresnel_parameter` reduces that profile to the single worst
  obstruction, as the dimensionless `v` a diffraction model consumes.
* `channel.TerrainMasked` wraps any RSSI-reporting radio (`FreeSpacePathLoss`)
  and subtracts the resulting knife-edge diffraction loss
  (`channel.knife_edge_loss_db`, ITU-R P.526). A node in one valley then
  cannot hear a node in the next one however strong its radio, while the same
  node at altitude — or a relay on the ridge between them — hears both.
* `TerrainFollowing` flies a route's *ground track* at a fixed height above
  ground rather than a fixed altitude, so a drone's absolute height, and what
  it can see over, rises and falls with the terrain.
* `peak_sites` / `valley_sites` pick summit or valley-floor locations to put
  infrastructure on — the natural thing to sweep.

Terrain geometry is memoized per endpoint pair, so a scenario's fixed
infrastructure costs one profile evaluation for a whole run no matter how
many frames cross it.

### Measuring connectivity

`wayfinder_sim.connectivity` turns a recorded signal into the numbers a
coverage study reports. `Simulation.reachable(node, targets)` is the probe —
the set form of `route_via`, answering "is this node in touch with anything"
rather than "which link does it forward on" — and `connectivity_stats` reduces
that column to a connected share plus the individual outage windows.

Both halves matter: "94% connected" is the same number whether the missing 6%
was one four-minute blackout or a hundred half-second flickers, so
`ConnectivityStats` carries `outages`, `longest_outage_s` and `outage_count`
alongside `connected_fraction`.

```python
from wayfinder_sim.connectivity import connectivity_stats

sim.record("reachable", lambda s: s.reachable("drone", ground_stations))
rec = sim.run(until_s=300)

stats = connectivity_stats(rec, "reachable")
print(f"{stats.connected_fraction:.1%}, worst gap {stats.longest_outage_s:.0f}s")
```

### Interactive output

Static PNGs are the default, but terrain is the case where a fixed camera
hides the answer — which ridge blocks a link depends entirely on the angle
you look from. Three ways to get a rotatable view, in increasing order of
what they cost:

1. **A native window, no extra dependency.** matplotlib's GUI backends are
   already interactive: drag a 3D axes to orbit it. `sim/scenarios/mountain_relay.py
   --show` does exactly this, and any scenario can by calling `plt.show()`.
2. **A browser, no extra dependency.** `MPLBACKEND=webagg` serves the same
   figure to `localhost` — useful when there's no GUI session to open a
   window in.
3. **A self-contained HTML file** (the `interactive` extra, plotly).
   `wayfinder_sim.interactive.terrain_scene` builds a rotatable, hoverable
   scene of the terrain with node tracks and sites on it, and `write_html`
   bundles the runtime into the page so it opens offline by double-click and
   can be sent to someone with no Python at all.

```python
from wayfinder_sim.interactive import terrain_scene, write_html

scene = terrain_scene(terrain, bounds, tracks={"Drone": positions}, sites=relays)
write_html(scene, Path("scene.html"))
```

Heights are drawn with a vertical exaggeration (`VERTICAL_EXAGGERATION`) —
real terrain is far wider than it is tall, and a true-to-scale box renders as
a flat plate. Read heights off the axis, not off the picture.

### Eavesdropping from a position

`Simulation.wiretap(link)` hears every frame on the link. Give it an
`adversary.Adversary` (a name and a `Mobility`) and it hears only what reaches
that position: the link's own channel from the transmitter to the listener, so
range, terrain and the horizon apply, then jammers and (on a `Medium` link)
collisions there. `Wiretap.missed` counts the rest.

```python
eve = Adversary("eve", Static(Vec3(0.0, 600.0, 2.0)))
tap = sim.wiretap("a-b", at=eve)
sim.run(until_s=60)
print(len(tap), "heard,", tap.missed, "missed")
```

A listening adversary can also **act**. `wiretap(link, at=eve, on_hear=policy)`
calls `policy(frame)` for each frame it receives, once it has the whole frame
(after its airtime and the channel's latency), and `sim.every(period_s, action)`
runs one on a timer. A policy transmits with `inject` or `flood`:

```python
def answer(frame: CapturedFrame) -> None:
    if frame.packet_type == forge.PACKET_OGM:
        sim.inject(eve, forged, link="a-b")

sim.wiretap("a-b", at=eve, on_hear=answer)
```

It reacts to whole frames only: keying up on a preamble, while the frame is
still on the air, is not modelled.

The same adversary can **transmit** from where it stands: pass it to `inject`
or `flood` in place of a node name, with the `link` to transmit into. It is no
node and needs no place in the topology. Each member receives it, or does not,
through the link's channel from the adversary's position, so an attack has a
range, a terrain shadow and, on a `Medium` link, airtime and collisions. It
sends its own frames one at a time, ignores the link's duty cycle and cannot
hear while sending.

```python
sim.flood(eve, lambda: forge.garbage(rng), link="a-b", rate_hz=50,
          start_s=10.0, duration_s=5.0)
sim.adversary_stats(eve).tx_frames
```

By default an adversary has a member's radio. `extra_tx_power_db` makes it
transmit louder and `antenna_gain_db` gives it a better antenna, which counts
both ways:

```python
big = Adversary("big", eve.mobility, extra_tx_power_db=10.0, antenna_gain_db=12.0)
```

The gain is added to the link's channel (`channel.with_gain`). 20 dB is ten
times the free-space range, including a `max_range_m` cutoff; a terrain shadow
still costs its loss and the horizon still blocks. The antenna is isotropic, so
it amplifies jammers and other transmitters too: it helps against noise, not
against interference. A directional antenna is not modelled. Only
`FreeSpacePathLoss`, alone or wrapped in `TerrainMasked` or `EarthOccluded`,
can take a gain.

Its air is unlimited unless you say otherwise. `duty_cycle` makes it leave
the same off-time after each frame that a `Medium` imposes on members.
`energy_budget_mj` is what it may spend transmitting, priced at `tx_mw`:

```python
small = Adversary("small", eve.mobility, duty_cycle=0.1,
                  tx_mw=150.0, energy_budget_mj=500.0)
...
sim.adversary_stats(small).budget_drops   # frames it could not afford
```

Both need a `Medium` link, which is what gives a frame an airtime. The budget
covers every link and the whole run; each link has its own radio, so its own
off-time. `tx_mw` has no default and is not derived from `extra_tx_power_db`:
a louder radio draws more, by an amount that depends on its amplifier, so
state it. Receiving and idling are not charged.

Range is a probability, not a line: near the edge most frames are lost, so
send enough of them before concluding a position cannot reach a node.

An adversary can also **jam**. `sim.jam(eve, power_dbm=20.0, start_s=10.0,
duration_s=5.0)` is `add_jammer` with an owner: noise from the adversary's
position (plus its `antenna_gain_db`), on every link or the `links` named,
wideband unless a `band` spreads it over a span (below). Time spent jamming is
priced at `tx_mw` from the same `energy_budget_mj` as its frames, and the
jammer switches off when the budget runs out. `adversary_stats(eve).jam_s`
counts that time. The adversary cannot hear through its own noise.

`reactive=Reaction(reaction_s=0.001, hold_s=0.005)` makes the window a time to
listen in rather than to radiate: the adversary fields a `ReactiveJammer`
(below), keyed up by each frame it hears (its antenna gain helps it hear), and
only the bursts count in `jam_s` and against the budget. A burst the budget
cannot pay for whole is not fired.

`pulse=(period_s, on_s)` makes it radiate for the first `on_s` of every
`period_s` from `start_s`, as a pulsed bare jammer does. Only the time on
counts in `jam_s` and against the budget, so a budget lasts `period_s / on_s`
times longer in wall time, and runs out mid-pulse if that is where it runs
out. An adversary with a `duty_cycle` below 1 can jam only this way, and only
with `on_s / period_s <= duty_cycle`: each burst is followed by the off-time a
`Medium` would leave after a frame that long. A 1%-duty-cycle attacker that
keeps to EU 868 MHz rules is `Adversary(..., duty_cycle=0.01)` jamming with
`pulse=(1.0, 0.01)`. Pulses are not spaced against the frames it sends, nor
combined with `reactive`. The duty cycle holds within one `jam` window, not
between windows: each window phases its pulses from its own `start_s`, so two
windows placed back to back can run two bursts together with no off-time.

### Red-teaming an authenticated mesh

`sim/scenarios/red_team.py` stands up a real authenticated mesh — a mesh
root, per-node membership certificates, signed OGMs — and runs a battery of
attacks against it, each in its own isolated simulation. Every attack ends
in one of three verdicts, all of them *measured* against the router's own
state rather than assumed:

* **HELD** — the mesh rejected it.
* **BY DESIGN** — it succeeded and is supposed to. Wayfinder authenticates
  and segregates; it never encrypts, so an attack that only reads the wire
  has confirmed the threat model rather than broken it.
* **GAP** — it succeeded in a way the design does not intend to allow.

```bash
uv run --group sim python sim/scenarios/red_team.py
```

It writes two things from the one battery: the console table above, and
`output/red_team_report.html` — a self-contained page built the same way the
sweep reports are, so a run can be handed to someone who was not at the
terminal. The page leads with the answer (a tally, then every attack indexed
worst-verdict-first) and then walks the battery in the order it ran, giving
each attack the prose it already carries: its own docstring says what was
attempted and why it should have failed, beside the measurement the verdict
was actually read off.

The findings themselves are pinned as ordinary tests in
`sim/tests/test_security.py` and `sim/tests/test_adversary.py`, so a
regression turns a HELD into a failing test rather than a quietly changed
line of console output. The script is not itself collected by pytest — it is
a plain script, not a `test_*.py` — so `sim/tests/test_red_team.py` runs its
attacks under pytest against a recorded baseline of verdicts, which keeps the
script from rotting as the simulator API moves and fails the suite on any
verdict that changes in either direction.

#### The three pieces a scenario needs

**`wayfinder_sim.security`** gives the simulation a root of trust. A
`Simulation` built with `mesh=Mesh(...)` is authenticated: every node
carrying a `Credential` is enrolled before the run, and an enrolled node's
MAC is *derived from its key* rather than assigned (passing an explicit
`mac=` alongside a credential is refused, because a certificate binds the
two). The `Credential` fields exist mostly to be got wrong on purpose —
`mesh=<another Mesh>` for a foreign-mesh intruder, `valid_until_s` for an
enrollment that lapses mid-run, `enrolled=False` for the fail-closed state,
`claim_mac` for a certificate naming an address its key does not own.

`claim_mac` still *mints* such a certificate — the authority signs whatever it
is asked to, and a misissuance the CA refuses to make is not an attack anyone
can measure. What changed with design 09 §5's key↔address binding is what a
router does with the result: `verify_cert` refuses it, so a scenario using
`claim_mac` is now measuring a refusal rather than an admission. A fixture that
also runs the victim node will see the victim's address cached legitimately and
prove nothing either way — leave the victim off the partition.

```python
mesh = Mesh(mesh_id=0xABCD, root_seed=bytes([1]) * 32)
nodes = [
    Node("hq", credential=Credential()),                      # a member
    Node("intruder", credential=Credential(mesh=other_mesh)), # foreign papers
    Node("outsider"),                                          # no credential
]
sim = Simulation(nodes, links, mesh=mesh)
sim.run(until_s=30)

sim.admitted("hq")          # peers whose certificate hq verified
sim.has_route("hq", "intruder")
sim.revoke("rogue")         # root-signed purge, pushed to every other member
```

**`wayfinder_sim.forge`** builds raw frames with no router involved and no
guardrails applied, and **`Simulation.inject`** puts them on the medium —
asking nothing of anyone's routing stack, the way a real attacker works.
`Simulation.flood` sustains that at a rate, for measuring what the *cost of
rejecting* a storm does to a mesh that must keep routing through it.

```python
sim.inject("eve", forge.link_frame(wf.PyMac.BROADCAST, ghost,
                                   forge.ogm(orig=ghost, seqno=1)), at_s=1.0)
sim.flood("eve", lambda: forge.garbage(rng), rate_hz=500,
          start_s=10.0, duration_s=5.0)
```

**`Simulation.wiretap`** attaches a passive listener to a link. There is no
node behind it and nothing to reject — a shared medium is audible to anyone
in range.

```python
tap = sim.wiretap("hq-field")
sim.run(until_s=25)
tap.containing(b"MEETING AT DAWN")   # readable: payloads are never encrypted
```

**`Simulation.misbehave`** is the insider: a member whose router, certificate
and keys are genuine, whose firmware withholds some of what the router emits
(`wayfinder_sim.insider.Insider`: `selective_forwarding`, `grayhole(share)`,
`blackhole`, `delaying(ms)`).

```python
sim.misbehave("n12", Insider.selective_forwarding(), at_s=40.0)
sim.insider_drops("n12")     # non-zero, or the attack never bit

sim.misbehave("n12", Insider.delaying(500.0), at_s=40.0)   # data arrives late
sim.insider_delays("n12")
```

Delaying data alone also loses some: the relay's control traffic overtakes the
held frames, and the next hop refuses their older replay counters. Pass
`Insider.delaying(ms, None)` to hold every frame, which keeps the order.

`sim/scenarios/selective_forwarding.py` measures it on the field grid. Dropping
only data leaves every advert-derived metric unchanged, so the mesh keeps
routing into the radio; going wholly silent gets it routed around.
`sim/scenarios/compromised_sweep.py` sweeps it across random fields: delivery
between honest radios against how many are captured (0 to 4), placed at
random or on the busiest relays (`AttackRanges.placement`), each episode's
loss paired against the same field streaming the same pairs with nobody
captured, from an onset where every flow is checked to have a route.

#### Asking the right question about membership

Use `admitted` (verified certificates) and `has_route` (learned routes), not
`route_via`/`reachable`. Route resolution falls back to the link-quality
table, which is written when a frame is **received** — before its signature
is judged — so it resolves an egress interface even for a peer whose every
OGM was rejected. Nothing can actually be sent to such a peer (the directed
data plane has no pairwise key for it, so the frame is dropped rather than
emitted in the clear), but reading that resolution as membership reports an
intruder as admitted.

`Simulation.wormhole(a, b)` models two colluding keyless radios that repeat
each other's frames verbatim (`wayfinder_sim.wormhole`); pass
`passes=control_only` for one that swallows the data it attracts. The battery's
wormhole case is a **GAP**.

### Reports

`wayfinder_sim.report` collects a whole run of the simulator into one
self-contained page. Two pages share its chrome, its escaping and its
one-file-no-network contract, and differ only in the question the reader
brought.

**A sweep report** puts a ranked outcome list first, then every run with the
parameters that produced it and the charts it produced. It exists because a
sweep's actual question — which setting won, and what did the losers look
like? — is the one thing a directory of PNGs and a wall of console output
makes hardest to answer.

```python
from wayfinder_sim.report import ImagePanel, RunReport, ScenePanel, write_sweep_report

runs = [
    RunReport(
        label=result.param,
        params={"relays": 3},
        metrics={"outages": stats.outage_count},
        headline=stats.connected_fraction,      # what the ranking sorts on
        panels=[ImagePanel(png_path, caption="Coverage"), ScenePanel(scene)],
    )
    for result in sweep_results
]
write_sweep_report(Path("report.html"), "Placement sweep", runs)
```

Images are embedded as data URIs and plotly scenes stay live and rotatable
inside the page, with one shared copy of the runtime. `ImagePanel` needs
nothing beyond the standard library; `ScenePanel` needs the `interactive`
extra. Leave `headline` unset for a sweep with no single winner and the page
drops the ranking rather than inventing one.

**A red-team report** inverts that one question. A battery of attacks has no
headline number to rank by — the outcome is a verdict — so the ordering that
matters is severity, and the page opens on a tally instead of a leaderboard.

```python
from wayfinder_sim.report import GAP, HELD, FindingReport, write_red_team_report

write_red_team_report(
    Path("red_team_report.html"),
    "Wayfinder red team",
    [
        FindingReport(
            name="CA misissuance",
            verdict=GAP,               # ranks, colours and tallies by this
            detail="a cert binding a key to a MAC it does not derive is accepted",
            # (illustrative: this one now reports HELD — see design 09 §5)
            description=inspect.getdoc(attack),   # what was attempted, and why
        ),
        ...
    ],
)
```

`HELD` / `BY_DESIGN` / `GAP` live here rather than in the scenario, so the
words the report ranks by and the words an attack returns are the same
strings. `VERDICTS` is the whole vocabulary in severity order, read by the
tally, the legend and the index alike — a fourth verdict is one entry there,
and one the page has never heard of renders as an unranked row rather than
being dropped from the report that exists to list it. Chips carry the
categorical palette's red/yellow/green, which is exactly the pairing a
colour-blind reader cannot resolve, so the verdict is spelled out in words
everywhere a chip appears. `description` is rendered as prose — hard wrapping
collapsed, backticks and `*emphasis*` honoured — which is what lets an attack
hand over its docstring instead of restating itself for the report.

### Terrain scenario

`sim/scenarios/mountain_relay.py` puts all of the above together: a drone
transits an 8 x 6 km range at 80 m above ground while three relays — each
with its own satellite backhaul, so reaching *any* of them counts as
connected — sit on summits, on the valley floor, or a mix. The same flight is
re-run against each siting, and the sweep reports how much of the transit had
a route.

```bash
uv run --group sim python sim/scenarios/mountain_relay.py
uv run --group sim python sim/scenarios/mountain_relay.py --show   # rotatable window
```

It writes per-placement coverage maps and timelines, a comparison chart, a
terrain cross-section explaining the worst outage, a rotatable scene per
placement, and `mountain_relay_report.html` tying the whole sweep together.

### Depth scenario

`sim/scenarios/convoy_relay.py` asks the question a chain topology is the
only clean instrument for: **how deep can a mesh get before it stops
working?** A column of vehicles, each in contact only with the one ahead and
the one behind, run at spacings from close order to strung out.

```bash
uv run --group sim python sim/scenarios/convoy_relay.py
```

Three limits sit in the path, and they do not bound the same thing — two
stop a route from reaching, and the third leaves it working while making it
unrankable:

* **The TTL wall, at hop 50.** An originated OGM leaves with `ttl: 50`
  (`batman::engine`'s `produce_periodic_broadcast`), decremented per hop.
  The hard limit on reach, and a reachable one: a 60-vehicle column at 100 m
  holds all 50 hops without flickering. The sweep's own columns are 30
  vehicles — 29 hops — so they run out before this wall rather than hitting
  it, which is what `unconstrained` means in the table it prints.
* **The loss wall**, wherever compounding per-hop delivery puts it — here
  past about 350 m, where a column that reached 19 hops reaches 9. The only
  one of the three anybody can actually move.
* **The metric floor, at hop 26 and closer on real links.** Each hop charges
  `tq.saturating_sub(10)` and clamps by the receiver's own measured link
  quality, so from 255 the metric is exhausted at hop 26 — near `Q/10 + 1`
  once a per-hop quality `Q` clamps it. This one stops nothing: frames
  forward past it all the way to the horizon. What is lost is the ability to
  rank two paths, since everything past the floor scores the same zero. It
  also always arrives first, so *any* column deep enough to reach the TTL
  wall spent its last two dozen hops routing on an exhausted metric — 27 of
  them, in the 100 m column above.

The practical finding is that the loss wall is a fraying edge rather than a
cliff. Well before a column stops reaching its tail, the tail starts
flickering: at 250 m the head reaches hop 29 at its best and holds 23,
oscillating between the two indefinitely. Depth is reported as a
reliable/best pair for that reason, and a single converged snapshot is not a
safe way to measure one of these runs — `DepthProfile` reads its depths
across the settled window instead.

`sim/tests/test_convoy.py` pins the parts that are engine facts rather than
scenario prose (both constants an ideal chain exposes, and `None`-vs-`0`),
the way `test_red_team.py` pins that script's verdicts.

### Failures, traffic and contended media

Four primitives for the resilience and capacity scenarios:

* **Failures.** `Simulation.fail_node(name, at_s=, recover_s=)` powers a node
  off (it neither sends nor hears) and back on as a *reboot* — a fresh router
  that relearns the mesh. `fail_link` cuts a segment. `compromise(name)` hands a
  node to an attacker whose firmware discards its own revocation, so exclusion
  has to come from the members; `revoke(name, notify=[...])` pushes the order
  to chosen members only, and `knows_revoked` says how far it has spread.
* **Traffic.** `Simulation.stream(src, dest, rate_hz=, start_s=, duration_s=)`
  sends numbered packets and returns a `traffic.Flow` — delivery ratio,
  outages, latency, `recovery_after(event_s)` (time to the first packet
  through after a failure) and `restored_after(event_s)` (time until delivery
  is sustained again, which is what the failover scenario reports). Every
  result a scenario reports about healing is read off delivered packets, not
  off routing tables. Each packet's transmissions are traced too:
  `hops(seq)` lists who sent it to whom, and `fate(seq)`/`fates(start, end)`
  say whether a lost one looped, was lost on the air, was dropped at a relay
  or never left its source.
* **A contended medium.** A `Link(medium=medium.Medium(...))` makes a segment
  cost airtime (`LoRaPhy` time-on-air or `FixedRate`), sends one frame at a time
  per radio from a bounded queue, loses overlapping receptions that fail a
  capture margin (pure ALOHA), is half-duplex, and enforces a duty cycle as
  ETSI-style off-time. `radio_stats(name)` counts airtime and each kind of
  loss, and `radio_stats(name, link=...)` one link's radio alone. A node has a
  radio per link, so check a slow link's offered load per link (both ends'
  `tx_airtime_s` over the time run): the default Trickle schedule offers more
  than SF7/125 kHz LoRa carries (#340); `energy_mj`/`average_power_mw` price it with an `EnergyModel`. On a
  `LoRaPhy` link a jammer is judged symbol by symbol (`LoRaPhy.survives`): a
  burst counts with the share of each symbol it covers, as a demodulator
  integrating the symbol sees it, and CR 4/7-4/8 (and the header block,
  always 4/8) correct one lost symbol per interleaver block. Overlapping
  frames are still judged over the whole frame.
* **Interference.** `add_jammer(interference.Jammer(...))` adds a noise source
  every reception on its links must out-power by the capture margin.
  `jam(adversary, ...)` adds the same noise source with an adversary's
  position and energy budget behind it. Either is on continuously or
  in pulses (`pulse=(period_s, on_s)`). On a contended `Medium` link, pulses
  closer than a frame's airtime deny every frame for `on_s / period_s` of the
  energy; an uncontended link has no airtime, so there it denies only the
  frames arriving inside a pulse (about `on_s / period_s` of them).
  `Jammer.energy_j` prices either for an energy-per-denied-packet comparison.
  A `ReactiveJammer` keys up only on hearing a frame start (at `sense_dbm` or
  stronger, through the link's channel), `reaction_s` later, for `hold_s`, and
  is deaf until that burst ends. Against frames longer than its reaction it
  denies what a continuous jammer does for the energy of one burst per frame;
  on an uncontended link it never catches the frame that keyed it. On a
  channel with no RSSI (`PerfectWire`) jamming is not modelled, so it hears
  nothing there and radiates nothing. Its `triggers` and `energy_j` price it
  the same way.
  Either jammer can be partial-band: with `band=(low_hz, high_hz)` it spreads
  its power over that span, and a link with `Link(band=...)` (or `pair`/
  `shared_lan(band=...)`) counts only `in_band_fraction` of it, the overlap
  over the jammer's width. On one 125 kHz channel a jammer puts all its power
  in; spread over 902-928 MHz, 1/208 (-23 dB); off the channel, nothing, and
  a reactive jammer there hears nothing. No `band` on either side counts all
  of it, as before. `jam(adversary, ..., band=...)` spreads an adversary's
  noise the same way.
  A link can hop instead of sitting on one band: `Link(hopping=Hopping(...))`
  (or `Hopping.evenly_spaced(span, count=, width_hz=, dwell_s=, seed=)`)
  retunes every `dwell_s` along a seeded permutation of its channels, and a
  frame couples to jammers through the channel it started on
  (`Link.band_at`). A jammer parked on one of 8 channels then denies about
  1/8 of the frames (12.3% measured, `tests/test_hopping.py`) for the same
  energy, about 8x the energy per denied packet; spread over the hop set it
  needs the bandwidth ratio in power, as against a fixed channel. Members hop
  in perfect step: time sync and rendezvous are not modelled (`hopping.py`).
  `sim/scenarios/hopping_sweep.py` sweeps that price over 1 to 128 channels
  for a continuous and a reactive jammer, parked on one channel or spread
  over the band, counting over a whole number of hop cycles at every hop
  count. The continuous parked jammer pays n times more per denial. The
  reactive one pays 0.25-0.29 mJ per denial at every hop count from 2 to 128,
  because it transmits only when it hears a frame on its channel: hopping
  bounds it to 1/n of the traffic but does not raise its price. On a fixed
  channel it pays 0.11 mJ, less still, because the packets dropped for want
  of a route after jammed OGMs cost it nothing.
  A mesh can also stay on one channel and leave it only when jammed.
  `Simulation.tune` puts one radio of a contended link on a channel of its own
  (radios on different channels neither hear nor collide with each other), and
  `Simulation.on_frame` lets a protocol run beside the router.
  `wayfinder_sim.agility` uses both for design 53's rule: a radio that stops
  hearing everyone announces the next channel, leaves, and the rest follow.
  `sim/scenarios/anti_jam_sweep.py` runs it on 40 fields against jammers on
  one radio, on the whole field, following the mesh, and on every channel.
  `sim/scenarios/pulse_jam_sweep.py` asks what a duty-cycle limit leaves a
  jammer: an `Adversary` at the EU 868 MHz 1% or 10% duty cycle, pulsing
  0.2 ms to 1 s against a LoRa SF7 or SF9 link. Pulses spaced no wider than
  a frame's airtime (78 ms at SF7, 260 ms at SF9), each long enough to cost
  a symbol (over about a quarter of one here), deny the whole link, mostly
  by killing the route, for the duty share of a continuous jammer's energy.
  At 1% the limit squeezes such pulses under a symbol: half a symbol still
  denies all of SF7, but no pulse denies all of SF9 (90% at best). That
  holds for a jammer that costs a symbol within the 6 dB co-channel capture
  margin; LoRa's processing gain against plain noise (about -7.5 dB SNR at
  SF7, -12.5 dB at SF9) would leave an equal-power noise source denying
  less. The same sweep runs every coding rate from 4/5 to 4/8: at 1%, CR
  4/7 (one lost symbol corrected per block) leaves the link 45% of its
  packets at SF7 and 24% at SF9 under the jammer's best pulse, where CR 4/5
  left 0.3% and 11%, at the cost of jammer-free delivery from its longer
  frames (4 points at SF7, 12 at SF9). CR 4/5 is the sim's default; the
  WL55 and F411 relays are configured at 4/8, which by this model leaves 39%
  at SF7 and 22% at SF9 under the best 1% pulse, against 45% and 24% at 4/7.
  No code helps against 10%.

Static nodes behind a channel with a hard `max_range_m` are pruned from each
other's receiver sets once, which is what makes 150-node grids tractable.
Each node also ticks on its own phase: a shared tick grid synchronises slow
Trickle schedules into permanent half-duplex collisions.

**When a frame goes on the air** is `Simulation(timing=…)` (design 50).
`"tick"`, the default for now, processes a received frame only at the node's
next tick, so a forward leaves 0 to one tick late by an amount fixed by the
node's boot phase, and collision counts are a draw of those phases (on the
kill-a-relay grid at 1 Mb/s and 600 m range, 4 to 577 in 30 s over seeds
0-7). `"arrival"`
ticks the node the moment a received frame reaches its router, as every
driver shell does, and each frame waits `U(0, Link.tx_delay_s)` at the head of
its radio's queue (default 10 ms; 0 for a radio that sends at once, such as
both LoRa drivers). On the same grid that gives 644 to 850. A captured node
draws from `Insider.tx_delay_ms` instead, default 0, the worst case;
`Adversary` transmissions never wait. With no delay at all, every neighbour
of a sender forwards at the same instant and a dense medium collapses. The
browser sandbox has only arrival timing; the scenarios here move to it
one by one (design 50 §4). `crowded_lora.py` is held on tick timing: at
LoRa's delay of 0 a sensor never hears the gateway's echo of its own advert
(wf-qbii), and its docstring has the numbers. Moved so far: `failover.py`.

### Showcase scenarios and the results page

`failover.py`, `captured_device.py`, `coverage_per_relay.py`, `crowded_lora.py`,
`battery_life.py`, `jammer_map.py` and `scale.py` each answer one question a
customer would ask, and each takes `--export DIR` to write the JSON the public
results page (`www/sim/`, wayfndr.dev/sim) draws — see
`wayfinder_sim.showcase` for the schema. `just sim-export` re-runs them all into
`www/sim/data`. Each has a `sim/tests/test_<name>.py` pinning the claims its
page states (for `scale.py`, the healthy side only: the collapse past the
table takes minutes to simulate).

`mountain_relay.py` and `satellite_relay.py` take `--export DIR` too, for the
page's range-and-terrain section; with it they write the JSON and skip their
own charts and HTML reports.

## Topology

The default is a **4-node diamond bolted onto a 5-node complete-graph mesh**,
joined by a single link (`d4 ⇄ m1`):

```
        d2                 m2───m3
       /  \               /│ ╳ │\
   d1 ┤    ├ d4 ──── m1 ──┤ ╳   ╳ ├ (every m_i ⇄ m_j)
       \  /               \│ ╳ │/
        d3                 m4───m5
   diamond (2 disjoint     K5 mesh (10 links,
   2-hop paths d1⇒d4)      every pair direct)
```

* The **diamond** (`d1..d4`) gives two disjoint 2-hop paths between `d1` and
  `d4`, so you can watch failover when a path is cut.
* The **mesh** (`m1..m5`) is a complete graph K5 — every pair of mesh nodes is
  joined by its own point-to-point link, so each is a distinct interface the
  router paces independently.
* `d4 ⇄ m1` is the **only** bridge between the two clusters, so traffic from the
  diamond into the deep mesh (e.g. `d1 → m5`) must cross the diamond, hop the
  bridge, then route through the mesh — a multi-hop path the TUI visualises.

Every docker network is a **separate** bridge — its own isolated L2 segment
carrying raw mesh frames (EtherType `0x4305`). A node hears only the nodes it
shares a segment with; everything else is reached by BATMAN forwarding.

## Editing the topology

The topology is **generated** by [`scripts/topology.py`](../scripts/topology.py) — the
sim image derives each node's config from the NICs docker attaches, so the
compose wiring *is* the topology. Edit `build_links()` (or the helpers
`diamond`, `complete_graph`, `path`, `shared_lan`) and re-run; nothing else
changes.

```bash
python scripts/topology.py graph             # ASCII adjacency summary
python scripts/topology.py print             # the generated compose YAML
python scripts/topology.py up                # write ephemeral file + compose up --build -d
python scripts/topology.py logs d1 m5        # follow specific nodes
python scripts/topology.py down              # tear it down (removes networks)
python scripts/topology.py write             # refresh the committed docker-compose.yml
```

`up`/`down`/`logs` operate on an ephemeral, gitignored file
(`.sim-compose.gen.yml`) under the fixed project name `wayfinder-sim`.

> **`write` with no path targets `docker-compose.yml`, which is no longer a
> topology snapshot.** That file is now the *deployment* compose (release images
> from `containers/Dockerfile`), so `topology.py write` with no argument
> overwrites it with a simulation topology. Pass an explicit path.

## Shaping a link

A docker bridge is a perfect wire. `shape` makes one behave more like a radio
link, in both directions, while traffic is crossing it:

```bash
python scripts/topology.py shape m1-r1 --rate 2mbit --delay 10 --jitter 3 --loss 5
python scripts/topology.py shape m1-r1       # no options: a perfect wire again
python scripts/topology.py shape all --rate 5mbit
```

* `--delay` and `--jitter` are milliseconds one way and `--loss` is a percent of
  frames, so a round trip pays each twice.
* A link over its `--rate` holds a frame for up to 100 ms and then drops it.
* `--loss` and `--delay` need the docker host's kernel to have `netem`
  (`modprobe sch_netem`; some Ubuntu kernels ship it in a separate
  `linux-modules-extra-$(uname -r)` package).
  `--rate` alone does not.
* Restarting a node returns its links to perfect.

This shapes each sender on its own. Radios contending for one channel, range and
interference are what the simulator above models.

## Dashboards

Every node gets its own `wayfinder-web` container beside it, published on
loopback: `8080` for the first node in the topology, `8081` for the second, and
so on. `up` prints the table, and `graph` repeats it per node.

```bash
cargo build --workspace     # the nodes
cargo leptos build          # the dashboard — see below, a plain build is not enough
python scripts/topology.py up
# → dashboards:
#     d1     http://127.0.0.1:8080
#     d2     http://127.0.0.1:8081
#     …
```

`wayfinder-web` is the one binary a plain `cargo build` does **not** produce
usably: the crate's default feature set is deliberately empty, so it compiles to
a stub, and the wasm half that makes the page interactive is not built at all.
`cargo leptos build` produces both. Skip it and the container says so at startup
rather than serving a dashboard that silently never updates.

The dashboards authenticate with a shared **operator** identity minted alongside
the node certificates — an enrolled node refuses any management connection that
cannot present a certificate carrying the admin capability, so a node's own
member cert is deliberately not enough.

## Identity, and what this sim does not exercise

`scripts/topology.py` mints the mesh root, one plain **member** certificate per
node, and one **admin** operator certificate on the host *before* the stack
starts. Each node mounts only its own at `/secrets` and is a mesh member from
its first instant — which also makes its MAC (derived from that seed)
reproducible across runs.

Nothing enrols at runtime. An earlier version had each node generate a key at
startup and enroll against the provider over the management API; once that API
required an authenticated TLS handshake, that stopped being possible — a node
with no certificate cannot open the connection it would use to request one. So
**online enrollment and the CSR-approval flow are not exercised here**, even
though the provider still serves those RPCs for a CSR submitted by hand
(`--require-approval` still gates those).

## Stress-testing the flood path

`blast` floods broadcast traffic from one node into a **running** stack, to see
how the mesh and the application hold up under a storm of flooded frames. It
`docker compose exec`s `ping` at the subnet broadcast address, so every frame
goes to the all-ones MAC and the router floods it out *every* mesh interface
(the `BatmanPacketType::Bcast` path). Egress is pinned to the host TAP with `ping -I
wayfinder0`, so the traffic enters the mesh through the node — it never leaks
straight onto the `eth*` segment NICs.

```bash
python scripts/topology.py up                                  # stack must be up first
python scripts/topology.py blast m1 --rate 200 --size 1000 --duration 30
python scripts/topology.py blast d1 --rate 0 --size 1400       # --rate 0 = flood as fast as possible
python scripts/topology.py blast                               # first node, 100 fps × 1000 B for 10 s
```

* `--rate` is frames/second (`0` uses `ping -f` to flood as fast as the kernel
  accepts); `--size` is the **total IP packet size** in bytes; `--duration` is
  how long to run (`0` runs until you Ctrl-C).
* The origin `NODE` defaults to the first node in the topology; pass any node
  name to blast from there instead.
* Watch the fallout in another terminal: `python scripts/topology.py logs` for OGM/
  forwarding churn, or `docker exec -it wf-<node> wayfinder-tui` to see whether
  routing stays converged under load.

A link with **2 members** is a point-to-point segment; a link with **more**
members is a single shared LAN where everyone hears everyone (swap
`complete_graph("m", 5)` for `shared_lan([...])` if you want the mesh on one
wire instead of 10).

## How it works

* `sim.Dockerfile` builds `wayfinder-tap` **and** `wayfinder-tui` onto a
  `debian-slim` base (the production `Dockerfile` is distroless and tap-only).
* The image's entrypoint generates the node config at start: it discovers every
  `eth*` NIC docker attached and emits one `RawL2` link per NIC. It also enables
  the management API on TCP `0.0.0.0:7700`.
* Per-link **OGM backoff** (the adaptive Trickle interval) defaults to 1 s → 64 s.
  Set `OGM_I_MIN_MS` / `OGM_I_MAX_MS` on a node (via `build_nodes()` in the
  script, or `environment:` in compose) to pin that node's bounds on every link —
  e.g. a slow-radio node that should chatter less.
* Each node creates a kernel TAP (`wayfinder0`) for host-facing traffic; its MAC
  becomes the node's mesh identifier. This needs `NET_ADMIN` + `/dev/net/tun`,
  and the `AF_PACKET` RawL2 sockets need `NET_RAW` — both granted in the compose
  file.

## Inspecting it

Containers are named `wf-<node>`, so these work whichever way the stack was
started (the script uses the project name `wayfinder-sim`):

```bash
docker exec -it wf-d1 wayfinder-tui       # d1's routing tree (reaches the mesh via d4→m1)
docker exec -it wf-m3 wayfinder-tui       # a mesh node: m1,m2,m4,m5 direct; diamond multi-hop
python scripts/topology.py logs d4            # the bridge node: watch OGM/route activity
```

In the TUI, the **Routing Table** tab is the interesting one: direct (1-hop)
originators versus those reached via a next-hop neighbor. Use the number keys or
`←/→` to switch tabs, `↑/↓` to select an originator and see its per-neighbor path
breakdown, and `q` to quit. The TUI defaults to `127.0.0.1:7700`, which each
node's server listens on, so `docker exec -it wf-<node> wayfinder-tui` just
works with no arguments.
