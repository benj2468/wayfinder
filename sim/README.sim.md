# The Wayfinder mesh simulator

A [SimPy](https://simpy.readthedocs.io)-scheduled harness that drives the real
routing code (`wayfinder-py`'s `PyDriver`) against models of radios, terrain and
movement. A scenario describes the topology, the channels and what to record.
The scenarios are in [`sim/scenarios/`](./scenarios/) and the package is
[`sim/src/wayfinder_sim/`](./src/wayfinder_sim/).

It runs as fast as the machine allows for measurements, or
[at wall-clock speed](#real-programs-over-the-simulated-radios) to carry real
programs and answer [`wayfinderctl` and the dashboards](#managing-a-simulated-node).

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
`pair`/`path`/`complete_graph`/`shared_lan`/`diamond`/`star`), wires it into a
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

### Links that fade

By default a link's signal wobbles independently from frame to frame.
`wayfinder_sim.fading.Faded(radio, STREET, seed=1)` puts the radio in a place
instead: shadows that stay where they are and are shared by nearby links, and
multipath that a quarter-wavelength step or a moment changes, but a resend a
millisecond later does not. `PRESETS` holds four measured places. It is a fixed
function of the seed, so `delivery_seed` re-rolls the dice and keeps the place,
and `Faded.average_delivery` says what a path delivers in the long run. Put it
innermost: `TerrainMasked(Faded(radio, ...), terrain)`. Design 57 has the sources
and the limits.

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
`draw_field(seed, fading=FadingRanges())` puts the field in a place that fades,
drawn from its own stream of the seed (`random_field.py:build_faded_simulation`).
`FieldDraw.delivery_at` and `FieldDraw.reaches` answer the planner's questions
about a drawn field at any time (a link's noiseless delivery; whether two radios
connect, optionally without some), `FieldDraw.average_delivery` gives the share
of frames a link really delivers, and `build_simulation(keepalive_ms=...)`
gives every radio a keep-alive heartbeat. `sim/scenarios/reroute_sweep.py`
uses them to kill the relay a flow is crossing on each of 40 fields and
time the reroute, comparing keep-alive settings on the fields measured under
every one. It charges every packet lost before the failure, and after each
reroute's first clean 2 s, to a cause (a loop, a marginal or a strong link,
the dead relay), and works out what the best route around the victim would
have delivered, so a reroute that does not hold says whether the field or the
route was to blame. On 86 of 147 it was the field: no route delivers 90%. `sim/scenarios/jammer_sweep.py` streams every radio of 20 static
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
loops together are what movement costs: nothing measurable on the default
fields, and on the deep ones mostly gone links (figures in its docstring).
`sim/scenarios/moving_delivery.py` counts packets on fields where every radio
moves and where none does, and compares two builds of the router field by field.
Terrain and a contended medium are not drawn yet.

### A seed picks the OGM schedule too

A router seeds its Trickle jitter from bytes 2-5 of its MAC
(`batman::engine::jitter_seed`). `Simulation` numbers automatic MACs under a
prefix drawn from the run's seed (`0x02`, then four drawn bytes, then the
node's number), so each `seed` runs its nodes on an OGM schedule of its own and
a mean over seeds covers the schedule's variance (wf-k9ff). The jitter reads
only the last three drawn bytes and the number, so there are 2^24 schedules.

- `mac_seed=N` draws another schedule for the same seed. Every sweep takes
  `--mac-offset N`, which draws all its seeds' schedules from `seed + N`.
- `mac_seed=FIXED_MACS` numbers MACs `02:00:00:00:00:<n>` whatever the seed. Every run
  did that before, so all the seeds of a sweep shared one schedule. "Fixed
  MACs" below means that.
- A sandbox file with no `mac_seed` runs on the fixed MACs in both engines,
  because the sandbox's own engine numbers them that way.
- An explicit MAC is kept. So is a signed node's, which comes from its key and
  so from the mesh root: a scenario that signs draws its `root_seed` from the
  seed (`captured_device.mesh`), or all its seeds share one schedule.

Do not quote one schedule as a result: on a grid of 132 radios, delivery to HQ was
99.5% on the fixed MACs and 90 to 96% on five drawn schedules
(`scale.py`, before wf-4s5x's fix; at least 99% on five schedules since), and in `pulse_jam_sweep.py` one cost read 13.6 points and is 8 to
9.

Over seeds 0-199 of each parity scene (`libs/wayfinder-sandbox/tests/parity/`,
Python engine, on `main` at 166b7d3 plus the `mac_seed` change), mean delivered and its spread across
seeds, fixed MACs against `mac_seed=seed`:

| scene | fixed: mean (sd) | `mac_seed=seed`: mean (sd) |
| --- | --- | --- |
| two-way | 0.9931 (0.0056) | 0.9930 (0.0060) |
| two-way-deaf | 0.0893 (0.0178) | 0.0921 (0.0204) |
| two-way-esp-now | 0.9925 (0.0056) | 0.9928 (0.0056) |
| hidden-senders | 0.9392 (0.0387) | 0.9410 (0.0392) |
| jammed | 0.7483 (0.0115) | 0.7483 (0.0117) |
| grid | 0.9913 (0.0181) | 0.9937 (0.0070) |

No mean moves by more than two standard errors on these scenes. The spread
does not move measurably either. To separate a schedule effect from re-rolling
the tail, the two scenes whose sd changed most were re-run with three more
schedule draws (`mac_seed=seed+1000`, `+5000`, `+9000`), each sd with a 95%
bootstrap interval (2000 resamples of the 200 runs):

| scene | fixed | `seed` | `seed+1000` | `seed+5000` | `seed+9000` |
| --- | --- | --- | --- | --- | --- |
| grid, sd | 0.0181 [0.0062, 0.0279] | 0.0070 [0.0054, 0.0087] | 0.0059 [0.0052, 0.0065] | 0.0127 [0.0061, 0.0186] | 0.0059 [0.0052, 0.0065] |
| grid, lowest run | 0.805 | 0.945 | 0.973 | 0.880 | 0.975 |
| two-way-deaf, sd | 0.0178 [0.0155, 0.0199] | 0.0204 [0.0172, 0.0234] | 0.0183 [0.0157, 0.0206] | 0.0205 [0.0177, 0.0233] | 0.0200 [0.0171, 0.0228] |

Every sampled draw's interval overlaps the fixed MACs'. On the grid the sd is
set by one or two outlier runs in 200, and draws differ from each other as much
as from the fixed schedule, so at this sample size it is unstable rather than
shifted. So on these scenes the fixed MACs are not measurably biasing either
the mean or the spread. A scene whose result turns on when OGMs go out can
still differ, which is why the sweeps should sample the schedule (wf-zywu).

`mobility_sweep.py` judges routes rather than timing them, and there the fixed
MACs biased only the advert cost. Seeds 0-39 on `main` at 4fa8ac1, 200-2000 ms,
fixed MACs against four schedule draws (`--mac-offset` 0, 1000, 5000, 9000).
Shares are percent of reachable pairs, pooled; the last column is the draws'
average minus fixed, with a 95% bootstrap interval (1000 resamples of whole
fields):

| fields, speed | measure | fixed | drawn | difference |
| --- | --- | --- | --- | --- |
| default, still | working | 95.55 | 95.50 to 95.62 | 0.00 [-0.36, +0.34] |
| default, still | stale | 0.020 | 0.007 to 0.024 | -0.002 [-0.013, +0.008] |
| default, 20 m/s | working | 94.35 | 94.11 to 94.26 | -0.16 [-0.32, -0.02] |
| default, 20 m/s | stale | 0.027 | 0.012 to 0.028 | -0.006 [-0.020, +0.008] |
| deep, still | working | 72.20 | 71.77 to 72.20 | -0.20 [-1.25, +0.83] |
| deep, still | stale | 0.280 | 0.217 to 0.286 | -0.028 [-0.081, +0.024] |
| deep, 20 m/s | working | 56.51 | 55.80 to 56.72 | -0.12 [-0.72, +0.62] |
| deep, 20 m/s | stale | 0.889 | 0.883 to 0.943 | +0.016 [-0.072, +0.110] |

Frames per radio per second rise by 0.04 to 0.06 (each interval excludes
zero), about half a percent. The one share whose interval misses zero, working
routes on default fields at 20 m/s, is one of eight and not a finding: it is
weak links, and against four re-rolls of the channel alone the draws' weak-link
share differs by +0.20 points [-0.02, +0.44].

At 50-500 ms, run on the deep fields only and on two draws (offsets 0 and
1000), stale routes at 20 m/s read 0.58 and 0.62 against 0.67 fixed, a
difference of -0.07 [-0.15, 0.00]: borderline, and not resolved here.

The sweep's conclusion stands on the draws. Movement at 20 m/s adds 0.65 points
of stale routes on deep fields [+0.34, +1.04], and nothing measurable on default
ones, 0.003 [-0.006, +0.010]. What one run cannot support is how much of the
deep figure is loops: speed adds 0.03 to 0.15 points of them depending on the
draw, and two of the four intervals include zero.

`convergence_sweep.py` is the first sweep moved, and there the fixed MACs did
bias one figure: what a schedule costs on the air. Over its seeds 0-199 (static
fields, 60 s, `main` at 8d0eb19), frames per radio per second, fixed MACs
against four schedule draws (`--mac-offset` 0, 1000, 5000, 9000), with the
range of the paired per-field differences and the largest of their standard
errors:

| Trickle schedule | fixed | drawn | paired difference (SE) |
| --- | --- | --- | --- |
| 50-500 ms | 39.70 | 39.90 to 39.97 | +0.20 to +0.27 (0.02) |
| 200-2000 ms | 9.85 | 9.98 (all four) | +0.13 (0.01) |
| 1000-10000 ms | 2.02 | 1.98 to 2.00 | -0.03 to -0.02 (0.006) |

The bias is about 1%, too small to change a conclusion, but no number of seeds
would have averaged it out. Re-rolling only the channel (`delivery_seed`, four
draws, seeds 0-99, 200-2000 ms) moves that figure by 0.005 at most, so the
difference is the schedule's. That control, used again below, passed
`delivery_seed=f"placebo-{seed}-{j}"` for j = 0 to 3 to the `Simulation` in
`run_field`, with `mac_seed` unset; the sweep has no flag for it.

The times did not move measurably: the median time to first full coverage at
200-2000 ms is 0.5 s under the fixed MACs and every draw, and the mean paired
difference from the four draws' average is 0.02 s (SE 0.10). One field's time
does depend on the dice, by about as much for the schedule as for the channel
(within-field sd 1.3 s and 1.8 s, seeds 0-99). So a median over the seven
3-hop fields of seeds 0-39 is not reproducible: it reads 1.0 to 3.0 s across
the four schedule draws, 5.1 s with the fixed MACs, and 1.0 to 7.6 s across the
four channel draws. The sweep's headline therefore quotes only depths with at
least 15 fields (`MIN_MEDIAN_FIELDS`). A run too short to give two such depths
(the default 40 seeds only just does) quotes every depth, and says so.

`reroute_sweep.py` is the second. The fixed MACs did not measurably bias its
reroute times, but one run of it cannot be trusted to a second. Over seeds
0-39 on `main` at dca87e0, the median seconds to the first clean 2 s after the
relay dies, on the 15 to 20 fields each run times under every setting. The
schedule draws are `--mac-offset` 0, 1000, 5000 and 9000. The channel draws
are the control above, in the probe that picks the flow as well as in the runs:

| detection | fixed | schedule draws | channel draws |
| --- | --- | --- | --- |
| adverts only | 3.2 | 3.4, 2.9, 4.0, 3.4 | 3.4, 3.6, 3.2, 8.4 |
| + keep-alive 1000 ms | 2.5 | 3.0, 5.0, 3.2, 2.6 | 2.2, 2.8, 2.4, 2.8 |
| + keep-alive 500 ms | 2.5 | 3.6, 1.5, 1.4, 8.2 | 1.6, 1.6, 1.6, 3.2 |
| + keep-alive 250 ms | 2.7 | 1.2, 1.2, 2.0, 2.6 | 0.8, 1.0, 1.2, 1.2 |

Part of that is the flow: the sweep times the strongest multi-hop flow on each
field, many are nearly as strong, and a re-roll of either kind keeps the fixed
MACs' choice on only 8 to 15 of the 39 fields. So the draws have to be pooled.
The tables below compare each setting with adverts alone two ways, in seconds:

- **Difference of medians**: the setting's median minus adverts' median, over
  the same field-draws. This is the gap between two rows of the table above.
- **Median paired difference**: the setting minus adverts on each field-draw,
  then the median of those. It is what a typical flow gains.

A flow that never came back counts as an infinite time, not as 60 s and not
left out. If both sides of a pair never came back, the pair is a tie. That is
11 of the 548 times in all (on 5 of the 69 schedule field-draws and 4 of the
68 channel ones), and no median or interval end is infinite. Brackets are 95%
bootstrap intervals (4000 resamples of whole fields, all draws of a field
together).

The four schedule draws alone, which is the sweep as it now runs (69
field-draws):

| against adverts only | difference of medians | median paired difference | faster / slower / tied |
| --- | --- | --- | --- |
| keep-alive 1000 ms | -0.4 [-1.2, +1.9] | 0.0 [-0.4, +0.2] | 34 / 29 / 6 |
| keep-alive 500 ms | -1.6 [-2.6, 0.0] | -0.6 [-1.2, 0.0] | 44 / 21 / 4 |
| keep-alive 250 ms | -1.6 [-2.8, -0.7] | -1.6 [-2.4, -1.2] | 48 / 20 / 1 |

All eight draws, half of them channel re-rolls on the fixed MACs (137
field-draws):

| against adverts only | difference of medians | median paired difference | faster / slower / tied | marginal-link losses before the failure, packets a flow |
| --- | --- | --- | --- | --- |
| keep-alive 1000 ms | -0.8 [-1.4, +0.6] | -0.4 [-0.8, 0.0] | 75 / 51 / 11 | +0.4 [+0.0, +0.8] |
| keep-alive 500 ms | -1.8 [-2.5, -1.0] | -1.0 [-1.4, -0.6] | 91 / 40 / 6 | +0.8 [+0.4, +1.3] |
| keep-alive 250 ms | -2.4 [-3.0, -1.2] | -1.8 [-2.5, -1.4] | 99 / 36 / 2 | +0.7 [+0.3, +1.2] |

So only the 250 ms setting is shown to heal a flow sooner on the sweep as it
now runs. At 500 ms the gain is shown only on the pooled draws: on the
schedule draws alone both intervals reach zero, and the default run by itself
reads 3.6 s against 3.4 s for adverts alone. The 1000 ms setting the sweep
headlines is not shown to help on either set: its fixed-MAC figures, 3.2 s
against 2.5 s, read as a gain that one run cannot support. The fixed MACs did
overstate what the faster keep-alive settings send before the stream starts, by
0.12 frames/s/radio at 500 ms (SE 0.05) and 0.16 at 250 ms (SE 0.04), under 1%
of either.

### What the sweeps share

`wayfinder_sim.sweep` holds what every population sweep does the same way, so a
new `sim/scenarios/*_sweep.py` writes only its experiment:

- `run_over(run, items, jobs=)` runs `run(item)` for each seed over several
  processes, keeps the order, and returns the items `run` skipped.
- `arguments(__doc__, seeds=)` is the command line: `--seeds`, `--mac-offset`,
  `--jobs` (one process per core unless told) and `--export`.

`FieldDraw.build_simulation` builds the run, with `trickle_ms=` and
`keepalive_ms=` for a sweep over either. `sweep.run_sweep` is the other kind of
sweep: one scenario over values of one parameter.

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
sim = Simulation(nodes, links, timing="arrival")  # the only timing it takes
sim.run(until_s=20)  # converge first, at full speed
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
- **Give the radio its manners.** Two programs talking at once lose most of it
  on a medium that neither listens first nor resends. `live_mesh.py` sets
  `Medium(csma=WIFI_6M)` for that (see "A contended medium").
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
sim.flood(
    eve,
    lambda: forge.garbage(rng),
    link="a-b",
    rate_hz=50,
    start_s=10.0,
    duration_s=5.0,
)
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
small = Adversary(
    "small", eve.mobility, duty_cycle=0.1, tx_mw=150.0, energy_budget_mj=500.0
)
...
sim.adversary_stats(small).budget_drops  # frames it could not afford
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
    Node("hq", credential=Credential()),  # a member
    Node("intruder", credential=Credential(mesh=other_mesh)),  # foreign papers
    Node("outsider"),  # no credential
]
sim = Simulation(nodes, links, mesh=mesh)
sim.run(until_s=30)

sim.admitted("hq")  # peers whose certificate hq verified
sim.has_route("hq", "intruder")
sim.revoke("rogue")  # root-signed purge, pushed to every other member
```

**`wayfinder_sim.forge`** builds raw frames with no router involved and no
guardrails applied, and **`Simulation.inject`** puts them on the medium —
asking nothing of anyone's routing stack, the way a real attacker works.
`Simulation.flood` sustains that at a rate, for measuring what the *cost of
rejecting* a storm does to a mesh that must keep routing through it.

```python
sim.inject(
    "eve",
    forge.link_frame(wf.PyMac.BROADCAST, ghost, forge.ogm(orig=ghost, seqno=1)),
    at_s=1.0,
)
sim.flood("eve", lambda: forge.garbage(rng), rate_hz=500, start_s=10.0, duration_s=5.0)
```

**`Simulation.wiretap`** attaches a passive listener to a link. There is no
node behind it and nothing to reject — a shared medium is audible to anyone
in range.

```python
tap = sim.wiretap("hq-field")
sim.run(until_s=25)
tap.containing(b"MEETING AT DAWN")  # readable: payloads are never encrypted
```

**`Simulation.misbehave`** is the insider: a member whose router, certificate
and keys are genuine, whose firmware withholds some of what the router emits
(`wayfinder_sim.insider.Insider`: `selective_forwarding`, `grayhole(share)`,
`blackhole`, `delaying(ms)`).

```python
sim.misbehave("n12", Insider.selective_forwarding(), at_s=40.0)
sim.insider_drops("n12")  # non-zero, or the attack never bit

sim.misbehave("n12", Insider.delaying(500.0), at_s=40.0)  # data arrives late
sim.insider_delays("n12")
```

Delaying data alone also loses some: the relay's control traffic overtakes the
held frames, and the next hop refuses their older replay counters. Pass
`Insider.delaying(ms, None)` to hold every frame, which keeps the order.

`Insider.junk_forwarding()` relays the header of directed data over a payload of
zeros, or none with `strip=True`, and signs it for the next hop with the
captured radio's own key (`forge.pairwise_key`, `forge.directed_trailer`).
`sim.insider_junked(node)` counts the frames. The next hops carry it and the
destination hands it to its host. With delivery reports on, a signed mesh reads
it as lost and an open one as delivered.

`sim.replay(node, frame, at_s=...)` has a captured radio send a frame it
recorded again, numbered and proved with its own key, so that the next hop takes
it (`inject` of the same bytes is refused). Record with a wiretap:

```python
tap = sim.wiretap("relay-hq")
sim.run(until_s=40)
for i, heard in enumerate(tap.by_source(sim.mac("relay"))):
    if heard.packet_type == forge.PACKET_UNICAST_TRACKED:
        sim.replay("relay", heard.raw, at_s=41 + i * 0.1)
```

`sim.insider_replayed(node)` counts them. The destination's host gets a replayed
packet a second time: nothing on the mesh removes duplicates of directed data
(`wf-7yh3`).

With tracking on, a signed source leaves such a radio once its delivery reports
say that most of its data is lost (design 71).
`sim/scenarios/delivery_rank_shadow.py` asked what that would be worth before the
router did it: which next hop each source would pick, and what the route from there
would deliver. It also
runs `ReportDropper`, an insider that drops the reports of flows it does not
carry, so that honest next hops look bad and it looks good.
`sim/scenarios/report_path_blame.py` puts one on the reports' way back and not
on the data's, over lossy links: the honest hop is blamed in every run, and at 5-10% loss
the dropper draws 2-7% of the data through itself, against 1-2% that loss alone
sends that way.
`sim/scenarios/report_path_fields.py` asks the same of the random fields, where
the ways share hops: the honest first hop is blamed in a third of such flows
under tick timing and one in eight under arrival timing. Two hypotheses fit why
the rest are not, and are not separated: their reports cross the dropper only
half the time, and their data moves onto a captured relay, which then passes
their reports (the class is the onset's, and holds in only a fifth to a third
of later reads for them). The blamed flows send 0.05 to 0.07 more of their data
through a captured relay than the same flows without the dropper in three
cells and 0.07 less in the fourth, too few flows to call, and lose no delivery.

`sim/scenarios/selective_forwarding.py` measures it on the field grid. Dropping
only data leaves every advert-derived metric unchanged, so the mesh keeps
routing into the radio; going wholly silent gets it routed around.
`sim/scenarios/compromised_sweep.py` sweeps it across random fields: delivery
between honest radios against how many are captured (0 to 4), placed at
random or on the busiest relays (`AttackRanges.placement`), each episode's
loss paired against the same field streaming the same pairs with nobody
captured, from an onset where every flow is checked to have a route.
It also reports how much of the traffic already crossed the captured radios,
and what would arrive had they gone silent and been routed around.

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
`passes=control_only` for one that swallows the data it attracts. The battery
holds most wormholes that swallow data (design 36). One that carries part of the
data is BY DESIGN, and three cases are still a **GAP** (wf-rjwp).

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
        headline=stats.connected_fraction,  # what the ranking sorts on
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
            verdict=GAP,  # ranks, colours and tallies by this
            detail="a cert binding a key to a MAC it does not derive is accepted",
            # (illustrative: this one now reports HELD — see design 09 §5)
            description=inspect.getdoc(attack),  # what was attempted, and why
        ),
        ...,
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
  outages, latency and its quantiles (`latency_quantile_s(0.99)`),
  `recovery_after(event_s)` (time to the first packet
  through after a failure) and `restored_after(event_s)` (time until delivery
  is sustained again, which is what the failover scenario reports). Every
  result a scenario reports about healing is read off delivered packets, not
  off routing tables. Each packet's transmissions are traced too:
  `hops(seq)` lists who sent it to whom, and `fate(seq)`/`fates(start, end)`
  say whether a lost one looped, was lost on the air, was dropped at a relay
  or never left its source. A packet is 12 bytes unless `payload_bytes=` pads
  it, and `burst=` sends that many together at each instant, the shape of a
  video frame, so a stream can load a link the way a camera does.
* **A contended medium.** A `Link(medium=medium.Medium(...))` makes a segment
  cost airtime (`LoRaPhy` time-on-air or `FixedRate`), sends one frame at a time
  per radio from a bounded queue, loses overlapping receptions that fail a
  capture margin (pure ALOHA by default), is half-duplex, and enforces a duty cycle as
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
* **Listen before talk, with retries.** `Medium(phy, csma=WIFI_6M)` makes the
  segment's radios wait for a quiet channel and a random backoff, and resend a
  unicast frame up to 7 times until it is acknowledged (design 56). Presets:
  `WIFI_6M` (with `FixedRate(6e6, ...)`) and `ESP_NOW` (with
  `FixedRate(1e6, ...)`; its attempt limit and thresholds are assumed), or any
  `Csma(...)`. It needs `tx_delay_s=0` and no duty cycle. Broadcasts, adverts
  included, are sent once. `radio_stats` adds `retries`, `gave_up` and
  `duplicates`. An `Adversary` does not listen first, and a loud enough jammer
  holds these radios silent. Rate adaptation, aggregation and RTS/CTS are not
  modelled. Off by default. A sandbox file asks for it with `"csma": "wifi-6m"`
  or `"esp-now"` in `radio`, and `"tx_delay_ms": 0`.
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
  reactive one pays 0.25-0.31 mJ per denial at every hop count from 2 to 128,
  because it transmits only when it hears a frame on its channel: hopping
  bounds it to 1/n of the traffic but does not raise its price. On a fixed
  channel it pays 0.12-0.13 mJ, less still, because the packets dropped for want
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
  4/7 (one lost symbol corrected per block) leaves the link 43-44% of its
  packets at SF7 and 24-26% at SF9 under the jammer's best pulse, where CR 4/5
  left under 1% and 9-10%, at the cost of jammer-free delivery from its longer
  frames (5 points at SF7, 8 to 9 at SF9). CR 4/5 is the sim's default; the
  WL55 and F411 relays are configured at 4/8, which by this model leaves
  37-39% at SF7 and 20-22% at SF9 under the best 1% pulse. No code helps
  against 10%. Ranges are over four draws of the radios' OGM schedule
  (`--mac-offset` 0, 1000, 5000, 9000; seeds 0-9 each). The jammer-free
  figures come from seeds 0-49, because the fixed MACs had biased them at SF9:

  | SF9, no jammer, delivered | fixed MACs | drawn schedules | paired difference (SE) |
  | --- | --- | --- | --- |
  | CR 4/5 | 49.8% | 47.6 to 48.6% | -1.7 points (0.4) |
  | CR 4/7 | 36.2% | 38.7 to 40.0% | +3.4 points (0.5) |
  | CR 4/8 | 35.0% | 36.4 to 37.1% | +1.8 points (0.5) |
  | cost of 4/7 over 4/5 | 13.6 points | 8.0 to 9.2 points | |

  At SF7 no such figure moved measurably. Under the jammer's best 1% pulse CR
  4/7 keeps the most, and 4/8 the next most, on the fixed MACs and every draw.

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
one by one (design 50 §4). Moved so far: `failover.py`, `jammer_map.py` and `jammer_sweep.py`. `crowded_lora.py` can
move now that nothing collides at a delay of 0 (wf-t1ck).

Under arrival timing a node also waits a random time before it answers another
node's OGM, as every driver shell does (design 61): up to 4 ms, 40 ms or 2 s,
by `Link.speed`. The browser sandbox does the same. Tick timing leaves the wait
off, since a wait shorter than a tick would be rounded up to one.

### Small meshes joined by Linux gateways

One mesh works best small, so a large or mixed network is better as several,
joined by IP routing on Linux machines with a node in each (design 65).
`gateway.JoinedMeshes(sim, meshes, gateways)` plays those machines: hosts send
IPv4 packets in Ethernet frames, each mesh carries them with the real routing
code, and `JoinedMeshes.stream` returns the same `Flow` a mesh's own stream
does. The first gateway is active and the rest stand by. When it dies the next
takes over after `TAKEOVER_S`, 3.6 s, against 3.0 to 3.2 s measured with real
Linux gateways and keepalived. The gateways' own keep-alive messages and ARP are
not modelled. Give each mesh links of its own, or its nodes hear the others' and
the meshes merge.

**With real Linux routers.** `sim/scenarios/live_joined.py` runs design 65 §2
live (see "Real programs over the simulated radios"): two meshes of four
radios, a host at each far end, and two routers, each a namespace holding one
node of each mesh, forwarding IPv4 and running `keepalived`. `a` pings `b`
through whichever router holds the gateway. It needs iproute2, ping and
keepalived, and root, which a user namespace gives:

```bash
unshare -rnm sh -c 'mount -t tmpfs none /run && \
    .venv/bin/python sim/scenarios/live_joined.py --cut-router 20'
```

`--cut-router 20` powers the active router off, both radios, 20 s in. On seeds
0 to 4 (45 s runs, pinging every 0.1 s) every reply had TTL 63, one IP hop, the
median round trip was 8.1 to 8.3 ms, and the longest wait for a reply across the
cut was 3.1 s on four seeds and 3.7 s on one. The settings that did it:

- **Size each mesh** by design 65 §3: 32 radios on Wi-Fi, Ethernet, UDP, ESP-NOW or
  open 802.15.4, and 12 on LoRa SF7 (5 to 8 with certificates), routers
  included.
- **One IPv4 subnet per mesh.** A host's default route is its mesh's gateway
  address (`.254` here), which only the active router holds. Routing, not
  bridging: the mesh has no table of hosts behind a node.
- **One router is two nodes on one machine**, one per mesh, each with its own
  radio and TAP device, and `net.ipv4.ip_forward=1`. On NixOS that is two
  entries under `services.wayfinder.nodes`.
- **keepalived, one `vrrp_instance` per mesh**, all `state BACKUP` with
  `nopreempt` and different priorities, `advert_int 1`:
  - `unicast_peer` set to the other router's address in that mesh, since a
    multicast advert is flooded to every radio in it;
  - both instances in one `vrrp_sync_group`, so the router holding one mesh's
    gateway holds the other's, and a packet never enters by one router and
    leaves by the other.

  `live_joined.keepalived_conf("x")` prints a working file.

A radio that dies while its machine stays up, and more than two meshes routed
with Babel or OSPF, were not tried (`wf-y45f`).

**Under water** a link carries sound. `acoustic.AcousticChannel` has a modem's
range, the absorption that grows with pitch, the sea's noise, and sound's
1.5 km/s: `ChannelSample.latency_ms` on a `Medium` link is travel time, so
frames collide where and when they arrive, not when they are sent. Echoes,
layers of water and Doppler are left out, and Wayfinder has no driver for an
acoustic modem.

`sim/scenarios/ocean_survey.py` joins six drones on Wi-Fi and six subs on sound
through Linux buoys, and sinks one buoy half way. Means of 20 seeds:

| | readings to base, before / after | instructions to subs, before / after | adverts' transmit time, all nodes added up, as a share of the time |
| --- | --- | --- | --- |
| one mesh | 20% / 32% | 12% / 14% | 77% |
| one mesh, slow | 83% / 77% | 81% / 76% | 5% |
| joined, one buoy | 90% / 0% | 88% / 0% | 2% |
| joined, two buoys | 86% / 89% | 89% / 88% | 2% |

In one mesh the drones' adverts fill the water. Advertising as rarely as the
subs do fixes most of that, but then the drones' adverts come up to five minutes
apart too. Two meshes let each side keep its own pace.

`sim/scenarios/valley_rescue.py` joins search teams in two valleys through boxes
on the ridge, and takes the battery out of the one carrying a call for a minute.
40 seeds, and the longest silence on the call in each:

| | delivered while it is down | median silence | worst | over 5 s |
| --- | --- | --- | --- | --- |
| one gateway | 0% | 68.0 s | 106.0 s | 40 of 40 |
| two gateways | 91% | 3.7 s | 21.1 s | 9 of 40 |
| two gateways, keep-alives | 93% | 3.7 s | 15.2 s | 1 of 40 |
| one mesh | 85% | 7.4 s | 25.7 s | 27 of 40 |
| one mesh, keep-alives | 95% | 2.0 s | 14.6 s | 7 of 40 |

So a second gateway removes the single point of failure, and most calls are back
as soon as it takes over. The rest wait for the routing inside a valley, where
some radios reached the second box through the first. Keep-alives make those
fewer: a radio notices a dead next hop sooner, and tells the neighbours that
route through it. On one seed the call used to go round between three radios for
42.5 s, and its own frames kept the adverts that would have ended the loop off the
air. A relay that sees its own packet again now leaves that route (design 62
§3.3).

### Showcase scenarios and the results page

`failover.py`, `captured_device.py`, `coverage_per_relay.py`, `crowded_lora.py`,
`battery_life.py`, `jammer_map.py` and `scale.py` each answer one question a
customer would ask, and each takes `--export DIR` to write the JSON the public
results page (`www/sim/`, wayfndr.dev/sim) draws — see
`wayfinder_sim.showcase` for the schema. `just sim-export` re-runs them all into
`www/sim/data`. Each has a `sim/tests/test_<name>.py` pinning the claims its
page states (for `scale.py`, the healthy side only: the collapse past the
table takes minutes to simulate).

`crowded_lora.py` and `mountain_relay.py` (15 seeds) and `scale.py` and
`satellite_relay.py` (5) publish the median run and the range, because one
run's headline depends on the OGM schedule it draws. They take `--seeds` and
`--jobs`. On `main` at 8e1fdd1:

- A mixed relay placement beats the summits on 4 of 15 mountain flights, though
  its median is a point lower (75.6% against 76.6%).
- The longest satellite gap reads 26 or 44 minutes, by the flight.
- LoRa capacity at 30-minute adverts, the most sensors at which half the
  networks deliver 95%, is 14 on each of three sets of 15 networks (seeds 0-14,
  15-29 and 30-44). 10, 11 and 9 of the 15 deliver there. The count for three
  networks in four read 8, 2 and 6, so the page does not quote it.
- `jammer_map.py` (5 seeds, arrival timing, on `main` at 04803c7): the strong jammer halves traffic
  from 46 to 48 of 154 positions over seeds 0-4 (47 to 49 under tick timing).
  The weak jammer's one position and the strong one's 875 m reach are the same
  on every seed under both timings.
- `battery_life.py` (10 seeds, each point): a typical sensor lasts 21.4 to 21.5
  days and spends 95% of its energy listening on every one of seeds 0-19. The
  sweep points move by up to half a day (10 sensors: 20.7 to 21.2 over 0-9).

`mountain_relay.py` and `satellite_relay.py` take `--export DIR` too, for the
page's range-and-terrain section; with it they write the JSON and skip their
own charts and HTML reports.

## Running real nodes

Everything above runs the routing code inside the simulator, not the
`wayfinder-tap` program around it. For what only the program has:

- **One real node and its dashboard**: `docker compose up --build` at the root
  of the repository.
- **A certificate authority, enrollment and the tunnel**, across several
  machines: the NixOS VM tests in [`nix/tests`](../nix/tests), which CI runs on
  `main`.
- **Every dashboard tab, the provider's included**, on made-up data: the
  `mock-node` feature of `bins/wayfinder-web`.
