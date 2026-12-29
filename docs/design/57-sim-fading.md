# 57 — Shadowing and multipath in the simulator

**Status:** Proposed, with the implementation in the same PR. Merging accepts
the recommendations in §6. Bean: wf-fad3.

**Scope:** the channel models of the Python simulator
(`sim/src/wayfinder_sim/fading.py`) and the random fields drawn for training
(`randomise.py`). **Not touched:** the router, any wire format, any published
scenario's numbers, and the browser sandbox's engine.

---

## 1. Motivation

The simulator's radios vary by 1.5 dB of noise drawn afresh for every frame. So
two links of the same length are equally good, and a link that lost its last
frame is as likely as ever to deliver the next. Real links differ for reasons
that last. Two threads are about to train models on this simulator, and a model
has nothing to learn from a link's history if the history means nothing.

It also flatters the router. Agrawal and Patwari found, from indoor measurements, that treating
neighbouring links as independent underestimates how often a whole path fails by
a factor of two or more ([arXiv:0804.2708](https://arxiv.org/pdf/0804.2708)).

Sixty random fields (seeds 0-59), each with and without fading:

| | Mean delivery | Next-hop changes per minute, all three streams | Mean hop diameter |
|---|---:|---:|---:|
| No fading | 0.87 ± 0.02 | 16 ± 1 | 1.7 |
| With fading | 0.78 ± 0.02 | 37 ± 2 | 2.2 |

Field by field, fading costs 0.09 ± 0.01 of delivery (± is one standard error).
That was measured when this was written. With the routing changes since and each
seed on its own OGM schedule, delivery is 0.88 and 0.80 and next hops change 12
to 15 and 27 times a minute; the cost of fading is the same.
`uv run --group sim python sim/scenarios/fading_sweep.py` prints this table. Its
recipe:

- `FieldRanges(noise_sigma_db=(0.5, 1.5))` in both rows, everything else at its
  default, plus `FadingRanges()` in the second.
- `TrafficRanges(streams=(3, 3))`: three streams from 10 s, each at 1 to 5
  packets a second. The run ends at 80 s, and delivery is over all of it.
- From 20 s to 80 s, once a second, each stream's source is asked for its next
  hop. Any answer that differs from the last one is a change.
- Hop diameter is `FieldDraw.hop_diameter()` at the start.

The number of seeds matters: the first twelve alone give 0.80 and 0.74.

## 2. Goals and non-goals

**Goals**

- Links that differ by place, keep their character, and fade together when
  their ends are close.
- Fades that last as long as they should, so that a resend a millisecond later
  meets the same one.
- Off unless asked for, and drawn per seed for training.

**Non-goals**

- Predicting a real range. The path loss is still free space, whose signal falls
  too slowly near the ground, and nothing here is fitted to one of our radios.
  That is wf-tru5.
- Buildings, reflections from a map, and antenna patterns.

## 3. Design

`Faded(radio, fading, seed)` wraps a `FreeSpacePathLoss`, and `TerrainMasked`
and `EarthOccluded` wrap that in turn. It adds two terms to each frame's signal.

**Shadowing** is Gaussian in dB with spread `shadow_sigma_db`. Its correlation is
`exp(-(moved by one end + moved by the other) / shadow_distance_m)`: Gudmundson's
model at each end, multiplied, as in Wang, Tameh and Nix, "Joint shadowing
process in urban peer-to-peer radio channels" (IEEE Trans. Veh. Tech., 2008).

**Multipath** is Rician: a direct path `rician_k_db` stronger than all echoes
together, or no direct path at all (Rayleigh). It changes when either end moves a
fraction of a wavelength, and when the surroundings move, at
`scatter_speed_m_s`.

**Both are sums of plane waves drawn once from the seed.** The fade is then a
fixed function of the two positions and the time. That gives four things without
extra code: nothing to remember between frames, the same fade in both directions,
the right speed for any motion of either end, and no draw from the per-frame
random stream, so `delivery_seed` still re-rolls only the dice and never the
place.

`Faded.average_delivery(tx, rx)` is what many frames would see: shadows kept,
echoes and per-frame noise averaged over. `FieldDraw.delivery_at` and the
start-time connectivity check use it without the noise (`noiseless_delivery`). A label taken from one `evaluate` call would instead teach a model
to guess an echo, so `wayfinder-ml generate` labels from it too: every channel
answers `average_delivery` (`channel.Averaging`, with a wrapper such as
`TerrainMasked` passing its loss in), and `channel_graph` reads it through
`Simulation.average_delivery` (wf-lb7e).

**For training**, `draw_field(seed, fading=FadingRanges())` draws the four
settings from their own stream of the seed. The field keeps its radios, side and
power. Its placement is redrawn if the shadows would cut it in two at the start
(4 of the first 100 seeds). `random_field.py:build_faded_simulation` is the
ready-made episode.

### Presets

| | Spread | Distance | Direct path over echoes |
|---|---:|---:|---:|
| `OPEN_ROAD` | 3.95 dB | 23.3 m | 7 dB |
| `OPEN_ROAD_BLOCKED` | 6.12 dB | 32.5 m | none |
| `STREET` | 4.15 dB | 4.25 m | 9 dB |
| `STREET_BLOCKED` | 6.67 dB | 4.5 m | none |

Spread and distance were measured between two cars with antennas 1.5 m up, at
5.6 GHz (Abbas et al., [arXiv:1203.3370](https://arxiv.org/pdf/1203.3370), tables
II and III). That is the closest published match to a mesh of vehicles. The
direct path's share is the mean in 3GPP
[TR 38.901](https://www.etsi.org/deliver/etsi_tr/138900_138999/138901/16.01.00_60/tr_138901v160100p.pdf),
which was measured from masts. `scatter_speed_m_s` is an assumption.

## 4. Limits

- **One fade per frame.** Between fast radios a LoRa frame of a second outlasts
  many fades and averages them, so leave multipath out there
  (`rician_k_db=None`).
- **One fade per seed, whatever the channel.** Real multipath differs between
  frequencies far enough apart, which is part of why hopping helps. A study of
  hopping should not use this multipath.
- **Jammers do not fade.** Their power is computed apart from the link's channel.
- **Height is ignored**, so a drone that climbs keeps its shadows.
- **The path loss is the old one**, while the measured spreads are around a
  fitted slope. The spread is right and the mean is not.
- **Cost.** A frame's channel takes about 24 µs instead of 3 when an end moves,
  and 11 when neither does. Random fields run about 2.8 times slower.
- **The browser sandbox does not have it.** A scenario file cannot ask for it, so
  the two engines still agree on every file that exists.

## 5. Tests

Each claim is held to its published formula, over thousands of seeds:

1. Shadowing's spread at long and short range, its share beyond one sigma, and
   its correlation as one end or both move.
2. Rayleigh and Rician power, and Clarke's correlation a quarter wavelength away.
3. How often a drive crosses a 10 dB fade and how long each lasts (Rice).
4. A still link's fade over time.
5. The same in both directions, and nothing drawn from the per-frame stream.
6. `average_delivery` against 4,000 evaluated frames.

## 6. Decisions

1. **Write it ourselves. Recommended: yes.** It is about 150 lines. Ray tracers
   such as Sionna RT need a map and a GPU, and would replace this only for a
   modelled city.
2. **Off by default. Recommended: yes.** Every published number stays as it is.
   The alternative is to move the showcase scenarios over, which should wait
   until the values are checked against a real radio.
3. **Leave the sandbox out for now. Recommended: yes**, until somebody wants to
   see it on the page.
