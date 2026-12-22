"""Random field: a different topology on every seed, for dataset generation.

Every other scenario here fixes its geometry, so its seed varies only the
channel's per-frame draws. This one draws the whole field from the seed
(`wayfinder_sim.randomise`): 6 to 24 radios over a 0.4 to 1.5 km square, up to
half of them moving at 1 to 15 m/s, on a 14 to 24 dBm 2.4 GHz radio whose
noise and waterfall width are drawn too. The start is always connected.

It is what `wayfinder-ml generate` should sweep when a dataset is meant to
generalise beyond one topology::

    uv run wayfinder-ml generate sim/scenarios/random_field.py --episodes 50

`build_attacked_simulation` is the same field with one radio captured from
t = 20 s, after convergence (`randomise.AttackRanges`). The seed draws the
same geometry for both builders, so the two datasets pair episode for
episode::

    uv run wayfinder-ml generate \
        sim/scenarios/random_field.py:build_attacked_simulation --episodes 50

`build_central_attack_simulation` captures the radio that carries the most
start-time routes instead of a uniformly drawn one, with the same behaviour
and onset, so it pairs with both of the above.

`build_faded_simulation` is the same kind of field in a place that fades
(`randomise.FadingRanges`): links differ for reasons that last, instead of
wobbling from frame to frame. It is meant for a model that should learn from a
link's history, but **`wayfinder-ml generate`'s labels are not fit for it yet**:
they price each link from one instant of the channel, so a model would learn to
guess an echo (wf-lb7e).

Run on its own, it prints what a few seeds draw and how far each converges:
`uv run --group sim python sim/scenarios/random_field.py [--seeds N]`
"""

from __future__ import annotations

import argparse
import dataclasses

from wayfinder_sim.randomise import (
    AttackRanges,
    FadingRanges,
    FieldRanges,
    draw_field,
)
from wayfinder_sim.scenario import Simulation

DURATION_S = 120.0
"""One episode: long enough for a mobile radio at the slowest drawn speed to
cover a good part of its route, and for the mesh to converge well before it
ends."""

CONVERGE_S = 30.0
"""Seconds each field runs before its route coverage is reported."""


ATTACK = AttackRanges(onset_s=(20.0, 20.0))
"""One insider of any behaviour, turning at 20 s: after a typical field has
converged, so an episode shows the same relay honest and then not."""


def build_simulation(seed: int = 0) -> Simulation:
    """The field `seed` draws, as a fresh `Simulation` seeded the same."""
    return draw_field(seed).build_simulation()


def build_attacked_simulation(seed: int = 0) -> Simulation:
    """`build_simulation(seed)`'s field with `ATTACK` drawn onto it."""
    return draw_field(seed, attack=ATTACK).build_simulation()


CENTRAL_ATTACK = dataclasses.replace(ATTACK, placement="central")
"""`ATTACK`, on the busiest relay (`randomise.relay_load`)."""


def build_central_attack_simulation(seed: int = 0) -> Simulation:
    """`build_simulation(seed)`'s field with `CENTRAL_ATTACK` drawn onto it."""
    return draw_field(seed, attack=CENTRAL_ATTACK).build_simulation()


FADED = FieldRanges(noise_sigma_db=(0.5, 1.5))
"""The default field with its per-frame noise down to measurement error, since
the fades are now drawn on their own."""


def build_faded_simulation(seed: int = 0) -> Simulation:
    """A field like `build_simulation(seed)`'s, with `FadingRanges` drawn onto
    it. The radios, side and transmit power are the same; the placement is too
    unless the shadows would cut the field in two at the start.

    Do not train on `wayfinder-ml generate`'s labels for it until wf-lb7e is
    done: they are read from one instant of the fade."""
    return draw_field(seed, FADED, fading=FadingRanges()).build_simulation()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Print what a few seeds draw and how far each converges."
    )
    parser.add_argument("--seeds", type=int, default=5)
    parser.add_argument(
        "--attack", action="store_true", help="draw ATTACK onto each field too"
    )
    args = parser.parse_args()

    print(
        f"seed  radios  moving  side    tx      noise   steep   routes at {CONVERGE_S:.0f} s"
    )
    for seed in range(args.seeds):
        field = draw_field(seed, attack=ATTACK if args.attack else None)
        sim = field.build_simulation()
        sim.run(until_s=CONVERGE_S, sample_interval_ms=1000)
        pairs = [(a, b) for a in field.names for b in field.names if a != b]
        routed = sum(sim.has_route(a, b) for a, b in pairs) / len(pairs)
        r = field.radio
        print(
            f"{seed:>4}  {field.node_count:>6}  {field.mobile_count:>6}  "
            f"{field.side_m:>4.0f} m  {r.tx_power_dbm:>4.1f} dBm  "
            f"{r.noise_sigma_db:>3.1f} dB  {r.delivery_steepness:>5.2f}  {routed:>6.0%}"
        )
        for i in field.insiders:
            print(f"      insider {i.node}: {i.behaviour} from {i.at_s:.0f} s")


if __name__ == "__main__":
    main()
