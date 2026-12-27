# Independent check of PR 596

Scratch scripts, not for merging. Run from this directory after
`uv sync --group sim` in the checkout under test:

    <checkout>/.venv/bin/python slots.py <checkout> 300 0,2,3,4,5,7 8 2
    <checkout>/.venv/bin/python exp.py <checkout> steady,rebootB,relay20,fast500 10 2

- `slots.py <checkout> <seconds> <extra members, comma-separated> <seeds> <processes>`:
  a tunnel that repeats `hq` plus the extra members. `repeated` counts `hq` too.
- `exp.py <checkout> <cases> <seeds> <processes>`: airtime, reboots, moving
  between relays, overloaded links.
- `full-record-is-not-sole.patch`: the candidate fix, against `88d2786d`.

## Round 2, against `32bdcfa7`

- `loop.py <checkout> <seeds> <processes>`: three nodes in a triangle whose only
  way out is one lossy link. Counts data sent, to show a routing loop.
- `trace.py <checkout>`: prints the next hops during the worst of 20 loops.
- `loopo.py <checkout> <seeds> <processes> "(1,2,3,4)"`: the same with an outage
  instead of loss (up, period): 40/60, 55/60, 100/120, 270/300 s.
- `v2x.py <checkout> a <seeds> <processes> plain,hide,hideall,silent,hidesilent,turns`:
  tunnels heard by one to three victims. `v2x.py <checkout> h <seeds> <processes>`:
  honest meshes.

## Round 3, against `a2f46153`

- `tw.py <checkout> <processes>`: a tunnel heard by one, two or three members of
  the honest chain, and one that also forges `r3`'s advert at TQ 0.
- `two.py <checkout> <seed> <members>`: prints the next hops and paths of one run.

## Round 4, against `1bd5bf59`

- `r4.py <checkout> <place|loss|second|far|kill|share> <seeds> <processes>`: other
  places for the radios, lossy links, a second tunnel, a far radio that also
  hears `r1` (`far`), a relay that fails, and nodes that share one relay.
- `tr4.py <checkout> <hops> <seed>`: next hops and paths when the far radio hears
  `hq` and `r1`.
- `withhold-given-up.patch`: a candidate fix, against `1bd5bf59`. Two tests in
  `long_path_tests` fail with it.

## Round 5, against `4347ec45`

- `rnd.py <checkout> <shapes> <processes>`: random paths of 3 to 16 hops, each
  radio hearing its end and up to three relays.
- `s32.py <checkout> <seeds> <processes> <frames/s> "[(3,30,900)]" <phase s>`:
  nodes on one relay at 32 s adverts, down 30 s in 900.

## Round 6, against `aec3f883`, with and without `ff80c426` reverted

- `lp32.py <checkout> <runs> <processes>`: nodes on one relay, adverts 0.2 to
  32 s apart, two outages at random times, no attacker. Longest stretch of
  looped data.

## Merge with `main`, `bfaf40a5`

- `jam.py <checkout> <seeds> <first seed>`: how long after a reactive jam ends
  the victim learns a revocation, over many seeds.
