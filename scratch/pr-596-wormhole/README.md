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
