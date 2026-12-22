# Model behind design 55 section 4 (not for merge)

Needs Python 3 and numpy. Each runs in under a minute on four cores.

- `python3 verdicts.py`: the table. Columns are the share of attempts whose
  verdict is that one. The two "allows" columns can overlap the first two,
  because which applies depends on the speed in use, so "no verdict" can print
  negative.
- `python3 over_time.py`: delay to notice, and changes per hour.
- `python3 single_readings.py`: single readings with the line at 2 Mbit/s, the
  reason section 3.3 uses 500 kbit/s. Its overloaded rows start with the queue
  still filling, so read only its idle and 70% rows.
