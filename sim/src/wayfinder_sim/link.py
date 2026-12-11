"""An L2 segment joining nodes, carrying a channel model.

Two endpoints is a point-to-point link; more than two is a shared LAN where
every member hears every other (per-pair metrics still come from the same
`channel`, evaluated once per receiver on each delivery).
"""

from __future__ import annotations

import dataclasses

from .channel import Channel
from .hopping import Hopping
from .interference import Band, validate_band
from .medium import Medium


@dataclasses.dataclass
class Link:
    """`endpoints` names the member `Node`s (by `Node.name`), at least two
    distinct. `name` defaults to the endpoints joined with `-`, matching
    `scripts/topology.py`'s deterministic-name convention. `trickle`, if set,
    overrides every member's `Node.trickle` for the interface this link
    creates on that node. `tx_keepalive_interval_ms`, if set, likewise
    overrides every member's `Node.tx_keepalive_interval_ms` for that
    interface. `medium`, if set, makes the segment contended: frames take
    airtime, collide and obey a duty cycle (see `medium.py`); `None` keeps
    instantaneous, collision-free delivery. `band`, if set, is the
    `(low_hz, high_hz)` passband its receivers listen on, which decides how
    much of a partial-band jammer's power they take in (see
    `interference.in_band_fraction`); `None` takes in all of every jammer's.
    `hopping`, if set, makes it a frequency-hopping link instead: its
    passband at any instant is `hopping.band_at` (see `hopping.py`), and a
    link has one or the other, never both. Either shapes jamming only: the
    link's own path loss comes from `channel`."""

    endpoints: tuple[str, ...]
    channel: Channel
    name: str | None = None
    trickle: tuple[int, int] | None = None
    tx_keepalive_interval_ms: int | None = None
    medium: Medium | None = None
    band: Band | None = None
    hopping: Hopping | None = None

    def __post_init__(self) -> None:
        if len(set(self.endpoints)) < 2:
            raise ValueError(
                f"link {self.endpoints!r} must connect at least two distinct nodes"
            )
        if self.name is None:
            self.name = "-".join(self.endpoints)
        validate_band(self.band, f"link {self.name!r}")
        if self.band is not None and self.hopping is not None:
            raise ValueError(
                f"link {self.name!r}: a link hops or sits on one band, not both"
            )

    def band_at(self, t_s: float) -> Band | None:
        """The passband its receivers listen on at `t_s`: the current hop
        for a hopping link, else `band` (`None`: every jammer couples
        fully)."""
        if self.hopping is not None:
            return self.hopping.band_at(t_s)
        return self.band
