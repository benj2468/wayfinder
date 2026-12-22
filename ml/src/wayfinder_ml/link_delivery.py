"""What a node hears of each neighbour, as evidence of how much of what it
sends there arrives.

`NextHopScorer` ranks whole paths and has no input that says how many frames a
link loses: signal quality is read off the frames that got through. This
module collects the evidence that does, per directed link, from nothing but
what the node's own router holds (`RouterSnapshot`), so a small model
(`train.links.LinkEstimator`) can turn it into a delivery.

It counts the neighbour's own OGMs that arrived against the ones its sequence
numbers say it sent. That is the *neighbour-to-us* direction, taken to stand
for ours; design 41's echo count sees both, and replaces it on a real router.
A neighbour with several interfaces would need that too (design 41 §3.1): this
holds for the simulator's one-radio nodes.

numpy only.
"""

from __future__ import annotations

import math
from collections.abc import Iterable

import numpy as np

from .features import RouterSnapshot
from .oracle import Edge
from .schema import LOG_SCALE, QUALITY_SCALE

EVIDENCE = ("quality", "heard_ratio", "sent", "link_samples")
"""The columns of `LinkEvidence.see`, in order: the link's EWMA signal
quality, the share of the neighbour's recent OGMs that arrived, how many that
share is out of, and how many frames the quality is averaged over."""

MEMORY = 1 - 1 / 32
"""How much the counts keep per OGM the neighbour sends: they remember about
its last 32."""

SENT_SCALE = 4.0
"""`log1p` of the decayed count of OGMs sent, at most `log1p(32)`, is divided
by this."""


class LinkEvidence:
    """Every node's evidence about its links over one run. Keeps state, so a
    run needs its own and has to show it every instant."""

    def __init__(self) -> None:
        self._last_seqno: dict[Edge, int] = {}
        self._sent: dict[Edge, float] = {}
        self._heard: dict[Edge, float] = {}

    def see(self, snapshots: Iterable[RouterSnapshot]) -> dict[Edge, np.ndarray]:
        """Take in the routers' state now and return `EVIDENCE` for each
        `(node, neighbour)` whose link quality the node holds."""
        rows = {}
        for snapshot in snapshots:
            for originator in snapshot.originators:
                for path in originator.paths:
                    if path.neighbor == originator.originator:
                        self._count((snapshot.node, path.neighbor), path.last_seqno)
            for link in snapshot.links:
                edge = snapshot.node, link.neighbor
                rows[edge] = np.array(
                    [
                        link.ewma_quality / QUALITY_SCALE,
                        self.heard_ratio(edge),
                        math.log1p(self._sent.get(edge, 0.0)) / SENT_SCALE,
                        math.log1p(link.sample_count) / LOG_SCALE,
                    ],
                    dtype=np.float32,
                )
        return rows

    def heard_ratio(self, edge: Edge) -> float:
        """The share of the neighbour's recent OGMs that arrived. Half with
        nothing counted yet."""
        return (self._heard.get(edge, 0.0) + 0.5) / (self._sent.get(edge, 0.0) + 1.0)

    def _count(self, edge: Edge, seqno: int) -> None:
        last = self._last_seqno.get(edge)
        if last is not None and seqno <= last:
            return
        self._last_seqno[edge] = seqno
        if last is not None:
            sent = seqno - last
            kept = MEMORY**sent
            self._sent[edge] = self._sent.get(edge, 0.0) * kept + sent
            self._heard[edge] = self._heard.get(edge, 0.0) * kept + 1.0
