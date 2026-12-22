"""The link estimator: evidence about one link in, the share of its frames
that arrive out.

Trained on every link's true average delivery, which only the simulator can
give, and run on what a node hears (`link_delivery.LinkEvidence`).
"""

from __future__ import annotations

import numpy as np
import torch
from torch import nn

from ..link_delivery import EVIDENCE


class LinkEstimator(nn.Module):
    """`(B, len(EVIDENCE))` evidence -> `(B,)` logits of a link's delivery."""

    def __init__(self, hidden: int = 32) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(len(EVIDENCE), hidden),
            nn.ReLU(),
            nn.Linear(hidden, hidden),
            nn.ReLU(),
            nn.Linear(hidden, 1),
        )

    def forward(self, evidence: torch.Tensor) -> torch.Tensor:
        return self.net(evidence).squeeze(-1)

    @torch.no_grad()
    def delivery(self, evidence: np.ndarray) -> np.ndarray:
        """The estimates themselves, in `[0, 1]`."""
        return torch.sigmoid(self(torch.from_numpy(evidence))).numpy()


def fit_links(
    evidence: np.ndarray,
    delivery: np.ndarray,
    *,
    epochs: int = 8,
    batch_size: int = 1024,
    lr: float = 1e-3,
    seed: int = 0,
) -> LinkEstimator:
    """Fit an estimator to `(n, len(EVIDENCE))` evidence and the `(n,)` true
    deliveries, by cross-entropy: each is the chance of one frame arriving."""
    if not len(evidence) or len(evidence) != len(delivery):
        raise ValueError(f"{len(evidence)} rows of evidence, {len(delivery)} labels")
    torch.manual_seed(seed)
    model = LinkEstimator()
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    loss_fn = nn.BCEWithLogitsLoss()
    x, y = torch.from_numpy(evidence), torch.from_numpy(delivery)
    for _ in range(epochs):
        for idx in torch.randperm(len(x)).split(batch_size):
            optimizer.zero_grad()
            loss_fn(model(x[idx]), y[idx]).backward()
            optimizer.step()
    return model
