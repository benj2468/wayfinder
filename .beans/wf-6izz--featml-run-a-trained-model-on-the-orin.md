---
# wf-6izz
title: 'feat(ml): run a trained model on the orin'
status: draft
type: epic
priority: deferred
tags:
    - agent::ml
created_at: 2026-12-28T03:35:56Z
updated_at: 2026-12-31T13:54:00Z
---

Not assigned to a role; needs Ben. `nix/machines/orin-nano` already configures CUDA 8.7.

- `ort` with the TensorRT execution provider in `wayfinder-tap`, behind the `argmax(last_tq)` seam.
- **Shadow mode first:** score, log disagreement with BATMAN as a metric, and do not act. Enable it only once the sim and HIL back it.
- The 11-input next-hop model runs in microseconds on a CPU (`ml/README.md`). The GPU earns its place in training sweeps and heavier detection on the node, not in that forward pass.

**What to put there is open again.** The learned link model was measured and not worth building (#515). #626, not merged yet, proposes no learned next-hop model for the router either, since a simple rule does as well. Insider and jamming detection (wf-10) is the candidate left.

Was Phase 3 of the agent roadmap.
