---
# wf-260
title: 'feat(hil): a [[host]] inventory entry for a linux node over tls (design 43 §4.6)'
status: completed
type: feature
tags:
    - 'agent::hil'
created_at: 2026-12-08T04:59:56Z
updated_at: 2026-12-10T15:38:11Z
---

Design 43 §4.6 (phase 4, harness half): let `hil.toml` name a Linux node reached over the network, not only boards on USB.

The rig has one now: a NanoPi on golda's DUT segment (`10.77.0.10`, see `nix/machines/hil-rig/dut-network.nix`). It sits in golda's `hil.toml` commented out, because `InventoryFile` is `deny_unknown_fields` and a live `[[host]]` would make the harness refuse the whole file.

## Scope

- **`inventory.rs`**: parse `[[host]]` with `role`, `address` (the mgmt API's `host:port`) and `deploy` (an ssh target). A role named by both a `[[board]]` and a `[[host]]` is an `InventoryError`.
- **`node.rs`**: attach to a host with `Client::connect_tls`. Readiness is the same as for a board: a successful `GetNodeInfo`, not a successful connect. The rig's client identity is a secret on golda, never in the repo (design 21 §7.2).
- **`example.hil.toml`**: the new table, commented.

## Failing tests first (design 43 §10)

- a `[[host]]` entry parses and resolves as a role distinct from any `[[board]]`
- a role named by both a board and a host is an error
- an inventory without `[[host]]` parses exactly as today

## Out of scope

Deploying `wayfinder-tap` to the host (`scp` + OpenRC restart) and the tests that use it (design 43 §5 tests 3, 4, 6). Nothing the deploy step does may write seeds or certificates onto the host's filesystem; that goes over RPC (root `CLAUDE.md`).

## Testing

Host-testable apart from the real attach. The PR should say which HIL run proves it against the NanoPi.

---

_Migrated from GitHub issue [#260](https://github.com/benj2468/wayfinder/issues/260), opened by benj2468._
