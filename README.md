<p align="center">
  <a href="https://wayfndr.dev">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/logo/wayfinder-mark-dark.svg" />
      <img src="assets/logo/wayfinder-mark.svg" alt="Wayfinder" width="140" />
    </picture>
  </a>
</p>

<h1 align="center">Wayfinder</h1>

<p align="center">
  <strong>Trusted mesh networking.</strong><br />
  Self-healing, authenticated routing over any radio, cable or tunnel, from a
  bare-metal microcontroller to a Linux server.
</p>

<p align="center">
  <a href="https://github.com/benj2468/wayfinder/actions/workflows/ci.yml"><img src="https://github.com/benj2468/wayfinder/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/core-no__std%20%C2%B7%20heap--free-orange" alt="Core: no_std, heap-free" />
  <img src="https://img.shields.io/badge/rust-edition%202024-dea584?logo=rust" alt="Rust edition 2024" />
  <a href="https://wayfndr.dev"><img src="https://img.shields.io/badge/web-wayfndr.dev-d43735" alt="Website: wayfndr.dev" /></a>
</p>

<p align="center">
  <a href="https://wayfndr.dev">Website</a> ·
  <a href="https://wayfndr.dev/sim/sandbox/">Sandbox</a> ·
  <a href="https://wayfndr.dev/sim/">Simulation lab</a> ·
  <a href="./docs/design/README.md">Design docs</a> ·
  <a href="mailto:info@wayfndr.dev">info@wayfndr.dev</a>
</p>

---

Wayfinder is a [BATMAN-adv]-style mesh router written from scratch in Rust.
The routing core is `#![no_std]` and heap-free, so the **same code** runs on a
microcontroller with kilobytes of RAM and on a Linux gateway, and every link a
node has (LoRa, IEEE 802.15.4, Bluetooth LE, Ethernet, UDP) carries one
network at once.

**Try it without installing anything:** the [sandbox](https://wayfndr.dev/sim/sandbox/)
runs the real router, compiled to WebAssembly, in a browser tab. Kill a relay
and watch the traffic move.

**Want to deploy it, or have a question?** Email
[info@wayfndr.dev](mailto:info@wayfndr.dev) with the radios you use and what has
to stay connected.

[BATMAN-adv]: https://www.open-mesh.org/projects/batman-adv/wiki

## What it does

**Network**

- **No hub.** Every node routes, picking a next hop per destination from
  originator messages (OGMs). Lose a node and the rest re-form around it.
- **Every link at once.** A node's interfaces are `LinkT` carriers behind one
  trait. A new medium is a driver, never a change to the router.
- **Multicast across the mesh.** IGMP snooping plus multi-destination
  multicast, which is what ROS 2/DDS discovery needs to work across hops.
- **Bounded by construction.** Tables are fixed-capacity (`heapless`) and the
  packet path allocates nothing; `just bench-alloc` gates that in CI.

**Security**

- **Signed membership.** A mesh can be gated by a trust anchor: a node joins
  only with a `MembershipCert` binding its Ed25519 key, its MAC and the mesh.
  The root key is minted and kept offline.
- **Authenticated routing.** OGMs are signed and replay-windowed, so a device
  in radio range but outside the mesh cannot inject or replay topology.
- **Revocation.** Revoke a captured node and the revocation spreads hop by hop
  through the mesh itself, so it reaches nodes with no path to the authority.
- **Locked-down operations.** A host's management API is mutually
  authenticated TLS over raw public keys (RFC 7250), with tiered access.
  Firmware updates are signed and verified before anything is erased. (A
  board's serial management port trusts physical access instead; see
  [design 06, F7](./docs/design/implemented/06-management-api-authentication.md).)

**Encryption**

Off by default, and only for a mesh with certificates. `encryption: {}` in a
Linux node's config turns it on in `strict` mode:

| Traffic | Protection | Who can read it |
| --- | --- | --- |
| Unicast between Linux nodes with a TAP | encrypted end to end | the two nodes, not the relays |
| Broadcast | encrypted hop by hop | every member, which is who it is addressed to |
| Multicast | encrypted hop by hop | the group, and the relays between its members |
| Routing messages | signed, not encrypted | anyone in range |

Who talks to whom, when and how much is not hidden.

Unicast that cannot be encrypted end to end does not work in `strict` mode. That
covers machines bridged behind a node, and nodes using `RawL2Egress` instead of
a TAP (such a node refuses to start in `strict`). `mode: check`, for upgrading a
mesh, lets that traffic through unencrypted, and still exchanges unencrypted
data with nodes that have never encrypted. See
[design 70](./docs/design/70-encrypt-all-traffic.md).

**Observability**

A mesh sits underneath the software that runs on it, so a node publishes link
quality, route stability, throughput, table occupancy, delivery reports, alarms
and logs over its management API. Dashboards, the CLI and a Prometheus
exporter all read the same API ([Monitoring with Prometheus](#monitoring-with-prometheus)).

## Where it runs

| Target | Mesh links | Crate |
| --- | --- | --- |
| Linux host (x86-64, arm64) | UDP, raw Ethernet, raw IP, Bluetooth LE (BlueZ), LoRa via an RYLR998 on serial; TAP for local IP traffic | `bins/wayfinder-tap` |
| nRF52840 DK / dongle | IEEE 802.15.4 (built-in radio), Ethernet over USB | `bins/wayfinder-nrf52840`, `-dongle` |
| STM32F411 (NUCLEO) | LoRa via RYLR998, as a relay | `bins/wayfinder-stm32f411` |
| STM32WL55 (NUCLEO) | LoRa on the on-die sub-GHz radio, as a relay | `bins/wayfinder-wl55jc` |
| ESP32 / ESP32-S3 / ESP32-C6 | the node runs, with no mesh medium yet | `bins/wayfinder-esp32*` |
| Browser | simulated radio (WebAssembly) | `libs/wayfinder-sandbox` |

A host node deploys as a NixOS module (`nix/modules/wayfinder.nix`), a container
(`containers/`, `docker-compose.yml`) or a plain binary. A node needs no local
egress and no links at all, which is how the cloud certificate authority runs
(`nix/machines/wayfinder-ca`).

## Quick start

The devShell has every tool (`nix develop`, or `direnv allow`).

```bash
cargo build                                    # the host workspace
cargo nextest run --workspace                  # its tests

cargo run -p wayfinder-tap -- --config node.yaml   # a node: TAP + links + management API
cargo run -p wayfinder-tui -- <node-addr>          # terminal dashboard
cargo run -p wayfinder-ctl -- routes               # CLI: query a node, administer a CA, mint certs
```

No hardware? The simulator runs the real router over modelled radios, terrain
and movement, and can carry real programs: see
[`sim/README.sim.md`](./sim/README.sim.md).

Boards are separate Cargo workspaces (bare-metal panic handlers and linker
scripts can't share a resolver with the host build):

```bash
just build-nrf52840-release   # and `just flash-nrf52840` to flash bootloader + app
just ci                       # what CI builds, lints and tests, locally
```

## Architecture

```
            applications (unchanged IP software, or the management API)
                                     │
┌────────────────────────────────────▼─────────────────────────────────────┐
│ driver shell: tokio (host) · async no_std (board) · tick (sim, browser)  │
│              all three wrap the same wayfinder-driver-core planning      │
├──────────────────────────────────────────────────────────────────────────┤
│ CentralRouter (no_std, heap-free)                                        │
│   BATMAN engine · protocol demux · multicast egress · OGM auth · metrics │
└──────────┬──────────────┬──────────────┬──────────────┬──────────────────┘
           │ LinkT        │ LinkT        │ LinkT        │ LinkT
        LoRa         802.15.4      Bluetooth LE    UDP / Ethernet / IP
```

| Layer | Crates |
| --- | --- |
| Routing core (`no_std`) | `interfaces`, `batman`, `wayfinder` |
| Link drivers (`no_std`) | `rylr998`, `lora-link`, `ieee802154`, `nrf-ieee802154`, `at86rf233`, `blue`, `wayfinder-link-utils` |
| Driver shells | `wayfinder-driver-core`, `wayfinder-driver` (tokio), `wayfinder-embedded-driver` (boards), `wayfinder-tick-driver` (sim) |
| Identity and management | `wayfinder-auth`, `wayfinder-protos`, `wayfinder-server`, `wayfinder-client`, `wayfinder-tls-mgmt`, `wayfinder-fwupdate`, `wayfinder-storage` |
| Operations | `wayfinder-log`, `wayfinder-alarm`, `wayfinder-version`, `wayfinder-clock-trust` |
| Board support | `wayfinder-nrf`, `wayfinder-esp`, `wayfinder-memory-layout` |
| Tools and UIs | `bins/wayfinder-tap`, `-tui`, `-web`, `-ctl`, `rylr998-cli` |
| Testing | `wayfinder-test`, `rylr998-sim`, `wayfinder-bench`, `wayfinder-hil`, `wayfinder-sandbox`, `wayfinder-py`, `wayfinder-shark`, `beans-rs` |

[`CLAUDE.md`](./CLAUDE.md) is the full map, crate by crate, with the reasoning
behind each split; crates with more to say have their own `CLAUDE.md`.

## Monitoring with Prometheus

`wayfinderctl exporter` puts a [Prometheus](https://prometheus.io) scrape target
in front of a node. It reads the node over the management API, so it works for a
board on a serial port as well as for a host:

```bash
# On the node's own host: finds the node's identity seed with no flags
wayfinder-ctl exporter

# A board on a serial port. The port takes one client, and the exporter keeps it
wayfinder-ctl --serial /dev/ttyACM0 exporter --listen 127.0.0.1:7710
```

Run one exporter per node and list them all as targets:

```yaml
scrape_configs:
  - job_name: wayfinder
    static_configs:
      - targets: ["127.0.0.1:7709", "127.0.0.1:7710"]
```

A few conditions worth an alert:

```yaml
groups:
  - name: wayfinder
    rules:
      - alert: WayfinderNodeDown
        # `up` covers the exporter, `wayfinder_up` the node behind it
        expr: up{job="wayfinder"} == 0 or wayfinder_up == 0
        for: 2m
      - alert: WayfinderRouteLost
        expr: wayfinder_route_usable == 0
        for: 5m
      - alert: WayfinderNodeAlarm
        expr: wayfinder_alarm_active{severity="critical"} == 1
      - alert: WayfinderCertificateExpiring
        expr: wayfinder_certificate_expiry_timestamp_seconds - time() < 7 * 86400
```

A destination that disappears from the routing table altogether takes its series
with it, so `WayfinderRouteLost` covers only destinations the node still knows.

The page has no authentication and shows who is on the mesh, so the exporter
listens on loopback unless `--listen` says otherwise.

## Contributing

Development is **test-first**: the failing test lands as its own reviewable
step, then the code that makes it pass. Every public item is documented
(`buf lint` enforces it for the protobuf API), and all logging goes through
[`tracing`].

```bash
nix fmt                                # format everything (treefmt)
cargo clippy --workspace               # lint
cargo nextest run --workspace          # test
cd libs/wayfinder-protos && buf lint   # proto docs and style
```

Changes ship as GitHub pull requests with
[Conventional Commits](https://www.conventionalcommits.org/) titles
(`type(scope): summary`). Work is tracked as [beans](https://github.com/hmans/beans)
in `.beans/`, not GitHub issues: `beans list --ready` shows what is open.

A new radio is the best first contribution: it is a `LinkT` driver, not a
change to the router. See `libs/blue` or `libs/lora-link` for the shape.

## Further reading

- [`CLAUDE.md`](./CLAUDE.md): architecture map and always-on conventions
  (logging, metrics, docs, TDD).
- [`docs/design/`](./docs/design/README.md): design docs, proposed and
  implemented.
- [`sim/README.sim.md`](./sim/README.sim.md): the physics simulator.
- [`www/README.md`](./www/README.md): the website; its copy lives in
  `www/content.md`.

## License

[Apache-2.0](./LICENSE).

[`tracing`]: https://docs.rs/tracing
