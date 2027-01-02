# 81: Read and set a link's lowest class, over the management API and from the simulator

**Status:** Proposed. Specifies `wf-uazf`, both halves, and the `tx_priority_min` item of `wf-lizb`, which only
that bean names (design 72's §3.6 and its step 3 row do not mention the setting); merging it accepts §5's
decisions.

**Scope:** the `LinkFeatures` and `LinkFeaturesEntry` protobuf messages, `RouterAdapter`'s link-features read
and merge (`libs/wayfinder-server/src/adapter.rs`), `wayfinderctl link set` and `link features`, the TUI's and
the web dashboard's link-features views, `PyLinkFeatures` (`libs/wayfinder-py/src/types.rs` and its `.pyi`),
and `sim/`'s `Link`. **Not touched:** the router. `LinkFeatures::tx_priority_min`, the speed default
(`CentralRouter::tx_priority_min`, `libs/wayfinder/src/lib.rs:1274`) and the gate are built (#682) and do not
change.

## 1. Motivation

Design 72 §3.2 gave each link a lowest class of user data. It can be set today only in a host node's YAML
config, and read nowhere:

- `LinkFeaturesEntry` (`wayfinder.proto:2036`) has no field for it, so an operator looking at a LoRa link
  that sends no bulk data cannot see that the link's speed made it `normal`. The class-drop count of §3.6
  (#695) says that frames were refused, not which rule refused them.
- `RouterAdapter::set_config` merges each present flag of `LinkFeatures` onto the interface's current
  features (`adapter.rs:1868-1896`). It has no arm for the lowest class, so the one setting of §3.2 that is
  meant to be changed in the field, `urgent` on a link that commands must cross, needs a config edit and a
  restart. A board has no config file at all, so there it cannot be set.
- `PyLinkFeatures` always passes `None` (`types.rs:123`), so no scenario can hold a link at `urgent`, and the
  simulator cannot measure §3.2's own claim that `urgent` is the only thing that helps on a slow link.

The simulator has one more problem, found while writing this. Its routers learn a link's speed only through
`PyDriver.pace_refloods` (`libs/wayfinder-py/src/driver.rs:134`, the only caller of `set_link_speed` in
`wayfinder-py`), which `Simulation` calls under arrival timing alone (`scenario.py:566-567`). Under tick timing
every link is `Medium` to the router. That decides four things, not one:

- the lowest class: a LoRa link is `bulk` under tick timing and `normal` under arrival timing
  (`libs/wayfinder/src/lib.rs:1278`);
- design 52's choice between two links to one neighbour, with auth off (`lib.rs:4046`);
- which links carry routine next-hop challenges: only those as fast as the fastest of *all* the node's
  challenge-carrying interfaces, whatever neighbours they reach (`lib.rs:1186-1190`, wf-346);
- which link-quality row a full table drops: `rank` orders rows by speed across all of a node's interfaces
  (`lib.rs:2117`, `link_quality.rs:128-140`).

So the two timings can pick a different egress link as well as a different lowest class. The sandbox tells its
router the speed on every run (`libs/wayfinder-sandbox/src/engine.rs:636`) and agrees with arrival timing. §3.5
fixes the cause, and says what it moves.

## 2. Goals and non-goals

- **Goal:** the lowest class in force on each link, and whether the operator or the link's speed chose it,
  readable wherever the other link features are.
- **Goal:** set over `SetConfig` like the other gates, and back to the speed default.
- **Goal:** settable per link from a scenario, with the same value under both timings.
- **Non-goal:** a class for the management API's own frames, or any change to what the gate passes.

## 3. Design

### 3.1 The wire

One new enum, with no `control`: it is not a user's class, and the YAML config refuses it too
(`link_features_tx_priority_min_parses`, `libs/wayfinder/src/config.rs:1258`).

```proto
// The lowest class of user data a link sends (design 72 §3.2).
enum TrafficClassMin {
  // In LinkFeatures: go back to the link's speed default.  In
  // LinkFeaturesEntry: the node is older than design 81 and does not report it.
  TRAFFIC_CLASS_MIN_UNSPECIFIED = 0;
  TRAFFIC_CLASS_MIN_BULK = 1;    // everything
  TRAFFIC_CLASS_MIN_NORMAL = 2;  // everything but bulk
  TRAFFIC_CLASS_MIN_URGENT = 3;  // urgent and control only
}
```

- `LinkFeatures` gains `optional TrafficClassMin tx_priority_min = 9;`. Absent leaves it as it is, as for every
  other field. `UNSPECIFIED` sets `LinkFeatures::tx_priority_min` to `None`, the speed default. A value sets
  `Some`.
- `LinkFeaturesEntry` gains `TrafficClassMin tx_priority_min = 9;`, the value in force
  (`CentralRouter::tx_priority_min`, so never `UNSPECIFIED` from a node that knows the field), and
  `bool tx_priority_min_set = 10;`, true when the operator chose it (`LinkFeatures::tx_priority_min` is
  `Some`).

`LinkFeaturesEntryData` (`libs/wayfinder-protos/src/service.rs:142`) gains the same two fields, as
`wayfinder::class::TrafficClass` and `bool`.

### 3.2 An older node

An older node drops field 9 of `SetConfig` unread and answers success. That is how every earlier gate was
added (`track_data`, field 8), and it would tell the operator a link is at `urgent` when it is not. It is
caught at no cost: the same older node reports `UNSPECIFIED` in `LinkFeaturesEntry`, which a node that knows
the field never does. So `wayfinderctl link set --tx-priority-min` reads the table back after the set and
fails with "the node does not support tx_priority_min (design 81)" when it reads `UNSPECIFIED`.

### 3.3 The node

`link_features_table` fills both fields from `router.tx_priority_min(idx)` and
`router.link_features(idx).tx_priority_min.is_some()`. `set_config`'s merge gains one arm:
`UNSPECIFIED` → `None`, a value → `Some(class)`, an unknown number (a newer client) → refused with an
`ErrorResponse` rather than read as the default, so a client never believes a class it named is in force.

Every node with a management port, boards included, serves this adapter, so it reaches the boards with no
board change. The WL55 relay has no management port, and keeps its speed default.

**A runtime setting does not survive a restart.** Nothing persists link features: `apply_runtime_link_features`
is called only from `set_config` (`adapter.rs:1899`), and the embedded driver takes them from the board's
constants at start (`libs/wayfinder-embedded-driver/src/lib.rs:636`). A host node goes back to its YAML config,
and a board goes back to its speed default, so a board set to `urgent` sends unmarked traffic again after a reset,
with no notice. That is true of every gate `SetConfig` sets today, and this design accepts it rather than make
this one gate different. `wayfinderctl link set --tx-priority-min` prints that the setting lasts until the node
restarts. Keeping runtime link features across a board reset is filed as `wf-wqp4`, for the firmware-engineer.

### 3.4 The clients

- `wayfinderctl link set --tx-priority-min <bulk|normal|urgent|default>`; `link features` gains a `min class`
  column, with a `*` beside a value the operator set.
- The TUI's and the web dashboard's link-features views gain the same column. **Neither gains a control**
  (§5, decision 2).
- The web dashboard's mock node (`bins/wayfinder-web/src/mock.rs`) reports and accepts it, so the
  `mock-node` tests cover the column.

### 3.5 The simulator

- `PyLinkFeatures` gains `tx_priority_min: str | None = None`, taking `"bulk"`, `"normal"` or `"urgent"` and
  raising `ValueError` on anything else, the way `pace_refloods` reads a speed (`driver.rs:134-146`). `None`
  is the speed default.
- `sim`'s `Link` gains `tx_priority_min: str | None = None`, validated in `__post_init__`.
  `Simulation._make_driver` passes the link's value, `None` unless the scenario sets it, so the router's own
  speed default applies and `tx_priority_min_set` reads back false, as on a real node.
- **The router is told each link's speed under both timings.** `PyDriver` gains `set_link_speeds(speeds)`,
  which calls `router_mut().set_link_speed` per interface (`router_mut` is
  `libs/wayfinder-tick-driver/src/lib.rs:345`), so it needs no change outside `wayfinder-py`.
  `pace_refloods(speeds)` keeps its signature and still sets them too. `_make_driver` calls `set_link_speeds`
  under tick timing and `pace_refloods` under arrival timing. Re-flood waiting stays off under tick timing: the
  speed alone does nothing to it, since `reflood_window` is read only once `pace_refloods` has turned it on
  (`lib.rs:1036-1050`).
- **What that moves.** It changes a tick-timing result only where a speed other than `Medium` decides
  something. Three of §1's four consumers compare speeds across a node's interfaces (the challenge link and the
  row `rank` across all of them, design 52 across those to one neighbour), so the question is per node: does any
  tick-timing `Simulation` give one node interfaces of different speeds, whatever neighbours they reach? I
  answered it two ways.
  - **Measured:** a hook on `Simulation._build_driver` recorded each node's set of interface speeds and the
    timing, in every process (a `sitecustomize`, so `--jobs` workers count too), while every script in
    `sim/scenarios/` ran with each `run` cut to 50 ms and a 120 s limit, and while the 21 test files that give a
    link a medium ran in full (379 passed). The only nodes with mixed speeds were `ocean_survey`'s `buoy-1` and
    `buoy-2` (`air` fast, `sea` slow), under arrival timing. Every tick-timing node had one speed: `medium`, or
    `slow` in `battery_life`, `crowded_lora`, `hopping_sweep`, `pulse_jam_sweep` and the tests.
  - **Read:** the cut runs end early in some scripts (a route not yet formed), so the measurement does not
    reach every `Simulation` a script builds. Every `medium=` and `Medium(` in `sim/scenarios/` puts one medium
    on all of its `Simulation`'s links: `shared_lan` in `battery_life`, `crowded_lora`, `hopping_sweep` and
    `pulse_jam_sweep`, the single `pair` of `red_team.py:4175`, and `red_team.py:4727`, where `lora` gives every
    one of the four links the same LoRa medium or none. `anti_jam_sweep`'s 1 Mbit/s medium is `medium`, as no
    medium is. `live_mesh`, `valley_rescue`, `failover` and `ocean_survey` run under arrival timing.

  So no tick-timing node has interfaces of different speeds: design 52's choice, the challenge link and the row
  a full table drops do not move, and no published number, the red-team battery's findings included, depends
  on the change. What moves is the lowest class on the `slow` links above, from `bulk` to `normal`, which
  refuses only bulk, and nothing in `sim/` marks a frame bulk (`Simulation.stream` sends unmarked payloads; no
  DSCP is set anywhere in `sim/src` or `sim/scenarios`). PR 1 re-runs those four scripts and says in its
  description whether their output changed, which it should not.
- The sandbox's single radio has no per-link settings, so it takes none. It already agrees (§1).
- At run time a scenario reads and sets it through `ManagementPort`, which serves the same adapter
  (`libs/wayfinder-py/src/driver.rs:57`), so §3.3 is the only code that path needs.

## 4. Phasing and testing

Two PRs, either first:

1. **The simulator (§3.5).** Failing tests first: `PyLinkFeatures(tx_priority_min="control")` raises; a
   LoRa link drops a bulk-marked IPv4 frame handed in with `Simulation.host_send` under both timings (today it
   passes under tick timing); a node with a LoRa and a wired link to one neighbour sends on the wired one under
   both timings; `Link(tx_priority_min="urgent")` drops an unmarked frame and passes one marked DSCP 46; a link
   with no setting reads back its speed default with `tx_priority_min_set` false over `ManagementPort` (after
   PR 2). `libs/wayfinder-py` is the one crate outside the ML lane.
2. **The management API (§3.1 to §3.4).** Failing tests first: the adapter's existing `set_track_data`
   pattern (`adapter.rs:2447`) for a set, a reset to the default and an unknown value; the entry reports the
   speed default on a slow link with `tx_priority_min_set` false; the CLI's read-back against a response
   with `UNSPECIFIED`. It touches `wayfinder-protos`, so it waits for Ben.

## 5. Decisions

1. **How a client says "back to the default".** (a) `UNSPECIFIED` in an `optional` field, as above; (b) a
   `oneof` with a `bool tx_priority_min_default`, as `tx_keepalive_update` does for "off". (b) fits a third
   state that is not a value of the enum; here the default is a value the router computes, and (a) has the
   one meaning `UNSPECIFIED` already carries in `LinkFeaturesEntry`, "none chosen". **Recommend (a).**
2. **Whether the dashboards can set it.** `urgent` stops `ping`, DHCP, SSH and every unmarked program across
   the link (design 72 §3.2). A toggle or a cycling key, which is how the TUI and the web set the other gates
   (`LinkFeatureGate`, `bins/wayfinder-tui/src/app.rs:804`), makes that one keypress away, and the CLI names
   the value in full. **Recommend: shown on both dashboards, set from the CLI and `SetConfig` only.** A
   control can follow once someone asks for it, with a confirmation as the provider tabs have.
3. **Who builds §3.1 to §3.4.** Two facts bear on it. `wf-uazf`, on `main` and tagged `agent::ml`, already names
   the management-API half in its title and body, so Ben's merge assigned it to the ml-engineer. And none of the
   files it needs is in the routing lane either: the protos, `wayfinder-server`'s adapter, `wayfinderctl`, the
   TUI and the web dashboard belong to no agent's lane, and the router half is already built (#682). The
   options:
   - (a) the routing-engineer builds it under `wf-lizb`, whose third item names it, and `wf-uazf` narrows to §3.5;
   - (b) the ml-engineer builds both halves under `wf-uazf`, as `main` assigns it, and `wf-lizb`'s
     `tx_priority_min` item points at `wf-uazf`;
   - (c) `wf-lizb` stays untagged and Ben assigns it.

   (a) would move work Ben assigned, to a role whose lane it is not in either. (c) leaves the
   management-API half with no owner until Ben picks one. **Recommend (b).** The protos part waits for
   Ben whoever writes it. This PR leaves `wf-uazf`'s title and tag as they are, and adds to each bean which part
   of design 81 it is; `wf-lizb`'s tag is left as Ben set it.
