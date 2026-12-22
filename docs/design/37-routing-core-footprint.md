# Design: where the routing core's footprint goes, and the levers left

**Status:** Accepted (merged in #199; accepted with §8's recommendations under
the merged-design rule of #419). §5.1 landed in #203; §5.2 for `libs/batman`
landed in #424, and §5.3 for `libs/wayfinder` in #426. The driver core's
§5.3 PR is its lane owner's. Answers #72 (roadmap R.3) with measurements.

**Scope:** the RAM and flash that `libs/batman`, `libs/wayfinder` and the
driver core cost on the tightest board, `bins/wayfinder-wl55jc`, and which
levers would reduce it. The levers in §5 touch `libs/batman` and
`libs/wayfinder` (routing lane). §6's lever is a board `Cargo.toml` line plus a
change to a root `CLAUDE.md` rule, so it is Ben's and the firmware-engineer's.
No wire change, no routing-semantics change, no change to the capacity-profile
mechanism (`define_profile!`), which #72 fixes as the agreed shape.

## 1. Motivation

#72 asked what the routing core's size buys before anything is given up, and
set four questions: where the resident ~19.6 KB goes, whether
`max_frame_len: 512` has slack, what monomorphisation costs, and whether any of
the resident set is only needed transiently. #75 (a full node, management port
included, on the WL55's 256 KB / 64 KB) depends on the answer. Design 28 put
the management port's flash gap at 28.8 KiB.

The short answer: **on this board, flash is the constraint, not RAM, and most
of the routing core's flash is its `trace!` logging, not its logic or its
tables.** With `trace!` compiled out, the image is 60.9 KB (26.5%) smaller.
`batman`'s own code drops from 18.9 KB to 5.7 KB. And the relay can never
emit a `trace!` record: its runtime filter is fixed at `info` (§4.3).

## 2. How it was measured

Everything below is `origin/main` at `f3df8dc0`, built by `just build-wl55jc`
(`--release`, `opt-level = "z"`, fat LTO, profile `wl55jc`: 16 originators,
1 interface, 8 neighbour keys, `max_frame_len` 512).

- Section totals: `readelf -SW`. Flash is `.vector_table + .text + .rodata +
  .data`, RAM statics are `.data + .bss`.
- Per symbol and per crate: `nm -S -C`, grouped by the first path segment of
  the demangled name. LTO inlines across crates, so a symbol is charged to the
  crate whose function survived. `Driver::run_once` holds most of the driver
  core, for example.
- Per field: `RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Zprint-type-sizes"` with a separate
  `CARGO_TARGET_DIR`. The bin fails to link that way, because `RUSTFLAGS`
  replaces the board's linker arguments, but the type sizes are printed before
  linking.
- Logging's share: the same build with `tracing`'s `max_level_off`,
  `max_level_debug` and `max_level_info` features added to the board's
  `Cargo.toml`. **This was for measurement only, and was reverted.** The root
  `CLAUDE.md` forbids those features, and §6 is about whether to change that.
- §5's numbers come from two throwaway edits to `libs/batman/src/engine.rs`,
  measured on the same image and then reverted.

## 3. The image today

| | bytes | of the part |
|---|---|---|
| flash (`FLASH` is 252 KiB = 258,048 B) | 229,616 | 89.0% (28,432 B left) |
| `.text` / `.rodata` / `.data` | 170,012 / 55,368 / 3,924 | |
| RAM statics (`.data + .bss`) | 29,416 | 44.9% |
| stack (`_stack_start − _stack_end`) | 36,112 | the rest of the 64 KiB |

The `justfile`'s note on `stack-budget-wl55jc` puts the deepest chain near
17.5 KB, so RAM has about half its stack to spare. Flash has 11%.

## 4. Findings

### 4.1 RAM: where the resident set goes

`__embassy_main::POOL`, `main`'s task future, is now **17,776 B** (#72
measured 19,608 B in September). It holds the `Driver` (16,376 B), and the
`Driver` holds the router:

| `Driver` field | bytes |
|---|---|
| `router: CentralRouter<16, 1, 8, 4, 16, 12, 16, 8, 4, 2, 2>` | 12,568 |
| `links` (the `ChannelLink`, mostly its `Reassembler<u16, 4, 250, 512>` of 2,132 B) | 2,660 |
| `stage: StageSink<1, 512>` | 536 |
| `tx_buffer` | 512 |
| other | 160 |

| `CentralRouter` field | bytes | lane |
|---|---|---|
| `auth: Option<OgmAuth<8, 4, 2, 2>>` | 6,056 | security |
| — `neighbors`: 8 × `NeighborKeys` (360 B each) | 2,888 | security |
| — `in_progress` (`MAX_IN_PROGRESS_PROOF` = 16, not scaled by profile) | 648 | security |
| — `revocations` (`RevocationList<4>`) | 380 | security |
| — `recv_counters` | 328 | security |
| — `keypair` / `sign_scratch` | 256 / 256 | security |
| — `cert_req_rate` / `renew_req_rate` | 200 / 200 | security |
| — the rest (own cert, pending renewal, in-flight requests, counters) | 900 | security |
| `batman: BatmanEngine<16, 1, 8, 4>` | 4,880 | routing |
| — `originator_table`: 16 × `OriginatorRecord` (124 B, 84 of them `paths`) | 2,180 | routing |
| — `broadcast_seqno` | 516 | routing |
| — `evicted_seqnos` (`EVICTED_SEQNO_MEMORY` = 16, not scaled) | 460 | routing |
| — `symmetry` | 404 | routing |
| — `keepalive` / `proven` / `challenged`, 324 B each | 972 | routing |
| — timers, mcast, counters | 348 | routing |
| `ident_table` | 588 | routing |
| `ping: PingSession` | 376 | routing |
| `link_quality` | 260 | routing |
| the rest (rates, link features, self-revocation, counters) | 408 | routing |

Per table slot at one interface, an originator costs about **330 B** across
the engine and the router: 136 in `originator_table`, 32 in
`broadcast_seqno`, 60 in the three neighbour maps, 25 in `symmetry`, 37 in
`ident_table`, 16 in `link_quality`, and a share of the fixed tables. A
neighbour key costs about **400 B**: 361 in `neighbors` and 41 in
`recv_counters`. Those two figures are what a profile change spends.

Tracing also costs RAM: every callsite has a 12-byte `DefaultCallsite` in
`.data`. There are 232 of them, so **2,784 B**, of which the routing and
driver crates own 194. That is the "`.data` 3,924 B" above, and its flash
initialiser too.

### 4.2 Flash: where the code goes

Code (`.text`) charged per crate, and the same crate with `trace!` compiled
out:

| crate | `.text` | with `max_level_debug` |
|---|---|---|
| `wayfinder_embedded_driver` (holds the inlined driver core and router calls) | 24,352 | 16,298 |
| `wayfinder` | 22,248 | 22,802 (inlining moved) |
| `batman` | 18,914 | 5,740 |

Tracing callsite metadata (`__CALLSITE::META`, 64 B each in `.rodata`) adds
7,488 B for `wayfinder`, 2,496 for `batman` and 1,920 for the driver core.
That does not count the message and field-name strings, which `nm` cannot
attribute.

The largest functions are `Driver::run_once` (22,356 B),
`CentralRouter::handle_batman_frame` (14,008 B) and `BatmanEngine::handle_rx`
(10,024 B). `batman`'s `Debug` impls for its wire structs add 2,996 B, and they
are reached only from `trace!(?ogm …)`-style fields.

### 4.3 Logging's share of the whole image

| build | flash | Δ flash | RAM statics | Δ RAM |
|---|---|---|---|---|
| today | 229,616 | | 29,416 | |
| `max_level_debug` (no `trace!`) | 168,696 | **−60,920** | 27,364 | −2,052 |
| `max_level_info` (no `trace!`/`debug!`) | 162,364 | −67,252 | 27,136 | −2,280 |
| `max_level_off` | 135,776 | −93,840 | 26,596 | −2,820 |

171 of the image's 232 callsites are `trace!`. 158 of those are in the routing
and driver crates (`wayfinder` 92, `batman` 33, driver core 30, embedded
driver 3). So **about 56 KB of the 61 KB is the routing path's per-frame
logging**, on average 356 B per `trace!` callsite.

On this image those bytes do nothing. In a release build
`wayfinder_log::filter::DEFAULT_LEVEL` is `Info`
(`libs/wayfinder-log/src/filter.rs:391`), and the relay has no management port
and so no `SetLogLevel`. Nothing in `bins/wayfinder-wl55jc/src` changes the
filter. Every `trace!` and `debug!` callsite is compiled, checked at run time
and never passes.

### 4.4 #72's four questions

1. **Where the resident set goes:** §4.1. Auth is the largest single part
   (6.1 KB of the 12.6 KB router). Half of that is neighbour certificates.
2. **`max_frame_len: 512`:** the router holds no frame-sized buffer. The 512
   B are paid by the driver (`tx_buffer` + `stage`, 1,048 B) and the link's
   reassembler (4 × 532 B). The bound must still hold a full-certificate
   authenticated OGM (about 260 B, of which the certificate is 156) from a
   peer that does not use lazy certificate distribution. 512 has slack, but
   even halving it would save about 1.5 KB of RAM, which is not this board's
   constraint. **Not a lever now.**
3. **Monomorphisation:** one instance each. The image has only
   `CentralRouter<16, 1, 8, 4, 16, 12, 16, 8, 4, 2, 2>`,
   `BatmanEngine<16, 1, 8, 4>` and `OgmAuth<8, 4, 2, 2>`.
   `BatmanEngine<128, 8, 64, 16>` shows in `-Zprint-type-sizes` (from
   `batman`'s defaults) but has no symbol in the image. Splitting
   `handle_frame_with_metrics` further would move code, not remove it. #183
   already split it, and LTO inlined the pieces back: `authenticate_inbound`,
   `forward_to`, `deliver_and_reflood` and the rest have no symbol of their
   own in the image, only `handle_batman_frame` does.
   The logic is small. Its logging is what is large.
4. **Transient state held resident:** `sign_scratch` (256 B, security lane)
   and `PingSession` (376 B, of which `probes` is 268) are used only while
   signing or pinging. Together that is 632 B, so not worth an ownership change
   on its own.

## 5. Routing-lane levers (no rule change)

These keep every record that is emitted today emittable at run time. They make
each callsite cheaper, or need fewer of them.

**5.1 No whole-struct `Debug` in a per-frame `trace!`. Measured: −3,180 B
flash for three lines.** Change `trace!(?ogm, "rx OGM")`, `trace!(?bcast, "rx
broadcast")` and `trace!(unicast = ?unicast_hdr, "rx unicast")` to log the
fields a reader uses (`orig`, `seqno`, `dest`), so the packet `Debug` impls
drop out of the image. This also follows the logging rule more closely, which
asks for metadata as fields, not the struct.

**5.2 One cold callsite per module for field-free drops. Measured: −1,604 B
flash and −60 B RAM, for seven sites in `engine.rs`.** Route the seven
`trace!("drop: malformed …")` sites through

```rust
#[cold]
#[inline(never)]
fn trace_drop(reason: &'static str) {
    trace!(reason, "drop");
}
```

The callsite stays in `batman::engine`, so a `batman::engine=trace` filter
still selects it. What is lost is the per-site line number and a distinct
message per reason, which is why §8 asks Ben. The root `CLAUDE.md` says drops
use a `"drop: <reason>"` message. This puts the reason in a field instead.

**5.3 Apply 5.1 and 5.2 across the routing crates, in one PR per crate.**
`wayfinder` has 92 `trace!` callsites and 24 `"drop:"` lines, and the driver
core has 30 and 9. §5.1 and §5.2 save about 270–1,060 B per callsite they
touch. A fair estimate, not a measurement, for applying them across `batman`,
`wayfinder` and the driver core is **8–15 KB of flash**. Each PR quotes the
WL55 image before and after, and runs `just bench-alloc`. It also quotes
`just bench-against main` for the receive path (#82 may block that, as it did
for #191). The upper bound for this lane is §4.3's 56 KB, which only
compiling the records out reaches.

**5.4 RAM, recorded but not proposed.** RAM is not this board's constraint
(§3), so these wait until it is:

- Fold `keepalive`, `proven` and `challenged` (three `Mac`-keyed maps of
  neighbours) into one map of a struct. That saves two copies of each key and
  its index, about 25 B per originator slot, or 400 B at 16.
- Scale `EVICTED_SEQNO_MEMORY` with `ORIGINATORS` (460 B here, fixed today).
- Out of lane, for the security-engineer: `NeighborKeys` keeps the parsed
  `cert` (96 B) next to `raw_cert` (156 B). That is 2,016 B at 8 keys, 16 KB
  at `default`'s 64 and 258 KB at `host`'s 1,024. `MAX_IN_PROGRESS_PROOF` (16)
  does not follow `NEIGHBOR_KEYS` (8), at 648 B.

## 6. The large lever: a static ceiling where nothing can raise the filter

The root `CLAUDE.md` forbids every `max_level_*` feature, because a compiled-out
record cannot be brought back by `SetLogLevel`. That reasoning assumes the
image has a `SetLogLevel`. The WL55 relay does not. Its effective level is
`info` for its whole life, so `release_max_level_info` would remove only code
that can never run there:

- **−67,252 B flash (29% of the image) and −2,280 B RAM**, with no record lost
  that the relay can emit today;
- feature unification cannot spread it, because `bins/wayfinder-wl55jc` is its
  own workspace. A `release_` feature also leaves debug builds untouched, and
  debug builds are what a probe session uses;
- **it alone exceeds design 28's 28.8 KiB gap.** Once #75 gives this board a
  management port, the ceiling becomes a real trade: `release_max_level_debug`
  still saves 60.9 KB, but `SetLogLevel trace` could no longer deliver. That is
  honest only if the node says so, by answering `SetLogLevel` with the level it
  can actually reach (`tracing::level_filters::STATIC_MAX_LEVEL`) rather than
  accepting `trace` silently. That reply is `wayfinder-log` and
  `wayfinder-server` work, outside this lane.

Doing this is a one-line board `Cargo.toml` change (firmware lane) plus an
exception in the root `CLAUDE.md` rule (Ben's).

## 7. Alternatives considered

- **Shrinking tables first** (#72's framing). Every RAM lever in §5.4 together
  is under 3 KB, on a board whose RAM is half free. Flash is what blocks #75.
- **`defmt` instead of `tracing`.** It moves strings off-chip, so it would
  save more than §5. But it is a second logging facade, it cannot feed the
  `GetLogs` ring in the format the host reads, and the WL55 already links a
  no-op `defmt` logger only to satisfy `lora-phy`. Rejected for the same
  reasons `wayfinder-log` exists.
- **Outlining `handle_batman_frame` / `handle_rx`.** This moves code without
  removing it (§4.4.3, and design 28 §5.3 reached the same conclusion for
  `run_once_with_mgmt`).
- **Dropping `opt-level = "z"` for `"s"`.** That is the wrong direction for
  flash.

## 8. Decisions requested

1. **The drop-message convention (§5.2).** Allow a module's field-free drops to
   go through one cold helper that carries the reason as a `reason` field with
   the message `"drop"`, in place of a distinct `"drop: <reason>"` message per
   site. **Recommendation: yes.** It is what makes §5.3 worth doing. A drop is
   still a `trace!` in the same module, and still greppable on `drop`.
   If Ben says no, §5.3 shrinks to the §5.1 part (5.1 needs no decision).
2. **A static ceiling on images that cannot change their filter (§6).**
   Options:
   - **A.** An exception to the root rule: a board image with no runtime log
     control may set `release_max_level_<its runtime default>`. Today that is
     the WL55 relay, at `info`.
   - **B.** A as well as, for #75, a `debug` ceiling on the WL55 management
     image, with `SetLogLevel` reporting the reachable level.
   - **C.** Keep the rule as it is, and rely on §5.3 alone.

   **Recommendation: A now, and decide B with #75.** A loses nothing, and it
   frees more flash than the management port needs. B is a real
   observability cost, and #75's own design should weigh it.

The routing lane's next PRs are §5.1 + §5.2 for `batman` (the measured spike,
made real), then `wayfinder`, then the driver core (its lane owner, with Ben's
sign-off, as `rules.md` says for out-of-lane files). Each PR states its
measured delta. §6 is not routing-lane work.

### Decisions recorded

1. **§8.1: yes.** A module's field-free drops go through one cold
   `trace_drop(reason)` helper, logging `trace!(reason, "drop")` in the same
   module. The root `CLAUDE.md` logging rule says so. First applied to
   `libs/batman/src/engine.rs`: seven sites, measured on the WL55 relay at
   **−1,088 B flash and −60 B statics** (219,012 → 217,924 B;
   `scripts/footprint.py`, local build, so compare only with itself). That is
   less than the spike's −1,604 B, which measured a larger image before §5.1
   landed. One of the seven (`malformed keepalive`) cannot be reached through
   `handle_rx`, whose version check already reads the keep-alive's whole
   two-byte header; it keeps the helper rather than a dead `trace!`.
   **§5.3 for `libs/wayfinder` (#426):** fourteen field-free drops in
   `lib.rs` go through the crate's own `trace_drop`, measured on the WL55
   relay at **−2,528 B flash and −120 B statics** (219,048 → 216,520 B, same
   local-build caveat). The nine drops that carry fields keep their own
   `trace!`, and `auth/` (security lane) is untouched. §5.1 needed no change
   in this crate: its remaining `?` fields are `Mac`s, not packet structs.
   Together with `batman`, the two routing crates have saved 3,616 B of the
   8–15 KB §5.3 estimated. The rest of that estimate sits in the driver core,
   which is not this lane's.
2. **§8.2: A**, under the same rule. It is a board `Cargo.toml` line and a
   root-rule exception, the firmware-engineer's and Ben's, not this lane's.

## 9. File map

- `libs/batman/src/engine.rs`: the `trace!` sites of §5.1 (lines 1442, 1983
  and 2104 at `f3df8dc0`) and the seven field-free drops of §5.2 (319, 1439,
  1910, 1980, 2101, 2171, 2408).
- `libs/wayfinder/src/`: 92 `trace!` callsites in the image, 24 `"drop:"`
  lines (`grep -rn 'trace!(' libs/wayfinder/src`).
- `libs/wayfinder-driver-core/src/`: 30 callsites, 9 drops (not routing lane).
- `bins/wayfinder-wl55jc/Cargo.toml:75`: the `tracing` dependency §6 would
  give a `release_max_level_info` feature.
- `libs/wayfinder-log/src/filter.rs:391`: `DEFAULT_LEVEL`, the runtime level
  §6's ceiling must equal.
- Root `CLAUDE.md`, "Logging": the rule §8.1 and §8.2 amend.
