# libs/rylr998

REYAX RYLR998/RYLR498 LoRa module driver. `no_std`.

`RylrClient<S>` is an async AT-command interface (`set_mode`,
`set_rf_frequency`, `set_parameters`, `send_data`, `listen_for_packet` with
RSSI/SNR), plus a `LinkT` mesh-interface adapter. Treats LoRa as a shared
broadcast medium (the mesh filters on the embedded `Mac`).

## Implementing a physical radio driver

1. Implement the `LinkT` trait (`libs/wayfinder/src/link.rs`) for your device.
2. Serialize the `LinkFrame` and send via hardware; parse received bytes back
   into a `LinkFrame` plus `LinkMetrics`.
3. For an 802.15.4 radio, reuse `libs/ieee802154`'s framing rather than rolling
   your own (see `at86rf233` / `nrf-ieee802154`): `assemble_frame` +
   `fragment_count` + `build_fragment` on send, `accept_fragment` +
   `decode_frame` on receive. One PHY frame carries 114 bytes of mesh content
   (a whole mesh frame reaches 512), so `recv` must **loop** until a fragment
   completes a frame. Handle broadcast addressing appropriately for your
   medium.

The link trait is deliberately minimal and fire-and-forget: no TX-side
ACK/retry/CCA feedback in the shared trait.

## Fragmentation (`frag.rs`)

The module's AT interface caps an on-air frame at `MAX_FRAME_LEN` (180 bytes:
240 base64 chars, since payload is base64-encoded — a URL-safe alphabet,
`=`-padded, chosen so no comma/CR/LF can appear in the AT data field, same
constraint hex satisfied before it, but at a 4:3 rather than 2:1 expansion).
Real mesh frames — especially authenticated OGMs — routinely exceed that,
so `link.rs`'s `send`/`recv` split and reassemble transparently; nothing
above `LinkT` (the router, the engine) ever observes that a frame was
fragmented. `frag.rs` here is a thin adapter instantiating the shared wire
format/reassembly machinery in `libs/wayfinder-link-utils` (see that crate's
`CLAUDE.md` for the wire format, the reassembly-key genericity, and the
eviction policy) with this driver's own constants (`FRAG_PAYLOAD` = 178,
keyed by the RYLR module's 16-bit `AT+ADDRESS` — **meaning distinct
physical nodes must be configured with distinct `AT+ADDRESS` values**, since
unlike BLE this medium doesn't assign addresses itself).

One RYLR998-specific wrinkle `wayfinder-link-utils` doesn't need to know
about: base64 encoding. The frag header and frame-content slice are
concatenated *before* encoding, in one `push_base64` call — base64 packs
bits in 3-byte groups, so encoding them separately would each pad to its own
group boundary and produce bytes a single `decode_base64` call couldn't
reverse.

Two related, unrelated-looking fixes shipped alongside this:

- The AT-command line buffer (`LINE_BUF_LEN` in `lib.rs`) had to grow from 256
  to 300 bytes, since a maximal fragment's `+RCV=<addr>,<len>,<240-char
  base64>,<rssi>,<snr>` line can reach ~264 characters — a pre-existing latent
  limit that a maximal fragment now actually reaches. (A `+RCV` data field
  no longer passes through it at all: see below.)
- `expect()` (in `lib.rs`) was silently discarding an unsolicited `+RCV` line
  that arrived while it was waiting on a command's response — a pre-existing
  bug, not introduced by fragmentation, but fragmentation multiplies
  `AT+SEND`/`+OK` round trips per logical frame (once per fragment), which
  widened the window for it to actually bite. Fixed with a small
  `rx_queue`/`next_line` classifier: unsolicited `+RCV` lines seen mid-command
  are parsed and buffered (bounded, oldest-evicted) rather than dropped, so
  `listen_for_packet` still observes them afterward.

## A `+RCV` data field is read by its length

`<Data>` is whatever bytes a peer put on the air: commas, CR/LF and non-UTF-8
bytes included, since anything in range with a raw LoRa radio can transmit
them. So a `+RCV=` line stops being a line just past the comma that closes its
`<Length>`, and exactly that many bytes are taken as data before
`,<RSSI>,<SNR>`. Splitting the line on commas or newlines instead let a peer
fail the command `expect` was waiting on, raise a `LinkErrors` alarm through
`recv`, or put a forged `+OK`/`+ERR` line in the stream. A peer's packet that
does not fit `ReceivedPacket::data` (over 240 bytes, or not UTF-8) is consumed
and dropped with a `trace!`; only a header or tail the module itself wrote
badly is an error, and the rest of that line is discarded.

## Reads are cancel-safe

The embedded driver races `recv` against its OGM timer with `select` and drops
the loser, so a read can stop at any byte, and the next reader is usually the
`AT+SEND` the timer fired for. The framing state (the line so far, the
`+RCV=` data still owed) therefore lives in the client, in `RcvFramer`, never
on a read future's stack: each byte goes into the framer in the same poll that
read it, so a dropped read loses nothing and the next one resumes mid-line.
Keep it that way: an `await` between reading a byte and feeding it, or a
local that carries framing across an `await`, brings back #292 (a peer's data
read as the module's reply, and the packet lost). It rests on the stream's
`read` consuming nothing when dropped before it completes, which embassy's
`BufferedUart` does. The tests cut a read at every byte of a `+RCV=` line.

Only reads are covered. A `send_data` dropped after writing its command would
leave the module's `+OK` for the next command to take as its own; nothing
cancels a send today.

## Fuzzing (`fuzz/`)

`recv_serial` feeds the fuzzer's bytes in as the whole serial stream, module
lines and peer data alike, and drives `LinkT::recv` and `ping` over it: the
framer, `rx_queue`, base64, the fragment header and reassembly. Run it after
any change to `RcvFramer`, `decode_base64` or `recv`, and run it **with
`seeds/recv_serial/`**: a random stream almost never reaches reassembly on its
own (the target's module doc has the command).
