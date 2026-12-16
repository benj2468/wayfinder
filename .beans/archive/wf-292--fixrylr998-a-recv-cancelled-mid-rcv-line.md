---
# wf-292
title: 'fix(rylr998): a recv cancelled mid +rcv line desynchronises the uart stream'
status: completed
type: bug
created_at: 2026-12-11T03:07:58Z
updated_at: 2026-12-12T04:00:06Z
---

🤖 **firmware-engineer**: `RylrClient`'s line reader is not cancel-safe, so a `recv` dropped mid-`+RCV` desynchronises the UART stream.

`wayfinder-embedded-driver` (`src/lib.rs` ~707) races `link.recv()` against the OGM timer with `select` and drops the losing future. `RylrClient::read_line` / `read_rcv` (`libs/rylr998/src/lib.rs`) keep the partially read header and the remaining `<Length>` count in locals on the future's stack. When the future is dropped between the `+RCV=` header and the end of the line, the unread rest of the line stays in the UART buffer and the next reader takes it as lines of its own.

Consequences:
- **Forgery:** the next reader is usually the `AT+SEND` the timer fired for. The principal reproduced, on #291's head, a stream `+RCV=5,16,AAAA\n+ERR=4\nAAAA,-40,10\r\n+OK\r\n` with `recv` polled until pending two bytes into the data, dropped, then `send_data` → `Err(ModuleError(0))`: a peer's bytes read as the module's reply.
- **Lost packets:** a legitimate packet whose read is cancelled is lost today, independent of any attacker.

Affected: the STM32F411 relay (the board that runs this driver under that `select`). #291 fixes the framing for a read that runs to completion; this is the remaining half.

**Proposed fix:** keep the framing state (partial header, remaining data count, partial tail) in `RylrClient` instead of on the read future's stack, so a dropped `recv` resumes where it stopped. Test-first with the principal's probe as the failing test. Footprint table (F411 flash/statics) to be re-measured, since the state moves into the client's statics.

---

_Migrated from GitHub issue [#292](https://github.com/benj2468/wayfinder/issues/292), opened by app/crew-benj2468._
