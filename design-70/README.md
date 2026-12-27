Throwaway test behind design 70, not for merging. `run.sh` boots Ubuntu's 6.8 kernel in
QEMU (its `init` loads WireGuard and mounts the host read-only), and `test.sh` runs three
network namespaces on one bridge. `results.txt` is the output of one run.

## Real nodes

`nodes/` holds the runs with three `wayfinder-tap` nodes (a, relay r, b): `*.sh` is the guest's `test.sh`, `*.txt` its output, `*.yml` the node configs. Make the keys with `wayfinder-ctl cert init-ca/keygen/issue` into `n/` of the shared folder. In `clock.sh` the relay needs a certificate issued earlier: one it signs for itself at start is not yet valid once the clock goes back. B must send first, or A holds no timestamp to refuse it by.

## One interface

`one-interface/` is the trial inside `wayfinder-tap`: `trial.patch`, then `cargo update -p chacha20 --precise 0.10.2`. With 0.10.1 it dies on an x86 CPU without SSE4.1 (`_mm_extract_epi32` in the crate's SSE2 random number path, fixed in 0.10.2). `library-check/` is two `gotatun-noise` tunnels in one process: put `main.rs` in `src/`, build, and run it under `qemu-x86_64 -cpu qemu64` and `qemu-aarch64 -cpu cortex-a53`.

Repeated with `gotatun-noise` on 2026-12-27: after traffic stopped, 32 s with no sealed frame once the session was quiet (3 in the 32 s straight after traffic). Revoking B: A removed it 1.0 s after the command, and pings then got no answer.
