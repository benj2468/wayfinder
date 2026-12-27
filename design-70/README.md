Throwaway test behind design 70, not for merging. `run.sh` boots Ubuntu's 6.8 kernel in
QEMU (its `init` loads WireGuard and mounts the host read-only), and `test.sh` runs three
network namespaces on one bridge. `results.txt` is the output of one run.

## Real nodes

`nodes/` holds the runs with three `wayfinder-tap` nodes (a, relay r, b): `*.sh` is the guest's `test.sh`, `*.txt` its output, `*.yml` the node configs. Make the keys with `wayfinder-ctl cert init-ca/keygen/issue` into `n/` of the shared folder. In `clock.sh` the relay needs a certificate issued earlier: one it signs for itself at start is not yet valid once the clock goes back. B must send first, or A holds no timestamp to refuse it by.
