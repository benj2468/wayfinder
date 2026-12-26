Throwaway test behind design 70, not for merging. `run.sh` boots Ubuntu's 6.8 kernel in
QEMU (its `init` loads WireGuard and mounts the host read-only), and `test.sh` runs three
network namespaces on one bridge. `results.txt` is the output of one run.
