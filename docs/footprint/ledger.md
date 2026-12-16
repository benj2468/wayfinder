# Footprint ledger

The measured cost of each board's image, kept by the footprint-engineer
(`scripts/agents/footprint-engineer.md`). Every number names the commit it was
measured at and the command that produced it, so a later run can reproduce it
and a regression is a diff against this file.

All figures are `--release`, the build that is flashed. Flash is `.vector_table
+ .text + .rodata + .data`, statics are `.data + .bss`, both from `readelf -SW`.
Stack headroom is from `just stack-budget`.

## Boards

No baseline yet (roadmap P.1).

| Board | Commit | Flash (B) | Statics (B) | Heap reserved (B) | Deepest stack frame (% of limit) |
|---|---|---|---|---|---|

## Notes

Changes that explain a jump in the table above, intended or not, newest first.
