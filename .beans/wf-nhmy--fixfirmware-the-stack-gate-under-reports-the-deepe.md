---
# wf-nhmy
title: 'fix(firmware): the stack gate under-reports the deepest chain when functions are mutually recursive'
status: completed
type: bug
priority: normal
tags:
    - area::embedded
    - type::test-ci
    - effort::S
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:26:43Z
---

Found by the 2026-12-23 repo audit and **reproduced** at 166b7d30 by running the function.

**Where.** `scripts/stack-budget.py:712`, `deepest_chain`.

A result cut short by the cycle guard is memoised, then reused on paths where the cycle is not active.

**Case.** `poll(100)->{b,z}`, `b(100)->{a,big}`, `a(3000)->{b}`, `big(20000)`, `z(10)->{a}` gives 20,200. The real chain, poll-z-a-b-big, is 23,210. Whether any current image has such a cycle is unknown.

**Smallest fix.** Don't memoise a result computed while a callee was cut off. Add the graph above as a test.

**Reproduced** by `test_chain_through_mutual_recursion_is_not_cut_short` in `scripts/tests/test_stack_budget.py`.

## Summary of Changes

`deepest_chain` memoises a function's cost together with which functions of its own recursion cycle are already on the path, which is all the cost depends on. The STM32F411 and ESP32-C6 images have cycles of two and three functions, and their chains are unchanged (19,580 and 25,776 bytes).
