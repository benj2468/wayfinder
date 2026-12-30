"""What every sweep does the same way: run many independent simulations and
collect what each measured.

- `run_over` is a population sweep: one experiment over many seeds, spread
  over processes. `arguments` gives its script the command line they share.
- `run_sweep` is a parameter sweep: one topology-building function across
  several parameter values, collecting each run's `Recorder` — e.g. "how does
  the failover distance change as a radio's transmit power varies?"

The mechanism lives here; which parameter to vary, what to measure and how to
plot the comparison stay scenario-specific. A seed draws its own OGM schedule
without the sweep doing anything (`Simulation`'s `mac_seed`).
"""

from __future__ import annotations

import argparse
import dataclasses
import itertools
import os
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Generic, TypeVar

from .recorder import Recorder
from .scenario import Simulation

T = TypeVar("T")
R = TypeVar("R")


@dataclasses.dataclass(frozen=True)
class SweepResult(Generic[T]):
    """One `build(param)` run's outcome."""

    param: T
    recorder: Recorder


def run_sweep(
    build: Callable[[T], Simulation],
    values: Sequence[T],
    *,
    until_s: float,
    sample_interval_ms: int = 50,
) -> list[SweepResult[T]]:
    """Build and run a fresh `Simulation` from `build(value)` for each of
    `values` — a fresh one per value, never reused, so runs can't leak state
    into each other — returning one `SweepResult` per run in the same order."""
    return [
        SweepResult(
            param=value,
            recorder=build(value).run(
                until_s=until_s, sample_interval_ms=sample_interval_ms
            ),
        )
        for value in values
    ]


def run_over(
    run: Callable[[T], Sequence[R] | None], items: Iterable[T], *, jobs: int = 1
) -> tuple[list[R], list[T]]:
    """`run(item)` for each of `items`, usually seeds, over `jobs` processes.
    Returns every run's results in one list, in the order of `items`, and the
    items `run` returned `None` for: those it had nothing to measure on.
    Neither depends on `jobs`.

    With more than one job, `run`, the items and the results cross processes,
    so they must pickle: `run` is a module-level function, or a
    `functools.partial` of one."""
    todo = list(items)
    if jobs > 1 and len(todo) > 1:
        with ProcessPoolExecutor(min(jobs, len(todo))) as pool:
            each = list(pool.map(run, todo))
    else:
        each = [run(item) for item in todo]
    results = list(itertools.chain.from_iterable(r for r in each if r is not None))
    return results, [item for item, r in zip(todo, each) if r is None]


def median_by(runs: Sequence[R], key: Callable[[R], float]) -> R:
    """The run with the median `key`: a real run rather than an average of
    runs, so its other figures still belong together. Of an even number, the
    better of the middle two."""
    return sorted(runs, key=key)[len(runs) // 2]


def arguments(
    doc: str | None, *, seeds: int, export: bool = True, mac_offset: bool = True
) -> argparse.ArgumentParser:
    """The command line of a sweep script, described by the first line of its
    docstring `doc`: `--seeds` (default `seeds`), `--jobs`, `--mac-offset`
    unless the script cannot move the schedule on its own, and `--export`
    unless the sweep has no results page. A script adds its own arguments to
    the parser returned."""
    parser = argparse.ArgumentParser(description=doc and doc.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=seeds, help="how many to run")
    if mac_offset:
        parser.add_argument(
            "--mac-offset",
            type=int,
            default=0,
            help="draw every seed's OGM schedule from seed + this, with the rest unchanged",
        )
    parser.add_argument(
        "--jobs",
        type=int,
        default=os.cpu_count() or 1,
        help="processes to run on (default: one per core); the results do not change",
    )
    if export:
        parser.add_argument(
            "--export", type=Path, help="write showcase JSON into this directory"
        )
    return parser
