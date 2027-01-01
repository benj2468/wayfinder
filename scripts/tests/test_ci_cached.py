"""`ci-cached.sh`'s skip, and the outputs a skipped step must still produce.

A step CI skips because its inputs already passed produces nothing. That was
fine while every step was only a pass/fail gate. Since `build-stack-budget`
also measures each board's footprint, a skipped board would be missing from
the report and, through `footprint.py check`, fail as "not measured".
`--keep` saves the named output beside the pass marker and restores it on a
skip.

The input hash is replaced with a stub that prints a fixed value, so the
tests exercise the cache, not the hash (`test_ci_input_hash.py` covers that).
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "ci-cached.sh"


@pytest.fixture
def env(tmp_path):
    bin_dir = tmp_path / "scripts"
    bin_dir.mkdir()
    shutil.copy(SCRIPT, bin_dir / "ci-cached.sh")
    (bin_dir / "ci-input-hash.py").write_text("print('fixedhash')\n")
    work = tmp_path / "work"
    work.mkdir()
    return {
        "script": bin_dir / "ci-cached.sh",
        "work": work,
        "env": {
            "CI_PASS_DIR": str(tmp_path / "passed"),
            "CI_JOB_NAME": "job",
            "PATH": os.environ["PATH"],
        },
    }


def run(env, *args):
    return subprocess.run(
        ["bash", str(env["script"]), *args],
        cwd=env["work"],
        env=env["env"],
        capture_output=True,
        text=True,
        check=False,
    )


def producing(text):
    """A command that counts its runs and writes `text` to out/board.json."""
    return [
        "--",
        "sh",
        "-c",
        f"echo run >> runs && mkdir -p out && echo {text} > out/board.json",
    ]


def runs(env):
    return (env["work"] / "runs").read_text().count("run")


def test_second_run_with_same_inputs_is_skipped(env):
    assert run(env, "step", *producing("a")).returncode == 0
    assert run(env, "step", *producing("a")).returncode == 0
    assert runs(env) == 1


def test_kept_output_is_restored_on_a_skip(env):
    run(env, "step", "--keep", "out/board.json", *producing("measured"))
    shutil.rmtree(env["work"] / "out")
    result = run(env, "step", "--keep", "out/board.json", *producing("again"))
    assert result.returncode == 0
    assert runs(env) == 1
    assert (env["work"] / "out/board.json").read_text().strip() == "measured"


def test_marker_without_its_kept_output_runs_again(env):
    """A marker written before `--keep` existed has nothing to restore, so the
    step must run rather than skip and leave the output missing."""
    run(env, "step", *producing("old"))
    shutil.rmtree(env["work"] / "out")
    run(env, "step", "--keep", "out/board.json", *producing("new"))
    assert runs(env) == 2
    assert (env["work"] / "out/board.json").read_text().strip() == "new"


def test_failure_is_not_cached(env):
    failing = ["--", "sh", "-c", "echo run >> runs; exit 3"]
    assert run(env, "step", *failing).returncode == 3
    assert run(env, "step", *failing).returncode == 3
    assert runs(env) == 2


def test_a_step_told_to_always_run_runs_and_still_marks_its_pass(env):
    """`test-rust` on `main` makes the coverage report every run, and its pass
    is the marker a PR with the same inputs skips on (wf-pbnl)."""
    env["env"]["CI_CACHED_ALWAYS"] = "true"
    for _ in range(2):
        assert run(env, "step", *producing("a")).returncode == 0
    assert runs(env) == 2
    env["env"]["CI_CACHED_ALWAYS"] = "false"
    assert run(env, "step", *producing("a")).returncode == 0
    assert runs(env) == 2
