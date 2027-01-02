"""`check-locks.sh`: fail when any tracked `Cargo.lock` no longer matches.

Each test builds a scratch git repository whose workspaces depend only on path
crates, so cargo resolves them with no network.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT = ROOT / "scripts" / "check-locks.sh"


def write(root, path, text):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text)


def manifest(name, deps=(), workspace=False):
    lines = "".join(f'{d} = {{ path = "{p}" }}\n' for d, p in deps)
    tail = "\n[workspace]\n" if workspace else ""
    return (
        f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n\n'
        f"[dependencies]\n{lines}{tail}"
    )


def lock_and_track(root, directory):
    """Lock the workspace at `directory` and `git add` everything so far."""
    subprocess.run(
        ["cargo", "generate-lockfile", "--offline"],
        cwd=root / directory,
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)


def crate(root, name):
    """A library crate at `libs/<name>`, with a fuzz workspace depending on it."""
    write(root, f"libs/{name}/src/lib.rs", "")
    write(root, f"libs/{name}/Cargo.toml", manifest(name))
    write(root, f"libs/{name}/fuzz/src/lib.rs", "")
    write(
        root,
        f"libs/{name}/fuzz/Cargo.toml",
        manifest(f"{name}-fuzz", [(name, "..")], workspace=True),
    )
    lock_and_track(root, f"libs/{name}/fuzz")


def root_workspace(root):
    """A root package depending on `libs/alpha`, with its own lockfile."""
    write(root, "src/lib.rs", "")
    write(
        root, "Cargo.toml", manifest("top", [("alpha", "libs/alpha")], workspace=True)
    )
    lock_and_track(root, ".")


def run(root):
    return subprocess.run(
        ["bash", str(SCRIPT)], cwd=root, capture_output=True, text=True, check=False
    )


def test_passes_when_every_lockfile_is_current(tmp_path):
    crate(tmp_path, "alpha")
    crate(tmp_path, "beta")
    root_workspace(tmp_path)
    result = run(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "3 checked" in result.stdout


def test_fails_and_names_the_workspace_whose_crate_gained_a_dependency(tmp_path):
    crate(tmp_path, "alpha")
    crate(tmp_path, "beta")
    # beta now depends on alpha, which beta's fuzz lockfile has never heard of.
    write(tmp_path, "libs/beta/Cargo.toml", manifest("beta", [("alpha", "../alpha")]))
    lock = (tmp_path / "libs/beta/fuzz/Cargo.lock").read_text()
    result = run(tmp_path)
    assert result.returncode != 0
    assert "libs/beta/fuzz" in result.stdout + result.stderr
    assert "libs/alpha/fuzz" not in result.stdout
    # A check, not a fix: the stale lockfile is left as it was.
    assert (tmp_path / "libs/beta/fuzz/Cargo.lock").read_text() == lock


def test_fails_on_a_stale_root_lockfile(tmp_path):
    # The root workspace's CI commands run without `--locked`, so a stale root
    # lockfile would otherwise be rewritten on the runner and pass.
    crate(tmp_path, "alpha")
    crate(tmp_path, "beta")
    root_workspace(tmp_path)
    write(
        tmp_path,
        "Cargo.toml",
        manifest(
            "top", [("alpha", "libs/alpha"), ("beta", "libs/beta")], workspace=True
        ),
    )
    result = run(tmp_path)
    assert result.returncode != 0
    assert "stale lockfile: ./Cargo.lock" in result.stdout


def test_ignores_a_file_merely_ending_in_cargo_lock(tmp_path):
    # `nix/esp-toolchain/library-Cargo.lock` is a vendored std lock, not a
    # workspace's: there is no manifest beside it to resolve.
    crate(tmp_path, "alpha")
    write(tmp_path, "nix/library-Cargo.lock", "not a lockfile")
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    result = run(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr


def test_fails_when_there_is_no_lockfile_to_check(tmp_path):
    # Nothing matched must not read as "all current".
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    assert run(tmp_path).returncode != 0


@pytest.mark.skipif(shutil.which("rustup") is None, reason="needs rustup")
def test_resolves_a_workspace_pinned_to_a_toolchain_that_is_not_installed(tmp_path):
    # The Xtensa boards pin `channel = "esp"`, which the CI image lacks. The
    # lockfile does not depend on the toolchain, so that is no reason to fail.
    crate(tmp_path, "alpha")
    write(
        tmp_path,
        "libs/alpha/fuzz/rust-toolchain.toml",
        '[toolchain]\nchannel = "esp"\n',
    )
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    result = run(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
