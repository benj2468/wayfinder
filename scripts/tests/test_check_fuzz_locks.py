"""`check-fuzz-locks.sh`: fail when a `libs/*/fuzz` lockfile no longer matches.

Each test builds a scratch repository whose fuzz workspaces depend only on
path crates, so cargo resolves them with no network.
"""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT = ROOT / "scripts" / "check-fuzz-locks.sh"


def write(root, path, text):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text)


def crate(root, name, deps=()):
    """A library crate at `libs/<name>`, with a fuzz workspace depending on it."""
    write(root, f"libs/{name}/src/lib.rs", "")
    lines = "".join(f'{d} = {{ path = "../{d}" }}\n' for d in deps)
    write(
        root,
        f"libs/{name}/Cargo.toml",
        f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n{lines}',
    )
    write(root, f"libs/{name}/fuzz/src/lib.rs", "")
    write(
        root,
        f"libs/{name}/fuzz/Cargo.toml",
        f'[package]\nname = "{name}-fuzz"\nversion = "0.0.0"\nedition = "2021"\n\n'
        f'[dependencies]\n{name} = {{ path = ".." }}\n\n[workspace]\n',
    )
    subprocess.run(
        ["cargo", "generate-lockfile", "--offline"],
        cwd=root / f"libs/{name}/fuzz",
        check=True,
        capture_output=True,
    )


def run(root):
    return subprocess.run(
        ["bash", str(SCRIPT)], cwd=root, capture_output=True, text=True, check=False
    )


def test_passes_when_every_lockfile_is_current(tmp_path):
    crate(tmp_path, "alpha")
    crate(tmp_path, "beta")
    result = run(tmp_path)
    assert result.returncode == 0, result.stderr


def test_fails_and_names_the_workspace_whose_crate_gained_a_dependency(tmp_path):
    crate(tmp_path, "alpha")
    crate(tmp_path, "beta")
    # beta now depends on alpha, which beta's fuzz lockfile has never heard of.
    write(
        tmp_path,
        "libs/beta/Cargo.toml",
        '[package]\nname = "beta"\nversion = "0.1.0"\nedition = "2021"\n\n'
        '[dependencies]\nalpha = { path = "../alpha" }\n',
    )
    lock = (tmp_path / "libs/beta/fuzz/Cargo.lock").read_text()
    result = run(tmp_path)
    assert result.returncode != 0
    assert "libs/beta/fuzz" in result.stdout + result.stderr
    assert "libs/alpha/fuzz" not in result.stdout
    # A check, not a fix: the stale lockfile is left as it was.
    assert (tmp_path / "libs/beta/fuzz/Cargo.lock").read_text() == lock


def test_fails_when_there_is_no_fuzz_workspace_to_check(tmp_path):
    # A glob that matches nothing must not read as "all current".
    assert run(tmp_path).returncode != 0
