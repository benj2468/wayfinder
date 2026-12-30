"""The tools the container images install are pinned, and a download that is
not the pinned file fails the build. CI builds `testenv.Dockerfile` on a PR,
but `Dockerfile` only once a commit is on `main`."""

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
DOCKERFILES = ["containers/Dockerfile", "containers/testenv.Dockerfile"]


def code(dockerfile):
    """The Dockerfile without its comment lines."""
    lines = (ROOT / dockerfile).read_text().splitlines(keepends=True)
    return "".join(line for line in lines if not line.startswith("#"))


def fetch_script(dockerfile):
    """The one RUN heredoc that downloads the tools."""
    [script] = re.findall(
        r"^RUN <<'EOF'\n(.*?)^EOF$", code(dockerfile), re.MULTILINE | re.DOTALL
    )
    return script


@pytest.mark.parametrize("dockerfile", DOCKERFILES)
def test_nothing_is_downloaded_outside_the_checked_script(dockerfile):
    """`ADD` checks a hash but gives up on the first 503, and binstall checks
    no hash of most tools."""
    rest = code(dockerfile).replace(fetch_script(dockerfile), "")
    assert not re.findall(r"https?://|binstall|curl -", rest)


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
@pytest.mark.parametrize("dockerfile", DOCKERFILES)
def test_a_download_with_the_wrong_hash_stops_the_build(dockerfile, arch, tmp_path):
    curl = tmp_path / "curl"
    curl.write_text(
        '#!/bin/sh\necho "$@" >> "$CURL_LOG"\n'
        'while [ "$1" != -o ]; do shift; done\necho tampered > "$2"\n'
    )
    curl.chmod(0o755)
    # Stands in for the real one, which would unpack into this machine.
    tar = tmp_path / "tar"
    tar.write_text('#!/bin/sh\necho "unpacked an unchecked file"\n')
    tar.chmod(0o755)
    log = tmp_path / "curl.log"
    run = subprocess.run(
        ["sh"],
        input=fetch_script(dockerfile),
        env=os.environ
        | {
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "BUILDARCH": arch,
            "CURL_LOG": str(log),
            "TMPDIR": str(tmp_path),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode != 0
    assert "FAILED" in run.stdout, "the hash check is what failed"
    assert "unpacked" not in run.stdout
    [call] = log.read_text().splitlines()
    assert "--retry" in call


@pytest.mark.parametrize("dockerfile", DOCKERFILES)
def test_the_wasm_bindgen_cli_matches_the_crate(dockerfile):
    """It refuses to run on a mismatch, which in `Dockerfile` would first show
    as a failed deploy."""
    [crate] = re.findall(
        r'name = "wasm-bindgen"\nversion = "(.*)"', (ROOT / "Cargo.lock").read_text()
    )
    [cli] = re.findall(r"/wasm-bindgen-([\d.]+)-", fetch_script(dockerfile))
    assert cli == crate
