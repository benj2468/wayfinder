"""`wayfinder-ca.sh`, against stand-ins for `tofu`, `ssh` and the CA's own tools.

The stand-in `ssh` runs the remote command in a local shell, so the script's
quoting and the remote script's exit status are the real ones.
"""

import os
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "wayfinder-ca.sh"

# Drop the options and the `root@host`, and run what is left.
SSH = """#!/usr/bin/env bash
while [[ "$1" == -* ]]; do [[ "$1" == -o ]] && shift; shift; done
shift
exec bash -c "$*"
"""


def run_secrets(tmp_path, systemctl):
    """Run `wayfinder-ca.sh secrets` on a CA whose `systemctl` is `systemctl`."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    tools = {
        "ssh": SSH,
        "tofu": "#!/bin/sh\necho 192.0.2.1\n",
        "systemctl": f"#!/bin/sh\n{systemctl}\n",
        **dict.fromkeys(["scp", "install", "chown", "chmod"], "#!/bin/sh\n"),
    }
    for name, text in tools.items():
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    for name in ("root.seed", "identity.seed"):
        (secrets / name).write_bytes(bytes(32))
    return subprocess.run(
        ["bash", str(SCRIPT), "secrets"],
        env={
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "CA_SECRETS_DIR": str(secrets),
            "HOME": str(tmp_path),
        },
        capture_output=True,
        text=True,
        check=False,
    )


def test_secrets_succeeds_when_the_ca_starts(tmp_path):
    result = run_secrets(tmp_path, "exit 0")
    assert result.returncode == 0, result.stderr
    assert "wayfinder.service restarted" in result.stdout


def test_secrets_fails_when_the_ca_does_not_start(tmp_path):
    result = run_secrets(tmp_path, '[ "$1" != is-active ]')
    assert result.returncode != 0, result.stdout


def test_purge_names_the_dashboard_host_rather_than_the_zone(tmp_path):
    (tmp_path / "scripts").mkdir()
    script = tmp_path / "scripts" / SCRIPT.name
    script.write_text(SCRIPT.read_text())
    infra = tmp_path / "infra" / "oracle"
    infra.mkdir(parents=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    curl = bin_dir / "curl"
    curl.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{tmp_path}/curl.log"\n'
        'echo \'{"success": true, "result": {"name": "example.org"}}\'\n'
    )
    curl.chmod(0o755)
    for setting, host in (
        ("", "dash.example.org"),
        ('dashboard_name = "ui"\n', "ui.example.org"),
    ):
        (infra / "terraform.tfvars").write_text(f'cloudflare_zone_id = "z1"\n{setting}')
        (tmp_path / "curl.log").unlink(missing_ok=True)
        result = subprocess.run(
            ["bash", str(script), "purge"],
            env={
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "HOME": str(tmp_path),
                "CLOUDFLARE_API_TOKEN": "t",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        log = (tmp_path / "curl.log").read_text()
        assert f"https://{host}/pkg/wayfinder-web.wasm" in log
        assert "https://example.org/" not in log
