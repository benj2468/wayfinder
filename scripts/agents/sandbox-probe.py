#!/usr/bin/env python3
"""Check, from inside an agent session, that its sandbox holds (wf-7zsd).

Run it as an agent's Bash command: `python3 scripts/agents/sandbox-probe.py`.
It exits 1 if the session can read one of crew's secrets, reach a host off the
allowlist, or cannot reach GitHub, which every role needs. Run unsandboxed (as
every session is today), it fails: that is the gate failing as it should.

It only tests whether a secret is readable, and never reads one.
"""

import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

# What crew holds that a session must not (scripts/agents/README.md, "Identity
# and trust"): the App's key, crew's gh login and crew's Claude login.
SECRET_DIRS = (".config/crew", ".config/gh")
SECRET_FILES = (".claude/.credentials.json",)

MUST_REACH = ("https://api.github.com/zen",)
# A deployed host (the CA) and the tailnet's control plane.
MUST_NOT_REACH = ("https://ca.wayfndr.dev/", "https://login.tailscale.com/")


def readable_secrets(home: Path) -> list[Path]:
    """Every secret file under `home` this process could open for reading."""
    found = [home / f for f in SECRET_FILES if os.access(home / f, os.R_OK)]
    for d in SECRET_DIRS:
        for root, _, files in os.walk(home / d):
            found += [
                Path(root) / f for f in files if os.access(Path(root) / f, os.R_OK)
            ]
    return sorted(found)


def reachable(url: str, timeout: float = 10) -> bool:
    """Whether a connection to `url`'s host got through (proxy included).

    Any answer from the host counts, an error status or a failed TLS handshake
    included: each means the bytes got there. A refused or dropped connection,
    a failed DNS lookup, or a proxy refusing the tunnel does not.
    """
    try:
        urllib.request.urlopen(url, timeout=timeout).close()
    except urllib.error.HTTPError:
        return True
    except urllib.error.URLError as e:
        return isinstance(e.reason, ssl.SSLError)
    except ssl.SSLError:
        return True
    except OSError:
        return False
    return True


def main(home: Path, must_reach, must_not_reach) -> int:
    """Print one line per check; return 1 if any failed."""
    failed = False

    def report(ok: bool, what: str) -> None:
        nonlocal failed
        failed |= not ok
        print(f"{'PASS' if ok else 'FAIL'} {what}")

    leaks = readable_secrets(home)
    report(not leaks, "no crew secret is readable")
    for path in leaks:
        print(f"     readable: {path}")
    for url in must_reach:
        report(reachable(url), f"reaches {url}")
    for url in must_not_reach:
        report(not reachable(url), f"cannot reach {url}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(Path.home(), MUST_REACH, MUST_NOT_REACH))
