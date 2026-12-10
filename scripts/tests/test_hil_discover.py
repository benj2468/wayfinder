"""`hil-discover`, the HIL rig's `hil.toml` drafter (`scripts/hil-discover.sh`).

A draft that names the wrong part, or the same role twice, is worse than none:
the harness refuses an inventory with a duplicate role, and one that maps a
role to the wrong serial drives the wrong board. So each case here builds a
fake `/sys/bus/usb/devices` tree, runs the script against it, and checks the
`[[board]]`/`[[radio]]`/`[[host]]` entries it drafts.
"""

import os
import re
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "hil-discover.sh"


def device(sys, name, vid, pid, serial="", product="", tty=None, hub=False):
    """One USB device directory, as the kernel lays it out under sysfs."""
    d = sys / name
    d.mkdir(parents=True)
    (d / "idVendor").write_text(vid + "\n")
    (d / "idProduct").write_text(pid + "\n")
    if serial:
        (d / "serial").write_text(serial + "\n")
    if product:
        (d / "product").write_text(product + "\n")
    (d / "bDeviceClass").write_text("09\n" if hub else "00\n")
    if tty:
        (sys / f"{name}:1.0" / "tty" / tty).mkdir(parents=True)


def dongle(sys, name, serial, tty):
    device(sys, name, "1209", "0001", serial, "Wayfinder mesh node management", tty)


def run(tmp_path, sys, inventory="", leases=""):
    inv = tmp_path / "hil.toml"
    inv.write_text(inventory)
    lease_file = tmp_path / "leases"
    lease_file.write_text(leases)
    out = subprocess.run(
        ["bash", "-euo", "pipefail", str(SCRIPT)],
        env={
            # The caller's PATH: the script needs bash 4+ (associative arrays),
            # which macOS's /bin/bash is not.
            "PATH": os.environ["PATH"],
            "HIL_SYS": str(sys),
            "WAYFINDER_HIL_CONFIG": str(inv),
            "HIL_DUT_LEASES": str(lease_file),
        },
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout


def entries(text, commented=False):
    """Each drafted table as a dict of its quoted fields, in order."""
    prefix = "# " if commented else ""
    out = []
    for line in text.splitlines():
        if line in (f"{prefix}[[board]]", f"{prefix}[[radio]]", f"{prefix}[[host]]"):
            out.append({"table": line.removeprefix(prefix).strip("[]")})
        elif out and (
            m := re.match(rf"^{re.escape(prefix)}(\w+)\s*=\s*\"?([^\"]*)\"?$", line)
        ):
            out[-1][m[1]] = m[2]
    return out


def roles(text):
    return [e["role"] for e in entries(text)]


@pytest.fixture
def sys(tmp_path):
    s = tmp_path / "sys"
    s.mkdir()
    return s


def test_nothing_attached(tmp_path, sys):
    out = run(tmp_path, sys)
    assert entries(out) == []
    assert "Nothing recognised is attached" in out


def test_one_of_each(tmp_path, sys):
    dongle(sys, "1-1.3.4.4", "D20FDF88F6BF", "ttyACM0")
    device(
        sys,
        "1-1.3.1",
        "0483",
        "374e",
        "003900314142500E20353451",
        "STLINK-V3",
        "ttyACM2",
    )
    device(sys, "1-1.3.2", "10c4", "ea60", "A1B2", "CP2102", "ttyUSB0")
    out = run(tmp_path, sys)
    assert entries(out) == [
        {
            "table": "board",
            "role": "dongle",
            "kind": "nrf52840-dongle",
            "usb": "D20FDF88F6BF",
        },
        {
            "table": "board",
            "role": "wl55",
            "kind": "stm32wl55-nucleo",
            "probe": "003900314142500E20353451",
            "usb": "003900314142500E20353451",
        },
        {
            "table": "radio",
            "role": "lora",
            "kind": "rylr998",
            "usb": "A1B2",
            "frequency_hz": "915000000",
        },
    ]


def test_two_new_dongles_get_distinct_roles(tmp_path, sys):
    """The harness rejects an inventory that names a role twice."""
    dongle(sys, "1-1.3.3", "BE6473473CF1", "ttyACM1")
    dongle(sys, "1-1.3.4.4", "D20FDF88F6BF", "ttyACM0")
    assert sorted(roles(run(tmp_path, sys))) == ["dongle", "dongle1"]


def test_two_jlinks_are_alpha_and_beta(tmp_path, sys):
    device(sys, "1-1.3.1", "1366", "1051", "001050288335", "J-Link")
    device(sys, "1-1.3.2", "1366", "1051", "001050288336", "J-Link")
    assert sorted(r for r in roles(run(tmp_path, sys)) if r != "dongle") == [
        "alpha",
        "beta",
    ]


def test_a_known_serial_keeps_its_role(tmp_path, sys):
    """Plugging in a second dongle must not rename the one already inventoried,
    whichever sysfs lists first."""
    dongle(sys, "1-1.3.3", "BE6473473CF1", "ttyACM1")
    dongle(sys, "1-1.3.4.4", "D20FDF88F6BF", "ttyACM0")
    inventory = (
        '[[board]]\nrole = "dongle"\nkind = "nrf52840-dongle"\nusb  = "D20FDF88F6BF"\n'
    )
    by_serial = {e["usb"]: e["role"] for e in entries(run(tmp_path, sys, inventory))}
    assert by_serial == {"D20FDF88F6BF": "dongle", "BE6473473CF1": "dongle1"}


def test_a_role_in_the_inventory_stays_reserved_while_unplugged(tmp_path, sys):
    dongle(sys, "1-1.3.3", "BE6473473CF1", "ttyACM1")
    inventory = (
        '[[board]]\nrole = "dongle"\nkind = "nrf52840-dongle"\nusb  = "D20FDF88F6BF"\n'
    )
    assert roles(run(tmp_path, sys, inventory)) == ["dongle1"]


def test_the_pis_own_hub_is_not_offered_for_power(tmp_path, sys):
    device(sys, "1-1", "0424", "9514", hub=True)
    device(sys, "1-1.3", "0bda", "5411", product="USB2.1 Hub", hub=True)
    out = run(tmp_path, sys)
    assert "1-1.3  0bda:5411" in out
    assert "0424:9514" not in out


def test_a_dut_lease_is_drafted_as_a_commented_host(tmp_path, sys):
    """Commented out: the harness rejects tables it does not know, and would
    refuse the whole file until it parses `[[host]]` (#260)."""
    leases = "1796748716 a2:a1:3e:58:6e:7c 127.0.0.1 nanopi *\n"
    out = run(tmp_path, sys, leases=leases)
    assert entries(out) == []
    assert entries(out, commented=True) == [
        {
            "table": "host",
            "role": "gateway",
            "address": "127.0.0.1:7700",
            "deploy": "root@127.0.0.1",
        }
    ]
