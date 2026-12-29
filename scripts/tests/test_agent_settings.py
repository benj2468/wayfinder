"""The infra-engineer's deny list is the shared one, less the files its lane holds."""

import json
from pathlib import Path

AGENTS = Path(__file__).resolve().parents[1] / "agents"
INFRA_MAY_EDIT = {
    f"{tool}({path})"
    for tool in ("Edit", "Write")
    for path in ("scripts/agents/**", ".crew/**", ".github/**")
}


def deny(name: str) -> list[str]:
    return json.loads((AGENTS / name).read_text())["permissions"]["deny"]


def test_infra_is_denied_everything_else_the_other_roles_are():
    shared = deny("settings.json")
    assert INFRA_MAY_EDIT <= set(shared)
    assert deny("settings-infra.json") == [
        rule for rule in shared if rule not in INFRA_MAY_EDIT
    ]
