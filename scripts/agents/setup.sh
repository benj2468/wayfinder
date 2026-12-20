#!/usr/bin/env bash
# One-time, idempotent GitHub setup for the agent team: the labels crew
# drives the review loop with (.crew/crew.yaml's `labels`), and one log issue
# per role, which crew requires before it starts any session. Run it before a
# new role's crew.yaml entry merges, or every role's runs stop. Safe to
# re-run; it creates only what is missing.
#
# It posts as crew's GitHub App (CREW_APP, the slug in crew.yaml's `github`),
# so the log issues are the App's and their run comments notify no human
# author. That needs `crew` on PATH with the App's key, i.e. the crew host:
# elsewhere, mint the token there and pass it in,
#   GH_TOKEN=$(ssh gantz crew app token --slug crew-benj2468 --repo benj2468/wayfinder) scripts/agents/setup.sh
# Without an App, `CREW_APP= scripts/agents/setup.sh` posts as your own gh login.
set -euo pipefail
: "${REPO:=benj2468/wayfinder}"
: "${CREW_APP=crew-benj2468}"

if [[ -n "$CREW_APP" && -z "${GH_TOKEN:-}" ]]; then
  if ! GH_TOKEN=$(crew app token --slug "$CREW_APP" --repo "$REPO"); then
    echo "setup.sh: no token for the $CREW_APP App. Run it on the crew host, pass GH_TOKEN," >&2
    echo "or set CREW_APP= to post as your own gh login." >&2
    exit 1
  fi
  export GH_TOKEN
fi

label() { gh label create "$1" -R "$REPO" --color "$2" --description "$3" --force >/dev/null && echo "label $1"; }
label agent::ml 00A6A6 "PR authored by the ml-engineer agent"
label agent::security 8E44AD "PR authored by the security-engineer agent"
label agent::routing 1D76DB "PR authored by the routing-engineer agent"
label agent::firmware E67E22 "PR authored by the firmware-engineer agent"
label agent::hil 6E5494 "PR authored by the hil-engineer agent"
label agent::footprint 2E7D32 "PR authored by the footprint-engineer agent"
label agent::marketing D81B60 "PR authored by the marketing-lead agent"
label agent::needs-review FBCA04 "Agent loop: waiting for the principal-engineer agent"
label agent::changes-requested D93F0B "Agent loop: waiting for the authoring agent"
label agent::approved 0E8A16 "Agent loop: principal agent satisfied; waiting for Ben"
label needs-ben B60205 "Agent loop stopped; Ben decides. Remove to hand back to the loop"
label agent-log 5319E7 "An agent's run log: one comment per run"

log_issue() { # <role> <lane summary>
  local title="Agent log: $1"
  if gh issue list -R "$REPO" --label agent-log --state open --json title --jq '.[].title' | grep -qxF "$title"; then
    echo "issue '$title' exists"
    return
  fi
  gh issue create -R "$REPO" --label agent-log --title "$title" --body "🤖 **orchestrator**: run log for the \`$1\` agent ($2).

Each run appends one comment: **Done / Next / Blocked**. Every agent reads all logs before choosing work. Driven by crew (\`.crew/crew.yaml\`); see \`scripts/agents/README.md\`."
}
log_issue ml-engineer "lane: sim/, ml/, proposed design docs"
log_issue security-engineer "lane: wayfinder-auth, wayfinder-linksec, the router's auth/, red_team.py"
log_issue routing-engineer "lane: the routing core: batman, wayfinder (less auth/), interfaces, wayfinder-test"
log_issue firmware-engineer "lane: the board binaries, wayfinder-nrf, the embedded driver, radio drivers"
log_issue hil-engineer "lane: the HIL harness, the rig's NixOS system, the hil workflow"
log_issue footprint-engineer "evaluates flash, RAM, CPU and power per board; files beans, writes no code"
log_issue marketing-lead "lane: the public site, www/ except www/sim/, and what it claims"
log_issue principal-engineer "reviews every agent PR; daily sweep"
