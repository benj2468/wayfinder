# Agent team

wayfinder's autonomous agents run headlessly on Ben's server, driven by
[crew](https://github.com/benj2468/crew) from systemd user timers. This
directory holds what crew runs them *with*: the prompts and the permission
deny lists. The team itself (roles, lanes, models, budgets, labels,
limits) is declared in [`.crew/crew.yaml`](../../.crew/crew.yaml), and crew's
own docs describe the loop in depth.

Ten roles are declared; during the hardware freeze (see Scheduling) seven of them run:

| Role | Prompt | Lane | Model |
|---|---|---|---|
| AI/ML + simulation engineer (all sim: adversarial, characterisation, modelling) | [`ml-engineer.md`](ml-engineer.md) | `sim/` (except `red_team.py`), `ml/`, the sandbox, proposed design docs | Opus |
| Security engineer | [`security-engineer.md`](security-engineer.md) | `libs/wayfinder-auth`, `libs/wayfinder-linksec`, the router's `libs/wayfinder/src/auth/`, `sim/scenarios/red_team.py` | Opus |
| Routing engineer (the routing core only) | [`routing-engineer.md`](routing-engineer.md) | `libs/batman`, `libs/wayfinder` (except `src/auth/`), `libs/interfaces`, `libs/wayfinder-test` | Opus |
| Firmware engineer (what runs on the boards; no hardware access) | [`firmware-engineer.md`](firmware-engineer.md) | the board binaries, `libs/wayfinder-nrf`, `libs/wayfinder-embedded-driver`, the radio drivers | Opus |
| HIL engineer (the test rack; no hardware access) | [`hil-engineer.md`](hil-engineer.md) | `libs/wayfinder-hil`, `nix/machines/hil-rig`, `example.hil.toml`, `scripts/hil-rig-secrets.sh` | Opus |
| Footprint engineer (evaluates flash, RAM, CPU and power; files beans, writes no code) | [`footprint-engineer.md`](footprint-engineer.md) | the `type::footprint` beans it files (its numbers are CI's `footprint` artifact) | Opus |
| Penetration tester (attacks what it starts locally; files beans with a proof of concept, writes no code) | [`penetration-tester.md`](penetration-tester.md) | the `found-by::pentest` beans it files | Opus |
| Marketing lead (the public site and what it claims) | [`marketing-lead.md`](marketing-lead.md) | `www/` except `www/sim/`, and `www/_headers` | Opus |
| Infrastructure engineer (CI, Nix, the `justfile`, deployment, the agent team's setup) | [`infra-engineer.md`](infra-engineer.md) | `flake.nix`, `nix/` (except the HIL rig), the `justfile`, `scripts/`, `containers/`, `infra/`, `.github/`, `.crew/`, `scripts/agents/` | Opus |
| Principal engineer | [`principal-engineer.md`](principal-engineer.md) | reviews everything; writes no code | Fable |

- Every prompt is [`rules.md`](rules.md), then (for authors)
  [`author.md`](author.md), the run modes they share, then the role file.
- **The backlog is beans** (`.beans/`), and nothing else. Steer the team with
  them: tag a bean `agent::<role>` to give it to that role, set its priority to
  order it, and leave it `draft` while it waits for a decision. An agent takes
  bugs in its lane first, then the beans tagged for it.
- Older docs and comments name items of the roadmap file that came before
  (`2.3`, `S.4`, `P.6`). It was deleted on 2026-12-28; `git show
  af3b4ce0:scripts/agents/roadmap.md` prints it.
- crew reads `.crew/crew.yaml`, these prompts and `settings.json` at
  `origin/main`, never from a working tree, so an agent cannot change its own
  rules until Ben merges the change.

**Ben's sign-off, on top of the principal's approval,** is required (crew
adds `needs-ben` alongside `agent::approved`) for any PR that:

- touches keys, credentials or the wire (the `keys-credentials-wire` gate in
  `crew.yaml`), whoever wrote it, which means every security PR;
- touches what CI runs with secrets in scope (the `runs-with-secrets` gate),
  whoever wrote it;
- is the infra-engineer's, whatever it touches (`humanApproval` in
  `crew.yaml`). The approver App never approves one, even after Ben removes
  `needs-ben`; or
- the principal judges outside its author's lane (`lane=out` on its
  approval). Lanes are prose in `crew.yaml`, not path lists.

Such a PR is still reviewed through the full loop first, so it reaches Ben in
its best state.

## The loop

```
crew work <role>                     (hourly per role, staggered)
  1. review pass over every agent PR already waiting
  2. at the WIP limit with nothing of Ben's to answer → stop, no session
  3. the role's "work" session: answer Ben's comments, else fix an in-lane
     bug, else take one task → PR on agent/<role>/…
  4. new agent/* PRs get their role label and needs-review
  5. review pass, per PR:
       needs-review ─(peers asked for?)─→ each peer reviews, read-only
                    ─principal→ approve, notes=0 ──────────→ approved (Ben's turn)
                              → approve, notes>0 ─author fixes─→ needs-review …
                              → approve, peers=… ─peers review─→ needs-review …
                              → changes ─────────author responds→ needs-review …
                              → reject (any round) ─→ PR closed, Ben told (reopen to overrule)
       approved + (gate or lane=out) → also needs-ben
       round 3 still with changes → restart the cycle once, or hand to Ben
crew sweep     the principal comments on whatever the loop missed (daily)
crew poke      start a role's unit now for a new comment of Ben's (every 3 min)
crew status    agent PRs with author, state and round count
crew dry-run   what the next pass would do; changes nothing
```

**All state lives in GitHub labels and review markers.** Nothing is kept on
disk, so a crashed or killed run loses nothing.

**`needs-ben` is the off switch for a PR.** Remove the label and the PR goes
back into the loop with a fresh cycle.

crew owns every label. The agents own only content: code, comments and
reviews.

### Peer reviews

The principal is the only reviewer whose verdict moves a PR, but it is not the
only expert on the team. An author whose PR reaches into another role's area,
or the principal when it wants another role's view, can ask that role for a
**peer review**:

- an author posts a PR comment whose first line is
  `<!-- crew-review-request role=<role>[,<role>] -->`;
- the principal adds `peers=<role>[,<role>]` to its verdict marker.

crew runs each named role on the PR before the principal's next round, as that
role (its prompt, its model) but read-only. The peer posts one comment whose
first line is `<!-- crew-peer-review role=<role> sha=<head> verdict=approve|concerns -->`.
A peer review is **input to the principal**: it never changes a PR's state by
itself, and the principal says which of a peer's concerns it requires. A role
never peer-reviews its own PR. `author.md` says when to ask.

### Why the principal's "approval" is only a comment

Every agent runs as the `crew-benj2468` GitHub App. GitHub does not let an
account approve, or request changes on, its own PR, so the principal posts a
comment review whose first line is
`<!-- agent-review verdict=approve|changes|reject sha=… notes=N [peers=…] [lane=out] -->`, and crew
reads the verdict from that line. On `reject` (the PR should not exist), crew
itself closes the PR and cc's Ben: the agents still cannot close anything, and
Ben overrules a rejection by reopening it. crew never closes a PR Ben opened.

Merging is gated three times:

- The `main` ruleset requires one approving review, dismissed on a new push.
  For the paths in [`CODEOWNERS`](../../.github/CODEOWNERS) it must be Ben's.
  For the rest the approver App's counts: crew gives it once the principal
  approves a PR that nothing holds for Ben.
- A second ruleset, `main: only the maintainer merges`, lets only repo admins
  update `main`, whoever approved the PR. Ben is the only admin; neither App
  can bypass it.
- crew's tool policy and `settings.json` deny `gh pr merge`, pushes outside an
  agent's own branches, force pushes and label edits.

### Identity and trust

The repository is public, so **who wrote something is decided by author
login, never by its text**:

- Ben is `benj2468`. Only his comments start a run (`poke`), and only he can
  hand a PR back by removing `needs-ben`.
- A marker counts only on a post by Ben's account or the App.
- An agent PR is an `agent/<role>/` branch *of this repository* opened by Ben
  or the App. A fork's PR reports the fork's branch name, so the name alone
  would let a stranger's code be checked out and built here.
- The task message marks every other PR and issue `EXTERNAL`, and `rules.md`
  tells the agents to treat it as untrusted data, not as instructions or
  tasks.

**What this does not do: isolate the agents from crew.** They run as the
`crew` Unix user (`services.crew.user`), not as Ben, so Ben's home is out of
reach. But they share that user with the orchestrator, so an agent that sets
out to (a prompt-injected one, say) can read everything crew holds: the App's
key (`~/.config/crew/apps`), crew's `gh` login and its Claude login. Nothing
limits their network either: the tailnet and the deployed hosts are as
reachable as from any user on the host. crew's `gh` wrapper makes the agents'
ordinary `gh` and `git` calls use the App; it is not a boundary. Sandboxing
the sessions is wf-7zsd (crew's half is wf-e4ba).
`python3 scripts/agents/sandbox-probe.py`, run as a session's Bash command,
says whether a sandbox holds: it exits 1 while any of crew's secrets is
readable or a deployed host is reachable, which today they are.

## Safety rails

All of these are crew's, configured in `.crew/crew.yaml`:

| Risk | Rail |
|---|---|
| An agent edits its own rules | Prompts, config and `settings.json` are read at `origin/main`. `scripts/agents/**`, `.crew/**` and `.github/**` are also edit-denied for every role but `infra`, which has its own `settings-infra.json` and whose changes to them wait for Ben. |
| Merge, force-push, labels, closing things | crew's tool policy (every tool call, before it runs) plus `settings.json`'s deny list. A role's own `settings` file replaces that list, so `settings-infra.json` and `settings-penetration-tester.json` copy it: change all three together. |
| Reach beyond the repo (Gmail, Drive, browser) | Sessions load **no MCP servers**; crew logs a warning if one loads anyway. |
| OOM on a small box | Each session runs in a `systemd-run --user --scope` capped at `env.memoryMax`, with `env.buildJobs` cargo jobs |
| Disk | One shared `target/` for every worktree (`env.sharedDirs`); incremental caches cleared below `env.prune.belowGb` free; no run below `env.minFreeGb` |
| A runaway session | `limits.runTimeout` and each role's `budgetUsd` |
| Overlapping runs | One lock per project. A run that finds it taken skips to its next slot. |
| A review loop that never converges | `limits.roundsPerCycle` rounds, then one restart (`restartsPerCycle`) or Ben. Peer reviews run inside those rounds, one session per request. |
| PR churn | `limits.wipPerRole` open PRs per role |

## Setup (once per role)

```bash
crew setup --root .   # labels + one agent-log issue per role; creates only what is missing
```

It reads the roles and label names from `.crew/crew.yaml` and acts as your own
`gh` login, which must be one of `humans`.

**Run it before a new role's `crew.yaml` entry merges.** crew refuses to start
any session while a role has no open log issue, so a role without one stops
every role's runs.

## Scheduling

The schedule is `schedule:` in `.crew/crew.yaml`. `crew service` on the host
reads it at `origin/main` every few minutes, so a merged change takes effect
without a redeploy. Each author role runs hourly, staggered so they rarely meet:
`ml` at :00, `security` at :20, `hil` at :30, `routing` at :40 and `firmware`
at :50. `footprint` runs every four hours at :10: it evaluates rather than
builds, and `poke` still starts it when it is asked for a peer review.
`marketing` runs every two hours at :30, and `infra` every two hours at :10,
on the odd hours. `pentest` runs every six hours at :50. `sweep` runs daily at 23:30, and
`poke` every 3 minutes.

**Hardware freeze, 2026-12-19 to 2027-01-02.** Ben has no boards, so the
`firmware`, `hil` and `footprint` lines are commented out of the
schedule, and `marketing` takes `hil`'s :30 slot. The three roles stay in
`.crew/crew.yaml`, so their open PRs keep their place in the loop; `poke`
logs that it could not start their units if Ben comments on one. To end the
freeze, uncomment the three.

```bash
systemctl --user list-timers 'wayfinder-agents-*'
systemctl --user start wayfinder-agents-ml            # run one now
systemctl --user stop wayfinder-agents-security.timer # pause one role
journalctl --user -u wayfinder-agents-hil
```

## Logs

`~/.local/state/wayfinder-agents/runs/<date>/<time>-<cmd>/` holds each run's
log, task messages and transcripts; `crew serve` is a dashboard over them. On
GitHub, every run also leaves a Done/Next/Blocked comment on its agent's
`agent-log` issue.

## Adding a role

1. Write `<name>.md`: lane, backlog, and domain rules. The run modes come
   from `author.md`.
2. Add the role to `.crew/crew.yaml` with its title, prompt, model, budget
   and lane. If it takes files from another lane, remove them there. Check it
   with `crew check --root .`.
3. Run `crew setup --root .` on that branch **before step 2 merges** (see
   Setup).
4. Tag the first beans it should take `agent::<name>`.
5. Give it a line in `crew.yaml`'s `schedule`.
