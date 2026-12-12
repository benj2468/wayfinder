# 49 — Deploying the build under test to a `[[host]]`

**Status:** Proposed. Design 43 §4.6's deploy step, worked out. No code until
Ben accepts it. §9 has three decisions for him.

**Scope:**
- `libs/wayfinder-hil`: a new `deploy.rs` and a `hil deploy` subcommand beside
  `discover` and `flash` (#322). `archive.nix` gains one input, the host
  binary.
- `nix/machines/hil-rig`: `hil-run.nix` runs the step, and a new
  `dut/hil-deploy-gate` is the script the NanoPi runs for the rig's key.
- `scripts/hil-rig-secrets.sh`: mints the deploy key on the rig and pins the
  NanoPi's host key.
- `nix/default.nix` (Ben's): passes `.#wayfinder-tap-static` to `archive.nix`.

**Not touched:** the management API and the wire, `wayfinder-tap`, the
NanoPi's configuration file, its seed, and its certificates.

## 1. Motivation

The NanoPi on the rig's DUT segment (`10.77.0.10`) runs whatever
`wayfinder-tap` someone last copied onto it by hand. The harness already
attaches to it over TLS (#260), and `every_host_runs_the_build_in_this_tree`
already checks which build it runs. But nothing installs the run's build, so
that test fails on every commit except the hand-installed one. The job's
default filter leaves it out (`hil-run.nix`, `defaultFilter`).

This blocks three tests: design 43 §5 tests 3 (BLE interop), 4 (Linux to
LoRa) and 6 (the static binary on its target). A test of `StdBleLink` against
`NrfBleLink` proves nothing about a branch if the Linux side is last week's
binary. Today such a test passes or fails on stale code and does not say so.

Design 43 §4.6 gives the step one line: "`scp` of `.#wayfinder-tap-static`
plus an OpenRC restart". It leaves five questions open:

- how the binary reaches the rig;
- who holds the SSH key;
- what the key may do on the NanoPi;
- whose fault a failure is;
- what the NanoPi runs after the job.

This doc answers them.

## 2. Goals and non-goals

**Goals**

1. Every job installs the run's `wayfinder-tap` on every `[[host]]` before
   its tests, and puts the known-good binary back after them.
2. **A rig fault stays apart from a code fault** (design 43 goal 4). Failing
   to reach or write to the host is the rig's fault. A binary that does not
   run or does not answer is the commit's fault.
3. **One job cannot poison the next.** A broken commit left on the NanoPi
   must not turn the next job's health check red.
4. **The rig never compiles** (design 43 goal 3). The binary comes prebuilt,
   with the archive.
5. **The deploy installs software and nothing else** (root `CLAUDE.md`, design
   43 §4.6). It never writes a seed, a certificate or a config file. Everything
   the node holds after it starts goes over RPC.
6. **The key installs a binary and does nothing else.** It gets no shell on
   the NanoPi.

**Non-goals**

- Power-cycling the NanoPi. That waits on design 43 §9.2.
- Provisioning the NanoPi's OS, its service definition and its
  configuration. That is an operator's one-off job, done by hand and
  described in the gate's header.
- More than one host architecture. The NanoPi is aarch64, and so is the
  archive.

## 3. Design

### 3.1 The binary rides in the archive

`archive.nix` takes `dutBinary` (`.#wayfinder-tap-static`, built for the same
system as the archive). Its output links the binary at
`dut/wayfinder-tap`. The link is a store reference, so `nix copy` of the
archive (design 43 §4.7 step 2) brings the binary with it, and no separate path
has to be copied in step.

Both come from one flake evaluation, so they carry the same
`buildVersion`/`buildCommit`. `every_host_runs_the_build_in_this_tree`
compares the host's `GetNodeInfo` against the archive's compiled identity, so
it passes exactly when the deployed binary is this run's.

`hil-job-launch` adds one check to the ones it already makes:
`$archive/dut/wayfinder-tap` must be executable. An archive without it is
not a valid archive.

### 3.2 Who holds the key: the job

The job unit (user `hil`) runs `hil deploy`, with the key at
`/var/lib/hil-rig/dut-deploy-key` readable by group `hil`.

This changes design 43 §6.1's "the job holds no secrets", and the change
should be stated rather than slipped in. That sentence is already not quite
true. A `[[host]]`'s `identity` is the rig's management credential for the
NanoPi, and the job reads it at attach time (`HostSpec::identity`).

The deploy key belongs to the same class as that credential:

- **Its scope is the DUT.** §3.3 limits the key to installing a binary and
  restoring the known-good one on the NanoPi. The job can already make the
  NanoPi run anything an RPC allows.
- **What it can install is no more than what the job is.** The archive is the
  branch's code, which an operator chose to run. A test that used the key to
  install some other binary would be running code the operator already
  admitted.
- **It is not worth stealing off the rig.** The NanoPi sits on a segment the
  Pi does not route (`dut-network.nix`). A copied key is useless without a
  foothold on the Pi.

The R2 token is the secret §6.1 is about, the one worth something beyond the
rig. It stays with `nix-daemon`, where the job cannot read it.

The alternative is a separate deploy unit with the key passed by
`LoadCredential=`. It is rejected in §8, because it cannot run between the
health check and the tests (§3.4).

### 3.3 What the key may do on the NanoPi

The NanoPi has a user `hil-deploy`. Its one `authorized_keys` line is
`restrict,command="/usr/local/sbin/hil-deploy-gate" <rig key>`.
`hil-deploy-gate` is a POSIX `sh` script, kept in this repository at
`nix/machines/hil-rig/dut/hil-deploy-gate`. Like `hil-gate` on the rig, it
splits `SSH_ORIGINAL_COMMAND` and never evaluates it. It accepts two verbs:

- **`install`**: reads the binary from stdin into a temporary file, refusing
  more than 64 MiB. It then:
  1. checks the file is an aarch64 ELF;
  2. runs `--version` on it;
  3. renames it over `/usr/local/bin/wayfinder-tap`;
  4. restarts the service.

  If check 1 or 2 fails, it exits 65 and leaves the running binary alone: the
  commit's binary does not run on its target. If the restart fails, it exits
  70 (`EX_SOFTWARE`).
- **`restore`**: copies `/usr/local/lib/wayfinder/known-good` over the active
  binary and restarts the service. It never writes `known-good` itself:
  that file is what an operator installed by hand, and no key can change it.

The gate has only two privileged commands, the rename into `/usr/local/bin`
and the service restart. A `doas` rule (or `sudoers` line) names exactly
those two, so the gate runs as an unprivileged user. Its paths and its
restart command can be overridden from the environment, so a host test can
run it in a temporary directory with a stub restart (§10).

The gate takes no argument naming a path, a config or a seed, so it cannot
grow into writing node state (goal 5). Anything new it should accept means
editing that script.

The rig pins the NanoPi's host key at `/var/lib/hil-rig/dut-known-hosts`, and
`hil deploy` runs `ssh` with `StrictHostKeyChecking=yes`, `BatchMode=yes` and
`UserKnownHostsFile` set to that file. A DHCP mix-up on the DUT segment then
fails as a rig fault, and the binary is never sent to the wrong machine.

### 3.4 The job's order

```
1. restore   hil deploy --restore    every host back on known-good
2. health    every_inventoried_board_answers   (unchanged)
3. flash     hil flash               (#322)
4. deploy    hil deploy              the run's binary on every host
5. run       the archive
6. restore   hil deploy --restore    (best effort, from an EXIT trap)
7. report
```

- **The restore comes first (step 1)** because the job's last restore (step 6)
  can be lost. A unit killed at `RuntimeMaxSec` gets `SIGKILL` once its stop
  timeout passes, and a trap does not run on `SIGKILL`. Restoring at the start
  means the health check always meets known-good, whatever the last job did
  (goal 3). Step 6 is still worth having: it means the NanoPi is not left on a
  branch build between jobs.
- **The deploy comes after the health check (step 4).** The health check must
  prove the host up, running a binary known to work. If the deploy came first,
  a commit whose binary crashes would make the health check report the rig
  unhealthy, which blames the rig for the code (goal 2).

### 3.5 Whose fault: `hil deploy`'s exit status

The exit status follows `hil flash`'s convention and `hil-report`'s codes:

| what happened | verdict | exit |
|---|---|---|
| no `[[host]]` in the inventory | nothing to do, says so | 0 |
| `ssh` exits 255: cannot connect, host key mismatch, authentication | rig fault | 2 |
| gate exits 64 (usage) or the restore fails | rig fault | 2 |
| gate exits 65: not an aarch64 ELF, or `--version` fails | the commit's | 1 |
| gate exits 70: the service did not restart | the commit's | 1 |
| installed, but no `GetNodeInfo` within `ATTACH_TIMEOUT` | the commit's | 1 |
| installed and answering | pass | 0 |

The deploy waits for `GetNodeInfo` (`Node::attach_host`) after `install`, as
`hil flash` waits on a flashed board. A rig fault stops the job with exit 2
and runs no test. A commit fault does not stop it: the tests run, and the
host's tests fail on their own (`every_host_runs_the_build_in_this_tree`
fails against known-good, which is still running). The summary gets a
`## deploy` section naming the binary's store path, each host and its outcome
(design 43 §7: every run names its inputs).

Telling exits 1 and 2 apart for `restore` is simpler: every restore failure
is the rig's. Known-good is the operator's binary, and if it does not come
back, the rig is broken.

### 3.6 The default filter

Once step 4 runs in the job, `defaultFilter` drops
`every_host_runs_the_build_in_this_tree`. That change goes in the same PR as
the step, so the test never runs against an undeployed host.

## 4. Correctness and edge cases

- **The host is down at the start.** The restore in step 1 fails with
  `ssh` 255, so the job ends as rig unhealthy (exit 2) before the health
  check. That is the same verdict the health check would have given, one step
  earlier.
- **A half-written binary.** `install` writes to a temporary file on the same
  filesystem and renames it, so the service never starts a torn file.
- **A binary that runs but breaks its config parser.** The restart fails or
  the node never answers, so the verdict is the commit's (exit 1). The next
  job's step 1 puts known-good back.
- **Two hosts.** Each is deployed and judged on its own. The worst verdict
  wins, so one rig fault makes the whole job a rig fault.
- **A host whose `deploy` names some other machine.** The pinned known-hosts
  file has no entry for it, so `ssh` exits 255: a rig fault that names the
  role, and nothing is sent.
- **An inventory with no hosts** (today's rig). `hil deploy` prints that there
  is nothing to deploy and exits 0, so it can join the job before the NanoPi's
  entry is uncommented.

## 5. Security

- The key is minted on the rig by `hil-rig-secrets.sh --dut-key`
  (`ssh-keygen` run on the Pi over the existing root SSH). Only its public half
  comes back, printed for the operator to put on the NanoPi. The private half
  never leaves the Pi and never enters the repository or the Nix store.
- The gate's limits (§3.3) are what make the key safe to give the job (§3.2):
  no shell, no paths, no node state, and `known-good` is out of its reach.
- No new network path: the job's unit already allows `10.77.0.0/24`.

## 6. Observability

The summary's `## deploy` section reports, for each host, the binary's store
path, the outcome and, when the node answers, its `GetNodeInfo` build. A
restore that fails at the end of a job is shown there as a warning: the job's
verdict has been decided by then, and step 1 of the next job will repair it.

## 7. Phases

Each phase is one PR.

1. **`hil deploy` and the gate.** `deploy.rs` (the plan, the `ssh` argv and
   the classification of §3.5), the subcommand, `hil-deploy-gate`, and their
   host tests. This merges after #322, which owns `bin/hil.rs`'s subcommand
   layout. The job does not run it yet.
2. **Into the job.** `archive.nix`'s `dutBinary` input and the caller in
   `nix/default.nix` (Ben's), `hil-run.nix`'s steps 1, 4 and 6 and the
   `defaultFilter` change, `hil-job-launch`'s check, and
   `hil-rig-secrets.sh --dut-key`. Then a HIL run on the NanoPi, which Ben
   has to start (§10).

## 8. Alternatives considered

- **A separate deploy unit holding the key through `LoadCredential=`**, so
  that the job holds no key. Rejected because of the order in §3.4. The deploy
  has to run after the health check, which runs inside the job unit. So the
  job would have to stop half-way and ask its launcher for a deploy, and the
  launcher would have to judge, as root, a result the job's report has to
  carry. Holding the key in a separate unit buys nothing the gate does not
  already give (§3.2).
- **Deploying before the health check.** Simpler, one step fewer. Rejected:
  a commit whose binary crashes would read as rig unhealthy (§3.4).
- **No restore; leave the last job's binary on the NanoPi.** Rejected: a
  broken commit would make every later job's health check red until someone
  intervened by hand (goal 3).
- **`scp` plus a restart over a shell login**, as design 43 §4.6 first wrote
  it. Rejected: that needs a key with a shell, as a user who can restart
  services, held by the job. The gate is a dozen lines and takes the shell
  away.
- **Pulling the binary from the NanoPi's side** (the NanoPi fetches from the
  rig over HTTP). Rejected: the rig would serve files on the DUT segment, the
  NanoPi would need a trigger anyway, and the fault split of §3.5 would happen
  on the wrong machine.

## 9. Decisions for Ben

1. **Does the job hold the deploy key (§3.2)?** It amends design 43 §6.1's
   "the job holds no secrets". *Recommended: yes.* The key's scope is the DUT,
   like the `[[host]]` identity the job already reads, and the alternative
   (§8) cannot keep the health-before-deploy order.
2. **Restore known-good at the start of every job (§3.4)?** The cost is one
   restart of the NanoPi per job, a few seconds. *Recommended: yes.* Without
   it, a killed job can leave the next job's health check red.
3. **Does the archive carry the binary (§3.1)?** The other way is a second
   store path that `scripts/hil-run.sh` copies beside the archive.
   *Recommended: the archive.* That is one input with one identity, and
   `nix copy` already moves its closure. It needs a one-line change in
   `nix/default.nix`, which is Ben's file.

## 10. Failing tests to write first

**Phase 1, host tests**

- `deploy::plan` with no `[[host]]` is empty, and `hil deploy` exits 0 saying
  so.
- The `ssh` argv for a host carries `BatchMode=yes`, `StrictHostKeyChecking=yes`
  and the pinned `UserKnownHostsFile`, and names the host's `deploy` target.
  It is an argv, never a shell string.
- The classification follows §3.5's table: `ssh` 255 and gate 64 are rig
  faults, gate 65 and 70 are the commit's, and restore failures are always rig
  faults.
- The worst verdict across hosts wins.
- The gate, run in a temporary directory with a stub restart:
  - `install` of a non-ELF exits 65 and leaves the active binary unchanged;
  - `install` of more than 64 MiB is refused;
  - an unknown verb exits 64;
  - `restore` never writes `known-good`;
  - a verb with an argument (`install /etc/passwd`) exits 64.

**Phase 2, only the rack can show these**

Ben starts `nix run .#hil` with the NanoPi's `[[host]]` uncommented, then
checks:

- the summary's deploy section names the archive's `dut/wayfinder-tap`;
- `every_host_runs_the_build_in_this_tree` passes;
- with the NanoPi unplugged, the job ends as rig unhealthy at step 1.

## 11. File map

| path | change |
|---|---|
| `libs/wayfinder-hil/src/deploy.rs` | new: plan, argv, classification, summary section |
| `libs/wayfinder-hil/src/bin/hil.rs` | `deploy [--restore]` subcommand |
| `libs/wayfinder-hil/nix/archive.nix` | `dutBinary` input, `dut/wayfinder-tap` link |
| `nix/default.nix` | pass `wayfinder-tap-static` (Ben's) |
| `nix/machines/hil-rig/hil-run.nix` | steps 1, 4 and 6, launcher check, `defaultFilter` |
| `nix/machines/hil-rig/dut/hil-deploy-gate` | new: the NanoPi's forced command |
| `scripts/hil-rig-secrets.sh` | `--dut-key`, the pinned host key |
| `example.hil.toml` | the `[[host]]` comment names the gate user |
| `docs/design/43-hil-rack.md` | §4.6 and §6.1 point here |
