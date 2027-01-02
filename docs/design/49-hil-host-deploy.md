# 49 — Deploying the build under test to a `[[host]]`

**Status:** Accepted (merged in #331; accepted with every recommendation in §9
under the merged-design rule of #419). Design 43 §4.6's deploy step, worked
out. Phase 1's gate script and its tests land in #376.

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
plus an OpenRC restart". It leaves six questions open:

- how the binary reaches the rig;
- who holds the SSH key;
- what the key may do on the NanoPi;
- whose fault a failure is;
- what the NanoPi runs after the job;
- what changes for a host that does not run OpenRC (§3.8).

This doc answers them.

## 2. Goals and non-goals

**Goals**

1. Every job installs the run's `wayfinder-tap` on every `[[host]]` before
   its tests, and puts the known-good binary back after them.
2. **A rig fault stays apart from a code fault** (design 43 goal 4). Failing
   to reach or write to the host is the rig's fault. A binary that does not
   run or does not answer is the commit's fault.
3. **One job cannot poison the next.** A broken commit left on the NanoPi
   must not turn the next job's health check red. That covers the binary
   *and* what the node keeps across a restart (§3.6).
4. **The rig never compiles** (design 43 goal 3). The binary comes prebuilt,
   with the archive.
5. **The deploy installs software and nothing else** (root `CLAUDE.md`, design
   43 §4.6). It never writes a seed, a certificate or a config file. Everything
   the node holds after it starts goes over RPC.
6. **The key's verbs install a binary and do nothing else.** It gets no
   shell, no path arguments and no way to write node state by mistake. This
   is a narrow, reviewed surface, not a sandbox: the binary it installs runs
   as root (§5), so holding the key is running code as root on the NanoPi.
7. **The harness does not know a host's init system.** What `hil deploy`
   depends on is the gate's protocol (§3.8), which is the same on every host.
   Only the gate a host runs names an init system or a privilege tool, so a
   systemd host (Ubuntu, Fedora) is a new arm in the gate, not a redesign.

**Non-goals**

- Power-cycling the NanoPi. That waits on design 43 §9.2.
- Provisioning the NanoPi's OS, its service definition and its
  configuration. That is an operator's one-off job, done by hand and
  described in the gate's header.
- More than one host architecture. The NanoPi is aarch64, and so is the
  archive. §3.8 says what an x86-64 host would add.
- A gate for any init system but OpenRC. No systemd host is on the rig. §3.8
  shows where its gate goes and what it must meet, and it is written with the
  first such host.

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

- **Its scope is the DUT.** The key installs a binary that runs as root on
  the NanoPi (§5), so it is root on the NanoPi and on nothing else. The job
  can already make the NanoPi do anything an RPC allows.
- **What it can install is no more than what the job is.** The archive is the
  branch's code, which an operator chose to run. A test that used the key to
  install some other binary would be running code the operator already
  admitted. The gate does not contain a hostile binary, and §3.3 does not
  claim it does.
- **It is not worth stealing off the rig.** The NanoPi sits on a segment the
  Pi does not route (`dut-network.nix`). A copied key is useless without a
  foothold on the Pi.

The R2 token is the secret §6.1 is about, the one worth something beyond the
rig. It stays with `nix-daemon`, where the job cannot read it.

The alternative is a separate deploy unit with the key passed by
`LoadCredential=`. It is rejected in §8, because it cannot run between the
health check and the tests (§3.4).

### 3.3 What the key may do on the NanoPi

This section describes the NanoPi's gate. What every host's gate must do, and
which parts below belong to the NanoPi alone, is in §3.8.

The NanoPi (Alpine, OpenRC) has a user `hil-deploy`. Its one key line is
`restrict,command="/usr/local/sbin/hil-deploy-gate openrc" <rig key>`, in a
root-owned `/etc/ssh/authorized_keys/hil-deploy` (`AuthorizedKeysFile
/etc/ssh/authorized_keys/%u`), so nothing running as `hil-deploy` can widen
its own key. `hil-deploy-gate` is a POSIX `sh` script, kept in this
repository at `nix/machines/hil-rig/dut/hil-deploy-gate`. Like `hil-gate` on
the rig, it splits `SSH_ORIGINAL_COMMAND` and never evaluates it.

Both verbs stage the new active binary as `staging/wayfinder-tap.new` in
`/usr/local/lib/wayfinder/staging/`, a directory `hil-deploy` owns on the same
filesystem as `/usr/local/bin`, and the gate empties it before each verb. Both
then make it live the same way: **rename** it over
`/usr/local/bin/wayfinder-tap` and **restart** the service. A rename over a
running executable replaces the directory entry, so there is no `ETXTBSY` and
no torn file. The verbs:

- **`install`**: reads the binary from stdin into the staging file, refusing
  more than 64 MiB. It then:
  1. checks the file is an ELF for this host's machine (`uname -m`, which
     is aarch64 on the NanoPi);
  2. runs `--version` on it, as `hil-deploy`;
  3. renames it into place and restarts the service.

  If check 1 or 2 fails, it exits 65 and the running binary is untouched.
  If the restart fails, the gate **rolls back by itself**: it runs `restore`'s
  steps and restarts known-good. Known-good coming up proves the rename and
  restart path works, so the failure was the branch binary's: exit 70. If
  known-good does not come up either, the path itself is broken (a bad
  privilege rule, a broken service definition): exit 75. Either way, after `install` the
  service is never left down on the branch binary.
- **`restore`**: copies `/usr/local/lib/wayfinder/known-good` (root-owned,
  installed by an operator) into the staging file, then renames it into place
  and restarts the service. It never writes `known-good` itself.

The gate has exactly two privileged commands, both fixed argv: `mv` of the
staging file onto `/usr/local/bin/wayfinder-tap`, and the service restart.
On the NanoPi (the `openrc` arm) the restart is `rc-service wayfinder-tap
restart`, and one `doas` rule names each command, so the gate otherwise runs
as `hil-deploy`. The rename keeps the staging file's owner, so the active
binary ends up owned by `hil-deploy`. §5 explains why that changes no
boundary. Its paths and its restart command can be overridden
from the environment, so a host test can run it in a temporary directory with
a stub restart (§10).

The gate takes no argument naming a path, a config or a seed, so it cannot be
used to write node state by mistake (goal 5), and anything new it should
accept means editing that reviewed script. What it does not do is constrain
the binary it starts: see §5.

The rig pins the NanoPi's host key at `/var/lib/hil-rig/dut-known-hosts`, and
`hil deploy` runs `ssh` with `StrictHostKeyChecking=yes`, `BatchMode=yes` and
`UserKnownHostsFile` set to that file. A DHCP mix-up on the DUT segment then
fails as a rig fault, and the binary is never sent to the wrong machine.

### 3.4 The job's order

```
1. restore   hil deploy --restore    every host back on known-good (a failure is recorded; step 2 still runs, then the job ends)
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
| gate exits 64: usage, or a host machine (`uname -m`) the gate has no ELF number for | rig fault | 2 |
| gate exits 74: the staging file cannot be written, known-good cannot be read, or the rename fails (disk full, the privilege tool refuses `mv`) | rig fault | 2 |
| gate exits 75: the restart failed, and known-good would not restart either | rig fault | 2 |
| gate exits with any status not in this table | rig fault | 2 |
| gate exits 65: not an ELF for the host's machine, larger than 64 MiB, or `--version` fails | the commit's | 1 |
| gate exits 70: the branch binary did not start; known-good is back | the commit's | 1 |
| installed, no `GetNodeInfo` within `ATTACH_TIMEOUT`; `restore` then succeeds | the commit's | 1 |
| installed, no `GetNodeInfo`, and `restore` fails | rig fault | 2 |
| installed and answering | pass | 0 |

The gate writes its script with explicit exits rather than `set -e`, so a
failing step reports its own code and not whatever the shell happened to
return; an unlisted status is a rig fault because it means the gate itself
misbehaved.

Exit 70 versus 75 is how a broken `restart` path is kept off the commit. A
restart that fails for a branch binary and succeeds for known-good, through the
same privilege rule and service definition a moment later, can only be the binary's
fault. A restart that fails for both is the rig's. The residual error is a
known-good that has itself stopped starting (a config change on the NanoPi
it cannot parse): that reads as exit 75, a rig fault, which is right.

The deploy waits for `GetNodeInfo` (`Node::attach_host`) after `install`, as
`hil flash` waits on a flashed board. If the node does not answer in time,
`hil deploy` runs `restore` and waits for known-good to answer. So after any
commit fault, **the host is running known-good**, never a dead branch build:
the host's tests attach in normal time rather than each paying
`ATTACH_TIMEOUT` twice and failing with the rig-fault signature.

A rig fault stops the job with exit 2 and runs no test. A commit fault does
not stop it, and the tests run against a host on known-good:

- `every_host_runs_the_build_in_this_tree` fails, naming the build the host
  runs and the build it should run.
- Every other host test (design 43 §5 tests 3, 4 and 6) attaches through a
  harness helper that compares the host's `GetNodeInfo` build with the
  tree's and **skips** with that reason when they differ. Those tests claim to
  exercise this commit's Linux side; against known-good they cannot reach that
  state, so they skip rather than pass on stale code (the HIL rule against
  vacuous passes). The job's verdict is already the commit's, from the deploy.

The summary gets a `## deploy` section naming the binary's store path, each
host and its outcome (design 43 §7: every run names its inputs).

Telling exits 1 and 2 apart for `restore` is simpler: every restore failure
is the rig's. Known-good is the operator's binary, and if it does not come
back, the rig is broken.

### 3.6 What the node keeps across a restart

Restoring the binary is not enough for goal 3. `wayfinder-tap` persists what
it is told over RPC to `runtime_state_path` (`bins/wayfinder-tap/src/main.rs`,
the settings store and the revocation list): a `SetAuth` credential, security
settings, revocations. A test that moves the host to another mesh over
`SetAuth`, or a branch build that writes that file in a new format, would
leave known-good starting on state it did not write, and the next job's
health check would go red with the rig blamed.

**Decision: the NanoPi's config carries no `runtime_state_path`.** Without
one, `wayfinder-tap` keeps RPC-set state in memory only (it says so at
startup), and every restart, including the restore in step 1, brings the node
back to exactly what its operator-written config and seed say. Nothing is
deleted and no file is written, so goal 5 is untouched: the deploy still
installs software and nothing else. This is a provisioning requirement,
written in the gate's header beside the rest of the NanoPi's one-off setup.

Its cost: a test of persistence across a restart (revocations surviving a
reboot, #105) cannot run on this host. When one is wanted, it gets its own
design, because making the restore also reset a state file means the deploy
path touches node state, which goal 5 forbids today.

If an operator does configure a `runtime_state_path` anyway, the failure is
visible and correctly blamed: the step-1 health check attaches with the rig's
credential, a host moved to another mesh refuses it, and the job ends as rig
unhealthy, which it is.

### 3.7 The default filter

Once step 4 runs in the job, `defaultFilter` drops
`every_host_runs_the_build_in_this_tree`. That change goes in the same PR as
the step, so the test never runs against an undeployed host.

### 3.8 Other hosts: one protocol, a gate per host

Ben asked whether this works only on OpenRC, and whether that should be
configurable so that a later host can run Ubuntu or Fedora. **Decision: the
contract between the rig and a host is the gate's protocol. The init system
appears only in the gate, and no setting is added to `hil.toml` or the
harness.**

**The protocol** is what `hil deploy` depends on, and every host's gate must
meet it:

- an SSH forced command for a dedicated user, with a root-owned key line;
- two verbs in `SSH_ORIGINAL_COMMAND`, `install` and `restore`, which take no
  arguments; `install` reads the binary on stdin, up to 64 MiB;
- `install` refuses a file that is not an ELF for the host's own machine, or
  whose `--version` fails, before it touches the active binary;
- §3.5's exit codes 0, 64, 65, 70, 74 and 75, and no other code on purpose;
- after every commit fault (65 or 70) known-good is running, and the active
  binary is never a torn file;
- the gate takes no path, config or seed from the caller.

**The gate** is per host and installed by the operator. It is the only place
that names:

- the init system and its restart command (`rc-service` on OpenRC,
  `systemctl restart` on systemd);
- the privilege tool and its rules (`doas` on Alpine, a `sudoers` line on
  Ubuntu or Fedora);
- the paths: the active binary (`/usr/local/bin/wayfinder-tap`), known-good
  and the staging directory. The caller never sends a path, so these are the
  gate's defaults and not part of the protocol. A host whose service runs the
  binary from somewhere else sets the paths in its gate.

**Why the harness has no setting for this.** `hil deploy` sends a verb and a
byte stream, then reads an exit status. Nothing in that differs between
OpenRC and systemd, so a `[[host]]` field naming the init system would be a
setting the harness reads and then ignores. The one fact about a host that
the harness does need, the SSH target, is already `deploy`. Keeping the init
system on the host also keeps it next to the service definition it must agree
with, which the operator writes on that host anyway.

**One script with an init switch, not one script per init system.** Most of
the gate is the protocol: verb parsing, the size limit, staging, the ELF and
`--version` checks, the rollback and the exit codes. A copy of all that for
each init system could drift from the others, and the protocol is exactly what
must not drift. So `hil-deploy-gate` stays one script, and its first argument
names the init system. That argument is written in the root-owned key line
(`command="/usr/local/sbin/hil-deploy-gate openrc"`), so it comes from the
operator's file and never from the caller. The caller's words arrive in
`SSH_ORIGINAL_COMMAND`, which still takes no argument. A `case` on the init
argument picks the two privileged commands, and an init system the script does
not know exits 64, a rig fault. §10's gate tests run once for each arm, so a
new arm is held to the same tests.

Phase 1 writes only the `openrc` arm. A `systemd` arm (`systemctl restart
wayfinder-tap` and the same fixed `mv`, each allowed by a `sudoers` line)
comes with the first systemd host, in that PR and with its tests. This doc
does not design it further.

**Two other host assumptions:**

- **The architecture check is protocol, and the architecture belongs to the
  host.** The gate compares the upload's ELF machine with `uname -m` instead
  of a fixed aarch64, so an x86-64 host's gate needs no change. An x86-64
  host *would* need a change on the rig side. The archive carries one aarch64
  binary (§3.1), and sending that to an x86-64 host gets exit 65, which is
  blamed on the commit. Supporting such a host means an x86-64
  `wayfinder-tap-static` in the archive and a harness that picks the binary
  by host. That is a setting (or a probe) and the non-goal in §2, so it gets
  its own change when such a host exists.
- **`/usr/local/bin/wayfinder-tap` belongs to the gate**, as above. It is not
  part of the protocol.

## 4. Correctness and edge cases

- **The host is down at the start.** The restore in step 1 fails with
  `ssh` 255, a rig fault. The job records it and still runs the health check
  (step 2), so every board's state is reported in that run, as it is today.
  The job then ends as rig unhealthy (exit 2) without flashing or running
  tests.
- **A half-written binary.** `install` and `restore` both write a staging
  file on the same filesystem and rename it, so the service never starts a
  torn file.
- **A binary that runs but breaks its config parser.** The restart fails
  (the gate rolls back, exit 70) or the node never answers (`hil deploy`
  restores). Either way the verdict is the commit's (exit 1) and the host is
  back on known-good for the tests.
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
- **The real boundary.** The service runs as root: the NanoPi's config has a
  `Tap` egress and drives BlueZ, and `nix/modules/wayfinder.nix`'s
  capability split does not exist on Alpine. `install` puts an arbitrary
  ELF in the service's place and starts it, so **holding the key is
  running code as root on the NanoPi**. A hostile binary could rewrite
  `known-good`, the gate or anything else there. The `--version` check runs
  the same binary earlier as `hil-deploy`. That user owns the staging
  directory and, after a rename, the active binary, so it could replace the
  active binary in place. The next restart would then run that binary as
  root, which the key already allows. The key line it would most want to change is root-owned (§3.3),
  and the gate empties the staging directory before every verb.
- **Why that is acceptable.** The NanoPi is a device under test on a segment
  the Pi does not route, it holds no secret worth more than the rig, and the
  binary is the archive an operator chose to run (§3.2). A compromised NanoPi
  is repaired by reinstalling it, the same as one bricked by a bad build.
- **What the gate is credited with.** No shell, no path arguments, no way to
  write a seed, a certificate or a config by mistake, two fixed privileged
  commands, and a surface small enough to review. It is not credited with
  containing the binary it starts.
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

## 9. Decisions

Each was put to Ben with a recommendation; merging #331 accepted all three.

1. **The job holds the deploy key (§3.2).** This amends design 43 §6.1's
   "the job holds no secrets", and the key is root on the NanoPi (§5). The
   key's scope is the DUT, like the `[[host]]` identity the job already
   reads, the code it runs is code the operator already admitted, and the
   alternative (§8) cannot keep the health-before-deploy order.
2. **Known-good is restored at the start of every job (§3.4).** The cost is
   one restart of the NanoPi per job, a few seconds. Without it, a killed job
   can leave the next job's health check red.
3. **The archive carries the binary (§3.1)**, rather than a second store path
   that `scripts/hil-run.sh` copies beside the archive. That is one input with
   one identity, and `nix copy` already moves its closure. It needs a one-line
   change in `nix/default.nix`, which is Ben's file.

## 10. Failing tests to write first

**Phase 1, host tests**

- `deploy::plan` with no `[[host]]` is empty, and `hil deploy` exits 0 saying
  so.
- The `ssh` argv for a host carries `BatchMode=yes`, `StrictHostKeyChecking=yes`
  and the pinned `UserKnownHostsFile`, and names the host's `deploy` target.
  It is an argv, never a shell string.
- The classification follows §3.5's table: `ssh` 255 and gate 64, 74, 75
  and any unlisted status are rig faults, gate 65 and 70 are the commit's,
  and restore failures are always rig faults.
- An install that does not answer in time is followed by a `restore`, and
  the verdict is the commit's only if that restore succeeds.
- The worst verdict across hosts wins.
- The host-test attach helper skips, naming both builds, when the host's
  build differs from the tree's.
- The gate, run in a temporary directory with a stub restart:
  - `install` of a non-ELF exits 65 and leaves the active binary unchanged;
  - `install` of more than 64 MiB is refused;
  - `install` with a stub restart that fails for the new binary and succeeds
    for known-good exits 70, and the active binary is known-good;
  - a stub restart that always fails exits 75;
  - an unwritable staging directory, or a failing `mv`, exits 74;
  - `restore` stages a copy and renames it; it never writes `known-good`;
  - an unknown verb exits 64;
  - a verb with an argument (`install /etc/passwd`) exits 64;
  - an init-system argument the gate does not know exits 64;
  - an ELF for a machine other than the stub `uname -m` exits 65.

  Each case runs once for every init arm the gate has (phase 1: `openrc`).

**Phase 2, only the rack can show these**

Ben starts `nix run .#hil` with the NanoPi's `[[host]]` uncommented, then
checks:

- the summary's deploy section names the archive's `dut/wayfinder-tap`;
- `every_host_runs_the_build_in_this_tree` passes;
- with the NanoPi unplugged, step 1's restore fails, the boards' health is
  still reported, and the job ends as rig unhealthy.

## 11. File map

| path | change |
|---|---|
| `libs/wayfinder-hil/src/deploy.rs` | new: plan, argv, classification, summary section |
| `libs/wayfinder-hil/src/bin/hil.rs` | `deploy [--restore]` subcommand |
| `libs/wayfinder-hil/nix/archive.nix` | `dutBinary` input, `dut/wayfinder-tap` link |
| `nix/default.nix` | pass `wayfinder-tap-static` (Ben's) |
| `nix/machines/hil-rig/hil-run.nix` | steps 1, 4 and 6, launcher check, `defaultFilter` |
| `nix/machines/hil-rig/dut/hil-deploy-gate` | new: every host's forced command, `openrc` arm only (§3.8) |
| `scripts/hil-rig-secrets.sh` | `--dut-key`, the pinned host key |
| `example.hil.toml` | the `[[host]]` comment names the gate user |
| `libs/wayfinder-hil/src/discover.rs` | the emitted `[[host]]` stub says `deploy = "hil-deploy@{ip}"`, not `root@` |
| `libs/wayfinder-hil/src/node.rs` | the build-checking attach helper of §3.5 |
| `docs/design/43-hil-rack.md` | §4.6 and §6.1 point here |
