---
# wf-vyxw
title: 'fix(nix): one compromised node or dashboard process reads every other node''s seed, and on the ca the mesh root'
status: completed
type: bug
priority: normal
tags:
    - found-by::pentest
    - agent::infra
created_at: 2027-01-02T06:42:43Z
updated_at: 2027-01-02T16:06:50Z
---

**Attacker:** code execution inside one wayfinder process on a NixOS host built from `nix/modules/wayfinder.nix`, at that process's uid and nothing more: no root, no capability beyond what its unit grants. Two starting points matter: a node's `wayfinder-tap` (it parses radio and management input), and `wayfinder-web`, which `nix/machines/wayfinder-ca` exposes to the internet through its Cloudflare Tunnel. This bean proves what such a process can reach. It does not give the code-execution bug.

**Impact:** every wayfinder service on the host runs as the same user, `wayfinder`, and owns every other one's files. So one compromised process gets:
- **Another node's identity seed**, and with it that node's self-key management tier (full access) and its mesh identity. On a design-65 router, a node in mesh A takes the router's node in mesh B. This holds from the *sandboxed* branch (`ProtectSystem=strict` blocks writes, not reads) and from the unsandboxed one.
- **Write access to another node's state directory**, from any unsandboxed node (any node with a `Tap`/`RawL2`/`RawIp` carrier): its `identity.seed`, `settings.json`, `ca-state.json`.
- **On the deployed CA: the mesh root seed, from the dashboard.** `wayfinder-web` runs in login mode there, documented as holding "no credential of its own", but its unit is `User=wayfinder` with no sandbox at all (eval below). `root.seed` is provisioned 0400 owned by `wayfinder`, so the dashboard's uid reads it, and as the owner can `chmod` it and overwrite it. `ReadOnlyPaths` in `common.nix` protects it only inside the node's own unit. A dashboard bug that gives code execution therefore gives away the whole mesh's root of trust, where the login-mode design means it should give only what the viewers' sessions carry.

**Proof of concept:** run against 04803c72 (origin/main), on aarch64-linux, as a container NixOS test (needs the `uid-range` system feature, no KVM). From a clean checkout, save the file below as `nix/tests/pentest-shared-uid.nix`, add it to the flake next to `wayfinder-mesh-router`, and build:

```sh
git add -N nix/tests/pentest-shared-uid.nix
sed -i 's|            wayfinder-mesh-router = nixpkgsUnstamped.callPackage ./nix/tests/mesh-router.nix { };|&\n            pentest-shared-uid = nixpkgsUnstamped.callPackage ./nix/tests/pentest-shared-uid.nix { };|' flake.nix
nix build .#pentest-shared-uid -L
```

Each attacker step enters the real unit's mount namespace (`nsenter -t <MainPID> -m`), takes its uid and gid and drops every capability (`setpriv`). The dashboard steps use the host's namespace, since its unit has none; the test does not build `wayfinder-web` itself.

```nix
# PoC: two nodes on one machine (design 65), both run as the `wayfinder` user.
# Act as a compromised process inside each unit (its own mount namespace, its
# uid, its capabilities) and reach the *other* node's state.
{ testers, lib }:
testers.nixosTest {
  name = "pentest-shared-uid";
  containers.router = {
    imports = [ ../modules/wayfinder.nix ];
    virtualisation.vlans = [ 1 ];
    services.wayfinder = {
      enable = true;
      packetCapture = false;
      nodes = {
        # Privileged carrier: the unsandboxed branch.
        mesh-a.config = {
          server = { type = "Tls"; addr = "127.0.0.1:7700"; };
          links = [ { type = "RawL2"; interface = "eth1"; ethertype = 51966; } ];
        };
        # No privileged carrier: the sandboxed branch (ProtectSystem=strict).
        mesh-b.config.server = { type = "Tls"; addr = "127.0.0.1:7701"; };
      };
    };
  };
  testScript = ''
    start_all()
    for u in ("mesh-a", "mesh-b"):
        router.wait_for_unit(f"{u}.service")
    router.wait_until_succeeds("test -s /var/lib/mesh-a/identity.seed && test -s /var/lib/mesh-b/identity.seed")
    print(router.succeed("ls -la /var/lib/mesh-a /var/lib/mesh-b"))

    def inside(unit, cmd):
        pid = router.succeed(f"systemctl show -p MainPID --value {unit}.service").strip()
        # Enter the unit's mount namespace and drop to its uid/gid; keep no caps.
        return f"nsenter -t {pid} -m -- setpriv --reuid=wayfinder --regid=wayfinder --init-groups --inh-caps=-all --bounding-set=-all -- {cmd}"

    with subtest("sandboxed mesh-b reads mesh-a's seed"):
        stolen = router.succeed(inside("mesh-b", "sha256sum /var/lib/mesh-a/identity.seed")).split()[0]
        real = router.succeed("sha256sum /var/lib/mesh-a/identity.seed").split()[0]
        print("mesh-b sees mesh-a seed:", stolen, "real:", real)
        assert stolen == real
        b64 = router.succeed(inside("mesh-b", "base64 -w0 /var/lib/mesh-a/identity.seed")).strip()
        router.succeed(f"echo {b64} | base64 -d > /root/stolen-a.seed")

    with subtest("unsandboxed mesh-a reads and rewrites mesh-b's state"):
        stolen = router.succeed(inside("mesh-a", "sha256sum /var/lib/mesh-b/identity.seed")).split()[0]
        real = router.succeed("sha256sum /var/lib/mesh-b/identity.seed").split()[0]
        print("mesh-a sees mesh-b seed:", stolen, "real:", real)
        assert stolen == real
        b64 = router.succeed(inside("mesh-a", "base64 -w0 /var/lib/mesh-b/identity.seed")).strip()
        router.succeed(f"echo {b64} | base64 -d > /root/stolen-b.seed")
        router.succeed(inside("mesh-a", "sh -c 'echo x > /var/lib/mesh-b/planted'"))
        print(router.succeed("ls -la /var/lib/mesh-b/planted"))

    with subtest("the stolen seed is self-key access to the other node"):
        out = router.succeed("wayfinder-ctl --connect 127.0.0.1:7701 --identity /root/stolen-b.seed node-info")
        print("self-key as mesh-b with the seed mesh-a stole:\n", out)
        out = router.succeed("wayfinder-ctl --connect 127.0.0.1:7700 --identity /root/stolen-a.seed node-info")
        print("self-key as mesh-a with the seed mesh-b stole:\n", out)

    with subtest("a process with the login-mode dashboard's posture reads the provider's root seed"):
        # Provisioned the way the CA's README provisions it: 0400, owned by wayfinder.
        router.succeed("head -c 32 /dev/urandom > /root/root.seed && install -m 0400 -o wayfinder -g wayfinder /root/root.seed /var/lib/mesh-a/root.seed")
        # wayfinder-web's unit sets User=wayfinder and no sandbox or namespace
        # (see the nix eval in the bean), so its view is the host's, as uid wayfinder.
        web = lambda cmd: f"setpriv --reuid=wayfinder --regid=wayfinder --init-groups --inh-caps=-all --bounding-set=-all -- {cmd}"
        stolen = router.succeed(web("sha256sum /var/lib/mesh-a/root.seed")).split()[0]
        real = router.succeed("sha256sum /root/root.seed").split()[0]
        print("wayfinder-web sees root.seed:", stolen, "real:", real)
        assert stolen == real
        stolen = router.succeed(web("sha256sum /var/lib/mesh-b/identity.seed")).split()[0]
        print("wayfinder-web sees mesh-b identity.seed:", stolen)
        router.succeed(web("sh -c 'echo x > /var/lib/mesh-a/planted-by-web'"))
        # 0400 stops nobody who owns the file: the dashboard can replace the root.
        router.succeed(web("sh -c 'chmod u+w /var/lib/mesh-a/root.seed && head -c 32 /dev/zero > /var/lib/mesh-a/root.seed'"))
        print("root.seed after the dashboard's uid rewrote it:", router.succeed("od -An -tx1 /var/lib/mesh-a/root.seed | head -1"))
        print(router.succeed("ls -la /var/lib/mesh-a"))
  '';
}
```

Output (trimmed to the test's prints):

```
subtest: sandboxed mesh-b reads mesh-a's seed
mesh-b sees mesh-a seed: 32cc3749…132323 real: 32cc3749…132323
subtest: unsandboxed mesh-a reads and rewrites mesh-b's state
mesh-a sees mesh-b seed: 6a66f26a…ede0fd8 real: 6a66f26a…ede0fd8
-rw-r--r-- 1 wayfinder wayfinder 2 Jan  2 06:41 /var/lib/mesh-b/planted
subtest: the stolen seed is self-key access to the other node
self-key as mesh-b with the seed mesh-a stole:
 node aa:51:38:24:1a:26
originators: 0
locked: no
…
subtest: a process with the login-mode dashboard's posture reads the provider's root seed
wayfinder-web sees root.seed: 1b8a080d…9c00d075 real: 1b8a080d…9c00d075
wayfinder-web sees mesh-b identity.seed: 6a66f26a…ede0fd8
root.seed after the dashboard's uid rewrote it:  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
-rw-r--r--  1 wayfinder wayfinder    2 Jan  2 06:41 planted-by-web
test script finished in 23.84s
```

The deployed CA's units, as evaluated at the same commit:

```sh
nix eval --json .#nixosConfigurations.wayfinder-ca.config.systemd.services.wayfinder-web.serviceConfig
# {"Environment":["RUST_LOG=info"],"ExecStart":"…","Group":"wayfinder","Restart":"always","RestartSec":"5s","User":"wayfinder"}
nix eval --json .#nixosConfigurations.wayfinder-ca.config.systemd.services.wayfinder.serviceConfig
# User=wayfinder, ProtectSystem=strict, ReadWritePaths=[/var/lib/wayfinder],
# ReadOnlyPaths=[-/var/lib/wayfinder/root.seed, -/var/lib/wayfinder/identity.seed, -/var/lib/wayfinder/cloudflared.json]
```

**Why it works:**
- `nix/modules/wayfinder.nix:677-678`: every node's unit is `User = "wayfinder"`. `BindPaths` (`:759-764`) mounts the node's own directory at `/var/lib/wayfinder` but leaves `/var/lib/<other>` in view. Its comment says it "keeps it off another node's identity"; it keeps only the default *paths* apart.
- `:653-664`: each `/var/lib/<name>` is 0755, owned by `wayfinder`. The seed is created 0600 (`bins/wayfinder-tap/src/main.rs:343-348`), which stops other users, not another node of the same user.
- `:685-695`: the privileged branch sets only capabilities, so `/var/lib` is writable there.
- `:560-561`: `wayfinder-web` is `User = "wayfinder"` "so the identity seed under /var/lib is readable", which static-credential mode needs and login mode does not. It has no `ProtectSystem`, `ProtectHome`, `CapabilityBoundingSet` or `NoNewPrivileges`.
- `nix/machines/wayfinder-ca/common.nix:39-41,91-95`: `root.seed` is 0400 owned by `wayfinder`, read-only only inside the node's unit.

**Accepted risk?** Design 65's "A router is trusted" covers a router's *traffic* (nothing proves a frame across it). It says nothing about one node's process reaching another's keys. The module's login-mode doc says login mode "is what makes an exposed dashboard safe in a way `identityPath` never is". This finding is the gap between that and the unit: an exposed dashboard still runs as the owner of the root seed.

**Limits:**
- Not tried: a real code-execution bug in either process. This is only the blast radius once there is one.
- Not run on x86_64, or against the real `wayfinder-web` binary's unit. The test uses `setpriv` to the same uid in the host namespace, which is what its unit gives it; the `nix eval` above is the evidence for the unit.
- The container path (`containers/`, docker-compose) was not examined. There the node and the `ctl-vpn` sidecar share the `state` volume by design.
- A machine with one node and no dashboard is not affected.

**Suggested fix (for the owner to decide):** a separate uid for each service: `User = name` (or `DynamicUser` with `StateDirectory`) for each node, and its own user for `wayfinder-web`. In login mode, the dashboard also gets the same sandbox the unprivileged node has, with no read access to `/var/lib/*`. Static-credential mode then needs the seed handed over explicitly (`LoadCredential=`) rather than by sharing a uid. `nix/tests/mesh-router.nix` is the natural place to assert that one node cannot read another's seed.

**Owner:** `agent::infra`. `nix/modules/wayfinder.nix` and `nix/machines/` are the infra lane (wf-r5on, wf-w0hr); nothing in the fix touches product code.

## Summary of Changes

Each node runs as its own user and the dashboard as a DynamicUser, so no
wayfinder process owns another's files.

- `nix/modules/wayfinder.nix`: `users.users.<name>` per node, the unit's
  `User = name`, `/var/lib/<name>` created `0700` owned by `<name>`, plus a
  tmpfiles `Z` that hands state from the old shared user to the node's own. A
  node named `wayfinder` (the CA, the orin) keeps the user it had.
- `wayfinder-web`: `DynamicUser`, no capabilities, the unprivileged node's
  sandbox. In static-credential mode systemd hands it the seed (and cert)
  through `LoadCredential` (`--identity %d/identity`).
- `nix/modules/wayfinder-headscale.nix`: `apiKey.owner` defaults to the node's
  user.
- Checked by `nix/tests/mesh-router.nix` (run in CI's `test-nixos` matrix):
  from inside each node's unit and the dashboard's, with its uid and no
  capabilities, nothing reads or writes another node's seed or a CA-style
  `root.seed`. The test also checks that state owned by the old user is handed
  over on upgrade.
