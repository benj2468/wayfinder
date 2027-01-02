# One machine running two mesh nodes, and routing IP between their meshes
# (design 65 §2). `alice` is in mesh A and `bob` in mesh B, on separate
# segments, so the only way between them is through `router`.
#
# Two nodes on one machine fail quietly when they share state: the second reads
# the first's identity seed and joins its mesh under the same MAC address.
# Nor may one reach the other's on purpose: a compromised node, or the
# dashboard beside them, must not read or write another node's state (wf-vyxw).
{ testers, lib }:
let
  # One node: a TAP at `address`, and a raw link on `interface`.
  mesh =
    {
      device,
      address,
      interface ? "eth1",
      port ? 7700,
    }:
    {
      local_egress = {
        type = "Tap";
        device_name = device;
        ip_address = address;
        netmask = "255.255.255.0";
      };
      server = {
        type = "Tls";
        addr = "127.0.0.1:${toString port}";
      };
      links = [
        {
          type = "RawL2";
          inherit interface;
          ethertype = lib.trivial.fromHexString "0xcafe";
        }
      ];
    };

  host = vlan: address: {
    imports = [ ../modules/wayfinder.nix ];
    virtualisation.vlans = [ vlan ];
    services.wayfinder = {
      enable = true;
      packetCapture = false;
      nodes.wayfinder.config = mesh {
        device = "wayfinder0";
        inherit address;
      };
    };
  };
in
testers.nixosTest {
  name = "wayfinder-mesh-router";

  containers = {
    alice = host 1 "10.1.0.2";
    bob = host 2 "10.2.0.2";

    router = {
      imports = [ ../modules/wayfinder.nix ];
      virtualisation.vlans = [
        1
        2
      ];
      boot.kernel.sysctl."net.ipv4.ip_forward" = 1;

      # The dashboard in login mode, with its binary swapped for a process that
      # only waits: what is checked is the unit's posture, not the dashboard.
      nixpkgs.overlays = [
        (final: _: { wayfinder-web = final.writeShellScriptBin "wayfinder-web" "exec sleep infinity"; })
      ];

      services.wayfinder = {
        web = {
          enable = true;
          provider = "127.0.0.1:7702";
          nodeKey = lib.strings.replicate 64 "0";
        };

        enable = true;
        packetCapture = false;
        nodes = {
          mesh-a.config = mesh {
            device = "mesh-a";
            address = "10.1.0.1";
          };
          mesh-b.config = mesh {
            device = "mesh-b";
            address = "10.2.0.1";
            interface = "eth2";
            port = 7701;
          };
          # No carrier that needs privilege, so this one runs in the sandbox,
          # where its state directory is the only place it can write.
          sandboxed.config.server = {
            type = "Tls";
            addr = "127.0.0.1:7702";
          };
        };
      };
    };
  };

  testScript = ''
    units = ["mesh-a", "mesh-b", "sandboxed"]

    start_all()
    for machine in (alice, bob):
        machine.wait_for_unit("wayfinder.service")
    for unit in units:
        router.wait_for_unit(f"{unit}.service")

    def seeds():
        return [
            router.succeed(f"sha256sum < /var/lib/{unit}/identity.seed") for unit in units
        ]

    with subtest("each node has its own identity and management port"):
        before = seeds()
        assert len(set(before)) == len(units), before
        # A node takes only its own seed, so each answer is from that node.
        for port, unit in zip((7700, 7701, 7702), units):
            router.succeed(
                f"wayfinder-ctl --connect 127.0.0.1:{port} "
                f"--identity /var/lib/{unit}/identity.seed node-info"
            )

    with subtest("a ping crosses from one mesh to the other"):
        alice.succeed("ip route add 10.2.0.0/24 via 10.1.0.1")
        bob.succeed("ip route add 10.1.0.0/24 via 10.2.0.1")
        alice.wait_until_succeeds("ping -c 1 -W 2 10.2.0.2", timeout=120)
        # One hop off the TTL: the router's IP stack forwarded it.
        alice.succeed("ping -c 3 10.2.0.2 | grep 'ttl=63'")

    with subtest("identities survive a restart"):
        router.succeed("systemctl restart " + " ".join(units))
        assert seeds() == before

    with subtest("a node with no privileged carrier has no capabilities"):
        pid = router.succeed(
            "systemctl show -p MainPID --value sandboxed.service"
        ).strip()
        router.succeed(f"grep -E '^CapBnd:\\s+0+$' /proc/{pid}/status")

    # Run `cmd` as a compromised process of `unit` would: in its mount
    # namespace, with its uid and groups, and no capabilities.
    def inside(unit, cmd):
        pid = router.succeed(f"systemctl show -p MainPID --value {unit}.service").strip()
        status = router.succeed(f"cat /proc/{pid}/status")
        field = lambda name: next(
            line.split()[1:] for line in status.splitlines() if line.startswith(name + ":")
        )
        uid, gid, groups = field("Uid")[0], field("Gid")[0], field("Groups")
        groups = f"--groups={','.join(groups)}" if groups else "--clear-groups"
        return (
            f"nsenter -t {pid} -m -- setpriv --reuid={uid} --regid={gid} {groups} "
            f"--inh-caps=-all --bounding-set=-all -- {cmd}"
        )

    # The cloud CA's layout: the mesh root, 0400, owned by its node's user.
    owner = router.succeed("stat -c %U:%G /var/lib/sandboxed").strip()
    router.succeed(
        f"head -c 32 /dev/urandom > /root/root.seed && "
        f"install -m 0400 -o {owner.split(':')[0]} -g {owner.split(':')[1]} "
        f"/root/root.seed /var/lib/sandboxed/root.seed"
    )

    with subtest("each service reaches its own state"):
        # Also proves `inside` works, so a refusal below is the unit's doing.
        for unit in units:
            router.succeed(inside(unit, "cat /var/lib/wayfinder/identity.seed > /dev/null"))
            router.succeed(inside(unit, "touch /var/lib/wayfinder/probe"))
        router.succeed(inside("wayfinder-web", "true"))

    with subtest("no service reads or writes another node's state"):
        for attacker in units + ["wayfinder-web"]:
            for victim in units:
                if victim == attacker:
                    continue
                router.fail(inside(attacker, f"cat /var/lib/{victim}/identity.seed > /dev/null"))
                router.fail(inside(attacker, f"touch /var/lib/{victim}/planted"))
            if attacker != "sandboxed":
                router.fail(inside(attacker, "cat /var/lib/sandboxed/root.seed > /dev/null"))

    with subtest("state owned by the old shared user is handed to its node"):
        seed = router.succeed("sha256sum < /var/lib/mesh-a/identity.seed")
        router.succeed("systemctl stop mesh-a && chown -R root:root /var/lib/mesh-a")
        router.succeed("systemd-tmpfiles --create --prefix /var/lib/mesh-a")
        router.succeed("systemctl start mesh-a")
        router.wait_for_unit("mesh-a.service")
        assert router.succeed("sha256sum < /var/lib/mesh-a/identity.seed") == seed
        router.succeed("test $(stat -c %U /var/lib/mesh-a/identity.seed) = mesh-a")
  '';
}
