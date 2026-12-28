# One machine running two mesh nodes, and routing IP between their meshes
# (design 65 §2). `alice` is in mesh A and `bob` in mesh B, on separate
# segments, so the only way between them is through `router`.
#
# Two nodes on one machine fail quietly when they share state: the second reads
# the first's identity seed and joins its mesh under the same MAC address.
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
      config = mesh {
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

      services.wayfinder = {
        enable = true;
        packetCapture = false;
        config = mesh {
          device = "mesh-a";
          address = "10.1.0.1";
        };
        extraNodes = {
          b.config = mesh {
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
    units = ["wayfinder", "wayfinder-node-b", "wayfinder-node-sandboxed"]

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
            "systemctl show -p MainPID --value wayfinder-node-sandboxed.service"
        ).strip()
        router.succeed(f"grep -E '^CapBnd:\\s+0+$' /proc/{pid}/status")
  '';
}
