# WireGuard between two mesh nodes that reach each other only through a third
# (design 70): the tunnel comes up from the certificates alone, the relay sees
# none of what goes through it, and revoking a node ends it.
#
# The peers a node chooses are unit-tested in `libs/wayfinder-wireguard`. What
# needs real machines is the kernel, the service's privileges and the firewall
# rule in `nix/modules/wayfinder.nix`.
#
# The host kernel has to have the `wireguard` module: a container shares it.
{ testers, lib }:
let
  node =
    {
      vlans,
      wireguard ? false,
      extra ? { },
    }:
    { pkgs, ... }:
    {
      imports = [ ../modules/wayfinder.nix ];

      virtualisation.vlans = vlans;
      environment.systemPackages = [
        pkgs.wireguard-tools
        pkgs.tcpdump
      ];

      # Held back until the script has put the keys in place.
      systemd.services.wayfinder.wantedBy = lib.mkForce [ ];

      services.wayfinder = {
        enable = true;
        packetCapture = false;
        nodes.wayfinder.config = {
          local_egress = {
            type = "Tap";
            device_name = "wayfinder0";
          }
          // lib.optionalAttrs wireguard { wireguard = { }; };
          server = {
            type = "Tls";
            addr = "127.0.0.1:7700";
          };
          # Nothing here has a time source.
          require_time_sync = false;
          links = lib.imap1 (i: _: {
            type = "RawL2";
            interface = "eth${toString i}";
            ethertype = lib.trivial.fromHexString "0xfafa";
          }) vlans;
        }
        // extra;
      };
    };
  member = vlan: {
    vlans = [ vlan ];
    wireguard = true;
    extra.auth = {
      seed_path = "/var/lib/wayfinder/identity.seed";
      cert_path = "/var/lib/wayfinder/node.cert";
      trust_anchor_path = "/var/lib/wayfinder/anchor";
    };
  };
in
testers.nixosTest {
  name = "wayfinder-wireguard";

  containers = {
    alice = node (member 1);
    bob = node (member 2);
    # The only path between them, and the mesh's certificate authority.
    relay = node {
      vlans = [
        1
        2
      ];
      extra = {
        auth.seed_path = "/var/lib/wayfinder/identity.seed";
        provider = {
          root_seed_path = "/var/lib/wayfinder/root.seed";
          mesh_id = 7;
          cert_ttl_secs = 31536000;
        };
      };
    };
  };

  testScript = ''
    state = "/var/lib/wayfinder"

    def copy(name, machine, path):
        data = relay.succeed(f"base64 -w0 {name}").strip()
        machine.succeed(f"echo {data} | base64 -d > {path}")

    def start(machine):
        machine.succeed(f"chown wayfinder:wayfinder {state}/*")
        machine.succeed("systemctl start wayfinder.service")

    def tunnel_address(machine):
        return machine.succeed(
            "ip -6 addr show dev wfe0 | grep -o 'fd21[0-9a-f:]*'"
        ).strip()

    start_all()
    for machine in (relay, alice, bob):
        machine.wait_for_unit("multi-user.target")

    relay.succeed(
        "wayfinder-ctl cert init-ca --mesh-id 7 --generate "
        f"--out-seed {state}/root.seed --out-anchor /tmp/anchor"
    )
    relay.succeed(f"wayfinder-ctl cert keygen --out-seed {state}/identity.seed")
    now = int(relay.succeed("date +%s").strip())
    for name, machine in (("alice", alice), ("bob", bob)):
        relay.succeed(f"wayfinder-ctl cert keygen --out-seed /tmp/{name}.seed")
        relay.succeed(
            f"wayfinder-ctl cert issue --ca-seed {state}/root.seed --mesh-id 7 "
            f"--node-seed /tmp/{name}.seed --not-before {now - 3600} "
            f"--not-after {now + 31536000} --out-cert /tmp/{name}.cert"
        )
        copy(f"/tmp/{name}.seed", machine, f"{state}/identity.seed")
        copy(f"/tmp/{name}.cert", machine, f"{state}/node.cert")
        copy("/tmp/anchor", machine, f"{state}/anchor")
    for machine in (relay, alice, bob):
        start(machine)

    with subtest("each node makes the other a peer"):
        alice.wait_until_succeeds("ip -6 addr show dev wfe0 | grep fd21", timeout=60)
        bob.wait_until_succeeds("ip -6 addr show dev wfe0 | grep fd21", timeout=60)
        a, b = tunnel_address(alice), tunnel_address(bob)
        alice.wait_until_succeeds(f"wg show wfe0 allowed-ips | grep {b}", timeout=120)
        bob.wait_until_succeeds(f"wg show wfe0 allowed-ips | grep {a}", timeout=120)

    with subtest("traffic crosses the relay and the relay cannot read it"):
        # `-p` fills the pings with a pattern to look for in the capture.
        relay.succeed(
            "systemd-run --unit capture --property Type=exec "
            "tcpdump -i eth1 -U -s0 -w /tmp/relay.pcap"
        )
        relay.wait_until_succeeds("test -s /tmp/relay.pcap")
        alice.succeed(f"ping -c 5 -p 7365637265742121 {b}")
        relay.wait_until_succeeds("test $(stat -c %s /tmp/relay.pcap) -gt 2000")
        relay.succeed("systemctl stop capture")
        relay.fail("grep -a 'secret!!secret!!' /tmp/relay.pcap")

        # The same ping outside the tunnel is readable there, so the search
        # above can find what it looks for.
        relay.succeed(
            "systemd-run --unit capture2 --property Type=exec "
            "tcpdump -i eth1 -U -s0 -w /tmp/plain.pcap"
        )
        relay.wait_until_succeeds("test -s /tmp/plain.pcap")
        outer = bob.succeed(
            "ip -6 addr show dev wayfinder0 | grep -o 'fe80[0-9a-f:]*'"
        ).strip()
        alice.succeed(f"ping -c 5 -p 7365637265742121 {outer}%wayfinder0")
        relay.wait_until_succeeds("grep -a 'secret!!secret!!' /tmp/plain.pcap")

    with subtest("revoking a node ends its tunnel"):
        mac = bob.succeed("cat /sys/class/net/wayfinder0/address").strip()
        relay.succeed(
            f"wayfinder-ctl --identity {state}/identity.seed provider revoke --mac {mac}"
        )
        alice.wait_until_fails(f"wg show wfe0 allowed-ips | grep {b}", timeout=60)
        alice.fail(f"ping -c 2 -W 2 {b}")

    with subtest("stopping the node removes the interface"):
        alice.succeed("systemctl stop wayfinder.service")
        alice.fail("ip link show wfe0")
  '';
}
