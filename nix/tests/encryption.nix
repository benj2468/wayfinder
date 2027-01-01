# End-to-end encryption between two mesh nodes that reach each other only
# through a third (design 70): it comes up from the certificates and the key
# swap alone, the relay reads no unicast, and revoking a node ends it.
#
# What a node seals, accepts and claims is unit-tested in
# `libs/wayfinder-encrypt`. What needs real machines is the TAP, the service's
# privileges and a real relay.
{ testers, lib }:
let
  node =
    {
      vlans,
      encrypt ? false,
      extra ? { },
    }:
    { pkgs, ... }:
    {
      imports = [ ../modules/wayfinder.nix ];

      virtualisation.vlans = vlans;
      environment.systemPackages = [ pkgs.tcpdump ];

      # Held back until the script has put the keys in place.
      systemd.services.wayfinder.wantedBy = lib.mkForce [ ];

      services.wayfinder = {
        enable = true;
        packetCapture = false;
        nodes.wayfinder.config = {
          local_egress = {
            type = "Tap";
            device_name = "wayfinder0";
          };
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
        // lib.optionalAttrs encrypt { encryption.ipv4_range = "10.64.0.0"; }
        // extra;
      };
    };
  member = vlan: {
    vlans = [ vlan ];
    encrypt = true;
    extra.auth = {
      seed_path = "/var/lib/wayfinder/identity.seed";
      cert_path = "/var/lib/wayfinder/node.cert";
      trust_anchor_path = "/var/lib/wayfinder/anchor";
    };
  };
in
testers.nixosTest {
  name = "wayfinder-encryption";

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

    def computed_address(machine):
        return machine.succeed(
            "ip -6 addr show dev wayfinder0 | grep -o 'fd21[0-9a-f:]*'"
        ).strip()

    def capture(name):
        relay.succeed(
            f"systemd-run --unit {name} --property Type=exec "
            f"tcpdump -i eth1 -U -s0 -w /tmp/{name}.pcap"
        )
        relay.wait_until_succeeds(f"test -s /tmp/{name}.pcap")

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

    with subtest("each node reaches the other at its computed address"):
        for machine in (alice, bob):
            machine.wait_until_succeeds(
                "ip -6 addr show dev wayfinder0 | grep fd21", timeout=60
            )
        b = computed_address(bob)
        alice.wait_until_succeeds(f"ping -c 1 -W 2 {b}", timeout=120)
        b4 = bob.succeed(
            "ip -4 -o addr show dev wayfinder0 | grep -o '10\\.[0-9.]*' | head -n1"
        ).strip()
        alice.wait_until_succeeds(f"ping -c 1 -W 2 {b4}", timeout=60)

    with subtest("traffic crosses the relay and the relay cannot read it"):
        # `-p` fills the pings with a pattern to look for in the capture.
        capture("sealed")
        alice.succeed(f"ping -c 5 -p 7365637265742121 {b}")
        relay.wait_until_succeeds("test $(stat -c %s /tmp/sealed.pcap) -gt 2000")
        relay.succeed("systemctl stop sealed")
        relay.fail("grep -a 'secret!!secret!!' /tmp/sealed.pcap")

        # Multicast is not sealed end to end, so the same pattern sent that way
        # is readable there: the search above can find what it looks for.
        capture("plain")
        alice.execute("ping -c 5 -p 7365637265742121 ff02::1%wayfinder0")
        relay.wait_until_succeeds("grep -a 'secret!!secret!!' /tmp/plain.pcap")

    with subtest("revoking a node ends its session"):
        mac = bob.succeed("cat /sys/class/net/wayfinder0/address").strip()
        relay.succeed(
            f"wayfinder-ctl --identity {state}/identity.seed provider revoke --mac {mac}"
        )
        alice.wait_until_fails(f"ping -c 1 -W 2 {b}", timeout=60)
  '';
}
