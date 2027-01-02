# A machine that runs no wayfinder software, plugged in behind one node, is
# reached from another node across the mesh. The router learns which node
# fronts the machine's MAC from the machine's first broadcast (its ARP request),
# as an Ethernet switch learns a port (`libs/wayfinder/src/hosts.rs`). Before
# that, a unicast to the machine was addressed to the machine's own MAC, which
# no relay has a route to, and was dropped.
#
# vlan 1 is the mesh (a `RawL2` link between the two nodes); vlan 2 is the
# cable between `bridge`'s spare NIC and the laptop. `bridge` carries the laptop
# on a `RawL2Egress`, the whole-frame passthrough a TAP bridged to a port would
# also give.
{ testers, lib }:
let
  mesh = {
    type = "RawL2";
    interface = "eth1";
    ethertype = lib.trivial.fromHexString "0xcafe";
  };
in
testers.nixosTest {
  name = "wayfinder-bridged-host";

  containers = {
    peer = {
      imports = [ ../modules/wayfinder.nix ];
      virtualisation.vlans = [ 1 ];
      services.wayfinder = {
        enable = true;
        packetCapture = false;
        nodes.wayfinder.config = {
          local_egress = {
            type = "Tap";
            device_name = "wayfinder0";
            ip_address = "10.77.0.1";
            netmask = "255.255.255.0";
          };
          server = {
            type = "Tls";
            addr = "127.0.0.1:7700";
          };
          links = [ mesh ];
        };
      };
    };

    bridge = {
      imports = [ ../modules/wayfinder.nix ];
      virtualisation.vlans = [ 1 ];
      virtualisation.interfaces.eth2 = {
        vlan = 2;
        assignIP = false;
      };
      services.wayfinder = {
        enable = true;
        packetCapture = false;
        nodes.wayfinder.config = {
          local_egress = {
            type = "RawL2Egress";
            interface = "eth2";
          };
          server = {
            type = "Tls";
            addr = "127.0.0.1:7700";
          };
          links = [ mesh ];
        };
      };
    };

    laptop = {
      virtualisation.vlans = [ ];
      virtualisation.interfaces.eth1 = {
        vlan = 2;
        assignIP = false;
      };
      networking.interfaces.eth1.ipv4.addresses = [
        {
          address = "10.77.0.50";
          prefixLength = 24;
        }
      ];
    };
  };

  testScript = ''
    start_all()
    peer.wait_for_unit("wayfinder.service")
    bridge.wait_for_unit("wayfinder.service")
    laptop.wait_for_unit("network.target")

    with subtest("the laptop reaches a node across the mesh"):
        laptop.wait_until_succeeds("ping -c 1 -W 2 10.77.0.1", timeout=120)

    with subtest("the node reaches the laptop, by unicast to the node fronting it"):
        peer.succeed("ping -c 3 -W 2 10.77.0.50")
  '';
}
