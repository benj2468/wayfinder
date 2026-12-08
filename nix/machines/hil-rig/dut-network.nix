# The rig's private Ethernet segment for Linux devices under test — today the
# NanoPi (design 43 §4.6), through a USB-Ethernet adapter on the Pi and,
# later, a switch.
#
# A segment of its own rather than the home LAN because a device under test
# runs branch builds (design 43 §6.2). The Pi is the segment's only router,
# and it does not route: IP forwarding is off and nothing is NATed, so a DUT
# can reach the Pi's DHCP and NTP and nothing else — not the LAN, not the
# internet. The harness reaches *it*, outbound from the Pi, over SSH (deploy)
# and the management API (tests).
#
# Time comes from the Pi rather than a pool: the DUT needs an NTP-disciplined
# clock for the `adjtimex` path design 43 §4.6 wants exercised, and serving it
# here is what lets that work without the segment touching the internet.
{ ... }:
let
  # The USB-Ethernet adapter (an RTL8156), pinned by MAC so the segment keeps
  # its name whichever USB port the adapter is in. A replacement adapter
  # needs its MAC here.
  adapterMac = "8c:ae:4c:b9:0e:57";

  iface = "dut0";
  prefix = "10.77.0";
in
{
  systemd.network.links."10-${iface}" = {
    matchConfig.PermanentMACAddress = adapterMac;
    linkConfig.Name = iface;
  };

  networking.interfaces.${iface}.ipv4.addresses = [
    {
      address = "${prefix}.1";
      prefixLength = 24;
    }
  ];
  # The Pi is this segment's DHCP server, never one of its clients.
  networking.dhcpcd.denyInterfaces = [ iface ];

  services.dnsmasq = {
    enable = true;
    # Not this box's resolver: dnsmasq here only hands out leases.
    resolveLocalQueries = false;
    settings = {
      interface = iface;
      bind-interfaces = true;
      # No DNS at all — a DUT has nothing to resolve on a segment that reaches
      # nothing.
      port = 0;
      dhcp-range = "${prefix}.100,${prefix}.199,12h";
      # No default route: the Pi does not forward, and handing one out would
      # only make a DUT wait on timeouts instead of failing at once.
      dhcp-option = [
        "option:router"
        "option:ntp-server,${prefix}.1"
      ];
      # Fixed addresses for the DUTs `hil.toml` names (`[[host]] address`).
      dhcp-host = [
        # The NanoPi. Its MAC is locally administered, which on these boards
        # can mean regenerated every boot; if it changes, it lands in the
        # dynamic range instead and this line needs the board's real one.
        "a2:a1:3e:58:6e:7c,${prefix}.10,nanopi"
      ];
    };
  };

  # chrony rather than timesyncd because it can serve as well as sync.
  services.timesyncd.enable = false;
  services.chrony = {
    enable = true;
    extraConfig = ''
      allow ${prefix}.0/24
    '';
  };

  # The isolation above rests on the Pi not routing, so it is stated rather
  # than left to the kernel default — which anything that once ran here
  # (docker did, on this box) can have flipped and left flipped until a reboot.
  boot.kernel.sysctl = {
    "net.ipv4.ip_forward" = 0;
    "net.ipv6.conf.all.forwarding" = 0;
  };

  # DHCP and NTP from the segment; everything else on it is dropped.
  networking.firewall.interfaces.${iface}.allowedUDPPorts = [
    67
    123
  ];
}
