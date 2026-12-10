# A private Ethernet segment for Linux DUTs (design 43 §4.6). The Pi serves
# DHCP and NTP on it and does not route, so a DUT reaches nothing else.
{ ... }:
let
  # The USB-Ethernet adapter (RTL8156). The Pi's own NIC is `smsc95xx`.
  adapterDriver = "r8152";

  # DUT reservations, `<mac>,<ip>,<name>` per line, provisioned on the rig.
  # `systemctl reload dnsmasq` re-reads it.
  dhcpHosts = "/var/lib/hil-rig/dhcp-hosts";

  iface = "dut0";
  prefix = "10.77.0";
in
{
  systemd.network.links."10-${iface}" = {
    matchConfig.Driver = adapterDriver;
    linkConfig.Name = iface;
  };

  networking.interfaces.${iface}.ipv4.addresses = [
    {
      address = "${prefix}.1";
      prefixLength = 24;
    }
  ];
  networking.dhcpcd.denyInterfaces = [ iface ];

  services.dnsmasq = {
    enable = true;
    resolveLocalQueries = false;
    settings = {
      interface = iface;
      # Binds dut0 whenever the adapter appears.
      bind-dynamic = true;
      # DHCP only, no DNS.
      port = 0;
      dhcp-range = "${prefix}.100,${prefix}.199,12h";
      # No default route: the Pi does not forward.
      dhcp-option = [
        "option:router"
        "option:ntp-server,${prefix}.1"
      ];
      dhcp-hostsfile = dhcpHosts;
    };
  };

  # chrony, unlike timesyncd, can serve time as well as sync it.
  services.timesyncd.enable = false;
  services.chrony = {
    enable = true;
    extraConfig = ''
      allow ${prefix}.0/24
    '';
  };

  # The segment's isolation depends on this.
  boot.kernel.sysctl = {
    "net.ipv4.ip_forward" = 0;
    "net.ipv6.conf.all.forwarding" = 0;
  };

  networking.firewall.interfaces.${iface}.allowedUDPPorts = [
    67
    123
  ];

  systemd.tmpfiles.settings."10-hil-rig-dut".${dhcpHosts}.f = {
    mode = "0644";
    user = "root";
    group = "root";
  };
}
