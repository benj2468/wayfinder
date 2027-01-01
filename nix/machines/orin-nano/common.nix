# Configuration shared by every way the Orin Nano gets built: the Jetson
# hardware itself and the wayfinder node it exists to run.
#
# Two configurations consume this — `installer.nix` (the live USB image) and
# `system.nix` (what lands on the NVMe). Anything that depends on how the disk
# is treated belongs in one of those, not here.
{ pkgs, ... }:
let
  bridgeTap = pkgs.writeShellApplication {
    name = "bridge-tap";
    runtimeInputs = [
      pkgs.gawk
      pkgs.gnused
      pkgs.iproute2
      pkgs.nftables
    ];
    text = builtins.readFile ./bridge-tap.sh;
  };
in
{
  imports = [
    ../../modules/wayfinder.nix
  ];

  programs.vim = {
    enable = true;
    defaultEditor = true;
  };

  services.wayfinder = {
    enable = true;
    web.enable = true;
    openFirewall = [ "br0" ];
    ethernetAccess = {
      enable = true;
      interface = "br0";
    };
    nodes.wayfinder.config = {
      local_egress = {
        type = "Tap";
        device_name = "wayfinder0";
      };
      server = {
        type = "Tls";
        addr = "0.0.0.0:7700";
      };
      links = [
        {
          type = "Ble";
          ogm = {
            i_min_ms = 1000;
            i_max_ms = 20000;
          };
          features = {
            tx_keepalive = {
              interval_ms = 5000;
            };
          };
        }
      ];
    };
  };

  # The mesh on the TAP, bridged with the Ethernet port. The bridge is declared
  # with the port alone and the TAP joins it once the node is up, so a node that
  # cannot start never takes the port's address (and with it SSH) down.
  networking.bridges.br0.interfaces = [ "enP8p1s0" ];
  systemd.services.wayfinder = {
    after = [ "br0-netdev.service" ];
    wants = [ "br0-netdev.service" ];
    # A rebuilt bridge has lost the TAP.
    partOf = [ "br0-netdev.service" ];
    serviceConfig.ExecStartPost = "${bridgeTap}/bin/bridge-tap wayfinder0 br0";
  };

  # The bridge takes its smallest port's MTU, the TAP's under encryption:
  # `TapConfig::DEFAULT_MTU` (1411) less `wayfinder_encrypt::OVERHEAD` (34).
  # Tell the machines on the port, since a bridge cannot. A test in
  # `bins/wayfinder-tap` fails if the two constants stop giving this number.
  services.dnsmasq.settings.dhcp-option = [ "option:mtu,1377" ];

  services.openssh = {
    enable = true;
    settings = {
      PermitRootLogin = "yes";
    };
  };

  hardware.bluetooth = {
    enable = true;
    settings.General = {
      Experimental = true;
      Privacy = "device";
    };
    powerOnBoot = true;
  };

  hardware.nvidia-jetpack = {
    enable = true;
    som = "orin-nano";
    carrierBoard = "devkit";
    majorVersion = "7";
    firmware.optee.supplicant.enable = false;
  };

  system.stateVersion = "26.05";
  nixpkgs = {
    buildPlatform.system = "aarch64-linux";
    hostPlatform.system = "aarch64-linux";
  };
}
