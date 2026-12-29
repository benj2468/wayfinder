# Configuration shared by every way the Orin Nano gets built: the Jetson
# hardware itself and the wayfinder node it exists to run.
#
# Two configurations consume this — `installer.nix` (the live USB image) and
# `system.nix` (what lands on the NVMe). Anything that depends on how the disk
# is treated belongs in one of those, not here.
{ lib, ... }: {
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
    openFirewall = [ "enP8p1s0" ];
    ethernetAccess = {
      enable = true;
      interface = "enP8p1s0";
    };
    nodes.wayfinder.config = {
      local_egress = {
        type = "RawL2Egress";
        interface = "enP8p1s0";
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

  # `local_egress.wireguard` needs the kernel's WireGuard, and nothing that
  # builds this kernel turns it on: not the arm64 `defconfig`, not nixpkgs'
  # common config, and not jetpack-nixos, which also sets `autoModules = false`,
  # so an option nobody names stays off. The kernel loads the module by itself
  # the first time a WireGuard interface is created.
  #
  # Here rather than in `system.nix` so that the installer and the system it
  # installs keep sharing one kernel build.
  boot.kernelPatches = [
    {
      name = "wireguard";
      patch = null;
      structuredExtraConfig.WIREGUARD = lib.kernel.module;
    }
  ];

  system.stateVersion = "26.05";
  nixpkgs = {
    buildPlatform.system = "aarch64-linux";
    hostPlatform.system = "aarch64-linux";
  };
}
