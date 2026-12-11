# The HIL rig: a Raspberry Pi running `libs/wayfinder-hil` as a self-hosted
# GitHub runner (design 43). Secrets and per-bench files live in `stateDir`,
# written by `scripts/hil-rig-secrets.sh`.
{
  config,
  pkgs,
  inputs,
  ...
}:
let
  stateDir = "/var/lib/hil-rig";

  # Root's only way in; dropping a key here can lock you out of the rig.
  operatorKeys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJnzxkEIglEd359gj7fUp48N3VnX7bVjBkVzrAuHdvOL"
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDIpz1QY/LidJUEHlU0exA55GnjFhxRgLFHHxkXhJ4NDjyHg/1u5E3+rr/dm/tpzObMDl7mlKotQCkXPW9vBpBPTPycRdshKuZQ4gzuLBWIGrVGNaZ+stdRehUb3wsJq1rbzG63rL3/GWBrtyVN39K157QAmwz66//RHqzE8DNbGrpUxX8LknMSbU/SAP4TvipzHoEHCl12qXRp4U5R/nLBPDNAgcLqYuB7zcbQt00LG3sKX8PCyV8UqKL+kPmVqlQJ4wjbf017Ua8aJYE4yfenjA/YpeCCLkRt0vmlHgMc/kojiIIqC0rYWvUcDlGCdWPMEXhU72vDHkNVWo5fzqEeWLvhiZGNeqZYepUBnPBlFas2GKUE7WSZ39jXZLSWsCg6qFMAWtqusa5TlRPk1dQcY4H8ALUJMPoK+36f16IRdqwpM2rKzZp5FaUkim+nzcpYu3wBLgi4kQr4Nz7PFIUglhdWD0kjFqjJCoon2bdqgCSBGqLZHWbaJ5zkZEeEk6k="
  ];
in
{
  networking.hostName = "wayfinder-hil";
  time.timeZone = "UTC";

  systemd.tmpfiles.settings."10-hil-rig".${stateDir}.d = {
    mode = "0755";
    user = "root";
    group = "root";
  };

  users.groups.hil = { };
  users.users.hil = {
    isSystemUser = true;
    group = "hil";
  };

  services.udev.extraRules = ''
    # SEGGER J-Link, ST-LINK, Nordic.
    SUBSYSTEM=="usb", ATTR{idVendor}=="1366", GROUP="hil", MODE="0660"
    SUBSYSTEM=="usb", ATTR{idVendor}=="0483", GROUP="hil", MODE="0660"
    SUBSYSTEM=="usb", ATTR{idVendor}=="1915", GROUP="hil", MODE="0660"

    # Management ports and the RYLR998's UART adapter.
    SUBSYSTEM=="tty", KERNEL=="ttyACM[0-9]*", GROUP="hil", MODE="0660"
    SUBSYSTEM=="tty", KERNEL=="ttyUSB[0-9]*", GROUP="hil", MODE="0660"

    # The external hub for `uhubctl`, which on Linux 6.0+ needs its sysfs port
    # `disable` files. Vendor 0424 is the Pi's own hub, which also carries the
    # Ethernet; switching it takes the rig offline.
    #
    # The port files hang off the hub's interface, not the hub device
    # (`1-1.2.4/1-1.2.4:1.0/1-1.2.4-port4/disable`), hence the `*/`. Without
    # them uhubctl still switches through a control request on the device node,
    # but the kernel re-powers the port within about a second, against seven
    # with them.
    SUBSYSTEM=="usb", DRIVER=="usb", KERNEL=="1-1.*", ATTR{bDeviceClass}=="09", ATTR{idVendor}!="0424", \
      GROUP="hil", MODE="0660", \
      RUN+="${pkgs.runtimeShell} -c '${pkgs.coreutils}/bin/chgrp hil $sys$devpath/*/*-port*/disable; ${pkgs.coreutils}/bin/chmod g+w $sys$devpath/*/*-port*/disable'"
  '';

  services.github-runners.hil = {
    enable = true;
    url = "https://github.com/benj2468/wayfinder";
    name = config.networking.hostName;
    tokenFile = "${stateDir}/github-runner.token";
    extraLabels = [ "hardware" ];
    ephemeral = true;
    replace = true;

    # Pinned separately: a runner GitHub has deprecated registers but never
    # gets a job. See `nixpkgs-github-runner` in `flake.nix`.
    package =
      inputs.nixpkgs-github-runner.legacyPackages.${pkgs.stdenv.hostPlatform.system}.github-runner;

    user = "hil";
    group = "hil";

    extraPackages = with pkgs; [
      config.nix.package
      cargo-nextest
      probe-rs-tools
      uhubctl
    ];

    extraEnvironment.WAYFINDER_HIL_CONFIG = "${stateDir}/hil.toml";

    serviceOverrides = {
      PrivateDevices = false;
      DeviceAllow = [
        "char-usb_device rw"
        "char-ttyACM rw"
        "char-ttyUSB rw"
      ];
      # `uhubctl` writes the hub's port `disable` files under /sys.
      ProtectKernelTunables = false;
      # Otherwise the udev group ownership above maps to `nobody`.
      PrivateUsers = false;
    };
  };

  # The Pi 3 has no RTC: it boots on the mtime of timesyncd's clock file, which
  # nothing touches under chrony, so every boot starts at the same stale time.
  # GitHub refuses the session the runner signs on that clock ("the runner
  # registration has been deleted"), leaving the unit failed. Hold the runner
  # until chrony (`dut-network.nix`) has synced. This is chrony's own
  # `chrony-wait.service`, which nixpkgs does not ship; `systemd-time-wait-sync`
  # only ever hears from timesyncd, so with chrony it waits forever.
  systemd.services.chrony-wait = {
    description = "Wait for chrony to synchronize the system clock";
    requires = [ "chronyd.service" ];
    after = [ "chronyd.service" ];
    before = [ "time-sync.target" ];
    wantedBy = [ "time-sync.target" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${config.services.chrony.package}/bin/chronyc waitsync 0 0.1 0.0 1";
      TimeoutStartSec = 180;
      StandardOutput = "null";
    };
  };
  systemd.services.github-runner-hil = {
    wants = [ "time-sync.target" ];
    after = [ "time-sync.target" ];
  };

  nix.settings = {
    experimental-features = [
      "nix-command"
      "flakes"
    ];
    # Never build on a 1 GB board: a cache miss is an error.
    max-jobs = 0;
    always-allow-substitutes = true;
  };

  nix.extraOptions = ''
    !include ${stateDir}/nix-cache.conf
  '';
  systemd.services.nix-daemon.serviceConfig.EnvironmentFile = "-${stateDir}/r2-read.env";

  nix.gc = {
    automatic = true;
    dates = "weekly";
    options = "--delete-older-than 14d";
  };

  services.tailscale.enable = true;

  services.openssh = {
    enable = true;
    # SSH is opened per interface below, never on the DUT segment.
    openFirewall = false;
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      PermitRootLogin = "prohibit-password";
    };
  };
  users.users.root.openssh.authorizedKeys.keys = operatorKeys;

  networking.firewall = {
    enable = true;
    trustedInterfaces = [ "tailscale0" ];
    # The Pi 3's onboard Ethernet, so a fresh card can be reached for `tailscale up`.
    interfaces.enu1u1.allowedTCPPorts = [ 22 ];
  };

  environment.systemPackages = with pkgs; [
    probe-rs-tools
    uhubctl
    usbutils
    wayfinder-ctl
    wayfinder-tui
    (writeShellApplication {
      name = "hil-discover";
      runtimeInputs = [
        coreutils
        gawk
      ];
      text = builtins.readFile ../../../scripts/hil-discover.sh;
    })
  ];

  system.stateVersion = "26.05";
}
