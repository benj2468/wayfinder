# The HIL rig: a Raspberry Pi running `libs/wayfinder-hil` (design 43). Jobs
# arrive over SSH from an operator's machine (`nix run .#hil`, `hil-run.nix`),
# never from a CI service. Secrets and per-bench files live in `stateDir`,
# written by `scripts/hil-rig-secrets.sh`.
{
  config,
  pkgs,
  ...
}:
let
  stateDir = "/var/lib/hil-rig";

  # Root's only way in; dropping a key here can lock you out of the rig.
  operatorKeys = import ./operator-keys.nix;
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
    # SEGGER J-Link, ST-LINK, Nordic, and the ESP32-S3's on-die USB-JTAG
    # (303a:1001), which `probe-rs` resets it through (wf-360).
    SUBSYSTEM=="usb", ATTR{idVendor}=="1366", GROUP="hil", MODE="0660"
    SUBSYSTEM=="usb", ATTR{idVendor}=="0483", GROUP="hil", MODE="0660"
    SUBSYSTEM=="usb", ATTR{idVendor}=="1915", GROUP="hil", MODE="0660"
    SUBSYSTEM=="usb", ATTR{idVendor}=="303a", ATTR{idProduct}=="1001", GROUP="hil", MODE="0660"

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
    # The ESP boards are flashed over their ROM serial bootloader, not a probe
    # (`espflash flash --chip <part> --partition-table partitions.csv`, with
    # the `partitions.csv` `firmware-hil` carries beside each ESP image).
    # On PATH for hand flashing until `hil flash` can write an ESP board (wf-360).
    espflash
    probe-rs-tools
    uhubctl
    usbutils
    wayfinder-ctl
    wayfinder-tui
    # `hil discover` drafts a `hil.toml` for what is plugged in.
    wayfinder-hil
  ];

  system.stateVersion = "26.05";
}
