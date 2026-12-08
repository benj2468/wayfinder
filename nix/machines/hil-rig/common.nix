# The hardware-in-the-loop rig: the Raspberry Pi the boards are plugged into,
# running `libs/wayfinder-hil` as a self-hosted GitHub runner. Design 43
# (`docs/design/43-hil-rack.md`) is the argument for every choice here; this
# file is its §4.3.
#
# Three properties the configuration exists to hold, each from that design's
# goals:
#
# - **Outbound only.** The runner long-polls GitHub, Nix substitutes from the
#   caches, Tailscale dials its coordinator. Nothing listens on the LAN: `sshd`
#   is reachable over the tailnet and nowhere else.
# - **The Pi never builds.** `max-jobs = 0` makes a path missing from the
#   binary cache an error rather than a compile on a 1 GB board. Its own system
#   arrives the same way — CI builds this configuration's toplevel and the Pi
#   substitutes it (design 43 §4.3, "Updating the Pi's own system").
# - **Jobs run unprivileged.** The runner is the `hil` user, which reaches the
#   probes, serial ports and hub through udev group ownership and has no sudo.
#
# **Secrets and per-bench values are not in this repo.** They live under
# `stateDir`, and reach it one of two ways: dropped onto the SD card's FAT
# partition before first boot (see `importFromCard`), or `scp`'d over the
# tailnet afterwards. Not in Nix, because the store is world-readable; and the
# cache's address is not here either, since it names a personal domain this
# public repository has stopped carrying.
{
  config,
  lib,
  pkgs,
  inputs,
  ...
}:
let
  # Root-owned. The directory itself is traversable so the two non-secret
  # files in it (`nix-cache.conf`, `hil.toml`) can be read by every Nix client
  # and by the runner; each secret is mode 0400 on its own.
  stateDir = "/var/lib/hil-rig";

  # What an operator provisions into `stateDir`, and the mode each lands with.
  provisioned = {
    # A fine-grained PAT scoped to this repository with "Administration:
    # read and write" — what registering a runner needs. A PAT rather than a
    # registration token because the runner is ephemeral: it re-registers after
    # every job, and a registration token is dead an hour after it is minted.
    "github-runner.token" = "0400";

    # `AWS_ACCESS_KEY_ID=…` / `AWS_SECRET_ACCESS_KEY=…` for a **read-only** R2
    # token on the binary cache bucket. Given to `nix-daemon` alone, which is
    # what substitutes; the `hil` user, and so every job, cannot read it
    # (design 43 §6.1).
    "r2-read.env" = "0400";

    # Two lines, the same values `ci.yml` reads from the `NIX_CACHE_URL` and
    # `NIX_CACHE_PUBLIC_KEY` repository variables:
    #
    #     extra-substituters = s3://<bucket>?endpoint=<account>.r2.cloudflarestorage.com&region=auto
    #     extra-trusted-public-keys = <name>:<base64>
    #
    # Not a secret, but readable by every Nix client on the box rather than
    # 0400: a client that cannot read an `!include` is an error, not a skip.
    "nix-cache.conf" = "0644";

    # The board inventory (`example.hil.toml`, filled in for this rack). The
    # wiring is per-bench, so it is provisioned like the rest rather than
    # committed — design 21 keeps `hil.toml` gitignored for the same reason.
    "hil.toml" = "0644";

    # A Tailscale pre-auth key, consumed once on first boot. Mint it
    # single-use with a short expiry: it is the one secret expected to sit on
    # the card's FAT partition, and FAT's delete does not scrub.
    "tailscale.key" = "0400";
  };

  # The operator's way in, over the tailnet: the key the cloud CA authorises
  # (see `nix/machines/wayfinder-ca/common.nix`), and the one the rig's
  # operator already reaches it with. This is root's only way in — there is no
  # other login on the box — so dropping a key here is how one loses the rig.
  operatorKeys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJnzxkEIglEd359gj7fUp48N3VnX7bVjBkVzrAuHdvOL"
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDIpz1QY/LidJUEHlU0exA55GnjFhxRgLFHHxkXhJ4NDjyHg/1u5E3+rr/dm/tpzObMDl7mlKotQCkXPW9vBpBPTPycRdshKuZQ4gzuLBWIGrVGNaZ+stdRehUb3wsJq1rbzG63rL3/GWBrtyVN39K157QAmwz66//RHqzE8DNbGrpUxX8LknMSbU/SAP4TvipzHoEHCl12qXRp4U5R/nLBPDNAgcLqYuB7zcbQt00LG3sKX8PCyV8UqKL+kPmVqlQJ4wjbf017Ua8aJYE4yfenjA/YpeCCLkRt0vmlHgMc/kojiIIqC0rYWvUcDlGCdWPMEXhU72vDHkNVWo5fzqEeWLvhiZGNeqZYepUBnPBlFas2GKUE7WSZ39jXZLSWsCg6qFMAWtqusa5TlRPk1dQcY4H8ALUJMPoK+36f16IRdqwpM2rKzZp5FaUkim+nzcpYu3wBLgi4kQr4Nz7PFIUglhdWD0kjFqjJCoon2bdqgCSBGqLZHWbaJ5zkZEeEk6k="
  ];

  # Move anything in `provisioned` that an operator left on the SD card's FAT
  # partition into `stateDir`, and delete it from the card.
  #
  # The FAT partition is the one part of a freshly flashed card a laptop can
  # write without an ext4 driver, which makes "copy these files onto the card,
  # put it in the Pi" the whole of first-boot provisioning: the Pi joins the
  # tailnet and registers its runner with nobody at a console. On every later
  # boot the card holds nothing and this does nothing, and it is also how a
  # rotated secret gets onto a rig whose tailnet access is the thing that
  # broke.
  importFromCard = pkgs.writeShellScript "hil-rig-import" ''
    set -eu
    mnt=/boot/firmware
    mounted=
    if ! ${pkgs.util-linux}/bin/mountpoint -q "$mnt"; then
      # `noauto` in the image's fstab: nothing mounts it unless asked, and on
      # a card not flashed from this image nothing has made the directory.
      ${pkgs.coreutils}/bin/mkdir -p "$mnt"
      ${pkgs.util-linux}/bin/mount "$mnt" || exit 0
      mounted=1
    fi
    ${lib.concatStrings (
      lib.mapAttrsToList (name: mode: ''
        if [ -f "$mnt/${name}" ]; then
          ${pkgs.coreutils}/bin/install -m ${mode} -o root -g root "$mnt/${name}" ${stateDir}/${name}
          ${pkgs.coreutils}/bin/rm -f "$mnt/${name}"
          echo "imported ${name} from the SD card"
        fi
      '') provisioned
    )}
    ${pkgs.coreutils}/bin/sync
    if [ -n "$mounted" ]; then ${pkgs.util-linux}/bin/umount "$mnt"; fi
  '';
in
{
  networking.hostName = "golda";
  time.timeZone = "UTC";

  systemd.tmpfiles.settings."10-hil-rig".${stateDir}.d = {
    mode = "0755";
    user = "root";
    group = "root";
  };

  systemd.services.hil-rig-import = {
    description = "Import HIL rig secrets left on the SD card's FAT partition";
    wantedBy = [ "multi-user.target" ];
    # Everything that reads one of the files has to start after it is there.
    before = [
      "nix-daemon.service"
      "tailscaled-autoconnect.service"
      "github-runner-hil.service"
    ];
    after = [ "systemd-tmpfiles-setup.service" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = importFromCard;
    };
  };

  # --- The job user and its devices -----------------------------------------

  users.groups.hil = { };
  users.users.hil = {
    isSystemUser = true;
    group = "hil";
  };

  # Device access for the `hil` group, so no job needs root. Design 21 §4.6
  # names the half people forget: a board's management port is a CDC-ACM
  # serial device, separate from its debug probe, and both need a rule.
  #
  # The hub rule is narrower than it looks like it should be. `uhubctl` switches
  # a port by writing the hub's USB node, or on Linux 6.0+ its per-port sysfs
  # `disable` file — so a hub this rule matches is a hub a job can turn off.
  # Matching only `1-1.*` keeps the root hub out, and excluding vendor 0424
  # keeps the Pi 3's own Microchip hub out: its ports switch together and share
  # a chip with the Ethernet controller, so cutting them takes the rig off the
  # network (design 43 §4.1). Should the external hub turn out to be
  # Microchip-based too, pin its `idProduct` here instead of widening this.
  services.udev.extraRules = ''
    # SEGGER J-Link (the nRF52840 DK's onboard probe).
    SUBSYSTEM=="usb", ATTR{idVendor}=="1366", GROUP="hil", MODE="0660"
    # ST-LINK (the NUCLEO-WL55JC's onboard STLINK-V3).
    SUBSYSTEM=="usb", ATTR{idVendor}=="0483", GROUP="hil", MODE="0660"
    # Nordic: the dongle, in its application and in its DFU bootloader.
    SUBSYSTEM=="usb", ATTR{idVendor}=="1915", GROUP="hil", MODE="0660"

    # Management ports (CDC-ACM) and the RYLR998's USB-UART adapter.
    SUBSYSTEM=="tty", KERNEL=="ttyACM[0-9]*", GROUP="hil", MODE="0660"
    SUBSYSTEM=="tty", KERNEL=="ttyUSB[0-9]*", GROUP="hil", MODE="0660"

    # The external switched hub, for `uhubctl`.
    SUBSYSTEM=="usb", DRIVER=="usb", KERNEL=="1-1.*", ATTR{bDeviceClass}=="09", ATTR{idVendor}!="0424", \
      GROUP="hil", MODE="0660", \
      RUN+="${pkgs.runtimeShell} -c '${pkgs.coreutils}/bin/chgrp hil $sys$devpath/*-port*/disable; ${pkgs.coreutils}/bin/chmod g+w $sys$devpath/*-port*/disable'"
  '';

  # --- The runner -------------------------------------------------------------

  services.github-runners.hil = {
    enable = true;
    url = "https://github.com/benj2468/wayfinder";
    name = config.networking.hostName;
    tokenFile = "${stateDir}/github-runner.token";

    # Labels `[self-hosted, hardware]` — the default set already carries
    # `self-hosted`, which `hil.yml` matches alongside this one.
    extraLabels = [ "hardware" ];

    # One job per registration: each job starts from a fresh work directory,
    # and nothing one leaves behind is there for the next (design 43 §6.1).
    ephemeral = true;
    # A reflashed card re-registers under the same name rather than failing on
    # the stale registration the last card left behind.
    replace = true;

    # From its own nixpkgs input rather than the system's — see
    # `nixpkgs-github-runner` in `flake.nix`. A runner GitHub has deprecated
    # registers fine and is then refused every job, so this falling behind
    # looks like a healthy service that never picks anything up.
    package =
      inputs.nixpkgs-github-runner.legacyPackages.${pkgs.stdenv.hostPlatform.system}.github-runner;

    user = "hil";
    group = "hil";

    extraPackages = with pkgs; [
      # `nix build --max-jobs 0` of the archive and images (§4.7 step 2).
      config.nix.package
      # Running the prebuilt test archive.
      cargo-nextest
      # Flashing and resetting probed boards.
      probe-rs-tools
      # Per-port power (§4.5).
      uhubctl
    ];

    extraEnvironment.WAYFINDER_HIL_CONFIG = "${stateDir}/hil.toml";

    # The module's sandbox is written for a runner that only needs a network.
    # This one's whole job is USB devices, so open exactly that:
    serviceOverrides = {
      # A private /dev has no hotplugged devices in it, and a board
      # re-enumerates on every reset and flash.
      PrivateDevices = false;
      DeviceAllow = [
        "char-usb_device rw" # probes and the hub, through libusb
        "char-ttyACM rw" # management ports
        "char-ttyUSB rw" # the RYLR998's UART adapter
      ];
      # `uhubctl` writes the hub's per-port `disable` files under /sys.
      ProtectKernelTunables = false;
      # A user namespace maps every group but the job's own to `nobody`, which
      # is not the ownership the udev rules above grant.
      PrivateUsers = false;
    };
  };

  # --- Nix: substitute, never build -------------------------------------------

  nix.settings = {
    experimental-features = [
      "nix-command"
      "flakes"
    ];

    # The point of the whole arrangement (design 43 goal 3): a path missing
    # from the caches fails, loudly, rather than compiling for an hour and then
    # being killed by the OOM killer.
    # No `nix.buildMachines` either, for the same reason (design 43 §8).
    max-jobs = 0;

    # Some derivations — `writeText` and friends — ask not to be substituted,
    # because building them locally is usually cheaper than a download. With
    # `max-jobs = 0` "build locally" is not an option, and CI has pushed them
    # alongside everything else.
    always-allow-substitutes = true;
  };

  # The R2 cache's address and key; see `provisioned`. `!include` skips a
  # missing file, so a rig not provisioned yet still substitutes from
  # cache.nixos.org.
  nix.extraOptions = ''
    !include ${stateDir}/nix-cache.conf
  '';

  # R2 reads are authenticated. The daemon fetches, so the daemon alone holds
  # the token.
  systemd.services.nix-daemon.serviceConfig.EnvironmentFile = "-${stateDir}/r2-read.env";

  # The SD card holds the store, and every nightly run substitutes a new
  # archive and set of images.
  nix.gc = {
    automatic = true;
    dates = "weekly";
    options = "--delete-older-than 14d";
  };

  # --- Remote access: the tailnet only ----------------------------------------

  services.tailscale = {
    enable = true;
    authKeyFile = "${stateDir}/tailscale.key";
  };

  services.openssh = {
    enable = true;
    # Not on the LAN: the firewall below admits SSH from `tailscale0` alone.
    openFirewall = false;
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      # Key-only root login is what `nix copy --to ssh://` and a manual
      # `switch-to-configuration` use (design 43 §4.3).
      PermitRootLogin = "prohibit-password";
    };
  };
  users.users.root.openssh.authorizedKeys.keys = operatorKeys;

  networking.firewall = {
    enable = true;
    trustedInterfaces = [ "tailscale0" ];
  };

  environment.systemPackages = with pkgs; [
    # The operator's half of `just hil-list`, on the box the boards are on.
    probe-rs-tools
    uhubctl
    usbutils

    # Talking to a board by hand, over its management port:
    # `wayfinder-ctl --serial /dev/ttyACM0 node-info`, or the dashboard with
    # `wayfinder-tui --serial …`. The first thing to reach for when a test
    # says a board did not answer.
    wayfinder-ctl
    wayfinder-tui

    # Drafts `hil.toml` from what is plugged in. Shell rather than a
    # `wayfinder-hil` binary because this box cannot compile one, and there
    # is no prebuilt harness to take it from until design 43's archive lands.
    (writeShellApplication {
      name = "hil-discover";
      runtimeInputs = [ coreutils ];
      text = builtins.readFile ./hil-discover.sh;
    })
  ];

  system.stateVersion = "26.05";
}
