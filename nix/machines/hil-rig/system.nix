# The Raspberry Pi 3 the HIL rig runs on, as hardware: an SD-card image booted
# by the Pi firmware → U-Boot → extlinux chain nixpkgs' generic aarch64 image
# already carries. No community flake: the Pi 3 is supported by the mainline
# kernel, which is what design 43 §4.3 chose it on.
#
# Build the card with
#
#     nix build .#nixosConfigurations.hil-rig.config.system.build.sdImage
#
# on an aarch64 builder (or one with `boot.binfmt.emulatedSystems`). The image
# *is* this system — the same toplevel later updates substitute — so first boot
# and every boot after run the same configuration.
{ modulesPath, lib, ... }:
{
  imports = [
    (modulesPath + "/installer/sd-card/sd-image-aarch64.nix")
  ];

  # The card is flashed with the image as-is; a compressed one only adds a
  # `zstd -d` step before `dd`.
  sdImage.compressImage = false;

  # The Pi 3's GPIO UART is the mini-UART, which the kernel names ttyS1 — the
  # generic image's ttyS0/ttyAMA0 are a Jetson's and QEMU's. A serial console is
  # the way back into a rig whose network is down.
  boot.kernelParams = [ "console=ttyS1,115200n8" ];

  # 1 GB of RAM: enough to run the runner, `probe-rs` and a nextest archive,
  # tight for evaluating a NixOS configuration (design 43 §4.3). Compressed RAM
  # rather than a swapfile, since the only disk is the SD card and swap is
  # exactly the write pattern that wears one out.
  zramSwap.enable = true;

  # The generic image enables every hardware module nixpkgs knows; this box is
  # one board, and every extra path is a path the SD card holds and a hosted
  # runner builds.
  # ZFS in particular, which the generic image's base profile turns on: an
  # out-of-tree kernel module the card would carry for an ext4 root.
  boot.supportedFilesystems.zfs = lib.mkForce false;
  documentation.enable = false;
  documentation.nixos.enable = false;

  # Ethernet only. The onboard WiFi stays off: the rack is wired, and a radio on
  # the Pi is one more 2.4 GHz transmitter centimetres from the boards under
  # test.
  networking.useDHCP = lib.mkDefault true;
  networking.wireless.enable = false;
  boot.blacklistedKernelModules = [
    "brcmfmac"
    "btbcm"
    "hci_uart"
  ];

  nixpkgs.hostPlatform.system = "aarch64-linux";
}
