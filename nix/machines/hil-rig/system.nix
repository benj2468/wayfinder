# The Raspberry Pi 3 hardware. Build the card with
#
#     nix build .#nixosConfigurations.hil-rig.config.system.build.sdImage
{ modulesPath, lib, ... }:
{
  imports = [
    (modulesPath + "/installer/sd-card/sd-image-aarch64.nix")
  ];

  sdImage.compressImage = false;

  # The Pi 3's GPIO mini-UART.
  boot.kernelParams = [ "console=ttyS1,115200n8" ];
  # Root has no password; local consoles are the way in when the network is down.
  services.getty.autologinUser = "root";

  # zram rather than a swapfile, to spare the SD card.
  zramSwap.enable = true;

  boot.supportedFilesystems.zfs = lib.mkForce false;
  documentation.enable = false;
  documentation.nixos.enable = false;

  # Wired only; no radios near the boards under test.
  networking.useDHCP = lib.mkDefault true;
  networking.wireless.enable = false;
  boot.blacklistedKernelModules = [
    "brcmfmac"
    "btbcm"
    "hci_uart"
  ];

  nixpkgs.hostPlatform.system = "aarch64-linux";
}
