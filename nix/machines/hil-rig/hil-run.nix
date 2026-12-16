# How a HIL job reaches the rig (design 43 §4.7): an operator runs
# `nix run .#hil` (`scripts/hil-run.sh`), which copies the test archive here and
# starts it over SSH as `hil-run`. No CI service can start a job: only the keys
# in `operator-keys.nix` can, so who may run code next to the boards is decided
# here and not by a repository's permissions (§6.1).
#
# Three steps, each with less authority than the last:
#
# - `hil-run` is the SSH user. Its keys carry a forced command, `hil-gate`,
#   which accepts `run` and `results` and nothing else: no shell, no
#   forwarding, no pty.
# - `hil-gate` may run one program as root through sudo, `hil-job-launch`,
#   which checks the archive, takes the rig's lock (one job at a time), and
#   starts the job as a transient systemd unit.
# - The unit runs `hil-job` as the unprivileged `hil` user, sandboxed: the
#   filesystem read-only except its own state directory and a private /tmp, no
#   network beyond loopback and the DUT segment, and an hour at most. It
#   reaches the boards through the udev groups `common.nix` sets, as before.
#
# A job's health JUnit, run JUnit and summary stay in
# `/var/lib/hil-jobs/<id>` for 14 days; `results <id>` streams them back.
{ config, pkgs, ... }:
let
  operatorKeys = import ./operator-keys.nix;
  jobsDir = "/var/lib/hil-jobs";

  # Where a job asks the rig to reset its USB host (`hil-usb-reset` below).
  # Root's: the job may write only `ask/` inside it, where the harness
  # creates `request` when a board has vanished from the bus. The rig answers
  # here, with `taken` and `error` (`libs/wayfinder-hil/src/recovery.rs`).
  usbResetDir = "/run/hil-usb-reset";

  # Every board is flashed with the run's firmware before the tests (step 3
  # below), so the board build-identity test runs by default. Without the
  # deploy step (design 43 §4.6) a host runs whatever was last installed by
  # hand, so its build-identity test fails on every commit but that one, and
  # stays out until that step exists.
  #
  # So the rig's inventory holds only boards `hil flash` can write and the
  # archive has images for: the DK and the WL55 (`nix/firmware.nix`'s
  # `firmware-hil`, which the archive's check holds to every kind `hil flash`
  # can write). `firmware-hil` also carries the ESP32 and ESP32-S3 images, but
  # no `hil flash` kind writes them yet (wf-360), so those boards stay out of
  # the inventory for the dongle's reason below. The WL55 serves no
  # management port, so `hil flash` checks its boot through the probe and the
  # build-identity test skips it with a reason. The dongle stays out until it
  # has a DFU path (#309): inventoried as a `[[board]]`, it keeps whatever
  # firmware it has and fails the build-identity test on every job.
  defaultFilter = "not test(=every_host_runs_the_build_in_this_tree)";

  # Runs inside the unit, as `hil`. The archive carries the workspace skeleton
  # nextest remaps onto (`.config/nextest.toml` and the crate's directory);
  # it is copied out of the store because nextest writes its JUnit under it.
  hil-job = pkgs.writeShellApplication {
    name = "hil-job";
    runtimeInputs = with pkgs; [
      cargo-nextest
      coreutils
      probe-rs-tools
      uhubctl
    ];
    text = ''
      archive=$1
      filter=''${2:-${defaultFilter}}
      out=$STATE_DIRECTORY
      summary=$out/summary.md

      cp -r "$archive/workspace" "$out/workspace"
      chmod -R u+w "$out/workspace"
      cd "$out/workspace"

      run() {
        cargo-nextest nextest run --archive-file "$archive/wayfinder-hil.tar.zst" \
          --workspace-remap . --profile hil --run-ignored all "$@"
      }

      # Rig health first (step 1): a rig fault is never reported as a test
      # failure. `|| true` throughout: the verdict is `hil-report`'s, since
      # nextest counts a skip as a pass. Each JUnit is moved aside, so a nextest
      # that dies before writing one leaves `hil-report` nothing to misread.
      echo "== rig health"
      run -E 'test(=every_inventoried_board_answers)' || true
      mv target/nextest/hil/junit.xml "$out/health.xml" || true
      if ! hil-report health "$out/health.xml" >>"$summary"; then
        cat "$summary"
        exit 2
      fi

      # Flash (step 3): every board gets the images the archive carries,
      # built with the same identity as the tests, so a board is never judged
      # on firmware someone flashed by hand. `hil flash` keeps `hil-report`'s
      # codes: 2 a board could not be flashed (the rig's fault), 1 one was
      # flashed and never answered (the firmware's). Either way no test runs:
      # a suite against boards in an unknown state says nothing.
      echo "== flash"
      flash=0
      WAYFINDER_HIL_FIRMWARE="$archive/firmware" "$archive/bin/hil" flash >>"$summary" || flash=$?
      if ((flash != 0)); then
        cat "$summary"
        exit "$flash"
      fi

      echo "== run: $filter"
      run -E "$filter" || true
      mv target/nextest/hil/junit.xml "$out/junit.xml" || true
      status=0
      hil-report run "$out/junit.xml" >>"$summary" || status=$?
      echo
      cat "$summary"
      exit "$status"
    '';
  };

  # Root, through sudo, from `hil-gate` only. Trusts nothing it is given.
  hil-job-launch = pkgs.writeShellApplication {
    name = "hil-job-launch";
    runtimeInputs = [
      config.nix.package
      config.systemd.package
    ]
    ++ (with pkgs; [
      coreutils
      util-linux
    ]);
    text = ''
      archive=$1
      filter=''${2:-}

      if [[ ! $archive =~ ^/nix/store/[a-z0-9]{32}-wayfinder-hil-archive-[A-Za-z0-9._-]+$ ]] ||
        ! nix-store --check-validity "$archive" 2>/dev/null ||
        [[ ! -f $archive/wayfinder-hil.tar.zst || ! -x $archive/bin/hil-report ]] ||
        [[ ! -x $archive/bin/hil || ! -d $archive/firmware ]]; then
        echo "hil-job-launch: not a wayfinder-hil archive in this store: $archive" >&2
        echo "  copy it first: nix copy --to ssh-ng://root@<rig> $archive" >&2
        exit 64
      fi

      # One rig, one job: a second job would fight the first over the boards.
      exec 9>/run/hil-job.lock
      if ! flock -n 9; then
        echo "hil-job-launch: the rig is running another job" >&2
        exit 75
      fi

      id=$(date -u +%Y%m%dT%H%M%SZ)-$(head -c3 /dev/urandom | od -An -tx1 | tr -d ' \n')
      echo "hil-job: $id" >&2

      exec systemd-run --unit="hil-job-$id" --description="HIL job $id" \
        --wait --pipe --collect --quiet --service-type=exec \
        -p User=hil -p Group=hil \
        -p StateDirectory="hil-jobs/$id" -p StateDirectoryMode=0755 \
        -p PrivateTmp=yes -p ProtectSystem=strict -p ProtectHome=yes \
        -p NoNewPrivileges=yes -p RestrictSUIDSGID=yes \
        -p IPAddressDeny=any -p IPAddressAllow="127.0.0.0/8 ::1/128 10.77.0.0/24" \
        -p RuntimeMaxSec=1h \
        -p ReadWritePaths=${usbResetDir}/ask \
        -p Environment="HOME=/tmp WAYFINDER_HIL_CONFIG=/var/lib/hil-rig/hil.toml WAYFINDER_HIL_USB_RESET=${usbResetDir} PATH=$archive/bin" \
        ${hil-job}/bin/hil-job "$archive" "$filter"
    '';
  };

  # `hil-run`'s forced command. The client's command line arrives as one
  # string in SSH_ORIGINAL_COMMAND and is split here, never evaluated.
  hil-gate = pkgs.writeShellApplication {
    name = "hil-gate";
    runtimeInputs = with pkgs; [
      coreutils
      gnutar
    ];
    text = ''
      cmd=''${SSH_ORIGINAL_COMMAND:-}
      verb=''${cmd%% *}
      rest=''${cmd#"$verb"}
      rest=''${rest# }
      case $verb in
      run)
        archive=''${rest%% *}
        filter=''${rest#"$archive"}
        filter=''${filter# }
        exec /run/wrappers/bin/sudo ${hil-job-launch}/bin/hil-job-launch "$archive" "$filter"
        ;;
      results)
        if [[ ! $rest =~ ^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$ ]] || [[ ! -d ${jobsDir}/$rest ]]; then
          echo "hil-gate: no such job: $rest" >&2
          exit 64
        fi
        exec tar -C "${jobsDir}/$rest" --exclude=workspace -cf - .
        ;;
      *)
        echo "hil-gate: usage: run <archive> [<nextest filter>] | results <job id>" >&2
        exit 64
        ;;
      esac
    '';
  };
in
{
  users.groups.hil-run = { };
  users.users.hil-run = {
    isSystemUser = true;
    group = "hil-run";
    # sshd runs the forced command through the login shell.
    shell = pkgs.bashInteractive;
    openssh.authorizedKeys.keys = map (
      key: ''restrict,command="${hil-gate}/bin/hil-gate" ${key}''
    ) operatorKeys;
  };

  security.sudo.extraRules = [
    {
      users = [ "hil-run" ];
      commands = [
        {
          command = "${hil-job-launch}/bin/hil-job-launch";
          options = [ "NOPASSWD" ];
        }
      ];
    }
  ];

  systemd.tmpfiles.settings."20-hil-jobs".${jobsDir}.d = {
    mode = "0755";
    user = "root";
    group = "root";
    age = "14d";
  };

  # The rig's USB host reset. The Pi 3's mainline `dwc2` controller wedges a
  # full-speed device's port after the device drops off the bus abruptly, which
  # every `probe-rs reset` of a DK does: within a handful of resets the port
  # answers every enumeration with -71 until the controller is reset.
  # Power-cycling the board does not clear it; unbinding and rebinding the
  # controller does, and takes the Pi's own Ethernet (USB too) down for a few
  # seconds, which an operator's SSH session over the tailnet rides through.
  #
  # The job runs as `hil` with NoNewPrivileges, so it cannot do this itself.
  # It creates `ask/request`; this path unit starts the root service, which
  # claims the request by renaming it to `taken`, rebinds every controller
  # `dwc2` drives, and removes `taken` to say it is done. The rename is one
  # step, so a request the harness withdrew at its deadline is never carried
  # out, and one already claimed is never mistaken for withdrawn. On failure
  # the service writes why into `error` before removing `taken`, and so does
  # an unexpected exit, so a crash never reads as a reset done.
  #
  # The service writes only into its own root-owned directory, never into
  # `ask/`, which the job owns: a job that could plant a symlink where root
  # writes could aim that write at any file on the rig.
  #
  # It always tries to bind back what it unbound, since an unbound controller
  # takes the Pi's Ethernet with it, and logs a rebind that fails, the one
  # failure that leaves the rig unreachable. There is no start limit: on a rig
  # that wedges every few resets, a limit would fail the path unit and
  # silently end every later recovery. A claimed request is gone, so
  # `PathExists` never re-fires on one already handled. The job's request is
  # the only trigger, and the harness asks at most once per try.
  systemd.tmpfiles.settings."20-hil-usb-reset" = {
    ${usbResetDir}.d = {
      mode = "0755";
      user = "root";
      group = "root";
    };
    "${usbResetDir}/ask".d = {
      mode = "0755";
      user = "hil";
      group = "hil";
    };
  };

  systemd.paths.hil-usb-reset = {
    wantedBy = [ "paths.target" ];
    pathConfig.PathExists = "${usbResetDir}/ask/request";
  };

  systemd.services.hil-usb-reset = {
    description = "Reset the HIL rig's USB host controller for a job";
    startLimitIntervalSec = 0;
    path = with pkgs; [
      coreutils
      util-linux
    ];
    serviceConfig.Type = "oneshot";
    script = ''
      dir=${usbResetDir}
      request="$dir/ask/request"
      taken="$dir/taken"
      driver=/sys/bus/platform/drivers/dwc2

      # Logging must never decide the outcome.
      log() { logger -t hil-usb-reset "$1" || true; }

      # Claim the request, or find it withdrawn. A failure is only ever this
      # request's, so clear one left by an earlier request first.
      rm -rf "$taken" "$dir/error"
      if ! mv -T "$request" "$taken" 2>/dev/null; then
        if [ -e "$request" ] || [ -L "$request" ]; then
          # There but unclaimable: consume it anyway, so it cannot re-fire,
          # and say why, so the harness does not read its removal as done.
          echo "could not claim the request" > "$dir/error"
          rm -rf "$request"
          log "failed: could not claim the request"
          exit 1
        fi
        # Withdrawn: the harness gave up on it, so a reset now would land
        # under whichever test runs next.
        exit 0
      fi

      unbound=()
      finish() {
        status=$?
        for c in "''${unbound[@]}"; do
          if ! echo "$c" > "$driver/bind"; then
            log "rebinding $c failed: it is left unbound, and the rig's Ethernet with it"
            status=1
          fi
        done
        if [ "$status" -ne 0 ] && [ ! -e "$dir/error" ]; then
          echo "the reset service exited $status without saying why (see journalctl -u hil-usb-reset)" > "$dir/error" || true
        fi
        rm -rf "$taken"
      }
      trap finish EXIT

      fail() {
        log "failed: $1"
        echo "$1" > "$dir/error"
        exit 1
      }

      controllers=()
      for dev in "$driver"/*.usb; do
        if [ -e "$dev" ]; then controllers+=("$(basename "$dev")"); fi
      done
      if [ "''${#controllers[@]}" -eq 0 ]; then
        fail "no USB controller bound to dwc2"
      fi

      log "resetting ''${controllers[*]}"
      for c in "''${controllers[@]}"; do
        echo "$c" > "$driver/unbind" || fail "unbinding $c from dwc2 failed"
        unbound+=("$c")
      done
      # Long enough for the hub and every device behind it to drop; proved
      # on the rig, where the whole rebind took about 5 s.
      sleep 3
      for c in "''${controllers[@]}"; do
        echo "$c" > "$driver/bind" || fail "binding $c to dwc2 failed"
      done
      unbound=()
      log "reset ''${controllers[*]}"
    '';
  };
}
