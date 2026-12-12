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

  # Every board is flashed with the run's firmware before the tests (step 3
  # below), so the board build-identity test runs by default. Without the
  # deploy step (design 43 §4.6) a host runs whatever was last installed by
  # hand, so its build-identity test fails on every commit but that one, and
  # stays out until that step exists.
  #
  # So the rig's inventory holds only boards the archive has images for and
  # that answer the management API: the DK. The dongle stays out until it has
  # a DFU path, and the WL55 until the archive carries its image and the
  # build-identity test skips boards with no management port (#309). Either
  # one inventoried as a `[[board]]` fails every job.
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
        -p Environment="HOME=/tmp WAYFINDER_HIL_CONFIG=/var/lib/hil-rig/hil.toml PATH=$archive/bin" \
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
}
