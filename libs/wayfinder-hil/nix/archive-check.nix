# What the HIL rig does with `wayfinder-hil-archive` (design 43 §4.7 step 4),
# done here with no boards: run the archive with `cargo-nextest` alone on PATH,
# remapped onto the checkout, and no inventory. The rig never compiles (design
# 43 goal 3), so a run that needs `cargo` or `rustc` is a failure, and so is
# one where no hardware test skipped with a reason: a test that "passes" with
# no inventory has passed vacuously (design 21 §6.4).
#
# This is also design 43 §9.1's answer, kept checked rather than remembered:
# nextest runs an archive without `cargo`, but it needs the source tree at
# `--workspace-remap`, because each test's working directory is its crate's
# directory there and `.config/nextest.toml` (the `hil` test group) is read
# from its root.
#
# It also runs the archive's own `hil flash --check` against the firmware the
# archive carries, which fails unless every board kind the rig can flash has
# its images there.
#
# The host deploy gate's tests (`deploy::tests`, design 49) are left out
# here: they run `nix/machines/hil-rig/dut/hil-deploy-gate` under `/bin/sh`
# with `od`, `head`, `wc`, `timeout`, `mv` and the rest of a POSIX userland,
# which this check withholds on purpose. They need no board, so they run in
# two places: CI's ordinary `cargo nextest run`, and every rig job, whose
# default filter (`hil-run.nix`) keeps them. On the rig they rely on
# `hil-job`'s `runtimeInputs` carrying coreutils, on the Pi's `/bin/sh`, and
# on an executable ELF the tests can find on `PATH`, in `/bin` or in
# `/run/current-system/sw/bin` to stand in for an upload. Drop coreutils from
# `hil-job` and every job reports them as failures against the commit.
#
# This does not check the archive's closure: the sandbox already holds the
# glibc and gcc-lib that `stdenv` and `cargo-nextest` bring, so a run here
# passes whether or not the archive registers them. `check.sh` checks that
# separately, against `nix-store --query --references`.
{
  pkgs,
  # The `wayfinder-hil-archive` derivation.
  archive,
  # The checkout the archive is remapped onto, as the rig's job has it.
  src,
  # The commit the archive should have compiled in, or `null` for a build
  # with no identity. `every_board_runs_the_build_in_this_tree` compares each
  # board against the harness's *compiled* identity, so an archive that says
  # "unknown" fails that test on every rig run.
  expectCommit ? null,
}:
pkgs.runCommand "hil-archive-runs" { nativeBuildInputs = [ pkgs.zstd ]; } ''
  bin=$(mktemp -d)
  ln -s ${pkgs.cargo-nextest}/bin/cargo-nextest "$bin/"
  log=$(mktemp)
  set +e
  env -i HOME="$TMPDIR" TMPDIR="$TMPDIR" PATH="$bin" \
    cargo-nextest nextest run \
      --archive-file ${archive}/wayfinder-hil.tar.zst \
      --workspace-remap ${src} \
      --run-ignored all \
      -E 'not test(/^deploy::tests::/)' >"$log" 2>&1
  status=$?
  set -e
  cat "$log"
  if [ "$status" -ne 0 ]; then
    echo "running the archive failed with status $status" >&2
    exit 1
  fi
  if ! grep -q 'SKIP: ' "$log"; then
    echo "no hardware test skipped with a reason: they passed vacuously" >&2
    exit 1
  fi

  # The firmware the archive carries must hold every board kind the rig can
  # flash, not only the kinds the rig's inventory holds today: otherwise the
  # first job whose inventory adds a board fails as a rig fault (#309).
  if ! WAYFINDER_HIL_FIRMWARE=${archive}/firmware ${archive}/bin/hil flash --check; then
    echo "the archive's firmware lacks an image \`hil flash\` would write" >&2
    exit 1
  fi

  ${pkgs.lib.optionalString (expectCommit != null) ''
    unpacked=$(mktemp -d)
    tar --zstd -xf ${archive}/wayfinder-hil.tar.zst -C "$unpacked"
    if ! grep -qa '${expectCommit}' "$unpacked"/target/*/deps/smoke-*; then
      echo "the archive's smoke tests do not carry commit ${expectCommit}:" >&2
      echo "every board would fail the build-identity check" >&2
      exit 1
    fi
  ''}
  touch $out
''
