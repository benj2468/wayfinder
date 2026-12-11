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
# The run happens in the build sandbox, which holds only this check's inputs'
# closures. So it also checks that the archive's closure carries what its test
# binaries load at run time: a tarball hides every store path inside it from
# Nix's reference scanner, and a library missing from the closure is one the
# Pi does not substitute.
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
      --run-ignored all >"$log" 2>&1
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
