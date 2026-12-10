# The static `wayfinder-tap` must say which build it is *and* still be a single
# static file. Those pull against each other: the dynamic packages are stamped
# by a launcher (`stamp` in nix/default.nix), and a launcher built for the
# build host is a dynamic glibc binary, so a naive port of it onto the static
# package would make the result neither static nor self-contained.
#
# `stamped` is the static package built with a known identity, from the same
# unstamped compile CI caches. Runs the binary, so it needs a builder of the
# package's own architecture, as the `build-static` CI job does.
{
  runCommand,
  binutils,
  stamped,
  expectedVersion,
}:
runCommand "wayfinder-static-identity"
  {
    nativeBuildInputs = [ binutils ];
    bin = "${stamped}/bin/wayfinder-tap";
  }
  ''
    set -eu

    # Static: no NEEDED entry and no interpreter.
    if readelf -d "$bin" | grep NEEDED; then
      echo "$bin links shared libraries; it must be static" >&2
      exit 1
    fi
    if readelf -l "$bin" | grep -i 'program interpreter'; then
      echo "$bin names a dynamic loader; it must be static" >&2
      exit 1
    fi

    # Self-contained: a real ELF executable, not a launcher that execs another
    # store path, so copying this one file to a host keeps its identity.
    if [ "$(head -c 4 "$bin")" != "$(printf '\177ELF')" ]; then
      echo "$bin is not an ELF binary" >&2
      exit 1
    fi
    if grep -aq '/nix/store/[a-z0-9]\{32\}-wayfinder-tap-static[^ ]*/bin/' "$bin"; then
      echo "$bin refers to another store path to run; it must be one file" >&2
      exit 1
    fi

    out_version="$("$bin" --version)"
    echo "$out_version"
    case "$out_version" in
      *"${expectedVersion}"*) ;;
      *)
        echo "expected the build identity ${expectedVersion} in: $out_version" >&2
        exit 1
        ;;
    esac

    touch $out
  ''
