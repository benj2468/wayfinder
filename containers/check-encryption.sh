#!/usr/bin/env bash
# Two container nodes reach each other with encryption on (design 70).
#
#   containers/check-encryption.sh
#
# Each node runs containers/node.yml as shipped. It is enrolled over the
# management API, then `encryption: {}` is added and it is restarted, which is
# what an operator does. The ping goes to the other node's computed address,
# which exists only with encryption on, and the default `strict` mode neither
# sends nor accepts anything unsealed.
#
# The wire is checked too: each ping carries a marker, and the mesh frames on
# the bridge are captured. The marker must show before encryption is on (or the
# capture proves nothing) and must not show after.
#
# Needs docker with compose, and /dev/net/tun. Builds the images from this
# checkout unless WAYFINDER_TAP_IMAGE and WAYFINDER_CTL_IMAGE name some.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
project=wayfinder-encryption-check
seed=/var/lib/wayfinder/identity.seed
tools=$project-tools
marker=WAYFINDERPLAINTX
marker_hex=$(printf %s "$marker" | od -An -tx1 | tr -d ' \n')
built=("$tools") # images this script made, removed at exit

if [ -z "${WAYFINDER_TAP_IMAGE:-}" ]; then
    WAYFINDER_TAP_IMAGE=$project-tap
    built+=("$WAYFINDER_TAP_IMAGE")
    docker build -f "$repo/containers/Dockerfile" --target tap -t "$WAYFINDER_TAP_IMAGE" "$repo"
fi
if [ -z "${WAYFINDER_CTL_IMAGE:-}" ]; then
    WAYFINDER_CTL_IMAGE=$project-ctl
    built+=("$WAYFINDER_CTL_IMAGE")
    docker build -f "$repo/containers/Dockerfile" --target ctl -t "$WAYFINDER_CTL_IMAGE" "$repo"
fi

# ping, ip and tcpdump, which the distroless node image does not have.
printf 'FROM alpine:3\nRUN apk add --no-cache iproute2 iputils-ping tcpdump\n' |
    docker build -t "$tools" -

cp "$repo/containers/node.yml" "$work/node.yml"

# Each node gets its own network namespace on a shared bridge, so `eth0` in
# node.yml is its leg of the segment. Docker turns IPv6 off in such a
# namespace, and the computed address is an IPv6 one.
{
    echo "services:"
    for n in a b; do
        cat <<EOF
  $n:
    image: $WAYFINDER_TAP_IMAGE
    command: ["--config", "/etc/wayfinder/node.yml"]
    cap_add: [NET_ADMIN, NET_RAW]
    devices: ["/dev/net/tun:/dev/net/tun"]
    sysctls: ["net.ipv6.conf.all.disable_ipv6=0"]
    volumes:
      - ./node.yml:/etc/wayfinder/node.yml:ro
      - state-$n:/var/lib/wayfinder
  ctl-$n:
    image: $WAYFINDER_CTL_IMAGE
    profiles: [cli]
    network_mode: service:$n
    volumes:
      - state-$n:/var/lib/wayfinder:ro
      - work:/work
EOF
    done
    echo "volumes: {state-a: {}, state-b: {}, work: {}}"
} >"$work/compose.yml"

compose() { docker compose -p "$project" -f "$work/compose.yml" "$@"; }

cleanup() {
    status=$?
    if [ "$status" != 0 ]; then
        compose logs --tail 40 >&2 || true
    fi
    compose --profile cli down -v --remove-orphans >/dev/null 2>&1 || true
    docker image rm "${built[@]}" >/dev/null 2>&1 || true
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT

# ctl <node> <args...>: wayfinderctl beside that node, authenticating as it.
ctl() {
    local n=$1
    shift
    compose run --rm -T "ctl-$n" --identity "$seed" "$@"
}

# try <seconds> <command...>: until it succeeds.
try() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "timed out: $*" >&2
            "$@" >&2
            return 1
        fi
        sleep 1
    done
}

# in_netns <node> <command...>: a tool in that node's network namespace.
in_netns() {
    local n=$1
    shift
    docker run --rm --network "container:$(compose ps -q "$n")" \
        --cap-add NET_ADMIN --cap-add NET_RAW "$tools" "$@"
}

# on_wire <node> <address>: ping the address from the node while capturing its
# mesh frames. Prints "plain" if the ping's payload is readable in them.
on_wire() {
    # shellcheck disable=SC2016 # expanded inside the container
    in_netns "$1" sh -ec '
        tcpdump -Z root -p -i eth0 -U -w /tmp/c ether proto 0xfafa 2>/dev/null &
        sleep 1
        ping -6 -c 3 -W 2 -p "$2" "$1" >&2
        sleep 1
        kill $!
        wait $! || true
        [ "$(wc -c </tmp/c)" -gt 200 ] || { echo "captured no mesh frames" >&2; exit 1; }
        if grep -aqF "$3" /tmp/c; then echo plain; else echo sealed; fi
    ' sh "$2" "$marker_hex" "$marker"
}

computed_address() {
    in_netns "$1" ip -6 addr show dev wayfinder0 | grep -o 'fd21[0-9a-f:]*'
}

compose up -d a b

# The mesh root is the operator's, not either node's.
root() { compose run --rm -T ctl-a "$@"; }
root cert init-ca --mesh-id 7 --generate --out-seed /work/root.seed --out-anchor /work/anchor

now=$(date +%s)
for n in a b; do
    try 60 ctl "$n" node-info
    ctl "$n" csr request --out-request "/work/$n.csr"
    root cert approve --ca-seed /work/root.seed --mesh-id 7 --request "/work/$n.csr" \
        --not-before $((now - 3600)) --not-after $((now + 86400)) --out-cert "/work/$n.cert"
    # The container's clock cannot answer the trust question (node.yml says why).
    ctl "$n" csr install --cert "/work/$n.cert" --trust-anchor /work/anchor \
        --unsafe-allow-untrustworthy-clock
done

# The control: without encryption the capture does see the payload.
in_netns a ip addr add fd00::a/64 dev wayfinder0 nodad
in_netns b ip addr add fd00::b/64 dev wayfinder0 nodad
try 120 in_netns a ping -6 -c 1 -W 2 fd00::b
seen=$(on_wire a fd00::b)
[ "$seen" = plain ] || { echo "the capture cannot see a plain ping: $seen" >&2; exit 1; }

printf 'encryption: {}\n' >>"$work/node.yml"
compose up -d --force-recreate a b

for n in a b; do
    try 60 computed_address "$n"
    # The line node.yml tells the operator to look for.
    # Not grep -q: exiting at the first match would SIGPIPE compose under pipefail.
    compose logs "$n" | grep "end-to-end encryption on" >/dev/null
done
a=$(computed_address a)
b=$(computed_address b)
try 120 in_netns a ping -6 -c 1 -W 2 "$b"
try 60 in_netns b ping -6 -c 1 -W 2 "$a"
for pair in "a $b" "b $a"; do
    # shellcheck disable=SC2086 # two words: node and address
    seen=$(on_wire $pair)
    [ "$seen" = sealed ] || { echo "readable on the wire: $pair" >&2; exit 1; }
done
echo "ok: $a and $b reach each other, sealed on the wire"
