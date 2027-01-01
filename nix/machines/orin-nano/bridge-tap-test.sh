#!/usr/bin/env bash
# Checks bridge-tap.sh in a throwaway network namespace, with a veth standing in
# for the TAP so that a "mesh peer" can talk through it, and a second one for the
# machine on the Ethernet cable. Needs no root:
#     unshare -rnm bash nix/machines/orin-nano/bridge-tap-test.sh
# Wants ip, nft, python3 and curl on PATH. CI runs it (`lint-nix`).
set -euo pipefail
script=$(dirname "$0")/bridge-tap.sh

mount -t tmpfs tmpfs /run
ip link set lo up
ip netns add peer
ip link add br0 type bridge
ip link set br0 up
ip addr add 10.9.0.1/24 dev br0
ip link add wayfinder0 address 02:00:00:00:00:07 type veth peer name mesh netns peer
ip -n peer addr add 10.9.0.2/24 dev mesh
ip -n peer link set mesh up
ip -n peer addr add fd00:9::2/64 dev mesh nodad
ip addr add fd00:9::1/64 dev br0 nodad
ip netns add cable
ip link add eth0 type veth peer name c0 netns cable
ip link set eth0 master br0 up
ip -n cable link set c0 up
ip addr add fd21:a70d:469e::7/48 dev wayfinder0 nodad
# Left by a run under another identity.
ip addr add fd21:a70d:469e::dead/48 dev br0 nodad

# Twice: it runs again on every restart of the node.
bash "$script" wayfinder0 br0
ip addr add fd21:a70d:469e::7/48 dev wayfinder0 nodad
bash "$script" wayfinder0 br0

fail() { echo "FAIL: $1" >&2; exit 1; }
ip -o link show dev wayfinder0 | grep -q 'master br0' || fail "not bridged"
ip -o link show dev br0 | grep -q '02:00:00:00:00:07' || fail "bridge has another MAC"
ip -6 -o addr show dev br0 | grep -q 'fd21:a70d:469e::7/48' || fail "computed address not on br0"
ip -6 -o addr show dev br0 | grep -q '::dead' && fail "stale address kept"
ip -6 -o addr show dev wayfinder0 | grep -q fd21 && fail "computed address left on the port"

cat >/run/probe.py <<'PY'
# probe.py listen tcp|udp|icmp6 PORT       echo what arrives into /run/got
# probe.py send tcp|udp ADDR PORT TEXT
# probe.py sniff IFACE                     the payload of every 0x88b5 frame
# probe.py raw IFACE KIND SRCMAC TEXT      a hand-made frame to everyone
import socket, struct, sys

def got(data):
    with open("/run/got", "ab") as f:
        f.write(data + b"\n")

def inet(a):
    return socket.AF_INET6 if ":" in a else socket.AF_INET

def csum(b):
    b += b"\0" * (len(b) % 2)
    n = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while n >> 16:
        n = (n & 0xFFFF) + (n >> 16)
    return struct.pack("!H", (~n & 0xFFFF) or 0xFFFF)

def udp4(text, dst):
    u = struct.pack("!HHHH", 1000, 9999, 8 + len(text), 0) + text
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0,
                     socket.inet_aton("10.9.0.2"), socket.inet_aton(dst))
    return ip[:10] + csum(ip) + ip[12:] + u

def udp6(text, src):
    s, d = (socket.inet_pton(socket.AF_INET6, a) for a in (src, "ff02::1"))
    u = struct.pack("!HHHH", 1000, 9999, 8 + len(text), 0) + text
    u = u[:6] + csum(s + d + struct.pack("!IxxxB", len(u), 17) + u) + u[8:]
    return struct.pack("!IHBB", 6 << 28, len(u), 17, 64) + s + d + u

mode, *a = sys.argv[1:]
if mode == "listen":
    kind, port = a[0], int(a[1])
    if kind == "icmp6":
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        while True:
            d = s.recv(2000)
            got(b"icmp6-%d" % d[0])
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    if kind == "tcp":
        s.listen()
        while True:
            c, _ = s.accept()
            got(c.recv(100))
            c.close()
    while True:
        got(s.recv(2000))
elif mode == "send":
    kind, addr, port, text = a
    s = socket.socket(inet(addr), socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM)
    s.settimeout(1)
    try:
        s.connect((addr, int(port)))
        s.send(text.encode())
    except OSError:
        pass
elif mode == "sniff":
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88B5))
    s.bind((a[0], 0x88B5))
    while True:
        got(s.recv(2000)[14:].rstrip(b"\0"))
elif mode == "icmp6":
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    s.sendto(bytes([int(a[0]), 0, 0, 0]) + bytes(36), ("ff02::1", 0, 0, socket.if_nametoindex("mesh")))
else:
    iface, kind, src, text = a
    text = text.encode()
    mac = bytes.fromhex(src.replace(":", ""))
    if kind == "plain":
        dst, body = b"\xff" * 6, b"\x88\xb5" + text
    elif kind == "udp6":
        src6, _, text = text.decode().partition("=")
        dst, body = bytes.fromhex("333300000001"), b"\x86\xdd" + udp6(text.encode(), src6)
    else:  # udp4 to the bridge, untagged or with a priority tag
        tag = b"\x81\x00\x00\x00" if kind == "tagged" else b""
        dst, body = bytes.fromhex("020000000007"), tag + b"\x08\x00" + udp4(text, "10.9.0.1")
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    s.send((dst + mac + body).ljust(60, b"\0"))
PY
probe() { python3 -I /run/probe.py "$@"; }
mesh() { ip netns exec peer python3 -I /run/probe.py "$@"; }
cable() { ip netns exec cable python3 -I /run/probe.py "$@"; }

# Started without the helpers below, so that the trap reaches python itself.
trap 'kill $(jobs -p) 2>/dev/null' EXIT
for port in 22 53 7700 8080; do python3 -I /run/probe.py listen tcp "$port" & done
for port in 53 67 9999; do python3 -I /run/probe.py listen udp "$port" & done
python3 -I /run/probe.py listen icmp6 0 &
ip netns exec peer python3 -I /run/probe.py sniff mesh &
sleep 1

# What arrived after `"$@"` ran.
arrives() { : >/run/got; "$@"; sleep 0.3; }
has() { grep -qx -- "$1" /run/got; }
passes() { arrives "${@:2}"; has "$1" || fail "dropped: $1"; }
drops() { arrives "${@:2}"; has "$1" && fail "let through: $1"; true; }

for a in 10.9.0.1 fd00:9::1; do
  passes "mgmt-$a" mesh send tcp "$a" 7700 "mgmt-$a"
  for port in 22 53 8080; do drops "tcp-$a-$port" mesh send tcp "$a" "$port" "tcp-$a-$port"; done
  for port in 53 67; do drops "udp-$a-$port" mesh send udp "$a" "$port" "udp-$a-$port"; done
done
passes local probe send tcp 10.9.0.1 8080 local
passes untagged mesh raw mesh udp4 02:00:00:00:00:99 untagged
drops tagged mesh raw mesh tagged 02:00:00:00:00:99 tagged

passes icmp6-128 mesh icmp6 128
drops icmp6-134 mesh icmp6 134
drops icmp6-137 mesh icmp6 137

# The cable reaches the mesh and this host, but not as this node.
passes own-mac cable raw c0 plain 02:00:00:00:00:99 own-mac
drops node-mac cable raw c0 plain 02:00:00:00:00:07 node-mac
passes from-cable cable raw c0 udp6 02:00:00:00:00:99 fd00:9::3=from-cable
drops computed cable raw c0 udp6 02:00:00:00:00:99 fd21:a70d:469e::7=computed
echo PASS
