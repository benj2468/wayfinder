# shellcheck shell=bash
# Print a draft `hil.toml` for whatever is plugged into this rig.
#
#   hil-discover                       # review it
#   hil-discover > /var/lib/hil-rig/hil.toml
#
# **A stopgap.** It repeats knowledge the harness owns (`libs/wayfinder-hil`'s
# `usb.rs` matching and board kinds) in shell, because the rig cannot compile
# the harness and nothing prebuilt carries it yet. The `hil` binary (roadmap
# H.6: `discover`, `list`, `health`) replaces it, built from the harness's own
# matching so the draft and the harness cannot disagree; delete this then.
#
# A *draft*: it reads USB descriptors from sysfs and classifies by vendor and
# product id, which settles most of an inventory and cannot settle all of it.
# What it cannot know is written out as a comment beside the entry rather
# than guessed, because a wrong guess here is a test driving the wrong board:
#
# - **DK or dongle.** Both run the same nRF52840 USB stack and enumerate as the
#   same `1209:0001` management port, serialled by MAC. A DK's J-Link is a
#   separate USB device on a separate cable, so nothing on the bus pairs a probe
#   with its board's management port. With no J-Link present every management
#   port is a dongle; with one, the operator pairs them.
# - **Which USB-UART adapter is a RYLR998,** and the frequency it may use.
# - **Per-port power.** Each device's hub location and port is printed, for
#   design 43 §4.5's `power` table once the harness parses one; a hub only
#   switches per port if `uhubctl` reports `ppps` for it.
# - **Linux hosts.** A device on the DUT segment (`dut-network.nix`) is found
#   from the Pi's DHCP leases, not USB, and drafted as design 43 §4.6's
#   `[[host]]` — commented out, because the harness rejects tables it does not
#   know and so would refuse the whole file until it parses `[[host]]`.
#
# Roles are the ones the tests ask for (`alpha`, `beta`, `dongle`, `wl55`,
# `lora`). A device the current inventory already names keeps its role, matched
# by serial, and every role that inventory uses stays reserved: numbering by
# bus order alone would hand `dongle` to whichever dongle was plugged in last,
# and a test asking for `dongle` would quietly start driving a different part.

# The USB device tree; overridable so the tests can point it at a fixture.
sys="${HIL_SYS:-/sys/bus/usb/devices}"

attr() { cat "$1/$2" 2>/dev/null || true; }

inventory="${WAYFINDER_HIL_CONFIG:-/var/lib/hil-rig/hil.toml}"

# `<serial> <role>` for every `usb`/`probe` serial the current inventory names.
# A line-level read of the format this script writes, not a TOML parser: an
# entry it cannot read is simply offered a fresh role.
declare -A known=()
declare -A taken=()
if [ -r "$inventory" ]; then
	while read -r serial role; do
		known[$serial]=$role
		taken[$role]=1
	done < <(awk '
		function flush() { if (role != "") for (s in ser) print s, role; role = ""; delete ser }
		/^\[\[/ { flush() }
		/^[ \t]*role[ \t]*=/ { split($0, a, "\""); role = a[2] }
		/^[ \t]*(usb|probe)[ \t]*=/ { split($0, a, "\""); if (a[2] != "") ser[a[2]] = 1 }
		END { flush() }
	' "$inventory")
fi

# Set `role` to the role for a device: the one the inventory already gives
# its serial, or else `base`, `base1`, `base2`… — the first not taken, which
# it then reserves. Through a global rather than `echo`, because called as
# `$(role_for …)` it would run in a subshell and its reservation would be
# lost: two new dongles would both be drafted as `dongle`.
role_for() {
	local serial="$1" base="$2" n=0
	if [ -n "$serial" ] && [ -n "${known[$serial]:-}" ]; then
		role=${known[$serial]}
		return
	fi
	role=$base
	while [ -n "${taken[$role]:-}" ]; do
		n=$((n + 1))
		role="$base$n"
	done
	taken[$role]=1
}

# The tty a USB device exposes, if any (first interface that has one).
tty_of() {
	local t
	for t in "$1":*/tty/* "$1":*/ttyUSB*; do
		[ -e "$t" ] && {
			basename "$t"
			return
		}
	done
}

# `1-1.3.4.4` → hub `1-1.3.4`, port `4`: what `uhubctl -l … -p …` takes.
where() {
	local name="$1"
	# A device on a root port (`1-1`) has no parent hub to switch it from.
	case "$name" in
	*.*) printf 'hub %s port %s' "${name%.*}" "${name##*.}" ;;
	*) printf 'root port %s' "$name" ;;
	esac
}

jlinks=()
stlinks=()
nodes=()
uarts=()
dfu=()
hubs=()

for d in "$sys"/*; do
	name=$(basename "$d")
	# Interfaces (`1-1:1.0`) and root hubs (`usb1`) are not devices of ours.
	case "$name" in *:* | usb*) continue ;; esac
	vid=$(attr "$d" idVendor)
	pid=$(attr "$d" idProduct)
	serial=$(attr "$d" serial)
	entry="$name|$serial|$(tty_of "$d")|$(attr "$d" product)"
	case "$vid:$pid" in
	1366:*) jlinks+=("$entry") ;;
	0483:374[8bdef] | 0483:375[234]) stlinks+=("$entry") ;;
	1209:0001) nodes+=("$entry") ;;
	1915:521f) dfu+=("$entry") ;;
	10c4:ea60 | 0403:* | 1a86:*) uarts+=("$entry") ;;
	*)
		# An external hub: below the Pi's own (`1-1`), and not its Microchip
		# chip — the same exclusion as the udev rule in common.nix.
		if [ "$(attr "$d" bDeviceClass)" = 09 ] && [ "$vid" != 0424 ]; then
			hubs+=("$entry|$vid:$pid")
		fi
		;;
	esac
done

field() { cut -d'|' -f"$2" <<<"$1"; }

echo "# Drafted by hil-discover on $(uname -n) at $(date -u +%Y-%m-%dT%H:%M:%SZ)."
echo "# Review every entry before using it: see the notes beside each."

if ((${#hubs[@]})); then
	echo "#"
	echo "# External hubs (check each with \`uhubctl -l <hub>\`; per-port power needs \`ppps\`):"
	for h in "${hubs[@]}"; do
		echo "#   $(field "$h" 1)  $(field "$h" 5)  $(field "$h" 4)"
	done
fi

# --- nRF52840 DKs: one per J-Link -----------------------------------------------

for j in "${jlinks[@]}"; do
	# `alpha` first, then `beta`: the two roles the DK tests ask for.
	if [ -z "${known[$(field "$j" 2)]:-}" ] && [ -z "${taken[alpha]:-}" ]; then
		role_for "" alpha
	else
		role_for "$(field "$j" 2)" beta
	fi
	echo
	echo "# J-Link $(field "$j" 2) on $(where "$(field "$j" 1)")."
	echo "# usb: pair with its board's management port from the list below —"
	echo "# the DK's *nRF USB* connector, not the J-Link's own serial ports."
	echo "[[board]]"
	echo "role  = \"$role\""
	echo "kind  = \"nrf52840-dk\""
	echo "probe = \"$(field "$j" 2)\""
	echo "usb   = \"FILL-IN\""
done

# --- Management ports ------------------------------------------------------------

if ((${#jlinks[@]})); then
	# Some of these belong to the DKs above. List them all; the operator moves
	# each DK's into its `usb` and keeps at most one as the dongle.
	echo
	echo "# Wayfinder management ports (1209:0001). Each DK above owns one of"
	echo "# these; the one left over, if any, is the dongle."
	for n in "${nodes[@]}"; do
		echo "#   usb = \"$(field "$n" 2)\"  /dev/$(field "$n" 3)  $(where "$(field "$n" 1)")"
	done
	if ((${#nodes[@]} > ${#jlinks[@]})); then
		echo "[[board]]"
		echo "role = \"dongle\""
		echo "kind = \"nrf52840-dongle\""
		echo "usb  = \"FILL-IN\""
	fi
else
	# No J-Link, so no DK: every management port is a dongle. More than one
	# needs roles the tests do not ask for yet, so they are numbered.
	for n in "${nodes[@]}"; do
		role_for "$(field "$n" 2)" dongle
		echo
		echo "# Management port /dev/$(field "$n" 3) on $(where "$(field "$n" 1)")."
		echo "# No J-Link attached, so this is taken to be a dongle."
		echo "[[board]]"
		echo "role = \"$role\""
		echo "kind = \"nrf52840-dongle\""
		echo "usb  = \"$(field "$n" 2)\""
	done
fi

for f in "${dfu[@]}"; do
	echo
	echo "# A dongle in its DFU bootloader on $(where "$(field "$f" 1)") (serial $(field "$f" 2))."
	echo "# Flash it and re-run: its management port serial is only known once it"
	echo "# runs our firmware."
done

# --- NUCLEO-WL55JC: the STLINK carries probe and VCP under one serial -----------

for s in "${stlinks[@]}"; do
	echo
	echo "# STLINK $(field "$s" 4) on $(where "$(field "$s" 1)"), VCP /dev/$(field "$s" 3)."
	echo "# probe and usb share a serial on this board — see example.hil.toml."
	echo "[[board]]"
	role_for "$(field "$s" 2)" wl55
	echo "role  = \"$role\""
	echo "kind  = \"stm32wl55-nucleo\""
	echo "probe = \"$(field "$s" 2)\""
	echo "usb   = \"$(field "$s" 2)\""
done

# --- USB-UART adapters: RYLR998 candidates --------------------------------------

for u in "${uarts[@]}"; do
	serial=$(field "$u" 2)
	echo
	echo "# USB-UART adapter $(field "$u" 4) on $(where "$(field "$u" 1)"), /dev/$(field "$u" 3)."
	echo "# A RYLR998 only if that is what is wired to it."
	if [ "$serial" = 0001 ] || [ -z "$serial" ]; then
		echo "# Its serial ($serial) is a factory default, shared by every such adapter:"
		echo "# it identifies this one only while it is the only one attached."
	fi
	echo "# frequency_hz: the licence-free band where the rig is (902-928 MHz US)."
	echo "[[radio]]"
	role_for "$serial" lora
	echo "role         = \"$role\""
	echo "kind         = \"rylr998\""
	echo "usb          = \"$serial\""
	echo "frequency_hz = 915000000"
done

# --- Linux hosts on the DUT segment ----------------------------------------------

leases="${HIL_DUT_LEASES:-/var/lib/dnsmasq/dnsmasq.leases}"
hosts=0
if [ -r "$leases" ]; then
	# `<expiry> <mac> <ip> <hostname> <client-id>`, one per lease.
	while read -r _ mac ip name _; do
		hosts=$((hosts + 1))
		# Whether a wayfinder-tap is up on it: the management API's listener.
		if timeout 2 bash -c "</dev/tcp/$ip/7700" 2>/dev/null; then
			mgmt="its management API answers on :7700"
		else
			mgmt="nothing listens on :7700 yet (no wayfinder-tap running)"
		fi
		echo
		echo "# Linux host $name ($mac) at $ip on the DUT segment; $mgmt."
		echo "# Commented out until the harness parses [[host]] (design 43 §4.6)."
		echo "# [[host]]"
		role_for "$mac" gateway
		echo "# role    = \"$role\""
		echo "# address = \"$ip:7700\""
		echo "# deploy  = \"root@$ip\""
	done <"$leases"
fi

if ! ((${#jlinks[@]} + ${#stlinks[@]} + ${#nodes[@]} + ${#uarts[@]} + ${#dfu[@]} + hosts)); then
	echo
	echo "# Nothing recognised is attached. \`lsusb\` shows what the kernel sees."
fi
