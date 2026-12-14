#!/usr/bin/env bash
# Copyright 2026 polyahub
# SPDX-License-Identifier: Apache-2.0
#
# gate64 end-to-end test in network namespaces:
#
#   g64-vm1  2001:db8:1::10, ::11   52:54:00:00:00:10 --+
#                                                       +-- g64-gw (gate64) --- g64-rtr ==MTU 1300== g64-srv
#   g64-vm2  2001:db8:2::20         52:54:00:00:00:20 --+    192.0.2.1          192.0.2.2            198.51.100.2
#                                                                                198.51.100.1         10.0.0.2
#
# vm1 and vm2 are IPv6-only, rtr and srv IPv4-only. The hop between rtr and
# srv has a smaller MTU to exercise path MTU discovery through the
# translator.
#
# Needs root, a kernel with IPv6, iproute2, nftables and python3.
#
#   sudo test/e2e.sh [path/to/gate64]     (without a path, builds with go)
#   KEEP=1 sudo test/e2e.sh               keep the work directory
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
HELPER=$ROOT/test/e2e_helper.py
NS="vm1 vm2 gw rtr srv"
DST=64:ff9b::198.51.100.2 # srv seen through NAT64
API=http://127.0.0.1:8064
PIDS=()
GWPID=
PASS=0

log() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok() {
	PASS=$((PASS + 1))
	printf '  \033[32mPASS\033[0m %s\n' "$*"
}
fail() {
	printf '  \033[31mFAIL\033[0m %s\n' "$*"
	dump
	exit 1
}
nsx() {
	local ns=$1
	shift
	ip netns exec "g64-$ns" "$@"
}
py() {
	local ns=$1
	shift
	nsx "$ns" python3 "$HELPER" "$@"
}
api() { py gw api "$API" "$STATE" "$@"; }
json() { python3 -c "import json, sys; d = json.load(sys.stdin); print($1)"; }

# check DESCRIPTION COMMAND...: the command must succeed.
check() {
	local desc=$1 out
	shift
	if out=$("$@" 2>&1); then
		ok "$desc"
		[ -z "$out" ] || printf '%s\n' "$out" | sed 's/^/         /'
	else
		printf '%s\n' "$out" | sed 's/^/         /'
		fail "$desc"
	fi
}

dump() {
	set +e
	echo "---- gate64 log (last 50 lines) ----"
	tail -n 50 "$WORK/gate64.log" 2>/dev/null
	echo "---- nftables table in g64-gw ----"
	nsx gw nft list table inet gate64 2>/dev/null
}

cleanup() {
	set +e
	if [ -n "$GWPID" ]; then
		kill "$GWPID" 2>/dev/null
		wait "$GWPID" 2>/dev/null
	fi
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	for n in $NS; do
		# Anything still running in the test's namespaces was started here.
		ip netns pids "g64-$n" 2>/dev/null | xargs -r kill 2>/dev/null
		ip netns del "g64-$n" 2>/dev/null
	done
	if [ -n "${KEEP:-}" ]; then
		echo "work directory kept: $WORK"
	else
		rm -rf "$WORK"
	fi
}

# ---------------------------------------------------------------------
# preconditions
# ---------------------------------------------------------------------

[ "$(id -u)" = 0 ] || {
	echo "e2e.sh must run as root" >&2
	exit 2
}
[ -d /proc/sys/net/ipv6 ] || {
	echo "the kernel has no IPv6 support (booted with ipv6.disable=1?)" >&2
	exit 2
}
for c in ip nft python3 timeout; do
	command -v "$c" >/dev/null || {
		echo "missing command: $c" >&2
		exit 2
	}
done
for n in $NS; do
	if ip netns list | grep -qw "g64-$n"; then
		echo "network namespace g64-$n exists: another e2e run in progress?" >&2
		exit 2
	fi
done

WORK=$(mktemp -d /tmp/gate64-e2e.XXXXXX)
STATE=$WORK/state
trap cleanup EXIT

BIN=${1:-}
if [ -z "$BIN" ]; then
	BIN=$WORK/gate64
	go build -o "$BIN" ./cmd/gate64
fi
BIN=$(realpath "$BIN")

# ---------------------------------------------------------------------
# topology
# ---------------------------------------------------------------------

log "topology"
for n in $NS; do
	ip netns add "g64-$n"
	nsx "$n" ip link set lo up
done

# veth NS1 IF1 NS2 IF2 [MAC1]
veth() {
	ip link add g64tmp1 type veth peer name g64tmp2
	ip link set g64tmp1 netns "g64-$1" name "$2"
	ip link set g64tmp2 netns "g64-$3" name "$4"
	[ -z "${5:-}" ] || nsx "$1" ip link set "$2" address "$5"
	nsx "$1" ip link set "$2" up
	nsx "$3" ip link set "$4" up
}
veth vm1 eth0 gw lan1 52:54:00:00:00:10
veth vm2 eth0 gw lan2 52:54:00:00:00:20
veth gw wan0 rtr eth0
veth rtr eth1 srv eth0

for n in rtr srv; do nsx "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1; done

nsx vm1 ip -6 addr add 2001:db8:1::10/64 dev eth0 nodad
# ::11 is deprecated so that it is only used when a test binds to it.
nsx vm1 ip -6 addr add 2001:db8:1::11/64 dev eth0 nodad preferred_lft 0
nsx vm1 ip -6 addr add 2001:db8:1::12/64 dev eth0 nodad preferred_lft 0
nsx vm1 ip -6 route add default via 2001:db8:1::1
nsx vm2 ip -6 addr add 2001:db8:2::20/64 dev eth0 nodad
nsx vm2 ip -6 route add default via 2001:db8:2::1

nsx gw ip -6 addr add 2001:db8:1::1/64 dev lan1 nodad
nsx gw ip -6 addr add 2001:db8:2::1/64 dev lan2 nodad
nsx gw ip addr add 192.0.2.1/24 dev wan0
nsx gw ip route add default via 192.0.2.2

nsx rtr ip addr add 192.0.2.2/24 dev eth0
nsx rtr ip addr add 198.51.100.1/24 dev eth1
nsx rtr ip link set eth1 mtu 1300
nsx rtr ip route add 10.0.0.2/32 via 198.51.100.2
nsx rtr ip route add 198.18.0.0/16 via 192.0.2.1 # only for the inbound test
# Packets from pool addresses go through the gateway: rtr plays an IPv4 host
# that spoofs a client's pool address.
nsx rtr ip rule add from 198.18.0.0/16 lookup 64
nsx rtr ip route add default via 192.0.2.1 table 64
nsx rtr sysctl -qw net.ipv4.ip_forward=1

nsx srv ip link set eth0 mtu 1300
nsx srv ip addr add 198.51.100.2/24 dev eth0
nsx srv ip addr add 10.0.0.2/32 dev lo
nsx srv ip route add default via 198.51.100.1
# srv ignores connection attempts to its port 9, so that a spoofed SYN
# leaves a half-open connection on the gateway (see "destination policy").
nsx srv nft add table inet e2e
nsx srv nft add chain inet e2e input '{ type filter hook input priority filter; policy accept; }'
nsx srv nft add rule inet e2e input tcp dport 9 tcp flags syn / syn,ack drop

# wait_ready LOGFILE
wait_ready() {
	for _ in $(seq 50); do
		grep -q ready "$1" 2>/dev/null && return 0
		sleep 0.1
	done
	cat "$1"
	fail "helper did not start ($1)"
}
# spawn NS LOG COMMAND...: start a background helper. The background job is
# a plain command, so $! is the helper's own pid (ip netns exec execs it).
spawn() {
	local ns=$1 out=$2
	shift 2
	ip netns exec "g64-$ns" "$@" >"$WORK/$out" 2>&1 &
	PIDS+=($!)
	wait_ready "$WORK/$out"
}
spawn srv serve.log python3 "$HELPER" serve
spawn srv dns.log python3 "$HELPER" dns-server
spawn gw listen-gw.log python3 "$HELPER" listen 192.0.2.1 7777
spawn vm1 listen-vm1.log python3 "$HELPER" listen :: 8080
check "IPv4 side works without the gateway (gw -> 10.0.0.2)" nsx gw ping -c 1 -W 2 10.0.0.2
check "gateway's own IPv4 service answers on the WAN side" \
	nsx rtr timeout 3 bash -c 'exec 3<>/dev/tcp/192.0.2.1/7777'

cat >"$WORK/gate64.conf" <<EOF
tun_name = nat64
pool4 = 198.18.0.0/22
admin_listen = 127.0.0.1:8064
state_dir = $STATE
dns64_listen = [2001:db8:1::1]:53, [2001:db8:2::1]:53
dns64_upstream = 198.51.100.2
EOF

start_gw() {
	ip netns exec g64-gw "$BIN" run -config "$WORK/gate64.conf" >>"$WORK/gate64.log" 2>&1 &
	GWPID=$!
	for _ in $(seq 150); do
		if [ "$(py gw api-unauth "$API" GET /api/session 2>/dev/null)" = 401 ]; then
			return 0
		fi
		kill -0 "$GWPID" 2>/dev/null || fail "gate64 exited during startup"
		sleep 0.2
	done
	fail "gate64 did not start"
}

stop_gw() {
	local rc=0
	kill -TERM "$GWPID"
	wait "$GWPID" || rc=$?
	GWPID=
	[ "$rc" = 0 ] || fail "gate64 exited with status $rc"
}

check_clean() {
	if nsx gw nft list table inet gate64 >/dev/null 2>&1; then fail "the nftables table is still there"; fi
	if nsx gw ip link show nat64 >/dev/null 2>&1; then fail "the TUN device is still there"; fi
	[ -z "$(nsx gw ip -6 route show 64:ff9b::/96)" ] || fail "the NAT64 prefix route is still there"
	[ -z "$(nsx gw ip -4 route show 198.18.0.0/22)" ] || fail "the IPv4 pool route is still there"
	ok "clean exit: no nftables table, TUN device or routes left behind"
}

# set_rules JSON...: replace the whole whitelist.
set_rules() {
	local id
	for id in $(api GET /api/whitelist | json '" ".join(e["id"] for e in d["entries"])'); do
		api DELETE "/api/whitelist/$id" >/dev/null
	done
	local r
	for r in "$@"; do api POST /api/whitelist "$r" >/dev/null; done
}

log "start gate64"
start_gw
ok "gate64 started"

# ---------------------------------------------------------------------
log "admin API requires a login"
for req in "GET /api/status" "GET /api/whitelist" "POST /api/whitelist" "DELETE /api/whitelist/x" "PUT /api/settings"; do
	# shellcheck disable=SC2086
	code=$(py gw api-unauth "$API" $req)
	[ "$code" = 401 ] || fail "$req without a session returned $code, expected 401"
done
ok "anonymous API calls are refused with 401"

# ---------------------------------------------------------------------
log "empty whitelist: everyone is refused"
[ "$(api GET /api/whitelist | json 'd["acl_enabled"], len(d["entries"])')" = "True 0" ] ||
	fail "expected an enabled, empty whitelist on first start"
check "vm1 gets no answer" py vm1 udp-blocked "$DST"
check "vm1 cannot ping through the gateway" bash -c "! ip netns exec g64-vm1 ping -c 1 -W 1 $DST"
denied=$(api GET /api/denied)
echo "$denied" | json '[x for x in d["denied"] if x["ipv6"] == "2001:db8:1::10" and x.get("mac") == "52:54:00:00:00:10"][0]' >/dev/null ||
	fail "vm1 is not listed among the refused clients: $denied"
ok "refused clients are reported with IPv6 and MAC address"

# ---------------------------------------------------------------------
log "IPv6 rule: vm1's /64"
set_rules '{"ipv6": "2001:db8:1::/64", "note": "vm1 subnet"}'
check "ping (ICMPv6 echo <-> ICMP echo)" nsx vm1 ping -c 2 -W 2 "$DST"
check "TCP download 5 MiB" py vm1 tcp-get "$DST" 5242880
check "TCP upload 5 MiB" py vm1 tcp-put "$DST" 5242880
check "UDP small datagram" py vm1 udp-echo "$DST" 64
check "UDP 3000-byte datagram (fragmented both ways)" py vm1 udp-echo "$DST" 3000
check "closed UDP port -> ICMPv6 port unreachable" py vm1 udp-refused "$DST" 9999
check "path MTU discovery through the 1300-byte IPv4 hop" py vm1 pmtu "$DST" 1400 1320
check "vm2 (not listed) still gets no answer" py vm2 udp-blocked "$DST"
check "translator answers pings to its own address" nsx vm1 ping -c 1 -W 2 64:ff9b::198.18.0.1

# ---------------------------------------------------------------------
log "destination policy"
check "private IPv4 (10.0.0.2) is not reachable through NAT64" py vm1 connect-fails 64:ff9b::10.0.0.2 5001
check "the gateway's own IPv4 services are not reachable through NAT64" py vm1 connect-fails 64:ff9b::192.0.2.1 7777
v4=$(api GET /api/mappings | json '[m["ipv4"] for m in d["mappings"] if m["ipv6"] == "2001:db8:1::10"][0]')
[ -n "$v4" ] || fail "no address mapping for vm1"
ok "vm1 is mapped to $v4"
check "IPv4 side cannot open connections to vm1 through $v4" \
	bash -c "! ip netns exec g64-rtr timeout 3 bash -c 'exec 3<>/dev/tcp/$v4/8080'"
check "IPv4 side cannot ping vm1 through $v4" bash -c "! ip netns exec g64-rtr ping -c 1 -W 1 $v4"
# rtr sends with vm1's pool address as its source. The gateway must not
# forward and masquerade that: the reply would reach vm1, and a TCP SYN from
# the IPv4 side would then open a connection to vm1.
spawn vm1 silent.log python3 "$HELPER" udp-silent 7000 4
silent=${PIDS[-1]}
py rtr spoof-udp "$v4" 7000 198.51.100.2 5002
if wait "$silent"; then
	ok "a datagram from the IPv4 side with vm1's pool address as source gets no reply to vm1"
else
	sed 's/^/         /' "$WORK/silent.log"
	fail "a datagram from the IPv4 side with vm1's pool address as source got a reply to vm1"
fi
ip netns exec g64-rtr python3 "$HELPER" spoof-syn "$v4" 8080 198.51.100.2 9 4 &
syn=$!
sleep 1
check "an IPv4 host cannot connect to vm1 after a SYN spoofed with vm1's pool address" \
	py srv connect4-fails 9 192.0.2.1 8080
wait "$syn" || true

# ---------------------------------------------------------------------
log "MAC rule: vm2's MAC"
set_rules '{"mac": "52:54:00:00:00:20", "note": "vm2"}'
check "vm2 passes" py vm2 udp-echo "$DST" 64
check "vm1 is refused" py vm1 udp-blocked "$DST"

# ---------------------------------------------------------------------
log "a MAC-whitelisted client cannot exhaust the address pool"
gwmac=$(nsx gw cat /sys/class/net/lan2/address)
check "vm2 sends from 1500 source addresses in 1500 different /64s" py vm2 spray eth0 "$gwmac" 1500 "$DST" 5002
sleep 1
st=$(api GET /api/status)
echo "         pool: $(echo "$st" | json '"%d of %d addresses in use" % (d["pool"]["used"], d["pool"]["capacity"])')"
limited=$(echo "$st" | json 'd["acl"]["rate_limited_packets"]')
[ "$limited" -gt 1000 ] || fail "only $limited packets were counted as new sources over the per-MAC limit"
ok "the status counts $limited packets over the per-MAC limit of new source addresses"
set_rules '{"mac": "52:54:00:00:00:20", "note": "vm2"}' '{"ipv6": "2001:db8:1::12", "note": "vm1, new address"}'
check "a new client still gets a pool address" env SRC=2001:db8:1::12 ip netns exec g64-vm1 python3 "$HELPER" udp-echo "$DST" 64

# ---------------------------------------------------------------------
log "binding: vm1's MAC together with 2001:db8:1::10"
set_rules '{"mac": "52:54:00:00:00:10", "ipv6": "2001:db8:1::10", "note": "vm1 bound"}'
check "vm1 from 2001:db8:1::10 passes" env SRC=2001:db8:1::10 ip netns exec g64-vm1 python3 "$HELPER" udp-echo "$DST" 64
check "vm1 from 2001:db8:1::11 is refused" env SRC=2001:db8:1::11 ip netns exec g64-vm1 python3 "$HELPER" udp-blocked "$DST"
check "vm2 is refused" py vm2 udp-blocked "$DST"

# ---------------------------------------------------------------------
log "removing a rule cuts live traffic"
id=$(api GET /api/whitelist | json 'd["entries"][0]["id"]')
check "an IPv4 -> vm1 UDP stream stops when its rule is deleted" \
	env SRC=2001:db8:1::10 ip netns exec g64-vm1 python3 "$HELPER" stream-cut "$DST" \
	ip netns exec g64-gw python3 "$HELPER" api "$API" "$STATE" DELETE "/api/whitelist/$id"
check "vm1 is refused afterwards" env SRC=2001:db8:1::10 ip netns exec g64-vm1 python3 "$HELPER" udp-blocked "$DST"

# ---------------------------------------------------------------------
log "whitelist switch"
api PUT /api/settings '{"acl_enabled": false}' >/dev/null
check "with the whitelist disabled, vm2 passes" py vm2 udp-echo "$DST" 64
api PUT /api/settings '{"acl_enabled": true}' >/dev/null
check "with the whitelist enabled again, vm2 is refused" py vm2 udp-blocked "$DST"

# ---------------------------------------------------------------------
log "DNS64"
set_rules '{"ipv6": "2001:db8:1::/64", "note": "vm1 subnet"}'
check "A-only name gets a synthesized AAAA" py vm1 dns 2001:db8:1::1 www.v4only.test 64:ff9b::198.51.100.2
check "existing AAAA records are passed through" py vm1 dns 2001:db8:1::1 dual.test 2001:db8:99::1
check "the whitelist applies to DNS64 too (vm2 gets no answer)" py vm2 dns-blocked 2001:db8:2::1 www.v4only.test
check "the gateway's own queries to DNS64 need no whitelist rule" py gw dns 2001:db8:2::1 www.v4only.test 64:ff9b::198.51.100.2

# ---------------------------------------------------------------------
log "the nftables table is restored if something deletes it"
nsx gw nft delete table inet gate64
for _ in $(seq 60); do
	nsx gw nft list table inet gate64 >/dev/null 2>&1 && break
	sleep 0.5
done
nsx gw nft list table inet gate64 >/dev/null 2>&1 || fail "the table was not re-created"
ok "table re-created"
check "vm1 passes" py vm1 udp-echo "$DST" 64
check "vm2 is refused" py vm2 udp-blocked "$DST"

# ---------------------------------------------------------------------
log "restart"
stop_gw
check_clean
start_gw
ok "gate64 restarted"
rules=$(api GET /api/whitelist | json '",".join(e["ipv6"] + "/" + e.get("note", "") for e in d["entries"])')
[ "$rules" = "2001:db8:1::/64/vm1 subnet" ] || fail "whitelist after restart: $rules"
ok "whitelist survived the restart"
v4b=$(api GET /api/mappings | json '[m["ipv4"] for m in d["mappings"] if m["ipv6"] == "2001:db8:1::10"][0]')
[ "$v4b" = "$v4" ] || fail "vm1's mapping changed across the restart: $v4 -> $v4b"
ok "address mappings survived the restart"
check "vm1 passes" py vm1 udp-echo "$DST" 64
check "TCP download 1 MiB" py vm1 tcp-get "$DST" 1048576
check "vm2 is refused" py vm2 udp-blocked "$DST"

# ---------------------------------------------------------------------
log "releasing an address mapping"
# A released address may go to another client only once the kernel holds
# no connection for it: a reply to one would reach the new owner.
env SRC=2001:db8:1::10 ip netns exec g64-vm1 python3 "$HELPER" tcp-get "$DST" 400000000 >"$WORK/download.log" 2>&1 &
dl=$!
PIDS+=("$dl")
n=0
for _ in $(seq 50); do
	n=$(py gw ct-count "$v4")
	[ "$n" -gt 0 ] && break
	sleep 0.1
done
[ "$n" -gt 0 ] || fail "no connection of $v4 in the kernel during the download"
ok "the kernel tracks $n connection(s) of vm1's pool address $v4 during a download"
res=$(api DELETE /api/mappings/2001:db8:1::10)
echo "$res" | json '"warning" not in d and d["released"] == 1 or sys.exit(1)' >/dev/null ||
	fail "release answered $res"
left=$(py gw ct-count "$v4")
[ "$left" = 0 ] || fail "$left connection(s) of $v4 left in the kernel after the release"
ok "releasing vm1's mapping deletes the kernel's connections of $v4"
sleep 3
q=$(api GET /api/status | json 'd["pool"]["quarantined"]')
[ "$q" = 0 ] || fail "$q released address(es) still quarantined"
[ "$(py gw ct-count "$v4")" = 0 ] || fail "connections of $v4 came back"
ok "the released address is free again, with no connection left in the kernel"
kill "$dl" 2>/dev/null || true
wait "$dl" 2>/dev/null || true
check "vm1 gets a new mapping and passes" env SRC=2001:db8:1::10 ip netns exec g64-vm1 python3 "$HELPER" udp-echo "$DST" 64
check "the release is in the audit log" bash -c "ip netns exec g64-gw python3 '$HELPER' api '$API' '$STATE' GET /api/audit | grep -q mapping.release"

# ---------------------------------------------------------------------
log "after a crash"
# vm1 gets a mapping for ::11 right before gate64 is killed: it is not saved.
set_rules '{"ipv6": "2001:db8:1::/64", "note": "vm1 subnet"}'
check "vm1 from 2001:db8:1::11 passes" env SRC=2001:db8:1::11 ip netns exec g64-vm1 python3 "$HELPER" udp-echo "$DST" 64
v4c=$(api GET /api/mappings | json '[m["ipv4"] for m in d["mappings"] if m["ipv6"] == "2001:db8:1::11"][0]')
[ "$(py gw ct-count "$v4c")" -gt 0 ] || fail "no connection of $v4c in the kernel"
kill -KILL "$GWPID"
wait "$GWPID" 2>/dev/null || true
GWPID=
nsx gw nft list table inet gate64 >/dev/null 2>&1 || fail "the crash did not leave the table behind"
start_gw
ok "gate64 starts again after being killed, taking over the table it left"
if api GET /api/mappings | json '[m for m in d["mappings"] if m["ipv6"] == "2001:db8:1::11"][0]' >/dev/null 2>&1; then
	ok "the mapping of ::11 had been saved before the crash (connections kept)"
else
	[ "$(py gw ct-count "$v4c")" = 0 ] || fail "connections of $v4c, whose mapping was lost, are still in the kernel"
	ok "the kernel's connections of $v4c, whose mapping was lost in the crash, were deleted"
fi
check "vm1 from 2001:db8:1::11 passes again" env SRC=2001:db8:1::11 ip netns exec g64-vm1 python3 "$HELPER" udp-echo "$DST" 64

log "stop"
stop_gw
check_clean

# ---------------------------------------------------------------------
log "a table of the same name that gate64 did not create is left alone"
nsx gw nft add table inet gate64
nsx gw nft add chain inet gate64 mine
if ip netns exec g64-gw timeout 20 "$BIN" run -config "$WORK/gate64.conf" >>"$WORK/gate64.log" 2>&1; then
	fail "gate64 started over somebody else's table"
fi
nsx gw nft list chain inet gate64 mine >/dev/null 2>&1 || fail "gate64 changed somebody else's table"
grep -q "not created by gate64" "$WORK/gate64.log" || fail "the log does not say why gate64 stopped"
if nsx gw ip link show nat64 >/dev/null 2>&1; then fail "the TUN device was created"; fi
ok "gate64 refuses to start, explains why and leaves the table alone"
nsx gw nft delete table inet gate64

# ---------------------------------------------------------------------
log "routes that the pool would take over"
nsx gw ip route add 198.18.1.0/24 dev wan0
if ip netns exec g64-gw "$BIN" check -config "$WORK/gate64.conf" >"$WORK/check.out" 2>&1; then
	fail "gate64 check passed over a route inside the pool"
fi
grep -q "overlaps existing routes (198.18.1.0/24 dev wan0)" "$WORK/check.out" || fail "gate64 check does not name the conflicting route: $(cat "$WORK/check.out")"
if ip netns exec g64-gw timeout 20 "$BIN" run -config "$WORK/gate64.conf" >>"$WORK/gate64.log" 2>&1; then
	fail "gate64 started over a route inside its pool"
fi
grep -q "overlaps existing routes (198.18.1.0/24 dev wan0)" "$WORK/gate64.log" || fail "the log does not name the conflicting route"
[ -n "$(nsx gw ip -4 route show 198.18.1.0/24)" ] || fail "the conflicting route was removed"
if nsx gw nft list table inet gate64 >/dev/null 2>&1; then fail "a table was left behind"; fi
ok "gate64 check reports a route inside the pool; gate64 does not start over it and leaves it alone"
nsx gw ip route del 198.18.1.0/24 dev wan0

printf '\n\033[32mall %d checks passed\033[0m\n' "$PASS"
