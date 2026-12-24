#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# No host interface, namespace mount, pinned map or sysctl belongs to this fixture.
set -eu
: "${1:?path to the e2e test executable}"
exec timeout 90 unshare --mount --net --pid --fork --kill-child --mount-proc sh -eu -s -- "$1" <<'LAB'
mount -t tmpfs tmpfs /run
mount -t sysfs sysfs /sys
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mount -t bpf bpf /sys/fs/bpf
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
    net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.all.arp_filter=0
ip link set lo up
ip link add wan type veth peer name other
ip link set wan up
ip link set other up
ip addr add 192.0.2.1/24 dev wan
ip -6 addr add 2001:db8:1::1/64 dev wan nodad
ip route add default via 192.0.2.2
ip -6 route add default via 2001:db8:1::2
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:02 nud permanent dev wan
ip -6 neigh replace 2001:db8:1::2 lladdr 02:00:00:00:00:02 nud permanent dev wan
ip netns add client
ip link add lan type veth peer name cl netns client
ip link set lan up
ip addr add 10.1.1.1/24 dev lan
ip -6 addr add 2001:db8:2::1/64 dev lan nodad
ip -n client link set cl up
ip -n client addr add 10.1.1.2/24 dev cl
ip -n client -6 addr add 2001:db8:2::2/64 dev cl nodad
ip -n client route add default via 10.1.1.1
ip -n client -6 route add default via 2001:db8:2::1

cat >/run/config.toml <<'CONFIG'
wan-interface = ["wan"]
lan-interface = ["lan"]

[[node]]
name = "vision"
type = "vless"
server = "127.0.0.1"
port = 8443
uuid = "df4af3d0-030e-4062-baa6-eb9dd45298ef"
flow = "xtls-rprx-vision"
[node.security]
type = "tls"
sni = "example.com"

[[election]]
name = "proxy"
type = "manual"
node = "vision"

[routing]
default = "direct"
[[routing.rule]]
name = "explicit-block"
match = "dport(9000)"
action = "block"
[[routing.rule]]
name = "proxy"
match = "l4proto(udp) && dport(443)"
action = "proxy"
CONFIG

test_binary=$1
daemon=target/debug/daer
for mode in off on; do
    export DAER_FEEDBACK_EXPECT=$mode
    set --
    if [ "$mode" = on ]; then set -- --udp-reject; fi
    "$daemon" run -c /run/config.toml "$@" >/run/daemon.log 2>&1 &
    pid=$!
    trap 'cat /run/daemon.log' EXIT
    for attempt in $(seq 1 100); do
        kill -0 "$pid"
        if grep -q daemon.datapath_rebuilt /run/daemon.log; then break; fi
        sleep 0.1
    done
    grep -q daemon.datapath_rebuilt /run/daemon.log
    for side in host client; do
        set --
        if [ "$side" = client ]; then set -- ip netns exec client; fi
        "$@" "$test_binary" --ignored --nocapture control_udp_feedback:: > /run/results
        cat /run/results
        grep -q '1 passed' /run/results
    done
    # Status is sampled every five seconds. Wait for both clients before reading.
    for attempt in $(seq 1 70); do
        "$daemon" status --json >/run/status
        if grep -q '"dropped_policy": 16,' /run/status; then break; fi
        sleep 0.1
    done
    cat /run/status
    grep -q '"dropped_policy": 16,' /run/status
    grep -q '"dropped_failed": 0,' /run/status
    grep -q '"reject_failed": 0,' /run/status
    if [ "$mode" = on ]; then
        grep -q '"udp_reject": true' /run/status
        grep -q '"reject_submitted": 8,' /run/status
        grep -q '"reject_suppressed": 4,' /run/status
    else
        grep -q '"udp_reject": false' /run/status
        grep -q '"reject_submitted": 0,' /run/status
        grep -q '"reject_suppressed": 12,' /run/status
    fi
    kill -TERM "$pid"
    wait "$pid"
    trap - EXIT
done
LAB
