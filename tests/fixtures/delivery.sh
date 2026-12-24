#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
set -eu
unset DAER_LAB_SECONDS
case "${1:-}" in
    "") budget=150 ;;
    --sample) budget=260; export DAER_LAB_SECONDS=60 ;;
    --soak) budget=87000; export DAER_LAB_SECONDS=86400 ;;
    *) echo "usage: sh tests/fixtures/delivery.sh [--sample|--soak]" >&2; exit 2 ;;
esac
exec timeout -k 5 "$budget" unshare --mount --net --pid --fork --kill-child --mount-proc sh -eu -s <<'LAB'
mount -t tmpfs tmpfs /run
mount -t sysfs sysfs /sys
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mount -t bpf bpf /sys/fs/bpf
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
    net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.all.arp_filter=0
ip link set lo up
python3 tests/fixtures/readiness.py target/debug/daer
ip netns add origin
ip link add wan type veth peer name remote netns origin
ip link set wan up
ip addr add 192.0.2.1/24 dev wan
ip -n origin link set lo up
ip -n origin link set remote up
ip -n origin addr add 192.0.2.2/24 dev remote
ip route add default via 192.0.2.2
PYTHONPATH=scripts python3 tests/fixtures/delivery_lab.py
LAB
