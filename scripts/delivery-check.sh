#!/usr/bin/env bash
# One-shot privileged check for a daer build with the private ingress namespace.
#
#   sudo scripts/delivery-check.sh --config target/daer-e2e.toml
#
# Use a clean disposable host with forwarding already configured.
# DAER_E2E_NODE optionally pins the node selected by the proxy election.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
config=""
preflight=0

usage() {
    cat <<'EOF'
usage: scripts/delivery-check.sh --config <daer.toml> [--preflight]

Runs the private-ingress end-to-end diagnostic against a locally built daemon.
The config file is required and may contain node credentials; keep it out of git.

  --preflight   Check the kernel, tools, release artifacts, and configuration without
                root and without changing the host. Prints the sudo command to run.
EOF
}

while (($# > 0)); do
    case "$1" in
        --config)
            [[ $# -ge 2 ]] || { echo "error: --config needs a path" >&2; exit 2; }
            config="$2"
            shift 2
            ;;
        --config=*)
            config="${1#*=}"
            shift
            ;;
        --preflight)
            preflight=1
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

[[ -n "$config" ]] || { echo "error: --config is required" >&2; usage >&2; exit 2; }
[[ -f "$config" ]] || { echo "error: config not found: $config" >&2; exit 1; }
config="$(cd "$(dirname "$config")" && pwd)/$(basename "$config")"

if [[ "$preflight" -eq 1 ]]; then
    failures=0
    fail() {
        echo "preflight: $*" >&2
        failures=$((failures + 1))
    }

    kernel_major="$(uname -r | cut -d. -f1)"
    kernel_minor="$(uname -r | cut -d. -f2)"
    if [[ "$kernel_major" -lt 6 || ( "$kernel_major" -eq 6 && "$kernel_minor" -lt 6 ) ]]; then
        fail "daer needs Linux 6.6+ for TCX; running $(uname -r)"
    fi
    for tool in ip nft bpftool curl tc python3 timeout; do
        command -v "$tool" >/dev/null 2>&1 || fail "$tool is missing"
    done
    if [[ ! -x "$root/target/release/daer" ]]; then
        fail "target/release/daer is missing; run cargo build --release -p daer-cli --bin daer"
    fi
    if [[ ! -f "$root/target/ebpf/datapath.bpf.o" ]]; then
        fail "target/ebpf/datapath.bpf.o is missing; run cargo xtask ebpf"
    fi
    if [[ -x "$root/target/release/daer" && -f "$root/target/ebpf/datapath.bpf.o" ]]; then
        "$root/target/release/daer" check -c "$config" --object "$root/target/ebpf/datapath.bpf.o" \
            || fail "daer check rejected the config or object"
    fi

    if [[ "$failures" -ne 0 ]]; then
        echo "preflight failed: $failures issue(s)" >&2
        exit 1
    fi
    echo "preflight ok"
    echo "tc attach: tcx"
    echo "run: sudo $0 --config $config"
    exit 0
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "run this with sudo: sudo $0 --config <path>" >&2
    exit 2
fi

cd "$root"
exec timeout --kill-after=10 160 python3 scripts/delivery.py "$config"
