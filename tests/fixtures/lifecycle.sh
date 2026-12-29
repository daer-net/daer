#!/usr/bin/env bash
# Disposable, preconfigured systemd VM only. Both archives come from trusted builds.
set -euo pipefail
[[ ${DAER_DISPOSABLE_VM:-} == 1 && ! -e /usr/bin/daer && ! -e /etc/daer && ! -e /var/lib/daer ]]
export DAER_NO_SUDO=1
install_package() {
    bash scripts/install.sh --archive "$1" "$(sha256sum "$1" | awk '{print $1}')"
}
healthy() {
    local role="${1:-candidate}"
    systemctl is-active --quiet daer
    if [[ "$role" == baseline ]]; then
        test -S /run/daer/status.sock || test -S /run/daer/control.sock
    else
        test -S /run/daer/status.sock
        test ! -e /run/daer/control.sock
    fi
    test -S /run/daer/admin.sock
    test "$(stat -c %a /run/daer/state.json)" = 600
    test "$(stat -c %a /run/daer/events.jsonl)" = 600
    daer status --json | python3 -c '
import json,sys
s=json.load(sys.stdin)
if s["pid"]!=int(sys.argv[1]) or not s["datapath"]["attached"] or s["datapath"].get("udp_reject"):
    sys.exit("unexpected datapath status")' "$(systemctl show -p MainPID --value daer)"
    test -e /sys/class/net/daer0
}
install_package "$1"
cat >/etc/daer/config.toml <<'CONFIG'
wan-interface = ["wan"]
disable-waiting-network = true
[routing]
default = "direct"
CONFIG
sha256sum /etc/daer/config.toml >/run/config.sha256
sha256sum /usr/bin/{daer,daer-drb} /usr/lib/daer/datapath.bpf.o /usr/lib/systemd/system/daer.service >/run/old.sha256
systemctl start daer
healthy baseline
systemctl stop daer
install_package "$2"
if sha256sum --quiet -c /run/old.sha256 >/dev/null 2>&1; then echo "identical builds" >&2; exit 1; fi
sha256sum -c /run/config.sha256
systemctl start daer
healthy
generation() {
    daer status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["generation"]["id"])'
}
before=$(generation)
systemctl reload daer
for _ in {1..80}; do
    if [[ "$(generation)" != "$before" ]]; then break; fi
    sleep 0.1
done
[[ "$(generation)" != "$before" ]]
healthy
for _ in 1 2; do systemctl restart daer; healthy; done
systemctl stop daer
test ! -e /sys/class/net/daer0
systemctl start daer
healthy
systemctl stop daer
sha256sum /usr/bin/daer >/run/new.sha256
backup=/var/lib/daer/backups/latest/files/usr/bin/daer
cp "$backup" /run/intact
printf 'corrupt' >>"$backup"
if bash scripts/install.sh --rollback >/run/refused 2>&1; then exit 1; fi
grep -q 'integrity check failed' /run/refused
sha256sum -c /run/new.sha256
cp /run/intact "$backup"
bash scripts/install.sh --rollback
sha256sum -c /run/old.sha256
sha256sum -c /run/config.sha256
systemctl start daer
healthy baseline
systemctl stop daer
test ! -e /sys/class/net/daer0
echo "lifecycle passed"
