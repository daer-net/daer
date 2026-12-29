#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Run from the workspace root. Keep the input and the expected domain count in sync.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl --fail --silent --show-error --location --retry 3 --max-time 90 \
    https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612232203/geosite.dat \
    -o "$work/geosite.dat"
echo "8cd40042c258df361c026216ec8a953ac06f6f01be1adcf433f2100882828886  $work/geosite.dat" | sha256sum --check --strict
python3 scripts/rules/dat_to_rules.py --kind geosite --code cn --dat "$work/geosite.dat" -o "$work/cn.rules"
if [[ -n "${DAER_DRB_BIN:-}" ]]; then
    "$DAER_DRB_BIN" compile "$work/cn.rules" -o "$work/cn.drb"
else
    cargo run --release --locked -p daer-drb -- compile "$work/cn.rules" -o "$work/cn.drb"
fi
export DAER_DRB_CORPUS="$work/cn.drb"
cargo nextest run --release --locked -p daer-tests --profile ci --run-ignored only \
    --no-tests fail --no-capture -E 'binary(integration) & test(/^routing_artifact_budget::/)'
