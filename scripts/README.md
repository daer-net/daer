# Scripts

These scripts install daer, verify delivery and observe a running service.
The [test harness](../docs/dev/guides/testing.md) lives under `tests/`. Its isolated
fixtures reuse the same delivery and load checks as site acceptance.

## Layout

| Path | Runs as | Entry point | Answers |
| :--- | :--- | :--- | :--- |
| `dev.py` | user | `python3 scripts/dev.py doctor` | Checks worktree dependency sources and index hygiene. |
| `e2e_vm.py` | user | `cargo xtask e2e vm` | Packages the existing privileged gates for offline KVM execution. |
| `install.sh` | user; `sudo` for backup/copy/rollback | `scripts/install.sh` | Builds from source or downloads prebuilt binaries with `--release` or checks a local package with `--archive FILE SHA256`, backs up any existing install under `/var/lib/daer/backups`, installs under `/usr`, and reloads the systemd unit. Supports `--rollback [BACKUP]` and `--list-backups`. |
| `delivery-check.sh` | root (`sudo`); `--preflight` as user | direct | Manual release gate: real daemon, real TCX, a real node, and the `SIGKILL` lifetime proof. Needs a site config and a disposable host. |
| `delivery.py` | root in the delivery fixture | via `delivery-check.sh` | Correlates the request endpoints, routing decision, node selection and clean completion. Checks network cleanup and direct traffic after termination. |
| `soak.py` | daemon owner with access to the process and status socket | `python3 scripts/soak.py` | Samples externally supplied traffic and verifies resource budgets and drain. See [service acceptance](../docs/dev/guides/testing.md#automated-service-acceptance). |
| `rules/dat_to_rules.py` | user | `python3 scripts/rules/dat_to_rules.py` | Converts a legacy `geoip.dat` / `geosite.dat` into Canonical Rule Source (`.rules`). It is a producer tool, not a test runner. |

## Install

```sh
scripts/install.sh
```

The builds and the staging step run as the invoking user, so `cargo`, `rustup` and the build
cache stay usable, and a compromised `target/` is never executed as root. `sudo` is used only
to back up any existing installed files under `/var/lib/daer/backups/<timestamp>` (retaining
the latest 5 by default via `DAER_BACKUP_KEEP`), install each staged file under `/usr`, and
run `systemctl daemon-reload`. The artifact list is owned by `cargo xtask install`; this
script does not restate it. Start or restart the daemon explicitly after installing. To
restore the previous version, run `scripts/install.sh --rollback` (or pass a specific backup
name listed by `scripts/install.sh --list-backups`).

## Delivery check

```sh
scripts/delivery-check.sh --config target/site.toml --preflight
sudo DAER_E2E_NODE=expected-node scripts/delivery-check.sh --config target/site.toml
```

Replace `expected-node` with the intended node name. Preflight checks the local
build, tools and configuration. Run the second command on a disposable host.
It starts the daemon, checks HTTPS delivery to `example.com` through that node
and terminates the daemon with `SIGKILL`. It then checks the original network
state and makes a direct request. Keep site credentials in a private file
under the ignored `target/` directory or outside the tree.

## Legacy `.dat` converter

`rules/dat_to_rules.py` is used by `tests/integration/drb_dat_unpack.rs` and by the operator
guides for one-time migration of legacy GeoData files. It is a producer, not an orchestration
layer, so it stays out of the test-harness rewrite.
