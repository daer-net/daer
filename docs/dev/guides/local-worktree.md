# Develop daer with a sibling netune

Keep machine-specific paths in `.cargo/config.local.toml` in the linked
worktree. The shared `.cargo/local.toml.example` is a setup template.
When upgrading, preserve any edits to the old template in the ignored
copy before pulling. Check `git check-ignore -v .cargo/config.local.toml`
and review `git diff --cached -- .cargo Cargo.lock` before promoting changes
to `main`.

Use Python 3.11 or newer and the [build prerequisites](build-and-run.md).
The release graph is checked independently in CI. The development graph uses
the sibling checkout at `../netune` relative to `daer-local`.

## Create a linked checkout

Start with reviewed changes committed on the base you want to test. A new Git
worktree contains committed files only. Check `git worktree list` first. In the
primary checkout run the following once for a new local ref.

```sh
python3 scripts/dev.py verify-graph
git worktree add -b local ../daer-local HEAD
cd ../daer-local
python3 scripts/dev.py setup
python3 scripts/dev.py doctor
cargo build --bins --locked
```

If the ref already exists and has no checkout, use
`git worktree add ../daer-local local`. Reuse existing linked checkouts in place.
Each worktree requires its own `target/`. Keep `CARGO_TARGET_DIR` and
`CARGO_BUILD_BUILD_DIR` unset unless they resolve to that directory.

The tracked [Cargo configuration](../../../.cargo/config.toml) retains the xtask
alias. Setup copies [the template](../../../.cargo/local.toml.example) to the
ignored local include only if absent. It allows Cargo to resolve a working lock
on `local` only. Compare any stale include with the template, review changes
and refresh it explicitly. Keep this lock unstaged. Never hide it with index flags.

## Guard the index

Run `python3 scripts/dev.py pre-commit` from your existing pre-commit hook.
Preserve custom hooks and check the active dispatcher with
`git config --get core.hooksPath`. A dispatcher that forwards to each worktree's
Git directory needs the command in both locations. Verify the installation in
each checkout with `git hook run pre-commit`. Expect the proper ref and two
different source descriptions. CI also checks the submitted tree independently.

The guard rejects tracked site files, caches, the local include and a staged
local lock. It checks the effective Cargo graph in the working directory.
Review the staged diff separately, especially when staging parts of files.

## Reproduce and promote

1. Run `python3 scripts/dev.py doctor` in each checkout. Record both revisions,
   any dirty state, `rustc -Vv`, and the path and digest of each built binary.
   Preserve a reviewed source diff for dirty builds. A version string cannot
   identify a build.
2. Run [the same controls](cross-repository-debugging.md) with both graphs.
   Keep the same fixture, policy and destination. Change one dependency at a time.
3. Fix the defect in its owning repository. Promote shared transport changes
   through a reviewed netune release. Update the workspace tags, lock and patch
   inventory together if needed. Move only reviewed daer changes to the primary
   checkout and repeat verification there.
4. Run `python3 scripts/dev.py verify-graph` before packaging. It requires the
   locked Git graph and rejects the local ref. Run `cargo build --release --locked
   -p daer-cli --bin daer` and follow [deployment](../../how-to/deployment.md).

Keep credentials in private ignored files. Each checkout maintains a separate
`persist.d/`. Never copy subscriptions or cached links into a test fixture.
