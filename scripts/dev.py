#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify Cargo's effective netune sources before local development or release."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
NETUNE = ROOT.parent / "netune"
TEMPLATE = ROOT / ".cargo/local.toml.example"
OVERRIDE = ROOT / ".cargo/config.local.toml"
UPSTREAM = "https://github.com/ming2k/netune.git"


def run(*args, cwd=ROOT):
    env = os.environ.copy()
    if cwd != ROOT:
        # Hooks export the caller's index and Git directory into child processes.
        for key in run("git", "rev-parse", "--local-env-vars").splitlines():
            env.pop(key, None)
    return subprocess.check_output(args, cwd=cwd, env=env, timeout=180, text=True).strip()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(packages, names, tag, local):
    seen = set()
    revisions = set()
    for package in packages:
        name = package["name"]
        source = package["source"] or ""
        if not (name == "netune" or name.startswith("netune-") or UPSTREAM in source):
            continue
        require(name in names, f"missing template entry for {name}")
        require(name not in seen, f"duplicate netune package: {name}")
        seen.add(name)
        if local:
            expected = NETUNE / "crates" / name / "Cargo.toml"
            require(not source and Path(package["manifest_path"]).resolve() == expected.resolve(),
                    f"{name} must come from {expected}")
        else:
            prefix = f"git+{UPSTREAM}?tag={tag}#"
            require(source.startswith(prefix) and re.fullmatch("[0-9a-f]{40}", source[len(prefix):]),
                    f"{name} must use the pinned Git tag {tag}")
            revisions.add(source[len(prefix):])
    require(seen == names, f"unused template entries: {sorted(names - seen)}")
    require(len(revisions) <= 1, "mixed netune Git revisions")
    return next(iter(revisions), None)


def graph(local, setup):
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
    deps = manifest["workspace"]["dependencies"]
    tag = deps["netune"]["tag"]
    patches = tomllib.loads(TEMPLATE.read_text())["patch"][UPSTREAM]
    for name, patch in patches.items():
        require(patch == {"path": f"../netune/crates/{name}"}, f"unexpected override for {name}")
    for name, dep in deps.items():
        if name == "netune" or name.startswith("netune-"):
            require(name in patches and dep.get("git") == UPSTREAM and dep.get("tag") == tag,
                    f"inconsistent workspace pin for {name}")
    if local:
        require((NETUNE / "Cargo.toml").is_file(), f"missing sibling {NETUNE}")
        require(not OVERRIDE.is_symlink(), "local Cargo configuration cannot be a symlink")
        if setup and not OVERRIDE.exists():
            with OVERRIDE.open("xb") as config:
                config.write(TEMPLATE.read_bytes())
        require(OVERRIDE.is_file()
                and OVERRIDE.read_bytes() == TEMPLATE.read_bytes(),
                f"compare {OVERRIDE} with {TEMPLATE} before running setup")
    else:
        require(not OVERRIDE.exists(), "release checkout contains a local override")
    args = ["cargo", "metadata", "--format-version", "1"]
    if not (setup and local):
        args.append("--locked")
    metadata = json.loads(run(*args))
    for key in ("target_directory", "build_directory"):
        if key in metadata:
            require(Path(metadata[key]).resolve() == ROOT / "target",
                    f"{key} must be the worktree's own target/")
    rev = verify(metadata["packages"], set(patches), tag, local)
    if local:
        rev = run("git", "rev-parse", "HEAD", cwd=NETUNE)
        if run("git", "status", "--porcelain", cwd=NETUNE):
            rev += " (dirty)"
    print(f"verified {len(patches)} packages from {NETUNE if local else tag} at {rev}")


def check_index(tracked, local, staged):
    for name in tracked:
        private = (name == ".cargo/config.local.toml" or name.startswith("persist.d/")
                   or ("/" not in name and name.startswith("daer.") and name.endswith(".toml")
                       and name != "daer.example.toml"))
        require(not private, "private runtime data must stay out of Git")
    require(not (local and "Cargo.lock" in staged), "keep the patched local Cargo.lock unstaged")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["setup", "doctor", "verify-graph", "pre-commit"])
    args = parser.parse_args()
    try:
        ref = run("git", "rev-parse", "--abbrev-ref", "HEAD")
        local = ref == "local"
        if args.command == "verify-graph":
            require(not local, "release verification requires a checkout outside local")
        if local:
            require((ROOT / ".git").is_file(), "local requires a linked worktree")
        check_index(run("git", "ls-files", "-z").split("\0"), local,
                    run("git", "diff", "--cached", "--name-only", "-z").split("\0"))
        changes = " (dirty)" if run("git", "status", "--porcelain") else ""
        print(f"daer {ref} {run('git', 'rev-parse', 'HEAD')}{changes} in {ROOT}")
        graph(local, args.command == "setup")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"daer dev: {error}\n")


if __name__ == "__main__":
    main()
