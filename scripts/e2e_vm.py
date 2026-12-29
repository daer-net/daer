#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Package the xtask gates into a disposable offline Linux initramfs."""

import argparse
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile


def install(root, source, dest):
    target = root / dest.relative_to("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(0o755)


def executable(root, source, dest):
    install(root, source, dest)
    libs = subprocess.run(["ldd", source], capture_output=True, text=True, timeout=10)
    output = libs.stdout + libs.stderr
    if "not found" in output or (libs.returncode and "not a dynamic executable" not in output):
        raise RuntimeError(output)
    for lib in re.findall(r"(/[^\s]+) \(0x", output):
        install(root, lib, Path(lib))


def initramfs(root, modules, args):
    # Use the compiled workspace path for tests that locate fixtures with env!().
    workspace = Path.cwd()
    for directory in ("dev", "sys", "proc", "etc", "tmp", "run", "var/run", "sbin"):
        (root / directory).mkdir(parents=True, exist_ok=True)
    for tool in "busybox ip nft mount umount nsenter unshare timeout sysctl dnsmasq modprobe".split():
        source = shutil.which(tool)
        if not source:
            raise SystemExit(f"missing guest tool: {tool}")
        executable(root, source, Path("/bin") / tool)
    (root / "bin/sh").symlink_to("busybox")
    (root / "sbin/modprobe").symlink_to("/bin/modprobe")
    (root / "etc/passwd").write_text("root:x:0:0::/:/bin/sh\nnobody:x:65534:65534::/:/bin/false\n")
    (root / "etc/group").write_text("root:x:0:\nnogroup:x:65534:\nnobody:x:65534:\n")
    (root / "etc/hosts").write_text("127.0.0.1 localhost\n::1 localhost\n")
    # Exclude distribution build trees, source links and development headers.
    moddir = root / "lib/modules" / modules.name
    moddir.mkdir(parents=True)
    for index in modules.glob("modules.*"):
        if index.is_file():
            shutil.copyfile(index, moddir / index.name)
    shutil.copytree(modules / "kernel", moddir / "kernel", symlinks=True)
    executable(root, args.binary, Path("/bin/e2e"))
    executable(root, "target/debug/daer", workspace / "target/debug/daer")
    for obj in ("datapath.bpf.o", "datapath_test.bpf.o"):
        path = workspace / "target/ebpf" / obj
        install(root, path, path)
    init = root / "init"
    init.write_text(f"""#!/bin/sh
set -eu
export PATH=/bin:/sbin
/bin/busybox --install -s /bin
trap 'poweroff -f' EXIT
mount -t devtmpfs devtmpfs /dev
test "$(uname -r)" = {shlex.quote(modules.name)}
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t cgroup2 none /sys/fs/cgroup
mount -t bpf bpf /sys/fs/bpf
mount -t tracefs tracefs /sys/kernel/tracing
ip link set lo up
cd {shlex.quote(str(workspace))}
e2e --include-ignored --nocapture --test-threads=1 {shlex.join(args.kernel_tests)}
export DAER_NETNS_TEST=1
unshare --net --mount --propagation private sh -c {shlex.quote(args.bootstrap)} _ /bin/e2e --nocapture --test-threads=1 {shlex.join(args.ingress_tests)}
echo DAER_VM_PASSED
""")
    init.chmod(0o755)
    archive = root.parent / "initramfs.cpio"
    names = b"".join(os.fsencode(p.relative_to(root)) + b"\0" for p in root.rglob("*"))
    with archive.open("wb") as out:
        subprocess.run(["cpio", "--null", "-o", "-H", "newc", "--owner=0:0"],
                       cwd=root, input=names, stdout=out, check=True, timeout=60)
    return archive


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("bootstrap")
    parser.add_argument("--kernel-tests", nargs="+", required=True)
    parser.add_argument("--ingress-tests", nargs="+", required=True)
    args = parser.parse_args()
    if not all(os.environ.get(k) for k in ("DAER_VM_KERNEL", "DAER_VM_MODULES")):
        parser.error("set DAER_VM_KERNEL and DAER_VM_MODULES to a matching kernel and module directory")
    kernel = Path(os.environ["DAER_VM_KERNEL"]).resolve(strict=True)
    modules = Path(os.environ["DAER_VM_MODULES"]).resolve(strict=True)
    if not (modules / "modules.dep.bin").is_file():
        parser.error("DAER_VM_MODULES must contain modules.dep.bin")
    with tempfile.TemporaryDirectory(prefix="daer-vm-", dir="target") as tmp:
        archive = initramfs(Path(tmp) / "root", modules, args)
        result = subprocess.run([
            "qemu-system-x86_64", "-accel", "kvm", "-cpu", "host", "-smp", "2",
            "-m", "2048", "-nodefaults", "-no-reboot", "-display", "none",
            "-nic", "none", "-serial", "stdio", "-monitor", "none",
            "-kernel", kernel, "-initrd", archive,
            "-append", "console=ttyS0 panic=1 quiet random.trust_cpu=on",
        ], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=240, check=True)
        log = result.stdout.decode(errors="replace").replace("\r", "")
        print(log)
        if ("DAER_VM_PASSED" not in log.splitlines() or "skipped: " in log
                or "running 0 tests" in log or "Kernel panic" in log):
            raise SystemExit("incomplete or skipped guest tests")


if __name__ == "__main__":
    main()
