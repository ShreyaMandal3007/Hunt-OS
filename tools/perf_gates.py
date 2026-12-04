#!/usr/bin/env python3
"""
Hunt OS - CI Hard Performance Gates (Blocks Merge on Any Failure)
1) Boot to Shell (`[SHELL]`) strictly under 1.000 s in QEMU.
2) Stripped kernel ELF strictly under 1 MB (1,048,576 bytes).
3) Base ISO (without Tor) strictly under 50 MB (52,428,800 bytes).
"""

import os
import subprocess
import sys
import time

MAX_BOOT_TO_SHELL_SECS = 1.0
MAX_KERNEL_BYTES = 1_048_576
MAX_ISO_BYTES = 52_428_800

KERNEL_PATH = "target/hunt_kernel_stripped.elf"
ISO_PATH = "target/hunt_base_no_tor.iso"


def main() -> int:
    # 1. Kernel Size Gate (< 1 MB)
    k_size = os.path.getsize(KERNEL_PATH)
    print(f"[PERF-GATE] Stripped kernel ELF: {k_size} bytes ({k_size / 1024:.1f} KiB) / limit {MAX_KERNEL_BYTES}")
    if k_size >= MAX_KERNEL_BYTES:
        print(f"FAIL: Kernel exceeds 1 MB limit ({k_size} >= {MAX_KERNEL_BYTES})!", file=sys.stderr)
        return 1

    # 2. Base ISO Size Gate (< 50 MB without Tor)
    iso_size = os.path.getsize(ISO_PATH)
    print(f"[PERF-GATE] Base ISO (without Tor): {iso_size} bytes ({iso_size / (1024*1024):.2f} MiB) / limit {MAX_ISO_BYTES}")
    if iso_size >= MAX_ISO_BYTES:
        print(f"FAIL: Base ISO exceeds 50 MB limit ({iso_size} >= {MAX_ISO_BYTES})!", file=sys.stderr)
        return 1

    # 3. Boot Time Gate (< 1.0s to [SHELL])
    t0 = time.monotonic()
    proc = subprocess.Popen(
        [
            "qemu-system-x86_64",
            "-vga",
            "std",
            "-drive",
            "format=raw,file=target/disk.img",
            "-serial",
            "stdio",
            "-display",
            "none",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    t_shell = None
    assert proc.stdout is not None
    for raw in proc.stdout:
        line = raw.decode(errors="ignore")
        if "[SHELL]" in line and t_shell is None:
            t_shell = time.monotonic() - t0
    t_exit = time.monotonic() - t0
    rc = proc.wait()

    if rc != 33 or t_shell is None:
        print(f"FAIL: QEMU did not reach [SHELL] and exit 33 cleanly (rc={rc}, t_shell={t_shell})", file=sys.stderr)
        return 1

    print(f"[PERF-GATE] Boot to [SHELL]: {t_shell:.3f}s (limit < {MAX_BOOT_TO_SHELL_SECS:.3f}s) | Full exit 33: {t_exit:.3f}s")
    if t_shell >= MAX_BOOT_TO_SHELL_SECS:
        print(f"FAIL: Boot to shell exceeded 1.0s gate ({t_shell:.3f}s >= {MAX_BOOT_TO_SHELL_SECS:.3f}s)!", file=sys.stderr)
        return 1

    print("==> [PERF GATES PASSED] Boot < 1.0s to shell, Kernel < 1 MB, Base ISO < 50 MB!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
