#!/usr/bin/env python3
"""
Hunt OS - CI Hard Performance & Budget Gates (Blocks Merge on Any Failure)
1) Boot to Shell (`[SHELL]`) strictly under 1.000 s in QEMU.
2) Boot to GUI (`[BOOT-GUI]`) strictly under 1.000 s in QEMU.
3) Stripped kernel ELF strictly under 1 MB (1,048,576 bytes).
4) Base ISO (without Tor) strictly under 50 MB (52,428,800 bytes).
5) Memory & Ring 3 payload footprint vs budget (`<= 512` pages user arena, `< 32 MiB` RAM working set).
"""

import os
import re
import subprocess
import sys
import time

MAX_BOOT_TO_SHELL_SECS = 1.0
MAX_BOOT_TO_GUI_SECS = 1.0
MAX_KERNEL_BYTES = 1_048_576
MAX_ISO_BYTES = 52_428_800
MAX_USER_ARENA_BYTES = 2_097_152  # 512 * 4KiB pages (PD1[4])
MAX_STATIC_RAM_BUDGET_BYTES = 8 * 1024 * 1024  # Static kernel+display+userland footprint ceiling
QEMU_MEM_BUDGET_MIB = 128

KERNEL_PATH = "target/hunt_kernel_stripped.elf"
KERNEL_FULL_PATH = "target/x86_64-hunt/release/hunt_kernel_elf"
ISO_PATH = "target/hunt_base_no_tor.iso"
USER_ELFS = [
    ("compositor_svc", "target/compositor_svc.elf", 512 * 4096),
    ("hello_app", "target/hello_app.elf", 512 * 4096),
    ("anomaly_service", "target/anomaly_service.elf", 512 * 4096),
]


def elf_memsz(path: str) -> int:
    out = subprocess.check_output(["readelf", "-lW", path], text=True, stderr=subprocess.DEVNULL)
    total = 0
    for line in out.splitlines():
        if line.strip().startswith("LOAD"):
            parts = line.split()
            for tok in parts:
                pass
            # readelf -lW LOAD columns: Type Offset VirtAddr PhysAddr FileSiz MemSiz Flg Align
            m = re.match(r"^\s*LOAD\s+\S+\s+\S+\s+\S+\s+\S+\s+(0x[0-9a-fA-F]+|\d+)", line)
            if m:
                val = m.group(1)
                total += int(val, 16) if val.startswith("0x") else int(val)
    return total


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

    # 3. Static Memory Budget vs Configured Hardware/Arena Limits
    k_mem = elf_memsz(KERNEL_FULL_PATH if os.path.exists(KERNEL_FULL_PATH) else KERNEL_PATH)
    display_bufs = 640 * 480 + 640 * 480  # Back + Front logical 4bpp/8bpp surfaces + scratch (< 1 MiB)
    u_total = 0
    for name, path, limit in USER_ELFS:
        if os.path.exists(path):
            sz = elf_memsz(path)
            u_total += sz
            print(f"[MEM-BUDGET] Ring3 {name}: ELF MemSiz={sz} B ({sz / 1024:.1f} KiB) / {limit // 1024} KiB cap")
            if sz > limit:
                print(f"FAIL: {name} exceeds Ring 3 arena budget ({sz} > {limit})", file=sys.stderr)
                return 1
    total_static_ram = k_mem + display_bufs + MAX_USER_ARENA_BYTES
    print(
        f"[MEM-BUDGET] Kernel MemSiz={k_mem / 1024:.1f} KiB + DisplayBufs={display_bufs / 1024:.1f} KiB "
        f"+ Ring3 Arena={MAX_USER_ARENA_BYTES // 1024} KiB = {total_static_ram / (1024*1024):.2f} MiB "
        f"/ limit {MAX_STATIC_RAM_BUDGET_BYTES // (1024*1024)} MiB (QEMU default {QEMU_MEM_BUDGET_MIB} MiB)"
    )
    if total_static_ram >= MAX_STATIC_RAM_BUDGET_BYTES:
        print(f"FAIL: Memory footprint {total_static_ram} >= {MAX_STATIC_RAM_BUDGET_BYTES}", file=sys.stderr)
        return 1

    # 4. Boot Time Gates (< 1.0s to [SHELL] and < 1.0s to [BOOT-GUI])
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
    t_gui = None
    assert proc.stdout is not None
    for raw in proc.stdout:
        line = raw.decode(errors="ignore")
        if "[SHELL]" in line and t_shell is None:
            t_shell = time.monotonic() - t0
        if "[BOOT-GUI]" in line and t_gui is None:
            t_gui = time.monotonic() - t0
    t_exit = time.monotonic() - t0
    rc = proc.wait()

    if rc != 33 or t_shell is None or t_gui is None:
        print(
            f"FAIL: QEMU did not reach [SHELL] & [BOOT-GUI] and exit 33 cleanly (rc={rc}, t_shell={t_shell}, t_gui={t_gui})",
            file=sys.stderr,
        )
        return 1

    print(
        f"[PERF-GATE] Boot to [SHELL]: {t_shell:.3f}s (limit < {MAX_BOOT_TO_SHELL_SECS:.3f}s) | "
        f"Boot to [BOOT-GUI]: {t_gui:.3f}s (limit < {MAX_BOOT_TO_GUI_SECS:.3f}s) | Full exit 33: {t_exit:.3f}s"
    )
    if t_shell >= MAX_BOOT_TO_SHELL_SECS:
        print(f"FAIL: Boot to shell exceeded 1.0s gate ({t_shell:.3f}s >= {MAX_BOOT_TO_SHELL_SECS:.3f}s)!", file=sys.stderr)
        return 1
    if t_gui >= MAX_BOOT_TO_GUI_SECS:
        print(f"FAIL: Boot to GUI exceeded 1.0s gate ({t_gui:.3f}s >= {MAX_BOOT_TO_GUI_SECS:.3f}s)!", file=sys.stderr)
        return 1

    print("==> [PERF GATES PASSED] Boot-to-Shell < 1.0s, Boot-to-GUI < 1.0s, Kernel < 1 MB, Base ISO < 50 MB & RAM within budget!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
