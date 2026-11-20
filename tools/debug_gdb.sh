#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

echo "Starting QEMU with GDB stub on localhost:1234..."
echo "Connect with: gdb -ex 'target remote localhost:1234' -ex 'set architecture i386:x86-64'"

qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio \
    -s -S
