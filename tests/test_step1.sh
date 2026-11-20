#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

KERNEL_BIN="target/hunt_os32.bin"

if [[ ! -f "${KERNEL_BIN}" ]]; then
    echo "ERROR: Kernel image ${KERNEL_BIN} not found. Run 'make build' first."
    exit 1
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> Running automated boot test in headless QEMU..."
set +e
qemu-system-x86_64 \
    -kernel "${KERNEL_BIN}" \
    -serial stdio \
    -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
QEMU_EXIT_CODE=$?
set -e

cat "${LOG_FILE}"

# QEMU isa-debug-exit returns ((val << 1) | 1).
# We wrote 0x10 (16), so expected exit code is ((16 * 2) + 1) = 33.
EXPECTED_EXIT_CODE=33
if [[ "${QEMU_EXIT_CODE}" -ne "${EXPECTED_EXIT_CODE}" ]]; then
    echo "FAIL: Expected QEMU exit code ${EXPECTED_EXIT_CODE}, but got ${QEMU_EXIT_CODE}."
    exit 1
fi

# Verify expected serial markers
grep -q "\[HUNT-OS\] Step 1: 64-bit long mode booted successfully" "${LOG_FILE}" || {
    echo "FAIL: Missing bootloader 64-bit banner."
    exit 1
}

grep -q "\[HUNT-OS\] Step 1: Rust kernel reached kmain successfully" "${LOG_FILE}" || {
    echo "FAIL: Missing Rust kmain banner."
    exit 1
}

grep -q "\[HUNT-OS\] Step 1: Multiboot pointer verified" "${LOG_FILE}" || {
    echo "FAIL: Missing Multiboot pointer verification."
    exit 1
}

echo "==> [TEST PASSED] Step 1 automated verification succeeded."
exit 0
