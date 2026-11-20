#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"

if [[ ! -f "${DISK_IMG}" ]]; then
    echo "ERROR: Disk image ${DISK_IMG} not found. Run 'make disk' first."
    exit 1
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> Running automated Stage 1 & Stage 2 MBR boot test in headless QEMU..."
set +e
qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio \
    -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
QEMU_EXIT_CODE=$?
set -e

cat "${LOG_FILE}"

EXPECTED_EXIT_CODE=33
if [[ "${QEMU_EXIT_CODE}" -ne "${EXPECTED_EXIT_CODE}" ]]; then
    echo "FAIL: Expected QEMU exit code ${EXPECTED_EXIT_CODE}, but got ${QEMU_EXIT_CODE}."
    exit 1
fi

grep -q "\[S1\] Booting..." "${LOG_FILE}" || {
    echo "FAIL: Missing Stage 1 boot marker."
    exit 1
}

grep -q "\[S1\] Stage 2 loaded, A20 OK" "${LOG_FILE}" || {
    echo "FAIL: Missing Stage 1 A20/load marker."
    exit 1
}

grep -q "\[S2\] Entered Stage 2 stub successfully" "${LOG_FILE}" || {
    echo "FAIL: Missing Stage 2 entry marker."
    exit 1
}

echo "==> [TEST PASSED] Stage 1 MBR & Stage 2 boot test succeeded."
exit 0
