#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> Running automated Stage 2 Long Mode test in headless QEMU..."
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

grep -q "\[S2\] Switching to 32-bit Protected Mode" "${LOG_FILE}" || {
    echo "FAIL: Missing Protected Mode marker."
    exit 1
}

grep -q "\[S2\] Entered 64-bit Long Mode successfully" "${LOG_FILE}" || {
    echo "FAIL: Missing 64-bit Long Mode marker."
    exit 1
}

echo "==> [TEST PASSED] Stage 2 Long Mode test succeeded."
exit 0
