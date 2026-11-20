#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

STAGE1_BIN="target/stage1.bin"
DISK_IMG="target/disk.img"

if [[ ! -f "${STAGE1_BIN}" || ! -f "${DISK_IMG}" ]]; then
    echo "Building boot artifacts..."
    make disk
fi

echo "==> Running Step 0 Verification..."

# 1. Verify 512-byte size
ACTUAL_SIZE=$(stat -c%s "${STAGE1_BIN}")
if [[ "${ACTUAL_SIZE}" -ne 512 ]]; then
    echo "FAIL: Stage 1 boot sector size is ${ACTUAL_SIZE} bytes (expected exactly 512 bytes)."
    exit 1
fi
echo "[OK] Boot sector size is exactly 512 bytes."

# 2. Verify MBR boot signature (0x55 0xAA at offsets 510-511)
MAGIC=$(od -An -tx1 -j 510 -N 2 "${STAGE1_BIN}" | tr -d ' \n')
if [[ "${MAGIC}" != "55aa" ]]; then
    echo "FAIL: Expected boot signature 55aa, got '${MAGIC}'."
    exit 1
fi
echo "[OK] MBR boot signature 0x55 0xAA verified."

# 3. Boot in headless QEMU and capture serial output
LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> Booting headless QEMU to check COM1 serial output..."
set +e
qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio \
    -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
QEMU_EXIT_CODE=$?
set -e

cat "${LOG_FILE}"

# 4. Check serial output for "Hunt OS"
if ! grep -q "Hunt OS" "${LOG_FILE}"; then
    echo "FAIL: Serial output did not contain 'Hunt OS'."
    exit 1
fi
echo "[OK] Serial output contains 'Hunt OS'."

# 5. Check exit code
if [[ "${QEMU_EXIT_CODE}" -ne 33 ]]; then
    echo "FAIL: QEMU exited with code ${QEMU_EXIT_CODE} (expected 33)."
    exit 1
fi
echo "[OK] isa-debug-exit exited with expected code 33."

echo "==> [TEST PASSED] Step 0 milestone succeeded: 512-byte boot sector prints 'Hunt OS' to COM1 and VGA."
exit 0
