#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> Running automated Milestone Test (Rust kmain in 64-bit mode) in headless QEMU..."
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

grep -q "\[S2\] Kernel ELF loaded from disk into RAM" "${LOG_FILE}" || {
    echo "FAIL: Missing Stage 2 disk load marker."
    exit 1
}

grep -q "\[S2\] Kernel ELF64 parsed & loaded to 0x100000" "${LOG_FILE}" || {
    echo "FAIL: Missing ELF64 parse marker."
    exit 1
}

grep -q "\[K\] 64-bit kernel started execution at 0x100000" "${LOG_FILE}" || {
    echo "FAIL: Missing kernel start marker."
    exit 1
}

grep -q "\[K\] BootInfo verified: magic='HUNT', version=1" "${LOG_FILE}" || {
    echo "FAIL: Missing BootInfo verification marker."
    exit 1
}

grep -q "\[K\] 64-bit Rust kernel milestone reached successfully" "${LOG_FILE}" || {
    echo "FAIL: Missing 64-bit Rust kernel milestone marker."
    exit 1
}

grep -q "\[CRYPTO\] Official NIST FIPS 180-4 SHA-256 test vectors PASSED" "${LOG_FILE}" || {
    echo "FAIL: Missing NIST crypto test vector verification."
    exit 1
}

grep -q "\[VISUALIZER\]          TAMPER-EVIDENT BOOT FINGERPRINT" "${LOG_FILE}" || {
    echo "FAIL: Missing tamper-evident visualizer marker."
    exit 1
}

grep -q "\[VISUALIZER\] 4x4 Color-Grid Fingerprint:" "${LOG_FILE}" || {
    echo "FAIL: Missing 4x4 color-grid marker."
    exit 1
}

echo "==> [MILESTONE PASSED] Rust kmain() runs in 64-bit mode via custom BIOS bootloader & ELF64 parser!"
exit 0
