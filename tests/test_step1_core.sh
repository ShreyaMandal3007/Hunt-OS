#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> Running Step 1 Core Verification (IDT, Exceptions, TSS, IST, APIC, Timer)..."
set +e
qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio \
    -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
QEMU_EXIT_CODE=$?
set -e

cat "${LOG_FILE}"

# 1. Verify QEMU exit code 33
if [[ "${QEMU_EXIT_CODE}" -ne 33 ]]; then
    echo "FAIL: Expected QEMU exit code 33, but got ${QEMU_EXIT_CODE}."
    exit 1
fi
echo "[OK] QEMU isa-debug-exit returned code 33."

# 2. Check GDT, TSS, and IST marker
if ! grep -q "\[GDT\] 64-bit GDT & TSS initialized with IST stacks (TR verified)" "${LOG_FILE}"; then
    echo "FAIL: Missing GDT/TSS/IST verification marker."
    exit 1
fi
echo "[OK] 64-bit GDT, TSS, and IST stacks verified."

# 3. Check IDT marker
if ! grep -q "\[IDT\] 256-entry IDT loaded via LIDT" "${LOG_FILE}"; then
    echo "FAIL: Missing IDT initialization marker."
    exit 1
fi
echo "[OK] 256-entry IDT verified."

# 4. Check Software Exception (#BP) handling
if ! grep -q "\[EXCEPTION\] #BP Breakpoint caught successfully via IDT" "${LOG_FILE}"; then
    echo "FAIL: Missing #BP Breakpoint exception handling marker."
    exit 1
fi
echo "[OK] Software exception #BP caught and verified."

# 5. Check APIC initialization
if ! grep -q "\[APIC\] 8259 PIC disabled, Local APIC & IOAPIC enabled" "${LOG_FILE}"; then
    echo "FAIL: Missing APIC/IOAPIC initialization marker."
    exit 1
fi
echo "[OK] APIC and IOAPIC initialization verified."

# 6. Check Timer ticks
if ! grep -q "\[TIMER\] APIC Timer Tick 1/10 received" "${LOG_FILE}"; then
    echo "FAIL: Missing first APIC timer tick marker."
    exit 1
fi
if ! grep -q "\[APIC\] 10/10 Local APIC Timer ticks verified successfully" "${LOG_FILE}"; then
    echo "FAIL: Missing 10/10 APIC timer ticks completion marker."
    exit 1
fi
echo "[OK] 10/10 Local APIC Timer ticks received and acknowledged."

echo "==> [TEST PASSED] Step 1: IDT, exception handlers, TSS, IST stacks, APIC/IOAPIC, and timer verified."
exit 0
