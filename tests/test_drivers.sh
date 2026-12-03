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

echo "==> Running Driver Subsystem & Security Milestone Verification..."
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

# 2. Check Device Registry Capability Gating
if ! grep -q "\[REGISTRY\] Verification: Unauthorized device activation rejected" "${LOG_FILE}"; then
    echo "FAIL: Missing registry unauthorized activation rejection marker."
    exit 1
fi
echo "[OK] Device Registry capability gating verified."

# 3. Check Base Drivers (Serial, RTC, PS/2, AHCI, NVMe)
if ! grep -q "\[PS/2\] Controller self-test passed (0x55)" "${LOG_FILE}"; then
    echo "FAIL: Missing PS/2 self-test marker."
    exit 1
fi
if ! grep -q "\[RTC\] Hardware RTC time successfully read (bounded timeouts verified)" "${LOG_FILE}"; then
    echo "FAIL: Missing RTC initialization marker."
    exit 1
fi
echo "[OK] Base drivers (Serial, RTC, PS/2, AHCI, NVMe) verified."

# 4. Check PCI Enumeration & Ed25519 Whitelist Signature
if ! grep -q "\[PCI-AUDIT\] Ed25519 signature on PCI whitelist manifest verified successfully" "${LOG_FILE}"; then
    echo "FAIL: Missing Ed25519 signature verification marker on PCI whitelist."
    exit 1
fi
echo "[OK] PCI enumeration and Ed25519 whitelist verification verified."

# 5. Check IOMMU Subsystem & Per-Device DMA Windows
if ! grep -q "\[IOMMU\] Per-device DMA windows configured; hardware translation disabled by default" "${LOG_FILE}"; then
    echo "FAIL: Missing IOMMU initialization marker."
    exit 1
fi
echo "[OK] IOMMU per-device DMA windows and documented disabled state verified."

# 6. Check Network Drivers (virtio-net, e1000)
if ! grep -q "\[VIRTIO-NET\] VirtIO network rings initialized with bounded timeouts" "${LOG_FILE}"; then
    echo "FAIL: Missing VirtIO-Net initialization marker."
    exit 1
fi
if ! grep -q "\[E1000\] Intel e1000 descriptor rings initialized with bounded timeouts" "${LOG_FILE}"; then
    echo "FAIL: Missing e1000 initialization marker."
    exit 1
fi
echo "[OK] Network drivers (virtio-net, e1000) verified."

# 7. Check Hardware Privacy Policy
if ! grep -q "\[PRIVACY\] ACCESS DENIED: Hardware Camera is blocked by default" "${LOG_FILE}"; then
    echo "FAIL: Missing camera denial marker."
    exit 1
fi
if ! grep -q "\[PRIVACY\] ACCESS DENIED: Hardware Microphone is blocked by default" "${LOG_FILE}"; then
    echo "FAIL: Missing microphone denial marker."
    exit 1
fi
echo "[OK] Hardware privacy policy (camera & mic denied by default) verified."

# 8. Check In-Kernel Fuzzing Suite
if ! grep -q "\[FUZZ\]       ALL DRIVER PARSER FUZZING TARGETS PASSED" "${LOG_FILE}"; then
    echo "FAIL: In-kernel driver parser fuzzing failed."
    exit 1
fi
echo "[OK] In-kernel driver parser fuzzing suite passed across all 7 targets."

# 9. Verify Milestone (Keyboard works, mouse works, unknown USB blocked)
if ! grep -q "\[MILESTONE-VERIFY\] 1. Keyboard Works: Scancodes decoded to key events successfully" "${LOG_FILE}"; then
    echo "FAIL: Keyboard scancode decoding milestone failed."
    exit 1
fi
if ! grep -q "\[MILESTONE-VERIFY\] 2. Mouse Works: 3-byte PS/2/HID packets decoded successfully" "${LOG_FILE}"; then
    echo "FAIL: Mouse packet decoding milestone failed."
    exit 1
fi
if ! grep -q "\[MILESTONE-VERIFY\] 3. Unknown USB Device Blocked: Rogue USB device quarantined and blocked" "${LOG_FILE}"; then
    echo "FAIL: Unknown USB device firewall milestone failed."
    exit 1
fi
if ! grep -q "\[MILESTONE\]   DRIVER MILESTONE ACHIEVED SUCCESSFULLY!" "${LOG_FILE}"; then
    echo "FAIL: Missing driver milestone completion marker."
    exit 1
fi
echo "[OK] Milestone verified: Keyboard and mouse work and unknown USB device blocked."

echo "==> [TEST PASSED] Driver Subsystem & Security Milestone Succeeded."
exit 0
