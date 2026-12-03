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

echo "==> Running Hostile Adversary Capability Isolation Verification..."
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

# 2. Check Attack 1 (Rights Escalation)
if ! grep -q "\[DEFENSE\] Attack 1.1 THWARTED" "${LOG_FILE}"; then
    echo "FAIL: Attack 1.1 was not thwarted."
    exit 1
fi
if ! grep -q "\[DEFENSE\] Attack 1.2 THWARTED" "${LOG_FILE}"; then
    echo "FAIL: Attack 1.2 was not thwarted."
    exit 1
fi
if ! grep -q "\[DEFENSE\] Attack 1.3 THWARTED" "${LOG_FILE}"; then
    echo "FAIL: Attack 1.3 was not thwarted."
    exit 1
fi
echo "[OK] Attack 1 (Unauthorized Rights Escalation) thwarted."

# 3. Check Attack 2 (Transitive Revocation Bypass)
if ! grep -q "\[DEFENSE\] Attack 2 THWARTED" "${LOG_FILE}"; then
    echo "FAIL: Attack 2 was not thwarted."
    exit 1
fi
echo "[OK] Attack 2 (Transitive Revocation Bypass) thwarted."

# 4. Check Attack 3 (Unauthorized Delegation & Badge Tampering)
if ! grep -q "\[DEFENSE\] Attack 3.1 THWARTED" "${LOG_FILE}"; then
    echo "FAIL: Attack 3.1 was not thwarted."
    exit 1
fi
if ! grep -q "\[DEFENSE\] Attack 3.2 THWARTED" "${LOG_FILE}"; then
    echo "FAIL: Attack 3.2 was not thwarted."
    exit 1
fi
echo "[OK] Attack 3 (Unauthorized Delegation & Badge Tampering) thwarted."

# 5. Check Attack 4 (OOB Slot & Integer Boundary Attacks)
if ! grep -q "\[DEFENSE\] Attack 4 THWARTED" "${LOG_FILE}"; then
    echo "FAIL: Attack 4 was not thwarted."
    exit 1
fi
echo "[OK] Attack 4 (Out-of-Bounds Slot Index & Integer Boundary) thwarted."

# 6. Check Attack 5 (Ambient Authority & Empty Slot Invocations)
if ! grep -q "\[DEFENSE\] Attack 5 THWARTED" "${LOG_FILE}"; then
    echo "FAIL: Attack 5 was not thwarted."
    exit 1
fi
echo "[OK] Attack 5 (Ambient Authority & Empty Slot Invocations) thwarted."

# 7. Check Attack 6 (Use-After-Free & Residual State Extraction)
if ! grep -q "\[DEFENSE\] Attack 6 THWARTED" "${LOG_FILE}"; then
    echo "FAIL: Attack 6 was not thwarted."
    exit 1
fi
echo "[OK] Attack 6 (Use-After-Free & Residual State Extraction) thwarted."

# 8. Check Overall Suite Summary Marker
if ! grep -q "\[SECURITY\]      ALL 6 ADVERSARIAL ISOLATION ATTACKS DEFEATED" "${LOG_FILE}"; then
    echo "FAIL: Missing final adversarial test suite summary marker."
    exit 1
fi
echo "[OK] Overall Capability Isolation Security Suite PASSED."

echo "==> [TEST PASSED] Hostile Adversary Capability Isolation Verification Succeeded."
exit 0
