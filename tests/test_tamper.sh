#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG1=$(mktemp)
LOG2=$(mktemp)
LOG_TAMPER=$(mktemp)
TAMPER_DISK="target/disk_tamper_test.img"
trap 'rm -f "${LOG1}" "${LOG2}" "${LOG_TAMPER}" "${TAMPER_DISK}"' EXIT

echo "==> Running Boot 1 (baseline)..."
set +e
qemu-system-x86_64 -drive format=raw,file="${DISK_IMG}" -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG1}" 2>&1
CODE1=$?
set -e

if [[ "${CODE1}" -ne 33 ]]; then
    echo "FAIL: Boot 1 QEMU exit code was ${CODE1} (expected 33)."
    exit 1
fi

echo "==> Running Boot 2 (identity check)..."
set +e
qemu-system-x86_64 -drive format=raw,file="${DISK_IMG}" -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG2}" 2>&1
CODE2=$?
set -e

if [[ "${CODE2}" -ne 33 ]]; then
    echo "FAIL: Boot 2 QEMU exit code was ${CODE2} (expected 33)."
    exit 1
fi

DIGEST1=$(grep -A 1 "Kernel SHA-256 Digest:" "${LOG1}" | tail -n 1 | tr -d ' ')
DIGEST2=$(grep -A 1 "Kernel SHA-256 Digest:" "${LOG2}" | tail -n 1 | tr -d ' ')

if [[ -z "${DIGEST1}" || -z "${DIGEST2}" ]]; then
    echo "FAIL: Could not parse SHA-256 digest from boot logs."
    exit 1
fi

if [[ "${DIGEST1}" != "${DIGEST2}" ]]; then
    echo "FAIL: Digest changed across boots of identical binary: ${DIGEST1} vs ${DIGEST2}."
    exit 1
fi
echo "[OK] Fingerprint is 100% identical across boots: ${DIGEST1}"

echo "==> Creating tampered kernel disk image (flipping 1 byte)..."
cp "${DISK_IMG}" "${TAMPER_DISK}"

python3 -c '
with open("target/disk_tamper_test.img", "r+b") as f:
    data = f.read()
    idx = data.find(b"[K] BootInfo", 16896)
    if idx == -1:
        raise ValueError("Could not find target string in kernel payload")
    f.seek(idx + 4)
    orig = f.read(1)
    f.seek(idx + 4)
    # Flip byte: "B" -> "X"
    f.write(b"X")
'

echo "==> Running Boot with tampered kernel..."
set +e
qemu-system-x86_64 -drive format=raw,file="${TAMPER_DISK}" -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_TAMPER}" 2>&1
CODE_TAMPER=$?
set -e

if [[ "${CODE_TAMPER}" -ne 33 ]]; then
    echo "FAIL: Tampered boot QEMU exit code was ${CODE_TAMPER} (expected 33)."
    exit 1
fi

DIGEST_TAMPER=$(grep -A 1 "Kernel SHA-256 Digest:" "${LOG_TAMPER}" | tail -n 1 | tr -d ' ')

if [[ "${DIGEST_TAMPER}" == "${DIGEST1}" ]]; then
    echo "FAIL: Tampered kernel produced identical digest (${DIGEST_TAMPER}). Avalanche effect failed."
    exit 1
fi

echo "[OK] Tampered kernel produced distinct digest: ${DIGEST_TAMPER}"
echo "==> [TEST PASSED] Tamper-evident visualizer verification passed (identical across boots, changes on 1-byte flip)."
exit 0
