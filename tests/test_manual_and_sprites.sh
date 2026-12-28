#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Running Host 16x16 4-bit Original Sprite Unit Tests..."
OFFLINE_FLAG=""
if [[ -d "${REPO_ROOT}/.cargo-cache/registry" ]]; then OFFLINE_FLAG="--offline"; fi
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml ${OFFLINE_FLAG} sprites_4bit_16x16_packing_and_rendering

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> 2. Verifying 5-Page F1 HuntDoc Manual & 16x16 4-bit Sprites in QEMU..."
set +e
qemu-system-x86_64 \
    -vga std \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e

if [[ "${CODE}" -ne 33 ]]; then
    cat "${LOG_FILE}"
    echo "FAIL: QEMU exited with code ${CODE} (expected 33)."
    exit 1
fi

for marker in \
    "[MANUAL-F1-SPRITES] 5-page HuntDoc manual (F1) + 8x 16x16 4-bit original sprites PASSED" \
    "[NO-STD-TESTS] All 13 in-kernel no_std unit suites PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing manual/sprite marker: ${marker}"
        exit 1
    fi
done

echo "==> [MANUAL & SPRITES PASSED] 5-page F1 HuntDoc Manual + 8x 16x16 4-bit Original Sprites verified!"
exit 0
