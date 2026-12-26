#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Running Host Unit Tests & All Fixed-Bug Regression Tests..."
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> 2. Verifying In-Kernel no_std Unit Tests & Stress Suite (Memory Exhaustion + Scheduler Torture)..."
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
    "[NO-STD-TESTS] All 10 in-kernel no_std unit suites PASSED" \
    "[STRESS-MEM] CNode 256-slot saturation + OOB recovery + cascade cleanup PASSED" \
    "[STRESS-SCHED] 250x IDT trap + persona context torture PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing unit/stress marker: ${marker}"
        exit 1
    fi
done

echo "==> [UNIT & STRESS PASSED] Host unit/regression tests, no_std tests, memory exhaustion & scheduler torture PASSED!"
exit 0
