#!/usr/bin/env bash
# ============================================================================
# Hunt OS - Continuous QEMU Soak Harness (Default: 24h / 86400s)
# Usage:
#   SOAK_SECONDS=86400 ./tests/soak_24h.sh   # Full 24-hour bare-metal/QEMU soak
#   SOAK_SECONDS=10    ./tests/soak_24h.sh   # Quick PR CI soak gate
# Fails immediately if any cycle exits != 33, panics, or leaks audit invariants.
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

SOAK_SECONDS="${SOAK_SECONDS:-86400}"
DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

START_TS=$(date +%s)
DEADLINE=$((START_TS + SOAK_SECONDS))
CYCLE=0
BASELINE_HASH=""

echo "==> Starting Hunt OS QEMU Soak Test for ${SOAK_SECONDS}s (deadline epoch ${DEADLINE})..."

while true; do
    NOW=$(date +%s)
    if [[ "${CYCLE}" -gt 0 && "${NOW}" -ge "${DEADLINE}" ]]; then
        break
    fi

    CYCLE=$((CYCLE + 1))
    LOG_FILE=$(mktemp)
    set +e
    qemu-system-x86_64 \
        -vga std \
        -drive format=raw,file="${DISK_IMG}" \
        -serial stdio -display none \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
    RC=$?
    set -e

    if [[ "${RC}" -ne 33 ]]; then
        echo "FAIL: Soak cycle #${CYCLE} exited with ${RC} (expected 33)!"
        tail -n 40 "${LOG_FILE}"
        rm -f "${LOG_FILE}"
        exit 1
    fi

    if grep -qE "Kernel Panic|ERR:|SECURITY BREACH" "${LOG_FILE}"; then
        echo "FAIL: Soak cycle #${CYCLE} emitted error/panic marker!"
        tail -n 40 "${LOG_FILE}"
        rm -f "${LOG_FILE}"
        exit 1
    fi

    HASH=$(grep -A1 "Kernel SHA-256 Digest:" "${LOG_FILE}" | tail -n 1 | tr -d '[:space:]\r')
    if [[ -z "${BASELINE_HASH}" ]]; then
        BASELINE_HASH="${HASH}"
    elif [[ "${HASH}" != "${BASELINE_HASH}" ]]; then
        echo "FAIL: Soak cycle #${CYCLE} hash drifted (${HASH} != ${BASELINE_HASH})!"
        rm -f "${LOG_FILE}"
        exit 1
    fi

    rm -f "${LOG_FILE}"
    ELAPSED=$(( $(date +%s) - START_TS ))
    echo "  [SOAK cycle=${CYCLE} elapsed=${ELAPSED}s/${SOAK_SECONDS}s] rc=33, sha256=${BASELINE_HASH:0:12}.., 0 panics"
done

echo "==> [SOAK PASSED] Completed ${CYCLE} consecutive clean Hunt OS cycles over ${SOAK_SECONDS}s!"
exit 0
