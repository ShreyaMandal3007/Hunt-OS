#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

PC_DISK="target/powercut_test.img"
LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}" "${PC_DISK}"' EXIT

# Create 64 KiB persistent ATA slave disk with LBA 0 control header "HNTCLFS!"
python3 -c '
buf = bytearray(128 * 512)
buf[0:8] = b"HNTCLFS!"
with open("target/powercut_test.img", "wb") as f:
    f.write(buf)
'

echo "==> Starting 100x QEMU Power-Cut Consistency Test (kill -9 mid-write)..."

for iter in $(seq 1 100); do
    : > "${LOG_FILE}"
    qemu-system-x86_64 \
        -drive format=raw,file="${DISK_IMG}",index=0,if=ide \
        -drive format=raw,file="${PC_DISK}",index=1,if=ide,cache=writethrough \
        -serial file:"${LOG_FILE}" \
        -display none \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 &
    QEMU_PID=$!

    # Wait for recovery confirmation + active write start (timeout 10s)
    recovered=0
    writing=0
    for _ in $(seq 1 500); do
        if grep -q "\[LFS-RECOVERY\] CONSISTENT LFS RECOVERED CLEANLY" "${LOG_FILE}" 2>/dev/null; then
            recovered=1
        fi
        if grep -q "\[LFS-POWERCUT\] WRITING_TRANSACTIONS" "${LOG_FILE}" 2>/dev/null; then
            writing=1
            break
        fi
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            break
        fi
        sleep 0.02
    done

    if [[ "${recovered}" -ne 1 ]]; then
        kill -9 "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
        echo "FAIL on power-cut iteration ${iter}: LFS failed consistency check on boot!"
        cat "${LOG_FILE}"
        exit 1
    fi

    # Let QEMU execute mid-write transactions briefly (varying 5-25ms) then SIGKILL (power cut)
    delay_ms=$(( (iter % 5 + 1) * 5 ))
    python3 -c "import time; time.sleep(${delay_ms}/1000.0)"
    kill -9 "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true

    if (( iter % 20 == 0 )) || (( iter == 1 )); then
        SEQ_LINE=$(grep "\[LFS-RECOVERY\] CONSISTENT LFS RECOVERED CLEANLY" "${LOG_FILE}" | tail -n 1 | tr -d '\r')
        echo "  [Power-Cut ${iter}/100] Killed QEMU mid-write after recovery: ${SEQ_LINE}"
    fi
done

# Final post-100-crash recovery check
: > "${LOG_FILE}"
qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}",index=0,if=ide \
    -drive format=raw,file="${PC_DISK}",index=1,if=ide,cache=writethrough \
    -serial file:"${LOG_FILE}" \
    -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1 &
QEMU_PID=$!

final_ok=0
for _ in $(seq 1 500); do
    if grep -q "\[LFS-RECOVERY\] CONSISTENT LFS RECOVERED CLEANLY" "${LOG_FILE}" 2>/dev/null; then
        final_ok=1
        break
    fi
    sleep 0.02
done
kill -9 "${QEMU_PID}" 2>/dev/null || true
wait "${QEMU_PID}" 2>/dev/null || true

if [[ "${final_ok}" -ne 1 ]]; then
    echo "FAIL: Final recovery check after 100 power cuts failed!"
    cat "${LOG_FILE}"
    exit 1
fi

FINAL_SEQ=$(grep "\[LFS-RECOVERY\] CONSISTENT LFS RECOVERED CLEANLY" "${LOG_FILE}" | tail -n 1 | tr -d '\r')
echo "[OK] Final post-100-crash verification: ${FINAL_SEQ}"
echo "==> [TEST PASSED] 100/100 QEMU mid-write power-cut kills recovered a 100% consistent filesystem!"
exit 0
