#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

DURESS_DISK="target/duress_test.img"
LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}" "${DURESS_DISK}"' EXIT

write_passphrase_sector() {
    local pass="$1"
    python3 -c '
import struct, sys
p = sys.argv[1].encode("ascii")
buf = bytearray(128 * 512)
buf[0:8] = b"HNTCPASS"
buf[8:12] = struct.pack("<I", len(p))
buf[12:12+len(p)] = p
with open(sys.argv[2], "wb") as f:
    f.write(buf)
' "$pass" "${DURESS_DISK}"
}

echo "==> 1. Verifying Base Crypto, Shamir 2-of-3, VFS, Ext2, LFS, Scrub, Canary..."
set +e
qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e
if [[ "${CODE}" -ne 33 ]]; then
    cat "${LOG_FILE}"
    echo "FAIL: Base FS/Crypto boot exited with ${CODE} (expected 33)."
    exit 1
fi

for marker in \
    "Official RFC 8439 ChaCha20-Poly1305 test vector PASSED" \
    "Official RFC 9106 Argon2id v0x13 test vector PASSED" \
    "Shamir 2-of-3 GF(256) + Physical-Key Boot verification PASSED" \
    "Capability-scoped VFS & Canary Audit Log verification PASSED" \
    "Export metadata scrubbing (timestamps, owner, EXIF/Author) PASSED" \
    "Per-process ephemeral FS + cryptographic erase PASSED" \
    "Ext2 superblock (0xEF53), inode & bitmap read/write PASSED" \
    "Log-Structured FS atomic checkpoints & torn-write recovery PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing marker: ${marker}"
        exit 1
    fi
done
echo "[OK] Base FS, VFS, FDE, Argon2id, Shamir 2-of-3, Scrub, Ephemeral, Canary checks passed."

echo "==> 2. Verifying Milestone: Passphrase 1 boots REAL SYSTEM..."
write_passphrase_sector "hunt-real-alpha-2026"
set +e
qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}",index=0,if=ide \
    -drive format=raw,file="${DURESS_DISK}",index=1,if=ide \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e
if [[ "${CODE}" -ne 33 ]] || ! grep -q "Booted REAL SYSTEM" "${LOG_FILE}"; then
    cat "${LOG_FILE}"
    echo "FAIL: Passphrase 1 failed to boot REAL SYSTEM."
    exit 1
fi
echo "[OK] Passphrase 1 booted REAL SYSTEM cleanly."

echo "==> 3. Verifying Milestone: Passphrase 2 boots DECOY SYSTEM..."
write_passphrase_sector "hunt-decoy-beta-2026"
set +e
qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}",index=0,if=ide \
    -drive format=raw,file="${DURESS_DISK}",index=1,if=ide \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e
if [[ "${CODE}" -ne 33 ]] || ! grep -q "Booted DECOY SYSTEM" "${LOG_FILE}"; then
    cat "${LOG_FILE}"
    echo "FAIL: Passphrase 2 failed to boot DECOY SYSTEM."
    exit 1
fi
echo "[OK] Passphrase 2 booted DECOY SYSTEM cleanly."

echo "==> 4. Verifying Passphrase 3 (Key Wipe) stays OFF by default..."
write_passphrase_sector "hunt-wipe-omega-9999"
set +e
qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}",index=0,if=ide \
    -drive format=raw,file="${DURESS_DISK}",index=1,if=ide \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e
if [[ "${CODE}" -ne 33 ]] || ! grep -q "Key Wipe is OFF" "${LOG_FILE}"; then
    cat "${LOG_FILE}"
    echo "FAIL: Passphrase 3 wipe policy check failed."
    exit 1
fi
echo "[OK] Passphrase 3 (Key Wipe) confirmed OFF by default."

echo "==> [MILESTONE PASSED] Boots Real or Decoy depending on passphrase, all FS & Crypto checks passed!"
exit 0
