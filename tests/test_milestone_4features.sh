#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> 1. Running Host HuntScript Manifest/Sandbox Tests..."
cargo +nightly-2024-11-01 test --manifest-path host_audit/Cargo.toml huntscript_manifest_and_mismatch_refusal

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> 2. Verifying Trusted Bar, Per-Process CapCard, Staged Boot Screen & F5 HuntScript in QEMU..."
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
    echo "FAIL: QEMU exited with ${CODE} (expected 33)."
    exit 1
fi

for marker in \
    "[BOOT-SCREEN] Stage 1/7 Crypto & Kernel SHA-256 Digest -> [ OK ]" \
    "[BOOT-SCREEN] Stage 2/7 CPU GDT / TSS / IDT / APIC Timer -> [ OK ]" \
    "[BOOT-SCREEN] Stage 3/7 Capability Engine Isolation -> [ OK ]" \
    "[BOOT-SCREEN] Stage 4/7 Drivers: PCI / USB Firewall / PS2 -> [ OK ]" \
    "[BOOT-SCREEN] Stage 5/7 HuntUI Ring 3 Desktop & Shell -> [ OK ]" \
    "[BOOT-SCREEN] Stage 6/7 Crypto Audit & Encrypted VFS/LFS -> [ OK ]" \
    "[BOOT-SCREEN] Stage 7/7 Network Tor / WireGuard & Hardening -> [ OK ]" \
    "[TRUSTED-BAR-FULL] 4x4 boot grid, persona, Tor/VPN/cam/mic lights, kill-switch & focused CAPS count PASSED" \
    "[CAP-CARD-PROC] Clickable per-process Capability Card (caps, rights, conn, origin, sig) PASSED" \
    "[HUNTSCRIPT-F5] F5 sandboxed HuntScript with declared manifest + mismatch refusal PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        cat "${LOG_FILE}"
        echo "FAIL: Missing milestone feature marker: ${marker}"
        exit 1
    fi
done

echo "==> [4-FEATURES PASSED] Trusted Bar, CapCard, Staged Boot Screen & F5 HuntScript Sandbox verified!"
exit 0
