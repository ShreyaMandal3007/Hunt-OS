#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

PCAP_FILE="target/hunt_leak_capture.pcap"
LOG_FILE=$(mktemp)
rm -f "${PCAP_FILE}"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> Running Outside Host Packet Capture & Leak Test (QEMU e1000 + filter-dump)..."
set +e
qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}" \
    -netdev user,id=net0 \
    -device e1000,netdev=net0,mac=52:54:00:12:34:56 \
    -object filter-dump,id=dump0,netdev=net0,file="${PCAP_FILE}" \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e

cat "${LOG_FILE}"

if [[ "${CODE}" -ne 33 ]]; then
    echo "FAIL: QEMU exited with code ${CODE} (expected 33)."
    exit 1
fi

for marker in \
    "[WIRE-NIC] Intel e1000 PCI MMIO hardware TX armed (host wire capture active)" \
    "[LEAK-TEST] IP leak probe blocked pre-NIC (0 clearnet frames transmitted)" \
    "[LEAK-TEST] DNS leak probe (UDP:53) blocked pre-NIC (0 DNS frames transmitted)" \
    "[LEAK-TEST] WebRTC STUN/TURN leak probe (UDP:19302/3478) blocked pre-NIC (0 STUN frames transmitted)" \
    "[WIRE-TX] Transmitted encrypted WireGuard Type 1 (148B) & Type 4 frames over real e1000 hardware" \
    "[LEAK-TEST] Mid-transfer tunnel kill blocked post-down probe pre-NIC (0 frames transmitted)"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        echo "FAIL: Missing hardware leak-test marker: ${marker}"
        exit 1
    fi
done

if [[ ! -s "${PCAP_FILE}" ]]; then
    echo "FAIL: Host PCAP capture file ${PCAP_FILE} is missing or empty!"
    exit 1
fi

echo "==> Auditing captured host PCAP (${PCAP_FILE}) from outside the VM..."
python3 net/vps/external_leak_audit.py "${PCAP_FILE}" --forbidden-mac "52:54:00:12:34:56"
exit 0
