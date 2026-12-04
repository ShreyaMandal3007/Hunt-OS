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

echo "==> Running Networking, smoltcp, WireGuard, Tor Isolation & Kill Switch Milestone Test..."
set +e
qemu-system-x86_64 \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e

cat "${LOG_FILE}"

if [[ "${CODE}" -ne 33 ]]; then
    echo "FAIL: QEMU exited with code ${CODE} (expected 33)."
    exit 1
fi
echo "[OK] QEMU isa-debug-exit returned code 33."

for marker in \
    "[NET-IDENTITY] Randomized per-session MAC/hostname + coarse/jittered clock PASSED" \
    "[WIREGUARD] Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s vectors & handshake PASSED" \
    "[ARTI-TOR] One-click toggle + per-app stream isolation verified" \
    "[SMOLTCP] Ethernet/ARP, IPv4/IPv6, DHCPv4, DNS, UDP & TCP transfer PASSED" \
    "[KILLSWITCH] Mid-transfer tunnel kill verified: 100% egress packets DROPPED" \
    "[PRIVACY-NET] Keystroke timing obfuscation toggle verified" \
    "[PKT-VIEWER] Live Packet Telemetry Active (Cover Traffic: deferred post-v1.0)" \
    "[NET-MILESTONE] App 1 isolated identity routed over Tor/Arti PASSED" \
    "[NET-MILESTONE] App 2 isolated identity routed over WireGuard + smoltcp PASSED" \
    "[NET-MILESTONE] Kernel Kill Switch verified (mid-transfer + tunnel-down drop) PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        echo "FAIL: Missing networking/milestone marker: ${marker}"
        exit 1
    fi
done

echo "==> [MILESTONE PASSED] smoltcp, WireGuard, Arti/Tor Isolation & Kernel Kill Switch PASSED!"
exit 0
